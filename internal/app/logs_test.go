package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"pscku/internal/cache"
	"pscku/internal/cliargs"
	"pscku/internal/logging"
	"pscku/internal/logmanage"
	"pscku/internal/paths"
	"pscku/internal/tty"
)

const logsTestInvocationID = "0123456789abcdef0123456789abcdef"

func logsTestPaths(t *testing.T, e *testEnv) paths.Paths {
	t.Helper()
	p, err := paths.Resolve(envMap(e.env))
	if err != nil {
		t.Fatalf("paths.Resolve: %v", err)
	}
	return p
}

func logsTestMkdir(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, mode); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func logsTestWrite(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	logsTestMkdir(t, filepath.Dir(path), 0o700)
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

// logsAppSetupLayout creates a private state/logs layout under the test env.
func logsAppSetupLayout(t *testing.T, e *testEnv) paths.Paths {
	t.Helper()
	p := logsTestPaths(t, e)
	logsTestMkdir(t, p.StateBase, 0o700)
	logsTestMkdir(t, p.StateRoot, 0o700)
	logsTestMkdir(t, p.LogsDir, 0o700)
	return p
}

func logsValidCommandStart(seq int) string {
	return fmt.Sprintf(`{"schema_version":"1","ts":"2026-12-20T10:00:00.000Z","level":"INFO","event":"command.start","app_version":"0.4.0","component":"cli","invocation_id":%q,"seq":%d,"operation":"install","target_count":1,"redaction_version":"1"}`+"\n", logsTestInvocationID, seq)
}

func logsValidBuildFinish(seq int) string {
	return fmt.Sprintf(`{"schema_version":"1","ts":"2026-12-20T10:00:01.123Z","level":"INFO","event":"build.finish","app_version":"0.4.0","component":"builder","seq":%d,"result":"success","duration_ms":1234,"exit_code":0,"sandbox":"bwrap","artifact_count":2,"log_retained":false,"commit":"0123456789abcdef0123456789abcdef01234567","package_base":"example","redaction_version":"1"}`+"\n", seq)
}

func logsValidApprovalChanged(seq int) string {
	return fmt.Sprintf(`{"schema_version":"1","ts":"2026-12-20T10:00:02.000Z","level":"INFO","event":"approval.changed","app_version":"0.4.0","component":"cli","seq":%d,"action":"approve","approval_kind":"aur_review","approval_id":"%s","package_base":"example","commit":"0123456789abcdef0123456789abcdef01234567","redaction_version":"1"}`+"\n", seq, strings.Repeat("a", 64))
}

func logsStrictSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	record := func(path string, rel string) error {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("missing stat_t for %s", path)
		}
		mode := info.Mode()
		typ := "other"
		switch {
		case mode&os.ModeSymlink != 0:
			typ = "symlink"
		case mode.IsDir():
			typ = "dir"
		case mode.IsRegular():
			typ = "file"
		case mode&os.ModeNamedPipe != 0:
			typ = "fifo"
		case mode&os.ModeSocket != 0:
			typ = "socket"
		}
		desc := fmt.Sprintf("%s:%04o:%s:%d:%d:%d", typ, uint32(mode)&0o7777, mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky), st.Uid, st.Gid, st.Nlink)
		if typ == "symlink" {
			target, _ := os.Readlink(path)
			desc += ":" + target
		}
		if typ == "file" {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			desc += ":" + hex.EncodeToString(sum[:])
		}
		out[rel] = desc
		return nil
	}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) && path == root {
				return filepath.SkipDir
			}
			return err
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			rel = "."
		}
		return record(path, rel)
	})
	if err != nil && !os.IsNotExist(err) && !errors.Is(err, filepath.SkipDir) {
		t.Fatalf("strict snapshot(%s): %v", root, err)
	}
	if _, ok := out["."]; !ok {
		out["."] = "absent"
	}
	return out
}

func logsAssertUnchanged(t *testing.T, label string, before, after map[string]string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("%s changed tree size: before=%d after=%d\nbefore=%v\nafter=%v", label, len(before), len(after), before, after)
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("%s changed %s: before=%q after=%q", label, k, v, after[k])
		}
	}
}

func logsAppRunJSON(t *testing.T, e *testEnv, argv ...string) (int, map[string]any, string, string) {
	t.Helper()
	args := append([]string{"--json"}, argv...)
	code, out, errOut := e.run(args...)
	if out == "" {
		t.Fatalf("expected JSON envelope for %v, exit=%d stderr=%s", argv, code, errOut)
	}
	return code, decodeEnvelope(t, out), out, errOut
}

func logsAppRequireSuccess(t *testing.T, code int, stdout, stderr, wantCommand string) (map[string]any, map[string]any) {
	t.Helper()
	if code != 0 {
		t.Fatalf("exit=%d want 0, stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.HasSuffix(stdout, "\n") || strings.Count(stdout, "\n") != 1 {
		t.Fatalf("JSON stdout must be one line with trailing newline: %q", stdout)
	}
	env := decodeEnvelope(t, stdout)
	if env["ok"] != true || env["command"] != wantCommand {
		t.Fatalf("envelope = %v, want ok true command %s", env, wantCommand)
	}
	if env["error"] != nil {
		t.Fatalf("success error = %v, want null", env["error"])
	}
	if warnings, ok := env["warnings"].([]any); !ok || len(warnings) != 0 {
		t.Fatalf("success warnings = %v, want []", env["warnings"])
	}
	data, ok := env["data"].(map[string]any)
	if !ok {
		t.Fatalf("success data is not object: %v", env)
	}
	return env, data
}

func logsAppRequireError(t *testing.T, code int, stdout, stderr string, wantExit int, wantCode, wantCommand string) (map[string]any, map[string]any) {
	t.Helper()
	if code != wantExit {
		t.Fatalf("exit=%d want %d, stdout=%q stderr=%q", code, wantExit, stdout, stderr)
	}
	env := decodeEnvelope(t, stdout)
	if env["ok"] != false || env["data"] != nil {
		t.Fatalf("error envelope = %v", env)
	}
	if env["command"] != wantCommand {
		t.Fatalf("error command = %v want %q", env["command"], wantCommand)
	}
	errObj, ok := env["error"].(map[string]any)
	if !ok {
		t.Fatalf("missing error object: %v", env)
	}
	if errObj["code"] != wantCode {
		t.Fatalf("error code = %v want %s", errObj["code"], wantCode)
	}
	details, ok := errObj["details"].(map[string]any)
	if !ok {
		t.Fatalf("error details missing: %v", errObj)
	}
	if warnings, ok := env["warnings"].([]any); !ok || len(warnings) != 0 {
		t.Fatalf("error warnings = %v, want []", env["warnings"])
	}
	return env, details
}

func logsAppRequireHumanError(t *testing.T, code int, stdout, stderr string, wantExit int, wantCode string) {
	t.Helper()
	if code != wantExit {
		t.Fatalf("exit=%d want %d stdout=%q stderr=%q", code, wantExit, stdout, stderr)
	}
	if stdout != "" {
		t.Fatalf("human failure stdout = %q, want empty", stdout)
	}
	if !strings.Contains(stderr, "["+wantCode+"]") || !strings.Contains(stderr, "pscku: error:") {
		t.Fatalf("human error stderr = %q, want concise %s error", stderr, wantCode)
	}
}

func logsDataInt(t *testing.T, m map[string]any, key string) int64 {
	t.Helper()
	v, ok := m[key].(float64)
	if !ok {
		t.Fatalf("field %s missing or not number in %v", key, m)
	}
	return int64(v)
}

func logsDataMap(t *testing.T, m map[string]any, key string) map[string]any {
	t.Helper()
	v, ok := m[key].(map[string]any)
	if !ok {
		t.Fatalf("field %s missing or not object in %v", key, m)
	}
	return v
}

func TestLogsAbsentStatusShowAndPurgeDryRunZeroWrite(t *testing.T) {
	for _, tc := range []struct {
		name    string
		argv    []string
		command string
	}{
		{"status", []string{"logs", "status"}, "logs.status"},
		{"show", []string{"logs", "show"}, "logs.show"},
		{"purge-dry-run", []string{"logs", "purge", "--dry-run"}, "logs.purge"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			reader := &countingReader{}
			e.deps.Stdin = reader
			before := logsStrictSnapshot(t, e.root)
			code, env, out, errOut := logsAppRunJSON(t, e, tc.argv...)
			_, data := logsAppRequireSuccess(t, code, out, errOut, tc.command)
			if reader.reads != 0 {
				t.Fatalf("stdin read %d times", reader.reads)
			}
			if tc.name == "status" {
				if data["exists"] != false || data["truncated"] != false || data["scan_limit"] != float64(1024) {
					t.Fatalf("absent status data = %v", data)
				}
				streams := logsDataMap(t, data, "streams")
				for _, name := range []string{"operational", "audit"} {
					s := logsDataMap(t, streams, name)
					if s["active_exists"] != false || s["active_bytes"] != float64(0) || s["rotated_files"] != float64(0) ||
						s["rotated_bytes"] != float64(0) || s["total_bytes"] != float64(0) || s["lock_exists"] != false {
						t.Fatalf("absent %s stream = %v", name, s)
					}
				}
			} else if tc.name == "show" {
				if data["exists"] != false || data["truncated"] != false || logsDataInt(t, data, "returned_records") != 0 ||
					logsDataInt(t, data, "returned_bytes") != 0 || data["max_records"] != float64(512) ||
					data["max_bytes"] != float64(8388608) {
					t.Fatalf("absent show data = %v", data)
				}
				if recs, ok := data["records"].([]any); !ok || len(recs) != 0 {
					t.Fatalf("absent show records = %v, want []", data["records"])
				}
			} else {
				if data["dry_run"] != true || data["exists"] != false {
					t.Fatalf("absent dry-run data = %v", data)
				}
				summary := logsDataMap(t, data, "summary")
				for _, k := range []string{"operational_files", "operational_bytes", "audit_files", "audit_bytes", "total_files", "total_bytes", "vanished_files", "vanished_bytes", "unknown_entries_preserved", "locks_created"} {
					if summary[k] != float64(0) {
						t.Fatalf("absent dry-run summary[%s]=%v", k, summary[k])
					}
				}
			}
			if errOut != "" {
				t.Fatalf("success stderr = %q, want empty", errOut)
			}
			if tc.name != "show" {
				logsAssertUnchanged(t, "absent "+tc.name, before, logsStrictSnapshot(t, e.root))
			}
			// Human output is exact and zero-write as well.
			code, out, errOut = e.run(tc.argv...)
			if code != 0 || errOut != "" {
				t.Fatalf("human %s exit=%d stderr=%q", tc.name, code, errOut)
			}
			switch tc.name {
			case "status", "show":
				if out != "No pscku logs found.\n" {
					t.Fatalf("human absent %s stdout = %q", tc.name, out)
				}
			case "purge-dry-run":
				want := "Logs purge (dry_run=true, exists=false)\n" +
					"operational_files: 0\noperational_bytes: 0\naudit_files: 0\naudit_bytes: 0\n" +
					"total_files: 0\ntotal_bytes: 0\nvanished_files: 0\nvanished_bytes: 0\n" +
					"unknown_entries_preserved: 0\nlocks_created: 0\n"
				if out != want {
					t.Fatalf("human absent dry-run stdout = %q, want %q", out, want)
				}
			}
			logsAssertUnchanged(t, "absent "+tc.name+" human", before, logsStrictSnapshot(t, e.root))
			if strings.Contains(out, e.root) || strings.Contains(errOut, e.root) {
				t.Fatalf("output leaked host path: out=%q err=%q", out, errOut)
			}
			_ = env
		})
	}
}

func logsSeedPresentFixture(t *testing.T, e *testEnv) paths.Paths {
	t.Helper()
	p := logsAppSetupLayout(t, e)
	logsTestWrite(t, p.LogFile, append([]byte(logsValidCommandStart(1)), []byte(logsValidCommandStart(2))...), 0o600)
	logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.1"), []byte("not json but layout only {}\n"), 0o600)
	logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.2"), []byte("spoofed-log-content-CANARY-secret\n"), 0o600)
	logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.999"), []byte("x"), 0o600)
	logsTestWrite(t, filepath.Join(p.LogsDir, "pscku-audit.log"), []byte(logsValidApprovalChanged(1)), 0o600)
	logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.lock"), nil, 0o600)
	logsTestWrite(t, filepath.Join(p.LogsDir, "pscku-audit.log.lock"), nil, 0o600)
	logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.0"), []byte("unknown"), 0o600)
	logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.01"), []byte("unknown2"), 0o600)
	logsTestWrite(t, filepath.Join(p.LogsDir, "notes.txt"), []byte("unknown3"), 0o600)
	logsTestMkdir(t, filepath.Join(p.LogsDir, "subdir"), 0o700)
	return p
}

func TestLogsStatusPresentMetadataOnlyJSONHumanAndDisplayModes(t *testing.T) {
	e := newTestEnv(t)
	logsSeedPresentFixture(t, e)
	reader := &countingReader{}
	e.deps.Stdin = reader
	var ops []string
	lim := logmanage.Limits{FSOps: &cache.FSOps{Trace: func(c cache.FSCall) { ops = append(ops, c.Op) }}}
	e.deps.LogLimits = lim
	before := logsStrictSnapshot(t, e.root)

	code, _, out, errOut := logsAppRunJSON(t, e, "logs", "status")
	_, data := logsAppRequireSuccess(t, code, out, errOut, "logs.status")
	if reader.reads != 0 {
		t.Fatalf("stdin read %d times", reader.reads)
	}
	if data["exists"] != true || data["truncated"] != false || logsDataInt(t, data, "scanned_entries") != 11 ||
		data["scan_limit"] != float64(1024) || logsDataInt(t, data, "unknown_entries") != 4 {
		t.Fatalf("status data = %v", data)
	}
	streams := logsDataMap(t, data, "streams")
	op := logsDataMap(t, streams, "operational")
	activeBytes := int64(len(logsValidCommandStart(1)) + len(logsValidCommandStart(2)))
	rotBytes := int64(len("not json but layout only {}\n") + len("spoofed-log-content-CANARY-secret\n") + 1)
	if op["active_exists"] != true || logsDataInt(t, op, "active_bytes") != activeBytes ||
		logsDataInt(t, op, "rotated_files") != 3 || logsDataInt(t, op, "rotated_bytes") != rotBytes ||
		logsDataInt(t, op, "total_bytes") != activeBytes+rotBytes || op["lock_exists"] != true {
		t.Fatalf("operational stream = %v", op)
	}
	audit := logsDataMap(t, streams, "audit")
	auditBytes := int64(len(logsValidApprovalChanged(1)))
	if audit["active_exists"] != true || logsDataInt(t, audit, "active_bytes") != auditBytes ||
		logsDataInt(t, audit, "rotated_files") != 0 || logsDataInt(t, audit, "rotated_bytes") != 0 ||
		logsDataInt(t, audit, "total_bytes") != auditBytes || audit["lock_exists"] != true {
		t.Fatalf("audit stream = %v", audit)
	}
	for _, callOp := range ops {
		if callOp == "read" || callOp == "flock" || callOp == "write" || callOp == "unlinkat" || callOp == "fsync" || callOp == "fsyncdir" || callOp == "fchmod" {
			t.Fatalf("status performed disallowed fs op %q (all=%v)", callOp, ops)
		}
	}
	if errOut != "" {
		t.Fatalf("status stderr = %q", errOut)
	}
	logsAssertUnchanged(t, "status present JSON", before, logsStrictSnapshot(t, e.root))

	// Human output exact.
	e.deps.LogLimits = logmanage.Limits{}
	code, out, errOut = e.run("logs", "status")
	want := fmt.Sprintf("Logs: present (truncated=false, scanned_entries=11, scan_limit=1024)\n"+
		"Operational: active=true active_bytes=%d rotations=3 rotated_bytes=%d total_bytes=%d lock=true\n"+
		"Audit: active=true active_bytes=%d rotations=0 rotated_bytes=0 total_bytes=%d lock=true\n"+
		"Unknown entries: 4\n", activeBytes, rotBytes, activeBytes+rotBytes, auditBytes, auditBytes)
	if code != 0 || errOut != "" || out != want {
		t.Fatalf("human status exit=%d out=%q want=%q err=%q", code, out, want, errOut)
	}
	// --quiet preserves requested data; --verbose adds bounded stderr detail.
	code, out, errOut = e.run("--quiet", "logs", "status")
	if code != 0 || out != want || errOut != "" {
		t.Fatalf("quiet status exit=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = e.run("--verbose", "logs", "status")
	if code != 0 || out != want || !strings.Contains(errOut, "pscku: verbose: logs.status:") || strings.Contains(errOut, e.root) {
		t.Fatalf("verbose human status exit=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = e.run("--json", "--verbose", "logs", "status")
	if code != 0 {
		t.Fatalf("verbose json status exit=%d stderr=%q", code, errOut)
	}
	_ = logsAppJSONMapNoFail(t, out)
	if !strings.Contains(errOut, "logs.status:") {
		t.Fatalf("verbose JSON stderr missing detail: %q", errOut)
	}
	// Color precedence: JSON and --no-color have no ANSI even on a TTY.
	e.enableTTY()
	e.env["NO_COLOR"] = "1"
	code, out, errOut = e.run("--json", "logs", "status")
	if code != 0 || strings.Contains(errOut, "\x1b[") {
		t.Fatalf("json status with NO_COLOR exit=%d stderr=%q", code, errOut)
	}
	code, out, errOut = e.run("--color", "always", "--no-color", "logs", "status")
	if code != 2 || out != "" {
		t.Fatalf("conflicting color exit=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = e.run("--color", "always", "logs", "status")
	if code != 0 || !strings.Contains(out, "Logs: present") || strings.Contains(errOut, "config") {
		t.Fatalf("color always status exit=%d out=%q err=%q", code, out, errOut)
	}
	logsAssertUnchanged(t, "status present display modes", before, logsStrictSnapshot(t, e.root))
}

func logsAppJSONMapNoFail(t *testing.T, out string) map[string]any {
	t.Helper()
	var env map[string]any
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("decode JSON %q: %v", out, err)
	}
	return env
}

func TestLogsShowOrderingHumanTruncationAndCorruption(t *testing.T) {
	t.Run("ordering and human record line", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		// Highest rotation first: .10, then .2, then active; operational before audit.
		logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.10"), []byte(logsValidCommandStart(1)), 0o600)
		logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.2"), []byte(logsValidCommandStart(2)), 0o600)
		logsTestWrite(t, p.LogFile, []byte(logsValidBuildFinish(3)), 0o600)
		logsTestWrite(t, p.AuditLog, []byte(logsValidApprovalChanged(1)), 0o600)
		before := logsStrictSnapshot(t, e.root)

		code, _, out, errOut := logsAppRunJSON(t, e, "logs", "show")
		_, data := logsAppRequireSuccess(t, code, out, errOut, "logs.show")
		if data["exists"] != true || data["truncated"] != false || logsDataInt(t, data, "returned_records") != 4 ||
			logsDataInt(t, data, "scanned_entries") != 4 || logsDataInt(t, data, "unknown_entries") != 0 {
			t.Fatalf("show data = %v", data)
		}
		recs := data["records"].([]any)
		gotOrder := make([]string, 0, len(recs))
		for _, raw := range recs {
			rec := raw.(map[string]any)
			gotOrder = append(gotOrder, fmt.Sprintf("%s/%s/%v", rec["stream"], rec["file"], rec["line"]))
		}
		wantOrder := []string{
			"operational/pscku.log.10/1",
			"operational/pscku.log.2/1",
			"operational/pscku.log/1",
			"audit/pscku-audit.log/1",
		}
		if strings.Join(gotOrder, ",") != strings.Join(wantOrder, ",") {
			t.Fatalf("record order = %v want %v", gotOrder, wantOrder)
		}
		if errOut != "" {
			t.Fatalf("show stderr = %q", errOut)
		}
		// Human line only includes canonical event-specific field order.
		code, out, errOut = e.run("logs", "show")
		if code != 0 || errOut != "" {
			t.Fatalf("human show exit=%d stderr=%q", code, errOut)
		}
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		if len(lines) != 4 {
			t.Fatalf("human show lines = %d: %q", len(lines), out)
		}
		wantBuild := "operational pscku.log:1 2026-12-20T10:00:01.123Z INFO build.finish result=\"success\" duration_ms=1234 exit_code=0 sandbox=\"bwrap\" artifact_count=2 log_retained=false commit=\"0123456789abcdef0123456789abcdef01234567\" package_base=\"example\""
		if lines[2] != wantBuild {
			t.Fatalf("human build line = %q\nwant %q", lines[2], wantBuild)
		}
		wantStart := "operational pscku.log.10:1 2026-12-20T10:00:00.000Z INFO command.start operation=\"install\" target_count=1"
		if lines[0] != wantStart {
			t.Fatalf("human start line = %q want %q", lines[0], wantStart)
		}
		logsAssertUnchanged(t, "show valid", before, logsStrictSnapshot(t, e.root))
	})

	t.Run("truncation lower injected limit", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		var content strings.Builder
		for i := 1; i <= 3; i++ {
			content.WriteString(logsValidCommandStart(i))
		}
		logsTestWrite(t, p.LogFile, []byte(content.String()), 0o600)
		e.deps.LogLimits = logmanage.Limits{MaxShowRecords: 2}
		code, _, out, errOut := logsAppRunJSON(t, e, "logs", "show")
		_, data := logsAppRequireSuccess(t, code, out, errOut, "logs.show")
		if data["truncated"] != true || logsDataInt(t, data, "returned_records") != 2 || data["max_records"] != float64(2) {
			t.Fatalf("truncated show data = %v", data)
		}
		wantBytes := int64(len(logsValidCommandStart(1)) + len(logsValidCommandStart(2)))
		if logsDataInt(t, data, "returned_bytes") != wantBytes {
			t.Fatalf("returned_bytes = %d want %d", logsDataInt(t, data, "returned_bytes"), wantBytes)
		}
		code, human, errOut := e.run("logs", "show")
		if code != 0 || errOut != "" {
			t.Fatalf("truncated human exit=%d err=%q", code, errOut)
		}
		tail := fmt.Sprintf("Logs truncated: returned_records=2 returned_bytes=%d max_records=2 max_bytes=8388608.\n", wantBytes)
		if !strings.HasSuffix(human, tail) {
			t.Fatalf("human truncated output missing tail %q: %q", tail, human)
		}
	})

	t.Run("corrupt record fails closed without raw content", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		canary := "RAW-CORRUPT-LINE-CANARY"
		corrupt := logsValidCommandStart(1) + canary + "\n"
		logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.1"), []byte(corrupt), 0o600)
		before := logsStrictSnapshot(t, e.root)
		code, _, out, errOut := logsAppRunJSON(t, e, "logs", "show")
		env, details := logsAppRequireError(t, code, out, errOut, 1, "logs.corrupt", "logs.show")
		if details["operation"] != "logs.show" || details["stream"] != "operational" ||
			details["file"] != "pscku.log.1" || details["line"] != float64(2) || details["reason"] != "invalid_json" {
			t.Fatalf("corrupt details = %v", details)
		}
		if len(details) != 5 {
			t.Fatalf("corrupt details keys = %v", details)
		}
		if strings.Contains(out+errOut+fmt.Sprint(env), canary) || strings.Contains(out+errOut, e.root) {
			t.Fatalf("corrupt output leaked content/path: out=%q err=%q", out, errOut)
		}
		code, human, errOut := e.run("logs", "show")
		logsAppRequireHumanError(t, code, human, errOut, 1, "logs.corrupt")
		if strings.Contains(human+errOut, canary) || strings.Contains(human+errOut, e.root) {
			t.Fatalf("human corrupt output leaked: %q %q", human, errOut)
		}
		logsAssertUnchanged(t, "show corrupt", before, logsStrictSnapshot(t, e.root))
	})

	t.Run("context cancellation", func(t *testing.T) {
		e := newTestEnv(t)
		logsAppSetupLayout(t, e)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		e.stdout.Reset()
		e.stderr.Reset()
		a := New(e.deps)
		code := a.Run(ctx, []string{"--json", "logs", "show"})
		out := e.stdout.String()
		_, details := logsAppRequireError(t, code, out, e.stderr.String(), 5, "cancelled", "logs.show")
		if details["operation"] != "logs.show" || details["reason"] != "context_cancelled" {
			t.Fatalf("cancelled details = %v", details)
		}
	})
}

func TestLogsPurgeDryRunPresentPlanAndContextCancel(t *testing.T) {
	e := newTestEnv(t)
	p := logsAppSetupLayout(t, e)
	opData := []byte("{\"corrupt\":true}\n")
	auditData := []byte("not-json-audit\n")
	logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
	logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.999"), opData, 0o600)
	logsTestWrite(t, p.AuditLog, auditData, 0o600)
	logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.lock"), nil, 0o600)
	logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.0"), []byte("unknown"), 0o600)
	logsTestWrite(t, filepath.Join(p.LogsDir, "keep.txt"), []byte("unknown2"), 0o600)
	before := logsStrictSnapshot(t, e.root)
	reader := &countingReader{}
	e.deps.Stdin = reader

	code, _, out, errOut := logsAppRunJSON(t, e, "logs", "purge", "--dry-run", "--no-input")
	_, data := logsAppRequireSuccess(t, code, out, errOut, "logs.purge")
	if reader.reads != 0 {
		t.Fatalf("dry-run read stdin %d times", reader.reads)
	}
	if data["dry_run"] != true || data["exists"] != true {
		t.Fatalf("dry-run data = %v", data)
	}
	summary := logsDataMap(t, data, "summary")
	activeLen := int64(len(logsValidCommandStart(1)))
	rotLen := int64(len(opData))
	auditLen := int64(len(auditData))
	if logsDataInt(t, summary, "operational_files") != 2 || logsDataInt(t, summary, "operational_bytes") != activeLen+rotLen ||
		logsDataInt(t, summary, "audit_files") != 1 || logsDataInt(t, summary, "audit_bytes") != auditLen ||
		logsDataInt(t, summary, "total_files") != 3 || logsDataInt(t, summary, "total_bytes") != activeLen+rotLen+auditLen ||
		logsDataInt(t, summary, "vanished_files") != 0 || logsDataInt(t, summary, "vanished_bytes") != 0 ||
		logsDataInt(t, summary, "unknown_entries_preserved") != 2 || logsDataInt(t, summary, "locks_created") != 0 {
		t.Fatalf("dry-run summary = %v", summary)
	}
	if errOut != "" {
		t.Fatalf("dry-run stderr = %q", errOut)
	}
	logsAssertUnchanged(t, "purge dry-run", before, logsStrictSnapshot(t, e.root))

	code, human, errOut := e.run("logs", "purge", "--dry-run")
	if code != 0 || errOut != "" {
		t.Fatalf("human dry-run exit=%d stderr=%q", code, errOut)
	}
	wantHuman := fmt.Sprintf("Logs purge (dry_run=true, exists=true)\n"+
		"operational_files: 2\noperational_bytes: %d\naudit_files: 1\naudit_bytes: %d\n"+
		"total_files: 3\ntotal_bytes: %d\nvanished_files: 0\nvanished_bytes: 0\n"+
		"unknown_entries_preserved: 2\nlocks_created: 0\n", activeLen+rotLen, auditLen, activeLen+rotLen+auditLen)
	if human != wantHuman {
		t.Fatalf("human dry-run = %q want %q", human, wantHuman)
	}
	logsAssertUnchanged(t, "purge dry-run human", before, logsStrictSnapshot(t, e.root))

	// Context cancellation maps cancelled/logs.purge with no writes.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.stdout.Reset()
	e.stderr.Reset()
	code = New(e.deps).Run(ctx, []string{"--json", "logs", "purge", "--dry-run"})
	_, details := logsAppRequireError(t, code, e.stdout.String(), e.stderr.String(), 5, "cancelled", "logs.purge")
	if details["operation"] != "logs.purge" || details["reason"] != "context_cancelled" {
		t.Fatalf("dry-run cancel details = %v", details)
	}
	logsAssertUnchanged(t, "purge dry-run cancel", before, logsStrictSnapshot(t, e.root))
}

func TestLogsOperandsFlagsConfigIsolationAndNeverWriteLogs(t *testing.T) {
	t.Run("operand rejection precedence", func(t *testing.T) {
		for _, argv := range [][]string{
			{"logs", "status", "extra"},
			{"logs", "show", "--", "extra"},
			{"logs", "purge", "foo"},
			{"logs", "purge", "--", "--json"},
			{"logs", "purge", "extra", "--no-input"},
		} {
			e := newTestEnv(t)
			reader := &countingReader{}
			e.deps.Stdin = reader
			calls := 0
			e.deps.LookupEnv = func(key string) (string, bool) {
				calls++
				v, ok := e.env[key]
				return v, ok
			}
			before := logsStrictSnapshot(t, e.root)
			code, env, out, errOut := logsAppRunJSON(t, e, argv...)
			cmd := "logs.purge"
			if strings.Contains(strings.Join(argv, " "), "status") {
				cmd = "logs.status"
			} else if strings.Contains(strings.Join(argv, " "), "show") {
				cmd = "logs.show"
			}
			_, details := logsAppRequireError(t, code, out, errOut, 2, "usage.invalid_argument", cmd)
			if details["command"] != cmd {
				t.Fatalf("operand details = %v for %v", details, argv)
			}
			if calls != 0 || reader.reads != 0 {
				t.Fatalf("operand refusal %v LookupEnv=%d stdin=%d", argv, calls, reader.reads)
			}
			logsAssertUnchanged(t, "operand refusal", before, logsStrictSnapshot(t, e.root))
			_ = env
		}
	})

	t.Run("rejected flags and missing subcommand", func(t *testing.T) {
		for _, tc := range []struct {
			argv     []string
			wantCode string
			wantCmd  any
		}{
			{[]string{"logs", "status", "--offline"}, "usage.unsupported_flag", "logs.status"},
			{[]string{"logs", "status", "--dry-run"}, "usage.unsupported_flag", "logs.status"},
			{[]string{"logs", "show", "--dry-run"}, "usage.unsupported_flag", "logs.show"},
			{[]string{"logs", "purge", "--yes"}, "usage.unsupported_flag", "logs.purge"},
			{[]string{"logs", "status", "--kind", "pacman-repo"}, "usage.unsupported_flag", "logs.status"},
			{[]string{"logs", "status", "--source", "aur"}, "usage.unsupported_flag", "logs.status"},
			{[]string{"logs", "status", "--config", "/nonexistent"}, "usage.unsupported_flag", "logs.status"},
			{[]string{"logs", "show", "--json=true"}, "usage.invalid_argument", "logs.show"},
			{[]string{"logs", "status", "--quiet", "--verbose"}, "usage.conflict", "logs.status"},
			{[]string{"logs"}, "usage.missing_argument", "logs"},
		} {
			e := newTestEnv(t)
			calls := 0
			e.deps.LookupEnv = func(key string) (string, bool) {
				calls++
				v, ok := e.env[key]
				return v, ok
			}
			before := logsStrictSnapshot(t, e.root)
			code, out, errOut := e.run(append([]string{"--json"}, tc.argv...)...)
			env := decodeEnvelope(t, out)
			errObj := env["error"].(map[string]any)
			if errObj["code"] != tc.wantCode {
				t.Fatalf("argv=%v code=%v want %s", tc.argv, errObj["code"], tc.wantCode)
			}
			if env["command"] != tc.wantCmd {
				t.Fatalf("argv=%v command=%v want %v", tc.argv, env["command"], tc.wantCmd)
			}
			if code != 2 {
				t.Fatalf("argv=%v exit=%d want 2", tc.argv, code)
			}
			if tc.wantCode == "usage.unsupported_flag" || tc.wantCode == "usage.missing_argument" {
				if calls != 0 {
					t.Fatalf("argv=%v performed %d LookupEnv calls", tc.argv, calls)
				}
			}
			logsAssertUnchanged(t, "rejected argv", before, logsStrictSnapshot(t, e.root))
			_ = errOut
		}
	})

	t.Run("config and sibling isolation", func(t *testing.T) {
		e := newTestEnv(t)
		logsAppSetupLayout(t, e)
		badConfig := filepath.Join(e.root, "bad-config.json")
		logsTestWrite(t, badConfig, []byte(`{"schema":"pscku.config.v1","secret":"config-secret"`), 0o600)
		e.env["PSCKU_CONFIG"] = badConfig
		e.env["PSCKU_PROFILE"] = "no-such-profile"
		e.env["PSCKU_OFFLINE"] = "not-a-bool"
		// Sibling state sentinels that must never be read or modified.
		p := logsTestPaths(t, e)
		logsTestWrite(t, filepath.Join(p.StateV1Dir, "sources", "state-secret"), []byte("sibling-secret"), 0o600)
		logsTestWrite(t, filepath.Join(e.root, "config", "pscku", "sources.json"), []byte(`{"schema":"pscku.sources.v1","secret":"registry-secret"`), 0o600)
		seen := map[string]int{}
		envLookup := e.deps.LookupEnv
		e.deps.LookupEnv = func(key string) (string, bool) {
			seen[key]++
			return envLookup(key)
		}
		before := logsStrictSnapshot(t, e.root)

		code, _, out, errOut := logsAppRunJSON(t, e, "logs", "status")
		_, data := logsAppRequireSuccess(t, code, out, errOut, "logs.status")
		if data["exists"] != true || errOut != "" {
			t.Fatalf("isolated status data=%v stderr=%q", data, errOut)
		}
		for _, forbidden := range []string{"PSCKU_CONFIG", "PSCKU_PROFILE", "PSCKU_OFFLINE"} {
			if seen[forbidden] != 0 {
				t.Fatalf("logs status read %s %d times", forbidden, seen[forbidden])
			}
		}
		for key := range seen {
			if key != "XDG_STATE_HOME" && key != "XDG_CONFIG_HOME" && key != "XDG_CACHE_HOME" &&
				key != "HOME" && key != "NO_COLOR" && key != "TERM" {
				t.Fatalf("unexpected environment lookup %q", key)
			}
		}
		if strings.Contains(out+errOut, "config-secret") || strings.Contains(out+errOut, "registry-secret") || strings.Contains(out+errOut, "sibling-secret") {
			t.Fatalf("logs output leaked config/sibling: %q %q", out, errOut)
		}
		logsAssertUnchanged(t, "logs config isolation", before, logsStrictSnapshot(t, e.root))

		// Help/version never touch state or config even under euid 0.
		e.euid = 0
		stateBefore := logsStrictSnapshot(t, filepath.Join(e.root, "state"))
		for _, argv := range [][]string{
			{"--json", "help", "logs"},
			{"--json", "logs", "status", "--help"},
			{"--json", "logs", "purge", "--help", "--bogus"},
			{"--json", "--version"},
			{"--json", "logs", "status", "--version"},
		} {
			code, out, errOut := e.run(argv...)
			if code != 0 {
				t.Fatalf("help/version %v exit=%d out=%q err=%q", argv, code, out, errOut)
			}
			if strings.Contains(out+errOut, "config-secret") || strings.Contains(out+errOut, e.root) {
				t.Fatalf("help/version leaked config/path: %q %q", out, errOut)
			}
		}
		logsAssertUnchanged(t, "help/version state", stateBefore, logsStrictSnapshot(t, filepath.Join(e.root, "state")))
	})

	t.Run("logs commands never construct logger", func(t *testing.T) {
		e := newTestEnv(t)
		logsAppSetupLayout(t, e)
		calls := 0
		e.deps.NewLogger = func(cfg logging.Config) (*logging.Logger, error) {
			calls++
			return logging.New(cfg)
		}
		for _, argv := range [][]string{
			{"logs", "status"},
			{"logs", "show"},
			{"logs", "purge", "--dry-run"},
			{"logs", "status", "extra"},
			{"help", "logs"},
		} {
			e.run(argv...)
		}
		if calls != 0 {
			t.Fatalf("logs commands constructed logger %d times", calls)
		}
		if _, err := os.Lstat(logsTestPaths(t, e).LogsDir); !os.IsNotExist(err) {
			// seeds layout above; ensure no new log files were written
		}
		for _, name := range []string{"pscku.log", "pscku-audit.log", "pscku.log.lock", "pscku-audit.log.lock"} {
			if _, err := os.Lstat(filepath.Join(logsTestPaths(t, e).LogsDir, name)); !os.IsNotExist(err) {
				t.Fatalf("logs commands wrote %s", name)
			}
		}
	})
}

// --- logging session tests --------------------------------------------------

func logsTestLoggerFactory(captured *logging.Config, opBuf, auditBuf *bytes.Buffer, calls *int) func(logging.Config) (*logging.Logger, error) {
	return func(cfg logging.Config) (*logging.Logger, error) {
		*calls = *calls + 1
		if captured != nil {
			*captured = cfg
		}
		return logging.New(logging.Config{
			Writer:       opBuf,
			AuditWriter:  auditBuf,
			Now:          cfg.Now,
			AppVersion:   cfg.AppVersion,
			Component:    cfg.Component,
			InvocationID: cfg.InvocationID,
			Level:        cfg.Level,
			Quiet:        cfg.Quiet,
		})
	}
}

func logsNewSessionTestApp(t *testing.T, e *testEnv) (*App, *invocation) {
	t.Helper()
	a := New(e.deps)
	p, err := paths.Resolve(a.deps.LookupEnv)
	if err != nil {
		t.Fatalf("paths.Resolve: %v", err)
	}
	inv := &invocation{app: a, opts: cliargs.Options{}, p: p}
	return a, inv
}

func TestLogSessionLazyFactoryConfigEligibilityAndFailures(t *testing.T) {
	t.Run("lazy allocation and exact config", func(t *testing.T) {
		e := newTestEnv(t)
		e.deps.AppVersion = "0.4.0-test"
		e.deps.InvocationID = logsTestInvocationID
		var cfg logging.Config
		var opBuf, auditBuf bytes.Buffer
		calls := 0
		e.deps.NewLogger = logsTestLoggerFactory(&cfg, &opBuf, &auditBuf, &calls)
		_, inv := logsNewSessionTestApp(t, e)
		if inv.log != nil {
			t.Fatal("log session allocated eagerly")
		}
		sess := inv.logSession()
		if sess == nil || inv.logSession() != sess {
			t.Fatal("logSession not lazily allocated once")
		}
		if calls != 0 {
			t.Fatalf("factory called %d times before event", calls)
		}
		sess.commandStart("install", 1)
		if calls != 1 {
			t.Fatalf("factory calls = %d want 1", calls)
		}
		sess.commandStart("install", 2)
		sess.commandFinish("install", 2, "success", "", ptrInt64(0))
		if calls != 1 {
			t.Fatalf("factory calls after events = %d want 1", calls)
		}
		// Config matches the contract exactly.
		p := logsTestPaths(t, e)
		if cfg.Dir != p.LogsDir || cfg.Component != logging.ComponentCLI || cfg.AppVersion != "0.4.0-test" ||
			cfg.InvocationID != logsTestInvocationID || cfg.Operational != (logging.Rotation{}) ||
			cfg.Audit != (logging.Rotation{}) || cfg.Level != "" || cfg.Quiet || cfg.Disabled || cfg.LockWait != 0 {
			t.Fatalf("logging.Config = %+v", cfg)
		}
		if cfg.Now == nil || cfg.Euid == nil || cfg.Now().Unix() != fixedNow.Unix() {
			t.Fatalf("config Now/Euid missing")
		}
		if cfg.Writer != nil || cfg.AuditWriter != nil {
			t.Fatalf("app set Writer/AuditWriter: %+v", cfg)
		}
		lines := strings.Split(strings.TrimSpace(opBuf.String()), "\n")
		if len(lines) != 3 {
			t.Fatalf("operational records = %d: %q", len(lines), opBuf.String())
		}
		for _, line := range lines {
			var rec map[string]any
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				t.Fatalf("record JSON %q: %v", line, err)
			}
			if rec["invocation_id"] != logsTestInvocationID || rec["component"] != "cli" || rec["app_version"] != "0.4.0-test" {
				t.Fatalf("record = %v", rec)
			}
		}
		if auditBuf.Len() != 0 {
			t.Fatalf("audit records unexpectedly written: %q", auditBuf.String())
		}
	})

	t.Run("default app version and generated invocation id", func(t *testing.T) {
		e := newTestEnv(t)
		var cfg logging.Config
		var opBuf, auditBuf bytes.Buffer
		calls := 0
		e.deps.NewLogger = logsTestLoggerFactory(&cfg, &opBuf, &auditBuf, &calls)
		_, inv := logsNewSessionTestApp(t, e)
		inv.logSession().commandStart("repair", 1)
		if calls != 1 || cfg.AppVersion != "0.4.0" {
			t.Fatalf("calls=%d appVersion=%q", calls, cfg.AppVersion)
		}
		if cfg.InvocationID != "" {
			t.Fatalf("empty Deps.InvocationID passed %q, want empty verbatim", cfg.InvocationID)
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(strings.TrimSpace(opBuf.String())), &rec); err != nil {
			t.Fatalf("record JSON: %v", err)
		}
		id, _ := rec["invocation_id"].(string)
		if len(id) < 1 || len(id) > 64 {
			t.Fatalf("generated invocation_id = %q", id)
		}
	})

	t.Run("eligibility gate never calls factory", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(e *testEnv)
		}{
			{"euid0", func(e *testEnv) { e.euid = 0 }},
			{"state unavailable", func(e *testEnv) {
				p := logsTestPaths(t, e)
				_ = p
				// Remove XDG/HOME resolution by making LookupEnv return nothing.
				e.deps.LookupEnv = func(string) (string, bool) { return "", false }
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				tc.mutate(e)
				calls := 0
				e.deps.NewLogger = func(logging.Config) (*logging.Logger, error) {
					calls++
					return nil, errors.New("should not be called")
				}
				_, inv := logsNewSessionTestApp(t, e)
				sess := inv.logSession()
				sess.commandStart("install", 1)
				sess.approvalChanged("approve", "aur_review", strings.Repeat("a", 64), "example", strings.Repeat("b", 40))
				if calls != 0 {
					t.Fatalf("factory called %d times for ineligible session", calls)
				}
			})
		}
		t.Run("inconsistent paths", func(t *testing.T) {
			e := newTestEnv(t)
			calls := 0
			e.deps.NewLogger = func(logging.Config) (*logging.Logger, error) {
				calls++
				return nil, errors.New("should not be called")
			}
			a, inv := logsNewSessionTestApp(t, e)
			inv.p.LogFile = filepath.Join(filepath.Dir(inv.p.LogsDir), "other.log")
			inv.logSession().commandStart("install", 1)
			if calls != 0 {
				t.Fatalf("factory called %d times for inconsistent paths", calls)
			}
			_ = a
		})
	})

	t.Run("factory failure nil and disabled are silent non-fatal and never retried", func(t *testing.T) {
		for _, mode := range []string{"error", "nil", "disabled"} {
			t.Run(mode, func(t *testing.T) {
				e := newTestEnv(t)
				calls := 0
				e.deps.NewLogger = func(cfg logging.Config) (*logging.Logger, error) {
					calls++
					switch mode {
					case "error":
						return nil, errors.New("factory-secret-error " + filepath.Join(e.root, "logs"))
					case "nil":
						return nil, nil
					default:
						return logging.New(logging.Config{Disabled: true})
					}
				}
				_, inv := logsNewSessionTestApp(t, e)
				sess := inv.logSession()
				sess.commandStart("install", 1)
				sess.commandFinish("install", 1, "success", "", ptrInt64(10))
				sess.buildStart("example", strings.Repeat("a", 40))
				sess.approvalChanged("approve", "aur_review", strings.Repeat("b", 64), "example", strings.Repeat("a", 40))
				if calls != 1 {
					t.Fatalf("factory calls = %d want 1", calls)
				}
			})
		}
	})

	t.Run("invalid projections drop without factory call", func(t *testing.T) {
		e := newTestEnv(t)
		calls := 0
		e.deps.NewLogger = func(logging.Config) (*logging.Logger, error) {
			calls++
			return logging.New(logging.Config{Disabled: true})
		}
		_, inv := logsNewSessionTestApp(t, e)
		sess := inv.logSession()
		sess.commandStart("bogus", 1)
		sess.commandFinish("install", 1, "bogus", "", nil)
		sess.commandFinish("install", 1, "failure", "Bad Code", nil)
		sess.commandStart("install", -1)
		sess.transactionStart("logs.purge", 1)
		sess.buildStart("bad package", strings.Repeat("A", 40))
		sess.buildStart("example", "short")
		sess.buildFinish("example", strings.Repeat("a", 40), "success", "", nil, nil, nil)
		sess.buildFinish("example", strings.Repeat("a", 40), "failure", "", nil, nil, nil)
		sess.approvalChanged("reject", "aur_review", strings.Repeat("a", 64), "example", strings.Repeat("a", 40))
		sess.approvalChanged("approve", "other", strings.Repeat("a", 64), "example", strings.Repeat("a", 40))
		sess.approvalChanged("approve", "aur_review", "not-hex", "example", strings.Repeat("a", 40))
		if calls != 0 {
			t.Fatalf("factory called %d times for dropped projections", calls)
		}
	})
}

func ptrInt64(v int64) *int64 { return &v }
func ptrInt(v int) *int       { return &v }

func TestLogSessionProjectionsRoutingAndHelpers(t *testing.T) {
	e := newTestEnv(t)
	var opBuf, auditBuf bytes.Buffer
	calls := 0
	e.deps.NewLogger = logsTestLoggerFactory(nil, &opBuf, &auditBuf, &calls)
	_, inv := logsNewSessionTestApp(t, e)
	sess := inv.logSession()
	sess.commandStart("install", 2)
	sess.transactionStart("install", 2)
	sess.transactionFinish("install", 2, "failure", "transaction.failed", ptrInt64(5), ptrInt(7))
	sess.commandFinish("install", 2, "cancelled", "cancelled", ptrInt64(9))
	sess.buildStart("example", strings.Repeat("a", 40))
	sess.buildFinish("example", strings.Repeat("a", 40), "success", "", ptrInt64(1234), ptrInt(0), ptrInt(2))
	sess.approvalChanged("approve", "aur_review", strings.Repeat("c", 64), "example", strings.Repeat("d", 40))
	if calls != 1 {
		t.Fatalf("factory calls = %d", calls)
	}
	type rec struct {
		Event         string `json:"event"`
		Level         string `json:"level"`
		Operation     string `json:"operation"`
		Result        string `json:"result"`
		ErrorCode     string `json:"error_code"`
		Backend       string `json:"backend"`
		Sandbox       string `json:"sandbox"`
		Commit        string `json:"commit"`
		PackageBase   string `json:"package_base"`
		Action        string `json:"action"`
		ApprovalKind  string `json:"approval_kind"`
		ApprovalID    string `json:"approval_id"`
		LogRetained   *bool  `json:"log_retained"`
		ArtifactCount *int   `json:"artifact_count"`
		ExitCode      *int   `json:"exit_code"`
		DurationMS    *int64 `json:"duration_ms"`
		TargetCount   *int   `json:"target_count"`
	}
	parse := func(buf *bytes.Buffer) []rec {
		var out []rec
		for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
			if line == "" {
				continue
			}
			var r rec
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				t.Fatalf("record %q: %v", line, err)
			}
			out = append(out, r)
		}
		return out
	}
	ops := parse(&opBuf)
	if len(ops) != 6 {
		t.Fatalf("operational record count = %d: %q", len(ops), opBuf.String())
	}
	events := []string{"command.start", "transaction.start", "transaction.finish", "command.finish", "build.start", "build.finish"}
	for i, ev := range events {
		if ops[i].Event != ev {
			t.Fatalf("op[%d].event = %q want %q", i, ops[i].Event, ev)
		}
	}
	if ops[0].Level != "INFO" || ops[1].Level != "INFO" || ops[2].Level != "WARN" || ops[3].Level != "WARN" ||
		ops[4].Level != "INFO" || ops[5].Level != "INFO" {
		t.Fatalf("levels = %+v", ops)
	}
	if ops[1].Backend != "pacman" || ops[2].Backend != "pacman" || ops[2].Result != "failure" ||
		ops[2].ErrorCode != "transaction.failed" || ops[2].ExitCode == nil || *ops[2].ExitCode != 7 ||
		ops[3].Result != "cancelled" || ops[3].ErrorCode != "cancelled" {
		t.Fatalf("transaction/command records = %+v %+v", ops[2], ops[3])
	}
	if ops[4].Sandbox != "bwrap" || ops[4].PackageBase != "example" || ops[4].Commit != strings.Repeat("a", 40) {
		t.Fatalf("build.start record = %+v", ops[4])
	}
	if ops[5].Sandbox != "bwrap" || ops[5].ArtifactCount == nil || *ops[5].ArtifactCount != 2 ||
		ops[5].LogRetained == nil || *ops[5].LogRetained != false || ops[5].ExitCode == nil || *ops[5].ExitCode != 0 ||
		ops[5].DurationMS == nil || *ops[5].DurationMS != 1234 {
		t.Fatalf("build.finish record = %+v", ops[5])
	}
	audits := parse(&auditBuf)
	if len(audits) != 1 || audits[0].Event != "approval.changed" || audits[0].Action != "approve" ||
		audits[0].ApprovalKind != "aur_review" || audits[0].ApprovalID != strings.Repeat("c", 64) ||
		audits[0].PackageBase != "example" || audits[0].Commit != strings.Repeat("d", 40) {
		t.Fatalf("audit records = %+v (%q)", audits, auditBuf.String())
	}

	// Helper semantics.
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	if got := elapsedMS(t0, t0.Add(1234*time.Millisecond)); got == nil || *got != 1234 {
		t.Fatalf("elapsedMS 1234 = %v", got)
	}
	if got := elapsedMS(t0, t0); got == nil || *got != 0 {
		t.Fatalf("elapsedMS zero = %v", got)
	}
	if got := elapsedMS(t0, t0.Add(-time.Millisecond)); got != nil {
		t.Fatalf("elapsedMS backward = %d want nil", *got)
	}
	if res, code := classifyFinishResult(nil); res != "success" || code != "" {
		t.Fatalf("classify nil = %q %q", res, code)
	}
	if res, code := classifyFinishResult(&tty.Error{Code: tty.CodeCancelled}); res != "cancelled" || code != "cancelled" {
		t.Fatalf("classify cancelled = %q %q", res, code)
	}
	if res, code := classifyFinishResult(errors.New("raw-secret-cause")); res != "failure" || code != "runtime.error" {
		t.Fatalf("classify generic = %q %q", res, code)
	}
	if res, code := classifyFinishResult(&tty.Error{Code: tty.CodeUnattendedUnsupported}); res != "failure" || code != "policy.unattended_unsupported" {
		t.Fatalf("classify mapped = %q %q", res, code)
	}
	if got := includeExitCode(0, nil); got == nil || *got != 0 {
		t.Fatalf("includeExitCode(0,nil)=%v", got)
	}
	if got := includeExitCode(-1, nil); got != nil {
		t.Fatalf("includeExitCode(-1,nil)=%v", got)
	}
	if got := includeExitCode(0, errors.New("x")); got != nil {
		t.Fatalf("includeExitCode(0,err)=%v", got)
	}
	if got := includeExitCode(3, errors.New("x")); got == nil || *got != 3 {
		t.Fatalf("includeExitCode(3,err)=%v", got)
	}
	if got := includeExitCode(-2, errors.New("x")); got != nil {
		t.Fatalf("includeExitCode(-2,err)=%v", got)
	}

	// Negative duration and exit pointers are omitted defensively.
	opBuf.Reset()
	sess.buildFinish("example", strings.Repeat("a", 40), "failure", "build.failed", ptrInt64(-5), ptrInt(-1), nil)
	var recMap map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(opBuf.String())), &recMap); err != nil {
		t.Fatalf("negative helper record: %v", err)
	}
	if _, ok := recMap["duration_ms"]; ok {
		t.Fatalf("negative duration included: %v", recMap)
	}
	if _, ok := recMap["exit_code"]; ok {
		t.Fatalf("negative exit_code included: %v", recMap)
	}
	if _, ok := recMap["artifact_count"]; ok {
		t.Fatalf("failure artifact_count included: %v", recMap)
	}
	if recMap["log_retained"] != false {
		t.Fatalf("log_retained = %v", recMap["log_retained"])
	}
}
