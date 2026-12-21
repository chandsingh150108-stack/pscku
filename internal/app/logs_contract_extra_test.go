package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"pscku/internal/cache"
	"pscku/internal/errs"
	"pscku/internal/logging"
	"pscku/internal/logmanage"
	"pscku/internal/paths"
	"pscku/internal/tty"
)

// --- independent test helpers ------------------------------------------------

type logsExtraErrWire struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details"`
}

type logsExtraEnvelope struct {
	Schema   string            `json:"schema"`
	OK       bool              `json:"ok"`
	Command  *string           `json:"command"`
	Data     any               `json:"data"`
	Error    *logsExtraErrWire `json:"error"`
	Warnings []any             `json:"warnings"`
}

func logsExtraMarshal(t *testing.T, env logsExtraEnvelope) string {
	t.Helper()
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal expected envelope: %v", err)
	}
	return string(raw) + "\n"
}

func logsExtraSuccessJSON(t *testing.T, command string, data any) string {
	t.Helper()
	cmd := command
	return logsExtraMarshal(t, logsExtraEnvelope{
		Schema:   "pscku.output.v1",
		OK:       true,
		Command:  &cmd,
		Data:     data,
		Error:    nil,
		Warnings: []any{},
	})
}

func logsExtraFailureJSON(t *testing.T, command *string, code, message string, details map[string]any) string {
	t.Helper()
	return logsExtraMarshal(t, logsExtraEnvelope{
		Schema:   "pscku.output.v1",
		OK:       false,
		Command:  command,
		Data:     nil,
		Error:    &logsExtraErrWire{Code: code, Message: message, Details: details},
		Warnings: []any{},
	})
}

func logsExtraRunJSON(t *testing.T, e *testEnv, argv ...string) (int, string, string) {
	t.Helper()
	code, _, out, errOut := logsAppRunJSON(t, e, argv...)
	return code, out, errOut
}

func logsExtraCmd(s string) *string { return &s }

type logsExtraMutateReader struct {
	mutate func()
	data   string
	fired  bool
	off    int
}

func (r *logsExtraMutateReader) Read(p []byte) (int, error) {
	if !r.fired {
		r.fired = true
		if r.mutate != nil {
			r.mutate()
		}
	}
	if r.off >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.off:])
	r.off += n
	return n, nil
}

// logsExtraSetupThreeLeaves creates the canonical three-leaf purge layout
// with persistent lock sidecars already present (locks_created will be 0).
func logsExtraSetupThreeLeaves(t *testing.T, e *testEnv) {
	t.Helper()
	p := logsAppSetupLayout(t, e)
	logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.2"), []byte("0123456789abcdefghij"), 0o600)
	logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.1"), []byte("abcdefghijklmno"), 0o600)
	logsTestWrite(t, p.AuditLog, []byte("auditdata01"), 0o600)
	logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.lock"), nil, 0o600)
	logsTestWrite(t, filepath.Join(p.LogsDir, "pscku-audit.log.lock"), nil, 0o600)
}

func logsExtraSiblingSentinel(t *testing.T, p paths.Paths, e *testEnv) []string {
	t.Helper()
	files := map[string]string{
		filepath.Join(p.StateV1Dir, "sources", "state-secret"):      "sibling-state-secret",
		filepath.Join(p.StateV1Dir, "audit", "audit-secret"):        "sibling-audit-secret",
		filepath.Join(p.StateV1Dir, "approvals", "approval-secret"): "sibling-approval-secret",
		filepath.Join(e.root, "config", "pscku", "sources.json"):    `{"schema":"pscku.sources.v1","secret":"sibling-registry-secret"`,
		filepath.Join(e.root, "cache", "pscku", "cache-secret"):     "sibling-cache-secret",
	}
	out := make([]string, 0, len(files))
	for path, body := range files {
		logsTestWrite(t, path, []byte(body), 0o600)
		out = append(out, path)
	}
	return out
}

func logsExtraNoSecretOrPath(t *testing.T, label, combined string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s != "" && strings.Contains(combined, s) {
			t.Fatalf("%s leaked %q in output: %q", label, s, combined)
		}
	}
}

// --- exact outputs and display modes ----------------------------------------

func TestLogsExtraExactOutputsAndDisplayModes(t *testing.T) {
	t.Run("status exact JSON human quiet verbose and JSON stream separation", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		opData := logsValidCommandStart(1)
		auditData := logsValidApprovalChanged(1)
		logsTestWrite(t, p.LogFile, []byte(opData), 0o600)
		logsTestWrite(t, p.AuditLog, []byte(auditData), 0o600)
		logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.lock"), nil, 0o600)
		before := logsStrictSnapshot(t, e.root)

		expectedData := map[string]any{
			"exists": true, "truncated": false, "scanned_entries": 3,
			"scan_limit": 1024, "unknown_entries": 0,
			"streams": map[string]any{
				"operational": map[string]any{
					"active_exists": true, "active_bytes": int64(len(opData)),
					"rotated_files": 0, "rotated_bytes": int64(0),
					"total_bytes": int64(len(opData)), "lock_exists": true,
				},
				"audit": map[string]any{
					"active_exists": true, "active_bytes": int64(len(auditData)),
					"rotated_files": 0, "rotated_bytes": int64(0),
					"total_bytes": int64(len(auditData)), "lock_exists": false,
				},
			},
		}
		wantJSON := logsExtraSuccessJSON(t, "logs.status", expectedData)
		code, out, errOut := e.run("--json", "logs", "status")
		logsAppRequireSuccess(t, code, out, errOut, "logs.status")
		if out != wantJSON {
			t.Fatalf("status JSON exact mismatch:\n got %q\nwant %q", out, wantJSON)
		}
		if errOut != "" {
			t.Fatalf("status JSON stderr = %q", errOut)
		}
		// --json --verbose keeps stdout byte-identical and writes detail to stderr only.
		code, vout, verr := e.run("--json", "--verbose", "logs", "status")
		if code != 0 || vout != wantJSON {
			t.Fatalf("verbose JSON status exit=%d out=%q want=%q err=%q", code, vout, wantJSON, verr)
		}
		wantVerbose := "pscku: verbose: logs.status: exists=true truncated=false scanned_entries=3 scan_limit=1024\n"
		if verr != wantVerbose {
			t.Fatalf("verbose status stderr = %q want %q", verr, wantVerbose)
		}

		wantHuman := fmt.Sprintf("Logs: present (truncated=false, scanned_entries=3, scan_limit=1024)\n"+
			"Operational: active=true active_bytes=%d rotations=0 rotated_bytes=0 total_bytes=%d lock=true\n"+
			"Audit: active=true active_bytes=%d rotations=0 rotated_bytes=0 total_bytes=%d lock=false\n"+
			"Unknown entries: 0\n",
			len(opData), len(opData), len(auditData), len(auditData))
		for _, tc := range []struct {
			name   string
			argv   []string
			stderr string
		}{
			{"human", []string{"logs", "status"}, ""},
			{"quiet", []string{"--quiet", "logs", "status"}, ""},
			{"verbose", []string{"--verbose", "logs", "status"}, wantVerbose},
		} {
			code, hout, herr := e.run(tc.argv...)
			if code != 0 || hout != wantHuman || herr != tc.stderr {
				t.Fatalf("%s status exit=%d out=%q want=%q err=%q want=%q", tc.name, code, hout, wantHuman, herr, tc.stderr)
			}
		}
		// Presentation flags never alter requested data or trigger color in JSON.
		e.enableTTY()
		code, cout, cerr := e.run("--color", "always", "--json", "logs", "status")
		if code != 0 || cout != wantJSON || cerr != "" {
			t.Fatalf("color always JSON status exit=%d out=%q err=%q", code, cout, cerr)
		}
		code, hout, herr := e.run("--color", "always", "logs", "status")
		if code != 0 || hout != wantHuman || herr != "" || strings.Contains(hout+herr, "\x1b[") {
			t.Fatalf("color always status exit=%d out=%q err=%q", code, hout, herr)
		}
		logsAssertUnchanged(t, "status exact modes", before, logsStrictSnapshot(t, e.root))
	})

	t.Run("show exact JSON human quiet verbose", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		opData := logsValidCommandStart(1)
		logsTestWrite(t, p.LogFile, []byte(opData), 0o600)
		before := logsStrictSnapshot(t, e.root)
		expectedData := map[string]any{
			"exists": true, "truncated": false, "scanned_entries": 1,
			"scan_limit": 1024, "max_records": 512, "max_bytes": int64(8388608),
			"returned_records": 1, "returned_bytes": int64(len(opData)),
			"unknown_entries": 0,
			"records": []any{
				map[string]any{
					"stream": "operational", "file": "pscku.log", "line": 1,
					"record": map[string]any{
						"schema_version": "1", "ts": "2026-12-20T10:00:00.000Z",
						"level": "INFO", "event": "command.start", "app_version": "0.4.0",
						"component": "cli", "invocation_id": logsTestInvocationID, "seq": 1,
						"operation": "install", "target_count": 1, "redaction_version": "1",
					},
				},
			},
		}
		wantJSON := logsExtraSuccessJSON(t, "logs.show", expectedData)
		code, out, errOut := e.run("--json", "logs", "show")
		logsAppRequireSuccess(t, code, out, errOut, "logs.show")
		if out != wantJSON {
			t.Fatalf("show JSON exact mismatch:\n got %q\nwant %q", out, wantJSON)
		}
		wantVerbose := fmt.Sprintf("pscku: verbose: logs.show: exists=true truncated=false returned_records=1 returned_bytes=%d\n", len(opData))
		code, vout, verr := e.run("--json", "--verbose", "logs", "show")
		if code != 0 || vout != wantJSON || verr != wantVerbose {
			t.Fatalf("verbose JSON show exit=%d out=%q err=%q", code, vout, verr)
		}
		wantHuman := "operational pscku.log:1 2026-12-20T10:00:00.000Z INFO command.start operation=\"install\" target_count=1\n"
		for _, tc := range []struct {
			name   string
			argv   []string
			stderr string
		}{
			{"human", []string{"logs", "show"}, ""},
			{"quiet", []string{"--quiet", "logs", "show"}, ""},
			{"verbose", []string{"--verbose", "logs", "show"}, wantVerbose},
		} {
			code, hout, herr := e.run(tc.argv...)
			if code != 0 || hout != wantHuman || herr != tc.stderr {
				t.Fatalf("%s show exit=%d out=%q want=%q err=%q want=%q", tc.name, code, hout, wantHuman, herr, tc.stderr)
			}
		}
		logsAssertUnchanged(t, "show exact modes", before, logsStrictSnapshot(t, e.root))
	})

	t.Run("purge dry-run exact JSON human quiet verbose", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		opActive := logsValidCommandStart(1)
		opRot := logsValidCommandStart(2)
		auditData := logsValidApprovalChanged(1)
		logsTestWrite(t, p.LogFile, []byte(opActive), 0o600)
		logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.999"), []byte(opRot), 0o600)
		logsTestWrite(t, p.AuditLog, []byte(auditData), 0o600)
		logsTestWrite(t, filepath.Join(p.LogsDir, "keep.txt"), []byte("unknown"), 0o600)
		before := logsStrictSnapshot(t, e.root)
		opBytes := int64(len(opActive) + len(opRot))
		auditBytes := int64(len(auditData))
		totalBytes := opBytes + auditBytes
		expectedData := map[string]any{
			"dry_run": true, "exists": true,
			"summary": map[string]any{
				"operational_files": 2, "operational_bytes": opBytes,
				"audit_files": 1, "audit_bytes": auditBytes,
				"total_files": 3, "total_bytes": totalBytes,
				"vanished_files": 0, "vanished_bytes": int64(0),
				"unknown_entries_preserved": 1, "locks_created": 0,
			},
		}
		wantJSON := logsExtraSuccessJSON(t, "logs.purge", expectedData)
		code, out, errOut := logsExtraRunJSON(t, e, "logs", "purge", "--dry-run")
		logsAppRequireSuccess(t, code, out, errOut, "logs.purge")
		if out != wantJSON {
			t.Fatalf("purge dry-run JSON exact mismatch:\n got %q\nwant %q", out, wantJSON)
		}
		wantVerbose := fmt.Sprintf("pscku: verbose: logs.purge: dry_run=true exists=true total_files=3 total_bytes=%d\n", totalBytes)
		code, vout, verr := e.run("--json", "--verbose", "logs", "purge", "--dry-run")
		if code != 0 || vout != wantJSON || verr != wantVerbose {
			t.Fatalf("verbose JSON purge dry-run exit=%d out=%q err=%q", code, vout, verr)
		}
		wantHuman := fmt.Sprintf("Logs purge (dry_run=true, exists=true)\n"+
			"operational_files: 2\noperational_bytes: %d\naudit_files: 1\naudit_bytes: %d\n"+
			"total_files: 3\ntotal_bytes: %d\nvanished_files: 0\nvanished_bytes: 0\n"+
			"unknown_entries_preserved: 1\nlocks_created: 0\n", opBytes, auditBytes, totalBytes)
		for _, tc := range []struct {
			name   string
			argv   []string
			stderr string
		}{
			{"human", []string{"logs", "purge", "--dry-run"}, ""},
			{"quiet", []string{"--quiet", "logs", "purge", "--dry-run"}, ""},
			{"verbose", []string{"--verbose", "logs", "purge", "--dry-run"}, wantVerbose},
		} {
			code, hout, herr := e.run(tc.argv...)
			if code != 0 || hout != wantHuman || herr != tc.stderr {
				t.Fatalf("%s purge dry-run exit=%d out=%q want=%q err=%q want=%q", tc.name, code, hout, wantHuman, herr, tc.stderr)
			}
		}
		logsAssertUnchanged(t, "purge dry-run exact modes", before, logsStrictSnapshot(t, e.root))
	})

	t.Run("real purge exact JSON human quiet verbose and stream separation", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			args    []string
			json    bool
			verbose bool
		}{
			{"human", []string{"logs", "purge"}, false, false},
			{"human_verbose", []string{"--verbose", "logs", "purge"}, false, true},
			{"human_quiet", []string{"--quiet", "logs", "purge"}, false, false},
			{"json_verbose", []string{"--json", "--verbose", "logs", "purge"}, true, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				p := logsAppSetupLayout(t, e)
				opData := logsValidCommandStart(1)
				auditData := logsValidApprovalChanged(1)
				logsTestWrite(t, p.LogFile, []byte(opData), 0o600)
				logsTestWrite(t, p.AuditLog, []byte(auditData), 0o600)
				logsTestWrite(t, filepath.Join(p.LogsDir, "keep.txt"), []byte("keep"), 0o600)
				e.enableTTY()
				e.deps.Stdin = strings.NewReader("yes\n")

				opBytes := int64(len(opData))
				auditBytes := int64(len(auditData))
				totalBytes := opBytes + auditBytes
				preview := fmt.Sprintf("pscku logs purge plan (exists=true):\n"+
					"operational_files: 1\noperational_bytes: %d\naudit_files: 1\naudit_bytes: %d\n"+
					"total_files: 2\ntotal_bytes: %d\nunknown_entries_preserved: 1\n",
					opBytes, auditBytes, totalBytes)
				prompt := fmt.Sprintf("Purge pscku logs (operational_files=1, operational_bytes=%d, audit_files=1, audit_bytes=%d)? [y/N] ",
					opBytes, auditBytes)
				verboseLine := fmt.Sprintf("pscku: verbose: logs.purge: dry_run=false exists=true total_files=2 total_bytes=%d\n", totalBytes)
				wantErr := preview + prompt
				if tc.verbose {
					wantErr += verboseLine
				}
				summary := map[string]any{
					"operational_files": 1, "operational_bytes": opBytes,
					"audit_files": 1, "audit_bytes": auditBytes,
					"total_files": 2, "total_bytes": totalBytes,
					"vanished_files": 0, "vanished_bytes": int64(0),
					"unknown_entries_preserved": 1, "locks_created": 2,
				}
				code, out, errOut := e.run(tc.args...)
				if code != 0 {
					t.Fatalf("real purge %s exit=%d out=%q err=%q", tc.name, code, out, errOut)
				}
				if tc.json {
					data := map[string]any{"dry_run": false, "exists": true, "summary": summary}
					want := logsExtraSuccessJSON(t, "logs.purge", data)
					logsAppRequireSuccess(t, code, out, errOut, "logs.purge")
					if out != want {
						t.Fatalf("real purge JSON exact mismatch:\n got %q\nwant %q", out, want)
					}
				} else {
					want := fmt.Sprintf("Logs purge (dry_run=false, exists=true)\n"+
						"operational_files: 1\noperational_bytes: %d\n"+
						"audit_files: 1\naudit_bytes: %d\n"+
						"total_files: 2\ntotal_bytes: %d\n"+
						"vanished_files: 0\nvanished_bytes: 0\n"+
						"unknown_entries_preserved: 1\nlocks_created: 2\n",
						opBytes, auditBytes, totalBytes)
					if out != want {
						t.Fatalf("real purge human exact mismatch:\n got %q\nwant %q", out, want)
					}
				}
				if errOut != wantErr {
					t.Fatalf("real purge stderr exact mismatch:\n got %q\nwant %q", errOut, wantErr)
				}
				logsExtraNoSecretOrPath(t, "real purge "+tc.name, out+errOut, e.root, p.LogsDir, "keep")
				for _, gone := range []string{p.LogFile, p.AuditLog} {
					if _, err := os.Lstat(gone); !os.IsNotExist(err) {
						t.Fatalf("real purge left %s: %v", gone, err)
					}
				}
				if data, err := os.ReadFile(filepath.Join(p.LogsDir, "keep.txt")); err != nil || string(data) != "keep" {
					t.Fatalf("unknown entry changed: %q err=%v", data, err)
				}
				for _, lock := range []string{"pscku.log.lock", "pscku-audit.log.lock"} {
					info, err := os.Lstat(filepath.Join(p.LogsDir, lock))
					if err != nil || info.Mode().Perm() != 0o600 {
						t.Fatalf("lock %s = %v err=%v", lock, info, err)
					}
				}
			})
		}
	})

	t.Run("human error color precedence and JSON disables color", func(t *testing.T) {
		setup := func(t *testing.T) *testEnv {
			e := newTestEnv(t)
			p := logsAppSetupLayout(t, e)
			line := logsValidCommandStart(1) + "CANARY-COLOR-SECRET\n"
			logsTestWrite(t, p.LogFile, []byte(line), 0o600)
			e.enableTTY()
			return e
		}
		details := map[string]any{
			"operation": "logs.show", "stream": "operational",
			"file": "pscku.log", "line": 2, "reason": "invalid_json",
		}
		message := "pscku log records are corrupt or logs exceed a fixed limit"
		hint := "inspect pscku logs; corrupt records are never rewritten and can be removed with pscku logs purge"
		wantDetailLine := `details: {"file":"pscku.log","line":2,"operation":"logs.show","reason":"invalid_json","stream":"operational"}` + "\n"

		e := setup(t)
		code, out, errOut := e.run("--json", "--color", "always", "--verbose", "logs", "show")
		if code != 1 {
			t.Fatalf("color JSON corrupt exit=%d stderr=%q", code, errOut)
		}
		wantJSON := logsExtraFailureJSON(t, logsExtraCmd("logs.show"), "logs.corrupt", message, details)
		if out != wantJSON {
			t.Fatalf("corrupt JSON exact mismatch:\n got %q\nwant %q", out, wantJSON)
		}
		wantStderr := "pscku: error: " + message + " [logs.corrupt]\nhint: " + hint + "\n" + wantDetailLine
		if errOut != wantStderr {
			t.Fatalf("JSON verbose error stderr = %q want %q", errOut, wantStderr)
		}
		if strings.Contains(out+errOut, "\x1b[") || strings.Contains(out+errOut, "CANARY-COLOR-SECRET") || strings.Contains(out+errOut, e.root) {
			t.Fatalf("JSON error output leaked ANSI/content/path: out=%q err=%q", out, errOut)
		}

		e = setup(t)
		code, out, errOut = e.run("--color", "always", "--verbose", "logs", "show")
		if code != 1 || out != "" {
			t.Fatalf("color human corrupt exit=%d out=%q err=%q", code, out, errOut)
		}
		wantColorStderr := "pscku: \x1b[31merror\x1b[0m: " + message + " [logs.corrupt]\nhint: " + hint + "\n" + wantDetailLine
		if errOut != wantColorStderr {
			t.Fatalf("color human error stderr = %q want %q", errOut, wantColorStderr)
		}
		if strings.Contains(out+errOut, "CANARY-COLOR-SECRET") || strings.Contains(out+errOut, e.root) {
			t.Fatalf("human error leaked content/path: out=%q err=%q", out, errOut)
		}

		e = setup(t)
		code, out, errOut = e.run("--no-color", "--verbose", "logs", "show")
		if code != 1 || out != "" || strings.Contains(errOut, "\x1b[") {
			t.Fatalf("no-color human corrupt exit=%d out=%q err=%q", code, out, errOut)
		}
		wantPlain := "pscku: error: " + message + " [logs.corrupt]\nhint: " + hint + "\n" + wantDetailLine
		if errOut != wantPlain {
			t.Fatalf("no-color error stderr = %q want %q", errOut, wantPlain)
		}
	})
}

// --- corruption, unsafe, I/O and unavailable mappings -----------------------

func TestLogsExtraCorruptAndErrorMappings(t *testing.T) {
	t.Run("scan_limit show and purge while status reports truncated", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		opData := logsValidCommandStart(1)
		logsTestWrite(t, p.LogFile, []byte(opData), 0o600)
		logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.1"), []byte(opData), 0o600)
		logsTestWrite(t, p.AuditLog, []byte(logsValidApprovalChanged(1)), 0o600)
		e.deps.LogLimits = logmanage.Limits{MaxScanEntries: 2}
		before := logsStrictSnapshot(t, e.root)

		code, out, errOut := e.run("--json", "logs", "status")
		_, data := logsAppRequireSuccess(t, code, out, errOut, "logs.status")
		if data["exists"] != true || data["truncated"] != true ||
			logsDataInt(t, data, "scanned_entries") != 2 || data["scan_limit"] != float64(2) {
			t.Fatalf("truncated status data = %v", data)
		}
		if errOut != "" {
			t.Fatalf("truncated status stderr = %q", errOut)
		}
		logsAssertUnchanged(t, "truncated status", before, logsStrictSnapshot(t, e.root))

		dirDetails := map[string]any{
			"operation": "logs.show", "stream": nil, "file": nil, "line": 0, "reason": "scan_limit",
		}
		code, out, errOut = logsExtraRunJSON(t, e, "logs", "show")
		_, details := logsAppRequireError(t, code, out, errOut, 1, "logs.corrupt", "logs.show")
		if len(details) != 5 || details["operation"] != "logs.show" || details["stream"] != nil ||
			details["file"] != nil || details["line"] != float64(0) || details["reason"] != "scan_limit" {
			t.Fatalf("show scan_limit details = %v", details)
		}
		wantJSON := logsExtraFailureJSON(t, logsExtraCmd("logs.show"), "logs.corrupt",
			"pscku log records are corrupt or logs exceed a fixed limit", dirDetails)
		if out != wantJSON {
			t.Fatalf("show scan_limit JSON = %q want %q", out, wantJSON)
		}
		code, hout, herr := e.run("logs", "show")
		logsAppRequireHumanError(t, code, hout, herr, 1, "logs.corrupt")

		purgeDetails := map[string]any{
			"operation": "logs.purge", "stream": nil, "file": nil, "line": 0, "reason": "scan_limit",
		}
		code, pout, perr := logsExtraRunJSON(t, e, "logs", "purge", "--dry-run")
		_, pdetails := logsAppRequireError(t, code, pout, perr, 1, "logs.corrupt", "logs.purge")
		if len(pdetails) != 5 || pdetails["operation"] != "logs.purge" || pdetails["stream"] != nil ||
			pdetails["file"] != nil || pdetails["line"] != float64(0) || pdetails["reason"] != "scan_limit" {
			t.Fatalf("purge scan_limit details = %v", pdetails)
		}
		if pout != logsExtraFailureJSON(t, logsExtraCmd("logs.purge"), "logs.corrupt",
			"pscku log records are corrupt or logs exceed a fixed limit", purgeDetails) {
			t.Fatalf("purge scan_limit JSON = %q", pout)
		}
		logsExtraNoSecretOrPath(t, "scan_limit outputs", out+errOut+hout+herr+pout+perr, e.root, opData)
		logsAssertUnchanged(t, "scan_limit failures", before, logsStrictSnapshot(t, e.root))
	})

	t.Run("revalidate_limit preview budget while show succeeds", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		opData := logsValidCommandStart(1)
		logsTestWrite(t, p.LogFile, []byte(opData), 0o600)
		e.deps.LogLimits = logmanage.Limits{PurgeMaxRevalidateBytes: 8}
		before := logsStrictSnapshot(t, e.root)

		code, sout, serr := e.run("--json", "logs", "show")
		_, showData := logsAppRequireSuccess(t, code, sout, serr, "logs.show")
		if logsDataInt(t, showData, "returned_records") != 1 {
			t.Fatalf("show under purge budget limit = %v", showData)
		}
		details := map[string]any{
			"operation": "logs.purge", "stream": nil, "file": nil, "line": 0, "reason": "revalidate_limit",
		}
		code, out, errOut := logsExtraRunJSON(t, e, "logs", "purge", "--dry-run")
		_, got := logsAppRequireError(t, code, out, errOut, 1, "logs.corrupt", "logs.purge")
		if len(got) != 5 || got["operation"] != "logs.purge" || got["stream"] != nil ||
			got["file"] != nil || got["line"] != float64(0) || got["reason"] != "revalidate_limit" {
			t.Fatalf("revalidate_limit details = %v", got)
		}
		want := logsExtraFailureJSON(t, logsExtraCmd("logs.purge"), "logs.corrupt",
			"pscku log records are corrupt or logs exceed a fixed limit", details)
		if out != want {
			t.Fatalf("revalidate_limit JSON = %q want %q", out, want)
		}
		if strings.Contains(out+errOut, e.root) {
			t.Fatalf("revalidate_limit leaked path: %q %q", out, errOut)
		}
		logsAssertUnchanged(t, "revalidate_limit", before, logsStrictSnapshot(t, e.root))
	})

	t.Run("record corruption reasons canonical details and no raw content", func(t *testing.T) {
		baseValid := logsValidCommandStart(1)
		baseContent := strings.TrimSuffix(baseValid, "\n")
		withExtra := func(extra string) string {
			return strings.TrimSuffix(baseContent, "}") + "," + extra + "}\n"
		}
		manyAttrs := make([]string, 0, 16)
		for i := 0; i < 16; i++ {
			manyAttrs = append(manyAttrs, fmt.Sprintf(`"CANARY-ATTR-%d":1`, i))
		}
		overLimitLine := strings.Repeat("a", 16384-9) + "CANARY-12" + "\n"
		cases := []struct {
			name   string
			raw    []byte
			reason string
			canary string
		}{
			{"record_too_large", []byte(overLimitLine), "record_too_large", "CANARY-12"},
			{"unterminated_record", []byte(`{"a":"CANARY-U"}`), "unterminated_record", "CANARY-U"},
			{"blank_line", []byte("\n"), "blank_line", ""},
			{"invalid_utf8", []byte("CANARY-UTF8-\xff\n"), "invalid_utf8", "CANARY-UTF8"},
			{"control_character", []byte("{\"a\":\"CANARY-CTRL\x01\"}\n"), "control_character", "CANARY-CTRL"},
			{"invalid_json", []byte("{\"CANARY-JSON\":}\n"), "invalid_json", "CANARY-JSON"},
			{"duplicate_key", []byte(`{"CANARY-DUP":1,"CANARY-DUP":2}` + "\n"), "duplicate_key", "CANARY-DUP"},
			{"not_object", []byte("[\"CANARY-ARR\"]\n"), "not_object", "CANARY-ARR"},
			{"trailing_data", []byte("{} CANARY-TRAIL\n"), "trailing_data", "CANARY-TRAIL"},
			{"missing_field", []byte(`{"CANARY-MISS":1}` + "\n"), "missing_field", "CANARY-MISS"},
			{"unknown_field", []byte(withExtra(`"path":"CANARY-PATH"`)), "unknown_field", "CANARY-PATH"},
			{"wrong_type", []byte(strings.Replace(baseValid, `"seq":1`, `"seq":"CANARY-TYPE"`, 1)), "wrong_type", "CANARY-TYPE"},
			{"invalid_value", []byte(strings.Replace(baseValid, `"level":"INFO"`, `"level":"CANARY-VALUE"`, 1)), "invalid_value", "CANARY-VALUE"},
			{"field_too_large", []byte(strings.Replace(baseValid, `"operation":"install"`, `"operation":"`+strings.Repeat("a", 1024)+`CANARY-FIELD"`, 1)), "field_too_large", "CANARY-FIELD"},
			{"too_many_attributes", []byte(withExtra(`"CANARY-EXTRA":1,` + strings.Join(manyAttrs, ","))), "too_many_attributes", "CANARY-EXTRA"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				p := logsAppSetupLayout(t, e)
				logsTestWrite(t, p.LogFile, tc.raw, 0o600)
				before := logsStrictSnapshot(t, e.root)
				code, out, errOut := logsExtraRunJSON(t, e, "logs", "show")
				_, details := logsAppRequireError(t, code, out, errOut, 1, "logs.corrupt", "logs.show")
				wantDetails := map[string]any{
					"operation": "logs.show", "stream": "operational",
					"file": "pscku.log", "line": float64(1), "reason": tc.reason,
				}
				if len(details) != 5 {
					t.Fatalf("details keys = %v want 5", details)
				}
				for k, want := range wantDetails {
					if details[k] != want {
						t.Fatalf("details[%s] = %v want %v (all=%v)", k, details[k], want, details)
					}
				}
				wantJSON := logsExtraFailureJSON(t, logsExtraCmd("logs.show"), "logs.corrupt",
					"pscku log records are corrupt or logs exceed a fixed limit",
					map[string]any{"file": "pscku.log", "line": 1, "operation": "logs.show", "reason": tc.reason, "stream": "operational"})
				if out != wantJSON {
					t.Fatalf("corrupt JSON exact mismatch:\n got %q\nwant %q", out, wantJSON)
				}
				if tc.canary != "" && strings.Contains(out+errOut, tc.canary) {
					t.Fatalf("corrupt output leaked raw content %q: %q %q", tc.canary, out, errOut)
				}
				logsExtraNoSecretOrPath(t, "corrupt output", out+errOut, e.root, p.LogsDir)
				code, hout, herr := e.run("logs", "show")
				logsAppRequireHumanError(t, code, hout, herr, 1, "logs.corrupt")
				if tc.canary != "" && strings.Contains(hout+herr, tc.canary) {
					t.Fatalf("human corrupt output leaked raw content %q: %q %q", tc.canary, hout, herr)
				}
				logsAssertUnchanged(t, "corrupt "+tc.name, before, logsStrictSnapshot(t, e.root))
			})
		}
	})

	t.Run("deterministic order canonical rotation and audit basenames", func(t *testing.T) {
		t.Run("operational rotation before active and audit", func(t *testing.T) {
			e := newTestEnv(t)
			p := logsAppSetupLayout(t, e)
			logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
			logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.999"), []byte("CANARY-ROT999\n"), 0o600)
			logsTestWrite(t, p.AuditLog, []byte("CANARY-AUDIT\n"), 0o600)
			before := logsStrictSnapshot(t, e.root)
			code, out, errOut := logsExtraRunJSON(t, e, "logs", "show")
			_, details := logsAppRequireError(t, code, out, errOut, 1, "logs.corrupt", "logs.show")
			if details["stream"] != "operational" || details["file"] != "pscku.log.999" ||
				details["line"] != float64(1) || details["reason"] != "invalid_json" {
				t.Fatalf("rotation order details = %v", details)
			}
			logsExtraNoSecretOrPath(t, "rotation corrupt", out+errOut, e.root, "CANARY-ROT999", "CANARY-AUDIT")
			logsAssertUnchanged(t, "rotation corrupt", before, logsStrictSnapshot(t, e.root))
		})
		t.Run("audit stream after valid operational", func(t *testing.T) {
			e := newTestEnv(t)
			p := logsAppSetupLayout(t, e)
			logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
			logsTestWrite(t, p.AuditLog, []byte(logsValidApprovalChanged(1)+"CANARY-AUDIT-SECRET\n"), 0o600)
			before := logsStrictSnapshot(t, e.root)
			code, out, errOut := logsExtraRunJSON(t, e, "logs", "show")
			_, details := logsAppRequireError(t, code, out, errOut, 1, "logs.corrupt", "logs.show")
			if details["stream"] != "audit" || details["file"] != "pscku-audit.log" ||
				details["line"] != float64(2) || details["reason"] != "invalid_json" {
				t.Fatalf("audit corrupt details = %v", details)
			}
			wantJSON := logsExtraFailureJSON(t, logsExtraCmd("logs.show"), "logs.corrupt",
				"pscku log records are corrupt or logs exceed a fixed limit",
				map[string]any{"file": "pscku-audit.log", "line": 2, "operation": "logs.show", "reason": "invalid_json", "stream": "audit"})
			if out != wantJSON {
				t.Fatalf("audit corrupt JSON = %q want %q", out, wantJSON)
			}
			logsExtraNoSecretOrPath(t, "audit corrupt", out+errOut, e.root, "CANARY-AUDIT-SECRET")
			logsAssertUnchanged(t, "audit corrupt", before, logsStrictSnapshot(t, e.root))
		})
	})

	t.Run("show read error and status readdir error map io.error without leaks", func(t *testing.T) {
		t.Run("show read", func(t *testing.T) {
			e := newTestEnv(t)
			p := logsAppSetupLayout(t, e)
			logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
			base := cache.DefaultFSOps()
			base.Read = func(int, []byte) (int, error) {
				return 0, errors.New("read-secret-cause /home/private/path")
			}
			e.deps.LogLimits = logmanage.Limits{FSOps: &base}
			before := logsStrictSnapshot(t, e.root)
			code, out, errOut := logsExtraRunJSON(t, e, "logs", "show")
			_, details := logsAppRequireError(t, code, out, errOut, 1, "io.error", "logs.show")
			if len(details) != 1 || details["operation"] != "logs.show" {
				t.Fatalf("show read error details = %v", details)
			}
			want := logsExtraFailureJSON(t, logsExtraCmd("logs.show"), "io.error",
				"pscku logs operation failed", map[string]any{"operation": "logs.show"})
			if out != want {
				t.Fatalf("show read error JSON = %q want %q", out, want)
			}
			logsExtraNoSecretOrPath(t, "show read error", out+errOut, e.root, "read-secret-cause", "/home/private/path")
			logsAssertUnchanged(t, "show read error", before, logsStrictSnapshot(t, e.root))
		})
		t.Run("status readdirent", func(t *testing.T) {
			e := newTestEnv(t)
			logsAppSetupLayout(t, e)
			ops := cache.DefaultFSOps()
			ops.ReadDirent = func(int, []byte) (int, error) {
				return 0, errors.New("dirent-secret-cause /home/private/dir")
			}
			e.deps.LogLimits = logmanage.Limits{FSOps: &ops}
			before := logsStrictSnapshot(t, e.root)
			code, out, errOut := logsExtraRunJSON(t, e, "logs", "status")
			_, details := logsAppRequireError(t, code, out, errOut, 1, "io.error", "logs.status")
			if len(details) != 1 || details["operation"] != "logs.status" {
				t.Fatalf("status readdir error details = %v", details)
			}
			want := logsExtraFailureJSON(t, logsExtraCmd("logs.status"), "io.error",
				"pscku logs operation failed", map[string]any{"operation": "logs.status"})
			if out != want {
				t.Fatalf("status readdir error JSON = %q want %q", out, want)
			}
			logsExtraNoSecretOrPath(t, "status readdir error", out+errOut, e.root, "dirent-secret-cause", "/home/private/dir")
			logsAssertUnchanged(t, "status readdir error", before, logsStrictSnapshot(t, e.root))
		})
	})

	t.Run("state unavailable for every subcommand and no stdin on real purge", func(t *testing.T) {
		for _, argv := range [][]string{
			{"logs", "status"},
			{"logs", "show"},
			{"logs", "purge", "--dry-run"},
			{"logs", "purge"},
		} {
			argv := argv
			t.Run(strings.Join(argv, "_"), func(t *testing.T) {
				e := newTestEnv(t)
				e.deps.LookupEnv = func(string) (string, bool) { return "", false }
				reader := &countingReader{}
				e.deps.Stdin = reader
				if argv[1] == "purge" && len(argv) == 2 {
					e.enableTTY()
				}
				op := "logs." + argv[1]
				before := logsStrictSnapshot(t, e.root)
				code, out, errOut := e.run(append([]string{"--json"}, argv...)...)
				_, details := logsAppRequireError(t, code, out, errOut, 3, "environment.state_unavailable", op)
				if len(details) != 2 || details["operation"] != op || details["reason"] != "logs_unavailable" {
					t.Fatalf("state unavailable details = %v", details)
				}
				want := logsExtraFailureJSON(t, logsExtraCmd(op), "environment.state_unavailable",
					"pscku logs directory is unavailable",
					map[string]any{"operation": op, "reason": "logs_unavailable"})
				if out != want {
					t.Fatalf("state unavailable JSON = %q want %q", out, want)
				}
				if reader.reads != 0 {
					t.Fatalf("state unavailable read stdin %d times", reader.reads)
				}
				if strings.Contains(errOut, "pscku logs purge plan") || strings.Contains(errOut, "[y/N]") {
					t.Fatalf("state unavailable emitted preview/prompt: %q", errOut)
				}
				logsExtraNoSecretOrPath(t, "state unavailable", out+errOut, e.root)
				logsAssertUnchanged(t, "state unavailable", before, logsStrictSnapshot(t, e.root))
			})
		}
	})

	t.Run("unsafe layout real purge refuses before prompt and stdin", func(t *testing.T) {
		cases := []struct {
			name       string
			setup      func(t *testing.T, e *testEnv)
			wantReason string
		}{
			{
				name: "logs dir symlink",
				setup: func(t *testing.T, e *testEnv) {
					p := logsTestPaths(t, e)
					logsTestMkdir(t, p.StateBase, 0o700)
					logsTestMkdir(t, p.StateRoot, 0o700)
					logsTestMkdir(t, filepath.Join(e.root, "real-logs"), 0o700)
					if err := os.Symlink(filepath.Join(e.root, "real-logs"), p.LogsDir); err != nil {
						t.Fatal(err)
					}
					logsTestWrite(t, filepath.Join(e.root, "real-logs", "pscku.log"), []byte("CANARY-REAL-LOG\n"), 0o600)
				},
				wantReason: "logs_dir_unsafe",
			},
			{
				name: "entry wrong mode",
				setup: func(t *testing.T, e *testEnv) {
					p := logsAppSetupLayout(t, e)
					logsTestWrite(t, p.LogFile, []byte("CANARY-MODE-LOG\n"), 0o600)
					if err := os.Chmod(p.LogFile, 0o644); err != nil {
						t.Fatal(err)
					}
				},
				wantReason: "entry_unsafe",
			},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				tc.setup(t, e)
				reader := &countingReader{}
				e.deps.Stdin = reader
				e.enableTTY()
				before := logsStrictSnapshot(t, e.root)
				code, out, errOut := logsExtraRunJSON(t, e, "logs", "purge")
				_, details := logsAppRequireError(t, code, out, errOut, 3, "environment.permission", "logs.purge")
				if len(details) != 2 || details["operation"] != "logs.purge" || details["reason"] != tc.wantReason {
					t.Fatalf("unsafe purge details = %v", details)
				}
				want := logsExtraFailureJSON(t, logsExtraCmd("logs.purge"), "environment.permission",
					"pscku logs path is unsafe or inaccessible",
					map[string]any{"operation": "logs.purge", "reason": tc.wantReason})
				if out != want {
					t.Fatalf("unsafe purge JSON = %q want %q", out, want)
				}
				if reader.reads != 0 {
					t.Fatalf("unsafe purge read stdin %d times", reader.reads)
				}
				if strings.Contains(errOut, "pscku logs purge plan") || strings.Contains(errOut, "[y/N]") {
					t.Fatalf("unsafe purge emitted preview/prompt: %q", errOut)
				}
				logsExtraNoSecretOrPath(t, "unsafe purge", out+errOut, e.root, "CANARY-REAL-LOG", "CANARY-MODE-LOG")
				logsAssertUnchanged(t, "unsafe purge", before, logsStrictSnapshot(t, e.root))
			})
		}
	})
}

func TestLogsExtraMapLogsErrorCanonicalAndWrapped(t *testing.T) {
	if !errs.IsCanonicalCode(errs.CodeLogsCorrupt) {
		t.Fatalf("logs.corrupt is not canonical")
	}
	if exit := errs.ExitForCode(errs.CodeLogsCorrupt); exit != 1 {
		t.Fatalf("logs.corrupt exit = %d want 1", exit)
	}
	if fail := mapLogsError(nil); fail != nil {
		t.Fatalf("mapLogsError(nil) = %v", fail)
	}
	if fail := mapLogsError(errors.New("plain raw-secret /home/private")); fail != nil {
		t.Fatalf("mapLogsError(plain error) = %v", fail)
	}
	wrapped := fmt.Errorf("outer raw cause /home/private: %w", &logmanage.Error{
		Code: errs.CodeLogsCorrupt, Operation: "logs.show", Stream: "audit",
		File: "pscku-audit.log", Line: 7, Reason: "blank_line",
		Err: errors.New("inner-secret-cause"),
	})
	fail := mapLogsError(wrapped)
	if fail == nil {
		t.Fatal("mapLogsError wrapped typed error = nil")
	}
	if fail.err.Code != "logs.corrupt" || fail.exit != 1 {
		t.Fatalf("wrapped mapped code/exit = %s/%d", fail.err.Code, fail.exit)
	}
	wantMsg := "pscku log records are corrupt or logs exceed a fixed limit"
	wantHint := "inspect pscku logs; corrupt records are never rewritten and can be removed with pscku logs purge"
	if fail.err.Message != wantMsg || fail.err.Hint != wantHint {
		t.Fatalf("wrapped mapped message/hint = %q / %q", fail.err.Message, fail.err.Hint)
	}
	details := fail.err.Details
	if len(details) != 5 || details["operation"] != "logs.show" || details["stream"] != "audit" ||
		details["file"] != "pscku-audit.log" || details["line"] != 7 || details["reason"] != "blank_line" {
		t.Fatalf("wrapped mapped details = %v", details)
	}
	for _, forbidden := range []string{"raw-secret", "/home/private", "inner-secret-cause", "outer"} {
		if strings.Contains(fail.err.Message+fail.err.Hint+fmt.Sprint(details), forbidden) {
			t.Fatalf("mapped failure leaked %q: %+v", forbidden, fail.err)
		}
	}
}

// --- euid-0, usage/order, config isolation, operands and help/version -------

func TestLogsExtraRootGateAndUsagePrecedence(t *testing.T) {
	t.Run("euid0 executed logs refuse before env lstat stdin and operands", func(t *testing.T) {
		cases := []struct {
			argv []string
			cmd  string
		}{
			{[]string{"--color", "always", "logs", "status", "extra"}, "logs.status"},
			{[]string{"logs", "show", "extra"}, "logs.show"},
			{[]string{"logs", "purge", "extra"}, "logs.purge"},
			{[]string{"logs", "purge", "--dry-run", "extra"}, "logs.purge"},
		}
		for _, tc := range cases {
			t.Run(strings.Join(tc.argv, "_"), func(t *testing.T) {
				e := newTestEnv(t)
				e.euid = 0
				p := logsAppSetupLayout(t, e)
				logsTestWrite(t, p.LogFile, []byte("root-must-not-read-CANARY\n"), 0o600)
				badConfig := filepath.Join(e.root, "bad-config.json")
				logsTestWrite(t, badConfig, []byte(`{"schema":"pscku.config.v1","secret":"config-secret"`), 0o600)
				e.env["PSCKU_CONFIG"] = badConfig
				e.env["PSCKU_PROFILE"] = "missing"
				e.env["PSCKU_OFFLINE"] = "invalid"
				e.enableTTY()
				reader := &countingReader{}
				e.deps.Stdin = reader
				lookupCalls, lstatCalls, traceCalls, loggerCalls := 0, 0, 0, 0
				e.deps.LookupEnv = func(string) (string, bool) {
					lookupCalls++
					return "", false
				}
				e.deps.Lstat = func(string) (os.FileInfo, error) {
					lstatCalls++
					return nil, errors.New("unexpected lstat")
				}
				e.deps.LogLimits = logmanage.Limits{FSOps: &cache.FSOps{Trace: func(cache.FSCall) { traceCalls++ }}}
				e.deps.NewLogger = func(cfg logging.Config) (*logging.Logger, error) {
					loggerCalls++
					return nil, errors.New("unexpected logger")
				}
				before := logsStrictSnapshot(t, e.root)
				code, out, errOut := e.run(append([]string{"--json"}, tc.argv...)...)
				_, details := logsAppRequireError(t, code, out, errOut, 5, "policy.root_execution_denied", tc.cmd)
				if len(details) != 1 || details["command"] != tc.cmd {
					t.Fatalf("root details = %v", details)
				}
				want := logsExtraFailureJSON(t, logsExtraCmd(tc.cmd), "policy.root_execution_denied",
					"refusing to run pscku logs operations as root", map[string]any{"command": tc.cmd})
				if out != want {
					t.Fatalf("root JSON = %q want %q", out, want)
				}
				if lookupCalls != 0 || lstatCalls != 0 || traceCalls != 0 || loggerCalls != 0 || reader.reads != 0 {
					t.Fatalf("root gate touched env/fs/stdin/logger: lookup=%d lstat=%d trace=%d logger=%d stdin=%d",
						lookupCalls, lstatCalls, traceCalls, loggerCalls, reader.reads)
				}
				logsExtraNoSecretOrPath(t, "root refusal", out+errOut, e.root, "CANARY", "config-secret")
				logsAssertUnchanged(t, "root refusal", before, logsStrictSnapshot(t, e.root))
			})
		}
	})

	t.Run("usage errors precede euid0 gate without environment or fs access", func(t *testing.T) {
		cases := []struct {
			argv          []string
			wantCode      string
			wantCmd       *string
			wantOpt       string
			wantDetailCmd string
		}{
			{[]string{"logs"}, "usage.missing_argument", logsExtraCmd("logs"), "", "logs"},
			{[]string{"logs", "status", "--offline"}, "usage.unsupported_flag", logsExtraCmd("logs.status"), "--offline", ""},
			{[]string{"logs", "status", "--offline", "extra"}, "usage.unsupported_flag", logsExtraCmd("logs.status"), "--offline", ""},
			{[]string{"logs", "prune"}, "usage.unknown_command", nil, "", "logs.prune"},
			{[]string{"logs.status"}, "usage.unknown_command", nil, "", "logs.status"},
			{[]string{"logs", "status", "--json=true"}, "usage.invalid_argument", logsExtraCmd("logs.status"), "--json", ""},
			{[]string{"logs", "purge", "--yes"}, "usage.unsupported_flag", logsExtraCmd("logs.purge"), "--yes", ""},
			{[]string{"logs", "status", "--dry-run"}, "usage.unsupported_flag", logsExtraCmd("logs.status"), "--dry-run", ""},
			{[]string{"logs", "status", "--config", "/tmp/secret-config"}, "usage.unsupported_flag", logsExtraCmd("logs.status"), "--config", ""},
			{[]string{"logs", "status", "--profile", "foo"}, "usage.unsupported_flag", logsExtraCmd("logs.status"), "--profile", ""},
			{[]string{"logs", "purge", "--kind", "pacman-repo"}, "usage.unsupported_flag", logsExtraCmd("logs.purge"), "--kind", ""},
		}
		for _, tc := range cases {
			t.Run(strings.Join(tc.argv, "_"), func(t *testing.T) {
				e := newTestEnv(t)
				e.euid = 0
				logsAppSetupLayout(t, e)
				reader := &countingReader{}
				e.deps.Stdin = reader
				lookupCalls, lstatCalls := 0, 0
				e.deps.LookupEnv = func(string) (string, bool) {
					lookupCalls++
					return "", false
				}
				e.deps.Lstat = func(string) (os.FileInfo, error) {
					lstatCalls++
					return nil, errors.New("unexpected lstat")
				}
				before := logsStrictSnapshot(t, e.root)
				code, env, out, errOut := logsAppRunJSON(t, e, tc.argv...)
				if code != 2 {
					t.Fatalf("usage exit=%d want 2 out=%q err=%q", code, out, errOut)
				}
				errObj, ok := env["error"].(map[string]any)
				if !ok || errObj["code"] != tc.wantCode {
					t.Fatalf("usage error = %v want %s", env["error"], tc.wantCode)
				}
				if tc.wantCmd == nil {
					if env["command"] != nil {
						t.Fatalf("usage command = %v want null", env["command"])
					}
				} else {
					if env["command"] != *tc.wantCmd {
						t.Fatalf("usage command = %v want %s", env["command"], *tc.wantCmd)
					}
				}
				details, ok := errObj["details"].(map[string]any)
				if !ok {
					t.Fatalf("usage details missing: %v", errObj)
				}
				if tc.wantOpt != "" && details["option"] != tc.wantOpt {
					t.Fatalf("usage option = %v want %s", details["option"], tc.wantOpt)
				}
				if tc.wantDetailCmd != "" && details["command"] != tc.wantDetailCmd {
					t.Fatalf("usage details command = %v want %s", details["command"], tc.wantDetailCmd)
				}
				if tc.wantCode == "usage.missing_argument" {
					if details["command"] != "logs" || details["argument_index"] != float64(3) {
						t.Fatalf("missing subcommand details = %v", details)
					}
				}
				if lookupCalls != 0 || lstatCalls != 0 || reader.reads != 0 {
					t.Fatalf("usage error touched env/fs/stdin: lookup=%d lstat=%d stdin=%d", lookupCalls, lstatCalls, reader.reads)
				}
				logsExtraNoSecretOrPath(t, "usage error", out+errOut, e.root, "/tmp/secret-config")
				logsAssertUnchanged(t, "usage error", before, logsStrictSnapshot(t, e.root))
			})
		}
	})
}

func TestLogsExtraConfigIsolationSiblingsAndRejectedFlags(t *testing.T) {
	t.Run("PSCKU env ignored for read-only and real purge siblings untouched", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		opData := logsValidCommandStart(1)
		auditData := logsValidApprovalChanged(1)
		logsTestWrite(t, p.LogFile, []byte(opData), 0o600)
		logsTestWrite(t, p.AuditLog, []byte(auditData), 0o600)
		_ = logsExtraSiblingSentinel(t, p, e)
		badConfig := filepath.Join(e.root, "bad-config.json")
		logsTestWrite(t, badConfig, []byte(`{"schema":"pscku.config.v1","secret":"config-secret"`), 0o600)
		e.env["PSCKU_CONFIG"] = badConfig
		e.env["PSCKU_PROFILE"] = "invalid profile!"
		e.env["PSCKU_OFFLINE"] = "not-a-bool"

		seen := map[string]int{}
		baseLookup := e.deps.LookupEnv
		e.deps.LookupEnv = func(key string) (string, bool) {
			seen[key]++
			return baseLookup(key)
		}
		secrets := []string{e.root, p.LogsDir, "config-secret", "sibling-state-secret", "sibling-audit-secret", "sibling-approval-secret", "sibling-registry-secret", "sibling-cache-secret"}
		before := logsStrictSnapshot(t, e.root)

		for _, argv := range [][]string{
			{"logs", "status"},
			{"logs", "show"},
			{"logs", "purge", "--dry-run"},
		} {
			code, _, out, errOut := logsAppRunJSON(t, e, argv...)
			logsAppRequireSuccess(t, code, out, errOut, "logs."+argv[1])
			if errOut != "" {
				t.Fatalf("%v stderr = %q", argv, errOut)
			}
			logsExtraNoSecretOrPath(t, strings.Join(argv, " "), out+errOut, secrets...)
		}
		for _, forbidden := range []string{"PSCKU_CONFIG", "PSCKU_PROFILE", "PSCKU_OFFLINE"} {
			if seen[forbidden] != 0 {
				t.Fatalf("read-only logs read %s %d times", forbidden, seen[forbidden])
			}
		}
		for key := range seen {
			switch key {
			case "HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "NO_COLOR", "TERM":
			default:
				t.Fatalf("unexpected environment lookup %q", key)
			}
		}
		logsAssertUnchanged(t, "read-only config isolation", before, logsStrictSnapshot(t, e.root))

		// Real purge with the same invalid config/profile/offline env must succeed
		// and leave all sibling state/config/cache content untouched.
		roots := []string{p.StateV1Dir, filepath.Join(e.root, "config"), filepath.Join(e.root, "cache"), badConfig}
		beforeSiblings := make([]map[string]string, len(roots))
		for i, root := range roots {
			beforeSiblings[i] = logsStrictSnapshot(t, root)
		}
		e.enableTTY()
		e.deps.Stdin = strings.NewReader("yes\n")
		code, out, errOut := logsExtraRunJSON(t, e, "logs", "purge")
		logsAppRequireSuccess(t, code, out, errOut, "logs.purge")
		for i, root := range roots {
			logsAssertUnchanged(t, "real purge sibling "+root, beforeSiblings[i], logsStrictSnapshot(t, root))
		}
		for _, forbidden := range []string{"PSCKU_CONFIG", "PSCKU_PROFILE", "PSCKU_OFFLINE"} {
			if seen[forbidden] != 0 {
				t.Fatalf("real purge read %s %d times", forbidden, seen[forbidden])
			}
		}
		logsExtraNoSecretOrPath(t, "real purge isolation", out+errOut, secrets...)
		for _, gone := range []string{p.LogFile, p.AuditLog} {
			if _, err := os.Lstat(gone); !os.IsNotExist(err) {
				t.Fatalf("real purge left %s: %v", gone, err)
			}
		}
	})

	t.Run("rejected flags config profile offline and conflicts never touch env/fs/stdin", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
		reader := &countingReader{}
		e.deps.Stdin = reader
		lookupCalls, lstatCalls := 0, 0
		baseLookup := e.deps.LookupEnv
		e.deps.LookupEnv = func(key string) (string, bool) {
			lookupCalls++
			return baseLookup(key)
		}
		e.deps.Lstat = func(path string) (os.FileInfo, error) {
			lstatCalls++
			return os.Lstat(path)
		}
		before := logsStrictSnapshot(t, e.root)
		planDigest := "sha256:" + strings.Repeat("a", 64)
		cases := []struct {
			argv []string
			cmd  string
			opt  string
		}{
			{[]string{"logs", "status", "--config", "/tmp/secret-config"}, "logs.status", "--config"},
			{[]string{"logs", "status", "--no-config"}, "logs.status", "--no-config"},
			{[]string{"logs", "status", "--profile", "foo"}, "logs.status", "--profile"},
			{[]string{"logs", "status", "--offline"}, "logs.status", "--offline"},
			{[]string{"logs", "status", "--yes"}, "logs.status", "--yes"},
			{[]string{"logs", "status", "--dry-run"}, "logs.status", "--dry-run"},
			{[]string{"logs", "status", "--root", "/tmp/alt-root"}, "logs.status", "--root"},
			{[]string{"logs", "status", "--source", "aur"}, "logs.status", "--source"},
			{[]string{"logs", "status", "--plan-digest", planDigest}, "logs.status", "--plan-digest"},
			{[]string{"logs", "status", "--kind", "pacman-repo"}, "logs.status", "--kind"},
			{[]string{"logs", "status", "--commit", strings.Repeat("a", 40)}, "logs.status", "--commit"},
			{[]string{"logs", "status", "--allow-network"}, "logs.status", "--allow-network"},
			{[]string{"logs", "status", "--checkpoint"}, "logs.status", "--checkpoint"},
			{[]string{"logs", "status", "--quarantine"}, "logs.status", "--quarantine"},
			{[]string{"logs", "status", "--release-pins"}, "logs.status", "--release-pins"},
			{[]string{"logs", "status", "--cache-maintenance"}, "logs.status", "--cache-maintenance"},
			{[]string{"logs", "status", "--acknowledge-operation", "op-1", "--resolution", "no-change-verified"}, "logs.status", "--acknowledge-operation"},
			{[]string{"logs", "status", "--fingerprint", strings.Repeat("a", 40)}, "logs.status", "--fingerprint"},
			{[]string{"logs", "status", "--allowed-origin", "https://example.invalid"}, "logs.status", "--allowed-origin"},
			{[]string{"logs", "status", "--key-file", "/tmp/secret-key"}, "logs.status", "--key-file"},
			{[]string{"logs", "show", "--config", "/tmp/secret-config"}, "logs.show", "--config"},
			{[]string{"logs", "show", "--no-config"}, "logs.show", "--no-config"},
			{[]string{"logs", "show", "--profile", "foo"}, "logs.show", "--profile"},
			{[]string{"logs", "show", "--offline"}, "logs.show", "--offline"},
			{[]string{"logs", "show", "--yes"}, "logs.show", "--yes"},
			{[]string{"logs", "show", "--dry-run"}, "logs.show", "--dry-run"},
			{[]string{"logs", "purge", "--config", "/tmp/secret-config"}, "logs.purge", "--config"},
			{[]string{"logs", "purge", "--profile", "foo"}, "logs.purge", "--profile"},
			{[]string{"logs", "purge", "--offline"}, "logs.purge", "--offline"},
			{[]string{"logs", "purge", "--yes"}, "logs.purge", "--yes"},
			{[]string{"logs", "purge", "--root", "/tmp/alt-root"}, "logs.purge", "--root"},
			{[]string{"logs", "purge", "--source", "aur"}, "logs.purge", "--source"},
		}
		for _, tc := range cases {
			t.Run(strings.Join(tc.argv, "_"), func(t *testing.T) {
				lookupBefore, lstatBefore, readsBefore := lookupCalls, lstatCalls, reader.reads
				code, env, out, errOut := logsAppRunJSON(t, e, tc.argv...)
				if code != 2 {
					t.Fatalf("rejected %v exit=%d want 2 out=%q err=%q", tc.argv, code, out, errOut)
				}
				errObj, ok := env["error"].(map[string]any)
				if !ok || errObj["code"] != "usage.unsupported_flag" {
					t.Fatalf("rejected %v error = %v", tc.argv, env["error"])
				}
				if env["command"] != tc.cmd {
					t.Fatalf("rejected %v command = %v want %s", tc.argv, env["command"], tc.cmd)
				}
				details := errObj["details"].(map[string]any)
				if details["command"] != tc.cmd || details["option"] != tc.opt {
					t.Fatalf("rejected %v details = %v want command=%s option=%s", tc.argv, details, tc.cmd, tc.opt)
				}
				if lookupCalls != lookupBefore || lstatCalls != lstatBefore || reader.reads != readsBefore {
					t.Fatalf("rejected %v touched env/fs/stdin", tc.argv)
				}
				logsExtraNoSecretOrPath(t, "rejected flags", out+errOut, e.root, "/tmp/secret-config", "/tmp/secret-key")
			})
		}
		// Cross-option conflicts and repeated options also fail before any access.
		for _, tc := range []struct {
			args    []string
			wantOpt string
		}{
			{[]string{"--json", "logs", "status", "--quiet", "--verbose"}, "--quiet"},
			{[]string{"--json", "logs", "status", "--no-color", "--color", "always"}, "--no-color"},
			{[]string{"--json", "logs", "status", "--json"}, "--json"},
		} {
			lookupBefore, lstatBefore := lookupCalls, lstatCalls
			code, out, errOut := e.run(tc.args...)
			if code != 2 {
				t.Fatalf("conflict %v exit=%d want 2 out=%q err=%q", tc.args, code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			errObj := env["error"].(map[string]any)
			if errObj["code"] != "usage.conflict" || env["command"] != "logs.status" {
				t.Fatalf("conflict %v env=%v", tc.args, env)
			}
			if lookupCalls != lookupBefore || lstatCalls != lstatBefore || reader.reads != 0 {
				t.Fatalf("conflict %v touched env/fs/stdin", tc.args)
			}
			_ = tc.wantOpt
		}
		logsAssertUnchanged(t, "rejected flags and conflicts", before, logsStrictSnapshot(t, e.root))
	})
}

func TestLogsExtraOperandRejectionHelpAndVersion(t *testing.T) {
	t.Run("operand rejection precedes environment path and stdin", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
		reader := &countingReader{}
		e.deps.Stdin = reader
		lookupCalls, lstatCalls := 0, 0
		baseLookup := e.deps.LookupEnv
		e.deps.LookupEnv = func(key string) (string, bool) {
			lookupCalls++
			return baseLookup(key)
		}
		e.deps.Lstat = func(path string) (os.FileInfo, error) {
			lstatCalls++
			return os.Lstat(path)
		}
		before := logsStrictSnapshot(t, e.root)
		cases := []struct {
			argv []string
			cmd  string
		}{
			{[]string{"logs", "status", "CANARY-OPERAND"}, "logs.status"},
			{[]string{"logs", "show", "CANARY-OPERAND"}, "logs.show"},
			{[]string{"logs", "purge", "CANARY-OPERAND"}, "logs.purge"},
			{[]string{"logs", "show", "--", "CANARY-OPERAND"}, "logs.show"},
			{[]string{"logs", "purge", "--", "--json", "CANARY-OPERAND"}, "logs.purge"},
			{[]string{"logs", "purge", "--dry-run", "CANARY-OPERAND"}, "logs.purge"},
			{[]string{"logs", "status", "--no-input", "CANARY-OPERAND"}, "logs.status"},
		}
		for _, tc := range cases {
			t.Run(strings.Join(tc.argv, "_"), func(t *testing.T) {
				lookupBefore, lstatBefore, readsBefore := lookupCalls, lstatCalls, reader.reads
				code, out, errOut := logsExtraRunJSON(t, e, tc.argv...)
				_, details := logsAppRequireError(t, code, out, errOut, 2, "usage.invalid_argument", tc.cmd)
				if len(details) != 1 || details["command"] != tc.cmd {
					t.Fatalf("operand details = %v want command %s", details, tc.cmd)
				}
				if lookupCalls != lookupBefore || lstatCalls != lstatBefore || reader.reads != readsBefore {
					t.Fatalf("operand rejection touched env/fs/stdin: lookup=%d lstat=%d reads=%d",
						lookupCalls-lookupBefore, lstatCalls-lstatBefore, reader.reads-readsBefore)
				}
				logsExtraNoSecretOrPath(t, "operand rejection", out+errOut, e.root, "CANARY-OPERAND")
				logsAssertUnchanged(t, "operand rejection", before, logsStrictSnapshot(t, e.root))
			})
		}
	})

	t.Run("missing unknown dotted and wrong help command errors", func(t *testing.T) {
		e := newTestEnv(t)
		logsAppSetupLayout(t, e)
		lookupCalls, lstatCalls := 0, 0
		e.deps.LookupEnv = func(string) (string, bool) {
			lookupCalls++
			return "", false
		}
		e.deps.Lstat = func(string) (os.FileInfo, error) {
			lstatCalls++
			return nil, errors.New("unexpected lstat")
		}
		before := logsStrictSnapshot(t, e.root)
		cases := []struct {
			argv       []string
			wantCode   string
			wantCmd    any
			detailKey  string
			detailWant string
		}{
			{[]string{"--json", "logs"}, "usage.missing_argument", "logs", "command", "logs"},
			{[]string{"--json", "logs", "prune"}, "usage.unknown_command", nil, "command", "logs.prune"},
			{[]string{"--json", "logs", "bogus", "--help"}, "usage.unknown_command", nil, "command", "logs.bogus"},
			{[]string{"--json", "logs.status"}, "usage.unknown_command", nil, "command", "logs.status"},
			{[]string{"--json", "logs", "status", "--bogus"}, "usage.unknown_flag", "logs.status", "option", "--bogus"},
			{[]string{"--json", "version", "--bogus"}, "usage.unknown_flag", "version", "option", "--bogus"},
			{[]string{"--json", "help", "logs.show", "--bogus"}, "usage.unknown_flag", "help", "option", "--bogus"},
			{[]string{"--json", "--version", "--bogus"}, "usage.unknown_flag", nil, "option", "--bogus"},
		}
		for _, tc := range cases {
			code, out, errOut := e.run(tc.argv...)
			if code != 2 {
				t.Fatalf("%v exit=%d want 2 out=%q err=%q", tc.argv, code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if env["ok"] != false || env["command"] != tc.wantCmd {
				t.Fatalf("%v env command/ok = %v/%v want %v", tc.argv, env["command"], env["ok"], tc.wantCmd)
			}
			errObj := env["error"].(map[string]any)
			if errObj["code"] != tc.wantCode {
				t.Fatalf("%v code = %v want %s", tc.argv, errObj["code"], tc.wantCode)
			}
			details := errObj["details"].(map[string]any)
			if details[tc.detailKey] != tc.detailWant {
				t.Fatalf("%v details[%s] = %v want %s (all=%v)", tc.argv, tc.detailKey, details[tc.detailKey], tc.detailWant, details)
			}
			if tc.wantCode == "usage.missing_argument" && details["argument_index"] != float64(3) {
				t.Fatalf("%v missing argument index = %v", tc.argv, details)
			}
		}
		if lookupCalls != 0 || lstatCalls != 0 {
			t.Fatalf("parse/usage errors touched env/fs: lookup=%d lstat=%d", lookupCalls, lstatCalls)
		}
		logsAssertUnchanged(t, "missing unknown usage errors", before, logsStrictSnapshot(t, e.root))
	})

	t.Run("help topics version and root short-circuit without env or fs", func(t *testing.T) {
		e := newTestEnv(t)
		e.euid = 0
		p := logsAppSetupLayout(t, e)
		logsTestWrite(t, p.LogFile, []byte("CANARY-HELP-LOG\n"), 0o600)
		reader := &countingReader{}
		e.deps.Stdin = reader
		lookupCalls, lstatCalls := 0, 0
		e.deps.LookupEnv = func(string) (string, bool) {
			lookupCalls++
			return "", false
		}
		e.deps.Lstat = func(string) (os.FileInfo, error) {
			lstatCalls++
			return nil, errors.New("unexpected lstat")
		}
		before := logsStrictSnapshot(t, e.root)
		helpCases := []struct {
			argv     []string
			topic    string
			contains []string
			absent   []string
		}{
			{[]string{"help", "logs"}, "logs", []string{
				"Usage:\n  pscku logs <status|show|purge> [options] [--] [operands...]",
				"status     Show log layout", "show       Validate", "purge      Preview",
			}, []string{"--dry-run", "--yes"}},
			{[]string{"logs", "--help"}, "logs", []string{"pscku logs <status|show|purge>"}, []string{"--dry-run", "--yes"}},
			{[]string{"logs", "-h"}, "logs", []string{"pscku logs <status|show|purge>"}, []string{"--dry-run", "--yes"}},
			{[]string{"help", "logs.status"}, "logs.status", []string{
				"pscku logs status [options]", "Read-only command.",
			}, []string{"--dry-run", "--yes"}},
			{[]string{"logs", "status", "--help"}, "logs.status", []string{"pscku logs status [options]"}, []string{"--dry-run"}},
			{[]string{"help", "logs.show"}, "logs.show", []string{"pscku logs show [options]", "Read-only command."}, []string{"--dry-run"}},
			{[]string{"logs", "show", "-h"}, "logs.show", []string{"pscku logs show [options]"}, []string{"--dry-run"}},
			{[]string{"help", "logs.purge"}, "logs.purge", []string{
				"pscku logs purge [--dry-run] [options]", "--dry-run",
				"Interactive confirmation defaults to No",
			}, []string{"--yes"}},
			{[]string{"logs", "purge", "--help", "--bogus"}, "logs.purge", []string{"pscku logs purge [--dry-run] [options]"}, []string{"--yes"}},
			{[]string{"logs", "purge", "-h"}, "logs.purge", []string{"pscku logs purge [--dry-run] [options]"}, []string{"--yes"}},
		}
		for _, tc := range helpCases {
			code, out, errOut := e.run(append([]string{"--json"}, tc.argv...)...)
			if code != 0 || errOut != "" {
				t.Fatalf("help %v exit=%d err=%q", tc.argv, code, errOut)
			}
			env := decodeEnvelope(t, out)
			if env["ok"] != true || env["command"] != "help" {
				t.Fatalf("help %v envelope = %v", tc.argv, env)
			}
			data := env["data"].(map[string]any)
			if data["topic"] != tc.topic {
				t.Fatalf("help %v topic = %v want %s", tc.argv, data["topic"], tc.topic)
			}
			text, _ := data["text"].(string)
			if text == "" {
				t.Fatalf("help %v empty text", tc.argv)
			}
			for _, frag := range tc.contains {
				if !strings.Contains(text, frag) {
					t.Fatalf("help %v text missing %q:\n%s", tc.argv, frag, text)
				}
			}
			for _, frag := range tc.absent {
				if strings.Contains(text, frag) {
					t.Fatalf("help %v text unexpectedly contains %q", tc.argv, frag)
				}
			}
			logsExtraNoSecretOrPath(t, "help "+strings.Join(tc.argv, " "), out+errOut, e.root, "CANARY-HELP-LOG")
		}
		for _, argv := range [][]string{
			{"logs", "status", "--version"},
			{"--version"},
		} {
			code, out, errOut := e.run(append([]string{"--json"}, argv...)...)
			if code != 0 || errOut != "" {
				t.Fatalf("version %v exit=%d err=%q", argv, code, errOut)
			}
			env := decodeEnvelope(t, out)
			if env["ok"] != true || env["command"] != "version" {
				t.Fatalf("version %v envelope = %v", argv, env)
			}
			logsExtraNoSecretOrPath(t, "version "+strings.Join(argv, " "), out+errOut, e.root, "CANARY-HELP-LOG")
		}
		if lookupCalls != 0 || lstatCalls != 0 || reader.reads != 0 {
			t.Fatalf("help/version touched env/fs/stdin: lookup=%d lstat=%d reads=%d", lookupCalls, lstatCalls, reader.reads)
		}
		logsAssertUnchanged(t, "help/version", before, logsStrictSnapshot(t, e.root))
	})
}

// --- real purge edge outcomes, faults, locking, cancellation, concurrency ---

func TestLogsExtraRealPurgePlanChangedAndEdgeOutcomes(t *testing.T) {
	t.Run("new recognized leaf during prompt plan_changed zero unlink", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		opData := logsValidCommandStart(1)
		logsTestWrite(t, p.LogFile, []byte(opData), 0o600)
		e.enableTTY()
		unlinks := 0
		e.deps.LogLimits = logmanage.Limits{FSOps: &cache.FSOps{Trace: func(c cache.FSCall) {
			if c.Op == "unlinkat" {
				unlinks++
			}
		}}}
		newPath := filepath.Join(p.LogsDir, "pscku.log.3")
		var mutationErr error
		e.deps.Stdin = &logsExtraMutateReader{
			mutate: func() {
				mutationErr = os.WriteFile(newPath, []byte("CANARY-NEW-LEAF\n"), 0o600)
			},
			data: "yes\n",
		}
		code, out, errOut := logsExtraRunJSON(t, e, "logs", "purge")
		_, details := logsAppRequireError(t, code, out, errOut, 5, "cancelled", "logs.purge")
		if mutationErr != nil {
			t.Fatalf("mutation failed: %v", mutationErr)
		}
		if len(details) != 2 || details["operation"] != "logs.purge" || details["reason"] != "plan_changed" {
			t.Fatalf("plan_changed details = %v", details)
		}
		wantJSON := logsExtraFailureJSON(t, logsExtraCmd("logs.purge"), "cancelled", "pscku logs operation was cancelled",
			map[string]any{"operation": "logs.purge", "reason": "plan_changed"})
		if out != wantJSON {
			t.Fatalf("plan_changed JSON = %q want %q", out, wantJSON)
		}
		if unlinks != 0 {
			t.Fatalf("plan_changed issued %d unlinks", unlinks)
		}
		preview := fmt.Sprintf("pscku logs purge plan (exists=true):\n"+
			"operational_files: 1\noperational_bytes: %d\naudit_files: 0\naudit_bytes: 0\n"+
			"total_files: 1\ntotal_bytes: %d\nunknown_entries_preserved: 0\n", len(opData), len(opData))
		prompt := fmt.Sprintf("Purge pscku logs (operational_files=1, operational_bytes=%d, audit_files=0, audit_bytes=0)? [y/N] ", len(opData))
		wantErr := preview + prompt + "pscku: error: pscku logs operation was cancelled [cancelled]\nhint: rerun pscku logs purge or pscku logs show after the cancel or logs change\n"
		if errOut != wantErr {
			t.Fatalf("plan_changed stderr = %q want %q", errOut, wantErr)
		}
		if data, err := os.ReadFile(p.LogFile); err != nil || string(data) != opData {
			t.Fatalf("planned leaf changed: %q err=%v", data, err)
		}
		if data, err := os.ReadFile(newPath); err != nil || string(data) != "CANARY-NEW-LEAF\n" {
			t.Fatalf("new leaf changed: %q err=%v", data, err)
		}
		for _, lock := range []string{"pscku.log.lock", "pscku-audit.log.lock"} {
			info, err := os.Lstat(filepath.Join(p.LogsDir, lock))
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("created lock %s = %v err=%v", lock, info, err)
			}
		}
		logsExtraNoSecretOrPath(t, "plan_changed new leaf", out+errOut, e.root, "CANARY-NEW-LEAF")
	})

	t.Run("content digest drift during prompt plan_changed zero unlink", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		opData := logsValidCommandStart(1)
		logsTestWrite(t, p.LogFile, []byte(opData), 0o600)
		logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.lock"), nil, 0o600)
		logsTestWrite(t, filepath.Join(p.LogsDir, "pscku-audit.log.lock"), nil, 0o600)
		e.enableTTY()
		unlinks := 0
		e.deps.LogLimits = logmanage.Limits{FSOps: &cache.FSOps{Trace: func(c cache.FSCall) {
			if c.Op == "unlinkat" {
				unlinks++
			}
		}}}
		var mutationErr error
		e.deps.Stdin = &logsExtraMutateReader{
			mutate: func() {
				mutationErr = os.WriteFile(p.LogFile, []byte(strings.Repeat("Z", len(opData))), 0o600)
			},
			data: "y\n",
		}
		code, out, errOut := logsExtraRunJSON(t, e, "logs", "purge")
		if mutationErr != nil {
			t.Fatalf("mutation failed: %v", mutationErr)
		}
		_, details := logsAppRequireError(t, code, out, errOut, 5, "cancelled", "logs.purge")
		if len(details) != 2 || details["operation"] != "logs.purge" || details["reason"] != "plan_changed" {
			t.Fatalf("digest drift details = %v", details)
		}
		if unlinks != 0 {
			t.Fatalf("digest drift issued %d unlinks", unlinks)
		}
		// Only the file content changed (by the test reader); no unlink/removal occurred.
		if info, err := os.Lstat(p.LogFile); err != nil || info.Size() != int64(len(opData)) {
			t.Fatalf("drifted leaf removed or resized: %v err=%v", info, err)
		}
		if data, err := os.ReadFile(p.LogFile); err != nil || len(data) != len(opData) || data[0] != 'Z' {
			t.Fatalf("drifted leaf content unexpected: len=%d err=%v", len(data), err)
		}
		logsExtraNoSecretOrPath(t, "digest drift output", out+errOut, e.root, p.LogsDir)
	})

	t.Run("absent directory appears during prompt plan_changed", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsTestPaths(t, e)
		e.enableTTY()
		unlinks := 0
		e.deps.LogLimits = logmanage.Limits{FSOps: &cache.FSOps{Trace: func(c cache.FSCall) {
			if c.Op == "unlinkat" {
				unlinks++
			}
		}}}
		var mutationErr error
		e.deps.Stdin = &logsExtraMutateReader{
			mutate: func() {
				mutationErr = os.MkdirAll(p.LogsDir, 0o700)
				if mutationErr == nil {
					mutationErr = os.Chmod(p.LogsDir, 0o700)
				}
			},
			data: "yes\n",
		}
		code, out, errOut := logsExtraRunJSON(t, e, "logs", "purge")
		if mutationErr != nil {
			t.Fatalf("mutation failed: %v", mutationErr)
		}
		_, details := logsAppRequireError(t, code, out, errOut, 5, "cancelled", "logs.purge")
		if len(details) != 2 || details["operation"] != "logs.purge" || details["reason"] != "plan_changed" {
			t.Fatalf("absent appear details = %v", details)
		}
		if unlinks != 0 {
			t.Fatalf("absent appear issued %d unlinks", unlinks)
		}
		entries, err := os.ReadDir(p.LogsDir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("absent appear created entries: %v err=%v", entries, err)
		}
		if !strings.Contains(errOut, "pscku logs purge plan (exists=false):") {
			t.Fatalf("absent appear missing exists=false preview: %q", errOut)
		}
	})

	t.Run("present directory vanishes during prompt succeeds exists false zero counts", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		opData := logsValidCommandStart(1)
		logsTestWrite(t, p.LogFile, []byte(opData), 0o600)
		e.enableTTY()
		var mutationErr error
		e.deps.Stdin = &logsExtraMutateReader{
			mutate: func() { mutationErr = os.RemoveAll(p.LogsDir) },
			data:   "yes\n",
		}
		code, out, errOut := logsExtraRunJSON(t, e, "logs", "purge")
		if mutationErr != nil {
			t.Fatalf("mutation failed: %v", mutationErr)
		}
		zeroSummary := map[string]any{
			"operational_files": 0, "operational_bytes": int64(0),
			"audit_files": 0, "audit_bytes": int64(0),
			"total_files": 0, "total_bytes": int64(0),
			"vanished_files": 0, "vanished_bytes": int64(0),
			"unknown_entries_preserved": 0, "locks_created": 0,
		}
		expected := map[string]any{"dry_run": false, "exists": false, "summary": zeroSummary}
		logsAppRequireSuccess(t, code, out, errOut, "logs.purge")
		if want := logsExtraSuccessJSON(t, "logs.purge", expected); out != want {
			t.Fatalf("vanished dir JSON = %q want %q", out, want)
		}
		preview := fmt.Sprintf("pscku logs purge plan (exists=true):\n"+
			"operational_files: 1\noperational_bytes: %d\naudit_files: 0\naudit_bytes: 0\n"+
			"total_files: 1\ntotal_bytes: %d\nunknown_entries_preserved: 0\n", len(opData), len(opData))
		prompt := fmt.Sprintf("Purge pscku logs (operational_files=1, operational_bytes=%d, audit_files=0, audit_bytes=0)? [y/N] ", len(opData))
		if errOut != preview+prompt {
			t.Fatalf("vanished dir stderr = %q want %q", errOut, preview+prompt)
		}
		if _, err := os.Lstat(p.LogsDir); !os.IsNotExist(err) {
			t.Fatalf("logs dir unexpectedly recreated: %v", err)
		}
	})

	t.Run("vanished leaf and layout-valid corrupt content succeed", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		opData := []byte("corrupt-data-1\n")
		auditData := []byte("not-json-CANARY\n")
		logsTestWrite(t, p.LogFile, opData, 0o600)
		logsTestWrite(t, p.AuditLog, auditData, 0o600)
		logsTestWrite(t, filepath.Join(p.LogsDir, "keep.txt"), []byte("keep"), 0o600)
		logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.lock"), nil, 0o600)
		logsTestWrite(t, filepath.Join(p.LogsDir, "pscku-audit.log.lock"), nil, 0o600)
		e.enableTTY()
		var mutationErr error
		e.deps.Stdin = &logsExtraMutateReader{
			mutate: func() { mutationErr = os.Remove(p.LogFile) },
			data:   "yes\n",
		}
		code, out, errOut := logsExtraRunJSON(t, e, "logs", "purge")
		if mutationErr != nil {
			t.Fatalf("mutation failed: %v", mutationErr)
		}
		logsAppRequireSuccess(t, code, out, errOut, "logs.purge")
		expected := map[string]any{
			"dry_run": false, "exists": true,
			"summary": map[string]any{
				"operational_files": 0, "operational_bytes": int64(0),
				"audit_files": 1, "audit_bytes": int64(len(auditData)),
				"total_files": 1, "total_bytes": int64(len(auditData)),
				"vanished_files": 1, "vanished_bytes": int64(len(opData)),
				"unknown_entries_preserved": 1, "locks_created": 0,
			},
		}
		if want := logsExtraSuccessJSON(t, "logs.purge", expected); out != want {
			t.Fatalf("vanished leaf JSON = %q want %q", out, want)
		}
		preview := fmt.Sprintf("pscku logs purge plan (exists=true):\n"+
			"operational_files: 1\noperational_bytes: %d\naudit_files: 1\naudit_bytes: %d\n"+
			"total_files: 2\ntotal_bytes: %d\nunknown_entries_preserved: 1\n",
			len(opData), len(auditData), len(opData)+len(auditData))
		prompt := fmt.Sprintf("Purge pscku logs (operational_files=1, operational_bytes=%d, audit_files=1, audit_bytes=%d)? [y/N] ",
			len(opData), len(auditData))
		if errOut != preview+prompt {
			t.Fatalf("vanished leaf stderr = %q want %q", errOut, preview+prompt)
		}
		if _, err := os.Lstat(p.AuditLog); !os.IsNotExist(err) {
			t.Fatalf("audit leaf not removed: %v", err)
		}
		if data, err := os.ReadFile(filepath.Join(p.LogsDir, "keep.txt")); err != nil || string(data) != "keep" {
			t.Fatalf("unknown entry changed: %q err=%v", data, err)
		}
		for _, lock := range []string{"pscku.log.lock", "pscku-audit.log.lock"} {
			info, err := os.Lstat(filepath.Join(p.LogsDir, lock))
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("lock %s = %v err=%v", lock, info, err)
			}
		}
		logsExtraNoSecretOrPath(t, "vanished leaf output", out+errOut, e.root, "CANARY", p.LogsDir)
	})

	t.Run("human decline exact error zero write", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		opData := logsValidCommandStart(1)
		logsTestWrite(t, p.LogFile, []byte(opData), 0o600)
		e.enableTTY()
		e.deps.Stdin = strings.NewReader("n\n")
		before := logsStrictSnapshot(t, e.root)
		code, out, errOut := e.run("logs", "purge")
		if code != 5 || out != "" {
			t.Fatalf("decline human exit=%d out=%q err=%q", code, out, errOut)
		}
		preview := fmt.Sprintf("pscku logs purge plan (exists=true):\n"+
			"operational_files: 1\noperational_bytes: %d\naudit_files: 0\naudit_bytes: 0\n"+
			"total_files: 1\ntotal_bytes: %d\nunknown_entries_preserved: 0\n", len(opData), len(opData))
		prompt := fmt.Sprintf("Purge pscku logs (operational_files=1, operational_bytes=%d, audit_files=0, audit_bytes=0)? [y/N] ", len(opData))
		wantErr := preview + prompt + "pscku: error: logs purge was cancelled [cancelled]\nhint: rerun pscku logs purge and confirm explicitly with y or yes\n"
		if errOut != wantErr {
			t.Fatalf("decline stderr = %q want %q", errOut, wantErr)
		}
		logsAssertUnchanged(t, "decline human", before, logsStrictSnapshot(t, e.root))
		logsExtraNoSecretOrPath(t, "decline output", out+errOut, e.root, p.LogsDir, opData)
	})

	t.Run("strict input whitespace and control map cancelled", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			input      string
			wantReason string
		}{
			{"leading_space_yes", " yes\n", "invalid_input"},
			{"trailing_space_yes", "yes \n", "invalid_input"},
			{"space_decline", " n \n", "invalid_input"},
			{"yes_uppercase_no_newline", "YES", "eof"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				p := logsAppSetupLayout(t, e)
				opData := logsValidCommandStart(1)
				logsTestWrite(t, p.LogFile, []byte(opData), 0o600)
				e.enableTTY()
				e.deps.Stdin = strings.NewReader(tc.input)
				before := logsStrictSnapshot(t, e.root)
				code, out, errOut := logsExtraRunJSON(t, e, "logs", "purge")
				_, details := logsAppRequireError(t, code, out, errOut, 5, "cancelled", "logs.purge")
				if len(details) != 2 || details["operation"] != "logs.purge" || details["reason"] != tc.wantReason {
					t.Fatalf("input outcome details = %v want %s", details, tc.wantReason)
				}
				want := logsExtraFailureJSON(t, logsExtraCmd("logs.purge"), "cancelled", "logs purge was cancelled",
					map[string]any{"operation": "logs.purge", "reason": tc.wantReason})
				if out != want {
					t.Fatalf("input outcome JSON = %q want %q", out, want)
				}
				logsAssertUnchanged(t, "input outcome "+tc.name, before, logsStrictSnapshot(t, e.root))
				logsExtraNoSecretOrPath(t, "input outcome", out+errOut, e.root, p.LogsDir, opData)
			})
		}
	})

	t.Run("ASCII case-insensitive confirmation acceptance", func(t *testing.T) {
		for _, input := range []string{"y\n", "Y\n", "yes\n", "YES\n", "YeS\n", "y\r\n"} {
			t.Run(strings.TrimSpace(strings.ReplaceAll(input, "\n", "NL")), func(t *testing.T) {
				e := newTestEnv(t)
				p := logsAppSetupLayout(t, e)
				opData := logsValidCommandStart(1)
				logsTestWrite(t, p.LogFile, []byte(opData), 0o600)
				e.enableTTY()
				e.deps.Stdin = strings.NewReader(input)
				code, out, errOut := logsExtraRunJSON(t, e, "logs", "purge")
				data := map[string]any{
					"dry_run": false, "exists": true,
					"summary": map[string]any{
						"operational_files": 1, "operational_bytes": int64(len(opData)),
						"audit_files": 0, "audit_bytes": int64(0),
						"total_files": 1, "total_bytes": int64(len(opData)),
						"vanished_files": 0, "vanished_bytes": int64(0),
						"unknown_entries_preserved": 0, "locks_created": 2,
					},
				}
				logsAppRequireSuccess(t, code, out, errOut, "logs.purge")
				if want := logsExtraSuccessJSON(t, "logs.purge", data); out != want {
					t.Fatalf("accept %q JSON = %q want %q", input, out, want)
				}
				if _, err := os.Lstat(p.LogFile); !os.IsNotExist(err) {
					t.Fatalf("accept %q left leaf: %v", input, err)
				}
			})
		}
	})
}

func TestLogsExtraRealPurgeFaultsLockingAndCancellation(t *testing.T) {
	threeLeafPreviewPrompt := func() (string, string) {
		preview := "pscku logs purge plan (exists=true):\n" +
			"operational_files: 2\noperational_bytes: 35\n" +
			"audit_files: 1\naudit_bytes: 11\n" +
			"total_files: 3\ntotal_bytes: 46\nunknown_entries_preserved: 0\n"
		prompt := "Purge pscku logs (operational_files=2, operational_bytes=35, audit_files=1, audit_bytes=11)? [y/N] "
		return preview, prompt
	}

	t.Run("preview write prompt write and prompt read I/O failures map io.error zero write", func(t *testing.T) {
		setup := func(t *testing.T) (*testEnv, paths.Paths) {
			e := newTestEnv(t)
			p := logsAppSetupLayout(t, e)
			logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
			e.enableTTY()
			return e, p
		}
		t.Run("preview write failure", func(t *testing.T) {
			e, p := setup(t)
			before := logsStrictSnapshot(t, e.root)
			reader := &countingReader{}
			e.deps.Stdin = reader
			e.deps.Stderr = &logsFailWriter{failAfter: 0}
			code, out, errOut := logsExtraRunJSON(t, e, "logs", "purge")
			_, details := logsAppRequireError(t, code, out, errOut, 1, "io.error", "logs.purge")
			if len(details) != 1 || details["operation"] != "logs.purge" {
				t.Fatalf("preview write failure details = %v", details)
			}
			want := logsExtraFailureJSON(t, logsExtraCmd("logs.purge"), "io.error",
				"pscku logs operation failed", map[string]any{"operation": "logs.purge"})
			if out != want {
				t.Fatalf("preview write failure JSON = %q want %q", out, want)
			}
			if reader.reads != 0 {
				t.Fatalf("preview write failure read stdin %d times", reader.reads)
			}
			logsAssertUnchanged(t, "preview write failure", before, logsStrictSnapshot(t, e.root))
			logsExtraNoSecretOrPath(t, "preview write failure", out+errOut, e.root, p.LogsDir)
		})
		t.Run("prompt write failure", func(t *testing.T) {
			e, p := setup(t)
			before := logsStrictSnapshot(t, e.root)
			reader := &countingReader{}
			e.deps.Stdin = reader
			w := &logsFailWriter{failAfter: 1}
			e.deps.Stderr = w
			code, out, errOut := logsExtraRunJSON(t, e, "logs", "purge")
			_, details := logsAppRequireError(t, code, out, errOut, 1, "io.error", "logs.purge")
			if len(details) != 1 || details["operation"] != "logs.purge" {
				t.Fatalf("prompt write failure details = %v", details)
			}
			if reader.reads != 0 {
				t.Fatalf("prompt write failure read stdin %d times", reader.reads)
			}
			if !strings.HasPrefix(w.buf.String(), "pscku logs purge plan (exists=true):") || strings.Contains(w.buf.String(), "write-secret-cause") {
				t.Fatalf("prompt write failure writer buffer = %q", w.buf.String())
			}
			logsAssertUnchanged(t, "prompt write failure", before, logsStrictSnapshot(t, e.root))
			logsExtraNoSecretOrPath(t, "prompt write failure", out+errOut, e.root, p.LogsDir)
		})
		t.Run("prompt read failure", func(t *testing.T) {
			e, p := setup(t)
			before := logsStrictSnapshot(t, e.root)
			reader := &logsErrReader{err: errors.New("prompt-read-secret /home/private/path")}
			e.deps.Stdin = reader
			code, out, errOut := logsExtraRunJSON(t, e, "logs", "purge")
			_, details := logsAppRequireError(t, code, out, errOut, 1, "io.error", "logs.purge")
			if len(details) != 1 || details["operation"] != "logs.purge" {
				t.Fatalf("prompt read failure details = %v", details)
			}
			want := logsExtraFailureJSON(t, logsExtraCmd("logs.purge"), "io.error",
				"pscku logs operation failed", map[string]any{"operation": "logs.purge"})
			if out != want {
				t.Fatalf("prompt read failure JSON = %q want %q", out, want)
			}
			if reader.reads == 0 {
				t.Fatal("prompt read failure reader was not read")
			}
			logsExtraNoSecretOrPath(t, "prompt read failure", out+errOut, e.root, "prompt-read-secret", "/home/private/path", p.LogsDir)
			logsAssertUnchanged(t, "prompt read failure", before, logsStrictSnapshot(t, e.root))
		})
	})

	t.Run("consent gate precedes unsafe layout and preview", func(t *testing.T) {
		cases := []struct {
			name       string
			stdinTTY   bool
			stderrTTY  bool
			noInput    bool
			wantReason string
		}{
			{"stderr not tty", true, false, false, "stderr_not_tty"},
			{"no input on tty", true, true, true, "no_input"},
			{"stdin not tty", false, true, false, "stdin_not_tty"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				p := logsTestPaths(t, e)
				logsTestMkdir(t, p.StateBase, 0o700)
				logsTestMkdir(t, p.StateRoot, 0o700)
				logsTestMkdir(t, filepath.Join(e.root, "real-logs"), 0o700)
				if err := os.Symlink(filepath.Join(e.root, "real-logs"), p.LogsDir); err != nil {
					t.Fatal(err)
				}
				logsTestWrite(t, filepath.Join(e.root, "real-logs", "pscku.log"), []byte("CANARY-CONSENT\n"), 0o600)
				e.deps.TTY = tty.TTYState{Stdin: tc.stdinTTY, Stdout: true, Stderr: tc.stderrTTY}
				reader := &countingReader{}
				e.deps.Stdin = reader
				args := []string{"--json", "logs", "purge"}
				if tc.noInput {
					args = append(args, "--no-input")
				}
				before := logsStrictSnapshot(t, e.root)
				code, out, errOut := e.run(args...)
				_, details := logsAppRequireError(t, code, out, errOut, 5, "consent.required", "logs.purge")
				if len(details) != 2 || details["operation"] != "logs.purge" || details["reason"] != tc.wantReason {
					t.Fatalf("consent details = %v want %s", details, tc.wantReason)
				}
				want := logsExtraFailureJSON(t, logsExtraCmd("logs.purge"), "consent.required",
					"interactive confirmation on a TTY is required for logs purge",
					map[string]any{"operation": "logs.purge", "reason": tc.wantReason})
				if out != want {
					t.Fatalf("consent JSON = %q want %q", out, want)
				}
				if reader.reads != 0 {
					t.Fatalf("consent gate read stdin %d times", reader.reads)
				}
				if strings.Contains(errOut, "pscku logs purge plan") || strings.Contains(errOut, "[y/N]") {
					t.Fatalf("consent gate emitted preview/prompt: %q", errOut)
				}
				logsExtraNoSecretOrPath(t, "consent gate", out+errOut, e.root, "CANARY-CONSENT")
				logsAssertUnchanged(t, "consent gate", before, logsStrictSnapshot(t, e.root))
			})
		}
	})

	t.Run("unlink failure after first removal stops further unlinks JSON", func(t *testing.T) {
		e := newTestEnv(t)
		logsExtraSetupThreeLeaves(t, e)
		p := logsTestPaths(t, e)
		e.enableTTY()
		e.deps.Stdin = strings.NewReader("yes\n")
		attempts := 0
		base := cache.DefaultFSOps()
		origUnlink := base.UnlinkAt
		base.UnlinkAt = func(dirfd int, name string, flags int) error {
			attempts++
			if attempts == 2 {
				return errors.New("unlink-secret-cause /home/private/path")
			}
			return origUnlink(dirfd, name, flags)
		}
		e.deps.LogLimits = logmanage.Limits{FSOps: &base}
		code, out, errOut := logsExtraRunJSON(t, e, "logs", "purge")
		_, details := logsAppRequireError(t, code, out, errOut, 1, "io.error", "logs.purge")
		if len(details) != 1 || details["operation"] != "logs.purge" {
			t.Fatalf("unlink failure details = %v", details)
		}
		want := logsExtraFailureJSON(t, logsExtraCmd("logs.purge"), "io.error",
			"pscku logs operation failed", map[string]any{"operation": "logs.purge"})
		if out != want {
			t.Fatalf("unlink failure JSON = %q want %q", out, want)
		}
		preview, prompt := threeLeafPreviewPrompt()
		wantErr := preview + prompt + "pscku: error: pscku logs operation failed [io.error]\nhint: check logs filesystem availability and retry\n"
		if errOut != wantErr {
			t.Fatalf("unlink failure stderr = %q want %q", errOut, wantErr)
		}
		if attempts != 2 {
			t.Fatalf("unlink attempts = %d want 2 (stops after failure)", attempts)
		}
		if _, err := os.Lstat(filepath.Join(p.LogsDir, "pscku.log.2")); !os.IsNotExist(err) {
			t.Fatalf("first leaf .2 should be removed: %v", err)
		}
		for _, remain := range []string{filepath.Join(p.LogsDir, "pscku.log.1"), p.AuditLog} {
			if _, err := os.Lstat(remain); err != nil {
				t.Fatalf("%s should remain after partial failure: %v", remain, err)
			}
		}
		for _, lock := range []string{"pscku.log.lock", "pscku-audit.log.lock"} {
			info, err := os.Lstat(filepath.Join(p.LogsDir, lock))
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("lock %s = %v err=%v", lock, info, err)
			}
		}
		if strings.Contains(out+errOut, "Logs purge (dry_run=false") {
			t.Fatalf("partial failure reported success output: %q %q", out, errOut)
		}
		logsExtraNoSecretOrPath(t, "unlink failure", out+errOut, e.root, "unlink-secret-cause", "/home/private/path", p.LogsDir)
	})

	t.Run("fsync failure after first removal stops further unlinks human", func(t *testing.T) {
		e := newTestEnv(t)
		logsExtraSetupThreeLeaves(t, e)
		p := logsTestPaths(t, e)
		e.enableTTY()
		e.deps.Stdin = strings.NewReader("yes\n")
		unlinks, fsyncs := 0, 0
		base := cache.DefaultFSOps()
		origUnlink := base.UnlinkAt
		origFsync := base.FsyncDir
		base.UnlinkAt = func(dirfd int, name string, flags int) error {
			unlinks++
			return origUnlink(dirfd, name, flags)
		}
		base.FsyncDir = func(fd int) error {
			fsyncs++
			if fsyncs == 1 {
				return errors.New("fsync-secret-cause /home/private")
			}
			return origFsync(fd)
		}
		e.deps.LogLimits = logmanage.Limits{FSOps: &base}
		code, out, errOut := e.run("logs", "purge")
		if code != 1 || out != "" {
			t.Fatalf("fsync failure exit=%d out=%q err=%q", code, out, errOut)
		}
		preview, prompt := threeLeafPreviewPrompt()
		wantErr := preview + prompt + "pscku: error: pscku logs operation failed [io.error]\nhint: check logs filesystem availability and retry\n"
		if errOut != wantErr {
			t.Fatalf("fsync failure stderr = %q want %q", errOut, wantErr)
		}
		if unlinks != 1 || fsyncs != 1 {
			t.Fatalf("unlink/fsync calls = %d/%d want 1/1", unlinks, fsyncs)
		}
		if _, err := os.Lstat(filepath.Join(p.LogsDir, "pscku.log.2")); !os.IsNotExist(err) {
			t.Fatalf("first leaf .2 should be removed: %v", err)
		}
		for _, remain := range []string{filepath.Join(p.LogsDir, "pscku.log.1"), p.AuditLog} {
			if _, err := os.Lstat(remain); err != nil {
				t.Fatalf("%s should remain after fsync failure: %v", remain, err)
			}
		}
		logsExtraNoSecretOrPath(t, "fsync failure", out+errOut, e.root, "fsync-secret-cause", "/home/private", p.LogsDir)
	})

	t.Run("lock busy aggregate deadline exact details and zero unlink", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		opData := logsValidCommandStart(1)
		logsTestWrite(t, p.LogFile, []byte(opData), 0o600)
		logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.lock"), nil, 0o600)
		logsTestWrite(t, filepath.Join(p.LogsDir, "pscku-audit.log.lock"), nil, 0o600)
		lockFile, err := os.OpenFile(filepath.Join(p.LogsDir, "pscku.log.lock"), os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			_ = lockFile.Close()
			t.Fatal(err)
		}
		defer func() {
			_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
			_ = lockFile.Close()
		}()
		e.enableTTY()
		e.deps.Stdin = strings.NewReader("yes\n")
		e.deps.LogLimits = logmanage.Limits{LockWait: 20 * time.Millisecond}
		code, out, errOut := logsExtraRunJSON(t, e, "logs", "purge")
		_, details := logsAppRequireError(t, code, out, errOut, 3, "environment.lock_busy", "logs.purge")
		if len(details) != 3 || details["operation"] != "logs.purge" ||
			details["reason"] != "lock_busy" || details["wait_ms"] != float64(20) {
			t.Fatalf("lock_busy details = %v", details)
		}
		want := logsExtraFailureJSON(t, logsExtraCmd("logs.purge"), "environment.lock_busy",
			"pscku logs lock is busy",
			map[string]any{"operation": "logs.purge", "reason": "lock_busy", "wait_ms": 20})
		if out != want {
			t.Fatalf("lock_busy JSON = %q want %q", out, want)
		}
		preview := fmt.Sprintf("pscku logs purge plan (exists=true):\n"+
			"operational_files: 1\noperational_bytes: %d\naudit_files: 0\naudit_bytes: 0\n"+
			"total_files: 1\ntotal_bytes: %d\nunknown_entries_preserved: 0\n", len(opData), len(opData))
		prompt := fmt.Sprintf("Purge pscku logs (operational_files=1, operational_bytes=%d, audit_files=0, audit_bytes=0)? [y/N] ", len(opData))
		wantErr := preview + prompt + "pscku: error: pscku logs lock is busy [environment.lock_busy]\nhint: wait for the concurrent pscku log operation to finish and retry\n"
		if errOut != wantErr {
			t.Fatalf("lock_busy stderr = %q want %q", errOut, wantErr)
		}
		if data, err := os.ReadFile(p.LogFile); err != nil || string(data) != opData {
			t.Fatalf("lock_busy touched leaf: %q err=%v", data, err)
		}
		for _, lock := range []string{"pscku.log.lock", "pscku-audit.log.lock"} {
			info, err := os.Lstat(filepath.Join(p.LogsDir, lock))
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("lock %s = %v err=%v", lock, info, err)
			}
		}
		logsExtraNoSecretOrPath(t, "lock_busy", out+errOut, e.root, p.LogsDir)
	})

	t.Run("context cancellation status exact zero write", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		opData := logsValidCommandStart(1)
		logsTestWrite(t, p.LogFile, []byte(opData), 0o600)
		before := logsStrictSnapshot(t, e.root)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		e.stdout.Reset()
		e.stderr.Reset()
		code := New(e.deps).Run(ctx, []string{"--json", "logs", "status"})
		out, errOut := e.stdout.String(), e.stderr.String()
		_, details := logsAppRequireError(t, code, out, errOut, 5, "cancelled", "logs.status")
		if len(details) != 2 || details["operation"] != "logs.status" || details["reason"] != "context_cancelled" {
			t.Fatalf("status cancel details = %v", details)
		}
		want := logsExtraFailureJSON(t, logsExtraCmd("logs.status"), "cancelled",
			"pscku logs operation was cancelled",
			map[string]any{"operation": "logs.status", "reason": "context_cancelled"})
		if out != want {
			t.Fatalf("status cancel JSON = %q want %q", out, want)
		}
		wantErr := "pscku: error: pscku logs operation was cancelled [cancelled]\nhint: rerun pscku logs purge or pscku logs show after the cancel or logs change\n"
		if errOut != wantErr {
			t.Fatalf("status cancel stderr = %q want %q", errOut, wantErr)
		}
		logsAssertUnchanged(t, "status cancel", before, logsStrictSnapshot(t, e.root))
	})

	t.Run("context cancellation mid-unlink stops remaining and is never success", func(t *testing.T) {
		e := newTestEnv(t)
		logsExtraSetupThreeLeaves(t, e)
		p := logsTestPaths(t, e)
		e.enableTTY()
		e.deps.Stdin = strings.NewReader("yes\n")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		unlinks := 0
		base := cache.DefaultFSOps()
		origUnlink := base.UnlinkAt
		base.UnlinkAt = func(dirfd int, name string, flags int) error {
			err := origUnlink(dirfd, name, flags)
			if err == nil {
				unlinks++
				if unlinks == 1 {
					cancel()
				}
			}
			return err
		}
		e.deps.LogLimits = logmanage.Limits{FSOps: &base}
		e.stdout.Reset()
		e.stderr.Reset()
		code := New(e.deps).Run(ctx, []string{"--json", "logs", "purge"})
		out, errOut := e.stdout.String(), e.stderr.String()
		_, details := logsAppRequireError(t, code, out, errOut, 5, "cancelled", "logs.purge")
		if len(details) != 2 || details["operation"] != "logs.purge" || details["reason"] != "context_cancelled" {
			t.Fatalf("mid-unlink cancel details = %v", details)
		}
		want := logsExtraFailureJSON(t, logsExtraCmd("logs.purge"), "cancelled",
			"pscku logs operation was cancelled",
			map[string]any{"operation": "logs.purge", "reason": "context_cancelled"})
		if out != want {
			t.Fatalf("mid-unlink cancel JSON = %q want %q", out, want)
		}
		preview, prompt := threeLeafPreviewPrompt()
		wantErr := preview + prompt + "pscku: error: pscku logs operation was cancelled [cancelled]\nhint: rerun pscku logs purge or pscku logs show after the cancel or logs change\n"
		if errOut != wantErr {
			t.Fatalf("mid-unlink cancel stderr = %q want %q", errOut, wantErr)
		}
		if unlinks != 1 {
			t.Fatalf("mid-unlink cancel unlinks = %d want 1", unlinks)
		}
		if _, err := os.Lstat(filepath.Join(p.LogsDir, "pscku.log.2")); !os.IsNotExist(err) {
			t.Fatalf("first leaf .2 should be removed before cancel: %v", err)
		}
		for _, remain := range []string{filepath.Join(p.LogsDir, "pscku.log.1"), p.AuditLog} {
			if _, err := os.Lstat(remain); err != nil {
				t.Fatalf("%s should remain after mid-unlink cancel: %v", remain, err)
			}
		}
		for _, lock := range []string{"pscku.log.lock", "pscku-audit.log.lock"} {
			info, err := os.Lstat(filepath.Join(p.LogsDir, lock))
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("lock %s = %v err=%v", lock, info, err)
			}
		}
		logsExtraNoSecretOrPath(t, "mid-unlink cancel", out+errOut, e.root, p.LogsDir)
	})
}

func TestLogsExtraConcurrentReadOnlyAndHeldLocks(t *testing.T) {
	t.Run("concurrent status show and purge dry-run are race-safe and zero write", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		opData := logsValidCommandStart(1)
		auditData := logsValidApprovalChanged(1)
		logsTestWrite(t, p.LogFile, []byte(opData), 0o600)
		logsTestWrite(t, p.AuditLog, []byte(auditData), 0o600)
		logsTestWrite(t, filepath.Join(p.LogsDir, "keep.txt"), []byte("unknown"), 0o600)
		before := logsStrictSnapshot(t, e.root)

		type job struct {
			argv    []string
			json    bool
			wantCmd string
		}
		jobs := []job{
			{[]string{"--json", "logs", "status"}, true, "logs.status"},
			{[]string{"--json", "logs", "show"}, true, "logs.show"},
			{[]string{"--json", "logs", "purge", "--dry-run"}, true, "logs.purge"},
			{[]string{"logs", "status"}, false, ""},
			{[]string{"logs", "show"}, false, ""},
			{[]string{"logs", "purge", "--dry-run"}, false, ""},
		}
		type result struct {
			idx    int
			job    job
			code   int
			out    string
			errOut string
		}
		const workers = 12
		start := make(chan struct{})
		results := make(chan result, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			i := i
			j := jobs[i%len(jobs)]
			wg.Add(1)
			go func() {
				defer wg.Done()
				var outBuf, errBuf strings.Builder
				deps := e.deps
				deps.Stdout = &outBuf
				deps.Stderr = &errBuf
				deps.Stdin = strings.NewReader("")
				<-start
				code := New(deps).Run(context.Background(), j.argv)
				results <- result{idx: i, job: j, code: code, out: outBuf.String(), errOut: errBuf.String()}
			}()
		}
		close(start)
		wg.Wait()
		close(results)
		for r := range results {
			if r.code != 0 || r.errOut != "" {
				t.Fatalf("worker %d %v exit=%d out=%q err=%q", r.idx, r.job.argv, r.code, r.out, r.errOut)
			}
			if r.job.json {
				env := decodeEnvelope(t, r.out)
				if env["ok"] != true || env["command"] != r.job.wantCmd {
					t.Fatalf("worker %d JSON envelope = %v", r.idx, env)
				}
			} else if r.out == "" || strings.HasPrefix(strings.TrimSpace(r.out), "{") {
				t.Fatalf("worker %d human output unexpected: %q", r.idx, r.out)
			}
			logsExtraNoSecretOrPath(t, "concurrent output", r.out+r.errOut, e.root, p.LogsDir)
		}
		logsAssertUnchanged(t, "concurrent read-only", before, logsStrictSnapshot(t, e.root))
	})

	t.Run("held operational lock does not block status show or dry-run", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		opData := logsValidCommandStart(1)
		logsTestWrite(t, p.LogFile, []byte(opData), 0o600)
		logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.lock"), nil, 0o600)
		lockFile, err := os.OpenFile(filepath.Join(p.LogsDir, "pscku.log.lock"), os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			_ = lockFile.Close()
			t.Fatal(err)
		}
		defer func() {
			_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
			_ = lockFile.Close()
		}()
		before := logsStrictSnapshot(t, e.root)
		for _, tc := range []struct {
			argv []string
			cmd  string
		}{
			{[]string{"logs", "status"}, "logs.status"},
			{[]string{"logs", "show"}, "logs.show"},
			{[]string{"logs", "purge", "--dry-run"}, "logs.purge"},
		} {
			code, out, errOut := logsExtraRunJSON(t, e, tc.argv...)
			logsAppRequireSuccess(t, code, out, errOut, tc.cmd)
			if errOut != "" {
				t.Fatalf("%v stderr = %q", tc.argv, errOut)
			}
		}
		logsAssertUnchanged(t, "held lock read-only", before, logsStrictSnapshot(t, e.root))
	})
}
