package app

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"pscku/internal/cache"
	"pscku/internal/logging"
	"pscku/internal/logmanage"
)

func logsAssertPermissionError(t *testing.T, e *testEnv, argv []string, wantOp, wantReason string) {
	t.Helper()
	before := logsStrictSnapshot(t, e.root)
	code, out, errOut := e.run(append([]string{"--json"}, argv...)...)
	_, details := logsAppRequireError(t, code, out, errOut, 3, "environment.permission", wantOp)
	if len(details) != 2 || details["operation"] != wantOp || details["reason"] != wantReason {
		t.Fatalf("permission details for %v = %v want %s/%s", argv, details, wantOp, wantReason)
	}
	if strings.Contains(out+errOut, e.root) || strings.Contains(out+errOut, "secret") {
		t.Fatalf("permission error leaked path/content: %q %q", out, errOut)
	}
	logsAssertUnchanged(t, "permission error "+strings.Join(argv, " "), before, logsStrictSnapshot(t, e.root))
}

func TestLogsUnsafeLayoutAttacksFailClosedZeroWrite(t *testing.T) {
	t.Run("logs dir symlink", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsTestPaths(t, e)
		logsTestMkdir(t, p.StateBase, 0o700)
		logsTestMkdir(t, p.StateRoot, 0o700)
		realDir := filepath.Join(e.root, "real-logs")
		logsTestMkdir(t, realDir, 0o700)
		if err := os.Symlink(realDir, p.LogsDir); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		logsAssertPermissionError(t, e, []string{"logs", "status"}, "logs.status", "logs_dir_unsafe")
		logsAssertPermissionError(t, e, []string{"logs", "show"}, "logs.show", "logs_dir_unsafe")
		logsAssertPermissionError(t, e, []string{"logs", "purge", "--dry-run"}, "logs.purge", "logs_dir_unsafe")
	})

	t.Run("logs dir wrong mode", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
		logsTestMkdir(t, p.LogsDir, 0o755)
		logsAssertPermissionError(t, e, []string{"logs", "status"}, "logs.status", "logs_dir_unsafe")
	})

	t.Run("pscku parent wrong mode", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		logsTestMkdir(t, p.StateRoot, 0o750)
		logsAssertPermissionError(t, e, []string{"logs", "status"}, "logs.status", "logs_dir_unsafe")
	})

	t.Run("group writable ancestor", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		logsTestMkdir(t, p.StateBase, 0o770)
		logsAssertPermissionError(t, e, []string{"logs", "status"}, "logs.status", "logs_dir_unsafe")
	})

	t.Run("recognized log wrong mode and symlink", func(t *testing.T) {
		for _, mode := range []string{"mode", "symlink", "fifo"} {
			t.Run(mode, func(t *testing.T) {
				e := newTestEnv(t)
				p := logsAppSetupLayout(t, e)
				target := filepath.Join(e.root, "outside-secret")
				logsTestWrite(t, target, []byte("outside-secret-content"), 0o600)
				switch mode {
				case "mode":
					logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
					if err := os.Chmod(p.LogFile, 0o644); err != nil {
						t.Fatal(err)
					}
				case "symlink":
					if err := os.Symlink(target, p.LogFile); err != nil {
						t.Fatal(err)
					}
				case "fifo":
					if err := syscall.Mkfifo(p.LogFile, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				before := logsStrictSnapshot(t, e.root)
				for _, argv := range [][]string{
					{"logs", "status"},
					{"logs", "show"},
					{"logs", "purge", "--dry-run"},
				} {
					op := "logs." + argv[1]
					code, out, errOut := e.run(append([]string{"--json"}, argv...)...)
					_, details := logsAppRequireError(t, code, out, errOut, 3, "environment.permission", op)
					if details["operation"] != op || details["reason"] != "entry_unsafe" {
						t.Fatalf("%s details = %v want entry_unsafe", argv, details)
					}
					if strings.Contains(out+errOut, "outside-secret") || strings.Contains(out+errOut, e.root) {
						t.Fatalf("%s leaked secret/path: %q %q", argv, out, errOut)
					}
				}
				logsAssertUnchanged(t, "unsafe entry "+mode, before, logsStrictSnapshot(t, e.root))
				if data, err := os.ReadFile(target); err != nil || string(data) != "outside-secret-content" {
					t.Fatalf("outside target changed: %q err=%v", data, err)
				}
			})
		}
	})

	t.Run("lock sidecar unsafe", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.lock"), nil, 0o600)
		if err := os.Chmod(filepath.Join(p.LogsDir, "pscku.log.lock"), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, argv := range [][]string{
			{"logs", "status"},
			{"logs", "show"},
			{"logs", "purge", "--dry-run"},
		} {
			op := "logs." + argv[1]
			code, out, errOut := e.run(append([]string{"--json"}, argv...)...)
			_, details := logsAppRequireError(t, code, out, errOut, 3, "environment.permission", op)
			if details["operation"] != op || details["reason"] != "lock_unsafe" {
				t.Fatalf("%s details = %v want lock_unsafe", argv, details)
			}
		}
	})

	t.Run("foreign owner seam", func(t *testing.T) {
		e := newTestEnv(t)
		logsAppSetupLayout(t, e)
		e.deps.LogLimits = logmanage.Limits{Euid: func() int { return 4242 }}
		logsAssertPermissionError(t, e, []string{"logs", "status"}, "logs.status", "logs_dir_unsafe")
	})

	t.Run("unknown hostile entries preserved and counted", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		outside := filepath.Join(e.root, "outside-target")
		logsTestWrite(t, outside, []byte("secret-outside"), 0o600)
		if err := os.Symlink(outside, filepath.Join(p.LogsDir, "unknown-link")); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(filepath.Join(p.LogsDir, "pscku.log.7.tmp"), 0o600); err != nil {
			t.Fatal(err)
		}
		logsTestMkdir(t, filepath.Join(p.LogsDir, "subdir"), 0o700)
		logsTestWrite(t, filepath.Join(p.LogsDir, "pscku.log.01"), []byte("noncanonical"), 0o600)
		before := logsStrictSnapshot(t, e.root)
		code, out, errOut := e.run("--json", "logs", "status")
		_, data := logsAppRequireSuccess(t, code, out, errOut, "logs.status")
		if logsDataInt(t, data, "unknown_entries") != 4 || logsDataInt(t, data, "scanned_entries") != 4 {
			t.Fatalf("unknown status data = %v", data)
		}
		code, out, errOut = e.run("--json", "logs", "show")
		_, showData := logsAppRequireSuccess(t, code, out, errOut, "logs.show")
		if logsDataInt(t, showData, "returned_records") != 0 || logsDataInt(t, showData, "unknown_entries") != 4 {
			t.Fatalf("unknown show data = %v", showData)
		}
		code, out, errOut = e.run("--json", "logs", "purge", "--dry-run")
		_, purgeData := logsAppRequireSuccess(t, code, out, errOut, "logs.purge")
		summary := logsDataMap(t, purgeData, "summary")
		if logsDataInt(t, summary, "total_files") != 0 || logsDataInt(t, summary, "unknown_entries_preserved") != 4 {
			t.Fatalf("unknown purge summary = %v", summary)
		}
		logsAssertUnchanged(t, "unknown entries", before, logsStrictSnapshot(t, e.root))
	})
}

func TestMapLogsErrorExactDetailsAndPrivacy(t *testing.T) {
	cause := errors.New("raw-secret-cause /home/user/private")
	cases := []struct {
		name       string
		in         *logmanage.Error
		wantCode   string
		wantExit   int
		wantDetail map[string]any
	}{
		{
			name:     "corrupt record",
			in:       &logmanage.Error{Code: "logs.corrupt", Operation: "logs.show", Reason: "blank_line", Stream: logmanage.StreamOperational, File: "pscku.log.1", Line: 3, Err: cause},
			wantCode: "logs.corrupt", wantExit: 1,
			wantDetail: map[string]any{"operation": "logs.show", "stream": "operational", "file": "pscku.log.1", "line": 3, "reason": "blank_line"},
		},
		{
			name:     "corrupt directory scan_limit",
			in:       &logmanage.Error{Code: "logs.corrupt", Operation: "logs.show", Reason: "scan_limit", Err: cause},
			wantCode: "logs.corrupt", wantExit: 1,
			wantDetail: map[string]any{"operation": "logs.show", "stream": nil, "file": nil, "line": 0, "reason": "scan_limit"},
		},
		{
			name:     "corrupt revalidate_limit",
			in:       &logmanage.Error{Code: "logs.corrupt", Operation: "logs.purge", Reason: "revalidate_limit", Err: cause},
			wantCode: "logs.corrupt", wantExit: 1,
			wantDetail: map[string]any{"operation": "logs.purge", "stream": nil, "file": nil, "line": 0, "reason": "revalidate_limit"},
		},
		{
			name:     "state unavailable",
			in:       &logmanage.Error{Code: "environment.state_unavailable", Operation: "logs.status", Reason: "logs_unavailable", Err: cause},
			wantCode: "environment.state_unavailable", wantExit: 3,
			wantDetail: map[string]any{"operation": "logs.status", "reason": "logs_unavailable"},
		},
		{
			name:     "permission logs dir unsafe",
			in:       &logmanage.Error{Code: "environment.permission", Operation: "logs.status", Reason: "logs_dir_unsafe", Err: cause},
			wantCode: "environment.permission", wantExit: 3,
			wantDetail: map[string]any{"operation": "logs.status", "reason": "logs_dir_unsafe"},
		},
		{
			name:     "permission entry unsafe",
			in:       &logmanage.Error{Code: "environment.permission", Operation: "logs.show", Reason: "entry_unsafe", Err: cause},
			wantCode: "environment.permission", wantExit: 3,
			wantDetail: map[string]any{"operation": "logs.show", "reason": "entry_unsafe"},
		},
		{
			name:     "permission lock unsafe",
			in:       &logmanage.Error{Code: "environment.permission", Operation: "logs.purge", Reason: "lock_unsafe", Err: cause},
			wantCode: "environment.permission", wantExit: 3,
			wantDetail: map[string]any{"operation": "logs.purge", "reason": "lock_unsafe"},
		},
		{
			name:     "lock busy",
			in:       &logmanage.Error{Code: "environment.lock_busy", Operation: "logs.purge", Reason: "lock_busy", WaitMS: 2000, Err: cause},
			wantCode: "environment.lock_busy", wantExit: 3,
			wantDetail: map[string]any{"operation": "logs.purge", "reason": "lock_busy", "wait_ms": 2000},
		},
		{
			name:     "io error",
			in:       &logmanage.Error{Code: "io.error", Operation: "logs.show", Err: cause},
			wantCode: "io.error", wantExit: 1,
			wantDetail: map[string]any{"operation": "logs.show"},
		},
		{
			name:     "cancelled context",
			in:       &logmanage.Error{Code: "cancelled", Operation: "logs.status", Reason: "context_cancelled", Err: cause},
			wantCode: "cancelled", wantExit: 5,
			wantDetail: map[string]any{"operation": "logs.status", "reason": "context_cancelled"},
		},
		{
			name:     "cancelled plan changed",
			in:       &logmanage.Error{Code: "cancelled", Operation: "logs.purge", Reason: "plan_changed", Err: cause},
			wantCode: "cancelled", wantExit: 5,
			wantDetail: map[string]any{"operation": "logs.purge", "reason": "plan_changed"},
		},
		{
			name:     "unknown code falls back",
			in:       &logmanage.Error{Code: "made.up", Operation: "logs.status", Reason: "weird", Err: cause},
			wantCode: "runtime.error", wantExit: 1,
			wantDetail: map[string]any{"operation": "logs.status", "reason": "weird"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fail := mapLogsError(tc.in)
			if fail == nil {
				t.Fatal("mapLogsError returned nil")
			}
			if fail.err.Code != tc.wantCode || fail.exit != tc.wantExit {
				t.Fatalf("mapped = code %s exit %d want %s/%d", fail.err.Code, fail.exit, tc.wantCode, tc.wantExit)
			}
			if strings.Contains(fail.err.Message, "secret") || strings.Contains(fail.err.Message, "/home/") ||
				strings.Contains(fail.err.Hint, "secret") || strings.Contains(fail.err.Hint, "/home/") {
				t.Fatalf("message/hint leaked cause: %q %q", fail.err.Message, fail.err.Hint)
			}
			env, combined := emittedFailure(t, tc.in.Operation, fail)
			details := envelopeErrorDetails(t, env)
			if len(details) != len(tc.wantDetail) {
				t.Fatalf("details = %v want %v", details, tc.wantDetail)
			}
			for k, want := range tc.wantDetail {
				got := details[k]
				if n, ok := want.(int); ok {
					f, _ := got.(float64)
					if int(f) != n {
						t.Fatalf("detail %s = %v want %d", k, got, n)
					}
					continue
				}
				if got != want {
					t.Fatalf("detail %s = %#v want %#v", k, got, want)
				}
			}
			if errObj, ok := env["error"].(map[string]any); ok {
				detailKeys := []string{"code", "message", "details"}
				if len(errObj) != len(detailKeys) {
					t.Fatalf("error object keys = %v", errObj)
				}
				if _, hasHint := errObj["hint"]; hasHint {
					t.Fatalf("JSON error must not include hint: %v", errObj)
				}
			}
			if strings.Contains(combined, "secret") || strings.Contains(combined, "/home/") {
				t.Fatalf("emitted failure leaked cause/path: %s", combined)
			}
		})
	}
}

func TestLogsShowCorruptPrivacyAndStructuralDisplay(t *testing.T) {
	t.Run("rejected line and path never echoed", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		canary := "Bearer super-secret-token /home/private/path CANARY"
		logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)+canary+"\n"), 0o600)
		before := logsStrictSnapshot(t, e.root)
		code, out, errOut := e.run("--json", "logs", "show")
		env, details := logsAppRequireError(t, code, out, errOut, 1, "logs.corrupt", "logs.show")
		if details["stream"] != "operational" || details["file"] != "pscku.log" || details["line"] != float64(2) || details["reason"] != "invalid_json" {
			t.Fatalf("details = %v", details)
		}
		rawEnv := out + errOut + stringifyEnv(env)
		for _, forbidden := range []string{"super-secret-token", "/home/private", "CANARY", "Bearer", e.root, p.LogsDir} {
			if strings.Contains(rawEnv, forbidden) {
				t.Fatalf("output leaked %q: %s", forbidden, rawEnv)
			}
		}
		code, human, errOut := e.run("logs", "show")
		logsAppRequireHumanError(t, code, human, errOut, 1, "logs.corrupt")
		for _, forbidden := range []string{"super-secret-token", "/home/private", "CANARY", e.root} {
			if strings.Contains(human+errOut, forbidden) {
				t.Fatalf("human output leaked %q: %q %q", forbidden, human, errOut)
			}
		}
		logsAssertUnchanged(t, "corrupt privacy", before, logsStrictSnapshot(t, e.root))
	})

	t.Run("schema-valid array and fields displayed structurally", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		line := `{"schema_version":"1","ts":"2026-12-20T10:00:00.000Z","level":"WARN","event":"security.verification_failed","app_version":"0.4.0","component":"cli","seq":1,"error_code":"verification.failed","source_kind":"external","operation":"install","artifact_sha256":"` + strings.Repeat("a", 64) + `","target_names":["pkg-a","pkg+b@1"],"redaction_version":"1"}` + "\n"
		logsTestWrite(t, p.LogFile, []byte(line), 0o600)
		code, human, errOut := e.run("logs", "show")
		if code != 0 || errOut != "" {
			t.Fatalf("structural show exit=%d err=%q", code, errOut)
		}
		want := "operational pscku.log:1 2026-12-20T10:00:00.000Z WARN security.verification_failed operation=\"install\" error_code=\"verification.failed\" source_kind=\"external\" artifact_sha256=\"" + strings.Repeat("a", 64) + "\" target_names=[\"pkg-a\",\"pkg+b@1\"]\n"
		if human != want {
			t.Fatalf("structural human line = %q want %q", human, want)
		}
		code, out, errOut := e.run("--json", "logs", "show")
		_, data := logsAppRequireSuccess(t, code, out, errOut, "logs.show")
		if logsDataInt(t, data, "returned_records") != 1 {
			t.Fatalf("structural JSON data = %v", data)
		}
	})
}

func stringifyEnv(env map[string]any) string {
	raw, _ := json.Marshal(env)
	return string(raw)
}

func TestEncodeLogHumanValueEscapingAndNoSemanticRedaction(t *testing.T) {
	// HTML characters are not escaped (SetEscapeHTML(false)).
	if got := encodeLogHumanValue("a<b>c&d"); got != `"a<b>c&d"` {
		t.Fatalf("html escaping = %q", got)
	}
	// No semantic redaction is applied to display values.
	if got := encodeLogHumanValue("secret=value token=abc"); got != `"secret=value token=abc"` {
		t.Fatalf("semantic redaction applied: %q", got)
	}
	// C0/DEL/C1/U+2028/U+2029/bidi controls are explicitly escaped.
	raw := "a\x00\x1b\x7f\x85\u2028\u2029\u202e\U000e0001b"
	got := encodeLogHumanValue(raw)
	for _, r := range got {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 || r == 0x202e || r == 0xe0001 {
			t.Fatalf("unsafe rune U+%04X remained in %q", r, got)
		}
	}
	if !strings.Contains(got, `\u001b`) || !strings.Contains(got, `\u007f`) || !strings.Contains(got, `\u202e`) {
		t.Fatalf("expected explicit escapes in %q", got)
	}
	// Arrays and booleans render as compact JSON.
	if got := encodeLogHumanValue([]string{"pkg-a", "pkg+b"}); got != `["pkg-a","pkg+b"]` {
		t.Fatalf("array encoding = %q", got)
	}
	if got := encodeLogHumanValue(false); got != "false" {
		t.Fatalf("bool encoding = %q", got)
	}
}

func TestLogsCommandsReadOnlyNoSiblingAccessTrace(t *testing.T) {
	e := newTestEnv(t)
	p := logsAppSetupLayout(t, e)
	logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
	siblings := []string{
		filepath.Join(p.StateV1Dir, "sources", "state-secret"),
		filepath.Join(p.StateV1Dir, "audit", "audit-secret"),
		filepath.Join(p.StateV1Dir, "approvals", "approval-secret"),
		filepath.Join(e.root, "config", "pscku", "sources.json"),
		filepath.Join(e.root, "cache", "pscku", "cache-secret"),
	}
	for _, path := range siblings {
		logsTestWrite(t, path, []byte("sibling-secret"), 0o600)
	}
	var calls []cache.FSCall
	e.deps.LogLimits = logmanage.Limits{FSOps: &cache.FSOps{Trace: func(c cache.FSCall) { calls = append(calls, c) }}}
	before := logsStrictSnapshot(t, e.root)
	for _, argv := range [][]string{
		{"--json", "logs", "status"},
		{"--json", "logs", "show"},
		{"--json", "logs", "purge", "--dry-run"},
	} {
		code, out, errOut := e.run(argv...)
		env := decodeEnvelope(t, out)
		if code != 0 || env["ok"] != true || errOut != "" {
			t.Fatalf("read-only %v exit=%d env=%v err=%q", argv, code, env, errOut)
		}
	}
	for _, c := range calls {
		if strings.Contains(c.Dir, e.root) || strings.Contains(c.Path, e.root) ||
			strings.Contains(c.Dir, "secret") || strings.Contains(c.Path, "secret") ||
			strings.Contains(c.Path, "sources.json") {
			t.Fatalf("trace touched sibling/absolute path: %+v", c)
		}
		switch c.Op {
		case "openat":
			if c.Path != "logs" && c.Path != "pscku.log" {
				t.Fatalf("unexpected openat trace path: %+v", c)
			}
		case "write", "fchmod", "fsync", "fsyncdir", "unlinkat", "flock", "renameat":
			t.Fatalf("read-only logs commands performed write op: %+v", c)
		}
	}
	logsAssertUnchanged(t, "read-only sibling isolation", before, logsStrictSnapshot(t, e.root))
}

type failingLogsWriter struct{}

func (failingLogsWriter) Write([]byte) (int, error) {
	return 0, errors.New("sink-secret-cause")
}

func TestLogsSessionSwallowsSinkFailuresNoOutput(t *testing.T) {
	e := newTestEnv(t)
	calls := 0
	e.deps.NewLogger = func(cfg logging.Config) (*logging.Logger, error) {
		calls++
		return logging.New(logging.Config{
			Writer:       failingLogsWriter{},
			AuditWriter:  failingLogsWriter{},
			Now:          cfg.Now,
			AppVersion:   cfg.AppVersion,
			Component:    cfg.Component,
			InvocationID: cfg.InvocationID,
		})
	}
	_, inv := logsNewSessionTestApp(t, e)
	sess := inv.logSession()
	// Failing sinks must not panic or alter output.
	sess.commandStart("install", 1)
	sess.commandFinish("install", 1, "failure", "runtime.error", ptrInt64(5))
	sess.buildFinish("example", strings.Repeat("a", 40), "success", "", nil, ptrInt(0), ptrInt(1))
	sess.approvalChanged("approve", "aur_review", strings.Repeat("a", 64), "example", strings.Repeat("a", 40))
	if calls != 1 {
		t.Fatalf("factory calls = %d want 1", calls)
	}
}
