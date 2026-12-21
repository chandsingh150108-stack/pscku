package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"pscku/internal/logmanage"
)

type logsBugfixErrReader struct {
	err error
}

func (r logsBugfixErrReader) Read([]byte) (int, error) {
	return 0, r.err
}

func TestLogsParseErrorIsolationSkipsLeadingOptionValues(t *testing.T) {
	humanCases := []struct {
		name string
		argv []string
	}{
		{"profile separate value", []string{"--profile", "foo", "logs", "bogus"}},
		{"profile equals value", []string{"--profile=foo", "logs", "bogus"}},
		{"config separate value", []string{"--config", "/tmp/secret-config", "logs", "bogus"}},
		{"config equals value", []string{"--config=/tmp/secret-config", "logs", "bogus"}},
		{"root separate value", []string{"--root", "/tmp/secret-root", "logs", "bogus"}},
		{"color separate value", []string{"--color", "auto", "logs", "bogus"}},
		{"color equals value", []string{"--color=auto", "logs", "bogus"}},
		{"plan digest separate value", []string{"--plan-digest", "sha256:" + strings.Repeat("a", 64), "logs", "prune"}},
		{"terminator before command", []string{"--", "logs", "bogus"}},
		{"terminator after leading value", []string{"--profile", "foo", "--", "logs", "bogus"}},
		{"dotted logs token after leading value", []string{"--profile", "foo", "logs.status"}},
	}
	for _, tc := range humanCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			e.enableTTY()
			e.env["NO_COLOR"] = "1"
			e.env["TERM"] = "dumb"
			lookupCalls := map[string]int{}
			baseLookup := e.deps.LookupEnv
			e.deps.LookupEnv = func(key string) (string, bool) {
				lookupCalls[key]++
				return baseLookup(key)
			}
			lstatCalls := 0
			e.deps.Lstat = func(path string) (os.FileInfo, error) {
				lstatCalls++
				return os.Lstat(path)
			}

			code, out, errOut := e.run(tc.argv...)
			if code != 2 {
				t.Fatalf("%v exit=%d want 2 out=%q err=%q", tc.argv, code, out, errOut)
			}
			if out != "" {
				t.Fatalf("%v stdout = %q, want empty human failure stdout", tc.argv, out)
			}
			if !strings.Contains(errOut, "[usage.unknown_command]") {
				t.Fatalf("%v stderr = %q, want usage.unknown_command diagnostic", tc.argv, errOut)
			}
			if lookupCalls["NO_COLOR"] != 0 || lookupCalls["TERM"] != 0 {
				t.Fatalf("%v called LookupEnv: %v", tc.argv, lookupCalls)
			}
			for key, n := range lookupCalls {
				if n != 0 {
					t.Fatalf("%v performed unexpected LookupEnv(%q) %d times", tc.argv, key, n)
				}
			}
			if lstatCalls != 0 {
				t.Fatalf("%v performed %d Lstat calls", tc.argv, lstatCalls)
			}
			if strings.Contains(out+errOut, "secret-config") || strings.Contains(out+errOut, "secret-root") {
				t.Fatalf("%v leaked option values: out=%q err=%q", tc.argv, out, errOut)
			}
		})
	}

	t.Run("json leading value option", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		lookupCalls := 0
		baseLookup := e.deps.LookupEnv
		e.deps.LookupEnv = func(key string) (string, bool) {
			lookupCalls++
			return baseLookup(key)
		}
		code, out, errOut := e.run("--json", "--profile", "foo", "logs", "bogus")
		if code != 2 {
			t.Fatalf("exit=%d want 2 out=%q err=%q", code, out, errOut)
		}
		if lookupCalls != 0 {
			t.Fatalf("json parse error performed %d LookupEnv calls", lookupCalls)
		}
		env := decodeEnvelope(t, out)
		if env["ok"] != false || env["command"] != nil {
			t.Fatalf("envelope ok/command = %v/%v", env["ok"], env["command"])
		}
		errObj, ok := env["error"].(map[string]any)
		if !ok || errObj["code"] != "usage.unknown_command" {
			t.Fatalf("error = %v want usage.unknown_command", env["error"])
		}
		details, ok := errObj["details"].(map[string]any)
		if !ok || details["command"] != "logs.bogus" {
			t.Fatalf("error details = %v", errObj["details"])
		}
	})
}

func TestLogsParseErrorColorPrecedenceWithoutEnv(t *testing.T) {
	cases := []struct {
		name     string
		argv     []string
		wantANSI bool
		wantJSON bool
	}{
		{"default auto env-free plain", []string{"logs", "bogus"}, false, false},
		{"explicit always separate", []string{"--color", "always", "logs", "bogus"}, true, false},
		{"explicit always equals", []string{"--color=always", "logs", "bogus"}, true, false},
		{"explicit auto env-free plain", []string{"--color", "auto", "logs", "bogus"}, false, false},
		{"explicit never", []string{"--color", "never", "logs", "bogus"}, false, false},
		{"no-color", []string{"--no-color", "logs", "bogus"}, false, false},
		{"json disables explicit always", []string{"--json", "--color", "always", "logs", "bogus"}, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			e.enableTTY()
			e.env["NO_COLOR"] = "1"
			e.env["TERM"] = "dumb"
			lookupCalls := 0
			baseLookup := e.deps.LookupEnv
			e.deps.LookupEnv = func(key string) (string, bool) {
				lookupCalls++
				return baseLookup(key)
			}

			code, out, errOut := e.run(tc.argv...)
			if code != 2 {
				t.Fatalf("exit=%d want 2 out=%q err=%q", code, out, errOut)
			}
			if lookupCalls != 0 {
				t.Fatalf("parse error performed %d LookupEnv calls", lookupCalls)
			}
			hasANSI := strings.Contains(out+errOut, "\x1b[")
			if hasANSI != tc.wantANSI {
				t.Fatalf("ANSI presence = %v want %v; out=%q err=%q", hasANSI, tc.wantANSI, out, errOut)
			}
			if tc.wantANSI && !strings.Contains(errOut, "\x1b[31merror\x1b[0m") {
				t.Fatalf("explicit --color=always missing colored error label: %q", errOut)
			}
			if tc.wantJSON {
				env := decodeEnvelope(t, out)
				if env["ok"] != false {
					t.Fatalf("JSON parse error envelope = %v", env)
				}
				return
			}
			if out != "" || !strings.Contains(errOut, "[usage.unknown_command]") {
				t.Fatalf("human parse error out=%q err=%q", out, errOut)
			}
		})
	}
}

func TestLogsPurgeClosedStdinMapsCancelledEOF(t *testing.T) {
	cases := []struct {
		name  string
		stdin func(*testing.T) io.Reader
	}{
		{
			name: "closed os file",
			stdin: func(t *testing.T) io.Reader {
				f, err := os.CreateTemp(t.TempDir(), "closed-stdin")
				if err != nil {
					t.Fatalf("create temp stdin: %v", err)
				}
				if err := f.Close(); err != nil {
					t.Fatalf("close temp stdin: %v", err)
				}
				return f
			},
		},
		{
			name: "closed pipe reader",
			stdin: func(t *testing.T) io.Reader {
				r, w, err := os.Pipe()
				if err != nil {
					t.Fatalf("os.Pipe: %v", err)
				}
				if err := r.Close(); err != nil {
					t.Fatalf("close pipe reader: %v", err)
				}
				t.Cleanup(func() { _ = w.Close() })
				return r
			},
		},
		{
			name: "os.ErrClosed reader",
			stdin: func(t *testing.T) io.Reader {
				return logsBugfixErrReader{err: os.ErrClosed}
			},
		},
		{
			name: "io.ErrClosedPipe reader",
			stdin: func(t *testing.T) io.Reader {
				return logsBugfixErrReader{err: io.ErrClosedPipe}
			},
		},
		{
			name: "wrapped closed path error",
			stdin: func(t *testing.T) io.Reader {
				return logsBugfixErrReader{err: &os.PathError{Op: "read", Path: "stdin", Err: os.ErrClosed}}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			p := logsAppSetupLayout(t, e)
			logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
			e.enableTTY()
			e.deps.Stdin = tc.stdin(t)
			before := logsStrictSnapshot(t, e.root)

			code, out, errOut := e.run("--json", "logs", "purge")
			_, details := logsAppRequireError(t, code, out, errOut, 5, "cancelled", "logs.purge")
			if len(details) != 2 || details["operation"] != "logs.purge" || details["reason"] != "eof" {
				t.Fatalf("closed stdin details = %v want eof", details)
			}
			if !strings.Contains(errOut, "pscku logs purge plan") || !strings.Contains(errOut, "[y/N] ") {
				t.Fatalf("closed stdin stderr missing preview/prompt: %q", errOut)
			}
			logsAssertUnchanged(t, "closed stdin purge", before, logsStrictSnapshot(t, e.root))
		})
	}

	t.Run("true prompt read failure remains io.error", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
		e.enableTTY()
		e.deps.Stdin = logsBugfixErrReader{err: errors.New("prompt-read-secret /home/private/path")}
		before := logsStrictSnapshot(t, e.root)

		code, out, errOut := e.run("--json", "logs", "purge")
		_, details := logsAppRequireError(t, code, out, errOut, 1, "io.error", "logs.purge")
		if len(details) != 1 || details["operation"] != "logs.purge" {
			t.Fatalf("prompt read failure details = %v", details)
		}
		if strings.Contains(out+errOut, "prompt-read-secret") || strings.Contains(out+errOut, "/home/private/path") {
			t.Fatalf("prompt read failure leaked cause: out=%q err=%q", out, errOut)
		}
		logsAssertUnchanged(t, "prompt read failure purge", before, logsStrictSnapshot(t, e.root))
	})
}

func TestLogsBugfixCachePruneClosedStdinPreserved(t *testing.T) {
	fx := cacheAppPruneFixtureBuild(t)
	fx.env.enableTTY()
	fx.env.deps.Stdin = logsBugfixErrReader{err: os.ErrClosed}
	before := snapshotTree(t, fx.env.root)

	code, env, _, errOut := cacheAppRunJSON(t, fx.env, "cache", "prune")
	if code != 5 || envelopeErrorCode(t, env) != "cancelled" {
		t.Fatalf("cache prune closed stdin exit=%d env=%v stderr=%s", code, env, errOut)
	}
	details := envelopeErrorDetails(t, env)
	if details["operation"] != "cache.prune" || details["reason"] != "eof" {
		t.Fatalf("cache prune closed stdin details = %v", details)
	}
	if !strings.Contains(errOut, "[cancelled]") {
		t.Fatalf("cache prune closed stdin stderr = %q", errOut)
	}
	assertTreeUnchanged(t, "cache prune closed stdin", before, snapshotTree(t, fx.env.root))
}

func TestMapLogsFailureFailClosedFallback(t *testing.T) {
	if fail := mapLogsFailure(nil, "logs.status"); fail != nil {
		t.Fatalf("mapLogsFailure(nil) = %v want nil", fail)
	}

	plain := errors.New("raw-secret /home/private/path")
	fail := mapLogsFailure(plain, "logs.status")
	if fail == nil {
		t.Fatal("mapLogsFailure(plain error) = nil, want fail-closed failure")
	}
	if fail.err.Code == "" || fail.exit == 0 {
		t.Fatalf("plain fallback failure code/exit = %q/%d", fail.err.Code, fail.exit)
	}
	rendered := fail.err.Code + fail.err.Message + fail.err.Hint + fmt.Sprint(fail.err.Details)
	if strings.Contains(rendered, "raw-secret") || strings.Contains(rendered, "/home/private/path") {
		t.Fatalf("plain fallback leaked raw error: %+v", fail.err)
	}

	typed := &logmanage.Error{
		Code: "io.error", Operation: "logs.show", Err: errors.New("typed-secret"),
	}
	fail = mapLogsFailure(typed, "logs.show")
	if fail == nil || fail.err.Code != "io.error" || fail.exit != 1 {
		t.Fatalf("typed mapping = %+v", fail)
	}
	if fail.err.Details["operation"] != "logs.show" || len(fail.err.Details) != 1 {
		t.Fatalf("typed mapping details = %v", fail.err.Details)
	}
	if strings.Contains(fmt.Sprint(fail.err.Details)+fail.err.Message, "typed-secret") {
		t.Fatalf("typed mapping leaked cause: %+v", fail.err)
	}

	fail = mapLogsFailure(context.Canceled, "logs.purge")
	if fail == nil || fail.err.Code != "cancelled" || fail.exit != 5 {
		t.Fatalf("context cancellation fallback = %+v", fail)
	}
}
