package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pscku/internal/cache"
	"pscku/internal/logging"
	"pscku/internal/logmanage"
	"pscku/internal/tty"
)

func TestLogsRootRefusalBeforeEnvironmentPathPromptOrStdin(t *testing.T) {
	argvCases := [][]string{
		{"logs", "status"},
		{"logs", "show"},
		{"logs", "purge"},
		{"logs", "purge", "--dry-run"},
		{"logs", "status", "extra"},
		{"logs", "purge", "extra", "--no-input"},
		{"logs", "purge", "--no-input"},
	}
	for _, argv := range argvCases {
		t.Run(strings.Join(argv, "_"), func(t *testing.T) {
			e := newTestEnv(t)
			arguments := append([]string{"--json"}, argv...)
			e.euid = 0
			logsAppSetupLayout(t, e)
			p := logsTestPaths(t, e)
			logsTestWrite(t, p.LogFile, []byte("root-must-not-read-CANARY\n"), 0o600)
			badConfig := filepath.Join(e.root, "bad-config.json")
			logsTestWrite(t, badConfig, []byte(`{"schema":"pscku.config.v1","secret":"config-secret"`), 0o600)
			e.env["PSCKU_CONFIG"] = badConfig
			e.env["PSCKU_PROFILE"] = "missing"
			e.env["PSCKU_OFFLINE"] = "invalid"
			e.enableTTY()

			lookupCalls, lstatCalls, readDirCalls, traceCalls, loggerCalls := 0, 0, 0, 0, 0
			reader := &countingReader{}
			e.deps.Stdin = reader
			e.deps.LookupEnv = func(string) (string, bool) {
				lookupCalls++
				return "", false
			}
			e.deps.Lstat = func(string) (os.FileInfo, error) {
				lstatCalls++
				return nil, errors.New("unexpected lstat")
			}
			e.deps.ReadDir = func(string) ([]os.DirEntry, error) {
				readDirCalls++
				return nil, errors.New("unexpected readdir")
			}
			e.deps.LogLimits = logmanage.Limits{FSOps: &cache.FSOps{Trace: func(cache.FSCall) { traceCalls++ }}}
			e.deps.NewLogger = func(logging.Config) (*logging.Logger, error) {
				loggerCalls++
				return nil, errors.New("unexpected logger")
			}
			before := logsStrictSnapshot(t, e.root)
			code, out, errOut := e.run(arguments...)
			wantCmd := "logs." + argv[1]
			_, details := logsAppRequireError(t, code, out, errOut, 5, "policy.root_execution_denied", wantCmd)
			if len(details) != 1 || details["command"] != wantCmd {
				t.Fatalf("root details = %v want command %s", details, wantCmd)
			}
			if lookupCalls != 0 || lstatCalls != 0 || readDirCalls != 0 || traceCalls != 0 || loggerCalls != 0 || reader.reads != 0 {
				t.Fatalf("root gate touched env/fs/stdin/logger: lookup=%d lstat=%d readdir=%d trace=%d logger=%d stdin=%d",
					lookupCalls, lstatCalls, readDirCalls, traceCalls, loggerCalls, reader.reads)
			}
			if strings.Contains(out+errOut, "CANARY") || strings.Contains(out+errOut, "config-secret") || strings.Contains(out+errOut, e.root) {
				t.Fatalf("root refusal leaked content/path: out=%q err=%q", out, errOut)
			}
			logsAssertUnchanged(t, "root refusal", before, logsStrictSnapshot(t, e.root))
		})
	}
}

func TestLogsRootHelpAndVersionShortCircuit(t *testing.T) {
	for _, argv := range [][]string{
		{"--json", "help", "logs"},
		{"--json", "logs", "status", "--help"},
		{"--json", "logs", "purge", "--help", "--bogus"},
		{"--json", "--version"},
		{"--json", "logs", "status", "--version"},
	} {
		e := newTestEnv(t)
		e.euid = 0
		logsAppSetupLayout(t, e)
		lookupCalls := 0
		e.deps.LookupEnv = func(string) (string, bool) {
			lookupCalls++
			return "", false
		}
		before := logsStrictSnapshot(t, filepath.Join(e.root, "state"))
		code, out, errOut := e.run(argv...)
		if code != 0 || errOut != "" {
			t.Fatalf("help/version %v exit=%d err=%q", argv, code, errOut)
		}
		env := decodeEnvelope(t, out)
		if env["ok"] != true {
			t.Fatalf("help/version envelope = %v", env)
		}
		if lookupCalls != 0 {
			t.Fatalf("help/version %v performed %d LookupEnv calls", argv, lookupCalls)
		}
		logsAssertUnchanged(t, "help/version", before, logsStrictSnapshot(t, filepath.Join(e.root, "state")))
	}
}

func TestLogsPurgeTTYGateOrderingAndPrecedence(t *testing.T) {
	type gateCase struct {
		name       string
		stdinTTY   bool
		stderrTTY  bool
		stdoutTTY  bool
		noInput    bool
		nilStdin   bool
		wantReason string
	}
	cases := []gateCase{
		{"stdin_not_tty_when_stderr_tty", false, true, true, false, false, "stdin_not_tty"},
		{"stdin_not_tty_before_stderr_and_no_input", false, false, false, true, false, "stdin_not_tty"},
		{"stderr_not_tty", true, false, false, false, false, "stderr_not_tty"},
		{"no_input_on_full_tty", true, true, true, true, false, "no_input"},
		{"prompt_unavailable_nil_stdin", true, true, true, false, true, "prompt_unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			logsAppSetupLayout(t, e)
			p := logsTestPaths(t, e)
			logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
			e.deps.TTY = tty.TTYState{Stdin: tc.stdinTTY, Stdout: tc.stdoutTTY, Stderr: tc.stderrTTY}
			reader := &countingReader{}
			if !tc.nilStdin {
				e.deps.Stdin = reader
			}
			if tc.noInput {
				// pass --no-input below
			}
			args := []string{"--json", "logs", "purge"}
			if tc.noInput {
				args = append(args, "--no-input")
			}
			lookupCalls := 0
			baseLookup := e.deps.LookupEnv
			e.deps.LookupEnv = func(key string) (string, bool) {
				lookupCalls++
				return baseLookup(key)
			}
			before := logsStrictSnapshot(t, e.root)
			code, out, errOut := e.run(args...)
			_, details := logsAppRequireError(t, code, out, errOut, 5, "consent.required", "logs.purge")
			if len(details) != 2 || details["operation"] != "logs.purge" || details["reason"] != tc.wantReason {
				t.Fatalf("consent details = %v want reason %s", details, tc.wantReason)
			}
			if reader.reads != 0 {
				t.Fatalf("consent gate read stdin %d times", reader.reads)
			}
			if lookupCalls != 0 {
				t.Fatalf("consent gate performed %d LookupEnv calls", lookupCalls)
			}
			if strings.Contains(errOut, "pscku logs purge plan") || strings.Contains(errOut, "[y/N]") {
				t.Fatalf("gate refusal emitted preview/prompt: %q", errOut)
			}
			if strings.Contains(out+errOut, e.root) || strings.Contains(out+errOut, "CANARY") {
				t.Fatalf("gate refusal leaked path/content: %q %q", out, errOut)
			}
			logsAssertUnchanged(t, "consent refusal", before, logsStrictSnapshot(t, e.root))
		})
	}

	t.Run("operand rejection precedes consent gate", func(t *testing.T) {
		for _, argv := range [][]string{
			{"logs", "purge", "extra"},
			{"logs", "purge", "extra", "--no-input"},
		} {
			e := newTestEnv(t)
			reader := &countingReader{}
			e.deps.Stdin = reader
			before := logsStrictSnapshot(t, e.root)
			code, out, errOut := e.run(append([]string{"--json"}, argv...)...)
			_, details := logsAppRequireError(t, code, out, errOut, 2, "usage.invalid_argument", "logs.purge")
			if details["command"] != "logs.purge" || reader.reads != 0 {
				t.Fatalf("operand precedence details=%v reads=%d", details, reader.reads)
			}
			logsAssertUnchanged(t, "operand before gate", before, logsStrictSnapshot(t, e.root))
		}
	})

	t.Run("dry-run ignores tty and no-input", func(t *testing.T) {
		e := newTestEnv(t)
		e.deps.TTY = tty.TTYState{}
		reader := &countingReader{}
		e.deps.Stdin = reader
		code, out, errOut := e.run("--json", "logs", "purge", "--dry-run", "--no-input")
		env := decodeEnvelope(t, out)
		if code != 0 || env["ok"] != true || errOut != "" || reader.reads != 0 {
			t.Fatalf("dry-run no-input exit=%d env=%v err=%q reads=%d", code, env, errOut, reader.reads)
		}
	})
}

func TestLogsPurgeRealConfirmationSuccessAndStderrStreams(t *testing.T) {
	for _, mode := range []string{"human", "json"} {
		t.Run(mode, func(t *testing.T) {
			e := newTestEnv(t)
			p := logsAppSetupLayout(t, e)
			logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
			logsTestWrite(t, p.AuditLog, []byte(logsValidApprovalChanged(1)), 0o600)
			logsTestWrite(t, filepath.Join(p.LogsDir, "keep.txt"), []byte("unknown"), 0o600)
			e.enableTTY()
			e.deps.Stdin = strings.NewReader("yes\n")
			opLen := int64(len(logsValidCommandStart(1)))
			auditLen := int64(len(logsValidApprovalChanged(1)))
			args := []string{"logs", "purge"}
			if mode == "json" {
				args = append([]string{"--json"}, args...)
			}
			code, out, errOut := e.run(args...)
			if code != 0 {
				t.Fatalf("real purge exit=%d out=%q err=%q", code, out, errOut)
			}
			preview := "pscku logs purge plan (exists=true):\n" +
				"operational_files: 1\n" +
				"operational_bytes: " + itoa(opLen) + "\n" +
				"audit_files: 1\n" +
				"audit_bytes: " + itoa(auditLen) + "\n" +
				"total_files: 2\n" +
				"total_bytes: " + itoa(opLen+auditLen) + "\n" +
				"unknown_entries_preserved: 1\n"
			prompt := "Purge pscku logs (operational_files=1, operational_bytes=" + itoa(opLen) +
				", audit_files=1, audit_bytes=" + itoa(auditLen) + ")? [y/N] "
			if !strings.HasPrefix(errOut, preview) || !strings.HasSuffix(errOut, prompt) {
				t.Fatalf("stderr streams = %q\nwant preview %q then prompt %q", errOut, preview, prompt)
			}
			if strings.Contains(errOut, p.LogsDir) || strings.Contains(errOut, "keep.txt") {
				t.Fatalf("preview/prompt leaked content/path: %q", errOut)
			}
			if mode == "json" {
				_, data := logsAppRequireSuccess(t, code, out, errOut, "logs.purge")
				if data["dry_run"] != false || data["exists"] != true {
					t.Fatalf("purge data = %v", data)
				}
				summary := logsDataMap(t, data, "summary")
				if logsDataInt(t, summary, "operational_files") != 1 || logsDataInt(t, summary, "operational_bytes") != opLen ||
					logsDataInt(t, summary, "audit_files") != 1 || logsDataInt(t, summary, "audit_bytes") != auditLen ||
					logsDataInt(t, summary, "total_files") != 2 || logsDataInt(t, summary, "total_bytes") != opLen+auditLen ||
					logsDataInt(t, summary, "locks_created") != 2 || logsDataInt(t, summary, "unknown_entries_preserved") != 1 {
					t.Fatalf("purge summary = %v", summary)
				}
			} else {
				wantOut := "Logs purge (dry_run=false, exists=true)\n" +
					"operational_files: 1\n" +
					"operational_bytes: " + itoa(opLen) + "\n" +
					"audit_files: 1\n" +
					"audit_bytes: " + itoa(auditLen) + "\n" +
					"total_files: 2\n" +
					"total_bytes: " + itoa(opLen+auditLen) + "\n" +
					"vanished_files: 0\nvanished_bytes: 0\n" +
					"unknown_entries_preserved: 1\nlocks_created: 2\n"
				if out != wantOut {
					t.Fatalf("human purge stdout = %q want %q", out, wantOut)
				}
			}
			// Log leaves removed; unknown and lock sidecars preserved with 0600.
			for _, gone := range []string{p.LogFile, p.AuditLog} {
				if _, err := os.Lstat(gone); !os.IsNotExist(err) {
					t.Fatalf("purge left %s: %v", gone, err)
				}
			}
			if data, err := os.ReadFile(filepath.Join(p.LogsDir, "keep.txt")); err != nil || string(data) != "unknown" {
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
}

func TestLogsPurgePromptCancelReasonsDefaultNoAndNoWrites(t *testing.T) {
	cases := []struct {
		name       string
		input      string
		wantReason string
	}{
		{"declined_n", "n\n", "declined"},
		{"declined_no", "NO\n", "declined"},
		{"empty_input", "\n", "empty_input"},
		{"whitespace_only", "   \n", "empty_input"},
		{"eof", "", "eof"},
		{"overlong", strings.Repeat("y", 4097) + "\n", "overlong_input"},
		{"invalid_word", "maybe\n", "invalid_input"},
		{"invalid_control", "\x00\n", "invalid_input"},
		{"invalid_utf8", "\xff\n", "invalid_input"},
		{"partial_without_newline", "y", "eof"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			p := logsAppSetupLayout(t, e)
			logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
			e.enableTTY()
			e.deps.Stdin = strings.NewReader(tc.input)
			before := logsStrictSnapshot(t, e.root)
			code, out, errOut := e.run("--json", "logs", "purge")
			_, details := logsAppRequireError(t, code, out, errOut, 5, "cancelled", "logs.purge")
			if len(details) != 2 || details["operation"] != "logs.purge" || details["reason"] != tc.wantReason {
				t.Fatalf("cancel details = %v want %s", details, tc.wantReason)
			}
			if !strings.Contains(errOut, "[y/N] ") {
				t.Fatalf("prompt missing from stderr: %q", errOut)
			}
			if !strings.Contains(errOut, "pscku logs purge plan (exists=true):") {
				t.Fatalf("preview missing from stderr: %q", errOut)
			}
			if strings.Contains(out+errOut, "maybe") || strings.Contains(out+errOut, "CANARY") {
				t.Fatalf("cancel leaked input into output: %q %q", out, errOut)
			}
			logsAssertUnchanged(t, "cancel no writes", before, logsStrictSnapshot(t, e.root))
		})
	}
}

type logsFailWriter struct {
	writes    int
	failAfter int
	buf       bytes.Buffer
}

func (w *logsFailWriter) Write(p []byte) (int, error) {
	if w.writes >= w.failAfter {
		w.writes++
		return 0, errors.New("write-secret-cause")
	}
	w.writes++
	return w.buf.Write(p)
}

type logsErrReader struct {
	reads int
	err   error
}

func (r *logsErrReader) Read([]byte) (int, error) {
	r.reads++
	return 0, r.err
}

type logsCancelReader struct {
	data   string
	off    int
	cancel context.CancelFunc
}

func (r *logsCancelReader) Read(p []byte) (int, error) {
	if r.off == 0 && r.cancel != nil {
		r.cancel()
	}
	if r.off >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.off:])
	r.off += n
	return n, nil
}

func TestLogsPurgePreviewPromptIOFailures(t *testing.T) {
	t.Run("preview write failure", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
		e.enableTTY()
		reader := &countingReader{}
		e.deps.Stdin = reader
		e.deps.Stderr = &logsFailWriter{failAfter: 0}
		before := logsStrictSnapshot(t, e.root)
		code, out, _ := e.run("--json", "logs", "purge")
		_, details := logsAppRequireError(t, code, out, "", 1, "io.error", "logs.purge")
		if len(details) != 1 || details["operation"] != "logs.purge" {
			t.Fatalf("preview io details = %v", details)
		}
		if reader.reads != 0 {
			t.Fatalf("preview failure read stdin %d times", reader.reads)
		}
		logsAssertUnchanged(t, "preview failure", before, logsStrictSnapshot(t, e.root))
	})

	t.Run("prompt write failure", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
		e.enableTTY()
		reader := &countingReader{}
		e.deps.Stdin = reader
		w := &logsFailWriter{failAfter: 1}
		e.deps.Stderr = w
		before := logsStrictSnapshot(t, e.root)
		code, out, _ := e.run("--json", "logs", "purge")
		_, details := logsAppRequireError(t, code, out, "", 1, "io.error", "logs.purge")
		if len(details) != 1 || details["operation"] != "logs.purge" {
			t.Fatalf("prompt write io details = %v", details)
		}
		if reader.reads != 0 {
			t.Fatalf("prompt write failure read stdin %d times", reader.reads)
		}
		if strings.Contains(w.buf.String(), "write-secret-cause") {
			t.Fatalf("prompt write leaked cause: %q", w.buf.String())
		}
		logsAssertUnchanged(t, "prompt write failure", before, logsStrictSnapshot(t, e.root))
	})

	t.Run("prompt read io failure is io.error not cancelled", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
		e.enableTTY()
		reader := &logsErrReader{err: errors.New("read-secret-cause")}
		e.deps.Stdin = reader
		before := logsStrictSnapshot(t, e.root)
		code, out, errOut := e.run("--json", "logs", "purge")
		_, details := logsAppRequireError(t, code, out, errOut, 1, "io.error", "logs.purge")
		if len(details) != 1 || details["operation"] != "logs.purge" {
			t.Fatalf("prompt read io details = %v", details)
		}
		if reader.reads == 0 {
			t.Fatal("prompt read failure reader not called")
		}
		if strings.Contains(out+errOut, "read-secret-cause") || strings.Contains(out+errOut, "read-secret") {
			t.Fatalf("prompt read failure leaked cause: %q %q", out, errOut)
		}
		logsAssertUnchanged(t, "prompt read failure", before, logsStrictSnapshot(t, e.root))
	})
}

func TestLogsPurgeContextCancellationBeforeAndAfterPrompt(t *testing.T) {
	t.Run("before preflight", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
		e.enableTTY()
		reader := &countingReader{}
		e.deps.Stdin = reader
		before := logsStrictSnapshot(t, e.root)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		e.stdout.Reset()
		e.stderr.Reset()
		code := New(e.deps).Run(ctx, []string{"--json", "logs", "purge"})
		_, details := logsAppRequireError(t, code, e.stdout.String(), e.stderr.String(), 5, "cancelled", "logs.purge")
		if len(details) != 2 || details["operation"] != "logs.purge" || details["reason"] != "context_cancelled" {
			t.Fatalf("cancel details = %v", details)
		}
		if strings.Contains(e.stderr.String(), "pscku logs purge plan") || strings.Contains(e.stderr.String(), "[y/N]") {
			t.Fatalf("cancelled before preflight emitted preview/prompt: %q", e.stderr.String())
		}
		if reader.reads != 0 {
			t.Fatalf("cancelled before preflight read stdin %d", reader.reads)
		}
		logsAssertUnchanged(t, "cancel before preflight", before, logsStrictSnapshot(t, e.root))
	})

	t.Run("after prompt confirmation", func(t *testing.T) {
		e := newTestEnv(t)
		p := logsAppSetupLayout(t, e)
		logsTestWrite(t, p.LogFile, []byte(logsValidCommandStart(1)), 0o600)
		e.enableTTY()
		ctx, cancel := context.WithCancel(context.Background())
		e.deps.Stdin = &logsCancelReader{data: "y\n", cancel: cancel}
		before := logsStrictSnapshot(t, e.root)
		e.stdout.Reset()
		e.stderr.Reset()
		code := New(e.deps).Run(ctx, []string{"--json", "logs", "purge"})
		_, details := logsAppRequireError(t, code, e.stdout.String(), e.stderr.String(), 5, "cancelled", "logs.purge")
		if len(details) != 2 || details["operation"] != "logs.purge" || details["reason"] != "context_cancelled" {
			t.Fatalf("after-prompt cancel details = %v", details)
		}
		if !strings.Contains(e.stderr.String(), "pscku logs purge plan") || !strings.Contains(e.stderr.String(), "[y/N]") {
			t.Fatalf("after-prompt cancel missing preview/prompt: %q", e.stderr.String())
		}
		logsAssertUnchanged(t, "cancel after prompt", before, logsStrictSnapshot(t, e.root))
	})
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [32]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
