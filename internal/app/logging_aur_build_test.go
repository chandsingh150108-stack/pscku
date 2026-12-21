package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"pscku/internal/buildsandbox"
	"pscku/internal/errs"
	"pscku/internal/logging"
)

type aurBuildLogClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *aurBuildLogClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *aurBuildLogClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type aurBuildLogHookWriter struct {
	buf  *bytes.Buffer
	hook func([]byte)
}

func (w *aurBuildLogHookWriter) Write(p []byte) (int, error) {
	n, err := w.buf.Write(p)
	if w.hook != nil {
		w.hook(p)
	}
	return n, err
}

var aurBuildLogEnvelopeKeys = []string{
	"schema_version", "ts", "level", "event", "app_version", "component",
	"invocation_id", "seq", "redaction_version",
}

func aurBuildLogSetup(e *testEnv, clock *aurBuildLogClock, opBuf, auditBuf *bytes.Buffer, calls *int, hook func([]byte)) {
	e.deps.AppVersion = "0.4.0-test"
	e.deps.InvocationID = logsTestInvocationID
	e.deps.Now = clock.Now
	e.deps.NewLogger = func(cfg logging.Config) (*logging.Logger, error) {
		*calls = *calls + 1
		var w io.Writer = opBuf
		if hook != nil {
			w = &aurBuildLogHookWriter{buf: opBuf, hook: hook}
		}
		return logging.New(logging.Config{
			Writer:       w,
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

func aurBuildLogRecords(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	raw := buf.String()
	if raw == "" {
		return nil
	}
	if !strings.HasSuffix(raw, "\n") {
		t.Fatalf("log buffer is not newline terminated: %q", raw)
	}
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	out := make([]map[string]any, 0, len(lines))
	for i, line := range lines {
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		var rec map[string]any
		if err := dec.Decode(&rec); err != nil {
			t.Fatalf("record %d %q: %v", i, line, err)
		}
		out = append(out, rec)
	}
	return out
}

func aurBuildLogInt(t *testing.T, rec map[string]any, key string) int64 {
	t.Helper()
	num, ok := rec[key].(json.Number)
	if !ok {
		t.Fatalf("%s = %v (%T), want number (record %v)", key, rec[key], rec[key], rec)
	}
	v, err := num.Int64()
	if err != nil {
		t.Fatalf("%s = %q is not an integer: %v", key, num.String(), err)
	}
	return v
}

func aurBuildLogAssertKeys(t *testing.T, rec map[string]any, extra ...string) {
	t.Helper()
	want := append(append([]string{}, aurBuildLogEnvelopeKeys...), extra...)
	sort.Strings(want)
	got := make([]string, 0, len(rec))
	for key := range rec {
		got = append(got, key)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("record keys = %v, want %v (record %v)", got, want, rec)
	}
}

func aurBuildLogAssertEnvelope(t *testing.T, rec map[string]any, event, level string, seq int64, ts string) {
	t.Helper()
	if rec["schema_version"] != "1" || rec["redaction_version"] != "1" {
		t.Fatalf("schema/redaction = %v/%v in %v", rec["schema_version"], rec["redaction_version"], rec)
	}
	if rec["event"] != event || rec["level"] != level {
		t.Fatalf("event/level = %v/%v, want %s/%s", rec["event"], rec["level"], event, level)
	}
	if got := aurBuildLogInt(t, rec, "seq"); got != seq {
		t.Fatalf("seq = %d, want %d", got, seq)
	}
	if rec["ts"] != ts {
		t.Fatalf("ts = %v, want %s", rec["ts"], ts)
	}
	if rec["app_version"] != "0.4.0-test" || rec["component"] != "cli" || rec["invocation_id"] != logsTestInvocationID {
		t.Fatalf("envelope metadata = app=%v component=%v invocation=%v", rec["app_version"], rec["component"], rec["invocation_id"])
	}
}

func aurBuildLogAssertStart(t *testing.T, rec map[string]any, ts string) {
	t.Helper()
	aurBuildLogAssertEnvelope(t, rec, "build.start", "INFO", 1, ts)
	aurBuildLogAssertKeys(t, rec, "sandbox", "package_base", "commit")
	if rec["sandbox"] != "bwrap" || rec["package_base"] != "foo" || rec["commit"] != testCommitA {
		t.Fatalf("build.start fields = %v", rec)
	}
}

func aurBuildLogAssertNoSecrets(t *testing.T, text string, forbidden ...string) {
	t.Helper()
	for _, value := range forbidden {
		if value == "" {
			continue
		}
		if strings.Contains(text, value) {
			t.Fatalf("log output leaked forbidden value %q: %q", value, text)
		}
	}
}

func TestAURBuildLogsSuccessFieldsOrderTimingAndPrivacy(t *testing.T) {
	files := standardReviewFiles()
	e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
	clock := &aurBuildLogClock{now: fixedNow}
	var opBuf, auditBuf bytes.Buffer
	calls := 0
	hookFired := false
	hook := func(p []byte) {
		if !hookFired && bytes.Contains(p, []byte(`"event":"build.start"`)) {
			hookFired = true
			// Simulate the start-event write taking wall-clock time. This must
			// not contribute to build.finish duration_ms.
			clock.Advance(3 * time.Second)
		}
	}
	aurBuildLogSetup(e, clock, &opBuf, &auditBuf, &calls, hook)
	saveBuildApproval(t, e, "foo", testCommitA, files)

	artifactName := "foo-1.0-1-x86_64.pkg.tar.zst"
	artifactContent := []byte("artifact-bytes-CANARY https://canary.invalid/source")
	var outputDir string
	var sawOnlyStart bool
	runner.fn = func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
		outputDir = inv.OutputDir
		records := aurBuildLogRecords(t, &opBuf)
		if len(records) != 1 || records[0]["event"] != "build.start" {
			return buildsandbox.BuildResult{}, fmt.Errorf("build.start not emitted before RunInvocation: %v", records)
		}
		sawOnlyStart = true
		clock.Advance(1500 * time.Millisecond)
		if err := os.WriteFile(filepath.Join(inv.OutputDir, artifactName), artifactContent, 0o600); err != nil {
			return buildsandbox.BuildResult{}, err
		}
		return buildsandbox.BuildResult{ExitCode: 0}, nil
	}

	code, out, errOut := e.run("--json", "aur", "build", "foo")
	if code != 0 {
		t.Fatalf("aur build exit=%d stderr=%s", code, errOut)
	}
	if env := decodeEnvelope(t, out); env["command"] != "aur.build" || env["ok"] != true {
		t.Fatalf("aur build envelope = %v", env)
	}
	if !sawOnlyStart || !hookFired {
		t.Fatalf("sawOnlyStart=%v hookFired=%v", sawOnlyStart, hookFired)
	}
	if calls != 1 {
		t.Fatalf("logger factory calls = %d, want 1", calls)
	}
	if auditBuf.Len() != 0 {
		t.Fatalf("audit stream unexpectedly written: %q", auditBuf.String())
	}

	records := aurBuildLogRecords(t, &opBuf)
	if len(records) != 2 {
		t.Fatalf("operational records = %d, want 2: %q", len(records), opBuf.String())
	}
	aurBuildLogAssertStart(t, records[0], "2026-12-20T10:00:00.000Z")

	finish := records[1]
	aurBuildLogAssertEnvelope(t, finish, "build.finish", "INFO", 2, "2026-12-20T10:00:04.500Z")
	aurBuildLogAssertKeys(t, finish, "sandbox", "result", "duration_ms", "exit_code", "artifact_count", "log_retained", "package_base", "commit")
	if finish["sandbox"] != "bwrap" || finish["package_base"] != "foo" || finish["commit"] != testCommitA ||
		finish["result"] != "success" || finish["log_retained"] != false {
		t.Fatalf("build.finish fields = %v", finish)
	}
	if got := aurBuildLogInt(t, finish, "duration_ms"); got != 1500 {
		t.Fatalf("duration_ms = %d, want 1500 (start write time must be excluded)", got)
	}
	if got := aurBuildLogInt(t, finish, "exit_code"); got != 0 {
		t.Fatalf("exit_code = %d, want 0", got)
	}
	if got := aurBuildLogInt(t, finish, "artifact_count"); got != 1 {
		t.Fatalf("artifact_count = %d, want 1", got)
	}

	logText := opBuf.String() + auditBuf.String()
	aurBuildLogAssertNoSecrets(t, logText,
		e.root, outputDir, artifactName, string(artifactContent),
		"CANARY", "PKGBUILD", ".SRCINFO", "sha256", "https://",
		"raw child", "stdout", "stderr", "target_names",
	)
	aurBuildLogAssertNoSecrets(t, out+errOut, string(artifactContent), "CANARY")
}

func TestAURBuildLogsRunnerErrorsAndExitCodeRules(t *testing.T) {
	files := standardReviewFiles()
	cases := []struct {
		name         string
		res          buildsandbox.BuildResult
		err          error
		wantCode     string
		wantExitSet  bool
		wantExitCode int64
	}{
		{
			name: "nonzero child exit included",
			res:  buildsandbox.BuildResult{ExitCode: 7},
			err: &buildsandbox.Error{
				Kind:       buildsandbox.ErrBuildFailed,
				Code:       "build.failed",
				Diagnostic: "build.failed",
				Message:    "sandboxed makepkg build failed",
				Err:        errors.New("raw child secret output https://canary.invalid/log"),
			},
			wantCode:     "build.failed",
			wantExitSet:  true,
			wantExitCode: 7,
		},
		{
			name:     "timeout negative status omitted",
			res:      buildsandbox.BuildResult{ExitCode: -1, TimedOut: true},
			err:      &buildsandbox.Error{Kind: buildsandbox.ErrBuildFailed, Code: "build.failed", Diagnostic: "build.timeout", Message: "sandboxed makepkg build timed out", Details: map[string]string{"reason": "timeout"}},
			wantCode: "build.failed",
		},
		{
			name:     "zero status with error omitted",
			res:      buildsandbox.BuildResult{ExitCode: 0},
			err:      &buildsandbox.Error{Kind: buildsandbox.ErrBuildFailed, Code: "build.failed", Diagnostic: "build.failed", Message: "sandboxed makepkg build failed"},
			wantCode: "build.failed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
			clock := &aurBuildLogClock{now: fixedNow}
			var opBuf, auditBuf bytes.Buffer
			calls := 0
			aurBuildLogSetup(e, clock, &opBuf, &auditBuf, &calls, nil)
			saveBuildApproval(t, e, "foo", testCommitA, files)
			runner.fn = func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
				records := aurBuildLogRecords(t, &opBuf)
				if len(records) != 1 || records[0]["event"] != "build.start" {
					return buildsandbox.BuildResult{}, fmt.Errorf("build.start missing before run: %v", records)
				}
				clock.Advance(400 * time.Millisecond)
				return tc.res, tc.err
			}
			code, out, errOut := e.run("--json", "aur", "build", "foo")
			if code != 1 {
				t.Fatalf("exit=%d want 1 stderr=%s", code, errOut)
			}
			if got := envelopeErrorCode(t, decodeEnvelope(t, out)); got != tc.wantCode {
				t.Fatalf("error code = %s want %s", got, tc.wantCode)
			}
			records := aurBuildLogRecords(t, &opBuf)
			if len(records) != 2 {
				t.Fatalf("records = %d want 2: %q", len(records), opBuf.String())
			}
			aurBuildLogAssertStart(t, records[0], "2026-12-20T10:00:00.000Z")
			finish := records[1]
			aurBuildLogAssertEnvelope(t, finish, "build.finish", "WARN", 2, "2026-12-20T10:00:00.400Z")
			extra := []string{"sandbox", "result", "error_code", "duration_ms", "log_retained", "package_base", "commit"}
			if tc.wantExitSet {
				extra = append(extra, "exit_code")
			}
			aurBuildLogAssertKeys(t, finish, extra...)
			if finish["result"] != "failure" || finish["error_code"] != tc.wantCode ||
				finish["log_retained"] != false || finish["sandbox"] != "bwrap" ||
				finish["package_base"] != "foo" || finish["commit"] != testCommitA {
				t.Fatalf("build.finish = %v", finish)
			}
			if got := aurBuildLogInt(t, finish, "duration_ms"); got != 400 {
				t.Fatalf("duration_ms = %d want 400", got)
			}
			if tc.wantExitSet {
				if got := aurBuildLogInt(t, finish, "exit_code"); got != tc.wantExitCode {
					t.Fatalf("exit_code = %d want %d", got, tc.wantExitCode)
				}
			} else if _, exists := finish["exit_code"]; exists {
				t.Fatalf("exit_code unexpectedly present: %v", finish)
			}
			if _, exists := finish["artifact_count"]; exists {
				t.Fatalf("artifact_count present on failure: %v", finish)
			}
			if auditBuf.Len() != 0 {
				t.Fatalf("audit stream unexpectedly written: %q", auditBuf.String())
			}
			logText := opBuf.String() + auditBuf.String()
			aurBuildLogAssertNoSecrets(t, logText, e.root, "raw child secret", "CANARY", "https://",
				"sandboxed makepkg build failed", "timed out")
			aurBuildLogAssertNoSecrets(t, out+errOut, "raw child secret", "CANARY", "https://")
		})
	}
}

func TestAURBuildLogsRunnerCancelled(t *testing.T) {
	files := standardReviewFiles()
	e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
	clock := &aurBuildLogClock{now: fixedNow}
	var opBuf, auditBuf bytes.Buffer
	calls := 0
	aurBuildLogSetup(e, clock, &opBuf, &auditBuf, &calls, nil)
	saveBuildApproval(t, e, "foo", testCommitA, files)
	runner.fn = func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
		clock.Advance(500 * time.Millisecond)
		return buildsandbox.BuildResult{ExitCode: -1}, errs.NewError(errs.CodeCancelled, "operation was canceled")
	}
	code, out, errOut := e.run("--json", "aur", "build", "foo")
	if code != 5 {
		t.Fatalf("exit=%d want 5 stderr=%s", code, errOut)
	}
	if got := envelopeErrorCode(t, decodeEnvelope(t, out)); got != "cancelled" {
		t.Fatalf("error code = %s want cancelled", got)
	}
	records := aurBuildLogRecords(t, &opBuf)
	if len(records) != 2 {
		t.Fatalf("records = %d want 2: %q", len(records), opBuf.String())
	}
	aurBuildLogAssertStart(t, records[0], "2026-12-20T10:00:00.000Z")
	finish := records[1]
	aurBuildLogAssertEnvelope(t, finish, "build.finish", "WARN", 2, "2026-12-20T10:00:00.500Z")
	aurBuildLogAssertKeys(t, finish, "sandbox", "result", "error_code", "duration_ms", "log_retained", "package_base", "commit")
	if finish["result"] != "cancelled" || finish["error_code"] != "cancelled" || finish["log_retained"] != false {
		t.Fatalf("build.finish = %v", finish)
	}
	if got := aurBuildLogInt(t, finish, "duration_ms"); got != 500 {
		t.Fatalf("duration_ms = %d want 500", got)
	}
	if _, exists := finish["exit_code"]; exists {
		t.Fatalf("exit_code unexpectedly present: %v", finish)
	}
	if _, exists := finish["artifact_count"]; exists {
		t.Fatalf("artifact_count present on cancel: %v", finish)
	}
	aurBuildLogAssertNoSecrets(t, opBuf.String()+auditBuf.String(), e.root, "operation was canceled")
}

func TestAURBuildLogsArtifactCollectionFailure(t *testing.T) {
	files := standardReviewFiles()
	e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
	clock := &aurBuildLogClock{now: fixedNow}
	var opBuf, auditBuf bytes.Buffer
	calls := 0
	aurBuildLogSetup(e, clock, &opBuf, &auditBuf, &calls, nil)
	saveBuildApproval(t, e, "foo", testCommitA, files)
	var outputDir string
	runner.fn = func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
		outputDir = inv.OutputDir
		clock.Advance(650 * time.Millisecond)
		return buildsandbox.BuildResult{ExitCode: 0}, nil // no package output collected
	}
	code, out, errOut := e.run("--json", "aur", "build", "foo")
	if code != 1 {
		t.Fatalf("exit=%d want 1 stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	if got := envelopeErrorCode(t, env); got != "build.failed" {
		t.Fatalf("error code = %s want build.failed", got)
	}
	records := aurBuildLogRecords(t, &opBuf)
	if len(records) != 2 {
		t.Fatalf("records = %d want 2: %q", len(records), opBuf.String())
	}
	aurBuildLogAssertStart(t, records[0], "2026-12-20T10:00:00.000Z")
	finish := records[1]
	aurBuildLogAssertEnvelope(t, finish, "build.finish", "WARN", 2, "2026-12-20T10:00:00.650Z")
	aurBuildLogAssertKeys(t, finish, "sandbox", "result", "error_code", "duration_ms", "exit_code", "log_retained", "package_base", "commit")
	if finish["result"] != "failure" || finish["error_code"] != "build.failed" ||
		finish["log_retained"] != false || finish["package_base"] != "foo" || finish["commit"] != testCommitA {
		t.Fatalf("build.finish = %v", finish)
	}
	if got := aurBuildLogInt(t, finish, "duration_ms"); got != 650 {
		t.Fatalf("duration_ms = %d want 650 (spans run + collection)", got)
	}
	if got := aurBuildLogInt(t, finish, "exit_code"); got != 0 {
		t.Fatalf("exit_code = %d want 0 (captured from successful run)", got)
	}
	if _, exists := finish["artifact_count"]; exists {
		t.Fatalf("artifact_count present on collection failure: %v", finish)
	}
	if auditBuf.Len() != 0 {
		t.Fatalf("audit stream unexpectedly written: %q", auditBuf.String())
	}
	aurBuildLogAssertNoSecrets(t, opBuf.String()+auditBuf.String(), e.root, outputDir,
		"build produced no package artifacts", "build.output_invalid", "CANARY")
	aurBuildLogAssertNoSecrets(t, out+errOut, e.root, outputDir, "CANARY")
}

func TestAURBuildLogsNoEventsBeforeBoundary(t *testing.T) {
	files := standardReviewFiles()

	t.Run("missing approval", func(t *testing.T) {
		e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		clock := &aurBuildLogClock{now: fixedNow}
		var opBuf, auditBuf bytes.Buffer
		calls := 0
		aurBuildLogSetup(e, clock, &opBuf, &auditBuf, &calls, nil)
		code, out, _ := e.run("--json", "aur", "build", "foo")
		if code != 5 || envelopeErrorCode(t, decodeEnvelope(t, out)) != "review.required" {
			t.Fatalf("missing approval exit/code = %d %s", code, out)
		}
		if calls != 0 || opBuf.Len() != 0 || auditBuf.Len() != 0 || runner.callCount() != 0 {
			t.Fatalf("pre-boundary approval failure emitted events: calls=%d op=%q audit=%q runner=%d",
				calls, opBuf.String(), auditBuf.String(), runner.callCount())
		}
	})

	t.Run("preflight failure", func(t *testing.T) {
		e, _, runner, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		saveBuildApproval(t, e, "foo", testCommitA, files)
		probe.setInstalled(map[string]string{})
		clock := &aurBuildLogClock{now: fixedNow}
		var opBuf, auditBuf bytes.Buffer
		calls := 0
		aurBuildLogSetup(e, clock, &opBuf, &auditBuf, &calls, nil)
		code, out, _ := e.run("--json", "aur", "build", "foo")
		if code != 1 || envelopeErrorCode(t, decodeEnvelope(t, out)) != "build.failed" {
			t.Fatalf("preflight failure exit/code = %d %s", code, out)
		}
		if calls != 0 || opBuf.Len() != 0 || auditBuf.Len() != 0 || runner.callCount() != 0 {
			t.Fatalf("pre-boundary preflight failure emitted events: calls=%d op=%q audit=%q runner=%d",
				calls, opBuf.String(), auditBuf.String(), runner.callCount())
		}
	})

	t.Run("consent declined", func(t *testing.T) {
		e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		saveBuildApproval(t, e, "foo", testCommitA, files)
		e.enableTTY()
		e.setStdin("n\n")
		clock := &aurBuildLogClock{now: fixedNow}
		var opBuf, auditBuf bytes.Buffer
		calls := 0
		aurBuildLogSetup(e, clock, &opBuf, &auditBuf, &calls, nil)
		code, out, errOut := e.run("--json", "--allow-network", "aur", "build", "foo")
		if code != 5 || envelopeErrorCode(t, decodeEnvelope(t, out)) != "cancelled" {
			t.Fatalf("consent declined exit/code = %d %s stderr=%s", code, out, errOut)
		}
		if calls != 0 || opBuf.Len() != 0 || auditBuf.Len() != 0 || runner.callCount() != 0 {
			t.Fatalf("pre-boundary consent failure emitted events: calls=%d op=%q audit=%q runner=%d",
				calls, opBuf.String(), auditBuf.String(), runner.callCount())
		}
	})

	t.Run("consent required without tty", func(t *testing.T) {
		e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		saveBuildApproval(t, e, "foo", testCommitA, files)
		clock := &aurBuildLogClock{now: fixedNow}
		var opBuf, auditBuf bytes.Buffer
		calls := 0
		aurBuildLogSetup(e, clock, &opBuf, &auditBuf, &calls, nil)
		code, out, _ := e.run("--json", "--allow-network", "aur", "build", "foo")
		if code != 5 || envelopeErrorCode(t, decodeEnvelope(t, out)) != "consent.required" {
			t.Fatalf("consent required exit/code = %d %s", code, out)
		}
		if calls != 0 || opBuf.Len() != 0 || auditBuf.Len() != 0 || runner.callCount() != 0 {
			t.Fatalf("pre-boundary consent gate emitted events: calls=%d op=%q audit=%q runner=%d",
				calls, opBuf.String(), auditBuf.String(), runner.callCount())
		}
	})
}

func TestAURBuildLoggingFactoryFailureIsNonFatal(t *testing.T) {
	files := standardReviewFiles()
	e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
	clock := &aurBuildLogClock{now: fixedNow}
	e.deps.Now = clock.Now
	calls := 0
	e.deps.NewLogger = func(logging.Config) (*logging.Logger, error) {
		calls++
		return nil, errors.New("logger factory CANARY failure")
	}
	saveBuildApproval(t, e, "foo", testCommitA, files)
	writeFakeArtifact(runner, "foo-1.0-1-x86_64.pkg.tar.zst", []byte("artifact"))
	code, out, errOut := e.run("--json", "aur", "build", "foo")
	if code != 0 {
		t.Fatalf("exit=%d want 0 stderr=%s", code, errOut)
	}
	if env := decodeEnvelope(t, out); env["ok"] != true || env["command"] != "aur.build" {
		t.Fatalf("envelope = %v", env)
	}
	if calls != 1 {
		t.Fatalf("factory calls = %d want 1", calls)
	}
	if strings.Contains(out+errOut, "CANARY") || strings.Contains(errOut, "logger factory") {
		t.Fatalf("logging failure leaked to output: out=%q err=%q", out, errOut)
	}
}
