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
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"pscku/internal/aur"
	"pscku/internal/aurreview"
	"pscku/internal/buildsandbox"
	"pscku/internal/elevation"
	"pscku/internal/errs"
	"pscku/internal/externalsource"
	"pscku/internal/logging"
	"pscku/internal/pacman"
)

const (
	extraLogAppVersion   = "0.4.0-extra-test"
	extraLogInvocationID = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
)

var extraLogCommonKeys = []string{
	"schema_version", "ts", "level", "event", "app_version", "component",
	"invocation_id", "seq", "redaction_version",
}

// extraLogWriter serializes writes into an extraLogSink and optionally invokes
// a hook after each complete write (outside the sink lock).
type extraLogWriter struct {
	sink  *extraLogSink
	audit bool
}

func (w *extraLogWriter) Write(p []byte) (int, error) {
	w.sink.mu.Lock()
	var (
		n    int
		err  error
		hook func(string)
	)
	if w.audit {
		n, err = w.sink.audit.Write(p)
		hook = w.sink.onAuditWrite
	} else {
		n, err = w.sink.op.Write(p)
		hook = w.sink.onOpWrite
	}
	w.sink.mu.Unlock()
	if hook != nil {
		hook(string(p))
	}
	return n, err
}

// extraLogSink captures logger factory construction and both structured log
// sinks in memory. It is safe for concurrent use.
type extraLogSink struct {
	mu           sync.Mutex
	op           bytes.Buffer
	audit        bytes.Buffer
	calls        int
	lastCfg      logging.Config
	onOpWrite    func(string)
	onAuditWrite func(string)
}

func (s *extraLogSink) newLogger(cfg logging.Config) (*logging.Logger, error) {
	s.mu.Lock()
	s.calls++
	s.lastCfg = cfg
	s.mu.Unlock()
	return logging.New(logging.Config{
		Writer:       &extraLogWriter{sink: s},
		AuditWriter:  &extraLogWriter{sink: s, audit: true},
		Now:          cfg.Now,
		AppVersion:   cfg.AppVersion,
		Component:    cfg.Component,
		InvocationID: cfg.InvocationID,
		Level:        cfg.Level,
		Quiet:        cfg.Quiet,
	})
}

func (s *extraLogSink) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (s *extraLogSink) config() logging.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastCfg
}

func (s *extraLogSink) opString() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.op.String()
}

func (s *extraLogSink) auditString() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.audit.String()
}

func (s *extraLogSink) setOpWriteHook(fn func(string)) {
	s.mu.Lock()
	s.onOpWrite = fn
	s.mu.Unlock()
}

func (s *extraLogSink) setAuditWriteHook(fn func(string)) {
	s.mu.Lock()
	s.onAuditWrite = fn
	s.mu.Unlock()
}

func extraLogDecodeRecords(t *testing.T, raw string) []map[string]any {
	t.Helper()
	if raw == "" {
		return nil
	}
	if !strings.HasSuffix(raw, "\n") {
		t.Fatalf("log stream is not newline terminated: %q", raw)
	}
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	out := make([]map[string]any, 0, len(lines))
	for i, line := range lines {
		if line == "" {
			t.Fatalf("log line %d is blank in %q", i+1, raw)
		}
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		var rec map[string]any
		if err := dec.Decode(&rec); err != nil {
			t.Fatalf("decode log line %d %q: %v", i+1, line, err)
		}
		out = append(out, rec)
	}
	return out
}

func extraLogRecordInt(t *testing.T, rec map[string]any, key string) int64 {
	t.Helper()
	v, ok := rec[key]
	if !ok {
		t.Fatalf("record missing integer field %q: %v", key, rec)
	}
	num, ok := v.(json.Number)
	if !ok {
		t.Fatalf("field %q = %v (%T), want JSON number", key, v, v)
	}
	n, err := num.Int64()
	if err != nil {
		t.Fatalf("field %q = %q is not an integer: %v", key, num.String(), err)
	}
	return n
}

func extraLogAssertExactKeys(t *testing.T, rec map[string]any, extra ...string) {
	t.Helper()
	want := append(append([]string{}, extraLogCommonKeys...), extra...)
	sort.Strings(want)
	got := make([]string, 0, len(rec))
	for key := range rec {
		got = append(got, key)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("record keys = %v, want %v (record=%v)", got, want, rec)
	}
}

func extraLogAssertEnvelope(t *testing.T, rec map[string]any, event, level string, seq int64, appVersion, invocationID string) {
	t.Helper()
	if rec["schema_version"] != "1" || rec["redaction_version"] != "1" {
		t.Fatalf("schema/redaction = %v/%v in %v", rec["schema_version"], rec["redaction_version"], rec)
	}
	if rec["event"] != event || rec["level"] != level {
		t.Fatalf("event/level = %v/%v, want %s/%s (%v)", rec["event"], rec["level"], event, level, rec)
	}
	if got := extraLogRecordInt(t, rec, "seq"); got != seq {
		t.Fatalf("seq = %d, want %d (%v)", got, seq, rec)
	}
	if rec["app_version"] != appVersion || rec["component"] != "cli" || rec["invocation_id"] != invocationID {
		t.Fatalf("identity fields = app=%v component=%v invocation=%v, want %s/cli/%s",
			rec["app_version"], rec["component"], rec["invocation_id"], appVersion, invocationID)
	}
	if ts, _ := rec["ts"].(string); ts == "" {
		t.Fatalf("ts missing in %v", rec)
	}
}

func extraLogAssertForbiddenFieldsAbsent(t *testing.T, raw string, fields ...string) {
	t.Helper()
	for _, field := range fields {
		if strings.Contains(raw, field) {
			t.Fatalf("log output unexpectedly contains forbidden field/text %q: %s", field, raw)
		}
	}
}

func extraLogAssertNoCanaries(t *testing.T, raw string, canaries ...string) {
	t.Helper()
	for _, canary := range canaries {
		if canary == "" {
			continue
		}
		if strings.Contains(raw, canary) {
			t.Fatalf("log output leaked canary %q: %s", canary, raw)
		}
	}
}

type extraLogClock struct {
	mu  sync.Mutex
	now time.Time
}

func newExtraLogClock(start time.Time) *extraLogClock {
	return &extraLogClock{now: start}
}

func (c *extraLogClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *extraLogClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type extraLogScenarioFactory func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string)

func extraLogPrepareIdentity(e *testEnv, factory func(logging.Config) (*logging.Logger, error)) {
	e.deps.AppVersion = extraLogAppVersion
	e.deps.InvocationID = extraLogInvocationID
	e.deps.Now = func() time.Time { return fixedNow }
	if factory != nil {
		e.deps.NewLogger = factory
	}
}

// Real-filesystem logging ownership checks compare on-disk owner UID with
// Deps.Euid, so those tests must use the host's actual non-root effective UID.
func extraLogUseRealEuid(e *testEnv) {
	e.euid = os.Geteuid()
}

func extraLogScenarioInstall(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
	t.Helper()
	e := newTestEnv(t)
	e.enableTTY()
	extraLogPrepareIdentity(e, factory)
	e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
	e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
		return elevation.Result{ExitCode: 0}, nil
	}
	return e, []string{"--json", "--yes", "install", "app"}
}

func extraLogScenarioRemove(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
	t.Helper()
	e := newTestEnv(t)
	e.enableTTY()
	extraLogPrepareIdentity(e, factory)
	e.runner.fn = removeUpgradeRunner()
	e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
		return elevation.Result{ExitCode: 0}, nil
	}
	return e, []string{"--json", "--yes", "remove", "app"}
}

func extraLogScenarioUpgrade(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
	t.Helper()
	e := newTestEnv(t)
	e.enableTTY()
	extraLogPrepareIdentity(e, factory)
	e.runner.fn = removeUpgradeRunner()
	e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
		return elevation.Result{ExitCode: 0}, nil
	}
	return e, []string{"--json", "--yes", "upgrade"}
}

func extraLogScenarioSourceAdd(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
	t.Helper()
	e := newTestEnv(t)
	extraLogPrepareIdentity(e, factory)
	fpr := strings.Repeat("a", 40)
	keyPath := sourceLogWriteKey(t, e, fpr)
	return e, []string{
		"--json", "source", "add", "extrasrc", "https://example.invalid/extrasrc/manifest.json",
		"--fingerprint", fpr, "--key-file", keyPath,
	}
}

func extraLogScenarioSourceEnable(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
	t.Helper()
	e := newTestEnv(t)
	extraLogPrepareIdentity(e, factory)
	sourceLogAddStoredSource(t, e, "extrasrc", false)
	return e, []string{"--json", "source", "enable", "extrasrc"}
}

func extraLogScenarioSourceDisable(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
	t.Helper()
	e := newTestEnv(t)
	extraLogPrepareIdentity(e, factory)
	sourceLogAddStoredSource(t, e, "extrasrc", true)
	return e, []string{"--json", "source", "disable", "extrasrc"}
}

func extraLogScenarioSourceRemove(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
	t.Helper()
	e := newTestEnv(t)
	extraLogPrepareIdentity(e, factory)
	_, keyDir, statePath := sourceLogAddStoredSource(t, e, "extrasrc", true)
	sourceLogPrepareRemoveState(t, e, "extrasrc", statePath, keyDir)
	e.enableTTY()
	e.setStdin("extrasrc\n")
	return e, []string{"--json", "source", "remove", "extrasrc"}
}

func extraLogScenarioAURReview(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
	t.Helper()
	files := standardReviewFiles()
	e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
	extraLogPrepareIdentity(e, factory)
	return e, []string{"--json", "aur", "review", "foo"}
}

func extraLogScenarioAURBuild(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
	t.Helper()
	files := standardReviewFiles()
	e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
	extraLogPrepareIdentity(e, factory)
	saveBuildApproval(t, e, "foo", testCommitA, files)
	writeFakeArtifact(runner, "foo-1.0-1-x86_64.pkg.tar.zst", []byte("extra-log-artifact"))
	return e, []string{"--json", "aur", "build", "foo"}
}

func extraLogScenarioRepair(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
	t.Helper()
	e := newTestEnv(t)
	extraLogPrepareIdentity(e, factory)
	writeRepairOperation(t, filepath.Join(e.root, "state", "pscku", "v1"), "extra-op")
	e.enableTTY()
	e.setStdin("y\n")
	return e, []string{"--json", "repair", "--checkpoint", "--quarantine"}
}

func extraLogAssertSourceSuccess(t *testing.T, sink *extraLogSink, operation string) {
	t.Helper()
	if got := sink.callCount(); got != 1 {
		t.Fatalf("logger factory calls = %d, want 1", got)
	}
	if audit := sink.auditString(); audit != "" {
		t.Fatalf("audit sink unexpectedly written: %q", audit)
	}
	recs := extraLogDecodeRecords(t, sink.opString())
	if len(recs) != 2 {
		t.Fatalf("operational records = %d, want 2: %q", len(recs), sink.opString())
	}
	extraLogAssertEnvelope(t, recs[0], "command.start", "INFO", 1, extraLogAppVersion, extraLogInvocationID)
	extraLogAssertExactKeys(t, recs[0], "operation", "target_count")
	if recs[0]["operation"] != operation || extraLogRecordInt(t, recs[0], "target_count") != 1 {
		t.Fatalf("command.start = %v", recs[0])
	}
	for _, omitted := range []string{"result", "error_code", "duration_ms", "exit_code"} {
		if _, ok := recs[0][omitted]; ok {
			t.Fatalf("command.start unexpectedly has %s: %v", omitted, recs[0])
		}
	}
	extraLogAssertEnvelope(t, recs[1], "command.finish", "INFO", 2, extraLogAppVersion, extraLogInvocationID)
	extraLogAssertExactKeys(t, recs[1], "operation", "target_count", "result", "duration_ms")
	if recs[1]["operation"] != operation || extraLogRecordInt(t, recs[1], "target_count") != 1 ||
		recs[1]["result"] != "success" {
		t.Fatalf("command.finish = %v", recs[1])
	}
	if got := extraLogRecordInt(t, recs[1], "duration_ms"); got != 0 {
		t.Fatalf("command.finish duration_ms = %d, want 0", got)
	}
}

func extraLogAssertOfficialSuccess(t *testing.T, sink *extraLogSink, operation string, targetCount int64) {
	t.Helper()
	if got := sink.callCount(); got != 1 {
		t.Fatalf("logger factory calls = %d, want 1", got)
	}
	if audit := sink.auditString(); audit != "" {
		t.Fatalf("audit sink unexpectedly written: %q", audit)
	}
	recs := extraLogDecodeRecords(t, sink.opString())
	if len(recs) != 4 {
		t.Fatalf("operational records = %d, want 4: %q", len(recs), sink.opString())
	}
	wantEvents := []string{"command.start", "transaction.start", "transaction.finish", "command.finish"}
	for i, want := range wantEvents {
		extraLogAssertEnvelope(t, recs[i], want, "INFO", int64(i+1), extraLogAppVersion, extraLogInvocationID)
	}
	extraLogAssertExactKeys(t, recs[0], "operation", "target_count")
	if recs[0]["operation"] != operation || extraLogRecordInt(t, recs[0], "target_count") != targetCount {
		t.Fatalf("command.start = %v", recs[0])
	}
	extraLogAssertExactKeys(t, recs[1], "operation", "backend", "target_count")
	if recs[1]["operation"] != operation || recs[1]["backend"] != "pacman" ||
		extraLogRecordInt(t, recs[1], "target_count") != targetCount {
		t.Fatalf("transaction.start = %v", recs[1])
	}
	extraLogAssertExactKeys(t, recs[2], "operation", "backend", "target_count", "result", "duration_ms", "exit_code")
	if recs[2]["operation"] != operation || recs[2]["backend"] != "pacman" ||
		extraLogRecordInt(t, recs[2], "target_count") != targetCount || recs[2]["result"] != "success" ||
		extraLogRecordInt(t, recs[2], "duration_ms") != 0 || extraLogRecordInt(t, recs[2], "exit_code") != 0 {
		t.Fatalf("transaction.finish = %v", recs[2])
	}
	extraLogAssertExactKeys(t, recs[3], "operation", "target_count", "result", "duration_ms")
	if recs[3]["operation"] != operation || extraLogRecordInt(t, recs[3], "target_count") != targetCount ||
		recs[3]["result"] != "success" || extraLogRecordInt(t, recs[3], "duration_ms") != 0 {
		t.Fatalf("command.finish = %v", recs[3])
	}
	for _, start := range recs[:2] {
		for _, omitted := range []string{"result", "error_code", "duration_ms", "exit_code"} {
			if _, ok := start[omitted]; ok {
				t.Fatalf("start record unexpectedly has %s: %v", omitted, start)
			}
		}
	}
}

func extraLogAssertAURReviewSuccess(t *testing.T, sink *extraLogSink) {
	t.Helper()
	if got := sink.callCount(); got != 1 {
		t.Fatalf("logger factory calls = %d, want 1", got)
	}
	if op := sink.opString(); op != "" {
		t.Fatalf("operational sink unexpectedly written: %q", op)
	}
	recs := extraLogDecodeRecords(t, sink.auditString())
	if len(recs) != 1 {
		t.Fatalf("audit records = %d, want 1: %q", len(recs), sink.auditString())
	}
	rec := recs[0]
	extraLogAssertEnvelope(t, rec, "approval.changed", "INFO", 1, extraLogAppVersion, extraLogInvocationID)
	extraLogAssertExactKeys(t, rec, "action", "approval_kind", "approval_id", "package_base", "commit")
	if rec["action"] != "approve" || rec["approval_kind"] != "aur_review" ||
		rec["approval_id"] != aurreview.ApprovalKey("foo", testCommitA) ||
		rec["package_base"] != "foo" || rec["commit"] != testCommitA {
		t.Fatalf("approval.changed fields = %v", rec)
	}
}

func extraLogAssertAURBuildSuccess(t *testing.T, sink *extraLogSink) {
	t.Helper()
	if got := sink.callCount(); got != 1 {
		t.Fatalf("logger factory calls = %d, want 1", got)
	}
	if audit := sink.auditString(); audit != "" {
		t.Fatalf("audit sink unexpectedly written: %q", audit)
	}
	recs := extraLogDecodeRecords(t, sink.opString())
	if len(recs) != 2 {
		t.Fatalf("operational records = %d, want 2: %q", len(recs), sink.opString())
	}
	extraLogAssertEnvelope(t, recs[0], "build.start", "INFO", 1, extraLogAppVersion, extraLogInvocationID)
	extraLogAssertExactKeys(t, recs[0], "sandbox", "package_base", "commit")
	if recs[0]["sandbox"] != "bwrap" || recs[0]["package_base"] != "foo" || recs[0]["commit"] != testCommitA {
		t.Fatalf("build.start = %v", recs[0])
	}
	extraLogAssertEnvelope(t, recs[1], "build.finish", "INFO", 2, extraLogAppVersion, extraLogInvocationID)
	extraLogAssertExactKeys(t, recs[1], "sandbox", "package_base", "commit", "result", "duration_ms", "exit_code", "artifact_count", "log_retained")
	if recs[1]["sandbox"] != "bwrap" || recs[1]["package_base"] != "foo" || recs[1]["commit"] != testCommitA ||
		recs[1]["result"] != "success" || recs[1]["log_retained"] != false {
		t.Fatalf("build.finish = %v", recs[1])
	}
	if got := extraLogRecordInt(t, recs[1], "duration_ms"); got != 0 {
		t.Fatalf("build.finish duration_ms = %d, want 0", got)
	}
	if got := extraLogRecordInt(t, recs[1], "exit_code"); got != 0 {
		t.Fatalf("build.finish exit_code = %d, want 0", got)
	}
	if got := extraLogRecordInt(t, recs[1], "artifact_count"); got != 1 {
		t.Fatalf("build.finish artifact_count = %d, want 1", got)
	}
}

func TestExtraLoggingEligibleSuccessMatrix(t *testing.T) {
	cases := []struct {
		name   string
		setup  extraLogScenarioFactory
		assert func(*testing.T, *extraLogSink)
	}{
		{"official install", extraLogScenarioInstall, func(t *testing.T, s *extraLogSink) { extraLogAssertOfficialSuccess(t, s, "install", 1) }},
		{"official remove", extraLogScenarioRemove, func(t *testing.T, s *extraLogSink) { extraLogAssertOfficialSuccess(t, s, "remove", 1) }},
		{"official upgrade", extraLogScenarioUpgrade, func(t *testing.T, s *extraLogSink) { extraLogAssertOfficialSuccess(t, s, "upgrade", 1) }},
		{"source add", extraLogScenarioSourceAdd, func(t *testing.T, s *extraLogSink) { extraLogAssertSourceSuccess(t, s, "source.add") }},
		{"source enable", extraLogScenarioSourceEnable, func(t *testing.T, s *extraLogSink) { extraLogAssertSourceSuccess(t, s, "source.enable") }},
		{"source disable", extraLogScenarioSourceDisable, func(t *testing.T, s *extraLogSink) { extraLogAssertSourceSuccess(t, s, "source.disable") }},
		{"source remove", extraLogScenarioSourceRemove, func(t *testing.T, s *extraLogSink) { extraLogAssertSourceSuccess(t, s, "source.remove") }},
		{"aur review", extraLogScenarioAURReview, extraLogAssertAURReviewSuccess},
		{"aur build", extraLogScenarioAURBuild, extraLogAssertAURBuildSuccess},
		{"repair", extraLogScenarioRepair, func(t *testing.T, s *extraLogSink) {
			if got := s.callCount(); got != 1 {
				t.Fatalf("logger factory calls = %d, want 1", got)
			}
			if audit := s.auditString(); audit != "" {
				t.Fatalf("audit sink unexpectedly written: %q", audit)
			}
			recs := extraLogDecodeRecords(t, s.opString())
			if len(recs) != 2 {
				t.Fatalf("operational records = %d, want 2: %q", len(recs), s.opString())
			}
			extraLogAssertEnvelope(t, recs[0], "command.start", "INFO", 1, extraLogAppVersion, extraLogInvocationID)
			extraLogAssertExactKeys(t, recs[0], "operation", "target_count")
			if recs[0]["operation"] != "repair" || extraLogRecordInt(t, recs[0], "target_count") != 2 {
				t.Fatalf("repair command.start = %v", recs[0])
			}
			extraLogAssertEnvelope(t, recs[1], "command.finish", "INFO", 2, extraLogAppVersion, extraLogInvocationID)
			extraLogAssertExactKeys(t, recs[1], "operation", "target_count", "result", "duration_ms")
			if recs[1]["operation"] != "repair" || extraLogRecordInt(t, recs[1], "target_count") != 2 ||
				recs[1]["result"] != "success" || extraLogRecordInt(t, recs[1], "duration_ms") != 0 {
				t.Fatalf("repair command.finish = %v", recs[1])
			}
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sink := &extraLogSink{}
			e, argv := tc.setup(t, sink.newLogger)
			code, out, errOut := e.run(argv...)
			if code != 0 {
				t.Fatalf("exit=%d want 0 stdout=%q stderr=%q", code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if env["ok"] != true {
				t.Fatalf("envelope = %v", env)
			}
			tc.assert(t, sink)
			cfg := sink.config()
			if cfg.Dir == "" || cfg.Component != logging.ComponentCLI ||
				cfg.AppVersion != extraLogAppVersion || cfg.InvocationID != extraLogInvocationID ||
				cfg.Writer != nil || cfg.AuditWriter != nil || cfg.Level != "" ||
				cfg.Quiet || cfg.Disabled || cfg.LockWait != 0 ||
				cfg.Operational != (logging.Rotation{}) || cfg.Audit != (logging.Rotation{}) {
				t.Fatalf("logger factory config = %+v", cfg)
			}
			if cfg.Now == nil || cfg.Euid == nil {
				t.Fatalf("logger factory config missing Now/Euid: %+v", cfg)
			}
			if cfg.Now().Unix() != fixedNow.Unix() || cfg.Euid() != os.Geteuid() {
				t.Fatalf("logger factory config Now/Euid = %v/%d, want Unix=%d Euid=%d", cfg.Now(), cfg.Euid(), fixedNow.Unix(), os.Geteuid())
			}
		})
	}
}

func extraLogRunWithContext(e *testEnv, ctx context.Context, argv ...string) (int, string, string) {
	e.stdout.Reset()
	e.stderr.Reset()
	code := New(e.deps).Run(ctx, argv)
	return code, e.stdout.String(), e.stderr.String()
}

func extraLogAssertOfficialStarts(t *testing.T, recs []map[string]any) {
	t.Helper()
	extraLogAssertEnvelope(t, recs[0], "command.start", "INFO", 1, extraLogAppVersion, extraLogInvocationID)
	extraLogAssertExactKeys(t, recs[0], "operation", "target_count")
	if recs[0]["operation"] != "install" || extraLogRecordInt(t, recs[0], "target_count") != 1 {
		t.Fatalf("command.start = %v", recs[0])
	}
	extraLogAssertEnvelope(t, recs[1], "transaction.start", "INFO", 2, extraLogAppVersion, extraLogInvocationID)
	extraLogAssertExactKeys(t, recs[1], "operation", "backend", "target_count")
	if recs[1]["operation"] != "install" || recs[1]["backend"] != "pacman" ||
		extraLogRecordInt(t, recs[1], "target_count") != 1 {
		t.Fatalf("transaction.start = %v", recs[1])
	}
}

func extraLogAssertOfficialFailure(t *testing.T, sink *extraLogSink, result, errorCode string, durationMS int64, hasDuration bool, exitCode *int64) []map[string]any {
	t.Helper()
	if got := sink.callCount(); got != 1 {
		t.Fatalf("logger factory calls = %d, want 1", got)
	}
	if audit := sink.auditString(); audit != "" {
		t.Fatalf("audit sink unexpectedly written: %q", audit)
	}
	recs := extraLogDecodeRecords(t, sink.opString())
	if len(recs) != 4 {
		t.Fatalf("operational records = %d, want 4: %q", len(recs), sink.opString())
	}
	extraLogAssertOfficialStarts(t, recs)
	extraLogAssertEnvelope(t, recs[2], "transaction.finish", "WARN", 3, extraLogAppVersion, extraLogInvocationID)
	transactionKeys := []string{"operation", "backend", "target_count", "result", "error_code"}
	if hasDuration {
		transactionKeys = append(transactionKeys, "duration_ms")
	}
	if exitCode != nil {
		transactionKeys = append(transactionKeys, "exit_code")
	}
	extraLogAssertExactKeys(t, recs[2], transactionKeys...)
	if recs[2]["operation"] != "install" || recs[2]["backend"] != "pacman" ||
		extraLogRecordInt(t, recs[2], "target_count") != 1 || recs[2]["result"] != result ||
		recs[2]["error_code"] != errorCode {
		t.Fatalf("transaction.finish = %v", recs[2])
	}
	if hasDuration {
		if got := extraLogRecordInt(t, recs[2], "duration_ms"); got != durationMS {
			t.Fatalf("transaction.finish duration_ms = %d, want %d", got, durationMS)
		}
	} else if _, ok := recs[2]["duration_ms"]; ok {
		t.Fatalf("transaction.finish unexpectedly has duration_ms: %v", recs[2])
	}
	if exitCode != nil {
		if got := extraLogRecordInt(t, recs[2], "exit_code"); got != *exitCode {
			t.Fatalf("transaction.finish exit_code = %d, want %d", got, *exitCode)
		}
	} else if _, ok := recs[2]["exit_code"]; ok {
		t.Fatalf("transaction.finish unexpectedly has exit_code: %v", recs[2])
	}

	extraLogAssertEnvelope(t, recs[3], "command.finish", "WARN", 4, extraLogAppVersion, extraLogInvocationID)
	commandKeys := []string{"operation", "target_count", "result", "error_code"}
	if hasDuration {
		commandKeys = append(commandKeys, "duration_ms")
	}
	extraLogAssertExactKeys(t, recs[3], commandKeys...)
	if recs[3]["operation"] != "install" || extraLogRecordInt(t, recs[3], "target_count") != 1 ||
		recs[3]["result"] != result || recs[3]["error_code"] != errorCode {
		t.Fatalf("command.finish = %v", recs[3])
	}
	if hasDuration {
		if got := extraLogRecordInt(t, recs[3], "duration_ms"); got != durationMS {
			t.Fatalf("command.finish duration_ms = %d, want %d", got, durationMS)
		}
	} else if _, ok := recs[3]["duration_ms"]; ok {
		t.Fatalf("command.finish unexpectedly has duration_ms: %v", recs[3])
	}
	if _, ok := recs[3]["exit_code"]; ok {
		t.Fatalf("command.finish unexpectedly has exit_code: %v", recs[3])
	}
	return recs
}

func TestExtraLoggingOfficialOutcomeErrorCodeAndExitRules(t *testing.T) {
	int64Ptr := func(v int64) *int64 { return &v }
	cases := []struct {
		name         string
		runErr       error
		result       elevation.Result
		wantExit     int
		wantEnvCode  string
		wantResult   string
		wantErrCode  string
		wantDuration bool
		durationMS   int64
		wantExitCode *int64
	}{
		{
			name:         "helper nonzero exit without run error",
			result:       elevation.Result{ExitCode: 7},
			wantExit:     1,
			wantEnvCode:  errs.CodeTransactionFailed,
			wantResult:   "failure",
			wantErrCode:  errs.CodeTransactionFailed,
			wantDuration: true,
			durationMS:   420,
			wantExitCode: int64Ptr(7),
		},
		{
			name:         "run error cancelled omits zero exit",
			runErr:       context.Canceled,
			result:       elevation.Result{ExitCode: 0},
			wantExit:     5,
			wantEnvCode:  errs.CodeCancelled,
			wantResult:   "cancelled",
			wantErrCode:  errs.CodeCancelled,
			wantDuration: true,
			durationMS:   75,
		},
		{
			name:         "generic run error maps runtime error omits zero exit",
			runErr:       errors.New("EXTRA_LOG_RAW_RUN_ERROR https://canary.invalid/secret"),
			result:       elevation.Result{ExitCode: 0},
			wantExit:     1,
			wantEnvCode:  errs.CodeRuntimeError,
			wantResult:   "failure",
			wantErrCode:  errs.CodeRuntimeError,
			wantDuration: true,
			durationMS:   75,
		},
		{
			name:         "generic run error negative signal exit omitted",
			runErr:       errors.New("EXTRA_LOG_SIGNAL_ERROR"),
			result:       elevation.Result{ExitCode: -15},
			wantExit:     1,
			wantEnvCode:  errs.CodeRuntimeError,
			wantResult:   "failure",
			wantErrCode:  errs.CodeRuntimeError,
			wantDuration: true,
			durationMS:   75,
		},
		{
			name: "typed run error with positive child exit included",
			runErr: &elevation.Error{
				Kind: elevation.ErrExit, Code: errs.CodeTransactionFailed,
				Exit: elevation.CanonicalExitRuntime, Op: "elevate", ProcessExit: 9,
			},
			result:       elevation.Result{ExitCode: 9},
			wantExit:     1,
			wantEnvCode:  errs.CodeTransactionFailed,
			wantResult:   "failure",
			wantErrCode:  errs.CodeTransactionFailed,
			wantDuration: true,
			durationMS:   75,
			wantExitCode: int64Ptr(9),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := newExtraLogClock(fixedNow)
			e := newTestEnv(t)
			e.enableTTY()
			extraLogPrepareIdentity(e, nil)
			e.deps.Now = clock.Now
			sink := &extraLogSink{}
			e.deps.NewLogger = sink.newLogger
			e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
				clock.Advance(time.Duration(tc.durationMS) * time.Millisecond)
				return tc.result, tc.runErr
			}

			code, out, errOut := e.run("--json", "--yes", "install", "app")
			if code != tc.wantExit {
				t.Fatalf("exit=%d want %d stdout=%q stderr=%q", code, tc.wantExit, out, errOut)
			}
			if got := envelopeErrorCode(t, decodeEnvelope(t, out)); got != tc.wantEnvCode {
				t.Fatalf("envelope error code = %s, want %s", got, tc.wantEnvCode)
			}
			recs := extraLogAssertOfficialFailure(t, sink, tc.wantResult, tc.wantErrCode, tc.durationMS, tc.wantDuration, tc.wantExitCode)
			raw := sink.opString() + sink.auditString()
			extraLogAssertNoCanaries(t, raw, "EXTRA_LOG_RAW_RUN_ERROR", "EXTRA_LOG_SIGNAL_ERROR", "canary.invalid", "/secret")
			extraLogAssertForbiddenFieldsAbsent(t, raw, `"target_names"`, `"path"`, `"source_id"`, `"package_base"`, `"commit"`)
			if strings.Contains(out+errOut, "EXTRA_LOG_RAW_RUN_ERROR") || strings.Contains(out+errOut, "EXTRA_LOG_SIGNAL_ERROR") {
				t.Fatalf("raw run error leaked to output: out=%q err=%q", out, errOut)
			}
			if len(recs) != 4 {
				t.Fatalf("records = %d", len(recs))
			}
		})
	}
}

func TestExtraLoggingSourcePostBoundaryFailures(t *testing.T) {
	t.Run("store error after start", func(t *testing.T) {
		e := newTestEnv(t)
		extraLogPrepareIdentity(e, nil)
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		fpr := strings.Repeat("b", 40)
		keyPath := sourceLogWriteKey(t, e, fpr)
		regPath, _ := sourceLogSetupRegistry(t, e)
		sourceLogBreakRegistryLock(t, regPath)

		code, out, errOut := e.run("--json", "source", "add", "extrafail",
			"https://example.invalid/extrafail/manifest.json", "--fingerprint", fpr, "--key-file", keyPath)
		if code != 3 {
			t.Fatalf("exit=%d want 3 stderr=%s out=%s", code, errOut, out)
		}
		if got := envelopeErrorCode(t, decodeEnvelope(t, out)); got != "config.permission" {
			t.Fatalf("envelope code = %s, want config.permission", got)
		}
		if got := sink.callCount(); got != 1 {
			t.Fatalf("logger factory calls = %d, want 1", got)
		}
		if audit := sink.auditString(); audit != "" {
			t.Fatalf("audit sink unexpectedly written: %q", audit)
		}
		recs := extraLogDecodeRecords(t, sink.opString())
		if len(recs) != 2 {
			t.Fatalf("records = %d, want 2: %q", len(recs), sink.opString())
		}
		extraLogAssertEnvelope(t, recs[0], "command.start", "INFO", 1, extraLogAppVersion, extraLogInvocationID)
		extraLogAssertExactKeys(t, recs[0], "operation", "target_count")
		if recs[0]["operation"] != "source.add" || extraLogRecordInt(t, recs[0], "target_count") != 1 {
			t.Fatalf("command.start = %v", recs[0])
		}
		extraLogAssertEnvelope(t, recs[1], "command.finish", "WARN", 2, extraLogAppVersion, extraLogInvocationID)
		extraLogAssertExactKeys(t, recs[1], "operation", "target_count", "result", "error_code", "duration_ms")
		if recs[1]["operation"] != "source.add" || extraLogRecordInt(t, recs[1], "target_count") != 1 ||
			recs[1]["result"] != "failure" || recs[1]["error_code"] != "config.permission" ||
			extraLogRecordInt(t, recs[1], "duration_ms") != 0 {
			t.Fatalf("command.finish = %v", recs[1])
		}
		extraLogAssertNoCanaries(t, sink.opString(), "extrafail", keyPath, e.root, "sources.json")
	})

	t.Run("cancelled lock release after mutation", func(t *testing.T) {
		sourceLogInstallLockSeam(t, context.Canceled)
		e := newTestEnv(t)
		extraLogPrepareIdentity(e, nil)
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		fpr := strings.Repeat("c", 40)
		keyPath := sourceLogWriteKey(t, e, fpr)

		code, out, errOut := e.run("--json", "source", "add", "extracancel",
			"https://example.invalid/extracancel/manifest.json", "--fingerprint", fpr, "--key-file", keyPath)
		if code != 5 {
			t.Fatalf("exit=%d want 5 stderr=%s out=%s", code, errOut, out)
		}
		if got := envelopeErrorCode(t, decodeEnvelope(t, out)); got != "cancelled" {
			t.Fatalf("envelope code = %s, want cancelled", got)
		}
		if got := sink.callCount(); got != 1 {
			t.Fatalf("logger factory calls = %d, want 1", got)
		}
		if audit := sink.auditString(); audit != "" {
			t.Fatalf("audit sink unexpectedly written: %q", audit)
		}
		recs := extraLogDecodeRecords(t, sink.opString())
		if len(recs) != 2 {
			t.Fatalf("records = %d, want 2: %q", len(recs), sink.opString())
		}
		extraLogAssertEnvelope(t, recs[0], "command.start", "INFO", 1, extraLogAppVersion, extraLogInvocationID)
		extraLogAssertExactKeys(t, recs[0], "operation", "target_count")
		extraLogAssertEnvelope(t, recs[1], "command.finish", "WARN", 2, extraLogAppVersion, extraLogInvocationID)
		extraLogAssertExactKeys(t, recs[1], "operation", "target_count", "result", "error_code", "duration_ms")
		if recs[1]["operation"] != "source.add" || extraLogRecordInt(t, recs[1], "target_count") != 1 ||
			recs[1]["result"] != "cancelled" || recs[1]["error_code"] != "cancelled" ||
			extraLogRecordInt(t, recs[1], "duration_ms") != 0 {
			t.Fatalf("command.finish = %v", recs[1])
		}
		extraLogAssertNoCanaries(t, sink.opString(), "extracancel", keyPath, e.root, "sources.json")
	})
}

func extraLogAssertBuildStart(t *testing.T, rec map[string]any) {
	t.Helper()
	extraLogAssertEnvelope(t, rec, "build.start", "INFO", 1, extraLogAppVersion, extraLogInvocationID)
	extraLogAssertExactKeys(t, rec, "sandbox", "package_base", "commit")
	if rec["sandbox"] != "bwrap" || rec["package_base"] != "foo" || rec["commit"] != testCommitA {
		t.Fatalf("build.start = %v", rec)
	}
}

func extraLogAssertBuildFinishFailure(t *testing.T, sink *extraLogSink, result, errorCode string, durationMS int64, exitCode *int64) map[string]any {
	t.Helper()
	if got := sink.callCount(); got != 1 {
		t.Fatalf("logger factory calls = %d, want 1", got)
	}
	if audit := sink.auditString(); audit != "" {
		t.Fatalf("audit sink unexpectedly written: %q", audit)
	}
	recs := extraLogDecodeRecords(t, sink.opString())
	if len(recs) != 2 {
		t.Fatalf("records = %d, want 2: %q", len(recs), sink.opString())
	}
	extraLogAssertBuildStart(t, recs[0])
	finish := recs[1]
	extraLogAssertEnvelope(t, finish, "build.finish", "WARN", 2, extraLogAppVersion, extraLogInvocationID)
	keys := []string{"sandbox", "package_base", "commit", "result", "error_code", "duration_ms", "log_retained"}
	if exitCode != nil {
		keys = append(keys, "exit_code")
	}
	extraLogAssertExactKeys(t, finish, keys...)
	if finish["sandbox"] != "bwrap" || finish["package_base"] != "foo" || finish["commit"] != testCommitA ||
		finish["result"] != result || finish["error_code"] != errorCode || finish["log_retained"] != false {
		t.Fatalf("build.finish = %v", finish)
	}
	if got := extraLogRecordInt(t, finish, "duration_ms"); got != durationMS {
		t.Fatalf("build.finish duration_ms = %d, want %d", got, durationMS)
	}
	if exitCode != nil {
		if got := extraLogRecordInt(t, finish, "exit_code"); got != *exitCode {
			t.Fatalf("build.finish exit_code = %d, want %d", got, *exitCode)
		}
	} else if _, ok := finish["exit_code"]; ok {
		t.Fatalf("build.finish unexpectedly has exit_code: %v", finish)
	}
	if _, ok := finish["artifact_count"]; ok {
		t.Fatalf("build.finish failure unexpectedly has artifact_count: %v", finish)
	}
	return finish
}

func TestExtraLoggingAURBuildOutcomeRules(t *testing.T) {
	int64Ptr := func(v int64) *int64 { return &v }
	cases := []struct {
		name         string
		runner       func(context.Context, buildsandbox.Invocation) (buildsandbox.BuildResult, error)
		wantExit     int
		wantEnvCode  string
		wantResult   string
		wantErrCode  string
		durationMS   int64
		wantExitCode *int64
		collectFail  bool
		canaries     []string
		outCanaries  []string
	}{
		{
			name: "nonzero child exit failure",
			runner: func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
				return buildsandbox.BuildResult{ExitCode: 7}, &buildsandbox.Error{
					Kind: buildsandbox.ErrBuildFailed, Code: "build.failed", Diagnostic: "build.failed",
					Message: "sandboxed makepkg build failed",
					Err:     errors.New("EXTRA_LOG_BUILD_RAW_CANARY https://canary.invalid/build"),
				}
			},
			wantExit:     1,
			wantEnvCode:  "build.failed",
			wantResult:   "failure",
			wantErrCode:  "build.failed",
			durationMS:   400,
			wantExitCode: int64Ptr(7),
			canaries:     []string{"EXTRA_LOG_BUILD_RAW_CANARY", "canary.invalid", "https://"},
			outCanaries:  []string{"EXTRA_LOG_BUILD_RAW_CANARY", "canary.invalid", "https://"},
		},
		{
			name: "timeout negative status omits exit code",
			runner: func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
				return buildsandbox.BuildResult{ExitCode: -1, TimedOut: true}, &buildsandbox.Error{
					Kind: buildsandbox.ErrBuildFailed, Code: "build.failed", Diagnostic: "build.timeout",
					Message: "sandboxed makepkg build timed out",
					Details: map[string]string{"reason": "timeout"},
				}
			},
			wantExit:    1,
			wantEnvCode: "build.failed",
			wantResult:  "failure",
			wantErrCode: "build.failed",
			durationMS:  400,
			canaries:    []string{"timed out", "timeout"},
		},
		{
			name: "cancelled runner result",
			runner: func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
				return buildsandbox.BuildResult{ExitCode: -1}, errs.NewError(errs.CodeCancelled, "operation was cancelled")
			},
			wantExit:    5,
			wantEnvCode: "cancelled",
			wantResult:  "cancelled",
			wantErrCode: "cancelled",
			durationMS:  500,
			canaries:    []string{"operation was cancelled"},
		},
		{
			name: "artifact collection failure keeps zero child exit",
			runner: func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
				return buildsandbox.BuildResult{ExitCode: 0}, nil // no artifact written
			},
			wantExit:     1,
			wantEnvCode:  "build.failed",
			wantResult:   "failure",
			wantErrCode:  "build.failed",
			durationMS:   650,
			wantExitCode: int64Ptr(0),
			collectFail:  true,
			canaries:     []string{"build produced no package artifacts", "build.output_invalid"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := standardReviewFiles()
			e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
			clock := newExtraLogClock(fixedNow)
			extraLogPrepareIdentity(e, nil)
			e.deps.Now = clock.Now
			sink := &extraLogSink{}
			e.deps.NewLogger = sink.newLogger
			saveBuildApproval(t, e, "foo", testCommitA, files)
			runner.fn = func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
				clock.Advance(time.Duration(tc.durationMS) * time.Millisecond)
				return tc.runner(ctx, inv)
			}

			code, out, errOut := e.run("--json", "aur", "build", "foo")
			if code != tc.wantExit {
				t.Fatalf("exit=%d want %d stderr=%s stdout=%s", code, tc.wantExit, errOut, out)
			}
			if got := envelopeErrorCode(t, decodeEnvelope(t, out)); got != tc.wantEnvCode {
				t.Fatalf("envelope code = %s, want %s", got, tc.wantEnvCode)
			}
			extraLogAssertBuildFinishFailure(t, sink, tc.wantResult, tc.wantErrCode, tc.durationMS, tc.wantExitCode)
			raw := sink.opString() + sink.auditString()
			extraLogAssertNoCanaries(t, raw, tc.canaries...)
			extraLogAssertNoCanaries(t, raw, e.root)
			extraLogAssertForbiddenFieldsAbsent(t, raw, `"path"`, `"source_id"`, `"url_origin"`, `"target_names"`)
			extraLogAssertNoCanaries(t, out+errOut, tc.outCanaries...)
		})
	}
}

type extraLogOnReadReader struct {
	data   []byte
	pos    int
	fired  bool
	onRead func()
}

func (r *extraLogOnReadReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	if r.pos >= len(r.data) && !r.fired {
		r.fired = true
		if r.onRead != nil {
			r.onRead()
		}
	}
	return n, nil
}

func extraLogAssertRepairFinish(t *testing.T, sink *extraLogSink, result, errorCode string) {
	t.Helper()
	if got := sink.callCount(); got != 1 {
		t.Fatalf("logger factory calls = %d, want 1", got)
	}
	if audit := sink.auditString(); audit != "" {
		t.Fatalf("audit sink unexpectedly written: %q", audit)
	}
	recs := extraLogDecodeRecords(t, sink.opString())
	if len(recs) != 2 {
		t.Fatalf("records = %d, want 2: %q", len(recs), sink.opString())
	}
	extraLogAssertEnvelope(t, recs[0], "command.start", "INFO", 1, extraLogAppVersion, extraLogInvocationID)
	extraLogAssertExactKeys(t, recs[0], "operation", "target_count")
	if recs[0]["operation"] != "repair" || extraLogRecordInt(t, recs[0], "target_count") != 1 {
		t.Fatalf("repair command.start = %v", recs[0])
	}
	extraLogAssertEnvelope(t, recs[1], "command.finish", "WARN", 2, extraLogAppVersion, extraLogInvocationID)
	keys := []string{"operation", "target_count", "result", "duration_ms"}
	if result != "success" {
		keys = append(keys, "error_code")
	}
	extraLogAssertExactKeys(t, recs[1], keys...)
	if recs[1]["operation"] != "repair" || extraLogRecordInt(t, recs[1], "target_count") != 1 ||
		recs[1]["result"] != result {
		t.Fatalf("repair command.finish = %v", recs[1])
	}
	if result != "success" && recs[1]["error_code"] != errorCode {
		t.Fatalf("repair command.finish error_code = %v, want %s", recs[1]["error_code"], errorCode)
	}
	if got := extraLogRecordInt(t, recs[1], "duration_ms"); got != 0 {
		t.Fatalf("repair command.finish duration_ms = %d, want 0", got)
	}
}

func TestExtraLoggingRepairPostConfirmationOutcomes(t *testing.T) {
	t.Run("post-confirm failure logs start and failure finish", func(t *testing.T) {
		e := newTestEnv(t)
		extraLogPrepareIdentity(e, nil)
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		stateV1 := filepath.Join(e.root, "state", "pscku", "v1")
		writeRepairOperation(t, stateV1, "extra-repair-fail")
		eventPath := filepath.Join(stateV1, "ops", "extra-repair-fail", "events", "00000001.json")
		e.enableTTY()
		e.deps.Stdin = &extraLogOnReadReader{
			data: []byte("y\n"),
			onRead: func() {
				if err := os.WriteFile(eventPath, []byte("EXTRA_LOG_REPAIR_CORRUPT_CANARY"), 0o600); err != nil {
					t.Errorf("corrupt repair event: %v", err)
				}
			},
		}

		code, out, errOut := e.run("--json", "repair", "--checkpoint")
		if code != 1 {
			t.Fatalf("exit=%d want 1 stderr=%s out=%s", code, errOut, out)
		}
		if got := envelopeErrorCode(t, decodeEnvelope(t, out)); got != "state.corrupt" {
			t.Fatalf("envelope code = %s, want state.corrupt", got)
		}
		extraLogAssertRepairFinish(t, sink, "failure", "state.corrupt")
		raw := sink.opString() + sink.auditString()
		extraLogAssertNoCanaries(t, raw, "extra-repair-fail", "EXTRA_LOG_REPAIR_CORRUPT_CANARY", e.root)
		extraLogAssertForbiddenFieldsAbsent(t, raw, `"path"`, `"operation_id"`, `"target_names"`, `"package_base"`)
	})

	t.Run("post-confirm cancellation logs cancelled finish", func(t *testing.T) {
		e := newTestEnv(t)
		extraLogPrepareIdentity(e, nil)
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		writeRepairOperation(t, filepath.Join(e.root, "state", "pscku", "v1"), "extra-repair-cancel")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		e.enableTTY()
		e.deps.Stdin = &extraLogOnReadReader{data: []byte("y\n"), onRead: cancel}

		code, out, errOut := extraLogRunWithContext(e, ctx, "--json", "repair", "--checkpoint")
		if code != 5 {
			t.Fatalf("exit=%d want 5 stderr=%s out=%s", code, errOut, out)
		}
		if got := envelopeErrorCode(t, decodeEnvelope(t, out)); got != "cancelled" {
			t.Fatalf("envelope code = %s, want cancelled", got)
		}
		extraLogAssertRepairFinish(t, sink, "cancelled", "cancelled")
		extraLogAssertNoCanaries(t, sink.opString()+sink.auditString(), "extra-repair-cancel", e.root)
	})

	t.Run("pre-confirmation decline emits nothing", func(t *testing.T) {
		e := newTestEnv(t)
		extraLogPrepareIdentity(e, nil)
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		writeRepairOperation(t, filepath.Join(e.root, "state", "pscku", "v1"), "extra-repair-decline")
		e.enableTTY()
		e.setStdin("n\n")

		code, out, _ := e.run("--json", "repair", "--checkpoint")
		if code != 5 {
			t.Fatalf("exit=%d want 5", code)
		}
		if got := envelopeErrorCode(t, decodeEnvelope(t, out)); got != "cancelled" {
			t.Fatalf("envelope code = %s, want cancelled", got)
		}
		if sink.callCount() != 0 || sink.opString() != "" || sink.auditString() != "" {
			t.Fatalf("declined repair logged: calls=%d op=%q audit=%q", sink.callCount(), sink.opString(), sink.auditString())
		}
	})
}

func extraOfficialReadOnlyRunner() func(context.Context, string, ...string) (pacman.Result, error) {
	return func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if name != "pacman" {
			return pacman.Result{ExitCode: 1}, nil
		}
		switch {
		case containsArg(args, "-Ss"):
			return pacman.Result{Stdout: "core/app 1.0-1\n    Fast app\n"}, nil
		case containsArg(args, "-Si"):
			if containsArg(args, "app") {
				return pacman.Result{Stdout: infoBlock("core", "app", "1.0-1", "x86_64")}, nil
			}
			return pacman.Result{ExitCode: 1, Stderr: "error: target not found: missing\n"}, nil
		case containsArg(args, "-Q"):
			return pacman.Result{Stdout: "app 1.0-1\nzlib 1.3-1\n"}, nil
		case containsArg(args, "-Qu"):
			return pacman.Result{Stdout: "app 1.0-1 -> 2.0-1 [ignored]\n"}, nil
		default:
			return pacman.Result{ExitCode: 1, Stderr: "unexpected pacman invocation"}, nil
		}
	}
}

func extraLogExcludedEnv(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) *testEnv {
	t.Helper()
	e := newTestEnv(t)
	extraLogPrepareIdentity(e, factory)
	return e
}

type extraExcludedCase struct {
	name     string
	setup    extraLogScenarioFactory
	wantExit int
	wantCode string
}

func extraLogAssertNoLogArtifacts(t *testing.T, e *testEnv) {
	t.Helper()
	p := logsTestPaths(t, e)
	if _, err := os.Lstat(p.LogsDir); !os.IsNotExist(err) {
		t.Fatalf("excluded command created logs directory %q: %v", p.LogsDir, err)
	}
	err := filepath.Walk(e.root, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		base := filepath.Base(path)
		if path == p.LogsDir ||
			base == logging.FileName || base == logging.AuditFileName ||
			strings.HasPrefix(base, logging.FileName+".") ||
			strings.HasPrefix(base, logging.AuditFileName+".") {
			t.Fatalf("excluded command created log artifact %q", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk test root: %v", err)
	}
}

func TestExtraLoggingExcludedCommandsZeroFactoryAndNoLogs(t *testing.T) {
	badConfigSetup := func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
		e := extraLogExcludedEnv(t, factory)
		e.enableTTY()
		e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
		bad := filepath.Join(t.TempDir(), "bad-extra-config.json")
		fileMode600(t, bad, "{not-valid-json")
		return e, []string{"--json", "--yes", "--config", bad, "install", "app"}
	}

	cases := []extraExcludedCase{
		{name: "help", wantExit: 0, setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			return extraLogExcludedEnv(t, factory), []string{"--json", "help"}
		}},
		{name: "version", wantExit: 0, setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			return extraLogExcludedEnv(t, factory), []string{"--json", "version"}
		}},
		{name: "unknown command", wantExit: 2, wantCode: "usage.unknown_command", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			return extraLogExcludedEnv(t, factory), []string{"--json", "bogus"}
		}},
		{name: "read-only search", wantExit: 0, setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.runner.fn = extraOfficialReadOnlyRunner()
			return e, []string{"--json", "--source", "official", "search", "app"}
		}},
		{name: "read-only info", wantExit: 0, setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.runner.fn = extraOfficialReadOnlyRunner()
			return e, []string{"--json", "--source", "official", "info", "app"}
		}},
		{name: "read-only list", wantExit: 0, setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.runner.fn = extraOfficialReadOnlyRunner()
			return e, []string{"--json", "list"}
		}},
		{name: "read-only upgradeable", wantExit: 0, setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.runner.fn = extraOfficialReadOnlyRunner()
			return e, []string{"--json", "upgradeable"}
		}},
		{name: "read-only doctor", wantExit: 0, setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.deps.Doctor = newTestDoctor(t, e, "linux")
			return e, []string{"--json", "doctor"}
		}},
		{name: "read-only source list", wantExit: 0, setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			sourceLogSetupRegistry(t, e)
			return e, []string{"--json", "source", "list"}
		}},
		{name: "read-only aur search", wantExit: 0, setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
				return []aur.Package{{ID: 1, Name: "alpha", PackageBase: "alpha", Version: "1-1", Description: "desc"}}, nil
			}
			return e, []string{"--json", "aur", "search", "alpha"}
		}},
		{name: "read-only aur info", wantExit: 0, setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.aur.infoFn = func(ctx context.Context, names ...string) ([]aur.Package, error) {
				return []aur.Package{{ID: 1, Name: "alpha", PackageBase: "alpha", Version: "1-1", Description: "desc"}}, nil
			}
			return e, []string{"--json", "aur", "info", "alpha"}
		}},
		{name: "cache status", wantExit: 0, setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			return extraLogExcludedEnv(t, factory), []string{"--json", "cache", "status"}
		}},
		{name: "cache verify", wantExit: 0, setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			return extraLogExcludedEnv(t, factory), []string{"--json", "cache", "verify"}
		}},
		{name: "cache prune dry-run", wantExit: 0, setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			return extraLogExcludedEnv(t, factory), []string{"--json", "cache", "prune", "--dry-run"}
		}},
		{name: "cache prune real non-tty refusal", wantExit: 5, wantCode: "consent.required", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			return extraLogExcludedEnv(t, factory), []string{"--json", "cache", "prune"}
		}},
		{name: "logs status", wantExit: 0, setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			return extraLogExcludedEnv(t, factory), []string{"--json", "logs", "status"}
		}},
		{name: "logs show", wantExit: 0, setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			return extraLogExcludedEnv(t, factory), []string{"--json", "logs", "show"}
		}},
		{name: "logs purge dry-run", wantExit: 0, setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			return extraLogExcludedEnv(t, factory), []string{"--json", "logs", "purge", "--dry-run"}
		}},
		{name: "logs purge real non-tty refusal", wantExit: 5, wantCode: "consent.required", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			return extraLogExcludedEnv(t, factory), []string{"--json", "logs", "purge"}
		}},
		{name: "logs purge real declined", wantExit: 5, wantCode: "cancelled", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.enableTTY()
			e.setStdin("n\n")
			return e, []string{"--json", "logs", "purge"}
		}},
		{name: "aur install fail-closed", wantExit: 5, wantCode: "policy.verified_staging_unavailable", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			return extraLogExcludedEnv(t, factory), []string{"--json", "aur", "install", "foo"}
		}},
		{name: "dry-run install", wantExit: 0, setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.enableTTY()
			e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			return e, []string{"--json", "--dry-run", "install", "app"}
		}},
		{name: "dry-run remove", wantExit: 0, setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.enableTTY()
			e.runner.fn = removeUpgradeRunner()
			return e, []string{"--json", "--dry-run", "remove", "app"}
		}},
		{name: "offline refusal", wantExit: 3, wantCode: "offline.refused", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.enableTTY()
			e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			return e, []string{"--json", "--offline", "install", "app"}
		}},
		{name: "root override refusal", wantExit: 5, wantCode: "policy.root_override_denied", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.enableTTY()
			e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			return e, []string{"--json", "--root", "/tmp/pscku-extra-root", "install", "app"}
		}},
		{name: "euid zero mutation refusal", wantExit: 5, wantCode: "policy.root_execution_denied", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.enableTTY()
			e.euid = 0
			e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			return e, []string{"--json", "install", "app"}
		}},
		{name: "euid zero read-only refusal", wantExit: 5, wantCode: "policy.root_execution_denied", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.euid = 0
			e.runner.fn = extraOfficialReadOnlyRunner()
			return e, []string{"--json", "list"}
		}},
		{name: "non-tty mutation refusal", wantExit: 5, wantCode: "policy.unattended_unsupported", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			return e, []string{"--json", "--yes", "install", "app"}
		}},
		{name: "malformed config refusal", wantExit: 3, setup: badConfigSetup},
		{name: "missing elevation boundary", wantExit: 3, wantCode: "elevation.unavailable", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.enableTTY()
			e.deps.Elevation = nil
			e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			return e, []string{"--json", "--yes", "install", "app"}
		}},
		{name: "plan error missing remove target", wantExit: 4, wantCode: "package.not_found", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.enableTTY()
			e.runner.fn = removeUpgradeRunner()
			return e, []string{"--json", "--yes", "remove", "missing"}
		}},
		{name: "stale plan digest", wantExit: 5, wantCode: "plan.stale", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.enableTTY()
			e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			return e, []string{"--json", "--yes", "--plan-digest", "sha256:" + strings.Repeat("0", 64), "install", "app"}
		}},
		{name: "revalidation drift", wantExit: 5, wantCode: "plan.stale", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.enableTTY()
			calls := 0
			e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
				if containsArg(args, "-Si") {
					calls++
					version := "1.0-1"
					if calls > 1 {
						version = "2.0-1"
					}
					return pacman.Result{Stdout: infoBlock("core", "app", version, "x86_64")}, nil
				}
				if containsArg(args, "-Q") {
					return pacman.Result{Stdout: ""}, nil
				}
				return pacman.Result{ExitCode: 1}, nil
			}
			return e, []string{"--json", "--yes", "install", "app"}
		}},
		{name: "declined official mutation confirmation", wantExit: 5, wantCode: "cancelled", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			e.enableTTY()
			e.setStdin("n\n")
			e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			return e, []string{"--json", "install", "app"}
		}},
		{name: "source add invalid id", wantExit: 2, wantCode: "usage.invalid_argument", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			return e, []string{"--json", "source", "add", "Bad_ID", "https://example.invalid/x/manifest.json", "--fingerprint", strings.Repeat("a", 40)}
		}},
		{name: "source add duplicate", wantExit: 5, wantCode: "source.exists", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			sourceLogAddStoredSource(t, e, "dup", true)
			return e, []string{"--json", "source", "add", "dup", "https://example.invalid/dup/manifest.json", "--fingerprint", strings.Repeat("a", 40)}
		}},
		{name: "source enable missing", wantExit: 4, wantCode: "source.not_found", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			sourceLogSetupRegistry(t, e)
			return e, []string{"--json", "source", "enable", "missing"}
		}},
		{name: "source remove declined confirmation", wantExit: 5, wantCode: "cancelled", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			_, keyDir, statePath := sourceLogAddStoredSource(t, e, "declinesrc", true)
			sourceLogPrepareRemoveState(t, e, "declinesrc", statePath, keyDir)
			e.enableTTY()
			e.setStdin("wrong-id\n")
			return e, []string{"--json", "source", "remove", "declinesrc"}
		}},
		{name: "aur review declined approval", wantExit: 5, wantCode: "cancelled", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			files := standardReviewFiles()
			e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
			extraLogPrepareIdentity(e, factory)
			e.setStdin("no\n")
			return e, []string{"--json", "aur", "review", "foo"}
		}},
		{name: "aur review offline", wantExit: 3, wantCode: "source.unavailable", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			files := standardReviewFiles()
			e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
			extraLogPrepareIdentity(e, factory)
			return e, []string{"--json", "--offline", "aur", "review", "foo"}
		}},
		{name: "aur build missing approval", wantExit: 5, wantCode: "review.required", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			files := standardReviewFiles()
			e, _, _, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
			extraLogPrepareIdentity(e, factory)
			return e, []string{"--json", "aur", "build", "foo"}
		}},
		{name: "aur build preflight failure", wantExit: 1, wantCode: "build.failed", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			files := standardReviewFiles()
			e, _, _, probe := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
			extraLogPrepareIdentity(e, factory)
			saveBuildApproval(t, e, "foo", testCommitA, files)
			probe.setInstalled(map[string]string{})
			return e, []string{"--json", "aur", "build", "foo"}
		}},
		{name: "aur build network consent declined", wantExit: 5, wantCode: "cancelled", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			files := standardReviewFiles()
			e, _, _, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
			extraLogPrepareIdentity(e, factory)
			saveBuildApproval(t, e, "foo", testCommitA, files)
			e.enableTTY()
			e.setStdin("n\n")
			return e, []string{"--json", "--allow-network", "aur", "build", "foo"}
		}},
		{name: "repair non-tty consent refusal", wantExit: 5, wantCode: "consent.required", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			writeRepairOperation(t, filepath.Join(e.root, "state", "pscku", "v1"), "extra-excluded-repair")
			return e, []string{"--json", "repair", "--checkpoint"}
		}},
		{name: "repair declined confirmation", wantExit: 5, wantCode: "cancelled", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			writeRepairOperation(t, filepath.Join(e.root, "state", "pscku", "v1"), "extra-excluded-repair")
			e.enableTTY()
			e.setStdin("n\n")
			return e, []string{"--json", "repair", "--checkpoint"}
		}},
		{name: "repair pre-confirm validation failure", wantExit: 4, wantCode: "state.operation_not_found", setup: func(t *testing.T, factory func(logging.Config) (*logging.Logger, error)) (*testEnv, []string) {
			e := extraLogExcludedEnv(t, factory)
			writeRepairOperation(t, filepath.Join(e.root, "state", "pscku", "v1"), "extra-excluded-repair")
			e.enableTTY()
			e.setStdin("y\n")
			return e, []string{"--json", "repair", "--acknowledge-operation", "missing-op", "--resolution", "no-change-verified"}
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sink := &extraLogSink{}
			e, argv := tc.setup(t, sink.newLogger)
			code, out, errOut := e.run(argv...)
			if code != tc.wantExit {
				t.Fatalf("exit=%d want %d stdout=%q stderr=%q", code, tc.wantExit, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if tc.wantExit == 0 {
				if env["ok"] != true {
					t.Fatalf("success envelope = %v", env)
				}
			} else {
				gotCode := envelopeErrorCode(t, env)
				if tc.wantCode != "" && gotCode != tc.wantCode {
					t.Fatalf("error code = %s, want %s", gotCode, tc.wantCode)
				}
				if gotCode == "" {
					t.Fatalf("empty error code in envelope %v", env)
				}
			}
			if got := sink.callCount(); got != 0 {
				t.Fatalf("excluded command called logger factory %d times", got)
			}
			if got := sink.opString() + sink.auditString(); got != "" {
				t.Fatalf("excluded command wrote log records: %q", got)
			}
			extraLogAssertNoLogArtifacts(t, e)
		})
	}
}

type extraLogFailWriter struct{}

func (extraLogFailWriter) Write([]byte) (int, error) {
	return 0, errors.New("EXTRA_LOG_WRITER_CANARY")
}

type extraLogShortWriter struct{}

func (extraLogShortWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return len(p) / 2, nil
}

func extraLogModeFactory(mode string, calls *int, sink *extraLogSink) func(logging.Config) (*logging.Logger, error) {
	return func(cfg logging.Config) (*logging.Logger, error) {
		*calls++
		base := logging.Config{
			Now:          cfg.Now,
			AppVersion:   cfg.AppVersion,
			Component:    cfg.Component,
			InvocationID: cfg.InvocationID,
			Level:        cfg.Level,
			Quiet:        cfg.Quiet,
		}
		switch mode {
		case "valid":
			base.Writer = &extraLogWriter{sink: sink}
			base.AuditWriter = &extraLogWriter{sink: sink, audit: true}
			return logging.New(base)
		case "disabled":
			base.Disabled = true
			base.Dir = cfg.Dir
			return logging.New(base)
		case "nil":
			return nil, nil
		case "error":
			return nil, errors.New("EXTRA_LOG_FACTORY_CANARY")
		case "failing-writer":
			base.Writer = extraLogFailWriter{}
			base.AuditWriter = extraLogFailWriter{}
			return logging.New(base)
		case "short-writer":
			base.Writer = extraLogShortWriter{}
			base.AuditWriter = extraLogShortWriter{}
			return logging.New(base)
		default:
			return nil, fmt.Errorf("unknown extra logger mode %q", mode)
		}
	}
}

func extraLogNormalizeOutput(e *testEnv, s string) string {
	if e == nil || e.root == "" {
		return s
	}
	return strings.ReplaceAll(s, e.root, "<EXTRA_TEST_ROOT>")
}

func TestExtraLoggingInjectedFactoryNonFatalModes(t *testing.T) {
	scenarios := []struct {
		name  string
		setup extraLogScenarioFactory
	}{
		{"official install", extraLogScenarioInstall},
		{"source add", extraLogScenarioSourceAdd},
		{"source remove", extraLogScenarioSourceRemove},
		{"aur review", extraLogScenarioAURReview},
		{"aur build", extraLogScenarioAURBuild},
		{"repair", extraLogScenarioRepair},
	}

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			run := func(mode string) (*testEnv, int, string, string, int, *extraLogSink) {
				calls := 0
				sink := &extraLogSink{}
				e, argv := sc.setup(t, extraLogModeFactory(mode, &calls, sink))
				code, out, errOut := e.run(argv...)
				return e, code, out, errOut, calls, sink
			}

			refEnv, refCode, refOut, refErr, refCalls, _ := run("valid")
			if refCalls != 1 {
				t.Fatalf("reference logger factory calls = %d, want 1", refCalls)
			}
			if refCode != 0 {
				t.Fatalf("reference exit=%d stdout=%q stderr=%q", refCode, refOut, refErr)
			}
			if refEnv == nil {
				t.Fatal("reference env missing")
			}
			refOutNorm := extraLogNormalizeOutput(refEnv, refOut)
			refErrNorm := extraLogNormalizeOutput(refEnv, refErr)
			extraLogAssertNoLogArtifacts(t, refEnv)

			for _, mode := range []string{"disabled", "nil", "error", "failing-writer", "short-writer"} {
				t.Run(mode, func(t *testing.T) {
					e, code, out, errOut, calls, _ := run(mode)
					if calls != 1 {
						t.Fatalf("logger factory calls = %d, want 1", calls)
					}
					if code != refCode {
						t.Fatalf("exit changed under logging failure: got %d want %d (stdout=%q stderr=%q)", code, refCode, out, errOut)
					}
					if got, want := extraLogNormalizeOutput(e, out), refOutNorm; got != want {
						t.Fatalf("stdout changed under %s logging: got %q want %q", mode, got, want)
					}
					if got, want := extraLogNormalizeOutput(e, errOut), refErrNorm; got != want {
						t.Fatalf("stderr changed under %s logging: got %q want %q", mode, got, want)
					}
					extraLogAssertNoCanaries(t, out+errOut, "EXTRA_LOG_FACTORY_CANARY", "EXTRA_LOG_WRITER_CANARY")
					extraLogAssertNoLogArtifacts(t, e)
				})
			}
		})
	}
}

func extraLogAssertPrivacyClean(t *testing.T, raw string, canaries, forbidden []string) {
	t.Helper()
	extraLogAssertNoCanaries(t, raw, canaries...)
	extraLogAssertForbiddenFieldsAbsent(t, raw, forbidden...)
}

func TestExtraLoggingPrivacyCanariesAcrossEligibleHandlers(t *testing.T) {
	t.Run("official mutation", func(t *testing.T) {
		clock := newExtraLogClock(fixedNow)
		e := newTestEnv(t)
		e.enableTTY()
		extraLogPrepareIdentity(e, nil)
		e.deps.Now = clock.Now
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		const envCanary = "EXTRA_CANARY_ENV_91af"
		e.env["EXTRA_CANARY_ENV"] = envCanary
		const targetCanary = "extracanarypkg"
		e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
			if containsArg(args, "-Si") {
				return pacman.Result{Stdout: infoBlock("core", targetCanary, "1.0-1", "x86_64")}, nil
			}
			if containsArg(args, "-Q") {
				return pacman.Result{Stdout: ""}, nil
			}
			return pacman.Result{ExitCode: 1}, nil
		}
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			clock.Advance(30 * time.Millisecond)
			return elevation.Result{ExitCode: 0}, errors.New("EXTRA_CANARY_RAW_ERROR https://user:pass@canary.invalid/path?token=canarytoken /home/canarypath")
		}

		code, out, errOut := e.run("--json", "--yes", "install", targetCanary)
		if code != 1 {
			t.Fatalf("exit=%d want 1 stdout=%q stderr=%q", code, out, errOut)
		}
		if got := envelopeErrorCode(t, decodeEnvelope(t, out)); got != errs.CodeRuntimeError {
			t.Fatalf("envelope code = %s, want runtime.error", got)
		}
		if got := sink.callCount(); got != 1 {
			t.Fatalf("logger factory calls = %d, want 1", got)
		}
		raw := sink.opString() + sink.auditString()
		extraLogAssertPrivacyClean(t, raw,
			[]string{targetCanary, envCanary, "EXTRA_CANARY_RAW_ERROR", "https://", "canary.invalid", "/home/canarypath", "canarytoken", e.root, "--yes"},
			[]string{`"target_names"`, `"path"`, `"source_id"`, `"url_origin"`, `"package_base"`, `"commit"`})
		extraLogAssertNoCanaries(t, out+errOut, "EXTRA_CANARY_RAW_ERROR", "canary.invalid", "canarytoken", "/home/canarypath", envCanary)
	})

	t.Run("source add", func(t *testing.T) {
		e := newTestEnv(t)
		extraLogPrepareIdentity(e, nil)
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		fpr := strings.Repeat("e", 40)
		keyPath := sourceLogWriteKey(t, e, fpr)
		const id = "extracanarysrc"
		const location = "https://example.invalid/extrapasscanary/extraquerycanary/manifest.json"
		code, out, errOut := e.run("--json", "source", "add", id, location, "--fingerprint", fpr, "--key-file", keyPath)
		if code != 0 {
			t.Fatalf("exit=%d want 0 stdout=%q stderr=%q", code, out, errOut)
		}
		if got := sink.callCount(); got != 1 {
			t.Fatalf("logger factory calls = %d, want 1", got)
		}
		raw := sink.opString() + sink.auditString()
		extraLogAssertPrivacyClean(t, raw,
			[]string{id, "extrapasscanary", "extraquerycanary", "example.invalid", keyPath, e.root, fpr, strings.ToUpper(fpr), "manifest.json", "sources.json"},
			[]string{`"source_id"`, `"url_origin"`, `"path"`, `"target_names"`, `"package_base"`, `"commit"`})
	})

	sourceToggleCases := []struct {
		name   string
		enable bool
	}{
		{"source enable", true},
		{"source disable", false},
	}
	for _, tc := range sourceToggleCases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			extraLogPrepareIdentity(e, nil)
			sink := &extraLogSink{}
			e.deps.NewLogger = sink.newLogger
			const id = "extracanarysrc"
			regPath, keyDir, statePath := sourceLogAddStoredSource(t, e, id, !tc.enable)
			sub := "disable"
			if tc.enable {
				sub = "enable"
			}
			code, out, errOut := e.run("--json", "source", sub, id)
			if code != 0 {
				t.Fatalf("exit=%d want 0 stdout=%q stderr=%q", code, out, errOut)
			}
			if got := sink.callCount(); got != 1 {
				t.Fatalf("logger factory calls = %d, want 1", got)
			}
			raw := sink.opString() + sink.auditString()
			extraLogAssertPrivacyClean(t, raw,
				[]string{id, e.root, regPath, "sources.json", "keyrings", statePath, keyDir},
				[]string{`"source_id"`, `"url_origin"`, `"path"`, `"target_names"`, `"package_base"`, `"commit"`})
		})
	}

	t.Run("source remove", func(t *testing.T) {
		e := newTestEnv(t)
		extraLogPrepareIdentity(e, nil)
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		const id = "extracanarysrc"
		regPath, keyDir, statePath := sourceLogAddStoredSource(t, e, id, true)
		sourceLogPrepareRemoveState(t, e, id, statePath, keyDir)
		e.enableTTY()
		e.setStdin(id + "\n")
		code, out, errOut := e.run("--json", "source", "remove", id)
		if code != 0 {
			t.Fatalf("exit=%d want 0 stdout=%q stderr=%q", code, out, errOut)
		}
		if got := sink.callCount(); got != 1 {
			t.Fatalf("logger factory calls = %d, want 1", got)
		}
		raw := sink.opString() + sink.auditString()
		extraLogAssertPrivacyClean(t, raw,
			[]string{id, e.root, regPath, keyDir, statePath, "sources.json", "keyrings", "consents", "source.state"},
			[]string{`"source_id"`, `"url_origin"`, `"path"`, `"target_names"`, `"package_base"`, `"commit"`})
	})

	t.Run("aur review", func(t *testing.T) {
		const (
			contentCanary = "EXTRA_AUR_REVIEW_CONTENT_CANARY_5c1d9e"
			pathCanary    = "extra-canary-path-8b2f"
		)
		files := standardReviewFiles()
		files["PKGBUILD"] = fakeGitFile{
			mode:    "100644",
			content: []byte("pkgname=foo\npkgver=1.0\n# " + contentCanary + "\n"),
		}
		files["share/"+pathCanary+".txt"] = fakeGitFile{mode: "100644", content: []byte(contentCanary + "\n")}
		e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		extraLogPrepareIdentity(e, nil)
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		code, out, errOut := e.run("--json", "aur", "review", "foo")
		if code != 0 {
			t.Fatalf("exit=%d want 0 stdout=%q stderr=%q", code, out, errOut)
		}
		if got := sink.callCount(); got != 1 {
			t.Fatalf("logger factory calls = %d, want 1", got)
		}
		if op := sink.opString(); op != "" {
			t.Fatalf("aur review wrote operational records: %q", op)
		}
		extraLogAssertPrivacyClean(t, sink.auditString(),
			[]string{contentCanary, pathCanary, "PKGBUILD", e.root},
			[]string{`"path"`, `"source_id"`, `"url_origin"`, `"target_names"`, `"operation"`, `"error_code"`, `"result"`})
	})

	t.Run("aur build success", func(t *testing.T) {
		const (
			contentCanary = "EXTRA_AUR_BUILD_CONTENT_CANARY_4d7e"
			pathCanary    = "extra-build-canary-path-1a2b"
		)
		files := standardReviewFiles()
		files["PKGBUILD"] = fakeGitFile{
			mode:    "100644",
			content: []byte("pkgname=foo\npkgver=1.0\n# " + contentCanary + "\n"),
		}
		files["share/"+pathCanary+".txt"] = fakeGitFile{mode: "100644", content: []byte(contentCanary + "\n")}
		e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		extraLogPrepareIdentity(e, nil)
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		saveBuildApproval(t, e, "foo", testCommitA, files)
		artifactName := "foo-1.0-1-x86_64.pkg.tar.zst"
		artifactContent := []byte(contentCanary + " https://canary.invalid/source")
		var outputDir string
		runner.fn = func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
			outputDir = inv.OutputDir
			if err := os.WriteFile(filepath.Join(inv.OutputDir, artifactName), artifactContent, 0o600); err != nil {
				return buildsandbox.BuildResult{}, err
			}
			return buildsandbox.BuildResult{ExitCode: 0}, nil
		}
		code, out, errOut := e.run("--json", "aur", "build", "foo")
		if code != 0 {
			t.Fatalf("exit=%d want 0 stdout=%q stderr=%q", code, out, errOut)
		}
		if got := sink.callCount(); got != 1 {
			t.Fatalf("logger factory calls = %d, want 1", got)
		}
		raw := sink.opString() + sink.auditString()
		extraLogAssertPrivacyClean(t, raw,
			[]string{contentCanary, pathCanary, artifactName, string(artifactContent), "canary.invalid", "https://", outputDir, e.root, "PKGBUILD", ".SRCINFO"},
			[]string{`"path"`, `"source_id"`, `"url_origin"`, `"target_names"`, `"artifact_sha256"`, `"filename"`})
	})

	t.Run("aur build runner error", func(t *testing.T) {
		files := standardReviewFiles()
		e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		extraLogPrepareIdentity(e, nil)
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		saveBuildApproval(t, e, "foo", testCommitA, files)
		runner.fn = func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
			return buildsandbox.BuildResult{ExitCode: 7}, &buildsandbox.Error{
				Kind: buildsandbox.ErrBuildFailed, Code: "build.failed", Diagnostic: "build.failed",
				Message: "EXTRA_AUR_BUILD_RAW_MESSAGE_CANARY",
				Err:     errors.New("EXTRA_AUR_BUILD_RAW_CAUSE_CANARY https://canary.invalid/log /home/canary-build-path"),
			}
		}
		code, out, errOut := e.run("--json", "aur", "build", "foo")
		if code != 1 {
			t.Fatalf("exit=%d want 1 stdout=%q stderr=%q", code, out, errOut)
		}
		if got := sink.callCount(); got != 1 {
			t.Fatalf("logger factory calls = %d, want 1", got)
		}
		raw := sink.opString() + sink.auditString()
		extraLogAssertPrivacyClean(t, raw,
			[]string{"EXTRA_AUR_BUILD_RAW_MESSAGE_CANARY", "EXTRA_AUR_BUILD_RAW_CAUSE_CANARY", "canary.invalid", "https://", "/home/canary-build-path", e.root},
			[]string{`"path"`, `"source_id"`, `"target_names"`, `"artifact_sha256"`})
	})

	t.Run("repair failure payload", func(t *testing.T) {
		e := newTestEnv(t)
		extraLogPrepareIdentity(e, nil)
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		stateV1 := filepath.Join(e.root, "state", "pscku", "v1")
		const opID = "extracanaryop"
		writeRepairOperation(t, stateV1, opID)
		eventPath := filepath.Join(stateV1, "ops", opID, "events", "00000001.json")
		e.enableTTY()
		e.deps.Stdin = &extraLogOnReadReader{
			data: []byte("y\n"),
			onRead: func() {
				if err := os.WriteFile(eventPath, []byte("EXTRA_CANARY_REPAIR_EVENT_PAYLOAD"), 0o600); err != nil {
					t.Errorf("corrupt repair event: %v", err)
				}
			},
		}
		code, out, errOut := e.run("--json", "repair", "--checkpoint")
		if code != 1 {
			t.Fatalf("exit=%d want 1 stdout=%q stderr=%q", code, out, errOut)
		}
		if got := sink.callCount(); got != 1 {
			t.Fatalf("logger factory calls = %d, want 1", got)
		}
		raw := sink.opString() + sink.auditString()
		extraLogAssertPrivacyClean(t, raw,
			[]string{opID, "EXTRA_CANARY_REPAIR_EVENT_PAYLOAD", stateV1, e.root, "events/", "ops/", "checkpoint.json"},
			[]string{`"path"`, `"operation_id"`, `"target_names"`, `"package_base"`, `"commit"`})
	})
}

func extraLogAssertPrivatePath(t *testing.T, path string, want os.FileMode, isDir bool) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("%s is a symlink", path)
	}
	if isDir != info.IsDir() {
		t.Fatalf("%s directory=%v want %v (mode=%v)", path, info.IsDir(), isDir, info.Mode())
	}
	if !isDir && !info.Mode().IsRegular() {
		t.Fatalf("%s is not a regular file: %v", path, info.Mode())
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode = %04o, want %04o", path, got, want)
	}
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		t.Fatalf("%s has special mode bits: %v", path, info.Mode())
	}
}

func extraLogAssertPathAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("%s exists or lstat failed: %v", path, err)
	}
}

func TestExtraLoggingRealFilesystemAndStateRootRules(t *testing.T) {
	realFactory := func(calls *int) func(logging.Config) (*logging.Logger, error) {
		return func(cfg logging.Config) (*logging.Logger, error) {
			*calls++
			return logging.New(cfg)
		}
	}

	t.Run("missing state root creates private logs layout and operational files only", func(t *testing.T) {
		e := newTestEnv(t)
		extraLogUseRealEuid(e)
		e.enableTTY()
		extraLogPrepareIdentity(e, nil)
		calls := 0
		e.deps.NewLogger = realFactory(&calls)
		e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			return elevation.Result{ExitCode: 0}, nil
		}
		p := logsTestPaths(t, e)
		extraLogAssertPathAbsent(t, p.LogsDir)

		code, out, errOut := e.run("--json", "--yes", "install", "app")
		if code != 0 {
			t.Fatalf("exit=%d want 0 stdout=%q stderr=%q", code, out, errOut)
		}
		if env := decodeEnvelope(t, out); env["ok"] != true {
			t.Fatalf("envelope = %v", env)
		}
		if calls != 1 {
			t.Fatalf("logger factory calls = %d, want 1", calls)
		}
		extraLogAssertPrivatePath(t, p.StateBase, 0o700, true)
		extraLogAssertPrivatePath(t, p.StateRoot, 0o700, true)
		extraLogAssertPrivatePath(t, p.LogsDir, 0o700, true)
		extraLogAssertPrivatePath(t, p.LogFile, 0o600, false)
		extraLogAssertPrivatePath(t, p.LogFile+".lock", 0o600, false)
		extraLogAssertPathAbsent(t, p.AuditLog)
		extraLogAssertPathAbsent(t, p.AuditLog+".lock")
		extraLogAssertPathAbsent(t, p.StateV1Dir)

		raw, err := os.ReadFile(p.LogFile)
		if err != nil {
			t.Fatalf("read operational log: %v", err)
		}
		recs := extraLogDecodeRecords(t, string(raw))
		if len(recs) != 4 {
			t.Fatalf("operational records = %d, want 4: %s", len(recs), raw)
		}
		wantEvents := []string{"command.start", "transaction.start", "transaction.finish", "command.finish"}
		for i, want := range wantEvents {
			extraLogAssertEnvelope(t, recs[i], want, "INFO", int64(i+1), extraLogAppVersion, extraLogInvocationID)
		}
		extraLogAssertOfficialSuccessFromRecords := func() {
			extraLogAssertExactKeys(t, recs[0], "operation", "target_count")
			extraLogAssertExactKeys(t, recs[1], "operation", "backend", "target_count")
			extraLogAssertExactKeys(t, recs[2], "operation", "backend", "target_count", "result", "duration_ms", "exit_code")
			extraLogAssertExactKeys(t, recs[3], "operation", "target_count", "result", "duration_ms")
			if recs[2]["result"] != "success" || recs[3]["result"] != "success" {
				t.Fatalf("finish records = %v / %v", recs[2], recs[3])
			}
		}
		extraLogAssertOfficialSuccessFromRecords()
	})

	t.Run("existing unsafe state root is skipped without repair or logs", func(t *testing.T) {
		e := newTestEnv(t)
		extraLogUseRealEuid(e)
		e.enableTTY()
		extraLogPrepareIdentity(e, nil)
		calls := 0
		e.deps.NewLogger = realFactory(&calls)
		e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			return elevation.Result{ExitCode: 0}, nil
		}
		p := logsTestPaths(t, e)
		logsTestMkdir(t, p.StateBase, 0o700)
		logsTestMkdir(t, p.StateRoot, 0o755)

		code, out, errOut := e.run("--json", "--yes", "install", "app")
		if code != 0 {
			t.Fatalf("exit=%d want 0 stdout=%q stderr=%q", code, out, errOut)
		}
		if env := decodeEnvelope(t, out); env["ok"] != true {
			t.Fatalf("envelope = %v", env)
		}
		if calls != 1 {
			t.Fatalf("logger factory calls = %d, want 1", calls)
		}
		if e.elev.callCount() != 1 {
			t.Fatalf("elevation calls = %d, want 1", e.elev.callCount())
		}
		extraLogAssertPathAbsent(t, p.LogsDir)
		extraLogAssertPrivatePath(t, p.StateRoot, 0o755, true)
		extraLogAssertNoLogArtifacts(t, e)
		if strings.Contains(out+errOut, "unsafe") || strings.Contains(out+errOut, "logging") {
			t.Fatalf("logging path failure leaked to output: out=%q err=%q", out, errOut)
		}
	})

	t.Run("existing symlinked logs directory is skipped without fallback", func(t *testing.T) {
		e := newTestEnv(t)
		extraLogUseRealEuid(e)
		e.enableTTY()
		extraLogPrepareIdentity(e, nil)
		calls := 0
		e.deps.NewLogger = realFactory(&calls)
		e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			return elevation.Result{ExitCode: 0}, nil
		}
		p := logsTestPaths(t, e)
		logsTestMkdir(t, p.StateBase, 0o700)
		logsTestMkdir(t, p.StateRoot, 0o700)
		outside := filepath.Join(e.root, "outside-extra-logs")
		logsTestMkdir(t, outside, 0o700)
		if err := os.Symlink(outside, p.LogsDir); err != nil {
			t.Fatalf("symlink logs dir: %v", err)
		}

		code, out, errOut := e.run("--json", "--yes", "install", "app")
		if code != 0 {
			t.Fatalf("exit=%d want 0 stdout=%q stderr=%q", code, out, errOut)
		}
		if env := decodeEnvelope(t, out); env["ok"] != true {
			t.Fatalf("envelope = %v", env)
		}
		if calls != 1 {
			t.Fatalf("logger factory calls = %d, want 1", calls)
		}
		info, err := os.Lstat(p.LogsDir)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("logs dir symlink changed: info=%v err=%v", info, err)
		}
		if target, rerr := os.Readlink(p.LogsDir); rerr != nil || target != outside {
			t.Fatalf("logs dir symlink target changed: %q err=%v", target, rerr)
		}
		entries, err := os.ReadDir(outside)
		if err != nil {
			t.Fatalf("read symlink target: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("logging followed symlink and wrote entries: %v", entries)
		}
		extraLogAssertPrivatePath(t, p.StateRoot, 0o700, true)
	})

	t.Run("audit approval event routes only to real audit sink", func(t *testing.T) {
		files := standardReviewFiles()
		e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		extraLogUseRealEuid(e)
		extraLogPrepareIdentity(e, nil)
		calls := 0
		e.deps.NewLogger = realFactory(&calls)

		code, out, errOut := e.run("--json", "aur", "review", "foo")
		if code != 0 {
			t.Fatalf("exit=%d want 0 stdout=%q stderr=%q", code, out, errOut)
		}
		if env := decodeEnvelope(t, out); env["ok"] != true {
			t.Fatalf("envelope = %v", env)
		}
		if calls != 1 {
			t.Fatalf("logger factory calls = %d, want 1", calls)
		}
		p := logsTestPaths(t, e)
		extraLogAssertPrivatePath(t, p.LogsDir, 0o700, true)
		extraLogAssertPrivatePath(t, p.AuditLog, 0o600, false)
		extraLogAssertPrivatePath(t, p.AuditLog+".lock", 0o600, false)
		extraLogAssertPathAbsent(t, p.LogFile)
		extraLogAssertPathAbsent(t, p.LogFile+".lock")

		raw, err := os.ReadFile(p.AuditLog)
		if err != nil {
			t.Fatalf("read audit log: %v", err)
		}
		recs := extraLogDecodeRecords(t, string(raw))
		if len(recs) != 1 {
			t.Fatalf("audit records = %d, want 1: %s", len(recs), raw)
		}
		rec := recs[0]
		extraLogAssertEnvelope(t, rec, "approval.changed", "INFO", 1, extraLogAppVersion, extraLogInvocationID)
		extraLogAssertExactKeys(t, rec, "action", "approval_kind", "approval_id", "package_base", "commit")
		if rec["approval_id"] != aurreview.ApprovalKey("foo", testCommitA) ||
			rec["action"] != "approve" || rec["approval_kind"] != "aur_review" ||
			rec["package_base"] != "foo" || rec["commit"] != testCommitA {
			t.Fatalf("audit record = %v", rec)
		}
	})

	t.Run("idempotent aur review emits nothing and constructs no logger", func(t *testing.T) {
		files := standardReviewFiles()
		e, _ := newAURReviewEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		extraLogPrepareIdentity(e, nil)
		calls := 0
		e.deps.NewLogger = realFactory(&calls)
		saveBuildApproval(t, e, "foo", testCommitA, files)

		code, out, errOut := e.run("--json", "aur", "review", "foo")
		if code != 0 {
			t.Fatalf("exit=%d want 0 stdout=%q stderr=%q", code, out, errOut)
		}
		if env := decodeEnvelope(t, out); env["ok"] != true {
			t.Fatalf("envelope = %v", env)
		}
		if calls != 0 {
			t.Fatalf("idempotent review called logger factory %d times, want 0", calls)
		}
		extraLogAssertNoLogArtifacts(t, e)
	})
}

type extraHookSourceLock struct {
	inner     *externalsource.SourceLock
	onRelease func()
}

func (l *extraHookSourceLock) Release() error {
	err := l.inner.Release()
	if l.onRelease != nil {
		l.onRelease()
	}
	return err
}

func extraInstallSourceLockReleaseHook(t *testing.T, onRelease func()) {
	t.Helper()
	prev := acquireSourceLifecycleLock
	acquireSourceLifecycleLock = func(ctx context.Context, locksDir, sourceID string, wait time.Duration) (sourceLifecycleLock, error) {
		inner, err := externalsource.AcquireSourceLock(ctx, locksDir, sourceID, wait)
		if err != nil {
			return nil, err
		}
		return &extraHookSourceLock{inner: inner, onRelease: onRelease}, nil
	}
	t.Cleanup(func() { acquireSourceLifecycleLock = prev })
}

func TestExtraLoggingTimingStartWriteExclusionAndRollback(t *testing.T) {
	t.Run("official start and finish write time excluded", func(t *testing.T) {
		clock := newExtraLogClock(fixedNow)
		e := newTestEnv(t)
		e.enableTTY()
		extraLogPrepareIdentity(e, nil)
		e.deps.Now = clock.Now
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		sawStart, sawTxnFinish, sawCommandFinish := false, false, false
		sink.setOpWriteHook(func(line string) {
			switch {
			case strings.Contains(line, `"event":"command.start"`):
				sawStart = true
				clock.Advance(3 * time.Second)
			case strings.Contains(line, `"event":"transaction.start"`):
				clock.Advance(2 * time.Second)
			case strings.Contains(line, `"event":"transaction.finish"`):
				sawTxnFinish = true
				clock.Advance(4 * time.Second)
			case strings.Contains(line, `"event":"command.finish"`):
				sawCommandFinish = true
				clock.Advance(5 * time.Second)
			}
		})
		e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			clock.Advance(500 * time.Millisecond)
			return elevation.Result{ExitCode: 0}, nil
		}
		code, out, errOut := e.run("--json", "--yes", "install", "app")
		if code != 0 {
			t.Fatalf("exit=%d want 0 stdout=%q stderr=%q", code, out, errOut)
		}
		if !sawStart || !sawTxnFinish || !sawCommandFinish {
			t.Fatalf("write hooks seen = start:%v txnFinish:%v commandFinish:%v", sawStart, sawTxnFinish, sawCommandFinish)
		}
		recs := extraLogDecodeRecords(t, sink.opString())
		if len(recs) != 4 {
			t.Fatalf("records = %d, want 4", len(recs))
		}
		for _, idx := range []int{0, 1} {
			if _, ok := recs[idx]["duration_ms"]; ok {
				t.Fatalf("start record %d unexpectedly has duration_ms: %v", idx, recs[idx])
			}
		}
		for _, idx := range []int{2, 3} {
			if got := extraLogRecordInt(t, recs[idx], "duration_ms"); got != 500 {
				t.Fatalf("%v duration_ms = %d, want 500 (write time excluded)", recs[idx]["event"], got)
			}
		}
	})

	t.Run("official clock rollback omits duration on both finishes", func(t *testing.T) {
		clock := newExtraLogClock(fixedNow)
		e := newTestEnv(t)
		e.enableTTY()
		extraLogPrepareIdentity(e, nil)
		e.deps.Now = clock.Now
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			clock.Advance(-2 * time.Second)
			return elevation.Result{ExitCode: 0}, nil
		}
		code, out, errOut := e.run("--json", "--yes", "install", "app")
		if code != 0 {
			t.Fatalf("exit=%d want 0 stdout=%q stderr=%q", code, out, errOut)
		}
		recs := extraLogDecodeRecords(t, sink.opString())
		if len(recs) != 4 {
			t.Fatalf("records = %d, want 4", len(recs))
		}
		extraLogAssertEnvelope(t, recs[2], "transaction.finish", "INFO", 3, extraLogAppVersion, extraLogInvocationID)
		extraLogAssertExactKeys(t, recs[2], "operation", "backend", "target_count", "result", "exit_code")
		if recs[2]["result"] != "success" || extraLogRecordInt(t, recs[2], "exit_code") != 0 {
			t.Fatalf("transaction.finish = %v", recs[2])
		}
		if _, ok := recs[2]["duration_ms"]; ok {
			t.Fatalf("transaction.finish unexpectedly has duration_ms: %v", recs[2])
		}
		extraLogAssertEnvelope(t, recs[3], "command.finish", "INFO", 4, extraLogAppVersion, extraLogInvocationID)
		extraLogAssertExactKeys(t, recs[3], "operation", "target_count", "result")
		if recs[3]["result"] != "success" {
			t.Fatalf("command.finish = %v", recs[3])
		}
		if _, ok := recs[3]["duration_ms"]; ok {
			t.Fatalf("command.finish unexpectedly has duration_ms: %v", recs[3])
		}
	})

	t.Run("source add start and finish write time excluded and lock release included", func(t *testing.T) {
		clock := newExtraLogClock(fixedNow)
		e := newTestEnv(t)
		extraLogPrepareIdentity(e, nil)
		e.deps.Now = clock.Now
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		sawStart, sawFinish := false, false
		sink.setOpWriteHook(func(line string) {
			switch {
			case strings.Contains(line, `"event":"command.start"`):
				sawStart = true
				clock.Advance(3 * time.Second)
			case strings.Contains(line, `"event":"command.finish"`):
				sawFinish = true
				clock.Advance(2 * time.Second)
			}
		})
		extraInstallSourceLockReleaseHook(t, func() { clock.Advance(700 * time.Millisecond) })
		fpr := strings.Repeat("f", 40)
		keyPath := sourceLogWriteKey(t, e, fpr)
		code, out, errOut := e.run("--json", "source", "add", "extrasrc",
			"https://example.invalid/extrasrc/manifest.json", "--fingerprint", fpr, "--key-file", keyPath)
		if code != 0 {
			t.Fatalf("exit=%d want 0 stdout=%q stderr=%q", code, out, errOut)
		}
		if !sawStart || !sawFinish {
			t.Fatalf("write hooks seen = start:%v finish:%v", sawStart, sawFinish)
		}
		recs := extraLogDecodeRecords(t, sink.opString())
		if len(recs) != 2 {
			t.Fatalf("records = %d, want 2: %q", len(recs), sink.opString())
		}
		extraLogAssertEnvelope(t, recs[1], "command.finish", "INFO", 2, extraLogAppVersion, extraLogInvocationID)
		extraLogAssertExactKeys(t, recs[1], "operation", "target_count", "result", "duration_ms")
		if got := extraLogRecordInt(t, recs[1], "duration_ms"); got != 700 {
			t.Fatalf("source.add duration_ms = %d, want 700", got)
		}
	})

	t.Run("source add clock rollback omits duration", func(t *testing.T) {
		clock := newExtraLogClock(fixedNow)
		e := newTestEnv(t)
		extraLogPrepareIdentity(e, nil)
		e.deps.Now = clock.Now
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		extraInstallSourceLockReleaseHook(t, func() { clock.Advance(-2 * time.Second) })
		fpr := strings.Repeat("f", 40)
		keyPath := sourceLogWriteKey(t, e, fpr)
		code, out, errOut := e.run("--json", "source", "add", "extrasrc",
			"https://example.invalid/extrasrc/manifest.json", "--fingerprint", fpr, "--key-file", keyPath)
		if code != 0 {
			t.Fatalf("exit=%d want 0 stdout=%q stderr=%q", code, out, errOut)
		}
		recs := extraLogDecodeRecords(t, sink.opString())
		if len(recs) != 2 {
			t.Fatalf("records = %d, want 2: %q", len(recs), sink.opString())
		}
		extraLogAssertEnvelope(t, recs[1], "command.finish", "INFO", 2, extraLogAppVersion, extraLogInvocationID)
		extraLogAssertExactKeys(t, recs[1], "operation", "target_count", "result")
		if recs[1]["operation"] != "source.add" || extraLogRecordInt(t, recs[1], "target_count") != 1 ||
			recs[1]["result"] != "success" {
			t.Fatalf("source.add command.finish = %v", recs[1])
		}
		if _, ok := recs[1]["duration_ms"]; ok {
			t.Fatalf("source.add command.finish unexpectedly has duration_ms: %v", recs[1])
		}
	})

	t.Run("aur build start and finish write time excluded", func(t *testing.T) {
		files := standardReviewFiles()
		e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		extraLogPrepareIdentity(e, nil)
		clock := newExtraLogClock(fixedNow)
		e.deps.Now = clock.Now
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		sawStart, sawFinish := false, false
		sink.setOpWriteHook(func(line string) {
			switch {
			case strings.Contains(line, `"event":"build.start"`):
				sawStart = true
				clock.Advance(3 * time.Second)
			case strings.Contains(line, `"event":"build.finish"`):
				sawFinish = true
				clock.Advance(2 * time.Second)
			}
		})
		saveBuildApproval(t, e, "foo", testCommitA, files)
		runner.fn = func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
			if err := os.WriteFile(filepath.Join(inv.OutputDir, "foo-1.0-1-x86_64.pkg.tar.zst"), []byte("artifact"), 0o600); err != nil {
				return buildsandbox.BuildResult{}, err
			}
			clock.Advance(400 * time.Millisecond)
			return buildsandbox.BuildResult{ExitCode: 0}, nil
		}
		code, out, errOut := e.run("--json", "aur", "build", "foo")
		if code != 0 {
			t.Fatalf("exit=%d want 0 stdout=%q stderr=%q", code, out, errOut)
		}
		if !sawStart || !sawFinish {
			t.Fatalf("write hooks seen = start:%v finish:%v", sawStart, sawFinish)
		}
		recs := extraLogDecodeRecords(t, sink.opString())
		if len(recs) != 2 {
			t.Fatalf("records = %d, want 2: %q", len(recs), sink.opString())
		}
		extraLogAssertEnvelope(t, recs[1], "build.finish", "INFO", 2, extraLogAppVersion, extraLogInvocationID)
		if got := extraLogRecordInt(t, recs[1], "duration_ms"); got != 400 {
			t.Fatalf("build.finish duration_ms = %d, want 400", got)
		}
	})

	t.Run("aur build clock rollback omits duration", func(t *testing.T) {
		files := standardReviewFiles()
		e, _, runner, _ := newAURBuildEnv(t, map[string]map[string]fakeGitFile{testCommitA: files}, testCommitA)
		extraLogPrepareIdentity(e, nil)
		clock := newExtraLogClock(fixedNow)
		e.deps.Now = clock.Now
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		saveBuildApproval(t, e, "foo", testCommitA, files)
		runner.fn = func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
			if err := os.WriteFile(filepath.Join(inv.OutputDir, "foo-1.0-1-x86_64.pkg.tar.zst"), []byte("artifact"), 0o600); err != nil {
				return buildsandbox.BuildResult{}, err
			}
			clock.Advance(-2 * time.Second)
			return buildsandbox.BuildResult{ExitCode: 0}, nil
		}
		code, out, errOut := e.run("--json", "aur", "build", "foo")
		if code != 0 {
			t.Fatalf("exit=%d want 0 stdout=%q stderr=%q", code, out, errOut)
		}
		recs := extraLogDecodeRecords(t, sink.opString())
		if len(recs) != 2 {
			t.Fatalf("records = %d, want 2: %q", len(recs), sink.opString())
		}
		finish := recs[1]
		extraLogAssertEnvelope(t, finish, "build.finish", "INFO", 2, extraLogAppVersion, extraLogInvocationID)
		extraLogAssertExactKeys(t, finish, "sandbox", "package_base", "commit", "result", "exit_code", "artifact_count", "log_retained")
		if finish["result"] != "success" || extraLogRecordInt(t, finish, "exit_code") != 0 ||
			extraLogRecordInt(t, finish, "artifact_count") != 1 || finish["log_retained"] != false {
			t.Fatalf("build.finish = %v", finish)
		}
		if _, ok := finish["duration_ms"]; ok {
			t.Fatalf("build.finish unexpectedly has duration_ms: %v", finish)
		}
	})

	t.Run("repair start and finish write time excluded", func(t *testing.T) {
		clock := newExtraLogClock(fixedNow)
		e := newTestEnv(t)
		extraLogPrepareIdentity(e, nil)
		e.deps.Now = clock.Now
		sink := &extraLogSink{}
		e.deps.NewLogger = sink.newLogger
		sawStart, sawFinish := false, false
		sink.setOpWriteHook(func(line string) {
			switch {
			case strings.Contains(line, `"event":"command.start"`):
				sawStart = true
				clock.Advance(3 * time.Second)
			case strings.Contains(line, `"event":"command.finish"`):
				sawFinish = true
				clock.Advance(2 * time.Second)
			}
		})
		writeRepairOperation(t, filepath.Join(e.root, "state", "pscku", "v1"), "extra-timing-op")
		e.enableTTY()
		e.setStdin("y\n")
		code, out, errOut := e.run("--json", "repair", "--checkpoint")
		if code != 0 {
			t.Fatalf("exit=%d want 0 stdout=%q stderr=%q", code, out, errOut)
		}
		if !sawStart || !sawFinish {
			t.Fatalf("write hooks seen = start:%v finish:%v", sawStart, sawFinish)
		}
		recs := extraLogDecodeRecords(t, sink.opString())
		if len(recs) != 2 {
			t.Fatalf("records = %d, want 2: %q", len(recs), sink.opString())
		}
		extraLogAssertEnvelope(t, recs[0], "command.start", "INFO", 1, extraLogAppVersion, extraLogInvocationID)
		extraLogAssertEnvelope(t, recs[1], "command.finish", "INFO", 2, extraLogAppVersion, extraLogInvocationID)
		extraLogAssertExactKeys(t, recs[1], "operation", "target_count", "result", "duration_ms")
		if got := extraLogRecordInt(t, recs[1], "duration_ms"); got != 0 {
			t.Fatalf("repair duration_ms = %d, want 0", got)
		}
	})
}

func TestExtraLoggingConcurrentInvocationsAndRace(t *testing.T) {
	t.Run("concurrent invocations keep independent in-memory streams", func(t *testing.T) {
		base := newTestEnv(t)
		base.enableTTY()
		base.deps.AppVersion = extraLogAppVersion
		base.deps.Now = func() time.Time { return fixedNow }
		const n = 12
		type result struct {
			code   int
			stdout string
			stderr string
			rawOp  string
			rawAud string
			calls  int
			invID  string
		}
		results := make([]result, n)
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			i := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				invID := fmt.Sprintf("extraconcurrent%018d", i)
				clock := newExtraLogClock(fixedNow)
				sink := &extraLogSink{}
				deps := base.deps
				outBuf := &bytes.Buffer{}
				errBuf := &bytes.Buffer{}
				deps.Stdout = outBuf
				deps.Stderr = errBuf
				deps.Now = clock.Now
				deps.AppVersion = extraLogAppVersion
				deps.InvocationID = invID
				deps.NewLogger = sink.newLogger
				deps.Runner = &fakeRunner{fn: installRunner("1.0-1", "other 0.1-1\n")}
				deps.Elevation = &fakeElevation{fn: func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
					clock.Advance(100 * time.Millisecond)
					return elevation.Result{ExitCode: 0}, nil
				}}
				code := New(deps).Run(context.Background(), []string{"--json", "--yes", "install", "app"})
				results[i] = result{
					code:   code,
					stdout: outBuf.String(),
					stderr: errBuf.String(),
					rawOp:  sink.opString(),
					rawAud: sink.auditString(),
					calls:  sink.callCount(),
					invID:  invID,
				}
			}()
		}
		wg.Wait()

		wantEvents := []string{"command.start", "transaction.start", "transaction.finish", "command.finish"}
		for i, res := range results {
			if res.code != 0 {
				t.Fatalf("goroutine %d exit=%d want 0 stdout=%q stderr=%q", i, res.code, res.stdout, res.stderr)
			}
			if env := decodeEnvelope(t, res.stdout); env["ok"] != true {
				t.Fatalf("goroutine %d envelope = %v", i, env)
			}
			if res.calls != 1 {
				t.Fatalf("goroutine %d logger factory calls = %d, want 1", i, res.calls)
			}
			if res.rawAud != "" {
				t.Fatalf("goroutine %d audit records unexpectedly written: %q", i, res.rawAud)
			}
			recs := extraLogDecodeRecords(t, res.rawOp)
			if len(recs) != 4 {
				t.Fatalf("goroutine %d records = %d, want 4: %q", i, len(recs), res.rawOp)
			}
			for j, wantEvent := range wantEvents {
				extraLogAssertEnvelope(t, recs[j], wantEvent, "INFO", int64(j+1), extraLogAppVersion, res.invID)
			}
			for _, idx := range []int{2, 3} {
				if got := extraLogRecordInt(t, recs[idx], "duration_ms"); got != 100 {
					t.Fatalf("goroutine %d %s duration_ms = %d, want 100", i, recs[idx]["event"], got)
				}
			}
		}
		extraLogAssertNoLogArtifacts(t, base)
	})

	t.Run("concurrent default filesystem logging serializes complete records", func(t *testing.T) {
		base := newTestEnv(t)
		extraLogUseRealEuid(base)
		base.enableTTY()
		base.deps.AppVersion = extraLogAppVersion
		base.deps.InvocationID = ""
		base.deps.Now = func() time.Time { return fixedNow }
		base.deps.NewLogger = nil
		const n = 4
		type result struct {
			code   int
			stdout string
			stderr string
		}
		results := make([]result, n)
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			i := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				deps := base.deps
				outBuf := &bytes.Buffer{}
				errBuf := &bytes.Buffer{}
				deps.Stdout = outBuf
				deps.Stderr = errBuf
				deps.Runner = &fakeRunner{fn: installRunner("1.0-1", "other 0.1-1\n")}
				deps.Elevation = &fakeElevation{}
				code := New(deps).Run(context.Background(), []string{"--json", "--yes", "install", "app"})
				results[i] = result{code: code, stdout: outBuf.String(), stderr: errBuf.String()}
			}()
		}
		wg.Wait()

		for i, res := range results {
			if res.code != 0 {
				t.Fatalf("goroutine %d exit=%d want 0 stdout=%q stderr=%q", i, res.code, res.stdout, res.stderr)
			}
			if env := decodeEnvelope(t, res.stdout); env["ok"] != true {
				t.Fatalf("goroutine %d envelope = %v", i, env)
			}
		}
		p := logsTestPaths(t, base)
		extraLogAssertPrivatePath(t, p.LogsDir, 0o700, true)
		extraLogAssertPrivatePath(t, p.LogFile, 0o600, false)
		extraLogAssertPrivatePath(t, p.LogFile+".lock", 0o600, false)
		extraLogAssertPathAbsent(t, p.AuditLog)
		extraLogAssertPathAbsent(t, p.AuditLog+".lock")

		entries, err := os.ReadDir(p.LogsDir)
		if err != nil {
			t.Fatalf("read logs dir: %v", err)
		}
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		sort.Strings(names)
		if strings.Join(names, ",") != "pscku.log,pscku.log.lock" {
			t.Fatalf("logs dir entries = %v, want only pscku.log and pscku.log.lock", names)
		}

		raw, err := os.ReadFile(p.LogFile)
		if err != nil {
			t.Fatalf("read operational log: %v", err)
		}
		recs := extraLogDecodeRecords(t, string(raw))
		if len(recs) != n*4 {
			t.Fatalf("records = %d, want %d: %s", len(recs), n*4, raw)
		}
		seenSeq := map[int64]struct{}{}
		eventCounts := map[string]int{}
		byInvocation := map[string][]string{}
		seqByInvocation := map[string][]int64{}
		for _, rec := range recs {
			if rec["schema_version"] != "1" || rec["redaction_version"] != "1" {
				t.Fatalf("schema/redaction in %v", rec)
			}
			if rec["component"] != "cli" || rec["app_version"] != extraLogAppVersion {
				t.Fatalf("component/app_version in %v", rec)
			}
			invID, _ := rec["invocation_id"].(string)
			if invID == "" || len(invID) > 64 {
				t.Fatalf("generated invocation_id = %q", invID)
			}
			seq := extraLogRecordInt(t, rec, "seq")
			if seq < 1 || seq > int64(n*4) {
				t.Fatalf("seq = %d out of range", seq)
			}
			if _, dup := seenSeq[seq]; dup {
				t.Fatalf("duplicate seq %d in file", seq)
			}
			seenSeq[seq] = struct{}{}
			event, _ := rec["event"].(string)
			eventCounts[event]++
			byInvocation[invID] = append(byInvocation[invID], event)
			seqByInvocation[invID] = append(seqByInvocation[invID], seq)
		}
		for seq := int64(1); seq <= int64(n*4); seq++ {
			if _, ok := seenSeq[seq]; !ok {
				t.Fatalf("missing seq %d; seen=%v", seq, seenSeq)
			}
		}
		wantEvents := []string{"command.start", "transaction.start", "transaction.finish", "command.finish"}
		for _, event := range wantEvents {
			if eventCounts[event] != n {
				t.Fatalf("event %s count = %d, want %d", event, eventCounts[event], n)
			}
		}
		if len(byInvocation) != n {
			t.Fatalf("distinct invocation IDs = %d, want %d", len(byInvocation), n)
		}
		for invID, events := range byInvocation {
			if strings.Join(events, ",") != strings.Join(wantEvents, ",") {
				t.Fatalf("invocation %s event order = %v, want %v", invID, events, wantEvents)
			}
			seqs := seqByInvocation[invID]
			for i := 1; i < len(seqs); i++ {
				if seqs[i] <= seqs[i-1] {
					t.Fatalf("invocation %s seq not increasing: %v", invID, seqs)
				}
			}
		}
	})
}
