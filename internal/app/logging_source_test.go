package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"pscku/internal/externalsource"
	"pscku/internal/logging"
	"pscku/internal/sourceregistry"
)

const sourceLogInvocationID = "11223344556677889900aabbccddeeff"

type sourceLogCapture struct {
	opBuf         bytes.Buffer
	auditBuf      bytes.Buffer
	calls         int
	onOperational func(line string)
}

type sourceLogWriter struct {
	buf     *bytes.Buffer
	onWrite func(string)
}

func (w *sourceLogWriter) Write(p []byte) (int, error) {
	if w.onWrite != nil {
		w.onWrite(string(p))
	}
	return w.buf.Write(p)
}

func sourceLogFactory(cap *sourceLogCapture) func(logging.Config) (*logging.Logger, error) {
	return func(cfg logging.Config) (*logging.Logger, error) {
		cap.calls++
		return logging.New(logging.Config{
			Writer:       &sourceLogWriter{buf: &cap.opBuf, onWrite: cap.onOperational},
			AuditWriter:  &cap.auditBuf,
			Now:          cfg.Now,
			AppVersion:   cfg.AppVersion,
			Component:    cfg.Component,
			InvocationID: cfg.InvocationID,
			Level:        cfg.Level,
			Quiet:        cfg.Quiet,
		})
	}
}

func sourceLogEnv(t *testing.T, cap *sourceLogCapture) *testEnv {
	t.Helper()
	e := newTestEnv(t)
	e.deps.AppVersion = "0.4.0-test"
	e.deps.InvocationID = sourceLogInvocationID
	e.deps.NewLogger = sourceLogFactory(cap)
	return e
}

func sourceLogStepClock(e *testEnv) {
	calls := 0
	e.deps.Now = func() time.Time {
		ts := fixedNow.Add(time.Duration(calls) * 100 * time.Millisecond)
		calls++
		return ts
	}
}

func sourceLogRunCtx(e *testEnv, ctx context.Context, argv ...string) (int, string, string) {
	e.stdout.Reset()
	e.stderr.Reset()
	code := New(e.deps).Run(ctx, argv)
	return code, e.stdout.String(), e.stderr.String()
}

func sourceLogRecords(t *testing.T, raw string) []map[string]any {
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
			t.Fatalf("log line %d is blank", i+1)
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line %d invalid JSON: %v (%q)", i+1, err, line)
		}
		out = append(out, rec)
	}
	return out
}

func sourceLogAssertKeys(t *testing.T, rec map[string]any, want ...string) {
	t.Helper()
	if len(rec) != len(want) {
		t.Fatalf("record keys = %v, want exactly %v", rec, want)
	}
	for _, key := range want {
		if _, ok := rec[key]; !ok {
			t.Fatalf("record missing key %q: %v", key, rec)
		}
	}
}

var sourceLogStartKeys = []string{
	"schema_version", "ts", "level", "event", "app_version", "component",
	"invocation_id", "seq", "operation", "target_count", "redaction_version",
}

var sourceLogFinishSuccessKeys = []string{
	"schema_version", "ts", "level", "event", "app_version", "component",
	"invocation_id", "seq", "operation", "target_count", "result",
	"duration_ms", "redaction_version",
}

var sourceLogFinishFailureKeys = []string{
	"schema_version", "ts", "level", "event", "app_version", "component",
	"invocation_id", "seq", "operation", "target_count", "result",
	"error_code", "duration_ms", "redaction_version",
}

func sourceLogAssertBase(t *testing.T, rec map[string]any, event, level, operation string, seq int) {
	t.Helper()
	if rec["schema_version"] != "1" || rec["redaction_version"] != "1" {
		t.Fatalf("schema/redaction = %v/%v", rec["schema_version"], rec["redaction_version"])
	}
	if rec["event"] != event || rec["level"] != level || rec["operation"] != operation {
		t.Fatalf("event/level/operation = %v/%v/%v want %s/%s/%s", rec["event"], rec["level"], rec["operation"], event, level, operation)
	}
	if rec["app_version"] != "0.4.0-test" || rec["component"] != "cli" || rec["invocation_id"] != sourceLogInvocationID {
		t.Fatalf("identity fields = %v", rec)
	}
	if rec["seq"] != float64(seq) || rec["target_count"] != float64(1) {
		t.Fatalf("seq/target_count = %v/%v want %d/1", rec["seq"], rec["target_count"], seq)
	}
	if ts, ok := rec["ts"].(string); !ok || ts == "" {
		t.Fatalf("ts = %v", rec["ts"])
	}
}

func sourceLogAssertCommandSuccess(t *testing.T, cap *sourceLogCapture, operation string) []map[string]any {
	t.Helper()
	if cap.calls != 1 {
		t.Fatalf("logger factory calls = %d, want 1", cap.calls)
	}
	if cap.auditBuf.Len() != 0 {
		t.Fatalf("audit stream unexpectedly written: %q", cap.auditBuf.String())
	}
	recs := sourceLogRecords(t, cap.opBuf.String())
	if len(recs) != 2 {
		t.Fatalf("operational records = %d, want 2: %q", len(recs), cap.opBuf.String())
	}
	sourceLogAssertKeys(t, recs[0], sourceLogStartKeys...)
	sourceLogAssertBase(t, recs[0], "command.start", "INFO", operation, 1)
	if _, ok := recs[0]["result"]; ok {
		t.Fatalf("command.start has result: %v", recs[0])
	}
	if _, ok := recs[0]["error_code"]; ok {
		t.Fatalf("command.start has error_code: %v", recs[0])
	}
	if _, ok := recs[0]["duration_ms"]; ok {
		t.Fatalf("command.start has duration_ms: %v", recs[0])
	}
	sourceLogAssertKeys(t, recs[1], sourceLogFinishSuccessKeys...)
	sourceLogAssertBase(t, recs[1], "command.finish", "INFO", operation, 2)
	if recs[1]["result"] != "success" {
		t.Fatalf("finish result = %v", recs[1]["result"])
	}
	if got, ok := recs[1]["duration_ms"].(float64); !ok || got != 100 {
		t.Fatalf("finish duration_ms = %v, want 100 (start write excluded)", recs[1]["duration_ms"])
	}
	return recs
}

func sourceLogAssertCommandFailure(t *testing.T, cap *sourceLogCapture, operation, result, errorCode string, duration float64) []map[string]any {
	t.Helper()
	if cap.calls != 1 {
		t.Fatalf("logger factory calls = %d, want 1", cap.calls)
	}
	if cap.auditBuf.Len() != 0 {
		t.Fatalf("audit stream unexpectedly written: %q", cap.auditBuf.String())
	}
	recs := sourceLogRecords(t, cap.opBuf.String())
	if len(recs) != 2 {
		t.Fatalf("operational records = %d, want 2: %q", len(recs), cap.opBuf.String())
	}
	sourceLogAssertKeys(t, recs[0], sourceLogStartKeys...)
	sourceLogAssertBase(t, recs[0], "command.start", "INFO", operation, 1)
	sourceLogAssertKeys(t, recs[1], sourceLogFinishFailureKeys...)
	sourceLogAssertBase(t, recs[1], "command.finish", "WARN", operation, 2)
	if recs[1]["result"] != result || recs[1]["error_code"] != errorCode {
		t.Fatalf("finish result/error_code = %v/%v want %s/%s", recs[1]["result"], recs[1]["error_code"], result, errorCode)
	}
	if got, ok := recs[1]["duration_ms"].(float64); !ok || got != duration {
		t.Fatalf("finish duration_ms = %v, want %v", recs[1]["duration_ms"], duration)
	}
	return recs
}

func sourceLogAssertNoCalls(t *testing.T, cap *sourceLogCapture) {
	t.Helper()
	if cap.calls != 0 || cap.opBuf.Len() != 0 || cap.auditBuf.Len() != 0 {
		t.Fatalf("ineligible command constructed logger/emitted records: calls=%d op=%q audit=%q",
			cap.calls, cap.opBuf.String(), cap.auditBuf.String())
	}
}

func sourceLogCanaryClean(t *testing.T, cap *sourceLogCapture, canaries ...string) {
	t.Helper()
	raw := cap.opBuf.String() + cap.auditBuf.String()
	for _, c := range canaries {
		if c != "" && strings.Contains(raw, c) {
			t.Fatalf("log records leaked canary %q: %s", c, raw)
		}
	}
}

func sourceLogWriteKey(t *testing.T, e *testEnv, fpr string) string {
	t.Helper()
	e.gpg.fpr = strings.ToUpper(fpr)
	keyPath := filepath.Join(e.root, "secret-key-canary", "pubkey.gpg")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatalf("mkdir key dir: %v", err)
	}
	if err := os.WriteFile(keyPath, minimalPublicKeyBytes(), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	return keyPath
}

func sourceLogSetupRegistry(t *testing.T, e *testEnv) (string, *sourceregistry.Store) {
	t.Helper()
	regDir := filepath.Join(e.root, "config", "pscku")
	if err := os.MkdirAll(regDir, 0o700); err != nil {
		t.Fatalf("mkdir registry dir: %v", err)
	}
	if err := os.Chmod(regDir, 0o700); err != nil {
		t.Fatalf("chmod registry dir: %v", err)
	}
	regPath := filepath.Join(regDir, "sources.json")
	store, err := sourceregistry.Open(regPath)
	if err != nil {
		t.Fatalf("open registry: %v", err)
	}
	return regPath, store
}

func sourceLogAddStoredSource(t *testing.T, e *testEnv, id string, enabled bool) (regPath, keyDir, statePath string) {
	t.Helper()
	regPath, store := sourceLogSetupRegistry(t, e)
	src, err := sourceregistry.NewSource(id, "https://example.invalid/"+id+"/manifest.json", []string{strings.Repeat("A", 40)}, nil)
	if err != nil {
		t.Fatalf("new source %s: %v", id, err)
	}
	if _, err := store.Add(src); err != nil {
		t.Fatalf("store.Add %s: %v", id, err)
	}
	if !enabled {
		if _, err := store.Disable(id); err != nil {
			t.Fatalf("store.Disable %s: %v", id, err)
		}
	}
	p := logsTestPaths(t, e)
	statePath, err = p.SourceStatePath(id)
	if err != nil {
		t.Fatalf("SourceStatePath: %v", err)
	}
	keyDir, err = p.SourceKeyringDir(id)
	if err != nil {
		t.Fatalf("SourceKeyringDir: %v", err)
	}
	return regPath, keyDir, statePath
}

func sourceLogPrepareRemoveState(t *testing.T, e *testEnv, id, statePath, keyDir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatalf("mkdir state dir: %v", err)
	}
	fileMode600(t, statePath, `{"schema":"pscku.source.state.v1"}`)
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatalf("mkdir keyring dir: %v", err)
	}
	if err := os.Chmod(keyDir, 0o700); err != nil {
		t.Fatalf("chmod keyring dir: %v", err)
	}
}

func sourceLogRegistrySources(t *testing.T, regPath string) []sourceregistry.Source {
	t.Helper()
	store, err := sourceregistry.Open(regPath)
	if err != nil {
		t.Fatalf("open registry: %v", err)
	}
	sources, err := store.List()
	if err != nil {
		t.Fatalf("list registry: %v", err)
	}
	return sources
}

func sourceLogBreakRegistryLock(t *testing.T, regPath string) {
	t.Helper()
	lockPath := regPath + ".lock"
	if err := os.WriteFile(lockPath, []byte("x"), 0o600); err != nil {
		t.Fatalf("write registry lock: %v", err)
	}
	if err := os.Chmod(lockPath, 0o644); err != nil {
		t.Fatalf("chmod registry lock: %v", err)
	}
}

type sourceLockTracker struct {
	mu       sync.Mutex
	releases int
}

func (t *sourceLockTracker) addRelease() {
	t.mu.Lock()
	t.releases++
	t.mu.Unlock()
}

func (t *sourceLockTracker) count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.releases
}

type faultSourceLock struct {
	inner      *externalsource.SourceLock
	releaseErr error
	tracker    *sourceLockTracker
}

func (l *faultSourceLock) Release() error {
	relErr := l.inner.Release()
	if l.tracker != nil {
		l.tracker.addRelease()
	}
	if l.releaseErr != nil {
		return l.releaseErr
	}
	return relErr
}

func sourceLogInstallLockSeam(t *testing.T, releaseErr error) *sourceLockTracker {
	t.Helper()
	tracker := &sourceLockTracker{}
	prev := acquireSourceLifecycleLock
	acquireSourceLifecycleLock = func(ctx context.Context, locksDir, sourceID string, wait time.Duration) (sourceLifecycleLock, error) {
		inner, err := externalsource.AcquireSourceLock(ctx, locksDir, sourceID, wait)
		if err != nil {
			return nil, err
		}
		return &faultSourceLock{inner: inner, releaseErr: releaseErr, tracker: tracker}, nil
	}
	t.Cleanup(func() { acquireSourceLifecycleLock = prev })
	return tracker
}

func TestSourceAddLoggingSuccessAndFieldProjection(t *testing.T) {
	cap := &sourceLogCapture{}
	tracker := sourceLogInstallLockSeam(t, nil)
	sawStart, sawFinish := false, false
	cap.onOperational = func(line string) {
		if strings.Contains(line, `"event":"command.start"`) {
			sawStart = true
			if got := tracker.count(); got != 0 {
				t.Errorf("command.start emitted after %d lock releases, want 0", got)
			}
		}
		if strings.Contains(line, `"event":"command.finish"`) {
			sawFinish = true
			if got := tracker.count(); got != 1 {
				t.Errorf("command.finish emitted after %d lock releases, want 1", got)
			}
		}
	}
	e := sourceLogEnv(t, cap)
	sourceLogStepClock(e)
	fpr := strings.Repeat("c", 40)
	keyPath := sourceLogWriteKey(t, e, fpr)
	id := "secretadd"
	location := "https://example.invalid/secret-location-token/manifest.json"

	code, out, errOut := e.run("--json", "source", "add", id, location, "--fingerprint", fpr, "--key-file", keyPath)
	if code != 0 {
		t.Fatalf("source add exit=%d stderr=%s out=%s", code, errOut, out)
	}
	env := decodeEnvelope(t, out)
	if env["ok"] != true || env["command"] != "source.add" {
		t.Fatalf("envelope = %v", env)
	}
	sourceLogAssertCommandSuccess(t, cap, "source.add")
	if !sawStart || !sawFinish {
		t.Fatalf("start/finish write observations = %v/%v", sawStart, sawFinish)
	}
	if got := tracker.count(); got != 1 {
		t.Fatalf("lock releases = %d, want 1", got)
	}
	regPath := filepath.Join(e.root, "config", "pscku", "sources.json")
	if srcs := sourceLogRegistrySources(t, regPath); len(srcs) != 1 || srcs[0].ID != id {
		t.Fatalf("registry after add = %+v", srcs)
	}
	sourceLogCanaryClean(t, cap, id, "secret-location-token", keyPath, e.root, fpr, strings.ToUpper(fpr), "manifest.json", "sources.json", "keyrings")
}

func TestSourceAddLoggingStoreErrorAfterStart(t *testing.T) {
	cap := &sourceLogCapture{}
	e := sourceLogEnv(t, cap)
	fpr := strings.Repeat("d", 40)
	keyPath := sourceLogWriteKey(t, e, fpr)
	regPath, _ := sourceLogSetupRegistry(t, e)
	sourceLogBreakRegistryLock(t, regPath)

	code, out, errOut := e.run("--json", "source", "add", "addfail", "https://example.invalid/addfail/manifest.json", "--fingerprint", fpr, "--key-file", keyPath)
	if code != 3 {
		t.Fatalf("source add store error exit=%d want 3 stderr=%s out=%s", code, errOut, out)
	}
	env := decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "config.permission" {
		t.Fatalf("store error code = %s", c)
	}
	sourceLogAssertCommandFailure(t, cap, "source.add", "failure", "config.permission", 0)
	if srcs := sourceLogRegistrySources(t, regPath); len(srcs) != 0 {
		t.Fatalf("registry after failed add = %+v", srcs)
	}
	sourceLogCanaryClean(t, cap, "addfail", keyPath, e.root, "sources.json")
}

func TestSourceAddLoggingLockReleaseError(t *testing.T) {
	cases := []struct {
		name       string
		releaseErr error
		wantExit   int
		wantResult string
		wantCode   string
	}{
		{"generic release error", errors.New("release-secret-canary"), 1, "failure", "runtime.error"},
		{"cancelled release error", context.Canceled, 5, "cancelled", "cancelled"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cap := &sourceLogCapture{}
			tracker := sourceLogInstallLockSeam(t, tc.releaseErr)
			e := sourceLogEnv(t, cap)
			fpr := strings.Repeat("e", 40)
			keyPath := sourceLogWriteKey(t, e, fpr)

			code, out, errOut := e.run("--json", "source", "add", "addrelease", "https://example.invalid/addrelease/manifest.json", "--fingerprint", fpr, "--key-file", keyPath)
			if code != tc.wantExit {
				t.Fatalf("source add release error exit=%d want %d stderr=%s out=%s", code, tc.wantExit, errOut, out)
			}
			env := decodeEnvelope(t, out)
			if c := envelopeErrorCode(t, env); c != tc.wantCode {
				t.Fatalf("release error code = %s want %s", c, tc.wantCode)
			}
			sourceLogAssertCommandFailure(t, cap, "source.add", tc.wantResult, tc.wantCode, 0)
			if got := tracker.count(); got != 1 {
				t.Fatalf("lock releases = %d, want 1", got)
			}
			regPath := filepath.Join(e.root, "config", "pscku", "sources.json")
			if srcs := sourceLogRegistrySources(t, regPath); len(srcs) != 1 || srcs[0].ID != "addrelease" {
				t.Fatalf("add mutation did not persist before release failure: %+v", srcs)
			}
			if strings.Contains(out+errOut, "release-secret-canary") {
				t.Fatalf("release error text leaked to output: %q %q", out, errOut)
			}
			sourceLogCanaryClean(t, cap, "release-secret-canary", "addrelease", keyPath, e.root)
		})
	}
}

func TestSourceAddLoggingPreBoundaryFailuresEmitNothing(t *testing.T) {
	fpr := strings.Repeat("f", 40)
	location := "https://example.invalid/preboundary/manifest.json"

	t.Run("usage missing operands", func(t *testing.T) {
		cap := &sourceLogCapture{}
		e := sourceLogEnv(t, cap)
		code, out, _ := e.run("--json", "source", "add", "onlyid")
		if code != 2 {
			t.Fatalf("missing operand exit=%d want 2", code)
		}
		if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "usage.missing_argument" {
			t.Fatalf("missing operand code = %s", c)
		}
		sourceLogAssertNoCalls(t, cap)
	})

	t.Run("invalid id", func(t *testing.T) {
		cap := &sourceLogCapture{}
		e := sourceLogEnv(t, cap)
		code, out, _ := e.run("--json", "source", "add", "Bad_ID", location, "--fingerprint", fpr)
		if code != 2 {
			t.Fatalf("invalid id exit=%d want 2", code)
		}
		_ = decodeEnvelope(t, out)
		sourceLogAssertNoCalls(t, cap)
	})

	t.Run("duplicate existence", func(t *testing.T) {
		cap := &sourceLogCapture{}
		e := sourceLogEnv(t, cap)
		sourceLogAddStoredSource(t, e, "dup", true)
		code, out, _ := e.run("--json", "source", "add", "dup", location, "--fingerprint", fpr)
		if code != 5 {
			t.Fatalf("duplicate exit=%d want 5", code)
		}
		if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "source.exists" {
			t.Fatalf("duplicate code = %s", c)
		}
		sourceLogAssertNoCalls(t, cap)
	})

	t.Run("trust keyring failure", func(t *testing.T) {
		cap := &sourceLogCapture{}
		e := sourceLogEnv(t, cap)
		code, out, _ := e.run("--json", "source", "add", "untrusted", location, "--fingerprint", fpr)
		if code != 5 {
			t.Fatalf("trust failure exit=%d want 5", code)
		}
		if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "verification.failed" {
			t.Fatalf("trust failure code = %s", c)
		}
		sourceLogAssertNoCalls(t, cap)
	})

	t.Run("lock busy", func(t *testing.T) {
		cap := &sourceLogCapture{}
		e := sourceLogEnv(t, cap)
		keyPath := sourceLogWriteKey(t, e, fpr)
		locksDir := filepath.Join(e.root, "state", "pscku", "v1", "locks")
		held, err := externalsource.AcquireSourceLock(context.Background(), locksDir, "busyaddlog", time.Second)
		if err != nil {
			t.Fatalf("pre-acquire lock: %v", err)
		}
		t.Cleanup(func() { _ = held.Release() })
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		code, out, _ := sourceLogRunCtx(e, ctx, "--json", "source", "add", "busyaddlog", location, "--fingerprint", fpr, "--key-file", keyPath)
		cancel()
		if code != 3 {
			t.Fatalf("lock busy exit=%d want 3 out=%s", code, out)
		}
		if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "environment.lock_busy" {
			t.Fatalf("lock busy code = %s", c)
		}
		sourceLogAssertNoCalls(t, cap)
	})
}

// --- enable/disable --------------------------------------------------------

func TestSourceEnableDisableLoggingSuccess(t *testing.T) {
	for _, enable := range []bool{true, false} {
		sub := "disable"
		if enable {
			sub = "enable"
		}
		operation := "source." + sub
		t.Run(operation, func(t *testing.T) {
			cap := &sourceLogCapture{}
			e := sourceLogEnv(t, cap)
			sourceLogStepClock(e)
			id := "toggle" + sub
			regPath, _, _ := sourceLogAddStoredSource(t, e, id, !enable)

			code, out, errOut := e.run("--json", "source", sub, id)
			if code != 0 {
				t.Fatalf("%s exit=%d stderr=%s out=%s", operation, code, errOut, out)
			}
			env := decodeEnvelope(t, out)
			if env["ok"] != true || env["command"] != operation {
				t.Fatalf("%s envelope = %v", operation, env)
			}
			sourceLogAssertCommandSuccess(t, cap, operation)
			srcs := sourceLogRegistrySources(t, regPath)
			if len(srcs) != 1 || srcs[0].Enabled != enable {
				t.Fatalf("registry after %s = %+v", operation, srcs)
			}
			sourceLogCanaryClean(t, cap, id, "sources.json", e.root)
		})
	}
}

func TestSourceEnableDisableLoggingStoreErrorAfterStart(t *testing.T) {
	for _, enable := range []bool{true, false} {
		sub := "disable"
		if enable {
			sub = "enable"
		}
		operation := "source." + sub
		t.Run(operation, func(t *testing.T) {
			cap := &sourceLogCapture{}
			e := sourceLogEnv(t, cap)
			id := "togglefail"
			regPath, _, _ := sourceLogAddStoredSource(t, e, id, !enable)
			sourceLogBreakRegistryLock(t, regPath)

			code, out, errOut := e.run("--json", "source", sub, id)
			if code != 3 {
				t.Fatalf("%s store error exit=%d want 3 stderr=%s out=%s", operation, code, errOut, out)
			}
			if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "config.permission" {
				t.Fatalf("%s store error code = %s", operation, c)
			}
			sourceLogAssertCommandFailure(t, cap, operation, "failure", "config.permission", 0)
			srcs := sourceLogRegistrySources(t, regPath)
			if len(srcs) != 1 || srcs[0].Enabled != !enable {
				t.Fatalf("registry changed on failed %s: %+v", operation, srcs)
			}
			sourceLogCanaryClean(t, cap, id, "sources.json", e.root)
		})
	}
}

func TestSourceEnableDisableLoggingLockReleaseError(t *testing.T) {
	for _, enable := range []bool{true, false} {
		sub := "disable"
		if enable {
			sub = "enable"
		}
		operation := "source." + sub
		t.Run(operation, func(t *testing.T) {
			cap := &sourceLogCapture{}
			tracker := sourceLogInstallLockSeam(t, errors.New("release-secret-canary"))
			e := sourceLogEnv(t, cap)
			id := "togglerelease"
			regPath, _, _ := sourceLogAddStoredSource(t, e, id, !enable)

			code, out, errOut := e.run("--json", "source", sub, id)
			if code != 1 {
				t.Fatalf("%s release error exit=%d want 1 stderr=%s out=%s", operation, code, errOut, out)
			}
			if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "runtime.error" {
				t.Fatalf("%s release error code = %s", operation, c)
			}
			sourceLogAssertCommandFailure(t, cap, operation, "failure", "runtime.error", 0)
			if got := tracker.count(); got != 1 {
				t.Fatalf("%s lock releases = %d, want 1", operation, got)
			}
			srcs := sourceLogRegistrySources(t, regPath)
			if len(srcs) != 1 || srcs[0].Enabled != enable {
				t.Fatalf("mutation did not persist before %s release failure: %+v", operation, srcs)
			}
			if strings.Contains(out+errOut, "release-secret-canary") {
				t.Fatalf("release error text leaked to output: %q %q", out, errOut)
			}
			sourceLogCanaryClean(t, cap, "release-secret-canary", id, "sources.json", e.root)
		})
	}
}

func TestSourceEnableDisableLoggingPreBoundaryFailuresEmitNothing(t *testing.T) {
	t.Run("usage missing operand", func(t *testing.T) {
		cap := &sourceLogCapture{}
		e := sourceLogEnv(t, cap)
		code, out, _ := e.run("--json", "source", "enable")
		if code != 2 {
			t.Fatalf("missing operand exit=%d want 2", code)
		}
		_ = decodeEnvelope(t, out)
		sourceLogAssertNoCalls(t, cap)
	})

	t.Run("invalid id", func(t *testing.T) {
		cap := &sourceLogCapture{}
		e := sourceLogEnv(t, cap)
		code, out, _ := e.run("--json", "source", "disable", "Bad_ID")
		if code != 2 {
			t.Fatalf("invalid id exit=%d want 2", code)
		}
		_ = decodeEnvelope(t, out)
		sourceLogAssertNoCalls(t, cap)
	})

	t.Run("missing source", func(t *testing.T) {
		cap := &sourceLogCapture{}
		e := sourceLogEnv(t, cap)
		sourceLogSetupRegistry(t, e)
		code, out, _ := e.run("--json", "source", "enable", "missing")
		if code != 4 {
			t.Fatalf("missing enable exit=%d want 4", code)
		}
		if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "source.not_found" {
			t.Fatalf("missing code = %s", c)
		}
		sourceLogAssertNoCalls(t, cap)
	})

	t.Run("lock busy", func(t *testing.T) {
		cap := &sourceLogCapture{}
		e := sourceLogEnv(t, cap)
		regPath, _, _ := sourceLogAddStoredSource(t, e, "busytoggle", true)
		locksDir := filepath.Join(e.root, "state", "pscku", "v1", "locks")
		held, err := externalsource.AcquireSourceLock(context.Background(), locksDir, "busytoggle", time.Second)
		if err != nil {
			t.Fatalf("pre-acquire lock: %v", err)
		}
		t.Cleanup(func() { _ = held.Release() })
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		code, out, _ := sourceLogRunCtx(e, ctx, "--json", "source", "disable", "busytoggle")
		cancel()
		if code != 3 {
			t.Fatalf("lock busy exit=%d want 3 out=%s", code, out)
		}
		if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "environment.lock_busy" {
			t.Fatalf("lock busy code = %s", c)
		}
		sourceLogAssertNoCalls(t, cap)
		srcs := sourceLogRegistrySources(t, regPath)
		if len(srcs) != 1 || !srcs[0].Enabled {
			t.Fatalf("lock busy changed registry: %+v", srcs)
		}
	})
}

// --- remove ----------------------------------------------------------------

func TestSourceRemoveLoggingSuccess(t *testing.T) {
	cap := &sourceLogCapture{}
	tracker := sourceLogInstallLockSeam(t, nil)
	var releaseBeforeFinish bool
	cap.onOperational = func(line string) {
		if strings.Contains(line, `"event":"command.finish"`) {
			releaseBeforeFinish = tracker.count() == 1
		}
	}
	e := sourceLogEnv(t, cap)
	sourceLogStepClock(e)
	id := "secretremove"
	regPath, keyDir, statePath := sourceLogAddStoredSource(t, e, id, true)
	sourceLogPrepareRemoveState(t, e, id, statePath, keyDir)
	e.enableTTY()
	e.setStdin(id + "\n")

	code, out, errOut := e.run("--json", "source", "remove", id)
	if code != 0 {
		t.Fatalf("source remove exit=%d stderr=%s out=%s", code, errOut, out)
	}
	env := decodeEnvelope(t, out)
	if env["ok"] != true || env["command"] != "source.remove" {
		t.Fatalf("remove envelope = %v", env)
	}
	sourceLogAssertCommandSuccess(t, cap, "source.remove")
	if !releaseBeforeFinish || tracker.count() != 1 {
		t.Fatalf("finish after release = %v, releases = %d", releaseBeforeFinish, tracker.count())
	}
	if srcs := sourceLogRegistrySources(t, regPath); len(srcs) != 0 {
		t.Fatalf("registry after remove = %+v", srcs)
	}
	if _, err := os.Lstat(statePath); !os.IsNotExist(err) {
		t.Fatalf("state still exists after remove: %v", err)
	}
	if _, err := os.Lstat(keyDir); !os.IsNotExist(err) {
		t.Fatalf("keyring still exists after remove: %v", err)
	}
	consents, _ := filepath.Glob(filepath.Join(e.root, "state", "pscku", "v1", "consents", "source-remove-"+id+"-*.json"))
	if len(consents) != 1 {
		t.Fatalf("consent records = %v", consents)
	}
	sourceLogCanaryClean(t, cap, id, statePath, keyDir, regPath, e.root, "sources.json", "keyrings", "consents", "source.state")
}

func TestSourceRemoveLoggingStoreErrorAfterStart(t *testing.T) {
	cap := &sourceLogCapture{}
	e := sourceLogEnv(t, cap)
	id := "removefail"
	regPath, keyDir, statePath := sourceLogAddStoredSource(t, e, id, true)
	sourceLogPrepareRemoveState(t, e, id, statePath, keyDir)
	sourceLogBreakRegistryLock(t, regPath)
	e.enableTTY()
	e.setStdin(id + "\n")

	code, out, errOut := e.run("--json", "source", "remove", id)
	if code != 3 {
		t.Fatalf("remove store error exit=%d want 3 stderr=%s out=%s", code, errOut, out)
	}
	if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "config.permission" {
		t.Fatalf("remove store error code = %s", c)
	}
	sourceLogAssertCommandFailure(t, cap, "source.remove", "failure", "config.permission", 0)
	if srcs := sourceLogRegistrySources(t, regPath); len(srcs) != 1 || srcs[0].ID != id {
		t.Fatalf("registry changed on failed remove: %+v", srcs)
	}
	if _, err := os.Lstat(statePath); err != nil {
		t.Fatalf("state deleted on failed remove: %v", err)
	}
	if _, err := os.Lstat(keyDir); err != nil {
		t.Fatalf("keyring deleted on failed remove: %v", err)
	}
	sourceLogCanaryClean(t, cap, id, statePath, keyDir, regPath, e.root)
}

func TestSourceRemoveLoggingLockReleaseError(t *testing.T) {
	cap := &sourceLogCapture{}
	tracker := sourceLogInstallLockSeam(t, errors.New("release-secret-canary"))
	e := sourceLogEnv(t, cap)
	id := "removerelease"
	regPath, keyDir, statePath := sourceLogAddStoredSource(t, e, id, true)
	sourceLogPrepareRemoveState(t, e, id, statePath, keyDir)
	e.enableTTY()
	e.setStdin(id + "\n")

	code, out, errOut := e.run("--json", "source", "remove", id)
	if code != 1 {
		t.Fatalf("remove release error exit=%d want 1 stderr=%s out=%s", code, errOut, out)
	}
	if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "runtime.error" {
		t.Fatalf("remove release error code = %s", c)
	}
	sourceLogAssertCommandFailure(t, cap, "source.remove", "failure", "runtime.error", 0)
	if tracker.count() != 1 {
		t.Fatalf("lock releases = %d, want 1", tracker.count())
	}
	if srcs := sourceLogRegistrySources(t, regPath); len(srcs) != 0 {
		t.Fatalf("registry after remove release failure = %+v", srcs)
	}
	if _, err := os.Lstat(statePath); !os.IsNotExist(err) {
		t.Fatalf("state still exists after remove: %v", err)
	}
	if _, err := os.Lstat(keyDir); !os.IsNotExist(err) {
		t.Fatalf("keyring still exists after remove: %v", err)
	}
	if strings.Contains(out+errOut, "release-secret-canary") {
		t.Fatalf("release error text leaked to output: %q %q", out, errOut)
	}
	sourceLogCanaryClean(t, cap, "release-secret-canary", id, statePath, keyDir, e.root)
}

func TestSourceRemoveLoggingCleanupErrorAfterRegistryRemoval(t *testing.T) {
	cap := &sourceLogCapture{}
	e := sourceLogEnv(t, cap)
	id := "removecleanup"
	regPath, keyDir, statePath := sourceLogAddStoredSource(t, e, id, true)
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatalf("mkdir state dir: %v", err)
	}
	outside := filepath.Join(e.root, "outside-state-secret")
	fileMode600(t, outside, `{"keep":"outside-state-secret"}`)
	if err := os.Symlink(outside, statePath); err != nil {
		t.Fatalf("symlink state path: %v", err)
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatalf("mkdir keyring dir: %v", err)
	}
	if err := os.Chmod(keyDir, 0o700); err != nil {
		t.Fatalf("chmod keyring dir: %v", err)
	}
	e.enableTTY()
	e.setStdin(id + "\n")

	code, out, _ := e.run("--json", "source", "remove", id)
	if code != 1 {
		t.Fatalf("cleanup failure exit=%d want 1 out=%s", code, out)
	}
	if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "io.error" {
		t.Fatalf("cleanup failure code = %s", c)
	}
	sourceLogAssertCommandFailure(t, cap, "source.remove", "failure", "io.error", 0)
	if srcs := sourceLogRegistrySources(t, regPath); len(srcs) != 0 {
		t.Fatalf("registry not removed before cleanup failure: %+v", srcs)
	}
	if data, err := os.ReadFile(outside); err != nil || string(data) != `{"keep":"outside-state-secret"}` {
		t.Fatalf("outside symlink target changed: %q, %v", data, err)
	}
	if strings.Contains(out, "outside-state-secret") {
		t.Fatalf("cleanup error leaked path/content: %q", out)
	}
	sourceLogCanaryClean(t, cap, id, statePath, outside, "outside-state-secret", keyDir, e.root)
}

func TestSourceRemoveLoggingPreBoundaryFailuresEmitNothing(t *testing.T) {
	t.Run("usage missing operand", func(t *testing.T) {
		cap := &sourceLogCapture{}
		e := sourceLogEnv(t, cap)
		code, out, _ := e.run("--json", "source", "remove")
		if code != 2 {
			t.Fatalf("missing operand exit=%d want 2", code)
		}
		_ = decodeEnvelope(t, out)
		sourceLogAssertNoCalls(t, cap)
	})

	t.Run("invalid id", func(t *testing.T) {
		cap := &sourceLogCapture{}
		e := sourceLogEnv(t, cap)
		code, out, _ := e.run("--json", "source", "remove", "Bad_ID")
		if code != 2 {
			t.Fatalf("invalid id exit=%d want 2", code)
		}
		_ = decodeEnvelope(t, out)
		sourceLogAssertNoCalls(t, cap)
	})

	t.Run("missing source", func(t *testing.T) {
		cap := &sourceLogCapture{}
		e := sourceLogEnv(t, cap)
		sourceLogSetupRegistry(t, e)
		code, out, _ := e.run("--json", "source", "remove", "missing")
		if code != 4 {
			t.Fatalf("missing remove exit=%d want 4", code)
		}
		if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "source.not_found" {
			t.Fatalf("missing code = %s", c)
		}
		sourceLogAssertNoCalls(t, cap)
	})

	t.Run("non-TTY consent required", func(t *testing.T) {
		cap := &sourceLogCapture{}
		e := sourceLogEnv(t, cap)
		id := "removenotty"
		regPath, keyDir, statePath := sourceLogAddStoredSource(t, e, id, true)
		sourceLogPrepareRemoveState(t, e, id, statePath, keyDir)
		code, out, _ := e.run("--json", "source", "remove", id)
		if code != 5 {
			t.Fatalf("non-TTY remove exit=%d want 5", code)
		}
		if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "consent.required" {
			t.Fatalf("non-TTY code = %s", c)
		}
		sourceLogAssertNoCalls(t, cap)
		if srcs := sourceLogRegistrySources(t, regPath); len(srcs) != 1 {
			t.Fatalf("non-TTY remove changed registry: %+v", srcs)
		}
	})

	t.Run("declined confirmation", func(t *testing.T) {
		cap := &sourceLogCapture{}
		e := sourceLogEnv(t, cap)
		id := "removedecline"
		regPath, keyDir, statePath := sourceLogAddStoredSource(t, e, id, true)
		sourceLogPrepareRemoveState(t, e, id, statePath, keyDir)
		e.enableTTY()
		e.setStdin("wrong-id\n")
		code, out, _ := e.run("--json", "source", "remove", id)
		if code != 5 {
			t.Fatalf("declined remove exit=%d want 5", code)
		}
		if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "cancelled" {
			t.Fatalf("declined code = %s", c)
		}
		sourceLogAssertNoCalls(t, cap)
		if _, err := os.Lstat(statePath); err != nil {
			t.Fatalf("state deleted on declined confirmation: %v", err)
		}
		if _, err := os.Lstat(keyDir); err != nil {
			t.Fatalf("keyring deleted on declined confirmation: %v", err)
		}
		if srcs := sourceLogRegistrySources(t, regPath); len(srcs) != 1 {
			t.Fatalf("declined remove changed registry: %+v", srcs)
		}
	})

	t.Run("lock busy after confirmation", func(t *testing.T) {
		cap := &sourceLogCapture{}
		e := sourceLogEnv(t, cap)
		id := "removebusy"
		regPath, keyDir, statePath := sourceLogAddStoredSource(t, e, id, true)
		sourceLogPrepareRemoveState(t, e, id, statePath, keyDir)
		e.enableTTY()
		e.setStdin(id + "\n")
		locksDir := filepath.Join(e.root, "state", "pscku", "v1", "locks")
		held, err := externalsource.AcquireSourceLock(context.Background(), locksDir, id, time.Second)
		if err != nil {
			t.Fatalf("pre-acquire lock: %v", err)
		}
		t.Cleanup(func() { _ = held.Release() })
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		code, out, _ := sourceLogRunCtx(e, ctx, "--json", "source", "remove", id)
		cancel()
		if code != 3 {
			t.Fatalf("lock busy remove exit=%d want 3 out=%s", code, out)
		}
		if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "environment.lock_busy" {
			t.Fatalf("lock busy code = %s", c)
		}
		sourceLogAssertNoCalls(t, cap)
		if srcs := sourceLogRegistrySources(t, regPath); len(srcs) != 1 {
			t.Fatalf("lock busy remove changed registry: %+v", srcs)
		}
		consents, _ := filepath.Glob(filepath.Join(e.root, "state", "pscku", "v1", "consents", "source-remove-"+id+"-*.json"))
		if len(consents) != 0 {
			t.Fatalf("consent recorded before lock acquisition: %v", consents)
		}
	})
}

func TestSourceLoggingCancellationBeforeBoundaryEmitsNothing(t *testing.T) {
	fpr := strings.Repeat("9", 40)
	location := "https://example.invalid/cancel/manifest.json"

	t.Run("add", func(t *testing.T) {
		cap := &sourceLogCapture{}
		e := sourceLogEnv(t, cap)
		keyPath := sourceLogWriteKey(t, e, fpr)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		code, out, _ := sourceLogRunCtx(e, ctx, "--json", "source", "add", "canceladd", location, "--fingerprint", fpr, "--key-file", keyPath)
		if code != 3 {
			t.Fatalf("canceled add exit=%d want 3 out=%s", code, out)
		}
		if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "environment.lock_busy" {
			t.Fatalf("canceled add code = %s", c)
		}
		sourceLogAssertNoCalls(t, cap)
		if len(e.gpg.calls) != 0 {
			t.Fatalf("canceled add invoked keyring: %v", e.gpg.calls)
		}
	})

	t.Run("enable and disable", func(t *testing.T) {
		for _, op := range []string{"enable", "disable"} {
			cap := &sourceLogCapture{}
			e := sourceLogEnv(t, cap)
			regPath, _, _ := sourceLogAddStoredSource(t, e, "canceltoggle", op == "enable")
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			code, out, _ := sourceLogRunCtx(e, ctx, "--json", "source", op, "canceltoggle")
			if code != 3 {
				t.Fatalf("canceled %s exit=%d want 3 out=%s", op, code, out)
			}
			if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "environment.lock_busy" {
				t.Fatalf("canceled %s code = %s", op, c)
			}
			sourceLogAssertNoCalls(t, cap)
			srcs := sourceLogRegistrySources(t, regPath)
			if len(srcs) != 1 || srcs[0].Enabled != (op == "enable") {
				t.Fatalf("canceled %s changed registry: %+v", op, srcs)
			}
		}
	})

	t.Run("remove", func(t *testing.T) {
		cap := &sourceLogCapture{}
		e := sourceLogEnv(t, cap)
		id := "cancelremove"
		regPath, keyDir, statePath := sourceLogAddStoredSource(t, e, id, true)
		sourceLogPrepareRemoveState(t, e, id, statePath, keyDir)
		e.enableTTY()
		e.setStdin(id + "\n")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		code, out, _ := sourceLogRunCtx(e, ctx, "--json", "source", "remove", id)
		if code != 3 {
			t.Fatalf("canceled remove exit=%d want 3 out=%s", code, out)
		}
		if c := envelopeErrorCode(t, decodeEnvelope(t, out)); c != "environment.lock_busy" {
			t.Fatalf("canceled remove code = %s", c)
		}
		sourceLogAssertNoCalls(t, cap)
		if srcs := sourceLogRegistrySources(t, regPath); len(srcs) != 1 {
			t.Fatalf("canceled remove changed registry: %+v", srcs)
		}
		consents, _ := filepath.Glob(filepath.Join(e.root, "state", "pscku", "v1", "consents", "source-remove-"+id+"-*.json"))
		if len(consents) != 0 {
			t.Fatalf("canceled remove recorded consent: %v", consents)
		}
	})
}

type sourceLogFailWriter struct{}

func (sourceLogFailWriter) Write([]byte) (int, error) {
	return 0, errors.New("writer-secret-canary")
}

func TestSourceListLoggingEmitsNothing(t *testing.T) {
	cap := &sourceLogCapture{}
	e := sourceLogEnv(t, cap)
	sourceLogAddStoredSource(t, e, "listed", true)
	code, out, errOut := e.run("--json", "source", "list")
	if code != 0 {
		t.Fatalf("source list exit=%d stderr=%s out=%s", code, errOut, out)
	}
	env := decodeEnvelope(t, out)
	if env["ok"] != true || env["command"] != "source.list" {
		t.Fatalf("source list envelope = %v", env)
	}
	sourceLogAssertNoCalls(t, cap)
}

func TestSourceMutationLoggingFailuresAreNonFatal(t *testing.T) {
	t.Run("logger factory failure", func(t *testing.T) {
		e := newTestEnv(t)
		calls := 0
		e.deps.AppVersion = "0.4.0-test"
		e.deps.InvocationID = sourceLogInvocationID
		e.deps.NewLogger = func(logging.Config) (*logging.Logger, error) {
			calls++
			return nil, errors.New("factory-secret-canary")
		}
		fpr := strings.Repeat("1", 40)
		keyPath := sourceLogWriteKey(t, e, fpr)
		code, out, errOut := e.run("--json", "source", "add", "nonfatalfactory", "https://example.invalid/nonfatalfactory/manifest.json", "--fingerprint", fpr, "--key-file", keyPath)
		if code != 0 {
			t.Fatalf("source add with factory failure exit=%d stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		if env["ok"] != true || env["command"] != "source.add" {
			t.Fatalf("envelope = %v", env)
		}
		if calls != 1 {
			t.Fatalf("factory calls = %d, want 1 (no retry)", calls)
		}
		if strings.Contains(out+errOut, "factory-secret-canary") {
			t.Fatalf("factory error leaked to output: %q %q", out, errOut)
		}
		regPath := filepath.Join(e.root, "config", "pscku", "sources.json")
		if srcs := sourceLogRegistrySources(t, regPath); len(srcs) != 1 || srcs[0].ID != "nonfatalfactory" {
			t.Fatalf("mutation did not persist: %+v", srcs)
		}
	})

	t.Run("logger writer failure", func(t *testing.T) {
		e := newTestEnv(t)
		calls := 0
		e.deps.AppVersion = "0.4.0-test"
		e.deps.InvocationID = sourceLogInvocationID
		e.deps.NewLogger = func(cfg logging.Config) (*logging.Logger, error) {
			calls++
			return logging.New(logging.Config{
				Writer:       sourceLogFailWriter{},
				Now:          cfg.Now,
				AppVersion:   cfg.AppVersion,
				Component:    cfg.Component,
				InvocationID: cfg.InvocationID,
			})
		}
		regPath, _, _ := sourceLogAddStoredSource(t, e, "nonfatalwriter", true)
		code, out, errOut := e.run("--json", "source", "disable", "nonfatalwriter")
		if code != 0 {
			t.Fatalf("source disable with writer failure exit=%d stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		if env["ok"] != true || env["command"] != "source.disable" {
			t.Fatalf("envelope = %v", env)
		}
		if calls != 1 {
			t.Fatalf("factory calls = %d, want 1", calls)
		}
		if strings.Contains(out+errOut, "writer-secret-canary") {
			t.Fatalf("writer error leaked to output: %q %q", out, errOut)
		}
		srcs := sourceLogRegistrySources(t, regPath)
		if len(srcs) != 1 || srcs[0].Enabled {
			t.Fatalf("mutation did not persist: %+v", srcs)
		}
	})
}
