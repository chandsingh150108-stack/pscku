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

	"pscku/internal/elevation"
	"pscku/internal/errs"
	"pscku/internal/logging"
	"pscku/internal/pacman"
	"pscku/internal/plannerbridge"
)

const (
	mutateTestInvocationID = "fedcba9876543210fedcba9876543210"
	mutateTestAppVersion   = "0.4.0-mutate-test"
)

type mutateTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func newMutateTestClock(start time.Time) *mutateTestClock {
	return &mutateTestClock{now: start}
}

func (c *mutateTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *mutateTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type mutateTestLogSink struct {
	op           bytes.Buffer
	audit        bytes.Buffer
	factoryCalls int
	lastCfg      logging.Config
}

func (s *mutateTestLogSink) install(e *testEnv) {
	e.deps.NewLogger = func(cfg logging.Config) (*logging.Logger, error) {
		s.factoryCalls++
		s.lastCfg = cfg
		return logging.New(logging.Config{
			Writer:       &s.op,
			AuditWriter:  &s.audit,
			Now:          cfg.Now,
			AppVersion:   cfg.AppVersion,
			Component:    cfg.Component,
			InvocationID: cfg.InvocationID,
			Level:        cfg.Level,
			Quiet:        cfg.Quiet,
		})
	}
}

func mutateTestEnv(t *testing.T, clock *mutateTestClock) *testEnv {
	t.Helper()
	e := newTestEnv(t)
	e.enableTTY()
	e.deps.Now = clock.Now
	e.deps.AppVersion = mutateTestAppVersion
	e.deps.InvocationID = mutateTestInvocationID
	return e
}

func mutateTestDecodeRecords(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	raw := buf.String()
	if raw == "" {
		return nil
	}
	if !strings.HasSuffix(raw, "\n") {
		t.Fatalf("log buffer not newline terminated: %q", raw)
	}
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	recs := make([]map[string]any, 0, len(lines))
	for i, line := range lines {
		if line == "" {
			t.Fatalf("blank log line %d: %q", i+1, raw)
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode log line %d %q: %v", i+1, line, err)
		}
		recs = append(recs, rec)
	}
	return recs
}

var mutateTestCommonKeys = []string{
	"schema_version", "ts", "level", "event", "app_version", "component",
	"invocation_id", "seq", "redaction_version",
}

func mutateTestExactKeys(t *testing.T, rec map[string]any, extra ...string) {
	t.Helper()
	want := make(map[string]struct{}, len(mutateTestCommonKeys)+len(extra))
	for _, k := range mutateTestCommonKeys {
		want[k] = struct{}{}
	}
	for _, k := range extra {
		want[k] = struct{}{}
	}
	if len(rec) != len(want) {
		t.Fatalf("record keys = %v, want exactly %v", mutateTestKeys(rec), want)
	}
	for k := range rec {
		if _, ok := want[k]; !ok {
			t.Fatalf("unexpected field %q in record %v", k, rec)
		}
	}
}

func mutateTestKeys(rec map[string]any) []string {
	out := make([]string, 0, len(rec))
	for k := range rec {
		out = append(out, k)
	}
	return out
}

func mutateTestAssertEnvelope(t *testing.T, rec map[string]any, event string, seq int, level string) {
	t.Helper()
	if rec["event"] != event {
		t.Fatalf("event = %v, want %s", rec["event"], event)
	}
	if rec["seq"] != float64(seq) {
		t.Fatalf("%s seq = %v, want %d", event, rec["seq"], seq)
	}
	if rec["schema_version"] != "1" || rec["redaction_version"] != "1" {
		t.Fatalf("%s schema/redaction = %v/%v", event, rec["schema_version"], rec["redaction_version"])
	}
	if rec["app_version"] != mutateTestAppVersion {
		t.Fatalf("%s app_version = %v", event, rec["app_version"])
	}
	if rec["component"] != "cli" || rec["invocation_id"] != mutateTestInvocationID {
		t.Fatalf("%s component/invocation = %v/%v", event, rec["component"], rec["invocation_id"])
	}
	if rec["level"] != level {
		t.Fatalf("%s level = %v, want %s", event, rec["level"], level)
	}
	if ts, _ := rec["ts"].(string); ts == "" {
		t.Fatalf("%s missing ts", event)
	}
}

func mutateTestAssertFourEvents(t *testing.T, sink *mutateTestLogSink) []map[string]any {
	t.Helper()
	if sink.audit.Len() != 0 {
		t.Fatalf("audit writer received mutation events: %q", sink.audit.String())
	}
	recs := mutateTestDecodeRecords(t, &sink.op)
	wantEvents := []string{"command.start", "transaction.start", "transaction.finish", "command.finish"}
	if len(recs) != len(wantEvents) {
		t.Fatalf("operational records = %d, want %d: %q", len(recs), len(wantEvents), sink.op.String())
	}
	for i, want := range wantEvents {
		if recs[i]["event"] != want {
			t.Fatalf("record %d event = %v, want %s", i, recs[i]["event"], want)
		}
		if recs[i]["seq"] != float64(i+1) {
			t.Fatalf("record %d seq = %v, want %d", i, recs[i]["seq"], i+1)
		}
	}
	return recs
}

func mutateTestInt(t *testing.T, rec map[string]any, key string) int64 {
	t.Helper()
	v, ok := rec[key]
	if !ok {
		t.Fatalf("missing %s in %v", key, rec)
	}
	f, ok := v.(float64)
	if !ok {
		t.Fatalf("%s = %v (%T), want integer", key, v, v)
	}
	return int64(f)
}

func mutateTestAssertFinishFailure(t *testing.T, recs []map[string]any, result, errorCode string, durationMS int64) {
	t.Helper()
	for _, idx := range []int{2, 3} {
		rec := recs[idx]
		mutateTestAssertEnvelope(t, rec, rec["event"].(string), idx+1, "WARN")
		if rec["result"] != result {
			t.Fatalf("%s result = %v, want %s", rec["event"], rec["result"], result)
		}
		if rec["error_code"] != errorCode {
			t.Fatalf("%s error_code = %v, want %s", rec["event"], rec["error_code"], errorCode)
		}
		if got := mutateTestInt(t, rec, "duration_ms"); got != durationMS {
			t.Fatalf("%s duration_ms = %d, want %d", rec["event"], got, durationMS)
		}
	}
}

func TestPlanTargetCount(t *testing.T) {
	if got := planTargetCount(nil); got != 0 {
		t.Fatalf("nil plan target count = %d", got)
	}
	plan := &plannerbridge.Plan{Nodes: []plannerbridge.ResolvedNode{
		{Action: plannerbridge.ActionInstall},
		{Action: plannerbridge.ActionUpgrade},
		{Action: plannerbridge.ActionRemove},
		{Action: plannerbridge.ActionReplaceAdd},
		{Action: plannerbridge.ActionReplaceRemove},
	}}
	if got := planTargetCount(plan); got != 3 {
		t.Fatalf("mixed plan target count = %d, want 3", got)
	}
}

func TestMutateLoggingSuccessOperations(t *testing.T) {
	cases := []struct {
		name    string
		argv    []string
		runner  func(context.Context, string, ...string) (pacman.Result, error)
		wantOp  string
		wantTgt int64
	}{
		{
			name:    "install",
			argv:    []string{"--json", "--yes", "install", "app"},
			runner:  installRunner("1.0-1", "other 0.1-1\n"),
			wantOp:  "install",
			wantTgt: 1,
		},
		{
			name:    "remove",
			argv:    []string{"--json", "--yes", "remove", "app"},
			runner:  removeUpgradeRunner(),
			wantOp:  "remove",
			wantTgt: 1,
		},
		{
			name:    "upgrade",
			argv:    []string{"--json", "--yes", "upgrade"},
			runner:  removeUpgradeRunner(),
			wantOp:  "upgrade",
			wantTgt: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := newMutateTestClock(fixedNow)
			e := mutateTestEnv(t, clock)
			sink := &mutateTestLogSink{}
			sink.install(e)
			e.runner.fn = tc.runner
			e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
				clock.Advance(1500 * time.Millisecond)
				return elevation.Result{ExitCode: 0}, nil
			}
			code, out, errOut := e.run(tc.argv...)
			if code != 0 {
				t.Fatalf("exit=%d stderr=%s", code, errOut)
			}
			env := decodeEnvelope(t, out)
			if env["ok"] != true {
				t.Fatalf("envelope = %v", env)
			}
			if e.elev.callCount() != 1 {
				t.Fatalf("elevation calls = %d, want 1", e.elev.callCount())
			}
			if sink.factoryCalls != 1 {
				t.Fatalf("logger factory calls = %d, want 1", sink.factoryCalls)
			}
			if sink.lastCfg.Dir == "" || sink.lastCfg.Component != logging.ComponentCLI ||
				sink.lastCfg.AppVersion != mutateTestAppVersion ||
				sink.lastCfg.InvocationID != mutateTestInvocationID ||
				sink.lastCfg.Writer != nil || sink.lastCfg.AuditWriter != nil {
				t.Fatalf("logger config = %+v", sink.lastCfg)
			}

			recs := mutateTestAssertFourEvents(t, sink)
			for i, rec := range recs {
				event := rec["event"].(string)
				switch i {
				case 0:
					mutateTestAssertEnvelope(t, rec, event, i+1, "INFO")
					mutateTestExactKeys(t, rec, "operation", "target_count")
					if rec["operation"] != tc.wantOp || mutateTestInt(t, rec, "target_count") != tc.wantTgt {
						t.Fatalf("command.start = %v", rec)
					}
				case 1:
					mutateTestAssertEnvelope(t, rec, event, i+1, "INFO")
					mutateTestExactKeys(t, rec, "operation", "backend", "target_count")
					if rec["operation"] != tc.wantOp || rec["backend"] != "pacman" || mutateTestInt(t, rec, "target_count") != tc.wantTgt {
						t.Fatalf("transaction.start = %v", rec)
					}
				case 2:
					mutateTestAssertEnvelope(t, rec, event, i+1, "INFO")
					mutateTestExactKeys(t, rec, "operation", "backend", "target_count", "result", "duration_ms", "exit_code")
					if rec["operation"] != tc.wantOp || rec["backend"] != "pacman" ||
						mutateTestInt(t, rec, "target_count") != tc.wantTgt || rec["result"] != "success" {
						t.Fatalf("transaction.finish = %v", rec)
					}
					if got := mutateTestInt(t, rec, "duration_ms"); got != 1500 {
						t.Fatalf("transaction.finish duration_ms = %d, want 1500", got)
					}
					if got := mutateTestInt(t, rec, "exit_code"); got != 0 {
						t.Fatalf("transaction.finish exit_code = %d, want 0", got)
					}
				case 3:
					mutateTestAssertEnvelope(t, rec, event, i+1, "INFO")
					mutateTestExactKeys(t, rec, "operation", "target_count", "result", "duration_ms")
					if rec["operation"] != tc.wantOp || mutateTestInt(t, rec, "target_count") != tc.wantTgt || rec["result"] != "success" {
						t.Fatalf("command.finish = %v", rec)
					}
					if got := mutateTestInt(t, rec, "duration_ms"); got != 1500 {
						t.Fatalf("command.finish duration_ms = %d, want 1500", got)
					}
				}
			}
		})
	}
}

func TestMutateLoggingHelperNonzeroExitWithoutRunError(t *testing.T) {
	clock := newMutateTestClock(fixedNow)
	e := mutateTestEnv(t, clock)
	sink := &mutateTestLogSink{}
	sink.install(e)
	e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
	e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
		clock.Advance(420 * time.Millisecond)
		return elevation.Result{ExitCode: 7}, nil
	}
	code, out, _ := e.run("--json", "--yes", "install", "app")
	if code != 1 {
		t.Fatalf("helper nonzero exit code = %d, want 1", code)
	}
	env := decodeEnvelope(t, out)
	if errCode := envelopeErrorCode(t, env); errCode != errs.CodeTransactionFailed {
		t.Fatalf("envelope error code = %s, want transaction.failed", errCode)
	}
	recs := mutateTestAssertFourEvents(t, sink)
	mutateTestAssertEnvelope(t, recs[0], "command.start", 1, "INFO")
	mutateTestExactKeys(t, recs[0], "operation", "target_count")
	mutateTestAssertEnvelope(t, recs[1], "transaction.start", 2, "INFO")
	mutateTestExactKeys(t, recs[1], "operation", "backend", "target_count")
	mutateTestAssertFinishFailure(t, recs, "failure", errs.CodeTransactionFailed, 420)

	mutateTestExactKeys(t, recs[2], "operation", "backend", "target_count", "result", "error_code", "duration_ms", "exit_code")
	if got := mutateTestInt(t, recs[2], "exit_code"); got != 7 {
		t.Fatalf("transaction.finish exit_code = %d, want 7", got)
	}
	mutateTestExactKeys(t, recs[3], "operation", "target_count", "result", "error_code", "duration_ms")
}

func TestMutateLoggingRunErrorMappingAndExitCodeRules(t *testing.T) {
	type wantExit struct {
		present bool
		value   int64
	}
	cases := []struct {
		name         string
		runErr       error
		result       elevation.Result
		wantCode     string
		wantResult   string
		wantErrCode  string
		wantExitCode wantExit
	}{
		{
			name:        "cancelled context with zero exit omits exit_code",
			runErr:      context.Canceled,
			result:      elevation.Result{ExitCode: 0},
			wantCode:    errs.CodeCancelled,
			wantResult:  "cancelled",
			wantErrCode: errs.CodeCancelled,
		},
		{
			name:        "elevation failure with zero exit omits exit_code",
			runErr:      &elevation.Error{Kind: elevation.ErrDenied, Code: elevation.CodeElevationDenied, Exit: elevation.CanonicalExitRefused, Op: "elevate"},
			result:      elevation.Result{ExitCode: 0},
			wantCode:    elevation.CodeElevationDenied,
			wantResult:  "failure",
			wantErrCode: elevation.CodeElevationDenied,
		},
		{
			name:         "run error with positive child exit includes exit_code",
			runErr:       &elevation.Error{Kind: elevation.ErrExit, Code: errs.CodeTransactionFailed, Exit: elevation.CanonicalExitRuntime, Op: "elevate", ProcessExit: 9},
			result:       elevation.Result{ExitCode: 9},
			wantCode:     errs.CodeTransactionFailed,
			wantResult:   "failure",
			wantErrCode:  errs.CodeTransactionFailed,
			wantExitCode: wantExit{present: true, value: 9},
		},
		{
			name:        "run error with negative signal exit omits exit_code",
			runErr:      &elevation.Error{Kind: elevation.ErrExit, Code: errs.CodeTransactionFailed, Exit: elevation.CanonicalExitRuntime, Op: "elevate"},
			result:      elevation.Result{ExitCode: -15},
			wantCode:    errs.CodeTransactionFailed,
			wantResult:  "failure",
			wantErrCode: errs.CodeTransactionFailed,
		},
		{
			name:        "no run error with negative exit maps transaction failure and omits exit_code",
			runErr:      nil,
			result:      elevation.Result{ExitCode: -1},
			wantCode:    errs.CodeTransactionFailed,
			wantResult:  "failure",
			wantErrCode: errs.CodeTransactionFailed,
		},
		{
			name:        "generic run error falls back to runtime error",
			runErr:      errors.New("raw error text canary"),
			result:      elevation.Result{ExitCode: 0},
			wantCode:    errs.CodeRuntimeError,
			wantResult:  "failure",
			wantErrCode: errs.CodeRuntimeError,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := newMutateTestClock(fixedNow)
			e := mutateTestEnv(t, clock)
			sink := &mutateTestLogSink{}
			sink.install(e)
			e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
				clock.Advance(75 * time.Millisecond)
				return tc.result, tc.runErr
			}
			code, out, _ := e.run("--json", "--yes", "install", "app")
			if code == 0 {
				t.Fatalf("expected failure exit, got 0")
			}
			env := decodeEnvelope(t, out)
			if got := envelopeErrorCode(t, env); got != tc.wantCode {
				t.Fatalf("envelope error code = %s, want %s", got, tc.wantCode)
			}
			recs := mutateTestAssertFourEvents(t, sink)
			mutateTestAssertFinishFailure(t, recs, tc.wantResult, tc.wantErrCode, 75)

			transactionFinishKeys := []string{"operation", "backend", "target_count", "result", "error_code", "duration_ms"}
			if tc.wantExitCode.present {
				transactionFinishKeys = append(transactionFinishKeys, "exit_code")
			}
			mutateTestExactKeys(t, recs[2], transactionFinishKeys...)
			exitVal, hasExit := recs[2]["exit_code"]
			if tc.wantExitCode.present {
				if !hasExit {
					t.Fatalf("transaction.finish missing exit_code in %v", recs[2])
				}
				if got := mutateTestInt(t, recs[2], "exit_code"); got != tc.wantExitCode.value {
					t.Fatalf("transaction.finish exit_code = %d, want %d", got, tc.wantExitCode.value)
				}
			} else if hasExit {
				t.Fatalf("transaction.finish unexpectedly has exit_code = %v", exitVal)
			}
			mutateTestExactKeys(t, recs[3], "operation", "target_count", "result", "error_code", "duration_ms")
			if recs[3]["operation"] != "install" || mutateTestInt(t, recs[3], "target_count") != 1 {
				t.Fatalf("command.finish fields = %v", recs[3])
			}
		})
	}
}

func TestMutateLoggingDurationAndBackwardClock(t *testing.T) {
	cases := []struct {
		name         string
		advance      time.Duration
		wantDuration *int64
	}{
		{name: "stepped forward", advance: 1500 * time.Millisecond, wantDuration: func() *int64 { v := int64(1500); return &v }()},
		{name: "fixed zero", advance: 0, wantDuration: func() *int64 { v := int64(0); return &v }()},
		{name: "backward clock omitted", advance: -2 * time.Second, wantDuration: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := newMutateTestClock(fixedNow)
			e := mutateTestEnv(t, clock)
			sink := &mutateTestLogSink{}
			sink.install(e)
			e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
				clock.Advance(tc.advance)
				return elevation.Result{ExitCode: 0}, nil
			}
			code, _, errOut := e.run("--json", "--yes", "install", "app")
			if code != 0 {
				t.Fatalf("exit=%d stderr=%s", code, errOut)
			}
			recs := mutateTestAssertFourEvents(t, sink)
			for _, idx := range []int{0, 1} {
				if _, ok := recs[idx]["duration_ms"]; ok {
					t.Fatalf("start record %v unexpectedly has duration_ms", recs[idx])
				}
			}
			for _, idx := range []int{2, 3} {
				val, ok := recs[idx]["duration_ms"]
				if tc.wantDuration == nil {
					if ok {
						t.Fatalf("%v has duration_ms = %v, want omitted", recs[idx]["event"], val)
					}
					continue
				}
				if !ok {
					t.Fatalf("%v missing duration_ms", recs[idx]["event"])
				}
				if got := mutateTestInt(t, recs[idx], "duration_ms"); got != *tc.wantDuration {
					t.Fatalf("%v duration_ms = %d, want %d", recs[idx]["event"], got, *tc.wantDuration)
				}
			}
		})
	}
}

type mutateFailingWriter struct {
	mu    sync.Mutex
	calls int
}

func (w *mutateFailingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.calls++
	w.mu.Unlock()
	return 0, errors.New("CANARY_WRITER_FAILURE")
}

func (w *mutateFailingWriter) callCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.calls
}

func TestMutateLoggingFailuresAreNonFatal(t *testing.T) {
	t.Run("writer failure does not change mutation or skip finishes", func(t *testing.T) {
		clock := newMutateTestClock(fixedNow)
		e := mutateTestEnv(t, clock)
		opWriter := &mutateFailingWriter{}
		auditWriter := &mutateFailingWriter{}
		e.deps.NewLogger = func(cfg logging.Config) (*logging.Logger, error) {
			return logging.New(logging.Config{
				Writer:       opWriter,
				AuditWriter:  auditWriter,
				Now:          cfg.Now,
				AppVersion:   cfg.AppVersion,
				Component:    cfg.Component,
				InvocationID: cfg.InvocationID,
				Level:        cfg.Level,
				Quiet:        cfg.Quiet,
			})
		}
		e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			clock.Advance(10 * time.Millisecond)
			return elevation.Result{ExitCode: 0}, nil
		}
		code, out, errOut := e.run("--json", "--yes", "install", "app")
		if code != 0 {
			t.Fatalf("logging failure changed exit=%d stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if env["ok"] != true {
			t.Fatalf("logging failure changed envelope: %v", env)
		}
		if e.elev.callCount() != 1 {
			t.Fatalf("elevation calls = %d, want 1", e.elev.callCount())
		}
		if got := opWriter.callCount(); got != 4 {
			t.Fatalf("operational write attempts = %d, want 4", got)
		}
		if got := auditWriter.callCount(); got != 0 {
			t.Fatalf("audit write attempts = %d, want 0", got)
		}
		if strings.Contains(errOut, "CANARY_WRITER_FAILURE") || strings.Contains(out, "CANARY_WRITER_FAILURE") {
			t.Fatalf("logging failure leaked to output: out=%q err=%q", out, errOut)
		}
	})

	t.Run("factory error is ignored once", func(t *testing.T) {
		clock := newMutateTestClock(fixedNow)
		e := mutateTestEnv(t, clock)
		calls := 0
		e.deps.NewLogger = func(logging.Config) (*logging.Logger, error) {
			calls++
			return nil, errors.New("CANARY_FACTORY_FAILURE")
		}
		e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			clock.Advance(10 * time.Millisecond)
			return elevation.Result{ExitCode: 0}, nil
		}
		code, out, errOut := e.run("--json", "--yes", "install", "app")
		if code != 0 {
			t.Fatalf("factory failure changed exit=%d stderr=%s", code, errOut)
		}
		env := decodeEnvelope(t, out)
		if env["ok"] != true {
			t.Fatalf("factory failure changed envelope: %v", env)
		}
		if calls != 1 {
			t.Fatalf("factory calls = %d, want 1", calls)
		}
		if strings.Contains(errOut, "CANARY_FACTORY_FAILURE") || strings.Contains(out, "CANARY_FACTORY_FAILURE") {
			t.Fatalf("factory failure leaked to output: out=%q err=%q", out, errOut)
		}
	})
}

func TestMutateLoggingExcludedPathsEmitNothing(t *testing.T) {
	cases := []struct {
		name     string
		setup    func(t *testing.T, e *testEnv)
		argv     []string
		wantExit int
	}{
		{
			name: "dry-run",
			setup: func(t *testing.T, e *testEnv) {
				e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			},
			argv:     []string{"--json", "--dry-run", "install", "app"},
			wantExit: 0,
		},
		{
			name: "non-tty pre-config refusal",
			setup: func(t *testing.T, e *testEnv) {
				e.deps.TTY = ttyStateFalse()
				e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			},
			argv:     []string{"--json", "install", "app"},
			wantExit: 5,
		},
		{
			name: "offline refusal",
			setup: func(t *testing.T, e *testEnv) {
				e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			},
			argv:     []string{"--json", "--offline", "install", "app"},
			wantExit: 3,
		},
		{
			name: "root override refusal",
			setup: func(t *testing.T, e *testEnv) {
				e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			},
			argv:     []string{"--json", "--root", "/tmp", "install", "app"},
			wantExit: 5,
		},
		{
			name: "euid zero refusal",
			setup: func(t *testing.T, e *testEnv) {
				e.euid = 0
				e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			},
			argv:     []string{"--json", "install", "app"},
			wantExit: 5,
		},
		{
			name: "missing elevation boundary",
			setup: func(t *testing.T, e *testEnv) {
				e.deps.Elevation = nil
				e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			},
			argv:     []string{"--json", "--yes", "install", "app"},
			wantExit: 3,
		},
		{
			name: "config error",
			setup: func(t *testing.T, e *testEnv) {
				e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			},
			argv:     []string{"--json", "--yes", "--config", filepath.Join(t.TempDir(), "missing-canary-config.json"), "install", "app"},
			wantExit: -1,
		},
		{
			name: "plan error",
			setup: func(t *testing.T, e *testEnv) {
				e.runner.fn = removeUpgradeRunner()
			},
			argv:     []string{"--json", "--yes", "remove", "missing"},
			wantExit: 4,
		},
		{
			name: "declined confirmation",
			setup: func(t *testing.T, e *testEnv) {
				e.setStdin("n\n")
				e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			},
			argv:     []string{"--json", "install", "app"},
			wantExit: 5,
		},
		{
			name: "stale plan digest before boundary",
			setup: func(t *testing.T, e *testEnv) {
				e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")
			},
			argv:     []string{"--json", "--yes", "--plan-digest", "sha256:" + strings.Repeat("0", 64), "install", "app"},
			wantExit: 5,
		},
		{
			name: "revalidation drift",
			setup: func(t *testing.T, e *testEnv) {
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
			},
			argv:     []string{"--json", "--yes", "install", "app"},
			wantExit: 5,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := newMutateTestClock(fixedNow)
			e := newTestEnv(t)
			e.enableTTY()
			e.deps.Now = clock.Now
			e.deps.AppVersion = mutateTestAppVersion
			e.deps.InvocationID = mutateTestInvocationID
			sink := &mutateTestLogSink{}
			sink.install(e)
			tc.setup(t, e)
			code, out, errOut := e.run(tc.argv...)
			if tc.wantExit >= 0 && code != tc.wantExit {
				t.Fatalf("exit=%d want %d out=%q err=%q", code, tc.wantExit, out, errOut)
			}
			if tc.wantExit < 0 && code == 0 {
				t.Fatalf("expected failure exit, got 0 out=%q", out)
			}
			if sink.factoryCalls != 0 {
				t.Fatalf("logger factory called %d times on excluded path", sink.factoryCalls)
			}
			if sink.op.Len() != 0 || sink.audit.Len() != 0 {
				t.Fatalf("excluded path wrote logs: op=%q audit=%q", sink.op.String(), sink.audit.String())
			}
			if e.elev.callCount() != 0 {
				t.Fatalf("excluded path invoked elevation %d times", e.elev.callCount())
			}
			p := logsTestPaths(t, e)
			if _, err := os.Lstat(p.LogsDir); !os.IsNotExist(err) {
				t.Fatalf("excluded path created logs dir %q: err=%v", p.LogsDir, err)
			}
		})
	}
}

func TestMutateLoggingElevationRequestValidationFailureEmitsNothing(t *testing.T) {
	clock := newMutateTestClock(fixedNow)
	e := newTestEnv(t)
	e.enableTTY()
	e.deps.Now = clock.Now
	e.deps.AppVersion = mutateTestAppVersion
	e.deps.InvocationID = mutateTestInvocationID
	sink := &mutateTestLogSink{}
	sink.install(e)
	a := New(e.deps)
	p := logsTestPaths(t, e)
	inv := &invocation{app: a, p: p}
	req := plannerbridge.Request{
		Operation: plannerbridge.OperationInstall,
		Targets:   []plannerbridge.TargetSpec{{Raw: "local/app", Name: "app", Repo: "local"}},
	}
	plan := &plannerbridge.Plan{Nodes: []plannerbridge.ResolvedNode{{Action: plannerbridge.ActionInstall}}}
	out := a.executeOfficialMutation(context.Background(), inv, "install", req, plan)
	if out.fail == nil {
		t.Fatal("expected elevation request validation failure")
	}
	if out.fail.err.Code != errs.CodeHelperRejected {
		t.Fatalf("failure code = %s, want %s", out.fail.err.Code, errs.CodeHelperRejected)
	}
	if sink.factoryCalls != 0 {
		t.Fatalf("logger factory called %d times on elevation request validation failure", sink.factoryCalls)
	}
	if sink.op.Len() != 0 || sink.audit.Len() != 0 {
		t.Fatalf("elevation request validation failure wrote logs: op=%q audit=%q", sink.op.String(), sink.audit.String())
	}
	if e.elev.callCount() != 0 {
		t.Fatalf("elevation invoked %d times on invalid request", e.elev.callCount())
	}
	if _, err := os.Lstat(p.LogsDir); !os.IsNotExist(err) {
		t.Fatalf("elevation request validation failure created logs dir %q: err=%v", p.LogsDir, err)
	}
}

func TestMutateLoggingPrivacyCanaries(t *testing.T) {
	clock := newMutateTestClock(fixedNow)
	e := mutateTestEnv(t, clock)
	sink := &mutateTestLogSink{}
	sink.install(e)
	e.env["PSCKU_CANARY_SECRET"] = "CANARY_ENV_SECRET_123"
	const canaryTarget = "canarysecretpkg"
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Si") {
			return pacman.Result{Stdout: infoBlock("core", canaryTarget, "1.0-1", "x86_64")}, nil
		}
		if containsArg(args, "-Q") {
			return pacman.Result{Stdout: ""}, nil
		}
		return pacman.Result{ExitCode: 1}, nil
	}
	e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
		clock.Advance(30 * time.Millisecond)
		return elevation.Result{ExitCode: 0}, errors.New("CANARY_RAW_ERROR_TEXT /home/canary-secret-path token=abc123")
	}
	code, out, _ := e.run("--json", "--yes", "install", canaryTarget)
	if code == 0 {
		t.Fatalf("expected failure exit, got 0")
	}
	env := decodeEnvelope(t, out)
	if got := envelopeErrorCode(t, env); got != errs.CodeRuntimeError {
		t.Fatalf("envelope error code = %s, want runtime.error", got)
	}
	recs := mutateTestAssertFourEvents(t, sink)
	mutateTestAssertFinishFailure(t, recs, "failure", errs.CodeRuntimeError, 30)

	rawRecords := sink.op.String()
	canaries := []string{
		canaryTarget,
		"CANARY_RAW_ERROR_TEXT",
		"/home/canary-secret-path",
		"token=abc123",
		"CANARY_ENV_SECRET_123",
		e.root,
		"target_names",
		`"path"`,
		`"source_id"`,
		`"url_origin"`,
		`"package_base"`,
		`"commit"`,
		"--yes",
	}
	for _, canary := range canaries {
		if strings.Contains(rawRecords, canary) {
			t.Fatalf("mutation logs leaked canary %q: %s", canary, rawRecords)
		}
	}
	for i, rec := range recs {
		var extra []string
		switch i {
		case 0:
			extra = []string{"operation", "target_count"}
		case 1:
			extra = []string{"operation", "backend", "target_count"}
		case 2:
			extra = []string{"operation", "backend", "target_count", "result", "error_code", "duration_ms"}
		case 3:
			extra = []string{"operation", "target_count", "result", "error_code", "duration_ms"}
		}
		mutateTestExactKeys(t, rec, extra...)
	}
}
