package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"pscku/internal/cliargs"
	"pscku/internal/logging"
	"pscku/internal/paths"
	"pscku/internal/repair"
)

// installRepairLogger installs a deterministic in-memory logging factory on e
// and returns the operational/audit capture buffers plus the factory call
// count. Injected writers perform no filesystem logging I/O.
func installRepairLogger(e *testEnv) (*bytes.Buffer, *bytes.Buffer, *int) {
	e.deps.InvocationID = logsTestInvocationID
	opBuf := &bytes.Buffer{}
	auditBuf := &bytes.Buffer{}
	calls := 0
	e.deps.NewLogger = func(cfg logging.Config) (*logging.Logger, error) {
		calls++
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
	return opBuf, auditBuf, &calls
}

func repairLogRecords(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	text := strings.TrimSpace(buf.String())
	if text == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	out := make([]map[string]any, 0, len(lines))
	for i, line := range lines {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("record %d is not one JSON object: %v (%q)", i+1, err, line)
		}
		out = append(out, rec)
	}
	return out
}

func repairLogAssertBase(t *testing.T, rec map[string]any, event, level string) {
	t.Helper()
	if rec["schema_version"] != "1" || rec["redaction_version"] != "1" {
		t.Fatalf("schema/redaction version = %v/%v: %v", rec["schema_version"], rec["redaction_version"], rec)
	}
	if rec["event"] != event || rec["level"] != level {
		t.Fatalf("event/level = %v/%v, want %s/%s: %v", rec["event"], rec["level"], event, level, rec)
	}
	if rec["app_version"] != "0.4.0" || rec["component"] != "cli" || rec["invocation_id"] != logsTestInvocationID {
		t.Fatalf("envelope = %v", rec)
	}
}

func repairLogAssertKeys(t *testing.T, rec map[string]any, want ...string) {
	t.Helper()
	got := make([]string, 0, len(rec))
	for k := range rec {
		got = append(got, k)
	}
	sort.Strings(got)
	sortedWant := append([]string(nil), want...)
	sort.Strings(sortedWant)
	if strings.Join(got, ",") != strings.Join(sortedWant, ",") {
		t.Fatalf("record keys = %v, want %v (record=%v)", got, sortedWant, rec)
	}
}

func repairLogInt(t *testing.T, rec map[string]any, key string) int64 {
	t.Helper()
	v, ok := rec[key].(float64)
	if !ok {
		t.Fatalf("field %q = %v (%T), want integer", key, rec[key], rec[key])
	}
	if v != float64(int64(v)) {
		t.Fatalf("field %q = %v, want integer", key, v)
	}
	return int64(v)
}

func repairLogAssertStart(t *testing.T, rec map[string]any, targetCount int) {
	t.Helper()
	repairLogAssertBase(t, rec, "command.start", "INFO")
	repairLogAssertKeys(t, rec,
		"schema_version", "ts", "level", "event", "app_version", "component",
		"invocation_id", "seq", "operation", "target_count", "redaction_version")
	if rec["operation"] != "repair" {
		t.Fatalf("start operation = %v", rec["operation"])
	}
	if got := repairLogInt(t, rec, "target_count"); got != int64(targetCount) {
		t.Fatalf("start target_count = %d, want %d", got, targetCount)
	}
	for _, omitted := range []string{"result", "error_code", "duration_ms", "exit_code"} {
		if _, ok := rec[omitted]; ok {
			t.Fatalf("start record unexpectedly includes %q: %v", omitted, rec)
		}
	}
}

func repairLogAssertFinish(t *testing.T, rec map[string]any, targetCount int, result, errorCode string, durationMS int64, withDuration bool) {
	t.Helper()
	level := "WARN"
	if result == "success" {
		level = "INFO"
	}
	repairLogAssertBase(t, rec, "command.finish", level)
	keys := []string{
		"schema_version", "ts", "level", "event", "app_version", "component",
		"invocation_id", "seq", "operation", "target_count", "result", "redaction_version",
	}
	if withDuration {
		keys = append(keys, "duration_ms")
	}
	if result != "success" {
		keys = append(keys, "error_code")
	}
	repairLogAssertKeys(t, rec, keys...)
	if rec["operation"] != "repair" {
		t.Fatalf("finish operation = %v", rec["operation"])
	}
	if got := repairLogInt(t, rec, "target_count"); got != int64(targetCount) {
		t.Fatalf("finish target_count = %d, want %d", got, targetCount)
	}
	if rec["result"] != result {
		t.Fatalf("finish result = %v, want %s", rec["result"], result)
	}
	if result == "success" {
		if _, ok := rec["error_code"]; ok {
			t.Fatalf("success finish unexpectedly includes error_code: %v", rec)
		}
	} else if rec["error_code"] != errorCode {
		t.Fatalf("finish error_code = %v, want %s", rec["error_code"], errorCode)
	}
	if withDuration {
		if got := repairLogInt(t, rec, "duration_ms"); got != durationMS {
			t.Fatalf("finish duration_ms = %d, want %d", got, durationMS)
		}
	} else if _, ok := rec["duration_ms"]; ok {
		t.Fatalf("finish unexpectedly includes duration_ms: %v", rec)
	}
}

func assertRepairLogsPrivate(t *testing.T, raw string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		if strings.Contains(raw, secret) {
			t.Fatalf("log records leaked %q: %s", secret, raw)
		}
	}
}

func TestCmdRepairLoggingSuccessPrivacyAndAuditIsolation(t *testing.T) {
	e := newTestEnv(t)
	opBuf, auditBuf, calls := installRepairLogger(e)
	stateV1 := filepath.Join(e.root, "state", "pscku", "v1")
	writeRepairOperation(t, stateV1, "secret-op-1")
	e.enableTTY()
	e.setStdin("y\n")

	code, out, errOut := e.run("--json", "repair", "--checkpoint")
	if code != 0 {
		t.Fatalf("repair exit=%d stderr=%s out=%s", code, errOut, out)
	}
	env := decodeEnvelope(t, out)
	data, ok := env["data"].(map[string]any)
	if !ok || env["ok"] != true {
		t.Fatalf("repair envelope = %v", env)
	}
	if repaired, ok := data["repaired"].([]any); !ok || len(repaired) != 1 {
		t.Fatalf("repair data = %v", data)
	}
	if *calls != 1 {
		t.Fatalf("logger factory calls = %d, want 1", *calls)
	}
	if auditBuf.Len() != 0 {
		t.Fatalf("repair wrote audit records: %q", auditBuf.String())
	}

	recs := repairLogRecords(t, opBuf)
	if len(recs) != 2 {
		t.Fatalf("repair records = %d, want 2: %s", len(recs), opBuf.String())
	}
	repairLogAssertStart(t, recs[0], 1)
	repairLogAssertFinish(t, recs[1], 1, "success", "", 0, true)
	if repairLogInt(t, recs[0], "seq") != 1 || repairLogInt(t, recs[1], "seq") != 2 {
		t.Fatalf("record sequence = %v, %v", recs[0]["seq"], recs[1]["seq"])
	}
	assertRepairLogsPrivate(t, opBuf.String(),
		"secret-op-1", e.root, "checkpoint.json", "ops/", "events/", "state/", "pscku/v1")
}

func TestCmdRepairLoggingCategoryCounts(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"checkpoint", []string{"--checkpoint"}, 1},
		{"quarantine", []string{"--quarantine"}, 1},
		{"release pins", []string{"--release-pins"}, 1},
		{"cache maintenance", []string{"--cache-maintenance"}, 1},
		{"acknowledge operation", []string{"--acknowledge-operation", "op-1", "--resolution", "no-change-verified"}, 1},
		{"two categories", []string{"--checkpoint", "--quarantine"}, 2},
		{"three categories", []string{"--checkpoint", "--quarantine", "--release-pins"}, 3},
		{"four categories", []string{"--checkpoint", "--quarantine", "--release-pins", "--cache-maintenance"}, 4},
		{"five categories", []string{"--checkpoint", "--quarantine", "--release-pins", "--cache-maintenance", "--acknowledge-operation", "op-1", "--resolution", "no-change-verified"}, 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			opBuf, auditBuf, calls := installRepairLogger(e)
			stateV1 := filepath.Join(e.root, "state", "pscku", "v1")
			writeRepairOperation(t, stateV1, "op-1")
			e.enableTTY()
			e.setStdin("y\n")

			argv := append([]string{"--json", "repair"}, tc.args...)
			code, out, errOut := e.run(argv...)
			if code != 0 {
				t.Fatalf("repair %v exit=%d stderr=%s out=%s", tc.args, code, errOut, out)
			}
			env := decodeEnvelope(t, out)
			if env["ok"] != true {
				t.Fatalf("repair %v envelope = %v", tc.args, env)
			}
			if *calls != 1 {
				t.Fatalf("logger factory calls = %d, want 1", *calls)
			}
			if auditBuf.Len() != 0 {
				t.Fatalf("audit records unexpectedly written: %q", auditBuf.String())
			}
			recs := repairLogRecords(t, opBuf)
			if len(recs) != 2 {
				t.Fatalf("repair records = %d, want 2: %s", len(recs), opBuf.String())
			}
			repairLogAssertStart(t, recs[0], tc.want)
			repairLogAssertFinish(t, recs[1], tc.want, "success", "", 0, true)
			assertRepairLogsPrivate(t, opBuf.String(), "op-1", e.root, "checkpoint.json", "ops/")
		})
	}
}

func TestCmdRepairLoggingNoEventsBeforeExecution(t *testing.T) {
	cases := []struct {
		name     string
		tty      bool
		stdin    string
		args     []string
		wantExit int
		wantCode string
	}{
		{
			name:     "declined confirmation",
			tty:      true,
			stdin:    "n\n",
			args:     []string{"--json", "repair", "--checkpoint"},
			wantExit: 5,
			wantCode: "cancelled",
		},
		{
			name:     "non-interactive consent required",
			tty:      false,
			args:     []string{"--json", "repair", "--checkpoint"},
			wantExit: 5,
			wantCode: "consent.required",
		},
		{
			name:     "pre-confirm validation failure",
			tty:      true,
			stdin:    "y\n",
			args:     []string{"--json", "repair", "--acknowledge-operation", "missing-op", "--resolution", "no-change-verified"},
			wantExit: 4,
			wantCode: "state.operation_not_found",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			opBuf, auditBuf, calls := installRepairLogger(e)
			stateV1 := filepath.Join(e.root, "state", "pscku", "v1")
			writeRepairOperation(t, stateV1, "op-1")
			if tc.tty {
				e.enableTTY()
				e.setStdin(tc.stdin)
			}
			code, out, _ := e.run(tc.args...)
			if code != tc.wantExit {
				t.Fatalf("exit = %d, want %d (out=%s)", code, tc.wantExit, out)
			}
			env := decodeEnvelope(t, out)
			if got := envelopeErrorCode(t, env); got != tc.wantCode {
				t.Fatalf("error code = %s, want %s", got, tc.wantCode)
			}
			if *calls != 0 {
				t.Fatalf("logger factory called %d times, want 0", *calls)
			}
			if opBuf.Len() != 0 || auditBuf.Len() != 0 {
				t.Fatalf("records emitted before execution: op=%q audit=%q", opBuf.String(), auditBuf.String())
			}
		})
	}
}

type repairLogHarness struct {
	e       *testEnv
	app     *App
	inv     *invocation
	opBuf   *bytes.Buffer
	audit   *bytes.Buffer
	calls   *int
	stateV1 string
}

func newRepairLogHarness(t *testing.T) *repairLogHarness {
	t.Helper()
	e := newTestEnv(t)
	opBuf, auditBuf, calls := installRepairLogger(e)
	a := New(e.deps)
	p, err := paths.Resolve(e.deps.LookupEnv)
	if err != nil {
		t.Fatalf("paths.Resolve: %v", err)
	}
	return &repairLogHarness{
		e:       e,
		app:     a,
		inv:     &invocation{app: a, opts: cliargs.Options{}, p: p},
		opBuf:   opBuf,
		audit:   auditBuf,
		calls:   calls,
		stateV1: p.StateV1Dir,
	}
}

type repairLogConfirmer struct {
	answer    bool
	onConfirm func()
}

func (c *repairLogConfirmer) Confirm(ctx context.Context, prompt string) (bool, error) {
	if c.onConfirm != nil {
		c.onConfirm()
	}
	return c.answer, nil
}

func repairErrorCode(t *testing.T, err error) string {
	t.Helper()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var rep *repair.Error
	if !errors.As(err, &rep) {
		t.Fatalf("error %v is not *repair.Error", err)
	}
	return rep.Code
}

func TestRepairLogHooksOutcomes(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		h := newRepairLogHarness(t)
		writeRepairOperation(t, h.stateV1, "op-success")
		onStart, onFinish := h.app.repairLogHooks(h.inv, 1)
		_, err := repair.Run(context.Background(), repair.Options{
			StateRoot:         h.stateV1,
			Checkpoint:        true,
			Confirm:           &repairLogConfirmer{answer: true},
			Now:               h.app.now,
			OnExecutionStart:  onStart,
			OnExecutionFinish: onFinish,
		})
		if err != nil {
			t.Fatalf("repair.Run: %v", err)
		}
		if *h.calls != 1 {
			t.Fatalf("logger factory calls = %d, want 1", *h.calls)
		}
		if h.audit.Len() != 0 {
			t.Fatalf("audit records unexpectedly written: %q", h.audit.String())
		}
		recs := repairLogRecords(t, h.opBuf)
		if len(recs) != 2 {
			t.Fatalf("records = %d, want 2: %s", len(recs), h.opBuf.String())
		}
		repairLogAssertStart(t, recs[0], 1)
		repairLogAssertFinish(t, recs[1], 1, "success", "", 0, true)
		assertRepairLogsPrivate(t, h.opBuf.String(), "op-success", h.stateV1, "ops/", "checkpoint.json")
	})

	t.Run("post-confirm failure", func(t *testing.T) {
		h := newRepairLogHarness(t)
		writeRepairOperation(t, h.stateV1, "secret-op-fail")
		evPath := filepath.Join(h.stateV1, "ops", "secret-op-fail", "events", "00000001.json")
		conf := &repairLogConfirmer{answer: true, onConfirm: func() {
			if err := os.WriteFile(evPath, []byte("not-json-secret\n"), 0o600); err != nil {
				t.Fatalf("corrupt event fixture: %v", err)
			}
		}}
		onStart, onFinish := h.app.repairLogHooks(h.inv, 1)
		_, err := repair.Run(context.Background(), repair.Options{
			StateRoot:         h.stateV1,
			Checkpoint:        true,
			Confirm:           conf,
			Now:               h.app.now,
			OnExecutionStart:  onStart,
			OnExecutionFinish: onFinish,
		})
		if code := repairErrorCode(t, err); code != repair.CodeStateCorrupt {
			t.Fatalf("repair error code = %s, want %s", code, repair.CodeStateCorrupt)
		}
		if *h.calls != 1 {
			t.Fatalf("logger factory calls = %d, want 1", *h.calls)
		}
		if h.audit.Len() != 0 {
			t.Fatalf("audit records unexpectedly written: %q", h.audit.String())
		}
		recs := repairLogRecords(t, h.opBuf)
		if len(recs) != 2 {
			t.Fatalf("records = %d, want 2: %s", len(recs), h.opBuf.String())
		}
		repairLogAssertStart(t, recs[0], 1)
		repairLogAssertFinish(t, recs[1], 1, "failure", "state.corrupt", 0, true)
		assertRepairLogsPrivate(t, h.opBuf.String(),
			"secret-op-fail", "not-json-secret", h.stateV1, "ops/", "events/", "journal")
	})

	t.Run("lock busy", func(t *testing.T) {
		h := newRepairLogHarness(t)
		writeRepairOperation(t, h.stateV1, "secret-op-lock")
		lockDir := filepath.Join(h.stateV1, "locks")
		mkdirPrivateTest(t, lockDir)
		lockPath := filepath.Join(lockDir, "state.lock")
		fileMode600(t, lockPath, "")
		held, err := os.OpenFile(lockPath, os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open lock file: %v", err)
		}
		if err := syscall.Flock(int(held.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			held.Close()
			t.Fatalf("hold state lock: %v", err)
		}
		defer func() {
			_ = syscall.Flock(int(held.Fd()), syscall.LOCK_UN)
			_ = held.Close()
		}()

		onStart, onFinish := h.app.repairLogHooks(h.inv, 1)
		_, err = repair.Run(context.Background(), repair.Options{
			StateRoot:         h.stateV1,
			Checkpoint:        true,
			Confirm:           &repairLogConfirmer{answer: true},
			Now:               h.app.now,
			OnExecutionStart:  onStart,
			OnExecutionFinish: onFinish,
		})
		if code := repairErrorCode(t, err); code != repair.CodeEnvironmentLockBusy {
			t.Fatalf("repair error code = %s, want %s", code, repair.CodeEnvironmentLockBusy)
		}
		if *h.calls != 1 {
			t.Fatalf("logger factory calls = %d, want 1", *h.calls)
		}
		if h.audit.Len() != 0 {
			t.Fatalf("audit records unexpectedly written: %q", h.audit.String())
		}
		recs := repairLogRecords(t, h.opBuf)
		if len(recs) != 2 {
			t.Fatalf("records = %d, want 2: %s", len(recs), h.opBuf.String())
		}
		repairLogAssertStart(t, recs[0], 1)
		repairLogAssertFinish(t, recs[1], 1, "failure", "environment.lock_busy", 0, true)
		assertRepairLogsPrivate(t, h.opBuf.String(), "secret-op-lock", h.stateV1, "ops/", "state.lock", "locks/")
	})

	t.Run("post-confirm cancellation", func(t *testing.T) {
		h := newRepairLogHarness(t)
		writeRepairOperation(t, h.stateV1, "secret-op-cancel")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		conf := &repairLogConfirmer{answer: true, onConfirm: cancel}
		onStart, onFinish := h.app.repairLogHooks(h.inv, 1)
		_, err := repair.Run(ctx, repair.Options{
			StateRoot:         h.stateV1,
			Checkpoint:        true,
			Confirm:           conf,
			Now:               h.app.now,
			OnExecutionStart:  onStart,
			OnExecutionFinish: onFinish,
		})
		if code := repairErrorCode(t, err); code != repair.CodeCancelled {
			t.Fatalf("repair error code = %s, want %s", code, repair.CodeCancelled)
		}
		if *h.calls != 1 {
			t.Fatalf("logger factory calls = %d, want 1", *h.calls)
		}
		if h.audit.Len() != 0 {
			t.Fatalf("audit records unexpectedly written: %q", h.audit.String())
		}
		recs := repairLogRecords(t, h.opBuf)
		if len(recs) != 2 {
			t.Fatalf("records = %d, want 2: %s", len(recs), h.opBuf.String())
		}
		repairLogAssertStart(t, recs[0], 1)
		repairLogAssertFinish(t, recs[1], 1, "cancelled", "cancelled", 0, true)
		assertRepairLogsPrivate(t, h.opBuf.String(), "secret-op-cancel", h.stateV1, "ops/", "checkpoint.json")
	})

	t.Run("check-only emits nothing", func(t *testing.T) {
		h := newRepairLogHarness(t)
		writeRepairOperation(t, h.stateV1, "secret-op-check")
		onStart, onFinish := h.app.repairLogHooks(h.inv, 1)
		res, err := repair.Run(context.Background(), repair.Options{
			StateRoot:         h.stateV1,
			Checkpoint:        true,
			CheckOnly:         true,
			Now:               h.app.now,
			OnExecutionStart:  onStart,
			OnExecutionFinish: onFinish,
		})
		if err != nil {
			t.Fatalf("repair.Run check-only: %v", err)
		}
		if !res.CheckOnly {
			t.Fatalf("result CheckOnly = false")
		}
		if *h.calls != 0 || h.opBuf.Len() != 0 || h.audit.Len() != 0 {
			t.Fatalf("check-only emitted logging: calls=%d op=%q audit=%q", *h.calls, h.opBuf.String(), h.audit.String())
		}
	})

	t.Run("declined confirmation emits nothing", func(t *testing.T) {
		h := newRepairLogHarness(t)
		writeRepairOperation(t, h.stateV1, "op-decline")
		onStart, onFinish := h.app.repairLogHooks(h.inv, 1)
		_, err := repair.Run(context.Background(), repair.Options{
			StateRoot:         h.stateV1,
			Checkpoint:        true,
			Confirm:           &repairLogConfirmer{answer: false},
			Now:               h.app.now,
			OnExecutionStart:  onStart,
			OnExecutionFinish: onFinish,
		})
		if code := repairErrorCode(t, err); code != repair.CodeCancelled {
			t.Fatalf("repair error code = %s, want %s", code, repair.CodeCancelled)
		}
		if *h.calls != 0 || h.opBuf.Len() != 0 || h.audit.Len() != 0 {
			t.Fatalf("declined confirmation emitted logging: calls=%d op=%q audit=%q", *h.calls, h.opBuf.String(), h.audit.String())
		}
	})

	t.Run("pre-confirm validation emits nothing", func(t *testing.T) {
		h := newRepairLogHarness(t)
		writeRepairOperation(t, h.stateV1, "op-1")
		onStart, onFinish := h.app.repairLogHooks(h.inv, 1)
		_, err := repair.Run(context.Background(), repair.Options{
			StateRoot:            h.stateV1,
			AcknowledgeOperation: "missing-op",
			Resolution:           repair.ResolutionNoChangeVerified,
			Confirm:              &repairLogConfirmer{answer: true},
			Now:                  h.app.now,
			OnExecutionStart:     onStart,
			OnExecutionFinish:    onFinish,
		})
		if code := repairErrorCode(t, err); code != repair.CodeOperationNotFound {
			t.Fatalf("repair error code = %s, want %s", code, repair.CodeOperationNotFound)
		}
		if *h.calls != 0 || h.opBuf.Len() != 0 || h.audit.Len() != 0 {
			t.Fatalf("pre-confirm failure emitted logging: calls=%d op=%q audit=%q", *h.calls, h.opBuf.String(), h.audit.String())
		}
	})
}

func TestRepairLogHooksTimingExcludesRecordWrites(t *testing.T) {
	t.Run("start and finish write time excluded", func(t *testing.T) {
		e := newTestEnv(t)
		opBuf, auditBuf, calls := installRepairLogger(e)
		t0 := fixedNow
		stamps := []time.Time{
			t0,                       // command.start record timestamp
			t0.Add(5 * time.Second),  // execution start captured after start write
			t0.Add(12 * time.Second), // execution end captured before finish write
			t0.Add(20 * time.Second), // command.finish record timestamp
		}
		next := 0
		e.deps.Now = func() time.Time {
			if next >= len(stamps) {
				return stamps[len(stamps)-1]
			}
			v := stamps[next]
			next++
			return v
		}
		a := New(e.deps)
		p, err := paths.Resolve(e.deps.LookupEnv)
		if err != nil {
			t.Fatalf("paths.Resolve: %v", err)
		}
		inv := &invocation{app: a, opts: cliargs.Options{Checkpoint: true, Quarantine: true}, p: p}
		targetCount := repairRequestedCategoryCount(inv)
		if targetCount != 2 {
			t.Fatalf("target count = %d, want 2", targetCount)
		}
		onStart, onFinish := a.repairLogHooks(inv, targetCount)
		onStart()
		onFinish(nil)
		if next != len(stamps) {
			t.Fatalf("clock calls = %d, want %d", next, len(stamps))
		}
		if *calls != 1 {
			t.Fatalf("logger factory calls = %d, want 1", *calls)
		}
		if auditBuf.Len() != 0 {
			t.Fatalf("audit records unexpectedly written: %q", auditBuf.String())
		}
		recs := repairLogRecords(t, opBuf)
		if len(recs) != 2 {
			t.Fatalf("records = %d, want 2: %s", len(recs), opBuf.String())
		}
		repairLogAssertStart(t, recs[0], 2)
		// Duration spans only the 7s between captured start and end, not the
		// 5s before capture or the 8s after end capture.
		repairLogAssertFinish(t, recs[1], 2, "success", "", 7000, true)
	})

	t.Run("backward clock omits duration", func(t *testing.T) {
		e := newTestEnv(t)
		opBuf, auditBuf, calls := installRepairLogger(e)
		t0 := fixedNow
		stamps := []time.Time{
			t0,                       // command.start record timestamp
			t0.Add(10 * time.Second), // execution start captured after start write
			t0.Add(5 * time.Second),  // backward end time captured before finish write
			t0.Add(20 * time.Second), // command.finish record timestamp
		}
		next := 0
		e.deps.Now = func() time.Time {
			if next >= len(stamps) {
				return stamps[len(stamps)-1]
			}
			v := stamps[next]
			next++
			return v
		}
		a := New(e.deps)
		p, err := paths.Resolve(e.deps.LookupEnv)
		if err != nil {
			t.Fatalf("paths.Resolve: %v", err)
		}
		inv := &invocation{app: a, opts: cliargs.Options{Checkpoint: true}, p: p}
		targetCount := repairRequestedCategoryCount(inv)
		onStart, onFinish := a.repairLogHooks(inv, targetCount)
		onStart()
		onFinish(nil)
		if *calls != 1 {
			t.Fatalf("logger factory calls = %d, want 1", *calls)
		}
		if auditBuf.Len() != 0 {
			t.Fatalf("audit records unexpectedly written: %q", auditBuf.String())
		}
		recs := repairLogRecords(t, opBuf)
		if len(recs) != 2 {
			t.Fatalf("records = %d, want 2: %s", len(recs), opBuf.String())
		}
		repairLogAssertStart(t, recs[0], 1)
		repairLogAssertFinish(t, recs[1], 1, "success", "", 0, false)
	})
}

type repairLogFailingWriter struct{}

func (repairLogFailingWriter) Write([]byte) (int, error) {
	return 0, errors.New("sink-secret")
}

func TestCmdRepairLoggingFailuresAreNonFatal(t *testing.T) {
	cases := []struct {
		name    string
		factory func(logging.Config) (*logging.Logger, error)
	}{
		{
			name: "factory error",
			factory: func(logging.Config) (*logging.Logger, error) {
				return nil, errors.New("factory-secret")
			},
		},
		{
			name: "nil logger",
			factory: func(logging.Config) (*logging.Logger, error) {
				return nil, nil
			},
		},
		{
			name: "failing writers",
			factory: func(cfg logging.Config) (*logging.Logger, error) {
				return logging.New(logging.Config{
					Writer:       repairLogFailingWriter{},
					AuditWriter:  repairLogFailingWriter{},
					Now:          cfg.Now,
					AppVersion:   cfg.AppVersion,
					Component:    cfg.Component,
					InvocationID: cfg.InvocationID,
					Level:        cfg.Level,
					Quiet:        cfg.Quiet,
				})
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			stateV1 := filepath.Join(e.root, "state", "pscku", "v1")
			writeRepairOperation(t, stateV1, "op-nonfatal")
			e.deps.InvocationID = logsTestInvocationID
			calls := 0
			e.deps.NewLogger = func(cfg logging.Config) (*logging.Logger, error) {
				calls++
				return tc.factory(cfg)
			}
			e.enableTTY()
			e.setStdin("y\n")

			code, out, errOut := e.run("--json", "repair", "--checkpoint")
			if code != 0 {
				t.Fatalf("repair exit=%d stderr=%s out=%s", code, errOut, out)
			}
			env := decodeEnvelope(t, out)
			if env["ok"] != true {
				t.Fatalf("repair envelope = %v", env)
			}
			if calls != 1 {
				t.Fatalf("logger factory calls = %d, want 1", calls)
			}
			if strings.Contains(out+errOut, "secret") {
				t.Fatalf("logging failure leaked into output: out=%q err=%q", out, errOut)
			}
			if _, err := os.Stat(filepath.Join(stateV1, "ops", "op-nonfatal", "checkpoint.json")); err != nil {
				t.Fatalf("repair mutation did not complete: %v", err)
			}
			if _, err := os.Stat(filepath.Join(e.root, "state", "pscku", "logs")); !os.IsNotExist(err) {
				t.Fatalf("injected logging failure wrote logs directory: %v", err)
			}
		})
	}
}
