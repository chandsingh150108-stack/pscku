package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"pscku/internal/helperproto"
)

var testNow = time.Date(2026, 12, 20, 12, 34, 56, 789000000, time.UTC)

const testTimestamp = "2026-12-20T12:34:56.789Z"

type eventLog struct {
	mu     sync.Mutex
	events []string
}

func (l *eventLog) add(event string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, event)
}

func (l *eventLog) snapshot() []string {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, len(l.events))
	copy(out, l.events)
	return out
}

type fakeAuditSink struct {
	mu        sync.Mutex
	records   []AuditRecord
	attempted []AuditRecord
	failAt    int
	err       error
	log       *eventLog
}

func cloneAuditRecord(rec AuditRecord) AuditRecord {
	out := rec
	out.Targets = make([]string, len(rec.Targets))
	copy(out.Targets, rec.Targets)
	if rec.ExitCode != nil {
		v := *rec.ExitCode
		out.ExitCode = &v
	}
	if rec.Signal != nil {
		v := *rec.Signal
		out.Signal = &v
	}
	if rec.DurationMS != nil {
		v := *rec.DurationMS
		out.DurationMS = &v
	}
	return out
}

func (f *fakeAuditSink) Write(rec AuditRecord) error {
	cp := cloneAuditRecord(rec)
	f.mu.Lock()
	f.attempted = append(f.attempted, cp)
	call := len(f.attempted)
	failAt := f.failAt
	err := f.err
	if err == nil {
		err = errors.New("injected audit failure")
	}
	failed := failAt != 0 && call == failAt
	if !failed {
		f.records = append(f.records, cp)
	}
	log := f.log
	f.mu.Unlock()
	if log != nil {
		if failed {
			log.add("audit:failed")
		} else {
			log.add("audit:" + cp.Decision + ":" + cp.Event)
		}
	}
	if failed {
		return err
	}
	return nil
}

func (f *fakeAuditSink) snapshot() []AuditRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]AuditRecord, len(f.records))
	for i, rec := range f.records {
		out[i] = cloneAuditRecord(rec)
	}
	return out
}

func (f *fakeAuditSink) attemptedSnapshot() []AuditRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]AuditRecord, len(f.attempted))
	for i, rec := range f.attempted {
		out[i] = cloneAuditRecord(rec)
	}
	return out
}

func cloneCommand(cmd Command) Command {
	out := cmd
	out.Args = append([]string(nil), cmd.Args...)
	out.Env = append([]string(nil), cmd.Env...)
	return out
}

type fakeRunner struct {
	mu     sync.Mutex
	calls  []Command
	result Result
	err    error
	fn     func(Command) (Result, error)
	log    *eventLog
}

func (r *fakeRunner) Run(cmd Command) (Result, error) {
	r.mu.Lock()
	r.calls = append(r.calls, cloneCommand(cmd))
	fn := r.fn
	res := r.result
	err := r.err
	log := r.log
	r.mu.Unlock()
	if log != nil {
		log.add("runner")
	}
	if fn != nil {
		return fn(cmd)
	}
	return res, err
}

func (r *fakeRunner) snapshot() []Command {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Command, len(r.calls))
	for i, cmd := range r.calls {
		out[i] = cloneCommand(cmd)
	}
	return out
}

func successRunner() *fakeRunner {
	return &fakeRunner{result: Result{Started: true, ExitCode: 0}}
}

func testDeps(euid int, runner Runner, audit AuditSink, stderr io.Writer) Dependencies {
	return Dependencies{
		Euid:     func() int { return euid },
		Runner:   runner,
		Audit:    audit,
		Stdin:    strings.NewReader("test-stdin"),
		Stderr:   stderr,
		Now:      func() time.Time { return testNow },
		CheckTTY: func() bool { return true },
	}
}

func assertSafePacmanArgs(t *testing.T, args []string) {
	t.Helper()
	for _, arg := range args {
		switch arg {
		case "--noconfirm", "-U", "--root", "--dbpath", "--config", "--hookdir",
			"--gpgdir", "--cachedir", "--logfile", "--overwrite", "--nodeps",
			"--dbonly", "--noscriptlet", "--assume-installed", "-Sy":
			t.Errorf("pacman argv contains forbidden flag %q: %#v", arg, args)
		}
	}
}

func TestRunValidRequestMappings(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		action   string
		operands []string
		wantArgs []string
	}{
		{
			name:     "install",
			args:     []string{"install", "bash", "core/zsh>=5", "extra/foo-bar"},
			action:   "install",
			operands: []string{"bash", "core/zsh>=5", "extra/foo-bar"},
			wantArgs: []string{"-S", "--needed", "--color", "never", "--", "bash", "core/zsh>=5", "extra/foo-bar"},
		},
		{
			name:     "remove",
			args:     []string{"remove", "bash", "python-pip"},
			action:   "remove",
			operands: []string{"bash", "python-pip"},
			wantArgs: []string{"-R", "--color", "never", "--", "bash", "python-pip"},
		},
		{
			name:     "full-upgrade",
			args:     []string{"full-upgrade"},
			action:   "full-upgrade",
			operands: []string{},
			wantArgs: []string{"-Syu", "--color", "never"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			order := &eventLog{}
			audit := &fakeAuditSink{log: order}
			runner := successRunner()
			runner.log = order
			var stderr bytes.Buffer
			stdin := strings.NewReader("stdin-payload")
			deps := testDeps(0, runner, audit, &stderr)
			deps.Stdin = stdin

			code := Run(tc.args, deps)
			if code != 0 {
				t.Fatalf("Run exit = %d, want 0; stderr=%q", code, stderr.String())
			}
			if stderr.Len() != 0 {
				t.Fatalf("successful run wrote stderr: %q", stderr.String())
			}

			calls := runner.snapshot()
			if len(calls) != 1 {
				t.Fatalf("runner calls = %d, want 1", len(calls))
			}
			cmd := calls[0]
			if cmd.Path != "/usr/bin/pacman" {
				t.Errorf("command path = %q, want /usr/bin/pacman", cmd.Path)
			}
			if cmd.Dir != "/" {
				t.Errorf("command dir = %q, want /", cmd.Dir)
			}
			if !reflect.DeepEqual(cmd.Args, tc.wantArgs) {
				t.Errorf("command args = %#v, want %#v", cmd.Args, tc.wantArgs)
			}
			assertSafePacmanArgs(t, cmd.Args)
			wantEnv := []string{"LC_ALL=C", "LANG=C", "PATH=/usr/bin:/bin"}
			if !reflect.DeepEqual(cmd.Env, wantEnv) {
				t.Errorf("command env = %#v, want %#v", cmd.Env, wantEnv)
			}
			if cmd.Stdin != stdin {
				t.Errorf("command stdin was not the injected helper stdin")
			}
			if cmd.Stdout != &stderr || cmd.Stderr != &stderr {
				t.Errorf("command stdout/stderr must both map to helper stderr")
			}

			gotOrder := order.snapshot()
			wantOrder := []string{"audit:accepted:pre_launch", "runner", "audit:accepted:completion"}
			if !reflect.DeepEqual(gotOrder, wantOrder) {
				t.Errorf("event order = %#v, want %#v", gotOrder, wantOrder)
			}

			records := audit.snapshot()
			if len(records) != 2 {
				t.Fatalf("audit records = %d, want 2: %#v", len(records), records)
			}
			pre := records[0]
			if pre.Schema != AuditSchema || pre.Timestamp != testTimestamp || pre.Event != auditEventPreLaunch || pre.Protocol != helperproto.ProtocolVersion {
				t.Errorf("unexpected pre-launch identity fields: %#v", pre)
			}
			if pre.Action != tc.action {
				t.Errorf("pre-launch action = %q, want %q", pre.Action, tc.action)
			}
			if !reflect.DeepEqual(pre.Targets, tc.operands) {
				t.Errorf("pre-launch targets = %#v, want %#v", pre.Targets, tc.operands)
			}
			if pre.TargetCount != len(tc.operands) {
				t.Errorf("pre-launch target_count = %d, want %d", pre.TargetCount, len(tc.operands))
			}
			if pre.Decision != auditDecisionAccepted || pre.Reason != "" || pre.ErrorCode != "" {
				t.Errorf("pre-launch decision fields = %#v", pre)
			}
			if pre.Command != "/usr/bin/pacman" {
				t.Errorf("pre-launch command = %q", pre.Command)
			}
			wantDigest := commandDigest("/usr/bin/pacman", tc.wantArgs)
			if pre.ArgvDigest != wantDigest {
				t.Errorf("pre-launch argv_digest = %q, want %q", pre.ArgvDigest, wantDigest)
			}
			if pre.Outcome != "" || pre.ExitCode != nil || pre.Signal != nil || pre.DurationMS != nil {
				t.Errorf("pre-launch record has completion fields: %#v", pre)
			}

			done := records[1]
			if done.Event != auditEventCompletion || done.Timestamp != testTimestamp || done.Decision != auditDecisionAccepted {
				t.Errorf("unexpected completion identity fields: %#v", done)
			}
			if done.Action != tc.action || !reflect.DeepEqual(done.Targets, tc.operands) || done.TargetCount != len(tc.operands) {
				t.Errorf("completion request fields mismatch: %#v", done)
			}
			if done.Command != "/usr/bin/pacman" || done.ArgvDigest != wantDigest {
				t.Errorf("completion command fields mismatch: %#v", done)
			}
			if done.Outcome != outcomeSuccess || done.ExitCode == nil || *done.ExitCode != 0 || done.Signal != nil {
				t.Errorf("completion outcome fields = %#v", done)
			}
			if done.DurationMS == nil || *done.DurationMS != 0 {
				t.Errorf("completion duration_ms = %v, want 0", done.DurationMS)
			}
			for _, rec := range records {
				line, err := encodeAuditRecord(rec)
				if err != nil {
					t.Fatalf("encodeAuditRecord: %v", err)
				}
				if len(line) > MaxAuditRecordBytes || line[len(line)-1] != '\n' || bytes.IndexAny(line[:len(line)-1], "\r\n") >= 0 {
					t.Errorf("audit record not bounded single line: len=%d", len(line))
				}
				if !json.Valid(line[:len(line)-1]) {
					t.Errorf("audit record is not valid JSON: %s", line)
				}
			}
		})
	}
}

func makeOperands(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("pkg%d", i)
	}
	return out
}

func TestRunRejectsInvalidRequestsBeforeSpawn(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		code   string
		reason string
	}{
		{"nil args", nil, "invalid_encoding", "invalid_encoding"},
		{"empty args", []string{}, "invalid_encoding", "invalid_encoding"},
		{"unknown action", []string{"upgrade", "bash"}, "invalid_action", "invalid_action"},
		{"uppercase action", []string{"Install", "bash"}, "invalid_action", "invalid_action"},
		{"install missing operand", []string{"install"}, "invalid_operands", "invalid_operands"},
		{"remove missing operand", []string{"remove"}, "invalid_operands", "invalid_operands"},
		{"full-upgrade operand", []string{"full-upgrade", "bash"}, "invalid_operands", "invalid_operands"},
		{"full-upgrade noconfirm", []string{"full-upgrade", "--noconfirm"}, "invalid_operands", "invalid_operands"},
		{"install noconfirm", []string{"install", "--noconfirm"}, "forbidden_option", "forbidden_option"},
		{"raw local flag", []string{"install", "-U"}, "forbidden_option", "forbidden_option"},
		{"root override", []string{"install", "--root=/tmp"}, "forbidden_option", "forbidden_option"},
		{"dbpath override", []string{"install", "--dbpath", "/tmp"}, "forbidden_option", "forbidden_option"},
		{"config override", []string{"install", "--config=/tmp/pacman.conf"}, "forbidden_option", "forbidden_option"},
		{"hookdir override", []string{"install", "--hookdir=/tmp"}, "forbidden_option", "forbidden_option"},
		{"gpgdir override", []string{"install", "--gpgdir=/tmp"}, "forbidden_option", "forbidden_option"},
		{"cachedir override", []string{"install", "--cachedir=/tmp"}, "forbidden_option", "forbidden_option"},
		{"logfile override", []string{"install", "--logfile=/tmp/log"}, "forbidden_option", "forbidden_option"},
		{"absolute path", []string{"install", "/tmp/pkg.pkg.tar.zst"}, "invalid_target", "invalid_target"},
		{"relative path", []string{"install", "../pkg.pkg.tar.zst"}, "invalid_target", "invalid_target"},
		{"url", []string{"install", "https://evil.example/pkg"}, "invalid_target", "invalid_target"},
		{"file url", []string{"install", "file:///tmp/pkg.pkg.tar.zst"}, "invalid_target", "invalid_target"},
		{"newline operand", []string{"remove", "bash\n"}, "invalid_package_name", "invalid_package_name"},
		{"duplicate operand", []string{"install", "bash", "bash"}, "duplicate_operand", "duplicate_operand"},
		{"too many operands", append([]string{"install"}, makeOperands(helperproto.MaxTargets+1)...), "limit_exceeded", "limit_exceeded"},
		{"json object as argv", []string{`{"schema":"pscku.helper.request.v1","action":"install","operands":["bash"]}`}, "invalid_action", "invalid_action"},
		{"line request as argv", []string{"install bash"}, "invalid_action", "invalid_action"},
		{"line full-upgrade as argv", []string{"full-upgrade bash"}, "invalid_action", "invalid_action"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			order := &eventLog{}
			audit := &fakeAuditSink{log: order}
			runner := successRunner()
			runner.log = order
			var stderr bytes.Buffer
			code := Run(tc.args, testDeps(0, runner, audit, &stderr))
			if code != ExitRejected {
				t.Fatalf("exit = %d, want %d", code, ExitRejected)
			}
			if len(runner.snapshot()) != 0 {
				t.Fatalf("runner was called on rejected request")
			}
			if got := stderr.String(); got != "helper.rejected: invalid_request\n" {
				t.Errorf("stderr = %q, want bounded rejection line", got)
			}
			if stderr.Len() > maxHelperMessageBytes+1 {
				t.Errorf("stderr length = %d, want bounded", stderr.Len())
			}
			if got := order.snapshot(); !reflect.DeepEqual(got, []string{"audit:denied:pre_launch"}) {
				t.Errorf("event order = %#v", got)
			}
			records := audit.snapshot()
			if len(records) != 1 {
				t.Fatalf("audit records = %d, want 1", len(records))
			}
			rec := records[0]
			if rec.Schema != AuditSchema || rec.Timestamp != testTimestamp || rec.Event != auditEventPreLaunch || rec.Protocol != helperproto.ProtocolVersion {
				t.Errorf("audit identity fields = %#v", rec)
			}
			if rec.Decision != auditDecisionDenied || rec.Reason != reasonInvalidRequest || rec.ErrorCode != tc.code {
				t.Errorf("audit denial = %#v, want code %q", rec, tc.code)
			}
			if rec.Action != "" || len(rec.Targets) != 0 || rec.TargetCount != 0 || rec.Command != "" || rec.ArgvDigest != "" {
				t.Errorf("denied record retained request/command fields: %#v", rec)
			}
			if _, err := encodeAuditRecord(rec); err != nil {
				t.Errorf("denied audit record does not encode: %v", err)
			}
		})
	}
}

func TestRunRejectsNonRootWithoutSpawn(t *testing.T) {
	validArgs := []string{"install", "bash"}

	t.Run("euid nonzero", func(t *testing.T) {
		audit := &fakeAuditSink{}
		runner := successRunner()
		var stderr bytes.Buffer
		code := Run(validArgs, testDeps(1000, runner, audit, &stderr))
		if code != ExitRejected {
			t.Fatalf("exit = %d, want %d", code, ExitRejected)
		}
		if len(runner.snapshot()) != 0 {
			t.Fatalf("non-root invocation spawned a runner")
		}
		if got := stderr.String(); got != "helper.rejected: not_root\n" {
			t.Errorf("stderr = %q", got)
		}
		records := audit.snapshot()
		if len(records) != 1 {
			t.Fatalf("audit records = %d, want 1", len(records))
		}
		if records[0].Decision != auditDecisionDenied || records[0].Reason != reasonNotRoot || records[0].Action != "" {
			t.Errorf("non-root denial record = %#v", records[0])
		}
	})

	t.Run("nil euid fail closed", func(t *testing.T) {
		audit := &fakeAuditSink{}
		runner := successRunner()
		var stderr bytes.Buffer
		deps := testDeps(0, runner, audit, &stderr)
		deps.Euid = nil
		code := Run(validArgs, deps)
		if code != ExitRejected {
			t.Fatalf("exit = %d, want %d", code, ExitRejected)
		}
		if len(runner.snapshot()) != 0 {
			t.Fatalf("nil euid spawned a runner")
		}
		if !strings.Contains(stderr.String(), "helper.rejected: not_root") {
			t.Errorf("stderr = %q", stderr.String())
		}
	})

	t.Run("non-TTY unattended denied", func(t *testing.T) {
		audit := &fakeAuditSink{}
		runner := successRunner()
		var stderr bytes.Buffer
		deps := testDeps(0, runner, audit, &stderr)
		deps.CheckTTY = func() bool { return false }
		code := Run(validArgs, deps)
		if code != ExitRejected {
			t.Fatalf("exit = %d, want %d", code, ExitRejected)
		}
		if len(runner.snapshot()) != 0 {
			t.Fatalf("non-TTY invocation spawned a runner")
		}
		if got := stderr.String(); !strings.Contains(got, "helper.rejected: unattended_unsupported") {
			t.Errorf("stderr = %q", got)
		}
		records := audit.snapshot()
		if len(records) != 1 || records[0].Decision != auditDecisionDenied ||
			records[0].Reason != "unattended_unsupported" || records[0].ErrorCode != "policy.unattended_unsupported" {
			t.Errorf("non-TTY denial record = %#v", records)
		}
	})

	t.Run("nil TTY check fail closed", func(t *testing.T) {
		audit := &fakeAuditSink{}
		runner := successRunner()
		var stderr bytes.Buffer
		deps := testDeps(0, runner, audit, &stderr)
		deps.CheckTTY = nil
		if code := Run(validArgs, deps); code != ExitRejected {
			t.Fatalf("exit = %d, want %d", code, ExitRejected)
		}
		if len(runner.snapshot()) != 0 {
			t.Fatalf("nil TTY check spawned a runner")
		}
	})
}

func TestRunAuditFailurePreventsSpawn(t *testing.T) {
	validArgs := []string{"install", "bash"}

	t.Run("audit write error", func(t *testing.T) {
		order := &eventLog{}
		audit := &fakeAuditSink{failAt: 1, err: errors.New("audit CANARY failure"), log: order}
		runner := successRunner()
		runner.log = order
		var stderr bytes.Buffer
		code := Run(validArgs, testDeps(0, runner, audit, &stderr))
		if code != ExitRejected {
			t.Fatalf("exit = %d, want %d", code, ExitRejected)
		}
		if len(runner.snapshot()) != 0 {
			t.Fatalf("runner called despite pre-launch audit failure")
		}
		if got := order.snapshot(); !reflect.DeepEqual(got, []string{"audit:failed"}) {
			t.Errorf("event order = %#v, want only failed audit", got)
		}
		if got := stderr.String(); got != "helper.rejected: audit_unavailable\n" {
			t.Errorf("stderr = %q", got)
		}
		if strings.Contains(stderr.String(), "CANARY") {
			t.Errorf("audit error text leaked to stderr")
		}
		if len(audit.snapshot()) != 0 {
			t.Errorf("failed audit recorded a successful record")
		}
		attempted := audit.attemptedSnapshot()
		if len(attempted) != 1 || attempted[0].Decision != auditDecisionAccepted || attempted[0].Event != auditEventPreLaunch {
			t.Errorf("attempted record = %#v", attempted)
		}
	})

	t.Run("nil audit sink", func(t *testing.T) {
		runner := successRunner()
		var stderr bytes.Buffer
		deps := testDeps(0, runner, nil, &stderr)
		code := Run(validArgs, deps)
		if code != ExitRejected {
			t.Fatalf("exit = %d, want %d", code, ExitRejected)
		}
		if len(runner.snapshot()) != 0 {
			t.Fatalf("runner called with nil audit sink")
		}
		if got := stderr.String(); got != "helper.rejected: audit_unavailable\n" {
			t.Errorf("stderr = %q", got)
		}
	})

	t.Run("audit failure on invalid request still does not spawn", func(t *testing.T) {
		audit := &fakeAuditSink{failAt: 1}
		runner := successRunner()
		var stderr bytes.Buffer
		code := Run([]string{"install", "--noconfirm"}, testDeps(0, runner, audit, &stderr))
		if code != ExitRejected {
			t.Fatalf("exit = %d, want %d", code, ExitRejected)
		}
		if len(runner.snapshot()) != 0 {
			t.Fatalf("runner called")
		}
		if got := stderr.String(); got != "helper.rejected: invalid_request\n" {
			t.Errorf("stderr = %q", got)
		}
	})
}

func TestRunSpawnAndChildExitMapping(t *testing.T) {
	validArgs := []string{"install", "bash"}

	t.Run("spawn failure", func(t *testing.T) {
		runner := &fakeRunner{err: errors.New("spawn CANARY failure")}
		audit := &fakeAuditSink{}
		var stderr bytes.Buffer
		code := Run(validArgs, testDeps(0, runner, audit, &stderr))
		if code != ExitProtocolError {
			t.Fatalf("exit = %d, want %d", code, ExitProtocolError)
		}
		if got := stderr.String(); got != "helper.rejected: spawn_failed\n" {
			t.Errorf("stderr = %q", got)
		}
		if strings.Contains(stderr.String(), "CANARY") {
			t.Errorf("runner error text leaked")
		}
		records := audit.snapshot()
		if len(records) != 2 || records[1].Outcome != outcomeSpawnFailed || records[1].ExitCode != nil || records[1].Signal != nil {
			t.Errorf("audit records = %#v", records)
		}
	})

	for _, busy := range []error{syscall.EBUSY, syscall.ETXTBSY} {
		t.Run("spawn busy "+busy.Error(), func(t *testing.T) {
			runner := &fakeRunner{err: fmt.Errorf("wrapped: %w", busy)}
			audit := &fakeAuditSink{}
			var stderr bytes.Buffer
			code := Run(validArgs, testDeps(0, runner, audit, &stderr))
			if code != ExitBusy {
				t.Fatalf("exit = %d, want %d", code, ExitBusy)
			}
			if got := stderr.String(); got != "environment.lock_busy: spawn_busy\n" {
				t.Errorf("stderr = %q", got)
			}
			records := audit.snapshot()
			if len(records) != 2 || records[1].Outcome != outcomeSpawnBusy {
				t.Errorf("audit records = %#v", records)
			}
		})
	}

	t.Run("nil runner", func(t *testing.T) {
		audit := &fakeAuditSink{}
		var stderr bytes.Buffer
		code := Run(validArgs, testDeps(0, nil, audit, &stderr))
		if code != ExitProtocolError {
			t.Fatalf("exit = %d, want %d", code, ExitProtocolError)
		}
		if got := stderr.String(); got != "helper.rejected: spawn_failed\n" {
			t.Errorf("stderr = %q", got)
		}
		records := audit.snapshot()
		if len(records) != 2 || records[1].Outcome != outcomeSpawnFailed {
			t.Errorf("audit records = %#v", records)
		}
	})

	t.Run("runner reports not started without error", func(t *testing.T) {
		runner := &fakeRunner{result: Result{Started: false}}
		audit := &fakeAuditSink{}
		var stderr bytes.Buffer
		code := Run(validArgs, testDeps(0, runner, audit, &stderr))
		if code != ExitProtocolError {
			t.Fatalf("exit = %d, want %d", code, ExitProtocolError)
		}
		records := audit.snapshot()
		if len(records) != 2 || records[1].Outcome != outcomeSpawnFailed {
			t.Errorf("audit records = %#v", records)
		}
	})

	for _, exitCode := range []int{1, 2, 64, 75, 126, 127} {
		exitCode := exitCode
		t.Run(fmt.Sprintf("child exit %d", exitCode), func(t *testing.T) {
			runner := &fakeRunner{result: Result{Started: true, ExitCode: exitCode}}
			audit := &fakeAuditSink{}
			var stderr bytes.Buffer
			code := Run(validArgs, testDeps(0, runner, audit, &stderr))
			if code != HelperExitTransactionFailed {
				t.Fatalf("exit = %d, want %d (raw child status must not leak)", code, HelperExitTransactionFailed)
			}
			wantErr := fmt.Sprintf("transaction.failed: exit_code=%d\n", exitCode)
			if got := stderr.String(); got != wantErr {
				t.Errorf("stderr = %q, want %q", got, wantErr)
			}
			records := audit.snapshot()
			if len(records) != 2 {
				t.Fatalf("audit records = %d, want 2", len(records))
			}
			done := records[1]
			if done.Event != auditEventCompletion || done.Outcome != outcomeChildExit || done.ExitCode == nil || *done.ExitCode != exitCode || done.Signal != nil {
				t.Errorf("completion record = %#v", done)
			}
			if done.Targets == nil || len(done.Targets) != 1 || done.Targets[0] != "bash" {
				t.Errorf("completion targets = %#v", done.Targets)
			}
		})
	}

	t.Run("child signaled", func(t *testing.T) {
		runner := &fakeRunner{result: Result{Started: true, ExitCode: -1, Signal: syscall.SIGTERM}}
		audit := &fakeAuditSink{}
		var stderr bytes.Buffer
		code := Run(validArgs, testDeps(0, runner, audit, &stderr))
		if code != HelperExitTransactionFailed {
			t.Fatalf("exit = %d, want %d", code, HelperExitTransactionFailed)
		}
		if got := stderr.String(); got != "transaction.failed: signal=15\n" {
			t.Errorf("stderr = %q", got)
		}
		records := audit.snapshot()
		if len(records) != 2 {
			t.Fatalf("audit records = %d, want 2", len(records))
		}
		done := records[1]
		if done.Outcome != outcomeChildSignal || done.Signal == nil || *done.Signal != int(syscall.SIGTERM) || done.ExitCode != nil {
			t.Errorf("completion record = %#v", done)
		}
	})

	t.Run("child started then wait error", func(t *testing.T) {
		runner := &fakeRunner{result: Result{Started: true, ExitCode: 5}, err: errors.New("wait CANARY error")}
		audit := &fakeAuditSink{}
		var stderr bytes.Buffer
		code := Run(validArgs, testDeps(0, runner, audit, &stderr))
		if code != HelperExitTransactionFailed {
			t.Fatalf("exit = %d, want %d", code, HelperExitTransactionFailed)
		}
		if got := stderr.String(); got != "transaction.failed: exit_code=5\n" {
			t.Errorf("stderr = %q", got)
		}
		if strings.Contains(stderr.String(), "CANARY") {
			t.Errorf("wait error text leaked")
		}
		records := audit.snapshot()
		if len(records) != 2 || records[1].Outcome != outcomeChildExit || records[1].ExitCode == nil || *records[1].ExitCode != 5 {
			t.Errorf("audit records = %#v", records)
		}
	})
}

func captureStdout(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	code := fn()
	_ = w.Close()
	os.Stdout = oldStdout
	data, readErr := io.ReadAll(r)
	_ = r.Close()
	if readErr != nil {
		t.Fatalf("read captured stdout: %v", readErr)
	}
	return code, string(data)
}

func TestRunStdoutStaysCleanAndPacmanStreamsUseHelperStderr(t *testing.T) {
	runner := &fakeRunner{fn: func(cmd Command) (Result, error) {
		_, _ = io.WriteString(cmd.Stdout, "pacman-stdout-data\n")
		_, _ = io.WriteString(cmd.Stderr, "pacman-stderr-data\n")
		return Result{Started: true, ExitCode: 0}, nil
	}}
	audit := &fakeAuditSink{}
	var stderr bytes.Buffer

	code, stdoutData := captureStdout(t, func() int {
		return Run([]string{"install", "bash"}, testDeps(0, runner, audit, &stderr))
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if stdoutData != "" {
		t.Errorf("helper wrote to stdout: %q", stdoutData)
	}
	got := stderr.String()
	if !strings.Contains(got, "pacman-stdout-data") || !strings.Contains(got, "pacman-stderr-data") {
		t.Errorf("pacman streams not mapped to helper stderr: %q", got)
	}
	if strings.Index(got, "pacman-stdout-data") > strings.Index(got, "pacman-stderr-data") {
		t.Errorf("unexpected stderr order: %q", got)
	}

	var rejectStderr bytes.Buffer
	rejectCode, rejectStdout := captureStdout(t, func() int {
		return Run([]string{"install", "--noconfirm"}, testDeps(0, successRunner(), &fakeAuditSink{}, &rejectStderr))
	})
	if rejectCode != ExitRejected {
		t.Errorf("rejection exit = %d, want %d", rejectCode, ExitRejected)
	}
	if rejectStdout != "" {
		t.Errorf("rejection wrote to stdout: %q", rejectStdout)
	}
	if !strings.Contains(rejectStderr.String(), "helper.rejected: invalid_request") {
		t.Errorf("rejection stderr = %q", rejectStderr.String())
	}
}

func TestRunRejectsInvalidJSONLineAndArgs(t *testing.T) {
	invalidJSON := []string{
		``,
		`{}`,
		`{"schema":"pscku.helper.request.v1","action":"install","operands":["bash"],"extra":true}`,
		`{"schema":"pscku.helper.request.v2","action":"install","operands":["bash"]}`,
		`{"schema":"pscku.helper.request.v1","action":"install","operands":["bash"]} trailing`,
		`{"schema":"pscku.helper.request.v1","action":"install","operands":["--noconfirm"]}`,
	}
	for i, raw := range invalidJSON {
		if _, err := helperproto.DecodeJSON([]byte(raw)); err == nil {
			t.Errorf("DecodeJSON case %d (%q) succeeded, want error", i, raw)
		}
	}

	invalidLines := []string{
		"",
		"install",
		"install bash ",
		"install  bash",
		"install bash\r\n",
		"install bash\nremove bash",
		"full-upgrade bash",
		"install --noconfirm",
	}
	for _, line := range invalidLines {
		if _, err := helperproto.DecodeLine(line); err == nil {
			t.Errorf("DecodeLine(%q) succeeded, want error", line)
		}
	}

	invalidArgs := [][]string{
		nil,
		{"unknown", "pkg"},
		{"install", "--noconfirm"},
		{"full-upgrade", "extra"},
	}
	for _, argv := range invalidArgs {
		if _, err := helperproto.DecodeArgs(argv); err == nil {
			t.Errorf("DecodeArgs(%#v) succeeded, want error", argv)
		}
	}

	// Literal JSON or line encodings are not valid helper argv and must be
	// rejected as closed-grammar violations without spawning anything.
	jsonArg, err := helperproto.EncodeJSON(helperproto.Request{
		Action:   helperproto.ActionInstall,
		Operands: []string{"bash"},
	})
	if err != nil {
		t.Fatalf("EncodeJSON: %v", err)
	}
	rejectedArgv := [][]string{
		{string(jsonArg)},
		{"install bash"},
		{"install bash\n"},
		{"full-upgrade bash"},
	}
	for _, argv := range rejectedArgv {
		audit := &fakeAuditSink{}
		runner := successRunner()
		var stderr bytes.Buffer
		code := Run(argv, testDeps(0, runner, audit, &stderr))
		if code != ExitRejected {
			t.Errorf("Run(%#v) exit = %d, want %d", argv, code, ExitRejected)
		}
		if len(runner.snapshot()) != 0 {
			t.Errorf("Run(%#v) spawned runner", argv)
		}
		records := audit.snapshot()
		if len(records) != 1 || records[0].Decision != auditDecisionDenied || records[0].Reason != reasonInvalidRequest {
			t.Errorf("Run(%#v) audit = %#v", argv, records)
		}
	}
}

func TestRunBoundedMessagesDoNotEchoHostileInput(t *testing.T) {
	canary := "CANARY-secret--noconfirm-" + strings.Repeat("X", 100) + ";"
	inputs := [][]string{
		{"install", canary},
		{"remove", "bash\n" + canary},
		{canary},
		{"install", "--root=" + canary},
	}
	for _, argv := range inputs {
		audit := &fakeAuditSink{}
		runner := successRunner()
		var stderr bytes.Buffer
		code := Run(argv, testDeps(0, runner, audit, &stderr))
		if code != ExitRejected {
			t.Errorf("Run(%#v) exit = %d, want %d", argv, code, ExitRejected)
		}
		if len(runner.snapshot()) != 0 {
			t.Errorf("Run(%#v) spawned runner", argv)
		}
		if strings.Contains(stderr.String(), "CANARY") || strings.Contains(stderr.String(), strings.Repeat("X", 20)) {
			t.Errorf("stderr echoed untrusted input: %q", stderr.String())
		}
		if stderr.Len() > maxHelperMessageBytes+1 {
			t.Errorf("stderr too long: %d", stderr.Len())
		}
		records := audit.snapshot()
		if len(records) != 1 {
			t.Fatalf("audit records = %d, want 1", len(records))
		}
		encoded, err := encodeAuditRecord(records[0])
		if err != nil {
			t.Fatalf("encode audit: %v", err)
		}
		if strings.Contains(string(encoded), "CANARY") || strings.Contains(string(encoded), strings.Repeat("X", 20)) {
			t.Errorf("audit echoed untrusted input: %s", encoded)
		}
	}
}

func TestRunEnvironmentAndCwdAreFixed(t *testing.T) {
	t.Setenv("LD_PRELOAD", "/tmp/canary.so")
	t.Setenv("BASH_ENV", "/tmp/canary-env")
	t.Setenv("PATH", "/tmp/evil:/usr/bin")
	t.Setenv("HOME", "/home/canary")
	t.Setenv("TMPDIR", "/tmp/canary-tmp")
	t.Setenv("SUDO_ASKPASS", "/tmp/canary-askpass")
	t.Setenv("SUDO_UID", "4242")
	t.Setenv("PSCKU_ELEVATE", "canary")
	t.Setenv("https_proxy", "https://user:secret@proxy.invalid")

	runner := successRunner()
	audit := &fakeAuditSink{}
	var stderr bytes.Buffer
	code := Run([]string{"install", "bash"}, testDeps(0, runner, audit, &stderr))
	if code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	calls := runner.snapshot()
	if len(calls) != 1 {
		t.Fatalf("runner calls = %d", len(calls))
	}
	cmd := calls[0]
	wantEnv := []string{"LC_ALL=C", "LANG=C", "PATH=/usr/bin:/bin"}
	if !reflect.DeepEqual(cmd.Env, wantEnv) {
		t.Errorf("env = %#v, want %#v", cmd.Env, wantEnv)
	}
	for _, entry := range cmd.Env {
		for _, canary := range []string{"canary", "evil", "proxy", "4242", "secret"} {
			if strings.Contains(entry, canary) {
				t.Errorf("env entry %q contains canary %q", entry, canary)
			}
		}
	}
	if cmd.Dir != "/" {
		t.Errorf("dir = %q, want /", cmd.Dir)
	}
	if !filepath.IsAbs(cmd.Path) || cmd.Path != "/usr/bin/pacman" {
		t.Errorf("path = %q, want fixed absolute /usr/bin/pacman", cmd.Path)
	}

	env := FixedEnvironment()
	env[0] = "MUTATED"
	if again := FixedEnvironment(); again[0] != "LC_ALL=C" {
		t.Errorf("FixedEnvironment not fresh: %#v", again)
	}
}

func TestRunZeroDependenciesFailsClosed(t *testing.T) {
	code := Run([]string{"install", "bash"}, Dependencies{})
	if code != ExitRejected {
		t.Fatalf("exit = %d, want %d", code, ExitRejected)
	}
}

func TestProductionDependenciesAreFixed(t *testing.T) {
	if PacmanPath != "/usr/bin/pacman" {
		t.Errorf("PacmanPath = %q", PacmanPath)
	}
	if AuditDir != "/var/log/pscku" {
		t.Errorf("AuditDir = %q", AuditDir)
	}
	if AuditPath != "/var/log/pscku/helper-audit.jsonl" || filepath.Join(AuditDir, AuditFileName) != AuditPath {
		t.Errorf("AuditPath = %q", AuditPath)
	}
	if AuditDirMode != 0o700 || AuditFileMode != 0o600 {
		t.Errorf("audit modes = %o/%o", AuditDirMode, AuditFileMode)
	}
	if ExitRejected != 64 || ExitProtocolError != 65 || ExitBusy != 75 || HelperExitTransactionFailed != 66 {
		t.Errorf("unexpected exit code constants")
	}

	deps := productionDependencies()
	if deps.Euid == nil || deps.Runner == nil || deps.Audit == nil || deps.Stdin == nil || deps.Stderr == nil || deps.Now == nil || deps.CheckTTY == nil {
		t.Fatalf("production dependencies incomplete: %#v", deps)
	}
	if deps.Euid() != os.Geteuid() {
		t.Errorf("production Euid is not os.Geteuid")
	}
	if _, ok := deps.Runner.(ExecRunner); !ok {
		t.Errorf("production Runner = %T, want ExecRunner", deps.Runner)
	}
	sink, ok := deps.Audit.(*FileAuditSink)
	if !ok {
		t.Fatalf("production Audit = %T, want *FileAuditSink", deps.Audit)
	}
	if sink.Dir != AuditDir || sink.FileName != AuditFileName || sink.ExpectedUID != 0 {
		t.Errorf("production audit sink = %#v", sink)
	}
}

func TestExecRunnerRejectsWrongPathOrCwdBeforeStart(t *testing.T) {
	if _, err := (ExecRunner{}).Run(Command{Path: "/bin/sh", Args: []string{"-c", "exit 0"}, Dir: "/"}); err == nil {
		t.Errorf("ExecRunner accepted non-fixed path")
	}
	if _, err := (ExecRunner{}).Run(Command{Path: PacmanPath, Args: []string{"--version"}, Dir: "/tmp"}); err == nil {
		t.Errorf("ExecRunner accepted non-fixed cwd")
	}
	if _, err := (RunnerFunc(nil)).Run(Command{}); err == nil {
		t.Errorf("nil RunnerFunc did not fail")
	}
}

func testAuditRecord(action string, targets ...string) AuditRecord {
	if targets == nil {
		targets = []string{}
	}
	args := []string{"-S", "--needed", "--color", "never", "--"}
	args = append(args, targets...)
	return AuditRecord{
		Schema:      AuditSchema,
		Timestamp:   testTimestamp,
		Event:       auditEventPreLaunch,
		Protocol:    helperproto.ProtocolVersion,
		Action:      action,
		Targets:     targets,
		TargetCount: len(targets),
		Decision:    auditDecisionAccepted,
		Command:     PacmanPath,
		ArgvDigest:  commandDigest(PacmanPath, args),
	}
}

func readAuditLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		t.Fatalf("audit file is not newline terminated: %q", data)
	}
	body := data[:len(data)-1]
	lines := strings.Split(string(body), "\n")
	for i, line := range lines {
		if !json.Valid([]byte(line)) {
			t.Errorf("line %d is not valid JSON: %q", i, line)
		}
	}
	return lines
}

func TestFileAuditSinkCreatesPrivateAppend(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "pscku")
	sink := &FileAuditSink{
		Dir:         dir,
		FileName:    AuditFileName,
		ExpectedUID: os.Geteuid(),
	}

	first := testAuditRecord("install", "bash", "core/zsh>=5")
	if err := sink.Write(first); err != nil {
		t.Fatalf("first Write: %v", err)
	}

	dirInfo, err := os.Lstat(dir)
	if err != nil {
		t.Fatalf("lstat dir: %v", err)
	}
	if !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 || dirInfo.Mode().Perm() != AuditDirMode {
		t.Errorf("audit dir info = mode %v, want dir %o", dirInfo.Mode(), AuditDirMode)
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok || int(dirStat.Uid) != os.Geteuid() {
		t.Errorf("audit dir owner mismatch")
	}

	path := filepath.Join(dir, AuditFileName)
	fileInfo, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat audit file: %v", err)
	}
	if !fileInfo.Mode().IsRegular() || fileInfo.Mode().Perm() != AuditFileMode {
		t.Errorf("audit file mode = %v, want regular %o", fileInfo.Mode(), AuditFileMode)
	}
	fileStat, ok := fileInfo.Sys().(*syscall.Stat_t)
	if !ok || int(fileStat.Uid) != os.Geteuid() || fileStat.Nlink != 1 {
		t.Errorf("audit file owner/nlink mismatch: %#v", fileStat)
	}

	lines := readAuditLines(t, path)
	if len(lines) != 1 {
		t.Fatalf("lines after first write = %d, want 1", len(lines))
	}
	var decoded AuditRecord
	if err := json.Unmarshal([]byte(lines[0]), &decoded); err != nil {
		t.Fatalf("unmarshal first line: %v", err)
	}
	if decoded.Schema != AuditSchema || decoded.Event != auditEventPreLaunch || decoded.Action != "install" ||
		decoded.Command != PacmanPath || decoded.ArgvDigest != first.ArgvDigest ||
		!reflect.DeepEqual(decoded.Targets, first.Targets) || decoded.TargetCount != 2 ||
		decoded.Decision != auditDecisionAccepted || decoded.Timestamp != testTimestamp {
		t.Errorf("decoded first record = %#v", decoded)
	}

	second := testAuditRecord("remove", "bash")
	if err := sink.Write(second); err != nil {
		t.Fatalf("second Write: %v", err)
	}
	lines = readAuditLines(t, path)
	if len(lines) != 2 {
		t.Fatalf("lines after second write = %d, want 2", len(lines))
	}
	if err := json.Unmarshal([]byte(lines[1]), &decoded); err != nil {
		t.Fatalf("unmarshal second line: %v", err)
	}
	if decoded.Action != "remove" || !reflect.DeepEqual(decoded.Targets, []string{"bash"}) {
		t.Errorf("decoded second record = %#v", decoded)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != AuditFileName {
		t.Errorf("unexpected files in audit dir: %#v", entries)
	}
	if _, err := os.Lstat(filepath.Join(dir, "db.lck")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("unexpected db.lck presence/error: %v", err)
	}
}

func TestFileAuditSinkRejectsUnsafeSinkStates(t *testing.T) {
	rec := testAuditRecord("install", "bash")

	t.Run("relative dir", func(t *testing.T) {
		sink := &FileAuditSink{Dir: "relative/pscku", FileName: AuditFileName, ExpectedUID: os.Geteuid()}
		if err := sink.Write(rec); err == nil {
			t.Fatal("Write accepted relative dir")
		}
	})

	t.Run("invalid file names", func(t *testing.T) {
		for _, name := range []string{"", ".", "..", "sub/file", "sub\\file"} {
			sink := &FileAuditSink{Dir: t.TempDir(), FileName: name, ExpectedUID: os.Geteuid()}
			if err := sink.Write(rec); err == nil {
				t.Errorf("Write accepted invalid file name %q", name)
			}
		}
	})

	t.Run("wrong expected uid", func(t *testing.T) {
		wrong := 0
		if os.Geteuid() == 0 {
			wrong = 1
		}
		base := t.TempDir()
		dir := filepath.Join(base, "pscku")
		sink := &FileAuditSink{Dir: dir, FileName: AuditFileName, ExpectedUID: wrong}
		if err := sink.Write(rec); err == nil {
			t.Fatal("Write accepted mismatched expected uid")
		}
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("sink touched directory despite uid mismatch: %v", err)
		}
	})

	t.Run("existing dir wrong mode", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "pscku")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		sink := &FileAuditSink{Dir: dir, FileName: AuditFileName, ExpectedUID: os.Geteuid()}
		if err := sink.Write(rec); err == nil {
			t.Fatal("Write accepted 0755 audit dir")
		}
		if _, err := os.Lstat(filepath.Join(dir, AuditFileName)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("file created in unsafe dir: %v", err)
		}
	})

	t.Run("dir is symlink", func(t *testing.T) {
		base := t.TempDir()
		realDir := filepath.Join(base, "real")
		if err := os.Mkdir(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(base, "pscku")
		if err := os.Symlink(realDir, link); err != nil {
			t.Fatal(err)
		}
		sink := &FileAuditSink{Dir: link, FileName: AuditFileName, ExpectedUID: os.Geteuid()}
		if err := sink.Write(rec); err == nil {
			t.Fatal("Write accepted symlink audit dir")
		}
		if _, err := os.Lstat(filepath.Join(realDir, AuditFileName)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("sink wrote through symlink dir: %v", err)
		}
	})

	t.Run("dir is regular file", func(t *testing.T) {
		base := t.TempDir()
		path := filepath.Join(base, "pscku")
		if err := os.WriteFile(path, []byte("not a dir"), 0o600); err != nil {
			t.Fatal(err)
		}
		sink := &FileAuditSink{Dir: path, FileName: AuditFileName, ExpectedUID: os.Geteuid()}
		if err := sink.Write(rec); err == nil {
			t.Fatal("Write accepted regular file as audit dir")
		}
	})

	t.Run("existing file wrong mode", func(t *testing.T) {
		base := t.TempDir()
		dir := filepath.Join(base, "pscku")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, AuditFileName)
		if err := os.WriteFile(path, []byte("existing\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		sink := &FileAuditSink{Dir: dir, FileName: AuditFileName, ExpectedUID: os.Geteuid()}
		if err := sink.Write(rec); err == nil {
			t.Fatal("Write accepted 0644 audit file")
		}
		data, err := os.ReadFile(path)
		if err != nil || string(data) != "existing\n" {
			t.Errorf("unsafe file was modified: %q, %v", data, err)
		}
	})

	t.Run("existing file is symlink", func(t *testing.T) {
		base := t.TempDir()
		dir := filepath.Join(base, "pscku")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(base, "target")
		if err := os.WriteFile(target, []byte("target\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, AuditFileName)); err != nil {
			t.Fatal(err)
		}
		sink := &FileAuditSink{Dir: dir, FileName: AuditFileName, ExpectedUID: os.Geteuid()}
		if err := sink.Write(rec); err == nil {
			t.Fatal("Write followed audit file symlink")
		}
		data, err := os.ReadFile(target)
		if err != nil || string(data) != "target\n" {
			t.Errorf("symlink target modified: %q, %v", data, err)
		}
	})

	t.Run("existing file has multiple links", func(t *testing.T) {
		base := t.TempDir()
		dir := filepath.Join(base, "pscku")
		sink := &FileAuditSink{Dir: dir, FileName: AuditFileName, ExpectedUID: os.Geteuid()}
		if err := sink.Write(rec); err != nil {
			t.Fatalf("initial Write: %v", err)
		}
		path := filepath.Join(dir, AuditFileName)
		if err := os.Link(path, filepath.Join(base, "hardlink")); err != nil {
			t.Fatal(err)
		}
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := sink.Write(rec); err == nil {
			t.Fatal("Write accepted multiply linked audit file")
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Errorf("multiply linked audit file was modified")
		}
	})

	t.Run("audit file path is directory", func(t *testing.T) {
		base := t.TempDir()
		dir := filepath.Join(base, "pscku")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(dir, AuditFileName), 0o700); err != nil {
			t.Fatal(err)
		}
		sink := &FileAuditSink{Dir: dir, FileName: AuditFileName, ExpectedUID: os.Geteuid()}
		if err := sink.Write(rec); err == nil {
			t.Fatal("Write accepted directory as audit file")
		}
	})
}

func TestFileAuditSinkBoundsAndEncoding(t *testing.T) {
	t.Run("oversized record rejected before filesystem touch", func(t *testing.T) {
		base := t.TempDir()
		dir := filepath.Join(base, "pscku")
		sink := &FileAuditSink{Dir: dir, FileName: AuditFileName, ExpectedUID: os.Geteuid()}
		rec := testAuditRecord("install", strings.Repeat("a", MaxAuditRecordBytes))
		if err := sink.Write(rec); err == nil {
			t.Fatal("Write accepted oversized audit record")
		}
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("sink touched filesystem for oversized record: %v", err)
		}
	})

	t.Run("record newlines are escaped into one JSONL line", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "pscku")
		sink := &FileAuditSink{Dir: dir, FileName: AuditFileName, ExpectedUID: os.Geteuid()}
		rec := testAuditRecord("install", "evil\nline", "tab\tvalue")
		if err := sink.Write(rec); err != nil {
			t.Fatalf("Write: %v", err)
		}
		path := filepath.Join(dir, AuditFileName)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Count(data, []byte("\n")) != 1 {
			t.Errorf("audit record produced %d lines, want 1: %q", bytes.Count(data, []byte("\n")), data)
		}
		var decoded AuditRecord
		if err := json.Unmarshal(bytes.TrimSuffix(data, []byte("\n")), &decoded); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if !reflect.DeepEqual(decoded.Targets, rec.Targets) {
			t.Errorf("targets round-trip = %#v, want %#v", decoded.Targets, rec.Targets)
		}
	})

	t.Run("bounded line at protocol maximum-sized payload", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "pscku")
		sink := &FileAuditSink{Dir: dir, FileName: AuditFileName, ExpectedUID: os.Geteuid()}
		rec := testAuditRecord("install", strings.Repeat("a", 60000))
		if err := sink.Write(rec); err != nil {
			t.Fatalf("Write large in-bound record: %v", err)
		}
		data, err := os.ReadFile(filepath.Join(dir, AuditFileName))
		if err != nil {
			t.Fatal(err)
		}
		if len(data) > MaxAuditRecordBytes {
			t.Errorf("encoded record length = %d, exceeds %d", len(data), MaxAuditRecordBytes)
		}
		if bytes.Count(data, []byte("\n")) != 1 {
			t.Errorf("expected one JSONL line")
		}
	})
}

func TestFileAuditSinkConcurrentAppends(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pscku")
	sink := &FileAuditSink{Dir: dir, FileName: AuditFileName, ExpectedUID: os.Geteuid()}
	if err := sink.Write(testAuditRecord("install", "seed")); err != nil {
		t.Fatalf("seed Write: %v", err)
	}

	const goroutines = 8
	const perGoroutine = 5
	var wg sync.WaitGroup
	errCh := make(chan error, goroutines)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				rec := testAuditRecord("install", fmt.Sprintf("pkg-%d-%d", g, i))
				if err := sink.Write(rec); err != nil {
					errCh <- err
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent Write: %v", err)
	}

	lines := readAuditLines(t, filepath.Join(dir, AuditFileName))
	if len(lines) != 1+goroutines*perGoroutine {
		t.Fatalf("lines = %d, want %d", len(lines), 1+goroutines*perGoroutine)
	}
	seen := make(map[string]bool)
	for _, line := range lines {
		var rec AuditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal concurrent line: %v", err)
		}
		if len(rec.Targets) == 0 {
			t.Errorf("record without target: %#v", rec)
			continue
		}
		seen[rec.Targets[0]] = true
	}
	if !seen["seed"] {
		t.Errorf("seed record missing")
	}
	for g := 0; g < goroutines; g++ {
		for i := 0; i < perGoroutine; i++ {
			name := fmt.Sprintf("pkg-%d-%d", g, i)
			if !seen[name] {
				t.Errorf("missing record for %s", name)
			}
		}
	}
}
