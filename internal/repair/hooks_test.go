package repair

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// lockFileAvailable verifies that path exists and can be exclusively flocked
// nonblockingly, proving no execution lock remains held when called.
func lockFileAvailable(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return nil
}

func TestRunHooksSuccessAfterLockRelease(t *testing.T) {
	f := newFixture(t)
	writeIntent(t, f.state, "op-one")
	writeEvents(t, f.state, "op-one",
		Event{Kind: "STAGED", Phase: "STAGED"},
		Event{Kind: "CLASSIFIED", Phase: "VERIFYING", Classification: "UNKNOWN_NEEDS_REVIEW"},
	)
	cpPath := filepath.Join(f.state, "ops", "op-one", "checkpoint.json")
	lockPath := filepath.Join(f.state, "locks", "state.lock")

	var events []string
	var startCalls, finishCalls int
	var confirmCallsAtStart int
	var startSawCheckpoint bool
	var finishErr error
	var finishLockErr error
	confirm := yesConfirmer()

	res, err := Run(context.Background(), Options{
		StateRoot: f.state, Checkpoint: true, Confirm: confirm, Now: fixedClock,
		OnExecutionStart: func() {
			startCalls++
			events = append(events, "start")
			confirmCallsAtStart = confirm.calls
			_, statErr := os.Stat(cpPath)
			startSawCheckpoint = statErr == nil
		},
		OnExecutionFinish: func(hookErr error) {
			finishCalls++
			events = append(events, "finish")
			finishErr = hookErr
			finishLockErr = lockFileAvailable(lockPath)
		},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasAction(res.Repaired, ActionCheckpointRebuild, "ops/op-one/checkpoint.json") {
		t.Fatalf("unexpected result: %+v", res.Repaired)
	}
	if startCalls != 1 || finishCalls != 1 {
		t.Fatalf("hook calls start=%d finish=%d, want 1 each", startCalls, finishCalls)
	}
	if len(events) != 2 || events[0] != "start" || events[1] != "finish" {
		t.Fatalf("hook order = %v, want [start finish]", events)
	}
	if confirmCallsAtStart != 1 {
		t.Fatalf("confirmation calls at start hook = %d, want 1", confirmCallsAtStart)
	}
	if startSawCheckpoint {
		t.Fatalf("checkpoint existed at start hook; execution mutation preceded hook")
	}
	if finishErr != nil {
		t.Fatalf("finish hook error = %v, want nil", finishErr)
	}
	if finishLockErr != nil {
		t.Fatalf("state lock still held during finish hook: %v", finishLockErr)
	}
	if _, err := os.Stat(cpPath); err != nil {
		t.Fatalf("checkpoint not written: %v", err)
	}
}

func TestRunHooksPostConfirmErrorAfterLockRelease(t *testing.T) {
	f := newFixture(t)
	writeIntent(t, f.state, "op-one")
	writeEvents(t, f.state, "op-one", Event{Kind: "STAGED", Phase: "STAGED"})
	evPath := filepath.Join(f.state, "ops", "op-one", "events", eventFileName(1))
	cpPath := filepath.Join(f.state, "ops", "op-one", "checkpoint.json")
	lockPath := filepath.Join(f.state, "locks", "state.lock")

	var corruptErr error
	confirm := &fakeConfirmer{answer: true, hook: func(context.Context, string) error {
		// Corrupt state after preview/confirmation, before execution begins.
		corruptErr = os.WriteFile(evPath, []byte("not-json\n"), 0o600)
		return nil
	}}

	var events []string
	var startCalls, finishCalls int
	var startSawCheckpoint bool
	var finishErr error
	var finishLockErr error

	_, err := Run(context.Background(), Options{
		StateRoot: f.state, Checkpoint: true, Confirm: confirm, Now: fixedClock,
		OnExecutionStart: func() {
			startCalls++
			events = append(events, "start")
			_, statErr := os.Stat(cpPath)
			startSawCheckpoint = statErr == nil
		},
		OnExecutionFinish: func(hookErr error) {
			finishCalls++
			events = append(events, "finish")
			finishErr = hookErr
			finishLockErr = lockFileAvailable(lockPath)
		},
	})
	if corruptErr != nil {
		t.Fatalf("corrupt event fixture: %v", corruptErr)
	}
	requireCode(t, err, CodeStateCorrupt, 1)
	if startCalls != 1 || finishCalls != 1 {
		t.Fatalf("hook calls start=%d finish=%d, want 1 each", startCalls, finishCalls)
	}
	if len(events) != 2 || events[0] != "start" || events[1] != "finish" {
		t.Fatalf("hook order = %v, want [start finish]", events)
	}
	if startSawCheckpoint {
		t.Fatalf("checkpoint existed at start hook; execution mutation preceded hook")
	}
	if finishErr != err {
		t.Fatalf("finish hook error = %v, want returned error %v", finishErr, err)
	}
	if finishLockErr != nil {
		t.Fatalf("state lock still held during finish hook: %v", finishLockErr)
	}
	if _, statErr := os.Stat(cpPath); statErr == nil {
		t.Fatalf("checkpoint should not have been written after corrupt journal")
	}
}

func TestRunHooksLockBusy(t *testing.T) {
	f := newFixture(t)
	writeIntent(t, f.state, "op-one")
	writeEvents(t, f.state, "op-one", Event{Kind: "STAGED", Phase: "STAGED"})
	lockPath := filepath.Join(f.state, "locks", "state.lock")
	writeRaw(t, lockPath, nil)
	held, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open lock: %v", err)
	}
	if err := flockExclusiveNB(held); err != nil {
		held.Close()
		t.Fatalf("hold state lock: %v", err)
	}
	defer func() {
		releaseFlock(held)
		held.Close()
	}()

	var events []string
	var startCalls, finishCalls int
	var finishErr error
	confirm := yesConfirmer()
	_, err = Run(context.Background(), Options{
		StateRoot: f.state, Checkpoint: true, Confirm: confirm, Now: fixedClock,
		OnExecutionStart: func() {
			startCalls++
			events = append(events, "start")
		},
		OnExecutionFinish: func(hookErr error) {
			finishCalls++
			events = append(events, "finish")
			finishErr = hookErr
		},
	})
	requireCode(t, err, CodeEnvironmentLockBusy, 3)
	if confirm.calls != 1 {
		t.Fatalf("confirmation calls = %d, want 1", confirm.calls)
	}
	if startCalls != 1 || finishCalls != 1 {
		t.Fatalf("hook calls start=%d finish=%d, want 1 each", startCalls, finishCalls)
	}
	if len(events) != 2 || events[0] != "start" || events[1] != "finish" {
		t.Fatalf("hook order = %v, want [start finish]", events)
	}
	if finishErr != err {
		t.Fatalf("finish hook error = %v, want returned error %v", finishErr, err)
	}
}

func TestRunHooksPostConfirmCancellation(t *testing.T) {
	f := newFixture(t)
	writeIntent(t, f.state, "op-one")
	writeEvents(t, f.state, "op-one", Event{Kind: "STAGED", Phase: "STAGED"})
	lockPath := filepath.Join(f.state, "locks", "state.lock")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	confirm := &fakeConfirmer{answer: true, hook: func(context.Context, string) error {
		cancel()
		return nil
	}}

	var startCalls, finishCalls int
	var finishErr error
	var finishLockErr error
	_, err := Run(ctx, Options{
		StateRoot: f.state, Checkpoint: true, Confirm: confirm, Now: fixedClock,
		OnExecutionStart: func() { startCalls++ },
		OnExecutionFinish: func(hookErr error) {
			finishCalls++
			finishErr = hookErr
			finishLockErr = lockFileAvailable(lockPath)
		},
	})
	requireCode(t, err, CodeCancelled, 5)
	if startCalls != 1 || finishCalls != 1 {
		t.Fatalf("hook calls start=%d finish=%d, want 1 each", startCalls, finishCalls)
	}
	if finishErr != err {
		t.Fatalf("finish hook error = %v, want returned error %v", finishErr, err)
	}
	if finishLockErr != nil {
		t.Fatalf("state lock still held during finish hook: %v", finishLockErr)
	}
}

func TestRunHooksCacheMaintenanceAfterLockRelease(t *testing.T) {
	f := newFixture(t)
	cacheLockPath := filepath.Join(f.cache, ".lock")
	stateLockPath := filepath.Join(f.state, "locks", "state.lock")

	var startCalls, finishCalls int
	var finishErr error
	var cacheLockErr, stateLockErr error
	_, err := Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
		Confirm: yesConfirmer(), Now: fixedClock,
		OnExecutionStart: func() { startCalls++ },
		OnExecutionFinish: func(hookErr error) {
			finishCalls++
			finishErr = hookErr
			cacheLockErr = lockFileAvailable(cacheLockPath)
			stateLockErr = lockFileAvailable(stateLockPath)
		},
	})
	if err != nil {
		t.Fatalf("cache maintenance run: %v", err)
	}
	if startCalls != 1 || finishCalls != 1 {
		t.Fatalf("hook calls start=%d finish=%d, want 1 each", startCalls, finishCalls)
	}
	if finishErr != nil {
		t.Fatalf("finish hook error = %v, want nil", finishErr)
	}
	if cacheLockErr != nil {
		t.Fatalf("cache lock still held during finish hook: %v", cacheLockErr)
	}
	if stateLockErr != nil {
		t.Fatalf("state lock still held during finish hook: %v", stateLockErr)
	}
}

func TestRunHooksNotCalledBeforeExecutionStarts(t *testing.T) {
	setup := func(t *testing.T) *fixture {
		f := newFixture(t)
		writeIntent(t, f.state, "op-one")
		writeEvents(t, f.state, "op-one", Event{Kind: "STAGED", Phase: "STAGED"})
		return f
	}

	t.Run("check_only", func(t *testing.T) {
		f := setup(t)
		var startCalls, finishCalls int
		res, err := Run(context.Background(), Options{
			StateRoot: f.state, Checkpoint: true, CheckOnly: true, Now: fixedClock,
			OnExecutionStart:  func() { startCalls++ },
			OnExecutionFinish: func(error) { finishCalls++ },
		})
		if err != nil {
			t.Fatalf("check-only run: %v", err)
		}
		if !res.CheckOnly {
			t.Fatalf("result.CheckOnly = false, want true")
		}
		if startCalls != 0 || finishCalls != 0 {
			t.Fatalf("hook calls start=%d finish=%d, want 0 each", startCalls, finishCalls)
		}
	})

	t.Run("declined_confirmation", func(t *testing.T) {
		f := setup(t)
		var startCalls, finishCalls int
		_, err := Run(context.Background(), Options{
			StateRoot: f.state, Checkpoint: true, Confirm: &fakeConfirmer{answer: false}, Now: fixedClock,
			OnExecutionStart:  func() { startCalls++ },
			OnExecutionFinish: func(error) { finishCalls++ },
		})
		requireCode(t, err, CodeCancelled, 5)
		if startCalls != 0 || finishCalls != 0 {
			t.Fatalf("hook calls start=%d finish=%d, want 0 each", startCalls, finishCalls)
		}
	})

	t.Run("confirmation_noninteractive", func(t *testing.T) {
		f := setup(t)
		var startCalls, finishCalls int
		_, err := Run(context.Background(), Options{
			StateRoot: f.state, Checkpoint: true, Confirm: &fakeConfirmer{err: ErrNonInteractive}, Now: fixedClock,
			OnExecutionStart:  func() { startCalls++ },
			OnExecutionFinish: func(error) { finishCalls++ },
		})
		requireCode(t, err, CodeConsentRequired, 5)
		if startCalls != 0 || finishCalls != 0 {
			t.Fatalf("hook calls start=%d finish=%d, want 0 each", startCalls, finishCalls)
		}
	})

	t.Run("nil_confirmation_policy", func(t *testing.T) {
		f := setup(t)
		var startCalls, finishCalls int
		_, err := Run(context.Background(), Options{
			StateRoot: f.state, Checkpoint: true, Now: fixedClock,
			OnExecutionStart:  func() { startCalls++ },
			OnExecutionFinish: func(error) { finishCalls++ },
		})
		requireCode(t, err, CodeConsentRequired, 5)
		if startCalls != 0 || finishCalls != 0 {
			t.Fatalf("hook calls start=%d finish=%d, want 0 each", startCalls, finishCalls)
		}
	})

	t.Run("pre_confirm_validation_error", func(t *testing.T) {
		f := setup(t)
		var startCalls, finishCalls int
		_, err := Run(context.Background(), Options{
			StateRoot: f.state, AcknowledgeOperation: "op-one", Confirm: yesConfirmer(), Now: fixedClock,
			OnExecutionStart:  func() { startCalls++ },
			OnExecutionFinish: func(error) { finishCalls++ },
		})
		requireCode(t, err, CodeUsageMissingArgument, 2)
		if startCalls != 0 || finishCalls != 0 {
			t.Fatalf("hook calls start=%d finish=%d, want 0 each", startCalls, finishCalls)
		}
	})

	t.Run("cancelled_before_start", func(t *testing.T) {
		f := setup(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var startCalls, finishCalls int
		_, err := Run(ctx, Options{
			StateRoot: f.state, Checkpoint: true, Confirm: yesConfirmer(), Now: fixedClock,
			OnExecutionStart:  func() { startCalls++ },
			OnExecutionFinish: func(error) { finishCalls++ },
		})
		requireCode(t, err, CodeCancelled, 5)
		if startCalls != 0 || finishCalls != 0 {
			t.Fatalf("hook calls start=%d finish=%d, want 0 each", startCalls, finishCalls)
		}
	})
}

func TestRunHooksNilSafeIndependently(t *testing.T) {
	setup := func(t *testing.T) *fixture {
		f := newFixture(t)
		writeIntent(t, f.state, "op-one")
		writeEvents(t, f.state, "op-one", Event{Kind: "STAGED", Phase: "STAGED"})
		return f
	}

	t.Run("both_nil", func(t *testing.T) {
		f := setup(t)
		res, err := Run(context.Background(), Options{
			StateRoot: f.state, Checkpoint: true, Confirm: yesConfirmer(), Now: fixedClock,
		})
		if err != nil {
			t.Fatalf("run with nil hooks: %v", err)
		}
		if !hasAction(res.Repaired, ActionCheckpointRebuild, "ops/op-one/checkpoint.json") {
			t.Fatalf("unexpected result: %+v", res.Repaired)
		}
	})

	t.Run("finish_only_called_even_when_start_nil", func(t *testing.T) {
		f := setup(t)
		var finishCalls int
		finishErr := os.ErrInvalid // sentinel; must be overwritten with nil
		_, err := Run(context.Background(), Options{
			StateRoot: f.state, Checkpoint: true, Confirm: yesConfirmer(), Now: fixedClock,
			OnExecutionFinish: func(hookErr error) {
				finishCalls++
				finishErr = hookErr
			},
		})
		if err != nil {
			t.Fatalf("run with finish-only hook: %v", err)
		}
		if finishCalls != 1 {
			t.Fatalf("finish hook calls = %d, want 1", finishCalls)
		}
		if finishErr != nil {
			t.Fatalf("finish hook error = %v, want nil", finishErr)
		}
	})

	t.Run("finish_only_on_error", func(t *testing.T) {
		f := setup(t)
		lockPath := filepath.Join(f.state, "locks", "state.lock")
		writeRaw(t, lockPath, nil)
		held, err := os.OpenFile(lockPath, os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open lock: %v", err)
		}
		if err := flockExclusiveNB(held); err != nil {
			held.Close()
			t.Fatalf("hold state lock: %v", err)
		}
		defer func() {
			releaseFlock(held)
			held.Close()
		}()

		var finishCalls int
		var finishErr error
		_, err = Run(context.Background(), Options{
			StateRoot: f.state, Checkpoint: true, Confirm: yesConfirmer(), Now: fixedClock,
			OnExecutionFinish: func(hookErr error) {
				finishCalls++
				finishErr = hookErr
			},
		})
		requireCode(t, err, CodeEnvironmentLockBusy, 3)
		if finishCalls != 1 {
			t.Fatalf("finish hook calls = %d, want 1", finishCalls)
		}
		if finishErr != err {
			t.Fatalf("finish hook error = %v, want returned error %v", finishErr, err)
		}
	})

	t.Run("start_only", func(t *testing.T) {
		f := setup(t)
		var startCalls int
		_, err := Run(context.Background(), Options{
			StateRoot: f.state, Checkpoint: true, Confirm: yesConfirmer(), Now: fixedClock,
			OnExecutionStart: func() { startCalls++ },
		})
		if err != nil {
			t.Fatalf("run with start-only hook: %v", err)
		}
		if startCalls != 1 {
			t.Fatalf("start hook calls = %d, want 1", startCalls)
		}
	})
}
