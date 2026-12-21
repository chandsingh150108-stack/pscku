package pacman

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestBugfixRunnerNormalExitDoesNotSignalProcessGroup verifies that once
// cmd.Run has waited for and reaped a normally completed child, the runner
// does not issue any post-Wait kill(-pid, SIGKILL). A surviving descendant in
// the child's process group makes a post-Wait group signal observable: it
// would terminate the descendant immediately.
func TestBugfixRunnerNormalExitDoesNotSignalProcessGroup(t *testing.T) {
	cases := []struct {
		name     string
		exitCode int
	}{
		{name: "success", exitCode: 0},
		{name: "nonzero ExitError", exitCode: 7},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			pidPath := filepath.Join(dir, "pid")
			childPIDPath := filepath.Join(dir, "child-pid")
			helper := limitedNewHelper(t, limitedHelperConfig{
				Mode:         "write",
				PIDPath:      pidPath,
				ChildPIDPath: childPIDPath,
				ExitCode:     tc.exitCode,
			})
			limitedUseHooks(t, helper, LimitedQueryTimeout)

			res, err := limitedRunGuarded(t, context.Background(), "pacman", limitedQiiArgs, 5*time.Second)
			if tc.exitCode == 0 {
				if err != nil {
					t.Fatalf("Run() error = %v, want nil", err)
				}
			} else {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) {
					t.Fatalf("Run() error = %T %v, want *exec.ExitError", err, err)
				}
				if exitErr.ExitCode() != tc.exitCode {
					t.Fatalf("ExitCode = %d, want %d", exitErr.ExitCode(), tc.exitCode)
				}
			}
			if res.ExitCode != tc.exitCode {
				t.Fatalf("result ExitCode = %d, want %d", res.ExitCode, tc.exitCode)
			}

			limitedAssertPIDGone(t, limitedReadPID(t, pidPath))
			childPID := limitedReadPID(t, childPIDPath)
			t.Cleanup(func() {
				if limitedProcessGone(childPID) {
					return
				}
				_ = syscall.Kill(childPID, syscall.SIGKILL)
				deadline := time.Now().Add(2 * time.Second)
				for !limitedProcessGone(childPID) && time.Now().Before(deadline) {
					time.Sleep(5 * time.Millisecond)
				}
			})

			// Allow any erroneous post-Wait SIGKILL to take effect before
			// asserting that the descendant is still alive (it sleeps 30s).
			time.Sleep(150 * time.Millisecond)
			if limitedProcessGone(childPID) {
				t.Fatalf("descendant %d was signaled after normal Wait reaped the child", childPID)
			}
		})
	}
}

func TestBugfixRunnerAbortKillsProcessGroup(t *testing.T) {
	t.Run("overflow", func(t *testing.T) {
		dir := t.TempDir()
		pidPath := filepath.Join(dir, "pid")
		childPIDPath := filepath.Join(dir, "child-pid")
		helper := limitedNewHelper(t, limitedHelperConfig{
			Mode:         "write",
			StdoutBytes:  LimitedQiiStdoutBytes * 2,
			PIDPath:      pidPath,
			ChildPIDPath: childPIDPath,
			Block:        true,
		})
		limitedUseHooks(t, helper, LimitedQueryTimeout)

		res, err := limitedRunGuarded(t, context.Background(), "pacman", limitedQiiArgs, 10*time.Second)
		if !errors.Is(err, ErrOutputLimit) {
			t.Fatalf("Run() error = %v, want ErrOutputLimit", err)
		}
		if int64(len(res.Stdout)) > LimitedQiiStdoutBytes {
			t.Fatalf("captured stdout len = %d exceeds cap %d", len(res.Stdout), LimitedQiiStdoutBytes)
		}
		limitedAssertPIDGone(t, limitedReadPID(t, pidPath))
		limitedAssertPIDGone(t, limitedReadPID(t, childPIDPath))
	})

	t.Run("timeout", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "started")
		pidPath := filepath.Join(dir, "pid")
		childPIDPath := filepath.Join(dir, "child-pid")
		helper := limitedNewHelper(t, limitedHelperConfig{
			Mode:         "block",
			MarkerPath:   marker,
			PIDPath:      pidPath,
			ChildPIDPath: childPIDPath,
		})
		limitedUseHooks(t, helper, 400*time.Millisecond)

		start := time.Now()
		_, err := limitedRunGuarded(t, context.Background(), "pacman", limitedQiiArgs, 5*time.Second)
		if !errors.Is(err, ErrQueryDeadline) {
			t.Fatalf("Run() error = %v, want ErrQueryDeadline", err)
		}
		if elapsed := time.Since(start); elapsed > 4*time.Second {
			t.Fatalf("Run() took %v after internal deadline", elapsed)
		}
		limitedWaitForFile(t, marker, time.Second)
		limitedAssertPIDGone(t, limitedReadPID(t, pidPath))
		limitedAssertPIDGone(t, limitedReadPID(t, childPIDPath))
	})

	t.Run("cancel", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "started")
		pidPath := filepath.Join(dir, "pid")
		childPIDPath := filepath.Join(dir, "child-pid")
		helper := limitedNewHelper(t, limitedHelperConfig{
			Mode:         "block",
			MarkerPath:   marker,
			PIDPath:      pidPath,
			ChildPIDPath: childPIDPath,
		})
		limitedUseHooks(t, helper, 5*time.Second)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		done := make(chan limitedRunOutcome, 1)
		go func() {
			res, err := (LimitedExecRunner{}).Run(ctx, "pacman", limitedQiiArgs...)
			done <- limitedRunOutcome{res: res, err: err}
		}()
		limitedWaitForFile(t, marker, 2*time.Second)
		cancel()

		var out limitedRunOutcome
		select {
		case out = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Run() did not return after cancellation")
		}
		if !errors.Is(out.err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", out.err)
		}
		limitedAssertPIDGone(t, limitedReadPID(t, pidPath))
		limitedAssertPIDGone(t, limitedReadPID(t, childPIDPath))
	})
}
