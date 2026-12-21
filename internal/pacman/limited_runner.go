package pacman

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// LimitedPacmanPath is the only executable the bounded orphan runner may
	// execute. It is an absolute path so no PATH lookup is ever performed.
	LimitedPacmanPath = "/usr/bin/pacman"

	// LimitedQueryTimeout is the fixed per-query deadline for bounded orphan
	// acquisition.
	LimitedQueryTimeout = 10 * time.Second
	// LimitedAcquireTimeout is the fixed total acquisition deadline enforced by
	// the orphan acquisition layer across both queries.
	LimitedAcquireTimeout = 20 * time.Second

	// LimitedQiiStdoutBytes and LimitedQiiStderrBytes bound the fixed
	// "pacman -Qii --color never" query output.
	LimitedQiiStdoutBytes = 16 * 1024 * 1024
	LimitedQiiStderrBytes = 1 * 1024 * 1024

	// LimitedSyncStdoutBytes and LimitedSyncStderrBytes bound the fixed
	// "pacman -Slq --color never" query output.
	LimitedSyncStdoutBytes = 4 * 1024 * 1024
	LimitedSyncStderrBytes = 1 * 1024 * 1024
)

// Sentinel errors returned by LimitedExecRunner. They intentionally carry no
// captured output, paths, or environment data.
var (
	ErrOutputLimit   = errors.New("pacman: output limit exceeded")
	ErrQueryDeadline = errors.New("pacman: query deadline exceeded")
	ErrInvalidQuery  = errors.New("pacman: invalid orphan query vector")
)

// Unexported test-only hooks. Production always uses the compiled constants:
// these are never exported and never reachable from CLI, environment, or
// configuration. Tests substitute a temp helper executable and a shortened
// deadline only through package-internal test code.
var (
	limitedPacmanPath   = LimitedPacmanPath
	limitedQueryTimeout = LimitedQueryTimeout
)

// limitedWaitDelay bounds Wait after cancellation or process exit when I/O or
// descendants still hold the output pipes open.
const limitedWaitDelay = 2 * time.Second

// LimitedExecRunner implements Runner for orphan acquisition without a shell.
// It validates the exact allowed argv vectors, executes fixed /usr/bin/pacman
// (never PATH lookup), and imposes the fixed caps/deadlines above.
type LimitedExecRunner struct{}

// Run executes one of the two fixed orphan query vectors with a sanitized
// environment, cwd /, and bounded output capture. Invalid vectors are rejected
// with ErrInvalidQuery without spawning. Output overflow returns ErrOutputLimit,
// the internal per-query deadline returns ErrQueryDeadline, and caller context
// cancellation/deadline returns the caller context error after killing the
// child process group. Captured output is bounded and raw output never appears
// in errors.
func (LimitedExecRunner) Run(ctx context.Context, name string, args ...string) (Result, error) {
	if ctx == nil {
		return Result{}, fmt.Errorf("%w: nil context", ErrInvalidArgument)
	}

	query, ok := classifyLimitedQuery(name, args)
	if !ok {
		return Result{}, ErrInvalidQuery
	}

	if err := ctx.Err(); err != nil {
		return Result{}, err
	}

	executable := limitedPacmanPath
	if !filepath.IsAbs(executable) {
		return Result{}, &limitedStartError{cause: exec.ErrNotFound}
	}
	timeout := limitedQueryTimeout

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var timeoutFired atomic.Bool
	var stopBuffering atomic.Bool

	stopWatch := context.AfterFunc(runCtx, func() {
		stopBuffering.Store(true)
	})
	defer stopWatch()

	timer := time.AfterFunc(timeout, func() {
		timeoutFired.Store(true)
		stopBuffering.Store(true)
		cancel()
	})
	defer timer.Stop()

	onOverflow := func() {
		stopBuffering.Store(true)
		cancel()
	}

	stdout := &limitedBuffer{
		limit:      query.maxStdout,
		stop:       &stopBuffering,
		onOverflow: onOverflow,
	}
	stderr := &limitedBuffer{
		limit:      query.maxStderr,
		stop:       &stopBuffering,
		onOverflow: onOverflow,
	}

	cmd := exec.CommandContext(runCtx, executable, args...)
	cmd.Dir = "/"
	cmd.Stdin = nil
	cmd.Env = []string{"LC_ALL=C", "LANG=C"}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = limitedWaitDelay
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
			if errors.Is(err, syscall.ESRCH) {
				return os.ErrProcessDone
			}
			return err
		}
		return nil
	}

	runErr := cmd.Run()
	timer.Stop()

	// cmd.Run has waited for and reaped the child. Do not signal the process
	// group here: once the child is reaped, its PID/PGID may be reused by an
	// unrelated process. Cancellation, timeout, and overflow cleanup is
	// performed by cmd.Cancel (via the process group) while the child is still
	// being waited on.

	stdoutBytes, stdoutExceeded := stdout.snapshot()
	stderrBytes, stderrExceeded := stderr.snapshot()
	result := Result{
		Stdout: string(stdoutBytes),
		Stderr: string(stderrBytes),
	}
	if cmd.ProcessState != nil {
		result.ExitCode = cmd.ProcessState.ExitCode()
	}

	if err := ctx.Err(); err != nil {
		return result, err
	}
	if timeoutFired.Load() {
		return result, ErrQueryDeadline
	}
	if stdoutExceeded || stderrExceeded {
		return result, ErrOutputLimit
	}
	if runErr == nil {
		return result, nil
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		return result, exitErr
	}
	if errors.Is(runErr, exec.ErrWaitDelay) {
		return result, runErr
	}
	if cmd.ProcessState == nil {
		return Result{}, &limitedStartError{cause: runErr}
	}
	return result, &limitedWaitError{cause: runErr}
}

type limitedQuery struct {
	maxStdout int64
	maxStderr int64
}

func classifyLimitedQuery(name string, args []string) (limitedQuery, bool) {
	if name != "pacman" || len(args) != 3 || args[1] != "--color" || args[2] != "never" {
		return limitedQuery{}, false
	}
	switch args[0] {
	case "-Qii":
		return limitedQuery{
			maxStdout: LimitedQiiStdoutBytes,
			maxStderr: LimitedQiiStderrBytes,
		}, true
	case "-Slq":
		return limitedQuery{
			maxStdout: LimitedSyncStdoutBytes,
			maxStderr: LimitedSyncStderrBytes,
		}, true
	default:
		return limitedQuery{}, false
	}
}

type limitedBuffer struct {
	mu         sync.Mutex
	buf        bytes.Buffer
	limit      int64
	exceeded   bool
	stop       *atomic.Bool
	onOverflow func()
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	b.mu.Lock()
	if b.exceeded || (b.stop != nil && b.stop.Load()) {
		b.mu.Unlock()
		return len(p), nil
	}
	remaining := b.limit - int64(b.buf.Len())
	if int64(len(p)) > remaining {
		if remaining > 0 {
			_, _ = b.buf.Write(p[:remaining])
		}
		b.exceeded = true
		cb := b.onOverflow
		b.mu.Unlock()
		if cb != nil {
			cb()
		}
		// Accept the bytes so os/exec keeps draining the pipe while the
		// process group is killed; do not buffer them.
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	b.mu.Unlock()
	return len(p), nil
}

func (b *limitedBuffer) snapshot() ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...), b.exceeded
}

// limitedStartError reports a bounded Start failure without exposing the
// executable path or environment. The underlying cause is retained for
// errors.Is/errors.As classification only.
type limitedStartError struct {
	cause error
}

func (e *limitedStartError) Error() string {
	return "pacman: limited executable unavailable"
}

func (e *limitedStartError) Unwrap() error { return e.cause }

func (e *limitedStartError) Is(target error) bool {
	if target == exec.ErrNotFound {
		return e.cause == exec.ErrNotFound ||
			errors.Is(e.cause, os.ErrNotExist) ||
			errors.Is(e.cause, syscall.ENOENT)
	}
	return false
}

// limitedWaitError reports a bounded Wait failure without exposing captured
// output or process details.
type limitedWaitError struct {
	cause error
}

func (e *limitedWaitError) Error() string {
	return "pacman: limited command failed"
}

func (e *limitedWaitError) Unwrap() error { return e.cause }
