package aurgit

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

const (
	// execWaitDelay bounds how long Wait may block for I/O or descendants after
	// the Git process has exited or been cancelled.
	execWaitDelay = 2 * time.Second
)

var errOutputLimit = errors.New("aurgit: git output exceeds limit")

// Invocation describes one fixed Git subprocess invocation. Args are the Git
// arguments only; the executable is always GitPath. Env is the complete child
// environment, and Dir is the working directory.
type Invocation struct {
	Dir            string
	Env            []string
	Args           []string
	MaxStdoutBytes int64
	MaxStderrBytes int64
}

// Result is the bounded outcome of a completed Git command. A non-zero
// ExitCode is returned as a normal result; a returned error means execution
// itself failed (cancellation, missing executable, output overflow, ...).
type Result struct {
	ExitCode int
	Stdout   []byte
	Stderr   []byte
}

// Runner abstracts fixed Git execution so tests can inject deterministic fakes.
type Runner interface {
	Run(ctx context.Context, inv Invocation) (Result, error)
}

// ExecRunner executes only GitPath, directly (no shell), with exactly
// inv.Env. It places the child in its own process group, kills the whole group
// on cancellation or completion, bounds both output streams, and honors
// context deadlines/cancellation with a bounded WaitDelay.
type ExecRunner struct{}

// Run executes GitPath with inv.Args and inv.Env.
func (ExecRunner) Run(ctx context.Context, inv Invocation) (Result, error) {
	if ctx == nil {
		return Result{}, newError(CodeRuntimeError, "exec", "", "", "nil context", nil)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, newError(CodeCancelled, "exec", "", "", "completed before start", err)
	}
	if len(inv.Args) == 0 {
		return Result{}, newError(CodeRuntimeError, "exec", "", "", "empty git arguments", nil)
	}
	if inv.Dir == "" {
		return Result{}, newError(CodeRuntimeError, "exec", "", "", "empty working directory", nil)
	}
	if inv.MaxStdoutBytes <= 0 || inv.MaxStderrBytes <= 0 {
		return Result{}, newError(CodeRuntimeError, "exec", "", "", "invalid output limit", nil)
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	stdout := &limitedBuffer{max: inv.MaxStdoutBytes, onExceed: cancel}
	stderr := &limitedBuffer{max: inv.MaxStderrBytes, onExceed: cancel}

	// Env must never inherit the caller environment when empty.
	env := make([]string, len(inv.Env))
	copy(env, inv.Env)

	cmd := exec.CommandContext(runCtx, GitPath, inv.Args...)
	cmd.Dir = inv.Dir
	cmd.Env = env
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = execWaitDelay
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

	// Best-effort cleanup of any process-group member left behind.
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}

	result := Result{
		Stdout: append([]byte(nil), stdout.buf.Bytes()...),
		Stderr: append([]byte(nil), stderr.buf.Bytes()...),
	}

	if stdout.exceeded || stderr.exceeded {
		return Result{}, newError(CodeRuntimeError, "exec", "", "", "git output exceeds limit", errOutputLimit)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, newError(CodeCancelled, "exec", "", "", "git command cancelled", err)
	}
	if runErr == nil {
		return result, nil
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		result.ExitCode = exitErr.ExitCode()
		return result, nil
	}
	if errors.Is(runErr, exec.ErrNotFound) || errors.Is(runErr, os.ErrNotExist) ||
		errors.Is(runErr, os.ErrPermission) || errors.Is(runErr, syscall.ENOENT) ||
		errors.Is(runErr, syscall.EACCES) || errors.Is(runErr, syscall.ENOEXEC) {
		return Result{}, newError(CodeMissingTool, "exec", "", "", "git executable unavailable", runErr)
	}
	return Result{}, newError(CodeRuntimeError, "exec", "", "", "git execution failed", runErr)
}

type limitedBuffer struct {
	buf      bytes.Buffer
	max      int64
	exceeded bool
	onExceed func()
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.exceeded {
		return 0, errOutputLimit
	}
	remaining := b.max - int64(b.buf.Len())
	if int64(len(p)) > remaining {
		b.exceeded = true
		if b.onExceed != nil {
			b.onExceed()
		}
		return 0, errOutputLimit
	}
	return b.buf.Write(p)
}
