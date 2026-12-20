//go:build linux

package buildsandbox

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// DefaultBuildTimeout is the hard wall-clock limit applied to a sandboxed
	// build when the caller context has no earlier deadline.
	DefaultBuildTimeout = 30 * time.Minute

	runnerWaitDelay = 5 * time.Second
)

// BuildResult reports the outcome of a sandboxed build invocation. ExitCode is
// the child's raw exit status (or -1 when the process was terminated by a
// signal), TimedOut is true only when the build timeout expired, and Duration
// is the elapsed execution time.
type BuildResult struct {
	ExitCode int
	TimedOut bool
	Duration time.Duration
}

// InvocationRunner executes a fully constructed, validated sandbox
// Invocation. The production implementation is BwrapRunner.
type InvocationRunner interface {
	RunInvocation(ctx context.Context, inv Invocation) (BuildResult, error)
}

var _ InvocationRunner = (*BwrapRunner)(nil)

// BwrapRunner is the production sandbox runner. It validates the fixed
// invocation, compiles the architecture-specific seccomp filter, supplies the
// raw filter bytes to the child on fd 3, and executes the fixed bwrap binary
// with the exact invocation environment and arguments. Unexported fields are
// test-only hooks; NewBwrapRunner always leaves them nil.
type BwrapRunner struct {
	// archOverride replaces runtime.GOARCH in tests.
	archOverride string
	// commandHook may substitute a helper command in tests. Invocation
	// validation still runs before the hook, and the runner overwrites the
	// command's Dir, Env, stdio, ExtraFiles, SysProcAttr, and WaitDelay.
	commandHook func(context.Context, Invocation) (*exec.Cmd, error)
	// createTempFile overrides private filter file creation in tests.
	createTempFile func() (*os.File, error)
}

// NewBwrapRunner returns the production bwrap invocation runner.
func NewBwrapRunner() *BwrapRunner {
	return &BwrapRunner{}
}

// RunInvocation validates inv, writes the compiled seccomp filter to a private
// 0600 O_EXCL temporary file (opened read-only in the child as fd 3), and runs
// the fixed bwrap binary with an exact environment, working directory "/",
// stdin/stdout/stderr bound to /dev/null, its own process group, and a timeout
// context derived from ctx and DefaultBuildTimeout.
//
// On timeout or cancellation the child process group is killed with SIGKILL.
// Setup/start/seccomp failures map to sandbox.unavailable; timeout maps to
// build.failed (diagnostic build.timeout, exit 1, reason=timeout); caller
// cancellation maps to cancelled (exit 5); a nonzero child exit maps to
// build.failed (diagnostic build.failed, exit 1, details.exit_code). The
// partial BuildResult is returned alongside execution errors.
func (r *BwrapRunner) RunInvocation(ctx context.Context, inv Invocation) (BuildResult, error) {
	var zero BuildResult
	if ctx == nil {
		return zero, invalidRequestError("nil context")
	}
	if r == nil {
		return zero, invalidRequestError("nil runner")
	}
	if err := validateRunnerInvocation(inv); err != nil {
		return zero, err
	}
	if err := ctx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return BuildResult{TimedOut: true}, buildTimeoutError(err)
		}
		return zero, canceledError(err)
	}

	arch := r.archOverride
	if arch == "" {
		arch = nativeSeccompArch()
	}
	filterBytes, err := BuildSeccompFilter(arch)
	if err != nil {
		return zero, err
	}

	createTemp := r.createTempFile
	if createTemp == nil {
		createTemp = createPrivateSeccompFilterFile
	}
	filterFile, err := createTemp()
	if err != nil {
		return zero, sandboxUnavailableError("failed to create private seccomp filter file", err)
	}
	filterName := filterFile.Name()
	filterFileOpen := true
	defer func() {
		if filterFileOpen && filterFile != nil {
			_ = filterFile.Close()
		}
		_ = os.Remove(filterName)
	}()
	if err := writeAllBytes(filterFile, filterBytes); err != nil {
		return zero, sandboxUnavailableError("failed to write seccomp filter file", err)
	}
	if _, err := filterFile.Seek(0, io.SeekStart); err != nil {
		return zero, sandboxUnavailableError("failed to rewind seccomp filter file", err)
	}

	runCtx, cancel := deriveBuildContext(ctx)
	defer cancel()

	if err := runCtx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return BuildResult{TimedOut: true}, buildTimeoutError(err)
		}
		return zero, canceledError(err)
	}

	cmd, err := r.newCommand(runCtx, inv)
	if err != nil {
		return zero, sandboxUnavailableError("failed to prepare sandbox command", err)
	}
	if cmd == nil {
		return zero, sandboxUnavailableError("failed to prepare sandbox command", errors.New("nil command"))
	}
	// Enforce the invocation contract even when a test hook supplied cmd.
	cmd.Dir = inv.Dir
	cmd.Env = append([]string(nil), inv.Env...)
	cmd.Stdin = nil  // os/exec binds nil stdin to /dev/null
	cmd.Stdout = nil // discard stdout; never write child output to pscku stdout
	cmd.Stderr = nil // discard stderr; bounded and side-channel free
	cmd.ExtraFiles = []*os.File{filterFile}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = runnerWaitDelay

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return BuildResult{}, sandboxUnavailableError("failed to start sandboxed build", err)
	}
	// The child owns its dup of the filter descriptor after Start. Close the
	// parent's descriptor now and remove the temp file after Wait via defer.
	_ = filterFile.Close()
	filterFileOpen = false
	filterFile = nil

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var waitErr error
	killed := false
	select {
	case waitErr = <-waitCh:
	case <-runCtx.Done():
		select {
		case waitErr = <-waitCh:
		default:
			pid := cmd.Process.Pid
			// Setpgid makes the child lead a process group with pgid == pid.
			// SIGKILL to the negative pid terminates the whole group.
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
			waitErr = <-waitCh
			killed = true
		}
	}

	duration := time.Since(start)
	exitCode := -1
	if cmd.ProcessState != nil {
		exitCode = cmd.ProcessState.ExitCode()
	}
	result := BuildResult{
		ExitCode: exitCode,
		TimedOut: false,
		Duration: duration,
	}

	if killed {
		ctxErr := runCtx.Err()
		if ctxErr == nil {
			ctxErr = ctx.Err()
		}
		if errors.Is(ctxErr, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			result.TimedOut = true
			return result, buildTimeoutError(ctxErr)
		}
		return result, canceledError(ctxErr)
	}
	if waitErr != nil {
		return result, buildFailedError(exitCode, waitErr)
	}
	result.ExitCode = 0
	return result, nil
}

func (r *BwrapRunner) newCommand(ctx context.Context, inv Invocation) (*exec.Cmd, error) {
	if r.commandHook != nil {
		return r.commandHook(ctx, inv)
	}
	// Production always uses the fixed bwrap executable path validated above.
	return exec.Command(BwrapPath, inv.Args...), nil
}

func createPrivateSeccompFilterFile() (*os.File, error) {
	// os.CreateTemp uses O_RDWR|O_CREATE|O_EXCL and mode 0600.
	return os.CreateTemp("", "pscku-seccomp-*.bpf")
}

func validateRunnerInvocation(inv Invocation) error {
	if inv.Binary != BwrapPath {
		return invalidRequestError("invocation binary must be the fixed /usr/bin/bwrap")
	}
	if inv.SeccompFD != SeccompFD {
		return invalidRequestError("invocation seccomp fd must be 3")
	}
	if inv.Dir != "/" {
		return invalidRequestError("invocation working directory must be /")
	}
	expectedEnv := BuildEnv()
	if len(inv.Env) == 0 || !equalStrings(inv.Env, expectedEnv) {
		return invalidRequestError("invocation environment must exactly equal the fixed build environment")
	}
	return validateRunnerArgs(inv.Args, inv.NetworkEnabled)
}

func validateRunnerArgs(args []string, networkEnabled bool) error {
	if len(args) == 0 {
		return invalidRequestError("invocation arguments are empty")
	}
	seccompCount := 0
	seccompPos := -1
	netCount := 0
	for i, arg := range args {
		if arg == "" || strings.IndexByte(arg, 0) >= 0 {
			return invalidRequestError("invocation arguments contain an empty or malformed entry")
		}
		switch arg {
		case "--seccomp":
			seccompCount++
			if seccompPos < 0 {
				seccompPos = i
			}
		case "--unshare-net":
			netCount++
		}
	}
	if seccompCount != 1 || seccompPos < 0 || seccompPos+1 >= len(args) {
		return invalidRequestError("invocation must contain exactly one --seccomp followed by 3")
	}
	if args[seccompPos+1] != strconv.Itoa(SeccompFD) {
		return invalidRequestError("invocation --seccomp must be followed by the fixed fd 3")
	}
	if networkEnabled {
		if netCount != 0 {
			return invalidRequestError("network-enabled invocation must not include --unshare-net")
		}
	} else if netCount != 1 {
		return invalidRequestError("network-disabled invocation must include exactly one --unshare-net")
	}
	return nil
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func writeAllBytes(f *os.File, data []byte) error {
	for len(data) > 0 {
		n, err := f.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func deriveBuildContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= DefaultBuildTimeout {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, DefaultBuildTimeout)
}

func buildTimeoutError(err error) error {
	return &Error{
		Kind:       ErrBuildFailed,
		Code:       "build.failed",
		Diagnostic: "build.timeout",
		Message:    "sandboxed makepkg build timed out",
		Details:    map[string]string{"reason": "timeout"},
		Err:        err,
	}
}

func buildFailedError(exitCode int, err error) error {
	return &Error{
		Kind:       ErrBuildFailed,
		Code:       "build.failed",
		Diagnostic: "build.failed",
		Message:    "sandboxed makepkg build failed",
		Details:    map[string]string{"exit_code": strconv.Itoa(exitCode)},
		Err:        err,
	}
}
