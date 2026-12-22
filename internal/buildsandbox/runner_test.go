//go:build linux

package buildsandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const runnerHelperMarker = "__pscku_bwrap_runner_helper__"

func TestMain(m *testing.M) {
	sanitizeInheritedFDs()
	if len(os.Args) > 1 && os.Args[1] == runnerHelperMarker {
		os.Exit(runRunnerHelperProcess(os.Args[2:]))
	}
	os.Exit(m.Run())
}

// sanitizeInheritedFDs marks every inherited file descriptor above stdio as
// close-on-exec. CI runners can leak non-CLOEXEC descriptors into the test
// process; without this, helper children re-exec the test binary and inherit
// those descriptors, failing the strict fd contract assertions.
func sanitizeInheritedFDs() {
	// Use raw syscalls rather than os.Open/os.ReadDir: opening a file via the
	// os package can initialize the Go runtime netpoll and add eventpoll/eventfd
	// descriptors to the helper child, defeating the strict fd assertions.
	dirFD, err := syscall.Open("/proc/self/fd", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer syscall.Close(dirFD)
	buf := make([]byte, 32*1024)
	for {
		n, err := syscall.Getdents(dirFD, buf)
		if err != nil || n <= 0 {
			return
		}
		var names []string
		_, _, names = syscall.ParseDirent(buf[:n], -1, nil)
		for _, name := range names {
			fd, err := strconv.Atoi(name)
			if err != nil || fd <= 2 || fd == dirFD {
				continue
			}
			flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
			if errno != 0 {
				continue
			}
			_, _, _ = syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, flags|syscall.FD_CLOEXEC)
		}
	}
}

func runRunnerHelperProcess(args []string) int {
	if len(args) == 0 {
		return 111
	}
	switch args[0] {
	case "probe":
		if len(args) < 3 {
			return 112
		}
		if err := probeRunnerChild(args[2]); err != nil {
			_ = os.WriteFile(args[1], []byte("ERR: "+err.Error()), 0o600)
			return 1
		}
		if err := os.WriteFile(args[1], []byte("ok"), 0o600); err != nil {
			return 113
		}
		return 0
	case "exit":
		if len(args) < 2 {
			return 114
		}
		code, err := strconv.Atoi(args[1])
		if err != nil {
			return 115
		}
		return code
	case "sleep":
		if len(args) < 2 {
			return 116
		}
		if err := os.WriteFile(args[1], []byte("started"), 0o600); err != nil {
			return 117
		}
		time.Sleep(30 * time.Second)
		return 0
	case "spawn-sleep":
		if len(args) < 3 {
			return 118
		}
		exe, err := os.Executable()
		if err != nil {
			return 119
		}
		child := exec.Command(exe, runnerHelperMarker, "sleeper")
		child.Stdin = nil
		child.Stdout = nil
		child.Stderr = nil
		if err := child.Start(); err != nil {
			return 120
		}
		if err := os.WriteFile(args[2], []byte(strconv.Itoa(child.Process.Pid)), 0o600); err != nil {
			_ = child.Process.Kill()
			return 121
		}
		if err := os.WriteFile(args[1], []byte("started"), 0o600); err != nil {
			_ = child.Process.Kill()
			return 122
		}
		time.Sleep(30 * time.Second)
		return 0
	case "sleeper":
		time.Sleep(30 * time.Second)
		return 0
	default:
		return 123
	}
}

func probeRunnerChild(expectedArch string) error {
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("getwd: %w", err)
	}
	if cwd != "/" {
		return fmt.Errorf("cwd = %q, want /", cwd)
	}
	gotEnv := append([]string(nil), os.Environ()...)
	wantEnv := BuildEnv()
	sort.Strings(gotEnv)
	sort.Strings(wantEnv)
	if !equalStrings(gotEnv, wantEnv) {
		return fmt.Errorf("env mismatch: got %v want %v", gotEnv, wantEnv)
	}
	if pgrp := syscall.Getpgrp(); pgrp != os.Getpid() {
		return fmt.Errorf("process group %d != pid %d (Setpgid not applied)", pgrp, os.Getpid())
	}
	for fd := 0; fd <= 2; fd++ {
		target, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
		if err != nil {
			return fmt.Errorf("readlink stdio fd %d: %w", fd, err)
		}
		if target != "/dev/null" {
			return fmt.Errorf("stdio fd %d points to %q, want /dev/null", fd, target)
		}
	}

	wantFilter, err := BuildSeccompFilter(expectedArch)
	if err != nil {
		return fmt.Errorf("BuildSeccompFilter(%q): %w", expectedArch, err)
	}
	filterFile := os.NewFile(SeccompFD, "seccomp-filter")
	if filterFile == nil {
		return errors.New("fd 3 is not available")
	}
	gotFilter, readErr := io.ReadAll(filterFile)
	closeErr := filterFile.Close()
	if readErr != nil {
		return fmt.Errorf("read fd 3: %w", readErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close fd 3: %w", closeErr)
	}
	if !bytes.Equal(gotFilter, wantFilter) {
		return fmt.Errorf("fd 3 filter bytes mismatch: got %d bytes sha %x, want %d bytes sha %x",
			len(gotFilter), sha256Hex(gotFilter), len(wantFilter), sha256Hex(wantFilter))
	}

	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return fmt.Errorf("read /proc/self/fd: %w", err)
	}
	var extras []string
	for _, ent := range entries {
		n, err := strconv.Atoi(ent.Name())
		if err != nil || n <= SeccompFD {
			continue
		}
		target, err := os.Readlink("/proc/self/fd/" + ent.Name())
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("readlink extra fd %s: %w", ent.Name(), err)
		}
		// The directory descriptor used by os.ReadDir is the only allowed
		// non-inherited entry; it points at /proc/self/fd itself.
		if target == "/proc/self/fd" {
			continue
		}
		extras = append(extras, ent.Name()+"->"+target)
	}
	if len(extras) > 0 {
		return fmt.Errorf("unexpected inherited/extra fds: %v", extras)
	}
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum)
}

func newHelperHook(t *testing.T, args ...string) func(context.Context, Invocation) (*exec.Cmd, error) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable() error = %v", err)
	}
	helperArgs := make([]string, 0, len(args)+1)
	helperArgs = append(helperArgs, runnerHelperMarker)
	helperArgs = append(helperArgs, args...)
	return func(_ context.Context, inv Invocation) (*exec.Cmd, error) {
		if inv.Binary != BwrapPath {
			return nil, fmt.Errorf("hook received unvalidated binary %q", inv.Binary)
		}
		cmd := exec.Command(exe, helperArgs...)
		// Deliberately attempt to override fields the runner must enforce.
		cmd.Dir = "/tmp"
		cmd.Env = []string{"UNEXPECTED=1"}
		cmd.ExtraFiles = []*os.File{os.Stderr}
		cmd.WaitDelay = time.Second
		return cmd, nil
	}
}

func validRunnerInvocation(t *testing.T, network bool) Invocation {
	t.Helper()
	args, err := SandboxArgs(testWorkDir, testOutDir, network)
	if err != nil {
		t.Fatalf("SandboxArgs() error = %v", err)
	}
	return Invocation{
		Binary:         BwrapPath,
		Args:           args,
		Env:            BuildEnv(),
		Dir:            "/",
		Backend:        BackendBwrap,
		NetworkEnabled: network,
		SeccompFD:      SeccompFD,
	}
}

func cloneInvocation(inv Invocation) Invocation {
	inv.Args = append([]string(nil), inv.Args...)
	inv.Env = append([]string(nil), inv.Env...)
	return inv
}

func removeFlagAndValue(args []string, flag string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] == flag {
			i++
			continue
		}
		out = append(out, args[i])
	}
	return out
}

func TestBwrapRunnerInvocationValidation(t *testing.T) {
	baseNoNet := validRunnerInvocation(t, false)
	baseNet := validRunnerInvocation(t, true)

	tests := []struct {
		name   string
		mutate func() Invocation
	}{
		{
			name: "wrong binary",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.Binary = "/bin/true"
				return inv
			},
		},
		{
			name: "wrong seccomp fd 2",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.SeccompFD = 2
				return inv
			},
		},
		{
			name: "wrong seccomp fd 4",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.SeccompFD = 4
				return inv
			},
		},
		{
			name: "wrong dir",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.Dir = "/work"
				return inv
			},
		},
		{
			name: "nil env",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.Env = nil
				return inv
			},
		},
		{
			name: "empty env",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.Env = []string{}
				return inv
			},
		},
		{
			name: "env missing entry",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.Env = inv.Env[:len(inv.Env)-1]
				return inv
			},
		},
		{
			name: "env reordered",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.Env[0], inv.Env[1] = inv.Env[1], inv.Env[0]
				return inv
			},
		},
		{
			name: "env modified",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.Env[0] = "HOME=/root"
				return inv
			},
		},
		{
			name: "env extra",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.Env = append(inv.Env, "EXTRA=1")
				return inv
			},
		},
		{
			name: "nil args",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.Args = nil
				return inv
			},
		},
		{
			name: "empty arg string",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.Args = append(inv.Args, "")
				return inv
			},
		},
		{
			name: "arg with NUL",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.Args = append(inv.Args, "bad\x00arg")
				return inv
			},
		},
		{
			name: "missing seccomp pair",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.Args = removeFlagAndValue(inv.Args, "--seccomp")
				return inv
			},
		},
		{
			name: "duplicate seccomp pair",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.Args = append(inv.Args, "--seccomp", "3")
				return inv
			},
		},
		{
			name: "seccomp without value",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.Args = removeFlagAndValue(inv.Args, "--seccomp")
				inv.Args = append(inv.Args, "--seccomp")
				return inv
			},
		},
		{
			name: "seccomp wrong value",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.Args = removeFlagAndValue(inv.Args, "--seccomp")
				inv.Args = append(inv.Args, "--seccomp", "4")
				return inv
			},
		},
		{
			name: "network disabled missing unshare-net",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.Args = removeFlagAndValue(inv.Args, "--unshare-net")
				return inv
			},
		},
		{
			name: "network disabled duplicate unshare-net",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.Args = append(inv.Args, "--unshare-net")
				return inv
			},
		},
		{
			name: "network enabled with unshare-net",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNet)
				inv.Args = append(inv.Args, "--unshare-net")
				return inv
			},
		},
		{
			name: "network flag mismatch true but args no-net",
			mutate: func() Invocation {
				inv := cloneInvocation(baseNoNet)
				inv.NetworkEnabled = true
				return inv
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hookCalled := false
			r := NewBwrapRunner()
			r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
				hookCalled = true
				return nil, errors.New("hook must not run for invalid invocation")
			}
			inv := tc.mutate()
			res, err := r.RunInvocation(context.Background(), inv)
			if err == nil {
				t.Fatalf("RunInvocation() succeeded for %s", tc.name)
			}
			if hookCalled {
				t.Errorf("command hook was called for invalid invocation")
			}
			if res != (BuildResult{}) {
				t.Errorf("result = %+v, want zero BuildResult", res)
			}
			var be *Error
			if !errors.As(err, &be) {
				t.Fatalf("error %T is not *Error: %v", err, err)
			}
			if !errors.Is(err, ErrInvalidRequest) {
				t.Errorf("error does not wrap ErrInvalidRequest: %v", err)
			}
			if be.Code != "policy.refused" {
				t.Errorf("Code = %q, want policy.refused", be.Code)
			}
			if be.ExitCode() != 5 {
				t.Errorf("ExitCode() = %d, want 5", be.ExitCode())
			}
		})
	}

	t.Run("nil context", func(t *testing.T) {
		hookCalled := false
		r := NewBwrapRunner()
		r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
			hookCalled = true
			return nil, errors.New("hook must not run")
		}
		res, err := r.RunInvocation(nil, baseNoNet)
		if err == nil {
			t.Fatal("RunInvocation(nil ctx) succeeded")
		}
		if hookCalled {
			t.Error("command hook called for nil context")
		}
		if res != (BuildResult{}) {
			t.Errorf("result = %+v, want zero", res)
		}
		var be *Error
		if !errors.As(err, &be) || !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("error = %v, want typed ErrInvalidRequest", err)
		}
	})
}

func TestBwrapRunnerFd3ProbeEnvDirAndCleanup(t *testing.T) {
	resultPath := filepath.Join(t.TempDir(), "probe-result")
	r := NewBwrapRunner()
	var mu sync.Mutex
	var tempNames []string
	var tempModes []fs.FileMode
	r.createTempFile = func() (*os.File, error) {
		f, err := createPrivateSeccompFilterFile()
		if err != nil {
			return nil, err
		}
		info, statErr := f.Stat()
		if statErr != nil {
			_ = f.Close()
			return nil, statErr
		}
		mu.Lock()
		tempNames = append(tempNames, f.Name())
		tempModes = append(tempModes, info.Mode())
		mu.Unlock()
		return f, nil
	}
	r.commandHook = newHelperHook(t, "probe", resultPath, runtime.GOARCH)

	res, err := r.RunInvocation(context.Background(), validRunnerInvocation(t, false))
	if err != nil {
		body, _ := os.ReadFile(resultPath)
		t.Fatalf("RunInvocation() error = %v (probe result %q)", err, string(body))
	}
	if res.ExitCode != 0 || res.TimedOut || res.Duration <= 0 {
		t.Fatalf("result = %+v, want ExitCode 0, not TimedOut, positive Duration", res)
	}
	body, err := os.ReadFile(resultPath)
	if err != nil {
		t.Fatalf("read probe result: %v", err)
	}
	if string(body) != "ok" {
		t.Fatalf("probe result = %q, want ok", string(body))
	}

	mu.Lock()
	names := append([]string(nil), tempNames...)
	modes := append([]fs.FileMode(nil), tempModes...)
	mu.Unlock()
	if len(names) == 0 {
		t.Fatal("runner did not create a seccomp temp file")
	}
	for i, name := range names {
		perm := modes[i].Perm()
		if !modes[i].IsRegular() {
			t.Errorf("temp filter %q is not a regular file (mode %v)", name, modes[i])
		}
		if perm&0o077 != 0 {
			t.Errorf("temp filter %q mode = %o, want no group/other bits", name, perm)
		}
		if perm&0o600 != 0o600 {
			t.Errorf("temp filter %q mode = %o, want owner rw (0600)", name, perm)
		}
		if _, err := os.Stat(name); !os.IsNotExist(err) {
			t.Errorf("temp filter %q still present after Wait (stat err=%v)", name, err)
		}
	}
}

func TestBwrapRunnerArchOverrideWritesSelectedFilter(t *testing.T) {
	resultPath := filepath.Join(t.TempDir(), "probe-result")
	r := NewBwrapRunner()
	r.archOverride = "arm64"
	r.commandHook = newHelperHook(t, "probe", resultPath, "arm64")
	res, err := r.RunInvocation(context.Background(), validRunnerInvocation(t, false))
	if err != nil {
		body, _ := os.ReadFile(resultPath)
		t.Fatalf("RunInvocation() archOverride error = %v (probe result %q)", err, string(body))
	}
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v, want ExitCode 0", res)
	}
	body, _ := os.ReadFile(resultPath)
	if string(body) != "ok" {
		t.Fatalf("probe result = %q, want ok", string(body))
	}
}

func TestBwrapRunnerUnsupportedArchFailsClosed(t *testing.T) {
	hookCalled := false
	tempCalled := false
	r := NewBwrapRunner()
	r.archOverride = "riscv64"
	r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
		hookCalled = true
		return nil, errors.New("must not run")
	}
	r.createTempFile = func() (*os.File, error) {
		tempCalled = true
		return nil, errors.New("must not create temp file")
	}
	res, err := r.RunInvocation(context.Background(), validRunnerInvocation(t, false))
	if err == nil {
		t.Fatal("RunInvocation() succeeded for unsupported arch")
	}
	if hookCalled || tempCalled {
		t.Errorf("setup ran before fail-closed arch check: hook=%v temp=%v", hookCalled, tempCalled)
	}
	if res != (BuildResult{}) {
		t.Errorf("result = %+v, want zero", res)
	}
	var be *Error
	if !errors.As(err, &be) {
		t.Fatalf("error %T is not *Error: %v", err, err)
	}
	if !errors.Is(err, ErrSandboxUnavailable) {
		t.Errorf("error does not wrap ErrSandboxUnavailable: %v", err)
	}
	if be.Code != "sandbox.unavailable" || be.Diagnostic != "build.seccomp_unsupported_arch" || be.ExitCode() != 3 {
		t.Errorf("error = code %q diag %q exit %d, want sandbox.unavailable/build.seccomp_unsupported_arch/3",
			be.Code, be.Diagnostic, be.ExitCode())
	}
}

func TestBwrapRunnerSetupAndStartFailuresUnavailable(t *testing.T) {
	t.Run("temp file creation failure", func(t *testing.T) {
		hookCalled := false
		r := NewBwrapRunner()
		r.createTempFile = func() (*os.File, error) {
			return nil, errors.New("injected temp failure")
		}
		r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
			hookCalled = true
			return nil, errors.New("must not run")
		}
		res, err := r.RunInvocation(context.Background(), validRunnerInvocation(t, false))
		if err == nil || hookCalled {
			t.Fatalf("err=%v hookCalled=%v, want unavailable error before hook", err, hookCalled)
		}
		assertSandboxUnavailable(t, err, res, "build.sandbox_unavailable")
	})

	t.Run("command hook failure", func(t *testing.T) {
		r := NewBwrapRunner()
		r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
			return nil, errors.New("injected hook failure")
		}
		res, err := r.RunInvocation(context.Background(), validRunnerInvocation(t, false))
		if err == nil {
			t.Fatal("RunInvocation() succeeded despite hook failure")
		}
		assertSandboxUnavailable(t, err, res, "build.sandbox_unavailable")
	})

	t.Run("start failure", func(t *testing.T) {
		var tempName string
		r := NewBwrapRunner()
		r.createTempFile = func() (*os.File, error) {
			f, err := createPrivateSeccompFilterFile()
			if err == nil {
				tempName = f.Name()
			}
			return f, err
		}
		missing := filepath.Join(t.TempDir(), "does-not-exist")
		r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
			return exec.Command(missing), nil
		}
		res, err := r.RunInvocation(context.Background(), validRunnerInvocation(t, false))
		if err == nil {
			t.Fatal("RunInvocation() succeeded despite start failure")
		}
		assertSandboxUnavailable(t, err, res, "build.sandbox_unavailable")
		if tempName == "" {
			t.Fatal("temp file was not created before start")
		}
		if _, statErr := os.Stat(tempName); !os.IsNotExist(statErr) {
			t.Errorf("temp file %q not removed after start failure (err=%v)", tempName, statErr)
		}
	})
}

func assertSandboxUnavailable(t *testing.T, err error, res BuildResult, diag string) {
	t.Helper()
	if res != (BuildResult{}) {
		t.Errorf("result = %+v, want zero", res)
	}
	var be *Error
	if !errors.As(err, &be) {
		t.Fatalf("error %T is not *Error: %v", err, err)
	}
	if !errors.Is(err, ErrSandboxUnavailable) {
		t.Errorf("error does not wrap ErrSandboxUnavailable: %v", err)
	}
	if be.Code != "sandbox.unavailable" || be.Diagnostic != diag || be.ExitCode() != 3 {
		t.Errorf("error = code %q diag %q exit %d, want sandbox.unavailable/%s/3",
			be.Code, be.Diagnostic, be.ExitCode(), diag)
	}
}

func TestBwrapRunnerNonzeroExitMapping(t *testing.T) {
	r := NewBwrapRunner()
	r.commandHook = newHelperHook(t, "exit", "7")
	res, err := r.RunInvocation(context.Background(), validRunnerInvocation(t, false))
	if err == nil {
		t.Fatal("RunInvocation() succeeded for exit 7")
	}
	if res.ExitCode != 7 || res.TimedOut || res.Duration <= 0 {
		t.Errorf("result = %+v, want ExitCode 7, not TimedOut, positive Duration", res)
	}
	var be *Error
	if !errors.As(err, &be) {
		t.Fatalf("error %T is not *Error: %v", err, err)
	}
	if !errors.Is(err, ErrBuildFailed) {
		t.Errorf("error does not wrap ErrBuildFailed: %v", err)
	}
	if be.Code != "build.failed" || be.Diagnostic != "build.failed" || be.ExitCode() != 1 {
		t.Errorf("error = code %q diag %q exit %d, want build.failed/build.failed/1",
			be.Code, be.Diagnostic, be.ExitCode())
	}
	if got := be.Details["exit_code"]; got != "7" {
		t.Errorf("Details[exit_code] = %q, want 7", got)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Errorf("error does not preserve child *exec.ExitError: %v", err)
	}
}

func TestBwrapRunnerTimeoutMappingAndProcessGroupKill(t *testing.T) {
	startedPath := filepath.Join(t.TempDir(), "started")
	childPIDPath := filepath.Join(t.TempDir(), "child-pid")
	r := NewBwrapRunner()
	r.commandHook = newHelperHook(t, "spawn-sleep", startedPath, childPIDPath)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	res, err := r.RunInvocation(ctx, validRunnerInvocation(t, false))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("RunInvocation() succeeded on timeout")
	}
	if elapsed > 4*time.Second {
		t.Errorf("timeout cancellation took %v, want prompt SIGKILL", elapsed)
	}
	if _, statErr := os.Stat(startedPath); statErr != nil {
		t.Errorf("helper did not start before timeout: %v", statErr)
	}
	if !res.TimedOut || res.Duration <= 0 || res.ExitCode == 0 {
		t.Errorf("result = %+v, want TimedOut true, positive Duration, nonzero/signal ExitCode", res)
	}
	var be *Error
	if !errors.As(err, &be) {
		t.Fatalf("error %T is not *Error: %v", err, err)
	}
	if !errors.Is(err, ErrBuildFailed) {
		t.Errorf("error does not wrap ErrBuildFailed: %v", err)
	}
	if be.Code != "build.failed" || be.Diagnostic != "build.timeout" || be.ExitCode() != 1 {
		t.Errorf("error = code %q diag %q exit %d, want build.failed/build.timeout/1",
			be.Code, be.Diagnostic, be.ExitCode())
	}
	if got := be.Details["reason"]; got != "timeout" {
		t.Errorf("Details[reason] = %q, want timeout", got)
	}
	assertChildTerminated(t, childPIDPath)
}

func TestBwrapRunnerCancellationMappingAndProcessGroupKill(t *testing.T) {
	startedPath := filepath.Join(t.TempDir(), "started")
	childPIDPath := filepath.Join(t.TempDir(), "child-pid")
	r := NewBwrapRunner()
	r.commandHook = newHelperHook(t, "spawn-sleep", startedPath, childPIDPath)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type outcome struct {
		res BuildResult
		err error
	}
	inv := validRunnerInvocation(t, false)
	done := make(chan outcome, 1)
	go func() {
		res, err := r.RunInvocation(ctx, inv)
		done <- outcome{res: res, err: err}
	}()
	waitForFile(t, startedPath, 5*time.Second)
	cancel()

	var out outcome
	select {
	case out = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunInvocation did not return after cancellation")
	}
	if out.err == nil {
		t.Fatal("RunInvocation() succeeded after cancellation")
	}
	if out.res.TimedOut || out.res.Duration <= 0 || out.res.ExitCode == 0 {
		t.Errorf("result = %+v, want not TimedOut, positive Duration, nonzero/signal ExitCode", out.res)
	}
	var be *Error
	if !errors.As(out.err, &be) {
		t.Fatalf("error %T is not *Error: %v", out.err, out.err)
	}
	if !errors.Is(out.err, ErrCanceled) {
		t.Errorf("error does not wrap ErrCanceled: %v", out.err)
	}
	if be.Code != "cancelled" || be.Diagnostic != "cancelled" || be.ExitCode() != 5 {
		t.Errorf("error = code %q diag %q exit %d, want cancelled/cancelled/5",
			be.Code, be.Diagnostic, be.ExitCode())
	}
	assertChildTerminated(t, childPIDPath)
}

func TestBwrapRunnerPrestartCancellation(t *testing.T) {
	hookCalled := false
	r := NewBwrapRunner()
	r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
		hookCalled = true
		return nil, errors.New("must not run")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := r.RunInvocation(ctx, validRunnerInvocation(t, false))
	if err == nil {
		t.Fatal("RunInvocation() succeeded with already-canceled context")
	}
	if hookCalled {
		t.Error("command hook ran for already-canceled context")
	}
	if res != (BuildResult{}) {
		t.Errorf("result = %+v, want zero", res)
	}
	var be *Error
	if !errors.As(err, &be) || !errors.Is(err, ErrCanceled) || be.Code != "cancelled" || be.ExitCode() != 5 {
		t.Fatalf("error = %v, want typed cancelled exit 5", err)
	}
}

func TestDeriveBuildContextTimeoutBounds(t *testing.T) {
	if DefaultBuildTimeout != 30*time.Minute {
		t.Fatalf("DefaultBuildTimeout = %v, want 30m", DefaultBuildTimeout)
	}
	t.Run("no caller deadline gets default", func(t *testing.T) {
		before := time.Now()
		ctx, cancel := deriveBuildContext(context.Background())
		defer cancel()
		dl, ok := ctx.Deadline()
		if !ok {
			t.Fatal("derived context has no deadline")
		}
		if dl.Before(before.Add(DefaultBuildTimeout-time.Second)) || dl.After(time.Now().Add(DefaultBuildTimeout)) {
			t.Errorf("derived deadline %v not around now+%v", dl, DefaultBuildTimeout)
		}
	})
	t.Run("earlier caller deadline preserved", func(t *testing.T) {
		parent, cancelParent := context.WithTimeout(context.Background(), time.Minute)
		defer cancelParent()
		parentDL, _ := parent.Deadline()
		ctx, cancel := deriveBuildContext(parent)
		defer cancel()
		dl, ok := ctx.Deadline()
		if !ok || !dl.Equal(parentDL) {
			t.Errorf("derived deadline = %v (ok=%v), want caller deadline %v", dl, ok, parentDL)
		}
	})
	t.Run("later caller deadline capped by default", func(t *testing.T) {
		parent, cancelParent := context.WithTimeout(context.Background(), time.Hour)
		defer cancelParent()
		ctx, cancel := deriveBuildContext(parent)
		defer cancel()
		dl, ok := ctx.Deadline()
		if !ok {
			t.Fatal("derived context has no deadline")
		}
		if latest := time.Now().Add(DefaultBuildTimeout); dl.After(latest) {
			t.Errorf("derived deadline %v later than default cap %v", dl, latest)
		}
	})
}

func waitForFile(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", path)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func assertChildTerminated(t *testing.T, pidPath string) {
	t.Helper()
	data, err := os.ReadFile(pidPath)
	if err != nil {
		t.Fatalf("read child pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid child pid %q: %v", string(data), err)
	}
	defer func() {
		if !processTerminated(pid) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if processTerminated(pid) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("child process %d survived process-group SIGKILL", pid)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func processTerminated(pid int) bool {
	statPath := fmt.Sprintf("/proc/%d/stat", pid)
	data, err := os.ReadFile(statPath)
	if err != nil {
		if os.IsNotExist(err) || errors.Is(err, syscall.ESRCH) {
			return true
		}
		return false
	}
	// /proc/<pid>/stat: pid (comm) state ...; comm may contain spaces, so find
	// the final ')'.
	idx := strings.LastIndexByte(string(data), ')')
	if idx < 0 || idx+2 >= len(data) {
		return false
	}
	fields := strings.Fields(string(data[idx+1:]))
	if len(fields) == 0 {
		return false
	}
	return fields[0] == "Z" || fields[0] == "X"
}
