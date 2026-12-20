package elevation

import (
	"context"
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
)

// Compile-time checks only: tests never call ExecRunner.Run or exec.LookPath,
// and they never execute a real sudo/doas/pkexec/helper process.
var _ Runner = ExecRunner{}
var _ Runner = RunnerFunc(nil)

type recordedCommand struct {
	path   string
	args   []string
	env    []string
	dir    string
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
}

func cloneCommand(cmd Command) recordedCommand {
	return recordedCommand{
		path:   cmd.Path,
		args:   append([]string(nil), cmd.Args...),
		env:    append([]string(nil), cmd.Env...),
		dir:    cmd.Dir,
		stdin:  cmd.Stdin,
		stdout: cmd.Stdout,
		stderr: cmd.Stderr,
	}
}

// fakeRunner is the only runner used by these tests. It records the complete
// sanitized Command and returns scripted results; it never starts a process.
type fakeRunner struct {
	mu     sync.Mutex
	calls  []recordedCommand
	result Result
	err    error
	hook   func(context.Context, Command) (Result, error)
}

func (f *fakeRunner) Run(ctx context.Context, cmd Command) (Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, cloneCommand(cmd))
	hook := f.hook
	result := f.result
	err := f.err
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, cmd)
	}
	return result, err
}

func (f *fakeRunner) recordedCalls() []recordedCommand {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]recordedCommand, len(f.calls))
	copy(out, f.calls)
	return out
}

func (f *fakeRunner) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// fakeLookPath is the only LookPath implementation used by tests. It records
// every requested path so tests can prove only fixed absolute paths are ever
// queried and that an injected PATH value is never consulted.
type fakeLookPath struct {
	mu    sync.Mutex
	calls []string
	hook  func(string) (string, error)
}

func (f *fakeLookPath) LookPath(file string) (string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, file)
	hook := f.hook
	f.mu.Unlock()
	if hook != nil {
		return hook(file)
	}
	return file, nil
}

func (f *fakeLookPath) recordedCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.calls))
	copy(out, f.calls)
	return out
}

func testStreams(t *testing.T) Streams {
	t.Helper()
	dir := t.TempDir()
	open := func(name string) *os.File {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatalf("open test stream %s: %v", name, err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	return Streams{
		Stdin:  open("stdin"),
		Stderr: open("stderr"),
	}
}

type testEnv struct {
	client  *Client
	look    *fakeLookPath
	runner  *fakeRunner
	streams Streams
}

func newTestEnv(t *testing.T, kind ElevatorKind) *testEnv {
	t.Helper()
	streams := testStreams(t)
	look := &fakeLookPath{}
	runner := &fakeRunner{}
	client := &Client{
		Elevator: kind,
		LookPath: look.LookPath,
		Runner:   runner,
		Euid:     func() int { return 1000 },
		IsTTY:    func(fd uintptr) bool { return true },
	}
	return &testEnv{client: client, look: look, runner: runner, streams: streams}
}

func requireTypedError(t *testing.T, err error, wantSentinel error, wantCode string, wantExit int, wantProcessExit int) *Error {
	t.Helper()
	if err == nil {
		t.Fatal("error = nil, want non-nil")
	}
	if !errors.Is(err, wantSentinel) {
		t.Fatalf("errors.Is(err, %v) = false for %v", wantSentinel, err)
	}
	var got *Error
	if !errors.As(err, &got) {
		t.Fatalf("errors.As(err, *Error) = false for %v", err)
	}
	if got.Code != wantCode {
		t.Fatalf("Code = %q, want %q", got.Code, wantCode)
	}
	if got.Exit != wantExit {
		t.Fatalf("Exit = %d, want %d", got.Exit, wantExit)
	}
	if got.ProcessExit != wantProcessExit {
		t.Fatalf("ProcessExit = %d, want %d", got.ProcessExit, wantProcessExit)
	}
	if got.Error() == "" {
		t.Fatal("Error() = empty string")
	}
	return got
}

func TestFixedCommandConstruction(t *testing.T) {
	tests := []struct {
		name       string
		elevator   ElevatorKind
		wantPath   string
		wantPrefix []string
		action     Action
		operands   []string
		wantHelper []string
	}{
		{
			name:       "sudo install",
			elevator:   ElevatorSudo,
			wantPath:   SudoPath,
			wantPrefix: []string{"--", HelperPath},
			action:     ActionInstall,
			operands:   []string{"bash", "extra/foo>=1.2-3:4~5"},
			wantHelper: []string{"install", "bash", "extra/foo>=1.2-3:4~5"},
		},
		{
			name:       "doas remove",
			elevator:   ElevatorDoas,
			wantPath:   DoasPath,
			wantPrefix: []string{HelperPath},
			action:     ActionRemove,
			operands:   []string{"bash", "zsh"},
			wantHelper: []string{"remove", "bash", "zsh"},
		},
		{
			name:       "pkexec full-upgrade",
			elevator:   ElevatorPkexec,
			wantPath:   PkexecPath,
			wantPrefix: []string{"--disable-internal-agent", HelperPath},
			action:     ActionFullUpgrade,
			wantHelper: []string{"full-upgrade"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t, tc.elevator)
			req, err := NewRequest(tc.action, tc.operands...)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			res, err := env.client.Run(context.Background(), req, env.streams)
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if res.ExitCode != 0 {
				t.Fatalf("Result.ExitCode = %d, want 0", res.ExitCode)
			}

			if got := env.look.recordedCalls(); !reflect.DeepEqual(got, []string{HelperPath, tc.wantPath}) {
				t.Fatalf("LookPath calls = %#v, want fixed [%q %q]", got, HelperPath, tc.wantPath)
			}
			calls := env.runner.recordedCalls()
			if len(calls) != 1 {
				t.Fatalf("runner calls = %d, want 1", len(calls))
			}
			cmd := calls[0]
			if cmd.path != tc.wantPath {
				t.Errorf("child path = %q, want %q", cmd.path, tc.wantPath)
			}
			wantArgs := append(append([]string{}, tc.wantPrefix...), tc.wantHelper...)
			if !reflect.DeepEqual(cmd.args, wantArgs) {
				t.Errorf("child args = %#v, want %#v", cmd.args, wantArgs)
			}
			if cmd.dir != "/" {
				t.Errorf("child dir = %q, want fixed %q", cmd.dir, "/")
			}
			if !reflect.DeepEqual(cmd.env, FixedEnvironment()) {
				t.Errorf("child env = %#v, want %#v", cmd.env, FixedEnvironment())
			}
			// Stdio mapping: stdin inherited TTY; stdout and stderr both map
			// to pscku stderr, never pscku stdout.
			if got, ok := cmd.stdin.(*os.File); !ok || got != env.streams.Stdin {
				t.Errorf("child stdin = %#v, want pscku stdin file", cmd.stdin)
			}
			if got, ok := cmd.stdout.(*os.File); !ok || got != env.streams.Stderr {
				t.Errorf("child stdout = %#v, want pscku stderr file", cmd.stdout)
			}
			if got, ok := cmd.stderr.(*os.File); !ok || got != env.streams.Stderr {
				t.Errorf("child stderr = %#v, want pscku stderr file", cmd.stderr)
			}
			assertNoForbiddenArgOrPath(t, cmd.path, cmd.args)
		})
	}
}

func assertNoForbiddenArgOrPath(t *testing.T, path string, args []string) {
	t.Helper()
	if path == "" || !strings.HasPrefix(path, "/usr/bin/") {
		t.Errorf("child path is not a fixed absolute system elevator: %q", path)
	}
	for _, forbidden := range []string{
		"pacman", "/bin/sh", "/bin/bash", "sh", "-c", "-S", "-A", "-E", "-i", "-s",
		"--noconfirm", "-U", "--overwrite", "--config", "--root", "--dbpath",
		"--hookdir", "--gpgdir", "--cachedir", "--logfile", "--keep-cwd",
		"--askpass", "zenity", "kdialog",
	} {
		if path == forbidden {
			t.Errorf("child path uses forbidden executable/token %q", forbidden)
		}
		for _, arg := range args {
			if arg == forbidden {
				t.Errorf("child args contain forbidden token %q: %#v", forbidden, args)
			}
		}
	}
	if len(args) == 0 {
		t.Fatal("child args are empty")
	}
}

func TestRequestGrammarAcceptsDocumentedForms(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantArgs []string
	}{
		{name: "install simple", args: []string{"install", "bash"}, wantArgs: []string{"install", "bash"}},
		{name: "install mixed case name", args: []string{"install", "Foo@1"}, wantArgs: []string{"install", "Foo@1"}},
		{name: "install punctuation", args: []string{"install", "foo_bar+2"}, wantArgs: []string{"install", "foo_bar+2"}},
		{name: "install repo qualifier", args: []string{"install", "extra/foo"}, wantArgs: []string{"install", "extra/foo"}},
		{name: "install version ge", args: []string{"install", "foo>=1.2"}, wantArgs: []string{"install", "foo>=1.2"}},
		{name: "install version le", args: []string{"install", "foo<=2.0"}, wantArgs: []string{"install", "foo<=2.0"}},
		{name: "install version eq", args: []string{"install", "foo=1"}, wantArgs: []string{"install", "foo=1"}},
		{name: "install version gt", args: []string{"install", "foo>1"}, wantArgs: []string{"install", "foo>1"}},
		{name: "install version lt", args: []string{"install", "foo<2"}, wantArgs: []string{"install", "foo<2"}},
		{name: "install repo and version", args: []string{"install", "repo-1_2/foo>=1:2.3-4~5+6@7"}, wantArgs: []string{"install", "repo-1_2/foo>=1:2.3-4~5+6@7"}},
		{name: "remove exact names", args: []string{"remove", "bash", "zsh"}, wantArgs: []string{"remove", "bash", "zsh"}},
		{name: "full upgrade", args: []string{"full-upgrade"}, wantArgs: []string{"full-upgrade"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := ParseArgs(tc.args)
			if err != nil {
				t.Fatalf("ParseArgs(%#v): %v", tc.args, err)
			}
			if !reflect.DeepEqual(req.Args(), tc.wantArgs) {
				t.Fatalf("Args = %#v, want %#v", req.Args(), tc.wantArgs)
			}
			if err := req.Validate(); err != nil {
				t.Fatalf("Validate: %v", err)
			}
		})
	}
}

func TestRequestGrammarRejectsInvalidForms(t *testing.T) {
	many := make([]string, 257)
	for i := range many {
		many[i] = fmt.Sprintf("pkg%d", i)
	}
	manyUniqueButHuge := make([]string, 160)
	for i := range manyUniqueButHuge {
		// Each target is valid install grammar but ~509 bytes; 160 of them
		// exceed the 64 KiB total operand budget.
		name := fmt.Sprintf("p%03d%s", i, strings.Repeat("a", 245))
		manyUniqueButHuge[i] = name + ">=" + strings.Repeat("1", 255)
	}

	tests := []struct {
		name string
		args []string
	}{
		{name: "no action", args: nil},
		{name: "empty action", args: []string{""}},
		{name: "unknown action upgrade", args: []string{"upgrade"}},
		{name: "unknown action pacman", args: []string{"pacman", "-S", "bash"}},
		{name: "action with inline flag", args: []string{"install --noconfirm", "bash"}},
		{name: "install no operands", args: []string{"install"}},
		{name: "install too many operands", args: append([]string{"install"}, many...)},
		{name: "install total bytes exceeded", args: append([]string{"install"}, manyUniqueButHuge...)},
		{name: "install duplicate", args: []string{"install", "bash", "bash"}},
		{name: "install empty operand", args: []string{"install", ""}},
		{name: "install bare dash", args: []string{"install", "-"}},
		{name: "install noconfirm flag", args: []string{"install", "--noconfirm"}},
		{name: "install short flag", args: []string{"install", "-S"}},
		{name: "install root override", args: []string{"install", "--root"}},
		{name: "install absolute path", args: []string{"install", "/etc/passwd"}},
		{name: "install relative path", args: []string{"install", "./foo"}},
		{name: "install parent path", args: []string{"install", "../foo"}},
		{name: "install embedded dotdot", args: []string{"install", "foo/../bar"}},
		{name: "install url", args: []string{"install", "https://example.invalid/x"}},
		{name: "install file url", args: []string{"install", "file:///tmp/x"}},
		{name: "install shell metachar", args: []string{"install", "foo;rm"}},
		{name: "install shell substitution", args: []string{"install", "foo$(id)"}},
		{name: "install whitespace", args: []string{"install", "foo bar"}},
		{name: "install newline", args: []string{"install", "foo\nbar"}},
		{name: "install control", args: []string{"install", "foo\x00bar"}},
		{name: "install extra slash", args: []string{"install", "foo/bar/baz"}},
		{name: "install leading slash name", args: []string{"install", "/foo"}},
		{name: "install trailing slash", args: []string{"install", "foo/"}},
		{name: "install empty repo", args: []string{"install", "/foo"}},
		{name: "install local repo", args: []string{"install", "local/foo"}},
		{name: "install local repo upper", args: []string{"install", "LOCAL/foo"}},
		{name: "install operator only version empty", args: []string{"install", "foo>="}},
		{name: "install invalid version", args: []string{"install", "foo>=a=b"}},
		{name: "install double operator", args: []string{"install", "foo<>1"}},
		{name: "install leading dot", args: []string{"install", ".foo"}},
		{name: "install leading dash", args: []string{"install", "-foo"}},
		{name: "install unicode", args: []string{"install", "fümlaut"}},
		{name: "install oversize name", args: []string{"install", strings.Repeat("a", 256)}},
		{name: "install bad repo char", args: []string{"install", "re$po/foo"}},
		{name: "remove no operands", args: []string{"remove"}},
		{name: "remove repo qualifier", args: []string{"remove", "extra/foo"}},
		{name: "remove version constraint", args: []string{"remove", "foo>=1"}},
		{name: "remove duplicate", args: []string{"remove", "foo", "foo"}},
		{name: "remove too many operands", args: append([]string{"remove"}, many...)},
		{name: "remove path", args: []string{"remove", "../foo"}},
		{name: "remove flag", args: []string{"remove", "--recursive"}},
		{name: "full-upgrade with operand", args: []string{"full-upgrade", "bash"}},
		{name: "full-upgrade with flag", args: []string{"full-upgrade", "--noconfirm"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := ParseArgs(tc.args)
			if err == nil {
				t.Fatalf("ParseArgs(%#v) = %#v, want error", tc.args, req)
			}
			got := requireTypedError(t, err, ErrRejected, CodeHelperRejected, CanonicalExitRefused, 0)
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("errors.Is(err, ErrInvalidRequest) = false for %v", err)
			}
			if got.Op != "validate" {
				t.Fatalf("Op = %q, want validate", got.Op)
			}
			// Untrusted/invalid operand text must not be echoed in the error.
			for _, arg := range tc.args {
				if len(arg) > 3 && strings.Contains(err.Error(), arg) {
					t.Errorf("error %q echoes untrusted operand %q", err.Error(), arg)
				}
			}
		})
	}
}

func TestRequestCopiesAndRevalidates(t *testing.T) {
	ops := []string{"bash"}
	req, err := NewRequest(ActionInstall, ops...)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	ops[0] = "--noconfirm"
	if !reflect.DeepEqual(req.Operands, []string{"bash"}) {
		t.Fatalf("request operands = %#v, want independent copy", req.Operands)
	}
	args := req.Args()
	args[1] = "zsh"
	if !reflect.DeepEqual(req.Operands, []string{"bash"}) {
		t.Fatalf("Args mutated request operands: %#v", req.Operands)
	}

	env := newTestEnv(t, ElevatorSudo)
	// A manually mutated Request bypassing NewRequest must be rejected by Run
	// before any availability check or spawn.
	bad := Request{Action: ActionInstall, Operands: []string{"--noconfirm"}}
	if _, err := env.client.Run(context.Background(), bad, env.streams); !errors.Is(err, ErrRejected) {
		t.Fatalf("Run(bad) error = %v, want ErrRejected", err)
	}
	if got := len(env.look.recordedCalls()); got != 0 {
		t.Errorf("LookPath calls = %d, want 0 for invalid request", got)
	}
	if got := env.runner.callCount(); got != 0 {
		t.Errorf("runner calls = %d, want 0 for invalid request", got)
	}

	// RunArgs also enforces the closed grammar before any spawn.
	if _, err := env.client.RunArgs(context.Background(), []string{"full-upgrade", "extra"}, env.streams); !errors.Is(err, ErrRejected) {
		t.Fatalf("RunArgs(bad) error = %v, want ErrRejected", err)
	}
	if got := env.runner.callCount(); got != 0 {
		t.Errorf("runner calls = %d, want 0 for invalid RunArgs", got)
	}

	// A manually mutated Request that fails Validate is rejected directly.
	mutated := req
	mutated.Operands = []string{"-S"}
	if err := mutated.Validate(); !errors.Is(err, ErrRejected) {
		t.Fatalf("Validate(mutated) = %v, want ErrRejected", err)
	}
}

func TestRunArgsValidMatchesRun(t *testing.T) {
	env := newTestEnv(t, ElevatorPkexec)
	res, err := env.client.RunArgs(context.Background(), []string{"install", "bash"}, env.streams)
	if err != nil {
		t.Fatalf("RunArgs: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("Result.ExitCode = %d, want 0", res.ExitCode)
	}
	calls := env.runner.recordedCalls()
	if len(calls) != 1 {
		t.Fatalf("runner calls = %d, want 1", len(calls))
	}
	want := []string{"--disable-internal-agent", HelperPath, "install", "bash"}
	if !reflect.DeepEqual(calls[0].args, want) {
		t.Fatalf("args = %#v, want %#v", calls[0].args, want)
	}
}

func TestEUIDZeroRefusedBeforeAvailabilityOrSpawn(t *testing.T) {
	env := newTestEnv(t, ElevatorSudo)
	env.client.Euid = func() int { return 0 }
	req, err := NewRequest(ActionInstall, "bash")
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	_, err = env.client.Run(context.Background(), req, env.streams)
	got := requireTypedError(t, err, ErrRoot, CodePolicyRootExecutionDenied, CanonicalExitRefused, 0)
	if got.Reason != reasonRootInvocation {
		t.Errorf("Reason = %q, want %q", got.Reason, reasonRootInvocation)
	}
	if got := len(env.look.recordedCalls()); got != 0 {
		t.Errorf("LookPath calls = %d, want 0", got)
	}
	if got := env.runner.callCount(); got != 0 {
		t.Errorf("runner calls = %d, want 0", got)
	}
}

func TestTTYRequirementsFailClosed(t *testing.T) {
	req, err := NewRequest(ActionInstall, "bash")
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}

	tests := []struct {
		name       string
		makeStream func(*testEnv) (Streams, bool)
		wantReason string
	}{
		{
			name: "stdin not a tty",
			makeStream: func(env *testEnv) (Streams, bool) {
				env.client.IsTTY = func(fd uintptr) bool { return fd != env.streams.Stdin.Fd() }
				return env.streams, false
			},
			wantReason: reasonStdinNotTTY,
		},
		{
			name: "stderr not a tty",
			makeStream: func(env *testEnv) (Streams, bool) {
				env.client.IsTTY = func(fd uintptr) bool { return fd != env.streams.Stderr.Fd() }
				return env.streams, false
			},
			wantReason: reasonStderrNotTTY,
		},
		{
			name: "nil stdin",
			makeStream: func(env *testEnv) (Streams, bool) {
				return Streams{Stdin: nil, Stderr: env.streams.Stderr}, false
			},
			wantReason: reasonStdinNotTTY,
		},
		{
			name: "nil stderr",
			makeStream: func(env *testEnv) (Streams, bool) {
				return Streams{Stdin: env.streams.Stdin, Stderr: nil}, false
			},
			wantReason: reasonStderrNotTTY,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t, ElevatorSudo)
			streams, _ := tc.makeStream(env)
			_, err := env.client.Run(context.Background(), req, streams)
			got := requireTypedError(t, err, ErrUnattended, CodePolicyUnattendedUnsupported, CanonicalExitRefused, 0)
			if got.Reason != tc.wantReason {
				t.Errorf("Reason = %q, want %q", got.Reason, tc.wantReason)
			}
			if got := len(env.look.recordedCalls()); got != 0 {
				t.Errorf("LookPath calls = %d, want 0", got)
			}
			if got := env.runner.callCount(); got != 0 {
				t.Errorf("runner calls = %d, want 0", got)
			}
		})
	}
}

func TestAvailabilityFailuresAreTypedAndDoNotFallback(t *testing.T) {
	req, err := NewRequest(ActionInstall, "bash")
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	const canary = "canary-lookpath-secret-value"

	tests := []struct {
		name       string
		kind       ElevatorKind
		lookHook   func(string) (string, error)
		wantCalls  []string
		wantReason string
	}{
		{
			name: "helper missing",
			kind: ElevatorSudo,
			lookHook: func(file string) (string, error) {
				if file == HelperPath {
					return "", fmt.Errorf("lookpath failed for %s: %s", HelperPath, canary)
				}
				return file, nil
			},
			wantCalls:  []string{HelperPath},
			wantReason: reasonLookPathFailed,
		},
		{
			name: "helper path mismatch",
			kind: ElevatorSudo,
			lookHook: func(file string) (string, error) {
				if file == HelperPath {
					return "/tmp/evil/pscku-helper", nil
				}
				return file, nil
			},
			wantCalls:  []string{HelperPath},
			wantReason: reasonPathMismatch,
		},
		{
			name: "elevator missing",
			kind: ElevatorPkexec,
			lookHook: func(file string) (string, error) {
				if file == PkexecPath {
					return "", fmt.Errorf("missing elevator %s", canary)
				}
				return file, nil
			},
			wantCalls:  []string{HelperPath, PkexecPath},
			wantReason: reasonLookPathFailed,
		},
		{
			name: "elevator path mismatch",
			kind: ElevatorDoas,
			lookHook: func(file string) (string, error) {
				if file == DoasPath {
					return "/tmp/evil/doas", nil
				}
				return file, nil
			},
			wantCalls:  []string{HelperPath, DoasPath},
			wantReason: reasonPathMismatch,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t, tc.kind)
			env.look.hook = tc.lookHook
			_, err := env.client.Run(context.Background(), req, env.streams)
			got := requireTypedError(t, err, ErrUnavailable, CodeElevationUnavailable, CanonicalExitEnvironment, 0)
			if got.Reason != tc.wantReason {
				t.Errorf("Reason = %q, want %q", got.Reason, tc.wantReason)
			}
			if strings.Contains(err.Error(), canary) || strings.Contains(fmt.Sprintf("%+v", err), canary) {
				t.Errorf("error leaked lookpath text/canary: %q", err.Error())
			}
			if calls := env.look.recordedCalls(); !reflect.DeepEqual(calls, tc.wantCalls) {
				t.Errorf("LookPath calls = %#v, want %#v", calls, tc.wantCalls)
			}
			if got := env.runner.callCount(); got != 0 {
				t.Errorf("runner calls = %d, want 0", got)
			}
		})
	}

	t.Run("invalid elevator kind", func(t *testing.T) {
		env := newTestEnv(t, ElevatorKind("su-"+canary))
		_, err := env.client.Run(context.Background(), req, env.streams)
		got := requireTypedError(t, err, ErrUnavailable, CodeElevationUnavailable, CanonicalExitEnvironment, 0)
		if got.Reason != reasonInvalidElevator {
			t.Errorf("Reason = %q, want %q", got.Reason, reasonInvalidElevator)
		}
		if strings.Contains(err.Error(), canary) || strings.Contains(fmt.Sprintf("%+v", err), canary) || got.Elevator != "" {
			t.Errorf("invalid elevator value leaked into error: %#v", got)
		}
		if got := len(env.look.recordedCalls()); got != 0 {
			t.Errorf("LookPath calls = %d, want 0", got)
		}
		if got := env.runner.callCount(); got != 0 {
			t.Errorf("runner calls = %d, want 0", got)
		}
	})

	t.Run("NewClient validates explicit elevator", func(t *testing.T) {
		for _, kind := range []ElevatorKind{ElevatorSudo, ElevatorDoas, ElevatorPkexec} {
			c, err := NewClient(kind)
			if err != nil {
				t.Fatalf("NewClient(%q): %v", kind, err)
			}
			if c.Elevator != kind || c.LookPath == nil || c.Runner == nil || c.Euid == nil || c.IsTTY == nil {
				t.Fatalf("NewClient(%q) = %#v, missing defaults", kind, c)
			}
		}
		if _, err := NewClient(""); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("NewClient(empty) error = %v, want ErrUnavailable", err)
		}
		if _, err := NewClient("su"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("NewClient(su) error = %v, want ErrUnavailable", err)
		}
	})
}

type secretExitError struct {
	code   int
	secret string
}

func (e *secretExitError) Error() string { return "exit with secret " + e.secret }
func (e *secretExitError) ExitCode() int { return e.code }

func TestOutcomeMapping(t *testing.T) {
	req, err := NewRequest(ActionInstall, "bash")
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	const canary = "canary-runner-secret-value"

	tests := []struct {
		name            string
		elevator        ElevatorKind
		result          Result
		runErr          error
		wantErr         bool
		wantSentinel    error
		wantCode        string
		wantExit        int
		wantProcessExit int
		wantRawResult   int
	}{
		{
			name:     "success",
			elevator: ElevatorSudo,
			result:   Result{ExitCode: 0},
		},
		{
			name:            "helper rejected",
			elevator:        ElevatorSudo,
			result:          Result{ExitCode: HelperExitRejected},
			wantErr:         true,
			wantSentinel:    ErrRejected,
			wantCode:        CodeHelperRejected,
			wantExit:        CanonicalExitRefused,
			wantProcessExit: HelperExitRejected,
			wantRawResult:   HelperExitRejected,
		},
		{
			name:            "helper protocol error",
			elevator:        ElevatorSudo,
			result:          Result{ExitCode: HelperExitProtocolError},
			wantErr:         true,
			wantSentinel:    ErrRejected,
			wantCode:        CodeHelperRejected,
			wantExit:        CanonicalExitRefused,
			wantProcessExit: HelperExitProtocolError,
			wantRawResult:   HelperExitProtocolError,
		},
		{
			name:            "helper busy exit",
			elevator:        ElevatorSudo,
			result:          Result{ExitCode: HelperExitBusy},
			wantErr:         true,
			wantSentinel:    ErrBusy,
			wantCode:        CodeEnvironmentLockBusy,
			wantExit:        CanonicalExitEnvironment,
			wantProcessExit: HelperExitBusy,
			wantRawResult:   HelperExitBusy,
		},
		{
			name:            "pkexec dismissed",
			elevator:        ElevatorPkexec,
			result:          Result{ExitCode: ElevatorExitDismissed},
			wantErr:         true,
			wantSentinel:    ErrCanceled,
			wantCode:        CodeCancelled,
			wantExit:        CanonicalExitRefused,
			wantProcessExit: ElevatorExitDismissed,
			wantRawResult:   ElevatorExitDismissed,
		},
		{
			name:            "pkexec denied",
			elevator:        ElevatorPkexec,
			result:          Result{ExitCode: ElevatorExitDenied},
			wantErr:         true,
			wantSentinel:    ErrDenied,
			wantCode:        CodeElevationDenied,
			wantExit:        CanonicalExitRefused,
			wantProcessExit: ElevatorExitDenied,
			wantRawResult:   ElevatorExitDenied,
		},
		{
			name:            "pkexec generic exit",
			elevator:        ElevatorPkexec,
			result:          Result{ExitCode: 1},
			wantErr:         true,
			wantSentinel:    ErrExit,
			wantCode:        CodeTransactionFailed,
			wantExit:        CanonicalExitRuntime,
			wantProcessExit: 1,
			wantRawResult:   1,
		},
		{
			name:            "sudo auth denied exit 1",
			elevator:        ElevatorSudo,
			result:          Result{ExitCode: 1},
			wantErr:         true,
			wantSentinel:    ErrDenied,
			wantCode:        CodeElevationDenied,
			wantExit:        CanonicalExitRefused,
			wantProcessExit: 1,
			wantRawResult:   1,
		},
		{
			name:            "doas auth denied exit 1",
			elevator:        ElevatorDoas,
			result:          Result{ExitCode: 1},
			wantErr:         true,
			wantSentinel:    ErrDenied,
			wantCode:        CodeElevationDenied,
			wantExit:        CanonicalExitRefused,
			wantProcessExit: 1,
			wantRawResult:   1,
		},
		{
			name:            "sudo exec failure 126",
			elevator:        ElevatorSudo,
			result:          Result{ExitCode: ElevatorExitDismissed},
			wantErr:         true,
			wantSentinel:    ErrUnavailable,
			wantCode:        CodeElevationUnavailable,
			wantExit:        CanonicalExitEnvironment,
			wantProcessExit: ElevatorExitDismissed,
			wantRawResult:   ElevatorExitDismissed,
		},
		{
			name:            "doas not found 127",
			elevator:        ElevatorDoas,
			result:          Result{ExitCode: ElevatorExitDenied},
			wantErr:         true,
			wantSentinel:    ErrUnavailable,
			wantCode:        CodeElevationUnavailable,
			wantExit:        CanonicalExitEnvironment,
			wantProcessExit: ElevatorExitDenied,
			wantRawResult:   ElevatorExitDenied,
		},
		{
			name:            "generic non-zero exit",
			elevator:        ElevatorSudo,
			result:          Result{ExitCode: 7},
			wantErr:         true,
			wantSentinel:    ErrExit,
			wantCode:        CodeTransactionFailed,
			wantExit:        CanonicalExitRuntime,
			wantProcessExit: 7,
			wantRawResult:   7,
		},
		{
			name:         "runner ebusy",
			elevator:     ElevatorSudo,
			runErr:       syscall.EBUSY,
			wantErr:      true,
			wantSentinel: ErrBusy,
			wantCode:     CodeEnvironmentLockBusy,
			wantExit:     CanonicalExitEnvironment,
		},
		{
			name:         "runner etxtbsy",
			elevator:     ElevatorSudo,
			runErr:       syscall.ETXTBSY,
			wantErr:      true,
			wantSentinel: ErrBusy,
			wantCode:     CodeEnvironmentLockBusy,
			wantExit:     CanonicalExitEnvironment,
		},
		{
			name:         "runner permission error",
			elevator:     ElevatorSudo,
			runErr:       os.ErrPermission,
			wantErr:      true,
			wantSentinel: ErrDenied,
			wantCode:     CodeElevationDenied,
			wantExit:     CanonicalExitRefused,
		},
		{
			name:         "runner missing executable",
			elevator:     ElevatorSudo,
			runErr:       os.ErrNotExist,
			wantErr:      true,
			wantSentinel: ErrUnavailable,
			wantCode:     CodeElevationUnavailable,
			wantExit:     CanonicalExitEnvironment,
		},
		{
			name:         "runner arbitrary error no leak",
			elevator:     ElevatorSudo,
			runErr:       fmt.Errorf("runner failed with secret %s", canary),
			wantErr:      true,
			wantSentinel: ErrUnavailable,
			wantCode:     CodeElevationUnavailable,
			wantExit:     CanonicalExitEnvironment,
		},
		{
			name:            "runner secret exit error no leak",
			elevator:        ElevatorPkexec,
			runErr:          &secretExitError{code: ElevatorExitDenied, secret: canary},
			wantErr:         true,
			wantSentinel:    ErrDenied,
			wantCode:        CodeElevationDenied,
			wantExit:        CanonicalExitRefused,
			wantProcessExit: ElevatorExitDenied,
			wantRawResult:   ElevatorExitDenied,
		},
		{
			name:         "runner context canceled",
			elevator:     ElevatorSudo,
			runErr:       context.Canceled,
			wantErr:      true,
			wantSentinel: ErrCanceled,
			wantCode:     CodeCancelled,
			wantExit:     CanonicalExitRefused,
		},
		{
			name:         "runner context deadline",
			elevator:     ElevatorSudo,
			runErr:       context.DeadlineExceeded,
			wantErr:      true,
			wantSentinel: ErrCanceled,
			wantCode:     CodeCancelled,
			wantExit:     CanonicalExitRefused,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t, tc.elevator)
			env.runner.result = tc.result
			env.runner.err = tc.runErr
			res, err := env.client.Run(context.Background(), req, env.streams)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("Run error = %v, want nil", err)
				}
				if res.ExitCode != 0 {
					t.Fatalf("Result.ExitCode = %d, want 0", res.ExitCode)
				}
			} else {
				got := requireTypedError(t, err, tc.wantSentinel, tc.wantCode, tc.wantExit, tc.wantProcessExit)
				if got.Error() == "" {
					t.Fatal("Error() is empty")
				}
				if strings.Contains(err.Error(), canary) || strings.Contains(fmt.Sprintf("%+v", err), canary) {
					t.Errorf("error leaked canary %q: %q", canary, err.Error())
				}
				if res.ExitCode != tc.wantRawResult {
					t.Errorf("Result.ExitCode = %d, want raw %d", res.ExitCode, tc.wantRawResult)
				}
			}

			// Exactly one attempt, no fallback chain, no retry.
			if calls := env.runner.callCount(); calls != 1 {
				t.Errorf("runner calls = %d, want 1", calls)
			}
			// Only fixed absolute helper/elevator paths are ever consulted.
			wantLook := []string{HelperPath, wantElevatorPath(tc.elevator)}
			if calls := env.look.recordedCalls(); !reflect.DeepEqual(calls, wantLook) {
				t.Errorf("LookPath calls = %#v, want %#v", calls, wantLook)
			}
		})
	}
}

func wantElevatorPath(kind ElevatorKind) string {
	switch kind {
	case ElevatorSudo:
		return SudoPath
	case ElevatorDoas:
		return DoasPath
	case ElevatorPkexec:
		return PkexecPath
	default:
		return ""
	}
}

func TestPreCanceledContextDoesNotInvokeAvailabilityOrRunner(t *testing.T) {
	req, err := NewRequest(ActionFullUpgrade)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}

	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		env := newTestEnv(t, ElevatorSudo)
		_, err := env.client.Run(ctx, req, env.streams)
		got := requireTypedError(t, err, ErrCanceled, CodeCancelled, CanonicalExitRefused, 0)
		if got.Reason != reasonContextCanceled {
			t.Errorf("Reason = %q, want %q", got.Reason, reasonContextCanceled)
		}
		if len(env.look.recordedCalls()) != 0 || env.runner.callCount() != 0 {
			t.Fatalf("canceled context caused side effects: look=%d runner=%d", len(env.look.recordedCalls()), env.runner.callCount())
		}
	})

	t.Run("deadline", func(t *testing.T) {
		ctx, cancel := context.WithDeadline(context.Background(), time.Unix(0, 0))
		defer cancel()
		env := newTestEnv(t, ElevatorSudo)
		_, err := env.client.Run(ctx, req, env.streams)
		got := requireTypedError(t, err, ErrCanceled, CodeCancelled, CanonicalExitRefused, 0)
		if got.Reason != reasonContextTimeout {
			t.Errorf("Reason = %q, want %q", got.Reason, reasonContextTimeout)
		}
		if len(env.look.recordedCalls()) != 0 || env.runner.callCount() != 0 {
			t.Fatalf("expired context caused side effects: look=%d runner=%d", len(env.look.recordedCalls()), env.runner.callCount())
		}
	})
}

func TestCanaryEnvironmentNeverLeaksOrInfluencesSelection(t *testing.T) {
	const canarySecret = "CANARY_PASSWORD_SUPER_SECRET_0123456789"
	canaries := map[string]string{
		"SUDO_ASKPASS":           "/tmp/" + canarySecret + "-sudo-askpass",
		"ASKPASS":                "/tmp/" + canarySecret + "-askpass",
		"SSH_ASKPASS":            "/tmp/" + canarySecret + "-ssh-askpass",
		"PATH":                   "/tmp/" + canarySecret + "-pathbin:/usr/bin",
		"LD_PRELOAD":             "/tmp/" + canarySecret + ".so",
		"LD_LIBRARY_PATH":        "/tmp/" + canarySecret + "-lib",
		"BASH_ENV":               "/tmp/" + canarySecret + "-bashenv",
		"ENV":                    "/tmp/" + canarySecret + "-env",
		"PSCKU_ELEVATE":          canarySecret + "-elevate",
		"PSCKU_DESKTOP_OVERRIDE": canarySecret + "-desktop",
		"HOME":                   "/tmp/" + canarySecret + "-home",
		"SUDO_USER":              canarySecret + "-sudo-user",
		"PKEXEC_UID":             canarySecret + "-pkexec-uid",
	}
	for key, value := range canaries {
		t.Setenv(key, value)
	}

	// FixedEnvironment is independent of the process environment and returns
	// a fresh copy each call.
	env0 := FixedEnvironment()
	wantEnv := []string{"LC_ALL=C", "LANG=C", "PATH=" + FixedPathValue}
	if !reflect.DeepEqual(env0, wantEnv) {
		t.Fatalf("FixedEnvironment = %#v, want %#v", env0, wantEnv)
	}
	env0[0] = "MUTATED=1"
	if got := FixedEnvironment(); !reflect.DeepEqual(got, wantEnv) {
		t.Fatalf("FixedEnvironment not a copy: %#v", got)
	}

	for _, kind := range []ElevatorKind{ElevatorSudo, ElevatorDoas, ElevatorPkexec} {
		t.Run(string(kind), func(t *testing.T) {
			env := newTestEnv(t, kind)
			req, err := NewRequest(ActionInstall, "bash")
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			if _, err := env.client.Run(context.Background(), req, env.streams); err != nil {
				t.Fatalf("Run: %v", err)
			}
			calls := env.runner.recordedCalls()
			if len(calls) != 1 {
				t.Fatalf("runner calls = %d, want 1", len(calls))
			}
			cmd := calls[0]
			if !reflect.DeepEqual(cmd.env, wantEnv) {
				t.Fatalf("child env = %#v, want exact fixed allowlist %#v", cmd.env, wantEnv)
			}
			combined := strings.Join(cmd.env, "\n") + "\n" +
				strings.Join(cmd.args, "\n") + "\n" + cmd.path + "\n" + cmd.dir
			for key, value := range canaries {
				if strings.Contains(combined, value) || (key != "PATH" && strings.Contains(combined, key+"=")) {
					t.Errorf("canary %s leaked into child invocation: %s", key, combined)
				}
			}
			if strings.Contains(combined, canarySecret) {
				t.Errorf("canary secret leaked into child invocation: %s", combined)
			}
			if cmd.env[2] != "PATH="+FixedPathValue {
				t.Errorf("child PATH = %q, want fixed %q", cmd.env[2], "PATH="+FixedPathValue)
			}
			if cmd.dir != WorkingDirectory {
				t.Errorf("child dir = %q, want %q", cmd.dir, WorkingDirectory)
			}
			for _, looked := range env.look.recordedCalls() {
				if looked != HelperPath && looked != wantElevatorPath(kind) {
					t.Errorf("LookPath called with non-fixed path %q", looked)
				}
				if strings.Contains(looked, canarySecret) {
					t.Errorf("LookPath leaked canary: %q", looked)
				}
			}
			assertNoForbiddenArgOrPath(t, cmd.path, cmd.args)
		})
	}

	// Errors from runner and LookPath must not render their underlying text.
	t.Run("runner error redaction", func(t *testing.T) {
		env := newTestEnv(t, ElevatorSudo)
		env.runner.err = fmt.Errorf("failed: %s", canarySecret)
		req, _ := NewRequest(ActionInstall, "bash")
		_, err := env.client.Run(context.Background(), req, env.streams)
		if err == nil {
			t.Fatal("expected error")
		}
		for _, s := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
			if strings.Contains(s, canarySecret) {
				t.Errorf("runner error leaked canary in %q", s)
			}
		}
	})
	t.Run("lookpath error redaction", func(t *testing.T) {
		env := newTestEnv(t, ElevatorSudo)
		env.look.hook = func(string) (string, error) {
			return "", fmt.Errorf("lookpath secret %s", canarySecret)
		}
		req, _ := NewRequest(ActionInstall, "bash")
		_, err := env.client.Run(context.Background(), req, env.streams)
		if err == nil {
			t.Fatal("expected error")
		}
		for _, s := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
			if strings.Contains(s, canarySecret) {
				t.Errorf("lookpath error leaked canary in %q", s)
			}
		}
	})
}

func TestIsTerminalRegularFileFalse(t *testing.T) {
	f, err := os.OpenFile(filepath.Join(t.TempDir(), "regular"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()
	if isTerminal(f.Fd()) {
		t.Fatal("isTerminal(regular file) = true, want false")
	}
	if isTerminal(^uintptr(0)) {
		t.Fatal("isTerminal(invalid fd) = true, want false")
	}
}

func TestClientConcurrentRunsIsolated(t *testing.T) {
	env := newTestEnv(t, ElevatorSudo)
	env.runner.hook = func(_ context.Context, cmd Command) (Result, error) {
		return Result{ExitCode: 0}, nil
	}
	const n = 16
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req, err := NewRequest(ActionInstall, fmt.Sprintf("pkg%d", i))
			if err != nil {
				errs <- err
				return
			}
			if _, err := env.client.Run(context.Background(), req, env.streams); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Run error: %v", err)
	}
	if got := env.runner.callCount(); got != n {
		t.Fatalf("runner calls = %d, want %d", got, n)
	}
	seen := make(map[string]bool, n)
	for _, cmd := range env.runner.recordedCalls() {
		if len(cmd.args) != 4 || cmd.args[0] != "--" || cmd.args[1] != HelperPath || cmd.args[2] != "install" {
			t.Fatalf("unexpected concurrent args: %#v", cmd.args)
		}
		seen[cmd.args[3]] = true
		if !reflect.DeepEqual(cmd.env, FixedEnvironment()) {
			t.Fatalf("unexpected concurrent env: %#v", cmd.env)
		}
	}
	if len(seen) != n {
		t.Fatalf("distinct operands = %d, want %d", len(seen), n)
	}
}
