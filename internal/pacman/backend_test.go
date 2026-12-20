package pacman

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// Compile-time check that ExecRunner implements Runner. Tests never call it
// with a real command.
var _ Runner = ExecRunner{}

type fakeCall struct {
	name string
	args []string
}

type fakeResponse struct {
	result Result
	err    error
}

// fakeRunner is the only runner used by tests. It records calls and returns
// scripted responses; it never executes a process.
type fakeRunner struct {
	mu        sync.Mutex
	calls     []fakeCall
	responses []fakeResponse
	hook      func(name string, args []string) (Result, error)
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) (Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fakeCall{name: name, args: append([]string(nil), args...)})
	hook := f.hook
	var resp fakeResponse
	if len(f.responses) > 0 {
		resp = f.responses[0]
		f.responses = f.responses[1:]
	}
	f.mu.Unlock()
	if hook != nil {
		return hook(name, args)
	}
	return resp.result, resp.err
}

func (f *fakeRunner) enqueue(result Result, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.responses = append(f.responses, fakeResponse{result: result, err: err})
}

func (f *fakeRunner) recordedCalls() []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fakeCall, len(f.calls))
	for i, c := range f.calls {
		out[i] = fakeCall{name: c.name, args: append([]string(nil), c.args...)}
	}
	return out
}

func (f *fakeRunner) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// fakeElevator simulates a privilege boundary and records its invocations.
type fakeElevator struct {
	mu    sync.Mutex
	calls []fakeCall
	// override, when non-nil, replaces the underlying runner call.
	override func(ctx context.Context, runner Runner, name string, args []string) (Result, error)
}

func (e *fakeElevator) Run(ctx context.Context, runner Runner, name string, args ...string) (Result, error) {
	e.mu.Lock()
	e.calls = append(e.calls, fakeCall{name: name, args: append([]string(nil), args...)})
	override := e.override
	e.mu.Unlock()
	if override != nil {
		return override(ctx, runner, name, args)
	}
	sudoArgs := make([]string, 0, len(args)+2)
	sudoArgs = append(sudoArgs, "--", name)
	sudoArgs = append(sudoArgs, args...)
	return runner.Run(ctx, "sudo", sudoArgs...)
}

func (e *fakeElevator) callCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.calls)
}

func TestValidatePackageName(t *testing.T) {
	valid := []string{
		"linux",
		"python-pip",
		"gcc-libs",
		"lib32-glibc",
		"ttf-jetbrains-mono",
		"foo@bar",
		"foo.bar_baz+1-2",
		"0ad",
		"@scope",
		".hidden",
		"_under",
		"+plus",
	}
	for _, name := range valid {
		if err := ValidatePackageName(name); err != nil {
			t.Errorf("ValidatePackageName(%q) = %v, want nil", name, err)
		}
		if !IsValidPackageName(name) {
			t.Errorf("IsValidPackageName(%q) = false, want true", name)
		}
	}

	invalid := []string{
		"",
		"-foo",
		"--noconfirm",
		"-",
		".",
		"..",
		"foo bar",
		"foo\tbar",
		"foo\nbar",
		"foo/bar",
		"foo\\bar",
		"Foo",
		"FOO",
		"foo;rm",
		"foo$bar",
		"foo\x00bar",
		"caf\u00e9",
		"foo:bar",
		"foo=bar",
	}
	for _, name := range invalid {
		err := ValidatePackageName(name)
		if err == nil {
			t.Errorf("ValidatePackageName(%q) = nil, want error", name)
			continue
		}
		if !errors.Is(err, ErrInvalidPackageName) {
			t.Errorf("ValidatePackageName(%q) error = %v, want ErrInvalidPackageName", name, err)
		}
		if IsValidPackageName(name) {
			t.Errorf("IsValidPackageName(%q) = true, want false", name)
		}
	}
}

func TestBuildSearchArgs(t *testing.T) {
	args, err := BuildSearchArgs("^python$")
	if err != nil {
		t.Fatalf("BuildSearchArgs valid: %v", err)
	}
	want := []string{"-Ss", "--", "^python$"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("BuildSearchArgs = %#v, want %#v", args, want)
	}

	for _, query := range []string{"", "-Syu", "--noconfirm", "foo bar", "foo\tbar", "foo\nbar", "foo/bar", "foo\\bar", " foo"} {
		args, err := BuildSearchArgs(query)
		if err == nil {
			t.Errorf("BuildSearchArgs(%q) = %#v, want error", query, args)
			continue
		}
		if !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("BuildSearchArgs(%q) error = %v, want ErrInvalidArgument", query, err)
		}
		if args != nil {
			t.Errorf("BuildSearchArgs(%q) args = %#v, want nil", query, args)
		}
	}
}

func TestBuildInfoArgs(t *testing.T) {
	args, err := BuildInfoArgs("linux")
	if err != nil {
		t.Fatalf("BuildInfoArgs valid: %v", err)
	}
	want := []string{"-Si", "--", "linux"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("BuildInfoArgs = %#v, want %#v", args, want)
	}

	for _, pkg := range []string{"", "-Syu", "--noconfirm", "foo bar", "foo/bar", "Foo"} {
		args, err := BuildInfoArgs(pkg)
		if err == nil {
			t.Errorf("BuildInfoArgs(%q) = %#v, want error", pkg, args)
			continue
		}
		if !errors.Is(err, ErrInvalidPackageName) {
			t.Errorf("BuildInfoArgs(%q) error = %v, want ErrInvalidPackageName", pkg, err)
		}
		if args != nil {
			t.Errorf("BuildInfoArgs(%q) args = %#v, want nil", pkg, args)
		}
	}
}

func TestBuildInstalledAndUpgradeableArgs(t *testing.T) {
	if got, want := BuildInstalledArgs(), []string{"-Q"}; !reflect.DeepEqual(got, want) {
		t.Errorf("BuildInstalledArgs() = %#v, want %#v", got, want)
	}
	if got, want := BuildUpgradeableArgs(), []string{"-Qu"}; !reflect.DeepEqual(got, want) {
		t.Errorf("BuildUpgradeableArgs() = %#v, want %#v", got, want)
	}
}

func TestBuildInstallArgs(t *testing.T) {
	tests := []struct {
		name string
		pkgs []string
		opts TransactionOptions
		want []string
	}{
		{
			name: "default",
			pkgs: []string{"bash", "coreutils"},
			opts: TransactionOptions{},
			want: []string{"-S", "--", "bash", "coreutils"},
		},
		{
			name: "yes",
			pkgs: []string{"bash"},
			opts: TransactionOptions{Yes: true},
			want: []string{"-S", "--noconfirm", "--", "bash"},
		},
		{
			name: "dry run",
			pkgs: []string{"bash"},
			opts: TransactionOptions{DryRun: true},
			want: []string{"-S", "--print", "--", "bash"},
		},
		{
			name: "yes and dry run",
			pkgs: []string{"bash", "zsh"},
			opts: TransactionOptions{Yes: true, DryRun: true},
			want: []string{"-S", "--noconfirm", "--print", "--", "bash", "zsh"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := BuildInstallArgs(tt.pkgs, tt.opts)
			if err != nil {
				t.Fatalf("BuildInstallArgs: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("BuildInstallArgs = %#v, want %#v", got, tt.want)
			}
		})
	}

	if args, err := BuildInstallArgs(nil, TransactionOptions{}); !errors.Is(err, ErrInvalidArgument) || args != nil {
		t.Errorf("BuildInstallArgs(nil) = (%#v, %v), want (nil, ErrInvalidArgument)", args, err)
	}
	if args, err := BuildInstallArgs([]string{}, TransactionOptions{}); !errors.Is(err, ErrInvalidArgument) || args != nil {
		t.Errorf("BuildInstallArgs(empty) = (%#v, %v), want (nil, ErrInvalidArgument)", args, err)
	}
	if args, err := BuildInstallArgs([]string{"bash", "--noconfirm"}, TransactionOptions{}); !errors.Is(err, ErrInvalidPackageName) || args != nil {
		t.Errorf("BuildInstallArgs(option injection) = (%#v, %v), want (nil, ErrInvalidPackageName)", args, err)
	}
	if args, err := BuildInstallArgs([]string{"bash", "foo bar"}, TransactionOptions{}); !errors.Is(err, ErrInvalidPackageName) || args != nil {
		t.Errorf("BuildInstallArgs(whitespace) = (%#v, %v), want (nil, ErrInvalidPackageName)", args, err)
	}
	if args, err := BuildInstallArgs([]string{"bash", "../etc/passwd"}, TransactionOptions{}); !errors.Is(err, ErrInvalidPackageName) || args != nil {
		t.Errorf("BuildInstallArgs(path) = (%#v, %v), want (nil, ErrInvalidPackageName)", args, err)
	}
}

func TestBuildRemoveArgs(t *testing.T) {
	tests := []struct {
		name string
		pkgs []string
		opts TransactionOptions
		want []string
	}{
		{
			name: "default",
			pkgs: []string{"bash"},
			opts: TransactionOptions{},
			want: []string{"-R", "--", "bash"},
		},
		{
			name: "yes",
			pkgs: []string{"bash", "zsh"},
			opts: TransactionOptions{Yes: true},
			want: []string{"-R", "--noconfirm", "--", "bash", "zsh"},
		},
		{
			name: "dry run",
			pkgs: []string{"bash"},
			opts: TransactionOptions{DryRun: true},
			want: []string{"-R", "--print", "--", "bash"},
		},
		{
			name: "yes and dry run",
			pkgs: []string{"bash"},
			opts: TransactionOptions{Yes: true, DryRun: true},
			want: []string{"-R", "--noconfirm", "--print", "--", "bash"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := BuildRemoveArgs(tt.pkgs, tt.opts)
			if err != nil {
				t.Fatalf("BuildRemoveArgs: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("BuildRemoveArgs = %#v, want %#v", got, tt.want)
			}
		})
	}

	if args, err := BuildRemoveArgs(nil, TransactionOptions{}); !errors.Is(err, ErrInvalidArgument) || args != nil {
		t.Errorf("BuildRemoveArgs(nil) = (%#v, %v), want (nil, ErrInvalidArgument)", args, err)
	}
	if args, err := BuildRemoveArgs([]string{"-Rns"}, TransactionOptions{}); !errors.Is(err, ErrInvalidPackageName) || args != nil {
		t.Errorf("BuildRemoveArgs(option injection) = (%#v, %v), want (nil, ErrInvalidPackageName)", args, err)
	}
}

func TestBuildUpgradeArgs(t *testing.T) {
	tests := []struct {
		opts TransactionOptions
		want []string
	}{
		{TransactionOptions{}, []string{"-Syu"}},
		{TransactionOptions{Yes: true}, []string{"-Syu", "--noconfirm"}},
		{TransactionOptions{DryRun: true}, []string{"-Syu", "--print"}},
		{TransactionOptions{Yes: true, DryRun: true}, []string{"-Syu", "--noconfirm", "--print"}},
	}
	for _, tt := range tests {
		got, err := BuildUpgradeArgs(tt.opts)
		if err != nil {
			t.Fatalf("BuildUpgradeArgs(%+v): %v", tt.opts, err)
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("BuildUpgradeArgs(%+v) = %#v, want %#v", tt.opts, got, tt.want)
		}
	}
}

func TestParseInstalled(t *testing.T) {
	got, err := ParseInstalled("bash 5.2.026-2\ncoreutils 9.5-1\n\n")
	if err != nil {
		t.Fatalf("ParseInstalled: %v", err)
	}
	want := []InstalledPackage{
		{Name: "bash", Version: "5.2.026-2"},
		{Name: "coreutils", Version: "9.5-1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseInstalled = %#v, want %#v", got, want)
	}

	empty, err := ParseInstalled("")
	if err != nil || len(empty) != 0 {
		t.Fatalf("ParseInstalled(empty) = (%#v, %v), want empty", empty, err)
	}

	invalid := []string{
		"bash\n",
		"bash 5.2 extra\n",
		"-bad 1.0\n",
		"Bad 1.0\n",
		"bash\x001.0\n",
		"bash 1.0\nbroken\n",
	}
	for _, output := range invalid {
		got, err := ParseInstalled(output)
		if err == nil {
			t.Errorf("ParseInstalled(%q) = %#v, want error", output, got)
			continue
		}
		if !errors.Is(err, ErrInvalidOutput) {
			t.Errorf("ParseInstalled(%q) error = %v, want ErrInvalidOutput", output, err)
		}
	}
}

func TestParseUpgradeable(t *testing.T) {
	got, err := ParseUpgradeable("linux 6.10.1-1 -> 6.10.2-1\nfoo-bar 1.0-1 -> 1.0-2\n\n")
	if err != nil {
		t.Fatalf("ParseUpgradeable: %v", err)
	}
	want := []UpgradeablePackage{
		{Name: "linux", OldVersion: "6.10.1-1", NewVersion: "6.10.2-1"},
		{Name: "foo-bar", OldVersion: "1.0-1", NewVersion: "1.0-2"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseUpgradeable = %#v, want %#v", got, want)
	}

	empty, err := ParseUpgradeable("")
	if err != nil || len(empty) != 0 {
		t.Fatalf("ParseUpgradeable(empty) = (%#v, %v), want empty", empty, err)
	}

	invalid := []string{
		"linux 6.10.1-1\n",
		"linux 6.10.1-1 => 6.10.2-1\n",
		"linux 6.10.1-1 -> 6.10.2-1 extra\n",
		"-bad 1 -> 2\n",
		"Bad 1 -> 2\n",
		"linux 1 -> 2\nbroken\n",
	}
	for _, output := range invalid {
		got, err := ParseUpgradeable(output)
		if err == nil {
			t.Errorf("ParseUpgradeable(%q) = %#v, want error", output, got)
			continue
		}
		if !errors.Is(err, ErrInvalidOutput) {
			t.Errorf("ParseUpgradeable(%q) error = %v, want ErrInvalidOutput", output, err)
		}
	}
}

func TestBackendNewRequiresRunner(t *testing.T) {
	b, err := New(nil, nil)
	if b != nil || !errors.Is(err, ErrRunnerRequired) {
		t.Fatalf("New(nil, nil) = (%#v, %v), want (nil, ErrRunnerRequired)", b, err)
	}
}

func TestBackendReadOperations(t *testing.T) {
	ctx := context.Background()
	runner := &fakeRunner{}
	runner.enqueue(Result{Stdout: "extra/linux 6.10-1\n"}, nil)
	runner.enqueue(Result{Stdout: "Name            : linux\nVersion         : 6.10-1\n"}, nil)
	runner.enqueue(Result{Stdout: "bash 5.2-2\ncoreutils 9.5-1\n"}, nil)
	runner.enqueue(Result{Stdout: "linux 6.10-1 -> 6.10-2\n"}, nil)

	b, err := New(runner, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	searchOut, err := b.Search(ctx, "^linux$")
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if searchOut != "extra/linux 6.10-1\n" {
		t.Errorf("Search stdout = %q", searchOut)
	}

	infoOut, err := b.Info(ctx, "linux")
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if !strings.Contains(infoOut, "Version         : 6.10-1") {
		t.Errorf("Info stdout = %q", infoOut)
	}

	installed, err := b.Installed(ctx)
	if err != nil {
		t.Fatalf("Installed: %v", err)
	}
	wantInstalled := []InstalledPackage{
		{Name: "bash", Version: "5.2-2"},
		{Name: "coreutils", Version: "9.5-1"},
	}
	if !reflect.DeepEqual(installed, wantInstalled) {
		t.Errorf("Installed = %#v, want %#v", installed, wantInstalled)
	}

	upgradeable, err := b.Upgradeable(ctx)
	if err != nil {
		t.Fatalf("Upgradeable: %v", err)
	}
	wantUpgradeable := []UpgradeablePackage{
		{Name: "linux", OldVersion: "6.10-1", NewVersion: "6.10-2"},
	}
	if !reflect.DeepEqual(upgradeable, wantUpgradeable) {
		t.Errorf("Upgradeable = %#v, want %#v", upgradeable, wantUpgradeable)
	}

	calls := runner.recordedCalls()
	wantCalls := []fakeCall{
		{name: "pacman", args: []string{"-Ss", "--", "^linux$"}},
		{name: "pacman", args: []string{"-Si", "--", "linux"}},
		{name: "pacman", args: []string{"-Q"}},
		{name: "pacman", args: []string{"-Qu"}},
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Errorf("calls = %#v, want %#v", calls, wantCalls)
	}
}

func TestBackendInvalidArgumentsDoNotInvokeRunner(t *testing.T) {
	ctx := context.Background()
	runner := &fakeRunner{}
	elevator := &fakeElevator{}
	b, err := New(runner, elevator)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if _, err := b.Search(ctx, "--noconfirm"); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("Search invalid error = %v, want ErrInvalidArgument", err)
	}
	if _, err := b.Info(ctx, "-yu"); !errors.Is(err, ErrInvalidPackageName) {
		t.Errorf("Info invalid error = %v, want ErrInvalidPackageName", err)
	}
	if _, err := b.Install(ctx, nil, TransactionOptions{}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("Install empty error = %v, want ErrInvalidArgument", err)
	}
	if _, err := b.Install(ctx, []string{"bash", "-y"}, TransactionOptions{Yes: true}); !errors.Is(err, ErrInvalidPackageName) {
		t.Errorf("Install injection error = %v, want ErrInvalidPackageName", err)
	}
	if _, err := b.Remove(ctx, []string{"../etc"}, TransactionOptions{}); !errors.Is(err, ErrInvalidPackageName) {
		t.Errorf("Remove path error = %v, want ErrInvalidPackageName", err)
	}
	if _, err := b.Remove(ctx, []string{}, TransactionOptions{DryRun: true}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("Remove empty error = %v, want ErrInvalidArgument", err)
	}

	if got := runner.callCount(); got != 0 {
		t.Errorf("runner calls = %d, want 0", got)
	}
	if got := elevator.callCount(); got != 0 {
		t.Errorf("elevator calls = %d, want 0", got)
	}
}

func TestBackendTransactionsRequireElevator(t *testing.T) {
	ctx := context.Background()
	runner := &fakeRunner{}
	b, err := New(runner, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	tests := []struct {
		name string
		call func() (Result, error)
	}{
		{"install", func() (Result, error) { return b.Install(ctx, []string{"bash"}, TransactionOptions{}) }},
		{"install yes", func() (Result, error) { return b.Install(ctx, []string{"bash"}, TransactionOptions{Yes: true}) }},
		{"remove", func() (Result, error) { return b.Remove(ctx, []string{"bash"}, TransactionOptions{}) }},
		{"upgrade", func() (Result, error) { return b.Upgrade(ctx, TransactionOptions{Yes: true}) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := tt.call()
			if !errors.Is(err, ErrElevatorRequired) {
				t.Fatalf("error = %v, want ErrElevatorRequired", err)
			}
			if res != (Result{}) {
				t.Errorf("result = %#v, want zero", res)
			}
		})
	}
	if got := runner.callCount(); got != 0 {
		t.Errorf("runner calls = %d, want 0", got)
	}
}

func TestBackendDryRunUsesRunnerWithoutElevator(t *testing.T) {
	ctx := context.Background()
	runner := &fakeRunner{}
	runner.enqueue(Result{Stdout: "dry run output\n"}, nil)
	runner.enqueue(Result{Stdout: "dry run output\n"}, nil)
	runner.enqueue(Result{Stdout: "dry run output\n"}, nil)
	b, err := New(runner, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if res, err := b.Install(ctx, []string{"bash"}, TransactionOptions{DryRun: true, Yes: true}); err != nil || res.Stdout != "dry run output\n" {
		t.Fatalf("Install dry run = (%#v, %v)", res, err)
	}
	if res, err := b.Remove(ctx, []string{"bash"}, TransactionOptions{DryRun: true}); err != nil || res.Stdout != "dry run output\n" {
		t.Fatalf("Remove dry run = (%#v, %v)", res, err)
	}
	if res, err := b.Upgrade(ctx, TransactionOptions{DryRun: true}); err != nil || res.Stdout != "dry run output\n" {
		t.Fatalf("Upgrade dry run = (%#v, %v)", res, err)
	}

	calls := runner.recordedCalls()
	wantCalls := []fakeCall{
		{name: "pacman", args: []string{"-S", "--noconfirm", "--print", "--", "bash"}},
		{name: "pacman", args: []string{"-R", "--print", "--", "bash"}},
		{name: "pacman", args: []string{"-Syu", "--print"}},
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Errorf("calls = %#v, want %#v", calls, wantCalls)
	}
}

func TestBackendElevatedTransactions(t *testing.T) {
	ctx := context.Background()
	runner := &fakeRunner{}
	runner.enqueue(Result{Stdout: "installed"}, nil)
	runner.enqueue(Result{Stdout: "removed"}, nil)
	runner.enqueue(Result{Stdout: "upgraded"}, nil)
	elevator := &fakeElevator{}
	b, err := New(runner, elevator)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	res, err := b.Install(ctx, []string{"bash"}, TransactionOptions{Yes: true})
	if err != nil || res.Stdout != "installed" {
		t.Fatalf("Install = (%#v, %v)", res, err)
	}
	res, err = b.Remove(ctx, []string{"bash", "zsh"}, TransactionOptions{})
	if err != nil || res.Stdout != "removed" {
		t.Fatalf("Remove = (%#v, %v)", res, err)
	}
	res, err = b.Upgrade(ctx, TransactionOptions{Yes: true})
	if err != nil || res.Stdout != "upgraded" {
		t.Fatalf("Upgrade = (%#v, %v)", res, err)
	}

	if got := elevator.callCount(); got != 3 {
		t.Errorf("elevator calls = %d, want 3", got)
	}
	calls := runner.recordedCalls()
	wantCalls := []fakeCall{
		{name: "sudo", args: []string{"--", "pacman", "-S", "--noconfirm", "--", "bash"}},
		{name: "sudo", args: []string{"--", "pacman", "-R", "--", "bash", "zsh"}},
		{name: "sudo", args: []string{"--", "pacman", "-Syu", "--noconfirm"}},
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Errorf("calls = %#v, want %#v", calls, wantCalls)
	}
}

func TestSudoElevatorAndElevatorFunc(t *testing.T) {
	ctx := context.Background()
	runner := &fakeRunner{}
	runner.enqueue(Result{Stdout: "ok"}, nil)
	runner.enqueue(Result{Stdout: "ok"}, nil)
	runner.enqueue(Result{Stdout: "ok"}, nil)

	res, err := (SudoElevator{}).Run(ctx, runner, "pacman", "-Q")
	if err != nil || res.Stdout != "ok" {
		t.Fatalf("SudoElevator default = (%#v, %v)", res, err)
	}
	if _, err := (SudoElevator{Binary: "doas"}).Run(ctx, runner, "pacman", "-Qu"); err != nil {
		t.Fatalf("SudoElevator custom binary: %v", err)
	}
	funcElev := ElevatorFunc(func(_ context.Context, r Runner, name string, args ...string) (Result, error) {
		return r.Run(ctx, name, append([]string{"custom"}, args...)...)
	})
	if _, err := funcElev.Run(ctx, runner, "pacman", "-Q"); err != nil {
		t.Fatalf("ElevatorFunc: %v", err)
	}

	calls := runner.recordedCalls()
	wantCalls := []fakeCall{
		{name: "sudo", args: []string{"--", "pacman", "-Q"}},
		{name: "doas", args: []string{"--", "pacman", "-Qu"}},
		{name: "pacman", args: []string{"custom", "-Q"}},
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Errorf("calls = %#v, want %#v", calls, wantCalls)
	}

	if _, err := (SudoElevator{}).Run(ctx, nil, "pacman"); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("SudoElevator nil runner error = %v, want ErrInvalidArgument", err)
	}
	if _, err := (SudoElevator{}).Run(ctx, runner, ""); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("SudoElevator empty name error = %v, want ErrInvalidArgument", err)
	}
	var nilFunc ElevatorFunc
	if _, err := nilFunc.Run(ctx, runner, "pacman"); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("nil ElevatorFunc error = %v, want ErrInvalidArgument", err)
	}
}

func TestBackendCommandFailurePropagation(t *testing.T) {
	ctx := context.Background()

	t.Run("nonzero exit code", func(t *testing.T) {
		runner := &fakeRunner{}
		runner.enqueue(Result{Stdout: "partial", Stderr: "error: target not found: nope\n", ExitCode: 1}, nil)
		b, err := New(runner, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		got, err := b.Info(ctx, "nope")
		if err == nil {
			t.Fatal("Info error = nil, want failure")
		}
		if got != "partial" {
			t.Errorf("stdout = %q, want %q", got, "partial")
		}
		if !errors.Is(err, ErrCommandFailed) {
			t.Errorf("errors.Is(err, ErrCommandFailed) = false for %v", err)
		}
		var cmdErr *CommandError
		if !errors.As(err, &cmdErr) {
			t.Fatalf("errors.As(*CommandError) = false for %v", err)
		}
		if cmdErr.Command != "pacman" || cmdErr.ExitCode != 1 {
			t.Errorf("CommandError = %+v", cmdErr)
		}
		if !reflect.DeepEqual(cmdErr.Args, []string{"-Si", "--", "nope"}) {
			t.Errorf("CommandError.Args = %#v", cmdErr.Args)
		}
		if !strings.Contains(cmdErr.Stderr, "target not found") {
			t.Errorf("CommandError.Stderr = %q", cmdErr.Stderr)
		}
		if !strings.Contains(err.Error(), "target not found") {
			t.Errorf("error string = %q", err.Error())
		}
	})

	t.Run("runner execution error", func(t *testing.T) {
		sentinel := errors.New("exec boom")
		runner := &fakeRunner{}
		runner.enqueue(Result{}, sentinel)
		b, err := New(runner, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = b.Installed(ctx)
		if err == nil {
			t.Fatal("Installed error = nil, want failure")
		}
		if !errors.Is(err, ErrCommandFailed) {
			t.Errorf("errors.Is(err, ErrCommandFailed) = false for %v", err)
		}
		if !errors.Is(err, sentinel) {
			t.Errorf("errors.Is(err, sentinel) = false for %v", err)
		}
		var cmdErr *CommandError
		if !errors.As(err, &cmdErr) || cmdErr.Err != sentinel {
			t.Errorf("CommandError = %+v", cmdErr)
		}
		if !reflect.DeepEqual(cmdErr.Args, []string{"-Q"}) {
			t.Errorf("CommandError.Args = %#v", cmdErr.Args)
		}
	})

	t.Run("transaction runner failure", func(t *testing.T) {
		runner := &fakeRunner{}
		runner.enqueue(Result{Stderr: "error: failed to commit transaction\n", ExitCode: 1}, nil)
		elevator := &fakeElevator{}
		b, err := New(runner, elevator)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = b.Install(ctx, []string{"bash"}, TransactionOptions{Yes: true})
		if !errors.Is(err, ErrCommandFailed) {
			t.Fatalf("Install error = %v, want ErrCommandFailed", err)
		}
		var cmdErr *CommandError
		if !errors.As(err, &cmdErr) {
			t.Fatalf("errors.As(*CommandError) = false for %v", err)
		}
		if cmdErr.Command != "pacman" || cmdErr.ExitCode != 1 {
			t.Errorf("CommandError = %+v", cmdErr)
		}
		if !reflect.DeepEqual(cmdErr.Args, []string{"-S", "--noconfirm", "--", "bash"}) {
			t.Errorf("CommandError.Args = %#v", cmdErr.Args)
		}
	})
}

func TestBackendInvalidOutputPropagation(t *testing.T) {
	ctx := context.Background()
	runner := &fakeRunner{}
	runner.enqueue(Result{Stdout: "not-a-valid-line\n"}, nil)
	runner.enqueue(Result{Stdout: "linux 1 -> 2 broken\n"}, nil)
	b, err := New(runner, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := b.Installed(ctx); !errors.Is(err, ErrInvalidOutput) {
		t.Errorf("Installed invalid output error = %v, want ErrInvalidOutput", err)
	}
	if _, err := b.Upgradeable(ctx); !errors.Is(err, ErrInvalidOutput) {
		t.Errorf("Upgradeable invalid output error = %v, want ErrInvalidOutput", err)
	}
}

func TestBackendConcurrentReadsUseRunnerSafely(t *testing.T) {
	ctx := context.Background()
	runner := &fakeRunner{}
	runner.hook = func(_ string, args []string) (Result, error) {
		return Result{Stdout: strings.Join(args, " ") + "\n"}, nil
	}
	b, err := New(runner, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	const n = 16
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			query := fmt.Sprintf("pkg-%d", i)
			out, err := b.Search(ctx, query)
			if err != nil {
				errs <- err
				return
			}
			want := "-Ss -- " + query + "\n"
			if out != want {
				errs <- fmt.Errorf("Search(%q) = %q, want %q", query, out, want)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if got := runner.callCount(); got != n {
		t.Errorf("runner calls = %d, want %d", got, n)
	}
}

func TestExecRunnerRejectsBadInputsWithoutExecuting(t *testing.T) {
	// These guards return before os/exec is invoked; no process is started.
	var _ = context.Background
	if _, err := (ExecRunner{}).Run(nil, "pacman"); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("ExecRunner nil context error = %v, want ErrInvalidArgument", err)
	}
	if _, err := (ExecRunner{}).Run(context.Background(), ""); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("ExecRunner empty name error = %v, want ErrInvalidArgument", err)
	}
}
