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

// Compile-time check that ExecRunner implements Runner. Tests use fake
// implementations only and never invoke ExecRunner or any real process.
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

// fakeElevator simulates the fixed privilege boundary and records its
// invocations. It never touches a real system elevator.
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
	// Simulate an admin-configured fixed system elevator launching only the
	// fixed helper path (never direct pacman).
	sudoArgs := make([]string, 0, len(args)+3)
	sudoArgs = append(sudoArgs, "--", name)
	sudoArgs = append(sudoArgs, args...)
	return runner.Run(ctx, "sudo", sudoArgs...)
}

func (e *fakeElevator) callCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.calls)
}

func (e *fakeElevator) recordedCalls() []fakeCall {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]fakeCall, len(e.calls))
	for i, c := range e.calls {
		out[i] = fakeCall{name: c.name, args: append([]string(nil), c.args...)}
	}
	return out
}

func assertNoForbiddenArgs(t *testing.T, argv []string) {
	t.Helper()
	forbidden := map[string]bool{
		"--noconfirm": true,
		"-U":          true,
		"--root":      true,
		"--dbpath":    true,
		"--config":    true,
		"--hookdir":   true,
		"--gpgdir":    true,
		"--cachedir":  true,
		"--logfile":   true,
		"--nodeps":    true,
		"--overwrite": true,
		"-Sy":         true,
	}
	for _, arg := range argv {
		if forbidden[arg] {
			t.Errorf("argv %#v contains forbidden flag %q", argv, arg)
		}
		for _, prefix := range []string{"--root=", "--dbpath=", "--config=", "--hookdir=", "--gpgdir=", "--cachedir=", "--logfile=", "--noconfirm="} {
			if strings.HasPrefix(arg, prefix) {
				t.Errorf("argv %#v contains forbidden flag %q", argv, arg)
			}
		}
	}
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
		"_under",
		"+plus",
		"a",
		strings.Repeat("a", maxPackageNameLen),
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
		".hidden",
		"foo bar",
		"foo\tbar",
		"foo\nbar",
		"foo\rbar",
		"foo/bar",
		"foo\\bar",
		"../etc/passwd",
		"/etc/passwd",
		"https://evil.example/pkg",
		"file:///tmp/pkg.pkg.tar.zst",
		"Foo",
		"FOO",
		"foo;rm",
		"foo$bar",
		"foo\x00bar",
		"foo\x1bbar",
		"caf\u00e9",
		"foo:bar",
		"foo=bar",
		"foo>=1",
		"foo*",
		strings.Repeat("a", maxPackageNameLen+1),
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
	args, err := BuildSearchArgs("python")
	if err != nil {
		t.Fatalf("BuildSearchArgs valid: %v", err)
	}
	want := []string{"-Ss", "--color", "never", "--", "python"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("BuildSearchArgs = %#v, want %#v", args, want)
	}

	// User ERE syntax is escaped so it matches literally.
	args, err = BuildSearchArgs("^python$")
	if err != nil {
		t.Fatalf("BuildSearchArgs metachar: %v", err)
	}
	want = []string{"-Ss", "--color", "never", "--", `\^python\$`}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("BuildSearchArgs metachar = %#v, want %#v", args, want)
	}
	args, err = BuildSearchArgs("foo.bar+(baz)?[0-9]|a{2}")
	if err != nil {
		t.Fatalf("BuildSearchArgs metachar2: %v", err)
	}
	want = []string{"-Ss", "--color", "never", "--", `foo\.bar\+\(baz\)\?\[0-9\]\|a\{2\}`}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("BuildSearchArgs metachar2 = %#v, want %#v", args, want)
	}
	// Literal punctuation that is not ERE syntax is preserved.
	args, err = BuildSearchArgs("foo;bar")
	if err != nil {
		t.Fatalf("BuildSearchArgs semicolon: %v", err)
	}
	if got := args[len(args)-1]; got != "foo;bar" {
		t.Fatalf("escaped semicolon term = %q, want literal foo;bar", got)
	}
	assertNoForbiddenArgs(t, args)

	for _, query := range []string{"", "-Syu", "--noconfirm", ".", "..", ".hidden", "foo bar", "foo\tbar", "foo\nbar", "foo/bar", "foo\\bar", " foo", strings.Repeat("a", maxSearchTermLen+1), "\xff"} {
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

func TestBuildSearchTermsArgs(t *testing.T) {
	args, err := BuildSearchTermsArgs([]string{"python", "pip"})
	if err != nil {
		t.Fatalf("BuildSearchTermsArgs: %v", err)
	}
	want := []string{"-Ss", "--color", "never", "--", "python", "pip"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("BuildSearchTermsArgs = %#v, want %#v", args, want)
	}

	terms := make([]string, maxSearchTerms)
	for i := range terms {
		terms[i] = fmt.Sprintf("term%d", i)
	}
	if _, err := BuildSearchTermsArgs(terms); err != nil {
		t.Fatalf("BuildSearchTermsArgs max terms: %v", err)
	}
	if args, err := BuildSearchTermsArgs(append(terms, "extra")); !errors.Is(err, ErrInvalidArgument) || args != nil {
		t.Errorf("BuildSearchTermsArgs too many = (%#v, %v), want (nil, ErrInvalidArgument)", args, err)
	}
	if args, err := BuildSearchTermsArgs(nil); !errors.Is(err, ErrInvalidArgument) || args != nil {
		t.Errorf("BuildSearchTermsArgs nil = (%#v, %v), want (nil, ErrInvalidArgument)", args, err)
	}
	if args, err := BuildSearchTermsArgs([]string{"ok", "-bad"}); !errors.Is(err, ErrInvalidArgument) || args != nil {
		t.Errorf("BuildSearchTermsArgs injection = (%#v, %v), want (nil, ErrInvalidArgument)", args, err)
	}
}

func TestBuildInfoArgs(t *testing.T) {
	args, err := BuildInfoArgs("linux")
	if err != nil {
		t.Fatalf("BuildInfoArgs valid: %v", err)
	}
	want := []string{"-Si", "--color", "never", "--", "linux"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("BuildInfoArgs = %#v, want %#v", args, want)
	}
	assertNoForbiddenArgs(t, args)

	for _, pkg := range []string{"", "-Syu", "--noconfirm", ".", "..", ".hidden", "foo bar", "foo/bar", "foo\\bar", "Foo", "file:///tmp/a.pkg.tar.zst"} {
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
	if got, want := BuildInstalledArgs(), []string{"-Q", "--color", "never"}; !reflect.DeepEqual(got, want) {
		t.Errorf("BuildInstalledArgs() = %#v, want %#v", got, want)
	}
	if got, want := BuildUpgradeableArgs(), []string{"-Qu", "--color", "never"}; !reflect.DeepEqual(got, want) {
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
			name: "canonical interactive",
			pkgs: []string{"bash", "coreutils"},
			opts: TransactionOptions{},
			want: []string{"-S", "--needed", "--color", "never", "--", "bash", "coreutils"},
		},
		{
			name: "dry run",
			pkgs: []string{"bash"},
			opts: TransactionOptions{DryRun: true},
			want: []string{"-S", "--needed", "--color", "never", "--print", "--", "bash"},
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
			assertNoForbiddenArgs(t, got)
		})
	}

	if args, err := BuildInstallArgs(nil, TransactionOptions{}); !errors.Is(err, ErrInvalidArgument) || args != nil {
		t.Errorf("BuildInstallArgs(nil) = (%#v, %v), want (nil, ErrInvalidArgument)", args, err)
	}
	if args, err := BuildInstallArgs([]string{}, TransactionOptions{}); !errors.Is(err, ErrInvalidArgument) || args != nil {
		t.Errorf("BuildInstallArgs(empty) = (%#v, %v), want (nil, ErrInvalidArgument)", args, err)
	}
	malicious := []string{
		"--noconfirm", "-Syu", "--root=/tmp", "--dbpath=/tmp", "-U",
		"../etc/passwd", "/etc/passwd", "https://evil.example/a.pkg.tar.zst",
		"file:///tmp/a.pkg.tar.zst", "foo bar", "foo\nbar", ".hidden", "-", "foo/bar",
	}
	for _, bad := range malicious {
		args, err := BuildInstallArgs([]string{"bash", bad}, TransactionOptions{})
		if !errors.Is(err, ErrInvalidPackageName) || args != nil {
			t.Errorf("BuildInstallArgs(bad %q) = (%#v, %v), want (nil, ErrInvalidPackageName)", bad, args, err)
		}
	}
	tooMany := make([]string, maxPackageTargets+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("p%d", i)
	}
	if args, err := BuildInstallArgs(tooMany, TransactionOptions{}); !errors.Is(err, ErrInvalidArgument) || args != nil {
		t.Errorf("BuildInstallArgs(too many) = (%#v, %v), want (nil, ErrInvalidArgument)", args, err)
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
			name: "canonical interactive",
			pkgs: []string{"bash"},
			opts: TransactionOptions{},
			want: []string{"-R", "--color", "never", "--", "bash"},
		},
		{
			name: "dry run",
			pkgs: []string{"bash", "zsh"},
			opts: TransactionOptions{DryRun: true},
			want: []string{"-R", "--color", "never", "--print", "--", "bash", "zsh"},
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
			assertNoForbiddenArgs(t, got)
		})
	}

	if args, err := BuildRemoveArgs(nil, TransactionOptions{}); !errors.Is(err, ErrInvalidArgument) || args != nil {
		t.Errorf("BuildRemoveArgs(nil) = (%#v, %v), want (nil, ErrInvalidArgument)", args, err)
	}
	for _, bad := range []string{"-Rns", "--noconfirm", "--recursive", "--nosave", "-R", "../etc", "pkg/name"} {
		if args, err := BuildRemoveArgs([]string{bad}, TransactionOptions{}); !errors.Is(err, ErrInvalidPackageName) || args != nil {
			t.Errorf("BuildRemoveArgs(bad %q) = (%#v, %v), want (nil, ErrInvalidPackageName)", bad, args, err)
		}
	}
}

func TestBuildUpgradeArgs(t *testing.T) {
	got, err := BuildUpgradeArgs(TransactionOptions{})
	if err != nil {
		t.Fatalf("BuildUpgradeArgs: %v", err)
	}
	want := []string{"-Syu", "--color", "never"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("BuildUpgradeArgs() = %#v, want %#v", got, want)
	}
	assertNoForbiddenArgs(t, got)

	// Dry-run never refreshes sync databases (-Sy is forbidden).
	got, err = BuildUpgradeArgs(TransactionOptions{DryRun: true})
	if err != nil {
		t.Fatalf("BuildUpgradeArgs dry run: %v", err)
	}
	want = []string{"-Su", "--color", "never", "--print"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("BuildUpgradeArgs(dry) = %#v, want %#v", got, want)
	}
	assertNoForbiddenArgs(t, got)
	for _, arg := range got {
		if arg == "-Sy" || strings.HasPrefix(arg, "-Syu") || strings.HasPrefix(arg, "-Syup") {
			t.Errorf("dry-run upgrade argv %#v must not refresh sync databases", got)
		}
	}
}

func TestHelperRequestClosedGrammar(t *testing.T) {
	tests := []struct {
		name     string
		action   HelperAction
		operands []string
		wantArgs []string
		wantPac  []string
	}{
		{
			name:     "install",
			action:   HelperActionInstall,
			operands: []string{"bash", "coreutils"},
			wantArgs: []string{"install", "bash", "coreutils"},
			wantPac:  []string{"-S", "--needed", "--color", "never", "--", "bash", "coreutils"},
		},
		{
			name:     "remove",
			action:   HelperActionRemove,
			operands: []string{"bash"},
			wantArgs: []string{"remove", "bash"},
			wantPac:  []string{"-R", "--color", "never", "--", "bash"},
		},
		{
			name:     "full-upgrade",
			action:   HelperActionFullUpgrade,
			wantArgs: []string{"full-upgrade"},
			wantPac:  []string{"-Syu", "--color", "never"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := BuildHelperRequest(tt.action, tt.operands...)
			if err != nil {
				t.Fatalf("BuildHelperRequest: %v", err)
			}
			if got := req.Args(); !reflect.DeepEqual(got, tt.wantArgs) {
				t.Errorf("Args() = %#v, want %#v", got, tt.wantArgs)
			}
			gotPac, err := req.PacmanArgs()
			if err != nil {
				t.Fatalf("PacmanArgs: %v", err)
			}
			if !reflect.DeepEqual(gotPac, tt.wantPac) {
				t.Errorf("PacmanArgs() = %#v, want %#v", gotPac, tt.wantPac)
			}
			assertNoForbiddenArgs(t, gotPac)
			assertNoForbiddenArgs(t, req.Args())
		})
	}

	// Unknown action and full-upgrade operands are rejected.
	if req, err := BuildHelperRequest("upgrade", "bash"); !errors.Is(err, ErrInvalidArgument) || req.Action != "" || req.Operands != nil {
		t.Errorf("BuildHelperRequest unknown = (%#v, %v), want zero + ErrInvalidArgument", req, err)
	}
	if req, err := BuildHelperRequest(HelperActionFullUpgrade, "bash"); !errors.Is(err, ErrInvalidArgument) || req.Action != "" {
		t.Errorf("BuildHelperRequest full-upgrade operand = (%#v, %v), want zero + ErrInvalidArgument", req, err)
	}
	if req, err := BuildHelperRequest(HelperActionInstall); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("BuildHelperRequest install no operands = (%#v, %v), want ErrInvalidArgument", req, err)
	}
	if req, err := BuildHelperRequest(HelperActionRemove); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("BuildHelperRequest remove no operands = (%#v, %v), want ErrInvalidArgument", req, err)
	}

	// Injection and override attempts are rejected for helper operands.
	malicious := []string{
		"--noconfirm", "-U", "--root=/tmp", "--root", "/tmp", "--dbpath=/tmp",
		"--config=/tmp/pacman.conf", "--hookdir=/tmp", "--gpgdir=/tmp",
		"--cachedir=/tmp", "--logfile=/tmp/log", "https://evil.example/pkg",
		"file:///tmp/pkg.pkg.tar.zst", "../pkg", "foo/bar", "foo bar",
		"foo\nbar", ".hidden", "-", "foo\x00bar", "foo;bar",
	}
	for _, action := range []HelperAction{HelperActionInstall, HelperActionRemove} {
		for _, bad := range malicious {
			if req, err := BuildHelperRequest(action, bad); !errors.Is(err, ErrInvalidPackageName) || req.Action != "" {
				t.Errorf("BuildHelperRequest(%s, %q) = (%#v, %v), want ErrInvalidPackageName", action, bad, req, err)
			}
		}
	}

	// Operands are copied; caller mutation cannot alter a validated request.
	pkgs := []string{"bash"}
	req, err := BuildHelperRequest(HelperActionInstall, pkgs...)
	if err != nil {
		t.Fatalf("BuildHelperRequest: %v", err)
	}
	pkgs[0] = "--noconfirm"
	if got := req.Args(); !reflect.DeepEqual(got, []string{"install", "bash"}) {
		t.Errorf("request mutated through input slice: %#v", got)
	}

	// A manually constructed invalid request cannot bypass validation.
	manual := HelperRequest{Action: HelperActionInstall, Operands: []string{"--noconfirm"}}
	if args, err := manual.PacmanArgs(); !errors.Is(err, ErrInvalidPackageName) || args != nil {
		t.Errorf("manual request PacmanArgs = (%#v, %v), want (nil, ErrInvalidPackageName)", args, err)
	}
	manualUpgrade := HelperRequest{Action: HelperActionFullUpgrade, Operands: []string{"bash"}}
	if args, err := manualUpgrade.PacmanArgs(); !errors.Is(err, ErrInvalidArgument) || args != nil {
		t.Errorf("manual full-upgrade PacmanArgs = (%#v, %v), want (nil, ErrInvalidArgument)", args, err)
	}
	manualUnknown := HelperRequest{Action: "exec"}
	if args, err := manualUnknown.PacmanArgs(); !errors.Is(err, ErrInvalidArgument) || args != nil {
		t.Errorf("manual unknown action PacmanArgs = (%#v, %v), want (nil, ErrInvalidArgument)", args, err)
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

	line, err := ParseInstalledLine("bash 5.2.026-2\n")
	if err != nil || line != (InstalledPackage{Name: "bash", Version: "5.2.026-2"}) {
		t.Fatalf("ParseInstalledLine = (%#v, %v)", line, err)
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
		".hidden 1.0\n",
		"bash\x001.0\n",
		"bash 1.0\nbroken\n",
		"bash 1.0\x07\n",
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
	got, err := ParseUpgradeable("linux 6.10.1-1 -> 6.10.2-1\nfoo-bar 1.0-1 -> 1.0-2\nheld 1.0-1 -> 2.0-1 [ignored]\n\n")
	if err != nil {
		t.Fatalf("ParseUpgradeable: %v", err)
	}
	want := []UpgradeablePackage{
		{Name: "linux", OldVersion: "6.10.1-1", NewVersion: "6.10.2-1"},
		{Name: "foo-bar", OldVersion: "1.0-1", NewVersion: "1.0-2"},
		{Name: "held", OldVersion: "1.0-1", NewVersion: "2.0-1", Ignored: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseUpgradeable = %#v, want %#v", got, want)
	}

	// [ignored] is a non-blocking warning flag, not an error.
	line, err := ParseUpgradeableLine("held 1.0-1 -> 2.0-1 [ignored]")
	if err != nil {
		t.Fatalf("ParseUpgradeableLine ignored: %v", err)
	}
	if !line.Ignored {
		t.Errorf("ParseUpgradeableLine ignored = %+v, want Ignored=true", line)
	}

	empty, err := ParseUpgradeable("")
	if err != nil || len(empty) != 0 {
		t.Fatalf("ParseUpgradeable(empty) = (%#v, %v), want empty", empty, err)
	}

	invalid := []string{
		"linux 6.10.1-1\n",
		"linux 6.10.1-1 => 6.10.2-1\n",
		"linux 6.10.1-1 -> 6.10.2-1 extra\n",
		"linux 1 -> 2 [ignored] extra\n",
		"linux 1 -> 2 [other]\n",
		"-bad 1 -> 2\n",
		"Bad 1 -> 2\n",
		".hidden 1 -> 2\n",
		"linux 1 -> 2\nbroken\n",
		"linux 1 -> 2\x00\n",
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
	runner.enqueue(Result{Stdout: "extra/python 3.12-1\n"}, nil)
	runner.enqueue(Result{Stdout: "Name            : linux\nVersion         : 6.10-1\n"}, nil)
	runner.enqueue(Result{Stdout: "bash 5.2-2\ncoreutils 9.5-1\n"}, nil)
	runner.enqueue(Result{Stdout: "linux 6.10-1 -> 6.10-2\nheld 1.0-1 -> 2.0-1 [ignored]\n"}, nil)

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

	termsOut, err := b.SearchTerms(ctx, []string{"python", "pip"})
	if err != nil {
		t.Fatalf("SearchTerms: %v", err)
	}
	if termsOut != "extra/python 3.12-1\n" {
		t.Errorf("SearchTerms stdout = %q", termsOut)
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
		{Name: "held", OldVersion: "1.0-1", NewVersion: "2.0-1", Ignored: true},
	}
	if !reflect.DeepEqual(upgradeable, wantUpgradeable) {
		t.Errorf("Upgradeable = %#v, want %#v", upgradeable, wantUpgradeable)
	}

	calls := runner.recordedCalls()
	wantCalls := []fakeCall{
		{name: "pacman", args: []string{"-Ss", "--color", "never", "--", `\^linux\$`}},
		{name: "pacman", args: []string{"-Ss", "--color", "never", "--", "python", "pip"}},
		{name: "pacman", args: []string{"-Si", "--color", "never", "--", "linux"}},
		{name: "pacman", args: []string{"-Q", "--color", "never"}},
		{name: "pacman", args: []string{"-Qu", "--color", "never"}},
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
	if _, err := b.SearchTerms(ctx, []string{"ok", "-bad"}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("SearchTerms invalid error = %v, want ErrInvalidArgument", err)
	}
	if _, err := b.Info(ctx, "-yu"); !errors.Is(err, ErrInvalidPackageName) {
		t.Errorf("Info invalid error = %v, want ErrInvalidPackageName", err)
	}
	if _, err := b.Install(ctx, nil, TransactionOptions{}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("Install empty error = %v, want ErrInvalidArgument", err)
	}
	if _, err := b.Install(ctx, []string{"bash", "--noconfirm"}, TransactionOptions{}); !errors.Is(err, ErrInvalidPackageName) {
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
		{"remove", func() (Result, error) { return b.Remove(ctx, []string{"bash"}, TransactionOptions{}) }},
		{"upgrade", func() (Result, error) { return b.Upgrade(ctx, TransactionOptions{}) }},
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

	if res, err := b.Install(ctx, []string{"bash"}, TransactionOptions{DryRun: true}); err != nil || res.Stdout != "dry run output\n" {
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
		{name: "pacman", args: []string{"-S", "--needed", "--color", "never", "--print", "--", "bash"}},
		{name: "pacman", args: []string{"-R", "--color", "never", "--print", "--", "bash"}},
		{name: "pacman", args: []string{"-Su", "--color", "never", "--print"}},
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Errorf("calls = %#v, want %#v", calls, wantCalls)
	}
	for _, c := range calls {
		assertNoForbiddenArgs(t, c.args)
	}
}

func TestBackendElevatedTransactionsUseClosedHelperOnly(t *testing.T) {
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

	res, err := b.Install(ctx, []string{"bash"}, TransactionOptions{})
	if err != nil || res.Stdout != "installed" {
		t.Fatalf("Install = (%#v, %v)", res, err)
	}
	res, err = b.Remove(ctx, []string{"bash", "zsh"}, TransactionOptions{})
	if err != nil || res.Stdout != "removed" {
		t.Fatalf("Remove = (%#v, %v)", res, err)
	}
	res, err = b.Upgrade(ctx, TransactionOptions{})
	if err != nil || res.Stdout != "upgraded" {
		t.Fatalf("Upgrade = (%#v, %v)", res, err)
	}

	if got := elevator.callCount(); got != 3 {
		t.Errorf("elevator calls = %d, want 3", got)
	}
	elevCalls := elevator.recordedCalls()
	wantElev := []fakeCall{
		{name: HelperPath, args: []string{"install", "bash"}},
		{name: HelperPath, args: []string{"remove", "bash", "zsh"}},
		{name: HelperPath, args: []string{"full-upgrade"}},
	}
	if !reflect.DeepEqual(elevCalls, wantElev) {
		t.Errorf("elevator calls = %#v, want %#v", elevCalls, wantElev)
	}

	calls := runner.recordedCalls()
	wantCalls := []fakeCall{
		{name: "sudo", args: []string{"--", HelperPath, "install", "bash"}},
		{name: "sudo", args: []string{"--", HelperPath, "remove", "bash", "zsh"}},
		{name: "sudo", args: []string{"--", HelperPath, "full-upgrade"}},
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Errorf("calls = %#v, want %#v", calls, wantCalls)
	}
	for _, c := range calls {
		assertNoForbiddenArgs(t, c.args)
		// Never direct "sudo pacman".
		if len(c.args) >= 2 && c.args[1] == "pacman" {
			t.Errorf("runner called direct pacman elevation: %#v", c)
		}
	}
}

func TestElevatorFunc(t *testing.T) {
	ctx := context.Background()
	runner := &fakeRunner{}
	runner.enqueue(Result{Stdout: "ok"}, nil)
	funcElev := ElevatorFunc(func(_ context.Context, r Runner, name string, args ...string) (Result, error) {
		return r.Run(ctx, name, append([]string{"custom"}, args...)...)
	})
	if _, err := funcElev.Run(ctx, runner, HelperPath, "install", "bash"); err != nil {
		t.Fatalf("ElevatorFunc: %v", err)
	}
	calls := runner.recordedCalls()
	wantCalls := []fakeCall{
		{name: HelperPath, args: []string{"custom", "install", "bash"}},
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Errorf("calls = %#v, want %#v", calls, wantCalls)
	}
	var nilFunc ElevatorFunc
	if _, err := nilFunc.Run(ctx, runner, HelperPath); !errors.Is(err, ErrInvalidArgument) {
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
		if !reflect.DeepEqual(cmdErr.Args, []string{"-Si", "--color", "never", "--", "nope"}) {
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
		if !reflect.DeepEqual(cmdErr.Args, []string{"-Q", "--color", "never"}) {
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
		_, err = b.Install(ctx, []string{"bash"}, TransactionOptions{})
		if !errors.Is(err, ErrCommandFailed) {
			t.Fatalf("Install error = %v, want ErrCommandFailed", err)
		}
		var cmdErr *CommandError
		if !errors.As(err, &cmdErr) {
			t.Fatalf("errors.As(*CommandError) = false for %v", err)
		}
		if cmdErr.Command != HelperPath || cmdErr.ExitCode != 1 {
			t.Errorf("CommandError = %+v", cmdErr)
		}
		if !reflect.DeepEqual(cmdErr.Args, []string{"install", "bash"}) {
			t.Errorf("CommandError.Args = %#v", cmdErr.Args)
		}
	})

	t.Run("transaction elevation error", func(t *testing.T) {
		sentinel := errors.New("elevation cancelled")
		runner := &fakeRunner{}
		elevator := &fakeElevator{override: func(context.Context, Runner, string, []string) (Result, error) {
			return Result{}, sentinel
		}}
		b, err := New(runner, elevator)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = b.Upgrade(ctx, TransactionOptions{})
		if !errors.Is(err, ErrCommandFailed) || !errors.Is(err, sentinel) {
			t.Fatalf("Upgrade error = %v, want ErrCommandFailed wrapping sentinel", err)
		}
		if got := runner.callCount(); got != 0 {
			t.Errorf("runner calls = %d, want 0 for elevator failure", got)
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
			want := "-Ss --color never -- " + query + "\n"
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

func TestWithCLocale(t *testing.T) {
	got := withCLocale([]string{"PATH=/usr/bin", "LC_ALL=en_US.UTF-8", "LANG=de_DE.UTF-8", "HOME=/home/u"})
	want := []string{"PATH=/usr/bin", "HOME=/home/u", "LC_ALL=C", "LANG=C"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("withCLocale = %#v, want %#v", got, want)
	}
}
