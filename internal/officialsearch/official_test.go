package officialsearch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// Compile-time check that the fake implements Runner. Tests use fake runners
// only and never execute pacman, a shell, or any host package-manager command.
var _ Runner = (*fakeRunner)(nil)

type fakeCall struct {
	name string
	args []string
}

type fakeResponse struct {
	result Result
	err    error
}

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

func mustService(t *testing.T, runner Runner, opts Options) *Service {
	t.Helper()
	s, err := New(runner, opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func assertReadOnlyCall(t *testing.T, call fakeCall) {
	t.Helper()
	if call.name != "pacman" {
		t.Fatalf("call name = %q, want pacman", call.name)
	}
	if len(call.args) < 3 {
		t.Fatalf("call args = %#v, want fixed read-only argv", call.args)
	}
	switch call.args[0] {
	case "-Q", "-Qu":
		if len(call.args) != 3 || call.args[1] != "--color" || call.args[2] != "never" {
			t.Fatalf("unexpected read-only argv = %#v", call.args)
		}
	case "-Ss", "-Si":
		if call.args[1] != "--color" || call.args[2] != "never" || len(call.args) < 4 || call.args[3] != "--" {
			t.Fatalf("unexpected read-only argv = %#v", call.args)
		}
	default:
		t.Fatalf("unexpected first pacman flag %q in %#v", call.args[0], call.args)
	}
	forbidden := map[string]bool{
		"-S": true, "-Syu": true, "-Sy": true, "-R": true, "-U": true, "-w": true,
		"-y": true, "--noconfirm": true, "--root": true, "--dbpath": true,
		"--config": true, "--cachedir": true, "--hookdir": true, "--gpgdir": true,
		"--logfile": true, "--overwrite": true, "--nodeps": true, "--noscriptlet": true,
	}
	for _, arg := range call.args[1:] {
		if forbidden[arg] || strings.HasPrefix(arg, "-Sy") {
			t.Errorf("forbidden mutation/refresh/override flag %q in %#v", arg, call.args)
		}
	}
}

func assertNoCalls(t *testing.T, runner *fakeRunner) {
	t.Helper()
	if got := runner.callCount(); got != 0 {
		t.Fatalf("runner calls = %d, want 0: %#v", got, runner.recordedCalls())
	}
}

func TestNewRequiresRunnerAndCopiesOptions(t *testing.T) {
	if s, err := New(nil, Options{}); s != nil || !errors.Is(err, ErrRunnerRequired) {
		t.Fatalf("New(nil) = (%#v, %v), want (nil, ErrRunnerRequired)", s, err)
	}
	runner := &fakeRunner{}
	order := []string{"core", "extra"}
	syncDBs := map[string]SyncDBMetadata{"core": {Revision: "r1"}}
	s, err := New(runner, Options{RepositoryOrder: order, SyncDatabases: syncDBs})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	order[0] = "mutated"
	syncDBs["core"] = SyncDBMetadata{Revision: "mutated"}
	if s.opts.RepositoryOrder[0] != "core" || s.opts.SyncDatabases["core"].Revision != "r1" {
		t.Fatalf("Options were not copied: %+v", s.opts)
	}
	var zero *Service
	if _, err := zero.Search(context.Background(), []string{"x"}); !errors.Is(err, ErrRunnerRequired) {
		t.Errorf("nil Service Search error = %v, want ErrRunnerRequired", err)
	}
}

func TestBuildArgsAreFixedReadOnly(t *testing.T) {
	searchArgs, err := BuildSearchArgs([]string{"foo", "a+b", "^x$", "a|b"})
	if err != nil {
		t.Fatalf("BuildSearchArgs: %v", err)
	}
	wantSearch := []string{"-Ss", "--color", "never", "--", "foo", `a\+b`, `\^x\$`, `a\|b`}
	if !reflect.DeepEqual(searchArgs, wantSearch) {
		t.Errorf("BuildSearchArgs = %#v, want %#v", searchArgs, wantSearch)
	}
	assertReadOnlyCall(t, fakeCall{name: "pacman", args: searchArgs})

	infoArgs, err := BuildInfoArgs([]string{"firefox", "extra/zsh"})
	if err != nil {
		t.Fatalf("BuildInfoArgs: %v", err)
	}
	wantInfo := []string{"-Si", "--color", "never", "--", "firefox", "extra/zsh"}
	if !reflect.DeepEqual(infoArgs, wantInfo) {
		t.Errorf("BuildInfoArgs = %#v, want %#v", infoArgs, wantInfo)
	}
	assertReadOnlyCall(t, fakeCall{name: "pacman", args: infoArgs})

	installedArgs := BuildInstalledArgs()
	wantInstalled := []string{"-Q", "--color", "never"}
	if !reflect.DeepEqual(installedArgs, wantInstalled) {
		t.Errorf("BuildInstalledArgs = %#v, want %#v", installedArgs, wantInstalled)
	}
	assertReadOnlyCall(t, fakeCall{name: "pacman", args: installedArgs})

	upgradeableArgs := BuildUpgradeableArgs()
	wantUpgradeable := []string{"-Qu", "--color", "never"}
	if !reflect.DeepEqual(upgradeableArgs, wantUpgradeable) {
		t.Errorf("BuildUpgradeableArgs = %#v, want %#v", upgradeableArgs, wantUpgradeable)
	}
	assertReadOnlyCall(t, fakeCall{name: "pacman", args: upgradeableArgs})

	if args, err := BuildSearchArgs(nil); !errors.Is(err, ErrInvalidArgument) || args != nil {
		t.Errorf("BuildSearchArgs(nil) = (%#v, %v), want (nil, ErrInvalidArgument)", args, err)
	}
	if args, err := BuildInfoArgs(nil); !errors.Is(err, ErrInvalidTarget) || args != nil {
		t.Errorf("BuildInfoArgs(nil) = (%#v, %v), want (nil, ErrInvalidTarget)", args, err)
	}
}

func TestValidationRejectsUnsafeInputsWithoutRunnerCalls(t *testing.T) {
	ctx := context.Background()
	runner := &fakeRunner{}
	s := mustService(t, runner, Options{})

	invalidSearchTerms := [][]string{
		nil,
		{},
		{""},
		{" "},
		{"--noconfirm"},
		{"-Sy"},
		{"-"},
		{".hidden"},
		{".*"},
		{"foo bar"},
		{"foo\tbar"},
		{"foo\nbar"},
		{"foo/bar"},
		{`foo\bar`},
		{"foo\x00bar"},
		{"foo\x7fbar"},
		{string([]byte{0xff, 'a'})},
		{strings.Repeat("a", maxSearchTermLen+1)},
		make([]string, maxSearchTerms+1),
	}
	for i, terms := range invalidSearchTerms {
		if i == len(invalidSearchTerms)-1 {
			for j := range terms {
				terms[j] = fmt.Sprintf("t%d", j)
			}
		}
		if data, err := s.Search(ctx, terms); !errors.Is(err, ErrInvalidArgument) || data.Items != nil {
			t.Errorf("Search(%#v) = (%#v, %v), want (zero, ErrInvalidArgument)", terms, data, err)
		}
	}

	invalidTargets := [][]string{
		nil,
		{},
		{""},
		{"--noconfirm"},
		{"-Syu"},
		{"--root=/tmp"},
		{"../etc/passwd"},
		{"/etc/passwd"},
		{"https://evil.example/pkg"},
		{"file:///tmp/pkg"},
		{"repo/../../etc"},
		{"foo bar"},
		{"foo\nbar"},
		{".hidden"},
		{"-"},
		{"foo>=1"},
		{"local/foo"},
		{"repo/"},
		{"/name"},
		{"r/r/name"},
		{"foo/bar baz"},
		{"repo/-pkg"},
		{"-repo/pkg"},
		{".repo/pkg"},
		{strings.Repeat("a", maxPackageNameLen+1)},
		make([]string, maxPackageTargets+1),
	}
	for i, targets := range invalidTargets {
		if i == len(invalidTargets)-1 {
			for j := range targets {
				targets[j] = fmt.Sprintf("p%d", j)
			}
		}
		if data, err := s.Info(ctx, targets); !errors.Is(err, ErrInvalidTarget) || data.Items != nil {
			t.Errorf("Info(%#v) = (%#v, %v), want (zero, ErrInvalidTarget)", targets, data, err)
		}
	}
	assertNoCalls(t, runner)

	// Valid names preserve case and accepted characters; invalid helpers reject.
	if err := ValidateTarget("A@b_c+1.2-3"); err != nil {
		t.Errorf("ValidateTarget valid = %v", err)
	}
	if err := ValidateTarget("extra/Firefox"); err != nil {
		t.Errorf("ValidateTarget repo-qualified valid = %v", err)
	}
	if err := ValidatePackageName("Bad/Name"); !errors.Is(err, ErrInvalidTarget) {
		t.Errorf("ValidatePackageName bad error = %v", err)
	}
	if err := ValidateSearchTerm("a|b"); err != nil {
		t.Errorf("ValidateSearchTerm metachar literal = %v", err)
	}
	if err := ValidateSearchTerm("-bad"); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("ValidateSearchTerm dash error = %v", err)
	}
}

const searchFixture = `extra/zeta 2.0-1
    Fast browser tool [a+b]
core/alpha 1.0-1
    Shell with pattern a+b literal
core/alpha-extra 1.5-1
    Browser extension for alpha
extra/alpha-browser 1.0-1
    Another alpha browser
core/falsepos 1.0-1
    quick package with regex aab
extra/dup 1.0-1
    alpha browser duplicate
core/dup 1.0-1
    alpha browser duplicate
`

func TestSearchLiteralANDAndDeterministicOrdering(t *testing.T) {
	ctx := context.Background()

	t.Run("literal AND over name and description with source ordering", func(t *testing.T) {
		runner := &fakeRunner{}
		runner.enqueue(Result{Stdout: searchFixture}, nil)
		s := mustService(t, runner, Options{RepositoryOrder: []string{"core", "extra"}})

		data, err := s.Search(ctx, []string{"ALPHA", "browser"})
		if err != nil {
			t.Fatalf("Search: %v", err)
		}
		gotKeys := make([]string, 0, len(data.Items))
		for _, item := range data.Items {
			gotKeys = append(gotKeys, item.Source.ID+"/"+item.Name+" "+item.Version)
			if item.Source.Kind != KindOfficial {
				t.Errorf("item source kind = %q, want official", item.Source.Kind)
			}
			if item.Arch != "unknown" {
				t.Errorf("search item arch = %q, want unknown (-Ss has no arch field)", item.Arch)
			}
			if item.Description == nil {
				t.Errorf("item %s description = nil, want value", item.Name)
			}
		}
		wantKeys := []string{
			"core/alpha-extra 1.5-1",
			"core/dup 1.0-1",
			"extra/alpha-browser 1.0-1",
			"extra/dup 1.0-1",
		}
		if !reflect.DeepEqual(gotKeys, wantKeys) {
			t.Fatalf("items = %#v, want %#v", gotKeys, wantKeys)
		}
		// Duplicate names from distinct sources remain distinct entries.
		if len(data.Items) != 4 {
			t.Errorf("len(items) = %d, want 4", len(data.Items))
		}
		calls := runner.recordedCalls()
		if len(calls) != 1 {
			t.Fatalf("calls = %#v, want 1", calls)
		}
		assertReadOnlyCall(t, calls[0])
		wantArgs := []string{"-Ss", "--color", "never", "--", "ALPHA", "browser"}
		if !reflect.DeepEqual(calls[0].args, wantArgs) {
			t.Errorf("search args = %#v, want %#v", calls[0].args, wantArgs)
		}
	})

	t.Run("ERE metacharacters are escaped and filtered literally", func(t *testing.T) {
		runner := &fakeRunner{}
		runner.enqueue(Result{Stdout: searchFixture}, nil)
		s := mustService(t, runner, Options{RepositoryOrder: []string{"core", "extra"}})

		data, err := s.Search(ctx, []string{"a+b"})
		if err != nil {
			t.Fatalf("Search: %v", err)
		}
		got := make([]string, 0, len(data.Items))
		for _, item := range data.Items {
			got = append(got, item.Source.ID+"/"+item.Name)
		}
		want := []string{"core/alpha", "extra/zeta"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("literal items = %#v, want %#v", got, want)
		}
		calls := runner.recordedCalls()
		wantArgs := []string{"-Ss", "--color", "never", "--", `a\+b`}
		if len(calls) != 1 || !reflect.DeepEqual(calls[0].args, wantArgs) {
			t.Fatalf("calls = %#v, want args %#v", calls, wantArgs)
		}
		assertReadOnlyCall(t, calls[0])
		// The fixture's "aab" false positive was filtered out by literal AND.
		for _, item := range data.Items {
			if item.Name == "falsepos" {
				t.Fatalf("literal filter kept regex false positive: %+v", item)
			}
		}
	})
}

func TestSearchNoMatchesIsSuccessfulEmpty(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		res  Result
	}{
		{
			name: "exit 1 empty stdout",
			res:  Result{ExitCode: 1},
		},
		{
			name: "exit 1 benign stderr",
			res:  Result{ExitCode: 1, Stderr: "error: no packages found\n"},
		},
		{
			name: "exit 0 filtered empty",
			res:  Result{Stdout: searchFixture},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeRunner{}
			runner.enqueue(tc.res, nil)
			s := mustService(t, runner, Options{})
			terms := []string{"no-such-package"}
			if tc.name == "exit 0 filtered empty" {
				terms = []string{"doesnotexist"}
			}
			data, err := s.Search(ctx, terms)
			if err != nil {
				t.Fatalf("Search: %v", err)
			}
			if data.Items == nil || len(data.Items) != 0 {
				t.Errorf("items = %#v, want non-nil empty", data.Items)
			}
			if data.Freshness == nil || len(data.Freshness) != 0 {
				t.Errorf("freshness = %#v, want non-nil empty", data.Freshness)
			}
			raw, err := json.Marshal(data)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(raw) != `{"items":[],"freshness":[]}` {
				t.Errorf("json = %s", raw)
			}
			calls := runner.recordedCalls()
			if len(calls) != 1 {
				t.Fatalf("calls = %#v, want 1", calls)
			}
			assertReadOnlyCall(t, calls[0])
		})
	}

	// A non-benign nonzero failure is never silently converted to empty success.
	runner := &fakeRunner{}
	runner.enqueue(Result{ExitCode: 1, Stderr: "error: failed to initialize alpm\n"}, nil)
	s := mustService(t, runner, Options{})
	if _, err := s.Search(ctx, []string{"alpha"}); !errors.Is(err, ErrCommandFailed) {
		t.Errorf("Search error = %v, want ErrCommandFailed", err)
	}
}

func TestInfoMappingInstalledOrderingAndDistinctEntries(t *testing.T) {
	ctx := context.Background()
	runner := &fakeRunner{}
	infoOutput := `Repository      : extra
Name            : alpha
Version         : 1.0-1
Description     : Extra shell
Architecture    : x86_64

Repository      : core
Name            : alpha
Version         : 1.0-2
Description     : Shell newer
Architecture    : x86_64

Repository      : core
Name            : alpha
Version         : 1.0-1
Description     : Shell any
Architecture    : any

Repository      : extra
Name            : zeta
Version         : 2.0-1
Architecture    : x86_64
`
	runner.enqueue(Result{Stdout: infoOutput}, nil)
	runner.enqueue(Result{Stdout: "alpha 0.9-1\n"}, nil)
	s := mustService(t, runner, Options{RepositoryOrder: []string{"core", "extra"}})

	data, err := s.Info(ctx, []string{"extra/zeta", "alpha"})
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	gotKeys := make([]string, 0, len(data.Items))
	for _, item := range data.Items {
		gotKeys = append(gotKeys, fmt.Sprintf("%s/%s %s %s", item.Source.ID, item.Name, item.Arch, item.Version))
	}
	wantKeys := []string{
		"core/alpha any 1.0-1",
		"core/alpha x86_64 1.0-2",
		"extra/alpha x86_64 1.0-1",
		"extra/zeta x86_64 2.0-1",
	}
	if !reflect.DeepEqual(gotKeys, wantKeys) {
		t.Fatalf("info order = %#v, want %#v", gotKeys, wantKeys)
	}
	for _, item := range data.Items {
		if item.Name == "alpha" {
			if !item.Installed || item.InstalledVersion == nil || *item.InstalledVersion != "0.9-1" {
				t.Errorf("alpha installed state = (%v, %v), want true/0.9-1", item.Installed, item.InstalledVersion)
			}
			if item.Description == nil || *item.Description == "" {
				t.Errorf("alpha description = %v, want non-empty", item.Description)
			}
			if item.Source.Kind != KindOfficial {
				t.Errorf("alpha source kind = %q", item.Source.Kind)
			}
		}
		if item.Name == "zeta" {
			if item.Installed || item.InstalledVersion != nil {
				t.Errorf("zeta installed state = (%v, %v), want false/nil", item.Installed, item.InstalledVersion)
			}
			if item.Description != nil {
				t.Errorf("zeta description = %q, want nil when absent", *item.Description)
			}
		}
	}

	calls := runner.recordedCalls()
	if len(calls) != 2 {
		t.Fatalf("calls = %#v, want 2", calls)
	}
	assertReadOnlyCall(t, calls[0])
	assertReadOnlyCall(t, calls[1])
	wantInfoArgs := []string{"-Si", "--color", "never", "--", "extra/zeta", "alpha"}
	if !reflect.DeepEqual(calls[0].args, wantInfoArgs) {
		t.Errorf("info args = %#v, want %#v", calls[0].args, wantInfoArgs)
	}
	wantQArgs := []string{"-Q", "--color", "never"}
	if !reflect.DeepEqual(calls[1].args, wantQArgs) {
		t.Errorf("installed args = %#v, want %#v", calls[1].args, wantQArgs)
	}
}

func TestInfoOptionInstalledSkipsQuery(t *testing.T) {
	ctx := context.Background()
	runner := &fakeRunner{}
	runner.enqueue(Result{Stdout: `Repository      : core
Name            : alpha
Version         : 1.0-1
Description     : Shell
Architecture    : x86_64
`}, nil)
	s := mustService(t, runner, Options{Installed: map[string]string{"alpha": "0.9-1"}})
	data, err := s.Info(ctx, []string{"alpha"})
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if len(data.Items) != 1 || !data.Items[0].Installed || data.Items[0].InstalledVersion == nil || *data.Items[0].InstalledVersion != "0.9-1" {
		t.Fatalf("items = %+v", data.Items)
	}
	if got := runner.callCount(); got != 1 {
		t.Errorf("runner calls = %d, want 1", got)
	}
}

func TestInfoMissingTargetsYieldTypedNotFound(t *testing.T) {
	ctx := context.Background()

	t.Run("command target not found", func(t *testing.T) {
		runner := &fakeRunner{}
		runner.enqueue(Result{ExitCode: 1, Stderr: "error: target not found: missing\n"}, nil)
		s := mustService(t, runner, Options{})
		data, err := s.Info(ctx, []string{"alpha", "missing"})
		if !errors.Is(err, ErrPackageNotFound) {
			t.Fatalf("error = %v, want ErrPackageNotFound", err)
		}
		if data.Items != nil || data.Freshness != nil {
			t.Errorf("data = %#v, want zero", data)
		}
		var notFound *PackageNotFoundError
		if !errors.As(err, &notFound) || notFound.Code() != "package.not_found" {
			t.Fatalf("error type = %#v, want *PackageNotFoundError with code", err)
		}
		if !reflect.DeepEqual(notFound.Targets, []string{"alpha", "missing"}) {
			t.Errorf("targets = %#v", notFound.Targets)
		}
		if got := runner.callCount(); got != 1 {
			t.Errorf("runner calls = %d, want 1 (no -Q after failure)", got)
		}
	})

	t.Run("partial output missing one requested target", func(t *testing.T) {
		runner := &fakeRunner{}
		runner.enqueue(Result{Stdout: `Repository      : core
Name            : alpha
Version         : 1.0-1
Architecture    : x86_64
`}, nil)
		s := mustService(t, runner, Options{})
		_, err := s.Info(ctx, []string{"alpha", "missing"})
		if !errors.Is(err, ErrPackageNotFound) {
			t.Fatalf("error = %v, want ErrPackageNotFound", err)
		}
		var notFound *PackageNotFoundError
		if !errors.As(err, &notFound) || !reflect.DeepEqual(notFound.Targets, []string{"missing"}) {
			t.Fatalf("notFound = %#v", notFound)
		}
		if got := runner.callCount(); got != 1 {
			t.Errorf("runner calls = %d, want 1", got)
		}
	})

	t.Run("repo-qualified target mismatch", func(t *testing.T) {
		runner := &fakeRunner{}
		runner.enqueue(Result{Stdout: `Repository      : core
Name            : alpha
Version         : 1.0-1
Architecture    : x86_64
`}, nil)
		s := mustService(t, runner, Options{})
		if _, err := s.Info(ctx, []string{"extra/alpha"}); !errors.Is(err, ErrPackageNotFound) {
			t.Fatalf("error = %v, want ErrPackageNotFound", err)
		}
	})

	t.Run("empty successful output is not found", func(t *testing.T) {
		runner := &fakeRunner{}
		runner.enqueue(Result{Stdout: ""}, nil)
		s := mustService(t, runner, Options{})
		if _, err := s.Info(ctx, []string{"alpha"}); !errors.Is(err, ErrPackageNotFound) {
			t.Fatalf("error = %v, want ErrPackageNotFound", err)
		}
	})

	t.Run("other command failure stays command failure", func(t *testing.T) {
		runner := &fakeRunner{}
		runner.enqueue(Result{ExitCode: 1, Stderr: "error: failed to initialize alpm\n"}, nil)
		s := mustService(t, runner, Options{})
		if _, err := s.Info(ctx, []string{"alpha"}); !errors.Is(err, ErrCommandFailed) || errors.Is(err, ErrPackageNotFound) {
			t.Fatalf("error = %v, want ErrCommandFailed only", err)
		}
	})
}

func TestListParsingSortingAndUnknownReason(t *testing.T) {
	ctx := context.Background()
	runner := &fakeRunner{}
	runner.enqueue(Result{Stdout: "zsh 5.9-1\nbash 5.2-2\n\n"}, nil)
	s := mustService(t, runner, Options{})
	data, err := s.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	want := []ListItem{
		{Name: "bash", Version: "5.2-2", Reason: ReasonUnknown},
		{Name: "zsh", Version: "5.9-1", Reason: ReasonUnknown},
	}
	if !reflect.DeepEqual(data.Items, want) {
		t.Fatalf("List items = %#v, want %#v", data.Items, want)
	}
	calls := runner.recordedCalls()
	if len(calls) != 1 {
		t.Fatalf("calls = %#v, want 1", calls)
	}
	assertReadOnlyCall(t, calls[0])
	if !reflect.DeepEqual(calls[0].args, []string{"-Q", "--color", "never"}) {
		t.Errorf("list args = %#v", calls[0].args)
	}

	emptyRunner := &fakeRunner{}
	emptyRunner.enqueue(Result{Stdout: ""}, nil)
	empty := mustService(t, emptyRunner, Options{})
	emptyData, err := empty.List(ctx)
	if err != nil {
		t.Fatalf("List empty: %v", err)
	}
	if emptyData.Items == nil || len(emptyData.Items) != 0 {
		t.Errorf("empty list items = %#v, want non-nil empty", emptyData.Items)
	}
}

func TestUpgradeableMappingIgnoredOrderingAndSources(t *testing.T) {
	ctx := context.Background()
	runner := &fakeRunner{}
	runner.enqueue(Result{Stdout: `linux 6.10-1 -> 6.10-2
held 1.0-1 -> 2.0-1 [ignored]
extra-pkg 1 -> 2
`}, nil)
	runner.enqueue(Result{Stdout: `Repository      : extra
Name            : linux
Version         : 6.10-2
Architecture    : x86_64

Repository      : core
Name            : held
Version         : 2.0-1
Architecture    : any

Repository      : core
Name            : extra-pkg
Version         : 2
Architecture    : x86_64
`}, nil)
	base := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	s := mustService(t, runner, Options{
		RepositoryOrder: []string{"core", "extra"},
		SyncDatabases: map[string]SyncDBMetadata{
			"core":  {FetchedAt: base, Revision: int64(3)},
			"extra": {FetchedAt: base, Revision: "r2"},
		},
		Now: func() time.Time { return base.Add(2 * time.Minute) },
	})

	data, err := s.Upgradeable(ctx)
	if err != nil {
		t.Fatalf("Upgradeable: %v", err)
	}
	wantItems := []UpgradeableItem{
		{
			Name:             "extra-pkg",
			CurrentVersion:   "1",
			CandidateVersion: "2",
			Source:           SourceRef{Kind: KindOfficial, ID: "core"},
			Ignored:          false,
		},
		{
			Name:             "held",
			CurrentVersion:   "1.0-1",
			CandidateVersion: "2.0-1",
			Source:           SourceRef{Kind: KindOfficial, ID: "core"},
			Ignored:          true,
		},
		{
			Name:             "linux",
			CurrentVersion:   "6.10-1",
			CandidateVersion: "6.10-2",
			Source:           SourceRef{Kind: KindOfficial, ID: "extra"},
			Ignored:          false,
		},
	}
	if !reflect.DeepEqual(data.Items, wantItems) {
		t.Fatalf("upgradeable items = %#v, want %#v", data.Items, wantItems)
	}
	if len(data.Freshness) != 2 || data.Freshness[0].Source.ID != "core" || data.Freshness[1].Source.ID != "extra" {
		t.Fatalf("freshness = %#v, want core then extra", data.Freshness)
	}
	if data.Freshness[0].Stale || data.Freshness[1].Stale {
		t.Errorf("freshness unexpectedly stale: %#v", data.Freshness)
	}

	calls := runner.recordedCalls()
	if len(calls) != 2 {
		t.Fatalf("calls = %#v, want 2", calls)
	}
	assertReadOnlyCall(t, calls[0])
	assertReadOnlyCall(t, calls[1])
	if !reflect.DeepEqual(calls[0].args, []string{"-Qu", "--color", "never"}) {
		t.Errorf("upgradeable args = %#v", calls[0].args)
	}
	wantEnrich := []string{"-Si", "--color", "never", "--", "extra-pkg", "held", "linux"}
	if !reflect.DeepEqual(calls[1].args, wantEnrich) {
		t.Errorf("source enrichment args = %#v, want %#v", calls[1].args, wantEnrich)
	}
}

func TestUpgradeableEmptyAndOptionSources(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	t.Run("benign exit 1 no upgrades preserves configured freshness", func(t *testing.T) {
		runner := &fakeRunner{}
		runner.enqueue(Result{ExitCode: 1, Stdout: "", Stderr: ""}, nil)
		s := mustService(t, runner, Options{
			RepositoryOrder: []string{"core"},
			SyncDatabases:   map[string]SyncDBMetadata{"core": {FetchedAt: base}},
			Now:             func() time.Time { return base.Add(120 * time.Second) },
		})
		data, err := s.Upgradeable(ctx)
		if err != nil {
			t.Fatalf("Upgradeable: %v", err)
		}
		if data.Items == nil || len(data.Items) != 0 {
			t.Errorf("items = %#v, want non-nil empty", data.Items)
		}
		if len(data.Freshness) != 1 || data.Freshness[0].Source.ID != "core" || data.Freshness[0].Stale {
			t.Errorf("freshness = %#v", data.Freshness)
		}
		if got := runner.callCount(); got != 1 {
			t.Errorf("runner calls = %d, want 1", got)
		}
	})

	t.Run("explicit package repository map avoids -Si enrichment", func(t *testing.T) {
		runner := &fakeRunner{}
		runner.enqueue(Result{Stdout: "linux 6.10-1 -> 6.10-2\n"}, nil)
		s := mustService(t, runner, Options{
			PackageRepositories: map[string]string{"linux": "extra"},
		})
		data, err := s.Upgradeable(ctx)
		if err != nil {
			t.Fatalf("Upgradeable: %v", err)
		}
		if len(data.Items) != 1 || data.Items[0].Source.ID != "extra" {
			t.Fatalf("items = %#v", data.Items)
		}
		if got := runner.callCount(); got != 1 {
			t.Errorf("runner calls = %d, want 1", got)
		}
	})
}

func TestFreshnessLabelsFromClockAndSyncMetadata(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	fixture := "extra/alpha 1.0-1\n    alpha package\n"

	runSearch := func(t *testing.T, opts Options) DataFreshness {
		t.Helper()
		runner := &fakeRunner{}
		runner.enqueue(Result{Stdout: fixture}, nil)
		s := mustService(t, runner, opts)
		data, err := s.Search(ctx, []string{"alpha"})
		if err != nil {
			t.Fatalf("Search: %v", err)
		}
		if len(data.Freshness) != 1 {
			t.Fatalf("freshness = %#v, want 1", data.Freshness)
		}
		return data.Freshness[0]
	}

	t.Run("fresh metadata with revision string", func(t *testing.T) {
		f := runSearch(t, Options{
			SyncDatabases: map[string]SyncDBMetadata{
				"extra": {FetchedAt: base, Revision: "rev-9"},
			},
			Now: func() time.Time { return base.Add(120 * time.Second) },
		})
		if f.Source != (SourceRef{Kind: KindOfficial, ID: "extra"}) {
			t.Errorf("source = %+v", f.Source)
		}
		if f.Offline || f.Stale || f.Revision != "rev-9" {
			t.Errorf("freshness flags/revision = %+v", f)
		}
		if f.FetchedAt == nil || *f.FetchedAt != "2026-12-20T10:00:00Z" {
			t.Errorf("fetched_at = %v", f.FetchedAt)
		}
		if f.AgeSeconds == nil || *f.AgeSeconds != 120 {
			t.Errorf("age_seconds = %v", f.AgeSeconds)
		}
	})

	t.Run("stale metadata with integer revision", func(t *testing.T) {
		f := runSearch(t, Options{
			SyncDatabases: map[string]SyncDBMetadata{
				"extra": {FetchedAt: base, Revision: int64(42)},
			},
			Now: func() time.Time { return base.Add(25 * time.Hour) },
		})
		if !f.Stale || f.Offline {
			t.Errorf("freshness flags = %+v", f)
		}
		if f.Revision != int64(42) {
			t.Errorf("revision = %#v, want int64(42)", f.Revision)
		}
		if f.AgeSeconds == nil || *f.AgeSeconds != 90000 {
			t.Errorf("age_seconds = %v, want 90000", f.AgeSeconds)
		}
	})

	t.Run("clock rollback is unknown age and stale", func(t *testing.T) {
		f := runSearch(t, Options{
			SyncDatabases: map[string]SyncDBMetadata{"extra": {FetchedAt: base}},
			Now:           func() time.Time { return base.Add(-time.Second) },
		})
		if !f.Stale {
			t.Errorf("stale = false, want true on clock rollback")
		}
		if f.FetchedAt == nil || *f.FetchedAt != "2026-12-20T10:00:00Z" {
			t.Errorf("fetched_at = %v", f.FetchedAt)
		}
		if f.AgeSeconds != nil {
			t.Errorf("age_seconds = %v, want nil", f.AgeSeconds)
		}
	})

	t.Run("offline is stale even with fresh metadata", func(t *testing.T) {
		f := runSearch(t, Options{
			Offline:       true,
			SyncDatabases: map[string]SyncDBMetadata{"extra": {FetchedAt: base}},
			Now:           func() time.Time { return base.Add(120 * time.Second) },
		})
		if !f.Offline || !f.Stale {
			t.Errorf("freshness flags = %+v, want offline=true stale=true", f)
		}
		if f.AgeSeconds == nil || *f.AgeSeconds != 120 {
			t.Errorf("age_seconds = %v, want 120", f.AgeSeconds)
		}
	})

	t.Run("missing metadata is unknown and stale", func(t *testing.T) {
		f := runSearch(t, Options{
			Now: func() time.Time { return base },
		})
		if !f.Stale || f.Offline {
			t.Errorf("freshness flags = %+v", f)
		}
		if f.FetchedAt != nil || f.Revision != nil || f.AgeSeconds != nil {
			t.Errorf("unknown metadata = %+v, want nil fetched/revision/age", f)
		}
	})

	t.Run("zero fetched time is unknown and stale", func(t *testing.T) {
		f := runSearch(t, Options{
			SyncDatabases: map[string]SyncDBMetadata{"extra": {Revision: "r1"}},
			Now:           func() time.Time { return base },
		})
		if !f.Stale || f.FetchedAt != nil || f.AgeSeconds != nil || f.Revision != "r1" {
			t.Errorf("freshness = %+v", f)
		}
	})

	t.Run("custom stale threshold", func(t *testing.T) {
		f := runSearch(t, Options{
			StaleAfter:    60 * time.Second,
			SyncDatabases: map[string]SyncDBMetadata{"extra": {FetchedAt: base}},
			Now:           func() time.Time { return base.Add(120 * time.Second) },
		})
		if !f.Stale {
			t.Errorf("stale = false, want true past custom threshold")
		}
	})
}

func TestMalformedOutputsYieldInvalidOutput(t *testing.T) {
	ctx := context.Background()

	t.Run("search", func(t *testing.T) {
		outputs := []string{
			"not-a-header\n",
			"core/alpha\n",
			"core/alpha 1.0-1 extra\n",
			"    orphan description\n",
			"core/-bad 1.0-1\n    desc\n",
			"local/alpha 1.0-1\n    desc\n",
			"core/alpha 1.0-1\n    good\x00bad\n",
		}
		for _, output := range outputs {
			runner := &fakeRunner{}
			runner.enqueue(Result{Stdout: output}, nil)
			s := mustService(t, runner, Options{})
			if _, err := s.Search(ctx, []string{"alpha"}); !errors.Is(err, ErrInvalidOutput) {
				t.Errorf("Search output %q error = %v, want ErrInvalidOutput", output, err)
			}
		}
	})

	t.Run("info", func(t *testing.T) {
		outputs := []string{
			"Repository      : extra\nName            : alpha\nVersion         : 1.0-1\n",
			"garbage line\n",
			"Repository      : extra\nRepository      : extra\nName : alpha\nVersion : 1.0-1\nArchitecture : x86_64\n",
			"  continuation\n",
			"Repository      : extra\nName            : alpha\nVersion         : 1.0-1\nArchitecture    : bad arch\n",
			"Repository      : extra\nName            : alpha\nVersion         : 1.0-1\nArchitecture    : x86_64\x00\n",
		}
		for _, output := range outputs {
			runner := &fakeRunner{}
			runner.enqueue(Result{Stdout: output}, nil)
			s := mustService(t, runner, Options{})
			if _, err := s.Info(ctx, []string{"alpha"}); !errors.Is(err, ErrInvalidOutput) {
				t.Errorf("Info output %q error = %v, want ErrInvalidOutput", output, err)
			}
		}
	})

	t.Run("list", func(t *testing.T) {
		outputs := []string{
			"bash\n",
			"bash 1.0 extra\n",
			"-bad 1.0\n",
			"bash 1.0\x00\n",
			"bash 1.0\nbroken\n",
		}
		for _, output := range outputs {
			runner := &fakeRunner{}
			runner.enqueue(Result{Stdout: output}, nil)
			s := mustService(t, runner, Options{})
			if _, err := s.List(ctx); !errors.Is(err, ErrInvalidOutput) {
				t.Errorf("List output %q error = %v, want ErrInvalidOutput", output, err)
			}
		}
	})

	t.Run("upgradeable", func(t *testing.T) {
		outputs := []string{
			"linux 1 -> 2 extra\n",
			"linux 1 => 2\n",
			"linux 1 -> 2 [other]\n",
			"-bad 1 -> 2\n",
			"linux 1 -> 2\nbroken\n",
			"linux 1 -> 2\x00\n",
		}
		for _, output := range outputs {
			runner := &fakeRunner{}
			runner.enqueue(Result{Stdout: output}, nil)
			s := mustService(t, runner, Options{PackageRepositories: map[string]string{}})
			if _, err := s.Upgradeable(ctx); !errors.Is(err, ErrInvalidOutput) {
				t.Errorf("Upgradeable output %q error = %v, want ErrInvalidOutput", output, err)
			}
		}
	})
}

func TestCommandFailurePropagation(t *testing.T) {
	ctx := context.Background()

	t.Run("runner error wraps sentinel and argv", func(t *testing.T) {
		sentinel := errors.New("exec boom")
		runner := &fakeRunner{}
		runner.enqueue(Result{}, sentinel)
		s := mustService(t, runner, Options{})
		_, err := s.Search(ctx, []string{"alpha"})
		if !errors.Is(err, ErrCommandFailed) || !errors.Is(err, sentinel) {
			t.Fatalf("error = %v, want ErrCommandFailed wrapping sentinel", err)
		}
		var cmdErr *CommandError
		if !errors.As(err, &cmdErr) {
			t.Fatalf("errors.As(*CommandError) = false for %v", err)
		}
		if cmdErr.Command != "pacman" || cmdErr.Err != sentinel {
			t.Errorf("CommandError = %+v", cmdErr)
		}
		wantArgs := []string{"-Ss", "--color", "never", "--", "alpha"}
		if !reflect.DeepEqual(cmdErr.Args, wantArgs) {
			t.Errorf("CommandError.Args = %#v, want %#v", cmdErr.Args, wantArgs)
		}
	})

	t.Run("nonzero exit from each operation", func(t *testing.T) {
		cases := []struct {
			name string
			run  func(s *Service) error
		}{
			{"search", func(s *Service) error { _, err := s.Search(ctx, []string{"alpha"}); return err }},
			{"info", func(s *Service) error { _, err := s.Info(ctx, []string{"alpha"}); return err }},
			{"list", func(s *Service) error { _, err := s.List(ctx); return err }},
			{"upgradeable", func(s *Service) error { _, err := s.Upgradeable(ctx); return err }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				runner := &fakeRunner{}
				runner.enqueue(Result{ExitCode: 1, Stderr: "error: database is locked\n"}, nil)
				s := mustService(t, runner, Options{})
				err := tc.run(s)
				if !errors.Is(err, ErrCommandFailed) {
					t.Fatalf("error = %v, want ErrCommandFailed", err)
				}
				var cmdErr *CommandError
				if !errors.As(err, &cmdErr) || cmdErr.ExitCode != 1 || cmdErr.Stderr == "" {
					t.Fatalf("CommandError = %#v", cmdErr)
				}
			})
		}
	})
}

func TestFreshnessOrderingFollowsRepositoryOrder(t *testing.T) {
	ctx := context.Background()
	runner := &fakeRunner{}
	runner.enqueue(Result{Stdout: `extra/beta 1.0-1
    beta alpha
core/alpha 1.0-1
    alpha beta
`}, nil)
	base := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	s := mustService(t, runner, Options{
		RepositoryOrder: []string{"core", "extra"},
		SyncDatabases: map[string]SyncDBMetadata{
			"core":  {FetchedAt: base, Revision: "core-rev"},
			"extra": {FetchedAt: base, Revision: "extra-rev"},
		},
		Now: func() time.Time { return base.Add(10 * time.Second) },
	})
	data, err := s.Search(ctx, []string{"alpha", "beta"})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(data.Items) != 2 || data.Items[0].Source.ID != "core" || data.Items[1].Source.ID != "extra" {
		t.Fatalf("items = %#v", data.Items)
	}
	if len(data.Freshness) != 2 || data.Freshness[0].Source.ID != "core" || data.Freshness[1].Source.ID != "extra" {
		t.Fatalf("freshness = %#v", data.Freshness)
	}
}
