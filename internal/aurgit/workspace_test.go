package aurgit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"pscku/internal/aurreview"
)

const (
	testCommit    = "0123456789abcdef0123456789abcdef01234567"
	testCommitAlt = "abcdefabcdefabcdefabcdefabcdefabcdefabcd"
	oid1          = "1111111111111111111111111111111111111111"
	oid2          = "2222222222222222222222222222222222222222"
	oid3          = "3333333333333333333333333333333333333333"
	oid4          = "4444444444444444444444444444444444444444"
	oid5          = "5555555555555555555555555555555555555555"
	oid6          = "6666666666666666666666666666666666666666"
)

type fakeCall struct {
	dir         string
	env         []string
	args        []string
	maxStdout   int64
	maxStderr   int64
	hasDeadline bool
	timeout     time.Duration
}

type fakeRunner struct {
	mu    sync.Mutex
	calls []fakeCall
	fn    func(ctx context.Context, inv Invocation, call int) (Result, error)
}

func (f *fakeRunner) Run(ctx context.Context, inv Invocation) (Result, error) {
	call := fakeCall{
		dir:       inv.Dir,
		env:       append([]string(nil), inv.Env...),
		args:      append([]string(nil), inv.Args...),
		maxStdout: inv.MaxStdoutBytes,
		maxStderr: inv.MaxStderrBytes,
	}
	if dl, ok := ctx.Deadline(); ok {
		call.hasDeadline = true
		call.timeout = time.Until(dl)
	}
	f.mu.Lock()
	f.calls = append(f.calls, call)
	n := len(f.calls) - 1
	fn := f.fn
	f.mu.Unlock()
	if fn == nil {
		return Result{}, errors.New("fake runner: unexpected call")
	}
	return fn(ctx, inv, n)
}

func (f *fakeRunner) Calls() []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fakeCall, len(f.calls))
	copy(out, f.calls)
	return out
}

func (f *fakeRunner) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

func stripGitConfig(args []string) []string {
	i := 0
	for i+1 < len(args) && args[i] == "-c" {
		i += 2
	}
	if i >= len(args) {
		return nil
	}
	return args[i:]
}

func gitSubcmd(args []string) string {
	rest := stripGitConfig(args)
	if len(rest) == 0 {
		return ""
	}
	return rest[0]
}

func checkGitArgs(t *testing.T, got []string, wantSub ...string) {
	t.Helper()
	want := gitArgs(wantSub...)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("git args = %#v, want %#v", got, want)
	}
}

func checkWorkspaceEnv(t *testing.T, env []string, workspaceDir string) {
	t.Helper()
	want := []string{
		"PATH=/usr/bin",
		"HOME=" + filepath.Join(workspaceDir, "home"),
		"TMPDIR=" + filepath.Join(workspaceDir, "tmp"),
		"XDG_CONFIG_HOME=" + filepath.Join(workspaceDir, "config"),
		"LC_ALL=C",
		"LANG=C",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=/bin/false",
		"SSH_ASKPASS=/bin/false",
		"GIT_SSH_COMMAND=/bin/false",
		"GIT_PAGER=cat",
		"GIT_ALLOW_PROTOCOL=https",
	}
	if !reflect.DeepEqual(env, want) {
		t.Fatalf("controlled env = %#v, want %#v", env, want)
	}
}

func treeRecord(mode, typ, oid, path string) string {
	return mode + " " + typ + " " + oid + "\t" + path + "\x00"
}

func sha256HexString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func privateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod private temp dir: %v", err)
	}
	return dir
}

func newTestWorkspace(t *testing.T, fr Runner) *Workspace {
	t.Helper()
	w, err := newWorkspace("example", fr, privateTempDir(t))
	if err != nil {
		t.Fatalf("newWorkspace: %v", err)
	}
	w.commit = testCommit
	w.origin = CommitExplicit
	t.Cleanup(func() { _ = w.Close() })
	return w
}

func assertCode(t *testing.T, err error, want string) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("error = nil, want code %s", want)
	}
	var ae *Error
	if !errors.As(err, &ae) {
		t.Fatalf("error %v (%T) is not *Error, want code %s", err, err, want)
	}
	if ae.Code != want {
		t.Fatalf("code = %q, want %q (err=%v)", ae.Code, want, err)
	}
	return ae
}

func TestNewWorkspaceLayoutAndClose(t *testing.T) {
	fr := &fakeRunner{}
	root := t.TempDir()
	w, err := newWorkspace("example", fr, root)
	if err != nil {
		t.Fatalf("newWorkspace: %v", err)
	}
	if w.Pkgbase() != "example" {
		t.Fatalf("Pkgbase = %q", w.Pkgbase())
	}
	if filepath.Dir(w.Dir()) != root {
		t.Fatalf("workspace dir %q not directly under root %q", w.Dir(), root)
	}
	info, err := os.Lstat(w.Dir())
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("workspace dir mode/stat = %v, %v", info, err)
	}
	for _, sub := range []string{"home", "tmp", "config", "repo.git"} {
		p := filepath.Join(w.Dir(), sub)
		si, err := os.Lstat(p)
		if err != nil || !si.IsDir() || si.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode/stat = %v, %v", sub, si, err)
		}
	}
	checkWorkspaceEnv(t, w.env, w.Dir())
	if w.Commit() != "" || w.CommitOrigin() != "" {
		t.Fatalf("new workspace commit/origin = %q/%q, want empty", w.Commit(), w.CommitOrigin())
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Lstat(w.Dir()); !os.IsNotExist(err) {
		t.Fatalf("workspace still exists after Close: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := w.ReadTree(context.Background(), testCommit); CodeOf(err) != CodeRuntimeError {
		t.Fatalf("ReadTree after Close error = %v, want workspace closed", err)
	}
	if _, err := w.TryFetchCommit(context.Background(), testCommit); CodeOf(err) != CodeRuntimeError {
		t.Fatalf("TryFetchCommit after Close error = %v", err)
	}
	if _, err := w.ReadFile(context.Background(), testCommit, "PKGBUILD", 10); CodeOf(err) != CodeRuntimeError {
		t.Fatalf("ReadFile after Close error = %v", err)
	}
	if _, err := w.Materialize(context.Background(), filepath.Join(t.TempDir(), "dest"), testCommit); CodeOf(err) != CodeRuntimeError {
		t.Fatalf("Materialize after Close error = %v", err)
	}
}

func TestNilWorkspace(t *testing.T) {
	var w *Workspace
	if w.Pkgbase() != "" || w.Commit() != "" || w.CommitOrigin() != "" || w.Dir() != "" {
		t.Fatal("nil workspace accessors returned non-empty values")
	}
	if err := w.Close(); err != nil {
		t.Fatalf("nil workspace Close: %v", err)
	}
	if _, err := w.ReadTree(context.Background(), testCommit); CodeOf(err) != CodeRuntimeError {
		t.Fatalf("nil workspace ReadTree error = %v", err)
	}
	if _, err := w.ReadFile(context.Background(), testCommit, "PKGBUILD", 1); CodeOf(err) != CodeRuntimeError {
		t.Fatalf("nil workspace ReadFile error = %v", err)
	}
	if _, err := w.TryFetchCommit(context.Background(), testCommit); CodeOf(err) != CodeRuntimeError {
		t.Fatalf("nil workspace TryFetchCommit error = %v", err)
	}
	if _, err := w.Materialize(context.Background(), "/tmp/x", testCommit); CodeOf(err) != CodeRuntimeError {
		t.Fatalf("nil workspace Materialize error = %v", err)
	}
	var m *Materialized
	if err := m.Close(); err != nil {
		t.Fatalf("nil materialized Close: %v", err)
	}
}

func TestTryFetchCommit(t *testing.T) {
	url := aurGitURL("example")
	const fallbackRefspec = "+refs/heads/*:refs/pscku/heads/*"

	t.Run("local present does not fetch", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "rev-parse":
				return Result{Stdout: []byte(testCommit + "\n")}, nil
			case "cat-file":
				return Result{Stdout: []byte("commit\n")}, nil
			default:
				t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
				return Result{}, nil
			}
		}
		ok, err := w.TryFetchCommit(context.Background(), testCommit)
		if err != nil || !ok {
			t.Fatalf("TryFetchCommit = (%v,%v), want (true,nil)", ok, err)
		}
		calls := fr.Calls()
		if len(calls) != 2 {
			t.Fatalf("calls = %d, want 2", len(calls))
		}
		checkGitArgs(t, calls[0].args, "rev-parse", "--verify", "--end-of-options", testCommit+"^{commit}")
		checkGitArgs(t, calls[1].args, "cat-file", "-t", testCommit)
		checkWorkspaceEnv(t, calls[0].env, w.Dir())
		if calls[0].dir != filepath.Join(w.Dir(), "repo.git") {
			t.Fatalf("call dir = %q", calls[0].dir)
		}
	})

	t.Run("absent then exact fetch succeeds", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		fetched := false
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "rev-parse":
				if !fetched {
					return Result{ExitCode: 1}, nil
				}
				return Result{Stdout: []byte(testCommit + "\n")}, nil
			case "fetch":
				rest := stripGitConfig(inv.Args)
				if rest[len(rest)-1] != testCommit {
					t.Fatalf("unexpected fallback fetch args: %#v", rest)
				}
				fetched = true
				return Result{ExitCode: 0}, nil
			case "cat-file":
				return Result{Stdout: []byte("commit\n")}, nil
			default:
				t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
				return Result{}, nil
			}
		}
		ok, err := w.TryFetchCommit(context.Background(), testCommit)
		if err != nil || !ok {
			t.Fatalf("TryFetchCommit = (%v,%v), want (true,nil)", ok, err)
		}
		calls := fr.Calls()
		if len(calls) != 4 {
			t.Fatalf("calls = %d, want 4", len(calls))
		}
		checkGitArgs(t, calls[1].args,
			"fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--depth=1", "--", url, testCommit)
		if !calls[1].hasDeadline || calls[1].timeout > TimeoutFetch+2*time.Second || calls[1].timeout < TimeoutFetch-2*time.Second {
			t.Fatalf("fetch timeout = %v (has=%v), want ~%v", calls[1].timeout, calls[1].hasDeadline, TimeoutFetch)
		}
	})

	t.Run("exact fails fallback succeeds", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		fetched := false
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "rev-parse":
				if !fetched {
					return Result{ExitCode: 1}, nil
				}
				return Result{Stdout: []byte(testCommit + "\n")}, nil
			case "fetch":
				rest := stripGitConfig(inv.Args)
				last := rest[len(rest)-1]
				if last == testCommit {
					return Result{ExitCode: 1}, nil
				}
				if last != fallbackRefspec {
					t.Fatalf("unexpected fetch refspec %q", last)
				}
				fetched = true
				return Result{ExitCode: 0}, nil
			case "cat-file":
				return Result{Stdout: []byte("commit\n")}, nil
			default:
				t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
				return Result{}, nil
			}
		}
		ok, err := w.TryFetchCommit(context.Background(), testCommit)
		if err != nil || !ok {
			t.Fatalf("TryFetchCommit = (%v,%v), want (true,nil)", ok, err)
		}
		calls := fr.Calls()
		if len(calls) != 5 {
			t.Fatalf("calls = %d, want 5", len(calls))
		}
		checkGitArgs(t, calls[1].args,
			"fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--depth=1", "--", url, testCommit)
		checkGitArgs(t, calls[2].args,
			"fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--depth=1", "--", url, fallbackRefspec)
	})

	t.Run("both fetches fail commit absent", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "rev-parse":
				return Result{ExitCode: 1}, nil
			case "fetch":
				return Result{ExitCode: 1}, nil
			default:
				t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
				return Result{}, nil
			}
		}
		ok, err := w.TryFetchCommit(context.Background(), testCommit)
		if err != nil || ok {
			t.Fatalf("TryFetchCommit = (%v,%v), want (false,nil)", ok, err)
		}
		if calls := fr.Calls(); len(calls) != 4 {
			t.Fatalf("calls = %d, want 4", len(calls))
		}
	})

	t.Run("local non-commit object fails verification", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "rev-parse":
				return Result{Stdout: []byte(testCommit + "\n")}, nil
			case "cat-file":
				return Result{Stdout: []byte("blob\n")}, nil
			default:
				t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
				return Result{}, nil
			}
		}
		_, err := w.TryFetchCommit(context.Background(), testCommit)
		assertCode(t, err, CodeVerificationFailed)
	})

	t.Run("invalid commit rejected before runner", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		for _, bad := range []string{"", "abc", strings.ToUpper(testCommit), testCommit + "0", "g" + testCommit[1:]} {
			_, err := w.TryFetchCommit(context.Background(), bad)
			assertCode(t, err, CodeVerificationFailed)
		}
		if calls := fr.Calls(); len(calls) != 0 {
			t.Fatalf("calls = %d, want 0", len(calls))
		}
	})

	t.Run("cancellation", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := w.TryFetchCommit(ctx, testCommit)
		assertCode(t, err, CodeCancelled)
		if calls := fr.Calls(); len(calls) != 0 {
			t.Fatalf("calls on pre-canceled = %d, want 0", len(calls))
		}

		fr.Reset()
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "rev-parse":
				return Result{ExitCode: 1}, nil
			case "fetch":
				return Result{}, context.Canceled
			default:
				t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
				return Result{}, nil
			}
		}
		_, err = w.TryFetchCommit(context.Background(), testCommit)
		assertCode(t, err, CodeCancelled)
	})

	t.Run("runner error mapped upstream", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			if gitSubcmd(inv.Args) == "rev-parse" {
				return Result{ExitCode: 1}, nil
			}
			return Result{}, errors.New("boom secret output")
		}
		_, err := w.TryFetchCommit(context.Background(), testCommit)
		ae := assertCode(t, err, CodeUpstreamFailed)
		if strings.Contains(ae.Error(), "boom") || strings.Contains(ae.Error(), "secret") {
			t.Fatalf("error leaked runner detail: %v", ae)
		}
	})
}

func TestReadFile(t *testing.T) {
	entries := []byte(
		treeRecord("100644", "blob", oid1, "PKGBUILD") +
			treeRecord("100755", "blob", oid2, "bin/run") +
			treeRecord("100644", "blob", oid3, "PKGBUILD.other"))
	contents := map[string][]byte{
		oid1: []byte("pkgbuild-content"),
		oid2: []byte("#!/bin/sh\n"),
		oid3: []byte("other"),
	}
	fr := &fakeRunner{}
	w := newTestWorkspace(t, fr)
	fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
		switch gitSubcmd(inv.Args) {
		case "ls-tree":
			return Result{Stdout: entries}, nil
		case "cat-file":
			rest := stripGitConfig(inv.Args)
			if len(rest) != 3 || rest[1] != "blob" {
				t.Fatalf("unexpected cat-file args: %#v", rest)
			}
			data, ok := contents[rest[2]]
			if !ok {
				t.Fatalf("unknown oid %q", rest[2])
			}
			return Result{Stdout: data}, nil
		default:
			t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
			return Result{}, nil
		}
	}

	got, err := w.ReadFile(context.Background(), testCommit, "PKGBUILD", 1024)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != "pkgbuild-content" {
		t.Fatalf("ReadFile = %q", got)
	}
	calls := fr.Calls()
	if len(calls) != 2 {
		t.Fatalf("calls = %d, want 2", len(calls))
	}
	checkGitArgs(t, calls[0].args, "ls-tree", "-r", "-z", "--full-tree", testCommit)
	checkGitArgs(t, calls[1].args, "cat-file", "blob", oid1)
	if calls[0].maxStdout != MaxLsTreeBytes || calls[1].maxStdout != 1024 {
		t.Fatalf("bounds = (%d,%d), want (%d,1024)", calls[0].maxStdout, calls[1].maxStdout, MaxLsTreeBytes)
	}

	// Returned buffer is isolated from the fake's backing slice and subsequent calls.
	got[0] = 'X'
	got2, err := w.ReadFile(context.Background(), testCommit, "PKGBUILD", 1024)
	if err != nil {
		t.Fatalf("second ReadFile: %v", err)
	}
	if string(got2) != "pkgbuild-content" {
		t.Fatalf("second ReadFile = %q, want original content", got2)
	}
	if string(contents[oid1]) != "pkgbuild-content" {
		t.Fatal("ReadFile mutated fake content")
	}

	// Exact path match, not prefix.
	fr.Reset()
	_, err = w.ReadFile(context.Background(), testCommit, "PKG", 1024)
	assertCode(t, err, CodeReviewNotFound)
	if calls := fr.Calls(); len(calls) != 1 || gitSubcmd(calls[0].args) != "ls-tree" {
		t.Fatalf("prefix query calls = %#v, want one ls-tree", calls)
	}

	// Different exact path returns its own content.
	other, err := w.ReadFile(context.Background(), testCommit, "PKGBUILD.other", 1024)
	if err != nil || string(other) != "other" {
		t.Fatalf("ReadFile other = (%q,%v)", other, err)
	}

	// Bound too small.
	fr.Reset()
	_, err = w.ReadFile(context.Background(), testCommit, "PKGBUILD", 3)
	assertCode(t, err, CodeVerificationFailed)
	calls = fr.Calls()
	if len(calls) != 2 || calls[1].maxStdout != 3 {
		t.Fatalf("small-bound calls/max = %#v", calls)
	}

	// maxBytes is capped at MaxTreeBlobBytes.
	fr.Reset()
	_, err = w.ReadFile(context.Background(), testCommit, "PKGBUILD", MaxTreeBlobBytes+1000)
	if err != nil {
		t.Fatalf("capped ReadFile: %v", err)
	}
	calls = fr.Calls()
	if calls[1].maxStdout != MaxTreeBlobBytes {
		t.Fatalf("capped maxStdout = %d, want %d", calls[1].maxStdout, MaxTreeBlobBytes)
	}

	// Invalid inputs never invoke the runner.
	fr.Reset()
	_, err = w.ReadFile(context.Background(), testCommit, "PKGBUILD", 0)
	assertCode(t, err, CodeVerificationFailed)
	_, err = w.ReadFile(context.Background(), testCommit, "PKGBUILD", -1)
	assertCode(t, err, CodeVerificationFailed)
	_, err = w.ReadFile(context.Background(), testCommit, "../escape", 100)
	assertCode(t, err, CodeVerificationFailed)
	_, err = w.ReadFile(context.Background(), strings.ToUpper(testCommit), "PKGBUILD", 100)
	assertCode(t, err, CodeVerificationFailed)
	if calls := fr.Calls(); len(calls) != 0 {
		t.Fatalf("invalid input calls = %d, want 0", len(calls))
	}

	// Unsafe tree elsewhere rejects the read.
	fr.Reset()
	unsafe := []byte(treeRecord("100644", "blob", oid1, "PKGBUILD") + treeRecord("120000", "blob", oid2, "link"))
	fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
		if gitSubcmd(inv.Args) == "ls-tree" {
			return Result{Stdout: unsafe}, nil
		}
		t.Fatalf("cat-file called for unsafe tree")
		return Result{}, nil
	}
	_, err = w.ReadFile(context.Background(), testCommit, "PKGBUILD", 100)
	ae := assertCode(t, err, CodeVerificationFailed)
	if ae.Diagnostic != DiagnosticUnsafeTree {
		t.Fatalf("unsafe tree diagnostic = %q, want %q", ae.Diagnostic, DiagnosticUnsafeTree)
	}
	if calls := fr.Calls(); len(calls) != 1 {
		t.Fatalf("unsafe tree calls = %d, want 1", len(calls))
	}

	// cat-file failure.
	fr.Reset()
	fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
		if gitSubcmd(inv.Args) == "ls-tree" {
			return Result{Stdout: entries}, nil
		}
		return Result{ExitCode: 1}, nil
	}
	_, err = w.ReadFile(context.Background(), testCommit, "PKGBUILD", 100)
	assertCode(t, err, CodeVerificationFailed)

	// Cancellation before and during.
	fr.Reset()
	fr.fn = nil
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = w.ReadFile(ctx, testCommit, "PKGBUILD", 100)
	assertCode(t, err, CodeCancelled)
	if calls := fr.Calls(); len(calls) != 0 {
		t.Fatalf("pre-canceled calls = %d, want 0", len(calls))
	}
	fr.Reset()
	fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
		if gitSubcmd(inv.Args) == "ls-tree" {
			return Result{Stdout: entries}, nil
		}
		return Result{}, context.Canceled
	}
	_, err = w.ReadFile(context.Background(), testCommit, "PKGBUILD", 100)
	assertCode(t, err, CodeCancelled)
}

func TestMaterializeSuccess(t *testing.T) {
	files := []struct {
		mode string
		oid  string
		path string
		data string
	}{
		{"100755", oid2, "bin/run", "#!/bin/sh\necho hi\n"},
		{"100644", oid1, "PKGBUILD", "pkgname=example\n"},
		{"100644", oid3, "deep/a/b.txt", "nested\n"},
	}
	var ls strings.Builder
	contents := map[string][]byte{}
	for _, f := range files {
		ls.WriteString(treeRecord(f.mode, "blob", f.oid, f.path))
		contents[f.oid] = []byte(f.data)
	}
	fr := &fakeRunner{}
	w := newTestWorkspace(t, fr)
	fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
		switch gitSubcmd(inv.Args) {
		case "ls-tree":
			return Result{Stdout: []byte(ls.String())}, nil
		case "cat-file":
			rest := stripGitConfig(inv.Args)
			if len(rest) != 3 || rest[1] != "blob" {
				t.Fatalf("unexpected cat-file args: %#v", rest)
			}
			return Result{Stdout: contents[rest[2]]}, nil
		default:
			t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
			return Result{}, nil
		}
	}

	parent := privateTempDir(t)
	dest := filepath.Join(parent, "materialized")
	mat, err := w.Materialize(context.Background(), dest, testCommit)
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	if mat.Dir != dest {
		t.Fatalf("mat.Dir = %q, want %q", mat.Dir, dest)
	}
	wantFiles := []aurreview.File{
		{Path: "PKGBUILD", Mode: aurreview.ModeRegular, SHA256: sha256HexString("pkgname=example\n")},
		{Path: "bin/run", Mode: aurreview.ModeExecutable, SHA256: sha256HexString("#!/bin/sh\necho hi\n")},
		{Path: "deep/a/b.txt", Mode: aurreview.ModeRegular, SHA256: sha256HexString("nested\n")},
	}
	if !reflect.DeepEqual(mat.Files, wantFiles) {
		t.Fatalf("mat.Files = %#v, want %#v", mat.Files, wantFiles)
	}
	if tree := w.Tree(); tree.Commit != testCommit || len(tree.Files) != 3 {
		t.Fatalf("workspace Tree() = %#v", tree)
	}
	if info, err := os.Lstat(dest); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("dest mode/stat = %v, %v", info, err)
	}
	for _, relDir := range []string{"bin", "deep", "deep/a"} {
		info, err := os.Lstat(filepath.Join(dest, relDir))
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("dir %s mode/stat = %v, %v", relDir, info, err)
		}
	}
	expectedModes := map[string]os.FileMode{
		"PKGBUILD":     0o600,
		"bin/run":      0o700,
		"deep/a/b.txt": 0o600,
	}
	expectedData := map[string]string{
		"PKGBUILD":     "pkgname=example\n",
		"bin/run":      "#!/bin/sh\necho hi\n",
		"deep/a/b.txt": "nested\n",
	}
	for rel, wantMode := range expectedModes {
		p := filepath.Join(dest, rel)
		info, err := os.Lstat(p)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != wantMode {
			t.Fatalf("file %s mode/stat = %v, %v; want %v", rel, info, err, wantMode)
		}
		b, err := os.ReadFile(p)
		if err != nil || string(b) != expectedData[rel] {
			t.Fatalf("file %s content = %q, %v", rel, b, err)
		}
	}
	snap, err := aurreview.SnapshotFiles(dest)
	if err != nil || !reflect.DeepEqual(snap, mat.Files) {
		t.Fatalf("snapshot = %#v, %v; want %#v", snap, err, mat.Files)
	}
	// Verify materialize re-read each blob after the tree read.
	calls := fr.Calls()
	catCount := 0
	for _, c := range calls {
		if gitSubcmd(c.args) == "cat-file" {
			catCount++
		}
	}
	if catCount != 6 {
		t.Fatalf("cat-file calls = %d, want 6 (tree hash + materialize)", catCount)
	}

	if err := mat.Close(); err != nil {
		t.Fatalf("mat.Close: %v", err)
	}
	if _, err := os.Lstat(dest); !os.IsNotExist(err) {
		t.Fatalf("dest still exists after Close: %v", err)
	}
	if _, err := os.Stat(parent); err != nil {
		t.Fatalf("parent removed by Materialized.Close: %v", err)
	}
	if err := mat.Close(); err != nil {
		t.Fatalf("second mat.Close: %v", err)
	}
}

func TestMaterializeRejectsDestinations(t *testing.T) {
	fr := &fakeRunner{}
	w := newTestWorkspace(t, fr)
	fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
		t.Fatal("runner called despite destination rejection")
		return Result{}, nil
	}

	t.Run("existing directory untouched", func(t *testing.T) {
		parent := privateTempDir(t)
		dest := filepath.Join(parent, "dest")
		if err := os.Mkdir(dest, 0o700); err != nil {
			t.Fatal(err)
		}
		sentinel := filepath.Join(dest, "keep")
		if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := w.Materialize(context.Background(), dest, testCommit)
		assertCode(t, err, CodeVerificationFailed)
		if b, err := os.ReadFile(sentinel); err != nil || string(b) != "keep" {
			t.Fatalf("existing destination modified: %q, %v", b, err)
		}
	})

	t.Run("existing file untouched", func(t *testing.T) {
		parent := privateTempDir(t)
		dest := filepath.Join(parent, "dest")
		if err := os.WriteFile(dest, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := w.Materialize(context.Background(), dest, testCommit)
		assertCode(t, err, CodeVerificationFailed)
		if b, err := os.ReadFile(dest); err != nil || string(b) != "keep" {
			t.Fatalf("existing file modified: %q, %v", b, err)
		}
	})

	t.Run("symlink dest rejected untouched", func(t *testing.T) {
		parent := privateTempDir(t)
		target := filepath.Join(parent, "target")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		sentinel := filepath.Join(target, "keep")
		if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(parent, "link")
		if err := os.Symlink(target, dest); err != nil {
			t.Fatal(err)
		}
		_, err := w.Materialize(context.Background(), dest, testCommit)
		assertCode(t, err, CodeVerificationFailed)
		if info, err := os.Lstat(dest); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("symlink dest changed: %v, %v", info, err)
		}
		if b, err := os.ReadFile(sentinel); err != nil || string(b) != "keep" {
			t.Fatalf("symlink target modified: %q, %v", b, err)
		}
	})

	t.Run("non-private parent", func(t *testing.T) {
		parent := t.TempDir()
		if err := os.Chmod(parent, 0o755); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(parent, 0o700)
		dest := filepath.Join(parent, "dest")
		_, err := w.Materialize(context.Background(), dest, testCommit)
		assertCode(t, err, CodeVerificationFailed)
		if _, err := os.Lstat(dest); !os.IsNotExist(err) {
			t.Fatalf("dest created under non-private parent: %v", err)
		}
	})

	t.Run("symlink parent", func(t *testing.T) {
		base := t.TempDir()
		realParent := filepath.Join(base, "real")
		if err := os.Mkdir(realParent, 0o700); err != nil {
			t.Fatal(err)
		}
		linkParent := filepath.Join(base, "link")
		if err := os.Symlink(realParent, linkParent); err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(linkParent, "dest")
		_, err := w.Materialize(context.Background(), dest, testCommit)
		assertCode(t, err, CodeVerificationFailed)
		if _, err := os.Lstat(filepath.Join(realParent, "dest")); !os.IsNotExist(err) {
			t.Fatalf("dest created through symlink parent: %v", err)
		}
	})

	t.Run("missing parent", func(t *testing.T) {
		base := t.TempDir()
		dest := filepath.Join(base, "missing", "dest")
		_, err := w.Materialize(context.Background(), dest, testCommit)
		assertCode(t, err, CodeIOError)
		if _, err := os.Lstat(dest); !os.IsNotExist(err) {
			t.Fatalf("dest created despite missing parent: %v", err)
		}
	})

	t.Run("invalid destination and commit", func(t *testing.T) {
		_, err := w.Materialize(context.Background(), "/", testCommit)
		assertCode(t, err, CodeVerificationFailed)
		_, err = w.Materialize(context.Background(), "", testCommit)
		assertCode(t, err, CodeVerificationFailed)
		parent := t.TempDir()
		_, err = w.Materialize(context.Background(), filepath.Join(parent, "dest"), "short")
		assertCode(t, err, CodeVerificationFailed)
	})

	if calls := fr.Calls(); len(calls) != 0 {
		t.Fatalf("runner calls = %d, want 0", len(calls))
	}
}

func TestMaterializeCleanupOnErrors(t *testing.T) {
	good := []byte("good content\n")
	oneFileTree := []byte(treeRecord("100644", "blob", oid1, "PKGBUILD"))

	t.Run("content mismatch on second read cleans up", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		catCalls := 0
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "ls-tree":
				return Result{Stdout: oneFileTree}, nil
			case "cat-file":
				catCalls++
				if catCalls == 1 {
					return Result{Stdout: good}, nil
				}
				return Result{Stdout: []byte("tampered")}, nil
			default:
				t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
				return Result{}, nil
			}
		}
		parent := privateTempDir(t)
		dest := filepath.Join(parent, "dest")
		_, err := w.Materialize(context.Background(), dest, testCommit)
		assertCode(t, err, CodeVerificationFailed)
		if _, err := os.Lstat(dest); !os.IsNotExist(err) {
			t.Fatalf("dest not removed after mismatch: %v", err)
		}
		if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
			t.Fatalf("parent not clean: %v, %v", entries, err)
		}
	})

	t.Run("cat-file failure on second read cleans up", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		catCalls := 0
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "ls-tree":
				return Result{Stdout: oneFileTree}, nil
			case "cat-file":
				catCalls++
				if catCalls == 1 {
					return Result{Stdout: good}, nil
				}
				return Result{ExitCode: 1}, nil
			default:
				t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
				return Result{}, nil
			}
		}
		parent := privateTempDir(t)
		dest := filepath.Join(parent, "dest")
		_, err := w.Materialize(context.Background(), dest, testCommit)
		assertCode(t, err, CodeVerificationFailed)
		if _, err := os.Lstat(dest); !os.IsNotExist(err) {
			t.Fatalf("dest not removed after cat-file failure: %v", err)
		}
	})

	t.Run("unsafe tree never creates dest", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		unsafe := []byte(treeRecord("120000", "blob", oid2, "link"))
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			if gitSubcmd(inv.Args) == "ls-tree" {
				return Result{Stdout: unsafe}, nil
			}
			t.Fatalf("cat-file called")
			return Result{}, nil
		}
		parent := privateTempDir(t)
		dest := filepath.Join(parent, "dest")
		_, err := w.Materialize(context.Background(), dest, testCommit)
		ae := assertCode(t, err, CodeVerificationFailed)
		if ae.Diagnostic != DiagnosticUnsafeTree {
			t.Fatalf("diagnostic = %q", ae.Diagnostic)
		}
		if _, err := os.Lstat(dest); !os.IsNotExist(err) {
			t.Fatalf("dest created for unsafe tree: %v", err)
		}
	})

	t.Run("canceled before start", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		parent := privateTempDir(t)
		dest := filepath.Join(parent, "dest")
		_, err := w.Materialize(ctx, dest, testCommit)
		assertCode(t, err, CodeCancelled)
		if _, err := os.Lstat(dest); !os.IsNotExist(err) {
			t.Fatalf("dest created despite cancellation: %v", err)
		}
		if calls := fr.Calls(); len(calls) != 0 {
			t.Fatalf("calls = %d, want 0", len(calls))
		}
	})

	t.Run("canceled during materialize cleans up", func(t *testing.T) {
		fr := &fakeRunner{}
		w := newTestWorkspace(t, fr)
		catCalls := 0
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "ls-tree":
				return Result{Stdout: oneFileTree}, nil
			case "cat-file":
				catCalls++
				if catCalls == 1 {
					return Result{Stdout: good}, nil
				}
				return Result{}, context.Canceled
			default:
				t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
				return Result{}, nil
			}
		}
		parent := privateTempDir(t)
		dest := filepath.Join(parent, "dest")
		_, err := w.Materialize(context.Background(), dest, testCommit)
		assertCode(t, err, CodeCancelled)
		if _, err := os.Lstat(dest); !os.IsNotExist(err) {
			t.Fatalf("dest not removed after cancellation: %v", err)
		}
	})
}

func TestFilesEqualSnapshotMismatch(t *testing.T) {
	base := []aurreview.File{
		{Path: "A", Mode: "100644", SHA256: strings.Repeat("a", 64)},
		{Path: "B", Mode: "100755", SHA256: strings.Repeat("b", 64)},
	}
	if !filesEqual(base, append([]aurreview.File(nil), base...)) {
		t.Fatal("identical lists compared unequal")
	}
	diffPath := append([]aurreview.File(nil), base...)
	diffPath[1].Path = "C"
	if filesEqual(base, diffPath) {
		t.Fatal("path mismatch not detected")
	}
	diffMode := append([]aurreview.File(nil), base...)
	diffMode[1].Mode = "100644"
	if filesEqual(base, diffMode) {
		t.Fatal("mode mismatch not detected")
	}
	diffSHA := append([]aurreview.File(nil), base...)
	diffSHA[0].SHA256 = strings.Repeat("c", 64)
	if filesEqual(base, diffSHA) {
		t.Fatal("sha mismatch not detected")
	}
	order := []aurreview.File{base[1], base[0]}
	if filesEqual(base, order) {
		t.Fatal("order mismatch not detected")
	}
	if filesEqual(base, base[:1]) {
		t.Fatal("length mismatch not detected")
	}
}
