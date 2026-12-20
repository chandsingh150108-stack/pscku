package aurgit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func assertDirEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	if len(entries) != 0 {
		t.Fatalf("directory %q not empty after cleanup: %v", dir, entries)
	}
}

func TestResolveHeadSuccessAndPrivateCleanup(t *testing.T) {
	cases := []struct {
		name string
		sha  string
	}{
		{"sha40", strings.Repeat("a", 40)},
		{"sha64", strings.Repeat("b", 64)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fr := &fakeRunner{}
			fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
				info, err := os.Lstat(inv.Dir)
				if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
					t.Fatalf("runner dir %q mode/stat = %v, %v", inv.Dir, info, err)
				}
				for _, sub := range []string{"home", "tmp", "config"} {
					si, err := os.Lstat(filepath.Join(inv.Dir, sub))
					if err != nil || !si.IsDir() || si.Mode().Perm() != 0o700 {
						t.Fatalf("subdir %s mode/stat = %v, %v", sub, si, err)
					}
				}
				return Result{Stdout: []byte(tc.sha + "\tHEAD\n")}, nil
			}
			f := &Fetcher{Runner: fr}
			got, err := f.ResolveHead(context.Background(), "example")
			if err != nil {
				t.Fatalf("ResolveHead: %v", err)
			}
			if got != tc.sha {
				t.Fatalf("ResolveHead = %q, want %q", got, tc.sha)
			}
			calls := fr.Calls()
			if len(calls) != 1 {
				t.Fatalf("calls = %d, want 1", len(calls))
			}
			call := calls[0]
			checkGitArgs(t, call.args, "ls-remote", "--", "https://aur.archlinux.org/example.git", "HEAD")
			checkWorkspaceEnv(t, call.env, call.dir)
			if !call.hasDeadline || call.timeout < TimeoutLSRemote-2*time.Second || call.timeout > TimeoutLSRemote+2*time.Second {
				t.Fatalf("ls-remote timeout = %v (has=%v), want ~%v", call.timeout, call.hasDeadline, TimeoutLSRemote)
			}
			if _, err := os.Lstat(call.dir); !os.IsNotExist(err) {
				t.Fatalf("private resolve directory %q not removed: %v", call.dir, err)
			}
		})
	}
}

func TestResolveHeadControlledEnvExcludesCaller(t *testing.T) {
	t.Setenv("HOME", "/evil/home")
	t.Setenv("GIT_CONFIG_GLOBAL", "/evil/config")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
	t.Setenv("SSH_AUTH_SOCK", "/evil/sock")
	sha := strings.Repeat("c", 40)
	fr := &fakeRunner{}
	fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
		for _, entry := range inv.Env {
			if strings.Contains(entry, "/evil/") || strings.HasPrefix(entry, "HTTP_PROXY=") || strings.HasPrefix(entry, "SSH_AUTH_SOCK=") {
				t.Fatalf("inherited ambient environment entry %q", entry)
			}
		}
		return Result{Stdout: []byte(sha + "\tHEAD\n")}, nil
	}
	f := NewFetcher(fr)
	if f.Runner != fr {
		t.Fatal("NewFetcher did not store runner")
	}
	if _, err := f.ResolveHead(context.Background(), "example"); err != nil {
		t.Fatalf("ResolveHead: %v", err)
	}
	calls := fr.Calls()
	checkWorkspaceEnv(t, calls[0].env, calls[0].dir)
}

func TestResolveHeadFailures(t *testing.T) {
	sha := strings.Repeat("a", 40)
	badOutputs := [][]byte{
		nil,
		[]byte("\n"),
		[]byte(sha + "\tHEAD\n" + sha + "\tHEAD\n"),
		[]byte(strings.ToUpper(sha) + "\tHEAD\n"),
		[]byte(sha[:39] + "\tHEAD\n"),
		[]byte(sha + "0\tHEAD\n"),
		[]byte("g" + sha[1:] + "\tHEAD\n"),
		[]byte(sha + "\trefs/heads/main\n"),
		[]byte(sha + " HEAD\n"),
		[]byte(sha + "\tHEAD extra\n"),
		[]byte("\tHEAD\n"),
		[]byte("SENSITIVE" + sha + "\tHEAD\n"),
	}
	for i, out := range badOutputs {
		fr := &fakeRunner{}
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			return Result{Stdout: out}, nil
		}
		f := &Fetcher{Runner: fr}
		_, err := f.ResolveHead(context.Background(), "example")
		ae := assertCode(t, err, CodeUpstreamFailed)
		if strings.Contains(ae.Error(), "SENSITIVE") {
			t.Fatalf("bad output %d leaked detail: %v", i, ae)
		}
		if ae.Pkgbase != "example" {
			t.Fatalf("bad output %d Pkgbase = %q", i, ae.Pkgbase)
		}
		if calls := fr.Calls(); len(calls) != 1 {
			t.Fatalf("bad output %d calls = %d, want 1", i, len(calls))
		} else if _, err := os.Lstat(calls[0].dir); !os.IsNotExist(err) {
			t.Fatalf("bad output %d temp directory not cleaned: %v", i, err)
		}
	}

	t.Run("nonzero exit", func(t *testing.T) {
		fr := &fakeRunner{}
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			return Result{ExitCode: 128, Stderr: []byte("SENSITIVE stderr")}, nil
		}
		_, err := (&Fetcher{Runner: fr}).ResolveHead(context.Background(), "example")
		ae := assertCode(t, err, CodeUpstreamFailed)
		if strings.Contains(ae.Error(), "SENSITIVE") {
			t.Fatalf("nonzero exit leaked stderr: %v", ae)
		}
		if calls := fr.Calls(); len(calls) != 1 {
			t.Fatalf("calls = %d", len(calls))
		} else if _, err := os.Lstat(calls[0].dir); !os.IsNotExist(err) {
			t.Fatalf("temp dir not cleaned: %v", err)
		}
	})

	t.Run("runner errors", func(t *testing.T) {
		fr := &fakeRunner{}
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			return Result{}, &Error{Code: CodeMissingTool, Reason: "git unavailable"}
		}
		_, err := (&Fetcher{Runner: fr}).ResolveHead(context.Background(), "example")
		assertCode(t, err, CodeMissingTool)

		fr = &fakeRunner{}
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			return Result{}, errors.New("boom SENSITIVE")
		}
		_, err = (&Fetcher{Runner: fr}).ResolveHead(context.Background(), "example")
		ae := assertCode(t, err, CodeUpstreamFailed)
		if strings.Contains(ae.Error(), "SENSITIVE") {
			t.Fatalf("runner error leaked detail: %v", ae)
		}
	})

	t.Run("cancellation", func(t *testing.T) {
		fr := &fakeRunner{}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := (&Fetcher{Runner: fr}).ResolveHead(ctx, "example")
		assertCode(t, err, CodeCancelled)
		if calls := fr.Calls(); len(calls) != 0 {
			t.Fatalf("pre-cancel calls = %d, want 0", len(calls))
		}

		fr = &fakeRunner{}
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			return Result{}, context.Canceled
		}
		_, err = (&Fetcher{Runner: fr}).ResolveHead(context.Background(), "example")
		assertCode(t, err, CodeCancelled)
		if calls := fr.Calls(); len(calls) != 1 {
			t.Fatalf("cancel calls = %d", len(calls))
		} else if _, err := os.Lstat(calls[0].dir); !os.IsNotExist(err) {
			t.Fatalf("cancel temp dir not cleaned: %v", err)
		}

		fr = &fakeRunner{}
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			return Result{}, context.DeadlineExceeded
		}
		_, err = (&Fetcher{Runner: fr}).ResolveHead(context.Background(), "example")
		assertCode(t, err, CodeCancelled)
	})

	t.Run("invalid package and nil context", func(t *testing.T) {
		fr := &fakeRunner{}
		for _, bad := range []string{"", "../evil", "-bad", ".bad", "has space", "a/b"} {
			_, err := (&Fetcher{Runner: fr}).ResolveHead(context.Background(), bad)
			assertCode(t, err, CodeVerificationFailed)
		}
		_, err := (&Fetcher{Runner: fr}).ResolveHead(context.Background(), "example")
		if err == nil {
			t.Fatal("expected runner error with nil fn")
		}
		fr.Reset()
		fr.fn = nil
		// nil context is rejected before any runner call.
		_, err = (&Fetcher{Runner: fr}).ResolveHead(nil, "example") //nolint:staticcheck
		assertCode(t, err, CodeRuntimeError)
		if calls := fr.Calls(); len(calls) != 0 {
			t.Fatalf("invalid calls = %d, want 0", len(calls))
		}
	})
}

func TestResolveHeadHonorsEarlierCallerDeadline(t *testing.T) {
	sha := strings.Repeat("d", 40)
	fr := &fakeRunner{}
	fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
		return Result{Stdout: []byte(sha + "\tHEAD\n")}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := (&Fetcher{Runner: fr}).ResolveHead(ctx, "example"); err != nil {
		t.Fatalf("ResolveHead: %v", err)
	}
	calls := fr.Calls()
	if !calls[0].hasDeadline || calls[0].timeout > 6*time.Second || calls[0].timeout <= 0 {
		t.Fatalf("timeout = %v (has=%v), want <=~5s", calls[0].timeout, calls[0].hasDeadline)
	}
}

func TestFetchExplicitSuccess(t *testing.T) {
	t.Setenv("GIT_DIR", "/evil/git")
	t.Setenv("GIT_CONFIG_GLOBAL", "/evil/config")
	t.Setenv("SSH_AUTH_SOCK", "/evil/sock")
	url := "https://aur.archlinux.org/example.git"
	fr := &fakeRunner{}
	fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
		switch gitSubcmd(inv.Args) {
		case "init":
			return Result{ExitCode: 0}, nil
		case "fetch":
			return Result{ExitCode: 0}, nil
		case "rev-parse":
			return Result{Stdout: []byte(testCommit + "\n")}, nil
		case "cat-file":
			return Result{Stdout: []byte("commit\n")}, nil
		default:
			t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
			return Result{}, nil
		}
	}
	root := privateTempDir(t)
	ws, err := (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{
		Pkgbase: "example",
		Commit:  testCommit,
		Root:    root,
	})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if ws.Pkgbase() != "example" || ws.Commit() != testCommit || ws.CommitOrigin() != CommitExplicit {
		t.Fatalf("workspace = (%q,%q,%q)", ws.Pkgbase(), ws.Commit(), ws.CommitOrigin())
	}
	if filepath.Dir(ws.Dir()) != root {
		t.Fatalf("workspace dir %q not under root %q", ws.Dir(), root)
	}
	if info, err := os.Lstat(ws.Dir()); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("workspace mode/stat = %v, %v", info, err)
	}
	repoDir := filepath.Join(ws.Dir(), "repo.git")
	calls := fr.Calls()
	if len(calls) != 4 {
		t.Fatalf("calls = %d, want 4", len(calls))
	}
	for i, call := range calls {
		if call.dir != repoDir {
			t.Fatalf("call %d dir = %q, want %q", i, call.dir, repoDir)
		}
		checkWorkspaceEnv(t, call.env, ws.Dir())
		if !call.hasDeadline {
			t.Fatalf("call %d missing deadline", i)
		}
	}
	checkGitArgs(t, calls[0].args, "init", "--bare", "--quiet")
	checkGitArgs(t, calls[1].args,
		"fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--depth=1", "--", url, testCommit)
	checkGitArgs(t, calls[2].args, "rev-parse", "--verify", "--end-of-options", testCommit+"^{commit}")
	checkGitArgs(t, calls[3].args, "cat-file", "-t", testCommit)
	if calls[0].timeout < TimeoutLocal-2*time.Second || calls[0].timeout > TimeoutLocal+2*time.Second {
		t.Fatalf("init timeout = %v", calls[0].timeout)
	}
	if calls[1].timeout < TimeoutFetch-2*time.Second || calls[1].timeout > TimeoutFetch+2*time.Second {
		t.Fatalf("fetch timeout = %v", calls[1].timeout)
	}
	if calls[2].timeout < TimeoutLocal-2*time.Second || calls[2].timeout > TimeoutLocal+2*time.Second {
		t.Fatalf("rev-parse timeout = %v", calls[2].timeout)
	}
	if calls[3].timeout < TimeoutLocal-2*time.Second || calls[3].timeout > TimeoutLocal+2*time.Second {
		t.Fatalf("cat-file timeout = %v", calls[3].timeout)
	}
	// Actual workspace env must not contain ambient caller entries.
	for _, entry := range ws.env {
		if strings.Contains(entry, "/evil/") || strings.HasPrefix(entry, "GIT_DIR=") {
			t.Fatalf("workspace env inherited ambient entry %q", entry)
		}
	}
	checkWorkspaceEnv(t, ws.env, ws.Dir())

	if err := ws.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	assertDirEmpty(t, root)
	if _, err := os.Lstat(ws.Dir()); !os.IsNotExist(err) {
		t.Fatalf("workspace still present after Close: %v", err)
	}
}

func TestFetchResolvedHeadFallback(t *testing.T) {
	url := "https://aur.archlinux.org/example.git"
	fallback := "+refs/heads/*:refs/pscku/heads/*"
	fr := &fakeRunner{}
	fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
		switch gitSubcmd(inv.Args) {
		case "init":
			return Result{}, nil
		case "ls-remote":
			return Result{Stdout: []byte(testCommit + "\tHEAD\n")}, nil
		case "fetch":
			rest := stripGitConfig(inv.Args)
			if rest[len(rest)-1] == testCommit {
				return Result{ExitCode: 1}, nil
			}
			return Result{ExitCode: 0}, nil
		case "rev-parse":
			return Result{Stdout: []byte(testCommit + "\n")}, nil
		case "cat-file":
			return Result{Stdout: []byte("commit\n")}, nil
		default:
			t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
			return Result{}, nil
		}
	}
	root := privateTempDir(t)
	ws, err := (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{Pkgbase: "example", Root: root})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	defer ws.Close()
	if ws.Commit() != testCommit || ws.CommitOrigin() != CommitResolvedHead {
		t.Fatalf("commit/origin = %q/%q", ws.Commit(), ws.CommitOrigin())
	}
	calls := fr.Calls()
	if len(calls) != 6 {
		t.Fatalf("calls = %d, want 6", len(calls))
	}
	checkGitArgs(t, calls[1].args, "ls-remote", "--", url, "HEAD")
	checkGitArgs(t, calls[2].args,
		"fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--depth=1", "--", url, testCommit)
	checkGitArgs(t, calls[3].args,
		"fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--depth=1", "--", url, fallback)
	checkGitArgs(t, calls[4].args, "rev-parse", "--verify", "--end-of-options", testCommit+"^{commit}")
	checkGitArgs(t, calls[5].args, "cat-file", "-t", testCommit)
	if !calls[1].hasDeadline || calls[1].timeout < TimeoutLSRemote-2*time.Second || calls[1].timeout > TimeoutLSRemote+2*time.Second {
		t.Fatalf("ls-remote timeout = %v", calls[1].timeout)
	}
}

func TestFetchExplicitFallbackSuccess(t *testing.T) {
	url := "https://aur.archlinux.org/example.git"
	fr := &fakeRunner{}
	fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
		switch gitSubcmd(inv.Args) {
		case "init":
			return Result{}, nil
		case "fetch":
			rest := stripGitConfig(inv.Args)
			if rest[len(rest)-1] == testCommit {
				return Result{ExitCode: 1}, nil
			}
			return Result{ExitCode: 0}, nil
		case "rev-parse":
			return Result{Stdout: []byte(testCommit + "\n")}, nil
		case "cat-file":
			return Result{Stdout: []byte("commit\n")}, nil
		default:
			t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
			return Result{}, nil
		}
	}
	root := privateTempDir(t)
	ws, err := (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{
		Pkgbase: "example",
		Commit:  testCommit,
		Root:    root,
	})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	defer ws.Close()
	if ws.CommitOrigin() != CommitExplicit {
		t.Fatalf("origin = %q", ws.CommitOrigin())
	}
	calls := fr.Calls()
	if len(calls) != 5 {
		t.Fatalf("calls = %d, want 5", len(calls))
	}
	for _, c := range calls {
		if gitSubcmd(c.args) == "ls-remote" {
			t.Fatal("ls-remote called for explicit commit")
		}
	}
	checkGitArgs(t, calls[1].args,
		"fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--depth=1", "--", url, testCommit)
	checkGitArgs(t, calls[2].args,
		"fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--depth=1", "--", url,
		"+refs/heads/*:refs/pscku/heads/*")
}

func TestFetch64CharacterCommitAccepted(t *testing.T) {
	sha64 := strings.Repeat("a", 64)
	fr := &fakeRunner{}
	fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
		switch gitSubcmd(inv.Args) {
		case "init":
			return Result{}, nil
		case "fetch":
			return Result{}, nil
		case "rev-parse":
			return Result{Stdout: []byte(sha64 + "\n")}, nil
		case "cat-file":
			return Result{Stdout: []byte("commit\n")}, nil
		default:
			t.Fatalf("unexpected subcommand %q", gitSubcmd(inv.Args))
			return Result{}, nil
		}
	}
	ws, err := (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{
		Pkgbase: "example",
		Commit:  sha64,
		Root:    privateTempDir(t),
	})
	if err != nil {
		t.Fatalf("Fetch sha64: %v", err)
	}
	defer ws.Close()
	if ws.Commit() != sha64 {
		t.Fatalf("Commit = %q", ws.Commit())
	}
}

func TestFetchOfflineInvalidAndCanceled(t *testing.T) {
	t.Run("offline fails closed before workspace or runner", func(t *testing.T) {
		fr := &fakeRunner{}
		root := privateTempDir(t)
		for _, commit := range []string{"", testCommit} {
			_, err := (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{
				Pkgbase: "example",
				Commit:  commit,
				Root:    root,
				Offline: true,
			})
			ae := assertCode(t, err, CodeSourceUnavailable)
			if ae.Pkgbase != "example" || ae.Commit != commit {
				t.Fatalf("offline error fields = (%q,%q)", ae.Pkgbase, ae.Commit)
			}
		}
		if calls := fr.Calls(); len(calls) != 0 {
			t.Fatalf("offline calls = %d, want 0", len(calls))
		}
		assertDirEmpty(t, root)
	})

	t.Run("invalid inputs rejected before runner", func(t *testing.T) {
		fr := &fakeRunner{}
		root := privateTempDir(t)
		for _, pkg := range []string{"", "../evil", "-bad", ".bad", "bad name", "a/b", "bad\x00name"} {
			_, err := (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{
				Pkgbase: pkg, Root: root, Offline: true,
			})
			assertCode(t, err, CodeVerificationFailed)
		}
		for _, commit := range []string{"abc", strings.ToUpper(testCommit), testCommit[:39], testCommit + "0", "g" + testCommit[1:]} {
			_, err := (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{
				Pkgbase: "example", Commit: commit, Root: root,
			})
			assertCode(t, err, CodeVerificationFailed)
		}
		if calls := fr.Calls(); len(calls) != 0 {
			t.Fatalf("invalid calls = %d, want 0", len(calls))
		}
		assertDirEmpty(t, root)
	})

	t.Run("nil context", func(t *testing.T) {
		fr := &fakeRunner{}
		root := privateTempDir(t)
		_, err := (&Fetcher{Runner: fr}).Fetch(nil, FetchRequest{Pkgbase: "example", Root: root}) //nolint:staticcheck
		assertCode(t, err, CodeRuntimeError)
		if calls := fr.Calls(); len(calls) != 0 {
			t.Fatalf("nil ctx calls = %d", len(calls))
		}
		assertDirEmpty(t, root)
	})

	t.Run("pre-canceled context", func(t *testing.T) {
		fr := &fakeRunner{}
		root := privateTempDir(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := (&Fetcher{Runner: fr}).Fetch(ctx, FetchRequest{Pkgbase: "example", Root: root})
		assertCode(t, err, CodeCancelled)
		if calls := fr.Calls(); len(calls) != 0 {
			t.Fatalf("pre-canceled calls = %d", len(calls))
		}
		assertDirEmpty(t, root)
	})
}

func TestFetchFailureMappingsAndCleanup(t *testing.T) {
	url := "https://aur.archlinux.org/example.git"
	fallback := "+refs/heads/*:refs/pscku/heads/*"

	runExplicit := func(t *testing.T, handler func(ctx context.Context, inv Invocation, call int) (Result, error)) (*fakeRunner, string, error) {
		t.Helper()
		fr := &fakeRunner{fn: handler}
		root := privateTempDir(t)
		_, err := (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{
			Pkgbase: "example", Commit: testCommit, Root: root,
		})
		assertDirEmpty(t, root)
		return fr, root, err
	}

	t.Run("explicit missing commit", func(t *testing.T) {
		fr, _, err := runExplicit(t, func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "init":
				return Result{}, nil
			case "fetch":
				return Result{ExitCode: 1}, nil
			case "rev-parse":
				return Result{ExitCode: 1}, nil
			case "cat-file":
				t.Fatalf("cat-file must not run for missing commit")
			}
			return Result{}, nil
		})
		ae := assertCode(t, err, CodeReviewNotFound)
		if ae.Pkgbase != "example" || ae.Commit != testCommit || ae.Op != "fetch" {
			t.Fatalf("error fields = %+v", ae)
		}
		calls := fr.Calls()
		if len(calls) != 4 {
			t.Fatalf("calls = %d, want init+exact+fallback+rev-parse", len(calls))
		}
		checkGitArgs(t, calls[1].args,
			"fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--depth=1", "--", url, testCommit)
		checkGitArgs(t, calls[2].args,
			"fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--depth=1", "--", url, fallback)
		for _, c := range calls {
			if gitSubcmd(c.args) == "cat-file" {
				t.Fatal("cat-file called")
			}
		}
	})

	t.Run("explicit rev-parse mismatch", func(t *testing.T) {
		_, _, err := runExplicit(t, func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "init", "fetch":
				return Result{}, nil
			case "rev-parse":
				return Result{Stdout: []byte(testCommitAlt + "\n")}, nil
			case "cat-file":
				t.Fatalf("cat-file called after rev-parse mismatch")
			}
			return Result{}, nil
		})
		ae := assertCode(t, err, CodeVerificationFailed)
		if ae.Commit != testCommit {
			t.Fatalf("commit field = %q", ae.Commit)
		}
	})

	t.Run("explicit object is not a commit", func(t *testing.T) {
		fr, _, err := runExplicit(t, func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "init", "fetch":
				return Result{}, nil
			case "rev-parse":
				return Result{Stdout: []byte(testCommit + "\n")}, nil
			case "cat-file":
				return Result{Stdout: []byte("blob\n")}, nil
			}
			return Result{}, nil
		})
		assertCode(t, err, CodeVerificationFailed)
		if calls := fr.Calls(); len(calls) != 4 {
			t.Fatalf("calls = %d, want 4", len(calls))
		}
	})

	t.Run("resolved head missing or changed", func(t *testing.T) {
		cases := []struct {
			name     string
			fetch    int
			revParse func() Result
		}{
			{"missing", 1, func() Result { return Result{ExitCode: 1} }},
			{"changed", 0, func() Result { return Result{Stdout: []byte(testCommitAlt + "\n")} }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fr := &fakeRunner{}
				fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
					switch gitSubcmd(inv.Args) {
					case "init":
						return Result{}, nil
					case "ls-remote":
						return Result{Stdout: []byte(testCommit + "\tHEAD\n")}, nil
					case "fetch":
						return Result{ExitCode: tc.fetch}, nil
					case "rev-parse":
						return tc.revParse(), nil
					case "cat-file":
						t.Fatalf("cat-file called for absent/changed resolved head")
					}
					return Result{}, nil
				}
				root := privateTempDir(t)
				_, err := (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{
					Pkgbase: "example", Root: root,
				})
				ae := assertCode(t, err, CodeUpstreamFailed)
				if ae.Commit != testCommit {
					t.Fatalf("error commit = %q, want resolved head %q", ae.Commit, testCommit)
				}
				assertDirEmpty(t, root)
			})
		}
	})

	t.Run("init failure cleans up", func(t *testing.T) {
		_, _, err := runExplicit(t, func(ctx context.Context, inv Invocation, call int) (Result, error) {
			return Result{ExitCode: 1, Stderr: []byte("SENSITIVE")}, nil
		})
		ae := assertCode(t, err, CodeRuntimeError)
		if strings.Contains(ae.Error(), "SENSITIVE") {
			t.Fatalf("init failure leaked stderr: %v", ae)
		}
	})

	t.Run("fetch nonzero both fails with safe error", func(t *testing.T) {
		_, _, err := runExplicit(t, func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "init":
				return Result{}, nil
			case "fetch":
				return Result{ExitCode: 1, Stderr: []byte("SENSITIVE fetch stderr")}, nil
			case "rev-parse":
				return Result{ExitCode: 1}, nil
			}
			return Result{}, nil
		})
		ae := assertCode(t, err, CodeReviewNotFound)
		if strings.Contains(ae.Error(), "SENSITIVE") {
			t.Fatalf("fetch failure leaked stderr: %v", ae)
		}
	})

	t.Run("fetch runner errors", func(t *testing.T) {
		_, _, err := runExplicit(t, func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "init":
				return Result{}, nil
			case "fetch":
				return Result{}, errors.New("boom SENSITIVE")
			}
			return Result{}, nil
		})
		ae := assertCode(t, err, CodeUpstreamFailed)
		if strings.Contains(ae.Error(), "SENSITIVE") {
			t.Fatalf("runner error leaked detail: %v", ae)
		}

		fr, _, err := runExplicit(t, func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "init":
				return Result{}, nil
			case "fetch":
				return Result{}, &Error{Code: CodeMissingTool, Reason: "git unavailable"}
			}
			return Result{}, nil
		})
		assertCode(t, err, CodeMissingTool)
		// No fallback after runner execution error.
		if calls := fr.Calls(); len(calls) != 2 {
			t.Fatalf("calls = %d, want init+fetch", len(calls))
		}
	})

	t.Run("canceled during resolved head and fetch", func(t *testing.T) {
		fr, root, err := runExplicit(t, func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "init":
				return Result{}, nil
			case "fetch":
				return Result{}, context.Canceled
			}
			return Result{}, nil
		})
		assertCode(t, err, CodeCancelled)
		if calls := fr.Calls(); len(calls) != 2 {
			t.Fatalf("calls = %d, want init+fetch", len(calls))
		}
		assertDirEmpty(t, root)
	})

	t.Run("fallback runner error", func(t *testing.T) {
		_, _, err := runExplicit(t, func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch gitSubcmd(inv.Args) {
			case "init":
				return Result{}, nil
			case "fetch":
				rest := stripGitConfig(inv.Args)
				if rest[len(rest)-1] == testCommit {
					return Result{ExitCode: 1}, nil
				}
				return Result{}, errors.New("fallback boom")
			}
			return Result{}, nil
		})
		assertCode(t, err, CodeUpstreamFailed)
	})
}

func TestFetchDefaultRootUsesMkdirTemp(t *testing.T) {
	base := privateTempDir(t)
	t.Setenv("TMPDIR", base)
	fr := &fakeRunner{}
	fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
		switch gitSubcmd(inv.Args) {
		case "init", "fetch":
			return Result{}, nil
		case "rev-parse":
			return Result{Stdout: []byte(testCommit + "\n")}, nil
		case "cat-file":
			return Result{Stdout: []byte("commit\n")}, nil
		}
		return Result{}, nil
	}
	ws, err := (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{
		Pkgbase: "example", Commit: testCommit,
	})
	if err != nil {
		t.Fatalf("Fetch default root: %v", err)
	}
	if filepath.Dir(ws.Dir()) != base {
		ws.Close()
		t.Fatalf("default workspace dir %q not under TMPDIR %q", ws.Dir(), base)
	}
	if err := ws.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	assertDirEmpty(t, base)
}
