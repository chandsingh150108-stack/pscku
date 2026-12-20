package aurgit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"pscku/internal/aurreview"
)

var (
	v02ContractCommit40    = strings.Repeat("c", 40)
	v02ContractCommit40Alt = strings.Repeat("d", 40)
	v02ContractCommit64    = strings.Repeat("a", 64)
	v02ContractCommit64Alt = strings.Repeat("b", 64)
)

type v02ContractCall struct {
	dir         string
	env         []string
	args        []string
	maxStdout   int64
	maxStderr   int64
	hasDeadline bool
	timeout     time.Duration
}

type v02ContractRunner struct {
	mu    sync.Mutex
	calls []v02ContractCall
	fn    func(ctx context.Context, inv Invocation, call int) (Result, error)
}

func (r *v02ContractRunner) Run(ctx context.Context, inv Invocation) (Result, error) {
	call := v02ContractCall{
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
	r.mu.Lock()
	r.calls = append(r.calls, call)
	n := len(r.calls) - 1
	fn := r.fn
	r.mu.Unlock()
	if fn == nil {
		return Result{}, errors.New("v02 contract fake runner: unexpected call")
	}
	return fn(ctx, inv, n)
}

func (r *v02ContractRunner) Calls() []v02ContractCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]v02ContractCall, len(r.calls))
	copy(out, r.calls)
	return out
}

func (r *v02ContractRunner) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = nil
}

func v02ContractRunnerThatMustNotRun(t *testing.T) *v02ContractRunner {
	t.Helper()
	return &v02ContractRunner{fn: func(context.Context, Invocation, int) (Result, error) {
		t.Fatal("controlled git runner was invoked unexpectedly")
		return Result{}, nil
	}}
}

func v02ContractExpectedArgs(sub ...string) []string {
	out := []string{
		"-c", "core.hooksPath=/dev/null",
		"-c", "submodule.recurse=false",
		"-c", "protocol.allow=never",
		"-c", "protocol.https.allow=always",
		"-c", "credential.helper=",
		"-c", "core.attributesFile=/dev/null",
	}
	return append(out, sub...)
}

func v02ContractCheckArgs(t *testing.T, got []string, wantSub ...string) {
	t.Helper()
	want := v02ContractExpectedArgs(wantSub...)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("git argv = %#v, want %#v", got, want)
	}
}

func v02ContractSubArgs(args []string) []string {
	i := 0
	for i+1 < len(args) && args[i] == "-c" {
		i += 2
	}
	if i >= len(args) {
		return nil
	}
	return args[i:]
}

func v02ContractSubcmd(args []string) string {
	rest := v02ContractSubArgs(args)
	if len(rest) == 0 {
		return ""
	}
	return rest[0]
}

func v02ContractExpectedEnv(baseDir string) []string {
	return []string{
		"PATH=/usr/bin",
		"HOME=" + filepath.Join(baseDir, "home"),
		"TMPDIR=" + filepath.Join(baseDir, "tmp"),
		"XDG_CONFIG_HOME=" + filepath.Join(baseDir, "config"),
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
}

func v02ContractCheckEnv(t *testing.T, got []string, baseDir string) {
	t.Helper()
	want := v02ContractExpectedEnv(baseDir)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("environment = %#v, want %#v", got, want)
	}
	for _, entry := range got {
		if strings.Contains(entry, "/evil/") ||
			strings.HasPrefix(entry, "LD_PRELOAD=") ||
			strings.HasPrefix(entry, "BASH_ENV=") ||
			strings.HasPrefix(entry, "ENV=") ||
			strings.HasPrefix(entry, "GIT_DIR=") ||
			strings.HasPrefix(entry, "HTTP_PROXY=") ||
			strings.HasPrefix(entry, "SSH_AUTH_SOCK=") {
			t.Fatalf("ambient environment leaked into child env: %q", entry)
		}
	}
}

func v02ContractTreeRecord(mode, typ, oid, path string) string {
	return mode + " " + typ + " " + oid + "\t" + path + "\x00"
}

func v02ContractOID(n int) string {
	return fmt.Sprintf("%040x", n)
}

func v02ContractSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func v02ContractPrivateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod private temp dir: %v", err)
	}
	return dir
}

func v02ContractAssertCode(t *testing.T, err error, want string) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("error = nil, want typed code %s", want)
	}
	var ae *Error
	if !errors.As(err, &ae) || ae == nil {
		t.Fatalf("error %v (%T) is not *Error, want code %s", err, err, want)
	}
	if ae.Code != want {
		t.Fatalf("error code = %q, want %q (err=%v)", ae.Code, want, err)
	}
	return ae
}

func v02ContractAssertErrorFields(t *testing.T, ae *Error, op, pkgbase, commit string) {
	t.Helper()
	if ae.Op != op || ae.Pkgbase != pkgbase || ae.Commit != commit {
		t.Fatalf("error fields = (op=%q, pkgbase=%q, commit=%q), want (%q, %q, %q)",
			ae.Op, ae.Pkgbase, ae.Commit, op, pkgbase, commit)
	}
}

func v02ContractAssertNoSubstring(t *testing.T, got, forbidden, context string) {
	t.Helper()
	if strings.Contains(got, forbidden) {
		t.Fatalf("%s leaked %q in %q", context, forbidden, got)
	}
}

func v02ContractDirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	names := make([]string, len(entries))
	for i, entry := range entries {
		names[i] = entry.Name()
	}
	sort.Strings(names)
	return names
}

func v02ContractNewWorkspace(t *testing.T, r Runner) *Workspace {
	t.Helper()
	w, err := newWorkspace("example", r, v02ContractPrivateDir(t))
	if err != nil {
		t.Fatalf("newWorkspace: %v", err)
	}
	w.commit = v02ContractCommit40
	w.origin = CommitExplicit
	t.Cleanup(func() { _ = w.Close() })
	return w
}

type v02ContractTreeFile struct {
	mode string
	oid  string
	path string
	data []byte
}

func v02ContractBuildLS(files []v02ContractTreeFile) (string, map[string][]byte) {
	var b strings.Builder
	contents := make(map[string][]byte, len(files))
	for _, f := range files {
		b.WriteString(v02ContractTreeRecord(f.mode, "blob", f.oid, f.path))
		contents[f.oid] = append([]byte(nil), f.data...)
	}
	return b.String(), contents
}

func v02ContractHandlerForTree(t *testing.T, ls string, contents map[string][]byte) func(context.Context, Invocation, int) (Result, error) {
	t.Helper()
	return func(ctx context.Context, inv Invocation, call int) (Result, error) {
		switch v02ContractSubcmd(inv.Args) {
		case "ls-tree":
			return Result{Stdout: []byte(ls)}, nil
		case "cat-file":
			rest := v02ContractSubArgs(inv.Args)
			if len(rest) != 3 || rest[1] != "blob" {
				t.Fatalf("unexpected cat-file argv: %#v", rest)
			}
			data, ok := contents[rest[2]]
			if !ok {
				t.Fatalf("unexpected blob oid %q", rest[2])
			}
			return Result{Stdout: data}, nil
		default:
			t.Fatalf("unexpected git subcommand %q", v02ContractSubcmd(inv.Args))
			return Result{}, nil
		}
	}
}

func TestV02ContractFetchRejectsHostileInputsBeforeAnyRunnerCall(t *testing.T) {
	hostilePkgbases := []string{
		"",
		".",
		"..",
		"-",
		"-bad",
		"--upload-pack=/bin/sh",
		"example;touch /tmp/pwn",
		"example && id",
		"$(id)",
		"`id`",
		"example|cat",
		"example>out",
		"example\nPATH=/evil",
		"example\x00evil",
		"a/b",
		"a\\b",
		"a b",
		"https://evil.example/x",
		"a?b",
		"a#b",
		"é",
		strings.Repeat("a", 256),
	}
	for i, pkg := range hostilePkgbases {
		t.Run(fmt.Sprintf("pkgbase_%d", i), func(t *testing.T) {
			fr := v02ContractRunnerThatMustNotRun(t)
			root := v02ContractPrivateDir(t)
			_, err := (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{
				Pkgbase: pkg,
				Commit:  v02ContractCommit40,
				Root:    root,
			})
			ae := v02ContractAssertCode(t, err, CodeVerificationFailed)
			v02ContractAssertErrorFields(t, ae, "fetch", pkg, v02ContractCommit40)
			for _, forbidden := range []string{"touch", "$(id)", "upload-pack", "/bin/sh", "evil", "PATH=/evil", "example|cat"} {
				v02ContractAssertNoSubstring(t, ae.Error(), forbidden, "invalid pkgbase error")
			}
			if calls := fr.Calls(); len(calls) != 0 {
				t.Fatalf("runner calls for hostile pkgbase = %d, want 0", len(calls))
			}
			if entries := v02ContractDirEntries(t, root); len(entries) != 0 {
				t.Fatalf("workspace root changed for rejected pkgbase: %v", entries)
			}
		})
	}

	hostileCommits := []string{
		"abc",
		strings.Repeat("a", 39),
		strings.Repeat("a", 41),
		strings.Repeat("A", 40),
		strings.Repeat("A", 64),
		strings.Repeat("a", 39) + "F",
		strings.Repeat("a", 63) + "B",
		"g" + strings.Repeat("a", 39),
		"--upload-pack=/bin/sh",
		"-c",
		"--end-of-options",
		"HEAD",
		"main",
		"refs/heads/main",
		v02ContractCommit40 + "^{commit}",
		v02ContractCommit40 + "\n",
		v02ContractCommit40 + "\x00",
		v02ContractCommit40 + " ",
		" " + v02ContractCommit40,
		strings.Repeat("f", 41),
		strings.Repeat("é", 20),
	}
	for i, commit := range hostileCommits {
		t.Run(fmt.Sprintf("commit_%d", i), func(t *testing.T) {
			fr := v02ContractRunnerThatMustNotRun(t)
			root := v02ContractPrivateDir(t)
			_, err := (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{
				Pkgbase: "example",
				Commit:  commit,
				Root:    root,
			})
			ae := v02ContractAssertCode(t, err, CodeVerificationFailed)
			v02ContractAssertErrorFields(t, ae, "fetch", "example", commit)
			for _, forbidden := range []string{"upload-pack", "refs/heads", "end-of-options", "^{commit}", "$(id)"} {
				v02ContractAssertNoSubstring(t, ae.Error(), forbidden, "invalid commit error")
			}
			if calls := fr.Calls(); len(calls) != 0 {
				t.Fatalf("runner calls for hostile commit = %d, want 0", len(calls))
			}
			if entries := v02ContractDirEntries(t, root); len(entries) != 0 {
				t.Fatalf("workspace root changed for rejected commit: %v", entries)
			}
		})
	}

	t.Run("validation precedes offline refusal", func(t *testing.T) {
		fr := v02ContractRunnerThatMustNotRun(t)
		root := v02ContractPrivateDir(t)
		_, err := (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{
			Pkgbase: "../evil",
			Commit:  v02ContractCommit40,
			Root:    root,
			Offline: true,
		})
		v02ContractAssertCode(t, err, CodeVerificationFailed)
		_, err = (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{
			Pkgbase: "example",
			Commit:  "--upload-pack=/bin/sh",
			Root:    root,
			Offline: true,
		})
		v02ContractAssertCode(t, err, CodeVerificationFailed)
		if calls := fr.Calls(); len(calls) != 0 {
			t.Fatalf("runner calls while rejecting invalid offline request = %d, want 0", len(calls))
		}
		if entries := v02ContractDirEntries(t, root); len(entries) != 0 {
			t.Fatalf("workspace root changed while rejecting invalid offline request: %v", entries)
		}
	})
}

func TestV02ContractFixedArgvEnvAndTrickyValidInputs(t *testing.T) {
	t.Setenv("HOME", "/evil/home")
	t.Setenv("GIT_DIR", "/evil/git")
	t.Setenv("GIT_CONFIG_GLOBAL", "/evil/config")
	t.Setenv("GIT_CONFIG_SYSTEM", "/evil/system")
	t.Setenv("LD_PRELOAD", "/evil/preload.so")
	t.Setenv("BASH_ENV", "/evil/bash")
	t.Setenv("ENV", "/evil/env")
	t.Setenv("SSH_AUTH_SOCK", "/evil/sock")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
	t.Setenv("PATH", "/evil/bin:/usr/bin")

	pkgbase := "pkg+base_v2.0-beta@1"
	url := "https://aur.archlinux.org/" + pkgbase + ".git"
	commit := v02ContractCommit64

	t.Run("explicit fetch exact argv env and slice isolation", func(t *testing.T) {
		fr := &v02ContractRunner{}
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			// Mutating the invocation slices must not affect later invocations.
			defer func() {
				if len(inv.Args) > 0 {
					inv.Args[0] = "MUTATED"
				}
				if len(inv.Env) > 0 {
					inv.Env[0] = "PATH=/evil"
				}
			}()
			switch call {
			case 0:
				return Result{}, nil
			case 1:
				return Result{}, nil
			case 2:
				return Result{Stdout: []byte(commit + "\n")}, nil
			case 3:
				return Result{Stdout: []byte("commit\n")}, nil
			default:
				t.Fatalf("unexpected runner call %d", call)
				return Result{}, nil
			}
		}
		root := v02ContractPrivateDir(t)
		ws, err := (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{
			Pkgbase: pkgbase,
			Commit:  commit,
			Root:    root,
		})
		if err != nil {
			t.Fatalf("Fetch: %v", err)
		}
		if ws.Pkgbase() != pkgbase || ws.Commit() != commit || ws.CommitOrigin() != CommitExplicit {
			t.Fatalf("workspace identity = (%q,%q,%q)", ws.Pkgbase(), ws.Commit(), ws.CommitOrigin())
		}
		if filepath.Dir(ws.Dir()) != root {
			t.Fatalf("workspace dir %q is not directly under root %q", ws.Dir(), root)
		}
		if info, err := os.Lstat(ws.Dir()); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("workspace dir mode/stat = %v, %v", info, err)
		}
		if base := filepath.Base(ws.Dir()); !strings.HasPrefix(base, "aurgit-"+pkgbase+"-") {
			t.Fatalf("workspace dir basename %q does not use pkgbase prefix", base)
		}

		calls := fr.Calls()
		if len(calls) != 4 {
			t.Fatalf("runner calls = %d, want 4", len(calls))
		}
		wantSubs := [][]string{
			{"init", "--bare", "--quiet"},
			{"fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--depth=1", "--", url, commit},
			{"rev-parse", "--verify", "--end-of-options", commit + "^{commit}"},
			{"cat-file", "-t", commit},
		}
		repoDir := filepath.Join(ws.Dir(), "repo.git")
		for i, call := range calls {
			v02ContractCheckArgs(t, call.args, wantSubs[i]...)
			v02ContractCheckEnv(t, call.env, ws.Dir())
			if call.dir != repoDir {
				t.Fatalf("call %d dir = %q, want %q", i, call.dir, repoDir)
			}
			for _, arg := range call.args {
				for _, forbidden := range []string{"$(id)", "`id`", ";", "|", "\n", "\x00"} {
					if strings.Contains(arg, forbidden) {
						t.Fatalf("call %d argv element %q contains hostile token %q", i, arg, forbidden)
					}
				}
			}
		}
		for _, call := range calls {
			if sub := v02ContractSubcmd(call.args); sub == "ls-remote" {
				t.Fatal("explicit commit fetch invoked ls-remote")
			}
		}
		urlCount, commitCount := 0, 0
		for _, arg := range calls[1].args {
			if arg == url {
				urlCount++
			}
			if arg == commit {
				commitCount++
			}
		}
		if urlCount != 1 || commitCount != 1 {
			t.Fatalf("fetch argv url count=%d commit count=%d, want 1/1", urlCount, commitCount)
		}
		fetchArgs := calls[1].args
		if fetchArgs[len(fetchArgs)-2] != url || fetchArgs[len(fetchArgs)-3] != "--" {
			t.Fatalf("fetch argv does not place -- immediately before url: %#v", fetchArgs)
		}
		if fetchArgs[len(fetchArgs)-1] != commit {
			t.Fatalf("fetch argv commit is not the final single element: %#v", fetchArgs)
		}
		if err := ws.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if entries := v02ContractDirEntries(t, root); len(entries) != 0 {
			t.Fatalf("root not empty after Close: %v", entries)
		}
	})

	t.Run("resolve head exact argv env and cleanup", func(t *testing.T) {
		fr := &v02ContractRunner{}
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			return Result{Stdout: []byte(v02ContractCommit40 + "\tHEAD\n")}, nil
		}
		got, err := (&Fetcher{Runner: fr}).ResolveHead(context.Background(), pkgbase)
		if err != nil {
			t.Fatalf("ResolveHead: %v", err)
		}
		if got != v02ContractCommit40 {
			t.Fatalf("ResolveHead = %q, want %q", got, v02ContractCommit40)
		}
		calls := fr.Calls()
		if len(calls) != 1 {
			t.Fatalf("runner calls = %d, want 1", len(calls))
		}
		call := calls[0]
		v02ContractCheckArgs(t, call.args, "ls-remote", "--", url, "HEAD")
		v02ContractCheckEnv(t, call.env, call.dir)
		if !call.hasDeadline || call.timeout > TimeoutLSRemote+2*time.Second || call.timeout < TimeoutLSRemote-2*time.Second {
			t.Fatalf("ls-remote timeout = %v (has=%v), want ~%v", call.timeout, call.hasDeadline, TimeoutLSRemote)
		}
		if _, err := os.Lstat(call.dir); !os.IsNotExist(err) {
			t.Fatalf("resolve private directory %q not removed: %v", call.dir, err)
		}
	})

	t.Run("maximum length pkgbase", func(t *testing.T) {
		longPkg := strings.Repeat("p", 255)
		fr := &v02ContractRunner{}
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch call {
			case 0, 1:
				return Result{}, nil
			case 2:
				return Result{Stdout: []byte(v02ContractCommit40 + "\n")}, nil
			case 3:
				return Result{Stdout: []byte("commit\n")}, nil
			default:
				t.Fatalf("unexpected call %d", call)
				return Result{}, nil
			}
		}
		root := v02ContractPrivateDir(t)
		ws, err := (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{
			Pkgbase: longPkg,
			Commit:  v02ContractCommit40,
			Root:    root,
		})
		if err != nil {
			t.Fatalf("Fetch long pkgbase: %v", err)
		}
		if ws.Pkgbase() != longPkg {
			t.Fatalf("workspace pkgbase len = %d, want %d", len(ws.Pkgbase()), len(longPkg))
		}
		if base := filepath.Base(ws.Dir()); !strings.HasPrefix(base, "aurgit-"+longPkg[:32]+"-") {
			t.Fatalf("workspace basename %q does not use truncated prefix", base)
		}
		calls := fr.Calls()
		if len(calls) != 4 {
			t.Fatalf("calls = %d, want 4", len(calls))
		}
		wantURL := "https://aur.archlinux.org/" + longPkg + ".git"
		v02ContractCheckArgs(t, calls[1].args,
			"fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--depth=1", "--",
			wantURL, v02ContractCommit40)
		if err := ws.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if entries := v02ContractDirEntries(t, root); len(entries) != 0 {
			t.Fatalf("root not empty after Close: %v", entries)
		}
	})
}

func TestV02ContractCommitValidationAcrossEntryPoints(t *testing.T) {
	badCommits := []string{
		"",
		"abc",
		strings.Repeat("a", 39),
		strings.Repeat("a", 41),
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.Repeat("A", 40),
		strings.Repeat("A", 64),
		strings.Repeat("a", 39) + "B",
		strings.Repeat("a", 63) + "C",
		"g" + strings.Repeat("a", 39),
		"--upload-pack=/bin/sh",
		"HEAD",
		"refs/heads/main",
		v02ContractCommit40 + "^{commit}",
		v02ContractCommit40 + "\n",
		v02ContractCommit40 + "\x00",
		" " + v02ContractCommit40,
		v02ContractCommit40 + " ",
		strings.Repeat("é", 20),
	}
	for i, bad := range badCommits {
		t.Run(fmt.Sprintf("bad_%d", i), func(t *testing.T) {
			fr := v02ContractRunnerThatMustNotRun(t)
			w := v02ContractNewWorkspace(t, fr)
			ctx := context.Background()

			_, err := w.ReadTree(ctx, bad)
			ae := v02ContractAssertCode(t, err, CodeVerificationFailed)
			v02ContractAssertErrorFields(t, ae, "read_tree", "example", bad)

			_, err = w.ReadFile(ctx, bad, "PKGBUILD", 16)
			ae = v02ContractAssertCode(t, err, CodeVerificationFailed)
			v02ContractAssertErrorFields(t, ae, "read_file", "example", bad)

			ok, err := w.TryFetchCommit(ctx, bad)
			if ok {
				t.Fatal("TryFetchCommit reported present for invalid commit")
			}
			ae = v02ContractAssertCode(t, err, CodeVerificationFailed)
			v02ContractAssertErrorFields(t, ae, "try_fetch", "example", bad)

			parent := v02ContractPrivateDir(t)
			dest := filepath.Join(parent, "dest")
			mat, err := w.Materialize(ctx, dest, bad)
			if mat != nil {
				t.Fatal("Materialize returned non-nil for invalid commit")
			}
			ae = v02ContractAssertCode(t, err, CodeVerificationFailed)
			v02ContractAssertErrorFields(t, ae, "materialize", "example", bad)
			if _, statErr := os.Lstat(dest); !os.IsNotExist(statErr) {
				t.Fatalf("destination created for invalid commit: %v", statErr)
			}
			if entries := v02ContractDirEntries(t, parent); len(entries) != 0 {
				t.Fatalf("destination parent changed for invalid commit: %v", entries)
			}
			if calls := fr.Calls(); len(calls) != 0 {
				t.Fatalf("runner calls for invalid commit = %d, want 0", len(calls))
			}
		})
	}

	t.Run("lowercase 40 and 64 accepted by ReadTree", func(t *testing.T) {
		for _, commit := range []string{
			v02ContractCommit40,
			v02ContractCommit64,
			strings.Repeat("f", 40),
			strings.Repeat("0", 64),
		} {
			fr := &v02ContractRunner{}
			fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
				if sub := v02ContractSubcmd(inv.Args); sub != "ls-tree" {
					t.Fatalf("unexpected subcommand %q", sub)
				}
				return Result{Stdout: nil}, nil
			}
			w := v02ContractNewWorkspace(t, fr)
			tree, err := w.ReadTree(context.Background(), commit)
			if err != nil {
				t.Fatalf("ReadTree(%q): %v", commit, err)
			}
			if tree.Commit != commit || len(tree.Files) != 0 {
				t.Fatalf("tree for %q = %#v", commit, tree)
			}
		}
	})
}

func TestV02ContractBoundsTimeoutsAndCancellation(t *testing.T) {
	t.Run("invocation bounds and deadlines", func(t *testing.T) {
		fr := &v02ContractRunner{}
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch call {
			case 0, 1:
				return Result{}, nil
			case 2:
				return Result{Stdout: []byte(v02ContractCommit40 + "\n")}, nil
			case 3:
				return Result{Stdout: []byte("commit\n")}, nil
			default:
				t.Fatalf("unexpected call %d", call)
				return Result{}, nil
			}
		}
		ws, err := (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{
			Pkgbase: "example",
			Commit:  v02ContractCommit40,
			Root:    v02ContractPrivateDir(t),
		})
		if err != nil {
			t.Fatalf("Fetch: %v", err)
		}
		defer ws.Close()
		calls := fr.Calls()
		if len(calls) != 4 {
			t.Fatalf("calls = %d, want 4", len(calls))
		}
		wantTimeouts := []time.Duration{TimeoutLocal, TimeoutFetch, TimeoutLocal, TimeoutLocal}
		const oneMiB int64 = 1 << 20
		for i, call := range calls {
			if call.maxStdout != oneMiB || call.maxStderr != oneMiB {
				t.Fatalf("call %d bounds = stdout %d stderr %d, want %d/%d",
					i, call.maxStdout, call.maxStderr, oneMiB, oneMiB)
			}
			if !call.hasDeadline || call.timeout > wantTimeouts[i]+2*time.Second || call.timeout < wantTimeouts[i]-2*time.Second {
				t.Fatalf("call %d timeout = %v (has=%v), want ~%v", i, call.timeout, call.hasDeadline, wantTimeouts[i])
			}
		}

		rf := &v02ContractRunner{}
		rf.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			return Result{Stdout: []byte(v02ContractCommit40 + "\tHEAD\n")}, nil
		}
		if _, err := (&Fetcher{Runner: rf}).ResolveHead(context.Background(), "example"); err != nil {
			t.Fatalf("ResolveHead: %v", err)
		}
		rcalls := rf.Calls()
		if len(rcalls) != 1 {
			t.Fatalf("ResolveHead calls = %d, want 1", len(rcalls))
		}
		if rcalls[0].maxStdout != oneMiB || rcalls[0].maxStderr != oneMiB {
			t.Fatalf("ResolveHead bounds = %d/%d, want %d/%d",
				rcalls[0].maxStdout, rcalls[0].maxStderr, oneMiB, oneMiB)
		}
		if !rcalls[0].hasDeadline || rcalls[0].timeout > TimeoutLSRemote+2*time.Second || rcalls[0].timeout < TimeoutLSRemote-2*time.Second {
			t.Fatalf("ResolveHead timeout = %v (has=%v), want ~%v", rcalls[0].timeout, rcalls[0].hasDeadline, TimeoutLSRemote)
		}
	})

	t.Run("oversized ls-remote stdout rejected and cleaned", func(t *testing.T) {
		big := bytes.Repeat([]byte("x"), int(maxControlOutput)+1)
		fr := &v02ContractRunner{}
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			return Result{Stdout: big}, nil
		}
		_, err := (&Fetcher{Runner: fr}).ResolveHead(context.Background(), "example")
		ae := v02ContractAssertCode(t, err, CodeUpstreamFailed)
		v02ContractAssertErrorFields(t, ae, "resolve_head", "example", "")
		v02ContractAssertNoSubstring(t, ae.Error(), "xxxx", "oversized ls-remote error")
		calls := fr.Calls()
		if len(calls) != 1 {
			t.Fatalf("calls = %d, want 1", len(calls))
		}
		if _, statErr := os.Lstat(calls[0].dir); !os.IsNotExist(statErr) {
			t.Fatalf("resolve private dir not cleaned: %v", statErr)
		}
	})

	t.Run("blob bound exact and stderr sanitized", func(t *testing.T) {
		data := []byte("01234567")
		oid := v02ContractOID(41)
		fr := &v02ContractRunner{}
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			return Result{Stdout: data}, nil
		}
		w := v02ContractNewWorkspace(t, fr)
		got, err := w.readBlobLocked(context.Background(), v02ContractCommit40, oid, int64(len(data)), "read_file", false)
		if err != nil {
			t.Fatalf("exact-bound readBlobLocked: %v", err)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("readBlobLocked content = %q, want %q", got, data)
		}
		_, err = w.readBlobLocked(context.Background(), v02ContractCommit40, oid, int64(len(data))-1, "read_file", false)
		ae := v02ContractAssertCode(t, err, CodeVerificationFailed)
		if ae.Diagnostic != "" {
			t.Fatalf("read_file overflow diagnostic = %q, want empty", ae.Diagnostic)
		}
		_, err = w.readBlobLocked(context.Background(), v02ContractCommit40, oid, int64(len(data))-1, "read_tree", true)
		ae = v02ContractAssertCode(t, err, CodeVerificationFailed)
		if ae.Diagnostic != DiagnosticUnsafeTree {
			t.Fatalf("read_tree overflow diagnostic = %q, want %q", ae.Diagnostic, DiagnosticUnsafeTree)
		}

		fr.Reset()
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			return Result{ExitCode: 128, Stderr: []byte("RAW-SECRET-STDERR")}, nil
		}
		_, err = w.readBlobLocked(context.Background(), v02ContractCommit40, oid, 64, "read_file", false)
		ae = v02ContractAssertCode(t, err, CodeVerificationFailed)
		v02ContractAssertNoSubstring(t, ae.Error(), "RAW-SECRET-STDERR", "cat-file nonzero error")
	})

	t.Run("canceled during fetch cleans workspace", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		fr := &v02ContractRunner{}
		fr.fn = func(runCtx context.Context, inv Invocation, call int) (Result, error) {
			switch call {
			case 0:
				return Result{}, nil
			case 1:
				cancel()
				return Result{}, runCtx.Err()
			default:
				t.Fatalf("unexpected call %d after cancellation", call)
				return Result{}, nil
			}
		}
		root := v02ContractPrivateDir(t)
		ws, err := (&Fetcher{Runner: fr}).Fetch(ctx, FetchRequest{
			Pkgbase: "example",
			Commit:  v02ContractCommit40,
			Root:    root,
		})
		if ws != nil {
			t.Fatal("Fetch returned workspace after cancellation")
		}
		ae := v02ContractAssertCode(t, err, CodeCancelled)
		v02ContractAssertErrorFields(t, ae, "fetch", "example", v02ContractCommit40)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation error does not unwrap to context.Canceled: %v", err)
		}
		if calls := fr.Calls(); len(calls) != 2 {
			t.Fatalf("calls = %d, want init+fetch only", len(calls))
		}
		if entries := v02ContractDirEntries(t, root); len(entries) != 0 {
			t.Fatalf("root not empty after canceled fetch: %v", entries)
		}
	})

	t.Run("deadline expiration maps to cancelled", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		fr := &v02ContractRunner{}
		fr.fn = func(runCtx context.Context, inv Invocation, call int) (Result, error) {
			<-runCtx.Done()
			return Result{}, runCtx.Err()
		}
		_, err := (&Fetcher{Runner: fr}).ResolveHead(ctx, "example")
		ae := v02ContractAssertCode(t, err, CodeCancelled)
		v02ContractAssertErrorFields(t, ae, "resolve_head", "example", "")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("timeout error does not unwrap to context.DeadlineExceeded: %v", err)
		}
		calls := fr.Calls()
		if len(calls) != 1 {
			t.Fatalf("calls = %d, want 1", len(calls))
		}
		if !calls[0].hasDeadline || calls[0].timeout > 2*time.Second || calls[0].timeout <= 0 {
			t.Fatalf("earlier caller deadline not propagated: timeout=%v has=%v", calls[0].timeout, calls[0].hasDeadline)
		}
		if _, statErr := os.Lstat(calls[0].dir); !os.IsNotExist(statErr) {
			t.Fatalf("private resolve dir not cleaned after deadline: %v", statErr)
		}
	})
}

func TestV02ContractTypedErrorMappingAndSanitization(t *testing.T) {
	t.Run("wrapGitErr table", func(t *testing.T) {
		secret := errors.New("SENSITIVE-RAW-OUTPUT token=secret")
		cases := []struct {
			name           string
			in             error
			fallbackCode   string
			fallbackReason string
			wantCode       string
			wantReason     string
			wantIs         error
		}{
			{"context canceled", context.Canceled, CodeUpstreamFailed, "fallback", CodeCancelled, "operation cancelled", context.Canceled},
			{"wrapped deadline", fmt.Errorf("outer: %w", context.DeadlineExceeded), CodeUpstreamFailed, "fallback", CodeCancelled, "operation cancelled", context.DeadlineExceeded},
			{"joined canceled", errors.Join(context.Canceled, secret), CodeUpstreamFailed, "fallback", CodeCancelled, "operation cancelled", context.Canceled},
			{"typed canceled", &Error{Code: CodeCancelled, Reason: "SENSITIVE-TYPED"}, CodeUpstreamFailed, "fallback", CodeCancelled, "operation cancelled", nil},
			{"typed missing tool", &Error{Code: CodeMissingTool, Reason: "SENSITIVE-TYPED"}, CodeUpstreamFailed, "fallback", CodeMissingTool, "git executable unavailable", nil},
			{"typed io preserved", &Error{Code: CodeIOError, Reason: "safe io reason", Err: secret}, CodeUpstreamFailed, "fallback", CodeIOError, "safe io reason", secret},
			{"typed empty code", &Error{Reason: "SENSITIVE-TYPED"}, CodeUpstreamFailed, "fallback", CodeUpstreamFailed, "fallback", nil},
			{"untyped", secret, CodeUpstreamFailed, "fallback", CodeUpstreamFailed, "fallback", secret},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := wrapGitErr(tc.in, tc.fallbackCode, "fetch", "example", v02ContractCommit40, tc.fallbackReason)
				ae := v02ContractAssertCode(t, err, tc.wantCode)
				v02ContractAssertErrorFields(t, ae, "fetch", "example", v02ContractCommit40)
				if ae.Reason != tc.wantReason {
					t.Fatalf("reason = %q, want %q", ae.Reason, tc.wantReason)
				}
				if tc.wantIs != nil && !errors.Is(err, tc.wantIs) {
					t.Fatalf("error does not unwrap to %v: %v", tc.wantIs, err)
				}
				v02ContractAssertNoSubstring(t, ae.Error(), "SENSITIVE", "wrapped git error")
				v02ContractAssertNoSubstring(t, ae.Error(), "secret", "wrapped git error")
			})
		}
		if err := wrapGitErr(nil, CodeUpstreamFailed, "fetch", "example", v02ContractCommit40, "fallback"); err != nil {
			t.Fatalf("wrapGitErr(nil) = %v, want nil", err)
		}
	})

	t.Run("fetch runner and stderr failures map safely and clean", func(t *testing.T) {
		cases := []struct {
			name     string
			wantCode string
			wantOp   string
			fn       func(ctx context.Context, inv Invocation, call int) (Result, error)
		}{
			{
				name:     "missing tool",
				wantCode: CodeMissingTool,
				wantOp:   "fetch",
				fn: func(ctx context.Context, inv Invocation, call int) (Result, error) {
					return Result{}, &Error{Code: CodeMissingTool, Reason: "git unavailable"}
				},
			},
			{
				name:     "init untyped error",
				wantCode: CodeRuntimeError,
				wantOp:   "fetch",
				fn: func(ctx context.Context, inv Invocation, call int) (Result, error) {
					return Result{}, errors.New("boom SENSITIVE")
				},
			},
			{
				name:     "init nonzero stderr",
				wantCode: CodeRuntimeError,
				wantOp:   "fetch",
				fn: func(ctx context.Context, inv Invocation, call int) (Result, error) {
					return Result{ExitCode: 1, Stderr: []byte("RAW-SECRET-STDERR")}, nil
				},
			},
			{
				name:     "fetch untyped error",
				wantCode: CodeUpstreamFailed,
				wantOp:   "fetch",
				fn: func(ctx context.Context, inv Invocation, call int) (Result, error) {
					if call == 0 {
						return Result{}, nil
					}
					return Result{}, errors.New("boom SENSITIVE")
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fr := &v02ContractRunner{fn: tc.fn}
				root := v02ContractPrivateDir(t)
				ws, err := (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{
					Pkgbase: "example",
					Commit:  v02ContractCommit40,
					Root:    root,
				})
				if ws != nil {
					t.Fatal("Fetch returned workspace on failure")
				}
				ae := v02ContractAssertCode(t, err, tc.wantCode)
				v02ContractAssertErrorFields(t, ae, tc.wantOp, "example", v02ContractCommit40)
				for _, forbidden := range []string{"SENSITIVE", "RAW-SECRET", "git unavailable", "boom"} {
					v02ContractAssertNoSubstring(t, ae.Error(), forbidden, tc.name+" error")
				}
				wantCalls := 1
				if tc.name == "fetch untyped error" {
					wantCalls = 2
				}
				if calls := fr.Calls(); len(calls) != wantCalls {
					t.Fatalf("calls = %d, want %d", len(calls), wantCalls)
				}
				if entries := v02ContractDirEntries(t, root); len(entries) != 0 {
					t.Fatalf("root not empty after failure: %v", entries)
				}
			})
		}
	})

	t.Run("workspace root regular file is typed io error", func(t *testing.T) {
		base := v02ContractPrivateDir(t)
		rootFile := filepath.Join(base, "not-a-dir")
		if err := os.WriteFile(rootFile, []byte("keep"), 0o600); err != nil {
			t.Fatalf("write root file: %v", err)
		}
		fr := v02ContractRunnerThatMustNotRun(t)
		_, err := (&Fetcher{Runner: fr}).Fetch(context.Background(), FetchRequest{
			Pkgbase: "example",
			Commit:  v02ContractCommit40,
			Root:    rootFile,
		})
		ae := v02ContractAssertCode(t, err, CodeIOError)
		v02ContractAssertErrorFields(t, ae, "workspace", "example", "")
		v02ContractAssertNoSubstring(t, ae.Error(), "keep", "workspace root error")
		if b, readErr := os.ReadFile(rootFile); readErr != nil || string(b) != "keep" {
			t.Fatalf("root regular file modified: %q, %v", b, readErr)
		}
		if calls := fr.Calls(); len(calls) != 0 {
			t.Fatalf("runner calls = %d, want 0", len(calls))
		}
	})

	t.Run("unsafe tree sanitized path and diagnostic", func(t *testing.T) {
		fr := &v02ContractRunner{}
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			if sub := v02ContractSubcmd(inv.Args); sub == "ls-tree" {
				return Result{Stdout: []byte(v02ContractTreeRecord("100644", "blob", v02ContractOID(42), "a/../SECRET"))}, nil
			}
			t.Fatalf("cat-file invoked for unsafe tree")
			return Result{}, nil
		}
		w := v02ContractNewWorkspace(t, fr)
		_, err := w.ReadTree(context.Background(), v02ContractCommit40)
		ae := v02ContractAssertCode(t, err, CodeVerificationFailed)
		v02ContractAssertErrorFields(t, ae, "read_tree", "example", v02ContractCommit40)
		if ae.Diagnostic != DiagnosticUnsafeTree {
			t.Fatalf("diagnostic = %q, want %q", ae.Diagnostic, DiagnosticUnsafeTree)
		}
		v02ContractAssertNoSubstring(t, ae.Error(), "SECRET", "unsafe tree error")
	})

	t.Run("canonical aliases and CodeOf", func(t *testing.T) {
		if CodeEnvironmentMissingTool != CodeMissingTool {
			t.Fatalf("CodeEnvironmentMissingTool = %q, want %q", CodeEnvironmentMissingTool, CodeMissingTool)
		}
		if DiagnosticReviewUnsafeTree != DiagnosticUnsafeTree {
			t.Fatalf("DiagnosticReviewUnsafeTree = %q, want %q", DiagnosticReviewUnsafeTree, DiagnosticUnsafeTree)
		}
		if got := CodeOf(errors.New("plain")); got != "" {
			t.Fatalf("CodeOf(plain) = %q, want empty", got)
		}
		wrapped := fmt.Errorf("outer: %w", &Error{Code: CodeIOError})
		if got := CodeOf(wrapped); got != CodeIOError {
			t.Fatalf("CodeOf(wrapped) = %q, want %q", got, CodeIOError)
		}
	})
}

func TestV02ContractTreeRejectsAdditionalUnsafeCases(t *testing.T) {
	oid := v02ContractOID(51)
	safe := v02ContractTreeRecord("100644", "blob", oid, "safe.txt")
	cases := []struct {
		name string
		out  string
	}{
		{"embedded NUL", "100644 blob " + oid + "\tPKG\x00BUILD\x00"},
		{"CR path", v02ContractTreeRecord("100644", "blob", oid, "bad\rname")},
		{"tab path", v02ContractTreeRecord("100644", "blob", oid, "bad\tname")},
		{"DEL path", v02ContractTreeRecord("100644", "blob", oid, "bad\x7fname")},
		{"unicode control path", v02ContractTreeRecord("100644", "blob", oid, "bad\u0085name")},
		{"drive path", v02ContractTreeRecord("100644", "blob", oid, "C:evil")},
		{"trailing slash", v02ContractTreeRecord("100644", "blob", oid, "dir/")},
		{"bare parent", v02ContractTreeRecord("100644", "blob", oid, "..")},
		{"nested parent", v02ContractTreeRecord("100644", "blob", oid, "a/../SECRET")},
		{"mode 100640", v02ContractTreeRecord("100640", "blob", oid, "f")},
		{"mode 100775", v02ContractTreeRecord("100775", "blob", oid, "f")},
		{"mode 1006440", v02ContractTreeRecord("1006440", "blob", oid, "f")},
		{"type tag", v02ContractTreeRecord("100644", "tag", oid, "f")},
		{"uppercase 64 oid", v02ContractTreeRecord("100644", "blob", strings.Repeat("A", 64), "f")},
		{"header double space", "100644  blob " + oid + "\tf\x00"},
		{"header trailing tab", "100644 blob " + oid + "\t\x00"},
		{"header leading tab", "\t100644 blob " + oid + "\tf\x00"},
		{"safe plus symlink", safe + v02ContractTreeRecord("120000", "blob", v02ContractOID(52), "link")},
		{"safe plus gitlink submodule", safe + v02ContractTreeRecord("160000", "commit", v02ContractOID(53), "submodule")},
		{"safe plus unsupported mode", safe + v02ContractTreeRecord("100777", "blob", v02ContractOID(54), "badmode")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fr := &v02ContractRunner{}
			fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
				if sub := v02ContractSubcmd(inv.Args); sub == "ls-tree" {
					return Result{Stdout: []byte(tc.out)}, nil
				}
				t.Fatalf("cat-file invoked for rejected tree")
				return Result{}, nil
			}
			w := v02ContractNewWorkspace(t, fr)
			_, err := w.ReadTree(context.Background(), v02ContractCommit40)
			ae := v02ContractAssertCode(t, err, CodeVerificationFailed)
			v02ContractAssertErrorFields(t, ae, "read_tree", "example", v02ContractCommit40)
			if ae.Diagnostic != DiagnosticUnsafeTree {
				t.Fatalf("diagnostic = %q, want %q", ae.Diagnostic, DiagnosticUnsafeTree)
			}
			v02ContractAssertNoSubstring(t, ae.Error(), "SECRET", "unsafe tree error")
			calls := fr.Calls()
			if len(calls) != 1 {
				t.Fatalf("calls = %d, want only ls-tree", len(calls))
			}
			v02ContractCheckArgs(t, calls[0].args, "ls-tree", "-r", "-z", "--full-tree", v02ContractCommit40)
			if calls[0].maxStdout != MaxLsTreeBytes {
				t.Fatalf("ls-tree max stdout = %d, want %d", calls[0].maxStdout, MaxLsTreeBytes)
			}
			if tree := w.Tree(); tree.Commit != "" || len(tree.Files) != 0 {
				t.Fatalf("rejected tree was stored: %#v", tree)
			}
		})
	}
}

func TestV02ContractTreeBoundariesAndAcceptance(t *testing.T) {
	t.Run("safe tricky paths modes 64 oid and copy isolation", func(t *testing.T) {
		files := []v02ContractTreeFile{
			{mode: "100755", oid: v02ContractOID(61), path: "tools/run tool.sh", data: []byte("#!/bin/sh\nexit 0\n")},
			{mode: "100644", oid: v02ContractOID(62), path: ".hidden", data: []byte{}},
			{mode: "100644", oid: strings.Repeat("b", 64), path: "café/file.txt", data: []byte{0x00, 0xff, 0x0a}},
			{mode: "100644", oid: v02ContractOID(63), path: "space name.txt", data: []byte("space")},
			{mode: "100644", oid: v02ContractOID(64), path: "dir/sub/file", data: []byte("nested")},
		}
		ls, contents := v02ContractBuildLS(files)
		fr := &v02ContractRunner{}
		fr.fn = v02ContractHandlerForTree(t, ls, contents)
		w := v02ContractNewWorkspace(t, fr)
		tree, err := w.ReadTree(context.Background(), v02ContractCommit64)
		if err != nil {
			t.Fatalf("ReadTree: %v", err)
		}
		if tree.Commit != v02ContractCommit64 || len(tree.Files) != len(files) {
			t.Fatalf("tree = %#v", tree)
		}

		sorted := append([]v02ContractTreeFile(nil), files...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].path < sorted[j].path })
		wantApproval := make([]aurreview.File, len(sorted))
		for i, f := range sorted {
			got := tree.Files[i]
			if got.Path != f.path || got.Mode != f.mode || got.OID != f.oid {
				t.Fatalf("file[%d] = (%q,%q,%q), want (%q,%q,%q)",
					i, got.Path, got.Mode, got.OID, f.path, f.mode, f.oid)
			}
			if got.SHA256 != v02ContractSHA256(f.data) || got.Size != int64(len(f.data)) {
				t.Fatalf("file[%d] digest/size = (%q,%d), want (%q,%d)",
					i, got.SHA256, got.Size, v02ContractSHA256(f.data), len(f.data))
			}
			wantApproval[i] = aurreview.File{Path: f.path, Mode: f.mode, SHA256: v02ContractSHA256(f.data)}
		}
		if got := tree.ApprovalFiles(); !reflect.DeepEqual(got, wantApproval) {
			t.Fatalf("ApprovalFiles = %#v, want %#v", got, wantApproval)
		}

		// Returned/stored trees and approval file lists must be independent copies.
		tree.Files[0].Path = "MUTATED"
		tree.Files[0].Mode = "100644"
		approvals := w.Tree().ApprovalFiles()
		if len(approvals) != len(wantApproval) || !reflect.DeepEqual(approvals, wantApproval) {
			t.Fatalf("stored tree changed after mutating returned tree: %#v", approvals)
		}
		approvals[0].Path = "MUTATED-AGAIN"
		if got := w.Tree().ApprovalFiles(); !reflect.DeepEqual(got, wantApproval) {
			t.Fatalf("stored tree changed after mutating ApprovalFiles result: %#v", got)
		}

		// A later failed ReadTree must not overwrite the last valid tree.
		fr.Reset()
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			return Result{Stdout: []byte(v02ContractTreeRecord("120000", "blob", v02ContractOID(65), "link"))}, nil
		}
		if _, err := w.ReadTree(context.Background(), v02ContractCommit40); err == nil {
			t.Fatal("unsafe ReadTree succeeded")
		}
		if got := w.Tree(); got.Commit != v02ContractCommit64 || len(got.Files) != len(files) {
			t.Fatalf("failed ReadTree overwrote stored tree: %#v", got)
		}
	})

	t.Run("path length depth and component boundaries", func(t *testing.T) {
		oid := v02ContractOID(66)
		parts := make([]string, 0, 17)
		for i := 0; i < 15; i++ {
			parts = append(parts, strings.Repeat("a", 255))
		}
		parts = append(parts, strings.Repeat("b", 254), "c")
		exact := strings.Join(parts, "/")
		if len(exact) != MaxTreePathBytes || len(parts) > MaxTreePathDepth {
			t.Fatalf("test setup: exact path len=%d components=%d", len(exact), len(parts))
		}
		entries, err := parseTreeEntries([]byte(v02ContractTreeRecord("100644", "blob", oid, exact)),
			"read_tree", "example", v02ContractCommit40)
		if err != nil || len(entries) != 1 || entries[0].Path != exact {
			t.Fatalf("exact max path parse = (%#v, %v), want accepted", entries, err)
		}

		tooLong := exact[:len(exact)-1] + "cd"
		if len(tooLong) != MaxTreePathBytes+1 {
			t.Fatalf("test setup: tooLong len=%d", len(tooLong))
		}
		_, err = parseTreeEntries([]byte(v02ContractTreeRecord("100644", "blob", oid, tooLong)),
			"read_tree", "example", v02ContractCommit40)
		ae := v02ContractAssertCode(t, err, CodeVerificationFailed)
		if ae.Diagnostic != DiagnosticUnsafeTree {
			t.Fatalf("overlong path diagnostic = %q", ae.Diagnostic)
		}

		depth256 := strings.Repeat("d/", MaxTreePathDepth-1) + "d"
		entries, err = parseTreeEntries([]byte(v02ContractTreeRecord("100644", "blob", oid, depth256)),
			"read_tree", "example", v02ContractCommit40)
		if err != nil || len(entries) != 1 || entries[0].Path != depth256 {
			t.Fatalf("max depth path parse = (%#v, %v), want accepted", entries, err)
		}
		depth257 := strings.Repeat("d/", MaxTreePathDepth) + "d"
		_, err = parseTreeEntries([]byte(v02ContractTreeRecord("100644", "blob", oid, depth257)),
			"read_tree", "example", v02ContractCommit40)
		ae = v02ContractAssertCode(t, err, CodeVerificationFailed)
		if ae.Diagnostic != DiagnosticUnsafeTree {
			t.Fatalf("over-depth path diagnostic = %q", ae.Diagnostic)
		}

		comp255 := strings.Repeat("e", 255)
		entries, err = parseTreeEntries([]byte(v02ContractTreeRecord("100644", "blob", oid, comp255)),
			"read_tree", "example", v02ContractCommit40)
		if err != nil || len(entries) != 1 || entries[0].Path != comp255 {
			t.Fatalf("255-byte component parse = (%#v, %v), want accepted", entries, err)
		}
		comp256 := strings.Repeat("e", 256)
		_, err = parseTreeEntries([]byte(v02ContractTreeRecord("100644", "blob", oid, comp256)),
			"read_tree", "example", v02ContractCommit40)
		ae = v02ContractAssertCode(t, err, CodeVerificationFailed)
		if ae.Diagnostic != DiagnosticUnsafeTree {
			t.Fatalf("256-byte component diagnostic = %q", ae.Diagnostic)
		}
	})

	t.Run("tree entry count boundary", func(t *testing.T) {
		oid := v02ContractOID(67)
		var b strings.Builder
		for i := 0; i < MaxTreeEntries; i++ {
			b.WriteString(v02ContractTreeRecord("100644", "blob", oid, fmt.Sprintf("f%05d", i)))
		}
		entries, err := parseTreeEntries([]byte(b.String()), "read_tree", "example", v02ContractCommit40)
		if err != nil || len(entries) != MaxTreeEntries {
			t.Fatalf("max entries parse = (%d, %v), want %d entries", len(entries), err, MaxTreeEntries)
		}
		b.WriteString(v02ContractTreeRecord("100644", "blob", oid, fmt.Sprintf("f%05d", MaxTreeEntries)))
		_, err = parseTreeEntries([]byte(b.String()), "read_tree", "example", v02ContractCommit40)
		ae := v02ContractAssertCode(t, err, CodeVerificationFailed)
		if ae.Diagnostic != DiagnosticUnsafeTree {
			t.Fatalf("over-limit entry diagnostic = %q", ae.Diagnostic)
		}
	})

	t.Run("cancellation between blobs", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ls := v02ContractTreeRecord("100644", "blob", v02ContractOID(68), "a.txt") +
			v02ContractTreeRecord("100644", "blob", v02ContractOID(69), "b.txt")
		fr := &v02ContractRunner{}
		fr.fn = func(runCtx context.Context, inv Invocation, call int) (Result, error) {
			switch v02ContractSubcmd(inv.Args) {
			case "ls-tree":
				return Result{Stdout: []byte(ls)}, nil
			case "cat-file":
				cancel()
				return Result{Stdout: []byte("first")}, nil
			default:
				t.Fatalf("unexpected subcommand %q", v02ContractSubcmd(inv.Args))
				return Result{}, nil
			}
		}
		w := v02ContractNewWorkspace(t, fr)
		_, err := w.ReadTree(ctx, v02ContractCommit40)
		ae := v02ContractAssertCode(t, err, CodeCancelled)
		v02ContractAssertErrorFields(t, ae, "read_tree", "example", v02ContractCommit40)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel error does not unwrap to context.Canceled: %v", err)
		}
		if calls := fr.Calls(); len(calls) != 2 {
			t.Fatalf("calls = %d, want ls-tree plus first cat-file only", len(calls))
		}
		if tree := w.Tree(); tree.Commit != "" || len(tree.Files) != 0 {
			t.Fatalf("canceled ReadTree stored partial tree: %#v", tree)
		}
	})
}

func TestV02ContractMaterializeFidelityPermissionsAndNoEscape(t *testing.T) {
	t.Run("success exact content permissions and cleanup", func(t *testing.T) {
		files := []v02ContractTreeFile{
			{mode: "100755", oid: v02ContractOID(71), path: "tools/run tool.sh", data: []byte("#!/bin/sh\nexit 0\n")},
			{mode: "100644", oid: v02ContractOID(72), path: "empty.txt", data: []byte{}},
			{mode: "100644", oid: v02ContractOID(73), path: "nested/dir/data.bin", data: []byte{0x00, 0x01, 0x02, 0xff, 0x0a}},
			{mode: "100644", oid: v02ContractOID(74), path: "café/file.txt", data: []byte("unicode\n")},
		}
		ls, contents := v02ContractBuildLS(files)
		fr := &v02ContractRunner{}
		fr.fn = v02ContractHandlerForTree(t, ls, contents)
		w := v02ContractNewWorkspace(t, fr)
		parent := v02ContractPrivateDir(t)
		dest := filepath.Join(parent, "materialized")
		mat, err := w.Materialize(context.Background(), dest, v02ContractCommit40)
		if err != nil {
			t.Fatalf("Materialize: %v", err)
		}
		if mat == nil || mat.Dir != dest {
			t.Fatalf("Materialized = %#v, want Dir %q", mat, dest)
		}

		sorted := append([]v02ContractTreeFile(nil), files...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].path < sorted[j].path })
		wantFiles := make([]aurreview.File, len(sorted))
		for i, f := range sorted {
			wantFiles[i] = aurreview.File{Path: f.path, Mode: f.mode, SHA256: v02ContractSHA256(f.data)}
		}
		if !reflect.DeepEqual(mat.Files, wantFiles) {
			t.Fatalf("mat.Files = %#v, want %#v", mat.Files, wantFiles)
		}
		if info, err := os.Lstat(dest); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("dest mode/stat = %v, %v", info, err)
		}
		for _, f := range sorted {
			p := filepath.Join(dest, filepath.FromSlash(f.path))
			info, err := os.Lstat(p)
			if err != nil {
				t.Fatalf("lstat %q: %v", f.path, err)
			}
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				t.Fatalf("%q is not a regular non-symlink file: %v", f.path, info.Mode())
			}
			wantPerm := os.FileMode(0o600)
			if f.mode == "100755" {
				wantPerm = 0o700
			}
			if info.Mode().Perm() != wantPerm {
				t.Fatalf("%q mode = %o, want %o", f.path, info.Mode().Perm(), wantPerm)
			}
			b, err := os.ReadFile(p)
			if err != nil || !bytes.Equal(b, f.data) {
				t.Fatalf("%q content = %q, %v; want %q", f.path, b, err, f.data)
			}
		}
		for _, relDir := range []string{"tools", "nested", "nested/dir", "café"} {
			p := filepath.Join(dest, filepath.FromSlash(relDir))
			info, err := os.Lstat(p)
			if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
				t.Fatalf("dir %q mode/stat = %v, %v", relDir, info, err)
			}
		}
		if err := filepath.WalkDir(dest, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("unexpected symlink at %q", path)
			}
			return nil
		}); err != nil {
			t.Fatalf("materialized tree contains unexpected entry: %v", err)
		}

		calls := fr.Calls()
		if len(calls) != 1+2*len(files) {
			t.Fatalf("calls = %d, want ls-tree plus two cat-file per file = %d", len(calls), 1+2*len(files))
		}
		v02ContractCheckArgs(t, calls[0].args, "ls-tree", "-r", "-z", "--full-tree", v02ContractCommit40)
		for _, f := range sorted {
			// Each oid must be read once for the tree digest and once for materialization.
			seen := 0
			for _, call := range calls[1:] {
				rest := v02ContractSubArgs(call.args)
				if len(rest) == 3 && rest[0] == "cat-file" && rest[1] == "blob" && rest[2] == f.oid {
					seen++
					if call.maxStdout != MaxTreeBlobBytes {
						t.Fatalf("cat-file bound for %q = %d, want %d", f.path, call.maxStdout, MaxTreeBlobBytes)
					}
				}
			}
			if seen != 2 {
				t.Fatalf("blob %q read %d times, want 2", f.path, seen)
			}
		}

		if err := mat.Close(); err != nil {
			t.Fatalf("mat.Close: %v", err)
		}
		if _, err := os.Lstat(dest); !os.IsNotExist(err) {
			t.Fatalf("dest still exists after Close: %v", err)
		}
		if entries := v02ContractDirEntries(t, parent); len(entries) != 0 {
			t.Fatalf("materialize parent not clean after Close: %v", entries)
		}
	})

	t.Run("unsafe trees never create dest or escape parent", func(t *testing.T) {
		oid := v02ContractOID(75)
		safe := v02ContractTreeRecord("100644", "blob", oid, "safe.txt")
		cases := []struct {
			name string
			out  string
		}{
			{"traversal", v02ContractTreeRecord("100644", "blob", oid, "../escape")},
			{"absolute", v02ContractTreeRecord("100644", "blob", oid, "/etc/passwd")},
			{"backslash traversal", v02ContractTreeRecord("100644", "blob", oid, "..\\escape")},
			{"symlink", v02ContractTreeRecord("120000", "blob", oid, "link")},
			{"gitlink", v02ContractTreeRecord("160000", "commit", oid, "sub")},
			{"safe then symlink", safe + v02ContractTreeRecord("120000", "blob", v02ContractOID(76), "zlink")},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				parent := v02ContractPrivateDir(t)
				sentinel := filepath.Join(parent, "sentinel.txt")
				if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
					t.Fatalf("write sentinel: %v", err)
				}
				dest := filepath.Join(parent, "materialized")
				fr := &v02ContractRunner{}
				fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
					if sub := v02ContractSubcmd(inv.Args); sub == "ls-tree" {
						return Result{Stdout: []byte(tc.out)}, nil
					}
					t.Fatalf("cat-file called for unsafe materialize tree")
					return Result{}, nil
				}
				w := v02ContractNewWorkspace(t, fr)
				mat, err := w.Materialize(context.Background(), dest, v02ContractCommit40)
				if mat != nil {
					t.Fatal("Materialize returned non-nil for unsafe tree")
				}
				ae := v02ContractAssertCode(t, err, CodeVerificationFailed)
				v02ContractAssertErrorFields(t, ae, "read_tree", "example", v02ContractCommit40)
				if ae.Diagnostic != DiagnosticUnsafeTree {
					t.Fatalf("diagnostic = %q, want %q", ae.Diagnostic, DiagnosticUnsafeTree)
				}
				if _, statErr := os.Lstat(dest); !os.IsNotExist(statErr) {
					t.Fatalf("dest created for unsafe tree: %v", statErr)
				}
				if _, statErr := os.Lstat(filepath.Join(parent, "escape")); !os.IsNotExist(statErr) {
					t.Fatalf("traversal target created near destination parent: %v", statErr)
				}
				if b, readErr := os.ReadFile(sentinel); readErr != nil || string(b) != "keep" {
					t.Fatalf("sentinel modified: %q, %v", b, readErr)
				}
				if entries := v02ContractDirEntries(t, parent); !reflect.DeepEqual(entries, []string{"sentinel.txt"}) {
					t.Fatalf("parent entries = %v, want only sentinel.txt", entries)
				}
				if calls := fr.Calls(); len(calls) != 1 {
					t.Fatalf("calls = %d, want only ls-tree", len(calls))
				}
			})
		}
	})

	t.Run("partial write cleanup on second blob mismatch and failure", func(t *testing.T) {
		files := []v02ContractTreeFile{
			{mode: "100644", oid: v02ContractOID(77), path: "a/deep/one.txt", data: []byte("first")},
			{mode: "100644", oid: v02ContractOID(78), path: "z.txt", data: []byte("second")},
		}
		ls, contents := v02ContractBuildLS(files)
		cases := []struct {
			name         string
			secondResult func() (Result, error)
		}{
			{
				name: "content mismatch",
				secondResult: func() (Result, error) {
					return Result{Stdout: []byte("TAMPERED-SECRET")}, nil
				},
			},
			{
				name: "cat-file nonzero",
				secondResult: func() (Result, error) {
					return Result{ExitCode: 1, Stderr: []byte("RAW-SECRET-STDERR")}, nil
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				parent := v02ContractPrivateDir(t)
				dest := filepath.Join(parent, "materialized")
				oidB := files[1].oid
				catCalls := 0
				fr := &v02ContractRunner{}
				fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
					switch v02ContractSubcmd(inv.Args) {
					case "ls-tree":
						return Result{Stdout: []byte(ls)}, nil
					case "cat-file":
						rest := v02ContractSubArgs(inv.Args)
						if len(rest) != 3 || rest[1] != "blob" {
							t.Fatalf("unexpected cat-file argv: %#v", rest)
						}
						oid := rest[2]
						catCalls++
						if oid == oidB && catCalls > 2 {
							return tc.secondResult()
						}
						return Result{Stdout: contents[oid]}, nil
					default:
						t.Fatalf("unexpected subcommand %q", v02ContractSubcmd(inv.Args))
						return Result{}, nil
					}
				}
				w := v02ContractNewWorkspace(t, fr)
				mat, err := w.Materialize(context.Background(), dest, v02ContractCommit40)
				if mat != nil {
					t.Fatal("Materialize returned non-nil on failure")
				}
				ae := v02ContractAssertCode(t, err, CodeVerificationFailed)
				v02ContractAssertErrorFields(t, ae, "materialize", "example", v02ContractCommit40)
				for _, forbidden := range []string{"TAMPERED", "RAW-SECRET"} {
					v02ContractAssertNoSubstring(t, ae.Error(), forbidden, "partial materialize failure")
				}
				if catCalls < 4 {
					t.Fatalf("catCalls = %d, want first materialize blob written before failure", catCalls)
				}
				if _, statErr := os.Lstat(dest); !os.IsNotExist(statErr) {
					t.Fatalf("dest not removed after partial write failure: %v", statErr)
				}
				if entries := v02ContractDirEntries(t, parent); len(entries) != 0 {
					t.Fatalf("parent not clean after partial write failure: %v", entries)
				}
			})
		}
	})

	t.Run("snapshot tampering rejected and cleaned", func(t *testing.T) {
		files := []v02ContractTreeFile{
			{mode: "100644", oid: v02ContractOID(79), path: "a.txt", data: []byte("alpha")},
			{mode: "100644", oid: v02ContractOID(80), path: "b.txt", data: []byte("beta")},
		}
		ls, contents := v02ContractBuildLS(files)
		for _, inject := range []string{"extrafile", "symlink"} {
			t.Run(inject, func(t *testing.T) {
				parent := v02ContractPrivateDir(t)
				dest := filepath.Join(parent, "materialized")
				oidB := files[1].oid
				catCalls := 0
				injected := false
				fr := &v02ContractRunner{}
				fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
					switch v02ContractSubcmd(inv.Args) {
					case "ls-tree":
						return Result{Stdout: []byte(ls)}, nil
					case "cat-file":
						rest := v02ContractSubArgs(inv.Args)
						if len(rest) != 3 || rest[1] != "blob" {
							t.Fatalf("unexpected cat-file argv: %#v", rest)
						}
						oid := rest[2]
						catCalls++
						if oid == oidB && catCalls == 4 && !injected {
							injected = true
							if inject == "extrafile" {
								if err := os.WriteFile(filepath.Join(dest, "injected.txt"), []byte("injected"), 0o600); err != nil {
									t.Fatalf("inject extra file: %v", err)
								}
							} else {
								if err := os.Symlink("a.txt", filepath.Join(dest, "injected-link")); err != nil {
									t.Fatalf("inject symlink: %v", err)
								}
							}
						}
						return Result{Stdout: contents[oid]}, nil
					default:
						t.Fatalf("unexpected subcommand %q", v02ContractSubcmd(inv.Args))
						return Result{}, nil
					}
				}
				w := v02ContractNewWorkspace(t, fr)
				mat, err := w.Materialize(context.Background(), dest, v02ContractCommit40)
				if mat != nil {
					t.Fatal("Materialize accepted tampered destination")
				}
				if !injected || catCalls != 4 {
					t.Fatalf("test injection setup failed: injected=%v catCalls=%d", injected, catCalls)
				}
				ae := v02ContractAssertCode(t, err, CodeVerificationFailed)
				v02ContractAssertErrorFields(t, ae, "materialize", "example", v02ContractCommit40)
				v02ContractAssertNoSubstring(t, ae.Error(), "injected", "snapshot tamper error")
				if _, statErr := os.Lstat(dest); !os.IsNotExist(statErr) {
					t.Fatalf("dest not removed after snapshot failure: %v", statErr)
				}
				if entries := v02ContractDirEntries(t, parent); len(entries) != 0 {
					t.Fatalf("parent not clean after snapshot failure: %v", entries)
				}
			})
		}
	})

	t.Run("cancel after partial write cleans up", func(t *testing.T) {
		files := []v02ContractTreeFile{
			{mode: "100644", oid: v02ContractOID(81), path: "a.txt", data: []byte("alpha")},
			{mode: "100644", oid: v02ContractOID(82), path: "b.txt", data: []byte("beta")},
		}
		ls, contents := v02ContractBuildLS(files)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		parent := v02ContractPrivateDir(t)
		dest := filepath.Join(parent, "materialized")
		oidA := files[0].oid
		catCalls := 0
		fr := &v02ContractRunner{}
		fr.fn = func(runCtx context.Context, inv Invocation, call int) (Result, error) {
			switch v02ContractSubcmd(inv.Args) {
			case "ls-tree":
				return Result{Stdout: []byte(ls)}, nil
			case "cat-file":
				rest := v02ContractSubArgs(inv.Args)
				if len(rest) != 3 || rest[1] != "blob" {
					t.Fatalf("unexpected cat-file argv: %#v", rest)
				}
				oid := rest[2]
				catCalls++
				if oid == oidA && catCalls == 3 {
					cancel()
				}
				return Result{Stdout: contents[oid]}, nil
			default:
				t.Fatalf("unexpected subcommand %q", v02ContractSubcmd(inv.Args))
				return Result{}, nil
			}
		}
		w := v02ContractNewWorkspace(t, fr)
		mat, err := w.Materialize(ctx, dest, v02ContractCommit40)
		if mat != nil {
			t.Fatal("Materialize returned non-nil after cancellation")
		}
		ae := v02ContractAssertCode(t, err, CodeCancelled)
		v02ContractAssertErrorFields(t, ae, "materialize", "example", v02ContractCommit40)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel error does not unwrap to context.Canceled: %v", err)
		}
		if catCalls != 3 {
			t.Fatalf("catFile calls = %d, want first materialize write then cancellation before second", catCalls)
		}
		if calls := fr.Calls(); len(calls) != 4 {
			t.Fatalf("calls = %d, want ls-tree + 3 cat-file", len(calls))
		}
		if _, statErr := os.Lstat(dest); !os.IsNotExist(statErr) {
			t.Fatalf("dest not removed after partial-write cancellation: %v", statErr)
		}
		if entries := v02ContractDirEntries(t, parent); len(entries) != 0 {
			t.Fatalf("parent not clean after partial-write cancellation: %v", entries)
		}
	})

	t.Run("nil context rejected before runner or dest", func(t *testing.T) {
		fr := v02ContractRunnerThatMustNotRun(t)
		w := v02ContractNewWorkspace(t, fr)
		parent := v02ContractPrivateDir(t)
		dest := filepath.Join(parent, "materialized")
		mat, err := w.Materialize(nil, dest, v02ContractCommit40) //nolint:staticcheck
		if mat != nil {
			t.Fatal("Materialize(nil) returned non-nil")
		}
		ae := v02ContractAssertCode(t, err, CodeRuntimeError)
		v02ContractAssertErrorFields(t, ae, "materialize", "example", v02ContractCommit40)
		if _, statErr := os.Lstat(dest); !os.IsNotExist(statErr) {
			t.Fatalf("dest created with nil context: %v", statErr)
		}
		if calls := fr.Calls(); len(calls) != 0 {
			t.Fatalf("runner calls = %d, want 0", len(calls))
		}
	})
}

func TestV02ContractTryFetchCommitRejectsSubstitution(t *testing.T) {
	t.Run("rev-parse mismatch after exact fetch", func(t *testing.T) {
		fr := &v02ContractRunner{}
		fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
			switch call {
			case 0:
				return Result{ExitCode: 1}, nil
			case 1:
				return Result{ExitCode: 0}, nil
			case 2:
				return Result{Stdout: []byte(v02ContractCommit40Alt + "\n")}, nil
			default:
				t.Fatalf("unexpected call %d after rev-parse mismatch", call)
				return Result{}, nil
			}
		}
		w := v02ContractNewWorkspace(t, fr)
		ok, err := w.TryFetchCommit(context.Background(), v02ContractCommit40)
		if ok {
			t.Fatal("TryFetchCommit accepted substituted commit")
		}
		ae := v02ContractAssertCode(t, err, CodeVerificationFailed)
		v02ContractAssertErrorFields(t, ae, "verify_commit", "example", v02ContractCommit40)
		calls := fr.Calls()
		if len(calls) != 3 {
			t.Fatalf("calls = %d, want local rev-parse + exact fetch + verify rev-parse", len(calls))
		}
		url := aurGitURL("example")
		v02ContractCheckArgs(t, calls[0].args,
			"rev-parse", "--verify", "--end-of-options", v02ContractCommit40+"^{commit}")
		v02ContractCheckArgs(t, calls[1].args,
			"fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--depth=1", "--",
			url, v02ContractCommit40)
		v02ContractCheckArgs(t, calls[2].args,
			"rev-parse", "--verify", "--end-of-options", v02ContractCommit40+"^{commit}")
		for _, call := range calls {
			if sub := v02ContractSubcmd(call.args); sub == "cat-file" {
				t.Fatal("cat-file called after commit resolution mismatch")
			}
		}
	})

	t.Run("malformed and non-identical rev-parse output", func(t *testing.T) {
		outputs := [][]byte{
			[]byte(v02ContractCommit40 + "\n" + v02ContractCommit40 + "\n"),
			[]byte(strings.ToUpper(v02ContractCommit40) + "\n"),
			[]byte(v02ContractCommit40 + "\r\n"),
			[]byte(v02ContractCommit40 + "\x00\n"),
			[]byte(""),
			[]byte(v02ContractCommit40 + " \n"),
		}
		for i, out := range outputs {
			t.Run(fmt.Sprintf("output_%d", i), func(t *testing.T) {
				fr := &v02ContractRunner{}
				fr.fn = func(ctx context.Context, inv Invocation, call int) (Result, error) {
					switch v02ContractSubcmd(inv.Args) {
					case "rev-parse":
						return Result{Stdout: out}, nil
					case "cat-file":
						t.Fatalf("cat-file called for malformed rev-parse output")
					default:
						t.Fatalf("unexpected subcommand %q", v02ContractSubcmd(inv.Args))
					}
					return Result{}, nil
				}
				w := v02ContractNewWorkspace(t, fr)
				ok, err := w.TryFetchCommit(context.Background(), v02ContractCommit40)
				if ok {
					t.Fatal("TryFetchCommit accepted malformed rev-parse output")
				}
				ae := v02ContractAssertCode(t, err, CodeVerificationFailed)
				v02ContractAssertErrorFields(t, ae, "verify_commit", "example", v02ContractCommit40)
				if calls := fr.Calls(); len(calls) != 1 {
					t.Fatalf("calls = %d, want only local rev-parse", len(calls))
				}
			})
		}
	})
}

func TestV02ContractCommit64TreeMaterialization(t *testing.T) {
	// A 64-character lowercase commit and 64-character blob oid must flow through
	// tree validation and materialization without truncation or substitution.
	files := []v02ContractTreeFile{
		{mode: "100644", oid: v02ContractCommit64Alt, path: "PKGBUILD", data: []byte("pkgname=example\n")},
	}
	ls, contents := v02ContractBuildLS(files)
	fr := &v02ContractRunner{}
	fr.fn = v02ContractHandlerForTree(t, ls, contents)
	w := v02ContractNewWorkspace(t, fr)
	parent := v02ContractPrivateDir(t)
	dest := filepath.Join(parent, "materialized")
	mat, err := w.Materialize(context.Background(), dest, v02ContractCommit64)
	if err != nil {
		t.Fatalf("Materialize 64-char commit: %v", err)
	}
	defer mat.Close()
	want := []aurreview.File{{
		Path:   "PKGBUILD",
		Mode:   aurreview.ModeRegular,
		SHA256: v02ContractSHA256(files[0].data),
	}}
	if !reflect.DeepEqual(mat.Files, want) {
		t.Fatalf("mat.Files = %#v, want %#v", mat.Files, want)
	}
	if tree := w.Tree(); tree.Commit != v02ContractCommit64 || len(tree.Files) != 1 || tree.Files[0].OID != v02ContractCommit64Alt {
		t.Fatalf("stored tree = %#v", tree)
	}
}
