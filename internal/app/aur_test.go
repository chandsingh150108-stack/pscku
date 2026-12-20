package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"pscku/internal/aur"
	"pscku/internal/aurgit"
	"pscku/internal/buildsandbox"
)

var (
	testCommitA = strings.Repeat("a", 40)
	testCommitB = strings.Repeat("b", 40)
	testCommitC = strings.Repeat("c", 40)
)

const testSRCINFO = `pkgbase = foo
	pkgver = 1.0
	pkgrel = 1
	arch = x86_64
	makedepends = make
	checkdepends = checktool

pkgname = foo
	makedepends = glibc
`

func testTree(entries map[string]string) map[string]fakeGitFile {
	files := make(map[string]fakeGitFile, len(entries))
	for path, content := range entries {
		mode := "100644"
		if strings.HasPrefix(path, "bin/") {
			mode = "100755"
		}
		files[path] = fakeGitFile{mode: mode, content: []byte(content)}
	}
	return files
}

type fakeGitFile struct {
	mode    string
	content []byte
}

type fakeGitRepo struct {
	commits map[string]map[string]fakeGitFile
	oids    map[string][]byte
}

// fakeGitRunner simulates the fixed aurgit git command surface deterministically
// without invoking git or network access.
type fakeGitRunner struct {
	mu      sync.Mutex
	commits map[string]map[string]fakeGitFile
	head    string
	calls   []aurgit.Invocation
	repos   map[string]*fakeGitRepo
	runErr  error
}

func newFakeGitRunner(commits map[string]map[string]fakeGitFile, head string) *fakeGitRunner {
	return &fakeGitRunner{
		commits: commits,
		head:    head,
		repos:   make(map[string]*fakeGitRepo),
	}
}

func (f *fakeGitRunner) setCommit(commit string, files map[string]fakeGitFile) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.commits == nil {
		f.commits = make(map[string]map[string]fakeGitFile)
	}
	f.commits[commit] = files
}

func (f *fakeGitRunner) setHead(head string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.head = head
}

func (f *fakeGitRunner) setRunErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runErr = err
}

func (f *fakeGitRunner) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeGitRunner) recorded() []aurgit.Invocation {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]aurgit.Invocation, len(f.calls))
	copy(out, f.calls)
	return out
}

func fakeOID(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])[:40]
}

func (f *fakeGitRunner) addCommitLocked(repo *fakeGitRepo, commit string) {
	files, ok := f.commits[commit]
	if !ok {
		return
	}
	repo.commits[commit] = files
	for _, file := range files {
		repo.oids[fakeOID(file.content)] = append([]byte(nil), file.content...)
	}
}

func (f *fakeGitRunner) Run(ctx context.Context, inv aurgit.Invocation) (aurgit.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, aurgit.Invocation{
		Dir:            inv.Dir,
		Env:            append([]string(nil), inv.Env...),
		Args:           append([]string(nil), inv.Args...),
		MaxStdoutBytes: inv.MaxStdoutBytes,
		MaxStderrBytes: inv.MaxStderrBytes,
	})
	if f.runErr != nil {
		return aurgit.Result{}, f.runErr
	}
	args := inv.Args
	i := 0
	for i+1 < len(args) && args[i] == "-c" {
		i += 2
	}
	if i >= len(args) {
		return aurgit.Result{ExitCode: 1}, errors.New("fake git: empty command")
	}
	sub := args[i]
	rest := args[i+1:]
	switch sub {
	case "init":
		f.repos[inv.Dir] = &fakeGitRepo{
			commits: make(map[string]map[string]fakeGitFile),
			oids:    make(map[string][]byte),
		}
		return aurgit.Result{}, nil
	case "ls-remote":
		if f.head == "" {
			return aurgit.Result{ExitCode: 1}, nil
		}
		return aurgit.Result{Stdout: []byte(f.head + "\tHEAD\n")}, nil
	case "fetch":
		if len(rest) == 0 {
			return aurgit.Result{ExitCode: 1}, nil
		}
		repo := f.repos[inv.Dir]
		if repo == nil {
			return aurgit.Result{ExitCode: 1}, nil
		}
		ref := rest[len(rest)-1]
		if !strings.Contains(ref, "refs/") {
			f.addCommitLocked(repo, ref)
		}
		return aurgit.Result{}, nil
	case "rev-parse":
		repo := f.repos[inv.Dir]
		if repo == nil || len(rest) == 0 {
			return aurgit.Result{ExitCode: 1}, nil
		}
		commit := strings.TrimSuffix(rest[len(rest)-1], "^{commit}")
		if _, ok := repo.commits[commit]; !ok {
			return aurgit.Result{ExitCode: 1}, nil
		}
		return aurgit.Result{Stdout: []byte(commit + "\n")}, nil
	case "cat-file":
		repo := f.repos[inv.Dir]
		if repo == nil || len(rest) < 2 {
			return aurgit.Result{ExitCode: 1}, nil
		}
		if rest[0] == "-t" {
			if _, ok := repo.commits[rest[1]]; !ok {
				return aurgit.Result{ExitCode: 1}, nil
			}
			return aurgit.Result{Stdout: []byte("commit\n")}, nil
		}
		if rest[0] == "blob" {
			content, ok := repo.oids[rest[1]]
			if !ok {
				return aurgit.Result{ExitCode: 1}, nil
			}
			return aurgit.Result{Stdout: append([]byte(nil), content...)}, nil
		}
		return aurgit.Result{ExitCode: 1}, nil
	case "ls-tree":
		repo := f.repos[inv.Dir]
		if repo == nil || len(rest) == 0 {
			return aurgit.Result{ExitCode: 1}, nil
		}
		commit := rest[len(rest)-1]
		files, ok := repo.commits[commit]
		if !ok {
			return aurgit.Result{ExitCode: 1}, nil
		}
		paths := make([]string, 0, len(files))
		for path := range files {
			paths = append(paths, path)
		}
		sort.Strings(paths)
		var out bytes.Buffer
		for _, path := range paths {
			file := files[path]
			fmt.Fprintf(&out, "%s blob %s\t%s\x00", file.mode, fakeOID(file.content), path)
		}
		return aurgit.Result{Stdout: out.Bytes()}, nil
	default:
		return aurgit.Result{ExitCode: 1}, errors.New("fake git: unexpected command " + sub)
	}
}

type fakeBuildRunner struct {
	mu    sync.Mutex
	calls []buildsandbox.Invocation
	fn    func(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error)
}

func (f *fakeBuildRunner) RunInvocation(ctx context.Context, inv buildsandbox.Invocation) (buildsandbox.BuildResult, error) {
	f.mu.Lock()
	copied := inv
	copied.Args = append([]string(nil), inv.Args...)
	copied.Env = append([]string(nil), inv.Env...)
	f.calls = append(f.calls, copied)
	fn := f.fn
	f.mu.Unlock()
	if fn == nil {
		return buildsandbox.BuildResult{}, nil
	}
	return fn(ctx, inv)
}

func (f *fakeBuildRunner) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeBuildRunner) recorded() []buildsandbox.Invocation {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]buildsandbox.Invocation, len(f.calls))
	copy(out, f.calls)
	return out
}

type fakeHostProbe struct {
	mu           sync.Mutex
	lookPath     int
	lstatCalls   int
	readFile     int
	readDir      int
	installed    map[string]string
	rootfsExists bool
}

func (p *fakeHostProbe) totalCalls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lookPath + p.lstatCalls + p.readFile + p.readDir
}

func (p *fakeHostProbe) setInstalled(installed map[string]string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.installed = installed
}

// newFakeBuildHost returns a deterministic buildsandbox Host that passes the
// fixed preflight checks without running bwrap or reading host package state.
func newFakeBuildHost() (buildsandbox.Host, *fakeHostProbe) {
	probe := &fakeHostProbe{rootfsExists: true, installed: map[string]string{}}
	procFiles := map[string]string{
		"/proc/sys/user/max_user_namespaces":                     "10000\n",
		"/proc/sys/kernel/unprivileged_userns_clone":             "1\n",
		"/proc/sys/kernel/apparmor_restrict_unprivileged_userns": "0\n",
		"/proc/sys/kernel/seccomp/actions_avail":                 "kill_process kill_thread trap errno user_notif trace log allow\n",
		"/proc/self/status":                                      "Name:\ttest\nNoNewPrivs:\t1\n",
		"/proc/filesystems":                                      "nodev\tsysfs\nnodev\toverlay\n",
		"/sys/fs/cgroup/cgroup.controllers":                      "cpu memory\n",
	}
	dbDir := buildsandbox.RootfsTemplatePath + buildsandbox.RootfsPackageDBPath
	dbPrefix := dbDir + "/"
	descEntry := func(path string) (string, bool) {
		if !strings.HasPrefix(path, dbPrefix) || !strings.HasSuffix(path, "/desc") {
			return "", false
		}
		entry := strings.TrimSuffix(strings.TrimPrefix(path, dbPrefix), "/desc")
		if strings.Contains(entry, "/") {
			return "", false
		}
		return entry, true
	}
	host := buildsandbox.Host{
		LookPath: func(name string) (string, error) {
			probe.mu.Lock()
			probe.lookPath++
			probe.mu.Unlock()
			if name == buildsandbox.BwrapPath {
				return buildsandbox.BwrapPath, nil
			}
			return "", os.ErrNotExist
		},
		Lstat: func(path string) (buildsandbox.FileMeta, error) {
			probe.mu.Lock()
			probe.lstatCalls++
			installed := probe.installed
			probe.mu.Unlock()
			switch path {
			case buildsandbox.RootfsTemplatePath:
				return buildsandbox.FileMeta{IsDir: true, Mode: os.ModeDir | 0o755}, nil
			case buildsandbox.RootfsTemplatePath + buildsandbox.MakepkgPath:
				return buildsandbox.FileMeta{Mode: 0o755}, nil
			case buildsandbox.RootfsTemplatePath + buildsandbox.MakepkgConfPath:
				return buildsandbox.FileMeta{Mode: 0o644}, nil
			}
			if entry, ok := descEntry(path); ok {
				if desc, exists := installed[entry]; exists {
					return buildsandbox.FileMeta{Mode: 0o644, Size: int64(len(desc))}, nil
				}
				return buildsandbox.FileMeta{}, os.ErrNotExist
			}
			info, err := os.Lstat(path)
			if err != nil {
				return buildsandbox.FileMeta{}, err
			}
			return buildsandbox.FileMeta{
				IsDir:     info.IsDir(),
				IsSymlink: info.Mode()&os.ModeSymlink != 0,
				Mode:      info.Mode(),
				Size:      info.Size(),
			}, nil
		},
		ReadFile: func(path string) ([]byte, error) {
			probe.mu.Lock()
			probe.readFile++
			installed := probe.installed
			probe.mu.Unlock()
			if content, ok := procFiles[path]; ok {
				return []byte(content), nil
			}
			if entry, ok := descEntry(path); ok {
				if desc, exists := installed[entry]; exists {
					return []byte(desc), nil
				}
			}
			return nil, os.ErrNotExist
		},
		ReadDir: func(path string) ([]string, error) {
			probe.mu.Lock()
			probe.readDir++
			installed := probe.installed
			probe.mu.Unlock()
			if path == dbDir {
				names := make([]string, 0, len(installed))
				for name := range installed {
					names = append(names, name)
				}
				sort.Strings(names)
				return names, nil
			}
			return nil, os.ErrNotExist
		},
	}
	return host, probe
}

func installFakeBuildDeps(e *testEnv) (*fakeBuildRunner, *fakeHostProbe) {
	host, probe := newFakeBuildHost()
	runner := &fakeBuildRunner{}
	e.deps.BuildHost = host
	e.deps.BuildRunner = runner
	return runner, probe
}

func setAURResolve(e *testEnv, mapping map[string]string) {
	e.aur.infoFn = func(ctx context.Context, names ...string) ([]aur.Package, error) {
		out := make([]aur.Package, 0, len(names))
		for _, name := range names {
			base, ok := mapping[name]
			if !ok {
				continue
			}
			pkg := aur.Package{ID: 1, Name: name, PackageBase: base, Version: "1-1"}
			if base != name {
				// Expose both names so ResolvePkgbase matches either operand.
				out = append(out, pkg)
			} else {
				out = append(out, pkg)
			}
		}
		return out, nil
	}
}

func writeAURConfig(t *testing.T, e *testEnv, aurBuild string) {
	t.Helper()
	body := fmt.Sprintf(`{"schema":"pscku.config.v1","aur":{"build":%s}}`, aurBuild)
	dir := filepath.Join(e.root, "config", "pscku")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod config dir: %v", err)
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod config: %v", err)
	}
}

func TestAURSearchAndInfoMetadataOnly(t *testing.T) {
	e := newTestEnv(t)
	e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
		switch query {
		case "foo":
			return []aur.Package{
				{ID: 1, Name: "zeta", PackageBase: "zeta", Version: "2-1", Description: "z desc"},
				{ID: 2, Name: "alpha", PackageBase: "alpha", Version: "1-1"},
			}, nil
		case "bar":
			return []aur.Package{
				{ID: 1, Name: "zeta", PackageBase: "zeta", Version: "2-1", Description: "z desc"},
			}, nil
		default:
			return nil, nil
		}
	}
	e.aur.infoFn = func(ctx context.Context, names ...string) ([]aur.Package, error) {
		out := make([]aur.Package, 0, len(names))
		for _, name := range names {
			if name == "missing" {
				continue
			}
			out = append(out, aur.Package{ID: 1, Name: name, PackageBase: name, Version: "1-1", Description: "desc"})
		}
		return out, nil
	}

	code, out, errOut := e.run("--json", "aur", "search", "foo", "bar")
	if code != 0 {
		t.Fatalf("aur search exit=%d stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	if env["command"] != "aur.search" || env["ok"] != true {
		t.Fatalf("aur search envelope = %v", env)
	}
	data := env["data"].(map[string]any)
	items := data["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("aur search intersection items = %v", items)
	}
	item := items[0].(map[string]any)
	if item["name"] != "zeta" || item["version"] != "2-1" || item["arch"] != "unknown" {
		t.Fatalf("aur search item = %v", item)
	}
	src := item["source"].(map[string]any)
	if src["kind"] != "aur" || src["id"] != "aur" {
		t.Fatalf("aur source ref = %v", src)
	}
	fresh := data["freshness"].([]any)
	if len(fresh) != 1 || fresh[0].(map[string]any)["source"].(map[string]any)["kind"] != "aur" {
		t.Fatalf("aur freshness = %v", fresh)
	}

	code, out, errOut = e.run("--json", "aur", "info", "alpha")
	if code != 0 {
		t.Fatalf("aur info exit=%d stderr=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	data = env["data"].(map[string]any)
	items = data["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("aur info items = %v", items)
	}
	inf := items[0].(map[string]any)
	if inf["name"] != "alpha" || inf["installed"] != false || inf["installed_version"] != nil {
		t.Fatalf("aur info item = %v", inf)
	}

	// Missing AUR names fail the whole command without partial results.
	code, out, _ = e.run("--json", "aur", "info", "alpha", "missing")
	if code != 4 {
		t.Fatalf("aur info missing exit=%d want 4", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "package.not_found" {
		t.Fatalf("aur info missing code = %s", c)
	}
}

func TestAURValidationOfflineAndFailClosedGates(t *testing.T) {
	e := newTestEnv(t)

	// AUR query minimum length validation occurs before any client call.
	code, out, _ := e.run("--json", "aur", "search", "a")
	if code != 2 {
		t.Fatalf("short AUR query exit=%d want 2", code)
	}
	env := decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "usage.invalid_argument" {
		t.Fatalf("short AUR query code = %s", c)
	}
	if len(e.aur.searchCalls) != 0 {
		t.Fatalf("AUR client called for invalid query")
	}

	// Offline AUR metadata has no cache and fails closed without client calls.
	code, out, _ = e.run("--json", "aur", "search", "--offline", "foo")
	if code != 3 {
		t.Fatalf("offline aur search exit=%d want 3", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "offline.metadata_unavailable" {
		t.Fatalf("offline aur search code = %s", c)
	}
	if len(e.aur.searchCalls) != 0 {
		t.Fatalf("AUR client called in offline mode")
	}

	// Non-TTY aur review fails closed with review.required before metadata,
	// git, prompt, or state access and without legacy stub details.
	code, out, _ = e.run("--json", "aur", "review", "foo")
	if code != 5 {
		t.Fatalf("aur review exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "review.required" {
		t.Fatalf("aur review code = %s", c)
	}
	if containsDetailsBool(env, "implemented", false) {
		t.Fatalf("aur review must not report legacy implemented=false detail: %v", env["error"])
	}
	if len(e.aur.infoCalls) != 0 || len(e.aur.searchCalls) != 0 {
		t.Fatalf("non-TTY aur review invoked AUR metadata")
	}

	// Offline aur build fails source.unavailable before RPC/git/consent/workspace.
	code, out, _ = e.run("--json", "--offline", "aur", "build", "foo")
	if code != 3 {
		t.Fatalf("offline aur build exit=%d want 3", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "source.unavailable" {
		t.Fatalf("offline aur build code = %s", c)
	}

	// Online aur build without injected runner fails closed missing_tool.
	code, out, _ = e.run("--json", "aur", "build", "foo")
	if code != 3 {
		t.Fatalf("unconfigured aur build exit=%d want 3", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "environment.missing_tool" {
		t.Fatalf("unconfigured aur build code = %s", c)
	}

	// Invalid config refuses build policy before any external work.
	writeAURConfig(t, e, `{"backend":"nspawn"}`)
	code, out, _ = e.run("--json", "aur", "build", "foo")
	if code != 3 {
		t.Fatalf("nspawn aur build exit=%d want 3", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "sandbox.unavailable" {
		t.Fatalf("nspawn aur build code = %s", c)
	}
	writeAURConfig(t, e, `{"network":true}`)
	code, out, _ = e.run("--json", "aur", "build", "foo")
	if code != 5 {
		t.Fatalf("network config aur build exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "policy.refused" {
		t.Fatalf("network config aur build code = %s", c)
	}
	writeAURConfig(t, e, `{"install_after_build":true}`)
	code, out, _ = e.run("--json", "aur", "build", "foo")
	if code != 5 {
		t.Fatalf("install_after_build aur build exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "policy.install_after_build_unsupported" {
		t.Fatalf("install_after_build aur build code = %s", c)
	}
	if len(e.aur.infoCalls) != 0 || len(e.aur.searchCalls) != 0 || e.runner.callCount() != 0 {
		t.Fatalf("refused aur build invoked external boundaries")
	}

	// aur install remains unconditionally fail-closed with zero external calls.
	code, out, _ = e.run("--json", "aur", "install", "foo")
	if code != 5 {
		t.Fatalf("aur install exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "policy.verified_staging_unavailable" {
		t.Fatalf("aur install code = %s", c)
	}
	if len(e.aur.infoCalls) != 0 || len(e.aur.searchCalls) != 0 || e.runner.callCount() != 0 {
		t.Fatalf("aur install invoked external boundaries")
	}

	// Invalid pkgbase and missing operands are usage errors.
	code, out, _ = e.run("--json", "aur", "review", "bad/name")
	if code != 2 {
		t.Fatalf("invalid pkgbase exit=%d want 2", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "usage.invalid_target" {
		t.Fatalf("invalid pkgbase code = %s", c)
	}
	code, out, _ = e.run("--json", "aur", "build")
	if code != 2 {
		t.Fatalf("missing pkgbase exit=%d want 2", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "usage.missing_argument" {
		t.Fatalf("missing pkgbase code = %s", c)
	}

	// Unsupported AUR options are rejected by cliargs.
	code, out, _ = e.run("--json", "aur", "search", "foo", "--root", "/tmp")
	if code != 2 {
		t.Fatalf("aur --root exit=%d want 2", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "usage.unsupported_flag" {
		t.Fatalf("aur --root code = %s", c)
	}
	code, out, _ = e.run("--json", "aur", "build", "foo", "--yes")
	if code != 2 {
		t.Fatalf("aur --yes exit=%d want 2", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "usage.unsupported_flag" {
		t.Fatalf("aur --yes code = %s", c)
	}

	// Root execution of AUR mutating commands is refused before config load.
	e.euid = 0
	code, out, _ = e.run("--json", "--config", filepath.Join(e.root, "missing.json"), "aur", "build", "foo")
	if code != 5 {
		t.Fatalf("root aur build exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "policy.root_execution_denied" {
		t.Fatalf("root aur build code = %s", c)
	}
	code, out, _ = e.run("--json", "--config", filepath.Join(e.root, "missing.json"), "aur", "review", "foo")
	if code != 5 {
		t.Fatalf("root aur review exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "policy.root_execution_denied" {
		t.Fatalf("root aur review code = %s", c)
	}
	code, out, _ = e.run("--json", "--config", filepath.Join(e.root, "missing.json"), "aur", "install", "foo")
	if code != 5 {
		t.Fatalf("root aur install exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "policy.root_execution_denied" {
		t.Fatalf("root aur install code = %s", c)
	}
}

func containsDetailsBool(env map[string]any, key string, want bool) bool {
	errObj, ok := env["error"].(map[string]any)
	if !ok {
		return false
	}
	details, ok := errObj["details"].(map[string]any)
	if !ok {
		return false
	}
	v, ok := details[key].(bool)
	return ok && v == want
}
