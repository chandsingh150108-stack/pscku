package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"pscku/internal/aur"
	"pscku/internal/external"
	"pscku/internal/externalsource"
	"pscku/internal/pacman"
	"pscku/internal/paths"
	"pscku/internal/sourceregistry"
)

// v02ContractLoader is an independent recording fake for the external source
// seam. It never touches the network, GPG, cache, or durable source state.
type v02ContractLoader struct {
	mu    sync.Mutex
	calls []externalsource.Request
	fn    func(context.Context, externalsource.Request) (*externalsource.Snapshot, error)
}

func (l *v02ContractLoader) Load(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
	l.mu.Lock()
	l.calls = append(l.calls, req)
	fn := l.fn
	l.mu.Unlock()
	if fn == nil {
		return v02ContractSnapshot(req.Source.ID, 1, fixedNow.Add(-time.Second), []external.Package{}...), nil
	}
	return fn(ctx, req)
}

func (l *v02ContractLoader) requests() []externalsource.Request {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]externalsource.Request, len(l.calls))
	copy(out, l.calls)
	return out
}

// v02ContractFactory records ExternalServices construction calls and supplies
// the configured fake loader/error.
type v02ContractFactory struct {
	mu        sync.Mutex
	calls     int
	offline   []bool
	seenPaths []paths.Paths
	loader    externalsource.Loader
	loaderErr error
}

func v02ContractInstallFactory(e *testEnv, loader externalsource.Loader, loaderErr error) *v02ContractFactory {
	f := &v02ContractFactory{loader: loader, loaderErr: loaderErr}
	e.deps.ExternalServices = func(p paths.Paths, offline bool, now func() time.Time, validate func(context.Context, string, string) (bool, error)) (externalsource.Loader, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls++
		f.offline = append(f.offline, offline)
		f.seenPaths = append(f.seenPaths, p)
		if f.loaderErr != nil {
			return nil, f.loaderErr
		}
		return f.loader, nil
	}
	return f
}

func (f *v02ContractFactory) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *v02ContractFactory) offlineFlags() []bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]bool, len(f.offline))
	copy(out, f.offline)
	return out
}

type v02ContractInstalledRecorder struct {
	mu    sync.Mutex
	calls int
	roots []string
	fn    func(context.Context, string) (map[string]string, error)
}

func (r *v02ContractInstalledRecorder) install(e *testEnv) *v02ContractInstalledRecorder {
	e.deps.InstalledPackages = func(ctx context.Context, root string) (map[string]string, error) {
		r.mu.Lock()
		r.calls++
		r.roots = append(r.roots, root)
		fn := r.fn
		r.mu.Unlock()
		if fn != nil {
			return fn(ctx, root)
		}
		return map[string]string{}, nil
	}
	return r
}

func (r *v02ContractInstalledRecorder) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func v02ContractPackage(name, version, arch string) external.Package {
	return external.Package{Name: name, Version: version, Arch: arch}
}

func v02ContractSnapshot(id string, revision int64, fetched time.Time, pkgs ...external.Package) *externalsource.Snapshot {
	if pkgs == nil {
		pkgs = []external.Package{}
	}
	return &externalsource.Snapshot{
		SourceID:  id,
		Revision:  revision,
		FetchedAt: fetched,
		Packages:  pkgs,
	}
}

func v02ContractAddSource(t *testing.T, e *testEnv, id string, enabled bool) {
	t.Helper()
	root := filepath.Join(e.root, "config", "pscku")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatalf("chmod config dir: %v", err)
	}
	store, err := sourceregistry.Open(filepath.Join(root, "sources.json"))
	if err != nil {
		t.Fatalf("open registry: %v", err)
	}
	src, err := sourceregistry.NewSource(id, "https://example.invalid/"+id+"/manifest.json",
		[]string{strings.Repeat("A", 40)}, nil)
	if err != nil {
		t.Fatalf("new source %s: %v", id, err)
	}
	if _, err := store.Add(src); err != nil {
		t.Fatalf("add source %s: %v", id, err)
	}
	if !enabled {
		if _, err := store.Disable(id); err != nil {
			t.Fatalf("disable source %s: %v", id, err)
		}
	}
}

func v02ContractWriteConfig(t *testing.T, e *testEnv, body string) {
	t.Helper()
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

func v02ContractWriteRegistryRaw(t *testing.T, e *testEnv, body string, mode os.FileMode) string {
	t.Helper()
	dir := filepath.Join(e.root, "config", "pscku")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir registry dir: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod registry dir: %v", err)
	}
	path := filepath.Join(dir, "sources.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write registry: %v", err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod registry: %v", err)
	}
	return path
}

func v02ContractWriteFile(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir for %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func v02ContractData(t *testing.T, env map[string]any) map[string]any {
	t.Helper()
	data, ok := env["data"].(map[string]any)
	if !ok {
		t.Fatalf("data = %#v, want object", env["data"])
	}
	return data
}

func v02ContractMaps(t *testing.T, value any, what string) []map[string]any {
	t.Helper()
	raw, ok := value.([]any)
	if !ok {
		t.Fatalf("%s = %#v, want array", what, value)
	}
	out := make([]map[string]any, 0, len(raw))
	for i, item := range raw {
		m, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("%s[%d] = %#v, want object", what, i, item)
		}
		out = append(out, m)
	}
	return out
}

func v02ContractItems(t *testing.T, env map[string]any, key string) []map[string]any {
	t.Helper()
	return v02ContractMaps(t, v02ContractData(t, env)[key], "data."+key)
}

func v02ContractErrorDetails(t *testing.T, env map[string]any) map[string]any {
	t.Helper()
	errObj, ok := env["error"].(map[string]any)
	if !ok {
		t.Fatalf("error = %#v, want object", env["error"])
	}
	details, ok := errObj["details"].(map[string]any)
	if !ok {
		t.Fatalf("error.details = %#v, want object", errObj["details"])
	}
	return details
}

func v02ContractDiagnostics(t *testing.T, env map[string]any) []map[string]any {
	t.Helper()
	details := v02ContractErrorDetails(t, env)
	raw, ok := details["diagnostics"].([]any)
	if !ok {
		t.Fatalf("error.details.diagnostics = %#v, want array", details["diagnostics"])
	}
	out := make([]map[string]any, 0, len(raw))
	for i, d := range raw {
		m, ok := d.(map[string]any)
		if !ok {
			t.Fatalf("diagnostics[%d] = %#v, want object", i, d)
		}
		out = append(out, m)
	}
	return out
}

func v02ContractWarnings(t *testing.T, env map[string]any) []map[string]any {
	t.Helper()
	return v02ContractMaps(t, env["warnings"], "warnings")
}

func v02ContractSourceMap(t *testing.T, m map[string]any, what string) (string, string) {
	t.Helper()
	raw, ok := m["source"].(map[string]any)
	if !ok {
		t.Fatalf("%s source = %#v, want object", what, m["source"])
	}
	kind, _ := raw["kind"].(string)
	id, _ := raw["id"].(string)
	return kind, id
}

func v02ContractForbid(t *testing.T, haystack string, forbidden ...string) {
	t.Helper()
	for _, secret := range forbidden {
		if strings.Contains(haystack, secret) {
			t.Fatalf("output leaked %q: %s", secret, haystack)
		}
	}
}

func v02ContractRegistrySources(t *testing.T, path string) []sourceregistry.Source {
	t.Helper()
	store, err := sourceregistry.Open(path)
	if err != nil {
		t.Fatalf("open registry %s: %v", path, err)
	}
	sources, err := store.List()
	if err != nil {
		t.Fatalf("list registry %s: %v", path, err)
	}
	return sources
}

func TestV02ContractExplicitExternalEmptyAndDisabledRegistries(t *testing.T) {
	runEmptyCase := func(t *testing.T, setup func(*testEnv)) {
		e := newTestEnv(t)
		if setup != nil {
			setup(e)
		}
		loader := &v02ContractLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
			t.Fatalf("external loader invoked for empty/disabled registry: %+v", req)
			return nil, nil
		}}
		factory := v02ContractInstallFactory(e, loader, nil)
		installed := (&v02ContractInstalledRecorder{}).install(e)
		e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
			t.Fatalf("official runner invoked for explicit external command: %v", args)
			return pacman.Result{}, nil
		}
		e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) { return nil, nil }

		code, out, errOut := e.run("--json", "--source", "external", "search", "tool")
		if code != 0 {
			t.Fatalf("explicit external empty search exit=%d stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		if env["ok"] != true || env["command"] != "search" {
			t.Fatalf("explicit external empty search envelope = %v", env)
		}
		data := v02ContractData(t, env)
		if got := v02ContractMaps(t, data["items"], "data.items"); len(got) != 0 {
			t.Fatalf("explicit external empty search items = %v, want none", got)
		}
		if got := v02ContractMaps(t, data["freshness"], "data.freshness"); len(got) != 0 {
			t.Fatalf("explicit external empty search freshness = %v, want none", got)
		}
		if warnings := v02ContractWarnings(t, env); len(warnings) != 0 {
			t.Fatalf("explicit external empty search warnings = %v, want none", warnings)
		}

		code, out, errOut = e.run("--json", "--source", "external", "info", "ghost")
		if code != 4 {
			t.Fatalf("explicit external empty info exit=%d want 4 stderr=%s out=%s", code, errOut, out)
		}
		env = decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != "package.not_found" {
			t.Fatalf("explicit external empty info code = %s", got)
		}
		details := v02ContractErrorDetails(t, env)
		targets, ok := details["targets"].([]any)
		if !ok || len(targets) != 1 || targets[0] != "ghost" {
			t.Fatalf("explicit external empty info targets = %#v, want [ghost]", details["targets"])
		}

		if factory.callCount() != 0 {
			t.Fatalf("external factory calls = %d, want 0", factory.callCount())
		}
		if len(loader.requests()) != 0 {
			t.Fatalf("external loader calls = %v, want none", loader.requests())
		}
		if installed.callCount() != 0 {
			t.Fatalf("installed lookup calls = %d, want 0", installed.callCount())
		}
		if e.runner.callCount() != 0 {
			t.Fatalf("official runner calls = %d, want 0", e.runner.callCount())
		}
	}

	t.Run("missing registry", func(t *testing.T) {
		runEmptyCase(t, nil)
	})
	t.Run("all sources disabled", func(t *testing.T) {
		runEmptyCase(t, func(e *testEnv) {
			v02ContractAddSource(t, e, "off-one", false)
			v02ContractAddSource(t, e, "off-two", false)
		})
	})
}

func TestV02ContractExplicitExternalEnabledFailureIsFatal(t *testing.T) {
	for _, officialCase := range []string{"official-present", "official-failing"} {
		t.Run(officialCase, func(t *testing.T) {
			e := newTestEnv(t)
			v02ContractAddSource(t, e, "bad", true)
			v02ContractAddSource(t, e, "good", true)
			secret := "token=explicit-fatal-secret"
			loader := &v02ContractLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
				if req.Source.ID == "bad" {
					return nil, &externalsource.Error{
						Code:       externalsource.CodeVerificationFailed,
						Diagnostic: externalsource.DiagnosticManifestEquivocation,
						Message:    secret + " https://user:pass@example.invalid/manifest?key=hidden",
						SourceID:   "bad",
						Stage:      externalsource.StageVerify,
						Err:        errors.New("upstream-secret-cause"),
					}
				}
				return v02ContractSnapshot("good", 2, fixedNow.Add(-5*time.Second),
					v02ContractPackage("goodpkg", "1.0-1", "x86_64")), nil
			}}
			factory := v02ContractInstallFactory(e, loader, nil)
			switch officialCase {
			case "official-present":
				e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
					if containsArg(args, "-Ss") {
						return pacman.Result{Stdout: "core/goodpkg 1.0-1\n    would be official\n"}, nil
					}
					return pacman.Result{}, nil
				}
			default:
				e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
					return pacman.Result{ExitCode: 2, Stderr: "official would fail"}, nil
				}
			}

			code, out, errOut := e.run("--json", "--source", "external", "search", "goodpkg")
			if code != 5 {
				t.Fatalf("explicit external failure exit=%d want 5 stderr=%s out=%s", code, errOut, out)
			}
			env := decodeEnvelope(t, out)
			if c := envelopeErrorCode(t, env); c != "verification.failed" {
				t.Fatalf("explicit external failure code = %s", c)
			}
			diags := v02ContractDiagnostics(t, env)
			if len(diags) != 1 {
				t.Fatalf("explicit external failure diagnostics = %v, want one", diags)
			}
			if diags[0]["code"] != "verification.failed" || diags[0]["subject"] != "source:bad" {
				t.Fatalf("explicit external failure diagnostic = %v", diags[0])
			}
			kind, id := v02ContractSourceMap(t, diags[0]["details"].(map[string]any), "diagnostic")
			if kind != "external" || id != "bad" {
				t.Fatalf("explicit external failure diagnostic source = %s/%s", kind, id)
			}
			if factory.callCount() != 1 {
				t.Fatalf("factory calls = %d, want 1", factory.callCount())
			}
			reqs := loader.requests()
			if len(reqs) != 2 || reqs[0].Source.ID != "bad" || reqs[1].Source.ID != "good" {
				t.Fatalf("loader requests = %+v, want bad then good", reqs)
			}
			if e.runner.callCount() != 0 {
				t.Fatalf("explicit external search called official runner: %+v", e.runner.recorded())
			}
			v02ContractForbid(t, out, "explicit-fatal-secret", "user:pass", "hidden", "upstream-secret-cause")
		})
	}
}

func TestV02ContractAutoWarningsSkipDisabledAndKeepRegistryOrder(t *testing.T) {
	e := newTestEnv(t)
	v02ContractAddSource(t, e, "disabled-src", false)
	v02ContractAddSource(t, e, "broken-src", true)
	v02ContractAddSource(t, e, "working-src", true)
	secret := "token=auto-warning-secret"
	loader := &v02ContractLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
		switch req.Source.ID {
		case "disabled-src":
			t.Fatalf("disabled source loaded: %+v", req)
			return nil, nil
		case "broken-src":
			return nil, &externalsource.Error{
				Code:       externalsource.CodeVerificationFailed,
				Diagnostic: externalsource.DiagnosticManifestEquivocation,
				Message:    secret + " https://example.invalid/?token=url-secret",
				SourceID:   "broken-src",
				Stage:      externalsource.StageVerify,
				Err:        errors.New("cause-secret"),
			}
		default:
			return v02ContractSnapshot("working-src", 4, fixedNow.Add(-10*time.Second),
				v02ContractPackage("tool", "1.0-1", "x86_64")), nil
		}
	}}
	factory := v02ContractInstallFactory(e, loader, nil)
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Ss") {
			return pacman.Result{ExitCode: 1}, nil
		}
		t.Fatalf("unexpected pacman args: %v", args)
		return pacman.Result{}, nil
	}
	e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) { return nil, nil }

	code, out, errOut := e.run("--json", "search", "tool")
	if code != 0 {
		t.Fatalf("auto search with failed source exit=%d stderr=%s out=%s", code, errOut, out)
	}
	env := decodeEnvelope(t, out)
	items := v02ContractItems(t, env, "items")
	if len(items) != 1 {
		t.Fatalf("auto search items = %v, want one working item", items)
	}
	if items[0]["name"] != "tool" || items[0]["version"] != "1.0-1" || items[0]["description"] != nil {
		t.Fatalf("auto search working item = %v", items[0])
	}
	if kind, id := v02ContractSourceMap(t, items[0], "item"); kind != "external" || id != "working-src" {
		t.Fatalf("auto search item source = %s/%s", kind, id)
	}
	warnings := v02ContractWarnings(t, env)
	if len(warnings) != 1 || warnings[0]["code"] != "verification.failed" {
		t.Fatalf("auto search warnings = %v, want one verification.failed", warnings)
	}
	fresh := v02ContractMaps(t, v02ContractData(t, env)["freshness"], "freshness")
	externalFresh := make([]map[string]any, 0, 2)
	for _, f := range fresh {
		if kind, _ := v02ContractSourceMap(t, f, "freshness"); kind == "external" {
			externalFresh = append(externalFresh, f)
		}
	}
	if len(externalFresh) != 2 {
		t.Fatalf("auto search external freshness = %v, want two enabled sources", fresh)
	}
	if kind, id := v02ContractSourceMap(t, externalFresh[0], "external freshness[0]"); kind != "external" || id != "broken-src" {
		t.Fatalf("external freshness[0] source = %s/%s", kind, id)
	}
	if externalFresh[0]["offline"] != false || externalFresh[0]["stale"] != true ||
		externalFresh[0]["fetched_at"] != nil || externalFresh[0]["revision"] != nil || externalFresh[0]["age_seconds"] != nil {
		t.Fatalf("failed source freshness = %v", externalFresh[0])
	}
	if kind, id := v02ContractSourceMap(t, externalFresh[1], "external freshness[1]"); kind != "external" || id != "working-src" {
		t.Fatalf("external freshness[1] source = %s/%s", kind, id)
	}
	if externalFresh[1]["offline"] != false || externalFresh[1]["stale"] != false ||
		externalFresh[1]["fetched_at"] != "2026-12-20T09:59:50Z" || externalFresh[1]["revision"] != float64(4) ||
		externalFresh[1]["age_seconds"] != float64(10) {
		t.Fatalf("working source freshness = %v", externalFresh[1])
	}
	reqs := loader.requests()
	if len(reqs) != 2 || reqs[0].Source.ID != "broken-src" || reqs[1].Source.ID != "working-src" {
		t.Fatalf("loader requests = %+v, want broken-src then working-src", reqs)
	}
	for _, req := range reqs {
		if req.Source.ID == "disabled-src" {
			t.Fatalf("disabled source requested: %+v", req)
		}
	}
	if factory.callCount() != 1 {
		t.Fatalf("factory calls = %d, want 1", factory.callCount())
	}
	v02ContractForbid(t, out+"\n"+errOut, "auto-warning-secret", "url-secret", "cause-secret")

	// Human mode reports the same warning on stderr and only the working item
	// on stdout, without leaking the loader's secret-bearing message.
	code, out, errOut = e.run("search", "tool")
	if code != 0 {
		t.Fatalf("human auto search exit=%d stderr=%s out=%s", code, errOut, out)
	}
	if !strings.Contains(out, "tool") || !strings.Contains(out, "1.0-1") || strings.Contains(out, "broken-src") {
		t.Fatalf("human auto search stdout = %q", out)
	}
	if !strings.Contains(errOut, "verification.failed") {
		t.Fatalf("human auto search stderr = %q, want warning code", errOut)
	}
	v02ContractForbid(t, out+"\n"+errOut, "auto-warning-secret", "url-secret", "cause-secret")
}

func TestV02ContractNoConfigExternalFailsBeforeConfigAndRegistry(t *testing.T) {
	e := newTestEnv(t)
	secretConfig := filepath.Join(e.root, "env-config-secret.json")
	v02ContractWriteFile(t, secretConfig, `{"schema":"pscku.config.v1","secret":"env-config-secret"`, 0o600)
	e.env["PSCKU_CONFIG"] = secretConfig
	v02ContractWriteRegistryRaw(t, e, `{"schema":"pscku.sources.v1","sources":[{"location":"registry-secret"`, 0o600)

	loader := &v02ContractLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
		t.Fatalf("loader invoked under --no-config: %+v", req)
		return nil, nil
	}}
	factory := v02ContractInstallFactory(e, loader, nil)
	installed := (&v02ContractInstalledRecorder{}).install(e)
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Ss") {
			return pacman.Result{ExitCode: 1}, nil
		}
		t.Fatalf("unexpected pacman args: %v", args)
		return pacman.Result{}, nil
	}
	e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) { return nil, nil }

	// Auto --no-config ignores malformed env config and registry silently.
	code, out, errOut := e.run("--json", "--no-config", "search", "tool")
	if code != 0 {
		t.Fatalf("--no-config auto search exit=%d stderr=%s out=%s", code, errOut, out)
	}
	env := decodeEnvelope(t, out)
	if warnings := v02ContractWarnings(t, env); len(warnings) != 0 {
		t.Fatalf("--no-config auto warnings = %v, want none", warnings)
	}
	data := v02ContractData(t, env)
	if items := v02ContractMaps(t, data["items"], "items"); len(items) != 0 {
		t.Fatalf("--no-config auto items = %v, want none", items)
	}
	for _, f := range v02ContractMaps(t, data["freshness"], "freshness") {
		if kind, _ := v02ContractSourceMap(t, f, "freshness"); kind == "external" {
			t.Fatalf("--no-config auto reported external freshness: %v", f)
		}
	}
	v02ContractForbid(t, out+"\n"+errOut, "env-config-secret", "registry-secret")
	runnerCalls := e.runner.callCount()
	if runnerCalls != 1 {
		t.Fatalf("--no-config auto official runner calls = %d, want 1", runnerCalls)
	}

	for _, command := range []string{"search", "info"} {
		operands := []string{"ghost"}
		if command == "search" {
			operands = []string{"tool"}
		}
		argv := append([]string{"--json", "--no-config", "--source", "external", command}, operands...)
		code, out, errOut = e.run(argv...)
		if code != 3 {
			t.Fatalf("--no-config explicit external %s exit=%d want 3 stderr=%s out=%s", command, code, errOut, out)
		}
		env = decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "source.unavailable" {
			t.Fatalf("--no-config explicit external %s code = %s", command, c)
		}
		details := v02ContractErrorDetails(t, env)
		if details["source"] != "external" {
			t.Fatalf("--no-config explicit external %s details.source = %#v", command, details["source"])
		}
		diags := v02ContractDiagnostics(t, env)
		if len(diags) != 1 {
			t.Fatalf("--no-config explicit external %s diagnostics = %v", command, diags)
		}
		diag := diags[0]
		if diag["code"] != "planner.source.disabled" || diag["stage"] != "resolve" || diag["subject"] != "source:external" {
			t.Fatalf("--no-config explicit external %s diagnostic = %v", command, diag)
		}
		dkind, did := v02ContractSourceMap(t, diag["details"].(map[string]any), "diagnostic")
		if dkind != "external" || did != "external" {
			t.Fatalf("--no-config explicit external %s diagnostic source = %s/%s", command, dkind, did)
		}
		v02ContractForbid(t, out+"\n"+errOut, "env-config-secret", "registry-secret")
	}
	if factory.callCount() != 0 || len(loader.requests()) != 0 {
		t.Fatalf("--no-config constructed external loader: factory=%d requests=%v", factory.callCount(), loader.requests())
	}
	if installed.callCount() != 0 {
		t.Fatalf("--no-config explicit external called installed lookup %d times", installed.callCount())
	}
	if e.runner.callCount() != runnerCalls {
		t.Fatalf("--no-config explicit external called runner: before=%d after=%d", runnerCalls, e.runner.callCount())
	}
}

func TestV02ContractOfflineReplayAndTransportFallbackFreshness(t *testing.T) {
	e := newTestEnv(t)
	v02ContractAddSource(t, e, "remote", true)
	loader := &v02ContractLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
		if req.Offline {
			return &externalsource.Snapshot{
				SourceID:    "remote",
				Revision:    11,
				FetchedAt:   fixedNow.Add(-20 * time.Second),
				Packages:    []external.Package{v02ContractPackage("tool", "1.0-1", "x86_64")},
				Offline:     true,
				Stale:       true,
				StaleReason: externalsource.StaleReasonOffline,
			}, nil
		}
		return &externalsource.Snapshot{
			SourceID:    "remote",
			Revision:    12,
			FetchedAt:   fixedNow.Add(-15 * time.Second),
			Packages:    []external.Package{v02ContractPackage("tool", "2.0-1", "x86_64")},
			Offline:     false,
			Stale:       true,
			StaleReason: externalsource.StaleReasonTransportFallback,
		}, nil
	}}
	factory := v02ContractInstallFactory(e, loader, nil)

	code, out, errOut := e.run("--json", "--offline", "--source", "external", "search", "tool")
	if code != 0 {
		t.Fatalf("offline external search exit=%d stderr=%s out=%s", code, errOut, out)
	}
	env := decodeEnvelope(t, out)
	items := v02ContractItems(t, env, "items")
	if len(items) != 1 || items[0]["version"] != "1.0-1" || items[0]["arch"] != "x86_64" {
		t.Fatalf("offline external items = %v", items)
	}
	fresh := v02ContractMaps(t, v02ContractData(t, env)["freshness"], "freshness")
	if len(fresh) != 1 {
		t.Fatalf("offline external freshness = %v", fresh)
	}
	if fresh[0]["offline"] != true || fresh[0]["stale"] != true ||
		fresh[0]["fetched_at"] != "2026-12-20T09:59:40Z" || fresh[0]["revision"] != float64(11) ||
		fresh[0]["age_seconds"] != float64(20) {
		t.Fatalf("offline freshness = %v", fresh[0])
	}
	if kind, id := v02ContractSourceMap(t, fresh[0], "offline freshness"); kind != "external" || id != "remote" {
		t.Fatalf("offline freshness source = %s/%s", kind, id)
	}
	reqs := loader.requests()
	if len(reqs) != 1 || !reqs[0].Offline || !reqs[0].AllowTransportFallback {
		t.Fatalf("offline loader request = %+v", reqs)
	}
	if flags := factory.offlineFlags(); len(flags) != 1 || !flags[0] {
		t.Fatalf("factory offline flags = %v, want [true]", flags)
	}

	code, out, errOut = e.run("--json", "--source", "external", "search", "tool")
	if code != 0 {
		t.Fatalf("online fallback search exit=%d stderr=%s out=%s", code, errOut, out)
	}
	env = decodeEnvelope(t, out)
	items = v02ContractItems(t, env, "items")
	if len(items) != 1 || items[0]["version"] != "2.0-1" {
		t.Fatalf("online fallback items = %v", items)
	}
	fresh = v02ContractMaps(t, v02ContractData(t, env)["freshness"], "freshness")
	if len(fresh) != 1 {
		t.Fatalf("online fallback freshness = %v", fresh)
	}
	if fresh[0]["offline"] != false || fresh[0]["stale"] != true ||
		fresh[0]["fetched_at"] != "2026-12-20T09:59:45Z" || fresh[0]["revision"] != float64(12) ||
		fresh[0]["age_seconds"] != float64(15) {
		t.Fatalf("transport fallback freshness = %v", fresh[0])
	}
	reqs = loader.requests()
	if len(reqs) != 2 || reqs[1].Offline || !reqs[1].AllowTransportFallback {
		t.Fatalf("online fallback loader request = %+v", reqs)
	}
	if flags := factory.offlineFlags(); len(flags) != 2 || flags[0] != true || flags[1] != false {
		t.Fatalf("factory offline flags = %v, want [true false]", flags)
	}

	// Human output labels the replay/fallback versions via the returned item
	// rows and remains warning-free for a successful explicit source load.
	code, out, errOut = e.run("--offline", "--source", "external", "search", "tool")
	if code != 0 {
		t.Fatalf("human offline search exit=%d stderr=%s out=%s", code, errOut, out)
	}
	if !strings.Contains(out, "tool") || !strings.Contains(out, "1.0-1") || strings.Contains(out, "2.0-1") {
		t.Fatalf("human offline search stdout = %q", out)
	}
	code, out, errOut = e.run("--source", "external", "search", "tool")
	if code != 0 {
		t.Fatalf("human online fallback search exit=%d stderr=%s out=%s", code, errOut, out)
	}
	if !strings.Contains(out, "tool") || !strings.Contains(out, "2.0-1") || strings.Contains(out, "1.0-1") {
		t.Fatalf("human online fallback stdout = %q", out)
	}
}

func TestV02ContractInfoFallbackDuplicatesAndTieBreaking(t *testing.T) {
	t.Run("explicit duplicates registry order and pacman fallback", func(t *testing.T) {
		e := newTestEnv(t)
		// Registry order is authoritative even when source ids sort differently.
		v02ContractAddSource(t, e, "zeta", true)
		v02ContractAddSource(t, e, "alpha", true)
		loader := &v02ContractLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
			switch req.Source.ID {
			case "zeta":
				return v02ContractSnapshot("zeta", 1, fixedNow.Add(-5*time.Second),
					v02ContractPackage("dup", "2.0-1", "x86_64"),
					v02ContractPackage("dup", "1.0-1", "any"),
				), nil
			case "alpha":
				return v02ContractSnapshot("alpha", 1, fixedNow.Add(-5*time.Second),
					v02ContractPackage("dup", "1.0-1", "x86_64"),
				), nil
			default:
				t.Fatalf("unexpected source loaded: %s", req.Source.ID)
				return nil, nil
			}
		}}
		v02ContractInstallFactory(e, loader, nil)
		// InstalledPackages is deliberately nil: info must fall back to the
		// read-only official package list runner (`pacman -Q`).
		e.deps.InstalledPackages = nil
		e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
			if containsArg(args, "-Q") {
				return pacman.Result{Stdout: "dup 0.5-1\n"}, nil
			}
			t.Fatalf("unexpected pacman args for installed fallback: %v", args)
			return pacman.Result{}, nil
		}

		code, out, errOut := e.run("--json", "--source", "external", "info", "dup")
		if code != 0 {
			t.Fatalf("external duplicate info exit=%d stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		items := v02ContractItems(t, env, "items")
		if len(items) != 3 {
			t.Fatalf("external duplicate info items = %v, want 3", items)
		}
		want := []string{"zeta/any/1.0-1", "zeta/x86_64/2.0-1", "alpha/x86_64/1.0-1"}
		for i, item := range items {
			kind, id := v02ContractSourceMap(t, item, "info item")
			got := id + "/" + item["arch"].(string) + "/" + item["version"].(string)
			if kind != "external" || got != want[i] {
				t.Fatalf("info item[%d] = %s %s, want external %s", i, kind, got, want[i])
			}
			if item["installed"] != true || item["installed_version"] != "0.5-1" || item["description"] != nil {
				t.Fatalf("info item[%d] installed/description = %v", i, item)
			}
		}
		fresh := v02ContractMaps(t, v02ContractData(t, env)["freshness"], "freshness")
		if len(fresh) != 2 {
			t.Fatalf("duplicate info freshness = %v", fresh)
		}
		if _, id := v02ContractSourceMap(t, fresh[0], "freshness[0]"); id != "zeta" {
			t.Fatalf("freshness[0] = %v, want zeta", fresh[0])
		}
		if _, id := v02ContractSourceMap(t, fresh[1], "freshness[1]"); id != "alpha" {
			t.Fatalf("freshness[1] = %v, want alpha", fresh[1])
		}
		if e.runner.callCount() != 1 {
			t.Fatalf("installed fallback runner calls = %d, want 1", e.runner.callCount())
		}
		call := e.runner.recorded()[0]
		if !containsArg(call.args, "-Q") {
			t.Fatalf("installed fallback runner args = %v, want -Q", call.args)
		}

		// Search uses the same flattened registry/source/name/arch/version order
		// and does not collapse duplicates from distinct external sources.
		code, out, errOut = e.run("--json", "--source", "external", "search", "dup")
		if code != 0 {
			t.Fatalf("external duplicate search exit=%d stderr=%s out=%s", code, errOut, out)
		}
		env = decodeEnvelope(t, out)
		items = v02ContractItems(t, env, "items")
		if len(items) != 3 {
			t.Fatalf("external duplicate search items = %v, want 3", items)
		}
		for i, item := range items {
			_, id := v02ContractSourceMap(t, item, "search item")
			got := id + "/" + item["arch"].(string) + "/" + item["version"].(string)
			if got != want[i] {
				t.Fatalf("search item[%d] = %s, want %s", i, got, want[i])
			}
		}
		if e.runner.callCount() != 1 {
			t.Fatalf("external search invoked runner unexpectedly: %d", e.runner.callCount())
		}
	})

	t.Run("installed fallback honors resolved root", func(t *testing.T) {
		e := newTestEnv(t)
		v02ContractAddSource(t, e, "ext", true)
		loader := &v02ContractLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
			return v02ContractSnapshot("ext", 1, fixedNow.Add(-5*time.Second),
				v02ContractPackage("tool", "9.0-1", "x86_64")), nil
		}}
		v02ContractInstallFactory(e, loader, nil)
		e.deps.InstalledPackages = nil
		e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
			if containsArg(args, "-Q") {
				return pacman.Result{Stdout: "tool 0.2-1\n"}, nil
			}
			t.Fatalf("unexpected pacman args: %v", args)
			return pacman.Result{}, nil
		}
		altRoot := t.TempDir()
		resolved, err := filepath.EvalSymlinks(altRoot)
		if err != nil {
			t.Fatalf("resolve alt root: %v", err)
		}
		code, out, errOut := e.run("--json", "--root", altRoot, "--source", "external", "info", "tool")
		if code != 0 {
			t.Fatalf("external info with root exit=%d stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		items := v02ContractItems(t, env, "items")
		if len(items) != 1 || items[0]["installed"] != true || items[0]["installed_version"] != "0.2-1" {
			t.Fatalf("external info with root items = %v", items)
		}
		calls := e.runner.recorded()
		if len(calls) != 1 {
			t.Fatalf("runner calls = %v, want 1", calls)
		}
		args := calls[0].args
		if len(args) < 2 || args[0] != "--root" || args[1] != resolved || !containsArg(args, "-Q") {
			t.Fatalf("rooted installed fallback args = %v, want --root %s ... -Q", args, resolved)
		}
	})

	t.Run("auto info tie break official first", func(t *testing.T) {
		e := newTestEnv(t)
		v02ContractAddSource(t, e, "ext", true)
		loader := &v02ContractLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
			return v02ContractSnapshot("ext", 1, fixedNow.Add(-5*time.Second),
				v02ContractPackage("dup", "9.0-1", "x86_64")), nil
		}}
		factory := v02ContractInstallFactory(e, loader, nil)
		e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
			if containsArg(args, "-Si") {
				return pacman.Result{Stdout: "Repository : core\nName : dup\nVersion : 1.0-1\nArchitecture : x86_64\nDescription : official dup\n"}, nil
			}
			if containsArg(args, "-Q") {
				return pacman.Result{Stdout: "dup 1.0-1\n"}, nil
			}
			t.Fatalf("unexpected pacman args: %v", args)
			return pacman.Result{}, nil
		}
		code, out, errOut := e.run("--json", "info", "dup")
		if code != 0 {
			t.Fatalf("auto info official tie break exit=%d stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		items := v02ContractItems(t, env, "items")
		if len(items) != 1 {
			t.Fatalf("auto info official tie break items = %v", items)
		}
		if kind, id := v02ContractSourceMap(t, items[0], "item"); kind != "official" || id != "core" {
			t.Fatalf("auto info official tie break source = %s/%s", kind, id)
		}
		if items[0]["version"] != "1.0-1" {
			t.Fatalf("auto info official tie break version = %v", items[0]["version"])
		}
		if factory.callCount() != 0 {
			t.Fatalf("auto info official tie break constructed external factory %d times", factory.callCount())
		}
	})

	t.Run("auto info tie break external first by configured order", func(t *testing.T) {
		e := newTestEnv(t)
		v02ContractWriteConfig(t, e, `{"schema":"pscku.config.v1","sources":{"order":["external","official","aur"]}}`)
		v02ContractAddSource(t, e, "ext", true)
		loader := &v02ContractLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
			return v02ContractSnapshot("ext", 1, fixedNow.Add(-5*time.Second),
				v02ContractPackage("dup", "9.0-1", "x86_64")), nil
		}}
		factory := v02ContractInstallFactory(e, loader, nil)
		e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
			if containsArg(args, "-Si") {
				t.Fatalf("official -Si used despite external resolving target first: %v", args)
			}
			if containsArg(args, "-Q") {
				return pacman.Result{Stdout: "dup 0.4-1\n"}, nil
			}
			t.Fatalf("unexpected pacman args: %v", args)
			return pacman.Result{}, nil
		}
		code, out, errOut := e.run("--json", "info", "dup")
		if code != 0 {
			t.Fatalf("auto info external tie break exit=%d stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		items := v02ContractItems(t, env, "items")
		if len(items) != 1 {
			t.Fatalf("auto info external tie break items = %v", items)
		}
		if kind, id := v02ContractSourceMap(t, items[0], "item"); kind != "external" || id != "ext" {
			t.Fatalf("auto info external tie break source = %s/%s", kind, id)
		}
		if items[0]["version"] != "9.0-1" || items[0]["installed"] != true || items[0]["installed_version"] != "0.4-1" {
			t.Fatalf("auto info external tie break item = %v", items[0])
		}
		if factory.callCount() != 1 {
			t.Fatalf("auto info external tie break factory calls = %d, want 1", factory.callCount())
		}
	})
}

func TestV02ContractExternalErrorsFailClosedWithoutLeaks(t *testing.T) {
	t.Run("state corrupt", func(t *testing.T) {
		e := newTestEnv(t)
		v02ContractAddSource(t, e, "src", true)
		loader := &v02ContractLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
			return nil, &externalsource.Error{
				Code:       externalsource.CodeStateCorrupt,
				Diagnostic: externalsource.DiagnosticStateCorrupt,
				Message:    "state token=state-secret https://user:pass@example.invalid/manifest?token=url-secret",
				SourceID:   "src",
				Stage:      externalsource.StageState,
				Err:        errors.New("https://inner.invalid/?token=inner-secret"),
			}
		}}
		v02ContractInstallFactory(e, loader, nil)
		e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
			t.Fatalf("runner called for explicit external state failure: %v", args)
			return pacman.Result{}, nil
		}
		code, out, errOut := e.run("--json", "--source", "external", "search", "foo")
		if code != 1 {
			t.Fatalf("state.corrupt failure exit=%d want 1 stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "state.corrupt" {
			t.Fatalf("state.corrupt code = %s", c)
		}
		diags := v02ContractDiagnostics(t, env)
		if len(diags) != 1 || diags[0]["code"] != "state.corrupt" || diags[0]["subject"] != "source:src" {
			t.Fatalf("state.corrupt diagnostics = %v", diags)
		}
		kind, id := v02ContractSourceMap(t, diags[0]["details"].(map[string]any), "diagnostic")
		if kind != "external" || id != "src" {
			t.Fatalf("state.corrupt diagnostic source = %s/%s", kind, id)
		}
		v02ContractForbid(t, out+"\n"+errOut, "state-secret", "url-secret", "inner-secret", "user:pass", "https://")

		// Human error output also carries only the canonical code, never the
		// loader-supplied URL/token text.
		code, out, errOut = e.run("--source", "external", "search", "foo")
		if code != 1 || out != "" || !strings.Contains(errOut, "state.corrupt") {
			t.Fatalf("human state.corrupt exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		v02ContractForbid(t, errOut, "state-secret", "url-secret", "inner-secret", "user:pass", "https://")
	})

	t.Run("offline cache unavailable", func(t *testing.T) {
		e := newTestEnv(t)
		v02ContractAddSource(t, e, "src", true)
		loader := &v02ContractLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
			if !req.Offline {
				t.Fatalf("offline request flag missing: %+v", req)
			}
			return nil, &externalsource.Error{
				Code:     externalsource.CodeOfflineMetadataUnavailable,
				Message:  "cache /secret/cache/blobs/abc token=offline-secret https://example.invalid/?token=offline-url",
				SourceID: "src",
				Stage:    externalsource.StageState,
				Err:      errors.New("offline-cause-secret"),
			}
		}}
		v02ContractInstallFactory(e, loader, nil)
		code, out, errOut := e.run("--json", "--offline", "--source", "external", "search", "foo")
		if code != 3 {
			t.Fatalf("offline metadata failure exit=%d want 3 stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "offline.metadata_unavailable" {
			t.Fatalf("offline metadata code = %s", c)
		}
		diags := v02ContractDiagnostics(t, env)
		if len(diags) != 1 || diags[0]["code"] != "offline.metadata_unavailable" || diags[0]["subject"] != "source:src" {
			t.Fatalf("offline metadata diagnostics = %v", diags)
		}
		v02ContractForbid(t, out+"\n"+errOut, "offline-secret", "offline-url", "offline-cause-secret", "/secret/cache")
	})

	t.Run("lock busy outranks io and leaks nothing", func(t *testing.T) {
		e := newTestEnv(t)
		v02ContractAddSource(t, e, "io-src", true)
		v02ContractAddSource(t, e, "busy-src", true)
		loader := &v02ContractLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
			switch req.Source.ID {
			case "io-src":
				return nil, &externalsource.Error{
					Code:     externalsource.CodeIOError,
					Message:  "write /secret/io/path token=io-secret https://example.invalid/io",
					SourceID: "io-src",
					Stage:    externalsource.StageState,
					Err:      errors.New("io-cause-secret"),
				}
			default:
				return nil, &externalsource.Error{
					Code:     externalsource.CodeEnvironmentLockBusy,
					Message:  "lock token=lock-secret https://example.invalid/lock",
					SourceID: "busy-src",
					Stage:    externalsource.StageLock,
					Err:      errors.New("lock-cause-secret"),
				}
			}
		}}
		v02ContractInstallFactory(e, loader, nil)
		code, out, errOut := e.run("--json", "--source", "external", "search", "foo")
		if code != 3 {
			t.Fatalf("lock busy priority failure exit=%d want 3 stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "environment.lock_busy" {
			t.Fatalf("priority failure code = %s", c)
		}
		diags := v02ContractDiagnostics(t, env)
		if len(diags) != 2 || diags[0]["code"] != "io.error" || diags[1]["code"] != "environment.lock_busy" {
			t.Fatalf("priority failure diagnostics = %v", diags)
		}
		v02ContractForbid(t, out+"\n"+errOut,
			"io-secret", "lock-secret", "io-cause-secret", "lock-cause-secret", "/secret/io/path", "https://")
	})

	t.Run("corrupt and insecure registry config", func(t *testing.T) {
		e := newTestEnv(t)
		v02ContractWriteRegistryRaw(t, e, `{"schema":"pscku.sources.v1","sources":[{"location":"https://user:cfg-secret@example.invalid/x?token=TOPSECRET"`, 0o600)
		factory := v02ContractInstallFactory(e, &v02ContractLoader{}, nil)
		code, out, errOut := e.run("--json", "--source", "external", "search", "foo")
		if code != 3 {
			t.Fatalf("corrupt registry exit=%d want 3 stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); !strings.HasPrefix(c, "config.") {
			t.Fatalf("corrupt registry code = %s", c)
		}
		if factory.callCount() != 0 {
			t.Fatalf("corrupt registry constructed external factory %d times", factory.callCount())
		}
		v02ContractForbid(t, out+"\n"+errOut, "cfg-secret", "TOPSECRET", "user:cfg-secret")

		e2 := newTestEnv(t)
		regPath := v02ContractWriteRegistryRaw(t, e2, `{"schema":"pscku.sources.v1","sources":[],"note":"registry-secret"}`, 0o644)
		factory2 := v02ContractInstallFactory(e2, &v02ContractLoader{}, nil)
		code, out, errOut = e2.run("--json", "--source", "external", "search", "foo")
		if code != 3 {
			t.Fatalf("insecure registry exit=%d want 3 stderr=%s out=%s", code, errOut, out)
		}
		env = decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "config.permission" {
			t.Fatalf("insecure registry code = %s, want config.permission", c)
		}
		if factory2.callCount() != 0 {
			t.Fatalf("insecure registry constructed external factory %d times", factory2.callCount())
		}
		v02ContractForbid(t, out+"\n"+errOut, "registry-secret", regPath)
	})

	t.Run("malformed user config", func(t *testing.T) {
		e := newTestEnv(t)
		v02ContractWriteConfig(t, e, `{"schema":"pscku.config.v1","sources":{"order":["official","external","aur"]},"token":"config-secret"`)
		factory := v02ContractInstallFactory(e, &v02ContractLoader{}, nil)
		code, out, errOut := e.run("--json", "search", "foo")
		if code != 3 {
			t.Fatalf("malformed config exit=%d want 3 stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); !strings.HasPrefix(c, "config.") {
			t.Fatalf("malformed config code = %s", c)
		}
		if factory.callCount() != 0 {
			t.Fatalf("malformed config constructed external factory %d times", factory.callCount())
		}
		v02ContractForbid(t, out+"\n"+errOut, "config-secret")
	})
}

func TestV02ContractSourceAddCleanupAndLockBusy(t *testing.T) {
	location := "https://example.invalid/manifest.json"

	t.Run("failed store.Add removes new keyring and keeps persistent lock", func(t *testing.T) {
		e := newTestEnv(t)
		fpr := strings.Repeat("e", 40)
		e.gpg.fpr = strings.ToUpper(fpr)
		keyPath := filepath.Join(e.root, "pubkey.gpg")
		if err := os.WriteFile(keyPath, minimalPublicKeyBytes(), 0o600); err != nil {
			t.Fatalf("write key file: %v", err)
		}
		regDir := filepath.Join(e.root, "config", "pscku")
		if err := os.MkdirAll(regDir, 0o700); err != nil {
			t.Fatalf("mkdir registry dir: %v", err)
		}
		if err := os.Chmod(regDir, 0o700); err != nil {
			t.Fatalf("chmod registry dir: %v", err)
		}
		badLock := filepath.Join(regDir, "sources.json.lock")
		if err := os.WriteFile(badLock, []byte("x"), 0o600); err != nil {
			t.Fatalf("write registry lock: %v", err)
		}
		if err := os.Chmod(badLock, 0o644); err != nil {
			t.Fatalf("chmod registry lock: %v", err)
		}
		code, out, _ := e.run("--json", "source", "add", "addclean", location, "--fingerprint", fpr, "--key-file", keyPath)
		if code != 3 {
			t.Fatalf("failed store.Add source add exit=%d want 3 out=%s", code, out)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "config.permission" {
			t.Fatalf("failed store.Add code = %s", c)
		}
		keyDir := filepath.Join(e.root, "state", "pscku", "v1", "keyrings", "addclean")
		if _, err := os.Lstat(keyDir); !os.IsNotExist(err) {
			t.Fatalf("newly created keyring not cleaned after store.Add failure: %v", err)
		}
		lockFile := filepath.Join(e.root, "state", "pscku", "v1", "locks", "source-addclean.lock")
		info, err := os.Lstat(lockFile)
		if err != nil {
			t.Fatalf("persistent per-source lock missing after failed add: %v", err)
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("persistent per-source lock mode = %v, want regular 0600", info.Mode())
		}
		if _, err := os.Lstat(filepath.Join(regDir, "sources.json")); !os.IsNotExist(err) {
			t.Fatalf("registry created despite failed store.Add: %v", err)
		}
	})

	t.Run("failed store.Add preserves pre-existing keyring", func(t *testing.T) {
		e := newTestEnv(t)
		fpr := strings.Repeat("f", 40)
		e.gpg.fpr = strings.ToUpper(fpr)
		keyPath := filepath.Join(e.root, "pubkey.gpg")
		if err := os.WriteFile(keyPath, minimalPublicKeyBytes(), 0o600); err != nil {
			t.Fatalf("write key file: %v", err)
		}
		code, out, errOut := e.run("--json", "source", "add", "keep", location, "--fingerprint", fpr, "--key-file", keyPath)
		if code != 0 {
			t.Fatalf("initial source add exit=%d stderr=%s out=%s", code, errOut, out)
		}
		regPath := filepath.Join(e.root, "config", "pscku", "sources.json")
		store, err := sourceregistry.Open(regPath)
		if err != nil {
			t.Fatalf("open registry: %v", err)
		}
		if err := store.Remove("keep"); err != nil {
			t.Fatalf("remove registry entry while keeping keyring: %v", err)
		}
		lockPath := regPath + ".lock"
		if err := os.Chmod(lockPath, 0o644); err != nil {
			t.Fatalf("make registry lock insecure: %v", err)
		}
		keyDir := filepath.Join(e.root, "state", "pscku", "v1", "keyrings", "keep")
		code, out, _ = e.run("--json", "source", "add", "keep", location, "--fingerprint", fpr, "--key-file", keyPath)
		if code != 3 {
			t.Fatalf("source add with pre-existing keyring and failed store.Add exit=%d want 3 out=%s", code, out)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "config.permission" {
			t.Fatalf("pre-existing keyring failed store.Add code = %s", c)
		}
		if info, err := os.Lstat(keyDir); err != nil || !info.IsDir() {
			t.Fatalf("pre-existing keyring removed after failed store.Add: %v, %v", info, err)
		}
		sourceLock := filepath.Join(e.root, "state", "pscku", "v1", "locks", "source-keep.lock")
		if info, err := os.Lstat(sourceLock); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("persistent source lock = %v, %v; want regular 0600", info, err)
		}
		if sources := v02ContractRegistrySources(t, regPath); len(sources) != 0 {
			t.Fatalf("registry entries after failed store.Add = %+v, want none", sources)
		}
	})

	t.Run("lock busy add and remove map without side effects", func(t *testing.T) {
		// Add with a held per-source lock.
		e := newTestEnv(t)
		fpr := strings.Repeat("d", 40)
		e.gpg.fpr = strings.ToUpper(fpr)
		keyPath := filepath.Join(e.root, "pubkey.gpg")
		if err := os.WriteFile(keyPath, minimalPublicKeyBytes(), 0o600); err != nil {
			t.Fatalf("write key file: %v", err)
		}
		locksDir := filepath.Join(e.root, "state", "pscku", "v1", "locks")
		heldAdd, err := externalsource.AcquireSourceLock(context.Background(), locksDir, "busyadd", time.Second)
		if err != nil {
			t.Fatalf("pre-acquire add lock: %v", err)
		}
		ctxAdd, cancelAdd := context.WithTimeout(context.Background(), 80*time.Millisecond)
		e.stdout.Reset()
		e.stderr.Reset()
		code := New(e.deps).Run(ctxAdd, []string{"--json", "source", "add", "busyadd", location, "--fingerprint", fpr, "--key-file", keyPath})
		cancelAdd()
		out := e.stdout.String()
		if code != 3 {
			t.Fatalf("busy add exit=%d want 3 out=%s", code, out)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "environment.lock_busy" {
			t.Fatalf("busy add code = %s", c)
		}
		if err := heldAdd.Release(); err != nil {
			t.Fatalf("release add lock: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(e.root, "state", "pscku", "v1", "keyrings", "busyadd")); !os.IsNotExist(err) {
			t.Fatalf("busy add created keyring dir: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(e.root, "config", "pscku", "sources.json")); !os.IsNotExist(err) {
			t.Fatalf("busy add created registry: %v", err)
		}
		if info, err := os.Lstat(filepath.Join(locksDir, "source-busyadd.lock")); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("busy add lock file = %v, %v; want regular 0600", info, err)
		}

		// Remove with a held per-source lock after interactive confirmation.
		e2 := newTestEnv(t)
		e2.enableTTY()
		e2.setStdin("busyrem\n")
		v02ContractAddSource(t, e2, "busyrem", true)
		stateFile := filepath.Join(e2.root, "state", "pscku", "v1", "sources", "busyrem.json")
		v02ContractWriteFile(t, stateFile, `{"schema":"pscku.source.state.v1"}`, 0o600)
		keyDir := filepath.Join(e2.root, "state", "pscku", "v1", "keyrings", "busyrem")
		if err := os.MkdirAll(keyDir, 0o700); err != nil {
			t.Fatalf("mkdir keyring dir: %v", err)
		}
		if err := os.Chmod(keyDir, 0o700); err != nil {
			t.Fatalf("chmod keyring dir: %v", err)
		}
		locksDir2 := filepath.Join(e2.root, "state", "pscku", "v1", "locks")
		heldRem, err := externalsource.AcquireSourceLock(context.Background(), locksDir2, "busyrem", time.Second)
		if err != nil {
			t.Fatalf("pre-acquire remove lock: %v", err)
		}
		ctxRem, cancelRem := context.WithTimeout(context.Background(), 80*time.Millisecond)
		e2.stdout.Reset()
		e2.stderr.Reset()
		code = New(e2.deps).Run(ctxRem, []string{"--json", "source", "remove", "busyrem"})
		cancelRem()
		out = e2.stdout.String()
		if code != 3 {
			t.Fatalf("busy remove exit=%d want 3 out=%s", code, out)
		}
		env = decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "environment.lock_busy" {
			t.Fatalf("busy remove code = %s", c)
		}
		if err := heldRem.Release(); err != nil {
			t.Fatalf("release remove lock: %v", err)
		}
		regPath := filepath.Join(e2.root, "config", "pscku", "sources.json")
		if sources := v02ContractRegistrySources(t, regPath); len(sources) != 1 || sources[0].ID != "busyrem" {
			t.Fatalf("busy remove changed registry: %+v", sources)
		}
		if _, err := os.Lstat(stateFile); err != nil {
			t.Fatalf("busy remove deleted source state: %v", err)
		}
		if _, err := os.Lstat(keyDir); err != nil {
			t.Fatalf("busy remove deleted keyring: %v", err)
		}
		if info, err := os.Lstat(filepath.Join(locksDir2, "source-busyrem.lock")); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("busy remove lock file = %v, %v; want regular 0600", info, err)
		}
		consents, _ := filepath.Glob(filepath.Join(e2.root, "state", "pscku", "v1", "consents", "source-remove-busyrem-*.json"))
		if len(consents) != 0 {
			t.Fatalf("busy remove recorded consent before lock acquisition: %v", consents)
		}
		if len(e2.gpg.calls) != 0 {
			t.Fatalf("busy lifecycle commands invoked gpg: %v", e2.gpg.calls)
		}
	})
}

func TestV02ContractSourceRemoveRegistryOnlyPreservesCacheAndLock(t *testing.T) {
	e := newTestEnv(t)
	e.enableTTY()
	e.setStdin("solo\n")
	v02ContractAddSource(t, e, "solo", true)
	regPath := filepath.Join(e.root, "config", "pscku", "sources.json")
	cacheBlob := filepath.Join(e.root, "cache", "pscku", "v1", "blobs", "blob-keep")
	v02ContractWriteFile(t, cacheBlob, "verified-cache-blob", 0o400)

	code, out, errOut := e.run("--json", "source", "remove", "solo")
	if code != 0 {
		t.Fatalf("registry-only source remove exit=%d stderr=%s out=%s", code, errOut, out)
	}
	env := decodeEnvelope(t, out)
	removed, ok := v02ContractData(t, env)["removed"].(map[string]any)
	if !ok || removed["id"] != "solo" {
		t.Fatalf("registry-only remove data = %v", env["data"])
	}
	if sources := v02ContractRegistrySources(t, regPath); len(sources) != 0 {
		t.Fatalf("registry after remove = %+v, want empty", sources)
	}
	if _, err := os.Lstat(filepath.Join(e.root, "state", "pscku", "v1", "sources", "solo.json")); !os.IsNotExist(err) {
		t.Fatalf("unexpected state file after registry-only remove: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(e.root, "state", "pscku", "v1", "keyrings", "solo")); !os.IsNotExist(err) {
		t.Fatalf("unexpected keyring after registry-only remove: %v", err)
	}
	lockFile := filepath.Join(e.root, "state", "pscku", "v1", "locks", "source-solo.lock")
	if info, err := os.Lstat(lockFile); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("persistent source lock = %v, %v; want regular 0600", info, err)
	}
	data, err := os.ReadFile(cacheBlob)
	if err != nil || string(data) != "verified-cache-blob" {
		t.Fatalf("cache blob after source remove = %q, %v; want preserved", data, err)
	}
	consents, err := filepath.Glob(filepath.Join(e.root, "state", "pscku", "v1", "consents", "source-remove-solo-*.json"))
	if err != nil || len(consents) != 1 {
		t.Fatalf("remove consent records = %v, %v; want one", consents, err)
	}

	// Missing source removal fails source.not_found before any prompt or
	// registry/consent mutation.
	e.setStdin("ghost\n")
	code, out, _ = e.run("--json", "source", "remove", "ghost")
	if code != 4 {
		t.Fatalf("missing source remove exit=%d want 4 out=%s", code, out)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "source.not_found" {
		t.Fatalf("missing source remove code = %s", c)
	}
	if sources := v02ContractRegistrySources(t, regPath); len(sources) != 0 {
		t.Fatalf("missing remove changed registry: %+v", sources)
	}
	ghostConsents, _ := filepath.Glob(filepath.Join(e.root, "state", "pscku", "v1", "consents", "source-remove-ghost-*.json"))
	if len(ghostConsents) != 0 {
		t.Fatalf("missing remove recorded consent: %v", ghostConsents)
	}
}

func TestV02ContractEuidZeroReadOnlyAdmissionPrecedesConfigAndCommandIO(t *testing.T) {
	e := newTestEnv(t)
	e.euid = 0
	badConfig := filepath.Join(e.root, "bad-config.json")
	v02ContractWriteFile(t, badConfig, `{"schema":"pscku.config.v1","secret":"config-secret"`, 0o600)
	v02ContractWriteRegistryRaw(t, e, `{"schema":"pscku.sources.v1","sources":[{"location":"secret-registry-url"`, 0o600)

	loader := &v02ContractLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
		t.Fatalf("external loader invoked despite euid-0 admission denial: %+v", req)
		return nil, nil
	}}
	factory := v02ContractInstallFactory(e, loader, nil)
	installed := (&v02ContractInstalledRecorder{}).install(e)
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		return pacman.Result{ExitCode: 1}, nil
	}

	commands := [][]string{
		{"--json", "--config", badConfig, "search", "foo"},
		{"--json", "--config", badConfig, "info", "foo"},
		{"--json", "--config", badConfig, "list"},
		{"--json", "--config", badConfig, "upgradeable"},
		{"--json", "--source", "official", "search", "foo"},
		{"--json", "source", "list"},
	}
	for _, argv := range commands {
		code, out, errOut := e.run(argv...)
		if code != 5 {
			t.Fatalf("euid-0 argv=%v exit=%d want 5 stderr=%s out=%s", argv, code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "policy.root_execution_denied" {
			t.Fatalf("euid-0 argv=%v code=%s, want policy.root_execution_denied", argv, c)
		}
		v02ContractForbid(t, out+"\n"+errOut, "config-secret", "secret-registry-url")
	}
	if e.runner.callCount() != 0 {
		t.Fatalf("euid-0 admission still invoked runner: %+v", e.runner.recorded())
	}
	if factory.callCount() != 0 || len(loader.requests()) != 0 {
		t.Fatalf("euid-0 admission invoked external factory/loader: factory=%d loader=%v", factory.callCount(), loader.requests())
	}
	if installed.callCount() != 0 {
		t.Fatalf("euid-0 admission invoked installed lookup %d times", installed.callCount())
	}
	if len(e.gpg.calls) != 0 {
		t.Fatalf("euid-0 admission invoked gpg: %v", e.gpg.calls)
	}
}

func TestV02ContractOfficialOnlyCommandsNeverUseExternal(t *testing.T) {
	e := newTestEnv(t)
	v02ContractAddSource(t, e, "ext", true)
	loader := &v02ContractLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
		t.Fatalf("official-only command invoked external loader: %+v", req)
		return nil, nil
	}}
	factory := v02ContractInstallFactory(e, loader, nil)
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if name != "pacman" {
			t.Fatalf("unexpected binary %q", name)
		}
		if containsArg(args, "-Ss") {
			return pacman.Result{Stdout: "core/app 1.0-1\n    Fast app\n"}, nil
		}
		if containsArg(args, "-Si") {
			return pacman.Result{Stdout: "Repository : core\nName : app\nVersion : 1.0-1\nArchitecture : x86_64\nDescription : Fast app\n"}, nil
		}
		if containsArg(args, "-Qu") {
			return pacman.Result{Stdout: "app 1.0-1 -> 2.0-1 [ignored]\n"}, nil
		}
		if containsArg(args, "-Q") {
			return pacman.Result{Stdout: "app 1.0-1\n"}, nil
		}
		t.Fatalf("unexpected pacman args: %v", args)
		return pacman.Result{}, nil
	}
	e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
		t.Fatalf("official-only search invoked AUR: %q", query)
		return nil, nil
	}
	e.aur.infoFn = func(ctx context.Context, names ...string) ([]aur.Package, error) {
		t.Fatalf("official-only info invoked AUR: %v", names)
		return nil, nil
	}

	invocations := [][]string{
		{"--json", "--source", "official", "search", "app"},
		{"--json", "--source", "official", "info", "app"},
		{"--json", "list"},
		{"--json", "upgradeable"},
	}
	for _, argv := range invocations {
		code, out, errOut := e.run(argv...)
		if code != 0 {
			t.Fatalf("official-only argv=%v exit=%d stderr=%s out=%s", argv, code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		if env["ok"] != true {
			t.Fatalf("official-only argv=%v envelope = %v", argv, env)
		}
	}
	if factory.callCount() != 0 || len(loader.requests()) != 0 {
		t.Fatalf("official-only commands invoked external service: factory=%d loader=%v", factory.callCount(), loader.requests())
	}
	if len(e.aur.searchCalls) != 0 || len(e.aur.infoCalls) != 0 {
		t.Fatalf("official-only commands invoked AUR: search=%v info=%v", e.aur.searchCalls, e.aur.infoCalls)
	}
}
