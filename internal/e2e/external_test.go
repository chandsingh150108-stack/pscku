package e2e

import (
	"context"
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

type fakeExternalLoader struct {
	mu    sync.Mutex
	calls []externalsource.Request
	fn    func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error)
}

func (f *fakeExternalLoader) Load(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
	cp := req
	cp.Source.Fingerprints = append([]string(nil), req.Source.Fingerprints...)
	cp.Source.AllowedOrigins = append([]string(nil), req.Source.AllowedOrigins...)
	f.mu.Lock()
	f.calls = append(f.calls, cp)
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return &externalsource.Snapshot{
		SourceID:  req.Source.ID,
		Revision:  1,
		FetchedAt: fixedNow,
		Packages:  []external.Package{},
	}, nil
}

func (f *fakeExternalLoader) recorded() []externalsource.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]externalsource.Request, len(f.calls))
	copy(out, f.calls)
	return out
}

func addTempExternalSource(t *testing.T, e *testEnv, id string, enabled bool) {
	t.Helper()
	regPath := filepath.Join(e.root, "config", "pscku", "sources.json")
	store, err := sourceregistry.Open(regPath)
	if err != nil {
		t.Fatalf("open registry: %v", err)
	}
	src, err := sourceregistry.NewSource(id, "https://example.invalid/"+id+"/manifest.json",
		[]string{strings.Repeat("A", 40)}, nil)
	if err != nil {
		t.Fatalf("new source: %v", err)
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

func installOfficialSearchFake(e *testEnv, stdout string) {
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Ss") {
			return pacman.Result{Stdout: stdout}, nil
		}
		return pacman.Result{ExitCode: 1, Stderr: "unexpected query"}, nil
	}
}

func TestExternalEmptyRegistryAutoAndExplicitSafe(t *testing.T) {
	e := newTestEnv(t)
	factoryCalls := 0
	e.deps.ExternalServices = func(p paths.Paths, offline bool, now func() time.Time, validate func(context.Context, string, string) (bool, error)) (externalsource.Loader, error) {
		factoryCalls++
		return &fakeExternalLoader{}, nil
	}
	installOfficialSearchFake(e, "core/app 1.0-1\n    Fast app\n")
	e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
		return []aur.Package{}, nil
	}
	before := snapshotTree(t, e.root)

	// Auto mode treats a missing/empty registry as an empty external layer.
	code, out, errOut := e.run("--json", "search", "app")
	if code != 0 {
		t.Fatalf("auto search exit=%d stderr=%s", code, errOut)
	}
	env, data := requireSuccessEnvelope(t, code, out, errOut, "search")
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("auto search without registry wrote diagnostics: %q", errOut)
	}
	if len(env["warnings"].([]any)) != 0 {
		t.Fatalf("auto search without registry warnings = %v", env["warnings"])
	}
	items := data["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["name"] != "app" {
		t.Fatalf("auto search without registry items = %v", items)
	}
	if src := items[0].(map[string]any)["source"].(map[string]any); src["kind"] != "official" || src["id"] != "core" {
		t.Fatalf("auto search without registry source = %v", src)
	}
	for _, raw := range data["freshness"].([]any) {
		if raw.(map[string]any)["source"].(map[string]any)["kind"] == "external" {
			t.Fatalf("empty external registry reported external freshness: %v", raw)
		}
	}
	if factoryCalls != 0 {
		t.Fatalf("external factory called with no enabled sources: %d", factoryCalls)
	}
	if e.runner.callCount() != 1 || e.aur.searchCallCount() != 1 {
		t.Fatalf("auto search calls runner=%d aur=%d, want 1/1", e.runner.callCount(), e.aur.searchCallCount())
	}
	assertReadOnlyPacmanCall(t, e.runner.recorded()[0].name, e.runner.recorded()[0].args)

	// Explicit external empty registry search is an empty success, not a warning.
	e.resetCalls()
	code, out, errOut = e.run("--json", "--source", "external", "search", "app")
	if code != 0 {
		t.Fatalf("explicit external empty search exit=%d stderr=%s", code, errOut)
	}
	env, data = requireSuccessEnvelope(t, code, out, errOut, "search")
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("explicit external empty search wrote diagnostics: %q", errOut)
	}
	if len(env["warnings"].([]any)) != 0 {
		t.Fatalf("explicit external empty search warnings = %v", env["warnings"])
	}
	if len(data["items"].([]any)) != 0 || len(data["freshness"].([]any)) != 0 {
		t.Fatalf("explicit external empty search data = %v", data)
	}
	if factoryCalls != 0 || e.runner.callCount() != 0 || e.aur.searchCallCount() != 0 {
		t.Fatalf("explicit external empty search invoked boundaries: factory=%d runner=%d aur=%d",
			factoryCalls, e.runner.callCount(), e.aur.searchCallCount())
	}

	// Human output for an empty explicit external result stays on stdout only.
	code, out, errOut = e.run("--source", "external", "search", "app")
	if code != 0 || out != "No results.\n" || errOut != "" {
		t.Fatalf("human external empty search exit=%d out=%q stderr=%q", code, out, errOut)
	}

	// Offline explicit external with no enabled registry is also safe/empty.
	e.resetCalls()
	code, out, errOut = e.run("--json", "--offline", "--source", "external", "search", "app")
	if code != 0 {
		t.Fatalf("offline explicit external empty search exit=%d stderr=%s", code, errOut)
	}
	env, data = requireSuccessEnvelope(t, code, out, errOut, "search")
	if len(env["warnings"].([]any)) != 0 || len(data["items"].([]any)) != 0 || len(data["freshness"].([]any)) != 0 {
		t.Fatalf("offline explicit external empty search envelope/data = %v / %v", env, data)
	}
	if factoryCalls != 0 || e.runner.callCount() != 0 || e.aur.searchCallCount() != 0 {
		t.Fatalf("offline explicit external empty search invoked boundaries")
	}

	// Explicit external info for a missing target reports package.not_found
	// without installed-state or external loader work.
	e.resetCalls()
	code, out, errOut = e.run("--json", "--source", "external", "info", "missing")
	_, details := requireErrorEnvelope(t, code, out, errOut, 4, "package.not_found", "info")
	targets, ok := details["targets"].([]any)
	if !ok || len(targets) != 1 || targets[0] != "missing" {
		t.Fatalf("external info missing details = %v", details)
	}
	if factoryCalls != 0 || e.runner.callCount() != 0 || e.aur.infoCallCount() != 0 {
		t.Fatalf("external info missing invoked boundaries: factory=%d runner=%d aur=%d",
			factoryCalls, e.runner.callCount(), e.aur.infoCallCount())
	}
	assertNoSecretLeak(t, out, errOut)

	if after := snapshotTree(t, e.root); !equalStrings(before, after) {
		t.Fatalf("safe external commands modified temp XDG tree:\nbefore=%v\nafter=%v", before, after)
	}
}

func TestExternalNoConfigAndOfflineConfigSafe(t *testing.T) {
	e := newTestEnv(t)
	// A corrupt registry under temp XDG_CONFIG_HOME must be ignored entirely
	// by --no-config (external is disabled before any registry read).
	writeRawRegistry(t, e, "{not-json")
	factoryCalls := 0
	e.deps.ExternalServices = func(p paths.Paths, offline bool, now func() time.Time, validate func(context.Context, string, string) (bool, error)) (externalsource.Loader, error) {
		factoryCalls++
		return &fakeExternalLoader{}, nil
	}
	installOfficialSearchFake(e, "core/app 1.0-1\n    Fast app\n")
	e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
		return []aur.Package{}, nil
	}
	before := snapshotTree(t, e.root)

	code, out, errOut := e.run("--json", "--no-config", "search", "app")
	if code != 0 {
		t.Fatalf("--no-config auto search exit=%d stderr=%s", code, errOut)
	}
	env, data := requireSuccessEnvelope(t, code, out, errOut, "search")
	if strings.TrimSpace(errOut) != "" || len(env["warnings"].([]any)) != 0 {
		t.Fatalf("--no-config auto search diagnostics=%q warnings=%v", errOut, env["warnings"])
	}
	if factoryCalls != 0 {
		t.Fatalf("--no-config auto search called external factory")
	}
	for _, raw := range data["freshness"].([]any) {
		if raw.(map[string]any)["source"].(map[string]any)["kind"] == "external" {
			t.Fatalf("--no-config auto search reported external freshness: %v", raw)
		}
	}

	// Explicit external with --no-config fails source.unavailable exit 3.
	e.resetCalls()
	code, out, errOut = e.run("--json", "--no-config", "--source", "external", "search", "app")
	_, details := requireErrorEnvelope(t, code, out, errOut, 3, "source.unavailable", "search")
	if details["source"] != "external" {
		t.Fatalf("--no-config explicit external details = %v", details)
	}
	diags, ok := details["diagnostics"].([]any)
	if !ok || len(diags) != 1 {
		t.Fatalf("--no-config explicit external diagnostics = %v", details["diagnostics"])
	}
	diag := diags[0].(map[string]any)
	if diag["code"] != "planner.source.disabled" || diag["stage"] != "resolve" || diag["subject"] != "source:external" {
		t.Fatalf("--no-config explicit external diagnostic = %v", diag)
	}
	if factoryCalls != 0 || e.runner.callCount() != 0 || e.aur.searchCallCount() != 0 {
		t.Fatalf("--no-config explicit external invoked boundaries: factory=%d runner=%d aur=%d",
			factoryCalls, e.runner.callCount(), e.aur.searchCallCount())
	}

	// Human explicit external --no-config keeps stdout empty.
	code, out, errOut = e.run("--no-config", "--source", "external", "search", "app")
	requireHumanError(t, code, out, errOut, 3, "source.unavailable")
	if factoryCalls != 0 || e.runner.callCount() != 0 || e.aur.searchCallCount() != 0 {
		t.Fatalf("human --no-config explicit external invoked boundaries")
	}

	// Info explicit external --no-config fails closed before validation/I/O.
	e.resetCalls()
	code, out, errOut = e.run("--json", "--no-config", "--source", "external", "info", "missing")
	_, details = requireErrorEnvelope(t, code, out, errOut, 3, "source.unavailable", "info")
	if details["source"] != "external" {
		t.Fatalf("--no-config explicit external info details = %v", details)
	}
	if factoryCalls != 0 || e.runner.callCount() != 0 || e.aur.infoCallCount() != 0 {
		t.Fatalf("--no-config explicit external info invoked boundaries")
	}
	assertNoSecretLeak(t, out, errOut)
	if after := snapshotTree(t, e.root); !equalStrings(before, after) {
		t.Fatalf("--no-config external commands modified temp XDG tree:\nbefore=%v\nafter=%v", before, after)
	}

	// Effective offline config (no --offline flag) is honored for external.
	e2 := newTestEnv(t)
	writeUserConfig(t, e2, `{"schema":"pscku.config.v1","network":{"offline":true}}`)
	factoryCalls2 := 0
	e2.deps.ExternalServices = func(p paths.Paths, offline bool, now func() time.Time, validate func(context.Context, string, string) (bool, error)) (externalsource.Loader, error) {
		factoryCalls2++
		return &fakeExternalLoader{}, nil
	}
	e2.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		return pacman.Result{ExitCode: 1, Stderr: "unexpected query"}, nil
	}
	e2.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
		return nil, nil
	}
	before2 := snapshotTree(t, e2.root)
	code, out, errOut = e2.run("--json", "--source", "external", "search", "app")
	if code != 0 {
		t.Fatalf("offline-config explicit external search exit=%d stderr=%s", code, errOut)
	}
	env, data = requireSuccessEnvelope(t, code, out, errOut, "search")
	if len(env["warnings"].([]any)) != 0 || len(data["items"].([]any)) != 0 || len(data["freshness"].([]any)) != 0 {
		t.Fatalf("offline-config explicit external data = %v / %v", env, data)
	}
	if factoryCalls2 != 0 || e2.runner.callCount() != 0 || e2.aur.searchCallCount() != 0 {
		t.Fatalf("offline-config external search invoked boundaries: factory=%d runner=%d aur=%d",
			factoryCalls2, e2.runner.callCount(), e2.aur.searchCallCount())
	}
	assertNoSecretLeak(t, out, errOut)
	if after := snapshotTree(t, e2.root); !equalStrings(before2, after) {
		t.Fatalf("offline-config external search modified temp XDG tree:\nbefore=%v\nafter=%v", before2, after)
	}
}

func TestExternalOfflineCachedSourceUsesInjectedLoader(t *testing.T) {
	e := newTestEnv(t)
	addTempExternalSource(t, e, "cached", true)

	fetched := fixedNow.Add(-10 * time.Second)
	loader := &fakeExternalLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
		return &externalsource.Snapshot{
			SourceID:    req.Source.ID,
			Revision:    4,
			FetchedAt:   fetched,
			Packages:    []external.Package{{Name: "offpkg", Version: "1.0-1", Arch: "x86_64"}},
			Offline:     true,
			Stale:       true,
			StaleReason: externalsource.StaleReasonOffline,
		}, nil
	}}
	factoryCalls := 0
	factoryOffline := false
	e.deps.ExternalServices = func(p paths.Paths, offline bool, now func() time.Time, validate func(context.Context, string, string) (bool, error)) (externalsource.Loader, error) {
		factoryCalls++
		factoryOffline = offline
		return loader, nil
	}
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		return pacman.Result{ExitCode: 1, Stderr: "unexpected query"}, nil
	}
	e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
		return nil, nil
	}
	before := snapshotTree(t, e.root)

	code, out, errOut := e.run("--json", "--offline", "--source", "external", "search", "offpkg")
	if code != 0 {
		t.Fatalf("offline cached external search exit=%d stderr=%s", code, errOut)
	}
	env, data := requireSuccessEnvelope(t, code, out, errOut, "search")
	if len(env["warnings"].([]any)) != 0 {
		t.Fatalf("offline cached external warnings = %v", env["warnings"])
	}
	items := data["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("offline cached external items = %v", items)
	}
	item := items[0].(map[string]any)
	if item["name"] != "offpkg" || item["version"] != "1.0-1" || item["arch"] != "x86_64" {
		t.Fatalf("offline cached external item = %v", item)
	}
	src := item["source"].(map[string]any)
	if src["kind"] != "external" || src["id"] != "cached" {
		t.Fatalf("offline cached external source = %v", src)
	}
	fresh := data["freshness"].([]any)
	if len(fresh) != 1 {
		t.Fatalf("offline cached external freshness = %v", fresh)
	}
	f := fresh[0].(map[string]any)
	if f["offline"] != true || f["stale"] != true || f["revision"] != float64(4) ||
		f["fetched_at"] != "2026-12-20T09:59:50Z" {
		t.Fatalf("offline cached external freshness fields = %v", f)
	}
	if factoryCalls != 1 || !factoryOffline {
		t.Fatalf("external factory calls=%d offline=%v, want 1/true", factoryCalls, factoryOffline)
	}
	reqs := loader.recorded()
	if len(reqs) != 1 {
		t.Fatalf("external loader calls = %d, want 1", len(reqs))
	}
	req := reqs[0]
	if !req.Offline || !req.AllowTransportFallback || req.Source.ID != "cached" {
		t.Fatalf("external loader request = %+v", req)
	}
	wantState := filepath.Join(e.root, "state", "pscku", "v1", "sources", "cached.json")
	wantKeyring := filepath.Join(e.root, "state", "pscku", "v1", "keyrings", "cached")
	if req.Source.StatePath != wantState || req.Source.KeyringDir != wantKeyring {
		t.Fatalf("external loader temp XDG paths = state:%q keyring:%q", req.Source.StatePath, req.Source.KeyringDir)
	}
	if e.runner.callCount() != 0 || e.aur.searchCallCount() != 0 || e.gpg.callCount() != 0 || e.elev.callCount() != 0 {
		t.Fatalf("offline cached external search invoked non-external boundaries")
	}
	assertNoSecretLeak(t, out, errOut)
	if after := snapshotTree(t, e.root); !equalStrings(before, after) {
		t.Fatalf("offline cached external search modified temp XDG tree:\nbefore=%v\nafter=%v", before, after)
	}
}

func TestBinaryExternalSafePathsWithTempXDG(t *testing.T) {
	b := newBinaryEnv(t, "success")

	// --no-config explicit external fails closed before any registry read.
	code, out, errOut := b.run("--json", "--no-config", "--source", "external", "search", "app")
	_, details := requireErrorEnvelope(t, code, out, errOut, 3, "source.unavailable", "search")
	if details["source"] != "external" {
		t.Fatalf("binary --no-config external details = %v", details)
	}
	diags, ok := details["diagnostics"].([]any)
	if !ok || len(diags) != 1 {
		t.Fatalf("binary --no-config external diagnostics = %v", details["diagnostics"])
	}
	if diag := diags[0].(map[string]any); diag["code"] != "planner.source.disabled" || diag["stage"] != "resolve" {
		t.Fatalf("binary --no-config external diagnostic = %v", diag)
	}
	assertNoSecretLeak(t, out, errOut)
	b.assertNoShimCalls()

	// Explicit external with an empty temp XDG registry succeeds with no items.
	for _, argv := range [][]string{
		{"--json", "--source", "external", "search", "app"},
		{"--json", "--offline", "--source", "external", "search", "app"},
	} {
		code, out, errOut = b.run(argv...)
		if code != 0 {
			t.Fatalf("binary %v exit=%d stderr=%s", argv, code, errOut)
		}
		env, data := requireSuccessEnvelope(t, code, out, errOut, "search")
		if len(env["warnings"].([]any)) != 0 || len(data["items"].([]any)) != 0 || len(data["freshness"].([]any)) != 0 {
			t.Fatalf("binary %v envelope/data = %v / %v", argv, env, data)
		}
		if strings.TrimSpace(errOut) != "" {
			t.Fatalf("binary %v wrote diagnostics: %q", argv, errOut)
		}
		assertNoSecretLeak(t, out, errOut)
		b.assertNoShimCalls()
	}

	// Explicit external info for a missing target fails package.not_found.
	code, out, errOut = b.run("--json", "--offline", "--source", "external", "info", "missing")
	_, details = requireErrorEnvelope(t, code, out, errOut, 4, "package.not_found", "info")
	targets, ok := details["targets"].([]any)
	if !ok || len(targets) != 1 || targets[0] != "missing" {
		t.Fatalf("binary external info missing details = %v", details)
	}
	assertNoSecretLeak(t, out, errOut)
	b.assertNoShimCalls()

	// Effective offline config file is safe with empty external registry.
	cfgPath := filepath.Join(b.root, "offline-config.json")
	fileMode600(t, cfgPath, `{"schema":"pscku.config.v1","network":{"offline":true}}`)
	code, out, errOut = b.run("--json", "--config", cfgPath, "--source", "external", "search", "app")
	if code != 0 {
		t.Fatalf("binary offline-config external search exit=%d stderr=%s", code, errOut)
	}
	env, data := requireSuccessEnvelope(t, code, out, errOut, "search")
	if len(env["warnings"].([]any)) != 0 || len(data["items"].([]any)) != 0 || len(data["freshness"].([]any)) != 0 {
		t.Fatalf("binary offline-config external envelope/data = %v / %v", env, data)
	}
	assertNoSecretLeak(t, out, errOut)
	b.assertNoShimCalls()
}
