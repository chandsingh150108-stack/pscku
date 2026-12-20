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

type fakeExternalLoader struct {
	mu    sync.Mutex
	calls []externalsource.Request
	fn    func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error)
}

func (f *fakeExternalLoader) Load(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	fn := f.fn
	f.mu.Unlock()
	if fn == nil {
		return &externalsource.Snapshot{
			SourceID:  req.Source.ID,
			Revision:  1,
			FetchedAt: fixedNow.Add(-10 * time.Second),
			Packages:  []external.Package{},
		}, nil
	}
	return fn(ctx, req)
}

func (f *fakeExternalLoader) recorded() []externalsource.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]externalsource.Request, len(f.calls))
	copy(out, f.calls)
	return out
}

type externalFactoryCapture struct {
	mu         sync.Mutex
	calls      int
	paths      paths.Paths
	offline    bool
	now        func() time.Time
	validate   func(context.Context, string, string) (bool, error)
	loader     externalsource.Loader
	loaderErr  error
	loaderCall int
}

func installExternalFactory(e *testEnv, loader externalsource.Loader, loaderErr error) *externalFactoryCapture {
	c := &externalFactoryCapture{loader: loader, loaderErr: loaderErr}
	e.deps.ExternalServices = func(p paths.Paths, offline bool, now func() time.Time, validate func(context.Context, string, string) (bool, error)) (externalsource.Loader, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.calls++
		c.loaderCall++
		c.paths = p
		c.offline = offline
		c.now = now
		c.validate = validate
		if c.loaderErr != nil {
			return nil, c.loaderErr
		}
		return c.loader, nil
	}
	return c
}

func externalPackage(name, version, arch string) external.Package {
	return external.Package{Name: name, Version: version, Arch: arch}
}

func externalSnapshot(id string, revision int64, fetched time.Time, packages ...external.Package) *externalsource.Snapshot {
	return &externalsource.Snapshot{
		SourceID:  id,
		Revision:  revision,
		FetchedAt: fetched,
		Packages:  packages,
	}
}

func addExternalRegistrySource(t *testing.T, e *testEnv, id string, enabled bool) {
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

func writeUserConfig(t *testing.T, e *testEnv, body string) {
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

func writeRawRegistry(t *testing.T, e *testEnv, body string) {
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
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod registry: %v", err)
	}
}

func externalRequestByID(reqs []externalsource.Request, id string) (externalsource.Request, bool) {
	for _, req := range reqs {
		if req.Source.ID == id {
			return req, true
		}
	}
	return externalsource.Request{}, false
}

func TestExternalExplicitSearchOrderFreshnessAndDisabledSources(t *testing.T) {
	e := newTestEnv(t)
	addExternalRegistrySource(t, e, "zeta", true)
	addExternalRegistrySource(t, e, "off", false)
	addExternalRegistrySource(t, e, "beta", true)

	fetched := time.Date(2026, 12, 20, 9, 59, 50, 0, time.UTC)
	loader := &fakeExternalLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
		switch req.Source.ID {
		case "zeta":
			return externalSnapshot("zeta", 7, fetched,
				externalPackage("tool", "2.0-1", "any"),
				externalPackage("tool", "1.0-1", "x86_64"),
			), nil
		case "beta":
			return externalSnapshot("beta", 3, fetched, externalPackage("beta-tool", "1.0-1", "x86_64")), nil
		default:
			t.Fatalf("disabled source loaded: %s", req.Source.ID)
			return nil, nil
		}
	}}
	capture := installExternalFactory(e, loader, nil)

	code, out, errOut := e.run("--json", "--source", "external", "search", "tool")
	if code != 0 {
		t.Fatalf("explicit external search exit=%d stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	data := env["data"].(map[string]any)
	items := data["items"].([]any)
	if len(items) != 3 {
		t.Fatalf("items = %v, want 3 ordered matches", items)
	}
	wantOrder := []string{"zeta/tool/any/2.0-1", "zeta/tool/x86_64/1.0-1", "beta/beta-tool/x86_64/1.0-1"}
	for i, item := range items {
		m := item.(map[string]any)
		got := m["source"].(map[string]any)["id"].(string) + "/" + m["name"].(string) + "/" + m["arch"].(string) + "/" + m["version"].(string)
		if got != wantOrder[i] {
			t.Fatalf("item[%d] = %s, want %s", i, got, wantOrder[i])
		}
		if m["description"] != nil {
			t.Fatalf("external item description = %v, want null", m["description"])
		}
		if m["source"].(map[string]any)["kind"] != "external" {
			t.Fatalf("external source kind = %v", m["source"])
		}
	}
	fresh := data["freshness"].([]any)
	if len(fresh) != 2 {
		t.Fatalf("freshness = %v, want only enabled attempted sources", fresh)
	}
	f0 := fresh[0].(map[string]any)
	if f0["source"].(map[string]any)["id"] != "zeta" || f0["offline"] != false || f0["stale"] != false ||
		f0["fetched_at"] != "2026-12-20T09:59:50Z" || f0["revision"] != float64(7) || f0["age_seconds"] != float64(10) {
		t.Fatalf("zeta freshness = %v", f0)
	}
	if fresh[1].(map[string]any)["source"].(map[string]any)["id"] != "beta" {
		t.Fatalf("freshness order = %v", fresh)
	}

	if capture.calls != 1 {
		t.Fatalf("ExternalServices factory calls = %d, want 1", capture.calls)
	}
	if capture.paths.CacheDir == "" || capture.offline || capture.now == nil || capture.validate == nil {
		t.Fatalf("factory arguments = %+v", capture)
	}
	reqs := loader.recorded()
	if len(reqs) != 2 {
		t.Fatalf("loader calls = %d, want 2 enabled sources", len(reqs))
	}
	zetaReq, ok := externalRequestByID(reqs, "zeta")
	if !ok {
		t.Fatalf("missing zeta load: %+v", reqs)
	}
	if zetaReq.Offline || !zetaReq.AllowTransportFallback {
		t.Fatalf("zeta request flags = %+v", zetaReq)
	}
	wantState := filepath.Join(e.root, "state", "pscku", "v1", "sources", "zeta.json")
	wantKeyring := filepath.Join(e.root, "state", "pscku", "v1", "keyrings", "zeta")
	if zetaReq.Source.StatePath != wantState || zetaReq.Source.KeyringDir != wantKeyring {
		t.Fatalf("zeta source paths = %+v", zetaReq.Source)
	}
	if zetaReq.Source.Limits.ManifestBytes != sourceregistry.ManifestBytesDefault ||
		zetaReq.Source.Limits.SignatureBytes != sourceregistry.SignatureBytesDefault ||
		zetaReq.Source.Limits.MaxPackages != sourceregistry.MaxPackagesDefault ||
		zetaReq.Source.Limits.MaxPackageBytes != sourceregistry.MaxPackageBytesDefault {
		t.Fatalf("zeta source limits = %+v", zetaReq.Source.Limits)
	}
	if len(zetaReq.Source.Fingerprints) != 1 || len(zetaReq.Source.AllowedOrigins) != 0 {
		t.Fatalf("zeta trust fields = %+v", zetaReq.Source)
	}
}

func TestExternalOfflineAndTransportFallbackFreshness(t *testing.T) {
	e := newTestEnv(t)
	addExternalRegistrySource(t, e, "cached", true)
	fetched := time.Date(2026, 12, 20, 9, 59, 40, 0, time.UTC)
	loader := &fakeExternalLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
		if req.Offline {
			snap := externalSnapshot("cached", 9, fetched, externalPackage("offpkg", "1.0-1", "x86_64"))
			snap.Offline = true
			snap.Stale = true
			snap.StaleReason = externalsource.StaleReasonOffline
			return snap, nil
		}
		snap := externalSnapshot("cached", 9, fetched, externalPackage("onpkg", "1.0-1", "x86_64"))
		snap.Stale = true
		snap.StaleReason = externalsource.StaleReasonTransportFallback
		return snap, nil
	}}
	installExternalFactory(e, loader, nil)

	// Offline cached load: offline=true, stale=true, with cached fetched/revision.
	code, out, errOut := e.run("--json", "--offline", "--source", "external", "search", "offpkg")
	if code != 0 {
		t.Fatalf("offline external search exit=%d stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	fresh := env["data"].(map[string]any)["freshness"].([]any)[0].(map[string]any)
	if fresh["offline"] != true || fresh["stale"] != true {
		t.Fatalf("offline freshness = %v", fresh)
	}
	if fresh["fetched_at"] != "2026-12-20T09:59:40Z" || fresh["revision"] != float64(9) || fresh["age_seconds"] != float64(20) {
		t.Fatalf("offline freshness fields = %v", fresh)
	}
	reqs := loader.recorded()
	if len(reqs) != 1 || !reqs[0].Offline || !reqs[0].AllowTransportFallback {
		t.Fatalf("offline request = %+v", reqs)
	}

	// Online transport fallback: offline=false, stale=true, cached metadata.
	code, out, errOut = e.run("--json", "--source", "external", "search", "onpkg")
	if code != 0 {
		t.Fatalf("fallback external search exit=%d stderr=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	fresh = env["data"].(map[string]any)["freshness"].([]any)[0].(map[string]any)
	if fresh["offline"] != false || fresh["stale"] != true {
		t.Fatalf("transport fallback freshness = %v", fresh)
	}
	if fresh["fetched_at"] != "2026-12-20T09:59:40Z" || fresh["revision"] != float64(9) {
		t.Fatalf("transport fallback cached fields = %v", fresh)
	}
}

func TestExternalFailureFatalExplicitAndWarningAuto(t *testing.T) {
	e := newTestEnv(t)
	addExternalRegistrySource(t, e, "good", true)
	addExternalRegistrySource(t, e, "bad", true)

	fetched := time.Date(2026, 12, 20, 9, 59, 50, 0, time.UTC)
	loader := &fakeExternalLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
		if req.Source.ID == "bad" {
			return nil, &externalsource.Error{
				Code:       externalsource.CodeVerificationFailed,
				Message:    "token=super-secret-verification-detail",
				SourceID:   req.Source.ID,
				Stage:      externalsource.StageVerify,
				Diagnostic: externalsource.DiagnosticManifestEquivocation,
			}
		}
		return externalSnapshot("good", 4, fetched, externalPackage("foo", "1.0-1", "x86_64")), nil
	}}
	installExternalFactory(e, loader, nil)

	// Explicit external fails the whole command with no partial item result.
	code, out, _ := e.run("--json", "--source", "external", "search", "foo")
	if code != 5 {
		t.Fatalf("explicit external failure exit=%d want 5", code)
	}
	env := decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "verification.failed" {
		t.Fatalf("explicit failure code = %s", c)
	}
	errObj := env["error"].(map[string]any)
	details := errObj["details"].(map[string]any)
	diags := details["diagnostics"].([]any)
	if len(diags) != 1 {
		t.Fatalf("diagnostics = %v", diags)
	}
	diag := diags[0].(map[string]any)
	if diag["code"] != "verification.failed" || diag["stage"] != "resolve" {
		t.Fatalf("diagnostic = %v", diag)
	}
	src := diag["details"].(map[string]any)["source"].(map[string]any)
	if src["kind"] != "external" || src["id"] != "bad" {
		t.Fatalf("diagnostic source = %v", src)
	}
	if strings.Contains(out, "super-secret-verification-detail") {
		t.Fatalf("raw error text leaked: %s", out)
	}

	// Explicit external info fails closed too with no installed lookup.
	installedCalls := 0
	e.deps.InstalledPackages = func(ctx context.Context, root string) (map[string]string, error) {
		installedCalls++
		return map[string]string{"foo": "1.0-1"}, nil
	}
	code, out, _ = e.run("--json", "--source", "external", "info", "foo")
	if code != 5 {
		t.Fatalf("explicit external info failure exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "verification.failed" {
		t.Fatalf("explicit external info failure code = %s", c)
	}
	if installedCalls != 0 {
		t.Fatalf("installed lookup called on failed external catalog")
	}

	// Auto mode warns per failed source, keeps successful source candidates,
	// and records stale/error freshness for the failed source.
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Ss") {
			return pacman.Result{ExitCode: 1}, nil
		}
		t.Fatalf("unexpected pacman args: %v", args)
		return pacman.Result{}, nil
	}
	e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
		return []aur.Package{}, nil
	}
	code, out, errOut := e.run("--json", "search", "foo")
	if code != 0 {
		t.Fatalf("auto search with one failed source exit=%d stderr=%s out=%s", code, errOut, out)
	}
	env = decodeEnvelope(t, out)
	items := env["data"].(map[string]any)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["name"] != "foo" {
		t.Fatalf("auto search items = %v", items)
	}
	warnings := env["warnings"].([]any)
	if len(warnings) != 1 {
		t.Fatalf("auto warnings = %v, want one failed-source warning", warnings)
	}
	if warnings[0].(map[string]any)["code"] != "verification.failed" {
		t.Fatalf("auto warning = %v", warnings[0])
	}
	fresh := env["data"].(map[string]any)["freshness"].([]any)
	externalFresh := make([]map[string]any, 0)
	for _, f := range fresh {
		m := f.(map[string]any)
		if m["source"].(map[string]any)["kind"] == "external" {
			externalFresh = append(externalFresh, m)
		}
	}
	if len(externalFresh) != 2 {
		t.Fatalf("auto external freshness = %v, want attempted enabled sources", fresh)
	}
	failedFresh := externalFresh[1]
	if failedFresh["source"].(map[string]any)["id"] != "bad" || failedFresh["stale"] != true ||
		failedFresh["fetched_at"] != nil || failedFresh["revision"] != nil || failedFresh["age_seconds"] != nil {
		t.Fatalf("failed source freshness = %v", failedFresh)
	}
	if strings.Contains(out, "super-secret-verification-detail") {
		t.Fatalf("raw error text leaked in auto warning: %s", out)
	}
}

func TestExternalAutoOrderAndNoRegistryNoWarning(t *testing.T) {
	e := newTestEnv(t)
	writeUserConfig(t, e, `{"schema":"pscku.config.v1","sources":{"order":["external","official","aur"]}}`)
	addExternalRegistrySource(t, e, "ext", true)
	fetched := time.Date(2026, 12, 20, 9, 59, 50, 0, time.UTC)
	loader := &fakeExternalLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
		return externalSnapshot("ext", 2, fetched, externalPackage("foo", "9.0-1", "x86_64")), nil
	}}
	installExternalFactory(e, loader, nil)
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Ss") {
			return pacman.Result{Stdout: "core/foo 1.0-1\n    official foo\n"}, nil
		}
		t.Fatalf("unexpected pacman args: %v", args)
		return pacman.Result{}, nil
	}
	e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
		return []aur.Package{}, nil
	}

	code, out, errOut := e.run("--json", "search", "foo")
	if code != 0 {
		t.Fatalf("ordered auto search exit=%d stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	items := env["data"].(map[string]any)["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("ordered auto items = %v", items)
	}
	if items[0].(map[string]any)["source"].(map[string]any)["kind"] != "external" ||
		items[1].(map[string]any)["source"].(map[string]any)["kind"] != "official" {
		t.Fatalf("auto class order not honored: %v", items)
	}
	for _, w := range env["warnings"].([]any) {
		code := w.(map[string]any)["code"].(string)
		if code != "config.shadowing" {
			t.Fatalf("unexpected advisory warning: %v", w)
		}
	}

	// No registry in auto mode is an empty external layer with no warning.
	e2 := newTestEnv(t)
	e2.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Ss") {
			return pacman.Result{ExitCode: 1}, nil
		}
		t.Fatalf("unexpected pacman args: %v", args)
		return pacman.Result{}, nil
	}
	e2.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
		return []aur.Package{}, nil
	}
	factoryCalls := 0
	e2.deps.ExternalServices = func(p paths.Paths, offline bool, now func() time.Time, validate func(context.Context, string, string) (bool, error)) (externalsource.Loader, error) {
		factoryCalls++
		return &fakeExternalLoader{}, nil
	}
	code, out, errOut = e2.run("--json", "search", "foo")
	if code != 0 {
		t.Fatalf("auto search without registry exit=%d stderr=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	if len(env["data"].(map[string]any)["items"].([]any)) != 0 {
		t.Fatalf("empty auto search data = %v", env["data"])
	}
	for _, f := range env["data"].(map[string]any)["freshness"].([]any) {
		if f.(map[string]any)["source"].(map[string]any)["kind"] == "external" {
			t.Fatalf("no-registry auto search reported external freshness: %v", f)
		}
	}
	if len(env["warnings"].([]any)) != 0 {
		t.Fatalf("auto search without registry warnings = %v", env["warnings"])
	}
	if factoryCalls != 0 {
		t.Fatalf("factory called with no enabled external sources")
	}
}

func TestExternalNoConfigAndCorruptRegistryFailClosed(t *testing.T) {
	e := newTestEnv(t)
	// Corrupt registry must be ignored by --no-config because external is
	// disabled without any registry read.
	writeRawRegistry(t, e, "{not-json")
	factoryCalls := 0
	e.deps.ExternalServices = func(p paths.Paths, offline bool, now func() time.Time, validate func(context.Context, string, string) (bool, error)) (externalsource.Loader, error) {
		factoryCalls++
		return &fakeExternalLoader{}, nil
	}
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Ss") {
			return pacman.Result{ExitCode: 1}, nil
		}
		t.Fatalf("unexpected pacman args: %v", args)
		return pacman.Result{}, nil
	}
	e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
		return []aur.Package{}, nil
	}
	code, out, errOut := e.run("--json", "--no-config", "search", "foo")
	if code != 0 {
		t.Fatalf("--no-config auto search exit=%d stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	if len(env["warnings"].([]any)) != 0 {
		t.Fatalf("--no-config auto warnings = %v, want none", env["warnings"])
	}
	if factoryCalls != 0 {
		t.Fatalf("--no-config auto called external factory")
	}

	code, out, _ = e.run("--json", "--no-config", "--source", "external", "search", "foo")
	if code != 3 {
		t.Fatalf("--no-config explicit external exit=%d want 3", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "source.unavailable" {
		t.Fatalf("--no-config explicit external code = %s", c)
	}
	details := env["error"].(map[string]any)["details"].(map[string]any)
	diags := details["diagnostics"].([]any)
	if len(diags) != 1 {
		t.Fatalf("--no-config explicit external diagnostics = %v", diags)
	}
	diag := diags[0].(map[string]any)
	if diag["code"] != "planner.source.disabled" || diag["stage"] != "resolve" {
		t.Fatalf("--no-config explicit external diagnostic = %v", diag)
	}
	if factoryCalls != 0 {
		t.Fatalf("--no-config explicit external called factory")
	}

	// Corrupt and insecure registries fail closed in both auto and explicit.
	e2 := newTestEnv(t)
	writeRawRegistry(t, e2, "{not-json")
	e2.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Ss") {
			return pacman.Result{ExitCode: 1}, nil
		}
		t.Fatalf("unexpected pacman args: %v", args)
		return pacman.Result{}, nil
	}
	e2.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
		return []aur.Package{}, nil
	}
	for _, argv := range [][]string{
		{"--json", "search", "foo"},
		{"--json", "--source", "external", "search", "foo"},
	} {
		code, out, _ = e2.run(argv...)
		if code != 3 {
			t.Fatalf("corrupt registry argv=%v exit=%d want 3 out=%s", argv, code, out)
		}
		env = decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); !strings.HasPrefix(c, "config.") {
			t.Fatalf("corrupt registry argv=%v code=%s", argv, c)
		}
	}

	// Registry kind other than manifest maps policy.source_unsupported exit 5.
	e3 := newTestEnv(t)
	writeRawRegistry(t, e3, `{"schema":"pscku.sources.v1","sources":[{"id":"bad","kind":"pacman-repo","location":"https://example.invalid/m.json","fingerprints":["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],"allowed_origins":[],"enabled":true,"limits":{"manifest_bytes":1048576,"signature_bytes":65536,"max_packages":4096,"max_package_bytes":2147483648,"staleness_seconds":86400}}]}`)
	e3.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Ss") {
			return pacman.Result{ExitCode: 1}, nil
		}
		t.Fatalf("unexpected pacman args: %v", args)
		return pacman.Result{}, nil
	}
	e3.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
		return []aur.Package{}, nil
	}
	code, out, _ = e3.run("--json", "search", "foo")
	if code != 5 {
		t.Fatalf("unsupported registry kind exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "policy.source_unsupported" {
		t.Fatalf("unsupported registry kind code = %s", c)
	}
}

func TestExternalInfoInstalledLookupRootMissingAndErrors(t *testing.T) {
	e := newTestEnv(t)
	addExternalRegistrySource(t, e, "ext", true)
	fetched := time.Date(2026, 12, 20, 9, 59, 50, 0, time.UTC)
	loader := &fakeExternalLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
		return externalSnapshot("ext", 5, fetched, externalPackage("alpha", "1.0-1", "x86_64"), externalPackage("beta", "2.0-1", "any")), nil
	}}
	installExternalFactory(e, loader, nil)
	var roots []string
	calls := 0
	e.deps.InstalledPackages = func(ctx context.Context, root string) (map[string]string, error) {
		calls++
		roots = append(roots, root)
		return map[string]string{"alpha": "0.9-1"}, nil
	}

	code, out, errOut := e.run("--json", "--source", "external", "info", "alpha")
	if code != 0 {
		t.Fatalf("external info exit=%d stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	items := env["data"].(map[string]any)["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("external info items = %v", items)
	}
	item := items[0].(map[string]any)
	if item["name"] != "alpha" || item["description"] != nil || item["source"].(map[string]any)["kind"] != "external" ||
		item["installed"] != true || item["installed_version"] != "0.9-1" {
		t.Fatalf("external info item = %v", item)
	}
	if calls != 1 || roots[0] != "" {
		t.Fatalf("installed lookup calls=%d roots=%v", calls, roots)
	}

	// --root is resolved (including symlinks) and passed to InstalledPackages.
	realRoot := t.TempDir()
	linkRoot := filepath.Join(e.root, "root-link")
	if err := os.Symlink(realRoot, linkRoot); err != nil {
		t.Fatalf("symlink root: %v", err)
	}
	calls = 0
	roots = nil
	code, out, errOut = e.run("--json", "--root", linkRoot, "--source", "external", "info", "alpha")
	if code != 0 {
		t.Fatalf("external info --root exit=%d stderr=%s", code, errOut)
	}
	resolved, err := filepath.EvalSymlinks(linkRoot)
	if err != nil {
		t.Fatalf("eval symlink: %v", err)
	}
	if calls != 1 || len(roots) != 1 || roots[0] != resolved {
		t.Fatalf("installed --root calls=%d roots=%v want %s", calls, roots, resolved)
	}

	// Missing targets fail package.not_found exit 4 with no partial result and
	// no installed lookup.
	calls = 0
	code, out, _ = e.run("--json", "--source", "external", "info", "alpha", "missing")
	if code != 4 {
		t.Fatalf("external missing info exit=%d want 4", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "package.not_found" {
		t.Fatalf("external missing info code = %s", c)
	}
	if calls != 0 {
		t.Fatalf("installed lookup called for missing external target")
	}

	// Slash-qualified targets are rejected before any I/O or loader call.
	beforeLoads := len(loader.recorded())
	code, out, _ = e.run("--json", "--source", "external", "info", "repo/alpha")
	if code != 2 {
		t.Fatalf("external slash info exit=%d want 2", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "usage.invalid_target" {
		t.Fatalf("external slash info code = %s", c)
	}
	if len(loader.recorded()) != beforeLoads {
		t.Fatalf("loader invoked for invalid external slash target")
	}

	// Installed lookup failure fails closed with data null and no raw text.
	e.deps.InstalledPackages = func(ctx context.Context, root string) (map[string]string, error) {
		return nil, errors.New("lookup-secret-token")
	}
	code, out, _ = e.run("--json", "--source", "external", "info", "alpha")
	if code == 0 {
		t.Fatalf("installed lookup failure returned success")
	}
	env = decodeEnvelope(t, out)
	if env["data"] != nil {
		t.Fatalf("installed lookup failure data = %v, want null", env["data"])
	}
	if strings.Contains(out, "lookup-secret-token") {
		t.Fatalf("raw installed lookup error leaked: %s", out)
	}
}

func TestExternalAutoInfoFallbackUnresolvedAndFailureChoice(t *testing.T) {
	e := newTestEnv(t)
	addExternalRegistrySource(t, e, "ext", true)
	fetched := time.Date(2026, 12, 20, 9, 59, 50, 0, time.UTC)
	loader := &fakeExternalLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
		return externalSnapshot("ext", 2, fetched, externalPackage("alpha", "3.0-1", "x86_64")), nil
	}}
	installExternalFactory(e, loader, nil)
	e.deps.InstalledPackages = func(ctx context.Context, root string) (map[string]string, error) {
		return map[string]string{"alpha": "3.0-1"}, nil
	}
	// Official info does not know alpha (not found), so it falls through to
	// external; core/beta resolves in official and never reaches external/AUR.
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Si") {
			for _, a := range args {
				if a == "beta" || a == "core/beta" {
					return pacman.Result{Stdout: "Repository : core\nName : beta\nVersion : 1.0-1\nArchitecture : x86_64\nDescription : official beta\n"}, nil
				}
			}
			return pacman.Result{ExitCode: 1, Stderr: "error: target not found\n"}, nil
		}
		if containsArg(args, "-Q") {
			return pacman.Result{Stdout: "beta 1.0-1\n"}, nil
		}
		t.Fatalf("unexpected pacman args: %v", args)
		return pacman.Result{}, nil
	}
	e.aur.infoCalls = nil

	code, out, errOut := e.run("--json", "info", "alpha", "core/beta")
	if code != 0 {
		t.Fatalf("auto info fallback exit=%d stderr=%s out=%s", code, errOut, out)
	}
	env := decodeEnvelope(t, out)
	items := env["data"].(map[string]any)["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("auto info fallback items = %v", items)
	}
	bySource := map[string]map[string]any{}
	for _, it := range items {
		m := it.(map[string]any)
		bySource[m["source"].(map[string]any)["kind"].(string)] = m
	}
	if bySource["external"]["name"] != "alpha" || bySource["external"]["installed"] != true ||
		bySource["external"]["installed_version"] != "3.0-1" {
		t.Fatalf("external auto info item = %v", bySource["external"])
	}
	if bySource["official"]["name"] != "beta" {
		t.Fatalf("official auto info item = %v", bySource["official"])
	}

	// If official finds nothing and external has a load problem while targets
	// remain unresolved, auto returns the mapped external failure instead of
	// package.not_found and still records the warning.
	e2 := newTestEnv(t)
	addExternalRegistrySource(t, e2, "bad", true)
	installExternalFactory(e2, &fakeExternalLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
		return nil, &externalsource.Error{Code: externalsource.CodeVerificationFailed, SourceID: req.Source.ID, Stage: externalsource.StageVerify}
	}}, nil)
	e2.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Si") {
			return pacman.Result{ExitCode: 1, Stderr: "error: target not found\n"}, nil
		}
		t.Fatalf("unexpected pacman args: %v", args)
		return pacman.Result{}, nil
	}
	e2.aur.infoFn = func(ctx context.Context, names ...string) ([]aur.Package, error) {
		return nil, errors.New("aur unavailable")
	}
	code, out, _ = e2.run("--json", "info", "missingpkg")
	if code != 5 {
		t.Fatalf("auto info external failure exit=%d want 5 out=%s", code, out)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "verification.failed" {
		t.Fatalf("auto info external failure code = %s", c)
	}
	warnings := env["warnings"].([]any)
	if len(warnings) != 1 || warnings[0].(map[string]any)["code"] != "verification.failed" {
		t.Fatalf("auto info external failure warnings = %v", warnings)
	}

	// Auto AUR failure with unresolved targets returns the AUR-mapped error
	// rather than package.not_found.
	e3 := newTestEnv(t)
	e3.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Si") {
			return pacman.Result{ExitCode: 1, Stderr: "error: target not found\n"}, nil
		}
		t.Fatalf("unexpected pacman args: %v", args)
		return pacman.Result{}, nil
	}
	e3.aur.infoFn = func(ctx context.Context, names ...string) ([]aur.Package, error) {
		return nil, errors.New("aur transport failed")
	}
	code, out, _ = e3.run("--json", "info", "missingpkg")
	if code == 4 {
		t.Fatalf("auto info AUR failure mapped to package.not_found: %s", out)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c == "package.not_found" || c == "" {
		t.Fatalf("auto info AUR failure code = %s", c)
	}
}

func TestExternalValidateHookTracksRegistryStateAndEnabled(t *testing.T) {
	e := newTestEnv(t)
	addExternalRegistrySource(t, e, "ext", true)
	var captured func(context.Context, string, string) (bool, error)
	var fingerprintMatches bool
	loader := &fakeExternalLoader{fn: func(ctx context.Context, req externalsource.Request) (*externalsource.Snapshot, error) {
		fp, err := externalsource.ConfigFingerprint(req.Source)
		if err != nil {
			return nil, err
		}
		ok, err := captured(ctx, req.Source.ID, fp)
		if err != nil {
			return nil, err
		}
		fingerprintMatches = ok
		return externalSnapshot(req.Source.ID, 1, fixedNow.Add(-time.Second), externalPackage("foo", "1.0-1", "x86_64")), nil
	}}
	e.deps.ExternalServices = func(p paths.Paths, offline bool, now func() time.Time, validate func(context.Context, string, string) (bool, error)) (externalsource.Loader, error) {
		captured = validate
		return loader, nil
	}

	code, out, errOut := e.run("--json", "--source", "external", "search", "foo")
	if code != 0 {
		t.Fatalf("validate success search exit=%d stderr=%s out=%s", code, errOut, out)
	}
	if captured == nil || !fingerprintMatches {
		t.Fatalf("validate hook not called or rejected matching config: captured=%v matches=%v", captured != nil, fingerprintMatches)
	}

	// Direct validation result changes with enabled state, config fingerprint,
	// and missing source id.
	fp, err := externalsource.ConfigFingerprint(externalsource.Source{
		ID:             "ext",
		Location:       "https://example.invalid/ext/manifest.json",
		Fingerprints:   []string{strings.Repeat("A", 40)},
		AllowedOrigins: []string{},
		Limits: external.Limits{
			ManifestBytes:   sourceregistry.ManifestBytesDefault,
			SignatureBytes:  sourceregistry.SignatureBytesDefault,
			MaxPackages:     sourceregistry.MaxPackagesDefault,
			MaxPackageBytes: sourceregistry.MaxPackageBytesDefault,
		},
		StatePath:  filepath.Join(e.root, "state", "pscku", "v1", "sources", "ext.json"),
		KeyringDir: filepath.Join(e.root, "state", "pscku", "v1", "keyrings", "ext"),
	})
	if err != nil {
		t.Fatalf("config fingerprint: %v", err)
	}
	ok, err := captured(context.Background(), "ext", fp)
	if err != nil || !ok {
		t.Fatalf("validate matching registry = %v, %v", ok, err)
	}
	ok, err = captured(context.Background(), "ext", strings.Repeat("b", 64))
	if err != nil || ok {
		t.Fatalf("validate mismatched fingerprint = %v, %v", ok, err)
	}
	ok, err = captured(context.Background(), "missing", fp)
	if err != nil || ok {
		t.Fatalf("validate missing source = %v, %v", ok, err)
	}
	store, err := sourceregistry.Open(filepath.Join(e.root, "config", "pscku", "sources.json"))
	if err != nil {
		t.Fatalf("open registry: %v", err)
	}
	if _, err := store.Disable("ext"); err != nil {
		t.Fatalf("disable source: %v", err)
	}
	ok, err = captured(context.Background(), "ext", fp)
	if err != nil || ok {
		t.Fatalf("validate disabled source = %v, %v", ok, err)
	}
}

func TestExternalSourceAddCleanupAndRemoveLockPersistence(t *testing.T) {
	// Store.Add failure after trust validation removes a newly created keyring
	// directory while leaving the persistent lock file.
	e := newTestEnv(t)
	fpr := strings.Repeat("a", 40)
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
	if err := os.WriteFile(badLock, []byte("x"), 0o644); err != nil {
		t.Fatalf("write bad registry lock: %v", err)
	}
	if err := os.Chmod(badLock, 0o644); err != nil {
		t.Fatalf("chmod bad registry lock: %v", err)
	}
	location := "https://example.invalid/manifest.json"
	code, out, _ := e.run("--json", "source", "add", "cleanup", location, "--fingerprint", fpr, "--key-file", keyPath)
	if code == 0 {
		t.Fatalf("source add with failing registry write succeeded")
	}
	env := decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "config.permission" {
		t.Fatalf("source add failing registry code = %s", c)
	}
	keyDir := filepath.Join(e.root, "state", "pscku", "v1", "keyrings", "cleanup")
	if _, err := os.Lstat(keyDir); !os.IsNotExist(err) {
		t.Fatalf("newly created keyring dir not cleaned up: %v", err)
	}
	sourceLock := filepath.Join(e.root, "state", "pscku", "v1", "locks", "source-cleanup.lock")
	if _, err := os.Lstat(sourceLock); err != nil {
		t.Fatalf("source lock file missing/persistent: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(regDir, "sources.json")); !os.IsNotExist(err) {
		t.Fatalf("registry created despite Add failure: %v", err)
	}

	// Canceled lock wait maps environment.lock_busy without creating trust
	// material or registry state.
	e2 := newTestEnv(t)
	e2.gpg.fpr = strings.ToUpper(fpr)
	keyPath2 := filepath.Join(e2.root, "pubkey.gpg")
	if err := os.WriteFile(keyPath2, minimalPublicKeyBytes(), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e2.stdout.Reset()
	e2.stderr.Reset()
	code = New(e2.deps).Run(ctx, []string{"--json", "source", "add", "busy", location, "--fingerprint", fpr, "--key-file", keyPath2})
	out = e2.stdout.String()
	if code != 3 {
		t.Fatalf("lock-busy source add exit=%d want 3 out=%s", code, out)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "environment.lock_busy" {
		t.Fatalf("lock-busy source add code = %s", c)
	}
	if _, err := os.Lstat(filepath.Join(e2.root, "state", "pscku", "v1", "keyrings", "busy")); !os.IsNotExist(err) {
		t.Fatalf("keyring created despite lock busy: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(e2.root, "config", "pscku", "sources.json")); !os.IsNotExist(err) {
		t.Fatalf("registry created despite lock busy: %v", err)
	}

	// Remove acquires the per-source lock after confirmation; cancellation maps
	// environment.lock_busy and leaves registry, state, keyring, and lock file
	// intact.
	e3 := newTestEnv(t)
	e3.enableTTY()
	e3.setStdin("ext\n")
	addExternalRegistrySource(t, e3, "ext", true)
	stateFile := filepath.Join(e3.root, "state", "pscku", "v1", "sources", "ext.json")
	if err := os.MkdirAll(filepath.Dir(stateFile), 0o700); err != nil {
		t.Fatalf("mkdir source state: %v", err)
	}
	fileMode600(t, stateFile, `{"schema":"pscku.source.state.v1"}`)
	keyDir3 := filepath.Join(e3.root, "state", "pscku", "v1", "keyrings", "ext")
	if err := os.MkdirAll(keyDir3, 0o700); err != nil {
		t.Fatalf("mkdir keyring dir: %v", err)
	}
	if err := os.Chmod(keyDir3, 0o700); err != nil {
		t.Fatalf("chmod keyring dir: %v", err)
	}
	locksDir3 := filepath.Join(e3.root, "state", "pscku", "v1", "locks")
	preLock, err := externalsource.AcquireSourceLock(context.Background(), locksDir3, "ext", time.Millisecond)
	if err != nil {
		t.Fatalf("pre-acquire source lock: %v", err)
	}
	if err := preLock.Release(); err != nil {
		t.Fatalf("release source lock: %v", err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	e3.stdout.Reset()
	e3.stderr.Reset()
	code = New(e3.deps).Run(ctx2, []string{"--json", "source", "remove", "ext"})
	out = e3.stdout.String()
	if code != 3 {
		t.Fatalf("lock-busy remove exit=%d want 3 out=%s", code, out)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "environment.lock_busy" {
		t.Fatalf("lock-busy remove code = %s", c)
	}
	if reg := readRegistry(t, filepath.Join(e3.root, "config", "pscku", "sources.json")); len(reg.Sources) != 1 {
		t.Fatalf("registry changed on busy remove: %+v", reg)
	}
	if _, err := os.Lstat(stateFile); err != nil {
		t.Fatalf("source state removed on busy remove: %v", err)
	}
	if _, err := os.Lstat(keyDir3); err != nil {
		t.Fatalf("keyring removed on busy remove: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(e3.root, "state", "pscku", "v1", "locks", "source-ext.lock")); err != nil {
		t.Fatalf("source lock file missing after busy remove: %v", err)
	}
}

func TestEuidZeroReadOnlyAdmissionAndHelpVersionExemption(t *testing.T) {
	e := newTestEnv(t)
	e.euid = 0
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		t.Fatalf("runner called despite euid-0 read-only refusal: %v", args)
		return pacman.Result{}, nil
	}
	factoryCalls := 0
	e.deps.ExternalServices = func(p paths.Paths, offline bool, now func() time.Time, validate func(context.Context, string, string) (bool, error)) (externalsource.Loader, error) {
		factoryCalls++
		return &fakeExternalLoader{}, nil
	}

	for _, argv := range [][]string{
		{"--json", "search", "foo"},
		{"--json", "info", "foo"},
		{"--json", "list"},
		{"--json", "source", "list"},
	} {
		code, out, _ := e.run(argv...)
		if code != 5 {
			t.Fatalf("euid-0 read-only argv=%v exit=%d want 5 out=%s", argv, code, out)
		}
		env := decodeEnvelope(t, out)
		if c := envelopeErrorCode(t, env); c != "policy.root_execution_denied" {
			t.Fatalf("euid-0 read-only argv=%v code=%s", argv, c)
		}
	}
	if e.runner.callCount() != 0 || factoryCalls != 0 {
		t.Fatalf("side effects on euid-0 refusal: runner=%d factory=%d", e.runner.callCount(), factoryCalls)
	}
	if _, err := os.Lstat(filepath.Join(e.root, "config", "pscku", "sources.json")); !os.IsNotExist(err) {
		t.Fatalf("registry created under euid-0 refusal: %v", err)
	}

	// Help and version remain exempt from config/path admission.
	e.euid = 0
	code, out, _ := e.run("--json", "version")
	if code != 0 {
		t.Fatalf("euid-0 version exit=%d want 0 out=%s", code, out)
	}
	code, out, _ = e.run("--json", "help")
	if code != 0 {
		t.Fatalf("euid-0 help exit=%d want 0 out=%s", code, out)
	}
}
