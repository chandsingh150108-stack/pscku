package manifestcatalog

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"pscku/internal/external"
)

const testSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type fakeFetcher struct {
	calls  int
	gotURL string
	data   []byte
	err    error
}

func (f *fakeFetcher) Fetch(ctx context.Context, u string) ([]byte, error) {
	f.calls++
	f.gotURL = u
	if f.err != nil {
		return nil, f.err
	}
	return f.data, nil
}

func manifestJSON(t *testing.T, packages ...map[string]any) []byte {
	t.Helper()
	if len(packages) == 0 {
		packages = []map[string]any{manifestPackage("example-cli")}
	}
	m := map[string]any{
		"schema_version": 1,
		"name":           "example",
		"description":    "Example source",
		"packages":       packages,
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return b
}

func manifestPackage(name string) map[string]any {
	return map[string]any{
		"name":        name,
		"version":     "1.2.3-1",
		"description": "Example CLI package",
		"url":         "https://example.com/pkg/" + name + "-1.2.3-1-x86_64.pkg.tar.zst",
		"filename":    name + "-1.2.3-1-x86_64.pkg.tar.zst",
		"sha256":      testSHA,
		"size":        1048576,
		"depends":     []string{"glibc"},
		"provides":    []string{"example-virtual"},
		"conflicts":   []string{"example-old"},
	}
}

func enabledSource(id string) Source {
	return Source{ID: id, Location: "https://example.invalid/" + id + "/manifest.json", Enabled: true}
}

func loaderFor(packages map[string][]Package) Loader {
	return LoaderFunc(func(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
		return &LoadedSource{Packages: packages[req.Source.ID]}, nil
	})
}

func errorCode(err error) string {
	var coder interface{ Code() string }
	if errors.As(err, &coder) {
		return coder.Code()
	}
	return ""
}

func TestManifestLoaderAdaptsBaselineManifest(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	data := manifestJSON(t, manifestPackage("example-cli"))
	fetcher := &fakeFetcher{data: data}
	loader := &ManifestLoader{Fetcher: fetcher, Now: func() time.Time { return fixedNow }}

	src := enabledSource("example")
	cat, err := NewCatalog(context.Background(), []Source{src}, loader, Options{Now: func() time.Time { return fixedNow }})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}
	if fetcher.calls != 1 || fetcher.gotURL != src.Location {
		t.Fatalf("fetcher calls = %d url = %q, want 1 and %q", fetcher.calls, fetcher.gotURL, src.Location)
	}

	candidates := cat.Candidates()
	if len(candidates) != 1 {
		t.Fatalf("len(Candidates()) = %d, want 1", len(candidates))
	}
	c := candidates[0]
	if c.Name != "example-cli" || c.Version != "1.2.3-1" || c.Arch != "x86_64" {
		t.Fatalf("unexpected candidate identity: %+v", c)
	}
	if c.Source != (SourceRef{Kind: SourceKindExternal, ID: "example"}) {
		t.Fatalf("unexpected source ref: %+v", c.Source)
	}
	if c.MetadataStatus != MetadataStatusIdentityOnly {
		t.Fatalf("metadata_status = %q, want %q", c.MetadataStatus, MetadataStatusIdentityOnly)
	}

	freshness := cat.Freshness()
	if len(freshness) != 1 {
		t.Fatalf("len(Freshness()) = %d, want 1", len(freshness))
	}
	f := freshness[0]
	if f.Offline || f.Stale {
		t.Fatalf("unexpected freshness flags: %+v", f)
	}
	if f.FetchedAt == nil || *f.FetchedAt != "2026-12-20T12:00:00Z" {
		t.Fatalf("fetched_at = %v, want 2026-12-20T12:00:00Z", f.FetchedAt)
	}
	if f.AgeSeconds == nil || *f.AgeSeconds != 0 {
		t.Fatalf("age_seconds = %v, want 0", f.AgeSeconds)
	}
	if f.Revision != nil {
		t.Fatalf("revision = %v, want nil", f.Revision)
	}
}

func TestManifestLoaderInvalidManifestAndOffline(t *testing.T) {
	t.Parallel()

	t.Run("invalid baseline manifest contributes no candidates", func(t *testing.T) {
		// Baseline parser rejects duplicate package names; the whole source must
		// contribute nothing, with a structured diagnostic.
		dupA := manifestPackage("dup")
		dupB := manifestPackage("dup")
		dupB["filename"] = "dup-2-1.2.3-1-any.pkg.tar.zst"
		data := manifestJSON(t, dupA, dupB)
		fetcher := &fakeFetcher{data: data}
		loader := &ManifestLoader{Fetcher: fetcher, Now: func() time.Time {
			return time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
		}}

		cat, err := NewCatalog(context.Background(), []Source{enabledSource("bad")}, loader, Options{Now: func() time.Time {
			return time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
		}})
		if err != nil {
			t.Fatalf("NewCatalog() error = %v", err)
		}
		if got := len(cat.Candidates()); got != 0 {
			t.Fatalf("len(Candidates()) = %d, want 0", got)
		}
		diags := cat.Diagnostics()
		if len(diags) != 1 {
			t.Fatalf("len(Diagnostics()) = %d, want 1", len(diags))
		}
		if diags[0].Severity != "error" || diags[0].Code != "source.unavailable" {
			t.Fatalf("unexpected diagnostic: %+v", diags[0])
		}
		if fetcher.calls != 1 {
			t.Fatalf("fetcher calls = %d, want 1", fetcher.calls)
		}
		freshness := cat.Freshness()
		if len(freshness) != 1 || !freshness[0].Stale || freshness[0].FetchedAt != nil {
			t.Fatalf("unexpected error freshness: %+v", freshness)
		}
	})

	t.Run("manifest loader offline fails closed without fetch", func(t *testing.T) {
		fetcher := &fakeFetcher{data: manifestJSON(t)}
		loader := &ManifestLoader{Fetcher: fetcher}
		_, err := loader.Load(context.Background(), LoadRequest{Source: enabledSource("example"), Offline: true})
		if err == nil {
			t.Fatal("Load() error = nil, want error")
		}
		var offlineErr *OfflineMetadataError
		if !errors.As(err, &offlineErr) || offlineErr.Code() != "offline.metadata_unavailable" {
			t.Fatalf("Load() error = %v, want OfflineMetadataError", err)
		}
		if fetcher.calls != 0 {
			t.Fatalf("fetcher calls = %d, want 0 in offline mode", fetcher.calls)
		}
	})

	t.Run("invalid schema manifest is rejected", func(t *testing.T) {
		data := manifestJSON(t)
		data = []byte(strings.Replace(string(data), `"schema_version":1`, `"schema_version":2`, 1))
		fetcher := &fakeFetcher{data: data}
		loader := &ManifestLoader{Fetcher: fetcher}
		_, err := loader.Load(context.Background(), LoadRequest{Source: enabledSource("example")})
		var srcErr *SourceError
		if !errors.As(err, &srcErr) || srcErr.Code() != "source.unavailable" {
			t.Fatalf("Load() error = %v, want SourceError source.unavailable", err)
		}
	})

	t.Run("manifest loader fetch failure is structured error", func(t *testing.T) {
		fetcher := &fakeFetcher{err: errors.New("network disabled")}
		loader := &ManifestLoader{Fetcher: fetcher}
		_, err := loader.Load(context.Background(), LoadRequest{Source: enabledSource("example")})
		var srcErr *SourceError
		if !errors.As(err, &srcErr) {
			t.Fatalf("Load() error = %v, want *SourceError", err)
		}
		if srcErr.Code() != "source.unavailable" {
			t.Fatalf("SourceError.Code() = %q, want source.unavailable", srcErr.Code())
		}
		if !errors.Is(err, fetcher.err) {
			t.Fatalf("Load() error does not wrap fetcher error: %v", err)
		}
	})

	t.Run("nil fetcher fails closed", func(t *testing.T) {
		loader := &ManifestLoader{}
		if _, err := loader.Load(context.Background(), LoadRequest{Source: enabledSource("example")}); err == nil {
			t.Fatal("Load() error = nil, want error")
		}
	})
}

func TestNewCatalogSourceValidation(t *testing.T) {
	t.Parallel()

	loader := loaderFor(map[string][]Package{})
	tests := []struct {
		name    string
		sources []Source
	}{
		{name: "invalid id", sources: []Source{{ID: "Bad", Location: "https://example.invalid/m.json", Enabled: true}}},
		{name: "reserved id", sources: []Source{{ID: "official", Location: "https://example.invalid/m.json", Enabled: true}}},
		{name: "empty location", sources: []Source{{ID: "example", Enabled: true}}},
		{name: "control in location", sources: []Source{{ID: "example", Location: "https://example.invalid/\n", Enabled: true}}},
		{name: "negative staleness", sources: []Source{{ID: "example", Location: "https://example.invalid/m.json", Enabled: true, StalenessSeconds: -1}}},
		{name: "duplicate id", sources: []Source{enabledSource("example"), enabledSource("example")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewCatalog(context.Background(), tc.sources, loader, Options{})
			var ise *InvalidSourceError
			if !errors.As(err, &ise) {
				t.Fatalf("NewCatalog() error = %v, want *InvalidSourceError", err)
			}
			if ise.Code() != "planner.source.invalid" {
				t.Fatalf("Code() = %q", ise.Code())
			}
		})
	}

	if _, err := NewCatalog(context.Background(), nil, nil, Options{}); err == nil {
		t.Fatal("NewCatalog(nil loader) error = nil, want error")
	}
}

func TestSearchDeterministicOrderLiteralANDAndValidation(t *testing.T) {
	t.Parallel()

	packages := map[string][]Package{
		"zeta": {
			{Name: "tool", Version: "2.0-1", Arch: "any", Description: "shared Foo helper"},
			{Name: "tool", Version: "1.0-1", Arch: "x86_64", Description: "shared Foo helper"},
			{Name: "tool", Version: "1.0-1", Arch: "any", Description: "shared Foo helper"},
			{Name: "alpha", Version: "1.0-1", Arch: "x86_64", Description: "literal a.c marker"},
		},
		"beta": {
			{Name: "tool", Version: "2.0-1", Arch: "any", Description: "shared Foo helper"},
			{Name: "beta", Version: "1.0-1", Arch: "x86_64", Description: "unrelated description"},
			{Name: "regex", Version: "1.0-1", Arch: "any", Description: "abc does not contain dot"},
		},
	}
	sources := []Source{enabledSource("zeta"), enabledSource("beta")}
	cat, err := NewCatalog(context.Background(), sources, loaderFor(packages), Options{})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}

	// Literal AND across name/description, preserving source order then
	// name/arch/version, and never collapsing same-source arch/version entries.
	res, err := cat.Search([]string{"shared", "Foo"})
	if err != nil {
		t.Fatalf("Search() error = %v", err)
	}
	got := make([]string, 0, len(res.Items))
	for _, it := range res.Items {
		got = append(got, it.Source.ID+":"+it.Name+":"+it.Arch+":"+it.Version)
	}
	want := []string{
		"zeta:tool:any:1.0-1",
		"zeta:tool:any:2.0-1",
		"zeta:tool:x86_64:1.0-1",
		"beta:tool:any:2.0-1",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("search order = %v, want %v", got, want)
	}
	if res.Freshness == nil || len(res.Freshness) != 2 {
		t.Fatalf("freshness = %#v, want 2 records", res.Freshness)
	}

	// Regex metacharacters are literal data, not regular expressions.
	res, err = cat.Search([]string{"a.c"})
	if err != nil {
		t.Fatalf("Search(a.c) error = %v", err)
	}
	if len(res.Items) != 1 || res.Items[0].Name != "alpha" {
		t.Fatalf("literal a.c search = %+v, want only alpha", res.Items)
	}
	res, err = cat.Search([]string{"a.*c"})
	if err != nil {
		t.Fatalf("Search(a.*c) error = %v", err)
	}
	if len(res.Items) != 0 {
		t.Fatalf("regex-like term matched: %+v", res.Items)
	}

	// Case-sensitive literal fixed-string semantics.
	res, err = cat.Search([]string{"foo"})
	if err != nil {
		t.Fatalf("Search(foo) error = %v", err)
	}
	if len(res.Items) != 0 {
		t.Fatalf("lowercase foo unexpectedly matched %+v", res.Items)
	}

	// No matches is successful with a non-nil empty slice.
	res, err = cat.Search([]string{"does-not-exist"})
	if err != nil {
		t.Fatalf("Search(no match) error = %v", err)
	}
	if res.Items == nil || len(res.Items) != 0 {
		t.Fatalf("items = %#v, want empty non-nil slice", res.Items)
	}

	// Empty description serializes as null via pointer.
	packages["zeta"] = append(packages["zeta"], Package{Name: "nodesc", Version: "1", Arch: "any"})
	cat, err = NewCatalog(context.Background(), sources, loaderFor(packages), Options{})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}
	res, err = cat.Search([]string{"nodesc"})
	if err != nil {
		t.Fatalf("Search(nodesc) error = %v", err)
	}
	if len(res.Items) != 1 || res.Items[0].Description != nil {
		t.Fatalf("nodesc item = %+v, want nil description", res.Items)
	}

	invalid := [][]string{
		nil,
		{},
		{""},
		{"-flag"},
		{"."},
		{"-"},
		{"bad\x00term"},
		{"bad\nterm"},
		{strings.Repeat("a", maxSearchTermBytes+1)},
		{"\xff"},
	}
	for _, terms := range invalid {
		_, err := cat.Search(terms)
		var ie *InvalidInputError
		if !errors.As(err, &ie) {
			t.Fatalf("Search(%q) error = %v, want *InvalidInputError", terms, err)
		}
		if ie.Code() != "usage.invalid_argument" {
			t.Fatalf("Search(%q) code = %q", terms, ie.Code())
		}
	}
	tooMany := make([]string, maxSearchTerms+1)
	for i := range tooMany {
		tooMany[i] = "x"
	}
	if _, err := cat.Search(tooMany); err == nil {
		t.Fatal("Search(>16 terms) error = nil, want error")
	}
}

func TestInfoExactLookupNotFoundInstalledAndOrder(t *testing.T) {
	t.Parallel()

	packages := map[string][]Package{
		"one": {
			{Name: "dup", Version: "2.0-1", Arch: "any", Description: "any build"},
			{Name: "dup", Version: "1.0-1", Arch: "x86_64", Description: "native build"},
			{Name: "dup", Version: "1.0-1", Arch: "any", Description: "any old build"},
			{Name: "other", Version: "3.0-1", Arch: "x86_64", Description: "other package"},
		},
		"two": {
			{Name: "dup", Version: "2.0-1", Arch: "any", Description: "other source"},
		},
	}
	cat, err := NewCatalog(context.Background(), []Source{enabledSource("one"), enabledSource("two")}, loaderFor(packages), Options{})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}

	res, err := cat.Info([]string{"dup", "dup"}, map[string]string{"dup": "1.0-1"})
	if err != nil {
		t.Fatalf("Info(dup) error = %v", err)
	}
	got := make([]string, 0, len(res.Items))
	for _, it := range res.Items {
		if !it.Installed || it.InstalledVersion == nil || *it.InstalledVersion != "1.0-1" {
			t.Fatalf("unexpected installed fields: %+v", it)
		}
		got = append(got, it.Source.ID+":"+it.Name+":"+it.Arch+":"+it.Version)
	}
	want := []string{
		"one:dup:any:1.0-1",
		"one:dup:any:2.0-1",
		"one:dup:x86_64:1.0-1",
		"two:dup:any:2.0-1",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("info order = %v, want %v", got, want)
	}

	res, err = cat.Info([]string{"other"}, nil)
	if err != nil {
		t.Fatalf("Info(other) error = %v", err)
	}
	if len(res.Items) != 1 || res.Items[0].Installed || res.Items[0].InstalledVersion != nil {
		t.Fatalf("unexpected uninstalled item: %+v", res.Items)
	}

	// Multiple targets are returned in deterministic catalog order regardless of
	// request order (name bytes: dup < other).
	res, err = cat.Info([]string{"other", "dup"}, nil)
	if err != nil {
		t.Fatalf("Info(other, dup) error = %v", err)
	}
	if len(res.Items) != 5 || res.Items[0].Name != "dup" || res.Items[3].Name != "other" || res.Items[4].Source.ID != "two" {
		t.Fatalf("multi-target info order = %+v", res.Items)
	}

	// Any missing target fails the whole lookup (no partial data).
	res, err = cat.Info([]string{"dup", "missing"}, nil)
	if res != nil {
		t.Fatalf("Info(partial) result = %+v, want nil", res)
	}
	var nf *NotFoundError
	if !errors.As(err, &nf) {
		t.Fatalf("Info(missing) error = %v, want *NotFoundError", err)
	}
	if nf.Code() != "package.not_found" || nf.Target != "missing" {
		t.Fatalf("unexpected NotFoundError: %+v code=%q", nf, nf.Code())
	}

	invalid := [][]string{
		nil,
		{},
		{""},
		{"-pkg"},
		{".pkg"},
		{"repo/pkg"},
		{"pkg>=1"},
		{"pkg with space"},
	}
	for _, targets := range invalid {
		_, err := cat.Info(targets, nil)
		var ie *InvalidInputError
		if !errors.As(err, &ie) {
			t.Fatalf("Info(%q) error = %v, want *InvalidInputError", targets, err)
		}
		if ie.Code() != "usage.invalid_target" {
			t.Fatalf("Info(%q) code = %q", targets, ie.Code())
		}
	}
}

func TestDuplicateAndInvalidMetadataHandling(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		packages []Package
		wantDiag string
	}{
		{
			name: "duplicate (name,arch,version)",
			packages: []Package{
				{Name: "dup", Version: "1", Arch: "x86_64"},
				{Name: "dup", Version: "1", Arch: "x86_64"},
			},
			wantDiag: "planner.metadata.invalid",
		},
		{
			name: "duplicate filename",
			packages: []Package{
				{Name: "one", Version: "1", Arch: "x86_64", Filename: "same.pkg.tar.zst"},
				{Name: "two", Version: "1", Arch: "x86_64", Filename: "same.pkg.tar.zst"},
			},
			wantDiag: "planner.metadata.invalid",
		},
		{
			name:     "invalid name",
			packages: []Package{{Name: ".bad", Version: "1", Arch: "x86_64"}},
			wantDiag: "planner.metadata.invalid",
		},
		{
			name:     "invalid version",
			packages: []Package{{Name: "ok", Version: "1 0", Arch: "x86_64"}},
			wantDiag: "planner.metadata.invalid",
		},
		{
			name:     "invalid arch",
			packages: []Package{{Name: "ok", Version: "1", Arch: "x86-64"}},
			wantDiag: "planner.metadata.invalid",
		},
		{
			name:     "missing arch",
			packages: []Package{{Name: "ok", Version: "1", Arch: ""}},
			wantDiag: "planner.metadata.invalid",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			loader := loaderFor(map[string][]Package{
				"bad":   tc.packages,
				"valid": {{Name: "good", Version: "1", Arch: "any"}},
			})
			cat, err := NewCatalog(context.Background(), []Source{enabledSource("bad"), enabledSource("valid")}, loader, Options{})
			if err != nil {
				t.Fatalf("NewCatalog() error = %v", err)
			}
			cands := cat.Candidates()
			if len(cands) != 1 || cands[0].Name != "good" || cands[0].Source.ID != "valid" {
				t.Fatalf("candidates = %+v, want only valid source good", cands)
			}
			diags := cat.Diagnostics()
			if len(diags) != 1 || diags[0].Code != tc.wantDiag {
				t.Fatalf("diagnostics = %+v, want code %q", diags, tc.wantDiag)
			}
			// Invalid source contributes no candidates, so lookup is not found.
			if matches := cat.Lookup("dup"); len(matches) != 0 {
				t.Fatalf("Lookup(dup) = %+v, want none", matches)
			}
		})
	}

	// Distinct versions and architectures with the same name are preserved.
	loader := loaderFor(map[string][]Package{
		"example": {
			{Name: "dup", Version: "2", Arch: "any"},
			{Name: "dup", Version: "1", Arch: "any"},
			{Name: "dup", Version: "1", Arch: "x86_64"},
		},
	})
	cat, err := NewCatalog(context.Background(), []Source{enabledSource("example")}, loader, Options{})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}
	if got := len(cat.Lookup("dup")); got != 3 {
		t.Fatalf("len(Lookup(dup)) = %d, want 3 distinct entries", got)
	}
}

func TestAdaptManifestLabelsIdentityOnlyAndIgnoresRelationFields(t *testing.T) {
	t.Parallel()

	m := &external.Manifest{
		SchemaVersion: 1,
		Name:          "example",
		Packages: []external.Package{
			{
				Name:        "foo",
				Version:     "1.0-1",
				Description: "Foo",
				URL:         "https://example.invalid/foo.pkg.tar.zst",
				Filename:    "foo-1.0-1-x86_64.pkg.tar.zst",
				SHA256:      testSHA,
				Size:        10,
				Depends:     []string{"dep"},
				Provides:    []string{"virt"},
				Conflicts:   []string{"old"},
			},
			{
				Name:        "bare",
				Version:     "2.0-1",
				Description: "Bare",
				URL:         "https://example.invalid/bare.pkg.tar.zst",
				Filename:    "custom-name.pkg.tar.zst",
				SHA256:      testSHA,
				Size:        10,
			},
		},
	}
	packages := AdaptManifest(m)
	if len(packages) != 2 {
		t.Fatalf("len(AdaptManifest) = %d, want 2", len(packages))
	}
	if packages[0].Arch != "x86_64" || packages[1].Arch != "any" {
		t.Fatalf("derived archs = %q, %q; want x86_64, any", packages[0].Arch, packages[1].Arch)
	}

	loader := LoaderFunc(func(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
		return &LoadedSource{Manifest: m}, nil
	})
	cat, err := NewCatalog(context.Background(), []Source{enabledSource("example")}, loader, Options{})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}
	cands := cat.Candidates()
	if len(cands) != 2 {
		t.Fatalf("len(Candidates()) = %d, want 2", len(cands))
	}
	for _, c := range cands {
		if c.MetadataStatus != MetadataStatusIdentityOnly {
			t.Fatalf("candidate %q metadata_status = %q, want identity_only", c.Name, c.MetadataStatus)
		}
	}
}

func TestMetadataFailClosedHelpers(t *testing.T) {
	t.Parallel()

	m := &external.Manifest{
		SchemaVersion: 1,
		Name:          "example",
		Packages: []external.Package{{
			Name:        "foo",
			Version:     "1.0-1",
			Description: "Foo",
			URL:         "https://example.invalid/foo.pkg.tar.zst",
			Filename:    "foo-1.0-1-x86_64.pkg.tar.zst",
			SHA256:      testSHA,
			Size:        10,
			Depends:     []string{"dep"},
			Provides:    []string{"virt"},
			Conflicts:   []string{"old"},
		}},
	}
	loader := LoaderFunc(func(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
		return &LoadedSource{Manifest: m}, nil
	})
	cat, err := NewCatalog(context.Background(), []Source{enabledSource("example")}, loader, Options{})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}

	requirements := []MetadataRequirement{
		MetadataRequiresDepends,
		MetadataRequiresConflicts,
		MetadataRequiresProvides,
		MetadataRequiresReplaces,
	}
	for _, req := range requirements {
		cand := cat.Lookup("foo")[0]
		err := cand.RequireResolutionMetadata(req)
		var mue *MetadataUnavailableError
		if !errors.As(err, &mue) {
			t.Fatalf("RequireResolutionMetadata(%s) error = %v, want *MetadataUnavailableError", req, err)
		}
		if mue.Code() != CodePlannerExternalMetadataUnavailable || mue.Code() != "planner.external.metadata_unavailable" {
			t.Fatalf("planner code = %q", mue.Code())
		}
		if mue.PolicyCode() != CodePolicyMetadataUnavailable || mue.PolicyCode() != "policy.metadata_unavailable" {
			t.Fatalf("policy code = %q", mue.PolicyCode())
		}
		if mue.Requirement != req || mue.Package != "foo" || mue.Source.ID != "example" {
			t.Fatalf("unexpected error details: %+v", mue)
		}
		if mue.MetadataStatus != MetadataStatusIdentityOnly {
			t.Fatalf("metadata status = %q", mue.MetadataStatus)
		}
	}

	catalogChecks := []func(string) error{
		cat.RequireDependencyMetadata,
		cat.RequireConflictMetadata,
		cat.RequireProvidesMetadata,
		cat.RequireReplacesMetadata,
	}
	for i, check := range catalogChecks {
		err := check("foo")
		var mue *MetadataUnavailableError
		if !errors.As(err, &mue) {
			t.Fatalf("check %d error = %v, want *MetadataUnavailableError", i, err)
		}
		if mue.Code() != CodePlannerExternalMetadataUnavailable || mue.PolicyCode() != CodePolicyMetadataUnavailable {
			t.Fatalf("check %d codes = %q/%q", i, mue.Code(), mue.PolicyCode())
		}
	}

	var nf *NotFoundError
	if err := cat.RequireDependencyMetadata("missing"); !errors.As(err, &nf) {
		t.Fatalf("RequireDependencyMetadata(missing) error = %v, want *NotFoundError", err)
	}
	var ie *InvalidInputError
	if err := cat.RequireResolutionMetadata("foo", MetadataRequirement("bogus")); !errors.As(err, &ie) {
		t.Fatalf("unknown requirement error = %v, want *InvalidInputError", err)
	}
	if err := cat.RequireResolutionMetadata("bad/target", MetadataRequiresDepends); !errors.As(err, &ie) {
		t.Fatalf("invalid target error = %v, want *InvalidInputError", err)
	}
	if ie.Code() != "usage.invalid_target" {
		t.Fatalf("invalid target code = %q", ie.Code())
	}

	// A future verified adapter can supply complete metadata and pass.
	complete := Candidate{
		Name:           "future",
		Source:         SourceRef{Kind: SourceKindExternal, ID: "example"},
		MetadataStatus: MetadataStatusComplete,
	}
	for _, req := range requirements {
		if err := EnsureResolutionMetadata(complete, req); err != nil {
			t.Fatalf("complete candidate failed requirement %s: %v", req, err)
		}
	}
}

func TestFreshnessComputationAndSourceOrder(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	fetchedFresh := now.Add(-10 * time.Second)
	fetchedStale := now.Add(-48 * time.Hour)
	fetchedFuture := now.Add(10 * time.Second)

	type loadedByID struct {
		loaded *LoadedSource
		err    error
	}
	results := map[string]loadedByID{
		"fresh": {
			loaded: &LoadedSource{
				Packages:  []Package{{Name: "fresh", Version: "1", Arch: "any"}},
				Revision:  42,
				FetchedAt: &fetchedFresh,
			},
		},
		"stale": {
			loaded: &LoadedSource{
				Packages:  []Package{{Name: "stale", Version: "1", Arch: "any"}},
				Revision:  "rev-7",
				FetchedAt: &fetchedStale,
			},
		},
		"future": {
			loaded: &LoadedSource{
				Packages:  []Package{{Name: "future", Version: "1", Arch: "any"}},
				FetchedAt: &fetchedFuture,
			},
		},
		"forcedstale": {
			loaded: &LoadedSource{
				Packages:    []Package{{Name: "forced", Version: "1", Arch: "any"}},
				FetchedAt:   &fetchedFresh,
				StaleReason: "OFFLINE_CACHE",
			},
		},
		"offlinecache": {
			loaded: &LoadedSource{
				Packages:  []Package{{Name: "cached", Version: "1", Arch: "any"}},
				FetchedAt: &fetchedFresh,
				Offline:   true,
			},
		},
		"failed": {err: &SourceError{CodeName: "source.unavailable", Err: errors.New("boom")}},
	}
	calls := make([]string, 0)
	loader := LoaderFunc(func(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
		calls = append(calls, req.Source.ID)
		if req.Offline {
			return nil, &OfflineMetadataError{Source: SourceRef{Kind: SourceKindExternal, ID: req.Source.ID}}
		}
		r := results[req.Source.ID]
		return r.loaded, r.err
	})

	sources := []Source{
		{ID: "fresh", Location: "https://example.invalid/fresh", Enabled: true, StalenessSeconds: 60},
		{ID: "stale", Location: "https://example.invalid/stale", Enabled: true, StalenessSeconds: 60},
		{ID: "future", Location: "https://example.invalid/future", Enabled: true},
		{ID: "forcedstale", Location: "https://example.invalid/forced", Enabled: true, StalenessSeconds: 60},
		{ID: "offlinecache", Location: "https://example.invalid/cached", Enabled: true, StalenessSeconds: 60},
		{ID: "failed", Location: "https://example.invalid/failed", Enabled: true},
		{ID: "disabled", Location: "https://example.invalid/disabled", Enabled: false},
	}
	cat, err := NewCatalog(context.Background(), sources, loader, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}
	if want := []string{"fresh", "stale", "future", "forcedstale", "offlinecache", "failed"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("loader calls = %v, want %v (disabled skipped)", calls, want)
	}

	f := cat.Freshness()
	if len(f) != 6 {
		t.Fatalf("len(Freshness()) = %d, want 6", len(f))
	}
	byID := make(map[string]DataFreshness, len(f))
	for _, item := range f {
		byID[item.Source.ID] = item
	}
	if fres := byID["fresh"]; fres.Offline || fres.Stale || fres.Revision != int64(42) || fres.AgeSeconds == nil || *fres.AgeSeconds != 10 {
		t.Fatalf("fresh freshness = %+v", fres)
	}
	if fres := byID["stale"]; !fres.Stale || fres.Revision != "rev-7" || fres.AgeSeconds == nil || *fres.AgeSeconds != 172800 {
		t.Fatalf("stale freshness = %+v", fres)
	}
	if fres := byID["future"]; !fres.Stale || fres.AgeSeconds != nil || fres.FetchedAt == nil {
		t.Fatalf("future freshness = %+v, want stale with nil age", fres)
	}
	if fres := byID["forcedstale"]; !fres.Stale || fres.Offline {
		t.Fatalf("forced stale freshness = %+v", fres)
	}
	if fres := byID["offlinecache"]; !fres.Offline || fres.Stale {
		t.Fatalf("offline cache freshness = %+v", fres)
	}
	if fres := byID["failed"]; !fres.Stale || fres.FetchedAt != nil || fres.AgeSeconds != nil || fres.Revision != nil || fres.Offline {
		t.Fatalf("failed freshness = %+v", fres)
	}

	// Failure diagnostic keeps source order and structured code.
	diags := cat.Diagnostics()
	if len(diags) != 1 || diags[0].Subject != "source:failed" {
		t.Fatalf("diagnostics = %+v, want source:failed", diags)
	}

	// Offline mode labels all freshness offline and fails closed without
	// network if using the default ManifestLoader (injected here via fake).
	offlineLoader := &ManifestLoader{Fetcher: &fakeFetcher{data: manifestJSON(t)}}
	offlineCat, err := NewCatalog(context.Background(), []Source{enabledSource("example")}, offlineLoader, Options{
		Offline: true,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewCatalog(offline) error = %v", err)
	}
	if got := len(offlineCat.Candidates()); got != 0 {
		t.Fatalf("offline candidates = %d, want 0", got)
	}
	offDiags := offlineCat.Diagnostics()
	if len(offDiags) != 1 || offDiags[0].Code != "offline.metadata_unavailable" {
		t.Fatalf("offline diagnostics = %+v", offDiags)
	}
	offFresh := offlineCat.Freshness()
	if len(offFresh) != 1 || !offFresh[0].Offline || !offFresh[0].Stale {
		t.Fatalf("offline freshness = %+v", offFresh)
	}
}

func TestNilLoadedSourceAndRevisionValidation(t *testing.T) {
	t.Parallel()

	loader := LoaderFunc(func(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
		switch req.Source.ID {
		case "nil":
			return nil, nil
		case "badrev":
			return &LoadedSource{Revision: 1.5, Packages: []Package{{Name: "x", Version: "1", Arch: "any"}}}, nil
		case "empty":
			return &LoadedSource{}, nil
		default:
			return &LoadedSource{Packages: []Package{{Name: "ok", Version: "1", Arch: "any"}}}, nil
		}
	})
	cat, err := NewCatalog(context.Background(), []Source{
		enabledSource("nil"),
		enabledSource("badrev"),
		enabledSource("empty"),
		enabledSource("good"),
	}, loader, Options{})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}
	if got := len(cat.Candidates()); got != 1 {
		t.Fatalf("candidates = %d, want 1", got)
	}
	diags := cat.Diagnostics()
	if len(diags) != 3 {
		t.Fatalf("diagnostics = %+v, want 3", diags)
	}
	for _, d := range diags {
		if d.Code != "planner.metadata.invalid" {
			t.Fatalf("diagnostic code = %q, want planner.metadata.invalid", d.Code)
		}
	}
}

func TestJSONShapesMatchContract(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	fetched := fixedNow.Add(-5 * time.Second)
	loader := LoaderFunc(func(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
		return &LoadedSource{
			Packages: []Package{
				{Name: "foo", Version: "1.0-1", Arch: "x86_64", Description: "Foo package"},
				{Name: "nodesc", Version: "1.0-1", Arch: "any"},
			},
			Revision:  7,
			FetchedAt: &fetched,
		}, nil
	})
	cat, err := NewCatalog(context.Background(), []Source{enabledSource("example")}, loader, Options{Now: func() time.Time { return fixedNow }})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}

	searchJSON, err := json.Marshal(cat.mustSearch(t, []string{"foo"}))
	if err != nil {
		t.Fatalf("marshal search: %v", err)
	}
	var searchDoc map[string]any
	if err := json.Unmarshal(searchJSON, &searchDoc); err != nil {
		t.Fatalf("unmarshal search: %v", err)
	}
	items := searchDoc["items"].([]any)
	item := items[0].(map[string]any)
	for _, field := range []string{"name", "version", "arch", "description", "source"} {
		if _, ok := item[field]; !ok {
			t.Fatalf("SearchItem missing field %q: %s", field, searchJSON)
		}
	}
	if item["description"] != "Foo package" {
		t.Fatalf("unexpected search description: %v", item["description"])
	}
	source := item["source"].(map[string]any)
	if source["kind"] != "external" || source["id"] != "example" {
		t.Fatalf("unexpected source ref JSON: %v", source)
	}
	freshness := searchDoc["freshness"].([]any)[0].(map[string]any)
	if freshness["offline"] != false || freshness["stale"] != false || freshness["revision"] != float64(7) {
		t.Fatalf("unexpected freshness JSON: %v", freshness)
	}
	if freshness["fetched_at"] != "2026-12-20T11:59:55Z" || freshness["age_seconds"] != float64(5) {
		t.Fatalf("unexpected freshness timestamps: %v", freshness)
	}

	res, err := cat.Info([]string{"foo", "nodesc"}, map[string]string{"foo": "0.9-1"})
	if err != nil {
		t.Fatalf("Info() error = %v", err)
	}
	infoJSON, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal info: %v", err)
	}
	var infoDoc map[string]any
	if err := json.Unmarshal(infoJSON, &infoDoc); err != nil {
		t.Fatalf("unmarshal info: %v", err)
	}
	infoItems := infoDoc["items"].([]any)
	if len(infoItems) != 2 {
		t.Fatalf("info items = %d, want 2", len(infoItems))
	}
	first := infoItems[0].(map[string]any)
	second := infoItems[1].(map[string]any)
	if first["installed"] != true || first["installed_version"] != "0.9-1" {
		t.Fatalf("unexpected installed JSON: %v", first)
	}
	if second["description"] != nil {
		t.Fatalf("empty description JSON = %v, want null", second["description"])
	}
	if second["installed"] != false || second["installed_version"] != nil {
		t.Fatalf("unexpected uninstalled JSON: %v", second)
	}
}

func (c *Catalog) mustSearch(t *testing.T, terms []string) *SearchResult {
	t.Helper()
	res, err := c.Search(terms)
	if err != nil {
		t.Fatalf("Search(%q) error = %v", terms, err)
	}
	return res
}

func TestCatalogCopiesAreDefensive(t *testing.T) {
	t.Parallel()

	loader := LoaderFunc(func(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
		return &LoadedSource{Packages: []Package{{Name: "foo", Version: "1", Arch: "any", Description: "Foo"}}}, nil
	})
	cat, err := NewCatalog(context.Background(), []Source{enabledSource("example")}, loader, Options{})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}
	cands := cat.Candidates()
	cands[0].Name = "mutated"
	if got := cat.Candidates()[0].Name; got != "foo" {
		t.Fatalf("Candidates leaked internal state: %q", got)
	}
	lookup := cat.Lookup("foo")
	lookup[0].Version = "mutated"
	if got := cat.Lookup("foo")[0].Version; got != "1" {
		t.Fatalf("Lookup leaked internal state: %q", got)
	}
	fresh := cat.Freshness()
	if len(fresh) != 1 {
		t.Fatalf("freshness len = %d", len(fresh))
	}
	fresh[0].Offline = true
	if cat.Freshness()[0].Offline {
		t.Fatal("Freshness leaked internal state")
	}
}
