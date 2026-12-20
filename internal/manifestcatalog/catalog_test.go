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

func testPackage(name, version, arch string) Package {
	filename := name + "-" + version + "-" + arch + ".pkg.tar.zst"
	return Package{
		Name:     name,
		Version:  version,
		Arch:     arch,
		Filename: filename,
		URL:      "https://example.invalid/" + filename,
		SHA256:   testSHA,
		Size:     1024,
	}
}

func enabledSource(id string) Source {
	return Source{ID: id, Location: "https://example.invalid/" + id + "/manifest.json", Enabled: true}
}

func loaderFor(packages map[string][]Package) Loader {
	return LoaderFunc(func(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
		pkgs := packages[req.Source.ID]
		if pkgs == nil {
			pkgs = []Package{}
		}
		return &LoadedSource{Packages: pkgs}, nil
	})
}

func errorCode(err error) string {
	var coder interface{ Code() string }
	if errors.As(err, &coder) {
		return coder.Code()
	}
	return ""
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
		{name: "invalid disabled source still rejected", sources: []Source{{ID: "Bad", Location: "https://example.invalid/m.json", Enabled: false}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewCatalog(context.Background(), tc.sources, loader, Options{})
			var ise *InvalidSourceError
			if !errors.As(err, &ise) {
				t.Fatalf("NewCatalog() error = %v, want *InvalidSourceError", err)
			}
			if ise.Code() != "planner.source.invalid" {
				t.Fatalf("Code() = %q, want planner.source.invalid", ise.Code())
			}
		})
	}

	if _, err := NewCatalog(context.Background(), nil, nil, Options{}); err == nil {
		t.Fatal("NewCatalog(nil loader) error = nil, want error")
	}
}

func TestSearchDeterministicOrderLiteralANDNameOnly(t *testing.T) {
	t.Parallel()

	packages := map[string][]Package{
		"zeta": {
			testPackage("tool", "2.0-1", "any"),
			testPackage("tool", "1.0-1", "x86_64"),
			testPackage("a.c", "1.0-1", "x86_64"),
			testPackage("FooTool", "1.0-1", "any"),
		},
		"beta": {
			testPackage("tool", "2.0-1", "any"),
			testPackage("beta", "1.0-1", "x86_64"),
			testPackage("regex", "1.0-1", "any"),
		},
	}
	sources := []Source{enabledSource("zeta"), enabledSource("beta")}
	cat, err := NewCatalog(context.Background(), sources, loaderFor(packages), Options{})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}

	// Source order, then package name bytes, arch bytes, version bytes, filename.
	cands := cat.Candidates()
	gotCandOrder := make([]string, 0, len(cands))
	for _, c := range cands {
		gotCandOrder = append(gotCandOrder, c.Source.ID+":"+c.Name+":"+c.Arch+":"+c.Version)
		if c.Description != nil {
			t.Fatalf("candidate %q description = %v, want nil for manifest v1", c.Name, *c.Description)
		}
		if c.MetadataStatus != MetadataStatusIdentityOnly {
			t.Fatalf("candidate %q metadata_status = %q, want identity_only", c.Name, c.MetadataStatus)
		}
	}
	wantCandOrder := []string{
		"zeta:FooTool:any:1.0-1",
		"zeta:a.c:x86_64:1.0-1",
		"zeta:tool:any:2.0-1",
		"zeta:tool:x86_64:1.0-1",
		"beta:beta:x86_64:1.0-1",
		"beta:regex:any:1.0-1",
		"beta:tool:any:2.0-1",
	}
	if !reflect.DeepEqual(gotCandOrder, wantCandOrder) {
		t.Fatalf("candidate order = %v, want %v", gotCandOrder, wantCandOrder)
	}

	res, err := cat.Search([]string{"tool"})
	if err != nil {
		t.Fatalf("Search(tool) error = %v", err)
	}
	got := itemOrder(res.Items)
	want := []string{
		"zeta:tool:any:2.0-1",
		"zeta:tool:x86_64:1.0-1",
		"beta:tool:any:2.0-1",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("search(tool) order = %v, want %v", got, want)
	}
	if res.Freshness == nil || len(res.Freshness) != 2 {
		t.Fatalf("freshness = %#v, want 2 records", res.Freshness)
	}
	for _, item := range res.Items {
		if item.Description != nil {
			t.Fatalf("search item %q description = %v, want nil", item.Name, *item.Description)
		}
	}

	// Literal case-sensitive fixed-substring AND matching over package names only.
	res, err = cat.Search([]string{"to", "ol"})
	if err != nil {
		t.Fatalf("Search(to,ol) error = %v", err)
	}
	if got := itemOrder(res.Items); !reflect.DeepEqual(got, want) {
		t.Fatalf("search(to,ol) order = %v, want %v", got, want)
	}
	res, err = cat.Search([]string{"Tool"})
	if err != nil {
		t.Fatalf("Search(Tool) error = %v", err)
	}
	if len(res.Items) != 1 || res.Items[0].Name != "FooTool" {
		t.Fatalf("case-sensitive Search(Tool) = %+v, want only FooTool", res.Items)
	}
	res, err = cat.Search([]string{"foo"})
	if err != nil {
		t.Fatalf("Search(foo) error = %v", err)
	}
	if len(res.Items) != 0 {
		t.Fatalf("lowercase foo unexpectedly matched %+v", res.Items)
	}

	// Regex metacharacters are literal data, not regular expressions.
	res, err = cat.Search([]string{"a.c"})
	if err != nil {
		t.Fatalf("Search(a.c) error = %v", err)
	}
	if len(res.Items) != 1 || res.Items[0].Name != "a.c" {
		t.Fatalf("literal a.c search = %+v, want only a.c", res.Items)
	}
	res, err = cat.Search([]string{"a.*c"})
	if err != nil {
		t.Fatalf("Search(a.*c) error = %v", err)
	}
	if len(res.Items) != 0 {
		t.Fatalf("regex-like term matched: %+v", res.Items)
	}

	// Descriptions are unavailable, so description-like text never matches.
	res, err = cat.Search([]string{"package"})
	if err != nil {
		t.Fatalf("Search(package) error = %v", err)
	}
	if len(res.Items) != 0 {
		t.Fatalf("description-like term matched: %+v", res.Items)
	}

	// No matches is successful with a non-nil empty slice.
	res, err = cat.Search([]string{"does-not-exist"})
	if err != nil {
		t.Fatalf("Search(no match) error = %v", err)
	}
	if res.Items == nil || len(res.Items) != 0 {
		t.Fatalf("items = %#v, want empty non-nil slice", res.Items)
	}

	if err := ValidateSearchTerms([]string{"tool", "Foo"}); err != nil {
		t.Fatalf("ValidateSearchTerms(valid) error = %v", err)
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
		err := ValidateSearchTerms(terms)
		var ie *InvalidInputError
		if !errors.As(err, &ie) {
			t.Fatalf("ValidateSearchTerms(%q) error = %v, want *InvalidInputError", terms, err)
		}
		if ie.Code() != "usage.invalid_argument" {
			t.Fatalf("ValidateSearchTerms(%q) code = %q", terms, ie.Code())
		}
		if _, err := cat.Search(terms); errorCode(err) != errorCode(ie) {
			t.Fatalf("Search(%q) error = %v, want code %q", terms, err, errorCode(ie))
		}
	}
	tooMany := make([]string, maxSearchTerms+1)
	for i := range tooMany {
		tooMany[i] = "x"
	}
	if err := ValidateSearchTerms(tooMany); err == nil {
		t.Fatal("ValidateSearchTerms(>16 terms) error = nil, want error")
	}
}

func itemOrder(items []SearchItem) []string {
	got := make([]string, 0, len(items))
	for _, it := range items {
		got = append(got, it.Source.ID+":"+it.Name+":"+it.Arch+":"+it.Version)
	}
	return got
}

func TestEmptyLoadedSourceProducesEmptyResults(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	loader := LoaderFunc(func(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
		return &LoadedSource{Packages: []Package{}, FetchedAt: &now}, nil
	})
	cat, err := NewCatalog(context.Background(), []Source{enabledSource("empty")}, loader, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}
	if cands := cat.Candidates(); cands == nil || len(cands) != 0 {
		t.Fatalf("Candidates() = %#v, want empty non-nil slice", cands)
	}
	res, err := cat.Search([]string{"anything"})
	if err != nil {
		t.Fatalf("Search() error = %v", err)
	}
	if res.Items == nil || len(res.Items) != 0 {
		t.Fatalf("Search items = %#v, want empty non-nil slice", res.Items)
	}
	if len(res.Freshness) != 1 || res.Freshness[0].Stale {
		t.Fatalf("freshness = %+v, want one fresh record", res.Freshness)
	}
	_, err = cat.Info([]string{"anything"}, nil)
	var nf *NotFoundError
	if !errors.As(err, &nf) || nf.Code() != "package.not_found" {
		t.Fatalf("Info() error = %v, want *NotFoundError", err)
	}
}

func TestInfoExactLookupNotFoundInstalledAndOrder(t *testing.T) {
	t.Parallel()

	packages := map[string][]Package{
		"one": {
			testPackage("dup", "2.0-1", "any"),
			testPackage("dup", "1.0-1", "x86_64"),
			testPackage("other", "3.0-1", "x86_64"),
		},
		"two": {
			testPackage("dup", "2.0-1", "any"),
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
		if it.Description != nil {
			t.Fatalf("info item %q description = %v, want nil", it.Name, *it.Description)
		}
		got = append(got, it.Source.ID+":"+it.Name+":"+it.Arch+":"+it.Version)
	}
	want := []string{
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
	if len(res.Items) != 1 || res.Items[0].Installed || res.Items[0].InstalledVersion != nil || res.Items[0].Description != nil {
		t.Fatalf("unexpected uninstalled item: %+v", res.Items)
	}

	// Multiple targets are returned in deterministic catalog order regardless of
	// request order.
	res, err = cat.Info([]string{"other", "dup"}, nil)
	if err != nil {
		t.Fatalf("Info(other, dup) error = %v", err)
	}
	got = make([]string, 0, len(res.Items))
	for _, it := range res.Items {
		got = append(got, it.Source.ID+":"+it.Name+":"+it.Arch+":"+it.Version)
	}
	wantMulti := []string{
		"one:dup:any:2.0-1",
		"one:dup:x86_64:1.0-1",
		"one:other:x86_64:3.0-1",
		"two:dup:any:2.0-1",
	}
	if !reflect.DeepEqual(got, wantMulti) {
		t.Fatalf("multi-target info order = %v, want %v", got, wantMulti)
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

	if err := ValidateInfoTargets([]string{"dup", "other"}); err != nil {
		t.Fatalf("ValidateInfoTargets(valid) error = %v", err)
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
		err := ValidateInfoTargets(targets)
		var ie *InvalidInputError
		if !errors.As(err, &ie) {
			t.Fatalf("ValidateInfoTargets(%q) error = %v, want *InvalidInputError", targets, err)
		}
		if ie.Code() != "usage.invalid_target" {
			t.Fatalf("ValidateInfoTargets(%q) code = %q", targets, ie.Code())
		}
		if _, err := cat.Info(targets, nil); errorCode(err) != errorCode(ie) {
			t.Fatalf("Info(%q) error = %v, want code %q", targets, err, errorCode(ie))
		}
	}
	tooMany := make([]string, maxInfoTargets+1)
	for i := range tooMany {
		tooMany[i] = "pkg"
	}
	if err := ValidateInfoTargets(tooMany); errorCode(err) != "usage.invalid_target" {
		t.Fatalf("ValidateInfoTargets(>max) error = %v, want usage.invalid_target", err)
	}
	if err := ValidateInfoTargets([]string{"ok", strings.Repeat("a", maxInfoOperandBytes)}); errorCode(err) != "usage.invalid_target" {
		t.Fatalf("ValidateInfoTargets(oversized operands) error = %v, want usage.invalid_target", err)
	}
}

func TestDuplicateAndInvalidMetadataHandling(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		packages []Package
	}{
		{
			name: "duplicate (name,arch) with different version",
			packages: []Package{
				{Name: "dup", Version: "1", Arch: "x86_64", Filename: "a.pkg.tar.zst"},
				{Name: "dup", Version: "2", Arch: "x86_64", Filename: "b.pkg.tar.zst"},
			},
		},
		{
			name: "duplicate (name,arch) identical",
			packages: []Package{
				testPackage("dup", "1", "x86_64"),
				testPackage("dup", "1", "x86_64"),
			},
		},
		{
			name: "duplicate filename",
			packages: []Package{
				{Name: "one", Version: "1", Arch: "x86_64", Filename: "same.pkg.tar.zst"},
				{Name: "two", Version: "1", Arch: "x86_64", Filename: "same.pkg.tar.zst"},
			},
		},
		{
			name:     "invalid name",
			packages: []Package{{Name: ".bad", Version: "1", Arch: "x86_64"}},
		},
		{
			name:     "invalid version",
			packages: []Package{{Name: "ok", Version: "1 0", Arch: "x86_64"}},
		},
		{
			name:     "invalid arch",
			packages: []Package{{Name: "ok", Version: "1", Arch: "x86-64"}},
		},
		{
			name:     "missing arch",
			packages: []Package{{Name: "ok", Version: "1", Arch: ""}},
		},
		{
			name:     "negative size",
			packages: []Package{{Name: "ok", Version: "1", Arch: "any", Size: -1}},
		},
		{
			name:     "invalid filename",
			packages: []Package{{Name: "ok", Version: "1", Arch: "any", Filename: "../escape.pkg.tar.zst"}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			loader := loaderFor(map[string][]Package{
				"bad":   tc.packages,
				"valid": {testPackage("good", "1", "any")},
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
			if len(diags) != 1 || diags[0].Code != "planner.metadata.invalid" {
				t.Fatalf("diagnostics = %+v, want planner.metadata.invalid", diags)
			}
			if diags[0].Severity != "error" || diags[0].Subject != "source:bad" {
				t.Fatalf("unexpected diagnostic = %+v", diags[0])
			}
			// Invalid source contributes no candidates, so lookup is not found.
			if matches := cat.Lookup("dup"); len(matches) != 0 {
				t.Fatalf("Lookup(dup) = %+v, want none", matches)
			}
			freshness := cat.Freshness()
			if len(freshness) != 2 || freshness[0].Source.ID != "bad" || freshness[1].Source.ID != "valid" {
				t.Fatalf("freshness = %+v, want both sources in order", freshness)
			}
			if !freshness[0].Stale || freshness[0].FetchedAt != nil || freshness[0].Revision != nil {
				t.Fatalf("invalid-source freshness = %+v, want stale with nil fetched_at/revision", freshness[0])
			}
		})
	}

	// Distinct architectures with the same name are preserved.
	loader := loaderFor(map[string][]Package{
		"example": {
			testPackage("dup", "2", "any"),
			testPackage("dup", "1", "x86_64"),
			testPackage("other", "1", "any"),
		},
	})
	cat, err := NewCatalog(context.Background(), []Source{enabledSource("example")}, loader, Options{})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}
	if got := len(cat.Lookup("dup")); got != 2 {
		t.Fatalf("len(Lookup(dup)) = %d, want 2 distinct arch entries", got)
	}

	// Filename uniqueness is per source; distinct sources may reuse a filename.
	pkgs := []Package{
		{Name: "dup", Version: "1", Arch: "any", Filename: "shared.pkg.tar.zst"},
	}
	cat, err = NewCatalog(context.Background(), []Source{enabledSource("one"), enabledSource("two")}, loaderFor(map[string][]Package{"one": pkgs, "two": pkgs}), Options{})
	if err != nil {
		t.Fatalf("NewCatalog(shared filename across sources) error = %v", err)
	}
	if got := len(cat.Candidates()); got != 2 {
		t.Fatalf("len(Candidates()) = %d, want 2 across sources", got)
	}
}

func TestAdaptManifestMapsExplicitArchIdentityOnly(t *testing.T) {
	t.Parallel()

	m := &external.Manifest{
		Schema:      external.SchemaV1,
		Name:        "example",
		Revision:    1,
		GeneratedAt: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
		Packages: []external.Package{
			{
				Name:     "foo",
				Version:  "1.0-1",
				Arch:     "x86_64",
				Filename: "custom-name.pkg.tar.zst",
				URL:      "https://example.invalid/foo.pkg.tar.zst",
				SHA256:   testSHA,
				Size:     10,
			},
			{
				Name:     "bar",
				Version:  "2.0-1",
				Arch:     "any",
				Filename: "bar-2.0-1-any.pkg.tar.zst",
				URL:      "packages/bar.pkg.tar.zst",
				SHA256:   testSHA,
				Size:     20,
			},
		},
	}
	got := AdaptManifest(m)
	want := []Package{
		{
			Name:     "foo",
			Version:  "1.0-1",
			Arch:     "x86_64",
			Filename: "custom-name.pkg.tar.zst",
			URL:      "https://example.invalid/foo.pkg.tar.zst",
			SHA256:   testSHA,
			Size:     10,
		},
		{
			Name:     "bar",
			Version:  "2.0-1",
			Arch:     "any",
			Filename: "bar-2.0-1-any.pkg.tar.zst",
			URL:      "packages/bar.pkg.tar.zst",
			SHA256:   testSHA,
			Size:     20,
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("AdaptManifest() = %+v, want %+v", got, want)
	}
	if got := AdaptManifest(nil); got != nil {
		t.Fatalf("AdaptManifest(nil) = %#v, want nil", got)
	}

	loader := LoaderFunc(func(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
		return &LoadedSource{Packages: AdaptManifest(m)}, nil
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
		if c.Description != nil {
			t.Fatalf("candidate %q description = %v, want nil", c.Name, *c.Description)
		}
	}
	if cands[0].Name != "bar" || cands[0].Arch != "any" || cands[1].Name != "foo" || cands[1].Arch != "x86_64" {
		t.Fatalf("unexpected adapted candidates: %+v", cands)
	}
}

func TestMetadataFailClosedHelpers(t *testing.T) {
	t.Parallel()

	loader := loaderFor(map[string][]Package{
		"example": {testPackage("foo", "1.0-1", "x86_64")},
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
	if err := EnsureResolutionMetadata(complete, MetadataRequirement("bogus")); err == nil {
		t.Fatal("EnsureResolutionMetadata(unknown requirement) error = nil, want error")
	}
}

func TestFreshnessComputationAndSourceOrder(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	fetchedFresh := now.Add(-10 * time.Second)
	fetchedStale := now.Add(-48 * time.Hour)
	fetchedFuture := now.Add(10 * time.Second)
	fetchedDefaultFresh := now.Add(-86399 * time.Second)
	fetchedDefaultBoundary := now.Add(-86400 * time.Second)
	fetchedDefaultStale := now.Add(-86401 * time.Second)

	type result struct {
		loaded *LoadedSource
		err    error
	}
	results := map[string]result{
		"fresh": {
			loaded: &LoadedSource{
				Packages:  []Package{testPackage("fresh", "1", "any")},
				Revision:  42,
				FetchedAt: &fetchedFresh,
			},
		},
		"stale": {
			loaded: &LoadedSource{
				Packages:  []Package{testPackage("stale", "1", "any")},
				Revision:  "rev-7",
				FetchedAt: &fetchedStale,
			},
		},
		"future": {
			loaded: &LoadedSource{
				Packages:  []Package{testPackage("future", "1", "any")},
				FetchedAt: &fetchedFuture,
			},
		},
		"forcedstale": {
			loaded: &LoadedSource{
				Packages:    []Package{testPackage("forced", "1", "any")},
				FetchedAt:   &fetchedFresh,
				StaleReason: "OFFLINE_CACHE",
			},
		},
		"offlinecache": {
			loaded: &LoadedSource{
				Packages:  []Package{testPackage("cached", "1", "any")},
				Revision:  "cached-r",
				FetchedAt: &fetchedFresh,
				Offline:   true,
			},
		},
		"defaultfresh": {
			loaded: &LoadedSource{
				Packages:  []Package{testPackage("defaultfresh", "1", "any")},
				FetchedAt: &fetchedDefaultFresh,
			},
		},
		"defaultboundary": {
			loaded: &LoadedSource{
				Packages:  []Package{testPackage("defaultboundary", "1", "any")},
				FetchedAt: &fetchedDefaultBoundary,
			},
		},
		"defaultstale": {
			loaded: &LoadedSource{
				Packages:  []Package{testPackage("defaultstale", "1", "any")},
				FetchedAt: &fetchedDefaultStale,
			},
		},
		"failed": {err: &SourceError{CodeName: "source.unavailable", Err: errors.New("raw-failure-secret")}},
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
		{ID: "defaultfresh", Location: "https://example.invalid/df", Enabled: true},
		{ID: "defaultboundary", Location: "https://example.invalid/db", Enabled: true},
		{ID: "defaultstale", Location: "https://example.invalid/ds", Enabled: true},
		{ID: "failed", Location: "https://example.invalid/failed", Enabled: true},
		{ID: "disabled", Location: "https://example.invalid/disabled", Enabled: false},
	}
	cat, err := NewCatalog(context.Background(), sources, loader, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}
	wantCalls := []string{"fresh", "stale", "future", "forcedstale", "offlinecache", "defaultfresh", "defaultboundary", "defaultstale", "failed"}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("loader calls = %v, want %v (disabled skipped)", calls, wantCalls)
	}

	f := cat.Freshness()
	if len(f) != len(wantCalls) {
		t.Fatalf("len(Freshness()) = %d, want %d", len(f), len(wantCalls))
	}
	for i, item := range f {
		if item.Source.ID != wantCalls[i] {
			t.Fatalf("freshness[%d] source = %q, want %q", i, item.Source.ID, wantCalls[i])
		}
	}
	byID := make(map[string]DataFreshness, len(f))
	for _, item := range f {
		byID[item.Source.ID] = item
	}
	if fres := byID["fresh"]; fres.Offline || fres.Stale || fres.Revision != int64(42) || fres.AgeSeconds == nil || *fres.AgeSeconds != 10 || fres.FetchedAt == nil || *fres.FetchedAt != "2026-12-20T11:59:50Z" {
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
	if fres := byID["offlinecache"]; !fres.Offline || !fres.Stale || fres.Revision != "cached-r" || fres.AgeSeconds == nil || *fres.AgeSeconds != 10 || fres.FetchedAt == nil {
		t.Fatalf("offline cache freshness = %+v, want offline and stale with cached labels", fres)
	}
	if fres := byID["defaultfresh"]; fres.Stale || fres.AgeSeconds == nil || *fres.AgeSeconds != 86399 {
		t.Fatalf("default fresh freshness = %+v", fres)
	}
	if fres := byID["defaultboundary"]; fres.Stale || fres.AgeSeconds == nil || *fres.AgeSeconds != 86400 {
		t.Fatalf("default boundary freshness = %+v", fres)
	}
	if fres := byID["defaultstale"]; !fres.Stale || fres.AgeSeconds == nil || *fres.AgeSeconds != 86401 {
		t.Fatalf("default stale freshness = %+v", fres)
	}
	if fres := byID["failed"]; !fres.Stale || fres.FetchedAt != nil || fres.AgeSeconds != nil || fres.Revision != nil || fres.Offline {
		t.Fatalf("failed freshness = %+v, want stale with nil fetched_at/revision/age", fres)
	}

	// Failure diagnostic keeps source order, structured code, fixed message,
	// and never exposes raw loader error text.
	diags := cat.Diagnostics()
	if len(diags) != 1 || diags[0].Subject != "source:failed" {
		t.Fatalf("diagnostics = %+v, want source:failed", diags)
	}
	diag := diags[0]
	if diag.Code != "source.unavailable" || diag.Severity != "error" || diag.Stage != "resolve" {
		t.Fatalf("unexpected failure diagnostic: %+v", diag)
	}
	if diag.Message != `external source "failed" could not be loaded` {
		t.Fatalf("diagnostic message = %q, want fixed bounded message", diag.Message)
	}
	if len(diag.Details) != 1 {
		t.Fatalf("diagnostic details = %+v, want only source ref", diag.Details)
	}
	if ref, ok := diag.Details["source"].(SourceRef); !ok || ref != (SourceRef{Kind: SourceKindExternal, ID: "failed"}) {
		t.Fatalf("diagnostic details source = %#v", diag.Details["source"])
	}
	encoded, err := json.Marshal(diags)
	if err != nil {
		t.Fatalf("marshal diagnostics: %v", err)
	}
	if strings.Contains(string(encoded), "raw-failure-secret") {
		t.Fatalf("diagnostics leaked raw loader error: %s", encoded)
	}
	if len(cat.Candidates()) != 8 {
		t.Fatalf("len(Candidates()) = %d, want 8", len(cat.Candidates()))
	}
}

func TestOfflineCatalogForcesOfflineAndStale(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	fetched := now.Add(-5 * time.Second)
	gotOfflineFlag := false
	loader := LoaderFunc(func(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
		gotOfflineFlag = req.Offline
		return &LoadedSource{
			Packages:  []Package{testPackage("cached", "1", "any")},
			Revision:  5,
			FetchedAt: &fetched,
		}, nil
	})
	cat, err := NewCatalog(context.Background(), []Source{enabledSource("example")}, loader, Options{
		Offline: true,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}
	if !gotOfflineFlag {
		t.Fatal("loader request.Offline = false, want true")
	}
	if got := len(cat.Candidates()); got != 1 {
		t.Fatalf("len(Candidates()) = %d, want 1 cached candidate", got)
	}
	fresh := cat.Freshness()
	if len(fresh) != 1 {
		t.Fatalf("freshness = %+v, want one record", fresh)
	}
	f := fresh[0]
	if !f.Offline || !f.Stale {
		t.Fatalf("offline freshness = %+v, want offline=true stale=true", f)
	}
	if f.Revision != int64(5) || f.FetchedAt == nil || *f.FetchedAt != "2026-12-20T11:59:55Z" || f.AgeSeconds == nil || *f.AgeSeconds != 5 {
		t.Fatalf("offline freshness labels = %+v, want cached metadata labels retained", f)
	}

	// Offline plain loader errors use the canonical offline code without raw text.
	offlineErrLoader := LoaderFunc(func(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
		return nil, errors.New("offline-raw-secret")
	})
	cat, err = NewCatalog(context.Background(), []Source{enabledSource("example")}, offlineErrLoader, Options{
		Offline: true,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewCatalog(offline error) error = %v", err)
	}
	diags := cat.Diagnostics()
	if len(diags) != 1 || diags[0].Code != "offline.metadata_unavailable" {
		t.Fatalf("offline diagnostics = %+v, want offline.metadata_unavailable", diags)
	}
	encoded, err := json.Marshal(diags)
	if err != nil {
		t.Fatalf("marshal diagnostics: %v", err)
	}
	if strings.Contains(string(encoded), "offline-raw-secret") {
		t.Fatalf("offline diagnostics leaked raw error: %s", encoded)
	}
	f = cat.Freshness()[0]
	if !f.Offline || !f.Stale || f.FetchedAt != nil || f.Revision != nil || f.AgeSeconds != nil {
		t.Fatalf("offline failed freshness = %+v, want offline stale with nil labels", f)
	}
}

func TestDiagnosticsHideRawErrorsAndPreserveCodes(t *testing.T) {
	t.Parallel()

	const rawSecret = "raw-secret https://user:password@internal.invalid/path"

	t.Run("default code and fixed message", func(t *testing.T) {
		loader := LoaderFunc(func(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
			return nil, errors.New(rawSecret)
		})
		cat, err := NewCatalog(context.Background(), []Source{enabledSource("example")}, loader, Options{})
		if err != nil {
			t.Fatalf("NewCatalog() error = %v", err)
		}
		diags := cat.Diagnostics()
		if len(diags) != 1 || diags[0].Code != "source.unavailable" {
			t.Fatalf("diagnostics = %+v, want source.unavailable", diags)
		}
		checkSanitizedDiagnostic(t, diags[0], rawSecret)
	})

	t.Run("coder code preserved", func(t *testing.T) {
		loader := LoaderFunc(func(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
			return nil, &SourceError{
				Source:   SourceRef{Kind: SourceKindExternal, ID: req.Source.ID},
				CodeName: "verify.signature_invalid",
				Err:      errors.New(rawSecret),
			}
		})
		cat, err := NewCatalog(context.Background(), []Source{enabledSource("example")}, loader, Options{})
		if err != nil {
			t.Fatalf("NewCatalog() error = %v", err)
		}
		diags := cat.Diagnostics()
		if len(diags) != 1 || diags[0].Code != "verify.signature_invalid" {
			t.Fatalf("diagnostics = %+v, want verify.signature_invalid", diags)
		}
		checkSanitizedDiagnostic(t, diags[0], rawSecret)
	})

	t.Run("invalid metadata sanitized with canonical code", func(t *testing.T) {
		const rawFilename = "raw-secret-dup.pkg.tar.zst"
		fetched := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
		loader := LoaderFunc(func(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
			return &LoadedSource{
				Packages: []Package{
					{Name: "one", Version: "1", Arch: "x86_64", Filename: rawFilename},
					{Name: "two", Version: "1", Arch: "x86_64", Filename: rawFilename},
				},
				Revision:  3,
				FetchedAt: &fetched,
			}, nil
		})
		cat, err := NewCatalog(context.Background(), []Source{enabledSource("example")}, loader, Options{})
		if err != nil {
			t.Fatalf("NewCatalog() error = %v", err)
		}
		if got := len(cat.Candidates()); got != 0 {
			t.Fatalf("len(Candidates()) = %d, want 0", got)
		}
		diags := cat.Diagnostics()
		if len(diags) != 1 || diags[0].Code != "planner.metadata.invalid" {
			t.Fatalf("diagnostics = %+v, want planner.metadata.invalid", diags)
		}
		if diags[0].Message != `external source "example" metadata is invalid and contributes no candidates` {
			t.Fatalf("diagnostic message = %q, want fixed message", diags[0].Message)
		}
		checkSanitizedDiagnostic(t, diags[0], rawFilename)
		fresh := cat.Freshness()
		if len(fresh) != 1 || !fresh[0].Stale || fresh[0].FetchedAt != nil || fresh[0].Revision != nil || fresh[0].AgeSeconds != nil {
			t.Fatalf("invalid metadata freshness = %+v, want stale with nil fetched_at/revision", fresh)
		}
	})
}

func checkSanitizedDiagnostic(t *testing.T, d Diagnostic, forbidden string) {
	t.Helper()
	if d.Severity != "error" || d.Stage != "resolve" {
		t.Fatalf("unexpected diagnostic severity/stage: %+v", d)
	}
	if len(d.Details) != 1 {
		t.Fatalf("diagnostic details = %+v, want only source ref", d.Details)
	}
	if _, ok := d.Details["error"]; ok {
		t.Fatalf("diagnostic details include raw error key: %+v", d.Details)
	}
	if ref, ok := d.Details["source"].(SourceRef); !ok || ref.Kind != SourceKindExternal {
		t.Fatalf("diagnostic source detail = %#v", d.Details["source"])
	}
	encoded, err := json.Marshal(d)
	if err != nil {
		t.Fatalf("marshal diagnostic: %v", err)
	}
	if strings.Contains(string(encoded), forbidden) {
		t.Fatalf("diagnostic leaked raw text %q: %s", forbidden, encoded)
	}
}

func TestNilLoadedSourceAndRevisionValidation(t *testing.T) {
	t.Parallel()

	loader := LoaderFunc(func(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
		switch req.Source.ID {
		case "nil":
			return nil, nil
		case "badrev":
			return &LoadedSource{Revision: 1.5, Packages: []Package{testPackage("x", "1", "any")}}, nil
		case "empty":
			return &LoadedSource{}, nil
		default:
			return &LoadedSource{Packages: []Package{testPackage("ok", "1", "any")}}, nil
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
		if len(d.Details) != 1 {
			t.Fatalf("diagnostic details = %+v, want only source ref", d.Details)
		}
	}
	freshness := cat.Freshness()
	if len(freshness) != 4 {
		t.Fatalf("len(Freshness()) = %d, want 4", len(freshness))
	}
	for _, id := range []string{"nil", "badrev", "empty"} {
		for _, f := range freshness {
			if f.Source.ID == id && (!f.Stale || f.FetchedAt != nil || f.Revision != nil || f.AgeSeconds != nil) {
				t.Fatalf("invalid source %q freshness = %+v, want stale with nil labels", id, f)
			}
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
				testPackage("foo", "1.0-1", "x86_64"),
				testPackage("nodesc", "1.0-1", "any"),
			},
			Revision:  7,
			FetchedAt: &fetched,
		}, nil
	})
	cat, err := NewCatalog(context.Background(), []Source{enabledSource("example")}, loader, Options{Now: func() time.Time { return fixedNow }})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}

	// Candidate JSON keeps a nullable description field that is always null.
	candJSON, err := json.Marshal(cat.Candidates()[0])
	if err != nil {
		t.Fatalf("marshal candidate: %v", err)
	}
	var candDoc map[string]any
	if err := json.Unmarshal(candJSON, &candDoc); err != nil {
		t.Fatalf("unmarshal candidate: %v", err)
	}
	if v, ok := candDoc["description"]; !ok || v != nil {
		t.Fatalf("candidate description = %v (present=%v), want present null", v, ok)
	}
	if candDoc["metadata_status"] != "identity_only" {
		t.Fatalf("candidate metadata_status = %v", candDoc["metadata_status"])
	}

	searchRes, err := cat.Search([]string{"foo"})
	if err != nil {
		t.Fatalf("Search() error = %v", err)
	}
	searchJSON, err := json.Marshal(searchRes)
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
	if item["description"] != nil {
		t.Fatalf("search description = %v, want null for manifest v1", item["description"])
	}
	if item["name"] != "foo" || item["version"] != "1.0-1" || item["arch"] != "x86_64" {
		t.Fatalf("unexpected search item identity: %v", item)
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
	if _, ok := first["description"]; !ok || first["description"] != nil {
		t.Fatalf("first info description = %v, want present null", first["description"])
	}
	if _, ok := second["description"]; !ok || second["description"] != nil {
		t.Fatalf("second info description = %v, want present null", second["description"])
	}
	if first["name"] != "foo" || first["installed"] != true || first["installed_version"] != "0.9-1" {
		t.Fatalf("unexpected installed JSON: %v", first)
	}
	if second["name"] != "nodesc" || second["installed"] != false || second["installed_version"] != nil {
		t.Fatalf("unexpected uninstalled JSON: %v", second)
	}
}

func TestCatalogCopiesAreDefensive(t *testing.T) {
	t.Parallel()

	fetched := time.Date(2026, 12, 20, 11, 59, 55, 0, time.UTC)
	loader := LoaderFunc(func(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
		if req.Source.ID == "fail" {
			return nil, errors.New("failure")
		}
		return &LoadedSource{
			Packages:  []Package{testPackage("foo", "1", "any")},
			FetchedAt: &fetched,
		}, nil
	})
	cat, err := NewCatalog(context.Background(), []Source{enabledSource("example"), enabledSource("fail")}, loader, Options{})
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
	if len(fresh) != 2 {
		t.Fatalf("freshness len = %d", len(fresh))
	}
	fresh[0].Offline = true
	*fresh[0].FetchedAt = "mutated"
	if cat.Freshness()[0].Offline {
		t.Fatal("Freshness leaked internal state")
	}
	if got := *cat.Freshness()[0].FetchedAt; got != "2026-12-20T11:59:55Z" {
		t.Fatalf("Freshness fetched_at leaked pointer state: %q", got)
	}
	diags := cat.Diagnostics()
	if len(diags) != 1 {
		t.Fatalf("diagnostics = %+v, want 1", diags)
	}
	diags[0].Details["source"] = "mutated"
	if _, ok := cat.Diagnostics()[0].Details["source"].(SourceRef); !ok {
		t.Fatalf("Diagnostics leaked details map state: %+v", cat.Diagnostics()[0].Details)
	}
}
