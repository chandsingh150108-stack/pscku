package manifestcatalog_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"pscku/internal/external"
	"pscku/internal/manifestcatalog"
)

const v02ContractSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func v02ContractLimits() external.Limits {
	return external.Limits{
		ManifestBytes:   1 << 20,
		SignatureBytes:  1 << 16,
		MaxPackages:     1024,
		MaxPackageBytes: 1 << 30,
	}
}

func v02ContractSource(id string) manifestcatalog.Source {
	return manifestcatalog.Source{
		ID:       id,
		Location: "https://example.invalid/" + id + "/manifest.json",
		Enabled:  true,
	}
}

func v02ContractPkg(name, version, arch string) manifestcatalog.Package {
	filename := name + "-" + version + "-" + arch + ".pkg.tar.zst"
	return manifestcatalog.Package{
		Name:     name,
		Version:  version,
		Arch:     arch,
		Filename: filename,
		URL:      "packages/" + filename,
		SHA256:   v02ContractSHA,
		Size:     2048,
	}
}

func v02ContractPackageMap(p manifestcatalog.Package) map[string]any {
	return map[string]any{
		"name":     p.Name,
		"version":  p.Version,
		"arch":     p.Arch,
		"filename": p.Filename,
		"url":      p.URL,
		"sha256":   p.SHA256,
		"size":     p.Size,
	}
}

func v02ContractPackageMapFor(name, version, arch string) map[string]any {
	return v02ContractPackageMap(v02ContractPkg(name, version, arch))
}

func v02ContractManifest(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	doc := map[string]any{
		"schema":       external.SchemaV1,
		"name":         "example",
		"revision":     int64(42),
		"generated_at": "2026-12-20T00:00:00Z",
		"packages": []any{
			v02ContractPackageMapFor("example-cli", "1.2.3-1", "x86_64"),
		},
	}
	if mutate != nil {
		mutate(doc)
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return b
}

func v02ContractCandidate(sourceID string, p manifestcatalog.Package) manifestcatalog.Candidate {
	return manifestcatalog.Candidate{
		Name:           p.Name,
		Version:        p.Version,
		Arch:           p.Arch,
		Description:    nil,
		Filename:       p.Filename,
		URL:            p.URL,
		SHA256:         p.SHA256,
		Size:           p.Size,
		Source:         manifestcatalog.SourceRef{Kind: manifestcatalog.SourceKindExternal, ID: sourceID},
		MetadataStatus: manifestcatalog.MetadataStatusIdentityOnly,
	}
}

func v02ContractErrorCode(err error) string {
	var coder interface{ Code() string }
	if errors.As(err, &coder) {
		return coder.Code()
	}
	return ""
}

func v02ContractAssertNullDescriptionField(t *testing.T, label string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %s: %v", label, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("unmarshal %s: %v", label, err)
	}
	val, ok := doc["description"]
	if !ok || val != nil {
		t.Fatalf("%s description = %v (present=%v), want present null", label, val, ok)
	}
}

func v02ContractAssertOnlySourceDetails(t *testing.T, d manifestcatalog.Diagnostic, wantID string) {
	t.Helper()
	if d.Subject != "source:"+wantID {
		t.Fatalf("diagnostic subject = %q, want %q", d.Subject, "source:"+wantID)
	}
	if len(d.Details) != 1 {
		t.Fatalf("diagnostic details = %+v, want only source ref", d.Details)
	}
	ref, ok := d.Details["source"].(manifestcatalog.SourceRef)
	want := manifestcatalog.SourceRef{Kind: manifestcatalog.SourceKindExternal, ID: wantID}
	if !ok || ref != want {
		t.Fatalf("diagnostic source detail = %#v, want %#v", d.Details["source"], want)
	}
}

type v02ContractFreshnessWant struct {
	id         string
	offline    bool
	stale      bool
	fetchedAt  *string
	revision   any
	ageSeconds *int64
}

func v02ContractStringPtr(s string) *string {
	return &s
}

func v02ContractInt64Ptr(i int64) *int64 {
	return &i
}

func v02ContractAssertFreshness(t *testing.T, got manifestcatalog.DataFreshness, want v02ContractFreshnessWant) {
	t.Helper()
	wantSource := manifestcatalog.SourceRef{Kind: manifestcatalog.SourceKindExternal, ID: want.id}
	if got.Source != wantSource {
		t.Fatalf("freshness source = %+v, want %+v", got.Source, wantSource)
	}
	if got.Offline != want.offline || got.Stale != want.stale {
		t.Fatalf("freshness %q offline/stale = %v/%v, want %v/%v", want.id, got.Offline, got.Stale, want.offline, want.stale)
	}
	if !reflect.DeepEqual(got.Revision, want.revision) {
		t.Fatalf("freshness %q revision = %#v (%T), want %#v (%T)", want.id, got.Revision, got.Revision, want.revision, want.revision)
	}
	if want.fetchedAt == nil {
		if got.FetchedAt != nil {
			t.Fatalf("freshness %q fetched_at = %q, want nil", want.id, *got.FetchedAt)
		}
	} else if got.FetchedAt == nil || *got.FetchedAt != *want.fetchedAt {
		t.Fatalf("freshness %q fetched_at = %v, want %q", want.id, got.FetchedAt, *want.fetchedAt)
	}
	if want.ageSeconds == nil {
		if got.AgeSeconds != nil {
			t.Fatalf("freshness %q age_seconds = %d, want nil", want.id, *got.AgeSeconds)
		}
	} else if got.AgeSeconds == nil || *got.AgeSeconds != *want.ageSeconds {
		t.Fatalf("freshness %q age_seconds = %v, want %d", want.id, got.AgeSeconds, *want.ageSeconds)
	}
}

func v02ContractTrackingLoader(
	data map[string]manifestcatalog.LoadedSource,
	calls *[]string,
	offlineRequests *[]bool,
) manifestcatalog.Loader {
	return manifestcatalog.LoaderFunc(func(ctx context.Context, req manifestcatalog.LoadRequest) (*manifestcatalog.LoadedSource, error) {
		*calls = append(*calls, req.Source.ID)
		*offlineRequests = append(*offlineRequests, req.Offline)
		loaded := data[req.Source.ID]
		return &loaded, nil
	})
}

func TestV02ContractManifestMultiSourceOrderingIdentityAndNullDescriptions(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	fetched := now.Add(-3 * time.Second)
	limits := v02ContractLimits()

	docs := map[string][]byte{
		"zeta": v02ContractManifest(t, func(doc map[string]any) {
			doc["revision"] = int64(11)
			doc["packages"] = []any{
				v02ContractPackageMap(v02ContractPkg("tool", "2.0-1", "any")),
				v02ContractPackageMap(v02ContractPkg("tool", "1.0-1", "x86_64")),
				v02ContractPackageMap(v02ContractPkg("a.c", "1.0-1", "x86_64")),
			}
		}),
		"beta": v02ContractManifest(t, func(doc map[string]any) {
			doc["revision"] = int64(12)
			doc["packages"] = []any{
				v02ContractPackageMap(v02ContractPkg("tool", "2.0-1", "any")),
				v02ContractPackageMap(v02ContractPkg("beta", "1.0-1", "x86_64")),
			}
		}),
		"alpha": v02ContractManifest(t, func(doc map[string]any) {
			doc["revision"] = int64(13)
			doc["packages"] = []any{
				v02ContractPackageMap(v02ContractPkg("aaa", "1.0-1", "x86_64")),
			}
		}),
	}

	var calls []string
	loader := manifestcatalog.LoaderFunc(func(ctx context.Context, req manifestcatalog.LoadRequest) (*manifestcatalog.LoadedSource, error) {
		calls = append(calls, req.Source.ID)
		m, err := external.Parse(docs[req.Source.ID], limits)
		if err != nil {
			return nil, err
		}
		return &manifestcatalog.LoadedSource{
			Packages:  manifestcatalog.AdaptManifest(m),
			Revision:  m.Revision,
			FetchedAt: &fetched,
		}, nil
	})
	sources := []manifestcatalog.Source{
		v02ContractSource("zeta"),
		v02ContractSource("beta"),
		v02ContractSource("alpha"),
	}
	cat, err := manifestcatalog.NewCatalog(context.Background(), sources, loader, manifestcatalog.Options{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}
	if want := []string{"zeta", "beta", "alpha"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("loader calls = %v, want %v", calls, want)
	}

	wantCandidates := []manifestcatalog.Candidate{
		v02ContractCandidate("zeta", v02ContractPkg("a.c", "1.0-1", "x86_64")),
		v02ContractCandidate("zeta", v02ContractPkg("tool", "2.0-1", "any")),
		v02ContractCandidate("zeta", v02ContractPkg("tool", "1.0-1", "x86_64")),
		v02ContractCandidate("beta", v02ContractPkg("beta", "1.0-1", "x86_64")),
		v02ContractCandidate("beta", v02ContractPkg("tool", "2.0-1", "any")),
		v02ContractCandidate("alpha", v02ContractPkg("aaa", "1.0-1", "x86_64")),
	}
	gotCandidates := cat.Candidates()
	if !reflect.DeepEqual(gotCandidates, wantCandidates) {
		t.Fatalf("Candidates() = %+v, want %+v", gotCandidates, wantCandidates)
	}
	for _, c := range gotCandidates {
		v02ContractAssertNullDescriptionField(t, "candidate "+c.Source.ID+":"+c.Name, c)
	}

	freshness := cat.Freshness()
	if len(freshness) != 3 {
		t.Fatalf("len(Freshness()) = %d, want 3", len(freshness))
	}
	fetchedText := "2026-12-21T08:59:57Z"
	for i, rev := range []int64{11, 12, 13} {
		v02ContractAssertFreshness(t, freshness[i], v02ContractFreshnessWant{
			id:         []string{"zeta", "beta", "alpha"}[i],
			offline:    false,
			stale:      false,
			fetchedAt:  v02ContractStringPtr(fetchedText),
			revision:   rev,
			ageSeconds: v02ContractInt64Ptr(3),
		})
	}

	searchRes, err := cat.Search([]string{"tool"})
	if err != nil {
		t.Fatalf("Search(tool) error = %v", err)
	}
	wantSearch := []manifestcatalog.SearchItem{
		{Name: "tool", Version: "2.0-1", Arch: "any", Description: nil, Source: manifestcatalog.SourceRef{Kind: manifestcatalog.SourceKindExternal, ID: "zeta"}},
		{Name: "tool", Version: "1.0-1", Arch: "x86_64", Description: nil, Source: manifestcatalog.SourceRef{Kind: manifestcatalog.SourceKindExternal, ID: "zeta"}},
		{Name: "tool", Version: "2.0-1", Arch: "any", Description: nil, Source: manifestcatalog.SourceRef{Kind: manifestcatalog.SourceKindExternal, ID: "beta"}},
	}
	if !reflect.DeepEqual(searchRes.Items, wantSearch) {
		t.Fatalf("Search(tool) items = %+v, want %+v", searchRes.Items, wantSearch)
	}
	for _, item := range searchRes.Items {
		v02ContractAssertNullDescriptionField(t, "search item "+item.Source.ID+":"+item.Name, item)
	}
	if len(searchRes.Freshness) != 3 {
		t.Fatalf("search freshness = %+v, want 3 records", searchRes.Freshness)
	}

	infoRes, err := cat.Info([]string{"tool", "beta"}, map[string]string{"tool": "0.1-1"})
	if err != nil {
		t.Fatalf("Info(tool,beta) error = %v", err)
	}
	installedVersion := "0.1-1"
	wantInfo := []manifestcatalog.InfoItem{
		{Name: "tool", Version: "2.0-1", Arch: "any", Description: nil, Source: manifestcatalog.SourceRef{Kind: manifestcatalog.SourceKindExternal, ID: "zeta"}, Installed: true, InstalledVersion: &installedVersion},
		{Name: "tool", Version: "1.0-1", Arch: "x86_64", Description: nil, Source: manifestcatalog.SourceRef{Kind: manifestcatalog.SourceKindExternal, ID: "zeta"}, Installed: true, InstalledVersion: &installedVersion},
		{Name: "beta", Version: "1.0-1", Arch: "x86_64", Description: nil, Source: manifestcatalog.SourceRef{Kind: manifestcatalog.SourceKindExternal, ID: "beta"}, Installed: false, InstalledVersion: nil},
		{Name: "tool", Version: "2.0-1", Arch: "any", Description: nil, Source: manifestcatalog.SourceRef{Kind: manifestcatalog.SourceKindExternal, ID: "beta"}, Installed: true, InstalledVersion: &installedVersion},
	}
	if !reflect.DeepEqual(infoRes.Items, wantInfo) {
		t.Fatalf("Info(tool,beta) items = %+v, want %+v", infoRes.Items, wantInfo)
	}
	for _, item := range infoRes.Items {
		v02ContractAssertNullDescriptionField(t, "info item "+item.Source.ID+":"+item.Name, item)
	}
}

func TestV02ContractEmptyOrAllDisabledSourcesSkipLoader(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		sources []manifestcatalog.Source
	}{
		{name: "nil source slice", sources: nil},
		{name: "empty source slice", sources: []manifestcatalog.Source{}},
		{name: "all sources disabled", sources: []manifestcatalog.Source{
			{ID: "one", Location: "https://example.invalid/one/manifest.json", Enabled: false},
			{ID: "two", Location: "https://example.invalid/two/manifest.json", Enabled: false},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			loader := manifestcatalog.LoaderFunc(func(ctx context.Context, req manifestcatalog.LoadRequest) (*manifestcatalog.LoadedSource, error) {
				calls++
				return nil, errors.New("loader must not be called for empty/disabled registry")
			})
			cat, err := manifestcatalog.NewCatalog(context.Background(), tc.sources, loader, manifestcatalog.Options{})
			if err != nil {
				t.Fatalf("NewCatalog() error = %v", err)
			}
			if calls != 0 {
				t.Fatalf("loader called %d times, want 0", calls)
			}
			if cands := cat.Candidates(); cands == nil || len(cands) != 0 {
				t.Fatalf("Candidates() = %#v, want non-nil empty slice", cands)
			}
			if fresh := cat.Freshness(); fresh == nil || len(fresh) != 0 {
				t.Fatalf("Freshness() = %#v, want non-nil empty slice", fresh)
			}
			if diags := cat.Diagnostics(); diags == nil || len(diags) != 0 {
				t.Fatalf("Diagnostics() = %#v, want non-nil empty slice", diags)
			}
			if matches := cat.Lookup("anything"); len(matches) != 0 {
				t.Fatalf("Lookup(anything) = %+v, want none", matches)
			}
			res, err := cat.Search([]string{"anything"})
			if err != nil {
				t.Fatalf("Search(anything) error = %v", err)
			}
			if res.Items == nil || len(res.Items) != 0 {
				t.Fatalf("Search items = %#v, want non-nil empty slice", res.Items)
			}
			if res.Freshness == nil || len(res.Freshness) != 0 {
				t.Fatalf("Search freshness = %#v, want non-nil empty slice", res.Freshness)
			}
			infoRes, err := cat.Info([]string{"anything"}, nil)
			if infoRes != nil {
				t.Fatalf("Info(anything) result = %+v, want nil", infoRes)
			}
			var nf *manifestcatalog.NotFoundError
			if !errors.As(err, &nf) || nf.Code() != "package.not_found" {
				t.Fatalf("Info(anything) error = %v, want package.not_found", err)
			}
		})
	}
}

func TestV02ContractInvalidAndDuplicateSourcesFailClosedBeforeLoad(t *testing.T) {
	t.Parallel()

	valid := v02ContractSource("valid")
	cases := []struct {
		name       string
		sources    []manifestcatalog.Source
		wantSource string
		wantIndex  int
		wantReason string
	}{
		{
			name:       "duplicate ids after valid first source",
			sources:    []manifestcatalog.Source{v02ContractSource("dup"), v02ContractSource("dup")},
			wantSource: "dup",
			wantIndex:  1,
			wantReason: "duplicate",
		},
		{
			name:       "invalid second source id",
			sources:    []manifestcatalog.Source{valid, {ID: "Bad", Location: "https://example.invalid/bad/manifest.json", Enabled: true}},
			wantSource: "Bad",
			wantIndex:  1,
			wantReason: "id must match",
		},
		{
			name:       "reserved id rejected",
			sources:    []manifestcatalog.Source{{ID: "local", Location: "https://example.invalid/local/manifest.json", Enabled: true}},
			wantSource: "local",
			wantIndex:  0,
			wantReason: "reserved",
		},
		{
			name:       "control character in second source location",
			sources:    []manifestcatalog.Source{valid, {ID: "ctrl", Location: "https://example.invalid/\x7f", Enabled: true}},
			wantSource: "ctrl",
			wantIndex:  1,
			wantReason: "control",
		},
		{
			name:       "negative staleness seconds on second source",
			sources:    []manifestcatalog.Source{valid, {ID: "neg", Location: "https://example.invalid/neg/manifest.json", Enabled: true, StalenessSeconds: -1}},
			wantSource: "neg",
			wantIndex:  1,
			wantReason: "negative",
		},
		{
			name:       "invalid disabled source still rejected",
			sources:    []manifestcatalog.Source{{ID: "Bad", Location: "https://example.invalid/bad/manifest.json", Enabled: false}},
			wantSource: "Bad",
			wantIndex:  0,
			wantReason: "id must match",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			loader := manifestcatalog.LoaderFunc(func(ctx context.Context, req manifestcatalog.LoadRequest) (*manifestcatalog.LoadedSource, error) {
				calls++
				return &manifestcatalog.LoadedSource{Packages: []manifestcatalog.Package{}}, nil
			})
			cat, err := manifestcatalog.NewCatalog(context.Background(), tc.sources, loader, manifestcatalog.Options{})
			if cat != nil {
				t.Fatalf("NewCatalog() catalog = %+v, want nil on invalid source", cat)
			}
			var ise *manifestcatalog.InvalidSourceError
			if !errors.As(err, &ise) {
				t.Fatalf("NewCatalog() error = %v, want *InvalidSourceError", err)
			}
			if ise.Code() != "planner.source.invalid" {
				t.Fatalf("InvalidSourceError.Code() = %q, want planner.source.invalid", ise.Code())
			}
			if ise.Source != tc.wantSource || ise.Index != tc.wantIndex {
				t.Fatalf("InvalidSourceError source/index = %q/%d, want %q/%d", ise.Source, ise.Index, tc.wantSource, tc.wantIndex)
			}
			if !strings.Contains(ise.Reason, tc.wantReason) {
				t.Fatalf("InvalidSourceError.Reason = %q, want substring %q", ise.Reason, tc.wantReason)
			}
			if calls != 0 {
				t.Fatalf("loader called %d times, want 0 before configuration validation fails", calls)
			}
		})
	}

	// Boundary: 32-character source ids are valid, 33-character ids are rejected.
	maxID := "a" + strings.Repeat("b", 31)
	calls := 0
	loader := manifestcatalog.LoaderFunc(func(ctx context.Context, req manifestcatalog.LoadRequest) (*manifestcatalog.LoadedSource, error) {
		calls++
		return &manifestcatalog.LoadedSource{Packages: []manifestcatalog.Package{}}, nil
	})
	cat, err := manifestcatalog.NewCatalog(context.Background(), []manifestcatalog.Source{v02ContractSource(maxID)}, loader, manifestcatalog.Options{})
	if err != nil {
		t.Fatalf("NewCatalog(32-char id) error = %v", err)
	}
	if calls != 1 || len(cat.Freshness()) != 1 || cat.Freshness()[0].Source.ID != maxID {
		t.Fatalf("32-char id catalog calls/freshness = %d/%+v", calls, cat.Freshness())
	}

	tooLongID := strings.Repeat("a", 33)
	cat, err = manifestcatalog.NewCatalog(context.Background(), []manifestcatalog.Source{v02ContractSource(tooLongID)}, loader, manifestcatalog.Options{})
	if cat != nil || v02ContractErrorCode(err) != "planner.source.invalid" {
		t.Fatalf("NewCatalog(33-char id) = %+v, %v; want nil catalog and planner.source.invalid", cat, err)
	}
	if calls != 1 {
		t.Fatalf("loader calls after 33-char id rejection = %d, want still 1", calls)
	}
}

func TestV02ContractFreshnessOnlineOfflineTransitionsAndBoundaries(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 12, 0, 30, 0, time.UTC)
	freshFetchedLocal := time.Date(2026, 12, 20, 14, 0, 0, 0, time.FixedZone("UTC+2", 2*3600)) // 12:00:00Z, age 30s
	staleFetched := time.Date(2026, 12, 20, 11, 59, 59, 0, time.UTC)                           // age 31s
	futureFetched := now.Add(time.Second)                                                      // age -1s

	sources := []manifestcatalog.Source{
		{ID: "onlinefresh", Location: "https://example.invalid/onlinefresh/manifest.json", Enabled: true, StalenessSeconds: 30},
		{ID: "onlinestale", Location: "https://example.invalid/onlinestale/manifest.json", Enabled: true, StalenessSeconds: 30},
		{ID: "futureclock", Location: "https://example.invalid/futureclock/manifest.json", Enabled: true, StalenessSeconds: 30},
		{ID: "loadedoffline", Location: "https://example.invalid/loadedoffline/manifest.json", Enabled: true, StalenessSeconds: 30},
		{ID: "forcedstale", Location: "https://example.invalid/forcedstale/manifest.json", Enabled: true, StalenessSeconds: 30},
	}
	data := map[string]manifestcatalog.LoadedSource{
		"onlinefresh": {
			Packages:  []manifestcatalog.Package{v02ContractPkg("fresh", "1", "any")},
			Revision:  int(7),
			FetchedAt: &freshFetchedLocal,
		},
		"onlinestale": {
			Packages:  []manifestcatalog.Package{v02ContractPkg("stale", "1", "any")},
			Revision:  "rev-8",
			FetchedAt: &staleFetched,
		},
		"futureclock": {
			Packages:  []manifestcatalog.Package{v02ContractPkg("future", "1", "any")},
			FetchedAt: &futureFetched,
		},
		"loadedoffline": {
			Packages:  []manifestcatalog.Package{v02ContractPkg("cached", "1", "any")},
			Revision:  uint64(9),
			FetchedAt: &freshFetchedLocal,
			Offline:   true,
		},
		"forcedstale": {
			Packages:  []manifestcatalog.Package{v02ContractPkg("forced", "1", "any")},
			Revision:  "forced",
			FetchedAt: &freshFetchedLocal,
			Stale:     true,
		},
	}

	var onlineCalls []string
	var onlineOfflineReqs []bool
	onlineCat, err := manifestcatalog.NewCatalog(
		context.Background(),
		sources,
		v02ContractTrackingLoader(data, &onlineCalls, &onlineOfflineReqs),
		manifestcatalog.Options{Now: func() time.Time { return now }},
	)
	if err != nil {
		t.Fatalf("NewCatalog(online) error = %v", err)
	}
	if want := []bool{false, false, false, false, false}; !reflect.DeepEqual(onlineOfflineReqs, want) {
		t.Fatalf("online loader request offline flags = %v, want %v", onlineOfflineReqs, want)
	}
	wantOnline := []v02ContractFreshnessWant{
		{id: "onlinefresh", offline: false, stale: false, fetchedAt: v02ContractStringPtr("2026-12-20T12:00:00Z"), revision: int64(7), ageSeconds: v02ContractInt64Ptr(30)},
		{id: "onlinestale", offline: false, stale: true, fetchedAt: v02ContractStringPtr("2026-12-20T11:59:59Z"), revision: "rev-8", ageSeconds: v02ContractInt64Ptr(31)},
		{id: "futureclock", offline: false, stale: true, fetchedAt: v02ContractStringPtr("2026-12-20T12:00:31Z"), revision: nil, ageSeconds: nil},
		{id: "loadedoffline", offline: true, stale: true, fetchedAt: v02ContractStringPtr("2026-12-20T12:00:00Z"), revision: int64(9), ageSeconds: v02ContractInt64Ptr(30)},
		{id: "forcedstale", offline: false, stale: true, fetchedAt: v02ContractStringPtr("2026-12-20T12:00:00Z"), revision: "forced", ageSeconds: v02ContractInt64Ptr(30)},
	}
	gotOnline := onlineCat.Freshness()
	if len(gotOnline) != len(wantOnline) {
		t.Fatalf("online freshness len = %d, want %d", len(gotOnline), len(wantOnline))
	}
	for i := range wantOnline {
		v02ContractAssertFreshness(t, gotOnline[i], wantOnline[i])
	}

	var offlineCalls []string
	var offlineReqs []bool
	offlineCat, err := manifestcatalog.NewCatalog(
		context.Background(),
		sources,
		v02ContractTrackingLoader(data, &offlineCalls, &offlineReqs),
		manifestcatalog.Options{Offline: true, Now: func() time.Time { return now }},
	)
	if err != nil {
		t.Fatalf("NewCatalog(offline) error = %v", err)
	}
	if want := []bool{true, true, true, true, true}; !reflect.DeepEqual(offlineReqs, want) {
		t.Fatalf("offline loader request offline flags = %v, want %v", offlineReqs, want)
	}
	gotOffline := offlineCat.Freshness()
	if len(gotOffline) != len(wantOnline) {
		t.Fatalf("offline freshness len = %d, want %d", len(gotOffline), len(wantOnline))
	}
	for i, want := range wantOnline {
		want.offline = true
		want.stale = true
		v02ContractAssertFreshness(t, gotOffline[i], want)
	}
}

func TestV02ContractRevisionNormalizationAndNullableRevisionJSON(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 12, 0, 30, 0, time.UTC)
	fetched := now.Add(-time.Second)

	sources := []manifestcatalog.Source{
		v02ContractSource("revint"),
		v02ContractSource("revint64"),
		v02ContractSource("revstr"),
		v02ContractSource("revmax"),
		v02ContractSource("revover"),
		v02ContractSource("revfloat"),
		v02ContractSource("revbool"),
	}
	revisions := map[string]any{
		"revint":   int(7),
		"revint64": int64(8),
		"revstr":   "42",
		"revmax":   uint64(math.MaxInt64),
		"revover":  uint64(math.MaxInt64) + 1,
		"revfloat": 1.5,
		"revbool":  true,
	}
	loader := manifestcatalog.LoaderFunc(func(ctx context.Context, req manifestcatalog.LoadRequest) (*manifestcatalog.LoadedSource, error) {
		return &manifestcatalog.LoadedSource{
			Packages:  []manifestcatalog.Package{v02ContractPkg(req.Source.ID, "1", "any")},
			Revision:  revisions[req.Source.ID],
			FetchedAt: &fetched,
		}, nil
	})
	cat, err := manifestcatalog.NewCatalog(context.Background(), sources, loader, manifestcatalog.Options{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}
	if got := len(cat.Candidates()); got != 4 {
		t.Fatalf("len(Candidates()) = %d, want 4 valid revision sources", got)
	}
	diags := cat.Diagnostics()
	if len(diags) != 3 {
		t.Fatalf("diagnostics = %+v, want 3 invalid revision diagnostics", diags)
	}
	for i, wantID := range []string{"revover", "revfloat", "revbool"} {
		if diags[i].Code != "planner.metadata.invalid" || diags[i].Severity != "error" || diags[i].Stage != "resolve" {
			t.Fatalf("diagnostic %d = %+v, want planner.metadata.invalid error at resolve", i, diags[i])
		}
		v02ContractAssertOnlySourceDetails(t, diags[i], wantID)
	}

	wantFreshness := []v02ContractFreshnessWant{
		{id: "revint", offline: false, stale: false, fetchedAt: v02ContractStringPtr("2026-12-20T12:00:29Z"), revision: int64(7), ageSeconds: v02ContractInt64Ptr(1)},
		{id: "revint64", offline: false, stale: false, fetchedAt: v02ContractStringPtr("2026-12-20T12:00:29Z"), revision: int64(8), ageSeconds: v02ContractInt64Ptr(1)},
		{id: "revstr", offline: false, stale: false, fetchedAt: v02ContractStringPtr("2026-12-20T12:00:29Z"), revision: "42", ageSeconds: v02ContractInt64Ptr(1)},
		{id: "revmax", offline: false, stale: false, fetchedAt: v02ContractStringPtr("2026-12-20T12:00:29Z"), revision: int64(math.MaxInt64), ageSeconds: v02ContractInt64Ptr(1)},
		{id: "revover", offline: false, stale: true, fetchedAt: nil, revision: nil, ageSeconds: nil},
		{id: "revfloat", offline: false, stale: true, fetchedAt: nil, revision: nil, ageSeconds: nil},
		{id: "revbool", offline: false, stale: true, fetchedAt: nil, revision: nil, ageSeconds: nil},
	}
	fresh := cat.Freshness()
	if len(fresh) != len(wantFreshness) {
		t.Fatalf("len(Freshness()) = %d, want %d", len(fresh), len(wantFreshness))
	}
	for i := range wantFreshness {
		v02ContractAssertFreshness(t, fresh[i], wantFreshness[i])
	}

	// JSON revision keeps its runtime type or nulls out for rejected metadata.
	encoded, err := json.Marshal(fresh)
	if err != nil {
		t.Fatalf("marshal freshness: %v", err)
	}
	var docs []map[string]any
	if err := json.Unmarshal(encoded, &docs); err != nil {
		t.Fatalf("unmarshal freshness: %v", err)
	}
	if docs[2]["revision"] != "42" {
		t.Fatalf("string revision JSON = %#v, want %q", docs[2]["revision"], "42")
	}
	if docs[0]["revision"] != float64(7) {
		t.Fatalf("int revision JSON = %#v, want 7", docs[0]["revision"])
	}
	if val, ok := docs[4]["revision"]; !ok || val != nil {
		t.Fatalf("invalid-source revision JSON = %#v (present=%v), want null", val, ok)
	}
}

func TestV02ContractDiagnosticsSanitizedAcrossFailureKinds(t *testing.T) {
	t.Parallel()

	const rawSecret = "raw-secret-token-9f3a https://user:pass@secret.invalid/path"
	now := time.Date(2026, 12, 20, 12, 0, 30, 0, time.UTC)
	fetched := now.Add(-time.Second)

	sources := []manifestcatalog.Source{
		{ID: "codedfail", Location: "https://user:pass@coded.invalid/manifest.json", Enabled: true},
		{ID: "plainfail", Location: "https://plain.invalid/manifest.json", Enabled: true},
		{ID: "invalidmeta", Location: "https://meta.invalid/manifest.json", Enabled: true},
		{ID: "good", Location: "https://good.invalid/manifest.json", Enabled: true},
	}
	loader := manifestcatalog.LoaderFunc(func(ctx context.Context, req manifestcatalog.LoadRequest) (*manifestcatalog.LoadedSource, error) {
		switch req.Source.ID {
		case "codedfail":
			return nil, &manifestcatalog.SourceError{
				Source:   manifestcatalog.SourceRef{Kind: manifestcatalog.SourceKindExternal, ID: req.Source.ID},
				CodeName: "verification.failed",
				Err:      errors.New(rawSecret),
			}
		case "plainfail":
			return nil, errors.New(rawSecret)
		case "invalidmeta":
			return &manifestcatalog.LoadedSource{
				Packages: []manifestcatalog.Package{
					{Name: "one", Version: "1", Arch: "x86_64", Filename: "raw-secret-dup.pkg.tar.zst", URL: "https://user:pass@secret.invalid/raw-secret.pkg.tar.zst"},
					{Name: "two", Version: "1", Arch: "x86_64", Filename: "raw-secret-dup.pkg.tar.zst", URL: "https://user:pass@secret.invalid/raw-secret.pkg.tar.zst"},
				},
				Revision:  5,
				FetchedAt: &fetched,
			}, nil
		case "good":
			return &manifestcatalog.LoadedSource{
				Packages:  []manifestcatalog.Package{v02ContractPkg("good", "1.0-1", "any")},
				Revision:  3,
				FetchedAt: &fetched,
			}, nil
		default:
			return nil, errors.New("unexpected source")
		}
	})
	cat, err := manifestcatalog.NewCatalog(context.Background(), sources, loader, manifestcatalog.Options{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewCatalog() error = %v", err)
	}
	cands := cat.Candidates()
	if len(cands) != 1 || cands[0].Name != "good" || cands[0].Source.ID != "good" {
		t.Fatalf("Candidates() = %+v, want only good candidate", cands)
	}
	diags := cat.Diagnostics()
	if len(diags) != 3 {
		t.Fatalf("diagnostics = %+v, want 3", diags)
	}
	wantDiags := []struct {
		id      string
		code    string
		message string
	}{
		{id: "codedfail", code: "verification.failed", message: `external source "codedfail" could not be loaded`},
		{id: "plainfail", code: "source.unavailable", message: `external source "plainfail" could not be loaded`},
		{id: "invalidmeta", code: "planner.metadata.invalid", message: `external source "invalidmeta" metadata is invalid and contributes no candidates`},
	}
	for i, want := range wantDiags {
		d := diags[i]
		if d.Code != want.code || d.Severity != "error" || d.Stage != "resolve" || d.Message != want.message {
			t.Fatalf("diagnostic %d = %+v, want code/message %q/%q", i, d, want.code, want.message)
		}
		v02ContractAssertOnlySourceDetails(t, d, want.id)
	}

	encoded, err := json.Marshal(diags)
	if err != nil {
		t.Fatalf("marshal diagnostics: %v", err)
	}
	for _, forbidden := range []string{"raw-secret", "user:pass", "secret.invalid", "coded.invalid", "plain.invalid", "meta.invalid"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("diagnostics leaked %q: %s", forbidden, encoded)
		}
	}

	fresh := cat.Freshness()
	if len(fresh) != 4 {
		t.Fatalf("len(Freshness()) = %d, want 4", len(fresh))
	}
	for i, id := range []string{"codedfail", "plainfail", "invalidmeta"} {
		v02ContractAssertFreshness(t, fresh[i], v02ContractFreshnessWant{
			id:         id,
			offline:    false,
			stale:      true,
			fetchedAt:  nil,
			revision:   nil,
			ageSeconds: nil,
		})
	}
	v02ContractAssertFreshness(t, fresh[3], v02ContractFreshnessWant{
		id:         "good",
		offline:    false,
		stale:      false,
		fetchedAt:  v02ContractStringPtr("2026-12-20T12:00:29Z"),
		revision:   int64(3),
		ageSeconds: v02ContractInt64Ptr(1),
	})
}

func TestV02ContractCorruptUnsupportedAndInvalidManifestFailClosed(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 12, 0, 30, 0, time.UTC)
	fetched := now.Add(-time.Second)
	limits := v02ContractLimits()

	cases := []struct {
		name string
		data func(t *testing.T) []byte
	}{
		{
			name: "corrupt JSON",
			data: func(t *testing.T) []byte {
				return []byte(`{"schema":`)
			},
		},
		{
			name: "unsupported schema",
			data: func(t *testing.T) []byte {
				return v02ContractManifest(t, func(doc map[string]any) {
					doc["schema"] = "pscku.manifest.v2"
				})
			},
		},
		{
			name: "unknown top-level key",
			data: func(t *testing.T) []byte {
				return v02ContractManifest(t, func(doc map[string]any) {
					doc["unexpected"] = true
				})
			},
		},
		{
			name: "null revision",
			data: func(t *testing.T) []byte {
				return v02ContractManifest(t, func(doc map[string]any) {
					doc["revision"] = nil
				})
			},
		},
		{
			name: "missing generated_at",
			data: func(t *testing.T) []byte {
				return v02ContractManifest(t, func(doc map[string]any) {
					delete(doc, "generated_at")
				})
			},
		},
		{
			name: "duplicate package name and arch",
			data: func(t *testing.T) []byte {
				return v02ContractManifest(t, func(doc map[string]any) {
					doc["packages"] = []any{
						v02ContractPackageMapFor("dup", "1.0-1", "x86_64"),
						v02ContractPackageMapFor("dup", "2.0-1", "x86_64"),
					}
				})
			},
		},
		{
			name: "duplicate package filename",
			data: func(t *testing.T) []byte {
				return v02ContractManifest(t, func(doc map[string]any) {
					doc["packages"] = []any{
						v02ContractPackageMap(manifestcatalog.Package{
							Name: "one", Version: "1.0-1", Arch: "x86_64",
							Filename: "same.pkg.tar.zst", URL: "packages/same.pkg.tar.zst", SHA256: v02ContractSHA, Size: 2048,
						}),
						v02ContractPackageMap(manifestcatalog.Package{
							Name: "two", Version: "1.0-1", Arch: "x86_64",
							Filename: "same.pkg.tar.zst", URL: "packages/same.pkg.tar.zst", SHA256: v02ContractSHA, Size: 2048,
						}),
					}
				})
			},
		},
		{
			name: "invalid zero package size",
			data: func(t *testing.T) []byte {
				return v02ContractManifest(t, func(doc map[string]any) {
					doc["packages"] = []any{
						v02ContractPackageMap(manifestcatalog.Package{
							Name: "zero", Version: "1.0-1", Arch: "any",
							Filename: "zero-1.0-1-any.pkg.tar.zst", URL: "packages/zero-1.0-1-any.pkg.tar.zst", SHA256: v02ContractSHA, Size: 0,
						}),
					}
				})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := tc.data(t)
			parsed, parseErr := external.Parse(data, limits)
			if parseErr == nil || parsed != nil {
				t.Fatalf("external.Parse() = %+v, %v; want nil manifest and error", parsed, parseErr)
			}

			sources := []manifestcatalog.Source{v02ContractSource("bad"), v02ContractSource("good")}
			loader := manifestcatalog.LoaderFunc(func(ctx context.Context, req manifestcatalog.LoadRequest) (*manifestcatalog.LoadedSource, error) {
				if req.Source.ID == "bad" {
					return nil, &manifestcatalog.SourceError{
						Source:   manifestcatalog.SourceRef{Kind: manifestcatalog.SourceKindExternal, ID: req.Source.ID},
						CodeName: "verification.failed",
						Err:      parseErr,
					}
				}
				return &manifestcatalog.LoadedSource{
					Packages:  []manifestcatalog.Package{v02ContractPkg("good", "1.0-1", "any")},
					Revision:  1,
					FetchedAt: &fetched,
				}, nil
			})
			cat, err := manifestcatalog.NewCatalog(context.Background(), sources, loader, manifestcatalog.Options{
				Now: func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("NewCatalog() error = %v", err)
			}
			cands := cat.Candidates()
			if len(cands) != 1 || cands[0].Name != "good" || cands[0].Source.ID != "good" {
				t.Fatalf("Candidates() = %+v, want only good source candidate", cands)
			}
			diags := cat.Diagnostics()
			if len(diags) != 1 {
				t.Fatalf("diagnostics = %+v, want 1", diags)
			}
			if diags[0].Code != "verification.failed" || diags[0].Severity != "error" || diags[0].Stage != "resolve" {
				t.Fatalf("diagnostic = %+v, want verification.failed error at resolve", diags[0])
			}
			if diags[0].Message != `external source "bad" could not be loaded` {
				t.Fatalf("diagnostic message = %q, want fixed message", diags[0].Message)
			}
			v02ContractAssertOnlySourceDetails(t, diags[0], "bad")
			diagJSON, err := json.Marshal(diags)
			if err != nil {
				t.Fatalf("marshal diagnostics: %v", err)
			}
			if strings.Contains(string(diagJSON), parseErr.Error()) {
				t.Fatalf("diagnostic leaked raw parser error %q: %s", parseErr.Error(), diagJSON)
			}
			fresh := cat.Freshness()
			if len(fresh) != 2 {
				t.Fatalf("len(Freshness()) = %d, want 2", len(fresh))
			}
			v02ContractAssertFreshness(t, fresh[0], v02ContractFreshnessWant{
				id:         "bad",
				offline:    false,
				stale:      true,
				fetchedAt:  nil,
				revision:   nil,
				ageSeconds: nil,
			})
			v02ContractAssertFreshness(t, fresh[1], v02ContractFreshnessWant{
				id:         "good",
				offline:    false,
				stale:      false,
				fetchedAt:  v02ContractStringPtr("2026-12-20T12:00:29Z"),
				revision:   int64(1),
				ageSeconds: v02ContractInt64Ptr(1),
			})
		})
	}
}

func TestV02ContractBoundaryPackageCountsAndMetadataFields(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 12, 0, 30, 0, time.UTC)
	fetched := now.Add(-time.Second)

	t.Run("package count at and over limit", func(t *testing.T) {
		limits := v02ContractLimits()
		limits.MaxPackages = 2
		data := v02ContractManifest(t, func(doc map[string]any) {
			doc["revision"] = int64(42)
			doc["packages"] = []any{
				v02ContractPackageMapFor("one", "1.0-1", "x86_64"),
				v02ContractPackageMapFor("two", "1.0-1", "any"),
			}
		})
		parsed, err := external.Parse(data, limits)
		if err != nil {
			t.Fatalf("external.Parse(at max packages) error = %v", err)
		}
		if len(parsed.Packages) != 2 {
			t.Fatalf("parsed packages = %d, want 2", len(parsed.Packages))
		}
		loader := manifestcatalog.LoaderFunc(func(ctx context.Context, req manifestcatalog.LoadRequest) (*manifestcatalog.LoadedSource, error) {
			return &manifestcatalog.LoadedSource{
				Packages:  manifestcatalog.AdaptManifest(parsed),
				Revision:  parsed.Revision,
				FetchedAt: &fetched,
			}, nil
		})
		cat, err := manifestcatalog.NewCatalog(context.Background(), []manifestcatalog.Source{v02ContractSource("counts")}, loader, manifestcatalog.Options{
			Now: func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewCatalog(at max packages) error = %v", err)
		}
		want := []manifestcatalog.Candidate{
			v02ContractCandidate("counts", v02ContractPkg("one", "1.0-1", "x86_64")),
			v02ContractCandidate("counts", v02ContractPkg("two", "1.0-1", "any")),
		}
		if got := cat.Candidates(); !reflect.DeepEqual(got, want) {
			t.Fatalf("Candidates() at max packages = %+v, want %+v", got, want)
		}
		v02ContractAssertFreshness(t, cat.Freshness()[0], v02ContractFreshnessWant{
			id:         "counts",
			offline:    false,
			stale:      false,
			fetchedAt:  v02ContractStringPtr("2026-12-20T12:00:29Z"),
			revision:   int64(42),
			ageSeconds: v02ContractInt64Ptr(1),
		})

		limits.MaxPackages = 1
		parsed, err = external.Parse(data, limits)
		if err == nil || parsed != nil {
			t.Fatalf("external.Parse(over max packages) = %+v, %v; want nil manifest and error", parsed, err)
		}
		if !strings.Contains(err.Error(), "package count") {
			t.Fatalf("over-max packages error = %v, want package count error", err)
		}
	})

	t.Run("maximum metadata field lengths preserved", func(t *testing.T) {
		limits := v02ContractLimits()
		limits.MaxPackageBytes = 1 << 20

		maxName := "N" + strings.Repeat("n", 254)
		maxVersion := strings.Repeat("v", 255)
		maxArch := "A" + strings.Repeat("a", 31)
		maxFilename := "F" + strings.Repeat("f", 242) + ".pkg.tar.zst"
		if len(maxName) != 255 || len(maxVersion) != 255 || len(maxArch) != 32 || len(maxFilename) != 255 {
			t.Fatalf("test fixture lengths = %d/%d/%d/%d, want 255/255/32/255", len(maxName), len(maxVersion), len(maxArch), len(maxFilename))
		}
		maxURL := "packages/" + maxFilename
		pkg := manifestcatalog.Package{
			Name:     maxName,
			Version:  maxVersion,
			Arch:     maxArch,
			Filename: maxFilename,
			URL:      maxURL,
			SHA256:   v02ContractSHA,
			Size:     1 << 20,
		}
		data := v02ContractManifest(t, func(doc map[string]any) {
			doc["revision"] = external.MaxRevision
			doc["packages"] = []any{v02ContractPackageMap(pkg)}
		})
		parsed, err := external.Parse(data, limits)
		if err != nil {
			t.Fatalf("external.Parse(max metadata fields) error = %v", err)
		}
		if parsed.Revision != external.MaxRevision {
			t.Fatalf("parsed revision = %d, want %d", parsed.Revision, external.MaxRevision)
		}
		adapted := manifestcatalog.AdaptManifest(parsed)
		if !reflect.DeepEqual(adapted, []manifestcatalog.Package{pkg}) {
			t.Fatalf("AdaptManifest(max fields) = %+v, want %+v", adapted, []manifestcatalog.Package{pkg})
		}
		loader := manifestcatalog.LoaderFunc(func(ctx context.Context, req manifestcatalog.LoadRequest) (*manifestcatalog.LoadedSource, error) {
			return &manifestcatalog.LoadedSource{
				Packages:  adapted,
				Revision:  parsed.Revision,
				FetchedAt: &fetched,
			}, nil
		})
		cat, err := manifestcatalog.NewCatalog(context.Background(), []manifestcatalog.Source{v02ContractSource("bounds")}, loader, manifestcatalog.Options{
			Now: func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewCatalog(max metadata fields) error = %v", err)
		}
		want := []manifestcatalog.Candidate{v02ContractCandidate("bounds", pkg)}
		if got := cat.Candidates(); !reflect.DeepEqual(got, want) {
			t.Fatalf("Candidates(max fields) = %+v, want %+v", got, want)
		}
		v02ContractAssertFreshness(t, cat.Freshness()[0], v02ContractFreshnessWant{
			id:         "bounds",
			offline:    false,
			stale:      false,
			fetchedAt:  v02ContractStringPtr("2026-12-20T12:00:29Z"),
			revision:   int64(external.MaxRevision),
			ageSeconds: v02ContractInt64Ptr(1),
		})
	})

	t.Run("over-bound metadata fields rejected fail-closed", func(t *testing.T) {
		limits := v02ContractLimits()
		limits.MaxPackageBytes = 1 << 20
		base := manifestcatalog.Package{
			Name:     "pkg",
			Version:  "1.0-1",
			Arch:     "x86_64",
			Filename: "pkg-1.0-1-x86_64.pkg.tar.zst",
			URL:      "packages/pkg-1.0-1-x86_64.pkg.tar.zst",
			SHA256:   v02ContractSHA,
			Size:     1024,
		}
		overFilename := "F" + strings.Repeat("f", 243) + ".pkg.tar.zst"
		if len(overFilename) != 256 {
			t.Fatalf("over-bound filename fixture length = %d, want 256", len(overFilename))
		}
		mutations := []struct {
			name   string
			mutate func(map[string]any)
		}{
			{name: "name 256 bytes", mutate: func(p map[string]any) { p["name"] = strings.Repeat("n", 256) }},
			{name: "version 256 bytes", mutate: func(p map[string]any) { p["version"] = strings.Repeat("v", 256) }},
			{name: "arch 33 bytes", mutate: func(p map[string]any) { p["arch"] = strings.Repeat("a", 33) }},
			{name: "filename 256 bytes", mutate: func(p map[string]any) { p["filename"] = overFilename }},
			{name: "size over limit", mutate: func(p map[string]any) { p["size"] = int64((1 << 20) + 1) }},
		}
		for _, tc := range mutations {
			t.Run(tc.name, func(t *testing.T) {
				pm := v02ContractPackageMap(base)
				tc.mutate(pm)
				data := v02ContractManifest(t, func(doc map[string]any) {
					doc["packages"] = []any{pm}
				})
				parsed, parseErr := external.Parse(data, limits)
				if parseErr == nil || parsed != nil {
					t.Fatalf("external.Parse() = %+v, %v; want nil manifest and error", parsed, parseErr)
				}
				loader := manifestcatalog.LoaderFunc(func(ctx context.Context, req manifestcatalog.LoadRequest) (*manifestcatalog.LoadedSource, error) {
					return nil, &manifestcatalog.SourceError{
						Source:   manifestcatalog.SourceRef{Kind: manifestcatalog.SourceKindExternal, ID: req.Source.ID},
						CodeName: "verification.failed",
						Err:      parseErr,
					}
				})
				cat, err := manifestcatalog.NewCatalog(context.Background(), []manifestcatalog.Source{v02ContractSource("bounds")}, loader, manifestcatalog.Options{
					Now: func() time.Time { return now },
				})
				if err != nil {
					t.Fatalf("NewCatalog() error = %v", err)
				}
				if got := len(cat.Candidates()); got != 0 {
					t.Fatalf("Candidates() count = %d, want 0", got)
				}
				diags := cat.Diagnostics()
				if len(diags) != 1 || diags[0].Code != "verification.failed" {
					t.Fatalf("diagnostics = %+v, want one verification.failed", diags)
				}
				v02ContractAssertOnlySourceDetails(t, diags[0], "bounds")
				v02ContractAssertFreshness(t, cat.Freshness()[0], v02ContractFreshnessWant{
					id:         "bounds",
					offline:    false,
					stale:      true,
					fetchedAt:  nil,
					revision:   nil,
					ageSeconds: nil,
				})
			})
		}
	})
}
