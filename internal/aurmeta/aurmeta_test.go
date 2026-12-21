package aurmeta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"pscku/internal/aur"
)

type fakeClient struct {
	searchFn    func(ctx context.Context, query string) ([]aur.Package, error)
	infoFn      func(ctx context.Context, names ...string) ([]aur.Package, error)
	searchCalls []string
	infoBatches [][]string
}

func (f *fakeClient) Search(ctx context.Context, query string) ([]aur.Package, error) {
	f.searchCalls = append(f.searchCalls, query)
	if f.searchFn == nil {
		return nil, nil
	}
	return f.searchFn(ctx, query)
}

func (f *fakeClient) Info(ctx context.Context, names ...string) ([]aur.Package, error) {
	batch := append([]string(nil), names...)
	f.infoBatches = append(f.infoBatches, batch)
	if f.infoFn == nil {
		return nil, nil
	}
	return f.infoFn(ctx, names...)
}

func newFakeService(f *fakeClient) *Service {
	return &Service{
		Client: f,
		Now:    func() time.Time { return testNow },
	}
}

var testNow = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

func testCommit() string { return strings.Repeat("a", 40) }
func testSHA() string    { return strings.Repeat("f", 64) }

func requireCodedError(t *testing.T, err error, code string, exit int) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %s (exit %d), got nil", code, exit)
	}
	var ae *Error
	if !errors.As(err, &ae) {
		t.Fatalf("error type = %T (%v), want *aurmeta.Error", err, err)
	}
	if ae.Code() != code {
		t.Fatalf("error code = %q, want %q (err: %v)", ae.Code(), code, err)
	}
	if ae.ExitCode() != exit {
		t.Fatalf("error exit = %d, want %d (code %s)", ae.ExitCode(), exit, code)
	}
	if ae.Details == nil {
		t.Fatalf("error details are nil for code %s", code)
	}
	return ae
}

func TestSearchMappingIntersectionOrderingAndMetadataOnly(t *testing.T) {
	f := &fakeClient{
		searchFn: func(ctx context.Context, query string) ([]aur.Package, error) {
			switch query {
			case "foo":
				return []aur.Package{
					{ID: 1, Name: "zeta", PackageBase: "zeta", Version: "2-1", Description: "z desc"},
					{ID: 2, Name: "alpha", PackageBase: "alpha", Version: "2-1", Description: "a desc"},
					{ID: 3, Name: "alpha", PackageBase: "alpha", Version: "1-1"},
					{ID: 4, Name: "onlyfoo", PackageBase: "onlyfoo", Version: "1-1"},
				}, nil
			case "bar":
				return []aur.Package{
					{ID: 1, Name: "zeta", PackageBase: "zeta", Version: "2-1"},
					{ID: 2, Name: "alpha", PackageBase: "alpha", Version: "2-1"},
				}, nil
			default:
				return nil, fmt.Errorf("unexpected query %q", query)
			}
		},
	}
	result, err := newFakeService(f).Search(context.Background(), []string{"foo", "bar"})
	if err != nil {
		t.Fatalf("Search returned error: %v", err)
	}
	if !reflect.DeepEqual(f.searchCalls, []string{"foo", "bar"}) {
		t.Fatalf("search calls = %v, want [foo bar]", f.searchCalls)
	}
	if len(result.Items) != 3 {
		t.Fatalf("items = %d, want 3: %+v", len(result.Items), result.Items)
	}
	gotNames := []string{
		result.Items[0].Name + "@" + result.Items[0].Version,
		result.Items[1].Name + "@" + result.Items[1].Version,
		result.Items[2].Name + "@" + result.Items[2].Version,
	}
	wantNames := []string{"alpha@1-1", "alpha@2-1", "zeta@2-1"}
	if !reflect.DeepEqual(gotNames, wantNames) {
		t.Fatalf("order = %v, want %v", gotNames, wantNames)
	}
	if result.Items[0].Description != nil {
		t.Errorf("alpha@1-1 description = %v, want nil for empty RPC description", *result.Items[0].Description)
	}
	if result.Items[1].Description == nil || *result.Items[1].Description != "a desc" {
		t.Errorf("alpha@2-1 description = %v, want a desc", result.Items[1].Description)
	}
	for i, item := range result.Items {
		if item.Arch != ArchUnknown {
			t.Errorf("item %d arch = %q, want %q", i, item.Arch, ArchUnknown)
		}
		if item.Source != AURSourceRef() {
			t.Errorf("item %d source = %+v, want %+v", i, item.Source, AURSourceRef())
		}
		if !item.Source.IsAUR() {
			t.Errorf("item %d source does not report IsAUR", i)
		}
		if !item.MetadataOnly() || item.ApprovalEligible() || item.BuildEligible() {
			t.Errorf("item %d metadata-only flags wrong: metadata=%v approval=%v build=%v",
				i, item.MetadataOnly(), item.ApprovalEligible(), item.BuildEligible())
		}
	}
	if !result.MetadataOnly() || result.ApprovalEligible() || result.BuildEligible() {
		t.Errorf("result metadata-only flags wrong")
	}

	if len(result.Freshness) != 1 {
		t.Fatalf("freshness len = %d, want 1", len(result.Freshness))
	}
	fr := result.Freshness[0]
	if fr.Source != AURSourceRef() || fr.Offline || fr.Stale {
		t.Errorf("freshness = %+v, want fresh AUR online", fr)
	}
	if fr.FetchedAt == nil || *fr.FetchedAt != "2026-12-20T10:00:00Z" {
		t.Errorf("freshness fetched_at = %v, want 2026-12-20T10:00:00Z", fr.FetchedAt)
	}
	if fr.Revision != nil {
		t.Errorf("freshness revision = %#v, want nil", fr.Revision)
	}
	if fr.AgeSeconds == nil || *fr.AgeSeconds != 0 {
		t.Errorf("freshness age_seconds = %v, want 0", fr.AgeSeconds)
	}
}

func TestSearchEmptySuccess(t *testing.T) {
	f := &fakeClient{
		searchFn: func(ctx context.Context, query string) ([]aur.Package, error) {
			return nil, nil
		},
	}
	result, err := newFakeService(f).Search(context.Background(), []string{"ab"})
	if err != nil {
		t.Fatalf("Search returned error: %v", err)
	}
	if result.Items == nil || len(result.Items) != 0 {
		t.Fatalf("items = %#v, want non-nil empty slice", result.Items)
	}
	if len(result.Freshness) != 1 {
		t.Fatalf("freshness len = %d, want 1", len(result.Freshness))
	}

	// Two terms with no intersection are also a successful empty result.
	f2 := &fakeClient{
		searchFn: func(ctx context.Context, query string) ([]aur.Package, error) {
			if query == "foo" {
				return []aur.Package{{Name: "foo-only", Version: "1"}}, nil
			}
			return []aur.Package{{Name: "bar-only", Version: "1"}}, nil
		},
	}
	result, err = newFakeService(f2).Search(context.Background(), []string{"foo", "bar"})
	if err != nil {
		t.Fatalf("Search intersection returned error: %v", err)
	}
	if len(result.Items) != 0 {
		t.Fatalf("intersection items = %+v, want empty", result.Items)
	}
}

func TestSearchValidationNoClientCalls(t *testing.T) {
	invalid := []struct {
		name  string
		terms []string
		code  string
		exit  int
	}{
		{name: "empty list", terms: nil, code: "usage.missing_argument", exit: 2},
		{name: "too many terms", terms: strings.Split(strings.Repeat("aa ", MaxSearchTerms+1), " ")[:MaxSearchTerms+1], code: "usage.invalid_argument", exit: 2},
		{name: "empty term", terms: []string{""}, code: "usage.invalid_argument", exit: 2},
		{name: "one byte term", terms: []string{"a"}, code: "usage.invalid_argument", exit: 2},
		{name: "overlong term", terms: []string{strings.Repeat("a", MaxQueryBytes+1)}, code: "usage.invalid_argument", exit: 2},
		{name: "invalid utf8", terms: []string{"a\xff"}, code: "usage.invalid_argument", exit: 2},
		{name: "nul control", terms: []string{"a\x00b"}, code: "usage.invalid_argument", exit: 2},
		{name: "newline control", terms: []string{"ab\n"}, code: "usage.invalid_argument", exit: 2},
		{name: "del control", terms: []string{"ab\x7f"}, code: "usage.invalid_argument", exit: 2},
		{name: "leading dash", terms: []string{"-ab"}, code: "usage.invalid_argument", exit: 2},
		{name: "leading dot", terms: []string{".ab"}, code: "usage.invalid_argument", exit: 2},
		{name: "space", terms: []string{"a b"}, code: "usage.invalid_argument", exit: 2},
		{name: "slash", terms: []string{"a/b"}, code: "usage.invalid_argument", exit: 2},
		{name: "backslash", terms: []string{"a\\b"}, code: "usage.invalid_argument", exit: 2},
		{name: "unicode", terms: []string{"päck"}, code: "usage.invalid_argument", exit: 2},
		{name: "mixed valid invalid", terms: []string{"valid", "a"}, code: "usage.invalid_argument", exit: 2},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeClient{}
			_, err := newFakeService(f).Search(context.Background(), tc.terms)
			requireCodedError(t, err, tc.code, tc.exit)
			if len(f.searchCalls) != 0 {
				t.Fatalf("client called %d times for invalid input: %v", len(f.searchCalls), f.searchCalls)
			}
		})
	}

	validTerms := []string{"ab", "foo+bar@1.0_x-y", strings.Repeat("a", MaxQueryBytes)}
	for _, term := range validTerms {
		if err := ValidateSearchQuery(term); err != nil {
			t.Errorf("ValidateSearchQuery(%q) = %v, want nil", term, err)
		}
	}
	if err := ValidateSearchQueries(validTerms); err != nil {
		t.Errorf("ValidateSearchQueries(valid) = %v, want nil", err)
	}
}

func TestSearchClientErrorMapping(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		code     string
		exit     int
		check    func(t *testing.T, ae *Error)
		wrapFail bool
	}{
		{
			name: "query arg too small",
			err:  &aur.APIError{StatusCode: 200, Type: "error", Message: "Query arg too small."},
			code: "usage.invalid_argument", exit: 2,
		},
		{
			name: "too many package results",
			err:  &aur.APIError{StatusCode: 200, Type: "error", Message: "Too many package results."},
			code: "usage.invalid_argument", exit: 2,
			check: func(t *testing.T, ae *Error) {
				if ae.Details["hint"] == nil {
					t.Errorf("missing narrow-query hint")
				}
			},
		},
		{
			name: "incorrect by field",
			err:  &aur.APIError{StatusCode: 200, Type: "error", Message: "Incorrect by field specified."},
			code: "usage.invalid_argument", exit: 2,
		},
		{
			name: "api 404",
			err:  &aur.APIError{StatusCode: 404, Message: "404 page not found"},
			code: "upstream.failed", exit: 1,
			check: func(t *testing.T, ae *Error) {
				if ae.Details["status_code"] != 404 {
					t.Errorf("status_code = %v, want 404", ae.Details["status_code"])
				}
			},
			wrapFail: true,
		},
		{
			name: "malformed response",
			err:  &aur.MalformedResponseError{Err: errors.New("bad json")},
			code: "upstream.failed", exit: 1,
			wrapFail: true,
		},
		{
			name: "response too large",
			err:  fmt.Errorf("wrapped: %w", aur.ErrResponseTooLarge),
			code: "upstream.failed", exit: 1,
			wrapFail: true,
		},
		{
			name: "result limit",
			err:  &aur.ResultLimitError{Limit: MaxSearchResults, Count: MaxSearchResults + 1},
			code: "usage.invalid_argument", exit: 2,
			check: func(t *testing.T, ae *Error) {
				if ae.Details["limit"] != MaxSearchResults {
					t.Errorf("limit = %v, want %d", ae.Details["limit"], MaxSearchResults)
				}
			},
			wrapFail: true,
		},
		{
			name: "client validation",
			err:  &aur.ValidationError{Field: "query", Value: "x", Reason: "too short"},
			code: "usage.invalid_argument", exit: 2,
			check: func(t *testing.T, ae *Error) {
				if ae.Details["field"] != "query" {
					t.Errorf("field = %v, want query", ae.Details["field"])
				}
			},
			wrapFail: true,
		},
		{
			name: "transport failure",
			err:  errors.New("dial tcp: connection refused"),
			code: "upstream.failed", exit: 1,
			wrapFail: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeClient{
				searchFn: func(ctx context.Context, query string) ([]aur.Package, error) {
					return nil, tc.err
				},
			}
			_, err := newFakeService(f).Search(context.Background(), []string{"ab"})
			ae := requireCodedError(t, err, tc.code, tc.exit)
			if tc.check != nil {
				tc.check(t, ae)
			}
			if tc.wrapFail {
				if ae.Unwrap() == nil {
					t.Errorf("error cause was not preserved")
				}
			}
		})
	}

	t.Run("server result cap", func(t *testing.T) {
		pkgs := make([]aur.Package, MaxSearchResults+1)
		for i := range pkgs {
			pkgs[i] = aur.Package{Name: fmt.Sprintf("p%d", i)}
		}
		f := &fakeClient{
			searchFn: func(ctx context.Context, query string) ([]aur.Package, error) {
				return pkgs, nil
			},
		}
		_, err := newFakeService(f).Search(context.Background(), []string{"ab"})
		ae := requireCodedError(t, err, "usage.invalid_argument", 2)
		if ae.Details["count"] != MaxSearchResults+1 {
			t.Errorf("count = %v, want %d", ae.Details["count"], MaxSearchResults+1)
		}
	})

	t.Run("nameless package", func(t *testing.T) {
		f := &fakeClient{
			searchFn: func(ctx context.Context, query string) ([]aur.Package, error) {
				return []aur.Package{{Version: "1"}}, nil
			},
		}
		_, err := newFakeService(f).Search(context.Background(), []string{"ab"})
		requireCodedError(t, err, "upstream.failed", 1)
	})

	t.Run("nil client", func(t *testing.T) {
		_, err := (&Service{Now: func() time.Time { return testNow }}).Search(context.Background(), []string{"ab"})
		requireCodedError(t, err, "upstream.failed", 1)
	})
}

func TestInfoValidationNoClientCalls(t *testing.T) {
	invalid := []struct {
		name  string
		names []string
		code  string
		exit  int
	}{
		{name: "empty list", names: nil, code: "usage.missing_argument", exit: 2},
		{name: "too many targets", names: makeNames(MaxInfoTargets + 1), code: "usage.invalid_argument", exit: 2},
		{name: "empty name", names: []string{""}, code: "usage.invalid_target", exit: 2},
		{name: "leading dash", names: []string{"-foo"}, code: "usage.invalid_target", exit: 2},
		{name: "leading dot", names: []string{".foo"}, code: "usage.invalid_target", exit: 2},
		{name: "slash", names: []string{"bad/name"}, code: "usage.invalid_target", exit: 2},
		{name: "backslash", names: []string{"bad\\name"}, code: "usage.invalid_target", exit: 2},
		{name: "space", names: []string{"bad name"}, code: "usage.invalid_target", exit: 2},
		{name: "unicode", names: []string{"päck"}, code: "usage.invalid_target", exit: 2},
		{name: "nul", names: []string{"bad\x00name"}, code: "usage.invalid_target", exit: 2},
		{name: "overlong", names: []string{strings.Repeat("a", MaxPackageNameBytes+1)}, code: "usage.invalid_target", exit: 2},
		{name: "mixed valid invalid", names: []string{"valid", "bad/name"}, code: "usage.invalid_target", exit: 2},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeClient{}
			_, err := newFakeService(f).Info(context.Background(), tc.names)
			requireCodedError(t, err, tc.code, tc.exit)
			if len(f.infoBatches) != 0 {
				t.Fatalf("client called %d times for invalid input: %v", len(f.infoBatches), f.infoBatches)
			}
		})
	}

	for _, valid := range []string{"a", "foo+bar@1.0_x-y", strings.Repeat("a", MaxPackageNameBytes)} {
		if err := ValidatePackageName(valid); err != nil {
			t.Errorf("ValidatePackageName(%q) = %v, want nil", valid, err)
		}
	}

	// ResolvePkgbase validates before any client call.
	f := &fakeClient{}
	_, err := newFakeService(f).ResolvePkgbase(context.Background(), "bad/name")
	requireCodedError(t, err, "usage.invalid_target", 2)
	if len(f.infoBatches) != 0 {
		t.Fatalf("ResolvePkgbase called client for invalid input")
	}
}

func makeNames(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("pkg-%03d", i)
	}
	return names
}

func TestInfoBatchingDedupAndOrdering(t *testing.T) {
	base := makeNames(205)
	names := append([]string(nil), base...)
	names = append(names, "pkg-001", "pkg-010", "pkg-001")
	f := &fakeClient{
		infoFn: func(ctx context.Context, requested ...string) ([]aur.Package, error) {
			pkgs := make([]aur.Package, 0, len(requested))
			for i := len(requested) - 1; i >= 0; i-- {
				name := requested[i]
				pkgs = append(pkgs, aur.Package{
					ID:            i + 1,
					Name:          name,
					PackageBase:   name + "-base",
					Version:       "1-1",
					Description:   "desc " + name,
					PackageBaseID: i + 1,
				})
			}
			return pkgs, nil
		},
	}
	result, err := newFakeService(f).Info(context.Background(), names)
	if err != nil {
		t.Fatalf("Info returned error: %v", err)
	}
	if len(f.infoBatches) != 3 {
		t.Fatalf("info batches = %d, want 3", len(f.infoBatches))
	}
	if got := []int{len(f.infoBatches[0]), len(f.infoBatches[1]), len(f.infoBatches[2])}; !reflect.DeepEqual(got, []int{100, 100, 5}) {
		t.Fatalf("batch sizes = %v, want [100 100 5]", got)
	}
	var flattened []string
	for _, batch := range f.infoBatches {
		flattened = append(flattened, batch...)
	}
	if !reflect.DeepEqual(flattened, base) {
		t.Fatalf("batched names differ from deduplicated input order")
	}
	if len(result.Items) != len(base) {
		t.Fatalf("items = %d, want %d", len(result.Items), len(base))
	}
	for i, item := range result.Items {
		if item.Name != base[i] {
			t.Fatalf("items[%d].Name = %q, want %q", i, item.Name, base[i])
		}
		if item.Installed || item.InstalledVersion != nil {
			t.Errorf("AUR item %q has installed state: %+v", item.Name, item)
		}
		if item.Source != AURSourceRef() || item.Arch != ArchUnknown {
			t.Errorf("AUR item %q mapping wrong: %+v", item.Name, item)
		}
		if !item.MetadataOnly() || item.ApprovalEligible() || item.BuildEligible() {
			t.Errorf("AUR item %q metadata-only flags wrong", item.Name)
		}
	}
	if len(result.Freshness) != 1 || result.Freshness[0].Source != AURSourceRef() ||
		result.Freshness[0].Offline || result.Freshness[0].Stale {
		t.Errorf("freshness = %+v, want fresh AUR", result.Freshness)
	}
}

func TestInfoBatchingRespectsEncodedQueryBound(t *testing.T) {
	const total = 40
	names := make([]string, total)
	for i := range names {
		prefix := fmt.Sprintf("p%03d-", i)
		names[i] = prefix + strings.Repeat("a", 200-len(prefix))
	}
	f := &fakeClient{
		infoFn: func(ctx context.Context, requested ...string) ([]aur.Package, error) {
			pkgs := make([]aur.Package, 0, len(requested))
			for _, name := range requested {
				pkgs = append(pkgs, aur.Package{Name: name, PackageBase: name, Version: "1"})
			}
			return pkgs, nil
		},
	}
	result, err := newFakeService(f).Info(context.Background(), names)
	if err != nil {
		t.Fatalf("Info returned error: %v", err)
	}
	if len(result.Items) != total {
		t.Fatalf("items = %d, want %d", len(result.Items), total)
	}
	if len(f.infoBatches) < 2 {
		t.Fatalf("batches = %d, want multiple batches for long names", len(f.infoBatches))
	}
	var flattened []string
	for _, batch := range f.infoBatches {
		if len(batch) > MaxInfoBatch {
			t.Fatalf("batch size %d exceeds %d", len(batch), MaxInfoBatch)
		}
		if got := len("/rpc/v5/info?") + encodedInfoQueryLen(batch); got > MaxInfoEncodedQueryBytes {
			t.Fatalf("encoded batch query length %d exceeds %d", got, MaxInfoEncodedQueryBytes)
		}
		flattened = append(flattened, batch...)
	}
	if !reflect.DeepEqual(flattened, names) {
		t.Fatalf("flattened batches differ from input order")
	}
}

func TestInfoMissingNoPartialResults(t *testing.T) {
	f := &fakeClient{
		infoFn: func(ctx context.Context, requested ...string) ([]aur.Package, error) {
			return []aur.Package{
				{Name: "foo", PackageBase: "foo", Version: "1-1"},
			}, nil
		},
	}
	result, err := newFakeService(f).Info(context.Background(), []string{"foo", "bar", "baz"})
	ae := requireCodedError(t, err, "package.not_found", 4)
	if len(result.Items) != 0 || len(result.Freshness) != 0 {
		t.Fatalf("missing-name failure leaked partial result: %+v", result)
	}
	missing, ok := ae.Details["missing"].([]string)
	if !ok || !reflect.DeepEqual(missing, []string{"bar", "baz"}) {
		t.Fatalf("missing = %#v, want [bar baz]", ae.Details["missing"])
	}
	if len(f.infoBatches) != 1 {
		t.Fatalf("batches = %d, want 1", len(f.infoBatches))
	}

	// ResolvePkgbase missing name fails closed.
	_, err = newFakeService(&fakeClient{}).ResolvePkgbase(context.Background(), "absent")
	ae = requireCodedError(t, err, "package.not_found", 4)
	if missing, _ := ae.Details["missing"].([]string); !reflect.DeepEqual(missing, []string{"absent"}) {
		t.Errorf("ResolvePkgbase missing = %#v, want [absent]", ae.Details["missing"])
	}
}

func TestInfoMultiPkgbaseAmbiguityOrdered(t *testing.T) {
	for _, order := range [][]aur.Package{
		{
			{Name: "dup", PackageBase: "base-z", Version: "1"},
			{Name: "dup", PackageBase: "base-a", Version: "1"},
			{Name: "dup", PackageBase: "base-a", Version: "2"},
		},
		{
			{Name: "dup", PackageBase: "base-a", Version: "1"},
			{Name: "dup", PackageBase: "base-z", Version: "1"},
		},
	} {
		f := &fakeClient{
			infoFn: func(ctx context.Context, requested ...string) ([]aur.Package, error) {
				return order, nil
			},
		}
		result, err := newFakeService(f).Info(context.Background(), []string{"dup"})
		ae := requireCodedError(t, err, "choice.required", 5)
		if len(result.Items) != 0 || len(result.Freshness) != 0 {
			t.Fatalf("ambiguity failure leaked partial result: %+v", result)
		}
		candidates, ok := ae.Details["candidates"].([]string)
		if !ok || !reflect.DeepEqual(candidates, []string{"base-a", "base-z"}) {
			t.Fatalf("candidates = %#v, want [base-a base-z]", ae.Details["candidates"])
		}
		pkgbases, ok := ae.Details["pkgbases"].([]string)
		if !ok || !reflect.DeepEqual(pkgbases, []string{"base-a", "base-z"}) {
			t.Fatalf("pkgbases = %#v, want [base-a base-z]", ae.Details["pkgbases"])
		}
		if ae.Details["operand"] != "dup" {
			t.Errorf("operand = %v, want dup", ae.Details["operand"])
		}
		hint, _ := ae.Details["hint"].(string)
		if !strings.Contains(hint, "exact <pkgbase>") {
			t.Errorf("hint = %q, want exact <pkgbase> instruction", hint)
		}

		_, err = newFakeService(f).ResolvePkgbase(context.Background(), "dup")
		ae = requireCodedError(t, err, "choice.required", 5)
		if got := ae.Details["candidates"]; !reflect.DeepEqual(got, []string{"base-a", "base-z"}) {
			t.Errorf("ResolvePkgbase candidates = %#v, want ordered [base-a base-z]", got)
		}
	}
}

func TestInfoSplitPkgbaseAndMetadataMapping(t *testing.T) {
	f := &fakeClient{
		infoFn: func(ctx context.Context, requested ...string) ([]aur.Package, error) {
			var pkgs []aur.Package
			for _, name := range requested {
				switch name {
				case "base":
					pkgs = append(pkgs,
						aur.Package{Name: "base-tool", PackageBase: "base", Version: "1-2"},
						aur.Package{Name: "base-common", PackageBase: "base", Version: "1-1", Description: "common"},
					)
				case "base-tool":
					pkgs = append(pkgs, aur.Package{Name: "base-tool", PackageBase: "base", Version: "1-2"})
				case "solo":
					pkgs = append(pkgs, aur.Package{Name: "solo", PackageBase: "", Version: "3-1", Description: "solo desc"})
				}
			}
			return pkgs, nil
		},
	}
	result, err := newFakeService(f).Info(context.Background(), []string{"base", "solo"})
	if err != nil {
		t.Fatalf("Info returned error: %v", err)
	}
	if len(result.Items) != 3 {
		t.Fatalf("items = %d, want 3: %+v", len(result.Items), result.Items)
	}
	want := []string{"base-common", "base-tool", "solo"}
	for i, item := range result.Items {
		if item.Name != want[i] {
			t.Fatalf("items[%d].Name = %q, want %q", i, item.Name, want[i])
		}
		if item.Source != AURSourceRef() || item.Arch != ArchUnknown {
			t.Errorf("item %q source/arch = %+v/%q", item.Name, item.Source, item.Arch)
		}
		if item.Installed || item.InstalledVersion != nil {
			t.Errorf("item %q installed fields not fail-safe: %+v", item.Name, item)
		}
	}
	if result.Items[0].Description == nil || *result.Items[0].Description != "common" {
		t.Errorf("base-common description = %v", result.Items[0].Description)
	}
	if result.Items[1].Description != nil {
		t.Errorf("base-tool description = %v, want nil", *result.Items[1].Description)
	}
	if result.Items[2].Description == nil || *result.Items[2].Description != "solo desc" {
		t.Errorf("solo description = %v", result.Items[2].Description)
	}
	if !result.MetadataOnly() || result.ApprovalEligible() || result.BuildEligible() {
		t.Errorf("InfoResult metadata-only flags wrong")
	}

	// A pkgname target resolves through its PackageBase.
	got, err := newFakeService(f).ResolvePkgbase(context.Background(), "base-tool")
	if err != nil {
		t.Fatalf("ResolvePkgbase returned error: %v", err)
	}
	if got != "base" {
		t.Fatalf("ResolvePkgbase = %q, want base", got)
	}
}

func TestInfoBatchFailureAndMalformedResponse(t *testing.T) {
	t.Run("batch failure returns upstream error without partial", func(t *testing.T) {
		names := makeNames(101)
		var f *fakeClient
		f = &fakeClient{
			infoFn: func(ctx context.Context, requested ...string) ([]aur.Package, error) {
				if len(f.infoBatches) == 1 {
					pkgs := make([]aur.Package, 0, len(requested))
					for _, name := range requested {
						pkgs = append(pkgs, aur.Package{Name: name, PackageBase: name, Version: "1"})
					}
					return pkgs, nil
				}
				return nil, &aur.APIError{StatusCode: 500, Type: "error", Message: "upstream exploded"}
			},
		}
		result, err := newFakeService(f).Info(context.Background(), names)
		ae := requireCodedError(t, err, "upstream.failed", 1)
		if len(result.Items) != 0 {
			t.Fatalf("batch failure leaked partial items: %d", len(result.Items))
		}
		if ae.Details["status_code"] != 500 {
			t.Errorf("status_code = %v, want 500", ae.Details["status_code"])
		}
		if len(f.infoBatches) != 2 {
			t.Fatalf("batches attempted = %d, want 2", len(f.infoBatches))
		}
	})

	t.Run("nameless package response", func(t *testing.T) {
		f := &fakeClient{
			infoFn: func(ctx context.Context, requested ...string) ([]aur.Package, error) {
				return []aur.Package{{Version: "1"}}, nil
			},
		}
		_, err := newFakeService(f).Info(context.Background(), []string{"foo"})
		requireCodedError(t, err, "upstream.failed", 1)
	})

	t.Run("client validation error", func(t *testing.T) {
		f := &fakeClient{
			infoFn: func(ctx context.Context, requested ...string) ([]aur.Package, error) {
				return nil, &aur.ValidationError{Field: "name", Value: "x", Reason: "bad"}
			},
		}
		_, err := newFakeService(f).Info(context.Background(), []string{"foo"})
		requireCodedError(t, err, "usage.invalid_argument", 2)
	})

	t.Run("nil client", func(t *testing.T) {
		_, err := (&Service{Now: func() time.Time { return testNow }}).Info(context.Background(), []string{"foo"})
		requireCodedError(t, err, "upstream.failed", 1)
	})
}

func TestFreshnessLabeling(t *testing.T) {
	oldFetch := testNow.Add(-120 * time.Second)
	futureFetch := testNow.Add(time.Hour)
	age30 := int64(30)
	ageNeg := int64(-5)
	oldFormatted := oldFetch.Format(time.RFC3339)
	futureFormatted := futureFetch.Format(time.RFC3339)
	nowFormatted := testNow.Format(time.RFC3339)

	tests := []struct {
		name       string
		in         FreshnessInput
		offline    bool
		stale      bool
		fetchedAt  *string
		revision   any
		ageSeconds *int64
	}{
		{
			name:  "unknown zero input is stale never fresh",
			in:    FreshnessInput{},
			stale: true,
		},
		{
			name:       "online fetched with known age",
			in:         FreshnessInput{FetchedAt: &oldFetch, Revision: "etag-7"},
			stale:      false,
			fetchedAt:  &oldFormatted,
			revision:   "etag-7",
			ageSeconds: ptrInt64(120),
		},
		{
			name:       "offline cached old metadata",
			in:         FreshnessInput{Offline: true, FetchedAt: &oldFetch, Revision: "etag-7"},
			offline:    true,
			stale:      true,
			fetchedAt:  &oldFormatted,
			revision:   "etag-7",
			ageSeconds: ptrInt64(120),
		},
		{
			name:       "explicit stale with integer revision revision normalized",
			in:         FreshnessInput{Stale: true, FetchedAt: &oldFetch, Revision: 42},
			stale:      true,
			fetchedAt:  &oldFormatted,
			revision:   int64(42),
			ageSeconds: ptrInt64(120),
		},
		{
			name:       "clock rollback is stale and unknown age",
			in:         FreshnessInput{FetchedAt: &futureFetch},
			stale:      true,
			fetchedAt:  &futureFormatted,
			ageSeconds: nil,
		},
		{
			name:       "age only known",
			in:         FreshnessInput{AgeSeconds: &age30, Revision: "r1"},
			stale:      false,
			fetchedAt:  nil,
			revision:   "r1",
			ageSeconds: ptrInt64(30),
		},
		{
			name:       "negative age is stale unknown",
			in:         FreshnessInput{AgeSeconds: &ageNeg},
			stale:      true,
			ageSeconds: nil,
		},
		{
			name:       "offline unknown fetch is stale",
			in:         FreshnessInput{Offline: true},
			offline:    true,
			stale:      true,
			ageSeconds: nil,
		},
		{
			name:       "fresh fetch now",
			in:         FreshnessInput{FetchedAt: &testNow},
			stale:      false,
			fetchedAt:  &nowFormatted,
			ageSeconds: ptrInt64(0),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := BuildDataFreshness(tc.in, testNow)
			if got.Source != AURSourceRef() {
				t.Errorf("source = %+v, want %+v", got.Source, AURSourceRef())
			}
			if got.Offline != tc.offline {
				t.Errorf("offline = %v, want %v", got.Offline, tc.offline)
			}
			if got.Stale != tc.stale {
				t.Errorf("stale = %v, want %v", got.Stale, tc.stale)
			}
			if !ptrStringEqual(got.FetchedAt, tc.fetchedAt) {
				t.Errorf("fetched_at = %v, want %v", ptrStringValue(got.FetchedAt), ptrStringValue(tc.fetchedAt))
			}
			if !reflect.DeepEqual(got.Revision, tc.revision) {
				t.Errorf("revision = %#v, want %#v", got.Revision, tc.revision)
			}
			if !ptrInt64Equal(got.AgeSeconds, tc.ageSeconds) {
				t.Errorf("age_seconds = %v, want %v", ptrInt64Value(got.AgeSeconds), ptrInt64Value(tc.ageSeconds))
			}
		})
	}
}

func ptrInt64(v int64) *int64 { return &v }

func ptrInt64Equal(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func ptrInt64Value(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func ptrStringEqual(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func ptrStringValue(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

func TestServiceAppliesFreshnessInput(t *testing.T) {
	oldFetch := testNow.Add(-2 * time.Minute)
	in := FreshnessInput{
		Offline:   true,
		FetchedAt: &oldFetch,
		Revision:  "rev-9",
	}
	f := &fakeClient{
		searchFn: func(ctx context.Context, query string) ([]aur.Package, error) {
			return []aur.Package{{Name: "foo", PackageBase: "foo", Version: "1"}}, nil
		},
		infoFn: func(ctx context.Context, requested ...string) ([]aur.Package, error) {
			return []aur.Package{{Name: "foo", PackageBase: "foo", Version: "1"}}, nil
		},
	}
	svc := &Service{
		Client:    f,
		Now:       func() time.Time { return testNow },
		Freshness: in,
	}
	searchResult, err := svc.Search(context.Background(), []string{"foo"})
	if err != nil {
		t.Fatalf("Search returned error: %v", err)
	}
	if len(searchResult.Freshness) != 1 {
		t.Fatalf("search freshness len = %d, want 1", len(searchResult.Freshness))
	}
	fr := searchResult.Freshness[0]
	if !fr.Offline || !fr.Stale || fr.Revision != "rev-9" || fr.AgeSeconds == nil || *fr.AgeSeconds != 120 {
		t.Errorf("offline search freshness = %+v, want offline/stale age 120 rev-9", fr)
	}
	infoResult, err := svc.Info(context.Background(), []string{"foo"})
	if err != nil {
		t.Fatalf("Info returned error: %v", err)
	}
	if len(infoResult.Freshness) != 1 || !infoResult.Freshness[0].Offline || !infoResult.Freshness[0].Stale {
		t.Errorf("offline info freshness = %+v, want offline/stale", infoResult.Freshness)
	}
}

func TestJSONFieldShapes(t *testing.T) {
	searchResult := SearchResult{
		Items: []SearchItem{{
			Name:        "alpha",
			Version:     "1-1",
			Arch:        ArchUnknown,
			Description: nil,
			Source:      AURSourceRef(),
		}},
		Freshness: []DataFreshness{BuildDataFreshness(FreshnessInput{}, testNow)},
	}
	raw, err := json.Marshal(searchResult)
	if err != nil {
		t.Fatalf("marshal search result: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("unmarshal search result: %v", err)
	}
	items := obj["items"].([]any)
	item := items[0].(map[string]any)
	if len(item) != 5 {
		t.Fatalf("search item keys = %v, want exactly 5 fields", item)
	}
	for _, key := range []string{"name", "version", "arch", "description", "source"} {
		if _, ok := item[key]; !ok {
			t.Errorf("search item missing key %q", key)
		}
	}
	if item["description"] != nil {
		t.Errorf("description = %v, want null", item["description"])
	}
	source := item["source"].(map[string]any)
	if source["kind"] != "aur" || source["id"] != "aur" {
		t.Errorf("source = %v, want kind/id aur/aur", source)
	}
	freshness := obj["freshness"].([]any)[0].(map[string]any)
	for _, key := range []string{"source", "offline", "stale", "fetched_at", "revision", "age_seconds"} {
		if _, ok := freshness[key]; !ok {
			t.Errorf("freshness missing key %q", key)
		}
	}
	if freshness["fetched_at"] != nil || freshness["revision"] != nil || freshness["age_seconds"] != nil {
		t.Errorf("unknown freshness should have null fetched_at/revision/age_seconds: %v", freshness)
	}
	if freshness["stale"] != true {
		t.Errorf("unknown freshness stale = %v, want true", freshness["stale"])
	}

	infoResult := InfoResult{
		Items: []InfoItem{{
			Name:             "alpha",
			Version:          "1-1",
			Arch:             ArchUnknown,
			Description:      nil,
			Source:           AURSourceRef(),
			Installed:        false,
			InstalledVersion: nil,
		}},
		Freshness: []DataFreshness{},
	}
	raw, err = json.Marshal(infoResult)
	if err != nil {
		t.Fatalf("marshal info result: %v", err)
	}
	obj = nil
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("unmarshal info result: %v", err)
	}
	infoItem := obj["items"].([]any)[0].(map[string]any)
	if len(infoItem) != 7 {
		t.Fatalf("info item keys = %v, want exactly 7 fields", infoItem)
	}
	for _, key := range []string{"name", "version", "arch", "description", "source", "installed", "installed_version"} {
		if _, ok := infoItem[key]; !ok {
			t.Errorf("info item missing key %q", key)
		}
	}
	if infoItem["installed"] != false || infoItem["installed_version"] != nil {
		t.Errorf("info item installed fields = %v/%v, want false/null", infoItem["installed"], infoItem["installed_version"])
	}
}

func TestValidateCommit(t *testing.T) {
	valid := []string{
		strings.Repeat("a", 40),
		strings.Repeat("0", 40),
		strings.Repeat("abcdef0123456789", 4),
	}
	for _, commit := range valid {
		if err := ValidateCommit(commit); err != nil {
			t.Errorf("ValidateCommit(%q) = %v, want nil", commit, err)
		}
	}
	invalid := []string{
		"",
		"HEAD",
		"main",
		strings.Repeat("a", 39),
		strings.Repeat("a", 41),
		strings.Repeat("g", 40),
		strings.Repeat("A", 40),
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
	}
	for _, commit := range invalid {
		err := ValidateCommit(commit)
		ae := requireCodedError(t, err, "usage.invalid_argument", 2)
		if ae.Details["field"] != "commit" {
			t.Errorf("field = %v, want commit", ae.Details["field"])
		}
	}
}

func validApproval() *Approval {
	return &Approval{
		Schema:  ApprovalSchemaV1,
		Pkgbase: "example",
		Commit:  testCommit(),
		Files: []ApprovalFile{
			{Path: "PKGBUILD", Mode: "100644", SHA256: testSHA()},
			{Path: "install.sh", Mode: "100755", SHA256: strings.Repeat("e", 64)},
		},
		CreatedAt: "2026-12-20T10:00:00Z",
	}
}

func TestReviewGate(t *testing.T) {
	nonInteractive := CheckReviewEligibility(ReviewPrerequisites{
		Pkgbase:     "example",
		Interactive: false,
		Approved:    true,
	})
	ae := requireCodedError(t, nonInteractive, "review.required", 5)
	if ae.Message != "interactive review and typed approval of the AUR package are required" {
		t.Errorf("message = %q", ae.Message)
	}
	if ae.Details["pkgbase"] != "example" {
		t.Errorf("pkgbase = %v, want example", ae.Details["pkgbase"])
	}
	if hint, _ := ae.Details["hint"].(string); !strings.Contains(hint, "type 'approve'") {
		t.Errorf("hint = %q, want typed approve instruction", hint)
	}

	for _, p := range []ReviewPrerequisites{
		{Pkgbase: "example", Interactive: true, NoInput: true, Approved: true},
		{Pkgbase: "example", Interactive: true, Approved: false},
		{Pkgbase: "example"},
	} {
		err := CheckReviewEligibility(p)
		requireCodedError(t, err, "review.required", 5)
	}

	if err := CheckReviewEligibility(ReviewPrerequisites{
		Pkgbase:     "example",
		Interactive: true,
		Approved:    true,
	}); err != nil {
		t.Fatalf("valid review prerequisites returned error: %v", err)
	}

	err := CheckReviewEligibility(ReviewPrerequisites{Pkgbase: "bad/name", Interactive: true, Approved: true})
	requireCodedError(t, err, "usage.invalid_target", 2)
}

func TestBuildGate(t *testing.T) {
	approval := validApproval()
	if err := CheckBuildEligibility(BuildPrerequisites{
		Pkgbase:      "example",
		Commit:       testCommit(),
		Approval:     approval,
		CurrentFiles: append([]ApprovalFile(nil), approval.Files...),
	}); err != nil {
		t.Fatalf("valid build prerequisites returned error: %v", err)
	}

	t.Run("missing required approval", func(t *testing.T) {
		err := CheckBuildEligibility(BuildPrerequisites{Pkgbase: "example", Commit: testCommit()})
		ae := requireCodedError(t, err, "review.required", 5)
		if ae.Details["pkgbase"] != "example" {
			t.Errorf("pkgbase = %v, want example", ae.Details["pkgbase"])
		}
	})

	t.Run("explicitly queried missing record", func(t *testing.T) {
		err := CheckBuildEligibility(BuildPrerequisites{
			Pkgbase:               "example",
			Commit:                testCommit(),
			ApprovalRecordQueried: true,
		})
		ae := requireCodedError(t, err, "review.not_found", 4)
		if ae.Details["commit"] != testCommit() {
			t.Errorf("commit = %v, want %s", ae.Details["commit"], testCommit())
		}
	})

	mustInvalidApproval := func(t *testing.T, err error) {
		t.Helper()
		ae := requireCodedError(t, err, "verification.failed", 5)
		diags, ok := ae.Details["diagnostics"].([]Diagnostic)
		if !ok || len(diags) != 1 {
			t.Fatalf("diagnostics = %#v, want one Diagnostic", ae.Details["diagnostics"])
		}
		d := diags[0]
		if d.Severity != "error" || d.Code != "planner.review.invalid_approval" || d.Stage != "verify" || d.Subject != "example" {
			t.Errorf("diagnostic = %+v, want canonical planner.review.invalid_approval verify diagnostic", d)
		}
	}

	bad := validApproval()
	bad.Schema = ""
	mustInvalidApproval(t, CheckBuildEligibility(BuildPrerequisites{Pkgbase: "example", Commit: testCommit(), Approval: bad}))

	bad = validApproval()
	bad.Pkgbase = "other"
	mustInvalidApproval(t, CheckBuildEligibility(BuildPrerequisites{Pkgbase: "example", Commit: testCommit(), Approval: bad}))

	bad = validApproval()
	bad.Commit = strings.Repeat("b", 40)
	mustInvalidApproval(t, CheckBuildEligibility(BuildPrerequisites{Pkgbase: "example", Commit: testCommit(), Approval: bad}))

	bad = validApproval()
	bad.Files = nil
	mustInvalidApproval(t, CheckBuildEligibility(BuildPrerequisites{Pkgbase: "example", Commit: testCommit(), Approval: bad}))

	bad = validApproval()
	bad.Files[0].Mode = "100777"
	mustInvalidApproval(t, CheckBuildEligibility(BuildPrerequisites{Pkgbase: "example", Commit: testCommit(), Approval: bad}))

	bad = validApproval()
	bad.Files[0].SHA256 = "short"
	mustInvalidApproval(t, CheckBuildEligibility(BuildPrerequisites{Pkgbase: "example", Commit: testCommit(), Approval: bad}))

	bad = validApproval()
	bad.Files[0].Path = "bad\x00path"
	mustInvalidApproval(t, CheckBuildEligibility(BuildPrerequisites{Pkgbase: "example", Commit: testCommit(), Approval: bad}))

	// Current reviewed files differ in content, mode, order, or count.
	changed := append([]ApprovalFile(nil), validApproval().Files...)
	changed[0].SHA256 = strings.Repeat("0", 64)
	mustInvalidApproval(t, CheckBuildEligibility(BuildPrerequisites{
		Pkgbase: "example", Commit: testCommit(), Approval: validApproval(), CurrentFiles: changed,
	}))

	changed = append([]ApprovalFile(nil), validApproval().Files...)
	changed[1].Mode = "100644"
	mustInvalidApproval(t, CheckBuildEligibility(BuildPrerequisites{
		Pkgbase: "example", Commit: testCommit(), Approval: validApproval(), CurrentFiles: changed,
	}))

	reversed := []ApprovalFile{validApproval().Files[1], validApproval().Files[0]}
	mustInvalidApproval(t, CheckBuildEligibility(BuildPrerequisites{
		Pkgbase: "example", Commit: testCommit(), Approval: validApproval(), CurrentFiles: reversed,
	}))

	mustInvalidApproval(t, CheckBuildEligibility(BuildPrerequisites{
		Pkgbase: "example", Commit: testCommit(), Approval: validApproval(),
		CurrentFiles: validApproval().Files[:1],
	}))

	t.Run("invalid operand validation", func(t *testing.T) {
		requireCodedError(t, CheckBuildEligibility(BuildPrerequisites{
			Pkgbase: "bad/name", Commit: testCommit(), Approval: validApproval(),
		}), "usage.invalid_target", 2)
		requireCodedError(t, CheckBuildEligibility(BuildPrerequisites{
			Pkgbase: "example", Commit: "HEAD", Approval: validApproval(),
		}), "usage.invalid_argument", 2)
	})
}

func TestInstallGate(t *testing.T) {
	err := CheckInstallEligibility("example-aur")
	ae := requireCodedError(t, err, "policy.verified_staging_unavailable", 5)
	if ae.Message != "verified root-side staging for AUR/external artifacts is unavailable in v1" {
		t.Errorf("message = %q", ae.Message)
	}
	if ae.Details["pkgbase"] != "example-aur" {
		t.Errorf("pkgbase = %v, want example-aur", ae.Details["pkgbase"])
	}
	if hint, _ := ae.Details["hint"].(string); !strings.Contains(hint, "no local package path is passed to root") {
		t.Errorf("hint = %q", hint)
	}
	// Always fails closed, even without an operand.
	requireCodedError(t, CheckInstallEligibility(""), "policy.verified_staging_unavailable", 5)
}

func TestConvenienceWrappers(t *testing.T) {
	f := &fakeClient{
		searchFn: func(ctx context.Context, query string) ([]aur.Package, error) {
			if ctx == nil {
				return nil, errors.New("nil context was not normalized")
			}
			return []aur.Package{{Name: "foo", PackageBase: "foo", Version: "1"}}, nil
		},
		infoFn: func(ctx context.Context, requested ...string) ([]aur.Package, error) {
			if ctx == nil {
				return nil, errors.New("nil context was not normalized")
			}
			return []aur.Package{{Name: requested[0], PackageBase: "foo-base", Version: "1"}}, nil
		},
	}
	sr, err := Search(nil, f, []string{"foo"})
	if err != nil {
		t.Fatalf("Search wrapper error: %v", err)
	}
	if len(sr.Items) != 1 || sr.Items[0].Name != "foo" {
		t.Fatalf("Search wrapper result = %+v", sr)
	}
	ir, err := Info(nil, f, []string{"foo"})
	if err != nil {
		t.Fatalf("Info wrapper error: %v", err)
	}
	if len(ir.Items) != 1 || ir.Items[0].Name != "foo" {
		t.Fatalf("Info wrapper result = %+v", ir)
	}
	pkgbase, err := ResolvePkgbase(nil, f, "foo")
	if err != nil || pkgbase != "foo-base" {
		t.Fatalf("ResolvePkgbase wrapper = %q, %v; want foo-base", pkgbase, err)
	}
}

func TestMapClientErrorTransportAndRawTextSanitized(t *testing.T) {
	const (
		sentinel = "SECRET-CAUSE-https://aur.example.invalid/rpc/v5/search/secretquerytoken?arg%5B%5D=secrettargettoken"
		secret   = "secretquerytoken"
		target   = "secrettargettoken"
		header   = "SECRET-HEADER"
	)
	cause := errors.New(sentinel + " " + header)

	assertNoLeak := func(t *testing.T, ae *Error) {
		t.Helper()
		raw, err := json.Marshal(struct {
			Message string         `json:"message"`
			Details map[string]any `json:"details"`
		}{Message: ae.Message, Details: ae.Details})
		if err != nil {
			t.Fatalf("marshal mapped error: %v", err)
		}
		text := string(raw)
		for _, leak := range []string{"SECRET", sentinel, secret, target, header, "aur.example.invalid", "arg%5B%5D"} {
			if strings.Contains(text, leak) {
				t.Fatalf("mapped error leaked %q: %s", leak, text)
			}
		}
	}

	tests := []struct {
		name string
		err  error
		code string
		exit int
	}{
		{
			name: "transport error",
			err:  &aur.TransportError{Op: "search", Phase: "connect", Err: cause},
			code: "upstream.failed", exit: 1,
		},
		{
			name: "wrapped transport error",
			err:  fmt.Errorf("outer: %w", &aur.TransportError{Op: "info", Phase: "timeout", Timeout: true, Err: cause}),
			code: "upstream.failed", exit: 1,
		},
		{
			name: "generic error with raw url and query",
			err:  errors.New("request failed for https://aur.example.invalid/rpc/v5/search/" + secret + "?arg%5B%5D=" + target + " " + header),
			code: "upstream.failed", exit: 1,
		},
		{
			name: "unknown api message with body sentinel",
			err:  &aur.APIError{StatusCode: 404, Message: "missing " + target + " at https://aur.example.invalid/" + secret},
			code: "upstream.failed", exit: 1,
		},
		{
			name: "malformed response sentinel",
			err:  &aur.MalformedResponseError{Err: errors.New("bad json " + sentinel)},
			code: "upstream.failed", exit: 1,
		},
		{
			name: "oversized response sentinel cause",
			err:  fmt.Errorf("SECRET %s: %w", secret, aur.ErrResponseTooLarge),
			code: "upstream.failed", exit: 1,
		},
		{
			name: "result limit preserved",
			err:  &aur.ResultLimitError{Limit: MaxSearchResults, Count: MaxSearchResults + 1},
			code: "usage.invalid_argument", exit: 2,
		},
		{
			name: "known api mapping preserved",
			err:  &aur.APIError{StatusCode: 200, Type: "error", Message: "Too many package results."},
			code: "usage.invalid_argument", exit: 2,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ae := mapClientError(tc.err, "search")
			requireCodedError(t, ae, tc.code, tc.exit)
			assertNoLeak(t, ae)
			if ae.Unwrap() == nil {
				t.Error("cause was not preserved")
			}
		})
	}

	t.Run("unknown api mapping keeps status code", func(t *testing.T) {
		ae := mapClientError(&aur.APIError{StatusCode: 404, Message: "missing " + target}, "search")
		requireCodedError(t, ae, "upstream.failed", 1)
		if ae.Details["status_code"] != 404 {
			t.Errorf("status_code = %v, want 404", ae.Details["status_code"])
		}
		if _, ok := ae.Details["upstream_message"]; ok {
			t.Errorf("raw upstream_message detail must not be emitted")
		}
		if ae.Details["operation"] != "search" {
			t.Errorf("operation = %v, want search", ae.Details["operation"])
		}
	})

	t.Run("malformed mapping preserves operation", func(t *testing.T) {
		ae := mapClientError(&aur.MalformedResponseError{Err: errors.New("malformed " + secret)}, "info")
		requireCodedError(t, ae, "upstream.failed", 1)
		if ae.Details["operation"] != "info" {
			t.Errorf("operation = %v, want info", ae.Details["operation"])
		}
		if ae.Details["reason"] == nil {
			t.Errorf("malformed mapping missing bounded reason detail")
		}
	})

	t.Run("service integration does not leak", func(t *testing.T) {
		f := &fakeClient{
			searchFn: func(ctx context.Context, query string) ([]aur.Package, error) {
				return nil, &aur.TransportError{Op: "search", Phase: "body_read", Err: cause}
			},
		}
		_, err := newFakeService(f).Search(context.Background(), []string{"foo"})
		ae := requireCodedError(t, err, "upstream.failed", 1)
		assertNoLeak(t, ae)
		if !errors.Is(ae, cause) {
			t.Errorf("mapped error lost transport cause chain")
		}
	})
}

func TestMapClientErrorCancellation(t *testing.T) {
	const secret = "SECRET-CANCEL-CAUSE"
	canceled := []struct {
		name string
		err  error
	}{
		{name: "context canceled", err: context.Canceled},
		{name: "context deadline", err: context.DeadlineExceeded},
		{name: "wrapped canceled", err: fmt.Errorf("outer %s: %w", secret, context.Canceled)},
		{name: "wrapped deadline", err: fmt.Errorf("outer %s: %w", secret, context.DeadlineExceeded)},
		{name: "joined canceled", err: errors.Join(context.Canceled, errors.New(secret))},
	}
	for _, tc := range canceled {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeClient{
				searchFn: func(ctx context.Context, query string) ([]aur.Package, error) {
					return nil, tc.err
				},
			}
			_, err := newFakeService(f).Search(context.Background(), []string{"foo"})
			ae := requireCodedError(t, err, "cancelled", 5)
			raw, marshalErr := json.Marshal(struct {
				Message string         `json:"message"`
				Details map[string]any `json:"details"`
			}{Message: ae.Message, Details: ae.Details})
			if marshalErr != nil {
				t.Fatalf("marshal mapped error: %v", marshalErr)
			}
			if strings.Contains(string(raw), secret) {
				t.Fatalf("cancelled mapping leaked raw cause text: %s", raw)
			}
			if ae.Details["operation"] != "search" {
				t.Errorf("operation = %v, want search", ae.Details["operation"])
			}
			if !errors.Is(ae, context.Canceled) && !errors.Is(ae, context.DeadlineExceeded) {
				t.Errorf("cancelled mapping lost context cause chain: %v", err)
			}
		})
	}

	t.Run("info cancellation operation", func(t *testing.T) {
		f := &fakeClient{
			infoFn: func(ctx context.Context, requested ...string) ([]aur.Package, error) {
				return nil, context.Canceled
			},
		}
		_, err := newFakeService(f).Info(context.Background(), []string{"foo"})
		ae := requireCodedError(t, err, "cancelled", 5)
		if ae.Details["operation"] != "info" {
			t.Errorf("operation = %v, want info", ae.Details["operation"])
		}
	})

	t.Run("client internal timeout with nil ctx error is transport not cancelled", func(t *testing.T) {
		f := &fakeClient{
			searchFn: func(ctx context.Context, query string) ([]aur.Package, error) {
				return nil, &aur.TransportError{
					Op:      "search",
					Phase:   "timeout",
					Timeout: true,
					Err:     context.DeadlineExceeded,
				}
			},
		}
		_, err := newFakeService(f).Search(context.Background(), []string{"foo"})
		ae := requireCodedError(t, err, "upstream.failed", 1)
		if ae.Details["operation"] != "search" {
			t.Errorf("operation = %v, want search", ae.Details["operation"])
		}
	})

	t.Run("api error takes precedence over embedded text", func(t *testing.T) {
		f := &fakeClient{
			searchFn: func(ctx context.Context, query string) ([]aur.Package, error) {
				return nil, &aur.APIError{StatusCode: 503, Type: "error", Message: "upstream unavailable"}
			},
		}
		_, err := newFakeService(f).Search(context.Background(), []string{"foo"})
		ae := requireCodedError(t, err, "upstream.failed", 1)
		if ae.Details["status_code"] != 503 {
			t.Errorf("status_code = %v, want 503", ae.Details["status_code"])
		}
	})
}
