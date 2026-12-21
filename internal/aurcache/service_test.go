package aurcache_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pscku/internal/aur"
	"pscku/internal/aurcache"
	"pscku/internal/aurmeta"
	"pscku/internal/cache"
)

type svcFakeAUR struct {
	searchCalls []string
	infoCalls   [][]string
	searchFn    func(ctx context.Context, query string) ([]aur.Package, error)
	infoFn      func(ctx context.Context, names []string) ([]aur.Package, error)
}

func (f *svcFakeAUR) Search(ctx context.Context, query string) ([]aur.Package, error) {
	f.searchCalls = append(f.searchCalls, query)
	if f.searchFn == nil {
		return nil, fmt.Errorf("unexpected Search(%q)", query)
	}
	return f.searchFn(ctx, query)
}

func (f *svcFakeAUR) Info(ctx context.Context, names ...string) ([]aur.Package, error) {
	cp := append([]string(nil), names...)
	f.infoCalls = append(f.infoCalls, cp)
	if f.infoFn == nil {
		return nil, fmt.Errorf("unexpected Info(%v)", names)
	}
	return f.infoFn(ctx, cp)
}

func svcRequireAurmetaError(t *testing.T, err error, code string, exit int) *aurmeta.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected aurmeta error %s, got nil", code)
	}
	var ae *aurmeta.Error
	if !errors.As(err, &ae) {
		t.Fatalf("error type %T (%v), want *aurmeta.Error code %s", err, err, code)
	}
	if ae.ErrorCode != code || ae.ExitStatus != exit {
		t.Fatalf("error = code %q exit %d, want %q exit %d (err %v)", ae.ErrorCode, ae.ExitStatus, code, exit, err)
	}
	return ae
}

func svcRequireFreshness(t *testing.T, res []aurmeta.DataFreshness, offline, stale bool, fetched string, age *int64) {
	t.Helper()
	if len(res) != 1 {
		t.Fatalf("freshness len = %d, want 1", len(res))
	}
	f := res[0]
	if !f.Source.IsAUR() {
		t.Fatalf("freshness source = %+v", f.Source)
	}
	if f.Revision != nil {
		t.Fatalf("freshness revision = %#v, want nil", f.Revision)
	}
	if f.Offline != offline || f.Stale != stale {
		t.Fatalf("freshness offline/stale = %v/%v, want %v/%v", f.Offline, f.Stale, offline, stale)
	}
	if fetched == "" {
		if f.FetchedAt != nil {
			t.Fatalf("freshness fetched_at = %v, want nil", *f.FetchedAt)
		}
	} else {
		if f.FetchedAt == nil || *f.FetchedAt != fetched {
			t.Fatalf("freshness fetched_at = %v, want %q", f.FetchedAt, fetched)
		}
	}
	if age == nil {
		if f.AgeSeconds != nil {
			t.Fatalf("freshness age = %d, want nil", *f.AgeSeconds)
		}
	} else {
		if f.AgeSeconds == nil || *f.AgeSeconds != *age {
			t.Fatalf("freshness age = %v, want %d", f.AgeSeconds, *age)
		}
	}
}

func svcAge(n int64) *int64 { return &n }

func svcTimeStr(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func svcSearchRows(version string, names ...string) []aur.Package {
	rows := make([]aur.Package, 0, len(names))
	for _, name := range names {
		rows = append(rows, aur.Package{
			Name:        name,
			PackageBase: name,
			Version:     version,
			Description: "desc " + name,
		})
	}
	return rows
}

func TestServiceSearchTTLHitTouchAndRefresh(t *testing.T) {
	now := scBaseTime
	clock := func() time.Time { return now }
	st, root, _, _ := scNewStore(t, nil, clock)
	fake := &svcFakeAUR{}
	version := "1-1"
	fake.searchFn = func(ctx context.Context, q string) ([]aur.Package, error) {
		return svcSearchRows(version, "alpha"), nil
	}
	svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
	ctx := context.Background()

	res, err := svc.Search(ctx, []string{"alpha"})
	if err != nil {
		t.Fatalf("first search: %v", err)
	}
	if len(fake.searchCalls) != 1 || fake.searchCalls[0] != "alpha" {
		t.Fatalf("client calls = %v", fake.searchCalls)
	}
	if len(res.Items) != 1 || res.Items[0].Name != "alpha" || res.Items[0].Version != "1-1" {
		t.Fatalf("items = %+v", res.Items)
	}
	svcRequireFreshness(t, res.Freshness, false, false, svcTimeStr(scBaseTime), svcAge(0))
	key, _ := aurcache.SearchKey("alpha")
	loaded, err := st.Load(ctx, aurcache.OpSearch, key)
	if err != nil {
		t.Fatalf("Load committed entry: %v", err)
	}
	if !loaded.Entry.FetchedAt.Equal(scBaseTime) || !loaded.Entry.LastUsedAt.Equal(scBaseTime) {
		t.Fatalf("entry times = %+v", loaded.Entry)
	}

	// 59s: fresh hit, no network, no touch (<60s last_used age).
	now = scBaseTime.Add(59 * time.Second)
	res, err = svc.Search(ctx, []string{"alpha"})
	if err != nil {
		t.Fatalf("search +59: %v", err)
	}
	if len(fake.searchCalls) != 1 {
		t.Fatalf("fresh hit called client: %v", fake.searchCalls)
	}
	svcRequireFreshness(t, res.Freshness, false, false, svcTimeStr(scBaseTime), svcAge(59))
	loaded, _ = st.Load(ctx, aurcache.OpSearch, key)
	if !loaded.Entry.LastUsedAt.Equal(scBaseTime) {
		t.Fatalf("touch happened before 60s: %+v", loaded.Entry)
	}

	// 60s: fresh hit, touch eligible at boundary.
	now = scBaseTime.Add(60 * time.Second)
	res, err = svc.Search(ctx, []string{"alpha"})
	if err != nil {
		t.Fatalf("search +60: %v", err)
	}
	if len(fake.searchCalls) != 1 {
		t.Fatalf("fresh hit at 60s called client")
	}
	svcRequireFreshness(t, res.Freshness, false, false, svcTimeStr(scBaseTime), svcAge(60))
	loaded, _ = st.Load(ctx, aurcache.OpSearch, key)
	if !loaded.Entry.FetchedAt.Equal(scBaseTime) || !loaded.Entry.LastUsedAt.Equal(scBaseTime.Add(60*time.Second)) {
		t.Fatalf("touch at 60s entry = %+v", loaded.Entry)
	}

	// 299s remains fresh.
	now = scBaseTime.Add(299 * time.Second)
	res, err = svc.Search(ctx, []string{"alpha"})
	if err != nil {
		t.Fatalf("search +299: %v", err)
	}
	if len(fake.searchCalls) != 1 {
		t.Fatalf("299s treated as expired")
	}
	svcRequireFreshness(t, res.Freshness, false, false, svcTimeStr(scBaseTime), svcAge(299))

	// 300s is expired and refreshes.
	now = scBaseTime.Add(300 * time.Second)
	version = "2-1"
	res, err = svc.Search(ctx, []string{"alpha"})
	if err != nil {
		t.Fatalf("search +300: %v", err)
	}
	if len(fake.searchCalls) != 2 || fake.searchCalls[1] != "alpha" {
		t.Fatalf("300s did not refresh: %v", fake.searchCalls)
	}
	if len(res.Items) != 1 || res.Items[0].Version != "2-1" {
		t.Fatalf("refreshed items = %+v", res.Items)
	}
	svcRequireFreshness(t, res.Freshness, false, false, svcTimeStr(scBaseTime.Add(300*time.Second)), svcAge(0))
	loaded, _ = st.Load(ctx, aurcache.OpSearch, key)
	if !loaded.Entry.FetchedAt.Equal(scBaseTime.Add(300*time.Second)) ||
		!loaded.Entry.LastUsedAt.Equal(scBaseTime.Add(300*time.Second)) {
		t.Fatalf("refreshed entry = %+v", loaded.Entry)
	}
	_ = root
}

func TestServiceSearchMultiTermOrderIntersectionAndEmpty(t *testing.T) {
	ctx := context.Background()
	t.Run("order duplicates and intersection from first term", func(t *testing.T) {
		now := scBaseTime
		clock := func() time.Time { return now }
		st, _, _, _ := scNewStore(t, nil, clock)
		fake := &svcFakeAUR{}
		fake.searchFn = func(ctx context.Context, q string) ([]aur.Package, error) {
			switch q {
			case "alpha":
				return []aur.Package{
					{Name: "b", Version: "from-alpha", Description: "B"},
					{Name: "a", Version: "from-alpha", Description: "A"},
				}, nil
			case "beta":
				return []aur.Package{
					{Name: "b", Version: "from-beta", Description: "B"},
					{Name: "c", Version: "from-beta", Description: "C"},
				}, nil
			}
			return nil, errors.New("unexpected query")
		}
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		res, err := svc.Search(ctx, []string{"alpha", "beta", "alpha"})
		if err != nil {
			t.Fatalf("multi-term search: %v", err)
		}
		wantCalls := []string{"alpha", "beta", "alpha"}
		if len(fake.searchCalls) != len(wantCalls) {
			t.Fatalf("calls = %v, want %v", fake.searchCalls, wantCalls)
		}
		for i := range wantCalls {
			if fake.searchCalls[i] != wantCalls[i] {
				t.Fatalf("call[%d] = %q, want %q", i, fake.searchCalls[i], wantCalls[i])
			}
		}
		if len(res.Items) != 1 || res.Items[0].Name != "b" || res.Items[0].Version != "from-alpha" {
			t.Fatalf("intersection items = %+v", res.Items)
		}
		// Only unique keys were committed once each.
		ka, _ := aurcache.SearchKey("alpha")
		kb, _ := aurcache.SearchKey("beta")
		if _, err := st.Load(ctx, aurcache.OpSearch, ka); err != nil {
			t.Fatalf("alpha entry missing: %v", err)
		}
		if _, err := st.Load(ctx, aurcache.OpSearch, kb); err != nil {
			t.Fatalf("beta entry missing: %v", err)
		}
		svcRequireFreshness(t, res.Freshness, false, false, svcTimeStr(scBaseTime), svcAge(0))
	})

	t.Run("non-empty snapshots cached even when intersection empty", func(t *testing.T) {
		now := scBaseTime
		clock := func() time.Time { return now }
		st, _, _, _ := scNewStore(t, nil, clock)
		// Prepopulate alpha at base-100 with a matching old snapshot.
		alphaKey, _ := aurcache.SearchKey("alpha")
		alphaSnap, _, _ := scSnapshot(t, aurcache.OpSearch, []aur.Package{{Name: "a", Version: "1", Description: "A"}})
		if _, err := st.Commit(ctx, aurcache.OpSearch, alphaKey, alphaSnap, scBaseTime.Add(-100*time.Second)); err != nil {
			t.Fatalf("seed alpha: %v", err)
		}
		fake := &svcFakeAUR{}
		fake.searchFn = func(ctx context.Context, q string) ([]aur.Package, error) {
			if q != "beta" {
				return nil, errors.New("unexpected")
			}
			return svcSearchRows("1", "c"), nil
		}
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		res, err := svc.Search(ctx, []string{"alpha", "beta"})
		if err != nil {
			t.Fatalf("empty intersection search: %v", err)
		}
		if len(fake.searchCalls) != 1 || fake.searchCalls[0] != "beta" {
			t.Fatalf("calls = %v (alpha should be fresh hit)", fake.searchCalls)
		}
		if len(res.Items) != 0 {
			t.Fatalf("items = %+v, want empty", res.Items)
		}
		// Freshness aggregates the cached alpha snapshot, not synthetic age 0.
		svcRequireFreshness(t, res.Freshness, false, false, svcTimeStr(scBaseTime.Add(-100*time.Second)), svcAge(100))
		betaKey, _ := aurcache.SearchKey("beta")
		if _, err := st.Load(ctx, aurcache.OpSearch, betaKey); err != nil {
			t.Fatalf("beta non-empty snapshot not cached: %v", err)
		}
	})

	t.Run("all empty live search synthesizes fresh empty result", func(t *testing.T) {
		now := scBaseTime
		clock := func() time.Time { return now }
		st, root, _, _ := scNewStore(t, nil, clock)
		fake := &svcFakeAUR{}
		fake.searchFn = func(ctx context.Context, q string) ([]aur.Package, error) {
			return nil, nil
		}
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		res, err := svc.Search(ctx, []string{"zz"})
		if err != nil {
			t.Fatalf("empty live search: %v", err)
		}
		if len(res.Items) != 0 {
			t.Fatalf("items = %+v, want empty", res.Items)
		}
		svcRequireFreshness(t, res.Freshness, false, false, svcTimeStr(scBaseTime), svcAge(0))
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("empty search created cache state: %v", err)
		}
	})
}

func TestServiceSearchFallbackAndNonTransport(t *testing.T) {
	ctx := context.Background()
	setupCached := func(t *testing.T, fetched time.Time) (*aurcache.Store, string, *svcFakeAUR, func() time.Time, *time.Time) {
		t.Helper()
		now := fetched
		clock := func() time.Time { return now }
		st, root, _, _ := scNewStore(t, nil, clock)
		key, _ := aurcache.SearchKey("alpha")
		snap, _, _ := scSnapshot(t, aurcache.OpSearch, []aur.Package{{Name: "alpha", Version: "1-1", Description: "cached"}})
		if _, err := st.Commit(ctx, aurcache.OpSearch, key, snap, fetched); err != nil {
			t.Fatalf("seed entry: %v", err)
		}
		fake := &svcFakeAUR{}
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		_ = svc
		return st, root, fake, clock, &now
	}

	t.Run("transport fallback expired entry no rewrite", func(t *testing.T) {
		st, root, fake, clock, nowp := setupCached(t, scBaseTime)
		*nowp = scBaseTime.Add(400 * time.Second)
		fake.searchFn = func(ctx context.Context, q string) ([]aur.Package, error) {
			return nil, &aur.TransportError{Op: "search", Phase: "connect", Err: errors.New("SECRET-TRANSPORT")}
		}
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		before := scTreeSnapshot(t, root)
		res, err := svc.Search(ctx, []string{"alpha"})
		if err != nil {
			t.Fatalf("fallback search: %v", err)
		}
		if len(res.Items) != 1 || res.Items[0].Description == nil || *res.Items[0].Description != "cached" {
			t.Fatalf("fallback items = %+v", res.Items)
		}
		svcRequireFreshness(t, res.Freshness, false, true, svcTimeStr(scBaseTime), svcAge(400))
		if len(fake.searchCalls) != 1 {
			t.Fatalf("calls = %v", fake.searchCalls)
		}
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("fallback modified cache tree")
		}
	})

	t.Run("transport fallback clock rollback age null and no touch", func(t *testing.T) {
		st, root, fake, clock, nowp := setupCached(t, scBaseTime)
		*nowp = scBaseTime.Add(-10 * time.Second)
		fake.searchFn = func(ctx context.Context, q string) ([]aur.Package, error) {
			return nil, &aur.TransportError{Op: "search", Phase: "timeout", Timeout: true}
		}
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		before := scTreeSnapshot(t, root)
		res, err := svc.Search(ctx, []string{"alpha"})
		if err != nil {
			t.Fatalf("rollback fallback: %v", err)
		}
		svcRequireFreshness(t, res.Freshness, false, true, svcTimeStr(scBaseTime), nil)
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("rollback fallback modified cache tree")
		}
	})

	t.Run("transport without stale maps upstream failed", func(t *testing.T) {
		now := scBaseTime
		clock := func() time.Time { return now }
		st, root, _, _ := scNewStore(t, nil, clock)
		fake := &svcFakeAUR{}
		fake.searchFn = func(ctx context.Context, q string) ([]aur.Package, error) {
			return nil, &aur.TransportError{Op: "search", Phase: "dns", Err: errors.New("SECRET-CAUSE")}
		}
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		_, err := svc.Search(ctx, []string{"alpha"})
		ae := svcRequireAurmetaError(t, err, "upstream.failed", 1)
		if ae.Details["operation"] != "search" {
			t.Fatalf("details = %#v", ae.Details)
		}
		if strings.Contains(err.Error(), "SECRET-CAUSE") || strings.Contains(err.Error(), "alpha") {
			t.Fatalf("error leaked cause/term: %q", err.Error())
		}
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed fetch created cache root: %v", err)
		}
	})

	t.Run("non-transport never falls back or writes", func(t *testing.T) {
		cases := []struct {
			name string
			err  error
			code string
			exit int
		}{
			{"api error", &aur.APIError{StatusCode: 500, Type: "error", Message: "SECRET-API"}, "upstream.failed", 1},
			{"malformed", &aur.MalformedResponseError{Err: errors.New("SECRET-PARSE")}, "upstream.failed", 1},
			{"too large", aur.ErrResponseTooLarge, "upstream.failed", 1},
			{"generic", errors.New("SECRET-GENERIC"), "upstream.failed", 1},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				st, root, fake, clock, nowp := setupCached(t, scBaseTime)
				*nowp = scBaseTime.Add(400 * time.Second)
				fake.searchFn = func(ctx context.Context, q string) ([]aur.Package, error) {
					return nil, tc.err
				}
				svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
				before := scTreeSnapshot(t, root)
				_, err := svc.Search(ctx, []string{"alpha"})
				svcRequireAurmetaError(t, err, tc.code, tc.exit)
				if after := scTreeSnapshot(t, root); after != before {
					t.Fatalf("non-transport failure modified cache tree")
				}
				if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "alpha") {
					t.Fatalf("non-transport error leaked content: %q", err.Error())
				}
			})
		}
	})

	t.Run("cancellation never falls back", func(t *testing.T) {
		st, root, fake, clock, nowp := setupCached(t, scBaseTime)
		*nowp = scBaseTime.Add(400 * time.Second)
		fake.searchFn = func(ctx context.Context, q string) ([]aur.Package, error) {
			return nil, context.Canceled
		}
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		before := scTreeSnapshot(t, root)
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		_, err := svc.Search(cctx, []string{"alpha"})
		svcRequireAurmetaError(t, err, "cancelled", 5)
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("cancelled search modified cache tree")
		}
	})

	t.Run("corrupt stale entry is not fallback", func(t *testing.T) {
		st, root, fake, clock, nowp := setupCached(t, scBaseTime)
		*nowp = scBaseTime.Add(400 * time.Second)
		key, _ := aurcache.SearchKey("alpha")
		entryPath := filepath.Join(root, "entries", "aur-rpc", key+".json")
		scWriteExact(t, entryPath, []byte("{bad"), 0o600)
		fake.searchFn = func(ctx context.Context, q string) ([]aur.Package, error) {
			return nil, &aur.TransportError{Op: "search", Phase: "connect"}
		}
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		before := scTreeSnapshot(t, root)
		_, err := svc.Search(ctx, []string{"alpha"})
		svcRequireAurmetaError(t, err, "upstream.failed", 1)
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("transport with corrupt stale entry modified tree")
		}
	})

	t.Run("search result cap 501 maps usage", func(t *testing.T) {
		now := scBaseTime
		clock := func() time.Time { return now }
		st, root, _, _ := scNewStore(t, nil, clock)
		rows := make([]aur.Package, 501)
		for i := range rows {
			rows[i] = aur.Package{Name: fmt.Sprintf("pkg-%04d", i), Version: "1-1"}
		}
		fake := &svcFakeAUR{}
		fake.searchFn = func(ctx context.Context, q string) ([]aur.Package, error) { return rows, nil }
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		_, err := svc.Search(ctx, []string{"alpha"})
		ae := svcRequireAurmetaError(t, err, "usage.invalid_argument", 2)
		if ae.Details["limit"] != aurmeta.MaxSearchResults || ae.Details["count"] != 501 {
			t.Fatalf("cap details = %#v", ae.Details)
		}
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("oversize search wrote cache")
		}
	})

	t.Run("offline invalid term validation before I/O", func(t *testing.T) {
		st, root, _, _ := scNewStore(t, nil, scFixedNow(scBaseTime))
		fake := &svcFakeAUR{}
		svc := aurcache.NewService(st, fake, scFixedNow(scBaseTime), aurcache.ServiceOptions{Offline: true, CacheWrites: true})
		for _, terms := range [][]string{{}, {"a"}, {"-bad"}} {
			_, err := svc.Search(ctx, terms)
			if err == nil {
				t.Fatalf("invalid terms %v accepted", terms)
			}
			var me *aurmeta.Error
			if !errors.As(err, &me) || !strings.HasPrefix(me.ErrorCode, "usage.") {
				t.Fatalf("invalid terms error = %T %v", err, err)
			}
		}
		if len(fake.searchCalls) != 0 {
			t.Fatalf("invalid terms called client: %v", fake.searchCalls)
		}
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid terms created cache root")
		}
	})
}

func TestServiceOfflineReplayZeroWriteAndErrors(t *testing.T) {
	ctx := context.Background()
	seedSearch := func(t *testing.T, fetched time.Time) (*aurcache.Store, string, *svcFakeAUR, func() time.Time) {
		t.Helper()
		now := fetched
		clock := func() time.Time { return now }
		st, root, _, _ := scNewStore(t, nil, clock)
		key, _ := aurcache.SearchKey("alpha")
		snap, _, _ := scSnapshot(t, aurcache.OpSearch, []aur.Package{{Name: "alpha", Version: "1-1", Description: "cached"}})
		if _, err := st.Commit(ctx, aurcache.OpSearch, key, snap, fetched); err != nil {
			t.Fatalf("seed search: %v", err)
		}
		return st, root, &svcFakeAUR{}, clock
	}
	t.Run("search replay zero writes and zero client", func(t *testing.T) {
		st, root, fake, clock := seedSearch(t, scBaseTime)
		now := scBaseTime.Add(400 * time.Second)
		_ = now
		// Override clock for Service via fixed later time.
		svcClock := scFixedNow(scBaseTime.Add(400 * time.Second))
		svc := aurcache.NewService(st, fake, svcClock, aurcache.ServiceOptions{Offline: true, CacheWrites: true})
		before := scTreeSnapshot(t, root)
		res, err := svc.Search(ctx, []string{"alpha", "alpha"})
		if err != nil {
			t.Fatalf("offline search: %v", err)
		}
		if len(res.Items) != 1 || res.Items[0].Name != "alpha" {
			t.Fatalf("items = %+v", res.Items)
		}
		svcRequireFreshness(t, res.Freshness, true, true, svcTimeStr(scBaseTime), svcAge(400))
		if len(fake.searchCalls) != 0 {
			t.Fatalf("offline search called client: %v", fake.searchCalls)
		}
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("offline search modified cache tree")
		}
		_ = clock
	})

	t.Run("info replay zero writes and zero client", func(t *testing.T) {
		now := scBaseTime
		clock := func() time.Time { return now }
		st, root, _, _ := scNewStore(t, nil, clock)
		key, _ := aurcache.InfoBatchKey([]string{"alpha"})
		snap, _, _ := scSnapshot(t, aurcache.OpInfo, []aur.Package{{Name: "alpha", Version: "1-1", Description: "info"}})
		if _, err := st.Commit(ctx, aurcache.OpInfo, key, snap, scBaseTime); err != nil {
			t.Fatalf("seed info: %v", err)
		}
		fake := &svcFakeAUR{}
		svc := aurcache.NewService(st, fake, scFixedNow(scBaseTime.Add(100*time.Second)), aurcache.ServiceOptions{Offline: true, CacheWrites: true})
		before := scTreeSnapshot(t, root)
		res, err := svc.Info(ctx, []string{"alpha"})
		if err != nil {
			t.Fatalf("offline info: %v", err)
		}
		if len(res.Items) != 1 || res.Items[0].Name != "alpha" || res.Items[0].Installed {
			t.Fatalf("info items = %+v", res.Items)
		}
		svcRequireFreshness(t, res.Freshness, true, true, svcTimeStr(scBaseTime), svcAge(100))
		if len(fake.infoCalls) != 0 {
			t.Fatalf("offline info called client")
		}
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("offline info modified cache tree")
		}
	})

	t.Run("offline missing and corrupt are metadata_unavailable", func(t *testing.T) {
		st, root, fake, _ := seedSearch(t, scBaseTime)
		svc := aurcache.NewService(st, fake, scFixedNow(scBaseTime.Add(10*time.Second)), aurcache.ServiceOptions{Offline: true, CacheWrites: true})
		_, err := svc.Search(ctx, []string{"missingtarget"})
		ae := svcRequireAurmetaError(t, err, "offline.metadata_unavailable", 3)
		if ae.Details["operation"] != "aur.search" || ae.Details["offline"] != true {
			t.Fatalf("offline details = %#v", ae.Details)
		}
		if strings.Contains(fmt.Sprintf("%v %#v", err, ae.Details), "missingtarget") {
			t.Fatalf("offline error leaked term: %v %#v", err, ae.Details)
		}
		// Corrupt blob content maps offline.metadata_unavailable with no writes.
		key, _ := aurcache.SearchKey("alpha")
		loaded, err := st.Load(ctx, aurcache.OpSearch, key)
		if err != nil {
			t.Fatal(err)
		}
		blobPath := scBlobPath(root, loaded.Entry.Digest)
		if err := os.Chmod(blobPath, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(blobPath, []byte("corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(blobPath, 0o400); err != nil {
			t.Fatal(err)
		}
		before := scTreeSnapshot(t, root)
		_, err = svc.Search(ctx, []string{"alpha"})
		ae = svcRequireAurmetaError(t, err, "offline.metadata_unavailable", 3)
		if ae.Details["operation"] != "aur.search" || ae.Details["offline"] != true {
			t.Fatalf("corrupt offline details = %#v", ae.Details)
		}
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("corrupt offline read modified tree")
		}
		if len(fake.searchCalls) != 0 {
			t.Fatalf("offline corrupt search called client")
		}
	})

	t.Run("offline unsafe layout is permission error", func(t *testing.T) {
		st, root, fake, _ := seedSearch(t, scBaseTime)
		key, _ := aurcache.SearchKey("alpha")
		loaded, _ := st.Load(ctx, aurcache.OpSearch, key)
		blobPath := scBlobPath(root, loaded.Entry.Digest)
		if err := os.Chmod(blobPath, 0o600); err != nil {
			t.Fatal(err)
		}
		svc := aurcache.NewService(st, fake, scFixedNow(scBaseTime.Add(10*time.Second)), aurcache.ServiceOptions{Offline: true, CacheWrites: true})
		_, err := svc.Search(ctx, []string{"alpha"})
		scRequireErrorCode(t, err, "environment.permission", 3)
		if !errors.Is(err, aurcache.ErrUnsafeLayout) {
			t.Fatalf("unsafe offline err = %v, want ErrUnsafeLayout", err)
		}
	})

	t.Run("offline absent cache leaves no state", func(t *testing.T) {
		st, root, _, _ := scNewStore(t, nil, scFixedNow(scBaseTime))
		fake := &svcFakeAUR{}
		svc := aurcache.NewService(st, fake, scFixedNow(scBaseTime), aurcache.ServiceOptions{Offline: true, CacheWrites: true})
		_, err := svc.Search(ctx, []string{"alpha"})
		svcRequireAurmetaError(t, err, "offline.metadata_unavailable", 3)
		if len(fake.searchCalls) != 0 {
			t.Fatalf("offline absent called client")
		}
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("offline absent created cache root: %v", err)
		}
	})

	t.Run("offline cached info resolution missing and ambiguous", func(t *testing.T) {
		// Missing target resolved from a valid cached snapshot.
		now := scBaseTime
		clock := func() time.Time { return now }
		st, root, _, _ := scNewStore(t, nil, clock)
		key, _ := aurcache.InfoBatchKey([]string{"alpha"})
		snapMissing, _, _ := scSnapshot(t, aurcache.OpInfo, []aur.Package{{Name: "beta", Version: "1-1"}})
		if _, err := st.Commit(ctx, aurcache.OpInfo, key, snapMissing, scBaseTime); err != nil {
			t.Fatal(err)
		}
		fake := &svcFakeAUR{}
		svc := aurcache.NewService(st, fake, scFixedNow(scBaseTime.Add(time.Second)), aurcache.ServiceOptions{Offline: true, CacheWrites: true})
		before := scTreeSnapshot(t, root)
		_, err := svc.Info(ctx, []string{"alpha"})
		svcRequireAurmetaError(t, err, "package.not_found", 4)
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("offline package.not_found modified tree")
		}

		// Ambiguous target resolved from a valid cached info snapshot.
		ambSnap, _, _ := scSnapshot(t, aurcache.OpInfo, []aur.Package{
			{Name: "alpha", PackageBase: "base-b", Version: "1-1"},
			{Name: "alpha", PackageBase: "base-a", Version: "1-1"},
		})
		if _, err := st.Commit(ctx, aurcache.OpInfo, key, ambSnap, scBaseTime); err != nil {
			t.Fatal(err)
		}
		before = scTreeSnapshot(t, root)
		_, err = svc.Info(ctx, []string{"alpha"})
		ae := svcRequireAurmetaError(t, err, "choice.required", 5)
		cands, _ := ae.Details["candidates"].([]string)
		if len(cands) != 2 || cands[0] != "base-a" || cands[1] != "base-b" {
			t.Fatalf("candidates = %#v", ae.Details["candidates"])
		}
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("offline choice.required modified tree")
		}
		if len(fake.infoCalls) != 0 {
			t.Fatalf("offline resolution called client")
		}
	})

	t.Run("offline info missing cache is metadata_unavailable", func(t *testing.T) {
		st, root, _, _ := scNewStore(t, nil, scFixedNow(scBaseTime))
		fake := &svcFakeAUR{}
		svc := aurcache.NewService(st, fake, scFixedNow(scBaseTime), aurcache.ServiceOptions{Offline: true})
		_, err := svc.Info(ctx, []string{"alpha"})
		ae := svcRequireAurmetaError(t, err, "offline.metadata_unavailable", 3)
		if ae.Details["operation"] != "aur.info" || ae.Details["offline"] != true {
			t.Fatalf("details = %#v", ae.Details)
		}
		if strings.Contains(fmt.Sprintf("%v %#v", err, ae.Details), "alpha") {
			t.Fatalf("offline info error leaked target")
		}
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("offline info missing created cache root")
		}
	})

	t.Run("offline corrupt info entry", func(t *testing.T) {
		now := scBaseTime
		clock := func() time.Time { return now }
		st, root, _, _ := scNewStore(t, nil, clock)
		key, _ := aurcache.InfoBatchKey([]string{"alpha"})
		snap, _, _ := scSnapshot(t, aurcache.OpInfo, []aur.Package{{Name: "alpha", Version: "1-1"}})
		if _, err := st.Commit(ctx, aurcache.OpInfo, key, snap, scBaseTime); err != nil {
			t.Fatal(err)
		}
		scWriteExact(t, filepath.Join(root, "entries", "aur-rpc", key+".json"), []byte("{bad"), 0o600)
		fake := &svcFakeAUR{}
		svc := aurcache.NewService(st, fake, scFixedNow(scBaseTime), aurcache.ServiceOptions{Offline: true})
		before := scTreeSnapshot(t, root)
		_, err := svc.Info(ctx, []string{"alpha"})
		ae := svcRequireAurmetaError(t, err, "offline.metadata_unavailable", 3)
		if ae.Details["operation"] != "aur.info" || ae.Details["offline"] != true {
			t.Fatalf("details = %#v", ae.Details)
		}
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("offline corrupt info modified tree")
		}
	})
}

func TestServiceCacheWritesFalseReadOnlyAndLiveFetch(t *testing.T) {
	ctx := context.Background()
	t.Run("existing cache read-only no touch and live fetch skips writes", func(t *testing.T) {
		now := scBaseTime
		clock := func() time.Time { return now }
		st, root, _, _ := scNewStore(t, nil, clock)
		key, _ := aurcache.SearchKey("alpha")
		snap, _, _ := scSnapshot(t, aurcache.OpSearch, []aur.Package{{Name: "alpha", Version: "1-1", Description: "old"}})
		if _, err := st.Commit(ctx, aurcache.OpSearch, key, snap, scBaseTime); err != nil {
			t.Fatal(err)
		}
		fake := &svcFakeAUR{}
		fake.searchFn = func(ctx context.Context, q string) ([]aur.Package, error) {
			return []aur.Package{{Name: "alpha", Version: "2-1", Description: "new"}}, nil
		}
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: false})

		now = scBaseTime.Add(299 * time.Second)
		before := scTreeSnapshot(t, root)
		res, err := svc.Search(ctx, []string{"alpha"})
		if err != nil {
			t.Fatalf("read-only fresh hit: %v", err)
		}
		if len(fake.searchCalls) != 0 {
			t.Fatalf("fresh hit called client")
		}
		if res.Items[0].Version != "1-1" {
			t.Fatalf("items = %+v", res.Items)
		}
		svcRequireFreshness(t, res.Freshness, false, false, svcTimeStr(scBaseTime), svcAge(299))
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("CacheWrites:false fresh hit modified cache tree")
		}

		now = scBaseTime.Add(300 * time.Second)
		before = scTreeSnapshot(t, root)
		res, err = svc.Search(ctx, []string{"alpha"})
		if err != nil {
			t.Fatalf("read-only live fetch: %v", err)
		}
		if len(fake.searchCalls) != 1 {
			t.Fatalf("expired read-only search calls = %v", fake.searchCalls)
		}
		if len(res.Items) != 1 || res.Items[0].Version != "2-1" {
			t.Fatalf("live items = %+v", res.Items)
		}
		svcRequireFreshness(t, res.Freshness, false, false, svcTimeStr(scBaseTime.Add(300*time.Second)), svcAge(0))
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("CacheWrites:false live fetch modified cache tree")
		}
		loaded, err := st.Load(ctx, aurcache.OpSearch, key)
		if err != nil || loaded.Snapshot.Items[0].Version != "1-1" {
			t.Fatalf("read-only live fetch changed entry: %+v err=%v", loaded, err)
		}
	})

	t.Run("absent cache live search/info creates nothing", func(t *testing.T) {
		now := scBaseTime
		clock := func() time.Time { return now }
		st, root, _, _ := scNewStore(t, nil, clock)
		fake := &svcFakeAUR{}
		fake.searchFn = func(ctx context.Context, q string) ([]aur.Package, error) {
			return svcSearchRows("1-1", "alpha"), nil
		}
		fake.infoFn = func(ctx context.Context, names []string) ([]aur.Package, error) {
			return svcSearchRows("1-1", names...), nil
		}
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: false})
		if _, err := svc.Search(ctx, []string{"alpha"}); err != nil {
			t.Fatalf("read-only search miss: %v", err)
		}
		if _, err := svc.Info(ctx, []string{"alpha"}); err != nil {
			t.Fatalf("read-only info miss: %v", err)
		}
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("CacheWrites:false created cache state: %v", err)
		}
	})
}

func TestServiceInfoBatchesResolutionCommitAndFreshness(t *testing.T) {
	ctx := context.Background()
	targets := make([]string, 101)
	for i := range targets {
		targets[i] = fmt.Sprintf("pkg%03d", i)
	}
	batches, err := aurmeta.CanonicalInfoBatches(targets)
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 2 || len(batches[0]) != 100 || len(batches[1]) != 1 || batches[1][0] != "pkg100" {
		t.Fatalf("unexpected canonical batches: %d/%d", len(batches), len(batches[0]))
	}

	t.Run("canonical batches fetched sequentially and committed", func(t *testing.T) {
		now := scBaseTime
		clock := func() time.Time { return now }
		st, root, _, _ := scNewStore(t, nil, clock)
		fake := &svcFakeAUR{}
		fake.infoFn = func(ctx context.Context, names []string) ([]aur.Package, error) {
			return svcSearchRows("1-1", names...), nil
		}
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		res, err := svc.Info(ctx, targets)
		if err != nil {
			t.Fatalf("Info: %v", err)
		}
		if len(fake.infoCalls) != 2 {
			t.Fatalf("info calls = %d, want 2", len(fake.infoCalls))
		}
		for i, batch := range batches {
			if len(fake.infoCalls[i]) != len(batch) {
				t.Fatalf("call %d len = %d, want %d", i, len(fake.infoCalls[i]), len(batch))
			}
			for j := range batch {
				if fake.infoCalls[i][j] != batch[j] {
					t.Fatalf("call %d[%d] = %q, want %q", i, j, fake.infoCalls[i][j], batch[j])
				}
			}
		}
		if len(res.Items) != 101 {
			t.Fatalf("items = %d, want 101", len(res.Items))
		}
		for i, item := range res.Items {
			want := fmt.Sprintf("pkg%03d", i)
			if item.Name != want || item.Installed || item.InstalledVersion != nil || item.Arch != aurmeta.ArchUnknown {
				t.Fatalf("item[%d] = %+v, want %s", i, item, want)
			}
		}
		svcRequireFreshness(t, res.Freshness, false, false, svcTimeStr(scBaseTime), svcAge(0))
		for _, batch := range batches {
			key, _ := aurcache.InfoBatchKey(batch)
			if _, err := st.Load(ctx, aurcache.OpInfo, key); err != nil {
				t.Fatalf("commit missing for batch %v: %v", batch, err)
			}
		}
		_ = root
	})

	t.Run("target order and duplicates canonicalized", func(t *testing.T) {
		now := scBaseTime
		clock := func() time.Time { return now }
		st, _, _, _ := scNewStore(t, nil, clock)
		fake := &svcFakeAUR{}
		fake.infoFn = func(ctx context.Context, names []string) ([]aur.Package, error) {
			return svcSearchRows("1-1", names...), nil
		}
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		res, err := svc.Info(ctx, []string{"zeta", "alpha", "alpha"})
		if err != nil {
			t.Fatalf("Info reordered: %v", err)
		}
		if len(fake.infoCalls) != 1 || len(fake.infoCalls[0]) != 2 ||
			fake.infoCalls[0][0] != "alpha" || fake.infoCalls[0][1] != "zeta" {
			t.Fatalf("info calls = %v", fake.infoCalls)
		}
		if len(res.Items) != 2 || res.Items[0].Name != "alpha" || res.Items[1].Name != "zeta" {
			t.Fatalf("items = %+v", res.Items)
		}
		key, _ := aurcache.InfoBatchKey([]string{"alpha", "zeta"})
		if _, err := st.Load(ctx, aurcache.OpInfo, key); err != nil {
			t.Fatalf("canonical key entry missing: %v", err)
		}
	})

	t.Run("resolution failure commits nothing and returns no partial", func(t *testing.T) {
		now := scBaseTime
		clock := func() time.Time { return now }
		st, root, _, _ := scNewStore(t, nil, clock)
		fake := &svcFakeAUR{}
		fake.infoFn = func(ctx context.Context, names []string) ([]aur.Package, error) {
			if len(names) == 1 && names[0] == "pkg100" {
				return svcSearchRows("1-1", names...), nil
			}
			rows := make([]aur.Package, 0, len(names)-1)
			for _, n := range names {
				if n == "pkg099" {
					continue
				}
				rows = append(rows, aur.Package{Name: n, Version: "1-1"})
			}
			return rows, nil
		}
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		_, err := svc.Info(ctx, targets)
		ae := svcRequireAurmetaError(t, err, "package.not_found", 4)
		if ae.Details["target"] != "pkg099" {
			t.Fatalf("missing target details = %#v", ae.Details)
		}
		if len(fake.infoCalls) != 2 {
			t.Fatalf("both batches must be fetched before resolution: %v", len(fake.infoCalls))
		}
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("resolution failure wrote cache state: %v", err)
		}
	})

	t.Run("ambiguity failure maps choice.required", func(t *testing.T) {
		now := scBaseTime
		clock := func() time.Time { return now }
		st, root, _, _ := scNewStore(t, nil, clock)
		fake := &svcFakeAUR{}
		fake.infoFn = func(ctx context.Context, names []string) ([]aur.Package, error) {
			return []aur.Package{
				{Name: "alpha", PackageBase: "base-b", Version: "1-1"},
				{Name: "alpha", PackageBase: "base-a", Version: "1-1"},
			}, nil
		}
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		_, err := svc.Info(ctx, []string{"alpha"})
		ae := svcRequireAurmetaError(t, err, "choice.required", 5)
		cands, _ := ae.Details["candidates"].([]string)
		if len(cands) != 2 || cands[0] != "base-a" || cands[1] != "base-b" {
			t.Fatalf("candidates = %#v", ae.Details["candidates"])
		}
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("ambiguity failure wrote cache state")
		}
	})

	t.Run("zero-row batch maps package.not_found and writes nothing", func(t *testing.T) {
		now := scBaseTime
		clock := func() time.Time { return now }
		st, root, _, _ := scNewStore(t, nil, clock)
		fake := &svcFakeAUR{}
		fake.infoFn = func(ctx context.Context, names []string) ([]aur.Package, error) { return nil, nil }
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		_, err := svc.Info(ctx, []string{"alpha"})
		svcRequireAurmetaError(t, err, "package.not_found", 4)
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("zero-row batch wrote cache state")
		}
	})

	t.Run("invalid targets validation before I/O", func(t *testing.T) {
		st, root, _ := mustStoreNoLock(t)
		fake := &svcFakeAUR{}
		svc := aurcache.NewService(st, fake, scFixedNow(scBaseTime), aurcache.ServiceOptions{CacheWrites: true})
		_, err := svc.Info(ctx, nil)
		svcRequireAurmetaError(t, err, "usage.missing_argument", 2)
		_, err = svc.Info(ctx, []string{"bad/name"})
		svcRequireAurmetaError(t, err, "usage.invalid_target", 2)
		if len(fake.infoCalls) != 0 {
			t.Fatalf("invalid targets called client")
		}
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid targets wrote cache")
		}
	})

	t.Run("multi-batch freshness aggregates oldest", func(t *testing.T) {
		now := scBaseTime
		clock := func() time.Time { return now }
		st, _, _, _ := scNewStore(t, nil, clock)
		// Prepopulate first canonical batch at base-100.
		rows0 := make([]aur.Package, 0, len(batches[0]))
		for _, name := range batches[0] {
			rows0 = append(rows0, aur.Package{Name: name, Version: "1-1"})
		}
		snap0, _, _ := scSnapshot(t, aurcache.OpInfo, rows0)
		if err != nil {
			t.Fatal(err)
		}
		key0, _ := aurcache.InfoBatchKey(batches[0])
		if _, err := st.Commit(ctx, aurcache.OpInfo, key0, snap0, scBaseTime.Add(-100*time.Second)); err != nil {
			t.Fatal(err)
		}
		fake := &svcFakeAUR{}
		fake.infoFn = func(ctx context.Context, names []string) ([]aur.Package, error) {
			return svcSearchRows("1-1", names...), nil
		}
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		res, err := svc.Info(ctx, targets)
		if err != nil {
			t.Fatalf("Info aggregate: %v", err)
		}
		if len(fake.infoCalls) != 1 || len(fake.infoCalls[0]) != 1 || fake.infoCalls[0][0] != "pkg100" {
			t.Fatalf("expected only second batch fetched, got %v", fake.infoCalls)
		}
		svcRequireFreshness(t, res.Freshness, false, false, svcTimeStr(scBaseTime.Add(-100*time.Second)), svcAge(100))
		// Fresh first batch was touched at now while fetched_at stayed old.
		loaded, err := st.Load(ctx, aurcache.OpInfo, key0)
		if err != nil || !loaded.Entry.LastUsedAt.Equal(scBaseTime) {
			t.Fatalf("touch after multi-batch success = %+v err=%v", loaded.Entry, err)
		}
	})

	t.Run("multi-batch offline rollback aggregation age null", func(t *testing.T) {
		now := scBaseTime
		clock := func() time.Time { return now }
		st, root, _, _ := scNewStore(t, nil, clock)
		times := []time.Time{scBaseTime.Add(-50 * time.Second), scBaseTime.Add(200 * time.Second)}
		for i, batch := range batches {
			rows := make([]aur.Package, 0, len(batch))
			for _, name := range batch {
				rows = append(rows, aur.Package{Name: name, Version: "1-1"})
			}
			snap, _, _ := scSnapshot(t, aurcache.OpInfo, rows)
			if err != nil {
				t.Fatal(err)
			}
			key, _ := aurcache.InfoBatchKey(batch)
			if _, err := st.Commit(ctx, aurcache.OpInfo, key, snap, times[i]); err != nil {
				t.Fatal(err)
			}
		}
		fake := &svcFakeAUR{}
		svc := aurcache.NewService(st, fake, scFixedNow(scBaseTime), aurcache.ServiceOptions{Offline: true, CacheWrites: true})
		before := scTreeSnapshot(t, root)
		res, err := svc.Info(ctx, targets)
		if err != nil {
			t.Fatalf("offline multi-batch Info: %v", err)
		}
		svcRequireFreshness(t, res.Freshness, true, true, svcTimeStr(scBaseTime.Add(-50*time.Second)), nil)
		if len(fake.infoCalls) != 0 {
			t.Fatalf("offline info called client")
		}
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("offline multi-batch modified tree")
		}
	})

	t.Run("touch deferred on resolution failure", func(t *testing.T) {
		now := scBaseTime
		clock := func() time.Time { return now }
		st, root, _, _ := scNewStore(t, nil, clock)
		// Both batch entries fresh and touch-eligible at base+100, but second
		// snapshot cannot resolve pkg100.
		for i, batch := range batches {
			rows := make([]aur.Package, 0, len(batch))
			for _, name := range batch {
				if i == 1 && name == "pkg100" {
					continue
				}
				rows = append(rows, aur.Package{Name: name, Version: "1-1"})
			}
			if len(rows) == 0 {
				// Keep the cached snapshot valid and non-empty; use another row
				// so only resolution fails.
				rows = append(rows, aur.Package{Name: "other", Version: "1-1"})
			}
			snap, _, _ := scSnapshot(t, aurcache.OpInfo, rows)
			if err != nil {
				t.Fatal(err)
			}
			key, _ := aurcache.InfoBatchKey(batch)
			if _, err := st.Commit(ctx, aurcache.OpInfo, key, snap, scBaseTime); err != nil {
				t.Fatal(err)
			}
		}
		now = scBaseTime.Add(100 * time.Second)
		fake := &svcFakeAUR{}
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		before := scTreeSnapshot(t, root)
		_, err := svc.Info(ctx, targets)
		svcRequireAurmetaError(t, err, "package.not_found", 4)
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("failed resolution still modified/touched cache tree")
		}
		if len(fake.infoCalls) != 0 {
			t.Fatalf("fresh cached batches called client")
		}
	})
}

func mustStoreNoLock(t *testing.T) (*aurcache.Store, string, *aurmeta.Error) {
	t.Helper()
	st, root, _, _ := scNewStore(t, nil, scFixedNow(scBaseTime))
	return st, root, nil
}

func TestServiceInfoCommitFailureMidSequence(t *testing.T) {
	ctx := context.Background()
	targets := make([]string, 101)
	for i := range targets {
		targets[i] = fmt.Sprintf("pkg%03d", i)
	}
	batches, err := aurmeta.CanonicalInfoBatches(targets)
	if err != nil {
		t.Fatal(err)
	}
	def := cache.DefaultFSOps()
	entryRenames := 0
	injected := errors.New("injected second entry rename")
	ops := def
	ops.RenameAt = func(oldDirfd int, oldName string, newDirfd int, newName string) error {
		if strings.HasSuffix(newName, ".json") {
			entryRenames++
			if entryRenames == 2 {
				return injected
			}
		}
		return def.RenameAt(oldDirfd, oldName, newDirfd, newName)
	}
	now := scBaseTime
	clock := func() time.Time { return now }
	st, root, _, _ := scNewStore(t, &ops, clock)
	fake := &svcFakeAUR{}
	fake.infoFn = func(ctx context.Context, names []string) ([]aur.Package, error) {
		return svcSearchRows("1-1", names...), nil
	}
	svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
	_, err = svc.Info(ctx, targets)
	scRequireErrorCode(t, err, "io.error", 1)
	if !errors.Is(err, injected) {
		t.Fatalf("commit failure did not retain injected cause: %v", err)
	}
	key0, _ := aurcache.InfoBatchKey(batches[0])
	key1, _ := aurcache.InfoBatchKey(batches[1])
	if _, lerr := st.Load(ctx, aurcache.OpInfo, key0); lerr != nil {
		t.Fatalf("first batch entry should remain valid: %v", lerr)
	}
	if _, lerr := st.Load(ctx, aurcache.OpInfo, key1); !errors.Is(lerr, aurcache.ErrMiss) {
		t.Fatalf("second batch entry should be absent, got %v", lerr)
	}
	if _, serr := os.Lstat(filepath.Join(root, "entries", "aur-rpc", key1+".json")); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("second entry file unexpectedly present: %v", serr)
	}
	// The second blob may remain as a safe orphan.
	_ = filepath.Join(root, "blobs")
}

func TestServiceInfoTouchSkippedWhenCommitFailsSameStore(t *testing.T) {
	ctx := context.Background()
	targets := make([]string, 101)
	for i := range targets {
		targets[i] = fmt.Sprintf("pkg%03d", i)
	}
	batches, err := aurmeta.CanonicalInfoBatches(targets)
	if err != nil {
		t.Fatal(err)
	}
	def := cache.DefaultFSOps()
	injected := errors.New("injected live entry rename")
	entryRenames := 0
	ops := def
	ops.RenameAt = func(oldDirfd int, oldName string, newDirfd int, newName string) error {
		if strings.HasSuffix(newName, ".json") {
			entryRenames++
			// First entry rename is the seed commit; fail the second (live).
			if entryRenames == 2 {
				return injected
			}
		}
		return def.RenameAt(oldDirfd, oldName, newDirfd, newName)
	}
	now := scBaseTime.Add(-100 * time.Second)
	clock := func() time.Time { return now }
	st, root, _, _ := scNewStore(t, &ops, clock)
	rows0 := make([]aur.Package, 0, len(batches[0]))
	for _, name := range batches[0] {
		rows0 = append(rows0, aur.Package{Name: name, Version: "1-1"})
	}
	snap0, _, _ := scSnapshot(t, aurcache.OpInfo, rows0)
	key0, _ := aurcache.InfoBatchKey(batches[0])
	if _, err := st.Commit(ctx, aurcache.OpInfo, key0, snap0, scBaseTime.Add(-100*time.Second)); err != nil {
		t.Fatal(err)
	}
	entry0 := filepath.Join(root, "entries", "aur-rpc", key0+".json")
	before0, _ := os.ReadFile(entry0)

	now = scBaseTime
	fake := &svcFakeAUR{}
	fake.infoFn = func(ctx context.Context, names []string) ([]aur.Package, error) {
		return svcSearchRows("1-1", names...), nil
	}
	svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
	_, err = svc.Info(ctx, targets)
	scRequireErrorCode(t, err, "io.error", 1)
	after0, _ := os.ReadFile(entry0)
	if string(before0) != string(after0) {
		t.Fatalf("touch ran despite live commit failure")
	}
	if len(fake.infoCalls) != 1 || len(fake.infoCalls[0]) != 1 || fake.infoCalls[0][0] != "pkg100" {
		t.Fatalf("client calls = %v", fake.infoCalls)
	}
}

func TestServicePrivacySentinels(t *testing.T) {
	ctx := context.Background()
	now := scBaseTime
	clock := func() time.Time { return now }
	st, root, _, _ := scNewStore(t, nil, clock)
	fake := &svcFakeAUR{}
	fake.searchFn = func(ctx context.Context, q string) ([]aur.Package, error) {
		return []aur.Package{{
			Name:        "publicpkg",
			PackageBase: "publicpkg",
			Version:     "1-1",
			Description: "public description",
			URL:         "https://secret.invalid/SECRET-URL",
			Maintainer:  acStrPtr("SECRET-MAINTAINER"),
			Keywords:    []string{"SECRET-KEYWORD"},
		}}, nil
	}
	svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
	term := "SecretTerm"
	res, err := svc.Search(ctx, []string{term})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(res.Items) != 1 || res.Items[0].Name != "publicpkg" {
		t.Fatalf("items = %+v", res.Items)
	}
	// Scan every path and file under the cache root for raw request terms,
	// upstream extras, or upstream URLs.
	forbidden := []string{term, "SECRET-URL", "SECRET-MAINTAINER", "SECRET-KEYWORD", "secret.invalid"}
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, _ := filepath.Rel(root, path)
		for _, f := range forbidden {
			if strings.Contains(rel, f) || strings.Contains(path, f) {
				t.Errorf("path leaked %q: %s", f, rel)
			}
		}
		if d.IsDir() {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		for _, f := range forbidden {
			if strings.Contains(string(data), f) {
				t.Errorf("file %s leaked %q: %s", rel, f, data)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk cache: %v", err)
	}
	entryNames, _ := os.ReadDir(filepath.Join(root, "entries", "aur-rpc"))
	if len(entryNames) != 1 || len(strings.TrimSuffix(entryNames[0].Name(), ".json")) != 64 {
		t.Fatalf("entry filename is not opaque key: %v", entryNames)
	}

	// Offline cache/transport errors must never echo query terms or raw causes.
	fake2 := &svcFakeAUR{}
	fake2.searchFn = func(ctx context.Context, q string) ([]aur.Package, error) {
		return nil, &aur.TransportError{Op: "search", Phase: "connect", Err: errors.New("SECRET-CAUSE")}
	}
	st2, _, _, _ := scNewStore(t, nil, clock)
	svc2 := aurcache.NewService(st2, fake2, clock, aurcache.ServiceOptions{CacheWrites: true})
	_, err = svc2.Search(ctx, []string{term})
	svcRequireAurmetaError(t, err, "upstream.failed", 1)
	if strings.Contains(fmt.Sprintf("%v", err), term) || strings.Contains(fmt.Sprintf("%v", err), "SECRET-CAUSE") {
		t.Fatalf("transport error leaked term/cause: %v", err)
	}
	// Offline missing target details must not echo target/term.
	svcOff := aurcache.NewService(st2, fake2, clock, aurcache.ServiceOptions{Offline: true})
	_, err = svcOff.Search(ctx, []string{term})
	ae := svcRequireAurmetaError(t, err, "offline.metadata_unavailable", 3)
	if strings.Contains(fmt.Sprintf("%v %#v", err, ae.Details), term) {
		t.Fatalf("offline error leaked term: %v %#v", err, ae.Details)
	}
	// Info target sentinel only appears in normalized returned items (allowed),
	// not in entry metadata/filename or offline error.
	target := "secretpkg"
	st3, root3, _, _ := scNewStore(t, nil, clock)
	fake3 := &svcFakeAUR{}
	fake3.infoFn = func(ctx context.Context, names []string) ([]aur.Package, error) {
		return svcSearchRows("1-1", names...), nil
	}
	svc3 := aurcache.NewService(st3, fake3, clock, aurcache.ServiceOptions{CacheWrites: true})
	if _, err := svc3.Info(ctx, []string{target}); err != nil {
		t.Fatalf("info: %v", err)
	}
	entries, _ := os.ReadDir(filepath.Join(root3, "entries", "aur-rpc"))
	if len(entries) != 1 || strings.Contains(entries[0].Name(), target) {
		t.Fatalf("info entry filename leaked target: %v", entries)
	}
	entryData, _ := os.ReadFile(filepath.Join(root3, "entries", "aur-rpc", entries[0].Name()))
	if strings.Contains(string(entryData), target) {
		t.Fatalf("entry metadata leaked target: %s", entryData)
	}
	_, err = aurcache.NewService(st3, &svcFakeAUR{}, clock, aurcache.ServiceOptions{Offline: true}).Info(ctx, []string{target + "x"})
	ae = svcRequireAurmetaError(t, err, "offline.metadata_unavailable", 3)
	if strings.Contains(fmt.Sprintf("%v %#v", err, ae.Details), target) {
		t.Fatalf("offline info error leaked target: %v %#v", err, ae.Details)
	}
}

func TestServiceInfoTransportFallbackAndNonTransport(t *testing.T) {
	ctx := context.Background()
	seed := func(t *testing.T, fetched time.Time) (*aurcache.Store, string, *svcFakeAUR, *time.Time) {
		t.Helper()
		now := fetched
		clock := func() time.Time { return now }
		st, root, _, _ := scNewStore(t, nil, clock)
		key, _ := aurcache.InfoBatchKey([]string{"alpha"})
		snap, _, _ := scSnapshot(t, aurcache.OpInfo, []aur.Package{{Name: "alpha", Version: "1-1", Description: "cached"}})
		if _, err := st.Commit(ctx, aurcache.OpInfo, key, snap, fetched); err != nil {
			t.Fatalf("seed info: %v", err)
		}
		return st, root, &svcFakeAUR{}, &now
	}
	t.Run("transport fallback expired no rewrite", func(t *testing.T) {
		st, root, fake, nowp := seed(t, scBaseTime)
		*nowp = scBaseTime.Add(400 * time.Second)
		fake.infoFn = func(ctx context.Context, names []string) ([]aur.Package, error) {
			return nil, &aur.TransportError{Op: "info", Phase: "connect"}
		}
		clock := func() time.Time { return *nowp }
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		before := scTreeSnapshot(t, root)
		res, err := svc.Info(ctx, []string{"alpha"})
		if err != nil {
			t.Fatalf("info fallback: %v", err)
		}
		if len(res.Items) != 1 || res.Items[0].Description == nil || *res.Items[0].Description != "cached" {
			t.Fatalf("items = %+v", res.Items)
		}
		svcRequireFreshness(t, res.Freshness, false, true, svcTimeStr(scBaseTime), svcAge(400))
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("info fallback modified cache tree")
		}
	})
	t.Run("transport fallback rollback age null", func(t *testing.T) {
		st, root, fake, nowp := seed(t, scBaseTime)
		*nowp = scBaseTime.Add(-5 * time.Second)
		fake.infoFn = func(ctx context.Context, names []string) ([]aur.Package, error) {
			return nil, &aur.TransportError{Op: "info", Phase: "eof"}
		}
		clock := func() time.Time { return *nowp }
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		before := scTreeSnapshot(t, root)
		res, err := svc.Info(ctx, []string{"alpha"})
		if err != nil {
			t.Fatalf("info rollback fallback: %v", err)
		}
		svcRequireFreshness(t, res.Freshness, false, true, svcTimeStr(scBaseTime), nil)
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("info rollback fallback modified cache tree")
		}
	})
	t.Run("non-transport no fallback no write", func(t *testing.T) {
		st, root, fake, nowp := seed(t, scBaseTime)
		*nowp = scBaseTime.Add(400 * time.Second)
		fake.infoFn = func(ctx context.Context, names []string) ([]aur.Package, error) {
			return nil, &aur.APIError{StatusCode: 500, Type: "error", Message: "SECRET"}
		}
		clock := func() time.Time { return *nowp }
		svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
		before := scTreeSnapshot(t, root)
		_, err := svc.Info(ctx, []string{"alpha"})
		svcRequireAurmetaError(t, err, "upstream.failed", 1)
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("info non-transport modified cache tree")
		}
	})
}

func TestServiceInfoClientErrorMappingAndNilClient(t *testing.T) {
	ctx := context.Background()
	now := scBaseTime
	clock := func() time.Time { return now }
	st, root, _, _ := scNewStore(t, nil, clock)
	fake := &svcFakeAUR{}
	fake.infoFn = func(ctx context.Context, names []string) ([]aur.Package, error) {
		return nil, &aur.TransportError{Op: "info", Phase: "eof", Err: errors.New("SECRET")}
	}
	svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
	_, err := svc.Info(ctx, []string{"alpha"})
	ae := svcRequireAurmetaError(t, err, "upstream.failed", 1)
	if ae.Details["operation"] != "info" {
		t.Fatalf("details = %#v", ae.Details)
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed info wrote cache")
	}
	// Nil client online misses fail upstream.failed without panic.
	st2, root2, _, _ := scNewStore(t, nil, clock)
	svcNil := aurcache.NewService(st2, nil, clock, aurcache.ServiceOptions{CacheWrites: true})
	_, err = svcNil.Search(ctx, []string{"alpha"})
	svcRequireAurmetaError(t, err, "upstream.failed", 1)
	_, err = svcNil.Info(ctx, []string{"alpha"})
	svcRequireAurmetaError(t, err, "upstream.failed", 1)
	if _, err := os.Lstat(root2); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("nil client wrote cache")
	}
	// Invalid normalized info row maps upstream.failed without writes.
	st3, root3, _, _ := scNewStore(t, nil, clock)
	fakeBad := &svcFakeAUR{}
	fakeBad.infoFn = func(ctx context.Context, names []string) ([]aur.Package, error) {
		return []aur.Package{{Name: "bad/name", Version: "1"}}, nil
	}
	svcBad := aurcache.NewService(st3, fakeBad, clock, aurcache.ServiceOptions{CacheWrites: true})
	_, err = svcBad.Info(ctx, []string{"alpha"})
	svcRequireAurmetaError(t, err, "upstream.failed", 1)
	if _, err := os.Lstat(root3); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("bad normalized info wrote cache")
	}
}

func TestServiceMixedFallbackSkipsAllTouches(t *testing.T) {
	ctx := context.Background()
	failEntryRename := func(t *testing.T, ops *cache.FSOps, def cache.FSOps) {
		t.Helper()
		injected := errors.New("injected touch rename failure")
		ops.RenameAt = func(oldDirfd int, oldName string, newDirfd int, newName string) error {
			if strings.HasSuffix(newName, ".json") {
				return injected
			}
			return def.RenameAt(oldDirfd, oldName, newDirfd, newName)
		}
	}

	for _, tc := range []struct {
		name       string
		betaOffset time.Duration
	}{
		{"expired fallback", -400 * time.Second},
		{"rollback fallback", 200 * time.Second},
	} {
		t.Run("Search mixed fresh and "+tc.name, func(t *testing.T) {
			now := scBaseTime.Add(100 * time.Second)
			clock := func() time.Time { return now }
			def := cache.DefaultFSOps()
			ops := def
			st, root, _, _ := scNewStore(t, &ops, clock)
			alphaKey, _ := aurcache.SearchKey("alpha")
			betaKey, _ := aurcache.SearchKey("beta")
			alphaSnap, _, _ := scSnapshot(t, aurcache.OpSearch, []aur.Package{{Name: "alpha", Version: "1-1"}})
			betaSnap, _, _ := scSnapshot(t, aurcache.OpSearch, []aur.Package{{Name: "beta", Version: "1-1"}})
			if _, err := st.Commit(ctx, aurcache.OpSearch, alphaKey, alphaSnap, scBaseTime); err != nil {
				t.Fatalf("seed alpha: %v", err)
			}
			if _, err := st.Commit(ctx, aurcache.OpSearch, betaKey, betaSnap, scBaseTime.Add(tc.betaOffset)); err != nil {
				t.Fatalf("seed beta: %v", err)
			}
			failEntryRename(t, &ops, def)
			fake := &svcFakeAUR{}
			fake.searchFn = func(ctx context.Context, q string) ([]aur.Package, error) {
				if q == "beta" {
					return nil, &aur.TransportError{Op: "search", Phase: "connect"}
				}
				return nil, fmt.Errorf("unexpected Search(%q)", q)
			}
			svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
			before := scTreeSnapshot(t, root)
			res, err := svc.Search(ctx, []string{"alpha", "beta"})
			if err != nil {
				t.Fatalf("mixed fallback Search: %v", err)
			}
			if len(fake.searchCalls) != 1 || fake.searchCalls[0] != "beta" {
				t.Fatalf("client calls = %v, want only beta", fake.searchCalls)
			}
			if len(res.Freshness) != 1 || !res.Freshness[0].Stale {
				t.Fatalf("freshness = %+v, want stale", res.Freshness)
			}
			if after := scTreeSnapshot(t, root); after != before {
				t.Fatalf("mixed fresh+fallback Search modified/touched entries: before=%s after=%s", before, after)
			}
		})
	}

	targets := make([]string, 101)
	for i := range targets {
		targets[i] = fmt.Sprintf("pkg%03d", i)
	}
	batches, err := aurmeta.CanonicalInfoBatches(targets)
	if err != nil {
		t.Fatalf("CanonicalInfoBatches: %v", err)
	}
	if len(batches) != 2 {
		t.Fatalf("batches = %d, want 2", len(batches))
	}
	for _, tc := range []struct {
		name       string
		betaOffset time.Duration
	}{
		{"expired fallback", -400 * time.Second},
		{"rollback fallback", 200 * time.Second},
	} {
		t.Run("Info mixed fresh and "+tc.name, func(t *testing.T) {
			now := scBaseTime.Add(100 * time.Second)
			clock := func() time.Time { return now }
			def := cache.DefaultFSOps()
			ops := def
			st, root, _, _ := scNewStore(t, &ops, clock)
			for i, batch := range batches {
				rows := make([]aur.Package, 0, len(batch))
				for _, name := range batch {
					rows = append(rows, aur.Package{Name: name, PackageBase: name, Version: "1-1", Description: "desc"})
				}
				snap, _, _ := scSnapshot(t, aurcache.OpInfo, rows)
				key, kerr := aurcache.InfoBatchKey(batch)
				if kerr != nil {
					t.Fatal(kerr)
				}
				ts := scBaseTime
				if i == 1 {
					ts = scBaseTime.Add(tc.betaOffset)
				}
				if _, err := st.Commit(ctx, aurcache.OpInfo, key, snap, ts); err != nil {
					t.Fatalf("seed batch %d: %v", i, err)
				}
			}
			failEntryRename(t, &ops, def)
			fake := &svcFakeAUR{}
			fake.infoFn = func(ctx context.Context, names []string) ([]aur.Package, error) {
				return nil, &aur.TransportError{Op: "info", Phase: "connect"}
			}
			svc := aurcache.NewService(st, fake, clock, aurcache.ServiceOptions{CacheWrites: true})
			before := scTreeSnapshot(t, root)
			res, err := svc.Info(ctx, targets)
			if err != nil {
				t.Fatalf("mixed fallback Info: %v", err)
			}
			if len(fake.infoCalls) != 1 || len(fake.infoCalls[0]) != len(batches[1]) || fake.infoCalls[0][0] != batches[1][0] {
				t.Fatalf("client calls = %v, want only second batch %v", fake.infoCalls, batches[1])
			}
			if len(res.Items) != len(targets) {
				t.Fatalf("Info items = %d, want %d", len(res.Items), len(targets))
			}
			if len(res.Freshness) != 1 || !res.Freshness[0].Stale {
				t.Fatalf("freshness = %+v, want stale", res.Freshness)
			}
			if after := scTreeSnapshot(t, root); after != before {
				t.Fatalf("mixed fresh+fallback Info modified/touched entries: before=%s after=%s", before, after)
			}
		})
	}
}
