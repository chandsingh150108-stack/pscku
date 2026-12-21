package aurcache

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"pscku/internal/aur"
	"pscku/internal/aurmeta"
)

// Client is the AUR RPC surface used by Service. It is satisfied by
// *aur.Client and by deterministic test fakes.
type Client interface {
	Search(ctx context.Context, query string) ([]aur.Package, error)
	Info(ctx context.Context, names ...string) ([]aur.Package, error)
}

// ServiceOptions selects offline replay and read-only/no-cache-write modes.
type ServiceOptions struct {
	Offline     bool
	CacheWrites bool
}

// Service orchestrates cache-backed AUR metadata search and info.
type Service struct {
	store  *Store
	client Client
	now    func() time.Time
	opts   ServiceOptions
}

// NewService constructs a Service without performing any filesystem or network
// I/O.
func NewService(store *Store, client Client, now func() time.Time, opts ServiceOptions) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{
		store:  store,
		client: client,
		now:    now,
		opts:   opts,
	}
}

func (s *Service) nowTime() time.Time {
	if s == nil || s.now == nil {
		return time.Now().UTC()
	}
	return s.now().UTC().Truncate(time.Second)
}

func (s *Service) loadCached(ctx context.Context, op Op, key string) (Loaded, error) {
	if s.store == nil {
		return Loaded{}, fmt.Errorf("%w: cache store absent", ErrMiss)
	}
	loaded, err := s.store.Load(ctx, op, key)
	if err != nil {
		return Loaded{}, mapStoreErrorForService(op, err)
	}
	return loaded, nil
}

func mapStoreErrorForService(op Op, err error) error {
	if err == nil {
		return nil
	}
	var ae *Error
	if errors.As(err, &ae) && ae != nil && ae.Code == "cancelled" {
		resourceOp := string(op)
		return &aurmeta.Error{
			ErrorCode:  "cancelled",
			ExitStatus: 5,
			Message:    "AUR " + resourceOp + " was cancelled",
			Details: map[string]any{
				"operation": resourceOp,
				"reason":    "context_cancelled",
			},
			Cause: err,
		}
	}
	return err
}

func (s *Service) callSearch(ctx context.Context, term string) ([]aur.Package, error) {
	if s == nil || s.client == nil {
		return nil, &aurmeta.Error{
			ErrorCode:  "upstream.failed",
			ExitStatus: 1,
			Message:    "AUR metadata client is not configured",
			Details:    map[string]any{"operation": "search"},
		}
	}
	return s.client.Search(ctx, term)
}

func (s *Service) callInfo(ctx context.Context, batch []string) ([]aur.Package, error) {
	if s == nil || s.client == nil {
		return nil, &aurmeta.Error{
			ErrorCode:  "upstream.failed",
			ExitStatus: 1,
			Message:    "AUR metadata client is not configured",
			Details:    map[string]any{"operation": "info"},
		}
	}
	return s.client.Info(ctx, batch...)
}

func contextError(operation string, cause error) *aurmeta.Error {
	return &aurmeta.Error{
		ErrorCode:  "cancelled",
		ExitStatus: 5,
		Message:    "AUR " + operation + " was cancelled",
		Details: map[string]any{
			"operation": operation,
			"reason":    "context_cancelled",
		},
		Cause: cause,
	}
}

func offlineUnavailable(op Op, cause error) error {
	if isMissOrCorrupt(cause) {
		return &aurmeta.Error{
			ErrorCode:  "offline.metadata_unavailable",
			ExitStatus: 3,
			Message:    "AUR metadata cache entry is unavailable offline",
			Details: map[string]any{
				"operation": operationName(op),
				"offline":   true,
			},
			Cause: cause,
		}
	}
	return cause
}

func mapNormalizeError(op Op, err error) error {
	opToken := string(op)
	var ae *Error
	if errors.As(err, &ae) && ae != nil {
		code := ae.Code
		if code == "" {
			code = "upstream.failed"
		}
		details := map[string]any{"operation": opToken}
		if ae.Reason != "" {
			details["reason"] = ae.Reason
		}
		return &aurmeta.Error{
			ErrorCode:  code,
			ExitStatus: ae.ExitCode(),
			Message:    "AUR upstream response was invalid",
			Details:    details,
			Cause:      err,
		}
	}
	return &aurmeta.Error{
		ErrorCode:  "upstream.failed",
		ExitStatus: 1,
		Message:    "AUR upstream response was invalid",
		Details:    map[string]any{"operation": opToken},
		Cause:      err,
	}
}

func resultCapError(count int) *aurmeta.Error {
	return &aurmeta.Error{
		ErrorCode:  "usage.invalid_argument",
		ExitStatus: 2,
		Message:    "AUR search returned too many package results",
		Details: map[string]any{
			"hint":  "narrow the AUR search query",
			"limit": aurmeta.MaxSearchResults,
			"count": count,
		},
	}
}

func safeClientField(field string) string {
	switch field {
	case "name", "query", "target":
		return field
	case "":
		return "input"
	default:
		return "input"
	}
}

func boundedText(s string, max int) string {
	s = strings.TrimSpace(strings.ToValidUTF8(s, ""))
	if max <= 0 || len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// mapClientError converts a live client failure into a sanitized canonical
// error. The boolean result reports whether the error is a transport-only
// failure eligible for stale fallback (never true for context cancellation).
func mapClientError(ctx context.Context, err error, operation string) (*aurmeta.Error, bool) {
	if err == nil {
		return nil, false
	}
	var coded *aurmeta.Error
	if errors.As(err, &coded) {
		return coded, false
	}
	transportEligible := aur.IsTransportOnly(err) && (ctx == nil || ctx.Err() == nil)
	if transportEligible {
		return &aurmeta.Error{
			ErrorCode:  "upstream.failed",
			ExitStatus: 1,
			Message:    "AUR upstream " + operation + " failed",
			Details:    map[string]any{"operation": operation},
			Cause:      err,
		}, true
	}
	if (ctx != nil && ctx.Err() != nil) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return &aurmeta.Error{
			ErrorCode:  "cancelled",
			ExitStatus: 5,
			Message:    "AUR " + operation + " was cancelled",
			Details: map[string]any{
				"operation": operation,
				"reason":    "context_cancelled",
			},
			Cause: err,
		}, false
	}
	var verr *aur.ValidationError
	if errors.As(err, &verr) {
		return &aurmeta.Error{
			ErrorCode:  "usage.invalid_argument",
			ExitStatus: 2,
			Message:    "AUR " + operation + " input was rejected",
			Details: map[string]any{
				"field":  safeClientField(verr.Field),
				"reason": boundedText(verr.Reason, 256),
			},
			Cause: err,
		}, false
	}
	var limitErr *aur.ResultLimitError
	if errors.As(err, &limitErr) {
		return &aurmeta.Error{
			ErrorCode:  "usage.invalid_argument",
			ExitStatus: 2,
			Message:    "AUR search returned too many package results",
			Details: map[string]any{
				"hint":  "narrow the AUR search query",
				"limit": limitErr.Limit,
				"count": limitErr.Count,
			},
			Cause: err,
		}, false
	}
	var apiErr *aur.APIError
	if errors.As(err, &apiErr) {
		msg := strings.TrimSpace(apiErr.Message)
		switch strings.ToLower(msg) {
		case "query arg too small.":
			return &aurmeta.Error{
				ErrorCode:  "usage.invalid_argument",
				ExitStatus: 2,
				Message:    "AUR query term is too small",
				Details: map[string]any{
					"hint":   "each AUR search term must be at least 2 characters",
					"reason": boundedText(msg, 256),
				},
				Cause: err,
			}, false
		case "too many package results.":
			return &aurmeta.Error{
				ErrorCode:  "usage.invalid_argument",
				ExitStatus: 2,
				Message:    "AUR search returned too many package results",
				Details: map[string]any{
					"hint":   "narrow the AUR search query",
					"reason": boundedText(msg, 256),
				},
				Cause: err,
			}, false
		case "incorrect by field specified.":
			return &aurmeta.Error{
				ErrorCode:  "usage.invalid_argument",
				ExitStatus: 2,
				Message:    "AUR query used an unsupported search field",
				Details: map[string]any{
					"reason": boundedText(msg, 256),
				},
				Cause: err,
			}, false
		default:
			details := map[string]any{"operation": operation}
			if apiErr.StatusCode > 0 {
				details["status_code"] = apiErr.StatusCode
			}
			return &aurmeta.Error{
				ErrorCode:  "upstream.failed",
				ExitStatus: 1,
				Message:    "AUR upstream request failed",
				Details:    details,
				Cause:      err,
			}, false
		}
	}
	var malformed *aur.MalformedResponseError
	if errors.As(err, &malformed) {
		return &aurmeta.Error{
			ErrorCode:  "upstream.failed",
			ExitStatus: 1,
			Message:    "AUR upstream response was malformed",
			Details: map[string]any{
				"operation": operation,
				"reason":    "malformed_response",
			},
			Cause: err,
		}, false
	}
	if errors.Is(err, aur.ErrResponseTooLarge) {
		return &aurmeta.Error{
			ErrorCode:  "upstream.failed",
			ExitStatus: 1,
			Message:    "AUR upstream response exceeded the allowed size",
			Details:    map[string]any{"operation": operation},
			Cause:      err,
		}, false
	}
	return &aurmeta.Error{
		ErrorCode:  "upstream.failed",
		ExitStatus: 1,
		Message:    "AUR upstream " + operation + " failed",
		Details:    map[string]any{"operation": operation},
		Cause:      err,
	}, false
}

type snapshotUse struct {
	snapshot  Snapshot
	fetchedAt time.Time
	fallback  bool
}

func copyStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func searchItemFromSnapshot(item SnapshotItem) aurmeta.SearchItem {
	return aurmeta.SearchItem{
		Name:        item.Name,
		Version:     item.Version,
		Arch:        aurmeta.ArchUnknown,
		Description: copyStringPtr(item.Description),
		Source:      aurmeta.AURSourceRef(),
	}
}

func infoItemFromSnapshot(item SnapshotItem) aurmeta.InfoItem {
	return aurmeta.InfoItem{
		Name:             item.Name,
		Version:          item.Version,
		Arch:             aurmeta.ArchUnknown,
		Description:      copyStringPtr(item.Description),
		Source:           aurmeta.AURSourceRef(),
		Installed:        false,
		InstalledVersion: nil,
	}
}

func aggregateFreshness(now time.Time, offline bool, uses []*snapshotUse) aurmeta.DataFreshness {
	earliest := uses[0].fetchedAt
	anyFallback := false
	anyRollback := false
	for _, u := range uses {
		if u.fetchedAt.Before(earliest) {
			earliest = u.fetchedAt
		}
		if u.fallback {
			anyFallback = true
		}
		if now.Before(u.fetchedAt) {
			anyRollback = true
		}
	}
	fetched := earliest.UTC().Format(time.RFC3339)
	var agePtr *int64
	if !anyRollback {
		age := int64(now.Sub(earliest) / time.Second)
		if age < 0 {
			age = 0
		}
		agePtr = &age
	}
	return aurmeta.DataFreshness{
		Source:     aurmeta.AURSourceRef(),
		Offline:    offline,
		Stale:      offline || anyFallback || anyRollback,
		FetchedAt:  &fetched,
		Revision:   nil,
		AgeSeconds: agePtr,
	}
}

func syntheticFreshness(now time.Time) aurmeta.DataFreshness {
	fetched := now.UTC().Format(time.RFC3339)
	age := int64(0)
	return aurmeta.DataFreshness{
		Source:     aurmeta.AURSourceRef(),
		Offline:    false,
		Stale:      false,
		FetchedAt:  &fetched,
		Revision:   nil,
		AgeSeconds: &age,
	}
}

type searchKeyState struct {
	key         string
	initialized bool
	needsFetch  bool
	freshHit    bool
	live        bool
	touch       bool
	snap        *snapshotUse
	stale       *Loaded
}

// Search performs cache-backed AUR search for the supplied validated terms.
func (s *Service) Search(ctx context.Context, terms []string) (aurmeta.SearchResult, error) {
	if err := aurmeta.ValidateSearchQueries(terms); err != nil {
		return aurmeta.SearchResult{}, err
	}
	ctx = nonNilContext(ctx)
	if ctx.Err() != nil {
		return aurmeta.SearchResult{}, contextError("search", ctx.Err())
	}
	now := s.nowTime()
	keys := make([]string, len(terms))
	states := make(map[string]*searchKeyState, len(terms))
	uniqueOrder := make([]string, 0, len(terms))
	for i, term := range terms {
		key, err := SearchKey(term)
		if err != nil {
			return aurmeta.SearchResult{}, err
		}
		keys[i] = key
		if _, ok := states[key]; !ok {
			st := &searchKeyState{key: key}
			states[key] = st
			uniqueOrder = append(uniqueOrder, key)
		}
	}

	anyFallback := false
	anyRollback := false
	for i, term := range terms {
		st := states[keys[i]]
		if !st.initialized {
			st.initialized = true
			if s.opts.Offline {
				loaded, err := s.loadCached(ctx, OpSearch, st.key)
				if err != nil {
					return aurmeta.SearchResult{}, offlineUnavailable(OpSearch, err)
				}
				st.snap = &snapshotUse{snapshot: loaded.Snapshot, fetchedAt: loaded.Entry.FetchedAt}
			} else {
				loaded, err := s.loadCached(ctx, OpSearch, st.key)
				if err == nil {
					if now.Before(loaded.Entry.FetchedAt) || now.Sub(loaded.Entry.FetchedAt) >= AURRPCOnlineTTL {
						if now.Before(loaded.Entry.FetchedAt) {
							anyRollback = true
						}
						st.stale = &loaded
						st.needsFetch = true
					} else {
						st.freshHit = true
						st.snap = &snapshotUse{snapshot: loaded.Snapshot, fetchedAt: loaded.Entry.FetchedAt}
						if s.opts.CacheWrites && touchEligible(now, loaded.Entry) {
							st.touch = true
						}
					}
				} else if isMissOrCorrupt(err) {
					st.needsFetch = true
				} else {
					return aurmeta.SearchResult{}, err
				}
			}
		}
		if s.opts.Offline || !st.needsFetch {
			continue
		}
		rows, err := s.callSearch(ctx, term)
		if err != nil {
			mapped, transport := mapClientError(ctx, err, "search")
			if transport {
				if st.live && st.snap != nil {
					continue
				}
				if st.stale != nil {
					st.snap = &snapshotUse{
						snapshot:  st.stale.Snapshot,
						fetchedAt: st.stale.Entry.FetchedAt,
						fallback:  true,
					}
					anyFallback = true
					continue
				}
				return aurmeta.SearchResult{}, mapped
			}
			return aurmeta.SearchResult{}, mapped
		}
		if len(rows) > aurmeta.MaxSearchResults {
			return aurmeta.SearchResult{}, resultCapError(len(rows))
		}
		if len(rows) == 0 {
			continue
		}
		snap, nerr := NormalizeSearch(rows)
		if nerr != nil {
			return aurmeta.SearchResult{}, mapNormalizeError(OpSearch, nerr)
		}
		if !st.live {
			st.snap = &snapshotUse{snapshot: snap, fetchedAt: now}
			st.live = true
		}
	}

	// Stage commits after all client work succeeded; non-empty per-term
	// snapshots are cached even when the final intersection is empty.
	if !s.opts.Offline && s.opts.CacheWrites {
		var pending []pendingCommit
		var pendingStates []*searchKeyState
		for _, key := range uniqueOrder {
			st := states[key]
			if st.live && st.snap != nil {
				pending = append(pending, pendingCommit{key: key, snapshot: st.snap.snapshot})
				pendingStates = append(pendingStates, st)
			}
		}
		if len(pending) > 0 {
			entries, err := s.store.commitMany(ctx, OpSearch, pending, now)
			if err != nil {
				return aurmeta.SearchResult{}, mapStoreErrorForService(OpSearch, err)
			}
			for i, st := range pendingStates {
				st.snap.fetchedAt = entries[i].FetchedAt
			}
		}
	}
	if !s.opts.Offline && s.opts.CacheWrites && !anyFallback && !anyRollback {
		for _, key := range uniqueOrder {
			st := states[key]
			if st.touch {
				if err := s.store.Touch(ctx, OpSearch, key, now); err != nil {
					return aurmeta.SearchResult{}, mapStoreErrorForService(OpSearch, err)
				}
			}
		}
	}

	used := make([]*snapshotUse, 0, len(uniqueOrder))
	for _, key := range uniqueOrder {
		if st := states[key]; st.snap != nil {
			used = append(used, st.snap)
		}
	}
	items := make([]aurmeta.SearchItem, 0)
	if len(used) == 0 {
		return aurmeta.SearchResult{
			Items:     items,
			Freshness: []aurmeta.DataFreshness{syntheticFreshness(now)},
		}, nil
	}
	nameSets := make([]map[string]struct{}, len(terms))
	for i, key := range keys {
		set := make(map[string]struct{})
		if st := states[key]; st.snap != nil {
			for _, item := range st.snap.snapshot.Items {
				set[item.Name] = struct{}{}
			}
		}
		nameSets[i] = set
	}
	first := states[keys[0]].snap
	if first != nil {
		for _, item := range first.snapshot.Items {
			matched := true
			for i := 1; i < len(terms); i++ {
				if _, ok := nameSets[i][item.Name]; !ok {
					matched = false
					break
				}
			}
			if matched {
				items = append(items, searchItemFromSnapshot(item))
			}
		}
	}
	return aurmeta.SearchResult{
		Items:     items,
		Freshness: []aurmeta.DataFreshness{aggregateFreshness(now, s.opts.Offline, used)},
	}, nil
}

type infoBatchState struct {
	batch    []string
	key      string
	freshHit bool
	live     bool
	touch    bool
	snap     *snapshotUse
	stale    *Loaded
}

// Info performs cache-backed AUR info lookup over canonical cache batches and
// resolves all requested targets before committing or touching any cache
// entries.
func (s *Service) Info(ctx context.Context, targets []string) (aurmeta.InfoResult, error) {
	if err := aurmeta.ValidateInfoTargets(targets); err != nil {
		return aurmeta.InfoResult{}, err
	}
	ctx = nonNilContext(ctx)
	if ctx.Err() != nil {
		return aurmeta.InfoResult{}, contextError("info", ctx.Err())
	}
	batches, err := aurmeta.CanonicalInfoBatches(targets)
	if err != nil {
		return aurmeta.InfoResult{}, err
	}
	now := s.nowTime()
	states := make([]*infoBatchState, len(batches))
	for i, batch := range batches {
		key, kerr := InfoBatchKey(batch)
		if kerr != nil {
			return aurmeta.InfoResult{}, kerr
		}
		states[i] = &infoBatchState{batch: batch, key: key}
	}

	anyFallback := false
	anyRollback := false
	for _, st := range states {
		if s.opts.Offline {
			loaded, lerr := s.loadCached(ctx, OpInfo, st.key)
			if lerr != nil {
				return aurmeta.InfoResult{}, offlineUnavailable(OpInfo, lerr)
			}
			st.snap = &snapshotUse{snapshot: loaded.Snapshot, fetchedAt: loaded.Entry.FetchedAt}
			continue
		}
		loaded, lerr := s.loadCached(ctx, OpInfo, st.key)
		if lerr == nil {
			if now.Before(loaded.Entry.FetchedAt) || now.Sub(loaded.Entry.FetchedAt) >= AURRPCOnlineTTL {
				if now.Before(loaded.Entry.FetchedAt) {
					anyRollback = true
				}
				st.stale = &loaded
			} else {
				st.freshHit = true
				st.snap = &snapshotUse{snapshot: loaded.Snapshot, fetchedAt: loaded.Entry.FetchedAt}
				if s.opts.CacheWrites && touchEligible(now, loaded.Entry) {
					st.touch = true
				}
				continue
			}
		} else if !isMissOrCorrupt(lerr) {
			return aurmeta.InfoResult{}, lerr
		}

		rows, cerr := s.callInfo(ctx, st.batch)
		if cerr != nil {
			mapped, transport := mapClientError(ctx, cerr, "info")
			if transport && st.stale != nil {
				st.snap = &snapshotUse{
					snapshot:  st.stale.Snapshot,
					fetchedAt: st.stale.Entry.FetchedAt,
					fallback:  true,
				}
				anyFallback = true
				continue
			}
			return aurmeta.InfoResult{}, mapped
		}
		if len(rows) == 0 {
			continue
		}
		snap, nerr := NormalizeInfo(rows)
		if nerr != nil {
			return aurmeta.InfoResult{}, mapNormalizeError(OpInfo, nerr)
		}
		st.snap = &snapshotUse{snapshot: snap, fetchedAt: now}
		st.live = true
	}

	uniqueTargets := make([]string, 0, len(targets))
	for _, batch := range batches {
		uniqueTargets = append(uniqueTargets, batch...)
	}
	byName := make(map[string][]SnapshotItem)
	byBase := make(map[string][]SnapshotItem)
	for _, st := range states {
		if st.snap == nil {
			continue
		}
		for _, item := range st.snap.snapshot.Items {
			byName[item.Name] = append(byName[item.Name], item)
			byBase[item.PackageBase] = append(byBase[item.PackageBase], item)
		}
	}
	matched := make(map[string][]SnapshotItem, len(uniqueTargets))
	missing := make([]string, 0)
	type ambiguity struct {
		name  string
		bases []string
	}
	ambiguities := make([]ambiguity, 0)
	for _, target := range uniqueTargets {
		rows := byName[target]
		if len(rows) == 0 {
			rows = byBase[target]
		}
		if len(rows) == 0 {
			missing = append(missing, target)
			continue
		}
		bases := uniqueSortedPackageBases(rows)
		if len(bases) > 1 {
			ambiguities = append(ambiguities, ambiguity{name: target, bases: bases})
			continue
		}
		matched[target] = rows
	}
	if len(missing) > 0 {
		return aurmeta.InfoResult{}, aurmeta.NewPackageNotFoundError(missing)
	}
	if len(ambiguities) > 0 {
		return aurmeta.InfoResult{}, aurmeta.NewChoiceRequiredError(ambiguities[0].name, ambiguities[0].bases)
	}

	type resolvedIdentity struct {
		name    string
		base    string
		version string
		hasDesc bool
		desc    string
	}
	seen := make(map[resolvedIdentity]struct{})
	resolved := make([]SnapshotItem, 0)
	for _, target := range uniqueTargets {
		for _, item := range matched[target] {
			id := resolvedIdentity{name: item.Name, base: item.PackageBase, version: item.Version, hasDesc: item.Description != nil}
			if item.Description != nil {
				id.desc = *item.Description
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			resolved = append(resolved, item)
		}
	}
	sort.Slice(resolved, func(i, j int) bool {
		return compareSnapshotItems(resolved[i], resolved[j]) < 0
	})
	items := make([]aurmeta.InfoItem, 0, len(resolved))
	for _, item := range resolved {
		items = append(items, infoItemFromSnapshot(item))
	}

	if !s.opts.Offline && s.opts.CacheWrites {
		var pending []pendingCommit
		var pendingStates []*infoBatchState
		for _, st := range states {
			if st.live && st.snap != nil {
				pending = append(pending, pendingCommit{key: st.key, snapshot: st.snap.snapshot})
				pendingStates = append(pendingStates, st)
			}
		}
		if len(pending) > 0 {
			entries, cerr := s.store.commitMany(ctx, OpInfo, pending, now)
			if cerr != nil {
				return aurmeta.InfoResult{}, mapStoreErrorForService(OpInfo, cerr)
			}
			for i, st := range pendingStates {
				st.snap.fetchedAt = entries[i].FetchedAt
			}
		}
	}
	if !s.opts.Offline && s.opts.CacheWrites && !anyFallback && !anyRollback {
		for _, st := range states {
			if st.touch {
				if err := s.store.Touch(ctx, OpInfo, st.key, now); err != nil {
					return aurmeta.InfoResult{}, mapStoreErrorForService(OpInfo, err)
				}
			}
		}
	}

	used := make([]*snapshotUse, 0, len(states))
	for _, st := range states {
		if st.snap != nil {
			used = append(used, st.snap)
		}
	}
	if len(used) == 0 {
		return aurmeta.InfoResult{
			Items: items,
			Freshness: []aurmeta.DataFreshness{{
				Source:   aurmeta.AURSourceRef(),
				Offline:  s.opts.Offline,
				Stale:    true,
				Revision: nil,
			}},
		}, nil
	}
	return aurmeta.InfoResult{
		Items:     items,
		Freshness: []aurmeta.DataFreshness{aggregateFreshness(now, s.opts.Offline, used)},
	}, nil
}

func uniqueSortedPackageBases(rows []SnapshotItem) []string {
	seen := make(map[string]struct{}, len(rows))
	bases := make([]string, 0, len(rows))
	for _, row := range rows {
		if _, ok := seen[row.PackageBase]; ok {
			continue
		}
		seen[row.PackageBase] = struct{}{}
		bases = append(bases, row.PackageBase)
	}
	sort.Strings(bases)
	if bases == nil {
		return []string{}
	}
	return bases
}
