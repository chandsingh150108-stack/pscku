// Package aurmeta maps Arch User Repository (AUR) RPC v5 metadata into the
// pscku CLI search/info result shapes and encodes the fail-closed review,
// build, and install policy gates.
//
// AUR search and info results are read-only advisory metadata. They are never
// proof of safety, never imply approval, and never authorize a build or
// installation. CLI behavior is defined by the pscku CLI v1 contract
// (sections 3.9 and 6.3-6.5).
//
// This package performs no HTTP, filesystem, process, cache, or state I/O. All
// upstream access goes through the injectable Client interface, and tests use
// fake clients only.
package aurmeta

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"pscku/internal/aur"
)

const (
	// SourceKindAUR is the SourceRef.kind token for AUR metadata.
	SourceKindAUR = "aur"
	// SourceIDAUR is the SourceRef.id token for AUR metadata.
	SourceIDAUR = "aur"
	// ArchUnknown is used because AUR RPC v5 package metadata does not carry an
	// architecture. It deliberately does not claim "any" or a specific machine
	// architecture.
	ArchUnknown = "unknown"

	// ApprovalSchemaV1 is the only supported durable AUR approval record schema.
	ApprovalSchemaV1 = "pscku.aur.approval.v1"

	// MaxSearchTerms is the maximum number of AUR query terms per invocation.
	MaxSearchTerms = 16
	// MinQueryBytes is the minimum AUR query term length (bytes/characters).
	MinQueryBytes = 2
	// MaxQueryBytes is the maximum AUR query term length in bytes.
	MaxQueryBytes = 256
	// MaxPackageNameBytes is the maximum AUR package/pkgbase name length.
	MaxPackageNameBytes = 255
	// MaxInfoTargets is the maximum number of package targets per invocation.
	MaxInfoTargets = 256
	// MaxOperandBytes bounds total operand bytes for an invocation.
	MaxOperandBytes = 64 * 1024
	// MaxInfoBatch bounds the number of names in one AUR multiinfo request.
	MaxInfoBatch = 100
	// MaxInfoEncodedQueryBytes bounds the encoded multiinfo query string length.
	MaxInfoEncodedQueryBytes = 4000
	// MaxSearchResults bounds one normalized AUR search result set. Responses
	// exceeding this limit fail closed and are never silently truncated.
	MaxSearchResults = 500
)

// Client is the injectable AUR RPC surface used by this package. It is
// satisfied by *aur.Client and by test fakes. Implementations must not execute
// PKGBUILDs, makepkg, shells, or package transactions.
type Client interface {
	Search(ctx context.Context, query string) ([]aur.Package, error)
	Info(ctx context.Context, names ...string) ([]aur.Package, error)
}

var _ Client = (*aur.Client)(nil)

// SourceRef identifies the metadata source of a search/info item or
// freshness entry.
type SourceRef struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// AURSourceRef returns the fixed SourceRef for AUR metadata.
func AURSourceRef() SourceRef {
	return SourceRef{Kind: SourceKindAUR, ID: SourceIDAUR}
}

// IsAUR reports whether the reference names the AUR metadata source.
func (r SourceRef) IsAUR() bool {
	return r.Kind == SourceKindAUR && r.ID == SourceIDAUR
}

// SearchItem is the CLI SearchItem shape for one AUR metadata entry.
type SearchItem struct {
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	Arch        string    `json:"arch"`
	Description *string   `json:"description"`
	Source      SourceRef `json:"source"`
}

// MetadataOnly reports that this entry is advisory AUR RPC metadata only.
func (SearchItem) MetadataOnly() bool { return true }

// ApprovalEligible reports that metadata alone never establishes approval.
func (SearchItem) ApprovalEligible() bool { return false }

// BuildEligible reports that metadata alone never authorizes a build.
func (SearchItem) BuildEligible() bool { return false }

// InfoItem is the CLI InfoItem shape for one AUR metadata entry. Because AUR
// metadata is never an installation source and is never treated as installed
// package state, Installed is always false and InstalledVersion is always nil.
type InfoItem struct {
	Name             string    `json:"name"`
	Version          string    `json:"version"`
	Arch             string    `json:"arch"`
	Description      *string   `json:"description"`
	Source           SourceRef `json:"source"`
	Installed        bool      `json:"installed"`
	InstalledVersion *string   `json:"installed_version"`
}

// MetadataOnly reports that this entry is advisory AUR RPC metadata only.
func (InfoItem) MetadataOnly() bool { return true }

// ApprovalEligible reports that metadata alone never establishes approval.
func (InfoItem) ApprovalEligible() bool { return false }

// BuildEligible reports that metadata alone never authorizes a build.
func (InfoItem) BuildEligible() bool { return false }

// DataFreshness is the CLI DataFreshness object for AUR metadata.
type DataFreshness struct {
	Source     SourceRef `json:"source"`
	Offline    bool      `json:"offline"`
	Stale      bool      `json:"stale"`
	FetchedAt  *string   `json:"fetched_at"`
	Revision   any       `json:"revision"`
	AgeSeconds *int64    `json:"age_seconds"`
}

// SearchResult is the data payload for AUR search.
type SearchResult struct {
	Items     []SearchItem    `json:"items"`
	Freshness []DataFreshness `json:"freshness"`
}

// MetadataOnly reports that the result is advisory metadata only.
func (SearchResult) MetadataOnly() bool { return true }

// ApprovalEligible reports that search metadata never establishes approval.
func (SearchResult) ApprovalEligible() bool { return false }

// BuildEligible reports that search metadata never authorizes a build.
func (SearchResult) BuildEligible() bool { return false }

// InfoResult is the data payload for AUR info.
type InfoResult struct {
	Items     []InfoItem      `json:"items"`
	Freshness []DataFreshness `json:"freshness"`
}

// MetadataOnly reports that the result is advisory metadata only.
func (InfoResult) MetadataOnly() bool { return true }

// ApprovalEligible reports that info metadata never establishes approval.
func (InfoResult) ApprovalEligible() bool { return false }

// BuildEligible reports that info metadata never authorizes a build.
func (InfoResult) BuildEligible() bool { return false }

// Error is a structured, CLI-mappable error with a stable pscku dot-namespaced
// code and exit status. Cause preserves the wrapped error for errors.Is/As and
// is not part of the serialized details.
type Error struct {
	ErrorCode  string
	ExitStatus int
	Message    string
	Details    map[string]any
	Cause      error
}

// Code returns the stable error code (for example "choice.required").
func (e *Error) Code() string { return e.ErrorCode }

// ExitCode returns the documented pscku exit status.
func (e *Error) ExitCode() int { return e.ExitStatus }

// Error implements error.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	return e.ErrorCode
}

// Unwrap returns the underlying cause, if any.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func newError(code string, exit int, message string, details map[string]any, cause error) *Error {
	if details == nil {
		details = map[string]any{}
	}
	return &Error{
		ErrorCode:  code,
		ExitStatus: exit,
		Message:    message,
		Details:    details,
		Cause:      cause,
	}
}

// NewChoiceRequiredError returns the ordered multi-pkgbase ambiguity error.
// Candidates are deduplicated and sorted deterministically by package-base
// bytes. There is no interactive pkgbase-selection prompt in v1; the caller
// must rerun the aur command with an exact pkgbase.
func NewChoiceRequiredError(name string, candidates []string) *Error {
	ordered := uniqueSortedStrings(candidates)
	details := map[string]any{
		"candidates": append([]string(nil), ordered...),
		"pkgbases":   append([]string(nil), ordered...),
		"hint":       "rerun the aur command with an exact <pkgbase>",
	}
	if name != "" {
		details["operand"] = name
	}
	return newError(
		"choice.required",
		5,
		"AUR package name maps to multiple package bases",
		details,
		nil,
	)
}

// NewPackageNotFoundError returns the no-partial-results error for missing
// AUR names. Missing is deduplicated and sorted deterministically bytewise.
func NewPackageNotFoundError(missing []string) *Error {
	ordered := uniqueSortedStrings(missing)
	details := map[string]any{
		"missing": append([]string(nil), ordered...),
	}
	if len(ordered) > 0 {
		details["target"] = ordered[0]
	}
	return newError(
		"package.not_found",
		4,
		"one or more requested AUR packages or package bases were not found",
		details,
		nil,
	)
}

// NewReviewRequiredError returns the fail-closed missing-review error
// documented for interactive aur review and unapproved aur build attempts.
func NewReviewRequiredError(pkgbase string) *Error {
	details := map[string]any{
		"hint": "run interactively and type 'approve' after reviewing the exact commit and file hashes",
	}
	if pkgbase != "" {
		details["pkgbase"] = pkgbase
	}
	return newError(
		"review.required",
		5,
		"interactive review and typed approval of the AUR package are required",
		details,
		nil,
	)
}

// NewReviewNotFoundError returns the error for an explicitly referenced or
// queried approval record that does not exist.
func NewReviewNotFoundError(pkgbase, commit string) *Error {
	details := map[string]any{
		"hint": "run aur review for the exact commit to create an approval record",
	}
	if pkgbase != "" {
		details["pkgbase"] = pkgbase
	}
	if commit != "" {
		details["commit"] = commit
	}
	return newError(
		"review.not_found",
		4,
		"the referenced AUR review approval record was not found",
		details,
		nil,
	)
}

// Diagnostic is the canonical shared planner/CLI diagnostic object.
type Diagnostic struct {
	Severity  string         `json:"severity"`
	Code      string         `json:"code"`
	Stage     string         `json:"stage"`
	Message   string         `json:"message"`
	Subject   string         `json:"subject,omitempty"`
	Details   map[string]any `json:"details"`
	Hint      string         `json:"hint,omitempty"`
	Retryable string         `json:"retryable,omitempty"`
}

// NewInvalidApprovalError returns the verification.failed error for an
// existing approval record that is malformed or does not match the requested
// pkgbase/commit/files. Invalid approval is never mapped to review.required.
func NewInvalidApprovalError(pkgbase, reason string) *Error {
	diag := Diagnostic{
		Severity: "error",
		Code:     "planner.review.invalid_approval",
		Stage:    "verify",
		Message:  "AUR approval record is invalid or does not match the reviewed package",
		Subject:  pkgbase,
		Details:  map[string]any{"reason": reason},
	}
	details := map[string]any{
		"diagnostics": []Diagnostic{diag},
		"hint":        "re-run aur review for the exact commit and changed files",
	}
	if pkgbase != "" {
		details["pkgbase"] = pkgbase
	}
	return newError(
		"verification.failed",
		5,
		"AUR approval record is invalid or mismatched",
		details,
		nil,
	)
}

// NewVerifiedStagingUnavailableError returns the unconditional v1 fail-closed
// error for AUR installation.
func NewVerifiedStagingUnavailableError(pkgbase string) *Error {
	details := map[string]any{
		"hint": "build does not authorize installation; no local package path is passed to root",
	}
	if pkgbase != "" {
		details["pkgbase"] = pkgbase
	}
	return newError(
		"policy.verified_staging_unavailable",
		5,
		"verified root-side staging for AUR/external artifacts is unavailable in v1",
		details,
		nil,
	)
}

// FreshnessInput describes how the AUR metadata being mapped was obtained.
// The zero value has no known fetch time and therefore labels the metadata as
// stale/unknown; Service synthesizes a fresh online timestamp when its
// Freshness field is zero. For cached/offline views, offline results are always
// labeled stale/cached.
type FreshnessInput struct {
	Offline    bool
	Stale      bool
	FetchedAt  *time.Time
	Revision   any // integer, string, or nil
	AgeSeconds *int64
}

// BuildDataFreshness converts fetch provenance into a DataFreshness object.
// fetched_at is formatted as UTC RFC 3339. When FetchedAt is present, age is
// computed from local time; a clock rollback (now before FetchedAt) or an
// unknown/negative age is marked stale with a nil age_seconds and is never
// presented as fresh. Offline metadata is always labeled stale/cached.
func BuildDataFreshness(in FreshnessInput, now time.Time) DataFreshness {
	now = now.UTC()
	out := DataFreshness{
		Source:   AURSourceRef(),
		Offline:  in.Offline,
		Stale:    in.Stale,
		Revision: normalizeRevision(in.Revision),
	}

	if in.FetchedAt != nil && !in.FetchedAt.IsZero() {
		fetched := in.FetchedAt.UTC()
		formatted := fetched.Format(time.RFC3339)
		out.FetchedAt = &formatted
		if now.Before(fetched) {
			// Clock rollback: unknown/negative age is never fresh.
			out.Stale = true
			out.AgeSeconds = nil
		} else {
			age := int64(now.Sub(fetched) / time.Second)
			if age < 0 {
				out.Stale = true
				out.AgeSeconds = nil
			} else {
				out.AgeSeconds = &age
			}
		}
	} else {
		out.FetchedAt = nil
		if in.AgeSeconds != nil {
			if *in.AgeSeconds < 0 {
				out.Stale = true
				out.AgeSeconds = nil
			} else {
				age := *in.AgeSeconds
				out.AgeSeconds = &age
			}
		} else {
			// No fetch time and no known age: stale/unknown, never fresh.
			out.Stale = true
			out.AgeSeconds = nil
		}
	}

	if in.Offline {
		// Offline cached results are always marked stale/cached.
		out.Stale = true
	}
	return out
}

func normalizeRevision(rev any) any {
	switch v := rev.(type) {
	case nil:
		return nil
	case string:
		return v
	case int:
		return int64(v)
	case int8:
		return int64(v)
	case int16:
		return int64(v)
	case int32:
		return int64(v)
	case int64:
		return v
	case uint:
		if uint64(v) <= math.MaxInt64 {
			return int64(v)
		}
		return nil
	case uint8:
		return int64(v)
	case uint16:
		return int64(v)
	case uint32:
		return int64(v)
	case uint64:
		if v <= math.MaxInt64 {
			return int64(v)
		}
		return nil
	default:
		return nil
	}
}

// Service maps AUR RPC metadata using an injected Client.
type Service struct {
	Client Client
	// Now is the clock used for fresh metadata timestamps and age checks. Nil
	// means time.Now.
	Now func() time.Time
	// Freshness describes cached/offline provenance for all queries. The zero
	// value means a fresh online fetch at Now.
	Freshness FreshnessInput
}

// New returns a Service using client with the default online fresh freshness.
func New(client Client) *Service {
	return &Service{Client: client}
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		t := s.Now()
		if !t.IsZero() {
			return t
		}
	}
	return time.Now().UTC()
}

func (s *Service) client() Client {
	if s == nil {
		return nil
	}
	return s.Client
}

// Search performs an AUR search using the Service freshness configuration.
func (s *Service) Search(ctx context.Context, terms []string) (SearchResult, error) {
	return s.SearchWithFreshness(ctx, terms, s.Freshness)
}

// SearchWithFreshness validates terms, performs one AUR RPC query per term,
// intersects results by package name (AND semantics), and returns
// deterministic metadata-only items.
func (s *Service) SearchWithFreshness(ctx context.Context, terms []string, in FreshnessInput) (SearchResult, error) {
	if err := ValidateSearchQueries(terms); err != nil {
		return SearchResult{}, err
	}
	client := s.client()
	if client == nil {
		return SearchResult{}, newError(
			"upstream.failed",
			1,
			"AUR metadata client is not configured",
			map[string]any{"operation": "search"},
			nil,
		)
	}
	ctx = normalizeContext(ctx)

	responses := make([][]aur.Package, 0, len(terms))
	for _, term := range terms {
		pkgs, err := client.Search(ctx, term)
		if err != nil {
			return SearchResult{}, mapClientError(err, "search")
		}
		if len(pkgs) > MaxSearchResults {
			return SearchResult{}, resultCapExceededError(len(pkgs))
		}
		for _, p := range pkgs {
			if p.Name == "" {
				return SearchResult{}, newError(
					"upstream.failed",
					1,
					"AUR search response contained a package without a name",
					map[string]any{"operation": "search"},
					nil,
				)
			}
		}
		responses = append(responses, pkgs)
	}

	// Intersect by package name across all query terms to preserve AND
	// semantics; only materialize packages from the first response.
	nameSets := make([]map[string]struct{}, len(responses))
	for i, pkgs := range responses {
		set := make(map[string]struct{}, len(pkgs))
		for _, p := range pkgs {
			set[p.Name] = struct{}{}
		}
		nameSets[i] = set
	}
	common := make(map[string]struct{})
	for name := range nameSets[0] {
		present := true
		for i := 1; i < len(nameSets); i++ {
			if _, ok := nameSets[i][name]; !ok {
				present = false
				break
			}
		}
		if present {
			common[name] = struct{}{}
		}
	}

	selected := make([]aur.Package, 0)
	for _, p := range responses[0] {
		if _, ok := common[p.Name]; ok {
			selected = append(selected, p)
		}
	}
	if len(selected) > MaxSearchResults {
		return SearchResult{}, resultCapExceededError(len(selected))
	}
	sortAURPackages(selected)

	items := make([]SearchItem, 0, len(selected))
	for _, p := range selected {
		items = append(items, searchItemFromPackage(p))
	}
	now := s.now()
	return SearchResult{
		Items:     items,
		Freshness: []DataFreshness{BuildDataFreshness(effectiveFreshness(in, now), now)},
	}, nil
}

// Info performs an AUR exact metadata lookup using the Service freshness
// configuration.
func (s *Service) Info(ctx context.Context, names []string) (InfoResult, error) {
	return s.InfoWithFreshness(ctx, names, s.Freshness)
}

// InfoWithFreshness validates and deduplicates names, batches exact AUR RPC
// lookups at up to 100 names with bounded encoded query length, and resolves
// every requested name to exactly one package base. Missing names fail with
// package.not_found and no partial result; ambiguity fails with choice.required
// and ordered candidates.
func (s *Service) InfoWithFreshness(ctx context.Context, names []string, in FreshnessInput) (InfoResult, error) {
	if err := ValidateInfoTargets(names); err != nil {
		return InfoResult{}, err
	}
	client := s.client()
	if client == nil {
		return InfoResult{}, newError(
			"upstream.failed",
			1,
			"AUR metadata client is not configured",
			map[string]any{"operation": "info"},
			nil,
		)
	}
	ctx = normalizeContext(ctx)
	unique := deduplicateNames(names)
	all, err := fetchInfoBatches(ctx, client, unique)
	if err != nil {
		return InfoResult{}, err
	}

	matched, err := resolveTargetRows(unique, all)
	if err != nil {
		return InfoResult{}, err
	}

	resolved := make([]resolvedPackage, 0)
	seen := make(map[string]struct{})
	for _, name := range unique {
		for _, rp := range matched[name] {
			key := packageIdentity(rp.pkg, rp.pkgbase)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			resolved = append(resolved, rp)
		}
	}
	sortResolvedPackages(resolved)

	items := make([]InfoItem, 0, len(resolved))
	for _, rp := range resolved {
		items = append(items, infoItemFromResolved(rp))
	}
	now := s.now()
	return InfoResult{
		Items:     items,
		Freshness: []DataFreshness{BuildDataFreshness(effectiveFreshness(in, now), now)},
	}, nil
}

// ResolvePkgbase resolves one exact AUR package name or pkgbase to a single
// package base, failing closed with package.not_found or choice.required.
func (s *Service) ResolvePkgbase(ctx context.Context, name string) (string, error) {
	if err := ValidateInfoTargets([]string{name}); err != nil {
		return "", err
	}
	client := s.client()
	if client == nil {
		return "", newError(
			"upstream.failed",
			1,
			"AUR metadata client is not configured",
			map[string]any{"operation": "info"},
			nil,
		)
	}
	ctx = normalizeContext(ctx)
	all, err := fetchInfoBatches(ctx, client, []string{name})
	if err != nil {
		return "", err
	}
	matched, err := resolveTargetRows([]string{name}, all)
	if err != nil {
		return "", err
	}
	rows := matched[name]
	bases := packageBases(rows)
	if len(bases) == 0 {
		return "", NewPackageNotFoundError([]string{name})
	}
	if len(bases) > 1 {
		return "", NewChoiceRequiredError(name, bases)
	}
	return bases[0], nil
}

// Search is a convenience wrapper around Service.Search.
func Search(ctx context.Context, client Client, terms []string) (SearchResult, error) {
	return (&Service{Client: client}).Search(ctx, terms)
}

// Info is a convenience wrapper around Service.Info.
func Info(ctx context.Context, client Client, names []string) (InfoResult, error) {
	return (&Service{Client: client}).Info(ctx, names)
}

// ResolvePkgbase is a convenience wrapper around Service.ResolvePkgbase.
func ResolvePkgbase(ctx context.Context, client Client, name string) (string, error) {
	return (&Service{Client: client}).ResolvePkgbase(ctx, name)
}

// effectiveFreshness synthesizes a fresh online timestamp only when the input
// is wholly zero. Explicit offline/stale/unknown inputs are preserved.
func effectiveFreshness(in FreshnessInput, now time.Time) FreshnessInput {
	if !in.Offline && !in.Stale && in.FetchedAt == nil && in.AgeSeconds == nil && in.Revision == nil {
		fetched := now.UTC()
		in.FetchedAt = &fetched
	}
	return in
}

func normalizeContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// ValidateSearchQuery validates a single AUR query term: 2-256 bytes, valid
// UTF-8, no control characters, not starting with '-' or '.', and only AUR
// identifier characters (letters, digits, @ . _ + -), matching the internal/aur
// RPC client grammar.
func ValidateSearchQuery(term string) error {
	return validateQueryAt(term, -1)
}

func validateQueryAt(term string, index int) error {
	if term == "" {
		return queryValidationError("must not be empty", index)
	}
	if len(term) < MinQueryBytes {
		return queryValidationError(fmt.Sprintf("must be at least %d bytes", MinQueryBytes), index)
	}
	if len(term) > MaxQueryBytes {
		return queryValidationError(fmt.Sprintf("must be at most %d bytes", MaxQueryBytes), index)
	}
	if !utf8.ValidString(term) {
		return queryValidationError("must be valid UTF-8", index)
	}
	if term[0] == '-' || term[0] == '.' {
		return queryValidationError("must not start with '-' or '.'", index)
	}
	for _, r := range term {
		if unicode.IsControl(r) {
			return queryValidationError("must not contain control characters", index)
		}
	}
	for i := 0; i < len(term); i++ {
		b := term[i]
		if isAURIdentByte(b) {
			continue
		}
		if b < 0x20 || b == 0x7f {
			return queryValidationError("must not contain control characters", index)
		}
		if b == '/' || b == '\\' {
			return queryValidationError("must not contain path separators", index)
		}
		return queryValidationError("contains invalid characters; allowed: letters, digits, @ . _ + -", index)
	}
	return nil
}

// ValidateSearchQueries validates 1-16 AUR query terms, each within the
// per-term grammar and bounded by the 64 KiB total operand limit. All terms
// are validated before any upstream request is made.
func ValidateSearchQueries(terms []string) error {
	if len(terms) == 0 {
		return newError(
			"usage.missing_argument",
			2,
			"at least one AUR search query term is required",
			map[string]any{
				"field":  "query",
				"reason": "one to sixteen query terms are required",
			},
			nil,
		)
	}
	if len(terms) > MaxSearchTerms {
		return newError(
			"usage.invalid_argument",
			2,
			fmt.Sprintf("at most %d AUR search query terms are allowed", MaxSearchTerms),
			map[string]any{
				"field":     "query",
				"max_terms": MaxSearchTerms,
				"count":     len(terms),
			},
			nil,
		)
	}
	total := 0
	for _, term := range terms {
		total += len(term)
		if total > MaxOperandBytes {
			return newError(
				"usage.invalid_argument",
				2,
				"AUR search operands exceed the total byte limit",
				map[string]any{
					"field":     "query",
					"max_bytes": MaxOperandBytes,
				},
				nil,
			)
		}
	}
	for i, term := range terms {
		if err := validateQueryAt(term, i); err != nil {
			return err
		}
	}
	return nil
}

func queryValidationError(reason string, index int) *Error {
	details := map[string]any{
		"field":  "query",
		"reason": reason,
	}
	if index >= 0 {
		details["index"] = index
	}
	return newError(
		"usage.invalid_argument",
		2,
		"invalid AUR search query term",
		details,
		nil,
	)
}

// ValidatePackageName validates an AUR package/pkgbase name using the v1
// package-name grammar: 1-255 ASCII bytes matching
// ^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$, never starting with '.' or '-'.
func ValidatePackageName(name string) error {
	return validatePackageNameAt(name, "name", -1)
}

func validatePackageNameAt(name, field string, index int) error {
	baseDetails := map[string]any{"field": field}
	if index >= 0 {
		baseDetails["index"] = index
	}
	fail := func(reason string) *Error {
		details := make(map[string]any, len(baseDetails)+1)
		for k, v := range baseDetails {
			details[k] = v
		}
		details["reason"] = reason
		return newError("usage.invalid_target", 2, "invalid AUR package name", details, nil)
	}
	if name == "" {
		return fail("must not be empty")
	}
	if len(name) > MaxPackageNameBytes {
		return fail(fmt.Sprintf("must be at most %d bytes", MaxPackageNameBytes))
	}
	if !utf8.ValidString(name) {
		return fail("must be valid UTF-8")
	}
	if name[0] == '-' || name[0] == '.' {
		return fail("must not start with '-' or '.'")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return fail("must not contain control characters")
		}
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if isAURIdentByte(b) {
			continue
		}
		if b < 0x20 || b == 0x7f {
			return fail("must not contain control characters")
		}
		if b == '/' || b == '\\' {
			return fail("must not contain path separators")
		}
		return fail("contains invalid characters; allowed: letters, digits, @ . _ + -")
	}
	return nil
}

// ValidateInfoTargets validates 1-256 AUR package names/pkgbases and the
// 64 KiB total operand bound. All targets are validated before any request.
func ValidateInfoTargets(names []string) error {
	if len(names) == 0 {
		return newError(
			"usage.missing_argument",
			2,
			"at least one AUR package name or pkgbase is required",
			map[string]any{
				"field":  "target",
				"reason": "one or more package targets are required",
			},
			nil,
		)
	}
	if len(names) > MaxInfoTargets {
		return newError(
			"usage.invalid_argument",
			2,
			fmt.Sprintf("at most %d AUR package targets are allowed", MaxInfoTargets),
			map[string]any{
				"field":     "target",
				"max_count": MaxInfoTargets,
				"count":     len(names),
			},
			nil,
		)
	}
	total := 0
	for _, name := range names {
		total += len(name)
		if total > MaxOperandBytes {
			return newError(
				"usage.invalid_argument",
				2,
				"AUR package operands exceed the total byte limit",
				map[string]any{
					"field":     "target",
					"max_bytes": MaxOperandBytes,
				},
				nil,
			)
		}
	}
	for i, name := range names {
		if err := validatePackageNameAt(name, "target", i); err != nil {
			return err
		}
	}
	return nil
}

// ValidateCommit validates an exact full commit SHA: 40 or 64 lowercase hex
// characters. Abbreviated refs and branch names are rejected.
func ValidateCommit(commit string) error {
	if len(commit) != 40 && len(commit) != 64 {
		return invalidCommitError()
	}
	for i := 0; i < len(commit); i++ {
		b := commit[i]
		if (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') {
			continue
		}
		return invalidCommitError()
	}
	return nil
}

func invalidCommitError() *Error {
	return newError(
		"usage.invalid_argument",
		2,
		"invalid AUR commit SHA",
		map[string]any{
			"field":  "commit",
			"reason": "must be an exact full 40- or 64-lowercase-hex commit SHA",
		},
		nil,
	)
}

func isAURIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '@' || b == '.' || b == '_' || b == '+' || b == '-'
}

func deduplicateNames(names []string) []string {
	seen := make(map[string]struct{}, len(names))
	unique := make([]string, 0, len(names))
	for _, name := range names {
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		unique = append(unique, name)
	}
	return unique
}

func fetchInfoBatches(ctx context.Context, client Client, unique []string) ([]aur.Package, error) {
	batches := splitInfoBatches(unique)
	all := make([]aur.Package, 0)
	for _, batch := range batches {
		pkgs, err := client.Info(ctx, batch...)
		if err != nil {
			return nil, mapClientError(err, "info")
		}
		for _, p := range pkgs {
			if p.Name == "" {
				return nil, newError(
					"upstream.failed",
					1,
					"AUR info response contained a package without a name",
					map[string]any{"operation": "info"},
					nil,
				)
			}
		}
		all = append(all, pkgs...)
	}
	return all, nil
}

// splitInfoBatches splits names into ordered batches of at most MaxInfoBatch
// names and bounded encoded query length. A single valid name always makes
// progress.
func splitInfoBatches(names []string) [][]string {
	const baseLen = len("/rpc/v5/info?")
	batches := make([][]string, 0, (len(names)+MaxInfoBatch-1)/MaxInfoBatch)
	current := make([]string, 0, MaxInfoBatch)
	for _, name := range names {
		if len(current) > 0 && (len(current) >= MaxInfoBatch || baseLen+encodedInfoQueryLen(append(append([]string(nil), current...), name)) > MaxInfoEncodedQueryBytes) {
			batches = append(batches, current)
			current = make([]string, 0, MaxInfoBatch)
		}
		current = append(current, name)
	}
	if len(current) > 0 {
		batches = append(batches, current)
	}
	return batches
}

func encodedInfoQueryLen(names []string) int {
	values := url.Values{}
	for _, name := range names {
		values.Add("arg[]", name)
	}
	return len(values.Encode())
}

type resolvedPackage struct {
	pkg     aur.Package
	pkgbase string
}

func packageBase(p aur.Package) string {
	if p.PackageBase != "" {
		return p.PackageBase
	}
	// PKGBUILD pkgbase defaults to the first pkgname when unset; tolerate RPC
	// rows that omit PackageBase.
	return p.Name
}

func resolveTargetRows(unique []string, all []aur.Package) (map[string][]resolvedPackage, error) {
	byName := make(map[string][]resolvedPackage)
	byBase := make(map[string][]resolvedPackage)
	for _, p := range all {
		if p.Name == "" {
			return nil, newError(
				"upstream.failed",
				1,
				"AUR info response contained a package without a name",
				map[string]any{"operation": "info"},
				nil,
			)
		}
		base := packageBase(p)
		rp := resolvedPackage{pkg: p, pkgbase: base}
		byName[p.Name] = append(byName[p.Name], rp)
		byBase[base] = append(byBase[base], rp)
	}

	matched := make(map[string][]resolvedPackage, len(unique))
	missing := make([]string, 0)
	type ambiguity struct {
		name  string
		bases []string
	}
	ambiguities := make([]ambiguity, 0)
	for _, name := range unique {
		rows := byName[name]
		if len(rows) == 0 {
			rows = byBase[name]
		}
		if len(rows) == 0 {
			missing = append(missing, name)
			continue
		}
		bases := packageBases(rows)
		if len(bases) > 1 {
			ambiguities = append(ambiguities, ambiguity{name: name, bases: bases})
			continue
		}
		matched[name] = rows
	}
	if len(missing) > 0 {
		return nil, NewPackageNotFoundError(missing)
	}
	if len(ambiguities) > 0 {
		return nil, NewChoiceRequiredError(ambiguities[0].name, ambiguities[0].bases)
	}
	return matched, nil
}

func packageBases(rows []resolvedPackage) []string {
	bases := make([]string, 0, len(rows))
	for _, rp := range rows {
		bases = append(bases, rp.pkgbase)
	}
	return uniqueSortedStrings(bases)
}

func searchItemFromPackage(p aur.Package) SearchItem {
	return SearchItem{
		Name:        p.Name,
		Version:     p.Version,
		Arch:        ArchUnknown,
		Description: descriptionPtr(p.Description),
		Source:      AURSourceRef(),
	}
}

func infoItemFromResolved(rp resolvedPackage) InfoItem {
	return InfoItem{
		Name:             rp.pkg.Name,
		Version:          rp.pkg.Version,
		Arch:             ArchUnknown,
		Description:      descriptionPtr(rp.pkg.Description),
		Source:           AURSourceRef(),
		Installed:        false,
		InstalledVersion: nil,
	}
}

func descriptionPtr(desc string) *string {
	if desc == "" {
		return nil
	}
	value := desc
	return &value
}

func sortAURPackages(pkgs []aur.Package) {
	sort.Slice(pkgs, func(i, j int) bool {
		a, b := pkgs[i], pkgs[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		ba, bb := packageBase(a), packageBase(b)
		if ba != bb {
			return ba < bb
		}
		if a.Description != b.Description {
			return a.Description < b.Description
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.PackageBaseID < b.PackageBaseID
	})
}

func sortResolvedPackages(pkgs []resolvedPackage) {
	sort.Slice(pkgs, func(i, j int) bool {
		a, b := pkgs[i], pkgs[j]
		if a.pkg.Name != b.pkg.Name {
			return a.pkg.Name < b.pkg.Name
		}
		if a.pkg.Version != b.pkg.Version {
			return a.pkg.Version < b.pkg.Version
		}
		if a.pkgbase != b.pkgbase {
			return a.pkgbase < b.pkgbase
		}
		if a.pkg.Description != b.pkg.Description {
			return a.pkg.Description < b.pkg.Description
		}
		if a.pkg.ID != b.pkg.ID {
			return a.pkg.ID < b.pkg.ID
		}
		return a.pkg.PackageBaseID < b.pkg.PackageBaseID
	})
}

func packageIdentity(p aur.Package, base string) string {
	return p.Name + "\x00" + base + "\x00" + p.Version + "\x00" + p.Description
}

func uniqueSortedStrings(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func resultCapExceededError(count int) *Error {
	return newError(
		"usage.invalid_argument",
		2,
		"AUR search returned too many package results",
		map[string]any{
			"hint":  "narrow the AUR search query",
			"limit": MaxSearchResults,
			"count": count,
		},
		nil,
	)
}

func mapClientError(err error, operation string) *Error {
	if err == nil {
		return nil
	}
	var coded *Error
	if errors.As(err, &coded) {
		return coded
	}
	var transportErr *aur.TransportError
	if errors.As(err, &transportErr) && transportErr != nil {
		// TransportError.Error() is already sanitized; never include the
		// underlying cause text, URL, query, or targets in mapped output.
		return newError(
			"upstream.failed",
			1,
			"AUR upstream "+operation+" failed",
			map[string]any{"operation": operation},
			err,
		)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return newError(
			"cancelled",
			5,
			"AUR "+operation+" was cancelled",
			map[string]any{
				"operation": operation,
				"reason":    "context_cancelled",
			},
			err,
		)
	}
	var verr *aur.ValidationError
	if errors.As(err, &verr) {
		details := map[string]any{
			"field":  safeFieldName(verr.Field),
			"reason": truncateText(verr.Reason, 256),
		}
		return newError(
			"usage.invalid_argument",
			2,
			"AUR "+operation+" input was rejected",
			details,
			err,
		)
	}
	var limitErr *aur.ResultLimitError
	if errors.As(err, &limitErr) {
		return newError(
			"usage.invalid_argument",
			2,
			"AUR search returned too many package results",
			map[string]any{
				"hint":  "narrow the AUR search query",
				"limit": limitErr.Limit,
				"count": limitErr.Count,
			},
			err,
		)
	}
	var apiErr *aur.APIError
	if errors.As(err, &apiErr) {
		msg := strings.TrimSpace(apiErr.Message)
		switch strings.ToLower(msg) {
		case "query arg too small.":
			return newError(
				"usage.invalid_argument",
				2,
				"AUR query term is too small",
				map[string]any{
					"hint":   "each AUR search term must be at least 2 characters",
					"reason": truncateText(msg, 256),
				},
				err,
			)
		case "too many package results.":
			return newError(
				"usage.invalid_argument",
				2,
				"AUR search returned too many package results",
				map[string]any{
					"hint":   "narrow the AUR search query",
					"reason": truncateText(msg, 256),
				},
				err,
			)
		case "incorrect by field specified.":
			return newError(
				"usage.invalid_argument",
				2,
				"AUR query used an unsupported search field",
				map[string]any{
					"reason": truncateText(msg, 256),
				},
				err,
			)
		default:
			details := map[string]any{
				"operation": operation,
			}
			if apiErr.StatusCode > 0 {
				details["status_code"] = apiErr.StatusCode
			}
			return newError("upstream.failed", 1, "AUR upstream request failed", details, err)
		}
	}
	var malformed *aur.MalformedResponseError
	if errors.As(err, &malformed) {
		return newError(
			"upstream.failed",
			1,
			"AUR upstream response was malformed",
			map[string]any{
				"operation": operation,
				"reason":    "malformed_response",
			},
			err,
		)
	}
	if errors.Is(err, aur.ErrResponseTooLarge) {
		return newError(
			"upstream.failed",
			1,
			"AUR upstream response exceeded the allowed size",
			map[string]any{"operation": operation},
			err,
		)
	}
	// Generic fallback: never interpolate raw error text (which may include
	// URLs, query strings, targets, or transport details) into the message or
	// details.
	return newError(
		"upstream.failed",
		1,
		"AUR upstream "+operation+" failed",
		map[string]any{"operation": operation},
		err,
	)
}

func safeFieldName(field string) string {
	switch field {
	case "", "name", "query", "target":
		if field == "" {
			return "input"
		}
		return field
	default:
		return "input"
	}
}

func truncateText(s string, max int) string {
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

// ApprovalFile is one reviewed file entry in a pscku.aur.approval.v1 record.
type ApprovalFile struct {
	Path   string `json:"path"`
	Mode   string `json:"mode"`
	SHA256 string `json:"sha256"`
}

// Approval is the content shape of a pscku.aur.approval.v1 record.
type Approval struct {
	Schema    string         `json:"schema"`
	Pkgbase   string         `json:"pkgbase"`
	Commit    string         `json:"commit"`
	Files     []ApprovalFile `json:"files"`
	CreatedAt string         `json:"created_at"`
}

// ReviewPrerequisites describes the interactive review gate state.
type ReviewPrerequisites struct {
	Pkgbase     string
	Interactive bool
	NoInput     bool
	Approved    bool
}

// CheckReviewEligibility fails closed with review.required unless review is
// interactive, input is enabled, and the typed approval was obtained. Metadata,
// --yes, and cached results can never satisfy this gate.
func CheckReviewEligibility(p ReviewPrerequisites) error {
	if err := ValidatePackageName(p.Pkgbase); err != nil {
		return err
	}
	if !p.Interactive || p.NoInput || !p.Approved {
		return NewReviewRequiredError(p.Pkgbase)
	}
	return nil
}

// BuildPrerequisites describes the approval prerequisites for aur build.
type BuildPrerequisites struct {
	Pkgbase  string
	Commit   string
	Approval *Approval
	// ApprovalRecordQueried indicates an explicitly referenced/queried
	// approval record was expected; a missing record is review.not_found (4),
	// otherwise a missing required approval is review.required (5).
	ApprovalRecordQueried bool
	// CurrentFiles, when non-nil, is the ordered reviewed file list that must
	// exactly match Approval.Files (path, mode, and sha256, in order).
	CurrentFiles []ApprovalFile
}

// CheckBuildEligibility verifies the exact pkgbase/commit approval prerequisite
// before any workspace fetch or build. Missing required approval fails
// review.required (5); an explicitly queried missing record fails
// review.not_found (4); an existing malformed/mismatched approval fails
// verification.failed (5) with the canonical planner.review.invalid_approval
// diagnostic. Invalid/mismatched approval is never mapped to review.required.
func CheckBuildEligibility(p BuildPrerequisites) error {
	if err := ValidatePackageName(p.Pkgbase); err != nil {
		return err
	}
	if err := ValidateCommit(p.Commit); err != nil {
		return err
	}
	if p.Approval == nil {
		if p.ApprovalRecordQueried {
			return NewReviewNotFoundError(p.Pkgbase, p.Commit)
		}
		return NewReviewRequiredError(p.Pkgbase)
	}
	if p.Approval.Schema != ApprovalSchemaV1 {
		return NewInvalidApprovalError(p.Pkgbase, "approval schema is missing or unsupported")
	}
	if p.Approval.Pkgbase != p.Pkgbase {
		return NewInvalidApprovalError(p.Pkgbase, "approval pkgbase does not match the requested pkgbase")
	}
	if p.Approval.Commit != p.Commit {
		return NewInvalidApprovalError(p.Pkgbase, "approval commit does not match the exact requested commit")
	}
	if err := validateApprovalFiles(p.Approval.Files); err != nil {
		return NewInvalidApprovalError(p.Pkgbase, err.Error())
	}
	if p.CurrentFiles != nil {
		if err := compareApprovalFiles(p.Approval.Files, p.CurrentFiles); err != nil {
			return NewInvalidApprovalError(p.Pkgbase, err.Error())
		}
	}
	return nil
}

// CheckInstallEligibility always fails closed in v1 with
// policy.verified_staging_unavailable (5) before any fetch, build, or
// elevation. Build success and metadata never authorize installation.
func CheckInstallEligibility(pkgbase string) error {
	return NewVerifiedStagingUnavailableError(pkgbase)
}

func validateApprovalFiles(files []ApprovalFile) error {
	if len(files) == 0 {
		return errors.New("approval record contains no reviewed files")
	}
	for i, f := range files {
		if f.Path == "" {
			return fmt.Errorf("approval file %d has an empty path", i)
		}
		if !utf8.ValidString(f.Path) {
			return fmt.Errorf("approval file %d path is not valid UTF-8", i)
		}
		for _, r := range f.Path {
			if unicode.IsControl(r) || r == 0 {
				return fmt.Errorf("approval file %d path contains control characters", i)
			}
		}
		if f.Mode != "100644" && f.Mode != "100755" {
			return fmt.Errorf("approval file %d has invalid mode %q", i, truncateText(f.Mode, 16))
		}
		if len(f.SHA256) != 64 {
			return fmt.Errorf("approval file %d has invalid sha256", i)
		}
		for j := 0; j < len(f.SHA256); j++ {
			b := f.SHA256[j]
			if (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') {
				continue
			}
			return fmt.Errorf("approval file %d has invalid sha256", i)
		}
	}
	return nil
}

func compareApprovalFiles(approved, current []ApprovalFile) error {
	if len(approved) != len(current) {
		return errors.New("approval file set does not match the current reviewed files")
	}
	for i := range approved {
		if approved[i] != current[i] {
			return fmt.Errorf("approval file entry %d does not match the current reviewed file", i)
		}
	}
	return nil
}
