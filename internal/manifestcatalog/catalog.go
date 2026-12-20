// Package manifestcatalog adapts verified external manifest v1 sources into
// read-only pscku search/info catalog data and freshness metadata.
//
// The catalog is intentionally read-only and deterministic. It accepts
// caller-configured sources in resolution order and an injectable Loader (and,
// for the default manifest loader, an injectable Fetcher) so tests and callers
// can supply synthetic manifests without network access.
//
// Manifest v1 carries package identity and artifact-verification data only.
// Every adapted entry is therefore labeled metadata_status=identity_only, even
// if an older baseline manifest parser exposes relation fields. Resolution
// helpers that require depends/conflicts/provides/replaces metadata fail closed
// with planner.external.metadata_unavailable (CLI policy.metadata_unavailable)
// rather than inferring or trusting missing metadata.
package manifestcatalog

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"pscku/internal/external"
)

const (
	// CodePlannerExternalMetadataUnavailable is the canonical planner
	// diagnostic code returned when relation metadata is required but an
	// external manifest v1 entry is identity-only.
	CodePlannerExternalMetadataUnavailable = "planner.external.metadata_unavailable"

	// CodePolicyMetadataUnavailable is the canonical CLI policy code mapped from
	// CodePlannerExternalMetadataUnavailable.
	CodePolicyMetadataUnavailable = "policy.metadata_unavailable"

	// DefaultStalenessSeconds is the registry default staleness threshold used
	// when a source does not configure a positive limit.
	DefaultStalenessSeconds int64 = 86400

	SourceKindExternal = "external"

	maxSearchTerms      = 16
	maxSearchTermBytes  = 256
	maxInfoTargets      = 256
	maxInfoOperandBytes = 64 * 1024
	maxSourceLocation   = 2048
)

var (
	sourceIDRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	packageNameRE = regexp.MustCompile(`^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$`)
	versionRE     = regexp.MustCompile(`^[A-Za-z0-9@._+~:-]{1,255}$`)
	archRE        = regexp.MustCompile(`^[A-Za-z0-9_]{1,32}$`)

	reservedSourceIDs = map[string]struct{}{
		"official": {},
		"external": {},
		"aur":      {},
		"local":    {},
	}
)

// Source is one configured external source. Sources passed to NewCatalog are
// ordered; that slice order is the authoritative external source order.
type Source struct {
	ID               string
	Location         string
	Enabled          bool
	StalenessSeconds int64
}

// SourceRef is the canonical pscku source reference for catalog items.
type SourceRef struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// MetadataStatus labels the completeness of candidate metadata.
type MetadataStatus string

const (
	// MetadataStatusIdentityOnly means only package identity/artifact fields
	// are available; relation metadata is unavailable.
	MetadataStatusIdentityOnly MetadataStatus = "identity_only"
	// MetadataStatusComplete means a verified metadata adapter supplied relation
	// metadata. Manifest v1 candidates are never complete.
	MetadataStatusComplete MetadataStatus = "complete"
)

// MetadataRequirement identifies a relation field required by resolution.
type MetadataRequirement string

const (
	MetadataRequiresDepends   MetadataRequirement = "depends"
	MetadataRequiresConflicts MetadataRequirement = "conflicts"
	MetadataRequiresProvides  MetadataRequirement = "provides"
	MetadataRequiresReplaces  MetadataRequirement = "replaces"
)

// Package is the normalized package identity supplied by a Loader. The
// MetadataStatus is always assigned by the catalog as identity_only.
type Package struct {
	Name        string
	Version     string
	Arch        string
	Description string
	Filename    string
	URL         string
	SHA256      string
	Size        int64
}

// LoadedSource is the result returned by a Loader for one source.
//
// Either Manifest (the baseline internal/external parsed manifest) or Packages
// (an adapter carrying explicit architecture/version records) must be supplied.
// If Packages is non-nil it is used as-is; an explicitly empty non-nil slice
// represents a source with no packages. Manifest and Packages are not combined.
type LoadedSource struct {
	Manifest    *external.Manifest
	Packages    []Package
	Revision    any // integer/string or nil, per DataFreshness
	FetchedAt   *time.Time
	Offline     bool
	Stale       bool
	StaleReason string
}

// LoadRequest describes one source load. Offline is true when the caller
// requires cached/verified metadata only and no network access.
type LoadRequest struct {
	Source  Source
	Offline bool
}

// Loader loads one configured external source into catalog form.
type Loader interface {
	Load(ctx context.Context, req LoadRequest) (*LoadedSource, error)
}

// LoaderFunc adapts a function to Loader.
type LoaderFunc func(ctx context.Context, req LoadRequest) (*LoadedSource, error)

// Load implements Loader.
func (f LoaderFunc) Load(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
	return f(ctx, req)
}

// Fetcher retrieves raw manifest bytes from a validated source location. It is
// structurally identical to external.Fetcher.
type Fetcher interface {
	Fetch(ctx context.Context, url string) ([]byte, error)
}

// FetcherFunc adapts a function to Fetcher.
type FetcherFunc func(ctx context.Context, url string) ([]byte, error)

// Fetch implements Fetcher.
func (f FetcherFunc) Fetch(ctx context.Context, url string) ([]byte, error) {
	return f(ctx, url)
}

// ManifestLoader is the default online Loader. It fetches the source manifest
// through the injected Fetcher and uses the baseline strict parser in
// internal/external.
type ManifestLoader struct {
	Fetcher Fetcher
	// Now supplies the successful fetch timestamp. Nil means time.Now.
	Now func() time.Time
}

// Load implements Loader. In offline mode it fails closed without calling the
// Fetcher; callers needing cached offline metadata should inject a cache-backed
// Loader instead.
func (l *ManifestLoader) Load(ctx context.Context, req LoadRequest) (*LoadedSource, error) {
	ref := SourceRef{Kind: SourceKindExternal, ID: req.Source.ID}
	if req.Offline {
		return nil, &OfflineMetadataError{Source: ref}
	}
	if l == nil || l.Fetcher == nil {
		return nil, errors.New("manifestcatalog: manifest loader has nil fetcher")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	m, err := external.Load(ctx, req.Source.Location, l.Fetcher)
	if err != nil {
		return nil, &SourceError{Source: ref, CodeName: "source.unavailable", Err: err}
	}
	now := time.Now
	if l.Now != nil {
		now = l.Now
	}
	fetched := now().UTC()
	return &LoadedSource{Manifest: m, FetchedAt: &fetched}, nil
}

// Options controls catalog freshness evaluation.
type Options struct {
	// Offline labels all catalog freshness entries offline.
	Offline bool
	// Now is the clock used to compute age_seconds/staleness. Nil means
	// time.Now. It is read once per NewCatalog call.
	Now func() time.Time
}

// DataFreshness is the canonical pscku freshness record.
type DataFreshness struct {
	Source     SourceRef `json:"source"`
	Offline    bool      `json:"offline"`
	Stale      bool      `json:"stale"`
	FetchedAt  *string   `json:"fetched_at"`
	Revision   any       `json:"revision"`
	AgeSeconds *int64    `json:"age_seconds"`
}

// SearchItem is the canonical pscku search result item.
type SearchItem struct {
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	Arch        string    `json:"arch"`
	Description *string   `json:"description"`
	Source      SourceRef `json:"source"`
}

// InfoItem is the canonical pscku info result item.
type InfoItem struct {
	Name             string    `json:"name"`
	Version          string    `json:"version"`
	Arch             string    `json:"arch"`
	Description      *string   `json:"description"`
	Source           SourceRef `json:"source"`
	Installed        bool      `json:"installed"`
	InstalledVersion *string   `json:"installed_version"`
}

// SearchResult is the data payload for search.
type SearchResult struct {
	Items     []SearchItem    `json:"items"`
	Freshness []DataFreshness `json:"freshness"`
}

// InfoResult is the data payload for info.
type InfoResult struct {
	Items     []InfoItem      `json:"items"`
	Freshness []DataFreshness `json:"freshness"`
}

// Candidate is an immutable catalog entry including provenance and metadata
// completeness labeling.
type Candidate struct {
	Name           string         `json:"name"`
	Version        string         `json:"version"`
	Arch           string         `json:"arch"`
	Description    string         `json:"description,omitempty"`
	Filename       string         `json:"filename,omitempty"`
	URL            string         `json:"url,omitempty"`
	SHA256         string         `json:"sha256,omitempty"`
	Size           int64          `json:"size,omitempty"`
	Source         SourceRef      `json:"source"`
	MetadataStatus MetadataStatus `json:"metadata_status"`
}

// Diagnostic is a bounded structured source-load problem.
type Diagnostic struct {
	Severity string         `json:"severity"`
	Code     string         `json:"code"`
	Stage    string         `json:"stage"`
	Message  string         `json:"message"`
	Subject  string         `json:"subject,omitempty"`
	Details  map[string]any `json:"details"`
}

// InvalidInputError reports invalid search terms or info targets.
type InvalidInputError struct {
	Field  string
	Index  int
	Reason string
	CodeID string
}

// Code returns the stable error code (usage.invalid_argument or
// usage.invalid_target).
func (e *InvalidInputError) Code() string {
	if e.CodeID != "" {
		return e.CodeID
	}
	return "usage.invalid_argument"
}

// Error implements error.
func (e *InvalidInputError) Error() string {
	if e.Index >= 0 {
		return fmt.Sprintf("manifestcatalog: invalid %s[%d]: %s", e.Field, e.Index, e.Reason)
	}
	return fmt.Sprintf("manifestcatalog: invalid %s: %s", e.Field, e.Reason)
}

// NotFoundError reports a requested info target absent from every valid source.
type NotFoundError struct {
	Target string
}

// Code returns the stable CLI error code.
func (e *NotFoundError) Code() string { return "package.not_found" }

// Error implements error.
func (e *NotFoundError) Error() string {
	return fmt.Sprintf("manifestcatalog: package not found: %s", e.Target)
}

// InvalidSourceError reports invalid catalog source configuration.
type InvalidSourceError struct {
	Source string
	Index  int
	Reason string
}

// Code returns the canonical planner source-invalid diagnostic code.
func (e *InvalidSourceError) Code() string { return "planner.source.invalid" }

// Error implements error.
func (e *InvalidSourceError) Error() string {
	if e.Index >= 0 {
		return fmt.Sprintf("manifestcatalog: invalid source %q at index %d: %s", e.Source, e.Index, e.Reason)
	}
	return fmt.Sprintf("manifestcatalog: invalid source %q: %s", e.Source, e.Reason)
}

// InvalidMetadataError reports all-or-nothing source metadata validation
// failure. The offending source contributes no candidates.
type InvalidMetadataError struct {
	Source SourceRef
	Reason string
}

// Code returns the canonical planner metadata-invalid diagnostic code.
func (e *InvalidMetadataError) Code() string { return "planner.metadata.invalid" }

// Error implements error.
func (e *InvalidMetadataError) Error() string {
	return fmt.Sprintf("manifestcatalog: invalid metadata from external source %q: %s", e.Source.ID, e.Reason)
}

// SourceError is a structured source load/verification failure.
type SourceError struct {
	Source   SourceRef
	CodeName string
	Err      error
}

// Code returns the diagnostic code.
func (e *SourceError) Code() string {
	if e.CodeName != "" {
		return e.CodeName
	}
	return "source.unavailable"
}

// Error implements error.
func (e *SourceError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("manifestcatalog: source %q unavailable (%s)", e.Source.ID, e.Code())
	}
	return fmt.Sprintf("manifestcatalog: source %q unavailable (%s): %v", e.Source.ID, e.Code(), e.Err)
}

// Unwrap exposes the underlying cause.
func (e *SourceError) Unwrap() error { return e.Err }

// OfflineMetadataError reports that offline metadata was unavailable and no
// network attempt was made.
type OfflineMetadataError struct {
	Source SourceRef
}

// Code returns the canonical offline metadata-unavailable code.
func (e *OfflineMetadataError) Code() string { return "offline.metadata_unavailable" }

// Error implements error.
func (e *OfflineMetadataError) Error() string {
	return fmt.Sprintf("manifestcatalog: offline metadata unavailable for source %q", e.Source.ID)
}

// MetadataUnavailableError reports that resolution required relation metadata
// that identity-only manifest v1 cannot provide. It fails closed.
type MetadataUnavailableError struct {
	Source         SourceRef
	Package        string
	Requirement    MetadataRequirement
	MetadataStatus MetadataStatus
}

// Code returns the canonical planner diagnostic code.
func (e *MetadataUnavailableError) Code() string {
	return CodePlannerExternalMetadataUnavailable
}

// PolicyCode returns the canonical CLI policy error code mapped from Code.
func (e *MetadataUnavailableError) PolicyCode() string {
	return CodePolicyMetadataUnavailable
}

// Error implements error.
func (e *MetadataUnavailableError) Error() string {
	return fmt.Sprintf(
		"manifestcatalog: package %q from external source %q has metadata_status %q; %s metadata is unavailable (planner.external.metadata_unavailable)",
		e.Package, e.Source.ID, e.MetadataStatus, e.Requirement,
	)
}

// Catalog is an immutable, deterministic read-only view of verified external
// catalog entries and source freshness.
type Catalog struct {
	candidates  []Candidate
	byName      map[string][]Candidate
	freshness   []DataFreshness
	diagnostics []Diagnostic
}

// NewCatalog validates sources, loads each enabled source in order, and builds
// an immutable catalog. A source that fails to load or fails metadata
// validation contributes no candidates and produces a structured Diagnostic;
// other valid sources remain usable. Configuration errors (nil loader, invalid
// source records, duplicate source ids) are returned as errors before any load.
func NewCatalog(ctx context.Context, sources []Source, loader Loader, opts Options) (*Catalog, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if loader == nil {
		return nil, errors.New("manifestcatalog: nil loader")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	seenIDs := make(map[string]struct{}, len(sources))
	for i, src := range sources {
		if err := validateSource(src); err != nil {
			if ise, ok := err.(*InvalidSourceError); ok {
				ise.Index = i
			}
			return nil, err
		}
		if _, dup := seenIDs[src.ID]; dup {
			return nil, &InvalidSourceError{Source: src.ID, Index: i, Reason: "duplicate source id"}
		}
		seenIDs[src.ID] = struct{}{}
	}

	now := opts.Now().UTC()
	cat := &Catalog{
		byName:      make(map[string][]Candidate),
		freshness:   make([]DataFreshness, 0, len(sources)),
		diagnostics: make([]Diagnostic, 0),
	}

	type rankedCandidate struct {
		candidate Candidate
		rank      int
	}
	ranked := make([]rankedCandidate, 0)

	for rank, src := range sources {
		if !src.Enabled {
			continue
		}
		ref := SourceRef{Kind: SourceKindExternal, ID: src.ID}
		loaded, err := loader.Load(ctx, LoadRequest{Source: src, Offline: opts.Offline})
		if err != nil {
			cat.freshness = append(cat.freshness, errorFreshness(ref, src, opts.Offline))
			cat.diagnostics = append(cat.diagnostics, Diagnostic{
				Severity: "error",
				Code:     sourceDiagnosticCode(err, opts.Offline),
				Stage:    "resolve",
				Message:  fmt.Sprintf("external source %q could not be loaded", src.ID),
				Subject:  "source:" + src.ID,
				Details:  map[string]any{"source": ref, "error": boundedString(err.Error(), 512)},
			})
			continue
		}

		candidates, normErr := normalizeLoadedSource(loaded, ref)
		if normErr != nil {
			cat.freshness = append(cat.freshness, freshnessFor(ref, src, loaded, opts.Offline, now))
			code := "planner.metadata.invalid"
			var invalidMeta *InvalidMetadataError
			if !errors.As(normErr, &invalidMeta) {
				code = sourceDiagnosticCode(normErr, opts.Offline)
			}
			cat.diagnostics = append(cat.diagnostics, Diagnostic{
				Severity: "error",
				Code:     code,
				Stage:    "resolve",
				Message:  fmt.Sprintf("external source %q metadata is invalid and contributes no candidates", src.ID),
				Subject:  "source:" + src.ID,
				Details:  map[string]any{"source": ref, "error": boundedString(normErr.Error(), 512)},
			})
			continue
		}

		cat.freshness = append(cat.freshness, freshnessFor(ref, src, loaded, opts.Offline, now))
		for _, cand := range candidates {
			ranked = append(ranked, rankedCandidate{candidate: cand, rank: rank})
		}
	}

	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if a.rank != b.rank {
			return a.rank < b.rank
		}
		if a.candidate.Name != b.candidate.Name {
			return a.candidate.Name < b.candidate.Name
		}
		if a.candidate.Arch != b.candidate.Arch {
			return a.candidate.Arch < b.candidate.Arch
		}
		if a.candidate.Version != b.candidate.Version {
			return a.candidate.Version < b.candidate.Version
		}
		return a.candidate.Filename < b.candidate.Filename
	})

	cat.candidates = make([]Candidate, 0, len(ranked))
	for _, r := range ranked {
		cat.candidates = append(cat.candidates, r.candidate)
		cat.byName[r.candidate.Name] = append(cat.byName[r.candidate.Name], r.candidate)
	}

	return cat, nil
}

// AdaptManifest converts baseline internal/external manifest packages into
// normalized identity-only catalog packages.
//
// The baseline external.Package type does not carry an explicit arch field, so
// architecture is recovered from the conventional safe filename form
// <name>-<version>-<arch>.pkg.tar[.<compression>] when unambiguous; otherwise
// the package is labeled "any". Adapters that have richer architecture metadata
// should supply LoadedSource.Packages directly. Relation fields exposed by the
// baseline parser are deliberately ignored because manifest v1 is identity-only.
func AdaptManifest(m *external.Manifest) []Package {
	if m == nil {
		return nil
	}
	out := make([]Package, 0, len(m.Packages))
	for i := range m.Packages {
		p := &m.Packages[i]
		out = append(out, Package{
			Name:        p.Name,
			Version:     p.Version,
			Arch:        deriveArch(p.Name, p.Version, p.Filename),
			Description: p.Description,
			Filename:    p.Filename,
			URL:         p.URL,
			SHA256:      p.SHA256,
			Size:        p.Size,
		})
	}
	return out
}

func deriveArch(name, version, filename string) string {
	stem, ok := trimPackageExtension(filename)
	if !ok {
		return "any"
	}
	prefix := name + "-" + version + "-"
	if !strings.HasPrefix(stem, prefix) {
		return "any"
	}
	arch := stem[len(prefix):]
	if archRE.MatchString(arch) {
		return arch
	}
	return "any"
}

func trimPackageExtension(filename string) (string, bool) {
	extensions := []string{
		".pkg.tar.zst",
		".pkg.tar.xz",
		".pkg.tar.bz2",
		".pkg.tar.gz",
		".pkg.tar.lz4",
		".pkg.tar.lzo",
		".pkg.tar.lrz",
		".pkg.tar.lz",
		".pkg.tar.Z",
		".pkg.tar",
	}
	for _, ext := range extensions {
		if strings.HasSuffix(filename, ext) {
			return strings.TrimSuffix(filename, ext), true
		}
	}
	return "", false
}

func validateSource(src Source) error {
	if !sourceIDRE.MatchString(src.ID) {
		return &InvalidSourceError{Source: src.ID, Index: -1, Reason: "id must match ^[a-z0-9][a-z0-9_-]{0,31}$"}
	}
	if _, reserved := reservedSourceIDs[src.ID]; reserved {
		return &InvalidSourceError{Source: src.ID, Index: -1, Reason: "reserved source id"}
	}
	if src.Location == "" {
		return &InvalidSourceError{Source: src.ID, Index: -1, Reason: "location is empty"}
	}
	if len(src.Location) > maxSourceLocation {
		return &InvalidSourceError{Source: src.ID, Index: -1, Reason: fmt.Sprintf("location exceeds %d bytes", maxSourceLocation)}
	}
	for _, r := range src.Location {
		if r == 0 || r < 0x20 || r == 0x7f {
			return &InvalidSourceError{Source: src.ID, Index: -1, Reason: "location contains control characters"}
		}
	}
	if src.StalenessSeconds < 0 {
		return &InvalidSourceError{Source: src.ID, Index: -1, Reason: "staleness_seconds must not be negative"}
	}
	return nil
}

func normalizeLoadedSource(loaded *LoadedSource, ref SourceRef) ([]Candidate, error) {
	if loaded == nil {
		return nil, &InvalidMetadataError{Source: ref, Reason: "loader returned nil result"}
	}
	if _, err := normalizeRevision(loaded.Revision); err != nil {
		return nil, &InvalidMetadataError{Source: ref, Reason: err.Error()}
	}

	var pkgs []Package
	switch {
	case loaded.Packages != nil:
		pkgs = loaded.Packages
	case loaded.Manifest != nil:
		pkgs = AdaptManifest(loaded.Manifest)
	default:
		return nil, &InvalidMetadataError{Source: ref, Reason: "loaded source has neither manifest nor packages"}
	}

	seenIdentity := make(map[string]struct{}, len(pkgs))
	seenFilename := make(map[string]struct{}, len(pkgs))
	out := make([]Candidate, 0, len(pkgs))
	for i, p := range pkgs {
		if err := validatePackage(p); err != nil {
			return nil, &InvalidMetadataError{Source: ref, Reason: fmt.Sprintf("package %d: %s", i, err.Error())}
		}
		identity := p.Name + "\x00" + p.Arch + "\x00" + p.Version
		if _, dup := seenIdentity[identity]; dup {
			return nil, &InvalidMetadataError{
				Source: ref,
				Reason: fmt.Sprintf("duplicate package identity (name=%q, arch=%q, version=%q)", p.Name, p.Arch, p.Version),
			}
		}
		seenIdentity[identity] = struct{}{}
		if p.Filename != "" {
			if _, dup := seenFilename[p.Filename]; dup {
				return nil, &InvalidMetadataError{Source: ref, Reason: fmt.Sprintf("duplicate package filename %q", p.Filename)}
			}
			seenFilename[p.Filename] = struct{}{}
		}
		out = append(out, Candidate{
			Name:           p.Name,
			Version:        p.Version,
			Arch:           p.Arch,
			Description:    p.Description,
			Filename:       p.Filename,
			URL:            p.URL,
			SHA256:         p.SHA256,
			Size:           p.Size,
			Source:         ref,
			MetadataStatus: MetadataStatusIdentityOnly,
		})
	}
	return out, nil
}

func validatePackage(p Package) error {
	if len(p.Name) < 1 || len(p.Name) > 255 || !packageNameRE.MatchString(p.Name) {
		return fmt.Errorf("invalid package name")
	}
	if len(p.Version) < 1 || len(p.Version) > 255 || !versionRE.MatchString(p.Version) {
		return fmt.Errorf("invalid package version")
	}
	if len(p.Arch) < 1 || len(p.Arch) > 32 || !archRE.MatchString(p.Arch) {
		return fmt.Errorf("invalid package arch")
	}
	if !utf8.ValidString(p.Description) {
		return fmt.Errorf("package description is not valid UTF-8")
	}
	if strings.ContainsRune(p.Description, 0) {
		return fmt.Errorf("package description contains NUL")
	}
	if p.Size < 0 {
		return fmt.Errorf("invalid package size")
	}
	if p.Filename != "" {
		if err := validateFilename(p.Filename); err != nil {
			return err
		}
	}
	return nil
}

func validateFilename(name string) error {
	if len(name) > 255 {
		return fmt.Errorf("package filename exceeds 255 bytes")
	}
	if strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return fmt.Errorf("invalid package filename")
	}
	for _, r := range name {
		if r <= 0x20 || r == 0x7f {
			return fmt.Errorf("invalid package filename")
		}
	}
	return nil
}

func normalizeRevision(rev any) (any, error) {
	switch v := rev.(type) {
	case nil:
		return nil, nil
	case string:
		return v, nil
	case int:
		return int64(v), nil
	case int64:
		return v, nil
	case uint64:
		if v > math.MaxInt64 {
			return nil, fmt.Errorf("revision integer out of range")
		}
		return int64(v), nil
	default:
		return nil, fmt.Errorf("revision must be an integer, string, or null")
	}
}

func freshnessFor(ref SourceRef, src Source, loaded *LoadedSource, catalogOffline bool, now time.Time) DataFreshness {
	f := DataFreshness{
		Source:  ref,
		Offline: catalogOffline,
		Stale:   true,
	}
	if loaded == nil {
		return f
	}
	if loaded.Offline {
		f.Offline = true
	}
	if rev, err := normalizeRevision(loaded.Revision); err == nil {
		f.Revision = rev
	}
	if loaded.FetchedAt != nil {
		fetched := loaded.FetchedAt.UTC()
		formatted := fetched.Format(time.RFC3339)
		f.FetchedAt = &formatted
		age := now.Sub(fetched)
		if age >= 0 {
			seconds := int64(age / time.Second)
			f.AgeSeconds = &seconds
		}
	}

	limit := src.StalenessSeconds
	if limit == 0 {
		limit = DefaultStalenessSeconds
	}
	if f.FetchedAt == nil || f.AgeSeconds == nil {
		f.Stale = true
	} else {
		f.Stale = *f.AgeSeconds > limit
	}
	if loaded.Stale || loaded.StaleReason != "" {
		f.Stale = true
	}
	return f
}

func errorFreshness(ref SourceRef, src Source, catalogOffline bool) DataFreshness {
	return freshnessFor(ref, src, nil, catalogOffline, time.Time{})
}

func boundedString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}

func sourceDiagnosticCode(err error, offline bool) string {
	var coder interface{ Code() string }
	if errors.As(err, &coder) {
		if code := coder.Code(); code != "" {
			return code
		}
	}
	if offline {
		return "offline.metadata_unavailable"
	}
	return "source.unavailable"
}

// Candidates returns a copy of all catalog candidates in deterministic order.
func (c *Catalog) Candidates() []Candidate {
	if c == nil {
		return []Candidate{}
	}
	out := make([]Candidate, len(c.candidates))
	copy(out, c.candidates)
	return out
}

// Lookup returns all exact-name candidates in deterministic order. It is a
// read-only identity lookup and does not require relation metadata.
func (c *Catalog) Lookup(name string) []Candidate {
	if c == nil {
		return []Candidate{}
	}
	matches := c.byName[name]
	out := make([]Candidate, len(matches))
	copy(out, matches)
	return out
}

// Freshness returns a copy of the source freshness records in source order.
func (c *Catalog) Freshness() []DataFreshness {
	if c == nil {
		return []DataFreshness{}
	}
	return cloneFreshness(c.freshness)
}

// Diagnostics returns a copy of structured source-load diagnostics.
func (c *Catalog) Diagnostics() []Diagnostic {
	if c == nil {
		return []Diagnostic{}
	}
	out := make([]Diagnostic, len(c.diagnostics))
	for i, d := range c.diagnostics {
		out[i] = d
		if d.Details != nil {
			details := make(map[string]any, len(d.Details))
			for k, v := range d.Details {
				details[k] = v
			}
			out[i].Details = details
		}
	}
	return out
}

// Search returns entries matching all literal terms (fixed-string AND matching
// over package name and description). Invalid terms return InvalidInputError.
// No matches is a successful empty result.
func (c *Catalog) Search(terms []string) (*SearchResult, error) {
	if err := validateSearchTerms(terms); err != nil {
		return nil, err
	}
	items := make([]SearchItem, 0)
	if c != nil {
		for _, cand := range c.candidates {
			if matchesAllTerms(cand, terms) {
				items = append(items, SearchItem{
					Name:        cand.Name,
					Version:     cand.Version,
					Arch:        cand.Arch,
					Description: descriptionPtr(cand.Description),
					Source:      cand.Source,
				})
			}
		}
	}
	var freshness []DataFreshness
	if c != nil {
		freshness = cloneFreshness(c.freshness)
	} else {
		freshness = []DataFreshness{}
	}
	return &SearchResult{Items: items, Freshness: freshness}, nil
}

// Info performs exact-name lookups. Every requested target must resolve; a
// missing target returns NotFoundError (package.not_found) with no partial
// result. All distinct matching source/arch/version entries are returned in
// deterministic order. installed maps installed package name to version.
func (c *Catalog) Info(targets []string, installed map[string]string) (*InfoResult, error) {
	if err := validateInfoTargets(targets); err != nil {
		return nil, err
	}
	wanted := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		wanted[target] = struct{}{}
		if c == nil || len(c.byName[target]) == 0 {
			return nil, &NotFoundError{Target: target}
		}
	}
	items := make([]InfoItem, 0)
	if c != nil {
		for _, cand := range c.candidates {
			if _, ok := wanted[cand.Name]; !ok {
				continue
			}
			item := InfoItem{
				Name:        cand.Name,
				Version:     cand.Version,
				Arch:        cand.Arch,
				Description: descriptionPtr(cand.Description),
				Source:      cand.Source,
			}
			if version, ok := installed[cand.Name]; ok {
				item.Installed = true
				v := version
				item.InstalledVersion = &v
			}
			items = append(items, item)
		}
	}
	var freshness []DataFreshness
	if c != nil {
		freshness = cloneFreshness(c.freshness)
	} else {
		freshness = []DataFreshness{}
	}
	return &InfoResult{Items: items, Freshness: freshness}, nil
}

// EnsureResolutionMetadata fails closed when requirement needs relation
// metadata that the candidate does not provide. Manifest v1 candidates are
// identity-only, so all four relation requirements return a typed
// *MetadataUnavailableError unless a future verified adapter supplies
// metadata_status=complete.
func EnsureResolutionMetadata(cand Candidate, requirement MetadataRequirement) error {
	if !validMetadataRequirement(requirement) {
		return &InvalidInputError{Field: "requirement", Index: -1, Reason: "unknown metadata requirement"}
	}
	if cand.MetadataStatus == MetadataStatusComplete {
		return nil
	}
	return &MetadataUnavailableError{
		Source:         cand.Source,
		Package:        cand.Name,
		Requirement:    requirement,
		MetadataStatus: cand.MetadataStatus,
	}
}

// RequireResolutionMetadata is the Candidate method form of
// EnsureResolutionMetadata.
func (c Candidate) RequireResolutionMetadata(requirement MetadataRequirement) error {
	return EnsureResolutionMetadata(c, requirement)
}

// RequireResolutionMetadata checks every exact-name candidate for target and
// fails closed with the documented typed metadata-unavailable error when
// resolution requires the given relation metadata.
func (c *Catalog) RequireResolutionMetadata(target string, requirement MetadataRequirement) error {
	if !validMetadataRequirement(requirement) {
		return &InvalidInputError{Field: "requirement", Index: -1, Reason: "unknown metadata requirement"}
	}
	if err := validateTarget(target); err != nil {
		return err
	}
	matches := c.Lookup(target)
	if len(matches) == 0 {
		return &NotFoundError{Target: target}
	}
	for _, cand := range matches {
		if err := EnsureResolutionMetadata(cand, requirement); err != nil {
			return err
		}
	}
	return nil
}

// RequireDependencyMetadata fails closed when dependency-closure metadata is
// required for target.
func (c *Catalog) RequireDependencyMetadata(target string) error {
	return c.RequireResolutionMetadata(target, MetadataRequiresDepends)
}

// RequireConflictMetadata fails closed when conflict metadata is required for
// target.
func (c *Catalog) RequireConflictMetadata(target string) error {
	return c.RequireResolutionMetadata(target, MetadataRequiresConflicts)
}

// RequireProvidesMetadata fails closed when provides/provider metadata is
// required for target.
func (c *Catalog) RequireProvidesMetadata(target string) error {
	return c.RequireResolutionMetadata(target, MetadataRequiresProvides)
}

// RequireReplacesMetadata fails closed when replaces metadata is required for
// target.
func (c *Catalog) RequireReplacesMetadata(target string) error {
	return c.RequireResolutionMetadata(target, MetadataRequiresReplaces)
}

func validMetadataRequirement(req MetadataRequirement) bool {
	switch req {
	case MetadataRequiresDepends, MetadataRequiresConflicts, MetadataRequiresProvides, MetadataRequiresReplaces:
		return true
	default:
		return false
	}
}

func validateSearchTerms(terms []string) error {
	if len(terms) < 1 || len(terms) > maxSearchTerms {
		return &InvalidInputError{Field: "term", Index: -1, Reason: fmt.Sprintf("must supply 1..%d search terms", maxSearchTerms)}
	}
	for i, term := range terms {
		if err := validateSearchTerm(term); err != nil {
			return &InvalidInputError{Field: "term", Index: i, Reason: err.Error()}
		}
	}
	return nil
}

func validateSearchTerm(term string) error {
	if len(term) < 1 || len(term) > maxSearchTermBytes {
		return fmt.Errorf("term must be 1..%d bytes", maxSearchTermBytes)
	}
	if !utf8.ValidString(term) {
		return fmt.Errorf("term is not valid UTF-8")
	}
	for _, r := range term {
		if r == 0 || unicode.IsControl(r) {
			return fmt.Errorf("term contains control characters")
		}
	}
	if term == "-" || strings.HasPrefix(term, "-") || strings.HasPrefix(term, ".") {
		return fmt.Errorf("term must not start with '-' or '.'")
	}
	return nil
}

func validateInfoTargets(targets []string) error {
	if len(targets) < 1 || len(targets) > maxInfoTargets {
		return &InvalidInputError{Field: "target", Index: -1, Reason: fmt.Sprintf("must supply 1..%d targets", maxInfoTargets), CodeID: "usage.invalid_target"}
	}
	total := 0
	for i, target := range targets {
		total += len(target)
		if total > maxInfoOperandBytes {
			return &InvalidInputError{Field: "target", Index: i, Reason: fmt.Sprintf("total operand bytes exceed %d", maxInfoOperandBytes), CodeID: "usage.invalid_target"}
		}
		if err := validateTarget(target); err != nil {
			return err
		}
	}
	return nil
}

func validateTarget(target string) error {
	if len(target) < 1 || len(target) > 255 || !packageNameRE.MatchString(target) {
		return &InvalidInputError{Field: "target", Index: -1, Reason: `target must match ^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$`, CodeID: "usage.invalid_target"}
	}
	return nil
}

func matchesAllTerms(cand Candidate, terms []string) bool {
	for _, term := range terms {
		if !strings.Contains(cand.Name, term) && !strings.Contains(cand.Description, term) {
			return false
		}
	}
	return true
}

func descriptionPtr(s string) *string {
	if s == "" {
		return nil
	}
	v := s
	return &v
}

func cloneFreshness(in []DataFreshness) []DataFreshness {
	out := make([]DataFreshness, len(in))
	for i, f := range in {
		out[i] = f
		if f.FetchedAt != nil {
			v := *f.FetchedAt
			out[i].FetchedAt = &v
		}
		if f.AgeSeconds != nil {
			v := *f.AgeSeconds
			out[i].AgeSeconds = &v
		}
	}
	return out
}
