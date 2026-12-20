package externalsource

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"pscku/internal/external"
)

// MaxPathBytes bounds source state and keyring path operands.
const MaxPathBytes = 4096

// MaxFingerprints bounds the number of configured trust fingerprints.
const MaxFingerprints = 32

// Source is one configured external manifest source plus the paths through
// which it persists durable state and its managed keyring.
type Source struct {
	ID             string
	Location       string
	Fingerprints   []string
	AllowedOrigins []string
	Limits         external.Limits
	StatePath      string
	KeyringDir     string
}

// Request describes one external-source load.
type Request struct {
	Source                 Source
	Offline                bool
	AllowTransportFallback bool
}

// Snapshot is the verified result of loading one external source.
type Snapshot struct {
	SourceID        string
	Revision        int64
	GeneratedAt     time.Time
	FetchedAt       time.Time
	Packages        []external.Package
	ManifestSHA256  string
	SignatureSHA256 string
	Offline         bool
	Stale           bool
	StaleReason     string
}

// Loader loads one configured external source into a verified Snapshot.
type Loader interface {
	Load(ctx context.Context, req Request) (*Snapshot, error)
}

// Fetcher retrieves a bounded remote resource.
type Fetcher interface {
	Fetch(ctx context.Context, url string, maxBytes int64) ([]byte, error)
}

// FetcherFunc adapts a function to Fetcher.
type FetcherFunc func(ctx context.Context, url string, maxBytes int64) ([]byte, error)

// Fetch implements Fetcher.
func (f FetcherFunc) Fetch(ctx context.Context, url string, maxBytes int64) ([]byte, error) {
	return f(ctx, url, maxBytes)
}

// LocalReader reads a named file inside a local source root directory.
type LocalReader interface {
	ReadFile(ctx context.Context, root, name string, maxBytes int64) ([]byte, error)
}

// LocalReaderFunc adapts a function to LocalReader.
type LocalReaderFunc func(ctx context.Context, root, name string, maxBytes int64) ([]byte, error)

// ReadFile implements LocalReader.
func (f LocalReaderFunc) ReadFile(ctx context.Context, root, name string, maxBytes int64) ([]byte, error) {
	return f(ctx, root, name, maxBytes)
}

var (
	sourceIDRE        = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	fingerprintRE     = regexp.MustCompile(`^(?:[0-9A-F]{40}|[0-9A-F]{64})$`)
	lowerSHA256HexRE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reservedSourceIDs = map[string]struct{}{
		"official": {},
		"external": {},
		"aur":      {},
		"local":    {},
	}
)

// ValidSourceID reports whether id matches the v1 source identifier grammar
// and is not a reserved class name.
func ValidSourceID(id string) bool {
	if !sourceIDRE.MatchString(id) {
		return false
	}
	_, reserved := reservedSourceIDs[id]
	return !reserved
}

func validateSourceID(id string) error {
	if !sourceIDRE.MatchString(id) {
		return errors.New("source id must match ^[a-z0-9][a-z0-9_-]{0,31}$")
	}
	if _, reserved := reservedSourceIDs[id]; reserved {
		return fmt.Errorf("source id %q is reserved", id)
	}
	return nil
}

func normalizeFingerprint(raw string) (string, error) {
	norm := strings.ToUpper(raw)
	if !fingerprintRE.MatchString(norm) {
		return "", errors.New("fingerprint must be a full 40- or 64-hex character value")
	}
	return norm, nil
}

func hasControlOrSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateCleanAbsolutePath(name, p string) error {
	if p == "" {
		return fmt.Errorf("%s must not be empty", name)
	}
	if len(p) > MaxPathBytes {
		return fmt.Errorf("%s exceeds %d bytes", name, MaxPathBytes)
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return fmt.Errorf("%s must not contain control characters", name)
		}
	}
	if strings.ContainsRune(p, '\\') {
		return fmt.Errorf("%s must not contain backslashes", name)
	}
	if !strings.HasPrefix(p, "/") || !filepath.IsAbs(p) {
		return fmt.Errorf("%s must be absolute", name)
	}
	if filepath.Clean(p) != p {
		return fmt.Errorf("%s must be a clean path", name)
	}
	if p == string(filepath.Separator) {
		return fmt.Errorf("%s must not be the filesystem root", name)
	}
	return nil
}

// NormalizeSource validates src and returns a canonical copy: source IDs and
// limits are checked, full fingerprints are normalized uppercase, allowed
// origins are normalized to exact lowercase https://host[:port] form, and the
// location and private path fields are validated.
func NormalizeSource(src Source) (Source, error) {
	out := src
	if err := validateSourceID(src.ID); err != nil {
		return Source{}, errf(CodeSourceUnavailable, "", "invalid source id", "", StageResolve, err)
	}
	if _, err := ClassifyLocation(src.Location); err != nil {
		return Source{}, errf(CodeSourceUnavailable, "", "invalid source location", src.ID, StageResolve, err)
	}
	if err := external.ValidateLimits(src.Limits); err != nil {
		return Source{}, errf(CodeSourceUnavailable, "", "invalid source limits", src.ID, StageResolve, err)
	}
	if len(src.Fingerprints) == 0 {
		return Source{}, errf(CodeSourceUnavailable, "", "at least one fingerprint is required", src.ID, StageResolve, nil)
	}
	if len(src.Fingerprints) > MaxFingerprints {
		return Source{}, errf(CodeSourceUnavailable, "",
			fmt.Sprintf("at most %d fingerprints are allowed", MaxFingerprints), src.ID, StageResolve, nil)
	}
	out.Fingerprints = make([]string, 0, len(src.Fingerprints))
	seenFP := make(map[string]struct{}, len(src.Fingerprints))
	for _, raw := range src.Fingerprints {
		fp, err := normalizeFingerprint(raw)
		if err != nil {
			return Source{}, errf(CodeSourceUnavailable, "", "invalid source fingerprint", src.ID, StageResolve, err)
		}
		if _, dup := seenFP[fp]; dup {
			return Source{}, errf(CodeSourceUnavailable, "", "duplicate source fingerprint", src.ID, StageResolve, nil)
		}
		seenFP[fp] = struct{}{}
		out.Fingerprints = append(out.Fingerprints, fp)
	}
	if src.AllowedOrigins == nil {
		out.AllowedOrigins = []string{}
	} else {
		out.AllowedOrigins = make([]string, 0, len(src.AllowedOrigins))
		seenOrigin := make(map[string]struct{}, len(src.AllowedOrigins))
		for _, raw := range src.AllowedOrigins {
			origin, err := normalizeOrigin(raw)
			if err != nil {
				return Source{}, errf(CodeSourceUnavailable, "", "invalid allowed origin", src.ID, StageResolve, err)
			}
			if _, dup := seenOrigin[origin]; dup {
				return Source{}, errf(CodeSourceUnavailable, "", "duplicate allowed origin", src.ID, StageResolve, nil)
			}
			seenOrigin[origin] = struct{}{}
			out.AllowedOrigins = append(out.AllowedOrigins, origin)
		}
	}
	if err := validateCleanAbsolutePath("StatePath", src.StatePath); err != nil {
		return Source{}, errf(CodeSourceUnavailable, "", "invalid source state path", src.ID, StageResolve, err)
	}
	if err := validateCleanAbsolutePath("KeyringDir", src.KeyringDir); err != nil {
		return Source{}, errf(CodeSourceUnavailable, "", "invalid source keyring directory", src.ID, StageResolve, err)
	}
	return out, nil
}

// ValidateSource reports whether src satisfies all source configuration
// invariants. It accepts lowercase fingerprints and non-canonical origin host
// case; use NormalizeSource to obtain the canonical form.
func ValidateSource(src Source) error {
	_, err := NormalizeSource(src)
	return err
}

type canonicalLimits struct {
	ManifestBytes   int64 `json:"manifest_bytes"`
	SignatureBytes  int64 `json:"signature_bytes"`
	MaxPackages     int64 `json:"max_packages"`
	MaxPackageBytes int64 `json:"max_package_bytes"`
}

type canonicalConfig struct {
	Schema         string          `json:"schema"`
	LocationKind   string          `json:"location_kind"`
	Location       string          `json:"location"`
	Fingerprints   []string        `json:"fingerprints"`
	AllowedOrigins []string        `json:"allowed_origins"`
	Limits         canonicalLimits `json:"limits"`
}

// ConfigFingerprint returns the deterministic lowercase SHA-256 hex digest of
// the canonical trust, location, and limit fields of src. Ordering of
// fingerprints and allowed origins is canonicalized because both are sets.
func ConfigFingerprint(src Source) (string, error) {
	norm, err := NormalizeSource(src)
	if err != nil {
		return "", err
	}
	loc, err := ClassifyLocation(norm.Location)
	if err != nil {
		return "", errf(CodeSourceUnavailable, "", "invalid source location", norm.ID, StageResolve, err)
	}
	location := loc.Root
	if loc.Kind == LocationRemoteHTTPS {
		location = loc.ManifestRef
	}
	fps := append([]string(nil), norm.Fingerprints...)
	sort.Strings(fps)
	origins := append([]string(nil), norm.AllowedOrigins...)
	sort.Strings(origins)
	cfg := canonicalConfig{
		Schema:         "pscku.source.config.v1",
		LocationKind:   string(loc.Kind),
		Location:       location,
		Fingerprints:   fps,
		AllowedOrigins: origins,
		Limits: canonicalLimits{
			ManifestBytes:   norm.Limits.ManifestBytes,
			SignatureBytes:  norm.Limits.SignatureBytes,
			MaxPackages:     norm.Limits.MaxPackages,
			MaxPackageBytes: norm.Limits.MaxPackageBytes,
		},
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return "", errf(CodeIOError, "", "encode source config fingerprint input", norm.ID, StageResolve, err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// ValidateConfigFingerprint validates a canonical lowercase 64-hex SHA-256
// config fingerprint as stored in durable source state.
func ValidateConfigFingerprint(fp string) error {
	if !lowerSHA256HexRE.MatchString(fp) {
		return errors.New("config fingerprint must be 64 lowercase hexadecimal characters")
	}
	return nil
}

// CloneSnapshot returns a deep copy of snap so callers cannot mutate shared
// package slices.
func CloneSnapshot(snap *Snapshot) *Snapshot {
	if snap == nil {
		return nil
	}
	cp := *snap
	if snap.Packages != nil {
		cp.Packages = append([]external.Package(nil), snap.Packages...)
	}
	return &cp
}
