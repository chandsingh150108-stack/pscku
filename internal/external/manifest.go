// Package external implements parsing and loading of external source
// manifests. A manifest is untrusted input: parsing is strict, bounded, and
// rejects any invalid entry rather than importing a valid subset.
package external

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// SchemaVersionV1 is the only supported manifest schema version.
const SchemaVersionV1 = 1

// MaxManifestBytes is the maximum accepted manifest size (4 MiB).
const MaxManifestBytes = 4 << 20

// Manifest is the top-level external source manifest (schema version 1).
type Manifest struct {
	SchemaVersion int       `json:"schema_version"`
	Name          string    `json:"name"`
	Description   string    `json:"description"`
	Packages      []Package `json:"packages"`
}

// Package describes one package artifact listed by a manifest.
type Package struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Description string   `json:"description"`
	URL         string   `json:"url"`
	Filename    string   `json:"filename"`
	SHA256      string   `json:"sha256"`
	Size        int64    `json:"size"`
	Depends     []string `json:"depends"`
	Provides    []string `json:"provides"`
	Conflicts   []string `json:"conflicts"`
}

// Fetcher retrieves the raw manifest bytes from a validated source URL.
type Fetcher interface {
	Fetch(ctx context.Context, url string) ([]byte, error)
}

var (
	manifestNameRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	packageNameRE    = regexp.MustCompile(`^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$`)
	packageVersionRE = regexp.MustCompile(`^[A-Za-z0-9@._+~:-]{1,255}$`)
	sha256RE         = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ParseManifest strictly parses and validates manifest JSON bytes.
func ParseManifest(data []byte) (*Manifest, error) {
	if len(data) > MaxManifestBytes {
		return nil, fmt.Errorf("manifest exceeds maximum size of %d bytes", MaxManifestBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("manifest is not valid UTF-8")
	}
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, errors.New("manifest must not contain a UTF-8 byte-order mark")
	}

	// Reject duplicate object members, null values, excessive nesting, and
	// trailing data before decoding into the fixed schema.
	if err := scanStrictJSON(data); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}

	// Reject any trailing non-whitespace data after the top-level object.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("manifest contains trailing data")
		}
		return nil, fmt.Errorf("manifest contains trailing data: %w", err)
	}

	if err := validateManifest(&m); err != nil {
		return nil, err
	}
	return &m, nil
}

const maxJSONDepth = 32

// scanStrictJSON walks the complete JSON token stream, rejecting duplicate
// object member names, null values, excessive nesting, and trailing input.
func scanStrictJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := scanJSONValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return errors.New("manifest contains trailing data")
		}
		return fmt.Errorf("manifest contains trailing data: %w", err)
	}
	return nil
}

func scanJSONValue(dec *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("manifest JSON nesting exceeds maximum depth of %d", maxJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			seen := make(map[string]struct{})
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := keyTok.(string)
				if !ok {
					return errors.New("manifest object member name is not a string")
				}
				if _, dup := seen[key]; dup {
					return fmt.Errorf("manifest contains duplicate JSON member %q", key)
				}
				seen[key] = struct{}{}
				if err := scanJSONValue(dec, depth+1); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return err
			}
			if end != json.Delim('}') {
				return errors.New("manifest object is not properly closed")
			}
		case '[':
			for dec.More() {
				if err := scanJSONValue(dec, depth+1); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return err
			}
			if end != json.Delim(']') {
				return errors.New("manifest array is not properly closed")
			}
		default:
			return fmt.Errorf("manifest contains unexpected JSON delimiter %q", t)
		}
	case nil:
		return errors.New("manifest contains null value")
	default:
		return nil
	}
	return nil
}

// Load validates sourceURL, fetches the manifest with fetcher, and parses it.
func Load(ctx context.Context, sourceURL string, fetcher Fetcher) (*Manifest, error) {
	if fetcher == nil {
		return nil, errors.New("fetcher is nil")
	}
	if err := validateSourceURL(sourceURL); err != nil {
		return nil, fmt.Errorf("invalid source URL: %w", err)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	data, err := fetcher.Fetch(ctx, sourceURL)
	if err != nil {
		return nil, fmt.Errorf("fetch manifest: %w", err)
	}
	if len(data) > MaxManifestBytes {
		return nil, fmt.Errorf("manifest exceeds maximum size of %d bytes", MaxManifestBytes)
	}
	m, err := ParseManifest(data)
	if err != nil {
		return nil, fmt.Errorf("load manifest: %w", err)
	}
	return m, nil
}

// Resolve returns the package with the given name, or nil and false if absent.
func (m *Manifest) Resolve(name string) (*Package, bool) {
	if m == nil {
		return nil, false
	}
	for i := range m.Packages {
		if m.Packages[i].Name == name {
			return &m.Packages[i], true
		}
	}
	return nil, false
}

func validateManifest(m *Manifest) error {
	if m == nil {
		return errors.New("manifest is nil")
	}
	if m.SchemaVersion != SchemaVersionV1 {
		return fmt.Errorf("unsupported manifest schema version %d (want %d)", m.SchemaVersion, SchemaVersionV1)
	}
	if !manifestNameRE.MatchString(m.Name) {
		return fmt.Errorf("invalid manifest name %q", m.Name)
	}

	seenNames := make(map[string]struct{}, len(m.Packages))
	seenFilenames := make(map[string]struct{}, len(m.Packages))
	for i := range m.Packages {
		p := &m.Packages[i]
		if err := validatePackage(p); err != nil {
			return fmt.Errorf("package %d (%q): %w", i, p.Name, err)
		}
		if _, dup := seenNames[p.Name]; dup {
			return fmt.Errorf("package %d: duplicate package name %q", i, p.Name)
		}
		seenNames[p.Name] = struct{}{}
		if _, dup := seenFilenames[p.Filename]; dup {
			return fmt.Errorf("package %d: duplicate package filename %q", i, p.Filename)
		}
		seenFilenames[p.Filename] = struct{}{}
	}
	return nil
}

func validatePackage(p *Package) error {
	if !packageNameRE.MatchString(p.Name) {
		return fmt.Errorf("invalid package name %q", p.Name)
	}
	if p.Version == "" {
		return errors.New("package version is empty")
	}
	if !packageVersionRE.MatchString(p.Version) {
		return fmt.Errorf("invalid package version %q", p.Version)
	}
	if err := validatePackageURL(p.URL); err != nil {
		return fmt.Errorf("invalid package URL: %w", err)
	}
	if err := validateFilename(p.Filename); err != nil {
		return err
	}
	if !sha256RE.MatchString(p.SHA256) {
		return fmt.Errorf("invalid sha256 %q: must be 64 lowercase hexadecimal characters", p.SHA256)
	}
	if p.Size < 0 {
		return fmt.Errorf("invalid package size %d: must not be negative", p.Size)
	}
	return nil
}

func validateFilename(name string) error {
	if name == "" {
		return errors.New("filename is empty")
	}
	if len(name) > 255 {
		return fmt.Errorf("invalid filename %q: exceeds maximum length of 255 bytes", name)
	}
	if strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("invalid filename %q: must not contain path separators", name)
	}
	if strings.Contains(name, "..") {
		return fmt.Errorf("invalid filename %q: must not contain '..'", name)
	}
	if strings.ContainsAny(name, "%?#") {
		return fmt.Errorf("invalid filename %q: must not contain '%%', '?', or '#'", name)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == ' ' {
			return fmt.Errorf("invalid filename %q: must not contain whitespace or control characters", name)
		}
	}
	return nil
}

func validateSourceURL(raw string) error {
	return validateHTTPURL(raw, 2048)
}

func validatePackageURL(raw string) error {
	return validateHTTPURL(raw, 2048)
}

func validateHTTPURL(raw string, maxLen int) error {
	if raw == "" {
		return errors.New("URL is empty")
	}
	if len(raw) > maxLen {
		return fmt.Errorf("URL exceeds maximum length of %d bytes", maxLen)
	}
	if strings.ContainsRune(raw, '\\') {
		return errors.New("URL must not contain backslashes")
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			return errors.New("URL must not contain whitespace or control characters")
		}
	}
	if strings.ContainsAny(raw, "?#") {
		return errors.New("URL must not include a query or fragment")
	}
	lowerRaw := strings.ToLower(raw)
	for _, enc := range []string{"%2e", "%2f", "%5c", "%00"} {
		if strings.Contains(lowerRaw, enc) {
			return fmt.Errorf("URL must not contain percent-encoded %s", enc)
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q (only http and https are allowed)", u.Scheme)
	}
	if u.Opaque != "" {
		return errors.New("URL must not be opaque")
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("URL must include a host")
	}
	if u.User != nil {
		return errors.New("URL must not include userinfo")
	}
	for _, segment := range strings.Split(u.EscapedPath(), "/") {
		if segment == "." || segment == ".." {
			return errors.New("URL path must not contain dot segments")
		}
	}
	return nil
}
