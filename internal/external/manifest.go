// Package external implements strict parsing and validation of signed external
// source manifests. A manifest is untrusted input: parsing is strict, bounded,
// and rejects any invalid entry rather than importing a valid subset.
package external

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// SchemaV1 is the only supported manifest schema identifier.
const SchemaV1 = "pscku.manifest.v1"

// MaxRevision is the largest exact JSON integer safe across implementations
// (2^53 - 1).
const MaxRevision int64 = (1 << 53) - 1

const (
	maxManifestBytesLimit  int64 = 16 << 20 // 16 MiB
	maxSignatureBytesLimit int64 = 1 << 20  // 1 MiB
	maxPackagesLimit       int64 = 65536
	hardMaxPackageBytes    int64 = 16 << 30 // 16 GiB
	maxJSONDepth                 = 32
	maxURLReferenceBytes         = 2048
	maxFilenameBytes             = 255
)

// Limits bounds untrusted manifest input. All fields are required and must be
// positive and within the documented hard caps.
type Limits struct {
	ManifestBytes   int64
	SignatureBytes  int64
	MaxPackages     int64
	MaxPackageBytes int64
}

// Manifest is the strict pscku.manifest.v1 document.
type Manifest struct {
	Schema      string
	Name        string
	Revision    int64
	GeneratedAt time.Time
	Packages    []Package
}

// Package describes one package artifact listed by a manifest.
type Package struct {
	Name     string
	Version  string
	Arch     string
	Filename string
	URL      string
	SHA256   string
	Size     int64
}

var (
	manifestNameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	packageNameRE     = regexp.MustCompile(`^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$`)
	packageVersionRE  = regexp.MustCompile(`^[A-Za-z0-9@._+~:-]{1,255}$`)
	packageArchRE     = regexp.MustCompile(`^[A-Za-z0-9_]{1,32}$`)
	packageFilenameRE = regexp.MustCompile(`^[A-Za-z0-9@_+][A-Za-z0-9@._+:-]*\.pkg\.tar(\.(?:gz|bz2|xz|zst|lzo|lrz|lz4|lz|Z))?$`)
	sha256RE          = regexp.MustCompile(`^[0-9a-f]{64}$`)
	generatedAtRE     = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
)

var (
	manifestKeys = []string{"schema", "name", "revision", "generated_at", "packages"}
	packageKeys  = []string{"name", "version", "arch", "filename", "url", "sha256", "size"}
)

// ValidateLimits verifies that every configured limit is positive and within
// the fixed hard caps.
func ValidateLimits(l Limits) error {
	if l.ManifestBytes < 1 || l.ManifestBytes > maxManifestBytesLimit {
		return fmt.Errorf("limits.manifest_bytes must be between 1 and %d", maxManifestBytesLimit)
	}
	if l.SignatureBytes < 1 || l.SignatureBytes > maxSignatureBytesLimit {
		return fmt.Errorf("limits.signature_bytes must be between 1 and %d", maxSignatureBytesLimit)
	}
	if l.MaxPackages < 1 || l.MaxPackages > maxPackagesLimit {
		return fmt.Errorf("limits.max_packages must be between 1 and %d", maxPackagesLimit)
	}
	maxPackage := hardMaxPackageBytes
	if MaxRevision < maxPackage {
		maxPackage = MaxRevision
	}
	if l.MaxPackageBytes < 1 || l.MaxPackageBytes > maxPackage {
		return fmt.Errorf("limits.max_package_bytes must be between 1 and %d", maxPackage)
	}
	return nil
}

// Parse strictly parses and validates a complete pscku.manifest.v1 document.
// Any unknown key, wrong type, invalid value, or duplicate entry rejects the
// entire manifest.
func Parse(data []byte, limits Limits) (*Manifest, error) {
	if err := ValidateLimits(limits); err != nil {
		return nil, fmt.Errorf("invalid manifest limits: %w", err)
	}
	if int64(len(data)) > limits.ManifestBytes {
		return nil, fmt.Errorf("manifest exceeds maximum size of %d bytes", limits.ManifestBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("manifest is not valid UTF-8")
	}
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, errors.New("manifest must not contain a UTF-8 byte-order mark")
	}

	// Reject duplicate object members, null values, excessive nesting, and
	// trailing input before decoding into maps and fixed fields.
	if err := scanStrictJSON(data); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	if top == nil {
		return nil, errors.New("parse manifest: top-level value must be an object")
	}
	if err := requireExactKeys(top, manifestKeys, "manifest"); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}

	schema, err := decodeStringField(top["schema"], "schema")
	if err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	name, err := decodeStringField(top["name"], "name")
	if err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	revision, err := decodeStrictInt64Field(top["revision"], "revision")
	if err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	generatedRaw, err := decodeStringField(top["generated_at"], "generated_at")
	if err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	generatedAt, err := parseGeneratedAt(generatedRaw)
	if err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}

	var rawPackages []json.RawMessage
	if rawPackagesValue, ok := top["packages"]; !ok {
		return nil, errors.New("parse manifest: missing packages")
	} else if err := json.Unmarshal(rawPackagesValue, &rawPackages); err != nil {
		return nil, fmt.Errorf("parse manifest: packages must be an array: %w", err)
	}
	// Enforce the package count limit before decoding any package object.
	if int64(len(rawPackages)) > limits.MaxPackages {
		return nil, fmt.Errorf("manifest package count %d exceeds maximum of %d", len(rawPackages), limits.MaxPackages)
	}

	packages := make([]Package, 0, len(rawPackages))
	for i, raw := range rawPackages {
		p, err := parsePackageRaw(raw, i)
		if err != nil {
			return nil, fmt.Errorf("parse manifest: %w", err)
		}
		packages = append(packages, p)
	}

	m := &Manifest{
		Schema:      schema,
		Name:        name,
		Revision:    revision,
		GeneratedAt: generatedAt,
		Packages:    packages,
	}
	if err := validateManifest(m, limits); err != nil {
		return nil, err
	}
	return m, nil
}

// ValidateManifest validates limits and a fully constructed manifest with the
// same rules as Parse.
func ValidateManifest(m *Manifest, limits Limits) error {
	if err := ValidateLimits(limits); err != nil {
		return fmt.Errorf("invalid manifest limits: %w", err)
	}
	return validateManifest(m, limits)
}

func validateManifest(m *Manifest, limits Limits) error {
	if m == nil {
		return errors.New("manifest is nil")
	}
	if m.Schema != SchemaV1 {
		return fmt.Errorf("unsupported manifest schema %q (want %q)", m.Schema, SchemaV1)
	}
	if !manifestNameRE.MatchString(m.Name) {
		return fmt.Errorf("invalid manifest name %q", m.Name)
	}
	if m.Revision < 1 || m.Revision > MaxRevision {
		return fmt.Errorf("invalid manifest revision %d: must be between 1 and %d", m.Revision, MaxRevision)
	}
	if err := validateGeneratedAt(m.GeneratedAt); err != nil {
		return err
	}
	if int64(len(m.Packages)) > limits.MaxPackages {
		return fmt.Errorf("manifest package count %d exceeds maximum of %d", len(m.Packages), limits.MaxPackages)
	}

	maxSize := limits.MaxPackageBytes
	if MaxRevision < maxSize {
		maxSize = MaxRevision
	}

	seenNameArch := make(map[packageNameArch]struct{}, len(m.Packages))
	seenFilenames := make(map[string]struct{}, len(m.Packages))
	for i := range m.Packages {
		p := &m.Packages[i]
		if err := validatePackage(p, maxSize); err != nil {
			return fmt.Errorf("package %d (%q): %w", i, p.Name, err)
		}
		key := packageNameArch{name: p.Name, arch: p.Arch}
		if _, dup := seenNameArch[key]; dup {
			return fmt.Errorf("package %d: duplicate (name, arch) (%q, %q)", i, p.Name, p.Arch)
		}
		seenNameArch[key] = struct{}{}
		if _, dup := seenFilenames[p.Filename]; dup {
			return fmt.Errorf("package %d: duplicate filename %q", i, p.Filename)
		}
		seenFilenames[p.Filename] = struct{}{}
	}
	return nil
}

type packageNameArch struct {
	name string
	arch string
}

func validatePackage(p *Package, maxSize int64) error {
	if !packageNameRE.MatchString(p.Name) {
		return fmt.Errorf("invalid package name %q", p.Name)
	}
	if !packageVersionRE.MatchString(p.Version) {
		return fmt.Errorf("invalid package version %q", p.Version)
	}
	if !packageArchRE.MatchString(p.Arch) {
		return fmt.Errorf("invalid package arch %q", p.Arch)
	}
	if err := validateFilename(p.Filename); err != nil {
		return err
	}
	if err := ValidatePackageURLReference(p.URL); err != nil {
		return fmt.Errorf("invalid package URL: %w", err)
	}
	if !sha256RE.MatchString(p.SHA256) {
		return fmt.Errorf("invalid sha256 %q: must be 64 lowercase hexadecimal characters", p.SHA256)
	}
	if p.Size <= 0 {
		return fmt.Errorf("invalid package size %d: must be positive", p.Size)
	}
	if p.Size > maxSize {
		return fmt.Errorf("invalid package size %d: exceeds maximum of %d bytes", p.Size, maxSize)
	}
	return nil
}

func validateFilename(name string) error {
	if name == "" {
		return errors.New("filename is empty")
	}
	if len(name) > maxFilenameBytes {
		return fmt.Errorf("invalid filename %q: exceeds maximum length of %d bytes", name, maxFilenameBytes)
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
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("invalid filename %q: must not contain whitespace or control characters", name)
		}
	}
	if !packageFilenameRE.MatchString(name) {
		return fmt.Errorf("invalid filename %q: must be a safe basename with a valid makepkg package extension", name)
	}
	return nil
}

// ValidatePackageURLReference validates a package url field. It accepts either
// a relative path reference (no leading '/', '//', scheme, or authority) or an
// absolute https URL with a host.
func ValidatePackageURLReference(raw string) error {
	if raw == "" {
		return errors.New("package URL is empty")
	}
	if len(raw) > maxURLReferenceBytes {
		return fmt.Errorf("package URL exceeds maximum length of %d bytes", maxURLReferenceBytes)
	}
	if !utf8.ValidString(raw) {
		return errors.New("package URL is not valid UTF-8")
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("package URL must not contain whitespace or control characters")
		}
	}
	if strings.ContainsRune(raw, '\\') {
		return errors.New("package URL must not contain backslashes")
	}
	if strings.ContainsAny(raw, "?#") {
		return errors.New("package URL must not include a query or fragment")
	}
	if err := validatePackageURLPercentEscapes(raw); err != nil {
		return err
	}

	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("package URL is not a valid URL reference: %w", err)
	}
	if u.User != nil {
		return errors.New("package URL must not include userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return errors.New("package URL must not include a query or fragment")
	}

	if u.Scheme != "" {
		colon := strings.IndexByte(raw, ':')
		if colon <= 0 || raw[:colon] != "https" {
			return fmt.Errorf("unsupported package URL scheme %q (only lowercase absolute https URLs or relative references are allowed)", raw[:colon])
		}
		if u.Opaque != "" {
			return errors.New("absolute package URL must be hierarchical")
		}
		if !strings.HasPrefix(raw[colon+1:], "//") {
			return errors.New("absolute package URL must start with https://")
		}
		if u.Host == "" || u.Hostname() == "" {
			return errors.New("absolute package URL must include a host")
		}
		if err := validatePackageURLAuthority(raw, colon); err != nil {
			return err
		}
	} else {
		if strings.HasPrefix(raw, "/") {
			return errors.New("relative package URL must not start with '/'")
		}
		if u.Host != "" || u.Opaque != "" {
			return errors.New("relative package URL must not include an authority")
		}
	}

	for _, segment := range strings.Split(u.Path, "/") {
		if segment == "." || segment == ".." {
			return errors.New("package URL path must not contain dot segments")
		}
	}
	return nil
}

func validatePackageURLPercentEscapes(raw string) error {
	decoded := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] != '%' {
			decoded = append(decoded, raw[i])
			continue
		}
		if i+2 >= len(raw) {
			return errors.New("package URL contains a malformed percent escape")
		}
		hi, ok := packageURLHexValue(raw[i+1])
		if !ok {
			return errors.New("package URL contains a malformed percent escape")
		}
		lo, ok := packageURLHexValue(raw[i+2])
		if !ok {
			return errors.New("package URL contains a malformed percent escape")
		}
		b := hi<<4 | lo
		switch {
		case b <= 0x20 || b == 0x7f:
			return errors.New("package URL must not contain percent-encoded whitespace or control characters")
		case b == '.' || b == '/' || b == '\\':
			return errors.New("package URL must not contain percent-encoded path separators or dot segments")
		}
		decoded = append(decoded, b)
		i += 2
	}
	if !utf8.Valid(decoded) {
		return errors.New("package URL percent-decoded form is not valid UTF-8")
	}
	for _, r := range string(decoded) {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("package URL must not contain percent-encoded whitespace or control characters")
		}
	}
	return nil
}

func packageURLHexValue(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func validatePackageURLAuthority(raw string, schemeColon int) error {
	authority := raw[schemeColon+3:]
	if slash := strings.IndexByte(authority, '/'); slash >= 0 {
		authority = authority[:slash]
	}
	if authority == "" {
		return errors.New("absolute package URL must include a host")
	}
	if strings.ContainsRune(authority, '@') {
		return errors.New("package URL must not include userinfo")
	}
	if strings.HasPrefix(authority, "[") {
		closeIdx := strings.IndexByte(authority, ']')
		if closeIdx <= 1 {
			return errors.New("absolute package URL has a malformed IPv6 host")
		}
		addr, err := netip.ParseAddr(authority[1:closeIdx])
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return errors.New("absolute package URL has a malformed IPv6 host")
		}
		tail := authority[closeIdx+1:]
		if tail == "" {
			return nil
		}
		if !strings.HasPrefix(tail, ":") {
			return errors.New("absolute package URL has a malformed port")
		}
		return validatePackageURLPort(tail[1:])
	}
	if strings.ContainsAny(authority, "[]") {
		return errors.New("absolute package URL has a malformed host")
	}
	colon := strings.IndexByte(authority, ':')
	if colon < 0 {
		return nil
	}
	if colon == 0 {
		return errors.New("absolute package URL must include a host")
	}
	if strings.IndexByte(authority[colon+1:], ':') >= 0 {
		return errors.New("absolute package URL has a malformed port")
	}
	return validatePackageURLPort(authority[colon+1:])
}

func validatePackageURLPort(port string) error {
	if port == "" {
		return errors.New("absolute package URL has an empty port")
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return errors.New("absolute package URL has a non-numeric port")
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return errors.New("absolute package URL port must be between 1 and 65535")
	}
	return nil
}

// Resolve returns the package matching name for the requested architecture. An
// exact architecture match takes precedence over an "any" entry.
func (m *Manifest) Resolve(name, arch string) (Package, bool) {
	if m == nil {
		return Package{}, false
	}
	var anyMatch *Package
	for i := range m.Packages {
		p := &m.Packages[i]
		if p.Name != name {
			continue
		}
		if p.Arch == arch {
			return *p, true
		}
		if p.Arch == "any" && anyMatch == nil {
			anyMatch = p
		}
	}
	if anyMatch != nil {
		return *anyMatch, true
	}
	return Package{}, false
}

func requireExactKeys(m map[string]json.RawMessage, required []string, where string) error {
	for key := range m {
		found := false
		for _, want := range required {
			if key == want {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%s contains unknown key %q", where, key)
		}
	}
	for _, want := range required {
		if _, ok := m[want]; !ok {
			return fmt.Errorf("%s is missing required key %q", where, want)
		}
	}
	return nil
}

func decodeStringField(raw json.RawMessage, field string) (string, error) {
	if isJSONNull(raw) {
		return "", fmt.Errorf("%s must not be null", field)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("%s must be a string", field)
	}
	return s, nil
}

func decodeStrictInt64Field(raw json.RawMessage, field string) (int64, error) {
	if isJSONNull(raw) {
		return 0, fmt.Errorf("%s must not be null", field)
	}
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return 0, fmt.Errorf("%s must be an integer", field)
	}
	if strings.ContainsAny(s, ".eE+") {
		return 0, fmt.Errorf("%s must be an integer, not a float or exponent", field)
	}
	digits := s
	if strings.HasPrefix(digits, "-") {
		digits = digits[1:]
	}
	if digits == "" {
		return 0, fmt.Errorf("%s must be an integer", field)
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, fmt.Errorf("%s must be an integer", field)
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s is out of integer range", field)
	}
	return v, nil
}

func isJSONNull(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}

func parsePackageRaw(raw json.RawMessage, index int) (Package, error) {
	if isJSONNull(raw) {
		return Package{}, fmt.Errorf("package %d must not be null", index)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return Package{}, fmt.Errorf("package %d must be an object: %w", index, err)
	}
	if fields == nil {
		return Package{}, fmt.Errorf("package %d must be an object", index)
	}
	if err := requireExactKeys(fields, packageKeys, fmt.Sprintf("package %d", index)); err != nil {
		return Package{}, err
	}

	var p Package
	var err error
	if p.Name, err = decodeStringField(fields["name"], "name"); err != nil {
		return Package{}, fmt.Errorf("package %d: %w", index, err)
	}
	if p.Version, err = decodeStringField(fields["version"], "version"); err != nil {
		return Package{}, fmt.Errorf("package %d: %w", index, err)
	}
	if p.Arch, err = decodeStringField(fields["arch"], "arch"); err != nil {
		return Package{}, fmt.Errorf("package %d: %w", index, err)
	}
	if p.Filename, err = decodeStringField(fields["filename"], "filename"); err != nil {
		return Package{}, fmt.Errorf("package %d: %w", index, err)
	}
	if p.URL, err = decodeStringField(fields["url"], "url"); err != nil {
		return Package{}, fmt.Errorf("package %d: %w", index, err)
	}
	if p.SHA256, err = decodeStringField(fields["sha256"], "sha256"); err != nil {
		return Package{}, fmt.Errorf("package %d: %w", index, err)
	}
	if p.Size, err = decodeStrictInt64Field(fields["size"], "size"); err != nil {
		return Package{}, fmt.Errorf("package %d: %w", index, err)
	}
	return p, nil
}

func parseGeneratedAt(raw string) (time.Time, error) {
	if !generatedAtRE.MatchString(raw) {
		return time.Time{}, errors.New("generated_at must be exactly YYYY-MM-DDTHH:MM:SSZ")
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("generated_at is not a valid UTC calendar time: %w", err)
	}
	return t.UTC(), nil
}

func validateGeneratedAt(t time.Time) error {
	if t.IsZero() {
		return errors.New("generated_at must be a valid UTC calendar time")
	}
	if t.Nanosecond() != 0 {
		return errors.New("generated_at must not contain fractional seconds")
	}
	if _, offset := t.Zone(); offset != 0 {
		return errors.New("generated_at must be UTC")
	}
	if t.Year() < 0 || t.Year() > 9999 {
		return errors.New("generated_at must use a four-digit year")
	}
	return nil
}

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
