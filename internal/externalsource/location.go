package externalsource

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"

	"pscku/internal/external"
)

const (
	maxLocationBytes  = 2048
	maxLocalPathBytes = MaxPathBytes
)

// LocationKind identifies the transport class of a configured source location.
type LocationKind string

const (
	// LocationRemoteHTTPS is an absolute HTTPS manifest URL fetched remotely.
	LocationRemoteHTTPS LocationKind = "remote_https"
	// LocationLocalDir is an absolute local directory containing the fixed
	// manifest.json and manifest.json.sig files.
	LocationLocalDir LocationKind = "local_dir"
)

// Location is the classified form of a source location.
//
// For remote_https, Root is the canonical origin (https://host[:port]),
// ManifestRef is the canonical manifest URL, and SignatureRef is the manifest
// URL with ".sig" appended to its path. For local_dir, Root is the clean
// absolute directory, ManifestRef is "manifest.json", and SignatureRef is
// "manifest.json.sig".
type Location struct {
	Kind         LocationKind
	Root         string
	ManifestRef  string
	SignatureRef string
}

// ClassifyLocation validates a raw configured source location and returns its
// canonical classification. Raw locations are either an absolute HTTPS manifest
// URL with a non-empty file basename or an absolute clean local directory that
// is not "/". No filesystem or network access is performed.
func ClassifyLocation(raw string) (Location, error) {
	if raw == "" {
		return Location{}, errors.New("location must not be empty")
	}
	if len(raw) > maxLocalPathBytes {
		return Location{}, errors.New("location exceeds maximum length")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return Location{}, errors.New("location must not contain control characters")
		}
	}
	if strings.HasPrefix(raw, "https://") {
		return classifyRemoteLocation(raw)
	}
	if strings.HasPrefix(raw, "/") {
		return classifyLocalLocation(raw)
	}
	return Location{}, errors.New("location must be an absolute https URL or absolute local directory")
}

func classifyRemoteLocation(raw string) (Location, error) {
	if len(raw) > maxLocationBytes {
		return Location{}, errors.New("remote location exceeds maximum URL length")
	}
	if strings.ContainsRune(raw, '\\') {
		return Location{}, errors.New("remote location must not contain backslashes")
	}
	if strings.ContainsAny(raw, "?#") {
		return Location{}, errors.New("remote location must not contain a query or fragment")
	}
	lower := strings.ToLower(raw)
	for _, enc := range []string{"%2e", "%2f", "%5c", "%00"} {
		if strings.Contains(lower, enc) {
			return Location{}, errors.New("remote location must not contain encoded path separators or dot segments")
		}
	}
	rest := strings.TrimPrefix(raw, "https://")
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return Location{}, errors.New("remote manifest URL must include a host and file path")
	}
	authority := rest[:slash]
	rawPath := rest[slash:]
	if strings.ContainsRune(authority, '@') {
		return Location{}, errors.New("remote location must not contain userinfo")
	}
	origin, err := normalizeOrigin("https://" + authority)
	if err != nil {
		return Location{}, err
	}
	if err := validateAbsoluteURLPath(rawPath, "remote manifest URL path"); err != nil {
		return Location{}, err
	}
	manifestRef := origin + rawPath
	if len(manifestRef) > maxLocationBytes {
		return Location{}, errors.New("remote manifest URL exceeds maximum length")
	}
	signatureRef := manifestRef + ".sig"
	if len(signatureRef) > maxLocationBytes+4 {
		return Location{}, errors.New("remote signature URL exceeds maximum length")
	}
	return Location{
		Kind:         LocationRemoteHTTPS,
		Root:         origin,
		ManifestRef:  manifestRef,
		SignatureRef: signatureRef,
	}, nil
}

func classifyLocalLocation(raw string) (Location, error) {
	if raw == "/" {
		return Location{}, errors.New("local location must not be the filesystem root")
	}
	if strings.ContainsRune(raw, '\\') {
		return Location{}, errors.New("local location must not contain backslashes")
	}
	clean := path.Clean(raw)
	if clean != raw {
		return Location{}, errors.New("local location must be a clean absolute directory path")
	}
	trimmed := strings.TrimPrefix(raw, "/")
	if trimmed == "" {
		return Location{}, errors.New("local location must not be the filesystem root")
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return Location{}, errors.New("local location must not contain empty, '.' or '..' components")
		}
	}
	return Location{
		Kind:         LocationLocalDir,
		Root:         raw,
		ManifestRef:  "manifest.json",
		SignatureRef: "manifest.json.sig",
	}, nil
}

func validateAbsoluteURLPath(rawPath, label string) error {
	if rawPath == "" || rawPath[0] != '/' {
		return errors.New(label + " must be absolute")
	}
	if rawPath == "/" || strings.HasSuffix(rawPath, "/") {
		return errors.New(label + " must name a file")
	}
	for _, seg := range strings.Split(rawPath[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New(label + " must not contain empty or dot path segments")
		}
	}
	return nil
}

// normalizeOrigin validates an exact https://host[:port] origin and returns
// its canonical form with lowercase host and default port 443 omitted.
func normalizeOrigin(raw string) (string, error) {
	if raw == "" || len(raw) > maxLocationBytes {
		return "", errors.New("origin is empty or too long")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return "", errors.New("origin contains control characters")
		}
	}
	if strings.ContainsAny(raw, " \\?#@") {
		return "", errors.New("origin contains forbidden characters or path/credentials")
	}
	if !strings.HasPrefix(raw, "https://") {
		return "", errors.New("origin must start with https://")
	}
	rest := strings.TrimPrefix(raw, "https://")
	if rest == "" || strings.ContainsRune(rest, '/') {
		return "", errors.New("origin must not contain a path")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("origin is not a valid URL")
	}
	if u.Scheme != "https" || u.Opaque != "" || u.User != nil ||
		u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.RawFragment != "" {
		return "", errors.New("origin must be an exact https://host[:port] origin")
	}
	if u.Host != rest {
		return "", errors.New("origin has unexpected URL authority")
	}
	canonicalHost, port, err := canonicalHostPort(rest)
	if err != nil {
		return "", err
	}
	origin := "https://" + canonicalHost
	if port != "" && port != "443" {
		origin += ":" + port
	}
	return origin, nil
}

func canonicalHostPort(authority string) (string, string, error) {
	if authority == "" {
		return "", "", errors.New("origin host is required")
	}
	if strings.Contains(authority, "%") {
		return "", "", errors.New("origin host zone identifiers or escapes are not allowed")
	}
	if strings.HasPrefix(authority, "[") {
		closeIdx := strings.IndexByte(authority, ']')
		if closeIdx <= 1 {
			return "", "", errors.New("malformed IPv6 host")
		}
		inner := authority[1:closeIdx]
		addr, err := netip.ParseAddr(inner)
		if err != nil || !addr.Is6() {
			return "", "", errors.New("malformed IPv6 host")
		}
		tail := authority[closeIdx+1:]
		port := ""
		if tail != "" {
			if !strings.HasPrefix(tail, ":") || len(tail) == 1 {
				return "", "", errors.New("malformed origin port")
			}
			var perr error
			port, perr = canonicalPort(tail[1:])
			if perr != nil {
				return "", "", perr
			}
		}
		return "[" + addr.String() + "]", port, nil
	}
	if strings.ContainsAny(authority, "[]") {
		return "", "", errors.New("malformed origin host")
	}
	host := authority
	port := ""
	if colon := strings.IndexByte(authority, ':'); colon >= 0 {
		if strings.IndexByte(authority[colon+1:], ':') >= 0 {
			return "", "", errors.New("unbracketed IPv6 literal or stray colon in host")
		}
		host = authority[:colon]
		if colon == len(authority)-1 {
			return "", "", errors.New("origin port is empty")
		}
		var perr error
		port, perr = canonicalPort(authority[colon+1:])
		if perr != nil {
			return "", "", perr
		}
	}
	if !validDNSHostname(host) {
		return "", "", errors.New("malformed origin host")
	}
	return strings.ToLower(host), port, nil
}

func canonicalPort(raw string) (string, error) {
	if raw == "" || len(raw) > 5 {
		return "", errors.New("origin port must be 1..65535")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return "", errors.New("origin port must be numeric")
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 {
		return "", errors.New("origin port must be 1..65535")
	}
	return strconv.Itoa(n), nil
}

func validDNSHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if !isASCIIAlnum(label[0]) || !isASCIIAlnum(label[len(label)-1]) {
			return false
		}
		for i := 1; i < len(label)-1; i++ {
			c := label[i]
			if !isASCIIAlnum(c) && c != '-' {
				return false
			}
		}
	}
	return true
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// ValidatePackageLocations enforces package URL containment and origin policy
// for a classified source location. In local mode every package URL must be a
// safe relative reference contained under the root directory. In remote mode,
// relative references must stay under the manifest URL directory, and absolute
// URLs must be HTTPS and match the manifest origin or an allowed origin exactly
// after canonical origin normalization.
func ValidatePackageLocations(loc Location, packages []external.Package, allowedOrigins []string) error {
	var (
		localRoot      string
		manifestDirURL string
		manifestOrigin string
		allowedSet     map[string]struct{}
	)
	switch loc.Kind {
	case LocationLocalDir:
		cls, err := ClassifyLocation(loc.Root)
		if err != nil || cls.Kind != LocationLocalDir {
			return errors.New("invalid local source location")
		}
		if loc.ManifestRef != cls.ManifestRef || loc.SignatureRef != cls.SignatureRef {
			return errors.New("local source location has unexpected fixed refs")
		}
		localRoot = cls.Root
		_ = localRoot
	case LocationRemoteHTTPS:
		cls, err := ClassifyLocation(loc.ManifestRef)
		if err != nil || cls.Kind != LocationRemoteHTTPS {
			return errors.New("invalid remote source location")
		}
		if loc.SignatureRef != cls.SignatureRef {
			return errors.New("remote source signature ref does not match manifest URL")
		}
		if loc.Root != "" && loc.Root != cls.Root {
			return errors.New("remote source root does not match manifest origin")
		}
		manifestOrigin = cls.Root
		rest := strings.TrimPrefix(cls.ManifestRef, manifestOrigin)
		slash := strings.LastIndexByte(rest, '/')
		if slash < 0 {
			return errors.New("remote manifest URL has no directory")
		}
		manifestDirURL = rest[:slash+1]
		allowedSet = make(map[string]struct{}, len(allowedOrigins)+1)
		allowedSet[manifestOrigin] = struct{}{}
		for _, raw := range allowedOrigins {
			origin, err := normalizeOrigin(raw)
			if err != nil {
				return errors.New("invalid allowed origin")
			}
			allowedSet[origin] = struct{}{}
		}
	default:
		return errors.New("unknown source location kind")
	}

	for i := range packages {
		raw := packages[i].URL
		if err := external.ValidatePackageURLReference(raw); err != nil {
			return fmt.Errorf("package %d has invalid URL reference: %w", i, err)
		}
		if loc.Kind == LocationLocalDir {
			if err := validateLocalPackageURL(raw); err != nil {
				return fmt.Errorf("package %d: %w", i, err)
			}
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			return fmt.Errorf("package %d has invalid URL reference", i)
		}
		if u.Scheme != "" {
			if err := validateRemoteAbsolutePackageURL(raw, allowedSet); err != nil {
				return fmt.Errorf("package %d: %w", i, err)
			}
			continue
		}
		if err := validateRelativePathReference(raw, "package URL"); err != nil {
			return fmt.Errorf("package %d: %w", i, err)
		}
		resolved := path.Clean(manifestDirURL + raw)
		if resolved == manifestDirURL || !strings.HasPrefix(resolved, "/") {
			return fmt.Errorf("package %d URL escapes the manifest directory", i)
		}
		if manifestDirURL != "/" && !strings.HasPrefix(resolved, manifestDirURL) {
			return fmt.Errorf("package %d URL escapes the manifest directory", i)
		}
		if strings.HasSuffix(raw, "/") {
			return fmt.Errorf("package %d URL must name a file", i)
		}
	}
	return nil
}

func validateLocalPackageURL(raw string) error {
	if strings.ContainsAny(raw, "?#\\") {
		return errors.New("local package URL contains forbidden characters")
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return errors.New("local package URL must be relative")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("local package URL is not a valid relative reference")
	}
	if u.Scheme != "" || u.Host != "" || u.Opaque != "" || u.User != nil {
		return errors.New("local package URL must not include a scheme, authority, or credentials")
	}
	return validateRelativePathReference(raw, "local package URL")
}

func validateRelativePathReference(raw, label string) error {
	if raw == "" || strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return errors.New(label + " must be a relative path reference")
	}
	if strings.ContainsRune(raw, '\\') || strings.ContainsAny(raw, "?#") {
		return errors.New(label + " contains forbidden characters")
	}
	lower := strings.ToLower(raw)
	for _, enc := range []string{"%2e", "%2f", "%5c", "%00"} {
		if strings.Contains(lower, enc) {
			return errors.New(label + " must not contain encoded path separators or dot segments")
		}
	}
	if strings.HasSuffix(raw, "/") {
		return errors.New(label + " must name a file")
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New(label + " must not contain empty, '.' or '..' segments")
		}
	}
	cleaned := path.Clean(raw)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return errors.New(label + " escapes the source root")
	}
	return nil
}

func validateRemoteAbsolutePackageURL(raw string, allowedSet map[string]struct{}) error {
	if len(raw) > maxLocationBytes {
		return errors.New("absolute package URL exceeds maximum length")
	}
	if strings.ContainsRune(raw, '\\') || strings.ContainsAny(raw, "?#") {
		return errors.New("absolute package URL contains forbidden characters")
	}
	lower := strings.ToLower(raw)
	for _, enc := range []string{"%2e", "%2f", "%5c", "%00"} {
		if strings.Contains(lower, enc) {
			return errors.New("absolute package URL must not contain encoded path separators or dot segments")
		}
	}
	if !strings.HasPrefix(raw, "https://") {
		return errors.New("absolute package URL must use https")
	}
	rest := strings.TrimPrefix(raw, "https://")
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return errors.New("absolute package URL must include a host and file path")
	}
	authority := rest[:slash]
	rawPath := rest[slash:]
	if strings.ContainsRune(authority, '@') {
		return errors.New("absolute package URL must not contain userinfo")
	}
	origin, err := normalizeOrigin("https://" + authority)
	if err != nil {
		return errors.New("absolute package URL has an invalid origin")
	}
	if _, ok := allowedSet[origin]; !ok {
		return errors.New("absolute package URL origin is not allowed")
	}
	return validateAbsoluteURLPath(rawPath, "absolute package URL path")
}
