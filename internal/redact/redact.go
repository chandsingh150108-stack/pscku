// Package redact provides bounded, fail-closed sanitization for log, error,
// diagnostic, and terminal output.
//
// It is intentionally self-contained and uses only the Go standard library so
// that minimal components (including a future root helper) can depend on it
// without pulling in networking, config, or build logic. Sanitizers redact
// credential-like values before bounding output length and escape or remove
// control and terminal escape sequences.
package redact

import (
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// DefaultMaxBytes is the default maximum output size for a sanitized
	// string field (1 KiB), matching the logging contract.
	DefaultMaxBytes = 1024

	// RedactedMarker is the fixed marker used for general redacted content.
	RedactedMarker = "[REDACTED]"
	// SecretMarker is the fixed marker used for credential/token values.
	SecretMarker = "[REDACTED:secret]"
	// TruncatedMarker is appended when bounded output is truncated.
	TruncatedMarker = "[TRUNCATED]"
	// InvalidMarker is the fixed marker used for invalid content.
	InvalidMarker = "[REDACTED:invalid]"
	// HomeMarker replaces home-directory paths when home redaction is enabled.
	HomeMarker = "<HOME>"
	// HostMarker replaces host names when host redaction is enabled.
	HostMarker = "<HOST>"
)

// Options configures a Sanitizer.
//
// MaxBytes <= 0 selects DefaultMaxBytes. HomeDir, RedactHome, RedactTilde,
// Hostname, RedactHost, and RedactAllHosts are opt-in privacy controls; by
// default non-secret text, paths, and URL origins are preserved.
type Options struct {
	// MaxBytes bounds the byte length of each sanitized string.
	MaxBytes int

	// HomeDir is an optional absolute home directory path. When RedactHome is
	// true, occurrences of HomeDir (and conventional /home/<user>, /Users/<user>,
	// and /var/home/<user> paths) are replaced with HomeMarker.
	HomeDir string
	// RedactHome enables home-directory path redaction.
	RedactHome bool
	// RedactTilde enables ~/... and ~user/... path prefix redaction.
	RedactTilde bool

	// Hostname is an optional host name to redact from text when RedactHost is
	// true (case-insensitive, boundary-aware).
	Hostname string
	// RedactHost enables text replacement of the configured Hostname.
	RedactHost bool
	// RedactAllHosts replaces the authority/host of sanitized URLs with
	// HostMarker, regardless of Hostname.
	RedactAllHosts bool
}

// Sanitizer applies a fixed redaction policy and output bound.
type Sanitizer struct {
	opts Options
}

// New returns a configured Sanitizer. The zero Options value is valid and uses
// DefaultMaxBytes without optional personal-data redaction.
func New(opts Options) *Sanitizer {
	return &Sanitizer{opts: opts}
}

func (s *Sanitizer) maxBytes() int {
	if s == nil || s.opts.MaxBytes <= 0 {
		return DefaultMaxBytes
	}
	return s.opts.MaxBytes
}

// Text sanitizes free-form untrusted text: it redacts URLs with userinfo/query/
// fragment values, credential assignments and common secret forms, applies any
// configured personal-data redaction, strips/escapes control and ANSI/terminal
// sequences, and bounds the result to MaxBytes.
func (s *Sanitizer) Text(v string) string {
	if v == "" {
		return ""
	}
	redacted := s.redactContent(v)
	return s.finish(redacted)
}

// Field sanitizes a structured field. If key is secret-like the value is
// replaced by SecretMarker without inspecting or exposing it; otherwise the
// value is sanitized as text.
func (s *Sanitizer) Field(key, value string) string {
	if IsSecretKey(key) {
		return s.truncateMarker(SecretMarker)
	}
	return s.Text(value)
}

// Fields sanitizes a map of structured fields, redacting secret-keyed values
// and bounding/escaping non-secret keys and values. Keys with control
// characters are escaped. It never returns raw secret-keyed values.
func (s *Sanitizer) Fields(fields map[string]string) map[string]string {
	out := make(map[string]string, len(fields))
	for k, v := range fields {
		safeKey := s.sanitizeKey(k)
		out[safeKey] = s.Field(k, v)
	}
	return out
}

// URL sanitizes a single URL. Userinfo, query, and fragment are always removed.
// Scheme, host (unless host redaction is enabled), and path are preserved with
// control escaping and length bounding.
func (s *Sanitizer) URL(raw string) string {
	if raw == "" {
		return ""
	}
	core := s.sanitizeURLCore(strings.TrimSpace(raw))
	redacted := s.redactNonURL(core)
	return s.finish(redacted)
}

// KeyValues sanitizes key/value-like text. It applies the same fail-closed
// redaction pipeline as Text, including credential assignments.
func (s *Sanitizer) KeyValues(v string) string {
	return s.Text(v)
}

// ContainsSecret reports whether v contains any detected secret-like content.
// It does not return or log the matched value.
func (s *Sanitizer) ContainsSecret(v string) bool {
	return ContainsSecret(v)
}

// SecretKinds returns the sorted, deduplicated categories of secret-like
// content detected in v without returning any matched values.
func (s *Sanitizer) SecretKinds(v string) []string {
	return SecretKinds(v)
}

// Secret is a typed wrapper that never renders its underlying value through
// common formatting, logging, or JSON paths.
type Secret string

// String returns the fixed secret marker.
func (Secret) String() string { return SecretMarker }

// GoString returns the fixed secret marker.
func (Secret) GoString() string { return "redact.Secret(" + strconv.Quote(SecretMarker) + ")" }

// Format implements fmt.Formatter so all formatting verbs emit only the marker.
func (Secret) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(SecretMarker))
}

// LogValue implements slog.LogValuer without exposing the wrapped value.
func (Secret) LogValue() slog.Value { return slog.StringValue(SecretMarker) }

// MarshalText implements encoding.TextMarshaler with the marker.
func (Secret) MarshalText() ([]byte, error) { return []byte(SecretMarker), nil }

// MarshalJSON implements json.Marshaler with the quoted marker.
func (Secret) MarshalJSON() ([]byte, error) { return []byte(strconv.Quote(SecretMarker)), nil }

// NewSecret wraps a secret value in a typed wrapper that denies rendering.
func NewSecret(v string) Secret { return Secret(v) }

// SanitizeText returns Text with default options (DefaultMaxBytes).
func SanitizeText(v string) string { return New(Options{}).Text(v) }

// SanitizeTextLimit returns Text with a specific output byte cap.
func SanitizeTextLimit(v string, maxBytes int) string {
	return New(Options{MaxBytes: maxBytes}).Text(v)
}

// SanitizeField redacts secret-keyed values and sanitizes non-secret values.
func SanitizeField(key, value string) string { return New(Options{}).Field(key, value) }

// SanitizeFieldLimit is SanitizeField with a specific output byte cap.
func SanitizeFieldLimit(key, value string, maxBytes int) string {
	return New(Options{MaxBytes: maxBytes}).Field(key, value)
}

// SanitizeFields sanitizes a structured field map.
func SanitizeFields(fields map[string]string) map[string]string {
	return New(Options{}).Fields(fields)
}

// SanitizeURL sanitizes a URL with default options.
func SanitizeURL(raw string) string { return New(Options{}).URL(raw) }

// SanitizeURLLimit sanitizes a URL with a specific output byte cap.
func SanitizeURLLimit(raw string, maxBytes int) string {
	return New(Options{MaxBytes: maxBytes}).URL(raw)
}

// SanitizeKeyValues sanitizes key/value-like text with default options.
func SanitizeKeyValues(v string) string { return New(Options{}).KeyValues(v) }

// SanitizeKeyValuesLimit sanitizes key/value-like text with a specific cap.
func SanitizeKeyValuesLimit(v string, maxBytes int) string {
	return New(Options{MaxBytes: maxBytes}).KeyValues(v)
}

// Redact is an alias for SanitizeText.
func Redact(v string) string { return SanitizeText(v) }

// ContainsSecret reports whether v contains secret-like content without
// exposing it.
func ContainsSecret(v string) bool { return len(SecretKinds(v)) > 0 }

// IsSecretValue reports whether v contains secret-like content.
func IsSecretValue(v string) bool { return ContainsSecret(v) }

// SecretKinds detects categories of secret-like content in v. It returns only
// stable category names, never matched substrings. Categories are sorted.
func SecretKinds(v string) []string {
	if v == "" {
		return nil
	}
	found := make(map[string]struct{})
	add := func(kind string) { found[kind] = struct{}{} }

	if privateKeyRE.MatchString(v) {
		add("private-key")
	}
	if _, ok := redactAssignments(v); ok {
		add("credential-assignment")
	}
	if hasBearerCredential(v) {
		add("bearer-token")
	}
	if hasBasicCredential(v) {
		add("basic-auth")
	}
	if jwtRE.MatchString(v) {
		add("jwt")
	}
	if knownTokenRE.MatchString(v) {
		add("known-token")
	}

	urlInTextRE.ReplaceAllStringFunc(v, func(match string) string {
		core, _ := trimURLSuffix(match)
		hasUser, hasQuery := inspectURLCore(core)
		if hasUser {
			add("url-userinfo")
		}
		if hasQuery {
			add("url-query")
		}
		return match
	})

	if len(found) == 0 {
		return nil
	}
	kinds := make([]string, 0, len(found))
	for k := range found {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	return kinds
}

// IsSecretKey reports whether a field/assignment key name is secret-like.
// Matching is case-insensitive, camelCase-aware, and conservative: exact
// credential words and common concatenated credential forms are treated as
// secret, while unrelated words (for example "keyword" or "monkey") are not.
func IsSecretKey(key string) bool {
	components := keyComponents(key)
	if len(components) == 0 {
		return false
	}
	for _, c := range components {
		if secretExact[c] {
			return true
		}
		if secretComponentSuffix(c) {
			return true
		}
	}
	joined := strings.Join(components, "")
	if secretExact[joined] {
		return true
	}
	for _, suffix := range secretCompoundSuffixes {
		if strings.HasSuffix(joined, suffix) {
			return true
		}
	}
	return false
}

var secretExact = map[string]bool{
	"auth":               true,
	"authentication":     true,
	"authorization":      true,
	"bearer":             true,
	"cookie":             true,
	"credential":         true,
	"credentials":        true,
	"csrf":               true,
	"jwt":                true,
	"key":                true,
	"pass":               true,
	"passphrase":         true,
	"passwd":             true,
	"password":           true,
	"privatekey":         true,
	"proxyauthorization": true,
	"pwd":                true,
	"askpass":            true,
	"secret":             true,
	"session":            true,
	"sessionid":          true,
	"setcookie":          true,
	"sig":                true,
	"signature":          true,
	"token":              true,
	"xamzcredential":     true,
	"xamzsecuritytoken":  true,
	"xamzsignature":      true,
}

var secretWordSet = map[string]bool{
	"auth":       true,
	"cookie":     true,
	"credential": true,
	"pass":       true,
	"passphrase": true,
	"passwd":     true,
	"password":   true,
	"pwd":        true,
	"secret":     true,
	"signature":  true,
	"token":      true,
	"askpass":    true,
}

var secretCompoundSuffixes = []string{
	"password",
	"passwd",
	"passphrase",
	"secret",
	"token",
	"apikey",
	"privatekey",
	"secretkey",
	"accesskey",
	"credential",
	"credentials",
	"cookie",
	"signature",
	"authorization",
	"sessionid",
	"askpass",
}

func secretComponentSuffix(c string) bool {
	if secretWordSet[c] {
		return true
	}
	for _, suffix := range secretCompoundSuffixes {
		if strings.HasSuffix(c, suffix) {
			return true
		}
	}
	return false
}

func keyComponents(key string) []string {
	// Split on non-alphanumeric separators and camelCase transitions.
	var parts []string
	var cur []byte
	flush := func() {
		if len(cur) > 0 {
			parts = append(parts, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for i := 0; i < len(key); i++ {
		b := key[i]
		if !isASCIIAlphaNum(b) {
			flush()
			continue
		}
		if len(cur) > 0 && b >= 'A' && b <= 'Z' {
			prev := cur[len(cur)-1]
			prevLowerOrDigit := (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9')
			nextLower := i+1 < len(key) && key[i+1] >= 'a' && key[i+1] <= 'z'
			prevUpper := prev >= 'A' && prev <= 'Z'
			if prevLowerOrDigit || (prevUpper && nextLower) {
				flush()
			}
		}
		cur = append(cur, b)
	}
	flush()
	return parts
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func (s *Sanitizer) truncateMarker(marker string) string {
	max := s.maxBytes()
	if max <= 0 {
		max = DefaultMaxBytes
	}
	if len(marker) <= max {
		return marker
	}
	return marker[:max]
}

func (s *Sanitizer) sanitizeKey(k string) string {
	max := s.maxBytes()
	v := escapeControlsBounded(k, max)
	return truncateUTF8(v, max)
}

func (s *Sanitizer) finish(v string) string {
	max := s.maxBytes()
	escaped := escapeControlsBounded(v, max)
	return truncateUTF8(escaped, max)
}

func (s *Sanitizer) redactContent(v string) string {
	v = privateKeyRE.ReplaceAllString(v, SecretMarker)
	v = urlInTextRE.ReplaceAllStringFunc(v, func(match string) string {
		core, suffix := trimURLSuffix(match)
		return s.sanitizeURLCore(core) + suffix
	})
	return s.redactNonURL(v)
}

func redactAuthSchemes(v string) string {
	v = bearerSchemeRE.ReplaceAllStringFunc(v, func(match string) string {
		i := strings.LastIndexAny(match, " \t")
		if i < 0 {
			return match
		}
		return match[:i+1] + SecretMarker
	})
	v = basicSchemeRE.ReplaceAllStringFunc(v, func(match string) string {
		i := strings.LastIndexAny(match, " \t")
		if i < 0 {
			return match
		}
		if !looksLikeBasicToken(match[i+1:]) {
			return match
		}
		return match[:i+1] + SecretMarker
	})
	return v
}

func hasBearerCredential(v string) bool {
	return bearerSchemeRE.MatchString(v)
}

func hasBasicCredential(v string) bool {
	for _, match := range basicSchemeRE.FindAllString(v, -1) {
		i := strings.LastIndexAny(match, " \t")
		if i >= 0 && looksLikeBasicToken(match[i+1:]) {
			return true
		}
	}
	return false
}

// looksLikeBasicToken avoids treating ordinary prose such as "basic
// configuration" as a Basic authorization value. Base64 credentials normally
// contain uppercase, digits, or base64 punctuation; long lowercase-only blobs
// are also treated as credentials.
func looksLikeBasicToken(token string) bool {
	if len(token) >= 24 {
		return true
	}
	for i := 0; i < len(token); i++ {
		if token[i] < 'a' || token[i] > 'z' {
			return true
		}
	}
	return false
}

func (s *Sanitizer) redactNonURL(v string) string {
	v = privateKeyRE.ReplaceAllString(v, SecretMarker)
	v = redactAuthSchemes(v)
	v = jwtRE.ReplaceAllString(v, SecretMarker)
	v = knownTokenRE.ReplaceAllString(v, SecretMarker)
	v = flagSpaceRE.ReplaceAllString(v, "${1}"+SecretMarker)
	v, _ = redactAssignments(v)
	v = s.applyPersonal(v)
	return v
}

// sanitizeURLCore removes userinfo, query, and fragment without recursing into
// free-text redaction.
func (s *Sanitizer) sanitizeURLCore(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err == nil && (u.Scheme != "" || u.Host != "" || u.Opaque != "") {
		u.User = nil
		u.RawQuery = ""
		u.ForceQuery = false
		u.Fragment = ""
		u.RawFragment = ""

		redactAll := s != nil && s.opts.RedactAllHosts && u.Host != ""
		const hostPlaceholder = "x-redacted-host-invalid"
		if redactAll {
			u.Host = hostPlaceholder
		}
		out := u.String()
		if redactAll {
			out = strings.Replace(out, hostPlaceholder, HostMarker, 1)
		}
		return out
	}
	return fallbackSanitizeURL(raw)
}

func fallbackSanitizeURL(raw string) string {
	s := raw
	if idx := strings.Index(s, "://"); idx >= 0 {
		scheme := s[:idx+3]
		rest := s[idx+3:]
		authEnd := len(rest)
		for i := 0; i < len(rest); i++ {
			if rest[i] == '/' || rest[i] == '?' || rest[i] == '#' {
				authEnd = i
				break
			}
		}
		authority := rest[:authEnd]
		if at := strings.LastIndex(authority, "@"); at >= 0 {
			authority = authority[at+1:]
		}
		pathPart := ""
		if authEnd < len(rest) && rest[authEnd] == '/' {
			pathPart = rest[authEnd:]
			if k := strings.IndexAny(pathPart, "?#"); k >= 0 {
				pathPart = pathPart[:k]
			}
		}
		return scheme + authority + pathPart
	}
	// Opaque or malformed URL without an authority: strip query/fragment and
	// any credential-like userinfo prefix before '@' when no scheme separator
	// clarifies the authority. This is deliberately conservative.
	if k := strings.IndexAny(s, "?#"); k >= 0 {
		s = s[:k]
	}
	if at := strings.Index(s, "@"); at >= 0 && strings.Contains(s[:at], ":") {
		s = s[at+1:]
	}
	return s
}

func inspectURLCore(raw string) (hasUser, hasQuery bool) {
	if raw == "" {
		return false, false
	}
	u, err := url.Parse(raw)
	if err == nil {
		if u.User != nil {
			if u.User.Username() != "" {
				hasUser = true
			}
			if _, ok := u.User.Password(); ok {
				hasUser = true
			}
		}
		if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
			hasQuery = true
		}
		return hasUser, hasQuery
	}
	if idx := strings.Index(raw, "://"); idx >= 0 {
		rest := raw[idx+3:]
		authEnd := len(rest)
		for i := 0; i < len(rest); i++ {
			if rest[i] == '/' || rest[i] == '?' || rest[i] == '#' {
				authEnd = i
				break
			}
		}
		if strings.Contains(rest[:authEnd], "@") {
			hasUser = true
		}
		if strings.ContainsAny(rest, "?#") {
			hasQuery = true
		}
		return hasUser, hasQuery
	}
	if strings.ContainsAny(raw, "?#") {
		hasQuery = true
	}
	return false, hasQuery
}

func trimURLSuffix(match string) (string, string) {
	end := len(match)
	for end > 0 {
		switch match[end-1] {
		case '.', ',', ';', ':', '!', '?', ')', ']', '}':
			end--
		default:
			return match[:end], match[end:]
		}
	}
	return match[:end], match[end:]
}

var (
	privateKeyRE = regexp.MustCompile(`(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[ A-Z0-9]*-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY[ A-Z0-9]*-----|$)`)

	urlInTextRE = regexp.MustCompile("(?i)\\b[a-z][a-z0-9+.-]*://[^\\s\"'<>`]+")

	bearerSchemeRE = regexp.MustCompile(`(?i)\bBearer[ \t]+[A-Za-z0-9._~+/=%:-]{6,}`)
	basicSchemeRE  = regexp.MustCompile(`(?i)\bBasic[ \t]+[A-Za-z0-9._~+/=%:-]{6,}`)

	jwtRE = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*`)

	knownTokenRE = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{10,}|glpat-[A-Za-z0-9_-]{8,}|sk-(?:live-|test-)?[A-Za-z0-9_-]{6,}|sk_(?:live|test)_[A-Za-z0-9]{8,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{8,}|npm_[A-Za-z0-9]{8,}|AIza[0-9A-Za-z_-]{16,}|ya29\.[0-9A-Za-z_-]{8,})`)
	flagSpaceRE  = regexp.MustCompile(`(?i)(--?(?:password|passwd|passphrase|token|secret|api-key|apikey|askpass)\s+)(?:"[^"]*"|'[^']*'|[^\s,;]+)`)

	homePathRE = regexp.MustCompile(`(?:/home|/Users|/var/home)/[A-Za-z0-9._-]+`)
)

func isKeyChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '.' || b == '-'
}

// redactAssignments replaces values of secret-named assignments (key=value,
// key: value, JSON string pairs, --flag=value) with SecretMarker. It preserves
// key spelling, delimiters, and quote structure. It reports whether any secret
// assignment was found even when the output was already a marker.
func redactAssignments(s string) (string, bool) {
	var b strings.Builder
	last := 0
	matched := false
	i := 0
	for i < len(s) {
		c := s[i]
		if c != '=' && c != ':' {
			i++
			continue
		}
		// Do not treat a URL scheme separator as an assignment.
		if c == ':' && i+2 < len(s) && s[i+1] == '/' && s[i+2] == '/' {
			i++
			continue
		}

		kEnd := i
		for kEnd > 0 && (s[kEnd-1] == ' ' || s[kEnd-1] == '\t') {
			kEnd--
		}
		if kEnd == 0 {
			i++
			continue
		}
		if s[kEnd-1] == '"' || s[kEnd-1] == '\'' {
			kEnd--
		}
		kStart := kEnd
		for kStart > 0 && isKeyChar(s[kStart-1]) {
			kStart--
		}
		if kStart == kEnd {
			i++
			continue
		}
		key := s[kStart:kEnd]
		if !IsSecretKey(key) {
			i++
			continue
		}

		vStart := i + 1
		for vStart < len(s) && (s[vStart] == ' ' || s[vStart] == '\t') {
			vStart++
		}
		vEnd, quote, hasClosing := scanAssignmentValue(s, vStart, isLineHeaderKey(key))
		matched = true

		b.WriteString(s[last:vStart])
		if quote != 0 {
			b.WriteByte(quote)
			b.WriteString(SecretMarker)
			if hasClosing {
				b.WriteByte(quote)
			}
		} else {
			b.WriteString(SecretMarker)
		}
		if vEnd < vStart {
			vEnd = vStart
		}
		last = vEnd
		if vEnd > i {
			i = vEnd
		} else {
			i++
		}
	}
	if !matched {
		return s, false
	}
	b.WriteString(s[last:])
	return b.String(), true
}

func isLineHeaderKey(key string) bool {
	for _, c := range keyComponents(key) {
		switch c {
		case "cookie", "setcookie", "authorization", "proxyauthorization":
			return true
		}
	}
	return false
}

func scanAssignmentValue(s string, start int, lineValue bool) (end int, quote byte, hasClosing bool) {
	if start >= len(s) {
		return start, 0, false
	}
	c := s[start]
	if c == '"' || c == '\'' {
		j := start + 1
		for j < len(s) {
			if s[j] == '\\' && j+1 < len(s) {
				j += 2
				continue
			}
			if s[j] == c {
				return j + 1, c, true
			}
			j++
		}
		return len(s), c, false
	}
	j := start
	for j < len(s) {
		if s[j] == '\r' || s[j] == '\n' {
			return j, 0, false
		}
		if !lineValue {
			switch s[j] {
			case ',', ';', '&':
				return j, 0, false
			}
		}
		j++
	}
	return j, 0, false
}

func (s *Sanitizer) applyPersonal(v string) string {
	if s == nil {
		return v
	}
	if s.opts.RedactHome {
		if home := strings.TrimRight(s.opts.HomeDir, "/"); home != "" && home != "/" {
			v = replaceToken(v, home, HomeMarker, false, func(b byte) bool {
				return !isPathChar(b)
			}, func(b byte) bool {
				return b == '/' || !isPathChar(b)
			})
		}
		v = homePathRE.ReplaceAllString(v, HomeMarker)
		if s.opts.RedactTilde {
			v = redactTildePaths(v)
		}
	}
	if s.opts.RedactHost && s.opts.Hostname != "" {
		v = replaceToken(v, s.opts.Hostname, HostMarker, true, func(b byte) bool {
			return !isHostChar(b)
		}, func(b byte) bool {
			return !isHostChar(b)
		})
	}
	return v
}

func isPathChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '.' || b == '-'
}

func isHostChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '-'
}

func replaceToken(s, target, marker string, fold bool, beforeOK, afterOK func(byte) bool) string {
	if target == "" {
		return s
	}
	var b strings.Builder
	i := 0
	for i < len(s) {
		idx := indexToken(s, target, i, fold)
		if idx < 0 {
			b.WriteString(s[i:])
			break
		}
		before := idx == 0 || beforeOK(s[idx-1])
		afterIdx := idx + len(target)
		after := afterIdx == len(s) || afterOK(s[afterIdx])
		if before && after {
			b.WriteString(s[i:idx])
			b.WriteString(marker)
			i = afterIdx
			continue
		}
		b.WriteString(s[i : idx+1])
		i = idx + 1
	}
	return b.String()
}

func indexToken(s, target string, start int, fold bool) int {
	if !fold {
		rel := strings.Index(s[start:], target)
		if rel < 0 {
			return -1
		}
		return start + rel
	}
	if len(target) > len(s)-start {
		return -1
	}
	first := target[0]
	for i := start; i+len(target) <= len(s); i++ {
		if !foldByteEqual(s[i], first) {
			continue
		}
		ok := true
		for j := 1; j < len(target); j++ {
			if !foldByteEqual(s[i+j], target[j]) {
				ok = false
				break
			}
		}
		if ok {
			return i
		}
	}
	return -1
}

func foldByteEqual(a, b byte) bool {
	if a == b {
		return true
	}
	if a >= 'A' && a <= 'Z' {
		a += 'a' - 'A'
	}
	if b >= 'A' && b <= 'Z' {
		b += 'a' - 'A'
	}
	return a == b
}

func redactTildePaths(s string) string {
	var b strings.Builder
	i := 0
	for i < len(s) {
		if s[i] != '~' {
			b.WriteByte(s[i])
			i++
			continue
		}
		before := i == 0 || !isPathChar(s[i-1])
		if !before {
			b.WriteByte(s[i])
			i++
			continue
		}
		if i+1 < len(s) && s[i+1] == '/' {
			b.WriteString(HomeMarker)
			i++
			continue
		}
		j := i + 1
		for j < len(s) && isPathChar(s[j]) {
			j++
		}
		if j > i+1 && j < len(s) && (s[j] == '/' || s[j] == '\\') {
			b.WriteString(HomeMarker)
			i = j
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// escapeControlsBounded removes ANSI/terminal escape sequences (CSI, OSC, DCS,
// SOS, PM, APC and 2-byte ESC forms, including C1 equivalents), replaces
// invalid UTF-8 bytes with \xNN escapes, and escapes C0/C1 controls, DEL, CR,
// LF, and NUL. It stops once output exceeds maxBytes (the caller then applies
// truncation), keeping memory bounded for huge inputs.
func escapeControlsBounded(s string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	var b strings.Builder
	exceeded := false
	write := func(str string) bool {
		if b.Len() > maxBytes {
			exceeded = true
			return false
		}
		b.WriteString(str)
		if b.Len() > maxBytes {
			exceeded = true
			return false
		}
		return true
	}
	writeByte := func(c byte) bool {
		if b.Len() > maxBytes {
			exceeded = true
			return false
		}
		b.WriteByte(c)
		if b.Len() > maxBytes {
			exceeded = true
			return false
		}
		return true
	}

	for i := 0; i < len(s); {
		if exceeded {
			break
		}
		c := s[i]
		if c == 0x1b {
			i = skipESCSequence(s, i)
			continue
		}
		if c < 0x80 {
			switch c {
			case '\r':
				if !write(`\r`) {
					break
				}
			case '\n':
				if !write(`\n`) {
					break
				}
			case '\t':
				if !write(`\t`) {
					break
				}
			default:
				if c < 0x20 || c == 0x7f {
					if !write(string([]byte{'\\', 'x', hexDigit(c >> 4), hexDigit(c)})) {
						break
					}
				} else if !writeByte(c) {
					break
				}
			}
			i++
			continue
		}

		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			if !write(string([]byte{'\\', 'x', hexDigit(c >> 4), hexDigit(c)})) {
				break
			}
			i++
			continue
		}
		if r >= 0x80 && r <= 0x9f {
			switch r {
			case 0x9b: // CSI
				i += size
				i = skipCSIBytes(s, i)
				continue
			case 0x90, 0x98, 0x9d, 0x9e, 0x9f: // DCS, SOS, OSC, PM, APC
				i += size
				i = skipStringControlBytes(s, i)
				continue
			default:
				if !write("\\u00" + string([]byte{hexDigit(byte(r >> 4)), hexDigit(byte(r))})) {
					break
				}
				i += size
				continue
			}
		}
		if !write(s[i : i+size]) {
			break
		}
		i += size
	}
	return b.String()
}

func hexDigit(b byte) byte {
	const digits = "0123456789abcdef"
	return digits[b&0x0f]
}

func skipESCSequence(s string, i int) int {
	// i points at ESC.
	j := i + 1
	if j >= len(s) {
		return len(s)
	}
	switch s[j] {
	case '[':
		return skipCSIBytes(s, j+1)
	case ']', 'P', '_', '^', 'X':
		return skipStringControlBytes(s, j+1)
	}
	if s[j] >= 0x20 && s[j] <= 0x2f {
		j++
		for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
			j++
		}
		if j < len(s) && s[j] >= 0x30 && s[j] <= 0x7e {
			j++
		}
		return j
	}
	if s[j] >= 0x30 && s[j] <= 0x7e {
		return j + 1
	}
	return j
}

func skipCSIBytes(s string, i int) int {
	j := i
	for j < len(s) && s[j] >= 0x30 && s[j] <= 0x3f {
		j++
	}
	for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
		j++
	}
	if j < len(s) && s[j] >= 0x40 && s[j] <= 0x7e {
		j++
	}
	return j
}

func skipStringControlBytes(s string, i int) int {
	j := i
	for j < len(s) {
		if s[j] == 0x07 { // BEL
			return j + 1
		}
		if s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\' { // ST
			return j + 2
		}
		if s[j] == 0xc2 && j+1 < len(s) && s[j+1] == 0x9c { // C1 ST
			return j + 2
		}
		if s[j] == 0x1b {
			return j
		}
		j++
	}
	return len(s)
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(TruncatedMarker) {
		return TruncatedMarker[:maxBytes]
	}
	budget := maxBytes - len(TruncatedMarker)
	// s is valid UTF-8 after escaping, but guard against a split rune anyway.
	for budget > 0 && budget < len(s) && !utf8.RuneStart(s[budget]) {
		budget--
	}
	return s[:budget] + TruncatedMarker
}
