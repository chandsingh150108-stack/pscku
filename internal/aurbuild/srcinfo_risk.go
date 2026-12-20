package aurbuild

import (
	"sort"
	"strings"
)

// Extraction limits bound the amount of data copied out of an SRCINFO file
// while building RiskFacts. The parser already enforces an 8 MiB file cap;
// these limits additionally bound list growth and checksum token parsing.
const (
	maxRiskFieldEntries   = 256
	maxRiskChecksumFields = 256
	maxRiskChecksumValues = 1024
	maxRiskUnknownKeys    = 256
	maxRiskArchSuffixLen  = 64
)

var checksumKeyAlgorithms = [...]string{
	"md5sums",
	"sha1sums",
	"sha224sums",
	"sha256sums",
	"sha384sums",
	"sha512sums",
}

// Source classification kinds.
const (
	SourceKindVCS     = "vcs"
	SourceKindRemote  = "remote"
	SourceKindLocal   = "local"
	SourceKindUnknown = "unknown"
)

// FieldValue records one raw SRCINFO field value together with the declaring
// package and exact SRCINFO key that supplied it.
type FieldValue struct {
	Package string
	Key     string
	Value   string
}

// ChecksumField records a checksum array from an SRCINFO file. Values are the
// whitespace-separated tokens from the field, in original order (including
// sentinel tokens such as "SKIP"). Architecture is empty for an unsuffixed
// key and otherwise holds the suffix after the underscore.
type ChecksumField struct {
	Package      string
	Key          string
	Algorithm    string
	Architecture string
	Values       []string
}

// SourceClass is a non-resolving, tolerant classification of a raw source
// entry. Raw preserves the original value (including any name:: prefix and
// any credentials); Host never includes userinfo.
type SourceClass struct {
	Raw      string
	Kind     string
	Scheme   string
	Host     string
	Path     string
	HasUser  bool
	HasQuery bool
	HasFrag  bool
}

// RiskFacts is a pure, bounded extraction of source, checksum, key, script,
// changelog, and unrecognized fields from an SRCINFO file. It performs no
// shell, network, or filesystem access.
type RiskFacts struct {
	Sources        []FieldValue
	ValidPGPKeys   []FieldValue
	InstallScripts []FieldValue
	Changelog      []FieldValue
	Checksums      []ChecksumField
	UnknownKeys    []string
}

// RiskFactsFromSRCINFO extracts risk-relevant fields from info's base and
// per-package unknown fields, including arch-suffixed source/source_<arch>
// and checksum keys. Values and package order are deterministic; unrecognized
// keys are sorted and deduplicated. Lists are capped to bound work and memory.
func RiskFactsFromSRCINFO(info *SRCINFO) RiskFacts {
	var facts RiskFacts
	if info == nil {
		return facts
	}

	unknownKeys := make(map[string]struct{})
	processScope := func(declaring string, fields map[string][]string) {
		if len(fields) == 0 {
			return
		}
		keys := make([]string, 0, len(fields))
		for key := range fields {
			keys = append(keys, key)
		}
		sort.Strings(keys)

		for _, key := range keys {
			values := fields[key]
			kind, algorithm, arch := classifyRiskKey(key)
			switch kind {
			case riskKeySource:
				for _, value := range values {
					if len(facts.Sources) >= maxRiskFieldEntries {
						break
					}
					facts.Sources = append(facts.Sources, FieldValue{
						Package: declaring,
						Key:     key,
						Value:   value,
					})
				}
			case riskKeyValidPGPKeys:
				for _, value := range values {
					if len(facts.ValidPGPKeys) >= maxRiskFieldEntries {
						break
					}
					facts.ValidPGPKeys = append(facts.ValidPGPKeys, FieldValue{
						Package: declaring,
						Key:     key,
						Value:   value,
					})
				}
			case riskKeyInstall:
				for _, value := range values {
					if len(facts.InstallScripts) >= maxRiskFieldEntries {
						break
					}
					facts.InstallScripts = append(facts.InstallScripts, FieldValue{
						Package: declaring,
						Key:     key,
						Value:   value,
					})
				}
			case riskKeyChangelog:
				for _, value := range values {
					if len(facts.Changelog) >= maxRiskFieldEntries {
						break
					}
					facts.Changelog = append(facts.Changelog, FieldValue{
						Package: declaring,
						Key:     key,
						Value:   value,
					})
				}
			case riskKeyChecksum:
				if len(facts.Checksums) >= maxRiskChecksumFields {
					continue
				}
				cf := ChecksumField{
					Package:      declaring,
					Key:          key,
					Algorithm:    algorithm,
					Architecture: arch,
				}
				for _, value := range values {
					if len(cf.Values) >= maxRiskChecksumValues {
						break
					}
					remaining := maxRiskChecksumValues - len(cf.Values)
					cf.Values = append(cf.Values, splitChecksumValues(value, remaining)...)
				}
				facts.Checksums = append(facts.Checksums, cf)
			default:
				unknownKeys[key] = struct{}{}
			}
		}
	}

	processScope(info.Pkgbase, info.Unknown)
	for i := range info.Packages {
		processScope(info.Packages[i].Name, info.Packages[i].Unknown)
	}

	if len(unknownKeys) > 0 {
		keys := make([]string, 0, len(unknownKeys))
		for key := range unknownKeys {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		if len(keys) > maxRiskUnknownKeys {
			keys = keys[:maxRiskUnknownKeys]
		}
		facts.UnknownKeys = keys
	}
	return facts
}

type riskKeyKind int

const (
	riskKeyUnknown riskKeyKind = iota
	riskKeySource
	riskKeyValidPGPKeys
	riskKeyInstall
	riskKeyChangelog
	riskKeyChecksum
)

func classifyRiskKey(key string) (riskKeyKind, string, string) {
	switch key {
	case "source":
		return riskKeySource, "", ""
	case "validpgpkeys":
		return riskKeyValidPGPKeys, "", ""
	case "install":
		return riskKeyInstall, "", ""
	case "changelog":
		return riskKeyChangelog, "", ""
	}
	if suffix, ok := strings.CutPrefix(key, "source_"); ok && validRiskArchSuffix(suffix) {
		return riskKeySource, "", suffix
	}
	for _, algorithmKey := range checksumKeyAlgorithms {
		if key == algorithmKey {
			return riskKeyChecksum, strings.TrimSuffix(algorithmKey, "sums"), ""
		}
		if suffix, ok := strings.CutPrefix(key, algorithmKey+"_"); ok && validRiskArchSuffix(suffix) {
			return riskKeyChecksum, strings.TrimSuffix(algorithmKey, "sums"), suffix
		}
	}
	return riskKeyUnknown, "", ""
}

func validRiskArchSuffix(s string) bool {
	if s == "" || len(s) > maxRiskArchSuffixLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// splitChecksumValues splits s on ASCII whitespace, preserving order and
// stopping once limit tokens have been collected.
func splitChecksumValues(s string, limit int) []string {
	if limit <= 0 {
		return nil
	}
	out := make([]string, 0)
	for i := 0; i < len(s) && len(out) < limit; {
		for i < len(s) && isRiskSpace(s[i]) {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		for i < len(s) && !isRiskSpace(s[i]) {
			i++
		}
		out = append(out, s[start:i])
	}
	return out
}

func isRiskSpace(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '\v', '\f':
		return true
	}
	return false
}

// ClassifySource inspects a raw SRCINFO source entry without resolving or
// contacting anything. It strips an optional "name::" prefix for parsing
// while preserving Raw, recognizes git+/svn+/hg+/bzr+ VCS schemes, git:// and
// ssh://, http/https, file://, and local no-scheme paths, and parses scheme,
// host (excluding userinfo), path, and query/fragment presence tolerantly.
func ClassifySource(raw string) SourceClass {
	class := SourceClass{Raw: raw, Kind: SourceKindUnknown}
	s := stripSourceNamePrefix(raw)
	if s == "" {
		return class
	}

	if sep := strings.Index(s, "://"); sep > 0 && validSourceScheme(s[:sep]) {
		scheme := strings.ToLower(s[:sep])
		rest := s[sep+3:]
		rest, hasQuery, hasFrag := splitSourceQueryFragment(rest)

		authority := rest
		path := ""
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			authority = rest[:slash]
			path = rest[slash:]
		}
		host := authority
		hasUser := false
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			hasUser = true
			host = authority[at+1:]
		}

		class.Scheme = scheme
		class.Host = host
		class.Path = path
		class.HasUser = hasUser
		class.HasQuery = hasQuery
		class.HasFrag = hasFrag
		class.Kind = classifySourceScheme(scheme)
		return class
	}

	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "file:") {
		rest := s[len("file:"):]
		rest, hasQuery, hasFrag := splitSourceQueryFragment(rest)
		class.Kind = SourceKindLocal
		class.Scheme = "file"
		class.Path = rest
		class.HasQuery = hasQuery
		class.HasFrag = hasFrag
		return class
	}

	// Any other :// value has an unsupported or malformed scheme. Parse the
	// host/path tolerantly but leave the kind unknown.
	if sep := strings.Index(s, "://"); sep >= 0 {
		rest := s[sep+3:]
		rest, hasQuery, hasFrag := splitSourceQueryFragment(rest)
		authority := rest
		path := ""
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			authority = rest[:slash]
			path = rest[slash:]
		}
		host := authority
		hasUser := false
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			hasUser = true
			host = authority[at+1:]
		}
		class.Kind = SourceKindUnknown
		if sep > 0 && validSourceScheme(s[:sep]) {
			class.Scheme = strings.ToLower(s[:sep])
		}
		class.Host = host
		class.Path = path
		class.HasUser = hasUser
		class.HasQuery = hasQuery
		class.HasFrag = hasFrag
		return class
	}

	// No scheme: treat as a local path (absolute, relative, ~/, or bare).
	path, hasQuery, hasFrag := splitSourceQueryFragment(s)
	class.Kind = SourceKindLocal
	class.Path = path
	class.HasQuery = hasQuery
	class.HasFrag = hasFrag
	return class
}

func stripSourceNamePrefix(raw string) string {
	idx := strings.Index(raw, "::")
	if idx <= 0 {
		return raw
	}
	prefix := raw[:idx]
	if strings.ContainsAny(prefix, "/:@?#") || strings.ContainsAny(prefix, " \t\r\n") {
		return raw
	}
	rest := raw[idx+2:]
	if rest == "" {
		return raw
	}
	return rest
}

func validSourceScheme(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			continue
		}
		if i > 0 && ((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.') {
			continue
		}
		return false
	}
	return true
}

func splitSourceQueryFragment(s string) (rest string, hasQuery, hasFrag bool) {
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		hasFrag = true
		s = s[:idx]
	}
	if idx := strings.IndexByte(s, '?'); idx >= 0 {
		hasQuery = true
		s = s[:idx]
	}
	return s, hasQuery, hasFrag
}

func classifySourceScheme(scheme string) string {
	switch {
	case strings.HasPrefix(scheme, "git+"),
		strings.HasPrefix(scheme, "svn+"),
		strings.HasPrefix(scheme, "hg+"),
		strings.HasPrefix(scheme, "bzr+"):
		return SourceKindVCS
	case scheme == "git", scheme == "ssh":
		return SourceKindVCS
	case scheme == "http", scheme == "https":
		return SourceKindRemote
	case scheme == "file":
		return SourceKindLocal
	default:
		return SourceKindUnknown
	}
}
