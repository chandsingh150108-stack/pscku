// Package buildinfo provides pscku version and build metadata without loading
// configuration or touching the filesystem, environment, or network.
//
// Build metadata can be injected at link time with -ldflags, for example:
//
//	go build -ldflags "-X pscku/internal/buildinfo.Version=0.5.0 \
//	  -X pscku/internal/buildinfo.Commit=abc123 \
//	  -X pscku/internal/buildinfo.Date=2026-01-02T03:04:05Z"
//
// The "version" command contract in docs/design/cli-contract.md section 3.12
// defines JSON data as exactly {"name":"pscku","version":"<version>"}. That
// shape is represented by VersionData and is also what marshaling the value
// returned by Info produces; non-contract metadata fields are excluded from
// JSON. Human output is deterministic and rendered by Text.
package buildinfo

import (
	"runtime"
	"strings"
)

const (
	// Name is the canonical program name used in version output.
	Name = "pscku"
	// Unknown is the placeholder used when a metadata value is unavailable.
	Unknown = "unknown"
)

// Link-time injectable metadata. Version defaults to the v0.5 release version;
// Commit, Date, and GoVersion default to values resolved by Info when unset.
var (
	// Version is the pscku package version, without a leading "v".
	Version = "0.5.0"
	// Commit is the source revision the binary was built from.
	Commit = ""
	// Date is the build timestamp, conventionally UTC RFC 3339.
	Date = ""
	// GoVersion overrides the Go toolchain version reported by Info. When
	// empty, Info uses runtime.Version().
	GoVersion = ""
)

// BuildInfo is the resolved build metadata returned by Info. Empty or
// whitespace-only injected values are normalized to Unknown. The JSON field
// tags serialize only the section 3.12 version data shape; use Data for the
// explicit JSON-ready value or read Commit, Date, and GoVersion directly for
// non-contract diagnostics.
type BuildInfo struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Commit    string `json:"-"`
	Date      string `json:"-"`
	GoVersion string `json:"-"`
}

// VersionData is the deterministic JSON data object for the version command
// defined by docs/design/cli-contract.md section 3.12. Marshaling it yields
// {"name":"pscku","version":"<version>"} with stable field order.
type VersionData struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// VersionString returns the effective package version, or Unknown when the
// injected Version value is empty or whitespace-only.
func VersionString() string {
	return Info().Version
}

// Info returns the resolved build metadata. It performs no configuration,
// filesystem, environment, or network access.
func Info() BuildInfo {
	return BuildInfo{
		Name:      Name,
		Version:   normalize(Version),
		Commit:    normalize(Commit),
		Date:      normalize(Date),
		GoVersion: resolveGoVersion(),
	}
}

// VersionString returns this metadata's effective package version.
func (i BuildInfo) VersionString() string {
	return normalize(i.Version)
}

// Text renders the deterministic single-line human version output. With no
// known commit or date it is exactly "pscku <version>". Known metadata is
// appended in a fixed order as " (commit <commit>, built <date>)"; unknown
// values are omitted. The result contains no trailing newline.
func (i BuildInfo) Text() string {
	line := normalize(i.Name) + " " + normalize(i.Version)

	var details []string
	if commit := normalize(i.Commit); commit != Unknown {
		details = append(details, "commit "+commit)
	}
	if date := normalize(i.Date); date != Unknown {
		details = append(details, "built "+date)
	}
	if len(details) > 0 {
		line += " (" + strings.Join(details, ", ") + ")"
	}
	return line
}

// Data returns the JSON-ready version data object for this metadata.
func (i BuildInfo) Data() VersionData {
	return VersionData{
		Name:    normalize(i.Name),
		Version: normalize(i.Version),
	}
}

// Text returns the deterministic single-line human version output for the
// current build metadata. It contains no trailing newline.
func Text() string {
	return Info().Text()
}

// Data returns the JSON-ready version data object for the current build
// metadata.
func Data() VersionData {
	return Info().Data()
}

// resolveGoVersion returns the injected Go version, falling back to the
// toolchain version recorded in the binary, and finally to Unknown.
func resolveGoVersion() string {
	if v := normalizeIfSet(GoVersion); v != "" {
		return v
	}
	if v := normalizeIfSet(runtime.Version()); v != "" {
		return v
	}
	return Unknown
}

// normalize trims surrounding whitespace, collapses internal whitespace runs
// so rendered output stays on one line, and returns Unknown for an empty
// value.
func normalize(s string) string {
	if v := normalizeIfSet(s); v != "" {
		return v
	}
	return Unknown
}

// normalizeIfSet returns the cleaned value, or "" when it is empty.
func normalizeIfSet(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	return strings.Join(strings.Fields(s), " ")
}
