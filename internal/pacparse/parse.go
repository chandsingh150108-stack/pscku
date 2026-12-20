// Package pacparse provides strict, bounded parsers for the pacman CLI output
// used by pscku's read-only commands.
//
// The package is intentionally pure: it never invokes pacman or any other
// process and never consults the host package database. Inputs are expected to
// come from pacman run with LC_ALL=C and --color never. Parsers validate
// package/repository/version syntax, reject control characters and invalid
// UTF-8, enforce explicit line and input size bounds, and preserve raw package
// names and versions without version normalization or comparison.
//
// Missing fields are never synthesized. Search and info descriptions use a
// pointer so an absent description is distinct from an empty string, typed info
// slices are nil when a field is absent and non-nil (length zero) when pacman
// reports the literal sentinel "None", and a missing or unrecognized install
// reason is reported as InstallReasonUnknown rather than being treated as a
// dependency or explicit install.
package pacparse

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxLineBytes is the maximum accepted length of one output line, excluding
	// the trailing newline. Longer lines are rejected instead of truncated.
	MaxLineBytes = 64 * 1024

	// MaxInputBytes bounds a complete captured output document accepted by the
	// Parse* and Parse*Reader functions.
	MaxInputBytes = 64 * 1024 * 1024

	maxPackageNameBytes = 255
	maxRepositoryBytes  = 64
	maxVersionBytes     = 255
	maxGroupCount       = 256
	maxInfoLabelBytes   = 64
)

// Sentinel errors. Parse errors returned by this package wrap ErrMalformed in
// addition to the more specific sentinel (where applicable) and carry a line
// number when the error came from multi-line parsing.
var (
	ErrMalformed                = errors.New("pacparse: malformed output")
	ErrLineTooLong              = errors.New("pacparse: line too long")
	ErrInputTooLarge            = errors.New("pacparse: input too large")
	ErrControlChar              = errors.New("pacparse: control character in output")
	ErrInvalidUTF8              = errors.New("pacparse: invalid UTF-8")
	ErrInvalidName              = errors.New("pacparse: invalid package name")
	ErrInvalidRepository        = errors.New("pacparse: invalid repository name")
	ErrInvalidVersion           = errors.New("pacparse: invalid version")
	ErrDuplicateField           = errors.New("pacparse: duplicate info field")
	ErrMissingField             = errors.New("pacparse: missing required info field")
	ErrContinuationWithoutField = errors.New("pacparse: continuation line without field")
	ErrTooManyGroups            = errors.New("pacparse: too many group entries")
	ErrConflictingReason        = errors.New("pacparse: conflicting install reason")
	ErrInconsistentList         = errors.New("pacparse: inconsistent installed-list classification")
	ErrNilReader                = errors.New("pacparse: nil reader")
)

// ParseError describes a bounded, typed parsing failure. Line is 1-based and
// zero when the error is not tied to a line. Field is set for info-field
// failures. Kind is a sentinel error such as ErrInvalidName or ErrLineTooLong;
// errors.Is matches both ErrMalformed and Kind.
type ParseError struct {
	Line   int
	Field  string
	Kind   error
	Detail string
}

func newParseError(line int, field string, kind error, format string, args ...any) *ParseError {
	return &ParseError{
		Line:   line,
		Field:  field,
		Kind:   kind,
		Detail: fmt.Sprintf(format, args...),
	}
}

func (e *ParseError) Error() string {
	var b strings.Builder
	b.WriteString("pacparse: ")
	if e.Line > 0 {
		fmt.Fprintf(&b, "line %d: ", e.Line)
	}
	if e.Field != "" {
		fmt.Fprintf(&b, "%s: ", e.Field)
	}
	if e.Detail != "" {
		b.WriteString(e.Detail)
	} else if e.Kind != nil {
		b.WriteString(strings.TrimPrefix(e.Kind.Error(), "pacparse: "))
	} else {
		b.WriteString("parse error")
	}
	return b.String()
}

// Unwrap exposes ErrMalformed plus the specific error kind.
func (e *ParseError) Unwrap() []error {
	if e.Kind == nil || e.Kind == ErrMalformed {
		return []error{ErrMalformed}
	}
	return []error{ErrMalformed, e.Kind}
}

func withLine(err error, line int) error {
	if err == nil {
		return nil
	}
	var pe *ParseError
	if errors.As(err, &pe) {
		if pe.Line == line {
			return err
		}
		copy := *pe
		copy.Line = line
		return &copy
	}
	return &ParseError{Line: line, Kind: ErrMalformed, Detail: err.Error()}
}

func validateRawLine(line string, lineNo int) error {
	if len(line) > MaxLineBytes {
		return newParseError(lineNo, "", ErrLineTooLong, "line length %d exceeds %d bytes", len(line), MaxLineBytes)
	}
	if strings.ContainsFunc(line, unicode.IsControl) {
		return newParseError(lineNo, "", ErrControlChar, "line contains a control character")
	}
	if !utf8.ValidString(line) {
		return newParseError(lineNo, "", ErrInvalidUTF8, "line is not valid UTF-8")
	}
	return nil
}

// ValidatePackageName checks the v1 package-name rule:
// 1-255 ASCII bytes matching ^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$.
// Case is preserved exactly.
func ValidatePackageName(name string) error {
	if reason := packageNameProblem(name); reason != "" {
		return fmt.Errorf("%w: %s", ErrInvalidName, reason)
	}
	return nil
}

func packageNameProblem(name string) string {
	if len(name) == 0 {
		return "must not be empty"
	}
	if len(name) > maxPackageNameBytes {
		return fmt.Sprintf("length exceeds %d bytes", maxPackageNameBytes)
	}
	first := name[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') ||
		(first >= '0' && first <= '9') || first == '@' || first == '_' || first == '+') {
		return "starts with a disallowed character"
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '@' || c == '.' || c == '_' || c == '+' || c == '-' {
			continue
		}
		return fmt.Sprintf("contains disallowed byte 0x%02x", c)
	}
	return ""
}

// ValidateRepositoryName checks the v1 official repository name rule:
// 1-64 ASCII bytes matching ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$.
func ValidateRepositoryName(repo string) error {
	if reason := repositoryNameProblem(repo); reason != "" {
		return fmt.Errorf("%w: %s", ErrInvalidRepository, reason)
	}
	return nil
}

func repositoryNameProblem(repo string) string {
	if len(repo) == 0 {
		return "must not be empty"
	}
	if len(repo) > maxRepositoryBytes {
		return fmt.Sprintf("length exceeds %d bytes", maxRepositoryBytes)
	}
	first := repo[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || (first >= '0' && first <= '9')) {
		return "starts with a disallowed character"
	}
	for i := 1; i < len(repo); i++ {
		c := repo[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return fmt.Sprintf("contains disallowed byte 0x%02x", c)
	}
	return ""
}

func versionProblem(v string) string {
	if len(v) == 0 {
		return "must not be empty"
	}
	if len(v) > maxVersionBytes {
		return fmt.Sprintf("length exceeds %d bytes", maxVersionBytes)
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '@' || c == '.' || c == '_' ||
			c == '+' || c == '~' || c == ':' || c == '-' {
			continue
		}
		return fmt.Sprintf("contains disallowed byte 0x%02x", c)
	}
	return ""
}

// InstallReason is the contract install-reason enum for installed packages.
type InstallReason string

const (
	// InstallReasonUnknown is reported for -Q output without reason data and
	// for missing or unrecognized reason fields. It is never treated as a
	// dependency.
	InstallReasonUnknown InstallReason = "unknown"
	// InstallReasonExplicit is an explicitly installed package.
	InstallReasonExplicit InstallReason = "explicit"
	// InstallReasonDependency is a package installed as a dependency.
	InstallReasonDependency InstallReason = "dependency"
)

// ParseInstallReason maps the English LC_ALL=C pacman -Qi "Install Reason"
// value (or the contract enum spelling) to an InstallReason. Unrecognized
// values map to InstallReasonUnknown.
func ParseInstallReason(raw string) InstallReason {
	switch strings.TrimSpace(raw) {
	case "Explicitly installed", "explicit":
		return InstallReasonExplicit
	case "Installed as a dependency for another package", "dependency":
		return InstallReasonDependency
	case "Unknown", "unknown":
		return InstallReasonUnknown
	default:
		return InstallReasonUnknown
	}
}

// SearchRecord is one package record from `pacman -Ss`. Repository, Name and
// Version are raw values. Groups preserves pacman's order. Installed is true
// when pacman prints either [installed] or [installed: <version>]. For a bare
// [installed] marker pacman means the installed version equals Version, so
// InstalledVersion records Version; for [installed: v] it records v.
// Description is nil when only a header line was parsed and points to the
// indented description (possibly empty) when parsed from full output.
type SearchRecord struct {
	Repository       string
	Name             string
	Version          string
	Groups           []string
	Installed        bool
	InstalledVersion string
	Description      *string
}

// InfoField is one ordered key/value entry from a pacman info block.
// Continuation holds subsequent indented lines with only their leading
// indentation removed, preserving each line separately.
type InfoField struct {
	Label        string
	Value        string
	Continuation []string
}

// InfoRecord is one package block from `pacman -Si`, `pacman -Sii`, `pacman
// -Qi`, or `pacman -Qii`. Scalar fields are the empty string when absent; list
// fields are nil when absent and a non-nil zero-length slice when pacman emits
// the literal "None" sentinel. Fields preserves every parsed key/value in
// output order. No missing field is inferred.
type InfoRecord struct {
	Repository        string
	Name              string
	Version           string
	Description       *string
	Architecture      string
	URL               string
	Licenses          []string
	Groups            []string
	Provides          []string
	DependsOn         []string
	OptionalDeps      []string
	RequiredBy        []string
	OptionalFor       []string
	ConflictsWith     []string
	Replaces          []string
	DownloadSize      string
	CompressedSize    string
	InstalledSize     string
	Packager          string
	BuildDate         string
	InstallDate       string
	InstallReason     InstallReason
	InstallReasonText string
	InstallScript     string
	ValidatedBy       []string
	MD5Sum            string
	SHA256Sum         string
	Signatures        []string
	ExtendedData      []string
	BackupFiles       []string
	Fields            []InfoField
}

// HasField reports whether the exact pacman label was present in the block.
func (r InfoRecord) HasField(label string) bool {
	for _, f := range r.Fields {
		if f.Label == label {
			return true
		}
	}
	return false
}

// LookupField returns the field with the exact label. Duplicate labels are
// rejected during parsing, so there is at most one match.
func (r InfoRecord) LookupField(label string) (InfoField, bool) {
	for _, f := range r.Fields {
		if f.Label == label {
			return cloneInfoField(f), true
		}
	}
	return InfoField{}, false
}

func cloneInfoField(f InfoField) InfoField {
	out := InfoField{Label: f.Label, Value: f.Value}
	if f.Continuation != nil {
		out.Continuation = append([]string(nil), f.Continuation...)
	}
	return out
}

// ListRecord is one installed package from `pacman -Q`, `pacman -Qe`, or
// `pacman -Qd`. Reason is explicit for -Qe output, dependency for -Qd output,
// and unknown for plain -Q output or unclassified records.
type ListRecord struct {
	Name    string
	Version string
	Reason  InstallReason
}

// UpgradeableRecord is one record from `pacman -Qu`. Versions are preserved
// raw and never normalized. Ignored reflects pacman's trailing "[ignored]"
// marker.
type UpgradeableRecord struct {
	Name             string
	CurrentVersion   string
	CandidateVersion string
	Ignored          bool
}

// ParseSearchHeader parses one non-indented `pacman -Ss` header line:
//
//	repo/name version [(groups)] [[installed] | [installed: version]]
//
// Suffixes may appear in either order, matching both real pacman output
// (groups before the installed marker) and the documented conceptual form.
// Description is left nil because it appears on the following indented line in
// real pacman output.
func ParseSearchHeader(line string) (SearchRecord, error) {
	return parseSearchHeader(line, 0)
}

func parseSearchHeader(line string, lineNo int) (SearchRecord, error) {
	if err := validateRawLine(line, lineNo); err != nil {
		return SearchRecord{}, err
	}
	if line == "" {
		return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "empty search header line")
	}
	if line[0] == ' ' {
		return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "unexpected leading space in search header")
	}
	if line[len(line)-1] == ' ' {
		return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "unexpected trailing space in search header")
	}

	space1 := strings.IndexByte(line, ' ')
	if space1 <= 0 {
		return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "expected \"repo/name version\"")
	}
	repoName := line[:space1]
	rest := line[space1+1:]
	if rest == "" || rest[0] == ' ' || rest[0] == '\t' {
		return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "missing or ambiguous version token")
	}

	space2 := strings.IndexByte(rest, ' ')
	var version, suffix string
	if space2 == -1 {
		version = rest
	} else {
		version = rest[:space2]
		suffix = rest[space2+1:]
		if suffix == "" || suffix[0] == ' ' {
			return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "missing or ambiguous search suffix")
		}
	}
	if version == "" {
		return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "empty version token")
	}

	slash := strings.IndexByte(repoName, '/')
	if slash <= 0 || slash == len(repoName)-1 || strings.IndexByte(repoName[slash+1:], '/') >= 0 {
		return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "expected exactly one repo/name separator")
	}
	repo := repoName[:slash]
	name := repoName[slash+1:]
	if reason := repositoryNameProblem(repo); reason != "" {
		return SearchRecord{}, newParseError(lineNo, "", ErrInvalidRepository, "%s", reason)
	}
	if reason := packageNameProblem(name); reason != "" {
		return SearchRecord{}, newParseError(lineNo, "", ErrInvalidName, "%s", reason)
	}
	if reason := versionProblem(version); reason != "" {
		return SearchRecord{}, newParseError(lineNo, "", ErrInvalidVersion, "%s", reason)
	}

	rec := SearchRecord{Repository: repo, Name: name, Version: version}
	if suffix == "" {
		return rec, nil
	}

	groupsSeen := false
	installedSeen := false
	pos := 0
	for pos < len(suffix) {
		switch suffix[pos] {
		case '(':
			if groupsSeen {
				return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "duplicate group list suffix")
			}
			closeRel := strings.IndexByte(suffix[pos+1:], ')')
			if closeRel < 0 {
				return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "unclosed group list")
			}
			end := pos + 1 + closeRel
			content := suffix[pos+1 : end]
			if content == "" {
				return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "empty group list")
			}
			if content[0] == ' ' || content[len(content)-1] == ' ' {
				return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "ambiguous spacing in group list")
			}
			groups := strings.Split(content, " ")
			if len(groups) > maxGroupCount {
				return SearchRecord{}, newParseError(lineNo, "", ErrTooManyGroups, "group count %d exceeds %d", len(groups), maxGroupCount)
			}
			for _, group := range groups {
				if group == "" {
					return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "ambiguous spacing in group list")
				}
				if reason := packageNameProblem(group); reason != "" {
					return SearchRecord{}, newParseError(lineNo, "", ErrInvalidName, "group name %s", reason)
				}
			}
			rec.Groups = append([]string(nil), groups...)
			groupsSeen = true
			pos = end + 1

		case '[':
			if installedSeen {
				return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "duplicate installed suffix")
			}
			closeRel := strings.IndexByte(suffix[pos+1:], ']')
			if closeRel < 0 {
				return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "unclosed installed suffix")
			}
			end := pos + 1 + closeRel
			content := suffix[pos+1 : end]
			switch {
			case content == "installed":
				rec.Installed = true
				rec.InstalledVersion = version
			case strings.HasPrefix(content, "installed: "):
				oldVer := content[len("installed: "):]
				if oldVer == "" {
					return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "empty installed version suffix")
				}
				if reason := versionProblem(oldVer); reason != "" {
					return SearchRecord{}, newParseError(lineNo, "", ErrInvalidVersion, "installed version %s", reason)
				}
				rec.Installed = true
				rec.InstalledVersion = oldVer
			default:
				return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "unrecognized installed suffix")
			}
			installedSeen = true
			pos = end + 1

		default:
			return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "unexpected search header suffix token")
		}

		if pos < len(suffix) {
			if suffix[pos] != ' ' {
				return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "expected space between search suffixes")
			}
			pos++
			if pos >= len(suffix) || suffix[pos] == ' ' {
				return SearchRecord{}, newParseError(lineNo, "", ErrMalformed, "ambiguous spacing between search suffixes")
			}
		}
	}
	return rec, nil
}

// ParseSearch parses complete `pacman -Ss` output. Each header line must be
// followed by one or more indented description lines (real pacman indents by
// four spaces; wrapped descriptions continue with the same indentation).
// Records preserve input order and duplicate entries are retained.
func ParseSearch(input string) ([]SearchRecord, error) {
	if len(input) > MaxInputBytes {
		return nil, newParseError(0, "", ErrInputTooLarge, "input length %d exceeds %d bytes", len(input), MaxInputBytes)
	}
	records := make([]SearchRecord, 0)
	var cur *searchBuilder
	var headerLine int
	var loopErr error

	finalize := func() error {
		if cur == nil {
			return nil
		}
		if !cur.hasDescription {
			return newParseError(headerLine, "", ErrMalformed, "search header is not followed by an indented description line")
		}
		desc := strings.Join(cur.descParts, " ")
		rec := cur.record
		rec.Description = &desc
		records = append(records, rec)
		cur = nil
		headerLine = 0
		return nil
	}

	lineNo := 0
	forEachRawLine(input, func(line string) bool {
		lineNo++
		if err := validateRawLine(line, lineNo); err != nil {
			loopErr = err
			return false
		}
		if line == "" {
			if cur != nil {
				if err := finalize(); err != nil {
					loopErr = err
					return false
				}
			}
			return true
		}
		if line[0] == ' ' {
			if cur == nil {
				loopErr = newParseError(lineNo, "", ErrMalformed, "description line without a search header")
				return false
			}
			if !strings.HasPrefix(line, "    ") {
				loopErr = newParseError(lineNo, "", ErrMalformed, "description line must be indented by four spaces")
				return false
			}
			frag := line[4:]
			if !cur.hasDescription {
				cur.hasDescription = true
			}
			if frag != "" {
				cur.descParts = append(cur.descParts, frag)
			}
			return true
		}
		if cur != nil {
			if err := finalize(); err != nil {
				loopErr = err
				return false
			}
		}
		rec, err := parseSearchHeader(line, lineNo)
		if err != nil {
			loopErr = err
			return false
		}
		cur = &searchBuilder{record: rec}
		headerLine = lineNo
		return true
	})
	if loopErr != nil {
		return nil, loopErr
	}
	if err := finalize(); err != nil {
		return nil, err
	}
	return records, nil
}

type searchBuilder struct {
	record         SearchRecord
	hasDescription bool
	descParts      []string
}

// ParseSearchReader parses complete `pacman -Ss` output from r with the same
// limits and behavior as ParseSearch.
func ParseSearchReader(r io.Reader) ([]SearchRecord, error) {
	input, err := readBounded(r)
	if err != nil {
		return nil, err
	}
	return ParseSearch(input)
}

// ParseInfoBlock parses one `pacman -Si`/`-Sii` key-value block. Leading and
// trailing blank lines are ignored; an internal blank line is malformed.
// Required fields are Name and Version. Duplicate labels, malformed labels,
// and continuation lines without a preceding field are rejected.
func ParseInfoBlock(block string) (InfoRecord, error) {
	if len(block) > MaxInputBytes {
		return InfoRecord{}, newParseError(0, "", ErrInputTooLarge, "input length %d exceeds %d bytes", len(block), MaxInputBytes)
	}
	lines := make([]infoLine, 0)
	sawBlankAfterContent := false
	var loopErr error
	lineNo := 0
	forEachRawLine(block, func(line string) bool {
		lineNo++
		if err := validateRawLine(line, lineNo); err != nil {
			loopErr = err
			return false
		}
		if line == "" {
			if len(lines) > 0 {
				sawBlankAfterContent = true
			}
			return true
		}
		if sawBlankAfterContent {
			loopErr = newParseError(lineNo, "", ErrMalformed, "unexpected blank line inside info block")
			return false
		}
		lines = append(lines, infoLine{text: line, number: lineNo})
		return true
	})
	if loopErr != nil {
		return InfoRecord{}, loopErr
	}
	if len(lines) == 0 {
		return InfoRecord{}, newParseError(0, "", ErrMalformed, "empty info block")
	}
	return parseInfoLines(lines)
}

// ParseInfo parses complete `pacman -Si`/`-Sii` output containing one or more
// blank-line-separated blocks. Block order and duplicate records are
// preserved. Empty or blank-only input yields an empty, non-nil slice.
func ParseInfo(input string) ([]InfoRecord, error) {
	if len(input) > MaxInputBytes {
		return nil, newParseError(0, "", ErrInputTooLarge, "input length %d exceeds %d bytes", len(input), MaxInputBytes)
	}
	records := make([]InfoRecord, 0)
	block := make([]infoLine, 0)
	var loopErr error
	lineNo := 0

	finalize := func() error {
		if len(block) == 0 {
			return nil
		}
		rec, err := parseInfoLines(block)
		if err != nil {
			return err
		}
		records = append(records, rec)
		block = block[:0]
		return nil
	}

	forEachRawLine(input, func(line string) bool {
		lineNo++
		if err := validateRawLine(line, lineNo); err != nil {
			loopErr = err
			return false
		}
		if line == "" {
			if err := finalize(); err != nil {
				loopErr = err
				return false
			}
			return true
		}
		block = append(block, infoLine{text: line, number: lineNo})
		return true
	})
	if loopErr != nil {
		return nil, loopErr
	}
	if err := finalize(); err != nil {
		return nil, err
	}
	return records, nil
}

// ParseInfoReader parses complete info output from r with the same limits and
// behavior as ParseInfo.
func ParseInfoReader(r io.Reader) ([]InfoRecord, error) {
	input, err := readBounded(r)
	if err != nil {
		return nil, err
	}
	return ParseInfo(input)
}

type infoLine struct {
	text   string
	number int
}

func parseInfoLines(lines []infoLine) (InfoRecord, error) {
	rec := InfoRecord{
		InstallReason: InstallReasonUnknown,
		Fields:        make([]InfoField, 0),
	}
	seen := make(map[string]struct{})
	fieldLines := make([]int, 0)
	current := -1

	for _, ln := range lines {
		line := ln.text
		if strings.HasPrefix(line, " ") {
			if current < 0 {
				return InfoRecord{}, newParseError(ln.number, "", ErrContinuationWithoutField, "indented continuation has no preceding field")
			}
			cont := strings.TrimLeft(line, " ")
			if cont == "" {
				return InfoRecord{}, newParseError(ln.number, rec.Fields[current].Label, ErrMalformed, "blank continuation line")
			}
			rec.Fields[current].Continuation = append(rec.Fields[current].Continuation, cont)
			continue
		}

		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return InfoRecord{}, newParseError(ln.number, "", ErrMalformed, "expected \"Label : value\"")
		}
		labelPart := line[:colon]
		valuePart := line[colon+1:]
		if !strings.HasPrefix(valuePart, " ") {
			return InfoRecord{}, newParseError(ln.number, "", ErrMalformed, "expected a space after ':'")
		}
		label := strings.TrimRight(labelPart, " ")
		if label == "" {
			return InfoRecord{}, newParseError(ln.number, "", ErrMalformed, "empty info label")
		}
		if reason := infoLabelProblem(label); reason != "" {
			return InfoRecord{}, newParseError(ln.number, "", ErrMalformed, "%s", reason)
		}
		if _, dup := seen[label]; dup {
			return InfoRecord{}, newParseError(ln.number, label, ErrDuplicateField, "duplicate field")
		}
		seen[label] = struct{}{}
		value := valuePart[1:]
		rec.Fields = append(rec.Fields, InfoField{Label: label, Value: value})
		fieldLines = append(fieldLines, ln.number)
		current = len(rec.Fields) - 1
	}

	if _, ok := seen["Name"]; !ok {
		return InfoRecord{}, newParseError(0, "Name", ErrMissingField, "missing required field")
	}
	if _, ok := seen["Version"]; !ok {
		return InfoRecord{}, newParseError(0, "Version", ErrMissingField, "missing required field")
	}

	for idx, f := range rec.Fields {
		fieldLine := fieldLines[idx]
		listErr := func(err error) error {
			return withLine(err, fieldLine)
		}
		switch f.Label {
		case "Repository":
			val := logicalValue(f)
			if reason := repositoryNameProblem(val); reason != "" {
				return InfoRecord{}, newParseError(fieldLine, "Repository", ErrInvalidRepository, "%s", reason)
			}
			rec.Repository = val
		case "Name":
			val := logicalValue(f)
			if reason := packageNameProblem(val); reason != "" {
				return InfoRecord{}, newParseError(fieldLine, "Name", ErrInvalidName, "%s", reason)
			}
			rec.Name = val
		case "Version":
			val := logicalValue(f)
			if reason := versionProblem(val); reason != "" {
				return InfoRecord{}, newParseError(fieldLine, "Version", ErrInvalidVersion, "%s", reason)
			}
			rec.Version = val
		case "Description":
			rec.Description = parseInfoDescription(f)
		case "Architecture":
			rec.Architecture = logicalValue(f)
		case "URL":
			rec.URL = logicalValue(f)
		case "Licenses":
			items, err := parseInfoListSpace(f)
			if err != nil {
				return InfoRecord{}, listErr(err)
			}
			rec.Licenses = items
		case "Groups":
			items, err := parseInfoListSpace(f)
			if err != nil {
				return InfoRecord{}, listErr(err)
			}
			rec.Groups = items
		case "Provides":
			items, err := parseInfoListSpace(f)
			if err != nil {
				return InfoRecord{}, listErr(err)
			}
			rec.Provides = items
		case "Depends On":
			items, err := parseInfoListSpace(f)
			if err != nil {
				return InfoRecord{}, listErr(err)
			}
			rec.DependsOn = items
		case "Optional Deps":
			items, err := parseInfoListLines(f, "Optional Deps")
			if err != nil {
				return InfoRecord{}, listErr(err)
			}
			rec.OptionalDeps = items
		case "Required By":
			items, err := parseInfoListSpace(f)
			if err != nil {
				return InfoRecord{}, listErr(err)
			}
			rec.RequiredBy = items
		case "Optional For":
			items, err := parseInfoListSpace(f)
			if err != nil {
				return InfoRecord{}, listErr(err)
			}
			rec.OptionalFor = items
		case "Conflicts With":
			items, err := parseInfoListSpace(f)
			if err != nil {
				return InfoRecord{}, listErr(err)
			}
			rec.ConflictsWith = items
		case "Replaces":
			items, err := parseInfoListSpace(f)
			if err != nil {
				return InfoRecord{}, listErr(err)
			}
			rec.Replaces = items
		case "Download Size":
			rec.DownloadSize = logicalValue(f)
		case "Compressed Size":
			rec.CompressedSize = logicalValue(f)
		case "Installed Size":
			rec.InstalledSize = logicalValue(f)
		case "Packager":
			rec.Packager = logicalValue(f)
		case "Build Date":
			rec.BuildDate = logicalValue(f)
		case "Install Date":
			rec.InstallDate = logicalValue(f)
		case "Install Reason":
			rec.InstallReasonText = logicalValue(f)
			rec.InstallReason = ParseInstallReason(rec.InstallReasonText)
		case "Install Script":
			rec.InstallScript = logicalValue(f)
		case "Validated By":
			items, err := parseInfoListSpace(f)
			if err != nil {
				return InfoRecord{}, listErr(err)
			}
			rec.ValidatedBy = items
		case "MD5 Sum":
			rec.MD5Sum = logicalValue(f)
		case "SHA-256 Sum":
			rec.SHA256Sum = logicalValue(f)
		case "Signatures":
			items, err := parseInfoListSpace(f)
			if err != nil {
				return InfoRecord{}, listErr(err)
			}
			rec.Signatures = items
		case "Extended Data":
			items, err := parseInfoListLines(f, "Extended Data")
			if err != nil {
				return InfoRecord{}, listErr(err)
			}
			rec.ExtendedData = items
		case "Backup Files":
			items, err := parseInfoListLines(f, "Backup Files")
			if err != nil {
				return InfoRecord{}, listErr(err)
			}
			rec.BackupFiles = items
		}
	}
	return rec, nil
}

func infoLabelProblem(label string) string {
	if len(label) > maxInfoLabelBytes {
		return fmt.Sprintf("info label exceeds %d bytes", maxInfoLabelBytes)
	}
	if len(label) == 0 {
		return "empty info label"
	}
	first := label[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z')) {
		return "info label must start with a letter"
	}
	prevSpace := false
	for i := 0; i < len(label); i++ {
		c := label[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' {
			prevSpace = false
			continue
		}
		if c == ' ' {
			if prevSpace {
				return "ambiguous spacing in info label"
			}
			prevSpace = true
			continue
		}
		return fmt.Sprintf("info label contains disallowed byte 0x%02x", c)
	}
	return ""
}

func logicalValue(f InfoField) string {
	if len(f.Continuation) == 0 {
		return f.Value
	}
	parts := make([]string, 0, len(f.Continuation)+1)
	if f.Value != "" {
		parts = append(parts, f.Value)
	}
	parts = append(parts, f.Continuation...)
	return strings.Join(parts, " ")
}

func parseInfoDescription(f InfoField) *string {
	if len(f.Continuation) == 0 && strings.TrimSpace(f.Value) == "None" {
		return nil
	}
	desc := logicalValue(f)
	return &desc
}

func isNoneSentinel(f InfoField) bool {
	return len(f.Continuation) == 0 && strings.TrimSpace(f.Value) == "None"
}

func parseInfoListSpace(f InfoField) ([]string, error) {
	if isNoneSentinel(f) {
		return []string{}, nil
	}
	lines := make([]string, 0, len(f.Continuation)+1)
	lines = append(lines, f.Value)
	lines = append(lines, f.Continuation...)
	items := make([]string, 0)
	for _, line := range lines {
		if line == "" {
			return nil, newParseError(0, f.Label, ErrMalformed, "empty list field line")
		}
		if line[0] == ' ' || line[len(line)-1] == ' ' {
			return nil, newParseError(0, f.Label, ErrMalformed, "ambiguous spacing in list field")
		}
		// pacman list_display separates items with exactly two spaces. Items
		// such as "SHA-256 Sum" may contain single spaces internally and must
		// remain intact.
		parts := strings.Split(line, "  ")
		for _, part := range parts {
			if part == "" || strings.HasPrefix(part, " ") || strings.HasSuffix(part, " ") {
				return nil, newParseError(0, f.Label, ErrMalformed, "ambiguous spacing in list field")
			}
			items = append(items, part)
		}
	}
	if len(items) == 0 {
		return nil, newParseError(0, f.Label, ErrMalformed, "empty list field")
	}
	return items, nil
}

func parseInfoListLines(f InfoField, label string) ([]string, error) {
	if isNoneSentinel(f) {
		return []string{}, nil
	}
	lines := make([]string, 0, len(f.Continuation)+1)
	lines = append(lines, f.Value)
	lines = append(lines, f.Continuation...)
	items := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			return nil, newParseError(0, label, ErrMalformed, "empty list field line")
		}
		items = append(items, trimmed)
	}
	if len(items) == 0 {
		return nil, newParseError(0, label, ErrMalformed, "empty list field")
	}
	return items, nil
}

// ParseListLine parses one `pacman -Q` line ("name version") and reports
// InstallReasonUnknown because plain -Q output carries no reason.
func ParseListLine(line string) (ListRecord, error) {
	return parseListLine(line, 0, InstallReasonUnknown)
}

func parseListLine(line string, lineNo int, reason InstallReason) (ListRecord, error) {
	if err := validateRawLine(line, lineNo); err != nil {
		return ListRecord{}, err
	}
	if line == "" {
		return ListRecord{}, newParseError(lineNo, "", ErrMalformed, "empty installed line")
	}
	tokens := strings.Split(line, " ")
	if len(tokens) != 2 || tokens[0] == "" || tokens[1] == "" {
		return ListRecord{}, newParseError(lineNo, "", ErrMalformed, "expected \"name version\"")
	}
	if problem := packageNameProblem(tokens[0]); problem != "" {
		return ListRecord{}, newParseError(lineNo, "", ErrInvalidName, "%s", problem)
	}
	if problem := versionProblem(tokens[1]); problem != "" {
		return ListRecord{}, newParseError(lineNo, "", ErrInvalidVersion, "%s", problem)
	}
	return ListRecord{Name: tokens[0], Version: tokens[1], Reason: reason}, nil
}

// ParseList parses complete `pacman -Q` output. Blank lines are skipped,
// records are returned sorted stably by raw package-name bytes, and duplicate
// lines are retained in their original relative order. Reason is unknown.
func ParseList(input string) ([]ListRecord, error) {
	return parseListReason(input, InstallReasonUnknown)
}

// ParseExplicitList parses `pacman -Qe` output and tags every record as
// InstallReasonExplicit. Sorting and validation match ParseList.
func ParseExplicitList(input string) ([]ListRecord, error) {
	return parseListReason(input, InstallReasonExplicit)
}

// ParseDependencyList parses `pacman -Qd` output and tags every record as
// InstallReasonDependency. Sorting and validation match ParseList.
func ParseDependencyList(input string) ([]ListRecord, error) {
	return parseListReason(input, InstallReasonDependency)
}

func parseListReason(input string, reason InstallReason) ([]ListRecord, error) {
	if len(input) > MaxInputBytes {
		return nil, newParseError(0, "", ErrInputTooLarge, "input length %d exceeds %d bytes", len(input), MaxInputBytes)
	}
	records := make([]ListRecord, 0)
	var loopErr error
	lineNo := 0
	forEachRawLine(input, func(line string) bool {
		lineNo++
		if err := validateRawLine(line, lineNo); err != nil {
			loopErr = err
			return false
		}
		if line == "" {
			return true
		}
		rec, err := parseListLine(line, lineNo, reason)
		if err != nil {
			loopErr = err
			return false
		}
		records = append(records, rec)
		return true
	})
	if loopErr != nil {
		return nil, loopErr
	}
	sort.SliceStable(records, func(i, j int) bool {
		return records[i].Name < records[j].Name
	})
	return records, nil
}

// ParseListReader parses complete `pacman -Q` output from r.
func ParseListReader(r io.Reader) ([]ListRecord, error) {
	input, err := readBounded(r)
	if err != nil {
		return nil, err
	}
	return ParseList(input)
}

// ParseExplicitListReader parses complete `pacman -Qe` output from r.
func ParseExplicitListReader(r io.Reader) ([]ListRecord, error) {
	input, err := readBounded(r)
	if err != nil {
		return nil, err
	}
	return ParseExplicitList(input)
}

// ParseDependencyListReader parses complete `pacman -Qd` output from r.
func ParseDependencyListReader(r io.Reader) ([]ListRecord, error) {
	input, err := readBounded(r)
	if err != nil {
		return nil, err
	}
	return ParseDependencyList(input)
}

// ClassifyList applies explicit (-Qe) and dependency (-Qd) filter output to a
// full (-Q) installed list. Packages present in neither filter are reported as
// InstallReasonUnknown; they are never assumed to be dependencies. Each filter
// entry must match an all-list (name, version) entry, and the two filters must
// not claim the same (name, version). The returned records are stably sorted by
// package-name bytes and duplicates from all are retained.
func ClassifyList(all, explicit, dependency []ListRecord) ([]ListRecord, error) {
	type key struct{ name, version string }
	allKeys := make(map[key]struct{}, len(all))
	for _, rec := range all {
		allKeys[key{rec.Name, rec.Version}] = struct{}{}
	}
	explicitKeys := make(map[key]struct{}, len(explicit))
	for _, rec := range explicit {
		k := key{rec.Name, rec.Version}
		if _, ok := allKeys[k]; !ok {
			return nil, fmt.Errorf("%w: explicit record %s %s is not present in -Q output", ErrInconsistentList, rec.Name, rec.Version)
		}
		if _, dup := explicitKeys[k]; dup {
			return nil, fmt.Errorf("%w: duplicate explicit record %s %s", ErrInconsistentList, rec.Name, rec.Version)
		}
		explicitKeys[k] = struct{}{}
	}
	dependencyKeys := make(map[key]struct{}, len(dependency))
	for _, rec := range dependency {
		k := key{rec.Name, rec.Version}
		if _, ok := allKeys[k]; !ok {
			return nil, fmt.Errorf("%w: dependency record %s %s is not present in -Q output", ErrInconsistentList, rec.Name, rec.Version)
		}
		if _, dup := dependencyKeys[k]; dup {
			return nil, fmt.Errorf("%w: duplicate dependency record %s %s", ErrInconsistentList, rec.Name, rec.Version)
		}
		if _, conflict := explicitKeys[k]; conflict {
			return nil, fmt.Errorf("%w: package %s %s is marked both explicit and dependency", ErrConflictingReason, rec.Name, rec.Version)
		}
		dependencyKeys[k] = struct{}{}
	}
	out := make([]ListRecord, len(all))
	for i, rec := range all {
		k := key{rec.Name, rec.Version}
		reason := InstallReasonUnknown
		if _, ok := explicitKeys[k]; ok {
			reason = InstallReasonExplicit
		} else if _, ok := dependencyKeys[k]; ok {
			reason = InstallReasonDependency
		}
		out[i] = ListRecord{Name: rec.Name, Version: rec.Version, Reason: reason}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// ParseListWithReasons parses full `-Q`, `-Qe`, and `-Qd` outputs and combines
// them with ClassifyList. Missing filter membership yields "unknown".
func ParseListWithReasons(allOutput, explicitOutput, dependencyOutput string) ([]ListRecord, error) {
	all, err := ParseList(allOutput)
	if err != nil {
		return nil, err
	}
	explicit, err := ParseExplicitList(explicitOutput)
	if err != nil {
		return nil, err
	}
	dependency, err := ParseDependencyList(dependencyOutput)
	if err != nil {
		return nil, err
	}
	return ClassifyList(all, explicit, dependency)
}

// ParseUpgradeableLine parses one `pacman -Qu` line:
// "name old -> new" with an optional trailing " [ignored]".
func ParseUpgradeableLine(line string) (UpgradeableRecord, error) {
	return parseUpgradeableLine(line, 0)
}

func parseUpgradeableLine(line string, lineNo int) (UpgradeableRecord, error) {
	if err := validateRawLine(line, lineNo); err != nil {
		return UpgradeableRecord{}, err
	}
	if line == "" {
		return UpgradeableRecord{}, newParseError(lineNo, "", ErrMalformed, "empty upgradeable line")
	}
	tokens := strings.Split(line, " ")
	if len(tokens) != 4 && len(tokens) != 5 {
		return UpgradeableRecord{}, newParseError(lineNo, "", ErrMalformed, "expected \"name old -> new [ignored]\"")
	}
	for _, tok := range tokens {
		if tok == "" {
			return UpgradeableRecord{}, newParseError(lineNo, "", ErrMalformed, "ambiguous spacing in upgradeable line")
		}
	}
	if tokens[2] != "->" {
		return UpgradeableRecord{}, newParseError(lineNo, "", ErrMalformed, "expected \"->\" separator")
	}
	ignored := false
	if len(tokens) == 5 {
		if tokens[4] != "[ignored]" {
			return UpgradeableRecord{}, newParseError(lineNo, "", ErrMalformed, "unexpected trailing token")
		}
		ignored = true
	}
	if problem := packageNameProblem(tokens[0]); problem != "" {
		return UpgradeableRecord{}, newParseError(lineNo, "", ErrInvalidName, "%s", problem)
	}
	if problem := versionProblem(tokens[1]); problem != "" {
		return UpgradeableRecord{}, newParseError(lineNo, "", ErrInvalidVersion, "current version %s", problem)
	}
	if problem := versionProblem(tokens[3]); problem != "" {
		return UpgradeableRecord{}, newParseError(lineNo, "", ErrInvalidVersion, "candidate version %s", problem)
	}
	return UpgradeableRecord{
		Name:             tokens[0],
		CurrentVersion:   tokens[1],
		CandidateVersion: tokens[3],
		Ignored:          ignored,
	}, nil
}

// ParseUpgradeable parses complete `pacman -Qu` output. Blank lines are
// skipped, records are returned sorted stably by raw package-name bytes, and
// duplicates are retained in their original relative order.
func ParseUpgradeable(input string) ([]UpgradeableRecord, error) {
	if len(input) > MaxInputBytes {
		return nil, newParseError(0, "", ErrInputTooLarge, "input length %d exceeds %d bytes", len(input), MaxInputBytes)
	}
	records := make([]UpgradeableRecord, 0)
	var loopErr error
	lineNo := 0
	forEachRawLine(input, func(line string) bool {
		lineNo++
		if err := validateRawLine(line, lineNo); err != nil {
			loopErr = err
			return false
		}
		if line == "" {
			return true
		}
		rec, err := parseUpgradeableLine(line, lineNo)
		if err != nil {
			loopErr = err
			return false
		}
		records = append(records, rec)
		return true
	})
	if loopErr != nil {
		return nil, loopErr
	}
	sort.SliceStable(records, func(i, j int) bool {
		return records[i].Name < records[j].Name
	})
	return records, nil
}

// ParseUpgradeableReader parses complete `pacman -Qu` output from r.
func ParseUpgradeableReader(r io.Reader) ([]UpgradeableRecord, error) {
	input, err := readBounded(r)
	if err != nil {
		return nil, err
	}
	return ParseUpgradeable(input)
}

func readBounded(r io.Reader) (string, error) {
	if r == nil {
		return "", newParseError(0, "", ErrNilReader, "nil reader")
	}
	limited := io.LimitReader(r, MaxInputBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return "", fmt.Errorf("pacparse: read input: %w", err)
	}
	if len(data) > MaxInputBytes {
		return "", newParseError(0, "", ErrInputTooLarge, "input exceeds %d bytes", MaxInputBytes)
	}
	return string(data), nil
}

// forEachRawLine invokes fn for each LF-delimited line without allocating a
// slice of lines. A trailing newline does not produce an extra empty line.
// Callers validate each line; iteration stops early when fn returns false.
func forEachRawLine(input string, fn func(line string) bool) {
	start := 0
	for start < len(input) {
		rel := strings.IndexByte(input[start:], '\n')
		if rel < 0 {
			fn(input[start:])
			return
		}
		line := input[start : start+rel]
		if !fn(line) {
			return
		}
		start += rel + 1
	}
}
