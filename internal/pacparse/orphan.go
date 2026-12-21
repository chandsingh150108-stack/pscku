package pacparse

import (
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"pscku/internal/version"
)

// Orphan-mode parser bounds. These are intentionally separate from the
// existing command parser limits so existing callers keep their behavior.
const (
	MaxQiiInputBytes      = 16 * 1024 * 1024 // 16 MiB
	MaxQiiRecords         = 16384
	MaxQiiLineBytes       = 1 * 1024 * 1024 // 1 MiB
	MaxNameListInputBytes = 4 * 1024 * 1024 // 4 MiB
	MaxNameListRecords    = 131072
)

const (
	maxDependencyBytes        = 512
	maxProvisionBytes         = 511
	maxOptionalEntryBytes     = 6144
	maxOptionalDescription    = 4096
	maxBackupPathBytes        = 4096
	maxBackupEntryBytes       = 4112
	maxArchitectureBytes      = 64
	maxInstalledMarkerVersion = 255
)

// Sentinel errors for orphan-mode strict parsing.
var (
	ErrTooManyRecords   = errors.New("pacparse: too many records")
	ErrDuplicatePackage = errors.New("pacparse: duplicate package name")
)

// Dependency is one runtime dependency relation. Constraint is "" for an
// unversioned dependency, otherwise the raw operator and bound (e.g. ">=2").
type Dependency struct {
	Name       string `json:"name"`
	Constraint string `json:"constraint,omitempty"` // "" or op+bound, e.g. ">=2"
}

// Provision is one provides entry. Version is empty for an unversioned
// provision and otherwise holds the raw version of `name=version`.
type Provision struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"` // empty = unversioned `name`; non-empty = `name=version`
}

// OptionalDependency is one optional dependency entry. Description is
// informational only and never used for matching.
type OptionalDependency struct {
	Name        string `json:"name"`
	Constraint  string `json:"constraint,omitempty"`
	Description string `json:"description,omitempty"` // informational only
}

// BackupFile is one backup-file entry with its observed state.
type BackupFile struct {
	Path  string `json:"path"`
	State string `json:"state"` // "modified" | "unmodified" | "unreadable" | "missing"
}

// ParseQii parses complete `pacman -Qii --color never` output for orphan
// acquisition. It reuses the ParseInfo grammar, enforces MaxQiiInputBytes,
// MaxQiiLineBytes, MaxQiiRecords, existing per-line/block validation, required
// orphan labels, and duplicate-package rejection (ErrDuplicatePackage).
func ParseQii(input string) ([]InfoRecord, error) {
	if len(input) > MaxQiiInputBytes {
		return nil, newParseError(0, "", ErrInputTooLarge, "input length %d exceeds %d bytes", len(input), MaxQiiInputBytes)
	}

	records := make([]InfoRecord, 0)
	block := make([]infoLine, 0)
	seenNames := make(map[string]struct{})
	var loopErr error
	lineNo := 0

	finalize := func() error {
		if len(block) == 0 {
			return nil
		}
		fieldLines := qiiFieldLines(block)
		rec, err := parseInfoLines(block)
		block = block[:0]
		if err != nil {
			return err
		}
		rec, err = validateQiiRecord(rec, fieldLines)
		if err != nil {
			return err
		}
		if len(records) >= MaxQiiRecords {
			return newParseError(0, "", ErrTooManyRecords, "record count exceeds %d", MaxQiiRecords)
		}
		if _, dup := seenNames[rec.Name]; dup {
			return newParseError(fieldLines["Name"], "Name", ErrDuplicatePackage, "duplicate package name")
		}
		seenNames[rec.Name] = struct{}{}
		records = append(records, rec)
		return nil
	}

	forEachRawLine(input, func(line string) bool {
		lineNo++
		if err := validateQiiLine(line, lineNo); err != nil {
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

// ParseQiiReader parses complete `-Qii` output from r. It reads at most
// MaxQiiInputBytes+1 bytes and applies the same checks as ParseQii.
func ParseQiiReader(r io.Reader) ([]InfoRecord, error) {
	input, err := readBoundedLimit(r, MaxQiiInputBytes)
	if err != nil {
		return nil, err
	}
	return ParseQii(input)
}

// ParseNameList parses complete `pacman -Slq --color never` output: one valid
// package name per LF-terminated non-empty line, deduplicated and sorted
// bytewise. Empty input yields a non-nil empty slice.
func ParseNameList(input string) ([]string, error) {
	if len(input) > MaxNameListInputBytes {
		return nil, newParseError(0, "", ErrInputTooLarge, "input length %d exceeds %d bytes", len(input), MaxNameListInputBytes)
	}

	names := make([]string, 0)
	seen := make(map[string]struct{})
	records := 0
	var loopErr error
	lineNo := 0

	forEachRawLine(input, func(line string) bool {
		lineNo++
		if err := validateRawLine(line, lineNo); err != nil {
			loopErr = err
			return false
		}
		if line == "" {
			loopErr = newParseError(lineNo, "", ErrMalformed, "empty line in name list")
			return false
		}
		records++
		if records > MaxNameListRecords {
			loopErr = newParseError(lineNo, "", ErrTooManyRecords, "record count exceeds %d", MaxNameListRecords)
			return false
		}
		if problem := packageNameProblem(line); problem != "" {
			loopErr = newParseError(lineNo, "", ErrInvalidName, "%s", problem)
			return false
		}
		if _, ok := seen[line]; !ok {
			seen[line] = struct{}{}
			names = append(names, line)
		}
		return true
	})
	if loopErr != nil {
		return nil, loopErr
	}
	sort.Strings(names)
	return names, nil
}

// ParseNameListReader parses complete `-Slq` output from r. It reads at most
// MaxNameListInputBytes+1 bytes and applies the same checks as ParseNameList.
func ParseNameListReader(r io.Reader) ([]string, error) {
	input, err := readBoundedLimit(r, MaxNameListInputBytes)
	if err != nil {
		return nil, err
	}
	return ParseNameList(input)
}

// ParseQiiInstallReason maps a raw local-DB %REASON% token / raw reason value.
// missing ("" or empty) or "0" -> InstallReasonExplicit; "1" ->
// InstallReasonDependency; any other non-empty value -> InstallReasonUnknown.
// It never maps an unrecognized value to dependency and never returns an error.
func ParseQiiInstallReason(raw string) InstallReason {
	switch raw {
	case "", "0":
		return InstallReasonExplicit
	case "1":
		return InstallReasonDependency
	default:
		return InstallReasonUnknown
	}
}

func qiiInstallReason(raw string) InstallReason {
	switch raw {
	case "Explicitly installed":
		return InstallReasonExplicit
	case "Installed as a dependency for another package":
		return InstallReasonDependency
	default:
		return ParseQiiInstallReason(raw)
	}
}

// ParseDependency parses one runtime dependency relation token. Raw length is
// limited to 1..512 bytes; package-name grammar and version constraint syntax
// are validated without normalization.
func ParseDependency(raw string) (Dependency, error) {
	if err := validateRelationToken(raw, maxDependencyBytes, "dependency"); err != nil {
		return Dependency{}, err
	}
	opIdx := strings.IndexAny(raw, "<>=")
	if opIdx < 0 {
		if problem := packageNameProblem(raw); problem != "" {
			return Dependency{}, newParseError(0, "", ErrInvalidName, "%s", problem)
		}
		return Dependency{Name: raw}, nil
	}
	name := raw[:opIdx]
	constraint := raw[opIdx:]
	if problem := packageNameProblem(name); problem != "" {
		return Dependency{}, newParseError(0, "", ErrInvalidName, "%s", problem)
	}
	if _, _, err := version.ParseConstraint(constraint); err != nil {
		return Dependency{}, newParseError(0, "", ErrInvalidVersion, "invalid dependency constraint: %v", err)
	}
	return Dependency{Name: name, Constraint: constraint}, nil
}

// ParseProvision parses one provides entry: only unversioned `name` or
// `name=version`. Raw length is limited to 1..511 bytes; version bytes are
// validated with internal/version and preserved raw.
func ParseProvision(raw string) (Provision, error) {
	if err := validateRelationToken(raw, maxProvisionBytes, "provision"); err != nil {
		return Provision{}, err
	}
	if strings.IndexAny(raw, "<>") >= 0 {
		return Provision{}, newParseError(0, "", ErrMalformed, "provision only supports name or name=version")
	}
	eq := strings.IndexByte(raw, '=')
	if eq < 0 {
		if problem := packageNameProblem(raw); problem != "" {
			return Provision{}, newParseError(0, "", ErrInvalidName, "%s", problem)
		}
		return Provision{Name: raw}, nil
	}
	if strings.IndexByte(raw[eq+1:], '=') >= 0 {
		return Provision{}, newParseError(0, "", ErrMalformed, "provision contains more than one '='")
	}
	name := raw[:eq]
	ver := raw[eq+1:]
	if problem := packageNameProblem(name); problem != "" {
		return Provision{}, newParseError(0, "", ErrInvalidName, "%s", problem)
	}
	if ver == "" {
		return Provision{}, newParseError(0, "", ErrInvalidVersion, "version must not be empty")
	}
	if _, _, err := version.ParseConstraint("=" + ver); err != nil {
		return Provision{}, newParseError(0, "", ErrInvalidVersion, "invalid provision version: %v", err)
	}
	return Provision{Name: name, Version: ver}, nil
}

// ParseOptionalDependency parses one optional dependency entry. The entry may
// end with a presentation-only " [installed]" or " [installed: <version>]"
// marker and may carry an informational ": description" suffix.
func ParseOptionalDependency(raw string) (OptionalDependency, error) {
	if len(raw) == 0 || len(raw) > maxOptionalEntryBytes {
		return OptionalDependency{}, newParseError(0, "", ErrMalformed, "optional dependency length %d is outside 1..%d bytes", len(raw), maxOptionalEntryBytes)
	}
	if !utf8.ValidString(raw) {
		return OptionalDependency{}, newParseError(0, "", ErrInvalidUTF8, "optional dependency is not valid UTF-8")
	}
	if strings.ContainsFunc(raw, unicode.IsControl) {
		return OptionalDependency{}, newParseError(0, "", ErrControlChar, "optional dependency contains a control character")
	}

	body, err := stripInstalledMarker(raw)
	if err != nil {
		return OptionalDependency{}, err
	}
	if body == "" {
		return OptionalDependency{}, newParseError(0, "", ErrMalformed, "optional dependency core is empty")
	}
	if strings.TrimSpace(body) != body {
		return OptionalDependency{}, newParseError(0, "", ErrMalformed, "optional dependency has leading or trailing whitespace")
	}

	core := body
	desc := ""
	if idx := strings.Index(body, ": "); idx >= 0 {
		core = body[:idx]
		desc = body[idx+2:]
	}
	dep, err := ParseDependency(core)
	if err != nil {
		return OptionalDependency{}, err
	}
	if len(desc) > maxOptionalDescription {
		return OptionalDependency{}, newParseError(0, "", ErrMalformed, "optional dependency description exceeds %d bytes", maxOptionalDescription)
	}
	return OptionalDependency{
		Name:        dep.Name,
		Constraint:  dep.Constraint,
		Description: desc,
	}, nil
}

// ParseBackupEntry parses one Backup Files entry: an absolute, clean path
// followed by exactly one of the accepted state suffixes.
func ParseBackupEntry(raw string) (BackupFile, error) {
	if len(raw) == 0 || len(raw) > maxBackupEntryBytes {
		return BackupFile{}, newParseError(0, "", ErrMalformed, "backup entry length %d is outside 1..%d bytes", len(raw), maxBackupEntryBytes)
	}
	if !utf8.ValidString(raw) {
		return BackupFile{}, newParseError(0, "", ErrInvalidUTF8, "backup entry is not valid UTF-8")
	}
	if strings.ContainsFunc(raw, unicode.IsControl) {
		return BackupFile{}, newParseError(0, "", ErrControlChar, "backup entry contains a control character")
	}

	states := []string{"modified", "unmodified", "unreadable", "missing"}
	suffix := ""
	state := ""
	for _, candidate := range states {
		marker := " [" + candidate + "]"
		if strings.HasSuffix(raw, marker) {
			suffix = marker
			state = candidate
			break
		}
	}
	if suffix == "" {
		return BackupFile{}, newParseError(0, "", ErrMalformed, "backup entry has a missing or unrecognized state suffix")
	}

	pathPart := raw[:len(raw)-len(suffix)]
	if len(pathPart) == 0 || len(pathPart) > maxBackupPathBytes {
		return BackupFile{}, newParseError(0, "", ErrMalformed, "backup path length %d is outside 1..%d bytes", len(pathPart), maxBackupPathBytes)
	}
	for _, candidate := range states {
		if strings.Contains(pathPart, " ["+candidate+"]") {
			return BackupFile{}, newParseError(0, "", ErrMalformed, "backup entry has multiple state suffixes")
		}
	}
	if !strings.HasPrefix(pathPart, "/") {
		return BackupFile{}, newParseError(0, "", ErrMalformed, "backup path must be absolute")
	}
	if path.Clean(pathPart) != pathPart {
		return BackupFile{}, newParseError(0, "", ErrMalformed, "backup path must be clean")
	}
	return BackupFile{Path: pathPart, State: state}, nil
}

func validateQiiLine(line string, lineNo int) error {
	if len(line) > MaxQiiLineBytes {
		return newParseError(lineNo, "", ErrLineTooLong, "line length %d exceeds %d bytes", len(line), MaxQiiLineBytes)
	}
	if strings.ContainsFunc(line, unicode.IsControl) {
		return newParseError(lineNo, "", ErrControlChar, "line contains a control character")
	}
	if !utf8.ValidString(line) {
		return newParseError(lineNo, "", ErrInvalidUTF8, "line is not valid UTF-8")
	}
	return nil
}

func qiiFieldLines(block []infoLine) map[string]int {
	lines := make(map[string]int, len(block))
	for _, ln := range block {
		if strings.HasPrefix(ln.text, " ") {
			continue
		}
		colon := strings.IndexByte(ln.text, ':')
		if colon <= 0 {
			continue
		}
		label := strings.TrimRight(ln.text[:colon], " ")
		if _, exists := lines[label]; !exists {
			lines[label] = ln.number
		}
	}
	return lines
}

var requiredQiiLabels = []string{
	"Name",
	"Version",
	"Architecture",
	"Install Reason",
	"Depends On",
	"Optional Deps",
	"Provides",
	"Backup Files",
}

func validateQiiRecord(rec InfoRecord, fieldLines map[string]int) (InfoRecord, error) {
	for _, label := range requiredQiiLabels {
		field, ok := rec.LookupField(label)
		if !ok {
			return InfoRecord{}, newParseError(0, label, ErrMissingField, "missing required field")
		}
		switch label {
		case "Name", "Version", "Architecture", "Install Reason":
			if len(field.Continuation) != 0 {
				return InfoRecord{}, newParseError(fieldLines[label], label, ErrMalformed, "scalar field must not use continuation lines")
			}
		}
	}

	versionField, _ := rec.LookupField("Version")
	if _, _, err := version.ParseConstraint("=" + versionField.Value); err != nil {
		return InfoRecord{}, newParseError(fieldLines["Version"], "Version", ErrInvalidVersion, "invalid package version: %v", err)
	}

	archField, _ := rec.LookupField("Architecture")
	if problem := architectureProblem(archField.Value); problem != "" {
		return InfoRecord{}, newParseError(fieldLines["Architecture"], "Architecture", ErrMalformed, "%s", problem)
	}
	rec.Architecture = archField.Value

	reasonField, _ := rec.LookupField("Install Reason")
	rawReason := reasonField.Value
	if strings.TrimSpace(rawReason) == "" {
		return InfoRecord{}, newParseError(fieldLines["Install Reason"], "Install Reason", ErrMalformed, "install reason must not be empty")
	}
	rec.InstallReasonText = rawReason
	rec.InstallReason = qiiInstallReason(rawReason)

	dependsField, _ := rec.LookupField("Depends On")
	for _, entry := range rec.DependsOn {
		if _, err := ParseDependency(entry); err != nil {
			return InfoRecord{}, withInfoField(err, "Depends On", fieldLines[dependsField.Label])
		}
	}
	optionalField, _ := rec.LookupField("Optional Deps")
	for _, entry := range rec.OptionalDeps {
		if _, err := ParseOptionalDependency(entry); err != nil {
			return InfoRecord{}, withInfoField(err, "Optional Deps", fieldLines[optionalField.Label])
		}
	}
	providesField, _ := rec.LookupField("Provides")
	for _, entry := range rec.Provides {
		if _, err := ParseProvision(entry); err != nil {
			return InfoRecord{}, withInfoField(err, "Provides", fieldLines[providesField.Label])
		}
	}
	backupField, _ := rec.LookupField("Backup Files")
	for _, entry := range rec.BackupFiles {
		if _, err := ParseBackupEntry(entry); err != nil {
			return InfoRecord{}, withInfoField(err, "Backup Files", fieldLines[backupField.Label])
		}
	}
	return rec, nil
}

func withInfoField(err error, field string, line int) error {
	var pe *ParseError
	if errors.As(err, &pe) {
		copy := *pe
		if copy.Field == "" {
			copy.Field = field
		}
		if copy.Line == 0 {
			copy.Line = line
		}
		return &copy
	}
	return &ParseError{Line: line, Field: field, Kind: ErrMalformed, Detail: err.Error()}
}

func architectureProblem(arch string) string {
	if arch == "" {
		return "must not be empty"
	}
	if arch == "None" {
		return "must not be None"
	}
	if len(arch) > maxArchitectureBytes {
		return "length exceeds 64 bytes"
	}
	first := arch[0]
	if !isASCIIAlnum(first) {
		return "starts with a disallowed character"
	}
	for i := 1; i < len(arch); i++ {
		c := arch[i]
		if isASCIIAlnum(c) || c == '.' || c == '_' || c == '-' {
			continue
		}
		return "contains a disallowed byte"
	}
	return ""
}

func isASCIIAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func validateRelationToken(raw string, maxBytes int, kind string) error {
	if len(raw) == 0 || len(raw) > maxBytes {
		return newParseError(0, "", ErrMalformed, "%s length %d is outside 1..%d bytes", kind, len(raw), maxBytes)
	}
	if !utf8.ValidString(raw) {
		return newParseError(0, "", ErrInvalidUTF8, "%s is not valid UTF-8", kind)
	}
	if strings.ContainsFunc(raw, unicode.IsControl) {
		return newParseError(0, "", ErrControlChar, "%s contains a control character", kind)
	}
	if strings.ContainsFunc(raw, unicode.IsSpace) {
		return newParseError(0, "", ErrMalformed, "%s contains whitespace", kind)
	}
	return nil
}

func stripInstalledMarker(raw string) (string, error) {
	const installedSuffix = " [installed]"
	const installedVersionPrefix = " [installed: "
	if strings.HasSuffix(raw, installedSuffix) {
		body := raw[:len(raw)-len(installedSuffix)]
		if strings.Contains(body, " [installed") {
			return "", newParseError(0, "", ErrMalformed, "malformed optional dependency installed marker")
		}
		return body, nil
	}
	if idx := strings.LastIndex(raw, installedVersionPrefix); idx >= 0 {
		if !strings.HasSuffix(raw, "]") {
			return "", newParseError(0, "", ErrMalformed, "malformed optional dependency installed marker")
		}
		markerVersion := raw[idx+len(installedVersionPrefix) : len(raw)-1]
		if len(markerVersion) > maxInstalledMarkerVersion {
			return "", newParseError(0, "", ErrInvalidVersion, "installed marker version is too long")
		}
		if _, _, err := version.ParseConstraint("=" + markerVersion); err != nil {
			return "", newParseError(0, "", ErrInvalidVersion, "malformed optional dependency installed marker version")
		}
		body := raw[:idx]
		if strings.Contains(body, " [installed") {
			return "", newParseError(0, "", ErrMalformed, "malformed optional dependency installed marker")
		}
		return body, nil
	}
	if strings.Contains(raw, " [installed") {
		return "", newParseError(0, "", ErrMalformed, "malformed optional dependency installed marker")
	}
	return raw, nil
}

func readBoundedLimit(r io.Reader, maxBytes int) (string, error) {
	if r == nil {
		return "", newParseError(0, "", ErrNilReader, "nil reader")
	}
	limited := io.LimitReader(r, int64(maxBytes)+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return "", fmt.Errorf("pacparse: read input: %w", err)
	}
	if len(data) > maxBytes {
		return "", newParseError(0, "", ErrInputTooLarge, "input exceeds %d bytes", maxBytes)
	}
	return string(data), nil
}
