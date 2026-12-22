package orphan

import (
	"path"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"pscku/internal/pacparse"
	"pscku/internal/version"
)

// SnapshotSource is the raw acquisition result used to construct a validated,
// canonical Snapshot. It is never mutated.
type SnapshotSource struct {
	Records           []pacparse.InfoRecord
	SyncNames         []string
	Repositories      []string
	HoldPkg           []string
	Architecture      []string
	DBPath            string
	ConfigFingerprint string
	RootFingerprint   string
}

// PackageFromInfo maps one parsed pacparse.InfoRecord into a validated,
// normalized Package. Unknown install reasons map to ReasonUnknown; selection
// blocks unknown reasons later. All arrays are non-nil.
func PackageFromInfo(rec pacparse.InfoRecord) (Package, error) {
	pkg := Package{
		Name:         rec.Name,
		Version:      rec.Version,
		Arch:         rec.Architecture,
		Reason:       installReasonFromInfo(rec),
		Depends:      make([]Dependency, 0, len(rec.DependsOn)),
		OptionalDeps: make([]OptionalDependency, 0, len(rec.OptionalDeps)),
		Provides:     make([]Provision, 0, len(rec.Provides)),
		BackupFiles:  make([]BackupFile, 0, len(rec.BackupFiles)),
	}
	if err := pacparse.ValidatePackageName(pkg.Name); err != nil {
		return Package{}, metadataError("Name", "")
	}
	if versionFieldProblem(pkg.Version) {
		return Package{}, metadataError("Version", pkg.Name)
	}
	if architectureFieldProblem(pkg.Arch) != "" {
		return Package{}, metadataError("Architecture", pkg.Name)
	}

	for _, raw := range rec.DependsOn {
		dep, err := pacparse.ParseDependency(raw)
		if err != nil {
			return Package{}, metadataError("Depends On", pkg.Name)
		}
		pkg.Depends = append(pkg.Depends, dep)
	}
	for _, raw := range rec.OptionalDeps {
		opt, err := pacparse.ParseOptionalDependency(raw)
		if err != nil {
			return Package{}, metadataError("Optional Deps", pkg.Name)
		}
		pkg.OptionalDeps = append(pkg.OptionalDeps, opt)
	}
	for _, raw := range rec.Provides {
		prov, err := pacparse.ParseProvision(raw)
		if err != nil {
			return Package{}, metadataError("Provides", pkg.Name)
		}
		pkg.Provides = append(pkg.Provides, prov)
	}
	for _, raw := range rec.BackupFiles {
		backup, err := pacparse.ParseBackupEntry(raw)
		if err != nil {
			return Package{}, metadataError("Backup Files", pkg.Name)
		}
		pkg.BackupFiles = append(pkg.BackupFiles, backup)
	}

	if e := validatePackageFields(pkg); e != nil {
		return Package{}, e
	}
	return pkg, nil
}

func installReasonFromInfo(rec pacparse.InfoRecord) InstallReason {
	if text := rec.InstallReasonText; text != "" {
		switch text {
		case "Explicitly installed":
			return ReasonExplicit
		case "Installed as a dependency for another package":
			return ReasonDependency
		}
		return pacparse.ParseQiiInstallReason(text)
	}
	switch rec.InstallReason {
	case ReasonExplicit, ReasonDependency, ReasonUnknown:
		return rec.InstallReason
	}
	return ReasonUnknown
}

// SnapshotFromRecords validates and canonicalizes all acquisition inputs into
// a Snapshot. It does not mutate src or its contents.
func SnapshotFromRecords(src SnapshotSource) (Snapshot, error) {
	if len(src.Records) > MaxInstalledPackages {
		return Snapshot{}, graphLimitError()
	}

	// Process records in deterministic raw-Name order without mutating src.
	records := append([]pacparse.InfoRecord(nil), src.Records...)
	sort.SliceStable(records, func(i, j int) bool { return records[i].Name < records[j].Name })

	// Detect duplicate raw package names deterministically (smallest duplicated
	// name) before field-order-dependent validation failures.
	for i := 1; i < len(records); i++ {
		if records[i].Name == records[i-1].Name {
			return Snapshot{}, metadataError("Name", records[i].Name)
		}
	}

	packages := make([]Package, 0, len(records))
	relationTotal := 0
	for _, rec := range records {
		pkg, err := PackageFromInfo(rec)
		if err != nil {
			return Snapshot{}, err
		}
		packages = append(packages, pkg)
		relationTotal += len(pkg.Depends) + len(pkg.OptionalDeps) + len(pkg.Provides)
	}
	if relationTotal > MaxRelationEntriesTotal {
		return Snapshot{}, graphLimitError()
	}

	syncNames, err := normalizeSyncNames(src.SyncNames)
	if err != nil {
		return Snapshot{}, err
	}
	holdPkg, err := normalizeHoldPkg(src.HoldPkg)
	if err != nil {
		return Snapshot{}, err
	}
	repos, err := normalizeRepositories(src.Repositories)
	if err != nil {
		return Snapshot{}, err
	}
	arch, err := normalizeArchitecture(src.Architecture)
	if err != nil {
		return Snapshot{}, err
	}
	if err := validateDBPathField(src.DBPath); err != nil {
		return Snapshot{}, err
	}
	if err := validateFingerprintField(src.ConfigFingerprint, "config_fingerprint"); err != nil {
		return Snapshot{}, err
	}
	if err := validateFingerprintField(src.RootFingerprint, "root_fingerprint"); err != nil {
		return Snapshot{}, err
	}

	return Snapshot{
		Schema:            SchemaSnapshot,
		Packages:          packages,
		SyncNames:         syncNames,
		Repositories:      repos,
		HoldPkg:           holdPkg,
		Architecture:      arch,
		DBPath:            src.DBPath,
		ConfigFingerprint: src.ConfigFingerprint,
		RootFingerprint:   src.RootFingerprint,
	}, nil
}

// NormalizePolicy validates and canonicalizes a Policy without mutating p.
// Validation matches CLI step 9: every raw occurrence is classified first,
// then occurrence-count, raw-byte, distinct-name caps and deduplication.
func NormalizePolicy(p Policy) (Policy, error) {
	for i, name := range p.Keep {
		if name == "" || containsControlOrInvalidUTF8(name) {
			return Policy{}, &Error{
				Code:    "usage.invalid_argument",
				Reason:  reasonInvalidValue,
				Field:   "keep",
				Details: map[string]any{"option": "--keep", "value_index": i + 1},
			}
		}
		if err := pacparse.ValidatePackageName(name); err != nil {
			return Policy{}, &Error{
				Code:    "usage.invalid_target",
				Reason:  reasonInvalidTarget,
				Field:   "keep",
				Details: map[string]any{"option": "--keep", "value_index": i + 1},
			}
		}
	}
	if len(p.Keep) > MaxKeepOccurrences {
		return Policy{}, keepArgumentError(reasonTooManyValues, 0)
	}
	totalBytes := 0
	for _, name := range p.Keep {
		totalBytes += len(name)
		if totalBytes > MaxKeepRawBytes {
			return Policy{}, keepArgumentError(reasonValueBytesExceeded, 0)
		}
	}

	seen := make(map[string]struct{}, len(p.Keep))
	unique := make([]string, 0, len(p.Keep))
	for _, name := range p.Keep {
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		unique = append(unique, name)
	}
	if len(unique) > MaxKeepEntries {
		return Policy{}, keepArgumentError(reasonTooManyValues, 0)
	}
	sort.Strings(unique)

	return Policy{
		IncludeForeign:  p.IncludeForeign,
		IncludeOptional: p.IncludeOptional,
		Keep:            unique,
	}, nil
}

func keepArgumentError(reason string, valueIndex int) *Error {
	details := map[string]any{"option": "--keep", "reason": reason}
	if valueIndex > 0 {
		details["value_index"] = valueIndex
	}
	return &Error{
		Code:    "usage.invalid_argument",
		Reason:  reason,
		Field:   "keep",
		Details: details,
	}
}

func normalizeSyncNames(names []string) ([]string, *Error) {
	if len(names) > pacparse.MaxNameListRecords {
		return nil, metadataError("sync_names", "")
	}
	totalBytes := 0
	for _, name := range names {
		totalBytes += len(name)
		if totalBytes > pacparse.MaxNameListInputBytes {
			return nil, metadataError("sync_names", "")
		}
		if err := pacparse.ValidatePackageName(name); err != nil {
			return nil, metadataError("sync_names", "")
		}
	}
	seen := make(map[string]struct{}, len(names))
	out := make([]string, 0, len(names))
	for _, name := range names {
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

func normalizeHoldPkg(patterns []string) ([]string, *Error) {
	ordered := append([]string(nil), patterns...)
	sort.Strings(ordered)
	if _, err := CompileHoldPatterns(ordered); err != nil {
		return nil, asOrphanError(err)
	}
	seen := make(map[string]struct{}, len(ordered))
	out := make([]string, 0, len(ordered))
	for _, pattern := range ordered {
		if _, dup := seen[pattern]; dup {
			continue
		}
		seen[pattern] = struct{}{}
		out = append(out, pattern)
	}
	return out, nil
}

func normalizeRepositories(repos []string) ([]string, *Error) {
	if len(repos) == 0 {
		return nil, metadataError("repositories", "")
	}
	seen := make(map[string]struct{}, len(repos))
	out := make([]string, 0, len(repos))
	for _, repo := range repos {
		if err := pacparse.ValidateRepositoryName(repo); err != nil {
			return nil, metadataError("repositories", "")
		}
		if _, dup := seen[repo]; dup {
			return nil, metadataError("repositories", "")
		}
		seen[repo] = struct{}{}
		out = append(out, repo)
	}
	return out, nil
}

func normalizeArchitecture(archs []string) ([]string, *Error) {
	if len(archs) == 0 {
		return nil, metadataError("architecture", "")
	}
	out := make([]string, 0, len(archs))
	for _, arch := range archs {
		if architectureFieldProblem(arch) != "" {
			return nil, metadataError("architecture", "")
		}
		out = append(out, arch)
	}
	return out, nil
}

func validateDBPathField(dbPath string) *Error {
	if dbPath == "" || !utf8.ValidString(dbPath) || containsControlBytes(dbPath) {
		return metadataError("db_path", "")
	}
	if !path.IsAbs(dbPath) || path.Clean(dbPath) != dbPath {
		return metadataError("db_path", "")
	}
	return nil
}

func validateFingerprintField(fp, field string) *Error {
	if fp == "" || len(fp) > 512 || !utf8.ValidString(fp) || containsControlBytes(fp) {
		return metadataError(field, "")
	}
	if strings.IndexAny(fp, " \t") >= 0 {
		return metadataError(field, "")
	}
	return nil
}

func validatePackageFields(pkg Package) *Error {
	if err := pacparse.ValidatePackageName(pkg.Name); err != nil {
		return metadataError("Name", "")
	}
	subject := pkg.Name
	if versionFieldProblem(pkg.Version) {
		return metadataError("Version", subject)
	}
	if architectureFieldProblem(pkg.Arch) != "" {
		return metadataError("Architecture", subject)
	}
	switch pkg.Reason {
	case ReasonExplicit, ReasonDependency, ReasonUnknown:
	default:
		return metadataError("Install Reason", subject)
	}
	if len(pkg.Depends) > MaxRelationEntriesPerPackage {
		return metadataError("Depends On", subject)
	}
	for _, dep := range pkg.Depends {
		if dependencyFieldProblem(dep) {
			return metadataError("Depends On", subject)
		}
	}
	if len(pkg.OptionalDeps) > MaxRelationEntriesPerPackage {
		return metadataError("Optional Deps", subject)
	}
	for _, opt := range pkg.OptionalDeps {
		if optionalDependencyFieldProblem(opt) {
			return metadataError("Optional Deps", subject)
		}
	}
	if len(pkg.Provides) > MaxRelationEntriesPerPackage {
		return metadataError("Provides", subject)
	}
	for _, prov := range pkg.Provides {
		if provisionFieldProblem(prov) {
			return metadataError("Provides", subject)
		}
	}
	if len(pkg.BackupFiles) > MaxBackupFilesPerPackage {
		return metadataError("Backup Files", subject)
	}
	for _, backup := range pkg.BackupFiles {
		if backupFileFieldProblem(backup) {
			return metadataError("Backup Files", subject)
		}
	}
	return nil
}

func versionFieldProblem(v string) bool {
	if v == "" {
		return true
	}
	if _, _, err := version.ParseConstraint("=" + v); err != nil {
		return true
	}
	return false
}

func architectureFieldProblem(arch string) string {
	if arch == "" {
		return "empty"
	}
	if arch == "None" {
		return "none"
	}
	if len(arch) > 64 {
		return "length"
	}
	if !isASCIIAlnum(arch[0]) {
		return "first"
	}
	for i := 1; i < len(arch); i++ {
		c := arch[i]
		if isASCIIAlnum(c) || c == '.' || c == '_' || c == '-' {
			continue
		}
		return "byte"
	}
	return ""
}

func isASCIIAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func dependencyFieldProblem(dep Dependency) bool {
	if pacparse.ValidatePackageName(dep.Name) != nil {
		return true
	}
	rawLen := len(dep.Name) + len(dep.Constraint)
	if rawLen < 1 || rawLen > MaxDependencyTokenBytes {
		return true
	}
	if dep.Constraint == "" {
		return false
	}
	return constraintProblem(dep.Constraint)
}

func constraintProblem(constraint string) bool {
	if len(constraint) == 0 {
		return false
	}
	switch constraint[0] {
	case '<', '>', '=':
	default:
		return true
	}
	if _, _, err := version.ParseConstraint(constraint); err != nil {
		return true
	}
	return false
}

func provisionFieldProblem(prov Provision) bool {
	if pacparse.ValidatePackageName(prov.Name) != nil {
		return true
	}
	rawLen := len(prov.Name)
	if prov.Version != "" {
		if strings.IndexAny(prov.Version, "<>=") >= 0 {
			return true
		}
		if _, _, err := version.ParseConstraint("=" + prov.Version); err != nil {
			return true
		}
		rawLen += 1 + len(prov.Version)
	}
	return rawLen > MaxProvisionTokenBytes
}

func optionalDependencyFieldProblem(opt OptionalDependency) bool {
	if pacparse.ValidatePackageName(opt.Name) != nil {
		return true
	}
	if opt.Constraint != "" && constraintProblem(opt.Constraint) {
		return true
	}
	if len(opt.Description) > MaxOptionalDescriptionBytes {
		return true
	}
	if !utf8.ValidString(opt.Description) {
		return true
	}
	if strings.ContainsFunc(opt.Description, unicode.IsControl) {
		return true
	}
	rawLen := len(opt.Name) + len(opt.Constraint)
	if opt.Description != "" {
		rawLen += 2 + len(opt.Description)
	}
	return rawLen > MaxOptionalEntryBytes
}

func backupFileFieldProblem(backup BackupFile) bool {
	if backup.Path == "" || len(backup.Path) > MaxBackupPathBytes {
		return true
	}
	if !utf8.ValidString(backup.Path) || strings.ContainsFunc(backup.Path, unicode.IsControl) {
		return true
	}
	if !path.IsAbs(backup.Path) || path.Clean(backup.Path) != backup.Path {
		return true
	}
	switch backup.State {
	case "modified", "unmodified", "unreadable", "missing":
	default:
		return true
	}
	for _, state := range []string{"modified", "unmodified", "unreadable", "missing"} {
		if strings.Contains(backup.Path, " ["+state+"]") {
			return true
		}
	}
	return len(backup.Path)+len(" ["+backup.State+"]") > MaxBackupEntryBytes
}

func containsControlBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func containsControlOrInvalidUTF8(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	return strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	})
}
