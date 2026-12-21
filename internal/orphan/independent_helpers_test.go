package orphan

import (
	"encoding/json"
	"errors"
	"math/rand"
	"reflect"
	"testing"

	"pscku/internal/pacparse"
)

func independentPkg(name string, reason InstallReason) Package {
	return independentPkgVersioned(name, "1.0-1", reason)
}

func independentPkgVersioned(name, version string, reason InstallReason) Package {
	return Package{
		Name:         name,
		Version:      version,
		Arch:         "x86_64",
		Reason:       reason,
		Depends:      []Dependency{},
		OptionalDeps: []OptionalDependency{},
		Provides:     []Provision{},
		BackupFiles:  []BackupFile{},
	}
}

func independentDep(name, constraint string) Dependency {
	return Dependency{Name: name, Constraint: constraint}
}

func independentOpt(name, constraint, description string) OptionalDependency {
	return OptionalDependency{Name: name, Constraint: constraint, Description: description}
}

func independentProv(name, version string) Provision {
	return Provision{Name: name, Version: version}
}

func independentBackup(path, state string) BackupFile {
	return BackupFile{Path: path, State: state}
}

func independentRecord(name, version, arch string, reason InstallReason, deps, opts, provs, backups []string) pacparse.InfoRecord {
	return pacparse.InfoRecord{
		Name:          name,
		Version:       version,
		Architecture:  arch,
		InstallReason: reason,
		DependsOn:     append([]string(nil), deps...),
		OptionalDeps:  append([]string(nil), opts...),
		Provides:      append([]string(nil), provs...),
		BackupFiles:   append([]string(nil), backups...),
	}
}

func independentSnapshot(pkgs []Package, syncNames, hold []string) Snapshot {
	if pkgs == nil {
		pkgs = []Package{}
	}
	if syncNames == nil {
		syncNames = []string{}
	}
	if hold == nil {
		hold = []string{}
	}
	return Snapshot{
		Schema:            SchemaSnapshot,
		Packages:          pkgs,
		SyncNames:         append([]string{}, syncNames...),
		Repositories:      []string{"extra", "core"},
		HoldPkg:           append([]string{}, hold...),
		Architecture:      []string{"x86_64"},
		DBPath:            "/var/lib/pacman",
		ConfigFingerprint: "sha256:independent-config",
		RootFingerprint:   "sha256:independent-root",
	}
}

func independentSource() SnapshotSource {
	return SnapshotSource{
		Records:           []pacparse.InfoRecord{},
		SyncNames:         []string{},
		Repositories:      []string{"core", "extra"},
		HoldPkg:           []string{},
		Architecture:      []string{"x86_64"},
		DBPath:            "/var/lib/pacman",
		ConfigFingerprint: "sha256:independent-config",
		RootFingerprint:   "sha256:independent-root",
	}
}

func independentSelect(t *testing.T, snap Snapshot, policy Policy) Selection {
	t.Helper()
	sel, err := Select(snap, policy)
	if err != nil {
		t.Fatalf("Select failed unexpectedly: %v", err)
	}
	return sel
}

func independentRequireError(t *testing.T, err error, code, reason string) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %s/%s, got nil", code, reason)
	}
	var oe *Error
	if !errors.As(err, &oe) {
		t.Fatalf("error type = %T, want *orphan.Error: %v", err, err)
	}
	if oe.Code != code || oe.Reason != reason {
		t.Fatalf("error = %q/%q, want %q/%q", oe.Code, oe.Reason, code, reason)
	}
	return oe
}

func independentRequireStrings(t *testing.T, label string, got, want []string) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s is nil, want non-nil %#v", label, want)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s = %#v, want %#v", label, got, want)
	}
}

func independentRequireNonNilSortedUnique(t *testing.T, label string, got []string) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s is nil, want non-nil slice", label)
	}
	for i := 1; i < len(got); i++ {
		if got[i] < got[i-1] {
			t.Fatalf("%s = %#v is not bytewise sorted", label, got)
		}
		if got[i] == got[i-1] {
			t.Fatalf("%s = %#v contains duplicate %q", label, got, got[i])
		}
	}
}

func independentFindCandidate(t *testing.T, sel Selection, name string) Candidate {
	t.Helper()
	for _, candidate := range sel.Candidates {
		if candidate.Name == name {
			return candidate
		}
	}
	t.Fatalf("candidate %q not found in %#v", name, independentCandidateNames(sel.Candidates))
	return Candidate{}
}

func independentFindProtected(t *testing.T, sel Selection, name string) Protected {
	t.Helper()
	for _, protected := range sel.Protected {
		if protected.Name == name {
			return protected
		}
	}
	t.Fatalf("protected package %q not found", name)
	return Protected{}
}

func independentCandidateNames(candidates []Candidate) []string {
	names := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		names = append(names, candidate.Name)
	}
	return names
}

func independentProtectedNames(protected []Protected) []string {
	names := make([]string, 0, len(protected))
	for _, entry := range protected {
		names = append(names, entry.Name)
	}
	return names
}

func independentOutputJSON(t *testing.T, sel Selection) []byte {
	t.Helper()
	raw, err := json.Marshal(sel.Output())
	if err != nil {
		t.Fatalf("json.Marshal(Selection.Output()): %v", err)
	}
	return raw
}

func independentCloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func independentCloneDependencies(in []Dependency) []Dependency {
	if in == nil {
		return nil
	}
	out := make([]Dependency, len(in))
	copy(out, in)
	return out
}

func independentCloneOptionalDependencies(in []OptionalDependency) []OptionalDependency {
	if in == nil {
		return nil
	}
	out := make([]OptionalDependency, len(in))
	copy(out, in)
	return out
}

func independentCloneProvisions(in []Provision) []Provision {
	if in == nil {
		return nil
	}
	out := make([]Provision, len(in))
	copy(out, in)
	return out
}

func independentCloneBackupFiles(in []BackupFile) []BackupFile {
	if in == nil {
		return nil
	}
	out := make([]BackupFile, len(in))
	copy(out, in)
	return out
}

func independentClonePackage(pkg Package) Package {
	pkg.Depends = independentCloneDependencies(pkg.Depends)
	pkg.OptionalDeps = independentCloneOptionalDependencies(pkg.OptionalDeps)
	pkg.Provides = independentCloneProvisions(pkg.Provides)
	pkg.BackupFiles = independentCloneBackupFiles(pkg.BackupFiles)
	return pkg
}

func independentCloneSnapshot(snap Snapshot) Snapshot {
	out := snap
	if snap.Packages != nil {
		out.Packages = make([]Package, len(snap.Packages))
		for i, pkg := range snap.Packages {
			out.Packages[i] = independentClonePackage(pkg)
		}
	}
	out.SyncNames = independentCloneStrings(snap.SyncNames)
	out.Repositories = independentCloneStrings(snap.Repositories)
	out.HoldPkg = independentCloneStrings(snap.HoldPkg)
	out.Architecture = independentCloneStrings(snap.Architecture)
	return out
}

func independentClonePolicy(policy Policy) Policy {
	return Policy{
		IncludeForeign:  policy.IncludeForeign,
		IncludeOptional: policy.IncludeOptional,
		Keep:            independentCloneStrings(policy.Keep),
	}
}

func independentCloneSource(src SnapshotSource) SnapshotSource {
	out := src
	if src.Records != nil {
		out.Records = make([]pacparse.InfoRecord, len(src.Records))
		for i, rec := range src.Records {
			out.Records[i] = rec
			out.Records[i].DependsOn = independentCloneStrings(rec.DependsOn)
			out.Records[i].OptionalDeps = independentCloneStrings(rec.OptionalDeps)
			out.Records[i].Provides = independentCloneStrings(rec.Provides)
			out.Records[i].BackupFiles = independentCloneStrings(rec.BackupFiles)
		}
	}
	out.SyncNames = independentCloneStrings(src.SyncNames)
	out.Repositories = independentCloneStrings(src.Repositories)
	out.HoldPkg = independentCloneStrings(src.HoldPkg)
	out.Architecture = independentCloneStrings(src.Architecture)
	return out
}

func independentShuffleSlice[T any](rng *rand.Rand, in []T) []T {
	if in == nil {
		return nil
	}
	out := make([]T, len(in))
	copy(out, in)
	rng.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}
