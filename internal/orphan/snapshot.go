package orphan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
)

// SnapshotDigest hashes the canonical orphan snapshot+policy document described
// in Section 7.1 (installed semantic fields excluding backup state, sync name
// set, repository order, HoldPkg patterns, DBPath/architecture/config/root
// fingerprints, policy opt-ins/keep, and the orphan-mode domain).
func SnapshotDigest(s Snapshot, p Policy) (string, error) {
	if e := validateSnapshotForDigest(s); e != nil {
		return "", e
	}
	policy, err := NormalizePolicy(p)
	if err != nil {
		return "", err
	}

	orderedPackages := append([]Package(nil), s.Packages...)
	sort.Slice(orderedPackages, func(i, j int) bool {
		return orderedPackages[i].Name < orderedPackages[j].Name
	})
	packages := make([]canonicalSnapshotPackage, 0, len(orderedPackages))
	for _, pkg := range orderedPackages {
		packages = append(packages, canonicalizeSnapshotPackage(pkg))
	}

	syncNames, e := normalizeSyncNames(s.SyncNames)
	if e != nil {
		return "", e
	}
	holdPkg, e := normalizeHoldPkg(s.HoldPkg)
	if e != nil {
		return "", e
	}
	repos, e := normalizeRepositories(s.Repositories)
	if e != nil {
		return "", e
	}
	arch, e := normalizeArchitecture(s.Architecture)
	if e != nil {
		return "", e
	}

	doc := canonicalSnapshotDocument{
		Domain:            DomainDigest,
		Schema:            SchemaSnapshot,
		Packages:          packages,
		SyncNames:         syncNames,
		Repositories:      repos,
		HoldPkg:           holdPkg,
		Architecture:      arch,
		DBPath:            s.DBPath,
		ConfigFingerprint: s.ConfigFingerprint,
		RootFingerprint:   s.RootFingerprint,
		Policy: canonicalPolicyDocument{
			IncludeForeign:  policy.IncludeForeign,
			IncludeOptional: policy.IncludeOptional,
			Keep:            policy.Keep,
		},
	}
	return hashCanonicalJSON(doc)
}

// PolicyFingerprint hashes the normalized orphan policy.
func PolicyFingerprint(p Policy) (string, error) {
	policy, err := NormalizePolicy(p)
	if err != nil {
		return "", err
	}
	doc := canonicalPolicyFingerprintDocument{
		Domain:          DomainDigest,
		Schema:          SchemaPolicy,
		IncludeForeign:  policy.IncludeForeign,
		IncludeOptional: policy.IncludeOptional,
		Keep:            policy.Keep,
	}
	return hashCanonicalJSON(doc)
}

type canonicalPolicyDocument struct {
	IncludeForeign  bool     `json:"include_foreign"`
	IncludeOptional bool     `json:"include_optional"`
	Keep            []string `json:"keep"`
}

type canonicalPolicyFingerprintDocument struct {
	Domain          string   `json:"domain"`
	Schema          string   `json:"schema"`
	IncludeForeign  bool     `json:"include_foreign"`
	IncludeOptional bool     `json:"include_optional"`
	Keep            []string `json:"keep"`
}

type canonicalSnapshotPackage struct {
	Name         string               `json:"name"`
	Version      string               `json:"version"`
	Arch         string               `json:"arch"`
	Reason       InstallReason        `json:"reason"`
	Depends      []Dependency         `json:"depends"`
	OptionalDeps []OptionalDependency `json:"optional_deps"`
	Provides     []Provision          `json:"provides"`
}

type canonicalSnapshotDocument struct {
	Domain            string                     `json:"domain"`
	Schema            string                     `json:"schema"`
	Packages          []canonicalSnapshotPackage `json:"packages"`
	SyncNames         []string                   `json:"sync_names"`
	Repositories      []string                   `json:"repositories"`
	HoldPkg           []string                   `json:"hold_pkg"`
	Architecture      []string                   `json:"architecture"`
	DBPath            string                     `json:"db_path"`
	ConfigFingerprint string                     `json:"config_fingerprint"`
	RootFingerprint   string                     `json:"root_fingerprint"`
	Policy            canonicalPolicyDocument    `json:"policy"`
}

func canonicalizeSnapshotPackage(pkg Package) canonicalSnapshotPackage {
	depends := append([]Dependency(nil), pkg.Depends...)
	sort.Slice(depends, func(i, j int) bool {
		if depends[i].Name != depends[j].Name {
			return depends[i].Name < depends[j].Name
		}
		return depends[i].Constraint < depends[j].Constraint
	})
	optional := append([]OptionalDependency(nil), pkg.OptionalDeps...)
	sort.Slice(optional, func(i, j int) bool {
		if optional[i].Name != optional[j].Name {
			return optional[i].Name < optional[j].Name
		}
		if optional[i].Constraint != optional[j].Constraint {
			return optional[i].Constraint < optional[j].Constraint
		}
		return optional[i].Description < optional[j].Description
	})
	provides := append([]Provision(nil), pkg.Provides...)
	sort.Slice(provides, func(i, j int) bool {
		if provides[i].Name != provides[j].Name {
			return provides[i].Name < provides[j].Name
		}
		return provides[i].Version < provides[j].Version
	})
	if depends == nil {
		depends = []Dependency{}
	}
	if optional == nil {
		optional = []OptionalDependency{}
	}
	if provides == nil {
		provides = []Provision{}
	}
	return canonicalSnapshotPackage{
		Name:         pkg.Name,
		Version:      pkg.Version,
		Arch:         pkg.Arch,
		Reason:       pkg.Reason,
		Depends:      depends,
		OptionalDeps: optional,
		Provides:     provides,
	}
}

func validateSnapshotForDigest(s Snapshot) *Error {
	if s.Schema != SchemaSnapshot {
		return metadataError("schema", "")
	}
	if len(s.Packages) > MaxInstalledPackages {
		return graphLimitError()
	}
	pkgs := append([]Package(nil), s.Packages...)
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].Name < pkgs[j].Name })
	for i := 1; i < len(pkgs); i++ {
		if pkgs[i].Name == pkgs[i-1].Name {
			return metadataError("Name", pkgs[i].Name)
		}
	}
	relationTotal := 0
	for _, pkg := range pkgs {
		if e := validatePackageFields(pkg); e != nil {
			return e
		}
		relationTotal += len(pkg.Depends) + len(pkg.OptionalDeps) + len(pkg.Provides)
	}
	if relationTotal > MaxRelationEntriesTotal {
		return graphLimitError()
	}
	if _, e := normalizeSyncNames(s.SyncNames); e != nil {
		return e
	}
	if _, e := normalizeHoldPkg(s.HoldPkg); e != nil {
		return e
	}
	if _, e := normalizeRepositories(s.Repositories); e != nil {
		return e
	}
	if _, e := normalizeArchitecture(s.Architecture); e != nil {
		return e
	}
	if e := validateDBPathField(s.DBPath); e != nil {
		return e
	}
	if e := validateFingerprintField(s.ConfigFingerprint, "config_fingerprint"); e != nil {
		return e
	}
	if e := validateFingerprintField(s.RootFingerprint, "root_fingerprint"); e != nil {
		return e
	}
	return nil
}

func hashCanonicalJSON(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
