package orphan

import (
	"sort"

	"pscku/internal/pacparse"
)

// Canonical schemas and the digest domain separation identifier.
const (
	SchemaSnapshot = "pscku.orphan.snapshot.v1"
	SchemaPolicy   = "pscku.orphan.policy.v1"
	DomainDigest   = "pscku.orphan.digest.v1"

	MaxDependencyTokenBytes      = 512
	MaxProvisionTokenBytes       = 511
	MaxOptionalEntryBytes        = 6144
	MaxOptionalDescriptionBytes  = 4096
	MaxBackupPathBytes           = 4096
	MaxBackupEntryBytes          = 4112
	MaxRelationEntriesPerPackage = 4096
	MaxBackupFilesPerPackage     = 4096

	// Fixed graph/output/hold/keep caps (normative; see architecture 6.2).
	MaxInstalledPackages     = 16384
	MaxDependencyEdges       = 262144
	MaxProvenanceEntries     = 262144
	MaxRelationEntriesTotal  = 131072
	MaxSelectionOutputBytes  = 16 * 1024 * 1024
	MaxKeepOccurrences       = 1024
	MaxKeepEntries           = 256
	MaxKeepRawBytes          = 65536
	MaxSelectionTargets      = 256
	MaxSelectionTargetBytes  = 65536
	MaxHoldPatterns          = 64
	MaxHoldPatternBytes      = 256
	MaxHoldTotalPatternBytes = 4096
	MaxHoldMatchWork         = 67108864
	MaxDependencyMatchWork   = 67108864
)

type InstallReason = pacparse.InstallReason

const (
	ReasonExplicit   = pacparse.InstallReasonExplicit
	ReasonDependency = pacparse.InstallReasonDependency
	ReasonUnknown    = pacparse.InstallReasonUnknown
)

type Dependency = pacparse.Dependency
type Provision = pacparse.Provision
type OptionalDependency = pacparse.OptionalDependency
type BackupFile = pacparse.BackupFile

type Package struct {
	Name         string               `json:"name"`
	Version      string               `json:"version"`
	Arch         string               `json:"arch"`
	Reason       InstallReason        `json:"reason"`
	Depends      []Dependency         `json:"depends"`
	OptionalDeps []OptionalDependency `json:"optional_deps"`
	Provides     []Provision          `json:"provides"`
	BackupFiles  []BackupFile         `json:"backup_files"`
}

type Snapshot struct {
	Schema            string    `json:"schema"`
	Packages          []Package `json:"packages"`     // sorted by Name, unique
	SyncNames         []string  `json:"sync_names"`   // sorted unique literal names
	Repositories      []string  `json:"repositories"` // configured order
	HoldPkg           []string  `json:"hold_pkg"`     // sorted unique patterns
	Architecture      []string  `json:"architecture"` // resolved architecture list
	DBPath            string    `json:"db_path"`      // canonical absolute clean
	ConfigFingerprint string    `json:"config_fingerprint"`
	RootFingerprint   string    `json:"root_fingerprint"`
}

type Policy struct {
	IncludeForeign  bool     `json:"include_foreign"`
	IncludeOptional bool     `json:"include_optional"`
	Keep            []string `json:"keep"` // sorted unique validated names, non-nil
}

type Category string

const (
	CategoryCycle   Category = "cycle"
	CategorySeed    Category = "seed"
	CategoryCascade Category = "cascade"
)

// Candidate is the exact public `orphans.candidates[]` DTO.
type Candidate struct {
	Name           string   `json:"name"`
	Version        string   `json:"version"`
	Classification Category `json:"classification"`
	Reason         string   `json:"reason"` // always "dependency"
	Foreign        bool     `json:"foreign"`
	Optional       bool     `json:"optional"`
	OptionalOf     []string `json:"optional_of"`
	RequiredBy     []string `json:"required_by"`
}

// Protected is the exact public `orphans.protected[]` DTO.
type Protected struct {
	Name       string   `json:"name"`
	Version    string   `json:"version"`
	Reasons    []string `json:"reasons"` // sorted unique subset of explicit|foreign|hold|keep|optional|required_by
	RequiredBy []string `json:"required_by"`
	OptionalOf []string `json:"optional_of"`
}

// Output is the exact public `data.orphans` DTO (orphan mode only).
type Output struct {
	IncludeForeign  bool        `json:"include_foreign"`
	IncludeOptional bool        `json:"include_optional"`
	Keep            []string    `json:"keep"`
	NoOp            bool        `json:"no_op"`
	Candidates      []Candidate `json:"candidates"`
	Protected       []Protected `json:"protected"`
}

// ProtectedProvenance holds internal provenance not serialized in Output.
type ProtectedProvenance struct {
	Package        string   `json:"package"`
	HoldPatterns   []string `json:"hold_patterns"`
	OptionalOwners []string `json:"optional_owners"`
}

// Warning is an internal selection warning; `planner.orphan.*` codes are never
// user-facing warnings.
type Warning struct {
	Code    string         `json:"code"`
	Subject string         `json:"subject,omitempty"`
	Reason  string         `json:"reason,omitempty"`
	Details map[string]any `json:"details,omitempty"`
}

// Selection is the complete pure selection result. Output() returns the exact
// public orphans object DTO.
type Selection struct {
	IncludeForeign    bool
	IncludeOptional   bool
	Keep              []string
	NoOp              bool
	Candidates        []Candidate
	Protected         []Protected
	Provenance        []ProtectedProvenance
	HoldExclusions    []string  // sorted installed dependency-reason packages protected by HoldPkg
	Warnings          []Warning // internal only; never emitted to user output/logs
	SnapshotDigest    string    // "sha256:<64 lowercase hex>"
	PolicyFingerprint string    // "sha256:<64 lowercase hex>"
}

// Output returns a copy of the public orphans DTO with all arrays non-nil.
func (s Selection) Output() Output {
	out := Output{
		IncludeForeign:  s.IncludeForeign,
		IncludeOptional: s.IncludeOptional,
		Keep:            nonNilStrings(s.Keep),
		NoOp:            s.NoOp,
		Candidates:      make([]Candidate, 0, len(s.Candidates)),
		Protected:       make([]Protected, 0, len(s.Protected)),
	}
	for _, c := range s.Candidates {
		out.Candidates = append(out.Candidates, Candidate{
			Name:           c.Name,
			Version:        c.Version,
			Classification: c.Classification,
			Reason:         c.Reason,
			Foreign:        c.Foreign,
			Optional:       c.Optional,
			OptionalOf:     nonNilStrings(c.OptionalOf),
			RequiredBy:     nonNilStrings(c.RequiredBy),
		})
	}
	for _, p := range s.Protected {
		out.Protected = append(out.Protected, Protected{
			Name:       p.Name,
			Version:    p.Version,
			Reasons:    nonNilStrings(p.Reasons),
			RequiredBy: nonNilStrings(p.RequiredBy),
			OptionalOf: nonNilStrings(p.OptionalOf),
		})
	}
	return out
}

// TargetNames returns sorted candidate names.
func (s Selection) TargetNames() []string {
	names := make([]string, 0, len(s.Candidates))
	for _, c := range s.Candidates {
		names = append(names, c.Name)
	}
	sort.Strings(names)
	return names
}

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	return append([]string(nil), in...)
}
