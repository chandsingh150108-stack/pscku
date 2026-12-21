package orphan

import (
	"reflect"
	"testing"

	"pscku/internal/pacparse"
)

type fixturePkg struct {
	Name         string
	Version      string
	Arch         string
	Reason       InstallReason
	Depends      []string
	OptionalDeps []string
	Provides     []string
	BackupFiles  []string
}

type fixtureSpec struct {
	ID        string
	Packages  []fixturePkg
	SyncNames []string
	SyncSet   bool
	HoldPkg   []string
	Keep      []string
	Corrupt   bool
}

type fixtureExpectation struct {
	Candidates     []Candidate
	Protected      []Protected
	HoldExclusions []string
	Provenance     []ProtectedProvenance
	WarningCodes   []string
}

type fixtureCase struct {
	Name            string
	Spec            fixtureSpec
	IncludeForeign  bool
	IncludeOptional bool
	Mutate          func(*Snapshot)
	Expected        fixtureExpectation
	WantErrCode     string
	WantErrReason   string
	WantErrSubject  string
}

func fxCand(name string, class Category, foreign, optional bool, optionalOf, requiredBy []string) Candidate {
	if optionalOf == nil {
		optionalOf = []string{}
	}
	if requiredBy == nil {
		requiredBy = []string{}
	}
	return Candidate{
		Name:           name,
		Version:        "1.0-1",
		Classification: class,
		Reason:         "dependency",
		Foreign:        foreign,
		Optional:       optional,
		OptionalOf:     optionalOf,
		RequiredBy:     requiredBy,
	}
}

func fxProt(name string, reasons, requiredBy, optionalOf []string) Protected {
	if reasons == nil {
		reasons = []string{}
	}
	if requiredBy == nil {
		requiredBy = []string{}
	}
	if optionalOf == nil {
		optionalOf = []string{}
	}
	return Protected{
		Name:       name,
		Version:    "1.0-1",
		Reasons:    reasons,
		RequiredBy: requiredBy,
		OptionalOf: optionalOf,
	}
}

func buildFixtureSnapshot(t *testing.T, spec fixtureSpec) Snapshot {
	t.Helper()
	records := make([]pacparse.InfoRecord, 0, len(spec.Packages))
	for _, p := range spec.Packages {
		arch := p.Arch
		if arch == "" {
			arch = "x86_64"
		}
		version := p.Version
		if version == "" {
			version = "1.0-1"
		}
		records = append(records, pacparse.InfoRecord{
			Name:          p.Name,
			Version:       version,
			Architecture:  arch,
			InstallReason: p.Reason,
			DependsOn:     append([]string(nil), p.Depends...),
			OptionalDeps:  append([]string(nil), p.OptionalDeps...),
			Provides:      append([]string(nil), p.Provides...),
			BackupFiles:   append([]string(nil), p.BackupFiles...),
		})
	}
	syncNames := spec.SyncNames
	if !spec.SyncSet {
		syncNames = make([]string, 0, len(spec.Packages))
		for _, p := range spec.Packages {
			syncNames = append(syncNames, p.Name)
		}
	}
	snap, err := SnapshotFromRecords(SnapshotSource{
		Records:           records,
		SyncNames:         append([]string(nil), syncNames...),
		Repositories:      []string{"core"},
		HoldPkg:           append([]string(nil), spec.HoldPkg...),
		Architecture:      []string{"x86_64"},
		DBPath:            "/var/lib/pacman",
		ConfigFingerprint: "sha256:cfg",
		RootFingerprint:   "sha256:root",
	})
	if err != nil {
		t.Fatalf("build fixture %s: %v", spec.ID, err)
	}
	return snap
}

func fxCloneSnapshot(s Snapshot) Snapshot {
	out := s
	out.Packages = make([]Package, len(s.Packages))
	for i, p := range s.Packages {
		q := p
		if p.Depends != nil {
			q.Depends = append([]Dependency{}, p.Depends...)
		}
		if p.OptionalDeps != nil {
			q.OptionalDeps = append([]OptionalDependency{}, p.OptionalDeps...)
		}
		if p.Provides != nil {
			q.Provides = append([]Provision{}, p.Provides...)
		}
		if p.BackupFiles != nil {
			q.BackupFiles = append([]BackupFile{}, p.BackupFiles...)
		}
		out.Packages[i] = q
	}
	if s.SyncNames != nil {
		out.SyncNames = append([]string{}, s.SyncNames...)
	}
	if s.Repositories != nil {
		out.Repositories = append([]string{}, s.Repositories...)
	}
	if s.HoldPkg != nil {
		out.HoldPkg = append([]string{}, s.HoldPkg...)
	}
	if s.Architecture != nil {
		out.Architecture = append([]string{}, s.Architecture...)
	}
	return out
}

func fxFindPkg(s *Snapshot, name string) *Package {
	for i := range s.Packages {
		if s.Packages[i].Name == name {
			return &s.Packages[i]
		}
	}
	return nil
}

func fxMutatePkg(name string, fn func(*Package)) func(*Snapshot) {
	return func(s *Snapshot) {
		p := fxFindPkg(s, name)
		if p != nil {
			fn(p)
		}
	}
}

func orphanFixtureCases() map[string][]fixtureCase {
	base := func(id string, pkgs ...fixturePkg) fixtureSpec {
		return fixtureSpec{ID: id, Packages: pkgs}
	}
	r01 := base("R-01",
		fixturePkg{Name: "app", Reason: ReasonExplicit},
		fixturePkg{Name: "lib", Reason: ReasonDependency},
	)
	r02 := base("R-02",
		fixturePkg{Name: "app", Reason: ReasonExplicit, Depends: []string{"lib"}},
		fixturePkg{Name: "lib", Reason: ReasonDependency},
	)
	r03Unknown := base("R-03",
		fixturePkg{Name: "orphan", Reason: ReasonDependency},
		fixturePkg{Name: "weird", Reason: ReasonUnknown},
	)
	r03Unknown.Corrupt = true
	r03Self := base("R-03", fixturePkg{Name: "self", Reason: ReasonDependency, Depends: []string{"self"}})
	r03Self.Corrupt = true
	r03SelfProv := base("R-03", fixturePkg{
		Name: "selfp", Reason: ReasonDependency,
		Depends: []string{"virt"}, Provides: []string{"virt=1"},
	})
	r03SelfProv.Corrupt = true
	r04 := base("R-04",
		fixturePkg{Name: "app", Reason: ReasonExplicit, Depends: []string{"virt>=2"}},
		fixturePkg{Name: "p1", Reason: ReasonDependency, Provides: []string{"virt=2.1"}},
		fixturePkg{Name: "p2", Reason: ReasonDependency, Provides: []string{"virt=1.0"}},
	)
	r04Unversioned := base("R-04",
		fixturePkg{Name: "app", Reason: ReasonExplicit, Depends: []string{"virt>=2"}},
		fixturePkg{Name: "p2", Reason: ReasonDependency, Provides: []string{"virt"}},
	)
	r05 := base("R-05",
		fixturePkg{Name: "app", Reason: ReasonExplicit, Depends: []string{"virt"}},
		fixturePkg{Name: "p1", Reason: ReasonDependency, Provides: []string{"virt"}},
		fixturePkg{Name: "p2", Reason: ReasonDependency, Provides: []string{"virt"}},
	)
	r06 := base("R-06",
		fixturePkg{Name: "app", Reason: ReasonExplicit, OptionalDeps: []string{"tool: opt"}},
		fixturePkg{Name: "lib", Reason: ReasonDependency},
		fixturePkg{Name: "tool", Reason: ReasonDependency},
	)
	r07 := base("R-07",
		fixturePkg{Name: "O", Reason: ReasonDependency, Depends: []string{"lib"}},
		fixturePkg{Name: "app", Reason: ReasonExplicit, Depends: []string{"lib"}},
		fixturePkg{Name: "extra", Reason: ReasonDependency},
		fixturePkg{Name: "lib", Reason: ReasonDependency},
	)
	r08 := base("R-08",
		fixturePkg{Name: "A", Reason: ReasonDependency, Depends: []string{"B"}},
		fixturePkg{Name: "B", Reason: ReasonDependency, Depends: []string{"A"}},
	)
	r09 := base("R-09",
		fixturePkg{Name: "A", Reason: ReasonDependency, Depends: []string{"B"}},
		fixturePkg{Name: "B", Reason: ReasonDependency, Depends: []string{"A"}},
		fixturePkg{Name: "app", Reason: ReasonExplicit, Depends: []string{"A"}},
	)
	r10 := base("R-10",
		fixturePkg{Name: "app", Reason: ReasonExplicit},
		fixturePkg{Name: "foobar", Reason: ReasonDependency},
	)
	r10.HoldPkg = []string{"foo*"}
	r11 := base("R-11",
		fixturePkg{Name: "orphan", Reason: ReasonDependency},
		fixturePkg{Name: "reqpkg", Reason: ReasonDependency, Depends: []string{"sub"}},
		fixturePkg{Name: "sub", Reason: ReasonDependency},
	)
	r11.Keep = []string{"reqpkg"}
	r12 := base("R-12",
		fixturePkg{Name: "app", Reason: ReasonExplicit, Depends: []string{"foreign-needed"}},
		fixturePkg{Name: "foreign-dep", Reason: ReasonDependency},
		fixturePkg{Name: "foreign-needed", Reason: ReasonDependency},
		fixturePkg{Name: "native-orphan", Reason: ReasonDependency},
	)
	r12.SyncSet = true
	r12.SyncNames = []string{"app", "native-orphan"}
	r13 := base("R-13",
		fixturePkg{Name: "app", Reason: ReasonExplicit},
		fixturePkg{Name: "dropped", Reason: ReasonDependency},
		fixturePkg{Name: "same-name", Reason: ReasonDependency, Version: "2-1"},
	)
	r13.SyncSet = true
	r13.SyncNames = []string{"app", "same-name"}
	r14 := base("R-14",
		fixturePkg{Name: "app", Reason: ReasonExplicit, Depends: []string{"old"}},
		fixturePkg{Name: "app2", Reason: ReasonExplicit, Depends: []string{"libfoo.so=1-64"}},
		fixturePkg{Name: "libfoo", Reason: ReasonDependency, Provides: []string{"libfoo.so=1-64"}},
		fixturePkg{Name: "old", Reason: ReasonDependency},
	)
	r15 := base("R-15",
		fixturePkg{Name: "app", Reason: ReasonExplicit, Depends: []string{"dep", "explicit-dep"}},
		fixturePkg{Name: "dep", Reason: ReasonDependency},
		fixturePkg{Name: "explicit-dep", Reason: ReasonExplicit},
	)
	r16 := base("R-16",
		fixturePkg{Name: "app", Reason: ReasonExplicit, Depends: []string{"dep"}},
		fixturePkg{Name: "dep", Reason: ReasonDependency},
		fixturePkg{Name: "keeper", Reason: ReasonExplicit, OptionalDeps: []string{"dep: feature"}},
	)
	r17 := base("R-17",
		fixturePkg{Name: "app", Reason: ReasonExplicit, Depends: []string{"dep"}},
		fixturePkg{Name: "dep", Reason: ReasonDependency, BackupFiles: []string{"/etc/x.conf [modified]"}},
	)
	r18 := base("R-18",
		fixturePkg{Name: "app", Reason: ReasonExplicit, Depends: []string{"dep"}},
		fixturePkg{Name: "dep", Reason: ReasonDependency},
	)
	r19 := base("R-19",
		fixturePkg{Name: "app", Reason: ReasonExplicit, Depends: []string{"lib"}},
		fixturePkg{Name: "lib", Reason: ReasonDependency},
	)
	r20 := base("R-20",
		fixturePkg{Name: "app", Reason: ReasonExplicit},
		fixturePkg{Name: "buildonly", Reason: ReasonDependency},
		fixturePkg{Name: "selfprov", Reason: ReasonDependency, Provides: []string{"selfprov"}},
	)
	r21 := base("R-21",
		fixturePkg{Name: "app", Reason: ReasonExplicit, Depends: []string{"lib"}},
		fixturePkg{Name: "lib", Reason: ReasonDependency},
	)
	r21.Corrupt = true

	return map[string][]fixtureCase{
		"R-01": {{
			Name: "default", Spec: r01,
			Expected: fixtureExpectation{
				Candidates:     []Candidate{fxCand("lib", CategorySeed, false, false, nil, nil)},
				Protected:      []Protected{fxProt("app", []string{"explicit"}, nil, nil)},
				HoldExclusions: []string{},
			},
		}},
		"R-02": {{
			Name: "default", Spec: r02,
			Expected: fixtureExpectation{
				Candidates: []Candidate{},
				Protected: []Protected{
					fxProt("app", []string{"explicit"}, nil, nil),
					fxProt("lib", []string{"required_by"}, []string{"app"}, nil),
				},
				HoldExclusions: []string{},
			},
		}},
		"R-03": {
			{
				Name: "unknown_reason", Spec: r03Unknown,
				WantErrCode: "policy.refused", WantErrReason: reasonInstalledReasonUnknown, WantErrSubject: "weird",
			},
			{
				Name: "self_dependency_literal", Spec: r03Self,
				WantErrCode: "policy.refused", WantErrReason: reasonInstalledMetadataInvalid, WantErrSubject: "self",
			},
			{
				Name: "self_dependency_provides", Spec: r03SelfProv,
				WantErrCode: "policy.refused", WantErrReason: reasonInstalledMetadataInvalid, WantErrSubject: "selfp",
			},
		},
		"R-04": {
			{
				Name: "versioned_provides", Spec: r04,
				Expected: fixtureExpectation{
					Candidates: []Candidate{fxCand("p2", CategorySeed, false, false, nil, nil)},
					Protected: []Protected{
						fxProt("app", []string{"explicit"}, nil, nil),
						fxProt("p1", []string{"required_by"}, []string{"app"}, nil),
					},
					HoldExclusions: []string{},
				},
			},
			{
				Name: "unversioned_provide_rejected", Spec: r04Unversioned,
				Expected: fixtureExpectation{
					Candidates:     []Candidate{fxCand("p2", CategorySeed, false, false, nil, nil)},
					Protected:      []Protected{fxProt("app", []string{"explicit"}, nil, nil)},
					HoldExclusions: []string{},
				},
			},
		},
		"R-05": {{
			Name: "all_satisfiers", Spec: r05,
			Expected: fixtureExpectation{
				Candidates: []Candidate{},
				Protected: []Protected{
					fxProt("app", []string{"explicit"}, nil, nil),
					fxProt("p1", []string{"required_by"}, []string{"app"}, nil),
					fxProt("p2", []string{"required_by"}, []string{"app"}, nil),
				},
				HoldExclusions: []string{},
			},
		}},
		"R-06": {
			{
				Name: "default_optional_protected", Spec: r06,
				Expected: fixtureExpectation{
					Candidates: []Candidate{fxCand("lib", CategorySeed, false, false, nil, nil)},
					Protected: []Protected{
						fxProt("app", []string{"explicit"}, nil, nil),
						fxProt("tool", []string{"optional"}, nil, []string{"app"}),
					},
					HoldExclusions: []string{},
					Provenance: []ProtectedProvenance{{
						Package:        "tool",
						HoldPatterns:   []string{},
						OptionalOwners: []string{"app"},
					}},
				},
			},
			{
				Name: "include_optional", Spec: r06, IncludeOptional: true,
				Expected: fixtureExpectation{
					Candidates: []Candidate{
						fxCand("lib", CategorySeed, false, false, nil, nil),
						fxCand("tool", CategorySeed, false, true, []string{"app"}, nil),
					},
					Protected:      []Protected{fxProt("app", []string{"explicit"}, nil, nil)},
					HoldExclusions: []string{},
					WarningCodes:   []string{"planner.orphan.optional_protection_disabled"},
				},
			},
		},
		"R-07": {{
			Name: "with_explicit_app", Spec: r07,
			Expected: fixtureExpectation{
				Candidates: []Candidate{
					fxCand("O", CategorySeed, false, false, nil, nil),
					fxCand("extra", CategorySeed, false, false, nil, nil),
				},
				Protected: []Protected{
					fxProt("app", []string{"explicit"}, nil, nil),
					fxProt("lib", []string{"required_by"}, []string{"app"}, nil),
				},
				HoldExclusions: []string{},
			},
		}},
		"R-08": {{
			Name: "cycle", Spec: r08,
			Expected: fixtureExpectation{
				Candidates: []Candidate{
					fxCand("A", CategoryCycle, false, false, nil, []string{"B"}),
					fxCand("B", CategoryCycle, false, false, nil, []string{"A"}),
				},
				Protected:      []Protected{},
				HoldExclusions: []string{},
				WarningCodes:   []string{"planner.orphan.cycle"},
			},
		}},
		"R-09": {{
			Name: "reachable_cycle", Spec: r09,
			Expected: fixtureExpectation{
				Candidates: []Candidate{},
				Protected: []Protected{
					fxProt("A", []string{"required_by"}, []string{"B", "app"}, nil),
					fxProt("B", []string{"required_by"}, []string{"A"}, nil),
					fxProt("app", []string{"explicit"}, nil, nil),
				},
				HoldExclusions: []string{},
			},
		}},
		"R-10": {{
			Name: "hold_protected", Spec: r10,
			Expected: fixtureExpectation{
				Candidates: []Candidate{},
				Protected: []Protected{
					fxProt("app", []string{"explicit"}, nil, nil),
					fxProt("foobar", []string{"hold"}, nil, nil),
				},
				HoldExclusions: []string{"foobar"},
				Provenance: []ProtectedProvenance{{
					Package:        "foobar",
					HoldPatterns:   []string{"foo*"},
					OptionalOwners: []string{},
				}},
			},
		}},
		"R-11": {{
			Name: "keep_closure", Spec: r11,
			Expected: fixtureExpectation{
				Candidates: []Candidate{fxCand("orphan", CategorySeed, false, false, nil, nil)},
				Protected: []Protected{
					fxProt("reqpkg", []string{"keep"}, nil, nil),
					fxProt("sub", []string{"required_by"}, []string{"reqpkg"}, nil),
				},
				HoldExclusions: []string{},
			},
		}},
		"R-12": {
			{
				Name: "default_foreign_protected", Spec: r12,
				Expected: fixtureExpectation{
					Candidates: []Candidate{fxCand("native-orphan", CategorySeed, false, false, nil, nil)},
					Protected: []Protected{
						fxProt("app", []string{"explicit"}, nil, nil),
						fxProt("foreign-dep", []string{"foreign"}, nil, nil),
						fxProt("foreign-needed", []string{"foreign", "required_by"}, []string{"app"}, nil),
					},
					HoldExclusions: []string{},
				},
			},
			{
				Name: "include_foreign", Spec: r12, IncludeForeign: true,
				Expected: fixtureExpectation{
					Candidates: []Candidate{
						fxCand("foreign-dep", CategorySeed, true, false, nil, nil),
						fxCand("native-orphan", CategorySeed, false, false, nil, nil),
					},
					Protected: []Protected{
						fxProt("app", []string{"explicit"}, nil, nil),
						fxProt("foreign-needed", []string{"required_by"}, []string{"app"}, nil),
					},
					HoldExclusions: []string{},
				},
			},
		},
		"R-13": {{
			Name: "literal_locality", Spec: r13,
			Expected: fixtureExpectation{
				Candidates: []Candidate{{
					Name: "same-name", Version: "2-1", Classification: CategorySeed,
					Reason: "dependency", OptionalOf: []string{}, RequiredBy: []string{},
				}},
				Protected: []Protected{
					fxProt("app", []string{"explicit"}, nil, nil),
					fxProt("dropped", []string{"foreign"}, nil, nil),
				},
				HoldExclusions: []string{},
			},
		}},
		"R-14": {{
			Name: "orphan_sweep_provides", Spec: r14,
			Expected: fixtureExpectation{
				Candidates: []Candidate{},
				Protected: []Protected{
					fxProt("app", []string{"explicit"}, nil, nil),
					fxProt("app2", []string{"explicit"}, nil, nil),
					fxProt("libfoo", []string{"required_by"}, []string{"app2"}, nil),
					fxProt("old", []string{"required_by"}, []string{"app"}, nil),
				},
				HoldExclusions: []string{},
			},
		}},
		"R-15": {{
			Name: "orphan_sweep_explicit", Spec: r15,
			Expected: fixtureExpectation{
				Candidates: []Candidate{},
				Protected: []Protected{
					fxProt("app", []string{"explicit"}, nil, nil),
					fxProt("dep", []string{"required_by"}, []string{"app"}, nil),
					fxProt("explicit-dep", []string{"explicit", "required_by"}, []string{"app"}, nil),
				},
				HoldExclusions: []string{},
			},
		}},
		"R-16": {
			{
				Name: "default_optional_and_required", Spec: r16,
				Expected: fixtureExpectation{
					Candidates: []Candidate{},
					Protected: []Protected{
						fxProt("app", []string{"explicit"}, nil, nil),
						fxProt("dep", []string{"optional", "required_by"}, []string{"app"}, []string{"keeper"}),
						fxProt("keeper", []string{"explicit"}, nil, nil),
					},
					HoldExclusions: []string{},
				},
			},
			{
				Name: "include_optional_still_required", Spec: r16, IncludeOptional: true,
				Expected: fixtureExpectation{
					Candidates: []Candidate{},
					Protected: []Protected{
						fxProt("app", []string{"explicit"}, nil, nil),
						fxProt("dep", []string{"required_by"}, []string{"app"}, []string{"keeper"}),
						fxProt("keeper", []string{"explicit"}, nil, nil),
					},
					HoldExclusions: []string{},
					WarningCodes:   []string{"planner.orphan.optional_protection_disabled"},
				},
			},
		},
		"R-17": {{
			Name: "orphan_sweep_backup_inert", Spec: r17,
			Expected: fixtureExpectation{
				Candidates: []Candidate{},
				Protected: []Protected{
					fxProt("app", []string{"explicit"}, nil, nil),
					fxProt("dep", []string{"required_by"}, []string{"app"}, nil),
				},
				HoldExclusions: []string{},
			},
		}},
		"R-18": {{
			Name: "orphan_sweep_no_candidates", Spec: r18,
			Expected: fixtureExpectation{
				Candidates: []Candidate{},
				Protected: []Protected{
					fxProt("app", []string{"explicit"}, nil, nil),
					fxProt("dep", []string{"required_by"}, []string{"app"}, nil),
				},
				HoldExclusions: []string{},
			},
		}},
		"R-19": {{
			Name: "empty_candidate_noop", Spec: r19,
			Expected: fixtureExpectation{
				Candidates: []Candidate{},
				Protected: []Protected{
					fxProt("app", []string{"explicit"}, nil, nil),
					fxProt("lib", []string{"required_by"}, []string{"app"}, nil),
				},
				HoldExclusions: []string{},
			},
		}},
		"R-20": {{
			Name: "self_provide_harmless", Spec: r20,
			Expected: fixtureExpectation{
				Candidates: []Candidate{
					fxCand("buildonly", CategorySeed, false, false, nil, nil),
					fxCand("selfprov", CategorySeed, false, false, nil, nil),
				},
				Protected:      []Protected{fxProt("app", []string{"explicit"}, nil, nil)},
				HoldExclusions: []string{},
			},
		}},
		"R-21": {
			{
				Name: "invalid_schema", Spec: r21, Mutate: func(s *Snapshot) { s.Schema = "bad" },
				WantErrCode: "policy.refused", WantErrReason: reasonInstalledMetadataInvalid,
			},
			{
				Name: "invalid_depends_constraint", Spec: r21,
				Mutate: func(s *Snapshot) {
					p := fxFindPkg(s, "app")
					p.Depends[0].Constraint = ">="
				},
				WantErrCode: "policy.refused", WantErrReason: reasonInstalledMetadataInvalid, WantErrSubject: "app",
			},
			{
				Name: "duplicate_package", Spec: r21,
				Mutate: func(s *Snapshot) {
					dup := *fxFindPkg(s, "lib")
					s.Packages = append(s.Packages, dup)
				},
				WantErrCode: "policy.refused", WantErrReason: reasonInstalledMetadataInvalid, WantErrSubject: "lib",
			},
			{
				Name: "invalid_architecture_none", Spec: r21,
				Mutate:      fxMutatePkg("app", func(p *Package) { p.Arch = "None" }),
				WantErrCode: "policy.refused", WantErrReason: reasonInstalledMetadataInvalid, WantErrSubject: "app",
			},
			{
				Name: "invalid_version", Spec: r21,
				Mutate:      fxMutatePkg("app", func(p *Package) { p.Version = "" }),
				WantErrCode: "policy.refused", WantErrReason: reasonInstalledMetadataInvalid, WantErrSubject: "app",
			},
			{
				Name: "invalid_backup_state", Spec: r21,
				Mutate: fxMutatePkg("app", func(p *Package) {
					p.BackupFiles = []BackupFile{{Path: "/etc/x", State: "bogus"}}
				}),
				WantErrCode: "policy.refused", WantErrReason: reasonInstalledMetadataInvalid, WantErrSubject: "app",
			},
			{
				Name: "invalid_provides", Spec: r21,
				Mutate: fxMutatePkg("app", func(p *Package) {
					p.Provides = []Provision{{Name: "bad name"}}
				}),
				WantErrCode: "policy.refused", WantErrReason: reasonInstalledMetadataInvalid, WantErrSubject: "app",
			},
			{
				Name: "invalid_optional_constraint", Spec: r21,
				Mutate: fxMutatePkg("app", func(p *Package) {
					p.OptionalDeps = []OptionalDependency{{Name: "tool", Constraint: "??"}}
				}),
				WantErrCode: "policy.refused", WantErrReason: reasonInstalledMetadataInvalid, WantErrSubject: "app",
			},
			{
				Name: "invalid_sync_name", Spec: r21,
				Mutate:      func(s *Snapshot) { s.SyncNames = []string{"bad name"} },
				WantErrCode: "policy.refused", WantErrReason: reasonInstalledMetadataInvalid,
			},
			{
				Name: "missing_repositories", Spec: r21,
				Mutate:      func(s *Snapshot) { s.Repositories = []string{} },
				WantErrCode: "policy.refused", WantErrReason: reasonInstalledMetadataInvalid,
			},
			{
				Name: "missing_architecture", Spec: r21,
				Mutate:      func(s *Snapshot) { s.Architecture = []string{} },
				WantErrCode: "policy.refused", WantErrReason: reasonInstalledMetadataInvalid,
			},
			{
				Name: "relative_dbpath", Spec: r21,
				Mutate:      func(s *Snapshot) { s.DBPath = "relative" },
				WantErrCode: "policy.refused", WantErrReason: reasonInstalledMetadataInvalid,
			},
			{
				Name: "missing_fingerprint", Spec: r21,
				Mutate:      func(s *Snapshot) { s.ConfigFingerprint = "" },
				WantErrCode: "policy.refused", WantErrReason: reasonInstalledMetadataInvalid,
			},
			{
				Name: "invalid_hold_pattern", Spec: r21,
				Mutate:      func(s *Snapshot) { s.HoldPkg = []string{"foo["} },
				WantErrCode: "config.syntax", WantErrReason: reasonInvalidHoldPkgPattern,
			},
			{
				Name: "unsupported_hold_pattern", Spec: r21,
				Mutate:      func(s *Snapshot) { s.HoldPkg = []string{`foo\bar`} },
				WantErrCode: "config.syntax", WantErrReason: reasonUnsupportedHoldPkgPattern,
			},
		},
	}
}

func TestOrphanFixtureCoverageAndIntegrity(t *testing.T) {
	cases := orphanFixtureCases()
	wantIDs := []string{
		"R-01", "R-02", "R-03", "R-04", "R-05", "R-06", "R-07",
		"R-08", "R-09", "R-10", "R-11", "R-12", "R-13", "R-14",
		"R-15", "R-16", "R-17", "R-18", "R-19", "R-20", "R-21",
	}
	if len(cases) != len(wantIDs) {
		t.Fatalf("fixture id count = %d, want %d", len(cases), len(wantIDs))
	}
	for _, id := range wantIDs {
		list, ok := cases[id]
		if !ok {
			t.Fatalf("missing fixture %s", id)
		}
		if id != "R-03" && id != "R-04" && id != "R-06" && id != "R-12" && id != "R-16" && id != "R-21" && len(list) != 1 {
			t.Fatalf("fixture %s has %d cases, want 1", id, len(list))
		}
		for _, tc := range list {
			if tc.Spec.ID != id {
				t.Fatalf("fixture %s case %q has spec ID %q", id, tc.Name, tc.Spec.ID)
			}
			baseSnap := buildFixtureSnapshot(t, tc.Spec)
			if len(baseSnap.Packages) == 0 {
				t.Fatalf("fixture %s case %q has no packages", id, tc.Name)
			}
			hasErr := tc.WantErrCode != "" || tc.WantErrReason != ""
			if hasErr && (tc.WantErrCode == "" || tc.WantErrReason == "") {
				t.Fatalf("fixture %s case %q has partial error expectation", id, tc.Name)
			}
			if hasErr != tc.Spec.Corrupt {
				t.Fatalf("fixture %s case %q corrupt=%v error=%v mismatch", id, tc.Name, tc.Spec.Corrupt, hasErr)
			}
			if tc.Mutate != nil && !tc.Spec.Corrupt {
				t.Fatalf("fixture %s case %q mutates without corrupt marker", id, tc.Name)
			}
			if !hasErr {
				if tc.Expected.Candidates == nil || tc.Expected.Protected == nil || tc.Expected.HoldExclusions == nil {
					t.Fatalf("fixture %s case %q has incomplete expected slices", id, tc.Name)
				}
			}
		}
	}
}

func TestFixtureHelperDoesNotMutateSpec(t *testing.T) {
	cases := orphanFixtureCases()
	for id, list := range cases {
		for _, tc := range list {
			snap := buildFixtureSnapshot(t, tc.Spec)
			before := fxCloneSnapshot(snap)
			sel, err := Select(snap, Policy{IncludeForeign: tc.IncludeForeign, IncludeOptional: tc.IncludeOptional, Keep: tc.Spec.Keep})
			_ = sel
			_ = err
			if !reflect.DeepEqual(before, snap) {
				t.Fatalf("Select mutated snapshot for fixture %s/%s", id, tc.Name)
			}
		}
	}
}
