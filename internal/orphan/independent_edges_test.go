package orphan

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"pscku/internal/pacparse"
)

func TestIndependentSatisfiesLayeredLiteralAndVersionedProvides(t *testing.T) {
	foo := independentPkgVersioned("foo", "1.0-1", ReasonDependency)
	foo.Provides = []Provision{independentProv("foo", "2"), independentProv("bar", "3")}

	matched, spelling, err := Satisfies(foo, independentDep("foo", ">=2"))
	if err != nil || !matched || spelling != "foo=2" {
		t.Fatalf("Satisfies layered = (%v,%q,%v), want (true,\"foo=2\",nil)", matched, spelling, err)
	}
	matched, spelling, err = Satisfies(foo, independentDep("foo", ""))
	if err != nil || !matched || spelling != "" {
		t.Fatalf("Satisfies literal unversioned = (%v,%q,%v), want (true,\"\",nil)", matched, spelling, err)
	}
	matched, spelling, err = Satisfies(foo, independentDep("foo", "=1.0-1"))
	if err != nil || !matched || spelling != "" {
		t.Fatalf("Satisfies literal versioned = (%v,%q,%v), want (true,\"\",nil)", matched, spelling, err)
	}
	matched, spelling, err = Satisfies(foo, independentDep("foo", ">=3"))
	if err != nil || matched || spelling != "" {
		t.Fatalf("Satisfies unmatched = (%v,%q,%v), want (false,\"\",nil)", matched, spelling, err)
	}

	prov, ok, err := MatchingProvision(foo, independentDep("foo", ">=2"))
	if err != nil || !ok || prov != independentProv("foo", "2") {
		t.Fatalf("MatchingProvision = (%+v,%v,%v)", prov, ok, err)
	}
	prov, ok, err = MatchingProvision(foo, independentDep("bar", ""))
	if err != nil || !ok || prov != independentProv("bar", "3") {
		t.Fatalf("MatchingProvision unversioned dep = (%+v,%v,%v)", prov, ok, err)
	}
	if _, ok, err := MatchingProvision(foo, independentDep("foo", "")); err != nil || !ok {
		t.Fatalf("MatchingProvision should match foo=2 provision: ok=%v err=%v", ok, err)
	}
	literalOnly := independentPkg("literalonly", ReasonExplicit)
	if prov, ok, err := MatchingProvision(literalOnly, independentDep("literalonly", "")); err != nil || ok || prov != (Provision{}) {
		t.Fatalf("MatchingProvision considered literal name: prov=%+v ok=%v err=%v", prov, ok, err)
	}

	provider := independentPkgVersioned("provider", "9.0-1", ReasonDependency)
	provider.Provides = []Provision{independentProv("virt", ""), independentProv("virt", "1.0")}
	if matched, spelling, err := Satisfies(provider, independentDep("virt", ">=2")); err != nil || matched || spelling != "" {
		t.Fatalf("unversioned/low provide satisfied >=2: (%v,%q,%v)", matched, spelling, err)
	}
	if matched, spelling, err := Satisfies(provider, independentDep("virt", "")); err != nil || !matched || spelling != "virt" {
		t.Fatalf("unversioned provide = (%v,%q,%v), want (true,\"virt\",nil)", matched, spelling, err)
	}

	provider2 := independentPkgVersioned("provider2", "1.0-1", ReasonDependency)
	provider2.Provides = []Provision{independentProv("virt", "1.0"), independentProv("virt", "2.5")}
	matched, spelling, err = Satisfies(provider2, independentDep("virt", ">=2"))
	if err != nil || !matched || spelling != "virt=2.5" {
		t.Fatalf("second provide match = (%v,%q,%v), want (true,\"virt=2.5\",nil)", matched, spelling, err)
	}

	if matched, _, err := Satisfies(independentPkg("literal", ReasonExplicit), independentDep("virt", "")); err != nil || matched {
		t.Fatalf("MatchingProvision leaked literal match: matched=%v err=%v", matched, err)
	}

	_, _, err = Satisfies(foo, independentDep("bad/name", ""))
	oe := independentRequireError(t, err, "policy.refused", "installed_metadata_invalid")
	if oe.Field != "Depends On" {
		t.Fatalf("invalid dependency name field = %q", oe.Field)
	}
	_, _, err = Satisfies(foo, independentDep("foo", ">>2"))
	independentRequireError(t, err, "policy.refused", "installed_metadata_invalid")

	badProvide := independentPkg("badprov", ReasonDependency)
	badProvide.Provides = []Provision{independentProv("virt", "1=2")}
	_, _, err = Satisfies(badProvide, independentDep("virt", ""))
	oe = independentRequireError(t, err, "policy.refused", "installed_metadata_invalid")
	if oe.Field != "Provides" || oe.Subject != "badprov" {
		t.Fatalf("invalid provide error = %+v", oe)
	}
}

func TestIndependentSelectionLayeredMatchesSingleEdgeAndProvisionVersion(t *testing.T) {
	app := independentPkg("app", ReasonExplicit)
	app.Depends = []Dependency{
		independentDep("foo", ">=2"),
		independentDep("foo", ">=2"),
		independentDep("foo", ""),
		independentDep("bar", ""),
	}
	foo := independentPkgVersioned("foo", "1.0-1", ReasonDependency)
	foo.Provides = []Provision{independentProv("foo", "2"), independentProv("bar", "3")}
	bar := independentPkg("bar", ReasonDependency)
	snap := independentSnapshot([]Package{foo, bar, app}, []string{"app", "foo", "bar"}, nil)
	sel := independentSelect(t, snap, Policy{})

	if !sel.NoOp || len(sel.Candidates) != 0 {
		t.Fatalf("expected no-op, candidates=%#v", sel.Candidates)
	}
	fooProt := independentFindProtected(t, sel, "foo")
	independentRequireStrings(t, "foo reasons", fooProt.Reasons, []string{"required_by"})
	independentRequireStrings(t, "foo required_by", fooProt.RequiredBy, []string{"app"})
	barProt := independentFindProtected(t, sel, "bar")
	independentRequireStrings(t, "bar required_by", barProt.RequiredBy, []string{"app"})

	wrongVersion := independentPkgVersioned("highversion", "9.0-1", ReasonDependency)
	wrongVersion.Provides = []Provision{independentProv("virt", "1.0")}
	meets := independentPkg("meets", ReasonDependency)
	meets.Provides = []Provision{independentProv("virt", "2")}
	app2 := independentPkg("app2", ReasonExplicit)
	app2.Depends = []Dependency{independentDep("virt", ">=2")}
	snap2 := independentSnapshot([]Package{wrongVersion, meets, app2},
		[]string{"highversion", "meets", "app2"}, nil)
	sel2 := independentSelect(t, snap2, Policy{})
	independentRequireStrings(t, "targets", sel2.TargetNames(), []string{"highversion"})
	independentRequireStrings(t, "protected", independentProtectedNames(sel2.Protected), []string{"app2", "meets"})
}

func TestIndependentOptionalProtectionVersionedProvidesAndAllSatisfiers(t *testing.T) {
	owner := independentPkg("owner", ReasonExplicit)
	owner.OptionalDeps = []OptionalDependency{independentOpt("virt", ">=2", "optional virt")}
	p1 := independentPkg("p1", ReasonDependency)
	p1.Provides = []Provision{independentProv("virt", "2.5")}
	p2 := independentPkg("p2", ReasonDependency)
	p2.Provides = []Provision{independentProv("virt", "1.5")}
	p3 := independentPkg("p3", ReasonDependency)
	p3.Provides = []Provision{independentProv("virt", "")}
	p4 := independentPkgVersioned("virt", "2.0-1", ReasonDependency)
	dlib := independentPkg("dlib", ReasonDependency)
	snap := independentSnapshot([]Package{owner, p1, p2, p3, p4, dlib},
		[]string{"owner", "p1", "p2", "p3", "virt", "dlib"}, nil)

	defaultSel := independentSelect(t, snap, Policy{})
	independentRequireStrings(t, "default targets", defaultSel.TargetNames(), []string{"dlib", "p2", "p3"})
	independentRequireStrings(t, "default protected", independentProtectedNames(defaultSel.Protected),
		[]string{"owner", "p1", "virt"})
	for _, name := range []string{"p1", "virt"} {
		protected := independentFindProtected(t, defaultSel, name)
		independentRequireStrings(t, name+" reasons", protected.Reasons, []string{"optional"})
		independentRequireStrings(t, name+" optional_of", protected.OptionalOf, []string{"owner"})
	}

	optIn := independentSelect(t, snap, Policy{IncludeOptional: true})
	independentRequireStrings(t, "opt-in targets", optIn.TargetNames(),
		[]string{"dlib", "p1", "p2", "p3", "virt"})
	independentRequireStrings(t, "opt-in protected", independentProtectedNames(optIn.Protected), []string{"owner"})
	p1Cand := independentFindCandidate(t, optIn, "p1")
	if !p1Cand.Optional || p1Cand.Classification != CategorySeed {
		t.Fatalf("p1 candidate = %+v", p1Cand)
	}
	independentRequireStrings(t, "p1 candidate optional_of", p1Cand.OptionalOf, []string{"owner"})
	for _, name := range []string{"p2", "p3", "dlib"} {
		cand := independentFindCandidate(t, optIn, name)
		if cand.Optional || len(cand.OptionalOf) != 0 {
			t.Fatalf("%s unexpectedly optional: %+v", name, cand)
		}
	}
}

func TestIndependentSCCDisconnectedCyclesCascadeSeedAndBytewiseOrdering(t *testing.T) {
	root := independentPkg("root", ReasonExplicit)
	root.Depends = []Dependency{independentDep("reachA", "")}
	reachA := independentPkg("reachA", ReasonDependency)
	reachA.Depends = []Dependency{independentDep("reachB", "")}
	reachB := independentPkg("reachB", ReasonDependency)
	reachB.Depends = []Dependency{independentDep("reachA", "")}

	acyc := independentPkg("Acyc", ReasonDependency)
	acyc.Depends = []Dependency{independentDep("Zcyc", "")}
	zcyc := independentPkg("Zcyc", ReasonDependency)
	zcyc.Depends = []Dependency{independentDep("Acyc", "")}

	t1 := independentPkg("t1", ReasonDependency)
	t1.Depends = []Dependency{independentDep("t2", "")}
	t2 := independentPkg("t2", ReasonDependency)
	t2.Depends = []Dependency{independentDep("t3", "")}
	t3 := independentPkg("t3", ReasonDependency)
	t3.Depends = []Dependency{independentDep("t1", "")}

	seedTop := independentPkg("seedTop", ReasonDependency)
	seedTop.Depends = []Dependency{independentDep("cascMid", "")}
	cascMid := independentPkg("cascMid", ReasonDependency)
	cascMid.Depends = []Dependency{independentDep("cascLeaf", "")}
	cascLeaf := independentPkg("cascLeaf", ReasonDependency)

	depOnCycle := independentPkg("depOnCycle", ReasonDependency)
	depOnCycle.Depends = []Dependency{independentDep("Acyc", "")}
	seedSolo := independentPkg("seedSolo", ReasonDependency)

	pkgs := []Package{root, reachA, reachB, acyc, zcyc, t1, t2, t3, seedTop, cascMid, cascLeaf, depOnCycle, seedSolo}
	syncNames := make([]string, 0, len(pkgs))
	for _, pkg := range pkgs {
		syncNames = append(syncNames, pkg.Name)
	}
	sel := independentSelect(t, independentSnapshot(pkgs, syncNames, nil), Policy{})

	wantCandidates := []string{"Acyc", "Zcyc", "cascLeaf", "cascMid", "depOnCycle", "seedSolo", "seedTop", "t1", "t2", "t3"}
	independentRequireStrings(t, "candidates", sel.TargetNames(), wantCandidates)

	wantClass := map[string]Category{
		"Acyc": CategoryCycle, "Zcyc": CategoryCycle,
		"t1": CategoryCycle, "t2": CategoryCycle, "t3": CategoryCycle,
		"cascLeaf": CategoryCascade, "cascMid": CategoryCascade,
		"depOnCycle": CategorySeed, "seedSolo": CategorySeed, "seedTop": CategorySeed,
	}
	for name, class := range wantClass {
		cand := independentFindCandidate(t, sel, name)
		if cand.Classification != class {
			t.Fatalf("%s classification = %q, want %q", name, cand.Classification, class)
		}
	}
	wantRequiredBy := map[string][]string{
		"Acyc":       {"Zcyc", "depOnCycle"},
		"Zcyc":       {"Acyc"},
		"t1":         {"t3"},
		"t2":         {"t1"},
		"t3":         {"t2"},
		"cascLeaf":   {"cascMid"},
		"cascMid":    {"seedTop"},
		"depOnCycle": {},
		"seedSolo":   {},
		"seedTop":    {},
	}
	for name, want := range wantRequiredBy {
		independentRequireStrings(t, name+" required_by", independentFindCandidate(t, sel, name).RequiredBy, want)
	}

	independentRequireStrings(t, "protected names", independentProtectedNames(sel.Protected),
		[]string{"reachA", "reachB", "root"})
	independentRequireStrings(t, "reachA required_by", independentFindProtected(t, sel, "reachA").RequiredBy,
		[]string{"reachB", "root"})
	independentRequireStrings(t, "reachB required_by", independentFindProtected(t, sel, "reachB").RequiredBy,
		[]string{"reachA"})
	independentRequireStrings(t, "root reasons", independentFindProtected(t, sel, "root").Reasons, []string{"explicit"})

	if len(sel.Warnings) != 2 {
		t.Fatalf("internal cycle warnings = %d, want 2: %#v", len(sel.Warnings), sel.Warnings)
	}
	for _, warning := range sel.Warnings {
		if warning.Code != "planner.orphan.cycle" {
			t.Fatalf("unexpected internal warning code %q", warning.Code)
		}
	}
	raw := string(independentOutputJSON(t, sel))
	if independentContainsString(raw, "planner.orphan") || independentContainsString(raw, "warning") {
		t.Fatalf("internal warnings leaked to Output JSON: %s", raw)
	}
}

func TestIndependentSelfDependencyBlockersAndHarmlessSelfProvide(t *testing.T) {
	selfLit := independentPkg("selflit", ReasonDependency)
	selfLit.Depends = []Dependency{independentDep("selflit", "")}
	sel, err := Select(independentSnapshot([]Package{selfLit}, []string{"selflit"}, nil), Policy{})
	oe := independentRequireError(t, err, "policy.refused", "installed_metadata_invalid")
	if oe.Subject != "selflit" || oe.Field != "Depends On" {
		t.Fatalf("literal self dep error = %+v", oe)
	}
	if !reflect.DeepEqual(sel, Selection{}) {
		t.Fatalf("literal self dep returned Selection: %+v", sel)
	}

	selfVersion := independentPkgVersioned("selfver", "2-1", ReasonDependency)
	selfVersion.Depends = []Dependency{independentDep("selfver", ">=1")}
	_, err = Select(independentSnapshot([]Package{selfVersion}, []string{"selfver"}, nil), Policy{})
	oe = independentRequireError(t, err, "policy.refused", "installed_metadata_invalid")
	if oe.Subject != "selfver" || oe.Field != "Depends On" {
		t.Fatalf("versioned self dep error = %+v", oe)
	}

	selfViaProvide := independentPkg("selfprovide", ReasonDependency)
	selfViaProvide.Provides = []Provision{independentProv("alias", "2")}
	selfViaProvide.Depends = []Dependency{independentDep("alias", ">=2")}
	_, err = Select(independentSnapshot([]Package{selfViaProvide}, []string{"selfprovide"}, nil), Policy{})
	oe = independentRequireError(t, err, "policy.refused", "installed_metadata_invalid")
	if oe.Subject != "selfprovide" || oe.Field != "Depends On" {
		t.Fatalf("provide self dep error = %+v", oe)
	}

	selfUnsatisfied := independentPkgVersioned("selfbroken", "1-1", ReasonDependency)
	selfUnsatisfied.Depends = []Dependency{independentDep("selfbroken", ">=2")}
	selUnsatisfied := independentSelect(t,
		independentSnapshot([]Package{selfUnsatisfied}, []string{"selfbroken"}, nil), Policy{})
	if cand := independentFindCandidate(t, selUnsatisfied, "selfbroken"); cand.Classification != CategorySeed {
		t.Fatalf("unsatisfied self relation candidate = %+v", cand)
	}

	provOnly := independentPkg("provonly", ReasonDependency)
	provOnly.Provides = []Provision{independentProv("provonly", "")}
	selProv := independentSelect(t,
		independentSnapshot([]Package{provOnly}, []string{"provonly"}, nil), Policy{})
	independentRequireStrings(t, "provonly targets", selProv.TargetNames(), []string{"provonly"})
	cand := independentFindCandidate(t, selProv, "provonly")
	if cand.Classification != CategorySeed || len(cand.RequiredBy) != 0 || len(cand.OptionalOf) != 0 {
		t.Fatalf("self-provide created an edge or changed classification: %+v", cand)
	}
}

func TestIndependentDuplicateUnknownAndMalformedMetadataBlockers(t *testing.T) {
	t.Run("unknown_reason_deterministic_subject", func(t *testing.T) {
		snap := independentSnapshot([]Package{
			independentPkg("zunknown", ReasonUnknown),
			independentPkg("aunknown", ReasonUnknown),
		}, []string{"zunknown", "aunknown"}, nil)
		sel, err := Select(snap, Policy{})
		oe := independentRequireError(t, err, "policy.refused", "installed_reason_unknown")
		if oe.Subject != "aunknown" {
			t.Fatalf("subject = %q, want aunknown", oe.Subject)
		}
		if !reflect.DeepEqual(sel, Selection{}) {
			t.Fatalf("unknown reason returned Selection: %+v", sel)
		}
	})

	t.Run("duplicate_package_names", func(t *testing.T) {
		snap := independentSnapshot([]Package{
			independentPkg("dup", ReasonDependency),
			independentPkg("dup", ReasonExplicit),
		}, []string{"dup"}, nil)
		sel, err := Select(snap, Policy{})
		oe := independentRequireError(t, err, "policy.refused", "installed_metadata_invalid")
		if oe.Field != "Name" || oe.Subject != "dup" {
			t.Fatalf("duplicate error = %+v", oe)
		}
		if !reflect.DeepEqual(sel, Selection{}) {
			t.Fatalf("duplicate returned Selection: %+v", sel)
		}
	})

	base := func() Snapshot {
		return independentSnapshot([]Package{independentPkg("pkg", ReasonExplicit)},
			[]string{"pkg"}, nil)
	}
	type malformedCase struct {
		name    string
		mutate  func(*Snapshot)
		code    string
		reason  string
		field   string
		subject string
	}
	changePkg := func(s *Snapshot, fn func(*Package)) { fn(&s.Packages[0]) }
	cases := []malformedCase{
		{
			name:   "schema",
			mutate: func(s *Snapshot) { s.Schema = "wrong" },
			code:   "policy.refused", reason: "installed_metadata_invalid", field: "schema",
		},
		{
			name:   "package_name",
			mutate: func(s *Snapshot) { s.Packages[0].Name = "bad/name secret" },
			code:   "policy.refused", reason: "installed_metadata_invalid", field: "Name",
		},
		{
			name:   "empty_version",
			mutate: func(s *Snapshot) { changePkg(s, func(p *Package) { p.Version = "" }) },
			code:   "policy.refused", reason: "installed_metadata_invalid", field: "Version", subject: "pkg",
		},
		{
			name:   "architecture_none",
			mutate: func(s *Snapshot) { changePkg(s, func(p *Package) { p.Arch = "None" }) },
			code:   "policy.refused", reason: "installed_metadata_invalid", field: "Architecture", subject: "pkg",
		},
		{
			name:   "invalid_reason_enum",
			mutate: func(s *Snapshot) { changePkg(s, func(p *Package) { p.Reason = InstallReason("future") }) },
			code:   "policy.refused", reason: "installed_metadata_invalid", field: "Install Reason", subject: "pkg",
		},
		{
			name: "dependency_name",
			mutate: func(s *Snapshot) {
				changePkg(s, func(p *Package) { p.Depends = []Dependency{independentDep("bad/name", "")} })
			},
			code: "policy.refused", reason: "installed_metadata_invalid", field: "Depends On", subject: "pkg",
		},
		{
			name: "dependency_constraint",
			mutate: func(s *Snapshot) {
				changePkg(s, func(p *Package) { p.Depends = []Dependency{independentDep("dep", ">=1=2")} })
			},
			code: "policy.refused", reason: "installed_metadata_invalid", field: "Depends On", subject: "pkg",
		},
		{
			name: "provide_version",
			mutate: func(s *Snapshot) {
				changePkg(s, func(p *Package) { p.Provides = []Provision{independentProv("virt", "1=2")} })
			},
			code: "policy.refused", reason: "installed_metadata_invalid", field: "Provides", subject: "pkg",
		},
		{
			name: "optional_constraint",
			mutate: func(s *Snapshot) {
				changePkg(s, func(p *Package) {
					p.OptionalDeps = []OptionalDependency{independentOpt("opt", ">>1", "")}
				})
			},
			code: "policy.refused", reason: "installed_metadata_invalid", field: "Optional Deps", subject: "pkg",
		},
		{
			name: "backup_relative",
			mutate: func(s *Snapshot) {
				changePkg(s, func(p *Package) { p.BackupFiles = []BackupFile{independentBackup("etc/file", "modified")} })
			},
			code: "policy.refused", reason: "installed_metadata_invalid", field: "Backup Files", subject: "pkg",
		},
		{
			name: "backup_state",
			mutate: func(s *Snapshot) {
				changePkg(s, func(p *Package) { p.BackupFiles = []BackupFile{independentBackup("/etc/file", "bogus")} })
			},
			code: "policy.refused", reason: "installed_metadata_invalid", field: "Backup Files", subject: "pkg",
		},
		{
			name:   "empty_repositories",
			mutate: func(s *Snapshot) { s.Repositories = nil },
			code:   "policy.refused", reason: "installed_metadata_invalid", field: "repositories",
		},
		{
			name:   "empty_architecture",
			mutate: func(s *Snapshot) { s.Architecture = nil },
			code:   "policy.refused", reason: "installed_metadata_invalid", field: "architecture",
		},
		{
			name:   "relative_db_path",
			mutate: func(s *Snapshot) { s.DBPath = "var/lib/pacman" },
			code:   "policy.refused", reason: "installed_metadata_invalid", field: "db_path",
		},
		{
			name:   "unclean_db_path",
			mutate: func(s *Snapshot) { s.DBPath = "/var/lib/../pacman" },
			code:   "policy.refused", reason: "installed_metadata_invalid", field: "db_path",
		},
		{
			name:   "empty_config_fingerprint",
			mutate: func(s *Snapshot) { s.ConfigFingerprint = "" },
			code:   "policy.refused", reason: "installed_metadata_invalid", field: "config_fingerprint",
		},
		{
			name:   "invalid_holdpkg",
			mutate: func(s *Snapshot) { s.HoldPkg = []string{"[z-a]"} },
			code:   "config.syntax", reason: "invalid_holdpkg_pattern", field: "HoldPkg",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := base()
			tc.mutate(&snap)
			sel, err := Select(snap, Policy{})
			oe := independentRequireError(t, err, tc.code, tc.reason)
			if oe.Field != tc.field {
				t.Fatalf("Field = %q, want %q", oe.Field, tc.field)
			}
			if oe.Subject != tc.subject {
				t.Fatalf("Subject = %q, want %q", oe.Subject, tc.subject)
			}
			if !reflect.DeepEqual(sel, Selection{}) {
				t.Fatalf("blocker returned Selection: %+v", sel)
			}
			if tc.name == "package_name" {
				if independentContainsString(oe.Error(), "secret") || independentContainsString(oe.Error(), "bad/name") {
					t.Fatalf("raw invalid name leaked into Error(): %q", oe.Error())
				}
				if oe.Error() != "orphan: policy.refused: installed_metadata_invalid" {
					t.Fatalf("Error() = %q", oe.Error())
				}
			}
		})
	}

	t.Run("missing_keep_sorted_details", func(t *testing.T) {
		snap := independentSnapshot([]Package{
			independentPkg("alpha", ReasonDependency),
			independentPkg("app", ReasonExplicit),
		}, []string{"alpha", "app"}, nil)
		policy := Policy{Keep: []string{"zeta", "absent", "alpha", "abe"}}
		sel, err := Select(snap, policy)
		oe := independentRequireError(t, err, "planner.package.not_found", "keep_not_installed")
		wantTargets := []string{"abe", "absent", "zeta"}
		got, ok := oe.Details["targets"].([]string)
		if !ok {
			t.Fatalf("Details[targets] type = %T, want []string", oe.Details["targets"])
		}
		independentRequireStrings(t, "missing keep targets", got, wantTargets)
		if !reflect.DeepEqual(sel, Selection{}) {
			t.Fatalf("missing keep returned Selection: %+v", sel)
		}
	})
}

func TestIndependentProtectedReasonOrderingAndHoldProvenance(t *testing.T) {
	pkgall := independentPkg("pkgall", ReasonExplicit)
	optowner := independentPkg("optowner", ReasonExplicit)
	optowner.OptionalDeps = []OptionalDependency{independentOpt("pkgall", "", "optional feature")}
	req := independentPkg("req", ReasonExplicit)
	req.Depends = []Dependency{independentDep("pkgall", "")}
	holddep := independentPkg("holddep", ReasonDependency)
	snap := independentSnapshot([]Package{pkgall, optowner, req, holddep},
		[]string{"optowner", "req", "holddep"}, []string{"hold*", "pkg*"})
	sel := independentSelect(t, snap, Policy{Keep: []string{"pkgall"}})

	independentRequireStrings(t, "protected names", independentProtectedNames(sel.Protected),
		[]string{"holddep", "optowner", "pkgall", "req"})
	all := independentFindProtected(t, sel, "pkgall")
	independentRequireStrings(t, "pkgall reasons", all.Reasons,
		[]string{"explicit", "foreign", "hold", "keep", "optional", "required_by"})
	independentRequireStrings(t, "pkgall required_by", all.RequiredBy, []string{"req"})
	independentRequireStrings(t, "pkgall optional_of", all.OptionalOf, []string{"optowner"})
	independentRequireStrings(t, "HoldExclusions", sel.HoldExclusions, []string{"holddep"})

	found := false
	for _, entry := range sel.Provenance {
		if entry.Package == "pkgall" {
			found = true
			independentRequireStrings(t, "pkgall hold patterns", entry.HoldPatterns, []string{"pkg*"})
			independentRequireStrings(t, "pkgall optional owners", entry.OptionalOwners, []string{"optowner"})
		}
	}
	if !found {
		t.Fatal("missing protected provenance for pkgall")
	}
}

func TestIndependentBackupStatesParseAndRemainInert(t *testing.T) {
	src := independentSource()
	src.SyncNames = []string{"bk", "other"}
	src.Records = []pacparse.InfoRecord{
		independentRecord("bk", "1-1", "x86_64", ReasonExplicit, nil, nil, nil, []string{
			"/etc/a [modified]",
			"/etc/b [unmodified]",
			"/etc/c [unreadable]",
			"/etc/d [missing]",
		}),
		independentRecord("other", "1-1", "x86_64", ReasonDependency, nil, nil, nil, nil),
	}
	snap, err := SnapshotFromRecords(src)
	if err != nil {
		t.Fatalf("SnapshotFromRecords: %v", err)
	}
	var bk *Package
	for i := range snap.Packages {
		if snap.Packages[i].Name == "bk" {
			bk = &snap.Packages[i]
		}
	}
	if bk == nil {
		t.Fatal("bk package not found")
	}
	wantStates := []string{"modified", "unmodified", "unreadable", "missing"}
	if len(bk.BackupFiles) != len(wantStates) {
		t.Fatalf("BackupFiles = %#v", bk.BackupFiles)
	}
	for i, want := range wantStates {
		if bk.BackupFiles[i].State != want {
			t.Fatalf("BackupFiles[%d].State = %q, want %q", i, bk.BackupFiles[i].State, want)
		}
	}

	baseSel := independentSelect(t, snap, Policy{})
	baseDigest, err := SnapshotDigest(snap, Policy{})
	if err != nil {
		t.Fatalf("SnapshotDigest: %v", err)
	}
	variant := independentCloneSnapshot(snap)
	for i := range variant.Packages {
		if variant.Packages[i].Name == "bk" {
			variant.Packages[i].BackupFiles = nil
		}
	}
	variantSel := independentSelect(t, variant, Policy{})
	variantDigest, err := SnapshotDigest(variant, Policy{})
	if err != nil {
		t.Fatalf("SnapshotDigest variant: %v", err)
	}
	if variantDigest != baseDigest {
		t.Fatalf("backup metadata changed digest: %s != %s", variantDigest, baseDigest)
	}
	if got, want := string(independentOutputJSON(t, variantSel)), string(independentOutputJSON(t, baseSel)); got != want {
		t.Fatalf("backup metadata changed selection output:\n%s\n%s", got, want)
	}

	invalidSrc := independentSource()
	invalidSrc.Records = []pacparse.InfoRecord{
		independentRecord("bad", "1-1", "x86_64", ReasonExplicit, nil, nil, nil,
			[]string{"/etc/x [unknown-state]"}),
	}
	if _, err := SnapshotFromRecords(invalidSrc); err == nil {
		t.Fatal("invalid backup state accepted")
	} else {
		independentRequireError(t, err, "policy.refused", "installed_metadata_invalid")
	}
}

func TestIndependentInputImmutabilityOutputCopiesAndConfigOrder(t *testing.T) {
	app := independentPkg("app", ReasonExplicit)
	app.Depends = []Dependency{independentDep("lib", "")}
	lib := independentPkgVersioned("lib", "2-1", ReasonDependency)
	lib.Provides = []Provision{independentProv("virt", "2")}
	lib.BackupFiles = []BackupFile{independentBackup("/etc/lib.conf", "modified")}
	snap := independentSnapshot([]Package{
		independentPkg("keepb", ReasonDependency),
		lib,
		independentPkg("orphan", ReasonDependency),
		independentPkg("keepa", ReasonDependency),
		app,
	}, []string{"lib", "orphan", "keepa", "app", "lib", "keepb"}, []string{"z*", "a*", "z*"})
	policy := Policy{Keep: []string{"keepb", "keepa", "keepb"}}
	snapBefore := independentCloneSnapshot(snap)
	policyBefore := independentClonePolicy(policy)

	sel := independentSelect(t, snap, policy)
	if _, err := SnapshotDigest(snap, policy); err != nil {
		t.Fatalf("SnapshotDigest: %v", err)
	}
	if _, err := PolicyFingerprint(policy); err != nil {
		t.Fatalf("PolicyFingerprint: %v", err)
	}
	if _, err := NormalizePolicy(policy); err != nil {
		t.Fatalf("NormalizePolicy: %v", err)
	}
	if !reflect.DeepEqual(snap, snapBefore) {
		t.Fatalf("Select/digest mutated snapshot input:\ngot  %#v\nwant %#v", snap, snapBefore)
	}
	if !reflect.DeepEqual(policy, policyBefore) {
		t.Fatalf("Select/digest mutated policy input:\ngot  %#v\nwant %#v", policy, policyBefore)
	}

	baseJSON := string(independentOutputJSON(t, sel))
	out := sel.Output()
	if len(out.Keep) == 0 || len(out.Candidates) == 0 || len(out.Protected) == 0 {
		t.Fatalf("fixture needs keep/candidate/protected entries: %+v", out)
	}
	out.Keep[0] = "mutated"
	if len(out.Candidates[0].RequiredBy) > 0 {
		out.Candidates[0].RequiredBy[0] = "mutated"
	}
	out.Candidates[0].OptionalOf = append(out.Candidates[0].OptionalOf, "mutated")
	out.Candidates[0].Name = "mutated"
	if len(out.Protected[0].Reasons) > 0 {
		out.Protected[0].Reasons[0] = "mutated"
	}
	out.Protected[0].OptionalOf = append(out.Protected[0].OptionalOf, "mutated")
	out.Protected[0].RequiredBy = append(out.Protected[0].RequiredBy, "mutated")
	if got := string(independentOutputJSON(t, sel)); got != baseJSON {
		t.Fatalf("mutating Output() copy mutated Selection: got %s want %s", got, baseJSON)
	}

	src := independentSource()
	src.SyncNames = []string{"zlib", "app", "app"}
	src.Repositories = []string{"extra", "core"}
	src.HoldPkg = []string{"z*", "a*"}
	src.Architecture = []string{"x86_64", "aarch64"}
	src.Records = []pacparse.InfoRecord{
		independentRecord("app", "1-1", "x86_64", ReasonExplicit,
			[]string{"lib", "zed"}, []string{"opt: description"}, []string{"app=1"}, []string{"/etc/app [modified]"}),
		independentRecord("lib", "2-1", "x86_64", ReasonDependency,
			[]string{}, []string{}, []string{}, []string{}),
	}
	srcBefore := independentCloneSource(src)
	built, err := SnapshotFromRecords(src)
	if err != nil {
		t.Fatalf("SnapshotFromRecords: %v", err)
	}
	if !reflect.DeepEqual(src, srcBefore) {
		t.Fatalf("SnapshotFromRecords mutated source:\ngot  %#v\nwant %#v", src, srcBefore)
	}
	independentRequireStrings(t, "repository order", built.Repositories, []string{"extra", "core"})
	independentRequireStrings(t, "sync names", built.SyncNames, []string{"app", "zlib"})
	independentRequireStrings(t, "hold patterns", built.HoldPkg, []string{"a*", "z*"})
	independentRequireStrings(t, "package order", []string{built.Packages[0].Name, built.Packages[1].Name},
		[]string{"app", "lib"})
	independentRequireStrings(t, "dependency declaration order",
		[]string{built.Packages[0].Depends[0].Name, built.Packages[0].Depends[1].Name},
		[]string{"lib", "zed"})
	if len(built.Packages[0].OptionalDeps) != 1 || built.Packages[0].OptionalDeps[0].Description != "description" {
		t.Fatalf("optional description not preserved: %+v", built.Packages[0].OptionalDeps)
	}
	if len(built.Packages[0].BackupFiles) != 1 || built.Packages[0].BackupFiles[0].State != "modified" {
		t.Fatalf("backup metadata not preserved: %+v", built.Packages[0].BackupFiles)
	}
}

func TestIndependentOutputArraysNonNilSortedAndExactJSON(t *testing.T) {
	emptySel := independentSelect(t,
		independentSnapshot([]Package{}, []string{}, nil), Policy{})
	emptyOut := emptySel.Output()
	wantEmpty := `{"include_foreign":false,"include_optional":false,"keep":[],"no_op":true,"candidates":[],"protected":[]}`
	if got := string(independentOutputJSON(t, emptySel)); got != wantEmpty {
		t.Fatalf("empty Output JSON = %s, want %s", got, wantEmpty)
	}
	if emptyOut.Keep == nil || emptyOut.Candidates == nil || emptyOut.Protected == nil {
		t.Fatalf("empty output has nil arrays: %+v", emptyOut)
	}
	if emptySel.Provenance == nil || emptySel.HoldExclusions == nil || emptySel.Warnings == nil {
		t.Fatalf("empty selection has nil internal arrays: %+v", emptySel)
	}
	if names := emptySel.TargetNames(); names == nil || len(names) != 0 {
		t.Fatalf("TargetNames = %#v, want non-nil empty", names)
	}

	zapp := independentPkg("Zapp", ReasonExplicit)
	zapp.OptionalDeps = []OptionalDependency{
		independentOpt("alib", "", ""),
		independentOpt("_lib", "", ""),
	}
	ztool := independentPkg("Ztool", ReasonDependency)
	ulib := independentPkg("_lib", ReasonDependency)
	alib := independentPkg("alib", ReasonDependency)
	blib := independentPkg("blib", ReasonDependency)
	casc := independentPkg("casc", ReasonDependency)
	casc.Depends = []Dependency{independentDep("alib", "")}
	topdep := independentPkg("topdep", ReasonDependency)
	topdep.Depends = []Dependency{independentDep("blib", "")}
	snap := independentSnapshot([]Package{topdep, casc, blib, alib, ulib, ztool, zapp},
		[]string{"app", "Ztool", "_lib", "alib", "blib", "casc", "topdep", "Zapp"}, nil)
	sel := independentSelect(t, snap, Policy{IncludeForeign: true, IncludeOptional: true})

	independentRequireStrings(t, "TargetNames", sel.TargetNames(),
		[]string{"Ztool", "_lib", "alib", "blib", "casc", "topdep"})
	independentRequireStrings(t, "protected", independentProtectedNames(sel.Protected), []string{"Zapp"})
	for _, cand := range sel.Candidates {
		independentRequireNonNilSortedUnique(t, cand.Name+" optional_of", cand.OptionalOf)
		independentRequireNonNilSortedUnique(t, cand.Name+" required_by", cand.RequiredBy)
	}
	for _, prot := range sel.Protected {
		independentRequireNonNilSortedUnique(t, prot.Name+" reasons", prot.Reasons)
		independentRequireNonNilSortedUnique(t, prot.Name+" required_by", prot.RequiredBy)
		independentRequireNonNilSortedUnique(t, prot.Name+" optional_of", prot.OptionalOf)
	}
	independentRequireNonNilSortedUnique(t, "output keep", sel.Output().Keep)
	if got := independentFindCandidate(t, sel, "alib"); got.Classification != CategoryCascade || !got.Optional {
		t.Fatalf("alib candidate = %+v", got)
	}
	independentRequireStrings(t, "alib required_by", independentFindCandidate(t, sel, "alib").RequiredBy, []string{"casc"})
	independentRequireStrings(t, "alib optional_of", independentFindCandidate(t, sel, "alib").OptionalOf, []string{"Zapp"})
	blibCand := independentFindCandidate(t, sel, "blib")
	if blibCand.Classification != CategoryCascade || blibCand.Optional {
		t.Fatalf("blib candidate = %+v", blibCand)
	}
	independentRequireStrings(t, "blib required_by", blibCand.RequiredBy, []string{"topdep"})
	raw := independentOutputJSON(t, sel)
	if independentContainsString(string(raw), "null") {
		t.Fatalf("Output JSON contains null array: %s", raw)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal Output JSON: %v", err)
	}
	for _, key := range []string{"include_foreign", "include_optional", "keep", "no_op", "candidates", "protected"} {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("Output JSON missing %q: %s", key, raw)
		}
	}
}

func TestIndependentCapsBoundaries(t *testing.T) {
	t.Run("target_count_and_target_bytes", func(t *testing.T) {
		makeTargets := func(n int) Snapshot {
			pkgs := make([]Package, n)
			syncNames := make([]string, n)
			for i := range pkgs {
				name := fmt.Sprintf("t%03d", i)
				pkgs[i] = independentPkg(name, ReasonDependency)
				syncNames[i] = name
			}
			return independentSnapshot(pkgs, syncNames, nil)
		}
		sel := independentSelect(t, makeTargets(MaxSelectionTargets), Policy{})
		if len(sel.Candidates) != MaxSelectionTargets || sel.NoOp {
			t.Fatalf("at target cap: candidates=%d noOp=%v", len(sel.Candidates), sel.NoOp)
		}
		overSel, err := Select(makeTargets(MaxSelectionTargets+1), Policy{})
		independentRequireError(t, err, "policy.refused", "target_limit_exceeded")
		if !reflect.DeepEqual(overSel, Selection{}) {
			t.Fatalf("over target cap returned Selection: %+v", overSel)
		}

		names := make([]string, MaxSelectionTargets)
		for i := range names {
			names[i] = strings.Repeat("a", 256)
		}
		if e := checkSelectionTargets(names); e != nil {
			t.Fatalf("exact target byte boundary rejected: %v", e)
		}
		names[len(names)-1] += "a"
		e := checkSelectionTargets(names)
		if e == nil || e.Code != "policy.refused" || e.Reason != "target_limit_exceeded" {
			t.Fatalf("over target byte boundary error = %#v", e)
		}
	})

	t.Run("keep_entries_occurrences_and_raw_bytes", func(t *testing.T) {
		distinctNames := func(n int) []string {
			out := make([]string, n)
			for i := range out {
				out[i] = fmt.Sprintf("k%03d", i)
			}
			return out
		}
		if _, err := NormalizePolicy(Policy{Keep: distinctNames(MaxKeepEntries)}); err != nil {
			t.Fatalf("keep at entry cap rejected: %v", err)
		}
		_, err := NormalizePolicy(Policy{Keep: distinctNames(MaxKeepEntries + 1)})
		oe := independentRequireError(t, err, "usage.invalid_argument", "too_many_values")
		if oe.Details["option"] != "--keep" || oe.Details["reason"] != "too_many_values" {
			t.Fatalf("entry cap details = %#v", oe.Details)
		}

		occOK := make([]string, MaxKeepOccurrences)
		for i := range occOK {
			occOK[i] = "a"
		}
		norm, err := NormalizePolicy(Policy{Keep: occOK})
		if err != nil {
			t.Fatalf("keep at occurrence cap rejected: %v", err)
		}
		independentRequireStrings(t, "deduped keep", norm.Keep, []string{"a"})
		occOver := append(append([]string(nil), occOK...), "a")
		_, err = NormalizePolicy(Policy{Keep: occOver})
		oe = independentRequireError(t, err, "usage.invalid_argument", "too_many_values")
		if oe.Details["option"] != "--keep" || oe.Details["reason"] != "too_many_values" {
			t.Fatalf("occurrence cap details = %#v", oe.Details)
		}

		bytesNames := make([]string, MaxKeepEntries)
		for i := range bytesNames {
			base := fmt.Sprintf("k%03d", i)
			bytesNames[i] = base + strings.Repeat("a", 64-len(base))
		}
		bytesEntries := make([]string, 0, MaxKeepOccurrences)
		for rep := 0; rep < 4; rep++ {
			bytesEntries = append(bytesEntries, bytesNames...)
		}
		if _, err := NormalizePolicy(Policy{Keep: bytesEntries}); err != nil {
			t.Fatalf("keep at raw byte cap rejected: %v", err)
		}
		overNames := append([]string(nil), bytesNames...)
		overNames[0] += "a"
		bytesOver := make([]string, 0, MaxKeepOccurrences)
		for rep := 0; rep < 4; rep++ {
			bytesOver = append(bytesOver, overNames...)
		}
		_, err = NormalizePolicy(Policy{Keep: bytesOver})
		oe = independentRequireError(t, err, "usage.invalid_argument", "value_bytes_exceeded")
		if oe.Details["option"] != "--keep" || oe.Details["reason"] != "value_bytes_exceeded" {
			t.Fatalf("byte cap details = %#v", oe.Details)
		}

		_, err = NormalizePolicy(Policy{Keep: []string{"ok", "bad/name"}})
		var typed *Error
		if !errors.As(err, &typed) {
			t.Fatalf("malformed keep error type = %T: %v", err, err)
		}
		if typed.Code != "usage.invalid_target" || typed.Details["option"] != "--keep" || typed.Details["value_index"] != 2 {
			t.Fatalf("malformed keep error = %+v", typed)
		}
		_, err = NormalizePolicy(Policy{Keep: []string{"ok", ""}})
		typed = nil
		if !errors.As(err, &typed) {
			t.Fatalf("empty keep error type = %T: %v", err, err)
		}
		if typed.Code != "usage.invalid_argument" || typed.Details["option"] != "--keep" || typed.Details["value_index"] != 2 {
			t.Fatalf("empty keep error = %+v", typed)
		}
	})

	t.Run("relation_entries_total", func(t *testing.T) {
		deps := make([]Dependency, MaxRelationEntriesPerPackage)
		for i := range deps {
			deps[i] = independentDep("ghost", "")
		}
		pkgs := make([]Package, 0, 33)
		for i := 0; i < 32; i++ {
			pkg := independentPkg(fmt.Sprintf("r%02d", i), ReasonExplicit)
			pkg.Depends = deps
			pkgs = append(pkgs, pkg)
		}
		sel := independentSelect(t, independentSnapshot(pkgs, nil, nil), Policy{})
		if len(sel.Protected) != 32 || len(sel.Candidates) != 0 {
			t.Fatalf("relation boundary selection: protected=%d candidates=%d", len(sel.Protected), len(sel.Candidates))
		}
		extra := independentPkg("r99", ReasonExplicit)
		extra.Depends = []Dependency{independentDep("ghost", "")}
		overPkgs := append(append([]Package(nil), pkgs...), extra)
		overSel, err := Select(independentSnapshot(overPkgs, nil, nil), Policy{})
		independentRequireError(t, err, "policy.refused", "graph_limit_exceeded")
		if !reflect.DeepEqual(overSel, Selection{}) {
			t.Fatalf("over relation cap returned Selection: %+v", overSel)
		}
	})

	t.Run("provenance_entries", func(t *testing.T) {
		const ownerCount = 512
		makeProv := func(extraOwner bool) Snapshot {
			pkgs := make([]Package, 0, 2*ownerCount+1)
			syncNames := make([]string, 0, 2*ownerCount+1)
			for i := 0; i < ownerCount; i++ {
				name := fmt.Sprintf("o%03d", i)
				pkg := independentPkg(name, ReasonExplicit)
				pkg.OptionalDeps = []OptionalDependency{independentOpt("virt", "", "")}
				pkgs = append(pkgs, pkg)
				syncNames = append(syncNames, name)
			}
			for i := 0; i < ownerCount; i++ {
				name := fmt.Sprintf("p%03d", i)
				pkg := independentPkg(name, ReasonDependency)
				pkg.Provides = []Provision{independentProv("virt", "")}
				pkgs = append(pkgs, pkg)
				syncNames = append(syncNames, name)
			}
			if extraOwner {
				extra := independentPkg("o999", ReasonExplicit)
				extra.OptionalDeps = []OptionalDependency{independentOpt("p000", "", "")}
				pkgs = append(pkgs, extra)
				syncNames = append(syncNames, "o999")
			}
			return independentSnapshot(pkgs, syncNames, nil)
		}
		sel := independentSelect(t, makeProv(false), Policy{})
		if len(sel.Candidates) != 0 || len(sel.Protected) != 2*ownerCount || len(sel.Provenance) != ownerCount {
			t.Fatalf("provenance boundary: candidates=%d protected=%d provenance=%d",
				len(sel.Candidates), len(sel.Protected), len(sel.Provenance))
		}
		overSel, err := Select(makeProv(true), Policy{})
		independentRequireError(t, err, "policy.refused", "graph_limit_exceeded")
		if !reflect.DeepEqual(overSel, Selection{}) {
			t.Fatalf("over provenance cap returned Selection: %+v", overSel)
		}
	})

	t.Run("hold_match_work", func(t *testing.T) {
		const nameLen = 255
		pattern := strings.Repeat("?", MaxHoldPatternBytes)
		makeHold := func(count int) Snapshot {
			pkgs := make([]Package, count)
			for i := range pkgs {
				base := fmt.Sprintf("h%04d", i)
				name := base + strings.Repeat("a", nameLen-len(base))
				pkgs[i] = independentPkg(name, ReasonExplicit)
			}
			return independentSnapshot(pkgs, nil, []string{pattern})
		}
		sel := independentSelect(t, makeHold(1024), Policy{})
		if len(sel.Protected) != 1024 || len(sel.Candidates) != 0 {
			t.Fatalf("hold work boundary: protected=%d candidates=%d", len(sel.Protected), len(sel.Candidates))
		}
		overSel, err := Select(makeHold(1025), Policy{})
		independentRequireError(t, err, "policy.refused", "graph_limit_exceeded")
		if !reflect.DeepEqual(overSel, Selection{}) {
			t.Fatalf("over hold work cap returned Selection: %+v", overSel)
		}
	})

	t.Run("dependency_edges", func(t *testing.T) {
		const n = 512
		pkgs := make([]Package, 0, 2*n+1)
		syncNames := make([]string, 0, 2*n+1)
		for i := 0; i < n; i++ {
			name := fmt.Sprintf("d%03d", i)
			pkg := independentPkg(name, ReasonExplicit)
			pkg.Depends = []Dependency{independentDep("virt", "")}
			pkgs = append(pkgs, pkg)
			syncNames = append(syncNames, name)
		}
		for i := 0; i < n; i++ {
			name := fmt.Sprintf("p%03d", i)
			pkg := independentPkg(name, ReasonDependency)
			pkg.Provides = []Provision{independentProv("virt", "")}
			pkgs = append(pkgs, pkg)
			syncNames = append(syncNames, name)
		}
		sel := independentSelect(t, independentSnapshot(pkgs, syncNames, nil), Policy{})
		if len(sel.Candidates) != 0 || len(sel.Protected) != 2*n {
			t.Fatalf("edge boundary: candidates=%d protected=%d", len(sel.Candidates), len(sel.Protected))
		}
		p000 := independentFindProtected(t, sel, "p000")
		if len(p000.RequiredBy) != n {
			t.Fatalf("p000 required_by len = %d, want %d", len(p000.RequiredBy), n)
		}
		extra := independentPkg("d999", ReasonExplicit)
		extra.Depends = []Dependency{independentDep("p000", "")}
		overPkgs := append(append([]Package(nil), pkgs...), extra)
		overSync := append(append([]string(nil), syncNames...), "d999")
		overSel, err := Select(independentSnapshot(overPkgs, overSync, nil), Policy{})
		independentRequireError(t, err, "policy.refused", "graph_limit_exceeded")
		if !reflect.DeepEqual(overSel, Selection{}) {
			t.Fatalf("over edge cap returned Selection: %+v", overSel)
		}
	})

	t.Run("output_size", func(t *testing.T) {
		base := Output{
			IncludeForeign:  false,
			IncludeOptional: false,
			Keep:            []string{},
			NoOp:            true,
			Candidates:      []Candidate{},
			Protected: []Protected{{
				Name:       "p",
				Version:    "",
				Reasons:    []string{},
				RequiredBy: []string{},
				OptionalOf: []string{},
			}},
		}
		raw, err := json.Marshal(base)
		if err != nil {
			t.Fatalf("json.Marshal(base): %v", err)
		}
		versionLen := MaxSelectionOutputBytes - len(raw)
		if versionLen <= 0 {
			t.Fatalf("base output already exceeds cap: %d", len(raw))
		}
		base.Protected[0].Version = strings.Repeat("v", versionLen)
		if e := checkSelectionOutputSize(base); e != nil {
			t.Fatalf("exact output boundary rejected: %v", e)
		}
		base.Protected[0].Version += "v"
		e := checkSelectionOutputSize(base)
		if e == nil || e.Code != "policy.refused" || e.Reason != "graph_limit_exceeded" {
			t.Fatalf("over output boundary error = %#v", e)
		}

		nameOf := func(prefix string, i int, fill byte) string {
			baseName := fmt.Sprintf("%s%03d", prefix, i)
			return baseName + strings.Repeat(string(fill), 255-len(baseName))
		}
		const depCount = 256
		const provCount = 257
		pkgs := make([]Package, 0, depCount+provCount)
		syncNames := make([]string, 0, depCount+provCount)
		for i := 0; i < depCount; i++ {
			name := nameOf("d", i, 'a')
			pkg := independentPkg(name, ReasonExplicit)
			pkg.Depends = []Dependency{independentDep("virt", "")}
			pkgs = append(pkgs, pkg)
			syncNames = append(syncNames, name)
		}
		for i := 0; i < provCount; i++ {
			name := nameOf("p", i, 'b')
			pkg := independentPkg(name, ReasonDependency)
			pkg.Provides = []Provision{independentProv("virt", "")}
			pkgs = append(pkgs, pkg)
			syncNames = append(syncNames, name)
		}
		overSel, err := Select(independentSnapshot(pkgs, syncNames, nil), Policy{})
		independentRequireError(t, err, "policy.refused", "graph_limit_exceeded")
		if !reflect.DeepEqual(overSel, Selection{}) {
			t.Fatalf("over output cap returned Selection: %+v", overSel)
		}
	})
}
