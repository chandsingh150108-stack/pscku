package orphan

import (
	"reflect"
	"testing"

	"pscku/internal/pacparse"
)

func TestIndependentR01ExplicitProtectedDependencyCandidate(t *testing.T) {
	snap := independentSnapshot([]Package{
		independentPkg("app", ReasonExplicit),
		independentPkgVersioned("lib", "1.2.3-1", ReasonDependency),
	}, []string{"app", "lib"}, nil)
	sel := independentSelect(t, snap, Policy{})

	if sel.NoOp {
		t.Fatal("NoOp = true, want false")
	}
	independentRequireStrings(t, "TargetNames", sel.TargetNames(), []string{"lib"})
	independentRequireStrings(t, "candidate names", independentCandidateNames(sel.Candidates), []string{"lib"})
	lib := independentFindCandidate(t, sel, "lib")
	if lib.Classification != CategorySeed || lib.Reason != "dependency" || lib.Foreign || lib.Optional {
		t.Fatalf("lib candidate = %+v", lib)
	}
	if lib.Version != "1.2.3-1" || lib.OptionalOf == nil || lib.RequiredBy == nil || len(lib.OptionalOf) != 0 || len(lib.RequiredBy) != 0 {
		t.Fatalf("lib candidate arrays/version = %+v", lib)
	}
	app := independentFindProtected(t, sel, "app")
	independentRequireStrings(t, "app reasons", app.Reasons, []string{"explicit"})
	independentRequireStrings(t, "app required_by", app.RequiredBy, []string{})
	independentRequireStrings(t, "app optional_of", app.OptionalOf, []string{})

	wantJSON := `{"include_foreign":false,"include_optional":false,"keep":[],"no_op":false,"candidates":[{"name":"lib","version":"1.2.3-1","classification":"seed","reason":"dependency","foreign":false,"optional":false,"optional_of":[],"required_by":[]}],"protected":[{"name":"app","version":"1.0-1","reasons":["explicit"],"required_by":[],"optional_of":[]}]}`
	if got := string(independentOutputJSON(t, sel)); got != wantJSON {
		t.Fatalf("Output JSON = %s\nwant %s", got, wantJSON)
	}
}

func TestIndependentR02ExplicitReachNoOp(t *testing.T) {
	app := independentPkg("app", ReasonExplicit)
	app.Depends = []Dependency{independentDep("lib", "")}
	snap := independentSnapshot([]Package{
		independentPkg("lib", ReasonDependency),
		app,
	}, []string{"app", "lib"}, nil)
	sel := independentSelect(t, snap, Policy{})

	if !sel.NoOp {
		t.Fatal("NoOp = false, want true")
	}
	if sel.Candidates == nil || len(sel.Candidates) != 0 {
		t.Fatalf("Candidates = %#v, want non-nil empty", sel.Candidates)
	}
	independentRequireStrings(t, "TargetNames", sel.TargetNames(), []string{})
	lib := independentFindProtected(t, sel, "lib")
	independentRequireStrings(t, "lib reasons", lib.Reasons, []string{"required_by"})
	independentRequireStrings(t, "lib required_by", lib.RequiredBy, []string{"app"})
	appProt := independentFindProtected(t, sel, "app")
	independentRequireStrings(t, "app reasons", appProt.Reasons, []string{"explicit"})
	if len(sel.Protected) != 2 {
		t.Fatalf("Protected count = %d, want 2", len(sel.Protected))
	}
}

func TestIndependentR03UnknownReasonBlocksSweep(t *testing.T) {
	snap := independentSnapshot([]Package{
		independentPkg("weird", ReasonUnknown),
		independentPkg("orphan", ReasonDependency),
	}, []string{"weird", "orphan"}, nil)
	sel, err := Select(snap, Policy{})
	oe := independentRequireError(t, err, "policy.refused", "installed_reason_unknown")
	if oe.Subject != "weird" {
		t.Fatalf("Subject = %q, want weird", oe.Subject)
	}
	if oe.Error() != "orphan: policy.refused: installed_reason_unknown" {
		t.Fatalf("Error() = %q", oe.Error())
	}
	if !reflect.DeepEqual(sel, Selection{}) {
		t.Fatalf("blocked Select returned non-zero Selection: %+v", sel)
	}
}

func TestIndependentR04VersionedProvidesSatisfiers(t *testing.T) {
	app := independentPkg("app", ReasonExplicit)
	app.Depends = []Dependency{independentDep("virt", ">=2")}
	p1 := independentPkg("p1", ReasonDependency)
	p1.Provides = []Provision{independentProv("virt", "2.1")}
	p2 := independentPkg("p2", ReasonDependency)
	p2.Provides = []Provision{independentProv("virt", "1.9")}
	p3 := independentPkg("p3", ReasonDependency)
	p3.Provides = []Provision{independentProv("virt", "")}
	p5 := independentPkg("p5", ReasonDependency)
	p5.Provides = []Provision{independentProv("virt", "2")}
	virt := independentPkgVersioned("virt", "2.0-1", ReasonDependency)
	snap := independentSnapshot([]Package{app, p1, p2, p3, p5, virt},
		[]string{"app", "p1", "p2", "p3", "p5", "virt"}, nil)
	sel := independentSelect(t, snap, Policy{})

	independentRequireStrings(t, "TargetNames", sel.TargetNames(), []string{"p2", "p3"})
	independentRequireStrings(t, "protected names", independentProtectedNames(sel.Protected),
		[]string{"app", "p1", "p5", "virt"})
	for _, name := range []string{"p1", "p5", "virt"} {
		protected := independentFindProtected(t, sel, name)
		independentRequireStrings(t, name+" reasons", protected.Reasons, []string{"required_by"})
		independentRequireStrings(t, name+" required_by", protected.RequiredBy, []string{"app"})
	}
	for _, name := range []string{"p2", "p3"} {
		candidate := independentFindCandidate(t, sel, name)
		if candidate.Classification != CategorySeed {
			t.Fatalf("%s classification = %q, want seed", name, candidate.Classification)
		}
	}
}

func TestIndependentR05AllInstalledSatisfiersProtectAllProviders(t *testing.T) {
	app := independentPkg("app", ReasonExplicit)
	app.Depends = []Dependency{independentDep("virt", "")}
	p1 := independentPkg("p1", ReasonDependency)
	p1.Provides = []Provision{independentProv("virt", "3.0")}
	p2 := independentPkg("p2", ReasonDependency)
	p2.Provides = []Provision{independentProv("virt", "")}
	virt := independentPkg("virt", ReasonDependency)
	snap := independentSnapshot([]Package{app, p1, p2, virt},
		[]string{"app", "p1", "p2", "virt"}, nil)
	sel := independentSelect(t, snap, Policy{})

	if !sel.NoOp || len(sel.Candidates) != 0 {
		t.Fatalf("expected no-op, got candidates=%#v", sel.Candidates)
	}
	independentRequireStrings(t, "protected names", independentProtectedNames(sel.Protected),
		[]string{"app", "p1", "p2", "virt"})
	for _, name := range []string{"p1", "p2", "virt"} {
		protected := independentFindProtected(t, sel, name)
		independentRequireStrings(t, name+" reasons", protected.Reasons, []string{"required_by"})
		independentRequireStrings(t, name+" required_by", protected.RequiredBy, []string{"app"})
	}
}

func TestIndependentR06OptionalProtectionDefaultAndOptIn(t *testing.T) {
	app := independentPkg("app", ReasonExplicit)
	app.OptionalDeps = []OptionalDependency{independentOpt("tool", "", "lib is only mentioned in this description")}
	tool := independentPkg("tool", ReasonDependency)
	lib := independentPkg("lib", ReasonDependency)
	snap := independentSnapshot([]Package{app, tool, lib}, []string{"app", "tool", "lib"}, nil)

	defaultSel := independentSelect(t, snap, Policy{})
	independentRequireStrings(t, "default targets", defaultSel.TargetNames(), []string{"lib"})
	protectedTool := independentFindProtected(t, defaultSel, "tool")
	independentRequireStrings(t, "tool reasons", protectedTool.Reasons, []string{"optional"})
	independentRequireStrings(t, "tool optional_of", protectedTool.OptionalOf, []string{"app"})
	libCand := independentFindCandidate(t, defaultSel, "lib")
	if libCand.Optional || len(libCand.OptionalOf) != 0 || libCand.Classification != CategorySeed {
		t.Fatalf("lib candidate = %+v", libCand)
	}

	optIn := independentSelect(t, snap, Policy{IncludeOptional: true})
	independentRequireStrings(t, "opt-in targets", optIn.TargetNames(), []string{"lib", "tool"})
	independentRequireStrings(t, "opt-in protected names", independentProtectedNames(optIn.Protected), []string{"app"})
	toolCand := independentFindCandidate(t, optIn, "tool")
	if !toolCand.Optional || toolCand.Classification != CategorySeed {
		t.Fatalf("tool candidate = %+v", toolCand)
	}
	independentRequireStrings(t, "tool candidate optional_of", toolCand.OptionalOf, []string{"app"})
	libOptCand := independentFindCandidate(t, optIn, "lib")
	if libOptCand.Optional || len(libOptCand.OptionalOf) != 0 {
		t.Fatalf("description leaked into optional match: %+v", libOptCand)
	}
}

func TestIndependentR07SeedCascadeAndProtectedReach(t *testing.T) {
	app := independentPkg("app", ReasonExplicit)
	app.Depends = []Dependency{independentDep("lib", "")}
	orphanTop := independentPkg("O", ReasonDependency)
	orphanTop.Depends = []Dependency{independentDep("lib", "")}
	lib := independentPkg("lib", ReasonDependency)
	extra := independentPkg("extra", ReasonDependency)
	syncNames := []string{"app", "O", "lib", "extra"}

	withApp := independentSnapshot([]Package{app, orphanTop, lib, extra}, syncNames, nil)
	sel := independentSelect(t, withApp, Policy{})
	independentRequireStrings(t, "with-app targets", sel.TargetNames(), []string{"O", "extra"})
	independentRequireStrings(t, "with-app protected", independentProtectedNames(sel.Protected), []string{"app", "lib"})
	independentRequireStrings(t, "lib required_by", independentFindProtected(t, sel, "lib").RequiredBy, []string{"app"})
	independentRequireStrings(t, "lib reasons", independentFindProtected(t, sel, "lib").Reasons, []string{"required_by"})
	for _, name := range []string{"O", "extra"} {
		if got := independentFindCandidate(t, sel, name).Classification; got != CategorySeed {
			t.Fatalf("%s classification = %q, want seed", name, got)
		}
	}

	withoutApp := independentSnapshot([]Package{orphanTop, lib}, []string{"O", "lib"}, nil)
	noAppSel := independentSelect(t, withoutApp, Policy{})
	independentRequireStrings(t, "without-app targets", noAppSel.TargetNames(), []string{"O", "lib"})
	if got := independentFindCandidate(t, noAppSel, "O").Classification; got != CategorySeed {
		t.Fatalf("O classification = %q, want seed", got)
	}
	libCand := independentFindCandidate(t, noAppSel, "lib")
	if libCand.Classification != CategoryCascade {
		t.Fatalf("lib classification = %q, want cascade", libCand.Classification)
	}
	independentRequireStrings(t, "lib candidate required_by", libCand.RequiredBy, []string{"O"})
}

func TestIndependentR08DisconnectedCycleSCCClassification(t *testing.T) {
	a := independentPkg("A", ReasonDependency)
	a.Depends = []Dependency{independentDep("B", "")}
	b := independentPkg("B", ReasonDependency)
	b.Depends = []Dependency{independentDep("A", "")}
	snap := independentSnapshot([]Package{b, a}, []string{"A", "B"}, nil)
	sel := independentSelect(t, snap, Policy{})

	independentRequireStrings(t, "TargetNames", sel.TargetNames(), []string{"A", "B"})
	if sel.NoOp {
		t.Fatal("NoOp = true, want false")
	}
	if len(sel.Protected) != 0 || sel.Protected == nil {
		t.Fatalf("Protected = %#v, want non-nil empty", sel.Protected)
	}
	candA := independentFindCandidate(t, sel, "A")
	candB := independentFindCandidate(t, sel, "B")
	if candA.Classification != CategoryCycle || candB.Classification != CategoryCycle {
		t.Fatalf("classifications A=%q B=%q, want both cycle", candA.Classification, candB.Classification)
	}
	independentRequireStrings(t, "A required_by", candA.RequiredBy, []string{"B"})
	independentRequireStrings(t, "B required_by", candB.RequiredBy, []string{"A"})
	if len(sel.Warnings) == 0 {
		t.Fatal("expected internal cycle warning")
	}
	for _, warning := range sel.Warnings {
		if warning.Code != "planner.orphan.cycle" || warning.Subject == "" {
			t.Fatalf("unexpected warning: %+v", warning)
		}
	}
	raw := string(independentOutputJSON(t, sel))
	if independentContainsString(raw, "planner.orphan") || independentContainsString(raw, "warning") {
		t.Fatalf("internal warnings leaked into output: %s", raw)
	}
}

func TestIndependentR09ReachableCycleProtectedNoOp(t *testing.T) {
	app := independentPkg("app", ReasonExplicit)
	app.Depends = []Dependency{independentDep("A", "")}
	a := independentPkg("A", ReasonDependency)
	a.Depends = []Dependency{independentDep("B", "")}
	b := independentPkg("B", ReasonDependency)
	b.Depends = []Dependency{independentDep("A", "")}
	snap := independentSnapshot([]Package{b, app, a}, []string{"app", "A", "B"}, nil)
	sel := independentSelect(t, snap, Policy{})

	if !sel.NoOp || len(sel.Candidates) != 0 {
		t.Fatalf("cycle reachable from explicit root produced candidates: %#v", sel.Candidates)
	}
	independentRequireStrings(t, "protected names", independentProtectedNames(sel.Protected), []string{"A", "B", "app"})
	independentRequireStrings(t, "A reasons", independentFindProtected(t, sel, "A").Reasons, []string{"required_by"})
	independentRequireStrings(t, "A required_by", independentFindProtected(t, sel, "A").RequiredBy, []string{"B", "app"})
	independentRequireStrings(t, "B required_by", independentFindProtected(t, sel, "B").RequiredBy, []string{"A"})
	independentRequireStrings(t, "app reasons", independentFindProtected(t, sel, "app").Reasons, []string{"explicit"})
}

func TestIndependentR10HoldPkgProtection(t *testing.T) {
	snap := independentSnapshot([]Package{
		independentPkg("app", ReasonExplicit),
		independentPkg("foobar", ReasonDependency),
	}, []string{"app", "foobar"}, []string{"foo*"})
	sel := independentSelect(t, snap, Policy{})

	if !sel.NoOp || len(sel.Candidates) != 0 {
		t.Fatalf("held package was not protected: candidates=%#v", sel.Candidates)
	}
	held := independentFindProtected(t, sel, "foobar")
	independentRequireStrings(t, "held reasons", held.Reasons, []string{"hold"})
	independentRequireStrings(t, "HoldExclusions", sel.HoldExclusions, []string{"foobar"})
	foundProvenance := false
	for _, entry := range sel.Provenance {
		if entry.Package == "foobar" {
			foundProvenance = true
			independentRequireStrings(t, "hold patterns", entry.HoldPatterns, []string{"foo*"})
			independentRequireStrings(t, "optional owners", entry.OptionalOwners, []string{})
		}
	}
	if !foundProvenance {
		t.Fatal("missing hold provenance for foobar")
	}

	_, err := Select(independentSnapshot([]Package{
		independentPkg("app", ReasonExplicit),
	}, []string{"app"}, []string{`foo\*`}), Policy{})
	independentRequireError(t, err, "config.syntax", "unsupported_holdpkg_pattern")
}

func TestIndependentR11KeepRootAndClosedDependencies(t *testing.T) {
	req := independentPkg("reqpkg", ReasonDependency)
	req.Depends = []Dependency{independentDep("sub", "")}
	snap := independentSnapshot([]Package{
		req,
		independentPkg("sub", ReasonDependency),
		independentPkg("orphan", ReasonDependency),
	}, []string{"reqpkg", "sub", "orphan"}, nil)

	sel := independentSelect(t, snap, Policy{Keep: []string{"reqpkg"}})
	independentRequireStrings(t, "TargetNames", sel.TargetNames(), []string{"orphan"})
	independentRequireStrings(t, "protected names", independentProtectedNames(sel.Protected), []string{"reqpkg", "sub"})
	reqProt := independentFindProtected(t, sel, "reqpkg")
	independentRequireStrings(t, "reqpkg reasons", reqProt.Reasons, []string{"keep"})
	subProt := independentFindProtected(t, sel, "sub")
	independentRequireStrings(t, "sub reasons", subProt.Reasons, []string{"required_by"})
	independentRequireStrings(t, "sub required_by", subProt.RequiredBy, []string{"reqpkg"})

	withoutKeep := independentSelect(t, snap, Policy{})
	independentRequireStrings(t, "no-keep targets", withoutKeep.TargetNames(), []string{"orphan", "reqpkg", "sub"})
	if got := independentFindCandidate(t, withoutKeep, "sub").Classification; got != CategoryCascade {
		t.Fatalf("sub classification without keep = %q, want cascade", got)
	}
}

func TestIndependentR12ForeignProtectionAndOptIn(t *testing.T) {
	app := independentPkg("app", ReasonExplicit)
	app.Depends = []Dependency{independentDep("foreign-needed", "")}
	snap := independentSnapshot([]Package{
		app,
		independentPkg("foreign-dep", ReasonDependency),
		independentPkg("foreign-needed", ReasonDependency),
		independentPkg("native-orphan", ReasonDependency),
	}, []string{"app", "native-orphan"}, nil)

	defaultSel := independentSelect(t, snap, Policy{})
	independentRequireStrings(t, "default targets", defaultSel.TargetNames(), []string{"native-orphan"})
	independentRequireStrings(t, "default protected", independentProtectedNames(defaultSel.Protected),
		[]string{"app", "foreign-dep", "foreign-needed"})
	fd := independentFindProtected(t, defaultSel, "foreign-dep")
	independentRequireStrings(t, "foreign-dep reasons", fd.Reasons, []string{"foreign"})
	fn := independentFindProtected(t, defaultSel, "foreign-needed")
	independentRequireStrings(t, "foreign-needed reasons", fn.Reasons, []string{"foreign", "required_by"})
	independentRequireStrings(t, "foreign-needed required_by", fn.RequiredBy, []string{"app"})

	optIn := independentSelect(t, snap, Policy{IncludeForeign: true})
	independentRequireStrings(t, "opt-in targets", optIn.TargetNames(), []string{"foreign-dep", "native-orphan"})
	independentRequireStrings(t, "opt-in protected", independentProtectedNames(optIn.Protected), []string{"app", "foreign-needed"})
	fdCand := independentFindCandidate(t, optIn, "foreign-dep")
	if !fdCand.Foreign || fdCand.Classification != CategorySeed {
		t.Fatalf("foreign-dep candidate = %+v", fdCand)
	}
	nativeCand := independentFindCandidate(t, optIn, "native-orphan")
	if nativeCand.Foreign || nativeCand.Classification != CategorySeed {
		t.Fatalf("native-orphan candidate = %+v", nativeCand)
	}
	fnOpt := independentFindProtected(t, optIn, "foreign-needed")
	independentRequireStrings(t, "foreign-needed reasons opt-in", fnOpt.Reasons, []string{"required_by"})
}

func TestIndependentR13LocalityUsesLiteralNameOnly(t *testing.T) {
	snap := independentSnapshot([]Package{
		independentPkg("app", ReasonExplicit),
		independentPkgVersioned("same-name", "2-1", ReasonDependency),
		independentPkg("dropped", ReasonDependency),
	}, []string{"same-name", "app"}, nil)

	defaultSel := independentSelect(t, snap, Policy{})
	independentRequireStrings(t, "default targets", defaultSel.TargetNames(), []string{"same-name"})
	same := independentFindCandidate(t, defaultSel, "same-name")
	if same.Foreign {
		t.Fatalf("same-name marked foreign despite literal sync name: %+v", same)
	}
	dropped := independentFindProtected(t, defaultSel, "dropped")
	independentRequireStrings(t, "dropped reasons", dropped.Reasons, []string{"foreign"})

	optIn := independentSelect(t, snap, Policy{IncludeForeign: true})
	independentRequireStrings(t, "opt-in targets", optIn.TargetNames(), []string{"dropped", "same-name"})
	if !independentFindCandidate(t, optIn, "dropped").Foreign {
		t.Fatal("dropped not marked foreign with include-foreign")
	}
	if independentFindCandidate(t, optIn, "same-name").Foreign {
		t.Fatal("same-name marked foreign with include-foreign")
	}
}

func TestIndependentR14VersionedSonameProvisionReach(t *testing.T) {
	app := independentPkg("app", ReasonExplicit)
	app.Depends = []Dependency{independentDep("old", "")}
	app2 := independentPkg("app2", ReasonExplicit)
	app2.Depends = []Dependency{independentDep("libfoo.so", "=1-64")}
	libfoo := independentPkg("libfoo", ReasonDependency)
	libfoo.Provides = []Provision{independentProv("libfoo.so", "1-64")}
	snap := independentSnapshot([]Package{
		app, app2, independentPkg("old", ReasonDependency), libfoo,
	}, []string{"app", "app2", "old", "libfoo"}, nil)
	sel := independentSelect(t, snap, Policy{})

	if !sel.NoOp || len(sel.Candidates) != 0 {
		t.Fatalf("expected reachable no-op, got candidates=%#v", sel.Candidates)
	}
	independentRequireStrings(t, "protected names", independentProtectedNames(sel.Protected),
		[]string{"app", "app2", "libfoo", "old"})
	libfooProt := independentFindProtected(t, sel, "libfoo")
	independentRequireStrings(t, "libfoo reasons", libfooProt.Reasons, []string{"required_by"})
	independentRequireStrings(t, "libfoo required_by", libfooProt.RequiredBy, []string{"app2"})
	oldProt := independentFindProtected(t, sel, "old")
	independentRequireStrings(t, "old required_by", oldProt.RequiredBy, []string{"app"})
}

func TestIndependentR15ExplicitDependencyNotCascadeRemoved(t *testing.T) {
	app := independentPkg("app", ReasonExplicit)
	app.Depends = []Dependency{independentDep("dep", ""), independentDep("explicit-dep", "")}
	snap := independentSnapshot([]Package{
		app,
		independentPkg("dep", ReasonDependency),
		independentPkg("explicit-dep", ReasonExplicit),
	}, []string{"app", "dep", "explicit-dep"}, nil)
	sel := independentSelect(t, snap, Policy{})

	if !sel.NoOp || len(sel.Candidates) != 0 {
		t.Fatalf("expected no-op, got candidates=%#v", sel.Candidates)
	}
	independentRequireStrings(t, "protected names", independentProtectedNames(sel.Protected),
		[]string{"app", "dep", "explicit-dep"})
	independentRequireStrings(t, "dep required_by", independentFindProtected(t, sel, "dep").RequiredBy, []string{"app"})
	reasons := independentFindProtected(t, sel, "explicit-dep").Reasons
	independentRequireNonNilSortedUnique(t, "explicit-dep reasons", reasons)
	if !independentContainsStringSlice(reasons, "explicit") {
		t.Fatalf("explicit-dep reasons = %#v, want explicit token", reasons)
	}
}

func TestIndependentR16OptionalAndRequiredByReasonsWithOptIn(t *testing.T) {
	app := independentPkg("app", ReasonExplicit)
	app.Depends = []Dependency{independentDep("dep", "")}
	keeper := independentPkg("keeper", ReasonExplicit)
	keeper.OptionalDeps = []OptionalDependency{independentOpt("dep", "", "optional feature")}
	snap := independentSnapshot([]Package{
		independentPkg("dep", ReasonDependency), keeper, app,
	}, []string{"app", "dep", "keeper"}, nil)

	defaultSel := independentSelect(t, snap, Policy{})
	if !defaultSel.NoOp || len(defaultSel.Candidates) != 0 {
		t.Fatalf("default expected no-op, got candidates=%#v", defaultSel.Candidates)
	}
	dep := independentFindProtected(t, defaultSel, "dep")
	independentRequireStrings(t, "dep reasons", dep.Reasons, []string{"optional", "required_by"})
	independentRequireStrings(t, "dep required_by", dep.RequiredBy, []string{"app"})
	independentRequireStrings(t, "dep optional_of", dep.OptionalOf, []string{"keeper"})

	optIn := independentSelect(t, snap, Policy{IncludeOptional: true})
	if !optIn.NoOp || len(optIn.Candidates) != 0 {
		t.Fatalf("opt-in expected no-op (still reachable from app), got candidates=%#v", optIn.Candidates)
	}
	depOpt := independentFindProtected(t, optIn, "dep")
	independentRequireStrings(t, "dep opt-in reasons", depOpt.Reasons, []string{"required_by"})
	independentRequireStrings(t, "dep opt-in optional_of", depOpt.OptionalOf, []string{"keeper"})
}

func TestIndependentR17BackupMetadataInertAndDigestExcluded(t *testing.T) {
	app := independentPkg("app", ReasonExplicit)
	app.Depends = []Dependency{independentDep("dep", "")}
	dep := independentPkg("dep", ReasonDependency)
	dep.BackupFiles = []BackupFile{independentBackup("/etc/dep.conf", "modified")}
	snap := independentSnapshot([]Package{app, dep}, []string{"app", "dep"}, nil)
	sel := independentSelect(t, snap, Policy{})
	if !sel.NoOp {
		t.Fatal("expected no-op for R17 sweep")
	}
	baseDigest, err := SnapshotDigest(snap, Policy{})
	if err != nil {
		t.Fatalf("SnapshotDigest: %v", err)
	}
	baseJSON := string(independentOutputJSON(t, sel))

	variant := independentCloneSnapshot(snap)
	for i := range variant.Packages {
		if variant.Packages[i].Name == "dep" {
			variant.Packages[i].BackupFiles = []BackupFile{
				independentBackup("/etc/other.conf", "unreadable"),
				independentBackup("/var/another", "missing"),
			}
		}
	}
	variantSel := independentSelect(t, variant, Policy{})
	variantDigest, err := SnapshotDigest(variant, Policy{})
	if err != nil {
		t.Fatalf("SnapshotDigest variant: %v", err)
	}
	if variantDigest != baseDigest {
		t.Fatalf("backup change altered digest: %s != %s", variantDigest, baseDigest)
	}
	if got := string(independentOutputJSON(t, variantSel)); got != baseJSON {
		t.Fatalf("backup change altered output: %s != %s", got, baseJSON)
	}

	candidateSnap := independentSnapshot([]Package{
		independentPkg("app", ReasonExplicit),
		func() Package {
			p := independentPkg("cand", ReasonDependency)
			p.BackupFiles = []BackupFile{independentBackup("/etc/cand.conf", "unreadable")}
			return p
		}(),
	}, []string{"app", "cand"}, nil)
	candidateSel := independentSelect(t, candidateSnap, Policy{})
	if cand := independentFindCandidate(t, candidateSel, "cand"); cand.Classification != CategorySeed {
		t.Fatalf("backup metadata affected candidate: %+v", cand)
	}
}

func TestIndependentR18RepeatedSweepProducesIdenticalPlanInputs(t *testing.T) {
	snap := independentSnapshot([]Package{
		independentPkg("app", ReasonExplicit),
		independentPkg("lib", ReasonDependency),
	}, []string{"app", "lib"}, nil)
	policy := Policy{}
	first := independentSelect(t, snap, policy)
	firstJSON := string(independentOutputJSON(t, first))
	firstSnapshotDigest := first.SnapshotDigest
	firstPolicyFingerprint := first.PolicyFingerprint

	secondSnapshot := independentCloneSnapshot(snap)
	second := independentSelect(t, secondSnapshot, policy)
	if got := string(independentOutputJSON(t, second)); got != firstJSON {
		t.Fatalf("repeated selection output drift:\n%s\n%s", got, firstJSON)
	}
	if second.SnapshotDigest != firstSnapshotDigest || second.PolicyFingerprint != firstPolicyFingerprint {
		t.Fatalf("digest drift: %s/%s vs %s/%s", second.SnapshotDigest, second.PolicyFingerprint,
			firstSnapshotDigest, firstPolicyFingerprint)
	}
	independentRequireStrings(t, "targets", second.TargetNames(), []string{"lib"})
}

func TestIndependentR19EmptyCandidateSetNoOp(t *testing.T) {
	app := independentPkg("app", ReasonExplicit)
	app.Depends = []Dependency{independentDep("lib", "")}
	snap := independentSnapshot([]Package{app, independentPkg("lib", ReasonDependency)},
		[]string{"app", "lib"}, nil)
	sel := independentSelect(t, snap, Policy{})

	if !sel.NoOp {
		t.Fatal("NoOp = false, want true")
	}
	if sel.Candidates == nil || len(sel.Candidates) != 0 {
		t.Fatalf("Candidates = %#v, want non-nil empty", sel.Candidates)
	}
	independentRequireStrings(t, "TargetNames", sel.TargetNames(), []string{})
	out := sel.Output()
	if !out.NoOp || out.Candidates == nil || len(out.Candidates) != 0 {
		t.Fatalf("Output = %+v", out)
	}
	if out.Keep == nil || len(out.Keep) != 0 {
		t.Fatalf("Output.Keep = %#v, want non-nil empty", out.Keep)
	}
	independentRequireStrings(t, "Output.Protected names", independentProtectedNames(out.Protected),
		[]string{"app", "lib"})
}

func TestIndependentR20SelfProvideHarmlessAndExcludedFields(t *testing.T) {
	src := independentSource()
	src.SyncNames = []string{"app", "selfprov", "buildonly"}
	appRec := independentRecord("app", "1.0-1", "x86_64", ReasonExplicit, nil, nil, nil, nil)
	appRec.ConflictsWith = []string{"selfprov"}
	appRec.Replaces = []string{"selfprov"}
	appRec.RequiredBy = []string{"selfprov"}
	appRec.Groups = []string{"test-group"}
	selfRec := independentRecord("selfprov", "1.0-1", "x86_64", ReasonDependency, nil, nil, []string{"selfprov"}, nil)
	selfRec.RequiredBy = []string{"app"}
	buildRec := independentRecord("buildonly", "1.0-1", "x86_64", ReasonDependency, nil, nil, nil, nil)
	buildRec.ValidatedBy = []string{"test"}
	src.Records = []pacparse.InfoRecord{buildRec, selfRec, appRec}

	snap, err := SnapshotFromRecords(src)
	if err != nil {
		t.Fatalf("SnapshotFromRecords: %v", err)
	}
	sel := independentSelect(t, snap, Policy{})
	independentRequireStrings(t, "TargetNames", sel.TargetNames(), []string{"buildonly", "selfprov"})
	for _, name := range []string{"buildonly", "selfprov"} {
		cand := independentFindCandidate(t, sel, name)
		if cand.Classification != CategorySeed || len(cand.RequiredBy) != 0 || len(cand.OptionalOf) != 0 {
			t.Fatalf("%s candidate = %+v", name, cand)
		}
	}
	independentRequireStrings(t, "protected names", independentProtectedNames(sel.Protected), []string{"app"})

	selfDep := independentPkg("selflit", ReasonDependency)
	selfDep.Depends = []Dependency{independentDep("selflit", "")}
	blockedSel, err := Select(independentSnapshot([]Package{selfDep}, []string{"selflit"}, nil), Policy{})
	oe := independentRequireError(t, err, "policy.refused", "installed_metadata_invalid")
	if oe.Subject != "selflit" || oe.Field != "Depends On" {
		t.Fatalf("self dependency error = %+v", oe)
	}
	if !reflect.DeepEqual(blockedSel, Selection{}) {
		t.Fatalf("self dependency returned Selection: %+v", blockedSel)
	}

	selfProvideDep := independentPkg("selfviaprov", ReasonDependency)
	selfProvideDep.Provides = []Provision{independentProv("alias", "2")}
	selfProvideDep.Depends = []Dependency{independentDep("alias", ">=2")}
	_, err = Select(independentSnapshot([]Package{selfProvideDep}, []string{"selfviaprov"}, nil), Policy{})
	oe = independentRequireError(t, err, "policy.refused", "installed_metadata_invalid")
	if oe.Subject != "selfviaprov" || oe.Field != "Depends On" {
		t.Fatalf("self provides dependency error = %+v", oe)
	}
}

func TestIndependentR21FailClosedMetadataAndConfigErrors(t *testing.T) {
	t.Run("duplicate_snapshot_record", func(t *testing.T) {
		src := independentSource()
		src.Records = []pacparse.InfoRecord{
			independentRecord("dup", "1-1", "x86_64", ReasonDependency, nil, nil, nil, nil),
			independentRecord("dup", "1-1", "x86_64", ReasonDependency, nil, nil, nil, nil),
		}
		_, err := SnapshotFromRecords(src)
		oe := independentRequireError(t, err, "policy.refused", "installed_metadata_invalid")
		if oe.Field != "Name" || oe.Subject != "dup" {
			t.Fatalf("duplicate error = %+v", oe)
		}
	})

	t.Run("malformed_backup_record", func(t *testing.T) {
		src := independentSource()
		src.Records = []pacparse.InfoRecord{
			independentRecord("badbackup", "1-1", "x86_64", ReasonDependency, nil, nil, nil,
				[]string{"/etc/bad.conf [bogus]"}),
		}
		_, err := SnapshotFromRecords(src)
		oe := independentRequireError(t, err, "policy.refused", "installed_metadata_invalid")
		if oe.Field != "Backup Files" || oe.Subject != "badbackup" {
			t.Fatalf("backup error = %+v", oe)
		}
	})

	t.Run("zero_repositories", func(t *testing.T) {
		src := independentSource()
		src.Repositories = nil
		src.Records = []pacparse.InfoRecord{
			independentRecord("app", "1-1", "x86_64", ReasonExplicit, nil, nil, nil, nil),
		}
		_, err := SnapshotFromRecords(src)
		oe := independentRequireError(t, err, "policy.refused", "installed_metadata_invalid")
		if oe.Field != "repositories" {
			t.Fatalf("repository error = %+v", oe)
		}
	})

	t.Run("invalid_holdpkg_pattern", func(t *testing.T) {
		src := independentSource()
		src.HoldPkg = []string{"[^a]"}
		src.Records = []pacparse.InfoRecord{
			independentRecord("app", "1-1", "x86_64", ReasonExplicit, nil, nil, nil, nil),
		}
		_, err := SnapshotFromRecords(src)
		oe := independentRequireError(t, err, "config.syntax", "unsupported_holdpkg_pattern")
		if oe.Field != "HoldPkg" {
			t.Fatalf("holdpkg error = %+v", oe)
		}
	})

	t.Run("malformed_relation_in_select", func(t *testing.T) {
		pkg := independentPkg("badconstraint", ReasonDependency)
		pkg.Depends = []Dependency{independentDep("dep", ">=1=2")}
		snap := independentSnapshot([]Package{pkg}, []string{"badconstraint"}, nil)
		sel, err := Select(snap, Policy{})
		oe := independentRequireError(t, err, "policy.refused", "installed_metadata_invalid")
		if oe.Subject != "badconstraint" || oe.Field != "Depends On" {
			t.Fatalf("constraint error = %+v", oe)
		}
		if !reflect.DeepEqual(sel, Selection{}) {
			t.Fatalf("malformed relation returned Selection: %+v", sel)
		}
	})
}

func independentContainsString(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}

func independentContainsStringSlice(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
