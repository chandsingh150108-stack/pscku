package plannerbridge

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pscku/internal/orphan"
)

type orphanFixtureSpec struct {
	packages        []orphan.Package
	syncNames       []string
	repositories    []string
	holdPkg         []string
	cfg             ResolvedConfig
	includeForeign  bool
	includeOptional bool
	keep            []string
	dryRun          bool
	offline         bool
	catalogOffline  bool
}

func orphanBaseConfig() ResolvedConfig {
	cfg := baseConfig()
	cfg.ConfigFingerprint = "sha256:config-fixture"
	cfg.HoldPkg = nil
	cfg.Root.RootFingerprint = cfg.Root.Fingerprint()
	return cfg
}

func orphanTestPkg(name string, reason orphan.InstallReason) orphan.Package {
	return orphan.Package{
		Name:         name,
		Version:      "1.0-1",
		Arch:         "x86_64",
		Reason:       reason,
		Depends:      []orphan.Dependency{},
		OptionalDeps: []orphan.OptionalDependency{},
		Provides:     []orphan.Provision{},
		BackupFiles:  []orphan.BackupFile{},
	}
}

func orphanTestBuild(t *testing.T, spec orphanFixtureSpec) (Request, Input) {
	t.Helper()
	cfg := spec.cfg
	if cfg.Schema == "" {
		cfg = orphanBaseConfig()
	}
	cfg.HoldPkg = sortedUnique(spec.holdPkg)
	packages := append([]orphan.Package(nil), spec.packages...)
	for i := range packages {
		if packages[i].Arch == "" {
			packages[i].Arch = "x86_64"
		}
		if packages[i].Version == "" {
			packages[i].Version = "1.0-1"
		}
	}
	sortOrphanPackages(packages)
	repos := append([]string(nil), spec.repositories...)
	if len(repos) == 0 {
		for _, repo := range cfg.OfficialRepos {
			repos = append(repos, repo.Name)
		}
	}
	if len(repos) == 0 {
		repos = []string{"core"}
	}
	repoNames := make([]Repo, 0, len(repos))
	for _, name := range repos {
		repoNames = append(repoNames, Repo{Name: name, Usage: []string{"All"}})
	}
	cfg.OfficialRepos = repoNames
	snapshot := orphan.Snapshot{
		Schema:            orphan.SchemaSnapshot,
		Packages:          packages,
		SyncNames:         sortedUnique(spec.syncNames),
		Repositories:      repos,
		HoldPkg:           sortedUnique(spec.holdPkg),
		Architecture:      []string{"x86_64"},
		DBPath:            cfg.Root.DBPath,
		ConfigFingerprint: cfg.ConfigFingerprint,
		RootFingerprint:   cfg.Root.Fingerprint(),
	}
	policy, err := orphan.NormalizePolicy(orphan.Policy{
		IncludeForeign:  spec.includeForeign,
		IncludeOptional: spec.includeOptional,
		Keep:            append([]string(nil), spec.keep...),
	})
	if err != nil {
		t.Fatalf("NormalizePolicy: %v", err)
	}
	installed, err := BuildOrphanInstalledState(snapshot, policy)
	if err != nil {
		t.Fatalf("BuildOrphanInstalledState: %v", err)
	}
	catalogOffline := spec.catalogOffline || spec.offline || cfg.Offline
	catalog := BuildOrphanCatalog(cfg, installed.SnapshotID, catalogOffline)
	selectionSpec, err := ParseOrphanSelection(spec.includeForeign, spec.includeOptional, spec.keep)
	if err != nil {
		t.Fatalf("ParseOrphanSelection: %v", err)
	}
	req, err := ParseRequest(OperationRemove, nil, ParseOptions{
		DryRun:    spec.dryRun,
		Offline:   spec.offline,
		Selection: &selectionSpec,
	})
	if err != nil {
		t.Fatalf("ParseRequest: %v", err)
	}
	input := Input{
		Config:    cfg,
		Catalog:   catalog,
		Installed: installed,
		Orphan: &OrphanContext{
			Snapshot: snapshot,
			Policy:   policy,
		},
	}
	return req, input
}

func sortOrphanPackages(packages []orphan.Package) {
	for i := 1; i < len(packages); i++ {
		for j := i; j > 0 && packages[j].Name < packages[j-1].Name; j-- {
			packages[j], packages[j-1] = packages[j-1], packages[j]
		}
	}
}

func mustOrphanResolution(t *testing.T, req Request, input Input) OrphanResolution {
	t.Helper()
	res, err := ResolveOrphan(req, input)
	if err != nil {
		t.Fatalf("ResolveOrphan unexpected error: %v (plan=%+v)", err, res.Plan)
	}
	if res.Plan == nil || res.Plan.Status != PlanResolved {
		t.Fatalf("orphan plan status = %+v", res.Plan)
	}
	if res.Selection == nil {
		t.Fatal("orphan resolution selection is nil")
	}
	return res
}

func mustOrphanBlocked(t *testing.T, req Request, input Input) (*Plan, *TypedError) {
	t.Helper()
	res, err := ResolveOrphan(req, input)
	typed := expectTypedError(t, err)
	if res.Plan == nil || res.Plan.Status != PlanBlocked {
		t.Fatalf("blocked orphan plan = %+v", res.Plan)
	}
	if len(res.Plan.Nodes) != 0 || len(res.Plan.Actions) != 0 {
		t.Fatalf("blocked orphan plan has executable content: nodes=%+v actions=%+v", res.Plan.Nodes, res.Plan.Actions)
	}
	if res.Selection != nil {
		t.Fatal("blocked orphan resolution returned a selection")
	}
	return res.Plan, typed
}

func TestOrphanPlanRFixtures(t *testing.T) {
	t.Parallel()

	t.Run("R01 seed candidate", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		lib := orphanTestPkg("lib", orphan.ReasonDependency)
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app, lib}, syncNames: []string{"app", "lib"}, dryRun: true,
		})
		res := mustOrphanResolution(t, req, input)
		if !equalStringSlices(nodeNames(res.Plan), []string{"lib"}) {
			t.Fatalf("nodes = %v, want [lib]", nodeNames(res.Plan))
		}
		node, ok := findNode(res.Plan, "lib")
		if !ok {
			t.Fatal("missing lib node")
		}
		if node.Action != ActionRemove || node.Reason != reasonDependency || node.SourceKind != "LOCAL" ||
			node.SourceRank != -1 || node.Via != viaNotApplicable || node.SelectionReason != selectionOrphan ||
			node.OrphanCategory != "seed" || node.PackageRef.SourceRank != -1 {
			t.Fatalf("lib node = %+v", node)
		}
		action, ok := findActionForNode(res.Plan, node.NodeID)
		if !ok || action.Action != ActionRemove || action.Phase != phaseRemove || !action.RequiresElevation ||
			!action.TTYRequired || action.HoldPkg || len(action.Prerequisites) != 0 {
			t.Fatalf("lib action = %+v", action)
		}
		if len(res.Selection.Candidates) != 1 || res.Selection.Candidates[0].Classification != orphan.CategorySeed {
			t.Fatalf("selection candidates = %+v", res.Selection.Candidates)
		}
	})

	t.Run("R02 dependency closure no-op", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		app.Depends = []orphan.Dependency{{Name: "lib"}}
		lib := orphanTestPkg("lib", orphan.ReasonDependency)
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app, lib}, syncNames: []string{"app", "lib"}, dryRun: true,
		})
		res := mustOrphanResolution(t, req, input)
		if len(res.Plan.Nodes) != 0 || len(res.Plan.Actions) != 0 {
			t.Fatalf("no-op plan has changes: %+v", res.Plan.Nodes)
		}
		if !res.Selection.NoOp || len(res.Selection.Candidates) != 0 {
			t.Fatalf("selection = %+v", res.Selection)
		}
		protected := res.Selection.Protected
		found := false
		for _, p := range protected {
			if p.Name == "lib" {
				found = true
				if !containsString(p.Reasons, "required_by") {
					t.Fatalf("lib protected reasons = %v", p.Reasons)
				}
			}
		}
		if !found {
			t.Fatalf("lib not protected: %+v", protected)
		}
	})

	t.Run("R03 unknown reason blocks", func(t *testing.T) {
		t.Parallel()
		weird := orphanTestPkg("weird", orphan.ReasonUnknown)
		orphanPkg := orphanTestPkg("orphan", orphan.ReasonDependency)
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{weird, orphanPkg}, syncNames: []string{"orphan", "weird"}, dryRun: true,
		})
		_, typed := mustOrphanBlocked(t, req, input)
		if typed.Code() != "policy.refused" || typed.CLICode() != "policy.refused" || typed.ExitCode() != 5 {
			t.Fatalf("R03 error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		if typed.Diagnostic.Details["reason"] != "installed_reason_unknown" || typed.Diagnostic.Details["operation"] != "remove" {
			t.Fatalf("R03 details = %+v", typed.Diagnostic.Details)
		}
		if typed.Diagnostic.Subject != "weird" {
			t.Fatalf("R03 subject = %q", typed.Diagnostic.Subject)
		}
	})

	t.Run("R04 versioned provider selection", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		app.Depends = []orphan.Dependency{{Name: "virt", Constraint: ">=2"}}
		p1 := orphanTestPkg("p1", orphan.ReasonDependency)
		p1.Provides = []orphan.Provision{{Name: "virt", Version: "2.1"}}
		p2 := orphanTestPkg("p2", orphan.ReasonDependency)
		p2.Provides = []orphan.Provision{{Name: "virt", Version: "1.0"}}
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app, p1, p2}, syncNames: []string{"app", "p1", "p2"}, dryRun: true,
		})
		res := mustOrphanResolution(t, req, input)
		if !equalStringSlices(nodeNames(res.Plan), []string{"p2"}) {
			t.Fatalf("nodes = %v, want [p2]", nodeNames(res.Plan))
		}
	})

	t.Run("R05 all satisfiers protected", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		app.Depends = []orphan.Dependency{{Name: "virt"}}
		p1 := orphanTestPkg("p1", orphan.ReasonDependency)
		p1.Provides = []orphan.Provision{{Name: "virt"}}
		p2 := orphanTestPkg("p2", orphan.ReasonDependency)
		p2.Provides = []orphan.Provision{{Name: "virt"}}
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app, p1, p2}, syncNames: []string{"app", "p1", "p2"}, dryRun: true,
		})
		res := mustOrphanResolution(t, req, input)
		if len(res.Plan.Nodes) != 0 {
			t.Fatalf("nodes = %v, want none", nodeNames(res.Plan))
		}
	})

	t.Run("R06 optional protection opt-in", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		app.OptionalDeps = []orphan.OptionalDependency{{Name: "tool", Description: "optional tool"}}
		tool := orphanTestPkg("tool", orphan.ReasonDependency)
		lib := orphanTestPkg("lib", orphan.ReasonDependency)
		spec := orphanFixtureSpec{
			packages: []orphan.Package{app, tool, lib}, syncNames: []string{"app", "lib", "tool"}, dryRun: true,
		}
		req, input := orphanTestBuild(t, spec)
		res := mustOrphanResolution(t, req, input)
		if !equalStringSlices(nodeNames(res.Plan), []string{"lib"}) {
			t.Fatalf("default nodes = %v, want [lib]", nodeNames(res.Plan))
		}
		spec.includeOptional = true
		req, input = orphanTestBuild(t, spec)
		res = mustOrphanResolution(t, req, input)
		if !equalStringSlices(nodeNames(res.Plan), []string{"lib", "tool"}) {
			t.Fatalf("include-optional nodes = %v, want [lib tool]", nodeNames(res.Plan))
		}
	})

	t.Run("R07 seed and cascade", func(t *testing.T) {
		t.Parallel()
		o := orphanTestPkg("O", orphan.ReasonDependency)
		o.Depends = []orphan.Dependency{{Name: "lib"}}
		lib := orphanTestPkg("lib", orphan.ReasonDependency)
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		app.Depends = []orphan.Dependency{{Name: "lib"}}
		extra := orphanTestPkg("extra", orphan.ReasonDependency)
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app, extra, lib, o}, syncNames: []string{"app", "extra", "lib", "O"}, dryRun: true,
		})
		res := mustOrphanResolution(t, req, input)
		if !equalStringSlices(nodeNames(res.Plan), []string{"O", "extra"}) {
			t.Fatalf("with app nodes = %v", nodeNames(res.Plan))
		}
		req, input = orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{extra, lib, o}, syncNames: []string{"extra", "lib", "O"}, dryRun: true,
		})
		res = mustOrphanResolution(t, req, input)
		if !equalStringSlices(nodeNames(res.Plan), []string{"O", "extra", "lib"}) {
			t.Fatalf("without app nodes = %v", nodeNames(res.Plan))
		}
		libNode, _ := findNode(res.Plan, "lib")
		if libNode.OrphanCategory != "cascade" {
			t.Fatalf("lib category = %q, want cascade", libNode.OrphanCategory)
		}
		oNode, _ := findNode(res.Plan, "O")
		if oNode.OrphanCategory != "seed" {
			t.Fatalf("O category = %q, want seed", oNode.OrphanCategory)
		}
	})

	t.Run("R08 cycle classification", func(t *testing.T) {
		t.Parallel()
		a := orphanTestPkg("A", orphan.ReasonDependency)
		a.Depends = []orphan.Dependency{{Name: "B"}}
		b := orphanTestPkg("B", orphan.ReasonDependency)
		b.Depends = []orphan.Dependency{{Name: "A"}}
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{a, b}, syncNames: []string{"A", "B"}, dryRun: true,
		})
		res := mustOrphanResolution(t, req, input)
		if !equalStringSlices(nodeNames(res.Plan), []string{"A", "B"}) {
			t.Fatalf("cycle nodes = %v", nodeNames(res.Plan))
		}
		for _, name := range []string{"A", "B"} {
			node, _ := findNode(res.Plan, name)
			if node.OrphanCategory != "cycle" {
				t.Fatalf("%s category = %q, want cycle", name, node.OrphanCategory)
			}
		}
	})

	t.Run("R09 cycle reachable from explicit", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		app.Depends = []orphan.Dependency{{Name: "A"}}
		a := orphanTestPkg("A", orphan.ReasonDependency)
		a.Depends = []orphan.Dependency{{Name: "B"}}
		b := orphanTestPkg("B", orphan.ReasonDependency)
		b.Depends = []orphan.Dependency{{Name: "A"}}
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app, a, b}, syncNames: []string{"app", "A", "B"}, dryRun: true,
		})
		res := mustOrphanResolution(t, req, input)
		if len(res.Plan.Nodes) != 0 {
			t.Fatalf("nodes = %v, want none", nodeNames(res.Plan))
		}
	})

	t.Run("R10 hold protection", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		foobar := orphanTestPkg("foobar", orphan.ReasonDependency)
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app, foobar}, syncNames: []string{"app", "foobar"},
			holdPkg: []string{"foo*"}, dryRun: true,
		})
		res := mustOrphanResolution(t, req, input)
		if len(res.Plan.Nodes) != 0 {
			t.Fatalf("held candidate selected: %v", nodeNames(res.Plan))
		}
		if !equalStringSlices(res.Selection.HoldExclusions, []string{"foobar"}) {
			t.Fatalf("hold exclusions = %v", res.Selection.HoldExclusions)
		}
	})

	t.Run("R11 keep closure", func(t *testing.T) {
		t.Parallel()
		reqpkg := orphanTestPkg("reqpkg", orphan.ReasonDependency)
		reqpkg.Depends = []orphan.Dependency{{Name: "sub"}}
		sub := orphanTestPkg("sub", orphan.ReasonDependency)
		orphanPkg := orphanTestPkg("orphan", orphan.ReasonDependency)
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages:  []orphan.Package{orphanPkg, reqpkg, sub},
			syncNames: []string{"orphan", "reqpkg", "sub"}, keep: []string{"reqpkg"}, dryRun: true,
		})
		res := mustOrphanResolution(t, req, input)
		if !equalStringSlices(nodeNames(res.Plan), []string{"orphan"}) {
			t.Fatalf("nodes = %v, want [orphan]", nodeNames(res.Plan))
		}
	})

	t.Run("R12 foreign default and opt-in", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		app.Depends = []orphan.Dependency{{Name: "foreign-needed"}}
		foreignDep := orphanTestPkg("foreign-dep", orphan.ReasonDependency)
		foreignNeeded := orphanTestPkg("foreign-needed", orphan.ReasonDependency)
		native := orphanTestPkg("native-orphan", orphan.ReasonDependency)
		spec := orphanFixtureSpec{
			packages:  []orphan.Package{app, foreignDep, foreignNeeded, native},
			syncNames: []string{"app", "native-orphan"}, dryRun: true,
		}
		req, input := orphanTestBuild(t, spec)
		res := mustOrphanResolution(t, req, input)
		if !equalStringSlices(nodeNames(res.Plan), []string{"native-orphan"}) {
			t.Fatalf("default nodes = %v", nodeNames(res.Plan))
		}
		spec.includeForeign = true
		req, input = orphanTestBuild(t, spec)
		res = mustOrphanResolution(t, req, input)
		if !equalStringSlices(nodeNames(res.Plan), []string{"foreign-dep", "native-orphan"}) {
			t.Fatalf("include-foreign nodes = %v", nodeNames(res.Plan))
		}
	})

	t.Run("R13 literal-name locality", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		same := orphanTestPkg("same-name", orphan.ReasonDependency)
		same.Version = "2-1"
		dropped := orphanTestPkg("dropped", orphan.ReasonDependency)
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app, dropped, same}, syncNames: []string{"app", "same-name"}, dryRun: true,
		})
		res := mustOrphanResolution(t, req, input)
		if !equalStringSlices(nodeNames(res.Plan), []string{"same-name"}) {
			t.Fatalf("nodes = %v, want [same-name]", nodeNames(res.Plan))
		}
	})

	t.Run("R14 soname provision reach", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		app.Depends = []orphan.Dependency{{Name: "old"}}
		old := orphanTestPkg("old", orphan.ReasonDependency)
		app2 := orphanTestPkg("app2", orphan.ReasonExplicit)
		app2.Depends = []orphan.Dependency{{Name: "libfoo.so", Constraint: "=1-64"}}
		libfoo := orphanTestPkg("libfoo", orphan.ReasonDependency)
		libfoo.Provides = []orphan.Provision{{Name: "libfoo.so", Version: "1-64"}}
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app, app2, libfoo, old}, syncNames: []string{"app", "app2", "libfoo", "old"}, dryRun: true,
		})
		res := mustOrphanResolution(t, req, input)
		if len(res.Plan.Nodes) != 0 {
			t.Fatalf("nodes = %v, want none", nodeNames(res.Plan))
		}
	})

	t.Run("R15 R16 R17 protected sweep", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		app.Depends = []orphan.Dependency{{Name: "dep"}, {Name: "explicit-dep"}}
		dep := orphanTestPkg("dep", orphan.ReasonDependency)
		dep.BackupFiles = []orphan.BackupFile{{Path: "/etc/dep.conf", State: "modified"}}
		explicitDep := orphanTestPkg("explicit-dep", orphan.ReasonExplicit)
		keeper := orphanTestPkg("keeper", orphan.ReasonExplicit)
		keeper.OptionalDeps = []orphan.OptionalDependency{{Name: "dep", Description: "optional feature"}}
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages:  []orphan.Package{app, dep, explicitDep, keeper},
			syncNames: []string{"app", "dep", "explicit-dep", "keeper"}, dryRun: true,
		})
		res := mustOrphanResolution(t, req, input)
		if len(res.Plan.Nodes) != 0 {
			t.Fatalf("nodes = %v, want none", nodeNames(res.Plan))
		}
	})

	t.Run("R20 self-provides seed and self-dependency blocker", func(t *testing.T) {
		t.Parallel()
		selfprov := orphanTestPkg("selfprov", orphan.ReasonDependency)
		selfprov.Provides = []orphan.Provision{{Name: "selfprov"}}
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{selfprov}, syncNames: []string{"selfprov"}, dryRun: true,
		})
		res := mustOrphanResolution(t, req, input)
		if !equalStringSlices(nodeNames(res.Plan), []string{"selfprov"}) {
			t.Fatalf("selfprov nodes = %v", nodeNames(res.Plan))
		}
		selfdep := orphanTestPkg("selfdep", orphan.ReasonDependency)
		selfdep.Depends = []orphan.Dependency{{Name: "selfdep"}}
		req, input = orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{selfdep}, syncNames: []string{"selfdep"}, dryRun: true,
		})
		_, typed := mustOrphanBlocked(t, req, input)
		if typed.Code() != "policy.refused" || typed.Diagnostic.Details["reason"] != "installed_metadata_invalid" {
			t.Fatalf("self-dependency error = %+v", typed.Diagnostic)
		}
	})
}

func containsString(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

func TestZeroTargetOrphanRequest(t *testing.T) {
	t.Parallel()
	app := orphanTestPkg("app", orphan.ReasonExplicit)
	req, input := orphanTestBuild(t, orphanFixtureSpec{
		packages: []orphan.Package{app}, syncNames: []string{"app"}, dryRun: true,
	})
	res := mustOrphanResolution(t, req, input)
	if len(res.Plan.Nodes) != 0 || len(res.Plan.Actions) != 0 {
		t.Fatalf("zero-target plan has nodes/actions: %+v %+v", res.Plan.Nodes, res.Plan.Actions)
	}
	if len(res.Plan.Diagnostics) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", res.Plan.Diagnostics)
	}
	if res.Plan.PlanDigest != mustOrphanResolution(t, req, input).Plan.PlanDigest {
		t.Fatal("zero-target plan digest is not deterministic")
	}
	if _, err := ParseRequest(OperationRemove, nil, ParseOptions{}); err == nil {
		t.Fatal("ordinary remove zero targets unexpectedly accepted")
	} else {
		typed := expectTypedError(t, err)
		if typed.Code() != "usage.missing_argument" || typed.ExitCode() != 2 {
			t.Fatalf("ordinary zero-target error = (%s,%d)", typed.Code(), typed.ExitCode())
		}
	}
}

func TestOrphanErrorMappingAndFailureClosed(t *testing.T) {
	t.Parallel()

	t.Run("missing keep", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		lib := orphanTestPkg("lib", orphan.ReasonDependency)
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app, lib}, syncNames: []string{"app", "lib"},
			keep: []string{"zed", "aaa"}, dryRun: true,
		})
		_, typed := mustOrphanBlocked(t, req, input)
		if typed.Code() != "planner.package.not_found" || typed.CLICode() != "package.not_found" || typed.ExitCode() != 4 {
			t.Fatalf("missing keep error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		if typed.Diagnostic.Details["operation"] != "remove" {
			t.Fatalf("details operation = %+v", typed.Diagnostic.Details)
		}
		targets, ok := typed.Diagnostic.Details["targets"].([]string)
		if !ok || !equalStringSlices(targets, []string{"aaa", "zed"}) {
			t.Fatalf("details targets = %#v", typed.Diagnostic.Details["targets"])
		}
	})

	t.Run("root override denied", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app}, syncNames: []string{"app"}, dryRun: true,
		})
		input.Config.Root.RootPath = "/mnt/alt"
		_, typed := mustOrphanBlocked(t, req, input)
		if typed.Code() != "policy.root_override_denied" || typed.CLICode() != "policy.root_override_denied" || typed.ExitCode() != 5 {
			t.Fatalf("root override error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		if len(typed.Diagnostic.Details) != 2 || typed.Diagnostic.Details["operation"] != "remove" || typed.Diagnostic.Details["reason"] != "alternate_root_unsupported" {
			t.Fatalf("root override details = %+v", typed.Diagnostic.Details)
		}

		// Real invocation must use the same orphan root override mapping rather
		// than the ordinary ALTERNATE_ROOT diagnostic details.
		reqReal, inputReal := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app}, syncNames: []string{"app"}, dryRun: false,
		})
		inputReal.Config.Root.RootPath = "/mnt/alt"
		_, typed = mustOrphanBlocked(t, reqReal, inputReal)
		if typed.Code() != "policy.root_override_denied" || typed.CLICode() != "policy.root_override_denied" || typed.ExitCode() != 5 {
			t.Fatalf("real root override error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		if len(typed.Diagnostic.Details) != 2 || typed.Diagnostic.Details["operation"] != "remove" || typed.Diagnostic.Details["reason"] != "alternate_root_unsupported" {
			t.Fatalf("real root override details = %+v", typed.Diagnostic.Details)
		}
	})

	t.Run("non-host root kind denied", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app}, syncNames: []string{"app"}, dryRun: true,
		})
		input.Config.Root.Kind = "ALTERNATE_ROOT"
		_, typed := mustOrphanBlocked(t, req, input)
		if typed.Code() != "policy.root_override_denied" || typed.ExitCode() != 5 {
			t.Fatalf("root kind error = (%s,%d)", typed.Code(), typed.ExitCode())
		}
	})

	t.Run("config syntax failures", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app}, syncNames: []string{"app"}, dryRun: true,
		})
		input.Config.Architecture = ""
		_, typed := mustOrphanBlocked(t, req, input)
		if typed.Code() != "config.syntax" || typed.CLICode() != "config.syntax" || typed.ExitCode() != 3 {
			t.Fatalf("arch error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}

		req, input = orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app}, syncNames: []string{"app"}, dryRun: true,
		})
		input.Config.Root.DBPath = "relative/path"
		_, typed = mustOrphanBlocked(t, req, input)
		if typed.Code() != "config.syntax" || typed.ExitCode() != 3 {
			t.Fatalf("dbpath error = (%s,%d)", typed.Code(), typed.ExitCode())
		}
	})

	t.Run("policy mismatch and identity mismatches", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		lib := orphanTestPkg("lib", orphan.ReasonDependency)
		baseSpec := orphanFixtureSpec{
			packages: []orphan.Package{app, lib}, syncNames: []string{"app", "lib"}, dryRun: true,
		}
		cases := []struct {
			name   string
			mutate func(*Input)
		}{
			{"policy mismatch", func(in *Input) { in.Orphan.Policy.IncludeOptional = true }},
			{"installed snapshot mismatch", func(in *Input) { in.Installed.SnapshotID = "sha256:deadbeef" }},
			{"catalog snapshot mismatch", func(in *Input) { in.Catalog.SnapshotID = "sha256:deadbeef" }},
			{"installed candidate version mismatch", func(in *Input) {
				for i := range in.Installed.Packages {
					if in.Installed.Packages[i].Name == "lib" {
						in.Installed.Packages[i].Version = "9.9-9"
					}
				}
			}},
			{"installed candidate reason mismatch", func(in *Input) {
				for i := range in.Installed.Packages {
					if in.Installed.Packages[i].Name == "lib" {
						in.Installed.Packages[i].Reason = "explicit"
					}
				}
			}},
			{"installed candidate arch mismatch", func(in *Input) {
				for i := range in.Installed.Packages {
					if in.Installed.Packages[i].Name == "lib" {
						in.Installed.Packages[i].Arch = "aarch64"
					}
				}
			}},
			{"missing orphan context", func(in *Input) { in.Orphan = nil }},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				req, input := orphanTestBuild(t, baseSpec)
				tc.mutate(&input)
				_, typed := mustOrphanBlocked(t, req, input)
				if typed.Code() != "internal.invariant" || typed.CLICode() != "runtime.error" || typed.ExitCode() != 1 {
					t.Fatalf("%s error = (%s,%s,%d)", tc.name, typed.Code(), typed.CLICode(), typed.ExitCode())
				}
			})
		}
	})

	t.Run("malformed installed metadata", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		lib := orphanTestPkg("lib", orphan.ReasonDependency)
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app, lib}, syncNames: []string{"app", "lib"}, dryRun: true,
		})
		input.Orphan.Snapshot.Packages[1].Version = "bad version"
		_, typed := mustOrphanBlocked(t, req, input)
		if typed.Code() != "policy.refused" || typed.CLICode() != "policy.refused" || typed.ExitCode() != 5 {
			t.Fatalf("malformed metadata error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		if typed.Diagnostic.Details["reason"] != "installed_metadata_invalid" {
			t.Fatalf("malformed details = %+v", typed.Diagnostic.Details)
		}
	})

	t.Run("orphan context supplied for ordinary remove", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app}, syncNames: []string{"app"}, dryRun: true,
		})
		ordinaryReq := mustRequest(t, OperationRemove, []string{"app"}, ParseOptions{DryRun: true})
		_, typed := mustOrphanBlocked(t, ordinaryReq, input)
		if typed.Code() != "internal.invariant" || typed.CLICode() != "runtime.error" || typed.ExitCode() != 1 {
			t.Fatalf("ordinary+orphan context error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		_ = req
	})
}

func TestDiagnosticFromOrphanErrorMappings(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		err     *orphan.Error
		code    string
		cliCode string
		exit    int
		reason  string
		subj    string
	}{
		{"metadata", &orphan.Error{Code: "policy.refused", Reason: "installed_metadata_invalid", Subject: "lib"}, "policy.refused", "policy.refused", 5, "installed_metadata_invalid", "lib"},
		{"reason unknown", &orphan.Error{Code: "policy.refused", Reason: "installed_reason_unknown", Subject: "weird"}, "policy.refused", "policy.refused", 5, "installed_reason_unknown", "weird"},
		{"dependency preservation", &orphan.Error{Code: "policy.refused", Reason: "dependency_preservation_failed"}, "policy.refused", "policy.refused", 5, "dependency_preservation_failed", ""},
		{"graph limit", &orphan.Error{Code: "policy.refused", Reason: "graph_limit_exceeded"}, "policy.refused", "policy.refused", 5, "graph_limit_exceeded", ""},
		{"target limit", &orphan.Error{Code: "policy.refused", Reason: "target_limit_exceeded"}, "policy.refused", "policy.refused", 5, "target_limit_exceeded", ""},
		{"invalid hold", &orphan.Error{Code: "config.syntax", Reason: "invalid_holdpkg_pattern", Field: "HoldPkg"}, "config.syntax", "config.syntax", 3, "invalid_holdpkg_pattern", ""},
		{"unsupported hold", &orphan.Error{Code: "config.syntax", Reason: "unsupported_holdpkg_pattern", Field: "HoldPkg"}, "config.syntax", "config.syntax", 3, "unsupported_holdpkg_pattern", ""},
		{"keep missing", &orphan.Error{Code: "planner.package.not_found", Reason: "keep_not_installed", Details: map[string]any{"targets": []string{"b", "a"}}}, "planner.package.not_found", "package.not_found", 4, "", ""},
		{"hold candidate", &orphan.Error{Code: "planner.hold.refused", Reason: "hold_candidate", Subject: "foo"}, "planner.hold.refused", "policy.holdpkg", 5, "hold_candidate", "foo"},
		{"root override", &orphan.Error{Code: "policy.root_override_denied", Reason: "alternate_root_unsupported"}, "policy.root_override_denied", "policy.root_override_denied", 5, "alternate_root_unsupported", ""},
		{"usage invalid target", &orphan.Error{Code: "usage.invalid_target", Reason: "invalid_target", Details: map[string]any{"option": "--keep", "value_index": 1}}, "usage.invalid_target", "usage.invalid_target", 2, "", ""},
		{"unknown code", &orphan.Error{Code: "weird.code", Reason: "unknown"}, "internal.invariant", "runtime.error", 1, "unknown", ""},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			diag := diagnosticFromOrphanError(tc.err)
			if diag.Severity != severityError || diag.Code != tc.code || diag.Stage != stageResolve {
				t.Fatalf("diag = %+v", diag)
			}
			hint := HintForDiagnostic(diag)
			if hint.CLICode != tc.cliCode || hint.ExitCode != tc.exit {
				t.Fatalf("hint = %+v, want %s/%d", hint, tc.cliCode, tc.exit)
			}
			if tc.err.Details != nil && tc.err.Code == "planner.package.not_found" {
				targets, _ := diag.Details["targets"].([]string)
				if !equalStringSlices(targets, []string{"a", "b"}) || diag.Details["operation"] != "remove" {
					t.Fatalf("missing keep details = %+v", diag.Details)
				}
			} else if tc.reason != "" && diag.Details["reason"] != tc.reason {
				t.Fatalf("details reason = %+v, want %s", diag.Details, tc.reason)
			}
			if tc.subj != "" && diag.Subject != tc.subj {
				t.Fatalf("subject = %q, want %q", diag.Subject, tc.subj)
			}
			if strings.Contains(diag.Message, "\x00") {
				t.Fatal("diagnostic contains raw control bytes")
			}
		})
	}
}

func TestOrphanPlanHoldPkgParity(t *testing.T) {
	t.Parallel()
	patterns := []struct {
		pattern string
		held    bool
	}{
		{"foo*", true},
		{"foo?", false},
		{"f?obar", true},
		{"[a-f]oobar", true},
		{"[!a-f]oobar", false},
		{"*bar", true},
	}
	for _, tc := range patterns {
		tc := tc
		t.Run(tc.pattern, func(t *testing.T) {
			t.Parallel()
			app := orphanTestPkg("app", orphan.ReasonExplicit)
			foobar := orphanTestPkg("foobar", orphan.ReasonDependency)
			req, input := orphanTestBuild(t, orphanFixtureSpec{
				packages: []orphan.Package{app, foobar}, syncNames: []string{"app", "foobar"},
				holdPkg: []string{tc.pattern}, dryRun: true,
			})
			res := mustOrphanResolution(t, req, input)
			selected := len(res.Plan.Nodes) == 1
			if selected == tc.held {
				t.Fatalf("pattern %q: selected=%v held=%v", tc.pattern, selected, tc.held)
			}
		})
	}

	unsupported := []string{"foo\\*", "[^a]", "[]", "[z-a]", "[[:alpha:]]", strings.Repeat("a", 257)}
	for _, pattern := range unsupported {
		pattern := pattern
		t.Run("unsupported_"+pattern[:minInt(len(pattern), 8)], func(t *testing.T) {
			t.Parallel()
			app := orphanTestPkg("app", orphan.ReasonExplicit)
			foobar := orphanTestPkg("foobar", orphan.ReasonDependency)
			req, input := orphanTestBuild(t, orphanFixtureSpec{
				packages: []orphan.Package{app, foobar}, syncNames: []string{"app", "foobar"}, dryRun: true,
			})
			input.Config.HoldPkg = []string{pattern}
			input.Orphan.Snapshot.HoldPkg = []string{pattern}
			_, typed := mustOrphanBlocked(t, req, input)
			if typed.Code() != "config.syntax" || typed.CLICode() != "config.syntax" || typed.ExitCode() != 3 {
				t.Fatalf("unsupported pattern %q error = (%s,%s,%d)", pattern, typed.Code(), typed.CLICode(), typed.ExitCode())
			}
			reason, _ := typed.Diagnostic.Details["reason"].(string)
			if reason != "invalid_holdpkg_pattern" && reason != "unsupported_holdpkg_pattern" {
				t.Fatalf("pattern %q reason = %q", pattern, reason)
			}
		})
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

type orphanGoldenFile struct {
	Schema     string                      `json:"schema"`
	Provenance map[string]any              `json:"provenance"`
	Cases      map[string]orphanGoldenCase `json:"cases"`
}

type orphanGoldenCase struct {
	RequestDigest string `json:"request_digest"`
	ContextDigest string `json:"context_digest"`
	PlanDigest    string `json:"plan_digest"`
	CanonicalHash string `json:"canonical_plan_sha256,omitempty"`
	SelectionJSON string `json:"selection_output_json,omitempty"`
	Note          string `json:"note,omitempty"`
}

func loadOrphanGoldens(t *testing.T) orphanGoldenFile {
	t.Helper()
	path := filepath.Join("testdata", "orphans", "golden_digests.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden fixtures: %v", err)
	}
	var goldens orphanGoldenFile
	if err := json.Unmarshal(data, &goldens); err != nil {
		t.Fatalf("decode golden fixtures: %v", err)
	}
	if goldens.Schema != "pscku.orphan.golden.v1" || len(goldens.Provenance) == 0 || len(goldens.Cases) == 0 {
		t.Fatalf("invalid golden fixture metadata: %+v", goldens)
	}
	return goldens
}

func TestOrphanPlanGoldenDigests(t *testing.T) {
	t.Parallel()
	goldens := loadOrphanGoldens(t)
	buildCases := map[string]func(t *testing.T) (Request, Input){
		"orphan_plan": func(t *testing.T) (Request, Input) {
			app := orphanTestPkg("app", orphan.ReasonExplicit)
			lib := orphanTestPkg("lib", orphan.ReasonDependency)
			return orphanTestBuild(t, orphanFixtureSpec{
				packages: []orphan.Package{app, lib}, syncNames: []string{"app", "lib"}, dryRun: true,
			})
		},
		"orphan_plan_include_foreign": func(t *testing.T) (Request, Input) {
			app := orphanTestPkg("app", orphan.ReasonExplicit)
			app.Depends = []orphan.Dependency{{Name: "foreign-needed"}}
			foreignDep := orphanTestPkg("foreign-dep", orphan.ReasonDependency)
			foreignNeeded := orphanTestPkg("foreign-needed", orphan.ReasonDependency)
			native := orphanTestPkg("native-orphan", orphan.ReasonDependency)
			return orphanTestBuild(t, orphanFixtureSpec{
				packages:       []orphan.Package{app, foreignDep, foreignNeeded, native},
				syncNames:      []string{"app", "native-orphan"},
				includeForeign: true, dryRun: true,
			})
		},
		"orphan_plan_keep": func(t *testing.T) (Request, Input) {
			reqpkg := orphanTestPkg("reqpkg", orphan.ReasonDependency)
			reqpkg.Depends = []orphan.Dependency{{Name: "sub"}}
			sub := orphanTestPkg("sub", orphan.ReasonDependency)
			orphanPkg := orphanTestPkg("orphan", orphan.ReasonDependency)
			return orphanTestBuild(t, orphanFixtureSpec{
				packages:  []orphan.Package{orphanPkg, reqpkg, sub},
				syncNames: []string{"orphan", "reqpkg", "sub"}, keep: []string{"reqpkg"}, dryRun: true,
			})
		},
		"orphan_plan_noop": func(t *testing.T) (Request, Input) {
			app := orphanTestPkg("app", orphan.ReasonExplicit)
			app.Depends = []orphan.Dependency{{Name: "lib"}}
			lib := orphanTestPkg("lib", orphan.ReasonDependency)
			return orphanTestBuild(t, orphanFixtureSpec{
				packages: []orphan.Package{app, lib}, syncNames: []string{"app", "lib"}, dryRun: true,
			})
		},
		"domain_separation_orphan_lib": func(t *testing.T) (Request, Input) {
			lib := orphanTestPkg("lib", orphan.ReasonDependency)
			return orphanTestBuild(t, orphanFixtureSpec{
				packages: []orphan.Package{lib}, syncNames: []string{"lib"}, dryRun: true,
			})
		},
		"domain_separation_ordinary_lib": func(t *testing.T) (Request, Input) {
			input := fixtureInput(nil, []InstalledPackage{
				{Name: "lib", Version: "1.0-1", Arch: "x86_64", SourceClass: "LOCAL"},
			})
			input.Config = orphanBaseConfig()
			req := mustRequest(t, OperationRemove, []string{"lib"}, ParseOptions{DryRun: true})
			return req, input
		},
		"ordinary_remove_legacy": func(t *testing.T) (Request, Input) {
			cfg := baseConfig()
			cfg.HoldPkg = []string{"held*"}
			input := fixtureInput(nil, []InstalledPackage{
				{Name: "heldpkg", Version: "1.0-1", Arch: "x86_64", SourceClass: "LOCAL"},
				{Name: "normal", Version: "2.0-1", Arch: "x86_64", SourceClass: "LOCAL"},
			})
			input.Config = cfg
			req := mustRequest(t, OperationRemove, []string{"heldpkg", "normal"}, ParseOptions{DryRun: true})
			return req, input
		},
	}
	for name, builder := range buildCases {
		name, builder := name, builder
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			expected, ok := goldens.Cases[name]
			if !ok {
				t.Fatalf("golden case %q missing", name)
			}
			req, input := builder(t)
			reqDigest, err := RequestDigest(req)
			if err != nil {
				t.Fatal(err)
			}
			ctxDigest, err := ContextDigest(input)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := Resolve(req, input)
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			canonical, err := CanonicalPlanBytes(*plan)
			if err != nil {
				t.Fatal(err)
			}
			canonicalHash := hashBytes(canonical)
			if reqDigest != expected.RequestDigest {
				t.Errorf("request digest = %s, want %s", reqDigest, expected.RequestDigest)
			}
			if ctxDigest != expected.ContextDigest {
				t.Errorf("context digest = %s, want %s", ctxDigest, expected.ContextDigest)
			}
			if plan.PlanDigest != expected.PlanDigest {
				t.Errorf("plan digest = %s, want %s", plan.PlanDigest, expected.PlanDigest)
			}
			if expected.CanonicalHash != "" && canonicalHash != expected.CanonicalHash {
				t.Errorf("canonical plan hash = %s, want %s", canonicalHash, expected.CanonicalHash)
			}
			if strings.HasPrefix(name, "orphan") || strings.HasPrefix(name, "domain_separation_orphan") {
				if !strings.Contains(string(canonical), `"orphan_category"`) && plan.Status == PlanResolved && len(plan.Nodes) > 0 {
					t.Errorf("orphan canonical plan missing orphan_category: %s", canonical)
				}
			}
			if strings.HasPrefix(name, "ordinary") || strings.HasPrefix(name, "domain_separation_ordinary") {
				for _, forbidden := range []string{"orphan_category", `"selection"`, `"orphan"`} {
					if strings.Contains(string(canonical), forbidden) {
						t.Errorf("ordinary canonical plan contains %q: %s", forbidden, canonical)
					}
				}
			}
		})
	}
}

func TestOrphanResolveOrphanOrdinaryCompatibility(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	cfg.HoldPkg = []string{"held*"}
	input := fixtureInput(nil, []InstalledPackage{
		{Name: "heldpkg", Version: "1.0-1", Arch: "x86_64", SourceClass: "LOCAL"},
		{Name: "normal", Version: "2.0-1", Arch: "x86_64", SourceClass: "LOCAL"},
	})
	input.Config = cfg
	req := mustRequest(t, OperationRemove, []string{"heldpkg", "normal"}, ParseOptions{DryRun: true})
	plan, err := Resolve(req, input)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	res, err := ResolveOrphan(req, input)
	if err != nil {
		t.Fatalf("ResolveOrphan ordinary: %v", err)
	}
	if res.Selection != nil {
		t.Fatal("ordinary ResolveOrphan returned non-nil selection")
	}
	if res.Plan == nil || res.Plan.PlanDigest != plan.PlanDigest {
		t.Fatalf("ResolveOrphan plan mismatch: %+v vs %+v", res.Plan, plan)
	}
	if strings.Contains(string(mustJSON(t, req)), `"selection"`) {
		t.Fatal("ordinary request JSON includes selection field")
	}
	if strings.Contains(string(mustJSON(t, res.Plan.Nodes[0])), "orphan_category") {
		t.Fatal("ordinary node JSON includes orphan_category field")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestOrphanInvariantOnCorruptOrphanContext(t *testing.T) {
	t.Parallel()
	app := orphanTestPkg("app", orphan.ReasonExplicit)
	req, input := orphanTestBuild(t, orphanFixtureSpec{
		packages: []orphan.Package{app}, syncNames: []string{"app"}, dryRun: true,
	})
	input.Orphan.Snapshot.Schema = "bad.schema"
	_, typed := mustOrphanBlocked(t, req, input)
	if typed.Code() != "policy.refused" || typed.ExitCode() != 5 {
		t.Fatalf("corrupt context error = (%s,%d)", typed.Code(), typed.ExitCode())
	}
}

func TestOrphanBuildHelpers(t *testing.T) {
	t.Parallel()
	pkg := orphanTestPkg("lib", orphan.ReasonDependency)
	pkg.Depends = []orphan.Dependency{{Name: "base", Constraint: ">=1"}}
	pkg.Provides = []orphan.Provision{{Name: "virt", Version: "2"}, {Name: "plain"}}
	snapshot := orphan.Snapshot{
		Schema:            orphan.SchemaSnapshot,
		Packages:          []orphan.Package{pkg},
		SyncNames:         []string{"lib"},
		Repositories:      []string{"core"},
		HoldPkg:           []string{},
		Architecture:      []string{"x86_64"},
		DBPath:            "/var/lib/pacman",
		ConfigFingerprint: "sha256:cfg",
		RootFingerprint:   "sha256:root",
	}
	policy := orphan.Policy{Keep: []string{}}
	state, err := BuildOrphanInstalledState(snapshot, policy)
	if err != nil {
		t.Fatalf("BuildOrphanInstalledState: %v", err)
	}
	digest, err := orphan.SnapshotDigest(snapshot, policy)
	if err != nil {
		t.Fatal(err)
	}
	if state.SnapshotID != digest {
		t.Fatalf("SnapshotID = %s, want %s", state.SnapshotID, digest)
	}
	if len(state.Packages) != 1 {
		t.Fatalf("packages = %+v", state.Packages)
	}
	inst := state.Packages[0]
	if inst.Name != "lib" || inst.Version != "1.0-1" || inst.Arch != "x86_64" ||
		inst.Reason != "dependency" || inst.SourceClass != "LOCAL" || inst.SourceID != "" {
		t.Fatalf("installed package = %+v", inst)
	}
	if !equalStringSlices(inst.Provides, []string{"virt=2", "plain"}) {
		t.Fatalf("provides = %v", inst.Provides)
	}
	if len(inst.Depends) != 1 || inst.Depends[0].Name != "base" || inst.Depends[0].Constraint != ">=1" {
		t.Fatalf("depends = %+v", inst.Depends)
	}
	if inst.Conflicts != nil || inst.Replaces != nil {
		t.Fatalf("conflicts/replaces should be nil: %+v", inst)
	}
	cfg := orphanBaseConfig()
	cfg.OfficialRepos = []Repo{{Name: "core"}, {Name: "extra"}}
	catalog := BuildOrphanCatalog(cfg, digest, true)
	if catalog.SnapshotID != digest || catalog.AcquisitionMode != "OFFLINE" || !catalog.Offline ||
		catalog.MissingMetadata || catalog.Stale || len(catalog.Packages) != 0 {
		t.Fatalf("catalog = %+v", catalog)
	}
	if len(catalog.Sources) != 2 || catalog.Sources[0].ID != "core" || catalog.Sources[0].State != SourceValid || catalog.Sources[1].ID != "extra" {
		t.Fatalf("catalog sources = %+v", catalog.Sources)
	}
	online := BuildOrphanCatalog(cfg, digest, false)
	if online.AcquisitionMode != "ONLINE" || online.Offline {
		t.Fatalf("online catalog = %+v", online)
	}

	var oe *orphan.Error
	if _, err := BuildOrphanInstalledState(orphan.Snapshot{}, orphan.Policy{}); !errors.As(err, &oe) {
		t.Fatalf("invalid snapshot error = %T %v", err, err)
	}
}
