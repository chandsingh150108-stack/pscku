package plannerbridge

import (
	"errors"
	"sort"
	"testing"

	"pscku/internal/orphan"
)

// This file intentionally defines an independent fixture builder for the
// v0.5 orphan plannerbridge tests. It does not call the existing orphan test
// helpers so expectations stay derived from the design contracts.

type v05IndepSpec struct {
	packages          []orphan.Package
	syncNames         []string
	repositories      []string
	holdPkg           []string
	architecture      string
	configFingerprint string
	dbPath            string
	includeForeign    bool
	includeOptional   bool
	keep              []string
	dryRun            bool
	offline           bool
	catalogOffline    bool
}

func v05IndepPkg(name string, reason orphan.InstallReason) orphan.Package {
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

func v05IndepBaseConfig() ResolvedConfig {
	cfg := ResolvedConfig{
		Schema: "pscku.config.planner.v1",
		OfficialRepos: []Repo{
			{Name: "core", Usage: []string{"All"}},
			{Name: "extra", Usage: []string{"All"}},
		},
		Architecture:         "x86_64",
		AllowedArchitectures: []string{"x86_64"},
		Root: RootIdentity{
			Kind:               "HOST",
			RootPath:           "/",
			DBPath:             "/var/lib/pacman",
			CacheDir:           "/var/cache/pacman/pkg",
			DBLockPath:         "/var/lib/pacman/db.lck",
			HookDirs:           []string{"/etc/pacman.d/hooks"},
			AllowsHostMutation: true,
		},
		Keyring: KeyringIdentity{
			GPGDir:         "/etc/pacman.d/gnupg",
			KeyringVersion: "v05-independent",
		},
		ConfigFingerprint: "sha256:indep-config-v1",
	}
	cfg.Root.RootFingerprint = cfg.Root.Fingerprint()
	return cfg
}

func v05IndepSortedUnique(values []string) []string {
	out := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func v05IndepDefaultSpec() v05IndepSpec {
	app := v05IndepPkg("app", orphan.ReasonExplicit)
	app.Depends = []orphan.Dependency{{Name: "lib", Constraint: ">=1"}}
	lib := v05IndepPkg("lib", orphan.ReasonDependency)
	lib.BackupFiles = []orphan.BackupFile{{Path: "/etc/lib.conf", State: "modified"}}
	lib2 := v05IndepPkg("lib2", orphan.ReasonDependency)
	return v05IndepSpec{
		packages:  []orphan.Package{app, lib, lib2},
		syncNames: []string{"app", "lib", "lib2"},
		dryRun:    true,
	}
}

func v05IndepSpecPkg(spec *v05IndepSpec, name string) *orphan.Package {
	for i := range spec.packages {
		if spec.packages[i].Name == name {
			return &spec.packages[i]
		}
	}
	return nil
}

func v05IndepSpecRenamePkg(spec *v05IndepSpec, oldName, newName string) {
	for i := range spec.packages {
		if spec.packages[i].Name == oldName {
			spec.packages[i].Name = newName
			break
		}
	}
	for i := range spec.syncNames {
		if spec.syncNames[i] == oldName {
			spec.syncNames[i] = newName
		}
	}
}

func v05IndepSpecRemovePkg(spec *v05IndepSpec, name string) {
	kept := make([]orphan.Package, 0, len(spec.packages))
	for _, pkg := range spec.packages {
		if pkg.Name != name {
			kept = append(kept, pkg)
		}
	}
	spec.packages = kept
	sync := make([]string, 0, len(spec.syncNames))
	for _, n := range spec.syncNames {
		if n != name {
			sync = append(sync, n)
		}
	}
	spec.syncNames = sync
}

func v05IndepBuild(t *testing.T, spec v05IndepSpec) (Request, Input) {
	t.Helper()
	cfg := v05IndepBaseConfig()
	if spec.architecture != "" {
		cfg.Architecture = spec.architecture
		cfg.AllowedArchitectures = []string{spec.architecture}
	}
	if spec.configFingerprint != "" {
		cfg.ConfigFingerprint = spec.configFingerprint
	}
	if spec.dbPath != "" {
		cfg.Root.DBPath = spec.dbPath
		cfg.Root.DBLockPath = spec.dbPath + "/db.lck"
	}
	if len(spec.repositories) > 0 {
		repos := make([]Repo, 0, len(spec.repositories))
		for _, name := range spec.repositories {
			repos = append(repos, Repo{Name: name, Usage: []string{"All"}})
		}
		cfg.OfficialRepos = repos
	}
	cfg.HoldPkg = v05IndepSortedUnique(spec.holdPkg)
	cfg.Root.RootFingerprint = cfg.Root.Fingerprint()

	packages := append([]orphan.Package(nil), spec.packages...)
	for i := range packages {
		if packages[i].Version == "" {
			packages[i].Version = "1.0-1"
		}
		if packages[i].Arch == "" {
			packages[i].Arch = "x86_64"
		}
		if packages[i].Depends == nil {
			packages[i].Depends = []orphan.Dependency{}
		}
		if packages[i].OptionalDeps == nil {
			packages[i].OptionalDeps = []orphan.OptionalDependency{}
		}
		if packages[i].Provides == nil {
			packages[i].Provides = []orphan.Provision{}
		}
		if packages[i].BackupFiles == nil {
			packages[i].BackupFiles = []orphan.BackupFile{}
		}
	}
	sort.SliceStable(packages, func(i, j int) bool { return packages[i].Name < packages[j].Name })

	repositories := make([]string, 0, len(cfg.OfficialRepos))
	for _, repo := range cfg.OfficialRepos {
		repositories = append(repositories, repo.Name)
	}
	syncNames := v05IndepSortedUnique(spec.syncNames)
	holdPkg := v05IndepSortedUnique(spec.holdPkg)
	keep := v05IndepSortedUnique(spec.keep)
	snapshot := orphan.Snapshot{
		Schema:            orphan.SchemaSnapshot,
		Packages:          packages,
		SyncNames:         syncNames,
		Repositories:      repositories,
		HoldPkg:           holdPkg,
		Architecture:      []string{cfg.Architecture},
		DBPath:            cfg.Root.DBPath,
		ConfigFingerprint: cfg.ConfigFingerprint,
		RootFingerprint:   cfg.Root.Fingerprint(),
	}
	policy := orphan.Policy{
		IncludeForeign:  spec.includeForeign,
		IncludeOptional: spec.includeOptional,
		Keep:            keep,
	}
	installed, err := BuildOrphanInstalledState(snapshot, policy)
	if err != nil {
		t.Fatalf("BuildOrphanInstalledState fixture: %v", err)
	}
	catalogOffline := spec.catalogOffline || spec.offline || cfg.Offline
	catalog := BuildOrphanCatalog(cfg, installed.SnapshotID, catalogOffline)
	req := Request{
		Schema:    SchemaRequest,
		Operation: OperationRemove,
		Targets:   []TargetSpec{},
		DryRun:    spec.dryRun,
		Offline:   spec.offline,
		Selection: &SelectionSpec{
			Mode: SelectionModeOrphans,
			Orphans: OrphanOptions{
				IncludeForeign:  spec.includeForeign,
				IncludeOptional: spec.includeOptional,
				Keep:            append([]string{}, keep...),
			},
		},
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

func v05IndepRefreshDerived(t *testing.T, input *Input) {
	t.Helper()
	if input == nil || input.Orphan == nil {
		t.Fatal("refresh derived requires orphan context")
	}
	policy, err := orphan.NormalizePolicy(input.Orphan.Policy)
	if err != nil {
		t.Fatalf("NormalizePolicy: %v", err)
	}
	input.Orphan.Policy = policy
	installed, err := BuildOrphanInstalledState(input.Orphan.Snapshot, policy)
	if err != nil {
		t.Fatalf("BuildOrphanInstalledState: %v", err)
	}
	offline := input.Config.Offline || input.Catalog.Offline
	input.Installed = installed
	input.Catalog = BuildOrphanCatalog(input.Config, installed.SnapshotID, offline)
}

func v05IndepTriple(t *testing.T, req Request, input Input) (string, string, *Plan, []byte) {
	t.Helper()
	reqDigest, err := RequestDigest(req)
	if err != nil {
		t.Fatalf("RequestDigest: %v", err)
	}
	ctxDigest, err := ContextDigest(input)
	if err != nil {
		t.Fatalf("ContextDigest: %v", err)
	}
	plan, err := Resolve(req, input)
	if err != nil {
		t.Fatalf("Resolve failed: %v (plan=%+v)", err, plan)
	}
	if plan == nil || plan.Status != PlanResolved {
		t.Fatalf("Resolve plan = %+v, want RESOLVED", plan)
	}
	canonical, err := CanonicalPlanBytes(*plan)
	if err != nil {
		t.Fatalf("CanonicalPlanBytes: %v", err)
	}
	return reqDigest, ctxDigest, plan, canonical
}

func v05IndepResolveOrphan(t *testing.T, req Request, input Input) OrphanResolution {
	t.Helper()
	res, err := ResolveOrphan(req, input)
	if err != nil {
		t.Fatalf("ResolveOrphan unexpected error: %v (plan=%+v)", err, res.Plan)
	}
	if res.Plan == nil || res.Plan.Status != PlanResolved {
		t.Fatalf("ResolveOrphan plan = %+v, want RESOLVED", res.Plan)
	}
	if res.Selection == nil {
		t.Fatal("ResolveOrphan returned nil selection for a resolved orphan plan")
	}
	return res
}

func v05IndepBlocked(t *testing.T, req Request, input Input) (*Plan, *TypedError) {
	t.Helper()
	res, err := ResolveOrphan(req, input)
	if err == nil {
		t.Fatalf("ResolveOrphan unexpectedly succeeded: plan=%+v selection=%+v", res.Plan, res.Selection)
	}
	var typed *TypedError
	if !errors.As(err, &typed) {
		t.Fatalf("error type = %T, want *TypedError (%v)", err, err)
	}
	if res.Plan == nil || res.Plan.Status != PlanBlocked {
		t.Fatalf("blocked plan = %+v, want BLOCKED", res.Plan)
	}
	if len(res.Plan.Nodes) != 0 || len(res.Plan.Actions) != 0 {
		t.Fatalf("blocked plan has executable content: nodes=%+v actions=%+v", res.Plan.Nodes, res.Plan.Actions)
	}
	if res.Selection != nil {
		t.Fatalf("blocked resolution returned process selection: %+v", res.Selection)
	}
	if len(res.Plan.Diagnostics) == 0 {
		t.Fatal("blocked plan has no diagnostics")
	}
	return res.Plan, typed
}

func v05IndepTypedError(t *testing.T, err error) *TypedError {
	t.Helper()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var typed *TypedError
	if !errors.As(err, &typed) {
		t.Fatalf("error type = %T, want *TypedError (%v)", err, err)
	}
	return typed
}

func v05IndepEqualStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func v05IndepNodeNames(plan *Plan) []string {
	out := make([]string, 0, len(plan.Nodes))
	for _, node := range plan.Nodes {
		out = append(out, node.Name)
	}
	return out
}

func v05IndepFindNode(plan *Plan, name string) (ResolvedNode, bool) {
	for _, node := range plan.Nodes {
		if node.Name == name {
			return node, true
		}
	}
	return ResolvedNode{}, false
}

func v05IndepFindProtected(sel *orphan.Selection, name string) (orphan.Protected, bool) {
	if sel == nil {
		return orphan.Protected{}, false
	}
	for _, p := range sel.Protected {
		if p.Name == name {
			return p, true
		}
	}
	return orphan.Protected{}, false
}

func v05IndepContainsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func v05IndepRepeatPatterns(count int) []string {
	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		out = append(out, "p"+v05IndepItoa(i))
	}
	return out
}

func v05IndepOverTotalPatternBytes() []string {
	out := make([]string, 0, orphan.MaxHoldPatterns)
	for i := 0; i < orphan.MaxHoldPatterns; i++ {
		prefix := "p" + v05IndepItoa(i)
		out = append(out, prefix+v05IndepRepeat('a', 65-len(prefix)))
	}
	return out
}

func v05IndepItoa(n int) string {
	if n == 0 {
		return "0"
	}
	digits := make([]byte, 0, 4)
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

func v05IndepRepeat(b byte, n int) string {
	if n <= 0 {
		return ""
	}
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return string(out)
}
