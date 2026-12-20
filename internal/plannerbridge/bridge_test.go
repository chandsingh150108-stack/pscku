package plannerbridge

import (
	"errors"
	"strings"
	"testing"

	"pscku/internal/pacmanconf"
	"pscku/internal/planner"
)

func baseConfig() ResolvedConfig {
	return ResolvedConfig{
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
		Keyring: KeyringIdentity{GPGDir: "/etc/pacman.d/gnupg", KeyringVersion: "test"},
	}
}

func fixtureInput(pkgs []Candidate, installed []InstalledPackage) Input {
	return Input{
		Config: baseConfig(),
		Catalog: Catalog{
			SnapshotID:      "snap-1",
			AcquisitionMode: "ONLINE",
			Sources: []SourceSnapshot{
				{ID: "core", State: SourceValid, Revision: "1", VerificationStatus: "signed-verified"},
				{ID: "extra", State: SourceValid, Revision: "1", VerificationStatus: "signed-verified"},
			},
			Packages: pkgs,
		},
		Installed: InstalledState{SnapshotID: "inst-1", Packages: installed},
	}
}

func syncInput() Input {
	return fixtureInput([]Candidate{
		{Repo: "extra", Name: "z-extra", Version: "1.0-1", Arch: "x86_64"},
		{Repo: "core", Name: "app", Version: "1.0-1", Arch: "x86_64", Depends: []planner.Dependency{{Name: "lib", Constraint: ">=1.0"}}},
		{Repo: "core", Name: "lib", Version: "1.0-1", Arch: "x86_64"},
		{Repo: "core", Name: "unused", Version: "1.0-1", Arch: "x86_64"},
	}, []InstalledPackage{
		{Name: "old", Version: "0.9-1", Arch: "x86_64"},
	})
}

func mustRequest(t *testing.T, op Operation, targets []string, opts ParseOptions) Request {
	t.Helper()
	req, err := ParseRequest(op, targets, opts)
	if err != nil {
		t.Fatalf("ParseRequest(%s, %v): %v", op, targets, err)
	}
	return req
}

func mustResolve(t *testing.T, req Request, input Input) *Plan {
	t.Helper()
	plan, err := Resolve(req, input)
	if err != nil {
		t.Fatalf("Resolve unexpected error: %v (diagnostics: %+v)", err, plan.Diagnostics)
	}
	if plan.Status != PlanResolved {
		t.Fatalf("plan status = %s, want RESOLVED", plan.Status)
	}
	return plan
}

func expectTypedError(t *testing.T, err error) *TypedError {
	t.Helper()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var typed *TypedError
	if !errors.As(err, &typed) {
		t.Fatalf("error type = %T, want *TypedError", err)
	}
	return typed
}

func findDiagnostic(diags []Diagnostic, code, severity string) (Diagnostic, bool) {
	for _, diag := range diags {
		if diag.Code == code && (severity == "" || diag.Severity == severity) {
			return diag, true
		}
	}
	return Diagnostic{}, false
}

func findNode(plan *Plan, name string) (ResolvedNode, bool) {
	for _, node := range plan.Nodes {
		if node.Name == name {
			return node, true
		}
	}
	return ResolvedNode{}, false
}

func findActionForNode(plan *Plan, nodeID string) (PlannedAction, bool) {
	for _, action := range plan.Actions {
		for _, id := range action.NodeIDs {
			if id == nodeID {
				return action, true
			}
		}
	}
	return PlannedAction{}, false
}

func nodeNames(plan *Plan) []string {
	out := make([]string, 0, len(plan.Nodes))
	for _, node := range plan.Nodes {
		out = append(out, node.Name)
	}
	return out
}

func equalStrings(a, b []string) bool {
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

func TestParseOperation(t *testing.T) {
	t.Parallel()
	valid := map[string]Operation{
		"install":      OperationInstall,
		"upgrade":      OperationUpgrade,
		"remove":       OperationRemove,
		"full-upgrade": OperationFullUpgrade,
		"FULL_UPGRADE": OperationFullUpgrade,
	}
	for input, want := range valid {
		got, err := ParseOperation(input)
		if err != nil {
			t.Fatalf("ParseOperation(%q) error: %v", input, err)
		}
		if got != want {
			t.Fatalf("ParseOperation(%q) = %q, want %q", input, got, want)
		}
	}
	_, err := ParseOperation("bogus")
	typed := expectTypedError(t, err)
	if typed.Code() != "usage.invalid_argument" || typed.ExitCode() != 2 {
		t.Fatalf("bogus operation typed error = (%s, %d), want usage.invalid_argument exit 2", typed.Code(), typed.ExitCode())
	}
}

func TestParseRequest(t *testing.T) {
	t.Parallel()

	type validCase struct {
		name    string
		op      Operation
		targets []string
		groups  map[string]struct{}
		want    []TargetSpec
	}
	validCases := []validCase{
		{
			name:    "install bare name",
			op:      OperationInstall,
			targets: []string{"foo"},
			want:    []TargetSpec{{Raw: "foo", Name: "foo", Selector: "OFFICIAL", Explicit: true}},
		},
		{
			name:    "install repo qualified",
			op:      OperationInstall,
			targets: []string{"core/foo", "extra/bar"},
			want: []TargetSpec{
				{Raw: "core/foo", Name: "foo", Repo: "core", Selector: "OFFICIAL", Explicit: true},
				{Raw: "extra/bar", Name: "bar", Repo: "extra", Selector: "OFFICIAL", Explicit: true},
			},
		},
		{
			name:    "remove exact names",
			op:      OperationRemove,
			targets: []string{"foo", "bar"},
			want: []TargetSpec{
				{Raw: "foo", Name: "foo", Selector: "OFFICIAL", Explicit: true},
				{Raw: "bar", Name: "bar", Selector: "OFFICIAL", Explicit: true},
			},
		},
		{
			name:    "upgrade installed name",
			op:      OperationUpgrade,
			targets: []string{"foo"},
			want:    []TargetSpec{{Raw: "foo", Name: "foo", Selector: "OFFICIAL", Explicit: true}},
		},
		{
			name: "full upgrade no targets",
			op:   OperationFullUpgrade,
			want: []TargetSpec{},
		},
		{
			name:    "non-group name with groups configured",
			op:      OperationInstall,
			targets: []string{"foo"},
			groups:  map[string]struct{}{"desktop": {}},
			want:    []TargetSpec{{Raw: "foo", Name: "foo", Selector: "OFFICIAL", Explicit: true}},
		},
	}
	for _, tc := range validCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req, err := ParseRequest(tc.op, tc.targets, ParseOptions{Groups: tc.groups, DryRun: true})
			if err != nil {
				t.Fatalf("ParseRequest error: %v", err)
			}
			if req.Schema != SchemaRequest || req.Operation != tc.op || !req.DryRun {
				t.Fatalf("request header = %+v", req)
			}
			if len(req.Targets) != len(tc.want) {
				t.Fatalf("targets = %+v, want %+v", req.Targets, tc.want)
			}
			for i := range tc.want {
				w := tc.want[i]
				g := req.Targets[i]
				if g.Raw != w.Raw || g.Name != w.Name || g.Repo != w.Repo || g.Selector != w.Selector || g.Explicit != w.Explicit {
					t.Fatalf("target[%d] = %+v, want %+v", i, g, w)
				}
			}
		})
	}

	type invalidCase struct {
		name     string
		op       Operation
		targets  []string
		groups   map[string]struct{}
		wantCode string
		wantCLI  string
		wantExit int
	}
	invalidCases := []invalidCase{
		{"install missing target", OperationInstall, nil, nil, "usage.missing_argument", "usage.missing_argument", 2},
		{"full upgrade operand rejected", OperationFullUpgrade, []string{"foo"}, nil, "usage.invalid_argument", "usage.invalid_argument", 2},
		{"empty target", OperationInstall, []string{""}, nil, "usage.invalid_target", "usage.invalid_target", 2},
		{"whitespace", OperationInstall, []string{"a b"}, nil, "usage.invalid_target", "usage.invalid_target", 2},
		{"control byte", OperationInstall, []string{"foo\n"}, nil, "usage.invalid_target", "usage.invalid_target", 2},
		{"non-ascii", OperationInstall, []string{"fóo"}, nil, "usage.invalid_target", "usage.invalid_target", 2},
		{"leading dash option", OperationInstall, []string{"--recursive"}, nil, "usage.invalid_target", "usage.invalid_target", 2},
		{"bare dash", OperationInstall, []string{"-"}, nil, "usage.invalid_target", "usage.invalid_target", 2},
		{"leading dot", OperationInstall, []string{"./foo"}, nil, "usage.invalid_target", "usage.invalid_target", 2},
		{"parent path", OperationInstall, []string{"../foo"}, nil, "usage.invalid_target", "usage.invalid_target", 2},
		{"absolute path", OperationInstall, []string{"/tmp/foo.pkg.tar.zst"}, nil, "usage.invalid_target", "usage.invalid_target", 2},
		{"nested path", OperationInstall, []string{"repo/sub/foo"}, nil, "usage.invalid_target", "usage.invalid_target", 2},
		{"trailing slash", OperationInstall, []string{"repo/"}, nil, "usage.invalid_target", "usage.invalid_target", 2},
		{"backslash path", OperationInstall, []string{"repo\\foo"}, nil, "usage.invalid_target", "usage.invalid_target", 2},
		{"selector colon", OperationInstall, []string{"aur:foo"}, nil, "usage.invalid_target", "usage.invalid_target", 2},
		{"constraint", OperationInstall, []string{"foo>=1.0"}, nil, "planner.constraint.invalid", "usage.invalid_argument", 2},
		{"exact constraint", OperationInstall, []string{"foo=1.0-1"}, nil, "planner.constraint.invalid", "usage.invalid_argument", 2},
		{"group target", OperationInstall, []string{"desktop"}, map[string]struct{}{"desktop": {}}, "usage.invalid_target", "usage.invalid_target", 2},
		{"remove repo qualified", OperationRemove, []string{"core/foo"}, nil, "usage.invalid_target", "usage.invalid_target", 2},
		{"upgrade repo qualified", OperationUpgrade, []string{"core/foo"}, nil, "usage.invalid_target", "usage.invalid_target", 2},
		{"duplicate target", OperationInstall, []string{"foo", "foo"}, nil, "usage.invalid_argument", "usage.invalid_argument", 2},
	}
	for _, tc := range invalidCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseRequest(tc.op, tc.targets, ParseOptions{Groups: tc.groups})
			typed := expectTypedError(t, err)
			if typed.Code() != tc.wantCode {
				t.Fatalf("code = %q, want %q (message: %s)", typed.Code(), tc.wantCode, typed.Diagnostic.Message)
			}
			if typed.CLICode() != tc.wantCLI || typed.ExitCode() != tc.wantExit {
				t.Fatalf("hint = (%q, %d), want (%q, %d)", typed.CLICode(), typed.ExitCode(), tc.wantCLI, tc.wantExit)
			}
		})
	}
}

func TestAdaptPacmanConfig(t *testing.T) {
	t.Parallel()
	input := `[options]
Architecture = x86_64
RootDir = /
DBPath = /var/lib/pacman
CacheDir = /var/cache/pacman/pkg
GPGDir = /etc/pacman.d/gnupg
HookDir = /etc/pacman.d/hooks
IgnorePkg = oldpkg hold-*
IgnoreGroup = oldgroup
HoldPkg = pacman glibc
[core]
Usage = Install Upgrade
SigLevel = Required
[extra]
Usage = Sync Search
`
	parsed, err := pacmanconf.Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("pacmanconf.Parse: %v", err)
	}
	cfg, err := AdaptPacmanConfig(parsed)
	if err != nil {
		t.Fatalf("AdaptPacmanConfig: %v", err)
	}
	if cfg.Architecture != "x86_64" {
		t.Fatalf("architecture = %q", cfg.Architecture)
	}
	if len(cfg.OfficialRepos) != 2 || cfg.OfficialRepos[0].Name != "core" || cfg.OfficialRepos[1].Name != "extra" {
		t.Fatalf("repos = %+v", cfg.OfficialRepos)
	}
	if !equalStrings(cfg.IgnorePkg, []string{"hold-*", "oldpkg"}) {
		t.Fatalf("IgnorePkg = %v", cfg.IgnorePkg)
	}
	if !equalStrings(cfg.IgnoreGroup, []string{"oldgroup"}) {
		t.Fatalf("IgnoreGroup = %v", cfg.IgnoreGroup)
	}
	if !equalStrings(cfg.HoldPkg, []string{"glibc", "pacman"}) {
		t.Fatalf("HoldPkg = %v", cfg.HoldPkg)
	}
	if cfg.Root.RootPath != "/" || cfg.Root.DBPath != "/var/lib/pacman" || cfg.Root.CacheDir != "/var/cache/pacman/pkg" || cfg.Root.DBLockPath != "/var/lib/pacman/db.lck" {
		t.Fatalf("root identity = %+v", cfg.Root)
	}
	if !strings.HasPrefix(cfg.Root.RootFingerprint, "sha256:") || len(cfg.Root.RootFingerprint) != 71 {
		t.Fatalf("root fingerprint = %q", cfg.Root.RootFingerprint)
	}
	if !strings.HasPrefix(cfg.ConfigFingerprint, "sha256:") || cfg.PolicyFingerprint != FixedPolicyFingerprintV1() {
		t.Fatalf("fingerprints = %q / %q", cfg.ConfigFingerprint, cfg.PolicyFingerprint)
	}
	cfg2, err := AdaptPacmanConfig(parsed)
	if err != nil {
		t.Fatalf("second AdaptPacmanConfig: %v", err)
	}
	if cfg2.ConfigFingerprint != cfg.ConfigFingerprint || cfg2.Root.RootFingerprint != cfg.Root.RootFingerprint {
		t.Fatal("config fingerprints are not deterministic")
	}
	if cfg.Root.Fingerprint() != cfg.Root.RootFingerprint {
		t.Fatal("RootIdentity.Fingerprint disagrees with canonical root fingerprint")
	}

	parsed.Options.RootDir = "/mnt/alt"
	altCfg, err := AdaptPacmanConfig(parsed)
	if err != nil {
		t.Fatalf("alt AdaptPacmanConfig: %v", err)
	}
	if altCfg.Root.RootFingerprint == cfg.Root.RootFingerprint {
		t.Fatal("root fingerprint did not change on root drift")
	}

	if _, err := AdaptPacmanConfig(nil); err == nil {
		t.Fatal("nil config accepted")
	}
	missingArch, err := pacmanconf.Parse(strings.NewReader("[options]\nRootDir = /\n[core]\nServer = https://example.invalid/$repo\n"))
	if err != nil {
		t.Fatalf("parse missing arch config: %v", err)
	}
	_, err = AdaptPacmanConfig(missingArch)
	typed := expectTypedError(t, err)
	if typed.Code() != "planner.metadata.invalid" || typed.ExitCode() != 3 {
		t.Fatalf("missing architecture = (%s, %d), want planner.metadata.invalid exit 3", typed.Code(), typed.ExitCode())
	}
}

func TestAdaptersAndVersionWiring(t *testing.T) {
	t.Parallel()

	installed, err := AdaptInstalled(InstalledState{
		SnapshotID: "inst",
		Packages: []InstalledPackage{
			{Name: "zlib", Version: "1.0-1", Arch: "x86_64"},
			{Name: "app", Version: "2.0-1", Arch: "x86_64", Provides: []string{"virt=2.0"}},
		},
	})
	if err != nil {
		t.Fatalf("AdaptInstalled: %v", err)
	}
	if len(installed.Sorted) != 2 || installed.Sorted[0].Name != "app" || installed.Versions["zlib"] != "1.0-1" {
		t.Fatalf("installed adapter = %+v", installed)
	}
	_, err = AdaptInstalled(InstalledState{Packages: []InstalledPackage{{Name: "a", Version: "1"}, {Name: "a", Version: "2"}}})
	typed := expectTypedError(t, err)
	if typed.Code() != "planner.metadata.invalid" {
		t.Fatalf("duplicate installed code = %s", typed.Code())
	}

	cfg := baseConfig()
	adapter, err := AdaptCatalog(cfg, Catalog{
		Packages: []Candidate{
			{Repo: "extra", Name: "foo", Version: "9.0-1", Arch: "x86_64"},
			{Repo: "core", Name: "foo", Version: "1.0-1", Arch: "x86_64"},
			{Repo: "core", Name: "armonly", Version: "1.0-1", Arch: "aarch64"},
		},
	})
	if err != nil {
		t.Fatalf("AdaptCatalog: %v", err)
	}
	if len(adapter.Entries) != 2 || adapter.Entries[0].Package.Source != "core" || adapter.Entries[1].Package.Source != "extra" {
		t.Fatalf("catalog order = %+v", adapter.Entries)
	}
	if adapter.SourcePriority["core"] <= adapter.SourcePriority["extra"] {
		t.Fatalf("source priority = %+v, want core > extra", adapter.SourcePriority)
	}
	if len(adapter.Disallowed) != 1 || adapter.Disallowed[0].Name != "armonly" {
		t.Fatalf("disallowed = %+v", adapter.Disallowed)
	}

	_, err = AdaptCatalog(cfg, Catalog{Packages: []Candidate{
		{Repo: "core", Name: "dup", Version: "1.0", Arch: "x86_64"},
		{Repo: "core", Name: "dup", Version: "2.0", Arch: "x86_64"},
	}})
	typed = expectTypedError(t, err)
	if typed.Code() != "planner.metadata.invalid" || typed.ExitCode() != 3 {
		t.Fatalf("duplicate repo name = (%s, %d), want planner.metadata.invalid exit 3", typed.Code(), typed.ExitCode())
	}
	_, err = AdaptCatalog(cfg, Catalog{Packages: []Candidate{{Repo: "unknown", Name: "foo", Version: "1.0", Arch: "x86_64"}}})
	typed = expectTypedError(t, err)
	if typed.Code() != "planner.source.not_found" || typed.CLICode() != "repository.not_found" {
		t.Fatalf("unknown repo = (%s, %s)", typed.Code(), typed.CLICode())
	}
	_, err = AdaptCatalog(cfg, Catalog{Packages: []Candidate{{Repo: "core", Name: "bad", Version: "1.0", Arch: "x86_64", Provides: []string{"virt>=1"}}}})
	typed = expectTypedError(t, err)
	if typed.Code() != "planner.metadata.invalid" {
		t.Fatalf("bad provide code = %s", typed.Code())
	}

	if CompareVersions("1:1.0-1", "2.0-1") <= 0 {
		t.Fatal("epoch comparison did not use internal/version")
	}
	if CompareVersions("1.5-1", "1.5-2") >= 0 {
		t.Fatal("pkgrel comparison did not use internal/version")
	}
	if !SatisfiesConstraint("1.5-2", ">=1.5") || SatisfiesConstraint("1.5-2", ">1.5") || SatisfiesConstraint("2.0", ">=1.0<2.0") {
		t.Fatal("constraint matching did not use internal/version semantics")
	}

	// Upgrade decision uses vercmp: 1.0-10 is newer than 1.0-2 (and 1.0.10 newer than 1.0.9), not lexical ordering.
	input := fixtureInput([]Candidate{
		{Repo: "core", Name: "foo", Version: "1.0.10-1", Arch: "x86_64"},
	}, []InstalledPackage{{Name: "foo", Version: "1.0.9-1", Arch: "x86_64"}})
	req := mustRequest(t, OperationInstall, []string{"foo"}, ParseOptions{DryRun: true})
	plan := mustResolve(t, req, input)
	node, ok := findNode(plan, "foo")
	if !ok || node.Action != ActionUpgrade || node.ActionComparison != "NEWER" {
		t.Fatalf("upgrade node = %+v, want UPGRADE/NEWER", node)
	}
}

func TestResolveDependenciesProvidersConflictsAndCycles(t *testing.T) {
	t.Parallel()

	t.Run("dependency closure and edge", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput([]Candidate{
			{Repo: "core", Name: "app", Version: "1.0-1", Arch: "x86_64", Depends: []planner.Dependency{{Name: "lib", Constraint: ">=1.0"}}},
			{Repo: "core", Name: "lib", Version: "1.0-1", Arch: "x86_64", Depends: []planner.Dependency{{Name: "base"}}},
			{Repo: "core", Name: "base", Version: "1.0-1", Arch: "x86_64"},
		}, []InstalledPackage{{Name: "base", Version: "1.0-1", Arch: "x86_64"}})
		req := mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: true})
		plan := mustResolve(t, req, input)
		if got := nodeNames(plan); !equalStrings(got, []string{"lib", "app"}) {
			t.Fatalf("node order = %v, want [lib app]", got)
		}
		if !equalStrings(plan.Unchanged, []string{"base"}) {
			t.Fatalf("unchanged = %v, want [base]", plan.Unchanged)
		}
		lib, _ := findNode(plan, "lib")
		app, _ := findNode(plan, "app")
		if len(plan.Edges) != 1 || plan.Edges[0].FromNode != lib.NodeID || plan.Edges[0].ToNode != app.NodeID || plan.Edges[0].SatisfiedVia != viaLiteral {
			t.Fatalf("edges = %+v", plan.Edges)
		}
		action, _ := findActionForNode(plan, app.NodeID)
		if !equalStrings(action.Prerequisites, []string{lib.NodeID}) {
			t.Fatalf("app action prerequisites = %v, want [%s]", action.Prerequisites, lib.NodeID)
		}
		if app.Reason != reasonExplicitTarget || lib.Reason != reasonDependency {
			t.Fatalf("reasons = app:%s lib:%s", app.Reason, lib.Reason)
		}
	})

	t.Run("single virtual provider", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput([]Candidate{
			{Repo: "core", Name: "app", Version: "1.0-1", Arch: "x86_64", Depends: []planner.Dependency{{Name: "virt", Constraint: ">=2.0"}}},
			{Repo: "extra", Name: "alpha", Version: "1.0-1", Arch: "x86_64", Provides: []string{"virt=2.0"}},
		}, nil)
		req := mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: true})
		plan := mustResolve(t, req, input)
		alpha, ok := findNode(plan, "alpha")
		if !ok || alpha.Via != viaProvides || alpha.MatchedProvision != "virt=2.0" {
			t.Fatalf("provider node = %+v", alpha)
		}
		if len(plan.Edges) != 1 || plan.Edges[0].SatisfiedVia != viaProvides || plan.Edges[0].MatchedProvision != "virt=2.0" {
			t.Fatalf("provider edges = %+v", plan.Edges)
		}
	})

	t.Run("provider ambiguity fails choice.required", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput([]Candidate{
			{Repo: "core", Name: "app", Version: "1.0-1", Arch: "x86_64", Depends: []planner.Dependency{{Name: "virt", Constraint: ">=2.0"}}},
			{Repo: "core", Name: "alpha", Version: "1.0-1", Arch: "x86_64", Provides: []string{"virt=2.0"}},
			{Repo: "extra", Name: "beta", Version: "2.0-1", Arch: "x86_64", Provides: []string{"virt=2.0"}},
		}, nil)
		req := mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: true})
		plan, err := Resolve(req, input)
		typed := expectTypedError(t, err)
		if typed.Code() != "planner.provider.ambiguous" || typed.CLICode() != "choice.required" || typed.ExitCode() != 5 {
			t.Fatalf("ambiguity hint = (%s, %s, %d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		if plan == nil || plan.Status != PlanBlocked {
			t.Fatalf("plan = %+v, want blocked plan", plan)
		}
		diag, ok := findDiagnostic(plan.Diagnostics, "planner.provider.ambiguous", severityError)
		if !ok {
			t.Fatalf("diagnostics = %+v", plan.Diagnostics)
		}
		candidates, _ := diag.Details["candidates"].([]string)
		if len(candidates) != 2 {
			t.Fatalf("candidates = %#v, want 2", diag.Details["candidates"])
		}
	})

	t.Run("inner conflict fails policy.refused", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput([]Candidate{
			{Repo: "core", Name: "app", Version: "1.0-1", Arch: "x86_64", Depends: []planner.Dependency{{Name: "lib"}}, Conflicts: []planner.Dependency{{Name: "lib"}}},
			{Repo: "core", Name: "lib", Version: "1.0-1", Arch: "x86_64"},
		}, nil)
		req := mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: true})
		plan, err := Resolve(req, input)
		typed := expectTypedError(t, err)
		if typed.Code() != "planner.conflict.inner" || typed.CLICode() != "policy.refused" || typed.ExitCode() != 5 {
			t.Fatalf("inner conflict hint = (%s, %s, %d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		if plan.Status != PlanBlocked {
			t.Fatalf("plan status = %s", plan.Status)
		}
	})

	t.Run("outer conflict with installed package fails policy.refused", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput([]Candidate{
			{Repo: "core", Name: "app", Version: "1.0-1", Arch: "x86_64", Conflicts: []planner.Dependency{{Name: "old"}}},
		}, []InstalledPackage{{Name: "old", Version: "1.0-1", Arch: "x86_64"}})
		req := mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: true})
		plan, err := Resolve(req, input)
		typed := expectTypedError(t, err)
		if typed.Code() != "planner.conflict.outer" || typed.CLICode() != "policy.refused" || typed.ExitCode() != 5 {
			t.Fatalf("outer conflict hint = (%s, %s, %d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		if plan.Status != PlanBlocked {
			t.Fatalf("plan status = %s", plan.Status)
		}
	})

	t.Run("runtime cycle warns and groups deterministically", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput([]Candidate{
			{Repo: "core", Name: "a", Version: "1.0-1", Arch: "x86_64", Depends: []planner.Dependency{{Name: "b"}}},
			{Repo: "core", Name: "b", Version: "1.0-1", Arch: "x86_64", Depends: []planner.Dependency{{Name: "a"}}},
		}, nil)
		req := mustRequest(t, OperationInstall, []string{"a"}, ParseOptions{DryRun: true})
		plan := mustResolve(t, req, input)
		if got := nodeNames(plan); !equalStrings(got, []string{"a", "b"}) {
			t.Fatalf("cycle node order = %v, want [a b]", got)
		}
		diag, ok := findDiagnostic(plan.Diagnostics, "planner.cycle.runtime", severityWarning)
		if !ok || HintForDiagnostic(diag).ExitCode != 0 {
			t.Fatalf("cycle warning = %+v (found=%v)", diag, ok)
		}
		path, _ := diag.Details["cycle_path"].([]string)
		if len(path) < 3 || path[0] != "a" || path[len(path)-1] != "a" {
			t.Fatalf("cycle path = %v, want canonical closed path starting at a", path)
		}
		if len(plan.Groups) != 1 || !plan.Groups[0].Cyclic || !equalStrings(plan.Groups[0].CycleMembers, []string{"a", "b"}) {
			t.Fatalf("groups = %+v", plan.Groups)
		}
	})

	t.Run("missing explicit target and missing dependency", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput([]Candidate{
			{Repo: "core", Name: "app", Version: "1.0-1", Arch: "x86_64", Depends: []planner.Dependency{{Name: "missing"}}},
		}, nil)
		req := mustRequest(t, OperationInstall, []string{"nope"}, ParseOptions{DryRun: true})
		_, err := Resolve(req, input)
		typed := expectTypedError(t, err)
		if typed.Code() != "planner.package.not_found" || typed.CLICode() != "package.not_found" || typed.ExitCode() != 4 {
			t.Fatalf("missing target hint = (%s, %s, %d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		req = mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: true})
		_, err = Resolve(req, input)
		typed = expectTypedError(t, err)
		if typed.Code() != "planner.dependency.missing" || typed.CLICode() != "dependency.unresolved" || typed.ExitCode() != 4 {
			t.Fatalf("missing dependency hint = (%s, %s, %d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
	})

	t.Run("source ordering beats version", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput([]Candidate{
			{Repo: "extra", Name: "foo", Version: "9.0-1", Arch: "x86_64"},
			{Repo: "core", Name: "foo", Version: "1.0-1", Arch: "x86_64"},
		}, nil)
		req := mustRequest(t, OperationInstall, []string{"foo"}, ParseOptions{DryRun: true})
		plan := mustResolve(t, req, input)
		node, _ := findNode(plan, "foo")
		if node.SourceID != "core" || node.Version != "1.0-1" {
			t.Fatalf("selected node = %+v, want core 1.0-1", node)
		}
	})

	t.Run("repo qualified target selects requested repo", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput([]Candidate{
			{Repo: "core", Name: "foo", Version: "1.0-1", Arch: "x86_64"},
			{Repo: "extra", Name: "foo", Version: "2.0-1", Arch: "x86_64"},
		}, nil)
		req := mustRequest(t, OperationInstall, []string{"extra/foo"}, ParseOptions{DryRun: true})
		plan := mustResolve(t, req, input)
		node, _ := findNode(plan, "foo")
		if node.SourceID != "extra" || node.SelectionReason != selectionExplicitSelect {
			t.Fatalf("qualified node = %+v", node)
		}
		req = mustRequest(t, OperationInstall, []string{"unknown/foo"}, ParseOptions{DryRun: true})
		_, err := Resolve(req, input)
		typed := expectTypedError(t, err)
		if typed.Code() != "planner.source.not_found" || typed.CLICode() != "repository.not_found" || typed.ExitCode() != 4 {
			t.Fatalf("unknown repo hint = (%s, %s, %d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
	})

	t.Run("wrong architecture explicit target blocks", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput([]Candidate{
			{Repo: "core", Name: "armonly", Version: "1.0-1", Arch: "aarch64"},
		}, nil)
		req := mustRequest(t, OperationInstall, []string{"armonly"}, ParseOptions{DryRun: true})
		_, err := Resolve(req, input)
		typed := expectTypedError(t, err)
		if typed.Code() != "planner.arch.invalid" || typed.CLICode() != "source.unavailable" || typed.ExitCode() != 3 {
			t.Fatalf("arch hint = (%s, %s, %d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
	})

	t.Run("ignore policy explicit fails and dependency skip warns", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput([]Candidate{
			{Repo: "core", Name: "badapp", Version: "1.0-1", Arch: "x86_64"},
			{Repo: "core", Name: "app", Version: "1.0-1", Arch: "x86_64", Depends: []planner.Dependency{{Name: "lib"}}},
			{Repo: "core", Name: "lib", Version: "1.0-1", Arch: "x86_64"},
		}, nil)
		input.Config.IgnorePkg = []string{"bad*", "lib"}
		req := mustRequest(t, OperationInstall, []string{"badapp"}, ParseOptions{DryRun: true})
		_, err := Resolve(req, input)
		typed := expectTypedError(t, err)
		if typed.Code() != "planner.policy.ignored_explicit" || typed.CLICode() != "policy.refused" || typed.ExitCode() != 5 {
			t.Fatalf("ignored explicit hint = (%s, %s, %d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		req = mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: true})
		plan, err := Resolve(req, input)
		typed = expectTypedError(t, err)
		if typed.Code() != "planner.dependency.missing" {
			t.Fatalf("ignored dependency error = %s", typed.Code())
		}
		if _, ok := findDiagnostic(plan.Diagnostics, "planner.dependency.ignored", severityWarning); !ok {
			t.Fatalf("missing ignored warning: %+v", plan.Diagnostics)
		}
	})
}

func TestPlanDigestStabilityAndDrift(t *testing.T) {
	t.Parallel()
	req := mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: true})
	baseInput := syncInput()
	basePlan, err := Resolve(req, baseInput)
	if err != nil {
		t.Fatalf("base Resolve: %v", err)
	}
	if !strings.HasPrefix(basePlan.PlanDigest, "sha256:") || len(basePlan.PlanDigest) != 71 {
		t.Fatalf("plan digest = %q", basePlan.PlanDigest)
	}
	if basePlan.AuthorizesHostMutation {
		t.Fatal("dry-run plan must not authorize host mutation")
	}
	canonical, err := CanonicalPlanBytes(*basePlan)
	if err != nil {
		t.Fatalf("CanonicalPlanBytes: %v", err)
	}
	if strings.Contains(string(canonical), "plan_digest") {
		t.Fatalf("canonical plan encoding includes plan_digest field: %s", canonical)
	}
	digest, err := ComputePlanDigest(*basePlan)
	if err != nil || digest != basePlan.PlanDigest {
		t.Fatalf("ComputePlanDigest = (%q, %v), want %q", digest, err, basePlan.PlanDigest)
	}

	// Repeating resolution yields identical digests.
	again, err := Resolve(req, syncInput())
	if err != nil {
		t.Fatalf("repeat Resolve: %v", err)
	}
	if again.PlanDigest != basePlan.PlanDigest || again.ContextDigest != basePlan.ContextDigest || again.RequestDigest != basePlan.RequestDigest {
		t.Fatalf("digest instability: again=%+v base=%+v", again, basePlan)
	}

	// Input slice ordering is canonicalized.
	reordered := syncInput()
	for i, j := 0, len(reordered.Catalog.Packages)-1; i < j; i, j = i+1, j-1 {
		reordered.Catalog.Packages[i], reordered.Catalog.Packages[j] = reordered.Catalog.Packages[j], reordered.Catalog.Packages[i]
	}
	reordered.Catalog.Sources[0], reordered.Catalog.Sources[1] = reordered.Catalog.Sources[1], reordered.Catalog.Sources[0]
	reordered.Installed.Packages = append(reordered.Installed.Packages, InstalledPackage{Name: "aaa-extra", Version: "1.0-1", Arch: "x86_64"})
	// Keep installed contents identical to base by appending to base too.
	baseInputWithInstalled := syncInput()
	baseInputWithInstalled.Installed.Packages = append(baseInputWithInstalled.Installed.Packages, InstalledPackage{Name: "aaa-extra", Version: "1.0-1", Arch: "x86_64"})
	baseRenamed, err := Resolve(req, baseInputWithInstalled)
	if err != nil {
		t.Fatalf("base with installed: %v", err)
	}
	reorderedPlan, err := Resolve(req, reordered)
	if err != nil {
		t.Fatalf("reordered Resolve: %v", err)
	}
	if reorderedPlan.PlanDigest != baseRenamed.PlanDigest {
		t.Fatal("plan digest changed when input slices were reordered")
	}

	// Request digest responds to semantic request changes.
	reqOffline := mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: true, Offline: true})
	reqDigest, err := RequestDigest(req)
	if err != nil {
		t.Fatalf("RequestDigest: %v", err)
	}
	reqOfflineDigest, err := RequestDigest(reqOffline)
	if err != nil {
		t.Fatalf("RequestDigest offline: %v", err)
	}
	if reqDigest == reqOfflineDigest {
		t.Fatal("request digest did not change for offline flag")
	}

	drifts := []struct {
		name   string
		mutate func(*Input)
	}{
		{"config holdpkg", func(in *Input) { in.Config.HoldPkg = []string{"glibc"} }},
		{"config ignorepkg unrelated", func(in *Input) { in.Config.IgnorePkg = []string{"nomatch*"} }},
		{"config fingerprint", func(in *Input) { in.Config.ConfigFingerprint = "sha256:deadbeef" }},
		{"catalog snapshot id", func(in *Input) { in.Catalog.SnapshotID = "snap-2" }},
		{"catalog source revision", func(in *Input) { in.Catalog.Sources[0].Revision = "2" }},
		{"catalog unselected candidate", func(in *Input) {
			for i := range in.Catalog.Packages {
				if in.Catalog.Packages[i].Name == "unused" {
					in.Catalog.Packages[i].Version = "2.0-1"
				}
			}
		}},
		{"installed snapshot id", func(in *Input) { in.Installed.SnapshotID = "inst-2" }},
		{"installed extra package", func(in *Input) {
			in.Installed.Packages = append(in.Installed.Packages, InstalledPackage{Name: "extra-installed", Version: "1.0-1", Arch: "x86_64"})
		}},
		{"installed package version", func(in *Input) { in.Installed.Packages[0].Version = "1.0-1" }},
		{"root path", func(in *Input) { in.Config.Root.RootPath = "/alt" }},
		{"root db path", func(in *Input) { in.Config.Root.DBPath = "/alt/var/lib/pacman" }},
		{"root cache path", func(in *Input) { in.Config.Root.CacheDir = "/alt/cache" }},
		{"root lock path", func(in *Input) { in.Config.Root.DBLockPath = "/alt/db.lck" }},
		{"catalog root", func(in *Input) { in.Catalog.Root = RootIdentity{Kind: "HOST", RootPath: "/snapshot-root"} }},
	}
	for _, tc := range drifts {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mutated := syncInput()
			tc.mutate(&mutated)
			plan, err := Resolve(req, mutated)
			if err != nil {
				t.Fatalf("mutated Resolve error: %v", err)
			}
			if plan.ContextDigest == basePlan.ContextDigest {
				t.Fatal("context digest did not change on drift")
			}
			if plan.PlanDigest == basePlan.PlanDigest {
				t.Fatal("plan digest did not change on drift")
			}
		})
	}
}

func TestOfflineStaleGatesAndHooks(t *testing.T) {
	t.Parallel()

	t.Run("offline real mutation refused", func(t *testing.T) {
		t.Parallel()
		input := syncInput()
		req := mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{Offline: true})
		plan, err := Resolve(req, input)
		typed := expectTypedError(t, err)
		if typed.Code() != "offline.refused" || typed.CLICode() != "offline.refused" || typed.ExitCode() != 3 {
			t.Fatalf("offline refusal hint = (%s, %s, %d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		if plan == nil || plan.Status != PlanBlocked || plan.AuthorizesHostMutation {
			t.Fatalf("blocked offline plan = %+v", plan)
		}
	})

	t.Run("offline dry-run uses cached metadata", func(t *testing.T) {
		t.Parallel()
		input := syncInput()
		req := mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: true, Offline: true})
		plan := mustResolve(t, req, input)
		if !plan.Offline || !plan.Staleness.Offline || plan.AuthorizesHostMutation {
			t.Fatalf("offline dry-run plan = %+v", plan)
		}
	})

	t.Run("offline dry-run missing metadata blocks", func(t *testing.T) {
		t.Parallel()
		input := syncInput()
		input.Catalog.MissingMetadata = true
		req := mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: true, Offline: true})
		_, err := Resolve(req, input)
		typed := expectTypedError(t, err)
		if typed.Code() != "offline.metadata_unavailable" || typed.ExitCode() != 3 {
			t.Fatalf("offline metadata hint = (%s, %d)", typed.Code(), typed.ExitCode())
		}
	})

	t.Run("stale catalog blocks install plan", func(t *testing.T) {
		t.Parallel()
		input := syncInput()
		input.Catalog.Stale = true
		input.Catalog.StaleReason = "STALENESS_EXCEEDED"
		req := mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: true})
		_, err := Resolve(req, input)
		typed := expectTypedError(t, err)
		if typed.Code() != "planner.source.stale" || typed.CLICode() != "source.unavailable" || typed.ExitCode() != 3 {
			t.Fatalf("stale catalog hint = (%s, %s, %d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
	})

	t.Run("stale catalog warns for full-upgrade dry-run", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput([]Candidate{
			{Repo: "core", Name: "app", Version: "2.0-1", Arch: "x86_64"},
		}, []InstalledPackage{{Name: "app", Version: "1.0-1", Arch: "x86_64"}})
		input.Catalog.Stale = true
		input.Catalog.StaleReason = "OLD_SYNC_DB"
		req := mustRequest(t, OperationFullUpgrade, nil, ParseOptions{DryRun: true})
		plan := mustResolve(t, req, input)
		diag, ok := findDiagnostic(plan.Diagnostics, "planner.source.stale", severityWarning)
		if !ok {
			t.Fatalf("missing stale warning: %+v", plan.Diagnostics)
		}
		if HintForDiagnostic(diag).ExitCode != 0 {
			t.Fatalf("stale warning hint = %+v", HintForDiagnostic(diag))
		}
		if !plan.Staleness.Stale || !equalStrings(plan.Staleness.Reasons, []string{"OLD_SYNC_DB"}) {
			t.Fatalf("staleness = %+v", plan.Staleness)
		}
		node, ok := findNode(plan, "app")
		if !ok || node.Action != ActionUpgrade || node.Reason != reasonSysupgrade {
			t.Fatalf("full-upgrade node = %+v", node)
		}
	})

	t.Run("stale source snapshot blocks install", func(t *testing.T) {
		t.Parallel()
		input := syncInput()
		input.Catalog.Sources[0].State = SourceStale
		input.Catalog.Sources[0].StaleReason = "REFRESH_FAILED"
		req := mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: true})
		_, err := Resolve(req, input)
		typed := expectTypedError(t, err)
		if typed.Code() != "planner.source.stale" || typed.ExitCode() != 3 {
			t.Fatalf("stale source hint = (%s, %d)", typed.Code(), typed.ExitCode())
		}
	})

	t.Run("unresolved operation blocks mutation but warns dry-run", func(t *testing.T) {
		t.Parallel()
		input := syncInput()
		input.UnresolvedOperations = []UnresolvedOperation{{OperationID: "op-1", Classification: "PARTIAL"}}
		req := mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: false})
		_, err := Resolve(req, input)
		typed := expectTypedError(t, err)
		if typed.Code() != "planner.recovery.unresolved_operation" || typed.CLICode() != "state.unresolved_operation" || typed.ExitCode() != 5 {
			t.Fatalf("unresolved hint = (%s, %s, %d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		req = mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: true})
		plan := mustResolve(t, req, input)
		diag, ok := findDiagnostic(plan.Diagnostics, "planner.recovery.unresolved_operation", severityWarning)
		if !ok || HintForDiagnostic(diag).ExitCode != 0 {
			t.Fatalf("dry-run unresolved warning = %+v (found=%v)", diag, ok)
		}
	})

	t.Run("gate hooks are evaluated", func(t *testing.T) {
		t.Parallel()
		input := syncInput()
		offlineCalled, staleCalled := false, false
		input.Hooks.Offline = func(req Request, in Input) []Diagnostic {
			offlineCalled = true
			return []Diagnostic{newDiagnostic(severityWarning, "custom.offline", "resolve", "hook offline warning", "", nil, "hint", "none")}
		}
		input.Hooks.Stale = func(req Request, in Input) []Diagnostic {
			staleCalled = true
			return []Diagnostic{newDiagnostic(severityWarning, "custom.stale", "resolve", "hook stale warning", "", nil, "hint", "none")}
		}
		req := mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: true})
		plan := mustResolve(t, req, input)
		if !offlineCalled || !staleCalled {
			t.Fatalf("hooks called = offline:%v stale:%v", offlineCalled, staleCalled)
		}
		if _, ok := findDiagnostic(plan.Diagnostics, "custom.offline", severityWarning); !ok {
			t.Fatal("offline hook diagnostic missing")
		}
		if _, ok := findDiagnostic(plan.Diagnostics, "custom.stale", severityWarning); !ok {
			t.Fatal("stale hook diagnostic missing")
		}
	})

	t.Run("alternate root denies mutation and stays read-only", func(t *testing.T) {
		t.Parallel()
		input := syncInput()
		input.Config.Root.Kind = "ALTERNATE_ROOT"
		input.Config.Root.AllowsHostMutation = false
		req := mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: false})
		_, err := Resolve(req, input)
		typed := expectTypedError(t, err)
		if typed.Code() != "policy.root_override_denied" || typed.ExitCode() != 5 {
			t.Fatalf("alternate root mutation hint = (%s, %d)", typed.Code(), typed.ExitCode())
		}
		req = mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: true})
		plan := mustResolve(t, req, input)
		if plan.AuthorizesHostMutation || plan.RootIdentity.Kind != "ALTERNATE_ROOT" {
			t.Fatalf("alternate root dry-run plan = %+v", plan)
		}
	})
}

func TestHoldPkgRemovalOnly(t *testing.T) {
	t.Parallel()

	t.Run("interactive held removal warns and flags", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput(nil, []InstalledPackage{{Name: "heldpkg", Version: "1.0-1", Arch: "x86_64"}})
		input.Config.HoldPkg = []string{"held*", "pkg"}
		req := mustRequest(t, OperationRemove, []string{"heldpkg"}, ParseOptions{DryRun: true})
		plan := mustResolve(t, req, input)
		diag, ok := findDiagnostic(plan.Diagnostics, "planner.hold.target", severityWarning)
		if !ok || HintForDiagnostic(diag).ExitCode != 0 {
			t.Fatalf("hold warning = %+v (found=%v)", diag, ok)
		}
		if !plan.HoldPkg {
			t.Fatal("plan HoldPkg flag is false")
		}
		node, ok := findNode(plan, "heldpkg")
		if !ok || node.Action != ActionRemove {
			t.Fatalf("remove node = %+v", node)
		}
		action, ok := findActionForNode(plan, node.NodeID)
		if !ok || !action.HoldPkg || action.Action != ActionRemove || action.Phase != phaseRemove {
			t.Fatalf("held action = %+v", action)
		}
	})

	t.Run("noninteractive held removal refuses", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput(nil, []InstalledPackage{{Name: "heldpkg", Version: "1.0-1", Arch: "x86_64"}})
		input.Config.HoldPkg = []string{"held*"}
		req := mustRequest(t, OperationRemove, []string{"heldpkg"}, ParseOptions{DryRun: false, NonInteractive: true})
		plan, err := Resolve(req, input)
		typed := expectTypedError(t, err)
		if typed.Code() != "planner.hold.refused" || typed.CLICode() != "policy.holdpkg" || typed.ExitCode() != 5 {
			t.Fatalf("held refusal hint = (%s, %s, %d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		if plan == nil || plan.Status != PlanBlocked || !plan.HoldPkg {
			t.Fatalf("blocked held plan = %+v", plan)
		}
	})

	t.Run("non-held removal has no hold warning", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput(nil, []InstalledPackage{
			{Name: "heldpkg", Version: "1.0-1", Arch: "x86_64"},
			{Name: "normal", Version: "1.0-1", Arch: "x86_64"},
		})
		input.Config.HoldPkg = []string{"held*"}
		req := mustRequest(t, OperationRemove, []string{"normal"}, ParseOptions{DryRun: true})
		plan := mustResolve(t, req, input)
		if _, ok := findDiagnostic(plan.Diagnostics, "planner.hold.target", ""); ok {
			t.Fatalf("unexpected hold warning: %+v", plan.Diagnostics)
		}
		if plan.HoldPkg {
			t.Fatal("plan HoldPkg flag set for non-held removal")
		}
		node, _ := findNode(plan, "normal")
		action, _ := findActionForNode(plan, node.NodeID)
		if action.HoldPkg {
			t.Fatal("action HoldPkg flag set for non-held removal")
		}
	})

	t.Run("missing removal target is typed not found", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput(nil, []InstalledPackage{{Name: "heldpkg", Version: "1.0-1", Arch: "x86_64"}})
		req := mustRequest(t, OperationRemove, []string{"missing"}, ParseOptions{DryRun: true})
		plan, err := Resolve(req, input)
		typed := expectTypedError(t, err)
		if typed.Code() != "planner.package.not_found" || typed.CLICode() != "package.not_found" || typed.ExitCode() != 4 {
			t.Fatalf("missing remove hint = (%s, %s, %d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		if plan.Status != PlanBlocked {
			t.Fatalf("plan status = %s", plan.Status)
		}
	})

	t.Run("HoldPkg does not affect install targets", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput([]Candidate{
			{Repo: "core", Name: "heldpkg", Version: "1.0-1", Arch: "x86_64"},
		}, nil)
		input.Config.HoldPkg = []string{"held*"}
		req := mustRequest(t, OperationInstall, []string{"heldpkg"}, ParseOptions{DryRun: true})
		plan := mustResolve(t, req, input)
		if _, ok := findDiagnostic(plan.Diagnostics, "planner.hold.target", ""); ok {
			t.Fatalf("install emitted hold warning: %+v", plan.Diagnostics)
		}
		if plan.HoldPkg {
			t.Fatal("install plan set HoldPkg flag")
		}
		node, ok := findNode(plan, "heldpkg")
		if !ok || node.Action != ActionInstall {
			t.Fatalf("install node = %+v", node)
		}
		action, _ := findActionForNode(plan, node.NodeID)
		if action.HoldPkg || action.Action != ActionInstall {
			t.Fatalf("install action = %+v", action)
		}
	})

	t.Run("HoldPkg does not affect dependency resolution", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput([]Candidate{
			{Repo: "core", Name: "app", Version: "1.0-1", Arch: "x86_64", Depends: []planner.Dependency{{Name: "heldpkg"}}},
			{Repo: "core", Name: "heldpkg", Version: "1.0-1", Arch: "x86_64"},
		}, nil)
		input.Config.HoldPkg = []string{"held*"}
		req := mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: true})
		plan := mustResolve(t, req, input)
		if _, ok := findDiagnostic(plan.Diagnostics, "planner.hold.target", ""); ok {
			t.Fatalf("dependency emitted hold warning: %+v", plan.Diagnostics)
		}
		if _, ok := findNode(plan, "heldpkg"); !ok {
			t.Fatalf("held dependency was not resolved: %+v", plan.Nodes)
		}
		if plan.HoldPkg {
			t.Fatal("dependency plan set HoldPkg flag")
		}
	})
}

func TestConvertPlannerErrorAndMappings(t *testing.T) {
	t.Parallel()

	mappingCases := []struct {
		code    string
		cliCode string
		exit    int
		family  string
	}{
		{"usage.invalid_target", "usage.invalid_target", 2, "usage"},
		{"planner.input.invalid_name", "usage.invalid_target", 2, "usage"},
		{"planner.constraint.invalid", "usage.invalid_argument", 2, "usage"},
		{"planner.metadata.invalid", "source.unavailable", 3, "environment"},
		{"planner.source.stale", "source.unavailable", 3, "environment"},
		{"planner.external.metadata_unavailable", "policy.metadata_unavailable", 5, "policy"},
		{"planner.source.not_found", "repository.not_found", 4, "not_found"},
		{"planner.package.not_found", "package.not_found", 4, "not_found"},
		{"planner.dependency.missing", "dependency.unresolved", 4, "not_found"},
		{"planner.policy.ignored_explicit", "policy.refused", 5, "policy"},
		{"planner.hold.refused", "policy.holdpkg", 5, "policy"},
		{"planner.provider.ambiguous", "choice.required", 5, "policy"},
		{"planner.conflict.inner", "policy.refused", 5, "policy"},
		{"planner.conflict.outer", "policy.refused", 5, "policy"},
		{"planner.cycle.build", "policy.refused", 5, "policy"},
		{"planner.action.downgrade_unsupported", "policy.refused", 5, "policy"},
		{"planner.plan.stale", "plan.stale", 5, "policy"},
		{"planner.review.required", "review.required", 5, "policy"},
		{"planner.review.not_found", "review.not_found", 4, "not_found"},
		{"planner.review.invalid_approval", "verification.failed", 5, "policy"},
		{"planner.consent.required", "consent.required", 5, "policy"},
		{"planner.recovery.unresolved_operation", "state.unresolved_operation", 5, "policy"},
		{"planner.recovery.operation_not_found", "state.operation_not_found", 4, "not_found"},
		{"offline.refused", "offline.refused", 3, "environment"},
		{"policy.source_unsupported", "policy.source_unsupported", 5, "policy"},
		{"config.enum", "config.enum", 3, "environment"},
		{"install.lock_busy", "environment.lock_busy", 3, "environment"},
		{"internal.invariant", "runtime.error", 1, "runtime"},
		{"planner.cycle.runtime", "planner.cycle.runtime", 0, "warning"},
		{"planner.hold.target", "planner.hold.target", 0, "warning"},
	}
	for _, tc := range mappingCases {
		tc := tc
		t.Run(tc.code, func(t *testing.T) {
			t.Parallel()
			got := ClassifyCode(tc.code)
			if got.CLICode != tc.cliCode || got.ExitCode != tc.exit || got.Family != tc.family {
				t.Fatalf("ClassifyCode(%q) = %+v, want cli=%q exit=%d family=%q", tc.code, got, tc.cliCode, tc.exit, tc.family)
			}
		})
	}

	conversionCases := []struct {
		name     string
		err      error
		code     string
		cliCode  string
		exit     int
		severity string
	}{
		{
			name:     "missing explicit package",
			err:      &planner.MissingDependencyError{Dependency: planner.Dependency{Name: "foo"}, Name: "foo"},
			code:     "planner.package.not_found",
			cliCode:  "package.not_found",
			exit:     4,
			severity: severityError,
		},
		{
			name:     "missing transitive dependency",
			err:      &planner.MissingDependencyError{Dependency: planner.Dependency{Name: "lib", Constraint: ">=1"}, Name: "lib", Constraint: ">=1", RequiredBy: "app", Dependent: "app", Chain: []string{"app"}},
			code:     "planner.dependency.missing",
			cliCode:  "dependency.unresolved",
			exit:     4,
			severity: severityError,
		},
		{
			name: "provider ambiguity",
			err: &planner.ProviderAmbiguityError{
				Dependency: planner.Dependency{Name: "virt"},
				Name:       "virt",
				RequiredBy: "app",
				Candidates: []planner.Package{{Name: "alpha", Version: "1", Source: "core"}, {Name: "beta", Version: "2", Source: "extra"}},
			},
			code:     "planner.provider.ambiguous",
			cliCode:  "choice.required",
			exit:     5,
			severity: severityError,
		},
		{
			name: "inner conflict",
			err: &planner.ConflictError{
				Package:  "a",
				Conflict: planner.Dependency{Name: "b"},
				Other:    "b",
			},
			code:     "planner.conflict.inner",
			cliCode:  "policy.refused",
			exit:     5,
			severity: severityError,
		},
		{
			name: "outer conflict",
			err: &planner.ConflictError{
				Package:      "a",
				Conflict:     planner.Dependency{Name: "old"},
				Other:        "old",
				OtherVersion: "1.0",
				Installed:    true,
			},
			code:     "planner.conflict.outer",
			cliCode:  "policy.refused",
			exit:     5,
			severity: severityError,
		},
		{
			name:     "runtime cycle",
			err:      &planner.DependencyCycleError{Path: []string{"a", "b", "a"}},
			code:     "planner.cycle.runtime",
			cliCode:  "planner.cycle.runtime",
			exit:     0,
			severity: severityWarning,
		},
		{
			name:     "invalid planner request",
			err:      &planner.InvalidRequestError{Request: "", Reason: "empty request"},
			code:     "planner.input.invalid_name",
			cliCode:  "usage.invalid_target",
			exit:     2,
			severity: severityError,
		},
		{
			name:     "generic error becomes invariant",
			err:      errors.New("boom"),
			code:     "internal.invariant",
			cliCode:  "runtime.error",
			exit:     1,
			severity: severityError,
		},
	}
	for _, tc := range conversionCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			typed := ConvertPlannerError(tc.err)
			if typed == nil || typed.Code() != tc.code || typed.CLICode() != tc.cliCode || typed.ExitCode() != tc.exit {
				t.Fatalf("ConvertPlannerError = %+v, want code=%s cli=%s exit=%d", typed, tc.code, tc.cliCode, tc.exit)
			}
			if typed.Diagnostic.Severity != tc.severity {
				t.Fatalf("severity = %q, want %q", typed.Diagnostic.Severity, tc.severity)
			}
			if ConvertPlannerError(nil) != nil {
				t.Fatal("ConvertPlannerError(nil) should be nil")
			}
		})
	}
}
