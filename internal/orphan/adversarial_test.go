package orphan

import (
	"encoding/json"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"testing"

	"pscku/internal/version"
)

func selectSpec(t *testing.T, spec fixtureSpec, policy Policy) (Selection, error) {
	t.Helper()
	if policy.Keep == nil {
		policy.Keep = append([]string(nil), spec.Keep...)
	}
	return Select(buildFixtureSnapshot(t, spec), policy)
}

func mustFindCandidate(t *testing.T, sel Selection, name string) Candidate {
	t.Helper()
	for _, c := range sel.Candidates {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("candidate %q not found in %#v", name, sel.Candidates)
	return Candidate{}
}

func mustFindProtected(t *testing.T, sel Selection, name string) Protected {
	t.Helper()
	for _, p := range sel.Protected {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("protected %q not found in %#v", name, sel.Protected)
	return Protected{}
}

func TestSelfEdgesSelfProvidesAndCycles(t *testing.T) {
	t.Run("self_provide_harmless", func(t *testing.T) {
		spec := fixtureSpec{ID: "selfprov", Packages: []fixturePkg{
			{Name: "selfprov", Reason: ReasonDependency, Provides: []string{"selfprov", "virt=1"}},
			{Name: "app", Reason: ReasonExplicit},
		}}
		sel, err := selectSpec(t, spec, Policy{})
		part1RequireNoError(t, err)
		c := mustFindCandidate(t, sel, "selfprov")
		if c.Classification != CategorySeed || len(c.RequiredBy) != 0 || len(c.OptionalOf) != 0 {
			t.Fatalf("selfprov candidate = %#v", c)
		}
	})

	t.Run("self_dependency_literal_and_provide_block", func(t *testing.T) {
		for _, spec := range []fixtureSpec{
			{ID: "self", Packages: []fixturePkg{{Name: "self", Reason: ReasonDependency, Depends: []string{"self"}}}},
			{ID: "selfprov", Packages: []fixturePkg{{Name: "selfp", Reason: ReasonDependency, Depends: []string{"virt>=1"}, Provides: []string{"virt=2"}}}},
		} {
			sel, err := selectSpec(t, spec, Policy{})
			oe := part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
			if oe.Field != "Depends On" {
				t.Fatalf("field = %q, want Depends On", oe.Field)
			}
			if !reflect.DeepEqual(sel, Selection{}) {
				t.Fatalf("blocked selection not zero: %#v", sel)
			}
		}
	})

	t.Run("two_and_three_cycles_disconnected", func(t *testing.T) {
		spec := fixtureSpec{ID: "cycles", Packages: []fixturePkg{
			{Name: "a", Reason: ReasonDependency, Depends: []string{"b"}},
			{Name: "b", Reason: ReasonDependency, Depends: []string{"a"}},
			{Name: "c", Reason: ReasonDependency, Depends: []string{"d"}},
			{Name: "d", Reason: ReasonDependency, Depends: []string{"e"}},
			{Name: "e", Reason: ReasonDependency, Depends: []string{"c"}},
		}}
		sel, err := selectSpec(t, spec, Policy{})
		part1RequireNoError(t, err)
		if len(sel.Candidates) != 5 {
			t.Fatalf("candidates = %d, want 5", len(sel.Candidates))
		}
		for _, c := range sel.Candidates {
			if c.Classification != CategoryCycle {
				t.Fatalf("candidate %q classification = %q", c.Name, c.Classification)
			}
		}
		if len(sel.Warnings) != 2 {
			t.Fatalf("cycle warnings = %#v, want 2", sel.Warnings)
		}
		if sel.Warnings[0].Subject != "a" || sel.Warnings[1].Subject != "c" {
			t.Fatalf("cycle warning subjects = %#v", sel.Warnings)
		}
		for _, w := range sel.Warnings {
			if !strings.HasPrefix(w.Code, "planner.orphan.") {
				t.Fatalf("bad warning code %q", w.Code)
			}
		}
	})

	t.Run("cycle_reachable_from_roots", func(t *testing.T) {
		type rootCase struct {
			name    string
			root    fixturePkg
			hold    []string
			keep    []string
			syncSet bool
			sync    []string
		}
		rootCases := []rootCase{
			{name: "explicit", root: fixturePkg{Name: "app", Reason: ReasonExplicit, Depends: []string{"a"}}},
			{name: "keep", root: fixturePkg{Name: "a", Reason: ReasonDependency}, keep: []string{"a"}},
			{name: "hold", root: fixturePkg{Name: "a", Reason: ReasonDependency}, hold: []string{"a"}},
			{name: "foreign", root: fixturePkg{Name: "a", Reason: ReasonDependency}, syncSet: true, sync: []string{}},
		}
		for _, rc := range rootCases {
			t.Run(rc.name, func(t *testing.T) {
				pkgs := []fixturePkg{
					{Name: "a", Reason: ReasonDependency, Depends: []string{"b"}},
					{Name: "b", Reason: ReasonDependency, Depends: []string{"a"}},
				}
				if rc.root.Name == "app" {
					pkgs = append(pkgs, rc.root)
				}
				spec := fixtureSpec{ID: rc.name, Packages: pkgs, HoldPkg: rc.hold, Keep: rc.keep, SyncSet: rc.syncSet, SyncNames: rc.sync}
				sel, err := selectSpec(t, spec, Policy{})
				part1RequireNoError(t, err)
				if len(sel.Candidates) != 0 {
					t.Fatalf("cycle reachable from %s produced candidates %#v", rc.name, sel.Candidates)
				}
				pa := mustFindProtected(t, sel, "a")
				_ = mustFindProtected(t, sel, "b")
				wantReq := []string{"b"}
				if rc.name == "explicit" {
					wantReq = []string{"app", "b"}
				}
				if !reflect.DeepEqual(pa.RequiredBy, wantReq) {
					t.Fatalf("a required_by = %#v, want %#v", pa.RequiredBy, wantReq)
				}
			})
		}
	})

	t.Run("cycle_with_optional_owner", func(t *testing.T) {
		spec := fixtureSpec{ID: "optcycle", Packages: []fixturePkg{
			{Name: "A", Reason: ReasonDependency, Depends: []string{"B"}},
			{Name: "B", Reason: ReasonDependency, Depends: []string{"A"}},
			{Name: "owner", Reason: ReasonDependency, OptionalDeps: []string{"A"}},
		}}
		sel, err := selectSpec(t, spec, Policy{})
		part1RequireNoError(t, err)
		pa := mustFindProtected(t, sel, "A")
		if !reflect.DeepEqual(pa.Reasons, []string{"optional", "required_by"}) {
			t.Fatalf("A reasons = %#v", pa.Reasons)
		}
		if !reflect.DeepEqual(pa.OptionalOf, []string{"owner"}) {
			t.Fatalf("A optional_of = %#v", pa.OptionalOf)
		}
		c := mustFindCandidate(t, sel, "owner")
		if c.Classification != CategorySeed {
			t.Fatalf("owner classification = %q", c.Classification)
		}

		sel2, err := selectSpec(t, spec, Policy{IncludeOptional: true})
		part1RequireNoError(t, err)
		if len(sel2.Candidates) != 3 {
			t.Fatalf("include_optional candidates = %#v", sel2.Candidates)
		}
		for _, name := range []string{"A", "B"} {
			c := mustFindCandidate(t, sel2, name)
			if c.Classification != CategoryCycle {
				t.Fatalf("%s classification = %q, want cycle", name, c.Classification)
			}
		}
		owner := mustFindCandidate(t, sel2, "owner")
		if owner.Classification != CategorySeed {
			t.Fatalf("owner classification = %q", owner.Classification)
		}
	})

	t.Run("duplicate_dependencies_and_provides_dedup_edges", func(t *testing.T) {
		spec := fixtureSpec{ID: "dup", Packages: []fixturePkg{
			{Name: "app", Reason: ReasonExplicit, Depends: []string{"virt", "virt>=1", "p"}},
			{Name: "p", Reason: ReasonDependency, Provides: []string{"virt", "virt=2", "virt"}},
		}}
		sel, err := selectSpec(t, spec, Policy{})
		part1RequireNoError(t, err)
		if len(sel.Candidates) != 0 {
			t.Fatalf("candidates = %#v", sel.Candidates)
		}
		p := mustFindProtected(t, sel, "p")
		if !reflect.DeepEqual(p.RequiredBy, []string{"app"}) {
			t.Fatalf("p required_by = %#v, want [app]", p.RequiredBy)
		}
	})

	t.Run("malformed_cycle_metadata", func(t *testing.T) {
		spec := fixtureSpec{ID: "badcycle", Packages: []fixturePkg{
			{Name: "a", Reason: ReasonDependency, Depends: []string{"b"}},
			{Name: "b", Reason: ReasonDependency, Depends: []string{"a"}},
		}}
		snap := buildFixtureSnapshot(t, spec)
		fxFindPkg(&snap, "b").Depends[0].Constraint = ">>"
		sel, err := selectSpec(t, spec, Policy{})
		part1RequireNoError(t, err)
		_ = sel
		got, err := Select(snap, Policy{})
		part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
		if !reflect.DeepEqual(got, Selection{}) {
			t.Fatalf("malformed cycle returned selection")
		}
	})
}

func refStrings(s ...string) []string { return append([]string(nil), s...) }

func TestProviderVersionMatching(t *testing.T) {
	providers := []struct {
		name  string
		provs []string
	}{
		{"p_eq", []string{"virt=1.0"}},
		{"p_rel", []string{"virt=1.0-1"}},
		{"p_ge", []string{"virt=2.1"}},
		{"p_le", []string{"virt=1.5"}},
		{"p_epoch", []string{"virt=0:1.0"}},
		{"p_high", []string{"virt=2:0.1"}},
		{"p_plain", []string{"virt"}},
	}
	deps := []string{"virt=1.0", "virt>=2", "virt<=1.5", "virt>1.0", "virt<1.0", "virt=1.0-1", "virt>=2:0"}
	for _, dep := range deps {
		for _, prov := range providers {
			provVersion := ""
			if idx := strings.IndexByte(prov.provs[0], '='); idx >= 0 {
				provVersion = prov.provs[0][idx+1:]
			}
			wantMatch := false
			if provVersion != "" {
				ok, err := version.CheckConstraint(provVersion, dep[len("virt"):])
				if err != nil {
					t.Fatalf("bad test vector prov=%q dep=%q: %v", provVersion, dep, err)
				}
				wantMatch = ok
			}
			name := dep + "/" + prov.name
			t.Run(name, func(t *testing.T) {
				spec := fixtureSpec{ID: "prov", Packages: []fixturePkg{
					{Name: "app", Reason: ReasonExplicit, Depends: []string{dep}},
					{Name: prov.name, Reason: ReasonDependency, Provides: prov.provs},
				}}
				sel, err := selectSpec(t, spec, Policy{})
				part1RequireNoError(t, err)
				if wantMatch {
					if len(sel.Candidates) != 0 {
						t.Fatalf("candidates = %#v, want none", sel.Candidates)
					}
					p := mustFindProtected(t, sel, prov.name)
					if !reflect.DeepEqual(p.RequiredBy, []string{"app"}) {
						t.Fatalf("required_by = %#v", p.RequiredBy)
					}
				} else {
					c := mustFindCandidate(t, sel, prov.name)
					if c.Classification != CategorySeed {
						t.Fatalf("classification = %q", c.Classification)
					}
				}
			})
		}
	}

	t.Run("literal_versioned_satisfiers", func(t *testing.T) {
		spec := fixtureSpec{ID: "literal", Packages: []fixturePkg{
			{Name: "app", Reason: ReasonExplicit, Depends: []string{"lib>=2"}},
			{Name: "lib", Reason: ReasonDependency, Version: "2.5-1"},
		}}
		sel, err := selectSpec(t, spec, Policy{})
		part1RequireNoError(t, err)
		if len(sel.Candidates) != 0 {
			t.Fatalf("candidates = %#v", sel.Candidates)
		}
		p := mustFindProtected(t, sel, "lib")
		if !reflect.DeepEqual(p.RequiredBy, []string{"app"}) {
			t.Fatalf("required_by = %#v", p.RequiredBy)
		}
	})

	t.Run("all_multiple_providers_kept", func(t *testing.T) {
		spec := fixtureSpec{ID: "multi", Packages: []fixturePkg{
			{Name: "app", Reason: ReasonExplicit, Depends: []string{"virt>=2"}},
			{Name: "p1", Reason: ReasonDependency, Provides: []string{"virt=2.1"}},
			{Name: "p2", Reason: ReasonDependency, Provides: []string{"virt=2.2"}},
			{Name: "p3", Reason: ReasonDependency, Provides: []string{"virt=1.0"}},
		}}
		sel, err := selectSpec(t, spec, Policy{})
		part1RequireNoError(t, err)
		if len(sel.Candidates) != 1 || sel.Candidates[0].Name != "p3" {
			t.Fatalf("candidates = %#v", sel.Candidates)
		}
	})

	t.Run("invalid_provider_version_fails_closed", func(t *testing.T) {
		snap := buildFixtureSnapshot(t, fixtureSpec{ID: "badprov", Packages: []fixturePkg{
			{Name: "p", Reason: ReasonDependency, Provides: []string{"virt=1"}},
		}})
		fxFindPkg(&snap, "p").Provides[0].Version = "1 2"
		_, err := Select(snap, Policy{})
		part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
	})
}

func TestOptionalDependsProtection(t *testing.T) {
	t.Run("description_never_matches", func(t *testing.T) {
		spec := fixtureSpec{ID: "desc", Packages: []fixturePkg{
			{Name: "app", Reason: ReasonExplicit, OptionalDeps: []string{"opt: tool"}},
			{Name: "tool", Reason: ReasonDependency},
		}}
		sel, err := selectSpec(t, spec, Policy{})
		part1RequireNoError(t, err)
		c := mustFindCandidate(t, sel, "tool")
		if c.Classification != CategorySeed || c.Optional {
			t.Fatalf("tool candidate = %#v", c)
		}
	})

	t.Run("versioned_optional_and_provides", func(t *testing.T) {
		spec := fixtureSpec{ID: "optver", Packages: []fixturePkg{
			{Name: "app", Reason: ReasonExplicit, OptionalDeps: []string{"virt>=2 [installed: 2.1]"}},
			{Name: "p1", Reason: ReasonDependency, Provides: []string{"virt=2.1"}},
			{Name: "p2", Reason: ReasonDependency, Provides: []string{"virt=1.0"}},
		}}
		sel, err := selectSpec(t, spec, Policy{})
		part1RequireNoError(t, err)
		if len(sel.Candidates) != 1 || sel.Candidates[0].Name != "p2" {
			t.Fatalf("candidates = %#v", sel.Candidates)
		}
		p1 := mustFindProtected(t, sel, "p1")
		if !reflect.DeepEqual(p1.Reasons, []string{"optional"}) || !reflect.DeepEqual(p1.OptionalOf, []string{"app"}) {
			t.Fatalf("p1 = %#v", p1)
		}
	})

	t.Run("multiple_owners_sorted_unique", func(t *testing.T) {
		spec := fixtureSpec{ID: "multopt", Packages: []fixturePkg{
			{Name: "ownerB", Reason: ReasonExplicit, OptionalDeps: []string{"tool: b"}},
			{Name: "ownerA", Reason: ReasonExplicit, OptionalDeps: []string{"tool [installed]", "tool>=1: dup"}},
			{Name: "tool", Reason: ReasonDependency},
		}}
		sel, err := selectSpec(t, spec, Policy{})
		part1RequireNoError(t, err)
		tool := mustFindProtected(t, sel, "tool")
		if !reflect.DeepEqual(tool.OptionalOf, []string{"ownerA", "ownerB"}) {
			t.Fatalf("optional_of = %#v", tool.OptionalOf)
		}
		if !reflect.DeepEqual(tool.Reasons, []string{"optional"}) {
			t.Fatalf("reasons = %#v", tool.Reasons)
		}
	})

	t.Run("optional_owner_itself_candidate", func(t *testing.T) {
		spec := fixtureSpec{ID: "optowner", Packages: []fixturePkg{
			{Name: "owner", Reason: ReasonDependency, OptionalDeps: []string{"tool: feature: nested"}},
			{Name: "tool", Reason: ReasonDependency},
		}}
		sel, err := selectSpec(t, spec, Policy{})
		part1RequireNoError(t, err)
		owner := mustFindCandidate(t, sel, "owner")
		if owner.Classification != CategorySeed {
			t.Fatalf("owner = %#v", owner)
		}
		tool := mustFindProtected(t, sel, "tool")
		if !reflect.DeepEqual(tool.OptionalOf, []string{"owner"}) {
			t.Fatalf("tool optional_of = %#v", tool.OptionalOf)
		}

		sel2, err := selectSpec(t, spec, Policy{IncludeOptional: true})
		part1RequireNoError(t, err)
		if len(sel2.Candidates) != 2 {
			t.Fatalf("include_optional candidates = %#v", sel2.Candidates)
		}
		ctool := mustFindCandidate(t, sel2, "tool")
		if !ctool.Optional || !reflect.DeepEqual(ctool.OptionalOf, []string{"owner"}) {
			t.Fatalf("tool candidate = %#v", ctool)
		}
		if ctool.Classification != CategorySeed {
			t.Fatalf("tool classification = %q", ctool.Classification)
		}
	})

	t.Run("optional_self_dependency_allowed", func(t *testing.T) {
		spec := fixtureSpec{ID: "optself", Packages: []fixturePkg{
			{Name: "selfopt", Reason: ReasonDependency, OptionalDeps: []string{"selfopt"}},
		}}
		sel, err := selectSpec(t, spec, Policy{})
		part1RequireNoError(t, err)
		p := mustFindProtected(t, sel, "selfopt")
		if !reflect.DeepEqual(p.Reasons, []string{"optional"}) {
			t.Fatalf("reasons = %#v", p.Reasons)
		}
		if !reflect.DeepEqual(p.OptionalOf, []string{"selfopt"}) {
			t.Fatalf("optional_of = %#v", p.OptionalOf)
		}
	})
}

func TestForeignLocalityAndOptIn(t *testing.T) {
	t.Run("empty_sync_set_protects_all_foreign_by_default", func(t *testing.T) {
		spec := fixtureSpec{ID: "empty", SyncSet: true, SyncNames: []string{}, Packages: []fixturePkg{
			{Name: "app", Reason: ReasonExplicit},
			{Name: "dep", Reason: ReasonDependency},
		}}
		sel, err := selectSpec(t, spec, Policy{})
		part1RequireNoError(t, err)
		if len(sel.Candidates) != 0 {
			t.Fatalf("candidates = %#v", sel.Candidates)
		}
		app := mustFindProtected(t, sel, "app")
		if !reflect.DeepEqual(app.Reasons, []string{"explicit", "foreign"}) {
			t.Fatalf("app reasons = %#v", app.Reasons)
		}
		dep := mustFindProtected(t, sel, "dep")
		if !reflect.DeepEqual(dep.Reasons, []string{"foreign"}) {
			t.Fatalf("dep reasons = %#v", dep.Reasons)
		}

		sel2, err := selectSpec(t, spec, Policy{IncludeForeign: true})
		part1RequireNoError(t, err)
		if len(sel2.Candidates) != 1 {
			t.Fatalf("include_foreign candidates = %#v", sel2.Candidates)
		}
		cdep := sel2.Candidates[0]
		if cdep.Name != "dep" || !cdep.Foreign {
			t.Fatalf("dep candidate = %#v", cdep)
		}
		app2 := mustFindProtected(t, sel2, "app")
		if !reflect.DeepEqual(app2.Reasons, []string{"explicit"}) {
			t.Fatalf("app include_foreign reasons = %#v", app2.Reasons)
		}
	})

	t.Run("foreign_root_dependency_closure", func(t *testing.T) {
		spec := fixtureSpec{ID: "foreignclosure", SyncSet: true, SyncNames: []string{"dep"}, Packages: []fixturePkg{
			{Name: "f", Reason: ReasonDependency, Depends: []string{"dep"}},
			{Name: "dep", Reason: ReasonDependency},
		}}
		sel, err := selectSpec(t, spec, Policy{})
		part1RequireNoError(t, err)
		if len(sel.Candidates) != 0 {
			t.Fatalf("candidates = %#v", sel.Candidates)
		}
		dep := mustFindProtected(t, sel, "dep")
		if !reflect.DeepEqual(dep.Reasons, []string{"required_by"}) {
			t.Fatalf("dep reasons = %#v", dep.Reasons)
		}
		if !reflect.DeepEqual(dep.RequiredBy, []string{"f"}) {
			t.Fatalf("dep required_by = %#v", dep.RequiredBy)
		}

		sel2, err := selectSpec(t, spec, Policy{IncludeForeign: true})
		part1RequireNoError(t, err)
		if len(sel2.Candidates) != 2 {
			t.Fatalf("include_foreign candidates = %#v", sel2.Candidates)
		}
		cf := mustFindCandidate(t, sel2, "f")
		cdep := mustFindCandidate(t, sel2, "dep")
		if cf.Classification != CategorySeed || !cf.Foreign {
			t.Fatalf("f candidate = %#v", cf)
		}
		if cdep.Classification != CategoryCascade || cdep.Foreign {
			t.Fatalf("dep candidate = %#v", cdep)
		}
	})

	t.Run("foreign_package_also_keep_and_hold", func(t *testing.T) {
		spec := fixtureSpec{ID: "foreignflags", SyncSet: true, SyncNames: []string{}, HoldPkg: []string{"held*"}, Keep: []string{"keepme", "heldme"}}
		spec.Packages = []fixturePkg{
			{Name: "keepme", Reason: ReasonDependency},
			{Name: "heldme", Reason: ReasonDependency},
			{Name: "explicitme", Reason: ReasonExplicit},
		}
		sel, err := selectSpec(t, spec, Policy{IncludeForeign: true})
		part1RequireNoError(t, err)
		if len(sel.Candidates) != 0 {
			t.Fatalf("candidates = %#v", sel.Candidates)
		}
		keep := mustFindProtected(t, sel, "keepme")
		if !reflect.DeepEqual(keep.Reasons, []string{"keep"}) {
			t.Fatalf("keepme reasons = %#v", keep.Reasons)
		}
		held := mustFindProtected(t, sel, "heldme")
		if !reflect.DeepEqual(held.Reasons, []string{"hold", "keep"}) {
			t.Fatalf("heldme reasons = %#v", held.Reasons)
		}
		explicit := mustFindProtected(t, sel, "explicitme")
		if !reflect.DeepEqual(explicit.Reasons, []string{"explicit"}) {
			t.Fatalf("explicitme reasons = %#v", explicit.Reasons)
		}
	})
}

func TestHoldPkgProtection(t *testing.T) {
	supported := []struct {
		pattern string
		name    string
		match   bool
	}{
		{"foo*", "foobar", true},
		{"foo*", "bar", false},
		{"pkg", "pkg", true},
		{"pkg", "pkg2", false},
		{"a?c", "abc", true},
		{"a?c", "ac", false},
		{"[ab]x", "ax", true},
		{"[ab]x", "bx", true},
		{"[ab]x", "cx", false},
		{"[!a]x", "bx", true},
		{"[!a]x", "ax", false},
		{"[a-z]x", "qx", true},
		{"[a-z]x", "Ax", false},
		{"f*o", "foo", true},
		{"f*o", "fop", false},
		{"a+b@c.d", "a+b@c.d", true},
		{"a+b@c.d", "aab@c.d", false},
		{"*.hidden", "a.hidden", true},
		{".hidden", "ahidden", false},
		{"+.lead", "+.lead", true},
		{"x[]]y", "xay", false},
		{"x[-a]y", "x-y", true},
		{"x[a-]y", "xay", true},
	}
	for _, tc := range supported {
		tc := tc
		t.Run("supported_"+tc.pattern+"_"+tc.name, func(t *testing.T) {
			spec := fixtureSpec{ID: "hold", Packages: []fixturePkg{{Name: tc.name, Reason: ReasonDependency}}}
			snap := buildFixtureSnapshot(t, spec)
			snap.HoldPkg = []string{tc.pattern}
			sel, err := Select(snap, Policy{})
			part1RequireNoError(t, err)
			if tc.match {
				if len(sel.Candidates) != 0 {
					t.Fatalf("pattern %q should protect %q, candidates=%#v", tc.pattern, tc.name, sel.Candidates)
				}
				p := mustFindProtected(t, sel, tc.name)
				if !reflect.DeepEqual(p.Reasons, []string{"hold"}) {
					t.Fatalf("reasons = %#v", p.Reasons)
				}
				if !reflect.DeepEqual(sel.HoldExclusions, []string{tc.name}) {
					t.Fatalf("hold exclusions = %#v", sel.HoldExclusions)
				}
				if len(sel.Provenance) != 1 || !reflect.DeepEqual(sel.Provenance[0].HoldPatterns, []string{tc.pattern}) {
					t.Fatalf("provenance = %#v", sel.Provenance)
				}
			} else {
				c := mustFindCandidate(t, sel, tc.name)
				if c.Classification != CategorySeed {
					t.Fatalf("candidate = %#v", c)
				}
				if len(sel.HoldExclusions) != 0 {
					t.Fatalf("hold exclusions = %#v", sel.HoldExclusions)
				}
			}
		})
	}

	t.Run("multiple_patterns_or_and_provenance_sorted", func(t *testing.T) {
		spec := fixtureSpec{ID: "holdor", Packages: []fixturePkg{{Name: "foobar", Reason: ReasonDependency}}}
		snap := buildFixtureSnapshot(t, spec)
		snap.HoldPkg = []string{"bar*", "foo*", "foo*"}
		sel, err := Select(snap, Policy{})
		part1RequireNoError(t, err)
		if len(sel.Provenance) != 1 || !reflect.DeepEqual(sel.Provenance[0].HoldPatterns, []string{"foo*"}) {
			t.Fatalf("provenance = %#v", sel.Provenance)
		}
	})

	unsupported := []struct {
		name     string
		patterns []string
	}{
		{"backslash", []string{`foo\bar`}},
		{"bracket_caret", []string{"[^a]x"}},
		{"posix_class", []string{"[[:alpha:]]"}},
		{"collating", []string{"[[.a.]]"}},
		{"equivalence", []string{"[[=a=]]"}},
		{"nested_bracket", []string{"[a[b]"}},
		{"unclosed_bracket", []string{"foo["}},
		{"empty_brackets", []string{"[]"}},
		{"negated_empty", []string{"[!]"}},
		{"descending_range", []string{"[z-a]"}},
		{"stray_close", []string{"foo]"}},
		{"control", []string{"foo\x01bar"}},
		{"nul", []string{"foo\x00bar"}},
		{"non_ascii", []string{"f\u00e9o"}},
		{"too_long", []string{strings.Repeat("a", MaxHoldPatternBytes+1)}},
		{"too_many", repeatPattern("p", MaxHoldPatterns+1)},
		{"too_many_bytes", manyBytes(MaxHoldTotalPatternBytes + 1)},
	}
	for _, tc := range unsupported {
		tc := tc
		t.Run("unsupported_"+tc.name, func(t *testing.T) {
			snap := buildFixtureSnapshot(t, fixtureSpec{ID: "holdbad", Packages: []fixturePkg{{Name: "foo", Reason: ReasonDependency}}})
			// Validate one pattern separately for too_many_bytes construction.
			snap.HoldPkg = tc.patterns
			sel, err := Select(snap, Policy{})
			if err == nil {
				t.Fatalf("pattern %v unexpectedly accepted: %#v", tc.patterns, sel)
			}
			oe, ok := err.(*Error)
			if !ok {
				t.Fatalf("error type %T, want *Error", err)
			}
			if oe.Code != "config.syntax" {
				t.Fatalf("code = %q, want config.syntax", oe.Code)
			}
			if oe.Reason != reasonInvalidHoldPkgPattern && oe.Reason != reasonUnsupportedHoldPkgPattern {
				t.Fatalf("reason = %q", oe.Reason)
			}
			if !reflect.DeepEqual(sel, Selection{}) {
				t.Fatalf("blocked selection not zero")
			}
		})
	}
}

func repeatPattern(s string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = s + string(rune('a'+i%26)) + strings.Repeat("x", i)
	}
	return out
}

func manyBytes(total int) []string {
	// Use within per-pattern and count bounds while exceeding total bytes.
	if total != MaxHoldTotalPatternBytes+1 {
		total = MaxHoldTotalPatternBytes + 1
	}
	length := MaxHoldPatternBytes
	count := total / length
	if count*length < total {
		count++
	}
	out := make([]string, 0, count)
	remaining := total
	for i := 0; len(out) < MaxHoldPatterns && remaining > 0; i++ {
		n := length
		if n > remaining {
			n = remaining
		}
		out = append(out, strings.Repeat("a", n))
		remaining -= n
	}
	return out
}

func TestFailureClosedMetadata(t *testing.T) {
	baseSpec := func() fixtureSpec {
		return fixtureSpec{ID: "meta", Packages: []fixturePkg{
			{Name: "app", Reason: ReasonExplicit, Depends: []string{"lib"}},
			{Name: "lib", Reason: ReasonDependency},
		}}
	}

	t.Run("unknown_reason_subject_sorted_deterministic", func(t *testing.T) {
		spec := fixtureSpec{ID: "unknown", Packages: []fixturePkg{
			{Name: "z-unknown", Reason: ReasonUnknown},
			{Name: "a-unknown", Reason: ReasonUnknown},
		}}
		snap := buildFixtureSnapshot(t, spec)
		_, err := Select(snap, Policy{})
		oe := part1RequireOrphanError(t, err, "policy.refused", reasonInstalledReasonUnknown)
		if oe.Subject != "a-unknown" {
			t.Fatalf("subject = %q, want a-unknown", oe.Subject)
		}
	})

	t.Run("missing_keep_details_sorted", func(t *testing.T) {
		snap := buildFixtureSnapshot(t, baseSpec())
		sel, err := Select(snap, Policy{Keep: []string{"missing-b", "missing-a", "missing-b"}})
		oe := part1RequireOrphanError(t, err, "planner.package.not_found", "keep_not_installed")
		if !reflect.DeepEqual(oe.Details, map[string]any{"targets": []string{"missing-a", "missing-b"}}) {
			t.Fatalf("details = %#v", oe.Details)
		}
		if strings.Contains(oe.Error(), "missing") {
			t.Fatalf("error text leaked target: %q", oe.Error())
		}
		if !reflect.DeepEqual(sel, Selection{}) {
			t.Fatalf("missing keep returned selection")
		}
	})

	t.Run("policy_validation_before_hold_and_metadata_blocks", func(t *testing.T) {
		snap := buildFixtureSnapshot(t, baseSpec())
		snap.HoldPkg = []string{`bad\pattern`}
		// Invalid keep name is rejected by NormalizePolicy before HoldPkg compile.
		_, err := Select(snap, Policy{Keep: []string{"bad name"}})
		oe := part1RequireOrphanError(t, err, "usage.invalid_target", reasonInvalidTarget)
		if oe.Field != "keep" {
			t.Fatalf("field = %q", oe.Field)
		}
	})

	t.Run("invalid_metadata_mutations", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*Snapshot)
		}{
			{"schema", func(s *Snapshot) { s.Schema = "x" }},
			{"duplicate", func(s *Snapshot) {
				s.Packages = append(s.Packages, s.Packages[0])
			}},
			{"version", func(s *Snapshot) { fxFindPkg(s, "app").Version = "1.0 2" }},
			{"arch_none", func(s *Snapshot) { fxFindPkg(s, "app").Arch = "None" }},
			{"dep_token", func(s *Snapshot) { fxFindPkg(s, "app").Depends[0].Name = "bad name" }},
			{"dep_constraint", func(s *Snapshot) { fxFindPkg(s, "app").Depends[0].Constraint = "SECRET_TOKEN" }},
			{"provides", func(s *Snapshot) { fxFindPkg(s, "lib").Provides = []Provision{{Name: "bad name"}} }},
			{"optdep", func(s *Snapshot) {
				fxFindPkg(s, "app").OptionalDeps = []OptionalDependency{{Name: "ok", Constraint: "SECRET_TOKEN"}}
			}},
			{"backup", func(s *Snapshot) {
				fxFindPkg(s, "lib").BackupFiles = []BackupFile{{Path: "relative", State: "modified"}}
			}},
			{"reason_enum", func(s *Snapshot) { fxFindPkg(s, "app").Reason = InstallReason("weird") }},
			{"sync_names", func(s *Snapshot) { s.SyncNames = []string{"bad name"} }},
			{"repositories", func(s *Snapshot) { s.Repositories = []string{} }},
			{"architecture", func(s *Snapshot) { s.Architecture = []string{"None"} }},
			{"dbpath", func(s *Snapshot) { s.DBPath = "/var/lib/../lib" }},
			{"config_fp", func(s *Snapshot) { s.ConfigFingerprint = "has space" }},
			{"root_fp", func(s *Snapshot) { s.RootFingerprint = "" }},
			{"self_edge", func(s *Snapshot) { fxFindPkg(s, "app").Depends = []Dependency{{Name: "app"}} }},
			{"self_provide_edge", func(s *Snapshot) {
				fxFindPkg(s, "app").Depends = []Dependency{{Name: "virt"}}
				fxFindPkg(s, "app").Provides = []Provision{{Name: "virt"}}
			}},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				snap := buildFixtureSnapshot(t, baseSpec())
				tc.mutate(&snap)
				sel, err := Select(snap, Policy{})
				oe := part1RequireOrphanError(t, err, "policy.refused", reasonInstalledMetadataInvalid)
				if strings.Contains(err.Error(), "SECRET_TOKEN") {
					t.Fatalf("raw token leaked in error %q", err.Error())
				}
				if oe.Subject != "" && oe.Subject != "app" && oe.Subject != "lib" {
					t.Fatalf("unexpected subject %q", oe.Subject)
				}
				if !reflect.DeepEqual(sel, Selection{}) {
					t.Fatalf("metadata error returned selection")
				}
			})
		}
	})

	t.Run("dependency_preservation_invariant_direct", func(t *testing.T) {
		pkgs := []Package{{Name: "q"}, {Name: "r"}}
		err := checkDependencyPreservation(pkgs, [][]int{{1}}, []bool{true, false}, []bool{false, true})
		if err == nil || err.Code != "policy.refused" || err.Reason != reasonDependencyPreservationFailed {
			t.Fatalf("err = %#v", err)
		}
		err = checkDependencyPreservation(pkgs, [][]int{{1}}, []bool{true, false}, []bool{false, false})
		if err == nil || err.Code != "policy.refused" || err.Reason != reasonDependencyPreservationFailed {
			t.Fatalf("err = %#v", err)
		}
		if err := checkDependencyPreservation(pkgs, [][]int{{1}}, []bool{true, true}, []bool{false, false}); err != nil {
			t.Fatalf("preserved graph failed: %v", err)
		}
	})

	t.Run("all_policy_caps_fail_closed", func(t *testing.T) {
		snap := buildFixtureSnapshot(t, baseSpec())
		tooMany := make([]string, MaxKeepEntries+1)
		for i := range tooMany {
			tooMany[i] = "k" + string(rune('a'+i/26)) + string(rune('a'+i%26))
		}
		_, err := Select(snap, Policy{Keep: tooMany})
		part1RequireOrphanError(t, err, "usage.invalid_argument", reasonTooManyValues)
	})
}

func TestCategoryAndProtectedReasons(t *testing.T) {
	spec := fixtureSpec{
		ID:      "reasons",
		SyncSet: true,
		SyncNames: []string{
			"app1", "app2", "appRoot", "appChild", "seedA", "seedB", "mid", "leaf",
			"cycA", "cycB", "seedC", "shared", "p_multi", "owner1", "owner2",
			"heldkeep", "optOwner", "optTarget",
		},
		HoldPkg: []string{"held*"},
		Keep:    []string{"heldkeep"},
		Packages: []fixturePkg{
			{Name: "seedA", Reason: ReasonDependency},
			{Name: "seedB", Reason: ReasonDependency, Depends: []string{"mid"}},
			{Name: "mid", Reason: ReasonDependency, Depends: []string{"leaf"}},
			{Name: "leaf", Reason: ReasonDependency},
			{Name: "seedC", Reason: ReasonDependency, Depends: []string{"cycA"}},
			{Name: "cycA", Reason: ReasonDependency, Depends: []string{"cycB"}},
			{Name: "cycB", Reason: ReasonDependency, Depends: []string{"cycA"}},
			{Name: "app1", Reason: ReasonExplicit, Depends: []string{"shared", "p_both", "shared"}},
			{Name: "app2", Reason: ReasonExplicit, Depends: []string{"shared"}},
			{Name: "shared", Reason: ReasonDependency},
			{Name: "p_both", Reason: ReasonDependency},
			{Name: "owner1", Reason: ReasonExplicit, OptionalDeps: []string{"p_both", "p_multi"}},
			{Name: "owner2", Reason: ReasonExplicit, OptionalDeps: []string{"p_multi"}},
			{Name: "p_multi", Reason: ReasonDependency},
			{Name: "heldkeep", Reason: ReasonDependency},
			{Name: "appRoot", Reason: ReasonExplicit, Depends: []string{"appChild"}},
			{Name: "appChild", Reason: ReasonExplicit},
			{Name: "optOwner", Reason: ReasonDependency, OptionalDeps: []string{"optTarget"}},
			{Name: "optTarget", Reason: ReasonDependency},
		},
	}
	// p_both is absent from sync set -> foreign as well as optional/required.
	sel, err := selectSpec(t, spec, Policy{})
	part1RequireNoError(t, err)

	classifications := map[string]Category{
		"cycA": CategoryCycle, "cycB": CategoryCycle,
		"seedA": CategorySeed, "seedB": CategorySeed, "seedC": CategorySeed, "optOwner": CategorySeed,
		"mid": CategoryCascade, "leaf": CategoryCascade,
	}
	if len(sel.Candidates) != len(classifications) {
		t.Fatalf("candidates = %#v, want %d", sel.Candidates, len(classifications))
	}
	names := make([]string, 0, len(sel.Candidates))
	for _, c := range sel.Candidates {
		names = append(names, c.Name)
		class, ok := classifications[c.Name]
		if !ok {
			t.Fatalf("unexpected candidate %q", c.Name)
		}
		if c.Classification != class {
			t.Fatalf("candidate %q classification = %q, want %q", c.Name, c.Classification, class)
		}
		if c.Reason != "dependency" || c.OptionalOf == nil || c.RequiredBy == nil {
			t.Fatalf("candidate %q malformed: %#v", c.Name, c)
		}
	}
	sortedNames := append([]string(nil), names...)
	sort.Strings(sortedNames)
	if !reflect.DeepEqual(names, sortedNames) {
		t.Fatalf("candidates not sorted: %#v", names)
	}
	if c := mustFindCandidate(t, sel, "cycA"); !reflect.DeepEqual(c.RequiredBy, []string{"cycB", "seedC"}) {
		t.Fatalf("cycA required_by = %#v", c.RequiredBy)
	}
	if c := mustFindCandidate(t, sel, "mid"); !reflect.DeepEqual(c.RequiredBy, []string{"seedB"}) {
		t.Fatalf("mid required_by = %#v", c.RequiredBy)
	}

	pBoth := mustFindProtected(t, sel, "p_both")
	if !reflect.DeepEqual(pBoth.Reasons, []string{"foreign", "optional", "required_by"}) {
		t.Fatalf("p_both reasons = %#v", pBoth.Reasons)
	}
	if !reflect.DeepEqual(pBoth.RequiredBy, []string{"app1"}) {
		t.Fatalf("p_both required_by = %#v", pBoth.RequiredBy)
	}
	if !reflect.DeepEqual(pBoth.OptionalOf, []string{"owner1"}) {
		t.Fatalf("p_both optional_of = %#v", pBoth.OptionalOf)
	}
	shared := mustFindProtected(t, sel, "shared")
	if !reflect.DeepEqual(shared.RequiredBy, []string{"app1", "app2"}) {
		t.Fatalf("shared required_by = %#v", shared.RequiredBy)
	}
	if !reflect.DeepEqual(shared.Reasons, []string{"required_by"}) {
		t.Fatalf("shared reasons = %#v", shared.Reasons)
	}
	pMulti := mustFindProtected(t, sel, "p_multi")
	if !reflect.DeepEqual(pMulti.OptionalOf, []string{"owner1", "owner2"}) {
		t.Fatalf("p_multi optional_of = %#v", pMulti.OptionalOf)
	}
	if !reflect.DeepEqual(pMulti.Reasons, []string{"optional"}) {
		t.Fatalf("p_multi reasons = %#v", pMulti.Reasons)
	}
	held := mustFindProtected(t, sel, "heldkeep")
	if !reflect.DeepEqual(held.Reasons, []string{"hold", "keep"}) {
		t.Fatalf("heldkeep reasons = %#v", held.Reasons)
	}
	if !reflect.DeepEqual(sel.HoldExclusions, []string{"heldkeep"}) {
		t.Fatalf("hold exclusions = %#v", sel.HoldExclusions)
	}
	appChild := mustFindProtected(t, sel, "appChild")
	if !reflect.DeepEqual(appChild.Reasons, []string{"explicit", "required_by"}) {
		t.Fatalf("appChild reasons = %#v", appChild.Reasons)
	}
	if !reflect.DeepEqual(appChild.RequiredBy, []string{"appRoot"}) {
		t.Fatalf("appChild required_by = %#v", appChild.RequiredBy)
	}
	optTarget := mustFindProtected(t, sel, "optTarget")
	if !reflect.DeepEqual(optTarget.Reasons, []string{"optional"}) || !reflect.DeepEqual(optTarget.OptionalOf, []string{"optOwner"}) {
		t.Fatalf("optTarget = %#v", optTarget)
	}
	// Protected output must be bytewise sorted and duplicate-free.
	protNames := make([]string, 0, len(sel.Protected))
	for _, p := range sel.Protected {
		protNames = append(protNames, p.Name)
	}
	protSorted := append([]string(nil), protNames...)
	sort.Strings(protSorted)
	if !reflect.DeepEqual(protNames, protSorted) {
		t.Fatalf("protected not sorted: %#v", protNames)
	}
}

func TestInputOrderDeterminism(t *testing.T) {
	spec := fixtureSpec{
		ID:      "order",
		SyncSet: true,
		SyncNames: []string{
			"app", "lib", "core", "tool", "p1", "p2", "zz", "held",
		},
		HoldPkg: []string{"held*", "nomatch*"},
		Keep:    []string{"core", "core"},
		Packages: []fixturePkg{
			{Name: "app", Reason: ReasonExplicit, Depends: []string{"lib", "virt>=2", "lib"}, OptionalDeps: []string{"tool: feature"}},
			{Name: "lib", Reason: ReasonDependency, Depends: []string{"core"}, Provides: []string{"libalias"}, BackupFiles: []string{"/etc/lib.conf [modified]"}},
			{Name: "core", Reason: ReasonDependency},
			{Name: "tool", Reason: ReasonDependency},
			{Name: "p1", Reason: ReasonDependency, Provides: []string{"virt=2.1", "virt=2.1"}},
			{Name: "p2", Reason: ReasonDependency, Provides: []string{"virt=1.0"}},
			{Name: "zz", Reason: ReasonDependency},
			{Name: "held", Reason: ReasonDependency},
		},
	}
	baseSnap := buildFixtureSnapshot(t, spec)
	baseSel, err := Select(baseSnap, Policy{Keep: []string{"core", "core"}})
	part1RequireNoError(t, err)
	baseJSON, err := json.Marshal(baseSel.Output())
	part1RequireNoError(t, err)

	for seed := int64(0); seed < 25; seed++ {
		rng := rand.New(rand.NewSource(seed))
		snap := fxCloneSnapshot(baseSnap)
		permuteSnapshot(rng, &snap)
		keep := append([]string(nil), spec.Keep...)
		// Randomly duplicate and permute keep input.
		extra := make([]string, 0, len(keep)*2)
		for _, k := range keep {
			extra = append(extra, k)
			if rng.Intn(2) == 0 {
				extra = append(extra, k)
			}
		}
		permuteStrings(rng, extra)
		sel, err := Select(snap, Policy{Keep: extra})
		part1RequireNoError(t, err)
		if !reflect.DeepEqual(sel, baseSel) {
			t.Fatalf("seed %d selection differs:\n got %#v\nwant %#v", seed, sel, baseSel)
		}
		raw, err := json.Marshal(sel.Output())
		part1RequireNoError(t, err)
		if string(raw) != string(baseJSON) {
			t.Fatalf("seed %d output JSON differs", seed)
		}
		if sel.SnapshotDigest != baseSel.SnapshotDigest || sel.PolicyFingerprint != baseSel.PolicyFingerprint {
			t.Fatalf("seed %d digests differ", seed)
		}
	}
}

func permuteStrings(rng *rand.Rand, s []string) {
	rng.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
}

func permuteSnapshot(rng *rand.Rand, s *Snapshot) {
	rng.Shuffle(len(s.Packages), func(i, j int) { s.Packages[i], s.Packages[j] = s.Packages[j], s.Packages[i] })
	for i := range s.Packages {
		p := &s.Packages[i]
		rng.Shuffle(len(p.Depends), func(a, b int) { p.Depends[a], p.Depends[b] = p.Depends[b], p.Depends[a] })
		rng.Shuffle(len(p.OptionalDeps), func(a, b int) { p.OptionalDeps[a], p.OptionalDeps[b] = p.OptionalDeps[b], p.OptionalDeps[a] })
		rng.Shuffle(len(p.Provides), func(a, b int) { p.Provides[a], p.Provides[b] = p.Provides[b], p.Provides[a] })
		rng.Shuffle(len(p.BackupFiles), func(a, b int) { p.BackupFiles[a], p.BackupFiles[b] = p.BackupFiles[b], p.BackupFiles[a] })
	}
	permuteStrings(rng, s.SyncNames)
	permuteStrings(rng, s.HoldPkg)
}
