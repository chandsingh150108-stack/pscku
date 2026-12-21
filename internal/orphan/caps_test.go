package orphan

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

func capPkg(name string, reason InstallReason, deps []Dependency, opts []OptionalDependency, provs []Provision) Package {
	if deps == nil {
		deps = []Dependency{}
	}
	if opts == nil {
		opts = []OptionalDependency{}
	}
	if provs == nil {
		provs = []Provision{}
	}
	return Package{
		Name:         name,
		Version:      "1.0-1",
		Arch:         "x86_64",
		Reason:       reason,
		Depends:      deps,
		OptionalDeps: opts,
		Provides:     provs,
		BackupFiles:  []BackupFile{},
	}
}

func capSnapshot(pkgs []Package, syncNames []string, hold []string) Snapshot {
	if syncNames == nil {
		syncNames = []string{}
	}
	if hold == nil {
		hold = []string{}
	}
	return Snapshot{
		Schema:            SchemaSnapshot,
		Packages:          pkgs,
		SyncNames:         syncNames,
		Repositories:      []string{"core"},
		HoldPkg:           hold,
		Architecture:      []string{"x86_64"},
		DBPath:            "/var/lib/pacman",
		ConfigFingerprint: "sha256:cfg",
		RootFingerprint:   "sha256:root",
	}
}

func capErr(t *testing.T, err error, code, reason string) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %s/%s, got nil", code, reason)
	}
	oe, ok := err.(*Error)
	if !ok {
		t.Fatalf("error type %T, want *Error: %v", err, err)
	}
	if oe.Code != code || oe.Reason != reason {
		t.Fatalf("error = %s/%s, want %s/%s", oe.Code, oe.Reason, code, reason)
	}
	return oe
}

func TestOrphanCapsInstalledAndRelations(t *testing.T) {
	t.Run("installed_packages_boundary", func(t *testing.T) {
		makePkgs := func(n int) []Package {
			pkgs := make([]Package, n)
			for i := range pkgs {
				pkgs[i] = capPkg(fmt.Sprintf("p%05d", i), ReasonExplicit, nil, nil, nil)
			}
			return pkgs
		}
		sel, err := Select(capSnapshot(makePkgs(MaxInstalledPackages), nil, nil), Policy{})
		part1RequireNoError(t, err)
		if len(sel.Protected) != MaxInstalledPackages || len(sel.Candidates) != 0 || !sel.NoOp {
			t.Fatalf("at installed cap: protected=%d candidates=%d noOp=%v", len(sel.Protected), len(sel.Candidates), sel.NoOp)
		}
		sel, err = Select(capSnapshot(makePkgs(MaxInstalledPackages+1), nil, nil), Policy{})
		capErr(t, err, "policy.refused", reasonGraphLimitExceeded)
		if !reflect.DeepEqual(sel, Selection{}) {
			t.Fatalf("over installed cap returned selection")
		}
	})

	t.Run("relation_entries_boundary", func(t *testing.T) {
		dep := Dependency{Name: "ghost"}
		makePkgs := func(extra int) []Package {
			pkgs := make([]Package, 0, 33)
			for i := 0; i < 32; i++ {
				deps := make([]Dependency, MaxRelationEntriesPerPackage)
				for j := range deps {
					deps[j] = dep
				}
				pkgs = append(pkgs, capPkg(fmt.Sprintf("r%03d", i), ReasonExplicit, deps, nil, nil))
			}
			if extra > 0 {
				pkgs = append(pkgs, capPkg("r999", ReasonExplicit, []Dependency{dep}, nil, nil))
			}
			return pkgs
		}
		sel, err := Select(capSnapshot(makePkgs(0), nil, nil), Policy{})
		part1RequireNoError(t, err)
		if len(sel.Candidates) != 0 {
			t.Fatalf("relation boundary produced candidates")
		}
		if len(makePkgs(0))*MaxRelationEntriesPerPackage != MaxRelationEntriesTotal {
			t.Fatalf("relation fixture construction mismatch")
		}
		sel, err = Select(capSnapshot(makePkgs(1), nil, nil), Policy{})
		capErr(t, err, "policy.refused", reasonGraphLimitExceeded)
		if !reflect.DeepEqual(sel, Selection{}) {
			t.Fatalf("over relation cap returned selection")
		}
	})
}

func dependencyEdgesFixture(extra bool) Snapshot {
	const n = 512
	pkgs := make([]Package, 0, 2*n+1)
	for i := 0; i < n; i++ {
		pkgs = append(pkgs, capPkg(fmt.Sprintf("d%03d", i), ReasonExplicit,
			[]Dependency{{Name: "virt"}}, nil, nil))
	}
	for i := 0; i < n; i++ {
		pkgs = append(pkgs, capPkg(fmt.Sprintf("p%03d", i), ReasonDependency,
			nil, nil, []Provision{{Name: "virt"}}))
	}
	if extra {
		pkgs = append(pkgs, capPkg("d999", ReasonExplicit,
			[]Dependency{{Name: "p000"}}, nil, nil))
	}
	return capSnapshot(pkgs, nil, nil)
}

func TestOrphanCapsDependencyEdges(t *testing.T) {
	sel, err := Select(dependencyEdgesFixture(false), Policy{})
	part1RequireNoError(t, err)
	if len(sel.Candidates) != 0 || len(sel.Protected) != 1024 {
		t.Fatalf("edges cap selection: candidates=%d protected=%d", len(sel.Candidates), len(sel.Protected))
	}
	provider := mustFindProtected(t, sel, "p000")
	if len(provider.RequiredBy) != 512 {
		t.Fatalf("provider required_by len = %d, want 512", len(provider.RequiredBy))
	}
	sel, err = Select(dependencyEdgesFixture(true), Policy{})
	capErr(t, err, "policy.refused", reasonGraphLimitExceeded)
	if !reflect.DeepEqual(sel, Selection{}) {
		t.Fatalf("over edge cap returned selection")
	}
}

func provenanceFixture(extra bool) Snapshot {
	const n = 512
	pkgs := make([]Package, 0, 2*n+1)
	for i := 0; i < n; i++ {
		pkgs = append(pkgs, capPkg(fmt.Sprintf("o%03d", i), ReasonExplicit,
			nil, []OptionalDependency{{Name: "virt"}}, nil))
	}
	for i := 0; i < n; i++ {
		pkgs = append(pkgs, capPkg(fmt.Sprintf("p%03d", i), ReasonDependency,
			nil, nil, []Provision{{Name: "virt"}}))
	}
	if extra {
		pkgs = append(pkgs, capPkg("o999", ReasonExplicit,
			nil, []OptionalDependency{{Name: "p000"}}, nil))
	}
	return capSnapshot(pkgs, nil, nil)
}

func TestOrphanCapsProvenance(t *testing.T) {
	sel, err := Select(provenanceFixture(false), Policy{})
	part1RequireNoError(t, err)
	if len(sel.Candidates) != 0 || len(sel.Protected) != 1024 {
		t.Fatalf("provenance cap selection: candidates=%d protected=%d", len(sel.Candidates), len(sel.Protected))
	}
	if len(sel.Provenance) != 512 {
		t.Fatalf("provenance entries = %d, want 512 packages", len(sel.Provenance))
	}
	if len(sel.Provenance[0].OptionalOwners) != 512 {
		t.Fatalf("optional owners = %d, want 512", len(sel.Provenance[0].OptionalOwners))
	}
	sel, err = Select(provenanceFixture(true), Policy{})
	capErr(t, err, "policy.refused", reasonGraphLimitExceeded)
	if !reflect.DeepEqual(sel, Selection{}) {
		t.Fatalf("over provenance cap returned selection")
	}
}

func TestOrphanCapsSelectionTargets(t *testing.T) {
	makeTargets := func(n int, nameLen int) Snapshot {
		pkgs := make([]Package, n)
		sync := make([]string, n)
		for i := range pkgs {
			name := fmt.Sprintf("t%03d", i)
			if nameLen > len(name) {
				name += strings.Repeat("a", nameLen-len(name))
			}
			pkgs[i] = capPkg(name, ReasonDependency, nil, nil, nil)
			sync[i] = name
		}
		return capSnapshot(pkgs, sync, nil)
	}
	snap := makeTargets(MaxSelectionTargets, 0)
	sel, err := Select(snap, Policy{})
	part1RequireNoError(t, err)
	if len(sel.Candidates) != MaxSelectionTargets {
		t.Fatalf("candidates = %d, want %d", len(sel.Candidates), MaxSelectionTargets)
	}

	snap = makeTargets(MaxSelectionTargets, 255)
	sel, err = Select(snap, Policy{})
	part1RequireNoError(t, err)
	if len(sel.Candidates) != MaxSelectionTargets {
		t.Fatalf("max-name candidates = %d", len(sel.Candidates))
	}
	total := 0
	for _, c := range sel.Candidates {
		total += len(c.Name)
	}
	if total > MaxSelectionTargetBytes {
		t.Fatalf("fixture target bytes = %d > cap", total)
	}

	snap = makeTargets(MaxSelectionTargets+1, 0)
	sel, err = Select(snap, Policy{})
	capErr(t, err, "policy.refused", reasonTargetLimitExceeded)
	if !reflect.DeepEqual(sel, Selection{}) {
		t.Fatalf("over target count returned selection")
	}

	// MaxSelectionTargetBytes is unreachable through valid snapshot names, so
	// verify the internal guard directly at the exact boundary.
	names := make([]string, MaxSelectionTargets)
	for i := range names {
		names[i] = strings.Repeat("a", 256)
	}
	if err := checkSelectionTargets(names); err != nil {
		t.Fatalf("exact target byte boundary rejected: %v", err)
	}
	names[len(names)-1] += "a"
	oe := checkSelectionTargets(names)
	if oe == nil || oe.Code != "policy.refused" || oe.Reason != reasonTargetLimitExceeded {
		t.Fatalf("over target byte boundary err = %#v", oe)
	}
}

func outputCapOverFixture() Snapshot {
	const depCount = 256
	const provCount = 257
	nameOf := func(prefix string, i int, fill byte) string {
		base := fmt.Sprintf("%s%03d", prefix, i)
		return base + strings.Repeat(string(fill), 255-len(base))
	}
	pkgs := make([]Package, 0, depCount+provCount)
	sync := make([]string, 0, depCount+provCount)
	for i := 0; i < depCount; i++ {
		name := nameOf("d", i, 'a')
		pkgs = append(pkgs, capPkg(name, ReasonExplicit, []Dependency{{Name: "virt"}}, nil, nil))
		sync = append(sync, name)
	}
	for i := 0; i < provCount; i++ {
		name := nameOf("p", i, 'b')
		pkgs = append(pkgs, capPkg(name, ReasonDependency, nil, nil, []Provision{{Name: "virt"}}))
		sync = append(sync, name)
	}
	return capSnapshot(pkgs, sync, nil)
}

func TestOrphanSelectionOutputCap(t *testing.T) {
	sel, err := Select(outputCapOverFixture(), Policy{})
	capErr(t, err, "policy.refused", reasonGraphLimitExceeded)
	if !reflect.DeepEqual(sel, Selection{}) {
		t.Fatalf("over output cap returned selection")
	}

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
	part1RequireNoError(t, err)
	versionLen := MaxSelectionOutputBytes - len(raw)
	if versionLen < 0 {
		t.Fatalf("base output already exceeds cap")
	}
	version := strings.Repeat("a", versionLen)
	base.Protected[0].Version = version
	if e := checkSelectionOutputSize(base); e != nil {
		t.Fatalf("exact output boundary rejected: %v", e)
	}
	base.Protected[0].Version = version + "a"
	e := checkSelectionOutputSize(base)
	if e == nil || e.Code != "policy.refused" || e.Reason != reasonGraphLimitExceeded {
		t.Fatalf("over output boundary err = %#v", e)
	}
}

func holdWorkSnapshot(count int) Snapshot {
	nameLen := 255
	pkgs := make([]Package, count)
	for i := range pkgs {
		base := fmt.Sprintf("h%04d", i)
		name := base + strings.Repeat("a", nameLen-len(base))
		pkgs[i] = capPkg(name, ReasonExplicit, nil, nil, nil)
	}
	pattern := strings.Repeat("?", MaxHoldPatternBytes)
	return capSnapshot(pkgs, nil, []string{pattern})
}

func TestOrphanCapsHoldMatchWork(t *testing.T) {
	// Each match costs len(atoms)*(len(name)+1) = 256*256 = 65536 cells.
	// 1024 packages hit MaxHoldMatchWork exactly; 1025 exceed it.
	sel, err := Select(holdWorkSnapshot(1024), Policy{})
	part1RequireNoError(t, err)
	if len(sel.Candidates) != 0 || len(sel.Protected) != 1024 {
		t.Fatalf("work boundary selection candidates=%d protected=%d", len(sel.Candidates), len(sel.Protected))
	}
	sel, err = Select(holdWorkSnapshot(1025), Policy{})
	capErr(t, err, "policy.refused", reasonGraphLimitExceeded)
	if !reflect.DeepEqual(sel, Selection{}) {
		t.Fatalf("over hold work cap returned selection")
	}
}

func TestOrphanSelectionIterativeDeepChain(t *testing.T) {
	const n = MaxInstalledPackages
	t.Run("deep_reachable_chain", func(t *testing.T) {
		pkgs := make([]Package, n)
		sync := make([]string, n)
		for i := 0; i < n; i++ {
			name := fmt.Sprintf("p%05d", i)
			sync[i] = name
			var deps []Dependency
			if i+1 < n {
				deps = []Dependency{{Name: fmt.Sprintf("p%05d", i+1)}}
			}
			reason := ReasonDependency
			if i == 0 {
				reason = ReasonExplicit
			}
			pkgs[i] = capPkg(name, reason, deps, nil, nil)
		}
		sel, err := Select(capSnapshot(pkgs, sync, nil), Policy{})
		part1RequireNoError(t, err)
		if len(sel.Candidates) != 0 || len(sel.Protected) != n {
			t.Fatalf("deep chain candidates=%d protected=%d", len(sel.Candidates), len(sel.Protected))
		}
		last := mustFindProtected(t, sel, fmt.Sprintf("p%05d", n-1))
		if !reflect.DeepEqual(last.Reasons, []string{"required_by"}) || len(last.RequiredBy) != 1 {
			t.Fatalf("deep chain last = %#v", last)
		}
	})

	t.Run("reachable_16384_cycle", func(t *testing.T) {
		pkgs := make([]Package, n)
		sync := make([]string, n)
		for i := 0; i < n; i++ {
			name := fmt.Sprintf("c%05d", i)
			next := fmt.Sprintf("c%05d", (i+1)%n)
			sync[i] = name
			reason := ReasonDependency
			if i == 0 {
				reason = ReasonExplicit
			}
			pkgs[i] = capPkg(name, reason, []Dependency{{Name: next}}, nil, nil)
		}
		sel, err := Select(capSnapshot(pkgs, sync, nil), Policy{})
		part1RequireNoError(t, err)
		if len(sel.Candidates) != 0 || len(sel.Protected) != n {
			t.Fatalf("reachable cycle candidates=%d protected=%d", len(sel.Candidates), len(sel.Protected))
		}
		first := mustFindProtected(t, sel, "c00000")
		if !reflect.DeepEqual(first.Reasons, []string{"explicit", "required_by"}) {
			t.Fatalf("cycle root reasons = %#v", first.Reasons)
		}
		if !reflect.DeepEqual(first.RequiredBy, []string{fmt.Sprintf("c%05d", n-1)}) {
			t.Fatalf("cycle root required_by = %#v", first.RequiredBy)
		}
	})

	t.Run("candidate_cycle_at_target_limit", func(t *testing.T) {
		m := MaxSelectionTargets
		pkgs := make([]Package, m)
		sync := make([]string, m)
		for i := 0; i < m; i++ {
			name := fmt.Sprintf("k%03d", i)
			next := fmt.Sprintf("k%03d", (i+1)%m)
			sync[i] = name
			pkgs[i] = capPkg(name, ReasonDependency, []Dependency{{Name: next}}, nil, nil)
		}
		sel, err := Select(capSnapshot(pkgs, sync, nil), Policy{})
		part1RequireNoError(t, err)
		if len(sel.Candidates) != m {
			t.Fatalf("candidates = %d, want %d", len(sel.Candidates), m)
		}
		for _, c := range sel.Candidates {
			if c.Classification != CategoryCycle {
				t.Fatalf("candidate %q class = %q", c.Name, c.Classification)
			}
		}
		if len(sel.Warnings) != 1 || sel.Warnings[0].Code != "planner.orphan.cycle" {
			t.Fatalf("warnings = %#v", sel.Warnings)
		}
	})

	t.Run("candidate_chain_at_target_limit", func(t *testing.T) {
		m := MaxSelectionTargets
		pkgs := make([]Package, m)
		sync := make([]string, m)
		for i := 0; i < m; i++ {
			name := fmt.Sprintf("s%03d", i)
			sync[i] = name
			var deps []Dependency
			if i+1 < m {
				deps = []Dependency{{Name: fmt.Sprintf("s%03d", i+1)}}
			}
			pkgs[i] = capPkg(name, ReasonDependency, deps, nil, nil)
		}
		sel, err := Select(capSnapshot(pkgs, sync, nil), Policy{})
		part1RequireNoError(t, err)
		if len(sel.Candidates) != m {
			t.Fatalf("candidates = %d, want %d", len(sel.Candidates), m)
		}
		for i, c := range sel.Candidates {
			want := CategoryCascade
			if i == 0 {
				want = CategorySeed
			}
			if c.Classification != want {
				t.Fatalf("candidate %q class = %q, want %q", c.Name, c.Classification, want)
			}
		}
	})
}

func TestOrphanSelectionNearCapWorkBound(t *testing.T) {
	const dependers = 128
	const providers = 1024
	pkgs := make([]Package, 0, dependers+providers)
	sync := make([]string, 0, dependers+providers)
	for i := 0; i < dependers; i++ {
		name := fmt.Sprintf("d%03d", i)
		sync = append(sync, name)
		pkgs = append(pkgs, capPkg(name, ReasonExplicit, []Dependency{{Name: "virt"}}, nil, nil))
	}
	for i := 0; i < providers; i++ {
		name := fmt.Sprintf("p%04d", i)
		sync = append(sync, name)
		pkgs = append(pkgs, capPkg(name, ReasonDependency, nil, nil, []Provision{{Name: "virt"}}))
	}
	snap := capSnapshot(pkgs, sync, nil)

	type result struct {
		sel Selection
		err error
	}
	done := make(chan result, 1)
	go func() {
		sel, err := Select(snap, Policy{})
		done <- result{sel: sel, err: err}
	}()
	select {
	case res := <-done:
		part1RequireNoError(t, res.err)
		if len(res.sel.Candidates) != 0 || len(res.sel.Protected) != dependers+providers {
			t.Fatalf("near-cap selection candidates=%d protected=%d", len(res.sel.Candidates), len(res.sel.Protected))
		}
		p := mustFindProtected(t, res.sel, "p0000")
		if len(p.RequiredBy) != dependers {
			t.Fatalf("provider required_by = %d, want %d", len(p.RequiredBy), dependers)
		}
		wantReq := make([]string, dependers)
		for i := range wantReq {
			wantReq[i] = fmt.Sprintf("d%03d", i)
		}
		sorted := append([]string(nil), wantReq...)
		sort.Strings(sorted)
		if !reflect.DeepEqual(p.RequiredBy, sorted) {
			t.Fatalf("provider required_by not sorted")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("near-cap selection exceeded hang guard")
	}
}
