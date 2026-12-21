package orphan

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func propMakePackage(rng *rand.Rand, name string) Package {
	versions := []string{"1.0-1", "1.5-2", "2.0-1"}
	pkg := Package{
		Name:         name,
		Version:      versions[rng.Intn(len(versions))],
		Arch:         "x86_64",
		Reason:       ReasonDependency,
		Depends:      []Dependency{},
		OptionalDeps: []OptionalDependency{},
		Provides:     []Provision{},
		BackupFiles:  []BackupFile{},
	}
	if rng.Intn(3) == 0 {
		pkg.Reason = ReasonExplicit
	}
	provPool := []Provision{{Name: "virt0", Version: "2.0"}, {Name: "virt1"}, {Name: name}}
	for _, prov := range provPool {
		if rng.Intn(3) == 0 {
			pkg.Provides = append(pkg.Provides, prov)
		}
	}
	depNames := append([]string{"virt0", "virt1"}, propAllNames()...)
	constraints := []string{"", ">=1", "=1.0-1"}
	for _, dn := range depNames {
		if rng.Intn(4) != 0 {
			continue
		}
		dep := Dependency{Name: dn, Constraint: constraints[rng.Intn(len(constraints))]}
		// Keep generated graphs valid: never create a self-dependency.
		if ok, _, err := Satisfies(pkg, dep); err != nil {
			panic(err)
		} else if ok {
			continue
		}
		pkg.Depends = append(pkg.Depends, dep)
		if rng.Intn(6) == 0 {
			pkg.Depends = append(pkg.Depends, dep)
		}
	}
	optNames := []string{"opt0", "opt1", "virt0", "virt1"}
	for _, on := range optNames {
		if rng.Intn(4) != 0 {
			continue
		}
		opt := OptionalDependency{Name: on, Constraint: constraints[rng.Intn(len(constraints))]}
		if rng.Intn(2) == 0 {
			opt.Description = "description " + on
		}
		pkg.OptionalDeps = append(pkg.OptionalDeps, opt)
	}
	states := []string{"modified", "unmodified", "unreadable", "missing"}
	if rng.Intn(2) == 0 {
		pkg.BackupFiles = append(pkg.BackupFiles, BackupFile{
			Path:  "/etc/" + name + ".conf",
			State: states[rng.Intn(len(states))],
		})
	}
	return pkg
}

func propAllNames() []string {
	return []string{"pkg00", "pkg01", "pkg02", "pkg03", "pkg04", "pkg05", "pkg06", "pkg07", "pkg08", "pkg09", "pkg10", "pkg11"}
}

func propGenerateSnapshot(seed int64) (Snapshot, Policy) {
	rng := rand.New(rand.NewSource(seed))
	n := 2 + rng.Intn(11)
	pkgs := make([]Package, n)
	for i := 0; i < n; i++ {
		pkgs[i] = propMakePackage(rng, fmt.Sprintf("pkg%02d", i))
	}
	var syncNames []string
	for _, p := range pkgs {
		if rng.Intn(4) != 0 {
			syncNames = append(syncNames, p.Name)
		}
	}
	if len(syncNames) == 0 {
		syncNames = []string{pkgs[0].Name}
	}
	var hold []string
	if rng.Intn(3) == 0 {
		hold = []string{"pkg0*"}
	}
	var keep []string
	if rng.Intn(4) == 0 {
		keep = []string{pkgs[rng.Intn(n)].Name}
	}
	policy := Policy{
		IncludeForeign:  rng.Intn(2) == 0,
		IncludeOptional: rng.Intn(2) == 0,
		Keep:            keep,
	}
	return capSnapshot(pkgs, syncNames, hold), policy
}

func propEdgesAndReach(t *testing.T, snap Snapshot, policy Policy) (reach []bool, candidateEdge [][]int, sortedPkgs []Package, roots []bool) {
	t.Helper()
	pkgs := append([]Package(nil), snap.Packages...)
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].Name < pkgs[j].Name })
	n := len(pkgs)
	adj := make([][]int, n)
	for q := 0; q < n; q++ {
		for _, dep := range pkgs[q].Depends {
			for r := 0; r < n; r++ {
				ok, _, err := Satisfies(pkgs[r], dep)
				if err != nil {
					t.Fatalf("generated graph malformed: %v", err)
				}
				if ok {
					adj[q] = append(adj[q], r)
				}
			}
			sort.Ints(adj[q])
			dedup := adj[q][:0]
			prev := -1
			for _, r := range adj[q] {
				if r != prev {
					dedup = append(dedup, r)
					prev = r
				}
			}
			adj[q] = dedup
		}
	}
	syncSet := map[string]struct{}{}
	for _, s := range snap.SyncNames {
		syncSet[s] = struct{}{}
	}
	keepSet := map[string]struct{}{}
	for _, k := range policy.Keep {
		keepSet[k] = struct{}{}
	}
	holdPatterns, err := CompileHoldPatterns(snap.HoldPkg)
	if err != nil {
		t.Fatalf("generated hold patterns invalid: %v", err)
	}
	roots = make([]bool, n)
	for i, pkg := range pkgs {
		if pkg.Reason == ReasonExplicit {
			roots[i] = true
		}
		if _, ok := keepSet[pkg.Name]; ok {
			roots[i] = true
		}
		for _, pat := range holdPatterns {
			if pat.Match(pkg.Name) {
				roots[i] = true
			}
		}
		if !policy.IncludeForeign {
			if _, ok := syncSet[pkg.Name]; !ok {
				roots[i] = true
			}
		}
		if !policy.IncludeOptional {
			for _, owner := range pkgs {
				for _, opt := range owner.OptionalDeps {
					if ok, _, err := Satisfies(pkg, Dependency{Name: opt.Name, Constraint: opt.Constraint}); err != nil {
						t.Fatalf("optional match error: %v", err)
					} else if ok {
						roots[i] = true
					}
				}
			}
		}
	}
	reach = make([]bool, n)
	queue := make([]int, 0, n)
	for i, isRoot := range roots {
		if isRoot {
			reach[i] = true
			queue = append(queue, i)
		}
	}
	for head := 0; head < len(queue); head++ {
		for _, r := range adj[queue[head]] {
			if !reach[r] {
				reach[r] = true
				queue = append(queue, r)
			}
		}
	}
	return reach, adj, pkgs, roots
}

func assertSortedUnique(t *testing.T, name string, values []string) {
	t.Helper()
	if values == nil {
		t.Fatalf("%s is nil", name)
	}
	for i := 1; i < len(values); i++ {
		if values[i-1] >= values[i] {
			t.Fatalf("%s not strictly sorted/unique: %#v", name, values)
		}
	}
}

func TestOrphanGraphInvariants(t *testing.T) {
	for seed := int64(0); seed < 60; seed++ {
		seed := seed
		t.Run(fmt.Sprintf("seed_%02d", seed), func(t *testing.T) {
			snap, policy := propGenerateSnapshot(seed)
			sel, err := Select(snap, policy)
			part1RequireNoError(t, err)

			reach, adj, pkgs, _ := propEdgesAndReach(t, snap, policy)
			syncSet := map[string]struct{}{}
			for _, s := range snap.SyncNames {
				syncSet[s] = struct{}{}
			}
			keepSet := map[string]struct{}{}
			for _, k := range policy.Keep {
				keepSet[k] = struct{}{}
			}
			holdPatterns, err := CompileHoldPatterns(snap.HoldPkg)
			part1RequireNoError(t, err)

			candSet := map[string]bool{}
			candNames := make([]string, 0, len(sel.Candidates))
			for _, c := range sel.Candidates {
				candSet[c.Name] = true
				candNames = append(candNames, c.Name)
				if c.Reason != "dependency" {
					t.Fatalf("candidate reason = %q", c.Reason)
				}
				idx := sort.Search(len(pkgs), func(i int) bool { return pkgs[i].Name >= c.Name })
				if idx >= len(pkgs) || pkgs[idx].Name != c.Name {
					t.Fatalf("candidate %q not installed", c.Name)
				}
				if pkgs[idx].Reason != ReasonDependency {
					t.Fatalf("candidate %q reason = %v", c.Name, pkgs[idx].Reason)
				}
				if reach[idx] {
					t.Fatalf("candidate %q reachable from protected root", c.Name)
				}
				if _, isKeep := keepSet[c.Name]; isKeep {
					t.Fatalf("candidate %q is keep", c.Name)
				}
				for _, pat := range holdPatterns {
					if pat.Match(c.Name) {
						t.Fatalf("candidate %q matches hold pattern %q", c.Name, pat.String())
					}
				}
				_, inSync := syncSet[c.Name]
				if c.Foreign != !inSync {
					t.Fatalf("candidate %q foreign=%v, sync membership=%v", c.Name, c.Foreign, inSync)
				}
				if !policy.IncludeForeign && c.Foreign {
					t.Fatalf("candidate %q foreign while includeForeign=false", c.Name)
				}
				if c.Optional != (len(c.OptionalOf) > 0) {
					t.Fatalf("candidate %q optional flag mismatch", c.Name)
				}
				if !policy.IncludeOptional && c.Optional {
					t.Fatalf("candidate %q optional while includeOptional=false", c.Name)
				}
				assertSortedUnique(t, "candidate.RequiredBy", c.RequiredBy)
				assertSortedUnique(t, "candidate.OptionalOf", c.OptionalOf)
				for _, rn := range c.RequiredBy {
					if !candSet[rn] {
						// All requiredBy of a candidate must themselves be candidates.
						// candSet may not yet be fully populated; checked after loop.
					}
				}
				if c.Classification == CategorySeed && len(c.RequiredBy) != 0 {
					t.Fatalf("seed %q has required_by %#v", c.Name, c.RequiredBy)
				}
				if c.Classification == CategoryCascade && len(c.RequiredBy) == 0 {
					t.Fatalf("cascade %q has empty required_by", c.Name)
				}
			}
			for _, c := range sel.Candidates {
				for _, rn := range c.RequiredBy {
					if !candSet[rn] {
						t.Fatalf("candidate %q required_by non-candidate %q", c.Name, rn)
					}
				}
				if c.Classification == CategoryCycle {
					// Verify a candidate cycle path back to the node.
					start := sort.Search(len(pkgs), func(i int) bool { return pkgs[i].Name >= c.Name })
					if !propCyclePath(start, pkgs, adj, candSet) {
						t.Fatalf("candidate %q classified cycle without cycle path", c.Name)
					}
				}
			}
			assertSortedUnique(t, "candidate names", candNames)
			if sel.NoOp != (len(sel.Candidates) == 0) {
				t.Fatalf("NoOp mismatch")
			}

			protNames := make([]string, 0, len(sel.Protected))
			protSet := map[string]bool{}
			allowedReasons := map[string]bool{
				"explicit": true, "foreign": true, "hold": true,
				"keep": true, "optional": true, "required_by": true,
			}
			for _, p := range sel.Protected {
				protNames = append(protNames, p.Name)
				protSet[p.Name] = true
				if candSet[p.Name] {
					t.Fatalf("protected %q also candidate", p.Name)
				}
				assertSortedUnique(t, "protected reasons", p.Reasons)
				assertSortedUnique(t, "protected required_by", p.RequiredBy)
				assertSortedUnique(t, "protected optional_of", p.OptionalOf)
				for _, token := range p.Reasons {
					if !allowedReasons[token] {
						t.Fatalf("protected %q invalid reason token %q", p.Name, token)
					}
				}
				for _, rn := range p.RequiredBy {
					if candSet[rn] {
						t.Fatalf("protected %q required_by candidate %q", p.Name, rn)
					}
				}
			}
			assertSortedUnique(t, "protected names", protNames)
			if len(protNames)+len(candNames) != len(pkgs) {
				t.Fatalf("candidate+protected = %d, installed = %d", len(protNames)+len(candNames), len(pkgs))
			}
			if !reflect.DeepEqual(sel.TargetNames(), candNames) {
				t.Fatalf("TargetNames mismatch")
			}

			// I5: removing all candidates preserves at least one satisfier for
			// every protected package dependency.
			for q, pkg := range pkgs {
				if candSet[pkg.Name] {
					continue
				}
				for _, dep := range pkg.Depends {
					if len(adj[q]) == 0 {
						// No installed satisfier exists at all; removal cannot
						// reduce the satisfier set.
						continue
					}
					preserved := false
					for _, r := range adj[q] {
						if !candSet[pkgs[r].Name] {
							preserved = true
							break
						}
					}
					if !preserved {
						t.Fatalf("protected %q dependency %#v loses all satisfiers", pkg.Name, dep)
					}
				}
			}

			// Output shape invariants.
			out := sel.Output()
			if out.Candidates == nil || out.Protected == nil || out.Keep == nil {
				t.Fatalf("Output has nil arrays")
			}
			if out.NoOp != (len(out.Candidates) == 0) {
				t.Fatalf("Output NoOp mismatch")
			}
			for _, c := range out.Candidates {
				if c.OptionalOf == nil || c.RequiredBy == nil {
					t.Fatalf("output candidate nil arrays")
				}
			}
			for _, p := range out.Protected {
				if p.Reasons == nil || p.RequiredBy == nil || p.OptionalOf == nil {
					t.Fatalf("output protected nil arrays")
				}
			}

			// Reordered inputs must yield identical selection and bytes.
			rng := rand.New(rand.NewSource(seed + 1000))
			clone := fxCloneSnapshot(snap)
			permuteSnapshot(rng, &clone)
			keep := append([]string(nil), policy.Keep...)
			if len(keep) > 1 {
				permuteStrings(rng, keep)
			}
			sel2, err := Select(clone, Policy{
				IncludeForeign:  policy.IncludeForeign,
				IncludeOptional: policy.IncludeOptional,
				Keep:            keep,
			})
			part1RequireNoError(t, err)
			if !reflect.DeepEqual(sel, sel2) {
				t.Fatalf("reordered selection differs")
			}
			raw1, _ := json.Marshal(sel.Output())
			raw2, _ := json.Marshal(sel2.Output())
			if string(raw1) != string(raw2) {
				t.Fatalf("reordered output bytes differ")
			}
		})
	}
}

func propCyclePath(start int, pkgs []Package, adj [][]int, candSet map[string]bool) bool {
	queue := make([]int, 0, len(pkgs))
	seen := map[int]bool{}
	for _, nb := range adj[start] {
		if candSet[pkgs[nb].Name] {
			queue = append(queue, nb)
			seen[nb] = true
		}
	}
	for head := 0; head < len(queue); head++ {
		node := queue[head]
		if node == start {
			return true
		}
		for _, nb := range adj[node] {
			if !candSet[pkgs[nb].Name] || seen[nb] {
				continue
			}
			seen[nb] = true
			queue = append(queue, nb)
		}
	}
	return false
}

func TestOrphanGraphInvariantsBlockers(t *testing.T) {
	basePkgs := func() []Package {
		return []Package{
			capPkg("aaa", ReasonDependency, nil, nil, nil),
			capPkg("bbb", ReasonDependency, []Dependency{{Name: "aaa"}}, nil, nil),
			capPkg("ccc", ReasonDependency, nil, nil, nil),
		}
	}
	type mutation struct {
		name   string
		mutate func([]Package) []Package
		reason string
		subj   string
	}
	mutations := []mutation{
		{"unknown_reason", func(p []Package) []Package {
			p[1].Reason = ReasonUnknown
			return p
		}, reasonInstalledReasonUnknown, "bbb"},
		{"self_literal", func(p []Package) []Package {
			p[0].Depends = append(p[0].Depends, Dependency{Name: "aaa"})
			return p
		}, reasonInstalledMetadataInvalid, "aaa"},
		{"self_provides", func(p []Package) []Package {
			p[2].Provides = append(p[2].Provides, Provision{Name: "selfvirt", Version: "2.0"})
			p[2].Depends = append(p[2].Depends, Dependency{Name: "selfvirt", Constraint: ">=2"})
			return p
		}, reasonInstalledMetadataInvalid, "ccc"},
		{"malformed_version", func(p []Package) []Package {
			p[0].Version = ""
			return p
		}, reasonInstalledMetadataInvalid, "aaa"},
		{"malformed_arch", func(p []Package) []Package {
			p[0].Arch = "None"
			return p
		}, reasonInstalledMetadataInvalid, "aaa"},
		{"malformed_dependency", func(p []Package) []Package {
			p[1].Depends[0].Constraint = "not-a-constraint"
			return p
		}, reasonInstalledMetadataInvalid, "bbb"},
		{"malformed_provides", func(p []Package) []Package {
			p[2].Provides = append(p[2].Provides, Provision{Name: "bad", Version: "1<2"})
			return p
		}, reasonInstalledMetadataInvalid, "ccc"},
		{"malformed_backup", func(p []Package) []Package {
			p[0].BackupFiles = append(p[0].BackupFiles, BackupFile{Path: "relative", State: "modified"})
			return p
		}, reasonInstalledMetadataInvalid, "aaa"},
		{"duplicate_package", func(p []Package) []Package {
			return append(p, p[0])
		}, reasonInstalledMetadataInvalid, "aaa"},
	}
	for seed := int64(0); seed < 30; seed++ {
		m := mutations[int(seed)%len(mutations)]
		snap := capSnapshot(m.mutate(basePkgs()), nil, nil)
		sel, err := Select(snap, Policy{})
		if err == nil {
			t.Fatalf("seed %d mutation %s: expected error, got selection", seed, m.name)
		}
		oe, ok := err.(*Error)
		if !ok {
			t.Fatalf("seed %d mutation %s: error type %T", seed, m.name, err)
		}
		if oe.Code != "policy.refused" || oe.Reason != m.reason {
			t.Fatalf("seed %d mutation %s: error %s/%s, want policy.refused/%s", seed, m.name, oe.Code, oe.Reason, m.reason)
		}
		if oe.Subject != m.subj {
			t.Fatalf("seed %d mutation %s: subject %q, want %q", seed, m.name, oe.Subject, m.subj)
		}
		if !reflect.DeepEqual(sel, Selection{}) {
			t.Fatalf("seed %d mutation %s: blocker returned selection", seed, m.name)
		}
	}
}

func TestOrphanFixtureInvariants(t *testing.T) {
	cases := orphanFixtureCases()
	ids := make([]string, 0, len(cases))
	for id := range cases {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		for _, tc := range cases[id] {
			tc := tc
			if tc.WantErrCode != "" || tc.WantErrReason != "" {
				continue
			}
			t.Run(id+"_"+tc.Name, func(t *testing.T) {
				snap := buildFixtureSnapshot(t, tc.Spec)
				policy := Policy{
					IncludeForeign:  tc.IncludeForeign,
					IncludeOptional: tc.IncludeOptional,
					Keep:            append([]string(nil), tc.Spec.Keep...),
				}
				sel, err := Select(snap, policy)
				part1RequireNoError(t, err)
				assertSelectionMatchesFixture(t, tc, sel)

				// Backup state is inert for selection and digests.
				noBackup := fxCloneSnapshot(snap)
				for i := range noBackup.Packages {
					noBackup.Packages[i].BackupFiles = []BackupFile{}
				}
				sel2, err := Select(noBackup, policy)
				part1RequireNoError(t, err)
				if !reflect.DeepEqual(sel, sel2) {
					t.Fatalf("backup state changed selection")
				}

				// Candidate/protected partition and sorted arrays.
				candNames := make([]string, 0, len(sel.Candidates))
				candSet := map[string]bool{}
				for _, c := range sel.Candidates {
					candNames = append(candNames, c.Name)
					candSet[c.Name] = true
					if c.Reason != "dependency" {
						t.Fatalf("bad candidate reason %q", c.Reason)
					}
					if c.Optional != (len(c.OptionalOf) > 0) {
						t.Fatalf("candidate %q optional flag mismatch", c.Name)
					}
					assertSortedUnique(t, "candidate.required_by", c.RequiredBy)
					assertSortedUnique(t, "candidate.optional_of", c.OptionalOf)
				}
				assertSortedUnique(t, "candidate names", candNames)
				protNames := make([]string, 0, len(sel.Protected))
				for _, p := range sel.Protected {
					protNames = append(protNames, p.Name)
					if candSet[p.Name] {
						t.Fatalf("package %q both candidate and protected", p.Name)
					}
					assertSortedUnique(t, "protected reasons", p.Reasons)
					assertSortedUnique(t, "protected required_by", p.RequiredBy)
					assertSortedUnique(t, "protected optional_of", p.OptionalOf)
					for _, token := range p.Reasons {
						switch token {
						case "explicit", "foreign", "hold", "keep", "optional", "required_by":
						default:
							t.Fatalf("invalid protected reason %q", token)
						}
					}
				}
				assertSortedUnique(t, "protected names", protNames)
				if !strings.HasPrefix(sel.SnapshotDigest, "sha256:") || !strings.HasPrefix(sel.PolicyFingerprint, "sha256:") {
					t.Fatalf("digest format invalid")
				}
			})
		}
	}
}
