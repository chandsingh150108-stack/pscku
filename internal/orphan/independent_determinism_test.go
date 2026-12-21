package orphan

import (
	"math/rand"
	"reflect"
	"testing"
)

func independentDeterminismFixture() (Snapshot, Policy) {
	zapp := independentPkg("Zapp", ReasonExplicit)
	zapp.Depends = []Dependency{independentDep("virt", ">=2"), independentDep("lib", "")}
	zapp.OptionalDeps = []OptionalDependency{independentOpt("tool", ">=1", "tool feature")}

	alib := independentPkgVersioned("alib", "1.0-1", ReasonDependency)
	alib.Provides = []Provision{independentProv("foo", "1"), independentProv("virt", "2.1")}
	alib.BackupFiles = []BackupFile{independentBackup("/etc/alib.conf", "modified")}

	blib := independentPkgVersioned("blib", "1.0-1", ReasonDependency)
	blib.Provides = []Provision{independentProv("virt", "2.0"), independentProv("foo", "")}

	cycA := independentPkg("cycA", ReasonDependency)
	cycA.Depends = []Dependency{independentDep("cycB", "")}
	cycB := independentPkg("cycB", ReasonDependency)
	cycB.Depends = []Dependency{independentDep("cycA", "")}
	cycC := independentPkg("cycC", ReasonDependency)
	cycC.Depends = []Dependency{independentDep("cycD", "")}
	cycD := independentPkg("cycD", ReasonDependency)
	cycD.Depends = []Dependency{independentDep("cycC", "")}

	seedTop := independentPkg("seedTop", ReasonDependency)
	seedTop.Depends = []Dependency{independentDep("cascMid", "")}
	cascMid := independentPkg("cascMid", ReasonDependency)
	cascMid.Depends = []Dependency{independentDep("cascLeaf", "")}
	cascLeaf := independentPkg("cascLeaf", ReasonDependency)
	cascLeaf.BackupFiles = []BackupFile{independentBackup("/var/casc", "unreadable")}

	lowprov := independentPkg("lowprov", ReasonDependency)
	lowprov.Provides = []Provision{independentProv("virt", "1.0")}
	unprov := independentPkg("unprov", ReasonDependency)
	unprov.Provides = []Provision{independentProv("virt", "")}

	tool := independentPkgVersioned("tool", "1.0-1", ReasonDependency)
	lib := independentPkg("lib", ReasonDependency)
	foreignpkg := independentPkg("foreignpkg", ReasonDependency)
	heldpkg := independentPkg("heldpkg", ReasonDependency)
	keptroot := independentPkg("keptroot", ReasonDependency)
	keptroot.Depends = []Dependency{independentDep("keptdep", "")}
	keptdep := independentPkg("keptdep", ReasonDependency)

	pkgs := []Package{
		alib, cycB, seedTop, lowprov, blib, cycD, cascMid, zapp,
		foreignpkg, cycA, heldpkg, tool, cascLeaf, keptdep, unprov,
		keptroot, cycC, lib,
	}
	syncNames := []string{
		"keptdep", "cycD", "lib", "alib", "Zapp", "tool", "cascLeaf", "blib",
		"unprov", "seedTop", "cycB", "keptroot", "heldpkg", "cascMid", "Zapp",
		"lowprov", "cycA", "cycC", "cycB",
	}
	return independentSnapshot(pkgs, syncNames, []string{"hold*", "noMatch?", "hold*"}),
		Policy{Keep: []string{"keptroot", "keptroot"}}
}

func independentDeterminismShuffle(rng *rand.Rand, snap Snapshot, policy Policy) (Snapshot, Policy) {
	out := snap
	if snap.Packages != nil {
		clones := make([]Package, len(snap.Packages))
		for i, pkg := range snap.Packages {
			pkg = independentClonePackage(pkg)
			pkg.Depends = independentShuffleSlice(rng, pkg.Depends)
			pkg.OptionalDeps = independentShuffleSlice(rng, pkg.OptionalDeps)
			pkg.Provides = independentShuffleSlice(rng, pkg.Provides)
			pkg.BackupFiles = independentShuffleSlice(rng, pkg.BackupFiles)
			clones[i] = pkg
		}
		out.Packages = independentShuffleSlice(rng, clones)
	}
	out.SyncNames = independentShuffleSlice(rng, snap.SyncNames)
	out.HoldPkg = independentShuffleSlice(rng, snap.HoldPkg)
	out.Repositories = independentCloneStrings(snap.Repositories)
	out.Architecture = independentCloneStrings(snap.Architecture)
	outPolicy := independentClonePolicy(policy)
	outPolicy.Keep = independentShuffleSlice(rng, outPolicy.Keep)
	return out, outPolicy
}

func TestIndependentSelectionDeterministicUnderShufflingAndRepeatedRuns(t *testing.T) {
	snap, basePolicy := independentDeterminismFixture()
	snapBefore := independentCloneSnapshot(snap)
	basePolicyBefore := independentClonePolicy(basePolicy)
	policies := []Policy{
		basePolicy,
		{IncludeForeign: true, Keep: independentCloneStrings(basePolicy.Keep)},
		{IncludeOptional: true, Keep: independentCloneStrings(basePolicy.Keep)},
		{IncludeForeign: true, IncludeOptional: true, Keep: independentCloneStrings(basePolicy.Keep)},
	}

	for policyIndex, policy := range policies {
		baseSel := independentSelect(t, snap, policy)
		if !baseSel.NoOp && len(baseSel.Candidates) == 0 {
			t.Fatalf("policy %d inconsistent no-op/candidates", policyIndex)
		}
		baseJSON := append([]byte(nil), independentOutputJSON(t, baseSel)...)
		baseOutput := baseSel.Output()
		baseDigest := baseSel.SnapshotDigest
		basePolicyFP := baseSel.PolicyFingerprint
		directDigest, err := SnapshotDigest(snap, policy)
		if err != nil {
			t.Fatalf("SnapshotDigest: %v", err)
		}
		directFP, err := PolicyFingerprint(policy)
		if err != nil {
			t.Fatalf("PolicyFingerprint: %v", err)
		}
		if directDigest != baseDigest || directFP != basePolicyFP {
			t.Fatalf("selection digests differ from direct digests: %s/%s vs %s/%s",
				baseDigest, basePolicyFP, directDigest, directFP)
		}

		for run := 0; run < 20; run++ {
			repeated := independentSelect(t, snap, policy)
			if got := independentOutputJSON(t, repeated); string(got) != string(baseJSON) {
				t.Fatalf("policy %d repeated run %d output drift:\n%s\n%s", policyIndex, run, got, baseJSON)
			}
			if repeated.SnapshotDigest != baseDigest || repeated.PolicyFingerprint != basePolicyFP {
				t.Fatalf("policy %d repeated run %d digest drift", policyIndex, run)
			}
			if !reflect.DeepEqual(repeated.Output(), baseOutput) {
				t.Fatalf("policy %d repeated run %d Output struct drift", policyIndex, run)
			}
		}

		rng := rand.New(rand.NewSource(int64(20261222 + policyIndex)))
		for variant := 0; variant < 12; variant++ {
			shSnap, shPolicy := independentDeterminismShuffle(rng, snap, policy)
			shSel, err := Select(shSnap, shPolicy)
			if err != nil {
				t.Fatalf("policy %d shuffled variant %d: %v", policyIndex, variant, err)
			}
			if got := independentOutputJSON(t, shSel); string(got) != string(baseJSON) {
				t.Fatalf("policy %d shuffled variant %d output drift:\n%s\n%s", policyIndex, variant, got, baseJSON)
			}
			if shSel.SnapshotDigest != baseDigest || shSel.PolicyFingerprint != basePolicyFP {
				t.Fatalf("policy %d shuffled variant %d selection digest drift: %s/%s",
					policyIndex, variant, shSel.SnapshotDigest, shSel.PolicyFingerprint)
			}
			if !reflect.DeepEqual(shSel.Output(), baseOutput) {
				t.Fatalf("policy %d shuffled variant %d Output struct drift", policyIndex, variant)
			}
			if !reflect.DeepEqual(shSel.TargetNames(), baseSel.TargetNames()) {
				t.Fatalf("policy %d shuffled variant %d TargetNames drift", policyIndex, variant)
			}
			if !reflect.DeepEqual(shSel.Provenance, baseSel.Provenance) ||
				!reflect.DeepEqual(shSel.HoldExclusions, baseSel.HoldExclusions) ||
				!reflect.DeepEqual(shSel.Warnings, baseSel.Warnings) {
				t.Fatalf("policy %d shuffled variant %d internal arrays drift", policyIndex, variant)
			}
			shDigest, err := SnapshotDigest(shSnap, shPolicy)
			if err != nil {
				t.Fatalf("shuffled SnapshotDigest: %v", err)
			}
			shFP, err := PolicyFingerprint(shPolicy)
			if err != nil {
				t.Fatalf("shuffled PolicyFingerprint: %v", err)
			}
			if shDigest != baseDigest || shFP != basePolicyFP {
				t.Fatalf("policy %d shuffled variant %d direct digest drift: %s/%s",
					policyIndex, variant, shDigest, shFP)
			}
		}
	}

	if !reflect.DeepEqual(snap, snapBefore) {
		t.Fatalf("repeated/shuffled selection mutated base snapshot:\ngot  %#v\nwant %#v", snap, snapBefore)
	}
	if !reflect.DeepEqual(basePolicy, basePolicyBefore) {
		t.Fatalf("repeated/shuffled selection mutated base policy: %#v", basePolicy)
	}
}

func TestIndependentErrorDeterminismUnderInputShuffle(t *testing.T) {
	unknown := independentSnapshot([]Package{
		independentPkg("zunknown", ReasonUnknown),
		independentPkg("root", ReasonExplicit),
		independentPkg("aunknown", ReasonUnknown),
	}, []string{"zunknown", "root", "aunknown"}, nil)
	rng := rand.New(rand.NewSource(77))
	for i := 0; i < 12; i++ {
		variant := independentCloneSnapshot(unknown)
		variant.Packages = independentShuffleSlice(rng, variant.Packages)
		variant.SyncNames = independentShuffleSlice(rng, variant.SyncNames)
		sel, err := Select(variant, Policy{})
		oe := independentRequireError(t, err, "policy.refused", "installed_reason_unknown")
		if oe.Subject != "aunknown" {
			t.Fatalf("variant %d subject = %q, want aunknown", i, oe.Subject)
		}
		if !reflect.DeepEqual(sel, Selection{}) {
			t.Fatalf("variant %d returned Selection: %+v", i, sel)
		}
	}

	keepSnap := independentSnapshot([]Package{
		independentPkg("alpha", ReasonDependency),
		independentPkg("app", ReasonExplicit),
	}, []string{"alpha", "app"}, nil)
	keepValues := []string{"zeta", "abe", "absent", "alpha", "zeta"}
	for i := 0; i < 12; i++ {
		keep := independentShuffleSlice(rng, keepValues)
		sel, err := Select(independentCloneSnapshot(keepSnap), Policy{Keep: keep})
		oe := independentRequireError(t, err, "planner.package.not_found", "keep_not_installed")
		got, ok := oe.Details["targets"].([]string)
		if !ok {
			t.Fatalf("variant %d targets type = %T", i, oe.Details["targets"])
		}
		independentRequireStrings(t, "missing targets", got, []string{"abe", "absent", "zeta"})
		if !reflect.DeepEqual(sel, Selection{}) {
			t.Fatalf("variant %d returned Selection: %+v", i, sel)
		}
	}
}

func TestIndependentDigestCanonicalizationAndSemanticSensitivity(t *testing.T) {
	app := independentPkg("app", ReasonExplicit)
	app.Depends = []Dependency{independentDep("lib", ">=1"), independentDep("tool", "")}
	app.OptionalDeps = []OptionalDependency{independentOpt("opt", "", "description")}
	app.Provides = []Provision{independentProv("app", "1.0-1")}
	app.BackupFiles = []BackupFile{independentBackup("/etc/app.conf", "modified")}
	lib := independentPkg("lib", ReasonDependency)
	lib.Provides = []Provision{independentProv("virt", "2"), independentProv("lib", "")}
	lib.BackupFiles = []BackupFile{independentBackup("/etc/lib.conf", "unreadable")}
	tool := independentPkg("tool", ReasonDependency)
	baseSnap := independentSnapshot([]Package{tool, lib, app},
		[]string{"tool", "app", "lib", "app"}, []string{"hold*"})
	basePolicy := Policy{Keep: []string{"lib", "lib"}}
	baseDigest, err := SnapshotDigest(baseSnap, basePolicy)
	if err != nil {
		t.Fatalf("base SnapshotDigest: %v", err)
	}
	basePolicyFP, err := PolicyFingerprint(basePolicy)
	if err != nil {
		t.Fatalf("base PolicyFingerprint: %v", err)
	}

	t.Run("normalization_keeps_digest", func(t *testing.T) {
		variant := independentCloneSnapshot(baseSnap)
		variant.Packages = []Package{variant.Packages[2], variant.Packages[0], variant.Packages[1]}
		for i := range variant.Packages {
			pkg := &variant.Packages[i]
			for l, r := 0, len(pkg.Depends)-1; l < r; l, r = l+1, r-1 {
				pkg.Depends[l], pkg.Depends[r] = pkg.Depends[r], pkg.Depends[l]
			}
			for l, r := 0, len(pkg.Provides)-1; l < r; l, r = l+1, r-1 {
				pkg.Provides[l], pkg.Provides[r] = pkg.Provides[r], pkg.Provides[l]
			}
			for l, r := 0, len(pkg.BackupFiles)-1; l < r; l, r = l+1, r-1 {
				pkg.BackupFiles[l], pkg.BackupFiles[r] = pkg.BackupFiles[r], pkg.BackupFiles[l]
			}
		}
		variant.SyncNames = []string{"app", "lib", "tool"}
		variant.HoldPkg = []string{"hold*"}
		digest, err := SnapshotDigest(variant, Policy{Keep: []string{"lib"}})
		if err != nil {
			t.Fatalf("variant SnapshotDigest: %v", err)
		}
		if digest != baseDigest {
			t.Fatalf("normalized variant digest = %s, want %s", digest, baseDigest)
		}
		fp, err := PolicyFingerprint(Policy{Keep: []string{"lib"}})
		if err != nil {
			t.Fatalf("variant PolicyFingerprint: %v", err)
		}
		if fp != basePolicyFP {
			t.Fatalf("normalized policy fingerprint = %s, want %s", fp, basePolicyFP)
		}
	})

	t.Run("backup_and_relation_order_inert", func(t *testing.T) {
		variant := independentCloneSnapshot(baseSnap)
		for i := range variant.Packages {
			pkg := &variant.Packages[i]
			pkg.BackupFiles = []BackupFile{}
			if pkg.Name == "app" {
				pkg.Depends = []Dependency{independentDep("tool", ""), independentDep("lib", ">=1")}
			}
			if pkg.Name == "lib" {
				pkg.Provides = []Provision{independentProv("lib", ""), independentProv("virt", "2")}
			}
		}
		digest, err := SnapshotDigest(variant, basePolicy)
		if err != nil {
			t.Fatalf("variant SnapshotDigest: %v", err)
		}
		if digest != baseDigest {
			t.Fatalf("relation/backup variant digest = %s, want %s", digest, baseDigest)
		}
	})

	semanticMutations := []struct {
		name   string
		mutate func(*Snapshot, *Policy)
	}{
		{
			name: "package_version",
			mutate: func(s *Snapshot, p *Policy) {
				for i := range s.Packages {
					if s.Packages[i].Name == "lib" {
						s.Packages[i].Version = "1.0-2"
					}
				}
			},
		},
		{
			name: "package_arch",
			mutate: func(s *Snapshot, p *Policy) {
				for i := range s.Packages {
					if s.Packages[i].Name == "lib" {
						s.Packages[i].Arch = "aarch64"
					}
				}
			},
		},
		{
			name: "package_reason",
			mutate: func(s *Snapshot, p *Policy) {
				for i := range s.Packages {
					if s.Packages[i].Name == "tool" {
						s.Packages[i].Reason = ReasonExplicit
					}
				}
			},
		},
		{
			name: "depends",
			mutate: func(s *Snapshot, p *Policy) {
				for i := range s.Packages {
					if s.Packages[i].Name == "app" {
						s.Packages[i].Depends = append(s.Packages[i].Depends, independentDep("extra", ""))
					}
				}
			},
		},
		{
			name: "optional_deps",
			mutate: func(s *Snapshot, p *Policy) {
				for i := range s.Packages {
					if s.Packages[i].Name == "app" {
						s.Packages[i].OptionalDeps = []OptionalDependency{independentOpt("other", "", "description")}
					}
				}
			},
		},
		{
			name: "optional_description",
			mutate: func(s *Snapshot, p *Policy) {
				for i := range s.Packages {
					if s.Packages[i].Name == "app" && len(s.Packages[i].OptionalDeps) > 0 {
						s.Packages[i].OptionalDeps[0].Description = "different description"
					}
				}
			},
		},
		{
			name: "provides",
			mutate: func(s *Snapshot, p *Policy) {
				for i := range s.Packages {
					if s.Packages[i].Name == "lib" {
						s.Packages[i].Provides = append(s.Packages[i].Provides, independentProv("virt2", "1"))
					}
				}
			},
		},
		{
			name: "sync_names",
			mutate: func(s *Snapshot, p *Policy) {
				s.SyncNames = append(s.SyncNames, "extra")
			},
		},
		{
			name: "repository_order",
			mutate: func(s *Snapshot, p *Policy) {
				s.Repositories = []string{"core", "extra"}
			},
		},
		{
			name: "hold_patterns",
			mutate: func(s *Snapshot, p *Policy) {
				s.HoldPkg = []string{"hold*", "more*"}
			},
		},
		{
			name: "architecture",
			mutate: func(s *Snapshot, p *Policy) {
				s.Architecture = []string{"x86_64", "aarch64"}
			},
		},
		{
			name: "db_path",
			mutate: func(s *Snapshot, p *Policy) {
				s.DBPath = "/var/lib/pacman2"
			},
		},
		{
			name: "config_fingerprint",
			mutate: func(s *Snapshot, p *Policy) {
				s.ConfigFingerprint = "sha256:independent-config-2"
			},
		},
		{
			name: "root_fingerprint",
			mutate: func(s *Snapshot, p *Policy) {
				s.RootFingerprint = "sha256:independent-root-2"
			},
		},
		{
			name: "policy_include_foreign",
			mutate: func(s *Snapshot, p *Policy) {
				p.IncludeForeign = true
			},
		},
		{
			name: "policy_include_optional",
			mutate: func(s *Snapshot, p *Policy) {
				p.IncludeOptional = true
			},
		},
		{
			name: "policy_keep",
			mutate: func(s *Snapshot, p *Policy) {
				p.Keep = []string{"tool"}
			},
		},
	}
	for _, tc := range semanticMutations {
		t.Run(tc.name, func(t *testing.T) {
			variantSnap := independentCloneSnapshot(baseSnap)
			variantPolicy := independentClonePolicy(basePolicy)
			tc.mutate(&variantSnap, &variantPolicy)
			digest, err := SnapshotDigest(variantSnap, variantPolicy)
			if err != nil {
				t.Fatalf("mutated SnapshotDigest: %v", err)
			}
			if digest == baseDigest {
				t.Fatalf("semantic mutation %q did not change snapshot digest", tc.name)
			}
		})
	}
}
