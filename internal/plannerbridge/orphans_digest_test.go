package plannerbridge

import (
	"sort"
	"testing"

	"pscku/internal/orphan"
)

func orphanDigestBase(t *testing.T) (Request, Input) {
	t.Helper()
	app := orphanTestPkg("app", orphan.ReasonExplicit)
	app.Depends = []orphan.Dependency{{Name: "lib"}}
	lib := orphanTestPkg("lib", orphan.ReasonDependency)
	lib.BackupFiles = []orphan.BackupFile{{Path: "/etc/lib.conf", State: "modified"}}
	lib2 := orphanTestPkg("lib2", orphan.ReasonDependency)
	return orphanTestBuild(t, orphanFixtureSpec{
		packages:  []orphan.Package{app, lib, lib2},
		syncNames: []string{"app", "lib", "lib2"},
		keep:      []string{"app", "lib"},
		dryRun:    true,
	})
}

func refreshOrphanDerived(t *testing.T, input *Input) {
	t.Helper()
	policy, err := orphan.NormalizePolicy(input.Orphan.Policy)
	if err != nil {
		t.Fatalf("NormalizePolicy: %v", err)
	}
	input.Orphan.Policy = policy
	installed, err := BuildOrphanInstalledState(input.Orphan.Snapshot, policy)
	if err != nil {
		t.Fatalf("BuildOrphanInstalledState: %v", err)
	}
	input.Installed = installed
	input.Catalog = BuildOrphanCatalog(input.Config, installed.SnapshotID, input.Catalog.Offline)
}

func orphanSnapshotPkg(input *Input, name string) *orphan.Package {
	for i := range input.Orphan.Snapshot.Packages {
		if input.Orphan.Snapshot.Packages[i].Name == name {
			return &input.Orphan.Snapshot.Packages[i]
		}
	}
	return nil
}

func orphanDigestTriple(t *testing.T, req Request, input Input) (string, string, string, []byte) {
	t.Helper()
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
	return reqDigest, ctxDigest, plan.PlanDigest, canonical
}

func TestOrphanRequestDryRunRealOfflineDigestParity(t *testing.T) {
	t.Parallel()

	buildSpec := func(offline bool) (Request, Input) {
		return orphanTestBuild(t, orphanFixtureSpec{
			packages:  []orphan.Package{orphanTestPkg("app", orphan.ReasonExplicit), orphanTestPkg("lib", orphan.ReasonDependency)},
			syncNames: []string{"app", "lib"},
			dryRun:    true,
			offline:   offline,
		})
	}
	reqDry, inputDry := buildSpec(false)
	reqDigest, ctxDigest, planDigest, canonical := orphanDigestTriple(t, reqDry, inputDry)

	reqOffline, inputOffline := buildSpec(true)
	reqOfflineDigest, ctxOfflineDigest, planOfflineDigest, offlineCanonical := orphanDigestTriple(t, reqOffline, inputOffline)
	if reqOfflineDigest != reqDigest || ctxOfflineDigest != ctxDigest || planOfflineDigest != planDigest {
		t.Fatalf("offline changed orphan digests: (%s,%s,%s) vs (%s,%s,%s)", reqOfflineDigest, ctxOfflineDigest, planOfflineDigest, reqDigest, ctxDigest, planDigest)
	}
	if string(offlineCanonical) != string(canonical) {
		t.Fatalf("offline changed orphan canonical plan bytes")
	}

	// Real online with presentation/consent variation shares the same digests.
	reqReal, inputReal := buildSpec(false)
	reqReal.DryRun = false
	reqReal.NonInteractive = true
	reqReal.ConsentConfirmed = true
	reqRealDigest, ctxRealDigest, planRealDigest, _ := orphanDigestTriple(t, reqReal, inputReal)
	if reqRealDigest != reqDigest || ctxRealDigest != ctxDigest || planRealDigest != planDigest {
		t.Fatalf("real/presentation changed orphan digests: (%s,%s,%s) vs (%s,%s,%s)", reqRealDigest, ctxRealDigest, planRealDigest, reqDigest, ctxDigest, planDigest)
	}
	planReal, err := Resolve(reqReal, inputReal)
	if err != nil {
		t.Fatal(err)
	}
	if !planReal.AuthorizesHostMutation {
		t.Fatal("real orphan resolved plan should authorize host mutation")
	}

	// Effective config offline dry-run parity.
	reqCfgOffline, inputCfgOffline := buildSpec(false)
	inputCfgOffline.Config.Offline = true
	inputCfgOffline.Catalog = BuildOrphanCatalog(inputCfgOffline.Config, inputCfgOffline.Installed.SnapshotID, true)
	reqCfgDigest, ctxCfgDigest, planCfgDigest, _ := orphanDigestTriple(t, reqCfgOffline, inputCfgOffline)
	if reqCfgDigest != reqDigest || ctxCfgDigest != ctxDigest || planCfgDigest != planDigest {
		t.Fatalf("config offline changed orphan digests")
	}

	// Catalog metadata/freshness changes never alter orphan digests.
	reqCatalog, inputCatalog := buildSpec(false)
	inputCatalog.Catalog.Stale = true
	inputCatalog.Catalog.StaleReason = "OLD_SYNC_DB"
	inputCatalog.Catalog.AcquisitionMode = "OFFLINE"
	inputCatalog.Catalog.Offline = true
	inputCatalog.Catalog.Sources[0].Revision = "99"
	reqCatalogDigest, ctxCatalogDigest, planCatalogDigest, _ := orphanDigestTriple(t, reqCatalog, inputCatalog)
	if reqCatalogDigest != reqDigest || ctxCatalogDigest != ctxDigest || planCatalogDigest != planDigest {
		t.Fatalf("catalog metadata changed orphan digests")
	}

	// Ordinary remove still includes offline in its request digest.
	ordinaryOffline := mustRequest(t, OperationRemove, []string{"lib"}, ParseOptions{DryRun: true, Offline: true})
	ordinaryOnline := mustRequest(t, OperationRemove, []string{"lib"}, ParseOptions{DryRun: true})
	dOff, err := RequestDigest(ordinaryOffline)
	if err != nil {
		t.Fatal(err)
	}
	dOn, err := RequestDigest(ordinaryOnline)
	if err != nil {
		t.Fatal(err)
	}
	if dOff == dOn {
		t.Fatal("ordinary request digest stopped including offline")
	}
}

func TestOrphanContextDigestSnapshotDrift(t *testing.T) {
	t.Parallel()

	baseReq, baseInput := orphanDigestBase(t)
	baseReqDigest, baseCtxDigest, basePlanDigest, _ := orphanDigestTriple(t, baseReq, baseInput)

	t.Run("non-semantic changes do not drift", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name   string
			mutate func(*Request, *Input)
		}{
			{"backup path and state", func(_ *Request, in *Input) {
				pkg := orphanSnapshotPkg(in, "lib")
				pkg.BackupFiles = []orphan.BackupFile{{Path: "/etc/other.conf", State: "unreadable"}}
			}},
			{"keep policy duplicates and order", func(_ *Request, in *Input) {
				in.Orphan.Policy.Keep = []string{"lib", "app", "lib"}
			}},
			{"dry run real consent interactive", func(r *Request, _ *Input) {
				r.NonInteractive = true
				r.ConsentConfirmed = true
			}},
			{"offline dry run", func(r *Request, in *Input) {
				r.Offline = true
				in.Config.Offline = true
				in.Catalog = BuildOrphanCatalog(in.Config, in.Installed.SnapshotID, true)
			}},
			{"catalog freshness", func(_ *Request, in *Input) {
				in.Catalog.Stale = true
				in.Catalog.StaleReason = "OLD"
				in.Catalog.AcquisitionMode = "OFFLINE"
				in.Catalog.Offline = true
			}},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				req, input := orphanDigestBase(t)
				tc.mutate(&req, &input)
				reqDigest, ctxDigest, planDigest, _ := orphanDigestTriple(t, req, input)
				if reqDigest != baseReqDigest || ctxDigest != baseCtxDigest || planDigest != basePlanDigest {
					t.Fatalf("%s drifted: req %s/%s ctx %s/%s plan %s/%s", tc.name, reqDigest, baseReqDigest, ctxDigest, baseCtxDigest, planDigest, basePlanDigest)
				}
			})
		}
	})

	t.Run("semantic changes drift", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name   string
			mutate func(*testing.T, *Request, *Input)
		}{
			{"package version", func(t *testing.T, _ *Request, in *Input) {
				orphanSnapshotPkg(in, "lib").Version = "2.0-1"
				refreshOrphanDerived(t, in)
			}},
			{"package arch", func(t *testing.T, _ *Request, in *Input) {
				orphanSnapshotPkg(in, "lib").Arch = "aarch64"
				refreshOrphanDerived(t, in)
			}},
			{"package reason", func(t *testing.T, _ *Request, in *Input) {
				orphanSnapshotPkg(in, "app").Reason = orphan.ReasonDependency
				refreshOrphanDerived(t, in)
			}},
			{"package added", func(t *testing.T, _ *Request, in *Input) {
				in.Orphan.Snapshot.Packages = append(in.Orphan.Snapshot.Packages, orphanTestPkg("extra", orphan.ReasonDependency))
				in.Orphan.Snapshot.SyncNames = append(in.Orphan.Snapshot.SyncNames, "extra")
				refreshOrphanDerived(t, in)
			}},
			{"package removed", func(t *testing.T, _ *Request, in *Input) {
				packages := in.Orphan.Snapshot.Packages[:0]
				for _, pkg := range in.Orphan.Snapshot.Packages {
					if pkg.Name != "lib2" {
						packages = append(packages, pkg)
					}
				}
				in.Orphan.Snapshot.Packages = packages
				refreshOrphanDerived(t, in)
			}},
			{"depends changed", func(t *testing.T, _ *Request, in *Input) {
				pkg := orphanSnapshotPkg(in, "app")
				pkg.Depends = []orphan.Dependency{{Name: "lib"}, {Name: "lib2"}}
				refreshOrphanDerived(t, in)
			}},
			{"optdepends changed", func(t *testing.T, _ *Request, in *Input) {
				pkg := orphanSnapshotPkg(in, "app")
				pkg.OptionalDeps = []orphan.OptionalDependency{{Name: "lib2", Description: "feature"}}
				refreshOrphanDerived(t, in)
			}},
			{"provides changed", func(t *testing.T, _ *Request, in *Input) {
				pkg := orphanSnapshotPkg(in, "lib")
				pkg.Provides = []orphan.Provision{{Name: "virt", Version: "2"}}
				refreshOrphanDerived(t, in)
			}},
			{"sync names changed", func(t *testing.T, _ *Request, in *Input) {
				in.Orphan.Snapshot.SyncNames = append(in.Orphan.Snapshot.SyncNames, "newsync")
				refreshOrphanDerived(t, in)
			}},
			{"repository order changed", func(t *testing.T, _ *Request, in *Input) {
				in.Config.OfficialRepos = []Repo{{Name: "extra"}, {Name: "core"}}
				in.Orphan.Snapshot.Repositories = []string{"extra", "core"}
				refreshOrphanDerived(t, in)
			}},
			{"config fingerprint changed", func(t *testing.T, _ *Request, in *Input) {
				in.Config.ConfigFingerprint = "sha256:changed-config"
				in.Orphan.Snapshot.ConfigFingerprint = "sha256:changed-config"
				refreshOrphanDerived(t, in)
			}},
			{"root fingerprint changed", func(t *testing.T, _ *Request, in *Input) {
				in.Orphan.Snapshot.RootFingerprint = "sha256:changed-root"
				refreshOrphanDerived(t, in)
			}},
			{"policy fingerprint changed", func(t *testing.T, _ *Request, in *Input) {
				in.Config.PolicyFingerprint = "sha256:changed-policy"
			}},
			{"holdpkg changed", func(t *testing.T, _ *Request, in *Input) {
				in.Config.HoldPkg = []string{"hold*"}
				in.Orphan.Snapshot.HoldPkg = []string{"hold*"}
				refreshOrphanDerived(t, in)
			}},
			{"dbpath changed", func(t *testing.T, _ *Request, in *Input) {
				in.Config.Root.DBPath = "/var/lib/pacman2"
				in.Config.Root.DBLockPath = "/var/lib/pacman2/db.lck"
				in.Orphan.Snapshot.DBPath = "/var/lib/pacman2"
				refreshOrphanDerived(t, in)
			}},
			{"architecture changed", func(t *testing.T, _ *Request, in *Input) {
				in.Config.Architecture = "aarch64"
				in.Config.AllowedArchitectures = []string{"aarch64"}
				in.Orphan.Snapshot.Architecture = []string{"aarch64"}
				refreshOrphanDerived(t, in)
			}},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				req, input := orphanDigestBase(t)
				tc.mutate(t, &req, &input)
				reqDigest, ctxDigest, planDigest, _ := orphanDigestTriple(t, req, input)
				if ctxDigest == baseCtxDigest || planDigest == basePlanDigest {
					t.Fatalf("%s did not drift: req %s/%s ctx %s/%s plan %s/%s", tc.name, reqDigest, baseReqDigest, ctxDigest, baseCtxDigest, planDigest, basePlanDigest)
				}
			})
		}
	})

	t.Run("keep and opt-in changes drift", func(t *testing.T) {
		t.Parallel()
		base := orphanFixtureSpec{
			packages: []orphan.Package{
				orphanTestPkg("app", orphan.ReasonExplicit),
				orphanTestPkg("lib", orphan.ReasonDependency),
				orphanTestPkg("lib2", orphan.ReasonDependency),
			},
			syncNames: []string{"app", "lib", "lib2"},
			dryRun:    true,
		}
		variants := []struct {
			name string
			spec orphanFixtureSpec
		}{
			{"keep added", func() orphanFixtureSpec { s := base; s.keep = []string{"lib2"}; return s }()},
			{"include foreign", func() orphanFixtureSpec { s := base; s.includeForeign = true; return s }()},
			{"include optional", func() orphanFixtureSpec { s := base; s.includeOptional = true; return s }()},
		}
		baseReq, baseInput := orphanTestBuild(t, base)
		baseReqDigest, baseCtxDigest, basePlanDigest, _ := orphanDigestTriple(t, baseReq, baseInput)
		for _, variant := range variants {
			variant := variant
			t.Run(variant.name, func(t *testing.T) {
				t.Parallel()
				req, input := orphanTestBuild(t, variant.spec)
				reqDigest, ctxDigest, planDigest, _ := orphanDigestTriple(t, req, input)
				if reqDigest == baseReqDigest || ctxDigest == baseCtxDigest || planDigest == basePlanDigest {
					t.Fatalf("%s did not change all digests", variant.name)
				}
			})
		}
	})
}

func TestOrphanPlanDigestCanonicalizationAndStability(t *testing.T) {
	t.Parallel()

	build := func() (Request, Input) {
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		app.Depends = []orphan.Dependency{{Name: "lib", Constraint: ">=1"}}
		app.OptionalDeps = []orphan.OptionalDependency{{Name: "tool", Description: "tool feature"}, {Name: "missing", Description: "missing feature"}}
		lib := orphanTestPkg("lib", orphan.ReasonDependency)
		lib.Depends = []orphan.Dependency{{Name: "base"}, {Name: "tool"}}
		lib.Provides = []orphan.Provision{{Name: "virt", Version: "2"}, {Name: "other"}}
		lib.BackupFiles = []orphan.BackupFile{{Path: "/etc/lib.conf", State: "modified"}}
		basePkg := orphanTestPkg("base", orphan.ReasonDependency)
		tool := orphanTestPkg("tool", orphan.ReasonDependency)
		zz := orphanTestPkg("zz", orphan.ReasonDependency)
		zz.Depends = []orphan.Dependency{{Name: "base"}}
		return orphanTestBuild(t, orphanFixtureSpec{
			packages:  []orphan.Package{app, lib, basePkg, tool, zz},
			syncNames: []string{"zz", "tool", "base", "lib", "app", "zz"},
			keep:      []string{"base", "lib"},
			dryRun:    true,
		})
	}

	req, input := build()
	reqDigest, ctxDigest, planDigest, canonical := orphanDigestTriple(t, req, input)

	// Repeated resolution with already-canonical input is identical.
	reqAgain, inputAgain := build()
	reqDigest2, ctxDigest2, planDigest2, canonical2 := orphanDigestTriple(t, reqAgain, inputAgain)
	if reqDigest2 != reqDigest || ctxDigest2 != ctxDigest || planDigest2 != planDigest || string(canonical2) != string(canonical) {
		t.Fatal("repeated resolution is unstable")
	}

	// Permute every order-insensitive slice.
	reqPerm, inputPerm := build()
	reverseOrphanPackages(inputPerm.Orphan.Snapshot.Packages)
	for i := range inputPerm.Orphan.Snapshot.Packages {
		pkg := &inputPerm.Orphan.Snapshot.Packages[i]
		reverseDependencies(pkg.Depends)
		reverseOptionalDependencies(pkg.OptionalDeps)
		reverseProvisions(pkg.Provides)
		reverseBackups(pkg.BackupFiles)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(inputPerm.Orphan.Snapshot.SyncNames)))
	inputPerm.Orphan.Snapshot.SyncNames = append(inputPerm.Orphan.Snapshot.SyncNames, inputPerm.Orphan.Snapshot.SyncNames...)
	inputPerm.Orphan.Policy.Keep = []string{"lib", "base", "lib"}
	reverseInstalledPackages(inputPerm.Installed.Packages)
	for i := range inputPerm.Installed.Packages {
		pkg := &inputPerm.Installed.Packages[i]
		for l, r := 0, len(pkg.Provides)-1; l < r; l, r = l+1, r-1 {
			pkg.Provides[l], pkg.Provides[r] = pkg.Provides[r], pkg.Provides[l]
		}
		for l, r := 0, len(pkg.Depends)-1; l < r; l, r = l+1, r-1 {
			pkg.Depends[l], pkg.Depends[r] = pkg.Depends[r], pkg.Depends[l]
		}
	}
	// Snapshot digest bindings remain valid because normalization is canonical.
	reqDigestPerm, ctxDigestPerm, planDigestPerm, canonicalPerm := orphanDigestTriple(t, reqPerm, inputPerm)
	if reqDigestPerm != reqDigest || ctxDigestPerm != ctxDigest || planDigestPerm != planDigest || string(canonicalPerm) != string(canonical) {
		t.Fatalf("permuted input changed digests: req %s/%s ctx %s/%s plan %s/%s", reqDigestPerm, reqDigest, ctxDigestPerm, ctxDigest, planDigestPerm, planDigest)
	}
}

func reverseOrphanPackages(pkgs []orphan.Package) {
	for i, j := 0, len(pkgs)-1; i < j; i, j = i+1, j-1 {
		pkgs[i], pkgs[j] = pkgs[j], pkgs[i]
	}
}

func reverseDependencies(deps []orphan.Dependency) {
	for i, j := 0, len(deps)-1; i < j; i, j = i+1, j-1 {
		deps[i], deps[j] = deps[j], deps[i]
	}
}

func reverseOptionalDependencies(deps []orphan.OptionalDependency) {
	for i, j := 0, len(deps)-1; i < j; i, j = i+1, j-1 {
		deps[i], deps[j] = deps[j], deps[i]
	}
}

func reverseProvisions(provs []orphan.Provision) {
	for i, j := 0, len(provs)-1; i < j; i, j = i+1, j-1 {
		provs[i], provs[j] = provs[j], provs[i]
	}
}

func reverseBackups(files []orphan.BackupFile) {
	for i, j := 0, len(files)-1; i < j; i, j = i+1, j-1 {
		files[i], files[j] = files[j], files[i]
	}
}

func reverseInstalledPackages(pkgs []InstalledPackage) {
	for i, j := 0, len(pkgs)-1; i < j; i, j = i+1, j-1 {
		pkgs[i], pkgs[j] = pkgs[j], pkgs[i]
	}
}

func TestOrphanDigestFormat(t *testing.T) {
	t.Parallel()
	req, input := orphanDigestBase(t)
	for _, digest := range []string{reqDigestForTest(t, req), ctxDigestForTest(t, input)} {
		if len(digest) != 71 || digest[:7] != "sha256:" {
			t.Fatalf("digest format = %q", digest)
		}
		for _, c := range digest[7:] {
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				t.Fatalf("digest has non-lowercase-hex character: %q", digest)
			}
		}
	}
}

func reqDigestForTest(t *testing.T, req Request) string {
	t.Helper()
	d, err := RequestDigest(req)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func ctxDigestForTest(t *testing.T, input Input) string {
	t.Helper()
	d, err := ContextDigest(input)
	if err != nil {
		t.Fatal(err)
	}
	return d
}
