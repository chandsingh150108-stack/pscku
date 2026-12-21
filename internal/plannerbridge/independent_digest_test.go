package plannerbridge

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"pscku/internal/orphan"
)

func v05IndepDigestShape(t *testing.T, name, digest string) {
	t.Helper()
	if len(digest) != 71 || !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("%s digest = %q, want sha256:<64 lowercase hex>", name, digest)
	}
	for _, c := range digest[len("sha256:"):] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			t.Fatalf("%s digest = %q has non-lowercase-hex character %q", name, digest, c)
		}
	}
}

func v05IndepSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestV05IndependentOrphanDigestParityAndExclusions(t *testing.T) {
	t.Parallel()

	baseSpec := v05IndepDefaultSpec()
	baseSpec.keep = []string{"lib"}
	baseReq, baseInput := v05IndepBuild(t, baseSpec)
	baseReqDigest, baseCtxDigest, basePlan, baseCanonical := v05IndepTriple(t, baseReq, baseInput)
	v05IndepDigestShape(t, "request", baseReqDigest)
	v05IndepDigestShape(t, "context", baseCtxDigest)
	v05IndepDigestShape(t, "plan", basePlan.PlanDigest)

	checkSame := func(t *testing.T, name string, req Request, input Input) {
		t.Helper()
		reqDigest, ctxDigest, plan, canonical := v05IndepTriple(t, req, input)
		if reqDigest != baseReqDigest || ctxDigest != baseCtxDigest || plan.PlanDigest != basePlan.PlanDigest {
			t.Fatalf("%s changed digests: req %s/%s ctx %s/%s plan %s/%s", name, reqDigest, baseReqDigest, ctxDigest, baseCtxDigest, plan.PlanDigest, basePlan.PlanDigest)
		}
		if string(canonical) != string(baseCanonical) {
			t.Fatalf("%s changed canonical plan bytes", name)
		}
	}

	t.Run("dry-run real yes and presentation parity", func(t *testing.T) {
		t.Parallel()
		req, input := v05IndepBuild(t, baseSpec)
		req.DryRun = false
		req.NonInteractive = true
		req.ConsentConfirmed = true
		checkSame(t, "real/yes/presentation", req, input)
		realPlan, err := Resolve(req, input)
		if err != nil {
			t.Fatal(err)
		}
		if !realPlan.AuthorizesHostMutation {
			t.Fatal("real orphan plan did not authorize host mutation")
		}
		if basePlan.AuthorizesHostMutation {
			t.Fatal("dry-run orphan plan unexpectedly authorizes host mutation")
		}
	})

	t.Run("dry-run presentation flags parity", func(t *testing.T) {
		t.Parallel()
		req, input := v05IndepBuild(t, baseSpec)
		req.NonInteractive = true
		req.ConsentConfirmed = true
		checkSame(t, "dry-run presentation", req, input)
	})

	t.Run("offline request and config parity", func(t *testing.T) {
		t.Parallel()
		offSpec := baseSpec
		offSpec.offline = true
		offSpec.catalogOffline = true
		req, input := v05IndepBuild(t, offSpec)
		input.Config.Offline = true
		input.Catalog = BuildOrphanCatalog(input.Config, input.Installed.SnapshotID, true)
		checkSame(t, "offline", req, input)
		plan, err := Resolve(req, input)
		if err != nil {
			t.Fatal(err)
		}
		if !plan.Offline {
			t.Fatal("offline orphan plan not marked offline")
		}
	})

	t.Run("catalog freshness metadata excluded", func(t *testing.T) {
		t.Parallel()
		req, input := v05IndepBuild(t, baseSpec)
		input.Catalog.Stale = true
		input.Catalog.StaleReason = "OLD_SYNC_DB"
		input.Catalog.AcquisitionMode = "OFFLINE"
		input.Catalog.Sources[0].Stale = true
		input.Catalog.Sources[0].StaleReason = "OLD_REPO"
		input.Catalog.Sources[0].Revision = "99"
		input.Catalog.Sources[0].State = SourceStale
		checkSame(t, "catalog freshness", req, input)
	})

	t.Run("backup path and state excluded", func(t *testing.T) {
		t.Parallel()
		req, input := v05IndepBuild(t, baseSpec)
		v05IndepSnapshotPkg(&input, "lib").BackupFiles = []orphan.BackupFile{
			{Path: "/etc/lib-new.conf", State: "unreadable"},
			{Path: "/etc/lib-other.conf", State: "missing"},
			{Path: "/etc/lib-pacsave.conf", State: "unmodified"},
		}
		checkSame(t, "backup metadata", req, input)
	})

	t.Run("input policy keep order and duplicates excluded", func(t *testing.T) {
		t.Parallel()
		spec := v05IndepDefaultSpec()
		spec.keep = []string{"app", "lib"}
		req, input := v05IndepBuild(t, spec)
		baseReqDigest, baseCtxDigest, basePlan, baseCanonical := v05IndepTriple(t, req, input)
		input.Orphan.Policy.Keep = []string{"lib", "app", "lib"}
		reqDigest, ctxDigest, plan, canonical := v05IndepTriple(t, req, input)
		if reqDigest != baseReqDigest || ctxDigest != baseCtxDigest || plan.PlanDigest != basePlan.PlanDigest || string(canonical) != string(baseCanonical) {
			t.Fatalf("non-canonical input policy keep changed digests: req %s/%s ctx %s/%s plan %s/%s", reqDigest, baseReqDigest, ctxDigest, baseCtxDigest, plan.PlanDigest, basePlan.PlanDigest)
		}
	})
}

func TestV05IndependentOrphanDigestSemanticSensitivity(t *testing.T) {
	t.Parallel()

	baseReq, baseInput := v05IndepBuild(t, v05IndepDefaultSpec())
	baseReqDigest, baseCtxDigest, basePlan, _ := v05IndepTriple(t, baseReq, baseInput)
	v05IndepDigestShape(t, "base request", baseReqDigest)
	v05IndepDigestShape(t, "base context", baseCtxDigest)
	v05IndepDigestShape(t, "base plan", basePlan.PlanDigest)

	buildMutated := func(fn func(*v05IndepSpec)) (Request, Input) {
		spec := v05IndepDefaultSpec()
		fn(&spec)
		return v05IndepBuild(t, spec)
	}

	cases := []struct {
		name            string
		expectReqChange bool
		build           func() (Request, Input)
	}{
		{
			name: "package renamed",
			build: func() (Request, Input) {
				return buildMutated(func(s *v05IndepSpec) { v05IndepSpecRenamePkg(s, "lib2", "lib3") })
			},
		},
		{
			name: "package version",
			build: func() (Request, Input) {
				return buildMutated(func(s *v05IndepSpec) { v05IndepSpecPkg(s, "lib").Version = "2.0-1" })
			},
		},
		{
			name: "package arch",
			build: func() (Request, Input) {
				return buildMutated(func(s *v05IndepSpec) { v05IndepSpecPkg(s, "lib").Arch = "aarch64" })
			},
		},
		{
			name: "package reason",
			build: func() (Request, Input) {
				return buildMutated(func(s *v05IndepSpec) { v05IndepSpecPkg(s, "app").Reason = orphan.ReasonDependency })
			},
		},
		{
			name: "package depends",
			build: func() (Request, Input) {
				return buildMutated(func(s *v05IndepSpec) {
					v05IndepSpecPkg(s, "app").Depends = []orphan.Dependency{{Name: "lib", Constraint: ">=0"}}
				})
			},
		},
		{
			name: "package optional deps",
			build: func() (Request, Input) {
				return buildMutated(func(s *v05IndepSpec) {
					v05IndepSpecPkg(s, "app").OptionalDeps = []orphan.OptionalDependency{{Name: "lib2", Description: "feature"}}
				})
			},
		},
		{
			name: "package provides",
			build: func() (Request, Input) {
				return buildMutated(func(s *v05IndepSpec) {
					v05IndepSpecPkg(s, "lib").Provides = []orphan.Provision{{Name: "virt", Version: "1"}}
				})
			},
		},
		{
			name: "package added",
			build: func() (Request, Input) {
				return buildMutated(func(s *v05IndepSpec) {
					s.packages = append(s.packages, v05IndepPkg("extra", orphan.ReasonDependency))
					s.syncNames = append(s.syncNames, "extra")
				})
			},
		},
		{
			name: "package removed",
			build: func() (Request, Input) {
				return buildMutated(func(s *v05IndepSpec) { v05IndepSpecRemovePkg(s, "lib2") })
			},
		},
		{
			name: "sync names",
			build: func() (Request, Input) {
				return buildMutated(func(s *v05IndepSpec) { s.syncNames = append(s.syncNames, "sync-extra") })
			},
		},
		{
			name: "repository order",
			build: func() (Request, Input) {
				return buildMutated(func(s *v05IndepSpec) { s.repositories = []string{"extra", "core"} })
			},
		},
		{
			name: "holdpkg pattern",
			build: func() (Request, Input) {
				return buildMutated(func(s *v05IndepSpec) { s.holdPkg = []string{"zzz*"} })
			},
		},
		{
			name: "architecture",
			build: func() (Request, Input) {
				return buildMutated(func(s *v05IndepSpec) { s.architecture = "aarch64" })
			},
		},
		{
			name: "dbpath and root identity",
			build: func() (Request, Input) {
				return buildMutated(func(s *v05IndepSpec) { s.dbPath = "/var/lib/pacman-v05" })
			},
		},
		{
			name: "config fingerprint",
			build: func() (Request, Input) {
				return buildMutated(func(s *v05IndepSpec) { s.configFingerprint = "sha256:indep-config-v2" })
			},
		},
		{
			name: "snapshot root fingerprint",
			build: func() (Request, Input) {
				req, input := v05IndepBuild(t, v05IndepDefaultSpec())
				input.Orphan.Snapshot.RootFingerprint = "sha256:" + strings.Repeat("a", 64)
				v05IndepRefreshDerived(t, &input)
				return req, input
			},
		},
		{
			name: "config policy fingerprint",
			build: func() (Request, Input) {
				req, input := v05IndepBuild(t, v05IndepDefaultSpec())
				input.Config.PolicyFingerprint = "sha256:changed-policy-fingerprint"
				return req, input
			},
		},
		{
			name:            "policy include foreign",
			expectReqChange: true,
			build: func() (Request, Input) {
				return buildMutated(func(s *v05IndepSpec) { s.includeForeign = true })
			},
		},
		{
			name:            "policy include optional",
			expectReqChange: true,
			build: func() (Request, Input) {
				return buildMutated(func(s *v05IndepSpec) { s.includeOptional = true })
			},
		},
		{
			name:            "policy keep added",
			expectReqChange: true,
			build: func() (Request, Input) {
				return buildMutated(func(s *v05IndepSpec) { s.keep = []string{"lib2"} })
			},
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req, input := tc.build()
			reqDigest, ctxDigest, plan, _ := v05IndepTriple(t, req, input)
			v05IndepDigestShape(t, tc.name+" request", reqDigest)
			v05IndepDigestShape(t, tc.name+" context", ctxDigest)
			v05IndepDigestShape(t, tc.name+" plan", plan.PlanDigest)
			if ctxDigest == baseCtxDigest {
				t.Fatalf("%s did not change context digest", tc.name)
			}
			if plan.PlanDigest == basePlan.PlanDigest {
				t.Fatalf("%s did not change plan digest", tc.name)
			}
			if tc.expectReqChange {
				if reqDigest == baseReqDigest {
					t.Fatalf("%s did not change request digest", tc.name)
				}
			} else if reqDigest != baseReqDigest {
				t.Fatalf("%s changed request digest for non-request semantic mutation", tc.name)
			}
		})
	}
}

func TestV05IndependentCrossModeAndOrdinaryCompatibility(t *testing.T) {
	t.Parallel()

	lib := v05IndepPkg("lib", orphan.ReasonDependency)
	orphanReq, orphanInput := v05IndepBuild(t, v05IndepSpec{
		packages:  []orphan.Package{lib},
		syncNames: []string{"lib"},
		dryRun:    true,
	})
	orphanReqDigest, err := RequestDigest(orphanReq)
	if err != nil {
		t.Fatal(err)
	}
	orphanCtxDigest, err := ContextDigest(orphanInput)
	if err != nil {
		t.Fatal(err)
	}
	orphanRes := v05IndepResolveOrphan(t, orphanReq, orphanInput)
	orphanCanonical, err := CanonicalPlanBytes(*orphanRes.Plan)
	if err != nil {
		t.Fatal(err)
	}

	ordinaryReq, err := ParseRequest(OperationRemove, []string{"lib"}, ParseOptions{DryRun: true})
	if err != nil {
		t.Fatalf("ordinary ParseRequest: %v", err)
	}
	ordinaryInput := Input{
		Config: v05IndepBaseConfig(),
		Catalog: Catalog{
			SnapshotID:      "ordinary-catalog-snapshot",
			AcquisitionMode: "ONLINE",
			Sources: []SourceSnapshot{
				{ID: "core", State: SourceValid},
				{ID: "extra", State: SourceValid},
			},
			Packages: []Candidate{},
		},
		Installed: InstalledState{
			SnapshotID: "ordinary-installed-snapshot",
			Packages: []InstalledPackage{{
				Name:        "lib",
				Version:     "1.0-1",
				Arch:        "x86_64",
				Reason:      "dependency",
				SourceClass: "LOCAL",
			}},
		},
	}
	ordinaryReqDigest, err := RequestDigest(ordinaryReq)
	if err != nil {
		t.Fatal(err)
	}
	const ordinaryCanonicalRequest = `{"schema":"pscku.transaction.request.v1","operation":"REMOVE","targets":[{"name":"lib","selector":"OFFICIAL","explicit":true}],"offline":false}`
	if want := v05IndepSHA256(ordinaryCanonicalRequest); ordinaryReqDigest != want {
		t.Fatalf("ordinary request canonical digest = %s, want %s for bytes %s", ordinaryReqDigest, want, ordinaryCanonicalRequest)
	}
	ordinaryCtxDigest, err := ContextDigest(ordinaryInput)
	if err != nil {
		t.Fatal(err)
	}
	ordinaryPlan, err := Resolve(ordinaryReq, ordinaryInput)
	if err != nil {
		t.Fatalf("ordinary Resolve: %v", err)
	}
	if ordinaryPlan.Status != PlanResolved || len(ordinaryPlan.Nodes) != 1 || ordinaryPlan.Nodes[0].Name != "lib" {
		t.Fatalf("ordinary plan = %+v", ordinaryPlan)
	}
	ordinaryRes, err := ResolveOrphan(ordinaryReq, ordinaryInput)
	if err != nil {
		t.Fatalf("ordinary ResolveOrphan: %v", err)
	}
	if ordinaryRes.Selection != nil || ordinaryRes.Plan == nil || ordinaryRes.Plan.PlanDigest != ordinaryPlan.PlanDigest {
		t.Fatalf("ordinary ResolveOrphan = %+v", ordinaryRes)
	}
	ordinaryCanonical, err := CanonicalPlanBytes(*ordinaryPlan)
	if err != nil {
		t.Fatal(err)
	}

	if orphanReqDigest == ordinaryReqDigest || orphanCtxDigest == ordinaryCtxDigest || orphanRes.Plan.PlanDigest == ordinaryPlan.PlanDigest {
		t.Fatalf("cross-mode domain separation failed: req %s/%s ctx %s/%s plan %s/%s", orphanReqDigest, ordinaryReqDigest, orphanCtxDigest, ordinaryCtxDigest, orphanRes.Plan.PlanDigest, ordinaryPlan.PlanDigest)
	}
	orphanNode := orphanRes.Plan.Nodes[0]
	if orphanNode.SelectionReason != "ORPHAN_SELECTION" || orphanNode.OrphanCategory != "seed" {
		t.Fatalf("orphan node = %+v", orphanNode)
	}
	ordinaryNode := ordinaryPlan.Nodes[0]
	if ordinaryNode.SelectionReason != "POLICY_ORDER" || ordinaryNode.OrphanCategory != "" {
		t.Fatalf("ordinary node = %+v", ordinaryNode)
	}
	orphanNodeJSON, err := json.Marshal(orphanNode)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(orphanNodeJSON), `"orphan_category":"seed"}`) {
		t.Fatalf("orphan node JSON does not end with orphan_category: %s", orphanNodeJSON)
	}
	ordinaryNodeJSON, err := json.Marshal(ordinaryNode)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(ordinaryNodeJSON), "orphan_category") {
		t.Fatalf("ordinary node JSON contains orphan_category: %s", ordinaryNodeJSON)
	}
	for _, forbidden := range []string{`"selection"`, `"orphan"`, `"orphan_category"`} {
		if strings.Contains(string(ordinaryCanonical), forbidden) {
			t.Fatalf("ordinary canonical plan contains %q: %s", forbidden, ordinaryCanonical)
		}
	}
	if !strings.Contains(string(orphanCanonical), `"orphan_category":"seed"`) {
		t.Fatalf("orphan canonical plan missing orphan_category: %s", orphanCanonical)
	}

	const ordinaryRequestJSON = `{"schema":"pscku.transaction.request.v1","operation":"REMOVE","targets":[{"name":"lib","selector":"OFFICIAL","explicit":true}],"dry_run":true,"offline":false,"non_interactive":false,"consent_confirmed":false}`
	ordinaryReqJSON, err := json.Marshal(ordinaryReq)
	if err != nil {
		t.Fatal(err)
	}
	if string(ordinaryReqJSON) != ordinaryRequestJSON {
		t.Fatalf("ordinary request JSON = %s, want %s", ordinaryReqJSON, ordinaryRequestJSON)
	}
	const orphanRequestJSON = `{"schema":"pscku.transaction.request.v1","operation":"REMOVE","targets":[],"dry_run":true,"offline":false,"non_interactive":false,"consent_confirmed":false,"selection":{"mode":"ORPHANS","orphans":{"include_foreign":false,"include_optional":false,"keep":[]}}}`
	orphanReqJSON, err := json.Marshal(orphanReq)
	if err != nil {
		t.Fatal(err)
	}
	if string(orphanReqJSON) != orphanRequestJSON {
		t.Fatalf("orphan request JSON = %s, want %s", orphanReqJSON, orphanRequestJSON)
	}

	inputType := reflect.TypeOf(Input{})
	orphanField, ok := inputType.FieldByName("Orphan")
	if !ok {
		t.Fatal("Input has no Orphan field")
	}
	if orphanField.Tag.Get("json") != "orphan,omitempty" {
		t.Fatalf("Input.Orphan json tag = %q, want orphan,omitempty", orphanField.Tag.Get("json"))
	}
	if orphanField.Index[0] != inputType.NumField()-1 {
		t.Fatalf("Input.Orphan field index = %d, want appended last (%d)", orphanField.Index[0], inputType.NumField()-1)
	}
	parseOptsType := reflect.TypeOf(ParseOptions{})
	if f, ok := parseOptsType.FieldByName("Selection"); !ok || f.Type != reflect.TypeOf((*SelectionSpec)(nil)) {
		t.Fatalf("ParseOptions.Selection field = %+v ok=%v", f, ok)
	}
	if ordinaryInput.Orphan != nil {
		t.Fatal("ordinary input unexpectedly has orphan context")
	}
	if orphanInput.Orphan == nil {
		t.Fatal("orphan input missing orphan context")
	}
	orphanContextJSON, err := json.Marshal(orphanInput.Orphan)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(orphanContextJSON), `"snapshot":{"schema":"pscku.orphan.snapshot.v1"`) ||
		!strings.Contains(string(orphanContextJSON), `"policy":{"include_foreign":false,"include_optional":false,"keep":[]}`) {
		t.Fatalf("orphan context JSON shape = %s", orphanContextJSON)
	}
}

func TestV05IndependentDeterministicRepeatedAndPermutations(t *testing.T) {
	t.Parallel()

	makeSpec := func() v05IndepSpec {
		app := v05IndepPkg("app", orphan.ReasonExplicit)
		app.Depends = []orphan.Dependency{{Name: "lib", Constraint: ">=1"}, {Name: "base"}}
		app.OptionalDeps = []orphan.OptionalDependency{
			{Name: "tool", Description: "tool feature"},
			{Name: "lib2", Description: "extra feature"},
		}
		lib := v05IndepPkg("lib", orphan.ReasonDependency)
		lib.Provides = []orphan.Provision{{Name: "virt", Version: "2"}, {Name: "plain"}}
		lib.BackupFiles = []orphan.BackupFile{
			{Path: "/etc/lib.conf", State: "modified"},
			{Path: "/etc/lib2.conf", State: "unreadable"},
		}
		base := v05IndepPkg("base", orphan.ReasonDependency)
		base.Depends = []orphan.Dependency{{Name: "sub"}}
		sub := v05IndepPkg("sub", orphan.ReasonDependency)
		tool := v05IndepPkg("tool", orphan.ReasonDependency)
		lib2 := v05IndepPkg("lib2", orphan.ReasonDependency)
		orphanOne := v05IndepPkg("orphan-one", orphan.ReasonDependency)
		orphanTop := v05IndepPkg("orphan-top", orphan.ReasonDependency)
		orphanTop.Depends = []orphan.Dependency{{Name: "orphan-sub"}}
		orphanSub := v05IndepPkg("orphan-sub", orphan.ReasonDependency)
		return v05IndepSpec{
			packages: []orphan.Package{app, lib, base, sub, tool, lib2, orphanOne, orphanTop, orphanSub},
			syncNames: []string{
				"app", "lib", "base", "sub", "tool", "lib2", "orphan-one", "orphan-top", "orphan-sub", "zz-sync",
			},
			holdPkg: []string{"hold*"},
			keep:    []string{"tool", "lib2"},
			dryRun:  true,
		}
	}
	parsedReq := func(t *testing.T, keepOrder []string) Request {
		t.Helper()
		sel, err := ParseOrphanSelection(false, false, keepOrder)
		if err != nil {
			t.Fatalf("ParseOrphanSelection: %v", err)
		}
		req, err := ParseRequest(OperationRemove, nil, ParseOptions{DryRun: true, Selection: &sel})
		if err != nil {
			t.Fatalf("ParseRequest: %v", err)
		}
		return req
	}
	type capture struct {
		reqDigest  string
		ctxDigest  string
		planDigest string
		canonical  string
		selection  string
	}
	take := func(t *testing.T, req Request, input Input) capture {
		t.Helper()
		reqDigest, err := RequestDigest(req)
		if err != nil {
			t.Fatal(err)
		}
		ctxDigest, err := ContextDigest(input)
		if err != nil {
			t.Fatal(err)
		}
		res := v05IndepResolveOrphan(t, req, input)
		canonical, err := CanonicalPlanBytes(*res.Plan)
		if err != nil {
			t.Fatal(err)
		}
		selectionJSON, err := json.Marshal(res.Selection.Output())
		if err != nil {
			t.Fatal(err)
		}
		return capture{
			reqDigest:  reqDigest,
			ctxDigest:  ctxDigest,
			planDigest: res.Plan.PlanDigest,
			canonical:  string(canonical),
			selection:  string(selectionJSON),
		}
	}
	requireSame := func(t *testing.T, label string, got, want capture) {
		t.Helper()
		if got.reqDigest != want.reqDigest || got.ctxDigest != want.ctxDigest || got.planDigest != want.planDigest {
			t.Fatalf("%s digest drift: req %s/%s ctx %s/%s plan %s/%s", label, got.reqDigest, want.reqDigest, got.ctxDigest, want.ctxDigest, got.planDigest, want.planDigest)
		}
		if got.canonical != want.canonical {
			t.Fatalf("%s canonical plan bytes drifted", label)
		}
		if got.selection != want.selection {
			t.Fatalf("%s selection output drifted: %s vs %s", label, got.selection, want.selection)
		}
	}

	baseReq, baseInput := v05IndepBuild(t, makeSpec())
	if baseReq.Selection.Orphans.Keep[0] != "lib2" || baseReq.Selection.Orphans.Keep[1] != "tool" {
		t.Fatalf("fixture keep = %v", baseReq.Selection.Orphans.Keep)
	}
	base := take(t, baseReq, baseInput)

	for i := 0; i < 5; i++ {
		req, input := v05IndepBuild(t, makeSpec())
		requireSame(t, "repeated resolution", take(t, req, input), base)
	}

	permutations := []struct {
		name    string
		reqKeep []string
		mutate  func(*Input)
	}{
		{
			name:    "reverse",
			reqKeep: []string{"tool", "lib2", "tool"},
			mutate: func(in *Input) {
				pkgs := in.Orphan.Snapshot.Packages
				for l, r := 0, len(pkgs)-1; l < r; l, r = l+1, r-1 {
					pkgs[l], pkgs[r] = pkgs[r], pkgs[l]
				}
				for i := range pkgs {
					p := &pkgs[i]
					for l, r := 0, len(p.Depends)-1; l < r; l, r = l+1, r-1 {
						p.Depends[l], p.Depends[r] = p.Depends[r], p.Depends[l]
					}
					for l, r := 0, len(p.OptionalDeps)-1; l < r; l, r = l+1, r-1 {
						p.OptionalDeps[l], p.OptionalDeps[r] = p.OptionalDeps[r], p.OptionalDeps[l]
					}
					for l, r := 0, len(p.Provides)-1; l < r; l, r = l+1, r-1 {
						p.Provides[l], p.Provides[r] = p.Provides[r], p.Provides[l]
					}
					for l, r := 0, len(p.BackupFiles)-1; l < r; l, r = l+1, r-1 {
						p.BackupFiles[l], p.BackupFiles[r] = p.BackupFiles[r], p.BackupFiles[l]
					}
				}
				for l, r := 0, len(in.Orphan.Snapshot.SyncNames)-1; l < r; l, r = l+1, r-1 {
					in.Orphan.Snapshot.SyncNames[l], in.Orphan.Snapshot.SyncNames[r] = in.Orphan.Snapshot.SyncNames[r], in.Orphan.Snapshot.SyncNames[l]
				}
				in.Orphan.Snapshot.SyncNames = append(append([]string{}, in.Orphan.Snapshot.SyncNames...), in.Orphan.Snapshot.SyncNames...)
				in.Orphan.Snapshot.HoldPkg = []string{"hold*", "hold*"}
				in.Config.HoldPkg = []string{"hold*", "hold*"}
				installed := in.Installed.Packages
				for l, r := 0, len(installed)-1; l < r; l, r = l+1, r-1 {
					installed[l], installed[r] = installed[r], installed[l]
				}
				for i := range installed {
					p := &installed[i]
					for l, r := 0, len(p.Provides)-1; l < r; l, r = l+1, r-1 {
						p.Provides[l], p.Provides[r] = p.Provides[r], p.Provides[l]
					}
					for l, r := 0, len(p.Depends)-1; l < r; l, r = l+1, r-1 {
						p.Depends[l], p.Depends[r] = p.Depends[r], p.Depends[l]
					}
				}
				in.Orphan.Policy.Keep = []string{"lib2", "tool", "lib2"}
			},
		},
		{
			name:    "rotate",
			reqKeep: []string{"tool", "lib2", "tool"},
			mutate: func(in *Input) {
				rotatePkgs := func(pkgs []orphan.Package) {
					if len(pkgs) > 1 {
						first := pkgs[0]
						copy(pkgs, pkgs[1:])
						pkgs[len(pkgs)-1] = first
					}
				}
				rotatePkgs(in.Orphan.Snapshot.Packages)
				for i := range in.Orphan.Snapshot.Packages {
					p := &in.Orphan.Snapshot.Packages[i]
					if len(p.Depends) > 1 {
						first := p.Depends[0]
						copy(p.Depends, p.Depends[1:])
						p.Depends[len(p.Depends)-1] = first
					}
					if len(p.OptionalDeps) > 1 {
						first := p.OptionalDeps[0]
						copy(p.OptionalDeps, p.OptionalDeps[1:])
						p.OptionalDeps[len(p.OptionalDeps)-1] = first
					}
					if len(p.Provides) > 1 {
						first := p.Provides[0]
						copy(p.Provides, p.Provides[1:])
						p.Provides[len(p.Provides)-1] = first
					}
					if len(p.BackupFiles) > 1 {
						first := p.BackupFiles[0]
						copy(p.BackupFiles, p.BackupFiles[1:])
						p.BackupFiles[len(p.BackupFiles)-1] = first
					}
				}
				if len(in.Orphan.Snapshot.SyncNames) > 2 {
					rotated := append(append([]string{}, in.Orphan.Snapshot.SyncNames[2:]...), in.Orphan.Snapshot.SyncNames[:2]...)
					in.Orphan.Snapshot.SyncNames = append(rotated, rotated...)
				}
				in.Orphan.Snapshot.HoldPkg = []string{"hold*", "hold*"}
				in.Config.HoldPkg = []string{"hold*", "hold*"}
				installed := in.Installed.Packages
				if len(installed) > 1 {
					first := installed[0]
					copy(installed, installed[1:])
					installed[len(installed)-1] = first
				}
				for i := range installed {
					p := &installed[i]
					if len(p.Provides) > 1 {
						first := p.Provides[0]
						copy(p.Provides, p.Provides[1:])
						p.Provides[len(p.Provides)-1] = first
					}
					if len(p.Depends) > 1 {
						first := p.Depends[0]
						copy(p.Depends, p.Depends[1:])
						p.Depends[len(p.Depends)-1] = first
					}
				}
				in.Orphan.Policy.Keep = []string{"tool", "lib2", "tool"}
			},
		},
	}
	for _, perm := range permutations {
		perm := perm
		t.Run(perm.name, func(t *testing.T) {
			t.Parallel()
			req, input := v05IndepBuild(t, makeSpec())
			req = parsedReq(t, perm.reqKeep)
			perm.mutate(&input)
			requireSame(t, perm.name, take(t, req, input), base)
		})
	}
}
