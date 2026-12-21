package plannerbridge

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"pscku/internal/orphan"
	"pscku/internal/planner"
)

func TestOrdinaryRemoveLegacyCanonicalBytesUnchanged(t *testing.T) {
	t.Parallel()
	cfg := baseConfig()
	cfg.HoldPkg = []string{"held*"}
	input := fixtureInput(nil, []InstalledPackage{
		{Name: "heldpkg", Version: "1.0-1", Arch: "x86_64", SourceClass: "LOCAL"},
		{Name: "normal", Version: "2.0-1", Arch: "x86_64", SourceClass: "LOCAL"},
	})
	input.Config = cfg
	req := mustRequest(t, OperationRemove, []string{"heldpkg", "normal"}, ParseOptions{DryRun: true})

	const (
		wantReqDigest  = "sha256:4ceec2342aba189ee3032c1318f843a9ec87f8d5321964e39467c2fe2b11a213"
		wantCtxDigest  = "sha256:ba5a59253fa44cf38a8b1742a0f3ad4fa51359ae866b91abbb8d49ea44c2cd5f"
		wantPlanDigest = "sha256:afbf6d184c6434825d493b87777034344581178e30fbdc8f12292959962d902b"
	)
	reqDigest, err := RequestDigest(req)
	if err != nil {
		t.Fatal(err)
	}
	if reqDigest != wantReqDigest {
		t.Fatalf("ordinary request digest = %s, want %s", reqDigest, wantReqDigest)
	}
	ctxDigest, err := ContextDigest(input)
	if err != nil {
		t.Fatal(err)
	}
	if ctxDigest != wantCtxDigest {
		t.Fatalf("ordinary context digest = %s, want %s", ctxDigest, wantCtxDigest)
	}
	plan, err := Resolve(req, input)
	if err != nil {
		t.Fatalf("ordinary remove resolve: %v", err)
	}
	if plan.PlanDigest != wantPlanDigest {
		t.Fatalf("ordinary plan digest = %s, want %s", plan.PlanDigest, wantPlanDigest)
	}
	canonical, err := CanonicalPlanBytes(*plan)
	if err != nil {
		t.Fatal(err)
	}
	if hashBytes(canonical) != wantPlanDigest {
		t.Fatalf("canonical bytes changed: hash %s want %s", hashBytes(canonical), wantPlanDigest)
	}
	for _, forbidden := range []string{`"selection"`, `"orphan"`, `"orphan_category"`} {
		if strings.Contains(string(canonical), forbidden) {
			t.Fatalf("ordinary canonical plan contains %q", forbidden)
		}
	}
	for _, node := range plan.Nodes {
		if node.OrphanCategory != "" || node.SelectionReason != selectionPolicyOrder || node.Reason != reasonExplicitTarget {
			t.Fatalf("ordinary node changed: %+v", node)
		}
	}
	reqJSON := mustJSON(t, req)
	if strings.Contains(string(reqJSON), `"selection"`) {
		t.Fatalf("ordinary request JSON contains selection: %s", reqJSON)
	}
	nodeJSON := mustJSON(t, plan.Nodes[0])
	if strings.Contains(string(nodeJSON), `"orphan_category"`) {
		t.Fatalf("ordinary node JSON contains orphan_category: %s", nodeJSON)
	}
}

func TestTargetedOrdinaryRemoveFixturesR14R18(t *testing.T) {
	t.Parallel()

	t.Run("R14 soname provider targeted remove stays explicit", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput(nil, []InstalledPackage{
			{Name: "app", Version: "1.0-1", Arch: "x86_64", Reason: "explicit", SourceClass: "LOCAL"},
			{Name: "app2", Version: "1.0-1", Arch: "x86_64", Reason: "explicit", SourceClass: "LOCAL"},
			{Name: "libfoo", Version: "1.0-1", Arch: "x86_64", Reason: "dependency", Provides: []string{"libfoo.so=1-64"}, SourceClass: "LOCAL"},
			{Name: "old", Version: "1.0-1", Arch: "x86_64", Reason: "dependency", SourceClass: "LOCAL"},
		})
		input.Config = orphanBaseConfig()
		req := mustRequest(t, OperationRemove, []string{"libfoo"}, ParseOptions{DryRun: true})
		plan := mustResolve(t, req, input)
		if !equalStringSlices(nodeNames(plan), []string{"libfoo"}) {
			t.Fatalf("targeted remove nodes = %v, want [libfoo]", nodeNames(plan))
		}
		node := plan.Nodes[0]
		if node.Reason != reasonExplicitTarget || node.SelectionReason != selectionPolicyOrder || node.OrphanCategory != "" {
			t.Fatalf("targeted remove node = %+v", node)
		}
		if len(plan.Actions) != 1 || len(plan.Edges) != 0 || len(plan.Groups) != 0 {
			t.Fatalf("targeted remove plan shape = actions=%+v edges=%+v groups=%+v", plan.Actions, plan.Edges, plan.Groups)
		}
	})

	t.Run("R15 R16 R17 targeted remove does not cascade", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput(nil, []InstalledPackage{
			{Name: "app", Version: "1.0-1", Arch: "x86_64", Reason: "explicit", Depends: []planner.Dependency{{Name: "dep"}, {Name: "explicit-dep"}}, SourceClass: "LOCAL"},
			{Name: "dep", Version: "1.0-1", Arch: "x86_64", Reason: "dependency", SourceClass: "LOCAL"},
			{Name: "explicit-dep", Version: "1.0-1", Arch: "x86_64", Reason: "explicit", SourceClass: "LOCAL"},
			{Name: "keeper", Version: "1.0-1", Arch: "x86_64", Reason: "explicit", SourceClass: "LOCAL"},
		})
		input.Config = orphanBaseConfig()
		for _, target := range []string{"dep", "explicit-dep"} {
			target := target
			t.Run(target, func(t *testing.T) {
				t.Parallel()
				req := mustRequest(t, OperationRemove, []string{target}, ParseOptions{DryRun: true})
				plan := mustResolve(t, req, input)
				if !equalStringSlices(nodeNames(plan), []string{target}) {
					t.Fatalf("nodes = %v, want [%s]", nodeNames(plan), target)
				}
				if plan.Nodes[0].OrphanCategory != "" || plan.Nodes[0].SelectionReason != selectionPolicyOrder {
					t.Fatalf("node = %+v", plan.Nodes[0])
				}
				for _, diag := range plan.Diagnostics {
					if strings.HasPrefix(diag.Code, "planner.orphan.") || diag.Code == "remove.backup_files" {
						t.Fatalf("unexpected orphan warning in ordinary remove: %+v", diag)
					}
				}
			})
		}
	})

	t.Run("R18 targeted order retained and no orphan fields", func(t *testing.T) {
		t.Parallel()
		input := fixtureInput(nil, []InstalledPackage{
			{Name: "zz", Version: "1.0-1", Arch: "x86_64", SourceClass: "LOCAL"},
			{Name: "aa", Version: "1.0-1", Arch: "x86_64", SourceClass: "LOCAL"},
		})
		input.Config = orphanBaseConfig()
		req := mustRequest(t, OperationRemove, []string{"zz", "aa"}, ParseOptions{DryRun: true})
		plan := mustResolve(t, req, input)
		// Ordinary remove preserves request target order.
		if !equalStringSlices(nodeNames(plan), []string{"zz", "aa"}) {
			t.Fatalf("ordinary remove node order = %v, want request order [zz aa]", nodeNames(plan))
		}
		data, err := json.Marshal(plan)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "orphan_category") || strings.Contains(string(data), `"selection"`) {
			t.Fatalf("ordinary plan JSON contains orphan fields: %s", data)
		}
	})
}

func TestAdditiveOrphanFieldsAppendedLast(t *testing.T) {
	t.Parallel()
	lib := orphanTestPkg("lib", orphan.ReasonDependency)
	req, input := orphanTestBuild(t, orphanFixtureSpec{
		packages: []orphan.Package{lib}, syncNames: []string{"lib"}, dryRun: true,
	})
	reqJSON := mustJSON(t, req)
	if !strings.HasSuffix(string(reqJSON), `,"selection":{"mode":"ORPHANS","orphans":{"include_foreign":false,"include_optional":false,"keep":[]}}}`) {
		t.Fatalf("orphan request JSON selection not appended last: %s", reqJSON)
	}
	res := mustOrphanResolution(t, req, input)
	nodeJSON := string(mustJSON(t, res.Plan.Nodes[0]))
	if !strings.HasSuffix(nodeJSON, `,"orphan_category":"seed"}`) {
		t.Fatalf("orphan node category not appended last: %s", nodeJSON)
	}
	orphanJSON := mustJSON(t, input.Orphan)
	if !strings.Contains(string(orphanJSON), `"snapshot":{`) || !strings.Contains(string(orphanJSON), `"policy":{`) {
		t.Fatalf("orphan context JSON missing fields: %s", orphanJSON)
	}
	inputType := reflect.TypeOf(Input{})
	last := inputType.Field(inputType.NumField() - 1)
	if last.Name != "Orphan" || last.Tag.Get("json") != "orphan,omitempty" {
		t.Fatalf("Input.Orphan must be last with omitempty tag: %+v", last)
	}
	reqType := reflect.TypeOf(Request{})
	lastReq := reqType.Field(reqType.NumField() - 1)
	if lastReq.Name != "Selection" || lastReq.Tag.Get("json") != "selection,omitempty" {
		t.Fatalf("Request.Selection must be last with omitempty tag: %+v", lastReq)
	}
	nodeType := reflect.TypeOf(ResolvedNode{})
	lastNode := nodeType.Field(nodeType.NumField() - 1)
	if lastNode.Name != "OrphanCategory" || lastNode.Tag.Get("json") != "orphan_category,omitempty" {
		t.Fatalf("ResolvedNode.OrphanCategory must be last with omitempty tag: %+v", lastNode)
	}
}
