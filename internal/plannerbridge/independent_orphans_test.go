package plannerbridge

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"pscku/internal/orphan"
)

func v05IndepSnapshotPkg(input *Input, name string) *orphan.Package {
	for i := range input.Orphan.Snapshot.Packages {
		if input.Orphan.Snapshot.Packages[i].Name == name {
			return &input.Orphan.Snapshot.Packages[i]
		}
	}
	return nil
}

func v05IndepDetailString(t *testing.T, details map[string]any, key, want string) {
	t.Helper()
	got, ok := details[key].(string)
	if !ok || got != want {
		t.Fatalf("details[%q] = %#v, want %q", key, details[key], want)
	}
}

func v05IndepDetailInt(t *testing.T, details map[string]any, key string, want int) {
	t.Helper()
	got, ok := details[key].(int)
	if !ok || got != want {
		t.Fatalf("details[%q] = %#v, want %d", key, details[key], want)
	}
}

func TestV05IndependentParseOrphanSelection(t *testing.T) {
	t.Parallel()

	t.Run("empty keep and opt-in flags", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			foreign  bool
			optional bool
		}{{false, false}, {false, true}, {true, false}, {true, true}} {
			spec, err := ParseOrphanSelection(tc.foreign, tc.optional, nil)
			if err != nil {
				t.Fatalf("ParseOrphanSelection(%v,%v,nil): %v", tc.foreign, tc.optional, err)
			}
			if spec.Mode != SelectionModeOrphans {
				t.Fatalf("mode = %q", spec.Mode)
			}
			if spec.Orphans.IncludeForeign != tc.foreign || spec.Orphans.IncludeOptional != tc.optional {
				t.Fatalf("flags = %+v, want foreign=%v optional=%v", spec.Orphans, tc.foreign, tc.optional)
			}
			if spec.Orphans.Keep == nil || len(spec.Orphans.Keep) != 0 {
				t.Fatalf("keep = %#v, want non-nil empty", spec.Orphans.Keep)
			}
		}
	})

	t.Run("sorted deduped exact names and no input mutation", func(t *testing.T) {
		t.Parallel()
		keep := []string{"zeta", "alpha", "zeta", "beta", "+plus", "_under", "@mid", "Aupper", "0num"}
		original := append([]string(nil), keep...)
		spec, err := ParseOrphanSelection(false, true, keep)
		if err != nil {
			t.Fatalf("ParseOrphanSelection: %v", err)
		}
		want := []string{"+plus", "0num", "@mid", "Aupper", "_under", "alpha", "beta", "zeta"}
		if !v05IndepEqualStrings(spec.Orphans.Keep, want) {
			t.Fatalf("keep = %v, want %v", spec.Orphans.Keep, want)
		}
		if !v05IndepEqualStrings(keep, original) {
			t.Fatalf("caller keep mutated: %v, want %v", keep, original)
		}
		if !spec.Orphans.IncludeOptional || spec.Orphans.IncludeForeign {
			t.Fatalf("flags = %+v", spec.Orphans)
		}
		again, err := ParseOrphanSelection(false, true, spec.Orphans.Keep)
		if err != nil {
			t.Fatalf("idempotent ParseOrphanSelection: %v", err)
		}
		if !v05IndepEqualStrings(again.Orphans.Keep, spec.Orphans.Keep) {
			t.Fatalf("not idempotent: %v vs %v", again.Orphans.Keep, spec.Orphans.Keep)
		}
	})

	t.Run("max name length boundary", func(t *testing.T) {
		t.Parallel()
		name255 := "@" + strings.Repeat("a", 254)
		if len(name255) != 255 {
			t.Fatalf("fixture length = %d", len(name255))
		}
		spec, err := ParseOrphanSelection(false, false, []string{name255})
		if err != nil {
			t.Fatalf("255-byte name rejected: %v", err)
		}
		if !v05IndepEqualStrings(spec.Orphans.Keep, []string{name255}) {
			t.Fatalf("keep = %v", spec.Orphans.Keep)
		}
		_, err = ParseOrphanSelection(false, false, []string{strings.Repeat("a", 256)})
		typed := v05IndepTypedError(t, err)
		if typed.Code() != "usage.invalid_target" || typed.CLICode() != "usage.invalid_target" || typed.ExitCode() != 2 {
			t.Fatalf("256-byte error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		v05IndepDetailString(t, typed.Diagnostic.Details, "option", "--keep")
		v05IndepDetailInt(t, typed.Diagnostic.Details, "value_index", 1)
	})

	t.Run("malformed names are invalid_target with value index", func(t *testing.T) {
		t.Parallel()
		badNames := []string{"-x", ".x", "a/b", "a>=1", "a b", "pkgé", "=", "a:b", strings.Repeat("a", 256)}
		for _, bad := range badNames {
			bad := bad
			t.Run(fmt.Sprintf("len%d", len(bad)), func(t *testing.T) {
				t.Parallel()
				_, err := ParseOrphanSelection(false, false, []string{"ok", bad})
				typed := v05IndepTypedError(t, err)
				if typed.Code() != "usage.invalid_target" || typed.CLICode() != "usage.invalid_target" || typed.ExitCode() != 2 {
					t.Fatalf("name %q error = (%s,%s,%d)", bad, typed.Code(), typed.CLICode(), typed.ExitCode())
				}
				v05IndepDetailString(t, typed.Diagnostic.Details, "option", "--keep")
				v05IndepDetailInt(t, typed.Diagnostic.Details, "value_index", 2)
			})
		}
	})

	t.Run("empty and control values are invalid_argument", func(t *testing.T) {
		t.Parallel()
		for _, raw := range []string{"", "foo\n", "foo\x00bar", "a\tb", "\x7f"} {
			raw := raw
			t.Run(fmt.Sprintf("raw%d", len(raw)), func(t *testing.T) {
				t.Parallel()
				_, err := ParseOrphanSelection(false, false, []string{raw, "ok"})
				typed := v05IndepTypedError(t, err)
				if typed.Code() != "usage.invalid_argument" || typed.CLICode() != "usage.invalid_argument" || typed.ExitCode() != 2 {
					t.Fatalf("value %q error = (%s,%s,%d)", raw, typed.Code(), typed.CLICode(), typed.ExitCode())
				}
				v05IndepDetailString(t, typed.Diagnostic.Details, "option", "--keep")
				v05IndepDetailInt(t, typed.Diagnostic.Details, "value_index", 1)
			})
		}
	})

	t.Run("duplicates validate before dedup", func(t *testing.T) {
		t.Parallel()
		_, err := ParseOrphanSelection(false, false, []string{"dup", "-bad", "-bad"})
		typed := v05IndepTypedError(t, err)
		if typed.Code() != "usage.invalid_target" || typed.ExitCode() != 2 {
			t.Fatalf("duplicate invalid error = (%s,%d)", typed.Code(), typed.ExitCode())
		}
		v05IndepDetailInt(t, typed.Diagnostic.Details, "value_index", 2)
	})

	t.Run("distinct entry boundary 256 and 257", func(t *testing.T) {
		t.Parallel()
		keep := make([]string, 0, 256)
		for i := 0; i < 256; i++ {
			keep = append(keep, fmt.Sprintf("p%03d", i))
		}
		spec, err := ParseOrphanSelection(false, false, keep)
		if err != nil {
			t.Fatalf("256 distinct rejected: %v", err)
		}
		if len(spec.Orphans.Keep) != 256 {
			t.Fatalf("keep count = %d", len(spec.Orphans.Keep))
		}
		_, err = ParseOrphanSelection(false, false, append(append([]string(nil), keep...), "p256"))
		typed := v05IndepTypedError(t, err)
		if typed.Code() != "usage.invalid_argument" || typed.CLICode() != "usage.invalid_argument" || typed.ExitCode() != 2 {
			t.Fatalf("257 distinct error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		v05IndepDetailString(t, typed.Diagnostic.Details, "option", "--keep")
		v05IndepDetailString(t, typed.Diagnostic.Details, "reason", "too_many_values")
		if len(typed.Diagnostic.Details) != 2 {
			t.Fatalf("details = %+v, want exactly option/reason", typed.Diagnostic.Details)
		}
	})

	t.Run("raw occurrence boundary 1024 and 1025", func(t *testing.T) {
		t.Parallel()
		occ := make([]string, orphan.MaxKeepOccurrences)
		for i := range occ {
			occ[i] = "a"
		}
		spec, err := ParseOrphanSelection(false, false, occ)
		if err != nil {
			t.Fatalf("1024 occurrences rejected: %v", err)
		}
		if !v05IndepEqualStrings(spec.Orphans.Keep, []string{"a"}) {
			t.Fatalf("dedup keep = %v", spec.Orphans.Keep)
		}
		over := append(append([]string(nil), occ...), "a")
		_, err = ParseOrphanSelection(false, false, over)
		typed := v05IndepTypedError(t, err)
		if typed.Code() != "usage.invalid_argument" || typed.CLICode() != "usage.invalid_argument" || typed.ExitCode() != 2 {
			t.Fatalf("1025 occurrences error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		v05IndepDetailString(t, typed.Diagnostic.Details, "option", "--keep")
		v05IndepDetailString(t, typed.Diagnostic.Details, "reason", "too_many_values")
		if len(typed.Diagnostic.Details) != 2 {
			t.Fatalf("details = %+v, want exactly option/reason", typed.Diagnostic.Details)
		}
	})

	t.Run("raw byte boundary before dedup", func(t *testing.T) {
		t.Parallel()
		name64 := strings.Repeat("a", 64)
		exact := make([]string, orphan.MaxKeepOccurrences)
		for i := range exact {
			exact[i] = name64
		}
		if len(exact)*len(name64) != orphan.MaxKeepRawBytes {
			t.Fatalf("raw byte fixture = %d, want %d", len(exact)*len(name64), orphan.MaxKeepRawBytes)
		}
		spec, err := ParseOrphanSelection(false, false, exact)
		if err != nil {
			t.Fatalf("exact raw byte cap rejected: %v", err)
		}
		if !v05IndepEqualStrings(spec.Orphans.Keep, []string{name64}) {
			t.Fatalf("exact keep = %v", spec.Orphans.Keep)
		}
		name65 := strings.Repeat("a", 65)
		over := make([]string, orphan.MaxKeepOccurrences)
		for i := range over {
			over[i] = name65
		}
		_, err = ParseOrphanSelection(false, false, over)
		typed := v05IndepTypedError(t, err)
		if typed.Code() != "usage.invalid_argument" || typed.CLICode() != "usage.invalid_argument" || typed.ExitCode() != 2 {
			t.Fatalf("over raw bytes error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		v05IndepDetailString(t, typed.Diagnostic.Details, "option", "--keep")
		v05IndepDetailString(t, typed.Diagnostic.Details, "reason", "value_bytes_exceeded")
		if len(typed.Diagnostic.Details) != 2 {
			t.Fatalf("details = %+v, want exactly option/reason", typed.Diagnostic.Details)
		}
	})
}

func TestV05IndependentRequestShapeAndLegacy(t *testing.T) {
	t.Parallel()

	t.Run("parse orphan request canonical shape and defensive copy", func(t *testing.T) {
		t.Parallel()
		keep := []string{"zeta", "alpha", "zeta"}
		sel, err := ParseOrphanSelection(true, false, keep)
		if err != nil {
			t.Fatalf("ParseOrphanSelection: %v", err)
		}
		req, err := ParseRequest(OperationRemove, nil, ParseOptions{
			DryRun:           true,
			Offline:          true,
			NonInteractive:   true,
			ConsentConfirmed: true,
			Selection:        &sel,
		})
		if err != nil {
			t.Fatalf("ParseRequest: %v", err)
		}
		if req.Schema != SchemaRequest || req.Operation != OperationRemove {
			t.Fatalf("request header = %+v", req)
		}
		if len(req.Targets) != 0 {
			t.Fatalf("targets = %+v, want zero", req.Targets)
		}
		if !req.DryRun || !req.Offline || !req.NonInteractive || !req.ConsentConfirmed {
			t.Fatalf("options not preserved: %+v", req)
		}
		if req.Selection == nil || req.Selection.Mode != SelectionModeOrphans {
			t.Fatalf("selection = %+v", req.Selection)
		}
		if !req.Selection.Orphans.IncludeForeign || req.Selection.Orphans.IncludeOptional {
			t.Fatalf("selection flags = %+v", req.Selection.Orphans)
		}
		if !v05IndepEqualStrings(req.Selection.Orphans.Keep, []string{"alpha", "zeta"}) {
			t.Fatalf("keep = %v", req.Selection.Orphans.Keep)
		}
		sel.Orphans.Keep[0] = "mutated"
		if req.Selection.Orphans.Keep[0] == "mutated" {
			t.Fatal("request shares caller selection keep slice")
		}
		raw, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		const wantSub = `"selection":{"mode":"ORPHANS","orphans":{"include_foreign":true,"include_optional":false,"keep":["alpha","zeta"]}}`
		if !strings.Contains(string(raw), wantSub) {
			t.Fatalf("request JSON missing selection shape: %s", raw)
		}
	})

	t.Run("ordinary legacy parse and exact request bytes", func(t *testing.T) {
		t.Parallel()
		if _, err := ParseRequest(OperationRemove, nil, ParseOptions{}); err == nil {
			t.Fatal("ordinary remove with zero targets accepted")
		} else {
			typed := v05IndepTypedError(t, err)
			if typed.Code() != "usage.missing_argument" || typed.CLICode() != "usage.missing_argument" || typed.ExitCode() != 2 {
				t.Fatalf("ordinary zero target error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
			}
		}
		if _, err := ParseRequest(OperationInstall, nil, ParseOptions{}); err == nil {
			t.Fatal("ordinary install with zero targets accepted")
		}
		full, err := ParseRequest(OperationFullUpgrade, nil, ParseOptions{DryRun: true})
		if err != nil {
			t.Fatalf("ordinary full-upgrade: %v", err)
		}
		if full.Selection != nil || len(full.Targets) != 0 {
			t.Fatalf("full-upgrade request = %+v", full)
		}
		req, err := ParseRequest(OperationRemove, []string{"app"}, ParseOptions{DryRun: true})
		if err != nil {
			t.Fatalf("ordinary remove parse: %v", err)
		}
		if req.Selection != nil {
			t.Fatalf("ordinary remove selection = %+v, want nil", req.Selection)
		}
		raw, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		const wantJSON = `{"schema":"pscku.transaction.request.v1","operation":"REMOVE","targets":[{"name":"app","selector":"OFFICIAL","explicit":true}],"dry_run":true,"offline":false,"non_interactive":false,"consent_confirmed":false}`
		if string(raw) != wantJSON {
			t.Fatalf("ordinary request JSON = %s, want %s", raw, wantJSON)
		}
	})

	t.Run("orphan selection parse rejections", func(t *testing.T) {
		t.Parallel()
		good, err := ParseOrphanSelection(false, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range []Operation{OperationInstall, OperationUpgrade, OperationFullUpgrade} {
			_, err := ParseRequest(op, nil, ParseOptions{Selection: &good})
			typed := v05IndepTypedError(t, err)
			if typed.Code() != "usage.invalid_argument" || typed.ExitCode() != 2 {
				t.Fatalf("%s with selection error = (%s,%d)", op, typed.Code(), typed.ExitCode())
			}
		}
		_, err = ParseRequest(OperationRemove, []string{"app"}, ParseOptions{Selection: &good})
		typed := v05IndepTypedError(t, err)
		if typed.Code() != "usage.invalid_argument" || typed.ExitCode() != 2 {
			t.Fatalf("selection with operand error = (%s,%d)", typed.Code(), typed.ExitCode())
		}
		v05IndepDetailString(t, typed.Diagnostic.Details, "operation", "remove")
		v05IndepDetailString(t, typed.Diagnostic.Details, "option", "--orphans")

		badMode := good
		badMode.Mode = "OTHER"
		_, err = ParseRequest(OperationRemove, nil, ParseOptions{Selection: &badMode})
		typed = v05IndepTypedError(t, err)
		if typed.Code() != "usage.invalid_argument" || typed.ExitCode() != 2 {
			t.Fatalf("bad mode error = (%s,%d)", typed.Code(), typed.ExitCode())
		}

		_, err = ParseRequest(OperationRemove, nil, ParseOptions{Selection: &SelectionSpec{
			Mode:    SelectionModeOrphans,
			Orphans: OrphanOptions{Keep: []string{"-bad"}},
		}})
		typed = v05IndepTypedError(t, err)
		if typed.Code() != "usage.invalid_target" || typed.ExitCode() != 2 {
			t.Fatalf("bad keep propagation = (%s,%d)", typed.Code(), typed.ExitCode())
		}
		v05IndepDetailInt(t, typed.Diagnostic.Details, "value_index", 1)

		over := make([]string, 0, 257)
		for i := 0; i < 257; i++ {
			over = append(over, fmt.Sprintf("p%03d", i))
		}
		_, err = ParseRequest(OperationRemove, nil, ParseOptions{Selection: &SelectionSpec{
			Mode:    SelectionModeOrphans,
			Orphans: OrphanOptions{Keep: over},
		}})
		typed = v05IndepTypedError(t, err)
		if typed.Code() != "usage.invalid_argument" || typed.ExitCode() != 2 {
			t.Fatalf("over cap propagation = (%s,%d)", typed.Code(), typed.ExitCode())
		}
		v05IndepDetailString(t, typed.Diagnostic.Details, "reason", "too_many_values")
	})

	t.Run("manual non-canonical and invalid shapes blocked", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name   string
			mutate func(*Request)
			code   string
			exit   int
		}{
			{"unsorted keep", func(r *Request) { r.Selection.Orphans.Keep = []string{"lib2", "lib"} }, "usage.invalid_argument", 2},
			{"duplicate keep", func(r *Request) { r.Selection.Orphans.Keep = []string{"lib", "lib", "lib2"} }, "usage.invalid_argument", 2},
			{"targets with selection", func(r *Request) {
				r.Targets = []TargetSpec{{Raw: "app", Name: "app", Selector: "OFFICIAL", Explicit: true}}
			}, "usage.invalid_argument", 2},
			{"selection on non-remove", func(r *Request) { r.Operation = OperationInstall }, "usage.invalid_argument", 2},
			{"ordinary zero targets", func(r *Request) {
				r.Selection = nil
				r.Targets = nil
			}, "usage.missing_argument", 2},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				spec := v05IndepDefaultSpec()
				spec.keep = []string{"lib", "lib2"}
				req, input := v05IndepBuild(t, spec)
				tc.mutate(&req)
				if tc.name == "ordinary zero targets" {
					input.Orphan = nil
				}
				_, typed := v05IndepBlocked(t, req, input)
				if typed.Code() != tc.code || typed.CLICode() != tc.code || typed.ExitCode() != tc.exit {
					t.Fatalf("error = (%s,%s,%d), want (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode(), tc.code, tc.code, tc.exit)
				}
			})
		}
	})
}

func TestV05IndependentResolveOrphanNodesAndSelection(t *testing.T) {
	t.Parallel()

	app := v05IndepPkg("app", orphan.ReasonExplicit)
	app.Depends = []orphan.Dependency{{Name: "req"}}
	reqPkg := v05IndepPkg("req", orphan.ReasonDependency)
	orphanSeed := v05IndepPkg("orphan-seed", orphan.ReasonDependency)
	cycA := v05IndepPkg("cyc-a", orphan.ReasonDependency)
	cycA.Depends = []orphan.Dependency{{Name: "cyc-b"}}
	cycB := v05IndepPkg("cyc-b", orphan.ReasonDependency)
	cycB.Depends = []orphan.Dependency{{Name: "cyc-a"}}
	top := v05IndepPkg("top", orphan.ReasonDependency)
	top.Depends = []orphan.Dependency{{Name: "mid"}}
	mid := v05IndepPkg("mid", orphan.ReasonDependency)
	mid.Depends = []orphan.Dependency{{Name: "base"}}
	base := v05IndepPkg("base", orphan.ReasonDependency)
	packages := []orphan.Package{app, reqPkg, orphanSeed, cycA, cycB, top, mid, base}
	sync := []string{"app", "req", "orphan-seed", "cyc-a", "cyc-b", "top", "mid", "base"}
	req, input := v05IndepBuild(t, v05IndepSpec{packages: packages, syncNames: sync, dryRun: true})

	res := v05IndepResolveOrphan(t, req, input)
	plan := res.Plan
	wantNames := []string{"base", "cyc-a", "cyc-b", "mid", "orphan-seed", "top"}
	wantCategories := map[string]string{
		"base":        "cascade",
		"cyc-a":       "cycle",
		"cyc-b":       "cycle",
		"mid":         "cascade",
		"orphan-seed": "seed",
		"top":         "seed",
	}
	if !v05IndepEqualStrings(v05IndepNodeNames(plan), wantNames) {
		t.Fatalf("nodes = %v, want %v", v05IndepNodeNames(plan), wantNames)
	}
	if res.Selection.NoOp {
		t.Fatal("selection NoOp = true with candidates")
	}
	if !v05IndepEqualStrings(res.Selection.TargetNames(), wantNames) {
		t.Fatalf("selection targets = %v, want %v", res.Selection.TargetNames(), wantNames)
	}
	if len(res.Selection.Candidates) != len(wantNames) {
		t.Fatalf("selection candidates = %+v", res.Selection.Candidates)
	}
	for i, cand := range res.Selection.Candidates {
		if cand.Name != wantNames[i] {
			t.Fatalf("candidate[%d] = %q, want %q", i, cand.Name, wantNames[i])
		}
		if cand.Classification != orphan.Category(wantCategories[cand.Name]) {
			t.Fatalf("candidate %q classification = %q, want %q", cand.Name, cand.Classification, wantCategories[cand.Name])
		}
		if cand.Reason != "dependency" || cand.Version != "1.0-1" || cand.Foreign || cand.Optional {
			t.Fatalf("candidate %q = %+v", cand.Name, cand)
		}
	}
	if len(plan.Actions) != len(plan.Nodes) {
		t.Fatalf("actions=%d nodes=%d", len(plan.Actions), len(plan.Nodes))
	}
	if len(plan.Edges) != 0 || len(plan.Groups) != 0 {
		t.Fatalf("unexpected edges/groups: edges=%+v groups=%+v", plan.Edges, plan.Groups)
	}
	actionByNode := make(map[string]PlannedAction, len(plan.Actions))
	for _, action := range plan.Actions {
		if len(action.NodeIDs) != 1 {
			t.Fatalf("action node ids = %+v", action.NodeIDs)
		}
		if _, dup := actionByNode[action.NodeIDs[0]]; dup {
			t.Fatalf("duplicate action for node %q", action.NodeIDs[0])
		}
		actionByNode[action.NodeIDs[0]] = action
	}
	for _, node := range plan.Nodes {
		if node.Action != ActionRemove || node.Reason != "DEPENDENCY" || node.SourceKind != "LOCAL" ||
			node.SourceRank != -1 || node.Via != "NOT_APPLICABLE" || node.SelectionReason != "ORPHAN_SELECTION" ||
			node.OrphanCategory != wantCategories[node.Name] {
			t.Fatalf("node = %+v", node)
		}
		if node.PackageRef.SourceRank != -1 || node.PackageRef.SourceID != "" || node.PackageRef.Name != node.Name ||
			node.PackageRef.Version != node.Version || node.PackageRef.Arch != node.Arch {
			t.Fatalf("package ref = %+v for node %+v", node.PackageRef, node)
		}
		if node.Version != "1.0-1" || node.Arch != "x86_64" || node.NodeID == "" {
			t.Fatalf("node identity = %+v", node)
		}
		action, ok := actionByNode[node.NodeID]
		if !ok {
			t.Fatalf("missing action for node %q", node.NodeID)
		}
		if action.Action != ActionRemove || action.Phase != "REMOVE" || !action.RequiresElevation ||
			!action.TTYRequired || action.HoldPkg || len(action.Prerequisites) != 0 {
			t.Fatalf("action = %+v", action)
		}
	}
	for _, diag := range plan.Diagnostics {
		if diag.Severity == severityError {
			t.Fatalf("resolved plan has error diagnostic: %+v", diag)
		}
	}
	// Resolve must produce the same resolved orphan plan.
	plain, err := Resolve(req, input)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if plain.PlanDigest != plan.PlanDigest || !v05IndepEqualStrings(v05IndepNodeNames(plain), wantNames) {
		t.Fatalf("Resolve plan differs: digest %s/%s nodes %v/%v", plain.PlanDigest, plan.PlanDigest, v05IndepNodeNames(plain), wantNames)
	}
	// Selection matches protected packages too.
	for _, protectedName := range []string{"app", "req"} {
		if _, ok := v05IndepFindNode(plan, protectedName); ok {
			t.Fatalf("protected package %q selected as node", protectedName)
		}
	}
	if _, ok := v05IndepFindProtected(res.Selection, "req"); !ok {
		t.Fatal("required dependency req missing from protected list")
	}
}

func TestV05IndependentResolveOrphanZeroCandidateNoOp(t *testing.T) {
	t.Parallel()

	app := v05IndepPkg("app", orphan.ReasonExplicit)
	app.Depends = []orphan.Dependency{{Name: "lib"}}
	lib := v05IndepPkg("lib", orphan.ReasonDependency)
	spec := v05IndepSpec{packages: []orphan.Package{app, lib}, syncNames: []string{"app", "lib"}, dryRun: true}
	req, input := v05IndepBuild(t, spec)
	res := v05IndepResolveOrphan(t, req, input)
	plan := res.Plan
	if len(plan.Nodes) != 0 || len(plan.Actions) != 0 {
		t.Fatalf("zero candidate plan has nodes/actions: %+v %+v", plan.Nodes, plan.Actions)
	}
	if !res.Selection.NoOp || len(res.Selection.Candidates) != 0 {
		t.Fatalf("selection = %+v", res.Selection)
	}
	out := res.Selection.Output()
	if !out.NoOp || out.Candidates == nil || len(out.Candidates) != 0 {
		t.Fatalf("output candidates = %#v no_op=%v", out.Candidates, out.NoOp)
	}
	if len(out.Protected) != 2 || out.Protected[0].Name != "app" || out.Protected[1].Name != "lib" {
		t.Fatalf("protected = %+v", out.Protected)
	}
	if !v05IndepContainsString(out.Protected[0].Reasons, "explicit") ||
		!v05IndepContainsString(out.Protected[1].Reasons, "required_by") {
		t.Fatalf("protected reasons = %+v", out.Protected)
	}
	if len(res.Selection.HoldExclusions) != 0 {
		t.Fatalf("hold exclusions = %v", res.Selection.HoldExclusions)
	}
	reqDigest, err := RequestDigest(req)
	if err != nil {
		t.Fatal(err)
	}
	ctxDigest, err := ContextDigest(input)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := CanonicalPlanBytes(*plan)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		resAgain := v05IndepResolveOrphan(t, req, input)
		if resAgain.Plan.PlanDigest != plan.PlanDigest || resAgain.Plan.RequestDigest != reqDigest || resAgain.Plan.ContextDigest != ctxDigest {
			t.Fatalf("repeated resolution digest drift: %s/%s %s/%s %s/%s", resAgain.Plan.PlanDigest, plan.PlanDigest, resAgain.Plan.RequestDigest, reqDigest, resAgain.Plan.ContextDigest, ctxDigest)
		}
		canonicalAgain, err := CanonicalPlanBytes(*resAgain.Plan)
		if err != nil {
			t.Fatal(err)
		}
		if string(canonicalAgain) != string(canonical) {
			t.Fatal("repeated canonical no-op plan bytes drifted")
		}
	}
	if len(plan.PlanDigest) != 71 || !strings.HasPrefix(plan.PlanDigest, "sha256:") {
		t.Fatalf("plan digest = %q", plan.PlanDigest)
	}
	// Real no-op shares canonical bytes and digest with dry-run.
	realSpec := spec
	realSpec.dryRun = false
	realReq, realInput := v05IndepBuild(t, realSpec)
	realRes := v05IndepResolveOrphan(t, realReq, realInput)
	if realRes.Plan.PlanDigest != plan.PlanDigest {
		t.Fatalf("real no-op digest = %s, want %s", realRes.Plan.PlanDigest, plan.PlanDigest)
	}
	realCanonical, err := CanonicalPlanBytes(*realRes.Plan)
	if err != nil {
		t.Fatal(err)
	}
	if string(realCanonical) != string(canonical) {
		t.Fatal("real no-op canonical bytes changed")
	}
}

func TestV05IndependentOrphanErrorMappings(t *testing.T) {
	t.Parallel()

	t.Run("missing keep names sorted in details", func(t *testing.T) {
		t.Parallel()
		app := v05IndepPkg("app", orphan.ReasonExplicit)
		lib := v05IndepPkg("lib", orphan.ReasonDependency)
		req, input := v05IndepBuild(t, v05IndepSpec{
			packages:  []orphan.Package{app, lib},
			syncNames: []string{"app", "lib"},
			keep:      []string{"zeta", "beta", "alpha"},
			dryRun:    true,
		})
		_, typed := v05IndepBlocked(t, req, input)
		if typed.Code() != "planner.package.not_found" || typed.CLICode() != "package.not_found" || typed.ExitCode() != 4 {
			t.Fatalf("missing keep error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		if len(typed.Diagnostic.Details) != 2 {
			t.Fatalf("details = %+v, want exactly operation/targets", typed.Diagnostic.Details)
		}
		v05IndepDetailString(t, typed.Diagnostic.Details, "operation", "remove")
		targets, ok := typed.Diagnostic.Details["targets"].([]string)
		if !ok || !v05IndepEqualStrings(targets, []string{"alpha", "beta", "zeta"}) {
			t.Fatalf("targets = %#v, want [alpha beta zeta]", typed.Diagnostic.Details["targets"])
		}
	})

	t.Run("unknown reason blocks", func(t *testing.T) {
		t.Parallel()
		weird := v05IndepPkg("weird", orphan.ReasonUnknown)
		orphanPkg := v05IndepPkg("orphan", orphan.ReasonDependency)
		req, input := v05IndepBuild(t, v05IndepSpec{
			packages:  []orphan.Package{weird, orphanPkg},
			syncNames: []string{"weird", "orphan"},
			dryRun:    true,
		})
		_, typed := v05IndepBlocked(t, req, input)
		if typed.Code() != "policy.refused" || typed.CLICode() != "policy.refused" || typed.ExitCode() != 5 {
			t.Fatalf("unknown reason error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		v05IndepDetailString(t, typed.Diagnostic.Details, "operation", "remove")
		v05IndepDetailString(t, typed.Diagnostic.Details, "reason", "installed_reason_unknown")
		if typed.Diagnostic.Subject != "weird" {
			t.Fatalf("subject = %q, want weird", typed.Diagnostic.Subject)
		}
	})

	t.Run("self dependency and own-provides self edge block", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			pkg  orphan.Package
		}{
			{
				name: "literal self dependency",
				pkg: func() orphan.Package {
					p := v05IndepPkg("selfdep", orphan.ReasonDependency)
					p.Depends = []orphan.Dependency{{Name: "selfdep"}}
					return p
				}(),
			},
			{
				name: "self provides satisfies dependency",
				pkg: func() orphan.Package {
					p := v05IndepPkg("selfprov", orphan.ReasonDependency)
					p.Provides = []orphan.Provision{{Name: "virt"}}
					p.Depends = []orphan.Dependency{{Name: "virt"}}
					return p
				}(),
			},
		} {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				req, input := v05IndepBuild(t, v05IndepSpec{
					packages:  []orphan.Package{tc.pkg},
					syncNames: []string{tc.pkg.Name},
					dryRun:    true,
				})
				_, typed := v05IndepBlocked(t, req, input)
				if typed.Code() != "policy.refused" || typed.CLICode() != "policy.refused" || typed.ExitCode() != 5 {
					t.Fatalf("self edge error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
				}
				v05IndepDetailString(t, typed.Diagnostic.Details, "operation", "remove")
				v05IndepDetailString(t, typed.Diagnostic.Details, "reason", "installed_metadata_invalid")
				if typed.Diagnostic.Subject != tc.pkg.Name {
					t.Fatalf("subject = %q, want %q", typed.Diagnostic.Subject, tc.pkg.Name)
				}
			})
		}
	})

	t.Run("malformed metadata blocks", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name   string
			mutate func(*Input)
		}{
			{"invalid version", func(in *Input) { v05IndepSnapshotPkg(in, "lib").Version = "bad version" }},
			{"architecture None", func(in *Input) { v05IndepSnapshotPkg(in, "lib").Arch = "None" }},
			{"architecture empty", func(in *Input) { v05IndepSnapshotPkg(in, "lib").Arch = "" }},
			{"invalid dependency constraint", func(in *Input) {
				v05IndepSnapshotPkg(in, "lib").Depends = []orphan.Dependency{{Name: "base", Constraint: "=>2"}}
			}},
			{"invalid provision version", func(in *Input) {
				v05IndepSnapshotPkg(in, "lib").Provides = []orphan.Provision{{Name: "virt", Version: "1<2"}}
			}},
			{"invalid backup state", func(in *Input) {
				v05IndepSnapshotPkg(in, "lib").BackupFiles = []orphan.BackupFile{{Path: "/etc/lib.conf", State: "weird"}}
			}},
			{"relative backup path", func(in *Input) {
				v05IndepSnapshotPkg(in, "lib").BackupFiles = []orphan.BackupFile{{Path: "etc/lib.conf", State: "modified"}}
			}},
			{"invalid package name", func(in *Input) { v05IndepSnapshotPkg(in, "lib").Name = "bad/name" }},
			{"duplicate package name", func(in *Input) {
				dup := *v05IndepSnapshotPkg(in, "lib")
				in.Orphan.Snapshot.Packages = append(in.Orphan.Snapshot.Packages, dup)
			}},
			{"invalid snapshot schema", func(in *Input) { in.Orphan.Snapshot.Schema = "bad.schema" }},
			{"missing config fingerprint", func(in *Input) { in.Orphan.Snapshot.ConfigFingerprint = "" }},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				req, input := v05IndepBuild(t, v05IndepDefaultSpec())
				tc.mutate(&input)
				_, typed := v05IndepBlocked(t, req, input)
				if typed.Code() != "policy.refused" || typed.CLICode() != "policy.refused" || typed.ExitCode() != 5 {
					t.Fatalf("metadata error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
				}
				v05IndepDetailString(t, typed.Diagnostic.Details, "operation", "remove")
				v05IndepDetailString(t, typed.Diagnostic.Details, "reason", "installed_metadata_invalid")
			})
		}
	})

	t.Run("root override denied exactly", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name   string
			mutate func(*Input)
			real   bool
		}{
			{"root path", func(in *Input) { in.Config.Root.RootPath = "/mnt/alt" }, false},
			{"root path real", func(in *Input) { in.Config.Root.RootPath = "/mnt/alt" }, true},
			{"alternate root kind", func(in *Input) { in.Config.Root.Kind = "ALTERNATE_ROOT" }, false},
			{"host mutation disabled", func(in *Input) { in.Config.Root.AllowsHostMutation = false }, false},
			{"empty root path", func(in *Input) { in.Config.Root.RootPath = "" }, false},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				spec := v05IndepDefaultSpec()
				spec.dryRun = !tc.real
				req, input := v05IndepBuild(t, spec)
				tc.mutate(&input)
				_, typed := v05IndepBlocked(t, req, input)
				if typed.Code() != "policy.root_override_denied" || typed.CLICode() != "policy.root_override_denied" || typed.ExitCode() != 5 {
					t.Fatalf("root override error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
				}
				if len(typed.Diagnostic.Details) != 2 {
					t.Fatalf("details = %+v, want exactly operation/reason", typed.Diagnostic.Details)
				}
				v05IndepDetailString(t, typed.Diagnostic.Details, "operation", "remove")
				v05IndepDetailString(t, typed.Diagnostic.Details, "reason", "alternate_root_unsupported")
			})
		}
	})

	t.Run("orphan config syntax failures", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name   string
			mutate func(*Input)
		}{
			{"empty architecture", func(in *Input) { in.Config.Architecture = "" }},
			{"blank architecture", func(in *Input) { in.Config.Architecture = "   " }},
			{"empty dbpath", func(in *Input) { in.Config.Root.DBPath = "" }},
			{"relative dbpath", func(in *Input) { in.Config.Root.DBPath = "relative/path" }},
			{"unclean dbpath", func(in *Input) { in.Config.Root.DBPath = "/var//lib/pacman" }},
			{"invalid repository name", func(in *Input) { in.Config.OfficialRepos[0].Name = "-bad" }},
			{"duplicate repository name", func(in *Input) {
				in.Config.OfficialRepos = append(in.Config.OfficialRepos, in.Config.OfficialRepos[0])
			}},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				req, input := v05IndepBuild(t, v05IndepDefaultSpec())
				tc.mutate(&input)
				_, typed := v05IndepBlocked(t, req, input)
				if typed.Code() != "config.syntax" || typed.CLICode() != "config.syntax" || typed.ExitCode() != 3 {
					t.Fatalf("config syntax error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
				}
				v05IndepDetailString(t, typed.Diagnostic.Details, "operation", "remove")
			})
		}
	})

	t.Run("hold candidate defense mapping", func(t *testing.T) {
		t.Parallel()
		diag := diagnosticFromOrphanError(&orphan.Error{
			Code:    "planner.hold.refused",
			Reason:  "hold_candidate",
			Subject: "heldpkg",
		})
		if diag.Severity != severityError || diag.Code != "planner.hold.refused" || diag.Stage != stageResolve {
			t.Fatalf("diag = %+v", diag)
		}
		hint := HintForDiagnostic(diag)
		if hint.CLICode != "policy.holdpkg" || hint.ExitCode != 5 || hint.Family != "policy" {
			t.Fatalf("hint = %+v", hint)
		}
		v05IndepDetailString(t, diag.Details, "operation", "remove")
		v05IndepDetailString(t, diag.Details, "reason", "hold_candidate")
		if diag.Subject != "heldpkg" {
			t.Fatalf("subject = %q", diag.Subject)
		}
	})

	t.Run("target count limit 256 accepted and 257 rejected", func(t *testing.T) {
		t.Parallel()
		makeSpec := func(count int) v05IndepSpec {
			pkgs := make([]orphan.Package, 0, count)
			sync := make([]string, 0, count)
			for i := 0; i < count; i++ {
				name := fmt.Sprintf("t%03d", i)
				pkgs = append(pkgs, v05IndepPkg(name, orphan.ReasonDependency))
				sync = append(sync, name)
			}
			return v05IndepSpec{packages: pkgs, syncNames: sync, dryRun: true}
		}
		req, input := v05IndepBuild(t, makeSpec(orphan.MaxSelectionTargets))
		res := v05IndepResolveOrphan(t, req, input)
		if len(res.Plan.Nodes) != orphan.MaxSelectionTargets || len(res.Plan.Actions) != orphan.MaxSelectionTargets {
			t.Fatalf("256-target plan length = (%d,%d)", len(res.Plan.Nodes), len(res.Plan.Actions))
		}
		for i := 1; i < len(res.Plan.Nodes); i++ {
			if res.Plan.Nodes[i-1].Name >= res.Plan.Nodes[i].Name {
				t.Fatalf("nodes not bytewise sorted at %d", i)
			}
		}
		req, input = v05IndepBuild(t, makeSpec(orphan.MaxSelectionTargets+1))
		_, typed := v05IndepBlocked(t, req, input)
		if typed.Code() != "policy.refused" || typed.CLICode() != "policy.refused" || typed.ExitCode() != 5 {
			t.Fatalf("target limit error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		v05IndepDetailString(t, typed.Diagnostic.Details, "operation", "remove")
		v05IndepDetailString(t, typed.Diagnostic.Details, "reason", "target_limit_exceeded")
	})
}

func TestV05IndependentHoldPkgModes(t *testing.T) {
	t.Parallel()

	t.Run("supported patterns protect or select deterministically", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			pattern string
			name    string
			held    bool
		}{
			{"foo*", "foobar", true},
			{"foo*", "bar", false},
			{"pkg", "pkg", true},
			{"pkg", "pkg2", false},
			{"a?c", "abc", true},
			{"a?c", "ac", false},
			{"[ab]x", "bx", true},
			{"[!a]x", "bx", true},
			{"[!a]x", "ax", false},
			{"[a-c]x", "bx", true},
			{"[a-c]x", "dx", false},
			{"x[-a]y", "x-y", true},
			{"lib+foo@bar.baz", "lib+foo@bar.baz", true},
			{"*", "anything", true},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.pattern+"_"+tc.name, func(t *testing.T) {
				t.Parallel()
				spec := v05IndepSpec{
					packages:  []orphan.Package{v05IndepPkg(tc.name, orphan.ReasonDependency)},
					syncNames: []string{tc.name},
					holdPkg:   []string{tc.pattern},
					dryRun:    true,
				}
				req, input := v05IndepBuild(t, spec)
				res := v05IndepResolveOrphan(t, req, input)
				if tc.held {
					if len(res.Plan.Nodes) != 0 {
						t.Fatalf("held package selected: %v", v05IndepNodeNames(res.Plan))
					}
					if !v05IndepEqualStrings(res.Selection.HoldExclusions, []string{tc.name}) {
						t.Fatalf("hold exclusions = %v", res.Selection.HoldExclusions)
					}
					protected, ok := v05IndepFindProtected(res.Selection, tc.name)
					if !ok || !v05IndepContainsString(protected.Reasons, "hold") {
						t.Fatalf("protected = %+v ok=%v", protected, ok)
					}
				} else {
					if !v05IndepEqualStrings(v05IndepNodeNames(res.Plan), []string{tc.name}) {
						t.Fatalf("nodes = %v, want [%s]", v05IndepNodeNames(res.Plan), tc.name)
					}
					if len(res.Selection.HoldExclusions) != 0 {
						t.Fatalf("hold exclusions = %v, want none", res.Selection.HoldExclusions)
					}
				}
			})
		}
	})

	t.Run("unsupported and over-limit patterns fail config.syntax", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name     string
			patterns []string
		}{
			{"backslash", []string{`foo\bar`}},
			{"caret negation", []string{"[^a]x"}},
			{"posix class", []string{"[[:alpha:]]"}},
			{"collating", []string{"[[.a.]]"}},
			{"equivalence", []string{"[[=a=]]"}},
			{"empty brackets", []string{"[]"}},
			{"negated empty brackets", []string{"[!]"}},
			{"descending range", []string{"[z-a]"}},
			{"unclosed bracket", []string{"foo["}},
			{"stray close bracket", []string{"foo]"}},
			{"control byte", []string{"foo\x01bar"}},
			{"nul byte", []string{"foo\x00bar"}},
			{"non-ascii", []string{"f\u00e9o"}},
			{"overlong pattern", []string{strings.Repeat("a", orphan.MaxHoldPatternBytes+1)}},
			{"too many patterns", v05IndepRepeatPatterns(orphan.MaxHoldPatterns + 1)},
			{"too many total bytes", v05IndepOverTotalPatternBytes()},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				req, input := v05IndepBuild(t, v05IndepSpec{
					packages:  []orphan.Package{v05IndepPkg("foo", orphan.ReasonDependency)},
					syncNames: []string{"foo"},
					dryRun:    true,
				})
				input.Orphan.Snapshot.HoldPkg = append([]string(nil), tc.patterns...)
				input.Config.HoldPkg = append([]string(nil), tc.patterns...)
				_, typed := v05IndepBlocked(t, req, input)
				if typed.Code() != "config.syntax" || typed.CLICode() != "config.syntax" || typed.ExitCode() != 3 {
					t.Fatalf("pattern %s error = (%s,%s,%d)", tc.name, typed.Code(), typed.CLICode(), typed.ExitCode())
				}
				v05IndepDetailString(t, typed.Diagnostic.Details, "operation", "remove")
				reason, _ := typed.Diagnostic.Details["reason"].(string)
				if reason != "invalid_holdpkg_pattern" && reason != "unsupported_holdpkg_pattern" {
					t.Fatalf("pattern %s reason = %q", tc.name, reason)
				}
			})
		}
	})
}

func TestV05IndependentOrphanContextConsistency(t *testing.T) {
	t.Parallel()

	mutators := []struct {
		name   string
		code   string
		cli    string
		exit   int
		mutate func(*Request, *Input)
	}{
		{
			name: "context policy opt-in mismatch",
			code: "internal.invariant", cli: "runtime.error", exit: 1,
			mutate: func(_ *Request, in *Input) { in.Orphan.Policy.IncludeOptional = true },
		},
		{
			name: "context policy keep mismatch",
			code: "internal.invariant", cli: "runtime.error", exit: 1,
			mutate: func(_ *Request, in *Input) { in.Orphan.Policy.Keep = []string{} },
		},
		{
			name: "missing orphan context",
			code: "internal.invariant", cli: "runtime.error", exit: 1,
			mutate: func(_ *Request, in *Input) { in.Orphan = nil },
		},
		{
			name: "installed snapshot identity mismatch",
			code: "internal.invariant", cli: "runtime.error", exit: 1,
			mutate: func(_ *Request, in *Input) { in.Installed.SnapshotID = "sha256:deadbeef" },
		},
		{
			name: "catalog snapshot identity mismatch",
			code: "internal.invariant", cli: "runtime.error", exit: 1,
			mutate: func(_ *Request, in *Input) { in.Catalog.SnapshotID = "sha256:deadbeef" },
		},
		{
			name: "installed candidate version mismatch",
			code: "internal.invariant", cli: "runtime.error", exit: 1,
			mutate: func(_ *Request, in *Input) {
				for i := range in.Installed.Packages {
					if in.Installed.Packages[i].Name == "lib2" {
						in.Installed.Packages[i].Version = "9.9-9"
					}
				}
			},
		},
		{
			name: "installed candidate reason mismatch",
			code: "internal.invariant", cli: "runtime.error", exit: 1,
			mutate: func(_ *Request, in *Input) {
				for i := range in.Installed.Packages {
					if in.Installed.Packages[i].Name == "lib2" {
						in.Installed.Packages[i].Reason = "explicit"
					}
				}
			},
		},
		{
			name: "installed candidate arch mismatch",
			code: "internal.invariant", cli: "runtime.error", exit: 1,
			mutate: func(_ *Request, in *Input) {
				for i := range in.Installed.Packages {
					if in.Installed.Packages[i].Name == "lib2" {
						in.Installed.Packages[i].Arch = "aarch64"
					}
				}
			},
		},
		{
			name: "installed candidate absent",
			code: "internal.invariant", cli: "runtime.error", exit: 1,
			mutate: func(_ *Request, in *Input) {
				kept := make([]InstalledPackage, 0, len(in.Installed.Packages))
				for _, pkg := range in.Installed.Packages {
					if pkg.Name != "lib2" {
						kept = append(kept, pkg)
					}
				}
				in.Installed.Packages = kept
			},
		},
		{
			name: "corrupt snapshot schema",
			code: "policy.refused", cli: "policy.refused", exit: 5,
			mutate: func(_ *Request, in *Input) { in.Orphan.Snapshot.Schema = "bad.schema" },
		},
	}
	for _, tc := range mutators {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			spec := v05IndepDefaultSpec()
			spec.keep = []string{"lib"}
			req, input := v05IndepBuild(t, spec)
			tc.mutate(&req, &input)
			_, typed := v05IndepBlocked(t, req, input)
			if typed.Code() != tc.code || typed.CLICode() != tc.cli || typed.ExitCode() != tc.exit {
				t.Fatalf("error = (%s,%s,%d), want (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode(), tc.code, tc.cli, tc.exit)
			}
		})
	}

	t.Run("ordinary remove rejects orphan context", func(t *testing.T) {
		t.Parallel()
		_, input := v05IndepBuild(t, v05IndepDefaultSpec())
		req, err := ParseRequest(OperationRemove, []string{"app"}, ParseOptions{DryRun: true})
		if err != nil {
			t.Fatal(err)
		}
		_, typed := v05IndepBlocked(t, req, input)
		if typed.Code() != "internal.invariant" || typed.CLICode() != "runtime.error" || typed.ExitCode() != 1 {
			t.Fatalf("error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
	})
}

func TestV05IndependentRequestEmptyKeepShape(t *testing.T) {
	t.Parallel()
	sel, err := ParseOrphanSelection(false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	req, err := ParseRequest(OperationRemove, nil, ParseOptions{DryRun: true, Selection: &sel})
	if err != nil {
		t.Fatalf("ParseRequest empty selection: %v", err)
	}
	if req.Selection == nil || req.Selection.Orphans.Keep == nil || len(req.Selection.Orphans.Keep) != 0 {
		t.Fatalf("request selection keep = %#v, want non-nil empty", req.Selection)
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"selection":{"mode":"ORPHANS","orphans":{"include_foreign":false,"include_optional":false,"keep":[]}}`) {
		t.Fatalf("request JSON = %s", raw)
	}
}

func TestV05IndependentBuildHelpersConsistency(t *testing.T) {
	t.Parallel()

	app := v05IndepPkg("app", orphan.ReasonExplicit)
	app.Depends = []orphan.Dependency{{Name: "lib", Constraint: ">=1"}}
	app.Provides = []orphan.Provision{{Name: "virt", Version: "2"}, {Name: "plain"}}
	lib := v05IndepPkg("lib", orphan.ReasonDependency)
	// Clear slices to exercise empty non-nil conversion.
	lib.Provides = nil
	lib.Depends = nil
	lib.OptionalDeps = nil
	lib.BackupFiles = nil
	snapshot := orphan.Snapshot{
		Schema:            orphan.SchemaSnapshot,
		Packages:          []orphan.Package{app, lib},
		SyncNames:         []string{"app", "lib"},
		Repositories:      []string{"zeta", "alpha"},
		HoldPkg:           []string{},
		Architecture:      []string{"x86_64"},
		DBPath:            "/var/lib/pacman",
		ConfigFingerprint: "sha256:indep-helper-config",
		RootFingerprint:   "sha256:indep-helper-root",
	}
	policy := orphan.Policy{IncludeForeign: true, IncludeOptional: false, Keep: []string{"app"}}
	wantDigest, err := orphan.SnapshotDigest(snapshot, policy)
	if err != nil {
		t.Fatalf("SnapshotDigest: %v", err)
	}
	state, err := BuildOrphanInstalledState(snapshot, policy)
	if err != nil {
		t.Fatalf("BuildOrphanInstalledState: %v", err)
	}
	if state.SnapshotID != wantDigest {
		t.Fatalf("SnapshotID = %s, want %s", state.SnapshotID, wantDigest)
	}
	if len(state.Packages) != 2 {
		t.Fatalf("installed packages = %+v", state.Packages)
	}
	installedApp := state.Packages[0]
	if installedApp.Name != "app" || installedApp.Version != "1.0-1" || installedApp.Arch != "x86_64" ||
		installedApp.Reason != "explicit" || installedApp.SourceClass != "LOCAL" || installedApp.SourceID != "" {
		t.Fatalf("installed app = %+v", installedApp)
	}
	if !v05IndepEqualStrings(installedApp.Provides, []string{"virt=2", "plain"}) {
		t.Fatalf("installed app provides = %v", installedApp.Provides)
	}
	if len(installedApp.Depends) != 1 || installedApp.Depends[0].Name != "lib" || installedApp.Depends[0].Constraint != ">=1" {
		t.Fatalf("installed app depends = %+v", installedApp.Depends)
	}
	if installedApp.Conflicts != nil || installedApp.Replaces != nil {
		t.Fatalf("installed app conflicts/replaces = %+v/%+v, want nil", installedApp.Conflicts, installedApp.Replaces)
	}
	installedLib := state.Packages[1]
	if installedLib.Name != "lib" || installedLib.Reason != "dependency" || installedLib.Provides == nil || len(installedLib.Provides) != 0 ||
		installedLib.Depends == nil || len(installedLib.Depends) != 0 || installedLib.Conflicts != nil || installedLib.Replaces != nil {
		t.Fatalf("installed lib = %+v", installedLib)
	}
	// BuildOrphanInstalledState must not alias snapshot slices.
	state.Packages[0].Provides[0] = "mutated=9"
	if snapshot.Packages[0].Provides[0].Name != "virt" || snapshot.Packages[0].Provides[0].Version != "2" {
		t.Fatalf("snapshot provides mutated through installed state: %+v", snapshot.Packages[0].Provides)
	}
	if _, err := BuildOrphanInstalledState(orphan.Snapshot{}, policy); err == nil {
		t.Fatal("BuildOrphanInstalledState accepted invalid snapshot")
	}

	cfg := v05IndepBaseConfig()
	cfg.OfficialRepos = []Repo{{Name: "zeta"}, {Name: "alpha"}, {Name: "middle"}}
	for _, offline := range []bool{false, true} {
		catalog := BuildOrphanCatalog(cfg, wantDigest, offline)
		wantMode := "ONLINE"
		if offline {
			wantMode = "OFFLINE"
		}
		if catalog.SnapshotID != wantDigest || catalog.AcquisitionMode != wantMode || catalog.Offline != offline ||
			catalog.MissingMetadata || catalog.Stale || catalog.Packages == nil || len(catalog.Packages) != 0 {
			t.Fatalf("catalog(offline=%v) = %+v", offline, catalog)
		}
		if len(catalog.Sources) != 3 {
			t.Fatalf("catalog sources = %+v", catalog.Sources)
		}
		for i, wantID := range []string{"zeta", "alpha", "middle"} {
			if catalog.Sources[i].ID != wantID || catalog.Sources[i].State != SourceValid {
				t.Fatalf("catalog source[%d] = %+v, want id=%s VALID", i, catalog.Sources[i], wantID)
			}
		}
		raw, err := json.Marshal(catalog)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"packages":[]`) {
			t.Fatalf("catalog JSON packages not empty array: %s", raw)
		}
	}
}

func TestV05IndependentHoldPkgCapBoundaries(t *testing.T) {
	t.Parallel()

	patterns64 := make([]string, 0, orphan.MaxHoldPatterns)
	for i := 0; i < orphan.MaxHoldPatterns; i++ {
		prefix := fmt.Sprintf("p%02d", i)
		patterns64 = append(patterns64, prefix+strings.Repeat("a", 64-len(prefix)))
	}
	if len(patterns64) != orphan.MaxHoldPatterns {
		t.Fatalf("fixture count = %d", len(patterns64))
	}
	total := 0
	for _, p := range patterns64 {
		total += len(p)
		if len(p) != 64 {
			t.Fatalf("pattern %q length = %d, want 64", p, len(p))
		}
	}
	if total != orphan.MaxHoldTotalPatternBytes {
		t.Fatalf("total pattern bytes = %d, want %d", total, orphan.MaxHoldTotalPatternBytes)
	}
	for _, tc := range []struct {
		name     string
		patterns []string
	}{
		{"64 patterns total 4096 bytes", patterns64},
		{"single 256 byte pattern", []string{strings.Repeat("a", orphan.MaxHoldPatternBytes)}},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req, input := v05IndepBuild(t, v05IndepSpec{
				packages:  []orphan.Package{v05IndepPkg("foo", orphan.ReasonDependency)},
				syncNames: []string{"foo"},
				holdPkg:   tc.patterns,
				dryRun:    true,
			})
			res := v05IndepResolveOrphan(t, req, input)
			if !v05IndepEqualStrings(v05IndepNodeNames(res.Plan), []string{"foo"}) {
				t.Fatalf("nodes = %v, want [foo]", v05IndepNodeNames(res.Plan))
			}
		})
	}
}
