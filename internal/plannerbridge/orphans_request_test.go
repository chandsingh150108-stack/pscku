package plannerbridge

import (
	"strings"
	"testing"

	"pscku/internal/orphan"
)

func TestParseOrphanRequestAndSelectionContext(t *testing.T) {
	t.Parallel()

	spec, err := ParseOrphanSelection(false, false, nil)
	if err != nil {
		t.Fatalf("ParseOrphanSelection empty: %v", err)
	}
	if spec.Mode != SelectionModeOrphans || spec.Orphans.IncludeForeign || spec.Orphans.IncludeOptional {
		t.Fatalf("empty selection spec = %+v", spec)
	}
	if spec.Orphans.Keep == nil || len(spec.Orphans.Keep) != 0 {
		t.Fatalf("empty keep = %#v, want non-nil empty", spec.Orphans.Keep)
	}

	name := "@" + strings.Repeat("a", 250) + "._+-"
	if len(name) != 255 {
		t.Fatalf("fixture name length = %d", len(name))
	}
	spec, err = ParseOrphanSelection(true, false, []string{"zeta", name, "alpha", "zeta"})
	if err != nil {
		t.Fatalf("ParseOrphanSelection: %v", err)
	}
	if !spec.Orphans.IncludeForeign || spec.Orphans.IncludeOptional {
		t.Fatalf("flags = %+v", spec.Orphans)
	}
	wantKeep := []string{name, "alpha", "zeta"}
	if !equalStringSlices(spec.Orphans.Keep, wantKeep) {
		t.Fatalf("keep = %v, want %v", spec.Orphans.Keep, wantKeep)
	}
	reordered, err := ParseOrphanSelection(true, false, []string{"alpha", "zeta", "alpha", name})
	if err != nil {
		t.Fatalf("ParseOrphanSelection reordered: %v", err)
	}
	if !equalStringSlices(reordered.Orphans.Keep, spec.Orphans.Keep) {
		t.Fatalf("keep canonicalization differs: %v vs %v", reordered.Orphans.Keep, spec.Orphans.Keep)
	}

	req, err := ParseRequest(OperationRemove, nil, ParseOptions{
		DryRun:    true,
		Offline:   true,
		Selection: &spec,
	})
	if err != nil {
		t.Fatalf("ParseRequest orphan: %v", err)
	}
	if req.Schema != SchemaRequest || req.Operation != OperationRemove || !req.DryRun || !req.Offline {
		t.Fatalf("request header = %+v", req)
	}
	if len(req.Targets) != 0 {
		t.Fatalf("orphan targets = %+v, want zero", req.Targets)
	}
	if req.Selection == nil || req.Selection.Mode != SelectionModeOrphans {
		t.Fatalf("request selection = %+v", req.Selection)
	}
	if !equalStringSlices(req.Selection.Orphans.Keep, wantKeep) {
		t.Fatalf("request keep = %v, want %v", req.Selection.Orphans.Keep, wantKeep)
	}
	// Request must defensively copy the selection.
	spec.Orphans.Keep[0] = "mutated"
	if req.Selection.Orphans.Keep[0] == "mutated" {
		t.Fatal("request selection shares caller keep slice")
	}

	req2, err := ParseRequest(OperationRemove, nil, ParseOptions{
		Offline:   false,
		DryRun:    false,
		Selection: &reordered,
	})
	if err != nil {
		t.Fatalf("ParseRequest orphan real: %v", err)
	}
	d1, err := RequestDigest(req)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := RequestDigest(req2)
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d2 {
		t.Fatalf("orphan request digest changed across dry-run/offline: %s vs %s", d1, d2)
	}
}

func TestOrphanRequestValidationAndConflicts(t *testing.T) {
	t.Parallel()

	defaultSpec := func(t *testing.T) SelectionSpec {
		t.Helper()
		spec, err := ParseOrphanSelection(false, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		return spec
	}

	t.Run("explicit targets plus selection", func(t *testing.T) {
		t.Parallel()
		spec := defaultSpec(t)
		_, err := ParseRequest(OperationRemove, []string{"aa"}, ParseOptions{Selection: &spec})
		typed := expectTypedError(t, err)
		if typed.Code() != "usage.invalid_argument" || typed.CLICode() != "usage.invalid_argument" || typed.ExitCode() != 2 {
			t.Fatalf("error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		if typed.Diagnostic.Details["operation"] != "remove" || typed.Diagnostic.Details["option"] != "--orphans" {
			t.Fatalf("details = %+v", typed.Diagnostic.Details)
		}
	})

	t.Run("selection on non-remove operation", func(t *testing.T) {
		t.Parallel()
		spec := defaultSpec(t)
		_, err := ParseRequest(OperationInstall, nil, ParseOptions{Selection: &spec})
		typed := expectTypedError(t, err)
		if typed.Code() != "usage.invalid_argument" || typed.ExitCode() != 2 {
			t.Fatalf("error = (%s,%d)", typed.Code(), typed.ExitCode())
		}
	})

	t.Run("invalid selection mode", func(t *testing.T) {
		t.Parallel()
		spec := defaultSpec(t)
		spec.Mode = "OTHER"
		_, err := ParseRequest(OperationRemove, nil, ParseOptions{Selection: &spec})
		typed := expectTypedError(t, err)
		if typed.Code() != "usage.invalid_argument" || typed.ExitCode() != 2 {
			t.Fatalf("error = (%s,%d)", typed.Code(), typed.ExitCode())
		}
	})

	invalidTargets := []string{"-x", ".x", "a/b", "a>=1", "a b", "pkgé", strings.Repeat("a", 256)}
	for _, name := range invalidTargets {
		name := name
		t.Run("invalid keep "+name[:minInt(len(name), 8)], func(t *testing.T) {
			t.Parallel()
			_, err := ParseOrphanSelection(false, false, []string{name})
			typed := expectTypedError(t, err)
			if typed.Code() != "usage.invalid_target" || typed.CLICode() != "usage.invalid_target" || typed.ExitCode() != 2 {
				t.Fatalf("keep %q error = (%s,%s,%d)", name, typed.Code(), typed.CLICode(), typed.ExitCode())
			}
			if typed.Diagnostic.Details["option"] != "--keep" || typed.Diagnostic.Details["value_index"] != 1 {
				t.Fatalf("keep %q details = %+v", name, typed.Diagnostic.Details)
			}
		})
	}

	for _, raw := range []string{"", "foo\n", "foo\x00bar", "\x7f"} {
		raw := raw
		t.Run("empty or control keep", func(t *testing.T) {
			t.Parallel()
			_, err := ParseOrphanSelection(false, false, []string{raw, "ok"})
			typed := expectTypedError(t, err)
			if typed.Code() != "usage.invalid_argument" || typed.ExitCode() != 2 {
				t.Fatalf("keep %q error = (%s,%d)", raw, typed.Code(), typed.ExitCode())
			}
			if typed.Diagnostic.Details["option"] != "--keep" || typed.Diagnostic.Details["value_index"] != 1 {
				t.Fatalf("keep %q details = %+v", raw, typed.Diagnostic.Details)
			}
		})
	}

	t.Run("defensive non-canonical selection rejected", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		lib := orphanTestPkg("lib", orphan.ReasonDependency)
		build := func(t *testing.T) (Request, Input) {
			return orphanTestBuild(t, orphanFixtureSpec{
				packages: []orphan.Package{app, lib}, syncNames: []string{"app", "lib"},
				keep: []string{"app", "lib"}, dryRun: true,
			})
		}
		cases := []struct {
			name   string
			mutate func(*Request)
		}{
			{"unsorted keep", func(r *Request) { r.Selection.Orphans.Keep = []string{"lib", "app"} }},
			{"duplicate keep", func(r *Request) { r.Selection.Orphans.Keep = []string{"app", "app", "lib"} }},
			{"empty mode", func(r *Request) { r.Selection.Mode = "" }},
			{"non-remove operation", func(r *Request) { r.Operation = OperationInstall }},
			{"targets with selection", func(r *Request) {
				r.Targets = []TargetSpec{{Raw: "app", Name: "app", Selector: "OFFICIAL", Explicit: true}}
			}},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				req, input := build(t)
				tc.mutate(&req)
				_, typed := mustOrphanBlocked(t, req, input)
				if typed.Code() != "usage.invalid_argument" || typed.CLICode() != "usage.invalid_argument" || typed.ExitCode() != 2 {
					t.Fatalf("%s error = (%s,%s,%d)", tc.name, typed.Code(), typed.CLICode(), typed.ExitCode())
				}
			})
		}
	})

	t.Run("ordinary remove still requires target", func(t *testing.T) {
		t.Parallel()
		_, err := ParseRequest(OperationRemove, nil, ParseOptions{})
		typed := expectTypedError(t, err)
		if typed.Code() != "usage.missing_argument" || typed.ExitCode() != 2 {
			t.Fatalf("error = (%s,%d)", typed.Code(), typed.ExitCode())
		}
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		input := fixtureInput(nil, []InstalledPackage{{Name: "app", Version: "1.0-1", Arch: "x86_64", SourceClass: "LOCAL"}})
		input.Config = orphanBaseConfig()
		plain, err := ParseRequest(OperationRemove, []string{"app"}, ParseOptions{DryRun: true})
		if err != nil {
			t.Fatal(err)
		}
		plain.Targets = nil
		_, typed = mustOrphanBlocked(t, plain, input)
		if typed.Code() != "usage.missing_argument" || typed.ExitCode() != 2 {
			t.Fatalf("manual ordinary zero-target error = (%s,%d)", typed.Code(), typed.ExitCode())
		}
		_ = app
	})

	t.Run("missing installed keep target", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		lib := orphanTestPkg("lib", orphan.ReasonDependency)
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app, lib}, syncNames: []string{"app", "lib"},
			keep: []string{"lib", "zz"}, dryRun: true,
		})
		_, typed := mustOrphanBlocked(t, req, input)
		if typed.Code() != "planner.package.not_found" || typed.CLICode() != "package.not_found" || typed.ExitCode() != 4 {
			t.Fatalf("error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		targets, _ := typed.Diagnostic.Details["targets"].([]string)
		if !equalStringSlices(targets, []string{"zz"}) || typed.Diagnostic.Details["operation"] != "remove" {
			t.Fatalf("details = %+v", typed.Diagnostic.Details)
		}
	})

	t.Run("valid keep all installed resolves", func(t *testing.T) {
		t.Parallel()
		app := orphanTestPkg("app", orphan.ReasonExplicit)
		lib := orphanTestPkg("lib", orphan.ReasonDependency)
		req, input := orphanTestBuild(t, orphanFixtureSpec{
			packages: []orphan.Package{app, lib}, syncNames: []string{"app", "lib"},
			keep: []string{"lib"}, dryRun: true,
		})
		res := mustOrphanResolution(t, req, input)
		if len(res.Plan.Nodes) != 0 {
			t.Fatalf("kept dependency was selected: %v", nodeNames(res.Plan))
		}
	})
}

func TestCrossModeRequestIdentity(t *testing.T) {
	t.Parallel()
	app := orphanTestPkg("app", orphan.ReasonExplicit)
	app.Depends = []orphan.Dependency{{Name: "lib"}}
	lib := orphanTestPkg("lib", orphan.ReasonDependency)
	libOrphan := orphanTestPkg("lib", orphan.ReasonDependency)

	orphanReq, orphanInput := orphanTestBuild(t, orphanFixtureSpec{
		packages: []orphan.Package{app, lib}, syncNames: []string{"app", "lib"}, dryRun: true,
	})
	orphanPlainReq, orphanPlainInput := orphanTestBuild(t, orphanFixtureSpec{
		packages: []orphan.Package{libOrphan}, syncNames: []string{"lib"}, dryRun: true,
	})
	orphanForeignSpec := orphanFixtureSpec{
		packages: []orphan.Package{libOrphan}, syncNames: []string{}, includeForeign: true, dryRun: true,
	}
	orphanForeignReq, orphanForeignInput := orphanTestBuild(t, orphanForeignSpec)

	ordinaryInput := fixtureInput(nil, []InstalledPackage{
		{Name: "lib", Version: "1.0-1", Arch: "x86_64", Reason: "dependency", SourceClass: "LOCAL"},
	})
	ordinaryInput.Config = orphanBaseConfig()
	ordinaryReq := mustRequest(t, OperationRemove, []string{"lib"}, ParseOptions{DryRun: true})

	reqOrphan, _ := RequestDigest(orphanPlainReq)
	reqForeign, _ := RequestDigest(orphanForeignReq)
	reqOrdinary, _ := RequestDigest(ordinaryReq)
	if reqOrphan == reqForeign {
		t.Fatal("include_foreign did not change request digest")
	}
	if reqOrphan == reqOrdinary || reqForeign == reqOrdinary {
		t.Fatal("orphan request digest equals ordinary remove digest")
	}

	ctxOrphan, err := ContextDigest(orphanPlainInput)
	if err != nil {
		t.Fatal(err)
	}
	ctxOrdinary, err := ContextDigest(ordinaryInput)
	if err != nil {
		t.Fatal(err)
	}
	if ctxOrphan == ctxOrdinary {
		t.Fatal("orphan context digest equals ordinary remove context digest")
	}
	planOrphan, err := Resolve(orphanPlainReq, orphanPlainInput)
	if err != nil {
		t.Fatal(err)
	}
	planOrdinary, err := Resolve(ordinaryReq, ordinaryInput)
	if err != nil {
		t.Fatal(err)
	}
	if planOrphan.PlanDigest == planOrdinary.PlanDigest {
		t.Fatal("orphan plan digest equals ordinary remove plan digest")
	}
	// Explicit ordinary remove never selects orphan semantics.
	if len(planOrdinary.Nodes) != 1 || planOrdinary.Nodes[0].SelectionReason != selectionPolicyOrder || planOrdinary.Nodes[0].OrphanCategory != "" {
		t.Fatalf("ordinary node = %+v", planOrdinary.Nodes)
	}
	// Keep and opt-ins change the digest for the same snapshot.
	keepSpec := orphanFixtureSpec{
		packages: []orphan.Package{libOrphan}, syncNames: []string{"lib"}, keep: []string{"lib"}, dryRun: true,
	}
	keepReq, _ := orphanTestBuild(t, keepSpec)
	reqKeep, _ := RequestDigest(keepReq)
	if reqKeep == reqOrphan {
		t.Fatal("keep selection did not change request digest")
	}
	resOrphan := mustOrphanResolution(t, orphanReq, orphanInput)
	resForeign := mustOrphanResolution(t, orphanForeignReq, orphanForeignInput)
	if resOrphan.Plan.PlanDigest == resForeign.Plan.PlanDigest {
		t.Fatal("include-foreign plan digest did not change")
	}
	// Default orphan policy on a foreign package is protected (no-op).
	if len(resOrphan.Plan.Nodes) != 0 {
		t.Fatalf("expected protected lib in default orphan fixture, got %v", nodeNames(resOrphan.Plan))
	}
	if len(resForeign.Plan.Nodes) != 1 || resForeign.Plan.Nodes[0].Name != "lib" {
		t.Fatalf("foreign nodes = %v", nodeNames(resForeign.Plan))
	}
}

func TestParseOrphanSelectionDoesNotMutateInput(t *testing.T) {
	t.Parallel()
	keep := []string{"b", "a", "b"}
	original := append([]string(nil), keep...)
	if _, err := ParseOrphanSelection(false, false, keep); err != nil {
		t.Fatal(err)
	}
	if !equalStringSlices(keep, original) {
		t.Fatalf("keep mutated: %v, want %v", keep, original)
	}
}
