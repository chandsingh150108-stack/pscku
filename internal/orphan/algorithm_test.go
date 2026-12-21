package orphan

import (
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func assertSelectionMatchesFixture(t *testing.T, tc fixtureCase, sel Selection) {
	t.Helper()
	if sel.Keep == nil {
		t.Fatal("Selection.Keep is nil")
	}
	wantKeep := append([]string(nil), tc.Spec.Keep...)
	sort.Strings(wantKeep)
	if wantKeep == nil {
		wantKeep = []string{}
	}
	dedup := make([]string, 0, len(wantKeep))
	for _, k := range wantKeep {
		if len(dedup) == 0 || dedup[len(dedup)-1] != k {
			dedup = append(dedup, k)
		}
	}
	if !reflect.DeepEqual(sel.Keep, dedup) {
		t.Fatalf("Keep = %#v, want %#v", sel.Keep, dedup)
	}
	if sel.Candidates == nil || sel.Protected == nil || sel.Provenance == nil || sel.HoldExclusions == nil || sel.Warnings == nil {
		t.Fatalf("Selection has nil slice field: %#v", sel)
	}
	if sel.NoOp != (len(tc.Expected.Candidates) == 0) {
		t.Fatalf("NoOp = %v, want %v", sel.NoOp, len(tc.Expected.Candidates) == 0)
	}
	if sel.IncludeForeign != tc.IncludeForeign || sel.IncludeOptional != tc.IncludeOptional {
		t.Fatalf("include flags = (%v,%v), want (%v,%v)", sel.IncludeForeign, sel.IncludeOptional, tc.IncludeForeign, tc.IncludeOptional)
	}
	if !reflect.DeepEqual(sel.Candidates, tc.Expected.Candidates) {
		t.Fatalf("Candidates = %#v, want %#v", sel.Candidates, tc.Expected.Candidates)
	}
	for _, c := range sel.Candidates {
		if c.OptionalOf == nil || c.RequiredBy == nil {
			t.Fatalf("candidate %q has nil arrays", c.Name)
		}
		if c.Reason != "dependency" {
			t.Fatalf("candidate %q reason = %q", c.Name, c.Reason)
		}
	}
	if !reflect.DeepEqual(sel.Protected, tc.Expected.Protected) {
		t.Fatalf("Protected = %#v, want %#v", sel.Protected, tc.Expected.Protected)
	}
	for _, p := range sel.Protected {
		if p.Reasons == nil || p.RequiredBy == nil || p.OptionalOf == nil {
			t.Fatalf("protected %q has nil arrays", p.Name)
		}
	}
	if !reflect.DeepEqual(sel.HoldExclusions, tc.Expected.HoldExclusions) {
		t.Fatalf("HoldExclusions = %#v, want %#v", sel.HoldExclusions, tc.Expected.HoldExclusions)
	}
	if tc.Expected.Provenance != nil && !reflect.DeepEqual(sel.Provenance, tc.Expected.Provenance) {
		t.Fatalf("Provenance = %#v, want %#v", sel.Provenance, tc.Expected.Provenance)
	}
	gotCodes := make([]string, 0, len(sel.Warnings))
	for _, w := range sel.Warnings {
		if !strings.HasPrefix(w.Code, "planner.orphan.") {
			t.Fatalf("internal warning code %q is not planner.orphan.*", w.Code)
		}
		gotCodes = append(gotCodes, w.Code)
	}
	if len(tc.Expected.WarningCodes) > 0 {
		if !reflect.DeepEqual(gotCodes, tc.Expected.WarningCodes) {
			t.Fatalf("warning codes = %#v, want %#v", gotCodes, tc.Expected.WarningCodes)
		}
	} else if len(gotCodes) != 0 {
		t.Fatalf("unexpected warnings: %#v", gotCodes)
	}
	if !strings.HasPrefix(sel.SnapshotDigest, "sha256:") || len(sel.SnapshotDigest) != 71 {
		t.Fatalf("SnapshotDigest = %q", sel.SnapshotDigest)
	}
	if !strings.HasPrefix(sel.PolicyFingerprint, "sha256:") || len(sel.PolicyFingerprint) != 71 {
		t.Fatalf("PolicyFingerprint = %q", sel.PolicyFingerprint)
	}
	if sel.SnapshotDigest == sel.PolicyFingerprint {
		t.Fatal("SnapshotDigest equals PolicyFingerprint")
	}
	out := sel.Output()
	if out.Candidates == nil || out.Protected == nil || out.Keep == nil {
		t.Fatalf("Output has nil arrays: %#v", out)
	}
}

func runFixtureCase(t *testing.T, tc fixtureCase) {
	t.Helper()
	snap := buildFixtureSnapshot(t, tc.Spec)
	if tc.Mutate != nil {
		tc.Mutate(&snap)
	}
	policy := Policy{
		IncludeForeign:  tc.IncludeForeign,
		IncludeOptional: tc.IncludeOptional,
		Keep:            append([]string(nil), tc.Spec.Keep...),
	}
	sel, err := Select(snap, policy)
	if tc.WantErrCode != "" || tc.WantErrReason != "" {
		oe := part1RequireOrphanError(t, err, tc.WantErrCode, tc.WantErrReason)
		if tc.WantErrSubject != "" && oe.Subject != tc.WantErrSubject {
			t.Fatalf("error subject = %q, want %q", oe.Subject, tc.WantErrSubject)
		}
		if !reflect.DeepEqual(sel, Selection{}) {
			t.Fatalf("blocked Select returned non-zero Selection: %#v", sel)
		}
		return
	}
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertSelectionMatchesFixture(t, tc, sel)
}

func TestOrphanFixturesR01ToR21(t *testing.T) {
	cases := orphanFixtureCases()
	ids := make([]string, 0, len(cases))
	for id := range cases {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		id := id
		t.Run(id, func(t *testing.T) {
			for _, tc := range cases[id] {
				tc := tc
				t.Run(tc.Name, func(t *testing.T) {
					runFixtureCase(t, tc)
				})
			}
		})
	}
}

func TestR07WithoutExplicitApp(t *testing.T) {
	spec := fixtureSpec{
		ID: "R-07",
		Packages: []fixturePkg{
			{Name: "O", Reason: ReasonDependency, Depends: []string{"lib"}},
			{Name: "lib", Reason: ReasonDependency},
		},
	}
	tc := fixtureCase{
		Name: "without_app", Spec: spec,
		Expected: fixtureExpectation{
			Candidates: []Candidate{
				fxCand("O", CategorySeed, false, false, nil, nil),
				fxCand("lib", CategoryCascade, false, false, nil, []string{"O"}),
			},
			Protected:      []Protected{},
			HoldExclusions: []string{},
		},
	}
	runFixtureCase(t, tc)
}

func TestR10HoldReasonAndExclusion(t *testing.T) {
	cases := orphanFixtureCases()["R-10"]
	if len(cases) != 1 {
		t.Fatalf("R-10 case count = %d", len(cases))
	}
	sel := mustSelectFixture(t, cases[0])
	if len(sel.Provenance) != 1 || sel.Provenance[0].Package != "foobar" {
		t.Fatalf("R-10 provenance = %#v", sel.Provenance)
	}
}

func mustSelectFixture(t *testing.T, tc fixtureCase) Selection {
	t.Helper()
	snap := buildFixtureSnapshot(t, tc.Spec)
	policy := Policy{IncludeForeign: tc.IncludeForeign, IncludeOptional: tc.IncludeOptional, Keep: append([]string(nil), tc.Spec.Keep...)}
	sel, err := Select(snap, policy)
	if err != nil {
		t.Fatalf("Select failed: %v", err)
	}
	return sel
}

func TestSelectErrorIsTyped(t *testing.T) {
	spec := fixtureSpec{ID: "err", Packages: []fixturePkg{{Name: "zz-subject-zz", Reason: ReasonUnknown}}}
	err := func() error {
		_, e := Select(buildFixtureSnapshot(t, spec), Policy{})
		return e
	}()
	var oe *Error
	if !errors.As(err, &oe) {
		t.Fatalf("error is %T, want *Error", err)
	}
	if oe.Error() == "" || strings.Contains(oe.Error(), "zz-subject-zz") {
		t.Fatalf("unexpected error text %q", oe.Error())
	}
}
