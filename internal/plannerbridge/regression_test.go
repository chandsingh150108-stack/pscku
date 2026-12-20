package plannerbridge

import "testing"

func TestPlanDigestInvariantAcrossDryRunAndRealRequest(t *testing.T) {
	dryReq := mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: true})
	realReq := mustRequest(t, OperationInstall, []string{"app"}, ParseOptions{DryRun: false, NonInteractive: true, ConsentConfirmed: true})
	dryDigest, err := RequestDigest(dryReq)
	if err != nil {
		t.Fatal(err)
	}
	realDigest, err := RequestDigest(realReq)
	if err != nil {
		t.Fatal(err)
	}
	if dryDigest != realDigest {
		t.Fatalf("request digest changed across invocation flags: %s vs %s", dryDigest, realDigest)
	}
	dryPlan := mustResolve(t, dryReq, syncInput())
	realPlan := mustResolve(t, realReq, syncInput())
	if dryPlan.PlanDigest != realPlan.PlanDigest {
		t.Fatalf("plan digest changed across dry-run/real invocation: %s vs %s", dryPlan.PlanDigest, realPlan.PlanDigest)
	}
}

func TestSatisfiesConstraintEmptyConstraintMatches(t *testing.T) {
	if !SatisfiesConstraint("1.0-1", "") {
		t.Fatal("empty constraint did not match a non-empty version")
	}
	if SatisfiesConstraint("", "") {
		t.Fatal("empty constraint matched an empty version")
	}
	if SatisfiesConstraint("1.0-1", ">=2.0") {
		t.Fatal("unsatisfied constraint matched")
	}
}
