package plannerbridge

import (
	"fmt"
	"strings"
	"testing"

	"pscku/internal/orphan"
)

func longOrphanName(seed string, length int) string {
	if len(seed) >= length {
		return seed[:length]
	}
	return seed + strings.Repeat("a", length-len(seed))
}

func TestOrphanRequestKeepCaps(t *testing.T) {
	t.Parallel()

	// 256 distinct names of 255 bytes each (plus a 1-byte name) stay within
	// MaxKeepEntries and MaxKeepRawBytes.
	keep := make([]string, 0, 256)
	for i := 0; i < 255; i++ {
		keep = append(keep, longOrphanName(fmt.Sprintf("p%03d", i), 255))
	}
	keep = append(keep, "a")
	spec, err := ParseOrphanSelection(false, false, keep)
	if err != nil {
		t.Fatalf("boundary 256 distinct names rejected: %v", err)
	}
	if len(spec.Orphans.Keep) != 256 {
		t.Fatalf("canonical keep count = %d, want 256", len(spec.Orphans.Keep))
	}
	for i := 1; i < len(spec.Orphans.Keep); i++ {
		if spec.Orphans.Keep[i-1] >= spec.Orphans.Keep[i] {
			t.Fatalf("keep not sorted unique at %d: %q >= %q", i, spec.Orphans.Keep[i-1], spec.Orphans.Keep[i])
		}
	}
	// Re-parsing the canonical result is idempotent.
	again, err := ParseOrphanSelection(false, false, spec.Orphans.Keep)
	if err != nil {
		t.Fatalf("idempotent ParseOrphanSelection: %v", err)
	}
	if !equalStringSlices(again.Orphans.Keep, spec.Orphans.Keep) {
		t.Fatal("ParseOrphanSelection is not idempotent")
	}

	// 257 distinct names exceed MaxKeepEntries.
	tooManyDistinct := append(append([]string(nil), keep...), "b")
	_, err = ParseOrphanSelection(false, false, tooManyDistinct)
	typed := expectTypedError(t, err)
	if typed.Code() != "usage.invalid_argument" || typed.CLICode() != "usage.invalid_argument" || typed.ExitCode() != 2 {
		t.Fatalf("257 distinct error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
	}
	if typed.Diagnostic.Details["option"] != "--keep" || typed.Diagnostic.Details["reason"] != "too_many_values" {
		t.Fatalf("257 distinct details = %+v", typed.Diagnostic.Details)
	}

	// Raw byte cap: exactly 65536 bytes across occurrences (before dedup) is
	// accepted; 65537 bytes is rejected with value_bytes_exceeded.
	exact := append([]string(nil), keep...)
	rawBytes := 0
	for _, name := range exact {
		rawBytes += len(name)
	}
	for rawBytes < orphan.MaxKeepRawBytes {
		exact = append(exact, "a")
		rawBytes++
	}
	if rawBytes != orphan.MaxKeepRawBytes {
		t.Fatalf("fixture raw bytes = %d", rawBytes)
	}
	if _, err := ParseOrphanSelection(false, false, exact); err != nil {
		t.Fatalf("exact MaxKeepRawBytes rejected: %v", err)
	}
	over := append(append([]string(nil), exact...), "a")
	_, err = ParseOrphanSelection(false, false, over)
	typed = expectTypedError(t, err)
	if typed.Code() != "usage.invalid_argument" || typed.ExitCode() != 2 {
		t.Fatalf("over raw bytes error = (%s,%d)", typed.Code(), typed.ExitCode())
	}
	if typed.Diagnostic.Details["option"] != "--keep" || typed.Diagnostic.Details["reason"] != "value_bytes_exceeded" {
		t.Fatalf("over raw bytes details = %+v", typed.Diagnostic.Details)
	}

	// Raw occurrence cap: 1025 occurrences fail before dedup.
	occurrences := make([]string, orphan.MaxKeepOccurrences+1)
	for i := range occurrences {
		occurrences[i] = "a"
	}
	_, err = ParseOrphanSelection(false, false, occurrences)
	typed = expectTypedError(t, err)
	if typed.Code() != "usage.invalid_argument" || typed.ExitCode() != 2 {
		t.Fatalf("occurrence cap error = (%s,%d)", typed.Code(), typed.ExitCode())
	}
	if typed.Diagnostic.Details["option"] != "--keep" || typed.Diagnostic.Details["reason"] != "too_many_values" {
		t.Fatalf("occurrence cap details = %+v", typed.Diagnostic.Details)
	}

	// ParseRequest propagates keep cap failures unchanged.
	if _, err := ParseRequest(OperationRemove, nil, ParseOptions{
		Selection: &SelectionSpec{Mode: SelectionModeOrphans, Orphans: OrphanOptions{Keep: over}},
	}); err == nil {
		t.Fatal("ParseRequest accepted over-cap keep")
	} else {
		typed := expectTypedError(t, err)
		if typed.Code() != "usage.invalid_argument" || typed.Diagnostic.Details["reason"] != "value_bytes_exceeded" {
			t.Fatalf("ParseRequest over-cap error = %s %+v", typed.Code(), typed.Diagnostic.Details)
		}
	}
}

func TestOrphanSelectionTargetCaps(t *testing.T) {
	t.Parallel()

	makePackages := func(count int) ([]orphan.Package, []string) {
		packages := make([]orphan.Package, 0, count)
		names := make([]string, 0, count)
		for i := 0; i < count; i++ {
			name := fmt.Sprintf("p%03d", i)
			packages = append(packages, orphanTestPkg(name, orphan.ReasonDependency))
			names = append(names, name)
		}
		return packages, names
	}

	packages, names := makePackages(orphan.MaxSelectionTargets)
	req, input := orphanTestBuild(t, orphanFixtureSpec{
		packages: packages, syncNames: names, dryRun: true,
	})
	res := mustOrphanResolution(t, req, input)
	if len(res.Plan.Nodes) != orphan.MaxSelectionTargets || len(res.Plan.Actions) != orphan.MaxSelectionTargets {
		t.Fatalf("256-target plan length = (%d,%d)", len(res.Plan.Nodes), len(res.Plan.Actions))
	}
	for i := 1; i < len(res.Plan.Nodes); i++ {
		if res.Plan.Nodes[i-1].Name >= res.Plan.Nodes[i].Name {
			t.Fatalf("nodes not sorted at %d", i)
		}
	}

	packages, names = makePackages(orphan.MaxSelectionTargets + 1)
	req, input = orphanTestBuild(t, orphanFixtureSpec{
		packages: packages, syncNames: names, dryRun: true,
	})
	_, typed := mustOrphanBlocked(t, req, input)
	if typed.Code() != "policy.refused" || typed.CLICode() != "policy.refused" || typed.ExitCode() != 5 {
		t.Fatalf("target cap error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
	}
	if typed.Diagnostic.Details["operation"] != "remove" || typed.Diagnostic.Details["reason"] != "target_limit_exceeded" {
		t.Fatalf("target cap details = %+v", typed.Diagnostic.Details)
	}
}

func TestOrphanSelectionPolicyNormalization(t *testing.T) {
	t.Parallel()
	spec, err := ParseOrphanSelection(false, false, []string{"b", "a", "b"})
	if err != nil {
		t.Fatal(err)
	}
	if !equalStringSlices(spec.Orphans.Keep, []string{"a", "b"}) {
		t.Fatalf("canonical keep = %v", spec.Orphans.Keep)
	}
	if spec.Mode != SelectionModeOrphans {
		t.Fatalf("mode = %q", spec.Mode)
	}
}
