package errs

import (
	"sort"
	"testing"
)

func TestLogsCorruptCanonicalMapping(t *testing.T) {
	t.Parallel()
	if CodeLogsCorrupt != "logs.corrupt" {
		t.Fatalf("CodeLogsCorrupt = %q, want %q", CodeLogsCorrupt, "logs.corrupt")
	}
	if !IsCanonicalCode(CodeLogsCorrupt) {
		t.Fatalf("IsCanonicalCode(%q) = false, want true", CodeLogsCorrupt)
	}
	if fam, ok := canonicalFamilies[CodeLogsCorrupt]; !ok || fam != FamilyRuntime {
		t.Fatalf("canonicalFamilies[%q] = %q, %v; want %q, true", CodeLogsCorrupt, fam, ok, FamilyRuntime)
	}
	if got := FamilyForCode(CodeLogsCorrupt); got != FamilyRuntime {
		t.Fatalf("FamilyForCode(%q) = %q, want %q", CodeLogsCorrupt, got, FamilyRuntime)
	}
	if got := ExitForFamily(FamilyRuntime); got != ExitRuntime {
		t.Fatalf("ExitForFamily(%q) = %d, want %d", FamilyRuntime, got, ExitRuntime)
	}
	if got := ExitForCode(CodeLogsCorrupt); got != 1 {
		t.Fatalf("ExitForCode(%q) = %d, want 1", CodeLogsCorrupt, got)
	}
	if got := ExitForCode("logs.corrupt"); got != 1 {
		t.Fatalf("ExitForCode(literal) = %d, want 1", got)
	}
	err := NewError(CodeLogsCorrupt, "corrupt log record")
	if err.Code != CodeLogsCorrupt || err.Family != FamilyRuntime || err.ExitCode != 1 {
		t.Fatalf("NewError(logs.corrupt) = code %q family %q exit %d", err.Code, err.Family, err.ExitCode)
	}
	if got := ExitCode(err); got != 1 {
		t.Fatalf("ExitCode(logs.corrupt) = %d, want 1", got)
	}
	if err.Details == nil {
		t.Fatalf("NewError(logs.corrupt).Details is nil")
	}
	for _, other := range []string{CodeCacheCorrupt, CodeStateCorrupt, CodeDoctorFindings} {
		if CodeLogsCorrupt == other {
			t.Fatalf("CodeLogsCorrupt aliases %q", other)
		}
	}
}

func TestLogsCorruptIncludedInCanonicalCodesSorted(t *testing.T) {
	t.Parallel()
	codes := CanonicalCodes()
	if len(codes) != len(canonicalFamilies) {
		t.Fatalf("CanonicalCodes() returned %d codes, want %d", len(codes), len(canonicalFamilies))
	}
	if !sort.StringsAreSorted(codes) {
		t.Fatalf("CanonicalCodes() is not sorted: %v", codes)
	}
	found := false
	for _, code := range codes {
		if code == CodeLogsCorrupt {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("CanonicalCodes() does not include %q", CodeLogsCorrupt)
	}
	for _, code := range codes {
		if code == "" {
			t.Fatalf("CanonicalCodes() included empty code")
		}
		if !IsCanonicalCode(code) {
			t.Fatalf("CanonicalCodes() included non-canonical code %q", code)
		}
	}
}

func TestExistingCodeMappingsUnchangedByLogsCorrupt(t *testing.T) {
	t.Parallel()
	cases := []struct {
		code   string
		family string
		exit   int
	}{
		{CodeUsageInvalidArgument, FamilyUsage, ExitUsage},
		{CodeEnvironmentPermission, FamilyConfig, ExitConfig},
		{CodeEnvironmentStateUnavailable, FamilyConfig, ExitConfig},
		{CodePackageNotFound, FamilyNotFound, ExitNotFound},
		{CodeCancelled, FamilyPolicy, ExitPolicy},
		{CodePolicyRootExecutionDenied, FamilyPolicy, ExitPolicy},
		{CodeRuntimeError, FamilyRuntime, ExitRuntime},
		{CodeIOError, FamilyRuntime, ExitRuntime},
		{CodeTransactionPartial, FamilyRuntime, ExitRuntime},
		{CodeStateCorrupt, FamilyRuntime, ExitRuntime},
		{CodeCacheCorrupt, FamilyRuntime, ExitRuntime},
		{CodeCacheLimit, FamilyRuntime, ExitRuntime},
		{CodeDoctorFindings, FamilyRuntime, ExitRuntime},
		{CodeInterrupted, FamilyInterrupted, ExitInterrupted},
	}
	for _, tc := range cases {
		if !IsCanonicalCode(tc.code) {
			t.Errorf("IsCanonicalCode(%q) = false, want true", tc.code)
		}
		if got := FamilyForCode(tc.code); got != tc.family {
			t.Errorf("FamilyForCode(%q) = %q, want %q", tc.code, got, tc.family)
		}
		if got := ExitForCode(tc.code); got != tc.exit {
			t.Errorf("ExitForCode(%q) = %d, want %d", tc.code, got, tc.exit)
		}
		err := NewError(tc.code, "unchanged behavior")
		if err.Code != tc.code || err.Family != tc.family || err.ExitCode != tc.exit {
			t.Errorf("NewError(%q) = code %q family %q exit %d; want %q %q %d",
				tc.code, err.Code, err.Family, err.ExitCode, tc.code, tc.family, tc.exit)
		}
	}
	for _, tc := range []struct {
		code   string
		family string
		exit   int
	}{
		{"usage.future", FamilyUsage, ExitUsage},
		{"policy.future", FamilyPolicy, ExitPolicy},
		{"custom.future", FamilyRuntime, ExitRuntime},
	} {
		if IsCanonicalCode(tc.code) {
			t.Errorf("IsCanonicalCode(%q) = true, want false", tc.code)
		}
		if got := FamilyForCode(tc.code); got != tc.family {
			t.Errorf("FamilyForCode(%q) = %q, want %q", tc.code, got, tc.family)
		}
		if got := ExitForCode(tc.code); got != tc.exit {
			t.Errorf("ExitForCode(%q) = %d, want %d", tc.code, got, tc.exit)
		}
	}
	for _, tc := range []struct {
		code   string
		family string
		exit   int
	}{
		{"interrupted", FamilyInterrupted, ExitInterrupted},
		{"cancelled", FamilyPolicy, ExitPolicy},
	} {
		if !IsCanonicalCode(tc.code) {
			t.Errorf("IsCanonicalCode(%q) = false, want true", tc.code)
		}
		if got := FamilyForCode(tc.code); got != tc.family {
			t.Errorf("FamilyForCode(%q) = %q, want %q", tc.code, got, tc.family)
		}
		if got := ExitForCode(tc.code); got != tc.exit {
			t.Errorf("ExitForCode(%q) = %d, want %d", tc.code, got, tc.exit)
		}
	}
}
