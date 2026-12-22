package plannerbridge

import (
	"fmt"
	"strings"
	"testing"

	"pscku/internal/orphan"
)

func TestPerfAuditParseOrphanSelectionRejectsCfAndInvalidUTF8(t *testing.T) {
	t.Parallel()
	rawValues := []string{
		"pkg\u202esuffix",
		"pkg\u200bsuffix",
		"pkg\u061csuffix",
		"\ufeffpkg",
		"pkg\xffsuffix",
		"\xfe",
	}
	for _, raw := range rawValues {
		_, err := ParseOrphanSelection(false, false, []string{"ok", raw})
		typed := expectTypedError(t, err)
		if typed.Code() != "usage.invalid_argument" || typed.CLICode() != "usage.invalid_argument" || typed.ExitCode() != 2 {
			t.Fatalf("raw %q error = (%s,%s,%d)", raw, typed.Code(), typed.CLICode(), typed.ExitCode())
		}
		if typed.Diagnostic.Details["option"] != "--keep" || typed.Diagnostic.Details["value_index"] != 2 || len(typed.Diagnostic.Details) != 2 {
			t.Fatalf("raw %q details = %#v", raw, typed.Diagnostic.Details)
		}
	}
}

func TestPerfAuditParseOrphanSelectionValidationBeforeCaps(t *testing.T) {
	t.Parallel()

	t.Run("occurrence_cap_order", func(t *testing.T) {
		keep := make([]string, orphan.MaxKeepOccurrences+1)
		for i := range keep {
			keep[i] = "a"
		}
		keep[len(keep)-1] = "bad/name"
		_, err := ParseOrphanSelection(false, false, keep)
		typed := expectTypedError(t, err)
		if typed.Code() != "usage.invalid_target" || typed.ExitCode() != 2 {
			t.Fatalf("malformed after occurrence cap error = (%s,%d)", typed.Code(), typed.ExitCode())
		}
		if typed.Diagnostic.Details["option"] != "--keep" || typed.Diagnostic.Details["value_index"] != orphan.MaxKeepOccurrences+1 || len(typed.Diagnostic.Details) != 2 {
			t.Fatalf("malformed after occurrence cap details = %#v", typed.Diagnostic.Details)
		}

		keep[len(keep)-1] = "ok\u202e"
		_, err = ParseOrphanSelection(false, false, keep)
		typed = expectTypedError(t, err)
		if typed.Code() != "usage.invalid_argument" || typed.ExitCode() != 2 {
			t.Fatalf("Cf after occurrence cap error = (%s,%d)", typed.Code(), typed.ExitCode())
		}
		if typed.Diagnostic.Details["value_index"] != orphan.MaxKeepOccurrences+1 {
			t.Fatalf("Cf after occurrence cap details = %#v", typed.Diagnostic.Details)
		}
	})

	t.Run("raw_byte_cap_order", func(t *testing.T) {
		keep := make([]string, orphan.MaxKeepOccurrences)
		for i := 0; i < len(keep)-1; i++ {
			keep[i] = strings.Repeat("a", 65)
		}
		keep[len(keep)-1] = "bad/name"
		_, err := ParseOrphanSelection(false, false, keep)
		typed := expectTypedError(t, err)
		if typed.Code() != "usage.invalid_target" || typed.ExitCode() != 2 {
			t.Fatalf("malformed after byte cap error = (%s,%d)", typed.Code(), typed.ExitCode())
		}
		if typed.Diagnostic.Details["option"] != "--keep" || typed.Diagnostic.Details["value_index"] != orphan.MaxKeepOccurrences || len(typed.Diagnostic.Details) != 2 {
			t.Fatalf("malformed after byte cap details = %#v", typed.Diagnostic.Details)
		}

		keep[len(keep)-1] = "bad\u200b"
		_, err = ParseOrphanSelection(false, false, keep)
		typed = expectTypedError(t, err)
		if typed.Code() != "usage.invalid_argument" || typed.ExitCode() != 2 {
			t.Fatalf("Cf after byte cap error = (%s,%d)", typed.Code(), typed.ExitCode())
		}
		if typed.Diagnostic.Details["value_index"] != orphan.MaxKeepOccurrences {
			t.Fatalf("Cf after byte cap details = %#v", typed.Diagnostic.Details)
		}
	})

	t.Run("distinct_cap_order", func(t *testing.T) {
		keep := make([]string, orphan.MaxKeepEntries+1)
		for i := 0; i < len(keep)-1; i++ {
			keep[i] = fmt.Sprintf("p%03d", i)
		}
		keep[len(keep)-1] = "bad/name"
		_, err := ParseOrphanSelection(false, false, keep)
		typed := expectTypedError(t, err)
		if typed.Code() != "usage.invalid_target" || typed.ExitCode() != 2 {
			t.Fatalf("malformed after distinct cap error = (%s,%d)", typed.Code(), typed.ExitCode())
		}
		if typed.Diagnostic.Details["value_index"] != orphan.MaxKeepEntries+1 {
			t.Fatalf("malformed after distinct cap details = %#v", typed.Diagnostic.Details)
		}
	})

	t.Run("cap_details_unchanged", func(t *testing.T) {
		occ := make([]string, orphan.MaxKeepOccurrences+1)
		for i := range occ {
			occ[i] = "a"
		}
		_, err := ParseOrphanSelection(false, false, occ)
		typed := expectTypedError(t, err)
		if typed.Code() != "usage.invalid_argument" || typed.ExitCode() != 2 {
			t.Fatalf("occurrence cap error = (%s,%d)", typed.Code(), typed.ExitCode())
		}
		if len(typed.Diagnostic.Details) != 2 || typed.Diagnostic.Details["option"] != "--keep" || typed.Diagnostic.Details["reason"] != "too_many_values" {
			t.Fatalf("occurrence cap details = %#v", typed.Diagnostic.Details)
		}
	})
}

func TestPerfAuditDiagnosticConfigSyntaxFieldBounded(t *testing.T) {
	t.Parallel()
	diag := diagnosticFromOrphanError(&orphan.Error{
		Code:   "config.syntax",
		Reason: "invalid_holdpkg_pattern",
		Field:  "HoldPkg",
	})
	if diag.Details["operation"] != "remove" || diag.Details["reason"] != "invalid_holdpkg_pattern" || diag.Details["field"] != "HoldPkg" || len(diag.Details) != 3 {
		t.Fatalf("config.syntax details = %#v", diag.Details)
	}

	unsafeFields := []string{
		"Hold Pkg",
		"Hold\nPkg",
		"field/secret",
		"field\x00secret",
		"\u202esecret",
		strings.Repeat("a", 256),
	}
	for _, field := range unsafeFields {
		diag := diagnosticFromOrphanError(&orphan.Error{
			Code:   "config.syntax",
			Reason: "invalid_holdpkg_pattern",
			Field:  field,
		})
		if _, ok := diag.Details["field"]; ok {
			t.Fatalf("unsafe field %q leaked into details: %#v", field, diag.Details)
		}
		if len(diag.Details) != 2 || diag.Details["operation"] != "remove" || diag.Details["reason"] != "invalid_holdpkg_pattern" {
			t.Fatalf("unsafe field %q details = %#v", field, diag.Details)
		}
		if strings.Contains(diag.Message, "secret") || strings.Contains(diag.Subject, "secret") {
			t.Fatalf("unsafe field %q leaked into diagnostic message/subject", field)
		}
		for _, value := range diag.Details {
			if s, ok := value.(string); ok && strings.Contains(s, "secret") {
				t.Fatalf("unsafe field %q leaked into details value %q", field, s)
			}
		}
	}
}

func TestPerfAuditPlannerBridgeHoldPkgOrderConsistent(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		patterns []string
		reason   string
	}{
		{"invalid_forward", []string{"[", "[^a]"}, "invalid_holdpkg_pattern"},
		{"invalid_reverse", []string{"[^a]", "["}, "invalid_holdpkg_pattern"},
		{"unsupported_forward", []string{"\\", "[^a]"}, "unsupported_holdpkg_pattern"},
		{"unsupported_reverse", []string{"[^a]", "\\"}, "unsupported_holdpkg_pattern"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req, input := orphanTestBuild(t, orphanFixtureSpec{
				packages:  []orphan.Package{orphanTestPkg("app", orphan.ReasonExplicit), orphanTestPkg("lib", orphan.ReasonDependency)},
				syncNames: []string{"app", "lib"},
				dryRun:    true,
			})
			original := append([]string(nil), tc.patterns...)
			input.Orphan.Snapshot.HoldPkg = append([]string(nil), tc.patterns...)
			_, typed := mustOrphanBlocked(t, req, input)
			if typed.Code() != "config.syntax" || typed.CLICode() != "config.syntax" || typed.ExitCode() != 3 {
				t.Fatalf("hold order error = (%s,%s,%d)", typed.Code(), typed.CLICode(), typed.ExitCode())
			}
			if typed.Diagnostic.Details["operation"] != "remove" || typed.Diagnostic.Details["reason"] != tc.reason || typed.Diagnostic.Details["field"] != "HoldPkg" || len(typed.Diagnostic.Details) != 3 {
				t.Fatalf("hold order details = %#v", typed.Diagnostic.Details)
			}
			if !equalStringSlices(input.Orphan.Snapshot.HoldPkg, original) {
				t.Fatalf("HoldPkg mutated: %v want %v", input.Orphan.Snapshot.HoldPkg, original)
			}
		})
	}
}
