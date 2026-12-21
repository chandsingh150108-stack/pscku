package plannerbridge

import (
	"errors"
	"sort"
	"strings"
	"testing"

	"pscku/internal/orphan"
	"pscku/internal/pacparse"
)

func FuzzParseOrphanSelection(f *testing.F) {
	f.Add("lib")
	f.Add("b\nalpha\nb")
	f.Add("lib\n-option")
	f.Add("bad/name")
	f.Add("a\x00b")
	f.Add(strings.Repeat("x", 300))
	f.Add("ok\n\nsecond")

	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		keep := strings.Split(raw, "\n")
		includeForeign := len(raw)%2 == 0
		includeOptional := len(raw)%3 == 0
		spec, err := ParseOrphanSelection(includeForeign, includeOptional, keep)
		if err != nil {
			var typed *TypedError
			if !errors.As(err, &typed) {
				t.Fatalf("non-typed error: %T %v", err, err)
			}
			if typed.Code() != "usage.invalid_argument" && typed.Code() != "usage.invalid_target" {
				t.Fatalf("unexpected error code %q", typed.Code())
			}
			if typed.CLICode() != typed.Code() || typed.ExitCode() != 2 {
				t.Fatalf("unexpected error hint: %+v", typed.Hint)
			}
			return
		}
		if spec.Mode != SelectionModeOrphans {
			t.Fatalf("mode = %q", spec.Mode)
		}
		if spec.Orphans.IncludeForeign != includeForeign || spec.Orphans.IncludeOptional != includeOptional {
			t.Fatalf("opt-ins not preserved: %+v", spec.Orphans)
		}
		if spec.Orphans.Keep == nil {
			t.Fatal("keep is nil")
		}
		if len(spec.Orphans.Keep) > orphan.MaxKeepEntries {
			t.Fatalf("keep count %d exceeds cap", len(spec.Orphans.Keep))
		}
		total := 0
		for i, name := range spec.Orphans.Keep {
			total += len(name)
			if i > 0 && spec.Orphans.Keep[i-1] >= name {
				t.Fatalf("keep not sorted unique: %q >= %q", spec.Orphans.Keep[i-1], name)
			}
			if err := pacparse.ValidatePackageName(name); err != nil {
				t.Fatalf("accepted invalid name %q: %v", name, err)
			}
		}
		if total > orphan.MaxKeepRawBytes {
			t.Fatalf("canonical keep bytes %d exceed cap", total)
		}
		if !sort.StringsAreSorted(spec.Orphans.Keep) {
			t.Fatal("keep not sorted")
		}
		again, err := ParseOrphanSelection(includeForeign, includeOptional, spec.Orphans.Keep)
		if err != nil {
			t.Fatalf("canonical result rejected: %v", err)
		}
		if !equalStringSlices(again.Orphans.Keep, spec.Orphans.Keep) {
			t.Fatalf("canonicalization not idempotent: %v vs %v", again.Orphans.Keep, spec.Orphans.Keep)
		}
	})
}
