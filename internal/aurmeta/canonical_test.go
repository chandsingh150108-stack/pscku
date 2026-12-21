package aurmeta

import (
	"context"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"pscku/internal/aur"
)

func encodedInfoQueryLength(names []string) int {
	values := url.Values{}
	for _, name := range names {
		values.Add("arg[]", name)
	}
	return len(values.Encode())
}

func flattenBatches(batches [][]string) []string {
	var out []string
	for _, batch := range batches {
		out = append(out, batch...)
	}
	return out
}

func TestCanonicalInfoBatchesFixedPrefixAndSortOrder(t *testing.T) {
	if got := len("/rpc/v5/info?"); got != 13 {
		t.Fatalf("fixed info query prefix length = %d, want 13", got)
	}

	batches, err := CanonicalInfoBatches([]string{"zeta", "alpha", "beta", "alpha"})
	if err != nil {
		t.Fatalf("CanonicalInfoBatches returned error: %v", err)
	}
	want := [][]string{{"alpha", "beta", "zeta"}}
	if !reflect.DeepEqual(batches, want) {
		t.Fatalf("batches = %v, want %v", batches, want)
	}

	// Operand order and exact duplicates do not affect canonical batches.
	reordered, err := CanonicalInfoBatches([]string{"beta", "zeta", "zeta", "alpha", "beta"})
	if err != nil {
		t.Fatalf("CanonicalInfoBatches(reordered) returned error: %v", err)
	}
	if !reflect.DeepEqual(reordered, batches) {
		t.Fatalf("reordered/duplicate batches = %v, want %v", reordered, batches)
	}

	// Bytewise ascending order is case-sensitive and does not fold or
	// normalize targets.
	mixedInput := []string{"a", "B", "@x", "_y", "+z", "A"}
	original := append([]string(nil), mixedInput...)
	mixed, err := CanonicalInfoBatches(mixedInput)
	if err != nil {
		t.Fatalf("CanonicalInfoBatches(mixed) returned error: %v", err)
	}
	if !reflect.DeepEqual(mixedInput, original) {
		t.Fatalf("CanonicalInfoBatches mutated input: %v, want %v", mixedInput, original)
	}
	wantMixed := [][]string{{"+z", "@x", "A", "B", "_y", "a"}}
	if !reflect.DeepEqual(mixed, wantMixed) {
		t.Fatalf("case-sensitive bytewise batches = %v, want %v", mixed, wantMixed)
	}

	// Single target and returned slice isolation.
	single, err := CanonicalInfoBatches([]string{"only"})
	if err != nil {
		t.Fatalf("CanonicalInfoBatches(single) returned error: %v", err)
	}
	if !reflect.DeepEqual(single, [][]string{{"only"}}) {
		t.Fatalf("single batches = %v, want [[only]]", single)
	}
	single[0][0] = "mutated"
	again, err := CanonicalInfoBatches([]string{"only"})
	if err != nil {
		t.Fatalf("CanonicalInfoBatches(single again) returned error: %v", err)
	}
	if !reflect.DeepEqual(again, [][]string{{"only"}}) {
		t.Fatalf("caller mutation affected later call: %v", again)
	}
}

func TestCanonicalInfoBatchesValidation(t *testing.T) {
	tooMany := make([]string, MaxInfoTargets+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("pkg-%03d", i)
	}
	cases := []struct {
		name    string
		targets []string
		code    string
	}{
		{name: "nil", targets: nil, code: "usage.missing_argument"},
		{name: "empty", targets: []string{}, code: "usage.missing_argument"},
		{name: "too many", targets: tooMany, code: "usage.invalid_argument"},
		{name: "empty target", targets: []string{""}, code: "usage.invalid_target"},
		{name: "leading dash", targets: []string{"-foo"}, code: "usage.invalid_target"},
		{name: "leading dot", targets: []string{".foo"}, code: "usage.invalid_target"},
		{name: "slash", targets: []string{"bad/name"}, code: "usage.invalid_target"},
		{name: "space", targets: []string{"bad name"}, code: "usage.invalid_target"},
		{name: "unicode", targets: []string{"päck"}, code: "usage.invalid_target"},
		{name: "overlong", targets: []string{strings.Repeat("a", MaxPackageNameBytes+1)}, code: "usage.invalid_target"},
		{name: "mixed valid invalid", targets: []string{"valid", "bad/name"}, code: "usage.invalid_target"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			batches, err := CanonicalInfoBatches(tc.targets)
			if batches != nil {
				t.Fatalf("batches = %v, want nil on error", batches)
			}
			requireCodedError(t, err, tc.code, 2)
		})
	}
}

func TestCanonicalInfoBatchesCountBoundary(t *testing.T) {
	names := make([]string, 256)
	for i := range names {
		names[i] = fmt.Sprintf("pkg-%03d", i)
	}

	t.Run("exactly 100", func(t *testing.T) {
		batches, err := CanonicalInfoBatches(names[:100])
		if err != nil {
			t.Fatalf("CanonicalInfoBatches(100) returned error: %v", err)
		}
		if len(batches) != 1 || len(batches[0]) != 100 {
			t.Fatalf("batches = %v sizes, want one batch of 100", batchSizes(batches))
		}
		if !reflect.DeepEqual(batches[0], names[:100]) {
			t.Fatal("batch names differ from sorted input")
		}
	})

	t.Run("101 splits 100 plus 1", func(t *testing.T) {
		batches, err := CanonicalInfoBatches(names[:101])
		if err != nil {
			t.Fatalf("CanonicalInfoBatches(101) returned error: %v", err)
		}
		wantSizes := []int{100, 1}
		if !reflect.DeepEqual(batchSizes(batches), wantSizes) {
			t.Fatalf("batch sizes = %v, want %v", batchSizes(batches), wantSizes)
		}
		if !reflect.DeepEqual(flattenBatches(batches), names[:101]) {
			t.Fatal("101 batched names differ from sorted order")
		}
	})

	t.Run("256 splits 100 100 56", func(t *testing.T) {
		reversed := make([]string, len(names))
		for i := range names {
			reversed[i] = names[len(names)-1-i]
		}
		batches, err := CanonicalInfoBatches(reversed)
		if err != nil {
			t.Fatalf("CanonicalInfoBatches(256 reordered) returned error: %v", err)
		}
		wantSizes := []int{100, 100, 56}
		if !reflect.DeepEqual(batchSizes(batches), wantSizes) {
			t.Fatalf("batch sizes = %v, want %v", batchSizes(batches), wantSizes)
		}
		flattened := flattenBatches(batches)
		if !reflect.DeepEqual(flattened, names) {
			t.Fatal("reordered/duplicate 256 targets did not canonicalize to sorted unique order")
		}
		for _, batch := range batches {
			if len(batch) == 0 || len(batch) > MaxInfoBatch {
				t.Errorf("batch size = %d, want 1..%d", len(batch), MaxInfoBatch)
			}
			if got := len("/rpc/v5/info?") + encodedInfoQueryLength(batch); got > MaxInfoEncodedQueryBytes {
				t.Errorf("encoded batch query length = %d, want <= %d", got, MaxInfoEncodedQueryBytes)
			}
		}
	})
}

func TestCanonicalInfoBatchesEncodedQueryBoundary(t *testing.T) {
	const total = 40
	names := make([]string, total)
	for i := range names {
		prefix := fmt.Sprintf("p%03d-", i)
		names[i] = prefix + strings.Repeat("@", MaxPackageNameBytes-len(prefix))
		if len(names[i]) != MaxPackageNameBytes {
			t.Fatalf("fixture name length = %d, want %d", len(names[i]), MaxPackageNameBytes)
		}
	}

	batches, err := CanonicalInfoBatches(names)
	if err != nil {
		t.Fatalf("CanonicalInfoBatches(long names) returned error: %v", err)
	}
	if len(batches) < 2 {
		t.Fatalf("batches = %d, want multiple batches for encoded long names", len(batches))
	}
	// Each 255-byte '@'-heavy name encodes to a long arg[] value; the fixed
	// 13-byte prefix keeps batches well below 100 names.
	var maxBatch int
	for _, batch := range batches {
		if len(batch) > maxBatch {
			maxBatch = len(batch)
		}
		if len(batch) > MaxInfoBatch {
			t.Fatalf("batch size %d exceeds %d", len(batch), MaxInfoBatch)
		}
		got := len("/rpc/v5/info?") + encodedInfoQueryLength(batch)
		if got > MaxInfoEncodedQueryBytes {
			t.Fatalf("encoded batch query length %d exceeds %d", got, MaxInfoEncodedQueryBytes)
		}
	}
	if maxBatch != 5 {
		t.Fatalf("max batch size = %d, want 5 for these encoded 255-byte names", maxBatch)
	}
	if !reflect.DeepEqual(flattenBatches(batches), names) {
		t.Fatal("flattened long-name batches differ from sorted input")
	}

	// Exactly max-length names remain valid and always make progress.
	single, err := CanonicalInfoBatches([]string{strings.Repeat("@", MaxPackageNameBytes)})
	if err != nil {
		t.Fatalf("CanonicalInfoBatches(single max-length name) returned error: %v", err)
	}
	if len(single) != 1 || len(single[0]) != 1 {
		t.Fatalf("single max-length name batches = %v, want [[name]]", single)
	}
	if got := len("/rpc/v5/info?") + encodedInfoQueryLength(single[0]); got > MaxInfoEncodedQueryBytes {
		t.Fatalf("single name encoded length = %d exceeds %d", got, MaxInfoEncodedQueryBytes)
	}

	// Overlong names fail validation before batching.
	_, err = CanonicalInfoBatches([]string{strings.Repeat("a", MaxPackageNameBytes+1)})
	requireCodedError(t, err, "usage.invalid_target", 2)
}

func TestCanonicalInfoBatchesKeepsServiceOrderingUnchanged(t *testing.T) {
	names := []string{"zeta", "alpha", "beta", "alpha"}
	f := &fakeClient{
		infoFn: func(ctx context.Context, requested ...string) ([]aur.Package, error) {
			pkgs := make([]aur.Package, 0, len(requested))
			for _, name := range requested {
				pkgs = append(pkgs, aur.Package{Name: name, PackageBase: name, Version: "1-1"})
			}
			return pkgs, nil
		},
	}
	result, err := newFakeService(f).Info(context.Background(), names)
	if err != nil {
		t.Fatalf("Service.Info returned error: %v", err)
	}
	if len(result.Items) != 3 {
		t.Fatalf("items = %d, want 3", len(result.Items))
	}
	// Existing Service behavior preserves deduplicated input order and does not
	// sort or canonicalize batches (only CanonicalInfoBatches does).
	if len(f.infoBatches) != 1 || !reflect.DeepEqual(f.infoBatches[0], []string{"zeta", "alpha", "beta"}) {
		t.Fatalf("Service info batches = %v, want [[zeta alpha beta]]", f.infoBatches)
	}
	canonical, err := CanonicalInfoBatches(names)
	if err != nil {
		t.Fatalf("CanonicalInfoBatches returned error: %v", err)
	}
	if !reflect.DeepEqual(canonical, [][]string{{"alpha", "beta", "zeta"}}) {
		t.Fatalf("canonical batches = %v, want sorted unique order", canonical)
	}

	// Service batching at 205 names remains 100/100/5 in input order.
	base := makeNames(205)
	f2 := &fakeClient{
		infoFn: func(ctx context.Context, requested ...string) ([]aur.Package, error) {
			pkgs := make([]aur.Package, 0, len(requested))
			for _, name := range requested {
				pkgs = append(pkgs, aur.Package{Name: name, PackageBase: name, Version: "1-1"})
			}
			return pkgs, nil
		},
	}
	if _, err := newFakeService(f2).Info(context.Background(), base); err != nil {
		t.Fatalf("Service.Info(205) returned error: %v", err)
	}
	if got := batchSizes(f2.infoBatches); !reflect.DeepEqual(got, []int{100, 100, 5}) {
		t.Fatalf("Service batch sizes = %v, want [100 100 5]", got)
	}
	if !reflect.DeepEqual(flattenBatches(f2.infoBatches), base) {
		t.Fatal("Service flattened batches differ from input order")
	}
}

func batchSizes(batches [][]string) []int {
	sizes := make([]int, len(batches))
	for i, batch := range batches {
		sizes[i] = len(batch)
	}
	return sizes
}
