package aurmeta

import "sort"

// CanonicalInfoBatches returns the canonical cache-key batch partition for AUR
// info targets.
//
// Targets are validated with ValidateInfoTargets before any key derivation or
// I/O (invalid targets return the existing usage error). Exact target strings
// are deduplicated and sorted ascending bytewise, then partitioned
// deterministically into ordered batches preserving sorted order. Each batch
// contains at most MaxInfoBatch (100) names and at most
// MaxInfoEncodedQueryBytes (4000) bytes of encoded multiinfo query including
// the fixed 13-byte "/rpc/v5/info?" prefix and repeated arg[] URL encoding. A
// single valid name always makes progress in its own batch.
//
// The result is independent of operand order and duplicates. Existing
// Service batching/order behavior is unchanged; this helper is additive for
// cache batch keys.
func CanonicalInfoBatches(targets []string) ([][]string, error) {
	if err := ValidateInfoTargets(targets); err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(targets))
	unique := make([]string, 0, len(targets))
	for _, target := range targets {
		if _, ok := seen[target]; ok {
			continue
		}
		seen[target] = struct{}{}
		unique = append(unique, target)
	}
	sort.Strings(unique)
	batches := splitInfoBatches(unique)
	// Return independent slices so callers cannot alias the internal batch
	// storage or mutate shared state between key derivation and wire requests.
	out := make([][]string, len(batches))
	for i, batch := range batches {
		out[i] = append([]string(nil), batch...)
	}
	return out, nil
}
