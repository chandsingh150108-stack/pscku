package aurcache

import (
	"sort"

	"pscku/internal/aur"
)

// NormalizeSearch normalizes upstream AUR search rows into a canonical
// search snapshot. Upstream extra fields are ignored, empty descriptions
// become nil, empty package bases fall back to the package name, exact
// duplicate rows are removed, and items are sorted canonically.
func NormalizeSearch(rows []aur.Package) (Snapshot, error) {
	return normalizeRows(rows, OpSearch)
}

// NormalizeInfo normalizes upstream AUR info rows into a canonical info
// snapshot using the same normalization rules as NormalizeSearch.
func NormalizeInfo(rows []aur.Package) (Snapshot, error) {
	return normalizeRows(rows, OpInfo)
}

func normalizeRows(rows []aur.Package, op Op) (Snapshot, error) {
	operation := operationName(op)
	if len(rows) == 0 {
		return Snapshot{}, &Error{
			Code:      "upstream.failed",
			Operation: operation,
			Reason:    "empty_items",
		}
	}
	maxItems := maxItemsForOp(op)
	if len(rows) > maxItems {
		code := "upstream.failed"
		if op == OpSearch {
			// Existing v0.2 mapping: more than 500 search results is a
			// usage.invalid_argument result-limit failure.
			code = "usage.invalid_argument"
		}
		return Snapshot{}, &Error{
			Code:      code,
			Operation: operation,
			Reason:    "too_many_items",
		}
	}

	type itemKey struct {
		name        string
		packageBase string
		version     string
		hasDesc     bool
		description string
	}
	seen := make(map[itemKey]struct{}, len(rows))
	items := make([]SnapshotItem, 0, len(rows))
	for _, row := range rows {
		item, reason := normalizeRow(row)
		if reason != "" {
			return Snapshot{}, &Error{
				Code:      "upstream.failed",
				Operation: operation,
				Reason:    reason,
			}
		}
		key := itemKey{
			name:        item.Name,
			packageBase: item.PackageBase,
			version:     item.Version,
			hasDesc:     item.Description != nil,
		}
		if item.Description != nil {
			key.description = *item.Description
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		items = append(items, item)
	}
	sort.Slice(items, func(i, j int) bool {
		return compareSnapshotItems(items[i], items[j]) < 0
	})
	return Snapshot{
		Schema:    SnapshotSchemaV1,
		Operation: op,
		Items:     items,
	}, nil
}

func normalizeRow(row aur.Package) (SnapshotItem, string) {
	name := row.Name
	if !validPackageName(name) {
		return SnapshotItem{}, "invalid_name"
	}
	packageBase := row.PackageBase
	if packageBase == "" {
		packageBase = name
	}
	if !validPackageName(packageBase) {
		return SnapshotItem{}, "invalid_pkgbase"
	}
	if !validVersion(row.Version) {
		return SnapshotItem{}, "invalid_version"
	}
	var description *string
	if row.Description != "" {
		if !validDescription(row.Description) {
			return SnapshotItem{}, "invalid_description"
		}
		d := row.Description
		description = &d
	}
	return SnapshotItem{
		Name:        name,
		PackageBase: packageBase,
		Version:     row.Version,
		Description: description,
	}, ""
}

func operationName(op Op) string {
	switch op {
	case OpSearch:
		return "aur.search"
	case OpInfo:
		return "aur.info"
	default:
		return "aur." + string(op)
	}
}
