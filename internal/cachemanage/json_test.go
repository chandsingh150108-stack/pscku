package cachemanage

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
)

func decodeJSONObject(t *testing.T, data []byte, label string) map[string]any {
	t.Helper()
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		t.Fatalf("%s: unmarshal %s: %v", label, data, err)
	}
	return obj
}

func sortedJSONKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func assertExactJSONKeys[V any](t *testing.T, got map[string]V, label string, want ...string) {
	t.Helper()
	wantSorted := append([]string(nil), want...)
	sort.Strings(wantSorted)
	gotSorted := sortedJSONKeys(got)
	if !reflect.DeepEqual(gotSorted, wantSorted) {
		t.Fatalf("%s: JSON keys = %v, want %v", label, gotSorted, wantSorted)
	}
}

func marshalToObject(t *testing.T, v any, label string) map[string]any {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("%s: marshal: %v", label, err)
	}
	return decodeJSONObject(t, data, label)
}

func assertAreaCountJSON(t *testing.T, raw any, label string) {
	t.Helper()
	obj, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("%s: area is %T, want JSON object", label, raw)
	}
	assertExactJSONKeys(t, obj, label, "files", "bytes")
}

func TestStatusReportJSONContract(t *testing.T) {
	for _, tc := range []struct {
		name   string
		report StatusReport
	}{
		{
			name: "representative",
			report: StatusReport{
				Exists:         true,
				Truncated:      false,
				ScannedEntries: 42,
				ScanLimit:      10000,
				Classes: StatusClasses{AURRPC: ClassStatus{
					Entries:             4,
					EntryBytes:          1024,
					ValidEntries:        4,
					InvalidEntries:      0,
					ReferencedBlobs:     4,
					ReferencedBlobBytes: 8192,
					MissingBlobs:        0,
					TotalBytes:          9216,
					CapBytes:            268435456,
					MaxEntryBytes:       8388608,
					OverCap:             false,
				}},
				Areas: StatusAreas{
					Blobs:      AreaCount{Files: 8, Bytes: 16384},
					Entries:    AreaCount{Files: 4, Bytes: 1024},
					Tmp:        AreaCount{Files: 0, Bytes: 0},
					Quarantine: AreaCount{Files: 0, Bytes: 0},
					Locks:      AreaCount{Files: 1, Bytes: 0},
					Other:      AreaCount{Files: 0, Bytes: 0},
				},
				TotalFiles: 13,
				TotalBytes: 17408,
			},
		},
		{
			name:   "zero values still serialize all fields",
			report: StatusReport{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj := marshalToObject(t, tc.report, "StatusReport")
			assertExactJSONKeys(t, obj, "StatusReport",
				"exists", "truncated", "scanned_entries", "scan_limit",
				"classes", "areas", "total_files", "total_bytes")

			classes, ok := obj["classes"].(map[string]any)
			if !ok {
				t.Fatalf("StatusReport.classes is %T, want JSON object", obj["classes"])
			}
			assertExactJSONKeys(t, classes, "StatusClasses", "aur_rpc")

			classObj, ok := classes["aur_rpc"].(map[string]any)
			if !ok {
				t.Fatalf("StatusClasses.aur_rpc is %T, want JSON object", classes["aur_rpc"])
			}
			assertExactJSONKeys(t, classObj, "ClassStatus",
				"entries", "entry_bytes", "valid_entries", "invalid_entries",
				"referenced_blobs", "referenced_blob_bytes", "missing_blobs",
				"total_bytes", "cap_bytes", "max_entry_bytes", "over_cap")

			areas, ok := obj["areas"].(map[string]any)
			if !ok {
				t.Fatalf("StatusReport.areas is %T, want JSON object", obj["areas"])
			}
			assertExactJSONKeys(t, areas, "StatusAreas",
				"blobs", "entries", "tmp", "quarantine", "locks", "other")
			for _, area := range []string{"blobs", "entries", "tmp", "quarantine", "locks", "other"} {
				assertAreaCountJSON(t, areas[area], "AreaCount."+area)
			}
		})
	}
}

func TestVerifyReportJSONContract(t *testing.T) {
	reports := []struct {
		name   string
		report VerifyReport
	}{
		{
			name: "clean",
			report: VerifyReport{
				Exists:         true,
				Verified:       true,
				CheckedEntries: 4,
				CheckedBlobs:   8,
				CheckedBytes:   16384,
				ScannedEntries: 32,
			},
		},
		{
			name:   "zero values still serialize all fields",
			report: VerifyReport{},
		},
	}
	for _, tc := range reports {
		t.Run(tc.name, func(t *testing.T) {
			obj := marshalToObject(t, tc.report, "VerifyReport")
			assertExactJSONKeys(t, obj, "VerifyReport",
				"exists", "verified", "checked_entries", "checked_blobs",
				"checked_bytes", "scanned_entries")
		})
	}
}

func TestFindingJSONContractDigestOmitEmpty(t *testing.T) {
	t.Run("empty digest omitted even for zero finding", func(t *testing.T) {
		obj := marshalToObject(t, Finding{}, "Finding empty")
		assertExactJSONKeys(t, obj, "Finding empty", "code", "path", "message")
		if _, present := obj["digest"]; present {
			t.Fatalf("Finding empty unexpectedly contains digest: %v", obj)
		}
	})

	t.Run("populated finding without digest", func(t *testing.T) {
		obj := marshalToObject(t, Finding{
			Code:    "entry_invalid_json",
			Path:    "entries/aur-rpc/abc.json",
			Message: "entry is not valid JSON",
			Digest:  "",
		}, "Finding without digest")
		assertExactJSONKeys(t, obj, "Finding without digest", "code", "path", "message")
	})

	t.Run("populated finding with digest", func(t *testing.T) {
		const digest = "ab00000000000000000000000000000000000000000000000000000000000000"
		finding := Finding{
			Code:    "blob_digest_mismatch",
			Path:    "blobs/sha256/ab/" + digest[2:],
			Message: "blob digest does not match path",
			Digest:  digest,
		}
		obj := marshalToObject(t, finding, "Finding with digest")
		assertExactJSONKeys(t, obj, "Finding with digest", "code", "path", "message", "digest")
		if obj["digest"] != digest {
			t.Fatalf("Finding.digest = %v, want %q", obj["digest"], digest)
		}
	})

	t.Run("findings array uses snake_case finding keys", func(t *testing.T) {
		data, err := json.Marshal([]Finding{{Code: "layout_unsafe", Path: ".lock", Message: "unsafe lock"}})
		if err != nil {
			t.Fatalf("marshal findings: %v", err)
		}
		var findings []map[string]any
		if err := json.Unmarshal(data, &findings); err != nil {
			t.Fatalf("unmarshal findings: %v", err)
		}
		if len(findings) != 1 {
			t.Fatalf("len(findings) = %d, want 1", len(findings))
		}
		assertExactJSONKeys(t, findings[0], "Finding[]", "code", "path", "message")
	})
}

func TestPruneReportJSONContract(t *testing.T) {
	for _, tc := range []struct {
		name   string
		report PruneReport
	}{
		{
			name: "representative",
			report: PruneReport{
				DryRun: false,
				Exists: true,
				Summary: PruneSummary{
					TempFiles:            2,
					TempBytes:            123,
					QuarantineEntries:    1,
					QuarantineBytes:      456,
					CorruptEntries:       1,
					CorruptEntryBytes:    10,
					OrphanBlobs:          2,
					OrphanBlobBytes:      200,
					EvictedAUREntries:    3,
					EvictedAUREntryBytes: 60,
					EvictedAURBlobBytes:  1000,
					ProtectedBlobs:       2,
					RemainingAUREntries:  4,
					RemainingAURBytes:    9216,
					RemainingAUROverCap:  false,
				},
			},
		},
		{
			name:   "zero values still serialize all fields",
			report: PruneReport{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj := marshalToObject(t, tc.report, "PruneReport")
			assertExactJSONKeys(t, obj, "PruneReport", "dry_run", "exists", "summary")

			summary, ok := obj["summary"].(map[string]any)
			if !ok {
				t.Fatalf("PruneReport.summary is %T, want JSON object", obj["summary"])
			}
			assertExactJSONKeys(t, summary, "PruneSummary",
				"temp_files", "temp_bytes",
				"quarantine_entries", "quarantine_bytes",
				"corrupt_entries", "corrupt_entry_bytes",
				"orphan_blobs", "orphan_blob_bytes",
				"evicted_aur_entries", "evicted_aur_entry_bytes", "evicted_aur_blob_bytes",
				"protected_blobs",
				"remaining_aur_entries", "remaining_aur_bytes", "remaining_aur_over_cap")
		})
	}
}
