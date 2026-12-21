package repair

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"pscku/internal/cacheentry"
)

func newAURRPCEntry(key string, snapshot []byte, when time.Time) cacheentry.Entry {
	digest := sha256Hex(snapshot)
	return cacheentry.Entry{
		Schema:     cacheentry.SchemaEntryV1,
		Kind:       cacheentry.KindAURRPC,
		Key:        key,
		Digest:     digest,
		Size:       int64(len(snapshot)),
		CreatedAt:  when,
		FetchedAt:  when,
		LastUsedAt: when,
	}
}

func writeBlobMode(t *testing.T, cacheRoot, digest string, data []byte, mode os.FileMode) {
	t.Helper()
	p := blobPath(cacheRoot, digest)
	mkdirPrivate(t, filepath.Dir(p))
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write blob %s: %v", p, err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatalf("chmod blob %s: %v", p, err)
	}
}

func writeAURRPCEntryFile(t *testing.T, cacheRoot, key string, data []byte, snapshot []byte, blobMode os.FileMode) string {
	t.Helper()
	rel, err := cacheentry.EntryRelPath(cacheentry.KindAURRPC, key)
	if err != nil {
		t.Fatalf("EntryRelPath: %v", err)
	}
	if snapshot != nil {
		writeBlobMode(t, cacheRoot, sha256Hex(snapshot), snapshot, blobMode)
	}
	p := filepath.Join(cacheRoot, filepath.FromSlash(rel))
	writeRaw(t, p, data)
	return rel
}

func validAURRPCEntryBytes(t *testing.T, key string, snapshot []byte, when time.Time) ([]byte, cacheentry.Entry) {
	t.Helper()
	ent := newAURRPCEntry(key, snapshot, when)
	data, err := cacheentry.EncodeEntry(ent)
	if err != nil {
		t.Fatalf("EncodeEntry: %v", err)
	}
	return data, ent
}

func newEntryQuarantineReasons(t *testing.T, cacheRoot string) map[string]QuarantineReason {
	t.Helper()
	out := map[string]QuarantineReason{}
	qroot := filepath.Join(cacheRoot, "quarantine")
	entries, err := os.ReadDir(qroot)
	if errors.Is(err, os.ErrNotExist) {
		return out
	}
	if err != nil {
		t.Fatalf("read quarantine: %v", err)
	}
	for _, de := range entries {
		if !de.IsDir() {
			continue
		}
		name := de.Name()
		if !strings.HasPrefix(name, "q-") || len(name) != 2+16 {
			t.Fatalf("unexpected quarantine directory name %q", name)
		}
		for _, c := range name[2:] {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				t.Fatalf("quarantine directory name %q is not q-<16 lowerhex>", name)
			}
		}
		qdir := filepath.Join(qroot, name)
		var rec QuarantineReason
		readJSON(t, filepath.Join(qdir, "reason.json"), &rec)
		if rec.Schema != QuarantineReasonSchema {
			t.Fatalf("quarantine reason schema = %q", rec.Schema)
		}
		if rec.QuarantinedAt != formatTimestamp(fixedNow) {
			t.Fatalf("quarantine timestamp = %q", rec.QuarantinedAt)
		}
		if _, err := os.Lstat(filepath.Join(qdir, "item")); err != nil {
			t.Fatalf("quarantine item missing for %s: %v", rec.OriginalPath, err)
		}
		out[rec.OriginalPath] = rec
	}
	return out
}

func TestRepairAURRPCEntryValidAndBlobProtected(t *testing.T) {
	f := newFixture(t)
	key1 := strings.Repeat("1", 64)
	key2 := strings.Repeat("2", 64)
	keyLegacy := "legacy-entry-key"

	snapshot1 := []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"example","pkgbase":"example","version":"1-1","description":"d"}]}`)
	entry1Bytes, entry1 := validAURRPCEntryBytes(t, key1, snapshot1, fixedNow)
	rel1 := writeAURRPCEntryFile(t, f.cache, key1, entry1Bytes, snapshot1, 0o400)

	// A valid entry metadata record whose snapshot blob is schema-invalid:
	// repair validates entry metadata and blob digest/size only, never the
	// snapshot schema/bounds, so both entry and blob must be preserved.
	snapshot2 := []byte(`{"schema":"not-an-aur-snapshot","operation":"bogus"}`)
	entry2Bytes, entry2 := validAURRPCEntryBytes(t, key2, snapshot2, fixedNow)
	rel2 := writeAURRPCEntryFile(t, f.cache, key2, entry2Bytes, snapshot2, 0o400)

	// Legacy top-level entry with 0600 blob and RFC3339Nano numeric-offset
	// timestamp remains accepted alongside the new layout.
	legacyBytes := []byte("legacy snapshot bytes\n")
	legacyDigest := sha256Hex(legacyBytes)
	writeBlobMode(t, f.cache, legacyDigest, legacyBytes, 0o600)
	writeJSONFile(t, filepath.Join(f.cache, "entries", "legacy.json"), CacheEntry{
		Schema:    CacheEntrySchema,
		Key:       keyLegacy,
		Digest:    legacyDigest,
		Size:      int64(len(legacyBytes)),
		CreatedAt: "2030-01-02T04:04:05.123456789+01:00",
	})

	orphanBytes := []byte("unreferenced orphan blob\n")
	orphanDigest := sha256Hex(orphanBytes)
	writeBlobMode(t, f.cache, orphanDigest, orphanBytes, 0o400)
	orphanRel := filepath.ToSlash(filepath.Join("blobs", "sha256", orphanDigest[:2], orphanDigest[2:]))

	stateBefore := snapshotTree(t, f.state)
	cacheBefore := snapshotTree(t, f.cache)

	res, err := Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true, CheckOnly: true, Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("check-only cache maintenance: %v", err)
	}
	if !hasAction(res.Planned, ActionCacheMaintenance, orphanRel) {
		t.Fatalf("planned orphan removal missing: %+v", res.Planned)
	}
	assertSnapshotsEqual(t, "cache after check-only", cacheBefore, snapshotTree(t, f.cache))

	confirm := yesConfirmer()
	res, err = Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
		Confirm: confirm, Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("cache maintenance with new aur-rpc entries: %v", err)
	}
	if confirm.calls != 1 {
		t.Fatalf("confirmation calls = %d, want 1", confirm.calls)
	}
	if !hasAction(res.Repaired, ActionCacheMaintenance, "usage") {
		t.Fatalf("missing usage action: %+v", res.Repaired)
	}
	if !hasAction(res.Repaired, ActionCacheMaintenance, orphanRel) {
		t.Fatalf("orphan removal action missing: %+v", res.Repaired)
	}
	for _, rel := range []string{rel1, rel2, "entries/legacy.json"} {
		if _, err := os.Lstat(filepath.Join(f.cache, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("preserved entry %s missing: %v", rel, err)
		}
	}
	for _, digest := range []string{entry1.Digest, entry2.Digest, legacyDigest} {
		if _, err := os.Lstat(blobPath(f.cache, digest)); err != nil {
			t.Fatalf("referenced blob %s missing: %v", digest, err)
		}
	}
	if _, err := os.Lstat(blobPath(f.cache, orphanDigest)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphan blob still exists (err=%v)", err)
	}
	if _, err := os.Stat(filepath.Join(f.cache, "quarantine")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("valid entries produced quarantine output (err=%v)", err)
	}
	stateAfter := snapshotTree(t, f.state)
	for _, k := range []string{"locks", "locks/state.lock"} {
		delete(stateBefore, k)
		delete(stateAfter, k)
	}
	assertSnapshotsEqual(t, "state records unchanged by repair", stateBefore, stateAfter)
	if info, err := os.Lstat(filepath.Join(f.state, "locks", "state.lock")); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("repair state lock missing/unsafe: info=%v err=%v", info, err)
	}

	var usage CacheUsage
	readJSON(t, filepath.Join(f.cache, "usage.json"), &usage)
	if usage.Schema != CacheUsageSchema || usage.ComputedAt != formatTimestamp(fixedNow) {
		t.Fatalf("unexpected usage record: %+v", usage)
	}
	wantFiles, wantBytes := cacheUsageExpected(t, f.cache)
	if usage.Files != wantFiles || usage.Bytes != wantBytes {
		t.Fatalf("usage = %d/%d, want %d/%d", usage.Files, usage.Bytes, wantFiles, wantBytes)
	}
}

func TestRepairAURRPCProceedsCorruptEntries(t *testing.T) {
	validSnapshot := []byte("corrupt entry target snapshot bytes\n")

	type testCase struct {
		name      string
		reason    string
		setup     func(t *testing.T, f *fixture) (rel string, original []byte)
		checkItem bool
	}
	cases := []testCase{
		{
			name: "invalid_json", reason: "invalid_json",
			setup: func(t *testing.T, f *fixture) (string, []byte) {
				key := strings.Repeat("a", 64)
				raw := []byte("{bad-json")
				rel, _ := cacheentry.EntryRelPath(cacheentry.KindAURRPC, key)
				writeRaw(t, filepath.Join(f.cache, filepath.FromSlash(rel)), raw)
				return rel, raw
			},
			checkItem: true,
		},
		{
			name: "unknown_field", reason: "unknown_field",
			setup: func(t *testing.T, f *fixture) (string, []byte) {
				key := strings.Repeat("b", 64)
				base, _ := validAURRPCEntryBytes(t, key, validSnapshot, fixedNow)
				writeBlobMode(t, f.cache, sha256Hex(validSnapshot), validSnapshot, 0o400)
				var m map[string]any
				if err := json.Unmarshal(base, &m); err != nil {
					t.Fatal(err)
				}
				m["extra"] = true
				raw, _ := json.Marshal(m)
				raw = append(raw, '\n')
				rel, _ := cacheentry.EntryRelPath(cacheentry.KindAURRPC, key)
				writeRaw(t, filepath.Join(f.cache, filepath.FromSlash(rel)), raw)
				return rel, raw
			},
		},
		{
			name: "schema_mismatch", reason: "schema_mismatch",
			setup: func(t *testing.T, f *fixture) (string, []byte) {
				key := strings.Repeat("c", 64)
				base, ent := validAURRPCEntryBytes(t, key, validSnapshot, fixedNow)
				writeBlobMode(t, f.cache, ent.Digest, validSnapshot, 0o400)
				var m map[string]any
				if err := json.Unmarshal(base, &m); err != nil {
					t.Fatal(err)
				}
				m["schema"] = "pscku.cache.entry.v2"
				raw, _ := json.Marshal(m)
				raw = append(raw, '\n')
				rel, _ := cacheentry.EntryRelPath(cacheentry.KindAURRPC, key)
				writeRaw(t, filepath.Join(f.cache, filepath.FromSlash(rel)), raw)
				return rel, raw
			},
		},
		{
			name: "key_mismatch", reason: "invalid_field",
			setup: func(t *testing.T, f *fixture) (string, []byte) {
				fileKey := strings.Repeat("d", 64)
				otherKey := strings.Repeat("e", 64)
				raw, _ := validAURRPCEntryBytes(t, otherKey, validSnapshot, fixedNow)
				writeBlobMode(t, f.cache, sha256Hex(validSnapshot), validSnapshot, 0o400)
				rel, _ := cacheentry.EntryRelPath(cacheentry.KindAURRPC, fileKey)
				writeRaw(t, filepath.Join(f.cache, filepath.FromSlash(rel)), raw)
				return rel, raw
			},
		},
		{
			name: "invalid_path_name", reason: "invalid_name",
			setup: func(t *testing.T, f *fixture) (string, []byte) {
				rel := "entries/aur-rpc/not-a-valid-key.json"
				raw := []byte(`{"schema":"pscku.cache.entry.v1"}`)
				writeRaw(t, filepath.Join(f.cache, filepath.FromSlash(rel)), raw)
				return rel, raw
			},
			checkItem: true,
		},
		{
			name: "missing_blob", reason: "missing_blob",
			setup: func(t *testing.T, f *fixture) (string, []byte) {
				key := strings.Repeat("f", 64)
				raw, _ := validAURRPCEntryBytes(t, key, validSnapshot, fixedNow)
				rel, _ := cacheentry.EntryRelPath(cacheentry.KindAURRPC, key)
				writeRaw(t, filepath.Join(f.cache, filepath.FromSlash(rel)), raw)
				return rel, raw
			},
		},
		{
			name: "size_mismatch", reason: "size_mismatch",
			setup: func(t *testing.T, f *fixture) (string, []byte) {
				key := strings.Repeat("0", 64)
				ent := newAURRPCEntry(key, validSnapshot, fixedNow)
				ent.Size = int64(len(validSnapshot)) + 1
				raw, err := cacheentry.EncodeEntry(ent)
				if err != nil {
					t.Fatalf("EncodeEntry: %v", err)
				}
				writeBlobMode(t, f.cache, ent.Digest, validSnapshot, 0o400)
				rel, _ := cacheentry.EntryRelPath(cacheentry.KindAURRPC, key)
				writeRaw(t, filepath.Join(f.cache, filepath.FromSlash(rel)), raw)
				return rel, raw
			},
		},
		{
			name: "referenced_blob_corrupt", reason: "referenced_blob_corrupt",
			setup: func(t *testing.T, f *fixture) (string, []byte) {
				key := strings.Repeat("9", 64)
				raw, ent := validAURRPCEntryBytes(t, key, validSnapshot, fixedNow)
				// Canonical path digest does not match its bytes; processBlobs
				// quarantines the blob and processEntries quarantines the entry.
				writeBlobMode(t, f.cache, ent.Digest, []byte("different corrupt bytes\n"), 0o400)
				rel, _ := cacheentry.EntryRelPath(cacheentry.KindAURRPC, key)
				writeRaw(t, filepath.Join(f.cache, filepath.FromSlash(rel)), raw)
				return rel, raw
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			rel, original := tc.setup(t, f)
			confirm := yesConfirmer()
			res, err := Run(context.Background(), Options{
				StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
				Confirm: confirm, Now: fixedClock,
			})
			if err != nil {
				t.Fatalf("cache maintenance: %v", err)
			}
			if confirm.calls != 1 {
				t.Fatalf("confirmation calls = %d, want 1", confirm.calls)
			}
			if !hasAction(res.Repaired, ActionCacheMaintenance, rel) {
				t.Fatalf("missing quarantine action for %s: %+v", rel, res.Repaired)
			}
			if _, err := os.Lstat(filepath.Join(f.cache, filepath.FromSlash(rel))); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("corrupt entry %s still exists (err=%v)", rel, err)
			}
			reasons := newEntryQuarantineReasons(t, f.cache)
			rec, ok := reasons[rel]
			if !ok {
				t.Fatalf("missing quarantine reason for %s: %v", rel, reasons)
			}
			if rec.Reason != tc.reason {
				t.Fatalf("quarantine reason for %s = %q, want %q", rel, rec.Reason, tc.reason)
			}
			if tc.checkItem {
				// Verify quarantined bytes were preserved unchanged.
				qroot := filepath.Join(f.cache, "quarantine")
				entries, err := os.ReadDir(qroot)
				if err != nil {
					t.Fatalf("read quarantine: %v", err)
				}
				matched := false
				for _, de := range entries {
					if !de.IsDir() {
						continue
					}
					reasonPath := filepath.Join(qroot, de.Name(), "reason.json")
					data, rerr := os.ReadFile(reasonPath)
					if rerr != nil {
						continue
					}
					var rr QuarantineReason
					if json.Unmarshal(data, &rr) != nil || rr.OriginalPath != rel {
						continue
					}
					got, rerr := os.ReadFile(filepath.Join(qroot, de.Name(), "item"))
					if rerr != nil {
						t.Fatalf("read quarantined item: %v", rerr)
					}
					if string(got) != string(original) {
						t.Fatalf("quarantined bytes = %q, want %q", got, original)
					}
					matched = true
				}
				if !matched {
					t.Fatalf("could not verify quarantined item for %s", rel)
				}
			}
		})
	}
}

func TestRepairAURRPCDirUnsafeFailsClosed(t *testing.T) {
	dirCases := []struct {
		name  string
		setup func(t *testing.T, f *fixture, entriesDir string)
	}{
		{
			name: "symlink",
			setup: func(t *testing.T, f *fixture, entriesDir string) {
				outside := filepath.Join(f.base, "outside-aur-rpc")
				mkdirPrivate(t, outside)
				writeRaw(t, filepath.Join(outside, "sentinel"), []byte("outside\n"))
				if err := os.Symlink(outside, filepath.Join(entriesDir, "aur-rpc")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "regular_file",
			setup: func(t *testing.T, f *fixture, entriesDir string) {
				writeRaw(t, filepath.Join(entriesDir, "aur-rpc"), []byte("not a directory\n"))
			},
		},
		{
			name: "mode_0750",
			setup: func(t *testing.T, f *fixture, entriesDir string) {
				p := filepath.Join(entriesDir, "aur-rpc")
				mkdirPrivate(t, p)
				if err := os.Chmod(p, 0o750); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "mode_0777",
			setup: func(t *testing.T, f *fixture, entriesDir string) {
				p := filepath.Join(entriesDir, "aur-rpc")
				mkdirPrivate(t, p)
				if err := os.Chmod(p, 0o777); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "sticky_bit",
			setup: func(t *testing.T, f *fixture, entriesDir string) {
				p := filepath.Join(entriesDir, "aur-rpc")
				mkdirPrivate(t, p)
				if err := syscall.Chmod(p, 0o1700); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range dirCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			entriesDir := filepath.Join(f.cache, "entries")
			mkdirPrivate(t, entriesDir)
			tc.setup(t, f, entriesDir)
			before := snapshotTree(t, f.cache)
			confirm := yesConfirmer()
			res, err := Run(context.Background(), Options{
				StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
				Confirm: confirm, Now: fixedClock,
			})
			requireCode(t, err, CodeEnvironmentPermission, 3)
			if res != nil {
				t.Fatalf("result = %+v, want nil", res)
			}
			if confirm.calls != 0 {
				t.Fatalf("confirmation ran on unsafe entries/aur-rpc dir")
			}
			assertSnapshotsEqual(t, "cache after unsafe aur-rpc dir", before, snapshotTree(t, f.cache))
			outside := filepath.Join(f.base, "outside-aur-rpc", "sentinel")
			if tc.name == "symlink" {
				got, err := os.ReadFile(outside)
				if err != nil || string(got) != "outside\n" {
					t.Fatalf("symlink target touched (err=%v data=%q)", err, got)
				}
			}
		})
	}
}
