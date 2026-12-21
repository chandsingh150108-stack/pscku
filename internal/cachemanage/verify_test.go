package cachemanage

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pscku/internal/cache"
	"pscku/internal/cacheentry"
)

func TestVerifyAbsentAndCleanCounts(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "cache", "pscku", "v1")
	before := snapshotTree(t, base)
	rep, err := Verify(context.Background(), root, Limits{})
	if err != nil {
		t.Fatalf("Verify absent: %v", err)
	}
	if rep.Exists || !rep.Verified || rep.CheckedEntries != 0 || rep.CheckedBlobs != 0 || rep.CheckedBytes != 0 || rep.ScannedEntries != 0 {
		t.Fatalf("absent verify report: %+v", rep)
	}
	assertSameTree(t, "verify absent", base, before)

	root = newCacheRoot(t)
	ensureDirs(t, root, "entries/aur-rpc", "blobs/sha256", "tmp", "quarantine", "locks")
	snap := validSnapshotBytes(t)
	newDigest, newBlobRel := writeBlob(t, root, snap)
	newKey := keyFor(1)
	newEntryRel := writeNewEntry(t, root, testEntry(newKey, newDigest, int64(len(snap)), testNow))

	legacyContent := []byte("legacy payload")
	legacyDigest, _ := writeBlob(t, root, legacyContent)
	legacyRel := writeLegacyEntry(t, root, "legacy", "legacy-key", legacyDigest, int64(len(legacyContent)), "2030-01-01T00:00:00Z")

	// State trees are never touched or required by verify.
	stateRoot := filepath.Join(base, "state", "pscku", "v1")
	writeRawFile(t, filepath.Join(stateRoot, "garbage"), []byte("not state"), 0o600)
	cacheBefore := snapshotTree(t, root)
	stateBefore := snapshotTree(t, stateRoot)
	rep, err = Verify(context.Background(), root, Limits{})
	if err != nil {
		t.Fatalf("Verify clean: %v", err)
	}
	assertSameTree(t, "verify clean cache", root, cacheBefore)
	assertSameTree(t, "verify state", stateRoot, stateBefore)
	if !rep.Exists || !rep.Verified {
		t.Fatalf("clean report: %+v", rep)
	}
	if rep.CheckedEntries != 2 {
		t.Fatalf("checked_entries=%d want 2", rep.CheckedEntries)
	}
	if rep.CheckedBlobs != 2 {
		t.Fatalf("checked_blobs=%d want 2", rep.CheckedBlobs)
	}
	wantBytes := int64(len(snap) + len(legacyContent))
	if rep.CheckedBytes != wantBytes {
		t.Fatalf("checked_bytes=%d want %d (blob logical bytes only)", rep.CheckedBytes, wantBytes)
	}
	if rep.ScannedEntries == 0 {
		t.Fatalf("scanned_entries should be >0")
	}
	if _, err := os.Lstat(filepath.Join(root, ".lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("verify must not create .lock: %v", err)
	}
	_ = newBlobRel
	_ = newEntryRel
	_ = legacyRel
}

func writeEntryBytes(t *testing.T, root, rel string, data []byte, mode os.FileMode) {
	t.Helper()
	writeRawFile(t, filepath.Join(root, filepath.FromSlash(rel)), data, mode)
}

func TestVerifyClosedFindingCodes(t *testing.T) {
	cases := []struct {
		name     string
		setup    func(t *testing.T, root string) (wantCode, wantPathPrefix string)
		checkRep func(t *testing.T, rep VerifyReport, ce *Error)
	}{
		{
			name: "blob_digest_mismatch",
			setup: func(t *testing.T, root string) (string, string) {
				digest := keyFor(11)
				rel := writeBlobContent(t, root, digest, []byte("wrong content"), 0o400)
				return findingBlobDigestMismatch, rel
			},
			checkRep: func(t *testing.T, rep VerifyReport, ce *Error) {
				if rep.CheckedBlobs != 1 || rep.CheckedBytes != int64(len("wrong content")) {
					t.Fatalf("mismatch counts: %+v", rep)
				}
				if len(ce.Findings) != 1 || ce.Findings[0].Digest != keyFor(11) {
					t.Fatalf("mismatch finding digest: %+v", ce.Findings)
				}
			},
		},
		{
			name: "blob_unsafe_mode",
			setup: func(t *testing.T, root string) (string, string) {
				_, rel := writeBlob(t, root, []byte("blob data"))
				p := filepath.Join(root, filepath.FromSlash(rel))
				if err := os.Chmod(p, 0o600); err != nil {
					t.Fatal(err)
				}
				return findingBlobUnsafe, rel
			},
			checkRep: func(t *testing.T, rep VerifyReport, ce *Error) {
				if rep.CheckedBlobs != 0 || rep.CheckedBytes != 0 {
					t.Fatalf("unsafe blob counted: %+v", rep)
				}
			},
		},
		{
			name: "blob_unsafe_symlink",
			setup: func(t *testing.T, root string) (string, string) {
				digest := keyFor(12)
				rel := "blobs/sha256/" + digest[:2] + "/" + digest[2:]
				target := filepath.Join(t.TempDir(), "target")
				writeRawFile(t, target, []byte("target content"), 0o400)
				prefix := filepath.Join(root, "blobs", "sha256", digest[:2])
				mkdirPrivate(t, prefix)
				makeSymlink(t, target, filepath.Join(root, filepath.FromSlash(rel)))
				return findingBlobUnsafe, rel
			},
			checkRep: func(t *testing.T, rep VerifyReport, ce *Error) {},
		},
		{
			name: "blob_invalid_name",
			setup: func(t *testing.T, root string) (string, string) {
				ensureDirs(t, root, "blobs/sha256")
				writeRawFile(t, filepath.Join(root, "blobs", "sha256", "zz"), []byte("x"), 0o400)
				return findingBlobInvalidName, "blobs/sha256/zz"
			},
			checkRep: func(t *testing.T, rep VerifyReport, ce *Error) {},
		},
		{
			name: "entry_invalid_json",
			setup: func(t *testing.T, root string) (string, string) {
				key := keyFor(20)
				rel := "entries/aur-rpc/" + key + ".json"
				writeEntryBytes(t, root, rel, []byte("{not json"), 0o600)
				return findingEntryInvalidJSON, rel
			},
			checkRep: func(t *testing.T, rep VerifyReport, ce *Error) {
				if rep.CheckedEntries != 1 {
					t.Fatalf("checked_entries=%d want 1", rep.CheckedEntries)
				}
			},
		},
		{
			name: "entry_schema",
			setup: func(t *testing.T, root string) (string, string) {
				key := keyFor(21)
				rel := "entries/aur-rpc/" + key + ".json"
				data := `{"schema":"pscku.cache.entry.v1","kind":"aur-rpc","key":"` + key + `","digest":"` + keyFor(22) + `","size":10,"created_at":"2030-01-01T00:00:00Z","fetched_at":"2030-01-01T00:00:01Z","last_used_at":"2030-01-01T00:00:02Z","extra":1}` + "\n"
				// unknown field => schema/field mapping
				writeEntryBytes(t, root, rel, []byte(data), 0o600)
				return findingEntrySchema, rel
			},
			checkRep: func(t *testing.T, rep VerifyReport, ce *Error) {},
		},
		{
			name: "entry_key_mismatch",
			setup: func(t *testing.T, root string) (string, string) {
				key := keyFor(23)
				otherKey := keyFor(24)
				rel := "entries/aur-rpc/" + key + ".json"
				data, err := cacheentry.EncodeEntry(testEntry(otherKey, keyFor(25), 10, testNow))
				if err != nil {
					t.Fatal(err)
				}
				writeEntryBytes(t, root, rel, data, 0o600)
				return findingEntryKeyMismatch, rel
			},
			checkRep: func(t *testing.T, rep VerifyReport, ce *Error) {},
		},
		{
			name: "entry_key_mismatch_bad_filename",
			setup: func(t *testing.T, root string) (string, string) {
				rel := "entries/aur-rpc/not-a-key.json"
				writeEntryBytes(t, root, rel, []byte("{}"), 0o600)
				return findingEntryKeyMismatch, rel
			},
			checkRep: func(t *testing.T, rep VerifyReport, ce *Error) {
				if rep.CheckedEntries != 1 {
					t.Fatalf("checked_entries=%d want 1", rep.CheckedEntries)
				}
			},
		},
		{
			name: "entry_bounds",
			setup: func(t *testing.T, root string) (string, string) {
				key := keyFor(26)
				rel := "entries/aur-rpc/" + key + ".json"
				writeEntryBytes(t, root, rel, []byte(strings.Repeat(" ", 17000)), 0o600)
				return findingEntryBounds, rel
			},
			checkRep: func(t *testing.T, rep VerifyReport, ce *Error) {},
		},
		{
			name: "entry_blob_missing",
			setup: func(t *testing.T, root string) (string, string) {
				key := keyFor(27)
				rel := "entries/aur-rpc/" + key + ".json"
				data, err := cacheentry.EncodeEntry(testEntry(key, keyFor(28), 10, testNow))
				if err != nil {
					t.Fatal(err)
				}
				writeEntryBytes(t, root, rel, data, 0o600)
				return findingEntryBlobMissing, rel
			},
			checkRep: func(t *testing.T, rep VerifyReport, ce *Error) {
				if rep.CheckedEntries != 1 || rep.CheckedBlobs != 0 {
					t.Fatalf("missing blob counts: %+v", rep)
				}
			},
		},
		{
			name: "entry_blob_size_mismatch",
			setup: func(t *testing.T, root string) (string, string) {
				content := validSnapshotBytes(t)
				digest, _ := writeBlob(t, root, content)
				key := keyFor(29)
				rel := "entries/aur-rpc/" + key + ".json"
				e := testEntry(key, digest, 5, testNow) // wrong size
				data, err := cacheentry.EncodeEntry(e)
				if err != nil {
					t.Fatal(err)
				}
				writeEntryBytes(t, root, rel, data, 0o600)
				return findingEntryBlobSizeMismatch, rel
			},
			checkRep: func(t *testing.T, rep VerifyReport, ce *Error) {
				if rep.CheckedBlobs != 1 || rep.CheckedBytes != int64(len(validSnapshotBytes(t))) {
					t.Fatalf("size mismatch counts: %+v", rep)
				}
			},
		},
		{
			name: "snapshot_invalid_json",
			setup: func(t *testing.T, root string) (string, string) {
				content := []byte("not json at all")
				digest, _ := writeBlob(t, root, content)
				key := keyFor(30)
				rel := "entries/aur-rpc/" + key + ".json"
				data, err := cacheentry.EncodeEntry(testEntry(key, digest, int64(len(content)), testNow))
				if err != nil {
					t.Fatal(err)
				}
				writeEntryBytes(t, root, rel, data, 0o600)
				return findingSnapshotInvalidJSON, rel
			},
			checkRep: func(t *testing.T, rep VerifyReport, ce *Error) {
				if rep.CheckedBlobs != 1 {
					t.Fatalf("checked_blobs=%d", rep.CheckedBlobs)
				}
			},
		},
		{
			name: "snapshot_schema",
			setup: func(t *testing.T, root string) (string, string) {
				content := []byte(`{"schema":"wrong","operation":"search","items":[]}`)
				digest, _ := writeBlob(t, root, content)
				key := keyFor(31)
				rel := "entries/aur-rpc/" + key + ".json"
				data, err := cacheentry.EncodeEntry(testEntry(key, digest, int64(len(content)), testNow))
				if err != nil {
					t.Fatal(err)
				}
				writeEntryBytes(t, root, rel, data, 0o600)
				return findingSnapshotSchema, rel
			},
			checkRep: func(t *testing.T, rep VerifyReport, ce *Error) {},
		},
		{
			name: "snapshot_bounds",
			setup: func(t *testing.T, root string) (string, string) {
				content := []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"bad name","pkgbase":"pkg","version":"1","description":null}]}`)
				digest, _ := writeBlob(t, root, content)
				key := keyFor(32)
				rel := "entries/aur-rpc/" + key + ".json"
				data, err := cacheentry.EncodeEntry(testEntry(key, digest, int64(len(content)), testNow))
				if err != nil {
					t.Fatal(err)
				}
				writeEntryBytes(t, root, rel, data, 0o600)
				return findingSnapshotBounds, rel
			},
			checkRep: func(t *testing.T, rep VerifyReport, ce *Error) {},
		},
		{
			name: "unexpected_entry",
			setup: func(t *testing.T, root string) (string, string) {
				writeRawFile(t, filepath.Join(root, "rogue.txt"), []byte("x"), 0o600)
				return findingUnexpectedEntry, "rogue.txt"
			},
			checkRep: func(t *testing.T, rep VerifyReport, ce *Error) {},
		},
		{
			name: "unsafe_symlink",
			setup: func(t *testing.T, root string) (string, string) {
				ensureDirs(t, root, "entries/aur-rpc")
				key := keyFor(33)
				rel := "entries/aur-rpc/" + key + ".json"
				target := filepath.Join(t.TempDir(), "outside-entry")
				writeRawFile(t, target, []byte("outside"), 0o600)
				makeSymlink(t, target, filepath.Join(root, filepath.FromSlash(rel)))
				return findingUnsafeSymlink, rel
			},
			checkRep: func(t *testing.T, rep VerifyReport, ce *Error) {
				if rep.CheckedEntries != 1 {
					t.Fatalf("checked_entries=%d want 1", rep.CheckedEntries)
				}
			},
		},
		{
			name: "layout_unsafe_known_dir",
			setup: func(t *testing.T, root string) (string, string) {
				mkdirPrivate(t, filepath.Join(root, "tmp"))
				if err := os.Chmod(filepath.Join(root, "tmp"), 0o755); err != nil {
					t.Fatal(err)
				}
				return findingLayoutUnsafe, "tmp"
			},
			checkRep: func(t *testing.T, rep VerifyReport, ce *Error) {},
		},
		{
			name: "layout_unsafe_entry_leaf",
			setup: func(t *testing.T, root string) (string, string) {
				key := keyFor(34)
				rel := "entries/aur-rpc/" + key + ".json"
				writeEntryBytes(t, root, rel, []byte("{}"), 0o600)
				if err := os.Chmod(filepath.Join(root, filepath.FromSlash(rel)), 0o644); err != nil {
					t.Fatal(err)
				}
				return findingLayoutUnsafe, rel
			},
			checkRep: func(t *testing.T, rep VerifyReport, ce *Error) {},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := newCacheRoot(t)
			wantCode, wantPrefix := tc.setup(t, root)
			before := snapshotTree(t, root)
			rep, err := Verify(context.Background(), root, Limits{})
			assertSameTree(t, tc.name+" zero write", root, before)
			ce := requireErrorCode(t, err, codeCacheCorrupt)
			if ce.IncompleteScan {
				t.Fatalf("unexpected incomplete_scan for %s", tc.name)
			}
			f := requireFinding(t, ce.Findings, wantCode, wantPrefix)
			if f.Message == "" {
				t.Fatalf("finding message empty")
			}
			if strings.ContainsAny(f.Path, "\x00\n\r\x1b\\") || strings.HasPrefix(f.Path, "/") {
				t.Fatalf("finding path not sanitized: %q", f.Path)
			}
			if tc.checkRep != nil {
				tc.checkRep(t, rep, ce)
			}
		})
	}
}

func TestVerifyLegacyShapeToleranceAndUnsafeBlob(t *testing.T) {
	root := newCacheRoot(t)
	ensureDirs(t, root, "entries")
	// Legacy key token need not be 64 hex; timestamp accepts offset/nanos.
	digest, _ := writeBlob(t, root, []byte("legacy blob"))
	writeLegacyEntry(t, root, "legacy-name", "legacy.key-1", digest, int64(len("legacy blob")), "2029-12-31T23:59:59.9+02:00")
	rep, err := Verify(context.Background(), root, Limits{})
	if err != nil {
		t.Fatalf("legacy clean: %v rep=%+v", err, rep)
	}
	if rep.CheckedEntries != 1 || rep.CheckedBlobs != 1 {
		t.Fatalf("legacy counts: %+v", rep)
	}

	// Legacy entry referencing an unsafe 0600 blob: blob_unsafe only and blob
	// not hash-checked.
	root2 := newCacheRoot(t)
	ensureDirs(t, root2, "entries")
	digest2, rel2 := writeBlob(t, root2, []byte("unsafe legacy blob"))
	if err := os.Chmod(filepath.Join(root2, filepath.FromSlash(rel2)), 0o600); err != nil {
		t.Fatal(err)
	}
	writeLegacyEntry(t, root2, "legacy", "legacy-key", digest2, int64(len("unsafe legacy blob")), "")
	_, err = Verify(context.Background(), root2, Limits{})
	ce := requireErrorCode(t, err, codeCacheCorrupt)
	requireFinding(t, ce.Findings, findingBlobUnsafe, rel2)
	for _, f := range ce.Findings {
		if f.Code == findingEntryBlobMissing {
			t.Fatalf("unsafe blob should not also be reported as missing: %+v", ce.Findings)
		}
	}
}

func TestVerifyUnreferencedBlobIsNotFinding(t *testing.T) {
	root := newCacheRoot(t)
	stateRoot := t.TempDir()
	digest, _ := writeBlob(t, root, []byte("state manifest bytes"))
	// Durable state reference is irrelevant to verify; blob is simply checked.
	writeStatePin(t, stateRoot, testNow, digest)
	before := snapshotTree(t, stateRoot)
	rep, err := Verify(context.Background(), root, Limits{})
	if err != nil {
		t.Fatalf("Verify unreferenced: %v", err)
	}
	assertSameTree(t, "verify state untouched", stateRoot, before)
	if !rep.Verified || rep.CheckedBlobs != 1 {
		t.Fatalf("unreferenced blob report: %+v", rep)
	}
}

func TestVerifyWorkspacesTmpQuarantineContentsSkipped(t *testing.T) {
	root := newCacheRoot(t)
	ensureDirs(t, root, "workspaces", "git", "tmp", "quarantine", "locks")
	for _, d := range []string{"workspaces", "git", "tmp", "quarantine", "locks"} {
		writeRawFile(t, filepath.Join(root, d, "odd-name"), []byte("x"), 0o644)
	}
	rep, err := Verify(context.Background(), root, Limits{})
	if err != nil {
		t.Fatalf("Verify skipped contents: %v", err)
	}
	if !rep.Verified {
		t.Fatalf("expected verified: %+v", rep)
	}
	// Top-level opaque/disposable dirs are counted and lstat-validated only;
	// their contents are not descended, counted, or reported as findings.
	// locks/ contents remain counted for bounded scan accounting.
	if rep.ScannedEntries != 6 {
		t.Fatalf("scanned_entries=%d want 6 (5 top dirs + 1 locks child)", rep.ScannedEntries)
	}
}

func TestVerifyFindingsSortedAndTruncated(t *testing.T) {
	root := newCacheRoot(t)
	ensureDirs(t, root, "entries/aur-rpc")
	for i := 0; i < 4; i++ {
		key := keyFor(40 + i)
		writeEntryBytes(t, root, "entries/aur-rpc/"+key+".json", []byte("{bad"), 0o600)
	}
	ce := requireErrorCode(t, mustVerifyErr(t, root, Limits{MaxFindings: 2}), codeCacheCorrupt)
	if !ce.FindingsTruncated {
		t.Fatalf("expected findings_truncated")
	}
	if len(ce.Findings) != 2 {
		t.Fatalf("findings len=%d want 2", len(ce.Findings))
	}
	if ce.Findings[0].Path > ce.Findings[1].Path {
		t.Fatalf("findings not sorted: %+v", ce.Findings)
	}
	// MarshalJSON renders exact detail keys with lowercase finding fields.
	data, err := json.Marshal(ce)
	if err != nil {
		t.Fatalf("marshal error details: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"incomplete_scan", "scanned_entries", "scan_limit", "checked_entries", "checked_blobs", "checked_bytes", "findings", "findings_truncated"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing detail key %q in %s", k, data)
		}
	}
	if _, ok := m["operation"]; ok {
		t.Errorf("verify details must not include operation: %s", data)
	}
	farr, ok := m["findings"].([]any)
	if !ok || len(farr) != 2 {
		t.Fatalf("details findings=%v", m["findings"])
	}
	f0 := farr[0].(map[string]any)
	if _, ok := f0["code"]; !ok {
		t.Fatalf("finding detail not lowercase: %v", f0)
	}
}

func mustVerifyErr(t *testing.T, root string, lim Limits) error {
	t.Helper()
	_, err := Verify(context.Background(), root, lim)
	if err == nil {
		t.Fatalf("expected verify error")
	}
	return err
}

func TestVerifyLimitsIncomplete(t *testing.T) {
	t.Run("scan entries limit", func(t *testing.T) {
		root := newCacheRoot(t)
		ensureDirs(t, root, "entries/aur-rpc")
		for i := 0; i < 3; i++ {
			writeEntryBytes(t, root, "entries/aur-rpc/"+keyFor(50+i)+".json", []byte("{bad"), 0o600)
		}
		before := snapshotTree(t, root)
		ce := requireErrorCode(t, mustVerifyErr(t, root, Limits{MaxScanEntries: 2}), codeCacheCorrupt)
		assertSameTree(t, "incomplete scan", root, before)
		if !ce.IncompleteScan || ce.ScanLimit != 2 {
			t.Fatalf("incomplete error fields: %+v", ce)
		}
		if ce.Findings == nil {
			t.Fatalf("findings must be empty non-nil detail array")
		}
	})
	t.Run("depth limit", func(t *testing.T) {
		root := newCacheRoot(t)
		ensureDirs(t, root, "entries/aur-rpc")
		writeEntryBytes(t, root, "entries/aur-rpc/"+keyFor(60)+".json", []byte("{bad"), 0o600)
		ce := requireErrorCode(t, mustVerifyErr(t, root, Limits{MaxScanDepth: 2}), codeCacheCorrupt)
		if !ce.IncompleteScan {
			t.Fatalf("expected incomplete depth: %+v", ce)
		}
	})
	t.Run("read limit entry", func(t *testing.T) {
		root := newCacheRoot(t)
		digest := keyFor(61)
		writeBlobContent(t, root, digest, validSnapshotBytes(t), 0o400)
		writeNewEntry(t, root, testEntry(keyFor(62), digest, int64(len(validSnapshotBytes(t))), testNow))
		before := snapshotTree(t, root)
		ce := requireErrorCode(t, mustVerifyErr(t, root, Limits{MaxReadBytes: 16}), codeCacheCorrupt)
		assertSameTree(t, "read limit", root, before)
		if !ce.IncompleteScan || ce.ScanLimit != LifecycleMaxScanEntries {
			t.Fatalf("read limit fields: %+v", ce)
		}
	})
	t.Run("read limit blob", func(t *testing.T) {
		root := newCacheRoot(t)
		writeBlob(t, root, make([]byte, 100))
		ce := requireErrorCode(t, mustVerifyErr(t, root, Limits{MaxReadBytes: 50}), codeCacheCorrupt)
		if !ce.IncompleteScan || ce.CheckedBlobs != 0 {
			t.Fatalf("blob read limit fields: %+v", ce)
		}
	})
}

func TestVerifyUnsafeRootAndInternalLock(t *testing.T) {
	t.Run("unsafe root", func(t *testing.T) {
		root := newCacheRoot(t)
		if err := os.Chmod(root, 0o755); err != nil {
			t.Fatal(err)
		}
		_, err := Verify(context.Background(), root, Limits{})
		requireErrorCode(t, err, codeEnvironmentPermission)
	})
	t.Run("unsafe lock symlink is finding", func(t *testing.T) {
		root := newCacheRoot(t)
		target := filepath.Join(t.TempDir(), "target")
		writeRawFile(t, target, []byte("x"), 0o600)
		makeSymlink(t, target, filepath.Join(root, ".lock"))
		before := snapshotTree(t, root)
		_, err := Verify(context.Background(), root, Limits{})
		ce := requireErrorCode(t, err, codeCacheCorrupt)
		requireFinding(t, ce.Findings, findingUnsafeSymlink, ".lock")
		assertSameTree(t, "unsafe lock verify", root, before)
	})
	t.Run("unsafe lock wrong mode is finding", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("x"), 0o644)
		_, err := Verify(context.Background(), root, Limits{})
		ce := requireErrorCode(t, err, codeCacheCorrupt)
		requireFinding(t, ce.Findings, findingLayoutUnsafe, ".lock")
	})
	t.Run("safe lock unchanged", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock bytes\n"), 0o600)
		before := snapshotTree(t, root)
		if _, err := Verify(context.Background(), root, Limits{}); err != nil {
			t.Fatalf("safe lock verify: %v", err)
		}
		assertSameTree(t, "safe lock", root, before)
	})
}

func TestVerifySanitizedPathsAndSanitizer(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"entries/aur-rpc/a%20b.json", "entries/aur-rpc/a%2520b.json"},
		{"./../x\x1b[31m\n.json", "%2E/%2E%2E/x%1B%5B31m%0A.json"},
		{"a b", "a%20b"},
		{"safe-._~", "safe-._~"},
	}
	for _, tc := range cases {
		if got := sanitizeFindingPath(tc.in); got != tc.want {
			t.Errorf("sanitize(%q)=%q want %q", tc.in, got, tc.want)
		}
	}
	long := make([]byte, 400)
	for i := range long {
		long[i] = 'a'
	}
	got := sanitizeFindingPath(string(long))
	if len(got) > 256 || strings.Contains(got, "%") && !validPercentEncoding(got) {
		t.Fatalf("long sanitized path invalid: len=%d", len(got))
	}
	// Path with untrusted control/ANSI filename under entries/aur-rpc.
	root := newCacheRoot(t)
	ensureDirs(t, root, "entries/aur-rpc")
	name := "bad\x1b[31m\n%.json"
	writeEntryBytes(t, root, "entries/aur-rpc/"+name, []byte("{bad"), 0o600)
	_, err := Verify(context.Background(), root, Limits{})
	ce := requireErrorCode(t, err, codeCacheCorrupt)
	if len(ce.Findings) != 1 {
		t.Fatalf("findings: %+v", ce.Findings)
	}
	f := ce.Findings[0]
	if strings.ContainsAny(f.Path, "\x00\n\r\x1b\\") || strings.HasPrefix(f.Path, "/") {
		t.Fatalf("path not sanitized: %q", f.Path)
	}
	if !strings.Contains(f.Path, "%1B") || !strings.Contains(f.Path, "%25") || !strings.Contains(f.Path, "%0A") {
		t.Fatalf("expected uppercase escapes in %q", f.Path)
	}
	if len(f.Path) > 256 {
		t.Fatalf("path too long: %d", len(f.Path))
	}
}

func validPercentEncoding(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+2 >= len(s) || !isHexUpper(s[i+1]) || !isHexUpper(s[i+2]) {
				return false
			}
		}
	}
	return true
}

func isHexUpper(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'F')
}

func TestVerifyCancellationAndIOError(t *testing.T) {
	root := newCacheRoot(t)
	ensureDirs(t, root, "entries/aur-rpc")
	writeEntryBytes(t, root, "entries/aur-rpc/"+keyFor(70)+".json", []byte("{}"), 0o600)
	before := snapshotTree(t, root)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Verify(ctx, root, Limits{})
	requireErrorCode(t, err, codeCancelled)
	assertSameTree(t, "cancelled verify", root, before)

	base := cache.DefaultFSOps()
	ops := failOpenAt(&base, keyFor(70)+".json", errors.New("injected read fault"), 0)
	_, err = Verify(context.Background(), root, Limits{FSOps: ops})
	requireErrorCode(t, err, codeIOError)
	assertSameTree(t, "io fault verify", root, before)

	// Mid-scan cancel through FSOps trace on openat.
	ctx2, cancel2 := context.WithCancel(context.Background())
	ops2 := cache.DefaultFSOps()
	orig := ops2.OpenAt
	seen := 0
	ops2.OpenAt = func(dirfd int, name string, flags int, mode uint32) (int, error) {
		seen++
		if seen == 2 {
			cancel2()
		}
		return orig(dirfd, name, flags, mode)
	}
	_, err = Verify(ctx2, root, Limits{FSOps: &ops2})
	requireErrorCode(t, err, codeCancelled)
	assertSameTree(t, "mid-cancel verify", root, before)
}

func TestVerifyZeroWriteAndTimeUntouched(t *testing.T) {
	root := newCacheRoot(t)
	ensureDirs(t, root, "entries/aur-rpc", "tmp", "quarantine")
	content := validSnapshotBytes(t)
	digest, _ := writeBlob(t, root, content)
	writeNewEntry(t, root, testEntry(keyFor(80), digest, int64(len(content)), testNow))
	before := snapshotTree(t, root)
	if _, err := Verify(context.Background(), root, Limits{}); err != nil {
		t.Fatalf("verify clean: %v", err)
	}
	assertSameTree(t, "verify zero write", root, before)
	time.Sleep(0)
}
