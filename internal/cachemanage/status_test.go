package cachemanage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pscku/internal/cache"
	"pscku/internal/cacheentry"
)

func TestStatusAbsentIsZeroWrite(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "cache", "pscku", "v1")
	before := snapshotTree(t, base)
	rep, err := Status(context.Background(), root, Limits{})
	if err != nil {
		t.Fatalf("Status absent: %v", err)
	}
	if rep.Exists || rep.Truncated || rep.ScannedEntries != 0 || rep.ScanLimit != LifecycleMaxScanEntries {
		t.Fatalf("absent report fields: %+v", rep)
	}
	cl := rep.Classes.AURRPC
	if cl.CapBytes != cacheentry.MetadataClassCapBytes || cl.MaxEntryBytes != cacheentry.MaxEntryBytes || cl.OverCap || cl.Entries != 0 {
		t.Fatalf("absent class: %+v", cl)
	}
	if rep.TotalFiles != 0 || rep.TotalBytes != 0 {
		t.Fatalf("absent totals: %+v", rep)
	}
	if rep.Areas != (StatusAreas{}) {
		t.Fatalf("absent areas nonzero: %+v", rep.Areas)
	}
	assertSameTree(t, "absent status", base, before)
}

func TestStatusValidLegacyInvalidCounters(t *testing.T) {
	root := newCacheRoot(t)
	ensureDirs(t, root, "entries/aur-rpc", "entries", "tmp", "locks")

	// Shared blob referenced by two metadata-valid new entries. Status does
	// not hash or parse snapshot content.
	digest, _ := writeBlob(t, root, []byte("not a valid snapshot"))
	baseTime := testNow.Add(-time.Hour)
	k1, k2, k3 := keyFor(1), keyFor(2), keyFor(3)
	rel1 := writeNewEntry(t, root, testEntry(k1, digest, 15, baseTime))
	rel2 := writeNewEntry(t, root, testEntry(k2, digest, 15, baseTime.Add(time.Minute)))
	// Invalid new entry: malformed JSON but structurally canonical name.
	rel3 := "entries/aur-rpc/" + k3 + ".json"
	badData := []byte("{not json")
	writeRawFile(t, filepath.Join(root, filepath.FromSlash(rel3)), badData, 0o600)
	// Legacy entry under entries/ (counted in areas, not class entries).
	legacyDigest, _ := writeBlob(t, root, []byte("legacy content"))
	legacyRel := writeLegacyEntry(t, root, "legacy-name", "legacy-key_1", legacyDigest, 14, "2029-12-31T23:59:59.123456789-01:00")
	// Missing referenced blob for a metadata-valid new entry.
	k4 := keyFor(4)
	missingDigest := "ff" + keyFor(9)[2:]
	writeNewEntry(t, root, testEntry(k4, missingDigest, 10, baseTime))
	// Unsafe blob (mode 0600) counts as missing for another valid entry.
	unsafeDigest, _ := writeBlob(t, root, []byte("unsafe blob"))
	if err := os.Chmod(filepath.Join(root, filepath.FromSlash(blobRel(unsafeDigest))), 0o600); err != nil {
		t.Fatal(err)
	}
	k5 := keyFor(5)
	rel5 := writeNewEntry(t, root, testEntry(k5, unsafeDigest, 11, baseTime))
	rel4 := "entries/aur-rpc/" + k4 + ".json"

	// Read entry record lengths for expected entry_bytes.
	entryBytes := int64(0)
	for _, rel := range []string{rel1, rel2, rel4, rel5} {
		st, statErr := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
		if statErr != nil {
			t.Fatal(statErr)
		}
		entryBytes += st.Size()
	}
	_ = legacyRel

	before := snapshotTree(t, root)
	rep, err := Status(context.Background(), root, Limits{})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	assertSameTree(t, "status present", root, before)
	cl := rep.Classes.AURRPC
	if !rep.Exists || rep.Truncated {
		t.Fatalf("report exists/truncated: %+v", rep)
	}
	if cl.Entries != 5 || cl.ValidEntries != 4 || cl.InvalidEntries != 1 {
		t.Fatalf("entry counters: %+v", cl)
	}
	if cl.EntryBytes != entryBytes {
		t.Fatalf("entry_bytes=%d want %d", cl.EntryBytes, entryBytes)
	}
	if cl.ReferencedBlobs != 1 {
		t.Fatalf("referenced_blobs=%d want 1 (unique shared)", cl.ReferencedBlobs)
	}
	if cl.ReferencedBlobBytes != int64(len("not a valid snapshot")) {
		t.Fatalf("referenced_blob_bytes=%d", cl.ReferencedBlobBytes)
	}
	if cl.MissingBlobs != 2 {
		t.Fatalf("missing_blobs=%d want 2", cl.MissingBlobs)
	}
	wantTotal := entryBytes + cl.ReferencedBlobBytes
	if cl.TotalBytes != wantTotal || cl.OverCap != (wantTotal > cacheentry.MetadataClassCapBytes) {
		t.Fatalf("class total/overcap: %+v", cl)
	}
	if cl.CapBytes != cacheentry.MetadataClassCapBytes || cl.MaxEntryBytes != cacheentry.MaxEntryBytes {
		t.Fatalf("class constants: %+v", cl)
	}
	// Areas: blobs has 3 regular files (valid shared, legacy blob, unsafe blob).
	if rep.Areas.Blobs.Files != 3 {
		t.Fatalf("blobs area files=%d want 3", rep.Areas.Blobs.Files)
	}
	// entries has rel1, rel2, rel3, rel4, rel5, legacy = 6 regular files.
	if rep.Areas.Entries.Files != 6 {
		t.Fatalf("entries area files=%d want 6", rep.Areas.Entries.Files)
	}
	// No .lock was created.
	if _, err := os.Lstat(filepath.Join(root, ".lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(".lock should not exist: %v", err)
	}
}

func TestStatusAreasDedupSymlinkAndHardlink(t *testing.T) {
	root := newCacheRoot(t)
	ensureDirs(t, root, "blobs/sha256", "tmp", "entries/aur-rpc")
	digest, blobPath := writeBlob(t, root, []byte("shared blob content"))
	// Hard link the blob into tmp; traversal order visits blobs before tmp.
	makeHardlink(t, filepath.Join(root, filepath.FromSlash(blobPath)), filepath.Join(root, "tmp", "hardlink-copy"))
	// Symlinks are never followed or counted in areas.
	makeSymlink(t, "/etc/passwd", filepath.Join(root, "tmp", "pscku-tmp-"+keyFor(7)[:32]))
	makeSymlink(t, filepath.Join(root, "blobs"), filepath.Join(root, "entries", "aur-rpc", keyFor(1)+".json"))
	// Invalid entry (symlink) counts as entries=1 invalid=1.
	// Unknown top-level regular file counts in other.
	writeRawFile(t, filepath.Join(root, "usage.json"), []byte("{}"), 0o600)
	writeRawFile(t, filepath.Join(root, "extra.bin"), []byte("abc"), 0o600)
	_ = digest

	before := snapshotTree(t, root)
	rep, err := Status(context.Background(), root, Limits{})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	assertSameTree(t, "status symlink/hardlink", root, before)
	cl := rep.Classes.AURRPC
	if cl.Entries != 1 || cl.ValidEntries != 0 || cl.InvalidEntries != 1 {
		t.Fatalf("symlink entry counters: %+v", cl)
	}
	if rep.Areas.Blobs.Files != 1 || rep.Areas.Tmp.Files != 0 {
		t.Fatalf("hardlink dedup areas: %+v", rep.Areas)
	}
	if rep.Areas.Other.Files != 2 {
		t.Fatalf("other area files=%d want 2", rep.Areas.Other.Files)
	}
	// Total unique regular files: blob + usage.json + extra.bin = 3.
	if rep.TotalFiles != 3 {
		t.Fatalf("total_files=%d want 3", rep.TotalFiles)
	}
	if rep.TotalBytes != int64(len("shared blob content"))+2+3 {
		t.Fatalf("total_bytes=%d", rep.TotalBytes)
	}
}

func TestStatusOverCapWithSparseBlobs(t *testing.T) {
	root := newCacheRoot(t)
	ensureDirs(t, root, "entries/aur-rpc", "blobs/sha256")
	blobSize := int64(8000000)
	for i := 0; i < 34; i++ {
		key := keyFor(100 + i)
		digest := fmt64(i)
		dir := filepath.Join(root, "blobs", "sha256", digest[:2])
		mkdirPrivate(t, dir)
		p := filepath.Join(dir, digest[2:])
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o400)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(blobSize); err != nil {
			f.Close()
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o400); err != nil {
			t.Fatal(err)
		}
		writeNewEntry(t, root, testEntry(key, digest, blobSize, testNow))
	}
	rep, err := Status(context.Background(), root, Limits{})
	if err != nil {
		t.Fatalf("Status overcap: %v", err)
	}
	cl := rep.Classes.AURRPC
	if cl.Entries != 34 || cl.ValidEntries != 34 || cl.InvalidEntries != 0 {
		t.Fatalf("overcap entries: %+v", cl)
	}
	if cl.ReferencedBlobs != 34 || cl.ReferencedBlobBytes != 34*blobSize {
		t.Fatalf("overcap referenced: %+v", cl)
	}
	if !cl.OverCap || cl.TotalBytes <= cacheentry.MetadataClassCapBytes {
		t.Fatalf("overcap not flagged: %+v", cl)
	}
}

func fmt64(i int) string {
	// deterministic 64-lowerhex distinct digest per i
	return keyFor(1000 + i)
}

func TestStatusTruncatedLimits(t *testing.T) {
	root := newCacheRoot(t)
	ensureDirs(t, root, "tmp")
	for i := 0; i < 5; i++ {
		writeRawFile(t, filepath.Join(root, "tmp", "f"+string(rune('a'+i))), []byte("x"), 0o600)
	}
	before := snapshotTree(t, root)
	rep, err := Status(context.Background(), root, Limits{MaxScanEntries: 3})
	if err != nil {
		t.Fatalf("Status truncated: %v", err)
	}
	assertSameTree(t, "truncated status", root, before)
	if !rep.Truncated {
		t.Fatalf("expected truncated=true: %+v", rep)
	}
	if rep.ScannedEntries != 3 {
		t.Fatalf("scanned_entries=%d want 3", rep.ScannedEntries)
	}
	if rep.ScanLimit != 3 {
		t.Fatalf("scan_limit=%d want injected 3", rep.ScanLimit)
	}

	// Depth limit: root(0)/tmp(1)/a(2)/b(3) with max depth 2.
	root2 := newCacheRoot(t)
	mkdirPrivate(t, filepath.Join(root2, "tmp", "a", "b"))
	writeRawFile(t, filepath.Join(root2, "tmp", "a", "b", "leaf"), []byte("x"), 0o600)
	rep2, err := Status(context.Background(), root2, Limits{MaxScanDepth: 2})
	if err != nil {
		t.Fatalf("Status depth: %v", err)
	}
	if !rep2.Truncated {
		t.Fatalf("expected depth truncated: %+v", rep2)
	}
	if rep2.ScannedEntries > 4 {
		t.Fatalf("depth truncated scanned too many: %d", rep2.ScannedEntries)
	}
}

func TestStatusUnsafeLayoutFailsClosed(t *testing.T) {
	t.Run("unsafe root mode", func(t *testing.T) {
		root := newCacheRoot(t)
		if err := os.Chmod(root, 0o755); err != nil {
			t.Fatal(err)
		}
		before := snapshotTree(t, root)
		_, err := Status(context.Background(), root, Limits{})
		requireErrorCode(t, err, codeEnvironmentPermission)
		assertSameTree(t, "unsafe root", root, before)
	})
	t.Run("unsafe known dir", func(t *testing.T) {
		root := newCacheRoot(t)
		mkdirPrivate(t, filepath.Join(root, "tmp"))
		if err := os.Chmod(filepath.Join(root, "tmp"), 0o755); err != nil {
			t.Fatal(err)
		}
		before := snapshotTree(t, root)
		_, err := Status(context.Background(), root, Limits{})
		ce := requireErrorCode(t, err, codeEnvironmentPermission)
		if ce.Operation != opStatus {
			t.Fatalf("operation=%q want %q", ce.Operation, opStatus)
		}
		assertSameTree(t, "unsafe dir", root, before)
	})
	t.Run("symlink aur-rpc", func(t *testing.T) {
		root := newCacheRoot(t)
		mkdirPrivate(t, filepath.Join(root, "entries"))
		makeSymlink(t, filepath.Join(root, "tmp"), filepath.Join(root, "entries", "aur-rpc"))
		_, err := Status(context.Background(), root, Limits{})
		requireErrorCode(t, err, codeEnvironmentPermission)
	})
	t.Run("unsafe lock", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("x"), 0o644)
		before := snapshotTree(t, root)
		_, err := Status(context.Background(), root, Limits{})
		requireErrorCode(t, err, codeEnvironmentPermission)
		assertSameTree(t, "unsafe lock", root, before)
	})
	t.Run("root symlink", func(t *testing.T) {
		base := t.TempDir()
		realRoot := filepath.Join(base, "real")
		mkdirPrivate(t, realRoot)
		link := filepath.Join(base, "cache", "pscku", "v1")
		mkdirPrivate(t, filepath.Dir(link))
		makeSymlink(t, realRoot, link)
		_, err := Status(context.Background(), link, Limits{})
		requireErrorCode(t, err, codeEnvironmentPermission)
	})
}

func TestStatusExistingLockSharedOnly(t *testing.T) {
	root := newCacheRoot(t)
	lockPath := filepath.Join(root, ".lock")
	writeRawFile(t, lockPath, []byte("lock sentinel\n"), 0o600)
	before := snapshotTree(t, root)
	rep, err := Status(context.Background(), root, Limits{})
	if err != nil {
		t.Fatalf("Status with lock: %v", err)
	}
	if !rep.Exists {
		t.Fatalf("expected exists true")
	}
	assertSameTree(t, "existing lock", root, before)
	// Areas locks includes root .lock regular file.
	if rep.Areas.Locks.Files != 1 {
		t.Fatalf("locks area files=%d want 1", rep.Areas.Locks.Files)
	}
}

func TestStatusCancellationAndFSOpsReadError(t *testing.T) {
	root := newCacheRoot(t)
	ensureDirs(t, root, "entries/aur-rpc")
	digest, _ := writeBlob(t, root, validSnapshotBytes(t))
	writeNewEntry(t, root, testEntry(keyFor(1), digest, int64(len(validSnapshotBytes(t))), testNow))
	before := snapshotTree(t, root)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Status(ctx, root, Limits{})
	requireErrorCode(t, err, codeCancelled)
	assertSameTree(t, "cancelled status", root, before)

	base := cache.DefaultFSOps()
	ops := failOpenAt(&base, keyFor(1)+".json", errors.New("injected open failure"), 0)
	// First OpenAt on entry name could be O_PATH lstat; both should error io.
	_, err = Status(context.Background(), root, Limits{FSOps: ops})
	requireErrorCode(t, err, codeIOError)
	assertSameTree(t, "fault status", root, before)
}
