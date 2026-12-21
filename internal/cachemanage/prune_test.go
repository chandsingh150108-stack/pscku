package cachemanage

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"pscku/internal/cache"
	"pscku/internal/cacheentry"
	"pscku/internal/locks"
)

type pruneFixture struct {
	root      string
	stateRoot string
	summary   PruneSummary
	removed   []string          // relative paths expected removed
	kept      map[string]string // rel path -> expected content (or "" for dirs/symlinks)
	statePin  string
}

func mkfifoPath(t *testing.T, path string) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatalf("mkfifo %s: %v", path, err)
	}
}

func buildPruneFixture(t *testing.T) pruneFixture {
	t.Helper()
	root := newCacheRoot(t)
	stateRoot := filepath.Join(t.TempDir(), "state", "pscku", "v1")
	ensureDirs(t, root, "blobs/sha256", "entries/aur-rpc", "tmp", "quarantine", "locks", "workspaces", "git")

	fx := pruneFixture{root: root, stateRoot: stateRoot, kept: map[string]string{}}
	keep := func(rel, content string) { fx.kept[rel] = content }
	removed := func(rel string) { fx.removed = append(fx.removed, rel) }

	// Existing cache lock/usage/unknown/workspaces/git/locks are preserved.
	writeRawFile(t, filepath.Join(root, ".lock"), []byte("existing lock\n"), 0o600)
	keep(".lock", "existing lock\n")
	writeRawFile(t, filepath.Join(root, "usage.json"), []byte("{usage}"), 0o600)
	keep("usage.json", "{usage}")
	writeRawFile(t, filepath.Join(root, "keep.me"), []byte("unknown"), 0o600)
	keep("keep.me", "unknown")
	writeRawFile(t, filepath.Join(root, "workspaces", "ws"), []byte("ws"), 0o600)
	keep("workspaces/ws", "ws")
	writeRawFile(t, filepath.Join(root, "git", "g"), []byte("git"), 0o600)
	keep("git/g", "git")
	writeRawFile(t, filepath.Join(root, "locks", "entry-abc.lock"), []byte("lockfile"), 0o600)
	keep("locks/entry-abc.lock", "lockfile")

	// ---- tmp fixture ----
	tmpLogo := "pscku-tmp-"
	h := func(ch byte, n int) string { return strings.Repeat(string([]byte{ch}), n) }
	tmpRegular := tmpLogo + h('a', 32)
	writeRawFile(t, filepath.Join(root, "tmp", tmpRegular), []byte("temp-data"), 0o600)
	removed("tmp/" + tmpRegular)
	fx.summary.TempFiles++
	fx.summary.TempBytes += int64(len("temp-data"))

	outside := filepath.Join(t.TempDir(), "outside-target")
	writeRawFile(t, outside, []byte("outside"), 0o600)
	tmpSymlink := tmpLogo + h('b', 32)
	makeSymlink(t, outside, filepath.Join(root, "tmp", tmpSymlink))
	removed("tmp/" + tmpSymlink)
	fx.summary.TempFiles++

	writeRawFile(t, filepath.Join(root, "tmp", "db.lck"), []byte("db"), 0o600)
	keep("tmp/db.lck", "db")
	writeRawFile(t, filepath.Join(root, "tmp", "unknown.tmp"), []byte("u"), 0o600)
	keep("tmp/unknown.tmp", "u")

	tmpDir := tmpLogo + h('c', 32)
	tmpChildFile := tmpLogo + h('d', 32)
	tmpChildDir := tmpLogo + h('e', 32)
	tmpChildDeeper := tmpLogo + h('f', 32)
	mkdirPrivate(t, filepath.Join(root, "tmp", tmpDir, tmpChildDir))
	writeRawFile(t, filepath.Join(root, "tmp", tmpDir, tmpChildFile), []byte("inner"), 0o600)
	writeRawFile(t, filepath.Join(root, "tmp", tmpDir, tmpChildDir, tmpChildDeeper), []byte("deep"), 0o600)
	removed("tmp/" + tmpDir + "/" + tmpChildFile)
	removed("tmp/" + tmpDir + "/" + tmpChildDir + "/" + tmpChildDeeper)
	removed("tmp/" + tmpDir + "/" + tmpChildDir)
	removed("tmp/" + tmpDir)
	fx.summary.TempFiles++
	fx.summary.TempBytes += int64(len("inner") + len("deep"))

	// Preserved dirs: unknown child, unsafe mode, db.lck sentinel.
	tmpUnknownDir := tmpLogo + h('1', 32)
	writeRawFile(t, filepath.Join(root, "tmp", tmpUnknownDir, "unknown-child"), []byte("u"), 0o600)
	keep("tmp/"+tmpUnknownDir+"/unknown-child", "u")
	tmpUnsafeDir := tmpLogo + h('2', 32)
	mkdirPrivate(t, filepath.Join(root, "tmp", tmpUnsafeDir))
	writeRawFile(t, filepath.Join(root, "tmp", tmpUnsafeDir, tmpLogo+h('3', 32)), []byte("x"), 0o600)
	if err := os.Chmod(filepath.Join(root, "tmp", tmpUnsafeDir), 0o755); err != nil {
		t.Fatal(err)
	}
	keep("tmp/"+tmpUnsafeDir+"/"+tmpLogo+h('3', 32), "x")
	tmpDbDir := tmpLogo + h('4', 32)
	writeRawFile(t, filepath.Join(root, "tmp", tmpDbDir, "db.lck"), []byte("db2"), 0o600)
	keep("tmp/"+tmpDbDir+"/db.lck", "db2")

	tmpFifo := tmpLogo + h('5', 32)
	mkfifoPath(t, filepath.Join(root, "tmp", tmpFifo))
	removed("tmp/" + tmpFifo)
	fx.summary.TempFiles++

	// ---- quarantine fixture ----
	qCache := "q-0123456789ab-1234567890-abcd"
	writeRawFile(t, filepath.Join(root, "quarantine", qCache), []byte("quar"), 0o600)
	removed("quarantine/" + qCache)
	fx.summary.QuarantineEntries++
	fx.summary.QuarantineBytes += int64(len("quar"))

	qRepairSymlink := "q-0123456789abcdef"
	makeSymlink(t, outside, filepath.Join(root, "quarantine", qRepairSymlink))
	removed("quarantine/" + qRepairSymlink)
	fx.summary.QuarantineEntries++

	qDir := "q-aaaaaaaaaaaa-99999999999999999999-ffff"
	mkdirPrivate(t, filepath.Join(root, "quarantine", qDir, "itemdir"))
	writeRawFile(t, filepath.Join(root, "quarantine", qDir, "reason.json"), []byte("{}"), 0o600)
	writeRawFile(t, filepath.Join(root, "quarantine", qDir, "itemdir", "item"), []byte("abc"), 0o600)
	removed("quarantine/" + qDir + "/reason.json")
	removed("quarantine/" + qDir + "/itemdir/item")
	removed("quarantine/" + qDir + "/itemdir")
	removed("quarantine/" + qDir)
	fx.summary.QuarantineEntries++
	fx.summary.QuarantineBytes += int64(len("{}") + len("abc"))

	qOtherRepair := "q-bbbbbbbbbbbbbbbb"
	writeRawFile(t, filepath.Join(root, "quarantine", qOtherRepair), []byte("xy"), 0o600)
	removed("quarantine/" + qOtherRepair)
	fx.summary.QuarantineEntries++
	fx.summary.QuarantineBytes += int64(len("xy"))

	qUnsafeDir := "q-cccccccccccccccc"
	mkdirPrivate(t, filepath.Join(root, "quarantine", qUnsafeDir))
	writeRawFile(t, filepath.Join(root, "quarantine", qUnsafeDir, "payload"), []byte("p"), 0o600)
	if err := os.Chmod(filepath.Join(root, "quarantine", qUnsafeDir), 0o755); err != nil {
		t.Fatal(err)
	}
	keep("quarantine/"+qUnsafeDir+"/payload", "p")
	writeRawFile(t, filepath.Join(root, "quarantine", "keep-quarantine"), []byte("k"), 0o600)
	keep("quarantine/keep-quarantine", "k")
	writeRawFile(t, filepath.Join(root, "quarantine", "q-xxxx"), []byte("k"), 0o600)
	keep("quarantine/q-xxxx", "k")

	// ---- entries / blobs fixture ----
	snap1 := validSnapshotBytes(t)
	B1, blobRel1 := writeBlob(t, root, snap1)
	keep(blobRel1, string(snap1))
	k1, k2 := keyFor(1), keyFor(2)
	rel1 := writeNewEntry(t, root, testEntry(k1, B1, int64(len(snap1)), testNow.Add(-3*time.Hour)))
	rel2 := writeNewEntry(t, root, testEntry(k2, B1, int64(len(snap1)), testNow.Add(-2*time.Hour)))
	keep(rel1, "")

	legacyBlobContent := []byte("legacy-valid-blob")
	B2, blobRel2 := writeBlob(t, root, legacyBlobContent)
	keep(blobRel2, string(legacyBlobContent))
	relLegacyValid := writeLegacyEntry(t, root, "legacy-valid", "legacy-key", B2, int64(len(legacyBlobContent)), "2029-01-01T00:00:00+02:00")
	keep(relLegacyValid, "")

	// Corrupt new entry invalid JSON.
	k3 := keyFor(3)
	rel3 := "entries/aur-rpc/" + k3 + ".json"
	badJSON := []byte("{bad")
	writeEntryBytes(t, root, rel3, badJSON, 0o600)
	removed(rel3)
	fx.summary.CorruptEntries++
	fx.summary.CorruptEntryBytes += int64(len(badJSON))

	// Corrupt new entry metadata valid but blob missing.
	k4 := keyFor(4)
	rel4 := "entries/aur-rpc/" + k4 + ".json"
	missingDigest := "ee" + keyFor(4)[2:]
	data4, err := cacheentry.EncodeEntry(testEntry(k4, missingDigest, 10, testNow))
	if err != nil {
		t.Fatal(err)
	}
	writeEntryBytes(t, root, rel4, data4, 0o600)
	removed(rel4)
	fx.summary.CorruptEntries++
	fx.summary.CorruptEntryBytes += int64(len(data4))

	// Corrupt new entry: blob size mismatch; blob becomes orphan.
	B3Content := []byte("size-mismatch-blob")
	B3 := sha256Hex(B3Content)
	blobRel3 := writeBlobContent(t, root, B3, B3Content, 0o400)
	k5 := keyFor(5)
	rel5 := "entries/aur-rpc/" + k5 + ".json"
	data5, err := cacheentry.EncodeEntry(testEntry(k5, B3, 3, testNow))
	if err != nil {
		t.Fatal(err)
	}
	writeEntryBytes(t, root, rel5, data5, 0o600)
	removed(rel5)
	fx.summary.CorruptEntries++
	fx.summary.CorruptEntryBytes += int64(len(data5))
	removed(blobRel3)
	fx.summary.OrphanBlobs++
	fx.summary.OrphanBlobBytes += int64(len(B3Content))

	// Corrupt new entry: bad snapshot; blob becomes orphan.
	B4Content := []byte("not a snapshot")
	B4 := sha256Hex(B4Content)
	blobRel4 := writeBlobContent(t, root, B4, B4Content, 0o400)
	k6 := keyFor(6)
	rel6 := "entries/aur-rpc/" + k6 + ".json"
	data6, err := cacheentry.EncodeEntry(testEntry(k6, B4, int64(len(B4Content)), testNow))
	if err != nil {
		t.Fatal(err)
	}
	writeEntryBytes(t, root, rel6, data6, 0o600)
	removed(rel6)
	fx.summary.CorruptEntries++
	fx.summary.CorruptEntryBytes += int64(len(data6))
	removed(blobRel4)
	fx.summary.OrphanBlobs++
	fx.summary.OrphanBlobBytes += int64(len(B4Content))

	// Corrupt legacy invalid JSON + missing blob.
	legacyBadData := []byte("{badlegacy")
	writeEntryBytes(t, root, "entries/legacy-bad.json", legacyBadData, 0o600)
	removed("entries/legacy-bad.json")
	fx.summary.CorruptEntries++
	fx.summary.CorruptEntryBytes += int64(len(legacyBadData))
	relLegacyMissing := writeLegacyEntry(t, root, "legacy-missing", "legacy-key", "dd"+keyFor(4)[2:], 5, "")
	removed(relLegacyMissing)
	fx.summary.CorruptEntries++
	fx.summary.CorruptEntryBytes += int64(len(mustReadFile(t, filepath.Join(root, filepath.FromSlash(relLegacyMissing)))))

	// Symlink at recognized new entry path is unlinked itself; target kept.
	entryTarget := filepath.Join(t.TempDir(), "entry-target")
	writeRawFile(t, entryTarget, []byte("target"), 0o600)
	k7 := keyFor(7)
	rel7 := "entries/aur-rpc/" + k7 + ".json"
	makeSymlink(t, entryTarget, filepath.Join(root, filepath.FromSlash(rel7)))
	removed(rel7)
	fx.summary.CorruptEntries++

	// Empty dir at recognized legacy path is removed; non-empty preserved.
	mkdirPrivate(t, filepath.Join(root, "entries", "emptydir.json"))
	removed("entries/emptydir.json")
	fx.summary.CorruptEntries++
	writeRawFile(t, filepath.Join(root, "entries", "nonempty.json", "keep"), []byte("n"), 0o600)
	keep("entries/nonempty.json/keep", "n")
	// Unsafe-mode regular legacy entry preserved.
	writeRawFile(t, filepath.Join(root, "entries", "unsafe-mode.json"), []byte("{}"), 0o644)
	keep("entries/unsafe-mode.json", "{}")
	// Unknown names preserved.
	writeRawFile(t, filepath.Join(root, "entries", "keep.txt"), []byte("k"), 0o600)
	keep("entries/keep.txt", "k")
	writeRawFile(t, filepath.Join(root, "entries", "aur-rpc", "unknown-name.txt"), []byte("u"), 0o600)
	keep("entries/aur-rpc/unknown-name.txt", "u")

	// Unreferenced orphan blob (removed) and state-protected safe/unsafe blobs.
	orphanContent := []byte("orphan-A")
	orphanDigest := sha256Hex(orphanContent)
	orphanRel := writeBlobContent(t, root, orphanDigest, orphanContent, 0o400)
	removed(orphanRel)
	fx.summary.OrphanBlobs++
	fx.summary.OrphanBlobBytes += int64(len(orphanContent))

	protectedContent := []byte("protected-orphan")
	protectedDigest := sha256Hex(protectedContent)
	protectedRel := writeBlobContent(t, root, protectedDigest, protectedContent, 0o400)
	keep(protectedRel, string(protectedContent))
	fx.summary.ProtectedBlobs++

	unsafeContent := []byte("unsafe-blob")
	unsafeDigest := sha256Hex(unsafeContent)
	unsafeRel := writeBlobContent(t, root, unsafeDigest, unsafeContent, 0o600)
	keep(unsafeRel, string(unsafeContent))

	// Protected pins: safe protected orphan, unsafe blob, and a live referenced
	// blob (referenced blobs are not candidates and not counted).
	writeStatePin(t, stateRoot, testNow, protectedDigest, unsafeDigest, B1, B2)
	fx.statePin = protectedDigest

	// Remaining live AUR class accounting: entries k1,k2 share B1.
	rec1Len := int64(len(mustReadFile(t, filepath.Join(root, filepath.FromSlash(rel1)))))
	rec2Len := int64(len(mustReadFile(t, filepath.Join(root, filepath.FromSlash(rel2)))))
	fx.summary.RemainingAUREntries = 2
	fx.summary.RemainingAURBytes = rec1Len + rec2Len + int64(len(snap1))
	fx.summary.RemainingAUROverCap = fx.summary.RemainingAURBytes > cacheentry.MetadataClassCapBytes

	fx.kept[rel2] = ""
	// keep rel1/rel2 files content not asserted precisely; use empty marker.
	sort.Strings(fx.removed)
	return fx
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func assertKeptEntries(t *testing.T, fx pruneFixture) {
	t.Helper()
	for rel, content := range fx.kept {
		p := filepath.Join(fx.root, filepath.FromSlash(rel))
		info, err := os.Lstat(p)
		if err != nil {
			t.Errorf("preserved path %s missing: %v", rel, err)
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if info.IsDir() {
			continue
		}
		if content != "" {
			got, rerr := os.ReadFile(p)
			if rerr != nil {
				t.Errorf("read preserved %s: %v", rel, rerr)
				continue
			}
			if string(got) != content {
				t.Errorf("preserved %s content changed: %q want %q", rel, got, content)
			}
		}
	}
}

func sortedDiff(a, b []string) []string {
	seen := map[string]bool{}
	for _, x := range a {
		seen[x] = true
	}
	var out []string
	for _, x := range b {
		if !seen[x] {
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

func absentStateRoot(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "state-absent")
}

func TestPreviewPruneAbsentSkipsStateAndWritesNothing(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "cache", "pscku", "v1")
	// Corrupt state must not be read when cache root is absent.
	stateRoot := filepath.Join(base, "state", "pscku", "v1")
	writeRawFile(t, filepath.Join(stateRoot, "pins", "bad.json"), []byte("{bad"), 0o600)
	beforeBase := snapshotTree(t, base)
	prev, err := PreviewPrune(context.Background(), root, stateRoot, testNow, Limits{})
	if err != nil {
		t.Fatalf("PreviewPrune absent: %v", err)
	}
	if prev == nil || prev.Exists || prev.Summary != (PruneSummary{}) || len(prev.plan) != 0 {
		t.Fatalf("absent preview: %+v", prev)
	}
	assertSameTree(t, "absent preview", base, beforeBase)

	// Real prune with an absent preview on an absent root returns exists false
	// and creates nothing.
	rep, err := Prune(context.Background(), root, stateRoot, testNow, Limits{}, prev)
	if err != nil {
		t.Fatalf("Prune absent: %v", err)
	}
	if rep.Exists || rep.DryRun || rep.Summary != (PruneSummary{}) {
		t.Fatalf("absent prune report: %+v", rep)
	}
	assertSameTree(t, "absent prune", base, beforeBase)
}

func TestPreviewAndRealPruneFixture(t *testing.T) {
	fx := buildPruneFixture(t)
	cacheBefore := snapshotTree(t, fx.root)
	stateBefore := snapshotTree(t, fx.stateRoot)

	prev, err := PreviewPrune(context.Background(), fx.root, fx.stateRoot, testNow, Limits{})
	if err != nil {
		t.Fatalf("PreviewPrune: %v", err)
	}
	assertSameTree(t, "preview zero-write cache", fx.root, cacheBefore)
	assertSameTree(t, "preview zero-write state", fx.stateRoot, stateBefore)
	if !prev.Exists {
		t.Fatalf("preview exists false")
	}
	if prev.Summary != fx.summary {
		t.Fatalf("preview summary mismatch:\n got %+v\nwant %+v", prev.Summary, fx.summary)
	}
	if len(prev.plan) == 0 {
		t.Fatalf("preview plan empty")
	}
	// Preview JSON must not export unexported plan items/paths.
	raw, jerr := json.Marshal(prev)
	if jerr != nil {
		t.Fatalf("marshal preview: %v", jerr)
	}
	if strings.Contains(string(raw), "plan") || strings.Contains(string(raw), "pscku-tmp") {
		t.Fatalf("preview JSON leaked plan: %s", raw)
	}
	planRemoved := make([]string, 0, len(prev.plan))
	seenPlan := map[string]bool{}
	for _, it := range prev.plan {
		if seenPlan[it.relPath] {
			t.Fatalf("duplicate plan path %s", it.relPath)
		}
		seenPlan[it.relPath] = true
		planRemoved = append(planRemoved, it.relPath)
	}
	sort.Strings(planRemoved)
	if diff := sortedDiff(planRemoved, fx.removed); len(diff) != 0 {
		t.Fatalf("plan paths mismatch\nextra=%v\nmissing=%v", diff, sortedDiff(fx.removed, planRemoved))
	}

	rep, err := Prune(context.Background(), fx.root, fx.stateRoot, testNow, Limits{}, prev)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if rep.DryRun || !rep.Exists || rep.Summary != prev.Summary {
		t.Fatalf("prune report mismatch:\n got %+v\nprev %+v", rep, prev)
	}
	assertSameTree(t, "real prune state untouched", fx.stateRoot, stateBefore)
	// Removed paths absent.
	for _, rel := range fx.removed {
		if _, lerr := os.Lstat(filepath.Join(fx.root, filepath.FromSlash(rel))); !errors.Is(lerr, os.ErrNotExist) {
			t.Errorf("expected removed %s: %v", rel, lerr)
		}
	}
	assertKeptEntries(t, fx)
	// lock was existing and must remain byte/mode identical.
	if got := mustReadFile(t, filepath.Join(fx.root, ".lock")); string(got) != "existing lock\n" {
		t.Fatalf(".lock modified: %q", got)
	}

	// Second preview/run is idempotent: zero removals, same remaining accounting.
	prev2, err := PreviewPrune(context.Background(), fx.root, fx.stateRoot, testNow, Limits{})
	if err != nil {
		t.Fatalf("second PreviewPrune: %v", err)
	}
	if len(prev2.plan) != 0 || prev2.Summary.TempFiles != 0 || prev2.Summary.QuarantineEntries != 0 ||
		prev2.Summary.CorruptEntries != 0 || prev2.Summary.OrphanBlobs != 0 ||
		prev2.Summary.EvictedAUREntries != 0 || prev2.Summary.EvictedAURBlobBytes != 0 {
		t.Fatalf("second preview not zero-removal: %+v", prev2.Summary)
	}
	if prev2.Summary.RemainingAUREntries != 2 || prev2.Summary.RemainingAURBytes != fx.summary.RemainingAURBytes {
		t.Fatalf("second remaining accounting: %+v", prev2.Summary)
	}
	rep2, err := Prune(context.Background(), fx.root, fx.stateRoot, testNow, Limits{}, prev2)
	if err != nil {
		t.Fatalf("second Prune: %v", err)
	}
	if rep2.Summary != prev2.Summary {
		t.Fatalf("second prune summary mismatch")
	}
}

func TestPreviewPruneAbsentNoLockCreationAndStateUnread(t *testing.T) {
	root := newCacheRoot(t)
	emptyState := filepath.Join(t.TempDir(), "state-missing")
	beforeRoot := snapshotTree(t, root)
	prev, err := PreviewPrune(context.Background(), root, emptyState, testNow, Limits{})
	if err != nil {
		t.Fatalf("Preview empty root: %v", err)
	}
	if !prev.Exists {
		t.Fatalf("expected exists true for existing empty root")
	}
	assertSameTree(t, "empty preview cache", root, beforeRoot)
	if _, err := os.Lstat(filepath.Join(root, ".lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preview created .lock: %v", err)
	}
	if _, err := os.Lstat(emptyState); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preview created state root: %v", err)
	}
}

func TestPruneCreatesOnlyLockInsideExistingRoot(t *testing.T) {
	root := newCacheRoot(t)
	stateRoot := filepath.Join(t.TempDir(), "state-absent")
	prev, err := PreviewPrune(context.Background(), root, stateRoot, testNow, Limits{})
	if err != nil {
		t.Fatalf("PreviewPrune empty root: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, ".lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preview must not create lock: %v", err)
	}
	if _, err := os.Lstat(stateRoot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preview must not create state root: %v", err)
	}
	rep, err := Prune(context.Background(), root, stateRoot, testNow, Limits{}, prev)
	if err != nil {
		t.Fatalf("Prune empty root: %v", err)
	}
	if !rep.Exists || rep.DryRun || rep.Summary != (PruneSummary{}) {
		t.Fatalf("Prune empty report: %+v", rep)
	}
	info, lerr := os.Lstat(filepath.Join(root, ".lock"))
	if lerr != nil {
		t.Fatalf("real prune should create .lock inside existing root: %v", lerr)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf(".lock mode=%v want regular 0600", info.Mode())
	}
	if _, err := os.Lstat(stateRoot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("real prune created state root: %v", err)
	}
	// No other files were created.
	entries, _ := os.ReadDir(root)
	if len(entries) != 1 || entries[0].Name() != ".lock" {
		t.Fatalf("unexpected root entries after empty prune: %v", entries)
	}
}

func TestPruneNilConfirmation(t *testing.T) {
	root := newCacheRoot(t)
	before := snapshotTree(t, root)
	_, err := Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, nil)
	requireErrorCode(t, err, "usage.invalid_argument")
	assertSameTree(t, "nil confirmation", root, before)
}

func TestPruneDriftAndConfirmationRules(t *testing.T) {
	// Target file for symlink replacements.
	symTarget := filepath.Join(t.TempDir(), "sym-target")
	writeRawFile(t, symTarget, []byte("TARGET"), 0o600)

	t.Run("content changed same size", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		name := "pscku-tmp-" + strings.Repeat("a", 32)
		filePath := filepath.Join(root, "tmp", name)
		writeRawFile(t, filePath, []byte("aaaa"), 0o600)
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil || len(prev.plan) != 1 {
			t.Fatalf("preview setup: prev=%+v err=%v", prev, err)
		}
		writeRawFile(t, filePath, []byte("bbbb"), 0o600)
		before := snapshotTree(t, root)
		_, err = Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, prev)
		ce := requireErrorCode(t, err, "cancelled")
		if ce.Reason != "plan_changed" || ce.Operation != opPrune {
			t.Fatalf("plan_changed error: %+v", ce)
		}
		assertSameTree(t, "plan_changed no deletion", root, before)
		if string(mustReadFile(t, filePath)) != "bbbb" {
			t.Fatalf("file changed after aborted prune")
		}
	})

	t.Run("new item appears", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		n1 := "pscku-tmp-" + strings.Repeat("a", 32)
		n2 := "pscku-tmp-" + strings.Repeat("b", 32)
		writeRawFile(t, filepath.Join(root, "tmp", n1), []byte("one"), 0o600)
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil {
			t.Fatal(err)
		}
		writeRawFile(t, filepath.Join(root, "tmp", n2), []byte("two"), 0o600)
		before := snapshotTree(t, root)
		_, err = Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, prev)
		requireErrorCode(t, err, "cancelled")
		assertSameTree(t, "new item drift", root, before)
	})

	t.Run("kind changed", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		name := "pscku-tmp-" + strings.Repeat("a", 32)
		filePath := filepath.Join(root, "tmp", name)
		writeRawFile(t, filePath, []byte("aaaa"), 0o600)
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filePath); err != nil {
			t.Fatal(err)
		}
		makeSymlink(t, symTarget, filePath)
		before := snapshotTree(t, root)
		_, err = Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, prev)
		requireErrorCode(t, err, "cancelled")
		assertSameTree(t, "kind drift", root, before)
		if string(mustReadFile(t, symTarget)) != "TARGET" {
			t.Fatalf("symlink target modified")
		}
	})

	t.Run("confirmed absent skipped", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		n1 := "pscku-tmp-" + strings.Repeat("a", 32)
		n2 := "pscku-tmp-" + strings.Repeat("b", 32)
		p1 := filepath.Join(root, "tmp", n1)
		p2 := filepath.Join(root, "tmp", n2)
		writeRawFile(t, p1, []byte("one"), 0o600)
		writeRawFile(t, p2, []byte("two-long"), 0o600)
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil || prev.Summary.TempFiles != 2 {
			t.Fatalf("preview two: %+v err=%v", prev, err)
		}
		if err := os.Remove(p2); err != nil {
			t.Fatal(err)
		}
		rep, err := Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, prev)
		if err != nil {
			t.Fatalf("confirmed absent prune: %v", err)
		}
		if rep.Summary.TempFiles != 1 || rep.Summary.TempBytes != 3 {
			t.Fatalf("actual summary after absent skip: %+v", rep.Summary)
		}
		if _, err := os.Lstat(p1); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("p1 not removed: %v", err)
		}
	})

	t.Run("cache absent after preview", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, "tmp", "pscku-tmp-"+strings.Repeat("a", 32)), []byte("x"), 0o600)
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil || prev.Summary.TempFiles != 1 {
			t.Fatalf("preview: %+v err=%v", prev, err)
		}
		stateRoot := filepath.Join(t.TempDir(), "state-absent")
		if err := os.RemoveAll(root); err != nil {
			t.Fatal(err)
		}
		rep, err := Prune(context.Background(), root, stateRoot, testNow, Limits{}, prev)
		if err != nil {
			t.Fatalf("prune absent after preview: %v", err)
		}
		if rep.Exists || rep.DryRun || rep.Summary != (PruneSummary{}) {
			t.Fatalf("absent-after-preview report: %+v", rep)
		}
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("cache root recreated: %v", err)
		}
		if _, err := os.Lstat(stateRoot); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("state root created: %v", err)
		}
	})

	t.Run("cache appears after absent preview", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "cache", "pscku", "v1")
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil || prev.Exists {
			t.Fatalf("absent preview: %+v err=%v", prev, err)
		}
		mkdirPrivate(t, root)
		name := "pscku-tmp-" + strings.Repeat("a", 32)
		p := filepath.Join(root, "tmp", name)
		writeRawFile(t, p, []byte("new"), 0o600)
		_, err = Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, prev)
		ce := requireErrorCode(t, err, "cancelled")
		if ce.Reason != "plan_changed" {
			t.Fatalf("reason=%q want plan_changed", ce.Reason)
		}
		if string(mustReadFile(t, p)) != "new" {
			t.Fatalf("new cache file was deleted")
		}
	})
}

func TestPruneStateSnapshotErrors(t *testing.T) {
	t.Run("corrupt state", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		writeRawFile(t, filepath.Join(root, "tmp", "pscku-tmp-"+strings.Repeat("a", 32)), []byte("x"), 0o600)
		stateRoot := filepath.Join(t.TempDir(), "state", "pscku", "v1")
		writeRawFile(t, filepath.Join(stateRoot, "pins", "bad.json"), []byte("{bad"), 0o600)
		beforeRoot := snapshotTree(t, root)
		beforeState := snapshotTree(t, stateRoot)
		_, err := PreviewPrune(context.Background(), root, stateRoot, testNow, Limits{})
		requireErrorCode(t, err, codeStateCorrupt)
		assertSameTree(t, "corrupt state preview cache", root, beforeRoot)
		assertSameTree(t, "corrupt state preview state", stateRoot, beforeState)
		// Real prune also fails before any cache deletion.
		_, err = Prune(context.Background(), root, stateRoot, testNow, Limits{}, &PrunePreview{Exists: true})
		requireErrorCode(t, err, codeStateCorrupt)
		assertSameTree(t, "corrupt state real cache", root, beforeRoot)
		assertSameTree(t, "corrupt state real state", stateRoot, beforeState)
	})

	t.Run("unsafe state root", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		stateRoot := filepath.Join(t.TempDir(), "state", "pscku", "v1")
		mkdirPrivate(t, stateRoot)
		if err := os.Chmod(stateRoot, 0o777); err != nil {
			t.Fatal(err)
		}
		_, err := PreviewPrune(context.Background(), root, stateRoot, testNow, Limits{})
		requireErrorCode(t, err, codeEnvironmentPermission)
	})

	t.Run("state scan incomplete maps to prune cache.corrupt", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		writeRawFile(t, filepath.Join(root, "tmp", "pscku-tmp-"+strings.Repeat("a", 32)), []byte("x"), 0o600)
		stateRoot := filepath.Join(t.TempDir(), "state", "pscku", "v1")
		mkdirPrivate(t, stateRoot)
		for i := 0; i < 4; i++ {
			writeStatePinFile(t, stateRoot, fmtPinName(i), keyFor(200+i), testNow)
		}
		beforeRoot := snapshotTree(t, root)
		_, err := PreviewPrune(context.Background(), root, stateRoot, testNow, Limits{MaxScanEntries: 2})
		ce := requireErrorCode(t, err, codeCacheCorrupt)
		if ce.Operation != opPrune || !ce.IncompleteScan || ce.ScanLimit != 2 || ce.ReadLimit != LifecycleMaxReadBytes {
			t.Fatalf("state incomplete error: %+v", ce)
		}
		details := ce.Details()
		for _, k := range []string{"operation", "incomplete_scan", "scanned_entries", "scan_limit", "read_limit"} {
			if _, ok := details[k]; !ok {
				t.Fatalf("missing prune corrupt detail %q in %+v", k, details)
			}
		}
		assertSameTree(t, "state incomplete no cache changes", root, beforeRoot)
	})
}

func fmtPinName(i int) string { return "pin-" + string(rune('a'+i)) + ".json" }

func writeStatePinFile(t *testing.T, stateRoot, name, digest string, now time.Time) {
	t.Helper()
	rec := map[string]any{
		"schema":     "pscku.pin.v1",
		"digest":     digest,
		"expires_at": now.Add(time.Hour).Format(time.RFC3339Nano),
	}
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	writeRawFile(t, filepath.Join(stateRoot, "pins", name), append(data, '\n'), 0o600)
}

func TestPruneUnsafeCacheLayout(t *testing.T) {
	t.Run("unsafe known dir", func(t *testing.T) {
		root := newCacheRoot(t)
		mkdirPrivate(t, filepath.Join(root, "tmp"))
		if err := os.Chmod(filepath.Join(root, "tmp"), 0o755); err != nil {
			t.Fatal(err)
		}
		before := snapshotTree(t, root)
		_, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		requireErrorCode(t, err, codeEnvironmentPermission)
		assertSameTree(t, "unsafe dir preview", root, before)
		_, err = Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, &PrunePreview{Exists: true})
		requireErrorCode(t, err, codeEnvironmentPermission)
		assertSameTree(t, "unsafe dir prune", root, before)
		if _, err := os.Lstat(filepath.Join(root, ".lock")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unsafe layout prune created .lock: %v", err)
		}
	})
	t.Run("unsafe existing lock", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("x"), 0o644)
		before := snapshotTree(t, root)
		_, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		requireErrorCode(t, err, codeEnvironmentPermission)
		_, err = Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, &PrunePreview{Exists: true})
		requireErrorCode(t, err, codeEnvironmentPermission)
		assertSameTree(t, "unsafe lock prune", root, before)
	})
}

func TestPruneIncompleteCacheScan(t *testing.T) {
	t.Run("scan entry limit", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		for i := 0; i < 5; i++ {
			writeRawFile(t, filepath.Join(root, "tmp", "pscku-tmp-"+strings.Repeat(string(rune('a'+i)), 32)), []byte("x"), 0o600)
		}
		before := snapshotTree(t, root)
		_, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{MaxScanEntries: 2})
		ce := requireErrorCode(t, err, codeCacheCorrupt)
		if ce.Operation != opPrune || !ce.IncompleteScan || ce.ScanLimit != 2 ||
			ce.ScannedEntries != 0 && ce.ScannedEntries > 2 {
			t.Fatalf("incomplete scan error: %+v", ce)
		}
		details := ce.Details()
		if details["operation"] != opPrune || details["incomplete_scan"] != true {
			t.Fatalf("prune details: %+v", details)
		}
		raw, _ := json.Marshal(ce)
		if !strings.Contains(string(raw), `"operation":"cache.prune"`) || !strings.Contains(string(raw), `"read_limit":1073741824`) {
			t.Fatalf("prune error json: %s", raw)
		}
		assertSameTree(t, "incomplete preview cache unchanged", root, before)
		// Real prune also aborts with no deletions.
		_, err = Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{MaxScanEntries: 2}, &PrunePreview{Exists: true})
		ce2 := requireErrorCode(t, err, codeCacheCorrupt)
		if !ce2.IncompleteScan || ce2.Operation != opPrune {
			t.Fatalf("real incomplete error: %+v", ce2)
		}
		assertSameTree(t, "incomplete real cache unchanged", root, before)
	})
	t.Run("read limit", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		writeRawFile(t, filepath.Join(root, "tmp", "pscku-tmp-"+strings.Repeat("a", 32)), make([]byte, 100), 0o600)
		before := snapshotTree(t, root)
		_, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{MaxReadBytes: 10})
		ce := requireErrorCode(t, err, codeCacheCorrupt)
		if !ce.IncompleteScan || ce.ReadLimit != 10 || ce.ScanLimit != LifecycleMaxScanEntries {
			t.Fatalf("read limit error: %+v", ce)
		}
		assertSameTree(t, "read limit unchanged", root, before)
	})
	t.Run("depth limit", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		d := "pscku-tmp-" + strings.Repeat("a", 32)
		writeRawFile(t, filepath.Join(root, "tmp", d, "pscku-tmp-"+strings.Repeat("b", 32)), []byte("x"), 0o600)
		mkdirPrivate(t, filepath.Join(root, "tmp", d))
		before := snapshotTree(t, root)
		_, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{MaxScanDepth: 2})
		ce := requireErrorCode(t, err, codeCacheCorrupt)
		if !ce.IncompleteScan {
			t.Fatalf("depth limit error: %+v", ce)
		}
		assertSameTree(t, "depth limit unchanged", root, before)
	})
}

func TestPruneFaultInjectionAndCancellation(t *testing.T) {
	t.Run("preview read fault is io.error", func(t *testing.T) {
		root := newCacheRoot(t)
		name := "pscku-tmp-" + strings.Repeat("a", 32)
		writeRawFile(t, filepath.Join(root, "tmp", name), []byte("data"), 0o600)
		before := snapshotTree(t, root)
		base := cache.DefaultFSOps()
		ops := failOpenAt(&base, name, errors.New("injected open fault"), 0)
		_, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{FSOps: ops})
		requireErrorCode(t, err, codeIOError)
		assertSameTree(t, "preview read fault", root, before)
	})

	t.Run("partial deletion failure then idempotent retry", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		n1 := "pscku-tmp-" + strings.Repeat("a", 32)
		n2 := "pscku-tmp-" + strings.Repeat("b", 32)
		p1 := filepath.Join(root, "tmp", n1)
		p2 := filepath.Join(root, "tmp", n2)
		writeRawFile(t, p1, []byte("one"), 0o600)
		writeRawFile(t, p2, []byte("two"), 0o600)
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil || prev.Summary.TempFiles != 2 {
			t.Fatalf("preview: %+v err=%v", prev, err)
		}
		base := cache.DefaultFSOps()
		ops := failUnlinkAt(&base, "", errors.New("injected unlink fault"), 1)
		_, err = Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{FSOps: ops}, prev)
		ce := requireErrorCode(t, err, codeIOError)
		if ce.Operation != opPrune {
			t.Fatalf("io error op=%q", ce.Operation)
		}
		// First item deleted, second remains (partial idempotent progress).
		if _, err := os.Lstat(p1); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("first item should be removed: %v", err)
		}
		if string(mustReadFile(t, p2)) != "two" {
			t.Fatalf("second item should remain")
		}
		// Retry with a fresh preview removes the remainder.
		prev2, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil || prev2.Summary.TempFiles != 1 {
			t.Fatalf("retry preview: %+v err=%v", prev2, err)
		}
		rep, err := Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, prev2)
		if err != nil {
			t.Fatalf("retry prune: %v", err)
		}
		if rep.Summary.TempFiles != 1 || rep.Summary.TempBytes != 3 {
			t.Fatalf("retry summary: %+v", rep.Summary)
		}
		if _, err := os.Lstat(p2); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("second item not removed on retry: %v", err)
		}
	})

	t.Run("fsync dir failure is io.error", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		name := "pscku-tmp-" + strings.Repeat("a", 32)
		p := filepath.Join(root, "tmp", name)
		writeRawFile(t, p, []byte("one"), 0o600)
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil {
			t.Fatal(err)
		}
		base := cache.DefaultFSOps()
		ops := failFsyncDir(&base, errors.New("injected fsync fault"), 0)
		_, err = Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{FSOps: ops}, prev)
		requireErrorCode(t, err, codeIOError)
		if _, lerr := os.Lstat(p); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("unlink occurred before fsync failure: %v", lerr)
		}
	})

	t.Run("cancellation mid-delete", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		n1 := "pscku-tmp-" + strings.Repeat("a", 32)
		n2 := "pscku-tmp-" + strings.Repeat("b", 32)
		p1 := filepath.Join(root, "tmp", n1)
		p2 := filepath.Join(root, "tmp", n2)
		writeRawFile(t, p1, []byte("one"), 0o600)
		writeRawFile(t, p2, []byte("two"), 0o600)
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		base := cache.DefaultFSOps()
		ops := cancelOnUnlink(ctx, cancel, &base, 1)
		_, err = Prune(ctx, root, absentStateRoot(t), testNow, Limits{FSOps: ops}, prev)
		requireErrorCode(t, err, codeCancelled)
		if _, lerr := os.Lstat(p1); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("first delete should have occurred: %v", lerr)
		}
		if string(mustReadFile(t, p2)) != "two" {
			t.Fatalf("second file should remain after cancellation")
		}
	})

	t.Run("preview cancelled", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, "tmp", "pscku-tmp-"+strings.Repeat("a", 32)), []byte("x"), 0o600)
		before := snapshotTree(t, root)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := PreviewPrune(ctx, root, absentStateRoot(t), testNow, Limits{})
		requireErrorCode(t, err, codeCancelled)
		assertSameTree(t, "cancelled preview", root, before)
	})
}

func TestPruneLockBusy(t *testing.T) {
	root := newCacheRoot(t)
	writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
	writeRawFile(t, filepath.Join(root, "tmp", "pscku-tmp-"+strings.Repeat("a", 32)), []byte("x"), 0o600)
	clean, _ := validateRootPath(root)
	mgr, err := locks.NewRoots(clean, clean)
	if err != nil {
		t.Fatal(err)
	}
	lk, err := mgr.AcquireInExistingRoot(mgr.GlobalMaintenancePath(), locks.Exclusive, locks.Options{Purpose: "test-hold"})
	if err != nil {
		t.Fatalf("hold exclusive lock: %v", err)
	}
	defer lk.Release()
	before := snapshotTree(t, root)
	_, err = PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
	requireErrorCode(t, err, codeEnvironmentLockBusy)
	assertSameTree(t, "lock busy no changes", root, before)
}

func TestPruneStateLockBusy(t *testing.T) {
	root := newCacheRoot(t)
	writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
	writeRawFile(t, filepath.Join(root, "tmp", "pscku-tmp-"+strings.Repeat("a", 32)), []byte("x"), 0o600)
	stateRoot := filepath.Join(t.TempDir(), "state", "pscku", "v1")
	mkdirPrivate(t, stateRoot)
	writeStatePinFile(t, stateRoot, "pin.json", keyFor(300), testNow)
	locksDir := filepath.Join(stateRoot, "locks")
	mkdirPrivate(t, locksDir)
	writeRawFile(t, filepath.Join(locksDir, "state.lock"), []byte{}, 0o600)
	cleanState, _ := validateRootPath(stateRoot)
	mgr, err := locks.NewRoots(cleanState, cleanState)
	if err != nil {
		t.Fatal(err)
	}
	lk, err := mgr.AcquireInExistingRoot(mgr.StateLockPath(), locks.Exclusive, locks.Options{Purpose: "test-state-hold"})
	if err != nil {
		t.Fatalf("hold state lock: %v", err)
	}
	defer lk.Release()
	before := snapshotTree(t, root)
	_, err = PreviewPrune(context.Background(), root, stateRoot, testNow, Limits{})
	requireErrorCode(t, err, codeEnvironmentLockBusy)
	assertSameTree(t, "state lock busy cache unchanged", root, before)
}

func TestPrunePlanLRUUnit(t *testing.T) {
	capBytes := cacheentry.MetadataClassCapBytes
	const blobSize = int64(8_000_000)
	const recSize = int64(100)

	makeEntry := func(i int, digest string, lastUsed time.Time) pruneValidAUREntry {
		return pruneValidAUREntry{
			rel:          "entries/aur-rpc/" + keyFor(i) + ".json",
			key:          keyFor(i),
			digest:       digest,
			blobSize:     blobSize,
			recordBytes:  recSize,
			recordDigest: "cd" + keyFor(900)[2:],
			createdAt:    lastUsed.Add(-time.Hour),
			fetchedAt:    lastUsed.Add(-time.Minute),
			lastUsedAt:   lastUsed,
		}
	}

	t.Run("evicts oldest until under cap", func(t *testing.T) {
		p := &prunePlanner{refs: map[string]bool{}, legacyReferenced: map[string]bool{}, protectedCounted: map[string]bool{}}
		for i := 0; i < 34; i++ {
			d := keyFor(100 + i)
			p.validAUREntries = append(p.validAUREntries, makeEntry(i, d, testNow.Add(time.Duration(i)*time.Minute)))
		}
		if err := p.planLRU(); err != nil {
			t.Fatalf("planLRU: %v", err)
		}
		if p.summary.EvictedAUREntries != 1 || p.summary.EvictedAUREntryBytes != recSize || p.summary.EvictedAURBlobBytes != blobSize {
			t.Fatalf("eviction summary: %+v", p.summary)
		}
		if len(p.evictEntryItems) != 1 || p.evictEntryItems[0].relPath != p.validAUREntries[0].rel {
			t.Fatalf("wrong entry evicted: %+v", p.evictEntryItems)
		}
		if len(p.evictBlobItems) != 1 || p.evictBlobItems[0].digest != p.validAUREntries[0].digest {
			t.Fatalf("wrong blob evicted: %+v", p.evictBlobItems)
		}
		wantRemaining := 33*recSize + 33*blobSize
		if p.summary.RemainingAUREntries != 33 || p.summary.RemainingAURBytes != wantRemaining || p.summary.RemainingAUROverCap {
			t.Fatalf("remaining accounting: %+v want bytes %d", p.summary, wantRemaining)
		}
		if wantRemaining > capBytes {
			t.Fatalf("test setup not under cap")
		}
	})

	t.Run("shared blob evicted only after last reference", func(t *testing.T) {
		p := &prunePlanner{refs: map[string]bool{}, legacyReferenced: map[string]bool{}, protectedCounted: map[string]bool{}}
		shared := keyFor(500)
		p.validAUREntries = append(p.validAUREntries, makeEntry(0, shared, testNow.Add(0)))
		p.validAUREntries = append(p.validAUREntries, makeEntry(1, shared, testNow.Add(time.Minute)))
		for i := 2; i < 35; i++ {
			p.validAUREntries = append(p.validAUREntries, makeEntry(i, keyFor(600+i), testNow.Add(time.Duration(i)*time.Minute)))
		}
		if err := p.planLRU(); err != nil {
			t.Fatalf("planLRU shared: %v", err)
		}
		if p.summary.EvictedAUREntries != 2 || p.summary.EvictedAUREntryBytes != 2*recSize {
			t.Fatalf("shared eviction entries: %+v", p.summary)
		}
		if p.summary.EvictedAURBlobBytes != blobSize || len(p.evictBlobItems) != 1 || p.evictBlobItems[0].digest != shared {
			t.Fatalf("shared blob eviction: %+v %+v", p.summary, p.evictBlobItems)
		}
		if p.summary.RemainingAUREntries != 33 {
			t.Fatalf("remaining entries=%d", p.summary.RemainingAUREntries)
		}
		wantRemaining := 33*recSize + 33*blobSize
		if p.summary.RemainingAURBytes != wantRemaining {
			t.Fatalf("remaining bytes=%d want %d", p.summary.RemainingAURBytes, wantRemaining)
		}
	})

	t.Run("protected and legacy-referenced blobs kept", func(t *testing.T) {
		protected := keyFor(700)
		legacyRef := keyFor(701)
		p := &prunePlanner{
			refs:             map[string]bool{protected: true},
			legacyReferenced: map[string]bool{legacyRef: true},
			protectedCounted: map[string]bool{},
		}
		p.validAUREntries = append(p.validAUREntries, makeEntry(0, protected, testNow.Add(0)))
		p.validAUREntries = append(p.validAUREntries, makeEntry(1, legacyRef, testNow.Add(time.Minute)))
		for i := 2; i < 35; i++ {
			p.validAUREntries = append(p.validAUREntries, makeEntry(i, keyFor(800+i), testNow.Add(time.Duration(i)*time.Minute)))
		}
		if err := p.planLRU(); err != nil {
			t.Fatalf("planLRU protected: %v", err)
		}
		if p.summary.EvictedAUREntries != 2 {
			t.Fatalf("expected two evictions: %+v", p.summary)
		}
		if p.summary.ProtectedBlobs != 1 {
			t.Fatalf("protected_blobs=%d want 1", p.summary.ProtectedBlobs)
		}
		if p.summary.EvictedAURBlobBytes != 0 || len(p.evictBlobItems) != 0 {
			t.Fatalf("protected/legacy blobs must not be deleted: %+v %+v", p.summary, p.evictBlobItems)
		}
		// Ensure neither protected nor legacy referenced digest appears in blob plan.
		for _, it := range p.evictBlobItems {
			if it.digest == protected || it.digest == legacyRef {
				t.Fatalf("unexpected blob deletion %+v", it)
			}
		}
	})
}
