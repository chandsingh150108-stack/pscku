package cache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func testRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatalf("chmod temp root: %v", err)
	}
	return root
}

func openTestCache(t *testing.T, root string, cfg Config) *Cache {
	t.Helper()
	if cfg.MaxBlobSize == 0 {
		cfg.MaxBlobSize = 1 << 20
	}
	c, err := Open(root, cfg)
	if err != nil {
		t.Fatalf("Open(%q): %v", root, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func newTestCache(t *testing.T, cfg Config) (*Cache, string) {
	t.Helper()
	root := testRoot(t)
	return openTestCache(t, root, cfg), root
}

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func blobPath(root, digest string) string {
	return filepath.Join(root, "blobs", "sha256", digest[:2], digest[2:])
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func requireErrIs(t *testing.T, err, target error, context string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected error matching %v, got nil", context, target)
	}
	if !errors.Is(err, target) {
		t.Fatalf("%s: error %v does not match %v", context, err, target)
	}
}

func findSamePrefixPayloads(t *testing.T, tag string) (first, second []byte) {
	t.Helper()
	seen := make(map[string]int)
	for i := 0; i < 10000; i++ {
		p := []byte(fmt.Sprintf("%s-payload-%d", tag, i))
		d := digestOf(p)
		prefix := d[:2]
		if prev, ok := seen[prefix]; ok && prev != i {
			// Reconstruct previous payload.
			prevPayload := []byte(fmt.Sprintf("%s-payload-%d", tag, prev))
			return prevPayload, p
		}
		seen[prefix] = i
	}
	t.Fatal("could not find two payloads sharing a SHA-256 prefix")
	return nil, nil
}

func TestPutOpenVerifyRemove(t *testing.T) {
	c, root := newTestCache(t, Config{MaxBlobSize: 1 << 20})
	data := []byte("pscku synthetic blob content for cache test\n")
	wantDigest := digestOf(data)

	info, err := c.Put(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if info.Digest != wantDigest || info.Size != int64(len(data)) {
		t.Fatalf("Put info = %+v, want digest %s size %d", info, wantDigest, len(data))
	}

	path := blobPath(root, wantDigest)
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat blob: %v", err)
	}
	if fi.Mode().Perm() != 0o400 {
		t.Fatalf("blob mode = %04o, want 0400", fi.Mode().Perm())
	}
	if shard, err := os.Stat(filepath.Dir(path)); err != nil || shard.Mode().Perm() != 0o700 {
		t.Fatalf("shard dir mode/stat = %v / %v, want 0700", shard, err)
	}
	for _, sub := range []string{"tmp", "blobs", "blobs/sha256", "quarantine", "locks"} {
		st, err := os.Stat(filepath.Join(root, sub))
		if err != nil {
			t.Fatalf("stat %s: %v", sub, err)
		}
		if st.Mode().Perm() != 0o700 {
			t.Fatalf("dir %s mode = %04o, want 0700", sub, st.Mode().Perm())
		}
	}

	blob, err := c.Open(wantDigest)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	got, err := io.ReadAll(blob)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("Open bytes mismatch: got %q want %q", got, data)
	}
	if blob.Info() != info || blob.Digest() != wantDigest || blob.Size() != int64(len(data)) {
		t.Fatalf("Blob metadata mismatch: %+v", blob.Info())
	}
	if err := blob.Close(); err != nil {
		t.Fatalf("Blob.Close: %v", err)
	}

	vinfo, err := c.Verify(wantDigest)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if vinfo != info {
		t.Fatalf("Verify info = %+v, want %+v", vinfo, info)
	}

	// Duplicate Put must preserve the existing known-good inode.
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat before duplicate put: %v", err)
	}
	dup, err := c.Put(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("duplicate Put: %v", err)
	}
	if dup != info {
		t.Fatalf("duplicate Put info = %+v, want %+v", dup, info)
	}
	after, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat after duplicate put: %v", err)
	}
	if os.SameFile(before, after) == false {
		t.Fatalf("duplicate Put replaced existing valid blob inode")
	}

	if err := c.Remove(wantDigest); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("blob still exists after Remove: %v", err)
	}
	_, err = c.Open(wantDigest)
	requireErrIs(t, err, ErrNotFound, "Open after Remove")
	requireErrIs(t, err, os.ErrNotExist, "Open after Remove")
	_, err = c.Verify(wantDigest)
	requireErrIs(t, err, ErrNotFound, "Verify after Remove")
	err = c.Remove(wantDigest)
	requireErrIs(t, err, ErrNotFound, "second Remove")

	// Empty blob is valid SHA-256 of empty bytes.
	emptyInfo, err := c.Put(bytes.NewReader(nil))
	if err != nil {
		t.Fatalf("Put empty: %v", err)
	}
	if emptyInfo.Digest != digestOf(nil) || emptyInfo.Size != 0 {
		t.Fatalf("empty Put info = %+v", emptyInfo)
	}
	eb, err := c.Open(emptyInfo.Digest)
	if err != nil {
		t.Fatalf("Open empty: %v", err)
	}
	if b, err := io.ReadAll(eb); err != nil || len(b) != 0 {
		t.Fatalf("ReadAll empty = %q, %v", b, err)
	}
	_ = eb.Close()

	// Digest validation is strict lowercase hex of length 64.
	for _, bad := range []string{"", "abc", strings.ToUpper(wantDigest), wantDigest[:63] + "g", "../" + wantDigest, strings.Repeat("a", 63) + "/"} {
		if _, err := c.Open(bad); !errors.Is(err, ErrInvalidDigest) {
			t.Fatalf("Open(%q) err = %v, want ErrInvalidDigest", bad, err)
		}
		if err := c.Remove(bad); !errors.Is(err, ErrInvalidDigest) {
			t.Fatalf("Remove(%q) err = %v, want ErrInvalidDigest", bad, err)
		}
	}
	if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
		t.Fatalf("tmp not empty after operations: %v", names)
	}
}

func TestPutExpect(t *testing.T) {
	c, root := newTestCache(t, Config{MaxBlobSize: 128})
	data := []byte("expected-content")
	digest := digestOf(data)

	info, err := c.PutExpect(bytes.NewReader(data), digest, int64(len(data)))
	if err != nil {
		t.Fatalf("PutExpect good: %v", err)
	}
	if info.Digest != digest || info.Size != int64(len(data)) {
		t.Fatalf("PutExpect info = %+v", info)
	}
	if err := c.Remove(digest); err != nil {
		t.Fatalf("Remove: %v", err)
	}

	wrongDigest := strings.Repeat("0", 64)
	if _, err := c.PutExpect(bytes.NewReader(data), wrongDigest, int64(len(data))); !errors.Is(err, ErrVerifyFailed) {
		t.Fatalf("PutExpect wrong digest err = %v, want ErrVerifyFailed", err)
	}
	if _, err := c.Open(wrongDigest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong digest blob visible: %v", err)
	}
	if _, err := c.PutExpect(bytes.NewReader(data), digest, int64(len(data)+1)); !errors.Is(err, ErrVerifyFailed) {
		t.Fatalf("PutExpect wrong size err = %v, want ErrVerifyFailed", err)
	}
	if _, err := c.PutExpect(bytes.NewReader(data), digest, 3); !errors.Is(err, ErrVerifyFailed) {
		t.Fatalf("PutExpect short expected size err = %v, want ErrVerifyFailed", err)
	}
	if _, err := c.PutExpect(bytes.NewReader(data), digest, 1000); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("PutExpect oversize expected err = %v, want ErrTooLarge", err)
	}
	if _, err := os.Lstat(blobPath(root, digest)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed PutExpect published blob: %v", err)
	}
	if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
		t.Fatalf("tmp not empty after failed PutExpect: %v", names)
	}
}

type failingReader struct {
	prefix []byte
	err    error
}

func (r *failingReader) Read(p []byte) (int, error) {
	if len(r.prefix) > 0 {
		n := copy(p, r.prefix)
		r.prefix = r.prefix[n:]
		return n, nil
	}
	return 0, r.err
}

func TestStreamingSizeLimitAndReadErrors(t *testing.T) {
	c, root := newTestCache(t, Config{MaxBlobSize: 64})

	big := bytes.Repeat([]byte("x"), 65)
	_, err := c.Put(bytes.NewReader(big))
	requireErrIs(t, err, ErrTooLarge, "Put over limit")
	if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
		t.Fatalf("tmp not empty after ErrTooLarge: %v", names)
	}
	if _, err := c.Open(digestOf(big)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("oversized Put published blob: %v", err)
	}

	// Exactly at the limit is accepted.
	atLimit := bytes.Repeat([]byte("y"), 64)
	info, err := c.Put(bytes.NewReader(atLimit))
	if err != nil {
		t.Fatalf("Put at limit: %v", err)
	}
	if info.Size != 64 {
		t.Fatalf("size = %d, want 64", info.Size)
	}

	readErr := errors.New("injected reader failure")
	if _, err := c.Put(&failingReader{prefix: []byte("partial"), err: readErr}); !errors.Is(err, readErr) {
		t.Fatalf("Put reader error = %v, want wrapped %v", err, readErr)
	}
	if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
		t.Fatalf("tmp not empty after reader error: %v", names)
	}
	usage, err := c.Usage(UsageOptions{})
	if err != nil {
		t.Fatalf("Usage: %v", err)
	}
	if usage.BlobFiles != 1 {
		t.Fatalf("partial read left blob file: %+v", usage)
	}
}

func readQuarantineRecord(t *testing.T, root, id string) QuarantineRecord {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "quarantine", id, reasonFile))
	if err != nil {
		t.Fatalf("read reason.json: %v", err)
	}
	var rec QuarantineRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatalf("decode reason.json: %v", err)
	}
	return rec
}

func corruptBlob(t *testing.T, root, digest string, replacement []byte) {
	t.Helper()
	path := blobPath(root, digest)
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod blob for tamper: %v", err)
	}
	if err := os.WriteFile(path, replacement, 0o600); err != nil {
		t.Fatalf("write tampered blob: %v", err)
	}
}

func TestCorruptionQuarantine(t *testing.T) {
	fixedNow := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	c, root := newTestCache(t, Config{
		MaxBlobSize: 1 << 20,
		Now:         func() time.Time { return fixedNow },
	})
	data := []byte("integrity-protected synthetic bytes")
	digest := digestOf(data)
	info, err := c.Put(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	// Same-length tampering: digest mismatch.
	tampered := append([]byte(nil), data...)
	tampered[0] ^= 0xff
	corruptBlob(t, root, digest, tampered)
	blob, err := c.Open(digest)
	if blob != nil {
		t.Fatalf("Open returned a blob for corrupt bytes")
	}
	requireErrIs(t, err, ErrCorrupt, "Open tampered blob")
	if _, statErr := os.Lstat(blobPath(root, digest)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("corrupt blob still at digest path: %v", statErr)
	}
	entries := dirNames(t, filepath.Join(root, "quarantine"))
	if len(entries) != 1 {
		t.Fatalf("quarantine entries = %v, want 1", entries)
	}
	rec := readQuarantineRecord(t, root, entries[0])
	if rec.Schema != QuarantineSchema || rec.ID != entries[0] || rec.Digest != digest {
		t.Fatalf("unexpected quarantine record: %+v", rec)
	}
	if rec.Reason == "" || rec.ObservedDigest != digestOf(tampered) || rec.ObservedSize != int64(len(tampered)) {
		t.Fatalf("unexpected quarantine observations: %+v", rec)
	}
	if !rec.QuarantinedAt.Equal(fixedNow) {
		t.Fatalf("quarantined_at = %v, want %v", rec.QuarantinedAt, fixedNow)
	}
	qbytes, err := os.ReadFile(filepath.Join(root, "quarantine", entries[0], "blob"))
	if err != nil {
		t.Fatalf("read quarantined bytes: %v", err)
	}
	if !bytes.Equal(qbytes, tampered) {
		t.Fatalf("quarantined bytes changed")
	}
	// Verify after quarantine reports missing, not corrupt-valid.
	if _, err := c.Verify(digest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Verify after quarantine = %v, want ErrNotFound", err)
	}

	// Truncated blob is also quarantined and refused.
	if _, err := c.Put(bytes.NewReader(data)); err != nil {
		t.Fatalf("re-Put after quarantine: %v", err)
	}
	corruptBlob(t, root, digest, data[:5])
	if _, err := c.Open(digest); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Open truncated blob = %v, want ErrCorrupt", err)
	}
	entries = dirNames(t, filepath.Join(root, "quarantine"))
	if len(entries) != 2 {
		t.Fatalf("quarantine entries = %v, want 2", entries)
	}
	foundTruncated := false
	for _, id := range entries {
		rec := readQuarantineRecord(t, root, id)
		if rec.Digest == digest && rec.ObservedSize == 5 {
			foundTruncated = true
		}
	}
	if !foundTruncated {
		t.Fatalf("truncated quarantine record not found")
	}

	// Explicit quarantine writes reason and removes the blob.
	if _, err := c.Put(bytes.NewReader(data)); err != nil {
		t.Fatalf("re-Put for explicit quarantine: %v", err)
	}
	if _, err := c.Quarantine(digest, "manual_review"); err != nil {
		t.Fatalf("Quarantine explicit: %v", err)
	}
	if _, err := os.Lstat(blobPath(root, digest)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("explicit quarantine left blob: %v", err)
	}
	if _, err := c.Quarantine(digest, "manual_review"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Quarantine missing = %v, want ErrNotFound", err)
	}
	for _, badReason := range []string{"", strings.Repeat("x", 300), "bad\nreason", "bad\x00reason"} {
		if _, err := c.Put(bytes.NewReader(data)); err != nil {
			t.Fatalf("re-Put for invalid reason: %v", err)
		}
		if _, err := c.Quarantine(digest, badReason); !errors.Is(err, ErrInvalidOption) {
			t.Fatalf("Quarantine reason %q = %v, want ErrInvalidOption", badReason, err)
		}
		if _, err := c.Verify(digest); err != nil {
			t.Fatalf("invalid quarantine reason removed blob: %v", err)
		}
		_ = c.Remove(digest)
	}
	if info.Size != int64(len(data)) {
		t.Fatalf("info changed: %+v", info)
	}
}

func TestPutRepairsCorruptExisting(t *testing.T) {
	c, root := newTestCache(t, Config{MaxBlobSize: 1 << 20})
	data := []byte("repair-corrupt-existing")
	digest := digestOf(data)
	if _, err := c.Put(bytes.NewReader(data)); err != nil {
		t.Fatalf("initial Put: %v", err)
	}
	corruptBlob(t, root, digest, []byte("wrong-bytes"))
	info, err := c.Put(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("Put over corrupt existing: %v", err)
	}
	if info.Digest != digest || info.Size != int64(len(data)) {
		t.Fatalf("Put info = %+v", info)
	}
	if _, err := c.Verify(digest); err != nil {
		t.Fatalf("Verify repaired blob: %v", err)
	}
	entries := dirNames(t, filepath.Join(root, "quarantine"))
	if len(entries) != 1 {
		t.Fatalf("quarantine entries = %v, want 1", entries)
	}
	rec := readQuarantineRecord(t, root, entries[0])
	if rec.Reason != "existing_digest_mismatch" || rec.Digest != digest {
		t.Fatalf("unexpected repair quarantine record: %+v", rec)
	}
}

func TestSymlinkAndContainment(t *testing.T) {
	base := t.TempDir()
	outsideDir := filepath.Join(base, "outside")
	if err := os.Mkdir(outsideDir, 0o700); err != nil {
		t.Fatalf("mkdir outside: %v", err)
	}
	outsideFile := filepath.Join(outsideDir, "sentinel")
	outsideBytes := []byte("outside sentinel must never change")
	if err := os.WriteFile(outsideFile, outsideBytes, 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}

	root := filepath.Join(base, "cache")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatalf("mkdir cache: %v", err)
	}
	c := openTestCache(t, root, Config{MaxBlobSize: 1 << 20})
	data := bytes.Repeat([]byte("z"), 100)
	digest := digestOf(data)

	// Symlink final blob path to outside target: Open/Verify/Remove/Put all reject it.
	shard := filepath.Join(root, "blobs", "sha256", digest[:2])
	if err := os.MkdirAll(shard, 0o700); err != nil {
		t.Fatalf("mkdir shard: %v", err)
	}
	linkPath := blobPath(root, digest)
	if err := os.Symlink(outsideFile, linkPath); err != nil {
		t.Fatalf("symlink blob: %v", err)
	}
	if _, err := c.Open(digest); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Open symlink blob = %v, want ErrUnsafePath", err)
	}
	if _, err := c.Verify(digest); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Verify symlink blob = %v, want ErrUnsafePath", err)
	}
	if err := c.Remove(digest); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Remove symlink blob = %v, want ErrUnsafePath", err)
	}
	if _, err := c.Put(bytes.NewReader(data)); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Put over symlink dest = %v, want ErrUnsafePath", err)
	}
	assertOutsideUnchanged(t, outsideFile, outsideBytes)
	if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
		t.Fatalf("tmp not empty after symlink refusal: %v", names)
	}

	// Hard-linked destination with nlink > 1 is rejected too.
	if err := os.Remove(linkPath); err != nil {
		t.Fatalf("remove symlink: %v", err)
	}
	if err := os.Link(outsideFile, linkPath); err != nil {
		t.Fatalf("hardlink blob: %v", err)
	}
	if _, err := c.Open(digest); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Open hardlinked blob = %v, want ErrUnsafePath", err)
	}
	if err := c.Remove(digest); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Remove hardlinked blob = %v, want ErrUnsafePath", err)
	}
	assertOutsideUnchanged(t, outsideFile, outsideBytes)
	_ = os.Remove(linkPath)

	// Symlinked tmp directory after Open must not be followed by Put.
	twoRoot := filepath.Join(base, "cache2")
	if err := os.Mkdir(twoRoot, 0o700); err != nil {
		t.Fatalf("mkdir cache2: %v", err)
	}
	c2 := openTestCache(t, twoRoot, Config{MaxBlobSize: 1 << 20})
	if err := os.Remove(filepath.Join(twoRoot, "tmp")); err != nil {
		t.Fatalf("remove tmp dir: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(twoRoot, "tmp")); err != nil {
		t.Fatalf("symlink tmp dir: %v", err)
	}
	if _, err := c2.Put(bytes.NewReader(data)); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Put with symlink tmp = %v, want ErrUnsafePath", err)
	}
	assertOutsideUnchanged(t, outsideFile, outsideBytes)
	if entries := dirNames(t, outsideDir); len(entries) != 1 || entries[0] != "sentinel" {
		t.Fatalf("outside dir modified: %v", entries)
	}

	// Symlinked shard directory is rejected.
	threeRoot := filepath.Join(base, "cache3")
	if err := os.Mkdir(threeRoot, 0o700); err != nil {
		t.Fatalf("mkdir cache3: %v", err)
	}
	c3 := openTestCache(t, threeRoot, Config{MaxBlobSize: 1 << 20})
	if err := os.Symlink(outsideDir, filepath.Join(threeRoot, "blobs", "sha256", digest[:2])); err != nil {
		t.Fatalf("symlink shard: %v", err)
	}
	if _, err := c3.Open(digest); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Open with symlink shard = %v, want ErrUnsafePath", err)
	}
	if _, err := c3.Put(bytes.NewReader(data)); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Put with symlink shard = %v, want ErrUnsafePath", err)
	}
	assertOutsideUnchanged(t, outsideFile, outsideBytes)
	_ = c3.Close()
	_ = c2.Close()
	_ = c.Close()
}

func assertOutsideUnchanged(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("outside sentinel read: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("outside sentinel changed: got %q want %q", got, want)
	}
}

func TestPinLeaseAndHookFailure(t *testing.T) {
	var pinned, leased bool
	hookErr := errors.New("injected protection hook failure")
	var pinErr error
	cfg := Config{
		MaxBlobSize: 1 << 20,
		IsPinned: func(digest string) (bool, error) {
			return pinned, pinErr
		},
		IsLeased: func(digest string) (bool, error) {
			return leased, nil
		},
	}
	c, root := newTestCache(t, cfg)
	data := []byte("pin-lease-protected")
	digest := digestOf(data)
	if _, err := c.Put(bytes.NewReader(data)); err != nil {
		t.Fatalf("Put: %v", err)
	}

	pinned = true
	err := c.Remove(digest)
	requireErrIs(t, err, ErrProtected, "Remove pinned")
	requireErrIs(t, err, ErrPinned, "Remove pinned")
	if _, err := c.Verify(digest); err != nil {
		t.Fatalf("pinned blob missing: %v", err)
	}

	pinned = false
	leased = true
	err = c.Remove(digest)
	requireErrIs(t, err, ErrProtected, "Remove leased")
	requireErrIs(t, err, ErrLeased, "Remove leased")
	if _, err := c.Verify(digest); err != nil {
		t.Fatalf("leased blob missing: %v", err)
	}

	leased = false
	pinErr = hookErr
	err = c.Remove(digest)
	if !errors.Is(err, hookErr) {
		t.Fatalf("Remove with hook error = %v, want wrapped hook error", err)
	}
	if _, err := os.Lstat(blobPath(root, digest)); err != nil {
		t.Fatalf("blob removed despite protection hook error: %v", err)
	}

	pinErr = nil
	if err := c.Remove(digest); err != nil {
		t.Fatalf("Remove unprotected: %v", err)
	}
	if _, err := os.Lstat(blobPath(root, digest)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("blob still present after Remove: %v", err)
	}
}

func TestUsageAccountingAndBounds(t *testing.T) {
	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	c, root := newTestCache(t, Config{
		MaxBlobSize: 1 << 20,
		Now:         func() time.Time { return now },
	})
	a := []byte("usage blob a")
	b := []byte("usage blob b with a few more bytes")
	if _, err := c.Put(bytes.NewReader(a)); err != nil {
		t.Fatalf("Put a: %v", err)
	}
	if _, err := c.Put(bytes.NewReader(b)); err != nil {
		t.Fatalf("Put b: %v", err)
	}
	qdata := []byte("quarantine me for usage")
	qinfo, err := c.Put(bytes.NewReader(qdata))
	if err != nil {
		t.Fatalf("Put q: %v", err)
	}
	qrec, err := c.Quarantine(qinfo.Digest, "usage_test")
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	_ = qrec

	// Add pscku-named temp files.
	oldTempName := tempPrefix + strings.Repeat("a", 32)
	freshTempName := tempPrefix + strings.Repeat("b", 32)
	if err := os.WriteFile(filepath.Join(root, "tmp", oldTempName), []byte("old temp"), 0o600); err != nil {
		t.Fatalf("write old temp: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "tmp", freshTempName), []byte("fresh temp data"), 0o600); err != nil {
		t.Fatalf("write fresh temp: %v", err)
	}

	usage, err := c.Usage(UsageOptions{})
	if err != nil {
		t.Fatalf("Usage: %v", err)
	}
	if usage.BlobFiles != 2 || usage.BlobBytes != int64(len(a)+len(b)) {
		t.Fatalf("blob usage = %+v", usage)
	}
	if usage.TempFiles < 2 || usage.QuarantineFiles < 2 {
		t.Fatalf("temp/quarantine usage = %+v", usage)
	}
	if usage.TotalFiles != usage.BlobFiles+usage.TempFiles+usage.QuarantineFiles+usage.OtherFiles {
		t.Fatalf("total file accounting inconsistent: %+v", usage)
	}
	if usage.TotalBytes != usage.BlobBytes+usage.TempBytes+usage.QuarantineBytes+usage.OtherBytes {
		t.Fatalf("total byte accounting inconsistent: %+v", usage)
	}
	if usage.AllocatedBytes < 0 || usage.Inodes == 0 || usage.Truncated {
		t.Fatalf("unexpected usage fields: %+v", usage)
	}

	// Hard-linked duplicate inside the root is deduplicated in file/byte/inode totals.
	hardlink := filepath.Join(root, "tmp", "hardlink-alias")
	if err := os.Link(blobPath(root, digestOf(a)), hardlink); err != nil {
		t.Fatalf("hardlink: %v", err)
	}
	usage2, err := c.Usage(UsageOptions{})
	if err != nil {
		t.Fatalf("Usage with hardlink: %v", err)
	}
	if usage2.TotalFiles != usage.TotalFiles || usage2.TotalBytes != usage.TotalBytes || usage2.Inodes != usage.Inodes {
		t.Fatalf("hardlink not deduplicated: before=%+v after=%+v", usage, usage2)
	}
	_ = os.Remove(hardlink)

	bounded, err := c.Usage(UsageOptions{MaxEntries: 2})
	if err != nil {
		t.Fatalf("bounded Usage: %v", err)
	}
	if !bounded.Truncated || bounded.ScannedEntries > 2 {
		t.Fatalf("bounded Usage not bounded: %+v", bounded)
	}
	if _, err := c.Usage(UsageOptions{MaxEntries: -1}); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("negative Usage limit err = %v, want ErrInvalidOption", err)
	}
}

func TestCleanupSafetyAndPolicy(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "cache")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatalf("mkdir root: %v", err)
	}
	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	clock := now
	pinnedBlob := false
	c := openTestCache(t, root, Config{
		MaxBlobSize: 1 << 20,
		Now:         func() time.Time { return clock },
		IsPinned:    func(string) (bool, error) { return pinnedBlob, nil },
	})

	// Blobs must survive cleanup even when pinned or unpinned.
	a := []byte("keep me blob a")
	b := []byte("keep me blob b")
	if _, err := c.Put(bytes.NewReader(a)); err != nil {
		t.Fatalf("Put a: %v", err)
	}
	if _, err := c.Put(bytes.NewReader(b)); err != nil {
		t.Fatalf("Put b: %v", err)
	}
	pinnedBlob = true
	qdata := []byte("old quarantine bytes")
	qinfo, err := c.Put(bytes.NewReader(qdata))
	if err != nil {
		t.Fatalf("Put q: %v", err)
	}
	if _, err := c.Quarantine(qinfo.Digest, "cleanup_ttl"); err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	qBefore := dirNames(t, filepath.Join(root, "quarantine"))
	if len(qBefore) != 1 {
		t.Fatalf("quarantine before cleanup = %v", qBefore)
	}

	// Pacman-like sibling sentinel outside the pscku cache root.
	outsideSentinel := filepath.Join(base, "var-cache-pacman-db.lck")
	if err := os.WriteFile(outsideSentinel, []byte("pacman sentinel"), 0o600); err != nil {
		t.Fatalf("write outside sentinel: %v", err)
	}

	tmpDir := filepath.Join(root, "tmp")
	oldTemp := filepath.Join(tmpDir, tempPrefix+strings.Repeat("c", 32))
	freshTemp := filepath.Join(tmpDir, tempPrefix+strings.Repeat("d", 32))
	foreign := filepath.Join(root, "unrelated-root-file")
	if err := os.WriteFile(oldTemp, []byte("stale temp"), 0o600); err != nil {
		t.Fatalf("write oldTemp: %v", err)
	}
	if err := os.WriteFile(freshTemp, []byte("fresh temp"), 0o600); err != nil {
		t.Fatalf("write freshTemp: %v", err)
	}
	if err := os.WriteFile(foreign, []byte("foreign"), 0o600); err != nil {
		t.Fatalf("write foreign: %v", err)
	}
	oldTime := now.Add(-48 * time.Hour)
	if err := os.Chtimes(oldTemp, oldTime, oldTime); err != nil {
		t.Fatalf("Chtimes oldTemp: %v", err)
	}
	// Symlink with a pscku temp-looking name must not be followed or removed.
	symlinkTemp := filepath.Join(tmpDir, tempPrefix+strings.Repeat("e", 32))
	if err := os.Symlink(outsideSentinel, symlinkTemp); err != nil {
		t.Fatalf("symlink temp: %v", err)
	}
	// Foreign directory inside quarantine must survive.
	foreignQ := filepath.Join(root, "quarantine", "not-pscku")
	if err := os.Mkdir(foreignQ, 0o700); err != nil {
		t.Fatalf("mkdir foreignQ: %v", err)
	}
	if err := os.WriteFile(filepath.Join(foreignQ, "keep"), []byte("keep"), 0o600); err != nil {
		t.Fatalf("write foreignQ keep: %v", err)
	}

	// Phase 1: remove stale pscku temp only; quarantine TTL still valid.
	res, err := c.Cleanup(CleanupOptions{
		Now:              now,
		TempMaxAge:       time.Hour,
		QuarantineMaxAge: 365 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Cleanup phase 1: %v", err)
	}
	if res.RemovedTemps != 1 || res.RemovedTempBytes != int64(len("stale temp")) || res.RemovedQuarantine != 0 {
		t.Fatalf("phase 1 result = %+v", res)
	}
	if _, err := os.Lstat(oldTemp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old temp not removed: %v", err)
	}
	for _, keep := range []string{freshTemp, foreign} {
		if _, err := os.Lstat(keep); err != nil {
			t.Fatalf("cleanup removed %s: %v", keep, err)
		}
	}
	if _, err := os.Lstat(symlinkTemp); err != nil {
		t.Fatalf("cleanup removed symlink temp: %v", err)
	}
	gotSentinel, err := os.ReadFile(outsideSentinel)
	if err != nil || string(gotSentinel) != "pacman sentinel" {
		t.Fatalf("outside sentinel changed: %q / %v", gotSentinel, err)
	}
	if _, err := os.Stat(filepath.Join(root, "quarantine", qBefore[0])); err != nil {
		t.Fatalf("cleanup removed valid quarantine early: %v", err)
	}
	if _, err := os.Stat(filepath.Join(foreignQ, "keep")); err != nil {
		t.Fatalf("cleanup removed foreign quarantine dir: %v", err)
	}
	for _, digest := range []string{digestOf(a), digestOf(b), digestOf(qdata)} {
		if digest == digestOf(qdata) {
			continue
		}
		if _, err := c.Verify(digest); err != nil {
			t.Fatalf("cleanup touched blob %s: %v", digest, err)
		}
	}

	// Phase 2: advance clock past quarantine TTL; temp max age large enough to keep fresh.
	res, err = c.Cleanup(CleanupOptions{
		Now:              now.Add(8 * 24 * time.Hour),
		TempMaxAge:       365 * 24 * time.Hour,
		QuarantineMaxAge: 7 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Cleanup phase 2: %v", err)
	}
	if res.RemovedQuarantine != 1 || res.RemovedQuarantineBytes <= 0 {
		t.Fatalf("phase 2 result = %+v", res)
	}
	if _, err := os.Lstat(filepath.Join(root, "quarantine", qBefore[0])); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired quarantine entry still exists: %v", err)
	}
	if _, err := os.Stat(filepath.Join(foreignQ, "keep")); err != nil {
		t.Fatalf("phase 2 removed foreign quarantine dir: %v", err)
	}
	if _, err := os.Stat(freshTemp); err != nil {
		t.Fatalf("phase 2 removed fresh temp: %v", err)
	}
	if _, err := os.Stat(outsideSentinel); err != nil {
		t.Fatalf("phase 2 removed outside sentinel: %v", err)
	}
	for _, digest := range []string{digestOf(a), digestOf(b)} {
		if _, err := c.Verify(digest); err != nil {
			t.Fatalf("phase 2 touched blob %s: %v", digest, err)
		}
	}

	if _, err := c.Cleanup(CleanupOptions{TempMaxAge: -time.Second}); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("negative cleanup option err = %v, want ErrInvalidOption", err)
	}
}

func TestCleanupQuarantineCapsAndBounds(t *testing.T) {
	root := testRoot(t)
	clock := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	c := openTestCache(t, root, Config{
		MaxBlobSize: 1 << 20,
		Now:         func() time.Time { return clock },
	})

	makeQuarantine := func(tag string) {
		payload := []byte("quarantine-cap-" + tag)
		info, err := c.Put(bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("Put %s: %v", tag, err)
		}
		if _, err := c.Quarantine(info.Digest, "cap_test"); err != nil {
			t.Fatalf("Quarantine %s: %v", tag, err)
		}
	}
	makeQuarantine("one")
	clock = clock.Add(time.Second)
	makeQuarantine("two")
	if entries := dirNames(t, filepath.Join(root, "quarantine")); len(entries) != 2 {
		t.Fatalf("quarantine entries = %v, want 2", entries)
	}
	// Not stale, but max entries 1 must evict the oldest entry only.
	res, err := c.Cleanup(CleanupOptions{
		Now:                  clock.Add(time.Hour),
		TempMaxAge:           365 * 24 * time.Hour,
		QuarantineMaxAge:     365 * 24 * time.Hour,
		QuarantineMaxEntries: 1,
		QuarantineMaxBytes:   1 << 20,
	})
	if err != nil {
		t.Fatalf("Cleanup cap entries: %v", err)
	}
	if res.RemovedQuarantine != 1 {
		t.Fatalf("cap cleanup result = %+v, want 1 removed", res)
	}
	if entries := dirNames(t, filepath.Join(root, "quarantine")); len(entries) != 1 {
		t.Fatalf("quarantine entries after cap = %v, want 1", entries)
	}
	// Max bytes below entry size removes the remaining entry.
	res, err = c.Cleanup(CleanupOptions{
		Now:                  clock.Add(time.Hour),
		TempMaxAge:           365 * 24 * time.Hour,
		QuarantineMaxAge:     365 * 24 * time.Hour,
		QuarantineMaxEntries: 10,
		QuarantineMaxBytes:   1,
	})
	if err != nil {
		t.Fatalf("Cleanup cap bytes: %v", err)
	}
	if res.RemovedQuarantine != 1 {
		t.Fatalf("byte cap cleanup result = %+v, want 1 removed", res)
	}
	if entries := dirNames(t, filepath.Join(root, "quarantine")); len(entries) != 0 {
		t.Fatalf("quarantine entries after byte cap = %v", entries)
	}

	// Bounded removal limit leaves entries and reports truncation.
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	tmpDir := filepath.Join(root, "tmp")
	old := now.Add(-72 * time.Hour)
	for i := 0; i < 3; i++ {
		name := tempPrefix + strings.Repeat(fmt.Sprintf("%x", i), 32)
		p := filepath.Join(tmpDir, name)
		if err := os.WriteFile(p, []byte("old"), 0o600); err != nil {
			t.Fatalf("write temp %d: %v", i, err)
		}
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatalf("Chtimes temp %d: %v", i, err)
		}
	}
	res, err = c.Cleanup(CleanupOptions{
		Now:         now,
		TempMaxAge:  time.Hour,
		MaxRemovals: 1,
	})
	if err != nil {
		t.Fatalf("Cleanup bounded removals: %v", err)
	}
	if res.RemovedTemps != 1 || !res.Truncated {
		t.Fatalf("bounded cleanup result = %+v, want 1 removed and truncated", res)
	}
}

func TestFaultInjection(t *testing.T) {
	t.Run("temp fsync failure", func(t *testing.T) {
		c, root := newTestCache(t, Config{MaxBlobSize: 1 << 20})
		orig := c.fs.syncFile
		injected := errors.New("injected temp sync failure")
		c.fs.syncFile = func(*os.File) error { return injected }
		data := []byte("fsync-fault")
		_, err := c.Put(bytes.NewReader(data))
		if !errors.Is(err, injected) {
			t.Fatalf("Put with fsync failure = %v, want %v", err, injected)
		}
		c.fs.syncFile = orig
		if _, err := os.Lstat(blobPath(root, digestOf(data))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("blob published despite file fsync failure: %v", err)
		}
		if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
			t.Fatalf("temp left after fsync failure: %v", names)
		}
		if _, err := c.Put(bytes.NewReader(data)); err != nil {
			t.Fatalf("Put after restoring fsync: %v", err)
		}
	})

	t.Run("rename failure", func(t *testing.T) {
		c, root := newTestCache(t, Config{MaxBlobSize: 1 << 20})
		orig := c.fs.renameAt
		injected := errors.New("injected rename failure")
		c.fs.renameAt = func(int, string, int, string) error { return injected }
		data := []byte("rename-fault")
		_, err := c.Put(bytes.NewReader(data))
		if !errors.Is(err, injected) {
			t.Fatalf("Put with rename failure = %v, want %v", err, injected)
		}
		c.fs.renameAt = orig
		if _, err := c.Open(digestOf(data)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("blob published despite rename failure: %v", err)
		}
		if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
			t.Fatalf("temp left after rename failure: %v", names)
		}
		if _, err := c.Put(bytes.NewReader(data)); err != nil {
			t.Fatalf("Put after restoring rename: %v", err)
		}
	})

	t.Run("directory fsync failure after publish", func(t *testing.T) {
		c, root := newTestCache(t, Config{MaxBlobSize: 1 << 20})
		first, second := findSamePrefixPayloads(t, "dirsync")
		if _, err := c.Put(bytes.NewReader(first)); err != nil {
			t.Fatalf("pre-Put first: %v", err)
		}
		orig := c.fs.syncDir
		injected := errors.New("injected dir sync failure")
		c.fs.syncDir = func(int) error { return injected }
		_, err := c.Put(bytes.NewReader(second))
		if !errors.Is(err, injected) {
			t.Fatalf("Put with dir sync failure = %v, want %v", err, injected)
		}
		c.fs.syncDir = orig
		if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
			t.Fatalf("temp left after dir sync failure: %v", names)
		}
		// The atomic rename may already have made valid bytes visible; if so
		// they must still verify cleanly. A failure is never reported as success.
		if _, statErr := os.Lstat(blobPath(root, digestOf(second))); statErr == nil {
			if _, err := c.Verify(digestOf(second)); err != nil {
				t.Fatalf("blob visible after failed dir sync is invalid: %v", err)
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("unexpected stat after dir sync fault: %v", statErr)
		}
	})

	t.Run("quarantine rename failure never returns corrupt bytes", func(t *testing.T) {
		c, root := newTestCache(t, Config{MaxBlobSize: 1 << 20})
		data := []byte("quarantine-fault")
		digest := digestOf(data)
		if _, err := c.Put(bytes.NewReader(data)); err != nil {
			t.Fatalf("Put: %v", err)
		}
		corruptBlob(t, root, digest, []byte("corrupt"))
		orig := c.fs.renameAt
		injected := errors.New("injected quarantine rename failure")
		c.fs.renameAt = func(int, string, int, string) error { return injected }
		blob, err := c.Open(digest)
		if blob != nil {
			t.Fatalf("Open returned blob during quarantine fault")
		}
		requireErrIs(t, err, ErrCorrupt, "Open corrupt with quarantine fault")
		if !errors.Is(err, injected) {
			t.Fatalf("Open error = %v, want quarantined stack containing %v", err, injected)
		}
		if _, err := os.Lstat(blobPath(root, digest)); err != nil {
			t.Fatalf("corrupt blob vanished despite failed quarantine rename: %v", err)
		}
		if entries := dirNames(t, filepath.Join(root, "quarantine")); len(entries) != 0 {
			t.Fatalf("empty quarantine entry left after failed move: %v", entries)
		}
		c.fs.renameAt = orig
		if _, err := c.Open(digest); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("second Open = %v, want ErrCorrupt", err)
		}
		if _, err := os.Lstat(blobPath(root, digest)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("corrupt blob still present after successful quarantine: %v", err)
		}
		if entries := dirNames(t, filepath.Join(root, "quarantine")); len(entries) != 1 {
			t.Fatalf("quarantine entries after successful quarantine = %v, want 1", entries)
		}
	})

	t.Run("random source failure", func(t *testing.T) {
		c, root := newTestCache(t, Config{MaxBlobSize: 1 << 20})
		orig := c.fs.rand
		injected := errors.New("injected rand failure")
		c.fs.rand = failingRand{err: injected}
		if _, err := c.Put(bytes.NewReader([]byte("rand-fault"))); !errors.Is(err, injected) {
			t.Fatalf("Put with rand failure = %v, want %v", err, injected)
		}
		c.fs.rand = orig
		if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
			t.Fatalf("temp left after rand failure: %v", names)
		}
	})
}

type failingRand struct{ err error }

func (r failingRand) Read([]byte) (int, error) { return 0, r.err }

func TestOpenRootValidationAndClose(t *testing.T) {
	base := t.TempDir()
	if _, err := Open("", Config{}); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("Open empty = %v, want ErrInvalidOption", err)
	}
	if _, err := Open("relative/cache", Config{}); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("Open relative = %v, want ErrInvalidOption", err)
	}
	if _, err := Open(filepath.Join(base, "neg"), Config{MaxBlobSize: -1}); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("Open negative max = %v, want ErrInvalidOption", err)
	}

	// Symlinked root is rejected.
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink root: %v", err)
	}
	if _, err := Open(link, Config{}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Open symlink root = %v, want ErrUnsafePath", err)
	}

	// Root with non-0700 mode is rejected.
	badMode := filepath.Join(base, "badmode")
	if err := os.Mkdir(badMode, 0o700); err != nil {
		t.Fatalf("mkdir badmode: %v", err)
	}
	if err := os.Chmod(badMode, 0o755); err != nil {
		t.Fatalf("chmod badmode: %v", err)
	}
	if _, err := Open(badMode, Config{}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Open 0755 root = %v, want ErrUnsafePath", err)
	}
	_ = os.Chmod(badMode, 0o700)

	// Existing unsafe subdirectory is rejected.
	badSub := filepath.Join(base, "badsub")
	if err := os.Mkdir(badSub, 0o700); err != nil {
		t.Fatalf("mkdir badsub: %v", err)
	}
	if err := os.Mkdir(filepath.Join(badSub, "tmp"), 0o755); err != nil {
		t.Fatalf("mkdir bad tmp: %v", err)
	}
	if _, err := Open(badSub, Config{}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Open unsafe subdir = %v, want ErrUnsafePath", err)
	}

	// Existing symlinked subdirectory is rejected.
	symSub := filepath.Join(base, "symsub")
	if err := os.Mkdir(symSub, 0o700); err != nil {
		t.Fatalf("mkdir symsub: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(symSub, "tmp")); err != nil {
		t.Fatalf("symlink tmp subdir: %v", err)
	}
	if _, err := Open(symSub, Config{}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Open symlink subdir = %v, want ErrUnsafePath", err)
	}

	// Missing nested root is created with 0700 and works.
	created := filepath.Join(base, "nested", "cache")
	c, err := Open(created, Config{MaxBlobSize: 1024})
	if err != nil {
		t.Fatalf("Open missing nested root: %v", err)
	}
	if c.Root() != created || c.MaxBlobSize() != 1024 {
		t.Fatalf("Root/MaxBlobSize = %q/%d", c.Root(), c.MaxBlobSize())
	}
	st, err := os.Stat(created)
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("created root mode = %v / %v", st, err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := c.Put(bytes.NewReader([]byte("after close"))); !errors.Is(err, ErrClosed) {
		t.Fatalf("Put after Close = %v, want ErrClosed", err)
	}
	if _, err := c.Open(strings.Repeat("a", 64)); !errors.Is(err, ErrClosed) {
		t.Fatalf("Open after Close = %v, want ErrClosed", err)
	}
	if _, err := c.Usage(UsageOptions{}); !errors.Is(err, ErrClosed) {
		t.Fatalf("Usage after Close = %v, want ErrClosed", err)
	}
}

func TestConcurrentPutOpen(t *testing.T) {
	c, _ := newTestCache(t, Config{MaxBlobSize: 1 << 20})
	shared := bytes.Repeat([]byte("concurrent-shared-blob-data-"), 512)
	sharedDigest := digestOf(shared)
	if _, err := c.Put(bytes.NewReader(shared)); err != nil {
		t.Fatalf("initial Put: %v", err)
	}

	const (
		writers       = 4
		readerWorkers = 4
		iterations    = 4
	)
	start := make(chan struct{})
	errCh := make(chan error, writers*iterations+readerWorkers*iterations+1)
	var wg sync.WaitGroup
	var mu sync.Mutex
	unique := make(map[string][]byte)

	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			<-start
			for i := 0; i < iterations; i++ {
				payload := []byte(fmt.Sprintf("writer-%d-iter-%d-unique-payload", w, i))
				info, err := c.Put(bytes.NewReader(payload))
				if err != nil {
					errCh <- fmt.Errorf("writer %d iter %d Put unique: %w", w, i, err)
					return
				}
				mu.Lock()
				unique[info.Digest] = payload
				mu.Unlock()

				info2, err := c.Put(bytes.NewReader(shared))
				if err != nil {
					errCh <- fmt.Errorf("writer %d iter %d Put shared: %w", w, i, err)
					return
				}
				if info2.Digest != sharedDigest || info2.Size != int64(len(shared)) {
					errCh <- fmt.Errorf("writer %d iter %d shared info %+v", w, i, info2)
					return
				}
			}
		}(w)
	}
	for r := 0; r < readerWorkers; r++ {
		wg.Add(1)
		go func(r int) {
			defer wg.Done()
			<-start
			for i := 0; i < iterations*4; i++ {
				blob, err := c.Open(sharedDigest)
				if err != nil {
					errCh <- fmt.Errorf("reader %d iter %d Open: %w", r, i, err)
					return
				}
				got, err := io.ReadAll(blob)
				closeErr := blob.Close()
				if err != nil || closeErr != nil {
					errCh <- fmt.Errorf("reader %d iter %d read/close: %v / %v", r, i, err, closeErr)
					return
				}
				if !bytes.Equal(got, shared) {
					errCh <- fmt.Errorf("reader %d iter %d content mismatch", r, i)
					return
				}
			}
		}(r)
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}

	if len(unique) == 0 {
		t.Fatal("no unique blobs recorded")
	}
	for digest, want := range unique {
		blob, err := c.Open(digest)
		if err != nil {
			t.Fatalf("post-concurrency Open %s: %v", digest, err)
		}
		got, err := io.ReadAll(blob)
		_ = blob.Close()
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("post-concurrency Read %s: %v", digest, err)
		}
	}
	if _, err := c.Verify(sharedDigest); err != nil {
		t.Fatalf("final Verify shared: %v", err)
	}
}

func TestIsQuarantineIDRecognizesProductionAndLegacy(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"q-0123456789ab-1234567890-abcdef12", true},
		{"q-0123456789ab-1234567890-abcd", true},
		{"q-0123456789ab-1234567890-abcdef1", false},
		{"q-0123456789ab-1234567890-abcde", false},
		{"q-0123456789ab-1234567890-ABCDEF12", false},
		{"q-0123456789ab-1234567890-xyz12345", false},
		{"q-0123456789ab-123-abcdef12", true},
		{"q-0123456789ab-123-abcd", true},
		{"not-q-0123456789ab-123-abcdef12", false},
	} {
		if got := isQuarantineID(tc.name); got != tc.want {
			t.Errorf("isQuarantineID(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestBlobLockStrictBoundedAndNoChmod(t *testing.T) {
	t.Run("new lock exact 0600 under restrictive umask", func(t *testing.T) {
		c, root := newTestCache(t, Config{MaxBlobSize: 1 << 20})
		data := []byte("lock-mode-umask-payload")
		digest := digestOf(data)
		if err := c.EnsurePrivateDir("blobs/sha256/" + digest[:2]); err != nil {
			t.Fatalf("EnsurePrivateDir shard: %v", err)
		}
		oldMask := syscall.Umask(0o777)
		defer syscall.Umask(oldMask)
		if _, err := c.Put(bytes.NewReader(data)); err != nil {
			t.Fatalf("Put: %v", err)
		}
		lockPath := filepath.Join(root, "locks", "blob-"+digest+".lock")
		info, err := os.Lstat(lockPath)
		if err != nil {
			t.Fatalf("Lstat lock: %v", err)
		}
		st := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || st.Mode&0o7777 != 0o600 || st.Nlink != 1 || int(st.Uid) != os.Geteuid() {
			t.Fatalf("new lock stat = mode=%v raw=%04o nlink=%d uid=%d", info.Mode(), st.Mode&0o7777, st.Nlink, st.Uid)
		}
		if _, err := c.Verify(digest); err != nil {
			t.Fatalf("Verify after Put: %v", err)
		}
	})

	t.Run("existing unsafe lock rejected without chmod or replacement", func(t *testing.T) {
		data := []byte("existing-unsafe-lock-payload")
		digest := digestOf(data)
		for _, tc := range []struct {
			name string
			mode uint32
		}{
			{"mode-0644", 0o644},
			{"mode-0400", 0o400},
			{"mode-0000", 0o000},
			{"setuid", 0o4600},
			{"setgid", 0o2600},
			{"sticky", 0o1600},
		} {
			t.Run(tc.name, func(t *testing.T) {
				c, root := newTestCache(t, Config{MaxBlobSize: 1 << 20})
				lockPath := filepath.Join(root, "locks", "blob-"+digest+".lock")
				if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := syscall.Chmod(lockPath, tc.mode); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(lockPath, 0o600) })
				before, err := os.Lstat(lockPath)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := c.Put(bytes.NewReader(data)); !errors.Is(err, ErrUnsafePath) {
					t.Fatalf("Put with lock mode %04o err = %v, want ErrUnsafePath", tc.mode, err)
				}
				after, err := os.Lstat(lockPath)
				if err != nil {
					t.Fatalf("Lstat lock after: %v", err)
				}
				bst := before.Sys().(*syscall.Stat_t)
				ast := after.Sys().(*syscall.Stat_t)
				if before.Mode() != after.Mode() || bst.Ino != ast.Ino || ast.Mode&0o7777 != tc.mode {
					t.Fatalf("unsafe lock modified: before=%v/%04o ino=%d after=%v/%04o ino=%d",
						before.Mode(), bst.Mode&0o7777, bst.Ino, after.Mode(), ast.Mode&0o7777, ast.Ino)
				}
				if _, err := os.Lstat(blobPath(root, digest)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("blob published despite unsafe lock: %v", err)
				}
				if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
					t.Fatalf("tmp not empty after unsafe lock: %v", names)
				}
			})
		}
	})

	t.Run("existing hardlink lock rejected", func(t *testing.T) {
		c, root := newTestCache(t, Config{MaxBlobSize: 1 << 20})
		data := []byte("hardlink-lock-payload")
		digest := digestOf(data)
		lockPath := filepath.Join(root, "locks", "blob-"+digest+".lock")
		if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(lockPath, 0o600); err != nil {
			t.Fatal(err)
		}
		peer := filepath.Join(root, "locks", "hardlink-peer")
		if err := os.Link(lockPath, peer); err != nil {
			t.Fatal(err)
		}
		before, _ := os.Lstat(lockPath)
		if _, err := c.Put(bytes.NewReader(data)); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("Put with hardlinked lock err = %v, want ErrUnsafePath", err)
		}
		after, err := os.Lstat(lockPath)
		if err != nil {
			t.Fatal(err)
		}
		bst, ast := before.Sys().(*syscall.Stat_t), after.Sys().(*syscall.Stat_t)
		if ast.Nlink != 2 || ast.Ino != bst.Ino || ast.Mode&0o7777 != 0o600 {
			t.Fatalf("hardlinked lock modified: nlink=%d ino=%d mode=%04o", ast.Nlink, ast.Ino, ast.Mode&0o7777)
		}
		if _, err := os.Lstat(peer); err != nil {
			t.Fatalf("hardlink peer removed: %v", err)
		}
	})

	t.Run("existing symlink lock rejected", func(t *testing.T) {
		c, root := newTestCache(t, Config{MaxBlobSize: 1 << 20})
		data := []byte("symlink-lock-payload")
		digest := digestOf(data)
		target := filepath.Join(root, "locks", "lock-target")
		if err := os.WriteFile(target, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(target, 0o600); err != nil {
			t.Fatal(err)
		}
		lockPath := filepath.Join(root, "locks", "blob-"+digest+".lock")
		if err := os.Symlink(target, lockPath); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Put(bytes.NewReader(data)); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("Put with symlink lock err = %v, want ErrUnsafePath", err)
		}
		info, err := os.Lstat(lockPath)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("lock symlink replaced: %v %v", info, err)
		}
		tinfo, err := os.Lstat(target)
		if err != nil || tinfo.Mode().Perm() != 0o600 {
			t.Fatalf("lock symlink target modified: %v %v", tinfo, err)
		}
	})

	t.Run("bounded wait and cancellation", func(t *testing.T) {
		c, _ := newTestCache(t, Config{MaxBlobSize: 1 << 20})
		digest := digestOf([]byte("contended-blob"))
		release, err := c.AcquireBlobLock(context.Background(), digest)
		if err != nil {
			t.Fatalf("AcquireBlobLock: %v", err)
		}
		defer release()
		start := time.Now()
		_, err = c.lockBlobContext(context.Background(), digest, 50*time.Millisecond)
		elapsed := time.Since(start)
		if !errors.Is(err, ErrLockBusy) {
			t.Fatalf("bounded lock err = %v, want ErrLockBusy", err)
		}
		if elapsed < 40*time.Millisecond || elapsed > time.Second {
			t.Fatalf("bounded lock elapsed = %s, want ~50ms and <1s", elapsed)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		start = time.Now()
		_, err = c.lockBlobContext(ctx, digest, 2*time.Second)
		elapsed = time.Since(start)
		if !errors.Is(err, ErrLockBusy) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("canceled lock err = %v, want ErrLockBusy+DeadlineExceeded", err)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("canceled lock waited too long: %s", elapsed)
		}
	})

	t.Run("PutExpect waits for lock release", func(t *testing.T) {
		c, _ := newTestCache(t, Config{MaxBlobSize: 1 << 20})
		data := []byte("putexpect-contended-payload")
		digest := digestOf(data)
		release, err := c.AcquireBlobLock(context.Background(), digest)
		if err != nil {
			t.Fatalf("AcquireBlobLock: %v", err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			time.Sleep(40 * time.Millisecond)
			release()
		}()
		start := time.Now()
		info, err := c.PutExpect(bytes.NewReader(data), digest, int64(len(data)))
		elapsed := time.Since(start)
		<-done
		if err != nil {
			t.Fatalf("PutExpect under transient contention: %v", err)
		}
		if info.Digest != digest || info.Size != int64(len(data)) {
			t.Fatalf("PutExpect info = %+v", info)
		}
		if elapsed < 30*time.Millisecond || elapsed > time.Second {
			t.Fatalf("PutExpect contention wait = %s, want bounded retry", elapsed)
		}
	})

	t.Run("Quarantine uses strict lock semantics", func(t *testing.T) {
		c, root := newTestCache(t, Config{MaxBlobSize: 1 << 20})
		data := []byte("quarantine-strict-lock")
		digest := digestOf(data)
		if _, err := c.Put(bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		lockPath := filepath.Join(root, "locks", "blob-"+digest+".lock")
		if err := syscall.Chmod(lockPath, 0o4600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(lockPath, 0o600) })
		if _, err := c.Quarantine(digest, "manual_review"); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("Quarantine with unsafe lock err = %v, want ErrUnsafePath", err)
		}
		info, err := os.Lstat(lockPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 || info.Sys().(*syscall.Stat_t).Mode&0o7777 != 0o4600 {
			t.Fatalf("unsafe lock mode coerced: %v raw=%04o", info.Mode(), info.Sys().(*syscall.Stat_t).Mode&0o7777)
		}
		if _, err := os.Lstat(blobPath(root, digest)); err != nil {
			t.Fatalf("Quarantine unsafe lock removed blob: %v", err)
		}
		if err := syscall.Chmod(lockPath, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Quarantine(digest, "manual_review"); err != nil {
			t.Fatalf("Quarantine after restoring lock mode: %v", err)
		}
	})
}

func TestQuarantineIfCorruptLockedOnlyMovesStillCorrupt(t *testing.T) {
	data := []byte("quarantine-if-unchanged-payload")
	digest := digestOf(data)

	t.Run("stale corruption observation does not quarantine valid replacement", func(t *testing.T) {
		c, root := newTestCache(t, Config{MaxBlobSize: 1 << 20})
		if _, err := c.Put(bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		unlock, err := c.AcquireBlobLock(context.Background(), digest)
		if err != nil {
			t.Fatalf("AcquireBlobLock: %v", err)
		}
		corruptBlob(t, root, digest, []byte("stale corrupt bytes"))
		// Simulate a replacement with valid bytes before the stale
		// corruption observation is acted on.
		path := blobPath(root, digest)
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o400); err != nil {
			t.Fatal(err)
		}
		rec, moved, qerr := c.QuarantineIfCorruptLocked(digest, "existing_digest_mismatch")
		unlock()
		if qerr != nil {
			t.Fatalf("QuarantineIfCorruptLocked: %v", qerr)
		}
		if moved || rec != (QuarantineRecord{}) {
			t.Fatalf("moved=%v rec=%+v, want no-op for newly valid bytes", moved, rec)
		}
		if entries := dirNames(t, filepath.Join(root, "quarantine")); len(entries) != 0 {
			t.Fatalf("newly valid blob was quarantined: %v", entries)
		}
		if _, err := c.Verify(digest); err != nil {
			t.Fatalf("valid replacement damaged: %v", err)
		}
	})

	t.Run("still corrupt is quarantined once", func(t *testing.T) {
		c, root := newTestCache(t, Config{MaxBlobSize: 1 << 20})
		if _, err := c.Put(bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		unlock, err := c.AcquireBlobLock(context.Background(), digest)
		if err != nil {
			t.Fatalf("AcquireBlobLock: %v", err)
		}
		corruptBlob(t, root, digest, []byte("still corrupt bytes"))
		rec, moved, qerr := c.QuarantineIfCorruptLocked(digest, "existing_digest_mismatch")
		unlock()
		if qerr != nil || !moved {
			t.Fatalf("QuarantineIfCorruptLocked moved=%v err=%v", moved, qerr)
		}
		if rec.Digest != digest || rec.Reason != "existing_digest_mismatch" {
			t.Fatalf("quarantine record = %+v", rec)
		}
		if _, err := os.Lstat(blobPath(root, digest)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("corrupt blob remained: %v", err)
		}
		if entries := dirNames(t, filepath.Join(root, "quarantine")); len(entries) != 1 {
			t.Fatalf("quarantine entries = %v, want 1", entries)
		}
	})

	t.Run("missing blob is a no-op", func(t *testing.T) {
		c, root := newTestCache(t, Config{MaxBlobSize: 1 << 20})
		if _, err := c.Put(bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		unlock, err := c.AcquireBlobLock(context.Background(), digest)
		if err != nil {
			t.Fatalf("AcquireBlobLock: %v", err)
		}
		if err := os.Remove(blobPath(root, digest)); err != nil {
			t.Fatal(err)
		}
		rec, moved, qerr := c.QuarantineIfCorruptLocked(digest, "existing_digest_mismatch")
		unlock()
		if qerr != nil || moved || rec != (QuarantineRecord{}) {
			t.Fatalf("missing: moved=%v rec=%+v err=%v, want no-op", moved, rec, qerr)
		}
		if entries := dirNames(t, filepath.Join(root, "quarantine")); len(entries) != 0 {
			t.Fatalf("quarantine entries = %v, want none", entries)
		}
	})
}
