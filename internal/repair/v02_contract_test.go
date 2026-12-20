package repair

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"pscku/internal/cache"
	"pscku/internal/externalsource"
)

var v02ContractFixedTime = time.Date(2031, 2, 3, 4, 5, 6, 0, time.UTC)

func v02ContractNow() time.Time { return v02ContractFixedTime }

type v02ContractFixture struct {
	base  string
	state string
	cache string
}

func v02ContractNewFixture(t *testing.T) *v02ContractFixture {
	t.Helper()
	base := t.TempDir()
	f := &v02ContractFixture{
		base:  base,
		state: filepath.Join(base, "state", "v1"),
		cache: filepath.Join(base, "cache", "v1"),
	}
	for _, dir := range []string{f.state, f.cache} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatalf("chmod %s: %v", dir, err)
		}
	}
	return f
}

func v02ContractMkdir(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func v02ContractWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir parent of %s: %v", path, err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func v02ContractWriteJSON(t *testing.T, path string, v any) []byte {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("marshal %s: %v", path, err)
	}
	data = append(data, '\n')
	v02ContractWriteFile(t, path, data, 0o600)
	return data
}

func v02ContractDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func v02ContractBlobPath(cacheRoot, digest string) string {
	return filepath.Join(cacheRoot, "blobs", "sha256", digest[:2], digest[2:])
}

func v02ContractOpenCache(t *testing.T, root string) *cache.Cache {
	t.Helper()
	c, err := cache.Open(root, cache.Config{Now: v02ContractNow})
	if err != nil {
		t.Fatalf("cache.Open: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("cache.Close: %v", err)
		}
	})
	return c
}

func v02ContractPutBlob(t *testing.T, c *cache.Cache, data []byte) string {
	t.Helper()
	digest := v02ContractDigest(data)
	if _, err := c.PutExpect(bytes.NewReader(data), digest, int64(len(data))); err != nil {
		t.Fatalf("PutExpect %s: %v", digest, err)
	}
	return digest
}

func v02ContractReadBlob(t *testing.T, c *cache.Cache, digest string, want []byte) {
	t.Helper()
	b, err := c.Open(digest)
	if err != nil {
		t.Fatalf("cache.Open(%s): %v", digest, err)
	}
	data, rerr := io.ReadAll(b)
	cerr := b.Close()
	if rerr != nil {
		t.Fatalf("read blob %s: %v", digest, rerr)
	}
	if cerr != nil {
		t.Fatalf("close blob %s: %v", digest, cerr)
	}
	if !bytes.Equal(data, want) {
		t.Fatalf("blob %s = %q, want %q", digest, data, want)
	}
}

func v02ContractSourceState(id, manifestDigest, signatureDigest string, manifestSize, signatureSize int64) *externalsource.State {
	return &externalsource.State{
		Schema:              externalsource.SchemaStateV1,
		SourceID:            id,
		ConfigSHA256:        strings.Repeat("ab", 32),
		Revision:            7,
		GeneratedAt:         v02ContractFixedTime.Add(-3 * time.Second),
		FetchedAt:           v02ContractFixedTime.Add(-2 * time.Second),
		VerifiedAt:          v02ContractFixedTime.Add(-time.Second),
		VerifiedFingerprint: strings.Repeat("CD", 20),
		ManifestBlob:        manifestDigest,
		SignatureBlob:       signatureDigest,
		ManifestSize:        manifestSize,
		SignatureSize:       signatureSize,
	}
}

func v02ContractWriteSourceState(t *testing.T, stateRoot, id string, st *externalsource.State) string {
	t.Helper()
	path := filepath.Join(stateRoot, "sources", id+".json")
	if err := externalsource.WriteStateAtomic(path, st); err != nil {
		t.Fatalf("WriteStateAtomic(%s): %v", path, err)
	}
	return path
}

func v02ContractEncodeState(t *testing.T, st *externalsource.State) []byte {
	t.Helper()
	data, err := externalsource.EncodeState(st)
	if err != nil {
		t.Fatalf("EncodeState(%s): %v", st.SourceID, err)
	}
	return data
}

type v02ContractConfirmer struct {
	calls  int
	prompt string
	answer bool
	err    error
}

func (c *v02ContractConfirmer) Confirm(_ context.Context, prompt string) (bool, error) {
	c.calls++
	c.prompt = prompt
	if c.err != nil {
		return false, c.err
	}
	return c.answer, nil
}

func v02ContractRequireError(t *testing.T, err error, code string, exit int) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %s (exit %d), got nil", code, exit)
	}
	var re *Error
	if !errors.As(err, &re) {
		t.Fatalf("expected *Error %s (exit %d), got %T: %v", code, exit, err, err)
	}
	if re.Code != code || re.ExitCode != exit {
		t.Fatalf("got error %s (exit %d), want %s (exit %d): %v", re.Code, re.ExitCode, code, exit, err)
	}
}

func v02ContractHasAction(recs []ActionRecord, action, target string) bool {
	for _, r := range recs {
		if r.Action == action && r.Target == target && r.Result == "ok" {
			return true
		}
	}
	return false
}

type v02ContractSnapEntry struct {
	Kind   string
	Perm   os.FileMode
	Data   string
	Target string
}

func v02ContractSnapshotTree(t *testing.T, root string) map[string]v02ContractSnapEntry {
	t.Helper()
	out := make(map[string]v02ContractSnapEntry)
	err := filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		if rel == "." {
			return nil
		}
		info, lerr := os.Lstat(path)
		if lerr != nil {
			return lerr
		}
		entry := v02ContractSnapEntry{Perm: info.Mode().Perm()}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			entry.Kind = "symlink"
			target, rlerr := os.Readlink(path)
			if rlerr != nil {
				return rlerr
			}
			entry.Target = target
		case info.IsDir():
			entry.Kind = "dir"
		case info.Mode().IsRegular():
			entry.Kind = "file"
			data, raerr := os.ReadFile(path)
			if raerr != nil {
				return raerr
			}
			entry.Data = string(data)
		default:
			entry.Kind = "other"
		}
		out[filepath.ToSlash(rel)] = entry
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", root, err)
	}
	return out
}

func v02ContractAssertTreesEqual(t *testing.T, label string, before, after map[string]v02ContractSnapEntry) {
	t.Helper()
	for k, b := range before {
		a, ok := after[k]
		if !ok {
			t.Fatalf("%s: path %s disappeared", label, k)
		}
		if a != b {
			t.Fatalf("%s: path %s changed: before=%+v after=%+v", label, k, b, a)
		}
	}
	for k, a := range after {
		if _, ok := before[k]; !ok {
			t.Fatalf("%s: unexpected new path %s: %+v", label, k, a)
		}
	}
}

func v02ContractPickPrefix(used map[string]bool) string {
	const hexChars = "0123456789abcdef"
	for i := 0; i < len(hexChars); i++ {
		for j := 0; j < len(hexChars); j++ {
			candidate := string([]byte{hexChars[i], hexChars[j]})
			if !used[candidate] {
				used[candidate] = true
				return candidate
			}
		}
	}
	return ""
}

func v02ContractQuarantineReasons(t *testing.T, cacheRoot string) map[string]QuarantineReason {
	t.Helper()
	out := make(map[string]QuarantineReason)
	qroot := filepath.Join(cacheRoot, "quarantine")
	entries, err := os.ReadDir(qroot)
	if errors.Is(err, os.ErrNotExist) {
		return out
	}
	if err != nil {
		t.Fatalf("read quarantine dir: %v", err)
	}
	for _, de := range entries {
		if !de.IsDir() || !strings.HasPrefix(de.Name(), "q-") {
			continue
		}
		reasonPath := filepath.Join(qroot, de.Name(), "reason.json")
		data, rerr := os.ReadFile(reasonPath)
		if rerr != nil {
			t.Fatalf("read %s: %v", reasonPath, rerr)
		}
		var rec QuarantineReason
		if uerr := json.Unmarshal(data, &rec); uerr != nil {
			t.Fatalf("decode %s: %v", reasonPath, uerr)
		}
		if rec.OriginalPath != "" {
			out[rec.OriginalPath] = rec
		}
	}
	return out
}

func v02ContractWriteUnresolvedOperation(t *testing.T, stateRoot, id string) {
	t.Helper()
	now := formatTimestamp(v02ContractFixedTime)
	v02ContractWriteJSON(t, filepath.Join(stateRoot, "ops", id, "intent.json"), Intent{
		Schema:      IntentSchema,
		OperationID: id,
		CreatedAt:   now,
		Operation:   "INSTALL",
	})
	v02ContractWriteJSON(t, filepath.Join(stateRoot, "ops", id, "events", eventFileName(1)), Event{
		Schema:         EventSchema,
		OperationID:    id,
		Seq:            1,
		At:             now,
		Kind:           "CLASSIFIED",
		Phase:          "VERIFYING",
		Classification: "UNKNOWN_NEEDS_REVIEW",
	})
}

func TestV02ContractCacheBlobLayoutQuarantinesUnsafeEntries(t *testing.T) {
	f := v02ContractNewFixture(t)
	c := v02ContractOpenCache(t, f.cache)

	manifest := []byte("v02 canonical manifest bytes\n")
	signature := []byte("v02 canonical signature bytes\n")
	orphan := []byte("v02 unreferenced orphan bytes\n")
	manifestDigest := v02ContractPutBlob(t, c, manifest)
	signatureDigest := v02ContractPutBlob(t, c, signature)
	orphanDigest := v02ContractPutBlob(t, c, orphan)

	st := v02ContractSourceState("alpha", manifestDigest, signatureDigest, int64(len(manifest)), int64(len(signature)))
	if err := externalsource.WriteStateAtomic(filepath.Join(f.state, "sources", "alpha.json"), st); err != nil {
		t.Fatalf("WriteStateAtomic: %v", err)
	}
	sourcesBefore := v02ContractSnapshotTree(t, filepath.Join(f.state, "sources"))

	sentinelPath := filepath.Join(f.base, "outside-sentinel.txt")
	sentinelData := []byte("V02-OUTSIDE-SENTINEL-CONTENT\n")
	v02ContractWriteFile(t, sentinelPath, sentinelData, 0o600)

	used := map[string]bool{
		manifestDigest[:2]:  true,
		signatureDigest[:2]: true,
		orphanDigest[:2]:    true,
		"zz":                true,
		"AB":                true,
	}
	symlinkShardPrefix := v02ContractPickPrefix(used)
	fileShardPrefix := v02ContractPickPrefix(used)
	mixedShardPrefix := v02ContractPickPrefix(used)
	if symlinkShardPrefix == "" || fileShardPrefix == "" || mixedShardPrefix == "" {
		t.Fatal("could not allocate unused shard prefixes")
	}

	writeRaw := func(path string, data []byte) {
		t.Helper()
		v02ContractWriteFile(t, path, data, 0o600)
	}

	// Legacy full-digest basename inside an otherwise canonical shard.
	legacyRel := filepath.ToSlash(filepath.Join("blobs", "sha256", manifestDigest[:2], manifestDigest))
	writeRaw(filepath.Join(f.cache, filepath.FromSlash(legacyRel)), []byte("legacy full-digest basename"))

	// Invalid top-level and shard names.
	invalidShardRel := "blobs/sha256/zz"
	v02ContractMkdir(t, filepath.Join(f.cache, "blobs", "sha256", "zz"), 0o700)
	writeRaw(filepath.Join(f.cache, "blobs", "sha256", "zz", "child"), []byte("bad shard"))
	uppercaseShardRel := "blobs/sha256/AB"
	v02ContractMkdir(t, filepath.Join(f.cache, "blobs", "sha256", "AB"), 0o700)
	writeRaw(filepath.Join(f.cache, "blobs", "sha256", "AB", "child"), []byte("uppercase shard"))
	nonShaRel := "blobs/notsha"
	writeRaw(filepath.Join(f.cache, "blobs", "notsha"), []byte("bad top-level blob store entry"))

	// A valid-hex shard name that is a regular file rather than a directory.
	fileShardRel := "blobs/sha256/" + fileShardPrefix
	writeRaw(filepath.Join(f.cache, "blobs", "sha256", fileShardPrefix), []byte("shard is a regular file"))

	// A symlinked shard directory must be quarantined as a link, not followed.
	symlinkShardRel := "blobs/sha256/" + symlinkShardPrefix
	if err := os.Symlink(sentinelPath, filepath.Join(f.cache, "blobs", "sha256", symlinkShardPrefix)); err != nil {
		t.Fatalf("symlink shard: %v", err)
	}

	// A canonical shard containing directory, symlink, non-regular (FIFO),
	// invalid-name, and digest-mismatch entries.
	mixedShardDir := filepath.Join(f.cache, "blobs", "sha256", mixedShardPrefix)
	v02ContractMkdir(t, mixedShardDir, 0o700)
	dirName := strings.Repeat("a", 62)
	linkName := strings.Repeat("b", 62)
	fifoName := strings.Repeat("c", 62)
	shortName := strings.Repeat("d", 61)
	upperName := strings.Repeat("A", 62)
	mismatchName := strings.Repeat("e", 62)

	mixedDirRel := "blobs/sha256/" + mixedShardPrefix + "/" + dirName
	v02ContractMkdir(t, filepath.Join(mixedShardDir, dirName), 0o700)
	writeRaw(filepath.Join(mixedShardDir, dirName, "inside"), []byte("unexpected directory"))

	mixedLinkRel := "blobs/sha256/" + mixedShardPrefix + "/" + linkName
	if err := os.Symlink(sentinelPath, filepath.Join(mixedShardDir, linkName)); err != nil {
		t.Fatalf("symlink blob entry: %v", err)
	}

	mixedFIFORel := "blobs/sha256/" + mixedShardPrefix + "/" + fifoName
	if err := syscall.Mkfifo(filepath.Join(mixedShardDir, fifoName), 0o600); err != nil {
		t.Skipf("mkfifo unsupported in temp filesystem: %v", err)
	}
	if err := os.Chmod(filepath.Join(mixedShardDir, fifoName), 0o600); err != nil {
		t.Fatalf("chmod fifo: %v", err)
	}

	mixedShortRel := "blobs/sha256/" + mixedShardPrefix + "/" + shortName
	writeRaw(filepath.Join(mixedShardDir, shortName), []byte("short blob basename"))
	mixedUpperRel := "blobs/sha256/" + mixedShardPrefix + "/" + upperName
	writeRaw(filepath.Join(mixedShardDir, upperName), []byte("uppercase blob basename"))
	mixedMismatchRel := "blobs/sha256/" + mixedShardPrefix + "/" + mismatchName
	writeRaw(filepath.Join(mixedShardDir, mismatchName), []byte("content does not match its canonical path"))

	wantQuarantined := map[string]string{
		legacyRel:         "invalid_name",
		invalidShardRel:   "invalid_name",
		uppercaseShardRel: "invalid_name",
		nonShaRel:         "invalid_name",
		fileShardRel:      "unexpected_type",
		symlinkShardRel:   "symlink",
		mixedDirRel:       "unexpected_type",
		mixedLinkRel:      "symlink",
		mixedFIFORel:      "unexpected_type",
		mixedShortRel:     "invalid_name",
		mixedUpperRel:     "invalid_name",
		mixedMismatchRel:  "digest_mismatch",
	}

	confirm := &v02ContractConfirmer{answer: true}
	res, err := Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
		Confirm: confirm, Now: v02ContractNow,
	})
	if err != nil {
		t.Fatalf("cache maintenance: %v", err)
	}
	if confirm.calls != 1 {
		t.Fatalf("confirmation calls = %d, want 1", confirm.calls)
	}
	if !v02ContractHasAction(res.Repaired, ActionCacheMaintenance, "usage") {
		t.Fatalf("missing usage action: %+v", res.Repaired)
	}
	for rel := range wantQuarantined {
		if !v02ContractHasAction(res.Repaired, ActionCacheMaintenance, rel) {
			t.Errorf("missing quarantine action for %s: %+v", rel, res.Repaired)
		}
		if _, err := os.Lstat(filepath.Join(f.cache, filepath.FromSlash(rel))); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("invalid entry %s still exists (err=%v)", rel, err)
		}
	}

	reasons := v02ContractQuarantineReasons(t, f.cache)
	for rel, wantReason := range wantQuarantined {
		rec, ok := reasons[rel]
		if !ok {
			t.Errorf("missing quarantine reason record for %s", rel)
			continue
		}
		if rec.Reason != wantReason {
			t.Errorf("quarantine reason for %s = %q, want %q", rel, rec.Reason, wantReason)
		}
		if rec.Schema != QuarantineReasonSchema || rec.QuarantinedAt != formatTimestamp(v02ContractNow()) {
			t.Errorf("unexpected quarantine record for %s: %+v", rel, rec)
		}
	}

	// Quarantined symlinks remain symlinks and never follow their target.
	for _, rel := range []string{symlinkShardRel, mixedLinkRel} {
		rec, ok := reasons[rel]
		if !ok {
			continue
		}
		var itemPath string
		entries, err := os.ReadDir(filepath.Join(f.cache, "quarantine"))
		if err != nil {
			t.Fatalf("read cache quarantine: %v", err)
		}
		for _, de := range entries {
			if !de.IsDir() || !strings.HasPrefix(de.Name(), "q-") {
				continue
			}
			var got QuarantineReason
			data, rerr := os.ReadFile(filepath.Join(f.cache, "quarantine", de.Name(), "reason.json"))
			if rerr != nil {
				t.Fatalf("read reason: %v", rerr)
			}
			if json.Unmarshal(data, &got) == nil && got.OriginalPath == rec.OriginalPath {
				itemPath = filepath.Join(f.cache, "quarantine", de.Name(), "item")
				break
			}
		}
		if itemPath == "" {
			t.Errorf("could not locate quarantined item for %s", rel)
			continue
		}
		info, err := os.Lstat(itemPath)
		if err != nil {
			t.Errorf("lstat quarantined item for %s: %v", rel, err)
		} else if info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("quarantined item for %s is not a symlink (mode=%v)", rel, info.Mode())
		}
	}
	if got, err := os.ReadFile(sentinelPath); err != nil || !bytes.Equal(got, sentinelData) {
		t.Fatalf("outside sentinel changed (err=%v, data=%q)", err, got)
	}

	// Valid referenced blobs survive, the valid orphan is removed.
	if _, err := os.Lstat(v02ContractBlobPath(f.cache, orphanDigest)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("orphan blob still exists (err=%v)", err)
	}
	if _, err := c.Open(orphanDigest); !errors.Is(err, cache.ErrNotFound) {
		t.Errorf("cache.Open orphan error = %v, want ErrNotFound", err)
	}
	v02ContractReadBlob(t, c, manifestDigest, manifest)
	v02ContractReadBlob(t, c, signatureDigest, signature)
	v02ContractAssertTreesEqual(t, "valid source state", sourcesBefore, v02ContractSnapshotTree(t, filepath.Join(f.state, "sources")))
}

func TestV02ContractCacheBlobHardlinkIsQuarantined(t *testing.T) {
	f := v02ContractNewFixture(t)
	c := v02ContractOpenCache(t, f.cache)

	blobData := []byte("v02 hardlinked manifest blob content\n")
	signatureData := []byte("v02 separate signature blob content\n")
	digest := v02ContractPutBlob(t, c, blobData)
	sigDigest := v02ContractPutBlob(t, c, signatureData)
	canonicalPath := v02ContractBlobPath(f.cache, digest)
	aliasPath := filepath.Join(f.base, "hardlink-alias.bin")
	if err := os.Link(canonicalPath, aliasPath); err != nil {
		t.Fatalf("os.Link hardlink alias: %v", err)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(canonicalPath, &st); err != nil {
		t.Fatalf("lstat canonical blob: %v", err)
	}
	if st.Nlink < 2 {
		t.Fatalf("blob link count = %d, want >1", st.Nlink)
	}

	sourceState := v02ContractSourceState("alpha", digest, sigDigest, int64(len(blobData)), int64(len(signatureData)))
	if err := externalsource.WriteStateAtomic(filepath.Join(f.state, "sources", "alpha.json"), sourceState); err != nil {
		t.Fatalf("WriteStateAtomic: %v", err)
	}

	res, err := Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
		Confirm: &v02ContractConfirmer{answer: true}, Now: v02ContractNow,
	})
	if err != nil {
		t.Fatalf("cache maintenance: %v", err)
	}
	rel := filepath.ToSlash(filepath.Join("blobs", "sha256", digest[:2], digest[2:]))
	if !v02ContractHasAction(res.Repaired, ActionCacheMaintenance, rel) {
		t.Errorf("missing cache maintenance action for hardlinked blob %s: %+v", rel, res.Repaired)
	}
	if _, err := os.Lstat(canonicalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("hardlinked canonical blob was not quarantined (lstat err=%v); repaired=%+v", err, res.Repaired)
	}
	recs := v02ContractQuarantineReasons(t, f.cache)
	if _, ok := recs[rel]; !ok {
		t.Fatalf("hardlinked blob %s has no quarantine reason record: %+v", rel, recs)
	}
	// The external alias is never deleted or modified.
	if got, err := os.ReadFile(aliasPath); err != nil || !bytes.Equal(got, blobData) {
		t.Fatalf("external hardlink alias changed (err=%v, data=%q)", err, got)
	}
}

func TestV02ContractCacheMaintenanceSourceStateFailsClosed(t *testing.T) {
	manifest := []byte("v02 fail-closed manifest bytes\n")
	signature := []byte("v02 fail-closed signature bytes\n")
	orphan := []byte("v02 fail-closed orphan bytes\n")
	manifestDigest := v02ContractDigest(manifest)
	signatureDigest := v02ContractDigest(signature)
	orphanDigest := v02ContractDigest(orphan)

	type testCase struct {
		name     string
		wantCode string
		wantExit int
		setup    func(t *testing.T, f *v02ContractFixture, encoded []byte)
	}
	writeSource := func(t *testing.T, f *v02ContractFixture, name string, data []byte, mode os.FileMode) {
		t.Helper()
		dir := filepath.Join(f.state, "sources")
		v02ContractMkdir(t, dir, 0o700)
		v02ContractWriteFile(t, filepath.Join(dir, name), data, mode)
	}
	cases := []testCase{
		{
			name: "corrupt_trailing_data", wantCode: CodeStateCorrupt, wantExit: 1,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				writeSource(t, f, "example.json", append(append([]byte{}, encoded...), []byte(" {}")...), 0o600)
			},
		},
		{
			name: "unsupported_schema", wantCode: CodeStateCorrupt, wantExit: 1,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				data := bytes.Replace(encoded, []byte(`"schema":"pscku.source.state.v1"`), []byte(`"schema":"pscku.source.state.v99"`), 1)
				writeSource(t, f, "example.json", data, 0o600)
			},
		},
		{
			name: "missing_required_field", wantCode: CodeStateCorrupt, wantExit: 1,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				data := bytes.Replace(encoded, []byte(`"revision":7,`), nil, 1)
				writeSource(t, f, "example.json", data, 0o600)
			},
		},
		{
			name: "wrong_filename_no_json_suffix", wantCode: CodeStateCorrupt, wantExit: 1,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				writeSource(t, f, "example", encoded, 0o600)
			},
		},
		{
			name: "wrong_filename_invalid_id_case", wantCode: CodeStateCorrupt, wantExit: 1,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				writeSource(t, f, "Example.json", encoded, 0o600)
			},
		},
		{
			name: "wrong_filename_reserved_id", wantCode: CodeStateCorrupt, wantExit: 1,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				data := bytes.Replace(encoded, []byte(`"source_id":"example"`), []byte(`"source_id":"official"`), 1)
				writeSource(t, f, "official.json", data, 0o600)
			},
		},
		{
			name: "path_traversal_filename_dotdotjson", wantCode: CodeStateCorrupt, wantExit: 1,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				writeSource(t, f, "..json", encoded, 0o600)
			},
		},
		{
			name: "path_traversal_filename_encoded_slash", wantCode: CodeStateCorrupt, wantExit: 1,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				writeSource(t, f, "..%2f..%2fescape.json", encoded, 0o600)
			},
		},
		{
			name: "path_traversal_source_id_content", wantCode: CodeStateCorrupt, wantExit: 1,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				data := bytes.Replace(encoded, []byte(`"source_id":"example"`), []byte(`"source_id":"../escape"`), 1)
				writeSource(t, f, "escape.json", data, 0o600)
			},
		},
		{
			name: "nested_directory_entry", wantCode: CodeStateCorrupt, wantExit: 1,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				nested := filepath.Join(f.state, "sources", "nested")
				v02ContractMkdir(t, nested, 0o700)
				v02ContractWriteFile(t, filepath.Join(nested, "example.json"), encoded, 0o600)
			},
		},
		{
			name: "dotfile_temp_leftover", wantCode: CodeStateCorrupt, wantExit: 1,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				writeSource(t, f, ".pscku-state-dead.tmp", encoded, 0o600)
			},
		},
		{
			name: "insecure_file_mode", wantCode: CodeEnvironmentPermission, wantExit: 3,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				writeSource(t, f, "example.json", encoded, 0o640)
			},
		},
		{
			name: "insecure_sources_dir_mode", wantCode: CodeEnvironmentPermission, wantExit: 3,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				dir := filepath.Join(f.state, "sources")
				v02ContractMkdir(t, dir, 0o750)
				v02ContractWriteFile(t, filepath.Join(dir, "example.json"), encoded, 0o600)
			},
		},
		{
			name: "sources_dir_symlink", wantCode: CodeEnvironmentPermission, wantExit: 3,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				outside := filepath.Join(f.base, "outside-sources")
				v02ContractMkdir(t, outside, 0o700)
				v02ContractWriteFile(t, filepath.Join(outside, "example.json"), encoded, 0o600)
				if err := os.Symlink(outside, filepath.Join(f.state, "sources")); err != nil {
					t.Fatalf("symlink sources dir: %v", err)
				}
			},
		},
		{
			name: "sources_dir_regular_file", wantCode: CodeEnvironmentPermission, wantExit: 3,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				v02ContractWriteFile(t, filepath.Join(f.state, "sources"), encoded, 0o600)
			},
		},
		{
			name: "symlinked_source_state_file", wantCode: CodeEnvironmentPermission, wantExit: 3,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				target := filepath.Join(f.base, "outside-state.json")
				v02ContractWriteFile(t, target, encoded, 0o600)
				dir := filepath.Join(f.state, "sources")
				v02ContractMkdir(t, dir, 0o700)
				if err := os.Symlink(target, filepath.Join(dir, "example.json")); err != nil {
					t.Fatalf("symlink source state: %v", err)
				}
			},
		},
		{
			name: "hardlinked_source_state_file", wantCode: CodeEnvironmentPermission, wantExit: 3,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				path := filepath.Join(f.state, "sources", "example.json")
				writeSource(t, f, "example.json", encoded, 0o600)
				if err := os.Link(path, filepath.Join(f.base, "external-state-alias.json")); err != nil {
					t.Fatalf("hardlink source state: %v", err)
				}
			},
		},
		{
			name: "owner_mismatch_source_state_file", wantCode: CodeEnvironmentPermission, wantExit: 3,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				if os.Geteuid() != 0 {
					t.Skip("owner mismatch requires root to assign a foreign owner")
				}
				path := filepath.Join(f.state, "sources", "example.json")
				writeSource(t, f, "example.json", encoded, 0o600)
				if err := os.Chown(path, 65534, 65534); err != nil {
					t.Skipf("cannot create foreign-owned source state file: %v", err)
				}
				var st syscall.Stat_t
				if err := syscall.Lstat(path, &st); err != nil {
					t.Fatalf("lstat source state: %v", err)
				}
				if int(st.Uid) == os.Geteuid() {
					t.Skip("foreign ownership did not change uid")
				}
			},
		},
		{
			name: "owner_mismatch_sources_dir", wantCode: CodeEnvironmentPermission, wantExit: 3,
			setup: func(t *testing.T, f *v02ContractFixture, encoded []byte) {
				if os.Geteuid() != 0 {
					t.Skip("owner mismatch requires root to assign a foreign owner")
				}
				dir := filepath.Join(f.state, "sources")
				writeSource(t, f, "example.json", encoded, 0o600)
				if err := os.Chown(dir, 65534, 65534); err != nil {
					t.Skipf("cannot create foreign-owned sources directory: %v", err)
				}
				var st syscall.Stat_t
				if err := syscall.Lstat(dir, &st); err != nil {
					t.Fatalf("lstat sources dir: %v", err)
				}
				if int(st.Uid) == os.Geteuid() {
					t.Skip("foreign ownership did not change uid")
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := v02ContractNewFixture(t)
			c := v02ContractOpenCache(t, f.cache)
			v02ContractPutBlob(t, c, manifest)
			v02ContractPutBlob(t, c, signature)
			v02ContractPutBlob(t, c, orphan)
			baseState := v02ContractSourceState("example", manifestDigest, signatureDigest, int64(len(manifest)), int64(len(signature)))
			encoded := v02ContractEncodeState(t, baseState)
			tc.setup(t, f, encoded)

			before := v02ContractSnapshotTree(t, f.base)
			confirm := &v02ContractConfirmer{answer: true}
			res, err := Run(context.Background(), Options{
				StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
				Confirm: confirm, Now: v02ContractNow,
			})
			v02ContractRequireError(t, err, tc.wantCode, tc.wantExit)
			if res != nil {
				t.Fatalf("result = %+v, want nil on failed source state validation", res)
			}
			if confirm.calls != 0 {
				t.Fatalf("confirmation emitted %d time(s) on invalid source state", confirm.calls)
			}
			v02ContractAssertTreesEqual(t, "tree after failed source validation", before, v02ContractSnapshotTree(t, f.base))
			for _, digest := range []string{manifestDigest, signatureDigest, orphanDigest} {
				if _, err := os.Lstat(v02ContractBlobPath(f.cache, digest)); err != nil {
					t.Fatalf("cache blob %s was deleted or moved: %v", digest, err)
				}
			}
		})
	}
}

func TestV02ContractCacheMaintenanceMissingAndEmptySourcesDir(t *testing.T) {
	for _, mode := range []string{"missing", "empty"} {
		t.Run(mode, func(t *testing.T) {
			f := v02ContractNewFixture(t)
			sourcesDir := filepath.Join(f.state, "sources")
			if mode == "empty" {
				v02ContractMkdir(t, sourcesDir, 0o700)
			} else if _, err := os.Lstat(sourcesDir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("sources dir should be absent in missing mode (err=%v)", err)
			}

			c := v02ContractOpenCache(t, f.cache)
			kept := []byte("v02 entry referenced blob\n")
			orphan := []byte("v02 unreferenced blob\n")
			keptDigest := v02ContractPutBlob(t, c, kept)
			orphanDigest := v02ContractPutBlob(t, c, orphan)
			v02ContractWriteJSON(t, filepath.Join(f.cache, "entries", "kept.json"), CacheEntry{
				Schema: CacheEntrySchema, Key: "kept", Digest: keptDigest, Size: int64(len(kept)),
			})

			res, err := Run(context.Background(), Options{
				StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
				Confirm: &v02ContractConfirmer{answer: true}, Now: v02ContractNow,
			})
			if err != nil {
				t.Fatalf("cache maintenance with %s sources dir: %v", mode, err)
			}
			if !v02ContractHasAction(res.Repaired, ActionCacheMaintenance, "usage") {
				t.Fatalf("missing usage action: %+v", res.Repaired)
			}
			if _, err := os.Lstat(v02ContractBlobPath(f.cache, orphanDigest)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("orphan blob still exists (err=%v)", err)
			}
			v02ContractReadBlob(t, c, keptDigest, kept)

			if mode == "missing" {
				if _, err := os.Lstat(sourcesDir); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("missing sources dir was created or replaced (err=%v)", err)
				}
			} else {
				entries, err := os.ReadDir(sourcesDir)
				if err != nil {
					t.Fatalf("read empty sources dir: %v", err)
				}
				if len(entries) != 0 {
					t.Fatalf("empty sources dir gained entries: %v", entries)
				}
				info, err := os.Lstat(sourcesDir)
				if err != nil {
					t.Fatalf("lstat sources dir: %v", err)
				}
				if info.Mode().Perm() != 0o700 {
					t.Fatalf("sources dir mode changed to %04o", info.Mode().Perm())
				}
			}
		})
	}
}

func TestV02ContractCombinedRepairActionsPreserveValidSourceState(t *testing.T) {
	f := v02ContractNewFixture(t)
	c := v02ContractOpenCache(t, f.cache)

	type sourceBlobs struct {
		id         string
		manifest   []byte
		signature  []byte
		manifestD  string
		signatureD string
	}
	sources := []sourceBlobs{
		{id: "alpha", manifest: []byte("v02 alpha manifest\n"), signature: []byte("v02 alpha signature\n")},
		{id: "beta", manifest: []byte("v02 beta manifest\n"), signature: []byte("v02 beta signature\n")},
	}
	for i := range sources {
		sources[i].manifestD = v02ContractPutBlob(t, c, sources[i].manifest)
		sources[i].signatureD = v02ContractPutBlob(t, c, sources[i].signature)
		st := v02ContractSourceState(
			sources[i].id, sources[i].manifestD, sources[i].signatureD,
			int64(len(sources[i].manifest)), int64(len(sources[i].signature)),
		)
		if err := externalsource.WriteStateAtomic(filepath.Join(f.state, "sources", sources[i].id+".json"), st); err != nil {
			t.Fatalf("WriteStateAtomic %s: %v", sources[i].id, err)
		}
	}
	sourcesBefore := v02ContractSnapshotTree(t, filepath.Join(f.state, "sources"))

	orphan := []byte("v02 combined orphan blob\n")
	orphanDigest := v02ContractPutBlob(t, c, orphan)
	brokenEntryPath := filepath.Join(f.cache, "entries", "broken.json")
	v02ContractWriteFile(t, brokenEntryPath, []byte("{corrupt cache entry"), 0o600)

	v02ContractWriteUnresolvedOperation(t, f.state, "op-ack")
	stalePinPath := filepath.Join(f.state, "pins", "stale-pin.json")
	v02ContractWriteJSON(t, stalePinPath, Pin{
		Schema:    PinSchema,
		Digest:    strings.Repeat("0", 64),
		ExpiresAt: formatTimestamp(v02ContractFixedTime.Add(-time.Hour)),
	})

	confirm := &v02ContractConfirmer{answer: true}
	res, err := Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache,
		Checkpoint: true, Quarantine: true, ReleasePins: true,
		AcknowledgeOperation: "op-ack", Resolution: ResolutionNoChangeVerified,
		CacheMaintenance: true, Confirm: confirm, Now: v02ContractNow,
	})
	if err != nil {
		t.Fatalf("combined repair: %v", err)
	}
	if confirm.calls != 1 {
		t.Fatalf("confirmation calls = %d, want 1", confirm.calls)
	}
	if !v02ContractHasAction(res.Repaired, ActionCheckpointRebuild, "ops/op-ack/checkpoint.json") {
		t.Errorf("missing checkpoint rebuild: %+v", res.Repaired)
	}
	if !v02ContractHasAction(res.Repaired, ActionAcknowledgeOperation, "op-ack") {
		t.Errorf("missing acknowledge action: %+v", res.Repaired)
	}
	if !v02ContractHasAction(res.Repaired, ActionReleasePins, "pins/stale-pin.json") {
		t.Errorf("missing release pin action: %+v", res.Repaired)
	}
	orphanRel := filepath.ToSlash(filepath.Join("blobs", "sha256", orphanDigest[:2], orphanDigest[2:]))
	if !v02ContractHasAction(res.Repaired, ActionCacheMaintenance, orphanRel) {
		t.Errorf("missing orphan removal action: %+v", res.Repaired)
	}
	if !v02ContractHasAction(res.Repaired, ActionCacheMaintenance, "entries/broken.json") {
		t.Errorf("missing cache entry quarantine action: %+v", res.Repaired)
	}
	if !v02ContractHasAction(res.Repaired, ActionCacheMaintenance, "usage") {
		t.Errorf("missing usage action: %+v", res.Repaired)
	}
	if len(res.AcknowledgedOperations) != 1 || res.AcknowledgedOperations[0] != "op-ack" {
		t.Errorf("acknowledged_operations = %+v", res.AcknowledgedOperations)
	}

	if _, err := os.Lstat(stalePinPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stale pin still exists (err=%v)", err)
	}
	if _, err := os.Lstat(v02ContractBlobPath(f.cache, orphanDigest)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("orphan blob still exists (err=%v)", err)
	}
	if _, err := os.Lstat(brokenEntryPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("broken cache entry still exists (err=%v)", err)
	}
	var cp Checkpoint
	data, err := os.ReadFile(filepath.Join(f.state, "ops", "op-ack", "checkpoint.json"))
	if err != nil {
		t.Fatalf("read rebuilt checkpoint: %v", err)
	}
	if err := json.Unmarshal(data, &cp); err != nil {
		t.Fatalf("decode rebuilt checkpoint: %v", err)
	}
	if cp.LastSeq != 2 || cp.Resolution != ResolutionNoChangeVerified || cp.Unresolved {
		t.Errorf("unexpected checkpoint after combined repair: %+v", cp)
	}

	for _, src := range sources {
		v02ContractReadBlob(t, c, src.manifestD, src.manifest)
		v02ContractReadBlob(t, c, src.signatureD, src.signature)
		statePath := filepath.Join(f.state, "sources", src.id+".json")
		loaded, ok, lerr := externalsource.LoadStateReadOnly(context.Background(), statePath, src.id)
		if lerr != nil || !ok {
			t.Errorf("LoadStateReadOnly(%s) = (%+v, %v, %v)", src.id, loaded, ok, lerr)
			continue
		}
		if loaded.ManifestBlob != src.manifestD || loaded.SignatureBlob != src.signatureD {
			t.Errorf("source state %s blob refs changed: %+v", src.id, loaded)
		}
	}
	v02ContractAssertTreesEqual(t, "valid source state after combined repair", sourcesBefore, v02ContractSnapshotTree(t, filepath.Join(f.state, "sources")))
}

func TestV02ContractCrossPackagePutExpectWriteStateAtomicRoundTrip(t *testing.T) {
	f := v02ContractNewFixture(t)
	c := v02ContractOpenCache(t, f.cache)

	type sourceRoundTrip struct {
		id        string
		manifest  []byte
		signature []byte
	}
	sources := []sourceRoundTrip{
		{id: "roundtrip-a", manifest: []byte("v02 cross-package manifest A\n"), signature: []byte("v02 cross-package signature A\n")},
		{id: "roundtrip-b", manifest: []byte("v02 cross-package manifest B\n"), signature: []byte("v02 cross-package signature B\n")},
	}
	digests := make(map[string][2]string)
	for _, src := range sources {
		manifestDigest := v02ContractDigest(src.manifest)
		signatureDigest := v02ContractDigest(src.signature)
		if _, err := c.PutExpect(bytes.NewReader(src.manifest), manifestDigest, int64(len(src.manifest))); err != nil {
			t.Fatalf("PutExpect manifest %s: %v", src.id, err)
		}
		if _, err := c.PutExpect(bytes.NewReader(src.signature), signatureDigest, int64(len(src.signature))); err != nil {
			t.Fatalf("PutExpect signature %s: %v", src.id, err)
		}
		st := v02ContractSourceState(src.id, manifestDigest, signatureDigest, int64(len(src.manifest)), int64(len(src.signature)))
		statePath := v02ContractWriteSourceState(t, f.state, src.id, st)
		info, err := os.Lstat(statePath)
		if err != nil {
			t.Fatalf("lstat state %s: %v", statePath, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("state %s mode = %04o, want 0600", statePath, info.Mode().Perm())
		}
		loaded, ok, err := externalsource.LoadStateReadOnly(context.Background(), statePath, src.id)
		if err != nil || !ok {
			t.Fatalf("LoadStateReadOnly(%s) = (%+v, %v, %v)", src.id, loaded, ok, err)
		}
		if loaded.Schema != externalsource.SchemaStateV1 || loaded.SourceID != src.id ||
			loaded.ManifestBlob != manifestDigest || loaded.SignatureBlob != signatureDigest ||
			loaded.ManifestSize != int64(len(src.manifest)) || loaded.SignatureSize != int64(len(src.signature)) {
			t.Fatalf("decoded source state %s mismatch: %+v", src.id, loaded)
		}
		v02ContractReadBlob(t, c, manifestDigest, src.manifest)
		v02ContractReadBlob(t, c, signatureDigest, src.signature)
		digests[src.id] = [2]string{manifestDigest, signatureDigest}
	}
	sourcesBefore := v02ContractSnapshotTree(t, filepath.Join(f.state, "sources"))

	orphan := []byte("v02 cross-package orphan\n")
	orphanDigest := v02ContractPutBlob(t, c, orphan)

	res, err := Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
		Confirm: &v02ContractConfirmer{answer: true}, Now: v02ContractNow,
	})
	if err != nil {
		t.Fatalf("repair after cross-package write: %v", err)
	}
	if !v02ContractHasAction(res.Repaired, ActionCacheMaintenance, "usage") {
		t.Fatalf("missing usage action: %+v", res.Repaired)
	}
	if _, err := os.Lstat(v02ContractBlobPath(f.cache, orphanDigest)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphan blob still exists after repair (err=%v)", err)
	}
	for _, src := range sources {
		statePath := filepath.Join(f.state, "sources", src.id+".json")
		loaded, ok, lerr := externalsource.LoadStateReadOnly(context.Background(), statePath, src.id)
		if lerr != nil || !ok {
			t.Fatalf("LoadStateReadOnly after repair (%s) = (%+v, %v, %v)", src.id, loaded, ok, lerr)
		}
		if loaded.ManifestBlob != digests[src.id][0] || loaded.SignatureBlob != digests[src.id][1] {
			t.Fatalf("source state %s changed after repair: %+v", src.id, loaded)
		}
		v02ContractReadBlob(t, c, digests[src.id][0], src.manifest)
		v02ContractReadBlob(t, c, digests[src.id][1], src.signature)
	}
	v02ContractAssertTreesEqual(t, "source state after cross-package repair", sourcesBefore, v02ContractSnapshotTree(t, filepath.Join(f.state, "sources")))

	// A repeat repair is idempotent for non-usage entries and preserves all blobs.
	afterFirst := v02ContractSnapshotTree(t, filepath.Join(f.cache, "blobs"))
	res, err = Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
		Confirm: &v02ContractConfirmer{answer: true}, Now: v02ContractNow,
	})
	if err != nil {
		t.Fatalf("repeat repair: %v", err)
	}
	for _, r := range res.Repaired {
		if r.Target != "usage" {
			t.Fatalf("repeat repair reported unexpected action: %+v", res.Repaired)
		}
	}
	v02ContractAssertTreesEqual(t, "blob store after repeat repair", afterFirst, v02ContractSnapshotTree(t, filepath.Join(f.cache, "blobs")))
}
