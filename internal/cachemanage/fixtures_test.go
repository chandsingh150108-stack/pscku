package cachemanage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"pscku/internal/aurcache"
	"pscku/internal/cache"
	"pscku/internal/cacheentry"
)

var testNow = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

func mkdirPrivate(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func writeRawFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	mkdirPrivate(t, filepath.Dir(path))
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func newCacheRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "cache", "pscku", "v1")
	mkdirPrivate(t, root)
	return root
}

func ensureDirs(t *testing.T, root string, names ...string) {
	t.Helper()
	for _, name := range names {
		mkdirPrivate(t, filepath.Join(root, name))
	}
}

func keyFor(n int) string {
	return fmt.Sprintf("%064x", n)
}

func blobRel(digest string) string {
	return filepath.Join("blobs", "sha256", digest[:2], digest[2:])
}

func writeBlobContent(t *testing.T, root, digest string, content []byte, mode os.FileMode) string {
	t.Helper()
	dir := filepath.Join(root, "blobs", "sha256", digest[:2])
	mkdirPrivate(t, dir)
	p := filepath.Join(dir, digest[2:])
	if err := os.WriteFile(p, content, mode); err != nil {
		t.Fatalf("write blob %s: %v", digest, err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatalf("chmod blob %s: %v", digest, err)
	}
	return filepath.Join("blobs", "sha256", digest[:2], digest[2:])
}

func writeBlob(t *testing.T, root string, content []byte) (string, string) {
	t.Helper()
	sum := sha256.Sum256(content)
	d := hex.EncodeToString(sum[:])
	return d, writeBlobContent(t, root, d, content, 0o400)
}

func validSnapshotBytes(t *testing.T) []byte {
	t.Helper()
	snap := aurcache.Snapshot{
		Schema:    aurcache.SnapshotSchemaV1,
		Operation: aurcache.OpSearch,
		Items: []aurcache.SnapshotItem{{
			Name:        "pkg",
			PackageBase: "pkg",
			Version:     "1.0-1",
			Description: nil,
		}},
	}
	data, err := aurcache.EncodeSnapshot(snap)
	if err != nil {
		t.Fatalf("encode snapshot: %v", err)
	}
	return data
}

func testEntry(key, digest string, size int64, lastUsed time.Time) cacheentry.Entry {
	return cacheentry.Entry{
		Schema:     cacheentry.SchemaEntryV1,
		Kind:       cacheentry.KindAURRPC,
		Key:        key,
		Digest:     digest,
		Size:       size,
		CreatedAt:  lastUsed.Add(-2 * time.Hour),
		FetchedAt:  lastUsed.Add(-1 * time.Hour),
		LastUsedAt: lastUsed,
	}
}

func writeNewEntry(t *testing.T, root string, e cacheentry.Entry) string {
	t.Helper()
	data, err := cacheentry.EncodeEntry(e)
	if err != nil {
		t.Fatalf("encode entry: %v", err)
	}
	rel, err := cacheentry.EntryRelPath(cacheentry.KindAURRPC, e.Key)
	if err != nil {
		t.Fatalf("entry rel path: %v", err)
	}
	writeRawFile(t, filepath.Join(root, filepath.FromSlash(rel)), data, 0o600)
	return rel
}

func writeNewValidEntry(t *testing.T, root string, key string, content []byte, lastUsed time.Time) (string, string, string) {
	t.Helper()
	digest, blobPath := writeBlob(t, root, content)
	e := testEntry(key, digest, int64(len(content)), lastUsed)
	rel := writeNewEntry(t, root, e)
	return digest, blobPath, rel
}

func writeLegacyEntry(t *testing.T, root, name, key, digest string, size int64, createdAt string) string {
	t.Helper()
	field := fmt.Sprintf(`{"schema":"pscku.cache.entry.v1","key":%q,"digest":%q,"size":%d`, key, digest, size)
	if createdAt != "" {
		field += fmt.Sprintf(`,"created_at":%q`, createdAt)
	}
	field += "}\n"
	rel := "entries/" + name + ".json"
	writeRawFile(t, filepath.Join(root, filepath.FromSlash(rel)), []byte(field), 0o600)
	return rel
}

func writeStatePin(t *testing.T, stateRoot string, now time.Time, digests ...string) {
	t.Helper()
	mkdirPrivate(t, stateRoot)
	pinsDir := filepath.Join(stateRoot, "pins")
	mkdirPrivate(t, pinsDir)
	for i, d := range digests {
		rec := map[string]any{
			"schema":     "pscku.pin.v1",
			"digest":     d,
			"expires_at": now.Add(time.Hour).Format(time.RFC3339Nano),
		}
		data, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		writeRawFile(t, filepath.Join(pinsDir, fmt.Sprintf("pin-%d.json", i)), append(data, '\n'), 0o600)
	}
}

type treeEntry struct {
	Kind    string
	Mode    os.FileMode
	Size    int64
	Digest  string
	Target  string
	ModTime int64
}

func snapshotTree(t *testing.T, root string) map[string]treeEntry {
	t.Helper()
	out := make(map[string]treeEntry)
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return out
	}
	if err != nil {
		t.Fatalf("lstat root %s: %v", root, err)
	}
	record := func(rel, full string, info os.FileInfo) {
		te := treeEntry{Mode: info.Mode(), Size: info.Size(), ModTime: info.ModTime().UnixNano()}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			te.Kind = "symlink"
			target, _ := os.Readlink(full)
			te.Target = target
		case info.IsDir():
			te.Kind = "dir"
		case info.Mode().IsRegular():
			te.Kind = "file"
			data, rerr := os.ReadFile(full)
			if rerr != nil {
				t.Fatalf("read %s: %v", full, rerr)
			}
			sum := sha256.Sum256(data)
			te.Digest = hex.EncodeToString(sum[:])
		default:
			te.Kind = "other"
		}
		out[rel] = te
	}
	record(".", root, info)
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		fi, lerr := os.Lstat(path)
		if lerr != nil {
			return lerr
		}
		record(rel, path, fi)
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return out
}

func assertSameTree(t *testing.T, label, root string, want map[string]treeEntry) {
	t.Helper()
	got := snapshotTree(t, root)
	if len(got) != len(want) {
		t.Fatalf("%s tree changed: got %d entries want %d\n%v", label, len(got), len(want), diffKeys(got, want))
	}
	for k, w := range want {
		g, ok := got[k]
		if !ok {
			t.Errorf("%s missing %s", label, k)
			continue
		}
		if g != w {
			t.Errorf("%s changed %s:\n got %+v\nwant %+v", label, k, g, w)
		}
	}
}

func diffKeys(got, want map[string]treeEntry) []string {
	var keys []string
	for k := range got {
		if _, ok := want[k]; !ok {
			keys = append(keys, "+:"+k)
		}
	}
	for k := range want {
		if _, ok := got[k]; !ok {
			keys = append(keys, "-:"+k)
		}
	}
	sort.Strings(keys)
	return keys
}

func makeSymlink(t *testing.T, target, path string) {
	t.Helper()
	mkdirPrivate(t, filepath.Dir(path))
	if err := os.Symlink(target, path); err != nil {
		t.Fatalf("symlink %s -> %s: %v", path, target, err)
	}
}

func makeHardlink(t *testing.T, oldPath, newPath string) {
	t.Helper()
	mkdirPrivate(t, filepath.Dir(newPath))
	if err := os.Link(oldPath, newPath); err != nil {
		t.Fatalf("link %s -> %s: %v", newPath, oldPath, err)
	}
}

func requireErrorCode(t *testing.T, err error, code string) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error code %s, got nil", code)
	}
	var ce *Error
	if !errors.As(err, &ce) {
		t.Fatalf("error %T (%v) is not *Error", err, err)
	}
	if ce.Code != code {
		t.Fatalf("error code = %q, want %q (%v)", ce.Code, code, err)
	}
	return ce
}

func requireFinding(t *testing.T, findings []Finding, code, pathPrefix string) Finding {
	t.Helper()
	for _, f := range findings {
		if f.Code == code && strings.HasPrefix(f.Path, pathPrefix) {
			return f
		}
	}
	t.Fatalf("missing finding code=%s pathPrefix=%s in %+v", code, pathPrefix, findings)
	return Finding{}
}

func injectedFSOps(base *cache.FSOps) (*cache.FSOps, *[]cache.FSCall) {
	if base == nil {
		ops := cache.DefaultFSOps()
		base = &ops
	}
	calls := &[]cache.FSCall{}
	prev := base.Trace
	base.Trace = func(c cache.FSCall) {
		*calls = append(*calls, c)
		if prev != nil {
			prev(c)
		}
	}
	return base, calls
}

func failOpenAt(base *cache.FSOps, name string, err error, skip int) *cache.FSOps {
	ops := *base
	orig := ops.OpenAt
	if orig == nil {
		orig = cache.DefaultFSOps().OpenAt
	}
	count := 0
	ops.OpenAt = func(dirfd int, n string, flags int, mode uint32) (int, error) {
		if n == name {
			count++
			if count > skip {
				return -1, err
			}
		}
		return orig(dirfd, n, flags, mode)
	}
	return &ops
}

func failUnlinkAt(base *cache.FSOps, name string, err error, skip int) *cache.FSOps {
	ops := *base
	orig := ops.UnlinkAt
	if orig == nil {
		orig = cache.DefaultFSOps().UnlinkAt
	}
	count := 0
	ops.UnlinkAt = func(dirfd int, n string, flags int) error {
		if name == "" || n == name {
			count++
			if count > skip {
				return err
			}
		}
		return orig(dirfd, n, flags)
	}
	return &ops
}

func failFsyncDir(base *cache.FSOps, err error, skip int) *cache.FSOps {
	ops := *base
	orig := ops.FsyncDir
	if orig == nil {
		orig = cache.DefaultFSOps().FsyncDir
	}
	count := 0
	ops.FsyncDir = func(fd int) error {
		count++
		if count > skip {
			return err
		}
		return orig(fd)
	}
	return &ops
}

func cancelOnUnlink(ctx context.Context, cancel context.CancelFunc, base *cache.FSOps, after int) *cache.FSOps {
	ops := *base
	orig := ops.UnlinkAt
	if orig == nil {
		orig = cache.DefaultFSOps().UnlinkAt
	}
	count := 0
	ops.UnlinkAt = func(dirfd int, n string, flags int) error {
		err := orig(dirfd, n, flags)
		count++
		if count >= after {
			cancel()
		}
		return err
	}
	return &ops
}

func unixMode(path string) os.FileMode {
	info, err := os.Lstat(path)
	if err != nil {
		return 0
	}
	st := info.Sys().(*syscall.Stat_t)
	return os.FileMode(st.Mode)
}
