package aurcache_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"pscku/internal/aur"
	"pscku/internal/aurcache"
	"pscku/internal/cache"
	"pscku/internal/cacheentry"
	"pscku/internal/locks"
)

var scBaseTime = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

func scNewStore(t *testing.T, ops *cache.FSOps, now func() time.Time) (*aurcache.Store, string, string, *locks.Manager) {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "cache", "pscku", "v1")
	state := filepath.Join(base, "state", "pscku", "v1")
	lk, err := locks.NewRoots(root, state)
	if err != nil {
		t.Fatalf("locks.NewRoots: %v", err)
	}
	st, err := aurcache.NewStore(root, lk, now, ops)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return st, root, state, lk
}

func scFixedNow(t time.Time) func() time.Time {
	return func() time.Time { return t }
}

func scWriteExact(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func scMkdirPrivate(t *testing.T, path string) {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod dir %s: %v", path, err)
	}
}

func scEnsurePrivateDir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("mkdirall %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func scCreateCacheLayout(t *testing.T, root string) {
	t.Helper()
	for _, rel := range []string{"", "tmp", "blobs", "blobs/sha256", "quarantine", "locks", "entries", "entries/aur-rpc"} {
		p := root
		if rel != "" {
			p = filepath.Join(root, rel)
		}
		scEnsurePrivateDir(t, p)
	}
}

func scBlobPath(root, digest string) string {
	return filepath.Join(root, "blobs", "sha256", digest[:2], digest[2:])
}

func scWriteBlob(t *testing.T, root, digest string, data []byte) {
	t.Helper()
	p := scBlobPath(root, digest)
	scEnsurePrivateDir(t, filepath.Dir(p))
	scWriteExact(t, p, data, 0o400)
}

func scWriteSparseBlob(t *testing.T, root, digest string, size int64) {
	t.Helper()
	p := scBlobPath(root, digest)
	scEnsurePrivateDir(t, filepath.Dir(p))
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("create sparse blob: %v", err)
	}
	if err := f.Truncate(size); err != nil {
		_ = f.Close()
		t.Fatalf("truncate sparse blob: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close sparse blob: %v", err)
	}
	if err := os.Chmod(p, 0o400); err != nil {
		t.Fatalf("chmod sparse blob: %v", err)
	}
}

func scWriteEntry(t *testing.T, root string, e cacheentry.Entry) []byte {
	t.Helper()
	rel, err := cacheentry.EntryRelPath(cacheentry.KindAURRPC, e.Key)
	if err != nil {
		t.Fatalf("EntryRelPath: %v", err)
	}
	data, err := cacheentry.EncodeEntry(e)
	if err != nil {
		t.Fatalf("EncodeEntry: %v", err)
	}
	p := filepath.Join(root, filepath.FromSlash(rel))
	scEnsurePrivateDir(t, filepath.Dir(p))
	scWriteExact(t, p, data, 0o600)
	return data
}

func scSnapshot(t *testing.T, op aurcache.Op, rows []aur.Package) (aurcache.Snapshot, []byte, string) {
	t.Helper()
	var (
		snap aurcache.Snapshot
		err  error
	)
	if op == aurcache.OpSearch {
		snap, err = aurcache.NormalizeSearch(rows)
	} else {
		snap, err = aurcache.NormalizeInfo(rows)
	}
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	data, err := aurcache.EncodeSnapshot(snap)
	if err != nil {
		t.Fatalf("encode snapshot: %v", err)
	}
	sum := sha256.Sum256(data)
	return snap, data, hex.EncodeToString(sum[:])
}

func scEntryAt(key, digest string, size int64, created, fetched, used time.Time) cacheentry.Entry {
	return cacheentry.Entry{
		Schema:     cacheentry.SchemaEntryV1,
		Kind:       cacheentry.KindAURRPC,
		Key:        key,
		Digest:     digest,
		Size:       size,
		CreatedAt:  created.UTC(),
		FetchedAt:  fetched.UTC(),
		LastUsedAt: used.UTC(),
	}
}

func scSeedEntry(t *testing.T, root string, op aurcache.Op, key string, snap aurcache.Snapshot, created, fetched, used time.Time) cacheentry.Entry {
	t.Helper()
	data, err := aurcache.EncodeSnapshot(snap)
	if err != nil {
		t.Fatalf("EncodeSnapshot: %v", err)
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	scWriteBlob(t, root, digest, data)
	e := scEntryAt(key, digest, int64(len(data)), created, fetched, used)
	scWriteEntry(t, root, e)
	return e
}

type scTraceRecorder struct {
	calls []cache.FSCall
}

func (r *scTraceRecorder) record(c cache.FSCall) {
	r.calls = append(r.calls, c)
}

func scFindTrace(t *testing.T, calls []cache.FSCall, desc string, pred func(cache.FSCall) bool) int {
	t.Helper()
	for i, c := range calls {
		if pred(c) {
			return i
		}
	}
	t.Fatalf("trace missing %s; calls=%+v", desc, calls)
	return -1
}

func scTreeSnapshot(t *testing.T, root string) string {
	t.Helper()
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return "<absent>"
	}
	if err != nil {
		t.Fatalf("Lstat root: %v", err)
	}
	_ = info
	var b strings.Builder
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		fi, lerr := os.Lstat(path)
		if lerr != nil {
			return lerr
		}
		st, _ := fi.Sys().(*syscall.Stat_t)
		nlink := uint64(0)
		if st != nil {
			nlink = uint64(st.Nlink)
		}
		fmt.Fprintf(&b, "%s mode=%v size=%d nlink=%d", rel, fi.Mode(), fi.Size(), nlink)
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			tgt, _ := os.Readlink(path)
			fmt.Fprintf(&b, " link=%q", tgt)
		case fi.Mode().IsRegular():
			data, rerr := os.ReadFile(path)
			if rerr != nil {
				return rerr
			}
			sum := sha256.Sum256(data)
			fmt.Fprintf(&b, " sha=%x", sum[:])
		}
		b.WriteByte('\n')
		return nil
	})
	if err != nil {
		t.Fatalf("walk tree %s: %v", root, err)
	}
	return b.String()
}

func scRequireErrorCode(t *testing.T, err error, code string, exit int) *aurcache.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %s, got nil", code)
	}
	var ae *aurcache.Error
	if !errors.As(err, &ae) {
		t.Fatalf("error type %T (%v), want *aurcache.Error code %s", err, err, code)
	}
	if ae.Code != code {
		t.Fatalf("code = %q, want %q (err %v)", ae.Code, code, err)
	}
	if ae.ExitCode() != exit {
		t.Fatalf("exit = %d, want %d for code %s", ae.ExitCode(), exit, code)
	}
	return ae
}

func TestStoreNewAndLoadAbsentRootNoWrites(t *testing.T) {
	st, root, _, _ := scNewStore(t, nil, scFixedNow(scBaseTime))
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("NewStore created cache root: %v", err)
	}
	key, err := aurcache.SearchKey("alpha")
	if err != nil {
		t.Fatal(err)
	}
	_, lerr := st.Load(context.Background(), aurcache.OpSearch, key)
	if !errors.Is(lerr, aurcache.ErrMiss) {
		t.Fatalf("Load absent err = %v, want ErrMiss", lerr)
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load created cache root: %v", err)
	}
	if _, err := aurcache.NewStore("relative", mustLocks(t, root), nil, nil); err == nil {
		t.Fatal("NewStore accepted relative root")
	}
	if _, err := aurcache.NewStore(root, nil, nil, nil); err == nil {
		t.Fatal("NewStore accepted nil locks manager")
	}
}

func mustLocks(t *testing.T, root string) *locks.Manager {
	t.Helper()
	lk, err := locks.NewRoots(root, filepath.Join(filepath.Dir(root), "state"))
	if err != nil {
		t.Fatal(err)
	}
	return lk
}

func TestStoreCommitLoadTouchAtomicOrder(t *testing.T) {
	rec := &scTraceRecorder{}
	ops := cache.DefaultFSOps()
	ops.Trace = rec.record
	st, root, _, _ := scNewStore(t, &ops, scFixedNow(scBaseTime))
	key, err := aurcache.SearchKey("example")
	if err != nil {
		t.Fatal(err)
	}
	rows := []aur.Package{
		{Name: "example", PackageBase: "example", Version: "1.2.3-1", Description: "example package", URL: "https://secret.example/?q=SECRET", Maintainer: acStrPtr("SECRET-MAINTAINER")},
	}
	snap, blob, digest := scSnapshot(t, aurcache.OpSearch, rows)
	entry, err := st.Commit(context.Background(), aurcache.OpSearch, key, snap, scBaseTime)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if entry.Key != key || entry.Digest != digest || entry.Size != int64(len(blob)) {
		t.Fatalf("entry mismatch: %+v digest=%s size=%d", entry, digest, len(blob))
	}
	if !entry.CreatedAt.Equal(scBaseTime) || !entry.FetchedAt.Equal(scBaseTime) || !entry.LastUsedAt.Equal(scBaseTime) {
		t.Fatalf("entry timestamps = %+v", entry)
	}
	entryPath := filepath.Join(root, "entries", "aur-rpc", key+".json")
	blobPath := scBlobPath(root, digest)
	if fi, err := os.Lstat(entryPath); err != nil || fi.Mode().Perm() != 0o600 || fi.Mode()&os.ModeSetuid != 0 {
		t.Fatalf("entry file mode/err = %v/%v", fi, err)
	}
	if fi, err := os.Lstat(blobPath); err != nil || fi.Mode().Perm() != 0o400 || fi.Mode()&os.ModeSetuid != 0 {
		t.Fatalf("blob file mode/err = %v/%v", fi, err)
	}
	if names, _ := os.ReadDir(filepath.Join(root, "tmp")); len(names) != 0 {
		t.Fatalf("tmp not empty: %v", names)
	}
	// No pscku temp file was ever created under entries/.
	for _, c := range rec.calls {
		if c.Op == "openat" && strings.HasPrefix(c.Path, "pscku-tmp-") && c.Dir != "tmp" {
			t.Fatalf("temp opened outside tmp: %+v", c)
		}
	}
	blobRename := scFindTrace(t, rec.calls, "blob rename", func(c cache.FSCall) bool {
		return c.Op == "renameat" && c.Dir == "blobs/sha256/"+digest[:2] && c.Path == "blobs/sha256/"+digest[:2]+"/"+digest[2:] && c.Err == nil
	})
	blobDirSync := scFindTrace(t, rec.calls, "blob shard fsyncdir", func(c cache.FSCall) bool {
		return c.Op == "fsyncdir" && c.Dir == "blobs/sha256/"+digest[:2] && c.Err == nil
	})
	entryRename := scFindTrace(t, rec.calls, "entry rename", func(c cache.FSCall) bool {
		return c.Op == "renameat" && c.Dir == "entries/aur-rpc" && c.Path == "entries/aur-rpc/"+key+".json" && c.Err == nil
	})
	entryDirSync := scFindTrace(t, rec.calls, "entry fsyncdir", func(c cache.FSCall) bool {
		return c.Op == "fsyncdir" && c.Dir == "entries/aur-rpc" && c.Err == nil
	})
	if !(blobRename < blobDirSync && blobDirSync < entryRename && entryRename < entryDirSync) {
		t.Fatalf("durability order blobRename=%d blobSync=%d entryRename=%d entrySync=%d", blobRename, blobDirSync, entryRename, entryDirSync)
	}
	// Privacy: canonical blob holds only normalized fields; entry metadata has no secret.
	blobData, _ := os.ReadFile(blobPath)
	if bytes.Contains(blobData, []byte("SECRET")) || bytes.Contains(blobData, []byte("https://")) {
		t.Fatalf("blob leaked upstream extra fields: %s", blobData)
	}
	entryData, _ := os.ReadFile(entryPath)
	if bytes.Contains(entryData, []byte("example")) || bytes.Contains(entryData, []byte("SECRET")) {
		t.Fatalf("entry leaked term or secret: %s", entryData)
	}

	loaded, err := st.Load(context.Background(), aurcache.OpSearch, key)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Entry != entry || len(loaded.Snapshot.Items) != 1 || loaded.Snapshot.Items[0].Name != "example" {
		t.Fatalf("loaded = %+v", loaded)
	}

	// Touch too soon (<60s) is a no-op with no file rewrite.
	before := scTreeSnapshot(t, root)
	if err := st.Touch(context.Background(), aurcache.OpSearch, key, scBaseTime.Add(59*time.Second)); err != nil {
		t.Fatalf("Touch <60s: %v", err)
	}
	if after := scTreeSnapshot(t, root); after != before {
		t.Fatalf("Touch <60s modified tree")
	}
	// Touch before fetched_at is a no-op.
	if err := st.Touch(context.Background(), aurcache.OpSearch, key, scBaseTime.Add(-time.Second)); err != nil {
		t.Fatalf("Touch rollback: %v", err)
	}
	if after := scTreeSnapshot(t, root); after != before {
		t.Fatalf("Touch rollback modified tree")
	}
	// Touch at exactly 60s rewrites only last_used_at via tmp+rename.
	oldInfo, _ := os.Lstat(entryPath)
	if err := st.Touch(context.Background(), aurcache.OpSearch, key, scBaseTime.Add(60*time.Second)); err != nil {
		t.Fatalf("Touch 60s: %v", err)
	}
	newInfo, _ := os.Lstat(entryPath)
	if os.SameFile(oldInfo, newInfo) {
		t.Fatal("Touch rewrote entry in place instead of atomic rename")
	}
	loaded2, err := st.Load(context.Background(), aurcache.OpSearch, key)
	if err != nil {
		t.Fatalf("Load after touch: %v", err)
	}
	if !loaded2.Entry.FetchedAt.Equal(scBaseTime) || !loaded2.Entry.CreatedAt.Equal(entry.CreatedAt) ||
		!loaded2.Entry.LastUsedAt.Equal(scBaseTime.Add(60*time.Second)) {
		t.Fatalf("touch entry = %+v", loaded2.Entry)
	}
	if names, _ := os.ReadDir(filepath.Join(root, "tmp")); len(names) != 0 {
		t.Fatalf("tmp not empty after touch: %v", names)
	}
	// Touch again at same time is not eligible.
	before = scTreeSnapshot(t, root)
	if err := st.Touch(context.Background(), aurcache.OpSearch, key, scBaseTime.Add(60*time.Second)); err != nil {
		t.Fatalf("Touch repeat: %v", err)
	}
	if after := scTreeSnapshot(t, root); after != before {
		t.Fatalf("Touch repeat modified tree")
	}
	// Absent/corrupt entry touch is nil and leaves tree unchanged.
	other, _ := aurcache.SearchKey("other")
	if err := st.Touch(context.Background(), aurcache.OpSearch, other, scBaseTime.Add(time.Hour)); err != nil {
		t.Fatalf("Touch absent: %v", err)
	}
	// Corrupt entry content: touch returns nil, no rewrite.
	if err := os.Chmod(entryPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(entryPath, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(entryPath, 0o600); err != nil {
		t.Fatal(err)
	}
	corruptBefore := scTreeSnapshot(t, root)
	if err := st.Touch(context.Background(), aurcache.OpSearch, key, scBaseTime.Add(time.Hour)); err != nil {
		t.Fatalf("Touch corrupt: %v", err)
	}
	if after := scTreeSnapshot(t, root); after != corruptBefore {
		t.Fatalf("Touch corrupt modified tree")
	}
}

func TestStoreCommitEntryRenameFaultLeavesOrphanBlobNoEntry(t *testing.T) {
	def := cache.DefaultFSOps()
	injected := errors.New("injected entry rename failure")
	ops := def
	ops.RenameAt = func(oldDirfd int, oldName string, newDirfd int, newName string) error {
		if strings.HasSuffix(newName, ".json") {
			return injected
		}
		return def.RenameAt(oldDirfd, oldName, newDirfd, newName)
	}
	st, root, _, _ := scNewStore(t, &ops, scFixedNow(scBaseTime))
	key, _ := aurcache.SearchKey("alpha")
	snap, blob, digest := scSnapshot(t, aurcache.OpSearch, []aur.Package{{Name: "alpha", Version: "1-1"}})
	_, err := st.Commit(context.Background(), aurcache.OpSearch, key, snap, scBaseTime)
	scRequireErrorCode(t, err, "io.error", 1)
	if !errors.Is(err, injected) {
		t.Fatalf("commit error lost cause: %v", err)
	}
	if _, serr := os.Lstat(filepath.Join(root, "entries", "aur-rpc", key+".json")); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("entry became visible despite rename failure: %v", serr)
	}
	got, rerr := os.ReadFile(scBlobPath(root, digest))
	if rerr != nil || !bytes.Equal(got, blob) {
		t.Fatalf("published blob missing/invalid: %v", rerr)
	}
	if fi, serr := os.Lstat(scBlobPath(root, digest)); serr != nil || fi.Mode().Perm() != 0o400 {
		t.Fatalf("orphan blob mode = %v err=%v", fi, serr)
	}
	if names, _ := os.ReadDir(filepath.Join(root, "tmp")); len(names) != 0 {
		t.Fatalf("fault left temp files: %v", names)
	}
}

func TestStoreCommitSharedBlobQuarantineAndExistingValid(t *testing.T) {
	st, root, _, _ := scNewStore(t, nil, scFixedNow(scBaseTime))
	keyA, _ := aurcache.SearchKey("foo")
	keyB, _ := aurcache.SearchKey("bar")
	rows := []aur.Package{{Name: "pkg", Version: "1-1", Description: "d"}}
	snap, blob, digest := scSnapshot(t, aurcache.OpSearch, rows)
	eA, err := st.Commit(context.Background(), aurcache.OpSearch, keyA, snap, scBaseTime)
	if err != nil {
		t.Fatalf("commit A: %v", err)
	}
	if eA.Digest != digest {
		t.Fatalf("digest mismatch")
	}
	blobPath := scBlobPath(root, digest)
	blobBefore, _ := os.Lstat(blobPath)
	_, err = st.Commit(context.Background(), aurcache.OpSearch, keyB, snap, scBaseTime.Add(time.Second))
	if err != nil {
		t.Fatalf("commit B shared blob: %v", err)
	}
	blobAfter, _ := os.Lstat(blobPath)
	if !os.SameFile(blobBefore, blobAfter) {
		t.Fatal("known-good shared blob was replaced")
	}
	blobBytes, _ := os.ReadFile(blobPath)
	if !bytes.Equal(blobBytes, blob) {
		t.Fatal("shared blob content changed")
	}
	if entries, _ := os.ReadDir(filepath.Join(root, "quarantine")); len(entries) != 0 {
		t.Fatalf("unexpected quarantine before corrupt replacement: %v", entries)
	}
	// Corrupt existing blob at same digest; next commit must quarantine it
	// before publishing valid bytes.
	if err := os.Chmod(blobPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blobPath, []byte("corrupt bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(blobPath, 0o400); err != nil {
		t.Fatal(err)
	}
	keyC, _ := aurcache.SearchKey("baz")
	if _, err := st.Commit(context.Background(), aurcache.OpSearch, keyC, snap, scBaseTime.Add(2*time.Second)); err != nil {
		t.Fatalf("commit over corrupt blob: %v", err)
	}
	got, _ := os.ReadFile(blobPath)
	if !bytes.Equal(got, blob) {
		t.Fatalf("blob not replaced with valid bytes: %q", got)
	}
	if fi, err := os.Lstat(blobPath); err != nil || fi.Mode().Perm() != 0o400 {
		t.Fatalf("replacement blob mode = %v %v", fi, err)
	}
	qEntries, err := os.ReadDir(filepath.Join(root, "quarantine"))
	if err != nil || len(qEntries) != 1 {
		t.Fatalf("quarantine entries = %v err=%v", qEntries, err)
	}
	reasonData, err := os.ReadFile(filepath.Join(root, "quarantine", qEntries[0].Name(), "reason.json"))
	if err != nil {
		t.Fatalf("read quarantine reason: %v", err)
	}
	if !bytes.Contains(reasonData, []byte("existing_digest_mismatch")) || bytes.Contains(reasonData, []byte("corrupt bytes")) {
		t.Fatalf("unexpected quarantine reason: %s", reasonData)
	}
	// All three keys load.
	for _, key := range []string{keyA, keyB, keyC} {
		if _, err := st.Load(context.Background(), aurcache.OpSearch, key); err != nil {
			t.Fatalf("Load(%s): %v", key, err)
		}
	}
}

func TestStoreCombinedLimitFailClosedNoWrites(t *testing.T) {
	st, root, _, _ := scNewStore(t, nil, scFixedNow(scBaseTime))
	desc := strings.Repeat("d", 4000)
	items := make([]aurcache.SnapshotItem, 0, 2500)
	for i := 0; i < 2500; i++ {
		items = append(items, aurcache.SnapshotItem{
			Name:        fmt.Sprintf("pkg-%04d", i),
			PackageBase: fmt.Sprintf("pkg-%04d", i),
			Version:     "1-1",
			Description: acStrPtr(desc),
		})
	}
	snap := aurcache.Snapshot{Schema: aurcache.SnapshotSchemaV1, Operation: aurcache.OpInfo, Items: items}
	blob, err := aurcache.EncodeSnapshot(snap)
	if err != nil {
		t.Fatalf("encode large snapshot: %v", err)
	}
	key, _ := aurcache.InfoBatchKey([]string{"alpha"})
	_, err = st.Commit(context.Background(), aurcache.OpInfo, key, snap, scBaseTime)
	ae := scRequireErrorCode(t, err, "cache.limit", 1)
	if ae.Limit != "entry" || ae.CapBytes != cacheentry.MaxEntryBytes || ae.RequiredBytes <= cacheentry.MaxEntryBytes {
		t.Fatalf("limit details = %+v (blob=%d)", ae, len(blob))
	}
	if errors.Is(err, aurcache.ErrCorrupt) {
		t.Fatalf("limit error matched ErrCorrupt")
	}
	if !errors.Is(err, aurcache.ErrLimit) {
		t.Fatalf("limit error did not wrap ErrLimit: %v", err)
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("bounds failure created cache root: %v", err)
	}
	// Operation mismatch is corrupt content and also writes nothing.
	searchKey, _ := aurcache.SearchKey("alpha")
	_, err = st.Commit(context.Background(), aurcache.OpSearch, searchKey, snap, scBaseTime)
	if !errors.Is(err, aurcache.ErrCorrupt) {
		t.Fatalf("operation mismatch err = %v, want ErrCorrupt", err)
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("operation mismatch created cache root: %v", err)
	}
}

func TestStoreAccountingScanLimit(t *testing.T) {
	st, root, _, _ := scNewStore(t, nil, scFixedNow(scBaseTime))
	scCreateCacheLayout(t, root)
	// 10001 direct entries under entries/aur-rpc exceeds the bounded scan.
	dir := filepath.Join(root, "entries", "aur-rpc")
	for i := 0; i < 10001; i++ {
		name := filepath.Join(dir, fmt.Sprintf("noise-%05d", i))
		if err := os.WriteFile(name, nil, 0o600); err != nil {
			t.Fatalf("write noise %d: %v", i, err)
		}
	}
	key, _ := aurcache.SearchKey("alpha")
	snap, _, digest := scSnapshot(t, aurcache.OpSearch, []aur.Package{{Name: "alpha", Version: "1-1"}})
	_, err := st.Commit(context.Background(), aurcache.OpSearch, key, snap, scBaseTime)
	ae := scRequireErrorCode(t, err, "cache.limit", 1)
	if ae.Limit != "scan" || ae.CapBytes != 10000 || ae.RequiredBytes != 10001 {
		t.Fatalf("scan limit details = %+v", ae)
	}
	if _, err := os.Lstat(filepath.Join(root, "entries", "aur-rpc", key+".json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("scan limit still published new entry: %v", err)
	}
	// The already-published blob remains as a safe orphan (no new entry).
	if fi, err := os.Lstat(scBlobPath(root, digest)); err != nil || fi.Mode().Perm() != 0o400 {
		t.Fatalf("expected orphan blob 0400, got %v err=%v", fi, err)
	}
}

func TestStoreClassCapLRUEvictionKeepsBlobsAndLegacy(t *testing.T) {
	st, root, _, _ := scNewStore(t, nil, scFixedNow(scBaseTime))
	scCreateCacheLayout(t, root)

	const blobSize = int64(8_000_000)
	keyFor := func(i int) string { return fmt.Sprintf("%064x", i+1) }
	t0 := scBaseTime.Add(-time.Hour)
	evictKeys := []string{keyFor(0), keyFor(1), keyFor(2)}
	for i := 0; i < 36; i++ {
		key := keyFor(i)
		digest := fmt.Sprintf("%064x", 0x1000+i)
		scWriteSparseBlob(t, root, digest, blobSize)
		lastUsed := scBaseTime.Add(time.Duration(10+i) * time.Second)
		fetched := lastUsed
		if i < 3 {
			lastUsed = scBaseTime.Add(10 * time.Second)
			if i == 0 {
				fetched = scBaseTime
			} else {
				fetched = scBaseTime.Add(time.Second)
			}
		}
		e := scEntryAt(key, digest, blobSize, t0, fetched, lastUsed)
		scWriteEntry(t, root, e)
	}
	// Legacy top-level entry must never be touched.
	legacyPath := filepath.Join(root, "entries", "legacy.json")
	scWriteExact(t, legacyPath, []byte(`{"schema":"pscku.cache.entry.v1"}`), 0o600)
	legacyBefore := scTreeSnapshot(t, legacyPath)

	newKey, _ := aurcache.SearchKey("newterm")
	snap, _, _ := scSnapshot(t, aurcache.OpSearch, []aur.Package{{Name: "newpkg", Version: "1-1"}})
	if _, err := st.Commit(context.Background(), aurcache.OpSearch, newKey, snap, scBaseTime); err != nil {
		t.Fatalf("commit triggering eviction: %v", err)
	}
	for _, key := range evictKeys {
		if _, err := os.Lstat(filepath.Join(root, "entries", "aur-rpc", key+".json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected LRU entry %s evicted: %v", key, err)
		}
	}
	// Exactly three entries were needed to fit under 256 MiB; the fourth remains.
	if _, err := os.Lstat(filepath.Join(root, "entries", "aur-rpc", keyFor(3)+".json")); err != nil {
		t.Fatalf("entry 3 should remain: %v", err)
	}
	// Online eviction never deletes blobs, including evicted-entry blobs.
	for _, key := range evictKeys {
		_ = key
	}
	for i := 0; i < 36; i++ {
		digest := fmt.Sprintf("%064x", 0x1000+i)
		if _, err := os.Lstat(scBlobPath(root, digest)); err != nil {
			t.Fatalf("blob %d was deleted during online eviction: %v", i, err)
		}
	}
	if got, _ := os.ReadFile(legacyPath); string(got) != `{"schema":"pscku.cache.entry.v1"}` {
		t.Fatalf("legacy entry modified: %q", got)
	}
	if got := scTreeSnapshot(t, legacyPath); got != legacyBefore {
		t.Fatalf("legacy snapshot changed")
	}
	if _, err := st.Load(context.Background(), aurcache.OpSearch, newKey); err != nil {
		t.Fatalf("new entry load: %v", err)
	}
}

func TestStoreLoadUnsafeVsCorruptNoWrites(t *testing.T) {
	st, root, _, _ := scNewStore(t, nil, scFixedNow(scBaseTime))
	key, _ := aurcache.SearchKey("alpha")
	rows := []aur.Package{{Name: "alpha", Version: "1-1"}}
	snap, blob, digest := scSnapshot(t, aurcache.OpSearch, rows)
	if _, err := st.Commit(context.Background(), aurcache.OpSearch, key, snap, scBaseTime); err != nil {
		t.Fatalf("seed commit: %v", err)
	}
	entryPath := filepath.Join(root, "entries", "aur-rpc", key+".json")
	blobPath := scBlobPath(root, digest)

	reset := func() {
		// Restore canonical valid entry and blob for each subtest.
		_ = os.Remove(entryPath)
		_ = os.Remove(blobPath)
		scWriteBlob(t, root, digest, blob)
		e := scEntryAt(key, digest, int64(len(blob)), scBaseTime, scBaseTime, scBaseTime)
		scWriteEntry(t, root, e)
	}

	t.Run("corrupt content", func(t *testing.T) {
		reset()
		if err := os.Chmod(blobPath, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(blobPath, []byte("corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(blobPath, 0o400); err != nil {
			t.Fatal(err)
		}
		before := scTreeSnapshot(t, root)
		_, err := st.Load(context.Background(), aurcache.OpSearch, key)
		if !errors.Is(err, aurcache.ErrCorrupt) {
			t.Fatalf("corrupt err = %v, want ErrCorrupt", err)
		}
		scRequireErrorCode(t, err, "cache.corrupt", 1)
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("corrupt Load modified tree")
		}
	})
	t.Run("missing blob", func(t *testing.T) {
		reset()
		if err := os.Remove(blobPath); err != nil {
			t.Fatal(err)
		}
		before := scTreeSnapshot(t, root)
		_, err := st.Load(context.Background(), aurcache.OpSearch, key)
		if !errors.Is(err, aurcache.ErrMiss) {
			t.Fatalf("missing blob err = %v, want ErrMiss", err)
		}
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("missing blob Load modified tree")
		}
	})
	t.Run("malformed entry content", func(t *testing.T) {
		reset()
		scWriteExact(t, entryPath, []byte("{bad"), 0o600)
		_, err := st.Load(context.Background(), aurcache.OpSearch, key)
		if !errors.Is(err, aurcache.ErrCorrupt) {
			t.Fatalf("malformed entry err = %v, want ErrCorrupt", err)
		}
	})
	t.Run("entry larger than 16KiB", func(t *testing.T) {
		reset()
		big := make([]byte, cacheentry.MaxEntryRecordBytes+1)
		for i := range big {
			big[i] = 'a'
		}
		scWriteExact(t, entryPath, big, 0o600)
		_, err := st.Load(context.Background(), aurcache.OpSearch, key)
		if !errors.Is(err, aurcache.ErrCorrupt) {
			t.Fatalf("oversized entry err = %v, want ErrCorrupt", err)
		}
	})
	t.Run("blob wrong mode unsafe", func(t *testing.T) {
		reset()
		if err := os.Chmod(blobPath, 0o600); err != nil {
			t.Fatal(err)
		}
		before := scTreeSnapshot(t, root)
		_, err := st.Load(context.Background(), aurcache.OpSearch, key)
		if !errors.Is(err, aurcache.ErrUnsafeLayout) {
			t.Fatalf("unsafe blob err = %v, want ErrUnsafeLayout", err)
		}
		scRequireErrorCode(t, err, "environment.permission", 3)
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("unsafe Load modified tree")
		}
	})
	t.Run("blob symlink unsafe", func(t *testing.T) {
		reset()
		_ = os.Remove(blobPath)
		outside := filepath.Join(t.TempDir(), "outside")
		scWriteExact(t, outside, blob, 0o400)
		if err := os.Symlink(outside, blobPath); err != nil {
			t.Fatal(err)
		}
		_, err := st.Load(context.Background(), aurcache.OpSearch, key)
		if !errors.Is(err, aurcache.ErrUnsafeLayout) {
			t.Fatalf("symlink blob err = %v, want ErrUnsafeLayout", err)
		}
	})
	t.Run("entry wrong mode unsafe", func(t *testing.T) {
		reset()
		if err := os.Chmod(entryPath, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := st.Load(context.Background(), aurcache.OpSearch, key)
		if !errors.Is(err, aurcache.ErrUnsafeLayout) {
			t.Fatalf("wrong mode entry err = %v, want ErrUnsafeLayout", err)
		}
		scRequireErrorCode(t, err, "environment.permission", 3)
	})
	t.Run("entry special bit unsafe", func(t *testing.T) {
		reset()
		if err := syscall.Chmod(entryPath, 0o2600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = syscall.Chmod(entryPath, 0o600) })
		_, err := st.Load(context.Background(), aurcache.OpSearch, key)
		if !errors.Is(err, aurcache.ErrUnsafeLayout) {
			t.Fatalf("special entry err = %v, want ErrUnsafeLayout", err)
		}
	})
	t.Run("entry hardlink unsafe", func(t *testing.T) {
		reset()
		link := filepath.Join(root, "entries", "hardlink-copy")
		if err := os.Link(entryPath, link); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(link) })
		_, err := st.Load(context.Background(), aurcache.OpSearch, key)
		if !errors.Is(err, aurcache.ErrUnsafeLayout) {
			t.Fatalf("hardlink entry err = %v, want ErrUnsafeLayout", err)
		}
	})
	t.Run("entry symlink unsafe", func(t *testing.T) {
		reset()
		outside := filepath.Join(t.TempDir(), "entry.json")
		entryData, _ := os.ReadFile(entryPath)
		scWriteExact(t, outside, entryData, 0o600)
		if err := os.Remove(entryPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, entryPath); err != nil {
			t.Fatal(err)
		}
		_, err := st.Load(context.Background(), aurcache.OpSearch, key)
		if !errors.Is(err, aurcache.ErrUnsafeLayout) {
			t.Fatalf("symlink entry err = %v, want ErrUnsafeLayout", err)
		}
	})
	t.Run("key binding mismatch corrupt", func(t *testing.T) {
		reset()
		otherKey, _ := aurcache.SearchKey("beta")
		e := scEntryAt(otherKey, digest, int64(len(blob)), scBaseTime, scBaseTime, scBaseTime)
		data, _ := cacheentry.EncodeEntry(e)
		scWriteExact(t, entryPath, data, 0o600)
		_, err := st.Load(context.Background(), aurcache.OpSearch, key)
		if !errors.Is(err, aurcache.ErrCorrupt) {
			t.Fatalf("key mismatch err = %v, want ErrCorrupt", err)
		}
	})
	t.Run("wrong operation snapshot corrupt", func(t *testing.T) {
		reset()
		infoSnap, err := aurcache.NormalizeInfo(rows)
		if err != nil {
			t.Fatal(err)
		}
		infoData, _ := aurcache.EncodeSnapshot(infoSnap)
		sum := sha256.Sum256(infoData)
		infoDigest := hex.EncodeToString(sum[:])
		scWriteBlob(t, root, infoDigest, infoData)
		e := scEntryAt(key, infoDigest, int64(len(infoData)), scBaseTime, scBaseTime, scBaseTime)
		scWriteEntry(t, root, e)
		_, err = st.Load(context.Background(), aurcache.OpSearch, key)
		if !errors.Is(err, aurcache.ErrCorrupt) {
			t.Fatalf("wrong op err = %v, want ErrCorrupt", err)
		}
	})
	t.Run("root wrong mode unsafe", func(t *testing.T) {
		reset()
		if err := os.Chmod(root, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(root, 0o700) })
		_, err := st.Load(context.Background(), aurcache.OpSearch, key)
		if !errors.Is(err, aurcache.ErrUnsafeLayout) {
			t.Fatalf("unsafe root err = %v, want ErrUnsafeLayout", err)
		}
		scRequireErrorCode(t, err, "environment.permission", 3)
	})
}

func TestStoreTouchFaultAndUnsafe(t *testing.T) {
	ops := cache.DefaultFSOps()
	st, root, _, _ := scNewStore(t, &ops, scFixedNow(scBaseTime))
	key, _ := aurcache.SearchKey("alpha")
	snap, _, _ := scSnapshot(t, aurcache.OpSearch, []aur.Package{{Name: "alpha", Version: "1-1"}})
	if _, err := st.Commit(context.Background(), aurcache.OpSearch, key, snap, scBaseTime); err != nil {
		t.Fatalf("seed commit: %v", err)
	}
	entryPath := filepath.Join(root, "entries", "aur-rpc", key+".json")
	beforeData, _ := os.ReadFile(entryPath)
	injected := errors.New("injected touch fsync failure")
	ops.Fsync = func(fd int) error {
		if fd >= 0 {
			return injected
		}
		return nil
	}
	err := st.Touch(context.Background(), aurcache.OpSearch, key, scBaseTime.Add(2*time.Minute))
	scRequireErrorCode(t, err, "io.error", 1)
	if !errors.Is(err, injected) {
		// WriteFileAtomic wraps the injected error; ensure mapping retains cause.
		found := false
		for e := err; e != nil; e = errors.Unwrap(e) {
			if errors.Is(e, injected) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("touch error lost injected cause: %v", err)
		}
	}
	afterData, _ := os.ReadFile(entryPath)
	if !bytes.Equal(beforeData, afterData) {
		t.Fatalf("failed touch changed entry content")
	}
	if names, _ := os.ReadDir(filepath.Join(root, "tmp")); len(names) != 0 {
		t.Fatalf("failed touch left temp: %v", names)
	}
	// Unset fault; unsafe entry returns permission error.
	ops.Fsync = cache.DefaultFSOps().Fsync
	if err := os.Remove(entryPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/tmp/not-used", entryPath); err != nil {
		t.Fatal(err)
	}
	err = st.Touch(context.Background(), aurcache.OpSearch, key, scBaseTime.Add(3*time.Minute))
	if !errors.Is(err, aurcache.ErrUnsafeLayout) {
		t.Fatalf("touch unsafe err = %v", err)
	}
	scRequireErrorCode(t, err, "environment.permission", 3)
}

func TestStoreRejectsUnsafeWorkspacesAndGitLayout(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"workspaces", "git"} {
		for _, kind := range []string{"wrong-mode", "special-bit", "symlink", "regular-file"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				st, root, _, _ := scNewStore(t, nil, scFixedNow(scBaseTime))
				key, _ := aurcache.SearchKey("alpha")
				snap, _, _ := scSnapshot(t, aurcache.OpSearch, []aur.Package{{Name: "alpha", Version: "1-1"}})
				if _, err := st.Commit(ctx, aurcache.OpSearch, key, snap, scBaseTime); err != nil {
					t.Fatalf("seed commit: %v", err)
				}
				p := filepath.Join(root, name)
				switch kind {
				case "wrong-mode":
					scEnsurePrivateDir(t, p)
					if err := os.Chmod(p, 0o755); err != nil {
						t.Fatal(err)
					}
				case "special-bit":
					scEnsurePrivateDir(t, p)
					if err := syscall.Chmod(p, 0o2700); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = syscall.Chmod(p, 0o700) })
				case "symlink":
					if err := os.Symlink(t.TempDir(), p); err != nil {
						t.Fatal(err)
					}
				case "regular-file":
					if err := os.WriteFile(p, []byte("unsafe"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				before := scTreeSnapshot(t, root)
				_, lerr := st.Load(ctx, aurcache.OpSearch, key)
				scRequireErrorCode(t, lerr, "environment.permission", 3)
				if !errors.Is(lerr, aurcache.ErrUnsafeLayout) {
					t.Fatalf("Load unsafe %s/%s err = %v, want ErrUnsafeLayout", name, kind, lerr)
				}
				if after := scTreeSnapshot(t, root); after != before {
					t.Fatalf("failed Load modified tree for unsafe %s/%s", name, kind)
				}
				otherKey, _ := aurcache.SearchKey("beta")
				_, cerr := st.Commit(ctx, aurcache.OpSearch, otherKey, snap, scBaseTime.Add(time.Second))
				scRequireErrorCode(t, cerr, "environment.permission", 3)
				if !errors.Is(cerr, aurcache.ErrUnsafeLayout) {
					t.Fatalf("Commit unsafe %s/%s err = %v, want ErrUnsafeLayout", name, kind, cerr)
				}
				if after := scTreeSnapshot(t, root); after != before {
					t.Fatalf("failed Commit modified tree for unsafe %s/%s", name, kind)
				}
			})
		}
	}
}

func TestStoreAbsentLocksNoCreateLoadAndOfflineRead(t *testing.T) {
	ctx := context.Background()
	st, root, _, _ := scNewStore(t, nil, scFixedNow(scBaseTime))
	scEnsurePrivateDir(t, root)
	rows := []aur.Package{{Name: "alpha", PackageBase: "alpha", Version: "1-1", Description: "cached"}}
	searchKey, _ := aurcache.SearchKey("alpha")
	_, searchBlob, searchDigest := scSnapshot(t, aurcache.OpSearch, rows)
	scWriteBlob(t, root, searchDigest, searchBlob)
	scWriteEntry(t, root, scEntryAt(searchKey, searchDigest, int64(len(searchBlob)), scBaseTime, scBaseTime, scBaseTime))
	infoKey, _ := aurcache.InfoBatchKey([]string{"alpha"})
	_, infoBlob, infoDigest := scSnapshot(t, aurcache.OpInfo, rows)
	scWriteBlob(t, root, infoDigest, infoBlob)
	scWriteEntry(t, root, scEntryAt(infoKey, infoDigest, int64(len(infoBlob)), scBaseTime, scBaseTime, scBaseTime))

	if _, err := os.Lstat(filepath.Join(root, ".lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(".lock unexpectedly present before read: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, "locks")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("locks dir unexpectedly present before read: %v", err)
	}
	before := scTreeSnapshot(t, root)
	loaded, err := st.Load(ctx, aurcache.OpSearch, searchKey)
	if err != nil || len(loaded.Snapshot.Items) != 1 || loaded.Snapshot.Items[0].Name != "alpha" {
		t.Fatalf("Load without locks dir = (%+v, %v)", loaded, err)
	}
	if after := scTreeSnapshot(t, root); after != before {
		t.Fatalf("Load without locks dir modified tree")
	}
	fake := &svcFakeAUR{}
	svc := aurcache.NewService(st, fake, scFixedNow(scBaseTime.Add(100*time.Second)), aurcache.ServiceOptions{Offline: true, CacheWrites: true})
	res, err := svc.Search(ctx, []string{"alpha"})
	if err != nil || len(res.Items) != 1 || res.Items[0].Name != "alpha" {
		t.Fatalf("offline Search without locks = (%+v, %v)", res, err)
	}
	if len(fake.searchCalls) != 0 {
		t.Fatalf("offline search called client: %v", fake.searchCalls)
	}
	if after := scTreeSnapshot(t, root); after != before {
		t.Fatalf("offline Search without locks modified tree")
	}
	infoRes, err := svc.Info(ctx, []string{"alpha"})
	if err != nil || len(infoRes.Items) != 1 || infoRes.Items[0].Name != "alpha" {
		t.Fatalf("offline Info without locks = (%+v, %v)", infoRes, err)
	}
	if len(fake.infoCalls) != 0 {
		t.Fatalf("offline info called client: %v", fake.infoCalls)
	}
	if after := scTreeSnapshot(t, root); after != before {
		t.Fatalf("offline Info without locks modified tree")
	}
	for _, absent := range []string{".lock", "locks"} {
		if _, err := os.Lstat(filepath.Join(root, absent)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("read created %s: %v", absent, err)
		}
	}
}

func TestStoreEuid0NoWriteReadsAndCommitDenied(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires euid 0")
	}
	ctx := context.Background()
	st, root, _, _ := scNewStore(t, nil, scFixedNow(scBaseTime))
	key, _ := aurcache.SearchKey("alpha")
	snap, _, _ := scSnapshot(t, aurcache.OpSearch, []aur.Package{{Name: "alpha", Version: "1-1"}})
	_, err := st.Commit(ctx, aurcache.OpSearch, key, snap, scBaseTime)
	scRequireErrorCode(t, err, "environment.permission", 3)
	if !errors.Is(err, aurcache.ErrUnsafeLayout) {
		t.Fatalf("euid0 commit err = %v, want ErrUnsafeLayout", err)
	}
	if _, serr := os.Lstat(root); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("euid0 commit created cache root: %v", serr)
	}
}

func TestStoreLoadLockBusyMapsEnvironmentLockBusy(t *testing.T) {
	ctx := context.Background()
	st, root, _, lk := scNewStore(t, nil, scFixedNow(scBaseTime))
	key, _ := aurcache.SearchKey("alpha")
	snap, _, _ := scSnapshot(t, aurcache.OpSearch, []aur.Package{{Name: "alpha", Version: "1-1"}})
	if _, err := st.Commit(ctx, aurcache.OpSearch, key, snap, scBaseTime); err != nil {
		t.Fatalf("seed commit: %v", err)
	}
	excl, err := lk.AcquireExisting(lk.GlobalMaintenancePath(), locks.Exclusive, locks.Options{Wait: 0, Purpose: "test-hold"})
	if err != nil {
		t.Fatalf("hold maintenance lock: %v", err)
	}
	defer func() { _ = excl.Release() }()
	before := scTreeSnapshot(t, root)
	start := time.Now()
	_, err = st.Load(ctx, aurcache.OpSearch, key)
	elapsed := time.Since(start)
	if !errors.Is(err, locks.ErrBusy) {
		t.Fatalf("busy Load err = %v, want wraps locks.ErrBusy", err)
	}
	ae := scRequireErrorCode(t, err, "environment.lock_busy", 3)
	if ae.Reason != "cache_maintenance_lock_failed" {
		t.Fatalf("busy Load reason = %q, want cache_maintenance_lock_failed", ae.Reason)
	}
	if elapsed > locks.DefaultShortWait+2*time.Second {
		t.Fatalf("busy Load waited unboundedly: %s", elapsed)
	}
	if after := scTreeSnapshot(t, root); after != before {
		t.Fatalf("busy Load modified tree")
	}
}

func TestStoreBlobLockStrictAndBusyMapping(t *testing.T) {
	ctx := context.Background()
	t.Run("corrupt blob commit never chmods existing unsafe blob lock", func(t *testing.T) {
		st, root, _, lk := scNewStore(t, nil, scFixedNow(scBaseTime))
		keyA, _ := aurcache.SearchKey("alpha")
		keyB, _ := aurcache.SearchKey("beta")
		rows := []aur.Package{{Name: "alpha", Version: "1-1"}}
		snap, _, digest := scSnapshot(t, aurcache.OpSearch, rows)
		if _, err := st.Commit(ctx, aurcache.OpSearch, keyA, snap, scBaseTime); err != nil {
			t.Fatalf("seed commit: %v", err)
		}
		blobPath := scBlobPath(root, digest)
		if err := os.Chmod(blobPath, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(blobPath, []byte("corrupt existing blob"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(blobPath, 0o400); err != nil {
			t.Fatal(err)
		}
		lockPath, err := lk.CacheResourcePath(locks.ResourceBlob, digest)
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Chmod(lockPath, 0o4600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = syscall.Chmod(lockPath, 0o600) })
		before := scTreeSnapshot(t, root)
		_, err = st.Commit(ctx, aurcache.OpSearch, keyB, snap, scBaseTime.Add(time.Second))
		scRequireErrorCode(t, err, "environment.permission", 3)
		if !errors.Is(err, aurcache.ErrUnsafeLayout) {
			t.Fatalf("unsafe blob lock commit err = %v, want ErrUnsafeLayout", err)
		}
		info, serr := os.Lstat(lockPath)
		if serr != nil {
			t.Fatal(serr)
		}
		if info.Sys().(*syscall.Stat_t).Mode&0o7777 != 0o4600 {
			t.Fatalf("unsafe blob lock mode coerced to %04o", info.Sys().(*syscall.Stat_t).Mode&0o7777)
		}
		if got, rerr := os.ReadFile(blobPath); rerr != nil || string(got) != "corrupt existing blob" {
			t.Fatalf("corrupt blob changed on lock failure: %q / %v", got, rerr)
		}
		if after := scTreeSnapshot(t, root); after != before {
			t.Fatalf("unsafe blob lock commit modified tree")
		}
	})

	t.Run("held blob lock maps busy with bounded cancellation", func(t *testing.T) {
		st, root, _, lk := scNewStore(t, nil, scFixedNow(scBaseTime))
		scCreateCacheLayout(t, root)
		key, _ := aurcache.SearchKey("alpha")
		rows := []aur.Package{{Name: "alpha", Version: "1-1"}}
		snap, _, digest := scSnapshot(t, aurcache.OpSearch, rows)
		lockPath, err := lk.CacheResourcePath(locks.ResourceBlob, digest)
		if err != nil {
			t.Fatal(err)
		}
		held, err := lk.AcquireInExistingRoot(lockPath, locks.Exclusive, locks.Options{Wait: 0, Purpose: "test-hold-blob"})
		if err != nil {
			t.Fatalf("hold blob lock: %v", err)
		}
		defer func() { _ = held.Release() }()
		waitCtx, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err = st.Commit(waitCtx, aurcache.OpSearch, key, snap, scBaseTime)
		elapsed := time.Since(start)
		ae := scRequireErrorCode(t, err, "environment.lock_busy", 3)
		if ae.Reason != "cache_blob_lock_failed" {
			t.Fatalf("blob busy reason = %q, want cache_blob_lock_failed", ae.Reason)
		}
		if elapsed > time.Second {
			t.Fatalf("blob lock wait not bounded: %s", elapsed)
		}
		if _, serr := os.Lstat(filepath.Join(root, "entries", "aur-rpc", key+".json")); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("entry published despite held blob lock: %v", serr)
		}
		if _, serr := os.Lstat(scBlobPath(root, digest)); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("blob published despite held blob lock: %v", serr)
		}
	})
}
