package cache

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

type traceRecorder struct {
	calls []FSCall
}

func (r *traceRecorder) record(c FSCall) {
	r.calls = append(r.calls, c)
}

func (r *traceRecorder) reset() {
	r.calls = nil
}

func requireTraceNoHostPaths(t *testing.T, calls []FSCall, root string) {
	t.Helper()
	for i, c := range calls {
		if c.Dir != "." && (strings.HasPrefix(c.Dir, "/") || strings.Contains(c.Dir, root)) {
			t.Fatalf("trace[%d] Dir %q is absolute or leaks root %q", i, c.Dir, root)
		}
		if strings.HasPrefix(c.Path, "/") || strings.Contains(c.Path, root) {
			t.Fatalf("trace[%d] Path %q is absolute or leaks root %q", i, c.Path, root)
		}
	}
}

func requireTraceFind(t *testing.T, calls []FSCall, desc string, pred func(FSCall) bool) int {
	t.Helper()
	for i, c := range calls {
		if pred(c) {
			return i
		}
	}
	t.Fatalf("trace has no call matching %s", desc)
	return -1
}

func requireExactFileMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat(%q): %v", path, err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("%q mode = %v, want regular file", path, info.Mode())
	}
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		t.Fatalf("%q has special bits: %v", path, info.Mode())
	}
	if info.Mode().Perm() != want.Perm() {
		t.Fatalf("%q mode = %04o, want %04o", path, info.Mode().Perm(), want.Perm())
	}
}

func newOpsTestCache(t *testing.T, ops *FSOps) (*Cache, string) {
	t.Helper()
	root := testRoot(t)
	c, err := Open(root, Config{MaxBlobSize: 1 << 20, FSOps: ops})
	if err != nil {
		t.Fatalf("Open with FSOps: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, root
}

func TestDefaultFSOpsAndZeroValueDefaults(t *testing.T) {
	ops := DefaultFSOps()
	if ops.OpenAt == nil || ops.Write == nil || ops.Fchmod == nil || ops.Fstat == nil || ops.Fsync == nil ||
		ops.FsyncDir == nil || ops.Close == nil || ops.RenameAt == nil || ops.UnlinkAt == nil || ops.Random == nil {
		t.Fatalf("DefaultFSOps has nil fields: %+v", ops)
	}
	resolved := resolveFSOps(&FSOps{})
	if resolved.OpenAt == nil || resolved.Write == nil || resolved.Fchmod == nil || resolved.Fstat == nil ||
		resolved.Fsync == nil || resolved.FsyncDir == nil || resolved.Close == nil || resolved.RenameAt == nil ||
		resolved.UnlinkAt == nil || resolved.Random == nil {
		t.Fatalf("resolveFSOps(zero) has nil fields: %+v", resolved)
	}
	if resolved.Trace != nil {
		t.Fatalf("resolveFSOps(zero) Trace is non-nil, want nil")
	}
}

func TestMutationHelpersRejectInvalidRelativePathsAndModes(t *testing.T) {
	c, root := newOpsTestCache(t, nil)
	beforeInvalid := snapshotTree(t, root)
	invalid := []string{
		"", ".", "..", "/", "/abs", "entries//x", "entries/./x", "entries/../x",
		"entries/", "entries/.", "./entries/x", "a\\b", "a\x00b", "a\nb", "a\x7fb",
		strings.Repeat("a", 256),
	}
	for _, rel := range invalid {
		if err := c.EnsurePrivateDir(rel); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("EnsurePrivateDir(%q) err = %v, want ErrUnsafePath", rel, err)
		}
		if err := c.WriteFileAtomic(rel, []byte("x"), 0o600); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("WriteFileAtomic(%q) err = %v, want ErrUnsafePath", rel, err)
		}
		if err := c.RemoveFile(rel); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("RemoveFile(%q) err = %v, want ErrUnsafePath", rel, err)
		}
	}
	if afterInvalid := snapshotTree(t, root); afterInvalid != beforeInvalid {
		t.Fatalf("invalid path calls modified tree:\nbefore:\n%s\nafter:\n%s", beforeInvalid, afterInvalid)
	}
	if err := c.EnsurePrivateDir("entries"); err != nil {
		t.Fatalf("EnsurePrivateDir(entries): %v", err)
	}
	before := snapshotTree(t, root)
	for _, mode := range []os.FileMode{0, 0o200, 0o644, 0o755, 0o600 | os.ModeSetuid, 0o400 | os.ModeSetgid, 0o600 | os.ModeSticky} {
		if err := c.WriteFileAtomic("entries/x.json", []byte("x"), mode); !errors.Is(err, ErrInvalidOption) {
			t.Fatalf("WriteFileAtomic(mode %v) err = %v, want ErrInvalidOption", mode, err)
		}
	}
	if after := snapshotTree(t, root); after != before {
		t.Fatalf("invalid mode calls modified tree:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
		t.Fatalf("tmp not empty: %v", names)
	}
}

func TestEnsurePrivateDirCreateValidateAndTrace(t *testing.T) {
	root := testRoot(t)
	rec := &traceRecorder{}
	ops := &FSOps{Trace: rec.record}
	c, err := Open(root, Config{MaxBlobSize: 1 << 20, FSOps: ops})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer c.Close()
	rec.reset()
	if err := c.EnsurePrivateDir("entries/aur-rpc"); err != nil {
		t.Fatalf("EnsurePrivateDir: %v", err)
	}
	requireTraceNoHostPaths(t, rec.calls, root)
	entriesPath := filepath.Join(root, "entries")
	aurPath := filepath.Join(entriesPath, "aur-rpc")
	for _, p := range []string{entriesPath, aurPath} {
		info, err := os.Lstat(p)
		if err != nil {
			t.Fatalf("Lstat(%q): %v", p, err)
		}
		if !info.IsDir() || info.Mode().Perm() != 0o700 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			t.Fatalf("%q mode = %v, want exact private 0700 dir", p, info.Mode())
		}
	}
	// Created directories are fchmod'ed to 0700 and each parent is fsynced.
	requireTraceFind(t, rec.calls, "fchmod entries 0700", func(c FSCall) bool {
		return c.Op == "fchmod" && c.Dir == "." && c.Path == "entries" && c.Mode == 0o700 && c.Err == nil
	})
	requireTraceFind(t, rec.calls, "fchmod aur-rpc 0700", func(c FSCall) bool {
		return c.Op == "fchmod" && c.Dir == "entries" && c.Path == "aur-rpc" && c.Mode == 0o700 && c.Err == nil
	})
	requireTraceFind(t, rec.calls, "fsyncdir root", func(c FSCall) bool {
		return c.Op == "fsyncdir" && c.Dir == "." && c.Err == nil
	})
	requireTraceFind(t, rec.calls, "fsyncdir entries", func(c FSCall) bool {
		return c.Op == "fsyncdir" && c.Dir == "entries" && c.Err == nil
	})
	for _, c := range rec.calls {
		if c.Op == "write" || c.Op == "renameat" || c.Op == "unlinkat" {
			t.Fatalf("EnsurePrivateDir used unexpected op: %+v", c)
		}
	}

	// A second call changes nothing and never fchmods existing directories.
	entriesInfoBefore, _ := os.Lstat(entriesPath)
	aurInfoBefore, _ := os.Lstat(aurPath)
	rec.reset()
	if err := c.EnsurePrivateDir("entries/aur-rpc"); err != nil {
		t.Fatalf("second EnsurePrivateDir: %v", err)
	}
	for _, c := range rec.calls {
		if c.Op == "fchmod" || c.Op == "fsyncdir" || c.Op == "write" || c.Op == "renameat" || c.Op == "unlinkat" {
			t.Fatalf("second EnsurePrivateDir traced mutation %+v", c)
		}
	}
	entriesInfoAfter, _ := os.Lstat(entriesPath)
	aurInfoAfter, _ := os.Lstat(aurPath)
	if !os.SameFile(entriesInfoBefore, entriesInfoAfter) || !os.SameFile(aurInfoBefore, aurInfoAfter) {
		t.Fatalf("EnsurePrivateDir replaced an existing directory")
	}
}

func TestEnsurePrivateDirRejectsUnsafeComponentsWithoutMutation(t *testing.T) {
	t.Run("wrong mode", func(t *testing.T) {
		c, root := newOpsTestCache(t, nil)
		entries := filepath.Join(root, "entries")
		makePrivateDir(t, entries)
		if err := os.Chmod(entries, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := c.EnsurePrivateDir("entries/aur-rpc"); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("EnsurePrivateDir err = %v, want ErrUnsafePath", err)
		}
		info, _ := os.Lstat(entries)
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("existing mode changed to %04o", info.Mode().Perm())
		}
		if _, err := os.Lstat(filepath.Join(entries, "aur-rpc")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("child created under unsafe parent: %v", err)
		}
	})
	t.Run("special bit", func(t *testing.T) {
		c, root := newOpsTestCache(t, nil)
		entries := filepath.Join(root, "entries")
		makePrivateDir(t, entries)
		if err := syscall.Chmod(entries, 0o2700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = syscall.Chmod(entries, 0o700) })
		if err := c.EnsurePrivateDir("entries/aur-rpc"); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("EnsurePrivateDir err = %v, want ErrUnsafePath", err)
		}
		info, _ := os.Lstat(entries)
		if uint32(info.Sys().(*syscall.Stat_t).Mode&0o7777) != 0o2700 {
			t.Fatalf("existing special mode changed: %v", info.Mode())
		}
	})
	t.Run("symlink component", func(t *testing.T) {
		c, root := newOpsTestCache(t, nil)
		outside := testRoot(t)
		link := filepath.Join(root, "entries")
		if err := os.Symlink(outside, link); err != nil {
			t.Fatal(err)
		}
		if err := c.EnsurePrivateDir("entries/aur-rpc"); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("EnsurePrivateDir err = %v, want ErrUnsafePath", err)
		}
		if _, err := os.Lstat(filepath.Join(outside, "aur-rpc")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("symlink target modified: %v", err)
		}
	})
	t.Run("regular file component", func(t *testing.T) {
		c, root := newOpsTestCache(t, nil)
		entries := filepath.Join(root, "entries")
		if err := os.WriteFile(entries, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := c.EnsurePrivateDir("entries/aur-rpc"); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("EnsurePrivateDir err = %v, want ErrUnsafePath", err)
		}
		data, err := os.ReadFile(entries)
		if err != nil || string(data) != "keep" {
			t.Fatalf("existing file modified: %q, %v", data, err)
		}
	})
	t.Run("fchmod failure cleans new directory", func(t *testing.T) {
		root := testRoot(t)
		ops := DefaultFSOps()
		injected := errors.New("injected fchmod failure")
		ops.Fchmod = func(int, uint32) error { return injected }
		c, err := Open(root, Config{MaxBlobSize: 1 << 20, FSOps: &ops})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.EnsurePrivateDir("entries"); !errors.Is(err, injected) {
			t.Fatalf("EnsurePrivateDir err = %v, want injected", err)
		}
		if _, err := os.Lstat(filepath.Join(root, "entries")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("new directory not cleaned after fchmod failure: %v", err)
		}
	})
	t.Run("fsyncdir failure cleans new directory", func(t *testing.T) {
		root := testRoot(t)
		ops := DefaultFSOps()
		injected := errors.New("injected fsyncdir failure")
		ops.FsyncDir = func(int) error { return injected }
		c, err := Open(root, Config{MaxBlobSize: 1 << 20, FSOps: &ops})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.EnsurePrivateDir("entries"); !errors.Is(err, injected) {
			t.Fatalf("EnsurePrivateDir err = %v, want injected", err)
		}
		if _, err := os.Lstat(filepath.Join(root, "entries")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("new directory not cleaned after fsyncdir failure: %v", err)
		}
	})
	t.Run("exact mode despite umask", func(t *testing.T) {
		old := syscall.Umask(0o022)
		defer syscall.Umask(old)
		c, root := newOpsTestCache(t, nil)
		if err := c.EnsurePrivateDir("entries/aur-rpc"); err != nil {
			t.Fatalf("EnsurePrivateDir: %v", err)
		}
		for _, p := range []string{filepath.Join(root, "entries"), filepath.Join(root, "entries", "aur-rpc")} {
			info, err := os.Lstat(p)
			if err != nil || info.Mode().Perm() != 0o700 {
				t.Fatalf("%q mode=%v err=%v, want 0700", p, info.Mode(), err)
			}
		}
	})
}

func TestWriteFileAtomicSuccessModesAndTrace(t *testing.T) {
	root := testRoot(t)
	rec := &traceRecorder{}
	// Only Trace is set: all zero function fields must default to real ops.
	ops := &FSOps{Trace: rec.record}
	c, err := Open(root, Config{MaxBlobSize: 1 << 20, FSOps: ops})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer c.Close()
	if err := c.EnsurePrivateDir("entries/aur-rpc"); err != nil {
		t.Fatal(err)
	}
	rel := "entries/aur-rpc/" + strings.Repeat("a", 64) + ".json"
	dest := filepath.Join(root, "entries", "aur-rpc", strings.Repeat("a", 64)+".json")
	for _, mode := range []os.FileMode{0o600, 0o400} {
		data := []byte("atomic write payload for mode " + mode.String() + "\n")
		rec.reset()
		if err := c.WriteFileAtomic(rel, data, mode); err != nil {
			t.Fatalf("WriteFileAtomic(mode %04o): %v", mode, err)
		}
		requireExactFileMode(t, dest, mode)
		got, err := os.ReadFile(dest)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("content = %q, %v, want %q", got, err, data)
		}
		if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
			t.Fatalf("tmp not empty after WriteFileAtomic: %v", names)
		}
		requireTraceNoHostPaths(t, rec.calls, root)
		for _, tc := range rec.calls {
			if tc.Err != nil {
				if tc.Op == "openat" && errors.Is(tc.Err, syscall.ENOENT) &&
					tc.Dir == "entries/aur-rpc" && strings.HasSuffix(tc.Path, ".json") {
					// Destination leaf inspection of an absent destination.
					continue
				}
				t.Fatalf("successful WriteFileAtomic trace has error call: %+v", tc)
			}
		}
		tempOpenIdx := requireTraceFind(t, rec.calls, "temp openat", func(tc FSCall) bool {
			return tc.Op == "openat" && strings.HasPrefix(tc.Path, tempPrefix)
		})
		tempCall := rec.calls[tempOpenIdx]
		if tempCall.Dir != "tmp" || !isTempName(tempCall.Path) {
			t.Fatalf("temp openat = %+v, want Dir tmp and pscku-tmp-<32hex>", tempCall)
		}
		if tempCall.Mode != 0o600 {
			t.Fatalf("temp open mode = %04o, want 0600", tempCall.Mode)
		}
		requiredFlags := syscall.O_CREAT | syscall.O_EXCL | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
		if tempCall.Flags&requiredFlags != requiredFlags {
			t.Fatalf("temp open flags = %#x, missing required flags %#x", tempCall.Flags, requiredFlags)
		}
		for _, tc := range rec.calls {
			if tc.Op == "openat" && strings.HasPrefix(tc.Path, tempPrefix) && tc.Dir != "tmp" {
				t.Fatalf("temp openat outside tmp: %+v", tc)
			}
		}
		writeIdx := requireTraceFind(t, rec.calls, "temp write", func(tc FSCall) bool {
			return tc.Op == "write" && tc.Dir == "tmp" && tc.Path == tempCall.Path
		})
		totalWritten := int64(0)
		for _, tc := range rec.calls {
			if tc.Op == "write" {
				if tc.Dir != "tmp" || tc.Path != tempCall.Path {
					t.Fatalf("write outside temp file: %+v", tc)
				}
				totalWritten += tc.Size
			}
		}
		if totalWritten != int64(len(data)) {
			t.Fatalf("trace wrote %d bytes, want %d", totalWritten, len(data))
		}
		chmodIdx := requireTraceFind(t, rec.calls, "fchmod temp", func(tc FSCall) bool {
			return tc.Op == "fchmod" && tc.Dir == "tmp" && tc.Path == tempCall.Path && tc.Mode == uint32(mode)
		})
		fsyncIdx := requireTraceFind(t, rec.calls, "fsync temp", func(tc FSCall) bool {
			return tc.Op == "fsync" && tc.Dir == "tmp" && tc.Path == tempCall.Path
		})
		closeIdx := requireTraceFind(t, rec.calls, "close temp", func(tc FSCall) bool {
			return tc.Op == "close" && tc.Dir == "tmp" && tc.Path == tempCall.Path
		})
		renameIdx := requireTraceFind(t, rec.calls, "renameat dest", func(tc FSCall) bool {
			return tc.Op == "renameat" && tc.Dir == "entries/aur-rpc" && tc.Path == rel
		})
		dirSyncIdx := requireTraceFind(t, rec.calls, "fsyncdir dest", func(tc FSCall) bool {
			return tc.Op == "fsyncdir" && tc.Dir == "entries/aur-rpc"
		})
		if !(0 <= tempOpenIdx && tempOpenIdx < writeIdx && writeIdx < chmodIdx && chmodIdx < fsyncIdx &&
			fsyncIdx < closeIdx && closeIdx < renameIdx && renameIdx < dirSyncIdx) {
			t.Fatalf("durability trace order wrong: open=%d write=%d chmod=%d fsync=%d close=%d rename=%d dirsync=%d calls=%+v",
				tempOpenIdx, writeIdx, chmodIdx, fsyncIdx, closeIdx, renameIdx, dirSyncIdx, rec.calls)
		}
		if _, err := os.Lstat(filepath.Join(root, "entries", "aur-rpc", tempCall.Path)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("temp visible under entries: %v", err)
		}
	}

	// Overwrite atomically replaces the destination inode and content.
	oldInfo, _ := os.Lstat(dest)
	newData := []byte("replacement atomic bytes")
	rec.reset()
	if err := c.WriteFileAtomic(rel, newData, 0o600); err != nil {
		t.Fatalf("overwrite WriteFileAtomic: %v", err)
	}
	newInfo, _ := os.Lstat(dest)
	if os.SameFile(oldInfo, newInfo) {
		t.Fatalf("overwrite reused destination inode instead of atomic rename")
	}
	if got, _ := os.ReadFile(dest); !bytes.Equal(got, newData) {
		t.Fatalf("overwritten content = %q", got)
	}
	requireExactFileMode(t, dest, 0o600)

	// Zero-length content is allowed.
	zeroRel := "entries/aur-rpc/zero.json"
	if err := c.WriteFileAtomic(zeroRel, nil, 0o600); err != nil {
		t.Fatalf("WriteFileAtomic empty: %v", err)
	}
	requireExactFileMode(t, filepath.Join(root, zeroRel), 0o600)
	if info, _ := os.Lstat(filepath.Join(root, zeroRel)); info.Size() != 0 {
		t.Fatalf("empty file size = %d", info.Size())
	}

	// Umask cannot widen or narrow the published exact modes.
	oldMask := syscall.Umask(0o777)
	defer syscall.Umask(oldMask)
	for _, mode := range []os.FileMode{0o400, 0o600} {
		umaskRel := "entries/aur-rpc/umask-" + mode.String() + ".json"
		if err := c.WriteFileAtomic(umaskRel, []byte("umask defeated"), mode); err != nil {
			t.Fatalf("WriteFileAtomic under umask %04o: %v", mode, err)
		}
		requireExactFileMode(t, filepath.Join(root, umaskRel), mode)
	}
}

func TestWriteFileAtomicBlobDurableBeforeEntryTrace(t *testing.T) {
	root := testRoot(t)
	rec := &traceRecorder{}
	ops := DefaultFSOps()
	ops.Trace = rec.record
	c, err := Open(root, Config{MaxBlobSize: 1 << 20, FSOps: &ops})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	blobData := []byte("blob-before-entry trace payload")
	digest := digestOf(blobData)
	if err := c.EnsurePrivateDir("blobs/sha256/" + digest[:2]); err != nil {
		t.Fatal(err)
	}
	if err := c.EnsurePrivateDir("entries/aur-rpc"); err != nil {
		t.Fatal(err)
	}
	rec.reset()
	blobRel := "blobs/sha256/" + digest[:2] + "/" + digest[2:]
	entryRel := "entries/aur-rpc/" + strings.Repeat("c", 64) + ".json"
	entryData := []byte(`{"schema":"pscku.cache.entry.v1"}`)
	if err := c.WriteFileAtomic(blobRel, blobData, 0o400); err != nil {
		t.Fatalf("blob WriteFileAtomic: %v", err)
	}
	if err := c.WriteFileAtomic(entryRel, entryData, 0o600); err != nil {
		t.Fatalf("entry WriteFileAtomic: %v", err)
	}
	requireTraceNoHostPaths(t, rec.calls, root)
	blobRename := requireTraceFind(t, rec.calls, "first renameat blob", func(tc FSCall) bool {
		return tc.Op == "renameat" && tc.Dir == "blobs/sha256/"+digest[:2] && tc.Path == blobRel && tc.Err == nil
	})
	blobDirSync := requireTraceFind(t, rec.calls, "blob shard fsyncdir", func(tc FSCall) bool {
		return tc.Op == "fsyncdir" && tc.Dir == "blobs/sha256/"+digest[:2] && tc.Err == nil
	})
	entryRename := requireTraceFind(t, rec.calls, "entry renameat", func(tc FSCall) bool {
		return tc.Op == "renameat" && tc.Dir == "entries/aur-rpc" && tc.Path == entryRel && tc.Err == nil
	})
	entryDirSync := requireTraceFind(t, rec.calls, "entry fsyncdir", func(tc FSCall) bool {
		return tc.Op == "fsyncdir" && tc.Dir == "entries/aur-rpc" && tc.Err == nil
	})
	if !(blobRename < blobDirSync && blobDirSync < entryRename && entryRename < entryDirSync) {
		t.Fatalf("blob durability did not precede entry publish: blobRename=%d blobSync=%d entryRename=%d entrySync=%d",
			blobRename, blobDirSync, entryRename, entryDirSync)
	}
	// Both temp files live directly in tmp/; the entry temp is created only
	// after blob file fsync, rename, and shard directory fsync complete.
	tempOpens := 0
	var entryTempOpen int
	for i, tc := range rec.calls {
		if tc.Op == "openat" && strings.HasPrefix(tc.Path, tempPrefix) {
			tempOpens++
			if tempOpens == 2 {
				entryTempOpen = i
			}
			if tc.Dir != "tmp" || !isTempName(tc.Path) {
				t.Fatalf("temp openat not canonical tmp/pscku-tmp-<32hex>: %+v", tc)
			}
		}
	}
	if tempOpens != 2 {
		t.Fatalf("temp openat count = %d, want 2", tempOpens)
	}
	if entryTempOpen < blobDirSync {
		t.Fatalf("entry temp created before blob durability: entryTempOpen=%d blobSync=%d", entryTempOpen, blobDirSync)
	}
}

func TestWriteFileAtomicRejectsUnsafeDestinations(t *testing.T) {
	t.Run("missing parent", func(t *testing.T) {
		c, root := newOpsTestCache(t, nil)
		if err := c.WriteFileAtomic("missing/sub/file.json", []byte("x"), 0o600); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("err = %v, want os.ErrNotExist", err)
		}
		if _, err := os.Lstat(filepath.Join(root, "missing")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("missing parent created: %v", err)
		}
		if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
			t.Fatalf("tmp not empty: %v", names)
		}
	})
	t.Run("parent symlink", func(t *testing.T) {
		c, root := newOpsTestCache(t, nil)
		outside := testRoot(t)
		if err := os.Symlink(outside, filepath.Join(root, "entries")); err != nil {
			t.Fatal(err)
		}
		if err := c.WriteFileAtomic("entries/file.json", []byte("x"), 0o600); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("err = %v, want ErrUnsafePath", err)
		}
		if _, err := os.Lstat(filepath.Join(outside, "file.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("symlink target modified: %v", err)
		}
	})
	t.Run("parent wrong mode", func(t *testing.T) {
		c, root := newOpsTestCache(t, nil)
		entries := filepath.Join(root, "entries")
		makePrivateDir(t, entries)
		if err := os.Chmod(entries, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := c.WriteFileAtomic("entries/file.json", []byte("x"), 0o600); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("err = %v, want ErrUnsafePath", err)
		}
		if _, err := os.Lstat(filepath.Join(entries, "file.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("file created under unsafe parent: %v", err)
		}
		info, _ := os.Lstat(entries)
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("parent mode changed to %04o", info.Mode().Perm())
		}
	})
	t.Run("destination symlink", func(t *testing.T) {
		c, root := newOpsTestCache(t, nil)
		if err := c.EnsurePrivateDir("entries"); err != nil {
			t.Fatal(err)
		}
		outside := testRoot(t)
		target := filepath.Join(outside, "target")
		if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(root, "entries", "file.json")); err != nil {
			t.Fatal(err)
		}
		if err := c.WriteFileAtomic("entries/file.json", []byte("new"), 0o600); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("err = %v, want ErrUnsafePath", err)
		}
		if got, _ := os.ReadFile(target); string(got) != "keep" {
			t.Fatalf("symlink target modified: %q", got)
		}
		if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
			t.Fatalf("tmp not empty: %v", names)
		}
	})
	t.Run("destination directory", func(t *testing.T) {
		c, root := newOpsTestCache(t, nil)
		if err := c.EnsurePrivateDir("entries/file.json"); err != nil {
			t.Fatal(err)
		}
		if err := c.WriteFileAtomic("entries/file.json", []byte("x"), 0o600); err == nil {
			t.Fatalf("WriteFileAtomic over directory succeeded")
		}
		info, err := os.Lstat(filepath.Join(root, "entries", "file.json"))
		if err != nil || !info.IsDir() {
			t.Fatalf("destination directory damaged: %v, %v", info, err)
		}
		if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
			t.Fatalf("tmp not empty: %v", names)
		}
	})
	t.Run("tmp missing", func(t *testing.T) {
		c, root := newOpsTestCache(t, nil)
		if err := c.EnsurePrivateDir("entries"); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(root, "tmp")); err != nil {
			t.Fatal(err)
		}
		if err := c.WriteFileAtomic("entries/file.json", []byte("x"), 0o600); err == nil {
			t.Fatalf("WriteFileAtomic with missing tmp succeeded")
		}
		if _, err := os.Lstat(filepath.Join(root, "tmp")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("missing tmp was created: %v", err)
		}
	})
	t.Run("tmp symlink", func(t *testing.T) {
		c, root := newOpsTestCache(t, nil)
		if err := c.EnsurePrivateDir("entries"); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(root, "tmp")); err != nil {
			t.Fatal(err)
		}
		outside := testRoot(t)
		if err := os.Symlink(outside, filepath.Join(root, "tmp")); err != nil {
			t.Fatal(err)
		}
		if err := c.WriteFileAtomic("entries/file.json", []byte("x"), 0o600); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("err = %v, want ErrUnsafePath", err)
		}
		if names := dirNames(t, outside); len(names) != 0 {
			t.Fatalf("outside tmp symlink target modified: %v", names)
		}
	})
}

func TestWriteFileAtomicFaultInjection(t *testing.T) {
	type faultCase struct {
		name        string
		apply       func(ops *FSOps, def FSOps, injected error)
		destPresent bool
		expectOp    string
	}
	cases := []faultCase{
		{
			name: "random",
			apply: func(ops *FSOps, def FSOps, injected error) {
				ops.Random = func([]byte) (int, error) { return 0, injected }
			},
			expectOp: "random",
		},
		{
			name: "openat temp",
			apply: func(ops *FSOps, def FSOps, injected error) {
				ops.OpenAt = func(dirfd int, name string, flags int, mode uint32) (int, error) {
					if strings.HasPrefix(name, tempPrefix) && flags&syscall.O_CREAT != 0 {
						return -1, injected
					}
					return def.OpenAt(dirfd, name, flags, mode)
				}
			},
			expectOp: "openat",
		},
		{
			name: "write",
			apply: func(ops *FSOps, def FSOps, injected error) {
				ops.Write = func(int, []byte) (int, error) { return 0, injected }
			},
			expectOp: "write",
		},
		{
			name: "write short nil",
			apply: func(ops *FSOps, def FSOps, injected error) {
				ops.Write = func(int, []byte) (int, error) { return 0, nil }
			},
			expectOp: "write",
		},
		{
			name: "fchmod",
			apply: func(ops *FSOps, def FSOps, injected error) {
				ops.Fchmod = func(int, uint32) error { return injected }
			},
			expectOp: "fchmod",
		},
		{
			name: "fsync",
			apply: func(ops *FSOps, def FSOps, injected error) {
				ops.Fsync = func(int) error { return injected }
			},
			expectOp: "fsync",
		},
		{
			name: "close",
			apply: func(ops *FSOps, def FSOps, injected error) {
				ops.Close = func(fd int) error {
					_ = def.Close(fd)
					return injected
				}
			},
			expectOp: "close",
		},
		{
			name: "renameat",
			apply: func(ops *FSOps, def FSOps, injected error) {
				ops.RenameAt = func(int, string, int, string) error { return injected }
			},
			expectOp: "renameat",
		},
		{
			name: "fsyncdir destination",
			apply: func(ops *FSOps, def FSOps, injected error) {
				ops.FsyncDir = func(int) error { return injected }
			},
			destPresent: true,
			expectOp:    "fsyncdir",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := testRoot(t)
			def := DefaultFSOps()
			ops := DefaultFSOps()
			rec := &traceRecorder{}
			ops.Trace = rec.record
			c, err := Open(root, Config{MaxBlobSize: 1 << 20, FSOps: &ops})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err := c.EnsurePrivateDir("entries/aur-rpc"); err != nil {
				t.Fatal(err)
			}
			rec.reset()
			injected := errors.New("injected " + tc.name + " failure")
			tc.apply(&ops, def, injected)
			rel := "entries/aur-rpc/fault.json"
			dest := filepath.Join(root, rel)
			data := []byte("fault injection payload " + tc.name)
			err = c.WriteFileAtomic(rel, data, 0o600)
			wantErr := error(injected)
			if tc.name == "write short nil" {
				wantErr = io.ErrShortWrite
			}
			if err == nil || !errors.Is(err, wantErr) {
				t.Fatalf("WriteFileAtomic err = %v, want match %v", err, wantErr)
			}
			if tc.destPresent {
				requireExactFileMode(t, dest, 0o600)
				if got, rerr := os.ReadFile(dest); rerr != nil || !bytes.Equal(got, data) {
					t.Fatalf("destination after dir fsync fault = %q, %v; want complete bytes", got, rerr)
				}
			} else {
				if _, serr := os.Lstat(dest); !errors.Is(serr, os.ErrNotExist) {
					t.Fatalf("destination visible after %s fault: %v", tc.name, serr)
				}
			}
			if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
				t.Fatalf("temp left after %s fault: %v", tc.name, names)
			}
			requireTraceNoHostPaths(t, rec.calls, root)
			var faultIdx int
			if tc.name == "write short nil" {
				// The short write itself has nil Err in the trace; cleanup follows.
				faultIdx = requireTraceFind(t, rec.calls, "short write", func(fc FSCall) bool {
					return fc.Op == "write" && fc.Err == nil
				})
			} else {
				faultIdx = requireTraceFind(t, rec.calls, "failing "+tc.expectOp, func(fc FSCall) bool {
					return fc.Op == tc.expectOp && fc.Err != nil
				})
			}
			if tc.name != "fsyncdir destination" {
				// No successful rename is possible on pre-rename faults.
				for i, fc := range rec.calls {
					if fc.Op == "renameat" && fc.Err == nil {
						t.Fatalf("pre-rename fault %s still renamed: trace[%d]=%+v", tc.name, i, fc)
					}
				}
			} else {
				renameIdx := requireTraceFind(t, rec.calls, "successful rename", func(fc FSCall) bool {
					return fc.Op == "renameat" && fc.Err == nil
				})
				if renameIdx >= faultIdx {
					t.Fatalf("fsyncdir fault did not follow rename: rename=%d fault=%d", renameIdx, faultIdx)
				}
			}
			_ = faultIdx
		})
	}

	t.Run("write failure cleanup trace and unlink fault", func(t *testing.T) {
		root := testRoot(t)
		ops := DefaultFSOps()
		rec := &traceRecorder{}
		ops.Trace = rec.record
		c, err := Open(root, Config{MaxBlobSize: 1 << 20, FSOps: &ops})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.EnsurePrivateDir("entries/aur-rpc"); err != nil {
			t.Fatal(err)
		}
		rec.reset()
		writeErr := errors.New("injected write failure")
		unlinkErr := errors.New("injected unlink cleanup failure")
		ops.Write = func(int, []byte) (int, error) { return 0, writeErr }
		ops.UnlinkAt = func(int, string, int) error { return unlinkErr }
		err = c.WriteFileAtomic("entries/aur-rpc/cleanup.json", []byte("payload"), 0o600)
		if !errors.Is(err, writeErr) || !errors.Is(err, unlinkErr) {
			t.Fatalf("err = %v, want joined write+unlink errors", err)
		}
		if _, serr := os.Lstat(filepath.Join(root, "entries/aur-rpc/cleanup.json")); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("destination visible: %v", serr)
		}
		names := dirNames(t, filepath.Join(root, "tmp"))
		if len(names) != 1 || !isTempName(names[0]) {
			t.Fatalf("failed cleanup temp names = %v, want one canonical temp", names)
		}
		writeIdx := requireTraceFind(t, rec.calls, "write failure", func(fc FSCall) bool {
			return fc.Op == "write" && errors.Is(fc.Err, writeErr)
		})
		closeIdx := requireTraceFind(t, rec.calls, "close after write failure", func(fc FSCall) bool {
			return fc.Op == "close" && strings.HasPrefix(fc.Path, tempPrefix)
		})
		unlinkIdx := requireTraceFind(t, rec.calls, "unlink cleanup failure", func(fc FSCall) bool {
			return fc.Op == "unlinkat" && errors.Is(fc.Err, unlinkErr)
		})
		if !(writeIdx < closeIdx && closeIdx < unlinkIdx) {
			t.Fatalf("cleanup order write=%d close=%d unlink=%d", writeIdx, closeIdx, unlinkIdx)
		}
		if names := dirNames(t, filepath.Join(root, "locks")); len(names) != 0 {
			t.Fatalf("unexpected lock files: %v", names)
		}
	})
}

func TestRemoveFile(t *testing.T) {
	t.Run("success no-follow trace", func(t *testing.T) {
		root := testRoot(t)
		rec := &traceRecorder{}
		ops := &FSOps{Trace: rec.record}
		c, err := Open(root, Config{MaxBlobSize: 1 << 20, FSOps: ops})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.EnsurePrivateDir("entries"); err != nil {
			t.Fatal(err)
		}
		rel := "entries/file.json"
		if err := c.WriteFileAtomic(rel, []byte("remove me"), 0o600); err != nil {
			t.Fatal(err)
		}
		rec.reset()
		if err := c.RemoveFile(rel); err != nil {
			t.Fatalf("RemoveFile: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(root, rel)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("file still exists: %v", err)
		}
		requireTraceNoHostPaths(t, rec.calls, root)
		unlinkIdx := requireTraceFind(t, rec.calls, "unlinkat", func(fc FSCall) bool {
			return fc.Op == "unlinkat" && fc.Dir == "entries" && fc.Path == "file.json" && fc.Flags == 0 && fc.Err == nil
		})
		syncIdx := requireTraceFind(t, rec.calls, "fsyncdir entries", func(fc FSCall) bool {
			return fc.Op == "fsyncdir" && fc.Dir == "entries" && fc.Err == nil
		})
		if unlinkIdx >= syncIdx {
			t.Fatalf("unlink did not precede fsyncdir: unlink=%d sync=%d", unlinkIdx, syncIdx)
		}
		for _, fc := range rec.calls {
			if fc.Op == "write" || fc.Op == "renameat" || fc.Op == "fchmod" {
				t.Fatalf("RemoveFile emitted unexpected op: %+v", fc)
			}
		}
		if err := c.RemoveFile(rel); !errors.Is(err, os.ErrNotExist) || !errors.Is(err, ErrNotFound) {
			t.Fatalf("second RemoveFile err = %v, want ErrNotFound/NotExist", err)
		}
		if err := c.RemoveFile("missingdir/file"); !errors.Is(err, os.ErrNotExist) || !errors.Is(err, ErrNotFound) {
			t.Fatalf("missing parent RemoveFile err = %v, want ErrNotFound/NotExist", err)
		}
	})

	t.Run("symlink leaf removes link not target", func(t *testing.T) {
		c, root := newOpsTestCache(t, nil)
		if err := c.EnsurePrivateDir("entries"); err != nil {
			t.Fatal(err)
		}
		outside := testRoot(t)
		target := filepath.Join(outside, "target")
		if err := os.WriteFile(target, []byte("target keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(root, "entries", "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := c.RemoveFile("entries/link"); err != nil {
			t.Fatalf("RemoveFile(symlink): %v", err)
		}
		if _, err := os.Lstat(link); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("symlink still exists: %v", err)
		}
		if data, err := os.ReadFile(target); err != nil || string(data) != "target keep" {
			t.Fatalf("symlink target changed: %q, %v", data, err)
		}
	})

	t.Run("fifo leaf", func(t *testing.T) {
		c, root := newOpsTestCache(t, nil)
		if err := c.EnsurePrivateDir("entries"); err != nil {
			t.Fatal(err)
		}
		fifo := filepath.Join(root, "entries", "fifo")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := c.RemoveFile("entries/fifo"); err != nil {
			t.Fatalf("RemoveFile(fifo): %v", err)
		}
		if _, err := os.Lstat(fifo); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("fifo still exists: %v", err)
		}
	})

	t.Run("directory rejected", func(t *testing.T) {
		c, root := newOpsTestCache(t, nil)
		if err := c.EnsurePrivateDir("entries/sub"); err != nil {
			t.Fatal(err)
		}
		if err := c.RemoveFile("entries/sub"); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("RemoveFile(dir) err = %v, want ErrUnsafePath", err)
		}
		if info, err := os.Lstat(filepath.Join(root, "entries", "sub")); err != nil || !info.IsDir() {
			t.Fatalf("directory removed or damaged: %v, %v", info, err)
		}
	})

	t.Run("parent symlink rejected", func(t *testing.T) {
		c, root := newOpsTestCache(t, nil)
		outside := testRoot(t)
		victim := filepath.Join(outside, "victim")
		if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(root, "entries")); err != nil {
			t.Fatal(err)
		}
		if err := c.RemoveFile("entries/victim"); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("RemoveFile via symlink err = %v, want ErrUnsafePath", err)
		}
		if data, err := os.ReadFile(victim); err != nil || string(data) != "keep" {
			t.Fatalf("symlink target removed: %q, %v", data, err)
		}
	})

	t.Run("parent wrong mode rejected", func(t *testing.T) {
		c, root := newOpsTestCache(t, nil)
		entries := filepath.Join(root, "entries")
		makePrivateDir(t, entries)
		if err := os.WriteFile(filepath.Join(entries, "file"), []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(entries, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := c.RemoveFile("entries/file"); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("RemoveFile via unsafe parent err = %v, want ErrUnsafePath", err)
		}
		if _, err := os.Lstat(filepath.Join(entries, "file")); err != nil {
			t.Fatalf("file removed through unsafe parent: %v", err)
		}
	})

	t.Run("unlink fault", func(t *testing.T) {
		root := testRoot(t)
		ops := DefaultFSOps()
		rec := &traceRecorder{}
		ops.Trace = rec.record
		c, err := Open(root, Config{MaxBlobSize: 1 << 20, FSOps: &ops})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.EnsurePrivateDir("entries"); err != nil {
			t.Fatal(err)
		}
		if err := c.WriteFileAtomic("entries/file", []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		rec.reset()
		injected := errors.New("injected unlink failure")
		ops.UnlinkAt = func(int, string, int) error { return injected }
		if err := c.RemoveFile("entries/file"); !errors.Is(err, injected) {
			t.Fatalf("RemoveFile err = %v, want injected", err)
		}
		if _, err := os.Lstat(filepath.Join(root, "entries", "file")); err != nil {
			t.Fatalf("file removed despite unlink fault: %v", err)
		}
		requireTraceFind(t, rec.calls, "failing unlinkat", func(fc FSCall) bool {
			return fc.Op == "unlinkat" && errors.Is(fc.Err, injected)
		})
		for _, fc := range rec.calls {
			if fc.Op == "fsyncdir" {
				t.Fatalf("fsyncdir called after failed unlink: %+v", fc)
			}
		}
	})

	t.Run("fsyncdir fault", func(t *testing.T) {
		root := testRoot(t)
		ops := DefaultFSOps()
		rec := &traceRecorder{}
		ops.Trace = rec.record
		c, err := Open(root, Config{MaxBlobSize: 1 << 20, FSOps: &ops})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.EnsurePrivateDir("entries"); err != nil {
			t.Fatal(err)
		}
		if err := c.WriteFileAtomic("entries/file", []byte("remove"), 0o600); err != nil {
			t.Fatal(err)
		}
		rec.reset()
		injected := errors.New("injected fsyncdir failure")
		ops.FsyncDir = func(int) error { return injected }
		if err := c.RemoveFile("entries/file"); !errors.Is(err, injected) {
			t.Fatalf("RemoveFile err = %v, want injected", err)
		}
		if _, err := os.Lstat(filepath.Join(root, "entries", "file")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("file not unlinked before fsyncdir failure: %v", err)
		}
		requireTraceFind(t, rec.calls, "failing fsyncdir", func(fc FSCall) bool {
			return fc.Op == "fsyncdir" && errors.Is(fc.Err, injected)
		})
	})
}

func TestMutationHelpersClosedAndUnsafeRoot(t *testing.T) {
	t.Run("closed cache", func(t *testing.T) {
		c, _ := newOpsTestCache(t, nil)
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if err := c.EnsurePrivateDir("entries"); !errors.Is(err, ErrClosed) {
			t.Fatalf("EnsurePrivateDir closed err = %v, want ErrClosed", err)
		}
		if err := c.WriteFileAtomic("entries/x", []byte("x"), 0o600); !errors.Is(err, ErrClosed) {
			t.Fatalf("WriteFileAtomic closed err = %v, want ErrClosed", err)
		}
		if err := c.RemoveFile("entries/x"); !errors.Is(err, ErrClosed) {
			t.Fatalf("RemoveFile closed err = %v, want ErrClosed", err)
		}
	})

	t.Run("root mode changed after open", func(t *testing.T) {
		c, root := newOpsTestCache(t, nil)
		if err := os.Chmod(root, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(root, 0o700) })
		before := snapshotTree(t, root)
		if err := c.EnsurePrivateDir("entries"); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("EnsurePrivateDir err = %v, want ErrUnsafePath", err)
		}
		if err := c.WriteFileAtomic("entries/x", []byte("x"), 0o600); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("WriteFileAtomic err = %v, want ErrUnsafePath", err)
		}
		if err := c.RemoveFile("entries/x"); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("RemoveFile err = %v, want ErrUnsafePath", err)
		}
		if after := snapshotTree(t, root); after != before {
			t.Fatalf("unsafe root helpers modified tree:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})

	t.Run("root special bit changed after open", func(t *testing.T) {
		c, root := newOpsTestCache(t, nil)
		if err := syscall.Chmod(root, 0o2700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = syscall.Chmod(root, 0o700) })
		if err := c.EnsurePrivateDir("entries"); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("EnsurePrivateDir err = %v, want ErrUnsafePath", err)
		}
		if err := c.WriteFileAtomic("entries/x", []byte("x"), 0o600); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("WriteFileAtomic err = %v, want ErrUnsafePath", err)
		}
		if err := c.RemoveFile("entries/x"); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("RemoveFile err = %v, want ErrUnsafePath", err)
		}
	})
}

func TestLeafInspectionRoutedThroughFSOps(t *testing.T) {
	prepare := func(t *testing.T, ops *FSOps) (*Cache, string) {
		t.Helper()
		root := testRoot(t)
		c, err := Open(root, Config{MaxBlobSize: 1 << 20, FSOps: ops})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
		if err := c.EnsurePrivateDir("entries/aur-rpc"); err != nil {
			t.Fatalf("EnsurePrivateDir: %v", err)
		}
		return c, root
	}

	t.Run("trace records successful leaf inspection", func(t *testing.T) {
		rec := &traceRecorder{}
		c, root := prepare(t, &FSOps{Trace: rec.record})
		rel := "entries/aur-rpc/leaf.json"
		if err := c.WriteFileAtomic(rel, []byte("first"), 0o600); err != nil {
			t.Fatalf("first WriteFileAtomic: %v", err)
		}
		rec.reset()
		if err := c.WriteFileAtomic(rel, []byte("second"), 0o600); err != nil {
			t.Fatalf("overwrite WriteFileAtomic: %v", err)
		}
		requireTraceNoHostPaths(t, rec.calls, root)
		openIdx := requireTraceFind(t, rec.calls, "leaf openat O_PATH", func(fc FSCall) bool {
			return fc.Op == "openat" && fc.Dir == "entries/aur-rpc" && fc.Path == "leaf.json" &&
				fc.Flags&oPathFlag != 0 && fc.Err == nil
		})
		fstatIdx := requireTraceFind(t, rec.calls, "leaf fstat", func(fc FSCall) bool {
			return fc.Op == "fstat" && fc.Dir == "entries/aur-rpc" && fc.Path == "leaf.json" && fc.Err == nil
		})
		closeIdx := requireTraceFind(t, rec.calls, "leaf close", func(fc FSCall) bool {
			return fc.Op == "close" && fc.Dir == "entries/aur-rpc" && fc.Path == "leaf.json" && fc.Err == nil
		})
		if !(openIdx < fstatIdx && fstatIdx < closeIdx) {
			t.Fatalf("leaf inspection order open=%d fstat=%d close=%d", openIdx, fstatIdx, closeIdx)
		}
	})

	t.Run("WriteFileAtomic leaf OpenAt fault", func(t *testing.T) {
		root := testRoot(t)
		rec := &traceRecorder{}
		def := DefaultFSOps()
		injected := errors.New("injected leaf openat failure")
		ops := def
		ops.Trace = rec.record
		ops.OpenAt = func(dirfd int, name string, flags int, mode uint32) (int, error) {
			if flags&oPathFlag != 0 {
				return -1, injected
			}
			return def.OpenAt(dirfd, name, flags, mode)
		}
		c, err := Open(root, Config{MaxBlobSize: 1 << 20, FSOps: &ops})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.EnsurePrivateDir("entries/aur-rpc"); err != nil {
			t.Fatal(err)
		}
		rec.reset()
		err = c.WriteFileAtomic("entries/aur-rpc/leaf.json", []byte("payload"), 0o600)
		if !errors.Is(err, injected) {
			t.Fatalf("err = %v, want injected", err)
		}
		requireTraceFind(t, rec.calls, "failing leaf openat", func(fc FSCall) bool {
			return fc.Op == "openat" && fc.Dir == "entries/aur-rpc" && fc.Path == "leaf.json" &&
				fc.Flags&oPathFlag != 0 && errors.Is(fc.Err, injected)
		})
		if _, serr := os.Lstat(filepath.Join(root, "entries/aur-rpc/leaf.json")); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("destination created despite leaf open fault: %v", serr)
		}
		if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
			t.Fatalf("temp left after leaf open fault: %v", names)
		}
	})

	t.Run("WriteFileAtomic leaf Fstat fault", func(t *testing.T) {
		root := testRoot(t)
		rec := &traceRecorder{}
		def := DefaultFSOps()
		injected := errors.New("injected leaf fstat failure")
		ops := def
		ops.Trace = rec.record
		ops.Fstat = func(fd int, st *syscall.Stat_t) error { return injected }
		c, err := Open(root, Config{MaxBlobSize: 1 << 20, FSOps: &ops})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.EnsurePrivateDir("entries/aur-rpc"); err != nil {
			t.Fatal(err)
		}
		// Make the destination exist so leaf open succeeds before fstat.
		if err := os.WriteFile(filepath.Join(root, "entries/aur-rpc/leaf.json"), []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		rec.reset()
		err = c.WriteFileAtomic("entries/aur-rpc/leaf.json", []byte("payload"), 0o600)
		if !errors.Is(err, injected) {
			t.Fatalf("err = %v, want injected", err)
		}
		requireTraceFind(t, rec.calls, "failing leaf fstat", func(fc FSCall) bool {
			return fc.Op == "fstat" && fc.Dir == "entries/aur-rpc" && fc.Path == "leaf.json" &&
				errors.Is(fc.Err, injected)
		})
		if got, rerr := os.ReadFile(filepath.Join(root, "entries/aur-rpc/leaf.json")); rerr != nil || string(got) != "keep" {
			t.Fatalf("destination changed after leaf fstat fault: %q / %v", got, rerr)
		}
		if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
			t.Fatalf("temp left after leaf fstat fault: %v", names)
		}
	})

	t.Run("WriteFileAtomic leaf Close fault", func(t *testing.T) {
		root := testRoot(t)
		rec := &traceRecorder{}
		def := DefaultFSOps()
		injected := errors.New("injected leaf close failure")
		ops := def
		ops.Trace = rec.record
		c, err := Open(root, Config{MaxBlobSize: 1 << 20, FSOps: &ops})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.EnsurePrivateDir("entries/aur-rpc"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "entries/aur-rpc/leaf.json"), []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		ops.Close = func(fd int) error {
			_ = def.Close(fd)
			return injected
		}
		rec.reset()
		err = c.WriteFileAtomic("entries/aur-rpc/leaf.json", []byte("payload"), 0o600)
		if !errors.Is(err, injected) {
			t.Fatalf("err = %v, want injected", err)
		}
		requireTraceFind(t, rec.calls, "failing leaf close", func(fc FSCall) bool {
			return fc.Op == "close" && fc.Dir == "entries/aur-rpc" && fc.Path == "leaf.json" &&
				errors.Is(fc.Err, injected)
		})
		if got, rerr := os.ReadFile(filepath.Join(root, "entries/aur-rpc/leaf.json")); rerr != nil || string(got) != "keep" {
			t.Fatalf("destination changed after leaf close fault: %q / %v", got, rerr)
		}
	})

	t.Run("RemoveFile leaf faults", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			op    string
			apply func(ops *FSOps, def FSOps, injected error)
		}{
			{
				name: "OpenAt",
				op:   "openat",
				apply: func(ops *FSOps, def FSOps, injected error) {
					ops.OpenAt = func(dirfd int, name string, flags int, mode uint32) (int, error) {
						if flags&oPathFlag != 0 {
							return -1, injected
						}
						return def.OpenAt(dirfd, name, flags, mode)
					}
				},
			},
			{
				name: "Fstat",
				op:   "fstat",
				apply: func(ops *FSOps, def FSOps, injected error) {
					ops.Fstat = func(fd int, st *syscall.Stat_t) error { return injected }
				},
			},
			{
				name: "Close",
				op:   "close",
				apply: func(ops *FSOps, def FSOps, injected error) {
					ops.Close = func(fd int) error {
						_ = def.Close(fd)
						return injected
					}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := testRoot(t)
				rec := &traceRecorder{}
				def := DefaultFSOps()
				ops := def
				ops.Trace = rec.record
				c, err := Open(root, Config{MaxBlobSize: 1 << 20, FSOps: &ops})
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if err := c.EnsurePrivateDir("entries"); err != nil {
					t.Fatal(err)
				}
				rel := "entries/victim.json"
				if err := os.WriteFile(filepath.Join(root, rel), []byte("keep"), 0o600); err != nil {
					t.Fatal(err)
				}
				injected := errors.New("injected remove " + tc.op)
				ops.Trace = rec.record
				tc.apply(&ops, def, injected)
				rec.reset()
				err = c.RemoveFile(rel)
				if !errors.Is(err, injected) {
					t.Fatalf("RemoveFile err = %v, want injected", err)
				}
				requireTraceFind(t, rec.calls, "failing remove leaf "+tc.op, func(fc FSCall) bool {
					return fc.Op == tc.op && fc.Dir == "entries" && fc.Path == "victim.json" &&
						errors.Is(fc.Err, injected)
				})
				if got, rerr := os.ReadFile(filepath.Join(root, rel)); rerr != nil || string(got) != "keep" {
					t.Fatalf("file changed/removed after leaf %s fault: %q / %v", tc.op, got, rerr)
				}
				for _, fc := range rec.calls {
					if fc.Op == "unlinkat" {
						t.Fatalf("unlinkat called after leaf %s fault: %+v", tc.op, fc)
					}
				}
			})
		}
	})
}
