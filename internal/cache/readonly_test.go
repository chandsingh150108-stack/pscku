package cache

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func snapshotTree(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	rootInfo, err := os.Lstat(root)
	if err != nil {
		t.Fatalf("Lstat(%q): %v", root, err)
	}
	fmt.Fprintf(&b, ". mode=%v size=%d mtime=%d\n", rootInfo.Mode(), rootInfo.Size(), rootInfo.ModTime().UnixNano())
	var walk func(dir, rel string)
	walk = func(dir, rel string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir(%q): %v", dir, err)
		}
		for _, entry := range entries {
			name := entry.Name()
			childRel := name
			if rel != "" {
				childRel = rel + "/" + name
			}
			full := filepath.Join(dir, name)
			info, err := os.Lstat(full)
			if err != nil {
				t.Fatalf("Lstat(%q): %v", full, err)
			}
			fmt.Fprintf(&b, "%s mode=%v size=%d mtime=%d", childRel, info.Mode(), info.Size(), info.ModTime().UnixNano())
			if info.Mode()&os.ModeSymlink != 0 {
				link, err := os.Readlink(full)
				if err != nil {
					t.Fatalf("Readlink(%q): %v", full, err)
				}
				fmt.Fprintf(&b, " link=%s", link)
			} else if info.Mode().IsRegular() {
				data, err := os.ReadFile(full)
				if err != nil {
					t.Fatalf("ReadFile(%q): %v", full, err)
				}
				fmt.Fprintf(&b, " content=%x", data)
			}
			b.WriteByte('\n')
			if info.IsDir() {
				walk(full, childRel)
			}
		}
	}
	walk(root, "")
	return b.String()
}

func makePrivateDir(t *testing.T, path string) {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("Mkdir(%q): %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("Chmod(%q): %v", path, err)
	}
}

func setupCacheWithBlob(t *testing.T, data []byte) (root, digest, path string) {
	t.Helper()
	c, root := newTestCache(t, Config{MaxBlobSize: 1 << 20})
	info, err := c.Put(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Cache.Close: %v", err)
	}
	return root, info.Digest, blobPath(root, info.Digest)
}

func TestOpenReadOnlyAbsentAndInvalidRoot(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "missing", "v1")
	v, exists, err := OpenReadOnly(root)
	if err != nil || exists || v != nil {
		t.Fatalf("OpenReadOnly(absent) = (%v, %v, %v), want (nil, false, nil)", v, exists, err)
	}
	if _, err := os.Lstat(filepath.Join(parent, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent path was created: %v", err)
	}
	if _, _, err := OpenReadOnly(""); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("OpenReadOnly(empty) err = %v, want ErrInvalidOption", err)
	}
	if _, _, err := OpenReadOnly("relative/root"); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("OpenReadOnly(relative) err = %v, want ErrInvalidOption", err)
	}
	if _, _, err := OpenReadOnly("/"); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("OpenReadOnly(/) err = %v, want ErrInvalidOption", err)
	}
}

func TestOpenReadOnlyUnsafeRootAndClose(t *testing.T) {
	t.Run("symlink root", func(t *testing.T) {
		base := testRoot(t)
		realRoot := filepath.Join(base, "real")
		makePrivateDir(t, realRoot)
		link := filepath.Join(base, "link")
		if err := os.Symlink(realRoot, link); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		v, exists, err := OpenReadOnly(link)
		if !errors.Is(err, ErrUnsafePath) || exists || v != nil {
			t.Fatalf("OpenReadOnly(symlink) = (%v, %v, %v), want ErrUnsafePath", v, exists, err)
		}
	})
	t.Run("regular file root", func(t *testing.T) {
		base := testRoot(t)
		file := filepath.Join(base, "file")
		if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if _, exists, err := OpenReadOnly(file); !errors.Is(err, ErrUnsafePath) || exists {
			t.Fatalf("OpenReadOnly(file) exists=%v err=%v, want ErrUnsafePath", exists, err)
		}
	})
	for _, mode := range []uint32{0o755, 0o750, 0o2700, 0o1700} {
		t.Run(fmt.Sprintf("mode-%04o", mode), func(t *testing.T) {
			base := testRoot(t)
			root := filepath.Join(base, "root")
			makePrivateDir(t, root)
			if err := syscall.Chmod(root, mode); err != nil {
				t.Fatalf("chmod %04o: %v", mode, err)
			}
			t.Cleanup(func() { _ = syscall.Chmod(root, 0o700) })
			if _, exists, err := OpenReadOnly(root); !errors.Is(err, ErrUnsafePath) || exists {
				t.Fatalf("OpenReadOnly(mode %04o) exists=%v err=%v, want ErrUnsafePath", mode, exists, err)
			}
		})
	}
	t.Run("existing cache and close idempotence", func(t *testing.T) {
		root := testRoot(t)
		c := openTestCache(t, root, Config{MaxBlobSize: 1 << 20})
		if _, err := c.Put(bytes.NewReader([]byte("blob"))); err != nil {
			t.Fatalf("Put: %v", err)
		}
		if err := c.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		v, exists, err := OpenReadOnly(root)
		if err != nil || !exists || v == nil {
			t.Fatalf("OpenReadOnly = (%v, %v, %v), want exists", v, exists, err)
		}
		if err := v.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := v.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
		if _, err := v.BlobStat(digestOf([]byte("blob"))); !errors.Is(err, ErrClosed) {
			t.Fatalf("BlobStat after Close err = %v, want ErrClosed", err)
		}
		if err := (*ReadOnlyView)(nil).Close(); err != nil {
			t.Fatalf("nil Close err = %v", err)
		}
	})
	t.Run("bare private root without layout dirs", func(t *testing.T) {
		root := testRoot(t)
		v, exists, err := OpenReadOnly(root)
		if err != nil || !exists || v == nil {
			t.Fatalf("OpenReadOnly(bare) = (%v, %v, %v)", v, exists, err)
		}
		defer v.Close()
		digest := digestOf([]byte("absent"))
		st, err := v.BlobStat(digest)
		if err != nil || st != (BlobStat{}) {
			t.Fatalf("BlobStat(absent) = (%+v, %v), want zero, nil", st, err)
		}
		if _, err := v.OpenBlobReadOnly(digest, 1024); !errors.Is(err, ErrNotFound) || !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("OpenBlobReadOnly(absent) err = %v, want ErrNotFound/NotExist", err)
		}
		if _, err := v.VerifyBlobReadOnly(digest, 1024); !errors.Is(err, ErrNotFound) || !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("VerifyBlobReadOnly(absent) err = %v, want ErrNotFound/NotExist", err)
		}
	})
}

func TestOpenReadOnlyUnsafeExistingLayout(t *testing.T) {
	build := func(t *testing.T) string {
		root := testRoot(t)
		makePrivateDir(t, filepath.Join(root, "blobs"))
		makePrivateDir(t, filepath.Join(root, "blobs", "sha256"))
		makePrivateDir(t, filepath.Join(root, "entries"))
		makePrivateDir(t, filepath.Join(root, "entries", "aur-rpc"))
		makePrivateDir(t, filepath.Join(root, "tmp"))
		makePrivateDir(t, filepath.Join(root, "quarantine"))
		makePrivateDir(t, filepath.Join(root, "locks"))
		return root
	}
	t.Run("blobs symlink", func(t *testing.T) {
		root := build(t)
		if err := os.RemoveAll(filepath.Join(root, "blobs")); err != nil {
			t.Fatal(err)
		}
		outside := testRoot(t)
		if err := os.Symlink(outside, filepath.Join(root, "blobs")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := OpenReadOnly(root); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("OpenReadOnly err = %v, want ErrUnsafePath", err)
		}
	})
	t.Run("blobs sha256 wrong mode", func(t *testing.T) {
		root := build(t)
		if err := os.Chmod(filepath.Join(root, "blobs", "sha256"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, _, err := OpenReadOnly(root); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("OpenReadOnly err = %v, want ErrUnsafePath", err)
		}
	})
	t.Run("entries aur-rpc symlink", func(t *testing.T) {
		root := build(t)
		if err := os.RemoveAll(filepath.Join(root, "entries", "aur-rpc")); err != nil {
			t.Fatal(err)
		}
		outside := testRoot(t)
		if err := os.Symlink(outside, filepath.Join(root, "entries", "aur-rpc")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := OpenReadOnly(root); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("OpenReadOnly err = %v, want ErrUnsafePath", err)
		}
	})
	t.Run("tmp regular file", func(t *testing.T) {
		root := build(t)
		if err := os.Remove(filepath.Join(root, "tmp")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "tmp"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := OpenReadOnly(root); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("OpenReadOnly err = %v, want ErrUnsafePath", err)
		}
	})
}

func TestReadOnlyBlobStatAndReading(t *testing.T) {
	data := []byte("pscku v0.3 read-only blob content\n")
	root, digest, path := setupCacheWithBlob(t, data)
	locksBefore := dirNames(t, filepath.Join(root, "locks"))
	v, exists, err := OpenReadOnly(root)
	if err != nil || !exists {
		t.Fatalf("OpenReadOnly exists=%v err=%v", exists, err)
	}
	defer v.Close()

	st, err := v.BlobStat(digest)
	if err != nil || st != (BlobStat{Exists: true, Valid: true, Size: int64(len(data))}) {
		t.Fatalf("BlobStat = (%+v, %v), want valid %d bytes", st, err, len(data))
	}
	absent := digestOf([]byte("definitely not cached"))
	st, err = v.BlobStat(absent)
	if err != nil || st != (BlobStat{}) {
		t.Fatalf("BlobStat(absent) = (%+v, %v), want zero", st, err)
	}
	for _, bad := range []string{"", "abc", strings.ToUpper(digest), digest[:63] + "g", "../" + digest, digest[:63] + "/"} {
		if _, err := v.BlobStat(bad); !errors.Is(err, ErrInvalidDigest) {
			t.Fatalf("BlobStat(%q) err = %v, want ErrInvalidDigest", bad, err)
		}
		if _, err := v.OpenBlobReadOnly(bad, 1024); !errors.Is(err, ErrInvalidDigest) {
			t.Fatalf("OpenBlobReadOnly(%q) err = %v, want ErrInvalidDigest", bad, err)
		}
		if _, err := v.VerifyBlobReadOnly(bad, 1024); !errors.Is(err, ErrInvalidDigest) {
			t.Fatalf("VerifyBlobReadOnly(%q) err = %v, want ErrInvalidDigest", bad, err)
		}
	}

	blob, err := v.OpenBlobReadOnly(digest, int64(len(data)))
	if err != nil {
		t.Fatalf("OpenBlobReadOnly: %v", err)
	}
	info := blob.Info()
	if info != (BlobInfo{Digest: digest, Size: int64(len(data))}) {
		t.Fatalf("Info = %+v", info)
	}
	got := blob.Bytes()
	if !bytes.Equal(got, data) {
		t.Fatalf("Bytes = %q, want %q", got, data)
	}
	got[0] ^= 0xff
	if again := blob.Bytes(); !bytes.Equal(again, data) {
		t.Fatalf("Bytes did not return a private copy: %q", again)
	}
	if err := blob.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := blob.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if again := blob.Bytes(); !bytes.Equal(again, data) {
		t.Fatalf("Bytes after Close = %q", again)
	}

	vinfo, err := v.VerifyBlobReadOnly(digest, int64(len(data)))
	if err != nil || vinfo != info {
		t.Fatalf("VerifyBlobReadOnly = (%+v, %v), want %+v", vinfo, err, info)
	}
	if _, err := v.OpenBlobReadOnly(digest, int64(len(data)-1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("OpenBlobReadOnly too small max err = %v, want ErrTooLarge", err)
	}
	if _, err := v.VerifyBlobReadOnly(digest, int64(len(data)-1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("VerifyBlobReadOnly too small max err = %v, want ErrTooLarge", err)
	}
	if _, err := v.OpenBlobReadOnly(digest, -1); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("OpenBlobReadOnly negative max err = %v, want ErrInvalidOption", err)
	}
	if _, err := v.VerifyBlobReadOnly(digest, -1); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("VerifyBlobReadOnly negative max err = %v, want ErrInvalidOption", err)
	}

	// BlobStat is metadata-only: content corruption with valid 0400 layout
	// still reports Valid=true, while fd-bound open/verify report ErrCorrupt.
	corrupt := bytes.Repeat([]byte("Z"), len(data))
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	st, err = v.BlobStat(digest)
	if err != nil || !st.Exists || !st.Valid || st.Size != int64(len(corrupt)) {
		t.Fatalf("BlobStat(corrupt bytes) = (%+v, %v), want metadata-valid", st, err)
	}
	if _, err := v.OpenBlobReadOnly(digest, 1<<20); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("OpenBlobReadOnly(corrupt) err = %v, want ErrCorrupt", err)
	}
	if _, err := v.VerifyBlobReadOnly(digest, 1<<20); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("VerifyBlobReadOnly(corrupt) err = %v, want ErrCorrupt", err)
	}
	// Truncation/content length change is Content corruption too.
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := v.OpenBlobReadOnly(digest, 1<<20); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("OpenBlobReadOnly(truncated) err = %v, want ErrCorrupt", err)
	}

	// The tampering above happened after the snapshot; restore the original
	// bytes and verify that read-only operations themselves change nothing.
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	// Reset mtime is not needed: snapshotTree includes mtime; take a fresh
	// snapshot and ensure subsequent operations leave it byte-identical.
	afterRestore := snapshotTree(t, root)
	v2, exists, err := OpenReadOnly(root)
	if err != nil || !exists {
		t.Fatalf("OpenReadOnly2 exists=%v err=%v", exists, err)
	}
	if _, err := v2.OpenBlobReadOnly(digest, 1<<20); err != nil {
		t.Fatalf("OpenBlobReadOnly2: %v", err)
	}
	if _, err := v2.VerifyBlobReadOnly(digest, 1<<20); err != nil {
		t.Fatalf("VerifyBlobReadOnly2: %v", err)
	}
	if _, err := v2.BlobStat(digest); err != nil {
		t.Fatalf("BlobStat2: %v", err)
	}
	_ = v2.Close()
	if now := snapshotTree(t, root); now != afterRestore {
		t.Fatalf("read-only operations modified cache tree:\nbefore:\n%s\nafter:\n%s", afterRestore, now)
	}
	if names := dirNames(t, filepath.Join(root, "tmp")); len(names) != 0 {
		t.Fatalf("tmp has files after read-only ops: %v", names)
	}
	if names := dirNames(t, filepath.Join(root, "quarantine")); len(names) != 0 {
		t.Fatalf("quarantine has entries after corrupt reads: %v", names)
	}
	if names := dirNames(t, filepath.Join(root, "locks")); strings.Join(names, ",") != strings.Join(locksBefore, ",") {
		t.Fatalf("locks changed by read-only ops: got %v want %v", names, locksBefore)
	}
	if _, err := os.Lstat(filepath.Join(root, ".lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(".lock created by read-only ops: %v", err)
	}
}

func TestReadOnlyUnsafeLeavesAndLayout(t *testing.T) {
	data := []byte("unsafe layout fixture blob")

	t.Run("leaf symlink", func(t *testing.T) {
		root, digest, path := setupCacheWithBlob(t, data)
		outside := testRoot(t)
		target := filepath.Join(outside, "target")
		if err := os.WriteFile(target, data, 0o400); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(target, 0o400); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		v, exists, err := OpenReadOnly(root)
		if err != nil || !exists {
			t.Fatalf("OpenReadOnly: exists=%v err=%v", exists, err)
		}
		defer v.Close()
		st, err := v.BlobStat(digest)
		if err != nil || !st.Exists || st.Valid {
			t.Fatalf("BlobStat(symlink) = (%+v, %v), want exists invalid", st, err)
		}
		if _, err := v.OpenBlobReadOnly(digest, 1024); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("OpenBlobReadOnly(symlink) err = %v, want ErrUnsafePath", err)
		}
		if _, err := v.VerifyBlobReadOnly(digest, 1024); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("VerifyBlobReadOnly(symlink) err = %v, want ErrUnsafePath", err)
		}
		if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("symlink target modified: %q, %v", got, err)
		}
	})

	t.Run("leaf hardlink", func(t *testing.T) {
		root, digest, path := setupCacheWithBlob(t, data)
		outside := testRoot(t)
		linkTarget := filepath.Join(outside, "hardlink-peer")
		if err := os.WriteFile(linkTarget, data, 0o400); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(linkTarget, 0o400); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(linkTarget, path); err != nil {
			t.Fatal(err)
		}
		v, _, err := OpenReadOnly(root)
		if err != nil {
			t.Fatal(err)
		}
		defer v.Close()
		st, err := v.BlobStat(digest)
		if err != nil || !st.Exists || st.Valid {
			t.Fatalf("BlobStat(hardlink) = (%+v, %v), want exists invalid", st, err)
		}
		if _, err := v.OpenBlobReadOnly(digest, 1024); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("OpenBlobReadOnly(hardlink) err = %v, want ErrUnsafePath", err)
		}
		if _, err := v.VerifyBlobReadOnly(digest, 1024); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("VerifyBlobReadOnly(hardlink) err = %v, want ErrUnsafePath", err)
		}
	})

	for _, tc := range []struct {
		name string
		mode uint32
	}{
		{"mode-0600", 0o600},
		{"mode-0644", 0o644},
		{"special-setgid", 0o2400},
		{"special-sticky", 0o1400},
	} {
		t.Run("leaf-"+tc.name, func(t *testing.T) {
			root, digest, path := setupCacheWithBlob(t, data)
			if err := syscall.Chmod(path, tc.mode); err != nil {
				t.Fatalf("chmod %04o: %v", tc.mode, err)
			}
			t.Cleanup(func() { _ = syscall.Chmod(path, 0o400) })
			v, _, err := OpenReadOnly(root)
			if err != nil {
				t.Fatal(err)
			}
			defer v.Close()
			st, err := v.BlobStat(digest)
			if err != nil || !st.Exists || st.Valid {
				t.Fatalf("BlobStat(%s) = (%+v, %v), want exists invalid", tc.name, st, err)
			}
			if _, err := v.OpenBlobReadOnly(digest, 1024); !errors.Is(err, ErrUnsafePath) {
				t.Fatalf("OpenBlobReadOnly(%s) err = %v, want ErrUnsafePath", tc.name, err)
			}
			if _, err := v.VerifyBlobReadOnly(digest, 1024); !errors.Is(err, ErrUnsafePath) {
				t.Fatalf("VerifyBlobReadOnly(%s) err = %v, want ErrUnsafePath", tc.name, err)
			}
		})
	}

	t.Run("leaf-directory", func(t *testing.T) {
		root, digest, path := setupCacheWithBlob(t, data)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		makePrivateDir(t, path)
		v, _, err := OpenReadOnly(root)
		if err != nil {
			t.Fatal(err)
		}
		defer v.Close()
		st, err := v.BlobStat(digest)
		if err != nil || !st.Exists || st.Valid {
			t.Fatalf("BlobStat(dir) = (%+v, %v), want exists invalid", st, err)
		}
		if _, err := v.OpenBlobReadOnly(digest, 1024); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("OpenBlobReadOnly(dir) err = %v, want ErrUnsafePath", err)
		}
		if _, err := v.VerifyBlobReadOnly(digest, 1024); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("VerifyBlobReadOnly(dir) err = %v, want ErrUnsafePath", err)
		}
	})

	t.Run("leaf-fifo", func(t *testing.T) {
		root, digest, path := setupCacheWithBlob(t, data)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(path, 0o400); err != nil {
			t.Fatalf("Mkfifo: %v", err)
		}
		if err := syscall.Chmod(path, 0o400); err != nil {
			t.Fatal(err)
		}
		v, _, err := OpenReadOnly(root)
		if err != nil {
			t.Fatal(err)
		}
		defer v.Close()
		st, err := v.BlobStat(digest)
		if err != nil || !st.Exists || st.Valid {
			t.Fatalf("BlobStat(fifo) = (%+v, %v), want exists invalid", st, err)
		}
		if _, err := v.OpenBlobReadOnly(digest, 1024); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("OpenBlobReadOnly(fifo) err = %v, want ErrUnsafePath", err)
		}
		if _, err := v.VerifyBlobReadOnly(digest, 1024); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("VerifyBlobReadOnly(fifo) err = %v, want ErrUnsafePath", err)
		}
	})

	t.Run("shard-symlink", func(t *testing.T) {
		root, digest, _ := setupCacheWithBlob(t, data)
		v, _, err := OpenReadOnly(root)
		if err != nil {
			t.Fatal(err)
		}
		defer v.Close()
		shard := filepath.Join(root, "blobs", "sha256", digest[:2])
		realShard := filepath.Join(root, "blobs", "sha256", "real-"+digest[:2])
		if err := os.Rename(shard, realShard); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realShard, shard); err != nil {
			t.Fatal(err)
		}
		if _, err := v.BlobStat(digest); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("BlobStat(shard symlink) err = %v, want ErrUnsafePath", err)
		}
		if _, err := v.OpenBlobReadOnly(digest, 1024); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("OpenBlobReadOnly(shard symlink) err = %v, want ErrUnsafePath", err)
		}
		if _, err := v.VerifyBlobReadOnly(digest, 1024); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("VerifyBlobReadOnly(shard symlink) err = %v, want ErrUnsafePath", err)
		}
	})

	t.Run("leaf-swap-after-open-is-not-reopened", func(t *testing.T) {
		root, digest, path := setupCacheWithBlob(t, data)
		v, _, err := OpenReadOnly(root)
		if err != nil {
			t.Fatal(err)
		}
		defer v.Close()
		blob, err := v.OpenBlobReadOnly(digest, 1024)
		if err != nil {
			t.Fatalf("OpenBlobReadOnly: %v", err)
		}
		defer blob.Close()
		replacement := []byte("replacement content after open")
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, replacement, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o400); err != nil {
			t.Fatal(err)
		}
		if got := blob.Bytes(); !bytes.Equal(got, data) {
			t.Fatalf("Bytes after path swap = %q, want original %q", got, data)
		}
		if blob.Info() != (BlobInfo{Digest: digest, Size: int64(len(data))}) {
			t.Fatalf("Info after path swap = %+v", blob.Info())
		}
		// The path now holds content that does not match its digest.
		if _, err := v.OpenBlobReadOnly(digest, 1024); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("OpenBlobReadOnly after swap err = %v, want ErrCorrupt", err)
		}
		if _, err := v.VerifyBlobReadOnly(digest, 1024); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("VerifyBlobReadOnly after swap err = %v, want ErrCorrupt", err)
		}
	})
}

func TestReadOnlyMissingBlobNoCreate(t *testing.T) {
	data := []byte("removed after hash")
	root, digest, path := setupCacheWithBlob(t, data)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	before := snapshotTree(t, root)
	v, exists, err := OpenReadOnly(root)
	if err != nil || !exists {
		t.Fatalf("OpenReadOnly exists=%v err=%v", exists, err)
	}
	defer v.Close()
	st, err := v.BlobStat(digest)
	if err != nil || st != (BlobStat{}) {
		t.Fatalf("BlobStat(missing) = (%+v, %v), want zero", st, err)
	}
	if _, err := v.OpenBlobReadOnly(digest, 1024); !errors.Is(err, ErrNotFound) || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("OpenBlobReadOnly(missing) err = %v, want ErrNotFound/NotExist", err)
	}
	if _, err := v.VerifyBlobReadOnly(digest, 1024); !errors.Is(err, ErrNotFound) || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("VerifyBlobReadOnly(missing) err = %v, want ErrNotFound/NotExist", err)
	}
	if now := snapshotTree(t, root); now != before {
		t.Fatalf("missing blob read modified tree:\nbefore:\n%s\nafter:\n%s", before, now)
	}
}

func TestReadOnlyManualRootOnlyBlobs(t *testing.T) {
	root := testRoot(t)
	digest := digestOf([]byte("manual blob"))
	makePrivateDir(t, filepath.Join(root, "blobs"))
	makePrivateDir(t, filepath.Join(root, "blobs", "sha256"))
	makePrivateDir(t, filepath.Join(root, "blobs", "sha256", digest[:2]))
	path := blobPath(root, digest)
	if err := os.WriteFile(path, []byte("manual blob"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	before := snapshotTree(t, root)
	v, exists, err := OpenReadOnly(root)
	if err != nil || !exists {
		t.Fatalf("OpenReadOnly exists=%v err=%v", exists, err)
	}
	blob, err := v.OpenBlobReadOnly(digest, 1024)
	if err != nil {
		t.Fatalf("OpenBlobReadOnly: %v", err)
	}
	if got := string(blob.Bytes()); got != "manual blob" {
		t.Fatalf("Bytes = %q", got)
	}
	_ = blob.Close()
	_ = v.Close()
	if now := snapshotTree(t, root); now != before {
		t.Fatalf("manual root read modified tree:\nbefore:\n%s\nafter:\n%s", before, now)
	}
}

func TestOpenReadOnlyValidatesWorkspacesAndGitLayout(t *testing.T) {
	build := func(t *testing.T) string {
		root := testRoot(t)
		makePrivateDir(t, filepath.Join(root, "blobs"))
		makePrivateDir(t, filepath.Join(root, "blobs", "sha256"))
		makePrivateDir(t, filepath.Join(root, "entries"))
		makePrivateDir(t, filepath.Join(root, "entries", "aur-rpc"))
		makePrivateDir(t, filepath.Join(root, "tmp"))
		makePrivateDir(t, filepath.Join(root, "quarantine"))
		makePrivateDir(t, filepath.Join(root, "locks"))
		return root
	}
	for _, name := range []string{"workspaces", "git"} {
		t.Run(name+"-private-accepted", func(t *testing.T) {
			root := build(t)
			makePrivateDir(t, filepath.Join(root, name))
			v, exists, err := OpenReadOnly(root)
			if err != nil || !exists || v == nil {
				t.Fatalf("OpenReadOnly(private %s) = (%v, %v, %v), want exists", name, v, exists, err)
			}
			_ = v.Close()
		})
		t.Run(name+"-wrong-mode", func(t *testing.T) {
			root := build(t)
			p := filepath.Join(root, name)
			makePrivateDir(t, p)
			if err := os.Chmod(p, 0o755); err != nil {
				t.Fatal(err)
			}
			if _, _, err := OpenReadOnly(root); !errors.Is(err, ErrUnsafePath) {
				t.Fatalf("OpenReadOnly(%s mode 0755) err = %v, want ErrUnsafePath", name, err)
			}
		})
		t.Run(name+"-special-bit", func(t *testing.T) {
			root := build(t)
			p := filepath.Join(root, name)
			makePrivateDir(t, p)
			if err := syscall.Chmod(p, 0o2700); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = syscall.Chmod(p, 0o700) })
			if _, _, err := OpenReadOnly(root); !errors.Is(err, ErrUnsafePath) {
				t.Fatalf("OpenReadOnly(%s special bit) err = %v, want ErrUnsafePath", name, err)
			}
		})
		t.Run(name+"-symlink", func(t *testing.T) {
			root := build(t)
			outside := testRoot(t)
			if err := os.Symlink(outside, filepath.Join(root, name)); err != nil {
				t.Fatal(err)
			}
			if _, _, err := OpenReadOnly(root); !errors.Is(err, ErrUnsafePath) {
				t.Fatalf("OpenReadOnly(%s symlink) err = %v, want ErrUnsafePath", name, err)
			}
		})
		t.Run(name+"-regular-file", func(t *testing.T) {
			root := build(t)
			if err := os.WriteFile(filepath.Join(root, name), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := OpenReadOnly(root); !errors.Is(err, ErrUnsafePath) {
				t.Fatalf("OpenReadOnly(%s regular file) err = %v, want ErrUnsafePath", name, err)
			}
		})
	}
}
