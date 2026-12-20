package repair

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"pscku/internal/cache"
	"pscku/internal/externalsource"
)

func setupValidSourceAndCache(t *testing.T) (*fixture, *cache.Cache, []byte, []byte, string, string, string) {
	t.Helper()
	f := newFixture(t)
	c, err := cache.Open(f.cache, cache.Config{Now: fixedClock})
	if err != nil {
		t.Fatalf("cache.Open: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("cache.Close: %v", err)
		}
	})

	manifest := []byte("source lock regression manifest bytes\n")
	signature := []byte("source lock regression signature bytes\n")
	orphan := []byte("source lock regression orphan bytes\n")
	manifestDigest := sha256Hex(manifest)
	signatureDigest := sha256Hex(signature)
	orphanDigest := sha256Hex(orphan)
	for _, pair := range []struct {
		data   []byte
		digest string
	}{
		{manifest, manifestDigest},
		{signature, signatureDigest},
		{orphan, orphanDigest},
	} {
		if _, err := c.PutExpect(bytes.NewReader(pair.data), pair.digest, int64(len(pair.data))); err != nil {
			t.Fatalf("PutExpect %s: %v", pair.digest, err)
		}
	}

	st := validSourceState("example", manifestDigest, signatureDigest)
	st.ManifestSize = int64(len(manifest))
	st.SignatureSize = int64(len(signature))
	if err := externalsource.WriteStateAtomic(filepath.Join(f.state, "sources", "example.json"), st); err != nil {
		t.Fatalf("WriteStateAtomic: %v", err)
	}
	return f, c, manifest, signature, manifestDigest, signatureDigest, orphanDigest
}

func TestCacheMaintenanceAcceptsValidLegacySourceLocks(t *testing.T) {
	for _, mode := range []string{"empty", "lock_file"} {
		t.Run(mode, func(t *testing.T) {
			f, c, manifest, signature, manifestDigest, signatureDigest, orphanDigest := setupValidSourceAndCache(t)
			locksDir := filepath.Join(f.state, "sources", "locks")
			mkdirPrivate(t, locksDir)
			var lockPath string
			if mode == "lock_file" {
				lockPath = filepath.Join(locksDir, "source-example.lock")
				writeRaw(t, lockPath, []byte("persistent lock file contents\n"))
				// Establish the lock through the production helper to prove the
				// on-disk lock layout is the real one; Release never unlinks it.
				lock, err := externalsource.AcquireSourceLock(context.Background(), locksDir, "example", 0)
				if err != nil {
					t.Fatalf("AcquireSourceLock: %v", err)
				}
				if lock.Path() != lockPath {
					t.Fatalf("lock path = %q, want %q", lock.Path(), lockPath)
				}
				if err := lock.Release(); err != nil {
					t.Fatalf("Release: %v", err)
				}
			}
			sourcesBefore := snapshotTree(t, filepath.Join(f.state, "sources"))

			confirm := yesConfirmer()
			res, err := Run(context.Background(), Options{
				StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
				Confirm: confirm, Now: fixedClock,
			})
			if err != nil {
				t.Fatalf("cache maintenance with valid sources/locks (%s): %v", mode, err)
			}
			if confirm.calls != 1 {
				t.Fatalf("confirmation calls = %d, want 1", confirm.calls)
			}
			if !hasAction(res.Repaired, ActionCacheMaintenance, "usage") {
				t.Fatalf("missing usage action: %+v", res.Repaired)
			}
			if _, err := os.Lstat(blobPath(f.cache, orphanDigest)); !os.IsNotExist(err) {
				t.Fatalf("orphan blob still exists (err=%v)", err)
			}
			readBlobBytes(t, c, manifestDigest, manifest)
			readBlobBytes(t, c, signatureDigest, signature)
			assertSnapshotsEqual(t, "valid sources/locks preserved", sourcesBefore, snapshotTree(t, filepath.Join(f.state, "sources")))
			if _, err := os.Lstat(filepath.Join(f.state, "sources", "example.json")); err != nil {
				t.Fatalf("valid source state was touched: %v", err)
			}
			if lockPath != "" {
				info, err := os.Lstat(lockPath)
				if err != nil {
					t.Fatalf("persistent lock file was removed: %v", err)
				}
				if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
					t.Fatalf("lock file mode = %v, want regular 0600", info.Mode())
				}
			}
		})
	}
}

func TestCacheMaintenanceSourceLocksFailsClosed(t *testing.T) {
	type testCase struct {
		name     string
		wantCode string
		wantExit int
		setup    func(t *testing.T, f *fixture, sourcesDir string)
	}
	cases := []testCase{
		{
			name: "locks_dir_wrong_mode", wantCode: CodeEnvironmentPermission, wantExit: 3,
			setup: func(t *testing.T, f *fixture, sourcesDir string) {
				dir := filepath.Join(sourcesDir, "locks")
				writeRaw(t, filepath.Join(dir, "source-example.lock"), nil)
				if err := os.Chmod(dir, 0o750); err != nil {
					t.Fatalf("chmod locks dir: %v", err)
				}
			},
		},
		{
			name: "locks_dir_symlink", wantCode: CodeEnvironmentPermission, wantExit: 3,
			setup: func(t *testing.T, f *fixture, sourcesDir string) {
				outside := filepath.Join(f.base, "outside-locks")
				mkdirPrivate(t, outside)
				writeRaw(t, filepath.Join(outside, "source-example.lock"), []byte("outside sentinel\n"))
				if err := os.Symlink(outside, filepath.Join(sourcesDir, "locks")); err != nil {
					t.Fatalf("symlink locks dir: %v", err)
				}
			},
		},
		{
			name: "locks_dir_regular_file", wantCode: CodeEnvironmentPermission, wantExit: 3,
			setup: func(t *testing.T, f *fixture, sourcesDir string) {
				writeRaw(t, filepath.Join(sourcesDir, "locks"), []byte("not a directory\n"))
			},
		},
		{
			name: "locks_dir_owner_mismatch", wantCode: CodeEnvironmentPermission, wantExit: 3,
			setup: func(t *testing.T, f *fixture, sourcesDir string) {
				if os.Geteuid() != 0 {
					t.Skip("owner mismatch requires root to assign a foreign owner")
				}
				dir := filepath.Join(sourcesDir, "locks")
				mkdirPrivate(t, dir)
				if err := os.Chown(dir, 65534, 65534); err != nil {
					t.Skipf("cannot create foreign-owned locks directory: %v", err)
				}
				var st syscall.Stat_t
				if err := syscall.Lstat(dir, &st); err != nil {
					t.Fatalf("lstat locks dir: %v", err)
				}
				if int(st.Uid) == os.Geteuid() {
					t.Skip("foreign ownership did not change uid")
				}
			},
		},
		{
			name: "lock_invalid_filename_plain", wantCode: CodeStateCorrupt, wantExit: 1,
			setup: func(t *testing.T, f *fixture, sourcesDir string) {
				writeRaw(t, filepath.Join(sourcesDir, "locks", "example.lock"), nil)
			},
		},
		{
			name: "lock_invalid_filename_prefix", wantCode: CodeStateCorrupt, wantExit: 1,
			setup: func(t *testing.T, f *fixture, sourcesDir string) {
				writeRaw(t, filepath.Join(sourcesDir, "locks", "source-Example.lock"), nil)
			},
		},
		{
			name: "lock_invalid_filename_reserved_id", wantCode: CodeStateCorrupt, wantExit: 1,
			setup: func(t *testing.T, f *fixture, sourcesDir string) {
				writeRaw(t, filepath.Join(sourcesDir, "locks", "source-official.lock"), nil)
			},
		},
		{
			name: "lock_invalid_filename_extra_suffix", wantCode: CodeStateCorrupt, wantExit: 1,
			setup: func(t *testing.T, f *fixture, sourcesDir string) {
				writeRaw(t, filepath.Join(sourcesDir, "locks", "source-example.lock.lock"), nil)
			},
		},
		{
			name: "lock_invalid_filename_temp_leftover", wantCode: CodeStateCorrupt, wantExit: 1,
			setup: func(t *testing.T, f *fixture, sourcesDir string) {
				writeRaw(t, filepath.Join(sourcesDir, "locks", ".source-example.lock.tmp"), nil)
			},
		},
		{
			name: "lock_symlink", wantCode: CodeEnvironmentPermission, wantExit: 3,
			setup: func(t *testing.T, f *fixture, sourcesDir string) {
				dir := filepath.Join(sourcesDir, "locks")
				mkdirPrivate(t, dir)
				target := filepath.Join(f.base, "outside-lock-target")
				writeRaw(t, target, []byte("outside target\n"))
				if err := os.Symlink(target, filepath.Join(dir, "source-example.lock")); err != nil {
					t.Fatalf("symlink source lock: %v", err)
				}
			},
		},
		{
			name: "lock_hardlink", wantCode: CodeEnvironmentPermission, wantExit: 3,
			setup: func(t *testing.T, f *fixture, sourcesDir string) {
				dir := filepath.Join(sourcesDir, "locks")
				mkdirPrivate(t, dir)
				path := filepath.Join(dir, "source-example.lock")
				writeRaw(t, path, []byte("hardlinked lock contents\n"))
				alias := filepath.Join(f.base, "lock-alias")
				if err := os.Link(path, alias); err != nil {
					t.Fatalf("hardlink source lock: %v", err)
				}
			},
		},
		{
			name: "lock_insecure_mode", wantCode: CodeEnvironmentPermission, wantExit: 3,
			setup: func(t *testing.T, f *fixture, sourcesDir string) {
				dir := filepath.Join(sourcesDir, "locks")
				mkdirPrivate(t, dir)
				path := filepath.Join(dir, "source-example.lock")
				writeRaw(t, path, nil)
				if err := os.Chmod(path, 0o640); err != nil {
					t.Fatalf("chmod source lock: %v", err)
				}
			},
		},
		{
			name: "lock_not_regular_file", wantCode: CodeEnvironmentPermission, wantExit: 3,
			setup: func(t *testing.T, f *fixture, sourcesDir string) {
				dir := filepath.Join(sourcesDir, "locks")
				mkdirPrivate(t, dir)
				mkdirPrivate(t, filepath.Join(dir, "source-example.lock"))
			},
		},
		{
			name: "lock_owner_mismatch", wantCode: CodeEnvironmentPermission, wantExit: 3,
			setup: func(t *testing.T, f *fixture, sourcesDir string) {
				dir := filepath.Join(sourcesDir, "locks")
				mkdirPrivate(t, dir)
				path := filepath.Join(dir, "source-example.lock")
				writeRaw(t, path, nil)
				if os.Geteuid() != 0 {
					t.Skip("owner mismatch requires root to assign a foreign owner")
				}
				if err := os.Chown(path, 65534, 65534); err != nil {
					t.Skipf("cannot create foreign-owned source lock file: %v", err)
				}
				var st syscall.Stat_t
				if err := syscall.Lstat(path, &st); err != nil {
					t.Fatalf("lstat source lock: %v", err)
				}
				if int(st.Uid) == os.Geteuid() {
					t.Skip("foreign ownership did not change uid")
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, _, _, _, manifestDigest, signatureDigest, orphanDigest := setupValidSourceAndCache(t)
			sourcesDir := filepath.Join(f.state, "sources")
			tc.setup(t, f, sourcesDir)
			before := snapshotTree(t, f.base)

			confirm := yesConfirmer()
			res, err := Run(context.Background(), Options{
				StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
				Confirm: confirm, Now: fixedClock,
			})
			requireCode(t, err, tc.wantCode, tc.wantExit)
			if res != nil {
				t.Fatalf("result = %+v, want nil on invalid sources/locks", res)
			}
			if confirm.calls != 0 {
				t.Fatalf("confirmation emitted %d time(s) on invalid sources/locks", confirm.calls)
			}
			assertSnapshotsEqual(t, "tree after failed sources/locks validation", before, snapshotTree(t, f.base))
			for _, digest := range []string{manifestDigest, signatureDigest, orphanDigest} {
				if _, err := os.Lstat(blobPath(f.cache, digest)); err != nil {
					t.Fatalf("cache blob %s was deleted or moved: %v", digest, err)
				}
			}
		})
	}
}
