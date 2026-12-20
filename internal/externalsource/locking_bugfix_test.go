package externalsource

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func holdRawCacheLock(t *testing.T, cacheRoot string) (string, func()) {
	t.Helper()
	if err := os.MkdirAll(cacheRoot, 0o700); err != nil {
		t.Fatalf("mkdir cache root: %v", err)
	}
	if err := os.Chmod(cacheRoot, 0o700); err != nil {
		t.Fatalf("chmod cache root: %v", err)
	}
	lockPath := filepath.Join(cacheRoot, ".lock")
	f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatalf("open cache lock: %v", err)
	}
	if err := os.Chmod(lockPath, 0o600); err != nil {
		_ = f.Close()
		t.Fatalf("chmod cache lock: %v", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		t.Fatalf("hold cache lock: %v", err)
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			_ = f.Close()
		})
	}
	t.Cleanup(release)
	return lockPath, release
}

func assertPrivateCacheLockFile(t *testing.T, path string) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat cache lock %s: %v", path, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("cache lock %s mode = %v, want regular 0600", path, info.Mode())
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("cache lock %s has unsupported stat type", path)
	}
	if st.Nlink != 1 {
		t.Fatalf("cache lock %s nlink = %d, want 1", path, st.Nlink)
	}
	if int(st.Uid) != os.Geteuid() {
		t.Fatalf("cache lock %s uid = %d, want %d", path, st.Uid, os.Geteuid())
	}
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		t.Fatalf("cache lock %s has special mode bits: %v", path, info.Mode())
	}
}

func assertPrivateCacheRootDir(t *testing.T, path string) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat cache root %s: %v", path, err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("cache root %s mode = %v, want private directory 0700", path, info.Mode())
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		t.Fatalf("cache root %s owner mismatch: %v", path, info.Sys())
	}
}

func TestOptionsLocksDirValidationAndSharedCommitLock(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cache")
	for _, bad := range []string{"relative/locks", "/", "/a/../b", "/a\x00b", "/a\\b", " /abs"} {
		if _, err := New(Options{CacheRoot: root, LocksDir: bad}); err == nil {
			t.Fatalf("New accepted invalid LocksDir %q", bad)
		} else if CodeOf(err) != CodeIOError {
			t.Fatalf("New invalid LocksDir %q code = %q, want %q", bad, CodeOf(err), CodeIOError)
		}
	}

	t.Run("configured locks dir serializes commit and validates hook under lock", func(t *testing.T) {
		h := newServiceHarness(t, "")
		manifest := serviceManifestBytes(5, "example")
		sig := []byte("sig-shared-locks-dir")
		h.fetcher.Artifacts(manifest, sig)
		customLocks := filepath.Join(h.base, "shared-locks")
		hooks := 0
		var probeErr error
		svc := h.newService(func(o *Options) {
			o.LocksDir = customLocks
			o.ValidateSource = func(ctx context.Context, sourceID, configSHA string) (bool, error) {
				hooks++
				if sourceID != "example" || configSHA != h.configSHA() {
					return false, errors.New("unexpected hook arguments")
				}
				if hooks == 2 {
					probe, err := AcquireSourceLock(context.Background(), customLocks, sourceID, 0)
					if probe != nil {
						_ = probe.Release()
					}
					probeErr = err
				}
				return true, nil
			}
		})
		snap, err := svc.Load(context.Background(), Request{Source: h.source})
		if err != nil {
			t.Fatalf("Load with custom LocksDir: %v", err)
		}
		if snap.Revision != 5 || hooks != 2 {
			t.Fatalf("snapshot revision=%d hooks=%d, want 5/2", snap.Revision, hooks)
		}
		if probeErr == nil || CodeOf(probeErr) != CodeEnvironmentLockBusy {
			t.Fatalf("source lock probe during commit revalidation = %v, want %q", probeErr, CodeEnvironmentLockBusy)
		}
		customLockPath := filepath.Join(customLocks, "source-example.lock")
		info, err := os.Lstat(customLockPath)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("custom source lock %s = %v, %v; want regular 0600", customLockPath, info, err)
		}
		fallbackLock := filepath.Join(filepath.Dir(h.source.StatePath), "locks", "source-example.lock")
		if _, err := os.Lstat(fallbackLock); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("fallback lock %s unexpectedly present: %v", fallbackLock, err)
		}
		if _, found, err := LoadStateReadOnly(context.Background(), h.source.StatePath, h.source.ID); err != nil || !found {
			t.Fatalf("state after commit found=%v err=%v", found, err)
		}
		probeSource, err := AcquireSourceLock(context.Background(), customLocks, h.source.ID, 0)
		if err != nil {
			t.Fatalf("source lock not released after commit: %v", err)
		}
		if err := probeSource.Release(); err != nil {
			t.Fatalf("release source lock probe: %v", err)
		}
		cacheLockPath := filepath.Join(h.cacheRoot, ".lock")
		assertPrivateCacheLockFile(t, cacheLockPath)
		assertPrivateCacheRootDir(t, h.cacheRoot)
		probeCache, err := acquireCacheLock(context.Background(), h.cacheRoot, h.source.ID, 0)
		if err != nil {
			t.Fatalf("cache lock not released after commit: %v", err)
		}
		if probeCache.Path() != cacheLockPath {
			t.Fatalf("cache lock path = %q, want %q", probeCache.Path(), cacheLockPath)
		}
		if err := probeCache.Release(); err != nil {
			t.Fatalf("release cache lock probe: %v", err)
		}
	})

	t.Run("empty options locks dir keeps state fallback", func(t *testing.T) {
		h := newServiceHarness(t, "")
		h.fetcher.Artifacts(serviceManifestBytes(3, "example"), []byte("sig-fallback-locks"))
		svc := h.newService(func(o *Options) { o.LocksDir = "" })
		if _, err := svc.Load(context.Background(), Request{Source: h.source}); err != nil {
			t.Fatalf("Load with fallback LocksDir: %v", err)
		}
		fallbackLock := filepath.Join(filepath.Dir(h.source.StatePath), "locks", "source-example.lock")
		if info, err := os.Lstat(fallbackLock); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("fallback source lock %s = %v, %v; want regular 0600", fallbackLock, info, err)
		}
	})
}

func TestCommitOnlineWaitsForCacheMaintenanceLock(t *testing.T) {
	h := newServiceHarness(t, "")
	manifest := serviceManifestBytes(5, "example")
	sig := []byte("sig-cache-lock-wait")
	h.fetcher.Artifacts(manifest, sig)
	lockPath, releaseHeld := holdRawCacheLock(t, h.cacheRoot)
	beforeInfo, err := os.Lstat(lockPath)
	if err != nil {
		t.Fatalf("lstat held cache lock: %v", err)
	}
	svc := h.newService(nil)

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	start := time.Now()
	_, err = svc.Load(ctx, Request{Source: h.source})
	elapsed := time.Since(start)
	cancel()
	serviceCodeAndDiagnostic(t, err, CodeEnvironmentLockBusy, DiagnosticLockBusy)
	ee, ok := AsError(err)
	if !ok || ee.Stage != StageLock || ee.SourceID != "example" {
		t.Fatalf("cache lock busy typed error = %#v, want stage lock source example", ee)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cache lock busy error does not wrap deadline: %v", err)
	}
	if elapsed < 40*time.Millisecond || elapsed > 1500*time.Millisecond {
		t.Fatalf("cache lock wait elapsed = %v, want bounded by 80ms context deadline", elapsed)
	}
	if _, statErr := os.Lstat(h.source.StatePath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("blocked commit published state: %v", statErr)
	}
	for _, sub := range []string{"blobs", "tmp", "entries"} {
		if _, statErr := os.Lstat(filepath.Join(h.cacheRoot, sub)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("blocked commit published cache %s: %v", sub, statErr)
		}
	}
	afterBlockedInfo, err := os.Lstat(lockPath)
	if err != nil || !os.SameFile(beforeInfo, afterBlockedInfo) {
		t.Fatalf("held cache lock changed while waiting: info=%v err=%v", afterBlockedInfo, err)
	}
	assertPrivateCacheLockFile(t, lockPath)
	probeSource, err := AcquireSourceLock(context.Background(), filepath.Join(filepath.Dir(h.source.StatePath), "locks"), h.source.ID, 0)
	if err != nil {
		t.Fatalf("source lock not released after cache lock failure: %v", err)
	}
	if err := probeSource.Release(); err != nil {
		t.Fatalf("release source lock probe: %v", err)
	}

	releaseHeld()
	snap, err := svc.Load(context.Background(), Request{Source: h.source})
	if err != nil {
		t.Fatalf("Load after cache lock release: %v", err)
	}
	if snap.Revision != 5 || snap.Offline || snap.Stale {
		t.Fatalf("snapshot after lock release = %+v", snap)
	}
	state, found, err := LoadStateReadOnly(context.Background(), h.source.StatePath, h.source.ID)
	if err != nil || !found || state.Revision != 5 {
		t.Fatalf("state after lock release found=%v err=%v state=%+v", found, err, state)
	}
	if _, err := os.Stat(h.blobPath(sha256Hex(manifest))); err != nil {
		t.Fatalf("manifest blob missing after commit: %v", err)
	}
	finalInfo, err := os.Lstat(lockPath)
	if err != nil || !os.SameFile(beforeInfo, finalInfo) {
		t.Fatalf("cache lock file was replaced or unlinked: info=%v err=%v", finalInfo, err)
	}
	assertPrivateCacheLockFile(t, lockPath)
	assertPrivateCacheRootDir(t, h.cacheRoot)
	probeCache, err := acquireCacheLock(context.Background(), h.cacheRoot, h.source.ID, 0)
	if err != nil {
		t.Fatalf("cache lock not released after successful commit: %v", err)
	}
	if err := probeCache.Release(); err != nil {
		t.Fatalf("release cache lock probe: %v", err)
	}
}

func TestCacheLockBoundedWaitContextAndUnsafeEntries(t *testing.T) {
	t.Run("bounded wait and context cancellation", func(t *testing.T) {
		h := newServiceHarness(t, "")
		_, releaseHeld := holdRawCacheLock(t, h.cacheRoot)

		start := time.Now()
		lock, err := acquireCacheLock(context.Background(), h.cacheRoot, "example", 60*time.Millisecond)
		elapsed := time.Since(start)
		if lock != nil {
			_ = lock.Release()
			t.Fatal("acquireCacheLock succeeded while held")
		}
		serviceCodeAndDiagnostic(t, err, CodeEnvironmentLockBusy, DiagnosticLockBusy)
		if elapsed < 30*time.Millisecond || elapsed > 1500*time.Millisecond {
			t.Fatalf("bounded cache lock wait elapsed = %v, want about 60ms", elapsed)
		}

		canceled, cancel := context.WithCancel(context.Background())
		cancel()
		start = time.Now()
		lock, err = acquireCacheLock(canceled, h.cacheRoot, "example", 2*time.Second)
		if lock != nil {
			_ = lock.Release()
			t.Fatal("acquireCacheLock succeeded with canceled context")
		}
		serviceCodeAndDiagnostic(t, err, CodeEnvironmentLockBusy, DiagnosticLockBusy)
		if !errors.Is(err, context.Canceled) || time.Since(start) > 500*time.Millisecond {
			t.Fatalf("canceled cache lock acquire = %v after %v", err, time.Since(start))
		}

		waitCtx, waitCancel := context.WithCancel(context.Background())
		timer := time.AfterFunc(30*time.Millisecond, waitCancel)
		start = time.Now()
		lock, err = acquireCacheLock(waitCtx, h.cacheRoot, "example", 2*time.Second)
		elapsed = time.Since(start)
		timer.Stop()
		waitCancel()
		if lock != nil {
			_ = lock.Release()
			t.Fatal("acquireCacheLock succeeded after wait cancellation")
		}
		serviceCodeAndDiagnostic(t, err, CodeEnvironmentLockBusy, DiagnosticLockBusy)
		if !errors.Is(err, context.Canceled) || elapsed > 1500*time.Millisecond {
			t.Fatalf("canceled cache lock wait = %v after %v", err, elapsed)
		}
		releaseHeld()
		assertPrivateCacheLockFile(t, filepath.Join(h.cacheRoot, ".lock"))
	})

	t.Run("rejects symlink lock file", func(t *testing.T) {
		base := t.TempDir()
		cacheRoot := filepath.Join(base, "cache")
		if err := os.Mkdir(cacheRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(cacheRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(base, "outside")
		if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(outside, 0o600); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(cacheRoot, ".lock")
		if err := os.Symlink(outside, linkPath); err != nil {
			t.Fatal(err)
		}
		lock, err := acquireCacheLock(context.Background(), cacheRoot, "example", 100*time.Millisecond)
		if lock != nil {
			_ = lock.Release()
			t.Fatal("cache lock symlink accepted")
		}
		if CodeOf(err) != CodeIOError {
			t.Fatalf("symlink cache lock code = %q, want %q (err=%v)", CodeOf(err), CodeIOError, err)
		}
		info, lerr := os.Lstat(linkPath)
		if lerr != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("cache lock symlink was changed: %v, %v", info, lerr)
		}
		if data, rerr := os.ReadFile(outside); rerr != nil || string(data) != "keep" {
			t.Fatalf("cache lock symlink target modified: %q, %v", data, rerr)
		}
	})

	t.Run("rejects insecure mode", func(t *testing.T) {
		base := t.TempDir()
		cacheRoot := filepath.Join(base, "cache")
		if err := os.Mkdir(cacheRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(cacheRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		lockPath := filepath.Join(cacheRoot, ".lock")
		if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(lockPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if lock, err := acquireCacheLock(context.Background(), cacheRoot, "example", 0); lock != nil || CodeOf(err) != CodeIOError {
			if lock != nil {
				_ = lock.Release()
			}
			t.Fatalf("insecure cache lock mode result = (%v, %v), want io.error", lock, err)
		}
		info, err := os.Lstat(lockPath)
		if err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("insecure cache lock file modified: %v, %v", info, err)
		}
	})

	t.Run("rejects multiply linked lock file", func(t *testing.T) {
		base := t.TempDir()
		cacheRoot := filepath.Join(base, "cache")
		if err := os.Mkdir(cacheRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(cacheRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(base, "linked")
		if err := os.WriteFile(outside, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(outside, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(outside, filepath.Join(cacheRoot, ".lock")); err != nil {
			t.Fatal(err)
		}
		if lock, err := acquireCacheLock(context.Background(), cacheRoot, "example", 0); lock != nil || CodeOf(err) != CodeIOError {
			if lock != nil {
				_ = lock.Release()
			}
			t.Fatalf("hardlinked cache lock result = (%v, %v), want io.error", lock, err)
		}
	})

	t.Run("rejects non-private cache root without modifying it", func(t *testing.T) {
		base := t.TempDir()
		cacheRoot := filepath.Join(base, "cache")
		if err := os.Mkdir(cacheRoot, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(cacheRoot, 0o755); err != nil {
			t.Fatal(err)
		}
		if lock, err := acquireCacheLock(context.Background(), cacheRoot, "example", 0); lock != nil || CodeOf(err) != CodeIOError {
			if lock != nil {
				_ = lock.Release()
			}
			t.Fatalf("insecure cache root result = (%v, %v), want io.error", lock, err)
		}
		info, err := os.Lstat(cacheRoot)
		if err != nil || info.Mode().Perm() != 0o755 {
			t.Fatalf("insecure cache root was modified: %v, %v", info, err)
		}
		if _, err := os.Lstat(filepath.Join(cacheRoot, ".lock")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("insecure cache root got a lock file: %v", err)
		}
	})
}

func TestOfflineReplayCreatesNoCacheLockOrState(t *testing.T) {
	t.Run("remote offline replay ignores cache lock absence", func(t *testing.T) {
		h := newServiceHarness(t, "")
		manifest := serviceManifestBytes(5, "example")
		sig := []byte("sig-offline-no-cache-lock")
		h.seedCommitted(manifest, sig, testServiceTime0, testServiceTime0)
		lockPath := filepath.Join(h.cacheRoot, ".lock")
		if _, err := os.Lstat(lockPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("seeded cache unexpectedly has lock: %v", err)
		}
		h.fetcher.SetFn(func(context.Context, string, int64) ([]byte, error) {
			t.Error("offline replay invoked fetcher")
			return nil, errors.New("network forbidden")
		})
		before := snapshotServiceTree(t, h.base)
		snap, err := h.newService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		if err != nil {
			t.Fatalf("offline replay: %v", err)
		}
		if !snap.Offline || !snap.Stale || snap.StaleReason != StaleReasonOffline || snap.Revision != 5 {
			t.Fatalf("offline snapshot = %+v", snap)
		}
		assertServiceTreesEqual(t, "remote offline replay", before, snapshotServiceTree(t, h.base))
		if _, err := os.Lstat(lockPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("offline replay created cache lock: %v", err)
		}
	})

	t.Run("local offline creates no cache root lock or state", func(t *testing.T) {
		h := newServiceHarness(t, filepath.Join(t.TempDir(), "local-source"))
		h.local.Artifacts(serviceManifestBytes(3, "example"), []byte("sig-local-offline"))
		before := snapshotServiceTree(t, h.base)
		snap, err := h.newService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		if err != nil {
			t.Fatalf("local offline: %v", err)
		}
		if !snap.Offline || snap.Revision != 3 {
			t.Fatalf("local offline snapshot = %+v", snap)
		}
		assertServiceTreesEqual(t, "local offline", before, snapshotServiceTree(t, h.base))
		if _, err := os.Lstat(h.cacheRoot); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("local offline created cache root: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(h.cacheRoot, ".lock")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("local offline created cache lock: %v", err)
		}
		if _, err := os.Lstat(h.source.StatePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("local offline created state: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(filepath.Dir(h.source.StatePath), "locks")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("local offline created source locks dir: %v", err)
		}
	})
}
