package locks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"
)

type testEnv struct {
	m         *Manager
	root      string
	cacheHome string
	stateHome string
}

func newTestEnv(t *testing.T) testEnv {
	t.Helper()
	root := t.TempDir()
	cacheHome := filepath.Join(root, "cache-home")
	stateHome := filepath.Join(root, "state-home")
	m, err := New(cacheHome, stateHome)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return testEnv{m: m, root: root, cacheHome: cacheHome, stateHome: stateHome}
}

func mustAcquire(t *testing.T, m *Manager, path string, mode Mode, opts Options) *Lock {
	t.Helper()
	l, err := m.Acquire(path, mode, opts)
	if err != nil {
		t.Fatalf("Acquire(%q, %s): %v", path, mode, err)
	}
	return l
}

func releaseT(t *testing.T, l *Lock) {
	t.Helper()
	if l == nil {
		return
	}
	if err := l.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
}

func TestPathHelpers(t *testing.T) {
	env := newTestEnv(t)
	m := env.m

	wantCacheDir := filepath.Join(env.cacheHome, "pscku", "v1")
	wantStateDir := filepath.Join(env.stateHome, "pscku", "v1")
	if got := m.CacheDir(); got != wantCacheDir {
		t.Errorf("CacheDir = %q, want %q", got, wantCacheDir)
	}
	if got := m.StateDir(); got != wantStateDir {
		t.Errorf("StateDir = %q, want %q", got, wantStateDir)
	}
	if got, want := m.GlobalMaintenancePath(), filepath.Join(wantCacheDir, ".lock"); got != want {
		t.Errorf("GlobalMaintenancePath = %q, want %q", got, want)
	}
	if got, want := m.StateLockPath(), filepath.Join(wantStateDir, "locks", "state.lock"); got != want {
		t.Errorf("StateLockPath = %q, want %q", got, want)
	}

	resources := []struct {
		kind CacheResourceKind
		key  string
		want string
	}{
		{ResourceSource, "aur", "source-aur.lock"},
		{ResourceEntry, "entry-1", "entry-entry-1.lock"},
		{ResourceBlob, "abc123", "blob-abc123.lock"},
		{ResourceGit, "repo.key", "git-repo.key.lock"},
		{ResourceBudget, "usage", "budget-usage.lock"},
		{ResourceBudget, "", "budget.lock"},
	}
	for _, tc := range resources {
		got, err := m.CacheResourcePath(tc.kind, tc.key)
		if err != nil {
			t.Fatalf("CacheResourcePath(%q, %q): %v", tc.kind, tc.key, err)
		}
		want := filepath.Join(wantCacheDir, "locks", tc.want)
		if got != want {
			t.Errorf("CacheResourcePath(%q, %q) = %q, want %q", tc.kind, tc.key, got, want)
		}
	}
	if _, err := m.CacheResourcePath(CacheResourceKind("bogus"), "k"); !errors.Is(err, ErrInvalidPath) {
		t.Errorf("bad kind error = %v, want ErrInvalidPath", err)
	}
	for _, key := range []string{"", "../escape", "a/b", ".hidden", "-dash", "has space", "x:y"} {
		if _, err := m.CacheResourcePath(ResourceEntry, key); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("bad key %q error = %v, want ErrInvalidPath", key, err)
		}
	}

	srcPath, err := m.SourceRefreshPath("aur-core")
	if err != nil {
		t.Fatalf("SourceRefreshPath: %v", err)
	}
	if want := filepath.Join(wantCacheDir, "locks", "source-aur-core.lock"); srcPath != want {
		t.Errorf("SourceRefreshPath = %q, want %q", srcPath, want)
	}
	for _, id := range []string{"", "../x", "a/b", ".x"} {
		if _, err := m.SourceRefreshPath(id); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("bad source id %q error = %v, want ErrInvalidPath", id, err)
		}
	}

	pkgbase := "my-pkg+git"
	sum := sha256.Sum256([]byte(pkgbase))
	buildPath, err := m.BuildGatePath(pkgbase)
	if err != nil {
		t.Fatalf("BuildGatePath: %v", err)
	}
	wantBuild := filepath.Join(wantStateDir, "locks", "build-"+hex.EncodeToString(sum[:])+".lock")
	if buildPath != wantBuild {
		t.Errorf("BuildGatePath = %q, want %q", buildPath, wantBuild)
	}
	for _, bad := range []string{"", "../escape", "a/b", "-leading", ".leading", string([]byte{'a', 0})} {
		if _, err := m.BuildGatePath(bad); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("bad pkgbase %q error = %v, want ErrInvalidPath", bad, err)
		}
	}

	for _, bad := range []struct{ cache, state string }{
		{"", "/tmp/state"},
		{"relative/cache", "/tmp/state"},
		{"/tmp/cache", "relative/state"},
		{"/", "/tmp/state"},
	} {
		if _, err := New(bad.cache, bad.state); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("New(%q, %q) error = %v, want ErrInvalidPath", bad.cache, bad.state, err)
		}
	}
}

func TestNewFromEnv(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", "relative-cache")
	t.Setenv("XDG_STATE_HOME", "/tmp/state")
	if _, err := NewFromEnv(); !errors.Is(err, ErrInvalidPath) {
		t.Errorf("relative XDG_CACHE_HOME error = %v, want ErrInvalidPath", err)
	}
	t.Setenv("XDG_CACHE_HOME", "/tmp/cache")
	t.Setenv("XDG_STATE_HOME", "relative-state")
	if _, err := NewFromEnv(); !errors.Is(err, ErrInvalidPath) {
		t.Errorf("relative XDG_STATE_HOME error = %v, want ErrInvalidPath", err)
	}

	cache := filepath.Join(t.TempDir(), "cache")
	state := filepath.Join(t.TempDir(), "state")
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("XDG_STATE_HOME", state)
	m, err := NewFromEnv()
	if err != nil {
		t.Fatalf("NewFromEnv absolute: %v", err)
	}
	if got, want := m.CacheDir(), filepath.Join(cache, "pscku", "v1"); got != want {
		t.Errorf("CacheDir = %q, want %q", got, want)
	}
	if got, want := m.StateDir(), filepath.Join(state, "pscku", "v1"); got != want {
		t.Errorf("StateDir = %q, want %q", got, want)
	}

	home := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("HOME", home)
	m, err = NewFromEnv()
	if err != nil {
		t.Fatalf("NewFromEnv defaults: %v", err)
	}
	if got, want := m.CacheDir(), filepath.Join(home, ".cache", "pscku", "v1"); got != want {
		t.Errorf("default CacheDir = %q, want %q", got, want)
	}
	if got, want := m.StateDir(), filepath.Join(home, ".local", "state", "pscku", "v1"); got != want {
		t.Errorf("default StateDir = %q, want %q", got, want)
	}
}

func TestCanonicalDBPathAndTransactionGate(t *testing.T) {
	env := newTestEnv(t)
	dbDir := filepath.Join(env.root, "vardb")
	if err := os.Mkdir(dbDir, 0o700); err != nil {
		t.Fatalf("mkdir dbDir: %v", err)
	}
	canonical, err := filepath.EvalSymlinks(dbDir)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	got, err := CanonicalDBPath(dbDir + string(filepath.Separator))
	if err != nil {
		t.Fatalf("CanonicalDBPath trailing slash: %v", err)
	}
	if got != canonical {
		t.Errorf("CanonicalDBPath = %q, want %q", got, canonical)
	}

	alias := filepath.Join(env.root, "vardb-alias")
	if err := os.Symlink(dbDir, alias); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	p1, err := env.m.TransactionGatePath(dbDir + string(filepath.Separator))
	if err != nil {
		t.Fatalf("TransactionGatePath: %v", err)
	}
	p2, err := env.m.TransactionGatePath(alias)
	if err != nil {
		t.Fatalf("TransactionGatePath alias: %v", err)
	}
	p3, err := env.m.PacmanTransactionGatePath(dbDir)
	if err != nil {
		t.Fatalf("PacmanTransactionGatePath: %v", err)
	}
	if p1 != p2 || p1 != p3 {
		t.Errorf("gate paths differ: %q %q %q", p1, p2, p3)
	}
	sum := sha256.Sum256([]byte(canonical))
	want := filepath.Join(env.m.StateDir(), "locks", "pacman-txn-"+hex.EncodeToString(sum[:])+".lock")
	if p1 != want {
		t.Errorf("TransactionGatePath = %q, want %q", p1, want)
	}
	if filepath.Dir(p1) == dbDir || filepath.Dir(filepath.Dir(p1)) == dbDir {
		t.Errorf("transaction gate path %q must not live under DBPath %q", p1, dbDir)
	}
	entries, err := os.ReadDir(dbDir)
	if err != nil {
		t.Fatalf("ReadDir dbDir: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("DBPath was modified: entries = %v", entries)
	}

	regularFile := filepath.Join(env.root, "not-a-dir")
	if err := os.WriteFile(regularFile, nil, 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	for _, bad := range []string{"", "relative/db", filepath.Join(env.root, "missing-db"), regularFile} {
		if _, err := CanonicalDBPath(bad); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("CanonicalDBPath(%q) error = %v, want ErrInvalidPath", bad, err)
		}
		if _, err := env.m.TransactionGatePath(bad); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("TransactionGatePath(%q) error = %v, want ErrInvalidPath", bad, err)
		}
	}
}

func TestPrivateFileCreationAndNoUnlink(t *testing.T) {
	env := newTestEnv(t)
	path := env.m.StateLockPath()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock path already exists or unexpected error: %v", err)
	}

	l := mustAcquire(t, env.m, path, Exclusive, Options{Purpose: "state-test"})
	if l.Path() != path || l.Mode() != Exclusive || l.Purpose() != "state-test" {
		t.Errorf("lock metadata = (%q, %s, %q)", l.Path(), l.Mode(), l.Purpose())
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat lock: %v", err)
	}
	if !info.Mode().IsRegular() {
		t.Errorf("lock is not regular: %v", info.Mode())
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("lock mode = %04o, want 0600", perm)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		t.Errorf("lock owner = %v, want euid %d", info.Sys(), os.Geteuid())
	}
	for _, dir := range []string{env.stateHome, env.m.StateDir(), filepath.Dir(path)} {
		di, err := os.Lstat(dir)
		if err != nil {
			t.Fatalf("lstat dir %q: %v", dir, err)
		}
		if perm := di.Mode().Perm(); perm != 0o700 {
			t.Errorf("dir %q mode = %04o, want 0700", dir, perm)
		}
	}
	ino1 := st.Ino

	if err := l.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if err := l.Release(); err != nil {
		t.Fatalf("second Release: %v", err)
	}
	after, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat after release: %v (lock file must not be unlinked)", err)
	}
	if st2 := after.Sys().(*syscall.Stat_t); st2.Ino != ino1 {
		t.Errorf("inode changed after release: %d -> %d", ino1, st2.Ino)
	}

	l2 := mustAcquire(t, env.m, path, Exclusive, Options{})
	info2, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat reacquire: %v", err)
	}
	if st2 := info2.Sys().(*syscall.Stat_t); st2.Ino != ino1 {
		t.Errorf("inode changed on reacquire: %d -> %d", ino1, st2.Ino)
	}
	// A busy attempt must leave the file in place and unchanged.
	if _, err := env.m.Acquire(path, Shared, Options{}); !errors.Is(err, ErrBusy) {
		t.Errorf("busy attempt error = %v, want ErrBusy", err)
	}
	busyInfo, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat after busy: %v", err)
	}
	if st3 := busyInfo.Sys().(*syscall.Stat_t); st3.Ino != ino1 {
		t.Errorf("inode changed after busy attempt: %d -> %d", ino1, st3.Ino)
	}
	releaseT(t, l2)
}

func TestO_CLOEXEC(t *testing.T) {
	env := newTestEnv(t)
	l := mustAcquire(t, env.m, env.m.StateLockPath(), Exclusive, Options{})
	defer releaseT(t, l)

	fd := int(l.file.Fd())
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), uintptr(syscall.F_GETFD), 0)
	if errno != 0 {
		t.Fatalf("fcntl F_GETFD: %v", errno)
	}
	if flags&syscall.FD_CLOEXEC == 0 {
		t.Errorf("lock fd %d is missing FD_CLOEXEC (flags=%#x)", fd, flags)
	}
}

func TestSharedExclusiveSemantics(t *testing.T) {
	env := newTestEnv(t)
	path, err := env.m.CacheResourcePath(ResourceEntry, "shared-test")
	if err != nil {
		t.Fatalf("CacheResourcePath: %v", err)
	}

	l1 := mustAcquire(t, env.m, path, Shared, Options{})
	l2 := mustAcquire(t, env.m, path, Shared, Options{})
	if _, err := env.m.Acquire(path, Exclusive, Options{}); !errors.Is(err, ErrBusy) {
		t.Fatalf("exclusive while shared held error = %v, want ErrBusy", err)
	}
	releaseT(t, l1)
	if _, err := env.m.Acquire(path, Exclusive, Options{}); !errors.Is(err, ErrBusy) {
		t.Fatalf("exclusive while second shared held error = %v, want ErrBusy", err)
	}
	releaseT(t, l2)

	ex := mustAcquire(t, env.m, path, Exclusive, Options{})
	if _, err := env.m.Acquire(path, Shared, Options{}); !errors.Is(err, ErrBusy) {
		t.Fatalf("shared while exclusive held error = %v, want ErrBusy", err)
	}
	if _, err := env.m.Acquire(path, Exclusive, Options{}); !errors.Is(err, ErrBusy) {
		t.Fatalf("exclusive while exclusive held error = %v, want ErrBusy", err)
	}
	releaseT(t, ex)

	l3 := mustAcquire(t, env.m, path, Shared, Options{})
	releaseT(t, l3)
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("lock file missing after operations: %v", err)
	}
}

func TestBusyFailFastRetryAndContext(t *testing.T) {
	env := newTestEnv(t)
	path := env.m.StateLockPath()
	holder := mustAcquire(t, env.m, path, Exclusive, Options{})
	defer releaseT(t, holder)

	// Fail-fast busy error is typed and actionable.
	start := time.Now()
	_, err := env.m.Acquire(path, Exclusive, Options{Purpose: "state"})
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("fail-fast error = %v, want ErrBusy", err)
	}
	if time.Since(start) > 2*time.Second {
		// Generous sanity bound only; fail-fast should return immediately.
		t.Errorf("fail-fast acquire took %s", time.Since(start))
	}
	var be *BusyError
	if !errors.As(err, &be) {
		t.Fatalf("error %v is not *BusyError", err)
	}
	if be.Path != path || be.Mode != Exclusive || be.Purpose != "state" {
		t.Errorf("BusyError = %+v", be)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("fail-fast busy unexpectedly wraps context error: %v", err)
	}

	// Bounded timer wait returns busy without a context cause.
	_, err = env.m.Acquire(path, Exclusive, Options{
		Wait:         30 * time.Millisecond,
		PollInterval: time.Millisecond,
	})
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("bounded wait error = %v, want ErrBusy", err)
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Errorf("bounded wait error unexpectedly wraps context error: %v", err)
	}
	if errors.As(err, &be) && be.Waited <= 0 {
		t.Errorf("BusyError.Waited = %v, want > 0", be.Waited)
	}

	// A context deadline bounds retries even when Options.Wait is zero.
	ctxDeadline, cancelDeadline := context.WithTimeout(context.Background(), 30*time.Millisecond)
	_, err = env.m.AcquireContext(ctxDeadline, path, Exclusive, Options{PollInterval: time.Millisecond})
	cancelDeadline()
	if !errors.Is(err, ErrBusy) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline error = %v, want ErrBusy and context.DeadlineExceeded", err)
	}

	// A pre-canceled context returns promptly before creating target files.
	freshPath := env.m.GlobalMaintenancePath()
	ctxCanceled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = env.m.AcquireContext(ctxCanceled, freshPath, Exclusive, Options{})
	if !errors.Is(err, ErrBusy) || !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled error = %v, want ErrBusy and context.Canceled", err)
	}
	if _, statErr := os.Lstat(freshPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("pre-canceled context touched lock path: %v", statErr)
	}

	// Cancellation while waiting returns promptly and preserves the holder.
	ctxDuring, cancelDuring := context.WithCancel(context.Background())
	env.m.flockFn = func(fd int, how int) error {
		cancelDuring()
		return syscall.EWOULDBLOCK
	}
	_, err = env.m.AcquireContext(ctxDuring, freshPath, Exclusive, Options{
		Wait:         time.Second,
		PollInterval: time.Second,
	})
	env.m.flockFn = syscall.Flock
	cancelDuring()
	if !errors.Is(err, ErrBusy) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel-during-wait error = %v, want ErrBusy and context.Canceled", err)
	}
	if _, err := env.m.Acquire(path, Exclusive, Options{}); !errors.Is(err, ErrBusy) {
		t.Errorf("holder lost after canceled wait: %v", err)
	}

	releaseT(t, holder)
	holder = nil

	// After release, a bounded retry succeeds.
	okCtx, cancelOK := context.WithTimeout(context.Background(), time.Second)
	defer cancelOK()
	l, err := env.m.AcquireContext(okCtx, path, Exclusive, Options{Wait: time.Second, PollInterval: time.Millisecond})
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	releaseT(t, l)
}

func TestUnsafePathsAndObjectsRejected(t *testing.T) {
	env := newTestEnv(t)

	// Pacman's sentinel path is rejected and never created.
	for _, dbLock := range []string{
		filepath.Join(env.m.CacheDir(), "db.lck"),
		filepath.Join(env.m.StateDir(), "locks", "db.lck"),
		"/var/lib/pacman/db.lck",
	} {
		if _, err := env.m.Acquire(dbLock, Exclusive, Options{}); !errors.Is(err, ErrUnavailable) || !errors.Is(err, ErrInvalidPath) {
			t.Errorf("Acquire(%q) error = %v, want ErrUnavailable/ErrInvalidPath", dbLock, err)
		}
		if _, err := os.Lstat(dbLock); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("db.lck path %q was touched: %v", dbLock, err)
		}
	}

	outside := filepath.Join(env.root, "outside.lock")
	if _, err := env.m.Acquire(outside, Exclusive, Options{}); !errors.Is(err, ErrUnavailable) || !errors.Is(err, ErrInvalidPath) {
		t.Errorf("outside path error = %v, want ErrUnavailable/ErrInvalidPath", err)
	}
	if _, err := os.Lstat(outside); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("outside lock path was touched: %v", err)
	}
	if _, err := env.m.Acquire("relative.lock", Exclusive, Options{}); !errors.Is(err, ErrUnavailable) || !errors.Is(err, ErrInvalidPath) {
		t.Errorf("relative path error = %v, want ErrUnavailable/ErrInvalidPath", err)
	}
	if _, err := env.m.Acquire(env.m.StateDir()+"/locks/../locks/u.lock", Exclusive, Options{}); !errors.Is(err, ErrUnavailable) || !errors.Is(err, ErrInvalidPath) {
		t.Errorf("unclean path error = %v, want ErrUnavailable/ErrInvalidPath", err)
	}

	// Create private parent directories for object-safety tests.
	base := mustAcquire(t, env.m, env.m.StateLockPath(), Exclusive, Options{})
	releaseT(t, base)
	resPath, err := env.m.CacheResourcePath(ResourceEntry, "prep")
	if err != nil {
		t.Fatalf("CacheResourcePath: %v", err)
	}
	resBase := mustAcquire(t, env.m, resPath, Exclusive, Options{})
	releaseT(t, resBase)

	// Symlink lock file: O_NOFOLLOW must reject without touching the target.
	target := filepath.Join(env.root, "symlink-target")
	if err := os.WriteFile(target, []byte("keep-me"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	linkPath := filepath.Join(env.m.CacheDir(), "locks", "symlink.lock")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatalf("symlink lock: %v", err)
	}
	_, err = env.m.Acquire(linkPath, Exclusive, Options{})
	if !errors.Is(err, ErrUnavailable) {
		t.Errorf("symlink lock error = %v, want ErrUnavailable", err)
	}
	if !errors.Is(err, syscall.ELOOP) {
		t.Errorf("symlink lock error = %v, want ELOOP in chain", err)
	}
	if data, readErr := os.ReadFile(target); readErr != nil || string(data) != "keep-me" {
		t.Errorf("symlink target modified: data=%q err=%v", data, readErr)
	}
	if li, statErr := os.Lstat(linkPath); statErr != nil || li.Mode()&os.ModeSymlink == 0 {
		t.Errorf("symlink lock entry changed: info=%v err=%v", li, statErr)
	}

	// Directory at lock path.
	dirPath := filepath.Join(env.m.CacheDir(), "locks", "directory.lock")
	if err := os.Mkdir(dirPath, 0o700); err != nil {
		t.Fatalf("mkdir lock path: %v", err)
	}
	if _, err := env.m.Acquire(dirPath, Exclusive, Options{}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("directory lock error = %v, want ErrUnavailable", err)
	}
	if _, err := os.Lstat(dirPath); err != nil {
		t.Errorf("directory lock entry was removed: %v", err)
	}

	// FIFO at lock path.
	fifoPath := filepath.Join(env.m.CacheDir(), "locks", "fifo.lock")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if _, err := env.m.Acquire(fifoPath, Exclusive, Options{}); !errors.Is(err, ErrUnavailable) || !errors.Is(err, ErrUnsafe) {
		t.Errorf("fifo lock error = %v, want ErrUnavailable/ErrUnsafe", err)
	}
	if fi, err := os.Lstat(fifoPath); err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
		t.Errorf("fifo lock entry changed: info=%v err=%v", fi, err)
	}

	// Wrong mode on existing lock file: reject without chmod/removal.
	modePath := filepath.Join(env.m.CacheDir(), "locks", "mode.lock")
	if err := os.WriteFile(modePath, nil, 0o600); err != nil {
		t.Fatalf("write mode lock: %v", err)
	}
	if err := os.Chmod(modePath, 0o666); err != nil {
		t.Fatalf("chmod mode lock: %v", err)
	}
	if _, err := env.m.Acquire(modePath, Exclusive, Options{}); !errors.Is(err, ErrUnavailable) || !errors.Is(err, ErrUnsafe) {
		t.Errorf("wrong-mode lock error = %v, want ErrUnavailable/ErrUnsafe", err)
	}
	if mi, err := os.Lstat(modePath); err != nil || mi.Mode().Perm() != 0o666 {
		t.Errorf("wrong-mode lock file changed: info=%v err=%v", mi, err)
	}

	// Group/world-writable parent directory is refused.
	env2 := newTestEnv(t)
	statePath := env2.m.StateLockPath()
	p := mustAcquire(t, env2.m, statePath, Exclusive, Options{})
	releaseT(t, p)
	locksDir := filepath.Dir(statePath)
	if err := os.Chmod(locksDir, 0o770); err != nil {
		t.Fatalf("chmod locks dir: %v", err)
	}
	defer func() { _ = os.Chmod(locksDir, 0o700) }()
	if _, err := env2.m.Acquire(statePath, Exclusive, Options{}); !errors.Is(err, ErrUnavailable) || !errors.Is(err, ErrUnsafe) {
		t.Errorf("writable parent error = %v, want ErrUnavailable/ErrUnsafe", err)
	}
	if _, err := os.Lstat(statePath); err != nil {
		t.Errorf("state lock removed on parent failure: %v", err)
	}
}

func TestOrderingValidationAndOrderedAcquisition(t *testing.T) {
	env := newTestEnv(t)
	dbDir := filepath.Join(env.root, "vardb")
	if err := os.Mkdir(dbDir, 0o700); err != nil {
		t.Fatalf("mkdir dbDir: %v", err)
	}
	global := env.m.GlobalMaintenancePath()
	state := env.m.StateLockPath()
	resource, err := env.m.CacheResourcePath(ResourceEntry, "ordered")
	if err != nil {
		t.Fatalf("CacheResourcePath: %v", err)
	}
	source, err := env.m.SourceRefreshPath("aur")
	if err != nil {
		t.Fatalf("SourceRefreshPath: %v", err)
	}
	build, err := env.m.BuildGatePath("ordered-pkg")
	if err != nil {
		t.Fatalf("BuildGatePath: %v", err)
	}
	txn, err := env.m.TransactionGatePath(dbDir)
	if err != nil {
		t.Fatalf("TransactionGatePath: %v", err)
	}

	req := func(c Class, m Mode, p string) LockRequest {
		return LockRequest{Class: c, Mode: m, Path: p}
	}
	valid := []struct {
		name string
		reqs []LockRequest
	}{
		{"build", []LockRequest{req(ClassBuild, Exclusive, build)}},
		{"txn", []LockRequest{req(ClassTransaction, Exclusive, txn)}},
		{"txn-global", []LockRequest{req(ClassTransaction, Exclusive, txn), req(ClassCacheMaintenance, Shared, global)}},
		{"txn-global-state", []LockRequest{req(ClassTransaction, Exclusive, txn), req(ClassCacheMaintenance, Shared, global), req(ClassState, Exclusive, state)}},
		{"exclusive-global-with-inner", []LockRequest{req(ClassCacheMaintenance, Exclusive, global), req(ClassState, Exclusive, state)}},
		{"shared-inner", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassState, Shared, state)}},
		{"global-exclusive", []LockRequest{req(ClassCacheMaintenance, Exclusive, global)}},
		{"global-shared", []LockRequest{req(ClassCacheMaintenance, Shared, global)}},
		{"global-state", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassState, Exclusive, state)}},
		{"global-resource", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassCacheResource, Exclusive, resource)}},
	}
	for _, tc := range valid {
		if err := ValidateOrder(tc.reqs); err != nil {
			t.Errorf("ValidateOrder(%s) = %v, want nil", tc.name, err)
		}
	}

	invalid := []struct {
		name string
		reqs []LockRequest
	}{
		{"empty", nil},
		{"inner-state-first", []LockRequest{req(ClassState, Exclusive, state)}},
		{"inner-resource-first", []LockRequest{req(ClassCacheResource, Exclusive, resource)}},
		{"two-inners", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassState, Exclusive, state), req(ClassCacheResource, Exclusive, resource)}},
		{"global-source", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassSourceRefresh, Exclusive, source)}},
		{"txn-then-state", []LockRequest{req(ClassTransaction, Exclusive, txn), req(ClassState, Exclusive, state)}},
		{"txn-then-exclusive-global", []LockRequest{req(ClassTransaction, Exclusive, txn), req(ClassCacheMaintenance, Exclusive, global)}},
		{"txn-two-inners", []LockRequest{req(ClassTransaction, Exclusive, txn), req(ClassCacheMaintenance, Shared, global), req(ClassState, Exclusive, state), req(ClassCacheResource, Exclusive, resource)}},
		{"build-nested", []LockRequest{req(ClassBuild, Exclusive, build), req(ClassCacheMaintenance, Shared, global)}},
		{"build-txn", []LockRequest{req(ClassBuild, Exclusive, build), req(ClassTransaction, Exclusive, txn)}},
		{"global-then-build", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassBuild, Exclusive, build)}},
		{"global-then-txn", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassTransaction, Exclusive, txn)}},
		{"shared-resource", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassCacheResource, Shared, resource)}},
		{"shared-txn", []LockRequest{req(ClassTransaction, Shared, txn)}},
		{"shared-build", []LockRequest{req(ClassBuild, Shared, build)}},
		{"duplicate-path", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassState, Exclusive, global)}},
		{"unknown-class", []LockRequest{req(Class(999), Exclusive, state)}},
		{"invalid-mode", []LockRequest{req(ClassCacheMaintenance, Mode(0), global)}},
		{"empty-path", []LockRequest{req(ClassState, Exclusive, "")}},
	}
	for _, tc := range invalid {
		err := ValidateOrder(tc.reqs)
		if !errors.Is(err, ErrOrdering) {
			t.Errorf("ValidateOrder(%s) = %v, want ErrOrdering", tc.name, err)
		}
	}

	// Invalid order fails before creating any directories or lock files.
	envOrder := newTestEnv(t)
	_, err = envOrder.m.AcquireOrdered(context.Background(),
		LockRequest{Class: ClassState, Mode: Exclusive, Path: envOrder.m.StateLockPath()})
	if !errors.Is(err, ErrOrdering) {
		t.Fatalf("AcquireOrdered invalid error = %v, want ErrOrdering", err)
	}
	if _, statErr := os.Lstat(envOrder.m.StateDir()); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("invalid ordered acquisition touched StateDir: %v", statErr)
	}

	// Successful ordered acquisition holds both locks and releases them.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	set, err := env.m.AcquireOrdered(ctx,
		req(ClassCacheMaintenance, Shared, global),
		req(ClassState, Exclusive, state),
	)
	if err != nil {
		t.Fatalf("AcquireOrdered: %v", err)
	}
	if set.Len() != 2 {
		t.Errorf("LockSet.Len = %d, want 2", set.Len())
	}
	for _, p := range []string{global, state} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("expected lock file %q: %v", p, err)
		}
	}
	if _, err := env.m.Acquire(state, Exclusive, Options{}); !errors.Is(err, ErrBusy) {
		t.Errorf("state lock not held by ordered set: %v", err)
	}
	if err := set.Release(); err != nil {
		t.Fatalf("LockSet.Release: %v", err)
	}
	if err := set.Release(); err != nil {
		t.Fatalf("second LockSet.Release: %v", err)
	}
	for _, p := range []string{global, state} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("lock file %q unlinked by release: %v", p, err)
		}
	}
	after, err := env.m.Acquire(state, Exclusive, Options{})
	if err != nil {
		t.Fatalf("acquire state after set release: %v", err)
	}
	releaseT(t, after)

	// Failure of a later acquisition rolls back earlier locks.
	preheld := mustAcquire(t, env.m, state, Exclusive, Options{})
	defer releaseT(t, preheld)
	_, err = env.m.AcquireOrdered(context.Background(),
		req(ClassCacheMaintenance, Shared, global),
		req(ClassState, Exclusive, state),
	)
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("AcquireOrdered rollback error = %v, want ErrBusy", err)
	}
	globalEx, err := env.m.Acquire(global, Exclusive, Options{})
	if err != nil {
		t.Fatalf("global maintenance lock leaked after rollback: %v", err)
	}
	releaseT(t, globalEx)
}

func TestConcurrentOrderedAcquisitionDeadlockFree(t *testing.T) {
	env := newTestEnv(t)
	dbDir := filepath.Join(env.root, "vardb")
	if err := os.Mkdir(dbDir, 0o700); err != nil {
		t.Fatalf("mkdir dbDir: %v", err)
	}
	global := env.m.GlobalMaintenancePath()
	state := env.m.StateLockPath()
	resource, err := env.m.CacheResourcePath(ResourceEntry, "concurrent")
	if err != nil {
		t.Fatalf("CacheResourcePath: %v", err)
	}
	build, err := env.m.BuildGatePath("concurrent-pkg")
	if err != nil {
		t.Fatalf("BuildGatePath: %v", err)
	}
	txn, err := env.m.TransactionGatePath(dbDir)
	if err != nil {
		t.Fatalf("TransactionGatePath: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	start := make(chan struct{})
	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	reqs := func(items ...LockRequest) []LockRequest { return items }

	worker := func(name string, iterations int, makeReqs func() []LockRequest) {
		defer wg.Done()
		<-start
		for i := 0; i < iterations; i++ {
			if err := ctx.Err(); err != nil {
				errCh <- fmt.Errorf("%s iteration %d: context ended: %w", name, i, err)
				return
			}
			reqList := makeReqs()
			for j := range reqList {
				reqList[j].Options = Options{Wait: 2 * time.Second, PollInterval: time.Millisecond}
			}
			set, err := env.m.AcquireOrdered(ctx, reqList...)
			if err != nil {
				errCh <- fmt.Errorf("%s iteration %d: acquire: %w", name, i, err)
				return
			}
			runtime.Gosched()
			if err := set.Release(); err != nil {
				errCh <- fmt.Errorf("%s iteration %d: release: %w", name, i, err)
				return
			}
		}
	}

	wg.Add(6)
	go worker("reader-state-1", 25, func() []LockRequest {
		return reqs(
			LockRequest{Class: ClassCacheMaintenance, Mode: Shared, Path: global},
			LockRequest{Class: ClassState, Mode: Exclusive, Path: state},
		)
	})
	go worker("reader-state-2", 25, func() []LockRequest {
		return reqs(
			LockRequest{Class: ClassCacheMaintenance, Mode: Shared, Path: global},
			LockRequest{Class: ClassState, Mode: Exclusive, Path: state},
		)
	})
	go worker("reader-resource", 25, func() []LockRequest {
		return reqs(
			LockRequest{Class: ClassCacheMaintenance, Mode: Shared, Path: global},
			LockRequest{Class: ClassCacheResource, Mode: Exclusive, Path: resource},
		)
	})
	go worker("gc", 20, func() []LockRequest {
		return reqs(LockRequest{Class: ClassCacheMaintenance, Mode: Exclusive, Path: global})
	})
	go worker("txn-pair", 20, func() []LockRequest {
		return reqs(
			LockRequest{Class: ClassTransaction, Mode: Exclusive, Path: txn},
			LockRequest{Class: ClassCacheMaintenance, Mode: Shared, Path: global},
			LockRequest{Class: ClassState, Mode: Exclusive, Path: state},
		)
	})
	go worker("build", 20, func() []LockRequest {
		return reqs(LockRequest{Class: ClassBuild, Mode: Exclusive, Path: build})
	})
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}

	for _, p := range []string{global, state, resource, build, txn} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("lock file %q missing after concurrent run: %v", p, err)
		}
	}
}

func TestInjectedFlockErrors(t *testing.T) {
	env := newTestEnv(t)
	state := env.m.StateLockPath()

	// EINTR is retried transparently.
	calls := 0
	env.m.flockFn = func(fd int, how int) error {
		calls++
		if calls == 1 {
			return syscall.EINTR
		}
		return syscall.Flock(fd, how)
	}
	l, err := env.m.Acquire(state, Exclusive, Options{})
	if err != nil {
		t.Fatalf("EINTR acquire: %v", err)
	}
	if calls != 2 {
		t.Errorf("flock calls = %d, want 2 after one EINTR", calls)
	}
	releaseT(t, l)
	env.m.flockFn = syscall.Flock

	// Unsupported lock errors fail closed as unavailable and never bypass.
	env2 := newTestEnv(t)
	global := env2.m.GlobalMaintenancePath()
	for _, errno := range []syscall.Errno{syscall.ENOLCK, syscall.EOPNOTSUPP} {
		env2.m.flockFn = func(fd int, how int) error { return errno }
		_, err := env2.m.Acquire(global, Exclusive, Options{})
		if !errors.Is(err, ErrUnavailable) || !errors.Is(err, errno) {
			t.Errorf("errno %v error = %v, want ErrUnavailable and %v", errno, err, errno)
		}
		if _, statErr := os.Lstat(global); statErr != nil {
			t.Errorf("lock file missing after unavailable failure: %v", statErr)
		}
	}

	// EWOULDBLOCK retries within the bounded wait and returns busy.
	env3 := newTestEnv(t)
	path := env3.m.StateLockPath()
	attempts := 0
	env3.m.flockFn = func(fd int, how int) error {
		attempts++
		return syscall.EWOULDBLOCK
	}
	_, err = env3.m.Acquire(path, Exclusive, Options{
		Wait:         20 * time.Millisecond,
		PollInterval: time.Millisecond,
	})
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("EWOULDBLOCK bounded wait error = %v, want ErrBusy", err)
	}
	if attempts < 2 {
		t.Errorf("EWOULDBLOCK attempts = %d, want retries", attempts)
	}
}

func TestAcquireNilContextAndInvalidMode(t *testing.T) {
	env := newTestEnv(t)
	if _, err := env.m.AcquireContext(nil, env.m.StateLockPath(), Exclusive, Options{}); err == nil {
		t.Error("AcquireContext(nil) succeeded, want error")
	}
	if _, err := env.m.AcquireOrdered(nil, LockRequest{Class: ClassCacheMaintenance, Mode: Shared, Path: env.m.GlobalMaintenancePath()}); err == nil {
		t.Error("AcquireOrdered(nil) succeeded, want error")
	}
	if _, err := env.m.Acquire(env.m.StateLockPath(), Mode(0), Options{}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("invalid mode error = %v, want ErrUnavailable", err)
	}
}
