package locks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func mkdirPrivate(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("MkdirAll(%q): %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("Chmod(%q, 0700): %v", path, err)
	}
}

func writePrivateFile(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, nil, mode); err != nil {
		t.Fatalf("WriteFile(%q): %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("Chmod(%q, %04o): %v", path, mode, err)
	}
}

func mustLstat(t *testing.T, path string) os.FileInfo {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat(%q): %v", path, err)
	}
	return info
}

func assertLockAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("lock path %q exists or unexpected error: %v", path, err)
	}
}

func assertPathAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("path %q was created: %v", path, err)
	}
}

func assertUnsafeUnavailable(t *testing.T, err error, what string) {
	t.Helper()
	if !errors.Is(err, ErrUnavailable) || !errors.Is(err, ErrUnsafe) {
		t.Errorf("%s error = %v, want ErrUnavailable and ErrUnsafe", what, err)
	}
}

func fdAccessMode(t *testing.T, fd uintptr) int {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("fdinfo access-mode inspection is Linux-only")
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
	if err != nil {
		t.Skipf("cannot read fdinfo: %v", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "flags:") {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(line, "flags:"))
		flags, err := strconv.ParseUint(val, 8, 32)
		if err != nil {
			t.Fatalf("parse fdinfo flags %q: %v", val, err)
		}
		return int(flags) & syscall.O_ACCMODE
	}
	t.Fatalf("fdinfo missing flags line: %q", string(data))
	return -1
}

func TestNewRootsValidationAndNoIO(t *testing.T) {
	bad := []struct {
		name         string
		cache, state string
	}{
		{"empty-cache", "", "/tmp/state"},
		{"relative-cache", "relative/cache", "/tmp/state"},
		{"root-cache", "/", "/tmp/state"},
		{"nul-cache", "/tmp/ca\x00che", "/tmp/state"},
		{"empty-state", "/tmp/cache", ""},
		{"relative-state", "/tmp/cache", "relative/state"},
		{"root-state", "/tmp/cache", "/"},
		{"nul-state", "/tmp/cache", "/tmp/sta\x00te"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewRoots(tc.cache, tc.state); !errors.Is(err, ErrInvalidPath) {
				t.Errorf("NewRoots(%q, %q) error = %v, want ErrInvalidPath", tc.cache, tc.state, err)
			}
		})
	}

	base := t.TempDir()
	cache := filepath.Join(base, "cache-v1")
	state := filepath.Join(base, "state-v1")
	m, err := NewRoots(cache, state)
	if err != nil {
		t.Fatalf("NewRoots: %v", err)
	}
	if got := m.CacheDir(); got != cache {
		t.Errorf("CacheDir = %q, want %q", got, cache)
	}
	if got := m.StateDir(); got != state {
		t.Errorf("StateDir = %q, want %q", got, state)
	}
	if got, want := m.GlobalMaintenancePath(), filepath.Join(cache, ".lock"); got != want {
		t.Errorf("GlobalMaintenancePath = %q, want %q", got, want)
	}
	if got, want := m.StateLockPath(), filepath.Join(state, "locks", "state.lock"); got != want {
		t.Errorf("StateLockPath = %q, want %q", got, want)
	}
	// NewRoots and path helpers must not touch the filesystem.
	assertPathAbsent(t, cache)
	assertPathAbsent(t, state)

	m2, err := NewRoots(cache+string(filepath.Separator), state)
	if err != nil {
		t.Fatalf("NewRoots trailing slash: %v", err)
	}
	if got := m2.CacheDir(); got != cache {
		t.Errorf("cleaned CacheDir = %q, want %q", got, cache)
	}
}

func TestAcquireExistingAbsentAndNoCreate(t *testing.T) {
	t.Run("missing-root", func(t *testing.T) {
		env := newTestEnv(t)
		l, err := env.m.AcquireExisting(env.m.GlobalMaintenancePath(), Shared, Options{Purpose: "absent-root"})
		if l != nil {
			t.Fatalf("AcquireExisting returned lock %v for absent root", l.Path())
		}
		if err == nil || !errors.Is(err, ErrAbsent) {
			t.Fatalf("AcquireExisting error = %v, want ErrAbsent", err)
		}
		if errors.Is(err, ErrUnavailable) {
			t.Errorf("absent lock reported as unavailable: %v", err)
		}
		assertPathAbsent(t, env.m.CacheDir())
		assertPathAbsent(t, filepath.Join(env.cacheHome, "pscku"))
		assertPathAbsent(t, env.cacheHome)
	})

	t.Run("missing-lock-in-existing-root", func(t *testing.T) {
		env := newTestEnv(t)
		mkdirPrivate(t, env.m.CacheDir())
		mkdirPrivate(t, env.m.StateDir())

		for _, mode := range []Mode{Shared, Exclusive} {
			l, err := env.m.AcquireExisting(env.m.GlobalMaintenancePath(), mode, Options{})
			if l != nil || !errors.Is(err, ErrAbsent) {
				t.Errorf("AcquireExisting(.lock, %s) = (%v, %v), want (nil, ErrAbsent)", mode, l, err)
			}
		}
		assertLockAbsent(t, env.m.GlobalMaintenancePath())
		assertPathAbsent(t, filepath.Join(env.m.CacheDir(), "locks"))

		locksDir := filepath.Join(env.m.CacheDir(), "locks")
		mkdirPrivate(t, locksDir)
		res, err := env.m.CacheResourcePath(ResourceEntry, "missing")
		if err != nil {
			t.Fatalf("CacheResourcePath: %v", err)
		}
		for _, mode := range []Mode{Shared, Exclusive} {
			l, err := env.m.AcquireExisting(res, mode, Options{Purpose: "missing-resource"})
			if l != nil || !errors.Is(err, ErrAbsent) {
				t.Errorf("AcquireExisting(resource, %s) = (%v, %v), want (nil, ErrAbsent)", mode, l, err)
			}
		}
		assertLockAbsent(t, res)

		l, err := env.m.AcquireExisting(env.m.StateLockPath(), Exclusive, Options{})
		if l != nil || !errors.Is(err, ErrAbsent) {
			t.Errorf("AcquireExisting(state, exclusive) = (%v, %v), want (nil, ErrAbsent)", l, err)
		}
		assertPathAbsent(t, filepath.Join(env.m.StateDir(), "locks"))
		assertLockAbsent(t, env.m.StateLockPath())

		_, relErr := env.m.AcquireExisting("relative.lock", Shared, Options{})
		if !errors.Is(relErr, ErrUnavailable) || !errors.Is(relErr, ErrInvalidPath) || errors.Is(relErr, ErrAbsent) {
			t.Errorf("relative path error = %v, want ErrUnavailable/ErrInvalidPath and not ErrAbsent", relErr)
		}
	})
}

func TestAcquireExistingSharedReadOnlyAndSemantics(t *testing.T) {
	env := newTestEnv(t)
	mkdirPrivate(t, env.m.CacheDir())
	mkdirPrivate(t, filepath.Join(env.m.CacheDir(), "locks"))
	path, err := env.m.CacheResourcePath(ResourceEntry, "ro")
	if err != nil {
		t.Fatalf("CacheResourcePath: %v", err)
	}
	writePrivateFile(t, path, 0o600)
	before := mustLstat(t, path)
	stBefore := before.Sys().(*syscall.Stat_t)

	l1, err := env.m.AcquireExisting(path, Shared, Options{Purpose: "read"})
	if err != nil {
		t.Fatalf("AcquireExisting shared: %v", err)
	}
	if l1.Mode() != Shared || l1.Path() != path || l1.Purpose() != "read" {
		t.Errorf("lock metadata = (%s, %q, %q)", l1.Mode(), l1.Path(), l1.Purpose())
	}
	if got := fdAccessMode(t, l1.file.Fd()); got != syscall.O_RDONLY {
		t.Errorf("shared existing lock access mode = %#x, want O_RDONLY (%#x)", got, syscall.O_RDONLY)
	}

	l2, err := env.m.AcquireExisting(path, Shared, Options{})
	if err != nil {
		t.Fatalf("second shared AcquireExisting: %v", err)
	}
	if _, err := env.m.AcquireExisting(path, Exclusive, Options{}); !errors.Is(err, ErrBusy) {
		t.Errorf("exclusive existing lock while shared held = %v, want ErrBusy", err)
	}
	releaseT(t, l2)
	releaseT(t, l1)

	ex, err := env.m.AcquireExisting(path, Exclusive, Options{})
	if err != nil {
		t.Fatalf("AcquireExisting exclusive: %v", err)
	}
	if got := fdAccessMode(t, ex.file.Fd()); got != syscall.O_RDWR {
		t.Errorf("exclusive existing lock access mode = %#x, want O_RDWR (%#x)", got, syscall.O_RDWR)
	}
	if _, err := env.m.AcquireExisting(path, Shared, Options{}); !errors.Is(err, ErrBusy) {
		t.Errorf("shared existing lock while exclusive held = %v, want ErrBusy", err)
	}
	if _, err := env.m.AcquireExisting(path, Exclusive, Options{}); !errors.Is(err, ErrBusy) {
		t.Errorf("exclusive existing lock while exclusive held = %v, want ErrBusy", err)
	}
	releaseT(t, ex)

	after := mustLstat(t, path)
	stAfter := after.Sys().(*syscall.Stat_t)
	if stAfter.Ino != stBefore.Ino {
		t.Errorf("existing lock inode changed: %d -> %d", stBefore.Ino, stAfter.Ino)
	}
	if perm := after.Mode().Perm(); perm != 0o600 {
		t.Errorf("existing lock mode changed to %04o, want 0600", perm)
	}
	if after.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		t.Errorf("existing lock gained special bits: %v", after.Mode())
	}
}

func TestAcquireExistingRejectsUnsafeLocks(t *testing.T) {
	env := newTestEnv(t)
	mkdirPrivate(t, env.m.CacheDir())
	mkdirPrivate(t, filepath.Join(env.m.CacheDir(), "locks"))
	locksDir := filepath.Join(env.m.CacheDir(), "locks")

	assertRejected := func(t *testing.T, path string) {
		t.Helper()
		before := mustLstat(t, path)
		stBefore := before.Sys().(*syscall.Stat_t)
		for _, mode := range []Mode{Shared, Exclusive} {
			start := time.Now()
			l, err := env.m.AcquireExisting(path, mode, Options{})
			elapsed := time.Since(start)
			if l != nil {
				t.Errorf("AcquireExisting(%s) returned lock %v, want error", mode, l.Path())
			}
			assertUnsafeUnavailable(t, err, fmt.Sprintf("AcquireExisting(%s, %q)", mode, path))
			if elapsed > time.Second {
				t.Errorf("AcquireExisting(%s, %q) took %s; likely blocked on unsafe object", mode, path, elapsed)
			}
		}
		after := mustLstat(t, path)
		stAfter := after.Sys().(*syscall.Stat_t)
		if stAfter.Ino != stBefore.Ino {
			t.Errorf("unsafe lock inode changed: %d -> %d", stBefore.Ino, stAfter.Ino)
		}
		if after.Mode() != before.Mode() {
			t.Errorf("unsafe lock mode changed: %v -> %v", before.Mode(), after.Mode())
		}
		if after.Sys().(*syscall.Stat_t).Nlink != stBefore.Nlink {
			t.Errorf("unsafe lock link count changed: %d -> %d", stBefore.Nlink, stAfter.Nlink)
		}
	}

	t.Run("wrong-mode-0644", func(t *testing.T) {
		p := filepath.Join(locksDir, "wrong-mode.lock")
		writePrivateFile(t, p, 0o644)
		assertRejected(t, p)
	})

	t.Run("wrong-mode-0400", func(t *testing.T) {
		p := filepath.Join(locksDir, "readonly-mode.lock")
		writePrivateFile(t, p, 0o400)
		assertRejected(t, p)
	})

	for _, tc := range []struct {
		name string
		bit  os.FileMode
	}{
		{"setuid", os.ModeSetuid},
		{"setgid", os.ModeSetgid},
		{"sticky", os.ModeSticky},
	} {
		t.Run("special-"+tc.name, func(t *testing.T) {
			p := filepath.Join(locksDir, "special-"+tc.name+".lock")
			writePrivateFile(t, p, 0o600)
			if err := os.Chmod(p, 0o600|tc.bit); err != nil {
				t.Skipf("filesystem cannot set %s bit: %v", tc.name, err)
			}
			info := mustLstat(t, p)
			if info.Mode()&tc.bit == 0 {
				t.Skipf("filesystem stripped %s bit", tc.name)
			}
			assertRejected(t, p)
		})
	}

	t.Run("hardlink", func(t *testing.T) {
		p := filepath.Join(locksDir, "hardlink.lock")
		writePrivateFile(t, p, 0o600)
		if err := os.Link(p, p+".second"); err != nil {
			t.Fatalf("os.Link: %v", err)
		}
		assertRejected(t, p)
	})

	t.Run("symlink", func(t *testing.T) {
		target := filepath.Join(env.root, "symlink-target")
		writePrivateFile(t, target, 0o600)
		p := filepath.Join(locksDir, "symlink.lock")
		if err := os.Symlink(target, p); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		assertRejected(t, p)
		targetInfo := mustLstat(t, target)
		if targetInfo.Mode().Perm() != 0o600 {
			t.Errorf("symlink target mode changed to %04o", targetInfo.Mode().Perm())
		}
		if li := mustLstat(t, p); li.Mode()&os.ModeSymlink == 0 {
			t.Errorf("symlink lock was replaced: %v", li.Mode())
		}
	})

	t.Run("fifo", func(t *testing.T) {
		p := filepath.Join(locksDir, "fifo.lock")
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Fatalf("Mkfifo: %v", err)
		}
		assertRejected(t, p)
	})

	t.Run("directory", func(t *testing.T) {
		p := filepath.Join(locksDir, "dir.lock")
		mkdirPrivate(t, p)
		assertRejected(t, p)
	})
}

func TestAcquireExistingRejectsUnsafeRootsAndParents(t *testing.T) {
	base := t.TempDir()
	stateRoot := filepath.Join(base, "state-v1")
	mkdirPrivate(t, stateRoot)

	t.Run("root-not-0700", func(t *testing.T) {
		root := filepath.Join(base, "cache-0755")
		mkdirPrivate(t, root)
		if err := os.Chmod(root, 0o755); err != nil {
			t.Fatalf("chmod root: %v", err)
		}
		m, err := NewRoots(root, stateRoot)
		if err != nil {
			t.Fatalf("NewRoots: %v", err)
		}
		p := filepath.Join(root, ".lock")
		l, err := m.AcquireExisting(p, Shared, Options{})
		if l != nil {
			t.Errorf("unexpected lock %v", l.Path())
		}
		assertUnsafeUnavailable(t, err, "AcquireExisting root 0755")
		assertLockAbsent(t, p)
		{
			_, aerr := m.AcquireInExistingRoot(p, Exclusive, Options{})
			assertUnsafeUnavailable(t, aerr, "AcquireInExistingRoot root 0755")
		}
		assertLockAbsent(t, p)
	})

	t.Run("parent-not-0700", func(t *testing.T) {
		root := filepath.Join(base, "cache-parent-0755")
		mkdirPrivate(t, root)
		locksDir := filepath.Join(root, "locks")
		if err := os.Mkdir(locksDir, 0o755); err != nil {
			t.Fatalf("mkdir locks dir: %v", err)
		}
		if err := os.Chmod(locksDir, 0o755); err != nil {
			t.Fatalf("chmod locks dir: %v", err)
		}
		p := filepath.Join(locksDir, "entry.lock")
		writePrivateFile(t, p, 0o600)
		before := mustLstat(t, p)
		m, err := NewRoots(root, stateRoot)
		if err != nil {
			t.Fatalf("NewRoots: %v", err)
		}
		for _, mode := range []Mode{Shared, Exclusive} {
			{
				_, aerr := m.AcquireExisting(p, mode, Options{})
				assertUnsafeUnavailable(t, aerr, "AcquireExisting parent 0755")
			}
		}
		{
			_, aerr := m.AcquireInExistingRoot(p, Exclusive, Options{})
			assertUnsafeUnavailable(t, aerr, "AcquireInExistingRoot parent 0755")
		}
		after := mustLstat(t, p)
		if after.Sys().(*syscall.Stat_t).Ino != before.Sys().(*syscall.Stat_t).Ino {
			t.Errorf("lock inode changed under unsafe parent")
		}
		if after.Mode().Perm() != 0o600 {
			t.Errorf("lock mode changed under unsafe parent: %04o", after.Mode().Perm())
		}
	})

	t.Run("root-symlink", func(t *testing.T) {
		realRoot := filepath.Join(base, "real-root")
		mkdirPrivate(t, realRoot)
		linkRoot := filepath.Join(base, "link-root")
		if err := os.Symlink(realRoot, linkRoot); err != nil {
			t.Fatalf("symlink root: %v", err)
		}
		m, err := NewRoots(linkRoot, stateRoot)
		if err != nil {
			t.Fatalf("NewRoots: %v", err)
		}
		p := filepath.Join(linkRoot, ".lock")
		{
			_, aerr := m.AcquireExisting(p, Shared, Options{})
			assertUnsafeUnavailable(t, aerr, "AcquireExisting symlink root")
		}
		{
			_, aerr := m.AcquireInExistingRoot(p, Exclusive, Options{})
			assertUnsafeUnavailable(t, aerr, "AcquireInExistingRoot symlink root")
		}
		assertLockAbsent(t, p)
		assertLockAbsent(t, filepath.Join(realRoot, ".lock"))
	})

	t.Run("parent-symlink", func(t *testing.T) {
		root := filepath.Join(base, "cache-parent-symlink")
		mkdirPrivate(t, root)
		target := filepath.Join(base, "real-locks")
		mkdirPrivate(t, target)
		if err := os.Symlink(target, filepath.Join(root, "locks")); err != nil {
			t.Fatalf("symlink parent: %v", err)
		}
		p := filepath.Join(root, "locks", "entry.lock")
		m, err := NewRoots(root, stateRoot)
		if err != nil {
			t.Fatalf("NewRoots: %v", err)
		}
		{
			_, aerr := m.AcquireExisting(p, Shared, Options{})
			assertUnsafeUnavailable(t, aerr, "AcquireExisting symlink parent")
		}
		{
			_, aerr := m.AcquireInExistingRoot(p, Exclusive, Options{})
			assertUnsafeUnavailable(t, aerr, "AcquireInExistingRoot symlink parent")
		}
		assertLockAbsent(t, filepath.Join(target, "entry.lock"))
	})
}

func TestAcquireInExistingRootRequiresExistingPrivateDirs(t *testing.T) {
	base := t.TempDir()
	cacheRoot := filepath.Join(base, "cache", "pscku", "v1")
	stateRoot := filepath.Join(base, "state", "pscku", "v1")
	m, err := NewRoots(cacheRoot, stateRoot)
	if err != nil {
		t.Fatalf("NewRoots: %v", err)
	}

	// Missing root is never created.
	p := filepath.Join(cacheRoot, ".lock")
	if l, err := m.AcquireInExistingRoot(p, Exclusive, Options{}); l != nil {
		t.Fatalf("AcquireInExistingRoot returned lock for missing root: %v", l.Path())
	} else {
		assertUnsafeUnavailable(t, err, "AcquireInExistingRoot missing root")
	}
	assertPathAbsent(t, cacheRoot)
	assertPathAbsent(t, filepath.Join(base, "cache"))

	// Existing root but missing locks/ parent: only the lock file may be
	// created, so the missing parent is an error and is not created.
	mkdirPrivate(t, cacheRoot)
	res := filepath.Join(cacheRoot, "locks", "entry-missing-dir.lock")
	{
		_, aerr := m.AcquireInExistingRoot(res, Exclusive, Options{})
		assertUnsafeUnavailable(t, aerr, "AcquireInExistingRoot missing parent")
	}
	assertPathAbsent(t, filepath.Join(cacheRoot, "locks"))
	assertLockAbsent(t, res)

	// Existing non-private parent is rejected and not modified.
	locksDir := filepath.Join(cacheRoot, "locks")
	if err := os.Mkdir(locksDir, 0o755); err != nil {
		t.Fatalf("mkdir locks: %v", err)
	}
	if err := os.Chmod(locksDir, 0o755); err != nil {
		t.Fatalf("chmod locks: %v", err)
	}
	locksBefore := mustLstat(t, locksDir)
	{
		_, aerr := m.AcquireInExistingRoot(res, Exclusive, Options{})
		assertUnsafeUnavailable(t, aerr, "AcquireInExistingRoot parent 0755")
	}
	if l, err := m.AcquireInExistingRoot(res, Shared, Options{}); l != nil || err == nil {
		t.Errorf("shared AcquireInExistingRoot under 0755 parent = (%v, %v), want error", l, err)
	}
	assertLockAbsent(t, res)
	locksAfter := mustLstat(t, locksDir)
	if locksAfter.Mode() != locksBefore.Mode() || locksAfter.Sys().(*syscall.Stat_t).Ino != locksBefore.Sys().(*syscall.Stat_t).Ino {
		t.Errorf("unsafe lock parent was modified: mode %v -> %v", locksBefore.Mode(), locksAfter.Mode())
	}

	// State root follows the same existing-private-directory requirement.
	stateLock := filepath.Join(stateRoot, "locks", "state.lock")
	{
		_, aerr := m.AcquireInExistingRoot(stateLock, Exclusive, Options{})
		assertUnsafeUnavailable(t, aerr, "AcquireInExistingRoot missing state root")
	}
	assertPathAbsent(t, stateRoot)
}

func TestAcquireInExistingRootCreatesOnlyExactLock(t *testing.T) {
	base := t.TempDir()
	cacheRoot := filepath.Join(base, "cache", "pscku", "v1")
	stateRoot := filepath.Join(base, "state", "pscku", "v1")
	mkdirPrivate(t, cacheRoot)
	mkdirPrivate(t, filepath.Join(cacheRoot, "locks"))
	m, err := NewRoots(cacheRoot, stateRoot)
	if err != nil {
		t.Fatalf("NewRoots: %v", err)
	}
	locksDir := filepath.Join(cacheRoot, "locks")
	rootInfo := mustLstat(t, cacheRoot)
	locksInfo := mustLstat(t, locksDir)

	p := filepath.Join(locksDir, "entry-created.lock")
	oldUmask := syscall.Umask(0o777)
	l, err := m.AcquireInExistingRoot(p, Exclusive, Options{Purpose: "create-lock"})
	syscall.Umask(oldUmask)
	if err != nil {
		t.Fatalf("AcquireInExistingRoot create: %v", err)
	}
	if l.Purpose() != "create-lock" || l.Mode() != Exclusive || l.Path() != p {
		t.Errorf("lock metadata = (%q, %s, %q)", l.Purpose(), l.Mode(), l.Path())
	}
	info := mustLstat(t, p)
	st := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() {
		t.Errorf("created lock is not regular: %v", info.Mode())
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("created lock mode = %04o, want 0600 even under restrictive umask", perm)
	}
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		t.Errorf("created lock has special bits: %v", info.Mode())
	}
	if st.Nlink != 1 {
		t.Errorf("created lock nlink = %d, want 1", st.Nlink)
	}
	if int(st.Uid) != os.Geteuid() {
		t.Errorf("created lock uid = %d, want %d", st.Uid, os.Geteuid())
	}
	ino := st.Ino

	// Parent directories were neither modified nor created.
	rootAfter := mustLstat(t, cacheRoot)
	locksAfter := mustLstat(t, locksDir)
	if rootAfter.Mode() != rootInfo.Mode() || locksAfter.Mode() != locksInfo.Mode() {
		t.Errorf("parent directory modes changed: root %v->%v locks %v->%v", rootInfo.Mode(), rootAfter.Mode(), locksInfo.Mode(), locksAfter.Mode())
	}
	if rootAfter.Sys().(*syscall.Stat_t).Ino != rootInfo.Sys().(*syscall.Stat_t).Ino ||
		locksAfter.Sys().(*syscall.Stat_t).Ino != locksInfo.Sys().(*syscall.Stat_t).Ino {
		t.Errorf("parent directory inodes changed")
	}

	releaseT(t, l)
	afterRelease := mustLstat(t, p)
	if got := afterRelease.Sys().(*syscall.Stat_t).Ino; got != ino {
		t.Errorf("created lock inode changed after release: %d -> %d (must not unlink)", ino, got)
	}

	// The created lock is reusable through both APIs, preserving its inode.
	shared, err := m.AcquireExisting(p, Shared, Options{})
	if err != nil {
		t.Fatalf("AcquireExisting shared on created lock: %v", err)
	}
	if got := fdAccessMode(t, shared.file.Fd()); got != syscall.O_RDONLY {
		t.Errorf("shared created lock access mode = %#x, want O_RDONLY", got)
	}
	releaseT(t, shared)

	again, err := m.AcquireInExistingRoot(p, Exclusive, Options{})
	if err != nil {
		t.Fatalf("AcquireInExistingRoot existing valid lock: %v", err)
	}
	releaseT(t, again)
	if got := mustLstat(t, p).Sys().(*syscall.Stat_t).Ino; got != ino {
		t.Errorf("existing lock inode changed on reacquisition: %d -> %d", ino, got)
	}

	// Shared mode may create a missing lock too, with exact 0600 mode.
	pShared := filepath.Join(locksDir, "entry-created-shared.lock")
	oldUmask = syscall.Umask(0o777)
	ls, err := m.AcquireInExistingRoot(pShared, Shared, Options{})
	syscall.Umask(oldUmask)
	if err != nil {
		t.Fatalf("AcquireInExistingRoot shared create: %v", err)
	}
	releaseT(t, ls)
	si := mustLstat(t, pShared)
	if si.Mode().Perm() != 0o600 || !si.Mode().IsRegular() {
		t.Errorf("shared-created lock mode = %v, want regular 0600", si.Mode())
	}

	// Existing unsafe locks are rejected and never chmod'ed or replaced.
	t.Run("existing-wrong-mode-not-chmodded", func(t *testing.T) {
		p := filepath.Join(locksDir, "existing-0644.lock")
		writePrivateFile(t, p, 0o644)
		before := mustLstat(t, p)
		for _, mode := range []Mode{Exclusive, Shared} {
			l, err := m.AcquireInExistingRoot(p, mode, Options{})
			if l != nil {
				t.Errorf("unexpected lock for unsafe existing lock")
			}
			assertUnsafeUnavailable(t, err, fmt.Sprintf("AcquireInExistingRoot(%s)", mode))
		}
		after := mustLstat(t, p)
		if after.Mode() != before.Mode() {
			t.Errorf("existing unsafe lock mode modified: %v -> %v", before.Mode(), after.Mode())
		}
		if after.Sys().(*syscall.Stat_t).Ino != before.Sys().(*syscall.Stat_t).Ino {
			t.Errorf("existing unsafe lock inode replaced")
		}
	})

	t.Run("existing-symlink-not-replaced", func(t *testing.T) {
		target := filepath.Join(base, "create-symlink-target")
		writePrivateFile(t, target, 0o600)
		p := filepath.Join(locksDir, "existing-symlink.lock")
		if err := os.Symlink(target, p); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		before := mustLstat(t, p)
		{
			_, aerr := m.AcquireInExistingRoot(p, Exclusive, Options{})
			assertUnsafeUnavailable(t, aerr, "AcquireInExistingRoot symlink")
		}
		after := mustLstat(t, p)
		if after.Mode()&os.ModeSymlink == 0 || after.Sys().(*syscall.Stat_t).Ino != before.Sys().(*syscall.Stat_t).Ino {
			t.Errorf("symlink lock entry was replaced")
		}
		if ti := mustLstat(t, target); ti.Mode().Perm() != 0o600 {
			t.Errorf("symlink target mode changed to %04o", ti.Mode().Perm())
		}
	})
}

func TestAcquireExistingBoundedWaitWithInjectableSeams(t *testing.T) {
	env := newTestEnv(t)
	mkdirPrivate(t, env.m.CacheDir())
	mkdirPrivate(t, env.m.StateDir())
	mkdirPrivate(t, filepath.Join(env.m.StateDir(), "locks"))
	path := env.m.StateLockPath()
	writePrivateFile(t, path, 0o600)
	before := mustLstat(t, path)

	origNow, origSleep, origFlock := env.m.nowFn, env.m.sleepFn, env.m.flockFn
	defer func() {
		env.m.nowFn, env.m.sleepFn, env.m.flockFn = origNow, origSleep, origFlock
	}()

	now := time.Unix(1_700_000_000, 0)
	sleeps := 0
	var slept time.Duration
	attempts := 0
	env.m.nowFn = func() time.Time { return now }
	env.m.sleepFn = func(ctx context.Context, d time.Duration) error {
		sleeps++
		slept += d
		now = now.Add(d)
		return ctx.Err()
	}
	env.m.flockFn = func(fd int, how int) error {
		attempts++
		return syscall.EWOULDBLOCK
	}

	wallStart := time.Now()
	l, err := env.m.AcquireExisting(path, Exclusive, Options{
		Wait:         40 * time.Millisecond,
		PollInterval: 10 * time.Millisecond,
		Purpose:      "bounded-existing",
	})
	wallElapsed := time.Since(wallStart)
	if l != nil {
		t.Errorf("AcquireExisting returned lock under contention: %v", l.Path())
	}
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("bounded wait error = %v, want ErrBusy", err)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("bounded wait without context unexpectedly wrapped context error: %v", err)
	}
	var be *BusyError
	if !errors.As(err, &be) {
		t.Fatalf("error %v is not *BusyError", err)
	}
	if be.Waited != 40*time.Millisecond {
		t.Errorf("BusyError.Waited = %s, want 40ms from injected clock", be.Waited)
	}
	if be.Purpose != "bounded-existing" || be.Path != path || be.Mode != Exclusive {
		t.Errorf("BusyError metadata = %+v", be)
	}
	if sleeps != 4 || slept != 40*time.Millisecond {
		t.Errorf("sleep seam calls = %d total %s, want 4 / 40ms", sleeps, slept)
	}
	if attempts != 4 {
		t.Errorf("flock attempts = %d, want 4 bounded by wait", attempts)
	}
	if wallElapsed > 500*time.Millisecond {
		t.Errorf("bounded wait used real sleeping: wall elapsed %s", wallElapsed)
	}
	after := mustLstat(t, path)
	if after.Sys().(*syscall.Stat_t).Ino != before.Sys().(*syscall.Stat_t).Ino || after.Mode() != before.Mode() {
		t.Errorf("contended existing lock was modified or unlinked")
	}

	// Same bounded-wait behavior for AcquireInExistingRoot on an existing lock.
	now = time.Unix(1_700_000_000, 0)
	sleeps, attempts = 0, 0
	slept = 0
	l, err = env.m.AcquireInExistingRoot(path, Exclusive, Options{
		Wait:         30 * time.Millisecond,
		PollInterval: 10 * time.Millisecond,
	})
	if l != nil {
		t.Errorf("AcquireInExistingRoot returned lock under contention")
	}
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("AcquireInExistingRoot bounded wait error = %v, want ErrBusy", err)
	}
	if sleeps != 3 || slept != 30*time.Millisecond || attempts != 3 {
		t.Errorf("AcquireInExistingRoot wait: sleeps=%d slept=%s attempts=%d, want 3/30ms/3", sleeps, slept, attempts)
	}
	if got := mustLstat(t, path).Sys().(*syscall.Stat_t).Ino; got != before.Sys().(*syscall.Stat_t).Ino {
		t.Errorf("contended lock inode changed")
	}

	// Retry succeeds once contention clears without real sleeping.
	now = time.Unix(1_700_000_000, 0)
	sleeps, attempts = 0, 0
	slept = 0
	env.m.flockFn = func(fd int, how int) error {
		attempts++
		if attempts <= 2 {
			return syscall.EWOULDBLOCK
		}
		return nil
	}
	wallStart = time.Now()
	l, err = env.m.AcquireExisting(path, Shared, Options{
		Wait:         DefaultShortWait,
		PollInterval: 100 * time.Millisecond,
	})
	wallElapsed = time.Since(wallStart)
	if err != nil {
		t.Fatalf("AcquireExisting after contention cleared: %v", err)
	}
	if attempts != 3 || sleeps != 2 || slept != 200*time.Millisecond {
		t.Errorf("retry seam: attempts=%d sleeps=%d slept=%s, want 3/2/200ms", attempts, sleeps, slept)
	}
	if wallElapsed > 500*time.Millisecond {
		t.Errorf("bounded retry used real sleeping: wall elapsed %s", wallElapsed)
	}
	releaseT(t, l)
}

func TestValidateOrderUpdatedGrammar(t *testing.T) {
	global := "/cache/pscku/v1/.lock"
	state := "/state/pscku/v1/locks/state.lock"
	res := "/cache/pscku/v1/locks/entry-key.lock"
	source := "/cache/pscku/v1/locks/source-aur.lock"
	build := "/state/pscku/v1/locks/build-key.lock"
	txn := "/state/pscku/v1/locks/pacman-txn-key.lock"

	req := func(class Class, mode Mode, path string) LockRequest {
		return LockRequest{Class: class, Mode: mode, Path: path}
	}

	valid := []struct {
		name string
		reqs []LockRequest
	}{
		{"build", []LockRequest{req(ClassBuild, Exclusive, build)}},
		{"txn", []LockRequest{req(ClassTransaction, Exclusive, txn)}},
		{"txn-maint-shared", []LockRequest{req(ClassTransaction, Exclusive, txn), req(ClassCacheMaintenance, Shared, global)}},
		{"txn-maint-shared-resource", []LockRequest{req(ClassTransaction, Exclusive, txn), req(ClassCacheMaintenance, Shared, global), req(ClassCacheResource, Exclusive, res)}},
		{"txn-maint-shared-state-shared", []LockRequest{req(ClassTransaction, Exclusive, txn), req(ClassCacheMaintenance, Shared, global), req(ClassState, Shared, state)}},
		{"txn-maint-shared-state-exclusive", []LockRequest{req(ClassTransaction, Exclusive, txn), req(ClassCacheMaintenance, Shared, global), req(ClassState, Exclusive, state)}},
		{"source-alone", []LockRequest{req(ClassSourceRefresh, Exclusive, source)}},
		{"source-then-maint-exclusive", []LockRequest{req(ClassSourceRefresh, Exclusive, source), req(ClassCacheMaintenance, Exclusive, global)}},
		{"maint-shared", []LockRequest{req(ClassCacheMaintenance, Shared, global)}},
		{"maint-exclusive", []LockRequest{req(ClassCacheMaintenance, Exclusive, global)}},
		{"maint-shared-resource", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassCacheResource, Exclusive, res)}},
		{"maint-exclusive-resource", []LockRequest{req(ClassCacheMaintenance, Exclusive, global), req(ClassCacheResource, Exclusive, res)}},
		{"maint-shared-state-shared", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassState, Shared, state)}},
		{"maint-shared-state-exclusive", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassState, Exclusive, state)}},
		{"maint-exclusive-state-shared", []LockRequest{req(ClassCacheMaintenance, Exclusive, global), req(ClassState, Shared, state)}},
		{"maint-exclusive-state-exclusive", []LockRequest{req(ClassCacheMaintenance, Exclusive, global), req(ClassState, Exclusive, state)}},
	}
	for _, tc := range valid {
		t.Run("valid-"+tc.name, func(t *testing.T) {
			if err := ValidateOrder(tc.reqs); err != nil {
				t.Errorf("ValidateOrder(%s) = %v, want nil", tc.name, err)
			}
		})
	}

	invalid := []struct {
		name string
		reqs []LockRequest
	}{
		{"empty", nil},
		{"state-shared-alone", []LockRequest{req(ClassState, Shared, state)}},
		{"state-exclusive-alone", []LockRequest{req(ClassState, Exclusive, state)}},
		{"resource-alone", []LockRequest{req(ClassCacheResource, Exclusive, res)}},
		{"source-shared-alone", []LockRequest{req(ClassSourceRefresh, Shared, source)}},
		{"resource-shared-alone", []LockRequest{req(ClassCacheResource, Shared, res)}},
		{"build-shared", []LockRequest{req(ClassBuild, Shared, build)}},
		{"build-nested-maint", []LockRequest{req(ClassBuild, Exclusive, build), req(ClassCacheMaintenance, Shared, global)}},
		{"txn-shared", []LockRequest{req(ClassTransaction, Shared, txn)}},
		{"txn-nested-maint-exclusive", []LockRequest{req(ClassTransaction, Exclusive, txn), req(ClassCacheMaintenance, Exclusive, global)}},
		{"txn-then-state", []LockRequest{req(ClassTransaction, Exclusive, txn), req(ClassState, Exclusive, state)}},
		{"txn-maint-shared-resource-shared", []LockRequest{req(ClassTransaction, Exclusive, txn), req(ClassCacheMaintenance, Shared, global), req(ClassCacheResource, Shared, res)}},
		{"txn-maint-shared-source", []LockRequest{req(ClassTransaction, Exclusive, txn), req(ClassCacheMaintenance, Shared, global), req(ClassSourceRefresh, Exclusive, source)}},
		{"txn-maint-shared-two-inner", []LockRequest{req(ClassTransaction, Exclusive, txn), req(ClassCacheMaintenance, Shared, global), req(ClassState, Exclusive, state), req(ClassCacheResource, Exclusive, res)}},
		{"maint-shared-source", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassSourceRefresh, Exclusive, source)}},
		{"maint-exclusive-source", []LockRequest{req(ClassCacheMaintenance, Exclusive, global), req(ClassSourceRefresh, Exclusive, source)}},
		{"maint-shared-resource-shared", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassCacheResource, Shared, res)}},
		{"maint-exclusive-resource-shared", []LockRequest{req(ClassCacheMaintenance, Exclusive, global), req(ClassCacheResource, Shared, res)}},
		{"maint-shared-two-inner", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassState, Shared, state), req(ClassCacheResource, Exclusive, res)}},
		{"maint-exclusive-two-inner", []LockRequest{req(ClassCacheMaintenance, Exclusive, global), req(ClassCacheResource, Exclusive, res), req(ClassState, Exclusive, state)}},
		{"maint-shared-resource-then-state", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassCacheResource, Exclusive, res), req(ClassState, Exclusive, state)}},
		{"maint-then-build", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassBuild, Exclusive, build)}},
		{"maint-then-txn", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassTransaction, Exclusive, txn)}},
		{"source-shared-maint", []LockRequest{req(ClassSourceRefresh, Shared, source), req(ClassCacheMaintenance, Exclusive, global)}},
		{"source-then-maint-shared", []LockRequest{req(ClassSourceRefresh, Exclusive, source), req(ClassCacheMaintenance, Shared, global)}},
		{"source-then-maint-exclusive-inner", []LockRequest{req(ClassSourceRefresh, Exclusive, source), req(ClassCacheMaintenance, Exclusive, global), req(ClassState, Exclusive, state)}},
		{"source-then-resource", []LockRequest{req(ClassSourceRefresh, Exclusive, source), req(ClassCacheResource, Exclusive, res)}},
		{"unknown-class", []LockRequest{req(Class(999), Exclusive, state)}},
		{"invalid-mode-0", []LockRequest{req(ClassCacheMaintenance, Mode(0), global)}},
		{"invalid-mode-99", []LockRequest{req(ClassCacheMaintenance, Mode(99), global)}},
		{"empty-path", []LockRequest{req(ClassState, Exclusive, "")}},
		{"relative-path", []LockRequest{req(ClassState, Exclusive, "state.lock")}},
		{"unclean-path", []LockRequest{req(ClassCacheMaintenance, Shared, "/cache/pscku/v1/locks/../.lock")}},
		{"nul-path", []LockRequest{req(ClassState, Exclusive, "/state/a\x00b")}},
		{"db-lck-path", []LockRequest{req(ClassCacheMaintenance, Shared, "/cache/pscku/v1/db.lck")}},
		{"duplicate-path", []LockRequest{req(ClassCacheMaintenance, Shared, global), req(ClassState, Shared, global)}},
	}
	for _, tc := range invalid {
		t.Run("invalid-"+tc.name, func(t *testing.T) {
			err := ValidateOrder(tc.reqs)
			if !errors.Is(err, ErrOrdering) {
				t.Errorf("ValidateOrder(%s) = %v, want ErrOrdering", tc.name, err)
			}
		})
	}
}

func TestAcquireOrderedUsesUpdatedGrammar(t *testing.T) {
	t.Run("exclusive-maint-plus-state", func(t *testing.T) {
		env := newTestEnv(t)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		set, err := env.m.AcquireOrdered(ctx,
			LockRequest{Class: ClassCacheMaintenance, Mode: Exclusive, Path: env.m.GlobalMaintenancePath()},
			LockRequest{Class: ClassState, Mode: Exclusive, Path: env.m.StateLockPath()},
		)
		if err != nil {
			t.Fatalf("AcquireOrdered exclusive maint + state: %v", err)
		}
		if set.Len() != 2 {
			t.Errorf("LockSet.Len = %d, want 2", set.Len())
		}
		if _, err := env.m.AcquireExisting(env.m.GlobalMaintenancePath(), Shared, Options{}); !errors.Is(err, ErrBusy) {
			t.Errorf("exclusive maintenance not held: %v", err)
		}
		if err := set.Release(); err != nil {
			t.Fatalf("Release: %v", err)
		}
		for _, p := range []string{env.m.GlobalMaintenancePath(), env.m.StateLockPath()} {
			if _, err := os.Lstat(p); err != nil {
				t.Errorf("lock %q unlinked after release: %v", p, err)
			}
		}
	})

	t.Run("source-before-exclusive-maint", func(t *testing.T) {
		env := newTestEnv(t)
		source, err := env.m.SourceRefreshPath("aur")
		if err != nil {
			t.Fatalf("SourceRefreshPath: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		set, err := env.m.AcquireOrdered(ctx,
			LockRequest{Class: ClassSourceRefresh, Mode: Exclusive, Path: source},
			LockRequest{Class: ClassCacheMaintenance, Mode: Exclusive, Path: env.m.GlobalMaintenancePath()},
		)
		if err != nil {
			t.Fatalf("AcquireOrdered source + exclusive maint: %v", err)
		}
		if set.Len() != 2 {
			t.Errorf("LockSet.Len = %d, want 2", set.Len())
		}
		if err := set.Release(); err != nil {
			t.Fatalf("Release: %v", err)
		}
	})
}
