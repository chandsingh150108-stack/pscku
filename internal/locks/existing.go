package locks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// atSymlinkNoFollow is Linux AT_SYMLINK_NOFOLLOW for newfstatat(2).
const atSymlinkNoFollow = 0x100

// AcquireExisting opens and locks an existing persistent lock file only. It
// never creates directories or lock files. If the lock path (or any existing
// private root/parent directory leading to it) is absent it returns
// (nil, ErrAbsent). Shared mode opens the existing file with exactly
// O_RDONLY|O_NOFOLLOW|O_CLOEXEC. Existing locks are validated against the
// persistent lock invariants (regular file, exact 0600 with no special bits,
// single link, euid-owned, no symlink) and are never chmod'ed.
func (m *Manager) AcquireExisting(path string, mode Mode, opts Options) (*Lock, error) {
	return m.acquireExisting(path, mode, opts, false)
}

// AcquireInExistingRoot creates the lock file only when the configured root
// and every parent directory already exist as real private 0700 euid-owned
// directories with no symlink. It never creates the root or parent
// directories, never chmods an existing lock, and validates exact 0600
// regular single-link ownership/no-special-bits. Only a newly created lock
// descriptor may have its exact 0600 mode established.
func (m *Manager) AcquireInExistingRoot(path string, mode Mode, opts Options) (*Lock, error) {
	return m.acquireExisting(path, mode, opts, true)
}

func (m *Manager) acquireExisting(path string, mode Mode, opts Options, allowCreate bool) (*Lock, error) {
	purpose := opts.Purpose
	if purpose == "" {
		purpose = filepath.Base(path)
	}
	if !mode.valid() {
		return nil, &UnavailableError{
			Purpose: purpose,
			Path:    path,
			Err:     fmt.Errorf("%w: invalid lock mode %d", ErrInvalidPath, int(mode)),
		}
	}

	rootDir, rel, err := m.ownedLockPath(path)
	if err != nil {
		if ue, ok := err.(*UnavailableError); ok && ue.Purpose == "" {
			ue.Purpose = purpose
		}
		return nil, err
	}

	start := m.currentTime()
	parentFD, err := m.openExistingLockParent(rootDir, rel, allowCreate, purpose, path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = syscall.Close(parentFD) }()
	base := filepath.Base(rel)

	// Pre-validate an existing directory entry through newfstatat so a
	// non-regular file such as a FIFO can never block in openat, and so an
	// unsafe existing lock is rejected without touching it. The opened
	// descriptor is validated again below.
	var st syscall.Stat_t
	if err := fstatatNoFollow(parentFD, base, &st); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			if !allowCreate {
				return nil, ErrAbsent
			}
		} else {
			return nil, &UnavailableError{
				Purpose: purpose,
				Path:    path,
				Err:     fmt.Errorf("%w: stat lock %q: %w", ErrUnsafe, path, err),
			}
		}
	} else if err := checkLockStat(path, &st); err != nil {
		return nil, &UnavailableError{Purpose: purpose, Path: path, Err: err}
	}

	fd, created, err := m.openLockAt(parentFD, base, path, mode, purpose, allowCreate)
	if err != nil {
		return nil, err
	}
	if created {
		// Only a descriptor for a newly created inode may establish the exact
		// 0600 mode (openat's creation mode is subject to umask).
		if err := syscall.Fchmod(fd, 0o600); err != nil {
			_ = syscall.Close(fd)
			return nil, &UnavailableError{
				Purpose: purpose,
				Path:    path,
				Err:     fmt.Errorf("locks: establish mode 0600 on new lock %q: %w", path, err),
			}
		}
	}

	if err := checkExistingLockFD(path, fd); err != nil {
		_ = syscall.Close(fd)
		return nil, &UnavailableError{Purpose: purpose, Path: path, Err: err}
	}

	if err := m.lockFD(context.Background(), fd, path, mode, purpose, opts, start); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}

	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = syscall.Close(fd)
		return nil, &UnavailableError{
			Purpose: purpose,
			Path:    path,
			Err:     errors.New("locks: could not wrap lock descriptor"),
		}
	}
	return &Lock{file: f, path: path, mode: mode, purpose: purpose}, nil
}

// openExistingLockParent opens the configured v1 root and walks every
// component down to the lock file's parent using O_NOFOLLOW directory
// descriptors, validating each as a real private 0700 euid-owned directory.
// It never creates any directory.
func (m *Manager) openExistingLockParent(rootDir, rel string, allowCreate bool, purpose, path string) (int, error) {
	dirFlags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	fd, err := syscall.Open(rootDir, dirFlags, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			if !allowCreate {
				return -1, ErrAbsent
			}
			return -1, &UnavailableError{
				Purpose: purpose,
				Path:    path,
				Err:     fmt.Errorf("%w: existing private root %q is absent: %w", ErrUnsafe, rootDir, err),
			}
		}
		return -1, &UnavailableError{
			Purpose: purpose,
			Path:    path,
			Err:     fmt.Errorf("%w: open private root %q: %w", ErrUnsafe, rootDir, err),
		}
	}
	if err := checkExistingPrivateDirFD(rootDir, fd); err != nil {
		_ = syscall.Close(fd)
		return -1, &UnavailableError{Purpose: purpose, Path: path, Err: err}
	}

	dirRel := filepath.Dir(rel)
	if dirRel != "." && dirRel != "" {
		curPath := rootDir
		for _, part := range strings.Split(dirRel, string(filepath.Separator)) {
			curPath = filepath.Join(curPath, part)
			next, openErr := syscall.Openat(fd, part, dirFlags, 0)
			if openErr != nil {
				_ = syscall.Close(fd)
				if errors.Is(openErr, syscall.ENOENT) {
					if !allowCreate {
						return -1, ErrAbsent
					}
					return -1, &UnavailableError{
						Purpose: purpose,
						Path:    path,
						Err:     fmt.Errorf("%w: existing lock parent directory %q is absent: %w", ErrUnsafe, curPath, openErr),
					}
				}
				return -1, &UnavailableError{
					Purpose: purpose,
					Path:    path,
					Err:     fmt.Errorf("%w: open directory %q: %w", ErrUnsafe, curPath, openErr),
				}
			}
			if err := checkExistingPrivateDirFD(curPath, next); err != nil {
				_ = syscall.Close(next)
				_ = syscall.Close(fd)
				return -1, &UnavailableError{Purpose: purpose, Path: path, Err: err}
			}
			_ = syscall.Close(fd)
			fd = next
		}
	}
	return fd, nil
}

// openLockAt opens an existing lock file, or when allowCreate is true creates
// it with O_EXCL and mode 0600 inside the already-validated parent directory.
// Existing files are opened read-only for shared mode and never created.
func (m *Manager) openLockAt(parentFD int, base, path string, mode Mode, purpose string, allowCreate bool) (int, bool, error) {
	existingFlags := syscall.O_RDONLY
	if mode == Exclusive {
		existingFlags = syscall.O_RDWR
	}
	existingFlags |= syscall.O_NOFOLLOW | syscall.O_CLOEXEC

	if !allowCreate {
		fd, err := syscall.Openat(parentFD, base, existingFlags, 0)
		if err == nil {
			return fd, false, nil
		}
		if errors.Is(err, syscall.ENOENT) {
			return -1, false, ErrAbsent
		}
		if errors.Is(err, syscall.ELOOP) {
			return -1, false, &UnavailableError{
				Purpose: purpose,
				Path:    path,
				Err:     fmt.Errorf("%w: lock %q is a symlink", ErrUnsafe, path),
			}
		}
		return -1, false, &UnavailableError{Purpose: purpose, Path: path, Err: err}
	}

	createFlags := syscall.O_RDWR | syscall.O_CREAT | syscall.O_EXCL | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	const maxRaceAttempts = 8
	for attempt := 0; attempt < maxRaceAttempts; attempt++ {
		// Prefer opening an existing lock so an existing inode is never
		// recreated or chmod'ed.
		fd, err := syscall.Openat(parentFD, base, existingFlags, 0)
		if err == nil {
			return fd, false, nil
		}
		if !errors.Is(err, syscall.ENOENT) {
			if errors.Is(err, syscall.ELOOP) {
				return -1, false, &UnavailableError{
					Purpose: purpose,
					Path:    path,
					Err:     fmt.Errorf("%w: lock %q is a symlink", ErrUnsafe, path),
				}
			}
			return -1, false, &UnavailableError{Purpose: purpose, Path: path, Err: err}
		}

		fd, err = syscall.Openat(parentFD, base, createFlags, 0o600)
		if err == nil {
			return fd, true, nil
		}
		if errors.Is(err, syscall.EEXIST) {
			continue
		}
		if errors.Is(err, syscall.ELOOP) {
			return -1, false, &UnavailableError{
				Purpose: purpose,
				Path:    path,
				Err:     fmt.Errorf("%w: lock %q is a symlink", ErrUnsafe, path),
			}
		}
		return -1, false, &UnavailableError{Purpose: purpose, Path: path, Err: err}
	}
	return -1, false, &UnavailableError{
		Purpose: purpose,
		Path:    path,
		Err:     fmt.Errorf("locks: lock %q changed concurrently while opening", path),
	}
}

func checkExistingPrivateDirFD(path string, fd int) error {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return fmt.Errorf("%w: stat directory %q: %w", ErrUnsafe, path, err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return fmt.Errorf("%w: %q is not a directory", ErrUnsafe, path)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%w: directory %q is owned by uid %d, want %d", ErrUnsafe, path, st.Uid, os.Geteuid())
	}
	if mode := st.Mode & 0o7777; mode != 0o700 {
		return fmt.Errorf("%w: directory %q mode is %04o, want exactly 0700", ErrUnsafe, path, mode)
	}
	return nil
}

func checkExistingLockFD(path string, fd int) error {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return fmt.Errorf("%w: stat lock %q: %w", ErrUnsafe, path, err)
	}
	return checkLockStat(path, &st)
}

func checkLockStat(path string, st *syscall.Stat_t) error {
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		if st.Mode&syscall.S_IFMT == syscall.S_IFLNK {
			return fmt.Errorf("%w: %q is a symlink, want regular lock file", ErrUnsafe, path)
		}
		return fmt.Errorf("%w: %q is not a regular file", ErrUnsafe, path)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%w: %q is owned by uid %d, want %d", ErrUnsafe, path, st.Uid, os.Geteuid())
	}
	if st.Nlink != 1 {
		return fmt.Errorf("%w: %q has %d links, want exactly 1", ErrUnsafe, path, st.Nlink)
	}
	if mode := st.Mode & 0o7777; mode != 0o600 {
		return fmt.Errorf("%w: %q mode is %04o, want exactly 0600", ErrUnsafe, path, mode)
	}
	return nil
}

// fstatatNoFollow issues newfstatat(dirfd, name, st, AT_SYMLINK_NOFOLLOW)
// because the syscall package does not wrap it on every Linux architecture.
func fstatatNoFollow(dirfd int, name string, st *syscall.Stat_t) error {
	if !sysFstatatSupported {
		return syscall.ENOSYS
	}
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(
		sysFstatatTrap,
		uintptr(dirfd),
		uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(st)),
		uintptr(atSymlinkNoFollow),
		0,
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}
