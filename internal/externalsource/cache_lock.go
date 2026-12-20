package externalsource

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"pscku/internal/paths"
)

// cacheLockWaitDuration bounds waiting for the exclusive cache maintenance
// lock shared with repair's CacheMaintenance action.
const cacheLockWaitDuration = 2 * time.Second

// cacheLock is an acquired exclusive advisory flock on the persistent
// <cacheRoot>/.lock file shared with repair cache maintenance. Release unlocks
// and closes the descriptor; the lock file is intentionally never unlinked.
type cacheLock struct {
	file *os.File
	path string

	mu       sync.Mutex
	released bool
}

// Path returns the persistent lock file path.
func (l *cacheLock) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Release unlocks and closes the lock descriptor. It is idempotent and never
// unlinks the lock file.
func (l *cacheLock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		return nil
	}
	l.released = true
	if l.file == nil {
		return nil
	}
	fd := int(l.file.Fd())
	var errs []error
	for {
		err := syscall.Flock(fd, syscall.LOCK_UN)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("externalsource: unlock cache lock: %w", err))
		}
		break
	}
	if err := l.file.Close(); err != nil {
		errs = append(errs, fmt.Errorf("externalsource: close cache lock: %w", err))
	}
	l.file = nil
	return errors.Join(errs...)
}

// acquireCacheLock creates or validates the private cache root and acquires an
// exclusive nonblocking flock on <cacheRoot>/.lock, retrying every bounded poll
// interval until wait elapses or ctx is done. The cache root must be a private
// 0700 directory owned by the effective UID; .lock must be a single-link
// regular file owned by the effective UID with mode 0600 and no symlink at the
// path. The persistent lock file is never unlinked, including on failure.
func acquireCacheLock(ctx context.Context, cacheRoot, sourceID string, wait time.Duration) (*cacheLock, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateCleanAbsolutePath("cache root", cacheRoot); err != nil {
		return nil, lockIOErr(sourceID, "invalid cache root for cache lock", err)
	}
	if wait < 0 {
		wait = 0
	}
	if err := ctx.Err(); err != nil {
		return nil, lockBusyErr(sourceID, "cache lock wait canceled", err)
	}
	if err := paths.EnsurePrivateDir(cacheRoot); err != nil {
		return nil, lockIOErr(sourceID, "cache root is unsafe or unavailable", err)
	}

	rootFd, err := openDirNoFollow(cacheRoot)
	if err != nil {
		return nil, lockIOErr(sourceID, "cannot open cache root", err)
	}
	defer closeFDIgnore(rootFd)
	if err := checkPrivateParentFD(rootFd); err != nil {
		return nil, lockIOErr(sourceID, "cache root is not private", err)
	}

	const lockName = ".lock"
	lockPath := filepath.Join(cacheRoot, lockName)
	fd := -1
	created := false
	for attempt := 0; attempt < 8; attempt++ {
		ofd, oerr := sysOpenatRetry(rootFd, lockName,
			syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0o600)
		if oerr == nil {
			fd = ofd
			created = true
			break
		}
		if !errors.Is(oerr, syscall.EEXIST) {
			if errors.Is(oerr, syscall.ELOOP) {
				return nil, lockIOErr(sourceID, "cache lock file is a symlink", oerr)
			}
			return nil, lockIOErr(sourceID, "cannot open cache lock file", oerr)
		}
		ofd, oerr = sysOpenatRetry(rootFd, lockName,
			syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if oerr == nil {
			fd = ofd
			break
		}
		if errors.Is(oerr, syscall.ENOENT) {
			continue
		}
		if errors.Is(oerr, syscall.ELOOP) {
			return nil, lockIOErr(sourceID, "cache lock file is a symlink", oerr)
		}
		return nil, lockIOErr(sourceID, "cannot open cache lock file", oerr)
	}
	if fd < 0 {
		return nil, lockIOErr(sourceID, "cannot open cache lock file", nil)
	}
	file := os.NewFile(uintptr(fd), lockName)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, lockIOErr(sourceID, "invalid cache lock file descriptor", nil)
	}
	closeLock := func() { _ = file.Close() }

	if created {
		if err := syscall.Fchmod(fd, 0o600); err != nil {
			closeLock()
			return nil, lockIOErr(sourceID, "cannot set cache lock file mode", err)
		}
	}
	st, err := sysFstat(fd)
	if err != nil {
		closeLock()
		return nil, lockIOErr(sourceID, "cannot inspect cache lock file", err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		closeLock()
		return nil, lockIOErr(sourceID, "cache lock entry is not a regular file", nil)
	}
	if st.Nlink != 1 {
		closeLock()
		return nil, lockIOErr(sourceID, "cache lock file must have exactly one link", nil)
	}
	if int(st.Uid) != os.Geteuid() {
		closeLock()
		return nil, lockIOErr(sourceID, "cache lock file owner mismatch", nil)
	}
	if st.Mode&(syscall.S_ISUID|syscall.S_ISGID|syscall.S_ISVTX) != 0 {
		closeLock()
		return nil, lockIOErr(sourceID, "cache lock file has special mode bits", nil)
	}
	if st.Mode&0o7777 != 0o600 {
		closeLock()
		return nil, lockIOErr(sourceID, "cache lock file mode must be 0600", nil)
	}

	var deadline time.Time
	if wait > 0 {
		deadline = time.Now().Add(wait)
	}
	for {
		if err := ctx.Err(); err != nil {
			closeLock()
			return nil, lockBusyErr(sourceID, "cache lock wait canceled", err)
		}
		err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return &cacheLock{file: file, path: lockPath}, nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			closeLock()
			return nil, lockIOErr(sourceID, "cannot acquire cache lock", err)
		}
		now := time.Now()
		if wait <= 0 || !now.Before(deadline) {
			closeLock()
			return nil, lockBusyErr(sourceID, "cache lock is busy", nil)
		}
		sleep := sourceLockPollInterval
		if remaining := deadline.Sub(now); remaining < sleep {
			sleep = remaining
		}
		timer := time.NewTimer(sleep)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			closeLock()
			return nil, lockBusyErr(sourceID, "cache lock wait canceled", ctx.Err())
		case <-timer.C:
		}
	}
}
