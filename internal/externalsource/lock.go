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

const sourceLockPollInterval = 10 * time.Millisecond

// SourceLock is an acquired exclusive advisory flock on the persistent
// per-source sidecar lock file source-<id>.lock. Release unlocks and closes the
// descriptor; the lock file is intentionally never unlinked so concurrent
// processes always coordinate on the same inode.
type SourceLock struct {
	file *os.File
	path string

	mu       sync.Mutex
	released bool
}

// Path returns the persistent lock file path.
func (l *SourceLock) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Release unlocks and closes the lock descriptor. It is idempotent and never
// unlinks the lock file.
func (l *SourceLock) Release() error {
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
			errs = append(errs, fmt.Errorf("externalsource: unlock source lock: %w", err))
		}
		break
	}
	if err := l.file.Close(); err != nil {
		errs = append(errs, fmt.Errorf("externalsource: close source lock: %w", err))
	}
	l.file = nil
	return errors.Join(errs...)
}

func lockBusyErr(sourceID, message string, cause error) *Error {
	return &Error{
		Code:       CodeEnvironmentLockBusy,
		Diagnostic: DiagnosticLockBusy,
		Message:    message,
		SourceID:   sourceID,
		Stage:      StageLock,
		Err:        cause,
	}
}

func lockIOErr(sourceID, message string, cause error) *Error {
	return &Error{
		Code:     CodeIOError,
		Message:  message,
		SourceID: sourceID,
		Stage:    StageLock,
		Err:      cause,
	}
}

// AcquireSourceLock acquires an exclusive nonblocking flock on
// <locksDir>/source-<id>.lock, retrying every bounded poll interval until the
// wait duration elapses or ctx is done. The lock file is persistent: it is
// created 0600 when missing and is never unlinked, including on failure.
// Contention timeout and context cancellation map to a typed
// environment.lock_busy error wrapping ctx.Err() when applicable.
func AcquireSourceLock(ctx context.Context, locksDir, sourceID string, wait time.Duration) (*SourceLock, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateSourceID(sourceID); err != nil {
		return nil, lockIOErr("", "invalid source id for lock", err)
	}
	if err := validateCleanAbsolutePath("locks directory", locksDir); err != nil {
		return nil, lockIOErr(sourceID, "invalid source locks directory", err)
	}
	if wait < 0 {
		wait = 0
	}
	if err := ctx.Err(); err != nil {
		return nil, lockBusyErr(sourceID, "source lock wait canceled", err)
	}
	if err := paths.EnsurePrivateDir(locksDir); err != nil {
		return nil, lockIOErr(sourceID, "source locks directory is unsafe or unavailable", err)
	}

	dirFd, err := openDirNoFollow(locksDir)
	if err != nil {
		return nil, lockIOErr(sourceID, "cannot open source locks directory", err)
	}
	defer closeFDIgnore(dirFd)
	if err := checkPrivateParentFD(dirFd); err != nil {
		return nil, lockIOErr(sourceID, "source locks directory is not private", err)
	}

	lockName := "source-" + sourceID + ".lock"
	lockPath := filepath.Join(locksDir, lockName)
	fd, err := sysOpenatRetry(dirFd, lockName,
		syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ELOOP):
			return nil, lockIOErr(sourceID, "source lock file is a symlink", err)
		default:
			return nil, lockIOErr(sourceID, "cannot open source lock file", err)
		}
	}
	file := os.NewFile(uintptr(fd), lockName)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, lockIOErr(sourceID, "invalid source lock file descriptor", nil)
	}
	closeLock := func() {
		_ = file.Close()
	}

	st, err := sysFstat(fd)
	if err != nil {
		closeLock()
		return nil, lockIOErr(sourceID, "cannot inspect source lock file", err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		closeLock()
		return nil, lockIOErr(sourceID, "source lock entry is not a regular file", nil)
	}
	if st.Nlink != 1 {
		closeLock()
		return nil, lockIOErr(sourceID, "source lock file must have exactly one link", nil)
	}
	if int(st.Uid) != os.Geteuid() {
		closeLock()
		return nil, lockIOErr(sourceID, "source lock file owner mismatch", nil)
	}
	if st.Mode&(syscall.S_ISUID|syscall.S_ISGID|syscall.S_ISVTX) != 0 {
		closeLock()
		return nil, lockIOErr(sourceID, "source lock file has special mode bits", nil)
	}
	if err := syscall.Fchmod(fd, 0o600); err != nil {
		closeLock()
		return nil, lockIOErr(sourceID, "cannot set source lock file mode", err)
	}

	var deadline time.Time
	if wait > 0 {
		deadline = time.Now().Add(wait)
	}
	for {
		if err := ctx.Err(); err != nil {
			closeLock()
			return nil, lockBusyErr(sourceID, "source lock wait canceled", err)
		}
		err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return &SourceLock{file: file, path: lockPath}, nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			closeLock()
			return nil, lockIOErr(sourceID, "cannot acquire source lock", err)
		}
		now := time.Now()
		if wait <= 0 || !now.Before(deadline) {
			closeLock()
			return nil, lockBusyErr(sourceID, "source lock is busy", nil)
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
			return nil, lockBusyErr(sourceID, "source lock wait canceled", ctx.Err())
		case <-timer.C:
		}
	}
}
