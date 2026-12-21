// Package locks implements pscku-owned advisory flock(2) lock primitives.
//
// pscku coordinates its own cache, durable state, build, and package
// transaction work with advisory locks on persistent files inside user-private
// directories. The lock is the open file description, not the existence of the
// file: releasing a lock closes the descriptor and never unlinks the lock file.
// Unlinking a lock file while another process may hold or open it would replace
// the inode and defeat mutual exclusion.
//
// This package never touches pacman's <DBPath>/db.lck sentinel. Lock paths are
// restricted to the manager's pscku-owned cache/state roots, and paths named
// "db.lck" are rejected before any filesystem operation. Pacman's sentinel is
// not an flock and must only be handled by pacman and by an administrator using
// the documented recovery procedure.
//
// Acquisition is always nonblocking at the syscall level (LOCK_NB). Acquire
// makes a single fail-fast attempt. AcquireContext can retry with a bounded
// wait taken from Options.Wait and/or a context deadline, but never waits
// indefinitely. Contention during a wait returns a typed *BusyError wrapping
// ErrBusy (and the context cause, if cancellation/deadline ended the wait).
// Unsupported or unsafe lock files/directories return a typed
// *UnavailableError wrapping ErrUnavailable and fail closed.
//
// Lock ordering for the cache/state/transaction/build families is documented in
// docs/design/cache-audit-resolutions.md sections 1.2 and 1.4. AcquireOrdered
// validates and enforces that ordering:
//
//   - Build gate and transaction gate are standalone top-level locks.
//   - The cache-maintenance family acquires the shared or exclusive
//     cache-maintenance lock first, then at most one inner cache-resource or
//     state lock.
//   - While holding the transaction gate, the only permitted nesting is one
//     shared cache-maintenance lock plus one inner lock.
//   - A per-source refresh lock is acquired alone, or exclusively before an
//     exclusive cache-maintenance lock; it is never an inner lock.
//
// Read-only callers use AcquireExisting, which opens only an existing lock and
// never creates directories or lock files. AcquireInExistingRoot creates a lock
// file only inside an already-existing private root.
//
// Path helpers derive the documented lock locations. Keys derived from a DBPath
// or pkgbase are SHA-256 hex digests so untrusted text never becomes a path
// component.
package locks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// DefaultShortWait is the documented default bounded wait for short
	// locks. Callers pass it explicitly via Options.Wait when they want a
	// bounded retry; Acquire remains fail-fast.
	DefaultShortWait = 2 * time.Second

	defaultPollInterval = 5 * time.Millisecond
	maxTokenLen         = 128
	maxPkgbaseLen       = 255
)

var (
	// ErrBusy matches contention errors returned as *BusyError.
	ErrBusy = errors.New("locks: busy")
	// ErrUnavailable matches lock configuration, safety, or filesystem
	// errors returned as *UnavailableError.
	ErrUnavailable = errors.New("locks: lock unavailable")
	// ErrOrdering matches invalid lock ordering plans.
	ErrOrdering = errors.New("locks: lock ordering violation")
	// ErrInvalidPath matches invalid lock path or key inputs.
	ErrInvalidPath = errors.New("locks: invalid lock path")
	// ErrUnsafe matches unsafe lock files or parent directories.
	ErrUnsafe = errors.New("locks: unsafe lock file or directory")
	// ErrAbsent reports that an existing-only lock path is absent.
	ErrAbsent = errors.New("locks: lock absent")
)

// Mode selects shared or exclusive locking.
type Mode int

const (
	// Shared permits other shared holders and excludes exclusive holders.
	Shared Mode = 1 + iota
	// Exclusive excludes all other holders.
	Exclusive
)

func (m Mode) valid() bool { return m == Shared || m == Exclusive }

// String returns the documented mode name.
func (m Mode) String() string {
	switch m {
	case Shared:
		return "shared"
	case Exclusive:
		return "exclusive"
	default:
		return fmt.Sprintf("mode(%d)", int(m))
	}
}

// BusyError reports that a pscku lock is held by another open file
// description. Cause is non-nil when a context cancellation/deadline ended a
// bounded wait. Persistent lock files are never removed to resolve contention.
type BusyError struct {
	Purpose string
	Path    string
	Mode    Mode
	Waited  time.Duration
	Cause   error
}

func (e *BusyError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "locks: %s lock %q at %q is busy", e.Mode, e.Purpose, e.Path)
	if e.Waited > 0 {
		fmt.Fprintf(&b, " after waiting %s", e.Waited.Round(time.Millisecond))
	}
	if e.Cause != nil {
		fmt.Fprintf(&b, ": %v", e.Cause)
	}
	b.WriteString(" (another pscku process may hold it; persistent lock files are never removed)")
	return b.String()
}

// Unwrap exposes the context/cancellation cause.
func (e *BusyError) Unwrap() error { return e.Cause }

// Is makes errors.Is(err, ErrBusy) and errors.Is(err, Cause) true.
func (e *BusyError) Is(target error) bool {
	if target == ErrBusy {
		return true
	}
	return e.Cause != nil && errors.Is(e.Cause, target)
}

// UnavailableError reports that a lock could not be used safely. The lock is
// not bypassed or downgraded on this error.
type UnavailableError struct {
	Purpose string
	Path    string
	Err     error
}

func (e *UnavailableError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("locks: lock %q at %q unavailable", e.Purpose, e.Path)
	}
	return fmt.Sprintf("locks: lock %q at %q unavailable: %v", e.Purpose, e.Path, e.Err)
}

// Unwrap exposes the underlying configuration, safety, or syscall error.
func (e *UnavailableError) Unwrap() error { return e.Err }

// Is makes errors.Is(err, ErrUnavailable) true as well as matching Err.
func (e *UnavailableError) Is(target error) bool {
	if target == ErrUnavailable {
		return true
	}
	return e.Err != nil && errors.Is(e.Err, target)
}

// Options controls a single lock acquisition.
type Options struct {
	// Wait bounds the total retry wait. A value <= 0 means fail-fast for
	// Acquire, or (for AcquireContext) fail-fast unless the context carries a
	// deadline, in which case retries are bounded by that deadline.
	Wait time.Duration

	// PollInterval is the delay between nonblocking attempts. Zero uses a
	// small default.
	PollInterval time.Duration

	// Purpose is an optional short description used in errors. It defaults
	// to the lock file base name.
	Purpose string
}

// Lock is an acquired advisory lock. Release must eventually be called; process
// death also closes the descriptor and releases the kernel flock.
type Lock struct {
	file    *os.File
	path    string
	mode    Mode
	purpose string

	mu       sync.Mutex
	released bool
}

// Path returns the persistent lock file path.
func (l *Lock) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Mode returns the acquisition mode.
func (l *Lock) Mode() Mode {
	if l == nil {
		return 0
	}
	return l.mode
}

// Purpose returns the purpose recorded for error messages.
func (l *Lock) Purpose() string {
	if l == nil {
		return ""
	}
	return l.purpose
}

// Release unlocks and closes the lock descriptor without unlinking the lock
// file. It is idempotent and safe for concurrent callers.
func (l *Lock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		return nil
	}
	l.released = true

	var errs []error
	fd := int(l.file.Fd())
	for {
		err := syscall.Flock(fd, syscall.LOCK_UN)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("locks: unlock %q: %w", l.path, err))
		}
		break
	}
	if err := l.file.Close(); err != nil {
		errs = append(errs, fmt.Errorf("locks: close %q: %w", l.path, err))
	}
	// Deliberately never unlink/remove/rename the lock file: persistent files
	// are harmless and unlinking risks replacing an inode other processes
	// coordinate on.
	return errors.Join(errs...)
}

// CacheResourceKind names a per-resource cache lock family.
type CacheResourceKind string

const (
	// ResourceSource locks per-source cache metadata/state updates.
	ResourceSource CacheResourceKind = "source"
	// ResourceEntry locks an entry metadata update.
	ResourceEntry CacheResourceKind = "entry"
	// ResourceBlob locks finalize/quarantine/replace of a blob digest.
	ResourceBlob CacheResourceKind = "blob"
	// ResourceBudget locks budget admission/reservation/usage updates.
	ResourceBudget CacheResourceKind = "budget"
	// ResourceGit locks a Git mirror generation update/replacement.
	ResourceGit CacheResourceKind = "git"
)

// Manager resolves documented pscku lock paths under injected cache and state
// home roots. Tests inject temporary roots; production uses NewFromEnv.
type Manager struct {
	cacheDir  string
	stateDir  string
	cacheBase string
	stateBase string
	flockFn   func(fd int, how int) error

	// nowFn and sleepFn are unexported test seams for bounded waits. Nil uses
	// the wall clock and sleepContext.
	nowFn   func() time.Time
	sleepFn func(ctx context.Context, d time.Duration) error
}

// New creates a Manager rooted at absolute cacheHome and stateHome paths. It
// does not touch the filesystem; private pscku directories are created lazily
// when a lock is acquired.
func New(cacheHome, stateHome string) (*Manager, error) {
	c, err := cleanRoot("cacheHome", cacheHome)
	if err != nil {
		return nil, err
	}
	s, err := cleanRoot("stateHome", stateHome)
	if err != nil {
		return nil, err
	}
	return &Manager{
		cacheDir:  filepath.Join(c, "pscku", "v1"),
		stateDir:  filepath.Join(s, "pscku", "v1"),
		cacheBase: c,
		stateBase: s,
		flockFn:   syscall.Flock,
	}, nil
}

// NewRoots constructs a Manager from already-resolved absolute v1 roots
// (<cache>/pscku/v1 and <state>/pscku/v1). It performs no filesystem I/O.
func NewRoots(cacheDir, stateDir string) (*Manager, error) {
	c, err := cleanRoot("cacheDir", cacheDir)
	if err != nil {
		return nil, err
	}
	s, err := cleanRoot("stateDir", stateDir)
	if err != nil {
		return nil, err
	}
	return &Manager{
		cacheDir:  c,
		stateDir:  s,
		cacheBase: c,
		stateBase: s,
		flockFn:   syscall.Flock,
	}, nil
}

func cleanRoot(name, root string) (string, error) {
	if root == "" {
		return "", fmt.Errorf("%w: %s is empty", ErrInvalidPath, name)
	}
	if strings.IndexByte(root, 0) >= 0 {
		return "", fmt.Errorf("%w: %s contains NUL", ErrInvalidPath, name)
	}
	if !filepath.IsAbs(root) {
		return "", fmt.Errorf("%w: %s %q is not absolute", ErrInvalidPath, name, root)
	}
	clean := filepath.Clean(root)
	if clean == string(filepath.Separator) {
		return "", fmt.Errorf("%w: %s must not be the filesystem root", ErrInvalidPath, name)
	}
	return clean, nil
}

// NewFromEnv builds a Manager using XDG_CACHE_HOME and XDG_STATE_HOME with the
// documented $HOME/.cache and $HOME/.local/state defaults. Relative XDG values
// are rejected rather than ignored.
func NewFromEnv() (*Manager, error) {
	cacheHome := os.Getenv("XDG_CACHE_HOME")
	stateHome := os.Getenv("XDG_STATE_HOME")
	if cacheHome == "" || stateHome == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("locks: determine home directory: %w", err)
		}
		if !filepath.IsAbs(home) {
			return nil, fmt.Errorf("%w: home directory %q is not absolute", ErrInvalidPath, home)
		}
		if cacheHome == "" {
			cacheHome = filepath.Join(home, ".cache")
		}
		if stateHome == "" {
			stateHome = filepath.Join(home, ".local", "state")
		}
	}
	if cacheHome != "" && !filepath.IsAbs(cacheHome) {
		return nil, fmt.Errorf("%w: XDG_CACHE_HOME %q is not absolute", ErrInvalidPath, cacheHome)
	}
	if stateHome != "" && !filepath.IsAbs(stateHome) {
		return nil, fmt.Errorf("%w: XDG_STATE_HOME %q is not absolute", ErrInvalidPath, stateHome)
	}
	return New(cacheHome, stateHome)
}

// CacheDir returns the pscku v1 cache root.
func (m *Manager) CacheDir() string {
	return m.cacheDir
}

// StateDir returns the pscku v1 durable state root.
func (m *Manager) StateDir() string {
	return m.stateDir
}

// GlobalMaintenancePath returns $XDG_CACHE_HOME/pscku/v1/.lock.
func (m *Manager) GlobalMaintenancePath() string {
	return filepath.Join(m.CacheDir(), ".lock")
}

// StateLockPath returns $XDG_STATE_HOME/pscku/v1/locks/state.lock.
func (m *Manager) StateLockPath() string {
	return filepath.Join(m.StateDir(), "locks", "state.lock")
}

// CacheResourcePath returns the documented cache resource lock path
// $XDG_CACHE_HOME/pscku/v1/locks/<kind>-<key>.lock. An empty key is accepted
// only for ResourceBudget, yielding the documented locks/budget.lock path.
func (m *Manager) CacheResourcePath(kind CacheResourceKind, key string) (string, error) {
	switch kind {
	case ResourceSource, ResourceEntry, ResourceBlob, ResourceBudget, ResourceGit:
	default:
		return "", fmt.Errorf("%w: unknown cache resource kind %q", ErrInvalidPath, kind)
	}
	if kind == ResourceBudget && key == "" {
		return filepath.Join(m.CacheDir(), "locks", "budget.lock"), nil
	}
	if err := validateToken(key); err != nil {
		return "", fmt.Errorf("%w: cache resource key: %v", ErrInvalidPath, err)
	}
	return filepath.Join(m.CacheDir(), "locks", string(kind)+"-"+key+".lock"), nil
}

// SourceRefreshPath returns the per-source refresh lock path
// $XDG_CACHE_HOME/pscku/v1/locks/source-<id>.lock. This lock may be held across
// that single source's refresh fetch/verify/commit, but is never held across
// unrelated network, build, or pacman work.
func (m *Manager) SourceRefreshPath(sourceID string) (string, error) {
	if err := validateToken(sourceID); err != nil {
		return "", fmt.Errorf("%w: source id: %v", ErrInvalidPath, err)
	}
	return filepath.Join(m.CacheDir(), "locks", "source-"+sourceID+".lock"), nil
}

// BuildGatePath returns the per-pkgbase build gate path
// $XDG_STATE_HOME/pscku/v1/locks/build-<sha256(pkgbase)>.lock.
func (m *Manager) BuildGatePath(pkgbase string) (string, error) {
	if err := validatePkgbase(pkgbase); err != nil {
		return "", fmt.Errorf("%w: pkgbase: %v", ErrInvalidPath, err)
	}
	sum := sha256.Sum256([]byte(pkgbase))
	return filepath.Join(m.StateDir(), "locks", "build-"+hex.EncodeToString(sum[:])+".lock"), nil
}

// CanonicalDBPath canonicalizes a pacman DBPath the same way libalpm does for
// the sentinel path: absolute, symlink-resolved, clean, and verified to be an
// existing directory. A trailing slash does not affect the result.
func CanonicalDBPath(dbPath string) (string, error) {
	if dbPath == "" {
		return "", fmt.Errorf("%w: DBPath is empty", ErrInvalidPath)
	}
	if strings.IndexByte(dbPath, 0) >= 0 {
		return "", fmt.Errorf("%w: DBPath contains NUL", ErrInvalidPath)
	}
	if !filepath.IsAbs(dbPath) {
		return "", fmt.Errorf("%w: DBPath %q is not absolute", ErrInvalidPath, dbPath)
	}
	resolved, err := filepath.EvalSymlinks(filepath.Clean(dbPath))
	if err != nil {
		return "", fmt.Errorf("%w: resolve DBPath %q: %v", ErrInvalidPath, dbPath, err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("%w: stat DBPath %q: %v", ErrInvalidPath, dbPath, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: DBPath %q is not a directory", ErrInvalidPath, dbPath)
	}
	return filepath.Clean(resolved), nil
}

// TransactionGatePath returns the per-DBPath advisory package transaction gate
// path $XDG_STATE_HOME/pscku/v1/locks/pacman-txn-<sha256(canonical DBPath)>.lock.
// It never creates or touches anything under DBPath and is not a substitute for
// pacman's <DBPath>/db.lck.
func (m *Manager) TransactionGatePath(dbPath string) (string, error) {
	canonical, err := CanonicalDBPath(dbPath)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(canonical))
	return filepath.Join(m.StateDir(), "locks", "pacman-txn-"+hex.EncodeToString(sum[:])+".lock"), nil
}

// PacmanTransactionGatePath is an explicit alias for TransactionGatePath.
func (m *Manager) PacmanTransactionGatePath(dbPath string) (string, error) {
	return m.TransactionGatePath(dbPath)
}

func validateToken(s string) error {
	if s == "" {
		return errors.New("empty value")
	}
	if len(s) > maxTokenLen {
		return fmt.Errorf("length %d exceeds %d", len(s), maxTokenLen)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !alnum {
				return fmt.Errorf("must start with ASCII letter or digit: %q", s)
			}
			continue
		}
		if alnum || c == '-' || c == '_' || c == '.' {
			continue
		}
		return fmt.Errorf("illegal character %q", c)
	}
	return nil
}

func validatePkgbase(s string) error {
	if s == "" {
		return errors.New("empty value")
	}
	if len(s) > maxPkgbaseLen {
		return fmt.Errorf("length %d exceeds %d", len(s), maxPkgbaseLen)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f || c == '/' || c == '\\' {
			return fmt.Errorf("illegal byte %q", c)
		}
	}
	if s[0] == '-' || s[0] == '.' {
		return fmt.Errorf("cannot start with %q", s[:1])
	}
	return nil
}

// ownedLockPath validates that path is a clean absolute path inside one of the
// manager's pscku-owned roots, is not named db.lck, and returns the owned v1
// root containing it and the root-relative path.
func (m *Manager) ownedLockPath(path string) (string, string, error) {
	if path == "" || strings.IndexByte(path, 0) >= 0 {
		return "", "", &UnavailableError{Path: path, Err: fmt.Errorf("%w: lock path is empty or contains NUL", ErrInvalidPath)}
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", "", &UnavailableError{Path: path, Err: fmt.Errorf("%w: lock path must be clean and absolute", ErrInvalidPath)}
	}
	if filepath.Base(path) == "db.lck" {
		return "", "", &UnavailableError{Path: path, Err: fmt.Errorf("%w: refusing to touch pacman lock file db.lck", ErrInvalidPath)}
	}
	for _, root := range []string{m.cacheDir, m.stateDir} {
		if within(root, path) {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return "", "", &UnavailableError{Path: path, Err: fmt.Errorf("%w: resolve lock path %q under %q: %v", ErrInvalidPath, path, root, err)}
			}
			return root, rel, nil
		}
	}
	return "", "", &UnavailableError{Path: path, Err: fmt.Errorf("%w: lock path must be inside %q or %q", ErrInvalidPath, m.cacheDir, m.stateDir)}
}

// validateLockPath validates that path is a clean absolute path inside one of
// the manager's pscku-owned roots, is not named db.lck, and returns the base
// whose private directory chain must be prepared by create-capable acquisition.
func (m *Manager) validateLockPath(path string) (string, error) {
	root, _, err := m.ownedLockPath(path)
	if err != nil {
		return "", err
	}
	if root == m.cacheDir {
		return m.cacheBase, nil
	}
	return m.stateBase, nil
}

func within(base, path string) bool {
	rel, err := filepath.Rel(base, path)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || filepath.IsAbs(rel) {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func checkPrivateDir(dir string, info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: directory %q is a symlink", ErrUnsafe, dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %q is not a directory", ErrUnsafe, dir)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: inspect owner of %q: unsupported file info", ErrUnsafe, dir)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%w: directory %q is owned by uid %d, want %d", ErrUnsafe, dir, st.Uid, os.Geteuid())
	}
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("%w: directory %q has group/world write permissions (%04o)", ErrUnsafe, dir, perm)
	}
	return nil
}

func ensurePrivateTree(root, target string) error {
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(root, 0o700); err != nil {
			return fmt.Errorf("create root %q: %w", root, err)
		}
		if err := os.Chmod(root, 0o700); err != nil {
			return fmt.Errorf("chmod root %q: %w", root, err)
		}
		info, err = os.Lstat(root)
	}
	if err != nil {
		return fmt.Errorf("stat root %q: %w", root, err)
	}
	if err := checkPrivateDir(root, info); err != nil {
		return err
	}

	rel, err := filepath.Rel(root, target)
	if err != nil {
		return fmt.Errorf("resolve relative path from %q to %q: %w", root, target, err)
	}
	if rel == "." {
		return nil
	}
	if rel == ".." || filepath.IsAbs(rel) || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%w: target %q is outside root %q", ErrUnsafe, target, root)
	}
	cur := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("%w: invalid directory component in %q", ErrUnsafe, target)
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			if mkErr := os.Mkdir(cur, 0o700); mkErr != nil {
				if !errors.Is(mkErr, os.ErrExist) {
					return fmt.Errorf("create directory %q: %w", cur, mkErr)
				}
			} else if chErr := os.Chmod(cur, 0o700); chErr != nil {
				return fmt.Errorf("chmod directory %q: %w", cur, chErr)
			}
			info, err = os.Lstat(cur)
		}
		if err != nil {
			return fmt.Errorf("stat directory %q: %w", cur, err)
		}
		if err := checkPrivateDir(cur, info); err != nil {
			return err
		}
	}
	return nil
}

// Acquire makes one fail-fast nonblocking flock attempt. If Options.Wait > 0 it
// retries with a bounded wait. It is equivalent to AcquireContext with
// context.Background.
func (m *Manager) Acquire(path string, mode Mode, opts Options) (*Lock, error) {
	return m.acquire(context.Background(), path, mode, opts)
}

// AcquireContext acquires a lock, optionally retrying until Options.Wait
// elapses or the context is canceled/deadline-exceeded. If Options.Wait <= 0
// and ctx has a deadline, retries are bounded by that deadline; otherwise
// acquisition is fail-fast.
func (m *Manager) AcquireContext(ctx context.Context, path string, mode Mode, opts Options) (*Lock, error) {
	if ctx == nil {
		return nil, &UnavailableError{Path: path, Err: errors.New("locks: nil context")}
	}
	return m.acquire(ctx, path, mode, opts)
}

func (m *Manager) acquire(ctx context.Context, path string, mode Mode, opts Options) (*Lock, error) {
	purpose := opts.Purpose
	if purpose == "" {
		purpose = filepath.Base(path)
	}
	if !mode.valid() {
		return nil, &UnavailableError{Purpose: purpose, Path: path, Err: fmt.Errorf("%w: invalid lock mode %d", ErrInvalidPath, int(mode))}
	}
	start := m.currentTime()
	if err := ctx.Err(); err != nil {
		return nil, m.busyError(purpose, path, mode, start, err)
	}

	root, err := m.validateLockPath(path)
	if err != nil {
		if ue, ok := err.(*UnavailableError); ok && ue.Purpose == "" {
			ue.Purpose = purpose
		}
		return nil, err
	}
	if err := ensurePrivateTree(root, filepath.Dir(path)); err != nil {
		return nil, &UnavailableError{Purpose: purpose, Path: path, Err: err}
	}

	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, &UnavailableError{Purpose: purpose, Path: path, Err: err}
	}
	fail := func(err error) (*Lock, error) {
		_ = f.Close()
		return nil, err
	}

	info, err := f.Stat()
	if err != nil {
		return fail(&UnavailableError{Purpose: purpose, Path: path, Err: fmt.Errorf("%w: stat %q: %v", ErrUnsafe, path, err)})
	}
	if !info.Mode().IsRegular() {
		return fail(&UnavailableError{Purpose: purpose, Path: path, Err: fmt.Errorf("%w: %q is not a regular file", ErrUnsafe, path)})
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fail(&UnavailableError{Purpose: purpose, Path: path, Err: fmt.Errorf("%w: inspect owner of %q: unsupported file info", ErrUnsafe, path)})
	}
	if int(st.Uid) != os.Geteuid() {
		return fail(&UnavailableError{Purpose: purpose, Path: path, Err: fmt.Errorf("%w: %q is owned by uid %d, want %d", ErrUnsafe, path, st.Uid, os.Geteuid())})
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fail(&UnavailableError{Purpose: purpose, Path: path, Err: fmt.Errorf("%w: %q has group/other permissions (%04o), want 0600", ErrUnsafe, path, perm)})
	}

	if err := m.lockFD(ctx, int(f.Fd()), path, mode, purpose, opts, start); err != nil {
		return fail(err)
	}

	return &Lock{file: f, path: path, mode: mode, purpose: purpose}, nil
}

func (m *Manager) currentTime() time.Time {
	if m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

func (m *Manager) sleepCtx(ctx context.Context, d time.Duration) error {
	if m.sleepFn != nil {
		return m.sleepFn(ctx, d)
	}
	return sleepContext(ctx, d)
}

func (m *Manager) busyError(purpose, path string, mode Mode, start time.Time, cause error) *BusyError {
	return &BusyError{
		Purpose: purpose,
		Path:    path,
		Mode:    mode,
		Waited:  m.currentTime().Sub(start),
		Cause:   cause,
	}
}

// lockFD performs a nonblocking flock attempt, retrying under the bounded wait
// from Options.Wait and/or a context deadline. It never sleeps unboundedly and
// never removes the lock file.
func (m *Manager) lockFD(ctx context.Context, fd int, path string, mode Mode, purpose string, opts Options, start time.Time) error {
	if err := ctx.Err(); err != nil {
		return m.busyError(purpose, path, mode, start, err)
	}
	busyErr := func(cause error) *BusyError {
		return m.busyError(purpose, path, mode, start, cause)
	}

	var waitDeadline time.Time
	hasWaitDeadline := false
	if opts.Wait > 0 {
		waitDeadline = start.Add(opts.Wait)
		hasWaitDeadline = true
	}
	_, ctxHasDeadline := ctx.Deadline()
	canWait := hasWaitDeadline || ctxHasDeadline

	poll := opts.PollInterval
	if poll <= 0 {
		poll = defaultPollInterval
	}

	how := syscall.LOCK_SH | syscall.LOCK_NB
	if mode == Exclusive {
		how = syscall.LOCK_EX | syscall.LOCK_NB
	}

	first := true
	for {
		if cerr := ctx.Err(); cerr != nil {
			return busyErr(cerr)
		}
		if !first && hasWaitDeadline && !m.currentTime().Before(waitDeadline) {
			return busyErr(nil)
		}
		err := m.tryFlock(fd, how)
		if err == nil {
			return nil
		}
		if isWouldBlock(err) {
			if !canWait {
				return busyErr(nil)
			}
			first = false
			delay := poll
			if hasWaitDeadline {
				remaining := waitDeadline.Sub(m.currentTime())
				if remaining <= 0 {
					return busyErr(nil)
				}
				if delay > remaining {
					delay = remaining
				}
			}
			if sleepErr := m.sleepCtx(ctx, delay); sleepErr != nil {
				return busyErr(sleepErr)
			}
			continue
		}
		return &UnavailableError{Purpose: purpose, Path: path, Err: err}
	}
}

func (m *Manager) tryFlock(fd int, how int) error {
	fn := m.flockFn
	if fn == nil {
		fn = syscall.Flock
	}
	for {
		err := fn(fd, how)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return err
	}
}

func isWouldBlock(err error) bool {
	return errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN)
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Class identifies a documented lock family for ordering enforcement.
type Class int

const (
	// ClassCacheMaintenance is the cache global maintenance lock (.lock).
	ClassCacheMaintenance Class = iota + 1
	// ClassCacheResource is an entry/blob/budget/git cache resource lock.
	ClassCacheResource
	// ClassSourceRefresh is the per-source refresh lock (also an inner cache
	// resource for ordering purposes, with its documented long-hold exception).
	ClassSourceRefresh
	// ClassState is the durable state lock.
	ClassState
	// ClassBuild is the per-pkgbase build gate.
	ClassBuild
	// ClassTransaction is the per-DBPath pscku package transaction gate.
	ClassTransaction
)

func (c Class) valid() bool {
	switch c {
	case ClassCacheMaintenance, ClassCacheResource, ClassSourceRefresh, ClassState, ClassBuild, ClassTransaction:
		return true
	default:
		return false
	}
}

// String returns the documented class name.
func (c Class) String() string {
	switch c {
	case ClassCacheMaintenance:
		return "cache-maintenance"
	case ClassCacheResource:
		return "cache-resource"
	case ClassSourceRefresh:
		return "source-refresh"
	case ClassState:
		return "state"
	case ClassBuild:
		return "build-gate"
	case ClassTransaction:
		return "transaction-gate"
	default:
		return fmt.Sprintf("class(%d)", int(c))
	}
}

func isInnerClass(c Class) bool {
	return c == ClassCacheResource || c == ClassState
}

// LockRequest is one lock in an ordered acquisition plan.
type LockRequest struct {
	Class   Class
	Mode    Mode
	Path    string
	Options Options
}

// ValidateOrder checks the documented acquisition ordering without touching the
// filesystem. Valid plans are exactly:
//
//	[build gate exclusive]
//	[transaction gate exclusive]
//	[transaction gate exclusive, cache-maintenance shared]
//	[transaction gate exclusive, cache-maintenance shared, inner]
//	[source refresh exclusive]
//	[source refresh exclusive, cache-maintenance exclusive]
//	[cache-maintenance shared|exclusive]
//	[cache-maintenance shared|exclusive, inner]
//
// where inner is exactly one of an exclusive cache-resource lock or a
// shared/exclusive state lock. Inner locks are never acquired without the
// cache-maintenance lock, at most one inner lock may be held at a time, and a
// source-refresh lock is never an inner lock.
func ValidateOrder(reqs []LockRequest) error {
	if len(reqs) == 0 {
		return fmt.Errorf("%w: no lock requests", ErrOrdering)
	}
	seen := make(map[string]struct{}, len(reqs))
	for i, r := range reqs {
		if !r.Class.valid() {
			return fmt.Errorf("%w: request %d has unknown class %d", ErrOrdering, i, int(r.Class))
		}
		if !r.Mode.valid() {
			return fmt.Errorf("%w: request %d has invalid mode %d", ErrOrdering, i, int(r.Mode))
		}
		if err := validateOrderPath(r.Path); err != nil {
			return fmt.Errorf("%w: request %d: %v", ErrOrdering, i, err)
		}
		if _, dup := seen[r.Path]; dup {
			return fmt.Errorf("%w: duplicate lock path %q", ErrOrdering, r.Path)
		}
		seen[r.Path] = struct{}{}
		switch r.Class {
		case ClassCacheMaintenance, ClassState:
			// Shared and exclusive modes are possible for these classes; the
			// plan checks below enforce where each mode is permitted.
		case ClassCacheResource, ClassSourceRefresh, ClassBuild, ClassTransaction:
			if r.Mode != Exclusive {
				return fmt.Errorf("%w: class %s requires exclusive mode", ErrOrdering, r.Class)
			}
		default:
			return fmt.Errorf("%w: request %d has unknown class %d", ErrOrdering, i, int(r.Class))
		}
	}

	first := reqs[0]
	switch first.Class {
	case ClassBuild:
		if len(reqs) != 1 {
			return fmt.Errorf("%w: build gate is standalone and cannot be nested with other locks", ErrOrdering)
		}
		return nil
	case ClassTransaction:
		if len(reqs) == 1 {
			return nil
		}
		if len(reqs) > 3 {
			return fmt.Errorf("%w: under the transaction gate only one shared cache-maintenance lock plus at most one inner lock is allowed", ErrOrdering)
		}
		if reqs[1].Class != ClassCacheMaintenance || reqs[1].Mode != Shared {
			return fmt.Errorf("%w: lock nested under transaction gate must be shared cache-maintenance", ErrOrdering)
		}
		if len(reqs) == 2 {
			return nil
		}
		return validateInnerLock(reqs[2], "transaction gate")
	case ClassSourceRefresh:
		if len(reqs) == 1 {
			return nil
		}
		if len(reqs) != 2 || reqs[1].Class != ClassCacheMaintenance || reqs[1].Mode != Exclusive {
			return fmt.Errorf("%w: source-refresh may only be followed by an exclusive cache-maintenance lock", ErrOrdering)
		}
		return nil
	case ClassCacheMaintenance:
		if first.Mode == Exclusive && len(reqs) > 1 {
			if !isInnerClass(reqs[1].Class) {
				return fmt.Errorf("%w: lock %s cannot be nested under cache-maintenance", ErrOrdering, reqs[1].Class)
			}
		}
		if len(reqs) == 1 {
			return nil
		}
		if len(reqs) > 2 {
			return fmt.Errorf("%w: at most one inner lock may be held with cache-maintenance", ErrOrdering)
		}
		return validateInnerLock(reqs[1], "cache-maintenance")
	default:
		if isInnerClass(first.Class) {
			return fmt.Errorf("%w: inner lock %s requires cache-maintenance first", ErrOrdering, first.Class)
		}
		return fmt.Errorf("%w: unsupported first lock class %s", ErrOrdering, first.Class)
	}
}

func validateOrderPath(path string) error {
	if path == "" {
		return errors.New("empty lock path")
	}
	if strings.IndexByte(path, 0) >= 0 {
		return errors.New("lock path contains NUL")
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("lock path %q is not absolute", path)
	}
	if filepath.Clean(path) != path {
		return fmt.Errorf("lock path %q is not clean", path)
	}
	if path == string(filepath.Separator) {
		return errors.New("lock path must not be the filesystem root")
	}
	if filepath.Base(path) == "db.lck" {
		return errors.New("refusing to touch pacman lock file db.lck")
	}
	return nil
}

func validateInnerLock(r LockRequest, outer string) error {
	if !isInnerClass(r.Class) {
		return fmt.Errorf("%w: lock %s cannot be nested under %s cache-maintenance", ErrOrdering, r.Class, outer)
	}
	if r.Class == ClassCacheResource && r.Mode != Exclusive {
		return fmt.Errorf("%w: cache-resource inner lock requires exclusive mode", ErrOrdering)
	}
	if r.Class == ClassState && !r.Mode.valid() {
		return fmt.Errorf("%w: invalid inner state lock mode", ErrOrdering)
	}
	return nil
}

// AcquireOrdered validates reqs and acquires the locks in the given order. If a
// later acquisition fails, already acquired locks are released in reverse
// order. On success the caller releases the whole set in reverse order via
// LockSet.Release.
func (m *Manager) AcquireOrdered(ctx context.Context, reqs ...LockRequest) (*LockSet, error) {
	if ctx == nil {
		return nil, &UnavailableError{Err: errors.New("locks: nil context")}
	}
	if err := ValidateOrder(reqs); err != nil {
		return nil, err
	}
	// Validate every path shape before creating any directories or locks.
	for _, r := range reqs {
		if _, err := m.validateLockPath(r.Path); err != nil {
			if ue, ok := err.(*UnavailableError); ok && ue.Purpose == "" {
				ue.Purpose = r.Options.Purpose
			}
			return nil, err
		}
	}
	set := &LockSet{}
	for _, r := range reqs {
		l, err := m.AcquireContext(ctx, r.Path, r.Mode, r.Options)
		if err != nil {
			if relErr := set.Release(); relErr != nil {
				return nil, errors.Join(err, relErr)
			}
			return nil, err
		}
		set.locks = append(set.locks, l)
	}
	return set, nil
}

// LockSet is a group of locks acquired in order. Release unlocks them in
// reverse order without unlinking their files and is idempotent.
type LockSet struct {
	mu       sync.Mutex
	locks    []*Lock
	released bool
}

// Len returns the number of locks in the set.
func (s *LockSet) Len() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.locks)
}

// Release releases all locks in reverse acquisition order.
func (s *LockSet) Release() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.released {
		return nil
	}
	s.released = true
	var errs []error
	for i := len(s.locks) - 1; i >= 0; i-- {
		if err := s.locks[i].Release(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
