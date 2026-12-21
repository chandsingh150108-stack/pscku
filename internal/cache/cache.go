// Package cache implements pscku-owned, content-addressed cache storage.
//
// All state is kept below a single caller-supplied private cache root. Blobs
// are immutable files named by their lowercase SHA-256 digest under
// blobs/sha256/ab/<remaining-hex>, created through an exclusively opened,
// fsynced temporary file in tmp/ and published with an atomic rename. Blobs
// are never modified in place and every read re-verifies the complete contents
// before returning them. Corrupt or oversized blobs are moved to quarantine/,
// together with a non-secret JSON reason record, and are never returned.
//
// The package never follows symlinks inside the cache root: directory walks
// use openat(2) with O_NOFOLLOW, and files are opened relatively to a directory
// descriptor. It never references or deletes pacman cache files, databases, or
// locks; cleanup only considers pscku-named entries in tmp/ and quarantine/.
package cache

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// DefaultMaxBlobSize is the default streaming size limit for a blob when
	// Config.MaxBlobSize is zero.
	DefaultMaxBlobSize int64 = 1 << 30 // 1 GiB

	// QuarantineSchema is the schema identifier of quarantine reason records.
	QuarantineSchema = "pscku.cache.quarantine.v1"

	tempPrefix = "pscku-tmp-"
	reasonFile = "reason.json"
	blobName   = "blob"
)

// Default cleanup policy values. They are applied when the corresponding
// CleanupOptions field is zero.
const (
	DefaultTempMaxAge            = 24 * time.Hour
	DefaultQuarantineMaxAge      = 7 * 24 * time.Hour
	DefaultQuarantineMaxEntries  = 256
	DefaultQuarantineMaxBytes    = 128 << 20
	DefaultCleanupMaxScan        = 10000
	DefaultCleanupMaxRemovals    = 1000
	DefaultUsageMaxEntries       = 100000
	maxQuarantineIDRandomHex     = 4
	maxQuarantineReasonLen       = 256
	maxReasonFileSize            = 16 << 10
	maxQuarantineChildrenPerItem = 256

	defaultBlobLockWait  = 2 * time.Second
	blobLockPollInterval = 10 * time.Millisecond
)

// Sentinel errors returned by the cache. Errors from underlying operations are
// wrapped with %w where applicable.
var (
	ErrInvalidDigest = errors.New("cache: invalid sha256 digest")
	ErrTooLarge      = errors.New("cache: blob exceeds size limit")
	ErrVerifyFailed  = errors.New("cache: verification failed")
	ErrCorrupt       = errors.New("cache: corrupt cached blob")
	ErrNotFound      = errors.New("cache: blob not found")
	ErrUnsafePath    = errors.New("cache: unsafe cache path")
	ErrProtected     = errors.New("cache: blob is protected")
	ErrPinned        = errors.New("cache: blob is pinned")
	ErrLeased        = errors.New("cache: blob is leased")
	ErrClosed        = errors.New("cache: cache is closed")
	ErrInvalidOption = errors.New("cache: invalid option")
	ErrLockBusy      = errors.New("cache: blob lock busy")
)

// Config configures a Cache opened at a private cache root.
type Config struct {
	// MaxBlobSize bounds the bytes accepted into a single blob, both while
	// streaming a new blob and while re-verifying an existing blob. Zero uses
	// DefaultMaxBlobSize; negative values are rejected.
	MaxBlobSize int64

	// Now supplies the clock used for quarantine reason records and cleanup
	// age calculations. Nil uses time.Now.
	Now func() time.Time

	// IsPinned reports whether digest has a durable retention pin. It is
	// consulted before deleting a blob. A non-nil error fails closed: the blob
	// is not deleted and the error is returned.
	IsPinned func(digest string) (bool, error)

	// IsLeased reports whether digest is covered by an active lease. It is
	// consulted before deleting a blob and fails closed on error.
	IsLeased func(digest string) (bool, error)

	// FSOps injects filesystem operations for the new read-only/mutation
	// helpers. Nil uses DefaultFSOps().
	FSOps *FSOps
}

// BlobInfo identifies verified immutable blob bytes.
type BlobInfo struct {
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

// Blob is an open, verified blob reader. Its file descriptor is positioned at
// the start of the verified bytes and refers to the verified inode, so later
// path changes cannot redirect reads to different bytes.
type Blob struct {
	file *os.File
	info BlobInfo
}

// Read implements io.Reader.
func (b *Blob) Read(p []byte) (int, error) {
	if b == nil || b.file == nil {
		return 0, errors.New("cache: read on nil blob")
	}
	return b.file.Read(p)
}

// Close closes the underlying blob descriptor.
func (b *Blob) Close() error {
	if b == nil || b.file == nil {
		return nil
	}
	return b.file.Close()
}

// Info returns the verified digest and size of the blob.
func (b *Blob) Info() BlobInfo {
	if b == nil {
		return BlobInfo{}
	}
	return b.info
}

// Digest returns the verified SHA-256 digest.
func (b *Blob) Digest() string { return b.Info().Digest }

// Size returns the verified byte length.
func (b *Blob) Size() int64 { return b.Info().Size }

// QuarantineRecord is the non-secret metadata stored next to quarantined
// bytes. It intentionally contains no URLs, headers, or other request data.
type QuarantineRecord struct {
	Schema         string    `json:"schema"`
	ID             string    `json:"id"`
	Digest         string    `json:"digest"`
	Reason         string    `json:"reason"`
	ObservedDigest string    `json:"observed_digest,omitempty"`
	ObservedSize   int64     `json:"observed_size"`
	QuarantinedAt  time.Time `json:"quarantined_at"`
}

// Usage reports bounded accounting for regular files below the cache root.
// AllocatedBytes is computed from st_blocks*512 and work with hard-linked
// files counted once by device/inode; TotalBytes is the logical byte sum.
type Usage struct {
	BlobFiles       int64 `json:"blob_files"`
	BlobBytes       int64 `json:"blob_bytes"`
	TempFiles       int64 `json:"temp_files"`
	TempBytes       int64 `json:"temp_bytes"`
	QuarantineFiles int64 `json:"quarantine_files"`
	QuarantineBytes int64 `json:"quarantine_bytes"`
	OtherFiles      int64 `json:"other_files"`
	OtherBytes      int64 `json:"other_bytes"`
	TotalFiles      int64 `json:"total_files"`
	TotalBytes      int64 `json:"total_bytes"`
	AllocatedBytes  int64 `json:"allocated_bytes"`
	Inodes          int64 `json:"inodes"`
	Truncated       bool  `json:"truncated"`
	ScannedEntries  int64 `json:"scanned_entries"`
}

// UsageOptions bounds a Usage scan.
type UsageOptions struct {
	MaxEntries int
}

// CleanupOptions controls safe cleanup of pscku-owned temporary and quarantine
// entries. Zero fields use the package defaults; negative durations/limits are
// rejected.
type CleanupOptions struct {
	Now                  time.Time
	TempMaxAge           time.Duration
	QuarantineMaxAge     time.Duration
	QuarantineMaxEntries int
	QuarantineMaxBytes   int64
	MaxScan              int
	MaxRemovals          int
}

// CleanupResult summarizes removals performed by Cleanup.
type CleanupResult struct {
	RemovedTemps           int   `json:"removed_temps"`
	RemovedTempBytes       int64 `json:"removed_temp_bytes"`
	RemovedQuarantine      int   `json:"removed_quarantine"`
	RemovedQuarantineBytes int64 `json:"removed_quarantine_bytes"`
	ScannedEntries         int   `json:"scanned_entries"`
	Truncated              bool  `json:"truncated"`
}

// fsOps holds injectable filesystem primitives. Tests replace fields before
// use to inject durability or random-source faults. It is not mutated by the
// cache during normal operation.
type fsOps struct {
	syncFile func(*os.File) error
	syncDir  func(int) error
	renameAt func(oldDirFd int, oldName string, newDirFd int, newName string) error
	unlinkAt func(dirFd int, name string) error
	rand     io.Reader
}

func defaultFSOps() fsOps {
	return fsOps{
		syncFile: func(f *os.File) error { return f.Sync() },
		syncDir:  func(fd int) error { return syscall.Fsync(fd) },
		renameAt: func(oldDirFd int, oldName string, newDirFd int, newName string) error {
			return syscall.Renameat(oldDirFd, oldName, newDirFd, newName)
		},
		unlinkAt: func(dirFd int, name string) error { return syscall.Unlinkat(dirFd, name) },
		rand:     rand.Reader,
	}
}

// Cache is a handle to a private cache root. It is safe for concurrent use by
// multiple goroutines and coordinates mutating blob operations across
// processes with advisory flock(2) sidecar locks.
type Cache struct {
	root        string
	rootFD      *os.File
	maxBlobSize int64
	cfg         Config
	fs          fsOps
	closed      atomic.Bool
}

// Open validates or creates the private cache root and its fixed subdirectories
// with mode 0700, then returns a Cache handle. The root must be an absolute,
// user-owned directory with exact mode 0700 and no symlink at its final path.
// Missing fixed subdirectories are created explicitly with mode 0700; existing
// subdirectories with unsafe ownership, type, or mode are rejected.
func Open(root string, cfg Config) (*Cache, error) {
	if root == "" {
		return nil, fmt.Errorf("%w: empty cache root", ErrInvalidOption)
	}
	if !filepath.IsAbs(root) {
		return nil, fmt.Errorf("%w: cache root %q is not absolute", ErrInvalidOption, root)
	}
	if cfg.MaxBlobSize < 0 {
		return nil, fmt.Errorf("%w: negative max blob size", ErrInvalidOption)
	}
	if cfg.MaxBlobSize == 0 {
		cfg.MaxBlobSize = DefaultMaxBlobSize
	}
	cleaned := filepath.Clean(root)
	if cleaned == string(filepath.Separator) {
		return nil, fmt.Errorf("%w: refusing filesystem root as cache root", ErrInvalidOption)
	}
	if err := preparePrivateRoot(cleaned); err != nil {
		return nil, err
	}

	fd, err := syscall.Open(cleaned, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if err == syscall.ELOOP {
			return nil, fmt.Errorf("%w: cache root %q is a symlink", ErrUnsafePath, cleaned)
		}
		return nil, fmt.Errorf("cache: open root %q: %w", cleaned, err)
	}
	rootFile := os.NewFile(uintptr(fd), cleaned)
	if err := checkPrivateDirFd(fd, cleaned); err != nil {
		_ = rootFile.Close()
		return nil, err
	}

	c := &Cache{
		root:        cleaned,
		rootFD:      rootFile,
		maxBlobSize: cfg.MaxBlobSize,
		cfg:         cfg,
		fs:          defaultFSOps(),
	}

	// Create/validate fixed top-level directories and blobs/sha256.
	for _, name := range []string{"tmp", "blobs", "quarantine", "locks"} {
		subFd, err := c.openOrCreateDirAt(fd, name, filepath.Join(cleaned, name))
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		if name == "blobs" {
			shaFd, err := c.openOrCreateDirAt(subFd, "sha256", filepath.Join(cleaned, "blobs", "sha256"))
			if err != nil {
				_ = syscall.Close(subFd)
				_ = c.Close()
				return nil, err
			}
			_ = syscall.Close(shaFd)
		}
		_ = syscall.Close(subFd)
	}
	return c, nil
}

// Root returns the cleaned root path supplied to Open.
func (c *Cache) Root() string {
	if c == nil {
		return ""
	}
	return c.root
}

// MaxBlobSize returns the effective streaming size limit.
func (c *Cache) MaxBlobSize() int64 {
	if c == nil {
		return 0
	}
	return c.maxBlobSize
}

// Close releases the root directory descriptor. It is idempotent.
func (c *Cache) Close() error {
	if c == nil || c.rootFD == nil {
		return nil
	}
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	return c.rootFD.Close()
}

func (c *Cache) now() time.Time {
	var t time.Time
	if c.cfg.Now != nil {
		t = c.cfg.Now()
	} else {
		t = time.Now()
	}
	return t.UTC()
}

func preparePrivateRoot(root string) error {
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(root, 0o700); err != nil {
			return fmt.Errorf("cache: create root %q: %w", root, err)
		}
		if err := os.Chmod(root, 0o700); err != nil {
			return fmt.Errorf("cache: chmod root %q: %w", root, err)
		}
		info, err = os.Lstat(root)
	}
	if err != nil {
		return fmt.Errorf("cache: stat root %q: %w", root, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: cache root %q is a symlink", ErrUnsafePath, root)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: cache root %q is not a directory", ErrUnsafePath, root)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		return fmt.Errorf("%w: cache root %q has mode %04o, want 0700", ErrUnsafePath, root, perm)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: cannot inspect owner of cache root %q", ErrUnsafePath, root)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%w: cache root %q is owned by uid %d, want %d", ErrUnsafePath, root, st.Uid, os.Geteuid())
	}
	return nil
}

func checkPrivateDirFd(fd int, label string) error {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return fmt.Errorf("cache: stat directory %q: %w", label, err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return fmt.Errorf("%w: %q is not a directory", ErrUnsafePath, label)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%w: directory %q is owned by uid %d, want %d", ErrUnsafePath, label, st.Uid, os.Geteuid())
	}
	if perm := st.Mode & 0o777; perm != 0o700 {
		return fmt.Errorf("%w: directory %q has mode %04o, want 0700", ErrUnsafePath, label, perm)
	}
	return nil
}

func checkPrivateRegularFd(fd int, label string) (*syscall.Stat_t, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("cache: stat file %q: %w", label, err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrUnsafePath, label)
	}
	if int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("%w: file %q is owned by uid %d, want %d", ErrUnsafePath, label, st.Uid, os.Geteuid())
	}
	if st.Mode&0o077 != 0 {
		return nil, fmt.Errorf("%w: file %q has group/world permissions (%04o)", ErrUnsafePath, label, st.Mode&0o777)
	}
	return &st, nil
}

func validateDigest(digest string) error {
	if len(digest) != sha256.Size*2 {
		return fmt.Errorf("%w: wrong length", ErrInvalidDigest)
	}
	for i := 0; i < len(digest); i++ {
		ch := digest[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return fmt.Errorf("%w: non-lowercase-hex character", ErrInvalidDigest)
		}
	}
	return nil
}

func splitDigest(digest string) (prefix, rest string, err error) {
	if err := validateDigest(digest); err != nil {
		return "", "", err
	}
	return digest[:2], digest[2:], nil
}

func isLowerHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return false
		}
	}
	return true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isTempName(name string) bool {
	if !strings.HasPrefix(name, tempPrefix) {
		return false
	}
	rest := name[len(tempPrefix):]
	return len(rest) == 32 && isLowerHex(rest)
}

func isQuarantineID(name string) bool {
	if !strings.HasPrefix(name, "q-") {
		return false
	}
	parts := strings.Split(name[2:], "-")
	if len(parts) != 3 {
		return false
	}
	randomHex := parts[2]
	return len(parts[0]) == 12 && isLowerHex(parts[0]) &&
		len(parts[1]) > 0 && allDigits(parts[1]) &&
		(len(randomHex) == 2*maxQuarantineIDRandomHex || len(randomHex) == 4) &&
		isLowerHex(randomHex)
}

func validateReason(reason string) error {
	if reason == "" || len(reason) > maxQuarantineReasonLen {
		return fmt.Errorf("%w: quarantine reason must be 1..%d bytes", ErrInvalidOption, maxQuarantineReasonLen)
	}
	for i := 0; i < len(reason); i++ {
		if reason[i] < 0x20 || reason[i] == 0x7f {
			return fmt.Errorf("%w: quarantine reason contains control characters", ErrInvalidOption)
		}
	}
	return nil
}

func (c *Cache) checkOpen() error {
	if c == nil || c.rootFD == nil {
		return ErrClosed
	}
	if c.closed.Load() {
		return ErrClosed
	}
	return nil
}

// openDirPath opens a fixed directory chain below the cache root using
// openat(2) with O_DIRECTORY|O_NOFOLLOW at each step. Caller owns the returned
// descriptor. With no parts it returns a fresh descriptor for the root itself.
func (c *Cache) openDirPath(parts ...string) (int, error) {
	if err := c.checkOpen(); err != nil {
		return -1, err
	}
	if len(parts) == 0 {
		fd, err := syscall.Openat(int(c.rootFD.Fd()), ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if err != nil {
			return -1, fmt.Errorf("cache: open root directory: %w", err)
		}
		return fd, nil
	}
	cur := int(c.rootFD.Fd())
	owned := false
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.ContainsRune(part, '/') {
			if owned {
				_ = syscall.Close(cur)
			}
			return -1, fmt.Errorf("%w: invalid path component %q", ErrUnsafePath, part)
		}
		next, err := syscall.Openat(cur, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if owned {
			_ = syscall.Close(cur)
		}
		if err != nil {
			if err == syscall.ELOOP || err == syscall.ENOTDIR {
				return -1, fmt.Errorf("%w: directory %q is a symlink or not a directory: %v", ErrUnsafePath, part, err)
			}
			return -1, fmt.Errorf("cache: open directory %q: %w", part, err)
		}
		if err := checkPrivateDirFd(next, part); err != nil {
			_ = syscall.Close(next)
			return -1, err
		}
		cur = next
		owned = true
	}
	return cur, nil
}

func (c *Cache) openOrCreateDirAt(parentFd int, name, label string) (int, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') {
		return -1, fmt.Errorf("%w: invalid directory name %q", ErrUnsafePath, name)
	}
	openFlags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	fd, err := syscall.Openat(parentFd, name, openFlags, 0)
	created := false
	if err != nil {
		if err != syscall.ENOENT {
			if err == syscall.ELOOP || err == syscall.ENOTDIR {
				return -1, fmt.Errorf("%w: %s is a symlink or not a directory", ErrUnsafePath, label)
			}
			return -1, fmt.Errorf("cache: open directory %q: %w", label, err)
		}
		if mkErr := syscall.Mkdirat(parentFd, name, 0o700); mkErr != nil && mkErr != syscall.EEXIST {
			return -1, fmt.Errorf("cache: create directory %q: %w", label, mkErr)
		}
		created = true
		fd, err = syscall.Openat(parentFd, name, openFlags, 0)
		if err != nil {
			if err == syscall.ELOOP || err == syscall.ENOTDIR {
				return -1, fmt.Errorf("%w: %s is a symlink or not a directory", ErrUnsafePath, label)
			}
			return -1, fmt.Errorf("cache: open directory %q: %w", label, err)
		}
	}
	if created {
		if err := syscall.Fchmod(fd, 0o700); err != nil {
			_ = syscall.Close(fd)
			return -1, fmt.Errorf("cache: chmod directory %q: %w", label, err)
		}
	}
	if err := checkPrivateDirFd(fd, label); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	if created {
		if err := c.fs.syncDir(parentFd); err != nil {
			_ = syscall.Close(fd)
			return -1, fmt.Errorf("cache: sync parent of %q: %w", label, err)
		}
	}
	return fd, nil
}

func (c *Cache) lockBlob(digest string) (func(), error) {
	return c.lockBlobContext(context.Background(), digest, defaultBlobLockWait)
}

// AcquireBlobLock acquires the strict per-digest blob lock used by cache
// mutations. Callers must invoke the returned release function exactly once
// (it is idempotent). Acquisition is nonblocking at the syscall level and
// retries for at most two seconds, or until ctx is done. Existing lock files
// must be exact 0600, single-link, euid-owned regular files with no special
// bits or symlink and are never chmod'ed; only a newly created lock inode is
// fchmod'ed to 0600.
func (c *Cache) AcquireBlobLock(ctx context.Context, digest string) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return c.lockBlobContext(ctx, digest, defaultBlobLockWait)
}

func (c *Cache) lockBlobContext(ctx context.Context, digest string, wait time.Duration) (func(), error) {
	if err := c.checkOpen(); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLockBusy, err)
	}
	if err := validateDigest(digest); err != nil {
		return nil, err
	}
	locksFd, err := c.openDirPath("locks")
	if err != nil {
		return nil, err
	}
	defer syscall.Close(locksFd)
	name := "blob-" + digest + ".lock"
	fd, created, err := openBlobLockFileAt(locksFd, name)
	if err != nil {
		return nil, err
	}
	if created {
		// Only a descriptor for a newly created lock inode may have its exact
		// mode established because openat's creation mode is subject to umask.
		// Existing lock files are validated and never chmod'ed.
		for {
			err = syscall.Fchmod(fd, 0o600)
			if err != syscall.EINTR {
				break
			}
		}
		if err != nil {
			_ = syscall.Close(fd)
			return nil, fmt.Errorf("cache: establish mode 0600 on new lock %q: %w", name, err)
		}
	}
	if _, err := checkStrictBlobLockFd(fd, name); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	if err := flockExclusiveBounded(ctx, fd, name, wait); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			for {
				unlockErr := syscall.Flock(fd, syscall.LOCK_UN)
				if unlockErr != syscall.EINTR {
					break
				}
			}
			_ = syscall.Close(fd)
		})
	}, nil
}

func openBlobLockFileAt(dirFd int, name string) (int, bool, error) {
	existingFlags := syscall.O_RDWR | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	createFlags := existingFlags | syscall.O_CREAT | syscall.O_EXCL
	const maxAttempts = 8
	for attempt := 0; attempt < maxAttempts; attempt++ {
		fd, err := syscall.Openat(dirFd, name, existingFlags, 0)
		if err == nil {
			return fd, false, nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if errors.Is(err, syscall.ENOENT) {
			createdFd, createErr := syscall.Openat(dirFd, name, createFlags, 0o600)
			if createErr == nil {
				return createdFd, true, nil
			}
			if errors.Is(createErr, syscall.EINTR) || errors.Is(createErr, syscall.EEXIST) {
				continue
			}
			if errors.Is(createErr, syscall.ELOOP) {
				return -1, false, fmt.Errorf("%w: lock %q is a symlink", ErrUnsafePath, name)
			}
			if errors.Is(createErr, syscall.EISDIR) {
				return -1, false, fmt.Errorf("%w: lock %q is not a regular file", ErrUnsafePath, name)
			}
			return -1, false, fmt.Errorf("cache: create lock %q: %w", name, createErr)
		}
		if errors.Is(err, syscall.ELOOP) {
			return -1, false, fmt.Errorf("%w: lock %q is a symlink", ErrUnsafePath, name)
		}
		if errors.Is(err, syscall.EISDIR) {
			return -1, false, fmt.Errorf("%w: lock %q is not a regular file", ErrUnsafePath, name)
		}
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return -1, false, fmt.Errorf("%w: lock %q cannot be opened safely: %w", ErrUnsafePath, name, err)
		}
		return -1, false, fmt.Errorf("cache: open lock %q: %w", name, err)
	}
	return -1, false, fmt.Errorf("cache: lock %q changed concurrently while opening", name)
}

func checkStrictBlobLockFd(fd int, name string) (*syscall.Stat_t, error) {
	var st syscall.Stat_t
	for {
		err := syscall.Fstat(fd, &st)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("cache: stat lock %q: %w", name, err)
		}
		break
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		if st.Mode&syscall.S_IFMT == syscall.S_IFLNK {
			return nil, fmt.Errorf("%w: lock %q is a symlink", ErrUnsafePath, name)
		}
		return nil, fmt.Errorf("%w: lock %q is not a regular file", ErrUnsafePath, name)
	}
	if int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("%w: lock %q is owned by uid %d, want %d", ErrUnsafePath, name, st.Uid, os.Geteuid())
	}
	if st.Nlink != 1 {
		return nil, fmt.Errorf("%w: lock %q has %d links, want exactly 1", ErrUnsafePath, name, st.Nlink)
	}
	if mode := st.Mode & 0o7777; mode != 0o600 {
		return nil, fmt.Errorf("%w: lock %q mode is %04o, want exactly 0600", ErrUnsafePath, name, mode)
	}
	return &st, nil
}

func flockExclusiveBounded(ctx context.Context, fd int, name string, wait time.Duration) error {
	var deadline time.Time
	hasDeadline := wait > 0
	if hasDeadline {
		deadline = time.Now().Add(wait)
	}
	first := true
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("%w: lock %q: %w", ErrLockBusy, name, err)
		}
		if !first && hasDeadline && !time.Now().Before(deadline) {
			return fmt.Errorf("%w: lock %q busy after %s", ErrLockBusy, name, wait)
		}
		err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			return fmt.Errorf("cache: lock %q: %w", name, err)
		}
		if !hasDeadline {
			return fmt.Errorf("%w: lock %q busy", ErrLockBusy, name)
		}
		first = false
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("%w: lock %q busy after %s", ErrLockBusy, name, wait)
		}
		delay := blobLockPollInterval
		if delay > remaining {
			delay = remaining
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return fmt.Errorf("%w: lock %q: %w", ErrLockBusy, name, ctx.Err())
		case <-timer.C:
		}
	}
}

// createExclusiveFileAt creates a new uniquely named file in dirFd with
// O_CREAT|O_EXCL|O_NOFOLLOW and the requested mode, enforcing the mode via
// fchmod so it is independent of umask.
func (c *Cache) createExclusiveFileAt(dirFd int, prefix string, mode uint32) (string, *os.File, error) {
	if c.fs.rand == nil {
		return "", nil, errors.New("cache: nil random source")
	}
	rb := make([]byte, 16)
	for attempt := 0; attempt < 16; attempt++ {
		if _, err := io.ReadFull(c.fs.rand, rb); err != nil {
			return "", nil, fmt.Errorf("cache: random temp name: %w", err)
		}
		name := prefix + hex.EncodeToString(rb)
		fd, err := syscall.Openat(dirFd, name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, mode)
		if err == syscall.EEXIST {
			continue
		}
		if err != nil {
			if err == syscall.ELOOP {
				return "", nil, fmt.Errorf("%w: temp %q is a symlink", ErrUnsafePath, name)
			}
			return "", nil, fmt.Errorf("cache: create temp %q: %w", name, err)
		}
		f := os.NewFile(uintptr(fd), name)
		if err := syscall.Fchmod(fd, mode); err != nil {
			_ = f.Close()
			_ = syscall.Unlinkat(dirFd, name)
			return "", nil, fmt.Errorf("cache: chmod temp %q: %w", name, err)
		}
		if _, err := checkPrivateRegularFd(fd, name); err != nil {
			_ = f.Close()
			_ = syscall.Unlinkat(dirFd, name)
			return "", nil, err
		}
		return name, f, nil
	}
	return "", nil, errors.New("cache: exhausted temp name attempts")
}

// verifyFd hashes f from offset zero, enforcing maxSize while streaming and
// leaving the descriptor position unspecified on return.
func verifyFd(f *os.File, maxSize int64) (observedDigest string, observedSize int64, err error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", 0, err
	}
	h := sha256.New()
	buf := make([]byte, 32*1024)
	var size int64
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			size += int64(n)
			if size > maxSize {
				return "", size, fmt.Errorf("%w: exceeds %d bytes", ErrTooLarge, maxSize)
			}
			_, _ = h.Write(buf[:n])
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "", size, rerr
		}
	}
	return hex.EncodeToString(h.Sum(nil)), size, nil
}

// openBlobFile opens the digest path without following symlinks, verifies that
// the final object is a private regular file owned by the current user with one
// link, and returns the open descriptor plus the open prefix directory fd
// (which the caller must close).
func (c *Cache) openBlobFile(digest string) (*os.File, int, error) {
	prefix, rest, err := splitDigest(digest)
	if err != nil {
		return nil, -1, err
	}
	prefixFd, err := c.openDirPath("blobs", "sha256", prefix)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, -1, fmt.Errorf("%w: %w", ErrNotFound, os.ErrNotExist)
		}
		return nil, -1, err
	}
	fd, err := syscall.Openat(prefixFd, rest, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		_ = syscall.Close(prefixFd)
		switch err {
		case syscall.ENOENT:
			return nil, -1, fmt.Errorf("%w: %w", ErrNotFound, os.ErrNotExist)
		case syscall.ELOOP:
			return nil, -1, fmt.Errorf("%w: blob %s is a symlink", ErrUnsafePath, digest)
		case syscall.ENOTDIR:
			return nil, -1, fmt.Errorf("%w: blob %s path is not a directory", ErrUnsafePath, digest)
		default:
			return nil, -1, fmt.Errorf("cache: open blob %s: %w", digest, err)
		}
	}
	st, err := checkPrivateRegularFd(fd, digest)
	if err != nil {
		_ = syscall.Close(fd)
		_ = syscall.Close(prefixFd)
		return nil, -1, err
	}
	if st.Nlink != 1 {
		_ = syscall.Close(fd)
		_ = syscall.Close(prefixFd)
		return nil, -1, fmt.Errorf("%w: blob %s has %d links", ErrUnsafePath, digest, st.Nlink)
	}
	return os.NewFile(uintptr(fd), digest), prefixFd, nil
}

// Put streams r into a uniquely created temporary file, computes SHA-256 and
// size while enforcing MaxBlobSize, fsyncs it, sets mode 0400, and atomically
// publishes it under its digest. A known-good existing blob is preserved; a
// corrupt existing blob at the digest path is quarantined before replacement.
func (c *Cache) Put(r io.Reader) (BlobInfo, error) {
	return c.put(r, "", -1)
}

// PutExpect behaves like Put but also requires the streamed bytes to match the
// expected digest and exact size. Mismatches remove the temporary file and
// return an error wrapping ErrVerifyFailed; nothing is published.
func (c *Cache) PutExpect(r io.Reader, expectedDigest string, expectedSize int64) (BlobInfo, error) {
	if err := validateDigest(expectedDigest); err != nil {
		return BlobInfo{}, err
	}
	if expectedSize < 0 {
		return BlobInfo{}, fmt.Errorf("%w: negative expected size", ErrInvalidOption)
	}
	if c.maxBlobSize > 0 && expectedSize > c.maxBlobSize {
		return BlobInfo{}, fmt.Errorf("%w: expected size %d exceeds limit %d", ErrTooLarge, expectedSize, c.maxBlobSize)
	}
	return c.put(r, expectedDigest, expectedSize)
}

func (c *Cache) put(r io.Reader, expectedDigest string, expectedSize int64) (BlobInfo, error) {
	if err := c.checkOpen(); err != nil {
		return BlobInfo{}, err
	}
	if r == nil {
		return BlobInfo{}, fmt.Errorf("%w: nil reader", ErrInvalidOption)
	}
	limit := c.maxBlobSize
	limitIsExpected := false
	if expectedDigest != "" && expectedSize < limit {
		limit = expectedSize
		limitIsExpected = true
	}

	tmpDirFd, err := c.openDirPath("tmp")
	if err != nil {
		return BlobInfo{}, err
	}
	name, f, err := c.createExclusiveFileAt(tmpDirFd, tempPrefix, 0o600)
	if err != nil {
		_ = syscall.Close(tmpDirFd)
		return BlobInfo{}, err
	}
	closed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
		_ = c.fs.unlinkAt(tmpDirFd, name)
		_ = syscall.Close(tmpDirFd)
	}()

	h := sha256.New()
	buf := make([]byte, 32*1024)
	var size int64
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			size += int64(n)
			if size > limit {
				if limitIsExpected {
					return BlobInfo{}, fmt.Errorf("%w: %w: stream exceeded expected size %d", ErrVerifyFailed, ErrTooLarge, expectedSize)
				}
				return BlobInfo{}, fmt.Errorf("%w: stream exceeded limit %d", ErrTooLarge, limit)
			}
			if _, werr := f.Write(buf[:n]); werr != nil {
				return BlobInfo{}, fmt.Errorf("cache: write temp blob: %w", werr)
			}
			_, _ = h.Write(buf[:n])
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return BlobInfo{}, fmt.Errorf("cache: read blob stream: %w", rerr)
		}
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if expectedDigest != "" {
		if size != expectedSize {
			return BlobInfo{}, fmt.Errorf("%w: size %d does not match expected %d", ErrVerifyFailed, size, expectedSize)
		}
		if digest != expectedDigest {
			return BlobInfo{}, fmt.Errorf("%w: digest %s does not match expected %s", ErrVerifyFailed, digest, expectedDigest)
		}
	}
	if err := f.Chmod(0o400); err != nil {
		return BlobInfo{}, fmt.Errorf("cache: chmod temp blob: %w", err)
	}
	if err := c.fs.syncFile(f); err != nil {
		return BlobInfo{}, fmt.Errorf("cache: sync temp blob: %w", err)
	}
	if err := f.Close(); err != nil {
		closed = true
		return BlobInfo{}, fmt.Errorf("cache: close temp blob: %w", err)
	}
	closed = true

	return c.publishTemp(digest, size, tmpDirFd, name)
}

func (c *Cache) publishTemp(digest string, size int64, tmpDirFd int, tmpName string) (BlobInfo, error) {
	prefix, rest, err := splitDigest(digest)
	if err != nil {
		return BlobInfo{}, err
	}
	shaFd, err := c.openDirPath("blobs", "sha256")
	if err != nil {
		return BlobInfo{}, err
	}
	defer syscall.Close(shaFd)

	unlock, err := c.lockBlob(digest)
	if err != nil {
		return BlobInfo{}, err
	}
	defer unlock()

	prefixFd, err := c.openOrCreateDirAt(shaFd, prefix, filepath.Join("blobs", "sha256", prefix))
	if err != nil {
		return BlobInfo{}, err
	}
	defer syscall.Close(prefixFd)

	// Inspect an existing destination while holding the per-digest lock.
	existingFd, openErr := syscall.Openat(prefixFd, rest, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	switch openErr {
	case nil:
		existing := os.NewFile(uintptr(existingFd), rest)
		st, checkErr := checkPrivateRegularFd(existingFd, digest)
		if checkErr != nil {
			_ = existing.Close()
			return BlobInfo{}, checkErr
		}
		if st.Nlink != 1 {
			_ = existing.Close()
			return BlobInfo{}, fmt.Errorf("%w: existing blob %s has %d links", ErrUnsafePath, digest, st.Nlink)
		}
		obsDigest, obsSize, verr := verifyFd(existing, c.maxBlobSize)
		_ = existing.Close()
		if verr == nil && obsDigest == digest {
			// Existing bytes are valid and identical. Never overwrite a
			// known-good blob; the caller's defer removes the duplicate temp.
			return BlobInfo{Digest: digest, Size: obsSize}, nil
		}
		reason := "existing_digest_mismatch"
		if errors.Is(verr, ErrTooLarge) {
			reason = "existing_oversized_blob"
		} else if verr != nil {
			reason = "existing_read_error"
		}
		if _, qerr := c.moveBlobToQuarantineLocked(digest, prefixFd, reason, obsDigest, obsSize); qerr != nil {
			return BlobInfo{}, fmt.Errorf("cache: quarantine existing corrupt blob %s: %w", digest, qerr)
		}
	case syscall.ENOENT:
		// Normal publish path.
	case syscall.ELOOP:
		return BlobInfo{}, fmt.Errorf("%w: existing destination for %s is a symlink", ErrUnsafePath, digest)
	case syscall.ENOTDIR:
		return BlobInfo{}, fmt.Errorf("%w: destination for %s is not a directory", ErrUnsafePath, digest)
	default:
		return BlobInfo{}, fmt.Errorf("cache: inspect existing blob %s: %w", digest, openErr)
	}

	if err := c.fs.renameAt(tmpDirFd, tmpName, prefixFd, rest); err != nil {
		return BlobInfo{}, fmt.Errorf("cache: publish blob %s: %w", digest, err)
	}
	if err := c.fs.syncDir(prefixFd); err != nil {
		return BlobInfo{}, fmt.Errorf("cache: sync blob directory %s: %w", digest, err)
	}
	return BlobInfo{Digest: digest, Size: size}, nil
}

// Open opens and fully re-verifies the blob for digest before returning a
// reader positioned at offset zero. If the bytes are missing it returns an
// error matching ErrNotFound and os.ErrNotExist. If the bytes are corrupt,
// truncated, oversized, unreadable, or have the wrong digest, they are moved to
// quarantine with a reason record when possible and an error matching
// ErrCorrupt is returned; corrupt bytes are never returned as a valid blob.
func (c *Cache) Open(digest string) (*Blob, error) {
	if err := c.checkOpen(); err != nil {
		return nil, err
	}
	if err := validateDigest(digest); err != nil {
		return nil, err
	}
	f, prefixFd, err := c.openBlobFile(digest)
	if err != nil {
		return nil, err
	}
	_ = syscall.Close(prefixFd)

	obsDigest, obsSize, verr := verifyFd(f, c.maxBlobSize)
	if verr == nil && obsDigest == digest {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("cache: rewind blob %s: %w", digest, err)
		}
		return &Blob{file: f, info: BlobInfo{Digest: digest, Size: obsSize}}, nil
	}
	_ = f.Close()

	reason := "digest_mismatch"
	if errors.Is(verr, ErrTooLarge) {
		reason = "oversized_blob"
	} else if verr != nil {
		reason = "read_error"
	}
	outErr := fmt.Errorf("%w: %s: %s", ErrCorrupt, digest, reason)
	if verr != nil {
		outErr = errors.Join(outErr, verr)
	} else {
		outErr = errors.Join(outErr, fmt.Errorf("%w: observed digest %s size %d", ErrCorrupt, obsDigest, obsSize))
	}
	if qerr := c.quarantineCorrupt(digest, reason); qerr != nil {
		outErr = errors.Join(outErr, fmt.Errorf("cache: quarantine %s: %w", digest, qerr))
	}
	return nil, outErr
}

// Verify opens and fully re-verifies a blob without returning its bytes. It
// uses the same quarantine-on-corruption behavior as Open.
func (c *Cache) Verify(digest string) (BlobInfo, error) {
	b, err := c.Open(digest)
	if err != nil {
		return BlobInfo{}, err
	}
	info := b.Info()
	if err := b.Close(); err != nil {
		return BlobInfo{}, fmt.Errorf("cache: close blob %s: %w", digest, err)
	}
	return info, nil
}

// quarantineCorrupt re-checks the named path under the per-digest lock so that a
// blob concurrently replaced with valid bytes is not quarantined. Missing paths
// or paths that now verify cleanly are left alone.
func (c *Cache) quarantineCorrupt(digest, reason string) error {
	unlock, err := c.lockBlob(digest)
	if err != nil {
		return err
	}
	defer unlock()

	f, prefixFd, err := c.openBlobFile(digest)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	defer syscall.Close(prefixFd)
	obsDigest, obsSize, verr := verifyFd(f, c.maxBlobSize)
	_ = f.Close()
	if verr == nil && obsDigest == digest {
		return nil
	}
	if errors.Is(verr, ErrTooLarge) {
		reason = "oversized_blob"
	} else if verr != nil {
		reason = "read_error"
	}
	_, err = c.moveBlobToQuarantineLocked(digest, prefixFd, reason, obsDigest, obsSize)
	return err
}

// Quarantine explicitly moves the blob named by digest into quarantine/ with a
// reason record. The caller must hold whatever higher-level lock is required
// for its own operation; this method acquires the short per-digest lock.
func (c *Cache) Quarantine(digest, reason string) (QuarantineRecord, error) {
	if err := c.checkOpen(); err != nil {
		return QuarantineRecord{}, err
	}
	if err := validateDigest(digest); err != nil {
		return QuarantineRecord{}, err
	}
	if err := validateReason(reason); err != nil {
		return QuarantineRecord{}, err
	}
	unlock, err := c.lockBlob(digest)
	if err != nil {
		return QuarantineRecord{}, err
	}
	defer unlock()

	f, prefixFd, err := c.openBlobFile(digest)
	if err != nil {
		return QuarantineRecord{}, err
	}
	defer syscall.Close(prefixFd)
	obsDigest, obsSize, verr := verifyFd(f, c.maxBlobSize)
	_ = f.Close()
	if verr != nil && errors.Is(verr, ErrTooLarge) {
		obsDigest = ""
	}
	return c.moveBlobToQuarantineLocked(digest, prefixFd, reason, obsDigest, obsSize)
}

// QuarantineIfCorruptLocked re-verifies digest and moves it to quarantine only
// when the current bytes are still corrupt. The caller must hold the strict
// per-digest blob lock for digest (AcquireBlobLock) and must not call methods
// that reacquire it; this method never acquires the lock. It returns moved=false
// when the blob is absent or now verifies cleanly, so a stale corruption
// observation can never quarantine newly valid bytes.
func (c *Cache) QuarantineIfCorruptLocked(digest, reason string) (QuarantineRecord, bool, error) {
	if err := c.checkOpen(); err != nil {
		return QuarantineRecord{}, false, err
	}
	if err := validateDigest(digest); err != nil {
		return QuarantineRecord{}, false, err
	}
	if err := validateReason(reason); err != nil {
		return QuarantineRecord{}, false, err
	}
	f, prefixFd, err := c.openBlobFile(digest)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return QuarantineRecord{}, false, nil
		}
		return QuarantineRecord{}, false, err
	}
	defer syscall.Close(prefixFd)
	obsDigest, obsSize, verr := verifyFd(f, c.maxBlobSize)
	_ = f.Close()
	if verr == nil && obsDigest == digest {
		return QuarantineRecord{}, false, nil
	}
	if verr != nil && errors.Is(verr, ErrTooLarge) {
		obsDigest = ""
	}
	record, err := c.moveBlobToQuarantineLocked(digest, prefixFd, reason, obsDigest, obsSize)
	if err != nil {
		return QuarantineRecord{}, false, err
	}
	return record, true, nil
}

// moveBlobToQuarantineLocked moves the blob relative to prefixFd into a fresh
// quarantine/<id>/ directory and writes reason.json atomically. The per-digest
// blob lock must be held by the caller and prefixFd must refer to the blob's
// shard directory.
func (c *Cache) moveBlobToQuarantineLocked(digest string, prefixFd int, reason, observedDigest string, observedSize int64) (QuarantineRecord, error) {
	_, rest, err := splitDigest(digest)
	if err != nil {
		return QuarantineRecord{}, err
	}
	qrootFd, err := c.openDirPath("quarantine")
	if err != nil {
		return QuarantineRecord{}, err
	}
	defer syscall.Close(qrootFd)

	now := c.now()
	var (
		id      string
		entryFd = -1
	)
	if c.fs.rand == nil {
		return QuarantineRecord{}, errors.New("cache: nil random source")
	}
	rb := make([]byte, maxQuarantineIDRandomHex)
	for attempt := 0; attempt < 16; attempt++ {
		if _, err := io.ReadFull(c.fs.rand, rb); err != nil {
			return QuarantineRecord{}, fmt.Errorf("cache: random quarantine id: %w", err)
		}
		candidate := fmt.Sprintf("q-%s-%d-%s", digest[:12], uint64(now.UnixNano()), hex.EncodeToString(rb))
		mkErr := syscall.Mkdirat(qrootFd, candidate, 0o700)
		if mkErr == syscall.EEXIST {
			continue
		}
		if mkErr != nil {
			return QuarantineRecord{}, fmt.Errorf("cache: create quarantine entry: %w", mkErr)
		}
		fd, openErr := syscall.Openat(qrootFd, candidate, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if openErr != nil {
			_ = removeDirAt(qrootFd, candidate)
			return QuarantineRecord{}, fmt.Errorf("cache: open quarantine entry: %w", openErr)
		}
		if chErr := syscall.Fchmod(fd, 0o700); chErr != nil {
			_ = syscall.Close(fd)
			_ = removeDirAt(qrootFd, candidate)
			return QuarantineRecord{}, fmt.Errorf("cache: chmod quarantine entry: %w", chErr)
		}
		if checkErr := checkPrivateDirFd(fd, filepath.Join(c.root, "quarantine", candidate)); checkErr != nil {
			_ = syscall.Close(fd)
			_ = removeDirAt(qrootFd, candidate)
			return QuarantineRecord{}, checkErr
		}
		id = candidate
		entryFd = fd
		break
	}
	if entryFd < 0 {
		return QuarantineRecord{}, errors.New("cache: exhausted quarantine id attempts")
	}
	defer func() {
		if entryFd >= 0 {
			_ = syscall.Close(entryFd)
		}
	}()

	if err := c.fs.renameAt(prefixFd, rest, entryFd, blobName); err != nil {
		_ = syscall.Close(entryFd)
		entryFd = -1
		_ = removeDirAt(qrootFd, id)
		if err == syscall.ENOENT {
			return QuarantineRecord{}, fmt.Errorf("%w: %w", ErrNotFound, os.ErrNotExist)
		}
		return QuarantineRecord{}, fmt.Errorf("cache: move corrupt blob to quarantine: %w", err)
	}

	record := QuarantineRecord{
		Schema:         QuarantineSchema,
		ID:             id,
		Digest:         digest,
		Reason:         reason,
		ObservedDigest: observedDigest,
		ObservedSize:   observedSize,
		QuarantinedAt:  now,
	}
	var errs []error
	if err := c.fs.syncDir(prefixFd); err != nil {
		errs = append(errs, fmt.Errorf("sync blob shard after quarantine: %w", err))
	}
	if err := c.fs.syncDir(qrootFd); err != nil {
		errs = append(errs, fmt.Errorf("sync quarantine directory: %w", err))
	}
	data, jerr := json.MarshalIndent(record, "", "  ")
	if jerr != nil {
		errs = append(errs, fmt.Errorf("encode quarantine reason: %w", jerr))
	} else {
		data = append(data, '\n')
		if werr := c.writeFileAt(entryFd, reasonFile, data, 0o600); werr != nil {
			errs = append(errs, fmt.Errorf("write quarantine reason: %w", werr))
		}
	}
	if err := c.fs.syncDir(qrootFd); err != nil {
		errs = append(errs, fmt.Errorf("sync quarantine directory: %w", err))
	}
	if err := syscall.Close(entryFd); err != nil {
		entryFd = -1
		errs = append(errs, fmt.Errorf("close quarantine entry: %w", err))
	} else {
		entryFd = -1
	}
	if len(errs) > 0 {
		return record, errors.Join(errs...)
	}
	return record, nil
}

// writeFileAt atomically writes data to finalName inside dirFd via a unique
// exclusive temp file, fsync, rename, and directory fsync.
func (c *Cache) writeFileAt(dirFd int, finalName string, data []byte, mode uint32) error {
	if finalName == "" || finalName == "." || finalName == ".." || strings.ContainsRune(finalName, '/') {
		return fmt.Errorf("%w: invalid output filename %q", ErrUnsafePath, finalName)
	}
	tmpName, f, err := c.createExclusiveFileAt(dirFd, ".pscku-write-", mode)
	if err != nil {
		return err
	}
	removed := false
	defer func() {
		if !removed {
			_ = c.fs.unlinkAt(dirFd, tmpName)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp %q: %w", tmpName, err)
	}
	if err := syscall.Fchmod(int(f.Fd()), mode); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod temp %q: %w", tmpName, err)
	}
	if err := c.fs.syncFile(f); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temp %q: %w", tmpName, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp %q: %w", tmpName, err)
	}
	if err := c.fs.renameAt(dirFd, tmpName, dirFd, finalName); err != nil {
		return fmt.Errorf("rename %q: %w", finalName, err)
	}
	removed = true
	if err := c.fs.syncDir(dirFd); err != nil {
		return fmt.Errorf("sync directory: %w", err)
	}
	return nil
}

func (c *Cache) checkProtected(digest string) error {
	if c.cfg.IsPinned != nil {
		pinned, err := c.cfg.IsPinned(digest)
		if err != nil {
			return fmt.Errorf("cache: pin check for %s: %w", digest, err)
		}
		if pinned {
			return fmt.Errorf("%w: %w", ErrProtected, ErrPinned)
		}
	}
	if c.cfg.IsLeased != nil {
		leased, err := c.cfg.IsLeased(digest)
		if err != nil {
			return fmt.Errorf("cache: lease check for %s: %w", digest, err)
		}
		if leased {
			return fmt.Errorf("%w: %w", ErrProtected, ErrLeased)
		}
	}
	return nil
}

// Remove deletes a blob path under the per-digest lock. It refuses with
// ErrProtected (wrapping ErrPinned or ErrLeased) when a configured pin/lease
// hook reports the digest as protected or when the hook errors (fail closed).
// Symlink destinations are rejected and never followed.
func (c *Cache) Remove(digest string) error {
	if err := c.checkOpen(); err != nil {
		return err
	}
	if err := validateDigest(digest); err != nil {
		return err
	}
	unlock, err := c.lockBlob(digest)
	if err != nil {
		return err
	}
	defer unlock()

	_, rest, err := splitDigest(digest)
	if err != nil {
		return err
	}
	f, prefixFd, err := c.openBlobFile(digest)
	if err != nil {
		return err
	}
	defer syscall.Close(prefixFd)
	_ = f.Close()

	if err := c.checkProtected(digest); err != nil {
		return err
	}
	if err := c.fs.unlinkAt(prefixFd, rest); err != nil {
		if err == syscall.ENOENT {
			return fmt.Errorf("%w: %w", ErrNotFound, os.ErrNotExist)
		}
		return fmt.Errorf("cache: remove blob %s: %w", digest, err)
	}
	if err := c.fs.syncDir(prefixFd); err != nil {
		return fmt.Errorf("cache: sync blob shard after remove: %w", err)
	}
	return nil
}

// Usage scans the cache root without following symlinks, counting regular files
// owned by the current user. The walk stops after opts.MaxEntries directory
// entries (DefaultUsageMaxEntries when zero) and reports Truncated. Hard-linked
// files are counted once by device/inode for byte and inode accounting.
func (c *Cache) Usage(opts UsageOptions) (Usage, error) {
	var report Usage
	if err := c.checkOpen(); err != nil {
		return report, err
	}
	maxEntries := opts.MaxEntries
	if maxEntries < 0 {
		return report, fmt.Errorf("%w: negative usage entry limit", ErrInvalidOption)
	}
	if maxEntries == 0 {
		maxEntries = DefaultUsageMaxEntries
	}
	rootFd, err := c.openDirPath()
	if err != nil {
		return report, err
	}
	seen := make(map[[2]uint64]struct{})
	visited := 0
	var scanErr error
	var walk func(dirFd int, top string, depth int)
	walk = func(dirFd int, top string, depth int) {
		if report.Truncated || scanErr != nil {
			_ = syscall.Close(dirFd)
			return
		}
		if depth > 16 {
			report.Truncated = true
			_ = syscall.Close(dirFd)
			return
		}
		f := os.NewFile(uintptr(dirFd), "dir")
		defer f.Close()
		for {
			if report.Truncated || scanErr != nil {
				return
			}
			batch, rerr := f.Readdirnames(64)
			for _, name := range batch {
				if visited >= maxEntries {
					report.Truncated = true
					return
				}
				visited++
				report.ScannedEntries = int64(visited)
				childTop := top
				if top == "" {
					switch name {
					case "blobs":
						childTop = "blobs"
					case "tmp":
						childTop = "tmp"
					case "quarantine":
						childTop = "quarantine"
					default:
						childTop = "other"
					}
				}
				fd, openErr := syscall.Openat(dirFd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
				if openErr != nil {
					// Skip symlinks and unreadable entries; never follow.
					continue
				}
				var st syscall.Stat_t
				if statErr := syscall.Fstat(fd, &st); statErr != nil {
					_ = syscall.Close(fd)
					continue
				}
				switch st.Mode & syscall.S_IFMT {
				case syscall.S_IFDIR:
					_ = syscall.Close(fd)
					childFd, dirErr := syscall.Openat(dirFd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
					if dirErr != nil {
						continue
					}
					walk(childFd, childTop, depth+1)
					if report.Truncated || scanErr != nil {
						return
					}
				case syscall.S_IFREG:
					if int(st.Uid) == os.Geteuid() && st.Mode&0o077 == 0 {
						key := [2]uint64{uint64(st.Dev), st.Ino}
						if _, dup := seen[key]; !dup {
							seen[key] = struct{}{}
							report.Inodes++
							allocated := st.Blocks * 512
							if allocated < 0 {
								allocated = 0
							}
							report.AllocatedBytes += allocated
							report.TotalFiles++
							report.TotalBytes += st.Size
							switch childTop {
							case "blobs":
								report.BlobFiles++
								report.BlobBytes += st.Size
							case "tmp":
								report.TempFiles++
								report.TempBytes += st.Size
							case "quarantine":
								report.QuarantineFiles++
								report.QuarantineBytes += st.Size
							default:
								report.OtherFiles++
								report.OtherBytes += st.Size
							}
						}
					}
					_ = syscall.Close(fd)
				default:
					_ = syscall.Close(fd)
				}
			}
			if rerr == io.EOF {
				return
			}
			if rerr != nil {
				scanErr = fmt.Errorf("cache: read directory: %w", rerr)
				return
			}
		}
	}
	walk(rootFd, "", 0)
	if scanErr != nil {
		return report, scanErr
	}
	return report, nil
}

// Cleanup removes only pscku-owned stale temporary files and bounded
// quarantine entries. It never touches blobs, locks, or anything outside
// tmp/ and quarantine/ below the cache root, never follows symlinks, and skips
// entries with unexpected names, ownership, types, or modes. Zero options use
// the package defaults.
func (c *Cache) Cleanup(opts CleanupOptions) (CleanupResult, error) {
	var result CleanupResult
	if err := c.checkOpen(); err != nil {
		return result, err
	}
	if opts.TempMaxAge < 0 || opts.QuarantineMaxAge < 0 || opts.QuarantineMaxEntries < 0 ||
		opts.QuarantineMaxBytes < 0 || opts.MaxScan < 0 || opts.MaxRemovals < 0 {
		return result, fmt.Errorf("%w: negative cleanup option", ErrInvalidOption)
	}
	now := opts.Now
	if now.IsZero() {
		now = c.now()
	} else {
		now = now.UTC()
	}
	tempMaxAge := opts.TempMaxAge
	if tempMaxAge == 0 {
		tempMaxAge = DefaultTempMaxAge
	}
	quarantineMaxAge := opts.QuarantineMaxAge
	if quarantineMaxAge == 0 {
		quarantineMaxAge = DefaultQuarantineMaxAge
	}
	quarantineMaxEntries := opts.QuarantineMaxEntries
	if quarantineMaxEntries == 0 {
		quarantineMaxEntries = DefaultQuarantineMaxEntries
	}
	quarantineMaxBytes := opts.QuarantineMaxBytes
	if quarantineMaxBytes == 0 {
		quarantineMaxBytes = DefaultQuarantineMaxBytes
	}
	maxScan := opts.MaxScan
	if maxScan == 0 {
		maxScan = DefaultCleanupMaxScan
	}
	maxRemovals := opts.MaxRemovals
	if maxRemovals == 0 {
		maxRemovals = DefaultCleanupMaxRemovals
	}

	var errs []error
	removals := 0
	scanned := 0

	// Temporary files: only regular, owner-private, non-symlink files below the
	// pscku-owned tmp/ directory that are older than TempMaxAge.
	tmpFd, err := c.openDirPath("tmp")
	if err != nil {
		return result, err
	}
	tmpFile := os.NewFile(uintptr(tmpFd), "tmp")
	tmpNames, tmpTrunc, err := readNamesBounded(tmpFile, maxScan)
	if tmpTrunc {
		result.Truncated = true
	}
	if err != nil {
		_ = tmpFile.Close()
		return result, fmt.Errorf("cache: list tmp directory: %w", err)
	}
	scanned += len(tmpNames)
	removedTmpAny := false
	for _, name := range tmpNames {
		fd, openErr := syscall.Openat(tmpFd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if openErr != nil {
			continue
		}
		st, checkErr := checkPrivateRegularFd(fd, name)
		_ = syscall.Close(fd)
		if checkErr != nil {
			continue
		}
		mt := time.Unix(st.Mtim.Sec, st.Mtim.Nsec)
		if now.Sub(mt) < tempMaxAge {
			continue
		}
		if removals >= maxRemovals {
			result.Truncated = true
			break
		}
		if err := c.fs.unlinkAt(tmpFd, name); err != nil {
			if err != syscall.ENOENT {
				errs = append(errs, fmt.Errorf("cache: remove temp %q: %w", name, err))
			}
			continue
		}
		removals++
		removedTmpAny = true
		result.RemovedTemps++
		result.RemovedTempBytes += st.Size
	}
	if removedTmpAny {
		if err := c.fs.syncDir(tmpFd); err != nil {
			errs = append(errs, fmt.Errorf("cache: sync tmp directory: %w", err))
		}
	}
	_ = tmpFile.Close()

	// Quarantine entries: only valid-named pscku directories with private
	// ownership/mode and only regular private files inside them.
	qrootFd, err := c.openDirPath("quarantine")
	if err != nil {
		return result, errors.Join(append(errs, err)...)
	}
	qrootFile := os.NewFile(uintptr(qrootFd), "quarantine")
	qNames, qTrunc, err := readNamesBounded(qrootFile, maxScan)
	if qTrunc {
		result.Truncated = true
	}
	if err != nil {
		_ = qrootFile.Close()
		return result, errors.Join(append(errs, fmt.Errorf("cache: list quarantine directory: %w", err))...)
	}
	_ = qrootFile.Close()
	qrootFd, err = c.openDirPath("quarantine")
	if err != nil {
		return result, errors.Join(append(errs, err)...)
	}
	defer syscall.Close(qrootFd)
	scanned += len(qNames)

	type qCandidate struct {
		name string
		at   time.Time
		size int64
	}
	var candidates []qCandidate
	for _, name := range qNames {
		if !isQuarantineID(name) {
			continue
		}
		at, size, ok := c.quarantineEntryMeta(qrootFd, name)
		if !ok {
			continue
		}
		candidates = append(candidates, qCandidate{name: name, at: at, size: size})
	}
	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].at.Equal(candidates[j].at) {
			return candidates[i].at.Before(candidates[j].at)
		}
		return candidates[i].name < candidates[j].name
	})
	remainingCount := len(candidates)
	var remainingBytes int64
	for _, cand := range candidates {
		remainingBytes += cand.size
	}
	qRemovedAny := false
	for _, cand := range candidates {
		stale := now.Sub(cand.at) >= quarantineMaxAge
		overCount := remainingCount > quarantineMaxEntries
		overBytes := remainingBytes > quarantineMaxBytes
		if !stale && !overCount && !overBytes {
			continue
		}
		if removals >= maxRemovals {
			result.Truncated = true
			break
		}
		if err := c.removeQuarantineEntryAt(qrootFd, cand.name); err != nil {
			errs = append(errs, fmt.Errorf("cache: remove quarantine %q: %w", cand.name, err))
			continue
		}
		removals++
		qRemovedAny = true
		remainingCount--
		remainingBytes -= cand.size
		result.RemovedQuarantine++
		result.RemovedQuarantineBytes += cand.size
	}
	if qRemovedAny {
		if err := c.fs.syncDir(qrootFd); err != nil {
			errs = append(errs, fmt.Errorf("cache: sync quarantine directory: %w", err))
		}
	}
	result.ScannedEntries = scanned
	if len(errs) > 0 {
		return result, errors.Join(errs...)
	}
	return result, nil
}

func readNamesBounded(f *os.File, max int) ([]string, bool, error) {
	names := make([]string, 0, 16)
	for {
		batch, err := f.Readdirnames(64)
		for _, name := range batch {
			if len(names) >= max {
				return names, true, nil
			}
			names = append(names, name)
		}
		if err == io.EOF {
			return names, false, nil
		}
		if err != nil {
			return names, false, err
		}
	}
}

// quarantineEntryMeta inspects a quarantine/<id>/ directory without following
// symlinks and returns its timestamp (from reason.json when parseable, else the
// directory mtime), total regular-file logical size, and whether it is a
// well-formed private pscku quarantine entry safe to clean.
func (c *Cache) quarantineEntryMeta(qrootFd int, name string) (time.Time, int64, bool) {
	fd, err := syscall.Openat(qrootFd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return time.Time{}, 0, false
	}
	if err := checkPrivateDirFd(fd, name); err != nil {
		_ = syscall.Close(fd)
		return time.Time{}, 0, false
	}
	var dst syscall.Stat_t
	if err := syscall.Fstat(fd, &dst); err != nil {
		_ = syscall.Close(fd)
		return time.Time{}, 0, false
	}
	at := time.Unix(dst.Mtim.Sec, dst.Mtim.Nsec).UTC()

	// Prefer the recorded quarantine time, which also honors an injected clock.
	if rfd, rerr := syscall.Openat(fd, reasonFile, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0); rerr == nil {
		rf := os.NewFile(uintptr(rfd), reasonFile)
		if st, cerr := checkPrivateRegularFd(rfd, reasonFile); cerr == nil && st.Size <= maxReasonFileSize {
			data, derr := io.ReadAll(io.LimitReader(rf, maxReasonFileSize+1))
			if derr == nil && len(data) <= maxReasonFileSize {
				var rec QuarantineRecord
				if json.Unmarshal(data, &rec) == nil && !rec.QuarantinedAt.IsZero() {
					at = rec.QuarantinedAt.UTC()
				}
			}
		}
		_ = rf.Close()
	}

	// Read the child names with a fresh descriptor, then stat each child using
	// the original directory descriptor.
	listFd, err := syscall.Openat(qrootFd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		_ = syscall.Close(fd)
		return time.Time{}, 0, false
	}
	listFile := os.NewFile(uintptr(listFd), name)
	children, trunc, lerr := readNamesBounded(listFile, maxQuarantineChildrenPerItem)
	_ = listFile.Close()
	if lerr != nil || trunc || len(children) > maxQuarantineChildrenPerItem {
		_ = syscall.Close(fd)
		return time.Time{}, 0, false
	}
	var total int64
	for _, child := range children {
		cfd, oerr := syscall.Openat(fd, child, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if oerr != nil {
			_ = syscall.Close(fd)
			return time.Time{}, 0, false
		}
		st, cerr := checkPrivateRegularFd(cfd, child)
		_ = syscall.Close(cfd)
		if cerr != nil {
			_ = syscall.Close(fd)
			return time.Time{}, 0, false
		}
		total += st.Size
	}
	_ = syscall.Close(fd)
	return at, total, true
}

func (c *Cache) removeQuarantineEntryAt(qrootFd int, name string) error {
	if !isQuarantineID(name) {
		return fmt.Errorf("%w: invalid quarantine id %q", ErrUnsafePath, name)
	}
	fd, err := syscall.Openat(qrootFd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if err == syscall.ELOOP {
			return fmt.Errorf("%w: quarantine entry %q is a symlink", ErrUnsafePath, name)
		}
		return err
	}
	if err := checkPrivateDirFd(fd, name); err != nil {
		_ = syscall.Close(fd)
		return err
	}
	listFd, err := syscall.Openat(qrootFd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		_ = syscall.Close(fd)
		return err
	}
	listFile := os.NewFile(uintptr(listFd), name)
	children, trunc, lerr := readNamesBounded(listFile, maxQuarantineChildrenPerItem)
	_ = listFile.Close()
	if lerr != nil {
		_ = syscall.Close(fd)
		return lerr
	}
	if trunc {
		_ = syscall.Close(fd)
		return fmt.Errorf("cache: quarantine entry %q has too many children", name)
	}
	for _, child := range children {
		cfd, oerr := syscall.Openat(fd, child, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if oerr != nil {
			_ = syscall.Close(fd)
			return fmt.Errorf("cache: inspect quarantine child %q: %w", child, oerr)
		}
		_, cerr := checkPrivateRegularFd(cfd, child)
		_ = syscall.Close(cfd)
		if cerr != nil {
			_ = syscall.Close(fd)
			return cerr
		}
		if err := c.fs.unlinkAt(fd, child); err != nil && err != syscall.ENOENT {
			_ = syscall.Close(fd)
			return fmt.Errorf("cache: unlink quarantine child %q: %w", child, err)
		}
	}
	_ = syscall.Close(fd)
	return removeDirAt(qrootFd, name)
}

// removeDirAt removes an empty directory relative to dirFd without resolving it
// through any symlink in the caller's path. /proc/self/fd/<dirFd>/<name> binds
// resolution to the already-opened directory descriptor.
func removeDirAt(dirFd int, name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') {
		return fmt.Errorf("%w: invalid directory name %q", ErrUnsafePath, name)
	}
	path := "/proc/self/fd/" + strconv.Itoa(dirFd) + "/" + name
	if err := syscall.Rmdir(path); err != nil {
		return err
	}
	return nil
}
