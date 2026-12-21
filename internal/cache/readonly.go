package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
)

// ReadOnlyView is a no-mutation view of an existing cache root. It never
// creates or modifies directories, files, locks, temp files, quarantine
// entries, or state.
type ReadOnlyView struct {
	root   string
	rootFD *os.File
	closed atomic.Bool
}

// BlobStat reports metadata-only status for a canonical blob path.
type BlobStat struct {
	Exists bool
	Valid  bool
	Size   int64
}

// ReadOnlyBlob is a fully verified blob read from one file descriptor. Bytes
// returns copies of the verified content and Close releases the descriptor.
type ReadOnlyBlob struct {
	file   *os.File
	info   BlobInfo
	data   []byte
	closed atomic.Bool
}

// OpenReadOnly opens an existing cache root read-only. It returns exists=false
// with a nil error when the root is absent. Unsafe existing root/layout
// returns an error matching ErrUnsafePath. It never creates directories or
// locks.
func OpenReadOnly(cacheRoot string) (*ReadOnlyView, bool, error) {
	if cacheRoot == "" {
		return nil, false, fmt.Errorf("%w: empty cache root", ErrInvalidOption)
	}
	if !filepath.IsAbs(cacheRoot) {
		return nil, false, fmt.Errorf("%w: cache root %q is not absolute", ErrInvalidOption, cacheRoot)
	}
	cleaned := filepath.Clean(cacheRoot)
	if cleaned == string(filepath.Separator) {
		return nil, false, fmt.Errorf("%w: refusing filesystem root as cache root", ErrInvalidOption)
	}
	info, err := os.Lstat(cleaned)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("cache: stat root %q: %w", cleaned, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, false, fmt.Errorf("%w: cache root %q is a symlink", ErrUnsafePath, cleaned)
	}
	if !info.IsDir() {
		return nil, false, fmt.Errorf("%w: cache root %q is not a directory", ErrUnsafePath, cleaned)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, false, fmt.Errorf("%w: cannot inspect cache root %q", ErrUnsafePath, cleaned)
	}
	if err := checkStrictDirStat(st, cleaned); err != nil {
		return nil, false, err
	}
	fd, err := syscall.Open(cleaned, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, false, nil
		}
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) ||
			errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return nil, false, fmt.Errorf("%w: cache root %q is unsafe: %v", ErrUnsafePath, cleaned, err)
		}
		return nil, false, fmt.Errorf("cache: open root %q: %w", cleaned, err)
	}
	if err := checkStrictDirFd(fd, cleaned); err != nil {
		_ = syscall.Close(fd)
		return nil, false, err
	}
	if err := validateExistingReadOnlyLayout(fd); err != nil {
		_ = syscall.Close(fd)
		return nil, false, err
	}
	return &ReadOnlyView{root: cleaned, rootFD: os.NewFile(uintptr(fd), cleaned)}, true, nil
}

// openExistingPrivateDirAt opens an existing fixed-layout directory entry
// without following symlinks. It returns exists=false when the entry is
// absent and never creates anything.
func openExistingPrivateDirAt(parentFd int, name, label string) (int, bool, error) {
	fd, err := syscall.Openat(parentFd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return -1, false, nil
		}
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) ||
			errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return -1, false, fmt.Errorf("%w: directory %q is unsafe", ErrUnsafePath, label)
		}
		return -1, false, fmt.Errorf("cache: open directory %q: %w", label, err)
	}
	if err := checkStrictDirFd(fd, label); err != nil {
		_ = syscall.Close(fd)
		return -1, false, err
	}
	return fd, true, nil
}

// validateExistingReadOnlyLayout validates any already-existing fixed layout
// directories below the cache root without creating missing ones. Unsafe
// existing layout fails closed with ErrUnsafePath.
func validateExistingReadOnlyLayout(rootFd int) error {
	for _, name := range []string{"tmp", "quarantine", "locks", "blobs", "entries", "workspaces", "git"} {
		child, exists, err := openExistingPrivateDirAt(rootFd, name, name)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		var subName, subLabel string
		switch name {
		case "blobs":
			subName, subLabel = "sha256", "blobs/sha256"
		case "entries":
			subName, subLabel = "aur-rpc", "entries/aur-rpc"
		}
		if subName != "" {
			sub, subExists, subErr := openExistingPrivateDirAt(child, subName, subLabel)
			if subExists {
				_ = syscall.Close(sub)
			}
			_ = syscall.Close(child)
			if subErr != nil {
				return subErr
			}
			continue
		}
		_ = syscall.Close(child)
	}
	return nil
}

// Close releases the root directory descriptor. It is idempotent.
func (v *ReadOnlyView) Close() error {
	if v == nil || v.rootFD == nil {
		return nil
	}
	if !v.closed.CompareAndSwap(false, true) {
		return nil
	}
	return v.rootFD.Close()
}

func (v *ReadOnlyView) checkOpen() error {
	if v == nil || v.rootFD == nil || v.closed.Load() {
		return ErrClosed
	}
	return nil
}

func checkStrictDirStat(st *syscall.Stat_t, label string) error {
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return fmt.Errorf("%w: %q is not a directory", ErrUnsafePath, label)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%w: directory %q is owned by uid %d, want %d", ErrUnsafePath, label, st.Uid, os.Geteuid())
	}
	if perm := st.Mode & 0o7777; perm != 0o700 {
		return fmt.Errorf("%w: directory %q has mode %04o, want 0700", ErrUnsafePath, label, perm)
	}
	return nil
}

func checkStrictDirFd(fd int, label string) error {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return fmt.Errorf("cache: stat directory %q: %w", label, err)
	}
	return checkStrictDirStat(&st, label)
}

func checkStrictBlobFd(fd int, digest string) (*syscall.Stat_t, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("cache: stat blob %q: %w", digest, err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, fmt.Errorf("%w: blob %s is not a regular file", ErrUnsafePath, digest)
	}
	if st.Nlink != 1 {
		return nil, fmt.Errorf("%w: blob %s has %d links", ErrUnsafePath, digest, st.Nlink)
	}
	if int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("%w: blob %s is owned by uid %d, want %d", ErrUnsafePath, digest, st.Uid, os.Geteuid())
	}
	if perm := st.Mode & 0o7777; perm != 0o400 {
		return nil, fmt.Errorf("%w: blob %s has mode %04o, want 0400", ErrUnsafePath, digest, perm)
	}
	return &st, nil
}

func readOnlyNotFound(digest string) error {
	return fmt.Errorf("%w: %w: blob %s", ErrNotFound, os.ErrNotExist, digest)
}

// openPrivateDirChainRO opens each component below rootFd with O_NOFOLLOW and
// validates every directory as a private 0700 euid-owned directory. It
// returns an owned descriptor for the final component.
func openPrivateDirChainRO(rootFd int, parts ...string) (int, error) {
	cur := rootFd
	owned := false
	for _, part := range parts {
		next, err := syscall.Openat(cur, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if owned {
			_ = syscall.Close(cur)
		}
		if err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return -1, fmt.Errorf("cache: open %q: %w", part, os.ErrNotExist)
			}
			if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) ||
				errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
				return -1, fmt.Errorf("%w: directory component %q is unsafe", ErrUnsafePath, part)
			}
			return -1, fmt.Errorf("cache: open directory %q: %w", part, err)
		}
		if err := checkStrictDirFd(next, part); err != nil {
			_ = syscall.Close(next)
			return -1, err
		}
		cur = next
		owned = true
	}
	if !owned {
		fd, err := syscall.Openat(rootFd, ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			return -1, fmt.Errorf("cache: reopen root directory: %w", err)
		}
		return fd, nil
	}
	return cur, nil
}

// BlobStat validates canonical blob metadata only (lstat/fstatat, no hashing,
// no open-content read). Exists is false when the canonical blob is absent.
// Valid is true only for a regular single-link file owned by euid with exact
// 0400 mode and no special bits; Size is its logical lstat size.
func (v *ReadOnlyView) BlobStat(digest string) (BlobStat, error) {
	if err := v.checkOpen(); err != nil {
		return BlobStat{}, err
	}
	prefix, rest, err := splitDigest(digest)
	if err != nil {
		return BlobStat{}, err
	}
	prefixFd, err := openPrivateDirChainRO(int(v.rootFD.Fd()), "blobs", "sha256", prefix)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return BlobStat{}, nil
		}
		return BlobStat{}, err
	}
	leafFd, err := syscall.Openat(prefixFd, rest, oPathFlag|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	_ = syscall.Close(prefixFd)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return BlobStat{}, nil
		}
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) ||
			errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return BlobStat{}, fmt.Errorf("%w: blob %s path is unsafe: %v", ErrUnsafePath, digest, err)
		}
		return BlobStat{}, fmt.Errorf("cache: open blob metadata %s: %w", digest, err)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(leafFd, &st); err != nil {
		_ = syscall.Close(leafFd)
		return BlobStat{}, fmt.Errorf("cache: stat blob %s: %w", digest, err)
	}
	if err := syscall.Close(leafFd); err != nil {
		return BlobStat{}, fmt.Errorf("cache: close blob metadata %s: %w", digest, err)
	}
	valid := st.Mode&syscall.S_IFMT == syscall.S_IFREG &&
		st.Nlink == 1 &&
		int(st.Uid) == os.Geteuid() &&
		st.Mode&0o7777 == 0o400
	return BlobStat{Exists: true, Valid: valid, Size: st.Size}, nil
}

func (v *ReadOnlyView) openValidatedBlob(digest string) (*os.File, *syscall.Stat_t, error) {
	prefix, rest, err := splitDigest(digest)
	if err != nil {
		return nil, nil, err
	}
	prefixFd, err := openPrivateDirChainRO(int(v.rootFD.Fd()), "blobs", "sha256", prefix)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, readOnlyNotFound(digest)
		}
		return nil, nil, err
	}
	defer syscall.Close(prefixFd)
	fd, err := syscall.Openat(prefixFd, rest, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ENOENT):
			return nil, nil, readOnlyNotFound(digest)
		case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR),
			errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
			return nil, nil, fmt.Errorf("%w: blob %s path or leaf is unsafe", ErrUnsafePath, digest)
		default:
			return nil, nil, fmt.Errorf("cache: open blob %s: %w", digest, err)
		}
	}
	st, err := checkStrictBlobFd(fd, digest)
	if err != nil {
		_ = syscall.Close(fd)
		return nil, nil, err
	}
	return os.NewFile(uintptr(fd), digest), st, nil
}

func readValidatedBlob(f *os.File, st *syscall.Stat_t, digest string, maxBytes int64, keepData bool) ([]byte, int64, error) {
	if st.Size > maxBytes {
		return nil, 0, fmt.Errorf("%w: blob %s size %d exceeds limit %d", ErrTooLarge, digest, st.Size, maxBytes)
	}
	var data []byte
	if keepData && st.Size > 0 && st.Size <= maxBytes && st.Size <= 64<<20 {
		data = make([]byte, 0, int(st.Size))
	}
	h := sha256.New()
	buf := make([]byte, 32*1024)
	var total int64
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maxBytes {
				return nil, total, fmt.Errorf("%w: blob %s exceeds limit %d", ErrTooLarge, digest, maxBytes)
			}
			_, _ = h.Write(buf[:n])
			if keepData {
				data = append(data, buf[:n]...)
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return nil, total, fmt.Errorf("cache: read blob %s: %w", digest, rerr)
		}
	}
	observed := hex.EncodeToString(h.Sum(nil))
	if observed != digest {
		return nil, total, fmt.Errorf("%w: blob %s observed digest %s size %d", ErrCorrupt, digest, observed, total)
	}
	return data, total, nil
}

// OpenBlobReadOnly opens the canonical blob read-only, validates the same fd
// (fstat: regular, single-link, owner euid, exact 0400, no special bits),
// reads all bytes up to maxBytes from that fd while hashing, and verifies the
// complete SHA-256 against digest and size <= maxBytes. The returned bytes are
// the verified bytes from the same fd; the path is never reopened.
func (v *ReadOnlyView) OpenBlobReadOnly(digest string, maxBytes int64) (*ReadOnlyBlob, error) {
	if err := v.checkOpen(); err != nil {
		return nil, err
	}
	if err := validateDigest(digest); err != nil {
		return nil, err
	}
	if maxBytes < 0 {
		return nil, fmt.Errorf("%w: negative max bytes", ErrInvalidOption)
	}
	f, st, err := v.openValidatedBlob(digest)
	if err != nil {
		return nil, err
	}
	data, size, rerr := readValidatedBlob(f, st, digest, maxBytes, true)
	if rerr != nil {
		_ = f.Close()
		return nil, rerr
	}
	return &ReadOnlyBlob{
		file: f,
		info: BlobInfo{Digest: digest, Size: size},
		data: data,
	}, nil
}

// VerifyBlobReadOnly performs the same fd-bound validation and full hash
// streaming from one fd without retaining the bytes. It never quarantines,
// locks, or writes.
func (v *ReadOnlyView) VerifyBlobReadOnly(digest string, maxBytes int64) (BlobInfo, error) {
	if err := v.checkOpen(); err != nil {
		return BlobInfo{}, err
	}
	if err := validateDigest(digest); err != nil {
		return BlobInfo{}, err
	}
	if maxBytes < 0 {
		return BlobInfo{}, fmt.Errorf("%w: negative max bytes", ErrInvalidOption)
	}
	f, st, err := v.openValidatedBlob(digest)
	if err != nil {
		return BlobInfo{}, err
	}
	_, size, rerr := readValidatedBlob(f, st, digest, maxBytes, false)
	if rerr != nil {
		_ = f.Close()
		return BlobInfo{}, rerr
	}
	if err := f.Close(); err != nil {
		return BlobInfo{}, fmt.Errorf("cache: close blob %s: %w", digest, err)
	}
	return BlobInfo{Digest: digest, Size: size}, nil
}

// Info returns verified digest and size.
func (b *ReadOnlyBlob) Info() BlobInfo {
	if b == nil {
		return BlobInfo{}
	}
	return b.info
}

// Bytes returns a private copy of the complete verified content.
func (b *ReadOnlyBlob) Bytes() []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b.data))
	copy(out, b.data)
	return out
}

// Close releases the blob descriptor. It is idempotent.
func (b *ReadOnlyBlob) Close() error {
	if b == nil || b.file == nil {
		return nil
	}
	if !b.closed.CompareAndSwap(false, true) {
		return nil
	}
	return b.file.Close()
}
