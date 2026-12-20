// Package archive provides streaming SHA-256 helpers and defensive tar
// extraction for untrusted archives.
//
// Extraction is intentionally strict: only regular files and directories are
// accepted. Path traversal, absolute paths, links, special files, duplicate
// entries, symlinked parent components, and resource-limit violations cause
// the whole extraction to fail. Files are created exclusively and archive
// modes are sanitized.
//
// The extraction primitives use Linux *at(2) system calls through the
// standard syscall package so that parent-directory traversal is relative to
// an already-open destination directory descriptor and never follows
// symlinks. The module remains standard-library-only.
package archive

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
	"unsafe"
)

const (
	// DefaultMaxFiles is the default maximum number of tar entries (files and
	// directories) accepted by ExtractTar and ExtractTarGz.
	DefaultMaxFiles = 10000
	// DefaultMaxFileSize is the default maximum size of a single extracted
	// regular file.
	DefaultMaxFileSize int64 = 256 << 20
	// DefaultMaxTotalBytes is the default maximum total extracted payload.
	DefaultMaxTotalBytes int64 = 1 << 30

	maxPathBytes      = 4096
	maxPathDepth      = 256
	maxComponentBytes = 255

	// maxGzipTrailingBytes bounds the uncompressed tar padding that may follow
	// the end-of-archive marker while still allowing gzip to verify its CRC and
	// length trailer. A stream that expands past this without ending is rejected.
	maxGzipTrailingBytes = 1 << 20
)

// Extraction errors. Callers should use errors.Is to classify failures.
var (
	ErrInvalidPath       = errors.New("archive: invalid path")
	ErrInvalidEntry      = errors.New("archive: invalid entry")
	ErrUnsupportedEntry  = errors.New("archive: unsupported entry")
	ErrUnsafeDestination = errors.New("archive: unsafe destination")
	ErrLimitExceeded     = errors.New("archive: limit exceeded")
	ErrInvalidChecksum   = errors.New("archive: invalid SHA-256 checksum")
)

// Options controls resource limits and mode handling for extraction.
//
// A zero MaxFiles, MaxTotalBytes, or MaxFileSize selects the corresponding
// Default* value. Negative limits are rejected. MaxFiles counts every archive
// entry (regular files and directories), while MaxTotalBytes counts only
// extracted regular-file payload bytes.
type Options struct {
	MaxFiles      int
	MaxTotalBytes int64
	MaxFileSize   int64

	// PreserveExecutable maps a regular file whose archive mode has any
	// execute bit to 0755; otherwise regular files are created as 0644.
	// Archive setuid, setgid, sticky, and write bits are never restored.
	PreserveExecutable bool
}

func (o Options) normalized() (Options, error) {
	if o.MaxFiles < 0 {
		return o, fmt.Errorf("archive: MaxFiles must not be negative")
	}
	if o.MaxTotalBytes < 0 {
		return o, fmt.Errorf("archive: MaxTotalBytes must not be negative")
	}
	if o.MaxFileSize < 0 {
		return o, fmt.Errorf("archive: MaxFileSize must not be negative")
	}
	if o.MaxFiles == 0 {
		o.MaxFiles = DefaultMaxFiles
	}
	if o.MaxTotalBytes == 0 {
		o.MaxTotalBytes = DefaultMaxTotalBytes
	}
	if o.MaxFileSize == 0 {
		o.MaxFileSize = DefaultMaxFileSize
	}
	return o, nil
}

// SHA256String returns the lowercase hexadecimal SHA-256 digest of s.
func SHA256String(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// SHA256Reader streams r through SHA-256 and returns the lowercase hexadecimal
// digest.
func SHA256Reader(r io.Reader) (string, error) {
	if r == nil {
		return "", errors.New("archive: nil reader")
	}
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", fmt.Errorf("archive: hash reader: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// SHA256File streams the named file through SHA-256 and returns the lowercase
// hexadecimal digest.
func SHA256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("archive: open %q for hashing: %w", path, err)
	}
	defer f.Close()

	digest, err := SHA256Reader(f)
	if err != nil {
		return "", fmt.Errorf("archive: hash file %q: %w", path, err)
	}
	return digest, nil
}

func decodeSHA256Hex(s string) ([]byte, error) {
	if len(s) != sha256.Size*2 {
		return nil, fmt.Errorf("%w: expected %d hex characters, got %d", ErrInvalidChecksum, sha256.Size*2, len(s))
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidChecksum, err)
	}
	if len(b) != sha256.Size {
		return nil, fmt.Errorf("%w: decoded length %d", ErrInvalidChecksum, len(b))
	}
	return b, nil
}

// EqualSHA256Hex compares two 64-character hexadecimal SHA-256 digests in
// constant time after decoding. Either upper- or lowercase hexadecimal is
// accepted. A malformed digest returns ErrInvalidChecksum.
func EqualSHA256Hex(expected, actual string) (bool, error) {
	exp, err := decodeSHA256Hex(expected)
	if err != nil {
		return false, err
	}
	act, err := decodeSHA256Hex(actual)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(exp, act) == 1, nil
}

// VerifySHA256 streams r and compares its digest with expected, a 64-character
// hexadecimal SHA-256 digest. It returns true only on an exact match.
func VerifySHA256(r io.Reader, expected string) (bool, error) {
	if _, err := decodeSHA256Hex(expected); err != nil {
		return false, err
	}
	actual, err := SHA256Reader(r)
	if err != nil {
		return false, err
	}
	return EqualSHA256Hex(expected, actual)
}

// VerifySHA256String hashes s and compares it with expected. It returns true
// only on an exact match.
func VerifySHA256String(s, expected string) (bool, error) {
	if _, err := decodeSHA256Hex(expected); err != nil {
		return false, err
	}
	return EqualSHA256Hex(expected, SHA256String(s))
}

// VerifySHA256File streams the named file and compares its SHA-256 digest with
// expected, a 64-character hexadecimal digest. It returns true only on an
// exact match.
func VerifySHA256File(path, expected string) (bool, error) {
	if _, err := decodeSHA256Hex(expected); err != nil {
		return false, err
	}
	actual, err := SHA256File(path)
	if err != nil {
		return false, err
	}
	return EqualSHA256Hex(expected, actual)
}

// ExtractTar safely extracts an uncompressed tar stream into dest.
//
// Entries must have strictly local, slash-separated relative paths. Empty
// paths, NUL/control characters, backslashes, drive prefixes, empty
// components, "." or ".." components, trailing slashes on non-directories,
// duplicate paths, symlinks, hardlinks, devices, FIFOs, and unknown entry
// types are rejected. Directories are created as 0755 and regular files as
// 0644 (or 0755 when PreserveExecutable is set and the entry has an execute
// bit). Files are created with O_EXCL and never overwrite existing entries.
//
// Every parent component is opened relative to dest with O_NOFOLLOW, so an
// existing symlinked parent inside dest is rejected rather than followed. On
// failure, entries created by this call are removed in reverse order; errors
// from cleanup are joined with the extraction error.
func ExtractTar(r io.Reader, dest string, opts Options) error {
	return extractTar(r, dest, opts, nil)
}

// ExtractTarGz decompresses r as a gzip stream and safely extracts the tar
// payload with the same rules as ExtractTar. The gzip stream is drained and its
// CRC/length trailer verified before the extraction is considered successful.
func ExtractTarGz(r io.Reader, dest string, opts Options) error {
	if r == nil {
		return errors.New("archive: nil gzip reader")
	}
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("archive: open gzip stream: %w", err)
	}
	defer gz.Close()
	return extractTar(gz, dest, opts, func() error {
		// tar.Reader stops at the end-of-archive marker without consuming any
		// remaining gzip trailer or tar padding. Drain a bounded amount so
		// gzip validates the CRC32 and ISIZE fields and rejects truncation.
		n, err := io.Copy(io.Discard, io.LimitReader(gz, maxGzipTrailingBytes+1))
		if err != nil {
			return fmt.Errorf("archive: verify gzip stream: %w", err)
		}
		if n > maxGzipTrailingBytes {
			return fmt.Errorf("%w: trailing gzip data exceeds %d bytes", ErrLimitExceeded, maxGzipTrailingBytes)
		}
		return nil
	})
}

func extractTar(r io.Reader, dest string, opts Options, validate func() error) error {
	if r == nil {
		return errors.New("archive: nil tar reader")
	}
	opts, err := opts.normalized()
	if err != nil {
		return err
	}
	rootFd, err := openDestination(dest)
	if err != nil {
		return err
	}
	defer syscall.Close(rootFd)

	e := &extractor{
		rootFd:        rootFd,
		maxFiles:      opts.MaxFiles,
		maxTotalBytes: opts.MaxTotalBytes,
		maxFileSize:   opts.MaxFileSize,
		preserveExec:  opts.PreserveExecutable,
		explicit:      make(map[string]struct{}),
	}
	err = e.extract(r)
	if err == nil && validate != nil {
		err = validate()
	}
	if err != nil {
		if cleanupErr := e.cleanup(); cleanupErr != nil {
			return errors.Join(err, fmt.Errorf("archive: cleanup failed: %w", cleanupErr))
		}
		return err
	}
	return nil
}

func openDestination(dest string) (int, error) {
	if dest == "" {
		return -1, fmt.Errorf("%w: empty destination", ErrUnsafeDestination)
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return -1, fmt.Errorf("archive: create destination %q: %w", dest, err)
	}
	fd, err := syscall.Open(dest, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return -1, fmt.Errorf("%w: open destination %q: %v", ErrUnsafeDestination, dest, err)
	}
	return fd, nil
}

const (
	openDirFlags  = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW
	openFileFlags = syscall.O_WRONLY | syscall.O_CREAT | syscall.O_EXCL | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	// atRemoveDir is Linux AT_REMOVEDIR, used with unlinkat(2).
	atRemoveDir = 0x200
)

type createdEntry struct {
	parts []string
	dir   bool
}

type extractor struct {
	rootFd        int
	maxFiles      int
	maxTotalBytes int64
	maxFileSize   int64
	preserveExec  bool

	entries  int
	total    int64
	created  []createdEntry
	explicit map[string]struct{}
}

func (e *extractor) extract(r io.Reader) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("archive: read tar header: %w", err)
		}
		if hdr == nil {
			return fmt.Errorf("%w: nil tar header", ErrInvalidEntry)
		}

		e.entries++
		if e.entries > e.maxFiles {
			return fmt.Errorf("%w: entry count exceeds %d", ErrLimitExceeded, e.maxFiles)
		}

		parts, err := validateEntryPath(hdr.Name, hdr.Typeflag)
		if err != nil {
			return err
		}
		norm := strings.Join(parts, "/")
		if _, exists := e.explicit[norm]; exists {
			return fmt.Errorf("%w: duplicate entry %q", ErrInvalidEntry, preview(norm))
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if hdr.Size != 0 {
				return fmt.Errorf("%w: directory %q has %d payload bytes", ErrInvalidEntry, preview(norm), hdr.Size)
			}
			if err := e.extractDir(parts); err != nil {
				return err
			}
			e.explicit[norm] = struct{}{}
		case tar.TypeReg, tar.TypeRegA:
			if err := e.extractRegular(parts, norm, hdr, tr); err != nil {
				return err
			}
			e.explicit[norm] = struct{}{}
		default:
			return fmt.Errorf("%w: %q has type %s", ErrUnsupportedEntry, preview(norm), entryTypeName(hdr.Typeflag))
		}
	}
}

func (e *extractor) extractDir(parts []string) error {
	fd, err := e.openOrCreateDirs(parts)
	if err != nil {
		return err
	}
	if err := syscall.Close(fd); err != nil {
		return fmt.Errorf("archive: close directory %q: %w", preview(strings.Join(parts, "/")), err)
	}
	return nil
}

func (e *extractor) extractRegular(parts []string, norm string, hdr *tar.Header, tr io.Reader) error {
	if hdr.Size < 0 {
		return fmt.Errorf("%w: file %q has negative size", ErrInvalidEntry, preview(norm))
	}
	if hdr.Size > e.maxFileSize {
		return fmt.Errorf("%w: file %q size %d exceeds max file size %d", ErrLimitExceeded, preview(norm), hdr.Size, e.maxFileSize)
	}
	remaining := e.maxTotalBytes - e.total
	if remaining < 0 { // defensive: should never happen
		return fmt.Errorf("%w: total extracted bytes already exceed %d", ErrLimitExceeded, e.maxTotalBytes)
	}
	if hdr.Size > remaining {
		return fmt.Errorf("%w: file %q size %d exceeds remaining total budget %d", ErrLimitExceeded, preview(norm), hdr.Size, remaining)
	}
	allowed := e.maxFileSize
	if remaining < allowed {
		allowed = remaining
	}
	if hdr.Size > allowed {
		return fmt.Errorf("%w: file %q size %d exceeds allowed %d", ErrLimitExceeded, preview(norm), hdr.Size, allowed)
	}

	parentParts := parts[:len(parts)-1]
	name := parts[len(parts)-1]
	parentFd, err := e.openOrCreateDirs(parentParts)
	if err != nil {
		return err
	}
	defer syscall.Close(parentFd)

	var mode uint32 = 0o644
	if e.preserveExec && hdr.Mode&0o111 != 0 {
		mode = 0o755
	}

	fd, err := syscall.Openat(parentFd, name, openFileFlags, mode)
	if err != nil {
		return fmt.Errorf("%w: create regular file %q: %v", ErrUnsafeDestination, preview(norm), err)
	}
	f := os.NewFile(uintptr(fd), norm)
	if f == nil {
		_ = syscall.Close(fd)
		_ = unlinkatRaw(parentFd, name, 0)
		return fmt.Errorf("archive: wrap file descriptor for %q", preview(norm))
	}

	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = unlinkatRaw(parentFd, name, 0)
		}
	}()

	// Apply the exact sanitized mode rather than relying on umask or the
	// caller-supplied header mode.
	if err := syscall.Fchmod(fd, mode); err != nil {
		return fmt.Errorf("archive: set mode on %q: %w", preview(norm), err)
	}

	// Count bytes actually read from the decoded tar stream. Since hdr.Size
	// was checked against allowed, a LimitReader of allowed bytes cannot
	// silently truncate a well-formed entry; short reads are detected below.
	n, err := io.Copy(f, io.LimitReader(tr, allowed))
	if err != nil {
		return fmt.Errorf("archive: write %q: %w", preview(norm), err)
	}
	if n > allowed || n > e.maxFileSize || n > e.maxTotalBytes-e.total {
		return fmt.Errorf("%w: extracted file %q exceeds size budget", ErrLimitExceeded, preview(norm))
	}
	if n != hdr.Size {
		return fmt.Errorf("%w: file %q header size %d, read %d bytes", ErrInvalidEntry, preview(norm), hdr.Size, n)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("archive: close %q: %w", preview(norm), err)
	}

	e.total += n
	e.created = append(e.created, createdEntry{
		parts: append([]string(nil), parts...),
		dir:   false,
	})
	ok = true
	return nil
}

// openOrCreateDirs opens the directory path parts beneath the destination
// root, creating missing directories one component at a time. Each component
// is opened relative to the previous directory descriptor with O_NOFOLLOW.
// Newly created directories are recorded for rollback and assigned mode 0755.
// The returned descriptor belongs to the caller.
func (e *extractor) openOrCreateDirs(parts []string) (int, error) {
	cur, err := syscall.Openat(e.rootFd, ".", openDirFlags, 0)
	if err != nil {
		return -1, fmt.Errorf("archive: reopen destination: %w", err)
	}

	for i, part := range parts {
		prefix := strings.Join(parts[:i+1], "/")
		next, err := syscall.Openat(cur, part, openDirFlags, 0)
		if err != nil {
			if !errors.Is(err, syscall.ENOENT) {
				_ = syscall.Close(cur)
				return -1, fmt.Errorf("%w: open parent directory %q: %v", ErrUnsafeDestination, preview(prefix), err)
			}

			created := false
			if mkErr := syscall.Mkdirat(cur, part, 0o755); mkErr != nil {
				if !errors.Is(mkErr, syscall.EEXIST) {
					_ = syscall.Close(cur)
					return -1, fmt.Errorf("archive: create directory %q: %w", preview(prefix), mkErr)
				}
			} else {
				created = true
			}

			next, err = syscall.Openat(cur, part, openDirFlags, 0)
			if err != nil {
				if created {
					_ = unlinkatRaw(cur, part, atRemoveDir)
				}
				_ = syscall.Close(cur)
				return -1, fmt.Errorf("%w: open parent directory %q: %v", ErrUnsafeDestination, preview(prefix), err)
			}
			if created {
				// Record before chmod so a chmod failure still rolls back.
				e.created = append(e.created, createdEntry{
					parts: append([]string(nil), parts[:i+1]...),
					dir:   true,
				})
				if chmodErr := syscall.Fchmod(next, 0o755); chmodErr != nil {
					_ = syscall.Close(next)
					_ = syscall.Close(cur)
					return -1, fmt.Errorf("archive: set directory mode %q: %w", preview(prefix), chmodErr)
				}
			}
		}
		_ = syscall.Close(cur)
		cur = next
	}
	return cur, nil
}

// openExistingDirs opens parts beneath the destination without creating
// anything and without following symlinks. The returned descriptor belongs
// to the caller.
func (e *extractor) openExistingDirs(parts []string) (int, error) {
	cur, err := syscall.Openat(e.rootFd, ".", openDirFlags, 0)
	if err != nil {
		return -1, err
	}
	for _, part := range parts {
		next, err := syscall.Openat(cur, part, openDirFlags, 0)
		_ = syscall.Close(cur)
		if err != nil {
			return -1, err
		}
		cur = next
	}
	return cur, nil
}

func (e *extractor) cleanup() error {
	var errs []error
	for i := len(e.created) - 1; i >= 0; i-- {
		ent := e.created[i]
		if err := e.removeCreated(ent); err != nil {
			errs = append(errs, fmt.Errorf("remove %q: %w", preview(strings.Join(ent.parts, "/")), err))
		}
	}
	e.created = nil
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

func (e *extractor) removeCreated(ent createdEntry) error {
	if len(ent.parts) == 0 {
		return nil
	}
	parentFd, err := e.openExistingDirs(ent.parts[:len(ent.parts)-1])
	if errors.Is(err, syscall.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer syscall.Close(parentFd)

	flags := 0
	if ent.dir {
		flags = atRemoveDir
	}
	err = unlinkatRaw(parentFd, ent.parts[len(ent.parts)-1], flags)
	if errors.Is(err, syscall.ENOENT) {
		return nil
	}
	return err
}

// unlinkatRaw invokes unlinkat(2) with the supplied flags. syscall.Unlinkat
// does not expose AT_REMOVEDIR, so the raw syscall is used for both files and
// directories.
func unlinkatRaw(dirfd int, name string, flags int) error {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(
		syscall.SYS_UNLINKAT,
		uintptr(dirfd),
		uintptr(unsafe.Pointer(p)),
		uintptr(flags),
	)
	runtime.KeepAlive(p)
	if errno != 0 {
		return errno
	}
	return nil
}

// validateEntryPath validates the raw tar header name and returns its
// slash-separated components. It deliberately does not clean or normalize
// unsafe names.
func validateEntryPath(name string, typeflag byte) ([]string, error) {
	if name == "" {
		return nil, pathError(name, "empty name")
	}
	if len(name) > maxPathBytes {
		return nil, pathError(name, "path too long")
	}

	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == 0:
			return nil, pathError(name, "NUL byte")
		case c < 0x20 || c == 0x7f:
			return nil, pathError(name, "control character")
		case c == '\\':
			return nil, pathError(name, "backslash separator")
		}
	}
	if !utf8.ValidString(name) {
		return nil, pathError(name, "invalid UTF-8")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return nil, pathError(name, "control character")
		}
	}
	if hasEncodedPathSeparator(name) {
		return nil, pathError(name, "encoded path separator or traversal")
	}

	if strings.HasPrefix(name, "/") {
		return nil, pathError(name, "absolute path")
	}
	if len(name) >= 2 && isASCIIAlpha(name[0]) && name[1] == ':' {
		return nil, pathError(name, "drive-qualified path")
	}

	raw := name
	if strings.HasSuffix(raw, "/") {
		if typeflag != tar.TypeDir {
			return nil, pathError(name, "trailing slash on non-directory")
		}
		raw = strings.TrimSuffix(raw, "/")
		if raw == "" {
			return nil, pathError(name, "empty path")
		}
	}

	parts := strings.Split(raw, "/")
	if len(parts) > maxPathDepth {
		return nil, pathError(name, "path too deep")
	}
	for _, part := range parts {
		switch {
		case part == "":
			return nil, pathError(name, "empty component")
		case part == "." || part == "..":
			return nil, pathError(name, "relative traversal component")
		case len(part) > maxComponentBytes:
			return nil, pathError(name, "component too long")
		}
	}

	norm := strings.Join(parts, "/")
	if !fs.ValidPath(norm) {
		return nil, pathError(name, "not a valid local path")
	}
	return parts, nil
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// hasEncodedPathSeparator reports whether s contains a percent-encoded dot or
// slash separator (%2e, %2f, %5c), case-insensitively. Such names are rejected
// rather than decoded or sanitized.
func hasEncodedPathSeparator(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		a := lowerASCII(s[i+1])
		b := lowerASCII(s[i+2])
		if (a == '2' && (b == 'e' || b == 'f')) || (a == '5' && b == 'c') {
			return true
		}
	}
	return false
}

func lowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func pathError(name, reason string) error {
	return fmt.Errorf("%w: %s: %q", ErrInvalidPath, reason, preview(name))
}

func preview(s string) string {
	const limit = 96
	if len(s) <= limit {
		return s
	}
	return s[:limit] + "..."
}

func entryTypeName(t byte) string {
	switch t {
	case tar.TypeSymlink:
		return "symlink"
	case tar.TypeLink:
		return "hardlink"
	case tar.TypeChar:
		return "character device"
	case tar.TypeBlock:
		return "block device"
	case tar.TypeFifo:
		return "FIFO"
	case tar.TypeCont:
		return "contiguous file"
	default:
		return fmt.Sprintf("%q", t)
	}
}
