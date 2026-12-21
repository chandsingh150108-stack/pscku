package cache

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

// splitRelPath validates a canonical slash-separated path relative to the
// cache root. Absolute paths, empty/dot/dotdot components, NUL/control bytes,
// and backslashes are rejected.
func splitRelPath(rel string) ([]string, error) {
	if rel == "" {
		return nil, fmt.Errorf("%w: empty relative path", ErrUnsafePath)
	}
	if strings.HasPrefix(rel, "/") {
		return nil, fmt.Errorf("%w: absolute path %q is not allowed", ErrUnsafePath, rel)
	}
	parts := strings.Split(rel, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, fmt.Errorf("%w: non-canonical path component %q", ErrUnsafePath, part)
		}
		if len(part) > 255 {
			return nil, fmt.Errorf("%w: path component too long", ErrUnsafePath)
		}
		for i := 0; i < len(part); i++ {
			b := part[i]
			if b < 0x20 || b == 0x7f || b == '\\' {
				return nil, fmt.Errorf("%w: path component contains a control or disallowed byte", ErrUnsafePath)
			}
		}
	}
	return parts, nil
}

func (c *Cache) requirePrivateRootStrict() error {
	if err := c.checkOpen(); err != nil {
		return err
	}
	return checkStrictDirFd(int(c.rootFD.Fd()), ".")
}

func childLabel(parent, part string) string {
	if parent == "" || parent == "." {
		return part
	}
	return parent + "/" + part
}

// openPrivateDirChain opens or (when create is true) creates private 0700
// directories below rootFd. Existing components are validated without ever
// changing their mode or owner. When create is true, missing components are
// created with mkdirat, fchmod'ed to exact 0700, and their parent directory is
// fsynced. The returned descriptor is owned by the caller when owned is true.
func openPrivateDirChain(fs *fsTracer, rootFd int, parts []string, create bool, rootLabel string) (int, string, bool, error) {
	cur := rootFd
	label := rootLabel
	owned := false
	fail := func(err error) (int, string, bool, error) {
		if owned {
			fs.closeIgnore(cur, label, label)
		}
		return -1, "", false, err
	}
	openFlags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	for _, part := range parts {
		next, err := fs.openAt(cur, label, part, openFlags, 0)
		created := false
		if err != nil && create && errors.Is(err, syscall.ENOENT) {
			mkErr := syscall.Mkdirat(cur, part, 0o700)
			if mkErr != nil && !errors.Is(mkErr, syscall.EEXIST) {
				if errors.Is(mkErr, syscall.ELOOP) || errors.Is(mkErr, syscall.ENOTDIR) {
					return fail(fmt.Errorf("%w: cannot create directory component %q", ErrUnsafePath, part))
				}
				return fail(fmt.Errorf("cache: create private directory %q: %w", part, mkErr))
			}
			created = mkErr == nil
			next, err = fs.openAt(cur, label, part, openFlags, 0)
		}
		if err != nil {
			if created {
				_ = removeDirAt(cur, part)
			}
			if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) ||
				errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
				return fail(fmt.Errorf("%w: directory component %q is unsafe", ErrUnsafePath, part))
			}
			if errors.Is(err, syscall.ENOENT) {
				return fail(fmt.Errorf("cache: directory %q does not exist: %w", part, os.ErrNotExist))
			}
			return fail(fmt.Errorf("cache: open directory %q: %w", part, err))
		}
		child := childLabel(label, part)
		if created {
			if err := fs.fchmod(next, label, part, 0o700); err != nil {
				fs.closeIgnore(next, child, part)
				_ = removeDirAt(cur, part)
				return fail(fmt.Errorf("cache: chmod private directory %q: %w", part, err))
			}
		}
		if err := checkStrictDirFd(next, child); err != nil {
			fs.closeIgnore(next, child, part)
			if created {
				_ = removeDirAt(cur, part)
			}
			return fail(err)
		}
		if created {
			if err := fs.fsyncDir(cur, label); err != nil {
				fs.closeIgnore(next, child, part)
				_ = removeDirAt(cur, part)
				return fail(fmt.Errorf("cache: sync parent of %q: %w", part, err))
			}
		}
		if owned {
			fs.closeIgnore(cur, label, label)
		}
		cur = next
		owned = true
		label = child
	}
	return cur, label, owned, nil
}

// EnsurePrivateDir creates missing intermediate directories below the cache
// root with exact mode 0700 and validates every existing component as a real
// private 0700 directory owned by the effective UID with no symlink. It never
// changes an existing mode or owner and never creates the cache root itself.
func (c *Cache) EnsurePrivateDir(rel string) error {
	if err := c.requirePrivateRootStrict(); err != nil {
		return err
	}
	parts, err := splitRelPath(rel)
	if err != nil {
		return err
	}
	fs := &fsTracer{ops: c.resolvedFSOps()}
	fd, label, owned, err := openPrivateDirChain(fs, int(c.rootFD.Fd()), parts, true, ".")
	if err != nil {
		return err
	}
	if owned {
		fs.closeIgnore(fd, label, label)
	}
	return nil
}

func rejectLeafSymlink(fs *fsTracer, dirFd int, dirLabel, name string) error {
	fd, err := fs.openAt(dirFd, dirLabel, name, oPathFlag|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("%w: destination %q is a symlink", ErrUnsafePath, name)
		}
		return fmt.Errorf("cache: inspect destination %q: %w", name, err)
	}
	var st syscall.Stat_t
	if err := fs.fstat(fd, dirLabel, name, &st); err != nil {
		fs.closeIgnore(fd, dirLabel, name)
		return fmt.Errorf("cache: stat destination %q: %w", name, err)
	}
	if err := fs.close(fd, dirLabel, name); err != nil {
		return fmt.Errorf("cache: close destination inspection %q: %w", name, err)
	}
	if st.Mode&syscall.S_IFMT == syscall.S_IFLNK {
		return fmt.Errorf("%w: destination %q is a symlink", ErrUnsafePath, name)
	}
	return nil
}

// WriteFileAtomic publishes data at rel with exact mode 0600 or 0400 using a
// unique temp file only in tmp/pscku-tmp-<32lowerhex>, fchmod, file fsync,
// close, dirfd-relative rename, and destination directory fsync. The
// destination parent must already exist as validated private directories.
func (c *Cache) WriteFileAtomic(rel string, data []byte, mode os.FileMode) error {
	if err := c.requirePrivateRootStrict(); err != nil {
		return err
	}
	if mode != 0o600 && mode != 0o400 {
		return fmt.Errorf("%w: atomic write mode %04o must be 0600 or 0400", ErrInvalidOption, uint32(mode))
	}
	parts, err := splitRelPath(rel)
	if err != nil {
		return err
	}
	fs := &fsTracer{ops: c.resolvedFSOps()}
	rootFd := int(c.rootFD.Fd())
	destParts := parts[:len(parts)-1]
	destBase := parts[len(parts)-1]
	destRel := strings.Join(parts, "/")

	destParentFd, destLabel, destOwned, err := openPrivateDirChain(fs, rootFd, destParts, false, ".")
	if err != nil {
		return err
	}
	defer func() {
		if destOwned {
			fs.closeIgnore(destParentFd, destLabel, destLabel)
		}
	}()
	if err := rejectLeafSymlink(fs, destParentFd, destLabel, destBase); err != nil {
		return err
	}
	tmpFd, tmpLabel, tmpOwned, err := openPrivateDirChain(fs, rootFd, []string{"tmp"}, false, ".")
	if err != nil {
		return fmt.Errorf("cache: open temp directory: %w", err)
	}
	defer func() {
		if tmpOwned {
			fs.closeIgnore(tmpFd, tmpLabel, tmpLabel)
		}
	}()

	var (
		tempName   string
		tempFd     = -1
		tempClosed bool
		tempMoved  bool
	)
	cleanupTemp := func() error {
		var errs []error
		if tempFd >= 0 && !tempClosed {
			if cerr := fs.close(tempFd, tmpLabel, tempName); cerr != nil {
				errs = append(errs, fmt.Errorf("close temp: %w", cerr))
			}
			tempFd = -1
			tempClosed = true
		}
		if tempName != "" && !tempMoved {
			if uerr := fs.unlinkAt(tmpFd, tmpLabel, tempName, 0); uerr != nil && !errors.Is(uerr, syscall.ENOENT) {
				errs = append(errs, fmt.Errorf("unlink temp: %w", uerr))
			}
		}
		return errors.Join(errs...)
	}
	fail := func(cause error) error {
		if cleanup := cleanupTemp(); cleanup != nil {
			return errors.Join(cause, fmt.Errorf("cache: cleanup temp: %w", cleanup))
		}
		return cause
	}

	rnd := make([]byte, 16)
	openFlags := syscall.O_WRONLY | syscall.O_CREAT | syscall.O_EXCL | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	for attempt := 0; attempt < 16; attempt++ {
		n, rerr := fs.random(rnd)
		if rerr == nil && n != len(rnd) {
			rerr = io.ErrUnexpectedEOF
		}
		if rerr != nil {
			return fail(fmt.Errorf("cache: random temp name: %w", rerr))
		}
		candidate := tempPrefix + hex.EncodeToString(rnd)
		fd, oerr := fs.openAt(tmpFd, tmpLabel, candidate, openFlags, 0o600)
		if errors.Is(oerr, syscall.EEXIST) {
			continue
		}
		if oerr != nil {
			if errors.Is(oerr, syscall.ELOOP) {
				return fail(fmt.Errorf("%w: temp %q is a symlink", ErrUnsafePath, candidate))
			}
			return fail(fmt.Errorf("cache: create temp %q: %w", candidate, oerr))
		}
		tempFd = fd
		tempName = candidate
		break
	}
	if tempFd < 0 {
		return fail(errors.New("cache: exhausted temp name attempts"))
	}

	off := 0
	for off < len(data) {
		n, werr := fs.write(tempFd, tmpLabel, tempName, data[off:])
		if n > 0 {
			if n > len(data)-off {
				return fail(fmt.Errorf("cache: write temp %q: %w", tempName, io.ErrShortWrite))
			}
			off += n
		}
		if werr != nil {
			return fail(fmt.Errorf("cache: write temp %q: %w", tempName, werr))
		}
		if n <= 0 {
			return fail(fmt.Errorf("cache: write temp %q: %w", tempName, io.ErrShortWrite))
		}
	}
	if err := fs.fchmod(tempFd, tmpLabel, tempName, uint32(mode)); err != nil {
		return fail(fmt.Errorf("cache: chmod temp %q: %w", tempName, err))
	}
	if err := fs.fsync(tempFd, tmpLabel, tempName); err != nil {
		return fail(fmt.Errorf("cache: sync temp %q: %w", tempName, err))
	}
	if err := fs.close(tempFd, tmpLabel, tempName); err != nil {
		tempClosed = true
		tempFd = -1
		return fail(fmt.Errorf("cache: close temp %q: %w", tempName, err))
	}
	tempClosed = true
	tempFd = -1
	if err := fs.renameAt(tmpFd, tempName, destParentFd, destLabel, destBase, destRel); err != nil {
		return fail(fmt.Errorf("cache: rename temp %q to %q: %w", tempName, destRel, err))
	}
	tempMoved = true
	if err := fs.fsyncDir(destParentFd, destLabel); err != nil {
		return fmt.Errorf("cache: sync destination directory for %q: %w", destRel, err)
	}
	return nil
}

// RemoveFile unlinks a file, symlink, or other non-directory leaf
// dirfd-relatively without following the leaf, rejects directories, fsyncs
// the parent directory, and returns an os.ErrNotExist-matching error when
// absent.
func (c *Cache) RemoveFile(rel string) error {
	if err := c.requirePrivateRootStrict(); err != nil {
		return err
	}
	parts, err := splitRelPath(rel)
	if err != nil {
		return err
	}
	fs := &fsTracer{ops: c.resolvedFSOps()}
	rootFd := int(c.rootFD.Fd())
	parentParts := parts[:len(parts)-1]
	base := parts[len(parts)-1]
	parentFd, parentLabel, parentOwned, err := openPrivateDirChain(fs, rootFd, parentParts, false, ".")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cache: remove %q: %w: %w", rel, ErrNotFound, os.ErrNotExist)
		}
		return err
	}
	if parentOwned {
		defer fs.closeIgnore(parentFd, parentLabel, parentLabel)
	}

	leafFd, lerr := fs.openAt(parentFd, parentLabel, base, oPathFlag|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if lerr != nil {
		if errors.Is(lerr, syscall.ENOENT) {
			return fmt.Errorf("cache: remove %q: %w: %w", rel, ErrNotFound, os.ErrNotExist)
		}
		if errors.Is(lerr, syscall.ELOOP) || errors.Is(lerr, syscall.ENOTDIR) {
			return fmt.Errorf("%w: remove %q: unsafe leaf", ErrUnsafePath, rel)
		}
		return fmt.Errorf("cache: inspect %q: %w", rel, lerr)
	}
	var st syscall.Stat_t
	if ferr := fs.fstat(leafFd, parentLabel, base, &st); ferr != nil {
		fs.closeIgnore(leafFd, parentLabel, base)
		return fmt.Errorf("cache: stat %q: %w", rel, ferr)
	}
	if cerr := fs.close(leafFd, parentLabel, base); cerr != nil {
		return fmt.Errorf("cache: close inspection %q: %w", rel, cerr)
	}
	if st.Mode&syscall.S_IFMT == syscall.S_IFDIR {
		return fmt.Errorf("%w: remove %q: directory cannot be removed", ErrUnsafePath, rel)
	}
	if err := fs.unlinkAt(parentFd, parentLabel, base, 0); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return fmt.Errorf("cache: remove %q: %w: %w", rel, ErrNotFound, os.ErrNotExist)
		}
		if errors.Is(err, syscall.EISDIR) || errors.Is(err, syscall.EPERM) {
			return fmt.Errorf("%w: remove %q: %v", ErrUnsafePath, rel, err)
		}
		return fmt.Errorf("cache: remove %q: %w", rel, err)
	}
	if err := fs.fsyncDir(parentFd, parentLabel); err != nil {
		return fmt.Errorf("cache: sync directory after removing %q: %w", rel, err)
	}
	return nil
}
