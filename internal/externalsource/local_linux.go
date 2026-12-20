//go:build linux

package externalsource

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	localOpenDirFlags  = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW
	localOpenFileFlags = syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	localMaxNameBytes  = 255
)

// LocalFilesystem is the production LocalReader. It resolves the configured
// root component-by-component from "/" with openat(2) O_DIRECTORY|O_NOFOLLOW,
// rejects symlinks, non-directories, group/world-writable directories and
// directories not owned by the effective UID, and then reads one safe basename
// relative to the root descriptor without following symlinks.
type LocalFilesystem struct{}

// NewLocalReader returns the production local source reader.
func NewLocalReader() LocalReader { return LocalFilesystem{} }

// DefaultLocalReader is the production local source reader value.
var DefaultLocalReader LocalReader = LocalFilesystem{}

// ReadFile implements LocalReader on Linux using component-wise openat calls.
func (LocalFilesystem) ReadFile(ctx context.Context, root, name string, maxBytes int64) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, cancelledError(StageFetch, "", err)
	}
	if maxBytes <= 0 {
		return nil, errf(CodeSourceUnavailable, "", "local read size limit must be positive", "", StageFetch, nil)
	}
	if err := validateLocalReadName(name); err != nil {
		return nil, err
	}
	components, err := validateLocalRoot(root)
	if err != nil {
		return nil, err
	}
	euid := os.Geteuid()

	rootFd, err := openLocalRoot(ctx, components, euid)
	if err != nil {
		return nil, err
	}
	defer closeFD(rootFd)

	if err := ctx.Err(); err != nil {
		return nil, cancelledError(StageFetch, "", err)
	}
	fd, err := openAtNoFollow(rootFd, name, localOpenFileFlags, 0)
	if err != nil {
		return nil, localOpenError(err, false)
	}
	file := os.NewFile(uintptr(fd), name)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, errf(CodeSourceUnavailable, "", "local source file descriptor is invalid", "", StageFetch, nil)
	}
	closed := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
	}()

	var st syscall.Stat_t
	if err := fstatRetry(fd, &st); err != nil {
		return nil, errf(CodeIOError, "", "cannot inspect local source file", "", StageFetch, err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, errf(CodeSourceUnavailable, "", "local source entry is not a regular file", "", StageFetch, nil)
	}
	if int(st.Uid) != euid {
		return nil, errf(CodeSourceUnavailable, "", "local source file owner mismatch", "", StageFetch, nil)
	}
	if st.Size < 0 || st.Size > maxBytes {
		return nil, errf(CodeSourceUnavailable, "", "local source file exceeds size limit", "", StageFetch, nil)
	}

	initialCap := int64(4096)
	if st.Size > 0 && st.Size < initialCap {
		initialCap = st.Size
	}
	out := make([]byte, 0, int(initialCap))
	tmp := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			_ = file.Close()
			closed = true
			return nil, cancelledError(StageFetch, "", err)
		}
		remaining := maxBytes - int64(len(out))
		if remaining < 0 {
			_ = file.Close()
			closed = true
			return nil, errf(CodeSourceUnavailable, "", "local source file exceeds size limit", "", StageFetch, nil)
		}
		readSize := len(tmp)
		if remaining < int64(readSize) {
			// Read one byte beyond the limit when possible so growth past
			// maxBytes is detected without overflow at MaxInt64.
			if remaining < int64(len(tmp))-1 {
				readSize = int(remaining) + 1
			} else {
				readSize = int(remaining)
			}
		}
		n, rerr := file.Read(tmp[:readSize])
		if n > 0 {
			if int64(len(out))+int64(n) > maxBytes {
				_ = file.Close()
				closed = true
				return nil, errf(CodeSourceUnavailable, "", "local source file exceeds size limit", "", StageFetch, nil)
			}
			out = append(out, tmp[:n]...)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			_ = file.Close()
			closed = true
			return nil, errf(CodeIOError, "", "cannot read local source file", "", StageFetch, rerr)
		}
		if n == 0 {
			_ = file.Close()
			closed = true
			return nil, errf(CodeIOError, "", "local source file made no progress", "", StageFetch, io.ErrNoProgress)
		}
	}
	if err := file.Close(); err != nil {
		closed = true
		return nil, errf(CodeIOError, "", "cannot close local source file", "", StageFetch, err)
	}
	closed = true
	return out, nil
}

func validateLocalReadName(name string) error {
	if name == "" {
		return errf(CodeSourceUnavailable, "", "local read name is empty", "", StageFetch, nil)
	}
	if len(name) > localMaxNameBytes {
		return errf(CodeSourceUnavailable, "", "local read name is too long", "", StageFetch, nil)
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if b < 0x20 || b == 0x7f || b == '/' || b == '\\' {
			return errf(CodeSourceUnavailable, "", "local read name contains forbidden characters", "", StageFetch, nil)
		}
	}
	if name == "." || name == ".." {
		return errf(CodeSourceUnavailable, "", "local read name must be a basename", "", StageFetch, nil)
	}
	return nil
}

func validateLocalRoot(root string) ([]string, error) {
	if root == "" || len(root) > MaxPathBytes {
		return nil, errf(CodeSourceUnavailable, "", "local source root is empty or too long", "", StageFetch, nil)
	}
	for i := 0; i < len(root); i++ {
		if root[i] < 0x20 || root[i] == 0x7f || root[i] == '\\' {
			return nil, errf(CodeSourceUnavailable, "", "local source root contains forbidden characters", "", StageFetch, nil)
		}
	}
	if !strings.HasPrefix(root, "/") || root == "/" {
		return nil, errf(CodeSourceUnavailable, "", "local source root must be an absolute directory below /", "", StageFetch, nil)
	}
	if filepath.Clean(root) != root {
		return nil, errf(CodeSourceUnavailable, "", "local source root must be a clean path", "", StageFetch, nil)
	}
	trimmed := strings.TrimPrefix(root, "/")
	if trimmed == "" {
		return nil, errf(CodeSourceUnavailable, "", "local source root must not be /", "", StageFetch, nil)
	}
	parts := strings.Split(trimmed, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, errf(CodeSourceUnavailable, "", "local source root contains an invalid component", "", StageFetch, nil)
		}
	}
	return parts, nil
}

func openLocalRoot(ctx context.Context, components []string, euid int) (int, error) {
	var (
		cur int
		err error
	)
	for {
		cur, err = syscall.Open("/", localOpenDirFlags, 0)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		break
	}
	if err != nil {
		return -1, errf(CodeIOError, "", "cannot open filesystem root", "", StageFetch, err)
	}
	for i, part := range components {
		if err := ctx.Err(); err != nil {
			_ = syscall.Close(cur)
			return -1, cancelledError(StageFetch, "", err)
		}
		next, err := openAtNoFollow(cur, part, localOpenDirFlags, 0)
		if err != nil {
			_ = syscall.Close(cur)
			return -1, localOpenError(err, true)
		}
		_ = syscall.Close(cur)
		cur = next

		var st syscall.Stat_t
		if err := fstatRetry(cur, &st); err != nil {
			_ = syscall.Close(cur)
			return -1, errf(CodeIOError, "", "cannot inspect local source directory", "", StageFetch, err)
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			_ = syscall.Close(cur)
			return -1, errf(CodeSourceUnavailable, "", "local source path component is not a directory", "", StageFetch, nil)
		}
		isLeaf := i == len(components)-1
		if int(st.Uid) != euid && (isLeaf || st.Uid != 0) {
			_ = syscall.Close(cur)
			return -1, errf(CodeSourceUnavailable, "", "local source directory owner mismatch", "", StageFetch, nil)
		}
		if st.Mode&0o022 != 0 {
			// Sticky shared ancestors such as /tmp are tolerated; the source
			// root itself must never be group/world writable.
			if isLeaf || st.Mode&syscall.S_ISVTX == 0 {
				_ = syscall.Close(cur)
				return -1, errf(CodeSourceUnavailable, "", "local source directory is group/world writable", "", StageFetch, nil)
			}
		}
	}
	return cur, nil
}

func openAtNoFollow(dirfd int, name string, flags int, mode uint32) (int, error) {
	for {
		fd, err := syscall.Openat(dirfd, name, flags, mode)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return fd, err
	}
}

func fstatRetry(fd int, st *syscall.Stat_t) error {
	for {
		err := syscall.Fstat(fd, st)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return err
	}
}

func localOpenError(err error, directory bool) error {
	switch {
	case errors.Is(err, syscall.ELOOP):
		return errf(CodeSourceUnavailable, "", "local source path is a symlink", "", StageFetch, err)
	case errors.Is(err, syscall.ENOTDIR):
		return errf(CodeSourceUnavailable, "", "local source path component is not a directory", "", StageFetch, err)
	case errors.Is(err, syscall.ENOENT):
		return errf(CodeSourceUnavailable, "", "local source file or directory is missing", "", StageFetch, err)
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return errf(CodeSourceUnavailable, "", "local source path is not accessible", "", StageFetch, err)
	case errors.Is(err, syscall.ENXIO), errors.Is(err, syscall.ENODEV):
		return errf(CodeSourceUnavailable, "", "local source path is not a readable file", "", StageFetch, err)
	default:
		if directory {
			return errf(CodeIOError, "", "cannot open local source directory", "", StageFetch, err)
		}
		return errf(CodeIOError, "", "cannot open local source file", "", StageFetch, err)
	}
}

func closeFD(fd int) {
	if fd >= 0 {
		_ = syscall.Close(fd)
	}
}
