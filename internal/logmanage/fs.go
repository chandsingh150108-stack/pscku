package logmanage

import (
	"os"
	"syscall"

	"pscku/internal/cache"
)

const (
	oPathFlag = 0x200000 // Linux O_PATH
	atFDCWD   = -100

	dirOpenFlags     = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	contentOpenFlags = syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	lockOpenFlags    = syscall.O_RDWR | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	metaOpenFlags    = oPathFlag | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
)

func resolveOps(in *cache.FSOps) cache.FSOps {
	def := cache.DefaultFSOps()
	if in == nil {
		return def
	}
	out := *in
	if out.OpenAt == nil {
		out.OpenAt = def.OpenAt
	}
	if out.Write == nil {
		out.Write = def.Write
	}
	if out.Fchmod == nil {
		out.Fchmod = def.Fchmod
	}
	if out.Fstat == nil {
		out.Fstat = def.Fstat
	}
	if out.Fsync == nil {
		out.Fsync = def.Fsync
	}
	if out.FsyncDir == nil {
		out.FsyncDir = def.FsyncDir
	}
	if out.Close == nil {
		out.Close = def.Close
	}
	if out.RenameAt == nil {
		out.RenameAt = def.RenameAt
	}
	if out.UnlinkAt == nil {
		out.UnlinkAt = def.UnlinkAt
	}
	if out.Random == nil {
		out.Random = def.Random
	}
	if out.Read == nil {
		out.Read = def.Read
	}
	if out.ReadDirent == nil {
		out.ReadDirent = def.ReadDirent
	}
	if out.Flock == nil {
		out.Flock = def.Flock
	}
	if out.Lstat == nil {
		out.Lstat = def.Lstat
	}
	return out
}

// fsRunner routes every filesystem operation through resolved cache.FSOps and
// emits only bounded trace labels (never absolute host paths).
type fsRunner struct {
	ops cache.FSOps
}

func newFSRunner(in *cache.FSOps) *fsRunner {
	return &fsRunner{ops: resolveOps(in)}
}

func (f *fsRunner) emit(call cache.FSCall) {
	if f.ops.Trace != nil {
		f.ops.Trace(call)
	}
}

func (f *fsRunner) lstat(path, pathLabel string) (os.FileInfo, error) {
	info, err := f.ops.Lstat(path)
	f.emit(cache.FSCall{Op: "lstat", Dir: "ancestor", Path: pathLabel, Err: err})
	return info, err
}

func (f *fsRunner) openAt(dirfd int, dirLabel, actualName, pathLabel string, flags int, mode uint32) (int, error) {
	fd, err := f.ops.OpenAt(dirfd, actualName, flags, mode)
	f.emit(cache.FSCall{Op: "openat", Dir: dirLabel, Path: pathLabel, Flags: flags, Mode: mode, Err: err})
	return fd, err
}

func (f *fsRunner) fstat(fd int, dirLabel, pathLabel string, st *syscall.Stat_t) error {
	err := f.ops.Fstat(fd, st)
	f.emit(cache.FSCall{Op: "fstat", Dir: dirLabel, Path: pathLabel, Err: err})
	return err
}

func (f *fsRunner) read(fd int, dirLabel, pathLabel string, p []byte) (int, error) {
	n, err := f.ops.Read(fd, p)
	f.emit(cache.FSCall{Op: "read", Dir: dirLabel, Path: pathLabel, Size: int64(len(p)), Err: err})
	return n, err
}

func (f *fsRunner) readDirent(fd int, dirLabel string, buf []byte) (int, error) {
	n, err := f.ops.ReadDirent(fd, buf)
	f.emit(cache.FSCall{Op: "readdirent", Dir: dirLabel, Path: dirLabel, Size: int64(len(buf)), Err: err})
	return n, err
}

func (f *fsRunner) flock(fd int, dirLabel, pathLabel string, how int) error {
	err := f.ops.Flock(fd, how)
	f.emit(cache.FSCall{Op: "flock", Dir: dirLabel, Path: pathLabel, Flags: how, Err: err})
	return err
}

func (f *fsRunner) fchmod(fd int, dirLabel, pathLabel string, mode uint32) error {
	err := f.ops.Fchmod(fd, mode)
	f.emit(cache.FSCall{Op: "fchmod", Dir: dirLabel, Path: pathLabel, Mode: mode, Err: err})
	return err
}

func (f *fsRunner) unlinkAt(dirfd int, dirLabel, name string, flags int) error {
	err := f.ops.UnlinkAt(dirfd, name, flags)
	f.emit(cache.FSCall{Op: "unlinkat", Dir: dirLabel, Path: name, Flags: flags, Err: err})
	return err
}

func (f *fsRunner) close(fd int, dirLabel, pathLabel string) error {
	err := f.ops.Close(fd)
	f.emit(cache.FSCall{Op: "close", Dir: dirLabel, Path: pathLabel, Err: err})
	return err
}

func (f *fsRunner) closeIgnore(fd int, dirLabel, pathLabel string) {
	_ = f.close(fd, dirLabel, pathLabel)
}

func (f *fsRunner) fsyncDir(fd int, dirLabel string) error {
	err := f.ops.FsyncDir(fd)
	f.emit(cache.FSCall{Op: "fsyncdir", Dir: dirLabel, Path: dirLabel, Err: err})
	return err
}
