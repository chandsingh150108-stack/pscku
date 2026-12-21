package cache

import (
	"crypto/rand"
	"os"
	"syscall"
)

// FSCall describes one filesystem operation routed through FSOps. Dir and
// Path are bounded labels relative to the cache root and never contain host
// absolute paths. Err is the result returned to the caller.
type FSCall struct {
	Op string // "openat","write","fchmod","fsync","fsyncdir","close",
	// "fstat","renameat","unlinkat","random","read","readdirent","flock","lstat"
	Dir   string
	Path  string
	Flags int
	Mode  uint32
	Size  int64
	Err   error
}

// FSOps is the injectable file-operation seam used by the new atomic/remove
// controls. Zero-valued function fields default to the real syscall/os
// implementation. Trace, when non-nil, is invoked after every routed call.
type FSOps struct {
	OpenAt     func(dirfd int, name string, flags int, mode uint32) (int, error)
	Write      func(fd int, p []byte) (int, error)
	Fchmod     func(fd int, mode uint32) error
	Fstat      func(fd int, stat *syscall.Stat_t) error
	Fsync      func(fd int) error
	FsyncDir   func(dirfd int) error
	Close      func(fd int) error
	RenameAt   func(oldDirfd int, oldName string, newDirfd int, newName string) error
	UnlinkAt   func(dirfd int, name string, flags int) error
	Random     func(p []byte) (int, error)
	Read       func(fd int, p []byte) (int, error)
	ReadDirent func(fd int, buf []byte) (int, error)
	Flock      func(fd int, how int) error
	Lstat      func(path string) (os.FileInfo, error)
	Trace      func(FSCall)
}

const (
	// oPathFlag is Linux O_PATH (010000000). The syscall package does not
	// export it, but it provides no-follow lstat-equivalent metadata access
	// without opening file content.
	oPathFlag = 0x200000

	atRemovedir = 0x200
)

// DefaultFSOps returns an FSOps whose function fields use the real syscalls.
// Trace is nil.
func DefaultFSOps() FSOps {
	return FSOps{
		OpenAt: func(dirfd int, name string, flags int, mode uint32) (int, error) {
			for {
				fd, err := syscall.Openat(dirfd, name, flags, mode)
				if err != syscall.EINTR {
					return fd, err
				}
			}
		},
		Write: func(fd int, p []byte) (int, error) {
			for {
				n, err := syscall.Write(fd, p)
				if err != syscall.EINTR {
					return n, err
				}
			}
		},
		Fchmod: func(fd int, mode uint32) error {
			for {
				err := syscall.Fchmod(fd, mode)
				if err != syscall.EINTR {
					return err
				}
			}
		},
		Fstat: func(fd int, stat *syscall.Stat_t) error {
			for {
				err := syscall.Fstat(fd, stat)
				if err != syscall.EINTR {
					return err
				}
			}
		},
		Fsync: func(fd int) error {
			for {
				err := syscall.Fsync(fd)
				if err != syscall.EINTR {
					return err
				}
			}
		},
		FsyncDir: func(dirfd int) error {
			for {
				err := syscall.Fsync(dirfd)
				if err != syscall.EINTR {
					return err
				}
			}
		},
		Close: func(fd int) error {
			return syscall.Close(fd)
		},
		RenameAt: func(oldDirfd int, oldName string, newDirfd int, newName string) error {
			for {
				err := syscall.Renameat(oldDirfd, oldName, newDirfd, newName)
				if err != syscall.EINTR {
					return err
				}
			}
		},
		UnlinkAt: func(dirfd int, name string, flags int) error {
			if flags == 0 {
				for {
					err := syscall.Unlinkat(dirfd, name)
					if err != syscall.EINTR {
						return err
					}
				}
			}
			if flags == atRemovedir {
				return removeDirAt(dirfd, name)
			}
			return syscall.EINVAL
		},
		Random: func(p []byte) (int, error) {
			return rand.Read(p)
		},
		Read: func(fd int, p []byte) (int, error) {
			for {
				n, err := syscall.Read(fd, p)
				if err != syscall.EINTR {
					return n, err
				}
			}
		},
		ReadDirent: func(fd int, buf []byte) (int, error) {
			for {
				n, err := syscall.ReadDirent(fd, buf)
				if err != syscall.EINTR {
					return n, err
				}
			}
		},
		Flock: func(fd int, how int) error {
			for {
				err := syscall.Flock(fd, how)
				if err != syscall.EINTR {
					return err
				}
			}
		},
		Lstat: func(path string) (os.FileInfo, error) {
			return os.Lstat(path)
		},
	}
}

// resolveFSOps fills nil function fields from the real implementation without
// mutating the supplied value.
func resolveFSOps(in *FSOps) FSOps {
	def := DefaultFSOps()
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

// resolvedFSOps returns the effective operations for this cache, reflecting
// any caller mutations of the configured FSOps between operations.
func (c *Cache) resolvedFSOps() FSOps {
	return resolveFSOps(c.cfg.FSOps)
}

type fsTracer struct {
	ops FSOps
}

func (f *fsTracer) emit(call FSCall) {
	if f.ops.Trace != nil {
		f.ops.Trace(call)
	}
}

func (f *fsTracer) openAt(dirfd int, dir, name string, flags int, mode uint32) (int, error) {
	fd, err := f.ops.OpenAt(dirfd, name, flags, mode)
	f.emit(FSCall{Op: "openat", Dir: dir, Path: name, Flags: flags, Mode: mode, Err: err})
	return fd, err
}

func (f *fsTracer) write(fd int, dir, path string, p []byte) (int, error) {
	n, err := f.ops.Write(fd, p)
	f.emit(FSCall{Op: "write", Dir: dir, Path: path, Size: int64(len(p)), Err: err})
	return n, err
}

func (f *fsTracer) fchmod(fd int, dir, path string, mode uint32) error {
	err := f.ops.Fchmod(fd, mode)
	f.emit(FSCall{Op: "fchmod", Dir: dir, Path: path, Mode: mode, Err: err})
	return err
}

func (f *fsTracer) fstat(fd int, dir, path string, st *syscall.Stat_t) error {
	err := f.ops.Fstat(fd, st)
	f.emit(FSCall{Op: "fstat", Dir: dir, Path: path, Err: err})
	return err
}

func (f *fsTracer) fsync(fd int, dir, path string) error {
	err := f.ops.Fsync(fd)
	f.emit(FSCall{Op: "fsync", Dir: dir, Path: path, Err: err})
	return err
}

func (f *fsTracer) fsyncDir(fd int, label string) error {
	err := f.ops.FsyncDir(fd)
	f.emit(FSCall{Op: "fsyncdir", Dir: label, Path: label, Err: err})
	return err
}

func (f *fsTracer) close(fd int, dir, path string) error {
	err := f.ops.Close(fd)
	f.emit(FSCall{Op: "close", Dir: dir, Path: path, Err: err})
	return err
}

func (f *fsTracer) closeIgnore(fd int, dir, path string) {
	_ = f.close(fd, dir, path)
}

func (f *fsTracer) renameAt(oldFD int, oldName string, newFD int, newDir, newName, tracePath string) error {
	err := f.ops.RenameAt(oldFD, oldName, newFD, newName)
	f.emit(FSCall{Op: "renameat", Dir: newDir, Path: tracePath, Err: err})
	return err
}

func (f *fsTracer) unlinkAt(dirfd int, dir, name string, flags int) error {
	err := f.ops.UnlinkAt(dirfd, name, flags)
	f.emit(FSCall{Op: "unlinkat", Dir: dir, Path: name, Flags: flags, Err: err})
	return err
}

func (f *fsTracer) random(p []byte) (int, error) {
	n, err := f.ops.Random(p)
	f.emit(FSCall{Op: "random", Dir: ".", Size: int64(len(p)), Err: err})
	return n, err
}
