package logmanage

import (
	"context"
	"errors"
	"sync"
	"syscall"
	"time"
)

// Test-only clock/sleep hooks allow deterministic lock-wait tests without
// wall-clock sleeps.
var (
	nowFn   = time.Now
	sleepFn = time.Sleep
)

const lockPollInterval = 5 * time.Millisecond

// LockState exposes one acquired lock's validated identity state. No JSON tags.
type LockState struct {
	Stream  Stream
	Dev     uint64
	Ino     uint64
	UID     uint32
	Created bool
}

type lockEntry struct {
	stream Stream
	name   string
	fd     int
	state  LockState
}

// StreamLocks holds the two acquired exclusive stream locks and their fds.
type StreamLocks struct {
	fs       *fsRunner
	entries  []lockEntry
	created  int
	mu       sync.Mutex
	released bool
}

// Created returns the number of lock sidecars newly created (0..2).
func (s *StreamLocks) Created() int {
	if s == nil {
		return 0
	}
	return s.created
}

// States returns acquired lock identities in operational-then-audit order.
func (s *StreamLocks) States() []LockState {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]LockState, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, e.state)
	}
	return out
}

// Release unlocks/closes audit then operational; it never unlinks sidecars and
// is safe on a nil or already-released handle.
func (s *StreamLocks) Release() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.released {
		return
	}
	s.released = true
	for i := len(s.entries) - 1; i >= 0; i-- {
		e := &s.entries[i]
		if e.fd >= 0 {
			_ = s.fs.flock(e.fd, "logs", e.name, syscall.LOCK_UN)
			_ = s.fs.close(e.fd, "logs", e.name)
			e.fd = -1
		}
	}
}

// AcquireStreamLocks acquires operational then audit sidecar locks through the
// validated logs dirfd using one aggregate bounded deadline.
func AcquireStreamLocks(ctx context.Context, logsDirFD int, opts Options) (*StreamLocks, *Error) {
	ctx = normalizeContext(ctx)
	resolved, ops, euid := resolveOptions(opts)
	fs := &fsRunner{ops: ops}
	if cerr := checkContext(ctx, opPurge); cerr != nil {
		return nil, cerr
	}
	if logsDirFD < 0 {
		return nil, newIOError(opPurge, errors.New("logmanage: invalid dirfd"))
	}
	var dirSt syscall.Stat_t
	if ferr := fs.fstat(logsDirFD, "logs", "logs", &dirSt); ferr != nil {
		return nil, newIOError(opPurge, ferr)
	}
	dirDev := uint64(dirSt.Dev)
	wait := resolved.LockWait
	waitMS := int(wait / time.Millisecond)
	deadline := nowFn().Add(wait)

	acquired := make([]lockEntry, 0, 2)
	releaseAll := func() {
		for i := len(acquired) - 1; i >= 0; i-- {
			e := &acquired[i]
			if e.fd >= 0 {
				_ = fs.flock(e.fd, "logs", e.name, syscall.LOCK_UN)
				_ = fs.close(e.fd, "logs", e.name)
				e.fd = -1
			}
		}
	}
	specs := []struct {
		stream Stream
		name   string
	}{
		{StreamOperational, "pscku.log.lock"},
		{StreamAudit, "pscku-audit.log.lock"},
	}
	for _, sp := range specs {
		if cerr := checkContext(ctx, opPurge); cerr != nil {
			releaseAll()
			return nil, cerr
		}
		entry, err := acquireOneLock(ctx, fs, logsDirFD, dirDev, euid, sp.stream, sp.name, deadline, waitMS)
		if err != nil {
			releaseAll()
			return nil, err
		}
		acquired = append(acquired, entry)
	}
	if cerr := checkContext(ctx, opPurge); cerr != nil {
		releaseAll()
		return nil, cerr
	}
	created := 0
	for _, e := range acquired {
		if e.state.Created {
			created++
		}
	}
	return &StreamLocks{fs: fs, entries: acquired, created: created}, nil
}

func acquireOneLock(ctx context.Context, fs *fsRunner, dirfd int, dirDev uint64, euid int, stream Stream, name string, deadline time.Time, waitMS int) (lockEntry, *Error) {
	if cerr := checkContext(ctx, opPurge); cerr != nil {
		return lockEntry{}, cerr
	}
	fd, state, err := openLockSidecar(ctx, fs, dirfd, dirDev, euid, stream, name)
	if err != nil {
		return lockEntry{}, err
	}
	entry := lockEntry{stream: stream, name: name, fd: fd, state: state}
	// A created sidecar persists on every failure; never unlink.
	failClose := func(e *Error) (lockEntry, *Error) {
		fs.closeIgnore(fd, "logs", name)
		return lockEntry{}, e
	}
	if cerr := checkContext(ctx, opPurge); cerr != nil {
		return failClose(cerr)
	}
	for {
		if cerr := checkContext(ctx, opPurge); cerr != nil {
			return failClose(cerr)
		}
		ferr := fs.flock(fd, "logs", name, syscall.LOCK_EX|syscall.LOCK_NB)
		if ferr == nil {
			if cerr := checkContext(ctx, opPurge); cerr != nil {
				_ = fs.flock(fd, "logs", name, syscall.LOCK_UN)
				return failClose(cerr)
			}
			break
		}
		if errors.Is(ferr, syscall.EINTR) {
			if !nowFn().Before(deadline) {
				if cerr := checkContext(ctx, opPurge); cerr != nil {
					return failClose(cerr)
				}
				return failClose(newLockBusyErr(waitMS, ferr))
			}
			continue
		}
		if errors.Is(ferr, syscall.EWOULDBLOCK) || errors.Is(ferr, syscall.EAGAIN) {
			now := nowFn()
			if !now.Before(deadline) {
				if cerr := checkContext(ctx, opPurge); cerr != nil {
					return failClose(cerr)
				}
				return failClose(newLockBusyErr(waitMS, ferr))
			}
			sleep := deadline.Sub(now)
			if sleep > lockPollInterval {
				sleep = lockPollInterval
			}
			if sleep < 0 {
				sleep = 0
			}
			sleepFn(sleep)
			continue
		}
		if isUnsafeOpenError(ferr) {
			return failClose(newPermissionErr(opPurge, reasonLockUnsafe, ferr))
		}
		return failClose(newIOError(opPurge, ferr))
	}
	var st syscall.Stat_t
	if ferr := fs.fstat(fd, "logs", name, &st); ferr != nil {
		_ = fs.flock(fd, "logs", name, syscall.LOCK_UN)
		return failClose(classifyContentOpError(opPurge, reasonLockUnsafe, ferr))
	}
	fmeta := metaFromStat(&st)
	if !fmeta.privateFile(euid) || fmeta.dev != dirDev || fmeta.dev != state.Dev || fmeta.ino != state.Ino {
		_ = fs.flock(fd, "logs", name, syscall.LOCK_UN)
		return failClose(newPermissionErr(opPurge, reasonLockUnsafe, nil))
	}
	entry.state.Dev = fmeta.dev
	entry.state.Ino = fmeta.ino
	entry.state.UID = fmeta.uid
	return entry, nil
}

func openLockSidecar(ctx context.Context, fs *fsRunner, dirfd int, dirDev uint64, euid int, stream Stream, name string) (int, LockState, *Error) {
	for attempt := 0; attempt < 4; attempt++ {
		if cerr := checkContext(ctx, opPurge); cerr != nil {
			return -1, LockState{}, cerr
		}
		meta, exists, serr := statEntryAt(fs, dirfd, name)
		if serr != nil {
			if isUnsafeOpenError(serr) {
				return -1, LockState{}, newPermissionErr(opPurge, reasonLockUnsafe, serr)
			}
			return -1, LockState{}, newIOError(opPurge, serr)
		}
		if exists {
			if !meta.privateFile(euid) || meta.dev != dirDev {
				return -1, LockState{}, newPermissionErr(opPurge, reasonLockUnsafe, nil)
			}
			fd, oerr := fs.openAt(dirfd, "logs", name, name, lockOpenFlags, 0)
			if oerr != nil {
				if errors.Is(oerr, syscall.ENOENT) {
					continue
				}
				if isUnsafeOpenError(oerr) {
					return -1, LockState{}, newPermissionErr(opPurge, reasonLockUnsafe, oerr)
				}
				return -1, LockState{}, newIOError(opPurge, oerr)
			}
			var st syscall.Stat_t
			if ferr := fs.fstat(fd, "logs", name, &st); ferr != nil {
				fs.closeIgnore(fd, "logs", name)
				return -1, LockState{}, classifyContentOpError(opPurge, reasonLockUnsafe, ferr)
			}
			fmeta := metaFromStat(&st)
			if !fmeta.privateFile(euid) || fmeta.dev != dirDev || fmeta.dev != meta.dev || fmeta.ino != meta.ino {
				fs.closeIgnore(fd, "logs", name)
				return -1, LockState{}, newPermissionErr(opPurge, reasonLockUnsafe, nil)
			}
			return fd, LockState{Stream: stream, Dev: fmeta.dev, Ino: fmeta.ino, UID: fmeta.uid, Created: false}, nil
		}
		// Missing sidecar: create exclusively inside the validated 0700 logs dir.
		createFlags := lockOpenFlags | syscall.O_CREAT | syscall.O_EXCL
		fd, oerr := fs.openAt(dirfd, "logs", name, name, createFlags, 0o600)
		if oerr != nil {
			if errors.Is(oerr, syscall.EEXIST) {
				continue
			}
			if isUnsafeOpenError(oerr) {
				return -1, LockState{}, newPermissionErr(opPurge, reasonLockUnsafe, oerr)
			}
			return -1, LockState{}, newIOError(opPurge, oerr)
		}
		if fchErr := fs.fchmod(fd, "logs", name, 0o600); fchErr != nil {
			fs.closeIgnore(fd, "logs", name)
			return -1, LockState{}, newIOError(opPurge, fchErr)
		}
		var st syscall.Stat_t
		if ferr := fs.fstat(fd, "logs", name, &st); ferr != nil {
			fs.closeIgnore(fd, "logs", name)
			return -1, LockState{}, classifyContentOpError(opPurge, reasonLockUnsafe, ferr)
		}
		fmeta := metaFromStat(&st)
		if !fmeta.privateFile(euid) || fmeta.dev != dirDev {
			fs.closeIgnore(fd, "logs", name)
			return -1, LockState{}, newPermissionErr(opPurge, reasonLockUnsafe, nil)
		}
		return fd, LockState{Stream: stream, Dev: fmeta.dev, Ino: fmeta.ino, UID: fmeta.uid, Created: true}, nil
	}
	return -1, LockState{}, newPermissionErr(opPurge, reasonLockUnsafe, nil)
}
