package cachemanage

import (
	"context"
	"errors"
	"os"
	"syscall"
	"time"

	"pscku/internal/cacheentry"
	"pscku/internal/locks"
)

var knownTopDirs = []string{"blobs", "entries", "tmp", "quarantine", "locks", "workspaces", "git"}

// validateFixedCacheLayout validates existing fixed/known cache directories as
// private 0700 euid-owned real directories without following symlinks.
func validateFixedCacheLayout(fs *fsRunner, rootFd int, op string) *Error {
	for _, name := range knownTopDirs {
		meta, exists, err := fs.lstatAt(rootFd, ".", name)
		if err != nil {
			if isUnsafeDirError(err) {
				return newError(codeEnvironmentPermission, op, "unsafe_layout", err)
			}
			return newError(codeIOError, op, "inspect_layout", err)
		}
		if !exists {
			continue
		}
		if !isPrivateDirMeta(meta) {
			return newError(codeEnvironmentPermission, op, "unsafe_layout", nil)
		}
		switch name {
		case "blobs":
			fd, ok, unsafe, oerr := openPrivateDirChildAt(fs, rootFd, ".", "blobs", "blobs")
			if oerr != nil {
				if unsafe || isUnsafeDirError(oerr) {
					return newError(codeEnvironmentPermission, op, "unsafe_layout", oerr)
				}
				return newError(codeIOError, op, "inspect_layout", oerr)
			}
			if ok {
				sm, sExists, lerr := fs.lstatAt(fd, "blobs", "sha256")
				if lerr != nil {
					fs.closeIgnore(fd, "blobs", "blobs")
					if isUnsafeDirError(lerr) {
						return newError(codeEnvironmentPermission, op, "unsafe_layout", lerr)
					}
					return newError(codeIOError, op, "inspect_layout", lerr)
				}
				if sExists && !isPrivateDirMeta(sm) {
					fs.closeIgnore(fd, "blobs", "blobs")
					return newError(codeEnvironmentPermission, op, "unsafe_layout", nil)
				}
				if sExists {
					shaFD, shaExists, shaUnsafe, shoerr := openPrivateDirChildAt(fs, fd, "blobs", "sha256", "blobs/sha256")
					if shoerr != nil {
						fs.closeIgnore(fd, "blobs", "blobs")
						if shaUnsafe || isUnsafeDirError(shoerr) {
							return newError(codeEnvironmentPermission, op, "unsafe_layout", shoerr)
						}
						return newError(codeIOError, op, "inspect_layout", shoerr)
					}
					if shaExists {
						names, listErr := listDirNames(shaFD, LifecycleMaxScanEntries+1)
						if listErr != nil {
							fs.closeIgnore(shaFD, "blobs/sha256", "blobs/sha256")
							fs.closeIgnore(fd, "blobs", "blobs")
							return newError(codeIOError, op, "inspect_layout", listErr)
						}
						for _, shardName := range names {
							if !validLowerHexString(shardName, 2) {
								continue
							}
							shardMeta, shardExists, shardErr := fs.lstatAt(shaFD, "blobs/sha256", shardName)
							if shardErr != nil {
								fs.closeIgnore(shaFD, "blobs/sha256", "blobs/sha256")
								fs.closeIgnore(fd, "blobs", "blobs")
								if isUnsafeDirError(shardErr) {
									return newError(codeEnvironmentPermission, op, "unsafe_layout", shardErr)
								}
								return newError(codeIOError, op, "inspect_layout", shardErr)
							}
							if shardExists && !isPrivateDirMeta(shardMeta) {
								fs.closeIgnore(shaFD, "blobs/sha256", "blobs/sha256")
								fs.closeIgnore(fd, "blobs", "blobs")
								return newError(codeEnvironmentPermission, op, "unsafe_layout", nil)
							}
						}
						fs.closeIgnore(shaFD, "blobs/sha256", "blobs/sha256")
					}
				}
				fs.closeIgnore(fd, "blobs", "blobs")
			}
		case "entries":
			fd, ok, unsafe, oerr := openPrivateDirChildAt(fs, rootFd, ".", "entries", "entries")
			if oerr != nil {
				if unsafe || isUnsafeDirError(oerr) {
					return newError(codeEnvironmentPermission, op, "unsafe_layout", oerr)
				}
				return newError(codeIOError, op, "inspect_layout", oerr)
			}
			if ok {
				am, aExists, lerr := fs.lstatAt(fd, "entries", "aur-rpc")
				if lerr != nil {
					fs.closeIgnore(fd, "entries", "entries")
					return newError(codeIOError, op, "inspect_layout", lerr)
				}
				if aExists && !isPrivateDirMeta(am) {
					fs.closeIgnore(fd, "entries", "entries")
					return newError(codeEnvironmentPermission, op, "unsafe_layout", nil)
				}
				fs.closeIgnore(fd, "entries", "entries")
			}
		}
	}
	return nil
}

// acquireExistingCacheLock acquires the existing persistent cache .lock
// shared without creating it. Absent locks proceed. It never chmods or
// unlinks an existing lock.
func acquireExistingCacheLock(ctx context.Context, cacheRoot, op string) (*locks.Lock, *Error) {
	if err := wrapContextErr(ctx, op); err != nil {
		return nil, err
	}
	clean, verr := validateRootPath(cacheRoot)
	if verr != nil {
		return nil, verr
	}
	mgr, err := locks.NewRoots(clean, clean)
	if err != nil {
		return nil, newError(codeEnvironmentStateUnav, op, "invalid_cache_root", err)
	}
	lk, aerr := mgr.AcquireExisting(mgr.GlobalMaintenancePath(), locks.Shared, locks.Options{
		Wait:    locks.DefaultShortWait,
		Purpose: op,
	})
	if aerr != nil {
		switch {
		case errors.Is(aerr, locks.ErrAbsent):
			return nil, nil
		case errors.Is(aerr, locks.ErrBusy):
			return nil, newError(codeEnvironmentLockBusy, op, "maintenance_lock_busy", aerr)
		default:
			return nil, newError(codeEnvironmentPermission, op, "unsafe_lock", aerr)
		}
	}
	if err := wrapContextErr(ctx, op); err != nil {
		_ = lk.Release()
		return nil, err
	}
	return lk, nil
}

func releaseLock(lk *locks.Lock, op string, prior *Error) *Error {
	if lk == nil {
		return prior
	}
	if rerr := lk.Release(); rerr != nil && prior == nil {
		return newError(codeIOError, op, "lock_release", rerr)
	}
	return prior
}

type blobMetaState int

const (
	blobAbsent blobMetaState = iota
	blobSafe
	blobUnsafe
)

// lookupCanonicalBlob validates canonical blob path metadata only (no content
// read, no hash). Intermediate directories must be private 0700 euid-owned
// real directories; unsafe paths report blobUnsafe without following links.
func lookupCanonicalBlob(fs *fsRunner, rootFd int, digest string, op string) (blobMetaState, int64, *Error) {
	if !validLowerHexString(digest, 64) {
		return blobAbsent, 0, nil
	}
	prefix := digest[:2]
	rest := digest[2:]
	cur := rootFd
	var owned []int
	closeAll := func() {
		for i := len(owned) - 1; i >= 0; i-- {
			fs.closeIgnore(owned[i], ".", ".")
		}
	}
	openChild := func(name string) (bool, blobMetaState, *Error) {
		fd, err := fs.openAt(cur, ".", name, dirOpenFlags, 0)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return false, blobAbsent, nil
			}
			if isUnsafeDirError(err) {
				return false, blobUnsafe, nil
			}
			return false, blobAbsent, newError(codeIOError, op, "blob_lookup", err)
		}
		meta, ferr := fs.fstatFD(fd)
		if ferr != nil {
			fs.closeIgnore(fd, ".", name)
			return false, blobAbsent, newError(codeIOError, op, "blob_lookup", ferr)
		}
		if !isPrivateDirMeta(meta) {
			fs.closeIgnore(fd, ".", name)
			return false, blobUnsafe, nil
		}
		owned = append(owned, fd)
		cur = fd
		return true, blobSafe, nil
	}
	defer closeAll()
	for _, part := range []string{"blobs", "sha256", prefix} {
		ok, state, err := openChild(part)
		if err != nil {
			return blobAbsent, 0, err
		}
		if !ok {
			return state, 0, nil
		}
	}
	label := "blobs/sha256/" + prefix
	meta, exists, lerr := fs.lstatAt(cur, label, rest)
	if lerr != nil {
		if isUnsafeDirError(lerr) {
			return blobUnsafe, 0, nil
		}
		return blobAbsent, 0, newError(codeIOError, op, "blob_lookup", lerr)
	}
	if !exists {
		return blobAbsent, 0, nil
	}
	if !isStrictBlobMeta(meta) {
		return blobUnsafe, 0, nil
	}
	return blobSafe, meta.size, nil
}

func newAbsentStatus(lim resolvedLimits) StatusReport {
	return StatusReport{
		Exists:    false,
		Truncated: false,
		ScanLimit: lim.maxScanEntries,
		Classes: StatusClasses{AURRPC: ClassStatus{
			CapBytes:      cacheentry.MetadataClassCapBytes,
			MaxEntryBytes: cacheentry.MaxEntryBytes,
		}},
	}
}

type statusWalker struct {
	ctx        context.Context
	fs         *fsRunner
	lim        resolvedLimits
	report     StatusReport
	seen       map[[2]uint64]bool
	refDigests map[string]struct{}
	stop       bool
	truncated  bool
}

func addAreaFile(areas *StatusAreas, rel string, size int64) {
	first := rel
	for i := 0; i < len(rel); i++ {
		if rel[i] == '/' {
			first = rel[:i]
			break
		}
	}
	switch first {
	case "blobs":
		areas.Blobs.Files++
		areas.Blobs.Bytes += size
	case "entries":
		areas.Entries.Files++
		areas.Entries.Bytes += size
	case "tmp":
		areas.Tmp.Files++
		areas.Tmp.Bytes += size
	case "quarantine":
		areas.Quarantine.Files++
		areas.Quarantine.Bytes += size
	case "locks":
		areas.Locks.Files++
		areas.Locks.Bytes += size
	case ".lock":
		areas.Locks.Files++
		areas.Locks.Bytes += size
	default:
		areas.Other.Files++
		areas.Other.Bytes += size
	}
}

func (st *statusWalker) mapLstatErr(op string, err error) *Error {
	if isUnsafeDirError(err) {
		return newError(codeEnvironmentPermission, op, "unsafe_layout", err)
	}
	return newError(codeIOError, op, "inspect_entry", err)
}

func (st *statusWalker) validateEntryCandidate(parentFD int, parentLabel, name string, meta fileMeta) (bool, string, int64, *Error) {
	if !isStrictEntryMeta(meta) {
		return false, "", 0, nil
	}
	if len(name) < 6 || name[len(name)-5:] != ".json" {
		return false, "", 0, nil
	}
	key := name[:len(name)-5]
	if !validLowerHexString(key, 64) {
		return false, "", 0, nil
	}
	if meta.size < 0 || meta.size > cacheentry.MaxEntryRecordBytes {
		return false, "", 0, nil
	}
	fd, err := st.fs.openAt(parentFD, parentLabel, name, fileROFlags, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return false, "", 0, nil
		}
		if isUnsafeDirError(err) {
			return false, "", 0, nil
		}
		return false, "", 0, newError(codeIOError, opStatus, "read_entry", err)
	}
	fm, ferr := st.fs.fstatFD(fd)
	if ferr != nil {
		st.fs.closeIgnore(fd, parentLabel, name)
		return false, "", 0, newError(codeIOError, opStatus, "read_entry", ferr)
	}
	if !isStrictEntryMeta(fm) || fm.dev != meta.dev || fm.ino != meta.ino || fm.size != meta.size {
		st.fs.closeIgnore(fd, parentLabel, name)
		return false, "", 0, nil
	}
	data, rerr := readFDExact(st.fs, fd, cacheentry.MaxEntryRecordBytes, nil, st.ctx)
	cerr := st.fs.close(fd, parentLabel, name)
	if rerr != nil {
		if ce, ok := rerr.(*Error); ok {
			return false, "", 0, ce
		}
		if errors.Is(rerr, errIncompleteLimit) || errors.Is(rerr, errReadTooLarge) {
			return false, "", 0, nil
		}
		return false, "", 0, newError(codeIOError, opStatus, "read_entry", rerr)
	}
	if cerr != nil {
		return false, "", 0, newError(codeIOError, opStatus, "read_entry", cerr)
	}
	if int64(len(data)) != meta.size {
		return false, "", 0, nil
	}
	e, perr := cacheentry.ParseNewEntry(data, cacheentry.KindAURRPC, key)
	if perr != nil {
		return false, "", 0, nil
	}
	return true, e.Digest, int64(len(data)), nil
}

func (st *statusWalker) walkDir(dirFD int, label string, depth int) *Error {
	remaining := st.lim.maxScanEntries - st.report.ScannedEntries
	if remaining < 0 {
		remaining = 0
	}
	maxNames := remaining + 1
	if depth+1 > st.lim.maxScanDepth && maxNames > 1 {
		maxNames = 1
	}
	names, err := listDirNames(dirFD, maxNames)
	if err != nil {
		return newError(codeIOError, opStatus, "list_dir", err)
	}
	for _, name := range names {
		if cerr := wrapContextErr(st.ctx, opStatus); cerr != nil {
			return cerr
		}
		if st.stop {
			return nil
		}
		childDepth := depth + 1
		if childDepth > st.lim.maxScanDepth || st.report.ScannedEntries >= st.lim.maxScanEntries {
			st.truncated = true
			st.stop = true
			return nil
		}
		meta, exists, lerr := st.fs.lstatAt(dirFD, label, name)
		if lerr != nil {
			return st.mapLstatErr(opStatus, lerr)
		}
		if !exists {
			continue
		}
		st.report.ScannedEntries++
		rel := joinRel(label, name)
		if label == "blobs/sha256" && validLowerHexString(name, 2) && !isPrivateDirMeta(meta) {
			return newError(codeEnvironmentPermission, opStatus, "unsafe_layout", nil)
		}
		if label == "entries/aur-rpc" {
			st.report.Classes.AURRPC.Entries++
			valid, digest, recordLen, verr := st.validateEntryCandidate(dirFD, label, name, meta)
			if verr != nil {
				return verr
			}
			if valid {
				st.report.Classes.AURRPC.ValidEntries++
				st.report.Classes.AURRPC.EntryBytes += recordLen
				st.refDigests[digest] = struct{}{}
			}
		}
		if meta.regular() {
			key := [2]uint64{meta.dev, meta.ino}
			if !st.seen[key] {
				st.seen[key] = true
				addAreaFile(&st.report.Areas, rel, meta.size)
				st.report.TotalFiles++
				st.report.TotalBytes += meta.size
			}
		}
		if meta.dir() {
			fd, oerr := st.fs.openAt(dirFD, label, name, dirOpenFlags, 0)
			if oerr != nil {
				if isUnsafeDirError(oerr) {
					return newError(codeEnvironmentPermission, opStatus, "unsafe_layout", oerr)
				}
				return newError(codeIOError, opStatus, "open_dir", oerr)
			}
			subErr := st.walkDir(fd, rel, childDepth)
			st.fs.closeIgnore(fd, rel, rel)
			if subErr != nil {
				return subErr
			}
			if st.stop {
				return nil
			}
		}
	}
	return nil
}

// Status performs a bounded read-only, zero-write metadata scan of an
// existing cache root. Absent roots succeed with exists=false and zero counts.
func Status(ctx context.Context, cacheRoot string, limits Limits) (StatusReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	lim := resolveLimits(limits)
	report := newAbsentStatus(lim)
	if cerr := wrapContextErr(ctx, opStatus); cerr != nil {
		return StatusReport{}, cerr
	}
	rootFD, exists, oerr := openRootDir(cacheRoot)
	if oerr != nil {
		return StatusReport{}, withOp(oerr, opStatus)
	}
	if !exists {
		return report, nil
	}
	defer syscall.Close(rootFD)

	lk, lerr := acquireExistingCacheLock(ctx, cacheRoot, opStatus)
	if lerr != nil {
		return StatusReport{}, lerr
	}
	defer func() { _ = lk }()

	preErr := validateFixedCacheLayout(lim.fs, rootFD, opStatus)
	if preErr != nil {
		return StatusReport{}, releaseLock(lk, opStatus, preErr)
	}

	report.Exists = true
	w := &statusWalker{
		ctx:        ctx,
		fs:         lim.fs,
		lim:        lim,
		report:     report,
		seen:       make(map[[2]uint64]bool),
		refDigests: make(map[string]struct{}),
	}
	walkErr := w.walkDir(rootFD, "", 0)
	report = w.report
	report.Truncated = w.truncated
	if walkErr != nil {
		return StatusReport{}, releaseLock(lk, opStatus, walkErr)
	}

	class := &report.Classes.AURRPC
	class.InvalidEntries = class.Entries - class.ValidEntries
	for digest := range w.refDigests {
		state, size, berr := lookupCanonicalBlob(lim.fs, rootFD, digest, opStatus)
		if berr != nil {
			return StatusReport{}, releaseLock(lk, opStatus, berr)
		}
		if state == blobSafe {
			class.ReferencedBlobs++
			class.ReferencedBlobBytes += size
		} else {
			class.MissingBlobs++
		}
	}
	class.CapBytes = cacheentry.MetadataClassCapBytes
	class.MaxEntryBytes = cacheentry.MaxEntryBytes
	class.TotalBytes = class.EntryBytes + class.ReferencedBlobBytes
	class.OverCap = class.TotalBytes > class.CapBytes

	if relErr := releaseLock(lk, opStatus, nil); relErr != nil {
		return StatusReport{}, relErr
	}
	return report, nil
}

// Keep time import used across variants.
var _ = time.Time{}
var _ = os.Geteuid
