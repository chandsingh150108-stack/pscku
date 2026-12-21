package logmanage

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"syscall"
)

// hashExact streams SHA-256 over exactly size bytes from fd.
func hashExact(ctx context.Context, fs *fsRunner, fd int, label string, size int64, op string) ([32]byte, *Error) {
	var zero [32]byte
	h := sha256.New()
	buf := make([]byte, 32*1024)
	remaining := size
	for remaining > 0 {
		if cerr := checkContext(ctx, op); cerr != nil {
			return zero, cerr
		}
		want := int64(len(buf))
		if remaining < want {
			want = remaining
		}
		n, err := fs.read(fd, "logs", label, buf[:want])
		if n > 0 {
			h.Write(buf[:n])
			remaining -= int64(n)
		}
		if err != nil {
			return zero, classifyContentOpError(op, reasonEntryUnsafe, err)
		}
		if n <= 0 {
			return zero, newIOError(op, io.ErrUnexpectedEOF)
		}
	}
	if cerr := checkContext(ctx, op); cerr != nil {
		return zero, cerr
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// classifyPlannedOpenError maps an open failure on a previously validated
// planned leaf. A vanished leaf maps plan_changed in preview; a current entry
// whose metadata differs from the plan snapshot is drift (plan_changed);
// otherwise unsafe errors map entry_unsafe and other errors map io.error.
func classifyPlannedOpenError(ctx context.Context, rl resolvedLimits, dirfd int, name string, snapshot entryMeta, openErr error) *Error {
	if cerr := checkContext(ctx, opPurge); cerr != nil {
		return cerr
	}
	if errors.Is(openErr, syscall.ENOENT) {
		return newCancelledErr(opPurge, reasonPlanChanged)
	}
	if isUnsafeOpenError(openErr) {
		meta, exists, serr := statEntryAt(rl.fs, dirfd, name)
		if serr == nil && exists && !meta.sameSnapshot(snapshot) {
			return newCancelledErr(opPurge, reasonPlanChanged)
		}
		return newPermissionErr(opPurge, reasonEntryUnsafe, openErr)
	}
	return newIOError(opPurge, openErr)
}

// PreviewPurge performs the read-only zero-write preflight/dry-run plan.
func PreviewPurge(ctx context.Context, logsDir string, lim Limits) (PurgePreview, error) {
	ctx = normalizeContext(ctx)
	clean, ok := usableLogsDir(logsDir)
	if !ok {
		return PurgePreview{}, newStateUnavailableErr(opPurge)
	}
	rl := resolveLimits(lim)
	if cerr := checkContext(ctx, opPurge); cerr != nil {
		return PurgePreview{}, cerr
	}
	dir, exists, err := openLogsDir(ctx, rl.fs, clean, rl.euid, opPurge)
	if err != nil {
		return PurgePreview{}, err
	}
	if !exists {
		if cerr := checkContext(ctx, opPurge); cerr != nil {
			return PurgePreview{}, cerr
		}
		st := &previewState{valid: true, logsDir: clean, exists: false}
		return PurgePreview{Exists: false, Summary: PurgeSummary{}, state: st}, nil
	}
	names, truncated, err := readDirNamesBounded(ctx, rl.fs, dir.fd, rl.maxScanEntries, opPurge)
	if err != nil {
		rl.fs.closeIgnore(dir.fd, "logs", "logs")
		return PurgePreview{}, err
	}
	if truncated {
		rl.fs.closeIgnore(dir.fd, "logs", "logs")
		return PurgePreview{}, newCorruptDirErr(opPurge, reasonScanLimit)
	}
	data, err := collectEntries(ctx, rl.fs, dir.fd, names, rl.euid, opPurge)
	if err != nil {
		rl.fs.closeIgnore(dir.fd, "logs", "logs")
		return PurgePreview{}, err
	}
	ordered := orderLogs(data.logs)

	// Check the total preview hash budget from scan snapshots before reading.
	var plannedTotal int64
	for _, lg := range ordered {
		size := lg.meta.size
		if size < 0 {
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgePreview{}, newCancelledErr(opPurge, reasonPlanChanged)
		}
		if size > rl.purgeMaxRevalidateBytes || plannedTotal > rl.purgeMaxRevalidateBytes-size {
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgePreview{}, newCorruptDirErr(opPurge, reasonRevalidateLimit)
		}
		plannedTotal += size
	}

	leaves := make([]leafPlan, 0, len(ordered))
	var used int64
	for _, lg := range ordered {
		if cerr := checkContext(ctx, opPurge); cerr != nil {
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgePreview{}, cerr
		}
		fd, oerr := rl.fs.openAt(dir.fd, "logs", lg.name, lg.name, contentOpenFlags, 0)
		if oerr != nil {
			cerr := classifyPlannedOpenError(ctx, rl, dir.fd, lg.name, lg.meta, oerr)
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgePreview{}, cerr
		}
		var st syscall.Stat_t
		if ferr := rl.fs.fstat(fd, "logs", lg.name, &st); ferr != nil {
			rl.fs.closeIgnore(fd, "logs", lg.name)
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgePreview{}, classifyContentOpError(opPurge, reasonEntryUnsafe, ferr)
		}
		meta := metaFromStat(&st)
		if !meta.sameSnapshot(lg.meta) {
			rl.fs.closeIgnore(fd, "logs", lg.name)
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgePreview{}, newCancelledErr(opPurge, reasonPlanChanged)
		}
		if !meta.privateFile(rl.euid) {
			rl.fs.closeIgnore(fd, "logs", lg.name)
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgePreview{}, newPermissionErr(opPurge, reasonEntryUnsafe, nil)
		}
		size := meta.size
		if size < 0 || size > rl.purgeMaxRevalidateBytes || used > rl.purgeMaxRevalidateBytes-size {
			rl.fs.closeIgnore(fd, "logs", lg.name)
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgePreview{}, newCorruptDirErr(opPurge, reasonRevalidateLimit)
		}
		digest, herr := hashExact(ctx, rl.fs, fd, lg.name, size, opPurge)
		if herr != nil {
			rl.fs.closeIgnore(fd, "logs", lg.name)
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgePreview{}, herr
		}
		if cerr := rl.fs.close(fd, "logs", lg.name); cerr != nil {
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgePreview{}, classifyContentOpError(opPurge, reasonEntryUnsafe, cerr)
		}
		used += size
		leaves = append(leaves, leafPlan{stream: lg.stream, name: lg.name, meta: meta, digest: digest})
	}

	summary := PurgeSummary{UnknownEntriesPreserved: int64(data.unknown)}
	for _, lp := range leaves {
		size := satByte(lp.meta.size)
		if lp.stream == StreamOperational {
			summary.OperationalFiles++
			summary.OperationalBytes = satAdd(summary.OperationalBytes, size)
		} else {
			summary.AuditFiles++
			summary.AuditBytes = satAdd(summary.AuditBytes, size)
		}
	}
	summary.TotalFiles = satAdd(summary.OperationalFiles, summary.AuditFiles)
	summary.TotalBytes = satAdd(summary.OperationalBytes, summary.AuditBytes)
	summary.VanishedFiles = 0
	summary.VanishedBytes = 0
	summary.LocksCreated = 0

	if cerr := checkContext(ctx, opPurge); cerr != nil {
		rl.fs.closeIgnore(dir.fd, "logs", "logs")
		return PurgePreview{}, cerr
	}
	if cerr := rl.fs.close(dir.fd, "logs", "logs"); cerr != nil {
		return PurgePreview{}, newIOError(opPurge, cerr)
	}
	state := &previewState{
		valid:   true,
		logsDir: clean,
		exists:  true,
		dirID:   dir.identity(),
		leaves:  leaves,
		locks:   data.locks,
		unknown: int64(data.unknown),
		summary: summary,
	}
	return PurgePreview{Exists: true, Summary: summary, state: state}, nil
}

// revalidateDirUnderLocks re-opens and verifies the logs directory identity
// against the preview plan while both stream locks are held.
func revalidateDirUnderLocks(ctx context.Context, rl resolvedLimits, clean string, dir *dirHandle, st *previewState) *Error {
	if cerr := checkContext(ctx, opPurge); cerr != nil {
		return cerr
	}
	fresh, exists, err := openLogsDir(ctx, rl.fs, clean, rl.euid, opPurge)
	if err != nil {
		return err
	}
	if !exists {
		return newCancelledErr(opPurge, reasonPlanChanged)
	}
	freshID := fresh.identity()
	rl.fs.closeIgnore(fresh.fd, "logs", "logs")
	if freshID != st.dirID {
		return newCancelledErr(opPurge, reasonPlanChanged)
	}
	var dst syscall.Stat_t
	if ferr := rl.fs.fstat(dir.fd, "logs", "logs", &dst); ferr != nil {
		return classifyContentOpError(opPurge, reasonLogsDirUnsafe, ferr)
	}
	meta := metaFromStat(&dst)
	if !meta.privateDir(rl.euid) {
		return newPermissionErr(opPurge, reasonLogsDirUnsafe, nil)
	}
	if meta.dev != st.dirID.dev || meta.ino != st.dirID.ino {
		return newCancelledErr(opPurge, reasonPlanChanged)
	}
	return nil
}

// rescanUnderLocks re-scans entries under both locks and compares against the
// preview plan before any unlink.
func rescanUnderLocks(ctx context.Context, rl resolvedLimits, dirfd int, st *previewState, states []LockState) (vanishedFiles, vanishedBytes int64, remaining []leafPlan, err *Error) {
	names, truncated, rerr := readDirNamesBounded(ctx, rl.fs, dirfd, rl.maxScanEntries, opPurge)
	if rerr != nil {
		return 0, 0, nil, rerr
	}
	if truncated {
		return 0, 0, nil, newCancelledErr(opPurge, reasonPlanChanged)
	}
	planMap := make(map[string]leafPlan, len(st.leaves))
	for _, lp := range st.leaves {
		planMap[lp.name] = lp
	}
	actualLog := make(map[string]entryMeta, len(st.leaves))
	var actualLocks [2]lockSnapshot
	var acquired [2]LockState
	for _, s := range states {
		switch s.Stream {
		case StreamOperational:
			acquired[0] = s
		case StreamAudit:
			acquired[1] = s
		}
	}
	for _, name := range names {
		if cerr := checkContext(ctx, opPurge); cerr != nil {
			return 0, 0, nil, cerr
		}
		class := classifyEntry(name)
		switch class.kind {
		case entryUnknown:
			// New unknown entries are ignored and preserved.
		case entryLock:
			meta, exists, serr := statEntryAt(rl.fs, dirfd, name)
			if serr != nil {
				if isUnsafeOpenError(serr) {
					return 0, 0, nil, newPermissionErr(opPurge, reasonLockUnsafe, serr)
				}
				return 0, 0, nil, newIOError(opPurge, serr)
			}
			if !exists {
				return 0, 0, nil, newCancelledErr(opPurge, reasonPlanChanged)
			}
			if !meta.privateFile(rl.euid) {
				return 0, 0, nil, newPermissionErr(opPurge, reasonLockUnsafe, nil)
			}
			actualLocks[streamIndex(class.stream)] = lockSnapshot{exists: true, meta: meta}
		case entryLog:
			meta, exists, serr := statEntryAt(rl.fs, dirfd, name)
			if serr != nil {
				if isUnsafeOpenError(serr) {
					return 0, 0, nil, newPermissionErr(opPurge, reasonEntryUnsafe, serr)
				}
				return 0, 0, nil, newIOError(opPurge, serr)
			}
			if !exists {
				continue
			}
			planned, ok := planMap[name]
			if !ok {
				if !meta.privateFile(rl.euid) {
					return 0, 0, nil, newPermissionErr(opPurge, reasonEntryUnsafe, nil)
				}
				return 0, 0, nil, newCancelledErr(opPurge, reasonPlanChanged)
			}
			// Any change from the preview snapshot for a planned leaf is drift,
			// including type/mode/owner/nlink/size/identity changes.
			if !meta.sameSnapshot(planned.meta) {
				return 0, 0, nil, newCancelledErr(opPurge, reasonPlanChanged)
			}
			if !meta.privateFile(rl.euid) {
				return 0, 0, nil, newPermissionErr(opPurge, reasonEntryUnsafe, nil)
			}
			actualLog[name] = meta
		}
	}
	// Validate lock sidecars against acquired locks and preview snapshots.
	for idx := 0; idx < 2; idx++ {
		actual := actualLocks[idx]
		if !actual.exists {
			return 0, 0, nil, newCancelledErr(opPurge, reasonPlanChanged)
		}
		acq := acquired[idx]
		if actual.meta.dev != acq.Dev || actual.meta.ino != acq.Ino {
			return 0, 0, nil, newCancelledErr(opPurge, reasonPlanChanged)
		}
		prev := st.locks[idx]
		if prev.exists {
			if !actual.meta.sameSnapshot(prev.meta) {
				return 0, 0, nil, newCancelledErr(opPurge, reasonPlanChanged)
			}
		} else if !acq.Created {
			return 0, 0, nil, newCancelledErr(opPurge, reasonPlanChanged)
		}
	}
	remaining = make([]leafPlan, 0, len(st.leaves))
	for _, lp := range st.leaves {
		meta, present := actualLog[lp.name]
		if !present {
			vanishedFiles++
			vanishedBytes = satAdd(vanishedBytes, satByte(lp.meta.size))
			continue
		}
		if !meta.sameSnapshot(lp.meta) {
			return 0, 0, nil, newCancelledErr(opPurge, reasonPlanChanged)
		}
		remaining = append(remaining, lp)
	}
	return vanishedFiles, vanishedBytes, remaining, nil
}

// Purge executes confirmed real purge using only the opaque preview state.
func Purge(ctx context.Context, logsDir string, lim Limits, preview *PurgePreview) (PurgeReport, error) {
	ctx = normalizeContext(ctx)
	clean, ok := usableLogsDir(logsDir)
	if !ok {
		return PurgeReport{}, newStateUnavailableErr(opPurge)
	}
	rl := resolveLimits(lim)
	if cerr := checkContext(ctx, opPurge); cerr != nil {
		return PurgeReport{}, cerr
	}
	if preview == nil || preview.state == nil || !preview.state.valid || preview.state.logsDir != clean {
		return PurgeReport{}, newCancelledErr(opPurge, reasonPlanChanged)
	}
	st := preview.state
	if !st.exists {
		exists, _, err := validateAncestors(ctx, rl.fs, clean, rl.euid, opPurge)
		if err != nil {
			return PurgeReport{}, err
		}
		if !exists {
			if cerr := checkContext(ctx, opPurge); cerr != nil {
				return PurgeReport{}, cerr
			}
			return PurgeReport{DryRun: false, Exists: false, Summary: PurgeSummary{}}, nil
		}
		return PurgeReport{}, newCancelledErr(opPurge, reasonPlanChanged)
	}
	dir, exists, err := openLogsDir(ctx, rl.fs, clean, rl.euid, opPurge)
	if err != nil {
		return PurgeReport{}, err
	}
	if !exists {
		if cerr := checkContext(ctx, opPurge); cerr != nil {
			return PurgeReport{}, cerr
		}
		return PurgeReport{DryRun: false, Exists: false, Summary: PurgeSummary{}}, nil
	}
	if dir.identity() != st.dirID {
		rl.fs.closeIgnore(dir.fd, "logs", "logs")
		return PurgeReport{}, newCancelledErr(opPurge, reasonPlanChanged)
	}
	lockOpts := Options{Euid: func() int { return rl.euid }, FSOps: &rl.ops, LockWait: rl.lockWait}
	locks, lerr := AcquireStreamLocks(ctx, dir.fd, lockOpts)
	if lerr != nil {
		rl.fs.closeIgnore(dir.fd, "logs", "logs")
		return PurgeReport{}, lerr
	}
	defer locks.Release()

	if derr := revalidateDirUnderLocks(ctx, rl, clean, dir, st); derr != nil {
		rl.fs.closeIgnore(dir.fd, "logs", "logs")
		return PurgeReport{}, derr
	}
	states := locks.States()
	vanishedFiles, vanishedBytes, remaining, rerr := rescanUnderLocks(ctx, rl, dir.fd, st, states)
	if rerr != nil {
		rl.fs.closeIgnore(dir.fd, "logs", "logs")
		return PurgeReport{}, rerr
	}
	actual := PurgeSummary{
		VanishedFiles:           vanishedFiles,
		VanishedBytes:           vanishedBytes,
		UnknownEntriesPreserved: st.unknown,
		LocksCreated:            locks.Created(),
	}
	var budgetUsed int64
	for _, leaf := range remaining {
		if cerr := checkContext(ctx, opPurge); cerr != nil {
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgeReport{}, cerr
		}
		fd, oerr := rl.fs.openAt(dir.fd, "logs", leaf.name, leaf.name, contentOpenFlags, 0)
		if oerr != nil {
			if errors.Is(oerr, syscall.ENOENT) {
				actual.VanishedFiles++
				actual.VanishedBytes = satAdd(actual.VanishedBytes, satByte(leaf.meta.size))
				continue
			}
			cerr := classifyPlannedOpenError(ctx, rl, dir.fd, leaf.name, leaf.meta, oerr)
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgeReport{}, cerr
		}
		var fst syscall.Stat_t
		if ferr := rl.fs.fstat(fd, "logs", leaf.name, &fst); ferr != nil {
			rl.fs.closeIgnore(fd, "logs", leaf.name)
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgeReport{}, classifyContentOpError(opPurge, reasonEntryUnsafe, ferr)
		}
		meta := metaFromStat(&fst)
		if !meta.sameSnapshot(leaf.meta) {
			rl.fs.closeIgnore(fd, "logs", leaf.name)
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgeReport{}, newCancelledErr(opPurge, reasonPlanChanged)
		}
		if !meta.privateFile(rl.euid) {
			rl.fs.closeIgnore(fd, "logs", leaf.name)
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgeReport{}, newPermissionErr(opPurge, reasonEntryUnsafe, nil)
		}
		size := meta.size
		if size < 0 || size > rl.purgeMaxRevalidateBytes || budgetUsed > rl.purgeMaxRevalidateBytes-size {
			rl.fs.closeIgnore(fd, "logs", leaf.name)
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgeReport{}, newCancelledErr(opPurge, reasonPlanChanged)
		}
		digest, herr := hashExact(ctx, rl.fs, fd, leaf.name, size, opPurge)
		if herr != nil {
			rl.fs.closeIgnore(fd, "logs", leaf.name)
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgeReport{}, herr
		}
		if cerr := rl.fs.close(fd, "logs", leaf.name); cerr != nil {
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgeReport{}, classifyContentOpError(opPurge, reasonEntryUnsafe, cerr)
		}
		budgetUsed += size
		if digest != leaf.digest {
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgeReport{}, newCancelledErr(opPurge, reasonPlanChanged)
		}
		if cerr := checkContext(ctx, opPurge); cerr != nil {
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgeReport{}, cerr
		}
		uerr := rl.fs.unlinkAt(dir.fd, "logs", leaf.name, 0)
		if uerr != nil {
			if errors.Is(uerr, syscall.ENOENT) {
				actual.VanishedFiles++
				actual.VanishedBytes = satAdd(actual.VanishedBytes, satByte(size))
				continue
			}
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgeReport{}, newIOError(opPurge, uerr)
		}
		if leaf.stream == StreamOperational {
			actual.OperationalFiles++
			actual.OperationalBytes = satAdd(actual.OperationalBytes, satByte(size))
		} else {
			actual.AuditFiles++
			actual.AuditBytes = satAdd(actual.AuditBytes, satByte(size))
		}
		if ferr := rl.fs.fsyncDir(dir.fd, "logs"); ferr != nil {
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgeReport{}, newIOError(opPurge, ferr)
		}
		if cerr := checkContext(ctx, opPurge); cerr != nil {
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return PurgeReport{}, cerr
		}
	}
	if cerr := checkContext(ctx, opPurge); cerr != nil {
		rl.fs.closeIgnore(dir.fd, "logs", "logs")
		return PurgeReport{}, cerr
	}
	actual.TotalFiles = satAdd(actual.OperationalFiles, actual.AuditFiles)
	actual.TotalBytes = satAdd(actual.OperationalBytes, actual.AuditBytes)
	if cerr := rl.fs.close(dir.fd, "logs", "logs"); cerr != nil {
		return PurgeReport{}, newIOError(opPurge, cerr)
	}
	return PurgeReport{DryRun: false, Exists: true, Summary: actual}, nil
}
