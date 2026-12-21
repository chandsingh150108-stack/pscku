package logmanage

import "context"

// Status inspects the logs directory metadata only. It never opens
// recognized files for content, never hashes/parses, never locks/writes, and
// never returns logs.corrupt (scan overflow is reported via Truncated).
func Status(ctx context.Context, logsDir string, lim Limits) (StatusReport, error) {
	ctx = normalizeContext(ctx)
	clean, ok := usableLogsDir(logsDir)
	if !ok {
		return StatusReport{}, newStateUnavailableErr(opStatus)
	}
	rl := resolveLimits(lim)
	if cerr := checkContext(ctx, opStatus); cerr != nil {
		return StatusReport{}, cerr
	}
	dir, exists, err := openLogsDir(ctx, rl.fs, clean, rl.euid, opStatus)
	if err != nil {
		return StatusReport{}, err
	}
	if !exists {
		if cerr := checkContext(ctx, opStatus); cerr != nil {
			return StatusReport{}, cerr
		}
		return absentStatusReport(rl), nil
	}
	names, truncated, err := readDirNamesBounded(ctx, rl.fs, dir.fd, rl.maxScanEntries, opStatus)
	if err != nil {
		rl.fs.closeIgnore(dir.fd, "logs", "logs")
		return StatusReport{}, err
	}
	data, err := collectEntries(ctx, rl.fs, dir.fd, names, rl.euid, opStatus)
	if err != nil {
		rl.fs.closeIgnore(dir.fd, "logs", "logs")
		return StatusReport{}, err
	}
	if cerr := checkContext(ctx, opStatus); cerr != nil {
		rl.fs.closeIgnore(dir.fd, "logs", "logs")
		return StatusReport{}, cerr
	}
	if cerr := rl.fs.close(dir.fd, "logs", "logs"); cerr != nil {
		return StatusReport{}, newIOError(opStatus, cerr)
	}

	report := StatusReport{
		Exists:         true,
		Truncated:      truncated,
		ScannedEntries: len(names),
		ScanLimit:      rl.maxScanEntries,
		UnknownEntries: data.unknown,
	}
	var op, audit StreamStatus
	for _, lg := range data.logs {
		size := satByte(lg.meta.size)
		switch lg.stream {
		case StreamOperational:
			if lg.rotation {
				op.RotatedFiles++
				op.RotatedBytes = satAdd(op.RotatedBytes, size)
			} else {
				op.ActiveExists = true
				op.ActiveBytes = satAdd(op.ActiveBytes, size)
			}
		case StreamAudit:
			if lg.rotation {
				audit.RotatedFiles++
				audit.RotatedBytes = satAdd(audit.RotatedBytes, size)
			} else {
				audit.ActiveExists = true
				audit.ActiveBytes = satAdd(audit.ActiveBytes, size)
			}
		}
	}
	op.TotalBytes = satAdd(op.ActiveBytes, op.RotatedBytes)
	audit.TotalBytes = satAdd(audit.ActiveBytes, audit.RotatedBytes)
	op.LockExists = data.locks[0].exists
	audit.LockExists = data.locks[1].exists
	report.Streams = StreamsStatus{Operational: op, Audit: audit}
	return report, nil
}

func absentStatusReport(rl resolvedLimits) StatusReport {
	return StatusReport{
		Exists:         false,
		Truncated:      false,
		ScannedEntries: 0,
		ScanLimit:      rl.maxScanEntries,
		UnknownEntries: 0,
	}
}
