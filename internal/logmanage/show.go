package logmanage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"syscall"
)

type showFileReader struct {
	ctx       context.Context
	fs        *fsRunner
	fd        int
	label     string
	remaining int64
	pending   []byte
}

func (r *showFileReader) readLine(op string, maxRecordBytes int64) ([]byte, bool, *Error) {
	if len(r.pending) == 0 && r.remaining == 0 {
		return nil, true, nil
	}
	capLen := maxRecordBytes + 1
	out := make([]byte, 0, 128)
	for {
		if cerr := checkContext(r.ctx, op); cerr != nil {
			return nil, false, cerr
		}
		if len(r.pending) > 0 {
			need := capLen - int64(len(out))
			if need <= 0 {
				return out, false, nil
			}
			if idx := bytes.IndexByte(r.pending, '\n'); idx >= 0 {
				take := int64(idx + 1)
				if take > need {
					take = need
				}
				out = append(out, r.pending[:take]...)
				r.pending = r.pending[take:]
				return out, false, nil
			}
			take := int64(len(r.pending))
			if take > need {
				take = need
			}
			out = append(out, r.pending[:take]...)
			r.pending = r.pending[take:]
			if int64(len(out)) >= capLen {
				return out, false, nil
			}
		}
		if r.remaining == 0 {
			if len(out) == 0 {
				return nil, true, nil
			}
			return out, false, nil
		}
		need := capLen - int64(len(out))
		if need <= 0 {
			return out, false, nil
		}
		req := need
		if req > r.remaining {
			req = r.remaining
		}
		buf := make([]byte, req)
		n, rerr := r.fs.read(r.fd, "logs", r.label, buf)
		if n > 0 {
			r.remaining -= int64(n)
			r.pending = append(r.pending[:0], buf[:n]...)
		}
		if rerr != nil {
			return nil, false, classifyContentOpError(op, reasonEntryUnsafe, rerr)
		}
		if n <= 0 {
			return nil, false, newIOError(op, io.ErrUnexpectedEOF)
		}
	}
}

func isUnsafeOpenError(err error) bool {
	return errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) ||
		errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)
}

func classifyContentOpError(op, reason string, err error) *Error {
	if isUnsafeOpenError(err) {
		return newPermissionErr(op, reason, err)
	}
	return newIOError(op, err)
}

func absentShowReport(rl resolvedLimits) ShowReport {
	return ShowReport{
		Exists:          false,
		Truncated:       false,
		ScannedEntries:  0,
		ScanLimit:       rl.maxScanEntries,
		MaxRecords:      rl.maxShowRecords,
		MaxBytes:        rl.maxShowBytes,
		ReturnedRecords: 0,
		ReturnedBytes:   0,
		UnknownEntries:  0,
		Records:         make([]Record, 0),
	}
}

// Show deterministically validates and returns bounded log records. On the
// first invalid record in deterministic order it fails closed with
// logs.corrupt and no partial report data.
func Show(ctx context.Context, logsDir string, lim Limits) (ShowReport, error) {
	ctx = normalizeContext(ctx)
	clean, ok := usableLogsDir(logsDir)
	if !ok {
		return ShowReport{}, newStateUnavailableErr(opShow)
	}
	rl := resolveLimits(lim)
	if cerr := checkContext(ctx, opShow); cerr != nil {
		return ShowReport{}, cerr
	}
	dir, exists, err := openLogsDir(ctx, rl.fs, clean, rl.euid, opShow)
	if err != nil {
		return ShowReport{}, err
	}
	if !exists {
		if cerr := checkContext(ctx, opShow); cerr != nil {
			return ShowReport{}, cerr
		}
		return absentShowReport(rl), nil
	}
	names, truncated, err := readDirNamesBounded(ctx, rl.fs, dir.fd, rl.maxScanEntries, opShow)
	if err != nil {
		rl.fs.closeIgnore(dir.fd, "logs", "logs")
		return ShowReport{}, err
	}
	if truncated {
		rl.fs.closeIgnore(dir.fd, "logs", "logs")
		return ShowReport{}, newCorruptDirErr(opShow, reasonScanLimit)
	}
	data, err := collectEntries(ctx, rl.fs, dir.fd, names, rl.euid, opShow)
	if err != nil {
		rl.fs.closeIgnore(dir.fd, "logs", "logs")
		return ShowReport{}, err
	}

	report := ShowReport{
		Exists:         true,
		ScannedEntries: len(names),
		ScanLimit:      rl.maxScanEntries,
		MaxRecords:     rl.maxShowRecords,
		MaxBytes:       rl.maxShowBytes,
		UnknownEntries: data.unknown,
		Records:        make([]Record, 0),
	}
	files := orderLogs(data.logs)
	var returnedBytes int64
	truncatedShow := false

	for i, fe := range files {
		if len(report.Records) >= rl.maxShowRecords {
			if anyNonEmptyFrom(files, i) {
				truncatedShow = true
			}
			break
		}
		if cerr := checkContext(ctx, opShow); cerr != nil {
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return ShowReport{}, cerr
		}
		stopAll, curTrunc, ferr := showProcessFile(ctx, rl, dir.fd, fe, &report, &returnedBytes)
		if ferr != nil {
			rl.fs.closeIgnore(dir.fd, "logs", "logs")
			return ShowReport{}, ferr
		}
		if curTrunc {
			truncatedShow = true
		}
		if stopAll {
			if anyNonEmptyFrom(files, i+1) {
				truncatedShow = true
			}
			break
		}
	}
	if cerr := checkContext(ctx, opShow); cerr != nil {
		rl.fs.closeIgnore(dir.fd, "logs", "logs")
		return ShowReport{}, cerr
	}
	if cerr := rl.fs.close(dir.fd, "logs", "logs"); cerr != nil {
		return ShowReport{}, newIOError(opShow, cerr)
	}
	report.Truncated = truncatedShow
	report.ReturnedRecords = len(report.Records)
	report.ReturnedBytes = returnedBytes
	return report, nil
}

func anyNonEmptyFrom(files []scannedLog, start int) bool {
	for i := start; i < len(files); i++ {
		if files[i].meta.size > 0 {
			return true
		}
	}
	return false
}

func showProcessFile(ctx context.Context, rl resolvedLimits, dirfd int, fe scannedLog, report *ShowReport, returnedBytes *int64) (stopAll, curTrunc bool, err *Error) {
	if cerr := checkContext(ctx, opShow); cerr != nil {
		return false, false, cerr
	}
	fd, oerr := rl.fs.openAt(dirfd, "logs", fe.name, fe.name, contentOpenFlags, 0)
	if oerr != nil {
		if check := checkContext(ctx, opShow); check != nil {
			return false, false, check
		}
		if isUnsafeOpenError(oerr) {
			return false, false, newPermissionErr(opShow, reasonEntryUnsafe, oerr)
		}
		return false, false, newIOError(opShow, oerr)
	}
	defer func() {
		cerr := rl.fs.close(fd, "logs", fe.name)
		if err == nil && cerr != nil {
			err = classifyContentOpError(opShow, reasonEntryUnsafe, cerr)
		}
	}()
	var st syscall.Stat_t
	if ferr := rl.fs.fstat(fd, "logs", fe.name, &st); ferr != nil {
		return false, false, classifyContentOpError(opShow, reasonEntryUnsafe, ferr)
	}
	meta := metaFromStat(&st)
	if !meta.privateFile(rl.euid) || !meta.sameSnapshot(fe.meta) {
		return false, false, newPermissionErr(opShow, reasonEntryUnsafe, nil)
	}
	reader := &showFileReader{ctx: ctx, fs: rl.fs, fd: fd, label: fe.name, remaining: fe.meta.size}
	lineNo := 1
	for {
		if len(report.Records) >= rl.maxShowRecords {
			curTrunc = len(reader.pending) > 0 || reader.remaining > 0
			return true, curTrunc, nil
		}
		if cerr := checkContext(ctx, opShow); cerr != nil {
			return false, false, cerr
		}
		raw, eof, rerr := reader.readLine(opShow, rl.maxRecordBytes)
		if rerr != nil {
			return false, false, rerr
		}
		if eof {
			return false, false, nil
		}
		if int64(len(raw)) > rl.maxRecordBytes {
			return false, false, newCorruptRecordErr(fe.stream, fe.name, lineNo, reasonRecordTooLarge)
		}
		if *returnedBytes+int64(len(raw)) > rl.maxShowBytes {
			return true, true, nil
		}
		payload, reason := validateRecordLine(raw, rl.maxRecordBytes)
		if reason != "" {
			return false, false, newCorruptRecordErr(fe.stream, fe.name, lineNo, reason)
		}
		report.Records = append(report.Records, Record{
			Stream: fe.stream,
			File:   fe.name,
			Line:   lineNo,
			Record: payload,
		})
		*returnedBytes += int64(len(raw))
		lineNo++
	}
}
