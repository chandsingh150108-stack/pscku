package logmanage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"pscku/internal/cache"
)

func TestErrorDetailsExactContractShapes(t *testing.T) {
	cause := errors.New("raw cause must not render")
	cases := []struct {
		name string
		err  *Error
		want map[string]any
	}{
		{
			"state_unavailable",
			&Error{Code: codeEnvironmentStateUnav, Operation: opStatus, Reason: reasonLogsUnavailable},
			map[string]any{"operation": opStatus, "reason": reasonLogsUnavailable},
		},
		{
			"permission logs_dir_unsafe",
			&Error{Code: codeEnvironmentPermission, Operation: opShow, Reason: reasonLogsDirUnsafe},
			map[string]any{"operation": opShow, "reason": reasonLogsDirUnsafe},
		},
		{
			"permission entry_unsafe",
			&Error{Code: codeEnvironmentPermission, Operation: opPurge, Reason: reasonEntryUnsafe},
			map[string]any{"operation": opPurge, "reason": reasonEntryUnsafe},
		},
		{
			"permission lock_unsafe",
			&Error{Code: codeEnvironmentPermission, Operation: opPurge, Reason: reasonLockUnsafe},
			map[string]any{"operation": opPurge, "reason": reasonLockUnsafe},
		},
		{
			"lock_busy",
			&Error{Code: codeEnvironmentLockBusy, Operation: opPurge, Reason: reasonLockBusy, WaitMS: 2000},
			map[string]any{"operation": opPurge, "reason": reasonLockBusy, "wait_ms": 2000},
		},
		{
			"corrupt record",
			newCorruptRecordErr(StreamAudit, "pscku-audit.log.2", 7, reasonUnknownField),
			map[string]any{
				"operation": opShow, "stream": "audit", "file": "pscku-audit.log.2",
				"line": 7, "reason": reasonUnknownField,
			},
		},
		{
			"corrupt directory",
			newCorruptDirErr(opShow, reasonScanLimit),
			map[string]any{
				"operation": opShow, "stream": nil, "file": nil, "line": 0, "reason": reasonScanLimit,
			},
		},
		{
			"corrupt revalidate",
			newCorruptDirErr(opPurge, reasonRevalidateLimit),
			map[string]any{
				"operation": opPurge, "stream": nil, "file": nil, "line": 0, "reason": reasonRevalidateLimit,
			},
		},
		{
			"io error",
			&Error{Code: codeIOError, Operation: opPurge},
			map[string]any{"operation": opPurge},
		},
		{
			"cancelled context",
			newCancelledErr(opShow, reasonContextCancel),
			map[string]any{"operation": opShow, "reason": reasonContextCancel},
		},
		{
			"cancelled plan_changed",
			newCancelledErr(opPurge, reasonPlanChanged),
			map[string]any{"operation": opPurge, "reason": reasonPlanChanged},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.err.Details(); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Details = %#v want %#v", got, tc.want)
			}
		})
	}

	le := &Error{Code: codeIOError, Operation: opStatus, Err: cause}
	if !errors.Is(le, cause) {
		t.Fatalf("Unwrap lost cause")
	}
	if strings.Contains(le.Error(), "raw cause") || strings.Contains(le.Error(), "logmanage: io.error") == false {
		t.Fatalf("Error() text = %q", le.Error())
	}
}

func TestOperationFaultMappings(t *testing.T) {
	t.Run("lstat failure maps logs_dir_unsafe", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		base := cache.DefaultFSOps()
		ops := failLstat(base, syscall.EIO, 0)
		lim := Limits{FSOps: &ops}
		_, err := Status(context.Background(), logsDir, lim)
		le := requireLogError(t, err, codeEnvironmentPermission, opStatus, reasonLogsDirUnsafe)
		assertDetailsEqual(t, le, map[string]any{"operation": opStatus, "reason": reasonLogsDirUnsafe})
		_, err = Show(context.Background(), logsDir, lim)
		le = requireLogError(t, err, codeEnvironmentPermission, opShow, reasonLogsDirUnsafe)
		assertDetailsEqual(t, le, map[string]any{"operation": opShow, "reason": reasonLogsDirUnsafe})
		_, err = PreviewPurge(context.Background(), logsDir, lim)
		le = requireLogError(t, err, codeEnvironmentPermission, opPurge, reasonLogsDirUnsafe)
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonLogsDirUnsafe})
	})

	t.Run("readdirent failure maps io.error", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte("x"))
		base := cache.DefaultFSOps()
		ops := failReadDirent(base, syscall.EIO, 0)
		lim := Limits{FSOps: &ops}
		_, err := Status(context.Background(), logsDir, lim)
		le := requireLogError(t, err, codeIOError, opStatus, "")
		assertDetailsEqual(t, le, map[string]any{"operation": opStatus})
		_, err = Show(context.Background(), logsDir, lim)
		le = requireLogError(t, err, codeIOError, opShow, "")
		assertDetailsEqual(t, le, map[string]any{"operation": opShow})
		_, err = PreviewPurge(context.Background(), logsDir, lim)
		le = requireLogError(t, err, codeIOError, opPurge, "")
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge})
	})

	t.Run("content open unsafe classifies permission in show and preview", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte("data"))
		for _, code := range []syscall.Errno{syscall.EACCES, syscall.EPERM, syscall.ELOOP, syscall.ENOTDIR} {
			base := cache.DefaultFSOps()
			ops := failOpenAt(base, func(name string, flags int) bool {
				return name == "pscku.log" && flags&syscall.O_NONBLOCK != 0
			}, code, 0)
			lim := Limits{FSOps: &ops}
			_, err := Show(context.Background(), logsDir, lim)
			le := requireLogError(t, err, codeEnvironmentPermission, opShow, reasonEntryUnsafe)
			assertDetailsEqual(t, le, map[string]any{"operation": opShow, "reason": reasonEntryUnsafe})
			_, err = PreviewPurge(context.Background(), logsDir, lim)
			le = requireLogError(t, err, codeEnvironmentPermission, opPurge, reasonEntryUnsafe)
			assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonEntryUnsafe})
		}
	})

	t.Run("content open EIO maps io.error", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte("data"))
		base := cache.DefaultFSOps()
		ops := failOpenAt(base, func(name string, flags int) bool {
			return name == "pscku.log" && flags&syscall.O_NONBLOCK != 0
		}, syscall.EIO, 0)
		lim := Limits{FSOps: &ops}
		_, err := Show(context.Background(), logsDir, lim)
		le := requireLogError(t, err, codeIOError, opShow, "")
		assertDetailsEqual(t, le, map[string]any{"operation": opShow})
		_, err = PreviewPurge(context.Background(), logsDir, lim)
		le = requireLogError(t, err, codeIOError, opPurge, "")
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge})
	})

	t.Run("wrap cause preserved", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte("data"))
		sentinel := errors.New("injected read failure")
		ops := failRead(cache.DefaultFSOps(), sentinel, 0)
		_, err := Show(context.Background(), logsDir, Limits{FSOps: &ops})
		if !errors.Is(err, sentinel) {
			t.Fatalf("errors.Is did not find cause: %v", err)
		}
	})
}

func TestHostileContentNoPanicClosedReasons(t *testing.T) {
	deep := strings.Repeat("[", 200) + strings.Repeat("]", 200) + "\n"
	unbalanced := `{"a":` + strings.Repeat("[", 100) + "\n"
	hugeKey := `{"` + strings.Repeat("k", 15000) + `":1}` + "\n"
	invalid := []byte("\x00\xff\xfe\n")
	cases := [][]byte{
		[]byte(deep),
		[]byte(unbalanced),
		[]byte(hugeKey),
		invalid,
		make([]byte, MaxRecordBytes+100),
		[]byte(`{"schema_version":"1","ts":"2026-12-20T15:04:05.123Z","level":"INFO","event":"app.start","app_version":"0.4.0","component":"cli","seq":1,"mode":"online","redaction_version":"1"}` + "\n"),
	}
	for i, raw := range cases {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", raw)
		_, err := Show(context.Background(), logsDir, Limits{})
		if i == len(cases)-1 {
			if err != nil {
				t.Fatalf("last valid case failed: %v", err)
			}
			continue
		}
		var le *Error
		if !errors.As(err, &le) || le.Code != codeLogsCorrupt || le.Operation != opShow {
			t.Fatalf("case %d err = %v, want logs.corrupt", i, err)
		}
		if le.File != "pscku.log" || le.Line != 1 || le.Stream != StreamOperational {
			t.Fatalf("case %d fields = %+v", i, le)
		}
	}
}

func TestPurgeDoesNotParseCorruptContent(t *testing.T) {
	_, _, logsDir := makeLogsLayout(t, true)
	// Malformed JSON, invalid UTF-8, oversized lines, and raw controls are all
	// layout-valid leaves for purge.
	writeLog(t, logsDir, "pscku.log", []byte("not json\n"))
	writeLog(t, logsDir, "pscku.log.1", []byte{0xff, 0x00, 0x01, '\n'})
	writeLog(t, logsDir, "pscku-audit.log", []byte(strings.Repeat("x", int(MaxRecordBytes)+100)+"\n"))
	writeLock(t, logsDir, "pscku.log.lock")
	writeLock(t, logsDir, "pscku-audit.log.lock")
	p := mustPurgePreview(t, logsDir, Limits{})
	if p.Summary.TotalFiles != 3 || p.Summary.TotalBytes != int64(9+4+len(strings.Repeat("x", int(MaxRecordBytes)+100))+1) {
		t.Fatalf("preview summary = %+v", p.Summary)
	}
	rep, err := Purge(context.Background(), logsDir, Limits{}, &p)
	if err != nil {
		t.Fatalf("purge corrupt content: %v", err)
	}
	if rep.Summary.TotalFiles != 3 {
		t.Fatalf("purge summary = %+v", rep.Summary)
	}
	for _, name := range []string{"pscku.log", "pscku.log.1", "pscku-audit.log"} {
		if _, err := os.Lstat(filepath.Join(logsDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s not removed: %v", name, err)
		}
	}
}

func TestPurgePartialFailureRetryIdempotent(t *testing.T) {
	_, _, logsDir := makeThreeLeafLayout(t)
	p1 := mustPurgePreview(t, logsDir, Limits{})
	base := cache.DefaultFSOps()
	ops := failUnlinkAt(base, "", syscall.EIO, 1)
	_, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops}, &p1)
	requireLogError(t, err, codeIOError, opPurge, "")
	// One leaf was removed; retry with fresh preview removes remaining leaves.
	remainingBefore := 0
	for _, name := range []string{"pscku.log.2", "pscku.log.1", "pscku-audit.log"} {
		if _, err := os.Lstat(filepath.Join(logsDir, name)); err == nil {
			remainingBefore++
		}
	}
	if remainingBefore != 2 {
		t.Fatalf("remaining leaves = %d, want 2", remainingBefore)
	}
	p2 := mustPurgePreview(t, logsDir, Limits{})
	rep, err := Purge(context.Background(), logsDir, Limits{}, &p2)
	if err != nil {
		t.Fatalf("retry purge: %v", err)
	}
	if rep.Summary.TotalFiles != int64(remainingBefore) || rep.Summary.VanishedFiles != 0 {
		t.Fatalf("retry summary = %+v", rep.Summary)
	}
	p3 := mustPurgePreview(t, logsDir, Limits{})
	rep, err = Purge(context.Background(), logsDir, Limits{}, &p3)
	if err != nil || rep.Summary.TotalFiles != 0 || rep.Summary.TotalBytes != 0 {
		t.Fatalf("final idempotent purge = %+v, %v", rep, err)
	}
}

func TestShowSuperlativeBoundsNoUnboundedRead(t *testing.T) {
	// Ensure show never reads more than MaxShowBytes+MaxRecordBytes+1 bytes.
	_, _, logsDir := makeLogsLayout(t, true)
	var content strings.Builder
	for i := 1; i <= 20; i++ {
		content.WriteString(appStartLine(i))
	}
	writeLog(t, logsDir, "pscku.log", []byte(content.String()))
	lineLen := int64(len(appStartLine(1)))
	lim := Limits{MaxShowBytes: lineLen*3 - 1, MaxRecordBytes: int64(len(appStartLine(1))) + 10}
	var totalRead int64
	base := cache.DefaultFSOps()
	origRead := base.Read
	base.Read = func(fd int, p []byte) (int, error) {
		n, err := origRead(fd, p)
		totalRead += int64(n)
		return n, err
	}
	sh, err := Show(context.Background(), logsDir, Limits{FSOps: &base, MaxShowBytes: lim.MaxShowBytes, MaxRecordBytes: lim.MaxRecordBytes})
	if err != nil {
		t.Fatalf("show: %v", err)
	}
	if !sh.Truncated || sh.ReturnedRecords != 2 {
		t.Fatalf("show = %+v", sh)
	}
	maxAllowed := lim.MaxShowBytes + lim.MaxRecordBytes + 1
	if totalRead > maxAllowed {
		t.Fatalf("show read %d bytes, max allowed %d", totalRead, maxAllowed)
	}
}
