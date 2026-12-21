package logmanage

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"pscku/internal/cache"
)

func TestFrozenContractConstants(t *testing.T) {
	if MaxScanEntries != 1024 || MaxShowRecords != 512 || MaxShowBytes != 8388608 ||
		MaxRecordBytes != 16384 || PurgeMaxRevalidateBytes != 67108864 ||
		LockWait != 2000*time.Millisecond || DefaultLockWait != 2000*time.Millisecond ||
		SatUint53 != 9007199254740992 {
		t.Fatalf("frozen constants changed: scan=%d showRec=%d showBytes=%d record=%d reval=%d wait=%v sat=%d",
			MaxScanEntries, MaxShowRecords, MaxShowBytes, MaxRecordBytes,
			PurgeMaxRevalidateBytes, LockWait, SatUint53)
	}
}

func TestLimitsResolutionRules(t *testing.T) {
	empty := &cache.FSOps{}
	lim := Limits{
		MaxScanEntries:          -1,
		MaxShowRecords:          10,
		MaxShowBytes:            100,
		MaxRecordBytes:          50,
		PurgeMaxRevalidateBytes: 1 << 40,
		LockWait:                -5 * time.Millisecond,
		FSOps:                   empty,
	}
	rl := resolveLimits(lim)
	if rl.maxScanEntries != MaxScanEntries {
		t.Fatalf("negative scan resolved to %d", rl.maxScanEntries)
	}
	if rl.maxShowRecords != 10 || rl.maxShowBytes != 100 || rl.maxRecordBytes != 50 {
		t.Fatalf("lower positive limits not honored: %+v", rl)
	}
	if rl.purgeMaxRevalidateBytes != PurgeMaxRevalidateBytes {
		t.Fatalf("over-default revalidate resolved to %d", rl.purgeMaxRevalidateBytes)
	}
	if rl.lockWait != LockWait {
		t.Fatalf("negative lockwait resolved to %v", rl.lockWait)
	}
	if empty.OpenAt != nil || empty.Lstat != nil || empty.Fstat != nil {
		t.Fatalf("resolveLimits mutated caller FSOps")
	}
	if rl.ops.OpenAt == nil || rl.ops.Lstat == nil || rl.fs == nil {
		t.Fatalf("zero FSOps fields were not defaulted")
	}
	if rl.euid != os.Geteuid() {
		t.Fatalf("nil Euid resolved to %d, want %d", rl.euid, os.Geteuid())
	}

	calls := 0
	lim2 := Limits{Euid: func() int { calls++; return 4242 }}
	rl2 := resolveLimits(lim2)
	if rl2.euid != 4242 || calls != 1 {
		t.Fatalf("Euid seam resolved to %d calls=%d", rl2.euid, calls)
	}

	opts := lim2.LockOptions()
	if opts.Euid == nil || opts.FSOps == nil || opts.LockWait != LockWait {
		t.Fatalf("LockOptions did not resolve defaults: %+v", opts)
	}
	if opts.Euid() != 4242 {
		t.Fatalf("LockOptions Euid = %d", opts.Euid())
	}
	if lim2.FSOps != nil {
		t.Fatalf("LockOptions mutated limits FSOps")
	}
	opts.FSOps.OpenAt = nil
	if opts.FSOps.OpenAt != nil {
		t.Fatalf("unexpected")
	}
	if lim2.FSOps != nil {
		t.Fatalf("LockOptions mutated limits")
	}
}

func TestInvalidLogsDirNoFSCalls(t *testing.T) {
	var calls int32
	ops := cache.DefaultFSOps()
	ops.OpenAt = func(int, string, int, uint32) (int, error) { atomic.AddInt32(&calls, 1); return -1, syscallEIO() }
	ops.Lstat = func(string) (os.FileInfo, error) { atomic.AddInt32(&calls, 1); return nil, syscallEIO() }
	ops.ReadDirent = func(int, []byte) (int, error) { atomic.AddInt32(&calls, 1); return 0, syscallEIO() }
	ops.Fstat = func(int, *syscall.Stat_t) error { atomic.AddInt32(&calls, 1); return syscallEIO() }
	ops.Flock = func(int, int) error { atomic.AddInt32(&calls, 1); return syscallEIO() }
	lim := Limits{FSOps: &ops}
	invalid := []string{"", "relative/path", "bad\x00path", "/", "/tmp/bad\npath", "/tmp/bad\x1fpath"}
	for _, dir := range invalid {
		for _, tc := range []struct {
			name string
			op   string
			call func() error
		}{
			{"status", opStatus, func() error { _, err := Status(context.Background(), dir, lim); return err }},
			{"show", opShow, func() error { _, err := Show(context.Background(), dir, lim); return err }},
			{"preview", opPurge, func() error { _, err := PreviewPurge(context.Background(), dir, lim); return err }},
			{"purge", opPurge, func() error { _, err := Purge(context.Background(), dir, lim, nil); return err }},
		} {
			err := tc.call()
			var le *Error
			if !errors.As(err, &le) {
				t.Fatalf("%s dir=%q: err = %v, want *Error", tc.name, dir, err)
			}
			if le.Code != codeEnvironmentStateUnav || le.Operation != tc.op || le.Reason != reasonLogsUnavailable {
				t.Fatalf("%s dir=%q: error = %+v", tc.name, dir, le)
			}
			d := le.Details()
			if len(d) != 2 || d["operation"] != tc.op || d["reason"] != reasonLogsUnavailable {
				t.Fatalf("%s dir=%q: details = %#v", tc.name, dir, d)
			}
		}
	}
	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Fatalf("invalid logsDir performed %d FS calls, want 0", got)
	}
}

func syscallEIO() error { return syscall.EIO }

func TestAlreadyCancelledAndNilContext(t *testing.T) {
	_, _, logsDir := makeLogsLayout(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	checkCancelled := func(op string, err error) {
		t.Helper()
		var le *Error
		if !errors.As(err, &le) {
			t.Fatalf("err = %v, want *Error", err)
		}
		if le.Code != codeCancelled || le.Operation != op || le.Reason != reasonContextCancel {
			t.Fatalf("error = %+v", le)
		}
		d := le.Details()
		if len(d) != 2 || d["operation"] != op || d["reason"] != reasonContextCancel {
			t.Fatalf("details = %#v", d)
		}
	}

	_, err := Status(ctx, logsDir, Limits{})
	checkCancelled(opStatus, err)
	_, err = Show(ctx, logsDir, Limits{})
	checkCancelled(opShow, err)
	_, err = PreviewPurge(ctx, logsDir, Limits{})
	checkCancelled(opPurge, err)

	preview, perr := PreviewPurge(nil, logsDir, Limits{})
	if perr != nil {
		t.Fatalf("nil ctx preview: %v", perr)
	}
	_, err = Purge(ctx, logsDir, Limits{}, &preview)
	checkCancelled(opPurge, err)

	_, _, absent := makeLogsLayout(t, false)
	st, err := Status(nil, absent, Limits{})
	if err != nil || st.Exists || st.ScanLimit != MaxScanEntries {
		t.Fatalf("nil ctx absent status = %+v, %v", st, err)
	}
	sh, err := Show(nil, absent, Limits{})
	if err != nil || sh.Exists || sh.Records == nil {
		t.Fatalf("nil ctx absent show = %+v, %v", sh, err)
	}
	ap, err := PreviewPurge(nil, absent, Limits{})
	if err != nil || ap.Exists {
		t.Fatalf("nil ctx absent preview = %+v, %v", ap, err)
	}
	pr, err := Purge(nil, absent, Limits{}, &ap)
	if err != nil || pr.Exists || pr.Summary != (PurgeSummary{}) {
		t.Fatalf("nil ctx absent purge = %+v, %v", pr, err)
	}
}

func TestNegativeAndOverLimitDefaults(t *testing.T) {
	_, _, absent := makeLogsLayout(t, false)
	lim := Limits{
		MaxScanEntries:          -3,
		MaxShowRecords:          -1,
		MaxShowBytes:            -10,
		MaxRecordBytes:          -10,
		PurgeMaxRevalidateBytes: -10,
		LockWait:                -time.Second,
	}
	st, err := Status(context.Background(), absent, lim)
	if err != nil || st.ScanLimit != MaxScanEntries {
		t.Fatalf("negative limits status = %+v, %v", st, err)
	}
	sh, err := Show(context.Background(), absent, lim)
	if err != nil || sh.ScanLimit != MaxScanEntries || sh.MaxRecords != MaxShowRecords || sh.MaxBytes != MaxShowBytes {
		t.Fatalf("negative limits show = %+v, %v", sh, err)
	}
	over := Limits{
		MaxScanEntries:          MaxScanEntries + 1,
		MaxShowRecords:          MaxShowRecords + 1,
		MaxShowBytes:            MaxShowBytes + 1,
		MaxRecordBytes:          MaxRecordBytes + 1,
		PurgeMaxRevalidateBytes: PurgeMaxRevalidateBytes + 1,
		LockWait:                LockWait + 1,
	}
	sh2, err := Show(context.Background(), absent, over)
	if err != nil || sh2.ScanLimit != MaxScanEntries || sh2.MaxRecords != MaxShowRecords || sh2.MaxBytes != MaxShowBytes {
		t.Fatalf("over limits show = %+v, %v", sh2, err)
	}
	lower := Limits{MaxScanEntries: 7, MaxShowRecords: 3, MaxShowBytes: 99, MaxRecordBytes: 40}
	sh3, err := Show(context.Background(), absent, lower)
	if err != nil || sh3.ScanLimit != 7 || sh3.MaxRecords != 3 || sh3.MaxBytes != 99 {
		t.Fatalf("lower limits show = %+v, %v", sh3, err)
	}
}

func TestNilSeamsNoPanic(t *testing.T) {
	_, _, absent := makeLogsLayout(t, false)
	var nilLim Limits
	if _, err := Status(context.Background(), absent, nilLim); err != nil {
		t.Fatalf("status: %v", err)
	}
	if _, err := Show(context.Background(), absent, nilLim); err != nil {
		t.Fatalf("show: %v", err)
	}
	if _, err := PreviewPurge(context.Background(), absent, nilLim); err != nil {
		t.Fatalf("preview: %v", err)
	}
	if _, err := Purge(context.Background(), absent, nilLim, nil); err == nil {
		t.Fatalf("nil preview unexpectedly succeeded")
	}
	var sl *StreamLocks
	if sl.Created() != 0 || sl.States() != nil {
		t.Fatalf("nil StreamLocks methods unexpected")
	}
	sl.Release()
	var le *Error
	_ = le.Error()
	_ = le.Unwrap()
	if d := le.Details(); len(d) != 0 {
		t.Fatalf("nil error details = %#v", d)
	}
}
