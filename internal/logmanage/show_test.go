package logmanage

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"pscku/internal/cache"
)

func showErr(t *testing.T, logsDir string, lim Limits) *Error {
	t.Helper()
	_, err := Show(context.Background(), logsDir, lim)
	if err == nil {
		t.Fatalf("Show unexpectedly succeeded")
	}
	var le *Error
	if !errors.As(err, &le) {
		t.Fatalf("err = %v, want *Error", err)
	}
	return le
}

func TestShowAbsent(t *testing.T) {
	base, _, logsDir := makeLogsLayout(t, false)
	before := snapshotTree(t, base)
	sh, err := Show(context.Background(), logsDir, Limits{})
	if err != nil {
		t.Fatalf("Show absent: %v", err)
	}
	if sh.Exists || sh.Truncated || sh.ScannedEntries != 0 || sh.ScanLimit != MaxScanEntries ||
		sh.MaxRecords != MaxShowRecords || sh.MaxBytes != MaxShowBytes ||
		sh.ReturnedRecords != 0 || sh.ReturnedBytes != 0 || sh.UnknownEntries != 0 {
		t.Fatalf("absent show = %+v", sh)
	}
	if sh.Records == nil || len(sh.Records) != 0 {
		t.Fatalf("records = %#v, want non-nil empty", sh.Records)
	}
	assertTreeEqual(t, before, snapshotTree(t, base))
}

func TestShowOrderingLinesAndMetadataOnlyAccess(t *testing.T) {
	base, _, logsDir := makeLogsLayout(t, true)
	op999 := appStartLine(999)
	writeLog(t, logsDir, "pscku.log.999", []byte(op999))
	l10a, l10b := appStartLine(10), appStartLine(11)
	writeLog(t, logsDir, "pscku.log.10", []byte(l10a+l10b))
	l2 := appStartLine(20)
	writeLog(t, logsDir, "pscku.log.2", []byte(l2))
	l1 := appStartLine(1)
	writeLog(t, logsDir, "pscku.log.1", []byte(l1))
	la := appStartLine(5)
	writeLog(t, logsDir, "pscku.log", []byte(la))
	au2 := appStartLine(30)
	writeLog(t, logsDir, "pscku-audit.log.2", []byte(au2))
	aua := appStartLine(32)
	writeLog(t, logsDir, "pscku-audit.log", []byte(aua))
	writeLock(t, logsDir, "pscku.log.lock")
	writeLock(t, logsDir, "pscku-audit.log.lock")
	// Unknown entries including symlink/FIFO must be ignored, never opened.
	writeLog(t, logsDir, "notes.txt", []byte("not a log"))
	if err := os.Symlink("notes.txt", filepath.Join(logsDir, "unknownlink")); err != nil {
		t.Fatal(err)
	}
	makeFifo(t, filepath.Join(logsDir, "fifo"))
	writeLog(t, logsDir, "pscku.log.0", []byte("unknown"))

	opsBase := cache.DefaultFSOps()
	ops, sink := tracedOps(opsBase)
	lim := Limits{FSOps: &ops}
	before := snapshotTree(t, base)
	sh, err := Show(context.Background(), logsDir, lim)
	if err != nil {
		t.Fatalf("Show: %v", err)
	}
	assertTreeEqual(t, before, snapshotTree(t, base))

	type wantRec struct {
		stream Stream
		file   string
		line   int
		seq    uint64
	}
	wants := []wantRec{
		{StreamOperational, "pscku.log.999", 1, 999},
		{StreamOperational, "pscku.log.10", 1, 10},
		{StreamOperational, "pscku.log.10", 2, 11},
		{StreamOperational, "pscku.log.2", 1, 20},
		{StreamOperational, "pscku.log.1", 1, 1},
		{StreamOperational, "pscku.log", 1, 5},
		{StreamAudit, "pscku-audit.log.2", 1, 30},
		{StreamAudit, "pscku-audit.log", 1, 32},
	}
	if len(sh.Records) != len(wants) {
		t.Fatalf("returned %d records, want %d: %+v", len(sh.Records), len(wants), sh.Records)
	}
	for i, w := range wants {
		r := sh.Records[i]
		if r.Stream != w.stream || r.File != w.file || r.Line != w.line || r.Record.Seq != w.seq {
			t.Fatalf("record[%d] = %s %s:%d seq=%d, want %+v", i, r.Stream, r.File, r.Line, r.Record.Seq, w)
		}
	}
	wantBytes := int64(len(op999) + len(l10a) + len(l10b) + len(l2) + len(l1) + len(la) + len(au2) + len(aua))
	if sh.ReturnedRecords != len(wants) || sh.ReturnedBytes != wantBytes {
		t.Fatalf("returned counts = %d/%d want %d/%d", sh.ReturnedRecords, sh.ReturnedBytes, len(wants), wantBytes)
	}
	if sh.Truncated || sh.UnknownEntries != 4 || sh.ScannedEntries != 13 {
		t.Fatalf("report flags = trunc %v unknown %d scanned %d", sh.Truncated, sh.UnknownEntries, sh.ScannedEntries)
	}

	calls := sink.snapshot()
	assertNoAbsoluteTraceLabels(t, calls)
	unknownNames := map[string]bool{"notes.txt": true, "unknownlink": true, "fifo": true, "pscku.log.0": true}
	for _, c := range calls {
		switch c.Op {
		case "write", "unlinkat", "flock", "fsyncdir", "fchmod", "renameat":
			t.Fatalf("show performed forbidden operation: %+v", c)
		case "openat":
			if unknownNames[c.Path] {
				t.Fatalf("show opened unknown entry: %+v", c)
			}
			if c.Path == "pscku.log.lock" || c.Path == "pscku-audit.log.lock" {
				if c.Flags&oPathFlag == 0 {
					t.Fatalf("show opened lock for content: %+v", c)
				}
			}
		case "read":
			if strings.HasSuffix(c.Path, ".lock") {
				t.Fatalf("show read lock sidecar content: %+v", c)
			}
		}
	}
}

func TestShowFirstInvalidRecordDeterministic(t *testing.T) {
	_, _, logsDir := makeLogsLayout(t, true)
	writeLog(t, logsDir, "pscku.log.10", []byte(appStartLine(1)))
	badLine := `{"schema_version":"1","ts":"2026-12-20T15:04:05.123Z","level":"INFO","event":"app.start","app_version":"0.4.0","component":"cli","seq":2,"mode":"online","redaction_version":"1","extra":"canary-secret-token"}` + "\n"
	writeLog(t, logsDir, "pscku.log.2", []byte(appStartLine(2)+badLine))
	writeLog(t, logsDir, "pscku.log.1", []byte("garbage-secret\n"))
	writeLog(t, logsDir, "pscku.log", []byte("also bad\n"))

	le := showErr(t, logsDir, Limits{})
	if le.Code != codeLogsCorrupt || le.Operation != opShow || le.Reason != reasonUnknownField ||
		le.Stream != StreamOperational || le.File != "pscku.log.2" || le.Line != 2 {
		t.Fatalf("error = %+v", le)
	}
	d := le.Details()
	if len(d) != 5 || d["operation"] != opShow || d["stream"] != "operational" ||
		d["file"] != "pscku.log.2" || d["line"] != 2 || d["reason"] != reasonUnknownField {
		t.Fatalf("details = %#v", d)
	}
	msg := le.Error()
	if strings.Contains(msg, "canary") || strings.Contains(msg, "secret") || strings.Contains(msg, logsDir) {
		t.Fatalf("error text leaked content/path: %q", msg)
	}
	// Ensure no raw canary in details values.
	for _, v := range d {
		if s, ok := v.(string); ok && strings.Contains(s, "secret") {
			t.Fatalf("details leaked content: %#v", d)
		}
	}
}

func TestShowAllClosedReasonsDetails(t *testing.T) {
	valid := strings.TrimSuffix(string(makeRecord("app.start", []string{`"mode":"online"`})), "\n")
	many := []string{`"mode":"online"`}
	for i := 0; i < 16; i++ {
		many = append(many, `"k`+itoa4(i)+`":"x"`)
	}
	reasons := []struct {
		name string
		raw  []byte
	}{
		{reasonRecordTooLarge, make([]byte, MaxRecordBytes+1)},
		{reasonUnterminated, []byte(valid)},
		{reasonBlankLine, []byte("\n")},
		{reasonInvalidUTF8, []byte("\xff\n")},
		{reasonControlCharacter, []byte("{\x01}\n")},
		{reasonInvalidJSON, []byte(" " + valid + "\n")},
		{reasonDuplicateKey, []byte(`{"a":1,"a":2}` + "\n")},
		{reasonNotObject, []byte("[]\n")},
		{reasonTrailingData, []byte(`{} ` + "\n")},
		{reasonMissingField, []byte(makeRecordRaw("app.start", nil, map[string]*string{"seq": nil}))},
		{reasonUnknownField, []byte(makeRecordRaw("app.start", []string{`"path":"x"`}, nil))},
		{reasonWrongType, []byte(makeRecord("app.start", []string{`"mode":null`}))},
		{reasonInvalidValue, []byte(makeRecord("app.start", []string{`"mode":"bad"`}))},
		{reasonFieldTooLarge, []byte(makeRecordRaw("app.start", nil, map[string]*string{"app_version": strPtr(`"` + strings.Repeat("a", 1025) + `"`)}))},
		{reasonTooManyAttributes, []byte(makeRecord("app.start", many))},
	}
	for _, tc := range reasons {
		t.Run(tc.name, func(t *testing.T) {
			_, _, logsDir := makeLogsLayout(t, true)
			writeLog(t, logsDir, "pscku.log", tc.raw)
			le := showErr(t, logsDir, Limits{})
			if le.Code != codeLogsCorrupt || le.Operation != opShow || le.Reason != tc.name ||
				le.Stream != StreamOperational || le.File != "pscku.log" || le.Line != 1 {
				t.Fatalf("error = %+v want reason %s", le, tc.name)
			}
			d := le.Details()
			want := map[string]any{
				"operation": opShow,
				"stream":    "operational",
				"file":      "pscku.log",
				"line":      1,
				"reason":    tc.name,
			}
			if len(d) != len(want) {
				t.Fatalf("details keys = %#v", d)
			}
			for k, v := range want {
				if d[k] != v {
					t.Fatalf("details[%s] = %#v want %#v", k, d[k], v)
				}
			}
		})
	}
}

func TestShowTruncationLimits(t *testing.T) {
	// Record limit stops before reading/validating third line.
	_, _, logsDir := makeLogsLayout(t, true)
	l1, l2 := appStartLine(1), appStartLine(2)
	writeLog(t, logsDir, "pscku.log", []byte(l1+l2+"not valid json third line\n"))
	sh, err := Show(context.Background(), logsDir, Limits{MaxShowRecords: 2})
	if err != nil {
		t.Fatalf("record-limit Show: %v", err)
	}
	if !sh.Truncated || sh.ReturnedRecords != 2 || len(sh.Records) != 2 || sh.ReturnedBytes != int64(len(l1)+len(l2)) {
		t.Fatalf("record-limit report = %+v", sh)
	}

	// Exact end at record limit leaves Truncated false (empty later file too).
	_, _, logsDir = makeLogsLayout(t, true)
	writeLog(t, logsDir, "pscku.log", []byte(l1+l2))
	writeLog(t, logsDir, "pscku-audit.log", nil)
	sh, err = Show(context.Background(), logsDir, Limits{MaxShowRecords: 2})
	if err != nil {
		t.Fatalf("exact record limit Show: %v", err)
	}
	if sh.Truncated || sh.ReturnedRecords != 2 {
		t.Fatalf("exact record limit = %+v", sh)
	}

	// Corruption beyond record-limit stopping point is not detected.
	_, _, logsDir = makeLogsLayout(t, true)
	writeLog(t, logsDir, "pscku.log", []byte(l1+"not valid\n"))
	sh, err = Show(context.Background(), logsDir, Limits{MaxShowRecords: 1})
	if err != nil || !sh.Truncated || sh.ReturnedRecords != 1 {
		t.Fatalf("corrupt-after-stop show = %+v, %v", sh, err)
	}

	// Byte limit exact fit returns all.
	_, _, logsDir = makeLogsLayout(t, true)
	writeLog(t, logsDir, "pscku.log", []byte(l1+l2))
	exact := int64(len(l1) + len(l2))
	sh, err = Show(context.Background(), logsDir, Limits{MaxShowBytes: exact})
	if err != nil || sh.Truncated || sh.ReturnedRecords != 2 || sh.ReturnedBytes != exact {
		t.Fatalf("exact byte fit = %+v, %v", sh, err)
	}
	// One byte short truncates before second record without validating it.
	sh, err = Show(context.Background(), logsDir, Limits{MaxShowBytes: exact - 1})
	if err != nil || !sh.Truncated || sh.ReturnedRecords != 1 || sh.ReturnedBytes != int64(len(l1)) {
		t.Fatalf("short byte fit = %+v, %v", sh, err)
	}

	// Oversized lookahead still reports record_too_large even when byte limit would stop.
	_, _, logsDir = makeLogsLayout(t, true)
	writeLog(t, logsDir, "pscku.log", []byte(l1+strings.Repeat("a", 300)+"\n"))
	lim := Limits{MaxRecordBytes: 300, MaxShowBytes: int64(len(l1))}
	le := showErr(t, logsDir, lim)
	if le.Code != codeLogsCorrupt || le.Reason != reasonRecordTooLarge || le.File != "pscku.log" || le.Line != 2 {
		t.Fatalf("oversized lookahead error = %+v", le)
	}
}

func TestShowRaceFaultsAndCancellation(t *testing.T) {
	t.Run("open ENOENT io.error", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte(appStartLine(1)))
		base := cache.DefaultFSOps()
		ops := failOpenAt(base, func(name string, flags int) bool {
			return name == "pscku.log" && flags&syscall.O_NONBLOCK != 0
		}, syscall.ENOENT, 0)
		le := showErr(t, logsDir, Limits{FSOps: &ops})
		if le.Code != codeIOError || le.Operation != opShow {
			t.Fatalf("error = %+v", le)
		}
	})
	t.Run("open ELOOP entry_unsafe", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte(appStartLine(1)))
		base := cache.DefaultFSOps()
		ops := failOpenAt(base, func(name string, flags int) bool {
			return name == "pscku.log" && flags&syscall.O_NONBLOCK != 0
		}, syscall.ELOOP, 0)
		le := showErr(t, logsDir, Limits{FSOps: &ops})
		if le.Code != codeEnvironmentPermission || le.Reason != reasonEntryUnsafe {
			t.Fatalf("error = %+v", le)
		}
	})
	t.Run("identity swap entry_unsafe", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte(appStartLine(1)))
		target := filepath.Join(logsDir, "pscku.log")
		// Keep the original inode allocated so the replacement cannot reuse it.
		orig, err := os.Open(target)
		if err != nil {
			t.Fatal(err)
		}
		defer orig.Close()
		base := cache.DefaultFSOps()
		origOpen := base.OpenAt
		swapped := false
		base.OpenAt = func(dirfd int, name string, flags int, mode uint32) (int, error) {
			if name == "pscku.log" && flags&syscall.O_NONBLOCK != 0 && !swapped {
				swapped = true
				_ = os.Remove(target)
				_ = os.WriteFile(target, []byte(appStartLine(2)), 0o600)
				_ = os.Chmod(target, 0o600)
			}
			return origOpen(dirfd, name, flags, mode)
		}
		le := showErr(t, logsDir, Limits{FSOps: &base})
		if le.Code != codeEnvironmentPermission || le.Reason != reasonEntryUnsafe {
			t.Fatalf("error = %+v", le)
		}
	})
	t.Run("read failure io.error", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte(appStartLine(1)))
		base := cache.DefaultFSOps()
		ops := failRead(base, syscall.EIO, 0)
		le := showErr(t, logsDir, Limits{FSOps: &ops})
		if le.Code != codeIOError || le.Operation != opShow {
			t.Fatalf("error = %+v", le)
		}
	})
	t.Run("short read io.error", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte(appStartLine(1)))
		base := cache.DefaultFSOps()
		base.Read = func(int, []byte) (int, error) { return 0, nil }
		le := showErr(t, logsDir, Limits{FSOps: &base})
		if le.Code != codeIOError || le.Operation != opShow {
			t.Fatalf("error = %+v", le)
		}
	})
	t.Run("context cancel during read", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte(appStartLine(1)))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		base := cache.DefaultFSOps()
		origRead := base.Read
		base.Read = func(fd int, p []byte) (int, error) {
			cancel()
			return origRead(fd, p)
		}
		_, err := Show(ctx, logsDir, Limits{FSOps: &base})
		var le *Error
		if !errors.As(err, &le) || le.Code != codeCancelled || le.Operation != opShow || le.Reason != reasonContextCancel {
			t.Fatalf("cancel error = %v", err)
		}
	})
}

func TestShowStructuralOnlyDisplayAndPrivacy(t *testing.T) {
	_, _, logsDir := makeLogsLayout(t, true)
	canary := "CanarySecret123"
	line := makeRecord("approval.changed", []string{
		`"action":"approve"`,
		`"approval_kind":"aur_review"`,
		`"approval_id":"` + canary + `"`,
		`"package_base":"CanaryPkg"`,
		`"commit":"0123456789abcdef0123456789abcdef01234567"`,
	})
	writeLog(t, logsDir, "pscku-audit.log", line)
	sh, err := Show(context.Background(), logsDir, Limits{})
	if err != nil {
		t.Fatalf("show: %v", err)
	}
	if len(sh.Records) != 1 {
		t.Fatalf("records = %+v", sh.Records)
	}
	rec := sh.Records[0]
	if rec.Record.ApprovalID != canary || rec.Record.PackageBase != "CanaryPkg" {
		t.Fatalf("valid schema value was altered: %+v", rec.Record)
	}
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), canary) {
		t.Fatalf("structural display dropped canary: %s", data)
	}

	// Rejected raw line content never appears in error text/details.
	_, _, logsDir2 := makeLogsLayout(t, true)
	bad := `{"secret":"` + canary + `"` + "\n"
	writeLog(t, logsDir2, "pscku.log", []byte(bad))
	le := showErr(t, logsDir2, Limits{})
	if strings.Contains(le.Error(), canary) || strings.Contains(fmtAny(le.Details()), canary) {
		t.Fatalf("rejected content leaked: err=%q details=%#v", le.Error(), le.Details())
	}
}

func fmtAny(v any) string {
	return strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(sprint(v), "\n", " "), "\t", " "))
}

func sprint(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestShowScanLimitDirectoryDetails(t *testing.T) {
	_, _, logsDir := makeLogsLayout(t, true)
	for i := 0; i < 4; i++ {
		writeLog(t, logsDir, "u"+itoa4(i), nil)
	}
	le := showErr(t, logsDir, Limits{MaxScanEntries: 3})
	if le.Code != codeLogsCorrupt || le.Operation != opShow || le.Reason != reasonScanLimit {
		t.Fatalf("error = %+v", le)
	}
	d := le.Details()
	wantKeys := []string{"operation", "stream", "file", "line", "reason"}
	if len(d) != len(wantKeys) {
		t.Fatalf("details = %#v", d)
	}
	if d["operation"] != opShow || d["stream"] != nil || d["file"] != nil || d["line"] != 0 || d["reason"] != reasonScanLimit {
		t.Fatalf("details = %#v", d)
	}
}
