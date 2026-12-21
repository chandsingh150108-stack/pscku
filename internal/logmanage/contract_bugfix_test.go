package logmanage

import (
	"context"
	"errors"
	"io"
	"reflect"
	"syscall"
	"testing"

	"pscku/internal/cache"
)

// bugEnoentOnMetaOpen returns FSOps that inject ENOENT on the O_PATH metadata
// open for target after at least one dirent buffer was successfully enumerated.
func bugEnoentOnMetaOpen(target string) (ops cache.FSOps, enumerated *bool, injections *int) {
	base := cache.DefaultFSOps()
	origReadDirent := base.ReadDirent
	origOpen := base.OpenAt
	seen := false
	count := 0
	out := base
	out.ReadDirent = func(fd int, buf []byte) (int, error) {
		n, err := origReadDirent(fd, buf)
		if n > 0 {
			seen = true
		}
		return n, err
	}
	out.OpenAt = func(dirfd int, name string, flags int, mode uint32) (int, error) {
		if name == target && flags&oPathFlag != 0 && seen {
			count++
			return -1, syscall.ENOENT
		}
		return origOpen(dirfd, name, flags, mode)
	}
	return out, &seen, &count
}

func TestBugfixVanishedRecognizedEntryScanMapping(t *testing.T) {
	cases := []struct {
		name   string
		target string
		write  func(t *testing.T, logsDir string)
	}{
		{
			name:   "log",
			target: "pscku.log",
			write: func(t *testing.T, logsDir string) {
				writeLog(t, logsDir, "pscku.log", []byte(appStartLine(1)))
			},
		},
		{
			name:   "lock",
			target: "pscku.log.lock",
			write: func(t *testing.T, logsDir string) {
				writeLock(t, logsDir, "pscku.log.lock")
			},
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run("show "+tc.name+" vanished io.error", func(t *testing.T) {
			_, _, logsDir := makeLogsLayout(t, true)
			tc.write(t, logsDir)
			ops, enumerated, injections := bugEnoentOnMetaOpen(tc.target)
			rep, err := Show(context.Background(), logsDir, Limits{FSOps: &ops})
			le := requireLogError(t, err, codeIOError, opShow, "")
			assertDetailsEqual(t, le, map[string]any{"operation": opShow})
			if !*enumerated || *injections != 1 {
				t.Fatalf("enumerated=%v injections=%d, want true/1", *enumerated, *injections)
			}
			if !errors.Is(err, syscall.ENOENT) {
				t.Fatalf("error lost ENOENT cause: %v", err)
			}
			if !reflect.DeepEqual(rep, ShowReport{}) {
				t.Fatalf("vanished show returned report: %+v", rep)
			}
		})
		t.Run("status "+tc.name+" vanished io.error", func(t *testing.T) {
			_, _, logsDir := makeLogsLayout(t, true)
			tc.write(t, logsDir)
			ops, enumerated, injections := bugEnoentOnMetaOpen(tc.target)
			rep, err := Status(context.Background(), logsDir, Limits{FSOps: &ops})
			le := requireLogError(t, err, codeIOError, opStatus, "")
			assertDetailsEqual(t, le, map[string]any{"operation": opStatus})
			if !*enumerated || *injections != 1 {
				t.Fatalf("enumerated=%v injections=%d, want true/1", *enumerated, *injections)
			}
			if !errors.Is(err, syscall.ENOENT) {
				t.Fatalf("error lost ENOENT cause: %v", err)
			}
			if !reflect.DeepEqual(rep, StatusReport{}) {
				t.Fatalf("vanished status returned report: %+v", rep)
			}
		})
		t.Run("preview "+tc.name+" vanished plan_changed", func(t *testing.T) {
			_, _, logsDir := makeLogsLayout(t, true)
			tc.write(t, logsDir)
			ops, enumerated, injections := bugEnoentOnMetaOpen(tc.target)
			preview, err := PreviewPurge(context.Background(), logsDir, Limits{FSOps: &ops})
			le := requireLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
			assertDetailsEqual(t, le, map[string]any{
				"operation": opPurge,
				"reason":    reasonPlanChanged,
			})
			if !*enumerated || *injections != 1 {
				t.Fatalf("enumerated=%v injections=%d, want true/1", *enumerated, *injections)
			}
			if !reflect.DeepEqual(preview, PurgePreview{}) {
				t.Fatalf("vanished preview returned data: %+v", preview)
			}
		})
	}
}

func bugConcatDirents(names []string, withDots bool) []byte {
	out := make([]byte, 0, 512)
	ino := uint64(100)
	if withDots {
		out = append(out, cxMakeDirentRecord(".", ino)...)
		out = append(out, cxMakeDirentRecord("..", ino+1)...)
		ino += 2
	}
	for _, name := range names {
		out = append(out, cxMakeDirentRecord(name, ino)...)
		ino++
	}
	return out
}

func TestBugfixDirentBufferBound(t *testing.T) {
	t.Run("single multi-entry buffer stops at remaining limit+1 raw names", func(t *testing.T) {
		buf := bugConcatDirents([]string{"a0", "a1", "a2", "a3", "a4"}, true)
		// Malformed trailing bytes must never be parsed after truncation is observed.
		buf = append(buf, 0x01, 0x02, 0x03)
		calls := 0
		base := cache.DefaultFSOps()
		base.ReadDirent = func(fd int, dst []byte) (int, error) {
			calls++
			if calls == 1 {
				if len(buf) > len(dst) {
					return 0, syscall.EINVAL
				}
				copy(dst, buf)
				return len(buf), nil
			}
			return 0, io.EOF
		}
		got, truncated, lerr := readDirNamesBounded(context.Background(), &fsRunner{ops: base}, 0, 3, opStatus)
		if lerr != nil {
			t.Fatalf("readDirNamesBounded: %+v", lerr)
		}
		want := []string{"a0", "a1", "a2"}
		if !truncated || !reflect.DeepEqual(got, want) {
			t.Fatalf("got=%v truncated=%v, want %v/true", got, truncated, want)
		}
		if calls != 1 {
			t.Fatalf("ReadDirent calls = %d, want 1 (no read after truncation)", calls)
		}
	})

	t.Run("remaining limit across multi-entry buffers", func(t *testing.T) {
		first := bugConcatDirents([]string{"b0", "b1"}, false)
		second := bugConcatDirents([]string{"b2", "b3", "b4"}, false)
		second = append(second, 0x01, 0x02)
		calls := 0
		base := cache.DefaultFSOps()
		base.ReadDirent = func(fd int, dst []byte) (int, error) {
			calls++
			var src []byte
			switch calls {
			case 1:
				src = first
			case 2:
				src = second
			default:
				return 0, io.EOF
			}
			if len(src) > len(dst) {
				return 0, syscall.EINVAL
			}
			copy(dst, src)
			return len(src), nil
		}
		got, truncated, lerr := readDirNamesBounded(context.Background(), &fsRunner{ops: base}, 0, 3, opStatus)
		if lerr != nil {
			t.Fatalf("readDirNamesBounded: %+v", lerr)
		}
		want := []string{"b0", "b1", "b2"}
		if !truncated || !reflect.DeepEqual(got, want) {
			t.Fatalf("got=%v truncated=%v, want %v/true", got, truncated, want)
		}
		if calls != 2 {
			t.Fatalf("ReadDirent calls = %d, want 2 (overflow on second buffer)", calls)
		}
	})
}

func TestBugfixShowRecordLimitNoReadBeyondStop(t *testing.T) {
	t.Run("single file stops after max records", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		l1, l2 := appStartLine(1), appStartLine(2)
		l3, l4 := appStartLine(3), appStartLine(4)
		writeLog(t, logsDir, "pscku.log", []byte(l1+l2+l3+l4))
		var totalRead int64
		ops := cache.DefaultFSOps()
		origRead := ops.Read
		ops.Read = func(fd int, p []byte) (int, error) {
			n, err := origRead(fd, p)
			totalRead += int64(n)
			return n, err
		}
		rep, err := Show(context.Background(), logsDir, Limits{FSOps: &ops, MaxShowRecords: 2})
		if err != nil {
			t.Fatalf("Show: %v", err)
		}
		if !rep.Truncated || rep.ReturnedRecords != 2 ||
			rep.ReturnedBytes != int64(len(l1)+len(l2)) {
			t.Fatalf("report = %+v", rep)
		}
		wantRead := int64(len(l1) + len(l2))
		if totalRead != wantRead {
			t.Fatalf("show read %d bytes, want exactly %d (no subsequent line bytes)", totalRead, wantRead)
		}
	})

	t.Run("next file not opened or read after record stop", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		l1 := appStartLine(1)
		writeLog(t, logsDir, "pscku.log.1", []byte(l1))
		writeLog(t, logsDir, "pscku.log", []byte(appStartLine(2)))
		var totalRead int64
		ops := cache.DefaultFSOps()
		origRead := ops.Read
		ops.Read = func(fd int, p []byte) (int, error) {
			n, err := origRead(fd, p)
			totalRead += int64(n)
			return n, err
		}
		rep, err := Show(context.Background(), logsDir, Limits{FSOps: &ops, MaxShowRecords: 1})
		if err != nil {
			t.Fatalf("Show: %v", err)
		}
		if !rep.Truncated || rep.ReturnedRecords != 1 || rep.ReturnedBytes != int64(len(l1)) {
			t.Fatalf("report = %+v", rep)
		}
		if totalRead != int64(len(l1)) {
			t.Fatalf("show read %d bytes, want exactly %d", totalRead, len(l1))
		}
	})

	t.Run("byte limit allows bounded lookahead only", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		l1, l2 := appStartLine(1), appStartLine(2)
		l3 := appStartLine(3)
		writeLog(t, logsDir, "pscku.log", []byte(l1+l2+l3))
		var totalRead int64
		ops := cache.DefaultFSOps()
		origRead := ops.Read
		ops.Read = func(fd int, p []byte) (int, error) {
			n, err := origRead(fd, p)
			totalRead += int64(n)
			return n, err
		}
		rep, err := Show(context.Background(), logsDir, Limits{
			FSOps:        &ops,
			MaxShowBytes: int64(len(l1)+len(l2)) - 1,
		})
		if err != nil {
			t.Fatalf("Show: %v", err)
		}
		if !rep.Truncated || rep.ReturnedRecords != 1 || rep.ReturnedBytes != int64(len(l1)) {
			t.Fatalf("report = %+v", rep)
		}
		wantRead := int64(len(l1) + len(l2))
		if totalRead != wantRead {
			t.Fatalf("show read %d bytes, want exactly one lookahead line %d", totalRead, wantRead)
		}
	})
}
