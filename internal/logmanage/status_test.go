package logmanage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"pscku/internal/cache"
)

func statusErr(t *testing.T, logsDir string, lim Limits) *Error {
	t.Helper()
	_, err := Status(context.Background(), logsDir, lim)
	if err == nil {
		t.Fatalf("Status unexpectedly succeeded")
	}
	var le *Error
	if !errors.As(err, &le) {
		t.Fatalf("err = %v, want *Error", err)
	}
	return le
}

func TestStatusAbsentZeroWrite(t *testing.T) {
	base, _, logsDir := makeLogsLayout(t, false)
	before := snapshotTree(t, base)
	rep, err := Status(context.Background(), logsDir, Limits{})
	if err != nil {
		t.Fatalf("Status absent: %v", err)
	}
	if rep.Exists || rep.Truncated || rep.ScannedEntries != 0 || rep.ScanLimit != MaxScanEntries ||
		rep.UnknownEntries != 0 {
		t.Fatalf("unexpected absent report: %+v", rep)
	}
	if rep.Streams.Operational != (StreamStatus{}) || rep.Streams.Audit != (StreamStatus{}) {
		t.Fatalf("unexpected absent streams: %+v", rep.Streams)
	}
	assertTreeEqual(t, before, snapshotTree(t, base))
	if _, err := os.Stat(logsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent logs dir was created: %v", err)
	}
}

func TestStatusPresentCountsMetadataOnly(t *testing.T) {
	base, _, logsDir := makeLogsLayout(t, true)
	writeLog(t, logsDir, "pscku.log", []byte("abc"))
	writeLog(t, logsDir, "pscku.log.1", make([]byte, 10))
	writeLog(t, logsDir, "pscku.log.2", make([]byte, 20))
	writeLog(t, logsDir, "pscku.log.10", make([]byte, 5))
	writeLog(t, logsDir, "pscku.log.999", make([]byte, 7))
	writeLog(t, logsDir, "pscku-audit.log", []byte("abcd"))
	writeLog(t, logsDir, "pscku-audit.log.1", make([]byte, 6))
	writeLock(t, logsDir, "pscku.log.lock")
	writeLock(t, logsDir, "pscku-audit.log.lock")

	unknowns := 0
	writeLog(t, logsDir, "notes.txt", []byte("unknown"))
	unknowns++
	if err := os.Mkdir(filepath.Join(logsDir, "subdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	unknowns++
	if err := os.Symlink("notes.txt", filepath.Join(logsDir, "link")); err != nil {
		t.Fatal(err)
	}
	unknowns++
	makeFifo(t, filepath.Join(logsDir, "fifo"))
	unknowns++
	for _, name := range []string{
		"pscku.log.0", "pscku.log.01", "pscku.log.0001",
		"pscku.log.1000000000000000000", "pscku.log.1.tmp",
		"pscku-audit.log.01", "pscku.log.lock.extra",
	} {
		writeLog(t, logsDir, name, []byte("u"))
		unknowns++
	}
	// Corrupt JSONL content must not matter to metadata-only status.
	writeLog(t, logsDir, "pscku.log.10", []byte{0xff, 0x00, 'x', '\n'})

	baseOps := cache.DefaultFSOps()
	ops, sink := tracedOps(baseOps)
	lim := Limits{FSOps: &ops}
	before := snapshotTree(t, base)
	rep, err := Status(context.Background(), logsDir, lim)
	if err != nil {
		t.Fatalf("Status present: %v", err)
	}
	assertTreeEqual(t, before, snapshotTree(t, base))

	if !rep.Exists || rep.Truncated {
		t.Fatalf("exists/truncated = %v/%v", rep.Exists, rep.Truncated)
	}
	if rep.UnknownEntries != unknowns {
		t.Fatalf("unknown_entries = %d, want %d", rep.UnknownEntries, unknowns)
	}
	if rep.ScannedEntries != unknowns+9 {
		t.Fatalf("scanned_entries = %d, want %d", rep.ScannedEntries, unknowns+9)
	}
	if rep.ScanLimit != MaxScanEntries {
		t.Fatalf("scan_limit = %d", rep.ScanLimit)
	}
	op := rep.Streams.Operational
	if !op.ActiveExists || op.ActiveBytes != 3 || op.RotatedFiles != 4 ||
		op.RotatedBytes != 41 || op.TotalBytes != 44 || !op.LockExists {
		t.Fatalf("operational status = %+v", op)
	}
	au := rep.Streams.Audit
	if !au.ActiveExists || au.ActiveBytes != 4 || au.RotatedFiles != 1 ||
		au.RotatedBytes != 6 || au.TotalBytes != 10 || !au.LockExists {
		t.Fatalf("audit status = %+v", au)
	}

	calls := sink.snapshot()
	assertNoAbsoluteTraceLabels(t, calls)
	for _, c := range calls {
		switch c.Op {
		case "write", "unlinkat", "flock", "fsyncdir", "fchmod", "renameat":
			t.Fatalf("status performed forbidden operation: %+v", c)
		case "read":
			t.Fatalf("status read content: %+v", c)
		case "openat":
			if c.Path == "logs" {
				continue
			}
			if c.Flags&oPathFlag == 0 {
				t.Fatalf("status opened recognized entry without O_PATH: %+v", c)
			}
		}
	}
}

func TestStatusUnsafeLayoutAttacks(t *testing.T) {
	cases := []struct {
		name    string
		reason  string
		prepare func(t *testing.T, base, pscku, logsDir string)
	}{
		{"symlink active", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			target := filepath.Join(base, "target")
			writeFileMode(t, target, []byte("secret"), 0o600)
			if err := os.Symlink(target, filepath.Join(logsDir, "pscku.log")); err != nil {
				t.Fatal(err)
			}
		}},
		{"hardlink rotation", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			target := filepath.Join(base, "target")
			writeFileMode(t, target, []byte("secret"), 0o600)
			if err := os.Link(target, filepath.Join(logsDir, "pscku.log.1")); err != nil {
				t.Fatal(err)
			}
		}},
		{"fifo active", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			makeFifo(t, filepath.Join(logsDir, "pscku.log"))
		}},
		{"directory rotation", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			if err := os.Mkdir(filepath.Join(logsDir, "pscku-audit.log.2"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"symlink lock", reasonLockUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			target := filepath.Join(base, "locktarget")
			writeFileMode(t, target, nil, 0o600)
			if err := os.Symlink(target, filepath.Join(logsDir, "pscku.log.lock")); err != nil {
				t.Fatal(err)
			}
		}},
		{"hardlink lock", reasonLockUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			target := filepath.Join(base, "locktarget")
			writeFileMode(t, target, nil, 0o600)
			if err := os.Link(target, filepath.Join(logsDir, "pscku-audit.log.lock")); err != nil {
				t.Fatal(err)
			}
		}},
		{"directory lock", reasonLockUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			if err := os.Mkdir(filepath.Join(logsDir, "pscku.log.lock"), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"active mode 0644", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			writeFileMode(t, filepath.Join(logsDir, "pscku.log"), []byte("x"), 0o644)
		}},
		{"active mode 0666", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			writeFileMode(t, filepath.Join(logsDir, "pscku.log"), []byte("x"), 0o666)
		}},
		{"active mode 0400", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			writeFileMode(t, filepath.Join(logsDir, "pscku.log"), []byte("x"), 0o400)
		}},
		{"active mode 0000", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			writeFileMode(t, filepath.Join(logsDir, "pscku.log"), []byte("x"), 0o000)
		}},
		{"lock mode 0644", reasonLockUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			writeFileMode(t, filepath.Join(logsDir, "pscku.log.lock"), nil, 0o644)
		}},
		{"active special bits", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			p := filepath.Join(logsDir, "pscku.log")
			writeLog(t, logsDir, "pscku.log", []byte("x"))
			if err := os.Chmod(p, 0o600|os.ModeSetuid); err != nil {
				t.Skipf("cannot set special bits: %v", err)
			}
		}},
		{"logs dir 0755", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			if err := os.Chmod(logsDir, 0o755); err != nil {
				t.Fatal(err)
			}
		}},
		{"logs dir 0777", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			if err := os.Chmod(logsDir, 0o777); err != nil {
				t.Fatal(err)
			}
		}},
		{"logs dir sticky", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			if err := os.Chmod(logsDir, 0o700|os.ModeSticky); err != nil {
				t.Skipf("cannot set sticky: %v", err)
			}
		}},
		{"pscku parent 0755", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			if err := os.Chmod(pscku, 0o755); err != nil {
				t.Fatal(err)
			}
		}},
		{"symlink logs dir", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			target := filepath.Join(base, "realtarget")
			mkdirPrivateT(t, target)
			if err := os.Remove(logsDir); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, logsDir); err != nil {
				t.Fatal(err)
			}
		}},
		{"group writable ancestor", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			if err := os.Chmod(filepath.Join(base, "state"), 0o777); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base, pscku, logsDir := makeLogsLayout(t, true)
			tc.prepare(t, base, pscku, logsDir)
			before := snapshotTree(t, base)
			le := statusErr(t, logsDir, Limits{})
			if le.Code != codeEnvironmentPermission || le.Operation != opStatus || le.Reason != tc.reason {
				t.Fatalf("error = %+v, want permission/%s", le, tc.reason)
			}
			d := le.Details()
			if len(d) != 2 || d["operation"] != opStatus || d["reason"] != tc.reason {
				t.Fatalf("details = %#v", d)
			}
			assertTreeEqual(t, before, snapshotTree(t, base))
		})
	}
}

func TestStatusAncestorSymlinkAndNonDir(t *testing.T) {
	base := t.TempDir()
	realState := filepath.Join(base, "realstate")
	mkdirPrivateT(t, filepath.Join(realState, "pscku", "logs"))
	linkState := filepath.Join(base, "linkstate")
	if err := os.Symlink(realState, linkState); err != nil {
		t.Fatal(err)
	}
	before := snapshotTree(t, base)
	le := statusErr(t, filepath.Join(linkState, "pscku", "logs"), Limits{})
	if le.Code != codeEnvironmentPermission || le.Reason != reasonLogsDirUnsafe {
		t.Fatalf("symlink ancestor error = %+v", le)
	}
	assertTreeEqual(t, before, snapshotTree(t, base))

	base2 := t.TempDir()
	file := filepath.Join(base2, "statefile")
	writeFileMode(t, file, []byte("x"), 0o600)
	le = statusErr(t, filepath.Join(file, "pscku", "logs"), Limits{})
	if le.Code != codeEnvironmentPermission || le.Reason != reasonLogsDirUnsafe {
		t.Fatalf("non-dir ancestor error = %+v", le)
	}
}

func TestStatusStickyAncestorAllowed(t *testing.T) {
	base := t.TempDir()
	sticky := filepath.Join(base, "sticky")
	if err := os.Mkdir(sticky, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sticky, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	mkdirPrivateT(t, filepath.Join(sticky, "pscku", "logs"))
	writeLog(t, filepath.Join(sticky, "pscku", "logs"), "pscku.log", []byte("abc"))
	rep, err := Status(context.Background(), filepath.Join(sticky, "pscku", "logs"), Limits{})
	if err != nil {
		t.Fatalf("sticky ancestor status: %v", err)
	}
	if !rep.Exists || rep.Streams.Operational.ActiveBytes != 3 {
		t.Fatalf("unexpected report: %+v", rep)
	}
}

func TestStatusForeignOwnerSeam(t *testing.T) {
	base, _, logsDir := makeLogsLayout(t, true)
	before := snapshotTree(t, base)
	le := statusErr(t, logsDir, Limits{Euid: func() int { return currentUID() + 1 }})
	if le.Code != codeEnvironmentPermission || le.Reason != reasonLogsDirUnsafe {
		t.Fatalf("foreign owner error = %+v", le)
	}
	assertTreeEqual(t, before, snapshotTree(t, base))
}

func TestStatusScanBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name      string
		total     int
		wantTrunc bool
		scanned   int
	}{
		{"1023", 1023, false, 1023},
		{"1024", 1024, false, 1024},
		{"1025", 1025, true, 1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, _, logsDir := makeLogsLayout(t, true)
			for i := 0; i < tc.total; i++ {
				name := "u" + pad4(i)
				writeFileMode(t, filepath.Join(logsDir, name), nil, 0o600)
			}
			before := snapshotTree(t, base)
			rep, err := Status(context.Background(), logsDir, Limits{})
			if err != nil {
				t.Fatalf("Status %d entries: %v", tc.total, err)
			}
			assertTreeEqual(t, before, snapshotTree(t, base))
			if !rep.Exists || rep.Truncated != tc.wantTrunc || rep.ScannedEntries != tc.scanned {
				t.Fatalf("total=%d report exists=%v trunc=%v scanned=%d", tc.total, rep.Exists, rep.Truncated, rep.ScannedEntries)
			}
			if rep.UnknownEntries != tc.scanned {
				t.Fatalf("unknown=%d want=%d", rep.UnknownEntries, tc.scanned)
			}
		})
	}
}

func pad4(n int) string {
	s := "0000"
	if n >= 1000 {
		return s[:0] + itoa4(n)
	}
	for i := 3; i >= 0; i-- {
		s = s[:i] + string(rune('0'+n%10)) + s[i+1:]
		n /= 10
	}
	return s
}

func itoa4(n int) string {
	b := []byte("0000")
	for i := 3; i >= 0; i-- {
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b)
}

func TestStatusContextCancellationDuringScan(t *testing.T) {
	base, _, logsDir := makeLogsLayout(t, true)
	writeLog(t, logsDir, "pscku.log", []byte("abc"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ops := cache.DefaultFSOps()
	orig := ops.ReadDirent
	ops.ReadDirent = func(fd int, buf []byte) (int, error) {
		cancel()
		return orig(fd, buf)
	}
	before := snapshotTree(t, base)
	_, err := Status(ctx, logsDir, Limits{FSOps: &ops})
	assertTreeEqual(t, before, snapshotTree(t, base))
	var le *Error
	if !errors.As(err, &le) || le.Code != codeCancelled || le.Operation != opStatus || le.Reason != reasonContextCancel {
		t.Fatalf("cancellation err = %v", err)
	}
}
