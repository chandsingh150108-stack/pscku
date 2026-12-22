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
	"time"

	"pscku/internal/cache"
)

func mustPurgePreview(t *testing.T, logsDir string, lim Limits) PurgePreview {
	t.Helper()
	p, err := PreviewPurge(context.Background(), logsDir, lim)
	if err != nil {
		t.Fatalf("PreviewPurge: %v", err)
	}
	return p
}

func requireLogError(t *testing.T, err error, code, op, reason string) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error code=%s, got nil", code)
	}
	var le *Error
	if !errors.As(err, &le) {
		t.Fatalf("err = %v, want *Error", err)
	}
	if le.Code != code || le.Operation != op || le.Reason != reason {
		t.Fatalf("error = %+v, want code=%s op=%s reason=%s", le, code, op, reason)
	}
	return le
}

func assertDetailsEqual(t *testing.T, le *Error, want map[string]any) {
	t.Helper()
	got := le.Details()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("details = %#v, want %#v", got, want)
	}
}

func fileIdentity(t *testing.T, path string) typeTreeEntry {
	t.Helper()
	root := filepath.Dir(path)
	name := filepath.Base(path)
	snap := snapshotTree(t, root)
	e, ok := snap[name]
	if !ok {
		t.Fatalf("missing %s in snapshot", path)
	}
	return e
}

func assertRetainedExcept(t *testing.T, before, after map[string]typeTreeEntry, removed map[string]bool) {
	t.Helper()
	for rel, b := range before {
		if removed[rel] {
			if _, exists := after[rel]; exists {
				t.Fatalf("removed path %s still exists", rel)
			}
			continue
		}
		a, ok := after[rel]
		if !ok {
			t.Fatalf("retained path %s disappeared", rel)
		}
		if b.Kind != a.Kind || b.Mode != a.Mode || b.UID != a.UID || b.GID != a.GID || b.Nlink != a.Nlink {
			t.Fatalf("retained path %s metadata changed: before=%+v after=%+v", rel, b, a)
		}
		if b.Kind != "dir" {
			if b.Size != a.Size || b.Digest != a.Digest || b.Target != a.Target || b.Mtime != a.Mtime {
				t.Fatalf("retained path %s content changed: before=%+v after=%+v", rel, b, a)
			}
		}
	}
	for rel := range after {
		if _, existed := before[rel]; !existed {
			t.Fatalf("unexpected new path %s", rel)
		}
	}
}

func TestPreviewAbsentAndPresentZeroWrite(t *testing.T) {
	t.Run("absent", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, false)
		before := snapshotTree(t, base)
		p, err := PreviewPurge(context.Background(), logsDir, Limits{})
		if err != nil {
			t.Fatalf("preview absent: %v", err)
		}
		if p.Exists || p.Summary != (PurgeSummary{}) {
			t.Fatalf("preview absent = %+v", p)
		}
		assertTreeEqual(t, before, snapshotTree(t, base))
		if _, err := os.Stat(logsDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("absent preview created logs dir: %v", err)
		}
	})

	t.Run("present plans canonical leaves ignores content", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte{0xff, 0x00, '\n'})
		writeLog(t, logsDir, "pscku.log.999", make([]byte, 7))
		writeLog(t, logsDir, "pscku.log.2", make([]byte, 5))
		writeLog(t, logsDir, "pscku-audit.log", []byte("abcd"))
		writeLog(t, logsDir, "pscku-audit.log.1", make([]byte, 6))
		writeFileMode(t, filepath.Join(logsDir, "notes.txt"), []byte("unknown"), 0o600)
		writeLog(t, logsDir, "pscku.log.0", []byte("noncanonical"))
		if err := os.Symlink("notes.txt", filepath.Join(logsDir, "unknownlink")); err != nil {
			t.Fatal(err)
		}
		writeLock(t, logsDir, "pscku.log.lock")
		writeLock(t, logsDir, "pscku-audit.log.lock")

		opsBase := cache.DefaultFSOps()
		ops, sink := tracedOps(opsBase)
		before := snapshotTree(t, base)
		p, err := PreviewPurge(context.Background(), logsDir, Limits{FSOps: &ops})
		if err != nil {
			t.Fatalf("preview present: %v", err)
		}
		assertTreeEqual(t, before, snapshotTree(t, base))
		if !p.Exists {
			t.Fatalf("preview exists=false")
		}
		want := PurgeSummary{
			OperationalFiles:        3,
			OperationalBytes:        3 + 7 + 5,
			AuditFiles:              2,
			AuditBytes:              4 + 6,
			TotalFiles:              5,
			TotalBytes:              25,
			VanishedFiles:           0,
			VanishedBytes:           0,
			UnknownEntriesPreserved: 3,
			LocksCreated:            0,
		}
		if p.Summary != want {
			t.Fatalf("preview summary = %+v, want %+v", p.Summary, want)
		}
		calls := sink.snapshot()
		assertNoAbsoluteTraceLabels(t, calls)
		sawRead := false
		for _, c := range calls {
			switch c.Op {
			case "write", "unlinkat", "flock", "fsyncdir", "fchmod", "renameat":
				t.Fatalf("preview performed forbidden op: %+v", c)
			case "read":
				if strings.Contains(c.Path, "notes") || strings.Contains(c.Path, ".0") || strings.HasSuffix(c.Path, ".lock") {
					t.Fatalf("preview read non-leaf: %+v", c)
				}
				sawRead = true
			case "openat":
				if c.Path == "logs" {
					continue
				}
				if strings.HasPrefix(c.Path, "pscku") && !strings.HasSuffix(c.Path, ".lock") && c.Flags&oPathFlag == 0 {
					if c.Flags&syscall.O_NONBLOCK == 0 || c.Flags&syscall.O_NOFOLLOW == 0 {
						t.Fatalf("preview leaf open missing flags: %+v", c)
					}
				}
			}
		}
		if !sawRead {
			t.Fatalf("preview did not hash leaf bytes")
		}
	})
}

func TestPreviewLimitsScanAndRevalidate(t *testing.T) {
	t.Run("scan_limit", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		for i := 0; i < 4; i++ {
			writeLog(t, logsDir, "u"+itoa4(i), nil)
		}
		_, err := PreviewPurge(context.Background(), logsDir, Limits{MaxScanEntries: 3})
		le := requireLogError(t, err, codeLogsCorrupt, opPurge, reasonScanLimit)
		assertDetailsEqual(t, le, map[string]any{
			"operation": opPurge, "stream": nil, "file": nil, "line": 0, "reason": reasonScanLimit,
		})
	})

	t.Run("single leaf over limit", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", make([]byte, 11))
		_, err := PreviewPurge(context.Background(), logsDir, Limits{PurgeMaxRevalidateBytes: 10})
		le := requireLogError(t, err, codeLogsCorrupt, opPurge, reasonRevalidateLimit)
		assertDetailsEqual(t, le, map[string]any{
			"operation": opPurge, "stream": nil, "file": nil, "line": 0, "reason": reasonRevalidateLimit,
		})
	})

	t.Run("total over limit", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", make([]byte, 6))
		writeLog(t, logsDir, "pscku.log.1", make([]byte, 6))
		_, err := PreviewPurge(context.Background(), logsDir, Limits{PurgeMaxRevalidateBytes: 10})
		le := requireLogError(t, err, codeLogsCorrupt, opPurge, reasonRevalidateLimit)
		assertDetailsEqual(t, le, map[string]any{
			"operation": opPurge, "stream": nil, "file": nil, "line": 0, "reason": reasonRevalidateLimit,
		})
	})

	t.Run("exact total boundary succeeds", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", make([]byte, 6))
		writeLog(t, logsDir, "pscku.log.1", make([]byte, 4))
		p, err := PreviewPurge(context.Background(), logsDir, Limits{PurgeMaxRevalidateBytes: 10})
		if err != nil || p.Summary.TotalBytes != 10 {
			t.Fatalf("exact boundary preview = %+v, %v", p, err)
		}
	})

	t.Run("default 64MiB plus one rejected before read", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		p := filepath.Join(logsDir, "pscku.log.1")
		f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Chmod(0o600); err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(PurgeMaxRevalidateBytes + 1); err != nil {
			t.Fatal(err)
		}
		f.Close()
		opsBase := cache.DefaultFSOps()
		ops, sink := tracedOps(opsBase)
		_, err = PreviewPurge(context.Background(), logsDir, Limits{FSOps: &ops})
		le := requireLogError(t, err, codeLogsCorrupt, opPurge, reasonRevalidateLimit)
		assertDetailsEqual(t, le, map[string]any{
			"operation": opPurge, "stream": nil, "file": nil, "line": 0, "reason": reasonRevalidateLimit,
		})
		for _, c := range sink.snapshot() {
			if c.Op == "read" {
				t.Fatalf("budget rejection read leaf bytes: %+v", c)
			}
		}
	})
}

func TestPreviewDriftUnsafeCancellation(t *testing.T) {
	t.Run("vanished maps plan_changed", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		target := filepath.Join(logsDir, "pscku.log")
		writeLog(t, logsDir, "pscku.log", []byte("data"))
		base := cache.DefaultFSOps()
		origOpen := base.OpenAt
		base.OpenAt = func(dirfd int, name string, flags int, mode uint32) (int, error) {
			if name == "pscku.log" && flags&syscall.O_NONBLOCK != 0 {
				_ = os.Remove(target)
			}
			return origOpen(dirfd, name, flags, mode)
		}
		_, err := PreviewPurge(context.Background(), logsDir, Limits{FSOps: &base})
		le := requireLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonPlanChanged})
	})

	t.Run("mode drift plan_changed", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte("data"))
		base := cache.DefaultFSOps()
		origOpen := base.OpenAt
		base.OpenAt = func(dirfd int, name string, flags int, mode uint32) (int, error) {
			if name == "pscku.log" && flags&syscall.O_NONBLOCK != 0 {
				_ = os.Chmod(filepath.Join(logsDir, "pscku.log"), 0o644)
			}
			return origOpen(dirfd, name, flags, mode)
		}
		_, err := PreviewPurge(context.Background(), logsDir, Limits{FSOps: &base})
		requireLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
	})

	t.Run("unsafe entry and lock", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeFileMode(t, filepath.Join(logsDir, "pscku.log"), []byte("x"), 0o644)
		_, err := PreviewPurge(context.Background(), logsDir, Limits{})
		le := requireLogError(t, err, codeEnvironmentPermission, opPurge, reasonEntryUnsafe)
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonEntryUnsafe})

		_, _, logsDir = makeLogsLayout(t, true)
		if err := os.Mkdir(filepath.Join(logsDir, "pscku.log.lock"), 0o700); err != nil {
			t.Fatal(err)
		}
		_, err = PreviewPurge(context.Background(), logsDir, Limits{})
		le = requireLogError(t, err, codeEnvironmentPermission, opPurge, reasonLockUnsafe)
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonLockUnsafe})
	})

	t.Run("context cancellation during hash", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", make([]byte, 4096))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		base := cache.DefaultFSOps()
		origRead := base.Read
		n := 0
		base.Read = func(fd int, p []byte) (int, error) {
			n++
			if n == 1 {
				cancel()
			}
			return origRead(fd, p)
		}
		_, err := PreviewPurge(ctx, logsDir, Limits{FSOps: &base})
		le := requireLogError(t, err, codeCancelled, opPurge, reasonContextCancel)
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonContextCancel})
	})
}

func TestPurgeSuccessAllowlistIdempotenceAndSiblings(t *testing.T) {
	base, pscku, logsDir := makeLogsLayout(t, true)
	// Sibling durable state/config/cache sentinels that must never be touched.
	mkdirPrivateT(t, filepath.Join(pscku, "v1", "approvals"))
	writeFileMode(t, filepath.Join(pscku, "v1", "approvals", "a.json"), []byte("approval"), 0o600)
	mkdirPrivateT(t, filepath.Join(base, "config"))
	writeFileMode(t, filepath.Join(base, "config", "config.json"), []byte("{}"), 0o600)
	mkdirPrivateT(t, filepath.Join(base, "cache"))
	writeFileMode(t, filepath.Join(base, "cache", "sentinel"), []byte("cache"), 0o600)

	opFiles := map[string]int{
		"pscku.log":     13,
		"pscku.log.999": 7,
		"pscku.log.10":  5,
		"pscku.log.2":   3,
		"pscku.log.1":   11,
	}
	auFiles := map[string]int{
		"pscku-audit.log":   8,
		"pscku-audit.log.1": 9,
	}
	opBytes, auBytes := 0, 0
	for name, sz := range opFiles {
		writeLog(t, logsDir, name, []byte(strings.Repeat("x", sz)))
		opBytes += sz
	}
	for name, sz := range auFiles {
		writeLog(t, logsDir, name, []byte(strings.Repeat("y", sz)))
		auBytes += sz
	}
	writeLock(t, logsDir, "pscku.log.lock")
	writeLock(t, logsDir, "pscku-audit.log.lock")
	unknownCount := 0
	writeFileMode(t, filepath.Join(logsDir, "notes.txt"), []byte("notes"), 0o600)
	unknownCount++
	if err := os.Mkdir(filepath.Join(logsDir, "subdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	unknownCount++
	if err := os.Symlink("notes.txt", filepath.Join(logsDir, "unknownlink")); err != nil {
		t.Fatal(err)
	}
	unknownCount++
	makeFifo(t, filepath.Join(logsDir, "fifo"))
	unknownCount++
	for _, name := range []string{"pscku.log.0", "pscku.log.01", "pscku.log.1000000000000000000", "pscku.log.1.tmp"} {
		writeLog(t, logsDir, name, []byte("u"))
		unknownCount++
	}
	opLockBefore := fileIdentity(t, filepath.Join(logsDir, "pscku.log.lock"))
	auLockBefore := fileIdentity(t, filepath.Join(logsDir, "pscku-audit.log.lock"))

	before := snapshotTree(t, base)
	preview, err := PreviewPurge(context.Background(), logsDir, Limits{})
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if preview.Summary.OperationalFiles != int64(len(opFiles)) || preview.Summary.OperationalBytes != int64(opBytes) ||
		preview.Summary.AuditFiles != int64(len(auFiles)) || preview.Summary.AuditBytes != int64(auBytes) ||
		preview.Summary.TotalFiles != int64(len(opFiles)+len(auFiles)) ||
		preview.Summary.TotalBytes != int64(opBytes+auBytes) ||
		preview.Summary.UnknownEntriesPreserved != int64(unknownCount) || preview.Summary.LocksCreated != 0 {
		t.Fatalf("preview summary = %+v", preview.Summary)
	}

	report, err := Purge(context.Background(), logsDir, Limits{}, &preview)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	want := PurgeSummary{
		OperationalFiles:        int64(len(opFiles)),
		OperationalBytes:        int64(opBytes),
		AuditFiles:              int64(len(auFiles)),
		AuditBytes:              int64(auBytes),
		TotalFiles:              int64(len(opFiles) + len(auFiles)),
		TotalBytes:              int64(opBytes + auBytes),
		VanishedFiles:           0,
		VanishedBytes:           0,
		UnknownEntriesPreserved: int64(unknownCount),
		LocksCreated:            0,
	}
	if report.DryRun || !report.Exists || report.Summary != want {
		t.Fatalf("purge report = %+v want summary %+v", report, want)
	}
	after := snapshotTree(t, base)
	removed := map[string]bool{}
	for name := range opFiles {
		removed["state/pscku/logs/"+name] = true
	}
	for name := range auFiles {
		removed["state/pscku/logs/"+name] = true
	}
	assertRetainedExcept(t, before, after, removed)
	for name := range removed {
		full := filepath.Join(base, filepath.FromSlash(name))
		if _, err := os.Lstat(full); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("planned leaf %s still exists: %v", name, err)
		}
	}
	opLockAfter := fileIdentity(t, filepath.Join(logsDir, "pscku.log.lock"))
	auLockAfter := fileIdentity(t, filepath.Join(logsDir, "pscku-audit.log.lock"))
	if opLockAfter != opLockBefore || auLockAfter != auLockBefore {
		t.Fatalf("lock sidecar identities changed: op %+v->%+v au %+v->%+v", opLockBefore, opLockAfter, auLockBefore, auLockAfter)
	}

	// Second run is idempotent: no leaves remain, only locks/unknowns stay.
	before2 := snapshotTree(t, base)
	p2, err := PreviewPurge(context.Background(), logsDir, Limits{})
	if err != nil {
		t.Fatalf("preview2: %v", err)
	}
	if p2.Summary.TotalFiles != 0 || p2.Summary.TotalBytes != 0 || p2.Summary.UnknownEntriesPreserved != int64(unknownCount) {
		t.Fatalf("preview2 summary = %+v", p2.Summary)
	}
	r2, err := Purge(context.Background(), logsDir, Limits{}, &p2)
	if err != nil {
		t.Fatalf("purge2: %v", err)
	}
	if r2.Summary.TotalFiles != 0 || r2.Summary.TotalBytes != 0 || r2.Summary.VanishedFiles != 0 || r2.Summary.LocksCreated != 0 {
		t.Fatalf("purge2 summary = %+v", r2.Summary)
	}
	assertTreeEqual(t, before2, snapshotTree(t, base))
}

func TestPurgeSingleStreamAndAbsent(t *testing.T) {
	_, _, logsDir := makeLogsLayout(t, true)
	writeLog(t, logsDir, "pscku-audit.log", []byte("auditdata"))
	p := mustPurgePreview(t, logsDir, Limits{})
	if p.Summary.AuditFiles != 1 || p.Summary.OperationalFiles != 0 {
		t.Fatalf("single stream preview = %+v", p.Summary)
	}
	rep, err := Purge(context.Background(), logsDir, Limits{}, &p)
	if err != nil {
		t.Fatalf("purge single stream: %v", err)
	}
	if rep.Summary.AuditFiles != 1 || rep.Summary.LocksCreated != 2 {
		t.Fatalf("single stream report = %+v", rep.Summary)
	}
	for _, name := range []string{"pscku.log.lock", "pscku-audit.log.lock"} {
		fi, err := os.Lstat(filepath.Join(logsDir, name))
		if err != nil {
			t.Fatalf("created lock %s missing: %v", name, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("lock %s mode = %o", name, fi.Mode().Perm())
		}
	}

	// Absent preview stays absent: success all-zero with no locks/creation.
	base, _, absentDir := makeLogsLayout(t, false)
	before := snapshotTree(t, base)
	ap := mustPurgePreview(t, absentDir, Limits{})
	ar, err := Purge(context.Background(), absentDir, Limits{}, &ap)
	if err != nil || ar.DryRun || ar.Exists || ar.Summary != (PurgeSummary{}) {
		t.Fatalf("absent purge = %+v, %v", ar, err)
	}
	assertTreeEqual(t, before, snapshotTree(t, base))
}

func TestPurgeLockCreationCounts(t *testing.T) {
	for _, tc := range []struct {
		name       string
		opExists   bool
		auExists   bool
		wantCreate int
	}{
		{"none", false, false, 2},
		{"operational only", true, false, 1},
		{"audit only", false, true, 1},
		{"both", true, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, logsDir := makeLogsLayout(t, true)
			writeLog(t, logsDir, "pscku.log", []byte("abc"))
			var opBefore, auBefore typeTreeEntry
			if tc.opExists {
				writeLock(t, logsDir, "pscku.log.lock")
				opBefore = fileIdentity(t, filepath.Join(logsDir, "pscku.log.lock"))
			}
			if tc.auExists {
				writeLock(t, logsDir, "pscku-audit.log.lock")
				auBefore = fileIdentity(t, filepath.Join(logsDir, "pscku-audit.log.lock"))
			}
			p := mustPurgePreview(t, logsDir, Limits{})
			if p.Summary.LocksCreated != 0 {
				t.Fatalf("preview locks_created = %d", p.Summary.LocksCreated)
			}
			rep, err := Purge(context.Background(), logsDir, Limits{}, &p)
			if err != nil {
				t.Fatalf("purge: %v", err)
			}
			if rep.Summary.LocksCreated != tc.wantCreate {
				t.Fatalf("locks_created = %d want %d", rep.Summary.LocksCreated, tc.wantCreate)
			}
			opAfter := fileIdentity(t, filepath.Join(logsDir, "pscku.log.lock"))
			auAfter := fileIdentity(t, filepath.Join(logsDir, "pscku-audit.log.lock"))
			if tc.opExists && opAfter != opBefore {
				t.Fatalf("existing op lock identity changed: %+v -> %+v", opBefore, opAfter)
			}
			if tc.auExists && auAfter != auBefore {
				t.Fatalf("existing audit lock identity changed: %+v -> %+v", auBefore, auAfter)
			}
			for _, e := range []typeTreeEntry{opAfter, auAfter} {
				if e.Kind != "file" || e.Mode&0o777 != 0o600 || e.Nlink != 1 {
					t.Fatalf("lock metadata = %+v", e)
				}
			}
		})
	}
}

func TestPurgeDirectoryStateTransitions(t *testing.T) {
	t.Run("absent preview now exists", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, false)
		p := mustPurgePreview(t, logsDir, Limits{})
		// Create safe logs dir after preview.
		mkdirPrivateT(t, logsDir)
		writeLog(t, logsDir, "pscku.log", []byte("abc"))
		before := snapshotTree(t, base)
		_, err := Purge(context.Background(), logsDir, Limits{}, &p)
		le := requireLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonPlanChanged})
		assertTreeEqual(t, before, snapshotTree(t, base))
	})

	t.Run("present preview now absent", func(t *testing.T) {
		base, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte("abc"))
		p := mustPurgePreview(t, logsDir, Limits{})
		if err := os.RemoveAll(logsDir); err != nil {
			t.Fatal(err)
		}
		before := snapshotTree(t, base)
		rep, err := Purge(context.Background(), logsDir, Limits{}, &p)
		if err != nil {
			t.Fatalf("purge vanished dir: %v", err)
		}
		if rep.DryRun || rep.Exists || rep.Summary != (PurgeSummary{}) {
			t.Fatalf("vanished dir report = %+v", rep)
		}
		assertTreeEqual(t, before, snapshotTree(t, base))
	})

	t.Run("present dir replaced safe", func(t *testing.T) {
		_, pscku, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte("abc"))
		p := mustPurgePreview(t, logsDir, Limits{})
		old := filepath.Join(pscku, "logs-old")
		if err := os.Rename(logsDir, old); err != nil {
			t.Fatal(err)
		}
		mkdirPrivateT(t, logsDir)
		writeLog(t, logsDir, "pscku.log", []byte("new"))
		before := snapshotTree(t, filepath.Join(pscku, "logs"))
		_, err := Purge(context.Background(), logsDir, Limits{}, &p)
		le := requireLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonPlanChanged})
		assertTreeEqual(t, before, snapshotTree(t, logsDir))
		if _, err := os.Lstat(old); err != nil {
			t.Fatalf("old logs dir disappeared: %v", err)
		}
	})

	t.Run("present dir replaced unsafe", func(t *testing.T) {
		_, pscku, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte("abc"))
		p := mustPurgePreview(t, logsDir, Limits{})
		if err := os.Rename(logsDir, filepath.Join(pscku, "logs-old")); err != nil {
			t.Fatal(err)
		}
		mkdirPrivateT(t, logsDir)
		if err := os.Chmod(logsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		_, err := Purge(context.Background(), logsDir, Limits{}, &p)
		le := requireLogError(t, err, codeEnvironmentPermission, opPurge, reasonLogsDirUnsafe)
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonLogsDirUnsafe})
	})

	t.Run("nil preview zero FS", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		opsBase := cache.DefaultFSOps()
		ops, sink := tracedOps(opsBase)
		_, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops}, nil)
		requireLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
		if len(sink.snapshot()) != 0 {
			t.Fatalf("nil preview made FS calls: %+v", sink.snapshot())
		}
	})
}

func makeThreeLeafLayout(t *testing.T) (base, psckuDir, logsDir string) {
	t.Helper()
	base, psckuDir, logsDir = makeLogsLayout(t, true)
	writeLog(t, logsDir, "pscku.log.2", []byte("0123456789abcdefghij")) // 20
	writeLog(t, logsDir, "pscku.log.1", []byte("abcdefghijklmno"))      // 15
	writeLog(t, logsDir, "pscku-audit.log", []byte("auditdata01"))      // 11
	writeLock(t, logsDir, "pscku.log.lock")
	writeLock(t, logsDir, "pscku-audit.log.lock")
	writeFileMode(t, filepath.Join(logsDir, "keep.txt"), []byte("keep"), 0o600)
	return base, psckuDir, logsDir
}

func TestPurgePreFirstUnlinkDriftZeroUnlinks(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, logsDir string)
	}{
		{"new recognized log", func(t *testing.T, logsDir string) {
			writeLog(t, logsDir, "pscku.log.3", []byte("new"))
		}},
		{"content drift same size", func(t *testing.T, logsDir string) {
			writeLog(t, logsDir, "pscku.log.2", []byte("XXXXXXXXXXXXXXXXXXXX"))
		}},
		{"size drift", func(t *testing.T, logsDir string) {
			writeLog(t, logsDir, "pscku.log.1", []byte(strings.Repeat("b", 16)))
		}},
		{"identity drift", func(t *testing.T, logsDir string) {
			p := filepath.Join(logsDir, "pscku.log.1")
			// Keep the original inode allocated so the replacement cannot reuse it.
			old, err := os.Open(p)
			if err != nil {
				t.Fatal(err)
			}
			defer old.Close()
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			writeLog(t, logsDir, "pscku.log.1", data)
		}},
		{"mode drift", func(t *testing.T, logsDir string) {
			if err := os.Chmod(filepath.Join(logsDir, "pscku.log.1"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"symlink swap", func(t *testing.T, logsDir string) {
			p := filepath.Join(logsDir, "pscku.log.1")
			target := filepath.Join(logsDir, "keep.txt")
			_ = os.Remove(p)
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, logsDir := makeThreeLeafLayout(t)
			preview := mustPurgePreview(t, logsDir, Limits{})
			tc.mutate(t, logsDir)
			opsBase := cache.DefaultFSOps()
			ops, sink := tracedOps(opsBase)
			_, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops}, &preview)
			le := requireLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
			assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonPlanChanged})
			unlinks := 0
			for _, c := range sink.snapshot() {
				if c.Op == "unlinkat" {
					unlinks++
				}
			}
			if unlinks != 0 {
				t.Fatalf("pre-first-unlink drift issued %d unlinks", unlinks)
			}
			// Planned leaves remain (except whatever the test pre-mutated).
			if _, err := os.Lstat(filepath.Join(logsDir, "pscku.log.2")); err != nil {
				t.Fatalf("leaf .2 disappeared: %v", err)
			}
			if _, err := os.Lstat(filepath.Join(logsDir, "pscku-audit.log")); err != nil {
				t.Fatalf("audit leaf disappeared: %v", err)
			}
		})
	}
}

func TestPurgeVanishedLeafAndNewUnknownUnderLock(t *testing.T) {
	_, _, logsDir := makeThreeLeafLayout(t)
	preview := mustPurgePreview(t, logsDir, Limits{})
	// Remove planned leaf .1 and add a new unknown entry after preview.
	if err := os.Remove(filepath.Join(logsDir, "pscku.log.1")); err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, filepath.Join(logsDir, "new-unknown.txt"), []byte("new"), 0o600)
	rep, err := Purge(context.Background(), logsDir, Limits{}, &preview)
	if err != nil {
		t.Fatalf("purge with vanished leaf: %v", err)
	}
	if rep.Summary.VanishedFiles != 1 || rep.Summary.VanishedBytes != 15 || rep.Summary.TotalFiles != 2 {
		t.Fatalf("summary = %+v", rep.Summary)
	}
	if rep.Summary.UnknownEntriesPreserved != preview.Summary.UnknownEntriesPreserved {
		t.Fatalf("unknown preserved changed: %d vs %d", rep.Summary.UnknownEntriesPreserved, preview.Summary.UnknownEntriesPreserved)
	}
	if _, err := os.Lstat(filepath.Join(logsDir, "pscku.log.2")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(".2 not removed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(logsDir, "pscku-audit.log")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("audit not removed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(logsDir, "new-unknown.txt")); err != nil {
		t.Fatalf("new unknown entry removed: %v", err)
	}
}

func TestPurgeUnderLockScanLimitAndLockAppeared(t *testing.T) {
	t.Run("scan overflow under lock", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		writeLog(t, logsDir, "pscku.log", []byte("abc"))
		writeLock(t, logsDir, "pscku.log.lock")
		writeLock(t, logsDir, "pscku-audit.log.lock")
		lim := Limits{MaxScanEntries: 6}
		preview := mustPurgePreview(t, logsDir, lim)
		// Existing entries: 3; add 4 unknown entries -> 7 > 6 under lock.
		for i := 0; i < 4; i++ {
			writeFileMode(t, filepath.Join(logsDir, "extra"+itoa4(i)), nil, 0o600)
		}
		opsBase := cache.DefaultFSOps()
		ops, sink := tracedOps(opsBase)
		_, err := Purge(context.Background(), logsDir, limWithOps(lim, &ops), &preview)
		requireLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
		for _, c := range sink.snapshot() {
			if c.Op == "unlinkat" {
				t.Fatalf("scan overflow under lock unlinked: %+v", c)
			}
		}
	})

	t.Run("unexpected lock appeared before acquire", func(t *testing.T) {
		_, _, logsDir := makeThreeLeafLayout(t)
		// Remove lock sidecars for preview so preview sees none.
		_ = os.Remove(filepath.Join(logsDir, "pscku.log.lock"))
		_ = os.Remove(filepath.Join(logsDir, "pscku-audit.log.lock"))
		preview := mustPurgePreview(t, logsDir, Limits{})
		// External process creates operational lock after preview.
		writeLock(t, logsDir, "pscku.log.lock")
		opsBase := cache.DefaultFSOps()
		ops, sink := tracedOps(opsBase)
		_, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops}, &preview)
		requireLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
		for _, c := range sink.snapshot() {
			if c.Op == "unlinkat" {
				t.Fatalf("lock drift unlinked: %+v", c)
			}
		}
		// Audit lock created by this invocation persists; operational lock remains.
		for _, name := range []string{"pscku.log.lock", "pscku-audit.log.lock"} {
			fi, err := os.Lstat(filepath.Join(logsDir, name))
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("lock %s after drift = %v, %v", name, fi, err)
			}
		}
	})
}

func limWithOps(lim Limits, ops *cache.FSOps) Limits {
	lim.FSOps = ops
	return lim
}

func TestPurgeMidExecutionDriftAndFaults(t *testing.T) {
	t.Run("content drift after first unlink", func(t *testing.T) {
		_, _, logsDir := makeThreeLeafLayout(t)
		preview := mustPurgePreview(t, logsDir, Limits{})
		base := cache.DefaultFSOps()
		ops := afterUnlink(base, "pscku.log.2", func() {
			_ = os.WriteFile(filepath.Join(logsDir, "pscku.log.1"), []byte("ABCDEFGHIJKLMNO"), 0o600)
			_ = os.Chmod(filepath.Join(logsDir, "pscku.log.1"), 0o600)
		})
		opsTraced, sink := tracedOps(ops)
		_, err := Purge(context.Background(), logsDir, Limits{FSOps: &opsTraced}, &preview)
		le := requireLogError(t, err, codeCancelled, opPurge, reasonPlanChanged)
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonPlanChanged})
		if _, err := os.Lstat(filepath.Join(logsDir, "pscku.log.2")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("first leaf .2 not removed: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(logsDir, "pscku.log.1")); err != nil {
			t.Fatalf("second leaf .1 should remain: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(logsDir, "pscku-audit.log")); err != nil {
			t.Fatalf("third leaf audit should remain: %v", err)
		}
		unlinks := 0
		for _, c := range sink.snapshot() {
			if c.Op == "unlinkat" {
				unlinks++
			}
		}
		if unlinks != 1 {
			t.Fatalf("unlink calls = %d, want 1", unlinks)
		}
		// Retry is idempotent: preview remaining leaves and purge succeeds.
		p2 := mustPurgePreview(t, logsDir, Limits{})
		r2, err := Purge(context.Background(), logsDir, Limits{}, &p2)
		if err != nil || r2.Summary.TotalFiles != 2 {
			t.Fatalf("retry purge = %+v, %v", r2, err)
		}
	})

	t.Run("unlink failure after first removal", func(t *testing.T) {
		_, _, logsDir := makeThreeLeafLayout(t)
		preview := mustPurgePreview(t, logsDir, Limits{})
		base := cache.DefaultFSOps()
		ops := failUnlinkAt(base, "", syscall.EIO, 1)
		opsTraced, sink := tracedOps(ops)
		_, err := Purge(context.Background(), logsDir, Limits{FSOps: &opsTraced}, &preview)
		le := requireLogError(t, err, codeIOError, opPurge, "")
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge})
		if _, err := os.Lstat(filepath.Join(logsDir, "pscku.log.2")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("first leaf .2 not removed: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(logsDir, "pscku.log.1")); err != nil {
			t.Fatalf(".1 should remain: %v", err)
		}
		unlinks := 0
		for _, c := range sink.snapshot() {
			if c.Op == "unlinkat" {
				unlinks++
			}
		}
		if unlinks != 2 {
			t.Fatalf("unlink attempts = %d, want 2 (no further unlinks)", unlinks)
		}
	})

	t.Run("fsync failure after first unlink", func(t *testing.T) {
		_, _, logsDir := makeThreeLeafLayout(t)
		preview := mustPurgePreview(t, logsDir, Limits{})
		base := cache.DefaultFSOps()
		ops := failFsyncDir(base, syscall.EIO, 0)
		opsTraced, sink := tracedOps(ops)
		_, err := Purge(context.Background(), logsDir, Limits{FSOps: &opsTraced}, &preview)
		le := requireLogError(t, err, codeIOError, opPurge, "")
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge})
		if _, err := os.Lstat(filepath.Join(logsDir, "pscku.log.2")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("first leaf .2 not removed: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(logsDir, "pscku.log.1")); err != nil {
			t.Fatalf(".1 should remain: %v", err)
		}
		unlinks, fsyncs := 0, 0
		for _, c := range sink.snapshot() {
			switch c.Op {
			case "unlinkat":
				unlinks++
			case "fsyncdir":
				fsyncs++
			}
		}
		if unlinks != 1 || fsyncs != 1 {
			t.Fatalf("unlink/fsync = %d/%d, want 1/1", unlinks, fsyncs)
		}
	})

	t.Run("context cancel after first unlink", func(t *testing.T) {
		_, _, logsDir := makeThreeLeafLayout(t)
		preview := mustPurgePreview(t, logsDir, Limits{})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		base := cache.DefaultFSOps()
		ops := cancelOnUnlink(base, cancel, 1)
		opsTraced, sink := tracedOps(ops)
		_, err := Purge(ctx, logsDir, Limits{FSOps: &opsTraced}, &preview)
		le := requireLogError(t, err, codeCancelled, opPurge, reasonContextCancel)
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonContextCancel})
		if _, err := os.Lstat(filepath.Join(logsDir, "pscku.log.2")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("first leaf .2 not removed: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(logsDir, "pscku.log.1")); err != nil {
			t.Fatalf(".1 should remain: %v", err)
		}
		unlinks := 0
		for _, c := range sink.snapshot() {
			if c.Op == "unlinkat" {
				unlinks++
			}
		}
		if unlinks != 1 {
			t.Fatalf("unlink calls = %d, want 1", unlinks)
		}
	})

	t.Run("context cancel before first unlink zero unlinks", func(t *testing.T) {
		_, _, logsDir := makeThreeLeafLayout(t)
		preview := mustPurgePreview(t, logsDir, Limits{})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		base := cache.DefaultFSOps()
		origRead := base.Read
		ops := base
		ops.Read = func(fd int, p []byte) (int, error) {
			n, err := origRead(fd, p)
			cancel()
			return n, err
		}
		opsTraced, sink := tracedOps(ops)
		_, err := Purge(ctx, logsDir, Limits{FSOps: &opsTraced}, &preview)
		le := requireLogError(t, err, codeCancelled, opPurge, reasonContextCancel)
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonContextCancel})
		for _, c := range sink.snapshot() {
			if c.Op == "unlinkat" {
				t.Fatalf("cancelled purge unlinked: %+v", c)
			}
		}
		for _, name := range []string{"pscku.log.2", "pscku.log.1", "pscku-audit.log"} {
			if _, err := os.Lstat(filepath.Join(logsDir, name)); err != nil {
				t.Fatalf("leaf %s removed on cancel: %v", name, err)
			}
		}
	})

	t.Run("read failure before first unlink", func(t *testing.T) {
		_, _, logsDir := makeThreeLeafLayout(t)
		preview := mustPurgePreview(t, logsDir, Limits{})
		base := cache.DefaultFSOps()
		ops := failRead(base, syscall.EIO, 0)
		opsTraced, sink := tracedOps(ops)
		_, err := Purge(context.Background(), logsDir, Limits{FSOps: &opsTraced}, &preview)
		le := requireLogError(t, err, codeIOError, opPurge, "")
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge})
		for _, c := range sink.snapshot() {
			if c.Op == "unlinkat" {
				t.Fatalf("read failure unlinked: %+v", c)
			}
		}
	})

	t.Run("unsafe open before first unlink", func(t *testing.T) {
		_, _, logsDir := makeThreeLeafLayout(t)
		preview := mustPurgePreview(t, logsDir, Limits{})
		base := cache.DefaultFSOps()
		ops := failOpenAt(base, func(name string, flags int) bool {
			return name == "pscku.log.2" && flags&syscall.O_NONBLOCK != 0
		}, syscall.ELOOP, 0)
		opsTraced, sink := tracedOps(ops)
		_, err := Purge(context.Background(), logsDir, Limits{FSOps: &opsTraced}, &preview)
		le := requireLogError(t, err, codeEnvironmentPermission, opPurge, reasonEntryUnsafe)
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonEntryUnsafe})
		for _, c := range sink.snapshot() {
			if c.Op == "unlinkat" {
				t.Fatalf("unsafe open unlinked: %+v", c)
			}
		}
	})

	t.Run("unsafe open after first unlink stops", func(t *testing.T) {
		_, _, logsDir := makeThreeLeafLayout(t)
		preview := mustPurgePreview(t, logsDir, Limits{})
		base := cache.DefaultFSOps()
		ops := failOpenAt(base, func(name string, flags int) bool {
			return name == "pscku.log.1" && flags&syscall.O_NONBLOCK != 0
		}, syscall.ELOOP, 0)
		opsTraced, sink := tracedOps(ops)
		_, err := Purge(context.Background(), logsDir, Limits{FSOps: &opsTraced}, &preview)
		le := requireLogError(t, err, codeEnvironmentPermission, opPurge, reasonEntryUnsafe)
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonEntryUnsafe})
		if _, err := os.Lstat(filepath.Join(logsDir, "pscku.log.2")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf(".2 not removed: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(logsDir, "pscku.log.1")); err != nil {
			t.Fatalf(".1 should remain: %v", err)
		}
		unlinks := 0
		for _, c := range sink.snapshot() {
			if c.Op == "unlinkat" {
				unlinks++
			}
		}
		if unlinks != 1 {
			t.Fatalf("unlink calls = %d, want 1", unlinks)
		}
	})

	t.Run("unlink ENOENT treated as vanished", func(t *testing.T) {
		_, _, logsDir := makeThreeLeafLayout(t)
		preview := mustPurgePreview(t, logsDir, Limits{})
		base := cache.DefaultFSOps()
		origUnlink := base.UnlinkAt
		removed := false
		base.UnlinkAt = func(dirfd int, name string, flags int) error {
			if name == "pscku.log.2" && !removed {
				removed = true
				_ = os.Remove(filepath.Join(logsDir, name))
			}
			return origUnlink(dirfd, name, flags)
		}
		rep, err := Purge(context.Background(), logsDir, Limits{FSOps: &base}, &preview)
		if err != nil {
			t.Fatalf("unlink ENOENT purge: %v", err)
		}
		if rep.Summary.VanishedFiles != 1 || rep.Summary.VanishedBytes != 20 || rep.Summary.TotalFiles != 2 {
			t.Fatalf("summary = %+v", rep.Summary)
		}
	})
}

func TestAcquireStreamLocksDirect(t *testing.T) {
	t.Run("creation counts and release order", func(t *testing.T) {
		_, _, logsDir := makeLogsLayout(t, true)
		dirfd := openDirFD(t, logsDir)
		defer syscall.Close(dirfd)

		base := cache.DefaultFSOps()
		// none exist -> 2 created
		ops, sink := tracedOps(base)
		sl, le := AcquireStreamLocks(nil, dirfd, Options{Euid: currentUID, FSOps: &ops})
		if le != nil {
			t.Fatalf("acquire none: %+v", le)
		}
		if sl.Created() != 2 {
			t.Fatalf("created = %d want 2", sl.Created())
		}
		states := sl.States()
		if len(states) != 2 || states[0].Stream != StreamOperational || states[1].Stream != StreamAudit ||
			!states[0].Created || !states[1].Created || states[0].UID != uint32(currentUID()) {
			t.Fatalf("states = %+v", states)
		}
		sl.Release()
		sl.Release()
		if sl.Created() != 2 || len(sl.States()) != 2 {
			t.Fatalf("post-release accessors changed: %+v", sl.States())
		}
		var flockOps []int
		var flockPaths []string
		for _, c := range sink.snapshot() {
			if c.Op == "flock" {
				flockOps = append(flockOps, c.Flags)
				flockPaths = append(flockPaths, c.Path)
			}
			if c.Op == "unlinkat" {
				t.Fatalf("lock helper unlinked: %+v", c)
			}
		}
		wantOps := []int{syscall.LOCK_EX | syscall.LOCK_NB, syscall.LOCK_EX | syscall.LOCK_NB, syscall.LOCK_UN, syscall.LOCK_UN}
		wantPaths := []string{"pscku.log.lock", "pscku-audit.log.lock", "pscku-audit.log.lock", "pscku.log.lock"}
		if !reflect.DeepEqual(flockOps, wantOps) || !reflect.DeepEqual(flockPaths, wantPaths) {
			t.Fatalf("flock order = %v %v, want %v %v", flockOps, flockPaths, wantOps, wantPaths)
		}
		for _, name := range []string{"pscku.log.lock", "pscku-audit.log.lock"} {
			fi, err := os.Lstat(filepath.Join(logsDir, name))
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("lock %s = %v, %v", name, fi, err)
			}
		}

		// one existing -> 1 created, identity preserved
		_, _, logsDir2 := makeLogsLayout(t, true)
		writeLock(t, logsDir2, "pscku.log.lock")
		opBefore := fileIdentity(t, filepath.Join(logsDir2, "pscku.log.lock"))
		dirfd2 := openDirFD(t, logsDir2)
		defer syscall.Close(dirfd2)
		sl2, le := AcquireStreamLocks(context.Background(), dirfd2, Options{Euid: currentUID})
		if le != nil {
			t.Fatalf("acquire one: %+v", le)
		}
		st2 := sl2.States()
		if sl2.Created() != 1 || st2[0].Created || !st2[1].Created {
			t.Fatalf("one-existing states=%+v created=%d", st2, sl2.Created())
		}
		sl2.Release()
		if fileIdentity(t, filepath.Join(logsDir2, "pscku.log.lock")) != opBefore {
			t.Fatalf("existing lock identity changed")
		}

		// both exist -> 0 created
		_, _, logsDir3 := makeLogsLayout(t, true)
		writeLock(t, logsDir3, "pscku.log.lock")
		writeLock(t, logsDir3, "pscku-audit.log.lock")
		dirfd3 := openDirFD(t, logsDir3)
		defer syscall.Close(dirfd3)
		sl3, le := AcquireStreamLocks(context.Background(), dirfd3, Options{Euid: currentUID})
		if le != nil {
			t.Fatalf("acquire both: %+v", le)
		}
		if sl3.Created() != 0 {
			t.Fatalf("both-existing created=%d", sl3.Created())
		}
		sl3.Release()
	})

	t.Run("unsafe lock sidecars", func(t *testing.T) {
		cases := []struct {
			name    string
			prepare func(t *testing.T, logsDir string)
		}{
			{"symlink", func(t *testing.T, logsDir string) {
				target := filepath.Join(filepath.Dir(logsDir), "target")
				writeFileMode(t, target, nil, 0o600)
				if err := os.Symlink(target, filepath.Join(logsDir, "pscku.log.lock")); err != nil {
					t.Fatal(err)
				}
			}},
			{"mode 0644", func(t *testing.T, logsDir string) {
				writeFileMode(t, filepath.Join(logsDir, "pscku.log.lock"), nil, 0o644)
			}},
			{"hardlink", func(t *testing.T, logsDir string) {
				target := filepath.Join(filepath.Dir(logsDir), "linktarget")
				writeFileMode(t, target, nil, 0o600)
				if err := os.Link(target, filepath.Join(logsDir, "pscku.log.lock")); err != nil {
					t.Fatal(err)
				}
			}},
			{"directory", func(t *testing.T, logsDir string) {
				if err := os.Mkdir(filepath.Join(logsDir, "pscku.log.lock"), 0o700); err != nil {
					t.Fatal(err)
				}
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, _, logsDir := makeLogsLayout(t, true)
				tc.prepare(t, logsDir)
				dirfd := openDirFD(t, logsDir)
				defer syscall.Close(dirfd)
				_, le := AcquireStreamLocks(context.Background(), dirfd, Options{Euid: currentUID})
				if le == nil || le.Code != codeEnvironmentPermission || le.Reason != reasonLockUnsafe || le.Operation != opPurge {
					t.Fatalf("error = %+v", le)
				}
				assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonLockUnsafe})
			})
		}
	})
}

func holdFlock(t *testing.T, path string) func() {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open lock %s: %v", path, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		t.Fatalf("flock %s: %v", path, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}
}

func TestPurgeLockBusyAndCancel(t *testing.T) {
	t.Run("operational busy timeout 2000ms", func(t *testing.T) {
		_, restore := installFakeLockClock()
		defer restore()
		_, _, logsDir := makeThreeLeafLayout(t)
		if err := os.Remove(filepath.Join(logsDir, "pscku-audit.log.lock")); err != nil {
			t.Fatal(err)
		}
		release := holdFlock(t, filepath.Join(logsDir, "pscku.log.lock"))
		defer release()
		preview := mustPurgePreview(t, logsDir, Limits{})
		opsBase := cache.DefaultFSOps()
		ops, sink := tracedOps(opsBase)
		_, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops}, &preview)
		le := requireLogError(t, err, codeEnvironmentLockBusy, opPurge, reasonLockBusy)
		if le.WaitMS != 2000 {
			t.Fatalf("wait_ms = %d want 2000", le.WaitMS)
		}
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonLockBusy, "wait_ms": 2000})
		for _, c := range sink.snapshot() {
			if c.Op == "unlinkat" {
				t.Fatalf("lock busy unlinked: %+v", c)
			}
		}
		for _, name := range []string{"pscku.log.2", "pscku.log.1", "pscku-audit.log"} {
			if _, err := os.Lstat(filepath.Join(logsDir, name)); err != nil {
				t.Fatalf("leaf %s removed on lock busy: %v", name, err)
			}
		}
		if _, err := os.Lstat(filepath.Join(logsDir, "pscku-audit.log.lock")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("audit lock should not be created after operational busy: %v", err)
		}
	})

	t.Run("audit busy after operational acquired releases op and keeps created", func(t *testing.T) {
		_, restore := installFakeLockClock()
		defer restore()
		_, _, logsDir := makeThreeLeafLayout(t)
		// Remove operational lock so invocation creates+acquires it, then blocks on audit.
		if err := os.Remove(filepath.Join(logsDir, "pscku.log.lock")); err != nil {
			t.Fatal(err)
		}
		release := holdFlock(t, filepath.Join(logsDir, "pscku-audit.log.lock"))
		defer release()
		preview := mustPurgePreview(t, logsDir, Limits{})
		opsBase := cache.DefaultFSOps()
		ops, sink := tracedOps(opsBase)
		_, err := Purge(context.Background(), logsDir, Limits{FSOps: &ops, LockWait: 100 * time.Millisecond}, &preview)
		le := requireLogError(t, err, codeEnvironmentLockBusy, opPurge, reasonLockBusy)
		if le.WaitMS != 100 {
			t.Fatalf("wait_ms = %d want 100", le.WaitMS)
		}
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonLockBusy, "wait_ms": 100})
		// Operational lock created persists 0600.
		fi, err := os.Lstat(filepath.Join(logsDir, "pscku.log.lock"))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("created operational lock = %v, %v", fi, err)
		}
		for _, c := range sink.snapshot() {
			if c.Op == "unlinkat" {
				t.Fatalf("lock busy unlinked: %+v", c)
			}
		}
		// Operational lock was released: we can acquire it ourselves now.
		f, err := os.OpenFile(filepath.Join(logsDir, "pscku.log.lock"), os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			f.Close()
			t.Fatalf("operational lock was not released: %v", err)
		}
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	})

	t.Run("cancellation during lock wait", func(t *testing.T) {
		_, restore := installFakeLockClock()
		defer restore()
		_, _, logsDir := makeThreeLeafLayout(t)
		if err := os.Remove(filepath.Join(logsDir, "pscku.log.lock")); err != nil {
			t.Fatal(err)
		}
		release := holdFlock(t, filepath.Join(logsDir, "pscku-audit.log.lock"))
		defer release()
		preview := mustPurgePreview(t, logsDir, Limits{})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		base := cache.DefaultFSOps()
		origFlock := base.Flock
		exCalls := 0
		base.Flock = func(fd int, how int) error {
			if how&syscall.LOCK_UN != 0 {
				return origFlock(fd, how)
			}
			exCalls++
			if exCalls == 2 {
				cancel()
				return syscall.EWOULDBLOCK
			}
			return origFlock(fd, how)
		}
		_, err := Purge(ctx, logsDir, Limits{FSOps: &base}, &preview)
		le := requireLogError(t, err, codeCancelled, opPurge, reasonContextCancel)
		assertDetailsEqual(t, le, map[string]any{"operation": opPurge, "reason": reasonContextCancel})
		if _, err := os.Lstat(filepath.Join(logsDir, "pscku.log.lock")); err != nil {
			t.Fatalf("created operational lock should remain: %v", err)
		}
		for _, name := range []string{"pscku.log.2", "pscku.log.1", "pscku-audit.log"} {
			if _, err := os.Lstat(filepath.Join(logsDir, name)); err != nil {
				t.Fatalf("leaf %s removed on cancelled lock: %v", name, err)
			}
		}
	})
}
