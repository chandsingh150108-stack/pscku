package logmanage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"pscku/internal/cache"
)

func TestSecurityLayoutAttacksAllReadOperations(t *testing.T) {
	type attack struct {
		name    string
		reason  string
		prepare func(t *testing.T, base, pscku, logsDir string)
	}
	attacks := []attack{
		{"symlink ancestor", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			// Replace base/state with symlink to a safe state tree.
			real := filepath.Join(base, "realstate")
			mkdirPrivateT(t, filepath.Join(real, "pscku", "logs"))
			state := filepath.Join(base, "state")
			if err := os.RemoveAll(state); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, state); err != nil {
				t.Fatal(err)
			}
		}},
		{"non-dir ancestor", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			state := filepath.Join(base, "state")
			if err := os.RemoveAll(state); err != nil {
				t.Fatal(err)
			}
			writeFileMode(t, state, []byte("x"), 0o600)
		}},
		{"world writable ancestor", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			if err := os.Chmod(filepath.Join(base, "state"), 0o777); err != nil {
				t.Fatal(err)
			}
		}},
		{"pscku parent mode", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			if err := os.Chmod(pscku, 0o750); err != nil {
				t.Fatal(err)
			}
		}},
		{"logs dir symlink", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			real := filepath.Join(base, "real-logs")
			mkdirPrivateT(t, real)
			if err := os.Remove(logsDir); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, logsDir); err != nil {
				t.Fatal(err)
			}
		}},
		{"logs dir mode", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			if err := os.Chmod(logsDir, 0o770); err != nil {
				t.Fatal(err)
			}
		}},
		{"logs dir special bits", reasonLogsDirUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			if err := os.Chmod(logsDir, 0o700|os.ModeSetgid); err != nil {
				t.Skipf("chmod setgid: %v", err)
			}
		}},
		{"log symlink", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			target := filepath.Join(base, "tgt")
			writeFileMode(t, target, []byte("secret"), 0o600)
			if err := os.Symlink(target, filepath.Join(logsDir, "pscku.log")); err != nil {
				t.Fatal(err)
			}
		}},
		{"log hardlink", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			target := filepath.Join(base, "tgt")
			writeFileMode(t, target, []byte("secret"), 0o600)
			if err := os.Link(target, filepath.Join(logsDir, "pscku.log.999")); err != nil {
				t.Fatal(err)
			}
		}},
		{"log fifo", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			makeFifo(t, filepath.Join(logsDir, "pscku-audit.log"))
		}},
		{"log directory", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			if err := os.Mkdir(filepath.Join(logsDir, "pscku.log.1"), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"log mode 0666", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			writeFileMode(t, filepath.Join(logsDir, "pscku.log"), []byte("x"), 0o666)
		}},
		{"log setuid", reasonEntryUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			p := filepath.Join(logsDir, "pscku.log")
			writeLog(t, logsDir, "pscku.log", []byte("x"))
			if err := os.Chmod(p, 0o600|os.ModeSetuid); err != nil {
				t.Skipf("chmod setuid: %v", err)
			}
		}},
		{"lock symlink", reasonLockUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			target := filepath.Join(base, "tgt")
			writeFileMode(t, target, nil, 0o600)
			if err := os.Symlink(target, filepath.Join(logsDir, "pscku.log.lock")); err != nil {
				t.Fatal(err)
			}
		}},
		{"lock hardlink", reasonLockUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			target := filepath.Join(base, "tgt")
			writeFileMode(t, target, nil, 0o600)
			if err := os.Link(target, filepath.Join(logsDir, "pscku-audit.log.lock")); err != nil {
				t.Fatal(err)
			}
		}},
		{"lock fifo", reasonLockUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			makeFifo(t, filepath.Join(logsDir, "pscku.log.lock"))
		}},
		{"lock directory", reasonLockUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			if err := os.Mkdir(filepath.Join(logsDir, "pscku-audit.log.lock"), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"lock mode 0644", reasonLockUnsafe, func(t *testing.T, base, pscku, logsDir string) {
			writeFileMode(t, filepath.Join(logsDir, "pscku.log.lock"), nil, 0o644)
		}},
	}
	for _, at := range attacks {
		t.Run(at.name, func(t *testing.T) {
			base, pscku, logsDir := makeLogsLayout(t, true)
			at.prepare(t, base, pscku, logsDir)
			before := snapshotTree(t, base)
			ops := []struct {
				op  string
				run func() error
			}{
				{opStatus, func() error { _, err := Status(context.Background(), logsDir, Limits{}); return err }},
				{opShow, func() error { _, err := Show(context.Background(), logsDir, Limits{}); return err }},
				{opPurge, func() error { _, err := PreviewPurge(context.Background(), logsDir, Limits{}); return err }},
			}
			for _, oc := range ops {
				err := oc.run()
				le := requireLogError(t, err, codeEnvironmentPermission, oc.op, at.reason)
				assertDetailsEqual(t, le, map[string]any{"operation": oc.op, "reason": at.reason})
			}
			assertTreeEqual(t, before, snapshotTree(t, base))
		})
	}
}

func TestSecurityForeignOwnerAllReadOperations(t *testing.T) {
	base, _, logsDir := makeLogsLayout(t, true)
	writeLog(t, logsDir, "pscku.log", []byte("x"))
	before := snapshotTree(t, base)
	lim := Limits{Euid: func() int { return currentUID() + 1 }}
	calls := []struct {
		op  string
		run func() error
	}{
		{opStatus, func() error { _, err := Status(context.Background(), logsDir, lim); return err }},
		{opShow, func() error { _, err := Show(context.Background(), logsDir, lim); return err }},
		{opPurge, func() error { _, err := PreviewPurge(context.Background(), logsDir, lim); return err }},
	}
	for _, c := range calls {
		err := c.run()
		le := requireLogError(t, err, codeEnvironmentPermission, c.op, reasonLogsDirUnsafe)
		assertDetailsEqual(t, le, map[string]any{"operation": c.op, "reason": reasonLogsDirUnsafe})
	}
	assertTreeEqual(t, before, snapshotTree(t, base))
}

func TestSecurityUnknownEntriesPreservedAndNeverOpened(t *testing.T) {
	base, pscku, logsDir := makeLogsLayout(t, true)
	writeLog(t, logsDir, "pscku.log", []byte(appStartLine(1)))
	writeLock(t, logsDir, "pscku.log.lock")
	unknowns := []string{
		"pscku.log.", "pscku.log.0", "pscku.log.01", "pscku.log.0001",
		"pscku.log.1000000000000000000", "pscku.log.1.tmp",
		"pscku.log.lock.extra", "pscku-audit.log.0", "weird\nname",
	}
	for _, name := range unknowns {
		writeFileMode(t, filepath.Join(logsDir, name), []byte("unknown:"+name), 0o777)
	}
	outside := filepath.Join(base, "outside-target")
	writeFileMode(t, outside, []byte("outside"), 0o600)
	if err := os.Symlink(outside, filepath.Join(logsDir, "unknown-symlink")); err != nil {
		t.Fatal(err)
	}
	unknowns = append(unknowns, "unknown-symlink")
	makeFifo(t, filepath.Join(logsDir, "unknown-fifo"))
	unknowns = append(unknowns, "unknown-fifo")
	if err := os.Mkdir(filepath.Join(logsDir, "unknown-dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, filepath.Join(logsDir, "unknown-dir", "nested"), []byte("nested"), 0o600)
	unknowns = append(unknowns, "unknown-dir")
	// Sibling durable state that must be untouched and unaccessed.
	mkdirPrivateT(t, filepath.Join(pscku, "v1", "approvals"))
	writeFileMode(t, filepath.Join(pscku, "v1", "approvals", "keep.json"), []byte("keep"), 0o600)
	writeFileMode(t, filepath.Join(base, "config.json"), []byte("{}"), 0o600)

	unknownSet := map[string]bool{}
	for _, n := range unknowns {
		unknownSet[n] = true
	}
	baseOps := cache.DefaultFSOps()
	actualLstats := []string{}
	origLstat := baseOps.Lstat
	baseOps.Lstat = func(path string) (os.FileInfo, error) {
		actualLstats = append(actualLstats, path)
		return origLstat(path)
	}
	actualOpens := []string{}
	origOpen := baseOps.OpenAt
	baseOps.OpenAt = func(dirfd int, name string, flags int, mode uint32) (int, error) {
		actualOpens = append(actualOpens, name)
		return origOpen(dirfd, name, flags, mode)
	}
	ops, sink := tracedOps(baseOps)
	lim := Limits{FSOps: &ops}

	before := snapshotTree(t, base)
	st, err := Status(context.Background(), logsDir, lim)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if st.UnknownEntries != len(unknowns) {
		t.Fatalf("status unknown = %d want %d", st.UnknownEntries, len(unknowns))
	}
	sh, err := Show(context.Background(), logsDir, lim)
	if err != nil {
		t.Fatalf("show: %v", err)
	}
	if len(sh.Records) != 1 || sh.UnknownEntries != len(unknowns) {
		t.Fatalf("show = %d records unknown %d", len(sh.Records), sh.UnknownEntries)
	}
	p, err := PreviewPurge(context.Background(), logsDir, lim)
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if p.Summary.OperationalFiles != 1 || p.Summary.UnknownEntriesPreserved != int64(len(unknowns)) {
		t.Fatalf("preview summary = %+v", p.Summary)
	}
	assertTreeEqual(t, before, snapshotTree(t, base))

	// Purge removes only the recognized active leaf.
	rep, err := Purge(context.Background(), logsDir, lim, &p)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if rep.Summary.TotalFiles != 1 || rep.Summary.UnknownEntriesPreserved != int64(len(unknowns)) {
		t.Fatalf("purge summary = %+v", rep.Summary)
	}
	if _, err := os.Lstat(filepath.Join(logsDir, "pscku.log")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("active log not removed")
	}
	for _, n := range unknowns {
		if _, err := os.Lstat(filepath.Join(logsDir, n)); err != nil {
			t.Fatalf("unknown %q removed: %v", n, err)
		}
	}
	if data, err := os.ReadFile(outside); err != nil || string(data) != "outside" {
		t.Fatalf("symlink target changed: %q, %v", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(logsDir, "unknown-dir", "nested")); err != nil || string(data) != "nested" {
		t.Fatalf("nested unknown changed: %q, %v", data, err)
	}
	if _, err := os.Lstat(filepath.Join(logsDir, "pscku.log.lock")); err != nil {
		t.Fatalf("existing lock removed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(logsDir, "pscku-audit.log.lock")); err != nil {
		t.Fatalf("created lock missing: %v", err)
	}
	// Trace and actual syscall labels never reference siblings or unknowns.
	for _, call := range sink.snapshot() {
		if call.Dir != "ancestor" && call.Dir != "logs" {
			t.Fatalf("unexpected trace dir: %+v", call)
		}
		if unknownSet[call.Path] {
			t.Fatalf("unknown entry appeared in trace: %+v", call)
		}
		if strings.Contains(call.Path, "/") || strings.Contains(call.Dir, "/") {
			t.Fatalf("trace label contains path separator: %+v", call)
		}
	}
	for _, p := range actualLstats {
		rel, err := filepath.Rel(logsDir, p)
		if err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
			t.Fatalf("unexpected Lstat inside logs dir: %s", p)
		}
		if strings.Contains(p, string(filepath.Separator)+"v1") || strings.HasSuffix(p, "config.json") {
			t.Fatalf("sibling path statted: %s", p)
		}
	}
	for _, name := range actualOpens {
		if name == logsDir {
			continue
		}
		if strings.Contains(name, "/") {
			t.Fatalf("unexpected absolute/relative open: %q", name)
		}
		if unknownSet[name] {
			t.Fatalf("unknown entry opened: %q", name)
		}
		if strings.HasPrefix(name, "v1") || strings.Contains(name, "config") {
			t.Fatalf("sibling opened: %q", name)
		}
	}
}

func TestSecurityCanonicalRotationGrammar(t *testing.T) {
	cases := []struct {
		name string
		kind entryKind
		rot  bool
		idx  uint64
	}{
		{"pscku.log", entryLog, false, 0},
		{"pscku-audit.log", entryLog, false, 0},
		{"pscku.log.lock", entryLock, false, 0},
		{"pscku-audit.log.lock", entryLock, false, 0},
		{"pscku.log.1", entryLog, true, 1},
		{"pscku.log.999", entryLog, true, 999},
		{"pscku.log.100000000000000000", entryLog, true, 100000000000000000},
		{"pscku-audit.log.42", entryLog, true, 42},
		{"pscku.log.0", entryUnknown, false, 0},
		{"pscku.log.01", entryUnknown, false, 0},
		{"pscku.log.0001", entryUnknown, false, 0},
		{"pscku.log.", entryUnknown, false, 0},
		{"pscku.log.1000000000000000000", entryUnknown, false, 0},
		{"pscku.log.1.tmp", entryUnknown, false, 0},
		{"pscku.log.lock.extra", entryUnknown, false, 0},
		{"pscku-audit.log.0", entryUnknown, false, 0},
		{"other", entryUnknown, false, 0},
	}
	for _, tc := range cases {
		got := classifyEntry(tc.name)
		if got.kind != tc.kind || got.rotation != tc.rot || got.idx != tc.idx {
			t.Fatalf("classify(%q) = %+v want kind=%v rot=%v idx=%d", tc.name, got, tc.kind, tc.rot, tc.idx)
		}
	}
}

func TestSecurityErrorPrivacyBounded(t *testing.T) {
	_, _, logsDir := makeLogsLayout(t, true)
	canary := "SECRET_CANARY_VALUE_123"
	bad := `{"bad":"` + canary + `"` + "\n"
	writeLog(t, logsDir, "pscku-audit.log.7", []byte(bad))
	_, err := Show(context.Background(), logsDir, Limits{})
	var le *Error
	if !errors.As(err, &le) {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(le.Error(), canary) || strings.Contains(le.Error(), logsDir) {
		t.Fatalf("unsafe error text: %q", le.Error())
	}
	if le.File != "pscku-audit.log.7" || le.Stream != StreamAudit || le.Line != 1 {
		t.Fatalf("error fields = %+v", le)
	}
	for _, v := range le.Details() {
		if s, ok := v.(string); ok && (strings.Contains(s, canary) || strings.Contains(s, logsDir)) {
			t.Fatalf("details leaked: %#v", le.Details())
		}
	}

	// Unknown entry names are never reflected by status or errors.
	if err := os.Symlink("/etc/passwd", filepath.Join(logsDir, "unknown-secret-name")); err != nil {
		t.Fatal(err)
	}
	// Remove corrupt file so status/show see only valid/unknown.
	_ = os.Remove(filepath.Join(logsDir, "pscku-audit.log.7"))
	st, err := Status(context.Background(), logsDir, Limits{})
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	data := sprint(st)
	if strings.Contains(data, "unknown-secret-name") || strings.Contains(data, "passwd") || strings.Contains(data, logsDir) {
		t.Fatalf("status leaked entry/path: %s", data)
	}
}

func TestSecurityStickyAndGroupWritablePolicyDetails(t *testing.T) {
	base := t.TempDir()
	// Sticky writable ancestor is allowed.
	sticky := filepath.Join(base, "sticky")
	if err := os.Mkdir(sticky, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sticky, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	mkdirPrivateT(t, filepath.Join(sticky, "pscku", "logs"))
	writeLog(t, filepath.Join(sticky, "pscku", "logs"), "pscku.log", []byte("abc"))
	if _, err := Status(context.Background(), filepath.Join(sticky, "pscku", "logs"), Limits{}); err != nil {
		t.Fatalf("sticky ancestor status: %v", err)
	}

	// Group-writable non-sticky ancestor is refused.
	grp := filepath.Join(base, "grp")
	if err := os.Mkdir(grp, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(grp, 0o770); err != nil {
		t.Fatal(err)
	}
	mkdirPrivateT(t, filepath.Join(grp, "pscku", "logs"))
	le := statusErr(t, filepath.Join(grp, "pscku", "logs"), Limits{})
	if le.Code != codeEnvironmentPermission || le.Reason != reasonLogsDirUnsafe {
		t.Fatalf("group writable error = %+v", le)
	}
}

func TestSecuritySymlinkTargetsUnchanged(t *testing.T) {
	base, _, logsDir := makeLogsLayout(t, true)
	target := filepath.Join(base, "target")
	writeFileMode(t, target, []byte("target-bytes"), 0o600)
	if err := os.Symlink(target, filepath.Join(logsDir, "pscku.log")); err != nil {
		t.Fatal(err)
	}
	before := snapshotTree(t, base)
	for _, run := range []func() error{
		func() error { _, err := Status(context.Background(), logsDir, Limits{}); return err },
		func() error { _, err := Show(context.Background(), logsDir, Limits{}); return err },
		func() error { _, err := PreviewPurge(context.Background(), logsDir, Limits{}); return err },
	} {
		err := run()
		if err == nil {
			t.Fatalf("symlink attack succeeded")
		}
	}
	assertTreeEqual(t, before, snapshotTree(t, base))
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "target-bytes" {
		t.Fatalf("symlink target modified: %q %v", data, err)
	}
}

func TestSecurityNoAccessOutsideLogsDir(t *testing.T) {
	base, pscku, logsDir := makeLogsLayout(t, true)
	writeLog(t, logsDir, "pscku.log", []byte(appStartLine(1)))
	writeLock(t, logsDir, "pscku.log.lock")
	mkdirPrivateT(t, filepath.Join(pscku, "v1"))
	writeFileMode(t, filepath.Join(pscku, "v1", "sentinel"), []byte("s"), 0o600)
	writeFileMode(t, filepath.Join(base, "config.json"), []byte("{}"), 0o600)

	baseOps := cache.DefaultFSOps()
	var opened []string
	origOpen := baseOps.OpenAt
	baseOps.OpenAt = func(dirfd int, name string, flags int, mode uint32) (int, error) {
		opened = append(opened, name)
		return origOpen(dirfd, name, flags, mode)
	}
	ops, _ := tracedOps(baseOps)
	lim := Limits{FSOps: &ops}
	if _, err := Status(context.Background(), logsDir, lim); err != nil {
		t.Fatal(err)
	}
	if _, err := Show(context.Background(), logsDir, lim); err != nil {
		t.Fatal(err)
	}
	if _, err := PreviewPurge(context.Background(), logsDir, lim); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{
		logsDir: true, "pscku.log": true, "pscku.log.lock": true,
	}
	for _, name := range opened {
		if !allowed[name] {
			t.Fatalf("open outside allowed logs set: %q", name)
		}
	}
	// Ensure the sticky ancestor /tmp etc. never cause errors and sibling
	// state remains untouched.
	if _, err := os.Lstat(filepath.Join(pscku, "v1", "sentinel")); err != nil {
		t.Fatalf("sibling sentinel lost: %v", err)
	}
	if _, err := syscall.Open(filepath.Join(base, "config.json"), syscall.O_RDONLY, 0); err != nil {
		t.Fatalf("config sentinel lost: %v", err)
	}
}
