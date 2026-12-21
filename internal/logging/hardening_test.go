package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func testDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "logs")
}

func newFSLogger(t *testing.T, dir string, cfg func(*Config)) *Logger {
	t.Helper()
	c := Config{
		Dir:          dir,
		Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
		AppVersion:   "1.0.0",
		Component:    ComponentCLI,
		InvocationID: "hardening-invocation",
	}
	if cfg != nil {
		cfg(&c)
	}
	l, err := New(c)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return l
}

func writeMode(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func makeValidLine(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	l, err := New(Config{
		Writer:       &buf,
		Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
		AppVersion:   "1.0.0",
		Component:    ComponentCLI,
		InvocationID: "tail-valid",
	})
	if err != nil {
		t.Fatalf("New writer: %v", err)
	}
	if err := l.Info(EventAppStart, Fields{Mode: "online"}); err != nil {
		t.Fatalf("writer log: %v", err)
	}
	return append([]byte(nil), buf.Bytes()...)
}

func TestHardeningDirectoryAndFileAttacks(t *testing.T) {
	t.Run("existing log dir wrong modes", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o755, 0o777, 0o770, 0o500} {
			dir := testDir(t)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
			if _, err := New(Config{Dir: dir, Component: ComponentCLI, InvocationID: "bad-mode"}); err == nil {
				t.Fatalf("mode %04o accepted", mode)
			}
		}
	})

	t.Run("state root parent must be private", func(t *testing.T) {
		base := t.TempDir()
		stateRoot := filepath.Join(base, "pscku")
		if err := os.Mkdir(stateRoot, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(stateRoot, 0o755); err != nil {
			t.Fatal(err)
		}
		logs := filepath.Join(stateRoot, "logs")
		if _, err := New(Config{Dir: logs, Component: ComponentCLI, InvocationID: "root-parent"}); err == nil {
			t.Fatal("insecure pscku parent accepted")
		}
		if _, err := os.Lstat(logs); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("logs created despite unsafe parent: %v", err)
		}
	})

	t.Run("group and world writable parent rejected", func(t *testing.T) {
		base := t.TempDir()
		parent := filepath.Join(base, "shared")
		if err := os.Mkdir(parent, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(parent, 0o777); err != nil {
			t.Fatal(err)
		}
		logs := filepath.Join(parent, "logs")
		if _, err := New(Config{Dir: logs, Component: ComponentCLI, InvocationID: "shared-parent"}); err == nil {
			t.Fatal("group/world-writable parent accepted")
		}
	})

	t.Run("symlink and relative and empty paths rejected", func(t *testing.T) {
		base := t.TempDir()
		real := filepath.Join(base, "real")
		if err := os.Mkdir(real, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(base, "logs")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		if _, err := New(Config{Dir: link, Component: ComponentCLI, InvocationID: "sym"}); err == nil {
			t.Fatal("symlink directory accepted")
		}
		if _, err := New(Config{Dir: "relative/logs", Component: ComponentCLI, InvocationID: "rel"}); err == nil {
			t.Fatal("relative directory accepted")
		}
		if _, err := New(Config{Component: ComponentCLI, InvocationID: "empty"}); err == nil {
			t.Fatal("empty directory accepted")
		}
	})

	t.Run("special bits on logs directory rejected", func(t *testing.T) {
		dir := testDir(t)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Chmod(dir, 0o1700); err != nil {
			t.Fatal(err)
		}
		if _, err := New(Config{Dir: dir, Component: ComponentCLI, InvocationID: "sticky-dir"}); err == nil {
			t.Fatal("sticky logs directory accepted")
		}
	})

	t.Run("symlink lock sidecar rejected without following", func(t *testing.T) {
		dir := testDir(t)
		l := newFSLogger(t, dir, nil)
		target := filepath.Join(t.TempDir(), "target")
		writeMode(t, target, []byte("untouched-lock"), 0o600)
		if err := os.Symlink(target, filepath.Join(dir, FileName+".lock")); err != nil {
			t.Fatal(err)
		}
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err == nil {
			t.Fatal("symlink lock sidecar accepted")
		}
		data, err := os.ReadFile(target)
		if err != nil || string(data) != "untouched-lock" {
			t.Fatalf("lock symlink target changed: %q %v", data, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, FileName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("active log created after lock rejection: %v", err)
		}
	})

	t.Run("hardlinked lock sidecar rejected", func(t *testing.T) {
		dir := testDir(t)
		l := newFSLogger(t, dir, nil)
		lockPath := filepath.Join(dir, FileName+".lock")
		writeMode(t, lockPath, []byte("lock-data"), 0o600)
		if err := os.Link(lockPath, filepath.Join(t.TempDir(), "lock-extra")); err != nil {
			t.Fatal(err)
		}
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err == nil {
			t.Fatal("hardlinked lock sidecar accepted")
		}
		data, err := os.ReadFile(lockPath)
		if err != nil || string(data) != "lock-data" {
			t.Fatalf("lock sidecar modified: %q %v", data, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, FileName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("active log created after lock rejection: %v", err)
		}
	})

	t.Run("symlink rotation target leaves active and target untouched", func(t *testing.T) {
		dir := testDir(t)
		l := newFSLogger(t, dir, func(c *Config) {
			c.Operational = Rotation{MaxBytes: 1200, MaxFiles: 3, MaxAge: time.Hour}
		})
		active := filepath.Join(dir, FileName)
		valid := makeValidLine(t)
		writeMode(t, active, valid, 0o600)
		target := filepath.Join(t.TempDir(), "rotation-target")
		writeMode(t, target, []byte("untouched-rotation"), 0o600)
		if err := os.Symlink(target, filepath.Join(dir, FileName+".1")); err != nil {
			t.Fatal(err)
		}
		if err := l.Info(EventAppExit, Fields{Mode: "online"}); err == nil {
			t.Fatal("symlink rotation accepted")
		}
		after, err := os.ReadFile(active)
		if err != nil || !bytes.Equal(after, valid) {
			t.Fatalf("active log changed on rotation rejection: %q %v", after, err)
		}
		data, err := os.ReadFile(target)
		if err != nil || string(data) != "untouched-rotation" {
			t.Fatalf("rotation symlink target changed: %q %v", data, err)
		}
	})

	t.Run("fifo active log rejected without blocking", func(t *testing.T) {
		dir := testDir(t)
		l := newFSLogger(t, dir, nil)
		fifo := filepath.Join(dir, FileName)
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- l.Info(EventAppStart, Fields{Mode: "online"}) }()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("fifo active log accepted")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("logger blocked on fifo active log")
		}
		fi, err := os.Lstat(fifo)
		if err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
			t.Fatalf("fifo mutated: %v %v", fi, err)
		}
	})

	t.Run("wrong owner via Euid seam", func(t *testing.T) {
		dir := testDir(t)
		actual := os.Geteuid()
		owner := actual
		if _, err := New(Config{
			Dir:          dir,
			Component:    ComponentCLI,
			InvocationID: "euid-before",
			Euid:         func() int { return owner },
		}); err != nil {
			t.Fatalf("New actual owner: %v", err)
		}
		if _, err := New(Config{
			Dir:          testDir(t),
			Component:    ComponentCLI,
			InvocationID: "euid-foreign",
			Euid:         func() int { return actual + 1 },
		}); err == nil {
			t.Fatal("foreign expected owner accepted")
		}
		l, err := New(Config{
			Dir:          dir,
			Component:    ComponentCLI,
			InvocationID: "euid-toggle",
			Euid:         func() int { return owner },
		})
		if err != nil {
			t.Fatalf("New toggle: %v", err)
		}
		owner = actual + 1
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err == nil {
			t.Fatal("foreign owner accepted on write")
		}
		if _, err := os.Lstat(filepath.Join(dir, FileName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("active log created under foreign owner: %v", err)
		}
	})

	t.Run("injected writer is zero filesystem IO", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "never-created", "logs")
		var buf bytes.Buffer
		l, err := New(Config{
			Dir:          "relative-ignored-by-writer",
			Writer:       &buf,
			Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
			Component:    ComponentCLI,
			InvocationID: "writer-zero-io",
			Euid: func() int {
				t.Fatal("Euid seam must not be called for injected writer")
				return 0
			},
		})
		if err != nil {
			t.Fatalf("writer New: %v", err)
		}
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err != nil {
			t.Fatalf("writer log: %v", err)
		}
		if buf.Len() == 0 {
			t.Fatal("writer received no record")
		}
		if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("injected writer created filesystem path: %v", err)
		}
	})

	t.Run("disabled ignores invalid seams and creates nothing", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "disabled-never-created")
		l, err := New(Config{
			Disabled: true,
			Dir:      missing,
			LockWait: -1,
			Euid: func() int {
				t.Fatal("Euid seam must not be called for disabled logger")
				return 0
			},
		})
		if err != nil || l == nil {
			t.Fatalf("disabled New: %v %v", l, err)
		}
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err != nil {
			t.Fatalf("disabled Info: %v", err)
		}
		if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("disabled logger created path: %v", err)
		}
	})
}

func TestHardeningBoundedLockWaitNonHang(t *testing.T) {
	dir := testDir(t)
	first := newFSLogger(t, dir, nil)
	_ = first
	lockPath := filepath.Join(dir, FileName+".lock")
	lockFile, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lockFile.Close()
	if err := lockFile.Chmod(0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("hold flock: %v", err)
	}
	defer syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)

	l, err := New(Config{
		Dir:          dir,
		Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
		Component:    ComponentCLI,
		InvocationID: "lock-wait",
		LockWait:     20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		done <- l.Info(EventAppStart, Fields{Mode: "online"})
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected bounded lock timeout error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("logger hung waiting for lock")
	}
	fi, err := os.Lstat(lockPath)
	if err != nil {
		t.Fatalf("lock sidecar removed: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("lock sidecar mode = %04o", fi.Mode().Perm())
	}
	if _, err := os.Lstat(filepath.Join(dir, FileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("active log created despite lock timeout: %v", err)
	}

	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatalf("release flock: %v", err)
	}
	if err := l.Info(EventAppStart, Fields{Mode: "online"}); err != nil {
		t.Fatalf("log after lock release: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, FileName)); err != nil {
		t.Fatalf("active log missing after lock release: %v", err)
	}
}

func TestHardeningRotationRetentionBoundsAndCanonicalNames(t *testing.T) {
	t.Run("noncanonical entries preserved and canonical retained", func(t *testing.T) {
		dir := testDir(t)
		now := time.Unix(1700000000, 0).UTC()
		l, err := New(Config{
			Dir:          dir,
			Now:          func() time.Time { return now },
			AppVersion:   "1.0.0",
			Component:    ComponentCLI,
			InvocationID: "rotation-hard",
			Operational:  Rotation{MaxBytes: 900, MaxFiles: 3, MaxAge: 14 * 24 * time.Hour},
		})
		if err != nil {
			t.Fatal(err)
		}
		unknown := map[string][]byte{
			FileName + ".0":                   []byte("u0"),
			FileName + ".01":                  []byte("u01"),
			FileName + ".0001":                []byte("u0001"),
			FileName + ".1234567890123456789": []byte("u19"),
			FileName + ".1.tmp":               []byte("utmp"),
			FileName + ".1-2":                 []byte("udash"),
			FileName + ".lock.extra":          []byte("ulockextra"),
		}
		for name, data := range unknown {
			writeMode(t, filepath.Join(dir, name), data, 0o600)
		}
		if err := os.Mkdir(filepath.Join(dir, FileName+".dir"), 0o700); err != nil {
			t.Fatal(err)
		}
		symTarget := filepath.Join(t.TempDir(), "sym-target")
		writeMode(t, symTarget, []byte("sym"), 0o600)
		if err := os.Symlink(symTarget, filepath.Join(dir, FileName+".alias")); err != nil {
			t.Fatal(err)
		}
		writeMode(t, filepath.Join(dir, FileName+".999"), []byte("old999"), 0o600)

		for i := 0; i < 40; i++ {
			if err := l.Info(EventCommandFinish, Fields{
				Operation:   "install",
				Result:      "ok",
				TargetCount: intPtr(i),
				DurationMS:  int64Ptr(int64(i)),
			}); err != nil {
				t.Fatalf("write %d: %v", i, err)
			}
		}
		for name, want := range unknown {
			got, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("unknown %s changed: %q %v", name, got, err)
			}
			fi, err := os.Lstat(filepath.Join(dir, name))
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("unknown %s metadata changed: %v %v", name, fi, err)
			}
		}
		if _, err := os.Stat(filepath.Join(dir, FileName+".dir")); err != nil {
			t.Fatalf("unknown dir changed: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(dir, FileName+".alias")); err != nil {
			t.Fatalf("unknown symlink changed: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(dir, FileName+".999")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("canonical excess .999 not removed: %v", err)
		}
		if fi, err := os.Lstat(filepath.Join(dir, FileName+".lock")); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("lock sidecar missing/unsafe: %v %v", fi, err)
		}

		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		prefix := FileName + "."
		for _, ent := range entries {
			name := ent.Name()
			isActive := name == FileName
			isRot := false
			if strings.HasPrefix(name, prefix) {
				suffix := strings.TrimPrefix(name, prefix)
				isRot = canonicalRotationRe.MatchString(suffix)
			}
			if !isActive && !isRot {
				continue
			}
			count++
			path := filepath.Join(dir, name)
			fi, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o600 || fi.Size() > 900 {
				t.Fatalf("%s mode=%04o size=%d", name, fi.Mode().Perm(), fi.Size())
			}
			lines := readLines(t, path)
			for _, line := range lines {
				if _, err := validateStrictRecord([]byte(line + "\n")); err != nil {
					t.Fatalf("%s invalid record: %v: %s", name, err, line)
				}
			}
		}
		if count > 3 {
			t.Fatalf("canonical files = %d, want <= 3", count)
		}
	})

	t.Run("numeric rotation shift and pre-mutation validation", func(t *testing.T) {
		dir := testDir(t)
		l, err := New(Config{
			Dir:          dir,
			Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
			AppVersion:   "1.0.0",
			Component:    ComponentCLI,
			InvocationID: "numeric-rotation",
			Operational:  Rotation{MaxBytes: 700, MaxFiles: 4, MaxAge: 14 * 24 * time.Hour},
		})
		if err != nil {
			t.Fatal(err)
		}
		var activeBuf bytes.Buffer
		gen, err := New(Config{
			Writer:       &activeBuf,
			Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
			AppVersion:   "1.0.0",
			Component:    ComponentCLI,
			InvocationID: "numeric-rotation",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := gen.Info(EventCommandFinish, Fields{
			Operation: "install",
			Result:    "ok",
			ErrorCode: "e" + strings.Repeat("a", 300),
		}); err != nil {
			t.Fatal(err)
		}
		originalActive := append([]byte(nil), activeBuf.Bytes()...)
		writeMode(t, filepath.Join(dir, FileName), originalActive, 0o600)
		writeMode(t, filepath.Join(dir, FileName+".2"), []byte("OLD2"), 0o600)
		writeMode(t, filepath.Join(dir, FileName+".999"), []byte("OLD999"), 0o600)
		writeMode(t, filepath.Join(dir, FileName+".01"), []byte("NONCANON"), 0o600)

		if err := l.Info(EventCommandFinish, Fields{Operation: "install", Result: "ok"}); err != nil {
			t.Fatalf("rotation write: %v", err)
		}
		got3, err := os.ReadFile(filepath.Join(dir, FileName+".3"))
		if err != nil || string(got3) != "OLD2" {
			t.Fatalf(".2 did not shift numerically to .3: %q %v", got3, err)
		}
		got1, err := os.ReadFile(filepath.Join(dir, FileName+".1"))
		if err != nil || !bytes.Equal(got1, originalActive) {
			t.Fatalf("active did not shift to .1: %q %v", got1, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, FileName+".2")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf(".2 should be absent after shift: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(dir, FileName+".999")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf(".999 canonical excess not removed: %v", err)
		}
		if data, err := os.ReadFile(filepath.Join(dir, FileName+".01")); err != nil || string(data) != "NONCANON" {
			t.Fatalf("noncanonical .01 changed: %q %v", data, err)
		}
		readLines(t, filepath.Join(dir, FileName))
	})

	t.Run("age retention uses injected clock and ignores noncanonical", func(t *testing.T) {
		dir := testDir(t)
		old := time.Unix(1700000000, 0).UTC()
		l, err := New(Config{
			Dir:          dir,
			Now:          func() time.Time { return old.Add(2 * time.Hour) },
			AppVersion:   "1.0.0",
			Component:    ComponentCLI,
			InvocationID: "age-retention",
			Operational:  Rotation{MaxBytes: 8000, MaxFiles: 5, MaxAge: time.Hour},
		})
		if err != nil {
			t.Fatal(err)
		}
		expired := filepath.Join(dir, FileName+".1")
		writeMode(t, expired, []byte("EXPIRED"), 0o600)
		if err := os.Chtimes(expired, old, old); err != nil {
			t.Fatal(err)
		}
		noncanon := filepath.Join(dir, FileName+".01")
		writeMode(t, noncanon, []byte("KEEP"), 0o600)
		if err := os.Chtimes(noncanon, old, old); err != nil {
			t.Fatal(err)
		}
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err != nil {
			t.Fatalf("age retention write: %v", err)
		}
		if _, err := os.Lstat(expired); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expired canonical rotation not removed: %v", err)
		}
		if data, err := os.ReadFile(noncanon); err != nil || string(data) != "KEEP" {
			t.Fatalf("noncanonical expired entry removed: %q %v", data, err)
		}
	})

	t.Run("rotation target unsafe aborts before mutation", func(t *testing.T) {
		dir := testDir(t)
		l, err := New(Config{
			Dir:          dir,
			Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
			AppVersion:   "1.0.0",
			Component:    ComponentCLI,
			InvocationID: "unsafe-target",
			Operational:  Rotation{MaxBytes: 500, MaxFiles: 3, MaxAge: time.Hour},
		})
		if err != nil {
			t.Fatal(err)
		}
		active := filepath.Join(dir, FileName)
		valid := makeValidLine(t)
		writeMode(t, active, valid, 0o600)
		bad := filepath.Join(dir, FileName+".2")
		writeMode(t, bad, []byte("unsafe-mode"), 0o644)
		if err := l.Info(EventAppExit, Fields{Mode: "online"}); err == nil {
			t.Fatal("unsafe rotation target accepted")
		}
		after, err := os.ReadFile(active)
		if err != nil || !bytes.Equal(after, valid) {
			t.Fatalf("active modified despite unsafe target: %q %v", after, err)
		}
		if data, err := os.ReadFile(bad); err != nil || string(data) != "unsafe-mode" {
			t.Fatalf("unsafe target modified: %q %v", data, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, FileName+".1")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("rotation created .1 despite unsafe target: %v", err)
		}
	})
}

func TestHardeningTrailingRecordValidation(t *testing.T) {
	dirFor := func(t *testing.T) (*Logger, string) {
		t.Helper()
		dir := testDir(t)
		l, err := New(Config{
			Dir:          dir,
			Now:          fixedClock(time.Unix(1700000000, 0).UTC()),
			AppVersion:   "1.0.0",
			Component:    ComponentCLI,
			InvocationID: "trailing-test",
			Operational:  Rotation{MaxBytes: MaxOperationalBytes, MaxFiles: 5, MaxAge: MaxOperationalAge},
		})
		if err != nil {
			t.Fatal(err)
		}
		return l, dir
	}
	valid := makeValidLine(t)
	validStr := string(valid)
	validNoNL := strings.TrimSuffix(validStr, "\n")

	t.Run("valid tail continues sequence", func(t *testing.T) {
		l, dir := dirFor(t)
		active := filepath.Join(dir, FileName)
		seq5 := strings.Replace(validStr, `"seq":1`, `"seq":5`, 1)
		writeMode(t, active, []byte(seq5), 0o600)
		if err := l.Info(EventAppExit, Fields{Mode: "online"}); err != nil {
			t.Fatalf("append after valid tail: %v", err)
		}
		lines := readLines(t, active)
		if len(lines) != 2 {
			t.Fatalf("lines = %d", len(lines))
		}
		var first, second map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
			t.Fatal(err)
		}
		if first["seq"] != float64(5) || second["seq"] != float64(6) {
			t.Fatalf("seq values = %v, %v; want 5, 6", first["seq"], second["seq"])
		}
		for _, line := range lines {
			if _, err := validateStrictRecord([]byte(line + "\n")); err != nil {
				t.Fatalf("invalid emitted line: %v", err)
			}
		}
	})

	t.Run("earlier corrupt line is not rescanned", func(t *testing.T) {
		l, dir := dirFor(t)
		active := filepath.Join(dir, FileName)
		writeMode(t, active, []byte("not-json\n"+validStr), 0o600)
		if err := l.Info(EventAppExit, Fields{Mode: "online"}); err != nil {
			t.Fatalf("append after earlier corrupt line: %v", err)
		}
		data, err := os.ReadFile(active)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
		if len(lines) != 3 || lines[0] != "not-json" {
			t.Fatalf("unexpected lines: %q", lines)
		}
		if _, err := validateStrictRecord([]byte(lines[2] + "\n")); err != nil {
			t.Fatalf("new line invalid: %v", err)
		}
	})

	t.Run("empty active file starts at seq 1", func(t *testing.T) {
		l, dir := dirFor(t)
		active := filepath.Join(dir, FileName)
		writeMode(t, active, []byte{}, 0o600)
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err != nil {
			t.Fatalf("append to empty file: %v", err)
		}
		lines := readLines(t, active)
		if len(lines) != 1 {
			t.Fatalf("lines = %d", len(lines))
		}
		obj := decodeLine(t, lines[0])
		if obj["seq"] != float64(1) {
			t.Fatalf("seq = %v", obj["seq"])
		}
	})

	badCases := map[string][]byte{
		"missing newline": []byte(validNoNL),
		"blank line":      []byte("\n"),
		"invalid json":    []byte("not-json\n"),
		"leading space":   []byte(" " + validStr),
		"trailing data":   []byte(validNoNL + "x\n"),
		"internal space":  []byte(strings.Replace(validStr, `"seq":1`, `"seq": 1`, 1)),
		"duplicate key":   []byte(strings.Replace(validNoNL, `"event":"app.start"`, `"event":"app.start","event":"app.start"`, 1) + "\n"),
		"unknown field":   []byte(strings.Replace(validNoNL, `"redaction_version":"1"`, `"path":"/etc/pacman.conf","redaction_version":"1"`, 1) + "\n"),
		"invalid utf8":    []byte("{\"x\":\"\xff\"}\n"),
		"bom prefix":      append([]byte{0xEF, 0xBB, 0xBF}, []byte(validStr)...),
		"raw control":     []byte(strings.Replace(validStr, `"online"`, "\"on\x01line\"", 1)),
		"escaped control": []byte(strings.Replace(validStr, `"online"`, `"on\u0001line"`, 1)),
		"seq zero":        []byte(strings.Replace(validStr, `"seq":1`, `"seq":0`, 1)),
		"seq overflow":    []byte(strings.Replace(validStr, `"seq":1`, `"seq":18446744073709551615`, 1)),
		"unknown event":   []byte(strings.Replace(validStr, `"app.start"`, `"other.event"`, 1)),
		"bad level":       []byte(strings.Replace(validStr, `"INFO"`, `"TRACE"`, 1)),
		"bad timestamp":   []byte(strings.Replace(validStr, `"2023-11-14T22:13:20.000Z"`, `"2023-11-14T22:13:20.000+00:00"`, 1)),
		"too many attrs":  []byte(strings.Replace(validNoNL, `"redaction_version":"1"`, `"mode":"online","profile":"default","operation":"install","result":"ok","error_code":"x.y","duration_ms":1,"exit_code":0,"target_count":1,"requested":1,"resolved":1,"skipped":0,"source_kind":"aur","source_class":"user","source_id":"x","sandbox":"bwrap","backend":"pacman","redaction_version":"1"`, 1) + "\n"),
	}
	// Craft a 17-item target_names array on a valid transaction.start base.
	txBase := func() string {
		var buf bytes.Buffer
		w, err := New(Config{Writer: &buf, Now: fixedClock(time.Unix(1700000000, 0).UTC()), Component: ComponentCLI, InvocationID: "tx-array"})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Info(EventTransactionStart, Fields{Operation: "install", Backend: "pacman"}); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSuffix(buf.String(), "\n")
	}()
	var names []string
	for i := 0; i < 17; i++ {
		names = append(names, `"pkg-`+strings.Repeat("a", 1)+`"`)
	}
	array := `"target_names":[` + strings.Join(names, ",") + `]`
	badCases["too many target names"] = []byte(strings.Replace(txBase, `"redaction_version":"1"`, array+`,"redaction_version":"1"`, 1) + "\n")
	badCases["oversized trailing line"] = []byte(strings.Repeat("a", MaxRecordBytes+5) + "\n")

	for name, content := range badCases {
		t.Run("reject "+name, func(t *testing.T) {
			l, dir := dirFor(t)
			active := filepath.Join(dir, FileName)
			writeMode(t, active, content, 0o600)
			if err := l.Info(EventAppStart, Fields{Mode: "online"}); err == nil {
				t.Fatalf("corrupt trailing record accepted: %q", content)
			}
			after, err := os.ReadFile(active)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, content) {
				t.Fatalf("corrupt active file modified: got %q want %q", after, content)
			}
			if _, err := os.Lstat(filepath.Join(dir, FileName+".1")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("rotation created after trailing rejection: %v", err)
			}
		})
	}
}

func TestHardeningRetentionScanBound(t *testing.T) {
	t.Run("over limit fails before lock creation", func(t *testing.T) {
		dir := testDir(t)
		l := newFSLogger(t, dir, nil)
		for i := 0; i < MaxScanEntries+1; i++ {
			name := "u" + padDecimal(i)
			writeMode(t, filepath.Join(dir, name), []byte("x"), 0o600)
		}
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err == nil {
			t.Fatal("over-limit log directory accepted")
		}
		if _, err := os.Lstat(filepath.Join(dir, FileName+".lock")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("lock sidecar created despite scan limit: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(dir, FileName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("active log created despite scan limit: %v", err)
		}
	})

	t.Run("boundary count fails under lock and preserves sidecar", func(t *testing.T) {
		dir := testDir(t)
		l := newFSLogger(t, dir, nil)
		for i := 0; i < MaxScanEntries; i++ {
			writeMode(t, filepath.Join(dir, "u"+padDecimal(i)), []byte("x"), 0o600)
		}
		if err := l.Info(EventAppStart, Fields{Mode: "online"}); err == nil {
			t.Fatal("directory at limit accepted after lock sidecar creation pushed it over")
		}
		fi, err := os.Lstat(filepath.Join(dir, FileName+".lock"))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("created lock sidecar not preserved: %v %v", fi, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, FileName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("active log created despite under-lock scan limit: %v", err)
		}
	})
}

func padDecimal(v int) string {
	return string([]byte{
		byte('0' + (v/1000)%10),
		byte('0' + (v/100)%10),
		byte('0' + (v/10)%10),
		byte('0' + v%10),
	})
}

func TestHardeningLogDirEnvResolution(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
		err  bool
	}{
		{"absolute xdg wins", map[string]string{"XDG_STATE_HOME": "/s", "HOME": "/h"}, "/s/pscku/logs", false},
		{"relative xdg falls back", map[string]string{"XDG_STATE_HOME": "rel", "HOME": "/h"}, "/h/.local/state/pscku/logs", false},
		{"empty xdg falls back", map[string]string{"XDG_STATE_HOME": "", "HOME": "/h"}, "/h/.local/state/pscku/logs", false},
		{"relative home fails", map[string]string{"HOME": "rel"}, "", true},
		{"missing home fails", map[string]string{}, "", true},
		{"nil lookup fails", nil, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			var err error
			if tc.env == nil {
				got, err = LogDirFromEnv(nil)
			} else {
				got, err = LogDirFromEnv(func(k string) string { return tc.env[k] })
			}
			if tc.err {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
	// Resolution itself creates nothing.
	base := t.TempDir()
	env := map[string]string{"XDG_STATE_HOME": filepath.Join(base, "state-not-created")}
	got, err := LogDirFromEnv(func(k string) string { return env[k] })
	if err != nil || got == "" {
		t.Fatalf("resolve: %q %v", got, err)
	}
	if _, err := os.Lstat(filepath.Join(base, "state-not-created")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("resolution created state path: %v", err)
	}
}
