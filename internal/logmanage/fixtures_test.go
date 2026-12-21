package logmanage

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"pscku/internal/cache"
)

const (
	fixedTS  = "2026-12-20T15:04:05.123Z"
	fixedInv = "0123456789abcdef0123456789abcdef"
)

func mkdirPrivateT(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func makeLogsLayout(t *testing.T, present bool) (baseDir, psckuDir, logsDir string) {
	t.Helper()
	baseDir = t.TempDir()
	stateDir := filepath.Join(baseDir, "state")
	mkdirPrivateT(t, stateDir)
	psckuDir = filepath.Join(stateDir, "pscku")
	mkdirPrivateT(t, psckuDir)
	logsDir = filepath.Join(psckuDir, "logs")
	if present {
		mkdirPrivateT(t, logsDir)
	}
	return baseDir, psckuDir, logsDir
}

func currentUID() int { return os.Geteuid() }

func writeFileMode(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir parent %s: %v", path, err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func writeLog(t *testing.T, logsDir, name string, data []byte) {
	t.Helper()
	writeFileMode(t, filepath.Join(logsDir, name), data, 0o600)
}

func writeLock(t *testing.T, logsDir, name string) {
	t.Helper()
	writeFileMode(t, filepath.Join(logsDir, name), nil, 0o600)
}

func validRecord(event, eventFields string, seq int) string {
	common := fmt.Sprintf(
		`{"schema_version":"1","ts":%q,"level":"INFO","event":%q,"app_version":"0.4.0","component":"cli","invocation_id":%q,"seq":%d`,
		fixedTS, event, fixedInv, seq,
	)
	if eventFields != "" {
		return common + "," + eventFields + `,"redaction_version":"1"}` + "\n"
	}
	return common + `,"redaction_version":"1"}` + "\n"
}

func appStartLine(seq int) string {
	return validRecord("app.start", `"mode":"online","result":"success"`, seq)
}

type typeTreeEntry struct {
	Kind   string
	Mode   uint32
	Size   int64
	UID    uint32
	GID    uint32
	Nlink  uint64
	Digest string
	Target string
	Mtime  int64
}

func snapshotTree(t *testing.T, root string) map[string]typeTreeEntry {
	t.Helper()
	out := make(map[string]typeTreeEntry)
	record := func(rel, full string) {
		fi, err := os.Lstat(full)
		if err != nil {
			t.Fatalf("lstat %s: %v", full, err)
		}
		te := typeTreeEntry{Size: fi.Size(), Mtime: fi.ModTime().UnixNano()}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			te.Mode = st.Mode
			te.UID = st.Uid
			te.GID = st.Gid
			te.Nlink = uint64(st.Nlink)
		}
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			te.Kind = "symlink"
			target, _ := os.Readlink(full)
			te.Target = target
		case fi.IsDir():
			te.Kind = "dir"
		case fi.Mode().IsRegular():
			te.Kind = "file"
			data, rerr := os.ReadFile(full)
			if rerr != nil {
				te.Digest = "unreadable"
			} else {
				sum := sha256.Sum256(data)
				te.Digest = hex.EncodeToString(sum[:])
			}
		case fi.Mode()&os.ModeNamedPipe != 0:
			te.Kind = "fifo"
		default:
			te.Kind = "other"
		}
		out[rel] = te
	}
	fi, err := os.Lstat(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out
		}
		t.Fatalf("lstat root %s: %v", root, err)
	}
	_ = fi
	record(".", root)
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		record(filepath.ToSlash(rel), path)
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return out
}

func assertTreeEqual(t *testing.T, before, after map[string]typeTreeEntry) {
	t.Helper()
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("tree changed:\nbefore=%+v\nafter=%+v", before, after)
	}
}

type traceSink struct {
	mu    sync.Mutex
	calls []cache.FSCall
}

func (s *traceSink) add(c cache.FSCall) {
	s.mu.Lock()
	s.calls = append(s.calls, c)
	s.mu.Unlock()
}

func (s *traceSink) snapshot() []cache.FSCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]cache.FSCall, len(s.calls))
	copy(out, s.calls)
	return out
}

func (s *traceSink) ops() []string {
	calls := s.snapshot()
	out := make([]string, 0, len(calls))
	for _, c := range calls {
		out = append(out, c.Op)
	}
	return out
}

func tracedOps(base cache.FSOps) (cache.FSOps, *traceSink) {
	sink := &traceSink{}
	out := base
	prev := out.Trace
	out.Trace = func(c cache.FSCall) {
		if prev != nil {
			prev(c)
		}
		sink.add(c)
	}
	return out, sink
}

func assertNoAbsoluteTraceLabels(t *testing.T, calls []cache.FSCall) {
	t.Helper()
	for _, c := range calls {
		if strings.Contains(c.Dir, "/") || strings.Contains(c.Path, "/") {
			t.Fatalf("trace label contains absolute/relative separator: %+v", c)
		}
	}
}

func failOpenAt(base cache.FSOps, match func(name string, flags int) bool, err error, skip int) cache.FSOps {
	orig := base.OpenAt
	var mu sync.Mutex
	n := 0
	out := base
	out.OpenAt = func(dirfd int, name string, flags int, mode uint32) (int, error) {
		if match == nil || match(name, flags) {
			mu.Lock()
			n++
			cur := n
			mu.Unlock()
			if cur > skip {
				return -1, err
			}
		}
		if orig != nil {
			return orig(dirfd, name, flags, mode)
		}
		return -1, syscall.ENOSYS
	}
	return out
}

func failRead(base cache.FSOps, err error, skip int) cache.FSOps {
	orig := base.Read
	var mu sync.Mutex
	n := 0
	out := base
	out.Read = func(fd int, p []byte) (int, error) {
		mu.Lock()
		n++
		cur := n
		mu.Unlock()
		if cur > skip {
			return 0, err
		}
		if orig != nil {
			return orig(fd, p)
		}
		return 0, syscall.ENOSYS
	}
	return out
}

func failReadDirent(base cache.FSOps, err error, skip int) cache.FSOps {
	orig := base.ReadDirent
	var mu sync.Mutex
	n := 0
	out := base
	out.ReadDirent = func(fd int, buf []byte) (int, error) {
		mu.Lock()
		n++
		cur := n
		mu.Unlock()
		if cur > skip {
			return 0, err
		}
		if orig != nil {
			return orig(fd, buf)
		}
		return 0, syscall.ENOSYS
	}
	return out
}

func failLstat(base cache.FSOps, err error, skip int) cache.FSOps {
	orig := base.Lstat
	var mu sync.Mutex
	n := 0
	out := base
	out.Lstat = func(path string) (os.FileInfo, error) {
		mu.Lock()
		n++
		cur := n
		mu.Unlock()
		if cur > skip {
			return nil, err
		}
		if orig != nil {
			return orig(path)
		}
		return nil, syscall.ENOSYS
	}
	return out
}

func failUnlinkAt(base cache.FSOps, name string, err error, skip int) cache.FSOps {
	orig := base.UnlinkAt
	var mu sync.Mutex
	n := 0
	out := base
	out.UnlinkAt = func(dirfd int, actual string, flags int) error {
		if name == "" || actual == name {
			mu.Lock()
			n++
			cur := n
			mu.Unlock()
			if cur > skip {
				return err
			}
		}
		if orig != nil {
			return orig(dirfd, actual, flags)
		}
		return syscall.ENOSYS
	}
	return out
}

func failFsyncDir(base cache.FSOps, err error, skip int) cache.FSOps {
	orig := base.FsyncDir
	var mu sync.Mutex
	n := 0
	out := base
	out.FsyncDir = func(fd int) error {
		mu.Lock()
		n++
		cur := n
		mu.Unlock()
		if cur > skip {
			return err
		}
		if orig != nil {
			return orig(fd)
		}
		return syscall.ENOSYS
	}
	return out
}

func cancelOnUnlink(base cache.FSOps, cancel func(), afterSuccess int) cache.FSOps {
	orig := base.UnlinkAt
	var mu sync.Mutex
	n := 0
	out := base
	out.UnlinkAt = func(dirfd int, actual string, flags int) error {
		var err error
		if orig != nil {
			err = orig(dirfd, actual, flags)
		} else {
			err = syscall.ENOSYS
		}
		if err == nil {
			mu.Lock()
			n++
			cur := n
			mu.Unlock()
			if cur == afterSuccess {
				cancel()
			}
		}
		return err
	}
	return out
}

func afterUnlink(base cache.FSOps, name string, fn func()) cache.FSOps {
	orig := base.UnlinkAt
	var mu sync.Mutex
	done := false
	out := base
	out.UnlinkAt = func(dirfd int, actual string, flags int) error {
		var err error
		if orig != nil {
			err = orig(dirfd, actual, flags)
		} else {
			err = syscall.ENOSYS
		}
		if err == nil && actual == name {
			mu.Lock()
			first := !done
			done = true
			mu.Unlock()
			if first && fn != nil {
				fn()
			}
		}
		return err
	}
	return out
}

func failFlockAlways(base cache.FSOps, err error) cache.FSOps {
	out := base
	out.Flock = func(fd int, how int) error {
		if how&syscall.LOCK_UN != 0 {
			return nil
		}
		return err
	}
	return out
}

func installFakeLockClock() (func() time.Time, func()) {
	var mu sync.Mutex
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	origNow := nowFn
	origSleep := sleepFn
	nowFn = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	sleepFn = func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}
	restore := func() {
		nowFn = origNow
		sleepFn = origSleep
	}
	get := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	return get, restore
}

func makeFifo(t *testing.T, path string) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatalf("mkfifo %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod fifo %s: %v", path, err)
	}
}

func openDirFD(t *testing.T, path string) int {
	t.Helper()
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open dir %s: %v", path, err)
	}
	return fd
}
