package cache

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestFSOpsV04DefaultsAndZeroValueResolution(t *testing.T) {
	ops := DefaultFSOps()
	if ops.OpenAt == nil || ops.Write == nil || ops.Fchmod == nil || ops.Fstat == nil ||
		ops.Fsync == nil || ops.FsyncDir == nil || ops.Close == nil || ops.RenameAt == nil ||
		ops.UnlinkAt == nil || ops.Random == nil || ops.Read == nil || ops.ReadDirent == nil ||
		ops.Flock == nil || ops.Lstat == nil {
		t.Fatalf("DefaultFSOps has nil fields: %+v", ops)
	}
	if ops.Trace != nil {
		t.Fatalf("DefaultFSOps Trace is non-nil, want nil")
	}

	empty := &FSOps{}
	resolved := resolveFSOps(empty)
	if resolved.OpenAt == nil || resolved.Write == nil || resolved.Fchmod == nil || resolved.Fstat == nil ||
		resolved.Fsync == nil || resolved.FsyncDir == nil || resolved.Close == nil || resolved.RenameAt == nil ||
		resolved.UnlinkAt == nil || resolved.Random == nil || resolved.Read == nil || resolved.ReadDirent == nil ||
		resolved.Flock == nil || resolved.Lstat == nil {
		t.Fatalf("resolveFSOps(zero) has nil fields: %+v", resolved)
	}
	if resolved.Trace != nil {
		t.Fatalf("resolveFSOps(zero) Trace is non-nil, want nil")
	}
	if empty.OpenAt != nil || empty.Write != nil || empty.Fchmod != nil || empty.Fstat != nil ||
		empty.Fsync != nil || empty.FsyncDir != nil || empty.Close != nil || empty.RenameAt != nil ||
		empty.UnlinkAt != nil || empty.Random != nil || empty.Read != nil || empty.ReadDirent != nil ||
		empty.Flock != nil || empty.Lstat != nil {
		t.Fatalf("resolveFSOps mutated caller value: %+v", empty)
	}

	if got := resolveFSOps(nil); got.OpenAt == nil || got.Read == nil || got.ReadDirent == nil ||
		got.Flock == nil || got.Lstat == nil || got.Trace != nil {
		t.Fatalf("resolveFSOps(nil) did not return defaults: %+v", got)
	}
}

func TestFSOpsV04InjectionPreserved(t *testing.T) {
	injected := errors.New("injected failure")
	sentinel := errors.New("sentinel")
	var traceCalls []FSCall
	traceFn := func(c FSCall) { traceCalls = append(traceCalls, c) }

	in := &FSOps{
		Read: func(int, []byte) (int, error) {
			return 0, sentinel
		},
		ReadDirent: func(int, []byte) (int, error) {
			return 0, sentinel
		},
		Flock: func(int, int) error {
			return sentinel
		},
		Lstat: func(string) (os.FileInfo, error) {
			return nil, sentinel
		},
		Trace: traceFn,
	}
	resolved := resolveFSOps(in)
	if _, err := resolved.Read(0, nil); !errors.Is(err, sentinel) {
		t.Fatalf("resolved.Read err = %v, want sentinel", err)
	}
	if _, err := resolved.ReadDirent(0, nil); !errors.Is(err, sentinel) {
		t.Fatalf("resolved.ReadDirent err = %v, want sentinel", err)
	}
	if err := resolved.Flock(0, syscall.LOCK_EX); !errors.Is(err, sentinel) {
		t.Fatalf("resolved.Flock err = %v, want sentinel", err)
	}
	if _, err := resolved.Lstat("x"); !errors.Is(err, sentinel) {
		t.Fatalf("resolved.Lstat err = %v, want sentinel", err)
	}
	// Untouched fields still fall back to real implementations.
	if resolved.OpenAt == nil || resolved.Close == nil {
		t.Fatalf("unexpected fallback resolution for existing seams")
	}
	if resolved.Trace == nil {
		t.Fatalf("resolveFSOps dropped injected Trace")
	}

	resolved.Trace(FSCall{Op: "read", Err: injected})
	if len(traceCalls) != 1 || traceCalls[0].Op != "read" || !errors.Is(traceCalls[0].Err, injected) {
		t.Fatalf("trace calls = %+v, want one read call with injected error", traceCalls)
	}
}

func TestFSOpsV04DefaultImplementationsOperate(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "sample.txt")
	if err := os.WriteFile(file, []byte("pscku-log-line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ops := DefaultFSOps()

	info, err := ops.Lstat(file)
	if err != nil {
		t.Fatalf("Lstat(%q): %v", file, err)
	}
	if info.Name() != "sample.txt" || info.Size() != int64(len("pscku-log-line\n")) {
		t.Fatalf("Lstat returned unexpected info: name=%q size=%d", info.Name(), info.Size())
	}

	f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fd := int(f.Fd())

	if err := ops.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("Flock LOCK_EX: %v", err)
	}
	if err := ops.Flock(fd, syscall.LOCK_UN); err != nil {
		t.Fatalf("Flock LOCK_UN: %v", err)
	}

	buf := make([]byte, 64)
	n, err := ops.Read(fd, buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(buf[:n]) != "pscku-log-line\n" {
		t.Fatalf("Read = %q, want %q", string(buf[:n]), "pscku-log-line\n")
	}

	dir, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	direntBuf := make([]byte, 4096)
	dn, err := ops.ReadDirent(int(dir.Fd()), direntBuf)
	if err != nil {
		t.Fatalf("ReadDirent: %v", err)
	}
	if dn <= 0 {
		t.Fatalf("ReadDirent returned %d bytes, want > 0", dn)
	}
}

func TestFSOpsTracingDispatch(t *testing.T) {
	sentinel := errors.New("trace openat failure")
	var calls []FSCall
	ops := resolveFSOps(&FSOps{
		OpenAt: func(dirfd int, name string, flags int, mode uint32) (int, error) {
			return -1, sentinel
		},
		Write: func(fd int, p []byte) (int, error) {
			return len(p), sentinel
		},
		Trace: func(c FSCall) { calls = append(calls, c) },
	})
	tracer := &fsTracer{ops: ops}

	fd, err := tracer.openAt(5, "logs", "pscku.log", syscall.O_WRONLY|syscall.O_CREAT, 0o600)
	if fd != -1 || !errors.Is(err, sentinel) {
		t.Fatalf("openAt = (%d, %v), want (-1, sentinel)", fd, err)
	}
	if len(calls) != 1 {
		t.Fatalf("calls = %+v, want 1", calls)
	}
	if got := calls[0]; got.Op != "openat" || got.Dir != "logs" || got.Path != "pscku.log" ||
		got.Flags != syscall.O_WRONLY|syscall.O_CREAT || got.Mode != 0o600 || !errors.Is(got.Err, sentinel) {
		t.Fatalf("openat trace = %+v", got)
	}

	n, err := tracer.write(9, "logs", "pscku.log", []byte("abc"))
	if n != 3 || !errors.Is(err, sentinel) {
		t.Fatalf("write = (%d, %v), want (3, sentinel)", n, err)
	}
	if len(calls) != 2 {
		t.Fatalf("calls = %+v, want 2", calls)
	}
	if got := calls[1]; got.Op != "write" || got.Dir != "logs" || got.Path != "pscku.log" ||
		got.Size != 3 || !errors.Is(got.Err, sentinel) {
		t.Fatalf("write trace = %+v", got)
	}
}
