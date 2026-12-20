package externalsource

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAcquireReleaseSourceLockPersistent(t *testing.T) {
	base := t.TempDir()
	locksDir := filepath.Join(base, "sources", "locks")
	lock, err := AcquireSourceLock(context.Background(), locksDir, "example", 0)
	if err != nil {
		t.Fatalf("AcquireSourceLock error = %v", err)
	}
	if lock == nil {
		t.Fatal("AcquireSourceLock returned nil lock")
	}
	wantPath := filepath.Join(locksDir, "source-example.lock")
	if lock.Path() != wantPath {
		t.Fatalf("Path() = %q, want %q", lock.Path(), wantPath)
	}
	info, err := os.Lstat(wantPath)
	if err != nil {
		t.Fatalf("lstat lock file: %v", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("lock file mode = %v, want regular 0600", info.Mode())
	}
	dirInfo, err := os.Lstat(locksDir)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("locks dir mode = %04o, want 0700", dirInfo.Mode().Perm())
	}
	if err := lock.Release(); err != nil {
		t.Fatalf("Release error = %v", err)
	}
	if err := lock.Release(); err != nil {
		t.Fatalf("second Release error = %v", err)
	}
	if _, err := os.Lstat(wantPath); err != nil {
		t.Fatalf("lock file was removed after release: %v", err)
	}
	// Reacquiring the same persistent lock file succeeds after release.
	lock2, err := AcquireSourceLock(context.Background(), locksDir, "example", 0)
	if err != nil {
		t.Fatalf("reacquire error = %v", err)
	}
	if lock2.Path() != wantPath {
		t.Fatalf("reacquired path = %q", lock2.Path())
	}
	if err := lock2.Release(); err != nil {
		t.Fatalf("release2 error = %v", err)
	}
	var nilLock *SourceLock
	if nilLock.Release() != nil || nilLock.Path() != "" {
		t.Fatalf("nil lock methods failed")
	}
}

func TestSourceLockContentionBusy(t *testing.T) {
	locksDir := filepath.Join(t.TempDir(), "locks")
	first, err := AcquireSourceLock(context.Background(), locksDir, "example", 0)
	if err != nil {
		t.Fatalf("first acquire error = %v", err)
	}
	defer first.Release()

	lockPath := filepath.Join(locksDir, "source-example.lock")
	for _, wait := range []time.Duration{0, 25 * time.Millisecond} {
		start := time.Now()
		second, err := AcquireSourceLock(context.Background(), locksDir, "example", wait)
		if err == nil {
			_ = second.Release()
			t.Fatalf("second acquire with wait %v succeeded while held", wait)
		}
		if second != nil {
			t.Fatalf("second acquire returned non-nil lock with error")
		}
		if elapsed := time.Since(start); wait == 0 && elapsed > 500*time.Millisecond {
			t.Fatalf("wait=0 acquisition blocked for %v", elapsed)
		}
		if CodeOf(err) != CodeEnvironmentLockBusy {
			t.Fatalf("CodeOf(err) = %q, want %q (err=%v)", CodeOf(err), CodeEnvironmentLockBusy, err)
		}
		var ee *Error
		if !errors.As(err, &ee) || ee.Diagnostic != DiagnosticLockBusy || ee.Stage != StageLock {
			t.Fatalf("typed lock error mismatch: %#v", ee)
		}
		if _, statErr := os.Lstat(lockPath); statErr != nil {
			t.Fatalf("lock file vanished after busy failure: %v", statErr)
		}
	}

	if err := first.Release(); err != nil {
		t.Fatalf("first release error = %v", err)
	}
	// Release is idempotent and subsequent acquisition succeeds.
	if err := first.Release(); err != nil {
		t.Fatalf("first second release error = %v", err)
	}
	after, err := AcquireSourceLock(context.Background(), locksDir, "example", 100*time.Millisecond)
	if err != nil {
		t.Fatalf("acquire after release error = %v", err)
	}
	if err := after.Release(); err != nil {
		t.Fatalf("after release error = %v", err)
	}
	if _, err := os.Lstat(lockPath); err != nil {
		t.Fatalf("lock file unlinked: %v", err)
	}
}

func TestSourceLockWaitsAndSerializes(t *testing.T) {
	locksDir := filepath.Join(t.TempDir(), "locks")
	first, err := AcquireSourceLock(context.Background(), locksDir, "example", 0)
	if err != nil {
		t.Fatalf("first acquire error = %v", err)
	}
	type result struct {
		lock *SourceLock
		err  error
	}
	done := make(chan result, 1)
	go func() {
		l, err := AcquireSourceLock(context.Background(), locksDir, "example", 2*time.Second)
		done <- result{lock: l, err: err}
	}()
	select {
	case r := <-done:
		if r.lock != nil {
			_ = r.lock.Release()
		}
		t.Fatalf("second acquisition completed while first held: %v", r.err)
	case <-time.After(40 * time.Millisecond):
	}
	if err := first.Release(); err != nil {
		t.Fatalf("first release error = %v", err)
	}
	select {
	case r := <-done:
		if r.err != nil || r.lock == nil {
			t.Fatalf("waiting acquisition failed after release: lock=%v err=%v", r.lock, r.err)
		}
		if err := r.lock.Release(); err != nil {
			t.Fatalf("waiting release error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiting acquisition did not complete after release")
	}
}

func TestSourceLockContextCancellation(t *testing.T) {
	locksDir := filepath.Join(t.TempDir(), "locks")
	first, err := AcquireSourceLock(context.Background(), locksDir, "example", 0)
	if err != nil {
		t.Fatalf("first acquire error = %v", err)
	}
	defer first.Release()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		l, err := AcquireSourceLock(ctx, locksDir, "example", 5*time.Second)
		if l != nil {
			_ = l.Release()
		}
		done <- err
	}()
	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled acquisition succeeded")
		}
		if CodeOf(err) != CodeEnvironmentLockBusy {
			t.Fatalf("CodeOf(err) = %q, want %q", CodeOf(err), CodeEnvironmentLockBusy)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error does not wrap context.Canceled: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled acquisition did not return")
	}

	alreadyCanceled, cancel2 := context.WithCancel(context.Background())
	cancel2()
	l, err := AcquireSourceLock(alreadyCanceled, locksDir, "example", time.Second)
	if err == nil || l != nil {
		t.Fatalf("already canceled acquire = (%v, %v), want error", l, err)
	}
	if CodeOf(err) != CodeEnvironmentLockBusy || !errors.Is(err, context.Canceled) {
		t.Fatalf("already canceled error = %v", err)
	}
	if _, statErr := os.Lstat(filepath.Join(locksDir, "source-example.lock")); statErr != nil {
		t.Fatalf("lock file vanished: %v", statErr)
	}
}

func TestSourceLockRejectsUnsafeInputs(t *testing.T) {
	base := t.TempDir()
	locksDir := filepath.Join(base, "locks")

	for _, badID := range []string{"", "Upper", "official", "../escape", "a/b", "a b"} {
		if l, err := AcquireSourceLock(context.Background(), locksDir, badID, 0); err == nil || l != nil {
			t.Fatalf("invalid source id %q accepted: (%v, %v)", badID, l, err)
		}
	}
	for _, badDir := range []string{"", "relative/locks", "/", "/a/../b", "/a\x00b"} {
		if l, err := AcquireSourceLock(context.Background(), badDir, "example", 0); err == nil || l != nil {
			t.Fatalf("invalid locks dir %q accepted: (%v, %v)", badDir, l, err)
		}
	}

	// Symlinked lock file is refused and never followed or unlinked.
	if err := os.MkdirAll(locksDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locksDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(base, "target")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(locksDir, "source-example.lock")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatal(err)
	}
	l, err := AcquireSourceLock(context.Background(), locksDir, "example", 0)
	if err == nil || l != nil {
		t.Fatalf("symlink lock accepted: (%v, %v)", l, err)
	}
	if CodeOf(err) != CodeIOError {
		t.Fatalf("CodeOf(symlink lock err) = %q, want %q", CodeOf(err), CodeIOError)
	}
	info, lerr := os.Lstat(linkPath)
	if lerr != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink lock was changed: %v, %v", info, lerr)
	}
	got, rerr := os.ReadFile(target)
	if rerr != nil || string(got) != "keep" {
		t.Fatalf("symlink target modified: %q, %v", got, rerr)
	}

	// Existing regular lock file with loose mode is tightened to 0600.
	if err := os.Remove(linkPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(linkPath, nil, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(linkPath, 0o666); err != nil {
		t.Fatal(err)
	}
	l, err = AcquireSourceLock(context.Background(), locksDir, "example", 0)
	if err != nil {
		t.Fatalf("loose-mode existing lock rejected: %v", err)
	}
	info, err = os.Lstat(linkPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("lock mode not tightened: %v, %v", info, err)
	}
	if err := l.Release(); err != nil {
		t.Fatalf("release error = %v", err)
	}
	if _, err := os.Lstat(linkPath); err != nil {
		t.Fatalf("lock file unlinked: %v", err)
	}
}
