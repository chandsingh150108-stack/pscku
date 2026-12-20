package aurreview

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

var (
	storeCommitA = strings.Repeat("1", 40)
	storeCommitB = strings.Repeat("2", 40)
	storeCommitC = strings.Repeat("3", 40)
	storeCommitD = strings.Repeat("4", 40)
	storeSHA1    = strings.Repeat("a", 64)
	storeSHA2    = strings.Repeat("b", 64)
)

const (
	storeTime1 = "2026-01-01T00:00:00Z"
	storeTime2 = "2026-01-02T00:00:00Z"
	storeTime3 = "2026-01-03T00:00:00Z"
)

func storeApproval(pkgbase, commit, created, sha string, extra ...File) *Approval {
	files := []File{
		{Path: "PKGBUILD", Mode: ModeRegular, SHA256: sha},
	}
	files = append(files, extra...)
	return &Approval{
		Schema:    SchemaApprovalV1,
		Pkgbase:   pkgbase,
		Commit:    commit,
		Files:     files,
		CreatedAt: created,
	}
}

func storeMkdir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state", "v1", "approvals")
	return dir
}

func storeEnsureDir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("MkdirAll(%q): %v", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("Chmod(%q): %v", dir, err)
	}
}

func storeWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("WriteFile(%q): %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("Chmod(%q): %v", path, err)
	}
}

func storeMarshal(t *testing.T, a *Approval) []byte {
	t.Helper()
	data, err := MarshalApproval(a)
	if err != nil {
		t.Fatalf("MarshalApproval: %v", err)
	}
	return data
}

func storeAbsent(t *testing.T, err error, code string) *StoreError {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error code %q, got nil", code)
	}
	var se *StoreError
	if !errors.As(err, &se) {
		t.Fatalf("error %T %v is not *StoreError", err, err)
	}
	if se.Code != code {
		t.Fatalf("StoreError.Code = %q, want %q (reason %q)", se.Code, code, se.Reason)
	}
	if len(se.Reason) > maxStoreReasonBytes {
		t.Fatalf("StoreError.Reason length %d exceeds bound %d", len(se.Reason), maxStoreReasonBytes)
	}
	if se.Reason == "" {
		t.Fatalf("StoreError.Reason is empty")
	}
	return se
}

func storeCheckDirFiles(t *testing.T, dir string, want map[string]bool) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	for _, entry := range entries {
		if !want[entry.Name()] {
			t.Fatalf("unexpected leftover entry %q in %q", entry.Name(), dir)
		}
	}
}

func storeCountMatching(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	count := 0
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp.") {
			t.Fatalf("leftover temp file %q", entry.Name())
		}
		if isApprovalRecordName(entry.Name()) {
			count++
		}
	}
	return count
}

func TestStoreSaveLoadRoundTripAndPermissions(t *testing.T) {
	dir := storeMkdir(t)
	store := NewStore(dir, func() time.Time { return time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC) })
	a := storeApproval("example", storeCommitA, storeTime1, storeSHA1)
	stored, err := store.Save(context.Background(), a)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if stored.CreatedAt != storeTime1 {
		t.Fatalf("stored CreatedAt = %q, want %q", stored.CreatedAt, storeTime1)
	}
	if a.CreatedAt != storeTime1 {
		t.Fatalf("Save mutated caller approval CreatedAt = %q", a.CreatedAt)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatalf("Lstat dir: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("approvals dir mode = %04o, want 0700", info.Mode().Perm())
	}
	key := ApprovalKey("example", storeCommitA)
	target := filepath.Join(dir, key+".json")
	lock := filepath.Join(dir, key+".json.lock")
	finfo, err := os.Lstat(target)
	if err != nil {
		t.Fatalf("Lstat target: %v", err)
	}
	if finfo.Mode().Perm() != 0o600 || !finfo.Mode().IsRegular() {
		t.Fatalf("record mode = %v, want regular 0600", finfo.Mode())
	}
	linfo, err := os.Lstat(lock)
	if err != nil {
		t.Fatalf("Lstat lock: %v", err)
	}
	if linfo.Mode().Perm() != 0o600 || !linfo.Mode().IsRegular() {
		t.Fatalf("lock mode = %v, want regular 0600", linfo.Mode())
	}
	storeCheckDirFiles(t, dir, map[string]bool{key + ".json": true, key + ".json.lock": true})
	if count := storeCountMatching(t, dir); count != 1 {
		t.Fatalf("matching record count = %d, want 1", count)
	}

	loaded, found, err := store.Load(context.Background(), "example", storeCommitA)
	if err != nil || !found || loaded == nil {
		t.Fatalf("Load = (%v, %v, %v), want approval", loaded, found, err)
	}
	if loaded.Pkgbase != a.Pkgbase || loaded.Commit != a.Commit || loaded.CreatedAt != a.CreatedAt ||
		len(loaded.Files) != len(a.Files) || loaded.Files[0] != a.Files[0] {
		t.Fatalf("loaded approval = %+v, want %+v", loaded, a)
	}

	// A different exact commit has no record.
	other, found, err := store.Load(context.Background(), "example", storeCommitB)
	if err != nil || found || other != nil {
		t.Fatalf("Load other = (%v, %v, %v), want (nil,false,nil)", other, found, err)
	}
}

func TestStoreSaveStampsEmptyCreatedAtFromNow(t *testing.T) {
	dir := storeMkdir(t)
	fixed := time.Date(2026, 7, 8, 9, 10, 11, 123456789, time.UTC)
	store := NewStore(dir, func() time.Time { return fixed })
	a := storeApproval("example", storeCommitA, "", storeSHA1)
	stored, err := store.Save(context.Background(), a)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	want := fixed.Format(time.RFC3339Nano)
	if stored.CreatedAt != want {
		t.Fatalf("stored CreatedAt = %q, want %q", stored.CreatedAt, want)
	}
	loaded, found, err := store.Load(context.Background(), "example", storeCommitA)
	if err != nil || !found || loaded.CreatedAt != want {
		t.Fatalf("Load = (%+v, %v, %v), want CreatedAt %q", loaded, found, err, want)
	}
}

func TestStoreSaveIdempotentPreservesCreatedAt(t *testing.T) {
	dir := storeMkdir(t)
	now := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	store := NewStore(dir, func() time.Time { return now })
	first := storeApproval("example", storeCommitA, storeTime1, storeSHA1)
	saved1, err := store.Save(context.Background(), first)
	if err != nil {
		t.Fatalf("first Save: %v", err)
	}
	if saved1.CreatedAt != storeTime1 {
		t.Fatalf("first CreatedAt = %q", saved1.CreatedAt)
	}
	key := ApprovalKey("example", storeCommitA)
	target := filepath.Join(dir, key+".json")
	before, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	now = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	second := storeApproval("example", storeCommitA, storeTime3, storeSHA1)
	saved2, err := store.Save(context.Background(), second)
	if err != nil {
		t.Fatalf("second Save: %v", err)
	}
	if saved2.CreatedAt != storeTime1 {
		t.Fatalf("idempotent Save CreatedAt = %q, want original %q", saved2.CreatedAt, storeTime1)
	}
	after, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile after: %v", err)
	}
	if string(after) != string(before) {
		t.Fatalf("idempotent Save rewrote record bytes:\nbefore=%s\nafter=%s", before, after)
	}
	storeCheckDirFiles(t, dir, map[string]bool{key + ".json": true, key + ".json.lock": true})
}

func TestStoreSaveFailsClosedOnDifferingExisting(t *testing.T) {
	dir := storeMkdir(t)
	store := NewStore(dir, nil)
	if _, err := store.Save(context.Background(), storeApproval("example", storeCommitA, storeTime1, storeSHA1)); err != nil {
		t.Fatalf("initial Save: %v", err)
	}
	key := ApprovalKey("example", storeCommitA)
	target := filepath.Join(dir, key+".json")
	before, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	cases := []struct {
		name string
		a    *Approval
	}{
		{
			name: "changed hash",
			a:    storeApproval("example", storeCommitA, storeTime2, storeSHA2),
		},
		{
			name: "added file",
			a: storeApproval("example", storeCommitA, storeTime1, storeSHA1,
				File{Path: "extra.txt", Mode: ModeRegular, SHA256: storeSHA2}),
		},
		{
			name: "changed mode",
			a: &Approval{
				Schema:    SchemaApprovalV1,
				Pkgbase:   "example",
				Commit:    storeCommitA,
				Files:     []File{{Path: "PKGBUILD", Mode: ModeExecutable, SHA256: storeSHA1}},
				CreatedAt: storeTime1,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := store.Save(context.Background(), tc.a)
			if got != nil {
				t.Fatalf("Save returned approval %+v on failure", got)
			}
			se := storeAbsent(t, err, "verification.failed")
			if se.Diagnostic != DiagnosticInvalidApproval {
				t.Fatalf("Diagnostic = %q, want %q", se.Diagnostic, DiagnosticInvalidApproval)
			}
			if !errors.Is(err, ErrInvalidApproval) {
				t.Fatalf("error %v does not wrap ErrInvalidApproval", err)
			}
			after, readErr := os.ReadFile(target)
			if readErr != nil {
				t.Fatalf("ReadFile: %v", readErr)
			}
			if string(after) != string(before) {
				t.Fatalf("record was overwritten on differing Save")
			}
		})
	}
	storeCheckDirFiles(t, dir, map[string]bool{key + ".json": true, key + ".json.lock": true})
}

func TestStoreSaveFailsClosedOnUnsafeOrCorruptExisting(t *testing.T) {
	setup := func(t *testing.T, store *Store) (string, string, string) {
		t.Helper()
		dir := storeMkdir(t)
		store.ApprovalsDir = dir
		storeEnsureDir(t, dir)
		key := ApprovalKey("example", storeCommitA)
		return dir, key, filepath.Join(dir, key+".json")
	}
	candidate := storeApproval("example", storeCommitA, storeTime1, storeSHA1)

	t.Run("corrupt record", func(t *testing.T) {
		var store Store
		dir, key, target := setup(t, &store)
		storeWriteFile(t, target, []byte("{not-json"), 0o600)
		if _, err := store.Save(context.Background(), candidate); err == nil {
			t.Fatal("Save succeeded over corrupt existing record")
		} else {
			se := storeAbsent(t, err, "verification.failed")
			if se.Diagnostic != DiagnosticInvalidApproval {
				t.Fatalf("Diagnostic = %q", se.Diagnostic)
			}
		}
		data, err := os.ReadFile(target)
		if err != nil || string(data) != "{not-json" {
			t.Fatalf("corrupt record changed: %q, %v", data, err)
		}
		storeCheckDirFiles(t, dir, map[string]bool{key + ".json": true, key + ".json.lock": true})
	})

	t.Run("wrong mode record", func(t *testing.T) {
		var store Store
		dir, key, target := setup(t, &store)
		storeWriteFile(t, target, storeMarshal(t, candidate), 0o644)
		if _, err := store.Save(context.Background(), candidate); err == nil {
			t.Fatal("Save succeeded over wrong-mode existing record")
		} else {
			storeAbsent(t, err, "verification.failed")
		}
		info, err := os.Lstat(target)
		if err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("record mode changed: %v, %v", info, err)
		}
		storeCheckDirFiles(t, dir, map[string]bool{key + ".json": true, key + ".json.lock": true})
	})

	t.Run("symlink record", func(t *testing.T) {
		var store Store
		dir, key, target := setup(t, &store)
		realDir := t.TempDir()
		realTarget := filepath.Join(realDir, "record.json")
		storeWriteFile(t, realTarget, storeMarshal(t, candidate), 0o600)
		if err := os.Symlink(realTarget, target); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		if _, err := store.Save(context.Background(), candidate); err == nil {
			t.Fatal("Save succeeded over symlink existing record")
		} else {
			storeAbsent(t, err, "verification.failed")
		}
		info, err := os.Lstat(target)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("symlink was replaced: %v, %v", info, err)
		}
		storeCheckDirFiles(t, dir, map[string]bool{key + ".json": true, key + ".json.lock": true})
	})

	t.Run("hardlinked record", func(t *testing.T) {
		var store Store
		dir, key, target := setup(t, &store)
		storeWriteFile(t, target, storeMarshal(t, candidate), 0o600)
		other := filepath.Join(t.TempDir(), "hardlink.json")
		if err := os.Link(target, other); err != nil {
			t.Fatalf("Link: %v", err)
		}
		if _, err := store.Save(context.Background(), candidate); err == nil {
			t.Fatal("Save succeeded over hardlinked existing record")
		} else {
			storeAbsent(t, err, "verification.failed")
		}
		storeCheckDirFiles(t, dir, map[string]bool{key + ".json": true, key + ".json.lock": true})
	})
}

func TestStoreSaveLockContentionAndCancellation(t *testing.T) {
	dir := storeMkdir(t)
	store := NewStore(dir, nil)
	storeEnsureDir(t, dir)
	key := ApprovalKey("example", storeCommitA)
	lockPath := filepath.Join(dir, key+".json.lock")
	lockFile, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		t.Fatalf("open lock: %v", err)
	}
	if err := lockFile.Chmod(0o600); err != nil {
		t.Fatalf("chmod lock: %v", err)
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lockFile.Close()
		t.Fatalf("flock test holder: %v", err)
	}
	holderOpen := true
	releaseHolder := func() {
		if !holderOpen {
			return
		}
		holderOpen = false
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
	}
	defer releaseHolder()

	target := filepath.Join(dir, key+".json")
	a := storeApproval("example", storeCommitA, storeTime1, storeSHA1)

	// Context deadline ends the bounded wait promptly with lock_busy.
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	start := time.Now()
	got, err := store.Save(ctx, a)
	elapsed := time.Since(start)
	if got != nil {
		t.Fatalf("Save returned approval while lock contended: %+v", got)
	}
	se := storeAbsent(t, err, "environment.lock_busy")
	if se.Diagnostic != "" {
		t.Fatalf("lock_busy Diagnostic = %q, want empty", se.Diagnostic)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lock_busy error %v does not wrap context.DeadlineExceeded", err)
	}
	if elapsed > time.Second {
		t.Fatalf("Save waited %s, want bounded cancellation under 1s", elapsed)
	}
	if _, statErr := os.Lstat(target); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("target exists while lock contended: %v", statErr)
	}
	storeCheckDirFiles(t, dir, map[string]bool{key + ".json.lock": true})

	// A pre-canceled context fails with lock_busy too.
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := store.Save(canceledCtx, a); err == nil {
		t.Fatal("Save with canceled context succeeded")
	} else {
		storeAbsent(t, err, "environment.lock_busy")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error %v does not wrap context.Canceled", err)
		}
	}

	// A waiting Save succeeds after the holder releases the lock.
	done := make(chan struct{})
	go func() {
		time.Sleep(40 * time.Millisecond)
		releaseHolder()
		close(done)
	}()
	waited, err := store.Save(context.Background(), a)
	<-done
	if err != nil {
		t.Fatalf("Save after release: %v", err)
	}
	if waited == nil || waited.CreatedAt != storeTime1 {
		t.Fatalf("Save after release returned %+v", waited)
	}
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("persistent lock file was removed: %v", err)
	}
	storeCheckDirFiles(t, dir, map[string]bool{key + ".json": true, key + ".json.lock": true})
}

func TestStoreLoadMissingAndInvalid(t *testing.T) {
	t.Run("missing directory", func(t *testing.T) {
		store := NewStore(filepath.Join(t.TempDir(), "absent"), nil)
		a, found, err := store.Load(context.Background(), "example", storeCommitA)
		if err != nil || found || a != nil {
			t.Fatalf("Load missing dir = (%v,%v,%v), want (nil,false,nil)", a, found, err)
		}
		scan, err := store.FindPrior(context.Background(), "example")
		if err != nil || scan.Approval != nil || len(scan.Warnings) != 0 {
			t.Fatalf("FindPrior missing dir = (%+v,%v), want empty", scan, err)
		}
	})

	t.Run("missing record", func(t *testing.T) {
		dir := storeMkdir(t)
		storeEnsureDir(t, dir)
		store := NewStore(dir, nil)
		a, found, err := store.Load(context.Background(), "example", storeCommitA)
		if err != nil || found || a != nil {
			t.Fatalf("Load missing record = (%v,%v,%v), want (nil,false,nil)", a, found, err)
		}
	})

	t.Run("corrupt record", func(t *testing.T) {
		dir := storeMkdir(t)
		storeEnsureDir(t, dir)
		store := NewStore(dir, nil)
		key := ApprovalKey("example", storeCommitA)
		storeWriteFile(t, filepath.Join(dir, key+".json"), []byte("{}"), 0o600)
		a, found, err := store.Load(context.Background(), "example", storeCommitA)
		if a != nil || found {
			t.Fatalf("Load corrupt = (%v,%v), want nil,false", a, found)
		}
		se := storeAbsent(t, err, "verification.failed")
		if se.Diagnostic != DiagnosticInvalidApproval {
			t.Fatalf("Diagnostic = %q", se.Diagnostic)
		}
		if !errors.Is(err, ErrInvalidApproval) {
			t.Fatalf("error %v does not wrap ErrInvalidApproval", err)
		}
	})

	t.Run("corrupt reason bounded", func(t *testing.T) {
		dir := storeMkdir(t)
		storeEnsureDir(t, dir)
		store := NewStore(dir, nil)
		key := ApprovalKey("example", storeCommitA)
		payload := []byte(`{"schema":"` + strings.Repeat("x", 5000) + `"}`)
		storeWriteFile(t, filepath.Join(dir, key+".json"), payload, 0o600)
		_, _, err := store.Load(context.Background(), "example", storeCommitA)
		se := storeAbsent(t, err, "verification.failed")
		if len(se.Reason) > maxStoreReasonBytes {
			t.Fatalf("reason len = %d", len(se.Reason))
		}
	})

	t.Run("wrong key record", func(t *testing.T) {
		dir := storeMkdir(t)
		storeEnsureDir(t, dir)
		store := NewStore(dir, nil)
		// Place a valid record for commit B under commit A's filename key.
		aForB := storeApproval("example", storeCommitB, storeTime1, storeSHA1)
		keyA := ApprovalKey("example", storeCommitA)
		storeWriteFile(t, filepath.Join(dir, keyA+".json"), storeMarshal(t, aForB), 0o600)
		a, found, err := store.Load(context.Background(), "example", storeCommitA)
		if a != nil || found {
			t.Fatalf("Load wrong-key = (%v,%v), want nil,false", a, found)
		}
		storeAbsent(t, err, "verification.failed")
	})

	t.Run("wrong mode record", func(t *testing.T) {
		dir := storeMkdir(t)
		storeEnsureDir(t, dir)
		store := NewStore(dir, nil)
		key := ApprovalKey("example", storeCommitA)
		valid := storeApproval("example", storeCommitA, storeTime1, storeSHA1)
		storeWriteFile(t, filepath.Join(dir, key+".json"), storeMarshal(t, valid), 0o644)
		a, found, err := store.Load(context.Background(), "example", storeCommitA)
		if a != nil || found {
			t.Fatalf("Load wrong-mode = (%v,%v), want nil,false", a, found)
		}
		storeAbsent(t, err, "verification.failed")
	})

	t.Run("symlink record", func(t *testing.T) {
		dir := storeMkdir(t)
		storeEnsureDir(t, dir)
		store := NewStore(dir, nil)
		key := ApprovalKey("example", storeCommitA)
		valid := storeApproval("example", storeCommitA, storeTime1, storeSHA1)
		realDir := t.TempDir()
		realTarget := filepath.Join(realDir, "record.json")
		storeWriteFile(t, realTarget, storeMarshal(t, valid), 0o600)
		if err := os.Symlink(realTarget, filepath.Join(dir, key+".json")); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		a, found, err := store.Load(context.Background(), "example", storeCommitA)
		if a != nil || found {
			t.Fatalf("Load symlink = (%v,%v), want nil,false", a, found)
		}
		storeAbsent(t, err, "verification.failed")
	})

	t.Run("hardlinked record", func(t *testing.T) {
		dir := storeMkdir(t)
		storeEnsureDir(t, dir)
		store := NewStore(dir, nil)
		key := ApprovalKey("example", storeCommitA)
		target := filepath.Join(dir, key+".json")
		valid := storeApproval("example", storeCommitA, storeTime1, storeSHA1)
		storeWriteFile(t, target, storeMarshal(t, valid), 0o600)
		if err := os.Link(target, filepath.Join(t.TempDir(), "link.json")); err != nil {
			t.Fatalf("Link: %v", err)
		}
		a, found, err := store.Load(context.Background(), "example", storeCommitA)
		if a != nil || found {
			t.Fatalf("Load hardlink = (%v,%v), want nil,false", a, found)
		}
		storeAbsent(t, err, "verification.failed")
	})

	t.Run("invalid arguments", func(t *testing.T) {
		store := NewStore(storeMkdir(t), nil)
		if _, _, err := store.Load(context.Background(), "example", "short"); err == nil {
			t.Fatal("Load accepted abbreviated commit")
		} else {
			storeAbsent(t, err, "verification.failed")
		}
		if _, _, err := store.Load(context.Background(), "", storeCommitA); err == nil {
			t.Fatal("Load accepted empty pkgbase")
		} else {
			storeAbsent(t, err, "verification.failed")
		}
	})

	t.Run("unsafe approvals directory", func(t *testing.T) {
		base := t.TempDir()
		store := NewStore(filepath.Join(base, "loose"), nil)
		storeEnsureDir(t, store.ApprovalsDir)
		if err := os.Chmod(store.ApprovalsDir, 0o755); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		_, _, err := store.Load(context.Background(), "example", storeCommitA)
		storeAbsent(t, err, "environment.state_unavailable")

		realDir := filepath.Join(base, "real")
		storeEnsureDir(t, realDir)
		linkDir := filepath.Join(base, "link")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		linkStore := NewStore(linkDir, nil)
		_, _, err = linkStore.Load(context.Background(), "example", storeCommitA)
		storeAbsent(t, err, "environment.state_unavailable")

		fileDir := filepath.Join(base, "notdir")
		storeWriteFile(t, fileDir, []byte("x"), 0o600)
		_, _, err = NewStore(fileDir, nil).Load(context.Background(), "example", storeCommitA)
		storeAbsent(t, err, "environment.state_unavailable")

		saved, err := NewStore(linkDir, nil).Save(context.Background(), storeApproval("example", storeCommitA, storeTime1, storeSHA1))
		if saved != nil {
			t.Fatalf("Save unsafe dir returned %+v", saved)
		}
		storeAbsent(t, err, "environment.state_unavailable")
	})
}

func TestStoreFindPriorOrderingTieAndWarnings(t *testing.T) {
	dir := storeMkdir(t)
	store := NewStore(dir, nil)
	ctx := context.Background()

	// Commit A oldest, B and C tied latest; tie resolves to greatest commit
	// byte order (C). Unrelated pkgbase has an even later timestamp.
	a := storeApproval("example", storeCommitA, storeTime1, storeSHA1)
	b := storeApproval("example", storeCommitB, storeTime3, storeSHA1)
	c := storeApproval("example", storeCommitC, storeTime3, storeSHA1)
	unrelated := storeApproval("other", storeCommitD, "2027-01-01T00:00:00Z", storeSHA1)
	for _, rec := range []*Approval{a, b, c, unrelated} {
		if _, err := store.Save(ctx, rec); err != nil {
			t.Fatalf("Save %s: %v", rec.Commit, err)
		}
	}
	// Ignored names: temp file, lock file, non-hex name, wrong suffix.
	storeWriteFile(t, filepath.Join(dir, ".not-a-record.tmp"), []byte("x"), 0o600)
	storeWriteFile(t, filepath.Join(dir, strings.Repeat("f", 64)+".json.lock"), []byte("x"), 0o600)
	storeWriteFile(t, filepath.Join(dir, "notakey.json"), []byte("{"), 0o600)
	storeWriteFile(t, filepath.Join(dir, strings.Repeat("a", 63)+".json"), []byte("{"), 0o600)

	scan, err := store.FindPrior(ctx, "example")
	if err != nil {
		t.Fatalf("FindPrior: %v", err)
	}
	if scan.Approval == nil || scan.Approval.Commit != storeCommitC {
		t.Fatalf("FindPrior approval = %+v, want commit C", scan.Approval)
	}
	if len(scan.Warnings) != 0 {
		t.Fatalf("FindPrior warnings = %+v, want none", scan.Warnings)
	}

	// Corrupt, unsafe, and key-mismatched matching records warn and are skipped.
	corruptName := strings.Repeat("d", 64) + ".json"
	storeWriteFile(t, filepath.Join(dir, corruptName), []byte("{broken"), 0o600)
	wrongModeName := strings.Repeat("e", 64) + ".json"
	storeWriteFile(t, filepath.Join(dir, wrongModeName),
		storeMarshal(t, storeApproval("example", storeCommitD, "2028-01-01T00:00:00Z", storeSHA1)), 0o644)
	symlinkName := strings.Repeat("c", 64) + ".json"
	realTarget := filepath.Join(t.TempDir(), "real.json")
	storeWriteFile(t, realTarget, storeMarshal(t, storeApproval("example", storeCommitD, "2028-01-01T00:00:00Z", storeSHA1)), 0o600)
	if err := os.Symlink(realTarget, filepath.Join(dir, symlinkName)); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	mismatchName := strings.Repeat("b", 64) + ".json"
	storeWriteFile(t, filepath.Join(dir, mismatchName),
		storeMarshal(t, storeApproval("example", storeCommitD, "2028-01-01T00:00:00Z", storeSHA1)), 0o600)

	scan, err = store.FindPrior(ctx, "example")
	if err != nil {
		t.Fatalf("FindPrior with corrupt: %v", err)
	}
	if scan.Approval == nil || scan.Approval.Commit != storeCommitC {
		t.Fatalf("FindPrior with corrupt approval = %+v, want commit C", scan.Approval)
	}
	if len(scan.Warnings) != 4 {
		t.Fatalf("FindPrior warnings = %+v, want 4", scan.Warnings)
	}
	for _, w := range scan.Warnings {
		if w.Code != ScanWarningApprovalCorrupt {
			t.Fatalf("warning code = %q, want %q", w.Code, ScanWarningApprovalCorrupt)
		}
		if w.Message == "" || len(w.Message) > maxStoreReasonBytes {
			t.Fatalf("warning message not bounded/nonempty: len=%d", len(w.Message))
		}
	}

	// No valid matching records: nil approval with warnings only.
	for _, rec := range []*Approval{a, b, c, unrelated} {
		key := ApprovalKey(rec.Pkgbase, rec.Commit)
		if err := os.Remove(filepath.Join(dir, key+".json")); err != nil {
			t.Fatalf("Remove record: %v", err)
		}
	}
	scan, err = store.FindPrior(ctx, "example")
	if err != nil {
		t.Fatalf("FindPrior corrupt only: %v", err)
	}
	if scan.Approval != nil {
		t.Fatalf("FindPrior corrupt-only approval = %+v, want nil", scan.Approval)
	}
	if len(scan.Warnings) != 4 {
		t.Fatalf("FindPrior corrupt-only warnings = %+v, want 4", scan.Warnings)
	}
}

func TestStoreFindPriorIgnoresOtherCommitsTieBreak(t *testing.T) {
	// Explicit tie test with only two records sharing created_at.
	dir := storeMkdir(t)
	store := NewStore(dir, nil)
	ctx := context.Background()
	if _, err := store.Save(ctx, storeApproval("tiepkg", storeCommitC, storeTime2, storeSHA1)); err != nil {
		t.Fatalf("Save C: %v", err)
	}
	if _, err := store.Save(ctx, storeApproval("tiepkg", storeCommitB, storeTime2, storeSHA1)); err != nil {
		t.Fatalf("Save B: %v", err)
	}
	scan, err := store.FindPrior(ctx, "tiepkg")
	if err != nil {
		t.Fatalf("FindPrior: %v", err)
	}
	if scan.Approval == nil || scan.Approval.Commit != storeCommitC {
		t.Fatalf("tie approval = %+v, want greatest commit C", scan.Approval)
	}
	// A newer timestamp on lower commit wins over timestamp order first.
	if _, err := store.Save(ctx, storeApproval("tiepkg", storeCommitA, storeTime3, storeSHA1)); err != nil {
		t.Fatalf("Save A: %v", err)
	}
	scan, err = store.FindPrior(ctx, "tiepkg")
	if err != nil {
		t.Fatalf("FindPrior newer: %v", err)
	}
	if scan.Approval == nil || scan.Approval.Commit != storeCommitA {
		t.Fatalf("newer approval = %+v, want commit A", scan.Approval)
	}
}

func TestStoreFindPriorCaps(t *testing.T) {
	t.Run("byte cap", func(t *testing.T) {
		dir := storeMkdir(t)
		storeEnsureDir(t, dir)
		store := NewStore(dir, nil)
		name := strings.Repeat("9", 64) + ".json"
		path := filepath.Join(dir, name)
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatalf("OpenFile: %v", err)
		}
		if err := f.Chmod(0o600); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		if err := f.Truncate(int64(maxScanBytes) + 1); err != nil {
			f.Close()
			t.Fatalf("Truncate: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		scan, err := store.FindPrior(context.Background(), "example")
		if err != nil {
			t.Fatalf("FindPrior: %v", err)
		}
		if scan.Approval != nil {
			t.Fatalf("FindPrior over byte cap returned approval %+v", scan.Approval)
		}
		if len(scan.Warnings) != 1 || scan.Warnings[0].Code != ScanWarningScanLimit {
			t.Fatalf("warnings = %+v, want single %q", scan.Warnings, ScanWarningScanLimit)
		}
		if scan.Warnings[0].Message == "" || len(scan.Warnings[0].Message) > maxStoreReasonBytes {
			t.Fatalf("scan limit message not bounded/nonempty")
		}
	})

	t.Run("entry cap", func(t *testing.T) {
		dir := storeMkdir(t)
		storeEnsureDir(t, dir)
		store := NewStore(dir, nil)
		// Include one valid approval; the limit must still produce no approval.
		if _, err := store.Save(context.Background(), storeApproval("example", storeCommitA, storeTime1, storeSHA1)); err != nil {
			t.Fatalf("Save: %v", err)
		}
		for i := 0; i < maxScanEntries; i++ {
			name := fmt.Sprintf("%064x.json", 1<<40+i)
			path := filepath.Join(dir, name)
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				t.Fatalf("OpenFile %d: %v", i, err)
			}
			if err := f.Close(); err != nil {
				t.Fatalf("Close %d: %v", i, err)
			}
		}
		scan, err := store.FindPrior(context.Background(), "example")
		if err != nil {
			t.Fatalf("FindPrior: %v", err)
		}
		if scan.Approval != nil {
			t.Fatalf("FindPrior over entry cap returned approval %+v", scan.Approval)
		}
		if len(scan.Warnings) != 1 || scan.Warnings[0].Code != ScanWarningScanLimit {
			t.Fatalf("warnings = %+v, want single %q", scan.Warnings, ScanWarningScanLimit)
		}
	})
}

func TestStoreFindPriorWarningsBounded(t *testing.T) {
	dir := storeMkdir(t)
	storeEnsureDir(t, dir)
	store := NewStore(dir, nil)
	// 80 corrupt matching records exceed maxScanWarnings (64).
	for i := 0; i < maxScanWarnings+16; i++ {
		name := fmt.Sprintf("%064x.json", i+1)
		storeWriteFile(t, filepath.Join(dir, name), []byte("{broken"), 0o600)
	}
	scan, err := store.FindPrior(context.Background(), "example")
	if err != nil {
		t.Fatalf("FindPrior: %v", err)
	}
	if scan.Approval != nil {
		t.Fatalf("unexpected approval %+v", scan.Approval)
	}
	if len(scan.Warnings) != maxScanWarnings {
		t.Fatalf("warning count = %d, want bound %d", len(scan.Warnings), maxScanWarnings)
	}
	// Stable sorted scan order: names sorted ascending.
	if !sort.SliceIsSorted(scan.Warnings, func(i, j int) bool {
		return scan.Warnings[i].Message < scan.Warnings[j].Message
	}) {
		// Messages are derived from sorted filenames, so they should be ordered.
		t.Fatalf("warning messages are not in sorted filename order")
	}
}

func TestStoreContextCancellation(t *testing.T) {
	dir := storeMkdir(t)
	store := NewStore(dir, nil)
	storeEnsureDir(t, dir)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, _, err := store.Load(ctx, "example", storeCommitA); err == nil {
		t.Fatal("Load with canceled context succeeded")
	} else {
		storeAbsent(t, err, "io.error")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Load error %v does not wrap context.Canceled", err)
		}
	}
	if _, err := store.FindPrior(ctx, "example"); err == nil {
		t.Fatal("FindPrior with canceled context succeeded")
	} else {
		storeAbsent(t, err, "io.error")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("FindPrior error %v does not wrap context.Canceled", err)
		}
	}
	a := storeApproval("example", storeCommitA, storeTime1, storeSHA1)
	if _, err := store.Save(ctx, a); err == nil {
		t.Fatal("Save with canceled context succeeded")
	} else {
		storeAbsent(t, err, "environment.lock_busy")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Save error %v does not wrap context.Canceled", err)
		}
	}
	key := ApprovalKey("example", storeCommitA)
	if _, err := os.Lstat(filepath.Join(dir, key+".json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("record created despite canceled context: %v", err)
	}
}
