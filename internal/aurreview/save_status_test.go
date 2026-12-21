package aurreview

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func saveStatusFixedStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := storeMkdir(t)
	store := NewStore(dir, func() time.Time {
		return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	})
	return store, dir
}

func saveStatusRecordPath(dir, pkgbase, commit string) string {
	return filepath.Join(dir, ApprovalKey(pkgbase, commit)+".json")
}

func saveStatusReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%q): %v", path, err)
	}
	return data
}

func TestSaveWithStatusNewRecordThenIdempotent(t *testing.T) {
	store, dir := saveStatusFixedStore(t)
	ctx := context.Background()
	first := storeApproval("example", storeCommitA, storeTime1, storeSHA1)

	stored, res, err := store.SaveWithStatus(ctx, first)
	if err != nil {
		t.Fatalf("SaveWithStatus(new): %v", err)
	}
	if !res.Created {
		t.Fatalf("SaveWithStatus(new) Created = false, want true")
	}
	if stored == nil || stored.CreatedAt != storeTime1 || stored.Pkgbase != "example" ||
		stored.Commit != storeCommitA || !sameApprovalFiles(stored, first) {
		t.Fatalf("SaveWithStatus(new) returned unexpected approval %+v", stored)
	}
	if first.CreatedAt != storeTime1 {
		t.Fatalf("SaveWithStatus mutated caller CreatedAt to %q", first.CreatedAt)
	}
	if got := storeCountMatching(t, dir); got != 1 {
		t.Fatalf("durable record count = %d, want 1", got)
	}
	path := saveStatusRecordPath(dir, "example", storeCommitA)
	before := saveStatusReadFile(t, path)

	// An identical record differing only in created_at is returned unchanged.
	second := storeApproval("example", storeCommitA, storeTime2, storeSHA1)
	stored2, res2, err := store.SaveWithStatus(ctx, second)
	if err != nil {
		t.Fatalf("SaveWithStatus(existing): %v", err)
	}
	if res2.Created {
		t.Fatalf("SaveWithStatus(existing) Created = true, want false")
	}
	if stored2 == nil || stored2.CreatedAt != storeTime1 {
		t.Fatalf("SaveWithStatus(existing) returned %+v, want original CreatedAt %q", stored2, storeTime1)
	}
	after := saveStatusReadFile(t, path)
	if string(after) != string(before) {
		t.Fatalf("idempotent SaveWithStatus rewrote existing record")
	}

	// Save keeps returning the existing record with identical behavior.
	saved, err := store.Save(ctx, second)
	if err != nil {
		t.Fatalf("Save(existing): %v", err)
	}
	if saved == nil || saved.CreatedAt != storeTime1 {
		t.Fatalf("Save(existing) returned %+v, want original CreatedAt %q", saved, storeTime1)
	}
	if got := saveStatusReadFile(t, path); string(got) != string(before) {
		t.Fatalf("idempotent Save rewrote existing record")
	}

	if loaded, found, err := store.Load(ctx, "example", storeCommitA); err != nil || !found || loaded == nil {
		t.Fatalf("Load after save = (%+v, %v, %v), want found", loaded, found, err)
	}
}

func TestSaveWithStatusExistingFromSave(t *testing.T) {
	store, _ := saveStatusFixedStore(t)
	ctx := context.Background()
	first := storeApproval("example", storeCommitB, storeTime1, storeSHA1)
	saved, err := store.Save(ctx, first)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	stored, res, err := store.SaveWithStatus(ctx, storeApproval("example", storeCommitB, storeTime3, storeSHA1))
	if err != nil {
		t.Fatalf("SaveWithStatus: %v", err)
	}
	if res.Created {
		t.Fatalf("SaveWithStatus on pre-existing record Created = true, want false")
	}
	if stored == nil || stored.CreatedAt != saved.CreatedAt {
		t.Fatalf("SaveWithStatus returned %+v, want existing %+v", stored, saved)
	}
}

func TestSaveWithStatusFailsClosedOnMismatch(t *testing.T) {
	store, dir := saveStatusFixedStore(t)
	ctx := context.Background()
	base := storeApproval("example", storeCommitA, storeTime1, storeSHA1)
	if _, err := store.Save(ctx, base); err != nil {
		t.Fatalf("Save(base): %v", err)
	}
	path := saveStatusRecordPath(dir, "example", storeCommitA)
	before := saveStatusReadFile(t, path)

	cases := []struct {
		name string
		a    *Approval
	}{
		{
			name: "differing file hash",
			a:    storeApproval("example", storeCommitA, storeTime1, storeSHA2),
		},
		{
			name: "extra file",
			a: storeApproval("example", storeCommitA, storeTime1, storeSHA1,
				File{Path: "extra", Mode: ModeRegular, SHA256: storeSHA2}),
		},
		{
			name: "invalid approval",
			a:    storeApproval("BAD NAME", storeCommitA, storeTime1, storeSHA1),
		},
		{
			name: "nil approval",
			a:    nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stored, res, err := store.SaveWithStatus(ctx, tc.a)
			if err == nil {
				t.Fatalf("SaveWithStatus succeeded, want failure")
			}
			if stored != nil {
				t.Fatalf("SaveWithStatus on error returned approval %+v, want nil", stored)
			}
			if res.Created {
				t.Fatalf("SaveWithStatus on error Created = true, want false")
			}
		})
	}
	if got := saveStatusReadFile(t, path); string(got) != string(before) {
		t.Fatalf("failed SaveWithStatus overwrote existing record")
	}
	if got := storeCountMatching(t, dir); got != 1 {
		t.Fatalf("durable record count = %d, want 1", got)
	}
}

func TestSaveWithStatusFailsClosedOnCorruptOrUnsafeExisting(t *testing.T) {
	ctx := context.Background()
	candidate := storeApproval("example", storeCommitA, storeTime1, storeSHA1)
	key := ApprovalKey("example", storeCommitA)

	cases := []struct {
		name  string
		setup func(t *testing.T, dir string)
	}{
		{
			name: "corrupt json",
			setup: func(t *testing.T, dir string) {
				storeEnsureDir(t, dir)
				storeWriteFile(t, filepath.Join(dir, key+".json"), []byte("{not json"), 0o600)
			},
		},
		{
			name: "key mismatch",
			setup: func(t *testing.T, dir string) {
				storeEnsureDir(t, dir)
				other := storeApproval("example", storeCommitB, storeTime1, storeSHA1)
				storeWriteFile(t, filepath.Join(dir, key+".json"), storeMarshal(t, other), 0o600)
			},
		},
		{
			name: "unsafe permissions",
			setup: func(t *testing.T, dir string) {
				storeEnsureDir(t, dir)
				storeWriteFile(t, filepath.Join(dir, key+".json"), storeMarshal(t, candidate), 0o644)
			},
		},
		{
			name: "symlink",
			setup: func(t *testing.T, dir string) {
				storeEnsureDir(t, dir)
				target := filepath.Join(t.TempDir(), "target.json")
				storeWriteFile(t, target, storeMarshal(t, candidate), 0o600)
				if err := os.Symlink(target, filepath.Join(dir, key+".json")); err != nil {
					t.Fatalf("Symlink: %v", err)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store, dir := saveStatusFixedStore(t)
			tc.setup(t, dir)
			path := filepath.Join(dir, key+".json")
			infoBefore, lerr := os.Lstat(path)
			if lerr != nil {
				t.Fatalf("Lstat before: %v", lerr)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("ReadFile before: %v", err)
			}
			stored, res, err := store.SaveWithStatus(ctx, candidate)
			if err == nil {
				t.Fatalf("SaveWithStatus succeeded on %s existing record", tc.name)
			}
			var se *StoreError
			if !errors.As(err, &se) || se.Code != storeCodeVerificationFailed ||
				se.Diagnostic != DiagnosticInvalidApproval {
				t.Fatalf("SaveWithStatus error = %v, want verification.failed with DiagnosticInvalidApproval", err)
			}
			if stored != nil || res.Created {
				t.Fatalf("SaveWithStatus on error = (%+v, %+v), want (nil, false)", stored, res)
			}
			infoAfter, lerr := os.Lstat(path)
			if lerr != nil {
				t.Fatalf("Lstat after: %v", lerr)
			}
			if infoBefore.Mode() != infoAfter.Mode() || !os.SameFile(infoBefore, infoAfter) {
				t.Fatalf("existing record metadata changed on failed SaveWithStatus")
			}
			after, rerr := os.ReadFile(path)
			if rerr != nil {
				t.Fatalf("ReadFile after: %v", rerr)
			}
			if string(after) != string(before) {
				t.Fatalf("failed SaveWithStatus overwrote %s record", tc.name)
			}
			if got := storeCountMatching(t, dir); got != 1 {
				t.Fatalf("durable record count = %d, want 1", got)
			}
		})
	}
}

func TestSaveWithStatusConcurrentSingleCreator(t *testing.T) {
	store, dir := saveStatusFixedStore(t)
	ctx := context.Background()
	const workers = 16
	approval := storeApproval("example", storeCommitA, storeTime1, storeSHA1)

	start := make(chan struct{})
	var wg sync.WaitGroup
	type outcome struct {
		stored *Approval
		res    SaveResult
		err    error
	}
	outcomes := make([]outcome, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			// Each worker passes its own copy, with a distinct created_at stamp
			// that must not affect the idempotent comparison.
			candidate := storeApproval("example", storeCommitA, storeTime2, storeSHA1)
			stored, res, err := store.SaveWithStatus(ctx, candidate)
			outcomes[i] = outcome{stored: stored, res: res, err: err}
		}(i)
	}
	close(start)
	wg.Wait()

	createdCount := 0
	var canonical *Approval
	for i, out := range outcomes {
		if out.err != nil {
			t.Fatalf("worker %d error: %v", i, out.err)
		}
		if out.stored == nil {
			t.Fatalf("worker %d returned nil approval", i)
		}
		if out.res.Created {
			createdCount++
			if out.stored.CreatedAt != storeTime2 {
				t.Fatalf("creator returned CreatedAt %q, want %q", out.stored.CreatedAt, storeTime2)
			}
		}
		if !sameApprovalFiles(out.stored, approval) ||
			out.stored.Pkgbase != approval.Pkgbase || out.stored.Commit != approval.Commit {
			t.Fatalf("worker %d returned mismatched approval %+v", i, out.stored)
		}
		if canonical == nil {
			canonical = out.stored
		} else if out.stored.CreatedAt != canonical.CreatedAt {
			t.Fatalf("worker %d CreatedAt %q differs from canonical %q",
				i, out.stored.CreatedAt, canonical.CreatedAt)
		}
	}
	if createdCount != 1 {
		t.Fatalf("Created=true count = %d, want exactly 1", createdCount)
	}
	if got := storeCountMatching(t, dir); got != 1 {
		t.Fatalf("durable record count = %d, want 1", got)
	}
	loaded, found, err := store.Load(ctx, "example", storeCommitA)
	if err != nil || !found || loaded == nil {
		t.Fatalf("Load after concurrent saves = (%+v, %v, %v), want found", loaded, found, err)
	}
	if loaded.CreatedAt != canonical.CreatedAt {
		t.Fatalf("loaded CreatedAt = %q, want %q", loaded.CreatedAt, canonical.CreatedAt)
	}
}
