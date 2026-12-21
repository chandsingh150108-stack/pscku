package repair

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"pscku/internal/cacheentry"
)

type rawPathSnap struct {
	Mode   uint32
	Nlink  uint64
	Size   int64
	Data   string
	Target string
}

func snapRawPath(t *testing.T, path string) rawPathSnap {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	out := rawPathSnap{
		Mode:  st.Mode,
		Nlink: uint64(st.Nlink),
		Size:  int64(st.Size),
	}
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFLNK:
		target, err := os.Readlink(path)
		if err != nil {
			t.Fatalf("readlink %s: %v", path, err)
		}
		out.Target = target
	case syscall.S_IFREG:
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		out.Data = string(data)
	}
	return out
}

func requireRawSnapEqual(t *testing.T, label, path string, before, after rawPathSnap) {
	t.Helper()
	if before != after {
		t.Fatalf("%s changed at %s: before=%+v after=%+v", label, path, before, after)
	}
}

func TestRepairExistingLockUnsafeFailsClosedWithoutChmod(t *testing.T) {
	type testCase struct {
		name  string
		setup func(t *testing.T, f *fixture, lockPath string) (extraPaths []string)
	}
	cases := []testCase{
		{
			name: "mode_0644",
			setup: func(t *testing.T, f *fixture, lockPath string) []string {
				writeRaw(t, lockPath, []byte("lock-data\n"))
				if err := syscall.Chmod(lockPath, 0o644); err != nil {
					t.Fatalf("chmod lock: %v", err)
				}
				return nil
			},
		},
		{
			name: "mode_0640",
			setup: func(t *testing.T, f *fixture, lockPath string) []string {
				writeRaw(t, lockPath, []byte("lock-data\n"))
				if err := syscall.Chmod(lockPath, 0o640); err != nil {
					t.Fatalf("chmod lock: %v", err)
				}
				return nil
			},
		},
		{
			name: "mode_0400",
			setup: func(t *testing.T, f *fixture, lockPath string) []string {
				writeRaw(t, lockPath, []byte("lock-data\n"))
				if err := syscall.Chmod(lockPath, 0o400); err != nil {
					t.Fatalf("chmod lock: %v", err)
				}
				return nil
			},
		},
		{
			name: "mode_setuid",
			setup: func(t *testing.T, f *fixture, lockPath string) []string {
				writeRaw(t, lockPath, []byte("lock-data\n"))
				if err := syscall.Chmod(lockPath, 0o4600); err != nil {
					t.Fatalf("chmod setuid lock: %v", err)
				}
				if got := snapRawPath(t, lockPath).Mode & 0o7000; got != 0o4000 {
					t.Skipf("filesystem did not preserve setuid bit (mode bits %04o)", got)
				}
				return nil
			},
		},
		{
			name: "mode_setgid",
			setup: func(t *testing.T, f *fixture, lockPath string) []string {
				writeRaw(t, lockPath, []byte("lock-data\n"))
				if err := syscall.Chmod(lockPath, 0o2600); err != nil {
					t.Fatalf("chmod setgid lock: %v", err)
				}
				if got := snapRawPath(t, lockPath).Mode & 0o7000; got != 0o2000 {
					t.Skipf("filesystem did not preserve setgid bit (mode bits %04o)", got)
				}
				return nil
			},
		},
		{
			name: "mode_sticky",
			setup: func(t *testing.T, f *fixture, lockPath string) []string {
				writeRaw(t, lockPath, []byte("lock-data\n"))
				if err := syscall.Chmod(lockPath, 0o1600); err != nil {
					t.Fatalf("chmod sticky lock: %v", err)
				}
				if got := snapRawPath(t, lockPath).Mode & 0o7000; got != 0o1000 {
					t.Skipf("filesystem did not preserve sticky bit (mode bits %04o)", got)
				}
				return nil
			},
		},
		{
			name: "hardlink",
			setup: func(t *testing.T, f *fixture, lockPath string) []string {
				writeRaw(t, lockPath, []byte("hardlinked-lock-data\n"))
				alias := filepath.Join(f.base, "lock-hardlink-alias")
				if err := os.Link(lockPath, alias); err != nil {
					t.Fatalf("hardlink lock: %v", err)
				}
				return []string{alias}
			},
		},
		{
			name: "symlink",
			setup: func(t *testing.T, f *fixture, lockPath string) []string {
				mkdirPrivate(t, filepath.Dir(lockPath))
				target := filepath.Join(f.base, "lock-symlink-target")
				writeRaw(t, target, []byte("outside-lock-target-sentinel\n"))
				if err := os.Symlink(target, lockPath); err != nil {
					t.Fatalf("symlink lock: %v", err)
				}
				return []string{target}
			},
		},
		{
			name: "non_regular_directory",
			setup: func(t *testing.T, f *fixture, lockPath string) []string {
				mkdirPrivate(t, lockPath)
				return nil
			},
		},
		{
			name: "wrong_owner",
			setup: func(t *testing.T, f *fixture, lockPath string) []string {
				if os.Geteuid() != 0 {
					t.Skip("owner mismatch requires root to assign a foreign owner")
				}
				writeRaw(t, lockPath, []byte("foreign-owned-lock\n"))
				if err := os.Chown(lockPath, 65534, 65534); err != nil {
					t.Skipf("cannot chown lock: %v", err)
				}
				var st syscall.Stat_t
				if err := syscall.Lstat(lockPath, &st); err != nil {
					t.Fatalf("lstat lock: %v", err)
				}
				if int(st.Uid) == os.Geteuid() {
					t.Skip("foreign ownership did not change uid")
				}
				return nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			lockPath := filepath.Join(f.state, "locks", "state.lock")
			extras := tc.setup(t, f, lockPath)

			checkPaths := append([]string{lockPath}, extras...)
			rawBefore := make(map[string]rawPathSnap, len(checkPaths))
			for _, p := range checkPaths {
				rawBefore[p] = snapRawPath(t, p)
			}
			baseBefore := snapshotTree(t, f.base)

			// Direct lock helper must fail closed and leave inode/mode/data alone.
			root, exists, err := openPrivateRoot(f.state)
			if err != nil {
				t.Fatalf("openPrivateRoot: %v", err)
			}
			if !exists {
				t.Fatal("state root unexpectedly missing")
			}
			_, lockErr := acquireRootLock(context.Background(), root, "locks", "state.lock", 0)
			root.close()
			requireCode(t, lockErr, CodeEnvironmentPermission, 3)

			for _, p := range checkPaths {
				requireRawSnapEqual(t, "after direct acquire", p, rawBefore[p], snapRawPath(t, p))
			}
			assertSnapshotsEqual(t, "tree after direct acquire", baseBefore, snapshotTree(t, f.base))

			// The full command must also fail closed without mutating anything.
			confirm := yesConfirmer()
			res, err := Run(context.Background(), Options{
				StateRoot: f.state, Checkpoint: true,
				Confirm: confirm, Now: fixedClock,
			})
			requireCode(t, err, CodeEnvironmentPermission, 3)
			if res != nil {
				t.Fatalf("result = %+v, want nil", res)
			}
			for _, p := range checkPaths {
				requireRawSnapEqual(t, "after repair command", p, rawBefore[p], snapRawPath(t, p))
			}
			assertSnapshotsEqual(t, "tree after repair command", baseBefore, snapshotTree(t, f.base))
		})
	}
}

func TestRepairExistingSafeLockNotChmoddedAndNewLockCreatedPrivate(t *testing.T) {
	f := newFixture(t)
	lockPath := filepath.Join(f.state, "locks", "state.lock")
	writeRaw(t, lockPath, []byte("existing-safe-lock-data\n"))
	before := snapRawPath(t, lockPath)

	root, exists, err := openPrivateRoot(f.state)
	if err != nil || !exists {
		t.Fatalf("openPrivateRoot: exists=%v err=%v", exists, err)
	}
	unlock, err := acquireRootLock(context.Background(), root, "locks", "state.lock", 0)
	if err != nil {
		root.close()
		t.Fatalf("acquire existing safe 0600 lock: %v", err)
	}
	unlock()
	root.close()
	requireRawSnapEqual(t, "existing safe lock", lockPath, before, snapRawPath(t, lockPath))

	newF := newFixture(t)
	root2, exists, err := openPrivateRoot(newF.state)
	if err != nil || !exists {
		t.Fatalf("openPrivateRoot new: exists=%v err=%v", exists, err)
	}
	unlock2, err := acquireRootLock(context.Background(), root2, "locks", "state.lock", 0)
	if err != nil {
		root2.close()
		t.Fatalf("create new lock: %v", err)
	}
	unlock2()
	root2.close()
	info, err := os.Lstat(filepath.Join(newF.state, "locks", "state.lock"))
	if err != nil {
		t.Fatalf("lstat new lock: %v", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		t.Fatalf("new lock mode = %v, want regular exact 0600 without special bits", info.Mode())
	}
}

func TestRepairLockParentDirectoriesStrictPrivate(t *testing.T) {
	type testCase struct {
		name  string
		setup func(t *testing.T, f *fixture)
	}
	cases := []testCase{
		{
			name: "state_root_mode_0750",
			setup: func(t *testing.T, f *fixture) {
				if err := syscall.Chmod(f.state, 0o750); err != nil {
					t.Fatalf("chmod state root: %v", err)
				}
			},
		},
		{
			name: "state_root_mode_0755",
			setup: func(t *testing.T, f *fixture) {
				if err := syscall.Chmod(f.state, 0o755); err != nil {
					t.Fatalf("chmod state root: %v", err)
				}
			},
		},
		{
			name: "state_root_sticky",
			setup: func(t *testing.T, f *fixture) {
				if err := syscall.Chmod(f.state, 0o1700); err != nil {
					t.Fatalf("chmod state root sticky: %v", err)
				}
				if got := snapRawPath(t, f.state).Mode & 0o7000; got != 0o1000 {
					t.Skipf("filesystem did not preserve sticky bit (mode bits %04o)", got)
				}
			},
		},
		{
			name: "locks_dir_mode_0750",
			setup: func(t *testing.T, f *fixture) {
				dir := filepath.Join(f.state, "locks")
				mkdirPrivate(t, dir)
				if err := syscall.Chmod(dir, 0o750); err != nil {
					t.Fatalf("chmod locks dir: %v", err)
				}
			},
		},
		{
			name: "locks_dir_mode_0755",
			setup: func(t *testing.T, f *fixture) {
				dir := filepath.Join(f.state, "locks")
				mkdirPrivate(t, dir)
				if err := syscall.Chmod(dir, 0o755); err != nil {
					t.Fatalf("chmod locks dir: %v", err)
				}
			},
		},
		{
			name: "locks_dir_sticky",
			setup: func(t *testing.T, f *fixture) {
				dir := filepath.Join(f.state, "locks")
				mkdirPrivate(t, dir)
				if err := syscall.Chmod(dir, 0o1700); err != nil {
					t.Fatalf("chmod locks dir sticky: %v", err)
				}
				if got := snapRawPath(t, dir).Mode & 0o7000; got != 0o1000 {
					t.Skipf("filesystem did not preserve sticky bit (mode bits %04o)", got)
				}
			},
		},
		{
			name: "locks_dir_symlink",
			setup: func(t *testing.T, f *fixture) {
				outside := filepath.Join(f.base, "outside-state-locks")
				mkdirPrivate(t, outside)
				writeRaw(t, filepath.Join(outside, "sentinel"), []byte("outside\n"))
				if err := os.Symlink(outside, filepath.Join(f.state, "locks")); err != nil {
					t.Fatalf("symlink locks dir: %v", err)
				}
			},
		},
		{
			name: "locks_dir_regular_file",
			setup: func(t *testing.T, f *fixture) {
				writeRaw(t, filepath.Join(f.state, "locks"), []byte("not a dir\n"))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.setup(t, f)
			before := snapshotTree(t, f.base)
			res, err := Run(context.Background(), Options{
				StateRoot: f.state, Checkpoint: true,
				Confirm: yesConfirmer(), Now: fixedClock,
			})
			requireCode(t, err, CodeEnvironmentPermission, 3)
			if res != nil {
				t.Fatalf("result = %+v, want nil", res)
			}
			assertSnapshotsEqual(t, "tree after unsafe lock parent dirs", before, snapshotTree(t, f.base))
		})
	}
}

func TestRepairAURRPCStrictEntryMetadataFailsClosed(t *testing.T) {
	snapshot := []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"example","pkgbase":"example","version":"1-1","description":"d"}]}`)
	type testCase struct {
		name  string
		setup func(t *testing.T, f *fixture, entryPath string) (extras []string)
	}
	cases := []testCase{
		{
			name: "mode_0644",
			setup: func(t *testing.T, f *fixture, entryPath string) []string {
				if err := syscall.Chmod(entryPath, 0o644); err != nil {
					t.Fatalf("chmod entry: %v", err)
				}
				return nil
			},
		},
		{
			name: "mode_0640",
			setup: func(t *testing.T, f *fixture, entryPath string) []string {
				if err := syscall.Chmod(entryPath, 0o640); err != nil {
					t.Fatalf("chmod entry: %v", err)
				}
				return nil
			},
		},
		{
			name: "mode_0400",
			setup: func(t *testing.T, f *fixture, entryPath string) []string {
				if err := syscall.Chmod(entryPath, 0o400); err != nil {
					t.Fatalf("chmod entry: %v", err)
				}
				return nil
			},
		},
		{
			name: "hardlink",
			setup: func(t *testing.T, f *fixture, entryPath string) []string {
				alias := filepath.Join(f.base, "aur-entry-alias.json")
				if err := os.Link(entryPath, alias); err != nil {
					t.Fatalf("hardlink entry: %v", err)
				}
				return []string{alias}
			},
		},
		{
			name: "special_setuid",
			setup: func(t *testing.T, f *fixture, entryPath string) []string {
				if err := syscall.Chmod(entryPath, 0o4600); err != nil {
					t.Fatalf("chmod setuid entry: %v", err)
				}
				if got := snapRawPath(t, entryPath).Mode & 0o7000; got != 0o4000 {
					t.Skipf("filesystem did not preserve setuid bit (mode bits %04o)", got)
				}
				return nil
			},
		},
		{
			name: "special_setgid",
			setup: func(t *testing.T, f *fixture, entryPath string) []string {
				if err := syscall.Chmod(entryPath, 0o2600); err != nil {
					t.Fatalf("chmod setgid entry: %v", err)
				}
				if got := snapRawPath(t, entryPath).Mode & 0o7000; got != 0o2000 {
					t.Skipf("filesystem did not preserve setgid bit (mode bits %04o)", got)
				}
				return nil
			},
		},
		{
			name: "special_sticky",
			setup: func(t *testing.T, f *fixture, entryPath string) []string {
				if err := syscall.Chmod(entryPath, 0o1600); err != nil {
					t.Fatalf("chmod sticky entry: %v", err)
				}
				if got := snapRawPath(t, entryPath).Mode & 0o7000; got != 0o1000 {
					t.Skipf("filesystem did not preserve sticky bit (mode bits %04o)", got)
				}
				return nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			key := strings.Repeat("a", 64)
			data, ent := validAURRPCEntryBytes(t, key, snapshot, fixedNow)
			rel := writeAURRPCEntryFile(t, f.cache, key, data, snapshot, 0o400)
			entryPath := filepath.Join(f.cache, filepath.FromSlash(rel))
			extras := tc.setup(t, f, entryPath)
			checkPaths := append([]string{entryPath, blobPath(f.cache, ent.Digest)}, extras...)
			rawBefore := make(map[string]rawPathSnap, len(checkPaths))
			for _, p := range checkPaths {
				rawBefore[p] = snapRawPath(t, p)
			}
			baseBefore := snapshotTree(t, f.base)

			confirm := yesConfirmer()
			res, err := Run(context.Background(), Options{
				StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
				Confirm: confirm, Now: fixedClock,
			})
			requireCode(t, err, CodeEnvironmentPermission, 3)
			if res != nil {
				t.Fatalf("result = %+v, want nil", res)
			}
			if confirm.calls != 0 {
				t.Fatalf("confirmation calls = %d, want 0 on strict metadata failure", confirm.calls)
			}
			for _, p := range checkPaths {
				requireRawSnapEqual(t, "after failed cache maintenance", p, rawBefore[p], snapRawPath(t, p))
			}
			assertSnapshotsEqual(t, "tree after failed cache maintenance", baseBefore, snapshotTree(t, f.base))
		})
	}
}

func TestRepairAURRPCBoundsQuarantineAndPreserveValidBlobs(t *testing.T) {
	snapshot := []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"valid","pkgbase":"valid","version":"1-1","description":"d"}]}`)
	validKey := strings.Repeat("b", 64)

	type testCase struct {
		name         string
		makeBadEntry func(t *testing.T, key string) []byte
	}
	cases := []testCase{
		{
			name: "oversized_record_16385",
			makeBadEntry: func(t *testing.T, key string) []byte {
				data, _ := validAURRPCEntryBytes(t, key, snapshot, fixedNow)
				if int64(len(data)) >= cacheentry.MaxEntryRecordBytes {
					t.Fatalf("base record unexpectedly large: %d", len(data))
				}
				pad := make([]byte, cacheentry.MaxEntryRecordBytes-int64(len(data))+1)
				for i := range pad {
					pad[i] = ' '
				}
				return append(append([]byte{}, data...), pad...)
			},
		},
		{
			name: "oversized_record_2mib",
			makeBadEntry: func(t *testing.T, key string) []byte {
				data, _ := validAURRPCEntryBytes(t, key, snapshot, fixedNow)
				pad := make([]byte, (2<<20)-len(data))
				for i := range pad {
					pad[i] = ' '
				}
				return append(append([]byte{}, data...), pad...)
			},
		},
		{
			name: "size_field_over_8mib",
			makeBadEntry: func(t *testing.T, key string) []byte {
				ent := newAURRPCEntry(key, snapshot, fixedNow)
				ent.Size = cacheentry.MaxEntryBytes + 1
				raw := fmt.Sprintf(
					`{"schema":%q,"kind":%q,"key":%q,"digest":%q,"size":%d,"created_at":%q,"fetched_at":%q,"last_used_at":%q}`+"\n",
					cacheentry.SchemaEntryV1, cacheentry.KindAURRPC, ent.Key, ent.Digest, ent.Size,
					ent.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
					ent.FetchedAt.UTC().Format("2006-01-02T15:04:05Z"),
					ent.LastUsedAt.UTC().Format("2006-01-02T15:04:05Z"),
				)
				return []byte(raw)
			},
		},
		{
			name: "combined_record_plus_blob_over_8mib",
			makeBadEntry: func(t *testing.T, key string) []byte {
				ent := newAURRPCEntry(key, snapshot, fixedNow)
				ent.Size = cacheentry.MaxEntryBytes
				raw := fmt.Sprintf(
					`{"schema":%q,"kind":%q,"key":%q,"digest":%q,"size":%d,"created_at":%q,"fetched_at":%q,"last_used_at":%q}`+"\n",
					cacheentry.SchemaEntryV1, cacheentry.KindAURRPC, ent.Key, ent.Digest, ent.Size,
					ent.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
					ent.FetchedAt.UTC().Format("2006-01-02T15:04:05Z"),
					ent.LastUsedAt.UTC().Format("2006-01-02T15:04:05Z"),
				)
				data := []byte(raw)
				if int64(len(data)) > cacheentry.MaxEntryRecordBytes {
					t.Fatalf("combined-bound record too large: %d", len(data))
				}
				if int64(len(data))+ent.Size <= cacheentry.MaxEntryBytes {
					t.Fatalf("combined record not over cap: record=%d size=%d", len(data), ent.Size)
				}
				return data
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			validData, validEnt := validAURRPCEntryBytes(t, validKey, snapshot, fixedNow)
			validRel := writeAURRPCEntryFile(t, f.cache, validKey, validData, snapshot, 0o400)

			badKey := strings.Repeat("c", 64)
			badData := tc.makeBadEntry(t, badKey)
			badRel, err := cacheentry.EntryRelPath(cacheentry.KindAURRPC, badKey)
			if err != nil {
				t.Fatalf("EntryRelPath: %v", err)
			}
			writeRaw(t, filepath.Join(f.cache, filepath.FromSlash(badRel)), badData)

			confirm := yesConfirmer()
			res, err := Run(context.Background(), Options{
				StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
				Confirm: confirm, Now: fixedClock,
			})
			if err != nil {
				t.Fatalf("cache maintenance: %v", err)
			}
			if confirm.calls != 1 {
				t.Fatalf("confirmation calls = %d, want 1", confirm.calls)
			}
			if !hasAction(res.Repaired, ActionCacheMaintenance, badRel) {
				t.Fatalf("missing quarantine action for %s: %+v", badRel, res.Repaired)
			}
			if _, err := os.Lstat(filepath.Join(f.cache, filepath.FromSlash(badRel))); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("invalid entry %s still exists (err=%v)", badRel, err)
			}
			reasons := newEntryQuarantineReasons(t, f.cache)
			rec, ok := reasons[badRel]
			if !ok {
				t.Fatalf("missing quarantine reason for %s: %+v", badRel, reasons)
			}
			if rec.Reason != "oversized" {
				t.Fatalf("quarantine reason = %q, want oversized", rec.Reason)
			}
			if len(rec.Reason) > 64 || len(rec.Detail) > 256 {
				t.Fatalf("quarantine reason not bounded: reason=%q len=%d detail_len=%d", rec.Reason, len(rec.Reason), len(rec.Detail))
			}
			if rec.Size <= 0 {
				t.Fatalf("quarantine size = %d, want original record size", rec.Size)
			}
			// Quarantined record bytes are preserved unchanged.
			qroot := filepath.Join(f.cache, "quarantine")
			qdirs, rerr := os.ReadDir(qroot)
			if rerr != nil {
				t.Fatalf("read quarantine: %v", rerr)
			}
			foundItem := false
			for _, de := range qdirs {
				if !de.IsDir() {
					continue
				}
				var rr QuarantineReason
				rawReason, rerr := os.ReadFile(filepath.Join(qroot, de.Name(), "reason.json"))
				if rerr != nil || json.Unmarshal(rawReason, &rr) != nil || rr.OriginalPath != badRel {
					continue
				}
				item, ierr := os.ReadFile(filepath.Join(qroot, de.Name(), "item"))
				if ierr != nil {
					t.Fatalf("read quarantined item: %v", ierr)
				}
				if string(item) != string(badData) {
					t.Fatalf("quarantined bytes changed: got %d bytes, want %d", len(item), len(badData))
				}
				foundItem = true
			}
			if !foundItem {
				t.Fatalf("quarantined item for %s not found", badRel)
			}

			// Valid entry and its referenced blob remain intact.
			if _, err := os.Lstat(filepath.Join(f.cache, filepath.FromSlash(validRel))); err != nil {
				t.Fatalf("valid entry %s was removed: %v", validRel, err)
			}
			blobData, err := os.ReadFile(blobPath(f.cache, validEnt.Digest))
			if err != nil {
				t.Fatalf("valid referenced blob was removed: %v", err)
			}
			if string(blobData) != string(snapshot) {
				t.Fatalf("valid referenced blob data changed")
			}
		})
	}
}

func TestRepairAURRPCInvalidSnapshotSchemaPreserved(t *testing.T) {
	f := newFixture(t)
	key := strings.Repeat("d", 64)
	snapshot := []byte(`{"schema":"not-an-aur-snapshot","operation":"bogus"}`)
	data, ent := validAURRPCEntryBytes(t, key, snapshot, fixedNow)
	rel := writeAURRPCEntryFile(t, f.cache, key, data, snapshot, 0o400)

	// Also include legacy top-level v0.2 tolerance: legacy key token,
	// RFC3339Nano numeric-offset timestamp, and a 0600 blob.
	legacySnapshot := []byte("legacy-tolerance-snapshot\n")
	legacyDigest := sha256Hex(legacySnapshot)
	writeBlobMode(t, f.cache, legacyDigest, legacySnapshot, 0o600)
	writeJSONFile(t, filepath.Join(f.cache, "entries", "legacy.json"), CacheEntry{
		Schema:    CacheEntrySchema,
		Key:       "legacy-entry-key",
		Digest:    legacyDigest,
		Size:      int64(len(legacySnapshot)),
		CreatedAt: "2030-01-02T04:04:05.123456789+01:00",
	})

	res, err := Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
		Confirm: yesConfirmer(), Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("cache maintenance: %v", err)
	}
	if len(res.Repaired) == 0 {
		t.Fatalf("expected maintenance result")
	}
	if _, err := os.Lstat(filepath.Join(f.cache, filepath.FromSlash(rel))); err != nil {
		t.Fatalf("snapshot-schema-invalid entry was not preserved: %v", err)
	}
	blobData, err := os.ReadFile(blobPath(f.cache, ent.Digest))
	if err != nil {
		t.Fatalf("snapshot-schema-invalid blob was not preserved: %v", err)
	}
	if string(blobData) != string(snapshot) {
		t.Fatalf("snapshot-invalid blob content changed")
	}
	if _, err := os.Lstat(blobPath(f.cache, legacyDigest)); err != nil {
		t.Fatalf("legacy 0600 blob was not preserved: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(f.cache, "entries", "legacy.json")); err != nil {
		t.Fatalf("legacy top-level entry was not preserved: %v", err)
	}
}
