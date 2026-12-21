package cachemanage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"pscku/internal/cache"
)

func mutateOnFileROOpen(base *cache.FSOps, target string, skip int, fn func() error) *cache.FSOps {
	ops := *base
	orig := ops.OpenAt
	if orig == nil {
		orig = cache.DefaultFSOps().OpenAt
	}
	count := 0
	var injectErr error
	ops.OpenAt = func(dirfd int, name string, flags int, mode uint32) (int, error) {
		if name == target && flags == fileROFlags {
			count++
			if count > skip && injectErr == nil {
				injectErr = fn()
			}
		}
		return orig(dirfd, name, flags, mode)
	}
	origClose := ops.Close
	if origClose == nil {
		origClose = cache.DefaultFSOps().Close
	}
	ops.Close = func(fd int) error {
		err := origClose(fd)
		if injectErr != nil {
			return injectErr
		}
		return err
	}
	return &ops
}

func TestBoundedDirectoryEnumerationLimits(t *testing.T) {
	t.Run("status large directory stops at limit", func(t *testing.T) {
		root := newCacheRoot(t)
		ensureDirs(t, root, "tmp")
		for i := 0; i < 250; i++ {
			name := "pscku-tmp-" + strings.Repeat("0", 28) + string(rune('a'+i/26)) + string(rune('a'+i%26))
			writeRawFile(t, filepath.Join(root, "tmp", name), []byte("x"), 0o600)
		}
		before := snapshotTree(t, root)
		rep, err := Status(context.Background(), root, Limits{MaxScanEntries: 10})
		if err != nil {
			t.Fatalf("Status bounded: %v", err)
		}
		assertSameTree(t, "bounded status", root, before)
		if !rep.Truncated || rep.ScannedEntries != 10 {
			t.Fatalf("bounded status report: %+v", rep)
		}
	})

	t.Run("verify large directory incomplete", func(t *testing.T) {
		root := newCacheRoot(t)
		ensureDirs(t, root, "entries/aur-rpc")
		for i := 0; i < 250; i++ {
			key := strings.Repeat("0", 60) + string(rune('a'+i/26)) + string(rune('a'+i%26))
			writeEntryBytes(t, root, "entries/aur-rpc/"+key+".json", []byte("{bad"), 0o600)
		}
		before := snapshotTree(t, root)
		_, err := Verify(context.Background(), root, Limits{MaxScanEntries: 10})
		ce := requireErrorCode(t, err, codeCacheCorrupt)
		assertSameTree(t, "bounded verify", root, before)
		if !ce.IncompleteScan || ce.ScannedEntries <= 0 || ce.ScannedEntries > 10 {
			t.Fatalf("bounded verify error: %+v", ce)
		}
	})

	t.Run("prune large directory incomplete without deletion", func(t *testing.T) {
		root := newCacheRoot(t)
		ensureDirs(t, root, "tmp")
		for i := 0; i < 250; i++ {
			name := "pscku-tmp-" + strings.Repeat("0", 28) + string(rune('a'+i/26)) + string(rune('a'+i%26))
			writeRawFile(t, filepath.Join(root, "tmp", name), []byte("x"), 0o600)
		}
		before := snapshotTree(t, root)
		_, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{MaxScanEntries: 10})
		ce := requireErrorCode(t, err, codeCacheCorrupt)
		assertSameTree(t, "bounded prune", root, before)
		if !ce.IncompleteScan || ce.ScannedEntries <= 0 || ce.ScannedEntries > 10 {
			t.Fatalf("bounded prune error: %+v", ce)
		}
	})
}

func TestUnsafeShardLayoutFailsClosed(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "shard-target")
	mkdirPrivate(t, outside)
	writeRawFile(t, filepath.Join(outside, "sentinel"), []byte("keep"), 0o600)

	cases := []struct {
		name  string
		setup func(t *testing.T, shardPath string)
	}{
		{
			name: "regular_file",
			setup: func(t *testing.T, shardPath string) {
				writeRawFile(t, shardPath, []byte("not a directory"), 0o400)
			},
		},
		{
			name: "fifo",
			setup: func(t *testing.T, shardPath string) {
				mkfifoPath(t, shardPath)
			},
		},
		{
			name: "symlink",
			setup: func(t *testing.T, shardPath string) {
				makeSymlink(t, outside, shardPath)
			},
		},
		{
			name: "wrong_mode_dir",
			setup: func(t *testing.T, shardPath string) {
				mkdirPrivate(t, shardPath)
				if err := os.Chmod(shardPath, 0o750); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "special_bit_dir",
			setup: func(t *testing.T, shardPath string) {
				mkdirPrivate(t, shardPath)
				if err := os.Chmod(shardPath, 0o700|os.ModeSticky); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := newCacheRoot(t)
			ensureDirs(t, root, "blobs/sha256", "tmp")
			shardPath := filepath.Join(root, "blobs", "sha256", "ab")
			tc.setup(t, shardPath)
			tmpFile := filepath.Join(root, "tmp", "pscku-tmp-"+strings.Repeat("a", 32))
			writeRawFile(t, tmpFile, []byte("keep"), 0o600)
			before := snapshotTree(t, root)

			_, err := Status(context.Background(), root, Limits{})
			ce := requireErrorCode(t, err, codeEnvironmentPermission)
			if ce.Operation != opStatus {
				t.Fatalf("status operation=%q", ce.Operation)
			}
			assertSameTree(t, "unsafe shard status", root, before)

			_, err = PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
			ce = requireErrorCode(t, err, codeEnvironmentPermission)
			if ce.Operation != opPrune {
				t.Fatalf("preview operation=%q", ce.Operation)
			}
			assertSameTree(t, "unsafe shard preview", root, before)

			_, err = Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, &PrunePreview{Exists: true})
			requireErrorCode(t, err, codeEnvironmentPermission)
			assertSameTree(t, "unsafe shard prune", root, before)
			if _, lerr := os.Lstat(filepath.Join(root, ".lock")); !errors.Is(lerr, os.ErrNotExist) {
				t.Fatalf("unsafe shard prune created .lock: %v", lerr)
			}
			if string(mustReadFile(t, filepath.Join(outside, "sentinel"))) != "keep" {
				t.Fatalf("symlink target touched")
			}
		})
	}
}

func TestVerifyUnsafeBlobsSuppressesMissingFindings(t *testing.T) {
	digest := "ab" + keyFor(900)[2:]
	cases := []struct {
		name     string
		setup    func(t *testing.T, root string)
		wantCode string
		wantPath string
	}{
		{
			name: "unsafe_blobs_dir",
			setup: func(t *testing.T, root string) {
				mkdirPrivate(t, filepath.Join(root, "blobs"))
				if err := os.Chmod(filepath.Join(root, "blobs"), 0o755); err != nil {
					t.Fatal(err)
				}
			},
			wantCode: findingLayoutUnsafe,
			wantPath: "blobs",
		},
		{
			name: "unsafe_sha256_symlink",
			setup: func(t *testing.T, root string) {
				ensureDirs(t, root, "blobs")
				target := filepath.Join(t.TempDir(), "sha-target")
				mkdirPrivate(t, target)
				makeSymlink(t, target, filepath.Join(root, "blobs", "sha256"))
			},
			wantCode: findingUnsafeSymlink,
			wantPath: "blobs/sha256",
		},
		{
			name: "unsafe_sha256_mode",
			setup: func(t *testing.T, root string) {
				ensureDirs(t, root, "blobs/sha256")
				if err := os.Chmod(filepath.Join(root, "blobs", "sha256"), 0o750); err != nil {
					t.Fatal(err)
				}
			},
			wantCode: findingLayoutUnsafe,
			wantPath: "blobs/sha256",
		},
		{
			name: "unsafe_shard_regular",
			setup: func(t *testing.T, root string) {
				ensureDirs(t, root, "blobs/sha256")
				writeRawFile(t, filepath.Join(root, "blobs", "sha256", "ab"), []byte("x"), 0o400)
			},
			wantCode: findingLayoutUnsafe,
			wantPath: "blobs/sha256/ab",
		},
		{
			name: "unsafe_shard_symlink",
			setup: func(t *testing.T, root string) {
				ensureDirs(t, root, "blobs/sha256")
				target := filepath.Join(t.TempDir(), "shard-target")
				mkdirPrivate(t, target)
				makeSymlink(t, target, filepath.Join(root, "blobs", "sha256", "ab"))
			},
			wantCode: findingUnsafeSymlink,
			wantPath: "blobs/sha256/ab",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := newCacheRoot(t)
			key := keyFor(1)
			writeNewEntry(t, root, testEntry(key, digest, 10, testNow))
			tc.setup(t, root)
			before := snapshotTree(t, root)
			_, err := Verify(context.Background(), root, Limits{})
			ce := requireErrorCode(t, err, codeCacheCorrupt)
			assertSameTree(t, tc.name+" verify zero-write", root, before)
			requireFinding(t, ce.Findings, tc.wantCode, tc.wantPath)
			for _, f := range ce.Findings {
				if f.Code == findingEntryBlobMissing {
					t.Fatalf("unsafe blobs layout must suppress cascading missing finding: %+v", ce.Findings)
				}
			}
		})
	}
}

func TestVerifyOpaqueDirsNotDescendedStatusBounded(t *testing.T) {
	root := newCacheRoot(t)
	ensureDirs(t, root, "workspaces", "git", "tmp", "quarantine")
	for _, dir := range []string{"workspaces", "git", "tmp", "quarantine"} {
		for i := 0; i < 40; i++ {
			writeRawFile(t, filepath.Join(root, dir, "odd-name-"+string(rune('a'+i%26))+string(rune('a'+i/26))), []byte("opaque"), 0o644)
		}
	}
	deep := filepath.Join(root, "workspaces", "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q")
	mkdirPrivate(t, deep)
	writeRawFile(t, filepath.Join(deep, "leaf"), []byte("deep"), 0o644)

	before := snapshotTree(t, root)
	rep, err := Verify(context.Background(), root, Limits{MaxScanEntries: 10})
	if err != nil {
		t.Fatalf("Verify opaque dirs with small scan limit: %v", err)
	}
	assertSameTree(t, "verify opaque zero-write", root, before)
	if !rep.Verified || rep.ScannedEntries != 4 {
		t.Fatalf("verify opaque report: %+v", rep)
	}

	statusRep, err := Status(context.Background(), root, Limits{MaxScanEntries: 5, MaxScanDepth: 4})
	if err != nil {
		t.Fatalf("Status bounded full tree: %v", err)
	}
	assertSameTree(t, "status bounded full tree zero-write", root, before)
	if !statusRep.Truncated || statusRep.ScannedEntries != 5 {
		t.Fatalf("status bounded report: %+v", statusRep)
	}
}

func TestPruneProductionQuarantineFixture(t *testing.T) {
	root := newCacheRoot(t)
	c, err := cache.Open(root, cache.Config{Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatalf("cache.Open: %v", err)
	}
	content := []byte("production quarantined bytes")
	digest, _ := writeBlob(t, root, content)
	rec, qerr := c.Quarantine(digest, "corrupt")
	if cerr := c.Close(); cerr != nil {
		t.Fatalf("cache.Close: %v", cerr)
	}
	if qerr != nil {
		t.Fatalf("Quarantine: %v", qerr)
	}
	parts := strings.Split(rec.ID, "-")
	if len(parts) != 4 || len(parts[3]) != 8 || !isQuarantineName(rec.ID) {
		t.Fatalf("production quarantine ID not recognized: %q parts=%v", rec.ID, parts)
	}
	if !isQuarantineName("q-0123456789ab-1234567890-abcd") {
		t.Fatalf("legacy 4-hex quarantine ID not recognized")
	}
	reasonPath := filepath.Join(root, "quarantine", rec.ID, "reason.json")
	reasonData := mustReadFile(t, reasonPath)
	if !strings.Contains(string(reasonData), cache.QuarantineSchema) || !strings.Contains(string(reasonData), rec.ID) {
		t.Fatalf("production reason record unexpected: %s", reasonData)
	}
	blobPath := filepath.Join(root, "quarantine", rec.ID, "blob")
	blobData := mustReadFile(t, blobPath)
	if string(blobData) != string(content) {
		t.Fatalf("quarantined blob bytes changed")
	}
	wantBytes := int64(len(reasonData) + len(blobData))

	stateRoot := absentStateRoot(t)
	before := snapshotTree(t, root)
	prev, err := PreviewPrune(context.Background(), root, stateRoot, testNow, Limits{})
	if err != nil {
		t.Fatalf("PreviewPrune production quarantine: %v", err)
	}
	assertSameTree(t, "production quarantine preview zero-write", root, before)
	if prev.Summary.QuarantineEntries != 1 || prev.Summary.QuarantineBytes != wantBytes {
		t.Fatalf("production quarantine preview summary: %+v want bytes %d", prev.Summary, wantBytes)
	}
	rep, err := Prune(context.Background(), root, stateRoot, testNow, Limits{}, prev)
	if err != nil {
		t.Fatalf("Prune production quarantine: %v", err)
	}
	if rep.Summary.QuarantineEntries != 1 || rep.Summary.QuarantineBytes != wantBytes {
		t.Fatalf("production quarantine prune summary: %+v want bytes %d", rep.Summary, wantBytes)
	}
	if _, lerr := os.Lstat(filepath.Join(root, "quarantine", rec.ID)); !errors.Is(lerr, os.ErrNotExist) {
		t.Fatalf("production quarantine entry not removed: %v", lerr)
	}
}

func TestPruneDeletionOverlayFaults(t *testing.T) {
	newTwoTempRoot := func(t *testing.T) (string, string, string) {
		t.Helper()
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		n1 := "pscku-tmp-" + strings.Repeat("a", 32)
		n2 := "pscku-tmp-" + strings.Repeat("b", 32)
		p1 := filepath.Join(root, "tmp", n1)
		p2 := filepath.Join(root, "tmp", n2)
		writeRawFile(t, p1, []byte("aaaa"), 0o600)
		writeRawFile(t, p2, []byte("bbbb"), 0o600)
		return root, n1, n2
	}

	t.Run("same_size_content_swap_before_unlink", func(t *testing.T) {
		root, n1, n2 := newTwoTempRoot(t)
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil {
			t.Fatal(err)
		}
		base := cache.DefaultFSOps()
		ops := mutateOnFileROOpen(&base, n1, 1, func() error {
			return os.WriteFile(filepath.Join(root, "tmp", n1), []byte("zzzz"), 0o600)
		})
		_, err = Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{FSOps: ops}, prev)
		ce := requireErrorCode(t, err, "cancelled")
		if ce.Reason != "plan_changed" {
			t.Fatalf("reason=%q want plan_changed", ce.Reason)
		}
		if string(mustReadFile(t, filepath.Join(root, "tmp", n1))) != "zzzz" {
			t.Fatalf("swapped target was modified")
		}
		if string(mustReadFile(t, filepath.Join(root, "tmp", n2))) != "bbbb" {
			t.Fatalf("later item was deleted after drift abort")
		}
	})

	t.Run("file_to_symlink_before_unlink", func(t *testing.T) {
		root, n1, n2 := newTwoTempRoot(t)
		outside := filepath.Join(t.TempDir(), "sym-outside")
		writeRawFile(t, outside, []byte("OUT"), 0o600)
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil {
			t.Fatal(err)
		}
		base := cache.DefaultFSOps()
		ops := mutateOnFileROOpen(&base, n1, 1, func() error {
			p := filepath.Join(root, "tmp", n1)
			if err := os.Remove(p); err != nil {
				return err
			}
			return os.Symlink(outside, p)
		})
		_, err = Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{FSOps: ops}, prev)
		ce := requireErrorCode(t, err, "cancelled")
		if ce.Reason != "plan_changed" {
			t.Fatalf("reason=%q want plan_changed", ce.Reason)
		}
		info, lerr := os.Lstat(filepath.Join(root, "tmp", n1))
		if lerr != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("target symlink not preserved: %v info=%v", lerr, info)
		}
		if string(mustReadFile(t, outside)) != "OUT" {
			t.Fatalf("symlink target modified")
		}
		if _, lerr := os.Lstat(filepath.Join(root, "tmp", n2)); lerr != nil {
			t.Fatalf("later item removed after drift abort: %v", lerr)
		}
	})

	t.Run("file_to_dir_before_unlink", func(t *testing.T) {
		root, n1, n2 := newTwoTempRoot(t)
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil {
			t.Fatal(err)
		}
		base := cache.DefaultFSOps()
		ops := mutateOnFileROOpen(&base, n1, 1, func() error {
			p := filepath.Join(root, "tmp", n1)
			if err := os.Remove(p); err != nil {
				return err
			}
			return os.Mkdir(p, 0o700)
		})
		_, err = Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{FSOps: ops}, prev)
		ce := requireErrorCode(t, err, "cancelled")
		if ce.Reason != "plan_changed" {
			t.Fatalf("reason=%q want plan_changed", ce.Reason)
		}
		info, lerr := os.Lstat(filepath.Join(root, "tmp", n1))
		if lerr != nil || !info.IsDir() {
			t.Fatalf("replacement dir not preserved: %v info=%v", lerr, info)
		}
		if _, lerr := os.Lstat(filepath.Join(root, "tmp", n2)); lerr != nil {
			t.Fatalf("later item removed after drift abort: %v", lerr)
		}
	})

	t.Run("identity_mismatch_new_inode_same_content", func(t *testing.T) {
		root, n1, n2 := newTwoTempRoot(t)
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil {
			t.Fatal(err)
		}
		replacementDir := filepath.Join(t.TempDir(), "replacement")
		writeRawFile(t, filepath.Join(replacementDir, "new"), []byte("aaaa"), 0o600)
		base := cache.DefaultFSOps()
		ops := mutateOnFileROOpen(&base, n1, 1, func() error {
			return os.Rename(filepath.Join(replacementDir, "new"), filepath.Join(root, "tmp", n1))
		})
		_, err = Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{FSOps: ops}, prev)
		ce := requireErrorCode(t, err, "cancelled")
		if ce.Reason != "plan_changed" {
			t.Fatalf("reason=%q want plan_changed", ce.Reason)
		}
		if _, lerr := os.Lstat(filepath.Join(root, "tmp", n2)); lerr != nil {
			t.Fatalf("later item removed after identity drift: %v", lerr)
		}
	})

	t.Run("vanished_before_revalidation_skipped_actual_summary", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		n1 := "pscku-tmp-" + strings.Repeat("a", 32)
		n2 := "pscku-tmp-" + strings.Repeat("b", 32)
		p1 := filepath.Join(root, "tmp", n1)
		p2 := filepath.Join(root, "tmp", n2)
		writeRawFile(t, p1, []byte("one"), 0o600)
		writeRawFile(t, p2, []byte("two-long"), 0o600)
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil || prev.Summary.TempFiles != 2 || prev.Summary.TempBytes != 11 {
			t.Fatalf("preview: %+v err=%v", prev, err)
		}
		base := cache.DefaultFSOps()
		ops := mutateOnFileROOpen(&base, n2, 1, func() error {
			return os.Remove(p2)
		})
		rep, err := Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{FSOps: ops}, prev)
		if err != nil {
			t.Fatalf("prune vanished: %v", err)
		}
		if rep.Summary.TempFiles != 1 || rep.Summary.TempBytes != 3 {
			t.Fatalf("actual summary after vanish: %+v", rep.Summary)
		}
		if _, lerr := os.Lstat(p1); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("p1 not removed: %v", lerr)
		}
		if _, lerr := os.Lstat(p2); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("p2 unexpectedly present: %v", lerr)
		}
	})

	t.Run("unlink_enoent_skipped_actual_summary", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		n1 := "pscku-tmp-" + strings.Repeat("a", 32)
		n2 := "pscku-tmp-" + strings.Repeat("b", 32)
		p1 := filepath.Join(root, "tmp", n1)
		p2 := filepath.Join(root, "tmp", n2)
		writeRawFile(t, p1, []byte("one"), 0o600)
		writeRawFile(t, p2, []byte("tw"), 0o600)
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil || prev.Summary.TempFiles != 2 || prev.Summary.TempBytes != 5 {
			t.Fatalf("preview: %+v err=%v", prev, err)
		}
		base := cache.DefaultFSOps()
		origUnlink := base.UnlinkAt
		base.UnlinkAt = func(dirfd int, name string, flags int) error {
			if name == n2 {
				_ = os.Remove(p2)
			}
			return origUnlink(dirfd, name, flags)
		}
		rep, err := Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{FSOps: &base}, prev)
		if err != nil {
			t.Fatalf("prune unlink enoent: %v", err)
		}
		if rep.Summary.TempFiles != 1 || rep.Summary.TempBytes != 3 {
			t.Fatalf("actual summary after unlink ENOENT: %+v", rep.Summary)
		}
		if _, lerr := os.Lstat(p1); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("p1 not removed: %v", lerr)
		}
	})
}

func TestPrunePreviewDriftSizeOnlyAndStateProtection(t *testing.T) {
	t.Run("size_only_change_aborts", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		name := "pscku-tmp-" + strings.Repeat("a", 32)
		p := filepath.Join(root, "tmp", name)
		writeRawFile(t, p, []byte("aaaa"), 0o600)
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil || prev.Summary.TempFiles != 1 {
			t.Fatalf("preview: %+v err=%v", prev, err)
		}
		writeRawFile(t, p, []byte("aaaaa"), 0o600)
		before := snapshotTree(t, root)
		_, err = Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, prev)
		ce := requireErrorCode(t, err, "cancelled")
		if ce.Reason != "plan_changed" {
			t.Fatalf("reason=%q want plan_changed", ce.Reason)
		}
		assertSameTree(t, "size drift no deletion", root, before)
	})

	t.Run("state_protection_added_between_preview_and_prune", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		stateRoot := filepath.Join(t.TempDir(), "state", "v1")
		content := []byte("orphan becoming protected")
		digest, blobPath := writeBlob(t, root, content)
		prev, err := PreviewPrune(context.Background(), root, stateRoot, testNow, Limits{})
		if err != nil || prev.Summary.OrphanBlobs != 1 {
			t.Fatalf("preview: %+v err=%v", prev, err)
		}
		writeStatePin(t, stateRoot, testNow, digest)
		stateBefore := snapshotTree(t, stateRoot)
		rep, err := Prune(context.Background(), root, stateRoot, testNow, Limits{}, prev)
		if err != nil {
			t.Fatalf("prune with added state protection: %v", err)
		}
		if rep.Summary.OrphanBlobs != 0 {
			t.Fatalf("protected blob reported removed: %+v", rep.Summary)
		}
		if _, lerr := os.Lstat(filepath.Join(root, filepath.FromSlash(blobPath))); lerr != nil {
			t.Fatalf("state-protected blob removed: %v", lerr)
		}
		assertSameTree(t, "state protected prune state untouched", stateRoot, stateBefore)
	})

	t.Run("new_entry_prevents_orphan_deletion_between_preview_and_prune", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		content := validSnapshotBytes(t)
		digest, blobPath := writeBlob(t, root, content)
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil || prev.Summary.OrphanBlobs != 1 {
			t.Fatalf("preview: %+v err=%v", prev, err)
		}
		entryRel := writeNewEntry(t, root, testEntry(keyFor(77), digest, int64(len(content)), testNow))
		rep, err := Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, prev)
		if err != nil {
			t.Fatalf("prune with new referencing entry: %v", err)
		}
		if rep.Summary.OrphanBlobs != 0 {
			t.Fatalf("referenced blob reported removed: %+v", rep.Summary)
		}
		if _, lerr := os.Lstat(filepath.Join(root, filepath.FromSlash(blobPath))); lerr != nil {
			t.Fatalf("newly referenced blob removed: %v", lerr)
		}
		if _, lerr := os.Lstat(filepath.Join(root, filepath.FromSlash(entryRel))); lerr != nil {
			t.Fatalf("new entry removed: %v", lerr)
		}
	})
}

func TestPruneUnsafeHardlinkLeavesPreserved(t *testing.T) {
	t.Run("entry_hardlink_preserved_and_verify_finding", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		entryPath := filepath.Join(root, "entries", "hardlink.json")
		writeRawFile(t, entryPath, []byte("{bad"), 0o600)
		outsideLink := filepath.Join(t.TempDir(), "entry-link")
		makeHardlink(t, entryPath, outsideLink)
		before := snapshotTree(t, root)
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil {
			t.Fatalf("preview hardlink entry: %v", err)
		}
		if prev.Summary.CorruptEntries != 0 {
			t.Fatalf("unsafe hardlink entry was planned as corrupt: %+v", prev.Summary)
		}
		_, err = Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, prev)
		if err != nil {
			t.Fatalf("prune hardlink entry: %v", err)
		}
		assertSameTree(t, "hardlink entry preserved", root, before)
		_, verr := Verify(context.Background(), root, Limits{})
		ce := requireErrorCode(t, verr, codeCacheCorrupt)
		requireFinding(t, ce.Findings, findingLayoutUnsafe, "entries/hardlink.json")
	})

	t.Run("blob_hardlink_preserved_and_verify_finding", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		content := []byte("hardlinked blob")
		digest := sha256Hex(content)
		blobRel := writeBlobContent(t, root, digest, content, 0o400)
		blobAbs := filepath.Join(root, filepath.FromSlash(blobRel))
		outsideLink := filepath.Join(t.TempDir(), "blob-link")
		makeHardlink(t, blobAbs, outsideLink)
		before := snapshotTree(t, root)
		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil {
			t.Fatalf("preview hardlink blob: %v", err)
		}
		if prev.Summary.OrphanBlobs != 0 {
			t.Fatalf("unsafe hardlink blob planned for deletion: %+v", prev.Summary)
		}
		_, err = Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, prev)
		if err != nil {
			t.Fatalf("prune hardlink blob: %v", err)
		}
		assertSameTree(t, "hardlink blob preserved", root, before)
		_, verr := Verify(context.Background(), root, Limits{})
		ce := requireErrorCode(t, verr, codeCacheCorrupt)
		requireFinding(t, ce.Findings, findingBlobUnsafe, blobRel)
	})
}

func TestPruneStateIncompleteReportsScannedEntries(t *testing.T) {
	t.Run("scan_limit", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		writeRawFile(t, filepath.Join(root, "tmp", "pscku-tmp-"+strings.Repeat("a", 32)), []byte("x"), 0o600)
		stateRoot := filepath.Join(t.TempDir(), "state", "pscku", "v1")
		for i := 0; i < 6; i++ {
			writeStatePinFile(t, stateRoot, "pin-"+string(rune('a'+i))+".json", keyFor(400+i), testNow)
		}
		before := snapshotTree(t, root)
		_, err := PreviewPrune(context.Background(), root, stateRoot, testNow, Limits{MaxScanEntries: 3})
		ce := requireErrorCode(t, err, codeCacheCorrupt)
		if !ce.IncompleteScan || ce.ScannedEntries <= 0 || ce.ScanLimit != 3 {
			t.Fatalf("state scan_limit context: %+v", ce)
		}
		details := ce.Details()
		if scanned, ok := details["scanned_entries"].(int); !ok || scanned <= 0 {
			t.Fatalf("details scanned_entries=%v want nonzero", details["scanned_entries"])
		}
		assertSameTree(t, "state scan limit no cache changes", root, before)
	})

	t.Run("read_limit", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		writeRawFile(t, filepath.Join(root, "tmp", "pscku-tmp-"+strings.Repeat("a", 32)), []byte("x"), 0o600)
		stateRoot := filepath.Join(t.TempDir(), "state", "pscku", "v1")
		writeStatePinFile(t, stateRoot, "pin.json", keyFor(500), testNow)
		before := snapshotTree(t, root)
		_, err := PreviewPrune(context.Background(), root, stateRoot, testNow, Limits{MaxReadBytes: 8})
		ce := requireErrorCode(t, err, codeCacheCorrupt)
		if !ce.IncompleteScan || ce.ScannedEntries <= 0 || ce.ReadLimit != 8 {
			t.Fatalf("state read_limit context: %+v", ce)
		}
		details := ce.Details()
		if scanned, ok := details["scanned_entries"].(int); !ok || scanned <= 0 {
			t.Fatalf("details scanned_entries=%v want nonzero", details["scanned_entries"])
		}
		if got, ok := details["read_limit"].(int64); ok && got != 8 {
			t.Fatalf("details read_limit=%d want 8", got)
		}
		assertSameTree(t, "state read limit no cache changes", root, before)
	})

	t.Run("depth_limit", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		writeRawFile(t, filepath.Join(root, "tmp", "pscku-tmp-"+strings.Repeat("a", 32)), []byte("x"), 0o600)
		stateRoot := filepath.Join(t.TempDir(), "state", "pscku", "v1")
		writeRawFile(t, filepath.Join(stateRoot, "pins", "a", "b", "pin.json"), []byte(`{"schema":"pscku.pin.v1","digest":"`+keyFor(600)+`","expires_at":"2030-01-02T04:04:05Z"}`), 0o600)
		before := snapshotTree(t, root)
		_, err := PreviewPrune(context.Background(), root, stateRoot, testNow, Limits{MaxScanDepth: 1})
		ce := requireErrorCode(t, err, codeCacheCorrupt)
		if !ce.IncompleteScan || ce.ScannedEntries <= 0 {
			t.Fatalf("state depth_limit context: %+v", ce)
		}
		details := ce.Details()
		if scanned, ok := details["scanned_entries"].(int); !ok || scanned <= 0 {
			t.Fatalf("details scanned_entries=%v want nonzero", details["scanned_entries"])
		}
		assertSameTree(t, "state depth limit no cache changes", root, before)
	})
}

func planRelPaths(plan []prunePlanItem) map[string]bool {
	out := make(map[string]bool, len(plan))
	for _, it := range plan {
		out[it.relPath] = true
	}
	return out
}

// TestPruneBlobLeafRevalidationIdentity ensures real prune compares the
// planned blob leaf device/inode identity against both the revalidated lstat
// and the opened/fstat fd, aborting plan_changed without deleting a swapped
// same-mode/same-size/same-content-inode-different blob.
func TestPruneBlobLeafRevalidationIdentity(t *testing.T) {
	root := newCacheRoot(t)
	writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
	content := []byte("orphan-blob-content")
	digest := sha256Hex(content)
	blobRel := writeBlobContent(t, root, digest, content, 0o400)
	blobAbs := filepath.Join(root, filepath.FromSlash(blobRel))
	rest := digest[2:]

	prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
	if err != nil {
		t.Fatalf("preview blob: %v", err)
	}
	if prev.Summary.OrphanBlobs != 1 || len(prev.plan) != 1 || prev.plan[0].relPath != blobRel {
		t.Fatalf("preview plan: %+v", prev)
	}

	base := cache.DefaultFSOps()
	ops := mutateOnFileROOpen(&base, rest, 0, func() error {
		shardDir := filepath.Dir(blobAbs)
		tmp := filepath.Join(shardDir, ".identity-replacement")
		if werr := os.WriteFile(tmp, content, 0o400); werr != nil {
			return werr
		}
		if cerr := os.Chmod(tmp, 0o400); cerr != nil {
			_ = os.Remove(tmp)
			return cerr
		}
		if rerr := os.Rename(tmp, blobAbs); rerr != nil {
			_ = os.Remove(tmp)
			return rerr
		}
		return nil
	})
	_, err = Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{FSOps: ops}, prev)
	ce := requireErrorCode(t, err, "cancelled")
	if ce.Reason != "plan_changed" || ce.Operation != opPrune {
		t.Fatalf("blob identity drift error: %+v", ce)
	}
	info, lerr := os.Lstat(blobAbs)
	if lerr != nil {
		t.Fatalf("replacement blob was deleted: %v", lerr)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o400 {
		t.Fatalf("replacement blob mode changed: %v", info.Mode())
	}
	if got := mustReadFile(t, blobAbs); string(got) != string(content) {
		t.Fatalf("replacement blob content changed: %q", got)
	}
}

// TestPruneUnsafeBlobReferencedByValidEntryPreserved verifies prune does not
// classify a valid entry as corrupt merely because its canonical blob has an
// unsafe static layout; the entry and unsafe blob are both preserved.
func TestPruneUnsafeBlobReferencedByValidEntryPreserved(t *testing.T) {
	t.Run("new_entry_unsafe_blob_mode", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		content := validSnapshotBytes(t)
		digest := sha256Hex(content)
		blobRel := writeBlobContent(t, root, digest, content, 0o600)
		key := keyFor(901)
		entryRel := writeNewEntry(t, root, testEntry(key, digest, int64(len(content)), testNow))
		before := snapshotTree(t, root)

		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil {
			t.Fatalf("preview unsafe referenced blob: %v", err)
		}
		if prev.Summary.CorruptEntries != 0 || prev.Summary.OrphanBlobs != 0 || len(prev.plan) != 0 {
			t.Fatalf("unsafe referenced blob must preserve entry and blob: summary=%+v plan=%+v", prev.Summary, prev.plan)
		}
		assertSameTree(t, "preview unsafe referenced blob zero-write", root, before)
		rep, err := Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, prev)
		if err != nil {
			t.Fatalf("prune unsafe referenced blob: %v", err)
		}
		if rep.Summary.CorruptEntries != 0 || rep.Summary.OrphanBlobs != 0 {
			t.Fatalf("unsafe referenced blob prune summary: %+v", rep.Summary)
		}
		assertSameTree(t, "prune unsafe referenced blob preserved", root, before)
		_ = blobRel
		_ = entryRel
	})

	t.Run("legacy_entry_unsafe_blob_hardlink", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		content := []byte("legacy referenced hardlinked blob")
		digest := sha256Hex(content)
		blobRel := writeBlobContent(t, root, digest, content, 0o400)
		blobAbs := filepath.Join(root, filepath.FromSlash(blobRel))
		outside := filepath.Join(t.TempDir(), "blob-hardlink")
		makeHardlink(t, blobAbs, outside)
		entryRel := writeLegacyEntry(t, root, "legacy-unsafe-blob", "legacy-key", digest, int64(len(content)), "2030-01-01T00:00:00Z")
		before := snapshotTree(t, root)

		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil {
			t.Fatalf("preview legacy unsafe blob: %v", err)
		}
		if prev.Summary.CorruptEntries != 0 || prev.Summary.OrphanBlobs != 0 || len(prev.plan) != 0 {
			t.Fatalf("legacy unsafe referenced blob planned: summary=%+v plan=%+v", prev.Summary, prev.plan)
		}
		rep, err := Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, prev)
		if err != nil {
			t.Fatalf("prune legacy unsafe blob: %v", err)
		}
		if rep.Summary.CorruptEntries != 0 || rep.Summary.OrphanBlobs != 0 {
			t.Fatalf("legacy unsafe blob summary: %+v", rep.Summary)
		}
		assertSameTree(t, "legacy unsafe referenced blob preserved", root, before)
		if _, lerr := os.Lstat(filepath.Join(root, filepath.FromSlash(entryRel))); lerr != nil {
			t.Fatalf("valid legacy entry removed: %v", lerr)
		}
		if string(mustReadFile(t, outside)) != string(content) {
			t.Fatalf("hardlink target changed")
		}
	})

	t.Run("new_entry_unsafe_blob_symlink", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		content := validSnapshotBytes(t)
		digest := sha256Hex(content)
		target := filepath.Join(t.TempDir(), "unsafe-blob-target")
		writeRawFile(t, target, content, 0o400)
		blobRel := filepath.ToSlash(filepath.Join("blobs", "sha256", digest[:2], digest[2:]))
		makeSymlink(t, target, filepath.Join(root, filepath.FromSlash(blobRel)))
		writeNewEntry(t, root, testEntry(keyFor(902), digest, int64(len(content)), testNow))
		before := snapshotTree(t, root)

		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil {
			t.Fatalf("preview unsafe symlink blob: %v", err)
		}
		if prev.Summary.CorruptEntries != 0 || prev.Summary.OrphanBlobs != 0 || len(prev.plan) != 0 {
			t.Fatalf("unsafe symlink referenced blob planned: summary=%+v plan=%+v", prev.Summary, prev.plan)
		}
		rep, err := Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, prev)
		if err != nil {
			t.Fatalf("prune unsafe symlink blob: %v", err)
		}
		if rep.Summary.CorruptEntries != 0 || rep.Summary.OrphanBlobs != 0 {
			t.Fatalf("unsafe symlink blob summary: %+v", rep.Summary)
		}
		assertSameTree(t, "unsafe symlink referenced blob preserved", root, before)
		if string(mustReadFile(t, target)) != string(content) {
			t.Fatalf("symlink target changed")
		}
	})

	t.Run("missing_blob_and_size_mismatch_still_removed", func(t *testing.T) {
		root := newCacheRoot(t)
		writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
		ensureDirs(t, root, "entries")
		missingDigest := "ee" + keyFor(903)[2:]
		missingEntry := writeNewEntry(t, root, testEntry(keyFor(903), missingDigest, 10, testNow))

		content := []byte("blob-size-mismatch")
		digest := sha256Hex(content)
		blobRel := writeBlobContent(t, root, digest, content, 0o400)
		mismatchEntry := writeLegacyEntry(t, root, "legacy-size-mismatch", "legacy-key", digest, int64(len(content))+1, "")

		prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
		if err != nil {
			t.Fatalf("preview missing/size mismatch: %v", err)
		}
		if prev.Summary.CorruptEntries != 2 || prev.Summary.OrphanBlobs != 1 {
			t.Fatalf("missing/size mismatch preview summary: %+v", prev.Summary)
		}
		paths := planRelPaths(prev.plan)
		for _, rel := range []string{missingEntry, mismatchEntry, blobRel} {
			if !paths[rel] {
				t.Fatalf("expected %s in plan, got %v", rel, paths)
			}
		}
		rep, err := Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, prev)
		if err != nil {
			t.Fatalf("prune missing/size mismatch: %v", err)
		}
		if rep.Summary.CorruptEntries != 2 || rep.Summary.OrphanBlobs != 1 {
			t.Fatalf("missing/size mismatch prune summary: %+v", rep.Summary)
		}
		for _, rel := range []string{missingEntry, mismatchEntry, blobRel} {
			if _, lerr := os.Lstat(filepath.Join(root, filepath.FromSlash(rel))); !errors.Is(lerr, os.ErrNotExist) {
				t.Fatalf("%s not removed: %v", rel, lerr)
			}
		}
	})
}

// TestPruneEmptyEntryDirectoryModeConsistency verifies planning and
// revalidation agree on strict private 0700 entry directories. Empty entry
// directories with unsafe modes (0750/0755) are never planned or deleted,
// while genuinely private empty directories remain removable, with identical
// preview and real summaries and no drift abort/partial plan mismatch.
func TestPruneEmptyEntryDirectoryModeConsistency(t *testing.T) {
	root := newCacheRoot(t)
	writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
	ensureDirs(t, root, "entries/aur-rpc")

	unsafeLegacy := filepath.Join(root, "entries", "empty-0750.json")
	mkdirPrivate(t, unsafeLegacy)
	if err := os.Chmod(unsafeLegacy, 0o750); err != nil {
		t.Fatal(err)
	}
	unsafeNewRel := "entries/aur-rpc/" + keyFor(904) + ".json"
	unsafeNew := filepath.Join(root, filepath.FromSlash(unsafeNewRel))
	mkdirPrivate(t, unsafeNew)
	if err := os.Chmod(unsafeNew, 0o755); err != nil {
		t.Fatal(err)
	}
	safeRel := "entries/empty-private.json"
	safeDir := filepath.Join(root, filepath.FromSlash(safeRel))
	mkdirPrivate(t, safeDir)

	unsafeLegacyRel := "entries/empty-0750.json"
	before := snapshotTree(t, root)
	prev, err := PreviewPrune(context.Background(), root, absentStateRoot(t), testNow, Limits{})
	if err != nil {
		t.Fatalf("preview unsafe empty entry dirs: %v", err)
	}
	assertSameTree(t, "preview empty entry dirs zero-write", root, before)
	if prev.Summary.CorruptEntries != 1 {
		t.Fatalf("preview corrupt entries=%d want 1 (only private empty dir): %+v", prev.Summary.CorruptEntries, prev.Summary)
	}
	paths := planRelPaths(prev.plan)
	if !paths[safeRel] {
		t.Fatalf("private empty entry dir not planned: %v", paths)
	}
	if paths[unsafeLegacyRel] || paths[unsafeNewRel] {
		t.Fatalf("unsafe empty entry dir planned for deletion: %v", paths)
	}

	rep, err := Prune(context.Background(), root, absentStateRoot(t), testNow, Limits{}, prev)
	if err != nil {
		t.Fatalf("real prune with unsafe empty entry dirs: %v", err)
	}
	if rep.Summary != prev.Summary {
		t.Fatalf("preview/real summary mismatch: got %+v want %+v", rep.Summary, prev.Summary)
	}
	if _, lerr := os.Lstat(safeDir); !errors.Is(lerr, os.ErrNotExist) {
		t.Fatalf("private empty entry dir not removed: %v", lerr)
	}
	for _, p := range []string{unsafeLegacy, unsafeNew} {
		info, lerr := os.Lstat(p)
		if lerr != nil || !info.IsDir() {
			t.Fatalf("unsafe empty entry dir not preserved %s: info=%v err=%v", p, info, lerr)
		}
	}
}

// failOpenAtMatch injects an OpenAt error when the predicate matches, after
// skipping the first skip matching calls.
func failOpenAtMatch(base *cache.FSOps, match func(name string, flags int) bool, err error, skip int) *cache.FSOps {
	ops := *base
	orig := ops.OpenAt
	if orig == nil {
		orig = cache.DefaultFSOps().OpenAt
	}
	count := 0
	ops.OpenAt = func(dirfd int, name string, flags int, mode uint32) (int, error) {
		if match(name, flags) {
			count++
			if count > skip {
				return -1, err
			}
		}
		return orig(dirfd, name, flags, mode)
	}
	return &ops
}

// TestVerifyInternalUnsafeFaultsAreFindings verifies EACCES/ELOOP/ENOTDIR on
// internal cache paths (lock, known dirs, entries, blobs) become bounded
// cache.corrupt findings and continue, never top-level environment.permission,
// and a broken blob subtree never produces cascading entry_blob_missing
// findings. Unsafe root behavior remains environment.permission (covered by
// TestVerifyUnsafeRootAndInternalLock).
func TestVerifyInternalUnsafeFaultsAreFindings(t *testing.T) {
	type testCase struct {
		name       string
		setup      func(t *testing.T, root string) (match func(name string, flags int) bool, err error, wantCode, wantPath string)
		wantNoMiss bool
	}
	cases := []testCase{
		{
			name: "lock_lstat_eacces",
			setup: func(t *testing.T, root string) (func(string, int) bool, error, string, string) {
				writeRawFile(t, filepath.Join(root, ".lock"), []byte("lock"), 0o600)
				return func(name string, _ int) bool { return name == ".lock" }, syscall.EACCES, findingLayoutUnsafe, ".lock"
			},
		},
		{
			name: "blobs_dir_lstat_eacces_no_missing_cascade",
			setup: func(t *testing.T, root string) (func(string, int) bool, error, string, string) {
				content := validSnapshotBytes(t)
				digest := sha256Hex(content)
				writeBlobContent(t, root, digest, content, 0o400)
				writeNewEntry(t, root, testEntry(keyFor(911), digest, int64(len(content)), testNow))
				return func(name string, _ int) bool { return name == "blobs" }, syscall.EACCES, findingLayoutUnsafe, "blobs"
			},
			wantNoMiss: true,
		},
		{
			name: "blobs_dir_open_enotdir_no_missing_cascade",
			setup: func(t *testing.T, root string) (func(string, int) bool, error, string, string) {
				content := validSnapshotBytes(t)
				digest := sha256Hex(content)
				writeBlobContent(t, root, digest, content, 0o400)
				writeNewEntry(t, root, testEntry(keyFor(912), digest, int64(len(content)), testNow))
				return func(name string, flags int) bool { return name == "blobs" && flags == dirOpenFlags }, syscall.ENOTDIR, findingUnsafeSymlink, "blobs"
			},
			wantNoMiss: true,
		},
		{
			name: "shard_lstat_eloop_no_missing_cascade",
			setup: func(t *testing.T, root string) (func(string, int) bool, error, string, string) {
				content := validSnapshotBytes(t)
				digest := sha256Hex(content)
				writeBlobContent(t, root, digest, content, 0o400)
				writeNewEntry(t, root, testEntry(keyFor(913), digest, int64(len(content)), testNow))
				prefix := digest[:2]
				return func(name string, _ int) bool { return name == prefix }, syscall.ELOOP, findingUnsafeSymlink, "blobs/sha256/" + prefix
			},
			wantNoMiss: true,
		},
		{
			name: "blob_leaf_lstat_eacces_no_missing_cascade",
			setup: func(t *testing.T, root string) (func(string, int) bool, error, string, string) {
				content := validSnapshotBytes(t)
				digest := sha256Hex(content)
				blobRel := writeBlobContent(t, root, digest, content, 0o400)
				writeNewEntry(t, root, testEntry(keyFor(914), digest, int64(len(content)), testNow))
				rest := digest[2:]
				return func(name string, _ int) bool { return name == rest }, syscall.EACCES, findingLayoutUnsafe, blobRel
			},
			wantNoMiss: true,
		},
		{
			name: "blob_open_enotdir_no_missing_cascade",
			setup: func(t *testing.T, root string) (func(string, int) bool, error, string, string) {
				content := validSnapshotBytes(t)
				digest := sha256Hex(content)
				blobRel := writeBlobContent(t, root, digest, content, 0o400)
				writeNewEntry(t, root, testEntry(keyFor(915), digest, int64(len(content)), testNow))
				rest := digest[2:]
				return func(name string, flags int) bool { return name == rest && flags == fileROFlags }, syscall.ENOTDIR, findingUnsafeSymlink, blobRel
			},
			wantNoMiss: true,
		},
		{
			name: "entry_lstat_eacces",
			setup: func(t *testing.T, root string) (func(string, int) bool, error, string, string) {
				content := validSnapshotBytes(t)
				digest := sha256Hex(content)
				writeBlobContent(t, root, digest, content, 0o400)
				key := keyFor(916)
				entryRel := writeNewEntry(t, root, testEntry(key, digest, int64(len(content)), testNow))
				entryName := key + ".json"
				return func(name string, _ int) bool { return name == entryName }, syscall.EACCES, findingLayoutUnsafe, entryRel
			},
		},
		{
			name: "entry_open_eloop",
			setup: func(t *testing.T, root string) (func(string, int) bool, error, string, string) {
				content := validSnapshotBytes(t)
				digest := sha256Hex(content)
				writeBlobContent(t, root, digest, content, 0o400)
				key := keyFor(917)
				entryRel := writeNewEntry(t, root, testEntry(key, digest, int64(len(content)), testNow))
				entryName := key + ".json"
				return func(name string, flags int) bool { return name == entryName && flags == fileROFlags }, syscall.ELOOP, findingUnsafeSymlink, entryRel
			},
		},
		{
			name: "locks_child_lstat_eacces",
			setup: func(t *testing.T, root string) (func(string, int) bool, error, string, string) {
				writeRawFile(t, filepath.Join(root, "locks", "entry-abc.lock"), []byte("lock"), 0o600)
				return func(name string, _ int) bool { return name == "entry-abc.lock" }, syscall.EACCES, findingLayoutUnsafe, "locks/entry-abc.lock"
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := newCacheRoot(t)
			ensureDirs(t, root, "entries/aur-rpc")
			match, injectErr, wantCode, wantPath := tc.setup(t, root)
			before := snapshotTree(t, root)
			base := cache.DefaultFSOps()
			ops := failOpenAtMatch(&base, match, injectErr, 0)
			_, err := Verify(context.Background(), root, Limits{FSOps: ops})
			ce := requireErrorCode(t, err, codeCacheCorrupt)
			if ce.IncompleteScan {
				t.Fatalf("fault injection unexpectedly incomplete: %+v", ce)
			}
			assertSameTree(t, tc.name+" verify zero-write", root, before)
			requireFinding(t, ce.Findings, wantCode, wantPath)
			if tc.wantNoMiss {
				for _, f := range ce.Findings {
					if f.Code == findingEntryBlobMissing {
						t.Fatalf("broken blob subtree cascaded missing finding: %+v", ce.Findings)
					}
				}
			}
		})
	}
}
