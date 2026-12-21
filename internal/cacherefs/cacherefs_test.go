package cacherefs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"pscku/internal/externalsource"
)

var testNow = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

func mkdirPrivate(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func writeRaw(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	mkdirPrivate(t, filepath.Dir(path))
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("marshal %s: %v", path, err)
	}
	data = append(data, '\n')
	writeRaw(t, path, data, 0o600)
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func writeOperation(t *testing.T, state, id string, events ...eventRecord) {
	t.Helper()
	writeJSON(t, filepath.Join(state, "ops", id, "intent.json"), intentRecord{
		Schema: intentSchema, OperationID: id, CreatedAt: ts(testNow), Operation: "INSTALL",
	})
	evDir := filepath.Join(state, "ops", id, "events")
	mkdirPrivate(t, evDir)
	for i, ev := range events {
		if ev.Schema == "" {
			ev.Schema = eventSchema
		}
		if ev.OperationID == "" {
			ev.OperationID = id
		}
		if ev.Seq == 0 {
			ev.Seq = int64(i + 1)
		}
		if ev.At == "" {
			ev.At = ts(testNow)
		}
		name := strings.Repeat("0", 12) + ".json"
		raw, _ := json.Marshal(ev.Seq)
		_ = raw
		name = padSeq(ev.Seq)
		writeJSON(t, filepath.Join(evDir, name), ev)
	}
}

func padSeq(seq int64) string {
	s := "000000000000"
	d := []byte(s)
	for i := len(d) - 1; i >= 0 && seq > 0; i-- {
		d[i] = byte('0' + seq%10)
		seq /= 10
	}
	return string(d) + ".json"
}

func validSourceState(id, manifestDigest, signatureDigest string) *externalsource.State {
	return &externalsource.State{
		Schema:              externalsource.SchemaStateV1,
		SourceID:            id,
		ConfigSHA256:        strings.Repeat("12", 32),
		Revision:            1,
		GeneratedAt:         testNow.Add(-3 * time.Second),
		FetchedAt:           testNow.Add(-2 * time.Second),
		VerifiedAt:          testNow.Add(-time.Second),
		VerifiedFingerprint: strings.Repeat("AB", 20),
		ManifestBlob:        manifestDigest,
		SignatureBlob:       signatureDigest,
		ManifestSize:        1,
		SignatureSize:       1,
	}
}

func writeSourceState(t *testing.T, state string, st *externalsource.State) {
	t.Helper()
	mkdirPrivate(t, filepath.Join(state, "sources"))
	if err := externalsource.WriteStateAtomic(filepath.Join(state, "sources", st.SourceID+".json"), st); err != nil {
		t.Fatalf("WriteStateAtomic: %v", err)
	}
}

func dig(ch byte) string { return strings.Repeat(string([]byte{ch}), 64) }

type snapEntry struct {
	Kind   string
	Mode   os.FileMode
	Data   string
	Target string
}

func snapshotTree(t *testing.T, root string) map[string]snapEntry {
	t.Helper()
	out := map[string]snapEntry{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		if rel == "." {
			return nil
		}
		info, lerr := os.Lstat(path)
		if lerr != nil {
			return lerr
		}
		e := snapEntry{Mode: info.Mode().Perm()}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			e.Kind = "symlink"
			target, rlerr := os.Readlink(path)
			if rlerr != nil {
				return rlerr
			}
			e.Target = target
		case info.IsDir():
			e.Kind = "dir"
		case info.Mode().IsRegular():
			e.Kind = "file"
			data, raerr := os.ReadFile(path)
			if raerr != nil {
				return raerr
			}
			e.Data = string(data)
		default:
			e.Kind = "other"
		}
		out[filepath.ToSlash(rel)] = e
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", root, err)
	}
	return out
}

func assertTreeEqual(t *testing.T, label string, before, after map[string]snapEntry) {
	t.Helper()
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("%s: state tree changed\nbefore=%v\nafter=%v", label, before, after)
	}
}

func requireCode(t *testing.T, err error, code string) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %s error, got nil", code)
	}
	var ce *Error
	if !errors.As(err, &ce) {
		t.Fatalf("expected *Error %s, got %T: %v", code, err, err)
	}
	if ce.Code != code {
		t.Fatalf("got code %q, want %q (%v)", ce.Code, code, err)
	}
	if ce.Error() == "" {
		t.Fatalf("Error() returned empty text")
	}
	return ce
}

func TestSnapshotReadOnlyProtectionAndZeroWrite(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state", "v1")
	mkdirPrivate(t, state)

	unresDigest := dig('1')
	unresDigest2 := dig('2')
	doneDigest := dig('3')
	activeDigest := dig('4')
	expiredDigest := dig('5')
	pendingLeaseDigest := dig('6')
	unknownOpDigest := dig('7')
	livePIDDigest := dig('8')
	manifestDigest := dig('9')
	sigDigest := dig('a')

	writeOperation(t, state, "op-unres", eventRecord{
		Kind: "CLASSIFIED", Classification: "PARTIAL",
		Artifacts: []string{unresDigest, unresDigest2}, Workspace: "ws-unres",
	})
	writeOperation(t, state, "op-done", eventRecord{
		Kind: "CLASSIFIED", Classification: "SUCCEEDED_VERIFIED",
		Artifacts: []string{doneDigest}, Workspace: "ws-done",
	})

	future := ts(testNow.Add(time.Hour))
	past := ts(testNow.Add(-time.Hour))
	writeJSON(t, filepath.Join(state, "pins", "active.json"), pinRecord{
		Schema: pinSchema, Digest: activeDigest, Workspace: "ws-pin", Target: "ws-target", ExpiresAt: future,
	})
	writeJSON(t, filepath.Join(state, "pins", "expired.json"), pinRecord{
		Schema: pinSchema, Digest: expiredDigest, ExpiresAt: past,
	})
	writeJSON(t, filepath.Join(state, "leases", "pending.json"), pinRecord{
		Schema: leaseSchema, Digest: pendingLeaseDigest, OperationID: "op-unres", ExpiresAt: past,
	})
	writeJSON(t, filepath.Join(state, "pins", "unknown-op.json"), pinRecord{
		Schema: pinSchema, Digest: unknownOpDigest, OperationID: "missing-op", ExpiresAt: past,
	})
	writeJSON(t, filepath.Join(state, "pins", "live-pid.json"), pinRecord{
		Schema: pinSchema, Digest: livePIDDigest, PID: os.Getpid(), ExpiresAt: past,
	})

	writeSourceState(t, state, validSourceState("example", manifestDigest, sigDigest))
	mkdirPrivate(t, filepath.Join(state, "sources", "locks"))
	writeRaw(t, filepath.Join(state, "sources", "locks", "source-example.lock"), []byte("lock bytes\n"), 0o600)

	before := snapshotTree(t, state)
	refs, err := SnapshotReadOnly(context.Background(), state, testNow, Limits{})
	if err != nil {
		t.Fatalf("SnapshotReadOnly: %v", err)
	}
	for _, d := range []string{unresDigest, unresDigest2, activeDigest, pendingLeaseDigest, unknownOpDigest, livePIDDigest, manifestDigest, sigDigest} {
		if !refs.Digests[d] {
			t.Errorf("digest %s not protected", d)
		}
	}
	for _, d := range []string{doneDigest, expiredDigest} {
		if refs.Digests[d] {
			t.Errorf("digest %s unexpectedly protected", d)
		}
	}
	for _, ws := range []string{"ws-unres", "ws-pin", "ws-target"} {
		if !refs.Workspaces[ws] {
			t.Errorf("workspace %q not protected", ws)
		}
	}
	if refs.Workspaces["ws-done"] {
		t.Errorf("resolved operation workspace unexpectedly protected")
	}
	if !refs.PendingOpIDs["op-unres"] || refs.ResolvedOpIDs["op-unres"] {
		t.Errorf("op-unres classification wrong: pending=%v resolved=%v", refs.PendingOpIDs, refs.ResolvedOpIDs)
	}
	if !refs.ResolvedOpIDs["op-done"] || refs.PendingOpIDs["op-done"] {
		t.Errorf("op-done classification wrong: pending=%v resolved=%v", refs.PendingOpIDs, refs.ResolvedOpIDs)
	}
	assertTreeEqual(t, "SnapshotReadOnly zero-write", before, snapshotTree(t, state))
	if _, err := os.Lstat(filepath.Join(state, "locks")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("SnapshotReadOnly created locks path (err=%v)", err)
	}

	// Absent state lock proceeds read-only without creating locks/ or state.lock.
	refs2, err := SnapshotUnderExistingStateLock(context.Background(), state, testNow, Limits{})
	if err != nil {
		t.Fatalf("SnapshotUnderExistingStateLock absent lock: %v", err)
	}
	if !reflect.DeepEqual(refs, refs2) {
		t.Fatalf("absent-lock refs differ: %v vs %v", refs, refs2)
	}
	assertTreeEqual(t, "absent lock zero-write", before, snapshotTree(t, state))
	if _, err := os.Lstat(filepath.Join(state, "locks")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("SnapshotUnderExistingStateLock created locks path (err=%v)", err)
	}

	// Existing valid lock: shared acquisition, released before return, unchanged.
	mkdirPrivate(t, filepath.Join(state, "locks"))
	lockPath := filepath.Join(state, "locks", "state.lock")
	writeRaw(t, lockPath, nil, 0o600)
	withLockBefore := snapshotTree(t, state)
	refs3, err := SnapshotUnderExistingStateLock(context.Background(), state, testNow, Limits{})
	if err != nil {
		t.Fatalf("SnapshotUnderExistingStateLock existing lock: %v", err)
	}
	if !reflect.DeepEqual(refs, refs3) {
		t.Fatalf("existing-lock refs differ: %v vs %v", refs, refs3)
	}
	assertTreeEqual(t, "existing lock zero-write", withLockBefore, snapshotTree(t, state))
	f, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open lock: %v", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		t.Fatalf("state lock was still held after return: %v", err)
	}
	// While an exclusive holder exists, SnapshotReadOnly (caller holds lock)
	// still scans without acquiring the state lock.
	if _, err := SnapshotReadOnly(context.Background(), state, testNow, Limits{}); err != nil {
		releaseFlock(f)
		f.Close()
		t.Fatalf("SnapshotReadOnly under external exclusive lock: %v", err)
	}
	_, err = SnapshotUnderExistingStateLock(context.Background(), state, testNow, Limits{})
	requireCode(t, err, codeLockBusy)
	releaseFlock(f)
	f.Close()
	assertTreeEqual(t, "after busy attempt", withLockBefore, snapshotTree(t, state))
}

func releaseFlock(f *os.File) { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }

func TestSnapshotReadOnlyErrors(t *testing.T) {
	root := t.TempDir()

	// Absent root is empty, not an error, and creates nothing.
	missing := filepath.Join(root, "missing-state")
	refs, err := SnapshotReadOnly(context.Background(), missing, testNow, Limits{})
	if err != nil {
		t.Fatalf("absent root: %v", err)
	}
	if refs.Digests == nil || refs.Workspaces == nil || refs.PendingOpIDs == nil || refs.ResolvedOpIDs == nil {
		t.Fatalf("absent root returned nil maps: %+v", refs)
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent root was created (err=%v)", err)
	}

	for _, p := range []string{"", "relative/state", string(filepath.Separator)} {
		_, err := SnapshotReadOnly(context.Background(), p, testNow, Limits{})
		requireCode(t, err, codeStateUnavail)
	}

	// Canceled context.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = SnapshotReadOnly(ctx, missing, testNow, Limits{})
	if requireCode(t, err, codeCancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled error does not unwrap context.Canceled: %v", err)
	}
	_, err = SnapshotUnderExistingStateLock(ctx, missing, testNow, Limits{})
	requireCode(t, err, codeLockBusy)

	cases := []struct {
		name  string
		code  string
		setup func(t *testing.T, state string)
	}{
		{
			name: "root_symlink", code: codePermission,
			setup: func(t *testing.T, state string) {
				if err := os.Remove(state); err != nil {
					t.Fatal(err)
				}
				real := state + "-real"
				mkdirPrivate(t, real)
				if err := os.Symlink(real, state); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "root_world_writable", code: codePermission,
			setup: func(t *testing.T, state string) {
				if err := os.Chmod(state, 0o777); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "corrupt_intent", code: codeStateCorrupt,
			setup: func(t *testing.T, state string) {
				writeRaw(t, filepath.Join(state, "ops", "op-1", "intent.json"), []byte("{bad"), 0o600)
			},
		},
		{
			name: "missing_intent", code: codeStateCorrupt,
			setup: func(t *testing.T, state string) {
				mkdirPrivate(t, filepath.Join(state, "ops", "op-1"))
			},
		},
		{
			name: "unsafe_event_mode", code: codePermission,
			setup: func(t *testing.T, state string) {
				writeOperation(t, state, "op-1", eventRecord{Kind: "STAGED"})
				ev := filepath.Join(state, "ops", "op-1", "events", padSeq(1))
				if err := os.Chmod(ev, 0o666); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "event_gap", code: codeStateCorrupt,
			setup: func(t *testing.T, state string) {
				writeJSON(t, filepath.Join(state, "ops", "op-1", "intent.json"), intentRecord{
					Schema: intentSchema, OperationID: "op-1", CreatedAt: ts(testNow),
				})
				writeJSON(t, filepath.Join(state, "ops", "op-1", "events", padSeq(2)), eventRecord{
					Schema: eventSchema, OperationID: "op-1", Seq: 2, At: ts(testNow), Kind: "STAGED",
				})
			},
		},
		{
			name: "corrupt_checkpoint", code: codeStateCorrupt,
			setup: func(t *testing.T, state string) {
				writeOperation(t, state, "op-1", eventRecord{Kind: "STAGED"})
				writeRaw(t, filepath.Join(state, "ops", "op-1", "checkpoint.json"), []byte("{bad"), 0o600)
			},
		},
		{
			name: "corrupt_pin", code: codeStateCorrupt,
			setup: func(t *testing.T, state string) {
				writeRaw(t, filepath.Join(state, "pins", "p.json"), []byte("{bad"), 0o600)
			},
		},
		{
			name: "opsjournal_shaped_pin_unsupported", code: codeStateCorrupt,
			setup: func(t *testing.T, state string) {
				writeRaw(t, filepath.Join(state, "pins", "opj.json"), []byte(`{
  "schema_version": 1,
  "pin_id": "p",
  "artifact_digest": "`+dig('1')+`",
  "lease_until": "`+ts(testNow.Add(time.Hour))+`"
}
`), 0o600)
			},
		},
		{
			name: "unsafe_pin_dir", code: codePermission,
			setup: func(t *testing.T, state string) {
				mkdirPrivate(t, filepath.Join(state, "pins"))
				if err := os.Chmod(filepath.Join(state, "pins"), 0o777); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "corrupt_source_state", code: codeStateCorrupt,
			setup: func(t *testing.T, state string) {
				writeRaw(t, filepath.Join(state, "sources", "example.json"), []byte("{bad"), 0o600)
			},
		},
		{
			name: "unsafe_source_dir", code: codePermission,
			setup: func(t *testing.T, state string) {
				writeSourceState(t, state, validSourceState("example", dig('1'), dig('2')))
				if err := os.Chmod(filepath.Join(state, "sources"), 0o755); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "invalid_source_lock_name", code: codeStateCorrupt,
			setup: func(t *testing.T, state string) {
				mkdirPrivate(t, filepath.Join(state, "sources", "locks"))
				writeRaw(t, filepath.Join(state, "sources", "locks", "not-a-source.lock"), nil, 0o600)
			},
		},
		{
			name: "unsafe_source_lock_mode", code: codePermission,
			setup: func(t *testing.T, state string) {
				mkdirPrivate(t, filepath.Join(state, "sources", "locks"))
				writeRaw(t, filepath.Join(state, "sources", "locks", "source-example.lock"), nil, 0o640)
			},
		},
		{
			name: "source_state_id_mismatch", code: codeStateCorrupt,
			setup: func(t *testing.T, state string) {
				writeSourceState(t, state, validSourceState("example", dig('1'), dig('2')))
				old := filepath.Join(state, "sources", "example.json")
				data, err := os.ReadFile(old)
				if err != nil {
					t.Fatal(err)
				}
				writeRaw(t, filepath.Join(state, "sources", "other.json"), data, 0o600)
				if err := os.Remove(old); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "state", "v1")
			mkdirPrivate(t, state)
			tc.setup(t, state)
			before := snapshotTree(t, state)
			_, err := SnapshotReadOnly(context.Background(), state, testNow, Limits{})
			requireCode(t, err, tc.code)
			assertTreeEqual(t, "failed SnapshotReadOnly tree", before, snapshotTree(t, state))
		})
	}
}

func TestSnapshotReadOnlyLimits(t *testing.T) {
	newState := func(t *testing.T) string {
		t.Helper()
		state := filepath.Join(t.TempDir(), "state", "v1")
		mkdirPrivate(t, state)
		writeOperation(t, state, "op-1", eventRecord{Kind: "CLASSIFIED", Classification: "PARTIAL", Workspace: "ws"})
		return state
	}

	t.Run("scan_entries", func(t *testing.T) {
		state := newState(t)
		_, err := SnapshotReadOnly(context.Background(), state, testNow, Limits{MaxScanEntries: 1})
		ce := requireCode(t, err, codeStateCorrupt)
		if ce.Reason != "scan_limit" {
			t.Fatalf("reason = %q, want scan_limit", ce.Reason)
		}
		if ce.ScannedEntries <= 0 || ce.ScannedEntries > 1 || ce.ScanLimit != 1 {
			t.Fatalf("scan limit context: %+v", ce)
		}
		if ce.ReadLimit != defaultMaxReadByte || ce.DepthLimit != defaultMaxDepth {
			t.Fatalf("scan limit fixed context: %+v", ce)
		}
	})
	t.Run("read_bytes", func(t *testing.T) {
		state := newState(t)
		_, err := SnapshotReadOnly(context.Background(), state, testNow, Limits{MaxReadBytes: 1})
		ce := requireCode(t, err, codeStateCorrupt)
		if ce.Reason != "read_limit" {
			t.Fatalf("reason = %q, want read_limit", ce.Reason)
		}
		if ce.ScannedEntries <= 0 || ce.ReadLimit != 1 || ce.ScanLimit != defaultMaxEntries {
			t.Fatalf("read limit context: %+v", ce)
		}
	})
	t.Run("record_bytes", func(t *testing.T) {
		state := newState(t)
		_, err := SnapshotReadOnly(context.Background(), state, testNow, Limits{MaxRecordBytes: 1})
		ce := requireCode(t, err, codeStateCorrupt)
		if ce.Reason != "oversized" {
			t.Fatalf("reason = %q, want oversized", ce.Reason)
		}
	})
	t.Run("depth", func(t *testing.T) {
		state := newState(t)
		writeJSON(t, filepath.Join(state, "pins", "a", "b", "pin.json"), pinRecord{
			Schema: pinSchema, Digest: dig('1'), ExpiresAt: ts(testNow.Add(time.Hour)),
		})
		_, err := SnapshotReadOnly(context.Background(), state, testNow, Limits{MaxScanDepth: 1})
		ce := requireCode(t, err, codeStateCorrupt)
		if ce.Reason != "depth_limit" {
			t.Fatalf("reason = %q, want depth_limit", ce.Reason)
		}
		if ce.ScannedEntries <= 0 || ce.DepthLimit != 1 || ce.ScanLimit != defaultMaxEntries {
			t.Fatalf("depth limit context: %+v", ce)
		}
	})
	t.Run("zero_limits_defaults", func(t *testing.T) {
		state := newState(t)
		refs, err := SnapshotReadOnly(context.Background(), state, testNow, Limits{})
		if err != nil {
			t.Fatalf("zero limits: %v", err)
		}
		if !refs.PendingOpIDs["op-1"] || !refs.Workspaces["ws"] {
			t.Fatalf("unexpected refs: %+v", refs)
		}
	})
}

func TestNormalizeLimitsClampsAboveFixedMaxima(t *testing.T) {
	cfg := normalizeLimits(Limits{
		MaxScanEntries: defaultMaxEntries + 1000,
		MaxScanDepth:   defaultMaxDepth + 100,
		MaxReadBytes:   defaultMaxReadByte + 1,
		MaxRecordBytes: defaultMaxRecord + 1,
	})
	if cfg.maxEntries != defaultMaxEntries || cfg.maxDepth != defaultMaxDepth ||
		cfg.maxReadBytes != defaultMaxReadByte || cfg.maxRecordBytes != defaultMaxRecord {
		t.Fatalf("over-max limits not clamped: %+v", cfg)
	}
	cfg = normalizeLimits(Limits{MaxScanEntries: 7, MaxScanDepth: 3, MaxReadBytes: 9, MaxRecordBytes: 5})
	if cfg.maxEntries != 7 || cfg.maxDepth != 3 || cfg.maxReadBytes != 9 || cfg.maxRecordBytes != 5 {
		t.Fatalf("lower positive limits changed: %+v", cfg)
	}
}

func TestSnapshotReadOnlyBoundedLargeDirectory(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state", "v1")
	mkdirPrivate(t, state)
	pinsDir := filepath.Join(state, "pins")
	mkdirPrivate(t, pinsDir)
	for i := 0; i < 300; i++ {
		writeJSON(t, filepath.Join(pinsDir, fmt.Sprintf("pin-%03d.json", i)), pinRecord{
			Schema: pinSchema, Digest: dig('a'), ExpiresAt: ts(testNow.Add(time.Hour)),
		})
	}
	before := snapshotTree(t, state)
	_, err := SnapshotReadOnly(context.Background(), state, testNow, Limits{MaxScanEntries: 10})
	ce := requireCode(t, err, codeStateCorrupt)
	if ce.Reason != "scan_limit" {
		t.Fatalf("reason = %q, want scan_limit", ce.Reason)
	}
	if ce.ScannedEntries != 10 || ce.ScanLimit != 10 {
		t.Fatalf("bounded scan context: %+v", ce)
	}
	assertTreeEqual(t, "bounded scan zero-write", before, snapshotTree(t, state))
}

func TestSnapshotUnderExistingStateLockUnsafeLock(t *testing.T) {
	setup := func(t *testing.T, mode os.FileMode) (string, string) {
		t.Helper()
		state := filepath.Join(t.TempDir(), "state", "v1")
		mkdirPrivate(t, state)
		writeOperation(t, state, "op-1", eventRecord{Kind: "STAGED"})
		mkdirPrivate(t, filepath.Join(state, "locks"))
		lockPath := filepath.Join(state, "locks", "state.lock")
		writeRaw(t, lockPath, nil, mode)
		return state, lockPath
	}

	t.Run("symlink_lock", func(t *testing.T) {
		state := filepath.Join(t.TempDir(), "state", "v1")
		mkdirPrivate(t, state)
		mkdirPrivate(t, filepath.Join(state, "locks"))
		outside := filepath.Join(t.TempDir(), "outside-lock")
		writeRaw(t, outside, nil, 0o600)
		if err := os.Symlink(outside, filepath.Join(state, "locks", "state.lock")); err != nil {
			t.Fatal(err)
		}
		before := snapshotTree(t, state)
		_, err := SnapshotUnderExistingStateLock(context.Background(), state, testNow, Limits{})
		requireCode(t, err, codePermission)
		assertTreeEqual(t, "symlink lock tree", before, snapshotTree(t, state))
		if _, err := os.Lstat(outside); err != nil {
			t.Fatalf("symlink target touched: %v", err)
		}
	})

	t.Run("wrong_mode_not_chmodded", func(t *testing.T) {
		state, lockPath := setup(t, 0o644)
		before := snapshotTree(t, state)
		_, err := SnapshotUnderExistingStateLock(context.Background(), state, testNow, Limits{})
		requireCode(t, err, codePermission)
		info, lerr := os.Lstat(lockPath)
		if lerr != nil {
			t.Fatal(lerr)
		}
		if info.Mode().Perm() != 0o644 {
			t.Fatalf("existing lock mode changed to %04o", info.Mode().Perm())
		}
		assertTreeEqual(t, "wrong-mode lock tree", before, snapshotTree(t, state))
	})

	t.Run("unsafe_state_root", func(t *testing.T) {
		state := filepath.Join(t.TempDir(), "state", "v1")
		mkdirPrivate(t, state)
		if err := os.Chmod(state, 0o777); err != nil {
			t.Fatal(err)
		}
		_, err := SnapshotUnderExistingStateLock(context.Background(), state, testNow, Limits{})
		requireCode(t, err, codePermission)
	})
}

func mustChmodMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s %v: %v", path, mode, err)
	}
}

func TestSnapshotReadOnlyStrictDirectoryModes(t *testing.T) {
	type modeCase struct {
		name string
		mode os.FileMode
	}
	modes := []modeCase{
		{"0750", 0o750},
		{"0755", 0o755},
		{"sticky", 0o700 | os.ModeSticky},
		{"setgid", 0o700 | os.ModeSetgid},
	}
	scenarios := []struct {
		name  string
		setup func(t *testing.T, state string) string
	}{
		{
			name: "state_root",
			setup: func(t *testing.T, state string) string {
				return state
			},
		},
		{
			name: "ops_dir",
			setup: func(t *testing.T, state string) string {
				mkdirPrivate(t, filepath.Join(state, "ops"))
				return filepath.Join(state, "ops")
			},
		},
		{
			name: "ops_entry_dir",
			setup: func(t *testing.T, state string) string {
				writeOperation(t, state, "op-1", eventRecord{Kind: "STAGED"})
				return filepath.Join(state, "ops", "op-1")
			},
		},
		{
			name: "events_dir",
			setup: func(t *testing.T, state string) string {
				writeOperation(t, state, "op-1", eventRecord{Kind: "STAGED"})
				return filepath.Join(state, "ops", "op-1", "events")
			},
		},
		{
			name: "pins_dir",
			setup: func(t *testing.T, state string) string {
				mkdirPrivate(t, filepath.Join(state, "pins"))
				return filepath.Join(state, "pins")
			},
		},
		{
			name: "leases_dir",
			setup: func(t *testing.T, state string) string {
				mkdirPrivate(t, filepath.Join(state, "leases"))
				return filepath.Join(state, "leases")
			},
		},
		{
			name: "sources_dir",
			setup: func(t *testing.T, state string) string {
				writeSourceState(t, state, validSourceState("example", dig('1'), dig('2')))
				return filepath.Join(state, "sources")
			},
		},
		{
			name: "sources_locks_dir",
			setup: func(t *testing.T, state string) string {
				writeSourceState(t, state, validSourceState("example", dig('1'), dig('2')))
				locksDir := filepath.Join(state, "sources", "locks")
				mkdirPrivate(t, locksDir)
				return locksDir
			},
		},
	}
	for _, sc := range scenarios {
		for _, mc := range modes {
			t.Run(sc.name+"_"+mc.name, func(t *testing.T) {
				state := filepath.Join(t.TempDir(), "state", "v1")
				mkdirPrivate(t, state)
				target := sc.setup(t, state)
				mustChmodMode(t, target, mc.mode)
				info, err := os.Lstat(target)
				if err != nil {
					t.Fatal(err)
				}
				if mc.mode&os.ModeSticky != 0 && info.Mode()&os.ModeSticky == 0 {
					t.Fatalf("sticky bit not set on %s: %v", target, info.Mode())
				}
				if mc.mode&os.ModeSetgid != 0 && info.Mode()&os.ModeSetgid == 0 {
					t.Fatalf("setgid bit not set on %s: %v", target, info.Mode())
				}
				before := snapshotTree(t, state)
				_, err = SnapshotReadOnly(context.Background(), state, testNow, Limits{})
				requireCode(t, err, codePermission)
				assertTreeEqual(t, "strict dir mode zero-write", before, snapshotTree(t, state))
			})
		}
	}
}
