package repair

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

var fixedNow = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

func fixedClock() time.Time { return fixedNow }

func mkdirPrivate(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func writeRaw(t *testing.T, path string, data []byte) {
	t.Helper()
	mkdirPrivate(t, filepath.Dir(path))
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func writeJSONFile(t *testing.T, path string, v any) []byte {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("marshal %s: %v", path, err)
	}
	data = append(data, '\n')
	writeRaw(t, path, data)
	return data
}

type fixture struct {
	base   string
	state  string
	cache  string
	pacman string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	base := t.TempDir()
	f := &fixture{
		base:   base,
		state:  filepath.Join(base, "state", "v1"),
		cache:  filepath.Join(base, "cache", "v1"),
		pacman: filepath.Join(base, "pacman"),
	}
	mkdirPrivate(t, f.state)
	mkdirPrivate(t, f.cache)
	mkdirPrivate(t, f.pacman)
	// Pacman-like sentinel files that must never be modified or deleted.
	writeRaw(t, filepath.Join(f.pacman, "db", "db.lck"), []byte("PACMAN-LOCK-SENTINEL\n"))
	writeRaw(t, filepath.Join(f.pacman, "db", "local", "ALPM_DB_VERSION"), []byte("9\n"))
	writeRaw(t, filepath.Join(f.pacman, "db", "sync", "core.db"), []byte("PACKMAN-SYNC-DB-SENTINEL\n"))
	writeRaw(t, filepath.Join(f.pacman, "cache", "pkg", "foo-1.0-1-x86_64.pkg.tar.zst"), []byte("PACKAGE-SENTINEL\n"))
	writeRaw(t, filepath.Join(f.pacman, "log", "pacman.log"), []byte("[pacman] log sentinel\n"))
	writeRaw(t, filepath.Join(f.pacman, "keyring", "trusted.gpg"), []byte("KEYRING-SENTINEL\n"))
	return f
}

type snapEntry struct {
	Kind   string
	Mode   os.FileMode
	Data   string
	Target string
}

func snapshotTree(t *testing.T, root string) map[string]snapEntry {
	t.Helper()
	out := make(map[string]snapEntry)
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

func assertSnapshotsEqual(t *testing.T, label string, before, after map[string]snapEntry) {
	t.Helper()
	if reflect.DeepEqual(before, after) {
		return
	}
	var keys []string
	for k := range before {
		keys = append(keys, k)
	}
	for k := range after {
		if _, ok := before[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var diffs []string
	for _, k := range keys {
		b, bok := before[k]
		a, aok := after[k]
		if bok != aok || b != a {
			diffs = append(diffs, k)
		}
	}
	t.Fatalf("%s changed at paths: %v", label, diffs)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func writeIntent(t *testing.T, state, id string) []byte {
	t.Helper()
	return writeJSONFile(t, filepath.Join(state, "ops", id, "intent.json"), Intent{
		Schema:      IntentSchema,
		OperationID: id,
		CreatedAt:   formatTimestamp(fixedNow),
		Operation:   "INSTALL",
	})
}

func writeEvents(t *testing.T, state, id string, evs ...Event) [][]byte {
	t.Helper()
	evDir := filepath.Join(state, "ops", id, "events")
	mkdirPrivate(t, evDir)
	var out [][]byte
	for i := range evs {
		ev := evs[i]
		if ev.Schema == "" {
			ev.Schema = EventSchema
		}
		if ev.OperationID == "" {
			ev.OperationID = id
		}
		if ev.Seq == 0 {
			ev.Seq = int64(i + 1)
		}
		if ev.At == "" {
			ev.At = formatTimestamp(fixedNow)
		}
		if ev.Kind == "" {
			ev.Kind = "STAGED"
		}
		data := writeJSONFile(t, filepath.Join(evDir, eventFileName(ev.Seq)), ev)
		out = append(out, data)
	}
	return out
}

func writePin(t *testing.T, state, sub, name string, p Pin) []byte {
	t.Helper()
	if p.Schema == "" {
		if sub == "leases" {
			p.Schema = LeaseSchema
		} else {
			p.Schema = PinSchema
		}
	}
	return writeJSONFile(t, filepath.Join(state, sub, name), p)
}

type fakeConfirmer struct {
	calls  int
	prompt string
	answer bool
	err    error
	hook   func(context.Context, string) error
}

func (f *fakeConfirmer) Confirm(ctx context.Context, prompt string) (bool, error) {
	f.calls++
	f.prompt = prompt
	if f.hook != nil {
		if err := f.hook(ctx, prompt); err != nil {
			return false, err
		}
	}
	if f.err != nil {
		return false, f.err
	}
	return f.answer, nil
}

func yesConfirmer() *fakeConfirmer { return &fakeConfirmer{answer: true} }

func requireCode(t *testing.T, err error, code string, exit int) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %s (exit %d), got nil", code, exit)
	}
	var re *Error
	if !errors.As(err, &re) {
		t.Fatalf("expected *Error %s, got %T: %v", code, err, err)
	}
	if re.Code != code || re.ExitCode != exit {
		t.Fatalf("got error %s exit %d, want %s exit %d (%v)", re.Code, re.ExitCode, code, exit, err)
	}
	return re
}

func readJSON(t *testing.T, path string, out any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if err := json.Unmarshal(data, out); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
}

func hasAction(recs []ActionRecord, action, target string) bool {
	for _, r := range recs {
		if r.Action == action && r.Target == target && r.Result == "ok" {
			return true
		}
	}
	return false
}

func TestCheckpointRebuildIdempotentAndGated(t *testing.T) {
	f := newFixture(t)
	writeIntent(t, f.state, "op-one")
	origEvents := writeEvents(t, f.state, "op-one",
		Event{Kind: "STAGED", Phase: "STAGED"},
		Event{Kind: "CLASSIFIED", Phase: "VERIFYING", Classification: "UNKNOWN_NEEDS_REVIEW"},
	)
	pacBefore := snapshotTree(t, f.pacman)
	stateBefore := snapshotTree(t, f.state)

	// Check-only plans without confirmation, locks, or writes.
	res, err := Run(context.Background(), Options{
		StateRoot: f.state, Checkpoint: true, CheckOnly: true, Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("check-only: %v", err)
	}
	if !res.CheckOnly || !hasAction(res.Planned, ActionCheckpointRebuild, "ops/op-one/checkpoint.json") {
		t.Fatalf("unexpected check-only result: %+v", res)
	}
	assertSnapshotsEqual(t, "state after check-only", stateBefore, snapshotTree(t, f.state))

	// Missing confirmation policy fails closed before writes.
	_, err = Run(context.Background(), Options{
		StateRoot: f.state, Checkpoint: true, Now: fixedClock,
	})
	requireCode(t, err, CodeConsentRequired, 5)
	assertSnapshotsEqual(t, "state after nil confirm", stateBefore, snapshotTree(t, f.state))

	// Declined confirmation.
	decline := &fakeConfirmer{answer: false}
	_, err = Run(context.Background(), Options{
		StateRoot: f.state, Checkpoint: true, Confirm: decline, Now: fixedClock,
	})
	requireCode(t, err, CodeCancelled, 5)
	if decline.calls != 1 || !strings.Contains(decline.prompt, "checkpoint_rebuild") {
		t.Fatalf("confirmation prompt not actionable: calls=%d prompt=%q", decline.calls, decline.prompt)
	}
	assertSnapshotsEqual(t, "state after decline", stateBefore, snapshotTree(t, f.state))

	// Non-interactive policy maps to consent.required.
	nonTTY := &fakeConfirmer{err: ErrNonInteractive}
	_, err = Run(context.Background(), Options{
		StateRoot: f.state, Checkpoint: true, Confirm: nonTTY, Now: fixedClock,
	})
	requireCode(t, err, CodeConsentRequired, 5)
	assertSnapshotsEqual(t, "state after noninteractive", stateBefore, snapshotTree(t, f.state))

	// Context cancellation before mutation.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = Run(ctx, Options{
		StateRoot: f.state, Checkpoint: true, Confirm: yesConfirmer(), Now: fixedClock,
	})
	requireCode(t, err, CodeCancelled, 5)
	assertSnapshotsEqual(t, "state after cancelled context", stateBefore, snapshotTree(t, f.state))

	// Real rebuild.
	confirm := yesConfirmer()
	res, err = Run(context.Background(), Options{
		StateRoot: f.state, Checkpoint: true, Confirm: confirm, Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("checkpoint run: %v", err)
	}
	if len(res.Repaired) != 1 || !hasAction(res.Repaired, ActionCheckpointRebuild, "ops/op-one/checkpoint.json") {
		t.Fatalf("unexpected result: %+v", res)
	}
	cpPath := filepath.Join(f.state, "ops", "op-one", "checkpoint.json")
	var cp Checkpoint
	readJSON(t, cpPath, &cp)
	if cp.Schema != CheckpointSchema || cp.OperationID != "op-one" || cp.LastSeq != 2 ||
		cp.Classification != "UNKNOWN_NEEDS_REVIEW" || !cp.Unresolved || cp.Phase != "VERIFYING" {
		t.Fatalf("unexpected checkpoint: %+v", cp)
	}
	info, err := os.Lstat(cpPath)
	if err != nil {
		t.Fatalf("stat checkpoint: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("checkpoint mode = %04o, want 0600", info.Mode().Perm())
	}
	for i, orig := range origEvents {
		got, err := os.ReadFile(filepath.Join(f.state, "ops", "op-one", "events", eventFileName(int64(i+1))))
		if err != nil {
			t.Fatalf("read original event %d: %v", i+1, err)
		}
		if string(got) != string(orig) {
			t.Fatalf("event %d was modified", i+1)
		}
	}
	assertSnapshotsEqual(t, "pacman tree", pacBefore, snapshotTree(t, f.pacman))

	// Repeated run is a no-op and preserves checkpoint bytes.
	cpBytes, _ := os.ReadFile(cpPath)
	res, err = Run(context.Background(), Options{
		StateRoot: f.state, Checkpoint: true, Confirm: yesConfirmer(), Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("repeat checkpoint run: %v", err)
	}
	if len(res.Repaired) != 0 {
		t.Fatalf("expected idempotent empty repaired list, got %+v", res.Repaired)
	}
	cpBytes2, _ := os.ReadFile(cpPath)
	if string(cpBytes) != string(cpBytes2) {
		t.Fatalf("checkpoint rewritten on idempotent run")
	}

	// Stale and corrupt checkpoints are rebuilt from immutable events.
	writeJSONFile(t, cpPath, Checkpoint{
		Schema: CheckpointSchema, OperationID: "op-one", LastSeq: 0, Unresolved: false,
	})
	staleRes, err := Run(context.Background(), Options{
		StateRoot: f.state, Checkpoint: true, Confirm: yesConfirmer(), Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("stale checkpoint run: %v", err)
	}
	if !hasAction(staleRes.Repaired, ActionCheckpointRebuild, "ops/op-one/checkpoint.json") {
		t.Fatalf("stale checkpoint not rebuilt: %+v", staleRes.Repaired)
	}
	writeRaw(t, cpPath, []byte("{not-json"))
	corruptRes, err := Run(context.Background(), Options{
		StateRoot: f.state, Checkpoint: true, Confirm: yesConfirmer(), Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("corrupt checkpoint run: %v", err)
	}
	if !hasAction(corruptRes.Repaired, ActionCheckpointRebuild, "ops/op-one/checkpoint.json") {
		t.Fatalf("corrupt checkpoint not rebuilt: %+v", corruptRes.Repaired)
	}
	readJSON(t, cpPath, &cp)
	if cp.LastSeq != 2 || !cp.Unresolved {
		t.Fatalf("rebuilt corrupt checkpoint wrong: %+v", cp)
	}

	// JSON result shape matches CLI success data.
	raw, err := json.Marshal(corruptRes)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("unmarshal result JSON: %v", err)
	}
	if len(obj) != 2 || obj["repaired"] == nil || obj["acknowledged_operations"] == nil {
		t.Fatalf("unexpected JSON result keys: %s", raw)
	}
}

func TestCheckpointRebuildFailsClosedOnCorruptEventLog(t *testing.T) {
	f := newFixture(t)
	writeIntent(t, f.state, "op-bad")
	writeEvents(t, f.state, "op-bad", Event{Kind: "STAGED"})
	// Event seq 2 is corrupt JSON.
	writeRaw(t, filepath.Join(f.state, "ops", "op-bad", "events", eventFileName(2)), []byte("{truncated"))
	before := snapshotTree(t, f.state)
	_, err := Run(context.Background(), Options{
		StateRoot: f.state, Checkpoint: true, Confirm: yesConfirmer(), Now: fixedClock,
	})
	requireCode(t, err, CodeStateCorrupt, 1)
	assertSnapshotsEqual(t, "state after corrupt event checkpoint", before, snapshotTree(t, f.state))
}

func TestQuarantinePreservesEvidenceAndIsIdempotent(t *testing.T) {
	f := newFixture(t)
	// Valid operation that must not be touched.
	writeIntent(t, f.state, "op-good")
	writeEvents(t, f.state, "op-good", Event{Kind: "STAGED", Phase: "STAGED"})

	// Corrupt event in another operation.
	writeIntent(t, f.state, "op-bad")
	writeEvents(t, f.state, "op-bad", Event{Kind: "STAGED"})
	badEventRel := "ops/op-bad/events/" + eventFileName(2)
	badEventBytes := []byte("{corrupt-event")
	writeRaw(t, filepath.Join(f.state, filepath.FromSlash(badEventRel)), badEventBytes)

	// Corrupt checkpoint content (derived, but still quarantined by --quarantine).
	writeIntent(t, f.state, "op-cp")
	writeEvents(t, f.state, "op-cp", Event{Kind: "STAGED"})
	writeRaw(t, filepath.Join(f.state, "ops", "op-cp", "checkpoint.json"), []byte("{bad-checkpoint"))

	// Corrupt pin.
	writeRaw(t, filepath.Join(f.state, "pins", "bad-pin.json"), []byte("{bad-pin"))

	// Symlink event pointing outside state must be quarantined as a link, never
	// followed; the pacman target must remain intact.
	writeIntent(t, f.state, "op-link")
	writeEvents(t, f.state, "op-link", Event{Kind: "STAGED"})
	linkEvent := filepath.Join(f.state, "ops", "op-link", "events", eventFileName(2))
	linkTarget := filepath.Join(f.pacman, "db", "db.lck")
	if err := os.Symlink(linkTarget, linkEvent); err != nil {
		t.Fatalf("create symlink event: %v", err)
	}

	// Consent/approval/keyring evidence (even malformed) must never be moved.
	approvalPath := filepath.Join(f.state, "approvals", "keep.json")
	consentPath := filepath.Join(f.state, "consents", "keep.json")
	keyPath := filepath.Join(f.state, "keyrings", "src", "key.asc")
	writeRaw(t, approvalPath, []byte("{corrupt-approval-must-stay"))
	writeRaw(t, consentPath, []byte("{corrupt-consent-must-stay"))
	writeRaw(t, keyPath, []byte("PUBLIC-KEY-SENTINEL"))
	evidenceBefore := map[string][]byte{}
	for _, p := range []string{approvalPath, consentPath, keyPath} {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read evidence: %v", err)
		}
		evidenceBefore[p] = data
	}
	pacBefore := snapshotTree(t, f.pacman)
	stateBefore := snapshotTree(t, f.state)

	res, err := Run(context.Background(), Options{
		StateRoot: f.state, Quarantine: true, CheckOnly: true, Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("check-only quarantine: %v", err)
	}
	if len(res.Planned) < 4 || !hasAction(res.Planned, ActionQuarantine, badEventRel) {
		t.Fatalf("unexpected planned quarantine: %+v", res.Planned)
	}
	assertSnapshotsEqual(t, "state after quarantine check-only", stateBefore, snapshotTree(t, f.state))

	_, err = Run(context.Background(), Options{
		StateRoot: f.state, Quarantine: true, Confirm: &fakeConfirmer{answer: false}, Now: fixedClock,
	})
	requireCode(t, err, CodeCancelled, 5)
	assertSnapshotsEqual(t, "state after quarantine cancel", stateBefore, snapshotTree(t, f.state))

	confirm := yesConfirmer()
	res, err = Run(context.Background(), Options{
		StateRoot: f.state, Quarantine: true, Confirm: confirm, Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("quarantine run: %v", err)
	}
	if !hasAction(res.Repaired, ActionQuarantine, badEventRel) {
		t.Fatalf("missing quarantined result for %s: %+v", badEventRel, res.Repaired)
	}
	// Originals moved away.
	for _, rel := range []string{badEventRel, "ops/op-cp/checkpoint.json", "pins/bad-pin.json"} {
		if _, err := os.Lstat(filepath.Join(f.state, filepath.FromSlash(rel))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("corrupt file %s still exists (err=%v)", rel, err)
		}
	}
	if _, err := os.Lstat(linkEvent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("symlink event still exists (err=%v)", err)
	}

	// Inspect quarantine records.
	qroot := filepath.Join(f.state, "quarantine")
	entries, err := os.ReadDir(qroot)
	if err != nil {
		t.Fatalf("read quarantine dir: %v", err)
	}
	if len(entries) < 4 {
		t.Fatalf("expected >=4 quarantined items, got %d", len(entries))
	}
	origPaths := map[string]bool{}
	var badReasonPath string
	for _, de := range entries {
		if !de.IsDir() {
			t.Fatalf("quarantine entry %s is not a directory", de.Name())
		}
		qdir := filepath.Join(qroot, de.Name())
		qinfo, err := os.Lstat(qdir)
		if err != nil {
			t.Fatalf("stat quarantine dir: %v", err)
		}
		if qinfo.Mode().Perm() != 0o700 {
			t.Fatalf("quarantine dir mode %04o, want 0700", qinfo.Mode().Perm())
		}
		var reason QuarantineReason
		reasonPath := filepath.Join(qdir, "reason.json")
		readJSON(t, reasonPath, &reason)
		rinfo, _ := os.Lstat(reasonPath)
		if rinfo.Mode().Perm() != 0o600 {
			t.Fatalf("reason.json mode %04o, want 0600", rinfo.Mode().Perm())
		}
		if reason.Schema != QuarantineReasonSchema || reason.OriginalPath == "" || reason.Reason == "" ||
			len(reason.Detail) > 256 || reason.QuarantinedAt == "" {
			t.Fatalf("bad quarantine reason: %+v", reason)
		}
		if _, err := os.Lstat(filepath.Join(qdir, "item")); err != nil {
			t.Fatalf("quarantine item missing for %s: %v", reason.OriginalPath, err)
		}
		origPaths[reason.OriginalPath] = true
		if reason.OriginalPath == badEventRel {
			got, _ := os.ReadFile(filepath.Join(qdir, "item"))
			if string(got) != string(badEventBytes) {
				t.Fatalf("quarantined bytes changed: %q", got)
			}
			if reason.SHA256 == "" {
				t.Fatalf("expected content hash in quarantine record: %+v", reason)
			}
			badReasonPath = reasonPath
		}
		if reason.OriginalPath == "ops/op-link/events/"+eventFileName(2) {
			itemInfo, err := os.Lstat(filepath.Join(qdir, "item"))
			if err != nil {
				t.Fatalf("stat quarantined symlink: %v", err)
			}
			if itemInfo.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("quarantined event was followed instead of preserving symlink")
			}
			if reason.Reason != "symlink" {
				t.Fatalf("symlink reason = %q", reason.Reason)
			}
		}
	}
	for _, want := range []string{badEventRel, "ops/op-cp/checkpoint.json", "pins/bad-pin.json"} {
		if !origPaths[want] {
			t.Fatalf("missing quarantine record for %s; got %v", want, origPaths)
		}
	}
	if badReasonPath == "" {
		t.Fatalf("did not find reason record for bad event")
	}

	// Valid operation, evidence, and pacman sentinels untouched.
	for p, want := range evidenceBefore {
		got, err := os.ReadFile(p)
		if err != nil || string(got) != string(want) {
			t.Fatalf("evidence %s was modified/deleted (err=%v)", p, err)
		}
	}
	for _, rel := range []string{"ops/op-good/intent.json", "ops/op-good/events/" + eventFileName(1)} {
		if _, err := os.Lstat(filepath.Join(f.state, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("valid file %s was touched: %v", rel, err)
		}
	}
	assertSnapshotsEqual(t, "pacman tree", pacBefore, snapshotTree(t, f.pacman))
	// Symlink target remains untouched as well.
	if data, _ := os.ReadFile(linkTarget); string(data) != "PACMAN-LOCK-SENTINEL\n" {
		t.Fatalf("symlink target modified: %q", data)
	}

	// Repeated quarantine run makes no further changes.
	afterFirst := snapshotTree(t, f.state)
	res, err = Run(context.Background(), Options{
		StateRoot: f.state, Quarantine: true, Confirm: yesConfirmer(), Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("repeat quarantine: %v", err)
	}
	if len(res.Repaired) != 0 {
		t.Fatalf("expected idempotent quarantine, got %+v", res.Repaired)
	}
	assertSnapshotsEqual(t, "state after repeat quarantine", afterFirst, snapshotTree(t, f.state))
}

func TestReleasePinsSafetyRulesAndIdempotency(t *testing.T) {
	f := newFixture(t)
	digest := func(c byte) string { return strings.Repeat(string(c), 64) }
	digestA := digest('a')
	digestB := digest('b')
	digestC := digest('c')
	digestD := digest('d')
	digestE := digest('e')
	digestF := digest('f')
	digestG := strings.Repeat("1", 64)
	digestH := strings.Repeat("2", 64)

	writeIntent(t, f.state, "op-unres")
	writeEvents(t, f.state, "op-unres", Event{
		Kind: "CLASSIFIED", Classification: "PARTIAL", Artifacts: []string{digestA}, Workspace: "ws-keep",
	})
	writeIntent(t, f.state, "op-res")
	writeEvents(t, f.state, "op-res", Event{Kind: "CLASSIFIED", Classification: "SUCCEEDED_VERIFIED"})

	past := formatTimestamp(fixedNow.Add(-time.Hour))
	future := formatTimestamp(fixedNow.Add(time.Hour))
	writePin(t, f.state, "pins", "pin-expired.json", Pin{Digest: digestB, ExpiresAt: past})
	writePin(t, f.state, "pins", "pin-unres-digest.json", Pin{Digest: digestA, ExpiresAt: past})
	writePin(t, f.state, "pins", "pin-unres-op.json", Pin{OperationID: "op-unres", Digest: digestC, ExpiresAt: past})
	writePin(t, f.state, "pins", "pin-resolved-op.json", Pin{OperationID: "op-res", Digest: digestD})
	writePin(t, f.state, "pins", "pin-live-pid.json", Pin{Digest: digestE, PID: os.Getpid(), ExpiresAt: past})
	writePin(t, f.state, "pins", "pin-dead-pid.json", Pin{Digest: digestF, PID: 1 << 30})
	writePin(t, f.state, "pins", "pin-retention.json", Pin{Digest: digestG, ExpiresAt: future})
	writePin(t, f.state, "pins", "pin-retention-forever.json", Pin{Digest: digestH})
	writePin(t, f.state, "leases", "lease-expired.json", Pin{Digest: digestB, ExpiresAt: past})
	writePin(t, f.state, "leases", "lease-unres-workspace.json", Pin{Workspace: "ws-keep", ExpiresAt: past})

	wantReleased := []string{
		"pins/pin-expired.json",
		"pins/pin-resolved-op.json",
		"pins/pin-dead-pid.json",
		"leases/lease-expired.json",
	}
	wantKept := []string{
		"pins/pin-unres-digest.json",
		"pins/pin-unres-op.json",
		"pins/pin-live-pid.json",
		"pins/pin-retention.json",
		"pins/pin-retention-forever.json",
		"leases/lease-unres-workspace.json",
	}
	pacBefore := snapshotTree(t, f.pacman)
	stateBefore := snapshotTree(t, f.state)

	res, err := Run(context.Background(), Options{
		StateRoot: f.state, ReleasePins: true, CheckOnly: true, Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("check-only release-pins: %v", err)
	}
	if len(res.Planned) != len(wantReleased) {
		t.Fatalf("planned release = %+v, want %v", res.Planned, wantReleased)
	}
	for _, rel := range wantReleased {
		if !hasAction(res.Planned, ActionReleasePins, rel) {
			t.Fatalf("missing planned release for %s: %+v", rel, res.Planned)
		}
	}
	assertSnapshotsEqual(t, "state after release-pins check-only", stateBefore, snapshotTree(t, f.state))

	res, err = Run(context.Background(), Options{
		StateRoot: f.state, ReleasePins: true, Confirm: yesConfirmer(), Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("release-pins run: %v", err)
	}
	if len(res.Repaired) != len(wantReleased) {
		t.Fatalf("repaired = %+v, want %v", res.Repaired, wantReleased)
	}
	for _, rel := range wantReleased {
		if !hasAction(res.Repaired, ActionReleasePins, rel) {
			t.Fatalf("missing release result for %s", rel)
		}
		if _, err := os.Lstat(filepath.Join(f.state, filepath.FromSlash(rel))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("released pin %s still exists (err=%v)", rel, err)
		}
	}
	for _, rel := range wantKept {
		if _, err := os.Lstat(filepath.Join(f.state, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("kept pin %s missing: %v", rel, err)
		}
	}
	assertSnapshotsEqual(t, "pacman tree", pacBefore, snapshotTree(t, f.pacman))

	afterFirst := snapshotTree(t, f.state)
	res, err = Run(context.Background(), Options{
		StateRoot: f.state, ReleasePins: true, Confirm: yesConfirmer(), Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("repeat release-pins: %v", err)
	}
	if len(res.Repaired) != 0 {
		t.Fatalf("expected idempotent release-pins, got %+v", res.Repaired)
	}
	assertSnapshotsEqual(t, "state after repeat release-pins", afterFirst, snapshotTree(t, f.state))
}

func TestReleasePinsFailsClosedOnCorruptPin(t *testing.T) {
	f := newFixture(t)
	past := formatTimestamp(fixedNow.Add(-time.Hour))
	writePin(t, f.state, "pins", "expired.json", Pin{Digest: strings.Repeat("a", 64), ExpiresAt: past})
	writeRaw(t, filepath.Join(f.state, "pins", "corrupt.json"), []byte("{bad"))
	before := snapshotTree(t, f.state)
	confirm := yesConfirmer()
	_, err := Run(context.Background(), Options{
		StateRoot: f.state, ReleasePins: true, Confirm: confirm, Now: fixedClock,
	})
	requireCode(t, err, CodeStateCorrupt, 1)
	if confirm.calls != 0 {
		t.Fatalf("confirmation should not be called on invalid state")
	}
	assertSnapshotsEqual(t, "state after corrupt pin release-pins", before, snapshotTree(t, f.state))
}

func TestAcknowledgeOperationAppendsResolutionOnly(t *testing.T) {
	f := newFixture(t)
	writeIntent(t, f.state, "op-ack")
	origEvents := writeEvents(t, f.state, "op-ack", Event{
		Kind: "CLASSIFIED", Phase: "VERIFYING", Classification: "UNKNOWN_NEEDS_REVIEW",
	})
	eventsDir := filepath.Join(f.state, "ops", "op-ack", "events")
	pacBefore := snapshotTree(t, f.pacman)
	before := snapshotTree(t, f.state)

	// Malformed id and invalid resolution are usage errors.
	_, err := Run(context.Background(), Options{
		StateRoot: f.state, AcknowledgeOperation: "bad/id", Resolution: ResolutionNoChangeVerified,
		CheckOnly: true, Now: fixedClock,
	})
	requireCode(t, err, CodeUsageInvalidArgument, 2)
	_, err = Run(context.Background(), Options{
		StateRoot: f.state, AcknowledgeOperation: "op-ack", Resolution: "nope",
		CheckOnly: true, Now: fixedClock,
	})
	requireCode(t, err, CodeUsageInvalidArgument, 2)
	_, err = Run(context.Background(), Options{
		StateRoot: f.state, AcknowledgeOperation: "op-ack", CheckOnly: true, Now: fixedClock,
	})
	requireCode(t, err, CodeUsageMissingArgument, 2)

	// Well-formed but missing operation is not found.
	confirm := yesConfirmer()
	_, err = Run(context.Background(), Options{
		StateRoot: f.state, AcknowledgeOperation: "op-missing", Resolution: ResolutionNoChangeVerified,
		Confirm: confirm, Now: fixedClock,
	})
	requireCode(t, err, CodeOperationNotFound, 4)
	if confirm.calls != 0 {
		t.Fatalf("confirmation should not run for missing operation")
	}
	assertSnapshotsEqual(t, "state after missing operation", before, snapshotTree(t, f.state))

	// Check-only plans acknowledgment without writing.
	res, err := Run(context.Background(), Options{
		StateRoot: f.state, AcknowledgeOperation: "op-ack", Resolution: ResolutionNoChangeVerified,
		CheckOnly: true, Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("check-only acknowledge: %v", err)
	}
	if !hasAction(res.Planned, ActionAcknowledgeOperation, "op-ack") {
		t.Fatalf("missing planned acknowledgment: %+v", res.Planned)
	}
	if len(res.AcknowledgedOperations) != 0 {
		t.Fatalf("check-only must not acknowledge: %+v", res.AcknowledgedOperations)
	}
	assertSnapshotsEqual(t, "state after check-only acknowledge", before, snapshotTree(t, f.state))

	// Declined confirmation writes nothing.
	_, err = Run(context.Background(), Options{
		StateRoot: f.state, AcknowledgeOperation: "op-ack", Resolution: ResolutionNoChangeVerified,
		Confirm: &fakeConfirmer{answer: false}, Now: fixedClock,
	})
	requireCode(t, err, CodeCancelled, 5)
	assertSnapshotsEqual(t, "state after declined acknowledge", before, snapshotTree(t, f.state))

	// Record explicit resolution event + refreshed checkpoint.
	confirm = yesConfirmer()
	res, err = Run(context.Background(), Options{
		StateRoot: f.state, AcknowledgeOperation: "op-ack", Resolution: ResolutionNoChangeVerified,
		Confirm: confirm, Actor: "test-operator", Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("acknowledge run: %v", err)
	}
	if len(res.AcknowledgedOperations) != 1 || res.AcknowledgedOperations[0] != "op-ack" {
		t.Fatalf("acknowledged_operations = %+v", res.AcknowledgedOperations)
	}
	if !hasAction(res.Repaired, ActionAcknowledgeOperation, "op-ack") {
		t.Fatalf("missing repair record: %+v", res.Repaired)
	}
	// Original event untouched.
	gotOrig, err := os.ReadFile(filepath.Join(eventsDir, eventFileName(1)))
	if err != nil || string(gotOrig) != string(origEvents[0]) {
		t.Fatalf("prior event modified (err=%v)", err)
	}
	var ev2 Event
	ev2Path := filepath.Join(eventsDir, eventFileName(2))
	readJSON(t, ev2Path, &ev2)
	if ev2.Schema != EventSchema || ev2.OperationID != "op-ack" || ev2.Seq != 2 || ev2.Kind != "RESOLUTION_RECORDED" ||
		ev2.Resolution != ResolutionNoChangeVerified || ev2.Actor != "test-operator" ||
		ev2.Evidence == "" || ev2.At != formatTimestamp(fixedNow) {
		t.Fatalf("unexpected resolution event: %+v", ev2)
	}
	ev2Info, _ := os.Lstat(ev2Path)
	if ev2Info.Mode().Perm() != 0o600 {
		t.Fatalf("resolution event mode %04o, want 0600", ev2Info.Mode().Perm())
	}
	var cp Checkpoint
	readJSON(t, filepath.Join(f.state, "ops", "op-ack", "checkpoint.json"), &cp)
	if cp.Schema != CheckpointSchema || cp.OperationID != "op-ack" || cp.LastSeq != 2 ||
		cp.Classification != "UNKNOWN_NEEDS_REVIEW" || cp.Unresolved || cp.Resolution != ResolutionNoChangeVerified {
		t.Fatalf("unexpected checkpoint after acknowledgment: %+v", cp)
	}

	// Repeating same resolution is idempotent: no new event, same success data.
	ev2Bytes, _ := os.ReadFile(ev2Path)
	cpBytes, _ := os.ReadFile(filepath.Join(f.state, "ops", "op-ack", "checkpoint.json"))
	res, err = Run(context.Background(), Options{
		StateRoot: f.state, AcknowledgeOperation: "op-ack", Resolution: ResolutionNoChangeVerified,
		Confirm: yesConfirmer(), Actor: "test-operator", Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("repeat acknowledge: %v", err)
	}
	if len(res.Repaired) != 0 || len(res.AcknowledgedOperations) != 1 || res.AcknowledgedOperations[0] != "op-ack" {
		t.Fatalf("unexpected repeat acknowledge result: %+v", res)
	}
	entries, _ := os.ReadDir(eventsDir)
	if len(entries) != 2 {
		t.Fatalf("repeat acknowledge added event files: %d", len(entries))
	}
	ev2Bytes2, _ := os.ReadFile(ev2Path)
	cpBytes2, _ := os.ReadFile(filepath.Join(f.state, "ops", "op-ack", "checkpoint.json"))
	if string(ev2Bytes) != string(ev2Bytes2) || string(cpBytes) != string(cpBytes2) {
		t.Fatalf("repeat acknowledge modified files")
	}

	// A different resolution appends a new event while preserving history.
	res, err = Run(context.Background(), Options{
		StateRoot: f.state, AcknowledgeOperation: "op-ack", Resolution: ResolutionPartialAccepted,
		Confirm: yesConfirmer(), Actor: "test-operator", Now: func() time.Time { return fixedNow.Add(time.Minute) },
	})
	if err != nil {
		t.Fatalf("second-resolution acknowledge: %v", err)
	}
	if !hasAction(res.Repaired, ActionAcknowledgeOperation, "op-ack") {
		t.Fatalf("expected second resolution record: %+v", res.Repaired)
	}
	var ev3 Event
	readJSON(t, filepath.Join(eventsDir, eventFileName(3)), &ev3)
	if ev3.Seq != 3 || ev3.Kind != "RESOLUTION_RECORDED" || ev3.Resolution != ResolutionPartialAccepted {
		t.Fatalf("unexpected third event: %+v", ev3)
	}
	readJSON(t, filepath.Join(f.state, "ops", "op-ack", "checkpoint.json"), &cp)
	if cp.LastSeq != 3 || cp.Resolution != ResolutionPartialAccepted || cp.Unresolved {
		t.Fatalf("unexpected checkpoint after new resolution: %+v", cp)
	}
	gotOrig2, _ := os.ReadFile(filepath.Join(eventsDir, eventFileName(1)))
	if string(gotOrig2) != string(origEvents[0]) {
		t.Fatalf("prior event modified after second acknowledgment")
	}
	assertSnapshotsEqual(t, "pacman tree", pacBefore, snapshotTree(t, f.pacman))
}

func TestAcknowledgeFailsClosedOnCorruptJournal(t *testing.T) {
	f := newFixture(t)
	writeIntent(t, f.state, "op-corrupt")
	writeEvents(t, f.state, "op-corrupt", Event{Kind: "STAGED"})
	writeRaw(t, filepath.Join(f.state, "ops", "op-corrupt", "events", eventFileName(2)), []byte("{bad"))
	before := snapshotTree(t, f.state)
	confirm := yesConfirmer()
	_, err := Run(context.Background(), Options{
		StateRoot: f.state, AcknowledgeOperation: "op-corrupt", Resolution: ResolutionNoChangeVerified,
		Confirm: confirm, Now: fixedClock,
	})
	requireCode(t, err, CodeStateCorrupt, 1)
	if confirm.calls != 0 {
		t.Fatalf("confirmation should not run on corrupt journal")
	}
	assertSnapshotsEqual(t, "state after corrupt acknowledge", before, snapshotTree(t, f.state))
}

func blobPath(cacheRoot, digest string) string {
	return filepath.Join(cacheRoot, "blobs", "sha256", digest[:2], digest[2:])
}

func cacheUsageExpected(t *testing.T, cacheRoot string) (int64, int64) {
	t.Helper()
	var files, bytes int64
	seen := map[[2]uint64]bool{}
	err := filepath.WalkDir(cacheRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(cacheRoot, path)
		if rerr != nil {
			return rerr
		}
		if rel == "." {
			return nil
		}
		if rel == "usage.json" || rel == ".lock" {
			if d.IsDir() {
				if rel == ".lock" {
					return fs.SkipDir
				}
			}
			return nil
		}
		info, lerr := os.Lstat(path)
		if lerr != nil {
			return lerr
		}
		if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		key := [2]uint64{uint64(st.Dev), uint64(st.Ino)}
		if seen[key] {
			return nil
		}
		seen[key] = true
		files++
		bytes += info.Size()
		return nil
	})
	if err != nil {
		t.Fatalf("compute expected usage: %v", err)
	}
	return files, bytes
}

func TestCacheMaintenanceLockingContainmentAndCleanup(t *testing.T) {
	f := newFixture(t)
	pBytes := []byte("blob-p-content")
	qBytes := []byte("blob-q-content")
	eBytes := []byte("blob-entry-content")
	oBytes := []byte("orphan-blob-content")
	corruptContent := []byte("corrupt bytes")
	digestP := sha256Hex(pBytes)
	digestQ := sha256Hex(qBytes)
	digestE := sha256Hex(eBytes)
	digestO := sha256Hex(oBytes)
	digestCorrupt := sha256Hex([]byte("expected content"))
	digestMissing := sha256Hex([]byte("missing"))

	// Durable state: unresolved operation referencing P and workspace, active
	// pin referencing Q, plus evidence that must never be touched.
	writeIntent(t, f.state, "op-unres")
	writeEvents(t, f.state, "op-unres", Event{
		Kind: "CLASSIFIED", Classification: "PARTIAL", Artifacts: []string{digestP}, Workspace: "ws-protected",
	})
	future := formatTimestamp(fixedNow.Add(time.Hour))
	writePin(t, f.state, "pins", "pin-q.json", Pin{Digest: digestQ, ExpiresAt: future})
	consentPath := filepath.Join(f.state, "consents", "keep.json")
	approvalPath := filepath.Join(f.state, "approvals", "keep.json")
	keyPath := filepath.Join(f.state, "keyrings", "src", "key.asc")
	writeRaw(t, consentPath, []byte("CONSENT-SENTINEL"))
	writeRaw(t, approvalPath, []byte("APPROVAL-SENTINEL"))
	writeRaw(t, keyPath, []byte("KEY-SENTINEL"))
	evidence := map[string]string{}
	for _, p := range []string{consentPath, approvalPath, keyPath} {
		data, _ := os.ReadFile(p)
		evidence[p] = string(data)
	}
	stateOpsFiles := map[string]string{}
	for _, rel := range []string{"ops/op-unres/intent.json", "ops/op-unres/events/" + eventFileName(1)} {
		p := filepath.Join(f.state, filepath.FromSlash(rel))
		data, _ := os.ReadFile(p)
		stateOpsFiles[p] = string(data)
	}

	// Cache fixture.
	writeRaw(t, filepath.Join(f.cache, "tmp", "leftover.tmp"), []byte("temp-leftover"))
	writeRaw(t, filepath.Join(f.cache, "tmp", "sub", "nested.bin"), []byte("nested-temp"))
	writeRaw(t, filepath.Join(f.cache, "tmp", "db.lck"), []byte("PROTECTED-SENTINEL"))
	linkPath := filepath.Join(f.cache, "tmp", "link")
	if err := os.Symlink(filepath.Join(f.pacman, "db", "db.lck"), linkPath); err != nil {
		t.Fatalf("symlink tmp link: %v", err)
	}
	writeRaw(t, filepath.Join(f.cache, "workspaces", "ws-protected", "keep.txt"), []byte("protected-workspace"))
	writeRaw(t, filepath.Join(f.cache, "workspaces", "ws-unprotected", "drop.txt"), []byte("unprotected-workspace"))

	writeRaw(t, blobPath(f.cache, digestP), pBytes)
	writeRaw(t, blobPath(f.cache, digestQ), qBytes)
	writeRaw(t, blobPath(f.cache, digestE), eBytes)
	writeRaw(t, blobPath(f.cache, digestO), oBytes)
	writeRaw(t, blobPath(f.cache, digestCorrupt), corruptContent)

	writeJSONFile(t, filepath.Join(f.cache, "entries", "good-p.json"), CacheEntry{
		Schema: CacheEntrySchema, Key: "entry-p", Digest: digestP, Size: int64(len(pBytes)),
	})
	writeJSONFile(t, filepath.Join(f.cache, "entries", "good-q.json"), CacheEntry{
		Schema: CacheEntrySchema, Key: "entry-q", Digest: digestQ, Size: int64(len(qBytes)),
	})
	writeJSONFile(t, filepath.Join(f.cache, "entries", "good-e.json"), CacheEntry{
		Schema: CacheEntrySchema, Key: "entry-e", Digest: digestE, Size: int64(len(eBytes)),
	})
	writeJSONFile(t, filepath.Join(f.cache, "entries", "missing.json"), CacheEntry{
		Schema: CacheEntrySchema, Key: "missing", Digest: digestMissing, Size: 7,
	})
	writeJSONFile(t, filepath.Join(f.cache, "entries", "badref.json"), CacheEntry{
		Schema: CacheEntrySchema, Key: "badref", Digest: digestCorrupt, Size: int64(len(corruptContent)),
	})
	writeRaw(t, filepath.Join(f.cache, "entries", "corrupt.json"), []byte("{corrupt-entry"))

	// Existing quarantine, locks, and git content must not be deleted.
	writeRaw(t, filepath.Join(f.cache, "quarantine", "keep-old", "reason.json"), []byte("OLD-REASON"))
	writeRaw(t, filepath.Join(f.cache, "quarantine", "keep-old", "item"), []byte("OLD-ITEM"))
	writeRaw(t, filepath.Join(f.cache, "locks", "entry-foo.lock"), []byte("LOCK-FILE-DATA"))
	writeRaw(t, filepath.Join(f.cache, "git", "objects", "keep"), []byte("GIT-REPO-DATA"))

	pacBefore := snapshotTree(t, f.pacman)
	cacheBefore := snapshotTree(t, f.cache)

	// Check-only plans all actions without writing or creating locks.
	res, err := Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true, CheckOnly: true, Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("check-only cache maintenance: %v", err)
	}
	for _, target := range []string{
		"tmp/leftover.tmp", "tmp/link", "tmp/sub", "workspaces/ws-unprotected",
		"entries/corrupt.json", "entries/missing.json", "entries/badref.json", "usage",
	} {
		if !hasAction(res.Planned, ActionCacheMaintenance, target) {
			t.Fatalf("planned missing %s: %+v", target, res.Planned)
		}
	}
	assertSnapshotsEqual(t, "cache after check-only", cacheBefore, snapshotTree(t, f.cache))

	// Missing interactive policy and declined confirmation make no changes.
	_, err = Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true, Now: fixedClock,
	})
	requireCode(t, err, CodeConsentRequired, 5)
	assertSnapshotsEqual(t, "cache after nil confirm", cacheBefore, snapshotTree(t, f.cache))

	decline := &fakeConfirmer{answer: false}
	_, err = Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
		Confirm: decline, Now: fixedClock,
	})
	requireCode(t, err, CodeCancelled, 5)
	if decline.calls != 1 || !strings.Contains(decline.prompt, "workspaces/ws-unprotected") {
		t.Fatalf("cache confirmation prompt not actionable: %+v", decline)
	}
	assertSnapshotsEqual(t, "cache after decline", cacheBefore, snapshotTree(t, f.cache))
	if _, err := os.Lstat(filepath.Join(f.cache, ".lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("declined run should not create cache lock (err=%v)", err)
	}

	// Competing exclusive cache lock fails fast with typed busy error and no changes.
	lockPath := filepath.Join(f.cache, ".lock")
	writeRaw(t, lockPath, nil)
	lockFile, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open lock: %v", err)
	}
	if err := flockExclusiveNB(lockFile); err != nil {
		lockFile.Close()
		t.Fatalf("hold cache lock: %v", err)
	}
	cacheWithLock := snapshotTree(t, f.cache)
	confirm := yesConfirmer()
	_, err = Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
		Confirm: confirm, Now: fixedClock,
	})
	requireCode(t, err, CodeEnvironmentLockBusy, 3)
	if confirm.calls != 1 {
		t.Fatalf("expected confirmation before lock acquisition")
	}
	assertSnapshotsEqual(t, "cache after busy lock", cacheWithLock, snapshotTree(t, f.cache))
	releaseFlock(lockFile)
	lockFile.Close()

	// Real cache maintenance.
	confirm = yesConfirmer()
	res, err = Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
		Confirm: confirm, Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("cache maintenance run: %v", err)
	}
	if !hasAction(res.Repaired, ActionCacheMaintenance, "usage") {
		t.Fatalf("missing usage record: %+v", res.Repaired)
	}
	for _, target := range []string{
		"tmp/leftover.tmp", "tmp/link", "tmp/sub", "workspaces/ws-unprotected",
		"entries/corrupt.json", "entries/missing.json", "entries/badref.json",
	} {
		if !hasAction(res.Repaired, ActionCacheMaintenance, target) {
			t.Fatalf("missing cache repair record for %s: %+v", target, res.Repaired)
		}
	}
	if hasAction(res.Repaired, ActionCacheMaintenance, "tmp/db.lck") {
		t.Fatalf("protected db.lck sentinel was touched")
	}

	// Expected removals and preserved items.
	for _, rel := range []string{
		"tmp/leftover.tmp", "tmp/sub", "workspaces/ws-unprotected",
		filepath.ToSlash(filepath.Join("blobs", "sha256", digestO[:2], digestO[2:])),
		filepath.ToSlash(filepath.Join("blobs", "sha256", digestCorrupt[:2], digestCorrupt[2:])),
		"entries/corrupt.json", "entries/missing.json", "entries/badref.json",
	} {
		if _, err := os.Lstat(filepath.Join(f.cache, filepath.FromSlash(rel))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected removed %s still exists (err=%v)", rel, err)
		}
	}
	// tmp symlink removed from tmp and preserved as symlink in quarantine.
	if _, err := os.Lstat(linkPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("tmp link still exists (err=%v)", err)
	}
	for _, rel := range []string{
		filepath.ToSlash(filepath.Join("blobs", "sha256", digestP[:2], digestP[2:])),
		filepath.ToSlash(filepath.Join("blobs", "sha256", digestQ[:2], digestQ[2:])),
		filepath.ToSlash(filepath.Join("blobs", "sha256", digestE[:2], digestE[2:])),
		"entries/good-p.json", "entries/good-q.json", "entries/good-e.json",
		"workspaces/ws-protected/keep.txt", "tmp/db.lck",
		"quarantine/keep-old/reason.json", "quarantine/keep-old/item",
		"locks/entry-foo.lock", "git/objects/keep",
	} {
		if _, err := os.Lstat(filepath.Join(f.cache, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("expected preserved %s missing: %v", rel, err)
		}
	}
	if data, _ := os.ReadFile(filepath.Join(f.cache, "tmp", "db.lck")); string(data) != "PROTECTED-SENTINEL" {
		t.Fatalf("tmp db.lck sentinel modified: %q", data)
	}
	if data, _ := os.ReadFile(filepath.Join(f.cache, "workspaces", "ws-protected", "keep.txt")); string(data) != "protected-workspace" {
		t.Fatalf("protected workspace modified: %q", data)
	}
	if data, _ := os.ReadFile(filepath.Join(f.cache, "quarantine", "keep-old", "item")); string(data) != "OLD-ITEM" {
		t.Fatalf("existing quarantine modified: %q", data)
	}

	// Inspect new cache quarantine reason records and preserved corrupt bytes.
	qroot := filepath.Join(f.cache, "quarantine")
	qEntries, err := os.ReadDir(qroot)
	if err != nil {
		t.Fatalf("read cache quarantine: %v", err)
	}
	newQ := 0
	reasons := map[string]QuarantineReason{}
	for _, de := range qEntries {
		if !strings.HasPrefix(de.Name(), "q-") {
			continue
		}
		newQ++
		qdir := filepath.Join(qroot, de.Name())
		var reason QuarantineReason
		readJSON(t, filepath.Join(qdir, "reason.json"), &reason)
		if reason.Schema != QuarantineReasonSchema || reason.OriginalPath == "" || reason.Reason == "" || reason.QuarantinedAt != formatTimestamp(fixedNow) {
			t.Fatalf("bad cache quarantine reason: %+v", reason)
		}
		reasons[reason.OriginalPath] = reason
		if _, err := os.Lstat(filepath.Join(qdir, "item")); err != nil {
			t.Fatalf("cache quarantine item missing for %s: %v", reason.OriginalPath, err)
		}
		if reason.OriginalPath == "tmp/link" {
			info, err := os.Lstat(filepath.Join(qdir, "item"))
			if err != nil || info.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("cache symlink was followed or not preserved (err=%v)", err)
			}
			if reason.Reason != "symlink" {
				t.Fatalf("cache symlink reason = %q", reason.Reason)
			}
		}
		if strings.HasPrefix(reason.OriginalPath, "blobs/") {
			got, _ := os.ReadFile(filepath.Join(qdir, "item"))
			if string(got) != string(corruptContent) {
				t.Fatalf("corrupt blob bytes not preserved: %q", got)
			}
			if reason.Reason != "digest_mismatch" {
				t.Fatalf("corrupt blob reason = %q", reason.Reason)
			}
		}
	}
	if newQ != 5 {
		t.Fatalf("expected 5 new cache quarantine records, got %d (%v)", newQ, reasons)
	}
	if reasons["entries/missing.json"].Reason != "missing_blob" {
		t.Fatalf("missing entry reason = %+v", reasons["entries/missing.json"])
	}
	if reasons["entries/badref.json"].Reason != "referenced_blob_corrupt" {
		t.Fatalf("badref entry reason = %+v", reasons["entries/badref.json"])
	}

	// Usage record is recomputed from real files.
	var usage CacheUsage
	readJSON(t, filepath.Join(f.cache, "usage.json"), &usage)
	if usage.Schema != CacheUsageSchema || usage.ComputedAt != formatTimestamp(fixedNow) {
		t.Fatalf("unexpected usage record: %+v", usage)
	}
	wantFiles, wantBytes := cacheUsageExpected(t, f.cache)
	if usage.Files != wantFiles || usage.Bytes != wantBytes {
		t.Fatalf("usage = %d files/%d bytes, want %d/%d", usage.Files, usage.Bytes, wantFiles, wantBytes)
	}
	if res.CacheUsage == nil || res.CacheUsage.Files != wantFiles || res.CacheUsage.Bytes != wantBytes {
		t.Fatalf("result cache usage mismatch: %+v vs %d/%d", res.CacheUsage, wantFiles, wantBytes)
	}

	// Durable evidence, journal, pacman sentinels, and symlink target untouched.
	for p, want := range evidence {
		got, err := os.ReadFile(p)
		if err != nil || string(got) != want {
			t.Fatalf("evidence %s modified (err=%v)", p, err)
		}
	}
	for p, want := range stateOpsFiles {
		got, err := os.ReadFile(p)
		if err != nil || string(got) != want {
			t.Fatalf("state journal %s modified (err=%v)", p, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(f.state, "pins", "pin-q.json")); err != nil {
		t.Fatalf("active pin deleted by cache maintenance: %v", err)
	}
	assertSnapshotsEqual(t, "pacman tree", pacBefore, snapshotTree(t, f.pacman))
	if data, _ := os.ReadFile(filepath.Join(f.pacman, "db", "db.lck")); string(data) != "PACMAN-LOCK-SENTINEL\n" {
		t.Fatalf("pacman db.lck modified via symlink target: %q", data)
	}

	// Repeated run only recomputes usage; no new removals/quarantines.
	afterFirst := snapshotTree(t, f.cache)
	res, err = Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
		Confirm: yesConfirmer(), Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("repeat cache maintenance: %v", err)
	}
	if len(res.Repaired) != 1 || !hasAction(res.Repaired, ActionCacheMaintenance, "usage") {
		t.Fatalf("repeat cache maintenance should only recompute usage: %+v", res.Repaired)
	}
	qEntries2, _ := os.ReadDir(qroot)
	if len(qEntries2) != len(qEntries) {
		t.Fatalf("repeat created new quarantine records: %d -> %d", len(qEntries), len(qEntries2))
	}
	// usage.json content is stable with fixed clock; everything else untouched.
	assertSnapshotsEqual(t, "cache after repeat", afterFirst, snapshotTree(t, f.cache))
}

func TestCacheMaintenanceBoundsAndUnsafePaths(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < 3; i++ {
		writeRaw(t, filepath.Join(f.cache, "tmp", "t"+string(rune('a'+i))+".tmp"), []byte("x"))
	}
	before := snapshotTree(t, f.cache)
	confirm := yesConfirmer()
	_, err := Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
		Confirm: confirm, MaxEntries: 1, Now: fixedClock,
	})
	requireCode(t, err, CodeIOError, 1)
	if confirm.calls != 0 {
		t.Fatalf("confirmation should not run when scan bound fails")
	}
	assertSnapshotsEqual(t, "cache after bounded scan failure", before, snapshotTree(t, f.cache))

	// A symlinked known cache subdirectory is refused, never traversed.
	f2 := newFixture(t)
	if err := os.RemoveAll(filepath.Join(f2.cache, "tmp")); err != nil {
		t.Fatalf("remove tmp: %v", err)
	}
	if err := os.Symlink(filepath.Join(f2.pacman, "cache"), filepath.Join(f2.cache, "tmp")); err != nil {
		t.Fatalf("symlink cache tmp: %v", err)
	}
	pacBefore := snapshotTree(t, f2.pacman)
	_, err = Run(context.Background(), Options{
		StateRoot: f2.state, CacheRoot: f2.cache, CacheMaintenance: true,
		CheckOnly: true, Now: fixedClock,
	})
	requireCode(t, err, CodeEnvironmentPermission, 3)
	assertSnapshotsEqual(t, "pacman tree after cache tmp symlink", pacBefore, snapshotTree(t, f2.pacman))
}

func TestRunValidationAndPrivateRootChecks(t *testing.T) {
	f := newFixture(t)

	// Missing action flag.
	_, err := Run(context.Background(), Options{StateRoot: f.state, CheckOnly: true})
	requireCode(t, err, CodeUsageMissingArgument, 2)

	// Relative and empty roots.
	_, err = Run(context.Background(), Options{StateRoot: "relative/state", Checkpoint: true, CheckOnly: true})
	requireCode(t, err, CodeEnvironmentStateUnavailable, 3)
	_, err = Run(context.Background(), Options{StateRoot: "", Checkpoint: true, CheckOnly: true})
	requireCode(t, err, CodeEnvironmentStateUnavailable, 3)
	_, err = Run(context.Background(), Options{StateRoot: f.state, CacheRoot: "relative/cache", CacheMaintenance: true, CheckOnly: true})
	requireCode(t, err, CodeEnvironmentStateUnavailable, 3)

	// Overlapping state/cache roots are refused for cache maintenance.
	_, err = Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: filepath.Join(f.state, "nested-cache"),
		CacheMaintenance: true, CheckOnly: true, Now: fixedClock,
	})
	requireCode(t, err, CodeUsageInvalidArgument, 2)

	// Symlinked state root.
	realState := filepath.Join(f.base, "real-state")
	mkdirPrivate(t, realState)
	linkState := filepath.Join(f.base, "link-state")
	if err := os.Symlink(realState, linkState); err != nil {
		t.Fatalf("symlink state: %v", err)
	}
	_, err = Run(context.Background(), Options{StateRoot: linkState, Checkpoint: true, CheckOnly: true})
	requireCode(t, err, CodeEnvironmentPermission, 3)

	// Group/world-writable state and cache roots.
	unsafeState := filepath.Join(f.base, "unsafe-state")
	mkdirPrivate(t, unsafeState)
	if err := os.Chmod(unsafeState, 0o777); err != nil {
		t.Fatalf("chmod unsafe state: %v", err)
	}
	_, err = Run(context.Background(), Options{StateRoot: unsafeState, Checkpoint: true, CheckOnly: true})
	requireCode(t, err, CodeEnvironmentPermission, 3)

	unsafeCache := filepath.Join(f.base, "unsafe-cache")
	mkdirPrivate(t, unsafeCache)
	if err := os.Chmod(unsafeCache, 0o777); err != nil {
		t.Fatalf("chmod unsafe cache: %v", err)
	}
	_, err = Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: unsafeCache, CacheMaintenance: true,
		CheckOnly: true, Now: fixedClock,
	})
	requireCode(t, err, CodeEnvironmentPermission, 3)

	// World-writable file inside state is refused rather than modified.
	writeIntent(t, f.state, "op-mode")
	writeEvents(t, f.state, "op-mode", Event{Kind: "STAGED"})
	evPath := filepath.Join(f.state, "ops", "op-mode", "events", eventFileName(1))
	if err := os.Chmod(evPath, 0o666); err != nil {
		t.Fatalf("chmod event: %v", err)
	}
	_, err = Run(context.Background(), Options{
		StateRoot: f.state, Checkpoint: true, CheckOnly: true, Now: fixedClock,
	})
	requireCode(t, err, CodeEnvironmentPermission, 3)
}

func flockExclusiveNB(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

func releaseFlock(f *os.File) {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
