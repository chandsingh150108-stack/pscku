package opsjournal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newTestClock() *testClock {
	return &testClock{t: time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestJournal(t *testing.T) (*Journal, *testClock, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "state-root")
	clock := newTestClock()
	j, err := Open(Options{Root: root, Now: clock.Now})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return j, clock, root
}

func assertCode(t *testing.T, err error, want Code) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error code %s, got nil", want)
	}
	got, ok := CodeOf(err)
	if !ok {
		t.Fatalf("error %v is not typed *Error", err)
	}
	if got != want {
		t.Fatalf("error code = %s, want %s (err=%v)", got, want, err)
	}
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("mode of %s = %04o, want %04o", path, got, want)
	}
}

func assertNoTempFiles(t *testing.T, root string) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if strings.Contains(d.Name(), ".tmp-") {
			t.Fatalf("unexpected temporary file left behind: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
}

func testDigest(ch string) string {
	return strings.Repeat(ch, 64)
}

func makeIntent(id string) Intent {
	return Intent{
		OperationID:   id,
		OperationKind: "INSTALL",
		Targets:       []string{"ripgrep"},
		PlanDigest:    testDigest("a"),
		Artifacts: []ArtifactRef{{
			Name:   "ripgrep.pkg.tar.zst",
			SHA256: testDigest("b"),
			Size:   1234,
		}},
		ConsentRefs: []string{"confirm-ref"},
	}
}

func createOpInState(t *testing.T, j *Journal, id string, state Status) *Operation {
	t.Helper()
	if _, err := j.CreateOperation(makeIntent(id)); err != nil {
		t.Fatalf("CreateOperation(%s): %v", id, err)
	}
	if _, err := j.AppendEvent(id, Event{Seq: 1, Kind: EventSubmitting}); err != nil {
		t.Fatalf("AppendEvent SUBMITTING(%s): %v", id, err)
	}
	if state == StatusSubmitting {
		op, err := j.LoadOperation(id)
		if err != nil {
			t.Fatalf("LoadOperation(%s): %v", id, err)
		}
		return op
	}
	if _, err := j.AppendEvent(id, Event{Seq: 2, Kind: EventClassified, Classification: state}); err != nil {
		t.Fatalf("AppendEvent CLASSIFIED(%s): %v", id, err)
	}
	op, err := j.LoadOperation(id)
	if err != nil {
		t.Fatalf("LoadOperation(%s): %v", id, err)
	}
	return op
}

func writePrivate(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func TestOpenCreatesPrivateDirsAndRejectsUnsafeRoot(t *testing.T) {
	j, _, root := newTestJournal(t)
	if j.Root() != root {
		t.Fatalf("Root() = %q, want %q", j.Root(), root)
	}
	assertMode(t, root, 0o700)
	assertMode(t, j.VersionDir(), 0o700)
	if _, err := os.Stat(filepath.Join(j.VersionDir(), "locks")); !os.IsNotExist(err) {
		t.Fatalf("Open must not create locks directory, stat err=%v", err)
	}

	if _, err := Open(Options{Root: "relative/state"}); err == nil {
		t.Fatal("Open with relative root should fail")
	} else {
		assertCode(t, err, CodeInvalidArgument)
	}
	if _, err := Open(Options{Root: "/"}); err == nil {
		t.Fatal("Open with filesystem root should fail")
	} else {
		assertCode(t, err, CodeUnsafeState)
	}

	base := t.TempDir()
	wide := filepath.Join(base, "wide")
	if err := os.Mkdir(wide, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wide, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{Root: wide}); err == nil {
		t.Fatal("Open should reject group/world-accessible root")
	} else {
		assertCode(t, err, CodeUnsafeState)
	}

	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{Root: link}); err == nil {
		t.Fatal("Open should reject symlinked root")
	} else {
		assertCode(t, err, CodeUnsafeState)
	}
}

func TestCreateOperationAtomicPrivateAndIdempotent(t *testing.T) {
	j, clock, root := newTestJournal(t)
	op, err := j.CreateOperation(makeIntent("op-1"))
	if err != nil {
		t.Fatalf("CreateOperation: %v", err)
	}
	if op.Checkpoint.State != StatusIntent || op.Checkpoint.LastSeq != 0 {
		t.Fatalf("checkpoint = %#v", op.Checkpoint)
	}
	if !op.Intent.CreatedAt.Equal(clock.Now()) {
		t.Fatalf("CreatedAt = %v, want %v", op.Intent.CreatedAt, clock.Now())
	}

	opDir := filepath.Join(j.VersionDir(), "ops", "op-1")
	assertMode(t, filepath.Join(j.VersionDir(), "ops"), 0o700)
	assertMode(t, opDir, 0o700)
	assertMode(t, filepath.Join(opDir, "events"), 0o700)
	assertMode(t, filepath.Join(opDir, "intent.json"), 0o600)
	assertMode(t, filepath.Join(opDir, "checkpoint.json"), 0o600)
	assertNoTempFiles(t, root)

	intentBefore, err := os.ReadFile(j.intentPath("op-1"))
	if err != nil {
		t.Fatal(err)
	}
	ckptBefore, err := os.ReadFile(j.checkpointPath("op-1"))
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Hour)

	// Replaying the same intent without CreatedAt is idempotent and must not
	// rewrite durable bytes or adopt a new timestamp.
	replay, err := j.CreateOperation(makeIntent("op-1"))
	if err != nil {
		t.Fatalf("idempotent CreateOperation: %v", err)
	}
	if !replay.Intent.CreatedAt.Equal(op.Intent.CreatedAt) {
		t.Fatalf("replay CreatedAt = %v, want original %v", replay.Intent.CreatedAt, op.Intent.CreatedAt)
	}
	intentAfter, _ := os.ReadFile(j.intentPath("op-1"))
	ckptAfter, _ := os.ReadFile(j.checkpointPath("op-1"))
	if !bytes.Equal(intentBefore, intentAfter) || !bytes.Equal(ckptBefore, ckptAfter) {
		t.Fatal("idempotent replay rewrote durable record")
	}

	// Conflicting intent for existing operation fails closed.
	conflict := makeIntent("op-1")
	conflict.Targets = []string{"other"}
	if _, err := j.CreateOperation(conflict); err == nil {
		t.Fatal("conflicting CreateOperation should fail")
	} else {
		assertCode(t, err, CodeConflict)
	}

	// Invalid identifiers and records are rejected before writes.
	for _, id := range []string{"../escape", "a/b", "", ".hidden", strings.Repeat("a", 129)} {
		bad := makeIntent(id)
		if _, err := j.CreateOperation(bad); err == nil {
			t.Fatalf("CreateOperation invalid id %q should fail", id)
		} else {
			assertCode(t, err, CodeInvalidArgument)
		}
	}
	badKind := makeIntent("op-2")
	badKind.OperationKind = "install"
	if _, err := j.CreateOperation(badKind); err == nil {
		t.Fatal("lowercase operation kind should fail")
	} else {
		assertCode(t, err, CodeInvalidRecord)
	}
	badSchema := makeIntent("op-3")
	badSchema.Schema = "other"
	if _, err := j.CreateOperation(badSchema); err == nil {
		t.Fatal("wrong schema should fail")
	} else {
		assertCode(t, err, CodeInvalidRecord)
	}
	badDigest := makeIntent("op-4")
	badDigest.PlanDigest = "not-hex"
	if _, err := j.CreateOperation(badDigest); err == nil {
		t.Fatal("bad digest should fail")
	} else {
		assertCode(t, err, CodeInvalidRecord)
	}
	if _, err := os.Stat(filepath.Join(j.VersionDir(), "ops", "op-2")); !os.IsNotExist(err) {
		t.Fatalf("invalid create must not leave operation directory, err=%v", err)
	}

	if _, err := j.LoadOperation("missing-op"); err == nil {
		t.Fatal("missing operation should fail")
	} else {
		assertCode(t, err, CodeOperationNotFound)
	}
}

func TestOperationStateMachineTransitionsAndIdempotency(t *testing.T) {
	j, _, root := newTestJournal(t)
	if _, err := j.CreateOperation(makeIntent("op-state")); err != nil {
		t.Fatal(err)
	}

	events := []Event{
		{Seq: 1, Kind: EventPlanned, Detail: "saved plan"},
		{Seq: 2, Kind: EventSubmitting},
		{Seq: 3, Kind: EventLaunched},
		{Seq: 4, Kind: EventChildExited, ExitStatus: intPtr(0)},
		{Seq: 5, Kind: EventVerificationStarted},
		{Seq: 6, Kind: EventVerificationEvidence, Evidence: []string{"installed package query digest"}},
		{Seq: 7, Kind: EventClassified, Classification: StatusSucceededVerified, ManualEffects: []string{"scriptlet"}},
	}
	for _, ev := range events {
		if _, err := j.AppendEvent("op-state", ev); err != nil {
			t.Fatalf("AppendEvent %s: %v", ev.Kind, err)
		}
	}
	op, err := j.LoadOperation("op-state")
	if err != nil {
		t.Fatal(err)
	}
	if op.Checkpoint.State != StatusSucceededVerified || op.Checkpoint.Classification != StatusSucceededVerified || op.Checkpoint.LastSeq != 7 {
		t.Fatalf("checkpoint = %#v", op.Checkpoint)
	}
	assertMode(t, j.eventPath("op-state", 7), 0o600)
	assertMode(t, filepath.Join(j.opDir("op-state"), "events"), 0o700)
	assertNoTempFiles(t, root)

	// Exact replay with a zero timestamp adopts the existing event's time and
	// is idempotent without appending another event.
	replayed, err := j.AppendEvent("op-state", Event{Seq: 2, Kind: EventSubmitting})
	if err != nil {
		t.Fatalf("idempotent event replay: %v", err)
	}
	if !replayed.RecordedAt.Equal(op.Events[1].RecordedAt) {
		t.Fatalf("replayed time = %v, want %v", replayed.RecordedAt, op.Events[1].RecordedAt)
	}
	op2, _ := j.LoadOperation("op-state")
	if len(op2.Events) != 7 || op2.Checkpoint.LastSeq != 7 {
		t.Fatalf("idempotent replay changed event count: %d", len(op2.Events))
	}

	// Conflicting content at same sequence fails closed.
	if _, err := j.AppendEvent("op-state", Event{Seq: 2, Kind: EventLaunched}); err == nil {
		t.Fatal("conflicting event at seq should fail")
	} else {
		assertCode(t, err, CodeConflict)
	}
	// Sequence gaps are rejected.
	if _, err := j.AppendEvent("op-state", Event{Seq: 9, Kind: EventCleanupStarted}); err == nil {
		t.Fatal("sequence gap should fail")
	} else {
		assertCode(t, err, CodeSequenceGap)
	}
	// Terminal operations reject further transitions.
	if _, err := j.AppendEvent("op-state", Event{Seq: 8, Kind: EventClassified, Classification: StatusPartial}); err == nil {
		t.Fatal("transition after terminal classification should fail")
	} else {
		assertCode(t, err, CodeInvalidTransition)
	}
	// Invalid event content is rejected.
	if _, err := j.AppendEvent("op-state", Event{Seq: 8, Kind: EventChildSignaled}); err == nil {
		t.Fatal("CHILD_SIGNALED without signal should fail")
	} else {
		assertCode(t, err, CodeInvalidRecord)
	}
	if _, err := j.AppendEvent("op-state", Event{Seq: 8, Kind: EventKind("UNKNOWN")}); err == nil {
		t.Fatal("unknown event kind should fail")
	} else {
		assertCode(t, err, CodeInvalidRecord)
	}

	// Invalid transition from intent directly to CLASSIFIED does not mutate.
	if _, err := j.CreateOperation(makeIntent("op-invalid")); err != nil {
		t.Fatal(err)
	}
	if _, err := j.AppendEvent("op-invalid", Event{Seq: 1, Kind: EventClassified, Classification: StatusPartial}); err == nil {
		t.Fatal("CLASSIFIED before SUBMITTING should fail")
	} else {
		assertCode(t, err, CodeInvalidTransition)
	}
	opInvalid, err := j.LoadOperation("op-invalid")
	if err != nil {
		t.Fatal(err)
	}
	if opInvalid.Checkpoint.State != StatusIntent || len(opInvalid.Events) != 0 {
		t.Fatalf("failed transition mutated operation: %#v", opInvalid)
	}
}

func intPtr(v int) *int { return &v }

func TestUnresolvedOperationsBlockingAndAcknowledgment(t *testing.T) {
	j, _, _ := newTestJournal(t)
	createOpInState(t, j, "op-b-unknown", StatusUnknownNeedsReview)
	createOpInState(t, j, "op-a-partial", StatusPartial)
	createOpInState(t, j, "op-c-succeeded", StatusSucceededVerified)

	if err := j.CheckMutationAllowed(); err == nil {
		t.Fatal("unresolved operations must block new mutations")
	} else {
		assertCode(t, err, CodeUnresolvedOperation)
		var e *Error
		if !errors.As(err, &e) {
			t.Fatalf("error is not *Error: %v", err)
		}
		if !reflect.DeepEqual(e.OperationIDs, []string{"op-a-partial", "op-b-unknown"}) {
			t.Fatalf("OperationIDs = %v", e.OperationIDs)
		}
		if e.OperationID != "op-a-partial" {
			t.Fatalf("OperationID = %q", e.OperationID)
		}
	}

	unresolved, err := j.UnresolvedOperations()
	if err != nil {
		t.Fatalf("UnresolvedOperations: %v", err)
	}
	if len(unresolved) != 2 {
		t.Fatalf("unresolved count = %d, want 2", len(unresolved))
	}
	if unresolved[0].OperationID != "op-a-partial" || unresolved[0].Classification != StatusPartial ||
		unresolved[0].State != StatusPartial || unresolved[0].LastSeq != 2 ||
		unresolved[0].JournalPath != "ops/op-a-partial" {
		t.Fatalf("unresolved[0] = %#v", unresolved[0])
	}
	if unresolved[1].OperationID != "op-b-unknown" || unresolved[1].Classification != StatusUnknownNeedsReview {
		t.Fatalf("unresolved[1] = %#v", unresolved[1])
	}

	beforeEvents := map[string][]byte{}
	for seq := uint64(1); seq <= 2; seq++ {
		p := j.eventPath("op-a-partial", seq)
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			t.Fatal(rerr)
		}
		beforeEvents[p] = append([]byte(nil), data...)
	}
	beforeCheckpoint, err := os.ReadFile(j.checkpointPath("op-a-partial"))
	if err != nil {
		t.Fatal(err)
	}

	ack, err := j.AcknowledgeOperation("op-a-partial", ResolutionNoChangeVerified, "alice", []string{"observed host unchanged"})
	if err != nil {
		t.Fatalf("AcknowledgeOperation: %v", err)
	}
	if ack.Checkpoint.State != StatusAcknowledged || ack.Checkpoint.Classification != StatusPartial ||
		ack.Checkpoint.Resolution != ResolutionNoChangeVerified || ack.Checkpoint.LastSeq != 3 {
		t.Fatalf("ack checkpoint = %#v", ack.Checkpoint)
	}
	if len(ack.Events) != 3 || ack.Events[2].Kind != EventResolutionRecorded ||
		ack.Events[2].Actor != "alice" || ack.Events[2].Disposition != DispositionAcknowledged ||
		ack.Events[2].Resolution != ResolutionNoChangeVerified {
		t.Fatalf("resolution event = %#v", ack.Events)
	}
	// Prior immutable events are untouched.
	for p, want := range beforeEvents {
		got, rerr := os.ReadFile(p)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("prior event %s was rewritten", p)
		}
	}
	// Acknowledgment still does not clear an unrelated unresolved operation.
	if err := j.CheckMutationAllowed(); err == nil {
		t.Fatal("op-b-unknown should still block")
	} else {
		assertCode(t, err, CodeUnresolvedOperation)
		var opErr *Error
		_ = errors.As(err, &opErr)
		if len(opErr.OperationIDs) != 1 || opErr.OperationIDs[0] != "op-b-unknown" {
			t.Fatalf("remaining unresolved = %v", opErr.OperationIDs)
		}
	}

	// Replaying identical acknowledgment is idempotent; conflicting change
	// does not rewrite history.
	replayAck, err := j.AcknowledgeOperation("op-a-partial", ResolutionNoChangeVerified, "alice", []string{"observed host unchanged"})
	if err != nil {
		t.Fatalf("idempotent AcknowledgeOperation: %v", err)
	}
	if replayAck.Checkpoint.LastSeq != 3 || len(replayAck.Events) != 3 {
		t.Fatalf("idempotent ack appended event: seq=%d", replayAck.Checkpoint.LastSeq)
	}
	if _, err := j.AcknowledgeOperation("op-a-partial", ResolutionPartialAccepted, "alice", nil); err == nil {
		t.Fatal("conflicting acknowledgment should fail")
	} else {
		assertCode(t, err, CodeInvalidTransition)
	}
	// Resolving an acknowledged operation appends a second resolution event;
	// prior events remain intact.
	resolved, err := j.ResolveOperation("op-a-partial", ResolutionPartialAccepted, "alice", []string{"forward repair plan"})
	if err != nil {
		t.Fatalf("ResolveOperation: %v", err)
	}
	if resolved.Checkpoint.State != StatusResolved || resolved.Checkpoint.Classification != StatusPartial ||
		resolved.Checkpoint.Resolution != ResolutionPartialAccepted || resolved.Checkpoint.LastSeq != 4 {
		t.Fatalf("resolved checkpoint = %#v", resolved.Checkpoint)
	}
	if resolved.Events[2].Disposition != DispositionAcknowledged || resolved.Events[3].Disposition != DispositionResolved {
		t.Fatalf("resolution dispositions = %#v", resolved.Events)
	}
	if replayResolved, err := j.ResolveOperation("op-a-partial", ResolutionPartialAccepted, "alice", []string{"forward repair plan"}); err != nil || replayResolved.Checkpoint.LastSeq != 4 {
		t.Fatalf("idempotent ResolveOperation: op=%#v err=%v", replayResolved, err)
	}
	if _, err := j.ResolveOperation("op-a-partial", ResolutionAdministratorWillRepair, "alice", nil); err == nil {
		t.Fatal("conflicting resolve on resolved op should fail")
	} else {
		assertCode(t, err, CodeInvalidTransition)
	}
	_ = beforeCheckpoint

	unknownAck, err := j.AcknowledgeOperation("op-b-unknown", ResolutionAdministratorWillRepair, "bob", nil)
	if err != nil {
		t.Fatalf("ack unknown: %v", err)
	}
	if unknownAck.Checkpoint.State != StatusAcknowledged || unknownAck.Checkpoint.Classification != StatusUnknownNeedsReview {
		t.Fatalf("unknown ack checkpoint = %#v", unknownAck.Checkpoint)
	}
	if err := j.CheckMutationAllowed(); err != nil {
		t.Fatalf("acknowledged operations should unblock mutations: %v", err)
	}
	remaining, err := j.UnresolvedOperations()
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 0 || remaining == nil {
		t.Fatalf("UnresolvedOperations = %#v, want empty non-nil", remaining)
	}

	if _, err := j.AcknowledgeOperation("op-c-succeeded", ResolutionNoChangeVerified, "alice", nil); err == nil {
		t.Fatal("acknowledging terminal success should fail")
	} else {
		assertCode(t, err, CodeInvalidTransition)
	}
	if _, err := j.AcknowledgeOperation("missing", ResolutionNoChangeVerified, "alice", nil); err == nil {
		t.Fatal("acknowledging missing op should fail")
	} else {
		assertCode(t, err, CodeOperationNotFound)
	}
	if _, err := j.AcknowledgeOperation("op-b-unknown", Resolution("bogus"), "alice", nil); err == nil {
		t.Fatal("invalid resolution should fail")
	} else {
		assertCode(t, err, CodeInvalidArgument)
	}
	if _, err := j.ResolveOperation("op-b-unknown", ResolutionPartialAccepted, "  ", nil); err == nil {
		t.Fatal("blank actor should fail")
	} else {
		assertCode(t, err, CodeInvalidArgument)
	}
}

func TestConsentPersistenceAllKindsAndIdempotency(t *testing.T) {
	j, clock, root := newTestJournal(t)
	records := []Consent{
		{
			ConsentRef:  "confirm-op-1",
			Actor:       "alice",
			ConsentKind: ConsentConfirmMutation,
			Subject:     map[string]any{"plan_digest": testDigest("c"), "confirmed": true},
			PlanDigest:  testDigest("c"),
			TTYAttested: true,
		},
		{
			ConsentRef:  "remove-src",
			Actor:       "alice",
			ConsentKind: ConsentSourceRemove,
			Subject:     map[string]any{"source_id": "example", "destroys_history": true},
			TTYAttested: true,
		},
		{
			ConsentRef:  "aur-network-1",
			Actor:       "bob",
			ConsentKind: ConsentAURBuildNetwork,
			Subject:     map[string]any{"pkgbase": "demo", "allow_network": true},
			TTYAttested: true,
		},
	}
	savedByRef := map[string]Consent{}
	for _, c := range records {
		saved, err := j.SaveConsent(c)
		if err != nil {
			t.Fatalf("SaveConsent(%s): %v", c.ConsentRef, err)
		}
		if saved.Schema != ConsentSchema || !saved.CreatedAt.Equal(clock.Now()) || saved.ConsentRef != c.ConsentRef {
			t.Fatalf("saved consent = %#v", saved)
		}
		savedByRef[c.ConsentRef] = *saved
		path := filepath.Join(j.VersionDir(), "consents", c.ConsentRef+".json")
		assertMode(t, path, 0o600)
	}
	assertMode(t, filepath.Join(j.VersionDir(), "consents"), 0o700)
	assertNoTempFiles(t, root)

	loaded, err := j.LoadConsent("confirm-op-1")
	if err != nil {
		t.Fatalf("LoadConsent: %v", err)
	}
	if !reflect.DeepEqual(*loaded, savedByRef["confirm-op-1"]) {
		t.Fatalf("loaded consent = %#v, want %#v", *loaded, savedByRef["confirm-op-1"])
	}
	list, err := j.ListConsents()
	if err != nil {
		t.Fatalf("ListConsents: %v", err)
	}
	var refs []string
	for _, c := range list {
		refs = append(refs, c.ConsentRef)
	}
	if !reflect.DeepEqual(refs, []string{"aur-network-1", "confirm-op-1", "remove-src"}) {
		t.Fatalf("ListConsents refs = %v", refs)
	}

	// Replay without CreatedAt returns existing record without rewriting.
	path := j.consentPath("confirm-op-1")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(2 * time.Hour)
	replay := records[0]
	replay.CreatedAt = time.Time{}
	again, err := j.SaveConsent(replay)
	if err != nil {
		t.Fatalf("idempotent SaveConsent: %v", err)
	}
	if !again.CreatedAt.Equal(savedByRef["confirm-op-1"].CreatedAt) {
		t.Fatalf("idempotent consent time = %v", again.CreatedAt)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("idempotent consent replay rewrote file")
	}

	conflict := records[0]
	conflict.Subject = map[string]any{"plan_digest": testDigest("d")}
	if _, err := j.SaveConsent(conflict); err == nil {
		t.Fatal("conflicting consent should fail")
	} else {
		assertCode(t, err, CodeConflict)
	}

	invalid := []Consent{
		{ConsentRef: "../escape", Actor: "a", ConsentKind: ConsentConfirmMutation, Subject: map[string]any{"k": "v"}},
		{ConsentRef: "bad-kind", Actor: "a", ConsentKind: ConsentKind("OTHER"), Subject: map[string]any{"k": "v"}},
		{ConsentRef: "no-subject", Actor: "a", ConsentKind: ConsentConfirmMutation, Subject: nil},
		{ConsentRef: "blank-actor", Actor: "  ", ConsentKind: ConsentConfirmMutation, Subject: map[string]any{"k": "v"}},
		{ConsentRef: "bad-plan", Actor: "a", ConsentKind: ConsentConfirmMutation, Subject: map[string]any{"k": "v"}, PlanDigest: "bad"},
	}
	for _, c := range invalid {
		if _, err := j.SaveConsent(c); err == nil {
			t.Fatalf("invalid consent %q should fail", c.ConsentRef)
		}
	}
	if _, err := j.LoadConsent("does-not-exist"); err == nil {
		t.Fatal("missing consent should fail")
	} else {
		assertCode(t, err, CodeConsentNotFound)
	}
	if _, err := j.LoadConsent("../escape"); err == nil {
		t.Fatal("invalid consent ref should fail")
	} else {
		assertCode(t, err, CodeInvalidArgument)
	}

	// Tampered consent content and insecure mode fail closed.
	clock.Advance(time.Minute)
	if _, err := j.RebuildCheckpoint("nonexistent-op"); err == nil {
		t.Fatal("expected missing op error")
	}
	// Repair operations must not delete retained consent records.
	if _, err := j.ReleasePins(); err != nil {
		t.Fatalf("ReleasePins: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("consent record was removed by repair action: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := j.LoadConsent("confirm-op-1"); err == nil {
		t.Fatal("group/world-readable consent should fail")
	} else {
		assertCode(t, err, CodeUnsafeState)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	writePrivate(t, path, []byte(`{"schema":"pscku.consent.v1","consent_ref":"confirm-op-1"}`))
	if _, err := j.LoadConsent("confirm-op-1"); err == nil {
		t.Fatal("malformed consent should fail")
	} else {
		assertCode(t, err, CodeStateCorrupt)
	}
	// Symlinked consent is rejected and target untouched.
	sentinel := []byte("sentinel\n")
	target := filepath.Join(t.TempDir(), "target")
	writePrivate(t, target, sentinel)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := j.LoadConsent("confirm-op-1"); err == nil {
		t.Fatal("symlinked consent should fail")
	} else {
		assertCode(t, err, CodeUnsafeState)
	}
	gotTarget, _ := os.ReadFile(target)
	if !bytes.Equal(gotTarget, sentinel) {
		t.Fatal("symlink target modified")
	}
}

func TestRebuildCheckpointMissingStaleCorruptPreservesEvents(t *testing.T) {
	j, _, root := newTestJournal(t)
	createOpInState(t, j, "op-partial", StatusPartial)
	eventBefore := map[string][]byte{}
	for seq := uint64(1); seq <= 2; seq++ {
		p := j.eventPath("op-partial", seq)
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		eventBefore[p] = append([]byte(nil), data...)
	}
	checkpointPath := j.checkpointPath("op-partial")

	// Missing checkpoint fails closed and is rebuilt from events.
	if err := os.Remove(checkpointPath); err != nil {
		t.Fatal(err)
	}
	if _, err := j.LoadOperation("op-partial"); err == nil {
		t.Fatal("missing checkpoint should fail closed")
	} else {
		assertCode(t, err, CodeCheckpointStale)
	}
	if _, err := j.UnresolvedOperations(); err == nil {
		t.Fatal("blocking query must fail closed on stale checkpoint")
	} else {
		assertCode(t, err, CodeCheckpointStale)
	}
	outcome, err := j.RebuildCheckpoint("op-partial")
	if err != nil {
		t.Fatalf("RebuildCheckpoint missing: %v", err)
	}
	if outcome != (RepairOutcome{Action: RepairActionCheckpointRebuild, Target: "op-partial", Result: "ok"}) {
		t.Fatalf("outcome = %#v", outcome)
	}
	assertMode(t, checkpointPath, 0o600)
	op, err := j.LoadOperation("op-partial")
	if err != nil {
		t.Fatalf("LoadOperation after rebuild: %v", err)
	}
	if op.Checkpoint.State != StatusPartial || op.Checkpoint.LastSeq != 2 {
		t.Fatalf("rebuilt checkpoint = %#v", op.Checkpoint)
	}
	repairRec, err := j.LoadRepairRecord(RepairActionCheckpointRebuild, "op-partial")
	if err != nil {
		t.Fatalf("LoadRepairRecord: %v", err)
	}
	if repairRec.Action != RepairActionCheckpointRebuild || repairRec.Target != "op-partial" || repairRec.Result != "ok" {
		t.Fatalf("repair record = %#v", repairRec)
	}
	for p, want := range eventBefore {
		got, rerr := os.ReadFile(p)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("event %s was modified by checkpoint rebuild", p)
		}
	}
	// Rebuilding an up-to-date checkpoint is an idempotent no-op.
	ckptBefore, _ := os.ReadFile(checkpointPath)
	if _, err := j.RebuildCheckpoint("op-partial"); err != nil {
		t.Fatalf("idempotent RebuildCheckpoint: %v", err)
	}
	ckptAfter, _ := os.ReadFile(checkpointPath)
	if !bytes.Equal(ckptBefore, ckptAfter) {
		t.Fatal("idempotent checkpoint rebuild rewrote checkpoint")
	}

	// Stale (valid JSON but mismatched) checkpoint is detected and rebuilt.
	var stale Checkpoint
	if err := json.Unmarshal(ckptBefore, &stale); err != nil {
		t.Fatal(err)
	}
	stale.LastSeq = 1
	stale.State = StatusSubmitting
	stale.Classification = ""
	staleBytes, _ := json.MarshalIndent(stale, "", "  ")
	writePrivate(t, checkpointPath, append(staleBytes, '\n'))
	if _, err := j.LoadOperation("op-partial"); err == nil {
		t.Fatal("stale checkpoint should fail")
	} else {
		assertCode(t, err, CodeCheckpointStale)
	}
	if _, err := j.RebuildCheckpoint("op-partial"); err != nil {
		t.Fatalf("RebuildCheckpoint stale: %v", err)
	}
	if op, err := j.LoadOperation("op-partial"); err != nil || op.Checkpoint.State != StatusPartial {
		t.Fatalf("load after stale rebuild: op=%#v err=%v", op, err)
	}

	// Corrupt JSON checkpoint is derived state and can be rebuilt.
	writePrivate(t, checkpointPath, []byte("{"))
	if _, err := j.LoadOperation("op-partial"); err == nil {
		t.Fatal("corrupt checkpoint should fail")
	} else {
		assertCode(t, err, CodeStateCorrupt)
	}
	if _, err := j.RebuildCheckpoint("op-partial"); err != nil {
		t.Fatalf("RebuildCheckpoint corrupt: %v", err)
	}
	if _, err := j.LoadOperation("op-partial"); err != nil {
		t.Fatalf("load after corrupt rebuild: %v", err)
	}

	// Corrupt events are not rebuildable and must not cause checkpoint writes.
	createOpInState(t, j, "op-bad-event", StatusPartial)
	badEventPath := j.eventPath("op-bad-event", 2)
	writePrivate(t, badEventPath, []byte(`{"schema":`))
	badCPBefore, err := os.ReadFile(j.checkpointPath("op-bad-event"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.RebuildCheckpoint("op-bad-event"); err == nil {
		t.Fatal("rebuild with corrupt event should fail")
	} else {
		assertCode(t, err, CodeStateCorrupt)
	}
	badCPAfter, _ := os.ReadFile(j.checkpointPath("op-bad-event"))
	if !bytes.Equal(badCPBefore, badCPAfter) {
		t.Fatal("failed checkpoint rebuild modified checkpoint")
	}
	if _, err := j.RebuildCheckpoint("missing"); err == nil {
		t.Fatal("rebuild missing should fail")
	} else {
		assertCode(t, err, CodeOperationNotFound)
	}
	if _, err := j.RebuildCheckpoint("../bad"); err == nil {
		t.Fatal("rebuild invalid id should fail")
	} else {
		assertCode(t, err, CodeInvalidArgument)
	}
	assertNoTempFiles(t, root)
}

func TestQuarantineOnlyTouchesPsckuOwnedStateAndIsIdempotent(t *testing.T) {
	j, clock, root := newTestJournal(t)
	createOpInState(t, j, "op-q", StatusPartial)
	eventPath := j.eventPath("op-q", 1)
	corruptData := []byte("{not-json")
	writePrivate(t, eventPath, corruptData)
	if _, err := j.LoadOperation("op-q"); err == nil {
		t.Fatal("corrupt event should fail closed")
	} else {
		assertCode(t, err, CodeStateCorrupt)
	}

	outcome, err := j.Quarantine("ops/op-q/events/00000001.json", "torn event record")
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	if outcome != (RepairOutcome{Action: RepairActionQuarantine, Target: "ops/op-q/events/00000001.json", Result: "ok"}) {
		t.Fatalf("outcome = %#v", outcome)
	}
	if _, err := os.Stat(eventPath); !os.IsNotExist(err) {
		t.Fatalf("quarantined source still exists, err=%v", err)
	}
	sum := sha256.Sum256([]byte("ops/op-q/events/00000001.json"))
	qDir := filepath.Join(j.VersionDir(), "quarantine", hex.EncodeToString(sum[:]))
	assertMode(t, filepath.Join(j.VersionDir(), "quarantine"), 0o700)
	assertMode(t, qDir, 0o700)
	payloadPath := filepath.Join(qDir, "payload")
	recordPath := filepath.Join(qDir, "record.json")
	assertMode(t, payloadPath, 0o600)
	assertMode(t, recordPath, 0o600)
	payload, err := os.ReadFile(payloadPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, corruptData) {
		t.Fatalf("quarantine payload = %q, want %q", payload, corruptData)
	}
	var rec QuarantineRecord
	recordBytes, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(recordBytes, &rec); err != nil {
		t.Fatalf("quarantine record JSON: %v", err)
	}
	wantSum := sha256.Sum256(corruptData)
	if rec.Schema != QuarantineSchema || rec.Target != "ops/op-q/events/00000001.json" ||
		rec.SHA256 != hex.EncodeToString(wantSum[:]) || rec.Size != int64(len(corruptData)) ||
		rec.Reason != "torn event record" || !rec.QuarantinedAt.Equal(clock.Now()) {
		t.Fatalf("quarantine record = %#v", rec)
	}
	repairRec, err := j.LoadRepairRecord(RepairActionQuarantine, "ops/op-q/events/00000001.json")
	if err != nil {
		t.Fatalf("LoadRepairRecord quarantine: %v", err)
	}
	if repairRec.Action != RepairActionQuarantine || repairRec.Result != "ok" {
		t.Fatalf("repair record = %#v", repairRec)
	}

	// Repeating the same quarantine request is idempotent.
	clock.Advance(time.Hour)
	again, err := j.Quarantine("ops/op-q/events/00000001.json", "torn event record")
	if err != nil {
		t.Fatalf("idempotent Quarantine: %v", err)
	}
	if again != outcome {
		t.Fatalf("idempotent outcome = %#v, want %#v", again, outcome)
	}
	payloadAgain, _ := os.ReadFile(payloadPath)
	if !bytes.Equal(payloadAgain, corruptData) {
		t.Fatal("idempotent quarantine modified payload")
	}

	// Path traversal/outside-state targets are rejected and never touched.
	t.TempDir()
	outside := filepath.Join(root, "outside-sentinel")
	sentinel := []byte("do-not-touch\n")
	writePrivate(t, outside, sentinel)
	badTargets := []string{
		"", "../outside-sentinel", "/etc/passwd", "ops/../../outside-sentinel", "ops//x",
		"locks/state.lock", "quarantine/x", `ops\op-q\events\00000001.json`, ".",
	}
	for _, target := range badTargets {
		if _, err := j.Quarantine(target, "reason"); err == nil {
			t.Fatalf("Quarantine unsafe target %q should fail", target)
		} else {
			assertCode(t, err, CodeInvalidArgument)
		}
	}
	gotOutside, err := os.ReadFile(outside)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotOutside, sentinel) {
		t.Fatal("quarantine modified file outside pscku state")
	}
	if _, err := os.Stat(filepath.Join(j.VersionDir(), "locks", "state.lock")); err != nil {
		t.Fatalf("state lock should be untouched: %v", err)
	}

	if _, err := j.Quarantine("ops/op-q/events/00000009.json", "missing"); err == nil {
		t.Fatal("missing quarantine target should fail")
	} else {
		assertCode(t, err, CodeRepairTargetNotFound)
	}
	if _, err := j.Quarantine("ops/op-q/events/00000001.json", "  "); err == nil {
		t.Fatal("blank reason should fail")
	} else {
		assertCode(t, err, CodeInvalidArgument)
	}

	// Insecure and symlinked state files are rejected without moving them.
	createOpInState(t, j, "op-unsafe", StatusSucceededVerified)
	target := j.eventPath("op-unsafe", 1)
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Quarantine("ops/op-unsafe/events/00000001.json", "bad mode"); err == nil {
		t.Fatal("quarantining insecure file should fail")
	} else {
		assertCode(t, err, CodeUnsafeState)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("insecure target should remain in place: %v", err)
	}
	if err := os.Chmod(target, 0o600); err != nil {
		t.Fatal(err)
	}
	linkTarget := filepath.Join(t.TempDir(), "external")
	writePrivate(t, linkTarget, []byte("external\n"))
	linkPath := j.eventPath("op-unsafe", 2)
	if err := os.Remove(linkPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(linkTarget, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Quarantine("ops/op-unsafe/events/00000002.json", "symlink"); err == nil {
		t.Fatal("quarantining symlink should fail")
	} else {
		assertCode(t, err, CodeUnsafeState)
	}
	gotLinkTarget, _ := os.ReadFile(linkTarget)
	if string(gotLinkTarget) != "external\n" {
		t.Fatal("symlink target outside state was modified")
	}
	assertNoTempFiles(t, root)
}

func TestReleasePinsProtectsUnresolvedAndInFlight(t *testing.T) {
	j, clock, root := newTestJournal(t)
	createOpInState(t, j, "op-done", StatusSucceededVerified)
	createOpInState(t, j, "op-partial", StatusPartial)
	createOpInState(t, j, "op-active", StatusSubmitting)
	createOpInState(t, j, "op-ack", StatusUnknownNeedsReview)
	if _, err := j.AcknowledgeOperation("op-ack", ResolutionAdministratorWillRepair, "alice", []string{"note"}); err != nil {
		t.Fatalf("ack: %v", err)
	}
	future := clock.Now().Add(24 * time.Hour)
	past := clock.Now().Add(-time.Hour)
	pins := []Pin{
		{PinID: "pin-done", OperationID: "op-done", ArtifactDigest: testDigest("1"), Size: 1},
		{PinID: "pin-partial", OperationID: "op-partial", ArtifactDigest: testDigest("2"), Size: 2},
		{PinID: "pin-active", OperationID: "op-active", ArtifactDigest: testDigest("3"), Size: 3},
		{PinID: "pin-ack", OperationID: "op-ack", ArtifactDigest: testDigest("4"), Size: 4},
		{PinID: "pin-orphan-expired", OperationID: "missing-op", ArtifactDigest: testDigest("5"), CreatedAt: clock.Now().Add(-2 * time.Hour), LeaseUntil: &past},
		{PinID: "pin-orphan-safe", OperationID: "missing-op-2", ArtifactDigest: testDigest("6")},
		{PinID: "pin-global-active", ArtifactDigest: testDigest("7"), LeaseUntil: &future},
		{PinID: "pin-global-expired", ArtifactDigest: testDigest("8"), CreatedAt: clock.Now().Add(-2 * time.Hour), LeaseUntil: &past},
	}
	createTime := clock.Now()
	for _, p := range pins {
		saved, err := j.CreatePin(p)
		if err != nil {
			t.Fatalf("CreatePin(%s): %v", p.PinID, err)
		}
		wantCreated := p.CreatedAt
		if wantCreated.IsZero() {
			wantCreated = createTime
		}
		if !saved.CreatedAt.Equal(wantCreated) || saved.ReleasedAt != nil {
			t.Fatalf("saved pin = %#v", saved)
		}
	}
	assertMode(t, filepath.Join(j.VersionDir(), "pins"), 0o700)
	assertMode(t, j.pinPath("pin-done"), 0o600)

	// Idempotent pin replay.
	pinBefore, _ := os.ReadFile(j.pinPath("pin-done"))
	clock.Advance(time.Minute)
	if replay, err := j.CreatePin(Pin{PinID: "pin-done", OperationID: "op-done", ArtifactDigest: testDigest("1"), Size: 1}); err != nil {
		t.Fatalf("idempotent CreatePin: %v", err)
	} else if !replay.CreatedAt.Equal(createTime) {
		t.Fatalf("unexpected replay time %v, want %v", replay.CreatedAt, createTime)
	}
	pinAfter, _ := os.ReadFile(j.pinPath("pin-done"))
	if !bytes.Equal(pinBefore, pinAfter) {
		t.Fatal("idempotent pin replay rewrote file")
	}
	conflictPin := Pin{PinID: "pin-done", OperationID: "op-done", ArtifactDigest: testDigest("9")}
	if _, err := j.CreatePin(conflictPin); err == nil {
		t.Fatal("conflicting pin should fail")
	} else {
		assertCode(t, err, CodeConflict)
	}

	releaseTime := clock.Now()
	outcomes, err := j.ReleasePins()
	if err != nil {
		t.Fatalf("ReleasePins: %v", err)
	}
	var released []string
	for _, o := range outcomes {
		if o.Action != RepairActionReleasePins || o.Result != "ok" {
			t.Fatalf("outcome = %#v", o)
		}
		released = append(released, o.Target)
		rec, rerr := j.LoadRepairRecord(RepairActionReleasePins, o.Target)
		if rerr != nil {
			t.Fatalf("repair record for %s: %v", o.Target, rerr)
		}
		if rec.Action != RepairActionReleasePins || rec.Target != o.Target || !rec.RecordedAt.Equal(releaseTime) {
			t.Fatalf("repair record = %#v", rec)
		}
	}
	wantReleased := []string{"pin-ack", "pin-done", "pin-global-expired", "pin-orphan-expired"}
	if !reflect.DeepEqual(released, wantReleased) {
		t.Fatalf("released = %v, want %v", released, wantReleased)
	}
	wantUnreleased := []string{"pin-active", "pin-global-active", "pin-orphan-safe", "pin-partial"}
	for _, id := range wantUnreleased {
		p, err := j.LoadPin(id)
		if err != nil {
			t.Fatalf("LoadPin(%s): %v", id, err)
		}
		if p.ReleasedAt != nil {
			t.Fatalf("pin %s should be protected, got released_at=%v", id, p.ReleasedAt)
		}
	}
	for _, id := range wantReleased {
		p, err := j.LoadPin(id)
		if err != nil {
			t.Fatalf("LoadPin(%s) after release: %v", id, err)
		}
		if p.ReleasedAt == nil || !p.ReleasedAt.Equal(releaseTime) {
			t.Fatalf("pin %s ReleasedAt = %v, want %v", id, p.ReleasedAt, releaseTime)
		}
		if _, err := os.Stat(j.pinPath(id)); err != nil {
			t.Fatalf("released pin record %s should be retained: %v", id, err)
		}
	}

	// Releasing again is idempotent and does not rewrite released_at.
	clock.Advance(time.Hour)
	again, err := j.ReleasePins()
	if err != nil {
		t.Fatalf("second ReleasePins: %v", err)
	}
	if len(again) != 0 {
		t.Fatalf("second ReleasePins released %v", again)
	}
	donePin, _ := j.LoadPin("pin-done")
	if !donePin.ReleasedAt.Equal(releaseTime) {
		t.Fatalf("released_at changed on idempotent run: %v", donePin.ReleasedAt)
	}

	// Invalid pins are rejected before writes.
	badPins := []Pin{
		{PinID: "../bad", ArtifactDigest: testDigest("a")},
		{PinID: "bad-digest", ArtifactDigest: "short"},
		{PinID: "bad-op", OperationID: "../bad", ArtifactDigest: testDigest("a")},
		{PinID: "bad-lease", ArtifactDigest: testDigest("a"), LeaseUntil: &past, CreatedAt: clock.Now()},
	}
	for _, p := range badPins {
		if _, err := j.CreatePin(p); err == nil {
			t.Fatalf("invalid pin %q should fail", p.PinID)
		}
	}

	// Corrupt/stale operation journal fails closed before releasing any pin.
	writePrivate(t, j.checkpointPath("op-partial"), []byte("{"))
	if _, err := j.ReleasePins(); err == nil {
		t.Fatal("ReleasePins must fail closed on corrupt journal")
	} else {
		assertCode(t, err, CodeStateCorrupt)
	}
	stillActive, _ := j.LoadPin("pin-active")
	if stillActive.ReleasedAt != nil {
		t.Fatal("pin-active must not be released when journal validation fails")
	}
	assertNoTempFiles(t, root)
}

func TestAtomicWriteFailureAndCrashHooks(t *testing.T) {
	j, _, root := newTestJournal(t)
	if _, err := j.CreateOperation(makeIntent("op-crash")); err != nil {
		t.Fatal(err)
	}
	if _, err := j.AppendEvent("op-crash", Event{Seq: 1, Kind: EventSubmitting}); err != nil {
		t.Fatal(err)
	}
	cpPath := j.checkpointPath("op-crash")
	cpBefore, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatal(err)
	}

	// Failure while syncing the event temporary file: no event, no temp file,
	// old checkpoint remains valid and operation unchanged.
	defaults := atomicHooks{
		syncFile: j.hooks.syncFile,
		syncDir:  j.hooks.syncDir,
		rename:   j.hooks.rename,
		link:     j.hooks.link,
	}
	j.hooks.syncFile = func(f *os.File) error {
		if strings.Contains(f.Name(), "00000002.json.tmp-") {
			return errors.New("injected EIO on event fsync")
		}
		return defaults.syncFile(f)
	}
	if _, err := j.AppendEvent("op-crash", Event{Seq: 2, Kind: EventVerificationStarted}); err == nil {
		t.Fatal("event fsync failure should fail transition")
	} else {
		assertCode(t, err, CodeIO)
	}
	if _, err := os.Stat(j.eventPath("op-crash", 2)); !os.IsNotExist(err) {
		t.Fatalf("event must not be visible after failed fsync, err=%v", err)
	}
	op, err := j.LoadOperation("op-crash")
	if err != nil {
		t.Fatalf("LoadOperation after failed event: %v", err)
	}
	if op.Checkpoint.LastSeq != 1 || op.Checkpoint.State != StatusSubmitting {
		t.Fatalf("operation changed after failed event: %#v", op.Checkpoint)
	}
	assertNoTempFiles(t, root)
	j.hooks = defaults

	// Failure syncing the checkpoint temporary file happens after the event
	// record is durable. The old checkpoint remains valid; recovery requires
	// checkpoint rebuild.
	j.hooks.syncFile = func(f *os.File) error {
		if strings.Contains(f.Name(), ".checkpoint.json.tmp-") {
			return errors.New("injected EIO on checkpoint fsync")
		}
		return defaults.syncFile(f)
	}
	if _, err := j.AppendEvent("op-crash", Event{Seq: 2, Kind: EventVerificationStarted}); err == nil {
		t.Fatal("checkpoint fsync failure should fail transition")
	} else {
		assertCode(t, err, CodeIO)
	}
	cpAfterFail, _ := os.ReadFile(cpPath)
	if !bytes.Equal(cpBefore, cpAfterFail) {
		t.Fatal("old checkpoint was replaced despite pre-rename fsync failure")
	}
	if _, err := os.Stat(j.eventPath("op-crash", 2)); err != nil {
		t.Fatalf("durable event should exist after crash window: %v", err)
	}
	if _, err := j.LoadOperation("op-crash"); err == nil {
		t.Fatal("stale checkpoint should fail closed until rebuilt")
	} else {
		assertCode(t, err, CodeCheckpointStale)
	}
	assertNoTempFiles(t, root)
	j.hooks = defaults
	if _, err := j.RebuildCheckpoint("op-crash"); err != nil {
		t.Fatalf("RebuildCheckpoint after crash window: %v", err)
	}
	op, err = j.LoadOperation("op-crash")
	if err != nil || op.Checkpoint.LastSeq != 2 {
		t.Fatalf("LoadOperation after rebuild: op=%#v err=%v", op, err)
	}

	// Failure in atomic rename for checkpoint preserves old checkpoint.
	j.hooks.rename = func(oldName, newName string) error {
		if filepath.Base(newName) == "checkpoint.json" {
			return errors.New("injected EXDEV on rename")
		}
		return defaults.rename(oldName, newName)
	}
	cpBefore2, _ := os.ReadFile(cpPath)
	if _, err := j.AppendEvent("op-crash", Event{Seq: 3, Kind: EventLaunched}); err == nil {
		t.Fatal("rename failure should fail transition")
	} else {
		assertCode(t, err, CodeIO)
	}
	cpAfter2, _ := os.ReadFile(cpPath)
	if !bytes.Equal(cpBefore2, cpAfter2) {
		t.Fatal("old checkpoint not preserved on rename failure")
	}
	j.hooks = defaults
	if _, err := j.RebuildCheckpoint("op-crash"); err != nil {
		t.Fatalf("rebuild after rename failure: %v", err)
	}
	assertNoTempFiles(t, root)

	// Create-once link failure leaves no partial operation directory.
	j.hooks.link = func(oldName, newName string) error {
		return errors.New("injected EIO on link")
	}
	if _, err := j.CreateOperation(makeIntent("op-create-fail")); err == nil {
		t.Fatal("create link failure should fail")
	} else {
		assertCode(t, err, CodeIO)
	}
	if _, err := os.Stat(j.opDir("op-create-fail")); !os.IsNotExist(err) {
		t.Fatalf("failed create left operation directory, err=%v", err)
	}
	assertNoTempFiles(t, root)
	j.hooks = defaults

	// Directory fsync failure fails the transition.
	j.hooks.syncDir = func(f *os.File) error {
		if strings.HasSuffix(f.Name(), filepath.Join("ops", "op-syncdir-fail")) {
			return errors.New("injected EIO on directory fsync")
		}
		return defaults.syncDir(f)
	}
	if _, err := j.CreateOperation(makeIntent("op-syncdir-fail")); err == nil {
		t.Fatal("directory fsync failure should fail")
	} else {
		assertCode(t, err, CodeIO)
	}
	j.hooks = defaults
	assertNoTempFiles(t, root)

	// A hidden torn temporary file is never treated as evidence.
	hiddenTemp := filepath.Join(j.opDir("op-crash"), "events", ".00000009.json.tmp-torn")
	writePrivate(t, hiddenTemp, []byte(`{"truncated":`))
	op, err = j.LoadOperation("op-crash")
	if err != nil {
		t.Fatalf("LoadOperation with torn hidden temp: %v", err)
	}
	if op.Checkpoint.LastSeq != 3 {
		t.Fatalf("torn temp affected journal state: last=%d", op.Checkpoint.LastSeq)
	}
	// But a visible truncated event record fails closed.
	truncated := j.eventPath("op-crash", 3)
	writePrivate(t, truncated, []byte(`{"schema":`))
	if _, err := j.LoadOperation("op-crash"); err == nil {
		t.Fatal("visible truncated event should fail closed")
	} else {
		assertCode(t, err, CodeStateCorrupt)
	}
}

func readJSONMap(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return m
}

func writeJSONMap(t *testing.T, path string, m map[string]any) {
	t.Helper()
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writePrivate(t, path, append(data, '\n'))
}

func TestMalformedAndInsecurePersistedRecordsFailClosed(t *testing.T) {
	fresh := func(t *testing.T) (*Journal, string) {
		j, _, _ := newTestJournal(t)
		if _, err := j.CreateOperation(makeIntent("op-val")); err != nil {
			t.Fatal(err)
		}
		if _, err := j.AppendEvent("op-val", Event{Seq: 1, Kind: EventSubmitting}); err != nil {
			t.Fatal(err)
		}
		return j, "op-val"
	}

	t.Run("unknown intent field", func(t *testing.T) {
		j, id := fresh(t)
		m := readJSONMap(t, j.intentPath(id))
		m["unexpected_field"] = true
		writeJSONMap(t, j.intentPath(id), m)
		_, err := j.LoadOperation(id)
		assertCode(t, err, CodeStateCorrupt)
	})

	t.Run("mismatched intent operation id", func(t *testing.T) {
		j, id := fresh(t)
		m := readJSONMap(t, j.intentPath(id))
		m["operation_id"] = "other-op"
		writeJSONMap(t, j.intentPath(id), m)
		_, err := j.LoadOperation(id)
		assertCode(t, err, CodeStateCorrupt)
	})

	t.Run("non UTC timestamp", func(t *testing.T) {
		j, id := fresh(t)
		m := readJSONMap(t, j.intentPath(id))
		m["created_at"] = "2026-02-03T04:05:06+01:00"
		writeJSONMap(t, j.intentPath(id), m)
		_, err := j.LoadOperation(id)
		assertCode(t, err, CodeStateCorrupt)
	})

	t.Run("corrupt intent JSON", func(t *testing.T) {
		j, id := fresh(t)
		writePrivate(t, j.intentPath(id), []byte(`{"schema":`))
		_, err := j.LoadOperation(id)
		assertCode(t, err, CodeStateCorrupt)
	})

	t.Run("missing intent file", func(t *testing.T) {
		j, id := fresh(t)
		if err := os.Remove(j.intentPath(id)); err != nil {
			t.Fatal(err)
		}
		_, err := j.LoadOperation(id)
		assertCode(t, err, CodeStateCorrupt)
	})

	t.Run("missing events directory", func(t *testing.T) {
		j, id := fresh(t)
		if err := os.RemoveAll(filepath.Join(j.opDir(id), "events")); err != nil {
			t.Fatal(err)
		}
		_, err := j.LoadOperation(id)
		assertCode(t, err, CodeStateCorrupt)
	})

	t.Run("event unknown field", func(t *testing.T) {
		j, id := fresh(t)
		evPath := j.eventPath(id, 1)
		m := readJSONMap(t, evPath)
		m["injected"] = "value"
		writeJSONMap(t, evPath, m)
		_, err := j.LoadOperation(id)
		assertCode(t, err, CodeStateCorrupt)
	})

	t.Run("event operation id mismatch", func(t *testing.T) {
		j, id := fresh(t)
		evPath := j.eventPath(id, 1)
		m := readJSONMap(t, evPath)
		m["operation_id"] = "other-op"
		writeJSONMap(t, evPath, m)
		_, err := j.LoadOperation(id)
		assertCode(t, err, CodeStateCorrupt)
	})

	t.Run("event sequence gap", func(t *testing.T) {
		j, id := fresh(t)
		data, err := os.ReadFile(j.eventPath(id, 1))
		if err != nil {
			t.Fatal(err)
		}
		writePrivate(t, filepath.Join(j.opDir(id), "events", "00000003.json"), data)
		_, err = j.LoadOperation(id)
		assertCode(t, err, CodeStateCorrupt)
	})

	t.Run("unexpected visible event file", func(t *testing.T) {
		j, id := fresh(t)
		writePrivate(t, filepath.Join(j.opDir(id), "events", "notes.txt"), []byte("x"))
		_, err := j.LoadOperation(id)
		assertCode(t, err, CodeStateCorrupt)
	})

	t.Run("invalid checkpoint state", func(t *testing.T) {
		j, id := fresh(t)
		m := readJSONMap(t, j.checkpointPath(id))
		m["state"] = "bogus"
		writeJSONMap(t, j.checkpointPath(id), m)
		_, err := j.LoadOperation(id)
		assertCode(t, err, CodeStateCorrupt)
	})

	t.Run("insecure event mode", func(t *testing.T) {
		j, id := fresh(t)
		evPath := j.eventPath(id, 1)
		if err := os.Chmod(evPath, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := j.LoadOperation(id)
		assertCode(t, err, CodeUnsafeState)
		if _, rerr := j.RebuildCheckpoint(id); rerr == nil {
			t.Fatal("rebuild must fail closed on insecure event mode")
		} else {
			assertCode(t, rerr, CodeUnsafeState)
		}
	})

	t.Run("symlinked event file", func(t *testing.T) {
		j, id := fresh(t)
		evPath := j.eventPath(id, 1)
		data, err := os.ReadFile(evPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(evPath); err != nil {
			t.Fatal(err)
		}
		external := filepath.Join(t.TempDir(), "event.json")
		writePrivate(t, external, data)
		if err := os.Symlink(external, evPath); err != nil {
			t.Fatal(err)
		}
		_, err = j.LoadOperation(id)
		assertCode(t, err, CodeUnsafeState)
	})

	t.Run("symlinked operation directory", func(t *testing.T) {
		j, id := fresh(t)
		opDir := j.opDir(id)
		moved := filepath.Join(t.TempDir(), "moved-op")
		if err := os.Rename(opDir, moved); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(moved, opDir); err != nil {
			t.Fatal(err)
		}
		_, err := j.LoadOperation(id)
		assertCode(t, err, CodeUnsafeState)
		_, err = j.UnresolvedOperations()
		assertCode(t, err, CodeUnsafeState)
	})

	t.Run("unexpected file in operations directory", func(t *testing.T) {
		j, _ := fresh(t)
		writePrivate(t, filepath.Join(j.opsDir(), "stray-file"), []byte("x"))
		_, err := j.UnresolvedOperations()
		assertCode(t, err, CodeStateCorrupt)
	})

	t.Run("insecure checkpoint mode", func(t *testing.T) {
		j, id := fresh(t)
		if err := os.Chmod(j.checkpointPath(id), 0o666); err != nil {
			t.Fatal(err)
		}
		_, err := j.LoadOperation(id)
		assertCode(t, err, CodeUnsafeState)
		if _, rerr := j.RebuildCheckpoint(id); rerr == nil {
			t.Fatal("rebuild must not overwrite insecure checkpoint mode")
		} else {
			assertCode(t, rerr, CodeUnsafeState)
		}
	})

	t.Run("malformed and insecure consent", func(t *testing.T) {
		j, _, _ := newTestJournal(t)
		c, err := j.SaveConsent(Consent{
			ConsentRef:  "c1",
			Actor:       "alice",
			ConsentKind: ConsentConfirmMutation,
			Subject:     map[string]any{"confirmed": true},
		})
		if err != nil {
			t.Fatal(err)
		}
		path := j.consentPath(c.ConsentRef)
		m := readJSONMap(t, path)
		m["extra"] = "nope"
		writeJSONMap(t, path, m)
		_, err = j.LoadConsent(c.ConsentRef)
		assertCode(t, err, CodeStateCorrupt)
		m = map[string]any{"schema": ConsentSchema, "consent_ref": "c1", "actor": "alice", "consent_kind": "CONFIRM_MUTATION", "subject": map[string]any{"k": "v"}}
		writeJSONMap(t, path, m)
		if _, err := j.LoadConsent(c.ConsentRef); err == nil {
			t.Fatal("consent missing created_at should fail")
		} else {
			assertCode(t, err, CodeStateCorrupt)
		}
	})

	t.Run("malformed and insecure pin", func(t *testing.T) {
		j, _, _ := newTestJournal(t)
		p, err := j.CreatePin(Pin{PinID: "p1", ArtifactDigest: testDigest("a")})
		if err != nil {
			t.Fatal(err)
		}
		path := j.pinPath(p.PinID)
		m := readJSONMap(t, path)
		m["extra"] = true
		writeJSONMap(t, path, m)
		_, err = j.LoadPin(p.PinID)
		assertCode(t, err, CodeStateCorrupt)
		m = readJSONMap(t, j.pinPath("p1"))
		delete(m, "extra")
		m["pin_id"] = "different"
		writeJSONMap(t, path, m)
		_, err = j.LoadPin(p.PinID)
		assertCode(t, err, CodeStateCorrupt)
		writeJSONMap(t, path, map[string]any{"schema": PinSchema, "schema_version": 1, "pin_id": "p1", "artifact_digest": testDigest("a"), "created_at": "2026-02-03T04:05:06Z"})
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err = j.LoadPin(p.PinID)
		assertCode(t, err, CodeUnsafeState)
	})
}

func TestConcurrentIdempotentCreatesAndEvents(t *testing.T) {
	root := filepath.Join(t.TempDir(), "shared-state")
	clock := newTestClock()
	const workers = 6
	journals := make([]*Journal, workers)
	for i := range journals {
		j, err := Open(Options{Root: root, Now: clock.Now})
		if err != nil {
			t.Fatalf("Open worker %d: %v", i, err)
		}
		journals[i] = j
	}

	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for _, j := range journals {
		wg.Add(1)
		go func(j *Journal) {
			defer wg.Done()
			<-start
			_, err := j.CreateOperation(makeIntent("op-concurrent"))
			errs <- err
		}(j)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent CreateOperation: %v", err)
		}
	}
	op, err := journals[0].LoadOperation("op-concurrent")
	if err != nil {
		t.Fatalf("LoadOperation: %v", err)
	}
	if op.Checkpoint.LastSeq != 0 || op.Intent.OperationID != "op-concurrent" {
		t.Fatalf("concurrent create result = %#v", op)
	}

	// Concurrent identical append at seq 1 is compare-and-set idempotent.
	start = make(chan struct{})
	errs = make(chan error, workers)
	for _, j := range journals {
		wg.Add(1)
		go func(j *Journal) {
			defer wg.Done()
			<-start
			_, err := j.AppendEvent("op-concurrent", Event{
				Seq:        1,
				Kind:       EventSubmitting,
				RecordedAt: clock.Now(),
			})
			errs <- err
		}(j)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent AppendEvent: %v", err)
		}
	}
	op, err = journals[0].LoadOperation("op-concurrent")
	if err != nil {
		t.Fatal(err)
	}
	if op.Checkpoint.LastSeq != 1 || op.Checkpoint.State != StatusSubmitting || len(op.Events) != 1 {
		t.Fatalf("concurrent append result = %#v", op)
	}

	// Concurrent identical consent creation is idempotent.
	start = make(chan struct{})
	errs = make(chan error, workers)
	for _, j := range journals {
		wg.Add(1)
		go func(j *Journal) {
			defer wg.Done()
			<-start
			_, err := j.SaveConsent(Consent{
				ConsentRef:  "consent-concurrent",
				Actor:       "alice",
				ConsentKind: ConsentConfirmMutation,
				Subject:     map[string]any{"confirmed": true},
			})
			errs <- err
		}(j)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent SaveConsent: %v", err)
		}
	}
	consents, err := journals[0].ListConsents()
	if err != nil {
		t.Fatal(err)
	}
	if len(consents) != 1 || consents[0].ConsentRef != "consent-concurrent" {
		t.Fatalf("consents = %#v", consents)
	}
}

func TestDefaultRootResolution(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", "/tmp/xdg-state")
	root, err := DefaultRoot()
	if err != nil {
		t.Fatal(err)
	}
	if root != filepath.Join("/tmp/xdg-state", "pscku") {
		t.Fatalf("root = %q", root)
	}
	t.Setenv("XDG_STATE_HOME", "relative")
	if _, err := DefaultRoot(); err == nil {
		t.Fatal("relative XDG_STATE_HOME should fail")
	} else {
		assertCode(t, err, CodeStateUnavailable)
	}
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("HOME", "/home/tester")
	root, err = DefaultRoot()
	if err != nil {
		t.Fatal(err)
	}
	if root != filepath.Join("/home/tester", ".local", "state", "pscku") {
		t.Fatalf("root = %q", root)
	}
	t.Setenv("HOME", "")
	if _, err := DefaultRoot(); err == nil {
		t.Fatal("missing HOME should fail")
	} else {
		assertCode(t, err, CodeStateUnavailable)
	}
}
