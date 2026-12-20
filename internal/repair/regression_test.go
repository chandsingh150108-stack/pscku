package repair

import (
	"os"
	"testing"
	"time"
)

func TestRegressionExpiredPinWithLivePIDStillProtectsCache(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	scan := &stateScan{pins: []*pinState{{
		Pin: Pin{
			Schema:    PinSchema,
			PID:       os.Getpid(),
			Digest:    "a566dfb888859071e1ca2af993b8efbad3ad6f8953816a4581caf96587bf02fb",
			Workspace: "ws-live",
		},
		Expires: &past,
	}}}
	refs := buildCacheRefs(scan, time.Now())
	if !refs.digests[scan.pins[0].Pin.Digest] {
		t.Fatal("expired pin with live PID did not protect its blob digest")
	}
	if !refs.workspaces["ws-live"] {
		t.Fatal("expired pin with live PID did not protect its workspace")
	}
}

func TestRegressionUnknownOperationPinNotReleased(t *testing.T) {
	future := time.Now().Add(time.Hour)
	ps := &pinState{Pin: Pin{Schema: PinSchema, OperationID: "missing-op", Digest: "abc"}, Expires: &future}
	refs := &cacheRefs{
		digests:       map[string]bool{},
		workspaces:    map[string]bool{},
		pendingOpIDs:  map[string]bool{},
		resolvedOpIDs: map[string]bool{},
	}
	if shouldReleasePin(ps, refs, time.Now()) {
		t.Fatal("pin for missing/unknown operation was marked releasable")
	}
	past := time.Now().Add(-time.Hour)
	ps.Expires = &past
	scan := &stateScan{pins: []*pinState{ps}}
	refs = buildCacheRefs(scan, time.Now())
	if !refs.digests["abc"] {
		t.Fatal("expired pin for unknown operation did not keep cache reference")
	}
}
