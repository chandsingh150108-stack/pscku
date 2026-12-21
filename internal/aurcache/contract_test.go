package aurcache_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"pscku/internal/aurcache"
	"pscku/internal/cacheentry"
)

func TestContractConstantsAndTypes(t *testing.T) {
	if aurcache.SnapshotSchemaV1 != "pscku.aur.snapshot.v1" {
		t.Fatalf("SnapshotSchemaV1 = %q", aurcache.SnapshotSchemaV1)
	}
	if aurcache.KeyDomainV1 != "pscku.cache-key.aur-rpc.v1" {
		t.Fatalf("KeyDomainV1 = %q", aurcache.KeyDomainV1)
	}
	if aurcache.AURRPCOnlineTTL != 300*time.Second {
		t.Fatalf("AURRPCOnlineTTL = %v", aurcache.AURRPCOnlineTTL)
	}
	if aurcache.LastUsedTouchInterval != 60*time.Second {
		t.Fatalf("LastUsedTouchInterval = %v", aurcache.LastUsedTouchInterval)
	}
	if aurcache.MaxSearchSnapshotItems != 500 || aurcache.MaxInfoSnapshotItems != 4096 {
		t.Fatalf("snapshot item caps = %d/%d", aurcache.MaxSearchSnapshotItems, aurcache.MaxInfoSnapshotItems)
	}
	if aurcache.MaxPackageNameBytes != 255 || aurcache.MaxVersionBytes != 255 || aurcache.MaxDescriptionBytes != 4096 {
		t.Fatalf("string caps = %d/%d/%d", aurcache.MaxPackageNameBytes, aurcache.MaxVersionBytes, aurcache.MaxDescriptionBytes)
	}
	if aurcache.OpSearch != "search" || aurcache.OpInfo != "info" {
		t.Fatalf("ops = %q/%q", aurcache.OpSearch, aurcache.OpInfo)
	}

	desc := "example"
	item := aurcache.SnapshotItem{Name: "a", PackageBase: "a", Version: "1-1", Description: &desc}
	snap := aurcache.Snapshot{Schema: aurcache.SnapshotSchemaV1, Operation: aurcache.OpSearch, Items: []aurcache.SnapshotItem{item}}
	loaded := aurcache.Loaded{Entry: cacheentry.Entry{}, Snapshot: snap}
	if loaded.Snapshot.Items[0].Name != "a" {
		t.Fatal("Loaded did not retain snapshot")
	}
}

func TestErrorContract(t *testing.T) {
	sentinels := []error{
		aurcache.ErrMiss,
		aurcache.ErrCorrupt,
		aurcache.ErrUnsafeLayout,
		aurcache.ErrLimit,
	}
	for i := range sentinels {
		if sentinels[i] == nil || sentinels[i].Error() == "" {
			t.Fatalf("sentinel %d is empty", i)
		}
		for j := i + 1; j < len(sentinels); j++ {
			if sentinels[i] == sentinels[j] || sentinels[i].Error() == sentinels[j].Error() {
				t.Fatalf("sentinels %d and %d collide", i, j)
			}
		}
	}

	var nilErr *aurcache.Error
	if nilErr.Error() == "" {
		t.Fatal("nil Error() is empty")
	}
	if nilErr.Unwrap() != nil {
		t.Fatal("nil Error.Unwrap() != nil")
	}
	if nilErr.ExitCode() != 0 {
		t.Fatalf("nil Error.ExitCode() = %d", nilErr.ExitCode())
	}

	cause := errors.New("raw-secret-cause")
	err := &aurcache.Error{
		Code:          "cache.limit",
		Operation:     "aur.search",
		Limit:         "entry_record",
		CapBytes:      16384,
		RequiredBytes: 17000,
		Reason:        "limit_exceeded",
		Err:           cause,
	}
	msg := err.Error()
	for _, want := range []string{"cache.limit", "aur.search", "entry_record", "16384", "17000", "limit_exceeded"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("Error() = %q, missing %q", msg, want)
		}
	}
	if strings.Contains(msg, "raw-secret-cause") {
		t.Fatalf("Error() leaked wrapped cause text: %q", msg)
	}
	if !errors.Is(err, cause) {
		t.Fatal("Error.Unwrap did not retain cause for errors.Is")
	}
	if err.ExitCode() != 1 {
		t.Fatalf("cache.limit exit = %d, want 1", err.ExitCode())
	}

	exitCases := []struct {
		code string
		exit int
	}{
		{"cache.limit", 1},
		{"cache.corrupt", 1},
		{"io.error", 1},
		{"upstream.failed", 1},
		{"usage.invalid_argument", 2},
		{"usage.invalid_target", 2},
		{"environment.permission", 3},
		{"environment.lock_busy", 3},
		{"offline.metadata_unavailable", 3},
		{"source.unavailable", 3},
		{"package.not_found", 4},
		{"choice.required", 5},
		{"cancelled", 5},
		{"policy.root_execution_denied", 5},
		{"interrupted", 130},
		{"", 1},
	}
	for _, tc := range exitCases {
		e := &aurcache.Error{Code: tc.code}
		if got := e.ExitCode(); got != tc.exit {
			t.Fatalf("ExitCode(%q) = %d, want %d", tc.code, got, tc.exit)
		}
	}
}
