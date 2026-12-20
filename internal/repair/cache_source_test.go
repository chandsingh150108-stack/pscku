package repair

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pscku/internal/cache"
	"pscku/internal/externalsource"
)

func validSourceState(id, manifestDigest, signatureDigest string) *externalsource.State {
	return &externalsource.State{
		Schema:              externalsource.SchemaStateV1,
		SourceID:            id,
		ConfigSHA256:        strings.Repeat("12", 32),
		Revision:            1,
		GeneratedAt:         time.Date(2026, 12, 20, 1, 2, 3, 0, time.UTC),
		FetchedAt:           time.Date(2026, 12, 20, 1, 2, 4, 0, time.UTC),
		VerifiedAt:          time.Date(2026, 12, 20, 1, 2, 5, 0, time.UTC),
		VerifiedFingerprint: strings.Repeat("AB", 20),
		ManifestBlob:        manifestDigest,
		SignatureBlob:       signatureDigest,
		ManifestSize:        1,
		SignatureSize:       1,
	}
}

func readBlobBytes(t *testing.T, c *cache.Cache, digest string, want []byte) {
	t.Helper()
	b, err := c.Open(digest)
	if err != nil {
		t.Fatalf("cache.Open(%s): %v", digest, err)
	}
	data, rerr := io.ReadAll(b)
	cerr := b.Close()
	if rerr != nil {
		t.Fatalf("read blob %s: %v", digest, rerr)
	}
	if cerr != nil {
		t.Fatalf("close blob %s: %v", digest, cerr)
	}
	if !bytes.Equal(data, want) {
		t.Fatalf("blob %s bytes = %q, want %q", digest, data, want)
	}
}

func TestCacheMaintenanceProtectsExternalSourceStateBlobs(t *testing.T) {
	f := newFixture(t)
	c, err := cache.Open(f.cache, cache.Config{Now: fixedClock})
	if err != nil {
		t.Fatalf("cache.Open: %v", err)
	}
	defer c.Close()

	manifest := []byte("external source manifest bytes\n")
	signature := []byte("external source signature bytes\n")
	manifestDigest := sha256Hex(manifest)
	signatureDigest := sha256Hex(signature)
	if _, err := c.PutExpect(bytes.NewReader(manifest), manifestDigest, int64(len(manifest))); err != nil {
		t.Fatalf("PutExpect manifest: %v", err)
	}
	if _, err := c.PutExpect(bytes.NewReader(signature), signatureDigest, int64(len(signature))); err != nil {
		t.Fatalf("PutExpect signature: %v", err)
	}

	st := validSourceState("example", manifestDigest, signatureDigest)
	st.ManifestSize = int64(len(manifest))
	st.SignatureSize = int64(len(signature))
	if err := externalsource.WriteStateAtomic(filepath.Join(f.state, "sources", "example.json"), st); err != nil {
		t.Fatalf("WriteStateAtomic: %v", err)
	}

	res, err := Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
		Confirm: yesConfirmer(), Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("first cache maintenance: %v", err)
	}
	if !hasAction(res.Repaired, ActionCacheMaintenance, "usage") {
		t.Fatalf("missing usage result: %+v", res.Repaired)
	}
	// Both accepted external snapshot blobs remain readable through the canonical
	// cache package after repair maintenance.
	readBlobBytes(t, c, manifestDigest, manifest)
	readBlobBytes(t, c, signatureDigest, signature)

	// A subsequent unreferenced blob is removed while source-referenced blobs
	// and their source state remain intact.
	orphan := []byte("unreferenced cache blob bytes\n")
	orphanDigest := sha256Hex(orphan)
	if _, err := c.PutExpect(bytes.NewReader(orphan), orphanDigest, int64(len(orphan))); err != nil {
		t.Fatalf("PutExpect orphan: %v", err)
	}
	if _, err := Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
		Confirm: yesConfirmer(), Now: fixedClock,
	}); err != nil {
		t.Fatalf("second cache maintenance: %v", err)
	}
	if _, err := c.Open(orphanDigest); !errors.Is(err, cache.ErrNotFound) {
		t.Fatalf("unreferenced blob Open error = %v, want ErrNotFound", err)
	}
	if _, err := os.Lstat(blobPath(f.cache, orphanDigest)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unreferenced blob still exists (err=%v)", err)
	}
	readBlobBytes(t, c, manifestDigest, manifest)
	readBlobBytes(t, c, signatureDigest, signature)
	if _, err := os.Lstat(filepath.Join(f.state, "sources", "example.json")); err != nil {
		t.Fatalf("valid source state was touched: %v", err)
	}
}

func TestCacheMaintenanceFailsClosedOnBadSourceState(t *testing.T) {
	manifest := []byte("external source manifest bytes\n")
	signature := []byte("external source signature bytes\n")
	orphan := []byte("unreferenced cache blob bytes\n")
	manifestDigest := sha256Hex(manifest)
	signatureDigest := sha256Hex(signature)
	orphanDigest := sha256Hex(orphan)

	type testCase struct {
		name     string
		setup    func(t *testing.T, f *fixture)
		wantCode string
		wantExit int
	}
	validEncoded := func(t *testing.T) []byte {
		t.Helper()
		st := validSourceState("example", manifestDigest, signatureDigest)
		st.ManifestSize = int64(len(manifest))
		st.SignatureSize = int64(len(signature))
		data, err := externalsource.EncodeState(st)
		if err != nil {
			t.Fatalf("EncodeState: %v", err)
		}
		return data
	}
	cases := []testCase{
		{
			name: "corrupt_json",
			setup: func(t *testing.T, f *fixture) {
				writeRaw(t, filepath.Join(f.state, "sources", "example.json"), []byte("{truncated"))
			},
			wantCode: CodeStateCorrupt, wantExit: 1,
		},
		{
			name: "unsupported_schema",
			setup: func(t *testing.T, f *fixture) {
				data := bytes.Replace(validEncoded(t),
					[]byte(`"schema":"pscku.source.state.v1"`),
					[]byte(`"schema":"pscku.source.state.v2"`), 1)
				writeRaw(t, filepath.Join(f.state, "sources", "example.json"), data)
			},
			wantCode: CodeStateCorrupt, wantExit: 1,
		},
		{
			name: "source_id_filename_mismatch",
			setup: func(t *testing.T, f *fixture) {
				writeRaw(t, filepath.Join(f.state, "sources", "other.json"), validEncoded(t))
			},
			wantCode: CodeStateCorrupt, wantExit: 1,
		},
		{
			name: "invalid_entry_name",
			setup: func(t *testing.T, f *fixture) {
				writeRaw(t, filepath.Join(f.state, "sources", "bad.name.json"), validEncoded(t))
			},
			wantCode: CodeStateCorrupt, wantExit: 1,
		},
		{
			name: "insecure_file_mode",
			setup: func(t *testing.T, f *fixture) {
				path := filepath.Join(f.state, "sources", "example.json")
				writeRaw(t, path, validEncoded(t))
				if err := os.Chmod(path, 0o644); err != nil {
					t.Fatalf("chmod source state: %v", err)
				}
			},
			wantCode: CodeEnvironmentPermission, wantExit: 3,
		},
		{
			name: "insecure_sources_dir_mode",
			setup: func(t *testing.T, f *fixture) {
				path := filepath.Join(f.state, "sources", "example.json")
				writeRaw(t, path, validEncoded(t))
				if err := os.Chmod(filepath.Join(f.state, "sources"), 0o755); err != nil {
					t.Fatalf("chmod sources dir: %v", err)
				}
			},
			wantCode: CodeEnvironmentPermission, wantExit: 3,
		},
		{
			name: "symlinked_source_state",
			setup: func(t *testing.T, f *fixture) {
				target := filepath.Join(f.base, "outside-state.json")
				writeRaw(t, target, validEncoded(t))
				dir := filepath.Join(f.state, "sources")
				mkdirPrivate(t, dir)
				if err := os.Symlink(target, filepath.Join(dir, "example.json")); err != nil {
					t.Fatalf("symlink source state: %v", err)
				}
			},
			wantCode: CodeEnvironmentPermission, wantExit: 3,
		},
		{
			name: "hardlinked_source_state",
			setup: func(t *testing.T, f *fixture) {
				path := filepath.Join(f.state, "sources", "example.json")
				writeRaw(t, path, validEncoded(t))
				if err := os.Link(path, filepath.Join(f.state, "sources", "alias.json")); err != nil {
					t.Fatalf("hardlink source state: %v", err)
				}
			},
			wantCode: CodeEnvironmentPermission, wantExit: 3,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			c, err := cache.Open(f.cache, cache.Config{Now: fixedClock})
			if err != nil {
				t.Fatalf("cache.Open: %v", err)
			}
			defer c.Close()
			for _, pair := range []struct {
				data   []byte
				digest string
			}{
				{manifest, manifestDigest},
				{signature, signatureDigest},
				{orphan, orphanDigest},
			} {
				if _, err := c.PutExpect(bytes.NewReader(pair.data), pair.digest, int64(len(pair.data))); err != nil {
					t.Fatalf("PutExpect %s: %v", pair.digest, err)
				}
			}
			tc.setup(t, f)
			cacheBefore := snapshotTree(t, f.cache)
			confirm := yesConfirmer()
			_, err = Run(context.Background(), Options{
				StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
				Confirm: confirm, Now: fixedClock,
			})
			requireCode(t, err, tc.wantCode, tc.wantExit)
			if confirm.calls != 0 {
				t.Fatalf("confirmation should not run on invalid source state")
			}
			assertSnapshotsEqual(t, "cache after failed source state validation", cacheBefore, snapshotTree(t, f.cache))
			for _, digest := range []string{manifestDigest, signatureDigest, orphanDigest} {
				if _, err := os.Lstat(blobPath(f.cache, digest)); err != nil {
					t.Fatalf("potential referenced blob %s was deleted: %v", digest, err)
				}
			}
		})
	}
}

func TestCacheMaintenanceCanonicalBlobLayoutQuarantinesInvalidEntries(t *testing.T) {
	f := newFixture(t)
	c, err := cache.Open(f.cache, cache.Config{Now: fixedClock})
	if err != nil {
		t.Fatalf("cache.Open: %v", err)
	}
	defer c.Close()

	manifest := []byte("canonical manifest blob\n")
	manifestDigest := sha256Hex(manifest)
	if _, err := c.PutExpect(bytes.NewReader(manifest), manifestDigest, int64(len(manifest))); err != nil {
		t.Fatalf("PutExpect manifest: %v", err)
	}
	st := validSourceState("example", manifestDigest, manifestDigest)
	st.ManifestSize = int64(len(manifest))
	st.SignatureSize = int64(len(manifest))
	if err := externalsource.WriteStateAtomic(filepath.Join(f.state, "sources", "example.json"), st); err != nil {
		t.Fatalf("WriteStateAtomic: %v", err)
	}

	legacyPath := filepath.Join(f.cache, "blobs", "sha256", manifestDigest[:2], manifestDigest)
	badShardDir := filepath.Join(f.cache, "blobs", "sha256", "zz")
	badRootDir := filepath.Join(f.cache, "blobs", "other")
	writeRaw(t, legacyPath, []byte("legacy full-digest basename"))
	writeRaw(t, filepath.Join(badShardDir, "blob"), []byte("bad shard name"))
	writeRaw(t, filepath.Join(badRootDir, "blob"), []byte("bad top-level name"))

	res, err := Run(context.Background(), Options{
		StateRoot: f.state, CacheRoot: f.cache, CacheMaintenance: true,
		Confirm: yesConfirmer(), Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("cache maintenance: %v", err)
	}
	for _, rel := range []string{
		filepath.ToSlash(filepath.Join("blobs", "sha256", manifestDigest[:2], manifestDigest)),
		"blobs/sha256/zz",
		"blobs/other",
	} {
		if !hasAction(res.Repaired, ActionCacheMaintenance, rel) {
			t.Fatalf("missing quarantine record for %s: %+v", rel, res.Repaired)
		}
		if _, err := os.Lstat(filepath.Join(f.cache, filepath.FromSlash(rel))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid blob entry %s still exists (err=%v)", rel, err)
		}
	}
	readBlobBytes(t, c, manifestDigest, manifest)
}

func TestOtherRepairActionsUnaffectedByValidSourcesDir(t *testing.T) {
	f := newFixture(t)
	writeIntent(t, f.state, "op-ack")
	writeEvents(t, f.state, "op-ack", Event{Kind: "CLASSIFIED", Classification: "UNKNOWN_NEEDS_REVIEW"})
	st := validSourceState("example",
		strings.Repeat("ab", 32), strings.Repeat("cd", 32))
	if err := externalsource.WriteStateAtomic(filepath.Join(f.state, "sources", "example.json"), st); err != nil {
		t.Fatalf("WriteStateAtomic: %v", err)
	}
	sourcesBefore := snapshotTree(t, filepath.Join(f.state, "sources"))

	res, err := Run(context.Background(), Options{
		StateRoot: f.state, Checkpoint: true, Quarantine: true, ReleasePins: true,
		AcknowledgeOperation: "op-ack", Resolution: ResolutionNoChangeVerified,
		Confirm: yesConfirmer(), Now: fixedClock,
	})
	if err != nil {
		t.Fatalf("combined repair actions with valid sources dir: %v", err)
	}
	if !hasAction(res.Repaired, ActionCheckpointRebuild, "ops/op-ack/checkpoint.json") {
		t.Fatalf("checkpoint rebuild missing: %+v", res.Repaired)
	}
	if !hasAction(res.Repaired, ActionAcknowledgeOperation, "op-ack") {
		t.Fatalf("acknowledge missing: %+v", res.Repaired)
	}
	if len(res.AcknowledgedOperations) != 1 || res.AcknowledgedOperations[0] != "op-ack" {
		t.Fatalf("acknowledged_operations = %+v", res.AcknowledgedOperations)
	}
	assertSnapshotsEqual(t, "valid sources dir", sourcesBefore, snapshotTree(t, filepath.Join(f.state, "sources")))
}
