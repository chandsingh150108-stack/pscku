package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"pscku/internal/aur"
	"pscku/internal/aurcache"
	"pscku/internal/cache"
	"pscku/internal/cacheentry"
	"pscku/internal/cachemanage"
	"pscku/internal/tty"
)

// --- deterministic cache fixture helpers -----------------------------------

func cacheAppMkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func cacheAppWrite(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	cacheAppMkdir(t, filepath.Dir(path))
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func cacheAppNew(t *testing.T) (*testEnv, string, string) {
	t.Helper()
	e := newTestEnv(t)
	p := cacheTestPaths(t, e)
	return e, p.CacheDir, p.StateV1Dir
}

func cacheAppDirs(t *testing.T, cacheDir string, rels ...string) {
	t.Helper()
	cacheAppMkdir(t, cacheDir)
	for _, rel := range rels {
		cacheAppMkdir(t, filepath.Join(cacheDir, filepath.FromSlash(rel)))
	}
}

func cacheAppBlobRel(digest string) string {
	return "blobs/sha256/" + digest[:2] + "/" + digest[2:]
}

func cacheAppDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func cacheAppWriteBlob(t *testing.T, cacheDir string, data []byte) string {
	t.Helper()
	digest := cacheAppDigest(data)
	path := filepath.Join(cacheDir, filepath.FromSlash(cacheAppBlobRel(digest)))
	if _, err := os.Lstat(path); err == nil {
		return digest
	}
	cacheAppWrite(t, path, data, 0o400)
	return digest
}

func cacheAppSnapshotBytes(t *testing.T, desc *string) []byte {
	t.Helper()
	rows := []aur.Package{{
		ID: 1, Name: "pkg", PackageBase: "pkg", Version: "1.0-1", Description: "placeholder",
	}}
	if desc != nil {
		rows[0].Description = *desc
	} else {
		rows[0].Description = ""
	}
	snap, err := aurcache.NormalizeSearch(rows)
	if err != nil {
		t.Fatalf("NormalizeSearch: %v", err)
	}
	data, err := aurcache.EncodeSnapshot(snap)
	if err != nil {
		t.Fatalf("EncodeSnapshot: %v", err)
	}
	return data
}

type cacheAppSeededEntry struct {
	rel       string
	recordLen int64
	digest    string
	blobLen   int64
}

func cacheAppSeedNewEntry(t *testing.T, cacheDir, key string, content []byte, lastUsed time.Time) cacheAppSeededEntry {
	t.Helper()
	digest := cacheAppWriteBlob(t, cacheDir, content)
	entry := cacheentry.Entry{
		Schema:     cacheentry.SchemaEntryV1,
		Kind:       cacheentry.KindAURRPC,
		Key:        key,
		Digest:     digest,
		Size:       int64(len(content)),
		CreatedAt:  lastUsed.Add(-2 * time.Hour),
		FetchedAt:  lastUsed.Add(-time.Hour),
		LastUsedAt: lastUsed,
	}
	data, err := cacheentry.EncodeEntry(entry)
	if err != nil {
		t.Fatalf("EncodeEntry: %v", err)
	}
	rel, err := cacheentry.EntryRelPath(cacheentry.KindAURRPC, key)
	if err != nil {
		t.Fatalf("EntryRelPath: %v", err)
	}
	cacheAppWrite(t, filepath.Join(cacheDir, filepath.FromSlash(rel)), data, 0o600)
	return cacheAppSeededEntry{rel: rel, recordLen: int64(len(data)), digest: digest, blobLen: int64(len(content))}
}

func cacheAppSeedLegacyEntry(t *testing.T, cacheDir, name, key string, content []byte) cacheAppSeededEntry {
	t.Helper()
	digest := cacheAppWriteBlob(t, cacheDir, content)
	record := fmt.Sprintf(`{"schema":"pscku.cache.entry.v1","key":%q,"digest":%q,"size":%d}`+"\n",
		key, digest, len(content))
	rel := "entries/" + name + ".json"
	cacheAppWrite(t, filepath.Join(cacheDir, filepath.FromSlash(rel)), []byte(record), 0o600)
	return cacheAppSeededEntry{rel: rel, recordLen: int64(len(record)), digest: digest, blobLen: int64(len(content))}
}

func cacheAppStatePin(t *testing.T, stateV1 string, digests ...string) {
	t.Helper()
	cacheAppMkdir(t, stateV1)
	pinsDir := filepath.Join(stateV1, "pins")
	cacheAppMkdir(t, pinsDir)
	for i, d := range digests {
		rec := map[string]any{
			"schema":     "pscku.pin.v1",
			"digest":     d,
			"expires_at": fixedNow.Add(time.Hour).UTC().Format(time.RFC3339Nano),
		}
		data, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("marshal pin: %v", err)
		}
		cacheAppWrite(t, filepath.Join(pinsDir, fmt.Sprintf("pin-%d.json", i)), append(data, '\n'), 0o600)
	}
}

func cacheAppRunJSON(t *testing.T, e *testEnv, argv ...string) (int, map[string]any, string, string) {
	t.Helper()
	args := append([]string{"--json"}, argv...)
	code, out, errOut := e.run(args...)
	if out == "" {
		t.Fatalf("expected JSON envelope for %v, exit=%d stderr=%s", argv, code, errOut)
	}
	return code, decodeEnvelope(t, out), out, errOut
}

func cacheAppData(t *testing.T, env map[string]any) map[string]any {
	t.Helper()
	data, ok := env["data"].(map[string]any)
	if !ok {
		t.Fatalf("data is not object: %v", env)
	}
	return data
}

func cacheAppJSONMap(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return out
}

func cacheAppInt(t *testing.T, m map[string]any, key string) int64 {
	t.Helper()
	f, ok := m[key].(float64)
	if !ok {
		t.Fatalf("%s missing or not number in %v", key, m)
	}
	return int64(f)
}

func cacheAppSummaryLines(s cachemanage.PruneSummary) string {
	return fmt.Sprintf("temp_files: %d\n"+
		"temp_bytes: %d\n"+
		"quarantine_entries: %d\n"+
		"quarantine_bytes: %d\n"+
		"corrupt_entries: %d\n"+
		"corrupt_entry_bytes: %d\n"+
		"orphan_blobs: %d\n"+
		"orphan_blob_bytes: %d\n"+
		"evicted_aur_entries: %d\n"+
		"evicted_aur_entry_bytes: %d\n"+
		"evicted_aur_blob_bytes: %d\n"+
		"protected_blobs: %d\n"+
		"remaining_aur_entries: %d\n"+
		"remaining_aur_bytes: %d\n"+
		"remaining_aur_over_cap: %t\n",
		s.TempFiles, s.TempBytes,
		s.QuarantineEntries, s.QuarantineBytes,
		s.CorruptEntries, s.CorruptEntryBytes,
		s.OrphanBlobs, s.OrphanBlobBytes,
		s.EvictedAUREntries, s.EvictedAUREntryBytes, s.EvictedAURBlobBytes,
		s.ProtectedBlobs,
		s.RemainingAUREntries, s.RemainingAURBytes, s.RemainingAUROverCap)
}

func cacheAppExpectedResultHuman(dryRun, exists bool, s cachemanage.PruneSummary) string {
	return fmt.Sprintf("Cache prune (dry_run=%t, exists=%t)\n", dryRun, exists) + cacheAppSummaryLines(s)
}

func cacheAppExpectedPreview(exists bool, s cachemanage.PruneSummary) string {
	return fmt.Sprintf("pscku cache prune plan (exists=%t):\n", exists) + cacheAppSummaryLines(s)
}

func cacheAppExpectedPrompt(s cachemanage.PruneSummary) string {
	return fmt.Sprintf(
		"Prune pscku cache (temp_files=%d, quarantine_entries=%d, corrupt_entries=%d, orphan_blobs=%d, evicted_aur_entries=%d)? [y/N] ",
		s.TempFiles, s.QuarantineEntries, s.CorruptEntries, s.OrphanBlobs, s.EvictedAUREntries)
}

// --- status/verify fixtures ------------------------------------------------

func cacheAppStatusFixture(t *testing.T) (*testEnv, map[string]int64) {
	t.Helper()
	e, cacheDir, _ := cacheAppNew(t)
	cacheAppDirs(t, cacheDir, "blobs/sha256", "entries/aur-rpc")
	desc := "cached-description-secret-Ünicode"
	content := cacheAppSnapshotBytes(t, &desc)
	keyA := strings.Repeat("a", 64)
	keyB := strings.Repeat("b", 64)
	keyC := strings.Repeat("c", 64)
	a := cacheAppSeedNewEntry(t, cacheDir, keyA, content, fixedNow)
	b := cacheAppSeedNewEntry(t, cacheDir, keyB, content, fixedNow)
	corruptData := []byte("{broken-entry")
	corruptPath := filepath.Join(cacheDir, "entries", "aur-rpc", keyC+".json")
	cacheAppWrite(t, corruptPath, corruptData, 0o600)
	legacy := cacheAppSeedLegacyEntry(t, cacheDir, "legacy-one", "legacy-one", content)

	entriesBytes := a.recordLen + b.recordLen + int64(len(corruptData)) + legacy.recordLen
	return e, map[string]int64{
		"entries_bytes": entriesBytes,
		"blob_bytes":    int64(len(content)),
		"total_bytes":   entriesBytes + int64(len(content)),
		"entry_bytes":   a.recordLen + b.recordLen,
		"scanned":       10,
	}
}

func TestCacheStatusContractAbsentPresentAndExactOutput(t *testing.T) {
	t.Run("absent success exact JSON/human and zero write", func(t *testing.T) {
		e := newTestEnv(t)
		reader := &countingReader{}
		e.deps.Stdin = reader
		before := snapshotTree(t, e.root)

		code, env, _, errOut := cacheAppRunJSON(t, e, "cache", "status")
		if code != 0 || errOut != "" {
			t.Fatalf("absent cache status exit=%d stderr=%q", code, errOut)
		}
		if env["ok"] != true || env["command"] != "cache.status" {
			t.Fatalf("absent envelope = %v", env)
		}
		data := cacheAppData(t, env)
		if len(data) != 8 {
			t.Fatalf("status data keys = %v", data)
		}
		if data["exists"] != false || data["truncated"] != false ||
			data["scanned_entries"] != float64(0) || data["scan_limit"] != float64(10000) ||
			data["total_files"] != float64(0) || data["total_bytes"] != float64(0) {
			t.Fatalf("absent status data = %v", data)
		}
		classes := data["classes"].(map[string]any)
		class := classes["aur_rpc"].(map[string]any)
		for _, k := range []string{"entries", "entry_bytes", "valid_entries", "invalid_entries",
			"referenced_blobs", "referenced_blob_bytes", "missing_blobs", "total_bytes", "over_cap"} {
			if class[k] != float64(0) && class[k] != false {
				t.Fatalf("absent class %s = %v", k, class[k])
			}
		}
		if class["cap_bytes"] != float64(268435456) || class["max_entry_bytes"] != float64(8388608) {
			t.Fatalf("absent class constants = %v", class)
		}
		areas := data["areas"].(map[string]any)
		for _, name := range []string{"blobs", "entries", "tmp", "quarantine", "locks", "other"} {
			area := areas[name].(map[string]any)
			if area["files"] != float64(0) || area["bytes"] != float64(0) {
				t.Fatalf("absent area %s = %v", name, area)
			}
		}

		code, out, errOut := e.run("--no-input", "cache", "status")
		if code != 0 || out != "No pscku cache found.\n" || errOut != "" {
			t.Fatalf("absent human status exit=%d out=%q err=%q", code, out, errOut)
		}
		if reader.reads != 0 {
			t.Fatalf("cache status read stdin %d times", reader.reads)
		}
		assertTreeUnchanged(t, "absent status zero-write", before, snapshotTree(t, e.root))
	})

	t.Run("present new legacy corrupt exact JSON and human zero write", func(t *testing.T) {
		e, expect := cacheAppStatusFixture(t)
		reader := &countingReader{}
		e.deps.Stdin = reader
		before := snapshotTree(t, e.root)

		code, env, _, errOut := cacheAppRunJSON(t, e, "cache", "status")
		if code != 0 || errOut != "" {
			t.Fatalf("present status exit=%d stderr=%q", code, errOut)
		}
		data := cacheAppData(t, env)
		if data["exists"] != true || data["truncated"] != false ||
			cacheAppInt(t, data, "scanned_entries") != expect["scanned"] ||
			cacheAppInt(t, data, "scan_limit") != 10000 ||
			cacheAppInt(t, data, "total_files") != 5 ||
			cacheAppInt(t, data, "total_bytes") != expect["total_bytes"] {
			t.Fatalf("present status data = %v want = %v", data, expect)
		}
		classes := data["classes"].(map[string]any)
		if len(classes) != 1 {
			t.Fatalf("classes keys = %v", classes)
		}
		class := classes["aur_rpc"].(map[string]any)
		if class["entries"] != float64(3) || class["valid_entries"] != float64(2) ||
			class["invalid_entries"] != float64(1) ||
			cacheAppInt(t, class, "entry_bytes") != expect["entry_bytes"] ||
			class["referenced_blobs"] != float64(1) ||
			cacheAppInt(t, class, "referenced_blob_bytes") != expect["blob_bytes"] ||
			class["missing_blobs"] != float64(0) ||
			cacheAppInt(t, class, "total_bytes") != expect["entry_bytes"]+expect["blob_bytes"] ||
			class["cap_bytes"] != float64(268435456) ||
			class["max_entry_bytes"] != float64(8388608) ||
			class["over_cap"] != false {
			t.Fatalf("aur_rpc class = %v expect=%v", class, expect)
		}
		areas := data["areas"].(map[string]any)
		blobsArea := areas["blobs"].(map[string]any)
		entriesArea := areas["entries"].(map[string]any)
		if blobsArea["files"] != float64(1) || cacheAppInt(t, blobsArea, "bytes") != expect["blob_bytes"] {
			t.Fatalf("blobs area = %v", blobsArea)
		}
		if entriesArea["files"] != float64(4) || cacheAppInt(t, entriesArea, "bytes") != expect["entries_bytes"] {
			t.Fatalf("entries area = %v", entriesArea)
		}
		for _, name := range []string{"tmp", "quarantine", "locks", "other"} {
			area := areas[name].(map[string]any)
			if area["files"] != float64(0) || area["bytes"] != float64(0) {
				t.Fatalf("area %s = %v", name, area)
			}
		}

		code, out, errOut := e.run("cache", "status")
		wantHuman := fmt.Sprintf(
			"Cache: present (truncated=false, scanned_entries=%d, scan_limit=10000)\n"+
				"Total: 5 files, %d bytes\n"+
				"AUR RPC: entries=3 valid_entries=2 invalid_entries=1 entry_bytes=%d referenced_blobs=1 referenced_blob_bytes=%d missing_blobs=0 total_bytes=%d cap_bytes=268435456 max_entry_bytes=8388608 over_cap=false\n"+
				"Areas: blobs=1 files/%d bytes entries=4 files/%d bytes tmp=0 files/0 bytes quarantine=0 files/0 bytes locks=0 files/0 bytes other=0 files/0 bytes\n",
			expect["scanned"], expect["total_bytes"], expect["entry_bytes"], expect["blob_bytes"],
			expect["entry_bytes"]+expect["blob_bytes"], expect["blob_bytes"], expect["entries_bytes"])
		if code != 0 || out != wantHuman || errOut != "" {
			t.Fatalf("present human status exit=%d out=%q want=%q err=%q", code, out, wantHuman, errOut)
		}
		if strings.Contains(out+errOut, "cached-description") || strings.Contains(out+errOut, "Ünicode") {
			t.Fatalf("status leaked cached description: %s%s", out, errOut)
		}
		if reader.reads != 0 {
			t.Fatalf("cache status read stdin %d times", reader.reads)
		}
		if _, err := os.Lstat(filepath.Join(cacheTestPaths(t, e).CacheDir, ".lock")); !os.IsNotExist(err) {
			t.Fatalf("status created .lock: %v", err)
		}
		assertTreeUnchanged(t, "present status zero-write", before, snapshotTree(t, e.root))
	})

	t.Run("truncated over_cap and corrupt findings still exit 0", func(t *testing.T) {
		// Depth truncation through fixed default scan depth (16).
		e, cacheDir, _ := cacheAppNew(t)
		cacheAppDirs(t, cacheDir, "tmp")
		chain := filepath.Join(cacheDir, "tmp")
		for i := 1; i <= 17; i++ {
			chain = filepath.Join(chain, fmt.Sprintf("d%02d", i))
			cacheAppMkdir(t, chain)
		}
		code, env, _, errOut := cacheAppRunJSON(t, e, "cache", "status")
		if code != 0 || errOut != "" {
			t.Fatalf("truncated status exit=%d stderr=%q", code, errOut)
		}
		data := cacheAppData(t, env)
		if data["truncated"] != true || data["exists"] != true {
			t.Fatalf("truncated status data = %v", data)
		}

		// Over-cap via a sparse canonical blob (status only lstats sizes).
		e2, cacheDir2, _ := cacheAppNew(t)
		cacheAppDirs(t, cacheDir2, "blobs/sha256", "entries/aur-rpc")
		content := cacheAppSnapshotBytes(t, nil)
		seeded := cacheAppSeedNewEntry(t, cacheDir2, strings.Repeat("a", 64), content, fixedNow)
		blobPath := filepath.Join(cacheDir2, filepath.FromSlash(cacheAppBlobRel(seeded.digest)))
		if err := os.Chmod(blobPath, 0o600); err != nil {
			t.Fatalf("chmod blob: %v", err)
		}
		if err := os.Truncate(blobPath, 268435457); err != nil {
			t.Fatalf("truncate sparse blob: %v", err)
		}
		if err := os.Chmod(blobPath, 0o400); err != nil {
			t.Fatalf("chmod blob readonly: %v", err)
		}
		code, env, _, errOut = cacheAppRunJSON(t, e2, "cache", "status")
		if code != 0 || errOut != "" {
			t.Fatalf("over-cap status exit=%d stderr=%q", code, errOut)
		}
		data = cacheAppData(t, env)
		class := data["classes"].(map[string]any)["aur_rpc"].(map[string]any)
		if class["over_cap"] != true {
			t.Fatalf("over_cap status class = %v", class)
		}
	})

	t.Run("unsafe cache root maps environment.permission", func(t *testing.T) {
		e, cacheDir, _ := cacheAppNew(t)
		cacheAppDirs(t, cacheDir, "tmp")
		if err := os.Chmod(cacheDir, 0o755); err != nil {
			t.Fatalf("chmod cache root: %v", err)
		}
		before := snapshotTree(t, e.root)
		code, env, out, errOut := cacheAppRunJSON(t, e, "cache", "status")
		if code != 3 || envelopeErrorCode(t, env) != "environment.permission" {
			t.Fatalf("unsafe status exit=%d env=%v stderr=%s", code, env, errOut)
		}
		if strings.Contains(out+errOut, cacheDir) {
			t.Fatalf("unsafe status leaked path: %s%s", out, errOut)
		}
		assertTreeUnchanged(t, "unsafe status zero-write", before, snapshotTree(t, e.root))
	})
}

func cacheAppVerifyCleanFixture(t *testing.T) (*testEnv, string, int64) {
	t.Helper()
	e, cacheDir, _ := cacheAppNew(t)
	cacheAppDirs(t, cacheDir, "blobs/sha256", "entries/aur-rpc", "tmp", "quarantine", "locks", "workspaces", "git")
	cacheAppWrite(t, filepath.Join(cacheDir, ".lock"), []byte("lock-sentinel\n"), 0o600)
	cacheAppWrite(t, filepath.Join(cacheDir, "usage.json"), []byte("{}\n"), 0o600)
	cacheAppWrite(t, filepath.Join(cacheDir, "workspaces", "ws"), []byte("ws"), 0o600)
	cacheAppWrite(t, filepath.Join(cacheDir, "git", "g"), []byte("g"), 0o600)
	content := cacheAppSnapshotBytes(t, nil)
	cacheAppSeedNewEntry(t, cacheDir, strings.Repeat("a", 64), content, fixedNow)
	cacheAppSeedLegacyEntry(t, cacheDir, "legacy-one", "legacy-one", content)
	return e, cacheDir, int64(len(content))
}

func TestCacheVerifyContract(t *testing.T) {
	t.Run("absent success exact JSON and human zero write", func(t *testing.T) {
		e := newTestEnv(t)
		reader := &countingReader{}
		e.deps.Stdin = reader
		before := snapshotTree(t, e.root)
		code, env, _, errOut := cacheAppRunJSON(t, e, "cache", "verify")
		if code != 0 || errOut != "" {
			t.Fatalf("absent verify exit=%d stderr=%q", code, errOut)
		}
		data := cacheAppData(t, env)
		if len(data) != 6 || data["exists"] != false || data["verified"] != true ||
			data["checked_entries"] != float64(0) || data["checked_blobs"] != float64(0) ||
			data["checked_bytes"] != float64(0) || data["scanned_entries"] != float64(0) {
			t.Fatalf("absent verify data = %v", data)
		}
		code, out, errOut := e.run("--no-input", "cache", "verify")
		if code != 0 || out != "No pscku cache found.\n" || errOut != "" {
			t.Fatalf("absent human verify exit=%d out=%q err=%q", code, out, errOut)
		}
		if reader.reads != 0 {
			t.Fatalf("verify read stdin %d times", reader.reads)
		}
		assertTreeUnchanged(t, "absent verify zero-write", before, snapshotTree(t, e.root))
	})

	t.Run("clean new+legacy exact JSON/human zero write no lock creation", func(t *testing.T) {
		e, cacheDir, blobLen := cacheAppVerifyCleanFixture(t)
		reader := &countingReader{}
		e.deps.Stdin = reader
		before := snapshotTree(t, e.root)
		code, env, _, errOut := cacheAppRunJSON(t, e, "cache", "verify")
		if code != 0 || errOut != "" {
			t.Fatalf("clean verify exit=%d stderr=%q", code, errOut)
		}
		data := cacheAppData(t, env)
		if len(data) != 6 || data["exists"] != true || data["verified"] != true ||
			data["checked_entries"] != float64(2) || data["checked_blobs"] != float64(1) ||
			cacheAppInt(t, data, "checked_bytes") != blobLen || cacheAppInt(t, data, "scanned_entries") == 0 {
			t.Fatalf("clean verify data = %v", data)
		}
		code, out, errOut := e.run("cache", "verify")
		want := fmt.Sprintf("Cache verification passed: entries=2 blobs=1 bytes=%d scanned_entries=%d.\n",
			blobLen, cacheAppInt(t, data, "scanned_entries"))
		if code != 0 || out != want || errOut != "" {
			t.Fatalf("clean human verify exit=%d out=%q want=%q err=%q", code, out, want, errOut)
		}
		if reader.reads != 0 {
			t.Fatalf("verify read stdin %d times", reader.reads)
		}
		assertTreeUnchanged(t, "clean verify zero-write", before, snapshotTree(t, e.root))
		_ = cacheDir
	})

	t.Run("findings ordering details human and JSON plus cap truncation", func(t *testing.T) {
		e, cacheDir, _ := cacheAppNew(t)
		cacheAppDirs(t, cacheDir, "entries/aur-rpc", "blobs/sha256")
		keyB := strings.Repeat("b", 64)
		keyA := strings.Repeat("a", 64)
		cacheAppWrite(t, filepath.Join(cacheDir, "entries", "aur-rpc", keyB+".json"), []byte("{bad-b"), 0o600)
		cacheAppWrite(t, filepath.Join(cacheDir, "entries", "aur-rpc", keyA+".json"), []byte("{bad-a"), 0o600)
		before := snapshotTree(t, e.root)

		code, env, _, errOut := cacheAppRunJSON(t, e, "--verbose", "cache", "verify")
		if code != 1 || envelopeErrorCode(t, env) != "cache.corrupt" {
			t.Fatalf("verify findings exit=%d env=%v stderr=%s", code, env, errOut)
		}
		details := envelopeErrorDetails(t, env)
		if len(details) != 8 {
			t.Fatalf("verify error details keys = %v", details)
		}
		if details["incomplete_scan"] != false || details["findings_truncated"] != false ||
			details["scan_limit"] != float64(10000) || details["checked_entries"] != float64(2) ||
			details["checked_blobs"] != float64(0) || details["checked_bytes"] != float64(0) {
			t.Fatalf("verify details = %v", details)
		}
		findings, ok := details["findings"].([]any)
		if !ok || len(findings) != 2 {
			t.Fatalf("findings = %v", details["findings"])
		}
		f0 := findings[0].(map[string]any)
		f1 := findings[1].(map[string]any)
		if f0["code"] != "entry_invalid_json" || f0["path"] != "entries/aur-rpc/"+keyA+".json" {
			t.Fatalf("findings order[0] = %v", f0)
		}
		if f1["code"] != "entry_invalid_json" || f1["path"] != "entries/aur-rpc/"+keyB+".json" {
			t.Fatalf("findings order[1] = %v", f1)
		}
		if _, has := f0["digest"]; has {
			t.Fatalf("entry finding unexpectedly has digest: %v", f0)
		}
		if !strings.HasPrefix(errOut, "pscku: error: cache verification failed") {
			t.Fatalf("verify human error message = %q", errOut)
		}
		if !strings.Contains(errOut, "hint: ") || !strings.Contains(errOut, "details: ") {
			t.Fatalf("verify verbose stderr missing hint/details: %q", errOut)
		}
		assertTreeUnchanged(t, "verify findings zero-write", before, snapshotTree(t, e.root))

		// Human non-verbose failure: stdout empty, stderr error+hint, no details line.
		code, out, errOut := e.run("cache", "verify")
		if code != 1 || out != "" {
			t.Fatalf("human verify failure exit=%d out=%q", code, out)
		}
		if !strings.HasPrefix(errOut, "pscku: error: cache verification failed") ||
			!strings.Contains(errOut, "hint: ") || strings.Contains(errOut, "details: ") {
			t.Fatalf("human verify failure stderr = %q", errOut)
		}

		// Findings cap via injected lower lifecycle limit.
		e.deps.CacheLimits = cachemanage.Limits{MaxFindings: 1}
		code, env, _, _ = cacheAppRunJSON(t, e, "cache", "verify")
		if code != 1 || envelopeErrorCode(t, env) != "cache.corrupt" {
			t.Fatalf("capped verify exit=%d env=%v", code, env)
		}
		details = envelopeErrorDetails(t, env)
		if details["findings_truncated"] != true {
			t.Fatalf("capped verify details = %v", details)
		}
		if fs := details["findings"].([]any); len(fs) != 1 {
			t.Fatalf("capped findings len = %d", len(fs))
		}
		assertTreeUnchanged(t, "verify findings cap zero-write", before, snapshotTree(t, e.root))
	})

	t.Run("digest mismatch finding includes digest", func(t *testing.T) {
		e, cacheDir, _ := cacheAppNew(t)
		cacheAppDirs(t, cacheDir, "blobs/sha256")
		expected := cacheAppDigest([]byte("expected-content"))
		actual := []byte("different-bytes")
		cacheAppWrite(t, filepath.Join(cacheDir, filepath.FromSlash(cacheAppBlobRel(expected))), actual, 0o400)
		code, env, _, _ := cacheAppRunJSON(t, e, "cache", "verify")
		if code != 1 || envelopeErrorCode(t, env) != "cache.corrupt" {
			t.Fatalf("digest verify exit=%d env=%v", code, env)
		}
		details := envelopeErrorDetails(t, env)
		if details["checked_blobs"] != float64(1) || cacheAppInt(t, details, "checked_bytes") != int64(len(actual)) {
			t.Fatalf("digest verify details = %v", details)
		}
		findings := details["findings"].([]any)
		if len(findings) != 1 {
			t.Fatalf("digest findings = %v", findings)
		}
		f := findings[0].(map[string]any)
		if f["code"] != "blob_digest_mismatch" || f["digest"] != expected ||
			f["path"] != cacheAppBlobRel(expected) {
			t.Fatalf("digest finding = %v", f)
		}
	})

	t.Run("incomplete scan and read limit map cache.corrupt with empty findings", func(t *testing.T) {
		e, cacheDir, _ := cacheAppNew(t)
		cacheAppDirs(t, cacheDir, "entries/aur-rpc", "blobs/sha256")
		content := cacheAppSnapshotBytes(t, nil)
		seeded := cacheAppSeedNewEntry(t, cacheDir, strings.Repeat("a", 64), content, fixedNow)

		e.deps.CacheLimits = cachemanage.Limits{MaxScanEntries: 1}
		code, env, _, _ := cacheAppRunJSON(t, e, "cache", "verify")
		if code != 1 || envelopeErrorCode(t, env) != "cache.corrupt" {
			t.Fatalf("incomplete scan verify exit=%d env=%v", code, env)
		}
		details := envelopeErrorDetails(t, env)
		if details["incomplete_scan"] != true || details["scan_limit"] != float64(1) {
			t.Fatalf("incomplete scan details = %v", details)
		}
		if fs := details["findings"].([]any); len(fs) != 0 {
			t.Fatalf("incomplete scan findings = %v", fs)
		}

		// Read budget: allow the entry record but not the blob bytes.
		e.deps.CacheLimits = cachemanage.Limits{MaxReadBytes: seeded.recordLen + 1}
		code, env, _, _ = cacheAppRunJSON(t, e, "cache", "verify")
		if code != 1 || envelopeErrorCode(t, env) != "cache.corrupt" {
			t.Fatalf("read limit verify exit=%d env=%v", code, env)
		}
		details = envelopeErrorDetails(t, env)
		if details["incomplete_scan"] != true || details["findings"].([]any) != nil && len(details["findings"].([]any)) != 0 {
			t.Fatalf("read limit details = %v", details)
		}
	})

	t.Run("unsafe root permission failure human/JSON", func(t *testing.T) {
		e, cacheDir, _ := cacheAppNew(t)
		cacheAppDirs(t, cacheDir, "entries")
		if err := os.Chmod(cacheDir, 0o770); err != nil {
			t.Fatalf("chmod cache root: %v", err)
		}
		before := snapshotTree(t, e.root)
		code, env, out, errOut := cacheAppRunJSON(t, e, "cache", "verify")
		if code != 3 || envelopeErrorCode(t, env) != "environment.permission" {
			t.Fatalf("unsafe verify exit=%d env=%v stderr=%s", code, env, errOut)
		}
		if strings.Contains(out+errOut, cacheDir) {
			t.Fatalf("unsafe verify leaked path: %s%s", out, errOut)
		}
		code, out, errOut = e.run("cache", "verify")
		if code != 3 || out != "" || !strings.Contains(errOut, "[environment.permission]") {
			t.Fatalf("unsafe human verify exit=%d out=%q err=%q", code, out, errOut)
		}
		assertTreeUnchanged(t, "unsafe verify zero-write", before, snapshotTree(t, e.root))
	})
}

func TestCacheCommandsConfigSkipAndPathUnavailable(t *testing.T) {
	t.Run("malformed config registry env ignored by cache commands", func(t *testing.T) {
		e := newTestEnv(t)
		badConfig := filepath.Join(e.root, "bad-config.json")
		fileMode600(t, badConfig, `{"schema":"pscku.config.v1","secret":"config-secret"`)
		e.env["PSCKU_CONFIG"] = badConfig
		e.env["PSCKU_PROFILE"] = "no-such-profile"
		e.env["PSCKU_OFFLINE"] = "not-a-bool"
		userCfgDir := filepath.Join(e.root, "config", "pscku")
		cacheAppWrite(t, filepath.Join(userCfgDir, "config.json"), []byte(`{"schema":"pscku.config.v1","secret":"user-config-secret"`), 0o600)
		cacheAppWrite(t, filepath.Join(userCfgDir, "sources.json"), []byte(`{"schema":"pscku.sources.v1","secret":"registry-secret"`), 0o600)
		before := snapshotTree(t, e.root)
		for _, argv := range [][]string{
			{"cache", "status"},
			{"cache", "verify"},
			{"cache", "prune", "--dry-run"},
		} {
			code, env, out, errOut := cacheAppRunJSON(t, e, argv...)
			if code != 0 || env["ok"] != true {
				t.Fatalf("%v exit=%d env=%v stderr=%s", argv, code, env, errOut)
			}
			if strings.Contains(out+errOut, "config-secret") || strings.Contains(out+errOut, "registry-secret") {
				t.Fatalf("%v leaked config/registry: %s%s", argv, out, errOut)
			}
		}
		assertTreeUnchanged(t, "cache commands config skip", before, snapshotTree(t, e.root))
	})

	t.Run("unresolvable cache base maps environment.state_unavailable bounded", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			tty       bool
			argv      []string
			wantOper  string
			wantReads int
		}{
			{"status", false, []string{"cache", "status"}, "cache.status", 0},
			{"verify", false, []string{"cache", "verify"}, "cache.verify", 0},
			{"dry-run", false, []string{"cache", "prune", "--dry-run"}, "cache.prune", 0},
			{"real gate before path", true, []string{"cache", "prune"}, "cache.prune", 0},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				delete(e.env, "HOME")
				delete(e.env, "XDG_CACHE_HOME")
				delete(e.env, "XDG_STATE_HOME")
				if tc.tty {
					e.enableTTY()
					e.deps.Stdin = &countingReader{}
				}
				before := snapshotTree(t, e.root)
				code, env, out, errOut := cacheAppRunJSON(t, e, tc.argv...)
				wantExit := 3
				if tc.name == "real gate before path" {
					// TTY gate is satisfied, then path resolution fails.
					wantExit = 3
				}
				if code != wantExit || envelopeErrorCode(t, env) != "environment.state_unavailable" {
					t.Fatalf("%s exit=%d want=%d env=%v stderr=%s", tc.name, code, wantExit, env, errOut)
				}
				details := envelopeErrorDetails(t, env)
				if details["operation"] != tc.wantOper || details["reason"] != "cache_unavailable" || len(details) != 2 {
					t.Fatalf("%s details = %v", tc.name, details)
				}
				if strings.Contains(out+errOut, e.root) {
					t.Fatalf("%s leaked path: %s%s", tc.name, out, errOut)
				}
				assertTreeUnchanged(t, tc.name+" path-unavailable zero-write", before, snapshotTree(t, e.root))
			})
		}
	})

	t.Run("state unavailable with present cache vs absent cache", func(t *testing.T) {
		e, cacheDir, _ := cacheAppNew(t)
		cacheAppDirs(t, cacheDir, "tmp")
		cacheAppWrite(t, filepath.Join(cacheDir, "tmp", "pscku-tmp-"+strings.Repeat("a", 32)), []byte("t"), 0o600)
		delete(e.env, "XDG_STATE_HOME")
		delete(e.env, "HOME")
		// XDG_CACHE_HOME remains absolute and resolvable; state root is not.
		before := snapshotTree(t, e.root)
		code, env, _, errOut := cacheAppRunJSON(t, e, "cache", "prune", "--dry-run")
		if code != 3 || envelopeErrorCode(t, env) != "environment.state_unavailable" {
			t.Fatalf("present cache missing state exit=%d env=%v stderr=%s", code, env, errOut)
		}
		details := envelopeErrorDetails(t, env)
		if details["operation"] != "cache.prune" {
			t.Fatalf("missing state details = %v", details)
		}
		assertTreeUnchanged(t, "missing state zero-write", before, snapshotTree(t, e.root))

		// Real prune: TTY gate passes, preview state snapshot fails before prompt/stdin.
		e.enableTTY()
		reader := &countingReader{}
		e.deps.Stdin = reader
		code, env, _, errOut = cacheAppRunJSON(t, e, "cache", "prune")
		if code != 3 || envelopeErrorCode(t, env) != "environment.state_unavailable" {
			t.Fatalf("real present cache missing state exit=%d env=%v stderr=%s", code, env, errOut)
		}
		if reader.reads != 0 {
			t.Fatalf("missing state read stdin %d times", reader.reads)
		}
		if strings.Contains(errOut, "pscku cache prune plan") || strings.Contains(errOut, "Prune pscku cache") {
			t.Fatalf("missing state printed preview/prompt: %q", errOut)
		}

		// Absent cache skips state snapshot and succeeds with zeros.
		e2 := newTestEnv(t)
		e2.env["XDG_CACHE_HOME"] = filepath.Join(e2.root, "cache")
		delete(e2.env, "XDG_STATE_HOME")
		delete(e2.env, "HOME")
		beforeAbsent := snapshotTree(t, e2.root)
		code, env, _, errOut = cacheAppRunJSON(t, e2, "cache", "prune", "--dry-run")
		if code != 0 || env["ok"] != true {
			t.Fatalf("absent cache missing state dry-run exit=%d env=%v stderr=%s", code, env, errOut)
		}
		data := cacheAppData(t, env)
		if data["dry_run"] != true || data["exists"] != false {
			t.Fatalf("absent missing state data = %v", data)
		}
		assertTreeUnchanged(t, "absent missing state zero-write", beforeAbsent, snapshotTree(t, e2.root))
	})
}

// --- prune fixtures and tests ----------------------------------------------

type cacheAppPruneFixture struct {
	env     *testEnv
	cache   string
	stateV1 string
	summary cachemanage.PruneSummary
}

func cacheAppPruneFixtureBuild(t *testing.T) *cacheAppPruneFixture {
	t.Helper()
	e, cacheDir, stateV1 := cacheAppNew(t)
	cacheAppDirs(t, cacheDir, "blobs/sha256", "entries/aur-rpc", "tmp", "quarantine", "locks", "workspaces", "git")
	fx := &cacheAppPruneFixture{env: e, cache: cacheDir, stateV1: stateV1}

	// Existing cache sentinels that must be preserved.
	cacheAppWrite(t, filepath.Join(cacheDir, ".lock"), []byte("existing-lock-data\n"), 0o600)
	cacheAppWrite(t, filepath.Join(cacheDir, "usage.json"), []byte("usage-sentinel\n"), 0o600)
	cacheAppWrite(t, filepath.Join(cacheDir, "keep.me"), []byte("unknown-top\n"), 0o600)
	cacheAppWrite(t, filepath.Join(cacheDir, "workspaces", "ws"), []byte("ws-data"), 0o600)
	cacheAppWrite(t, filepath.Join(cacheDir, "git", "g"), []byte("git-data"), 0o600)
	cacheAppWrite(t, filepath.Join(cacheDir, "locks", "entry-abc.lock"), []byte("entry-lock"), 0o600)

	// Temp allowlisted regular file and symlink plus preserved entries.
	tempData := []byte("temp-one")
	cacheAppWrite(t, filepath.Join(cacheDir, "tmp", "pscku-tmp-"+strings.Repeat("a", 32)), tempData, 0o600)
	outside := filepath.Join(e.root, "outside-target")
	cacheAppWrite(t, outside, []byte("outside-sentinel"), 0o600)
	if err := os.Symlink(outside, filepath.Join(cacheDir, "tmp", "pscku-tmp-"+strings.Repeat("b", 32))); err != nil {
		t.Fatalf("symlink temp: %v", err)
	}
	cacheAppWrite(t, filepath.Join(cacheDir, "tmp", "db.lck"), []byte("db-sentinel"), 0o600)
	cacheAppWrite(t, filepath.Join(cacheDir, "tmp", "unknown.tmp"), []byte("unknown-tmp"), 0o600)

	// Quarantine allowlisted regular file and preserved unknown name.
	quarData := []byte("quarantine-one")
	cacheAppWrite(t, filepath.Join(cacheDir, "quarantine", "q-0123456789ab-1234567890-abcd"), quarData, 0o600)
	cacheAppWrite(t, filepath.Join(cacheDir, "quarantine", "keep-q"), []byte("keep-quarantine"), 0o600)

	// Valid new entry with a cached description sentinel (must not leak).
	desc := "cached-desc-café-SECRET-SENTINEL"
	snapshot := cacheAppSnapshotBytes(t, &desc)
	newEntry := cacheAppSeedNewEntry(t, cacheDir, strings.Repeat("a", 64), snapshot, fixedNow)

	// Valid legacy entry referencing its own blob (preserved, not AUR class).
	legacyBlob := []byte("legacy-good-content")
	cacheAppSeedLegacyEntry(t, cacheDir, "legacy-good", "legacy-good", legacyBlob)

	// Corrupt new and legacy entry metadata.
	corruptNew := []byte("{bad-new")
	corruptLegacy := []byte("{bad-legacy")
	cacheAppWrite(t, filepath.Join(cacheDir, "entries", "aur-rpc", strings.Repeat("c", 64)+".json"), corruptNew, 0o600)
	cacheAppWrite(t, filepath.Join(cacheDir, "entries", "legacy-bad.json"), corruptLegacy, 0o600)

	// Orphan blob (unprotected) and state-protected blob.
	orphanData := []byte("orphan-blob-content")
	cacheAppWriteBlob(t, cacheDir, orphanData)
	protectedData := []byte("protected-blob-content")
	protectedDigest := cacheAppWriteBlob(t, cacheDir, protectedData)
	cacheAppStatePin(t, stateV1, protectedDigest)

	// Pacman sentinel tree, untouched by all cache operations.
	cacheAppWrite(t, filepath.Join(e.root, "pacman", "db.lck"), []byte("pacman-db-lock"), 0o600)
	cacheAppWrite(t, filepath.Join(e.root, "pacman", "pkg", "pkg.tar.zst"), []byte("pacman-pkg"), 0o600)

	fx.summary = cachemanage.PruneSummary{
		TempFiles:            2,
		TempBytes:            int64(len(tempData)),
		QuarantineEntries:    1,
		QuarantineBytes:      int64(len(quarData)),
		CorruptEntries:       2,
		CorruptEntryBytes:    int64(len(corruptNew) + len(corruptLegacy)),
		OrphanBlobs:          1,
		OrphanBlobBytes:      int64(len(orphanData)),
		ProtectedBlobs:       1,
		RemainingAUREntries:  1,
		RemainingAURBytes:    newEntry.recordLen + int64(len(snapshot)),
		RemainingAUROverCap:  false,
		EvictedAUREntries:    0,
		EvictedAUREntryBytes: 0,
		EvictedAURBlobBytes:  0,
	}
	return fx
}

func TestCachePruneDryRunContract(t *testing.T) {
	t.Run("absent cache exact JSON/human zero write no prompt", func(t *testing.T) {
		e := newTestEnv(t)
		reader := &countingReader{}
		e.deps.Stdin = reader
		before := snapshotTree(t, e.root)
		code, env, _, errOut := cacheAppRunJSON(t, e, "cache", "prune", "--dry-run")
		if code != 0 || errOut != "" {
			t.Fatalf("absent dry-run exit=%d stderr=%q", code, errOut)
		}
		data := cacheAppData(t, env)
		if data["dry_run"] != true || data["exists"] != false {
			t.Fatalf("absent dry-run data = %v", data)
		}
		if !reflect.DeepEqual(data["summary"], cacheAppJSONMap(t, cachemanage.PruneSummary{})) {
			t.Fatalf("absent dry-run summary = %v", data["summary"])
		}
		zeroSummary := cachemanage.PruneSummary{}
		wantHuman := cacheAppExpectedResultHuman(true, false, zeroSummary)
		code, out, errOut := e.run("--no-input", "cache", "prune", "--dry-run")
		if code != 0 || out != wantHuman || errOut != "" {
			t.Fatalf("absent human dry-run exit=%d out=%q want=%q err=%q", code, out, wantHuman, errOut)
		}
		if reader.reads != 0 {
			t.Fatalf("dry-run read stdin %d times", reader.reads)
		}
		assertTreeUnchanged(t, "absent dry-run zero-write", before, snapshotTree(t, e.root))
	})

	t.Run("present exclusions summary zero write no lock state or prompt", func(t *testing.T) {
		fx := cacheAppPruneFixtureBuild(t)
		reader := &countingReader{}
		fx.env.deps.Stdin = reader
		before := snapshotTree(t, fx.env.root)
		code, env, _, errOut := cacheAppRunJSON(t, fx.env, "--no-input", "cache", "prune", "--dry-run")
		if code != 0 || errOut != "" {
			t.Fatalf("dry-run fixture exit=%d stderr=%q", code, errOut)
		}
		data := cacheAppData(t, env)
		if data["dry_run"] != true || data["exists"] != true {
			t.Fatalf("dry-run data = %v", data)
		}
		if !reflect.DeepEqual(data["summary"], cacheAppJSONMap(t, fx.summary)) {
			t.Fatalf("dry-run summary = %v\nwant = %v", data["summary"], cacheAppJSONMap(t, fx.summary))
		}
		code, out, errOut := fx.env.run("cache", "prune", "--dry-run")
		wantHuman := cacheAppExpectedResultHuman(true, true, fx.summary)
		if code != 0 || out != wantHuman || errOut != "" {
			t.Fatalf("human dry-run exit=%d out=%q want=%q err=%q", code, out, wantHuman, errOut)
		}
		if strings.Contains(out+errOut, "cached-desc") || strings.Contains(out+errOut, "SECRET-SENTINEL") {
			t.Fatalf("dry-run leaked cached content: %s%s", out, errOut)
		}
		if reader.reads != 0 {
			t.Fatalf("dry-run read stdin %d times", reader.reads)
		}
		assertTreeUnchanged(t, "present dry-run zero-write", before, snapshotTree(t, fx.env.root))
	})

	t.Run("dry-run does not create missing lock and reports incomplete/read/state errors", func(t *testing.T) {
		e, cacheDir, stateV1 := cacheAppNew(t)
		cacheAppDirs(t, cacheDir, "tmp")
		tempPath := filepath.Join(cacheDir, "tmp", "pscku-tmp-"+strings.Repeat("a", 32))
		cacheAppWrite(t, tempPath, []byte("t"), 0o600)
		cacheAppWrite(t, filepath.Join(cacheDir, "tmp", "pscku-tmp-"+strings.Repeat("b", 32)), []byte("u"), 0o600)
		before := snapshotTree(t, e.root)
		code, env, _, errOut := cacheAppRunJSON(t, e, "cache", "prune", "--dry-run")
		if code != 0 || env["ok"] != true {
			t.Fatalf("missing-lock dry-run exit=%d env=%v stderr=%s", code, env, errOut)
		}
		if _, err := os.Lstat(filepath.Join(cacheDir, ".lock")); !os.IsNotExist(err) {
			t.Fatalf("dry-run created .lock: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(stateV1, "locks")); !os.IsNotExist(err) {
			t.Fatalf("dry-run created state locks dir: %v", err)
		}
		assertTreeUnchanged(t, "missing-lock dry-run zero-write", before, snapshotTree(t, e.root))

		// Incomplete prune scan maps cache.corrupt with exact mandatory fields.
		e.deps.CacheLimits = cachemanage.Limits{MaxScanEntries: 1}
		code, env, _, errOut = cacheAppRunJSON(t, e, "cache", "prune", "--dry-run")
		if code != 1 || envelopeErrorCode(t, env) != "cache.corrupt" {
			t.Fatalf("incomplete dry-run exit=%d env=%v stderr=%s", code, env, errOut)
		}
		details := envelopeErrorDetails(t, env)
		if len(details) != 5 || details["operation"] != "cache.prune" || details["incomplete_scan"] != true ||
			details["scan_limit"] != float64(1) || details["read_limit"] != float64(1073741824) {
			t.Fatalf("incomplete prune details = %v", details)
		}
		e.deps.CacheLimits = cachemanage.Limits{}

		// Read limit incomplete details.
		e.deps.CacheLimits = cachemanage.Limits{MaxReadBytes: 1}
		code, env, _, _ = cacheAppRunJSON(t, e, "cache", "prune", "--dry-run")
		if code != 1 || envelopeErrorCode(t, env) != "cache.corrupt" {
			t.Fatalf("read-limit dry-run exit=%d env=%v", code, env)
		}
		details = envelopeErrorDetails(t, env)
		if details["operation"] != "cache.prune" || details["incomplete_scan"] != true ||
			details["read_limit"] != float64(1) {
			t.Fatalf("read-limit prune details = %v", details)
		}
		e.deps.CacheLimits = cachemanage.Limits{}

		// Corrupt state fails state.corrupt before any changes.
		cacheAppWrite(t, filepath.Join(stateV1, "pins", "pin-bad.json"), []byte("{bad-pin"), 0o600)
		beforeBad := snapshotTree(t, e.root)
		code, env, _, _ = cacheAppRunJSON(t, e, "cache", "prune", "--dry-run")
		if code != 1 || envelopeErrorCode(t, env) != "state.corrupt" {
			t.Fatalf("corrupt state dry-run exit=%d env=%v", code, env)
		}
		details = envelopeErrorDetails(t, env)
		if details["operation"] != "cache.prune" || len(details) != 2 {
			t.Fatalf("state.corrupt details = %v", details)
		}
		if strings.Contains(fmt.Sprint(details), string(beforeBad["state/pscku/v1/pins/pin-bad.json"])) {
			t.Fatalf("state.corrupt details leaked content: %v", details)
		}
		assertTreeUnchanged(t, "corrupt state zero-write", beforeBad, snapshotTree(t, e.root))
	})
}

func TestCachePruneTTYConsentGates(t *testing.T) {
	cases := []struct {
		name     string
		setup    func(*testEnv)
		wantRsn  string
		wantCode string
	}{
		{
			name: "non-TTY stdin",
			setup: func(e *testEnv) {
				e.deps.TTY = tty.TTYState{Stdin: false, Stdout: true, Stderr: true}
				e.deps.Stdin = &countingReader{}
			},
			wantRsn: "stdin_not_tty", wantCode: "consent.required",
		},
		{
			name: "non-TTY stderr",
			setup: func(e *testEnv) {
				e.deps.TTY = tty.TTYState{Stdin: true, Stdout: true, Stderr: false}
				e.deps.Stdin = &countingReader{}
			},
			wantRsn: "stderr_not_tty", wantCode: "consent.required",
		},
		{
			name: "no-input on TTY",
			setup: func(e *testEnv) {
				e.enableTTY()
				e.deps.Stdin = &countingReader{}
			},
			wantRsn: "no_input", wantCode: "consent.required",
		},
		{
			name: "prompt environment unavailable",
			setup: func(e *testEnv) {
				e.enableTTY()
				e.deps.Stdin = nil
			},
			wantRsn: "prompt_unavailable", wantCode: "consent.required",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := cacheAppPruneFixtureBuild(t)
			tc.setup(fx.env)
			before := snapshotTree(t, fx.env.root)
			argv := []string{"cache", "prune"}
			if tc.wantRsn == "no_input" {
				argv = append(argv, "--no-input")
			}
			code, env, out, errOut := cacheAppRunJSON(t, fx.env, argv...)
			if code != 5 || envelopeErrorCode(t, env) != tc.wantCode {
				t.Fatalf("%s exit=%d want 5 env=%v stderr=%s", tc.name, code, env, errOut)
			}
			details := envelopeErrorDetails(t, env)
			if len(details) != 2 || details["operation"] != "cache.prune" || details["reason"] != tc.wantRsn {
				t.Fatalf("%s details = %v", tc.name, details)
			}
			if strings.Contains(errOut, "pscku cache prune plan") || strings.Contains(errOut, "Prune pscku cache") {
				t.Fatalf("%s printed preview/prompt before gate: %q", tc.name, errOut)
			}
			if reader, ok := fx.env.deps.Stdin.(*countingReader); ok && reader.reads != 0 {
				t.Fatalf("%s read stdin %d times", tc.name, reader.reads)
			}
			assertTreeUnchanged(t, tc.name+" no changes", before, snapshotTree(t, fx.env.root))
			_ = out
		})
	}

	t.Run("operand rejection precedes consent gate", func(t *testing.T) {
		e := newTestEnv(t)
		reader := &countingReader{}
		e.deps.Stdin = reader
		code, env, _, _ := cacheAppRunJSON(t, e, "cache", "prune", "extra")
		if code != 2 || envelopeErrorCode(t, env) != "usage.invalid_argument" {
			t.Fatalf("prune operand exit=%d env=%v", code, env)
		}
		if reader.reads != 0 {
			t.Fatalf("prune operand read stdin %d times", reader.reads)
		}
		code, env, _, _ = cacheAppRunJSON(t, e, "cache", "prune", "--dry-run", "extra")
		if code != 2 || envelopeErrorCode(t, env) != "usage.invalid_argument" {
			t.Fatalf("prune dry-run operand exit=%d env=%v", code, env)
		}
		for _, sub := range []string{"status", "verify"} {
			code, env, _, _ = cacheAppRunJSON(t, e, "cache", sub, "extra")
			if code != 2 || envelopeErrorCode(t, env) != "usage.invalid_argument" {
				t.Fatalf("cache %s operand exit=%d env=%v", sub, code, env)
			}
		}
	})

	t.Run("euid zero root denial precedes operands and reads", func(t *testing.T) {
		for _, argv := range [][]string{
			{"cache", "prune"},
			{"cache", "prune", "--dry-run"},
			{"cache", "prune", "--dry-run", "extra"},
		} {
			e := newTestEnv(t)
			e.euid = 0
			reader := &countingReader{}
			e.deps.Stdin = reader
			before := snapshotTree(t, e.root)
			code, env, _, _ := cacheAppRunJSON(t, e, argv...)
			if code != 5 || envelopeErrorCode(t, env) != "policy.root_execution_denied" {
				t.Fatalf("root prune %v exit=%d env=%v", argv, code, env)
			}
			if envelopeErrorDetails(t, env)["command"] != "cache.prune" {
				t.Fatalf("root prune details = %v", envelopeErrorDetails(t, env))
			}
			if reader.reads != 0 {
				t.Fatalf("root prune read stdin")
			}
			assertTreeUnchanged(t, "root prune no writes", before, snapshotTree(t, e.root))
		}
	})
}

func TestCachePruneInteractiveConfirmAndCancel(t *testing.T) {
	t.Run("confirmed human and JSON exact preview prompt summary one envelope", func(t *testing.T) {
		// Human success.
		fx := cacheAppPruneFixtureBuild(t)
		fx.env.enableTTY()
		fx.env.deps.Stdin = strings.NewReader("y\n")
		code, out, errOut := fx.env.run("cache", "prune")
		wantOut := cacheAppExpectedResultHuman(false, true, fx.summary)
		wantErr := cacheAppExpectedPreview(true, fx.summary) + cacheAppExpectedPrompt(fx.summary)
		if code != 0 || out != wantOut || errOut != wantErr {
			t.Fatalf("confirmed human exit=%d out=%q wantOut=%q err=%q wantErr=%q", code, out, wantOut, errOut, wantErr)
		}
		if strings.Contains(out+errOut, "cached-desc") || strings.Contains(out+errOut, "SECRET-SENTINEL") {
			t.Fatalf("confirmed prune leaked cached content: %s%s", out, errOut)
		}
		// Sentinels preserved and planned removals actually removed.
		for _, keep := range []string{
			".lock", "usage.json", "keep.me", "workspaces/ws", "git/g", "locks/entry-abc.lock",
			"tmp/db.lck", "tmp/unknown.tmp", "quarantine/keep-q", "entries/legacy-good.json",
		} {
			if _, err := os.Lstat(filepath.Join(fx.cache, filepath.FromSlash(keep))); err != nil {
				t.Fatalf("confirmed prune removed preserved %s: %v", keep, err)
			}
		}
		if _, err := os.Lstat(filepath.Join(fx.env.root, "outside-target")); err != nil {
			t.Fatalf("temp symlink target was removed: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(fx.cache, "tmp", "pscku-tmp-"+strings.Repeat("a", 32))); !os.IsNotExist(err) {
			t.Fatalf("temp file not removed: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(fx.cache, "quarantine", "q-0123456789ab-1234567890-abcd")); !os.IsNotExist(err) {
			t.Fatalf("quarantine file not removed: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(fx.cache, "entries", "aur-rpc", strings.Repeat("c", 64)+".json")); !os.IsNotExist(err) {
			t.Fatalf("corrupt new entry not removed: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(fx.cache, "entries", "legacy-bad.json")); !os.IsNotExist(err) {
			t.Fatalf("corrupt legacy entry not removed: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(fx.cache, filepath.FromSlash(cacheAppBlobRel(cacheAppDigest([]byte("orphan-blob-content")))))); !os.IsNotExist(err) {
			t.Fatalf("orphan blob not removed: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(fx.cache, filepath.FromSlash(cacheAppBlobRel(cacheAppDigest([]byte("protected-blob-content")))))); err != nil {
			t.Fatalf("protected blob removed: %v", err)
		}

		// JSON success with yes variant.
		fx2 := cacheAppPruneFixtureBuild(t)
		fx2.env.enableTTY()
		fx2.env.deps.Stdin = strings.NewReader("YES\n")
		code, env, outJSON, errOutJSON := cacheAppRunJSON(t, fx2.env, "cache", "prune")
		if code != 0 || env["ok"] != true || env["command"] != "cache.prune" {
			t.Fatalf("confirmed JSON exit=%d env=%v stderr=%s", code, env, errOutJSON)
		}
		data := cacheAppData(t, env)
		if data["dry_run"] != false || data["exists"] != true ||
			!reflect.DeepEqual(data["summary"], cacheAppJSONMap(t, fx2.summary)) {
			t.Fatalf("confirmed JSON data = %v", data)
		}
		if errOutJSON != wantErr {
			t.Fatalf("confirmed JSON stderr = %q want %q", errOutJSON, wantErr)
		}
		if strings.Count(outJSON, "\n") != 1 {
			t.Fatalf("confirmed JSON stdout envelope not one line: %q", outJSON)
		}
	})

	t.Run("confirm y yes case variants and idempotent retry", func(t *testing.T) {
		for _, answer := range []string{"y\n", "yes\n", "Y\n", "YES\n", "Yes\n"} {
			fx := cacheAppPruneFixtureBuild(t)
			fx.env.enableTTY()
			fx.env.deps.Stdin = strings.NewReader(answer)
			code, env, _, errOut := cacheAppRunJSON(t, fx.env, "cache", "prune")
			if code != 0 || env["ok"] != true {
				t.Fatalf("confirm %q exit=%d env=%v stderr=%s", answer, code, env, errOut)
			}
			// Second identical run is idempotent: zero removals.
			fx.env.deps.Stdin = strings.NewReader("y\n")
			code, env, _, errOut = cacheAppRunJSON(t, fx.env, "cache", "prune")
			if code != 0 || env["ok"] != true {
				t.Fatalf("retry after %q exit=%d env=%v stderr=%s", answer, code, env, errOut)
			}
			data := cacheAppData(t, env)
			if !reflect.DeepEqual(data["summary"], cacheAppJSONMap(t, cachemanage.PruneSummary{
				ProtectedBlobs:      1,
				RemainingAUREntries: 1,
				RemainingAURBytes:   fx.summary.RemainingAURBytes,
			})) {
				t.Fatalf("idempotent retry summary = %v", data["summary"])
			}
		}
	})

	cancelCases := []struct {
		name   string
		input  string
		reason string
	}{
		{"decline n", "n\n", "declined"},
		{"decline no", "NO\n", "declined"},
		{"blank line", "\n", "empty_input"},
		{"EOF", "", "eof"},
		{"maybe", "maybe\n", "invalid_input"},
		{"overlong", strings.Repeat("y", 5000) + "\n", "overlong_input"},
	}
	for _, tc := range cancelCases {
		t.Run("cancelled "+tc.name, func(t *testing.T) {
			fx := cacheAppPruneFixtureBuild(t)
			fx.env.enableTTY()
			fx.env.deps.Stdin = strings.NewReader(tc.input)
			before := snapshotTree(t, fx.env.root)
			code, env, _, errOut := cacheAppRunJSON(t, fx.env, "cache", "prune")
			wantExit := 5
			wantCode := "cancelled"
			if code != wantExit || envelopeErrorCode(t, env) != wantCode {
				t.Fatalf("%s exit=%d env=%v stderr=%s", tc.name, code, env, errOut)
			}
			details := envelopeErrorDetails(t, env)
			if len(details) != 2 || details["operation"] != "cache.prune" || details["reason"] != tc.reason {
				t.Fatalf("%s details = %v", tc.name, details)
			}
			wantPrefix := cacheAppExpectedPreview(true, fx.summary) + cacheAppExpectedPrompt(fx.summary)
			if !strings.HasPrefix(errOut, wantPrefix) {
				t.Fatalf("%s stderr prefix = %q want prefix %q", tc.name, errOut, wantPrefix)
			}
			if !strings.Contains(errOut, "[cancelled]") {
				t.Fatalf("%s stderr missing cancelled line: %q", tc.name, errOut)
			}
			assertTreeUnchanged(t, tc.name+" no changes", before, snapshotTree(t, fx.env.root))
			// State and pacman sentinels unchanged.
			for _, rel := range []string{"pacman/db.lck", "pacman/pkg/pkg.tar.zst", "outside-target"} {
				if _, err := os.Lstat(filepath.Join(fx.env.root, filepath.FromSlash(rel))); err != nil {
					t.Fatalf("%s removed sentinel %s: %v", tc.name, rel, err)
				}
			}
		})
	}

	t.Run("human cancel keeps stdout empty and prints preview prompt error on stderr", func(t *testing.T) {
		fx := cacheAppPruneFixtureBuild(t)
		fx.env.enableTTY()
		fx.env.deps.Stdin = strings.NewReader("n\n")
		before := snapshotTree(t, fx.env.root)
		code, out, errOut := fx.env.run("cache", "prune")
		if code != 5 || out != "" {
			t.Fatalf("human cancel exit=%d out=%q", code, out)
		}
		wantPrefix := cacheAppExpectedPreview(true, fx.summary) + cacheAppExpectedPrompt(fx.summary)
		if !strings.HasPrefix(errOut, wantPrefix) || !strings.Contains(errOut, "[cancelled]") {
			t.Fatalf("human cancel stderr = %q", errOut)
		}
		assertTreeUnchanged(t, "human cancel no changes", before, snapshotTree(t, fx.env.root))
	})

	t.Run("confirmed absent cache success no creation", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		e.deps.Stdin = strings.NewReader("y\n")
		before := snapshotTree(t, e.root)
		code, env, _, errOut := cacheAppRunJSON(t, e, "cache", "prune")
		if code != 0 || env["ok"] != true {
			t.Fatalf("confirmed absent prune exit=%d env=%v stderr=%s", code, env, errOut)
		}
		data := cacheAppData(t, env)
		if data["dry_run"] != false || data["exists"] != false ||
			!reflect.DeepEqual(data["summary"], cacheAppJSONMap(t, cachemanage.PruneSummary{})) {
			t.Fatalf("confirmed absent data = %v", data)
		}
		wantErr := cacheAppExpectedPreview(false, cachemanage.PruneSummary{}) +
			cacheAppExpectedPrompt(cachemanage.PruneSummary{})
		if errOut != wantErr {
			t.Fatalf("confirmed absent stderr = %q want %q", errOut, wantErr)
		}
		assertTreeUnchanged(t, "confirmed absent no creation", before, snapshotTree(t, e.root))
	})

	t.Run("preview drift plan_changed aborts before deletion", func(t *testing.T) {
		fx := cacheAppPruneFixtureBuild(t)
		fx.env.enableTTY()
		newTemp := filepath.Join(fx.cache, "tmp", "pscku-tmp-"+strings.Repeat("d", 32))
		reader := &cacheAppMutateOnRead{
			onRead: func() {
				if err := os.WriteFile(newTemp, []byte("drift-new-temp"), 0o600); err != nil {
					t.Errorf("write drift file: %v", err)
				}
				if err := os.Chmod(newTemp, 0o600); err != nil {
					t.Errorf("chmod drift file: %v", err)
				}
			},
			input: "y\n",
		}
		fx.env.deps.Stdin = reader
		before := snapshotTree(t, fx.env.root)
		code, env, _, errOut := cacheAppRunJSON(t, fx.env, "cache", "prune")
		if code != 5 || envelopeErrorCode(t, env) != "cancelled" {
			t.Fatalf("drift prune exit=%d env=%v stderr=%s", code, env, errOut)
		}
		details := envelopeErrorDetails(t, env)
		if details["operation"] != "cache.prune" || details["reason"] != "plan_changed" {
			t.Fatalf("drift details = %v", details)
		}
		after := snapshotTree(t, fx.env.root)
		if len(after) != len(before)+1 {
			t.Fatalf("drift prune changed tree size beyond added drift file: before=%d after=%d", len(before), len(after))
		}
		for k, v := range before {
			if after[k] != v {
				t.Fatalf("drift prune modified %s: before=%q after=%q", k, v, after[k])
			}
		}
		relDrift, err := filepath.Rel(fx.env.root, newTemp)
		if err != nil {
			t.Fatalf("rel drift: %v", err)
		}
		if _, ok := after[relDrift]; !ok {
			t.Fatalf("drift file missing from tree: %v", after)
		}
	})

	t.Run("absent preview then cache appears before execution aborts plan_changed", func(t *testing.T) {
		e, cacheDir, _ := cacheAppNew(t)
		e.enableTTY()
		reader := &cacheAppMutateOnRead{
			onRead: func() {
				cacheAppMkdir(t, cacheDir)
				cacheAppDirs(t, cacheDir, "tmp")
				cacheAppWrite(t, filepath.Join(cacheDir, "tmp", "pscku-tmp-"+strings.Repeat("e", 32)), []byte("appeared"), 0o600)
			},
			input: "y\n",
		}
		e.deps.Stdin = reader
		code, env, _, errOut := cacheAppRunJSON(t, e, "cache", "prune")
		if code != 5 || envelopeErrorCode(t, env) != "cancelled" {
			t.Fatalf("appeared cache exit=%d env=%v stderr=%s", code, env, errOut)
		}
		details := envelopeErrorDetails(t, env)
		if details["operation"] != "cache.prune" || details["reason"] != "plan_changed" {
			t.Fatalf("appeared details = %v", details)
		}
		if _, err := os.Lstat(filepath.Join(cacheDir, "tmp", "pscku-tmp-"+strings.Repeat("e", 32))); err != nil {
			t.Fatalf("appeared cache file was deleted: %v", err)
		}
	})

	t.Run("real confirm creates missing lock 0600 inside existing root", func(t *testing.T) {
		e, cacheDir, _ := cacheAppNew(t)
		cacheAppDirs(t, cacheDir, "tmp")
		tempPath := filepath.Join(cacheDir, "tmp", "pscku-tmp-"+strings.Repeat("a", 32))
		cacheAppWrite(t, tempPath, []byte("t"), 0o600)
		e.enableTTY()
		e.deps.Stdin = strings.NewReader("y\n")
		code, env, _, errOut := cacheAppRunJSON(t, e, "cache", "prune")
		if code != 0 || env["ok"] != true {
			t.Fatalf("missing lock confirm exit=%d env=%v stderr=%s", code, env, errOut)
		}
		info, err := os.Lstat(filepath.Join(cacheDir, ".lock"))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("created .lock = %v, %v; want regular 0600", info, err)
		}
	})
}

type cacheAppMutateOnRead struct {
	onRead func()
	done   bool
	input  string
	pos    int
}

func (r *cacheAppMutateOnRead) Read(p []byte) (int, error) {
	if !r.done {
		r.done = true
		if r.onRead != nil {
			r.onRead()
		}
	}
	if r.pos >= len(r.input) {
		return 0, os.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = r.input[r.pos]
	r.pos++
	return 1, nil
}

func TestCachePruneExecutionErrors(t *testing.T) {
	t.Run("deletion fault maps io.error and idempotent retry succeeds", func(t *testing.T) {
		fx := cacheAppPruneFixtureBuild(t)
		fx.env.enableTTY()
		base := cache.DefaultFSOps()
		var unlinkCalls int
		fx.env.deps.CacheLimits = cachemanage.Limits{FSOps: &cache.FSOps{
			UnlinkAt: func(dirfd int, name string, flags int) error {
				unlinkCalls++
				if unlinkCalls == 2 {
					return syscall.EIO
				}
				return base.UnlinkAt(dirfd, name, flags)
			},
		}}
		fx.env.deps.Stdin = strings.NewReader("y\n")
		code, env, _, errOut := cacheAppRunJSON(t, fx.env, "cache", "prune")
		if code != 1 || envelopeErrorCode(t, env) != "io.error" {
			t.Fatalf("deletion fault exit=%d env=%v stderr=%s", code, env, errOut)
		}
		if env["data"] != nil {
			t.Fatalf("deletion fault returned data: %v", env["data"])
		}
		details := envelopeErrorDetails(t, env)
		if details["operation"] != "cache.prune" || len(details) != 2 {
			t.Fatalf("deletion fault details = %v", details)
		}
		// First removal succeeded, second failed; partial idempotent progress.
		tempPath := filepath.Join(fx.cache, "tmp", "pscku-tmp-"+strings.Repeat("a", 32))
		if _, err := os.Lstat(tempPath); !os.IsNotExist(err) {
			t.Fatalf("first planned deletion did not happen: %v", err)
		}
		quarPath := filepath.Join(fx.cache, "quarantine", "q-0123456789ab-1234567890-abcd")
		if _, err := os.Lstat(quarPath); err != nil {
			t.Fatalf("second planned item unexpectedly removed: %v", err)
		}

		// Retry with healthy filesystem succeeds and removes the rest.
		fx.env.deps.CacheLimits = cachemanage.Limits{}
		fx.env.deps.Stdin = strings.NewReader("y\n")
		code, env, _, errOut = cacheAppRunJSON(t, fx.env, "cache", "prune")
		if code != 0 || env["ok"] != true {
			t.Fatalf("retry after deletion fault exit=%d env=%v stderr=%s", code, env, errOut)
		}
		if _, err := os.Lstat(quarPath); !os.IsNotExist(err) {
			t.Fatalf("retry did not remove quarantine item: %v", err)
		}
	})

	t.Run("lock busy after confirmation maps environment.lock_busy no changes", func(t *testing.T) {
		fx := cacheAppPruneFixtureBuild(t)
		fx.env.enableTTY()
		lockPath := filepath.Join(fx.cache, ".lock")
		var heldFD int
		reader := &cacheAppMutateOnRead{
			onRead: func() {
				fd, err := syscall.Open(lockPath, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
				if err != nil {
					t.Errorf("open lock: %v", err)
					return
				}
				if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
					_ = syscall.Close(fd)
					t.Errorf("flock lock: %v", err)
					return
				}
				heldFD = fd
			},
			input: "y\n",
		}
		fx.env.deps.Stdin = reader
		t.Cleanup(func() {
			if heldFD > 0 {
				_ = syscall.Flock(heldFD, syscall.LOCK_UN)
				_ = syscall.Close(heldFD)
			}
		})
		before := snapshotTree(t, fx.env.root)
		code, env, _, errOut := cacheAppRunJSON(t, fx.env, "cache", "prune")
		if code != 3 || envelopeErrorCode(t, env) != "environment.lock_busy" {
			t.Fatalf("lock busy exit=%d env=%v stderr=%s", code, env, errOut)
		}
		details := envelopeErrorDetails(t, env)
		if details["operation"] != "cache.prune" || len(details) != 2 {
			t.Fatalf("lock busy details = %v", details)
		}
		assertTreeUnchanged(t, "lock busy no changes", before, snapshotTree(t, fx.env.root))
	})

	t.Run("corrupt state real prune aborts before prompt and stdin read", func(t *testing.T) {
		fx := cacheAppPruneFixtureBuild(t)
		cacheAppWrite(t, filepath.Join(fx.stateV1, "pins", "pin-bad.json"), []byte("{bad-pin"), 0o600)
		fx.env.enableTTY()
		reader := &countingReader{}
		fx.env.deps.Stdin = reader
		before := snapshotTree(t, fx.env.root)
		code, env, _, errOut := cacheAppRunJSON(t, fx.env, "cache", "prune")
		if code != 1 || envelopeErrorCode(t, env) != "state.corrupt" {
			t.Fatalf("real corrupt state exit=%d env=%v stderr=%s", code, env, errOut)
		}
		if reader.reads != 0 {
			t.Fatalf("corrupt state read stdin %d times", reader.reads)
		}
		if strings.Contains(errOut, "pscku cache prune plan") || strings.Contains(errOut, "Prune pscku cache") {
			t.Fatalf("corrupt state printed preview/prompt: %q", errOut)
		}
		assertTreeUnchanged(t, "corrupt state real prune no changes", before, snapshotTree(t, fx.env.root))
	})

	t.Run("preview summary equals actual and state/pacman/sentinels unchanged", func(t *testing.T) {
		fxDry := cacheAppPruneFixtureBuild(t)
		code, dryEnv, _, _ := cacheAppRunJSON(t, fxDry.env, "cache", "prune", "--dry-run")
		if code != 0 {
			t.Fatalf("dry run failed: %d", code)
		}
		drySummary := cacheAppData(t, dryEnv)["summary"]

		fxReal := cacheAppPruneFixtureBuild(t)
		stateBefore := snapshotTree(t, fxReal.env.root+"/state")
		pacmanBefore := snapshotTree(t, fxReal.env.root+"/pacman")
		fxReal.env.enableTTY()
		fxReal.env.deps.Stdin = strings.NewReader("yes\n")
		code, realEnv, _, errOut := cacheAppRunJSON(t, fxReal.env, "cache", "prune")
		if code != 0 {
			t.Fatalf("real prune failed exit=%d stderr=%s", code, errOut)
		}
		if !reflect.DeepEqual(drySummary, cacheAppData(t, realEnv)["summary"]) {
			t.Fatalf("preview summary %v != actual %v", drySummary, cacheAppData(t, realEnv)["summary"])
		}
		assertTreeUnchanged(t, "state unchanged after prune", stateBefore, snapshotTree(t, fxReal.env.root+"/state"))
		assertTreeUnchanged(t, "pacman unchanged after prune", pacmanBefore, snapshotTree(t, fxReal.env.root+"/pacman"))
		for _, keep := range []string{".lock", "usage.json", "keep.me", "workspaces/ws", "git/g", "locks/entry-abc.lock"} {
			if _, err := os.Lstat(filepath.Join(fxReal.cache, filepath.FromSlash(keep))); err != nil {
				t.Fatalf("sentinel %s removed: %v", keep, err)
			}
		}
	})
}

func TestCacheErrorMappingAndPrivacy(t *testing.T) {
	t.Run("cachemanage error mapping details bounded and complete", func(t *testing.T) {
		cases := []struct {
			name     string
			err      error
			wantCode string
			wantExit int
			check    func(*testing.T, map[string]any, string)
		}{
			{
				name: "cache.corrupt verify findings",
				err: &cachemanage.Error{
					Code: "cache.corrupt", Operation: "cache.verify",
					ScannedEntries: 12, CheckedEntries: 3, CheckedBlobs: 2, CheckedBytes: 16384,
					Findings: []cachemanage.Finding{{Code: "entry_schema", Path: "entries/aur-rpc/x.json", Message: "entry record schema or field is invalid"}},
					Reason:   "verify_findings", Err: errors.New("raw secret description"),
				},
				wantCode: "cache.corrupt", wantExit: 1,
				check: func(t *testing.T, d map[string]any, combined string) {
					if len(d) != 8 || d["checked_bytes"] != float64(16384) || d["findings_truncated"] != false {
						t.Fatalf("verify corrupt details = %v", d)
					}
					if strings.Contains(combined, "raw secret") {
						t.Fatalf("leaked cause: %s", combined)
					}
				},
			},
			{
				name: "cache.corrupt prune incomplete",
				err: &cachemanage.Error{
					Code: "cache.corrupt", Operation: "cache.prune", IncompleteScan: true,
					ScannedEntries: 10000, ScanLimit: 10000, ReadLimit: 1073741824,
					Reason: "scan_limit", Err: errors.New("secret state content"),
				},
				wantCode: "cache.corrupt", wantExit: 1,
				check: func(t *testing.T, d map[string]any, combined string) {
					if len(d) != 5 || d["operation"] != "cache.prune" || d["incomplete_scan"] != true ||
						d["scanned_entries"] != float64(10000) || d["scan_limit"] != float64(10000) ||
						d["read_limit"] != float64(1073741824) {
						t.Fatalf("prune corrupt details = %v", d)
					}
					if strings.Contains(combined, "secret state") {
						t.Fatalf("leaked cause: %s", combined)
					}
				},
			},
			{
				name:     "cache.limit prune",
				err:      &cachemanage.Error{Code: "cache.limit", Operation: "cache.prune", Reason: "cap_unsatisfiable", Err: errors.New("secret raw")},
				wantCode: "cache.limit", wantExit: 1,
				check: func(t *testing.T, d map[string]any, combined string) {
					if d["operation"] != "cache.prune" || d["reason"] != "cap_unsatisfiable" {
						t.Fatalf("limit details = %v", d)
					}
					if strings.Contains(combined, "secret raw") {
						t.Fatalf("leaked cause: %s", combined)
					}
				},
			},
			{
				name:     "environment.lock_busy",
				err:      &cachemanage.Error{Code: "environment.lock_busy", Operation: "cache.prune", Reason: "maintenance_lock_busy", Err: errors.New("/secret/path")},
				wantCode: "environment.lock_busy", wantExit: 3,
				check: func(t *testing.T, d map[string]any, combined string) {
					if d["operation"] != "cache.prune" || d["reason"] != "maintenance_lock_busy" {
						t.Fatalf("lock_busy details = %v", d)
					}
					if strings.Contains(combined, "/secret/path") {
						t.Fatalf("leaked path: %s", combined)
					}
				},
			},
			{
				name:     "environment.permission",
				err:      &cachemanage.Error{Code: "environment.permission", Operation: "cache.prune", Reason: "unsafe_layout", Err: errors.New("/secret/path")},
				wantCode: "environment.permission", wantExit: 3,
				check: func(t *testing.T, d map[string]any, combined string) {
					if strings.Contains(combined, "/secret/path") {
						t.Fatalf("leaked path: %s", combined)
					}
				},
			},
			{
				name:     "environment.state_unavailable",
				err:      &cachemanage.Error{Code: "environment.state_unavailable", Operation: "cache.prune", Reason: "invalid_state_root", Err: errors.New("/secret/path")},
				wantCode: "environment.state_unavailable", wantExit: 3,
				check: func(t *testing.T, d map[string]any, combined string) {
					if strings.Contains(combined, "/secret/path") {
						t.Fatalf("leaked path: %s", combined)
					}
				},
			},
			{
				name:     "state.corrupt",
				err:      &cachemanage.Error{Code: "state.corrupt", Operation: "cache.prune", Reason: "state_snapshot_corrupt", Err: errors.New("secret state bytes")},
				wantCode: "state.corrupt", wantExit: 1,
				check: func(t *testing.T, d map[string]any, combined string) {
					if strings.Contains(combined, "secret state bytes") {
						t.Fatalf("leaked state: %s", combined)
					}
				},
			},
			{
				name:     "io.error",
				err:      &cachemanage.Error{Code: "io.error", Operation: "cache.prune", Reason: "delete_failed", Err: errors.New("secret disk error")},
				wantCode: "io.error", wantExit: 1,
				check: func(t *testing.T, d map[string]any, combined string) {
					if strings.Contains(combined, "secret disk") {
						t.Fatalf("leaked disk error: %s", combined)
					}
				},
			},
			{
				name:     "cancelled plan_changed",
				err:      &cachemanage.Error{Code: "cancelled", Operation: "cache.prune", Reason: "plan_changed"},
				wantCode: "cancelled", wantExit: 5,
				check: func(t *testing.T, d map[string]any, combined string) {
					if d["operation"] != "cache.prune" || d["reason"] != "plan_changed" {
						t.Fatalf("cancelled details = %v", d)
					}
				},
			},
			{
				name:     "usage invalid",
				err:      &cachemanage.Error{Code: "usage.invalid_argument", Operation: "cache.prune", Reason: "confirmation_required"},
				wantCode: "usage.invalid_argument", wantExit: 2,
				check: func(t *testing.T, d map[string]any, combined string) {
					if d["operation"] != "cache.prune" || d["reason"] != "confirmation_required" {
						t.Fatalf("usage details = %v", d)
					}
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fail := mapError(tc.err)
				if fail == nil || fail.err.Code != tc.wantCode || fail.exit != tc.wantExit {
					t.Fatalf("mapError = %+v want %s/%d", fail, tc.wantCode, tc.wantExit)
				}
				env, combined := emittedFailure(t, "cache.prune", fail)
				if code := envelopeErrorCode(t, env); code != tc.wantCode {
					t.Fatalf("emitted code = %s", code)
				}
				tc.check(t, envelopeErrorDetails(t, env), combined)
			})
		}
	})

	t.Run("unicode finding paths sanitized and cached descriptions not leaked", func(t *testing.T) {
		e, cacheDir, _ := cacheAppNew(t)
		cacheAppDirs(t, cacheDir, "entries", "blobs/sha256")
		cacheAppWrite(t, filepath.Join(cacheDir, "entries", "café-秘密.txt"), []byte("u"), 0o600)
		code, env, out, errOut := cacheAppRunJSON(t, e, "--verbose", "cache", "verify")
		if code != 1 || envelopeErrorCode(t, env) != "cache.corrupt" {
			t.Fatalf("unicode verify exit=%d env=%v stderr=%s", code, env, errOut)
		}
		details := envelopeErrorDetails(t, env)
		findings := details["findings"].([]any)
		if len(findings) != 1 {
			t.Fatalf("unicode findings = %v", findings)
		}
		path := findings[0].(map[string]any)["path"].(string)
		if path != "entries/caf%C3%A9-%E7%A7%98%E5%AF%86.txt" {
			t.Fatalf("sanitized finding path = %q", path)
		}
		if strings.Contains(out+errOut, "café") || strings.Contains(out+errOut, "秘密") {
			t.Fatalf("unicode raw path leaked: %s%s", out, errOut)
		}

		// Cached description sentinel present in snapshot blob never appears in
		// lifecycle/error output.
		fx := cacheAppPruneFixtureBuild(t)
		code, env, out, errOut = cacheAppRunJSON(t, fx.env, "cache", "verify")
		if code != 1 {
			t.Fatalf("prune fixture verify exit=%d", code)
		}
		combined := out + errOut
		for _, secret := range []string{"cached-desc", "SECRET-SENTINEL", "café"} {
			if strings.Contains(combined, secret) {
				t.Fatalf("verify leaked cached content %q: %s", secret, combined)
			}
		}
		if env["data"] != nil {
			t.Fatalf("verify failure data not null: %v", env["data"])
		}
	})

	t.Run("help metadata still renders cache topics", func(t *testing.T) {
		e := newTestEnv(t)
		code, env, _, errOut := cacheAppRunJSON(t, e, "help", "cache.status")
		if code != 0 || errOut != "" {
			t.Fatalf("help cache.status exit=%d stderr=%q", code, errOut)
		}
		data := cacheAppData(t, env)
		if data["topic"] != "cache.status" || !strings.Contains(data["text"].(string), "pscku cache status [options]") {
			t.Fatalf("help cache.status data = %v", data)
		}
	})
}
