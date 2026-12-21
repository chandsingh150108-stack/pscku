package e2e

// Built-binary end-to-end tests for the v0.3 cache lifecycle commands,
// offline AUR metadata replay/miss, help/version/usage forms, and release
// hygiene (design section 9.5 E1-E5). Every test uses the isolated stable
// binary built in TestMain, temporary XDG/HOME directories, and logging shims
// for all external tools; no host tool, live network, root, real TTY, or
// external state is touched.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pscku/internal/aur"
	"pscku/internal/aurcache"
	"pscku/internal/cacheentry"
	"pscku/internal/cachemanage"
)

const (
	cacheURLToken        = "cache-url-token-55667788"
	cacheURLPassword     = "cache-url-password-11223344"
	cacheCachedDesc      = "cached-desc-café-SECRET-SENTINEL"
	cacheURLSentinelHost = "example.invalid"
)

var cacheFixtureTime = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

const cacheShimScript = `#!/bin/sh
log="${E2E_SHIM_LOG:?}"
{
  printf 'CALL:%s\n' "${0##*/}"
  for a in "$@"; do
    printf 'ARG:%s\n' "$a"
  done
} >> "$log"
tool="${0##*/}"
if [ "$tool" = "pacman" ] && [ "${E2E_PACMAN_MODE:-}" = "success" ]; then
  case "${1:-}" in
    -Ss) printf 'core/app 1.0-1\n    Fast app\n' ;;
    -Si) printf 'Repository : core\nName : app\nVersion : 1.0-1\nArchitecture : x86_64\nDescription : Fast app\n' ;;
    -Q) printf 'zlib 1.3-1\napp 1.0-1\n' ;;
    -Qu) printf 'app 1.0-1 -> 2.0-1\n' ;;
    *) printf 'unexpected pacman args\n' >&2; exit 71 ;;
  esac
  exit 0
fi
printf 'unexpected tool invocation: %s\n' "$tool" >&2
exit 70
`

var cacheShimTools = []string{
	"pacman", "pacman-conf", "git", "gpg", "bwrap", "sudo",
	"makepkg", "podman", "systemd-nspawn", "curl", "wget", "ssh",
}

type cacheToolCall struct {
	tool string
	args []string
}

type cacheRunResult struct {
	code          int
	stdout        string
	stderr        string
	stdinLeftover string
}

type cacheBinaryEnv struct {
	t        *testing.T
	bin      string
	root     string
	home     string
	tmpDir   string
	hostile  string
	binDir   string
	logPath  string
	env      []string
	listener net.Listener
	netCount *int64
}

func newCacheBinaryEnv(t *testing.T, pacmanMode string) *cacheBinaryEnv {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cacheMkdirPrivate(t, home)
	tmpDir := filepath.Join(root, "tmp")
	cacheMkdirPrivate(t, tmpDir)
	hostile := filepath.Join(root, "hostile-cwd")
	cacheMkdirPrivate(t, hostile)
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir bin dir: %v", err)
	}
	if err := os.Chmod(binDir, 0o755); err != nil {
		t.Fatalf("chmod bin dir: %v", err)
	}
	for _, tool := range cacheShimTools {
		cacheWriteFile(t, filepath.Join(binDir, tool), []byte(cacheShimScript), 0o755)
	}
	logPath := filepath.Join(root, "shim.log")

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start local network sentinel listener: %v", err)
	}
	netCount := new(int64)
	go func() {
		for {
			conn, aerr := listener.Accept()
			if aerr != nil {
				return
			}
			atomic.AddInt64(netCount, 1)
			_ = conn.Close()
		}
	}()
	proxyURL := "http://" + listener.Addr().String()

	b := &cacheBinaryEnv{
		t:        t,
		root:     root,
		home:     home,
		tmpDir:   tmpDir,
		hostile:  hostile,
		binDir:   binDir,
		logPath:  logPath,
		listener: listener,
		netCount: netCount,
	}
	t.Cleanup(func() { _ = listener.Close() })
	b.env = []string{
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(root, "config"),
		"XDG_STATE_HOME=" + filepath.Join(root, "state"),
		"XDG_CACHE_HOME=" + filepath.Join(root, "cache"),
		"PATH=" + binDir,
		"TMPDIR=" + tmpDir,
		"TERM=dumb",
		"NO_COLOR=1",
		"LC_ALL=C",
		"LANG=C",
		"E2E_SHIM_LOG=" + logPath,
		"E2E_PACMAN_MODE=" + pacmanMode,
		secretEnvName + "=" + secretEnvValue,
		"E2E_URL_TOKEN=" + cacheURLToken,
		"E2E_URL_CREDENTIALS=http://alice:" + cacheURLPassword + "@" + cacheURLSentinelHost + "/manifest.json?token=" + cacheURLToken,
		"HTTP_PROXY=" + proxyURL,
		"HTTPS_PROXY=" + proxyURL,
		"ALL_PROXY=" + proxyURL,
		"NO_PROXY=",
	}
	return b
}

func (b *cacheBinaryEnv) setEnv(key, value string) {
	prefix := key + "="
	for i, entry := range b.env {
		if strings.HasPrefix(entry, prefix) {
			b.env[i] = prefix + value
			return
		}
	}
	b.env = append(b.env, prefix+value)
}

func (b *cacheBinaryEnv) run(args ...string) (int, string, string) {
	b.t.Helper()
	r := b.runFull("", false, "", args...)
	return r.code, r.stdout, r.stderr
}

func (b *cacheBinaryEnv) runAt(dir string, args ...string) (int, string, string) {
	b.t.Helper()
	r := b.runFull(dir, false, "", args...)
	return r.code, r.stdout, r.stderr
}

func (b *cacheBinaryEnv) runWithStdin(dir, input string, args ...string) cacheRunResult {
	b.t.Helper()
	return b.runFull(dir, true, input, args...)
}

func (b *cacheBinaryEnv) runFull(dir string, usePipe bool, input string, args ...string) cacheRunResult {
	b.t.Helper()
	bin := requireBinary(b.t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	if dir == "" {
		cmd.Dir = b.root
	} else {
		cmd.Dir = dir
	}
	cmd.Env = append([]string(nil), b.env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	var pipeR *os.File
	leftover := ""
	if usePipe {
		r, w, err := os.Pipe()
		if err != nil {
			b.t.Fatalf("create stdin pipe: %v", err)
		}
		if _, err := w.WriteString(input); err != nil {
			_ = r.Close()
			_ = w.Close()
			b.t.Fatalf("write stdin pipe: %v", err)
		}
		if err := w.Close(); err != nil {
			_ = r.Close()
			b.t.Fatalf("close stdin write end: %v", err)
		}
		cmd.Stdin = r
		pipeR = r
	}
	err := cmd.Run()
	if pipeR != nil {
		data, rerr := io.ReadAll(pipeR)
		_ = pipeR.Close()
		if rerr != nil {
			b.t.Fatalf("read stdin leftover: %v", rerr)
		}
		leftover = string(data)
	}
	if ctx.Err() != nil {
		b.t.Fatalf("command %v timed out: %v", args, ctx.Err())
	}
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			b.t.Fatalf("run %v: %v", args, err)
		}
		code = exitErr.ExitCode()
	}
	return cacheRunResult{code: code, stdout: stdout.String(), stderr: stderr.String(), stdinLeftover: leftover}
}

func (b *cacheBinaryEnv) shimCalls() []cacheToolCall {
	b.t.Helper()
	data, err := os.ReadFile(b.logPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		b.t.Fatalf("read shim log: %v", err)
	}
	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return nil
	}
	var calls []cacheToolCall
	cur := -1
	for _, line := range strings.Split(text, "\n") {
		switch {
		case strings.HasPrefix(line, "CALL:"):
			calls = append(calls, cacheToolCall{tool: strings.TrimPrefix(line, "CALL:")})
			cur = len(calls) - 1
		case strings.HasPrefix(line, "ARG:"):
			if cur < 0 {
				b.t.Fatalf("malformed shim log: ARG outside call: %q", line)
			}
			calls[cur].args = append(calls[cur].args, strings.TrimPrefix(line, "ARG:"))
		default:
			b.t.Fatalf("malformed shim log line %q", line)
		}
	}
	return calls
}

func (b *cacheBinaryEnv) assertNoShimCalls() {
	b.t.Helper()
	if calls := b.shimCalls(); len(calls) != 0 {
		b.t.Fatalf("unexpected external tool calls: %+v", calls)
	}
}

func (b *cacheBinaryEnv) networkAttempts() int64 {
	return atomic.LoadInt64(b.netCount)
}

func (b *cacheBinaryEnv) assertNoNetworkAttempts() {
	b.t.Helper()
	if n := b.networkAttempts(); n != 0 {
		b.t.Fatalf("unexpected network/proxy connection attempts: %d", n)
	}
}

func cacheAssertNoSecrets(t *testing.T, stdout, stderr string, extras ...string) {
	t.Helper()
	forbidden := append([]string{
		cacheURLToken,
		cacheURLPassword,
		"alice:" + cacheURLPassword,
		cacheURLSentinelHost,
	}, extras...)
	assertNoSecretLeak(t, stdout, stderr, forbidden...)
}

func cacheMkdirPrivate(t *testing.T, path string) {
	t.Helper()
	var missing []string
	cur := path
	for {
		if _, err := os.Lstat(cur); err == nil {
			break
		} else if !os.IsNotExist(err) {
			t.Fatalf("lstat %s: %v", cur, err)
		}
		missing = append(missing, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	for i := len(missing) - 1; i >= 0; i-- {
		if err := os.Mkdir(missing[i], 0o700); err != nil && !os.IsExist(err) {
			t.Fatalf("mkdir %s: %v", missing[i], err)
		}
		if err := os.Chmod(missing[i], 0o700); err != nil {
			t.Fatalf("chmod %s: %v", missing[i], err)
		}
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		t.Fatalf("private dir %s = %v, %v", path, info, err)
	}
}

func cacheWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	cacheMkdirPrivate(t, filepath.Dir(path))
	if _, err := os.Lstat(path); err == nil {
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatalf("chmod existing %s: %v", path, err)
		}
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func cacheDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func cacheBlobRel(digest string) string {
	return "blobs/sha256/" + digest[:2] + "/" + digest[2:]
}

func cacheCacheDir(b *cacheBinaryEnv) string {
	return filepath.Join(b.root, "cache", "pscku", "v1")
}

func cacheStateV1Dir(b *cacheBinaryEnv) string {
	return filepath.Join(b.root, "state", "pscku", "v1")
}

func cacheSeedBlob(t *testing.T, cacheDir string, blob []byte) string {
	t.Helper()
	digest := cacheDigest(blob)
	path := filepath.Join(cacheDir, filepath.FromSlash(cacheBlobRel(digest)))
	if _, err := os.Lstat(path); err == nil {
		return digest
	} else if !os.IsNotExist(err) {
		t.Fatalf("lstat blob %s: %v", path, err)
	}
	cacheWriteFile(t, path, blob, 0o400)
	return digest
}

type cacheSeededEntry struct {
	rel       string
	recordLen int64
	digest    string
	blobLen   int64
}

func cacheSeedNewEntry(t *testing.T, cacheDir, key string, content []byte, createdAt, fetchedAt, lastUsed time.Time) cacheSeededEntry {
	t.Helper()
	digest := cacheSeedBlob(t, cacheDir, content)
	entry := cacheentry.Entry{
		Schema:     cacheentry.SchemaEntryV1,
		Kind:       cacheentry.KindAURRPC,
		Key:        key,
		Digest:     digest,
		Size:       int64(len(content)),
		CreatedAt:  createdAt,
		FetchedAt:  fetchedAt,
		LastUsedAt: lastUsed,
	}
	record, err := cacheentry.EncodeEntry(entry)
	if err != nil {
		t.Fatalf("EncodeEntry: %v", err)
	}
	rel, err := cacheentry.EntryRelPath(cacheentry.KindAURRPC, key)
	if err != nil {
		t.Fatalf("EntryRelPath: %v", err)
	}
	cacheWriteFile(t, filepath.Join(cacheDir, filepath.FromSlash(rel)), record, 0o600)
	return cacheSeededEntry{rel: rel, recordLen: int64(len(record)), digest: digest, blobLen: int64(len(content))}
}

func cacheSeedLegacyEntry(t *testing.T, cacheDir, name, key string, content []byte) cacheSeededEntry {
	t.Helper()
	digest := cacheSeedBlob(t, cacheDir, content)
	record := fmt.Sprintf(`{"schema":"pscku.cache.entry.v1","key":%q,"digest":%q,"size":%d}`+"\n",
		key, digest, len(content))
	rel := "entries/" + name + ".json"
	cacheWriteFile(t, filepath.Join(cacheDir, filepath.FromSlash(rel)), []byte(record), 0o600)
	return cacheSeededEntry{rel: rel, recordLen: int64(len(record)), digest: digest, blobLen: int64(len(content))}
}

func cacheSearchSnapshotBytes(t *testing.T, rows []aur.Package) []byte {
	t.Helper()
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

func cacheInfoSnapshotBytes(t *testing.T, rows []aur.Package) []byte {
	t.Helper()
	snap, err := aurcache.NormalizeInfo(rows)
	if err != nil {
		t.Fatalf("NormalizeInfo: %v", err)
	}
	data, err := aurcache.EncodeSnapshot(snap)
	if err != nil {
		t.Fatalf("EncodeSnapshot: %v", err)
	}
	return data
}

func cacheWriteStatePin(t *testing.T, stateV1, digest string) {
	t.Helper()
	dir := filepath.Join(stateV1, "pins")
	cacheMkdirPrivate(t, dir)
	content := fmt.Sprintf(`{"schema":"pscku.pin.v1","digest":%q,"expires_at":"2099-01-01T00:00:00Z"}`+"\n", digest)
	cacheWriteFile(t, filepath.Join(dir, "pin-0.json"), []byte(content), 0o600)
}

func cachePruneSummaryLines(s cachemanage.PruneSummary) string {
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

func cacheExpectedPruneResultHuman(dryRun, exists bool, s cachemanage.PruneSummary) string {
	return fmt.Sprintf("Cache prune (dry_run=%t, exists=%t)\n", dryRun, exists) + cachePruneSummaryLines(s)
}

func cacheExpectedPrunePreviewHuman(exists bool, s cachemanage.PruneSummary) string {
	return fmt.Sprintf("pscku cache prune plan (exists=%t):\n", exists) + cachePruneSummaryLines(s)
}

func cacheAssertSummaryMap(t *testing.T, raw any, want cachemanage.PruneSummary) {
	t.Helper()
	got, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("summary is not object: %v", raw)
	}
	wantMap := map[string]any{
		"temp_files":              float64(want.TempFiles),
		"temp_bytes":              float64(want.TempBytes),
		"quarantine_entries":      float64(want.QuarantineEntries),
		"quarantine_bytes":        float64(want.QuarantineBytes),
		"corrupt_entries":         float64(want.CorruptEntries),
		"corrupt_entry_bytes":     float64(want.CorruptEntryBytes),
		"orphan_blobs":            float64(want.OrphanBlobs),
		"orphan_blob_bytes":       float64(want.OrphanBlobBytes),
		"evicted_aur_entries":     float64(want.EvictedAUREntries),
		"evicted_aur_entry_bytes": float64(want.EvictedAUREntryBytes),
		"evicted_aur_blob_bytes":  float64(want.EvictedAURBlobBytes),
		"protected_blobs":         float64(want.ProtectedBlobs),
		"remaining_aur_entries":   float64(want.RemainingAUREntries),
		"remaining_aur_bytes":     float64(want.RemainingAURBytes),
		"remaining_aur_over_cap":  want.RemainingAUROverCap,
	}
	if len(got) != len(wantMap) {
		t.Fatalf("summary keys = %v", got)
	}
	for k, v := range wantMap {
		if got[k] != v {
			t.Fatalf("summary[%s] = %v, want %v; summary=%v", k, got[k], v, got)
		}
	}
}

// --- E2 fixtures ------------------------------------------------------------

func cacheCleanFixture(t *testing.T, b *cacheBinaryEnv) (cacheDir string, content []byte, a, bb, legacy cacheSeededEntry) {
	t.Helper()
	cacheDir = cacheCacheDir(b)
	content = cacheSearchSnapshotBytes(t, []aur.Package{{
		ID: 1, Name: "pkg", PackageBase: "pkg", Version: "1.0-1", Description: cacheCachedDesc,
	}})
	keyA := strings.Repeat("a", 64)
	keyB := strings.Repeat("b", 64)
	a = cacheSeedNewEntry(t, cacheDir, keyA, content, cacheFixtureTime, cacheFixtureTime, cacheFixtureTime)
	bb = cacheSeedNewEntry(t, cacheDir, keyB, content, cacheFixtureTime, cacheFixtureTime, cacheFixtureTime)
	legacy = cacheSeedLegacyEntry(t, cacheDir, "legacy-one", "legacy-one", content)
	return cacheDir, content, a, bb, legacy
}

type cacheDirtyPruneFixture struct {
	b        *cacheBinaryEnv
	cacheDir string
	stateV1  string
	summary  cachemanage.PruneSummary
}

func cacheBuildDirtyPruneFixture(t *testing.T, b *cacheBinaryEnv) *cacheDirtyPruneFixture {
	t.Helper()
	cacheDir := cacheCacheDir(b)
	stateV1 := cacheStateV1Dir(b)
	cacheMkdirPrivate(t, filepath.Join(cacheDir, "blobs", "sha256"))
	cacheMkdirPrivate(t, filepath.Join(cacheDir, "entries", "aur-rpc"))
	cacheMkdirPrivate(t, filepath.Join(cacheDir, "tmp"))
	cacheMkdirPrivate(t, filepath.Join(cacheDir, "quarantine"))
	cacheMkdirPrivate(t, filepath.Join(cacheDir, "locks"))
	cacheMkdirPrivate(t, filepath.Join(cacheDir, "workspaces"))
	cacheMkdirPrivate(t, filepath.Join(cacheDir, "git"))

	cacheWriteFile(t, filepath.Join(cacheDir, ".lock"), []byte("existing-lock-data\n"), 0o600)
	cacheWriteFile(t, filepath.Join(cacheDir, "usage.json"), []byte("usage-sentinel\n"), 0o600)
	cacheWriteFile(t, filepath.Join(cacheDir, "keep.me"), []byte("unknown-top\n"), 0o600)
	cacheWriteFile(t, filepath.Join(cacheDir, "workspaces", "ws"), []byte("ws-data"), 0o600)
	cacheWriteFile(t, filepath.Join(cacheDir, "git", "g"), []byte("git-data"), 0o600)
	cacheWriteFile(t, filepath.Join(cacheDir, "locks", "entry-abc.lock"), []byte("entry-lock"), 0o600)

	tempData := []byte("temp-one")
	cacheWriteFile(t, filepath.Join(cacheDir, "tmp", "pscku-tmp-"+strings.Repeat("a", 32)), tempData, 0o600)
	outside := filepath.Join(b.root, "outside-target")
	cacheWriteFile(t, outside, []byte("outside-sentinel"), 0o600)
	if err := os.Symlink(outside, filepath.Join(cacheDir, "tmp", "pscku-tmp-"+strings.Repeat("b", 32))); err != nil {
		t.Fatalf("symlink temp: %v", err)
	}
	cacheWriteFile(t, filepath.Join(cacheDir, "tmp", "db.lck"), []byte("db-sentinel"), 0o600)
	cacheWriteFile(t, filepath.Join(cacheDir, "tmp", "unknown.tmp"), []byte("unknown-tmp"), 0o600)

	quarData := []byte("quarantine-one")
	cacheWriteFile(t, filepath.Join(cacheDir, "quarantine", "q-0123456789ab-1234567890-abcd"), quarData, 0o600)
	cacheWriteFile(t, filepath.Join(cacheDir, "quarantine", "keep-q"), []byte("keep-quarantine"), 0o600)

	snapshot := cacheSearchSnapshotBytes(t, []aur.Package{{
		ID: 1, Name: "cachedpkg", PackageBase: "cachedpkg", Version: "1-1", Description: cacheCachedDesc,
	}})
	newEntry := cacheSeedNewEntry(t, cacheDir, strings.Repeat("a", 64), snapshot, cacheFixtureTime, cacheFixtureTime, cacheFixtureTime)

	cacheSeedLegacyEntry(t, cacheDir, "legacy-good", "legacy-good", []byte("legacy-good-content"))

	corruptNew := []byte("{bad-new")
	corruptLegacy := []byte("{bad-legacy")
	cacheWriteFile(t, filepath.Join(cacheDir, "entries", "aur-rpc", strings.Repeat("c", 64)+".json"), corruptNew, 0o600)
	cacheWriteFile(t, filepath.Join(cacheDir, "entries", "legacy-bad.json"), corruptLegacy, 0o600)

	orphanData := []byte("orphan-blob-content")
	cacheSeedBlob(t, cacheDir, orphanData)
	protectedData := []byte("protected-blob-content")
	protectedDigest := cacheSeedBlob(t, cacheDir, protectedData)
	cacheWriteStatePin(t, stateV1, protectedDigest)

	cacheWriteFile(t, filepath.Join(b.root, "pacman", "db.lck"), []byte("pacman-db-lock"), 0o600)
	cacheWriteFile(t, filepath.Join(b.root, "pacman", "pkg", "pkg.tar.zst"), []byte("pacman-pkg"), 0o600)

	summary := cachemanage.PruneSummary{
		TempFiles:           2,
		TempBytes:           int64(len(tempData)),
		QuarantineEntries:   1,
		QuarantineBytes:     int64(len(quarData)),
		CorruptEntries:      2,
		CorruptEntryBytes:   int64(len(corruptNew) + len(corruptLegacy)),
		OrphanBlobs:         1,
		OrphanBlobBytes:     int64(len(orphanData)),
		ProtectedBlobs:      1,
		RemainingAUREntries: 1,
		RemainingAURBytes:   newEntry.recordLen + int64(len(snapshot)),
		RemainingAUROverCap: false,
	}
	return &cacheDirtyPruneFixture{b: b, cacheDir: cacheDir, stateV1: stateV1, summary: summary}
}

func cacheReplayRows() []aur.Package {
	return []aur.Package{
		{ID: 2, Name: "alpha", PackageBase: "alpha", Version: "1-1"},
		{ID: 1, Name: "zeta", PackageBase: "zeta", Version: "2-1", Description: "z desc"},
	}
}

func cacheSeedReplayFixture(t *testing.T, b *cacheBinaryEnv, searchTerm, infoTarget string, fetchedAt time.Time) {
	t.Helper()
	cacheDir := cacheCacheDir(b)
	searchSnap := cacheSearchSnapshotBytes(t, cacheReplayRows())
	searchKey, err := aurcache.SearchKey(searchTerm)
	if err != nil {
		t.Fatalf("SearchKey(%q): %v", searchTerm, err)
	}
	cacheSeedNewEntry(t, cacheDir, searchKey, searchSnap, fetchedAt.Add(-time.Hour), fetchedAt, fetchedAt)

	infoSnap := cacheInfoSnapshotBytes(t, []aur.Package{{
		ID: 3, Name: infoTarget, PackageBase: infoTarget, Version: "1-1", Description: "info desc",
	}})
	infoKey, err := aurcache.InfoBatchKey([]string{infoTarget})
	if err != nil {
		t.Fatalf("InfoBatchKey(%q): %v", infoTarget, err)
	}
	cacheSeedNewEntry(t, cacheDir, infoKey, infoSnap, fetchedAt.Add(-time.Hour), fetchedAt, fetchedAt)
}

func cacheAssertReplayFreshness(t *testing.T, raw any, fetchedAt time.Time) {
	t.Helper()
	fresh, ok := raw.([]any)
	if !ok || len(fresh) != 1 {
		t.Fatalf("freshness = %v, want one entry", raw)
	}
	f, ok := fresh[0].(map[string]any)
	if !ok {
		t.Fatalf("freshness entry = %v", fresh[0])
	}
	if f["offline"] != true || f["stale"] != true {
		t.Fatalf("freshness offline/stale = %v/%v, want true/true", f["offline"], f["stale"])
	}
	if f["fetched_at"] != fetchedAt.UTC().Format(time.RFC3339) {
		t.Fatalf("freshness fetched_at = %v, want %s", f["fetched_at"], fetchedAt.UTC().Format(time.RFC3339))
	}
	if f["revision"] != nil {
		t.Fatalf("freshness revision = %v, want null", f["revision"])
	}
	age, ok := f["age_seconds"].(float64)
	if !ok || age < 0 {
		t.Fatalf("freshness age_seconds = %v, want non-negative integer", f["age_seconds"])
	}
	src, _ := f["source"].(map[string]any)
	if src["kind"] != "aur" || src["id"] != "aur" {
		t.Fatalf("freshness source = %v", src)
	}
}

// --- E1: help/version/usage surface -----------------------------------------

func TestCacheBinaryE1HelpVersionUsage(t *testing.T) {
	t.Run("help and version forms never load config or cache", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		configDir := filepath.Join(b.root, "config", "pscku")
		cacheWriteFile(t, filepath.Join(configDir, "config.json"),
			[]byte(`{"schema":"pscku.config.v1","token":"`+cacheURLToken+`","secret":"`+secretEnvValue+`",`), 0o600)
		cacheWriteFile(t, filepath.Join(configDir, "sources.json"),
			[]byte(`{"schema":"pscku.sources.v1","secret":"`+secretEnvValue+`",`), 0o600)
		b.setEnv("PSCKU_CONFIG", filepath.Join(b.root, "missing-config.json"))
		b.setEnv("PSCKU_PROFILE", "missing-profile")
		b.setEnv("PSCKU_OFFLINE", "not-a-bool")
		before := snapshotTree(t, b.root)

		jsonHelp := []struct {
			args  []string
			topic string
		}{
			{[]string{"--json", "help"}, "pscku"},
			{[]string{"--json", "help", "cache"}, "cache"},
			{[]string{"--json", "help", "cache", "status"}, "cache.status"},
			{[]string{"--json", "help", "cache.verify"}, "cache.verify"},
			{[]string{"--json", "help", "cache", "prune"}, "cache.prune"},
			{[]string{"--json", "cache", "--help"}, "cache"},
			{[]string{"--json", "cache", "status", "--help"}, "cache.status"},
			{[]string{"--json", "cache", "verify", "-h"}, "cache.verify"},
			{[]string{"--json", "cache", "prune", "--help"}, "cache.prune"},
			{[]string{"--json", "--help", "--bogus"}, "pscku"},
		}
		for _, tc := range jsonHelp {
			code, out, errOut := b.run(tc.args...)
			_, data := requireSuccessEnvelope(t, code, out, errOut, "help")
			if errOut != "" {
				t.Fatalf("%v stderr = %q", tc.args, errOut)
			}
			if len(data) != 2 || data["topic"] != tc.topic {
				t.Fatalf("%v help data = %v, want topic %q", tc.args, data, tc.topic)
			}
			text, _ := data["text"].(string)
			if !strings.Contains(text, "Usage:") || !strings.Contains(text, "pscku") {
				t.Fatalf("%v help text missing Usage/pscku: %q", tc.args, text)
			}
			if tc.topic == "pscku" && !strings.Contains(text, "cache") {
				t.Fatalf("root help text missing cache group: %q", text)
			}
			if tc.topic == "cache" {
				for _, word := range []string{"status", "verify", "prune"} {
					if !strings.Contains(text, word) {
						t.Fatalf("cache group help missing %q: %q", word, text)
					}
				}
			}
			if strings.HasPrefix(tc.topic, "cache.") {
				needle := "pscku " + strings.Replace(tc.topic, ".", " ", 1)
				if !strings.Contains(text, needle) {
					t.Fatalf("%v help text missing %q: %q", tc.args, needle, text)
				}
			}
			cacheAssertNoSecrets(t, out, errOut)
		}

		humanHelp := []struct {
			args   []string
			needle string
		}{
			{[]string{"help"}, "Commands and groups:"},
			{[]string{"help", "cache"}, "pscku cache"},
			{[]string{"help", "cache", "status"}, "pscku cache status"},
			{[]string{"cache", "verify", "--help"}, "pscku cache verify"},
			{[]string{"cache", "prune", "-h"}, "pscku cache prune"},
		}
		for _, tc := range humanHelp {
			code, out, errOut := b.run(tc.args...)
			if code != 0 || errOut != "" || !strings.Contains(out, tc.needle) || !strings.Contains(out, "Usage:") {
				t.Fatalf("human help %v exit=%d out=%q stderr=%q", tc.args, code, out, errOut)
			}
			cacheAssertNoSecrets(t, out, errOut)
		}

		// Version forms: exact human text and JSON data shape at the compiled default.
		for _, tc := range []struct {
			args []string
		}{
			{[]string{"--json", "version"}},
			{[]string{"--json", "--version"}},
			{[]string{"--json", "--config", filepath.Join(b.root, "missing-config.json"), "version"}},
		} {
			code, out, errOut := b.run(tc.args...)
			env, data := requireSuccessEnvelope(t, code, out, errOut, "version")
			if errOut != "" {
				t.Fatalf("%v stderr = %q", tc.args, errOut)
			}
			if len(data) != 2 || data["name"] != "pscku" || data["version"] != "0.4.0" {
				t.Fatalf("%v version data = %v, want pscku/0.4.0", tc.args, data)
			}
			if warnings := env["warnings"].([]any); len(warnings) != 0 {
				t.Fatalf("%v version warnings = %v", tc.args, warnings)
			}
			cacheAssertNoSecrets(t, out, errOut)
		}
		for _, args := range [][]string{
			{"version"},
			{"--version"},
			{"--config", filepath.Join(b.root, "missing-config.json"), "version"},
		} {
			code, out, errOut := b.run(args...)
			if code != 0 || errOut != "" || out != "pscku 0.4.0\n" {
				t.Fatalf("human %v exit=%d out=%q stderr=%q", args, code, out, errOut)
			}
			cacheAssertNoSecrets(t, out, errOut)
		}

		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("help/version modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
		for _, path := range []string{filepath.Join(b.root, "cache"), filepath.Join(b.root, "state")} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("help/version created %s: %v", path, err)
			}
		}
	})

	t.Run("usage errors missing subcommand unknown forms bare non-TTY", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		before := snapshotTree(t, b.root)

		code, out, errOut := b.run("--json", "cache")
		env, details := requireErrorEnvelope(t, code, out, errOut, 2, "usage.missing_argument", "cache")
		if env["data"] != nil || len(details) != 2 || details["command"] != "cache" {
			t.Fatalf("missing cache subcommand details = %v", details)
		}
		code, out, errOut = b.run("cache")
		requireHumanError(t, code, out, errOut, 2, "usage.missing_argument")
		if !strings.Contains(errOut, "hint:") {
			t.Fatalf("missing cache subcommand human stderr missing hint: %q", errOut)
		}

		code, out, errOut = b.run("--json", "cache", "bogus")
		env, details = requireErrorEnvelope(t, code, out, errOut, 2, "usage.unknown_command", nil)
		if env["data"] != nil || details["command"] != "cache.bogus" {
			t.Fatalf("unknown cache subcommand details = %v", details)
		}
		code, out, errOut = b.run("cache", "bogus")
		requireHumanError(t, code, out, errOut, 2, "usage.unknown_command")

		code, out, errOut = b.run("--json", "cache", "status", "--bogus")
		env, details = requireErrorEnvelope(t, code, out, errOut, 2, "usage.unknown_flag", "cache.status")
		if env["data"] != nil || details["option"] != "--bogus" {
			t.Fatalf("unknown cache flag details = %v", details)
		}
		code, out, errOut = b.run("cache", "status", "--bogus")
		requireHumanError(t, code, out, errOut, 2, "usage.unknown_flag")

		code, out, errOut = b.run("--json", "--version", "--bogus")
		env, details = requireErrorEnvelope(t, code, out, errOut, 2, "usage.unknown_flag", nil)
		if env["data"] != nil || details["option"] != "--bogus" {
			t.Fatalf("version unknown flag details = %v", details)
		}

		code, out, errOut = b.run("--json")
		env, _ = requireErrorEnvelope(t, code, out, errOut, 2, "usage.no_command", nil)
		if env["data"] != nil {
			t.Fatalf("bare --json command data = %v", env["data"])
		}
		code, out, errOut = b.run()
		requireHumanError(t, code, out, errOut, 2, "usage.no_command")

		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("usage errors modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
	})

	t.Run("rejected cache flags exit 2 without config or cache access", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		// Malformed config in paths that must never be read by cache.*.
		configDir := filepath.Join(b.root, "config", "pscku")
		cacheWriteFile(t, filepath.Join(configDir, "config.json"),
			[]byte(`{"schema":"pscku.config.v1","secret":"`+cacheURLToken+`",`), 0o600)
		cacheWriteFile(t, filepath.Join(configDir, "sources.json"),
			[]byte(`{"schema":"pscku.sources.v1","secret":"`+cacheURLToken+`",`), 0o600)
		b.setEnv("PSCKU_CONFIG", filepath.Join(b.root, "missing-config.json"))
		b.setEnv("PSCKU_PROFILE", "missing-profile")
		b.setEnv("PSCKU_OFFLINE", "not-a-bool")
		before := snapshotTree(t, b.root)

		cases := []struct {
			args   []string
			cmd    string
			option string
		}{
			{[]string{"--json", "cache", "status", "--offline"}, "cache.status", "--offline"},
			{[]string{"--json", "cache", "verify", "--offline"}, "cache.verify", "--offline"},
			{[]string{"--json", "cache", "prune", "--offline"}, "cache.prune", "--offline"},
			{[]string{"--json", "cache", "prune", "--yes"}, "cache.prune", "--yes"},
			{[]string{"--json", "cache", "status", "--yes"}, "cache.status", "--yes"},
			{[]string{"--json", "cache", "prune", "--config", "/nonexistent"}, "cache.prune", "--config"},
			{[]string{"--json", "cache", "verify", "--no-config"}, "cache.verify", "--no-config"},
			{[]string{"--json", "cache", "prune", "--profile", "work"}, "cache.prune", "--profile"},
			{[]string{"--json", "cache", "status", "--root", "/tmp"}, "cache.status", "--root"},
			{[]string{"--json", "cache", "status", "--source", "official"}, "cache.status", "--source"},
			{[]string{"--json", "cache", "status", "--dry-run"}, "cache.status", "--dry-run"},
			{[]string{"--json", "cache", "verify", "--dry-run"}, "cache.verify", "--dry-run"},
			{[]string{"--json", "cache", "status", "--kind", "pacman-repo"}, "cache.status", "--kind"},
			{[]string{"--json", "cache", "prune", "--plan-digest", "sha256:" + strings.Repeat("0", 64)}, "cache.prune", "--plan-digest"},
		}
		for _, tc := range cases {
			code, out, errOut := b.run(tc.args...)
			env, details := requireErrorEnvelope(t, code, out, errOut, 2, "usage.unsupported_flag", tc.cmd)
			if env["data"] != nil || len(details) != 3 ||
				details["command"] != tc.cmd || details["option"] != tc.option || details["argument_index"] == nil {
				t.Fatalf("%v unsupported details = %v", tc.args, details)
			}
			if strings.Contains(out+errOut, cacheURLToken) || strings.Contains(out+errOut, "config.") {
				t.Fatalf("%v read/leaked config: stdout=%q stderr=%q", tc.args, out, errOut)
			}
			cacheAssertNoSecrets(t, out, errOut)
		}
		for _, args := range [][]string{
			{"cache", "status", "--offline"},
			{"cache", "prune", "--yes"},
			{"cache", "verify", "--config", "/nonexistent"},
		} {
			code, out, errOut := b.run(args...)
			requireHumanError(t, code, out, errOut, 2, "usage.unsupported_flag")
			cacheAssertNoSecrets(t, out, errOut)
		}
		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("rejected cache flags modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
		for _, path := range []string{filepath.Join(b.root, "cache"), filepath.Join(b.root, "state")} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("rejected cache flags created %s: %v", path, err)
			}
		}
	})
}

// --- E2: read-only cache status/verify/prune dry-run ------------------------

func TestCacheBinaryE2LifecycleReadOnly(t *testing.T) {
	t.Run("absent cache exact JSON and human zero-write", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		before := snapshotTree(t, b.root)
		zeroSummary := cachemanage.PruneSummary{}

		code, out, errOut := b.run("--json", "--no-input", "cache", "status")
		env, data := requireSuccessEnvelope(t, code, out, errOut, "cache.status")
		if errOut != "" || len(data) != 8 || data["exists"] != false || data["truncated"] != false ||
			data["scanned_entries"] != float64(0) || data["scan_limit"] != float64(10000) ||
			data["total_files"] != float64(0) || data["total_bytes"] != float64(0) {
			t.Fatalf("absent status data = %v stderr=%q", data, errOut)
		}
		classes := data["classes"].(map[string]any)
		if len(classes) != 1 {
			t.Fatalf("status classes = %v", classes)
		}
		class := classes["aur_rpc"].(map[string]any)
		for _, key := range []string{"entries", "entry_bytes", "valid_entries", "invalid_entries",
			"referenced_blobs", "referenced_blob_bytes", "missing_blobs", "total_bytes"} {
			if class[key] != float64(0) {
				t.Fatalf("absent class[%s] = %v", key, class[key])
			}
		}
		if class["cap_bytes"] != float64(268435456) || class["max_entry_bytes"] != float64(8388608) || class["over_cap"] != false {
			t.Fatalf("absent class constants = %v", class)
		}
		areas := data["areas"].(map[string]any)
		for _, name := range []string{"blobs", "entries", "tmp", "quarantine", "locks", "other"} {
			area := areas[name].(map[string]any)
			if area["files"] != float64(0) || area["bytes"] != float64(0) {
				t.Fatalf("absent area %s = %v", name, area)
			}
		}
		if warnings := env["warnings"].([]any); len(warnings) != 0 {
			t.Fatalf("absent status warnings = %v", warnings)
		}
		code, out, errOut = b.run("--no-input", "cache", "status")
		if code != 0 || out != "No pscku cache found.\n" || errOut != "" {
			t.Fatalf("absent human status exit=%d out=%q stderr=%q", code, out, errOut)
		}

		code, out, errOut = b.run("--json", "--no-input", "cache", "verify")
		_, data = requireSuccessEnvelope(t, code, out, errOut, "cache.verify")
		if errOut != "" || len(data) != 6 || data["exists"] != false || data["verified"] != true ||
			data["checked_entries"] != float64(0) || data["checked_blobs"] != float64(0) ||
			data["checked_bytes"] != float64(0) || data["scanned_entries"] != float64(0) {
			t.Fatalf("absent verify data = %v stderr=%q", data, errOut)
		}
		code, out, errOut = b.run("--no-input", "cache", "verify")
		if code != 0 || out != "No pscku cache found.\n" || errOut != "" {
			t.Fatalf("absent human verify exit=%d out=%q stderr=%q", code, out, errOut)
		}

		code, out, errOut = b.run("--json", "--no-input", "cache", "prune", "--dry-run")
		_, data = requireSuccessEnvelope(t, code, out, errOut, "cache.prune")
		if errOut != "" || len(data) != 3 || data["dry_run"] != true || data["exists"] != false {
			t.Fatalf("absent dry-run data = %v stderr=%q", data, errOut)
		}
		cacheAssertSummaryMap(t, data["summary"], zeroSummary)
		code, out, errOut = b.run("--no-input", "cache", "prune", "--dry-run")
		wantHuman := cacheExpectedPruneResultHuman(true, false, zeroSummary)
		if code != 0 || out != wantHuman || errOut != "" {
			t.Fatalf("absent human dry-run exit=%d out=%q want=%q stderr=%q", code, out, wantHuman, errOut)
		}

		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("absent cache commands modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
		for _, path := range []string{filepath.Join(b.root, "cache"), filepath.Join(b.root, "state")} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("absent cache commands created %s: %v", path, err)
			}
		}
	})

	t.Run("valid new and legacy fixture status verify prune dry-run exact and zero-write", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		cacheDir, content, a, bb, legacy := cacheCleanFixture(t, b)
		blobLen := int64(len(content))
		entriesBytes := a.recordLen + bb.recordLen + legacy.recordLen
		classEntryBytes := a.recordLen + bb.recordLen
		before := snapshotTree(t, b.root)

		// status JSON
		code, out, errOut := b.run("--json", "cache", "status")
		_, data := requireSuccessEnvelope(t, code, out, errOut, "cache.status")
		if errOut != "" || len(data) != 8 || data["exists"] != true || data["truncated"] != false ||
			data["scanned_entries"] != float64(9) || data["scan_limit"] != float64(10000) ||
			data["total_files"] != float64(4) || data["total_bytes"] != float64(entriesBytes+blobLen) {
			t.Fatalf("status data = %v stderr=%q", data, errOut)
		}
		class := data["classes"].(map[string]any)["aur_rpc"].(map[string]any)
		if len(class) != 11 || class["entries"] != float64(2) || class["valid_entries"] != float64(2) ||
			class["invalid_entries"] != float64(0) || class["entry_bytes"] != float64(classEntryBytes) ||
			class["referenced_blobs"] != float64(1) || class["referenced_blob_bytes"] != float64(blobLen) ||
			class["missing_blobs"] != float64(0) || class["total_bytes"] != float64(classEntryBytes+blobLen) ||
			class["cap_bytes"] != float64(268435456) || class["max_entry_bytes"] != float64(8388608) ||
			class["over_cap"] != false {
			t.Fatalf("status class = %v", class)
		}
		areas := data["areas"].(map[string]any)
		entriesArea := areas["entries"].(map[string]any)
		blobsArea := areas["blobs"].(map[string]any)
		if entriesArea["files"] != float64(3) || entriesArea["bytes"] != float64(entriesBytes) ||
			blobsArea["files"] != float64(1) || blobsArea["bytes"] != float64(blobLen) {
			t.Fatalf("status areas = %v", areas)
		}
		for _, name := range []string{"tmp", "quarantine", "locks", "other"} {
			area := areas[name].(map[string]any)
			if area["files"] != float64(0) || area["bytes"] != float64(0) {
				t.Fatalf("status area %s = %v", name, area)
			}
		}
		code, out, errOut = b.run("cache", "status")
		wantStatusHuman := fmt.Sprintf(
			"Cache: present (truncated=false, scanned_entries=9, scan_limit=10000)\n"+
				"Total: 4 files, %d bytes\n"+
				"AUR RPC: entries=2 valid_entries=2 invalid_entries=0 entry_bytes=%d referenced_blobs=1 referenced_blob_bytes=%d missing_blobs=0 total_bytes=%d cap_bytes=268435456 max_entry_bytes=8388608 over_cap=false\n"+
				"Areas: blobs=1 files/%d bytes entries=3 files/%d bytes tmp=0 files/0 bytes quarantine=0 files/0 bytes locks=0 files/0 bytes other=0 files/0 bytes\n",
			entriesBytes+blobLen, classEntryBytes, blobLen, classEntryBytes+blobLen, blobLen, entriesBytes)
		if code != 0 || out != wantStatusHuman || errOut != "" {
			t.Fatalf("human status exit=%d out=%q want=%q stderr=%q", code, out, wantStatusHuman, errOut)
		}
		if strings.Contains(out+errOut, cacheCachedDesc) || strings.Contains(out+errOut, "cached-desc") {
			t.Fatalf("status leaked cached content: %s%s", out, errOut)
		}

		// verify JSON/human
		code, out, errOut = b.run("--json", "cache", "verify")
		_, data = requireSuccessEnvelope(t, code, out, errOut, "cache.verify")
		if errOut != "" || len(data) != 6 || data["exists"] != true || data["verified"] != true ||
			data["checked_entries"] != float64(3) || data["checked_blobs"] != float64(1) ||
			data["checked_bytes"] != float64(blobLen) || data["scanned_entries"] != float64(9) {
			t.Fatalf("verify data = %v stderr=%q", data, errOut)
		}
		code, out, errOut = b.run("cache", "verify")
		wantVerifyHuman := fmt.Sprintf("Cache verification passed: entries=3 blobs=1 bytes=%d scanned_entries=9.\n", blobLen)
		if code != 0 || out != wantVerifyHuman || errOut != "" {
			t.Fatalf("human verify exit=%d out=%q want=%q stderr=%q", code, out, wantVerifyHuman, errOut)
		}

		// prune dry-run JSON/human
		wantSummary := cachemanage.PruneSummary{
			RemainingAUREntries: 2,
			RemainingAURBytes:   a.recordLen + bb.recordLen + blobLen,
		}
		code, out, errOut = b.run("--json", "cache", "prune", "--dry-run")
		_, data = requireSuccessEnvelope(t, code, out, errOut, "cache.prune")
		if errOut != "" || len(data) != 3 || data["dry_run"] != true || data["exists"] != true {
			t.Fatalf("dry-run data = %v stderr=%q", data, errOut)
		}
		cacheAssertSummaryMap(t, data["summary"], wantSummary)
		code, out, errOut = b.run("cache", "prune", "--dry-run")
		wantDryHuman := cacheExpectedPruneResultHuman(true, true, wantSummary)
		if code != 0 || out != wantDryHuman || errOut != "" {
			t.Fatalf("human dry-run exit=%d out=%q want=%q stderr=%q", code, out, wantDryHuman, errOut)
		}
		if strings.Contains(out+errOut, cacheCachedDesc) || strings.Contains(out+errOut, "cached-desc") {
			t.Fatalf("prune dry-run leaked cached content: %s%s", out, errOut)
		}

		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("read-only cache commands modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
		for _, rel := range []string{".lock", "locks", "tmp", "quarantine"} {
			if _, err := os.Lstat(filepath.Join(cacheDir, rel)); !os.IsNotExist(err) {
				t.Fatalf("read-only cache command created %s: %v", rel, err)
			}
		}
	})

	t.Run("dirty prune dry-run previews removals exact and zero-write", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		fx := cacheBuildDirtyPruneFixture(t, b)
		before := snapshotTree(t, b.root)

		code, out, errOut := b.run("--json", "cache", "prune", "--dry-run")
		_, data := requireSuccessEnvelope(t, code, out, errOut, "cache.prune")
		if errOut != "" || len(data) != 3 || data["dry_run"] != true || data["exists"] != true {
			t.Fatalf("dirty dry-run data = %v stderr=%q", data, errOut)
		}
		cacheAssertSummaryMap(t, data["summary"], fx.summary)
		code, out, errOut = b.run("cache", "prune", "--dry-run")
		wantHuman := cacheExpectedPruneResultHuman(true, true, fx.summary)
		if code != 0 || out != wantHuman || errOut != "" {
			t.Fatalf("dirty human dry-run exit=%d out=%q want=%q stderr=%q", code, out, wantHuman, errOut)
		}
		if strings.Contains(out+errOut, cacheCachedDesc) || strings.Contains(out+errOut, "cached-desc") {
			t.Fatalf("dirty dry-run leaked cached content: %s%s", out, errOut)
		}
		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("dirty prune dry-run modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
	})

	t.Run("corrupt cache verify findings status and dry-run", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		cacheDir := cacheCacheDir(b)
		key := strings.Repeat("d", 64)
		corrupt := []byte("{bad-entry")
		cacheWriteFile(t, filepath.Join(cacheDir, "entries", "aur-rpc", key+".json"), corrupt, 0o600)
		before := snapshotTree(t, b.root)

		code, out, errOut := b.run("--json", "cache", "status")
		_, data := requireSuccessEnvelope(t, code, out, errOut, "cache.status")
		if data["exists"] != true || data["scanned_entries"] != float64(3) ||
			data["total_files"] != float64(1) || data["total_bytes"] != float64(len(corrupt)) {
			t.Fatalf("corrupt status data = %v stderr=%q", data, errOut)
		}
		class := data["classes"].(map[string]any)["aur_rpc"].(map[string]any)
		if class["entries"] != float64(1) || class["valid_entries"] != float64(0) ||
			class["invalid_entries"] != float64(1) || class["entry_bytes"] != float64(0) ||
			class["referenced_blobs"] != float64(0) || class["missing_blobs"] != float64(0) {
			t.Fatalf("corrupt status class = %v", class)
		}

		code, out, errOut = b.run("--json", "cache", "verify")
		env, details := requireErrorEnvelope(t, code, out, errOut, 1, "cache.corrupt", "cache.verify")
		if env["data"] != nil || len(details) != 8 ||
			details["incomplete_scan"] != false || details["scanned_entries"] != float64(3) ||
			details["scan_limit"] != float64(10000) || details["checked_entries"] != float64(1) ||
			details["checked_blobs"] != float64(0) || details["checked_bytes"] != float64(0) ||
			details["findings_truncated"] != false {
			t.Fatalf("corrupt verify details = %v", details)
		}
		findings := details["findings"].([]any)
		if len(findings) != 1 {
			t.Fatalf("corrupt verify findings = %v", findings)
		}
		finding := findings[0].(map[string]any)
		if finding["code"] != "entry_invalid_json" || finding["path"] != "entries/aur-rpc/"+key+".json" ||
			finding["message"] != "entry record is not valid JSON" {
			t.Fatalf("corrupt verify finding = %v", finding)
		}
		if _, hasDigest := finding["digest"]; hasDigest {
			t.Fatalf("entry finding unexpectedly included digest: %v", finding)
		}
		code, out, errOut = b.run("cache", "verify")
		requireHumanError(t, code, out, errOut, 1, "cache.corrupt")
		if strings.Contains(out+errOut, cacheCachedDesc) || strings.Contains(out+errOut, "bad-entry") {
			t.Fatalf("corrupt verify leaked content: %s%s", out, errOut)
		}

		code, out, errOut = b.run("--json", "cache", "prune", "--dry-run")
		_, data = requireSuccessEnvelope(t, code, out, errOut, "cache.prune")
		cacheAssertSummaryMap(t, data["summary"], cachemanage.PruneSummary{
			CorruptEntries:    1,
			CorruptEntryBytes: int64(len(corrupt)),
		})

		// Digest mismatch fixture yields the documented finding shape.
		b2 := newCacheBinaryEnv(t, "success")
		cacheDir2 := cacheCacheDir(b2)
		expected := cacheDigest([]byte("expected-content"))
		actual := []byte("different-bytes")
		cacheWriteFile(t, filepath.Join(cacheDir2, filepath.FromSlash(cacheBlobRel(expected))), actual, 0o400)
		before2 := snapshotTree(t, b2.root)
		code, out, errOut = b2.run("--json", "cache", "verify")
		env, details = requireErrorEnvelope(t, code, out, errOut, 1, "cache.corrupt", "cache.verify")
		if details["checked_entries"] != float64(0) || details["checked_blobs"] != float64(1) ||
			details["checked_bytes"] != float64(len(actual)) || details["scanned_entries"] != float64(4) {
			t.Fatalf("digest mismatch details = %v", details)
		}
		finding = details["findings"].([]any)[0].(map[string]any)
		if finding["code"] != "blob_digest_mismatch" || finding["path"] != cacheBlobRel(expected) ||
			finding["digest"] != expected {
			t.Fatalf("digest mismatch finding = %v", finding)
		}
		b2.assertNoShimCalls()
		b2.assertNoNetworkAttempts()
		if after := snapshotTree(t, b2.root); !equalStrings(before2, after) {
			t.Fatalf("digest mismatch verify modified filesystem:\nbefore=%v\nafter=%v", before2, after)
		}

		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("corrupt cache read-only commands modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
		_ = cacheDir
	})

	t.Run("unsafe cache root maps environment.permission zero-write", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		cacheDir := cacheCacheDir(b)
		cacheMkdirPrivate(t, filepath.Join(cacheDir, "entries"))
		if err := os.Chmod(cacheDir, 0o755); err != nil {
			t.Fatalf("chmod unsafe cache root: %v", err)
		}
		before := snapshotTree(t, b.root)
		for _, tc := range []struct {
			args []string
			cmd  string
		}{
			{[]string{"--json", "cache", "status"}, "cache.status"},
			{[]string{"--json", "cache", "verify"}, "cache.verify"},
			{[]string{"--json", "cache", "prune", "--dry-run"}, "cache.prune"},
		} {
			code, out, errOut := b.run(tc.args...)
			env, details := requireErrorEnvelope(t, code, out, errOut, 3, "environment.permission", tc.cmd)
			if env["data"] != nil || len(details) != 2 || details["operation"] != tc.cmd || details["reason"] != "unsafe_cache_root" {
				t.Fatalf("%v unsafe details = %v", tc.args, details)
			}
			if strings.Contains(out+errOut, cacheDir) {
				t.Fatalf("%v leaked cache path: %s%s", tc.args, out, errOut)
			}
			cacheAssertNoSecrets(t, out, errOut)
		}
		for _, args := range [][]string{
			{"cache", "status"},
			{"cache", "verify"},
			{"cache", "prune", "--dry-run"},
		} {
			code, out, errOut := b.run(args...)
			requireHumanError(t, code, out, errOut, 3, "environment.permission")
			if strings.Contains(out+errOut, cacheDir) {
				t.Fatalf("%v leaked cache path: %s%s", args, out, errOut)
			}
		}
		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("unsafe cache commands modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
	})
}

// --- E3: real prune consent gate in built binary ----------------------------

func TestCacheBinaryE3PruneConsentGate(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"non-tty", []string{"--json", "cache", "prune"}},
		{"no-input flag", []string{"--json", "--no-input", "cache", "prune"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newCacheBinaryEnv(t, "success")
			fx := cacheBuildDirtyPruneFixture(t, b)
			before := snapshotTree(t, b.root)
			res := b.runWithStdin(b.hostile, "y\n", tc.args...)
			env, details := requireErrorEnvelope(t, res.code, res.stdout, res.stderr, 5, "consent.required", "cache.prune")
			if env["data"] != nil || len(details) != 2 || details["operation"] != "cache.prune" || details["reason"] != "stdin_not_tty" {
				t.Fatalf("%s consent details = %v", tc.name, details)
			}
			if res.stdinLeftover != "y\n" {
				t.Fatalf("%s consumed stdin despite consent gate: leftover=%q", tc.name, res.stdinLeftover)
			}
			if strings.Contains(res.stdout, "pscku cache prune plan") || strings.Contains(res.stderr, "pscku cache prune plan") ||
				strings.Contains(res.stdout, "Prune pscku cache") || strings.Contains(res.stderr, "Prune pscku cache") {
				t.Fatalf("%s printed preview/prompt before gate: stdout=%q stderr=%q", tc.name, res.stdout, res.stderr)
			}
			if !strings.Contains(res.stderr, "hint:") {
				t.Fatalf("%s stderr missing hint: %q", tc.name, res.stderr)
			}
			cacheAssertNoSecrets(t, res.stdout, res.stderr, cacheCachedDesc)
			if strings.Contains(res.stdout+res.stderr, cacheCachedDesc) {
				t.Fatalf("%s leaked cached description", tc.name)
			}
			b.assertNoShimCalls()
			b.assertNoNetworkAttempts()
			if after := snapshotTree(t, b.root); !equalStrings(before, after) {
				t.Fatalf("%s modified filesystem:\nbefore=%v\nafter=%v", tc.name, before, after)
			}
			for _, rel := range []string{"tmp/pscku-tmp-" + strings.Repeat("a", 32), "quarantine/q-0123456789ab-1234567890-abcd"} {
				if _, err := os.Lstat(filepath.Join(fx.cacheDir, filepath.FromSlash(rel))); err != nil {
					t.Fatalf("%s removed planned %s: %v", tc.name, rel, err)
				}
			}
		})
	}

	t.Run("human non-tty keeps stdout empty and no prompt", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		cacheBuildDirtyPruneFixture(t, b)
		before := snapshotTree(t, b.root)
		res := b.runWithStdin(b.hostile, "y\n", "cache", "prune")
		requireHumanError(t, res.code, res.stdout, res.stderr, 5, "consent.required")
		if res.stdinLeftover != "y\n" {
			t.Fatalf("human prune consumed stdin despite consent gate: leftover=%q", res.stdinLeftover)
		}
		if strings.Contains(res.stdout+res.stderr, "pscku cache prune plan") || strings.Contains(res.stdout+res.stderr, "Prune pscku cache") {
			t.Fatalf("human prune printed preview/prompt before gate: stdout=%q stderr=%q", res.stdout, res.stderr)
		}
		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("human non-tty prune modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
	})
}

// --- E4: built-binary offline AUR replay/miss -------------------------------

func TestCacheBinaryE4OfflineAURReplayAndMiss(t *testing.T) {
	const searchTerm = "questterm"
	const infoTarget = "alpha"

	t.Run("valid canonical fixture replay JSON human explicit and global", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		fetchedAt := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
		cacheSeedReplayFixture(t, b, searchTerm, infoTarget, fetchedAt)
		before := snapshotTree(t, b.root)

		code, out, errOut := b.run("--json", "--offline", "aur", "search", searchTerm)
		_, data := requireSuccessEnvelope(t, code, out, errOut, "aur.search")
		if errOut != "" {
			t.Fatalf("offline aur search stderr = %q", errOut)
		}
		items := data["items"].([]any)
		if len(items) != 2 {
			t.Fatalf("offline aur search items = %v", items)
		}
		alpha := items[0].(map[string]any)
		zeta := items[1].(map[string]any)
		if alpha["name"] != "alpha" || alpha["version"] != "1-1" || alpha["arch"] != "unknown" ||
			alpha["description"] != nil || alpha["source"].(map[string]any)["kind"] != "aur" ||
			alpha["source"].(map[string]any)["id"] != "aur" {
			t.Fatalf("offline aur search alpha = %v", alpha)
		}
		if zeta["name"] != "zeta" || zeta["version"] != "2-1" || zeta["arch"] != "unknown" || zeta["description"] != "z desc" {
			t.Fatalf("offline aur search zeta = %v", zeta)
		}
		cacheAssertReplayFreshness(t, data["freshness"], fetchedAt)

		code, out, errOut = b.run("--json", "--offline", "aur", "info", infoTarget)
		_, data = requireSuccessEnvelope(t, code, out, errOut, "aur.info")
		items = data["items"].([]any)
		if len(items) != 1 {
			t.Fatalf("offline aur info items = %v", items)
		}
		inf := items[0].(map[string]any)
		if inf["name"] != "alpha" || inf["version"] != "1-1" || inf["arch"] != "unknown" ||
			inf["description"] != "info desc" || inf["installed"] != false || inf["installed_version"] != nil ||
			inf["source"].(map[string]any)["kind"] != "aur" {
			t.Fatalf("offline aur info item = %v", inf)
		}
		cacheAssertReplayFreshness(t, data["freshness"], fetchedAt)

		// Explicit global --source aur replay uses the same canonical entries.
		code, out, errOut = b.run("--json", "--offline", "--source", "aur", "search", searchTerm)
		_, data = requireSuccessEnvelope(t, code, out, errOut, "search")
		items = data["items"].([]any)
		if len(items) != 2 || items[0].(map[string]any)["name"] != "alpha" || items[1].(map[string]any)["name"] != "zeta" {
			t.Fatalf("explicit aur search items = %v", items)
		}
		cacheAssertReplayFreshness(t, data["freshness"], fetchedAt)
		code, out, errOut = b.run("--json", "--offline", "--source", "aur", "info", infoTarget)
		_, data = requireSuccessEnvelope(t, code, out, errOut, "info")
		items = data["items"].([]any)
		if len(items) != 1 || items[0].(map[string]any)["name"] != "alpha" || items[0].(map[string]any)["installed"] != false {
			t.Fatalf("explicit aur info items = %v", items)
		}
		cacheAssertReplayFreshness(t, data["freshness"], fetchedAt)

		// Human replay table/note on stdout only.
		code, out, errOut = b.run("--offline", "aur", "search", searchTerm)
		wantNote := "AUR freshness: offline=true stale=true fetched_at=" + fetchedAt.UTC().Format(time.RFC3339) + " revision=null age_seconds="
		if code != 0 || errOut != "" || !strings.Contains(out, "alpha") || !strings.Contains(out, "zeta") || !strings.Contains(out, wantNote) {
			t.Fatalf("human offline aur search exit=%d out=%q stderr=%q", code, out, errOut)
		}
		if strings.Contains(out, searchTerm) {
			t.Fatalf("human offline replay echoed raw search term: %q", out)
		}
		code, out, errOut = b.run("--offline", "aur", "info", infoTarget)
		if code != 0 || errOut != "" || !strings.Contains(out, "alpha") || !strings.Contains(out, wantNote) {
			t.Fatalf("human offline aur info exit=%d out=%q stderr=%q", code, out, errOut)
		}

		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("offline AUR replay modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
		cacheAssertNoSecrets(t, out, errOut)
	})

	t.Run("empty cache misses fail closed offline exact details and no raw terms", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		before := snapshotTree(t, b.root)
		for _, tc := range []struct {
			args []string
			cmd  string
			op   string
			raw  string
		}{
			{[]string{"--json", "--offline", "aur", "search", "secretturm"}, "aur.search", "aur.search", "secretturm"},
			{[]string{"--json", "--offline", "aur", "info", "secretpkg"}, "aur.info", "aur.info", "secretpkg"},
			{[]string{"--json", "--offline", "--source", "aur", "search", "secretturm"}, "search", "aur.search", "secretturm"},
			{[]string{"--json", "--offline", "--source", "aur", "info", "secretpkg"}, "info", "aur.info", "secretpkg"},
		} {
			code, out, errOut := b.run(tc.args...)
			env, details := requireErrorEnvelope(t, code, out, errOut, 3, "offline.metadata_unavailable", tc.cmd)
			if env["data"] != nil || len(details) != 2 || details["operation"] != tc.op || details["offline"] != true {
				t.Fatalf("%v offline miss details = %v", tc.args, details)
			}
			if strings.Contains(out+errOut, tc.raw) {
				t.Fatalf("%v leaked raw term/target %q: stdout=%q stderr=%q", tc.args, tc.raw, out, errOut)
			}
			cacheAssertNoSecrets(t, out, errOut)
		}
		code, out, errOut := b.run("--offline", "aur", "search", "secretturm")
		requireHumanError(t, code, out, errOut, 3, "offline.metadata_unavailable")
		if strings.Contains(out+errOut, "secretturm") {
			t.Fatalf("human offline miss leaked term: %q", out+errOut)
		}
		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("offline AUR miss modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
		for _, path := range []string{filepath.Join(b.root, "cache"), filepath.Join(b.root, "state")} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("offline AUR miss created %s: %v", path, err)
			}
		}
	})

	t.Run("corrupt entry and blob fail offline metadata_unavailable zero-write", func(t *testing.T) {
		// Corrupt entry JSON.
		b := newCacheBinaryEnv(t, "success")
		fetchedAt := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
		cacheSeedReplayFixture(t, b, searchTerm, infoTarget, fetchedAt)
		searchKey, err := aurcache.SearchKey(searchTerm)
		if err != nil {
			t.Fatalf("SearchKey: %v", err)
		}
		cacheWriteFile(t, filepath.Join(cacheCacheDir(b), "entries", "aur-rpc", searchKey+".json"), []byte("{bad-entry"), 0o600)
		before := snapshotTree(t, b.root)
		code, out, errOut := b.run("--json", "--offline", "aur", "search", searchTerm)
		_, details := requireErrorEnvelope(t, code, out, errOut, 3, "offline.metadata_unavailable", "aur.search")
		if len(details) != 2 || details["operation"] != "aur.search" || details["offline"] != true {
			t.Fatalf("corrupt entry offline details = %v", details)
		}
		if strings.Contains(out+errOut, searchTerm) {
			t.Fatalf("corrupt entry error leaked term: stdout=%q stderr=%q", out, errOut)
		}
		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("corrupt entry offline read modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}

		// Tampered blob content with a digest mismatch.
		b2 := newCacheBinaryEnv(t, "success")
		cacheSeedReplayFixture(t, b2, searchTerm, infoTarget, fetchedAt)
		infoKey, err := aurcache.InfoBatchKey([]string{infoTarget})
		if err != nil {
			t.Fatalf("InfoBatchKey: %v", err)
		}
		record, err := os.ReadFile(filepath.Join(cacheCacheDir(b2), "entries", "aur-rpc", infoKey+".json"))
		if err != nil {
			t.Fatalf("read info entry: %v", err)
		}
		entry, err := cacheentry.ParseNewEntry(record, cacheentry.KindAURRPC, infoKey)
		if err != nil {
			t.Fatalf("parse info entry: %v", err)
		}
		blobPath := filepath.Join(cacheCacheDir(b2), filepath.FromSlash(cacheBlobRel(entry.Digest)))
		cacheWriteFile(t, blobPath, []byte("tampered-blob-bytes"), 0o400)
		before2 := snapshotTree(t, b2.root)
		code, out, errOut = b2.run("--json", "--offline", "aur", "info", infoTarget)
		_, details = requireErrorEnvelope(t, code, out, errOut, 3, "offline.metadata_unavailable", "aur.info")
		if len(details) != 2 || details["operation"] != "aur.info" || details["offline"] != true {
			t.Fatalf("corrupt blob offline details = %v", details)
		}
		b2.assertNoShimCalls()
		b2.assertNoNetworkAttempts()
		if after := snapshotTree(t, b2.root); !equalStrings(before2, after) {
			t.Fatalf("corrupt blob offline read modified filesystem:\nbefore=%v\nafter=%v", before2, after)
		}
	})

	t.Run("unsafe cache layout maps environment.permission zero-write", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		fetchedAt := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
		cacheSeedReplayFixture(t, b, searchTerm, infoTarget, fetchedAt)
		unsafeDir := filepath.Join(b.root, "cache", "pscku", "v1")
		if err := os.Chmod(unsafeDir, 0o755); err != nil {
			t.Fatalf("chmod cache root unsafe: %v", err)
		}
		before := snapshotTree(t, b.root)
		code, out, errOut := b.run("--json", "--offline", "aur", "search", searchTerm)
		env, details := requireErrorEnvelope(t, code, out, errOut, 3, "environment.permission", "aur.search")
		if env["data"] != nil || len(details) != 2 || details["operation"] != "aur.search" || details["reason"] == "" {
			t.Fatalf("unsafe cache offline details = %v", details)
		}
		if strings.Contains(out+errOut, cacheCacheDir(b)) || strings.Contains(out+errOut, searchTerm) {
			t.Fatalf("unsafe layout leaked path/term: stdout=%q stderr=%q", out, errOut)
		}
		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("unsafe cache offline read modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
	})

	t.Run("offline review and build remain source.unavailable with fixture present", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		fetchedAt := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
		cacheSeedReplayFixture(t, b, searchTerm, infoTarget, fetchedAt)
		before := snapshotTree(t, b.root)

		code, out, errOut := b.run("--json", "--offline", "aur", "review", "foo")
		_, details := requireErrorEnvelope(t, code, out, errOut, 3, "source.unavailable", "aur.review")
		if len(details) != 3 || details["operation"] != "aur.review" || details["pkgbase"] != "foo" || details["offline"] != true {
			t.Fatalf("offline review details = %v", details)
		}
		code, out, errOut = b.run("--json", "--offline", "aur", "build", "foo")
		_, details = requireErrorEnvelope(t, code, out, errOut, 3, "source.unavailable", "aur.build")
		if len(details) != 3 || details["operation"] != "aur.build" || details["pkgbase"] != "foo" || details["offline"] != true {
			t.Fatalf("offline build details = %v", details)
		}
		code, out, errOut = b.run("--offline", "aur", "review", "foo")
		requireHumanError(t, code, out, errOut, 3, "source.unavailable")
		code, out, errOut = b.run("--offline", "aur", "build", "foo")
		requireHumanError(t, code, out, errOut, 3, "source.unavailable")

		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("offline review/build modified filesystem:\nbefore=%v\nafter=%v", before, after)
		}
	})
}

// --- E5: built-binary secret/no-shim/isolation hygiene and v0.2 journeys ----

func TestCacheBinaryE5HygieneAndRegression(t *testing.T) {
	t.Run("hostile cwd config tmp proxy sentinels redacted and zero-write", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		// Hostile config and TMPDIR content that must never be read, written,
		// or echoed by cache commands or --no-config offline AUR commands.
		cacheWriteFile(t, filepath.Join(b.hostile, "pscku", "config.json"),
			[]byte(`{"schema":"pscku.config.v1","token":"`+cacheURLToken+`","secret":"`+secretEnvValue+`",`), 0o600)
		cacheWriteFile(t, filepath.Join(b.hostile, "pscku", "sources.json"),
			[]byte(`{"schema":"pscku.sources.v1","secret":"`+secretEnvValue+`",`), 0o600)
		cacheWriteFile(t, filepath.Join(b.hostile, ".config", "pscku", "config.json"),
			[]byte(`{"secret":"`+cacheURLToken+`"`), 0o600)
		cacheWriteFile(t, filepath.Join(b.hostile, "config.json"),
			[]byte(`{"secret":"`+secretEnvValue+`"`), 0o600)
		cacheWriteFile(t, filepath.Join(b.tmpDir, "sentinel"), []byte("tmpdir-sentinel\n"), 0o600)
		configDir := filepath.Join(b.root, "config", "pscku")
		cacheWriteFile(t, filepath.Join(configDir, "config.json"),
			[]byte(`{"schema":"pscku.config.v1","token":"`+cacheURLToken+`",`), 0o600)
		b.setEnv("PSCKU_CONFIG", filepath.Join(b.hostile, "pscku", "config.json"))
		b.setEnv("PSCKU_PROFILE", "missing-profile")
		b.setEnv("PSCKU_OFFLINE", "not-a-bool")

		fx := cacheBuildDirtyPruneFixture(t, b)
		fetchedAt := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
		const replayTerm = "privacyterm"
		cacheSeedReplayFixture(t, b, replayTerm, "alpha", fetchedAt)
		before := snapshotTree(t, b.root)

		// cache status JSON (skips malformed config/env and redacts cached description)
		code, out, errOut := b.runAt(b.hostile, "--json", "cache", "status")
		env, data := requireSuccessEnvelope(t, code, out, errOut, "cache.status")
		if errOut != "" || data["exists"] != true {
			t.Fatalf("hostile status data = %v stderr=%q", data, errOut)
		}
		cacheAssertNoSecrets(t, out, errOut, cacheCachedDesc)
		if strings.Contains(out+errOut, cacheCachedDesc) || strings.Contains(out+errOut, "cached-desc") {
			t.Fatalf("hostile status leaked cached description")
		}
		if warnings := env["warnings"].([]any); len(warnings) != 0 {
			t.Fatalf("hostile status warnings = %v", warnings)
		}

		// cache verify JSON (expected corrupt findings, bounded relative paths only)
		code, out, errOut = b.runAt(b.hostile, "--json", "cache", "verify")
		env, details := requireErrorEnvelope(t, code, out, errOut, 1, "cache.corrupt", "cache.verify")
		cacheAssertNoSecrets(t, out, errOut, cacheCachedDesc)
		if strings.Contains(out+errOut, cacheCachedDesc) || strings.Contains(out+errOut, fx.cacheDir) {
			t.Fatalf("hostile verify leaked cached content or absolute path: stdout=%q stderr=%q", out, errOut)
		}
		if len(details["findings"].([]any)) == 0 {
			t.Fatalf("hostile verify expected findings, got %v", details)
		}
		if !strings.HasPrefix(errOut, "pscku: error: ") || strings.Contains(errOut, `"schema"`) {
			t.Fatalf("hostile verify stderr separation failed: %q", errOut)
		}

		// cache prune --dry-run JSON skips config and redacts content.
		code, out, errOut = b.runAt(b.hostile, "--json", "cache", "prune", "--dry-run")
		_, data = requireSuccessEnvelope(t, code, out, errOut, "cache.prune")
		if data["dry_run"] != true || data["exists"] != true {
			t.Fatalf("hostile dry-run data = %v", data)
		}
		cacheAssertNoSecrets(t, out, errOut, cacheCachedDesc)
		if strings.Contains(out+errOut, cacheCachedDesc) || strings.Contains(out+errOut, "cached-desc") {
			t.Fatalf("hostile dry-run leaked cached description")
		}

		// Human cache status stays on stdout; no diagnostics on stderr.
		code, out, errOut = b.runAt(b.hostile, "cache", "status")
		if code != 0 || errOut != "" || !strings.Contains(out, "Cache: present") {
			t.Fatalf("hostile human status exit=%d out=%q stderr=%q", code, out, errOut)
		}
		cacheAssertNoSecrets(t, out, errOut, cacheCachedDesc)

		// Real prune non-TTY consent gate leaves stdin untouched and never
		// prints preview/prompt or cached content.
		res := b.runWithStdin(b.hostile, "y\n", "--json", "cache", "prune")
		env, details = requireErrorEnvelope(t, res.code, res.stdout, res.stderr, 5, "consent.required", "cache.prune")
		if env["data"] != nil || len(details) != 2 || details["operation"] != "cache.prune" || details["reason"] != "stdin_not_tty" {
			t.Fatalf("hostile prune details = %v", details)
		}
		if res.stdinLeftover != "y\n" {
			t.Fatalf("hostile prune consumed stdin: leftover=%q", res.stdinLeftover)
		}
		if strings.Contains(res.stdout+res.stderr, "pscku cache prune plan") || strings.Contains(res.stdout+res.stderr, "Prune pscku cache") {
			t.Fatalf("hostile prune printed preview/prompt: stdout=%q stderr=%q", res.stdout, res.stderr)
		}
		cacheAssertNoSecrets(t, res.stdout, res.stderr, cacheCachedDesc)
		if strings.Contains(res.stdout+res.stderr, cacheCachedDesc) || strings.Contains(res.stdout+res.stderr, "cached-desc") {
			t.Fatalf("hostile prune leaked cached description")
		}

		// AUR metadata still validates PSCKU_OFFLINE even with --no-config, so
		// switch the hostile value to a valid one after proving cache commands
		// skipped it entirely.
		b.setEnv("PSCKU_OFFLINE", "true")

		// Offline AUR replay with --no-config succeeds from hostile cwd, emits
		// exactly one JSON envelope on stdout, and leaks no env/URL/cache secrets.
		code, out, errOut = b.runAt(b.hostile, "--json", "--no-config", "--offline", "aur", "search", replayTerm)
		_, data = requireSuccessEnvelope(t, code, out, errOut, "aur.search")
		if errOut != "" {
			t.Fatalf("hostile offline replay stderr = %q", errOut)
		}
		if got := data["items"].([]any); len(got) != 2 || got[0].(map[string]any)["name"] != "alpha" || got[1].(map[string]any)["name"] != "zeta" {
			t.Fatalf("hostile offline replay items = %v", got)
		}
		cacheAssertReplayFreshness(t, data["freshness"], fetchedAt)
		cacheAssertNoSecrets(t, out, errOut, cacheCachedDesc)
		if strings.Contains(out+errOut, replayTerm) || strings.Contains(out+errOut, cacheCachedDesc) {
			t.Fatalf("hostile offline replay leaked raw term or unrelated cached description: stdout=%q stderr=%q", out, errOut)
		}
		if strings.Contains(out, "pscku: error:") || strings.Contains(out, "pscku: warning:") {
			t.Fatalf("hostile offline replay stdout contains human diagnostics: %q", out)
		}

		// Offline AUR miss from hostile cwd fails closed without raw term/target
		// and with human diagnostics only on stderr.
		code, out, errOut = b.runAt(b.hostile, "--json", "--no-config", "--offline", "aur", "search", "misssentinelterm")
		_, details = requireErrorEnvelope(t, code, out, errOut, 3, "offline.metadata_unavailable", "aur.search")
		if len(details) != 2 || details["operation"] != "aur.search" || details["offline"] != true {
			t.Fatalf("hostile offline miss details = %v", details)
		}
		if strings.Contains(out+errOut, "misssentinelterm") ||
			strings.Contains(errOut, `"schema"`) || strings.HasPrefix(out, "pscku: error:") {
			t.Fatalf("hostile offline miss stream/redaction failure: stdout=%q stderr=%q", out, errOut)
		}
		cacheAssertNoSecrets(t, out, errOut, cacheCachedDesc)

		// Human offline miss keeps stdout empty.
		code, out, errOut = b.runAt(b.hostile, "--no-config", "--offline", "aur", "search", "misssentinelterm")
		requireHumanError(t, code, out, errOut, 3, "offline.metadata_unavailable")
		if strings.Contains(out+errOut, "misssentinelterm") {
			t.Fatalf("hostile human offline miss leaked term: %q", out+errOut)
		}
		cacheAssertNoSecrets(t, out, errOut, cacheCachedDesc)

		b.assertNoShimCalls()
		b.assertNoNetworkAttempts()
		if after := snapshotTree(t, b.root); !equalStrings(before, after) {
			t.Fatalf("hostile hygiene commands modified filesystem (cwd/TMPDIR/XDG must be unchanged):\nbefore=%v\nafter=%v", before, after)
		}
	})

	t.Run("existing v0.2 CLI journeys unchanged on clean isolated binary env", func(t *testing.T) {
		b := newCacheBinaryEnv(t, "success")
		beforeProtected := cacheSnapshotProtected(t, b)

		code, out, errOut := b.run("--json", "version")
		_, data := requireSuccessEnvelope(t, code, out, errOut, "version")
		if data["name"] != "pscku" || data["version"] != "0.4.0" || errOut != "" {
			t.Fatalf("v0.2 journey version data = %v stderr=%q", data, errOut)
		}
		code, out, errOut = b.run("--json", "help")
		_, data = requireSuccessEnvelope(t, code, out, errOut, "help")
		if data["topic"] != "pscku" || !strings.Contains(data["text"].(string), "cache") || errOut != "" {
			t.Fatalf("v0.2 journey help data = %v stderr=%q", data, errOut)
		}
		code, out, errOut = b.run("--json", "source", "list")
		_, data = requireSuccessEnvelope(t, code, out, errOut, "source.list")
		if got := data["sources"].([]any); len(got) != 0 || errOut != "" {
			t.Fatalf("v0.2 journey source list = %v stderr=%q", got, errOut)
		}

		// Official search via the pacman shim only; no cache/state creation.
		code, out, errOut = b.run("--json", "--no-config", "--source", "official", "search", "app")
		_, data = requireSuccessEnvelope(t, code, out, errOut, "search")
		if errOut != "" {
			t.Fatalf("v0.2 journey official search stderr = %q", errOut)
		}
		items := data["items"].([]any)
		if len(items) != 1 || items[0].(map[string]any)["name"] != "app" || items[0].(map[string]any)["source"].(map[string]any)["id"] != "core" {
			t.Fatalf("v0.2 journey official search items = %v", items)
		}
		calls := b.shimCalls()
		if len(calls) != 1 || calls[0].tool != "pacman" || !equalStrings(calls[0].args, []string{"-Ss", "--color", "never", "--", "app"}) {
			t.Fatalf("v0.2 journey official search shim calls = %+v", calls)
		}
		_ = os.Remove(b.logPath)

		// Existing auto offline search warning behavior with an empty AUR cache.
		code, out, errOut = b.run("--json", "--no-config", "--offline", "search", "app")
		env, data := requireSuccessEnvelope(t, code, out, errOut, "search")
		warnings := env["warnings"].([]any)
		if len(warnings) != 1 || warnings[0].(map[string]any)["code"] != "source.unavailable" {
			t.Fatalf("v0.2 journey auto offline warnings = %v", warnings)
		}
		if got := data["items"].([]any); len(got) != 1 || got[0].(map[string]any)["name"] != "app" {
			t.Fatalf("v0.2 journey auto offline items = %v", got)
		}
		if !strings.HasPrefix(errOut, "pscku: warning: ") || strings.Contains(errOut, "pscku: error:") {
			t.Fatalf("v0.2 journey auto offline stderr = %q", errOut)
		}
		calls = b.shimCalls()
		if len(calls) != 1 || calls[0].tool != "pacman" || !equalStrings(calls[0].args, []string{"-Ss", "--color", "never", "--", "app"}) {
			t.Fatalf("v0.2 journey auto offline shim calls = %+v", calls)
		}
		cacheAssertNoSecrets(t, out, errOut)

		// Only the pacman shim was invoked; no other tools.
		for _, c := range b.shimCalls() {
			if c.tool != "pacman" {
				t.Fatalf("v0.2 journey invoked unexpected tool %q: %v", c.tool, c.args)
			}
		}
		b.assertNoNetworkAttempts()
		if afterProtected := cacheSnapshotProtected(t, b); !equalStrings(beforeProtected, afterProtected) {
			t.Fatalf("v0.2 journeys wrote outside shim log:\nbefore=%v\nafter=%v", beforeProtected, afterProtected)
		}
	})
}

func cacheSnapshotProtected(t *testing.T, b *cacheBinaryEnv) []string {
	t.Helper()
	var out []string
	for _, path := range []string{
		b.home,
		b.tmpDir,
		b.hostile,
		filepath.Join(b.root, "config"),
		filepath.Join(b.root, "state"),
		filepath.Join(b.root, "cache"),
	} {
		rel, err := filepath.Rel(b.root, path)
		if err != nil {
			t.Fatalf("relative %s: %v", path, err)
		}
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			out = append(out, rel+"|<absent>")
			continue
		} else if err != nil {
			t.Fatalf("lstat %s: %v", path, err)
		}
		for _, entry := range snapshotTree(t, path) {
			out = append(out, rel+"::"+entry)
		}
	}
	return out
}

// Compile-time guard that test-only fixture encoders remain wired to the
// production packages rather than hand-assembled snapshot bytes.
var (
	_ = cacheentry.SchemaEntryV1
	_ = aurcache.OpSearch
	_ = cachemanage.PruneSummary{}
)
