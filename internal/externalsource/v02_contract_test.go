//go:build linux

package externalsource

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"pscku/internal/cache"
	"pscku/internal/external"
	"pscku/internal/httpsfetch"
	"pscku/internal/sigverify"
)

const (
	v02ContractFingerprint        = "0123456789ABCDEF0123456789ABCDEF01234567"
	v02ContractFingerprintSecond  = "89ABCDEF0123456789ABCDEF0123456789ABCDEF"
	v02ContractPackageSHA         = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	v02ContractManifestURL        = "https://example.invalid/feed/manifest.json"
	v02ContractSignatureURL       = v02ContractManifestURL + ".sig"
	v02ContractRingBytes          = "v02-contract-managed-public-ring"
	v02ContractGeneratedAtRFC3339 = "2026-12-20T00:00:00Z"
)

var (
	v02ContractTime0 = time.Date(2026, 12, 21, 1, 2, 3, 0, time.UTC)
	v02ContractTime1 = time.Date(2026, 12, 21, 1, 2, 4, 0, time.UTC)
	v02ContractTime2 = time.Date(2026, 12, 21, 1, 2, 5, 0, time.UTC)
)

func v02ContractLimits() external.Limits {
	return external.Limits{
		ManifestBytes:   1 << 20,
		SignatureBytes:  64 << 10,
		MaxPackages:     1024,
		MaxPackageBytes: 1 << 30,
	}
}

func v02ContractManifestBytes(revision int64, manifestName, pkgVersion string) []byte {
	if pkgVersion == "" {
		pkgVersion = "1.0-1"
	}
	filename := fmt.Sprintf("example-cli-%s-x86_64.pkg.tar.zst", pkgVersion)
	return []byte(fmt.Sprintf(
		`{"schema":"pscku.manifest.v1","name":%q,"revision":%d,"generated_at":%q,"packages":[{"name":"example-cli","version":%q,"arch":"x86_64","filename":%q,"url":%q,"sha256":%q,"size":1234}]}`,
		manifestName, revision, v02ContractGeneratedAtRFC3339, pkgVersion, filename, "packages/"+filename, v02ContractPackageSHA,
	))
}

func v02ContractWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func v02ContractReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func v02ContractAssertMissing(t *testing.T, label, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s: expected %s to be absent, lstat err=%v", label, path, err)
	}
}

func v02ContractAssertNoStateTemps(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		t.Fatalf("read state dir %s: %v", dir, err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".pscku-state-") {
			t.Fatalf("leftover state temp file %s in %s", entry.Name(), dir)
		}
	}
}

func v02ContractAssertNoQuarantineEntries(t *testing.T, cacheRoot string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(cacheRoot, "quarantine"))
	if err != nil {
		t.Fatalf("read quarantine dir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("unexpected quarantine entries: %v", entries)
	}
}

func v02ContractCodeDiag(t *testing.T, err error, wantCode, wantDiag string) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("error = nil, want code %q", wantCode)
	}
	if got := CodeOf(err); got != wantCode {
		t.Fatalf("CodeOf(err) = %q, want %q (err=%v)", got, wantCode, err)
	}
	if got := DiagnosticOf(err); got != wantDiag {
		t.Fatalf("DiagnosticOf(err) = %q, want %q (err=%v)", got, wantDiag, err)
	}
	ee, ok := AsError(err)
	if !ok || ee == nil {
		t.Fatalf("error %v is not a typed *Error", err)
	}
	return ee
}

type v02ContractClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *v02ContractClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *v02ContractClock) v02ContractSet(t time.Time) {
	c.mu.Lock()
	c.now = t
	c.mu.Unlock()
}

type v02ContractFetchCall struct {
	URL      string
	MaxBytes int64
}

type v02ContractFetcher struct {
	mu    sync.Mutex
	calls []v02ContractFetchCall
	fn    func(ctx context.Context, url string, maxBytes int64) ([]byte, error)
}

func (f *v02ContractFetcher) Fetch(ctx context.Context, url string, maxBytes int64) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, v02ContractFetchCall{URL: url, MaxBytes: maxBytes})
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, url, maxBytes)
	}
	return nil, errors.New("v02Contract: unexpected fetch")
}

func (f *v02ContractFetcher) v02ContractSetFn(fn func(context.Context, string, int64) ([]byte, error)) {
	f.mu.Lock()
	f.fn = fn
	f.mu.Unlock()
}

func (f *v02ContractFetcher) v02ContractCalls() []v02ContractFetchCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]v02ContractFetchCall(nil), f.calls...)
}

func (f *v02ContractFetcher) v02ContractArtifacts(manifest, sig []byte) {
	f.v02ContractSetFn(func(_ context.Context, url string, _ int64) ([]byte, error) {
		switch url {
		case v02ContractManifestURL:
			return append([]byte(nil), manifest...), nil
		case v02ContractSignatureURL:
			return append([]byte(nil), sig...), nil
		default:
			return nil, errors.New("v02Contract: unexpected fetch URL")
		}
	})
}

type v02ContractLocalCall struct {
	Root     string
	Name     string
	MaxBytes int64
}

type v02ContractLocal struct {
	mu    sync.Mutex
	calls []v02ContractLocalCall
	fn    func(ctx context.Context, root, name string, maxBytes int64) ([]byte, error)
}

func (l *v02ContractLocal) ReadFile(ctx context.Context, root, name string, maxBytes int64) ([]byte, error) {
	l.mu.Lock()
	l.calls = append(l.calls, v02ContractLocalCall{Root: root, Name: name, MaxBytes: maxBytes})
	fn := l.fn
	l.mu.Unlock()
	if fn != nil {
		return fn(ctx, root, name, maxBytes)
	}
	return nil, errors.New("v02Contract: unexpected local read")
}

func (l *v02ContractLocal) v02ContractSetFn(fn func(context.Context, string, string, int64) ([]byte, error)) {
	l.mu.Lock()
	l.fn = fn
	l.mu.Unlock()
}

func (l *v02ContractLocal) v02ContractCalls() []v02ContractLocalCall {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]v02ContractLocalCall(nil), l.calls...)
}

func (l *v02ContractLocal) v02ContractArtifacts(manifest, sig []byte) {
	l.v02ContractSetFn(func(_ context.Context, _, name string, _ int64) ([]byte, error) {
		switch name {
		case "manifest.json":
			return append([]byte(nil), manifest...), nil
		case "manifest.json.sig":
			return append([]byte(nil), sig...), nil
		default:
			return nil, errors.New("v02Contract: unexpected local read name")
		}
	})
}

func v02ContractKeyIDFor(fpr string) string {
	return strings.ToUpper(fpr[len(fpr)-16:])
}

func v02ContractGoodStatus(fpr string) []byte {
	keyID := v02ContractKeyIDFor(fpr)
	valid := fmt.Sprintf("VALIDSIG %s 2023-11-14 1700000000 0 4 0 1 8 00", fpr)
	return []byte(fmt.Sprintf(
		"[GNUPG:] NEWSIG\n"+
			"[GNUPG:] KEY_CONSIDERED %s 0\n"+
			"[GNUPG:] SIG_ID 0123456789ABCDEF 2023-11-14 1700000000\n"+
			"[GNUPG:] GOODSIG %s Test User <test@example.invalid>\n"+
			"[GNUPG:] PUBKEY_ALGO 1\n"+
			"[GNUPG:] HASH_ALGO 8\n"+
			"[GNUPG:] %s\n"+
			"[GNUPG:] TRUST_UNDEFINED 0 pgp\n",
		fpr, keyID, valid,
	))
}

type v02ContractVerifyObservation struct {
	Material       sigverify.VerifyMaterial
	Homedir        string
	RingFile       string
	HomedirMode    os.FileMode
	RingMode       os.FileMode
	RingBytes      []byte
	HomedirEntries []string
	Err            error
}

type v02ContractVerifier struct {
	mu           sync.Mutex
	calls        int
	observations []v02ContractVerifyObservation
	fingerprint  string
	fn           func(ctx context.Context, m sigverify.VerifyMaterial) (sigverify.GPGResult, error)
}

func (v *v02ContractVerifier) VerifyDetached(ctx context.Context, m sigverify.VerifyMaterial) (sigverify.GPGResult, error) {
	v.mu.Lock()
	v.calls++
	obs := v02ContractVerifyObservation{
		Material: sigverify.VerifyMaterial{
			SourceID:          m.SourceID,
			Manifest:          append([]byte(nil), m.Manifest...),
			Signature:         append([]byte(nil), m.Signature...),
			KeyringRoot:       m.KeyringRoot,
			KeyringFile:       m.KeyringFile,
			MaxManifestBytes:  m.MaxManifestBytes,
			MaxSignatureBytes: m.MaxSignatureBytes,
		},
		Homedir:  m.KeyringRoot,
		RingFile: m.KeyringFile,
	}
	if info, err := os.Lstat(m.KeyringRoot); err == nil {
		obs.HomedirMode = info.Mode().Perm()
	} else {
		obs.Err = err
	}
	if info, err := os.Lstat(m.KeyringFile); err == nil {
		obs.RingMode = info.Mode().Perm()
	} else if obs.Err == nil {
		obs.Err = err
	}
	if data, err := os.ReadFile(m.KeyringFile); err == nil {
		obs.RingBytes = data
	} else if obs.Err == nil {
		obs.Err = err
	}
	if entries, err := os.ReadDir(m.KeyringRoot); err == nil {
		for _, entry := range entries {
			obs.HomedirEntries = append(obs.HomedirEntries, entry.Name())
		}
		sort.Strings(obs.HomedirEntries)
	} else if obs.Err == nil {
		obs.Err = err
	}
	v.observations = append(v.observations, obs)
	fn := v.fn
	fpr := v.fingerprint
	v.mu.Unlock()
	if fn != nil {
		return fn(ctx, m)
	}
	if fpr == "" {
		fpr = v02ContractFingerprint
	}
	return sigverify.GPGResult{ExitCode: 0, Status: v02ContractGoodStatus(fpr)}, nil
}

func (v *v02ContractVerifier) v02ContractSetFn(fn func(ctx context.Context, m sigverify.VerifyMaterial) (sigverify.GPGResult, error)) {
	v.mu.Lock()
	v.fn = fn
	v.mu.Unlock()
}

func (v *v02ContractVerifier) v02ContractCalls() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.calls
}

func (v *v02ContractVerifier) v02ContractObservations() []v02ContractVerifyObservation {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]v02ContractVerifyObservation(nil), v.observations...)
}

func (v *v02ContractVerifier) v02ContractLastObservation() v02ContractVerifyObservation {
	obs := v.v02ContractObservations()
	if len(obs) == 0 {
		return v02ContractVerifyObservation{}
	}
	return obs[len(obs)-1]
}

func v02ContractAssertTempKeyringsCleaned(t *testing.T, verifier *v02ContractVerifier) {
	t.Helper()
	for i, obs := range verifier.v02ContractObservations() {
		if obs.Homedir == "" {
			continue
		}
		if _, err := os.Lstat(obs.Homedir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("observation %d isolated homedir %s still exists after Load: %v", i, obs.Homedir, err)
		}
	}
}

type v02ContractHarness struct {
	t          *testing.T
	base       string
	stateDir   string
	keyringDir string
	ringPath   string
	cacheRoot  string
	source     Source
	fetcher    *v02ContractFetcher
	local      *v02ContractLocal
	verifier   *v02ContractVerifier
	clock      *v02ContractClock
}

func v02ContractNewHarness(t *testing.T, location string) *v02ContractHarness {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(base, "state", "sources")
	keyringDir := filepath.Join(base, "state", "keyrings", "example")
	for _, dir := range []string{stateDir, keyringDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatalf("chmod %s: %v", dir, err)
		}
	}
	ringPath := filepath.Join(keyringDir, "pubring.kbx")
	v02ContractWriteFile(t, ringPath, []byte(v02ContractRingBytes), 0o600)
	if location == "" {
		location = v02ContractManifestURL
	}
	return &v02ContractHarness{
		t:          t,
		base:       base,
		stateDir:   stateDir,
		keyringDir: keyringDir,
		ringPath:   ringPath,
		cacheRoot:  filepath.Join(base, "cache"),
		source: Source{
			ID:             "example",
			Location:       location,
			Fingerprints:   []string{v02ContractFingerprint, v02ContractFingerprintSecond},
			AllowedOrigins: []string{"https://cdn.example.net"},
			Limits:         v02ContractLimits(),
			StatePath:      filepath.Join(stateDir, "example.json"),
			KeyringDir:     keyringDir,
		},
		fetcher:  &v02ContractFetcher{},
		local:    &v02ContractLocal{},
		verifier: &v02ContractVerifier{},
		clock:    &v02ContractClock{now: v02ContractTime0},
	}
}

func (h *v02ContractHarness) v02ContractService(mutate func(*Options)) *Service {
	h.t.Helper()
	opts := Options{
		Fetcher:   h.fetcher,
		Local:     h.local,
		Verifier:  h.verifier,
		CacheRoot: h.cacheRoot,
		Now:       h.clock.Now,
	}
	if mutate != nil {
		mutate(&opts)
	}
	svc, err := New(opts)
	if err != nil {
		h.t.Fatalf("New: %v", err)
	}
	return svc
}

func (h *v02ContractHarness) v02ContractConfigSHA() string {
	h.t.Helper()
	fp, err := ConfigFingerprint(h.source)
	if err != nil {
		h.t.Fatalf("ConfigFingerprint: %v", err)
	}
	return fp
}

func (h *v02ContractHarness) v02ContractBlobPath(digest string) string {
	return filepath.Join(h.cacheRoot, "blobs", "sha256", digest[:2], digest[2:])
}

func (h *v02ContractHarness) v02ContractSeedCommitted(manifest, sig []byte, fetched, verified time.Time) *State {
	h.t.Helper()
	c, err := cache.Open(h.cacheRoot, cache.Config{MaxBlobSize: 16 << 20})
	if err != nil {
		h.t.Fatalf("cache.Open: %v", err)
	}
	defer func() { _ = c.Close() }()
	manifestDigest := sha256Hex(manifest)
	sigDigest := sha256Hex(sig)
	if _, err := c.PutExpect(bytes.NewReader(manifest), manifestDigest, int64(len(manifest))); err != nil {
		h.t.Fatalf("cache manifest put: %v", err)
	}
	if _, err := c.PutExpect(bytes.NewReader(sig), sigDigest, int64(len(sig))); err != nil {
		h.t.Fatalf("cache signature put: %v", err)
	}
	parsed, err := external.Parse(manifest, h.source.Limits)
	if err != nil {
		h.t.Fatalf("external.Parse: %v", err)
	}
	state := &State{
		Schema:              SchemaStateV1,
		SourceID:            h.source.ID,
		ConfigSHA256:        h.v02ContractConfigSHA(),
		Revision:            parsed.Revision,
		GeneratedAt:         parsed.GeneratedAt,
		FetchedAt:           fetched.UTC().Truncate(time.Second),
		VerifiedAt:          verified.UTC().Truncate(time.Second),
		VerifiedFingerprint: v02ContractFingerprint,
		ManifestBlob:        manifestDigest,
		SignatureBlob:       sigDigest,
		ManifestSize:        int64(len(manifest)),
		SignatureSize:       int64(len(sig)),
	}
	if err := WriteStateAtomic(h.source.StatePath, state); err != nil {
		h.t.Fatalf("WriteStateAtomic: %v", err)
	}
	return state
}

func (h *v02ContractHarness) v02ContractAssertNoOfflineArtifacts(t *testing.T) {
	t.Helper()
	v02ContractAssertNoStateTemps(t, h.stateDir)
	v02ContractAssertMissing(t, "offline lock path", filepath.Join(h.stateDir, "locks"))
	v02ContractAssertMissing(t, "offline lock file", filepath.Join(h.stateDir, "locks", "source-"+h.source.ID+".lock"))
}

type v02ContractTreeEntry struct {
	Mode    os.FileMode
	IsDir   bool
	Symlink string
	Data    string
}

func v02ContractSnapshotTree(t *testing.T, roots ...string) map[string]v02ContractTreeEntry {
	t.Helper()
	out := make(map[string]v02ContractTreeEntry)
	for _, root := range roots {
		if _, err := os.Lstat(root); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				out[root] = v02ContractTreeEntry{Data: "<missing>"}
				continue
			}
			t.Fatalf("lstat %s: %v", root, err)
		}
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			info, err := os.Lstat(path)
			if err != nil {
				return err
			}
			entry := v02ContractTreeEntry{Mode: info.Mode(), IsDir: info.IsDir()}
			if info.Mode()&os.ModeSymlink != 0 {
				target, err := os.Readlink(path)
				if err != nil {
					return err
				}
				entry.Symlink = target
			} else if info.Mode().IsRegular() {
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				entry.Data = string(data)
			}
			out[path] = entry
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
	return out
}

func v02ContractAssertTreesEqual(t *testing.T, label string, before, after map[string]v02ContractTreeEntry) {
	t.Helper()
	if len(before) != len(after) {
		changed := make([]string, 0)
		for p := range before {
			if _, ok := after[p]; !ok {
				changed = append(changed, "removed:"+p)
			}
		}
		for p := range after {
			if _, ok := before[p]; !ok {
				changed = append(changed, "added:"+p)
			}
		}
		sort.Strings(changed)
		t.Fatalf("%s: tree entry count changed before=%d after=%d changes=%v", label, len(before), len(after), changed)
	}
	for path, b := range before {
		a, ok := after[path]
		if !ok {
			t.Fatalf("%s: path %s removed", label, path)
		}
		if a != b {
			t.Fatalf("%s: path %s changed:\n before=%+v\n after=%+v", label, path, b, a)
		}
	}
}

func TestV02ContractOfflineReplayZeroWrites(t *testing.T) {
	t.Run("remote missing state creates nothing", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		h.fetcher.v02ContractSetFn(func(context.Context, string, int64) ([]byte, error) {
			t.Error("offline missing-state load invoked fetcher")
			return nil, errors.New("network forbidden")
		})
		before := v02ContractSnapshotTree(t, h.base)
		_, err := h.v02ContractService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		v02ContractCodeDiag(t, err, CodeOfflineMetadataUnavailable, "")
		if len(h.fetcher.v02ContractCalls()) != 0 {
			t.Fatalf("offline missing-state fetcher calls = %d", len(h.fetcher.v02ContractCalls()))
		}
		if len(h.local.v02ContractCalls()) != 0 {
			t.Fatalf("offline missing-state local calls = %d", len(h.local.v02ContractCalls()))
		}
		v02ContractAssertTreesEqual(t, "offline missing state", before, v02ContractSnapshotTree(t, h.base))
		v02ContractAssertMissing(t, "cache root", h.cacheRoot)
		v02ContractAssertMissing(t, "cache tmp", filepath.Join(h.cacheRoot, "tmp"))
		v02ContractAssertMissing(t, "cache quarantine", filepath.Join(h.cacheRoot, "quarantine"))
		v02ContractAssertMissing(t, "cache locks", filepath.Join(h.cacheRoot, "locks"))
		v02ContractAssertMissing(t, "state file", h.source.StatePath)
		h.v02ContractAssertNoOfflineArtifacts(t)
	})

	t.Run("remote existing state with missing cache root creates nothing", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		manifest := v02ContractManifestBytes(5, "example", "1.0-1")
		h.v02ContractSeedCommitted(manifest, []byte("sig-missing-cache"), v02ContractTime0, v02ContractTime0)
		if err := os.RemoveAll(h.cacheRoot); err != nil {
			t.Fatal(err)
		}
		h.fetcher.v02ContractSetFn(func(context.Context, string, int64) ([]byte, error) {
			t.Error("offline missing-cache load invoked fetcher")
			return nil, errors.New("network forbidden")
		})
		before := v02ContractSnapshotTree(t, h.base)
		_, err := h.v02ContractService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		v02ContractCodeDiag(t, err, CodeOfflineMetadataUnavailable, "")
		if len(h.fetcher.v02ContractCalls()) != 0 || h.verifier.v02ContractCalls() != 0 {
			t.Fatalf("offline missing-cache calls fetch=%d verify=%d", len(h.fetcher.v02ContractCalls()), h.verifier.v02ContractCalls())
		}
		v02ContractAssertTreesEqual(t, "offline missing cache root", before, v02ContractSnapshotTree(t, h.base))
		v02ContractAssertMissing(t, "recreated cache root", h.cacheRoot)
		v02ContractAssertNoStateTemps(t, h.stateDir)
		h.v02ContractAssertNoOfflineArtifacts(t)
	})

	t.Run("remote read-only cache root rejected without writes", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		manifest := v02ContractManifestBytes(5, "example", "1.0-1")
		h.v02ContractSeedCommitted(manifest, []byte("sig-readonly-cache"), v02ContractTime0, v02ContractTime0)
		if err := os.Chmod(h.cacheRoot, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(h.cacheRoot, 0o700) })
		before := v02ContractSnapshotTree(t, h.base)
		_, err := h.v02ContractService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		ee := v02ContractCodeDiag(t, err, CodeVerificationFailed, "")
		if !strings.Contains(ee.Message, "not private") {
			t.Fatalf("unexpected read-only cache error message %q", ee.Message)
		}
		if h.verifier.v02ContractCalls() != 0 {
			t.Fatalf("read-only cache still invoked verifier")
		}
		v02ContractAssertTreesEqual(t, "offline read-only cache root", before, v02ContractSnapshotTree(t, h.base))
		v02ContractAssertNoStateTemps(t, h.stateDir)
		h.v02ContractAssertNoOfflineArtifacts(t)
	})

	t.Run("remote read-only state parent rejected without writes", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		manifest := v02ContractManifestBytes(5, "example", "1.0-1")
		h.v02ContractSeedCommitted(manifest, []byte("sig-readonly-state"), v02ContractTime0, v02ContractTime0)
		if err := os.Chmod(h.stateDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(h.stateDir, 0o700) })
		before := v02ContractSnapshotTree(t, h.base)
		_, err := h.v02ContractService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		v02ContractCodeDiag(t, err, CodeStateCorrupt, DiagnosticStateInsecure)
		if len(h.fetcher.v02ContractCalls()) != 0 || h.verifier.v02ContractCalls() != 0 {
			t.Fatalf("read-only state parent performed I/O fetch=%d verify=%d", len(h.fetcher.v02ContractCalls()), h.verifier.v02ContractCalls())
		}
		v02ContractAssertTreesEqual(t, "offline read-only state parent", before, v02ContractSnapshotTree(t, h.base))
		v02ContractAssertNoStateTemps(t, h.stateDir)
		h.v02ContractAssertNoOfflineArtifacts(t)
	})

	t.Run("local offline missing state and cache creates nothing", func(t *testing.T) {
		h := v02ContractNewHarness(t, filepath.Join(t.TempDir(), "local-source"))
		manifest := v02ContractManifestBytes(3, "example", "1.0-1")
		sig := []byte("local-sig-offline")
		h.local.v02ContractArtifacts(manifest, sig)
		h.fetcher.v02ContractSetFn(func(context.Context, string, int64) ([]byte, error) {
			t.Error("local offline load invoked fetcher")
			return nil, errors.New("network forbidden")
		})
		before := v02ContractSnapshotTree(t, h.base)
		snap, err := h.v02ContractService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		if err != nil {
			t.Fatalf("local offline missing state/cache: %v", err)
		}
		if !snap.Offline || !snap.Stale || snap.StaleReason != StaleReasonOffline || snap.Revision != 3 {
			t.Fatalf("local offline snapshot = %+v", snap)
		}
		v02ContractAssertTreesEqual(t, "local offline missing state/cache", before, v02ContractSnapshotTree(t, h.base))
		v02ContractAssertMissing(t, "cache root", h.cacheRoot)
		v02ContractAssertMissing(t, "cache tmp", filepath.Join(h.cacheRoot, "tmp"))
		v02ContractAssertMissing(t, "cache quarantine", filepath.Join(h.cacheRoot, "quarantine"))
		v02ContractAssertMissing(t, "cache locks", filepath.Join(h.cacheRoot, "locks"))
		v02ContractAssertMissing(t, "state file", h.source.StatePath)
		h.v02ContractAssertNoOfflineArtifacts(t)
		v02ContractAssertTempKeyringsCleaned(t, h.verifier)
	})

	t.Run("local offline ignores unsafe cache path", func(t *testing.T) {
		h := v02ContractNewHarness(t, filepath.Join(t.TempDir(), "local-source"))
		v02ContractWriteFile(t, h.cacheRoot, []byte("not a cache dir"), 0o600)
		manifest := v02ContractManifestBytes(4, "example", "1.0-1")
		h.local.v02ContractArtifacts(manifest, []byte("local-sig-unsafe-cache"))
		before := v02ContractSnapshotTree(t, h.base)
		snap, err := h.v02ContractService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		if err != nil {
			t.Fatalf("local offline with file at cache root: %v", err)
		}
		if !snap.Offline || snap.Revision != 4 || snap.StaleReason != StaleReasonOffline {
			t.Fatalf("local offline snapshot = %+v", snap)
		}
		v02ContractAssertTreesEqual(t, "local offline unsafe cache path", before, v02ContractSnapshotTree(t, h.base))
		got := v02ContractReadFile(t, h.cacheRoot)
		if string(got) != "not a cache dir" {
			t.Fatalf("cache root file modified: %q", got)
		}
		h.v02ContractAssertNoOfflineArtifacts(t)
		v02ContractAssertTempKeyringsCleaned(t, h.verifier)
	})

	t.Run("local offline real reader zero writes", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		localDir := filepath.Join(h.base, "local-source")
		if err := os.Mkdir(localDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(localDir, 0o700); err != nil {
			t.Fatal(err)
		}
		manifest := v02ContractManifestBytes(6, "localmanifest", "2.0-1")
		sig := []byte("local-real-sig")
		v02ContractWriteFile(t, filepath.Join(localDir, "manifest.json"), manifest, 0o600)
		v02ContractWriteFile(t, filepath.Join(localDir, "manifest.json.sig"), sig, 0o600)
		h.source.Location = localDir
		h.source.AllowedOrigins = nil
		h.fetcher.v02ContractSetFn(func(context.Context, string, int64) ([]byte, error) {
			t.Error("local real-reader offline load invoked fetcher")
			return nil, errors.New("network forbidden")
		})
		svc := h.v02ContractService(func(o *Options) {
			o.Local = LocalFilesystem{}
		})
		before := v02ContractSnapshotTree(t, h.base)
		snap, err := svc.Load(context.Background(), Request{Source: h.source, Offline: true})
		if err != nil {
			t.Fatalf("local real-reader offline Load: %v", err)
		}
		if !snap.Offline || !snap.Stale || snap.Revision != 6 || len(snap.Packages) != 1 {
			t.Fatalf("local real-reader snapshot = %+v", snap)
		}
		if snap.ManifestSHA256 != sha256Hex(manifest) || snap.SignatureSHA256 != sha256Hex(sig) {
			t.Fatalf("local real-reader digests mismatch")
		}
		v02ContractAssertTreesEqual(t, "local real-reader offline", before, v02ContractSnapshotTree(t, h.base))
		v02ContractAssertMissing(t, "cache root", h.cacheRoot)
		v02ContractAssertMissing(t, "state file", h.source.StatePath)
		h.v02ContractAssertNoOfflineArtifacts(t)
		v02ContractAssertTempKeyringsCleaned(t, h.verifier)
	})

	t.Run("local offline read-only state parent fails closed without writes", func(t *testing.T) {
		h := v02ContractNewHarness(t, filepath.Join(t.TempDir(), "local-source"))
		h.local.v02ContractArtifacts(v02ContractManifestBytes(2, "example", "1.0-1"), []byte("sig"))
		if err := os.Chmod(h.stateDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(h.stateDir, 0o700) })
		before := v02ContractSnapshotTree(t, h.base)
		_, err := h.v02ContractService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		v02ContractCodeDiag(t, err, CodeStateCorrupt, DiagnosticStateInsecure)
		if len(h.local.v02ContractCalls()) != 0 || len(h.fetcher.v02ContractCalls()) != 0 {
			t.Fatalf("read-only local state parent performed reads local=%d fetch=%d", len(h.local.v02ContractCalls()), len(h.fetcher.v02ContractCalls()))
		}
		v02ContractAssertTreesEqual(t, "local offline read-only state parent", before, v02ContractSnapshotTree(t, h.base))
		v02ContractAssertMissing(t, "cache root", h.cacheRoot)
		v02ContractAssertMissing(t, "state file", h.source.StatePath)
		h.v02ContractAssertNoOfflineArtifacts(t)
	})
}

func TestV02ContractStateCorruptionAndConfigMismatchPreserveBlobs(t *testing.T) {
	manifest := v02ContractManifestBytes(5, "example", "1.0-1")
	sig := []byte("sig-state-preservation")

	t.Run("unknown state field fails closed and preserves blobs", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		h.v02ContractSeedCommitted(manifest, sig, v02ContractTime0, v02ContractTime0)
		stateBytes := v02ContractReadFile(t, h.source.StatePath)
		if len(stateBytes) == 0 || stateBytes[len(stateBytes)-1] != '}' {
			t.Fatalf("encoded state is not an object: %q", stateBytes)
		}
		injected := append([]byte(nil), stateBytes[:len(stateBytes)-1]...)
		injected = append(injected, []byte(`,"unexpected_field":true}`)...)
		v02ContractWriteFile(t, h.source.StatePath, injected, 0o600)
		manifestBlobPath := h.v02ContractBlobPath(sha256Hex(manifest))
		sigBlobPath := h.v02ContractBlobPath(sha256Hex(sig))
		before := v02ContractSnapshotTree(t, h.base)
		_, err := h.v02ContractService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		v02ContractCodeDiag(t, err, CodeStateCorrupt, DiagnosticStateCorrupt)
		v02ContractAssertTreesEqual(t, "unknown state field offline", before, v02ContractSnapshotTree(t, h.base))
		if got := v02ContractReadFile(t, manifestBlobPath); !bytes.Equal(got, manifest) {
			t.Fatalf("manifest blob changed after unknown-field state rejection")
		}
		if got := v02ContractReadFile(t, sigBlobPath); !bytes.Equal(got, sig) {
			t.Fatalf("signature blob changed after unknown-field state rejection")
		}
		v02ContractAssertNoQuarantineEntries(t, h.cacheRoot)
		h.v02ContractAssertNoOfflineArtifacts(t)

		h.fetcher.v02ContractSetFn(func(context.Context, string, int64) ([]byte, error) {
			t.Error("online load fetched despite corrupt state")
			return nil, errors.New("fetch forbidden")
		})
		_, err = h.v02ContractService(nil).Load(context.Background(), Request{Source: h.source})
		v02ContractCodeDiag(t, err, CodeStateCorrupt, DiagnosticStateCorrupt)
		if len(h.fetcher.v02ContractCalls()) != 0 {
			t.Fatalf("corrupt state online load fetched %d times", len(h.fetcher.v02ContractCalls()))
		}
		v02ContractAssertTreesEqual(t, "unknown state field online", before, v02ContractSnapshotTree(t, h.base))
	})

	t.Run("mismatched state source id fails closed and preserves blobs", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		seeded := h.v02ContractSeedCommitted(manifest, sig, v02ContractTime0, v02ContractTime0)
		copyState := *seeded
		copyState.SourceID = "other"
		if err := WriteStateAtomic(h.source.StatePath, &copyState); err != nil {
			t.Fatalf("WriteStateAtomic mismatched id: %v", err)
		}
		before := v02ContractSnapshotTree(t, h.base)
		_, err := h.v02ContractService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		v02ContractCodeDiag(t, err, CodeStateCorrupt, DiagnosticStateCorrupt)
		v02ContractAssertTreesEqual(t, "source id mismatch", before, v02ContractSnapshotTree(t, h.base))
		if got := v02ContractReadFile(t, h.v02ContractBlobPath(sha256Hex(manifest))); !bytes.Equal(got, manifest) {
			t.Fatalf("manifest blob changed after source id mismatch")
		}
		if got := v02ContractReadFile(t, h.v02ContractBlobPath(sha256Hex(sig))); !bytes.Equal(got, sig) {
			t.Fatalf("signature blob changed after source id mismatch")
		}
		h.v02ContractAssertNoOfflineArtifacts(t)
	})

	t.Run("changed source config fails closed and preserves blobs", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		h.v02ContractSeedCommitted(manifest, sig, v02ContractTime0, v02ContractTime0)
		h.source.AllowedOrigins = append(append([]string(nil), h.source.AllowedOrigins...), "https://changed.example")
		before := v02ContractSnapshotTree(t, h.base)
		_, err := h.v02ContractService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		v02ContractCodeDiag(t, err, CodeVerificationFailed, DiagnosticConfigMismatch)
		v02ContractAssertTreesEqual(t, "config mismatch offline", before, v02ContractSnapshotTree(t, h.base))
		if got := v02ContractReadFile(t, h.v02ContractBlobPath(sha256Hex(manifest))); !bytes.Equal(got, manifest) {
			t.Fatalf("manifest blob deleted or changed after config mismatch")
		}
		if got := v02ContractReadFile(t, h.v02ContractBlobPath(sha256Hex(sig))); !bytes.Equal(got, sig) {
			t.Fatalf("signature blob deleted or changed after config mismatch")
		}
		h.fetcher.v02ContractSetFn(func(context.Context, string, int64) ([]byte, error) {
			t.Error("config-mismatch online load fetched")
			return nil, errors.New("fetch forbidden")
		})
		_, err = h.v02ContractService(nil).Load(context.Background(), Request{Source: h.source})
		v02ContractCodeDiag(t, err, CodeVerificationFailed, DiagnosticConfigMismatch)
		if len(h.fetcher.v02ContractCalls()) != 0 {
			t.Fatalf("config mismatch online load fetched %d times", len(h.fetcher.v02ContractCalls()))
		}
		v02ContractAssertTreesEqual(t, "config mismatch online", before, v02ContractSnapshotTree(t, h.base))
	})
}

func v02ContractCorruptBlobSameSize(t *testing.T, path string) []byte {
	t.Helper()
	data := v02ContractReadFile(t, path)
	if len(data) == 0 {
		t.Fatal("cannot corrupt empty blob")
	}
	corrupt := append([]byte(nil), data...)
	corrupt[len(corrupt)-1] ^= 0x01
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, corrupt, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	return corrupt
}

func TestV02ContractCachedBlobIntegrityEdges(t *testing.T) {
	manifest := v02ContractManifestBytes(5, "example", "1.0-1")
	sig := []byte("sig-blob-integrity")
	v02ContractSeed := func(t *testing.T) *v02ContractHarness {
		t.Helper()
		h := v02ContractNewHarness(t, "")
		h.v02ContractSeedCommitted(manifest, sig, v02ContractTime0, v02ContractTime0)
		return h
	}
	v02ContractExpectIntegrityFailure := func(t *testing.T, h *v02ContractHarness, before map[string]v02ContractTreeEntry, msgPart string) {
		t.Helper()
		_, err := h.v02ContractService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		ee := v02ContractCodeDiag(t, err, CodeVerificationFailed, "")
		if msgPart != "" && !strings.Contains(ee.Message, msgPart) {
			t.Fatalf("error message %q does not contain %q", ee.Message, msgPart)
		}
		if ee.Stage != StageVerify {
			t.Fatalf("error stage = %q, want %q", ee.Stage, StageVerify)
		}
		if h.verifier.v02ContractCalls() != 0 {
			t.Fatalf("integrity failure still invoked verifier %d times", h.verifier.v02ContractCalls())
		}
		v02ContractAssertTreesEqual(t, "blob integrity failure", before, v02ContractSnapshotTree(t, h.base))
		v02ContractAssertNoQuarantineEntries(t, h.cacheRoot)
		h.v02ContractAssertNoOfflineArtifacts(t)
	}

	t.Run("hardlinked blob", func(t *testing.T) {
		h := v02ContractSeed(t)
		blobPath := h.v02ContractBlobPath(sha256Hex(manifest))
		linkPath := filepath.Join(filepath.Dir(blobPath), "extra-hardlink")
		if err := os.Link(blobPath, linkPath); err != nil {
			t.Fatalf("hardlink: %v", err)
		}
		before := v02ContractSnapshotTree(t, h.base)
		v02ContractExpectIntegrityFailure(t, h, before, "exactly one link")
		if got := v02ContractReadFile(t, linkPath); !bytes.Equal(got, manifest) {
			t.Fatalf("hardlink content changed")
		}
	})

	t.Run("insecure blob mode", func(t *testing.T) {
		h := v02ContractSeed(t)
		blobPath := h.v02ContractBlobPath(sha256Hex(manifest))
		if err := os.Chmod(blobPath, 0o640); err != nil {
			t.Fatal(err)
		}
		before := v02ContractSnapshotTree(t, h.base)
		v02ContractExpectIntegrityFailure(t, h, before, "permissions are not private")
	})

	t.Run("blob shard directory symlink", func(t *testing.T) {
		h := v02ContractSeed(t)
		digest := sha256Hex(manifest)
		shardDir := filepath.Join(h.cacheRoot, "blobs", "sha256", digest[:2])
		rest := digest[2:]
		outsideDir := filepath.Join(h.base, "outside-shard")
		if err := os.Mkdir(outsideDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(outsideDir, 0o700); err != nil {
			t.Fatal(err)
		}
		v02ContractWriteFile(t, filepath.Join(outsideDir, rest), manifest, 0o400)
		if err := os.RemoveAll(shardDir); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideDir, shardDir); err != nil {
			t.Fatal(err)
		}
		before := v02ContractSnapshotTree(t, h.base)
		v02ContractExpectIntegrityFailure(t, h, before, "directory path is unsafe")
		if got := v02ContractReadFile(t, filepath.Join(outsideDir, rest)); !bytes.Equal(got, manifest) {
			t.Fatalf("outside shard target modified")
		}
	})

	t.Run("cache root symlink", func(t *testing.T) {
		h := v02ContractSeed(t)
		realCache := filepath.Join(h.base, "real-cache")
		if err := os.Rename(h.cacheRoot, realCache); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realCache, h.cacheRoot); err != nil {
			t.Fatal(err)
		}
		before := v02ContractSnapshotTree(t, h.base)
		_, err := h.v02ContractService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		ee := v02ContractCodeDiag(t, err, CodeVerificationFailed, "")
		if !strings.Contains(ee.Message, "source cache path is unsafe") {
			t.Fatalf("unexpected cache-root symlink message %q", ee.Message)
		}
		if h.verifier.v02ContractCalls() != 0 {
			t.Fatalf("cache-root symlink invoked verifier")
		}
		v02ContractAssertTreesEqual(t, "cache root symlink", before, v02ContractSnapshotTree(t, h.base))
		if got := v02ContractReadFile(t, h.v02ContractBlobPath(sha256Hex(manifest))); !bytes.Equal(got, manifest) {
			t.Fatalf("cache root symlink target blob changed")
		}
	})

	t.Run("cache root insecure mode", func(t *testing.T) {
		h := v02ContractSeed(t)
		if err := os.Chmod(h.cacheRoot, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(h.cacheRoot, 0o700) })
		before := v02ContractSnapshotTree(t, h.base)
		v02ContractExpectIntegrityFailure(t, h, before, "source cache root is not private")
	})

	t.Run("blob path is a directory", func(t *testing.T) {
		h := v02ContractSeed(t)
		blobPath := h.v02ContractBlobPath(sha256Hex(manifest))
		if err := os.Remove(blobPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(blobPath, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(blobPath, 0o700); err != nil {
			t.Fatal(err)
		}
		before := v02ContractSnapshotTree(t, h.base)
		v02ContractExpectIntegrityFailure(t, h, before, "not a regular file")
	})

	t.Run("state declared size mismatch", func(t *testing.T) {
		h := v02ContractSeed(t)
		state, found, err := LoadStateReadOnly(context.Background(), h.source.StatePath, h.source.ID)
		if err != nil || !found {
			t.Fatalf("LoadStateReadOnly found=%v err=%v", found, err)
		}
		state.ManifestSize = int64(len(manifest)) + 1
		if err := WriteStateAtomic(h.source.StatePath, state); err != nil {
			t.Fatal(err)
		}
		before := v02ContractSnapshotTree(t, h.base)
		v02ContractExpectIntegrityFailure(t, h, before, "size does not match source state")
		if got := v02ContractReadFile(t, h.v02ContractBlobPath(sha256Hex(manifest))); !bytes.Equal(got, manifest) {
			t.Fatalf("manifest blob modified after declared size mismatch")
		}
	})

	t.Run("corrupt signature blob", func(t *testing.T) {
		h := v02ContractSeed(t)
		corrupt := v02ContractCorruptBlobSameSize(t, h.v02ContractBlobPath(sha256Hex(sig)))
		before := v02ContractSnapshotTree(t, h.base)
		v02ContractExpectIntegrityFailure(t, h, before, "digest mismatch")
		if got := v02ContractReadFile(t, h.v02ContractBlobPath(sha256Hex(sig))); !bytes.Equal(got, corrupt) {
			t.Fatalf("corrupt signature blob was modified or quarantined")
		}
		if got := v02ContractReadFile(t, h.v02ContractBlobPath(sha256Hex(manifest))); !bytes.Equal(got, manifest) {
			t.Fatalf("manifest blob changed when signature blob was corrupt")
		}
	})
}

func TestV02ContractRevisionTransitionsAndTimestampRefresh(t *testing.T) {
	t.Run("online subsecond timestamps truncate and idempotent refresh updates", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		manifest := v02ContractManifestBytes(5, "example", "1.0-1")
		sig1 := []byte("sig-rev5-first")
		h.fetcher.v02ContractArtifacts(manifest, sig1)
		h.clock.v02ContractSet(v02ContractTime0.Add(987654321 * time.Nanosecond))
		svc := h.v02ContractService(nil)
		first, err := svc.Load(context.Background(), Request{Source: h.source})
		if err != nil {
			t.Fatalf("first online Load: %v", err)
		}
		if !first.FetchedAt.Equal(v02ContractTime0) || first.FetchedAt.Nanosecond() != 0 {
			t.Fatalf("first FetchedAt = %v, want truncated %v", first.FetchedAt, v02ContractTime0)
		}
		state1, found, err := LoadStateReadOnly(context.Background(), h.source.StatePath, h.source.ID)
		if err != nil || !found {
			t.Fatalf("state1 found=%v err=%v", found, err)
		}
		if !state1.FetchedAt.Equal(v02ContractTime0) || !state1.VerifiedAt.Equal(v02ContractTime0) ||
			state1.FetchedAt.Nanosecond() != 0 || state1.VerifiedAt.Nanosecond() != 0 {
			t.Fatalf("state1 timestamps not truncated: %+v", state1)
		}

		sig2 := []byte("sig-rev5-resigned")
		h.fetcher.v02ContractArtifacts(manifest, sig2)
		h.clock.v02ContractSet(v02ContractTime1.Add(123456789 * time.Nanosecond))
		second, err := svc.Load(context.Background(), Request{Source: h.source})
		if err != nil {
			t.Fatalf("idempotent online Load: %v", err)
		}
		if second.Revision != 5 || !second.FetchedAt.Equal(v02ContractTime1) || second.FetchedAt.Nanosecond() != 0 {
			t.Fatalf("idempotent snapshot = %+v", second)
		}
		if second.ManifestSHA256 != sha256Hex(manifest) || second.SignatureSHA256 != sha256Hex(sig2) {
			t.Fatalf("idempotent snapshot digests mismatch")
		}
		state2, found, err := LoadStateReadOnly(context.Background(), h.source.StatePath, h.source.ID)
		if err != nil || !found {
			t.Fatalf("state2 found=%v err=%v", found, err)
		}
		if state2.Revision != state1.Revision || state2.ManifestBlob != state1.ManifestBlob ||
			state2.GeneratedAt != state1.GeneratedAt || state2.ManifestSize != state1.ManifestSize {
			t.Fatalf("idempotent refresh changed manifest binding:\n first=%+v\n second=%+v", state1, state2)
		}
		if !state2.FetchedAt.Equal(v02ContractTime1) || !state2.VerifiedAt.Equal(v02ContractTime1) ||
			state2.FetchedAt.Nanosecond() != 0 || state2.VerifiedAt.Nanosecond() != 0 {
			t.Fatalf("state2 timestamps not refreshed/truncated: %+v", state2)
		}
		if state2.SignatureBlob != sha256Hex(sig2) || state2.SignatureSize != int64(len(sig2)) {
			t.Fatalf("state2 signature binding = %+v", state2)
		}
		if got := v02ContractReadFile(t, h.v02ContractBlobPath(sha256Hex(sig1))); !bytes.Equal(got, sig1) {
			t.Fatalf("old signature blob was removed or changed")
		}
		if got := v02ContractReadFile(t, h.v02ContractBlobPath(sha256Hex(sig2))); !bytes.Equal(got, sig2) {
			t.Fatalf("new signature blob mismatch")
		}
		v02ContractAssertNoStateTemps(t, h.stateDir)
	})

	t.Run("local offline idempotent preserves old timestamp and higher revision truncates", func(t *testing.T) {
		h := v02ContractNewHarness(t, filepath.Join(t.TempDir(), "local-source"))
		manifest5 := v02ContractManifestBytes(5, "example", "1.0-1")
		sig5 := []byte("sig-local-5")
		sig5Alt := []byte("sig-local-5-alternate")
		h.v02ContractSeedCommitted(manifest5, sig5, v02ContractTime0, v02ContractTime0)
		h.local.v02ContractArtifacts(manifest5, sig5Alt)
		h.clock.v02ContractSet(v02ContractTime1.Add(456789123 * time.Nanosecond))
		before := v02ContractSnapshotTree(t, h.base)
		snap, err := h.v02ContractService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		if err != nil {
			t.Fatalf("local idempotent offline Load: %v", err)
		}
		if !snap.Offline || !snap.Stale || snap.StaleReason != StaleReasonOffline || snap.Revision != 5 {
			t.Fatalf("local idempotent snapshot = %+v", snap)
		}
		if !snap.FetchedAt.Equal(v02ContractTime0) {
			t.Fatalf("local idempotent FetchedAt = %v, want preserved %v", snap.FetchedAt, v02ContractTime0)
		}
		if snap.ManifestSHA256 != sha256Hex(manifest5) || snap.SignatureSHA256 != sha256Hex(sig5Alt) {
			t.Fatalf("local idempotent digests mismatch")
		}
		v02ContractAssertTreesEqual(t, "local idempotent offline", before, v02ContractSnapshotTree(t, h.base))
		v02ContractAssertTempKeyringsCleaned(t, h.verifier)

		manifest6 := v02ContractManifestBytes(6, "example", "2.0-1")
		h.local.v02ContractArtifacts(manifest6, []byte("sig-local-6"))
		h.clock.v02ContractSet(v02ContractTime2.Add(321098765 * time.Nanosecond))
		before2 := v02ContractSnapshotTree(t, h.base)
		snap2, err := h.v02ContractService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		if err != nil {
			t.Fatalf("local higher offline Load: %v", err)
		}
		if snap2.Revision != 6 || !snap2.FetchedAt.Equal(v02ContractTime2) || snap2.FetchedAt.Nanosecond() != 0 {
			t.Fatalf("local higher snapshot FetchedAt=%v revision=%d", snap2.FetchedAt, snap2.Revision)
		}
		v02ContractAssertTreesEqual(t, "local higher offline", before2, v02ContractSnapshotTree(t, h.base))
		state, found, err := LoadStateReadOnly(context.Background(), h.source.StatePath, h.source.ID)
		if err != nil || !found || state.Revision != 5 || !state.FetchedAt.Equal(v02ContractTime0) {
			t.Fatalf("local offline modified accepted state: found=%v err=%v state=%+v", found, err, state)
		}
	})

	t.Run("failed refresh and rollback keep accepted snapshot replayable", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		manifest5 := v02ContractManifestBytes(5, "example", "1.0-1")
		sig5 := []byte("sig-refresh-5")
		h.fetcher.v02ContractArtifacts(manifest5, sig5)
		svc := h.v02ContractService(nil)
		if _, err := svc.Load(context.Background(), Request{Source: h.source}); err != nil {
			t.Fatalf("initial online Load: %v", err)
		}
		before := v02ContractSnapshotTree(t, h.base)
		manifest6 := v02ContractManifestBytes(6, "example", "2.0-1")
		h.fetcher.v02ContractArtifacts(manifest6, []byte("sig-refresh-6"))
		h.verifier.v02ContractSetFn(func(context.Context, sigverify.VerifyMaterial) (sigverify.GPGResult, error) {
			return sigverify.GPGResult{
				ExitCode: 1,
				Status:   []byte("[GNUPG:] NEWSIG\n[GNUPG:] BADSIG 0123456789ABCDEF Test <t@example.invalid>\n"),
			}, nil
		})
		_, err := svc.Load(context.Background(), Request{Source: h.source})
		v02ContractCodeDiag(t, err, CodeVerificationFailed, "")
		v02ContractAssertTreesEqual(t, "failed refresh", before, v02ContractSnapshotTree(t, h.base))

		h.verifier.v02ContractSetFn(nil)
		h.fetcher.v02ContractArtifacts(v02ContractManifestBytes(4, "example", "0.9-1"), []byte("sig-refresh-4"))
		_, err = svc.Load(context.Background(), Request{Source: h.source})
		v02ContractCodeDiag(t, err, CodeVerificationFailed, DiagnosticManifestRollback)

		h.clock.v02ContractSet(v02ContractTime1)
		h.fetcher.v02ContractSetFn(func(context.Context, string, int64) ([]byte, error) {
			t.Error("offline replay after failed refresh invoked fetcher")
			return nil, errors.New("network forbidden")
		})
		replay, err := svc.Load(context.Background(), Request{Source: h.source, Offline: true})
		if err != nil {
			t.Fatalf("offline replay after failed refresh: %v", err)
		}
		if !replay.Offline || !replay.Stale || replay.Revision != 5 ||
			replay.ManifestSHA256 != sha256Hex(manifest5) || replay.SignatureSHA256 != sha256Hex(sig5) {
			t.Fatalf("offline replay snapshot = %+v", replay)
		}
		v02ContractAssertTempKeyringsCleaned(t, h.verifier)
	})
}

func TestV02ContractAtomicStateWriteFailurePreservesOldState(t *testing.T) {
	h := v02ContractNewHarness(t, "")
	manifest5 := v02ContractManifestBytes(5, "example", "1.0-1")
	sig5 := []byte("sig-atomic-old")
	manifest6 := v02ContractManifestBytes(6, "example", "2.0-1")
	sig6 := []byte("sig-atomic-new")
	h.fetcher.v02ContractArtifacts(manifest5, sig5)
	svc := h.v02ContractService(nil)
	if _, err := svc.Load(context.Background(), Request{Source: h.source}); err != nil {
		t.Fatalf("initial Load: %v", err)
	}
	oldStateBytes := v02ContractReadFile(t, h.source.StatePath)
	oldManifestBlobPath := h.v02ContractBlobPath(sha256Hex(manifest5))
	oldSigBlobPath := h.v02ContractBlobPath(sha256Hex(sig5))
	oldManifestBlob := v02ContractReadFile(t, oldManifestBlobPath)
	oldSigBlob := v02ContractReadFile(t, oldSigBlobPath)

	h.fetcher.v02ContractArtifacts(manifest6, sig6)
	h.clock.v02ContractSet(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC))
	_, err := svc.Load(context.Background(), Request{Source: h.source})
	v02ContractCodeDiag(t, err, CodeStateCorrupt, DiagnosticStateCorrupt)

	if got := v02ContractReadFile(t, h.source.StatePath); !bytes.Equal(got, oldStateBytes) {
		t.Fatalf("failed state write replaced old state bytes")
	}
	info, err := os.Lstat(h.source.StatePath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("old state file mode changed: info=%v err=%v", info, err)
	}
	if got := v02ContractReadFile(t, oldManifestBlobPath); !bytes.Equal(got, oldManifestBlob) {
		t.Fatalf("old manifest blob changed after failed state write")
	}
	if got := v02ContractReadFile(t, oldSigBlobPath); !bytes.Equal(got, oldSigBlob) {
		t.Fatalf("old signature blob changed after failed state write")
	}
	v02ContractAssertNoStateTemps(t, h.stateDir)

	lockProbe, err := AcquireSourceLock(context.Background(), filepath.Join(h.stateDir, "locks"), h.source.ID, 0)
	if err != nil {
		t.Fatalf("source lock not released after failed state write: %v", err)
	}
	if err := lockProbe.Release(); err != nil {
		t.Fatalf("release lock probe: %v", err)
	}

	h.clock.v02ContractSet(v02ContractTime1)
	h.fetcher.v02ContractSetFn(func(context.Context, string, int64) ([]byte, error) {
		t.Error("offline replay after failed state write invoked fetcher")
		return nil, errors.New("network forbidden")
	})
	replay, err := svc.Load(context.Background(), Request{Source: h.source, Offline: true})
	if err != nil {
		t.Fatalf("offline replay of preserved state: %v", err)
	}
	if !replay.Offline || !replay.Stale || replay.Revision != 5 ||
		replay.ManifestSHA256 != sha256Hex(manifest5) || replay.SignatureSHA256 != sha256Hex(sig5) {
		t.Fatalf("replayed snapshot after failed state write = %+v", replay)
	}
	state, found, err := LoadStateReadOnly(context.Background(), h.source.StatePath, h.source.ID)
	if err != nil || !found || state.Revision != 5 {
		t.Fatalf("old state no longer valid: found=%v err=%v state=%+v", found, err, state)
	}
}

func TestV02ContractLockContentionPerSource(t *testing.T) {
	h := v02ContractNewHarness(t, "")
	beta := h.source
	beta.ID = "beta"
	beta.StatePath = filepath.Join(h.stateDir, "beta.json")

	manifestBeta := v02ContractManifestBytes(3, "shared", "1.0-1")
	sigBeta := []byte("sig-shared-beta")
	h.fetcher.v02ContractArtifacts(manifestBeta, sigBeta)
	locksDir := filepath.Join(h.stateDir, "locks")
	held, err := AcquireSourceLock(context.Background(), locksDir, h.source.ID, 0)
	if err != nil {
		t.Fatalf("hold source lock: %v", err)
	}
	heldReleased := false
	t.Cleanup(func() {
		if !heldReleased {
			_ = held.Release()
		}
	})

	svc := h.v02ContractService(nil)
	snapBeta, err := svc.Load(context.Background(), Request{Source: beta})
	if err != nil {
		t.Fatalf("beta load while alpha lock held: %v", err)
	}
	if snapBeta.SourceID != "beta" || snapBeta.Revision != 3 {
		t.Fatalf("beta snapshot = %+v", snapBeta)
	}
	if _, err := os.Lstat(filepath.Join(locksDir, "source-beta.lock")); err != nil {
		t.Fatalf("beta lock file missing: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(locksDir, "source-example.lock")); err != nil {
		t.Fatalf("alpha lock file missing while held: %v", err)
	}
	v02ContractAssertMissing(t, "alpha state before timeout", h.source.StatePath)

	beforeTimeout := v02ContractSnapshotTree(t, h.base)
	timeoutCtx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	_, err = svc.Load(timeoutCtx, Request{Source: h.source})
	ee := v02ContractCodeDiag(t, err, CodeEnvironmentLockBusy, DiagnosticLockBusy)
	if ee.Stage != StageLock {
		t.Fatalf("lock busy stage = %q, want %q", ee.Stage, StageLock)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lock busy error does not wrap deadline: %v", err)
	}
	v02ContractAssertTreesEqual(t, "lock contention timeout", beforeTimeout, v02ContractSnapshotTree(t, h.base))
	v02ContractAssertMissing(t, "alpha state after timeout", h.source.StatePath)
	v02ContractAssertNoStateTemps(t, h.stateDir)

	if err := held.Release(); err != nil {
		t.Fatalf("release held lock: %v", err)
	}
	heldReleased = true
	if _, err := os.Lstat(filepath.Join(locksDir, "source-example.lock")); err != nil {
		t.Fatalf("persistent lock file vanished after release: %v", err)
	}

	manifestAlpha := v02ContractManifestBytes(7, "alpha", "1.0-1")
	sigAlpha := []byte("sig-alpha-concurrent")
	h.fetcher.v02ContractArtifacts(manifestAlpha, sigAlpha)
	svcA := h.v02ContractService(nil)
	svcB := h.v02ContractService(nil)
	type v02ContractLoadResult struct {
		snap *Snapshot
		err  error
	}
	results := make(chan v02ContractLoadResult, 2)
	var wg sync.WaitGroup
	for _, s := range []*Service{svcA, svcB} {
		wg.Add(1)
		go func(s *Service) {
			defer wg.Done()
			snap, err := s.Load(context.Background(), Request{Source: h.source})
			results <- v02ContractLoadResult{snap: snap, err: err}
		}(s)
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent same-source loads did not complete")
	}
	close(results)
	for r := range results {
		if r.err != nil {
			t.Fatalf("concurrent load error: %v", r.err)
		}
		if r.snap == nil || r.snap.SourceID != "example" || r.snap.Revision != 7 {
			t.Fatalf("concurrent load snapshot = %+v", r.snap)
		}
	}
	state, found, err := LoadStateReadOnly(context.Background(), h.source.StatePath, h.source.ID)
	if err != nil || !found || state.Revision != 7 || state.ManifestBlob != sha256Hex(manifestAlpha) {
		t.Fatalf("state after concurrent loads found=%v err=%v state=%+v", found, err, state)
	}
	betaState, found, err := LoadStateReadOnly(context.Background(), beta.StatePath, beta.ID)
	if err != nil || !found || betaState.Revision != 3 {
		t.Fatalf("beta state changed: found=%v err=%v state=%+v", found, err, betaState)
	}
	probe, err := AcquireSourceLock(context.Background(), locksDir, h.source.ID, 0)
	if err != nil {
		t.Fatalf("lock still held after concurrent loads: %v", err)
	}
	if err := probe.Release(); err != nil {
		t.Fatalf("release probe: %v", err)
	}
	v02ContractAssertNoStateTemps(t, h.stateDir)
}

func TestV02ContractLocalReaderContainmentEdges(t *testing.T) {
	reader := LocalFilesystem{}

	t.Run("regular file ancestor rejected", func(t *testing.T) {
		base := t.TempDir()
		if err := os.Chmod(base, 0o700); err != nil {
			t.Fatal(err)
		}
		fileAny := filepath.Join(base, "notdir")
		v02ContractWriteFile(t, fileAny, []byte("file"), 0o600)
		root := filepath.Join(fileAny, "child")
		_, err := reader.ReadFile(context.Background(), root, "manifest.json", 1<<20)
		if err == nil || CodeOf(err) != CodeSourceUnavailable {
			t.Fatalf("regular-file ancestor error = %v, want source.unavailable", err)
		}
		if info, statErr := os.Lstat(fileAny); statErr != nil || !info.Mode().IsRegular() {
			t.Fatalf("ancestor file changed: info=%v err=%v", info, statErr)
		}
	})

	t.Run("double slash root rejected", func(t *testing.T) {
		root := t.TempDir()
		if err := os.Chmod(root, 0o700); err != nil {
			t.Fatal(err)
		}
		v02ContractWriteFile(t, filepath.Join(root, "manifest.json"), []byte("x"), 0o600)
		_, err := reader.ReadFile(context.Background(), root+"//", "manifest.json", 1<<20)
		if err == nil || CodeOf(err) != CodeSourceUnavailable {
			t.Fatalf("double-slash root error = %v, want source.unavailable", err)
		}
	})

	t.Run("sticky world-writable leaf root rejected", func(t *testing.T) {
		root := t.TempDir()
		v02ContractWriteFile(t, filepath.Join(root, "manifest.json"), []byte("x"), 0o600)
		if err := os.Chmod(root, 0o1777); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(root, 0o700) })
		_, err := reader.ReadFile(context.Background(), root, "manifest.json", 1<<20)
		if err == nil || CodeOf(err) != CodeSourceUnavailable {
			t.Fatalf("sticky world-writable root error = %v, want source.unavailable", err)
		}
	})

	t.Run("symlinked signature rejected and outside target untouched", func(t *testing.T) {
		base := t.TempDir()
		if err := os.Chmod(base, 0o700); err != nil {
			t.Fatal(err)
		}
		root := filepath.Join(base, "root")
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(root, 0o700); err != nil {
			t.Fatal(err)
		}
		v02ContractWriteFile(t, filepath.Join(root, "manifest.json"), []byte("manifest-bytes"), 0o600)
		outside := filepath.Join(base, "outside-sig")
		v02ContractWriteFile(t, outside, []byte("outside-secret-sig"), 0o600)
		if err := os.Symlink(outside, filepath.Join(root, "manifest.json.sig")); err != nil {
			t.Fatal(err)
		}
		got, err := reader.ReadFile(context.Background(), root, "manifest.json", 1<<20)
		if err != nil || string(got) != "manifest-bytes" {
			t.Fatalf("regular manifest read = %q, %v", got, err)
		}
		_, err = reader.ReadFile(context.Background(), root, "manifest.json.sig", 1<<20)
		if err == nil || CodeOf(err) != CodeSourceUnavailable {
			t.Fatalf("symlinked signature error = %v, want source.unavailable", err)
		}
		if got := v02ContractReadFile(t, outside); string(got) != "outside-secret-sig" {
			t.Fatalf("outside signature target modified: %q", got)
		}
		info, lerr := os.Lstat(filepath.Join(root, "manifest.json.sig"))
		if lerr != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("signature symlink was altered: info=%v err=%v", info, lerr)
		}
	})
}

func TestV02ContractHookOrderingAndVerifyBeforeParse(t *testing.T) {
	t.Run("hook ordering verify before persist", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		manifest := v02ContractManifestBytes(1, "example", "1.0-1")
		sig := []byte("sig-hook-order")
		var events []string
		h.fetcher.v02ContractSetFn(func(_ context.Context, url string, _ int64) ([]byte, error) {
			events = append(events, "fetch:"+url)
			switch url {
			case v02ContractManifestURL:
				return append([]byte(nil), manifest...), nil
			case v02ContractSignatureURL:
				return append([]byte(nil), sig...), nil
			default:
				return nil, errors.New("unexpected URL")
			}
		})
		h.verifier.v02ContractSetFn(func(context.Context, sigverify.VerifyMaterial) (sigverify.GPGResult, error) {
			events = append(events, "verify")
			return sigverify.GPGResult{ExitCode: 0, Status: v02ContractGoodStatus(v02ContractFingerprint)}, nil
		})
		type v02ContractHookSnapshot struct {
			id, sha        string
			stateExists    bool
			cacheExists    bool
			lockExists     bool
			verifierCalls  int
			hookCallNumber int
		}
		var hooks []v02ContractHookSnapshot
		svc := h.v02ContractService(func(o *Options) {
			o.ValidateSource = func(_ context.Context, id, sha string) (bool, error) {
				n := len(hooks) + 1
				events = append(events, fmt.Sprintf("hook:%d", n))
				_, stateErr := os.Lstat(h.source.StatePath)
				_, cacheErr := os.Lstat(h.cacheRoot)
				_, lockErr := os.Lstat(filepath.Join(h.stateDir, "locks", "source-example.lock"))
				hooks = append(hooks, v02ContractHookSnapshot{
					id:             id,
					sha:            sha,
					stateExists:    stateErr == nil,
					cacheExists:    cacheErr == nil,
					lockExists:     lockErr == nil,
					verifierCalls:  h.verifier.v02ContractCalls(),
					hookCallNumber: n,
				})
				return true, nil
			}
		})
		if _, err := svc.Load(context.Background(), Request{Source: h.source}); err != nil {
			t.Fatalf("Load: %v", err)
		}
		wantEvents := []string{
			"hook:1",
			"fetch:" + v02ContractManifestURL,
			"fetch:" + v02ContractSignatureURL,
			"verify",
			"hook:2",
		}
		if strings.Join(events, "|") != strings.Join(wantEvents, "|") {
			t.Fatalf("event ordering = %v, want %v", events, wantEvents)
		}
		if len(hooks) != 2 {
			t.Fatalf("hook calls = %d, want 2", len(hooks))
		}
		for i, hs := range hooks {
			if hs.id != "example" || hs.sha != h.v02ContractConfigSHA() {
				t.Fatalf("hook[%d] args = (%q,%q), want (example,%q)", i, hs.id, hs.sha, h.v02ContractConfigSHA())
			}
			if hs.stateExists {
				t.Fatalf("hook[%d] observed state already persisted", i)
			}
		}
		if hooks[0].cacheExists || hooks[0].lockExists || hooks[0].verifierCalls != 0 {
			t.Fatalf("first hook observed premature side effects: %+v", hooks[0])
		}
		if !hooks[1].lockExists || hooks[1].verifierCalls != 1 {
			t.Fatalf("second hook did not observe lock/verification: %+v", hooks[1])
		}
		if hooks[1].cacheExists {
			t.Fatalf("second hook observed cache written before hook approval")
		}
		if _, err := os.Lstat(h.source.StatePath); err != nil {
			t.Fatalf("state not persisted after successful hook: %v", err)
		}
	})

	t.Run("signature verification precedes manifest parse", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		badManifest := []byte(`{"schema":"not-a-valid-manifest","revision":"bad"}`)
		h.fetcher.v02ContractArtifacts(badManifest, []byte("sig-bad"))
		h.verifier.v02ContractSetFn(func(context.Context, sigverify.VerifyMaterial) (sigverify.GPGResult, error) {
			return sigverify.GPGResult{
				ExitCode: 1,
				Status:   []byte("[GNUPG:] NEWSIG\n[GNUPG:] BADSIG 0123456789ABCDEF Test <t@example.invalid>\n"),
			}, nil
		})
		hookCalls := 0
		svc := h.v02ContractService(func(o *Options) {
			o.ValidateSource = func(context.Context, string, string) (bool, error) {
				hookCalls++
				return true, nil
			}
		})
		before := v02ContractSnapshotTree(t, h.base)
		_, err := svc.Load(context.Background(), Request{Source: h.source})
		ee := v02ContractCodeDiag(t, err, CodeVerificationFailed, "")
		if !strings.Contains(ee.Message, "signature") || strings.Contains(ee.Message, "schema") {
			t.Fatalf("bad signature error message = %q, want signature failure before schema parse", ee.Message)
		}
		if h.verifier.v02ContractCalls() != 1 || len(h.fetcher.v02ContractCalls()) != 2 || hookCalls != 1 {
			t.Fatalf("calls verifier=%d fetch=%d hook=%d", h.verifier.v02ContractCalls(), len(h.fetcher.v02ContractCalls()), hookCalls)
		}
		v02ContractAssertTreesEqual(t, "bad signature before parse", before, v02ContractSnapshotTree(t, h.base))
		v02ContractAssertMissing(t, "cache root", h.cacheRoot)
		v02ContractAssertMissing(t, "state file", h.source.StatePath)
		v02ContractAssertTempKeyringsCleaned(t, h.verifier)
	})

	t.Run("valid signature invalid schema fails without persist", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		badManifest := []byte(`{"schema":"not-a-valid-manifest","revision":"bad"}`)
		h.fetcher.v02ContractArtifacts(badManifest, []byte("sig-good"))
		hookCalls := 0
		svc := h.v02ContractService(func(o *Options) {
			o.ValidateSource = func(context.Context, string, string) (bool, error) {
				hookCalls++
				return true, nil
			}
		})
		before := v02ContractSnapshotTree(t, h.base)
		_, err := svc.Load(context.Background(), Request{Source: h.source})
		ee := v02ContractCodeDiag(t, err, CodeVerificationFailed, "")
		if !strings.Contains(ee.Message, "schema") {
			t.Fatalf("invalid schema error message = %q, want schema failure", ee.Message)
		}
		if h.verifier.v02ContractCalls() != 1 || hookCalls != 1 {
			t.Fatalf("calls verifier=%d hook=%d", h.verifier.v02ContractCalls(), hookCalls)
		}
		v02ContractAssertTreesEqual(t, "valid signature invalid schema", before, v02ContractSnapshotTree(t, h.base))
		v02ContractAssertMissing(t, "cache root", h.cacheRoot)
		v02ContractAssertMissing(t, "state file", h.source.StatePath)
		v02ContractAssertTempKeyringsCleaned(t, h.verifier)
	})

	t.Run("second hook error aborts commit without state or cache", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		manifest := v02ContractManifestBytes(1, "example", "1.0-1")
		h.fetcher.v02ContractArtifacts(manifest, []byte("sig-hook-error"))
		boom := errors.New("secret hook failure https://example.invalid/hook")
		hookCalls := 0
		svc := h.v02ContractService(func(o *Options) {
			o.ValidateSource = func(context.Context, string, string) (bool, error) {
				hookCalls++
				if hookCalls == 1 {
					return true, nil
				}
				return false, boom
			}
		})
		_, err := svc.Load(context.Background(), Request{Source: h.source})
		v02ContractCodeDiag(t, err, CodeSourceUnavailable, "")
		if !errors.Is(err, boom) {
			t.Fatalf("hook error cause not preserved: %v", err)
		}
		if strings.Contains(err.Error(), "secret hook failure") || strings.Contains(err.Error(), "https://") {
			t.Fatalf("hook error leaked cause in message: %q", err.Error())
		}
		if hookCalls != 2 || len(h.fetcher.v02ContractCalls()) != 2 || h.verifier.v02ContractCalls() != 1 {
			t.Fatalf("calls hook=%d fetch=%d verify=%d", hookCalls, len(h.fetcher.v02ContractCalls()), h.verifier.v02ContractCalls())
		}
		v02ContractAssertMissing(t, "cache root", h.cacheRoot)
		v02ContractAssertMissing(t, "state file", h.source.StatePath)
		lockInfo, lerr := os.Lstat(filepath.Join(h.stateDir, "locks", "source-example.lock"))
		if lerr != nil || !lockInfo.Mode().IsRegular() || lockInfo.Mode().Perm() != 0o600 {
			t.Fatalf("persistent lock file missing/invalid after hook error: info=%v err=%v", lockInfo, lerr)
		}
		v02ContractAssertNoStateTemps(t, h.stateDir)
		v02ContractAssertTempKeyringsCleaned(t, h.verifier)
	})
}

func TestV02ContractTransportFallbackBoundaries(t *testing.T) {
	t.Run("availability classification closed set", func(t *testing.T) {
		active := context.Background()
		canceled, cancel := context.WithCancel(context.Background())
		cancel()
		deadline, deadlineCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer deadlineCancel()

		allowed := []error{
			WrapAvailability(nil),
			fmt.Errorf("outer: %w", WrapAvailability(nil)),
			fmt.Errorf("outer: %w", httpsfetch.ErrTimeout),
			fmt.Errorf("outer: %w", httpsfetch.ErrResolve),
			fmt.Errorf("outer: %w", httpsfetch.ErrTransport),
			fmt.Errorf("outer: %w", httpsfetch.ErrResponseRead),
		}
		for _, err := range allowed {
			if !fetchErrorIsAvailability(active, err) {
				t.Errorf("allowed error %v not classified availability", err)
			}
			if fetchErrorIsAvailability(canceled, err) || fetchErrorIsAvailability(deadline, err) {
				t.Errorf("allowed error %v classified with done context", err)
			}
		}
		if !fetchErrorIsAvailability(nil, WrapAvailability(nil)) || !fetchErrorIsAvailability(nil, httpsfetch.ErrTimeout) {
			t.Fatal("nil context active availability not classified")
		}
		if fetchErrorIsAvailability(nil, nil) {
			t.Fatal("nil error classified as availability")
		}

		excluded := []error{
			httpsfetch.ErrInvalidURL,
			httpsfetch.ErrUnsupportedScheme,
			httpsfetch.ErrForbiddenURL,
			httpsfetch.ErrPathNotAllowed,
			httpsfetch.ErrRedirect,
			httpsfetch.ErrTooLarge,
			httpsfetch.ErrStatus,
			httpsfetch.ErrBlockedAddress,
			httpsfetch.ErrCanceled,
			httpsfetch.ErrTLS,
			httpsfetch.ErrWrite,
			httpsfetch.ErrConfig,
		}
		for _, sentinel := range excluded {
			for _, variant := range []error{
				sentinel,
				fmt.Errorf("wrapped: %w", sentinel),
				WrapAvailability(sentinel),
			} {
				if fetchErrorIsAvailability(active, variant) {
					t.Errorf("excluded error %v classified as availability", variant)
				}
			}
		}
		mixed := []error{
			nil,
			errors.New("plain unclassified"),
			errors.Join(httpsfetch.ErrTimeout, httpsfetch.ErrStatus),
			errors.Join(httpsfetch.ErrResolve, httpsfetch.ErrCanceled),
			errors.Join(httpsfetch.ErrTransport, httpsfetch.ErrConfig),
			errors.Join(httpsfetch.ErrResponseRead, httpsfetch.ErrTLS),
			WrapAvailability(errors.Join(httpsfetch.ErrTimeout, httpsfetch.ErrConfig)),
		}
		for _, err := range mixed {
			if fetchErrorIsAvailability(active, err) {
				t.Errorf("mixed/non-availability error %v classified as availability", err)
			}
		}
	})

	t.Run("signature fetch availability failure never falls back", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		manifest5 := v02ContractManifestBytes(5, "example", "1.0-1")
		sig5 := []byte("sig-fallback-cached")
		h.v02ContractSeedCommitted(manifest5, sig5, v02ContractTime0, v02ContractTime0)
		manifest6 := v02ContractManifestBytes(6, "example", "2.0-1")
		sigCause := errors.New("secret signature transport")
		h.fetcher.v02ContractSetFn(func(_ context.Context, url string, _ int64) ([]byte, error) {
			if url == v02ContractManifestURL {
				return append([]byte(nil), manifest6...), nil
			}
			return nil, WrapAvailability(fmt.Errorf("sig wrapper: %w", sigCause))
		})
		before := v02ContractSnapshotTree(t, h.base)
		_, err := h.v02ContractService(nil).Load(context.Background(), Request{
			Source:                 h.source,
			AllowTransportFallback: true,
		})
		ee := v02ContractCodeDiag(t, err, CodeSourceUnavailable, "")
		if !strings.Contains(ee.Message, "signature") {
			t.Fatalf("signature fallback error message = %q", ee.Message)
		}
		if !errors.Is(err, sigCause) {
			t.Fatalf("signature failure cause not preserved")
		}
		if strings.Contains(err.Error(), "secret signature transport") || strings.Contains(err.Error(), "https://") {
			t.Fatalf("signature failure leaked details: %q", err.Error())
		}
		calls := h.fetcher.v02ContractCalls()
		if len(calls) != 2 || calls[0].URL != v02ContractManifestURL || calls[1].URL != v02ContractSignatureURL {
			t.Fatalf("fetch calls = %+v, want manifest then signature", calls)
		}
		if h.verifier.v02ContractCalls() != 0 {
			t.Fatalf("signature fetch failure invoked verifier %d times", h.verifier.v02ContractCalls())
		}
		v02ContractAssertTreesEqual(t, "signature fetch no fallback", before, v02ContractSnapshotTree(t, h.base))
		h.v02ContractAssertNoOfflineArtifacts(t)
	})

	t.Run("bare availability sentinel falls back to cached snapshot", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		manifest := v02ContractManifestBytes(5, "example", "1.0-1")
		sig := []byte("sig-fallback-sentinel")
		seeded := h.v02ContractSeedCommitted(manifest, sig, v02ContractTime0, v02ContractTime0)
		h.fetcher.v02ContractSetFn(func(context.Context, string, int64) ([]byte, error) {
			return nil, WrapAvailability(nil)
		})
		before := v02ContractSnapshotTree(t, h.base)
		h.clock.v02ContractSet(v02ContractTime1)
		snap, err := h.v02ContractService(nil).Load(context.Background(), Request{
			Source:                 h.source,
			AllowTransportFallback: true,
		})
		if err != nil {
			t.Fatalf("sentinel fallback Load: %v", err)
		}
		if snap.Offline || !snap.Stale || snap.StaleReason != StaleReasonTransportFallback {
			t.Fatalf("sentinel fallback flags = offline:%v stale:%v reason:%q", snap.Offline, snap.Stale, snap.StaleReason)
		}
		if snap.Revision != seeded.Revision || !snap.FetchedAt.Equal(seeded.FetchedAt) ||
			snap.ManifestSHA256 != sha256Hex(manifest) || snap.SignatureSHA256 != sha256Hex(sig) {
			t.Fatalf("sentinel fallback snapshot = %+v", snap)
		}
		calls := h.fetcher.v02ContractCalls()
		if len(calls) != 1 || calls[0].URL != v02ContractManifestURL {
			t.Fatalf("sentinel fallback fetch calls = %+v", calls)
		}
		v02ContractAssertTreesEqual(t, "sentinel fallback", before, v02ContractSnapshotTree(t, h.base))
		v02ContractAssertTempKeyringsCleaned(t, h.verifier)
	})

	t.Run("fallback corrupt signature blob returns original availability error", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		manifest := v02ContractManifestBytes(5, "example", "1.0-1")
		sig := []byte("sig-fallback-corrupt-signature")
		h.v02ContractSeedCommitted(manifest, sig, v02ContractTime0, v02ContractTime0)
		v02ContractCorruptBlobSameSize(t, h.v02ContractBlobPath(sha256Hex(sig)))
		h.fetcher.v02ContractSetFn(func(context.Context, string, int64) ([]byte, error) {
			return nil, fmt.Errorf("timeout: %w", httpsfetch.ErrTimeout)
		})
		before := v02ContractSnapshotTree(t, h.base)
		_, err := h.v02ContractService(nil).Load(context.Background(), Request{
			Source:                 h.source,
			AllowTransportFallback: true,
		})
		ee := v02ContractCodeDiag(t, err, CodeSourceUnavailable, "")
		if !strings.Contains(ee.Message, "manifest") {
			t.Fatalf("fallback corrupt signature message = %q, want original manifest availability error", ee.Message)
		}
		if len(h.fetcher.v02ContractCalls()) != 1 || h.verifier.v02ContractCalls() != 0 {
			t.Fatalf("fallback corrupt signature calls fetch=%d verify=%d", len(h.fetcher.v02ContractCalls()), h.verifier.v02ContractCalls())
		}
		v02ContractAssertTreesEqual(t, "fallback corrupt signature", before, v02ContractSnapshotTree(t, h.base))
	})
}

func TestV02ContractIsolatedKeyringBoundary(t *testing.T) {
	manifest := v02ContractManifestBytes(2, "example", "1.0-1")
	sig := []byte("sig-keyring-boundary")

	t.Run("verifier gets private copy and mutations do not leak back", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		trustPath := filepath.Join(h.keyringDir, "trustdb.gpg")
		v02ContractWriteFile(t, trustPath, []byte("trustdb-material"), 0o600)
		h.fetcher.v02ContractArtifacts(manifest, sig)
		h.verifier.v02ContractSetFn(func(_ context.Context, m sigverify.VerifyMaterial) (sigverify.GPGResult, error) {
			if err := os.WriteFile(filepath.Join(m.KeyringRoot, "verifier-marker"), []byte("marker"), 0o600); err != nil {
				t.Errorf("write isolated marker: %v", err)
			}
			if err := os.WriteFile(m.KeyringFile, []byte("tampered-isolated-copy"), 0o600); err != nil {
				t.Errorf("tamper isolated ring: %v", err)
			}
			return sigverify.GPGResult{ExitCode: 0, Status: v02ContractGoodStatus(v02ContractFingerprint)}, nil
		})
		svc := h.v02ContractService(nil)
		if _, err := svc.Load(context.Background(), Request{Source: h.source}); err != nil {
			t.Fatalf("Load: %v", err)
		}
		obs := h.verifier.v02ContractLastObservation()
		if obs.Err != nil {
			t.Fatalf("observation error: %v", obs.Err)
		}
		if obs.Homedir == h.keyringDir || strings.HasPrefix(obs.Homedir, h.keyringDir+string(os.PathSeparator)) ||
			strings.HasPrefix(h.keyringDir, obs.Homedir+string(os.PathSeparator)) {
			t.Fatalf("verifier homedir %q overlaps managed keyring dir %q", obs.Homedir, h.keyringDir)
		}
		if obs.Material.KeyringRoot != obs.Homedir || obs.Material.KeyringRoot == h.keyringDir ||
			obs.Material.KeyringFile == h.ringPath || filepath.Dir(obs.Material.KeyringFile) != obs.Material.KeyringRoot {
			t.Fatalf("verifier material paths not isolated: root=%q file=%q", obs.Material.KeyringRoot, obs.Material.KeyringFile)
		}
		if obs.HomedirMode != 0o700 || obs.RingMode != 0o600 {
			t.Fatalf("isolated modes homedir=%04o ring=%04o", obs.HomedirMode, obs.RingMode)
		}
		if string(obs.RingBytes) != v02ContractRingBytes {
			t.Fatalf("isolated ring bytes = %q", obs.RingBytes)
		}
		if strings.Join(obs.HomedirEntries, ",") != "pubring.kbx" {
			t.Fatalf("isolated homedir entries = %v, want only copied public ring", obs.HomedirEntries)
		}
		v02ContractAssertTempKeyringsCleaned(t, h.verifier)

		entries, err := os.ReadDir(h.keyringDir)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		sort.Strings(names)
		if strings.Join(names, ",") != "pubring.kbx,trustdb.gpg" {
			t.Fatalf("managed keyring entries changed: %v", names)
		}
		if got := v02ContractReadFile(t, h.ringPath); string(got) != v02ContractRingBytes {
			t.Fatalf("managed ring was modified: %q", got)
		}
		if got := v02ContractReadFile(t, trustPath); string(got) != "trustdb-material" {
			t.Fatalf("managed trustdb was modified: %q", got)
		}
		ringInfo, err := os.Lstat(h.ringPath)
		if err != nil || ringInfo.Mode().Perm() != 0o600 {
			t.Fatalf("managed ring mode changed: info=%v err=%v", ringInfo, err)
		}
	})

	t.Run("verifier error cleans isolated copy and redacts paths", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		h.fetcher.v02ContractArtifacts(manifest, sig)
		sentinelErr := errors.New("verifier secret failure")
		h.verifier.v02ContractSetFn(func(_ context.Context, m sigverify.VerifyMaterial) (sigverify.GPGResult, error) {
			if err := os.WriteFile(filepath.Join(m.KeyringRoot, "leftover-marker"), []byte("marker"), 0o600); err != nil {
				t.Errorf("write isolated marker: %v", err)
			}
			return sigverify.GPGResult{}, fmt.Errorf("%w at %s", sentinelErr, m.KeyringRoot)
		})
		svc := h.v02ContractService(nil)
		before := v02ContractSnapshotTree(t, h.base)
		_, err := svc.Load(context.Background(), Request{Source: h.source})
		ee := v02ContractCodeDiag(t, err, CodeVerificationFailed, "")
		if ee.Stage != StageVerify || ee.SourceID != "example" {
			t.Fatalf("verifier error fields stage=%q source=%q", ee.Stage, ee.SourceID)
		}
		if !errors.Is(err, sentinelErr) {
			t.Fatalf("verifier error cause not preserved")
		}
		obs := h.verifier.v02ContractLastObservation()
		if obs.Homedir == "" {
			t.Fatal("missing verifier homedir observation")
		}
		for _, leaked := range []string{
			obs.Homedir, h.keyringDir, h.ringPath, h.source.StatePath, "verifier secret failure",
		} {
			if leaked != "" && strings.Contains(err.Error(), leaked) {
				t.Fatalf("verifier error leaked %q in %q", leaked, err.Error())
			}
		}
		v02ContractAssertTempKeyringsCleaned(t, h.verifier)
		v02ContractAssertTreesEqual(t, "verifier error cleanup", before, v02ContractSnapshotTree(t, h.base))
		v02ContractAssertMissing(t, "cache root", h.cacheRoot)
		v02ContractAssertMissing(t, "state file", h.source.StatePath)
		v02ContractAssertMissing(t, "lock path", filepath.Join(h.stateDir, "locks"))
	})

	t.Run("missing managed keyring fails closed before verifier", func(t *testing.T) {
		h := v02ContractNewHarness(t, "")
		h.fetcher.v02ContractArtifacts(manifest, sig)
		if err := os.RemoveAll(h.keyringDir); err != nil {
			t.Fatal(err)
		}
		before := v02ContractSnapshotTree(t, h.base)
		_, err := h.v02ContractService(nil).Load(context.Background(), Request{Source: h.source})
		ee := v02ContractCodeDiag(t, err, CodeVerificationFailed, "")
		if ee.Stage != StageVerify || ee.SourceID != "example" {
			t.Fatalf("missing keyring error fields stage=%q source=%q", ee.Stage, ee.SourceID)
		}
		if strings.Contains(err.Error(), h.keyringDir) {
			t.Fatalf("missing keyring error leaked managed path: %q", err.Error())
		}
		if h.verifier.v02ContractCalls() != 0 {
			t.Fatalf("missing keyring still invoked verifier %d times", h.verifier.v02ContractCalls())
		}
		if len(h.fetcher.v02ContractCalls()) != 2 {
			t.Fatalf("missing keyring fetch calls = %d, want 2", len(h.fetcher.v02ContractCalls()))
		}
		v02ContractAssertTreesEqual(t, "missing keyring", before, v02ContractSnapshotTree(t, h.base))
		v02ContractAssertMissing(t, "cache root", h.cacheRoot)
		v02ContractAssertMissing(t, "state file", h.source.StatePath)
		v02ContractAssertMissing(t, "lock path", filepath.Join(h.stateDir, "locks"))
	})
}

type v02ContractResolver struct {
	addrs map[string][]net.IPAddr
	err   error
}

func (r v02ContractResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r.err != nil {
		return nil, r.err
	}
	return r.addrs[host], nil
}

type v02ContractRoundTripFunc func(*http.Request) (*http.Response, error)

func (f v02ContractRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type v02ContractErrBody struct {
	err error
}

func (b *v02ContractErrBody) Read([]byte) (int, error) {
	return 0, b.err
}

func (b *v02ContractErrBody) Close() error { return nil }

type v02ContractEmptyBody struct{}

func (v02ContractEmptyBody) Read([]byte) (int, error) { return 0, nil }
func (v02ContractEmptyBody) Close() error             { return nil }

func v02ContractPublicResolver() v02ContractResolver {
	return v02ContractResolver{addrs: map[string][]net.IPAddr{
		"example.com": {{IP: net.ParseIP("93.184.216.34")}},
	}}
}

func TestV02ContractHTTPAdapterResponseClassification(t *testing.T) {
	v02ContractMakeFetcher := func(rt http.RoundTripper) Fetcher {
		return NewHTTPSFetcher(httpsfetch.Config{
			Resolver:   v02ContractPublicResolver(),
			HTTPClient: &http.Client{Transport: rt},
		})
	}

	t.Run("response read error is availability without leak", func(t *testing.T) {
		secretErr := errors.New("secret body read https://example.com/token=abc")
		rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Status:        "200 OK",
				Header:        make(http.Header),
				Body:          &v02ContractErrBody{err: secretErr},
				ContentLength: 0,
				Request:       req,
			}, nil
		})
		_, err := v02ContractMakeFetcher(rt).Fetch(context.Background(), "https://example.com/secret-manifest.json", 1024)
		if err == nil {
			t.Fatal("read error fetch succeeded")
		}
		if !IsAvailability(err) || !errors.Is(err, httpsfetch.ErrResponseRead) {
			t.Fatalf("read error = %v, want availability wrapping ErrResponseRead", err)
		}
		for _, leaked := range []string{"secret", "example.com", "https://", "token"} {
			if strings.Contains(err.Error(), leaked) {
				t.Fatalf("read error leaked %q: %q", leaked, err.Error())
			}
		}
	})

	t.Run("empty read loop classifies as response read availability", func(t *testing.T) {
		rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Status:        "200 OK",
				Header:        make(http.Header),
				Body:          v02ContractEmptyBody{},
				ContentLength: 0,
				Request:       req,
			}, nil
		})
		_, err := v02ContractMakeFetcher(rt).Fetch(context.Background(), "https://example.com/empty.json", 1024)
		if err == nil || !IsAvailability(err) || !errors.Is(err, httpsfetch.ErrResponseRead) {
			t.Fatalf("empty-read error = %v, want availability ErrResponseRead", err)
		}
		if strings.Contains(err.Error(), "example.com") {
			t.Fatalf("empty-read error leaked URL: %q", err.Error())
		}
	})

	t.Run("redirect rejected without following", func(t *testing.T) {
		rtCalls := 0
		rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			rtCalls++
			return &http.Response{
				StatusCode: http.StatusFound,
				Status:     "302 Found",
				Header:     http.Header{"Location": []string{"https://secret.example/next"}},
				Body:       io.NopCloser(strings.NewReader("secret redirect body")),
				Request:    req,
			}, nil
		})
		_, err := v02ContractMakeFetcher(rt).Fetch(context.Background(), "https://example.com/redirect.json", 1024)
		if err == nil || IsAvailability(err) || !errors.Is(err, httpsfetch.ErrRedirect) {
			t.Fatalf("redirect error = %v, want non-availability ErrRedirect", err)
		}
		if rtCalls != 1 {
			t.Fatalf("redirect round trips = %d, want 1", rtCalls)
		}
		for _, leaked := range []string{"secret", "Location", "example.com"} {
			if strings.Contains(err.Error(), leaked) {
				t.Fatalf("redirect error leaked %q: %q", leaked, err.Error())
			}
		}
	})

	t.Run("TLS failure nonavailability", func(t *testing.T) {
		rt := v02ContractRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("tls: secret handshake detail")
		})
		_, err := v02ContractMakeFetcher(rt).Fetch(context.Background(), "https://example.com/tls.json", 1024)
		if err == nil || IsAvailability(err) || !errors.Is(err, httpsfetch.ErrTLS) {
			t.Fatalf("TLS error = %v, want non-availability ErrTLS", err)
		}
		for _, leaked := range []string{"secret", "example.com"} {
			if strings.Contains(err.Error(), leaked) {
				t.Fatalf("TLS error leaked %q: %q", leaked, err.Error())
			}
		}
	})

	t.Run("blocked destination rejected before transport", func(t *testing.T) {
		rtCalls := 0
		rt := v02ContractRoundTripFunc(func(*http.Request) (*http.Response, error) {
			rtCalls++
			return nil, errors.New("transport must not be called")
		})
		fetcher := NewHTTPSFetcher(httpsfetch.Config{
			Resolver: v02ContractResolver{addrs: map[string][]net.IPAddr{
				"blocked.example": {{IP: net.ParseIP("127.0.0.1")}},
			}},
			HTTPClient: &http.Client{Transport: rt},
		})
		_, err := fetcher.Fetch(context.Background(), "https://blocked.example/secret.json", 1024)
		if err == nil || IsAvailability(err) || !errors.Is(err, httpsfetch.ErrBlockedAddress) {
			t.Fatalf("blocked address error = %v, want non-availability ErrBlockedAddress", err)
		}
		if rtCalls != 0 {
			t.Fatalf("blocked destination reached transport %d times", rtCalls)
		}
		if strings.Contains(err.Error(), "blocked.example") || strings.Contains(err.Error(), "secret") {
			t.Fatalf("blocked address error leaked target: %q", err.Error())
		}
	})

	t.Run("path policy and URL validation are nonavailability", func(t *testing.T) {
		rtCalls := 0
		rt := v02ContractRoundTripFunc(func(*http.Request) (*http.Response, error) {
			rtCalls++
			return nil, errors.New("transport must not be called")
		})
		pathFetcher := NewHTTPSFetcher(httpsfetch.Config{
			Resolver:   v02ContractPublicResolver(),
			PathPrefix: "/allowed",
			HTTPClient: &http.Client{Transport: rt},
		})
		_, err := pathFetcher.Fetch(context.Background(), "https://example.com/denied/secret.json", 1024)
		if err == nil || IsAvailability(err) || !errors.Is(err, httpsfetch.ErrPathNotAllowed) {
			t.Fatalf("path policy error = %v, want non-availability ErrPathNotAllowed", err)
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "example.com") {
			t.Fatalf("path policy error leaked URL: %q", err.Error())
		}

		fetcher := v02ContractMakeFetcher(rt)
		_, err = fetcher.Fetch(context.Background(), "http://example.com/secret.json", 1024)
		if err == nil || IsAvailability(err) || !errors.Is(err, httpsfetch.ErrUnsupportedScheme) {
			t.Fatalf("scheme error = %v, want non-availability ErrUnsupportedScheme", err)
		}
		if strings.Contains(err.Error(), "example.com") || strings.Contains(err.Error(), "secret") {
			t.Fatalf("scheme error leaked URL: %q", err.Error())
		}
		_, err = fetcher.Fetch(context.Background(), "https://example.com/ok.json?token=secret", 1024)
		if err == nil || IsAvailability(err) || !errors.Is(err, httpsfetch.ErrForbiddenURL) {
			t.Fatalf("forbidden URL error = %v, want non-availability ErrForbiddenURL", err)
		}
		if strings.Contains(err.Error(), "token") || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "example.com") {
			t.Fatalf("forbidden URL error leaked URL: %q", err.Error())
		}
		if rtCalls != 0 {
			t.Fatalf("URL/path validation reached transport %d times", rtCalls)
		}
	})

	t.Run("max bytes inclusive boundary and oversize", func(t *testing.T) {
		body := "abc"
		rt := v02ContractRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Status:        "200 OK",
				Header:        make(http.Header),
				Body:          io.NopCloser(strings.NewReader(body)),
				ContentLength: int64(len(body)),
				Request:       req,
			}, nil
		})
		fetcher := v02ContractMakeFetcher(rt)
		got, err := fetcher.Fetch(context.Background(), "https://example.com/boundary.json", int64(len(body)))
		if err != nil || string(got) != body {
			t.Fatalf("exact maxBytes fetch = %q, %v", got, err)
		}
		got, err = fetcher.Fetch(context.Background(), "https://example.com/boundary-max.json", maxAdapterFetchBytes)
		if err != nil || string(got) != body {
			t.Fatalf("maxAdapterFetchBytes boundary fetch = %q, %v", got, err)
		}
		_, err = fetcher.Fetch(context.Background(), "https://example.com/oversize.json", int64(len(body))-1)
		if err == nil || IsAvailability(err) || !errors.Is(err, httpsfetch.ErrTooLarge) {
			t.Fatalf("oversize error = %v, want non-availability ErrTooLarge", err)
		}
		if strings.Contains(err.Error(), "example.com") || strings.Contains(err.Error(), body) {
			t.Fatalf("oversize error leaked URL/body: %q", err.Error())
		}
	})

	t.Run("nil adapter fails closed", func(t *testing.T) {
		var nilAdapter *httpsFetcherAdapter
		_, err := nilAdapter.Fetch(context.Background(), "https://example.com/x.json", 1024)
		if err == nil || CodeOf(err) != CodeSourceUnavailable {
			t.Fatalf("nil adapter error = %v, want source.unavailable", err)
		}
		ee, ok := AsError(err)
		if !ok || ee.Stage != StageFetch {
			t.Fatalf("nil adapter error stage mismatch: %#v", ee)
		}
	})
}
