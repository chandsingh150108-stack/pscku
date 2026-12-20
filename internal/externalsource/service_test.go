package externalsource

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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
	testServicePrimaryFingerprint  = "0123456789ABCDEF0123456789ABCDEF01234567"
	testServiceSecondFingerprint   = "89ABCDEF0123456789ABCDEF0123456789ABCDEF"
	testServicePackageSHA          = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testServiceManifestURL         = "https://example.invalid/path/manifest.json"
	testServiceManifestSignature   = testServiceManifestURL + ".sig"
	testServiceRingBytes           = "managed-public-ring-bytes"
	testServiceGeneratedAtRFC3339  = "2026-12-20T00:00:00Z"
	testServiceStaleReasonFallback = "transport_fallback"
)

var (
	testServiceGeneratedAt = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	testServiceTime0       = time.Date(2026, 12, 21, 1, 2, 3, 0, time.UTC)
	testServiceTime1       = time.Date(2026, 12, 21, 1, 2, 4, 0, time.UTC)
	testServiceTime2       = time.Date(2026, 12, 21, 1, 2, 5, 0, time.UTC)
)

func serviceKeyIDFor(fpr string) string {
	return strings.ToUpper(fpr[len(fpr)-16:])
}

func serviceGoodStatusFor(fpr string) []byte {
	keyID := serviceKeyIDFor(fpr)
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

func serviceTestLimits() external.Limits {
	return external.Limits{
		ManifestBytes:   1 << 20,
		SignatureBytes:  64 << 10,
		MaxPackages:     1024,
		MaxPackageBytes: 1 << 30,
	}
}

func serviceManifestBytes(revision int64, name string) []byte {
	return []byte(fmt.Sprintf(
		`{"schema":"pscku.manifest.v1","name":"%s","revision":%d,"generated_at":"%s","packages":[{"name":"example-cli","version":"1.0-1","arch":"x86_64","filename":"example-cli-1.0-1-x86_64.pkg.tar.zst","url":"packages/example-cli-1.0-1-x86_64.pkg.tar.zst","sha256":"%s","size":1234}]}`,
		name, revision, testServiceGeneratedAtRFC3339, testServicePackageSHA,
	))
}

func serviceManifestBytesDifferent(revision int64) []byte {
	return []byte(fmt.Sprintf(
		`{"schema":"pscku.manifest.v1","name":"other","revision":%d,"generated_at":"2026-12-20T00:00:01Z","packages":[{"name":"example-cli","version":"2.0-1","arch":"x86_64","filename":"example-cli-2.0-1-x86_64.pkg.tar.zst","url":"packages/example-cli-2.0-1-x86_64.pkg.tar.zst","sha256":"%s","size":4321}]}`,
		revision, testServicePackageSHA,
	))
}

type serviceTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *serviceTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *serviceTestClock) Set(t time.Time) {
	c.mu.Lock()
	c.now = t
	c.mu.Unlock()
}

type serviceFetchCall struct {
	URL      string
	MaxBytes int64
}

type serviceFakeFetcher struct {
	mu    sync.Mutex
	calls []serviceFetchCall
	fn    func(ctx context.Context, url string, maxBytes int64) ([]byte, error)
}

func (f *serviceFakeFetcher) Fetch(ctx context.Context, url string, maxBytes int64) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, serviceFetchCall{URL: url, MaxBytes: maxBytes})
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, url, maxBytes)
	}
	return nil, errors.New("unexpected fetch")
}

func (f *serviceFakeFetcher) SetFn(fn func(ctx context.Context, url string, maxBytes int64) ([]byte, error)) {
	f.mu.Lock()
	f.fn = fn
	f.mu.Unlock()
}

func (f *serviceFakeFetcher) Calls() []serviceFetchCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]serviceFetchCall(nil), f.calls...)
}

func (f *serviceFakeFetcher) Artifacts(manifest, sig []byte) {
	f.SetFn(func(_ context.Context, url string, _ int64) ([]byte, error) {
		switch url {
		case testServiceManifestURL:
			return append([]byte(nil), manifest...), nil
		case testServiceManifestSignature:
			return append([]byte(nil), sig...), nil
		default:
			return nil, errors.New("unexpected fetch URL")
		}
	})
}

type serviceLocalCall struct {
	Root     string
	Name     string
	MaxBytes int64
}

type serviceFakeLocal struct {
	mu    sync.Mutex
	calls []serviceLocalCall
	fn    func(ctx context.Context, root, name string, maxBytes int64) ([]byte, error)
}

func (l *serviceFakeLocal) ReadFile(ctx context.Context, root, name string, maxBytes int64) ([]byte, error) {
	l.mu.Lock()
	l.calls = append(l.calls, serviceLocalCall{Root: root, Name: name, MaxBytes: maxBytes})
	fn := l.fn
	l.mu.Unlock()
	if fn != nil {
		return fn(ctx, root, name, maxBytes)
	}
	return nil, errors.New("unexpected local read")
}

func (l *serviceFakeLocal) SetFn(fn func(ctx context.Context, root, name string, maxBytes int64) ([]byte, error)) {
	l.mu.Lock()
	l.fn = fn
	l.mu.Unlock()
}

func (l *serviceFakeLocal) Calls() []serviceLocalCall {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]serviceLocalCall(nil), l.calls...)
}

func (l *serviceFakeLocal) Artifacts(manifest, sig []byte) {
	l.SetFn(func(_ context.Context, _, name string, _ int64) ([]byte, error) {
		switch name {
		case "manifest.json":
			return append([]byte(nil), manifest...), nil
		case "manifest.json.sig":
			return append([]byte(nil), sig...), nil
		default:
			return nil, errors.New("unexpected local read name")
		}
	})
}

type serviceVerifyObservation struct {
	Material       sigverify.VerifyMaterial
	HomedirMode    os.FileMode
	RingMode       os.FileMode
	RingBytes      []byte
	RingBasename   string
	ObservationErr error
}

type serviceFakeVerifier struct {
	mu           sync.Mutex
	calls        int
	observations []serviceVerifyObservation
	fingerprint  string
	fn           func(ctx context.Context, m sigverify.VerifyMaterial) (sigverify.GPGResult, error)
}

func (v *serviceFakeVerifier) VerifyDetached(ctx context.Context, m sigverify.VerifyMaterial) (sigverify.GPGResult, error) {
	v.mu.Lock()
	v.calls++
	obs := serviceVerifyObservation{
		Material: sigverify.VerifyMaterial{
			SourceID:          m.SourceID,
			Manifest:          append([]byte(nil), m.Manifest...),
			Signature:         append([]byte(nil), m.Signature...),
			KeyringRoot:       m.KeyringRoot,
			KeyringFile:       m.KeyringFile,
			MaxManifestBytes:  m.MaxManifestBytes,
			MaxSignatureBytes: m.MaxSignatureBytes,
		},
		RingBasename: filepath.Base(m.KeyringFile),
	}
	if info, err := os.Lstat(m.KeyringRoot); err == nil {
		obs.HomedirMode = info.Mode().Perm()
	} else {
		obs.ObservationErr = err
	}
	if info, err := os.Lstat(m.KeyringFile); err == nil {
		obs.RingMode = info.Mode().Perm()
	} else if obs.ObservationErr == nil {
		obs.ObservationErr = err
	}
	if data, err := os.ReadFile(m.KeyringFile); err == nil {
		obs.RingBytes = data
	} else if obs.ObservationErr == nil {
		obs.ObservationErr = err
	}
	v.observations = append(v.observations, obs)
	fn := v.fn
	fpr := v.fingerprint
	v.mu.Unlock()
	if fn != nil {
		return fn(ctx, m)
	}
	if fpr == "" {
		fpr = testServicePrimaryFingerprint
	}
	return sigverify.GPGResult{ExitCode: 0, Status: serviceGoodStatusFor(fpr)}, nil
}

func (v *serviceFakeVerifier) SetFingerprint(fpr string) {
	v.mu.Lock()
	v.fingerprint = fpr
	v.mu.Unlock()
}

func (v *serviceFakeVerifier) SetFn(fn func(ctx context.Context, m sigverify.VerifyMaterial) (sigverify.GPGResult, error)) {
	v.mu.Lock()
	v.fn = fn
	v.mu.Unlock()
}

func (v *serviceFakeVerifier) Calls() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.calls
}

func (v *serviceFakeVerifier) LastObservation() serviceVerifyObservation {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.observations) == 0 {
		return serviceVerifyObservation{}
	}
	return v.observations[len(v.observations)-1]
}

type serviceHarness struct {
	t         *testing.T
	base      string
	cacheRoot string
	source    Source
	fetcher   *serviceFakeFetcher
	local     *serviceFakeLocal
	verifier  *serviceFakeVerifier
	clock     *serviceTestClock
}

func newServiceHarness(t *testing.T, location string) *serviceHarness {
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
	if err := os.WriteFile(ringPath, []byte(testServiceRingBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ringPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if location == "" {
		location = testServiceManifestURL
	}
	return &serviceHarness{
		t:         t,
		base:      base,
		cacheRoot: filepath.Join(base, "cache"),
		source: Source{
			ID:             "example",
			Location:       location,
			Fingerprints:   []string{testServicePrimaryFingerprint, testServiceSecondFingerprint},
			AllowedOrigins: []string{"https://cdn.example.net"},
			Limits:         serviceTestLimits(),
			StatePath:      filepath.Join(stateDir, "example.json"),
			KeyringDir:     keyringDir,
		},
		fetcher:  &serviceFakeFetcher{},
		local:    &serviceFakeLocal{},
		verifier: &serviceFakeVerifier{},
		clock:    &serviceTestClock{now: testServiceTime0},
	}
}

func (h *serviceHarness) newService(mutate func(*Options)) *Service {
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

func (h *serviceHarness) configSHA() string {
	h.t.Helper()
	fp, err := ConfigFingerprint(h.source)
	if err != nil {
		h.t.Fatalf("ConfigFingerprint: %v", err)
	}
	return fp
}

func (h *serviceHarness) seedStateOnly(state *State) *State {
	h.t.Helper()
	if state == nil {
		state = &State{
			Schema:              SchemaStateV1,
			SourceID:            h.source.ID,
			ConfigSHA256:        h.configSHA(),
			Revision:            5,
			GeneratedAt:         testServiceGeneratedAt,
			FetchedAt:           testServiceTime0,
			VerifiedAt:          testServiceTime0,
			VerifiedFingerprint: testServicePrimaryFingerprint,
			ManifestBlob:        strings.Repeat("ab", 32),
			SignatureBlob:       strings.Repeat("cd", 32),
			ManifestSize:        10,
			SignatureSize:       5,
		}
	}
	if err := WriteStateAtomic(h.source.StatePath, state); err != nil {
		h.t.Fatalf("WriteStateAtomic: %v", err)
	}
	return state
}

func (h *serviceHarness) seedCommitted(manifest, sig []byte, fetched, verified time.Time) *State {
	h.t.Helper()
	state, err := h.seedCommittedErr(manifest, sig, fetched, verified)
	if err != nil {
		h.t.Fatalf("seedCommitted: %v", err)
	}
	return state
}

func (h *serviceHarness) seedCommittedErr(manifest, sig []byte, fetched, verified time.Time) (*State, error) {
	c, err := cache.Open(h.cacheRoot, cache.Config{MaxBlobSize: 16 << 20})
	if err != nil {
		return nil, err
	}
	defer c.Close()
	md := sha256Hex(manifest)
	sd := sha256Hex(sig)
	if _, err := c.PutExpect(bytes.NewReader(manifest), md, int64(len(manifest))); err != nil {
		return nil, err
	}
	if _, err := c.PutExpect(bytes.NewReader(sig), sd, int64(len(sig))); err != nil {
		return nil, err
	}
	parsed, err := external.Parse(manifest, h.source.Limits)
	if err != nil {
		return nil, err
	}
	state := &State{
		Schema:              SchemaStateV1,
		SourceID:            h.source.ID,
		ConfigSHA256:        h.configSHA(),
		Revision:            parsed.Revision,
		GeneratedAt:         parsed.GeneratedAt,
		FetchedAt:           fetched.UTC().Truncate(time.Second),
		VerifiedAt:          verified.UTC().Truncate(time.Second),
		VerifiedFingerprint: testServicePrimaryFingerprint,
		ManifestBlob:        md,
		SignatureBlob:       sd,
		ManifestSize:        int64(len(manifest)),
		SignatureSize:       int64(len(sig)),
	}
	if err := WriteStateAtomic(h.source.StatePath, state); err != nil {
		return nil, err
	}
	return state, nil
}

func (h *serviceHarness) blobPath(digest string) string {
	return filepath.Join(h.cacheRoot, "blobs", "sha256", digest[:2], digest[2:])
}

type serviceTreeEntry struct {
	Mode    os.FileMode
	IsDir   bool
	Symlink string
	Data    string
}

func snapshotServiceTree(t *testing.T, roots ...string) map[string]serviceTreeEntry {
	t.Helper()
	out := make(map[string]serviceTreeEntry)
	for _, root := range roots {
		info, err := os.Lstat(root)
		if err != nil {
			if os.IsNotExist(err) {
				out[root] = serviceTreeEntry{Mode: 0, Data: "<missing>"}
				continue
			}
			t.Fatalf("lstat %s: %v", root, err)
		}
		_ = info
		err = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			info, err := os.Lstat(path)
			if err != nil {
				return err
			}
			entry := serviceTreeEntry{Mode: info.Mode(), IsDir: info.IsDir()}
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

func assertServiceTreesEqual(t *testing.T, label string, before, after map[string]serviceTreeEntry) {
	t.Helper()
	if len(before) != len(after) {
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
		t.Fatalf("%s: tree entry count changed: before=%d after=%d keys=%v", label, len(before), len(after), keys)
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

func serviceCodeAndDiagnostic(t *testing.T, err error, wantCode, wantDiag string) {
	t.Helper()
	if err == nil {
		t.Fatalf("error = nil, want %s", wantCode)
	}
	if got := CodeOf(err); got != wantCode {
		t.Fatalf("CodeOf(err) = %q, want %q (err=%v)", got, wantCode, err)
	}
	if got := DiagnosticOf(err); got != wantDiag {
		t.Fatalf("DiagnosticOf(err) = %q, want %q (err=%v)", got, wantDiag, err)
	}
}

func TestServiceRemoteOnlineCommitAndOfflineReplay(t *testing.T) {
	h := newServiceHarness(t, "")
	manifest := serviceManifestBytes(5, "example")
	sig := []byte("sig-rev5-v1")
	h.fetcher.Artifacts(manifest, sig)
	svc := h.newService(nil)

	snap, err := svc.Load(context.Background(), Request{Source: h.source})
	if err != nil {
		t.Fatalf("online Load: %v", err)
	}
	if snap.Offline || snap.Stale || snap.StaleReason != "" {
		t.Fatalf("online snapshot flags = offline:%v stale:%v reason:%q", snap.Offline, snap.Stale, snap.StaleReason)
	}
	if snap.SourceID != "example" || snap.Revision != 5 || len(snap.Packages) != 1 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if !snap.FetchedAt.Equal(testServiceTime0) || !snap.GeneratedAt.Equal(testServiceGeneratedAt) {
		t.Fatalf("snapshot times fetched=%v generated=%v", snap.FetchedAt, snap.GeneratedAt)
	}
	if snap.ManifestSHA256 != sha256Hex(manifest) || snap.SignatureSHA256 != sha256Hex(sig) {
		t.Fatalf("snapshot digests mismatch")
	}

	calls := h.fetcher.Calls()
	if len(calls) != 2 {
		t.Fatalf("fetcher calls = %d, want 2", len(calls))
	}
	if calls[0].URL != testServiceManifestURL || calls[0].MaxBytes != h.source.Limits.ManifestBytes {
		t.Fatalf("manifest fetch call = %+v", calls[0])
	}
	if calls[1].URL != testServiceManifestSignature || calls[1].MaxBytes != h.source.Limits.SignatureBytes {
		t.Fatalf("signature fetch call = %+v", calls[1])
	}

	obs := h.verifier.LastObservation()
	if obs.ObservationErr != nil {
		t.Fatalf("verifier observation error: %v", obs.ObservationErr)
	}
	if obs.Material.KeyringRoot == h.source.KeyringDir || strings.HasPrefix(obs.Material.KeyringRoot, h.source.KeyringDir) {
		t.Fatalf("verifier was pointed at managed keyring dir %q", obs.Material.KeyringRoot)
	}
	if obs.HomedirMode != 0o700 || obs.RingMode != 0o600 {
		t.Fatalf("isolated homedir mode=%04o ring mode=%04o", obs.HomedirMode, obs.RingMode)
	}
	if string(obs.RingBytes) != testServiceRingBytes || obs.RingBasename != "pubring.kbx" {
		t.Fatalf("isolated ring bytes/name mismatch: %q %q", obs.RingBytes, obs.RingBasename)
	}
	if !bytes.Equal(obs.Material.Manifest, manifest) || !bytes.Equal(obs.Material.Signature, sig) {
		t.Fatalf("verifier did not receive exact raw bytes")
	}
	if obs.Material.MaxManifestBytes != int(h.source.Limits.ManifestBytes) ||
		obs.Material.MaxSignatureBytes != int(h.source.Limits.SignatureBytes) {
		t.Fatalf("verifier limits = (%d,%d)", obs.Material.MaxManifestBytes, obs.Material.MaxSignatureBytes)
	}
	if _, err := os.Lstat(obs.Material.KeyringRoot); !os.IsNotExist(err) {
		t.Fatalf("isolated homedir not removed after verification: %v", err)
	}

	state, found, err := LoadStateReadOnly(context.Background(), h.source.StatePath, h.source.ID)
	if err != nil || !found {
		t.Fatalf("LoadStateReadOnly found=%v err=%v", found, err)
	}
	if state.Schema != SchemaStateV1 || state.SourceID != "example" ||
		state.ConfigSHA256 != h.configSHA() || state.Revision != 5 ||
		!state.GeneratedAt.Equal(testServiceGeneratedAt) ||
		!state.FetchedAt.Equal(testServiceTime0) || !state.VerifiedAt.Equal(testServiceTime0) ||
		state.VerifiedFingerprint != testServicePrimaryFingerprint ||
		state.ManifestBlob != sha256Hex(manifest) || state.SignatureBlob != sha256Hex(sig) ||
		state.ManifestSize != int64(len(manifest)) || state.SignatureSize != int64(len(sig)) {
		t.Fatalf("unexpected committed state: %+v", state)
	}
	gotManifest, err := os.ReadFile(h.blobPath(sha256Hex(manifest)))
	if err != nil || !bytes.Equal(gotManifest, manifest) {
		t.Fatalf("cached manifest mismatch: %v", err)
	}
	gotSig, err := os.ReadFile(h.blobPath(sha256Hex(sig)))
	if err != nil || !bytes.Equal(gotSig, sig) {
		t.Fatalf("cached signature mismatch: %v", err)
	}
	lockProbe, err := AcquireSourceLock(context.Background(), filepath.Join(filepath.Dir(h.source.StatePath), "locks"), h.source.ID, 0)
	if err != nil {
		t.Fatalf("source lock was not released: %v", err)
	}
	if err := lockProbe.Release(); err != nil {
		t.Fatalf("release lock probe: %v", err)
	}

	before := snapshotServiceTree(t, h.base)
	h.fetcher.SetFn(func(context.Context, string, int64) ([]byte, error) {
		t.Error("offline load invoked fetcher")
		return nil, errors.New("network forbidden")
	})
	h.clock.Set(testServiceTime1)
	replay, err := svc.Load(context.Background(), Request{Source: h.source, Offline: true})
	if err != nil {
		t.Fatalf("offline Load: %v", err)
	}
	if !replay.Offline || !replay.Stale || replay.StaleReason != StaleReasonOffline {
		t.Fatalf("offline flags = offline:%v stale:%v reason:%q", replay.Offline, replay.Stale, replay.StaleReason)
	}
	if replay.Revision != 5 || !replay.FetchedAt.Equal(state.FetchedAt) || len(replay.Packages) != 1 {
		t.Fatalf("offline replay snapshot = %+v", replay)
	}
	if replay.ManifestSHA256 != sha256Hex(manifest) || replay.SignatureSHA256 != sha256Hex(sig) {
		t.Fatalf("offline replay digests mismatch")
	}
	if len(h.fetcher.Calls()) != 2 {
		t.Fatalf("offline load added fetcher calls: %d", len(h.fetcher.Calls()))
	}
	after := snapshotServiceTree(t, h.base)
	assertServiceTreesEqual(t, "offline replay", before, after)
}

func TestServiceLocalOnlineAndOfflineZeroWrites(t *testing.T) {
	localLocation := filepath.Join(t.TempDir(), "local-source")
	h := newServiceHarness(t, localLocation)
	manifest := serviceManifestBytes(3, "example")
	sig := []byte("local-sig-v1")
	h.local.Artifacts(manifest, sig)
	svc := h.newService(nil)

	snap, err := svc.Load(context.Background(), Request{Source: h.source})
	if err != nil {
		t.Fatalf("local online Load: %v", err)
	}
	if snap.Offline || snap.Stale || snap.Revision != 3 {
		t.Fatalf("local online snapshot: %+v", snap)
	}
	calls := h.local.Calls()
	if len(calls) != 2 {
		t.Fatalf("local reads = %d, want 2", len(calls))
	}
	if calls[0].Name != "manifest.json" || calls[0].MaxBytes != h.source.Limits.ManifestBytes || calls[0].Root != h.source.Location {
		t.Fatalf("manifest local call = %+v", calls[0])
	}
	if calls[1].Name != "manifest.json.sig" || calls[1].MaxBytes != h.source.Limits.SignatureBytes || calls[1].Root != h.source.Location {
		t.Fatalf("signature local call = %+v", calls[1])
	}
	state, found, err := LoadStateReadOnly(context.Background(), h.source.StatePath, h.source.ID)
	if err != nil || !found || state.Revision != 3 {
		t.Fatalf("state after local online: found=%v err=%v state=%+v", found, err, state)
	}
	if _, err := os.Stat(h.blobPath(sha256Hex(manifest))); err != nil {
		t.Fatalf("local online manifest blob missing: %v", err)
	}
	if _, err := os.Stat(h.blobPath(sha256Hex(sig))); err != nil {
		t.Fatalf("local online signature blob missing: %v", err)
	}

	// Local offline with an accepted state reads the local files, verifies,
	// and writes nothing.
	before := snapshotServiceTree(t, h.base)
	h.clock.Set(testServiceTime1)
	replay, err := svc.Load(context.Background(), Request{Source: h.source, Offline: true})
	if err != nil {
		t.Fatalf("local offline Load: %v", err)
	}
	if !replay.Offline || !replay.Stale || replay.Revision != 3 || replay.StaleReason != StaleReasonOffline {
		t.Fatalf("local offline snapshot: %+v", replay)
	}
	if !replay.FetchedAt.Equal(state.FetchedAt) {
		t.Fatalf("local offline same-revision FetchedAt = %v, want state %v", replay.FetchedAt, state.FetchedAt)
	}
	after := snapshotServiceTree(t, h.base)
	assertServiceTreesEqual(t, "local offline", before, after)
	if len(h.local.Calls()) != 4 {
		t.Fatalf("local read calls = %d, want 4", len(h.local.Calls()))
	}
	if len(h.fetcher.Calls()) != 0 {
		t.Fatalf("local source invoked fetcher")
	}

	// Local offline with no state/cache still returns a verified snapshot and
	// creates neither state nor cache.
	fresh := newServiceHarness(t, localLocation)
	fresh.local.Artifacts(manifest, sig)
	freshSvc := fresh.newService(nil)
	freshBefore := snapshotServiceTree(t, fresh.base)
	freshSnap, err := freshSvc.Load(context.Background(), Request{Source: fresh.source, Offline: true})
	if err != nil {
		t.Fatalf("fresh local offline Load: %v", err)
	}
	if !freshSnap.Offline || !freshSnap.Stale || freshSnap.Revision != 3 || !freshSnap.FetchedAt.Equal(testServiceTime0) {
		t.Fatalf("fresh local offline snapshot: %+v", freshSnap)
	}
	freshAfter := snapshotServiceTree(t, fresh.base)
	assertServiceTreesEqual(t, "fresh local offline", freshBefore, freshAfter)
	if _, err := os.Stat(fresh.source.StatePath); !os.IsNotExist(err) {
		t.Fatalf("local offline created state: %v", err)
	}
	if _, err := os.Stat(fresh.cacheRoot); !os.IsNotExist(err) {
		t.Fatalf("local offline created cache root: %v", err)
	}
}

func TestServiceLocalOfflineRevisionAndConfigChecks(t *testing.T) {
	localLocation := filepath.Join(t.TempDir(), "local-source")
	manifest5 := serviceManifestBytes(5, "example")
	sig5 := []byte("local-sig-5")
	manifest4 := serviceManifestBytes(4, "example")
	manifest5Different := serviceManifestBytesDifferent(5)
	manifest6 := serviceManifestBytes(6, "example")

	t.Run("rollback rejected without writes", func(t *testing.T) {
		h := newServiceHarness(t, localLocation)
		h.seedCommitted(manifest5, sig5, testServiceTime0, testServiceTime0)
		h.local.Artifacts(manifest4, []byte("local-sig-4"))
		before := snapshotServiceTree(t, h.base)
		_, err := h.newService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		serviceCodeAndDiagnostic(t, err, CodeVerificationFailed, DiagnosticManifestRollback)
		assertServiceTreesEqual(t, "local rollback", before, snapshotServiceTree(t, h.base))
	})

	t.Run("equivocation rejected without writes", func(t *testing.T) {
		h := newServiceHarness(t, localLocation)
		h.seedCommitted(manifest5, sig5, testServiceTime0, testServiceTime0)
		h.local.Artifacts(manifest5Different, []byte("local-sig-equiv"))
		before := snapshotServiceTree(t, h.base)
		_, err := h.newService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		serviceCodeAndDiagnostic(t, err, CodeVerificationFailed, DiagnosticManifestEquivocation)
		assertServiceTreesEqual(t, "local equivocation", before, snapshotServiceTree(t, h.base))
	})

	t.Run("config mismatch rejected without writes", func(t *testing.T) {
		h := newServiceHarness(t, localLocation)
		bad := &State{
			Schema:              SchemaStateV1,
			SourceID:            h.source.ID,
			ConfigSHA256:        strings.Repeat("ab", 32),
			Revision:            5,
			GeneratedAt:         testServiceGeneratedAt,
			FetchedAt:           testServiceTime0,
			VerifiedAt:          testServiceTime0,
			VerifiedFingerprint: testServicePrimaryFingerprint,
			ManifestBlob:        strings.Repeat("cd", 32),
			SignatureBlob:       strings.Repeat("ef", 32),
			ManifestSize:        1,
			SignatureSize:       1,
		}
		h.seedStateOnly(bad)
		h.local.Artifacts(manifest5, sig5)
		before := snapshotServiceTree(t, h.base)
		_, err := h.newService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		serviceCodeAndDiagnostic(t, err, CodeVerificationFailed, DiagnosticConfigMismatch)
		if len(h.local.Calls()) != 0 {
			t.Fatalf("config mismatch performed local reads")
		}
		assertServiceTreesEqual(t, "local config mismatch", before, snapshotServiceTree(t, h.base))
	})

	t.Run("higher revision accepted offline without state update", func(t *testing.T) {
		h := newServiceHarness(t, localLocation)
		seeded := h.seedCommitted(manifest5, sig5, testServiceTime0, testServiceTime0)
		h.local.Artifacts(manifest6, []byte("local-sig-6"))
		before := snapshotServiceTree(t, h.base)
		h.clock.Set(testServiceTime1)
		snap, err := h.newService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		if err != nil {
			t.Fatalf("local offline higher Load: %v", err)
		}
		if !snap.Offline || !snap.Stale || snap.Revision != 6 || !snap.FetchedAt.Equal(testServiceTime1) {
			t.Fatalf("local offline higher snapshot: %+v", snap)
		}
		assertServiceTreesEqual(t, "local offline higher", before, snapshotServiceTree(t, h.base))
		state, found, err := LoadStateReadOnly(context.Background(), h.source.StatePath, h.source.ID)
		if err != nil || !found || state.Revision != seeded.Revision {
			t.Fatalf("local offline updated state: found=%v err=%v state=%+v", found, err, state)
		}
	})
}

func TestServiceRemoteOfflineMissingConfigAndCorruptCache(t *testing.T) {
	manifest := serviceManifestBytes(5, "example")
	sig := []byte("remote-sig-5")

	t.Run("missing state", func(t *testing.T) {
		h := newServiceHarness(t, "")
		before := snapshotServiceTree(t, h.base)
		_, err := h.newService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		serviceCodeAndDiagnostic(t, err, CodeOfflineMetadataUnavailable, "")
		if len(h.fetcher.Calls()) != 0 {
			t.Fatalf("offline missing state invoked fetcher")
		}
		assertServiceTreesEqual(t, "offline missing state", before, snapshotServiceTree(t, h.base))
		if _, err := os.Stat(h.cacheRoot); !os.IsNotExist(err) {
			t.Fatalf("offline missing state created cache root: %v", err)
		}
	})

	t.Run("config mismatch", func(t *testing.T) {
		h := newServiceHarness(t, "")
		state := h.seedCommitted(manifest, sig, testServiceTime0, testServiceTime0)
		state.ConfigSHA256 = strings.Repeat("12", 32)
		if err := WriteStateAtomic(h.source.StatePath, state); err != nil {
			t.Fatal(err)
		}
		before := snapshotServiceTree(t, h.base)
		_, err := h.newService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		serviceCodeAndDiagnostic(t, err, CodeVerificationFailed, DiagnosticConfigMismatch)
		assertServiceTreesEqual(t, "offline config mismatch", before, snapshotServiceTree(t, h.base))
	})

	t.Run("missing cache blob", func(t *testing.T) {
		h := newServiceHarness(t, "")
		h.seedCommitted(manifest, sig, testServiceTime0, testServiceTime0)
		if err := os.Remove(h.blobPath(sha256Hex(manifest))); err != nil {
			t.Fatal(err)
		}
		before := snapshotServiceTree(t, h.base)
		_, err := h.newService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		serviceCodeAndDiagnostic(t, err, CodeOfflineMetadataUnavailable, "")
		assertServiceTreesEqual(t, "offline missing blob", before, snapshotServiceTree(t, h.base))
		if _, err := os.Stat(filepath.Join(h.cacheRoot, "quarantine")); err != nil {
			// cache root existed from seeding; offline must not add quarantine entries
			t.Fatalf("cache root missing unexpectedly: %v", err)
		}
		entries, err := os.ReadDir(filepath.Join(h.cacheRoot, "quarantine"))
		if err != nil || len(entries) != 0 {
			t.Fatalf("offline replay wrote quarantine entries: %v %v", entries, err)
		}
	})

	t.Run("corrupt cache blob digest", func(t *testing.T) {
		h := newServiceHarness(t, "")
		h.seedCommitted(manifest, sig, testServiceTime0, testServiceTime0)
		path := h.blobPath(sha256Hex(manifest))
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		corrupt := append([]byte(nil), manifest...)
		corrupt[len(corrupt)-2] ^= 0x01
		if err := os.WriteFile(path, corrupt, 0o400); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o400); err != nil {
			t.Fatal(err)
		}
		before := snapshotServiceTree(t, h.base)
		_, err := h.newService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		serviceCodeAndDiagnostic(t, err, CodeVerificationFailed, "")
		after := snapshotServiceTree(t, h.base)
		assertServiceTreesEqual(t, "offline corrupt digest", before, after)
		if got, e := os.ReadFile(path); e != nil || !bytes.Equal(got, corrupt) {
			t.Fatalf("corrupt blob was modified or quarantined: %v %q", e, got)
		}
		entries, err := os.ReadDir(filepath.Join(h.cacheRoot, "quarantine"))
		if err != nil || len(entries) != 0 {
			t.Fatalf("offline replay quarantined corrupt blob: %v %v", entries, err)
		}
	})

	t.Run("corrupt cache blob size", func(t *testing.T) {
		h := newServiceHarness(t, "")
		h.seedCommitted(manifest, sig, testServiceTime0, testServiceTime0)
		path := h.blobPath(sha256Hex(manifest))
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, manifest[:len(manifest)-1], 0o400); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o400); err != nil {
			t.Fatal(err)
		}
		before := snapshotServiceTree(t, h.base)
		_, err := h.newService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		serviceCodeAndDiagnostic(t, err, CodeVerificationFailed, "")
		assertServiceTreesEqual(t, "offline corrupt size", before, snapshotServiceTree(t, h.base))
	})

	t.Run("symlinked cache blob is rejected without following or modifying", func(t *testing.T) {
		h := newServiceHarness(t, "")
		h.seedCommitted(manifest, sig, testServiceTime0, testServiceTime0)
		outside := filepath.Join(h.base, "outside-manifest.json")
		if err := os.WriteFile(outside, manifest, 0o600); err != nil {
			t.Fatal(err)
		}
		path := h.blobPath(sha256Hex(manifest))
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, path); err != nil {
			t.Fatal(err)
		}
		before := snapshotServiceTree(t, h.base)
		_, err := h.newService(nil).Load(context.Background(), Request{Source: h.source, Offline: true})
		serviceCodeAndDiagnostic(t, err, CodeVerificationFailed, "")
		assertServiceTreesEqual(t, "offline symlink blob", before, snapshotServiceTree(t, h.base))
		if got, e := os.ReadFile(outside); e != nil || !bytes.Equal(got, manifest) {
			t.Fatalf("symlink target modified: %v", e)
		}
	})
}

func TestServiceRevisionRollbackEquivocationAndIdempotentRefresh(t *testing.T) {
	h := newServiceHarness(t, "")
	manifest5 := serviceManifestBytes(5, "example")
	sig5 := []byte("sig-rev5-v1")
	h.fetcher.Artifacts(manifest5, sig5)
	svc := h.newService(nil)
	if _, err := svc.Load(context.Background(), Request{Source: h.source}); err != nil {
		t.Fatalf("initial online Load: %v", err)
	}
	initialState, found, err := LoadStateReadOnly(context.Background(), h.source.StatePath, h.source.ID)
	if err != nil || !found {
		t.Fatalf("initial state: found=%v err=%v", found, err)
	}

	// Lower revision -> rollback diagnostic, state/cache untouched.
	manifest4 := serviceManifestBytes(4, "example")
	h.fetcher.Artifacts(manifest4, []byte("sig-rev4"))
	before := snapshotServiceTree(t, h.base)
	h.clock.Set(testServiceTime1)
	_, err = svc.Load(context.Background(), Request{Source: h.source})
	serviceCodeAndDiagnostic(t, err, CodeVerificationFailed, DiagnosticManifestRollback)
	assertServiceTreesEqual(t, "rollback", before, snapshotServiceTree(t, h.base))

	// Same revision different manifest bytes -> equivocation diagnostic.
	manifest5Different := serviceManifestBytesDifferent(5)
	h.fetcher.Artifacts(manifest5Different, []byte("sig-rev5-equiv"))
	_, err = svc.Load(context.Background(), Request{Source: h.source})
	serviceCodeAndDiagnostic(t, err, CodeVerificationFailed, DiagnosticManifestEquivocation)
	assertServiceTreesEqual(t, "equivocation", before, snapshotServiceTree(t, h.base))

	// Same revision same manifest bytes -> idempotent refresh updates
	// FetchedAt/VerifiedAt/VerifiedFingerprint and signature blob without
	// changing revision or manifest digest.
	sig5b := []byte("sig-rev5-v2-re-signed")
	h.fetcher.Artifacts(manifest5, sig5b)
	h.verifier.SetFingerprint(testServiceSecondFingerprint)
	snap, err := svc.Load(context.Background(), Request{Source: h.source})
	if err != nil {
		t.Fatalf("idempotent refresh: %v", err)
	}
	if snap.Offline || snap.Stale || snap.Revision != 5 || !snap.FetchedAt.Equal(testServiceTime1) {
		t.Fatalf("idempotent snapshot: %+v", snap)
	}
	if snap.ManifestSHA256 != sha256Hex(manifest5) || snap.SignatureSHA256 != sha256Hex(sig5b) {
		t.Fatalf("idempotent snapshot digests mismatch")
	}
	stateAfterIdem, found, err := LoadStateReadOnly(context.Background(), h.source.StatePath, h.source.ID)
	if err != nil || !found {
		t.Fatalf("state after idempotent: found=%v err=%v", found, err)
	}
	if stateAfterIdem.Revision != initialState.Revision ||
		stateAfterIdem.ManifestBlob != initialState.ManifestBlob ||
		stateAfterIdem.ManifestSize != initialState.ManifestSize ||
		stateAfterIdem.GeneratedAt != initialState.GeneratedAt {
		t.Fatalf("idempotent refresh changed revision/manifest binding:\n before=%+v\n after=%+v", initialState, stateAfterIdem)
	}
	if !stateAfterIdem.FetchedAt.Equal(testServiceTime1) || !stateAfterIdem.VerifiedAt.Equal(testServiceTime1) {
		t.Fatalf("idempotent timestamps not updated: %+v", stateAfterIdem)
	}
	if stateAfterIdem.VerifiedFingerprint != testServiceSecondFingerprint {
		t.Fatalf("idempotent VerifiedFingerprint = %q, want second fingerprint", stateAfterIdem.VerifiedFingerprint)
	}
	if stateAfterIdem.SignatureBlob != sha256Hex(sig5b) || stateAfterIdem.SignatureSize != int64(len(sig5b)) {
		t.Fatalf("idempotent signature binding mismatch: %+v", stateAfterIdem)
	}
	if got, err := os.ReadFile(h.blobPath(sha256Hex(sig5b))); err != nil || !bytes.Equal(got, sig5b) {
		t.Fatalf("idempotent signature blob missing: %v", err)
	}

	// Higher revision -> accepted and state advances.
	manifest6 := serviceManifestBytes(6, "example")
	sig6 := []byte("sig-rev6")
	h.fetcher.Artifacts(manifest6, sig6)
	h.verifier.SetFingerprint(testServicePrimaryFingerprint)
	h.clock.Set(testServiceTime2)
	snap6, err := svc.Load(context.Background(), Request{Source: h.source})
	if err != nil {
		t.Fatalf("higher revision Load: %v", err)
	}
	if snap6.Revision != 6 || !snap6.FetchedAt.Equal(testServiceTime2) {
		t.Fatalf("higher snapshot: %+v", snap6)
	}
	state6, _, err := LoadStateReadOnly(context.Background(), h.source.StatePath, h.source.ID)
	if err != nil || state6.Revision != 6 || state6.ManifestBlob != sha256Hex(manifest6) ||
		state6.VerifiedFingerprint != testServicePrimaryFingerprint {
		t.Fatalf("higher state: %+v err=%v", state6, err)
	}
}

func TestServiceOnlineConfigMismatchFailsClosedBeforeFetch(t *testing.T) {
	h := newServiceHarness(t, "")
	bad := &State{
		Schema:              SchemaStateV1,
		SourceID:            h.source.ID,
		ConfigSHA256:        strings.Repeat("34", 32),
		Revision:            5,
		GeneratedAt:         testServiceGeneratedAt,
		FetchedAt:           testServiceTime0,
		VerifiedAt:          testServiceTime0,
		VerifiedFingerprint: testServicePrimaryFingerprint,
		ManifestBlob:        strings.Repeat("cd", 32),
		SignatureBlob:       strings.Repeat("ef", 32),
		ManifestSize:        1,
		SignatureSize:       1,
	}
	h.seedStateOnly(bad)
	h.fetcher.SetFn(func(context.Context, string, int64) ([]byte, error) {
		t.Error("fetch attempted despite config mismatch")
		return nil, errors.New("fetch forbidden")
	})
	before := snapshotServiceTree(t, h.base)
	_, err := h.newService(nil).Load(context.Background(), Request{Source: h.source})
	serviceCodeAndDiagnostic(t, err, CodeVerificationFailed, DiagnosticConfigMismatch)
	if len(h.fetcher.Calls()) != 0 || len(h.local.Calls()) != 0 {
		t.Fatalf("config mismatch performed fetch/read")
	}
	assertServiceTreesEqual(t, "online config mismatch", before, snapshotServiceTree(t, h.base))
}

func TestServiceValidateSourceHookPreventsCommit(t *testing.T) {
	t.Run("false at start prevents fetch and writes", func(t *testing.T) {
		h := newServiceHarness(t, "")
		h.fetcher.Artifacts(serviceManifestBytes(1, "example"), []byte("sig"))
		hookCalls := 0
		var gotID, gotSHA string
		svc := h.newService(func(o *Options) {
			o.ValidateSource = func(_ context.Context, sourceID, configSHA string) (bool, error) {
				hookCalls++
				gotID, gotSHA = sourceID, configSHA
				return false, nil
			}
		})
		before := snapshotServiceTree(t, h.base)
		_, err := svc.Load(context.Background(), Request{Source: h.source})
		serviceCodeAndDiagnostic(t, err, CodeSourceUnavailable, "")
		if hookCalls != 1 || gotID != "example" || gotSHA != h.configSHA() {
			t.Fatalf("hook calls=%d id=%q sha=%q", hookCalls, gotID, gotSHA)
		}
		if len(h.fetcher.Calls()) != 0 {
			t.Fatalf("hook false still fetched")
		}
		assertServiceTreesEqual(t, "hook false", before, snapshotServiceTree(t, h.base))
		if _, err := os.Stat(h.source.StatePath); !os.IsNotExist(err) {
			t.Fatalf("hook false wrote state: %v", err)
		}
		if _, err := os.Stat(h.cacheRoot); !os.IsNotExist(err) {
			t.Fatalf("hook false wrote cache: %v", err)
		}
	})

	t.Run("false after fetch/lock aborts commit without state or cache", func(t *testing.T) {
		h := newServiceHarness(t, "")
		h.fetcher.Artifacts(serviceManifestBytes(1, "example"), []byte("sig"))
		hookCalls := 0
		svc := h.newService(func(o *Options) {
			o.ValidateSource = func(context.Context, string, string) (bool, error) {
				hookCalls++
				return hookCalls == 1, nil
			}
		})
		_, err := svc.Load(context.Background(), Request{Source: h.source})
		serviceCodeAndDiagnostic(t, err, CodeSourceUnavailable, "")
		if hookCalls != 2 {
			t.Fatalf("hook calls = %d, want 2", hookCalls)
		}
		if len(h.fetcher.Calls()) != 2 || h.verifier.Calls() != 1 {
			t.Fatalf("fetch/verify calls = %d/%d", len(h.fetcher.Calls()), h.verifier.Calls())
		}
		if _, err := os.Stat(h.source.StatePath); !os.IsNotExist(err) {
			t.Fatalf("aborted commit wrote state: %v", err)
		}
		if _, err := os.Stat(h.cacheRoot); !os.IsNotExist(err) {
			t.Fatalf("aborted commit wrote cache: %v", err)
		}
	})

	t.Run("hook error maps to source.unavailable", func(t *testing.T) {
		h := newServiceHarness(t, "")
		boom := errors.New("source registry changed")
		svc := h.newService(func(o *Options) {
			o.ValidateSource = func(context.Context, string, string) (bool, error) {
				return false, boom
			}
		})
		before := snapshotServiceTree(t, h.base)
		_, err := svc.Load(context.Background(), Request{Source: h.source})
		serviceCodeAndDiagnostic(t, err, CodeSourceUnavailable, "")
		if !errors.Is(err, boom) {
			t.Fatalf("hook error cause not preserved: %v", err)
		}
		if strings.Contains(err.Error(), "source registry changed") {
			t.Fatalf("hook error message leaked cause: %q", err.Error())
		}
		assertServiceTreesEqual(t, "hook error", before, snapshotServiceTree(t, h.base))
	})

	t.Run("local online hook false prevents local reads and commit", func(t *testing.T) {
		h := newServiceHarness(t, filepath.Join(t.TempDir(), "local-source"))
		h.local.Artifacts(serviceManifestBytes(1, "example"), []byte("sig"))
		svc := h.newService(func(o *Options) {
			o.ValidateSource = func(context.Context, string, string) (bool, error) { return false, nil }
		})
		before := snapshotServiceTree(t, h.base)
		_, err := svc.Load(context.Background(), Request{Source: h.source})
		serviceCodeAndDiagnostic(t, err, CodeSourceUnavailable, "")
		if len(h.local.Calls()) != 0 {
			t.Fatalf("local hook false performed local reads")
		}
		assertServiceTreesEqual(t, "local hook false", before, snapshotServiceTree(t, h.base))
	})
}

func TestServiceTransportFallbackMatrix(t *testing.T) {
	manifest5 := serviceManifestBytes(5, "example")
	sig5 := []byte("sig-rev5-v1")

	availabilityErrors := []struct {
		name string
		err  error
	}{
		{"wrapped availability", WrapAvailability(errors.New("transport down"))},
		{"timeout", fmt.Errorf("outer: %w", httpsfetch.ErrTimeout)},
		{"resolve", fmt.Errorf("outer: %w", httpsfetch.ErrResolve)},
		{"transport", fmt.Errorf("outer: %w", httpsfetch.ErrTransport)},
		{"response read", fmt.Errorf("outer: %w", httpsfetch.ErrResponseRead)},
	}
	for _, tc := range availabilityErrors {
		t.Run("allowed/"+tc.name, func(t *testing.T) {
			h := newServiceHarness(t, "")
			seeded := h.seedCommitted(manifest5, sig5, testServiceTime0, testServiceTime0)
			h.fetcher.SetFn(func(context.Context, string, int64) ([]byte, error) {
				return nil, tc.err
			})
			before := snapshotServiceTree(t, h.base)
			h.clock.Set(testServiceTime1)
			snap, err := h.newService(nil).Load(context.Background(), Request{
				Source:                 h.source,
				AllowTransportFallback: true,
			})
			if err != nil {
				t.Fatalf("fallback Load: %v", err)
			}
			if snap.Offline || !snap.Stale || snap.StaleReason != testServiceStaleReasonFallback {
				t.Fatalf("fallback flags = offline:%v stale:%v reason:%q", snap.Offline, snap.Stale, snap.StaleReason)
			}
			if snap.Revision != seeded.Revision || !snap.FetchedAt.Equal(seeded.FetchedAt) {
				t.Fatalf("fallback snapshot revision/fetchedAt = %d/%v, want %d/%v",
					snap.Revision, snap.FetchedAt, seeded.Revision, seeded.FetchedAt)
			}
			if snap.ManifestSHA256 != sealedDigest(manifest5) || snap.SignatureSHA256 != sealedDigest(sig5) {
				t.Fatalf("fallback snapshot digests mismatch")
			}
			calls := h.fetcher.Calls()
			if len(calls) != 1 || calls[0].URL != testServiceManifestURL {
				t.Fatalf("fallback fetch calls = %+v", calls)
			}
			assertServiceTreesEqual(t, "transport fallback", before, snapshotServiceTree(t, h.base))
		})

		t.Run("denied/"+tc.name, func(t *testing.T) {
			h := newServiceHarness(t, "")
			h.seedCommitted(manifest5, sig5, testServiceTime0, testServiceTime0)
			h.fetcher.SetFn(func(context.Context, string, int64) ([]byte, error) {
				return nil, tc.err
			})
			before := snapshotServiceTree(t, h.base)
			_, err := h.newService(nil).Load(context.Background(), Request{Source: h.source})
			serviceCodeAndDiagnostic(t, err, CodeSourceUnavailable, "")
			if len(h.fetcher.Calls()) != 1 {
				t.Fatalf("denied fallback fetch calls = %d", len(h.fetcher.Calls()))
			}
			assertServiceTreesEqual(t, "denied fallback", before, snapshotServiceTree(t, h.base))
		})
	}

	nonAvailability := []struct {
		name string
		err  error
	}{
		{"status", fmt.Errorf("outer: %w", httpsfetch.ErrStatus)},
		{"tls", fmt.Errorf("outer: %w", httpsfetch.ErrTLS)},
		{"redirect", fmt.Errorf("outer: %w", httpsfetch.ErrRedirect)},
		{"too large", fmt.Errorf("outer: %w", httpsfetch.ErrTooLarge)},
		{"blocked", fmt.Errorf("outer: %w", httpsfetch.ErrBlockedAddress)},
		{"invalid url", fmt.Errorf("outer: %w", httpsfetch.ErrInvalidURL)},
		{"plain", errors.New("plain fetch failure")},
		{"joined timeout status", errors.Join(httpsfetch.ErrTimeout, httpsfetch.ErrStatus)},
	}
	for _, tc := range nonAvailability {
		t.Run("no-fallback/"+tc.name, func(t *testing.T) {
			h := newServiceHarness(t, "")
			h.seedCommitted(manifest5, sig5, testServiceTime0, testServiceTime0)
			h.fetcher.SetFn(func(context.Context, string, int64) ([]byte, error) {
				return nil, tc.err
			})
			before := snapshotServiceTree(t, h.base)
			_, err := h.newService(nil).Load(context.Background(), Request{
				Source:                 h.source,
				AllowTransportFallback: true,
			})
			serviceCodeAndDiagnostic(t, err, CodeSourceUnavailable, "")
			assertServiceTreesEqual(t, "no-fallback nonavailability", before, snapshotServiceTree(t, h.base))
		})
	}

	t.Run("canceled context never falls back", func(t *testing.T) {
		h := newServiceHarness(t, "")
		h.seedCommitted(manifest5, sig5, testServiceTime0, testServiceTime0)
		ctx, cancel := context.WithCancel(context.Background())
		h.fetcher.SetFn(func(context.Context, string, int64) ([]byte, error) {
			cancel()
			return nil, fmt.Errorf("outer: %w", httpsfetch.ErrTransport)
		})
		before := snapshotServiceTree(t, h.base)
		_, err := h.newService(nil).Load(ctx, Request{
			Source:                 h.source,
			AllowTransportFallback: true,
		})
		serviceCodeAndDiagnostic(t, err, CodeCancelled, "")
		if len(h.fetcher.Calls()) != 1 {
			t.Fatalf("canceled fallback fetch calls = %d", len(h.fetcher.Calls()))
		}
		assertServiceTreesEqual(t, "canceled fallback", before, snapshotServiceTree(t, h.base))
	})

	t.Run("signature fetch availability error never falls back", func(t *testing.T) {
		h := newServiceHarness(t, "")
		h.seedCommitted(manifest5, sig5, testServiceTime0, testServiceTime0)
		manifest6 := serviceManifestBytes(6, "example")
		h.fetcher.SetFn(func(_ context.Context, url string, _ int64) ([]byte, error) {
			if url == testServiceManifestURL {
				return manifest6, nil
			}
			return nil, fmt.Errorf("sig: %w", httpsfetch.ErrTransport)
		})
		before := snapshotServiceTree(t, h.base)
		_, err := h.newService(nil).Load(context.Background(), Request{
			Source:                 h.source,
			AllowTransportFallback: true,
		})
		serviceCodeAndDiagnostic(t, err, CodeSourceUnavailable, "")
		calls := h.fetcher.Calls()
		if len(calls) != 2 {
			t.Fatalf("signature fallback fetch calls = %d, want 2", len(calls))
		}
		if h.verifier.Calls() != 0 {
			t.Fatalf("signature fetch failure still verified bytes")
		}
		assertServiceTreesEqual(t, "signature no fallback", before, snapshotServiceTree(t, h.base))
	})

	t.Run("fallback cache unavailable returns original source.unavailable", func(t *testing.T) {
		h := newServiceHarness(t, "")
		h.fetcher.SetFn(func(context.Context, string, int64) ([]byte, error) {
			return nil, fmt.Errorf("down: %w", httpsfetch.ErrTransport)
		})
		before := snapshotServiceTree(t, h.base)
		_, err := h.newService(nil).Load(context.Background(), Request{
			Source:                 h.source,
			AllowTransportFallback: true,
		})
		serviceCodeAndDiagnostic(t, err, CodeSourceUnavailable, "")
		assertServiceTreesEqual(t, "fallback missing cache", before, snapshotServiceTree(t, h.base))
	})

	t.Run("fallback corrupt cache returns original source.unavailable without writes", func(t *testing.T) {
		h := newServiceHarness(t, "")
		h.seedCommitted(manifest5, sig5, testServiceTime0, testServiceTime0)
		path := h.blobPath(sha256Hex(manifest5))
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		corrupt := append([]byte(nil), manifest5...)
		corrupt[len(corrupt)-2] ^= 0x01
		if err := os.WriteFile(path, corrupt, 0o400); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o400); err != nil {
			t.Fatal(err)
		}
		h.fetcher.SetFn(func(context.Context, string, int64) ([]byte, error) {
			return nil, fmt.Errorf("down: %w", httpsfetch.ErrTimeout)
		})
		before := snapshotServiceTree(t, h.base)
		_, err := h.newService(nil).Load(context.Background(), Request{
			Source:                 h.source,
			AllowTransportFallback: true,
		})
		serviceCodeAndDiagnostic(t, err, CodeSourceUnavailable, "")
		assertServiceTreesEqual(t, "fallback corrupt cache", before, snapshotServiceTree(t, h.base))
	})

	t.Run("no fallback for trust failure", func(t *testing.T) {
		h := newServiceHarness(t, "")
		h.seedCommitted(manifest5, sig5, testServiceTime0, testServiceTime0)
		manifest6 := serviceManifestBytes(6, "example")
		h.fetcher.Artifacts(manifest6, []byte("bad-sig"))
		h.verifier.SetFn(func(context.Context, sigverify.VerifyMaterial) (sigverify.GPGResult, error) {
			return sigverify.GPGResult{
				ExitCode: 1,
				Status:   []byte("[GNUPG:] NEWSIG\n[GNUPG:] BADSIG 123456789ABCDEF0 Test <t@example.invalid>\n"),
			}, nil
		})
		before := snapshotServiceTree(t, h.base)
		_, err := h.newService(nil).Load(context.Background(), Request{
			Source:                 h.source,
			AllowTransportFallback: true,
		})
		serviceCodeAndDiagnostic(t, err, CodeVerificationFailed, "")
		assertServiceTreesEqual(t, "no fallback trust", before, snapshotServiceTree(t, h.base))
	})

	t.Run("no fallback for schema failure", func(t *testing.T) {
		h := newServiceHarness(t, "")
		h.seedCommitted(manifest5, sig5, testServiceTime0, testServiceTime0)
		h.fetcher.Artifacts([]byte(`{"schema":"not-v1"}`), []byte("sig-bad-schema"))
		before := snapshotServiceTree(t, h.base)
		_, err := h.newService(nil).Load(context.Background(), Request{
			Source:                 h.source,
			AllowTransportFallback: true,
		})
		serviceCodeAndDiagnostic(t, err, CodeVerificationFailed, "")
		assertServiceTreesEqual(t, "no fallback schema", before, snapshotServiceTree(t, h.base))
	})

	t.Run("no fallback for revision rollback", func(t *testing.T) {
		h := newServiceHarness(t, "")
		h.seedCommitted(manifest5, sig5, testServiceTime0, testServiceTime0)
		h.fetcher.Artifacts(serviceManifestBytes(4, "example"), []byte("sig-rev4"))
		before := snapshotServiceTree(t, h.source.StatePath, h.cacheRoot)
		_, err := h.newService(nil).Load(context.Background(), Request{
			Source:                 h.source,
			AllowTransportFallback: true,
		})
		serviceCodeAndDiagnostic(t, err, CodeVerificationFailed, DiagnosticManifestRollback)
		// The online commit path acquires the per-source lock before
		// re-evaluating revision; state and cache remain unchanged.
		assertServiceTreesEqual(t, "no fallback revision", before, snapshotServiceTree(t, h.source.StatePath, h.cacheRoot))
	})
}

// sealedDigest is a tiny alias helper to keep test expressions short.
func sealedDigest(data []byte) string { return sha256Hex(data) }

func TestServiceOnlineCommitFailureLeavesNoNewState(t *testing.T) {
	h := newServiceHarness(t, "")
	h.fetcher.Artifacts(serviceManifestBytes(1, "example"), []byte("sig"))
	// A regular file at CacheRoot makes cache.Open fail before state commit.
	if err := os.WriteFile(h.cacheRoot, []byte("not a cache dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshotServiceTree(t, h.base)
	_, err := h.newService(nil).Load(context.Background(), Request{Source: h.source})
	serviceCodeAndDiagnostic(t, err, CodeIOError, "")
	if _, err := os.Stat(h.source.StatePath); !os.IsNotExist(err) {
		t.Fatalf("failed commit wrote source state: %v", err)
	}
	after := snapshotServiceTree(t, h.base)
	// Only the persistent lock file and its private locks directory may appear.
	for path := range after {
		if _, existed := before[path]; existed {
			continue
		}
		rel, relErr := filepath.Rel(h.base, path)
		if relErr != nil {
			t.Fatalf("rel path: %v", relErr)
		}
		if rel == filepath.Join("state", "sources", "locks") ||
			rel == filepath.Join("state", "sources", "locks", "source-example.lock") {
			continue
		}
		t.Fatalf("failed commit created unexpected path %s", rel)
	}
}

func TestServiceStateWriteFailureLeavesNoNewState(t *testing.T) {
	h := newServiceHarness(t, "")
	manifest := serviceManifestBytes(1, "example")
	sig := []byte("sig-state-failure")
	h.fetcher.Artifacts(manifest, sig)
	// A year beyond state schema range makes WriteStateAtomic validation fail
	// after cache blobs were committed, exercising state-stage failure.
	h.clock.Set(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC))
	_, err := h.newService(nil).Load(context.Background(), Request{Source: h.source})
	serviceCodeAndDiagnostic(t, err, CodeStateCorrupt, DiagnosticStateCorrupt)
	if _, statErr := os.Stat(h.source.StatePath); !os.IsNotExist(statErr) {
		t.Fatalf("state write failure left a state file: %v", statErr)
	}
	if got, readErr := os.ReadFile(h.blobPath(sha256Hex(manifest))); readErr != nil || !bytes.Equal(got, manifest) {
		t.Fatalf("blobs were not committed before state failure: %v", readErr)
	}
	if got, readErr := os.ReadFile(h.blobPath(sha256Hex(sig))); readErr != nil || !bytes.Equal(got, sig) {
		t.Fatalf("signature blob was not committed before state failure: %v", readErr)
	}
}

func TestServiceSourceValidationLimitsAndLocalErrors(t *testing.T) {
	t.Run("invalid limits rejected before fetch", func(t *testing.T) {
		cases := []struct {
			name string
			mod  func(*Source)
		}{
			{"manifest zero", func(s *Source) { s.Limits.ManifestBytes = 0 }},
			{"signature zero", func(s *Source) { s.Limits.SignatureBytes = 0 }},
			{"manifest over hard", func(s *Source) { s.Limits.ManifestBytes = (16 << 20) + 1 }},
			{"signature over hard", func(s *Source) { s.Limits.SignatureBytes = (1 << 20) + 1 }},
			{"max packages zero", func(s *Source) { s.Limits.MaxPackages = 0 }},
			{"max package bytes over", func(s *Source) { s.Limits.MaxPackageBytes = (16 << 30) + 1 }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				h := newServiceHarness(t, "")
				tc.mod(&h.source)
				h.fetcher.SetFn(func(context.Context, string, int64) ([]byte, error) {
					t.Error("fetch attempted for invalid limits")
					return nil, errors.New("forbidden")
				})
				before := snapshotServiceTree(t, h.base)
				_, err := h.newService(nil).Load(context.Background(), Request{Source: h.source})
				serviceCodeAndDiagnostic(t, err, CodeSourceUnavailable, "")
				if len(h.fetcher.Calls()) != 0 {
					t.Fatalf("invalid limits fetched")
				}
				assertServiceTreesEqual(t, "invalid limits", before, snapshotServiceTree(t, h.base))
			})
		}
	})

	t.Run("local reader errors and oversize responses map to source.unavailable", func(t *testing.T) {
		h := newServiceHarness(t, filepath.Join(t.TempDir(), "local-source"))
		h.local.SetFn(func(context.Context, string, string, int64) ([]byte, error) {
			return nil, errors.New("missing local file")
		})
		before := snapshotServiceTree(t, h.base)
		_, err := h.newService(nil).Load(context.Background(), Request{Source: h.source})
		serviceCodeAndDiagnostic(t, err, CodeSourceUnavailable, "")
		assertServiceTreesEqual(t, "local error", before, snapshotServiceTree(t, h.base))

		h2 := newServiceHarness(t, filepath.Join(t.TempDir(), "local-source"))
		h2.source.Limits.ManifestBytes = 10
		h2.local.SetFn(func(context.Context, string, string, int64) ([]byte, error) {
			return bytes.Repeat([]byte("x"), 11), nil
		})
		before2 := snapshotServiceTree(t, h2.base)
		_, err = h2.newService(nil).Load(context.Background(), Request{Source: h2.source})
		serviceCodeAndDiagnostic(t, err, CodeSourceUnavailable, "")
		assertServiceTreesEqual(t, "local oversize", before2, snapshotServiceTree(t, h2.base))
	})

	t.Run("offline local does not invoke fetcher and hook denial applies", func(t *testing.T) {
		h := newServiceHarness(t, filepath.Join(t.TempDir(), "local-source"))
		h.local.Artifacts(serviceManifestBytes(1, "example"), []byte("sig"))
		h.fetcher.SetFn(func(context.Context, string, int64) ([]byte, error) {
			t.Error("local offline invoked fetcher")
			return nil, errors.New("forbidden")
		})
		svc := h.newService(func(o *Options) {
			o.ValidateSource = func(context.Context, string, string) (bool, error) { return false, nil }
		})
		before := snapshotServiceTree(t, h.base)
		_, err := svc.Load(context.Background(), Request{Source: h.source, Offline: true})
		serviceCodeAndDiagnostic(t, err, CodeSourceUnavailable, "")
		assertServiceTreesEqual(t, "local offline hook", before, snapshotServiceTree(t, h.base))
	})
}

func TestNewRejectsInvalidCacheRoot(t *testing.T) {
	for _, root := range []string{"", "relative/cache", "/", "/a/../b", "/bad\x00path"} {
		if _, err := New(Options{CacheRoot: root}); err == nil {
			t.Fatalf("New accepted invalid cache root %q", root)
		}
	}
	root := filepath.Join(t.TempDir(), "cache")
	svc, err := New(Options{CacheRoot: root})
	if err != nil || svc == nil {
		t.Fatalf("New(valid root) = (%v, %v)", svc, err)
	}
	if svc.local == nil || svc.fetcher == nil || svc.verifier == nil || svc.now == nil {
		t.Fatalf("New did not populate defaults: %+v", svc)
	}
}

func TestServiceToLoadedSourceConversion(t *testing.T) {
	if ToLoadedSource(nil) != nil {
		t.Fatal("ToLoadedSource(nil) != nil")
	}
	fetched := testServiceTime0
	snap := &Snapshot{
		SourceID:  "example",
		Revision:  7,
		FetchedAt: fetched,
		Packages: []external.Package{{
			Name:     "example-cli",
			Version:  "1.0-1",
			Arch:     "x86_64",
			Filename: "example-cli-1.0-1-x86_64.pkg.tar.zst",
			URL:      "packages/example-cli-1.0-1-x86_64.pkg.tar.zst",
			SHA256:   testServicePackageSHA,
			Size:     1234,
		}},
		Offline:     true,
		Stale:       true,
		StaleReason: "transport_fallback",
	}
	loaded := ToLoadedSource(snap)
	if loaded == nil {
		t.Fatal("ToLoadedSource returned nil")
	}
	if loaded.Revision != int64(7) || loaded.Offline != true || loaded.Stale != true ||
		loaded.StaleReason != "transport_fallback" || loaded.FetchedAt == nil || !loaded.FetchedAt.Equal(fetched) {
		t.Fatalf("converted loaded source mismatch: %+v", loaded)
	}
	if len(loaded.Packages) != 1 || loaded.Packages[0].Name != "example-cli" ||
		loaded.Packages[0].URL != snap.Packages[0].URL || loaded.Packages[0].Size != 1234 {
		t.Fatalf("converted packages mismatch: %+v", loaded.Packages)
	}
	// Mutating the converted slice or pointer must not alias the snapshot.
	loaded.Packages[0].Name = "mutated"
	*loaded.FetchedAt = testServiceTime1
	if snap.Packages[0].Name != "example-cli" || !snap.FetchedAt.Equal(testServiceTime0) {
		t.Fatalf("ToLoadedSource aliased snapshot data")
	}
	methodLoaded := snap.ToLoadedSource()
	if methodLoaded == nil || methodLoaded.Packages[0].Name != "example-cli" {
		t.Fatalf("Snapshot.ToLoadedSource mismatch: %+v", methodLoaded)
	}
	empty := &Snapshot{FetchedAt: fetched}
	emptyLoaded := ToLoadedSource(empty)
	if emptyLoaded.Packages == nil || len(emptyLoaded.Packages) != 0 {
		t.Fatalf("empty snapshot packages = %#v, want non-nil empty", emptyLoaded.Packages)
	}
}
