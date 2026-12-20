package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"pscku/internal/externalsource"
	"pscku/internal/keyring"
	"pscku/internal/sourceregistry"
)

// blockingImportRunner blocks the first gpg --import invocation so tests can
// deterministically hold the per-source lifecycle lock while a concurrent
// source add attempts to proceed.
type blockingImportRunner struct {
	delegate keyring.Runner
	entered  chan struct{}
	release  chan struct{}

	mu      sync.Mutex
	imports int
	blocked bool
}

func (r *blockingImportRunner) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	isImport := false
	for _, arg := range args {
		if arg == "--import" {
			isImport = true
			break
		}
	}
	if isImport {
		r.mu.Lock()
		r.imports++
		block := !r.blocked
		if block {
			r.blocked = true
		}
		r.mu.Unlock()
		if block {
			close(r.entered)
			select {
			case <-r.release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
	return r.delegate.Run(ctx, name, args, env)
}

func (r *blockingImportRunner) importCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.imports
}

func runAppWithBuffers(e *testEnv, ctx context.Context, argv ...string) (int, string, string) {
	deps := e.deps
	var stdout, stderr bytes.Buffer
	deps.Stdout = &stdout
	deps.Stderr = &stderr
	code := New(deps).Run(ctx, argv)
	return code, stdout.String(), stderr.String()
}

func TestSourceAddConcurrentSameIDRechecksUnderLifecycleLock(t *testing.T) {
	e := newTestEnv(t)
	fpr := strings.Repeat("c", 40)
	e.gpg.fpr = strings.ToUpper(fpr)
	keyPath := filepath.Join(e.root, "pubkey.gpg")
	if err := os.WriteFile(keyPath, minimalPublicKeyBytes(), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	blocker := &blockingImportRunner{
		delegate: e.gpg,
		entered:  make(chan struct{}),
		release:  make(chan struct{}),
	}
	e.deps.KeyringRunner = blocker
	location := "https://example.invalid/race/manifest.json"
	argv := []string{"--json", "source", "add", "race", location, "--fingerprint", fpr, "--key-file", keyPath}

	type runResult struct {
		code   int
		out    string
		errOut string
	}
	winnerCh := make(chan runResult, 1)
	go func() {
		code, out, errOut := runAppWithBuffers(e, context.Background(), argv...)
		winnerCh <- runResult{code: code, out: out, errOut: errOut}
	}()
	select {
	case <-blocker.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("winner source add never reached keyring import")
	}
	regPath := filepath.Join(e.root, "config", "pscku", "sources.json")
	if _, err := os.Lstat(regPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("registry exists while winner is blocked before store.Add: %v", err)
	}

	loserCh := make(chan runResult, 1)
	go func() {
		code, out, errOut := runAppWithBuffers(e, context.Background(), argv...)
		loserCh <- runResult{code: code, out: out, errOut: errOut}
	}()
	select {
	case r := <-loserCh:
		t.Fatalf("loser source add completed while winner held lifecycle lock: %+v", r)
	case <-time.After(80 * time.Millisecond):
	}

	close(blocker.release)
	var win runResult
	select {
	case win = <-winnerCh:
	case <-time.After(5 * time.Second):
		t.Fatal("winner source add did not complete")
	}
	if win.code != 0 {
		t.Fatalf("winner source add exit=%d stderr=%s out=%s", win.code, win.errOut, win.out)
	}
	winEnv := decodeEnvelope(t, win.out)
	if winEnv["ok"] != true {
		t.Fatalf("winner envelope = %v", winEnv)
	}

	keyDir := filepath.Join(e.root, "state", "pscku", "v1", "keyrings", "race")
	ringPath := filepath.Join(keyDir, "pubring.kbx")
	winnerRing, err := os.Lstat(ringPath)
	if err != nil {
		t.Fatalf("winner keyring ring missing: %v", err)
	}

	var lose runResult
	select {
	case lose = <-loserCh:
	case <-time.After(5 * time.Second):
		t.Fatal("loser source add did not complete after winner release")
	}
	if lose.code != 5 {
		t.Fatalf("loser source add exit=%d want 5 stderr=%s out=%s", lose.code, lose.errOut, lose.out)
	}
	loseEnv := decodeEnvelope(t, lose.out)
	if c := envelopeErrorCode(t, loseEnv); c != "source.exists" {
		t.Fatalf("loser source add code = %q, want source.exists", c)
	}
	if got := blocker.importCount(); got != 1 {
		t.Fatalf("concurrent source adds performed %d keyring imports, want 1", got)
	}

	loserRing, err := os.Lstat(ringPath)
	if err != nil {
		t.Fatalf("winner keyring ring removed by loser: %v", err)
	}
	if !os.SameFile(winnerRing, loserRing) {
		t.Fatalf("winner keyring ring was replaced by loser")
	}
	if data, err := os.ReadFile(ringPath); err != nil || string(data) != "fake-public-keyring" {
		t.Fatalf("winner keyring content = %q, %v", data, err)
	}
	dirInfo, err := os.Lstat(keyDir)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("winner keyring dir = %v, %v; want private 0700 directory", dirInfo, err)
	}
	reg := readRegistry(t, regPath)
	if len(reg.Sources) != 1 || reg.Sources[0].ID != "race" {
		t.Fatalf("registry after concurrent adds = %+v, want only race", reg.Sources)
	}
	lockPath := filepath.Join(e.root, "state", "pscku", "v1", "locks", "source-race.lock")
	if info, err := os.Lstat(lockPath); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("persistent source lock = %v, %v; want regular 0600", info, err)
	}
}

func TestSourceEnableDisableUsesSharedLifecycleLock(t *testing.T) {
	e := newTestEnv(t)
	regDir := filepath.Join(e.root, "config", "pscku")
	if err := os.MkdirAll(regDir, 0o700); err != nil {
		t.Fatalf("mkdir registry dir: %v", err)
	}
	if err := os.Chmod(regDir, 0o700); err != nil {
		t.Fatalf("chmod registry dir: %v", err)
	}
	regPath := filepath.Join(regDir, "sources.json")
	store, err := sourceregistry.Open(regPath)
	if err != nil {
		t.Fatalf("open registry: %v", err)
	}
	src, err := sourceregistry.NewSource("toggle", "https://example.invalid/toggle/manifest.json", []string{strings.Repeat("A", 40)}, nil)
	if err != nil {
		t.Fatalf("new source: %v", err)
	}
	if _, err := store.Add(src); err != nil {
		t.Fatalf("add source: %v", err)
	}

	locksDir := filepath.Join(e.root, "state", "pscku", "v1", "locks")
	held, err := externalsource.AcquireSourceLock(context.Background(), locksDir, "toggle", time.Second)
	if err != nil {
		t.Fatalf("hold lifecycle lock: %v", err)
	}
	locksDirHeld := true
	t.Cleanup(func() {
		if locksDirHeld {
			_ = held.Release()
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	e.stdout.Reset()
	e.stderr.Reset()
	code := New(e.deps).Run(ctx, []string{"--json", "source", "disable", "toggle"})
	cancel()
	out := e.stdout.String()
	if code != 3 {
		t.Fatalf("blocked source disable exit=%d want 3 out=%s", code, out)
	}
	env := decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "environment.lock_busy" {
		t.Fatalf("blocked source disable code = %q, want environment.lock_busy", c)
	}
	reg := readRegistry(t, regPath)
	if len(reg.Sources) != 1 || !reg.Sources[0].Enabled {
		t.Fatalf("blocked disable changed registry: %+v", reg.Sources)
	}
	fallbackLocks := filepath.Join(e.root, "state", "pscku", "v1", "sources", "locks")
	if _, err := os.Lstat(fallbackLocks); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("enable/disable used fallback state-adjacent locks dir: %v", err)
	}

	if err := held.Release(); err != nil {
		t.Fatalf("release held lifecycle lock: %v", err)
	}
	locksDirHeld = false
	code, out, errOut := e.run("--json", "source", "disable", "toggle")
	if code != 0 {
		t.Fatalf("source disable exit=%d stderr=%s out=%s", code, errOut, out)
	}
	reg = readRegistry(t, regPath)
	if len(reg.Sources) != 1 || reg.Sources[0].Enabled {
		t.Fatalf("source disable did not persist: %+v", reg.Sources)
	}
	code, out, errOut = e.run("--json", "source", "enable", "toggle")
	if code != 0 {
		t.Fatalf("source enable exit=%d stderr=%s out=%s", code, errOut, out)
	}
	reg = readRegistry(t, regPath)
	if len(reg.Sources) != 1 || !reg.Sources[0].Enabled {
		t.Fatalf("source enable did not persist: %+v", reg.Sources)
	}
	lockPath := filepath.Join(locksDir, "source-toggle.lock")
	if info, err := os.Lstat(lockPath); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("lifecycle lock %s = %v, %v; want regular 0600", lockPath, info, err)
	}
}
