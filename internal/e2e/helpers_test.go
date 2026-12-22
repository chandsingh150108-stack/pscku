package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"pscku/internal/app"
	"pscku/internal/aur"
	"pscku/internal/doctor"
	"pscku/internal/elevation"
	"pscku/internal/keyring"
	"pscku/internal/pacman"
	"pscku/internal/pacmanconf"
	"pscku/internal/tty"
)

var fixedNow = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

const (
	secretEnvName  = "PSCKU_TEST_SECRET"
	secretEnvValue = "env-secret-value-987654321"
	rawSecretToken = "raw-secret-token-123456789"
)

func envMap(kv map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		v, ok := kv[key]
		return v, ok
	}
}

type recordedCall struct {
	name string
	args []string
}

type fakeRunner struct {
	mu    sync.Mutex
	calls []recordedCall
	fn    func(ctx context.Context, name string, args ...string) (pacman.Result, error)
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) (pacman.Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, recordedCall{name: name, args: append([]string(nil), args...)})
	fn := f.fn
	f.mu.Unlock()
	if fn == nil {
		return pacman.Result{ExitCode: 1, Stderr: "unexpected runner call"}, errors.New("unexpected runner call")
	}
	return fn(ctx, name, args...)
}

func (f *fakeRunner) recorded() []recordedCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]recordedCall, len(f.calls))
	for i, c := range f.calls {
		out[i] = recordedCall{name: c.name, args: append([]string(nil), c.args...)}
	}
	return out
}

func (f *fakeRunner) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeRunner) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

type fakeElevation struct {
	mu      sync.Mutex
	calls   []elevation.Request
	streams []elevation.Streams
	result  elevation.Result
	err     error
	fn      func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error)
}

func (f *fakeElevation) Run(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	f.streams = append(f.streams, streams)
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req, streams)
	}
	return f.result, f.err
}

func (f *fakeElevation) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeElevation) recorded() []elevation.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]elevation.Request, len(f.calls))
	copy(out, f.calls)
	return out
}

type fakeAUR struct {
	mu          sync.Mutex
	searchCalls []string
	infoCalls   [][]string
	searchFn    func(ctx context.Context, query string) ([]aur.Package, error)
	infoFn      func(ctx context.Context, names ...string) ([]aur.Package, error)
}

func (f *fakeAUR) Search(ctx context.Context, query string) ([]aur.Package, error) {
	f.mu.Lock()
	f.searchCalls = append(f.searchCalls, query)
	fn := f.searchFn
	f.mu.Unlock()
	if fn == nil {
		return nil, nil
	}
	return fn(ctx, query)
}

func (f *fakeAUR) Info(ctx context.Context, names ...string) ([]aur.Package, error) {
	f.mu.Lock()
	f.infoCalls = append(f.infoCalls, append([]string(nil), names...))
	fn := f.infoFn
	f.mu.Unlock()
	if fn == nil {
		return nil, nil
	}
	return fn(ctx, names...)
}

func (f *fakeAUR) searchCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.searchCalls)
}

func (f *fakeAUR) infoCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.infoCalls)
}

type fakeGPG struct {
	mu      sync.Mutex
	fpr     string
	calls   [][]string
	lastEnv []string
}

func (f *fakeGPG) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string(nil), args...))
	f.lastEnv = append([]string(nil), env...)
	fpr := f.fpr
	f.mu.Unlock()
	if name != keyring.GPGBinary {
		return nil, errors.New("unexpected gpg binary")
	}
	home := ""
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--homedir" {
			home = args[i+1]
		}
	}
	isListKeys := false
	isListSecret := false
	isImport := false
	for _, a := range args {
		switch a {
		case "--list-keys":
			isListKeys = true
		case "--list-secret-keys":
			isListSecret = true
		case "--import":
			isImport = true
		}
	}
	if isListSecret {
		return []byte{}, nil
	}
	if isListKeys {
		if fpr == "" {
			return []byte{}, nil
		}
		keyLine := fmt.Sprintf("pub:u:2048:1:0123456789ABCDEF:1600000000::u:::scESC::::::23::0:\nfpr:::::::::%s:\n", fpr)
		return []byte(keyLine), nil
	}
	if isImport {
		if home == "" {
			return nil, errors.New("missing homedir")
		}
		if err := os.WriteFile(filepath.Join(home, "pubring.kbx"), []byte("fake-public-keyring"), 0o600); err != nil {
			return nil, err
		}
		status := "[GNUPG:] IMPORT_OK " + fpr + " 1\n" +
			"[GNUPG:] IMPORT_RES 1 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
		return []byte(status), nil
	}
	return nil, errors.New("unexpected gpg arguments")
}

func (f *fakeGPG) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeGPG) environment() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.lastEnv...)
}

type fakeDoctorRunner struct {
	mu    sync.Mutex
	calls []string
	fn    func(name string, args []string) (doctor.Result, error)
}

func (f *fakeDoctorRunner) Run(ctx context.Context, name string, args ...string) (doctor.Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(name, args)
	}
	switch filepath.Base(name) {
	case "pacman":
		return doctor.Result{Stdout: "Pacman v6.1.0 - libalpm v14.0.0\n"}, nil
	case "pacman-conf":
		return doctor.Result{Stdout: "pacman-conf v6.1.0\n"}, nil
	default:
		return doctor.Result{ExitCode: 1}, errors.New("unexpected tool")
	}
}

func fakePacmanConf() *pacmanconf.Config {
	return &pacmanconf.Config{
		Options: pacmanconf.Options{
			Architecture: []string{"x86_64"},
			RootDir:      "/",
			DBPath:       "/var/lib/pacman",
			CacheDir:     "/var/cache/pacman/pkg",
			GPGDir:       "/etc/pacman.d/gnupg",
		},
		Repositories: []pacmanconf.Repository{{Name: "core"}, {Name: "extra"}},
	}
}

type testEnv struct {
	t      *testing.T
	root   string
	env    map[string]string
	deps   app.Deps
	stdout *bytes.Buffer
	stderr *bytes.Buffer
	runner *fakeRunner
	elev   *fakeElevation
	aur    *fakeAUR
	gpg    *fakeGPG
	euid   int
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	mkdirPrivate(t, home)
	e := &testEnv{
		t:      t,
		root:   root,
		stdout: &bytes.Buffer{},
		stderr: &bytes.Buffer{},
		runner: &fakeRunner{},
		elev:   &fakeElevation{},
		aur:    &fakeAUR{},
		gpg:    &fakeGPG{},
		euid:   os.Geteuid(),
	}
	e.env = map[string]string{
		"HOME":            home,
		"XDG_CONFIG_HOME": filepath.Join(root, "config"),
		"XDG_STATE_HOME":  filepath.Join(root, "state"),
		"XDG_CACHE_HOME":  filepath.Join(root, "cache"),
		"NO_COLOR":        "1",
		"TERM":            "dumb",
		secretEnvName:     secretEnvValue,
	}
	e.deps = app.Deps{
		Stdout:           e.stdout,
		Stderr:           e.stderr,
		LookupEnv:        envMap(e.env),
		Euid:             func() int { return e.euid },
		Now:              func() time.Time { return fixedNow },
		Runner:           e.runner,
		AURClient:        e.aur,
		Elevation:        e.elev,
		KeyringRunner:    e.gpg,
		PacmanConfig:     fakePacmanConf(),
		SystemConfigPath: filepath.Join(root, "missing-system-config.json"),
	}
	return e
}

func (e *testEnv) enableTTY() {
	e.deps.TTY = tty.TTYState{Stdin: true, Stdout: true, Stderr: true}
}

func (e *testEnv) setStdin(input string) {
	e.deps.Stdin = strings.NewReader(input)
}

func (e *testEnv) run(argv ...string) (int, string, string) {
	e.t.Helper()
	e.stdout.Reset()
	e.stderr.Reset()
	a := app.New(e.deps)
	code := a.Run(context.Background(), argv)
	return code, e.stdout.String(), e.stderr.String()
}

func (e *testEnv) resetCalls() {
	e.runner.reset()
	e.aur.mu.Lock()
	e.aur.searchCalls = nil
	e.aur.infoCalls = nil
	e.aur.mu.Unlock()
}

type trackingReader struct {
	mu    sync.Mutex
	data  []byte
	reads int
}

func newTrackingReader(s string) *trackingReader {
	return &trackingReader{data: []byte(s)}
}

func (r *trackingReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reads++
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func (r *trackingReader) readCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reads
}

func mkdirPrivate(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func fileMode600(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func writeUserConfig(t *testing.T, e *testEnv, body string) {
	t.Helper()
	dir := filepath.Join(e.root, "config", "pscku")
	mkdirPrivate(t, dir)
	fileMode600(t, filepath.Join(dir, "config.json"), body)
}

func writeRawRegistry(t *testing.T, e *testEnv, body string) {
	t.Helper()
	dir := filepath.Join(e.root, "config", "pscku")
	mkdirPrivate(t, dir)
	fileMode600(t, filepath.Join(dir, "sources.json"), body)
}

func decodeEnvelope(t *testing.T, stdout string) map[string]any {
	t.Helper()
	if stdout == "" {
		t.Fatalf("expected JSON envelope on stdout, got empty output")
	}
	if !strings.HasSuffix(stdout, "\n") {
		t.Fatalf("JSON stdout must end with a newline, got %q", stdout)
	}
	body := strings.TrimSuffix(stdout, "\n")
	if strings.Contains(body, "\n") {
		t.Fatalf("JSON stdout must contain exactly one JSON object on one line, got %q", stdout)
	}
	dec := json.NewDecoder(strings.NewReader(stdout))
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		t.Fatalf("decode JSON envelope %q: %v", stdout, err)
	}
	if strings.TrimSpace(string(raw)) != strings.TrimSpace(stdout) {
		t.Fatalf("stdout contains data outside the single JSON object: %q", stdout)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		t.Fatalf("stdout contains more than one JSON value: %q", stdout)
	}
	trimmed := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(trimmed, "{") || !strings.HasSuffix(trimmed, "}") {
		t.Fatalf("stdout JSON is not an object: %q", stdout)
	}
	var env map[string]any
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("decode envelope object %q: %v", stdout, err)
	}
	if env["schema"] != "pscku.output.v1" {
		t.Fatalf("schema = %v, want pscku.output.v1", env["schema"])
	}
	for _, key := range []string{"schema", "ok", "command", "data", "error", "warnings"} {
		if _, ok := env[key]; !ok {
			t.Fatalf("envelope missing %q: %v", key, env)
		}
	}
	if len(env) != 6 {
		t.Fatalf("envelope has unexpected top-level keys: %v", env)
	}
	return env
}

func envelopeErrorCode(t *testing.T, env map[string]any) string {
	t.Helper()
	if env["ok"] != false {
		t.Fatalf("expected ok=false envelope, got %v", env)
	}
	if env["data"] != nil {
		t.Fatalf("failure data must be null, got %v", env)
	}
	errObj, ok := env["error"].(map[string]any)
	if !ok {
		t.Fatalf("missing error object: %v", env)
	}
	if len(errObj) != 3 {
		t.Fatalf("error object must contain exactly code/message/details: %v", errObj)
	}
	code, _ := errObj["code"].(string)
	if code == "" {
		t.Fatalf("missing error code: %v", errObj)
	}
	if msg, _ := errObj["message"].(string); msg == "" {
		t.Fatalf("missing error message: %v", errObj)
	}
	if _, ok := errObj["details"].(map[string]any); !ok {
		t.Fatalf("error details must be an object: %v", errObj)
	}
	return code
}

func requireSuccessEnvelope(t *testing.T, code int, stdout, stderr, wantCommand string) (map[string]any, map[string]any) {
	t.Helper()
	if code != 0 {
		t.Fatalf("exit = %d, want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
	env := decodeEnvelope(t, stdout)
	if env["ok"] != true {
		t.Fatalf("expected ok=true envelope: %v", env)
	}
	if env["error"] != nil {
		t.Fatalf("success error must be null: %v", env)
	}
	if env["command"] != wantCommand {
		t.Fatalf("command = %v, want %q", env["command"], wantCommand)
	}
	data, ok := env["data"].(map[string]any)
	if !ok {
		t.Fatalf("success data must be an object: %v", env["data"])
	}
	return env, data
}

func requireErrorEnvelope(t *testing.T, code int, stdout, stderr string, wantExit int, wantCode string, wantCommand any) (map[string]any, map[string]any) {
	t.Helper()
	if code != wantExit {
		t.Fatalf("exit = %d, want %d; stdout=%q stderr=%q", code, wantExit, stdout, stderr)
	}
	env := decodeEnvelope(t, stdout)
	gotCode := envelopeErrorCode(t, env)
	if gotCode != wantCode {
		t.Fatalf("error code = %q, want %q; envelope=%v", gotCode, wantCode, env)
	}
	if wantCommand == nil {
		if env["command"] != nil {
			t.Fatalf("command = %v, want null", env["command"])
		}
	} else if env["command"] != wantCommand {
		t.Fatalf("command = %v, want %v", env["command"], wantCommand)
	}
	if strings.TrimSpace(stderr) == "" {
		t.Fatalf("human diagnostic must be written to stderr")
	}
	if !strings.Contains(stderr, wantCode) {
		t.Fatalf("stderr diagnostic missing error code %q: %q", wantCode, stderr)
	}
	errObj, _ := env["error"].(map[string]any)
	details, _ := errObj["details"].(map[string]any)
	return env, details
}

func requireHumanError(t *testing.T, code int, stdout, stderr string, wantExit int, wantCode string) {
	t.Helper()
	if code != wantExit {
		t.Fatalf("exit = %d, want %d; stdout=%q stderr=%q", code, wantExit, stdout, stderr)
	}
	if stdout != "" {
		t.Fatalf("human failure must keep stdout empty, got %q", stdout)
	}
	if !strings.Contains(stderr, wantCode) {
		t.Fatalf("stderr missing error code %q: %q", wantCode, stderr)
	}
}

func containsArg(args []string, want string) bool {
	for _, arg := range args {
		if arg == want {
			return true
		}
	}
	return false
}

func indexOfArg(args []string, want string) int {
	for i, arg := range args {
		if arg == want {
			return i
		}
	}
	return -1
}

func assertReadOnlyPacmanCall(t *testing.T, name string, args []string) {
	t.Helper()
	if name != "pacman" {
		t.Fatalf("unexpected executable %q in args %v", name, args)
	}
	if len(args) == 0 {
		t.Fatalf("pacman called with empty argv")
	}
	switch args[0] {
	case "-Ss", "-Si", "-Q", "-Qu":
	default:
		t.Fatalf("unexpected non-read-only pacman query argv: %v", args)
	}
	colorIdx := indexOfArg(args, "--color")
	if colorIdx < 0 || colorIdx+1 >= len(args) || args[colorIdx+1] != "never" {
		t.Fatalf("pacman read query must pin --color never: %v", args)
	}
	for _, arg := range args {
		switch {
		case arg == "--noconfirm", arg == "--confirm", arg == "--needed",
			arg == "-Syu", arg == "-Sy", arg == "-S", arg == "-R", arg == "-Rns", arg == "-U",
			strings.HasPrefix(arg, "--root="), strings.HasPrefix(arg, "--dbpath="):
			t.Fatalf("forbidden pacman argument %q in argv %v", arg, args)
		}
	}
}

func assertNoSecretLeak(t *testing.T, stdout, stderr string, alsoForbidden ...string) {
	t.Helper()
	combined := stdout + "\n" + stderr
	forbidden := append([]string{secretEnvName + "=" + secretEnvValue, secretEnvValue, rawSecretToken}, alsoForbidden...)
	for _, secret := range forbidden {
		if secret == "" {
			continue
		}
		if strings.Contains(combined, secret) {
			t.Fatalf("secret %q leaked in output: stdout=%q stderr=%q", secret, stdout, stderr)
		}
	}
}

func snapshotTree(t *testing.T, root string) []string {
	t.Helper()
	var entries []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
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
		var uid, gid, nlink uint64
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			uid = uint64(st.Uid)
			gid = uint64(st.Gid)
			nlink = uint64(st.Nlink)
		}
		detail := ""
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			target, lerr := os.Readlink(path)
			if lerr != nil {
				return lerr
			}
			detail = "link=" + target
		case info.Mode().IsRegular():
			f, oerr := os.Open(path)
			if oerr != nil {
				return oerr
			}
			h := sha256.New()
			_, cerr := io.Copy(h, f)
			closeErr := f.Close()
			if cerr != nil {
				return cerr
			}
			if closeErr != nil {
				return closeErr
			}
			detail = fmt.Sprintf("sha256=%x", h.Sum(nil))
		}
		entries = append(entries, fmt.Sprintf("%s|%s|%d|%d|uid=%d|gid=%d|nlink=%d|%s",
			rel, info.Mode().String(), info.Size(), info.ModTime().UnixNano(), uid, gid, nlink, detail))
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return entries
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// --- Real built-binary helpers ------------------------------------------------

var (
	binDir      string
	binPath     string
	binBuildErr error
	binNoGo     bool
)

func TestMain(m *testing.M) {
	buildTestBinary()
	code := m.Run()
	if binDir != "" {
		_ = os.RemoveAll(binDir)
	}
	os.Exit(code)
}

func findModuleRoot() (string, error) {
	if wd, err := os.Getwd(); err == nil {
		dir := wd
		for {
			if _, statErr := os.Stat(filepath.Join(dir, "go.mod")); statErr == nil {
				return dir, nil
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return "", errors.New("module root with go.mod not found")
}

func buildTestBinary() {
	root, err := findModuleRoot()
	if err != nil {
		binBuildErr = err
		return
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		candidate := filepath.Join(runtime.GOROOT(), "bin", "go")
		if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
			goBin = candidate
		} else {
			binNoGo = true
			return
		}
	}
	dir, err := os.MkdirTemp("", "pscku-e2e-bin-")
	if err != nil {
		binBuildErr = fmt.Errorf("create binary temp dir: %w", err)
		return
	}
	outPath := filepath.Join(dir, "pscku")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, goBin, "build", "-buildvcs=false", "-o", outPath, "./cmd/pscku")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	output, buildErr := cmd.CombinedOutput()
	if buildErr != nil {
		_ = os.RemoveAll(dir)
		binBuildErr = fmt.Errorf("go build ./cmd/pscku failed: %w\n%s", buildErr, output)
		return
	}
	binDir = dir
	binPath = outPath
}

func requireBinary(t *testing.T) string {
	t.Helper()
	if binNoGo {
		t.Skip("go toolchain not found; skipping built-binary test")
	}
	if binBuildErr != nil {
		t.Fatalf("%v", binBuildErr)
	}
	if binPath == "" {
		t.Fatal("test binary was not built")
	}
	return binPath
}

const pacmanShimScript = `#!/bin/sh
printf 'BEGIN\n' >> "$PSCKU_SHIM_LOG"
for a in "$@"; do
  printf 'ARG:%s\n' "$a" >> "$PSCKU_SHIM_LOG"
done
mode="$PSCKU_SHIM_MODE"
if [ "$mode" = "success" ]; then
  case "$1" in
    -Ss) printf 'core/app 1.0-1\n    Fast app\n' ;;
    -Si) printf 'Repository : core\nName : app\nVersion : 1.0-1\nArchitecture : x86_64\nDescription : Fast app\n' ;;
    -Q) printf 'zlib 1.3-1\napp 1.0-1\n' ;;
    -Qu) printf 'app 1.0-1 -> 2.0-1\n' ;;
    *) printf 'unexpected pacman args\n' >&2; exit 1 ;;
  esac
  exit 0
fi
if [ "$mode" = "dryrun" ]; then
  case "$1" in
    -Ss) printf 'core/app 1.0-1\n    Fast app\n' ;;
    -Si) printf 'Repository : core\nName : app\nVersion : 1.0-1\nArchitecture : x86_64\nDescription : Fast app\n' ;;
    -Q) printf 'other 0.1-1\n' ;;
    -Qu) printf '' ;;
    *) printf 'unexpected pacman args\n' >&2; exit 1 ;;
  esac
  exit 0
fi
if [ "$mode" = "notfound_secret" ]; then
  case "$1" in
    -Si) printf 'error: target not found: missing\nraw=raw-secret-token-123456789 env=%s\n' "$PSCKU_TEST_SECRET" >&2; exit 1 ;;
    *) printf 'unexpected pacman args\n' >&2; exit 1 ;;
  esac
fi
printf 'unknown shim mode: %s\n' "$mode" >&2
exit 2
`

type binaryEnv struct {
	t       *testing.T
	root    string
	shimDir string
	logPath string
	env     []string
}

func newBinaryEnv(t *testing.T, mode string) *binaryEnv {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	shimDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(shimDir, 0o755); err != nil {
		t.Fatalf("mkdir shim dir: %v", err)
	}
	shimPath := filepath.Join(shimDir, "pacman")
	if err := os.WriteFile(shimPath, []byte(pacmanShimScript), 0o755); err != nil {
		t.Fatalf("write pacman shim: %v", err)
	}
	if err := os.Chmod(shimPath, 0o755); err != nil {
		t.Fatalf("chmod pacman shim: %v", err)
	}
	logPath := filepath.Join(root, "shim.log")
	env := []string{
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(root, "config"),
		"XDG_STATE_HOME=" + filepath.Join(root, "state"),
		"XDG_CACHE_HOME=" + filepath.Join(root, "cache"),
		"PATH=" + shimDir,
		"TERM=dumb",
		"NO_COLOR=1",
		"LC_ALL=C",
		"PSCKU_SHIM_LOG=" + logPath,
		"PSCKU_SHIM_MODE=" + mode,
		secretEnvName + "=" + secretEnvValue,
	}
	return &binaryEnv{t: t, root: root, shimDir: shimDir, logPath: logPath, env: env}
}

func (b *binaryEnv) run(args ...string) (int, string, string) {
	b.t.Helper()
	bin := requireBinary(b.t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append([]string(nil), b.env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.Stdin = nil
	err := cmd.Run()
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
	return code, stdout.String(), stderr.String()
}

func (b *binaryEnv) resetShimLog() {
	b.t.Helper()
	if err := os.Remove(b.logPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		b.t.Fatalf("remove shim log: %v", err)
	}
}

func (b *binaryEnv) shimCalls() [][]string {
	b.t.Helper()
	data, err := os.ReadFile(b.logPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		b.t.Fatalf("read shim log: %v", err)
	}
	var calls [][]string
	var cur []string
	inCall := false
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		switch {
		case line == "BEGIN":
			if inCall {
				calls = append(calls, cur)
			}
			cur = []string{}
			inCall = true
		case strings.HasPrefix(line, "ARG:"):
			if !inCall {
				b.t.Fatalf("malformed shim log: ARG outside call")
			}
			cur = append(cur, strings.TrimPrefix(line, "ARG:"))
		case line == "":
		default:
			b.t.Fatalf("malformed shim log line %q", line)
		}
	}
	if inCall {
		calls = append(calls, cur)
	}
	return calls
}

func (b *binaryEnv) assertNoShimCalls() {
	b.t.Helper()
	if calls := b.shimCalls(); len(calls) != 0 {
		b.t.Fatalf("unexpected pacman shim calls: %v", calls)
	}
}

func assertShimCalls(t *testing.T, got, want [][]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("shim pacman calls = %v, want %v", got, want)
	}
	for i := range want {
		if !equalStrings(got[i], want[i]) {
			t.Fatalf("shim call %d = %v, want %v", i, got[i], want[i])
		}
	}
}
