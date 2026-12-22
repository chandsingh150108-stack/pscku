package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"pscku/internal/aur"
	"pscku/internal/elevation"
	"pscku/internal/keyring"
	"pscku/internal/pacman"
	"pscku/internal/pacmanconf"
	"pscku/internal/tty"
)

var fixedNow = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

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

func (f *fakeRunner) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeRunner) recorded() []recordedCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]recordedCall, len(f.calls))
	copy(out, f.calls)
	return out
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
		if f.fpr == "" {
			return []byte{}, nil
		}
		keyLine := fmt.Sprintf("pub:u:2048:1:0123456789ABCDEF:1600000000::u:::scESC::::::23::0:\nfpr:::::::::%s:\n", f.fpr)
		return []byte(keyLine), nil
	}
	if isImport {
		if home == "" {
			return nil, errors.New("missing homedir")
		}
		if err := os.WriteFile(filepath.Join(home, "pubring.kbx"), []byte("fake-public-keyring"), 0o600); err != nil {
			return nil, err
		}
		status := "[GNUPG:] IMPORT_OK " + f.fpr + " 1\n" +
			"[GNUPG:] IMPORT_RES 1 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
		return []byte(status), nil
	}
	return nil, errors.New("unexpected gpg arguments")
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
	deps   Deps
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
	tmp := filepath.Join(root, "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		t.Fatalf("mkdir tmp: %v", err)
	}
	t.Setenv("TMPDIR", tmp)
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
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	e.env = map[string]string{
		"HOME":            home,
		"XDG_CONFIG_HOME": filepath.Join(root, "config"),
		"XDG_STATE_HOME":  filepath.Join(root, "state"),
		"XDG_CACHE_HOME":  filepath.Join(root, "cache"),
		"NO_COLOR":        "1",
		"TERM":            "dumb",
	}
	e.deps = Deps{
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
	a := New(e.deps)
	code := a.Run(context.Background(), argv)
	return code, e.stdout.String(), e.stderr.String()
}

func decodeEnvelope(t *testing.T, stdout string) map[string]any {
	t.Helper()
	if strings.Count(stdout, "\n") != 1 || !strings.HasSuffix(stdout, "\n") {
		t.Fatalf("JSON stdout must be exactly one line, got %q", stdout)
	}
	var env map[string]any
	if err := json.Unmarshal([]byte(stdout), &env); err != nil {
		t.Fatalf("decode envelope %q: %v", stdout, err)
	}
	if env["schema"] != "pscku.output.v1" {
		t.Fatalf("schema = %v, want pscku.output.v1", env["schema"])
	}
	return env
}

func envelopeErrorCode(t *testing.T, env map[string]any) string {
	t.Helper()
	if env["ok"] != false {
		t.Fatalf("expected ok=false envelope, got %v", env)
	}
	if env["data"] != nil {
		t.Fatalf("failure data must be null, got %v", env["data"])
	}
	errObj, ok := env["error"].(map[string]any)
	if !ok {
		t.Fatalf("missing error object: %v", env)
	}
	code, _ := errObj["code"].(string)
	if code == "" {
		t.Fatalf("missing error code: %v", errObj)
	}
	return code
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

func TestHelpAndVersionNeverLoadConfig(t *testing.T) {
	e := newTestEnv(t)
	missingConfig := filepath.Join(e.root, "definitely-missing-config.json")

	code, out, errOut := e.run("--json", "--config", missingConfig, "help")
	if code != 0 {
		t.Fatalf("help exit = %d, stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	if env["ok"] != true || env["command"] != "help" {
		t.Fatalf("help envelope = %v", env)
	}
	data := env["data"].(map[string]any)
	if data["topic"] != "pscku" || !strings.Contains(data["text"].(string), "Usage:") {
		t.Fatalf("help data = %v", data)
	}

	code, out, errOut = e.run("--json", "--config", missingConfig, "version")
	if code != 0 {
		t.Fatalf("version exit = %d, stderr=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	if env["ok"] != true || env["command"] != "version" {
		t.Fatalf("version envelope = %v", env)
	}
	vdata := env["data"].(map[string]any)
	if vdata["name"] != "pscku" || vdata["version"] == "" {
		t.Fatalf("version data = %v", vdata)
	}

	code, out, errOut = e.run("--json", "--version", "--config", missingConfig)
	if code != 0 {
		t.Fatalf("--version exit = %d, stderr=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	if env["command"] != "version" || env["ok"] != true {
		t.Fatalf("--version envelope = %v", env)
	}

	// Bare invocation: terminals -> root help, non-terminals -> usage error.
	e.enableTTY()
	code, out, errOut = e.run()
	if code != 0 || !strings.Contains(out, "pscku") {
		t.Fatalf("bare TTY exit=%d out=%q err=%q", code, out, errOut)
	}
	e.deps.TTY = tty.TTYState{}
	code, out, errOut = e.run()
	if code != 2 || out != "" || !strings.Contains(errOut, "usage.no_command") {
		t.Fatalf("bare non-TTY exit=%d out=%q err=%q", code, out, errOut)
	}
}

func TestJSONSuccessAndErrorEnvelopes(t *testing.T) {
	e := newTestEnv(t)

	code, out, _ := e.run("--json", "bogus")
	if code != 2 {
		t.Fatalf("unknown command exit = %d, want 2", code)
	}
	env := decodeEnvelope(t, out)
	if code := envelopeErrorCode(t, env); code != "usage.unknown_command" {
		t.Fatalf("error code = %s", code)
	}
	if env["command"] != nil {
		t.Fatalf("unknown command envelope command = %v, want null", env["command"])
	}

	// Human mode writes errors to stderr and keeps stdout empty.
	code, out, errOut := e.run("bogus")
	if code != 2 || out != "" || !strings.Contains(errOut, "usage.unknown_command") {
		t.Fatalf("human error exit=%d out=%q err=%q", code, out, errOut)
	}

	// Config syntax error maps to exit 3 and preserves the command path.
	badConfig := filepath.Join(e.root, "bad-config.json")
	fileMode600(t, badConfig, "{not valid json")
	code, out, errOut = e.run("--json", "--config", badConfig, "list")
	if code != 3 {
		t.Fatalf("config error exit = %d, want 3 (stderr=%s)", code, errOut)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); !strings.HasPrefix(c, "config.") {
		t.Fatalf("config error code = %s", c)
	}
	if env["command"] != "list" {
		t.Fatalf("config error command = %v", env["command"])
	}

	// Missing package maps to exit 4.
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if name != "pacman" {
			t.Fatalf("unexpected command %s", name)
		}
		return pacman.Result{ExitCode: 1, Stderr: "error: target not found: missing\n"}, nil
	}
	code, out, _ = e.run("--json", "--source", "official", "info", "missing")
	if code != 4 {
		t.Fatalf("not found exit = %d, want 4", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "package.not_found" {
		t.Fatalf("not found code = %s", c)
	}

	// Non-interactive mutation maps to exit 5 before config loading.
	e.enableTTY()
	e.deps.Stdin = strings.NewReader("")
	code, out, _ = e.run("--json", "--no-input", "--config", filepath.Join(e.root, "missing.json"), "install", "app")
	if code != 5 {
		t.Fatalf("unattended exit = %d, want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "policy.unattended_unsupported" {
		t.Fatalf("unattended code = %s", c)
	}

	// Runtime failure maps to exit 1 without echoing child stderr.
	e.deps.TTY = tty.TTYState{}
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		return pacman.Result{ExitCode: 2, Stderr: "raw-child-secret-output"}, nil
	}
	code, out, _ = e.run("--json", "--source", "official", "search", "term")
	if code != 1 {
		t.Fatalf("runtime error exit = %d, want 1", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "runtime.error" {
		t.Fatalf("runtime error code = %s", c)
	}
	if strings.Contains(out, "raw-child-secret-output") {
		t.Fatalf("raw child output leaked into JSON: %s", out)
	}
}
