package e2e

// Independent helpers for the limited built-binary v0.5 orphan CLI tests.
//
// This harness is intentionally self-contained apart from the shared e2e
// binary builder and tree/snapshot utilities. It never supplies a usable
// pacman configuration, never invokes a package tool, and isolates every
// invocation inside a private temp root with hostile HOME/XDG/TMPDIR/cwd
// sentinels, forbidden tool shims, a loopback network sentinel, and secret
// canaries.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	indepOrphanVersion       = "0.5.0"
	indepOrphanSecretCanary  = "indep-orphan-env-secret-31415926"
	indepOrphanConfigCanary  = "indep-orphan-config-secret-27182818"
	indepOrphanProfileCanary = "indep-orphan-profile-secret-16180339"
	indepOrphanURLToken      = "indep-orphan-url-token-14142135"
	indepOrphanURLPassword   = "indep-orphan-url-password-17320508"
	indepOrphanShimLogEnv    = "PSCKU_INDEP_SHIM_LOG"
	indepOrphanSecretEnvName = "PSCKU_INDEP_TEST_SECRET"
	indepOrphanURLTokenEnv   = "PSCKU_INDEP_URL_TOKEN"
	indepOrphanURLCredsEnv   = "PSCKU_INDEP_URL_CREDENTIALS"
)

const indepOrphanShimScript = `#!/bin/sh
log="${` + indepOrphanShimLogEnv + `:?}"
{
  printf '%s\0' "${0##*/}"
  printf '%s\0' "$#"
  for a in "$@"; do
    printf '%s\0' "$a"
  done
} >> "$log"
printf 'forbidden shim invoked by limited independent orphan e2e: %s\n' "${0##*/}" >&2
exit 71
`

var indepOrphanForbiddenTools = []string{
	"pacman", "pacman-conf", "sudo", "pkexec", "git", "gpg", "bwrap",
	"makepkg", "podman", "systemd-nspawn", "curl", "wget", "ssh",
}

type indepOrphanToolCall struct {
	tool string
	args []string
}

type indepOrphanRunResult struct {
	exit   int
	stdout string
	stderr string
}

type indepOrphanEnv struct {
	root          string
	home          string
	tmpDir        string
	cwd           string
	binDir        string
	altRoot       string
	missingConfig string
	hostileConfig string
	logPath       string
	env           []string
	netCount      *atomic.Int64
	proxyURL      string
}

func newIndepOrphanEnv(t *testing.T) *indepOrphanEnv {
	t.Helper()

	root := t.TempDir()
	home := filepath.Join(root, "home")
	tmpDir := filepath.Join(root, "tmp")
	cwd := filepath.Join(root, "hostile-cwd")
	altRoot := filepath.Join(root, "alternate-root")
	binDir := filepath.Join(root, "bin")

	for _, dir := range []string{home, tmpDir, cwd, altRoot} {
		indepOrphanMkdirPrivate(t, dir)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir shim dir: %v", err)
	}
	if err := os.Chmod(binDir, 0o755); err != nil {
		t.Fatalf("chmod shim dir: %v", err)
	}
	for _, tool := range indepOrphanForbiddenTools {
		path := filepath.Join(binDir, tool)
		indepOrphanWriteFile(t, path, []byte(indepOrphanShimScript), 0o755)
	}

	// Hostile HOME/XDG/cwd/TMPDIR sentinels: any write, lock, log, state,
	// cache, config, or source-registry artifact is visible in tree snapshots.
	// Malformed config sentinels carry a canary so an accidental config read
	// changes behavior and leaks the canary into output.
	indepOrphanMkdirPrivate(t, filepath.Join(root, "config", "pscku"))
	indepOrphanMkdirPrivate(t, filepath.Join(root, "state", "pscku", "logs"))
	indepOrphanMkdirPrivate(t, filepath.Join(root, "state", "pscku", "v1"))
	indepOrphanMkdirPrivate(t, filepath.Join(root, "cache", "pscku", "v1"))

	hostileConfig := filepath.Join(root, "hostile-config.json")
	missingConfig := filepath.Join(root, "missing-config.json")
	logPath := filepath.Join(root, "shim.log")

	indepOrphanWriteFile(t, hostileConfig, []byte("{malformed "+indepOrphanConfigCanary+"\n"), 0o600)
	indepOrphanWriteFile(t, filepath.Join(root, "config", "pscku", "config.json"), []byte("{invalid "+indepOrphanConfigCanary+"\n"), 0o600)
	indepOrphanWriteFile(t, filepath.Join(root, "config", "pscku", "sources.json"), []byte("sentinel-sources\n"), 0o600)
	indepOrphanWriteFile(t, filepath.Join(root, "state", "pscku", "logs", "pscku.log"), []byte("sentinel-log\n"), 0o600)
	indepOrphanWriteFile(t, filepath.Join(root, "state", "pscku", "logs", "pscku-audit.log"), []byte("sentinel-audit\n"), 0o600)
	indepOrphanWriteFile(t, filepath.Join(root, "state", "pscku", "v1", "sentinel"), []byte("sentinel-state\n"), 0o600)
	indepOrphanWriteFile(t, filepath.Join(root, "cache", "pscku", "v1", "sentinel"), []byte("sentinel-cache\n"), 0o600)
	indepOrphanWriteFile(t, filepath.Join(home, ".profile"), []byte("sentinel-home\n"), 0o600)
	indepOrphanWriteFile(t, filepath.Join(home, ".config-sentinel"), []byte("sentinel-home-config\n"), 0o600)
	indepOrphanWriteFile(t, filepath.Join(tmpDir, "sentinel"), []byte("sentinel-tmp\n"), 0o600)
	indepOrphanWriteFile(t, filepath.Join(cwd, "sentinel"), []byte("sentinel-cwd\n"), 0o600)
	indepOrphanWriteFile(t, filepath.Join(cwd, "pacman.conf"), []byte("[options]\nHoldPkg = "+indepOrphanConfigCanary+"\n"), 0o600)
	indepOrphanWriteFile(t, filepath.Join(altRoot, "sentinel"), []byte("alternate-root-sentinel\n"), 0o600)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start loopback network sentinel: %v", err)
	}
	netCount := &atomic.Int64{}
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			netCount.Add(1)
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() { _ = listener.Close() })
	proxyURL := "http://" + listener.Addr().String()

	env := []string{
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(root, "config"),
		"XDG_STATE_HOME=" + filepath.Join(root, "state"),
		"XDG_CACHE_HOME=" + filepath.Join(root, "cache"),
		"TMPDIR=" + tmpDir,
		"PATH=" + binDir,
		"TERM=dumb",
		"NO_COLOR=1",
		"LC_ALL=C",
		"LANG=C",
		"TZ=UTC",
		"PSCKU_CONFIG=" + hostileConfig,
		"PSCKU_PROFILE=" + indepOrphanProfileCanary,
		"PSCKU_OFFLINE=1",
		indepOrphanShimLogEnv + "=" + logPath,
		secretEnvName + "=" + secretEnvValue,
		indepOrphanSecretEnvName + "=" + indepOrphanSecretCanary,
		indepOrphanURLTokenEnv + "=" + indepOrphanURLToken,
		indepOrphanURLCredsEnv + "=http://alice:" + indepOrphanURLPassword + "@sentinel.invalid/manifest.json?token=" + indepOrphanURLToken,
		"HTTP_PROXY=" + proxyURL,
		"HTTPS_PROXY=" + proxyURL,
		"ALL_PROXY=" + proxyURL,
		"http_proxy=" + proxyURL,
		"https_proxy=" + proxyURL,
		"NO_PROXY=",
		"no_proxy=",
	}

	return &indepOrphanEnv{
		root:          root,
		home:          home,
		tmpDir:        tmpDir,
		cwd:           cwd,
		binDir:        binDir,
		altRoot:       altRoot,
		missingConfig: missingConfig,
		hostileConfig: hostileConfig,
		logPath:       logPath,
		env:           env,
		netCount:      netCount,
		proxyURL:      proxyURL,
	}
}

func indepOrphanMkdirPrivate(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func indepOrphanWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir parent for %s: %v", path, err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

// run executes the shared temp binary in the hostile cwd under an explicit
// isolated environment. Every invocation asserts built-binary hygiene: no
// tree mutation, no forbidden shim calls, no network attempts, and no secret
// or host/temp path leaks in stdout or stderr.
func (b *indepOrphanEnv) run(t *testing.T, args ...string) indepOrphanRunResult {
	t.Helper()
	before := snapshotTree(t, b.root)

	bin := requireBinary(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = b.cwd
	cmd.Env = append([]string(nil), b.env...)
	cmd.Stdin = nil
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("command %v timed out: %v", args, ctx.Err())
	}
	exit := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) {
			t.Fatalf("run %v: %v", args, runErr)
		}
		exit = exitErr.ExitCode()
	}
	res := indepOrphanRunResult{exit: exit, stdout: stdout.String(), stderr: stderr.String()}

	after := snapshotTree(t, b.root)
	if !equalStrings(before, after) {
		t.Fatalf("command %v mutated isolated temp root\nbefore=%v\nafter=%v", args, before, after)
	}
	b.assertNoShimCalls(t)
	b.assertNoNetworkAttempts(t)
	b.assertNoOutputLeaks(t, res.stdout, res.stderr)
	return res
}

func (b *indepOrphanEnv) assertNoOutputLeaks(t *testing.T, stdout, stderr string) {
	t.Helper()
	assertNoSecretLeak(t, stdout, stderr,
		indepOrphanSecretCanary,
		indepOrphanConfigCanary,
		indepOrphanProfileCanary,
		indepOrphanURLToken,
		indepOrphanURLPassword,
		"alice:"+indepOrphanURLPassword,
	)
	combined := stdout + "\n" + stderr
	for _, forbidden := range []string{
		b.root,
		b.home,
		b.tmpDir,
		b.cwd,
		b.binDir,
		b.altRoot,
		b.missingConfig,
		b.hostileConfig,
		b.logPath,
		"/etc/pacman",
		"/var/lib/pacman",
		"/var/cache/pacman",
		"/var/log/pacman",
		"sentinel-sources",
		"sentinel-log",
		"sentinel-audit",
		"sentinel-state",
		"sentinel-cache",
		"sentinel-home",
		"sentinel-cwd",
		"sentinel-tmp",
		"alternate-root-sentinel",
	} {
		if forbidden == "" {
			continue
		}
		if strings.Contains(combined, forbidden) {
			t.Fatalf("output leaked forbidden sentinel/path %q: stdout=%q stderr=%q", forbidden, stdout, stderr)
		}
	}
}

func (b *indepOrphanEnv) shimCalls(t *testing.T) []indepOrphanToolCall {
	t.Helper()
	data, err := os.ReadFile(b.logPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatalf("read shim log: %v", err)
	}
	if len(data) == 0 {
		return nil
	}
	tokens := bytes.Split(data, []byte{0})
	if len(tokens) == 0 || len(tokens[len(tokens)-1]) != 0 {
		t.Fatalf("malformed NUL-delimited shim log: %q", data)
	}
	tokens = tokens[:len(tokens)-1]
	var calls []indepOrphanToolCall
	for i := 0; i < len(tokens); {
		tool := string(tokens[i])
		i++
		if i >= len(tokens) {
			t.Fatalf("malformed shim log: missing arg count after %q", tool)
		}
		count, convErr := strconv.Atoi(string(tokens[i]))
		i++
		if convErr != nil || count < 0 || count > len(tokens)-i {
			t.Fatalf("malformed shim log: bad arg count %d for %q", count, tool)
		}
		args := make([]string, count)
		for j := 0; j < count; j++ {
			args[j] = string(tokens[i+j])
		}
		i += count
		calls = append(calls, indepOrphanToolCall{tool: tool, args: args})
	}
	return calls
}

func (b *indepOrphanEnv) assertNoShimCalls(t *testing.T) {
	t.Helper()
	if calls := b.shimCalls(t); len(calls) != 0 {
		t.Fatalf("unexpected forbidden external tool calls: %+v", calls)
	}
}

func (b *indepOrphanEnv) assertNoNetworkAttempts(t *testing.T) {
	t.Helper()
	if n := b.netCount.Load(); n != 0 {
		t.Fatalf("unexpected loopback network sentinel connection attempts: %d (proxy=%s)", n, b.proxyURL)
	}
}

// --- strict envelope and stream assertions -----------------------------------

func indepOrphanDecodeEnvelope(t *testing.T, stdout string) map[string]any {
	t.Helper()
	if stdout == "" {
		t.Fatalf("expected JSON envelope on stdout, got empty output")
	}
	if !strings.HasSuffix(stdout, "\n") {
		t.Fatalf("JSON stdout must end with a newline, got %q", stdout)
	}
	body := strings.TrimSuffix(stdout, "\n")
	if strings.ContainsAny(body, "\r\n") {
		t.Fatalf("JSON stdout must contain exactly one line/object, got %q", stdout)
	}
	if !strings.HasPrefix(body, "{") || !strings.HasSuffix(body, "}") {
		t.Fatalf("JSON stdout is not a single object: %q", stdout)
	}
	dec := json.NewDecoder(strings.NewReader(body))
	var env map[string]any
	if err := dec.Decode(&env); err != nil {
		t.Fatalf("decode JSON envelope %q: %v", stdout, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		t.Fatalf("stdout contains trailing JSON data: %q", stdout)
	}

	for _, key := range []string{"schema", "ok", "command", "data", "error", "warnings"} {
		if _, ok := env[key]; !ok {
			t.Fatalf("envelope missing key %q: %v", key, env)
		}
	}
	if len(env) != 6 {
		t.Fatalf("envelope top-level keys = %v, want exactly schema/ok/command/data/error/warnings", env)
	}
	if env["schema"] != "pscku.output.v1" {
		t.Fatalf("schema = %v, want pscku.output.v1", env["schema"])
	}
	if _, ok := env["ok"].(bool); !ok {
		t.Fatalf("ok must be boolean: %v", env["ok"])
	}
	switch cmd := env["command"].(type) {
	case nil, string:
	default:
		t.Fatalf("command must be string or null: %v (%T)", cmd, cmd)
	}
	if env["data"] != nil {
		if _, ok := env["data"].(map[string]any); !ok {
			t.Fatalf("data must be object or null: %v", env["data"])
		}
	}
	if env["error"] != nil {
		errObj, ok := env["error"].(map[string]any)
		if !ok {
			t.Fatalf("error must be object or null: %v", env["error"])
		}
		if len(errObj) != 3 {
			t.Fatalf("error object must have exactly code/message/details: %v", errObj)
		}
		for _, key := range []string{"code", "message", "details"} {
			if _, ok := errObj[key]; !ok {
				t.Fatalf("error object missing %q: %v", key, errObj)
			}
		}
		if code, _ := errObj["code"].(string); code == "" {
			t.Fatalf("error code missing/empty: %v", errObj)
		}
		if msg, _ := errObj["message"].(string); msg == "" {
			t.Fatalf("error message missing/empty: %v", errObj)
		}
		if _, ok := errObj["details"].(map[string]any); !ok {
			t.Fatalf("error details must be object: %v", errObj)
		}
	}
	warnings, ok := env["warnings"].([]any)
	if !ok {
		t.Fatalf("warnings must be array: %v", env["warnings"])
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings must be empty for these limited journeys: %v", warnings)
	}
	return env
}

func indepOrphanRequireSuccessJSON(t *testing.T, res indepOrphanRunResult, wantCommand string) (map[string]any, map[string]any) {
	t.Helper()
	if res.exit != 0 {
		t.Fatalf("exit = %d, want 0; stdout=%q stderr=%q", res.exit, res.stdout, res.stderr)
	}
	if res.stderr != "" {
		t.Fatalf("successful JSON invocation wrote stderr: %q", res.stderr)
	}
	env := indepOrphanDecodeEnvelope(t, res.stdout)
	if env["ok"] != true {
		t.Fatalf("expected ok=true envelope: %v", env)
	}
	if env["error"] != nil {
		t.Fatalf("success error must be null: %v", env["error"])
	}
	if env["command"] != wantCommand {
		t.Fatalf("command = %v, want %q", env["command"], wantCommand)
	}
	data, ok := env["data"].(map[string]any)
	if !ok {
		t.Fatalf("success data must be object: %v", env["data"])
	}
	return env, data
}

func indepOrphanRequireErrorJSON(t *testing.T, res indepOrphanRunResult, wantExit int, wantCode string, wantCommand any, wantDetails map[string]any) map[string]any {
	t.Helper()
	if res.exit != wantExit {
		t.Fatalf("exit = %d, want %d; stdout=%q stderr=%q", res.exit, wantExit, res.stdout, res.stderr)
	}
	env := indepOrphanDecodeEnvelope(t, res.stdout)
	if env["ok"] != false {
		t.Fatalf("expected ok=false envelope: %v", env)
	}
	if env["data"] != nil {
		t.Fatalf("failure data must be null: %v", env["data"])
	}
	if wantCommand == nil {
		if env["command"] != nil {
			t.Fatalf("command = %v, want null", env["command"])
		}
	} else if env["command"] != wantCommand {
		t.Fatalf("command = %v, want %v", env["command"], wantCommand)
	}
	errObj, ok := env["error"].(map[string]any)
	if !ok {
		t.Fatalf("missing error object: %v", env)
	}
	if errObj["code"] != wantCode {
		t.Fatalf("error code = %v, want %q; envelope=%v", errObj["code"], wantCode, env)
	}
	details, ok := errObj["details"].(map[string]any)
	if !ok {
		t.Fatalf("error details must be object: %v", errObj)
	}
	if wantDetails != nil && !reflect.DeepEqual(details, wantDetails) {
		t.Fatalf("error details = %#v, want %#v", details, wantDetails)
	}
	if res.stderr == "" {
		t.Fatalf("JSON error must also emit human diagnostic on stderr")
	}
	if !strings.HasPrefix(res.stderr, "pscku: error:") {
		t.Fatalf("stderr missing human error prefix: %q", res.stderr)
	}
	if !strings.Contains(res.stderr, "["+wantCode+"]") {
		t.Fatalf("stderr missing error code %q: %q", wantCode, res.stderr)
	}
	if strings.Contains(res.stderr, `"schema":"pscku.output.v1"`) {
		t.Fatalf("JSON envelope leaked onto stderr: %q", res.stderr)
	}
	return details
}

func indepOrphanRequireHumanError(t *testing.T, res indepOrphanRunResult, wantExit int, wantCode string) {
	t.Helper()
	if res.exit != wantExit {
		t.Fatalf("exit = %d, want %d; stdout=%q stderr=%q", res.exit, wantExit, res.stdout, res.stderr)
	}
	if res.stdout != "" {
		t.Fatalf("human failure must keep stdout empty, got %q", res.stdout)
	}
	if !strings.HasPrefix(res.stderr, "pscku: error:") {
		t.Fatalf("stderr missing human error prefix: %q", res.stderr)
	}
	if !strings.Contains(res.stderr, "["+wantCode+"]") {
		t.Fatalf("stderr missing error code %q: %q", wantCode, res.stderr)
	}
	if strings.Contains(res.stderr, `"schema":"pscku.output.v1"`) {
		t.Fatalf("human failure unexpectedly contains JSON envelope: %q", res.stderr)
	}
}

func indepOrphanRequireHumanSuccess(t *testing.T, res indepOrphanRunResult) {
	t.Helper()
	if res.exit != 0 {
		t.Fatalf("exit = %d, want 0; stdout=%q stderr=%q", res.exit, res.stdout, res.stderr)
	}
	if res.stderr != "" {
		t.Fatalf("human success wrote stderr: %q", res.stderr)
	}
	if res.stdout == "" {
		t.Fatalf("human success wrote no stdout")
	}
	if !strings.HasSuffix(res.stdout, "\n") {
		t.Fatalf("human success stdout must end with newline: %q", res.stdout)
	}
}

func indepOrphanRequireVersionHuman(t *testing.T, b *indepOrphanEnv, args ...string) {
	t.Helper()
	res := b.run(t, args...)
	indepOrphanRequireHumanSuccess(t, res)
	want := "pscku " + indepOrphanVersion + "\n"
	if res.stdout != want {
		t.Fatalf("version %v stdout = %q, want %q", args, res.stdout, want)
	}
}

func indepOrphanRequireVersionJSON(t *testing.T, b *indepOrphanEnv, args ...string) {
	t.Helper()
	res := b.run(t, args...)
	_, data := indepOrphanRequireSuccessJSON(t, res, "version")
	want := map[string]any{"name": "pscku", "version": indepOrphanVersion}
	if !reflect.DeepEqual(data, want) {
		t.Fatalf("version %v JSON data = %#v, want %#v", args, data, want)
	}
}

func indepOrphanRequireHelpHuman(t *testing.T, b *indepOrphanEnv, args ...string) string {
	t.Helper()
	res := b.run(t, args...)
	indepOrphanRequireHumanSuccess(t, res)
	return res.stdout
}

func indepOrphanRequireHelpJSON(t *testing.T, b *indepOrphanEnv, wantTopic string, args ...string) string {
	t.Helper()
	res := b.run(t, args...)
	_, data := indepOrphanRequireSuccessJSON(t, res, "help")
	if len(data) != 2 {
		t.Fatalf("help %v JSON data must contain exactly topic/text: %v", args, data)
	}
	topic, ok := data["topic"].(string)
	if !ok || topic != wantTopic {
		t.Fatalf("help %v topic = %#v, want %q", args, data["topic"], wantTopic)
	}
	text, ok := data["text"].(string)
	if !ok || text == "" {
		t.Fatalf("help %v text missing/empty: %#v", args, data["text"])
	}
	return text
}

func indepOrphanDetailsIndex(index int, extra map[string]any) map[string]any {
	out := map[string]any{"argument_index": float64(index)}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func indepOrphanRequireMissingConfigAbsent(t *testing.T, b *indepOrphanEnv) {
	t.Helper()
	if _, err := os.Stat(b.missingConfig); err == nil || !os.IsNotExist(err) {
		t.Fatalf("missing config path was created or is inaccessible: %v", err)
	}
}
