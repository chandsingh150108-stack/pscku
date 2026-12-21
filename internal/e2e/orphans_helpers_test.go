package e2e

// Helpers for the limited built-binary v0.5 orphan CLI tests.
//
// These helpers deliberately own their own isolated harness instead of
// extending the existing pacman-query shims: built-binary orphan coverage is
// restricted to help/version, pure grammar errors, and pre-config refusals, so
// no pacman or orphan query shim is ever provided. Every forbidden tool shim
// logs invocations with NUL delimiters (safe for newlines in arguments), and a
// loopback-only network sentinel detects proxy connection attempts.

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
	orphanExpectedVersion = "0.5.0"
	orphanSecretCanary    = "orphan-env-secret-canary-24681357"
	orphanConfigCanary    = "orphan-hostile-config-secret-13572468"
	orphanProfileCanary   = "orphan-profile-secret-11223344"
	orphanURLToken        = "orphan-url-token-97531"
	orphanURLPassword     = "orphan-url-password-86420"
)

const orphanShimScript = `#!/bin/sh
log="${PSCKU_ORPHAN_SHIM_LOG:?}"
{
  printf '%s\0' "${0##*/}"
  printf '%s\0' "$#"
  for a in "$@"; do
    printf '%s\0' "$a"
  done
} >> "$log"
printf 'forbidden tool for limited orphan e2e: %s\n' "${0##*/}" >&2
exit 70
`

var orphanShimTools = []string{
	"pacman", "pacman-conf", "sudo", "pkexec", "git", "gpg", "bwrap",
	"makepkg", "podman", "systemd-nspawn", "curl", "wget", "ssh",
}

type orphanToolCall struct {
	tool string
	args []string
}

type orphanRunResult struct {
	code   int
	stdout string
	stderr string
}

type orphanBinaryEnv struct {
	root          string
	home          string
	tmpDir        string
	cwd           string
	binDir        string
	altRoot       string
	missingConfig string
	logPath       string
	env           []string
	netCount      *atomic.Int64
	proxyURL      string
}

func newOrphanBinaryEnv(t *testing.T) *orphanBinaryEnv {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	tmpDir := filepath.Join(root, "tmp")
	cwd := filepath.Join(root, "hostile-cwd")
	binDir := filepath.Join(root, "bin")
	altRoot := filepath.Join(root, "alternate-root")

	for _, dir := range []string{home, tmpDir, cwd, altRoot} {
		orphanMkdirPrivate(t, dir)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir shim dir: %v", err)
	}
	if err := os.Chmod(binDir, 0o755); err != nil {
		t.Fatalf("chmod shim dir: %v", err)
	}
	for _, tool := range orphanShimTools {
		path := filepath.Join(binDir, tool)
		if err := os.WriteFile(path, []byte(orphanShimScript), 0o755); err != nil {
			t.Fatalf("write %s shim: %v", tool, err)
		}
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatalf("chmod %s shim: %v", tool, err)
		}
	}

	// Hostile HOME/XDG/cwd/TMPDIR sentinels: any write, log creation, state
	// update, or config creation shows up in the tree snapshot. Malformed
	// config sentinels contain a canary so an accidental config load both
	// changes behavior and can be detected in output.
	orphanMkdirPrivate(t, filepath.Join(root, "config", "pscku"))
	orphanMkdirPrivate(t, filepath.Join(root, "state", "pscku", "logs"))
	orphanMkdirPrivate(t, filepath.Join(root, "state", "pscku", "v1"))
	orphanMkdirPrivate(t, filepath.Join(root, "cache", "pscku", "v1"))
	hostileConfig := filepath.Join(root, "hostile-config.json")
	orphanWriteFile(t, hostileConfig, []byte("{malformed "+orphanConfigCanary+"\n"), 0o600)
	orphanWriteFile(t, filepath.Join(root, "config", "pscku", "config.json"), []byte("{invalid "+orphanConfigCanary+"\n"), 0o600)
	orphanWriteFile(t, filepath.Join(root, "config", "pscku", "sources.json"), []byte("sentinel-sources\n"), 0o600)
	orphanWriteFile(t, filepath.Join(root, "state", "pscku", "logs", "pscku.log"), []byte("sentinel-log\n"), 0o600)
	orphanWriteFile(t, filepath.Join(root, "state", "pscku", "logs", "pscku-audit.log"), []byte("sentinel-audit\n"), 0o600)
	orphanWriteFile(t, filepath.Join(root, "state", "pscku", "v1", "sentinel"), []byte("sentinel-state\n"), 0o600)
	orphanWriteFile(t, filepath.Join(root, "cache", "pscku", "v1", "sentinel"), []byte("sentinel-cache\n"), 0o600)
	orphanWriteFile(t, filepath.Join(home, ".profile"), []byte("sentinel-home-profile\n"), 0o600)
	orphanWriteFile(t, filepath.Join(home, ".config-sentinel"), []byte("sentinel-home\n"), 0o600)
	orphanWriteFile(t, filepath.Join(tmpDir, "sentinel"), []byte("sentinel-tmp\n"), 0o600)
	orphanWriteFile(t, filepath.Join(cwd, "sentinel"), []byte("sentinel-cwd\n"), 0o600)
	orphanWriteFile(t, filepath.Join(cwd, "pacman.conf"), []byte("[options]\nHoldPkg = "+orphanConfigCanary+"\n"), 0o600)

	missingConfig := filepath.Join(root, "missing-config.json")
	logPath := filepath.Join(root, "shim.log")

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start local network sentinel listener: %v", err)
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
	proxyURL := "http://" + listener.Addr().String()

	b := &orphanBinaryEnv{
		root:          root,
		home:          home,
		tmpDir:        tmpDir,
		cwd:           cwd,
		binDir:        binDir,
		altRoot:       altRoot,
		missingConfig: missingConfig,
		logPath:       logPath,
		netCount:      netCount,
		proxyURL:      proxyURL,
	}
	t.Cleanup(func() { _ = listener.Close() })

	// The environment is explicit (not inherited) so host variables cannot
	// influence the child. Proxy variables point at the loopback sentinel;
	// PSCKU_CONFIG/PSCKU_PROFILE/PSCKU_OFFLINE are hostile sentinels that these
	// pre-config journeys must never consult.
	b.env = []string{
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
		"PSCKU_PROFILE=" + orphanProfileCanary,
		"PSCKU_OFFLINE=1",
		"PSCKU_ORPHAN_SHIM_LOG=" + logPath,
		secretEnvName + "=" + secretEnvValue,
		"PSCKU_ORPHAN_TEST_SECRET=" + orphanSecretCanary,
		"PSCKU_ORPHAN_URL_TOKEN=" + orphanURLToken,
		"PSCKU_ORPHAN_URL_CREDENTIALS=http://alice:" + orphanURLPassword + "@sentinel.invalid/manifest.json?token=" + orphanURLToken,
		"HTTP_PROXY=" + proxyURL,
		"HTTPS_PROXY=" + proxyURL,
		"ALL_PROXY=" + proxyURL,
		"http_proxy=" + proxyURL,
		"https_proxy=" + proxyURL,
		"NO_PROXY=",
		"no_proxy=",
	}
	return b
}

func orphanMkdirPrivate(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func orphanWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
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

// run executes the shared temp binary in the hostile cwd under the isolated
// environment and asserts the core built-binary hygiene invariants after every
// invocation: no forbidden tool calls, no network attempts, no filesystem
// changes under the temp root, no secret leaks, and no host/temp paths in
// output. stdout/stderr are always captured separately.
func (b *orphanBinaryEnv) run(t *testing.T, args ...string) orphanRunResult {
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

	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("command %v timed out: %v", args, ctx.Err())
	}
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run %v: %v", args, err)
		}
		code = exitErr.ExitCode()
	}
	res := orphanRunResult{code: code, stdout: stdout.String(), stderr: stderr.String()}

	after := snapshotTree(t, b.root)
	if !equalStrings(before, after) {
		t.Fatalf("command %v changed temp root\nbefore=%v\nafter=%v", args, before, after)
	}
	b.assertNoToolCalls(t)
	b.assertNoNetworkAttempts(t)
	b.assertNoOutputLeaks(t, res.stdout, res.stderr)
	return res
}

func (b *orphanBinaryEnv) assertNoOutputLeaks(t *testing.T, stdout, stderr string) {
	t.Helper()
	assertNoSecretLeak(t, stdout, stderr,
		orphanSecretCanary,
		orphanConfigCanary,
		orphanProfileCanary,
		orphanURLToken,
		orphanURLPassword,
		"alice:"+orphanURLPassword,
	)
	combined := stdout + "\n" + stderr
	for _, forbidden := range []string{
		b.root,
		b.home,
		b.tmpDir,
		b.cwd,
		b.binDir,
		b.missingConfig,
		"/etc/pacman",
		"/var/lib/pacman",
		"/var/cache/pacman",
		"/var/log/pacman",
	} {
		if forbidden == "" {
			continue
		}
		if strings.Contains(combined, forbidden) {
			t.Fatalf("output leaked forbidden path %q: stdout=%q stderr=%q", forbidden, stdout, stderr)
		}
	}
}

func (b *orphanBinaryEnv) shimCalls(t *testing.T) []orphanToolCall {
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
		t.Fatalf("malformed NUL-delimited shim log (missing trailing NUL): %q", data)
	}
	tokens = tokens[:len(tokens)-1]
	var calls []orphanToolCall
	for i := 0; i < len(tokens); {
		tool := string(tokens[i])
		i++
		if i >= len(tokens) {
			t.Fatalf("malformed NUL-delimited shim log (missing arg count after %q)", tool)
		}
		n, convErr := strconv.Atoi(string(tokens[i]))
		i++
		if convErr != nil || n < 0 || n > len(tokens)-i {
			t.Fatalf("malformed NUL-delimited shim log (bad arg count for %q)", tool)
		}
		args := make([]string, n)
		for j := 0; j < n; j++ {
			args[j] = string(tokens[i+j])
		}
		i += n
		calls = append(calls, orphanToolCall{tool: tool, args: args})
	}
	return calls
}

func (b *orphanBinaryEnv) assertNoToolCalls(t *testing.T) {
	t.Helper()
	if calls := b.shimCalls(t); len(calls) != 0 {
		t.Fatalf("unexpected forbidden external tool calls: %+v", calls)
	}
}

func (b *orphanBinaryEnv) assertNoNetworkAttempts(t *testing.T) {
	t.Helper()
	if n := b.netCount.Load(); n != 0 {
		t.Fatalf("unexpected network/proxy connection attempts: %d (proxy=%s)", n, b.proxyURL)
	}
}

// --- envelope and outcome assertions -----------------------------------------

func orphanDecodeEnvelope(t *testing.T, stdout string) map[string]any {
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
	warnings, ok := env["warnings"].([]any)
	if !ok {
		t.Fatalf("envelope warnings must be an array: %v", env["warnings"])
	}
	if len(warnings) != 0 {
		t.Fatalf("envelope has unexpected warnings: %v", warnings)
	}
	return env
}

func orphanRequireSuccessEnvelope(t *testing.T, res orphanRunResult, wantCommand string) (map[string]any, map[string]any) {
	t.Helper()
	if res.code != 0 {
		t.Fatalf("exit = %d, want 0; stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}
	if res.stderr != "" {
		t.Fatalf("successful JSON command wrote stderr: %q", res.stderr)
	}
	env := orphanDecodeEnvelope(t, res.stdout)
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
		t.Fatalf("success data must be an object: %v", env["data"])
	}
	return env, data
}

func orphanRequireErrorEnvelope(t *testing.T, res orphanRunResult, wantExit int, wantCode string, wantCommand any, wantDetails map[string]any) map[string]any {
	t.Helper()
	if res.code != wantExit {
		t.Fatalf("exit = %d, want %d; stdout=%q stderr=%q", res.code, wantExit, res.stdout, res.stderr)
	}
	env := orphanDecodeEnvelope(t, res.stdout)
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
	if len(errObj) != 3 {
		t.Fatalf("error object must contain exactly code/message/details: %v", errObj)
	}
	if errObj["code"] != wantCode {
		t.Fatalf("error code = %v, want %q; envelope=%v", errObj["code"], wantCode, env)
	}
	if msg, _ := errObj["message"].(string); msg == "" {
		t.Fatalf("missing error message: %v", errObj)
	}
	details, ok := errObj["details"].(map[string]any)
	if !ok {
		t.Fatalf("error details must be an object: %v", errObj)
	}
	if !reflect.DeepEqual(details, wantDetails) {
		t.Fatalf("error details = %#v, want %#v", details, wantDetails)
	}
	if res.stderr == "" {
		t.Fatalf("human diagnostic must be written to stderr for JSON error")
	}
	if !strings.HasPrefix(res.stderr, "pscku: error:") {
		t.Fatalf("stderr missing human error prefix: %q", res.stderr)
	}
	if !strings.Contains(res.stderr, "["+wantCode+"]") {
		t.Fatalf("stderr missing error code %q: %q", wantCode, res.stderr)
	}
	return details
}

func orphanRequireHumanError(t *testing.T, res orphanRunResult, wantExit int, wantCode string) {
	t.Helper()
	if res.code != wantExit {
		t.Fatalf("exit = %d, want %d; stdout=%q stderr=%q", res.code, wantExit, res.stdout, res.stderr)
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
}

func orphanRequireHumanSuccess(t *testing.T, res orphanRunResult) {
	t.Helper()
	if res.code != 0 {
		t.Fatalf("exit = %d, want 0; stdout=%q stderr=%q", res.code, res.stdout, res.stderr)
	}
	if res.stderr != "" {
		t.Fatalf("human success wrote stderr: %q", res.stderr)
	}
	if res.stdout == "" {
		t.Fatalf("human success wrote no stdout")
	}
}

func orphanRequireVersionHuman(t *testing.T, b *orphanBinaryEnv, args ...string) {
	t.Helper()
	res := b.run(t, args...)
	if res.code != 0 || res.stdout != "pscku "+orphanExpectedVersion+"\n" || res.stderr != "" {
		t.Fatalf("version %v: exit=%d stdout=%q stderr=%q, want exit=0 stdout=%q stderr empty",
			args, res.code, res.stdout, res.stderr, "pscku "+orphanExpectedVersion+"\n")
	}
}

func orphanRequireVersionJSON(t *testing.T, b *orphanBinaryEnv, args ...string) {
	t.Helper()
	res := b.run(t, args...)
	_, data := orphanRequireSuccessEnvelope(t, res, "version")
	if len(data) != 2 || data["name"] != "pscku" || data["version"] != orphanExpectedVersion {
		t.Fatalf("version %v data = %v, want exactly name=pscku version=%s", args, data, orphanExpectedVersion)
	}
}

func orphanRequireHelpHuman(t *testing.T, b *orphanBinaryEnv, args ...string) string {
	t.Helper()
	res := b.run(t, args...)
	orphanRequireHumanSuccess(t, res)
	return res.stdout
}

func orphanRequireHelpJSON(t *testing.T, b *orphanBinaryEnv, wantTopic string, args ...string) string {
	t.Helper()
	res := b.run(t, args...)
	_, data := orphanRequireSuccessEnvelope(t, res, "help")
	if len(data) != 2 {
		t.Fatalf("help %v data must be exactly topic/text: %v", args, data)
	}
	topic, _ := data["topic"].(string)
	text, _ := data["text"].(string)
	if topic != wantTopic {
		t.Fatalf("help %v topic = %q, want %q", args, topic, wantTopic)
	}
	if text == "" {
		t.Fatalf("help %v text is empty", args)
	}
	return text
}

// --- shared grammar/refusal case matrix --------------------------------------

type orphanCLIErrorCase struct {
	name    string
	argv    []string // human argv without --json
	exit    int
	code    string
	command any // JSON envelope command: string or nil
	details map[string]any
}

// orphanGrammarErrorCases returns the pure parser/policy and pre-config
// refusal journeys permitted in built-binary tests. Details use the argument
// indexes produced when --json is prepended to argv (the JSON invocation
// form), matching the canonical pscku.output.v1 error shape.
func orphanGrammarErrorCases(b *orphanBinaryEnv) []orphanCLIErrorCase {
	return []orphanCLIErrorCase{
		{
			name:    "unknown command",
			argv:    []string{"bogus"},
			exit:    2,
			code:    "usage.unknown_command",
			command: nil,
			details: map[string]any{"argument_index": float64(2), "command": "bogus"},
		},
		{
			name:    "unknown flag",
			argv:    []string{"--definitely-unknown"},
			exit:    2,
			code:    "usage.unknown_flag",
			command: nil,
			details: map[string]any{"argument_index": float64(2), "option": "--definitely-unknown"},
		},
		{
			name:    "unknown flag does not echo value",
			argv:    []string{"--definitely-unknown=" + rawSecretToken},
			exit:    2,
			code:    "usage.unknown_flag",
			command: nil,
			details: map[string]any{"argument_index": float64(2), "option": "--definitely-unknown"},
		},
		{
			name:    "recursive without orphans",
			argv:    []string{"remove", "--recursive"},
			exit:    2,
			code:    "usage.unknown_flag",
			command: "remove",
			details: map[string]any{"argument_index": float64(3), "option": "--recursive"},
		},
		{
			name:    "recursive with orphans",
			argv:    []string{"remove", "--orphans", "--recursive"},
			exit:    2,
			code:    "usage.unknown_flag",
			command: "remove",
			details: map[string]any{"argument_index": float64(4), "option": "--recursive"},
		},
		{
			name:    "recursive with orphans value not echoed",
			argv:    []string{"remove", "--orphans", "--recursive=" + rawSecretToken},
			exit:    2,
			code:    "usage.unknown_flag",
			command: "remove",
			details: map[string]any{"argument_index": float64(4), "option": "--recursive"},
		},
		{
			name:    "no-save without orphans",
			argv:    []string{"remove", "--no-save"},
			exit:    2,
			code:    "usage.unknown_flag",
			command: "remove",
			details: map[string]any{"argument_index": float64(3), "option": "--no-save"},
		},
		{
			name:    "no-save with orphans",
			argv:    []string{"remove", "--orphans", "--no-save"},
			exit:    2,
			code:    "usage.unknown_flag",
			command: "remove",
			details: map[string]any{"argument_index": float64(4), "option": "--no-save"},
		},
		{
			name:    "orphans boolean value rejected",
			argv:    []string{"remove", "--orphans=true"},
			exit:    2,
			code:    "usage.invalid_argument",
			command: "remove",
			details: map[string]any{"argument_index": float64(3), "option": "--orphans"},
		},
		{
			name:    "include-foreign boolean value rejected",
			argv:    []string{"remove", "--orphans", "--include-foreign=true"},
			exit:    2,
			code:    "usage.invalid_argument",
			command: "remove",
			details: map[string]any{"argument_index": float64(4), "option": "--include-foreign"},
		},
		{
			name:    "include-optional boolean value rejected",
			argv:    []string{"remove", "--orphans", "--include-optional=1"},
			exit:    2,
			code:    "usage.invalid_argument",
			command: "remove",
			details: map[string]any{"argument_index": float64(4), "option": "--include-optional"},
		},
		{
			name:    "missing keep value at end",
			argv:    []string{"remove", "--orphans", "--keep"},
			exit:    2,
			code:    "usage.missing_argument",
			command: "remove",
			details: map[string]any{"argument_index": float64(4), "option": "--keep"},
		},
		{
			name:    "missing keep value before option",
			argv:    []string{"remove", "--orphans", "--keep", "--dry-run"},
			exit:    2,
			code:    "usage.missing_argument",
			command: "remove",
			details: map[string]any{"argument_index": float64(4), "option": "--keep"},
		},
		{
			name:    "repeated orphans conflict",
			argv:    []string{"remove", "--orphans", "--orphans"},
			exit:    2,
			code:    "usage.conflict",
			command: "remove",
			details: map[string]any{"argument_index": float64(4), "option": "--orphans"},
		},
		{
			name:    "repeated include-foreign conflict",
			argv:    []string{"remove", "--orphans", "--include-foreign", "--include-foreign"},
			exit:    2,
			code:    "usage.conflict",
			command: "remove",
			details: map[string]any{"argument_index": float64(5), "option": "--include-foreign"},
		},
		{
			name:    "repeated include-optional conflict",
			argv:    []string{"remove", "--orphans", "--include-optional", "--include-optional"},
			exit:    2,
			code:    "usage.conflict",
			command: "remove",
			details: map[string]any{"argument_index": float64(5), "option": "--include-optional"},
		},
		{
			name:    "source external policy refusal",
			argv:    []string{"--source", "external", "remove", "--orphans"},
			exit:    5,
			code:    "policy.source_unsupported",
			command: "remove",
			details: map[string]any{"command": "remove", "option": "--source", "source": "external"},
		},
		{
			name:    "kind pacman-repo policy refusal",
			argv:    []string{"--kind", "pacman-repo", "remove", "--orphans"},
			exit:    5,
			code:    "policy.source_unsupported",
			command: "remove",
			details: map[string]any{"command": "remove", "kind": "pacman-repo", "option": "--kind"},
		},
		{
			name:    "root with orphans dry-run unsupported",
			argv:    []string{"remove", "--orphans", "--root", b.altRoot, "--dry-run"},
			exit:    2,
			code:    "usage.unsupported_flag",
			command: "remove",
			details: map[string]any{"argument_index": float64(4), "command": "remove", "option": "--root"},
		},
		{
			name:    "root with orphans real unsupported",
			argv:    []string{"remove", "--orphans", "--root", b.altRoot},
			exit:    2,
			code:    "usage.unsupported_flag",
			command: "remove",
			details: map[string]any{"argument_index": float64(4), "command": "remove", "option": "--root"},
		},
		{
			name:    "include-foreign requires orphans",
			argv:    []string{"remove", "--include-foreign"},
			exit:    2,
			code:    "usage.missing_argument",
			command: "remove",
			details: map[string]any{"argument_index": float64(3), "command": "remove", "missing": "--orphans", "option": "--include-foreign"},
		},
		{
			name:    "include-optional requires orphans",
			argv:    []string{"remove", "--include-optional"},
			exit:    2,
			code:    "usage.missing_argument",
			command: "remove",
			details: map[string]any{"argument_index": float64(3), "command": "remove", "missing": "--orphans", "option": "--include-optional"},
		},
		{
			name:    "keep requires orphans",
			argv:    []string{"remove", "--keep", "x"},
			exit:    2,
			code:    "usage.missing_argument",
			command: "remove",
			details: map[string]any{"argument_index": float64(3), "command": "remove", "missing": "--orphans", "option": "--keep"},
		},
		{
			name:    "orphans unsupported on search",
			argv:    []string{"search", "foo", "--orphans"},
			exit:    2,
			code:    "usage.unsupported_flag",
			command: "search",
			details: map[string]any{"argument_index": float64(4), "command": "search", "option": "--orphans"},
		},
		{
			name:    "include-foreign unsupported on cache status",
			argv:    []string{"cache", "status", "--include-foreign"},
			exit:    2,
			code:    "usage.unsupported_flag",
			command: "cache.status",
			details: map[string]any{"argument_index": float64(4), "command": "cache.status", "option": "--include-foreign"},
		},
		{
			name:    "include-optional unsupported on logs status",
			argv:    []string{"logs", "status", "--include-optional"},
			exit:    2,
			code:    "usage.unsupported_flag",
			command: "logs.status",
			details: map[string]any{"argument_index": float64(4), "command": "logs.status", "option": "--include-optional"},
		},
		{
			name:    "keep unsupported on install",
			argv:    []string{"install", "foo", "--keep", "x"},
			exit:    2,
			code:    "usage.unsupported_flag",
			command: "install",
			details: map[string]any{"argument_index": float64(4), "command": "install", "option": "--keep"},
		},
		{
			name:    "real CLI offline refused pre-config",
			argv:    []string{"--offline", "remove", "--orphans"},
			exit:    3,
			code:    "offline.refused",
			command: "remove",
			details: map[string]any{"offline": true, "option": "--offline"},
		},
		{
			name:    "real non-TTY orphan remove refused pre-config",
			argv:    []string{"remove", "--orphans"},
			exit:    5,
			code:    "policy.unattended_unsupported",
			command: "remove",
			details: map[string]any{"reason": "stdin is not a terminal; stderr is not a terminal"},
		},
		{
			name:    "real non-TTY --yes orphan remove refused pre-config",
			argv:    []string{"--yes", "remove", "--orphans"},
			exit:    5,
			code:    "policy.unattended_unsupported",
			command: "remove",
			details: map[string]any{"reason": "stdin is not a terminal; stderr is not a terminal"},
		},
		{
			name:    "real non-TTY trailing --yes orphan remove refused pre-config",
			argv:    []string{"remove", "--orphans", "--yes"},
			exit:    5,
			code:    "policy.unattended_unsupported",
			command: "remove",
			details: map[string]any{"reason": "stdin is not a terminal; stderr is not a terminal"},
		},
		{
			name:    "real --no-input orphan remove refused pre-config",
			argv:    []string{"--no-input", "remove", "--orphans"},
			exit:    5,
			code:    "policy.unattended_unsupported",
			command: "remove",
			details: map[string]any{"reason": "stdin is not a terminal; stderr is not a terminal; --no-input disables prompts"},
		},
		{
			name:    "real --yes --no-input orphan remove refused pre-config",
			argv:    []string{"--yes", "--no-input", "remove", "--orphans"},
			exit:    5,
			code:    "policy.unattended_unsupported",
			command: "remove",
			details: map[string]any{"reason": "stdin is not a terminal; stderr is not a terminal; --no-input disables prompts"},
		},
		{
			name:    "real non-TTY gate precedes orphan operand validation",
			argv:    []string{"--yes", "remove", "--orphans", "extra"},
			exit:    5,
			code:    "policy.unattended_unsupported",
			command: "remove",
			details: map[string]any{"reason": "stdin is not a terminal; stderr is not a terminal"},
		},
		{
			name:    "real non-TTY gate ignores missing config",
			argv:    []string{"--config", b.missingConfig, "remove", "--orphans"},
			exit:    5,
			code:    "policy.unattended_unsupported",
			command: "remove",
			details: map[string]any{"reason": "stdin is not a terminal; stderr is not a terminal"},
		},
		{
			name:    "real CLI offline gate ignores missing config",
			argv:    []string{"--offline", "--config", b.missingConfig, "remove", "--orphans"},
			exit:    3,
			code:    "offline.refused",
			command: "remove",
			details: map[string]any{"offline": true, "option": "--offline"},
		},
	}
}
