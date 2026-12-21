package e2e

// Independent built-binary contract tests for the implemented v0.3 CLI,
// retaining historical v0.2 compatibility coverage where v0.3 behavior did
// not change.
//
// The tests in this file are self-contained: they build cmd/pscku into
// t.TempDir(), isolate HOME and XDG directories, and replace every tool they
// might reach (pacman, pacman-conf, git, gpg, bwrap, sudo, makepkg, podman,
// systemd-nspawn) with shell shims that log invocations and never touch the
// host. No test can reach the live AUR, network, real Git/GPG/bwrap/sudo, or
// a real pacman installation.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	v02ContractSecretEnvName = "V02_CONTRACT_TEST_SECRET"
	v02ContractSecretValue   = "v02-contract-secret-value-918273645"
	v02ContractRawSecret     = "v02-contract-raw-secret-564738291"
	v02ContractURLPassword   = "v02-contract-url-pass-445566"
	v02ContractURLToken      = "v02-contract-url-token-778899"
	v02ContractDefaultSemver = "0.5.0"
	v02ContractDevVersion    = "0.5.0-dev"
)

const v02ContractShimScript = `#!/bin/sh
log="${V02_CONTRACT_SHIM_LOG:-}"
if [ -n "$log" ]; then
  printf 'CALL:%s\n' "${0##*/}" >> "$log"
  for a in "$@"; do
    printf 'ARG:%s\n' "$a" >> "$log"
  done
fi
tool="${0##*/}"
if [ "$tool" = "pacman" ] && [ "${V02_CONTRACT_PACMAN_MODE:-}" = "success" ]; then
  case "${1:-}" in
    -Ss) printf 'core/app 1.0-1\n    Fast app\n' ;;
    -Si) printf 'Repository : core\nName : app\nVersion : 1.0-1\nArchitecture : x86_64\nDescription : Fast app\n' ;;
    -Q) printf 'app 1.0-1\nzlib 1.3-1\n' ;;
    -Qu) printf 'app 1.0-1 -> 2.0-1\n' ;;
    *) printf 'unexpected pacman args\n' >&2; exit 71 ;;
  esac
  exit 0
fi
printf 'unexpected tool invocation: %s\n' "$tool" >&2
exit 70
`

type v02ContractToolCall struct {
	tool string
	args []string
}

type v02ContractEnv struct {
	t       *testing.T
	bin     string
	root    string
	home    string
	binDir  string
	tmpDir  string
	logPath string
	env     []string
}

func v02ContractFindModuleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, statErr := os.Stat(filepath.Join(dir, "go.mod")); statErr == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("go.mod not found above %s", dir)
		}
		dir = parent
	}
}

func v02ContractGoBinary(t *testing.T) string {
	t.Helper()
	if goBin, err := exec.LookPath("go"); err == nil {
		return goBin
	}
	candidate := filepath.Join(runtime.GOROOT(), "bin", "go")
	if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
		return candidate
	}
	t.Skip("go toolchain not found; skipping built-binary contract test")
	return ""
}

func v02ContractBuildBinary(t *testing.T, ldflags string) string {
	t.Helper()
	moduleRoot := v02ContractFindModuleRoot(t)
	goBin := v02ContractGoBinary(t)
	outPath := filepath.Join(t.TempDir(), "pscku")
	args := []string{"build", "-buildvcs=false"}
	if ldflags != "" {
		args = append(args, "-ldflags", ldflags)
	}
	args = append(args, "-o", outPath, "./cmd/pscku")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, goBin, args...)
	cmd.Dir = moduleRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("building pscku timed out: %v", ctx.Err())
	}
	if err != nil {
		t.Fatalf("go build ./cmd/pscku failed: %v\n%s", err, output)
	}
	return outPath
}

func v02ContractMkdirPrivate(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func v02ContractWriteFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod %s: %v", dir, err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func v02ContractNewEnv(t *testing.T, bin, pacmanMode string) *v02ContractEnv {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	v02ContractMkdirPrivate(t, home)
	tmpDir := filepath.Join(root, "tmp")
	v02ContractMkdirPrivate(t, tmpDir)
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir binDir: %v", err)
	}
	if err := os.Chmod(binDir, 0o755); err != nil {
		t.Fatalf("chmod binDir: %v", err)
	}
	tools := []string{
		"pacman", "pacman-conf", "git", "gpg", "bwrap", "sudo",
		"makepkg", "podman", "systemd-nspawn", "curl", "wget",
	}
	for _, tool := range tools {
		path := filepath.Join(binDir, tool)
		if err := os.WriteFile(path, []byte(v02ContractShimScript), 0o755); err != nil {
			t.Fatalf("write shim %s: %v", tool, err)
		}
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatalf("chmod shim %s: %v", tool, err)
		}
	}
	logPath := filepath.Join(t.TempDir(), "shim.log")
	e := &v02ContractEnv{
		t:       t,
		bin:     bin,
		root:    root,
		home:    home,
		binDir:  binDir,
		tmpDir:  tmpDir,
		logPath: logPath,
	}
	e.env = []string{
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
		"V02_CONTRACT_SHIM_LOG=" + logPath,
		"V02_CONTRACT_PACMAN_MODE=" + pacmanMode,
		v02ContractSecretEnvName + "=" + v02ContractSecretValue,
		"HTTP_PROXY=http://127.0.0.1:1",
		"HTTPS_PROXY=http://127.0.0.1:1",
		"ALL_PROXY=http://127.0.0.1:1",
		"NO_PROXY=",
	}
	return e
}

func (e *v02ContractEnv) setEnv(key, value string) {
	prefix := key + "="
	for i, entry := range e.env {
		if strings.HasPrefix(entry, prefix) {
			e.env[i] = prefix + value
			return
		}
	}
	e.env = append(e.env, prefix+value)
}

func (e *v02ContractEnv) run(args ...string) (int, string, string) {
	e.t.Helper()
	return e.runAt("", "", args...)
}

func (e *v02ContractEnv) runInput(input string, args ...string) (int, string, string) {
	e.t.Helper()
	return e.runAt("", input, args...)
}

func (e *v02ContractEnv) runAt(dir, input string, args ...string) (int, string, string) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.bin, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = append([]string(nil), e.env...)
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		e.t.Fatalf("command %v timed out: %v", args, ctx.Err())
	}
	if err == nil {
		return 0, stdout.String(), stderr.String()
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		e.t.Fatalf("run %s %v: %v", e.bin, args, err)
	}
	return exitErr.ExitCode(), stdout.String(), stderr.String()
}

func v02ContractParseCallLog(t *testing.T, data []byte) []v02ContractToolCall {
	t.Helper()
	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return nil
	}
	var calls []v02ContractToolCall
	inCall := false
	for _, line := range strings.Split(text, "\n") {
		switch {
		case strings.HasPrefix(line, "CALL:"):
			calls = append(calls, v02ContractToolCall{tool: strings.TrimPrefix(line, "CALL:")})
			inCall = true
		case strings.HasPrefix(line, "ARG:"):
			if !inCall {
				t.Fatalf("malformed shim log: ARG outside call: %q", line)
			}
			calls[len(calls)-1].args = append(calls[len(calls)-1].args, strings.TrimPrefix(line, "ARG:"))
		default:
			t.Fatalf("malformed shim log line %q", line)
		}
	}
	return calls
}

func (e *v02ContractEnv) shimCalls() []v02ContractToolCall {
	e.t.Helper()
	data, err := os.ReadFile(e.logPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		e.t.Fatalf("read shim log: %v", err)
	}
	return v02ContractParseCallLog(e.t, data)
}

func (e *v02ContractEnv) resetShimLog() {
	e.t.Helper()
	if err := os.Remove(e.logPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		e.t.Fatalf("remove shim log: %v", err)
	}
}

func (e *v02ContractEnv) assertNoShimCalls() {
	e.t.Helper()
	if calls := e.shimCalls(); len(calls) != 0 {
		e.t.Fatalf("unexpected external tool invocations: %+v", calls)
	}
}

func (e *v02ContractEnv) assertSinglePacmanCall(wantArgs ...string) {
	e.t.Helper()
	calls := e.shimCalls()
	if len(calls) != 1 {
		e.t.Fatalf("external tool invocations = %+v, want exactly one pacman call %v", calls, wantArgs)
	}
	if calls[0].tool != "pacman" {
		e.t.Fatalf("external tool = %q, want pacman", calls[0].tool)
	}
	if !v02ContractStringsEqual(calls[0].args, wantArgs) {
		e.t.Fatalf("pacman args = %v, want %v", calls[0].args, wantArgs)
	}
}

func v02ContractStringsEqual(a, b []string) bool {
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

func v02ContractSnapshot(t *testing.T, root string) []string {
	t.Helper()
	var entries []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		if rel == "." {
			return nil
		}
		link := ""
		if info.Mode()&os.ModeSymlink != 0 {
			if target, readErr := os.Readlink(path); readErr == nil {
				link = "->" + target
			}
		}
		entries = append(entries, fmt.Sprintf("%s|%s|%d|%d|%s",
			rel, info.Mode().String(), info.Size(), info.ModTime().UnixNano(), link))
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", root, err)
	}
	return entries
}

func v02ContractAssertUnchanged(t *testing.T, root string, before []string) {
	t.Helper()
	after := v02ContractSnapshot(t, root)
	if !v02ContractStringsEqual(before, after) {
		t.Fatalf("filesystem under %s changed:\nbefore=%v\nafter=%v", root, before, after)
	}
}

func v02ContractParseEnvelope(t *testing.T, stdout string) map[string]any {
	t.Helper()
	if stdout == "" {
		t.Fatalf("expected JSON envelope on stdout, got empty output")
	}
	if !strings.HasSuffix(stdout, "\n") {
		t.Fatalf("JSON stdout must end with newline: %q", stdout)
	}
	if strings.Count(stdout, "\n") != 1 {
		t.Fatalf("JSON stdout must be one line containing exactly one envelope: %q", stdout)
	}
	body := strings.TrimSuffix(stdout, "\n")
	if !json.Valid([]byte(body)) {
		t.Fatalf("stdout is not valid JSON: %q", stdout)
	}
	dec := json.NewDecoder(strings.NewReader(body))
	var env map[string]any
	if err := dec.Decode(&env); err != nil {
		t.Fatalf("decode envelope: %v (%q)", err, stdout)
	}
	if env == nil {
		t.Fatalf("envelope decoded to null: %q", stdout)
	}
	required := []string{"schema", "ok", "command", "data", "error", "warnings"}
	for _, key := range required {
		if _, ok := env[key]; !ok {
			t.Fatalf("envelope missing key %q: %v", key, env)
		}
	}
	if len(env) != len(required) {
		t.Fatalf("envelope has unexpected keys: %v", env)
	}
	if env["schema"] != "pscku.output.v1" {
		t.Fatalf("envelope schema = %v, want pscku.output.v1", env["schema"])
	}
	okVal, ok := env["ok"].(bool)
	if !ok {
		t.Fatalf("envelope ok is not bool: %v", env["ok"])
	}
	if _, ok := env["warnings"].([]any); !ok {
		t.Fatalf("envelope warnings is not an array: %v", env["warnings"])
	}
	switch cmd := env["command"].(type) {
	case nil:
	case string:
		if cmd == "" {
			t.Fatalf("envelope command string is empty")
		}
	default:
		t.Fatalf("envelope command has unexpected type %T", env["command"])
	}
	if okVal {
		if env["error"] != nil {
			t.Fatalf("success envelope error must be null: %v", env["error"])
		}
		if _, ok := env["data"].(map[string]any); !ok {
			t.Fatalf("success envelope data must be object: %v", env["data"])
		}
	} else {
		if env["data"] != nil {
			t.Fatalf("failure envelope data must be null: %v", env["data"])
		}
		if _, ok := env["error"].(map[string]any); !ok {
			t.Fatalf("failure envelope error must be object: %v", env["error"])
		}
	}
	return env
}

func v02ContractSuccessData(t *testing.T, env map[string]any, wantCommand string) map[string]any {
	t.Helper()
	if env["ok"] != true {
		t.Fatalf("expected ok=true envelope: %v", env)
	}
	if env["error"] != nil {
		t.Fatalf("success envelope error must be null: %v", env["error"])
	}
	if env["command"] != wantCommand {
		t.Fatalf("envelope command = %v, want %q", env["command"], wantCommand)
	}
	data, ok := env["data"].(map[string]any)
	if !ok {
		t.Fatalf("success envelope data must be object: %v", env["data"])
	}
	return data
}

func v02ContractErrorDetails(t *testing.T, env map[string]any, wantCommand any, wantCode string) map[string]any {
	t.Helper()
	if env["ok"] != false {
		t.Fatalf("expected ok=false envelope: %v", env)
	}
	if env["data"] != nil {
		t.Fatalf("failure envelope data must be null: %v", env["data"])
	}
	if wantCommand == nil {
		if env["command"] != nil {
			t.Fatalf("envelope command = %v, want null", env["command"])
		}
	} else if env["command"] != wantCommand {
		t.Fatalf("envelope command = %v, want %v", env["command"], wantCommand)
	}
	errObj, ok := env["error"].(map[string]any)
	if !ok {
		t.Fatalf("failure envelope error must be object: %v", env["error"])
	}
	if len(errObj) != 3 {
		t.Fatalf("error object must have exactly code/message/details: %v", errObj)
	}
	for _, key := range []string{"code", "message", "details"} {
		if _, ok := errObj[key]; !ok {
			t.Fatalf("error object missing %q: %v", key, errObj)
		}
	}
	code, _ := errObj["code"].(string)
	if code != wantCode {
		t.Fatalf("error code = %q, want %q; envelope=%v", code, wantCode, env)
	}
	if msg, _ := errObj["message"].(string); msg == "" {
		t.Fatalf("error message is empty: %v", errObj)
	}
	details, ok := errObj["details"].(map[string]any)
	if !ok {
		t.Fatalf("error details must be object: %v", errObj["details"])
	}
	return details
}

func v02ContractAssertHumanError(t *testing.T, code int, stdout, stderr string, wantExit int, wantCode string) {
	t.Helper()
	if code != wantExit {
		t.Fatalf("human exit code = %d, want %d; stdout=%q stderr=%q", code, wantExit, stdout, stderr)
	}
	if stdout != "" {
		t.Fatalf("human failure must leave stdout empty, got %q", stdout)
	}
	if !strings.HasPrefix(stderr, "pscku: error: ") {
		t.Fatalf("human error must start with 'pscku: error: ', got %q", stderr)
	}
	if !strings.Contains(stderr, wantCode) {
		t.Fatalf("human error missing code %q: %q", wantCode, stderr)
	}
}

func v02ContractAssertNoSecrets(t *testing.T, stdout, stderr string, extras ...string) {
	t.Helper()
	combined := stdout + "\n" + stderr
	forbidden := append([]string{v02ContractSecretValue, v02ContractRawSecret}, extras...)
	for _, secret := range forbidden {
		if secret == "" {
			continue
		}
		if strings.Contains(combined, secret) {
			t.Fatalf("secret %q leaked in output:\nstdout=%q\nstderr=%q", secret, stdout, stderr)
		}
	}
}

func v02ContractRegistryWithSource(id, location string) string {
	return fmt.Sprintf(`{"schema":"pscku.sources.v1","sources":[{"id":%q,"kind":"manifest","location":%q,"fingerprints":["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],"allowed_origins":[],"enabled":true,"limits":{"manifest_bytes":1048576,"signature_bytes":65536,"max_packages":4096,"max_package_bytes":2147483648,"staleness_seconds":86400}}]}`, id, location)
}

// TestV02ContractVersionHelpNoConfigLoadSchemaAndDevFallback verifies version
// and help ignore malformed/missing config and environment settings without
// writing config/state, that human and JSON version schemas match the
// documented defaults, and that the release script's untagged fallback is
// 0.5.0-dev.
func TestV02ContractVersionHelpNoConfigLoadSchemaAndDevFallback(t *testing.T) {
	bin := v02ContractBuildBinary(t, "")
	t.Run("compiled default version schema", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		before := v02ContractSnapshot(t, e.root)

		checkJSONVersion := func(args ...string) {
			t.Helper()
			code, out, errOut := e.run(args...)
			if code != 0 {
				t.Fatalf("%v exit = %d, want 0; stderr=%q", args, code, errOut)
			}
			if errOut != "" {
				t.Fatalf("%v wrote stderr: %q", args, errOut)
			}
			env := v02ContractParseEnvelope(t, out)
			data := v02ContractSuccessData(t, env, "version")
			if len(data) != 2 {
				t.Fatalf("%v version data = %v, want exactly name/version", args, data)
			}
			if data["name"] != "pscku" || data["version"] != v02ContractDefaultSemver {
				t.Fatalf("%v version data = %v, want pscku/%s", args, data, v02ContractDefaultSemver)
			}
			if warnings := env["warnings"].([]any); len(warnings) != 0 {
				t.Fatalf("%v version warnings = %v, want empty", args, warnings)
			}
			v02ContractAssertNoSecrets(t, out, errOut)
		}
		checkJSONVersion("--json", "version")
		checkJSONVersion("--json", "--version")
		checkJSONVersion("--json", "--config", filepath.Join(e.root, "missing.json"), "version")

		for _, args := range [][]string{
			{"version"},
			{"--version"},
			{"--config", filepath.Join(e.root, "missing.json"), "version"},
		} {
			code, out, errOut := e.run(args...)
			if code != 0 {
				t.Fatalf("human %v exit = %d, want 0; stderr=%q", args, code, errOut)
			}
			if errOut != "" {
				t.Fatalf("human %v stderr = %q, want empty", args, errOut)
			}
			if want := "pscku " + v02ContractDefaultSemver + "\n"; out != want {
				t.Fatalf("human %v stdout = %q, want %q", args, out, want)
			}
			v02ContractAssertNoSecrets(t, out, errOut)
		}

		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)
	})

	t.Run("malformed missing and invalid env config ignored without writes", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		configDir := filepath.Join(e.root, "config", "pscku")
		v02ContractMkdirPrivate(t, filepath.Join(e.root, "config"))
		v02ContractMkdirPrivate(t, configDir)
		malformedPath := filepath.Join(configDir, "config.json")
		malformed := `{"schema":"pscku.config.v1","password":"` + v02ContractURLPassword + `",`
		v02ContractWriteFile(t, malformedPath, malformed, 0o600)
		missingConfig := filepath.Join(e.root, "does-not-exist.json")
		e.setEnv("PSCKU_CONFIG", missingConfig)
		e.setEnv("PSCKU_PROFILE", "missing-profile")
		e.setEnv("PSCKU_OFFLINE", "not-a-boolean")
		before := v02ContractSnapshot(t, e.root)

		jsonCases := []struct {
			name    string
			args    []string
			topic   string
			version bool
		}{
			{"explicit malformed config version", []string{"--json", "--config", malformedPath, "version"}, "", true},
			{"missing config version flag", []string{"--json", "--config", missingConfig, "--version"}, "", true},
			{"malformed config help", []string{"--json", "--config", malformedPath, "help"}, "pscku", false},
			{"missing config help path", []string{"--json", "--config", missingConfig, "help", "source", "add"}, "source.add", false},
			{"malformed config command help", []string{"--json", "--config", malformedPath, "source", "add", "--help"}, "source.add", false},
			{"missing config aur help", []string{"--json", "--config", missingConfig, "aur", "review", "--help"}, "aur.review", false},
			{"invalid env version", []string{"--json", "version"}, "", true},
			{"invalid env help", []string{"--json", "help"}, "pscku", false},
		}
		for _, tc := range jsonCases {
			t.Run(tc.name, func(t *testing.T) {
				code, out, errOut := e.run(tc.args...)
				if code != 0 {
					t.Fatalf("exit = %d, want 0; stdout=%q stderr=%q", code, out, errOut)
				}
				if errOut != "" {
					t.Fatalf("stderr = %q, want empty", errOut)
				}
				env := v02ContractParseEnvelope(t, out)
				if warnings := env["warnings"].([]any); len(warnings) != 0 {
					t.Fatalf("warnings = %v, want empty", warnings)
				}
				if tc.version {
					data := v02ContractSuccessData(t, env, "version")
					if len(data) != 2 || data["name"] != "pscku" || data["version"] != v02ContractDefaultSemver {
						t.Fatalf("version data = %v", data)
					}
				} else {
					data := v02ContractSuccessData(t, env, "help")
					if len(data) != 2 {
						t.Fatalf("help data = %v, want exactly topic/text", data)
					}
					if data["topic"] != tc.topic {
						t.Fatalf("help topic = %v, want %q", data["topic"], tc.topic)
					}
					text, _ := data["text"].(string)
					if !strings.Contains(text, "Usage:") || !strings.Contains(text, "pscku") {
						t.Fatalf("help text missing usage/pscku: %q", text)
					}
				}
				v02ContractAssertNoSecrets(t, out, errOut, v02ContractURLPassword)
			})
		}

		humanCases := []struct {
			name     string
			args     []string
			wantText string
			usage    bool
		}{
			{"human malformed config version", []string{"--config", malformedPath, "version"}, "pscku " + v02ContractDefaultSemver + "\n", false},
			{"human missing config version flag", []string{"--config", missingConfig, "--version"}, "pscku " + v02ContractDefaultSemver + "\n", false},
			{"human malformed config help", []string{"--config", malformedPath, "help"}, "", true},
			{"human missing config group help", []string{"--config", missingConfig, "source", "--help"}, "", true},
		}
		for _, tc := range humanCases {
			t.Run(tc.name, func(t *testing.T) {
				code, out, errOut := e.run(tc.args...)
				if code != 0 {
					t.Fatalf("exit = %d, want 0; stdout=%q stderr=%q", code, out, errOut)
				}
				if errOut != "" {
					t.Fatalf("stderr = %q, want empty", errOut)
				}
				if tc.usage {
					if !strings.Contains(out, "Usage:") || !strings.Contains(out, "pscku") {
						t.Fatalf("human help missing usage: %q", out)
					}
				} else if out != tc.wantText {
					t.Fatalf("human version = %q, want %q", out, tc.wantText)
				}
				v02ContractAssertNoSecrets(t, out, errOut, v02ContractURLPassword)
			})
		}

		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)
		if _, err := os.Lstat(filepath.Join(e.root, "state")); !os.IsNotExist(err) {
			t.Fatalf("version/help created state directory: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(e.root, "cache")); !os.IsNotExist(err) {
			t.Fatalf("version/help created cache directory: %v", err)
		}
	})

	t.Run("dev fallback metadata renders in human and JSON", func(t *testing.T) {
		devBin := v02ContractBuildBinary(t, "-X pscku/internal/buildinfo.Version="+v02ContractDevVersion)
		e := v02ContractNewEnv(t, devBin, "success")
		before := v02ContractSnapshot(t, e.root)

		code, out, errOut := e.run("--json", "version")
		if code != 0 || errOut != "" {
			t.Fatalf("json dev version exit=%d stderr=%q", code, errOut)
		}
		env := v02ContractParseEnvelope(t, out)
		data := v02ContractSuccessData(t, env, "version")
		if len(data) != 2 || data["name"] != "pscku" || data["version"] != v02ContractDevVersion {
			t.Fatalf("dev version JSON data = %v", data)
		}
		for _, args := range [][]string{{"version"}, {"--version"}} {
			code, out, errOut = e.run(args...)
			if code != 0 || errOut != "" || out != "pscku "+v02ContractDevVersion+"\n" {
				t.Fatalf("human dev %v exit=%d out=%q stderr=%q", args, code, out, errOut)
			}
		}
		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)
	})

	t.Run("release script untagged fallback is 0.5.0-dev", func(t *testing.T) {
		v02ContractCheckReleaseScriptFallback(t)
	})
}

func v02ContractCheckReleaseScriptFallback(t *testing.T) {
	t.Helper()
	moduleRoot := v02ContractFindModuleRoot(t)
	script, err := os.ReadFile(filepath.Join(moduleRoot, "scripts", "build-release.sh"))
	if err != nil {
		t.Fatalf("read build-release.sh: %v", err)
	}
	root := t.TempDir()
	scriptPath := filepath.Join(root, "scripts", "build-release.sh")
	v02ContractWriteFile(t, scriptPath, string(script), 0o755)
	for _, dir := range []string{filepath.Join(root, "cmd", "pscku"), filepath.Join(root, "cmd", "pscku-helper")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	home := filepath.Join(root, "home")
	v02ContractMkdirPrivate(t, home)
	fakeBin := filepath.Join(root, "fakebin")
	v02ContractMkdirPrivate(t, fakeBin)
	logDir := t.TempDir()
	goLog := filepath.Join(logDir, "go.log")
	gitLog := filepath.Join(logDir, "git.log")

	fakeGo := `#!/bin/sh
log="${V02_CONTRACT_FAKE_GO_LOG:?}"
{
  printf 'CALL:go\n'
  for a in "$@"; do printf 'ARG:%s\n' "$a"; done
} >> "$log"
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  prev="$a"
done
if [ -z "$out" ]; then
  printf 'fake go: missing -o\n' >&2
  exit 3
fi
printf 'fake binary\n' > "$out"
exit 0
`
	fakeGit := `#!/bin/sh
log="${V02_CONTRACT_FAKE_GIT_LOG:?}"
{
  printf 'CALL:git\n'
  for a in "$@"; do printf 'ARG:%s\n' "$a"; done
} >> "$log"
exit 1
`
	v02ContractWriteFile(t, filepath.Join(fakeBin, "go"), fakeGo, 0o755)
	v02ContractWriteFile(t, filepath.Join(fakeBin, "git"), fakeGit, 0o755)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/bash", scriptPath)
	cmd.Dir = root
	cmd.Env = []string{
		"PATH=" + fakeBin + ":/usr/bin:/bin",
		"HOME=" + home,
		"TZ=UTC",
		"LC_ALL=C",
		"LANG=C",
		"PSCKU_BUILD_DATE=2026-12-20T00:00:00Z",
		"V02_CONTRACT_FAKE_GO_LOG=" + goLog,
		"V02_CONTRACT_FAKE_GIT_LOG=" + gitLog,
	}
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("build-release.sh timed out: %v", ctx.Err())
	}
	if err != nil {
		t.Fatalf("build-release.sh failed with fake toolchain: %v\n%s", err, output)
	}
	if !strings.Contains(string(output), v02ContractDevVersion) {
		t.Fatalf("build-release.sh fallback output missing %s: %s", v02ContractDevVersion, output)
	}

	goData, err := os.ReadFile(goLog)
	if err != nil {
		t.Fatalf("read fake go log: %v", err)
	}
	goCalls := v02ContractParseCallLog(t, goData)
	foundAppBuild := false
	for _, call := range goCalls {
		if call.tool != "go" || len(call.args) == 0 || call.args[len(call.args)-1] != "./cmd/pscku" {
			continue
		}
		foundAppBuild = true
		ldflags := ""
		for i, arg := range call.args {
			if arg == "-ldflags" && i+1 < len(call.args) {
				ldflags = call.args[i+1]
			}
			if strings.HasPrefix(arg, "-ldflags=") {
				ldflags = strings.TrimPrefix(arg, "-ldflags=")
			}
		}
		for _, want := range []string{
			"-X pscku/internal/buildinfo.Version=" + v02ContractDevVersion,
			"-X pscku/internal/buildinfo.Commit=unknown",
			"-X pscku/internal/buildinfo.Date=2026-12-20T00:00:00Z",
		} {
			if !strings.Contains(ldflags, want) {
				t.Fatalf("release fallback ldflags %q missing %q", ldflags, want)
			}
		}
	}
	if !foundAppBuild {
		t.Fatalf("fake go was not invoked for ./cmd/pscku; calls=%+v", goCalls)
	}
	gitData, err := os.ReadFile(gitLog)
	if err != nil {
		t.Fatalf("read fake git log: %v", err)
	}
	if gitCalls := v02ContractParseCallLog(t, gitData); len(gitCalls) == 0 {
		t.Fatalf("build-release.sh did not consult the fake git shim")
	}
}

// TestV02ContractExternalNoConfigEmptyRegistryAndOfflineConfig covers explicit
// and auto external behavior that must never attempt network I/O.
func TestV02ContractExternalNoConfigEmptyRegistryAndOfflineConfig(t *testing.T) {
	bin := v02ContractBuildBinary(t, "")
	t.Run("explicit external --no-config diagnostic", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		before := v02ContractSnapshot(t, e.root)

		checkNoConfigFailure := func(jsonMode bool, command string, args []string) {
			t.Helper()
			code, out, errOut := e.run(args...)
			if code != 3 {
				t.Fatalf("%v exit = %d, want 3; stdout=%q stderr=%q", args, code, out, errOut)
			}
			if jsonMode {
				if !strings.HasPrefix(errOut, "pscku: error: ") ||
					!strings.Contains(errOut, "source.unavailable") ||
					!strings.Contains(errOut, "hint:") {
					t.Fatalf("%v stderr missing human diagnostic/hint: %q", args, errOut)
				}
				env := v02ContractParseEnvelope(t, out)
				details := v02ContractErrorDetails(t, env, command, "source.unavailable")
				if details["source"] != "external" {
					t.Fatalf("%v details.source = %v, want external", args, details["source"])
				}
				diags, ok := details["diagnostics"].([]any)
				if !ok || len(diags) != 1 {
					t.Fatalf("%v diagnostics = %v, want 1 entry", args, details["diagnostics"])
				}
				diag, ok := diags[0].(map[string]any)
				if !ok {
					t.Fatalf("%v diagnostic is not object: %v", args, diags[0])
				}
				if diag["code"] != "planner.source.disabled" || diag["severity"] != "error" || diag["stage"] != "resolve" || diag["subject"] != "source:external" {
					t.Fatalf("%v diagnostic = %v", args, diag)
				}
				diagDetails, _ := diag["details"].(map[string]any)
				src, _ := diagDetails["source"].(map[string]any)
				if src["kind"] != "external" || src["id"] != "external" {
					t.Fatalf("%v diagnostic details.source = %v", args, diagDetails)
				}
				v02ContractAssertNoSecrets(t, out, errOut)
			} else {
				v02ContractAssertHumanError(t, code, out, errOut, 3, "source.unavailable")
				v02ContractAssertNoSecrets(t, out, errOut)
			}
		}

		checkNoConfigFailure(true, "search", []string{"--json", "--no-config", "--source", "external", "search", "app"})
		checkNoConfigFailure(true, "info", []string{"--json", "--no-config", "--source", "external", "info", "missing"})
		checkNoConfigFailure(false, "", []string{"--no-config", "--source", "external", "search", "app"})
		checkNoConfigFailure(false, "", []string{"--no-config", "--source", "external", "info", "missing"})

		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)
	})

	t.Run("auto mode with --no-config stays silent about external", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		corruptRegistry := `{"schema":"pscku.sources.v1","secret":"` + v02ContractURLToken + `",`
		v02ContractWriteFile(t, filepath.Join(e.root, "config", "pscku", "sources.json"), corruptRegistry, 0o600)
		before := v02ContractSnapshot(t, e.root)

		code, out, errOut := e.run("--json", "--no-config", "--offline", "search", "app")
		if code != 0 {
			t.Fatalf("auto offline --no-config search exit = %d, want 0; stdout=%q stderr=%q", code, out, errOut)
		}
		env := v02ContractParseEnvelope(t, out)
		data := v02ContractSuccessData(t, env, "search")
		warnings := env["warnings"].([]any)
		if len(warnings) != 1 {
			t.Fatalf("auto --no-config warnings = %v, want only offline AUR skip", warnings)
		}
		warning, ok := warnings[0].(map[string]any)
		if !ok || warning["code"] != "source.unavailable" {
			t.Fatalf("auto --no-config warning = %v", warnings[0])
		}
		msg, _ := warning["message"].(string)
		if !strings.Contains(msg, "AUR metadata cache is unavailable offline") {
			t.Fatalf("auto --no-config warning message = %q, want AUR offline skip", msg)
		}
		for _, forbidden := range []string{"external", "no-config", "planner.source.disabled", "config."} {
			if strings.Contains(strings.ToLower(msg), strings.ToLower(forbidden)) {
				t.Fatalf("auto --no-config warning leaked external/config diagnostic %q: %q", forbidden, msg)
			}
		}
		if !strings.HasPrefix(errOut, "pscku: warning: ") || strings.Contains(errOut, "pscku: error:") {
			t.Fatalf("auto --no-config stderr = %q, want warning only", errOut)
		}
		items, ok := data["items"].([]any)
		if !ok || len(items) != 1 {
			t.Fatalf("auto --no-config items = %v, want 1 official item", data["items"])
		}
		item := items[0].(map[string]any)
		if item["name"] != "app" {
			t.Fatalf("auto --no-config item = %v", item)
		}
		src := item["source"].(map[string]any)
		if src["kind"] != "official" || src["id"] != "core" {
			t.Fatalf("auto --no-config item source = %v", src)
		}
		for _, raw := range data["freshness"].([]any) {
			f := raw.(map[string]any)
			if s := f["source"].(map[string]any); s["kind"] == "external" {
				t.Fatalf("auto --no-config reported external freshness: %v", f)
			}
		}
		v02ContractAssertNoSecrets(t, out, errOut, v02ContractURLToken)
		e.assertSinglePacmanCall("-Ss", "--color", "never", "--", "app")
		e.resetShimLog()

		code, out, errOut = e.run("--no-config", "--offline", "search", "app")
		if code != 0 || !strings.Contains(out, "core") || !strings.Contains(out, "app") {
			t.Fatalf("human auto --no-config search exit=%d out=%q stderr=%q", code, out, errOut)
		}
		if !strings.HasPrefix(errOut, "pscku: warning: ") || strings.Contains(errOut, "external") {
			t.Fatalf("human auto --no-config stderr = %q, want AUR-offline warning only", errOut)
		}
		v02ContractAssertNoSecrets(t, out, errOut, v02ContractURLToken)
		e.assertSinglePacmanCall("-Ss", "--color", "never", "--", "app")
		v02ContractAssertUnchanged(t, e.root, before)
	})

	t.Run("explicit external empty registry search success and info not_found", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		before := v02ContractSnapshot(t, e.root)

		code, out, errOut := e.run("--json", "--source", "external", "search", "app")
		if code != 0 || errOut != "" {
			t.Fatalf("explicit external empty search exit=%d stderr=%q", code, errOut)
		}
		env := v02ContractParseEnvelope(t, out)
		data := v02ContractSuccessData(t, env, "search")
		if items := data["items"].([]any); len(items) != 0 {
			t.Fatalf("explicit external empty search items = %v", items)
		}
		if fresh := data["freshness"].([]any); len(fresh) != 0 {
			t.Fatalf("explicit external empty search freshness = %v", fresh)
		}
		if warnings := env["warnings"].([]any); len(warnings) != 0 {
			t.Fatalf("explicit external empty search warnings = %v", warnings)
		}

		code, out, errOut = e.run("--source", "external", "search", "app")
		if code != 0 || errOut != "" || out != "No results.\n" {
			t.Fatalf("human explicit external empty search exit=%d out=%q stderr=%q", code, out, errOut)
		}

		code, out, errOut = e.run("--json", "--source", "external", "info", "missing")
		if code != 4 {
			t.Fatalf("explicit external info missing exit=%d, want 4; stdout=%q stderr=%q", code, out, errOut)
		}
		if !strings.Contains(errOut, "package.not_found") {
			t.Fatalf("explicit external info missing stderr = %q", errOut)
		}
		env = v02ContractParseEnvelope(t, out)
		details := v02ContractErrorDetails(t, env, "info", "package.not_found")
		targets, ok := details["targets"].([]any)
		if !ok || len(targets) != 1 || targets[0] != "missing" {
			t.Fatalf("explicit external info missing details = %v", details)
		}

		code, out, errOut = e.run("--source", "external", "info", "missing")
		v02ContractAssertHumanError(t, code, out, errOut, 4, "package.not_found")
		v02ContractAssertNoSecrets(t, out, errOut)

		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)
	})

	t.Run("offline config and env fail configured external before tools", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		v02ContractWriteFile(t, filepath.Join(e.root, "config", "pscku", "config.json"),
			`{"schema":"pscku.config.v1","network":{"offline":true}}`, 0o600)
		v02ContractWriteFile(t, filepath.Join(e.root, "config", "pscku", "sources.json"),
			v02ContractRegistryWithSource("example", "https://example.invalid/manifest.json"), 0o600)
		before := v02ContractSnapshot(t, e.root)

		checkOfflineFailure := func(jsonMode bool, command string, args []string) {
			t.Helper()
			code, out, errOut := e.run(args...)
			if code != 3 {
				t.Fatalf("%v exit=%d, want 3; stdout=%q stderr=%q", args, code, out, errOut)
			}
			if jsonMode {
				if !strings.HasPrefix(errOut, "pscku: error: ") ||
					!strings.Contains(errOut, "offline.metadata_unavailable") ||
					!strings.Contains(errOut, "hint:") {
					t.Fatalf("%v stderr = %q", args, errOut)
				}
				env := v02ContractParseEnvelope(t, out)
				details := v02ContractErrorDetails(t, env, command, "offline.metadata_unavailable")
				diags, ok := details["diagnostics"].([]any)
				if !ok || len(diags) != 1 {
					t.Fatalf("%v diagnostics = %v", args, details["diagnostics"])
				}
				diag := diags[0].(map[string]any)
				if diag["code"] != "offline.metadata_unavailable" || diag["severity"] != "error" ||
					diag["stage"] != "resolve" || diag["subject"] != "source:example" {
					t.Fatalf("%v diagnostic = %v", args, diag)
				}
				diagDetails := diag["details"].(map[string]any)
				src := diagDetails["source"].(map[string]any)
				if src["kind"] != "external" || src["id"] != "example" {
					t.Fatalf("%v diagnostic source = %v", args, src)
				}
				v02ContractAssertNoSecrets(t, out, errOut)
			} else {
				v02ContractAssertHumanError(t, code, out, errOut, 3, "offline.metadata_unavailable")
				v02ContractAssertNoSecrets(t, out, errOut)
			}
		}

		checkOfflineFailure(true, "search", []string{"--json", "--source", "external", "search", "app"})
		checkOfflineFailure(false, "", []string{"--source", "external", "search", "app"})
		checkOfflineFailure(true, "info", []string{"--json", "--source", "external", "info", "app"})
		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)

		e2 := v02ContractNewEnv(t, bin, "success")
		v02ContractWriteFile(t, filepath.Join(e2.root, "config", "pscku", "sources.json"),
			v02ContractRegistryWithSource("example", "https://example.invalid/manifest.json"), 0o600)
		e2.setEnv("PSCKU_OFFLINE", "true")
		before2 := v02ContractSnapshot(t, e2.root)
		code, out, errOut := e2.run("--json", "--source", "external", "search", "app")
		if code != 3 {
			t.Fatalf("PSCKU_OFFLINE external search exit=%d, want 3; stdout=%q stderr=%q", code, out, errOut)
		}
		env := v02ContractParseEnvelope(t, out)
		v02ContractErrorDetails(t, env, "search", "offline.metadata_unavailable")
		e2.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e2.root, before2)
		v02ContractAssertNoSecrets(t, out, errOut)
	})
}

// TestV02ContractSourceListAndConfigErrorsIsolatedXDG verifies registry and
// config error handling with isolated XDG paths and no writes.
func TestV02ContractSourceListAndConfigErrorsIsolatedXDG(t *testing.T) {
	bin := v02ContractBuildBinary(t, "")
	t.Run("empty source list succeeds without writes", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		before := v02ContractSnapshot(t, e.root)

		code, out, errOut := e.run("--json", "source", "list")
		if code != 0 || errOut != "" {
			t.Fatalf("json source list exit=%d stderr=%q", code, errOut)
		}
		env := v02ContractParseEnvelope(t, out)
		data := v02ContractSuccessData(t, env, "source.list")
		if sources, ok := data["sources"].([]any); !ok || len(sources) != 0 {
			t.Fatalf("source list data = %v", data)
		}
		if warnings := env["warnings"].([]any); len(warnings) != 0 {
			t.Fatalf("source list warnings = %v", warnings)
		}

		code, out, errOut = e.run("source", "list")
		if code != 0 || errOut != "" || out != "No external sources configured.\n" {
			t.Fatalf("human source list exit=%d out=%q stderr=%q", code, out, errOut)
		}
		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)
	})

	t.Run("malformed registry fails closed without writes", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		v02ContractWriteFile(t, filepath.Join(e.root, "config", "pscku", "sources.json"), `{not-json`, 0o600)
		before := v02ContractSnapshot(t, e.root)

		code, out, errOut := e.run("--json", "source", "list")
		if code != 3 || !strings.Contains(errOut, "config.syntax") {
			t.Fatalf("json malformed registry exit=%d stderr=%q", code, errOut)
		}
		env := v02ContractParseEnvelope(t, out)
		v02ContractErrorDetails(t, env, "source.list", "config.syntax")
		v02ContractAssertNoSecrets(t, out, errOut)

		code, out, errOut = e.run("source", "list")
		v02ContractAssertHumanError(t, code, out, errOut, 3, "config.syntax")
		v02ContractAssertNoSecrets(t, out, errOut)

		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)
	})

	t.Run("unsafe registry mode and symlink fail closed", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		registryPath := filepath.Join(e.root, "config", "pscku", "sources.json")
		v02ContractWriteFile(t, registryPath, `{"schema":"pscku.sources.v1","sources":[]}`, 0o664)
		before := v02ContractSnapshot(t, e.root)

		code, out, errOut := e.run("--json", "source", "list")
		if code != 3 || !strings.Contains(errOut, "config.permission") {
			t.Fatalf("json unsafe registry exit=%d stderr=%q", code, errOut)
		}
		env := v02ContractParseEnvelope(t, out)
		v02ContractErrorDetails(t, env, "source.list", "config.permission")
		code, out, errOut = e.run("source", "list")
		v02ContractAssertHumanError(t, code, out, errOut, 3, "config.permission")
		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)

		e2 := v02ContractNewEnv(t, bin, "success")
		configDir := filepath.Join(e2.root, "config", "pscku")
		v02ContractMkdirPrivate(t, filepath.Join(e2.root, "config"))
		v02ContractMkdirPrivate(t, configDir)
		target := filepath.Join(t.TempDir(), "sources.json")
		v02ContractWriteFile(t, target, `{"schema":"pscku.sources.v1","sources":[]}`, 0o600)
		if err := os.Symlink(target, filepath.Join(configDir, "sources.json")); err != nil {
			t.Fatalf("create registry symlink: %v", err)
		}
		before2 := v02ContractSnapshot(t, e2.root)
		code, out, errOut = e2.run("--json", "source", "list")
		if code != 3 || !strings.Contains(errOut, "config.permission") {
			t.Fatalf("json symlink registry exit=%d stderr=%q", code, errOut)
		}
		env = v02ContractParseEnvelope(t, out)
		v02ContractErrorDetails(t, env, "source.list", "config.permission")
		code, out, errOut = e2.run("source", "list")
		v02ContractAssertHumanError(t, code, out, errOut, 3, "config.permission")
		e2.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e2.root, before2)
	})

	t.Run("source commands reject config selection flags", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		before := v02ContractSnapshot(t, e.root)
		otherConfig := filepath.Join(e.root, "other.json")
		jsonCases := [][]string{
			{"--json", "source", "list", "--config", otherConfig},
			{"--json", "source", "list", "--no-config"},
			{"--json", "source", "list", "--profile", "other"},
			{"--json", "--config", otherConfig, "source", "list"},
		}
		for _, args := range jsonCases {
			code, out, errOut := e.run(args...)
			if code != 2 || !strings.Contains(errOut, "usage.unsupported_flag") {
				t.Fatalf("%v exit=%d stdout=%q stderr=%q", args, code, out, errOut)
			}
			env := v02ContractParseEnvelope(t, out)
			v02ContractErrorDetails(t, env, "source.list", "usage.unsupported_flag")
		}
		for _, args := range [][]string{
			{"source", "list", "--no-config"},
			{"--profile", "other", "source", "list"},
		} {
			code, out, errOut := e.run(args...)
			v02ContractAssertHumanError(t, code, out, errOut, 2, "usage.unsupported_flag")
		}
		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)
	})

	t.Run("malformed unsafe and env config errors fail closed", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		configPath := filepath.Join(e.root, "config", "pscku", "config.json")
		v02ContractWriteFile(t, configPath,
			`{"schema":"pscku.config.v1","password":"`+v02ContractURLPassword+`","token":"`+v02ContractURLToken+`"`, 0o600)
		before := v02ContractSnapshot(t, e.root)

		code, out, errOut := e.run("--json", "list")
		if code != 3 || !strings.Contains(errOut, "config.syntax") {
			t.Fatalf("json malformed config exit=%d stderr=%q", code, errOut)
		}
		env := v02ContractParseEnvelope(t, out)
		v02ContractErrorDetails(t, env, "list", "config.syntax")
		v02ContractAssertNoSecrets(t, out, errOut, v02ContractURLPassword, v02ContractURLToken)

		code, out, errOut = e.run("list")
		v02ContractAssertHumanError(t, code, out, errOut, 3, "config.syntax")
		v02ContractAssertNoSecrets(t, out, errOut, v02ContractURLPassword, v02ContractURLToken)

		missing := filepath.Join(e.root, "missing-config.json")
		code, out, errOut = e.run("--json", "--config", missing, "list")
		if code != 3 || !strings.Contains(errOut, "config.unreadable") {
			t.Fatalf("json missing explicit config exit=%d stderr=%q", code, errOut)
		}
		env = v02ContractParseEnvelope(t, out)
		v02ContractErrorDetails(t, env, "list", "config.unreadable")
		code, out, errOut = e.run("--config", missing, "list")
		v02ContractAssertHumanError(t, code, out, errOut, 3, "config.unreadable")
		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)

		e2 := v02ContractNewEnv(t, bin, "success")
		v02ContractWriteFile(t, filepath.Join(e2.root, "config", "pscku", "config.json"),
			`{"schema":"pscku.config.v1"}`, 0o664)
		before2 := v02ContractSnapshot(t, e2.root)
		code, out, errOut = e2.run("--json", "list")
		if code != 3 || !strings.Contains(errOut, "config.permission") {
			t.Fatalf("json unsafe config exit=%d stderr=%q", code, errOut)
		}
		env = v02ContractParseEnvelope(t, out)
		v02ContractErrorDetails(t, env, "list", "config.permission")
		code, out, errOut = e2.run("list")
		v02ContractAssertHumanError(t, code, out, errOut, 3, "config.permission")
		e2.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e2.root, before2)

		e3 := v02ContractNewEnv(t, bin, "success")
		e3.setEnv("PSCKU_OFFLINE", "maybe")
		before3 := v02ContractSnapshot(t, e3.root)
		code, out, errOut = e3.run("--json", "list")
		if code != 3 || !strings.Contains(errOut, "config.env_value") {
			t.Fatalf("json invalid PSCKU_OFFLINE exit=%d stderr=%q", code, errOut)
		}
		env = v02ContractParseEnvelope(t, out)
		v02ContractErrorDetails(t, env, "list", "config.env_value")
		code, out, errOut = e3.run("list")
		v02ContractAssertHumanError(t, code, out, errOut, 3, "config.env_value")
		e3.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e3.root, before3)
	})
}

// TestV02ContractAURSafeRefusalsAndFailClosed verifies AUR review/build/install
// refusal paths are side-effect-free and never reach external tools.
func TestV02ContractAURSafeRefusalsAndFailClosed(t *testing.T) {
	bin := v02ContractBuildBinary(t, "")
	t.Run("review non-tty and no-input fail closed without side effects", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		before := v02ContractSnapshot(t, e.root)

		jsonCases := []struct {
			name  string
			input string
			args  []string
		}{
			{"no tty", "", []string{"--json", "aur", "review", "foo"}},
			{"no-input with piped approval", "approve\n", []string{"--json", "--no-input", "aur", "review", "foo"}},
			{"piped approval non-tty", "approve\n", []string{"--json", "aur", "review", "foo"}},
		}
		for _, tc := range jsonCases {
			t.Run(tc.name, func(t *testing.T) {
				code, out, errOut := e.runInput(tc.input, tc.args...)
				if code != 5 {
					t.Fatalf("exit = %d, want 5; stdout=%q stderr=%q", code, out, errOut)
				}
				if !strings.Contains(errOut, "review.required") || strings.Contains(errOut, "PACKAGE REVIEW") ||
					strings.Contains(errOut, `type "approve"`) {
					t.Fatalf("stderr missing review.required or leaked presentation: %q", errOut)
				}
				env := v02ContractParseEnvelope(t, out)
				details := v02ContractErrorDetails(t, env, "aur.review", "review.required")
				if len(details) != 3 || details["operation"] != "aur.review" ||
					details["pkgbase"] != "foo" || details["reason"] != "interactive_review_required" {
					t.Fatalf("review details = %v", details)
				}
				if _, legacy := details["implemented"]; legacy {
					t.Fatalf("review details unexpectedly contains legacy implemented field: %v", details)
				}
				v02ContractAssertNoSecrets(t, out, errOut)
			})
		}

		humanCases := []struct {
			name  string
			input string
			args  []string
		}{
			{"human no tty", "", []string{"aur", "review", "foo"}},
			{"human no-input", "approve\n", []string{"--no-input", "aur", "review", "foo"}},
		}
		for _, tc := range humanCases {
			t.Run(tc.name, func(t *testing.T) {
				code, out, errOut := e.runInput(tc.input, tc.args...)
				v02ContractAssertHumanError(t, code, out, errOut, 5, "review.required")
				if strings.Contains(errOut, "PACKAGE REVIEW") || strings.Contains(errOut, `type "approve"`) {
					t.Fatalf("human review leaked presentation or prompt: %q", errOut)
				}
				v02ContractAssertNoSecrets(t, out, errOut)
			})
		}

		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)
	})

	t.Run("build commit validation and offline gates", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		before := v02ContractSnapshot(t, e.root)

		jsonCases := []struct {
			name        string
			args        []string
			wantExit    int
			wantCode    string
			wantOffline bool
		}{
			{
				name:     "missing commit value",
				args:     []string{"--json", "--offline", "aur", "build", "foo", "--commit"},
				wantExit: 2, wantCode: "usage.missing_argument",
			},
			{
				name:     "invalid short commit",
				args:     []string{"--json", "--offline", "aur", "build", "foo", "--commit", "deadbeef"},
				wantExit: 2, wantCode: "usage.invalid_argument",
			},
			{
				name:     "invalid uppercase commit",
				args:     []string{"--json", "--offline", "aur", "build", "foo", "--commit", strings.Repeat("A", 40)},
				wantExit: 2, wantCode: "usage.invalid_argument",
			},
			{
				name:     "valid commit offline",
				args:     []string{"--json", "--offline", "aur", "build", "foo", "--commit", "0123456789abcdef0123456789abcdef01234567"},
				wantExit: 3, wantCode: "source.unavailable", wantOffline: true,
			},
			{
				name:     "offline without commit",
				args:     []string{"--json", "--offline", "aur", "build", "foo"},
				wantExit: 3, wantCode: "source.unavailable", wantOffline: true,
			},
		}
		for _, tc := range jsonCases {
			t.Run(tc.name, func(t *testing.T) {
				code, out, errOut := e.run(tc.args...)
				if code != tc.wantExit {
					t.Fatalf("exit = %d, want %d; stdout=%q stderr=%q", code, tc.wantExit, out, errOut)
				}
				if !strings.Contains(errOut, tc.wantCode) {
					t.Fatalf("stderr missing %q: %q", tc.wantCode, errOut)
				}
				env := v02ContractParseEnvelope(t, out)
				details := v02ContractErrorDetails(t, env, "aur.build", tc.wantCode)
				if tc.wantOffline {
					if len(details) != 3 || details["operation"] != "aur.build" ||
						details["pkgbase"] != "foo" || details["offline"] != true {
						t.Fatalf("offline build details = %v", details)
					}
				}
				v02ContractAssertNoSecrets(t, out, errOut)
			})
		}

		code, out, errOut := e.run("--offline", "aur", "build", "foo")
		v02ContractAssertHumanError(t, code, out, errOut, 3, "source.unavailable")
		code, out, errOut = e.run("--offline", "aur", "build", "foo", "--commit", "deadbeef")
		v02ContractAssertHumanError(t, code, out, errOut, 2, "usage.invalid_argument")
		code, out, errOut = e.run("--offline", "aur", "build", "foo", "--commit")
		v02ContractAssertHumanError(t, code, out, errOut, 2, "usage.missing_argument")

		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)
	})

	t.Run("build config validation precedes offline and tools", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		configDir := filepath.Join(e.root, "config", "pscku")
		v02ContractMkdirPrivate(t, filepath.Join(e.root, "config"))
		v02ContractMkdirPrivate(t, configDir)

		type configCase struct {
			name      string
			content   string
			fileName  string
			wantExit  int
			wantCode  string
			wantField string
		}
		cases := []configCase{
			{
				name: "network enabled", content: `{"schema":"pscku.config.v1","aur":{"build":{"network":true}}}`,
				fileName: "network.json", wantExit: 5, wantCode: "policy.refused", wantField: "/aur/build/network",
			},
			{
				name: "install after build", content: `{"schema":"pscku.config.v1","aur":{"build":{"install_after_build":true}}}`,
				fileName: "install.json", wantExit: 5, wantCode: "policy.install_after_build_unsupported", wantField: "/aur/build/install_after_build",
			},
			{
				name: "nspawn backend", content: `{"schema":"pscku.config.v1","aur":{"build":{"backend":"nspawn"}}}`,
				fileName: "nspawn.json", wantExit: 3, wantCode: "sandbox.unavailable", wantField: "/aur/build/backend",
			},
			{
				name: "podman backend", content: `{"schema":"pscku.config.v1","aur":{"build":{"backend":"podman"}}}`,
				fileName: "podman.json", wantExit: 3, wantCode: "sandbox.unavailable", wantField: "/aur/build/backend",
			},
			{
				name: "invalid backend enum", content: `{"schema":"pscku.config.v1","aur":{"build":{"backend":"docker"}}}`,
				fileName: "enum.json", wantExit: 3, wantCode: "config.enum", wantField: "/aur/build/backend",
			},
			{
				name: "wrong network type", content: `{"schema":"pscku.config.v1","aur":{"build":{"network":"yes"}}}`,
				fileName: "type.json", wantExit: 3, wantCode: "config.type", wantField: "/aur/build/network",
			},
			{
				name: "unknown build key", content: `{"schema":"pscku.config.v1","aur":{"build":{"disable_sandbox":true}}}`,
				fileName: "unknown.json", wantExit: 3, wantCode: "config.unknown_key", wantField: "/aur/build/disable_sandbox",
			},
			{
				name: "malformed config", content: `{"schema":"pscku.config.v1","aur":`,
				fileName: "syntax.json", wantExit: 3, wantCode: "config.syntax",
			},
			{
				name: "effective offline config", content: `{"schema":"pscku.config.v1","network":{"offline":true}}`,
				fileName: "offline.json", wantExit: 3, wantCode: "source.unavailable",
			},
		}
		for i := range cases {
			cases[i].fileName = filepath.Join(configDir, cases[i].fileName)
			v02ContractWriteFile(t, cases[i].fileName, cases[i].content, 0o600)
		}
		before := v02ContractSnapshot(t, e.root)

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				args := []string{"--json", "--offline", "--config", tc.fileName, "aur", "build", "foo"}
				code, out, errOut := e.run(args...)
				if code != tc.wantExit {
					t.Fatalf("exit = %d, want %d; stdout=%q stderr=%q", code, tc.wantExit, out, errOut)
				}
				if !strings.Contains(errOut, tc.wantCode) {
					t.Fatalf("stderr missing %q: %q", tc.wantCode, errOut)
				}
				env := v02ContractParseEnvelope(t, out)
				details := v02ContractErrorDetails(t, env, "aur.build", tc.wantCode)
				if tc.wantField != "" && details["field"] != tc.wantField {
					t.Fatalf("details.field = %v, want %q; details=%v", details["field"], tc.wantField, details)
				}
				if tc.wantCode == "source.unavailable" {
					if len(details) != 3 || details["operation"] != "aur.build" ||
						details["pkgbase"] != "foo" || details["offline"] != true {
						t.Fatalf("offline details = %v", details)
					}
				}
				v02ContractAssertNoSecrets(t, out, errOut)

				hcode, hout, herr := e.run("--offline", "--config", tc.fileName, "aur", "build", "foo")
				v02ContractAssertHumanError(t, hcode, hout, herr, tc.wantExit, tc.wantCode)
				v02ContractAssertNoSecrets(t, hout, herr)
			})
		}

		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)
	})

	t.Run("aur install fail closed and --yes rejected with zero tools", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		before := v02ContractSnapshot(t, e.root)

		checkInstallRefusal := func(jsonMode bool, args []string) {
			t.Helper()
			code, out, errOut := e.run(args...)
			if code != 5 {
				t.Fatalf("%v exit = %d, want 5; stdout=%q stderr=%q", args, code, out, errOut)
			}
			if !strings.Contains(errOut, "policy.verified_staging_unavailable") ||
				!strings.Contains(errOut, "no local package path is passed to root") {
				t.Fatalf("%v stderr missing fail-closed hint: %q", args, errOut)
			}
			if jsonMode {
				env := v02ContractParseEnvelope(t, out)
				details := v02ContractErrorDetails(t, env, "aur.install", "policy.verified_staging_unavailable")
				if len(details) != 2 || details["pkgbase"] != "foo" {
					t.Fatalf("%v details = %v", args, details)
				}
				hint, _ := details["hint"].(string)
				if !strings.Contains(hint, "no local package path is passed to root") {
					t.Fatalf("%v details.hint = %q", args, hint)
				}
				v02ContractAssertNoSecrets(t, out, errOut)
			} else {
				v02ContractAssertHumanError(t, code, out, errOut, 5, "policy.verified_staging_unavailable")
				if !strings.Contains(errOut, "no local package path is passed to root") {
					t.Fatalf("%v human stderr missing hint: %q", args, errOut)
				}
				v02ContractAssertNoSecrets(t, out, errOut)
			}
		}
		checkInstallRefusal(true, []string{"--json", "aur", "install", "foo"})
		checkInstallRefusal(false, []string{"aur", "install", "foo"})
		checkInstallRefusal(true, []string{"--json", "--no-input", "aur", "install", "foo"})

		yesCases := [][]string{
			{"--json", "aur", "install", "foo", "--yes"},
			{"--json", "--yes", "aur", "install", "foo"},
			{"aur", "install", "foo", "--yes"},
			{"--yes", "aur", "install", "foo"},
		}
		for _, args := range yesCases {
			code, out, errOut := e.run(args...)
			if code != 2 {
				t.Fatalf("%v exit = %d, want 2; stdout=%q stderr=%q", args, code, out, errOut)
			}
			if !strings.Contains(errOut, "usage.unsupported_flag") {
				t.Fatalf("%v stderr = %q", args, errOut)
			}
			if args[0] == "--json" {
				env := v02ContractParseEnvelope(t, out)
				details := v02ContractErrorDetails(t, env, "aur.install", "usage.unsupported_flag")
				if details["option"] != "--yes" {
					t.Fatalf("%v details.option = %v, want --yes", args, details["option"])
				}
				v02ContractAssertNoSecrets(t, out, errOut)
			} else {
				v02ContractAssertHumanError(t, code, out, errOut, 2, "usage.unsupported_flag")
				v02ContractAssertNoSecrets(t, out, errOut)
			}
		}

		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)
	})
}

// TestV02ContractStreamsJSONSecretsExitAndCwd covers stream separation, JSON
// parseability, secret/URL redaction, human/JSON exit-code agreement, and
// working-directory independence.
func TestV02ContractStreamsJSONSecretsExitAndCwd(t *testing.T) {
	bin := v02ContractBuildBinary(t, "")
	t.Run("stream separation and JSON parseability", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		before := v02ContractSnapshot(t, e.root)

		code, out, errOut := e.run("--json", "version")
		if code != 0 || errOut != "" {
			t.Fatalf("json version exit=%d stderr=%q", code, errOut)
		}
		env := v02ContractParseEnvelope(t, out)
		v02ContractSuccessData(t, env, "version")
		if strings.Contains(out, "pscku: ") {
			t.Fatalf("JSON stdout contains human diagnostic text: %q", out)
		}

		code, out, errOut = e.run("--json", "help")
		if code != 0 || errOut != "" {
			t.Fatalf("json help exit=%d stderr=%q", code, errOut)
		}
		env = v02ContractParseEnvelope(t, out)
		helpData := v02ContractSuccessData(t, env, "help")
		if helpData["topic"] != "pscku" {
			t.Fatalf("JSON help topic = %v", helpData["topic"])
		}
		if text, _ := helpData["text"].(string); !strings.Contains(text, "Usage:") {
			t.Fatalf("JSON help text missing Usage: %q", text)
		}

		code, out, errOut = e.run("help")
		if code != 0 || errOut != "" || !strings.Contains(out, "Usage:") || !strings.Contains(out, "pscku") {
			t.Fatalf("human help exit=%d out=%q stderr=%q", code, out, errOut)
		}

		code, out, errOut = e.run("--json", "--no-config", "--source", "external", "search", "app")
		if code != 3 {
			t.Fatalf("json no-config external exit=%d, want 3", code)
		}
		env = v02ContractParseEnvelope(t, out)
		v02ContractErrorDetails(t, env, "search", "source.unavailable")
		if !strings.HasPrefix(errOut, "pscku: error: ") ||
			!strings.Contains(errOut, "[source.unavailable]") ||
			!strings.Contains(errOut, "hint:") {
			t.Fatalf("JSON error human stderr malformed: %q", errOut)
		}
		if strings.Contains(errOut, `"schema"`) || strings.Contains(out, "pscku: error: ") {
			t.Fatalf("streams mixed JSON envelope and human diagnostic: stdout=%q stderr=%q", out, errOut)
		}
		v02ContractAssertNoSecrets(t, out, errOut)

		code, out, errOut = e.run("--no-config", "--source", "external", "search", "app")
		v02ContractAssertHumanError(t, code, out, errOut, 3, "source.unavailable")
		if !strings.Contains(errOut, "hint:") {
			t.Fatalf("human no-config external stderr missing hint: %q", errOut)
		}

		code, out, errOut = e.run("--json", "--source", "external", "search", "app")
		if code != 0 || errOut != "" {
			t.Fatalf("json external empty search exit=%d stderr=%q", code, errOut)
		}
		env = v02ContractParseEnvelope(t, out)
		data := v02ContractSuccessData(t, env, "search")
		if len(data["items"].([]any)) != 0 || len(data["freshness"].([]any)) != 0 {
			t.Fatalf("json external empty search data = %v", data)
		}
		code, out, errOut = e.run("--source", "external", "search", "app")
		if code != 0 || errOut != "" || out != "No results.\n" {
			t.Fatalf("human external empty search exit=%d out=%q stderr=%q", code, out, errOut)
		}

		code, out, errOut = e.run("--json", "--source", "external", "info", "missing")
		if code != 4 {
			t.Fatalf("json external info missing exit=%d, want 4", code)
		}
		env = v02ContractParseEnvelope(t, out)
		v02ContractErrorDetails(t, env, "info", "package.not_found")
		if strings.Contains(out, "pscku: error: ") || strings.Contains(errOut, `"schema"`) {
			t.Fatalf("external error streams mixed: stdout=%q stderr=%q", out, errOut)
		}
		code, out, errOut = e.run("--source", "external", "info", "missing")
		v02ContractAssertHumanError(t, code, out, errOut, 4, "package.not_found")

		code, out, errOut = e.run("--json", "--no-config", "--source", "official", "search", "app")
		if code != 0 || errOut != "" {
			t.Fatalf("json official search exit=%d stderr=%q", code, errOut)
		}
		env = v02ContractParseEnvelope(t, out)
		searchData := v02ContractSuccessData(t, env, "search")
		if items := searchData["items"].([]any); len(items) != 1 || items[0].(map[string]any)["name"] != "app" {
			t.Fatalf("official search items = %v", searchData["items"])
		}
		e.assertSinglePacmanCall("-Ss", "--color", "never", "--", "app")
		e.resetShimLog()

		code, out, errOut = e.run("--no-config", "--source", "official", "search", "app")
		if code != 0 || errOut != "" || !strings.Contains(out, "core") || !strings.Contains(out, "app") {
			t.Fatalf("human official search exit=%d out=%q stderr=%q", code, out, errOut)
		}
		e.assertSinglePacmanCall("-Ss", "--color", "never", "--", "app")
		v02ContractAssertNoSecrets(t, out, errOut)
		e.resetShimLog()
		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)
	})

	t.Run("URL credentials and config secrets redacted", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		before := v02ContractSnapshot(t, e.root)
		url := "https://user:" + v02ContractURLPassword + "@example.invalid/manifest.json?token=" + v02ContractURLToken + "#frag"
		extras := []string{v02ContractURLPassword, v02ContractURLToken, "user:" + v02ContractURLPassword, url}

		code, out, errOut := e.run("--json", "source", "add", "bad", url, "--fingerprint", strings.Repeat("A", 40))
		if code != 2 || !strings.Contains(errOut, "usage.invalid_argument") {
			t.Fatalf("json credential URL source add exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		env := v02ContractParseEnvelope(t, out)
		v02ContractErrorDetails(t, env, "source.add", "usage.invalid_argument")
		v02ContractAssertNoSecrets(t, out, errOut, extras...)
		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)

		code, out, errOut = e.run("source", "add", "bad", url, "--fingerprint", strings.Repeat("A", 40))
		v02ContractAssertHumanError(t, code, out, errOut, 2, "usage.invalid_argument")
		v02ContractAssertNoSecrets(t, out, errOut, extras...)
		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)

		e2 := v02ContractNewEnv(t, bin, "success")
		v02ContractWriteFile(t, filepath.Join(e2.root, "config", "pscku", "config.json"),
			`{"schema":"pscku.config.v1","password":"`+v02ContractURLPassword+`","token":"`+v02ContractURLToken+`"`, 0o600)
		before2 := v02ContractSnapshot(t, e2.root)
		code, out, errOut = e2.run("--json", "list")
		if code != 3 || !strings.Contains(errOut, "config.syntax") {
			t.Fatalf("json config secret error exit=%d stderr=%q", code, errOut)
		}
		env = v02ContractParseEnvelope(t, out)
		v02ContractErrorDetails(t, env, "list", "config.syntax")
		v02ContractAssertNoSecrets(t, out, errOut, v02ContractURLPassword, v02ContractURLToken)
		code, out, errOut = e2.run("list")
		v02ContractAssertHumanError(t, code, out, errOut, 3, "config.syntax")
		v02ContractAssertNoSecrets(t, out, errOut, v02ContractURLPassword, v02ContractURLToken)
		e2.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e2.root, before2)
	})

	t.Run("human and JSON exit codes agree", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		before := v02ContractSnapshot(t, e.root)
		cases := []struct {
			name        string
			args        []string
			wantExit    int
			wantCode    string
			wantCommand string
		}{
			{"external success", []string{"--source", "external", "search", "app"}, 0, "", "search"},
			{"external no-config", []string{"--no-config", "--source", "external", "search", "app"}, 3, "source.unavailable", "search"},
			{"external missing", []string{"--source", "external", "info", "missing"}, 4, "package.not_found", "info"},
			{"review required", []string{"aur", "review", "foo"}, 5, "review.required", "aur.review"},
			{"install yes rejected", []string{"aur", "install", "foo", "--yes"}, 2, "usage.unsupported_flag", "aur.install"},
			{"build invalid commit", []string{"--offline", "aur", "build", "foo", "--commit", "deadbeef"}, 2, "usage.invalid_argument", "aur.build"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				jargs := append([]string{"--json"}, tc.args...)
				jcode, jout, jerr := e.run(jargs...)
				if jcode != tc.wantExit {
					t.Fatalf("JSON exit = %d, want %d; stdout=%q stderr=%q", jcode, tc.wantExit, jout, jerr)
				}
				env := v02ContractParseEnvelope(t, jout)
				if tc.wantCode == "" {
					if jerr != "" {
						t.Fatalf("JSON success stderr = %q", jerr)
					}
					v02ContractSuccessData(t, env, tc.wantCommand)
				} else {
					v02ContractErrorDetails(t, env, tc.wantCommand, tc.wantCode)
					if !strings.Contains(jerr, tc.wantCode) {
						t.Fatalf("JSON stderr missing %s: %q", tc.wantCode, jerr)
					}
				}
				v02ContractAssertNoSecrets(t, jout, jerr)

				hcode, hout, herr := e.run(tc.args...)
				if hcode != jcode {
					t.Fatalf("human exit = %d, JSON exit = %d for %v", hcode, jcode, tc.args)
				}
				if tc.wantCode == "" {
					if herr != "" || hout == "" {
						t.Fatalf("human success out=%q stderr=%q", hout, herr)
					}
				} else {
					v02ContractAssertHumanError(t, hcode, hout, herr, tc.wantExit, tc.wantCode)
				}
				v02ContractAssertNoSecrets(t, hout, herr)
			})
		}
		e.assertNoShimCalls()
		v02ContractAssertUnchanged(t, e.root, before)
	})

	t.Run("working directory does not supply config or registry", func(t *testing.T) {
		e := v02ContractNewEnv(t, bin, "success")
		hostile := t.TempDir()
		v02ContractWriteFile(t, filepath.Join(hostile, "pscku", "config.json"),
			`{"schema":"pscku.config.v1","token":"`+v02ContractURLToken+`",`, 0o600)
		v02ContractWriteFile(t, filepath.Join(hostile, "pscku", "sources.json"),
			`{"schema":"pscku.sources.v1","secret":"`+v02ContractURLToken+`",`, 0o600)
		v02ContractWriteFile(t, filepath.Join(hostile, ".config", "pscku", "config.json"), `{cwd-bad`, 0o600)
		v02ContractWriteFile(t, filepath.Join(hostile, "config.json"), `{cwd-bad`, 0o600)
		hostileBefore := v02ContractSnapshot(t, hostile)
		before := v02ContractSnapshot(t, e.root)
		clean := t.TempDir()

		hcode, hout, herr := e.runAt(hostile, "", "--json", "version")
		ccode, cout, cerr := e.runAt(clean, "", "--json", "version")
		if hcode != 0 || ccode != 0 || herr != "" || cerr != "" || hout != cout {
			t.Fatalf("cwd-dependent version: hostile(code=%d out=%q err=%q) clean(code=%d out=%q err=%q)",
				hcode, hout, herr, ccode, cout, cerr)
		}
		env := v02ContractParseEnvelope(t, hout)
		v02ContractSuccessData(t, env, "version")
		v02ContractAssertNoSecrets(t, hout, herr, v02ContractURLToken)

		hcode, hout, herr = e.runAt(hostile, "", "--json", "source", "list")
		ccode, cout, cerr = e.runAt(clean, "", "--json", "source", "list")
		if hcode != 0 || ccode != 0 || herr != "" || cerr != "" || hout != cout {
			t.Fatalf("cwd-dependent source list: hostile(code=%d out=%q err=%q) clean(code=%d out=%q err=%q)",
				hcode, hout, herr, ccode, cout, cerr)
		}
		env = v02ContractParseEnvelope(t, hout)
		data := v02ContractSuccessData(t, env, "source.list")
		if sources := data["sources"].([]any); len(sources) != 0 {
			t.Fatalf("source list from hostile cwd = %v, want empty XDG registry", sources)
		}
		v02ContractAssertNoSecrets(t, hout, herr, v02ContractURLToken)
		e.assertNoShimCalls()

		hcode, hout, herr = e.runAt(hostile, "", "--json", "--offline", "search", "app")
		if hcode != 0 {
			t.Fatalf("offline search from hostile cwd exit=%d stdout=%q stderr=%q", hcode, hout, herr)
		}
		env = v02ContractParseEnvelope(t, hout)
		searchData := v02ContractSuccessData(t, env, "search")
		items := searchData["items"].([]any)
		if len(items) != 1 || items[0].(map[string]any)["name"] != "app" {
			t.Fatalf("offline search from hostile cwd items = %v", items)
		}
		warnings := env["warnings"].([]any)
		if len(warnings) != 1 || warnings[0].(map[string]any)["code"] != "source.unavailable" {
			t.Fatalf("offline search from hostile cwd warnings = %v", warnings)
		}
		if !strings.HasPrefix(herr, "pscku: warning: ") || strings.Contains(herr, "error:") {
			t.Fatalf("offline search from hostile cwd stderr = %q", herr)
		}
		v02ContractAssertNoSecrets(t, hout, herr, v02ContractURLToken)
		e.assertSinglePacmanCall("-Ss", "--color", "never", "--", "app")
		e.resetShimLog()

		hcode, hout, herr = e.runAt(hostile, "", "--json", "list")
		if hcode != 0 || herr != "" {
			t.Fatalf("list from hostile cwd exit=%d stdout=%q stderr=%q", hcode, hout, herr)
		}
		env = v02ContractParseEnvelope(t, hout)
		listData := v02ContractSuccessData(t, env, "list")
		if listed := listData["items"].([]any); len(listed) != 2 {
			t.Fatalf("list from hostile cwd items = %v", listed)
		}
		e.assertSinglePacmanCall("-Q", "--color", "never")
		e.resetShimLog()

		hcode, hout, herr = e.runAt(hostile, "", "--json", "help")
		if hcode != 0 || herr != "" {
			t.Fatalf("help from hostile cwd exit=%d stdout=%q stderr=%q", hcode, hout, herr)
		}
		env = v02ContractParseEnvelope(t, hout)
		v02ContractSuccessData(t, env, "help")
		e.assertNoShimCalls()

		v02ContractAssertUnchanged(t, hostile, hostileBefore)
		v02ContractAssertUnchanged(t, e.root, before)
	})
}
