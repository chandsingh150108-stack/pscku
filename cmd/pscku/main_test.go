package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func buildCLI(t *testing.T) string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skipf("go toolchain not found: %v", err)
	}
	bin := filepath.Join(t.TempDir(), "pscku")
	cmd := exec.Command(goBin, "build", "-buildvcs=false", "-o", bin, ".")
	cmd.Env = withEnv(os.Environ(), "CGO_ENABLED", "0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("CGO_ENABLED=0 go build failed: %v\n%s", err, out)
	}
	return bin
}

func withEnv(env []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			continue
		}
		out = append(out, entry)
	}
	return append(out, prefix+value)
}

func isolatedEnv(t *testing.T) []string {
	t.Helper()
	root := t.TempDir()
	return []string{
		"HOME=" + filepath.Join(root, "home"),
		"XDG_CONFIG_HOME=" + filepath.Join(root, "config"),
		"XDG_STATE_HOME=" + filepath.Join(root, "state"),
		"XDG_CACHE_HOME=" + filepath.Join(root, "cache"),
		"PATH=/usr/bin:/bin",
		"TERM=dumb",
		"NO_COLOR=1",
		"LC_ALL=C",
	}
}

func runCLI(t *testing.T, bin string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = isolatedEnv(t)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run %s %v: %v", bin, args, err)
		}
		code = exitErr.ExitCode()
	}
	return code, stdout.String(), stderr.String()
}

func TestBinaryDelegatesHelpAndVersionToApp(t *testing.T) {
	bin := buildCLI(t)

	code, stdout, stderr := runCLI(t, bin, "--help")
	if code != 0 {
		t.Fatalf("--help exit = %d, want 0; stderr=%q", code, stderr)
	}
	if !strings.Contains(stdout, "Usage:") || !strings.Contains(stdout, "pscku") {
		t.Fatalf("--help stdout missing usage: %q", stdout)
	}

	code, stdout, stderr = runCLI(t, bin, "--version")
	if code != 0 {
		t.Fatalf("--version exit = %d, want 0; stderr=%q", code, stderr)
	}
	if !strings.HasPrefix(stdout, "pscku ") || len(strings.TrimSpace(stdout)) <= len("pscku ") {
		t.Fatalf("--version stdout missing version info: %q", stdout)
	}

	code, stdout, stderr = runCLI(t, bin, "--json", "--version")
	if code != 0 {
		t.Fatalf("--json --version exit = %d, want 0; stderr=%q", code, stderr)
	}
	if !strings.Contains(stdout, `"schema":"pscku.output.v1"`) || !strings.Contains(stdout, `"ok":true`) {
		t.Fatalf("--json --version stdout is not a success envelope: %q", stdout)
	}
}

func TestBinaryPropagatesAppExitStatus(t *testing.T) {
	bin := buildCLI(t)

	code, stdout, stderr := runCLI(t, bin, "--json", "--not-a-real-flag")
	if code != 2 {
		t.Fatalf("invalid flag exit = %d, want 2; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stdout, `"schema":"pscku.output.v1"`) || !strings.Contains(stdout, `"ok":false`) {
		t.Fatalf("invalid flag stdout is not an error envelope: %q", stdout)
	}
}
