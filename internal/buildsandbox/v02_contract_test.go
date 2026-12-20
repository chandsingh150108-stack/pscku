//go:build linux

package buildsandbox

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	v02ContractWorkDir      = "/srv/pscku-v02-contract/work"
	v02ContractOutDir       = "/srv/pscku-v02-contract/out"
	v02ContractHelperMarker = "__pscku_v02_contract_helper__"
	v02ContractAuditArchX86 = uint32(0xC000003E) // AUDIT_ARCH_X86_64
	v02ContractAuditArchArm = uint32(0xC00000B7) // AUDIT_ARCH_AARCH64
)

type v02ContractInspectReport struct {
	Cwd          string   `json:"cwd"`
	Env          []string `json:"env"`
	StdinTarget  string   `json:"stdin_target"`
	StdoutTarget string   `json:"stdout_target"`
	StderrTarget string   `json:"stderr_target"`
	FD3Hex       string   `json:"fd3_hex"`
	FDEntries    []string `json:"fd_entries"`
	Pid          int      `json:"pid"`
	Pgrp         int      `json:"pgrp"`
}

// TestV02ContractRunnerHelperProcess is the fake child executable entry point
// used by the runner tests. It is inert unless invoked with the sentinel
// positional argument by a runner command hook.
func TestV02ContractRunnerHelperProcess(t *testing.T) {
	idx := -1
	for i, arg := range os.Args {
		if arg == v02ContractHelperMarker {
			idx = i
			break
		}
	}
	if idx < 0 || idx+1 >= len(os.Args) {
		t.Skip("helper process only")
	}
	mode := os.Args[idx+1]
	rest := os.Args[idx+2:]
	code := 0
	switch mode {
	case "inspect":
		if len(rest) < 1 {
			code = 64
		} else if err := v02ContractWriteInspection(rest[0]); err != nil {
			code = 65
		}
	case "exit":
		if len(rest) < 1 {
			code = 66
		} else if n, err := strconv.Atoi(rest[0]); err != nil {
			code = 67
		} else {
			code = n
		}
	case "sleep":
		if len(rest) < 1 {
			code = 68
		} else {
			if err := os.WriteFile(rest[0], []byte("started"), 0o600); err != nil {
				code = 69
			} else {
				time.Sleep(30 * time.Second)
			}
		}
	case "spawn":
		code = v02ContractHelperSpawn(rest)
	case "sleep-child":
		time.Sleep(30 * time.Second)
	default:
		code = 200
	}
	os.Exit(code)
}

func v02ContractHelperSpawn(rest []string) int {
	if len(rest) < 2 {
		return 70
	}
	startedPath, pidPath := rest[0], rest[1]
	exe, err := os.Executable()
	if err != nil {
		return 71
	}
	child := exec.Command(exe, "-test.run=^TestV02ContractRunnerHelperProcess$", v02ContractHelperMarker, "sleep-child")
	child.Stdin = nil
	child.Stdout = nil
	child.Stderr = nil
	if err := child.Start(); err != nil {
		return 72
	}
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(child.Process.Pid)), 0o600); err != nil {
		_ = child.Process.Kill()
		return 73
	}
	if err := os.WriteFile(startedPath, []byte("started"), 0o600); err != nil {
		_ = child.Process.Kill()
		return 74
	}
	time.Sleep(30 * time.Second)
	_ = child.Process.Kill()
	return 0
}

func v02ContractWriteInspection(path string) error {
	report := v02ContractInspectReport{
		Env:  append([]string(nil), os.Environ()...),
		Pid:  os.Getpid(),
		Pgrp: syscall.Getpgrp(),
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	report.Cwd = cwd
	targets := make([]string, 3)
	for fd := 0; fd <= 2; fd++ {
		target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
		if err != nil {
			return err
		}
		targets[fd] = target
	}
	report.StdinTarget = targets[0]
	report.StdoutTarget = targets[1]
	report.StderrTarget = targets[2]

	filterFile := os.NewFile(SeccompFD, "seccomp-filter")
	if filterFile == nil {
		return errors.New("fd 3 is unavailable")
	}
	filterBytes, err := io.ReadAll(filterFile)
	if err != nil {
		return err
	}
	report.FD3Hex = hex.EncodeToString(filterBytes)

	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		n, err := strconv.Atoi(name)
		if err != nil {
			continue
		}
		target, err := os.Readlink("/proc/self/fd/" + name)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		if target == "/proc/self/fd" {
			continue
		}
		report.FDEntries = append(report.FDEntries, fmt.Sprintf("%d:%s", n, target))
	}
	sort.Strings(report.FDEntries)
	data, err := json.Marshal(report)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func v02ContractHelperExe(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable() error = %v", err)
	}
	return exe
}

func v02ContractHelperArgs(args ...string) []string {
	out := []string{"-test.run=^TestV02ContractRunnerHelperProcess$", v02ContractHelperMarker}
	return append(out, args...)
}

func v02ContractValidInvocation(t *testing.T, network bool) Invocation {
	t.Helper()
	args, err := SandboxArgs(v02ContractWorkDir, v02ContractOutDir, network)
	if err != nil {
		t.Fatalf("SandboxArgs() error = %v", err)
	}
	return Invocation{
		Binary:         BwrapPath,
		Args:           args,
		Env:            BuildEnv(),
		Dir:            "/",
		Backend:        BackendBwrap,
		NetworkEnabled: network,
		SeccompFD:      SeccompFD,
	}
}

func v02ContractCloneInvocation(inv Invocation) Invocation {
	inv.Args = append([]string(nil), inv.Args...)
	inv.Env = append([]string(nil), inv.Env...)
	return inv
}

func v02ContractReplaceToken(t *testing.T, args []string, old, replacement string) []string {
	t.Helper()
	out := append([]string(nil), args...)
	for i := range out {
		if out[i] == old {
			out[i] = replacement
			return out
		}
	}
	t.Fatalf("args %v do not contain token %q", args, old)
	return nil
}

func v02ContractRemoveFirstToken(t *testing.T, args []string, target string) []string {
	t.Helper()
	out := make([]string, 0, len(args))
	removed := false
	for _, arg := range args {
		if !removed && arg == target {
			removed = true
			continue
		}
		out = append(out, arg)
	}
	if !removed {
		t.Fatalf("args %v do not contain token %q", args, target)
	}
	return out
}

func v02ContractRemovePair(t *testing.T, args []string, flag string) []string {
	t.Helper()
	out := make([]string, 0, len(args))
	removed := false
	for i := 0; i < len(args); i++ {
		if !removed && args[i] == flag {
			if i+1 >= len(args) {
				t.Fatalf("flag %q has no value in %v", flag, args)
			}
			removed = true
			i++
			continue
		}
		out = append(out, args[i])
	}
	if !removed {
		t.Fatalf("args %v do not contain flag %q", args, flag)
	}
	return out
}

func v02ContractSetSeccompValue(t *testing.T, args []string, value string) []string {
	t.Helper()
	out := append([]string(nil), args...)
	for i := 0; i+1 < len(out); i++ {
		if out[i] == "--seccomp" {
			out[i+1] = value
			return out
		}
	}
	t.Fatalf("args %v do not contain --seccomp pair", args)
	return nil
}

func v02ContractReplaceAfterDashDash(t *testing.T, args []string, old, replacement string) []string {
	t.Helper()
	out := append([]string(nil), args...)
	for i := 0; i+1 < len(out); i++ {
		if out[i] == "--" {
			if out[i+1] != old {
				t.Fatalf("command after -- is %q, want %q", out[i+1], old)
			}
			out[i+1] = replacement
			return out
		}
	}
	t.Fatalf("args %v have no -- separator", args)
	return nil
}

func v02ContractReplaceBind(t *testing.T, args []string, oldSrc, oldDst, newSrc, newDst string) []string {
	t.Helper()
	out := append([]string(nil), args...)
	for i := 0; i+2 < len(out); i++ {
		if out[i] == "--bind" && out[i+1] == oldSrc && out[i+2] == oldDst {
			out[i+1] = newSrc
			out[i+2] = newDst
			return out
		}
	}
	t.Fatalf("args %v do not contain bind %q -> %q", args, oldSrc, oldDst)
	return nil
}

func v02ContractRequireTypedError(t *testing.T, err error, kind error, code, diagnostic string, exitCode int) *Error {
	t.Helper()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !errors.Is(err, kind) {
		t.Fatalf("error %v does not match kind %v", err, kind)
	}
	var typed *Error
	if !errors.As(err, &typed) {
		t.Fatalf("error %T is not *Error: %v", err, err)
	}
	if typed.Code != code {
		t.Errorf("Code = %q, want %q", typed.Code, code)
	}
	if diagnostic != "" && typed.Diagnostic != diagnostic {
		t.Errorf("Diagnostic = %q, want %q", typed.Diagnostic, diagnostic)
	}
	if typed.ExitCode() != exitCode {
		t.Errorf("ExitCode() = %d, want %d", typed.ExitCode(), exitCode)
	}
	return typed
}

type v02ContractTempRecord struct {
	name    string
	mode    fs.FileMode
	regular bool
	statErr error
}

func v02ContractCaptureTemp(r *BwrapRunner, rec *v02ContractTempRecord) {
	r.createTempFile = func() (*os.File, error) {
		f, err := createPrivateSeccompFilterFile()
		if err != nil {
			return nil, err
		}
		rec.name = f.Name()
		info, err := f.Stat()
		if err != nil {
			rec.statErr = err
			return f, nil
		}
		rec.mode = info.Mode()
		rec.regular = info.Mode().IsRegular()
		return f, nil
	}
}

func v02ContractAssertTempGone(t *testing.T, rec *v02ContractTempRecord) {
	t.Helper()
	if rec.name == "" {
		t.Fatal("no seccomp filter temp file was created")
	}
	if rec.statErr != nil {
		t.Fatalf("stat seccomp filter temp file: %v", rec.statErr)
	}
	if !rec.regular {
		t.Errorf("seccomp filter temp file mode %v is not regular", rec.mode)
	}
	perm := rec.mode.Perm()
	if perm&0o077 != 0 || perm&0o600 != 0o600 {
		t.Errorf("seccomp filter temp file mode = %o, want 0600", perm)
	}
	if _, err := os.Stat(rec.name); !os.IsNotExist(err) {
		t.Errorf("seccomp filter temp file %q still exists after RunInvocation (stat err=%v)", rec.name, err)
	}
}

func v02ContractWaitFile(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", path)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func v02ContractProcessTerminated(pid int) bool {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		if os.IsNotExist(err) || errors.Is(err, syscall.ESRCH) {
			return true
		}
		return false
	}
	idx := strings.LastIndexByte(string(data), ')')
	if idx < 0 || idx+2 >= len(data) {
		return false
	}
	fields := strings.Fields(string(data[idx+1:]))
	if len(fields) == 0 {
		return false
	}
	return fields[0] == "Z" || fields[0] == "X"
}

func v02ContractAssertProcessGone(t *testing.T, pidPath string) {
	t.Helper()
	body, err := os.ReadFile(pidPath)
	if err != nil {
		t.Fatalf("read child pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(body)))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid child pid %q: %v", string(body), err)
	}
	t.Cleanup(func() {
		if !v02ContractProcessTerminated(pid) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	deadline := time.Now().Add(2 * time.Second)
	for {
		if v02ContractProcessTerminated(pid) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("grandchild process %d survived process-group cleanup", pid)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func v02ContractAssertInvocationRejected(t *testing.T, inv Invocation) {
	t.Helper()
	hookCalled := false
	r := NewBwrapRunner()
	r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
		hookCalled = true
		return nil, errors.New("validation failed to reject invocation")
	}
	res, err := r.RunInvocation(context.Background(), inv)
	if hookCalled {
		t.Error("command hook ran; runner accepted an invalid invocation")
	}
	if res != (BuildResult{}) {
		t.Errorf("result = %+v, want zero BuildResult", res)
	}
	v02ContractRequireTypedError(t, err, ErrInvalidRequest, "policy.refused", "policy.refused", 5)
}

func TestV02ContractRunnerInvocationRejections(t *testing.T) {
	baseNoNet := v02ContractValidInvocation(t, false)
	baseNet := v02ContractValidInvocation(t, true)

	t.Run("field rejections", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(t *testing.T, inv Invocation) Invocation
		}{
			{"binary relative", func(_ *testing.T, inv Invocation) Invocation { inv.Binary = "bwrap"; return inv }},
			{"binary other path", func(_ *testing.T, inv Invocation) Invocation { inv.Binary = "/usr/local/bin/bwrap"; return inv }},
			{"seccomp fd zero", func(_ *testing.T, inv Invocation) Invocation { inv.SeccompFD = 0; return inv }},
			{"seccomp fd two", func(_ *testing.T, inv Invocation) Invocation { inv.SeccompFD = 2; return inv }},
			{"seccomp fd four", func(_ *testing.T, inv Invocation) Invocation { inv.SeccompFD = 4; return inv }},
			{"seccomp fd negative", func(_ *testing.T, inv Invocation) Invocation { inv.SeccompFD = -1; return inv }},
			{"dir empty", func(_ *testing.T, inv Invocation) Invocation { inv.Dir = ""; return inv }},
			{"dir work", func(_ *testing.T, inv Invocation) Invocation { inv.Dir = SandboxWorkDir; return inv }},
			{"dir unclean slash", func(_ *testing.T, inv Invocation) Invocation { inv.Dir = "//"; return inv }},
			{"env nil", func(_ *testing.T, inv Invocation) Invocation { inv.Env = nil; return inv }},
			{"env empty", func(_ *testing.T, inv Invocation) Invocation { inv.Env = []string{}; return inv }},
			{"env missing entry", func(_ *testing.T, inv Invocation) Invocation {
				inv = v02ContractCloneInvocation(inv)
				inv.Env = inv.Env[:len(inv.Env)-1]
				return inv
			}},
			{"env extra entry", func(_ *testing.T, inv Invocation) Invocation {
				inv = v02ContractCloneInvocation(inv)
				inv.Env = append(inv.Env, "USER=root")
				return inv
			}},
			{"env duplicate replacement", func(_ *testing.T, inv Invocation) Invocation {
				inv = v02ContractCloneInvocation(inv)
				inv.Env[0] = inv.Env[1]
				return inv
			}},
			{"env reversed", func(_ *testing.T, inv Invocation) Invocation {
				inv = v02ContractCloneInvocation(inv)
				for i, j := 0, len(inv.Env)-1; i < j; i, j = i+1, j-1 {
					inv.Env[i], inv.Env[j] = inv.Env[j], inv.Env[i]
				}
				return inv
			}},
			{"env canary modified", func(_ *testing.T, inv Invocation) Invocation {
				inv = v02ContractCloneInvocation(inv)
				inv.Env[len(inv.Env)-1] = "MAKEPKG_CONF=/tmp/evil.conf"
				return inv
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				v02ContractAssertInvocationRejected(t, tc.mutate(t, v02ContractCloneInvocation(baseNoNet)))
			})
		}
	})

	t.Run("argument rejections", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(t *testing.T, inv Invocation) Invocation
		}{
			{"nil args", func(_ *testing.T, inv Invocation) Invocation { inv.Args = nil; return inv }},
			{"empty args", func(_ *testing.T, inv Invocation) Invocation { inv.Args = []string{}; return inv }},
			{"empty argument", func(_ *testing.T, inv Invocation) Invocation {
				inv.Args = append(inv.Args, "")
				return inv
			}},
			{"NUL argument", func(_ *testing.T, inv Invocation) Invocation {
				inv.Args = append(inv.Args, "bad\x00arg")
				return inv
			}},
			{"seccomp pair missing", func(t *testing.T, inv Invocation) Invocation {
				inv.Args = v02ContractRemovePair(t, inv.Args, "--seccomp")
				return inv
			}},
			{"seccomp pair duplicated", func(_ *testing.T, inv Invocation) Invocation {
				inv.Args = append(inv.Args, "--seccomp", "3")
				return inv
			}},
			{"seccomp adjacent duplicate", func(t *testing.T, inv Invocation) Invocation {
				inv.Args = v02ContractRemovePair(t, inv.Args, "--seccomp")
				inv.Args = append(inv.Args, "--seccomp", "--seccomp", "3")
				return inv
			}},
			{"seccomp missing value", func(t *testing.T, inv Invocation) Invocation {
				inv.Args = v02ContractRemovePair(t, inv.Args, "--seccomp")
				inv.Args = append(inv.Args, "--seccomp")
				return inv
			}},
			{"seccomp inline value", func(t *testing.T, inv Invocation) Invocation {
				inv.Args = v02ContractRemovePair(t, inv.Args, "--seccomp")
				inv.Args = append(inv.Args, "--seccomp=3")
				return inv
			}},
			{"seccomp value four", func(t *testing.T, inv Invocation) Invocation {
				inv.Args = v02ContractSetSeccompValue(t, inv.Args, "4")
				return inv
			}},
			{"seccomp value padded", func(t *testing.T, inv Invocation) Invocation {
				inv.Args = v02ContractSetSeccompValue(t, inv.Args, "03")
				return inv
			}},
			{"unshare-net missing", func(t *testing.T, inv Invocation) Invocation {
				inv.Args = v02ContractRemoveFirstToken(t, inv.Args, "--unshare-net")
				return inv
			}},
			{"unshare-net duplicated", func(_ *testing.T, inv Invocation) Invocation {
				inv.Args = append(inv.Args, "--unshare-net")
				return inv
			}},
			{"network enabled with unshare-net", func(t *testing.T, inv Invocation) Invocation {
				inv = v02ContractCloneInvocation(baseNet)
				inv.Args = append(inv.Args, "--unshare-net")
				return inv
			}},
			{"flag mismatch disabled args enabled field", func(_ *testing.T, inv Invocation) Invocation {
				inv.NetworkEnabled = true
				return inv
			}},
			{"flag mismatch enabled args disabled field", func(_ *testing.T, inv Invocation) Invocation {
				inv = v02ContractCloneInvocation(baseNet)
				inv.NetworkEnabled = false
				return inv
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				v02ContractAssertInvocationRejected(t, tc.mutate(t, v02ContractCloneInvocation(baseNoNet)))
			})
		}
	})

	t.Run("nil context", func(t *testing.T) {
		hookCalled := false
		r := NewBwrapRunner()
		r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
			hookCalled = true
			return nil, errors.New("hook must not run")
		}
		res, err := r.RunInvocation(nil, v02ContractCloneInvocation(baseNoNet))
		if hookCalled {
			t.Error("command hook ran for nil context")
		}
		if res != (BuildResult{}) {
			t.Errorf("result = %+v, want zero", res)
		}
		v02ContractRequireTypedError(t, err, ErrInvalidRequest, "policy.refused", "policy.refused", 5)
	})

	t.Run("nil runner receiver", func(t *testing.T) {
		var r *BwrapRunner
		res, err := r.RunInvocation(context.Background(), v02ContractCloneInvocation(baseNoNet))
		if res != (BuildResult{}) {
			t.Errorf("result = %+v, want zero", res)
		}
		v02ContractRequireTypedError(t, err, ErrInvalidRequest, "policy.refused", "policy.refused", 5)
	})
}

func TestV02ContractRunnerRejectsMalformedFixedArgs(t *testing.T) {
	base := v02ContractValidInvocation(t, false)
	cases := []struct {
		name   string
		mutate func(t *testing.T, args []string) []string
	}{
		{
			name: "overlay rootfs path changed",
			mutate: func(t *testing.T, args []string) []string {
				return v02ContractReplaceToken(t, args, RootfsTemplatePath, "/tmp/pscku-v02-evil-rootfs")
			},
		},
		{
			name: "overlay-src pair removed",
			mutate: func(t *testing.T, args []string) []string {
				return v02ContractRemovePair(t, args, "--overlay-src")
			},
		},
		{
			name: "command changed to shell",
			mutate: func(t *testing.T, args []string) []string {
				return v02ContractReplaceAfterDashDash(t, args, MakepkgPath, "/bin/sh")
			},
		},
		{
			name: "command path made relative",
			mutate: func(t *testing.T, args []string) []string {
				return v02ContractReplaceAfterDashDash(t, args, MakepkgPath, "makepkg")
			},
		},
		{
			name: "command separator removed",
			mutate: func(t *testing.T, args []string) []string {
				return v02ContractRemoveFirstToken(t, args, "--")
			},
		},
		{
			name: "forbidden install flag appended",
			mutate: func(_ *testing.T, args []string) []string {
				return append(append([]string(nil), args...), "--install")
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := v02ContractCloneInvocation(base)
			inv.Args = tc.mutate(t, inv.Args)
			v02ContractAssertInvocationRejected(t, inv)
		})
	}
}

func TestV02ContractRunnerRejectsPolicyFlagsHiddenAsValues(t *testing.T) {
	base := v02ContractValidInvocation(t, false)

	t.Run("unshare-net hidden as hostname value", func(t *testing.T) {
		inv := v02ContractCloneInvocation(base)
		args := v02ContractRemoveFirstToken(t, inv.Args, "--unshare-net")
		args = v02ContractReplaceToken(t, args, SandboxHostname, "--unshare-net")
		inv.Args = args
		v02ContractAssertInvocationRejected(t, inv)
	})

	t.Run("seccomp pair hidden as bind operands", func(t *testing.T) {
		inv := v02ContractCloneInvocation(base)
		args := v02ContractRemovePair(t, inv.Args, "--seccomp")
		args = v02ContractReplaceBind(
			t, args,
			v02ContractWorkDir, SandboxWorkDir,
			"--seccomp", strconv.Itoa(SeccompFD),
		)
		inv.Args = args
		v02ContractAssertInvocationRejected(t, inv)
	})
}

func TestV02ContractRunnerExactInvocationContract(t *testing.T) {
	reportDir := t.TempDir()
	tempBase := t.TempDir()
	t.Setenv("TMPDIR", tempBase)
	reportPath := filepath.Join(reportDir, "inspect.json")

	sentinel, err := os.CreateTemp(reportDir, "sentinel-*")
	if err != nil {
		t.Fatalf("create sentinel: %v", err)
	}
	defer sentinel.Close()

	rec := &v02ContractTempRecord{}
	r := NewBwrapRunner()
	v02ContractCaptureTemp(r, rec)

	exe := v02ContractHelperExe(t)
	r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
		cmd := exec.Command(exe, v02ContractHelperArgs("inspect", reportPath)...)
		// The runner must overwrite all of these fields.
		cmd.Dir = "/tmp"
		cmd.Env = []string{"UNEXPECTED=1"}
		cmd.Stdin = sentinel
		cmd.Stdout = sentinel
		cmd.Stderr = sentinel
		cmd.ExtraFiles = []*os.File{sentinel}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: false}
		cmd.WaitDelay = time.Millisecond
		return cmd, nil
	}

	res, err := r.RunInvocation(context.Background(), v02ContractValidInvocation(t, false))
	if err != nil {
		body, _ := os.ReadFile(reportPath)
		t.Fatalf("RunInvocation() error = %v (inspect report %s)", err, body)
	}
	if res.ExitCode != 0 || res.TimedOut || res.Duration <= 0 {
		t.Fatalf("result = %+v, want ExitCode 0, TimedOut false, positive Duration", res)
	}

	body, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("read inspection report: %v", err)
	}
	var report v02ContractInspectReport
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatalf("decode inspection report %q: %v", body, err)
	}
	if report.Cwd != "/" {
		t.Errorf("child cwd = %q, want /", report.Cwd)
	}

	gotEnv := append([]string(nil), report.Env...)
	wantEnv := BuildEnv()
	sort.Strings(gotEnv)
	sort.Strings(wantEnv)
	if !reflect.DeepEqual(gotEnv, wantEnv) {
		t.Errorf("child env = %#v, want exact %#v", gotEnv, wantEnv)
	}

	if report.StdinTarget != "/dev/null" || report.StdoutTarget != "/dev/null" || report.StderrTarget != "/dev/null" {
		t.Errorf("stdio targets = stdin %q stdout %q stderr %q, want all /dev/null",
			report.StdinTarget, report.StdoutTarget, report.StderrTarget)
	}
	if report.Pid <= 0 || report.Pgrp != report.Pid {
		t.Errorf("child pid=%d pgrp=%d, want process group id equal to pid", report.Pid, report.Pgrp)
	}

	wantFilter, err := BuildSeccompFilter(nativeSeccompArch())
	if err != nil {
		t.Fatalf("BuildSeccompFilter(%q) error = %v", nativeSeccompArch(), err)
	}
	if got := report.FD3Hex; got != hex.EncodeToString(wantFilter) {
		t.Errorf("fd 3 filter bytes mismatch: got %d bytes sha256 %s, want %d bytes sha256 %s",
			len(got)/2, v02ContractHexSHA(got), len(wantFilter), v02ContractHexSHA(hex.EncodeToString(wantFilter)))
	}

	wantEntries := []string{
		"0:/dev/null",
		"1:/dev/null",
		"2:/dev/null",
		"3:" + rec.name,
	}
	sort.Strings(wantEntries)
	if !reflect.DeepEqual(report.FDEntries, wantEntries) {
		t.Errorf("child fd table = %#v, want only %#v", report.FDEntries, wantEntries)
	}
	if filepath.Dir(rec.name) != tempBase {
		t.Errorf("filter temp dir = %q, want private test TMPDIR %q", filepath.Dir(rec.name), tempBase)
	}
	v02ContractAssertTempGone(t, rec)
}

func v02ContractHexSHA(hexBytes string) string {
	raw, err := hex.DecodeString(hexBytes)
	if err != nil {
		return "invalid-hex"
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestV02ContractRunnerTempCleanupAndOutcomes(t *testing.T) {
	exe := v02ContractHelperExe(t)

	t.Run("start failure removes filter", func(t *testing.T) {
		tempBase := t.TempDir()
		t.Setenv("TMPDIR", tempBase)
		rec := &v02ContractTempRecord{}
		r := NewBwrapRunner()
		v02ContractCaptureTemp(r, rec)
		missing := filepath.Join(t.TempDir(), "missing-helper")
		r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
			return exec.Command(missing), nil
		}
		res, err := r.RunInvocation(context.Background(), v02ContractValidInvocation(t, false))
		if res != (BuildResult{}) {
			t.Errorf("result = %+v, want zero", res)
		}
		v02ContractRequireTypedError(t, err, ErrSandboxUnavailable, "sandbox.unavailable", "build.sandbox_unavailable", 3)
		v02ContractAssertTempGone(t, rec)
	})

	t.Run("write failure removes filter", func(t *testing.T) {
		tempBase := t.TempDir()
		t.Setenv("TMPDIR", tempBase)
		rec := &v02ContractTempRecord{}
		r := NewBwrapRunner()
		r.createTempFile = func() (*os.File, error) {
			f, err := os.CreateTemp(tempBase, "pscku-seccomp-writefail-*")
			if err != nil {
				return nil, err
			}
			rec.name = f.Name()
			info, statErr := f.Stat()
			if statErr != nil {
				rec.statErr = statErr
			} else {
				rec.mode = info.Mode()
				rec.regular = info.Mode().IsRegular()
			}
			if err := f.Close(); err != nil {
				return nil, err
			}
			return f, nil
		}
		hookCalled := false
		r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
			hookCalled = true
			return nil, errors.New("hook must not run after write failure")
		}
		res, err := r.RunInvocation(context.Background(), v02ContractValidInvocation(t, false))
		if hookCalled {
			t.Error("command hook ran after filter write failure")
		}
		if res != (BuildResult{}) {
			t.Errorf("result = %+v, want zero", res)
		}
		v02ContractRequireTypedError(t, err, ErrSandboxUnavailable, "sandbox.unavailable", "build.sandbox_unavailable", 3)
		v02ContractAssertTempGone(t, rec)
	})

	t.Run("nil command hook result removes filter", func(t *testing.T) {
		tempBase := t.TempDir()
		t.Setenv("TMPDIR", tempBase)
		rec := &v02ContractTempRecord{}
		r := NewBwrapRunner()
		v02ContractCaptureTemp(r, rec)
		hookCalled := false
		r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
			hookCalled = true
			return nil, nil
		}
		res, err := r.RunInvocation(context.Background(), v02ContractValidInvocation(t, false))
		if !hookCalled {
			t.Error("command hook was not called")
		}
		if res != (BuildResult{}) {
			t.Errorf("result = %+v, want zero", res)
		}
		v02ContractRequireTypedError(t, err, ErrSandboxUnavailable, "sandbox.unavailable", "build.sandbox_unavailable", 3)
		v02ContractAssertTempGone(t, rec)
	})

	t.Run("nonzero exit removes filter and classifies", func(t *testing.T) {
		tempBase := t.TempDir()
		t.Setenv("TMPDIR", tempBase)
		rec := &v02ContractTempRecord{}
		r := NewBwrapRunner()
		v02ContractCaptureTemp(r, rec)
		r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
			return exec.Command(exe, v02ContractHelperArgs("exit", "13")...), nil
		}
		res, err := r.RunInvocation(context.Background(), v02ContractValidInvocation(t, false))
		if res.ExitCode != 13 || res.TimedOut || res.Duration <= 0 {
			t.Errorf("result = %+v, want ExitCode 13, TimedOut false, positive Duration", res)
		}
		typed := v02ContractRequireTypedError(t, err, ErrBuildFailed, "build.failed", "build.failed", 1)
		if got := typed.Details["exit_code"]; got != "13" {
			t.Errorf("Details[exit_code] = %q, want 13", got)
		}
		v02ContractAssertTempGone(t, rec)
	})

	t.Run("timeout kills process group and removes filter", func(t *testing.T) {
		tempBase := t.TempDir()
		t.Setenv("TMPDIR", tempBase)
		startedPath := filepath.Join(t.TempDir(), "started")
		pidPath := filepath.Join(t.TempDir(), "child.pid")
		rec := &v02ContractTempRecord{}
		r := NewBwrapRunner()
		v02ContractCaptureTemp(r, rec)
		r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
			return exec.Command(exe, v02ContractHelperArgs("spawn", startedPath, pidPath)...), nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		start := time.Now()
		res, err := r.RunInvocation(ctx, v02ContractValidInvocation(t, false))
		elapsed := time.Since(start)
		if elapsed > 4*time.Second {
			t.Errorf("timeout returned after %v, want prompt SIGKILL", elapsed)
		}
		if _, statErr := os.Stat(startedPath); statErr != nil {
			t.Fatalf("helper did not start before timeout: %v", statErr)
		}
		if !res.TimedOut || res.Duration <= 0 || res.ExitCode == 0 {
			t.Errorf("result = %+v, want TimedOut true, positive Duration, nonzero/signal ExitCode", res)
		}
		typed := v02ContractRequireTypedError(t, err, ErrBuildFailed, "build.failed", "build.timeout", 1)
		if got := typed.Details["reason"]; got != "timeout" {
			t.Errorf("Details[reason] = %q, want timeout", got)
		}
		v02ContractAssertTempGone(t, rec)
		v02ContractAssertProcessGone(t, pidPath)
	})

	t.Run("cancellation kills process group and removes filter", func(t *testing.T) {
		tempBase := t.TempDir()
		t.Setenv("TMPDIR", tempBase)
		startedPath := filepath.Join(t.TempDir(), "started")
		pidPath := filepath.Join(t.TempDir(), "child.pid")
		rec := &v02ContractTempRecord{}
		r := NewBwrapRunner()
		v02ContractCaptureTemp(r, rec)
		r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
			return exec.Command(exe, v02ContractHelperArgs("spawn", startedPath, pidPath)...), nil
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		type v02ContractOutcome struct {
			res BuildResult
			err error
		}
		done := make(chan v02ContractOutcome, 1)
		go func() {
			res, err := r.RunInvocation(ctx, v02ContractValidInvocation(t, false))
			done <- v02ContractOutcome{res: res, err: err}
		}()
		v02ContractWaitFile(t, startedPath, 5*time.Second)
		cancel()
		var out v02ContractOutcome
		select {
		case out = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("RunInvocation did not return after cancellation")
		}
		if out.res.TimedOut || out.res.Duration <= 0 || out.res.ExitCode == 0 {
			t.Errorf("result = %+v, want TimedOut false, positive Duration, nonzero/signal ExitCode", out.res)
		}
		v02ContractRequireTypedError(t, out.err, ErrCanceled, "cancelled", "cancelled", 5)
		v02ContractAssertTempGone(t, rec)
		v02ContractAssertProcessGone(t, pidPath)
	})

	t.Run("prestart expired deadline classified as timeout", func(t *testing.T) {
		rec := &v02ContractTempRecord{}
		r := NewBwrapRunner()
		v02ContractCaptureTemp(r, rec)
		hookCalled := false
		tempCalled := false
		r.createTempFile = func() (*os.File, error) {
			tempCalled = true
			return nil, errors.New("must not create temp file")
		}
		r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
			hookCalled = true
			return nil, errors.New("must not run")
		}
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		res, err := r.RunInvocation(ctx, v02ContractValidInvocation(t, false))
		if hookCalled || tempCalled {
			t.Errorf("setup ran with expired context: hook=%v temp=%v", hookCalled, tempCalled)
		}
		if !res.TimedOut {
			t.Errorf("result = %+v, want TimedOut true", res)
		}
		typed := v02ContractRequireTypedError(t, err, ErrBuildFailed, "build.failed", "build.timeout", 1)
		if got := typed.Details["reason"]; got != "timeout" {
			t.Errorf("Details[reason] = %q, want timeout", got)
		}
	})

	t.Run("cancellation during filter creation stops before hook", func(t *testing.T) {
		tempBase := t.TempDir()
		t.Setenv("TMPDIR", tempBase)
		rec := &v02ContractTempRecord{}
		r := NewBwrapRunner()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r.createTempFile = func() (*os.File, error) {
			f, err := createPrivateSeccompFilterFile()
			if err != nil {
				return nil, err
			}
			rec.name = f.Name()
			info, statErr := f.Stat()
			if statErr != nil {
				rec.statErr = statErr
			} else {
				rec.mode = info.Mode()
				rec.regular = info.Mode().IsRegular()
			}
			cancel()
			return f, nil
		}
		hookCalled := false
		r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
			hookCalled = true
			return nil, errors.New("hook must not run")
		}
		res, err := r.RunInvocation(ctx, v02ContractValidInvocation(t, false))
		if hookCalled {
			t.Error("command hook ran after cancellation during filter creation")
		}
		if res != (BuildResult{}) {
			t.Errorf("result = %+v, want zero", res)
		}
		v02ContractRequireTypedError(t, err, ErrCanceled, "cancelled", "cancelled", 5)
		v02ContractAssertTempGone(t, rec)
	})

	t.Run("deadline during filter creation classified as timeout", func(t *testing.T) {
		tempBase := t.TempDir()
		t.Setenv("TMPDIR", tempBase)
		rec := &v02ContractTempRecord{}
		r := NewBwrapRunner()
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		r.createTempFile = func() (*os.File, error) {
			time.Sleep(120 * time.Millisecond)
			f, err := createPrivateSeccompFilterFile()
			if err != nil {
				return nil, err
			}
			rec.name = f.Name()
			info, statErr := f.Stat()
			if statErr != nil {
				rec.statErr = statErr
			} else {
				rec.mode = info.Mode()
				rec.regular = info.Mode().IsRegular()
			}
			return f, nil
		}
		hookCalled := false
		r.commandHook = func(context.Context, Invocation) (*exec.Cmd, error) {
			hookCalled = true
			return nil, errors.New("hook must not run")
		}
		res, err := r.RunInvocation(ctx, v02ContractValidInvocation(t, false))
		if hookCalled {
			t.Error("command hook ran after deadline during filter creation")
		}
		if !res.TimedOut {
			t.Errorf("result = %+v, want TimedOut true", res)
		}
		typed := v02ContractRequireTypedError(t, err, ErrBuildFailed, "build.failed", "build.timeout", 1)
		if got := typed.Details["reason"]; got != "timeout" {
			t.Errorf("Details[reason] = %q, want timeout", got)
		}
		v02ContractAssertTempGone(t, rec)
	})
}

func v02ContractDecodeInsns(t *testing.T, raw []byte) []seccompInsn {
	t.Helper()
	if len(raw) == 0 || len(raw)%seccompInsnSize != 0 {
		t.Fatalf("filter byte length %d is not a positive multiple of %d", len(raw), seccompInsnSize)
	}
	out := make([]seccompInsn, len(raw)/seccompInsnSize)
	for i := range out {
		off := i * seccompInsnSize
		out[i] = seccompInsn{
			code: binary.LittleEndian.Uint16(raw[off : off+2]),
			jt:   raw[off+2],
			jf:   raw[off+3],
			k:    binary.LittleEndian.Uint32(raw[off+4 : off+8]),
		}
	}
	return out
}

func v02ContractRunFilter(raw []byte, arch, nr uint32) (uint32, error) {
	if len(raw) == 0 || len(raw)%seccompInsnSize != 0 {
		return 0, fmt.Errorf("invalid raw filter length %d", len(raw))
	}
	insns := make([]seccompInsn, len(raw)/seccompInsnSize)
	for i := range insns {
		off := i * seccompInsnSize
		insns[i] = seccompInsn{
			code: binary.LittleEndian.Uint16(raw[off : off+2]),
			jt:   raw[off+2],
			jf:   raw[off+3],
			k:    binary.LittleEndian.Uint32(raw[off+4 : off+8]),
		}
	}
	var a uint32
	pc := 0
	for steps := 0; steps <= len(insns)+1; steps++ {
		if pc < 0 || pc >= len(insns) {
			return 0, fmt.Errorf("program counter %d out of range (len %d)", pc, len(insns))
		}
		ins := insns[pc]
		switch ins.code {
		case bpfOpLoadWordAbs:
			switch ins.k {
			case seccompDataNrOffset:
				a = nr
			case seccompDataArchOff:
				a = arch
			default:
				return 0, fmt.Errorf("unexpected load offset %d", ins.k)
			}
			pc++
		case bpfOpJumpEq:
			if a == ins.k {
				pc += 1 + int(ins.jt)
			} else {
				pc += 1 + int(ins.jf)
			}
		case bpfOpJumpGe:
			if a >= ins.k {
				pc += 1 + int(ins.jt)
			} else {
				pc += 1 + int(ins.jf)
			}
		case bpfOpRet:
			return ins.k, nil
		default:
			return 0, fmt.Errorf("unexpected instruction code 0x%x at pc %d", ins.code, pc)
		}
	}
	return 0, errors.New("filter did not return")
}

func TestV02ContractSeccompGoldenSemantics(t *testing.T) {
	const errnoEPERM = seccompRetErrno | seccompErrnoEPERM
	amd64Denied := map[string]uint32{
		"ptrace":            101,
		"pivot_root":        155,
		"mount":             165,
		"umount2":           166,
		"swapon":            167,
		"swapoff":           168,
		"reboot":            169,
		"sethostname":       170,
		"setdomainname":     171,
		"init_module":       175,
		"delete_module":     176,
		"kexec_load":        246,
		"add_key":           248,
		"request_key":       249,
		"keyctl":            250,
		"unshare":           272,
		"perf_event_open":   298,
		"name_to_handle_at": 303,
		"open_by_handle_at": 304,
		"setns":             308,
		"process_vm_readv":  310,
		"process_vm_writev": 311,
		"kcmp":              312,
		"finit_module":      313,
		"kexec_file_load":   320,
		"bpf":               321,
		"userfaultfd":       323,
		"io_uring_setup":    425,
		"io_uring_enter":    426,
		"io_uring_register": 427,
	}
	arm64Denied := map[string]uint32{
		"umount2":           39,
		"mount":             40,
		"pivot_root":        41,
		"unshare":           97,
		"kexec_load":        104,
		"init_module":       105,
		"delete_module":     106,
		"ptrace":            117,
		"reboot":            142,
		"sethostname":       161,
		"setdomainname":     162,
		"add_key":           217,
		"request_key":       218,
		"keyctl":            219,
		"swapon":            224,
		"swapoff":           225,
		"perf_event_open":   241,
		"name_to_handle_at": 264,
		"open_by_handle_at": 265,
		"setns":             268,
		"process_vm_readv":  270,
		"process_vm_writev": 271,
		"kcmp":              272,
		"finit_module":      273,
		"bpf":               280,
		"userfaultfd":       282,
		"kexec_file_load":   294,
		"io_uring_setup":    425,
		"io_uring_enter":    426,
		"io_uring_register": 427,
	}
	cases := []struct {
		arch      string
		auditArch uint32
		otherArch uint32
		rejectX32 bool
		deniedNrs map[string]uint32
	}{
		{arch: "amd64", auditArch: v02ContractAuditArchX86, otherArch: v02ContractAuditArchArm, rejectX32: true, deniedNrs: amd64Denied},
		{arch: "arm64", auditArch: v02ContractAuditArchArm, otherArch: v02ContractAuditArchX86, rejectX32: false, deniedNrs: arm64Denied},
	}
	for _, tc := range cases {
		t.Run(tc.arch, func(t *testing.T) {
			raw, err := BuildSeccompFilter(tc.arch)
			if err != nil {
				t.Fatalf("BuildSeccompFilter(%q) error = %v", tc.arch, err)
			}
			if len(raw) == 0 || len(raw)%seccompInsnSize != 0 {
				t.Fatalf("filter byte length %d is not a positive multiple of 8", len(raw))
			}
			again, err := BuildSeccompFilter(tc.arch)
			if err != nil {
				t.Fatalf("second BuildSeccompFilter(%q) error = %v", tc.arch, err)
			}
			if string(raw) != string(again) {
				t.Fatalf("BuildSeccompFilter(%q) is not deterministic", tc.arch)
			}
			insns := v02ContractDecodeInsns(t, raw)
			if len(insns) > seccompMaxInsns {
				t.Fatalf("instruction count %d exceeds %d", len(insns), seccompMaxInsns)
			}
			if insns[0].code != bpfOpLoadWordAbs || insns[0].k != seccompDataArchOff {
				t.Fatalf("insns[0] = %+v, want load abs arch offset 4", insns[0])
			}
			if insns[1].code != bpfOpJumpEq || insns[1].jt != 1 || insns[1].jf != 0 {
				t.Fatalf("insns[1] = %+v, want JEQ with jt=1 jf=0", insns[1])
			}
			if insns[1].k != tc.auditArch {
				t.Fatalf("arch check constant = 0x%08x, want Linux AUDIT_ARCH for %s = 0x%08x", insns[1].k, tc.arch, tc.auditArch)
			}
			if insns[2].code != bpfOpRet || insns[2].k != seccompRetKillProcess {
				t.Fatalf("insns[2] = %+v, want RET KILL_PROCESS on arch mismatch", insns[2])
			}
			if insns[3].code != bpfOpLoadWordAbs || insns[3].k != seccompDataNrOffset {
				t.Fatalf("insns[3] = %+v, want load abs nr offset 0", insns[3])
			}
			denyStart := 4
			killIdx := len(insns) - 1
			if tc.rejectX32 {
				if insns[4].code != bpfOpJumpGe || insns[4].k != seccompX32SyscallBit {
					t.Fatalf("insns[4] = %+v, want JGE x32 bit 0x40000000", insns[4])
				}
				if target := 4 + 1 + int(insns[4].jt); target != killIdx {
					t.Fatalf("x32 jump target = %d, want KILL_PROCESS index %d", target, killIdx)
				}
				denyStart = 5
			}
			if len(insns) != denyStart+len(tc.deniedNrs)+3 {
				t.Fatalf("instruction count = %d, want %d (denyStart=%d deny=%d)", len(insns), denyStart+len(tc.deniedNrs)+3, denyStart, len(tc.deniedNrs))
			}
			allowIdx := denyStart + len(tc.deniedNrs)
			errnoIdx := allowIdx + 1
			if insns[allowIdx].code != bpfOpRet || insns[allowIdx].k != seccompRetAllow {
				t.Fatalf("allow instruction = %+v, want RET ALLOW", insns[allowIdx])
			}
			if insns[errnoIdx].code != bpfOpRet || insns[errnoIdx].k != errnoEPERM {
				t.Fatalf("deny instruction = %+v, want RET ERRNO|EPERM", insns[errnoIdx])
			}
			if insns[killIdx].code != bpfOpRet || insns[killIdx].k != seccompRetKillProcess {
				t.Fatalf("kill instruction = %+v, want RET KILL_PROCESS", insns[killIdx])
			}

			seen := make(map[uint32]string, len(tc.deniedNrs))
			for i := denyStart; i < allowIdx; i++ {
				ins := insns[i]
				if ins.code != bpfOpJumpEq {
					t.Fatalf("deny insns[%d] = %+v, want JEQ", i, ins)
				}
				if target := i + 1 + int(ins.jt); target != errnoIdx {
					t.Errorf("deny insns[%d] (nr %d) jump target = %d, want errno index %d", i, ins.k, target, errnoIdx)
				}
				if ins.jf != 0 {
					t.Errorf("deny insns[%d] jf = %d, want 0", i, ins.jf)
				}
				if _, ok := seen[ins.k]; ok {
					t.Errorf("duplicate deny syscall number %d", ins.k)
				}
				seen[ins.k] = ""
			}
			for name, nr := range tc.deniedNrs {
				if _, ok := seen[nr]; !ok {
					t.Errorf("%s deny table missing %s (%d)", tc.arch, name, nr)
				}
			}
			if len(seen) != len(tc.deniedNrs) {
				t.Errorf("%s deny count = %d, want %d", tc.arch, len(seen), len(tc.deniedNrs))
			}
			for i, ins := range insns {
				switch ins.code {
				case bpfOpLoadWordAbs, bpfOpRet:
				case bpfOpJumpEq, bpfOpJumpGe:
					if target := i + 1 + int(ins.jt); target < 0 || target >= len(insns) {
						t.Errorf("insns[%d] jt target %d out of range", i, target)
					}
					if target := i + 1 + int(ins.jf); target < 0 || target >= len(insns) {
						t.Errorf("insns[%d] jf target %d out of range", i, target)
					}
				default:
					t.Errorf("unexpected opcode 0x%x at insns[%d]", ins.code, i)
				}
			}

			if ret, err := v02ContractRunFilter(raw, tc.otherArch, 0); err != nil || ret != seccompRetKillProcess {
				t.Errorf("wrong audit arch action = (0x%x, %v), want KILL_PROCESS", ret, err)
			}
			for _, nr := range []uint32{0, 1, 63, 64, 9999} {
				if ret, err := v02ContractRunFilter(raw, tc.auditArch, nr); err != nil || ret != seccompRetAllow {
					t.Errorf("allowed nr %d action = (0x%x, %v), want ALLOW", nr, ret, err)
				}
			}
			for name, nr := range tc.deniedNrs {
				if ret, err := v02ContractRunFilter(raw, tc.auditArch, nr); err != nil || ret != errnoEPERM {
					t.Errorf("denied syscall %s (%d) action = (0x%x, %v), want ERRNO|EPERM", name, nr, ret, err)
				}
			}
			if tc.rejectX32 {
				for _, nr := range []uint32{seccompX32SyscallBit, seccompX32SyscallBit | 1, 0x7fffffff, 0xffffffff} {
					if ret, err := v02ContractRunFilter(raw, tc.auditArch, nr); err != nil || ret != seccompRetKillProcess {
						t.Errorf("x32 nr 0x%x action = (0x%x, %v), want KILL_PROCESS", nr, ret, err)
					}
				}
			} else {
				if ret, err := v02ContractRunFilter(raw, tc.auditArch, seccompX32SyscallBit); err != nil || ret != seccompRetAllow {
					t.Errorf("non-x32 arch nr 0x%x action = (0x%x, %v), want ALLOW", seccompX32SyscallBit, ret, err)
				}
			}
		})
	}
}

func TestV02ContractSeccompUnsupportedArchAndBounds(t *testing.T) {
	unsupported := []string{
		"",
		"386",
		"x86_64",
		"aarch64",
		"riscv64",
		"arm",
		"AMD64",
		"amd64 ",
		"amd64\n",
		"arm64\x00",
		strings.Repeat("a", 200),
	}
	for _, arch := range unsupported {
		t.Run(fmt.Sprintf("arch-%q", arch), func(t *testing.T) {
			raw, err := BuildSeccompFilter(arch)
			if err == nil {
				t.Fatalf("BuildSeccompFilter(%q) succeeded, want fail-closed error", arch)
			}
			if raw != nil {
				t.Fatalf("BuildSeccompFilter(%q) returned bytes on error", arch)
			}
			typed := v02ContractRequireTypedError(t, err, ErrSandboxUnavailable, "sandbox.unavailable", "build.seccomp_unsupported_arch", 3)
			if strings.ContainsAny(typed.Message, "\r\n\x00") {
				t.Errorf("error message contains unsanitized control bytes: %q", typed.Message)
			}
		})
	}

	for _, arch := range []string{"amd64", "arm64"} {
		raw, err := BuildSeccompFilter(arch)
		if err != nil {
			t.Fatalf("BuildSeccompFilter(%q) error = %v", arch, err)
		}
		if len(raw) > seccompMaxInsns*seccompInsnSize {
			t.Errorf("%s filter size %d exceeds %d", arch, len(raw), seccompMaxInsns*seccompInsnSize)
		}
		if len(raw)%seccompInsnSize != 0 {
			t.Errorf("%s filter size %d not multiple of 8", arch, len(raw))
		}
		if _, err := v02ContractRunFilter(raw, 0xffffffff, 0); err != nil {
			// Wrong arch must still return an action, not an execution error.
			t.Errorf("%s filter interpreter failed on extreme input: %v", arch, err)
		}
	}
}

type v02ContractHost struct {
	lstat map[string]FileMeta
	files map[string][]byte
	dirs  map[string][]string
}

func v02ContractNewHost() *v02ContractHost {
	return &v02ContractHost{
		lstat: map[string]FileMeta{
			RootfsTemplatePath:                   {IsDir: true, Mode: fs.ModeDir | 0o755},
			RootfsTemplatePath + MakepkgPath:     {Mode: 0o755},
			RootfsTemplatePath + MakepkgConfPath: {Mode: 0o644},
			v02ContractWorkDir:                   {IsDir: true, Mode: fs.ModeDir | 0o700},
			v02ContractOutDir:                    {IsDir: true, Mode: fs.ModeDir | 0o700},
		},
		files: map[string][]byte{
			"/proc/sys/user/max_user_namespaces":         []byte("60483\n"),
			"/proc/sys/kernel/unprivileged_userns_clone": []byte("1\n"),
			"/proc/sys/kernel/seccomp/actions_avail":     []byte("kill_process kill_thread trap errno user_notif trace log allow\n"),
			"/proc/self/status":                          []byte("Name:\tpscku\nNoNewPrivs:\t0\n"),
			"/proc/filesystems":                          []byte("nodev\tsysfs\nnodev\tproc\nnodev\toverlay\n"),
			"/sys/fs/cgroup/cgroup.controllers":          []byte("cpuset cpu io memory pids\n"),
		},
		dirs: map[string][]string{},
	}
}

func (h *v02ContractHost) addPackage(entry, desc string) {
	dbDir := RootfsTemplatePath + RootfsPackageDBPath
	h.dirs[dbDir] = append(h.dirs[dbDir], entry)
	descPath := dbDir + "/" + entry + "/desc"
	h.files[descPath] = []byte(desc)
	h.lstat[descPath] = FileMeta{Mode: 0o644, Size: int64(len(desc))}
}

func (h *v02ContractHost) Host() Host {
	return Host{
		LookPath: func(path string) (string, error) {
			if path == BwrapPath {
				return BwrapPath, nil
			}
			return "", fs.ErrNotExist
		},
		Lstat: func(path string) (FileMeta, error) {
			if meta, ok := h.lstat[path]; ok {
				return meta, nil
			}
			return FileMeta{}, fs.ErrNotExist
		},
		ReadFile: func(path string) ([]byte, error) {
			if data, ok := h.files[path]; ok {
				return append([]byte(nil), data...), nil
			}
			return nil, fs.ErrNotExist
		},
		ReadDir: func(path string) ([]string, error) {
			if entries, ok := h.dirs[path]; ok {
				return append([]string(nil), entries...), nil
			}
			return nil, fs.ErrNotExist
		},
	}
}

func v02ContractRequest() Request {
	return Request{
		Config:       DefaultConfig(),
		WorkspaceDir: v02ContractWorkDir,
		OutputDir:    v02ContractOutDir,
	}
}

func v02ContractPackagesHost() *v02ContractHost {
	h := v02ContractNewHost()
	h.addPackage("base-devel-1-1", "%NAME%\nbase-devel\n\n%VERSION%\n1-1\n")
	h.addPackage("gcc-15-1", "%NAME%\ngcc\n\n%VERSION%\n15-1\n")
	h.addPackage("epochpkg-2.3.4-5", "%NAME%\nepochpkg\n\n%VERSION%\n2:3.4-5\n")
	h.addPackage("provider-1-1", "%NAME%\nprovider\n\n%VERSION%\n1-1\n\n%PROVIDES%\nvirtual-bare\nvirtual-api=2.5\nvirtual-epoched=1:4.0\nbadprovide=bad version!\n")
	h.addPackage("badver-1-1", "%NAME%\nbadver\n\n%VERSION%\nbad version!\n")
	return h
}

func TestV02ContractRootfsDependencyMatching(t *testing.T) {
	t.Run("versions, epochs, provides and unconstrained matches succeed", func(t *testing.T) {
		h := v02ContractPackagesHost()
		req := v02ContractRequest()
		req.Pkgbase = "demo"
		req.Requirements = []Requirement{
			{Name: "base-devel", Kind: DependencyKindBuild, DeclaringPackage: "demo"},
			{Name: "provider", Kind: DependencyKindBuild, DeclaringPackage: "demo"},
			{Name: "gcc", Constraint: ">=15", Kind: DependencyKindBuild, DeclaringPackage: "demo"},
			{Name: "gcc", Constraint: "<16", Kind: DependencyKindBuild, DeclaringPackage: "demo"},
			{Name: "gcc", Constraint: "=15-1", Kind: DependencyKindBuild, DeclaringPackage: "demo"},
			{Name: "gcc", Constraint: "=15", Kind: DependencyKindBuild, DeclaringPackage: "demo"},
			{Name: "gcc", Constraint: "<=15-1", Kind: DependencyKindBuild, DeclaringPackage: "demo"},
			{Name: "epochpkg", Constraint: ">=2:3.4-5", Kind: DependencyKindBuild, DeclaringPackage: "demo"},
			{Name: "epochpkg", Constraint: ">2:3.4-4", Kind: DependencyKindBuild, DeclaringPackage: "demo"},
			{Name: "virtual-bare", Kind: DependencyKindCheck, DeclaringPackage: "demo"},
			{Name: "virtual-api", Constraint: ">=2.5", Kind: DependencyKindCheck, DeclaringPackage: "demo"},
			{Name: "virtual-epoched", Constraint: ">=1:3.9", Kind: DependencyKindCheck, DeclaringPackage: "demo"},
		}
		if _, err := Preflight(h.Host(), req); err != nil {
			t.Fatalf("Preflight() error = %v", err)
		}
	})

	t.Run("all unmet requirements are reported deterministically", func(t *testing.T) {
		req := v02ContractRequest()
		req.Pkgbase = "demo"
		req.Requirements = []Requirement{
			{Name: "gcc", Constraint: ">=16", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a"},
			{Name: "gcc", Constraint: ">15", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a"},
			{Name: "missing-build", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a"},
			{Name: "virtual-bare", Constraint: ">=1", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a"},
			{Name: "virtual-api", Constraint: ">=3", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a"},
			{Name: "badver", Constraint: ">=1", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a"},
			{Name: "badprovide", Constraint: ">=1", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a"},
			{Name: "epochpkg", Constraint: ">=3:0", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a"},
			{Name: "provider", Constraint: ">>1", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a"},
			{Name: "aaa-missing", Kind: DependencyKindBuild, DeclaringPackage: "pkg-b"},
			{Name: "missing-check", Kind: DependencyKindCheck, DeclaringPackage: "pkg-a"},
			{Name: "virtual-api", Constraint: ">=3", Kind: DependencyKindCheck, DeclaringPackage: "pkg-a"},
			// Exact duplicate must be deduplicated.
			{Name: "gcc", Constraint: ">15", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a"},
		}
		want := []UnmetDependency{
			{Name: "badprovide", Constraint: ">=1", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a", Reason: DependencyReasonInvalidVersion},
			{Name: "badver", Constraint: ">=1", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a", Reason: DependencyReasonInvalidVersion},
			{Name: "epochpkg", Constraint: ">=3:0", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a", Reason: DependencyReasonVersionUnmet},
			{Name: "gcc", Constraint: ">15", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a", Reason: DependencyReasonVersionUnmet},
			{Name: "gcc", Constraint: ">=16", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a", Reason: DependencyReasonVersionUnmet},
			{Name: "missing-build", Constraint: "", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a", Reason: DependencyReasonMissing},
			{Name: "provider", Constraint: ">>1", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a", Reason: DependencyReasonInvalidVersion},
			{Name: "virtual-api", Constraint: ">=3", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a", Reason: DependencyReasonVersionUnmet},
			{Name: "virtual-bare", Constraint: ">=1", Kind: DependencyKindBuild, DeclaringPackage: "pkg-a", Reason: DependencyReasonVersionUnmet},
			{Name: "aaa-missing", Constraint: "", Kind: DependencyKindBuild, DeclaringPackage: "pkg-b", Reason: DependencyReasonMissing},
			{Name: "missing-check", Constraint: "", Kind: DependencyKindCheck, DeclaringPackage: "pkg-a", Reason: DependencyReasonMissing},
			{Name: "virtual-api", Constraint: ">=3", Kind: DependencyKindCheck, DeclaringPackage: "pkg-a", Reason: DependencyReasonVersionUnmet},
		}
		for run, reverse := range []bool{false, true} {
			reqCopy := req
			reqCopy.Requirements = append([]Requirement(nil), req.Requirements...)
			if reverse {
				for i, j := 0, len(reqCopy.Requirements)-1; i < j; i, j = i+1, j-1 {
					reqCopy.Requirements[i], reqCopy.Requirements[j] = reqCopy.Requirements[j], reqCopy.Requirements[i]
				}
			}
			h := v02ContractPackagesHost()
			_, err := Preflight(h.Host(), reqCopy)
			typed := v02ContractRequireTypedError(t, err, ErrDependencyUnmet, "build.failed", "planner.build.dependency_unmet", 1)
			if !reflect.DeepEqual(typed.Unmet, want) {
				t.Fatalf("run %d Unmet =\n%#v\nwant\n%#v", run, typed.Unmet, want)
			}
			if got := DependencyIssues(err); !reflect.DeepEqual(got, want) {
				t.Errorf("run %d DependencyIssues = %#v, want %#v", run, got, want)
			}
			if typed.Details["dependency"] != "badprovide" || typed.Details["dependency_kind"] != DependencyKindBuild || typed.Details["pkgbase"] != "demo" {
				t.Errorf("run %d Details = %+v, want first unmet badprovide/build/demo", run, typed.Details)
			}
			if !strings.Contains(typed.Message, "12 unmet") || !strings.Contains(typed.Message, "10 build") || !strings.Contains(typed.Message, "2 check") {
				t.Errorf("run %d Message = %q, want 12 unmet / 10 build / 2 check counts", run, typed.Message)
			}
		}
	})

	t.Run("legacy dependency lists trim, dedup and keep constraints", func(t *testing.T) {
		h := v02ContractPackagesHost()
		req := v02ContractRequest()
		req.Pkgbase = "demo"
		req.BuildDeps = []string{" gcc >=16 ", "gcc >=16", "base-devel"}
		req.CheckDeps = []string{"virtual-bare >=1"}
		_, err := Preflight(h.Host(), req)
		typed := v02ContractRequireTypedError(t, err, ErrDependencyUnmet, "build.failed", "planner.build.dependency_unmet", 1)
		want := []UnmetDependency{
			{Name: "gcc", Constraint: ">=16", Kind: DependencyKindBuild, DeclaringPackage: "demo", Reason: DependencyReasonVersionUnmet},
			{Name: "virtual-bare", Constraint: ">=1", Kind: DependencyKindCheck, DeclaringPackage: "demo", Reason: DependencyReasonVersionUnmet},
		}
		if !reflect.DeepEqual(typed.Unmet, want) {
			t.Fatalf("Unmet = %#v, want %#v", typed.Unmet, want)
		}
	})

	t.Run("invalid requirement kind and name fail before rootfs scan", func(t *testing.T) {
		for _, invalid := range []Requirement{
			{Name: "gcc", Kind: "runtime", DeclaringPackage: "demo"},
			{Name: "../evil", Kind: DependencyKindBuild, DeclaringPackage: "demo"},
			{Name: "", Kind: DependencyKindCheck, DeclaringPackage: "demo"},
		} {
			h := v02ContractNewHost()
			req := v02ContractRequest()
			req.Pkgbase = "demo"
			req.Requirements = []Requirement{invalid}
			_, err := Preflight(h.Host(), req)
			typed := v02ContractRequireTypedError(t, err, ErrDependencyUnmet, "build.failed", "planner.build.dependency_unmet", 1)
			if typed.Details["pkgbase"] != "demo" {
				t.Errorf("Details[pkgbase] = %q, want demo", typed.Details["pkgbase"])
			}
			if typed.Details["dependency_kind"] != invalid.Kind {
				t.Errorf("Details[dependency_kind] = %q, want %q", typed.Details["dependency_kind"], invalid.Kind)
			}
		}
	})
}

func TestV02ContractRootfsMalformedMetadataFailClosed(t *testing.T) {
	dbDir := RootfsTemplatePath + RootfsPackageDBPath
	cases := []struct {
		name  string
		setup func(*v02ContractHost)
	}{
		{
			name: "empty desc",
			setup: func(h *v02ContractHost) {
				h.addPackage("pkg-bad", "")
			},
		},
		{
			name: "duplicate name section",
			setup: func(h *v02ContractHost) {
				h.addPackage("pkg-bad", "%NAME%\npkg1\n\n%NAME%\npkg2\n\n%VERSION%\n1-1\n")
			},
		},
		{
			name: "duplicate version section",
			setup: func(h *v02ContractHost) {
				h.addPackage("pkg-bad", "%NAME%\npkg1\n\n%VERSION%\n1-1\n\n%VERSION%\n2-1\n")
			},
		},
		{
			name: "provide empty version",
			setup: func(h *v02ContractHost) {
				h.addPackage("pkg-bad", "%NAME%\npkg1\n\n%VERSION%\n1-1\n\n%PROVIDES%\nvirtual= \n")
			},
		},
		{
			name: "provide double equals",
			setup: func(h *v02ContractHost) {
				h.addPackage("pkg-bad", "%NAME%\npkg1\n\n%VERSION%\n1-1\n\n%PROVIDES%\nvirtual=1=2\n")
			},
		},
		{
			name: "provide invalid name",
			setup: func(h *v02ContractHost) {
				h.addPackage("pkg-bad", "%NAME%\npkg1\n\n%VERSION%\n1-1\n\n%PROVIDES%\n../evil=1\n")
			},
		},
		{
			name: "desc contains NUL",
			setup: func(h *v02ContractHost) {
				h.addPackage("pkg-bad", "%NAME%\npkg1\n\n%VERSION%\n1-1\x002\n")
			},
		},
		{
			name: "desc invalid UTF-8",
			setup: func(h *v02ContractHost) {
				h.addPackage("pkg-bad", "%NAME%\npkg1\n\n%VERSION%\n1-1"+string([]byte{0xff})+"\n")
			},
		},
		{
			name: "entry backslash",
			setup: func(h *v02ContractHost) {
				h.dirs[dbDir] = []string{`pkg\bad`}
			},
		},
		{
			name: "entry control character",
			setup: func(h *v02ContractHost) {
				h.dirs[dbDir] = []string{"pkg\nbad"}
			},
		},
		{
			name: "entry invalid UTF-8",
			setup: func(h *v02ContractHost) {
				h.dirs[dbDir] = []string{"pkg" + string([]byte{0xff})}
			},
		},
		{
			name: "desc lstat negative size",
			setup: func(h *v02ContractHost) {
				h.addPackage("pkg-bad", "%NAME%\npkg1\n\n%VERSION%\n1-1\n")
				h.lstat[dbDir+"/pkg-bad/desc"] = FileMeta{Mode: 0o644, Size: -1}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := v02ContractNewHost()
			tc.setup(h)
			req := v02ContractRequest()
			req.Pkgbase = "demo"
			req.BuildDeps = []string{"pkg1"}
			_, err := Preflight(h.Host(), req)
			typed := v02ContractRequireTypedError(t, err, ErrSandboxUnavailable, "sandbox.unavailable", "build.sandbox_unavailable", 3)
			if got := typed.Details["reason"]; got != "rootfs_metadata_invalid" {
				t.Errorf("Details[reason] = %q, want rootfs_metadata_invalid", got)
			}
		})
	}
}

func TestV02ContractArtifactBasenameValidation(t *testing.T) {
	invalid := []string{
		"",
		".",
		"..",
		"../escape.pkg.tar.zst",
		"/absolute.pkg.tar.zst",
		"dir/file.pkg.tar.zst",
		`dir\file.pkg.tar.zst`,
		"foo..bar.pkg.tar.zst",
		"foo\x00bar.pkg.tar.zst",
		"foo\nbar.pkg.tar.zst",
		"foo\x1fbar.pkg.tar.zst",
		"foo\x7fbar.pkg.tar.zst",
		"foo" + string([]byte{0xff}) + ".pkg.tar.zst",
	}
	for _, name := range invalid {
		if err := validateArtifactBasename(name); err == nil {
			t.Errorf("validateArtifactBasename(%q) = nil, want rejection", name)
		}
	}
	valid := []string{
		"foo-1.0-1-x86_64.pkg.tar.zst",
		"foo-bar_1+2.pkg.tar",
		"pkg.any.arch.pkg.tar.Z",
	}
	for _, name := range valid {
		if err := validateArtifactBasename(name); err != nil {
			t.Errorf("validateArtifactBasename(%q) = %v, want nil", name, err)
		}
	}

	t.Run("unsafe directory entries rejected through CollectArtifacts", func(t *testing.T) {
		dir := t.TempDir()
		v02ContractWriteArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.zst", "payload")
		badName := `foo-\bad.pkg.tar.zst`
		if err := os.WriteFile(filepath.Join(dir, badName), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := CollectArtifacts(dir, DefaultArtifactPolicy([]string{"foo"}))
		v02ContractRequireOutputInvalid(t, err)
	})

	t.Run("invalid UTF-8 entry name rejected", func(t *testing.T) {
		dir := t.TempDir()
		v02ContractWriteArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.zst", "payload")
		badName := "foo-" + string([]byte{0xff}) + ".pkg.tar.zst"
		if err := os.WriteFile(filepath.Join(dir, badName), []byte("x"), 0o644); err != nil {
			t.Skipf("filesystem does not allow invalid UTF-8 names: %v", err)
		}
		_, err := CollectArtifacts(dir, DefaultArtifactPolicy([]string{"foo"}))
		v02ContractRequireOutputInvalid(t, err)
	})
}

func TestV02ContractCollectArtifactsExactBoundaries(t *testing.T) {
	t.Run("file bytes exact boundary accepted and one over rejected", func(t *testing.T) {
		dir := t.TempDir()
		v02ContractWriteArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.zst", "1234")
		policy := DefaultArtifactPolicy([]string{"foo"})
		policy.MaxFileBytes = 4
		policy.MaxTotalBytes = 100
		got, err := CollectArtifacts(dir, policy)
		if err != nil {
			t.Fatalf("CollectArtifacts() at exact file limit error = %v", err)
		}
		if len(got) != 1 || got[0].Size != 4 {
			t.Fatalf("artifacts at exact file limit = %+v, want one size-4 artifact", got)
		}
		v02ContractWriteArtifact(t, dir, "foo-2-1-x86_64.pkg.tar.zst", "12345")
		_, err = CollectArtifacts(dir, policy)
		v02ContractRequireOutputInvalid(t, err)
	})

	t.Run("total bytes exact boundary accepted and one over rejected", func(t *testing.T) {
		dir := t.TempDir()
		v02ContractWriteArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.zst", "ab")
		v02ContractWriteArtifact(t, dir, "foo-2-1-x86_64.pkg.tar.zst", "cd")
		policy := DefaultArtifactPolicy([]string{"foo"})
		policy.MaxFileBytes = 4
		policy.MaxTotalBytes = 4
		policy.MaxArtifacts = 2
		got, err := CollectArtifacts(dir, policy)
		if err != nil {
			t.Fatalf("CollectArtifacts() at exact total limit error = %v", err)
		}
		if len(got) != 2 || got[0].Size+got[1].Size != 4 {
			t.Fatalf("artifacts at exact total limit = %+v, want two artifacts totaling 4 bytes", got)
		}
		v02ContractWriteArtifact(t, dir, "foo-3-1-x86_64.pkg.tar.zst", "e")
		_, err = CollectArtifacts(dir, policy)
		v02ContractRequireOutputInvalid(t, err)
	})

	t.Run("artifact count exact boundary accepted and one over rejected", func(t *testing.T) {
		dir := t.TempDir()
		v02ContractWriteArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.zst", "a")
		v02ContractWriteArtifact(t, dir, "foo-2-1-x86_64.pkg.tar.zst", "b")
		policy := DefaultArtifactPolicy([]string{"foo"})
		policy.MaxArtifacts = 2
		got, err := CollectArtifacts(dir, policy)
		if err != nil {
			t.Fatalf("CollectArtifacts() at exact artifact count error = %v", err)
		}
		if len(got) != 2 {
			t.Fatalf("got %d artifacts, want 2", len(got))
		}
		v02ContractWriteArtifact(t, dir, "foo-3-1-x86_64.pkg.tar.zst", "c")
		_, err = CollectArtifacts(dir, policy)
		v02ContractRequireOutputInvalid(t, err)
	})

	t.Run("scanned entry cap exact boundary accepted and one over rejected", func(t *testing.T) {
		dir := t.TempDir()
		for i := 0; i < maxScannedArtifactEntries; i++ {
			name := fmt.Sprintf("a%03d.pkg.tar", i)
			v02ContractWriteArtifact(t, dir, name, "x")
		}
		policy := DefaultArtifactPolicy(nil)
		policy.MaxArtifacts = maxScannedArtifactEntries
		policy.MaxFileBytes = 1
		policy.MaxTotalBytes = int64(maxScannedArtifactEntries)
		policy.MaxLogBytes = 1
		got, err := CollectArtifacts(dir, policy)
		if err != nil {
			t.Fatalf("CollectArtifacts() with %d entries error = %v", maxScannedArtifactEntries, err)
		}
		if len(got) != maxScannedArtifactEntries {
			t.Fatalf("artifact count = %d, want %d", len(got), maxScannedArtifactEntries)
		}
		for i := 1; i < len(got); i++ {
			if got[i-1].Filename >= got[i].Filename {
				t.Fatalf("artifacts not strictly sorted at %d: %q >= %q", i, got[i-1].Filename, got[i].Filename)
			}
		}
		v02ContractWriteArtifact(t, dir, "zz-extra.pkg.tar", "y")
		_, err = CollectArtifacts(dir, policy)
		v02ContractRequireOutputInvalid(t, err)
	})

	t.Run("symlink output directory rejected", func(t *testing.T) {
		realDir := t.TempDir()
		v02ContractWriteArtifact(t, realDir, "foo-1-1-x86_64.pkg.tar.zst", "payload")
		linkParent := t.TempDir()
		link := filepath.Join(linkParent, "out-link")
		if err := os.Symlink(realDir, link); err != nil {
			t.Fatal(err)
		}
		_, err := CollectArtifacts(link, DefaultArtifactPolicy([]string{"foo"}))
		v02ContractRequireOutputInvalid(t, err)
	})

	t.Run("directory named like artifact rejected", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "foo-1-1-x86_64.pkg.tar.zst"), 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := CollectArtifacts(dir, DefaultArtifactPolicy([]string{"foo"}))
		v02ContractRequireOutputInvalid(t, err)
	})
}

func TestV02ContractCollectArtifactsDeterministicDuplicates(t *testing.T) {
	firstDir := t.TempDir()
	v02ContractWriteArtifact(t, firstDir, "foo-2-1-x86_64.pkg.tar.zst", "same-payload")
	v02ContractWriteArtifact(t, firstDir, "foo-1-1-x86_64.pkg.tar.zst", "same-payload")
	v02ContractWriteArtifact(t, firstDir, "build.log", "ignored")

	secondDir := t.TempDir()
	v02ContractWriteArtifact(t, secondDir, "foo-1-1-x86_64.pkg.tar.zst", "same-payload")
	v02ContractWriteArtifact(t, secondDir, "foo-2-1-x86_64.pkg.tar.zst", "same-payload")

	policy := DefaultArtifactPolicy([]string{"foo"})
	first, err := CollectArtifacts(firstDir, policy)
	if err != nil {
		t.Fatalf("CollectArtifacts(firstDir) error = %v", err)
	}
	again, err := CollectArtifacts(firstDir, policy)
	if err != nil {
		t.Fatalf("CollectArtifacts(firstDir again) error = %v", err)
	}
	second, err := CollectArtifacts(secondDir, policy)
	if err != nil {
		t.Fatalf("CollectArtifacts(secondDir) error = %v", err)
	}
	wantNames := []string{"foo-1-1-x86_64.pkg.tar.zst", "foo-2-1-x86_64.pkg.tar.zst"}
	if len(first) != 2 || first[0].Filename != wantNames[0] || first[1].Filename != wantNames[1] {
		t.Fatalf("artifacts = %+v, want sorted names %v", first, wantNames)
	}
	if !reflect.DeepEqual(first, again) {
		t.Errorf("repeated collection not deterministic: %+v vs %+v", first, again)
	}
	if !reflect.DeepEqual(first, second) {
		t.Errorf("collection depends on creation order: %+v vs %+v", first, second)
	}
	sum := sha256.Sum256([]byte("same-payload"))
	wantSHA := hex.EncodeToString(sum[:])
	for _, artifact := range first {
		if artifact.SHA256 != wantSHA || artifact.Size != int64(len("same-payload")) {
			t.Errorf("artifact %q metadata = %+v, want sha %s size %d", artifact.Filename, artifact, wantSHA, len("same-payload"))
		}
	}
	if first[0].SHA256 != first[1].SHA256 {
		t.Errorf("identical-content artifacts should both be retained with same digest: %+v", first)
	}
}

func v02ContractAllCaps() Capabilities {
	return Capabilities{
		UserNamespaces: true,
		Seccomp:        true,
		NoNewPrivs:     true,
		DieWithParent:  true,
		OverlayFS:      true,
		CgroupV2:       true,
	}
}

func v02ContractArgCount(args []string, target string) int {
	count := 0
	for _, arg := range args {
		if arg == target {
			count++
		}
	}
	return count
}

func TestV02ContractPrepareInvocationInvariants(t *testing.T) {
	res := PreflightResult{
		Backend:        BackendBwrap,
		RootfsTemplate: RootfsTemplatePath,
		Capabilities:   v02ContractAllCaps(),
		WorkspaceDir:   v02ContractWorkDir,
		OutputDir:      v02ContractOutDir,
	}
	req := v02ContractRequest()
	req.Pkgbase = "demo"
	req.Commit = "0123456789abcdef0123456789abcdef01234567"
	req.MakepkgOptions = MakepkgOptions{NoCheck: true}
	req.AllowNetwork = true
	approverCalled := false
	req.NetworkApprover = NetworkApproverFunc(func(context.Context, NetworkApprovalRequest) (bool, error) {
		approverCalled = true
		return true, nil
	})

	for _, networkApproved := range []bool{false, true} {
		t.Run(fmt.Sprintf("networkApproved-%v", networkApproved), func(t *testing.T) {
			inv, err := PrepareInvocation(res, req, networkApproved)
			if err != nil {
				t.Fatalf("PrepareInvocation() error = %v", err)
			}
			wantArgs, err := SandboxArgs(req.WorkspaceDir, req.OutputDir, networkApproved, req.MakepkgOptions)
			if err != nil {
				t.Fatalf("SandboxArgs() error = %v", err)
			}
			if inv.Binary != BwrapPath || inv.Dir != "/" || inv.SeccompFD != SeccompFD {
				t.Errorf("fixed fields = binary %q dir %q fd %d, want %q / %d", inv.Binary, inv.Dir, inv.SeccompFD, BwrapPath, SeccompFD)
			}
			if inv.Backend != BackendBwrap || inv.RootfsTemplate != RootfsTemplatePath {
				t.Errorf("metadata backend=%q rootfs=%q, want bwrap/%q", inv.Backend, inv.RootfsTemplate, RootfsTemplatePath)
			}
			if inv.WorkspaceDir != req.WorkspaceDir || inv.OutputDir != req.OutputDir {
				t.Errorf("workspace/output = %q/%q, want %q/%q", inv.WorkspaceDir, inv.OutputDir, req.WorkspaceDir, req.OutputDir)
			}
			if inv.NetworkEnabled != networkApproved {
				t.Errorf("NetworkEnabled = %v, want %v", inv.NetworkEnabled, networkApproved)
			}
			if !reflect.DeepEqual(inv.Args, wantArgs) {
				t.Errorf("Args mismatch:\n got %#v\nwant %#v", inv.Args, wantArgs)
			}
			if !reflect.DeepEqual(inv.Env, BuildEnv()) {
				t.Errorf("Env = %#v, want exact BuildEnv %#v", inv.Env, BuildEnv())
			}
			if !reflect.DeepEqual(inv.Capabilities, res.Capabilities) {
				t.Errorf("Capabilities = %+v, want %+v", inv.Capabilities, res.Capabilities)
			}
			if err := validateRunnerInvocation(inv); err != nil {
				t.Errorf("runner rejected PrepareInvocation output: %v", err)
			}
			if got := v02ContractArgCount(inv.Args, "--seccomp"); got != 1 {
				t.Errorf("--seccomp count = %d, want 1", got)
			}
			wantNetCount := 1
			if networkApproved {
				wantNetCount = 0
			}
			if got := v02ContractArgCount(inv.Args, "--unshare-net"); got != wantNetCount {
				t.Errorf("--unshare-net count = %d, want %d", got, wantNetCount)
			}
			if v02ContractArgCount(inv.Args, "--share-net") != 0 {
				t.Errorf("args contain forbidden --share-net: %#v", inv.Args)
			}
			if v02ContractArgCount(inv.Args, "--clearenv") != 1 {
				t.Errorf("--clearenv count = %d, want 1", v02ContractArgCount(inv.Args, "--clearenv"))
			}
			sep := -1
			for i, arg := range inv.Args {
				if arg == "--" {
					sep = i
					break
				}
			}
			if sep < 0 || sep+1 >= len(inv.Args) {
				t.Fatalf("args have no command after --: %#v", inv.Args)
			}
			if inv.Args[sep+1] != MakepkgPath {
				t.Errorf("command = %q, want fixed %q", inv.Args[sep+1], MakepkgPath)
			}
			wantTail := []string{"--cleanbuild", "--log", "--nocheck"}
			if !reflect.DeepEqual(inv.Args[sep+2:], wantTail) {
				t.Errorf("makepkg tail = %#v, want %#v", inv.Args[sep+2:], wantTail)
			}

			argv := inv.Argv()
			if len(argv) != len(inv.Args)+1 || argv[0] != BwrapPath || !reflect.DeepEqual(argv[1:], inv.Args) {
				t.Fatalf("Argv() = %#v, want [%s ...] matching Args", argv, BwrapPath)
			}
			argv[0] = "/tmp/evil"
			if inv.Binary != BwrapPath {
				t.Errorf("mutating Argv() changed Invocation.Binary to %q", inv.Binary)
			}
			inv.Args[0] = "mutated"
			inv.Env[0] = "HOME=/mutated"
			fresh, err := PrepareInvocation(res, req, networkApproved)
			if err != nil {
				t.Fatalf("second PrepareInvocation() error = %v", err)
			}
			if fresh.Args[0] != wantArgs[0] {
				t.Errorf("fresh invocation Args[0] = %q, want %q (shared storage?)", fresh.Args[0], wantArgs[0])
			}
			if fresh.Env[0] != BuildEnv()[0] {
				t.Errorf("fresh invocation Env[0] = %q, want %q (shared storage?)", fresh.Env[0], BuildEnv()[0])
			}
		})
	}
	if approverCalled {
		t.Error("PrepareInvocation invoked NetworkApprover")
	}

	t.Run("fallback metadata and zero capabilities", func(t *testing.T) {
		zeroRes := PreflightResult{}
		plainReq := v02ContractRequest()
		plainReq.Pkgbase = "demo"
		inv, err := PrepareInvocation(zeroRes, plainReq, false)
		if err != nil {
			t.Fatalf("PrepareInvocation() error = %v", err)
		}
		if inv.Backend != BackendBwrap || inv.RootfsTemplate != RootfsTemplatePath {
			t.Errorf("fallback backend/rootfs = %q/%q, want bwrap/%q", inv.Backend, inv.RootfsTemplate, RootfsTemplatePath)
		}
		if !reflect.DeepEqual(inv.Capabilities, Capabilities{}) {
			t.Errorf("Capabilities = %+v, want zero", inv.Capabilities)
		}
		if v02ContractHasArg(inv.Args, "--nocheck") {
			t.Errorf("default invocation unexpectedly has --nocheck")
		}
	})

	t.Run("config and path gates still enforced", func(t *testing.T) {
		badBackend := v02ContractRequest()
		badBackend.Config = Config{Backend: Backend("docker")}
		_, err := PrepareInvocation(res, badBackend, false)
		v02ContractRequireTypedError(t, err, ErrConfig, "config.enum", "config.enum", 3)

		badNetwork := v02ContractRequest()
		badNetwork.Config = Config{Backend: BackendBwrap, Network: true}
		_, err = PrepareInvocation(res, badNetwork, true)
		v02ContractRequireTypedError(t, err, ErrPolicyRefused, "policy.refused", "policy.refused", 5)

		badInstall := v02ContractRequest()
		badInstall.Config = Config{Backend: BackendBwrap, InstallAfterBuild: true}
		_, err = PrepareInvocation(res, badInstall, false)
		v02ContractRequireTypedError(t, err, ErrInstallAfterBuildUnsupported, "policy.install_after_build_unsupported", "policy.install_after_build_unsupported", 5)

		badPath := v02ContractRequest()
		badPath.WorkspaceDir = "relative/work"
		_, err = PrepareInvocation(res, badPath, false)
		v02ContractRequireTypedError(t, err, ErrInvalidRequest, "policy.refused", "policy.refused", 5)

		nested := v02ContractRequest()
		nested.OutputDir = nested.WorkspaceDir + "/out"
		_, err = PrepareInvocation(res, nested, false)
		v02ContractRequireTypedError(t, err, ErrInvalidRequest, "policy.refused", "policy.refused", 5)
	})
}

func v02ContractWriteArtifact(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func v02ContractRequireOutputInvalid(t *testing.T, err error) *Error {
	t.Helper()
	return v02ContractRequireTypedError(t, err, ErrBuildFailed, "build.failed", "build.output_invalid", 1)
}

func v02ContractHasArg(args []string, target string) bool {
	for _, arg := range args {
		if arg == target {
			return true
		}
	}
	return false
}
