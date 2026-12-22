package pacman

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

var _ Runner = LimitedExecRunner{}

const (
	limitedRunnerHelperName  = "__pscku_limited_runner_helper__"
	limitedRunnerChildMarker = "__pscku_limited_runner_child__"
	limitedHelperConfigFile  = "config.json"
)

var (
	limitedQiiArgs = []string{"-Qii", "--color", "never"}
	limitedSlqArgs = []string{"-Slq", "--color", "never"}
)

func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == limitedRunnerHelperName {
		code := limitedRunHelper(os.Args[0])
		limitedDisableHelperCoverageWarning(os.Args[0])
		os.Exit(code)
	}
	if len(os.Args) > 1 && os.Args[1] == limitedRunnerChildMarker {
		time.Sleep(30 * time.Second)
		limitedDisableHelperCoverageWarning(os.Args[0])
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// limitedDisableHelperCoverageWarning keeps coverage-instrumented helper
// subprocesses from printing "warning: GOCOVERDIR not set, no coverage data
// emitted" to the captured sanitized stderr when they exit via os.Exit.
// Coverage data is written into the helper's temporary directory, which is
// cleaned up with the test; the helper body still observes the exact
// sanitized environment because this runs only after it returns.
func limitedDisableHelperCoverageWarning(argv0 string) {
	if os.Getenv("GOCOVERDIR") != "" {
		return
	}
	dir, err := filepath.Abs(filepath.Dir(argv0))
	if err != nil {
		return
	}
	_ = os.Setenv("GOCOVERDIR", dir)
}

type limitedHelperConfig struct {
	Mode         string `json:"mode"`
	ResultPath   string `json:"result_path,omitempty"`
	MarkerPath   string `json:"marker_path,omitempty"`
	PIDPath      string `json:"pid_path,omitempty"`
	ChildPIDPath string `json:"child_pid_path,omitempty"`
	StdoutText   string `json:"stdout_text,omitempty"`
	StderrText   string `json:"stderr_text,omitempty"`
	StdoutBytes  int64  `json:"stdout_bytes,omitempty"`
	StderrBytes  int64  `json:"stderr_bytes,omitempty"`
	Block        bool   `json:"block,omitempty"`
	ExitCode     int    `json:"exit_code,omitempty"`
}

type limitedProbeResult struct {
	Cwd      string   `json:"cwd"`
	CwdErr   string   `json:"cwd_err,omitempty"`
	Args     []string `json:"args"`
	Env      []string `json:"env"`
	Stdout   string   `json:"stdout,omitempty"`
	Stderr   string   `json:"stderr,omitempty"`
	Stdin    string   `json:"stdin"`
	StdinErr string   `json:"stdin_err,omitempty"`
	Fd0      string   `json:"fd0,omitempty"`
	Fd0Err   string   `json:"fd0_err,omitempty"`
	PID      int      `json:"pid"`
	PGID     int      `json:"pgid"`
}

func limitedRunHelper(argv0 string) int {
	dir := filepath.Dir(argv0)
	raw, err := os.ReadFile(filepath.Join(dir, limitedHelperConfigFile))
	if err != nil {
		return 90
	}
	var cfg limitedHelperConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return 91
	}
	if cfg.PIDPath != "" {
		if err := os.WriteFile(cfg.PIDPath, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
			return 92
		}
	}
	if cfg.ChildPIDPath != "" {
		exe, err := os.Executable()
		if err != nil {
			return 93
		}
		child := exec.Command(exe, limitedRunnerChildMarker)
		child.Stdin = nil
		child.Stdout = nil
		child.Stderr = nil
		if err := child.Start(); err != nil {
			return 94
		}
		if err := os.WriteFile(cfg.ChildPIDPath, []byte(strconv.Itoa(child.Process.Pid)), 0o600); err != nil {
			_ = child.Process.Kill()
			return 95
		}
	}

	switch cfg.Mode {
	case "probe":
		if cfg.ResultPath == "" {
			return 96
		}
		cwd, cwdErr := os.Getwd()
		stdinData, stdinErr := io.ReadAll(os.Stdin)
		fd0, fd0Err := os.Readlink("/proc/self/fd/0")
		probe := limitedProbeResult{
			Cwd:   cwd,
			Args:  append([]string(nil), os.Args[1:]...),
			Env:   os.Environ(),
			PID:   os.Getpid(),
			PGID:  syscall.Getpgrp(),
			Stdin: string(stdinData),
			Fd0:   fd0,
		}
		if cwdErr != nil {
			probe.CwdErr = cwdErr.Error()
		}
		if stdinErr != nil {
			probe.StdinErr = stdinErr.Error()
		}
		if fd0Err != nil {
			probe.Fd0Err = fd0Err.Error()
		}
		data, err := json.Marshal(probe)
		if err != nil {
			return 97
		}
		if err := os.WriteFile(cfg.ResultPath, data, 0o600); err != nil {
			return 98
		}
		return 0
	case "touch":
		if cfg.MarkerPath != "" {
			if err := os.WriteFile(cfg.MarkerPath, []byte("started"), 0o600); err != nil {
				return 99
			}
		}
		return cfg.ExitCode
	case "block":
		if cfg.MarkerPath != "" {
			if err := os.WriteFile(cfg.MarkerPath, []byte("started"), 0o600); err != nil {
				return 100
			}
		}
		time.Sleep(30 * time.Second)
		return cfg.ExitCode
	case "write":
		limitedHelperWrite(os.Stdout, cfg.StdoutText, cfg.StdoutBytes, 'o')
		limitedHelperWrite(os.Stderr, cfg.StderrText, cfg.StderrBytes, 'e')
		if cfg.Block {
			time.Sleep(30 * time.Second)
		}
		return cfg.ExitCode
	default:
		return 101
	}
}

func limitedHelperWrite(f *os.File, text string, count int64, fill byte) {
	if text != "" {
		if _, err := f.WriteString(text); err != nil {
			return
		}
	}
	if count <= 0 {
		return
	}
	chunk := bytes.Repeat([]byte{fill}, 64*1024)
	for count > 0 {
		n := int64(len(chunk))
		if n > count {
			n = count
		}
		if _, err := f.Write(chunk[:n]); err != nil {
			return
		}
		count -= n
	}
}

func limitedNewHelper(t *testing.T, cfg limitedHelperConfig) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable() error = %v", err)
	}
	if exe, err = filepath.Abs(exe); err != nil {
		t.Fatalf("filepath.Abs(%q) error = %v", exe, err)
	}
	dir := t.TempDir()
	helperPath := filepath.Join(dir, limitedRunnerHelperName)
	if err := os.Symlink(exe, helperPath); err != nil {
		t.Fatalf("symlink helper: %v", err)
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal helper config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, limitedHelperConfigFile), data, 0o600); err != nil {
		t.Fatalf("write helper config: %v", err)
	}
	return helperPath
}

func limitedUseHooks(t *testing.T, helperPath string, timeout time.Duration) {
	t.Helper()
	oldPath, oldTimeout := limitedPacmanPath, limitedQueryTimeout
	limitedPacmanPath = helperPath
	limitedQueryTimeout = timeout
	t.Cleanup(func() {
		limitedPacmanPath = oldPath
		limitedQueryTimeout = oldTimeout
	})
}

type limitedRunOutcome struct {
	res Result
	err error
}

func limitedRunGuarded(t *testing.T, ctx context.Context, name string, args []string, guard time.Duration) (Result, error) {
	t.Helper()
	done := make(chan limitedRunOutcome, 1)
	go func() {
		res, err := (LimitedExecRunner{}).Run(ctx, name, args...)
		done <- limitedRunOutcome{res: res, err: err}
	}()
	select {
	case out := <-done:
		return out.res, out.err
	case <-time.After(guard):
		t.Fatalf("LimitedExecRunner.Run did not return within %v", guard)
		return Result{}, nil
	}
}

func limitedWaitForFile(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", path)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func limitedReadPID(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read pid file %s: %v", path, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid pid %q in %s: %v", string(data), path, err)
	}
	return pid
}

func limitedAssertPIDGone(t *testing.T, pid int) {
	t.Helper()
	defer func() {
		if !limitedProcessGone(pid) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if limitedProcessGone(pid) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("process %d survived cleanup", pid)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func limitedProcessGone(pid int) bool {
	statPath := fmt.Sprintf("/proc/%d/stat", pid)
	data, err := os.ReadFile(statPath)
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

func limitedAssertAllByte(t *testing.T, got string, want byte) {
	t.Helper()
	for i := 0; i < len(got); i++ {
		if got[i] != want {
			t.Fatalf("byte at index %d = %q, want %q (len=%d)", i, got[i], want, len(got))
		}
	}
}

func limitedShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func TestLimitedExecRunnerFixedExecutableAndEnv(t *testing.T) {
	if LimitedPacmanPath != "/usr/bin/pacman" {
		t.Fatalf("LimitedPacmanPath = %q, want /usr/bin/pacman", LimitedPacmanPath)
	}
	if LimitedQueryTimeout != 10*time.Second {
		t.Fatalf("LimitedQueryTimeout = %v, want 10s", LimitedQueryTimeout)
	}
	if LimitedAcquireTimeout != 20*time.Second {
		t.Fatalf("LimitedAcquireTimeout = %v, want 20s", LimitedAcquireTimeout)
	}
	if limitedPacmanPath != LimitedPacmanPath {
		t.Fatalf("default limitedPacmanPath = %q, want %q", limitedPacmanPath, LimitedPacmanPath)
	}
	if limitedQueryTimeout != LimitedQueryTimeout {
		t.Fatalf("default limitedQueryTimeout = %v, want %v", limitedQueryTimeout, LimitedQueryTimeout)
	}

	hostile := map[string]string{
		"PATH":               "/evil/bin",
		"LD_PRELOAD":         "/evil/preload.so",
		"LD_LIBRARY_PATH":    "/evil/lib",
		"BASH_ENV":           "/evil/bash-env",
		"ENV":                "/evil/env",
		"PACMAN_AUTH":        "/evil/auth",
		"SUDO_ASKPASS":       "/evil/askpass",
		"SUDO_USER":          "evil-user",
		"PSCKU_TEST_TOKEN":   "pscku-secret-canary",
		"HTTP_PROXY":         "http://proxy.invalid:8080",
		"HTTPS_PROXY":        "http://proxy.invalid:8443",
		"ALL_PROXY":          "socks5://proxy.invalid:1080",
		"NO_PROXY":           "localhost",
		"COLUMNS":            "40",
		"NO_COLOR":           "1",
		"SECRET_CANARY":      "must-not-leak",
		"PACMAN_CONFIG_PATH": "/evil/pacman.conf",
	}
	for k, v := range hostile {
		t.Setenv(k, v)
	}

	queries := []struct {
		name string
		args []string
	}{
		{name: "qii", args: limitedQiiArgs},
		{name: "slq", args: limitedSlqArgs},
	}

	for _, tc := range queries {
		t.Run(tc.name, func(t *testing.T) {
			resultPath := filepath.Join(t.TempDir(), "probe.json")
			helper := limitedNewHelper(t, limitedHelperConfig{
				Mode:       "probe",
				ResultPath: resultPath,
			})
			limitedUseHooks(t, helper, LimitedQueryTimeout)

			res, err := limitedRunGuarded(t, context.Background(), "pacman", tc.args, 5*time.Second)
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}
			if res != (Result{}) {
				t.Fatalf("Run() result = %+v, want zero", res)
			}

			data, err := os.ReadFile(resultPath)
			if err != nil {
				t.Fatalf("read probe result: %v", err)
			}
			var probe limitedProbeResult
			if err := json.Unmarshal(data, &probe); err != nil {
				t.Fatalf("decode probe result: %v", err)
			}
			if probe.CwdErr != "" || probe.Cwd != "/" {
				t.Fatalf("cwd = %q (err=%q), want /", probe.Cwd, probe.CwdErr)
			}
			if !reflect.DeepEqual(probe.Args, tc.args) {
				t.Fatalf("args = %v, want %v", probe.Args, tc.args)
			}
			if len(probe.Env) != 2 {
				t.Fatalf("env = %v, want exactly LC_ALL=C and LANG=C", probe.Env)
			}
			envSeen := map[string]int{}
			for _, entry := range probe.Env {
				envSeen[entry]++
			}
			if envSeen["LC_ALL=C"] != 1 || envSeen["LANG=C"] != 1 {
				t.Fatalf("env = %v, want exactly LC_ALL=C and LANG=C", probe.Env)
			}
			if probe.Stdin != "" || probe.StdinErr != "" {
				t.Fatalf("stdin = %q (err=%q), want empty /dev/null", probe.Stdin, probe.StdinErr)
			}
			if probe.Fd0Err != "" || probe.Fd0 != "/dev/null" {
				t.Fatalf("stdin fd target = %q (err=%q), want /dev/null", probe.Fd0, probe.Fd0Err)
			}
			if probe.PID <= 0 || probe.PGID != probe.PID {
				t.Fatalf("pid=%d pgid=%d, want child process-group leader", probe.PID, probe.PGID)
			}
		})
	}
}

func TestLimitedExecRunnerCapsAndCleanup(t *testing.T) {
	if LimitedQiiStdoutBytes != 16*1024*1024 {
		t.Fatalf("LimitedQiiStdoutBytes = %d, want 16 MiB", LimitedQiiStdoutBytes)
	}
	if LimitedQiiStderrBytes != 1*1024*1024 {
		t.Fatalf("LimitedQiiStderrBytes = %d, want 1 MiB", LimitedQiiStderrBytes)
	}
	if LimitedSyncStdoutBytes != 4*1024*1024 {
		t.Fatalf("LimitedSyncStdoutBytes = %d, want 4 MiB", LimitedSyncStdoutBytes)
	}
	if LimitedSyncStderrBytes != 1*1024*1024 {
		t.Fatalf("LimitedSyncStderrBytes = %d, want 1 MiB", LimitedSyncStderrBytes)
	}

	t.Run("exact caps accepted", func(t *testing.T) {
		cases := []struct {
			name        string
			args        []string
			stdoutBytes int64
			stderrBytes int64
		}{
			{name: "qii stdout", args: limitedQiiArgs, stdoutBytes: LimitedQiiStdoutBytes},
			{name: "qii stderr", args: limitedQiiArgs, stderrBytes: LimitedQiiStderrBytes},
			{name: "slq stdout", args: limitedSlqArgs, stdoutBytes: LimitedSyncStdoutBytes},
			{name: "slq stderr", args: limitedSlqArgs, stderrBytes: LimitedSyncStderrBytes},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				helper := limitedNewHelper(t, limitedHelperConfig{
					Mode:        "write",
					StdoutBytes: tc.stdoutBytes,
					StderrBytes: tc.stderrBytes,
				})
				limitedUseHooks(t, helper, LimitedQueryTimeout)
				res, err := limitedRunGuarded(t, context.Background(), "pacman", tc.args, 10*time.Second)
				if err != nil {
					t.Fatalf("Run() error = %v, want nil for exact cap", err)
				}
				if res.ExitCode != 0 {
					t.Fatalf("ExitCode = %d, want 0", res.ExitCode)
				}
				if int64(len(res.Stdout)) != tc.stdoutBytes {
					t.Fatalf("stdout len = %d, want %d", len(res.Stdout), tc.stdoutBytes)
				}
				if int64(len(res.Stderr)) != tc.stderrBytes {
					t.Fatalf("stderr len = %d, want %d", len(res.Stderr), tc.stderrBytes)
				}
				limitedAssertAllByte(t, res.Stdout, 'o')
				limitedAssertAllByte(t, res.Stderr, 'e')
			})
		}
	})

	t.Run("cap overflow returns bounded error", func(t *testing.T) {
		cases := []struct {
			name        string
			args        []string
			stdoutBytes int64
			stderrBytes int64
			maxStdout   int64
			maxStderr   int64
		}{
			{
				name:        "qii stdout cap+1",
				args:        limitedQiiArgs,
				stdoutBytes: LimitedQiiStdoutBytes + 1,
				maxStdout:   LimitedQiiStdoutBytes,
				maxStderr:   LimitedQiiStderrBytes,
			},
			{
				name:        "qii stderr cap+1",
				args:        limitedQiiArgs,
				stderrBytes: LimitedQiiStderrBytes + 1,
				maxStdout:   LimitedQiiStdoutBytes,
				maxStderr:   LimitedQiiStderrBytes,
			},
			{
				name:        "slq stdout cap+1",
				args:        limitedSlqArgs,
				stdoutBytes: LimitedSyncStdoutBytes + 1,
				maxStdout:   LimitedSyncStdoutBytes,
				maxStderr:   LimitedSyncStderrBytes,
			},
			{
				name:        "slq stderr cap+1",
				args:        limitedSlqArgs,
				stderrBytes: LimitedSyncStderrBytes + 1,
				maxStdout:   LimitedSyncStdoutBytes,
				maxStderr:   LimitedSyncStderrBytes,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				helper := limitedNewHelper(t, limitedHelperConfig{
					Mode:        "write",
					StdoutBytes: tc.stdoutBytes,
					StderrBytes: tc.stderrBytes,
				})
				limitedUseHooks(t, helper, LimitedQueryTimeout)
				res, err := limitedRunGuarded(t, context.Background(), "pacman", tc.args, 10*time.Second)
				if !errors.Is(err, ErrOutputLimit) {
					t.Fatalf("Run() error = %v, want ErrOutputLimit", err)
				}
				if err.Error() != ErrOutputLimit.Error() {
					t.Fatalf("Run() error text = %q, want bounded sentinel text", err.Error())
				}
				if int64(len(res.Stdout)) > tc.maxStdout {
					t.Fatalf("captured stdout len = %d exceeds cap %d", len(res.Stdout), tc.maxStdout)
				}
				if int64(len(res.Stderr)) > tc.maxStderr {
					t.Fatalf("captured stderr len = %d exceeds cap %d", len(res.Stderr), tc.maxStderr)
				}
				wantStdout := tc.stdoutBytes
				if wantStdout > tc.maxStdout {
					wantStdout = tc.maxStdout
				}
				wantStderr := tc.stderrBytes
				if wantStderr > tc.maxStderr {
					wantStderr = tc.maxStderr
				}
				if int64(len(res.Stdout)) != wantStdout {
					t.Fatalf("bounded stdout len = %d, want %d", len(res.Stdout), wantStdout)
				}
				if int64(len(res.Stderr)) != wantStderr {
					t.Fatalf("bounded stderr len = %d, want %d", len(res.Stderr), wantStderr)
				}
			})
		}
	})

	t.Run("overflow kills group drains and does not deadlock", func(t *testing.T) {
		pidPath := filepath.Join(t.TempDir(), "pid")
		childPIDPath := filepath.Join(t.TempDir(), "child-pid")
		helper := limitedNewHelper(t, limitedHelperConfig{
			Mode:         "write",
			StdoutBytes:  LimitedQiiStdoutBytes * 2,
			PIDPath:      pidPath,
			ChildPIDPath: childPIDPath,
			Block:        true,
		})
		limitedUseHooks(t, helper, LimitedQueryTimeout)

		res, err := limitedRunGuarded(t, context.Background(), "pacman", limitedQiiArgs, 10*time.Second)
		if !errors.Is(err, ErrOutputLimit) {
			t.Fatalf("Run() error = %v, want ErrOutputLimit", err)
		}
		if int64(len(res.Stdout)) > LimitedQiiStdoutBytes {
			t.Fatalf("captured stdout len = %d exceeds cap %d", len(res.Stdout), LimitedQiiStdoutBytes)
		}
		pid := limitedReadPID(t, pidPath)
		childPID := limitedReadPID(t, childPIDPath)
		limitedAssertPIDGone(t, pid)
		limitedAssertPIDGone(t, childPID)
	})
}

func TestLimitedExecRunnerDeadlineAndCancellation(t *testing.T) {
	if LimitedQueryTimeout != 10*time.Second || LimitedAcquireTimeout != 20*time.Second {
		t.Fatalf("production deadlines = (%v, %v), want (10s, 20s)", LimitedQueryTimeout, LimitedAcquireTimeout)
	}

	t.Run("internal per-query deadline", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "started")
		pidPath := filepath.Join(t.TempDir(), "pid")
		helper := limitedNewHelper(t, limitedHelperConfig{
			Mode:       "block",
			MarkerPath: marker,
			PIDPath:    pidPath,
		})
		limitedUseHooks(t, helper, 500*time.Millisecond)

		res, err := limitedRunGuarded(t, context.Background(), "pacman", limitedQiiArgs, 5*time.Second)
		if !errors.Is(err, ErrQueryDeadline) {
			t.Fatalf("Run() error = %v, want ErrQueryDeadline", err)
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Run() error = %v must not masquerade as caller context error", err)
		}
		if res.Stdout != "" || res.Stderr != "" {
			t.Fatalf("Run() captured output on blocked helper: stdout=%d stderr=%d", len(res.Stdout), len(res.Stderr))
		}
		limitedWaitForFile(t, marker, time.Second)
		limitedAssertPIDGone(t, limitedReadPID(t, pidPath))
	})

	t.Run("caller total acquisition deadline propagates", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "started")
		pidPath := filepath.Join(t.TempDir(), "pid")
		helper := limitedNewHelper(t, limitedHelperConfig{
			Mode:       "block",
			MarkerPath: marker,
			PIDPath:    pidPath,
		})
		limitedUseHooks(t, helper, 5*time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()

		res, err := limitedRunGuarded(t, ctx, "pacman", limitedQiiArgs, 5*time.Second)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Run() error = %v, want context.DeadlineExceeded", err)
		}
		if errors.Is(err, ErrQueryDeadline) {
			t.Fatalf("Run() error = %v must not be internal ErrQueryDeadline", err)
		}
		if res.Stdout != "" || res.Stderr != "" {
			t.Fatalf("Run() captured output on blocked helper: stdout=%d stderr=%d", len(res.Stdout), len(res.Stderr))
		}
		limitedWaitForFile(t, marker, time.Second)
		limitedAssertPIDGone(t, limitedReadPID(t, pidPath))
	})

	t.Run("caller cancellation before start does not spawn", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "started")
		helper := limitedNewHelper(t, limitedHelperConfig{
			Mode:       "touch",
			MarkerPath: marker,
		})
		limitedUseHooks(t, helper, LimitedQueryTimeout)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		res, err := limitedRunGuarded(t, ctx, "pacman", limitedQiiArgs, 5*time.Second)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
		if res != (Result{}) {
			t.Fatalf("Run() result = %+v, want zero", res)
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatalf("helper marker exists after canceled prestart (stat err=%v)", statErr)
		}
	})

	t.Run("caller expired deadline before start does not spawn", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "started")
		helper := limitedNewHelper(t, limitedHelperConfig{
			Mode:       "touch",
			MarkerPath: marker,
		})
		limitedUseHooks(t, helper, LimitedQueryTimeout)
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()

		res, err := limitedRunGuarded(t, ctx, "pacman", limitedQiiArgs, 5*time.Second)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Run() error = %v, want context.DeadlineExceeded", err)
		}
		if errors.Is(err, ErrQueryDeadline) {
			t.Fatalf("Run() error = %v must not be internal ErrQueryDeadline", err)
		}
		if res != (Result{}) {
			t.Fatalf("Run() result = %+v, want zero", res)
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatalf("helper marker exists after expired prestart (stat err=%v)", statErr)
		}
	})

	t.Run("caller cancellation during execution stops child", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "started")
		pidPath := filepath.Join(t.TempDir(), "pid")
		helper := limitedNewHelper(t, limitedHelperConfig{
			Mode:       "block",
			MarkerPath: marker,
			PIDPath:    pidPath,
		})
		limitedUseHooks(t, helper, 5*time.Second)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		done := make(chan limitedRunOutcome, 1)
		go func() {
			res, err := (LimitedExecRunner{}).Run(ctx, "pacman", limitedQiiArgs...)
			done <- limitedRunOutcome{res: res, err: err}
		}()
		limitedWaitForFile(t, marker, 5*time.Second)
		cancel()

		var out limitedRunOutcome
		select {
		case out = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Run() did not return after cancellation")
		}
		if !errors.Is(out.err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", out.err)
		}
		if errors.Is(out.err, ErrQueryDeadline) {
			t.Fatalf("Run() error = %v must not be internal ErrQueryDeadline", out.err)
		}
		if out.res.Stdout != "" || out.res.Stderr != "" {
			t.Fatalf("Run() captured output on canceled helper: stdout=%d stderr=%d", len(out.res.Stdout), len(out.res.Stderr))
		}
		limitedAssertPIDGone(t, limitedReadPID(t, pidPath))
	})

	t.Run("nil context is deterministic and does not spawn", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "started")
		helper := limitedNewHelper(t, limitedHelperConfig{
			Mode:       "touch",
			MarkerPath: marker,
		})
		limitedUseHooks(t, helper, LimitedQueryTimeout)

		res, err := limitedRunGuarded(t, nil, "pacman", limitedQiiArgs, 5*time.Second)
		if !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("Run() error = %v, want ErrInvalidArgument", err)
		}
		if res != (Result{}) {
			t.Fatalf("Run() result = %+v, want zero", res)
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatalf("helper marker exists after nil context (stat err=%v)", statErr)
		}
	})
}

func TestLimitedExecRunnerMissingBinaryAndResultContract(t *testing.T) {
	t.Run("missing fixed executable returns bounded error", func(t *testing.T) {
		missingDir := t.TempDir()
		missing := filepath.Join(missingDir, "missing-pacman")
		fakeBin := t.TempDir()
		fakeMarker := filepath.Join(t.TempDir(), "fake-pacman-ran")
		script := "#!/bin/sh\necho ran > " + limitedShellQuote(fakeMarker) + "\n"
		if err := os.WriteFile(filepath.Join(fakeBin, "pacman"), []byte(script), 0o755); err != nil {
			t.Fatalf("write fake PATH pacman: %v", err)
		}
		t.Setenv("PATH", fakeBin)
		t.Setenv("SECRET_CANARY", "must-not-leak")

		limitedUseHooks(t, missing, LimitedQueryTimeout)
		res, err := limitedRunGuarded(t, context.Background(), "pacman", limitedQiiArgs, 5*time.Second)
		if err == nil {
			t.Fatal("Run() error = nil, want bounded missing executable error")
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Errorf("errors.Is(err, os.ErrNotExist) = false for %v", err)
		}
		if !errors.Is(err, exec.ErrNotFound) {
			t.Errorf("errors.Is(err, exec.ErrNotFound) = false for %v", err)
		}
		if !errors.Is(err, syscall.ENOENT) {
			t.Errorf("errors.Is(err, syscall.ENOENT) = false for %v", err)
		}
		if res != (Result{}) {
			t.Errorf("Run() result = %+v, want zero", res)
		}
		msg := err.Error()
		if msg != "pacman: limited executable unavailable" {
			t.Errorf("error text = %q, want fixed bounded message", msg)
		}
		for _, leak := range []string{missing, missingDir, fakeBin, fakeMarker, "PATH", "SECRET_CANARY", "must-not-leak", "/"} {
			if strings.Contains(msg, leak) {
				t.Errorf("error text %q leaks %q", msg, leak)
			}
		}
		if _, statErr := os.Stat(fakeMarker); !os.IsNotExist(statErr) {
			t.Errorf("PATH fake pacman executed (marker stat err=%v)", statErr)
		}
	})

	t.Run("normal exit captures bounded result", func(t *testing.T) {
		helper := limitedNewHelper(t, limitedHelperConfig{
			Mode:       "write",
			StdoutText: "out-data",
			StderrText: "err-data",
			ExitCode:   0,
		})
		limitedUseHooks(t, helper, LimitedQueryTimeout)
		res, err := limitedRunGuarded(t, context.Background(), "pacman", limitedQiiArgs, 5*time.Second)
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		want := Result{Stdout: "out-data", Stderr: "err-data", ExitCode: 0}
		if res != want {
			t.Fatalf("Run() result = %+v, want %+v", res, want)
		}
	})

	t.Run("empty successful result", func(t *testing.T) {
		helper := limitedNewHelper(t, limitedHelperConfig{Mode: "write"})
		limitedUseHooks(t, helper, LimitedQueryTimeout)
		res, err := limitedRunGuarded(t, context.Background(), "pacman", limitedSlqArgs, 5*time.Second)
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if res != (Result{}) {
			t.Fatalf("Run() result = %+v, want zero", res)
		}
	})

	t.Run("nonzero exit mirrors ExecRunner contract with bounded error", func(t *testing.T) {
		helper := limitedNewHelper(t, limitedHelperConfig{
			Mode:       "write",
			StdoutText: "out-data",
			StderrText: "RAW_SECRET_STDERR",
			ExitCode:   7,
		})
		limitedUseHooks(t, helper, LimitedQueryTimeout)
		res, err := limitedRunGuarded(t, context.Background(), "pacman", limitedQiiArgs, 5*time.Second)
		if err == nil {
			t.Fatal("Run() error = nil, want nonzero exit error")
		}
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("error %T is not *exec.ExitError: %v", err, err)
		}
		if exitErr.ExitCode() != 7 {
			t.Fatalf("ExitError.ExitCode() = %d, want 7", exitErr.ExitCode())
		}
		want := Result{Stdout: "out-data", Stderr: "RAW_SECRET_STDERR", ExitCode: 7}
		if res != want {
			t.Fatalf("Run() result = %+v, want %+v", res, want)
		}
		msg := err.Error()
		if !strings.Contains(msg, "exit status 7") {
			t.Fatalf("error text = %q, want bounded exit status", msg)
		}
		for _, leak := range []string{"RAW_SECRET_STDERR", "out-data", "pacman"} {
			if strings.Contains(msg, leak) {
				t.Errorf("error text %q leaks %q", msg, leak)
			}
		}
	})
}

func TestLimitedExecRunnerRejectsInvalidQueries(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "spawned")
	helper := limitedNewHelper(t, limitedHelperConfig{
		Mode:       "touch",
		MarkerPath: marker,
	})
	limitedUseHooks(t, helper, LimitedQueryTimeout)

	cases := []struct {
		name string
		cmd  string
		args []string
	}{
		{name: "wrong executable name", cmd: "sudo", args: limitedQiiArgs},
		{name: "absolute name rejected", cmd: "/usr/bin/pacman", args: limitedQiiArgs},
		{name: "empty name", cmd: "", args: limitedQiiArgs},
		{name: "empty args", cmd: "pacman", args: nil},
		{name: "missing color flag", cmd: "pacman", args: []string{"-Qii"}},
		{name: "color equals form", cmd: "pacman", args: []string{"-Qii", "--color=never"}},
		{name: "wrong color value", cmd: "pacman", args: []string{"-Qii", "--color", "always"}},
		{name: "qii extra operand", cmd: "pacman", args: []string{"-Qii", "--color", "never", "extra"}},
		{name: "qii reordered", cmd: "pacman", args: []string{"--color", "never", "-Qii"}},
		{name: "refresh rejected", cmd: "pacman", args: []string{"-Syy", "--color", "never"}},
		{name: "slq extra operand", cmd: "pacman", args: []string{"-Slq", "--color", "never", "core"}},
		{name: "slq missing color", cmd: "pacman", args: []string{"-Slq", "never"}},
		{name: "config override rejected", cmd: "pacman", args: []string{"-Qii", "--color", "never", "--config", "/tmp/x"}},
		{name: "root override rejected", cmd: "pacman", args: []string{"-Qii", "--color", "never", "--root", "/tmp/x"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.Remove(marker); err != nil && !os.IsNotExist(err) {
				t.Fatalf("remove marker: %v", err)
			}
			res, err := limitedRunGuarded(t, context.Background(), tc.cmd, tc.args, 5*time.Second)
			if !errors.Is(err, ErrInvalidQuery) {
				t.Fatalf("Run() error = %v, want ErrInvalidQuery", err)
			}
			if res != (Result{}) {
				t.Fatalf("Run() result = %+v, want zero", res)
			}
			if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
				t.Fatalf("helper spawned for invalid query (marker stat err=%v)", statErr)
			}
		})
	}
}

func TestLimitedExecRunnerNoPublicOverrideSeam(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller(0) failed")
	}
	sourcePath := filepath.Join(filepath.Dir(thisFile), "limited_runner.go")
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, sourcePath, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", sourcePath, err)
	}

	wantExportedConsts := map[string]bool{
		"LimitedPacmanPath":      true,
		"LimitedQueryTimeout":    true,
		"LimitedAcquireTimeout":  true,
		"LimitedQiiStdoutBytes":  true,
		"LimitedQiiStderrBytes":  true,
		"LimitedSyncStdoutBytes": true,
		"LimitedSyncStderrBytes": true,
	}
	wantExportedVars := map[string]bool{
		"ErrOutputLimit":   true,
		"ErrQueryDeadline": true,
		"ErrInvalidQuery":  true,
	}
	wantAllVars := map[string]bool{
		"ErrOutputLimit":      true,
		"ErrQueryDeadline":    true,
		"ErrInvalidQuery":     true,
		"limitedPacmanPath":   true,
		"limitedQueryTimeout": true,
	}
	wantExportedTypes := map[string]bool{
		"LimitedExecRunner": true,
	}

	gotExportedConsts := map[string]bool{}
	gotExportedVars := map[string]bool{}
	gotAllVars := map[string]bool{}
	gotVarInits := map[string]ast.Expr{}
	gotExportedTypes := map[string]bool{}

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.ValueSpec:
					for i, ident := range s.Names {
						switch d.Tok {
						case token.CONST:
							if ident.IsExported() {
								gotExportedConsts[ident.Name] = true
							}
						case token.VAR:
							gotAllVars[ident.Name] = true
							if i < len(s.Values) {
								gotVarInits[ident.Name] = s.Values[i]
							}
							if ident.IsExported() {
								gotExportedVars[ident.Name] = true
							}
						default:
							t.Errorf("unexpected package-level declaration kind %v for %s", d.Tok, ident.Name)
						}
					}
				case *ast.TypeSpec:
					if s.Name.IsExported() {
						gotExportedTypes[s.Name.Name] = true
					}
					if st, ok := s.Type.(*ast.StructType); ok && st.Fields != nil {
						for _, field := range st.Fields.List {
							for _, name := range field.Names {
								if name.IsExported() {
									t.Errorf("exported struct field %s.%s", s.Name.Name, name.Name)
								}
							}
						}
					}
				}
			}
		case *ast.FuncDecl:
			if d.Recv == nil {
				if d.Name.IsExported() {
					t.Errorf("unexpected exported package function %s", d.Name.Name)
				}
				continue
			}
			recvName := limitedReceiverTypeName(d)
			if d.Name.IsExported() {
				if recvName == "LimitedExecRunner" && d.Name.Name == "Run" {
					continue
				}
				if token.IsExported(recvName) {
					t.Errorf("unexpected exported method %s.%s", recvName, d.Name.Name)
				}
			}
		}
	}

	if !reflect.DeepEqual(gotExportedConsts, wantExportedConsts) {
		t.Errorf("exported consts = %v, want %v", gotExportedConsts, wantExportedConsts)
	}
	if !reflect.DeepEqual(gotExportedVars, wantExportedVars) {
		t.Errorf("exported vars = %v, want %v", gotExportedVars, wantExportedVars)
	}
	if !reflect.DeepEqual(gotAllVars, wantAllVars) {
		t.Errorf("package vars = %v, want %v", gotAllVars, wantAllVars)
	}
	if !reflect.DeepEqual(gotExportedTypes, wantExportedTypes) {
		t.Errorf("exported types = %v, want %v", gotExportedTypes, wantExportedTypes)
	}

	if init, ok := gotVarInits["limitedPacmanPath"].(*ast.Ident); !ok || init.Name != "LimitedPacmanPath" {
		t.Errorf("limitedPacmanPath initializer = %T %v, want LimitedPacmanPath constant", gotVarInits["limitedPacmanPath"], gotVarInits["limitedPacmanPath"])
	}
	if init, ok := gotVarInits["limitedQueryTimeout"].(*ast.Ident); !ok || init.Name != "LimitedQueryTimeout" {
		t.Errorf("limitedQueryTimeout initializer = %T %v, want LimitedQueryTimeout constant", gotVarInits["limitedQueryTimeout"], gotVarInits["limitedQueryTimeout"])
	}

	for _, typeSpec := range file.Decls {
		gen, ok := typeSpec.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok || ts.Name.Name != "LimitedExecRunner" {
				continue
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				t.Fatalf("LimitedExecRunner is %T, want struct", ts.Type)
			}
			if st.Fields != nil && len(st.Fields.List) != 0 {
				t.Fatalf("LimitedExecRunner has %d fields, want zero override fields", len(st.Fields.List))
			}
		}
	}

	bannedCalls := map[string]bool{
		"os.Getenv":      true,
		"os.LookupEnv":   true,
		"os.Environ":     true,
		"os.Setenv":      true,
		"exec.LookPath":  true,
		"exec.Command":   true,
		"syscall.Exec":   true,
		"syscall.Getenv": true,
	}
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		full := pkg.Name + "." + sel.Sel.Name
		if bannedCalls[full] {
			t.Errorf("limited_runner.go calls forbidden override/lookup seam %s", full)
		}
		return true
	})
	for _, imp := range file.Imports {
		if imp.Path.Value == `"flag"` {
			t.Errorf("limited_runner.go imports flag package")
		}
	}

	typ := reflect.TypeOf(LimitedExecRunner{})
	if typ.NumField() != 0 {
		t.Errorf("LimitedExecRunner has %d exported fields, want 0", typ.NumField())
	}
	if typ.NumMethod() != 1 || typ.Method(0).Name != "Run" {
		t.Errorf("LimitedExecRunner exported methods = %v, want only Run", typ)
	}
}

func limitedReceiverTypeName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	expr := fn.Recv.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if ident, ok := expr.(*ast.Ident); ok {
		return ident.Name
	}
	return ""
}
