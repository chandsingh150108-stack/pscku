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

const (
	indLimitedHelperName  = "__pscku_independent_limited_helper__"
	indLimitedChildMarker = "__pscku_independent_limited_child__"
	indLimitedConfigName  = "independent_limited_helper.json"
)

var (
	indLimitedQiiArgs = []string{"-Qii", "--color", "never"}
	indLimitedSlqArgs = []string{"-Slq", "--color", "never"}
)

func init() {
	if filepath.Base(os.Args[0]) != indLimitedHelperName {
		return
	}
	code := indLimitedHelperMain()
	limitedDisableHelperCoverageWarning(os.Args[0])
	os.Exit(code)
}

type indLimitedHelperConfig struct {
	Mode         string `json:"mode"`
	ResultPath   string `json:"result_path,omitempty"`
	MarkerPath   string `json:"marker_path,omitempty"`
	PIDPath      string `json:"pid_path,omitempty"`
	ChildPIDPath string `json:"child_pid_path,omitempty"`
	StdoutText   string `json:"stdout_text,omitempty"`
	StderrText   string `json:"stderr_text,omitempty"`
	StdoutBytes  int64  `json:"stdout_bytes,omitempty"`
	StderrBytes  int64  `json:"stderr_bytes,omitempty"`
	SpawnChild   bool   `json:"spawn_child,omitempty"`
	Block        bool   `json:"block,omitempty"`
	ExitCode     int    `json:"exit_code,omitempty"`
}

type indLimitedInspect struct {
	Cwd      string   `json:"cwd"`
	CwdErr   string   `json:"cwd_err,omitempty"`
	Args     []string `json:"args"`
	Env      []string `json:"env"`
	Stdin    string   `json:"stdin"`
	StdinErr string   `json:"stdin_err,omitempty"`
	Fd0      string   `json:"fd0"`
	Fd0Err   string   `json:"fd0_err,omitempty"`
	PID      int      `json:"pid"`
	PGID     int      `json:"pgid"`
}

func indLimitedHelperMain() int {
	if len(os.Args) > 1 && os.Args[1] == indLimitedChildMarker {
		time.Sleep(60 * time.Second)
		return 0
	}
	dir := filepath.Dir(os.Args[0])
	raw, err := os.ReadFile(filepath.Join(dir, indLimitedConfigName))
	if err != nil {
		return 71
	}
	var cfg indLimitedHelperConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return 72
	}
	if cfg.PIDPath != "" {
		if err := os.WriteFile(cfg.PIDPath, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
			return 73
		}
	}
	if cfg.SpawnChild {
		child := exec.Command(os.Args[0], indLimitedChildMarker)
		child.Stdin = nil
		child.Stdout = os.Stdout
		child.Stderr = os.Stderr
		if err := child.Start(); err != nil {
			return 74
		}
		defer func() {
			_ = child.Process.Kill()
			_, _ = child.Process.Wait()
		}()
		if cfg.ChildPIDPath != "" {
			if err := os.WriteFile(cfg.ChildPIDPath, []byte(strconv.Itoa(child.Process.Pid)), 0o600); err != nil {
				return 75
			}
		}
	}
	if cfg.MarkerPath != "" {
		if err := os.WriteFile(cfg.MarkerPath, []byte("spawned"), 0o600); err != nil {
			return 76
		}
	}
	switch cfg.Mode {
	case "inspect":
		if cfg.ResultPath == "" {
			return 77
		}
		cwd, cwdErr := os.Getwd()
		stdinData, stdinErr := io.ReadAll(os.Stdin)
		fd0, fd0Err := os.Readlink("/proc/self/fd/0")
		report := indLimitedInspect{
			Cwd:   cwd,
			Args:  append([]string(nil), os.Args[1:]...),
			Env:   os.Environ(),
			Stdin: string(stdinData),
			Fd0:   fd0,
			PID:   os.Getpid(),
			PGID:  syscall.Getpgrp(),
		}
		if cwdErr != nil {
			report.CwdErr = cwdErr.Error()
		}
		if stdinErr != nil {
			report.StdinErr = stdinErr.Error()
		}
		if fd0Err != nil {
			report.Fd0Err = fd0Err.Error()
		}
		out, err := json.Marshal(report)
		if err != nil {
			return 78
		}
		if err := os.WriteFile(cfg.ResultPath, out, 0o600); err != nil {
			return 79
		}
		return cfg.ExitCode
	case "run":
		indLimitedEmit(os.Stdout, cfg.StdoutText, cfg.StdoutBytes, 'o')
		indLimitedEmit(os.Stderr, cfg.StderrText, cfg.StderrBytes, 'e')
		if cfg.Block {
			time.Sleep(60 * time.Second)
		}
		return cfg.ExitCode
	default:
		return 80
	}
}

func indLimitedEmit(f *os.File, text string, count int64, fill byte) {
	if text != "" {
		_, _ = f.WriteString(text)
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

func indLimitedNewHelper(t *testing.T, cfg indLimitedHelperConfig) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	if exe, err = filepath.Abs(exe); err != nil {
		t.Fatalf("filepath.Abs: %v", err)
	}
	dir := t.TempDir()
	helper := filepath.Join(dir, indLimitedHelperName)
	if err := os.Symlink(exe, helper); err != nil {
		t.Fatalf("symlink helper: %v", err)
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal helper config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, indLimitedConfigName), data, 0o600); err != nil {
		t.Fatalf("write helper config: %v", err)
	}
	return helper
}

func indLimitedSetHooks(t *testing.T, helperPath string, timeout time.Duration) {
	t.Helper()
	oldPath, oldTimeout := limitedPacmanPath, limitedQueryTimeout
	limitedPacmanPath = helperPath
	limitedQueryTimeout = timeout
	t.Cleanup(func() {
		limitedPacmanPath = oldPath
		limitedQueryTimeout = oldTimeout
	})
}

func indLimitedRunWithin(t *testing.T, ctx context.Context, name string, args []string, guard time.Duration) (Result, error) {
	t.Helper()
	type outcome struct {
		res Result
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := (LimitedExecRunner{}).Run(ctx, name, args...)
		done <- outcome{res: res, err: err}
	}()
	select {
	case out := <-done:
		return out.res, out.err
	case <-time.After(guard):
		t.Fatalf("LimitedExecRunner.Run did not return within %v", guard)
		return Result{}, nil
	}
}

func indLimitedWaitForFile(t *testing.T, path string, timeout time.Duration) {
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

func indLimitedReadPID(t *testing.T, path string) int {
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

func indLimitedProcessGone(pid int) bool {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return os.IsNotExist(err) || errors.Is(err, syscall.ESRCH)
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

func indLimitedAssertGone(t *testing.T, pid int) {
	t.Helper()
	defer func() {
		if !indLimitedProcessGone(pid) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if indLimitedProcessGone(pid) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("process %d survived runner cleanup", pid)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func indLimitedAssertFill(t *testing.T, got string, fill byte) {
	t.Helper()
	for i := 0; i < len(got); i++ {
		if got[i] != fill {
			t.Fatalf("byte at %d = %q, want %q (len=%d)", i, got[i], fill, len(got))
		}
	}
}

func indLimitedQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func TestIndependentLimitedFixedBinding(t *testing.T) {
	if LimitedPacmanPath != "/usr/bin/pacman" {
		t.Fatalf("LimitedPacmanPath = %q", LimitedPacmanPath)
	}
	if LimitedQueryTimeout != 10*time.Second || LimitedAcquireTimeout != 20*time.Second {
		t.Fatalf("timeouts = (%v, %v)", LimitedQueryTimeout, LimitedAcquireTimeout)
	}
	if limitedPacmanPath != LimitedPacmanPath || limitedQueryTimeout != LimitedQueryTimeout {
		t.Fatalf("hook defaults = (%q, %v), want constants", limitedPacmanPath, limitedQueryTimeout)
	}

	for k, v := range map[string]string{
		"PATH":              "/nonexistent/evil-bin",
		"LD_PRELOAD":        "/evil/preload.so",
		"LD_LIBRARY_PATH":   "/evil/lib",
		"BASH_ENV":          "/evil/bash_env",
		"ENV":               "/evil/env",
		"PACMAN_AUTH":       "/evil/auth",
		"SUDO_ASKPASS":      "/evil/askpass",
		"SUDO_USER":         "indep-evil",
		"PSCKU_TOKEN":       "indep-secret-canary",
		"HTTP_PROXY":        "http://proxy.invalid:8080",
		"HTTPS_PROXY":       "http://proxy.invalid:8443",
		"NO_COLOR":          "1",
		"COLUMNS":           "20",
		"SECRET_CANARY_ENV": "must-not-reach-child",
	} {
		t.Setenv(k, v)
	}

	fakeDir := t.TempDir()
	fakeMarker := filepath.Join(t.TempDir(), "path-pacman-ran")
	script := "#!/bin/sh\nprintf ran > " + indLimitedQuote(fakeMarker) + "\n"
	if err := os.WriteFile(filepath.Join(fakeDir, "pacman"), []byte(script), 0o755); err != nil {
		t.Fatalf("write PATH pacman: %v", err)
	}
	t.Setenv("PATH", fakeDir)

	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "qii", args: indLimitedQiiArgs},
		{name: "slq", args: indLimitedSlqArgs},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resultPath := filepath.Join(t.TempDir(), "inspect.json")
			helper := indLimitedNewHelper(t, indLimitedHelperConfig{
				Mode:       "inspect",
				ResultPath: resultPath,
			})
			indLimitedSetHooks(t, helper, LimitedQueryTimeout)

			res, err := indLimitedRunWithin(t, context.Background(), "pacman", tc.args, 6*time.Second)
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}
			if res != (Result{}) {
				t.Fatalf("Run() result = %+v, want zero", res)
			}
			raw, err := os.ReadFile(resultPath)
			if err != nil {
				t.Fatalf("read inspect result: %v", err)
			}
			var got indLimitedInspect
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatalf("decode inspect result: %v", err)
			}
			if got.CwdErr != "" || got.Cwd != "/" {
				t.Fatalf("cwd = %q (err %q), want /", got.Cwd, got.CwdErr)
			}
			if !reflect.DeepEqual(got.Args, tc.args) {
				t.Fatalf("argv = %v, want %v", got.Args, tc.args)
			}
			if len(got.Env) != 2 {
				t.Fatalf("env = %v, want exactly LC_ALL=C and LANG=C", got.Env)
			}
			seen := map[string]int{}
			for _, entry := range got.Env {
				seen[entry]++
			}
			if seen["LC_ALL=C"] != 1 || seen["LANG=C"] != 1 {
				t.Fatalf("env = %v, want exactly LC_ALL=C and LANG=C", got.Env)
			}
			if got.Stdin != "" || got.StdinErr != "" {
				t.Fatalf("stdin = %q (err %q), want empty", got.Stdin, got.StdinErr)
			}
			if got.Fd0Err != "" || got.Fd0 != "/dev/null" {
				t.Fatalf("stdin fd0 = %q (err %q), want /dev/null", got.Fd0, got.Fd0Err)
			}
			if got.PID <= 0 || got.PGID != got.PID {
				t.Fatalf("pid=%d pgid=%d, want process-group leader", got.PID, got.PGID)
			}
		})
	}
	if _, err := os.Stat(fakeMarker); !os.IsNotExist(err) {
		t.Fatalf("PATH-resolved fake pacman ran (stat err=%v)", err)
	}
}

func TestIndependentLimitedRejectsNonFixedQueries(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "spawned")
	helper := indLimitedNewHelper(t, indLimitedHelperConfig{Mode: "run", MarkerPath: marker})
	indLimitedSetHooks(t, helper, LimitedQueryTimeout)

	cases := []struct {
		name string
		cmd  string
		args []string
	}{
		{name: "wrong name sh", cmd: "sh", args: indLimitedQiiArgs},
		{name: "wrong name bash", cmd: "bash", args: indLimitedQiiArgs},
		{name: "wrong name sudo", cmd: "sudo", args: indLimitedQiiArgs},
		{name: "wrong name case", cmd: "PACMAN", args: indLimitedQiiArgs},
		{name: "absolute name", cmd: "/usr/bin/pacman", args: indLimitedQiiArgs},
		{name: "empty name", cmd: "", args: indLimitedQiiArgs},
		{name: "shell injection name", cmd: "pacman; touch " + marker, args: indLimitedQiiArgs},
		{name: "no args", cmd: "pacman", args: nil},
		{name: "missing color arg", cmd: "pacman", args: []string{"-Qii", "--color"}},
		{name: "color equals form", cmd: "pacman", args: []string{"-Qii", "--color=never"}},
		{name: "wrong color value", cmd: "pacman", args: []string{"-Qii", "--color", "always"}},
		{name: "reordered args", cmd: "pacman", args: []string{"--color", "never", "-Qii"}},
		{name: "qii operand", cmd: "pacman", args: []string{"-Qii", "--color", "never", "core"}},
		{name: "qii double dash", cmd: "pacman", args: []string{"-Qii", "--color", "never", "--"}},
		{name: "slq operand", cmd: "pacman", args: []string{"-Slq", "--color", "never", "core"}},
		{name: "slq missing color", cmd: "pacman", args: []string{"-Slq", "never"}},
		{name: "refresh rejected", cmd: "pacman", args: []string{"-Syy", "--color", "never"}},
		{name: "other query rejected", cmd: "pacman", args: []string{"-Qi", "--color", "never"}},
		{name: "config override", cmd: "pacman", args: []string{"-Qii", "--color", "never", "--config", "/tmp/evil.conf"}},
		{name: "root override", cmd: "pacman", args: []string{"-Qii", "--color", "never", "--root", "/tmp/evil-root"}},
		{name: "dbpath override", cmd: "pacman", args: []string{"-Slq", "--color", "never", "--dbpath", "/tmp/evil-db"}},
		{name: "shell token arg", cmd: "pacman", args: []string{"-Slq", "--color", "never;touch " + marker}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.Remove(marker); err != nil && !os.IsNotExist(err) {
				t.Fatalf("remove marker: %v", err)
			}
			res, err := indLimitedRunWithin(t, context.Background(), tc.cmd, tc.args, 5*time.Second)
			if !errors.Is(err, ErrInvalidQuery) {
				t.Fatalf("Run() error = %v, want ErrInvalidQuery", err)
			}
			if err.Error() != ErrInvalidQuery.Error() {
				t.Fatalf("Run() error text = %q, want sentinel text", err.Error())
			}
			if res != (Result{}) {
				t.Fatalf("Run() result = %+v, want zero", res)
			}
			if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
				t.Fatalf("helper spawned for invalid query (stat err=%v)", statErr)
			}
		})
	}
}

func TestIndependentLimitedCapsAndOverflow(t *testing.T) {
	type capCase struct {
		name       string
		args       []string
		stdoutCap  int64
		stderrCap  int64
		writeOut   bool
		limitToUse int64
	}
	cases := []capCase{
		{name: "qii stdout", args: indLimitedQiiArgs, stdoutCap: LimitedQiiStdoutBytes, writeOut: true, limitToUse: LimitedQiiStdoutBytes},
		{name: "qii stderr", args: indLimitedQiiArgs, stderrCap: LimitedQiiStderrBytes, writeOut: false, limitToUse: LimitedQiiStderrBytes},
		{name: "slq stdout", args: indLimitedSlqArgs, stdoutCap: LimitedSyncStdoutBytes, writeOut: true, limitToUse: LimitedSyncStdoutBytes},
		{name: "slq stderr", args: indLimitedSlqArgs, stderrCap: LimitedSyncStderrBytes, writeOut: false, limitToUse: LimitedSyncStderrBytes},
	}

	for _, tc := range cases {
		t.Run(tc.name+" exact cap accepted", func(t *testing.T) {
			cfg := indLimitedHelperConfig{Mode: "run"}
			if tc.writeOut {
				cfg.StdoutBytes = tc.limitToUse
			} else {
				cfg.StderrBytes = tc.limitToUse
			}
			helper := indLimitedNewHelper(t, cfg)
			indLimitedSetHooks(t, helper, LimitedQueryTimeout)

			res, err := indLimitedRunWithin(t, context.Background(), "pacman", tc.args, 12*time.Second)
			if err != nil {
				t.Fatalf("Run() at exact cap error = %v, want nil", err)
			}
			if res.ExitCode != 0 {
				t.Fatalf("ExitCode = %d, want 0", res.ExitCode)
			}
			if tc.writeOut {
				if int64(len(res.Stdout)) != tc.limitToUse {
					t.Fatalf("stdout len = %d, want %d", len(res.Stdout), tc.limitToUse)
				}
				if len(res.Stderr) != 0 {
					t.Fatalf("stderr len = %d, want 0", len(res.Stderr))
				}
				indLimitedAssertFill(t, res.Stdout, 'o')
			} else {
				if int64(len(res.Stderr)) != tc.limitToUse {
					t.Fatalf("stderr len = %d, want %d", len(res.Stderr), tc.limitToUse)
				}
				if len(res.Stdout) != 0 {
					t.Fatalf("stdout len = %d, want 0", len(res.Stdout))
				}
				indLimitedAssertFill(t, res.Stderr, 'e')
			}
		})

		t.Run(tc.name+" cap plus one rejected", func(t *testing.T) {
			cfg := indLimitedHelperConfig{Mode: "run"}
			if tc.writeOut {
				cfg.StdoutBytes = tc.limitToUse + 1
			} else {
				cfg.StderrBytes = tc.limitToUse + 1
			}
			helper := indLimitedNewHelper(t, cfg)
			indLimitedSetHooks(t, helper, LimitedQueryTimeout)

			res, err := indLimitedRunWithin(t, context.Background(), "pacman", tc.args, 12*time.Second)
			if !errors.Is(err, ErrOutputLimit) {
				t.Fatalf("Run() error = %v, want ErrOutputLimit", err)
			}
			if err.Error() != ErrOutputLimit.Error() || len(err.Error()) > 128 {
				t.Fatalf("Run() error text = %q, want bounded sentinel", err.Error())
			}
			if int64(len(res.Stdout)) > tc.stdoutCap {
				t.Fatalf("captured stdout len %d exceeds cap %d", len(res.Stdout), tc.stdoutCap)
			}
			if int64(len(res.Stderr)) > tc.stderrCap {
				t.Fatalf("captured stderr len %d exceeds cap %d", len(res.Stderr), tc.stderrCap)
			}
		})
	}
}

func TestIndependentLimitedCleanupTimeoutAndCancellation(t *testing.T) {
	newBlockingHelper := func(t *testing.T) (helper, marker, pidPath, childPIDPath string) {
		t.Helper()
		dir := t.TempDir()
		marker = filepath.Join(dir, "marker")
		pidPath = filepath.Join(dir, "pid")
		childPIDPath = filepath.Join(dir, "child-pid")
		helper = indLimitedNewHelper(t, indLimitedHelperConfig{
			Mode:         "run",
			MarkerPath:   marker,
			PIDPath:      pidPath,
			ChildPIDPath: childPIDPath,
			SpawnChild:   true,
			Block:        true,
		})
		return helper, marker, pidPath, childPIDPath
	}

	t.Run("overflow kills group drains and does not deadlock", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "marker")
		pidPath := filepath.Join(dir, "pid")
		childPIDPath := filepath.Join(dir, "child-pid")
		helper := indLimitedNewHelper(t, indLimitedHelperConfig{
			Mode:         "run",
			MarkerPath:   marker,
			PIDPath:      pidPath,
			ChildPIDPath: childPIDPath,
			SpawnChild:   true,
			StdoutBytes:  LimitedQiiStdoutBytes + 128*1024,
			Block:        true,
		})
		indLimitedSetHooks(t, helper, LimitedQueryTimeout)

		res, err := indLimitedRunWithin(t, context.Background(), "pacman", indLimitedQiiArgs, 12*time.Second)
		if !errors.Is(err, ErrOutputLimit) {
			t.Fatalf("Run() error = %v, want ErrOutputLimit", err)
		}
		if errors.Is(err, ErrQueryDeadline) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Run() error = %v unexpectedly masquerades as timeout/cancel", err)
		}
		if int64(len(res.Stdout)) > LimitedQiiStdoutBytes {
			t.Fatalf("captured stdout len %d exceeds cap %d", len(res.Stdout), LimitedQiiStdoutBytes)
		}
		indLimitedWaitForFile(t, marker, 2*time.Second)
		indLimitedAssertGone(t, indLimitedReadPID(t, pidPath))
		indLimitedAssertGone(t, indLimitedReadPID(t, childPIDPath))
	})

	t.Run("internal query deadline kills group", func(t *testing.T) {
		helper, marker, pidPath, childPIDPath := newBlockingHelper(t)
		indLimitedSetHooks(t, helper, 1*time.Second)

		res, err := indLimitedRunWithin(t, context.Background(), "pacman", indLimitedQiiArgs, 8*time.Second)
		if !errors.Is(err, ErrQueryDeadline) {
			t.Fatalf("Run() error = %v, want ErrQueryDeadline", err)
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Run() error = %v must not be caller context error", err)
		}
		if res.Stdout != "" || res.Stderr != "" {
			t.Fatalf("Run() captured output on blocked helper: stdout=%d stderr=%d", len(res.Stdout), len(res.Stderr))
		}
		indLimitedWaitForFile(t, marker, 2*time.Second)
		indLimitedAssertGone(t, indLimitedReadPID(t, pidPath))
		indLimitedAssertGone(t, indLimitedReadPID(t, childPIDPath))
	})

	t.Run("caller cancellation during execution kills group", func(t *testing.T) {
		helper, marker, pidPath, childPIDPath := newBlockingHelper(t)
		indLimitedSetHooks(t, helper, 5*time.Second)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		type outcome struct {
			res Result
			err error
		}
		done := make(chan outcome, 1)
		go func() {
			res, err := (LimitedExecRunner{}).Run(ctx, "pacman", indLimitedQiiArgs...)
			done <- outcome{res: res, err: err}
		}()
		indLimitedWaitForFile(t, marker, 4*time.Second)
		cancel()

		var out outcome
		select {
		case out = <-done:
		case <-time.After(8 * time.Second):
			t.Fatal("Run() did not return after caller cancellation")
		}
		if !errors.Is(out.err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", out.err)
		}
		if errors.Is(out.err, ErrQueryDeadline) {
			t.Fatalf("Run() error = %v must not be ErrQueryDeadline", out.err)
		}
		if out.res.Stdout != "" || out.res.Stderr != "" {
			t.Fatalf("Run() captured output on canceled helper: stdout=%d stderr=%d", len(out.res.Stdout), len(out.res.Stderr))
		}
		indLimitedAssertGone(t, indLimitedReadPID(t, pidPath))
		indLimitedAssertGone(t, indLimitedReadPID(t, childPIDPath))
	})

	t.Run("caller deadline during execution kills group", func(t *testing.T) {
		helper, marker, pidPath, childPIDPath := newBlockingHelper(t)
		indLimitedSetHooks(t, helper, 5*time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()

		type outcome struct {
			res Result
			err error
		}
		done := make(chan outcome, 1)
		go func() {
			res, err := (LimitedExecRunner{}).Run(ctx, "pacman", indLimitedQiiArgs...)
			done <- outcome{res: res, err: err}
		}()
		indLimitedWaitForFile(t, marker, 900*time.Millisecond)

		var out outcome
		select {
		case out = <-done:
		case <-time.After(8 * time.Second):
			t.Fatal("Run() did not return after caller deadline")
		}
		if !errors.Is(out.err, context.DeadlineExceeded) {
			t.Fatalf("Run() error = %v, want context.DeadlineExceeded", out.err)
		}
		if errors.Is(out.err, ErrQueryDeadline) {
			t.Fatalf("Run() error = %v must not be ErrQueryDeadline", out.err)
		}
		if out.res.Stdout != "" || out.res.Stderr != "" {
			t.Fatalf("Run() captured output on deadline helper: stdout=%d stderr=%d", len(out.res.Stdout), len(out.res.Stderr))
		}
		indLimitedAssertGone(t, indLimitedReadPID(t, pidPath))
		indLimitedAssertGone(t, indLimitedReadPID(t, childPIDPath))
	})
}

func TestIndependentLimitedNilAndPreCanceledContext(t *testing.T) {
	cases := []struct {
		name    string
		ctx     func() context.Context
		wantErr error
	}{
		{
			name:    "nil context",
			ctx:     func() context.Context { return nil },
			wantErr: ErrInvalidArgument,
		},
		{
			name: "canceled before start",
			ctx: func() context.Context {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx
			},
			wantErr: context.Canceled,
		},
		{
			name: "expired deadline before start",
			ctx: func() context.Context {
				ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
				t.Cleanup(cancel)
				return ctx
			},
			wantErr: context.DeadlineExceeded,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			marker := filepath.Join(dir, "marker")
			helper := indLimitedNewHelper(t, indLimitedHelperConfig{Mode: "run", MarkerPath: marker})
			indLimitedSetHooks(t, helper, LimitedQueryTimeout)

			res, err := indLimitedRunWithin(t, tc.ctx(), "pacman", indLimitedQiiArgs, 5*time.Second)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Run() error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != ErrInvalidArgument && errors.Is(err, ErrQueryDeadline) {
				t.Fatalf("Run() error = %v must not be ErrQueryDeadline", err)
			}
			if res != (Result{}) {
				t.Fatalf("Run() result = %+v, want zero", res)
			}
			if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
				t.Fatalf("helper spawned despite %s (stat err=%v)", tc.name, statErr)
			}
		})
	}
}

func TestIndependentLimitedMissingExecutable(t *testing.T) {
	secret := "INDEP_MISSING_SECRET_91"
	t.Setenv("SECRET_CANARY", secret)
	t.Setenv("PACMAN_AUTH", "/evil/auth")

	fakeDir := t.TempDir()
	fakeMarker := filepath.Join(t.TempDir(), "path-pacman-ran")
	script := "#!/bin/sh\nprintf ran > " + indLimitedQuote(fakeMarker) + "\n"
	if err := os.WriteFile(filepath.Join(fakeDir, "pacman"), []byte(script), 0o755); err != nil {
		t.Fatalf("write PATH pacman: %v", err)
	}
	t.Setenv("PATH", fakeDir)

	missingDir := t.TempDir()
	missing := filepath.Join(missingDir, "absent-pacman")

	t.Run("missing absolute executable", func(t *testing.T) {
		indLimitedSetHooks(t, missing, LimitedQueryTimeout)
		res, err := indLimitedRunWithin(t, context.Background(), "pacman", indLimitedQiiArgs, 5*time.Second)
		if err == nil {
			t.Fatal("Run() error = nil, want missing executable error")
		}
		if !errors.Is(err, exec.ErrNotFound) {
			t.Errorf("errors.Is(err, exec.ErrNotFound) = false for %v", err)
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Errorf("errors.Is(err, os.ErrNotExist) = false for %v", err)
		}
		if !errors.Is(err, syscall.ENOENT) {
			t.Errorf("errors.Is(err, syscall.ENOENT) = false for %v", err)
		}
		if res != (Result{}) {
			t.Fatalf("Run() result = %+v, want zero", res)
		}
		msg := err.Error()
		if msg != "pacman: limited executable unavailable" {
			t.Fatalf("Run() error text = %q, want bounded fixed message", msg)
		}
		for _, leak := range []string{missing, missingDir, fakeDir, fakeMarker, secret, "SECRET_CANARY", "PACMAN_AUTH", "/evil/auth", "/"} {
			if strings.Contains(msg, leak) {
				t.Errorf("error text %q leaks %q", msg, leak)
			}
		}
		if _, statErr := os.Stat(fakeMarker); !os.IsNotExist(statErr) {
			t.Errorf("PATH fake pacman executed (stat err=%v)", statErr)
		}
	})

	t.Run("relative executable is not resolved through PATH", func(t *testing.T) {
		indLimitedSetHooks(t, "pacman", LimitedQueryTimeout)
		res, err := indLimitedRunWithin(t, context.Background(), "pacman", indLimitedSlqArgs, 5*time.Second)
		if err == nil {
			t.Fatal("Run() error = nil, want rejected non-absolute executable")
		}
		if !errors.Is(err, exec.ErrNotFound) {
			t.Errorf("errors.Is(err, exec.ErrNotFound) = false for %v", err)
		}
		if res != (Result{}) {
			t.Fatalf("Run() result = %+v, want zero", res)
		}
		if msg := err.Error(); msg != "pacman: limited executable unavailable" {
			t.Fatalf("Run() error text = %q, want bounded fixed message", msg)
		}
		if _, statErr := os.Stat(fakeMarker); !os.IsNotExist(statErr) {
			t.Errorf("PATH fake pacman executed (stat err=%v)", statErr)
		}
	})
}

func TestIndependentLimitedNoPublicOverrideOrLookup(t *testing.T) {
	if LimitedPacmanPath != "/usr/bin/pacman" {
		t.Fatalf("LimitedPacmanPath = %q", LimitedPacmanPath)
	}
	if LimitedQueryTimeout != 10*time.Second {
		t.Fatalf("LimitedQueryTimeout = %v", LimitedQueryTimeout)
	}
	if LimitedAcquireTimeout != 20*time.Second {
		t.Fatalf("LimitedAcquireTimeout = %v", LimitedAcquireTimeout)
	}
	if LimitedQiiStdoutBytes != 16*1024*1024 || LimitedQiiStderrBytes != 1*1024*1024 {
		t.Fatalf("qii caps = (%d, %d)", LimitedQiiStdoutBytes, LimitedQiiStderrBytes)
	}
	if LimitedSyncStdoutBytes != 4*1024*1024 || LimitedSyncStderrBytes != 1*1024*1024 {
		t.Fatalf("sync caps = (%d, %d)", LimitedSyncStdoutBytes, LimitedSyncStderrBytes)
	}
	if limitedPacmanPath != LimitedPacmanPath || limitedQueryTimeout != LimitedQueryTimeout {
		t.Fatalf("hook defaults = (%q, %v), want constants", limitedPacmanPath, limitedQueryTimeout)
	}
	if ErrOutputLimit == nil || ErrQueryDeadline == nil || ErrInvalidQuery == nil {
		t.Fatal("sentinel errors must be non-nil")
	}

	typ := reflect.TypeOf(LimitedExecRunner{})
	if typ.NumField() != 0 {
		t.Errorf("LimitedExecRunner has %d fields, want 0", typ.NumField())
	}
	if typ.NumMethod() != 1 || typ.Method(0).Name != "Run" {
		t.Errorf("LimitedExecRunner methods = %v, want only Run", typ)
	}

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	sourcePath := filepath.Join(filepath.Dir(thisFile), "limited_runner.go")
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, sourcePath, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", sourcePath, err)
	}

	wantConsts := map[string]bool{
		"LimitedPacmanPath":      true,
		"LimitedQueryTimeout":    true,
		"LimitedAcquireTimeout":  true,
		"LimitedQiiStdoutBytes":  true,
		"LimitedQiiStderrBytes":  true,
		"LimitedSyncStdoutBytes": true,
		"LimitedSyncStderrBytes": true,
	}
	wantVars := map[string]bool{
		"ErrOutputLimit":   true,
		"ErrQueryDeadline": true,
		"ErrInvalidQuery":  true,
	}
	wantTypes := map[string]bool{"LimitedExecRunner": true}

	gotConsts := map[string]bool{}
	gotExportedVars := map[string]bool{}
	gotAllVars := map[string]bool{}
	gotTypes := map[string]bool{}
	varInits := map[string]ast.Expr{}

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
								gotConsts[ident.Name] = true
							}
						case token.VAR:
							gotAllVars[ident.Name] = true
							if i < len(s.Values) {
								varInits[ident.Name] = s.Values[i]
							}
							if ident.IsExported() {
								gotExportedVars[ident.Name] = true
							}
						default:
							t.Errorf("unexpected package-level declaration token %v for %s", d.Tok, ident.Name)
						}
					}
				case *ast.TypeSpec:
					if s.Name.IsExported() {
						gotTypes[s.Name.Name] = true
					}
					if st, ok := s.Type.(*ast.StructType); ok && st.Fields != nil {
						for _, field := range st.Fields.List {
							for _, name := range field.Names {
								if name.IsExported() {
									t.Errorf("exported struct field %s.%s", s.Name.Name, name.Name)
								}
							}
						}
						if s.Name.Name == "LimitedExecRunner" && len(st.Fields.List) != 0 {
							t.Errorf("LimitedExecRunner has %d fields, want zero override fields", len(st.Fields.List))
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
			if d.Name.IsExported() {
				recv := ""
				expr := d.Recv.List[0].Type
				if star, ok := expr.(*ast.StarExpr); ok {
					expr = star.X
				}
				if ident, ok := expr.(*ast.Ident); ok {
					recv = ident.Name
				}
				if token.IsExported(recv) && (recv != "LimitedExecRunner" || d.Name.Name != "Run") {
					t.Errorf("unexpected exported method %s.%s", recv, d.Name.Name)
				}
			}
		}
	}

	if !reflect.DeepEqual(gotConsts, wantConsts) {
		t.Errorf("exported consts = %v, want %v", gotConsts, wantConsts)
	}
	if !reflect.DeepEqual(gotExportedVars, wantVars) {
		t.Errorf("exported vars = %v, want %v", gotExportedVars, wantVars)
	}
	wantAllVars := map[string]bool{
		"ErrOutputLimit":      true,
		"ErrQueryDeadline":    true,
		"ErrInvalidQuery":     true,
		"limitedPacmanPath":   true,
		"limitedQueryTimeout": true,
	}
	if !reflect.DeepEqual(gotAllVars, wantAllVars) {
		t.Errorf("package vars = %v, want %v", gotAllVars, wantAllVars)
	}
	if !reflect.DeepEqual(gotTypes, wantTypes) {
		t.Errorf("exported types = %v, want %v", gotTypes, wantTypes)
	}
	if init, ok := varInits["limitedPacmanPath"].(*ast.Ident); !ok || init.Name != "LimitedPacmanPath" {
		t.Errorf("limitedPacmanPath initializer = %T %v, want LimitedPacmanPath", varInits["limitedPacmanPath"], varInits["limitedPacmanPath"])
	}
	if init, ok := varInits["limitedQueryTimeout"].(*ast.Ident); !ok || init.Name != "LimitedQueryTimeout" {
		t.Errorf("limitedQueryTimeout initializer = %T %v, want LimitedQueryTimeout", varInits["limitedQueryTimeout"], varInits["limitedQueryTimeout"])
	}

	for _, imp := range file.Imports {
		if imp.Path.Value == `"flag"` {
			t.Errorf("limited_runner.go imports flag package")
		}
	}
	bannedCalls := map[string]bool{
		"os.Getenv":      true,
		"os.LookupEnv":   true,
		"os.Environ":     true,
		"os.Setenv":      true,
		"os.Unsetenv":    true,
		"os.Clearenv":    true,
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
			t.Errorf("limited_runner.go calls forbidden environment/PATH seam %s", full)
		}
		return true
	})
}
