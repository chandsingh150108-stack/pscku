package fakebin

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func newTestShims(t *testing.T) *Shims {
	t.Helper()
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

// runDirect executes a shim by its absolute path so tests never depend on the
// host PATH. It returns stdout, stderr, and the process exit code.
func runDirect(t *testing.T, s *Shims, name string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(filepath.Join(s.dir, name), args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("run shim %q: %v", name, err)
		}
	}
	return stdout.String(), stderr.String(), code
}

func TestAddCreatesExecutableShim(t *testing.T) {
	s := newTestShims(t)
	if err := s.Add("hello", "out\n", "err\n", 0); err != nil {
		t.Fatalf("Add: %v", err)
	}
	info, err := os.Stat(filepath.Join(s.dir, "hello"))
	if err != nil {
		t.Fatalf("Stat shim: %v", err)
	}
	if info.Mode()&0o111 == 0 {
		t.Fatalf("shim mode %v is not executable", info.Mode())
	}
}

func TestOutputStderrAndExitCode(t *testing.T) {
	s := newTestShims(t)
	cases := []struct {
		name     string
		stdout   string
		stderr   string
		exitCode int
	}{
		{name: "zero", stdout: "ok stdout\n", stderr: "ok stderr\n", exitCode: 0},
		{name: "one", stdout: "line1\nline2\n", stderr: "", exitCode: 1},
		{name: "forty2", stdout: "", stderr: "problem\n", exitCode: 42},
		{name: "max", stdout: "max out", stderr: "max err", exitCode: 255},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := s.Add(tc.name, tc.stdout, tc.stderr, tc.exitCode); err != nil {
				t.Fatalf("Add: %v", err)
			}
			stdout, stderr, code := runDirect(t, s, tc.name, "arg")
			if stdout != tc.stdout {
				t.Errorf("stdout = %q, want %q", stdout, tc.stdout)
			}
			if stderr != tc.stderr {
				t.Errorf("stderr = %q, want %q", stderr, tc.stderr)
			}
			if code != tc.exitCode {
				t.Errorf("exit code = %d, want %d", code, tc.exitCode)
			}
		})
	}
}

func TestOutputQuotingDoesNotInterpretShell(t *testing.T) {
	s := newTestShims(t)
	canary := filepath.Join(t.TempDir(), "injected")
	stdout := "single ' double \" dollar $HOME subshell $(touch " + canary + ") " +
		"backtick `touch " + canary + "` pct %s backslash \\ triple ''' end' quote\nsecond\tline\n"
	stderr := "err ' \" $PATH $(touch " + canary + ")\nnext line"
	if err := s.Add("weird", stdout, stderr, 3); err != nil {
		t.Fatalf("Add: %v", err)
	}
	gotOut, gotErr, code := runDirect(t, s, "weird", "$(touch "+canary+")", "`touch "+canary+"`", "a'b")
	if gotOut != stdout {
		t.Errorf("stdout = %q, want %q", gotOut, stdout)
	}
	if gotErr != stderr {
		t.Errorf("stderr = %q, want %q", gotErr, stderr)
	}
	if code != 3 {
		t.Errorf("exit code = %d, want 3", code)
	}
	if _, err := os.Stat(canary); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("shell injection created canary %q (stat err = %v)", canary, err)
	}
}

func TestEmptyOutput(t *testing.T) {
	s := newTestShims(t)
	if err := s.Add("quiet", "", "", 0); err != nil {
		t.Fatalf("Add: %v", err)
	}
	stdout, stderr, code := runDirect(t, s, "quiet")
	if stdout != "" || stderr != "" || code != 0 {
		t.Fatalf("got stdout=%q stderr=%q code=%d, want all empty/zero", stdout, stderr, code)
	}
}

func TestArgvLogSpecialCharactersAndSharedLog(t *testing.T) {
	s := newTestShims(t)
	if err := s.Add("first", "", "", 0); err != nil {
		t.Fatalf("Add first: %v", err)
	}
	if err := s.Add("second", "", "", 0); err != nil {
		t.Fatalf("Add second: %v", err)
	}

	args := []string{
		"plain",
		"two words",
		"line1\nline2",
		"-n",
		"--long=value",
		"quote's",
		"$HOME",
		"`id`",
		`back\slash`,
		"*",
		"semi;colon",
		"",
		`\leading`,
		"",
	}
	if _, _, code := runDirect(t, s, "first", args...); code != 0 {
		t.Fatalf("first exit code = %d", code)
	}
	// Invoking by absolute path must still log the configured command name,
	// and a command with no arguments must still produce a record.
	if _, _, code := runDirect(t, s, "first"); code != 0 {
		t.Fatalf("first(no args) exit code = %d", code)
	}
	if _, _, code := runDirect(t, s, "second", "x", "-y", "z w"); code != 0 {
		t.Fatalf("second exit code = %d", code)
	}

	got, err := s.Log()
	if err != nil {
		t.Fatalf("Log: %v", err)
	}
	want := [][]string{
		append([]string{"first"}, args...),
		{"first"},
		{"second", "x", "-y", "z w"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Log() = %#v, want %#v", got, want)
	}

	// The on-disk log is NUL-delimited, with double-NUL record terminators.
	raw, err := os.ReadFile(s.logPath)
	if err != nil {
		t.Fatalf("ReadFile log: %v", err)
	}
	if !bytes.Contains(raw, []byte("line1\nline2\x00")) {
		t.Fatalf("raw log does not contain newline argument as one NUL-delimited field: %q", raw)
	}
	if !bytes.HasSuffix(raw, []byte{0, 0}) {
		t.Fatalf("raw log does not end with double NUL record terminator: %q", raw)
	}
}

func TestLogAndClearLog(t *testing.T) {
	s := newTestShims(t)
	if err := s.Add("tool", "", "", 0); err != nil {
		t.Fatalf("Add: %v", err)
	}

	got, err := s.Log()
	if err != nil {
		t.Fatalf("Log on fresh shims: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("fresh Log() = %#v, want empty", got)
	}
	if err := s.ClearLog(); err != nil {
		t.Fatalf("ClearLog on fresh shims: %v", err)
	}

	if _, _, code := runDirect(t, s, "tool", "one"); code != 0 {
		t.Fatalf("exit code = %d", code)
	}
	got, err = s.Log()
	if err != nil {
		t.Fatalf("Log: %v", err)
	}
	if want := [][]string{{"tool", "one"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Log() = %#v, want %#v", got, want)
	}

	if err := s.ClearLog(); err != nil {
		t.Fatalf("ClearLog: %v", err)
	}
	got, err = s.Log()
	if err != nil {
		t.Fatalf("Log after clear: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("Log() after clear = %#v, want empty", got)
	}

	if _, _, code := runDirect(t, s, "tool", "two", "three"); code != 0 {
		t.Fatalf("exit code = %d", code)
	}
	got, err = s.Log()
	if err != nil {
		t.Fatalf("Log after second run: %v", err)
	}
	if want := [][]string{{"tool", "two", "three"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Log() = %#v, want %#v", got, want)
	}
}

func TestPathCompositionAndLookup(t *testing.T) {
	s := newTestShims(t)

	got := s.Path("/usr/bin:/bin")
	parts := strings.Split(got, string(os.PathListSeparator))
	wantParts := []string{s.dir, "/usr/bin", "/bin"}
	if !reflect.DeepEqual(parts, wantParts) {
		t.Fatalf("Path parts = %#v, want %#v", parts, wantParts)
	}
	if gotEmpty := s.Path(""); gotEmpty != s.dir {
		t.Fatalf("Path(\"\") = %q, want %q", gotEmpty, s.dir)
	}

	oldDir := t.TempDir()
	writeScript := func(name, body string) {
		t.Helper()
		p := filepath.Join(oldDir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatalf("write old shim %q: %v", name, err)
		}
	}
	writeScript("dup", "printf 'OLD\\n'")
	writeScript("fallback", "printf 'FALLBACK %s\\n' \"$1\"")

	if err := s.Add("dup", "NEW\n", "", 0); err != nil {
		t.Fatalf("Add dup: %v", err)
	}

	t.Setenv("PATH", s.Path(oldDir))

	out, err := exec.Command("dup").Output()
	if err != nil {
		t.Fatalf("exec dup via PATH: %v", err)
	}
	if string(out) != "NEW\n" {
		t.Fatalf("shim did not take precedence over old PATH: got %q, want %q", out, "NEW\n")
	}

	out, err = exec.Command("fallback", "arg").Output()
	if err != nil {
		t.Fatalf("exec fallback via PATH: %v", err)
	}
	if string(out) != "FALLBACK arg\n" {
		t.Fatalf("old PATH was not retained: got %q", out)
	}

	log, err := s.Log()
	if err != nil {
		t.Fatalf("Log: %v", err)
	}
	if want := [][]string{{"dup"}}; !reflect.DeepEqual(log, want) {
		t.Fatalf("Log() = %#v, want %#v", log, want)
	}
}

func TestAddInvalidNamesAndOptions(t *testing.T) {
	s := newTestShims(t)
	longName := strings.Repeat("a", 256)
	invalidNames := []string{
		"",
		".",
		"..",
		"../escape",
		"sub/dir",
		`back\slash`,
		"with space",
		"semi;rm",
		"dollar$",
		"tick`id`",
		"new\nline",
		"a..b",
		"-leading",
		".leading",
		"nul\x00byte",
		longName,
	}
	for _, name := range invalidNames {
		if err := s.Add(name, "out", "err", 0); err == nil {
			t.Errorf("Add(%q) succeeded, want error", name)
		}
	}

	for _, code := range []int{-1, -100, 256, 1000} {
		if err := s.Add(fmt.Sprintf("badcode%d", code+100), "out", "err", code); err == nil {
			t.Errorf("Add with exit code %d succeeded, want error", code)
		}
	}
	if err := s.Add("nulout", "a\x00b", "", 0); err == nil {
		t.Error("Add with NUL in stdout succeeded, want error")
	}
	if err := s.Add("nulerr", "", "a\x00b", 0); err == nil {
		t.Error("Add with NUL in stderr succeeded, want error")
	}

	// Only the hidden log file should exist; rejected Adds must not create shims.
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != logFileName {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("shim dir entries = %v, want only %q", names, logFileName)
	}
}

func TestAddAcceptsSafeNames(t *testing.T) {
	s := newTestShims(t)
	for _, name := range []string{"git", "pacman-conf", "my_tool", "tool.v2", "g++", "7z", "_hiddenish"} {
		if err := s.Add(name, "", "", 0); err != nil {
			t.Errorf("Add(%q): %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(s.dir, name)); err != nil {
			t.Errorf("shim %q not created: %v", name, err)
		}
	}
}

func TestAddDuplicateAndPreexistingFile(t *testing.T) {
	s := newTestShims(t)
	if err := s.Add("dupe", "one\n", "", 0); err != nil {
		t.Fatalf("Add dupe: %v", err)
	}
	if err := s.Add("dupe", "two\n", "", 1); err == nil {
		t.Fatal("duplicate Add succeeded, want error")
	}
	out, errOut, code := runDirect(t, s, "dupe")
	if out != "one\n" || errOut != "" || code != 0 {
		t.Fatalf("original shim changed: stdout=%q stderr=%q code=%d", out, errOut, code)
	}

	// A file already present in the shim directory must not be overwritten.
	preexisting := filepath.Join(s.dir, "occupied")
	if err := os.WriteFile(preexisting, []byte("keep me"), 0o644); err != nil {
		t.Fatalf("write preexisting: %v", err)
	}
	if err := s.Add("occupied", "new", "", 0); err == nil {
		t.Fatal("Add over pre-existing file succeeded, want error")
	}
	data, err := os.ReadFile(preexisting)
	if err != nil {
		t.Fatalf("read preexisting: %v", err)
	}
	if string(data) != "keep me" {
		t.Fatalf("pre-existing file overwritten: %q", data)
	}
}

func TestNewErrorsOnNonDirectory(t *testing.T) {
	file := filepath.Join(t.TempDir(), "plain")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if _, err := New(file); err == nil {
		t.Fatal("New on regular file succeeded, want error")
	}
}

func TestShellQuote(t *testing.T) {
	cases := map[string]string{
		"":            "''",
		"abc":         "'abc'",
		"a'b":         `'a'\''b'`,
		"a\nb":        "'a\nb'",
		"$HOME `id` ": "'$HOME `id` '",
	}
	for in, want := range cases {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %q, want %q", in, got, want)
		}
	}
}
