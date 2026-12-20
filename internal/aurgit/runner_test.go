package aurgit

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestExecRunnerNilAndCanceledBeforeStart(t *testing.T) {
	var er ExecRunner

	if _, err := er.Run(nil, Invocation{Dir: "/tmp", Env: []string{}, Args: []string{"status"}, MaxStdoutBytes: 1, MaxStderrBytes: 1}); err == nil || CodeOf(err) != CodeRuntimeError {
		t.Fatalf("nil context error = %v, code = %q, want %s", err, CodeOf(err), CodeRuntimeError)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := er.Run(ctx, Invocation{Dir: "/tmp", Env: []string{}, Args: []string{"status"}, MaxStdoutBytes: 1, MaxStderrBytes: 1})
	if err == nil || CodeOf(err) != CodeCancelled {
		t.Fatalf("canceled context error = %v, code = %q, want %s", err, CodeOf(err), CodeCancelled)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled error does not unwrap to context.Canceled: %v", err)
	}
}

func TestExecRunnerValidationDoesNotSpawn(t *testing.T) {
	cases := []struct {
		name string
		inv  Invocation
	}{
		{"empty args", Invocation{Dir: "/tmp", Env: []string{}, MaxStdoutBytes: 10, MaxStderrBytes: 10}},
		{"empty dir", Invocation{Env: []string{}, Args: []string{"status"}, MaxStdoutBytes: 10, MaxStderrBytes: 10}},
		{"zero stdout limit", Invocation{Dir: "/tmp", Env: []string{}, Args: []string{"status"}, MaxStderrBytes: 10}},
		{"zero stderr limit", Invocation{Dir: "/tmp", Env: []string{}, Args: []string{"status"}, MaxStdoutBytes: 10}},
		{"negative limit", Invocation{Dir: "/tmp", Env: []string{}, Args: []string{"status"}, MaxStdoutBytes: -1, MaxStderrBytes: 10}},
	}
	var er ExecRunner
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := er.Run(context.Background(), tc.inv)
			if err == nil || CodeOf(err) != CodeRuntimeError {
				t.Fatalf("error = %v, code = %q, want %s", err, CodeOf(err), CodeRuntimeError)
			}
		})
	}
}

func TestLimitedBufferBoundsAndOverflow(t *testing.T) {
	called := 0
	b := &limitedBuffer{max: 4, onExceed: func() { called++ }}
	if n, err := b.Write([]byte("abcd")); err != nil || n != 4 {
		t.Fatalf("exact write = (%d, %v), want (4, nil)", n, err)
	}
	if b.exceeded {
		t.Fatal("exact-limit write marked exceeded")
	}
	if n, err := b.Write([]byte("e")); err == nil || n != 0 {
		t.Fatalf("overflow write = (%d, %v), want (0, error)", n, err)
	}
	if !b.exceeded || called != 1 {
		t.Fatalf("overflow state exceeded=%v called=%d, want true/1", b.exceeded, called)
	}
	if b.buf.String() != "abcd" {
		t.Fatalf("buffer = %q, want %q", b.buf.String(), "abcd")
	}
	// Further writes stay failed and do not grow the buffer.
	if _, err := b.Write([]byte("f")); err == nil {
		t.Fatal("write after overflow succeeded")
	}
	if called != 1 || b.buf.Len() != 4 {
		t.Fatalf("post-overflow called=%d len=%d, want 1/4", called, b.buf.Len())
	}
}

func TestLimitedBufferSingleWriteOverflow(t *testing.T) {
	b := &limitedBuffer{max: 3}
	if _, err := b.Write([]byte("toolong")); err == nil {
		t.Fatal("oversized single write succeeded")
	}
	if !b.exceeded || b.buf.Len() != 0 {
		t.Fatalf("state exceeded=%v len=%d, want true/0", b.exceeded, b.buf.Len())
	}
}

func TestLimitedBufferZeroLimit(t *testing.T) {
	b := &limitedBuffer{max: 0}
	if n, err := b.Write(nil); err != nil || n != 0 {
		t.Fatalf("empty write = (%d, %v), want (0, nil)", n, err)
	}
	if _, err := b.Write([]byte("x")); err == nil {
		t.Fatal("write with zero limit succeeded")
	}
	if !b.exceeded {
		t.Fatal("zero-limit overflow not marked")
	}
}

func TestErrorSafeAndUnwrap(t *testing.T) {
	cause := errors.New("SENSITIVE raw git stderr token=secret")
	err := &Error{
		Code:       CodeUpstreamFailed,
		Diagnostic: DiagnosticUnsafeTree,
		Op:         "fetch",
		Pkgbase:    "example",
		Commit:     "abc",
		Reason:     "git fetch failed",
		Err:        cause,
	}
	msg := err.Error()
	if !strings.Contains(msg, CodeUpstreamFailed) || !strings.Contains(msg, "fetch") ||
		!strings.Contains(msg, DiagnosticUnsafeTree) {
		t.Fatalf("Error() = %q, missing stable fields", msg)
	}
	if strings.Contains(msg, "SENSITIVE") || strings.Contains(msg, "secret") {
		t.Fatalf("Error() leaked wrapped cause: %q", msg)
	}
	if !errors.Is(err, cause) {
		t.Fatal("errors.Is did not find wrapped cause")
	}
	var got *Error
	if !errors.As(err, &got) || got != err {
		t.Fatal("errors.As did not find *Error")
	}
	if CodeOf(err) != CodeUpstreamFailed {
		t.Fatalf("CodeOf = %q, want %q", CodeOf(err), CodeUpstreamFailed)
	}
	if CodeOf(cause) != "" {
		t.Fatalf("CodeOf(non-aurgit) = %q, want empty", CodeOf(cause))
	}
	var nilErr *Error
	if got := nilErr.Error(); got != "aurgit: <nil error>" {
		t.Fatalf("nil Error() = %q", got)
	}
	if nilErr.Unwrap() != nil {
		t.Fatal("nil Error.Unwrap() != nil")
	}
}

func TestFixedGitArgsAndControlledEnv(t *testing.T) {
	wantArgs := []string{
		"-c", "core.hooksPath=/dev/null",
		"-c", "submodule.recurse=false",
		"-c", "protocol.allow=never",
		"-c", "protocol.https.allow=always",
		"-c", "credential.helper=",
		"-c", "core.attributesFile=/dev/null",
		"status",
		"--short",
	}
	got := gitArgs("status", "--short")
	if strings.Join(got, "\x00") != strings.Join(wantArgs, "\x00") {
		t.Fatalf("gitArgs = %#v, want %#v", got, wantArgs)
	}
	// Returned slice must be fresh.
	got[0] = "mutated"
	if gitArgs("status")[0] != "-c" {
		t.Fatal("gitArgs returned shared backing storage")
	}

	env := controlledEnv("/private/home", "/private/tmp", "/private/config")
	wantEnv := []string{
		"PATH=/usr/bin",
		"HOME=/private/home",
		"TMPDIR=/private/tmp",
		"XDG_CONFIG_HOME=/private/config",
		"LC_ALL=C",
		"LANG=C",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=/bin/false",
		"SSH_ASKPASS=/bin/false",
		"GIT_SSH_COMMAND=/bin/false",
		"GIT_PAGER=cat",
		"GIT_ALLOW_PROTOCOL=https",
	}
	if strings.Join(env, "\n") != strings.Join(wantEnv, "\n") {
		t.Fatalf("controlledEnv = %#v, want %#v", env, wantEnv)
	}
	if GitPath != "/usr/bin/git" {
		t.Fatalf("GitPath = %q", GitPath)
	}
}

func TestParseSingleLineAndLSRemote(t *testing.T) {
	sha40 := strings.Repeat("a", 40)
	sha64 := strings.Repeat("b", 64)
	if got, ok := parseLSRemoteHead([]byte(sha40 + "\tHEAD\n")); !ok || got != sha40 {
		t.Fatalf("40 parse = (%q,%v)", got, ok)
	}
	if got, ok := parseLSRemoteHead([]byte(sha64 + "\tHEAD")); !ok || got != sha64 {
		t.Fatalf("64 parse = (%q,%v)", got, ok)
	}
	bad := [][]byte{
		nil,
		[]byte("\n"),
		[]byte(sha40 + "\tHEAD\n" + sha40 + "\tHEAD\n"),
		[]byte(sha40 + "\tHEAD\n\n"),
		[]byte(sha40 + "\tHEAD\r\n"),
		[]byte(sha40 + "\tHEAD\x00\n"),
		[]byte(sha40 + "\trefs/heads/master\n"),
		[]byte(sha40 + " HEAD\n"),
		[]byte(sha40 + "\tHEAD\textra\n"),
		[]byte(strings.ToUpper(sha40) + "\tHEAD\n"),
		[]byte(sha40[:39] + "\tHEAD\n"),
		[]byte(sha40 + "0\tHEAD\n"),
		[]byte("g" + sha40[1:] + "\tHEAD\n"),
		[]byte("\tHEAD\n"),
	}
	for i, b := range bad {
		if got, ok := parseLSRemoteHead(b); ok {
			t.Errorf("bad[%d] parsed as %q", i, got)
		}
	}
	if _, ok := parseSingleLine([]byte("ok\n")); !ok {
		t.Fatal("parseSingleLine rejected valid line")
	}
	if _, ok := parseSingleLine([]byte("a\nb\n")); ok {
		t.Fatal("parseSingleLine accepted two lines")
	}
}

func TestWithTimeoutEarlierDeadline(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, stop := withTimeout(parent, 30*time.Second)
	defer stop()
	dl, ok := got.Deadline()
	pdl, _ := parent.Deadline()
	if !ok || !dl.Equal(pdl) {
		t.Fatalf("withTimeout replaced earlier caller deadline: got %v want %v", dl, pdl)
	}

	base := context.Background()
	got2, stop2 := withTimeout(base, 30*time.Second)
	defer stop2()
	dl2, ok := got2.Deadline()
	if !ok {
		t.Fatal("withTimeout did not add deadline")
	}
	remaining := time.Until(dl2)
	if remaining <= 0 || remaining > 31*time.Second {
		t.Fatalf("withTimeout deadline remaining = %v, want ~30s", remaining)
	}
}
