package tty

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type rejectWriter struct {
	t *testing.T
}

func (w rejectWriter) Write(p []byte) (int, error) {
	w.t.Errorf("unexpected write to stdout: %q", p)
	return 0, errors.New("unexpected stdout write")
}

type failReader struct {
	reads int
}

func (r *failReader) Read([]byte) (int, error) {
	r.reads++
	return 0, errors.New("stdin must not be read")
}

type errWriter struct {
	err error
}

func (w errWriter) Write([]byte) (int, error) {
	return 0, w.err
}

func newInteractiveEnv(t *testing.T, input string) (*Environment, *bytes.Buffer) {
	t.Helper()
	errBuf := &bytes.Buffer{}
	env := &Environment{
		Stdin:  strings.NewReader(input),
		Stdout: rejectWriter{t: t},
		Stderr: errBuf,
		TTY:    TTYState{Stdin: true, Stdout: false, Stderr: true},
	}
	return env, errBuf
}

func requireCode(t *testing.T, err error, want Code, sentinel error) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error with code %q, got nil", want)
	}
	var codeErr *Error
	if !errors.As(err, &codeErr) {
		t.Fatalf("error %v (%T) is not *tty.Error", err, err)
	}
	if codeErr.Code != want {
		t.Fatalf("Code = %q, want %q (err: %v)", codeErr.Code, want, err)
	}
	if !errors.Is(err, sentinel) {
		t.Fatalf("errors.Is(%v, %v) = false, want true", err, sentinel)
	}
}

func TestTTYChecksAndMutationEligibility(t *testing.T) {
	all := TTYState{Stdin: true, Stdout: true, Stderr: true}
	cases := []struct {
		name     string
		env      *Environment
		stdin    bool
		stdout   bool
		stderr   bool
		eligible bool
		wantCode Code
	}{
		{
			name:     "all terminals eligible",
			env:      &Environment{TTY: all},
			stdin:    true,
			stdout:   true,
			stderr:   true,
			eligible: true,
		},
		{
			name:     "stdout pipe still eligible",
			env:      &Environment{TTY: TTYState{Stdin: true, Stderr: true}},
			stdin:    true,
			stdout:   false,
			stderr:   true,
			eligible: true,
		},
		{
			name:     "stdin not terminal",
			env:      &Environment{TTY: TTYState{Stdout: true, Stderr: true}},
			stdout:   true,
			stderr:   true,
			eligible: false,
			wantCode: CodeUnattendedUnsupported,
		},
		{
			name:     "stderr not terminal",
			env:      &Environment{TTY: TTYState{Stdin: true, Stdout: true}},
			stdin:    true,
			stdout:   true,
			stderr:   false,
			eligible: false,
			wantCode: CodeUnattendedUnsupported,
		},
		{
			name:     "no-input rejects even with both terminals",
			env:      &Environment{TTY: all, NoInput: true},
			stdin:    true,
			stdout:   true,
			stderr:   true,
			eligible: false,
			wantCode: CodeUnattendedUnsupported,
		},
		{
			name:     "unattended rejects even with both terminals",
			env:      &Environment{TTY: all, Unattended: true},
			stdin:    true,
			stdout:   true,
			stderr:   true,
			eligible: false,
			wantCode: CodeUnattendedUnsupported,
		},
		{
			name:     "nil environment fails closed",
			env:      nil,
			eligible: false,
			wantCode: CodeUnattendedUnsupported,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.env.StdinIsTTY(); got != tc.stdin {
				t.Errorf("StdinIsTTY() = %v, want %v", got, tc.stdin)
			}
			if got := tc.env.StdoutIsTTY(); got != tc.stdout {
				t.Errorf("StdoutIsTTY() = %v, want %v", got, tc.stdout)
			}
			if got := tc.env.StderrIsTTY(); got != tc.stderr {
				t.Errorf("StderrIsTTY() = %v, want %v", got, tc.stderr)
			}
			if got := tc.env.RealMutationEligible(); got != tc.eligible {
				t.Errorf("RealMutationEligible() = %v, want %v", got, tc.eligible)
			}
			err := tc.env.CheckRealMutation()
			if tc.eligible {
				if err != nil {
					t.Fatalf("CheckRealMutation() = %v, want nil", err)
				}
				return
			}
			requireCode(t, err, tc.wantCode, ErrUnattendedUnsupported)
		})
	}
}

func TestCheckRealMutationListsAllReasons(t *testing.T) {
	env := &Environment{NoInput: true, Unattended: true}
	err := env.CheckRealMutation()
	requireCode(t, err, CodeUnattendedUnsupported, ErrUnattendedUnsupported)
	for _, want := range []string{
		"stdin is not a terminal",
		"stderr is not a terminal",
		"--no-input",
		"unattended",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("CheckRealMutation() error %q does not contain %q", err, want)
		}
	}
}

func TestCanPrompt(t *testing.T) {
	buf := &bytes.Buffer{}
	reader := strings.NewReader("")
	cases := []struct {
		name string
		env  *Environment
		want bool
	}{
		{
			name: "stdin tty with streams",
			env:  &Environment{Stdin: reader, Stderr: buf, TTY: TTYState{Stdin: true}},
			want: true,
		},
		{
			name: "stdin tty does not require stderr tty",
			env:  &Environment{Stdin: reader, Stderr: buf, TTY: TTYState{Stdin: true, Stderr: false}},
			want: true,
		},
		{
			name: "stdin not tty",
			env:  &Environment{Stdin: reader, Stderr: buf, TTY: TTYState{Stdin: false, Stdout: true, Stderr: true}},
			want: false,
		},
		{
			name: "no-input",
			env:  &Environment{Stdin: reader, Stderr: buf, TTY: TTYState{Stdin: true, Stderr: true}, NoInput: true},
			want: false,
		},
		{
			name: "unattended",
			env:  &Environment{Stdin: reader, Stderr: buf, TTY: TTYState{Stdin: true, Stderr: true}, Unattended: true},
			want: false,
		},
		{
			name: "nil stdin stream",
			env:  &Environment{Stderr: buf, TTY: TTYState{Stdin: true, Stderr: true}},
			want: false,
		},
		{
			name: "nil stderr stream",
			env:  &Environment{Stdin: reader, TTY: TTYState{Stdin: true, Stderr: true}},
			want: false,
		},
		{
			name: "nil environment",
			env:  nil,
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.env.CanPrompt(); got != tc.want {
				t.Fatalf("CanPrompt() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestConfirmDefaultNo(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  bool
	}{
		{name: "lowercase y", input: "y\n", want: true},
		{name: "lowercase yes", input: "yes\n", want: true},
		{name: "uppercase Y", input: "Y\n", want: true},
		{name: "uppercase YES", input: "YES\n", want: true},
		{name: "crlf yes", input: "yes\r\n", want: true},
		{name: "n declines", input: "n\n", want: false},
		{name: "no word declines", input: "no\n", want: false},
		{name: "empty line declines", input: "\n", want: false},
		{name: "unrecognized declines", input: "yep\n", want: false},
		{name: "trailing space declines", input: "yes \n", want: false},
		{name: "leading space declines", input: " yes\n", want: false},
		{name: "extra words decline", input: "yes please\n", want: false},
		{name: "partial line at eof cancels", input: "yes", want: false},
		{name: "empty eof cancels", input: "", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, errBuf := newInteractiveEnv(t, tc.input)
			got, err := env.Confirm("Install packages?")
			if got != tc.want {
				t.Fatalf("Confirm() = %v, want %v (err: %v)", got, tc.want, err)
			}
			if tc.want {
				if err != nil {
					t.Fatalf("Confirm() unexpected error: %v", err)
				}
			} else {
				requireCode(t, err, CodeCancelled, ErrCancelled)
				if errors.Is(err, ErrConsentRequired) {
					t.Fatalf("cancelled error unexpectedly matches ErrConsentRequired: %v", err)
				}
			}
			if got := errBuf.String(); !strings.Contains(got, "Install packages? [y/N] ") {
				t.Fatalf("stderr = %q, want default-No y/N prompt", got)
			}
		})
	}
}

func TestSequentialPromptsDoNotReadAhead(t *testing.T) {
	env, errBuf := newInteractiveEnv(t, "yes\napprove\nexample\n2\n")
	candidates := []ProviderCandidate{
		{Name: "first", Source: "core", Version: "1-1"},
		{Name: "second", Source: "extra", Version: "2-1"},
	}

	if ok, err := env.Confirm("Proceed?"); !ok || err != nil {
		t.Fatalf("Confirm() = %v, %v, want true, nil", ok, err)
	}
	if ok, err := env.ConfirmApprove("Review?"); !ok || err != nil {
		t.Fatalf("ConfirmApprove() = %v, %v, want true, nil", ok, err)
	}
	if ok, err := env.ConfirmExactID("Remove?", "example"); !ok || err != nil {
		t.Fatalf("ConfirmExactID() = %v, %v, want true, nil", ok, err)
	}
	if idx, err := env.ChooseProvider("Choose provider:", candidates); idx != 1 || err != nil {
		t.Fatalf("ChooseProvider() = %d, %v, want 1, nil", idx, err)
	}
	if strings.Count(errBuf.String(), "Select provider number:") != 1 {
		t.Fatalf("stderr prompt count unexpected: %q", errBuf.String())
	}
}

func TestPromptsNeverReadWithoutInteraction(t *testing.T) {
	builders := []struct {
		name  string
		build func(r *failReader) *Environment
	}{
		{
			name: "stdin not tty",
			build: func(r *failReader) *Environment {
				return &Environment{
					Stdin:  r,
					Stdout: bytes.NewBuffer(nil),
					Stderr: &bytes.Buffer{},
					TTY:    TTYState{Stdin: false, Stdout: true, Stderr: true},
				}
			},
		},
		{
			name: "no-input on tty",
			build: func(r *failReader) *Environment {
				return &Environment{
					Stdin:   r,
					Stdout:  bytes.NewBuffer(nil),
					Stderr:  &bytes.Buffer{},
					TTY:     TTYState{Stdin: true, Stdout: true, Stderr: true},
					NoInput: true,
				}
			},
		},
		{
			name: "unattended on tty",
			build: func(r *failReader) *Environment {
				return &Environment{
					Stdin:      r,
					Stdout:     bytes.NewBuffer(nil),
					Stderr:     &bytes.Buffer{},
					TTY:        TTYState{Stdin: true, Stdout: true, Stderr: true},
					Unattended: true,
				}
			},
		},
		{
			name: "nil stdin stream",
			build: func(r *failReader) *Environment {
				return &Environment{
					Stdout: bytes.NewBuffer(nil),
					Stderr: &bytes.Buffer{},
					TTY:    TTYState{Stdin: true, Stdout: true, Stderr: true},
				}
			},
		},
		{
			name: "nil stderr stream",
			build: func(r *failReader) *Environment {
				return &Environment{
					Stdin:  r,
					Stdout: bytes.NewBuffer(nil),
					TTY:    TTYState{Stdin: true, Stdout: true, Stderr: true},
				}
			},
		},
	}

	for _, b := range builders {
		t.Run(b.name, func(t *testing.T) {
			reader := &failReader{}
			env := b.build(reader)
			stderrBuf, _ := env.Stderr.(*bytes.Buffer)

			ok, err := env.Confirm("Proceed?")
			if ok {
				t.Fatal("Confirm() returned true without interaction")
			}
			requireCode(t, err, CodeConsentRequired, ErrConsentRequired)

			ok, err = env.ConfirmApprove("Review?")
			if ok {
				t.Fatal("ConfirmApprove() returned true without interaction")
			}
			requireCode(t, err, CodeReviewRequired, ErrReviewRequired)

			ok, err = env.ConfirmExactID("Delete?", "example")
			if ok {
				t.Fatal("ConfirmExactID() returned true without interaction")
			}
			requireCode(t, err, CodeConsentRequired, ErrConsentRequired)

			idx, err := env.ChooseProvider("Choose:", []ProviderCandidate{
				{Name: "one", Source: "core", Version: "1-1"},
			})
			if idx != -1 {
				t.Fatalf("ChooseProvider() index = %d, want -1", idx)
			}
			requireCode(t, err, CodeChoiceRequired, ErrChoiceRequired)

			if reader.reads != 0 {
				t.Fatalf("stdin Read called %d times without interaction", reader.reads)
			}
			if stderrBuf != nil && stderrBuf.Len() != 0 {
				t.Fatalf("stderr = %q, want no prompt output without interaction", stderrBuf.String())
			}
		})
	}
}

func TestNilEnvironmentPromptsFailClosed(t *testing.T) {
	var env *Environment

	if env.CanPrompt() || env.RealMutationEligible() {
		t.Fatal("nil environment reported interactive eligibility")
	}
	requireCode(t, env.CheckRealMutation(), CodeUnattendedUnsupported, ErrUnattendedUnsupported)

	ok, err := env.Confirm("Proceed?")
	if ok {
		t.Fatal("Confirm() on nil env returned true")
	}
	requireCode(t, err, CodeConsentRequired, ErrConsentRequired)

	ok, err = env.ConfirmApprove("Review?")
	if ok {
		t.Fatal("ConfirmApprove() on nil env returned true")
	}
	requireCode(t, err, CodeReviewRequired, ErrReviewRequired)

	ok, err = env.ConfirmExactID("Delete?", "example")
	if ok {
		t.Fatal("ConfirmExactID() on nil env returned true")
	}
	requireCode(t, err, CodeConsentRequired, ErrConsentRequired)

	idx, err := env.ChooseProvider("Choose:", []ProviderCandidate{
		{Name: "one", Source: "core", Version: "1-1"},
	})
	if idx != -1 {
		t.Fatalf("ChooseProvider() index = %d, want -1", idx)
	}
	requireCode(t, err, CodeChoiceRequired, ErrChoiceRequired)
}

func TestConfirmApproveRequiresLiteralApprove(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  bool
	}{
		{name: "exact approve", input: "approve\n", want: true},
		{name: "exact approve crlf", input: "approve\r\n", want: true},
		{name: "capitalized rejects", input: "Approve\n", want: false},
		{name: "uppercase rejects", input: "APPROVE\n", want: false},
		{name: "trailing space rejects", input: "approve \n", want: false},
		{name: "leading space rejects", input: " approve\n", want: false},
		{name: "yes rejects", input: "yes\n", want: false},
		{name: "empty rejects", input: "\n", want: false},
		{name: "substring rejects", input: "approved\n", want: false},
		{name: "extra words reject", input: "approve please\n", want: false},
		{name: "partial at eof cancels", input: "approve", want: false},
		{name: "empty eof cancels", input: "", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, errBuf := newInteractiveEnv(t, tc.input)
			got, err := env.ConfirmApprove("Review commit abc?")
			if got != tc.want {
				t.Fatalf("ConfirmApprove() = %v, want %v (err: %v)", got, tc.want, err)
			}
			if tc.want {
				if err != nil {
					t.Fatalf("ConfirmApprove() unexpected error: %v", err)
				}
			} else {
				requireCode(t, err, CodeCancelled, ErrCancelled)
			}
			if got := errBuf.String(); !strings.Contains(got, "Review commit abc?") || !strings.Contains(got, "approve") {
				t.Fatalf("stderr = %q, want review prompt mentioning approve", got)
			}
		})
	}
}

func TestConfirmExactID(t *testing.T) {
	const id = "example-source"
	validInputs := []string{id + "\n", id + "\r\n"}
	for _, input := range validInputs {
		env, errBuf := newInteractiveEnv(t, input)
		ok, err := env.ConfirmExactID("Delete source and its state?", id)
		if !ok || err != nil {
			t.Fatalf("ConfirmExactID(%q) = %v, %v, want true, nil", input, ok, err)
		}
		if got := errBuf.String(); !strings.Contains(got, "Delete source and its state?") || !strings.Contains(got, id) {
			t.Fatalf("stderr = %q, want destructive prompt containing exact id", got)
		}
	}

	invalidInputs := []struct {
		name  string
		input string
	}{
		{name: "wrong case", input: "Example-source\n"},
		{name: "trailing space", input: id + " \n"},
		{name: "leading space", input: " " + id + "\n"},
		{name: "prefix only", input: "example\n"},
		{name: "suffix extra", input: id + "2\n"},
		{name: "empty line", input: "\n"},
		{name: "unrelated word", input: "cancel\n"},
		{name: "partial at eof", input: id},
		{name: "empty eof", input: ""},
	}
	for _, tc := range invalidInputs {
		t.Run(tc.name, func(t *testing.T) {
			env, _ := newInteractiveEnv(t, tc.input)
			ok, err := env.ConfirmExactID("Delete source?", id)
			if ok {
				t.Fatal("ConfirmExactID() returned true for invalid input")
			}
			requireCode(t, err, CodeCancelled, ErrCancelled)
		})
	}
}

func TestConfirmExactIDRejectsInvalidIDBeforePrompt(t *testing.T) {
	for _, id := range []string{"", "bad\nid", "bad\rid"} {
		reader := &failReader{}
		errBuf := &bytes.Buffer{}
		env := &Environment{
			Stdin:  reader,
			Stderr: errBuf,
			TTY:    TTYState{Stdin: true, Stderr: true},
		}
		ok, err := env.ConfirmExactID("Delete?", id)
		if ok || err == nil {
			t.Fatalf("ConfirmExactID(%q) = %v, %v, want false and error", id, ok, err)
		}
		var codeErr *Error
		if errors.As(err, &codeErr) {
			t.Fatalf("ConfirmExactID(%q) returned typed prompt error %v, want validation error", id, err)
		}
		if reader.reads != 0 {
			t.Fatalf("stdin read %d times for invalid id", reader.reads)
		}
		if errBuf.Len() != 0 {
			t.Fatalf("stderr = %q, want no prompt for invalid id", errBuf.String())
		}
	}
}

func TestChooseProvider(t *testing.T) {
	candidates := []ProviderCandidate{
		{Name: "libfoo", Source: "extra", Version: "1.2-1"},
		{Name: "libfoo-git", Source: "aur", Version: "r12.abc-1"},
		{Name: "bar", Source: "core", Version: "2.0-1"},
	}

	valid := []struct {
		input string
		want  int
	}{
		{input: "1\n", want: 0},
		{input: "2\r\n", want: 1},
		{input: "3\n", want: 2},
	}
	for _, tc := range valid {
		env, errBuf := newInteractiveEnv(t, tc.input)
		idx, err := env.ChooseProvider("Choose a provider for dependency:", candidates)
		if err != nil || idx != tc.want {
			t.Fatalf("ChooseProvider(%q) = %d, %v, want %d, nil", tc.input, idx, err, tc.want)
		}
		stderr := errBuf.String()
		for _, want := range []string{
			"Choose a provider for dependency:",
			"1) libfoo (source: extra, version: 1.2-1)",
			"2) libfoo-git (source: aur, version: r12.abc-1)",
			"3) bar (source: core, version: 2.0-1)",
			"Select provider number:",
		} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr = %q, missing %q", stderr, want)
			}
		}
		if i1 := strings.Index(stderr, "1) libfoo "); i1 < 0 {
			t.Fatalf("candidate 1 not displayed: %q", stderr)
		} else if i2 := strings.Index(stderr, "2) libfoo-git "); i2 <= i1 {
			t.Fatalf("candidate 2 not ordered after candidate 1: %q", stderr)
		} else if i3 := strings.Index(stderr, "3) bar "); i3 <= i2 {
			t.Fatalf("candidate 3 not ordered after candidate 2: %q", stderr)
		}
		if strings.Contains(strings.ToLower(stderr), "default") {
			t.Fatalf("stderr = %q, provider choice must not present a default answer", stderr)
		}
	}

	invalid := []struct {
		name  string
		input string
	}{
		{name: "zero", input: "0\n"},
		{name: "out of range", input: "4\n"},
		{name: "negative", input: "-1\n"},
		{name: "explicit plus", input: "+1\n"},
		{name: "leading zero", input: "01\n"},
		{name: "leading space", input: " 1\n"},
		{name: "trailing space", input: "1 \n"},
		{name: "non numeric", input: "libfoo\n"},
		{name: "empty line", input: "\n"},
		{name: "empty eof", input: ""},
		{name: "partial at eof", input: "1"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			env, _ := newInteractiveEnv(t, tc.input)
			idx, err := env.ChooseProvider("Choose:", candidates)
			if idx != -1 {
				t.Fatalf("ChooseProvider(%q) index = %d, want -1", tc.input, idx)
			}
			requireCode(t, err, CodeCancelled, ErrCancelled)
		})
	}

	t.Run("no candidates", func(t *testing.T) {
		reader := &failReader{}
		errBuf := &bytes.Buffer{}
		env := &Environment{
			Stdin:  reader,
			Stderr: errBuf,
			TTY:    TTYState{Stdin: true, Stderr: true},
		}
		idx, err := env.ChooseProvider("Choose:", nil)
		if idx != -1 || err == nil {
			t.Fatalf("ChooseProvider(nil) = %d, %v, want -1 and error", idx, err)
		}
		if reader.reads != 0 || errBuf.Len() != 0 {
			t.Fatalf("empty candidates read=%d stderr=%q, want no I/O", reader.reads, errBuf.String())
		}
	})
}

func TestPromptWriteFailurePreventsRead(t *testing.T) {
	boom := errors.New("boom")
	calls := []struct {
		name string
		call func(*Environment) error
	}{
		{
			name: "confirm",
			call: func(e *Environment) error {
				_, err := e.Confirm("Proceed?")
				return err
			},
		},
		{
			name: "approve",
			call: func(e *Environment) error {
				_, err := e.ConfirmApprove("Review?")
				return err
			},
		},
		{
			name: "exact id",
			call: func(e *Environment) error {
				_, err := e.ConfirmExactID("Delete?", "example")
				return err
			},
		},
		{
			name: "provider",
			call: func(e *Environment) error {
				_, err := e.ChooseProvider("Choose:", []ProviderCandidate{
					{Name: "one", Source: "core", Version: "1-1"},
				})
				return err
			},
		},
	}

	for _, tc := range calls {
		t.Run(tc.name, func(t *testing.T) {
			reader := &failReader{}
			env := &Environment{
				Stdin:  reader,
				Stderr: errWriter{err: boom},
				TTY:    TTYState{Stdin: true, Stderr: true},
			}
			err := tc.call(env)
			if err == nil {
				t.Fatal("expected prompt write error")
			}
			if !errors.Is(err, boom) {
				t.Fatalf("error = %v, want wrapped %v", err, boom)
			}
			if reader.reads != 0 {
				t.Fatalf("stdin read %d times after prompt write failure", reader.reads)
			}
		})
	}
}

func TestPromptLineTooLongCancels(t *testing.T) {
	env, _ := newInteractiveEnv(t, strings.Repeat("a", maxPromptLineBytes+1)+"\n")
	ok, err := env.Confirm("Proceed?")
	if ok {
		t.Fatal("Confirm() accepted oversized input")
	}
	requireCode(t, err, CodeCancelled, ErrCancelled)
	if !strings.Contains(err.Error(), "exceeds limit") {
		t.Fatalf("error = %v, want line-limit reason", err)
	}
}

func TestIsTerminalRejectsNonTerminalFiles(t *testing.T) {
	if IsTerminal(nil) {
		t.Fatal("IsTerminal(nil) = true, want false")
	}

	regular, err := os.OpenFile(filepath.Join(t.TempDir(), "regular"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("open regular file: %v", err)
	}
	defer regular.Close()
	if IsTerminal(regular) {
		t.Fatal("IsTerminal(regular file) = true, want false")
	}

	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	defer devNull.Close()
	if IsTerminal(devNull) {
		t.Fatalf("IsTerminal(%s) = true, want false", os.DevNull)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer r.Close()
	defer w.Close()
	if IsTerminal(r) || IsTerminal(w) {
		t.Fatal("IsTerminal(pipe) = true, want false")
	}

	closed, err := os.CreateTemp(t.TempDir(), "closed")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	name := closed.Name()
	if err := closed.Close(); err != nil {
		t.Fatalf("close temp file: %v", err)
	}
	defer os.Remove(name)
	if IsTerminal(closed) {
		t.Fatal("IsTerminal(closed file) = true, want false")
	}
}

func TestSystemWiring(t *testing.T) {
	env := System(true, false)
	if env == nil {
		t.Fatal("System() returned nil")
	}
	if env.Stdin != os.Stdin || env.Stdout != os.Stdout || env.Stderr != os.Stderr {
		t.Fatal("System() did not bind process standard streams")
	}
	if !env.NoInput || env.Unattended {
		t.Fatalf("System(true, false) flags = NoInput:%v Unattended:%v", env.NoInput, env.Unattended)
	}
	if env.CanPrompt() {
		t.Fatal("System(true, false).CanPrompt() = true, want false")
	}

	env = System(false, true)
	if env.NoInput || !env.Unattended {
		t.Fatalf("System(false, true) flags = NoInput:%v Unattended:%v", env.NoInput, env.Unattended)
	}
	if env.CanPrompt() {
		t.Fatal("System(false, true).CanPrompt() = true, want false")
	}

	state := DetectTTY()
	if state.Stdin != IsTerminal(os.Stdin) ||
		state.Stdout != IsTerminal(os.Stdout) ||
		state.Stderr != IsTerminal(os.Stderr) {
		t.Fatalf("DetectTTY() = %+v, inconsistent with IsTerminal", state)
	}
}

func TestErrorSentinelMatching(t *testing.T) {
	err := &Error{Code: CodeConsentRequired}
	if got := err.Error(); got != "consent.required" {
		t.Fatalf("Error() = %q, want %q", got, "consent.required")
	}
	err.Reason = "need a terminal"
	if got := err.Error(); got != "consent.required: need a terminal" {
		t.Fatalf("Error() = %q, want code and reason", got)
	}
	if !errors.Is(err, ErrConsentRequired) {
		t.Fatal("errors.Is(err, ErrConsentRequired) = false")
	}
	if errors.Is(err, ErrCancelled) {
		t.Fatal("errors.Is(err, ErrCancelled) = true, want false")
	}
	if !errors.Is(err, &Error{Code: CodeConsentRequired}) {
		t.Fatal("errors.Is(err, same-code *Error) = false")
	}
	if errors.Is(err, &Error{Code: CodeCancelled}) {
		t.Fatal("errors.Is(err, different-code *Error) = true")
	}
	if errors.Is(err, io.EOF) {
		t.Fatal("errors.Is(err, io.EOF) = true")
	}

	var nilErr *Error
	if got := nilErr.Error(); got != "<nil>" {
		t.Fatalf("nil *Error.Error() = %q, want <nil>", got)
	}
	if nilErr.Is(ErrCancelled) {
		t.Fatal("nil *Error.Is(ErrCancelled) = true")
	}
}

type promptErrReader struct {
	err error
}

func (r promptErrReader) Read([]byte) (int, error) {
	return 0, r.err
}

func TestReadLineClassifiesClosedInputAsEOF(t *testing.T) {
	boom := errors.New("true read failure")
	cases := []struct {
		name    string
		err     error
		wantEOF bool
	}{
		{"io.EOF", io.EOF, true},
		{"os.ErrClosed", os.ErrClosed, true},
		{"io.ErrClosedPipe", io.ErrClosedPipe, true},
		{"path error wrapping os.ErrClosed", &os.PathError{Op: "read", Path: "stdin", Err: os.ErrClosed}, true},
		{"true read failure", boom, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readLine(promptErrReader{err: tc.err}, maxPromptLineBytes)
			if tc.wantEOF {
				if !errors.Is(err, io.EOF) {
					t.Fatalf("readLine error = %v, want io.EOF", err)
				}
				return
			}
			if errors.Is(err, io.EOF) {
				t.Fatalf("readLine error = %v, unexpectedly classified as EOF", err)
			}
			if !errors.Is(err, boom) {
				t.Fatalf("readLine error = %v, want wrapped %v", err, boom)
			}
		})
	}
}

func TestConfirmClosedStdinCancelsAsEOF(t *testing.T) {
	closedFile, err := os.CreateTemp(t.TempDir(), "closed-stdin")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	if err := closedFile.Close(); err != nil {
		t.Fatalf("close temp file: %v", err)
	}
	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	if err := pipeR.Close(); err != nil {
		t.Fatalf("close pipe reader: %v", err)
	}
	t.Cleanup(func() { _ = pipeW.Close() })

	cases := []struct {
		name  string
		stdin io.Reader
	}{
		{"closed os file", closedFile},
		{"closed pipe reader", pipeR},
		{"os.ErrClosed reader", promptErrReader{err: os.ErrClosed}},
		{"io.ErrClosedPipe reader", promptErrReader{err: io.ErrClosedPipe}},
		{"wrapped closed path error", promptErrReader{err: &os.PathError{Op: "read", Path: "stdin", Err: os.ErrClosed}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errBuf := &bytes.Buffer{}
			env := &Environment{
				Stdin:  tc.stdin,
				Stdout: rejectWriter{t: t},
				Stderr: errBuf,
				TTY:    TTYState{Stdin: true, Stderr: true},
			}
			ok, err := env.Confirm("Proceed?")
			if ok {
				t.Fatal("Confirm() accepted closed input")
			}
			requireCode(t, err, CodeCancelled, ErrCancelled)
			var codeErr *Error
			if !errors.As(err, &codeErr) {
				t.Fatalf("error %v is not *tty.Error", err)
			}
			if codeErr.Reason != "input ended before a response was entered" {
				t.Fatalf("cancellation reason = %q, want EOF reason", codeErr.Reason)
			}
			if !strings.Contains(errBuf.String(), "Proceed? [y/N] ") {
				t.Fatalf("stderr = %q, want prompt", errBuf.String())
			}
		})
	}
}

func TestConfirmTrueReadFailureKeepsIOFailureReason(t *testing.T) {
	boom := errors.New("stdin read failed")
	env := &Environment{
		Stdin:  promptErrReader{err: boom},
		Stdout: rejectWriter{t: t},
		Stderr: &bytes.Buffer{},
		TTY:    TTYState{Stdin: true, Stderr: true},
	}
	ok, err := env.Confirm("Proceed?")
	if ok {
		t.Fatal("Confirm() accepted failed input")
	}
	requireCode(t, err, CodeCancelled, ErrCancelled)
	var codeErr *Error
	if !errors.As(err, &codeErr) {
		t.Fatalf("error %v is not *tty.Error", err)
	}
	if codeErr.Reason != "input could not be read" {
		t.Fatalf("cancellation reason = %q, want non-EOF read failure reason", codeErr.Reason)
	}
}
