package desktop

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

type recordedCall struct {
	ctx  context.Context
	name string
	args []string
}

type fakeEnv struct {
	lookups     []string
	lookupErr   map[string]error
	lookupPaths map[string]string
	calls       []recordedCall
	stdout      []byte
	runErr      error
	runFn       func(ctx context.Context, name string, args ...string) ([]byte, error)
}

func (f *fakeEnv) adapter() *X11 {
	return &X11{
		LookPath: func(file string) (string, error) {
			f.lookups = append(f.lookups, file)
			if err, ok := f.lookupErr[file]; ok {
				return "", err
			}
			if p, ok := f.lookupPaths[file]; ok {
				return p, nil
			}
			return "/fake/bin/" + file, nil
		},
		Runner: RunnerFunc(func(ctx context.Context, name string, args ...string) ([]byte, error) {
			cp := append([]string(nil), args...)
			f.calls = append(f.calls, recordedCall{ctx: ctx, name: name, args: cp})
			if f.runFn != nil {
				return f.runFn(ctx, name, args...)
			}
			return append([]byte(nil), f.stdout...), f.runErr
		}),
	}
}

type exitCodeError int

func (e exitCodeError) Error() string { return fmt.Sprintf("exit status %d", int(e)) }
func (e exitCodeError) ExitCode() int { return int(e) }

func assertTypedError(t *testing.T, err, kind error, op, tool string) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error kind %q, got nil", kind)
	}
	if !errors.Is(err, kind) {
		t.Fatalf("errors.Is(%v, %v) = false", err, kind)
	}
	var de *Error
	if !errors.As(err, &de) {
		t.Fatalf("error %T is not *Error", err)
	}
	if de.Kind != kind {
		t.Fatalf("Kind = %v, want %v", de.Kind, kind)
	}
	if de.Op != op {
		t.Fatalf("Op = %q, want %q", de.Op, op)
	}
	if de.Tool != tool {
		t.Fatalf("Tool = %q, want %q", de.Tool, tool)
	}
	return de
}

func errorChainContains(err error, needle string) bool {
	for err != nil {
		if strings.Contains(err.Error(), needle) {
			return true
		}
		err = errors.Unwrap(err)
	}
	return false
}

func TestDetectX11(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want bool
	}{
		{"nil env", nil, false},
		{"empty env", map[string]string{}, false},
		{"x11 display only", map[string]string{"DISPLAY": ":0"}, true},
		{"x11 session type", map[string]string{"DISPLAY": ":0.0", "XDG_SESSION_TYPE": "x11"}, true},
		{"missing display", map[string]string{"XDG_SESSION_TYPE": "x11"}, false},
		{"empty display", map[string]string{"DISPLAY": ""}, false},
		{"blank display", map[string]string{"DISPLAY": "   "}, false},
		{"empty wayland display is not wayland", map[string]string{"DISPLAY": ":0", "WAYLAND_DISPLAY": ""}, true},
		{"wayland display env excludes x11", map[string]string{"DISPLAY": ":0", "WAYLAND_DISPLAY": "wayland-0"}, false},
		{"wayland session type excludes x11", map[string]string{"DISPLAY": ":0", "XDG_SESSION_TYPE": "wayland"}, false},
		{"wayland session type case/space", map[string]string{"DISPLAY": ":0", "XDG_SESSION_TYPE": " Wayland "}, false},
		{"xwayland display plus wayland socket", map[string]string{
			"DISPLAY": ":0", "WAYLAND_DISPLAY": "wayland-1", "XDG_SESSION_TYPE": "x11",
		}, false},
		{"force x11 overrides wayland display", map[string]string{
			"DISPLAY": ":0", "WAYLAND_DISPLAY": "wayland-0", "PSCKU_FORCE_X11": "1",
		}, true},
		{"force x11 overrides wayland session type", map[string]string{
			"DISPLAY": ":0", "XDG_SESSION_TYPE": "wayland", "PSCKU_FORCE_X11": "1",
		}, true},
		{"force x11 still requires display", map[string]string{
			"WAYLAND_DISPLAY": "wayland-0", "PSCKU_FORCE_X11": "1",
		}, false},
		{"force x11 zero is not override", map[string]string{
			"DISPLAY": ":0", "WAYLAND_DISPLAY": "wayland-0", "PSCKU_FORCE_X11": "0",
		}, false},
		{"backend x11 overrides wayland", map[string]string{
			"DISPLAY": ":0", "WAYLAND_DISPLAY": "wayland-0", "PSCKU_DESKTOP_BACKEND": "x11",
		}, true},
		{"backend x11 case insensitive override", map[string]string{
			"DISPLAY": ":0", "XDG_SESSION_TYPE": "wayland", "PSCKU_DESKTOP_BACKEND": " X11 ",
		}, true},
		{"backend x11 still requires display", map[string]string{
			"XDG_SESSION_TYPE": "wayland", "PSCKU_DESKTOP_BACKEND": "x11",
		}, false},
		{"backend wayland disables x11", map[string]string{
			"DISPLAY": ":0", "XDG_SESSION_TYPE": "x11", "PSCKU_DESKTOP_BACKEND": "wayland",
		}, false},
		{"force x11 wins over backend wayland", map[string]string{
			"DISPLAY": ":0", "PSCKU_DESKTOP_BACKEND": "wayland", "PSCKU_FORCE_X11": "1",
		}, true},
		{"backend other does not exclude native x11", map[string]string{
			"DISPLAY": ":0", "PSCKU_DESKTOP_BACKEND": "auto",
		}, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := DetectX11(tc.env); got != tc.want {
				t.Fatalf("DetectX11(%v) = %v, want %v", tc.env, got, tc.want)
			}
		})
	}
}

func TestNotifyArgumentConstruction(t *testing.T) {
	for _, urgency := range []string{"low", "normal", "critical"} {
		t.Run(urgency, func(t *testing.T) {
			env := &fakeEnv{}
			x := env.adapter()
			if err := x.Notify(context.Background(), "Update complete", "12 packages upgraded", urgency); err != nil {
				t.Fatalf("Notify returned error: %v", err)
			}
			if !reflect.DeepEqual(env.lookups, []string{"notify-send"}) {
				t.Fatalf("lookups = %v, want [notify-send]", env.lookups)
			}
			if len(env.calls) != 1 {
				t.Fatalf("calls = %d, want 1", len(env.calls))
			}
			call := env.calls[0]
			if call.name != "/fake/bin/notify-send" {
				t.Fatalf("runner name = %q, want resolved path", call.name)
			}
			wantArgs := []string{
				"--app-name=pscku",
				"--urgency=" + urgency,
				"--",
				"Update complete",
				"12 packages upgraded",
			}
			if !reflect.DeepEqual(call.args, wantArgs) {
				t.Fatalf("args = %#v, want %#v", call.args, wantArgs)
			}
		})
	}
}

func TestNotifyDashPrefixedTextStaysAfterOptionTerminator(t *testing.T) {
	env := &fakeEnv{}
	x := env.adapter()
	title := "--urgency=critical"
	body := "-u critical\n--app-name=evil $(touch /tmp/pscku-should-not-exist)"
	if err := x.Notify(context.Background(), title, body, "normal"); err != nil {
		t.Fatalf("Notify returned error: %v", err)
	}
	args := env.calls[0].args
	if len(args) != 5 {
		t.Fatalf("len(args) = %d, want 5: %#v", len(args), args)
	}
	if args[0] != "--app-name=pscku" || args[1] != "--urgency=normal" || args[2] != "--" {
		t.Fatalf("fixed option prefix changed: %#v", args[:3])
	}
	if args[3] != title || args[4] != body {
		t.Fatalf("positional args = %#v, want title/body literals", args[3:])
	}
	for _, a := range args {
		if strings.Contains(a, "sh -c") {
			t.Fatalf("unexpected shell command arg: %q", a)
		}
	}
}

func TestNotifyInvalidUrgency(t *testing.T) {
	for _, urgency := range []string{"", "high", "CRITICAL", "Low", " normal", "critical ", "critical\n"} {
		t.Run(fmt.Sprintf("%q", urgency), func(t *testing.T) {
			env := &fakeEnv{}
			x := env.adapter()
			err := x.Notify(context.Background(), "title", "body", urgency)
			assertTypedError(t, err, ErrInvalidUrgency, "notify", "")
			if len(env.lookups) != 0 || len(env.calls) != 0 {
				t.Fatalf("invalid urgency still invoked helpers: lookups=%v calls=%v", env.lookups, env.calls)
			}
		})
	}
}

func TestNotifyLimitsAndSanitizesText(t *testing.T) {
	t.Run("truncates ASCII", func(t *testing.T) {
		env := &fakeEnv{}
		x := env.adapter()
		title := strings.Repeat("t", MaxNotifyTitleBytes+50)
		body := strings.Repeat("b", MaxNotifyBodyBytes+500)
		if err := x.Notify(context.Background(), title, body, "normal"); err != nil {
			t.Fatalf("Notify returned error: %v", err)
		}
		args := env.calls[0].args
		if len(args[3]) != MaxNotifyTitleBytes {
			t.Fatalf("title len = %d, want %d", len(args[3]), MaxNotifyTitleBytes)
		}
		if len(args[4]) != MaxNotifyBodyBytes {
			t.Fatalf("body len = %d, want %d", len(args[4]), MaxNotifyBodyBytes)
		}
		if !strings.HasPrefix(title, args[3]) || !strings.HasPrefix(body, args[4]) {
			t.Fatalf("truncated values are not prefixes")
		}
	})

	t.Run("truncates on UTF-8 boundary", func(t *testing.T) {
		env := &fakeEnv{}
		x := env.adapter()
		title := strings.Repeat("é", MaxNotifyTitleBytes) // 2 bytes each
		body := strings.Repeat("日", MaxNotifyBodyBytes)   // 3 bytes each
		if err := x.Notify(context.Background(), title, body, "low"); err != nil {
			t.Fatalf("Notify returned error: %v", err)
		}
		args := env.calls[0].args
		if len(args[3]) > MaxNotifyTitleBytes || len(args[4]) > MaxNotifyBodyBytes {
			t.Fatalf("limits exceeded: title=%d body=%d", len(args[3]), len(args[4]))
		}
		if !utf8.ValidString(args[3]) || !utf8.ValidString(args[4]) {
			t.Fatalf("truncation split a UTF-8 rune: %q %q", args[3], args[4])
		}
		if len(args[3]) != MaxNotifyTitleBytes {
			t.Fatalf("title len = %d, want %d", len(args[3]), MaxNotifyTitleBytes)
		}
		if len(args[4]) < MaxNotifyBodyBytes-2 || len(args[4]) > MaxNotifyBodyBytes {
			t.Fatalf("body len = %d, want near %d", len(args[4]), MaxNotifyBodyBytes)
		}
	})

	t.Run("removes NUL bytes", func(t *testing.T) {
		env := &fakeEnv{}
		x := env.adapter()
		if err := x.Notify(context.Background(), "ti\x00tle", "bo\x00dy", "critical"); err != nil {
			t.Fatalf("Notify returned error: %v", err)
		}
		args := env.calls[0].args
		if args[3] != "title" || args[4] != "body" {
			t.Fatalf("NUL not removed: title=%q body=%q", args[3], args[4])
		}
	})
}

func TestNotifyToolMissing(t *testing.T) {
	t.Run("lookpath error", func(t *testing.T) {
		env := &fakeEnv{lookupErr: map[string]error{"notify-send": errors.New("not found")}}
		x := env.adapter()
		err := x.Notify(context.Background(), "t", "b", "normal")
		assertTypedError(t, err, ErrToolMissing, "notify", "notify-send")
		if len(env.calls) != 0 {
			t.Fatalf("runner called despite missing tool: %v", env.calls)
		}
	})

	t.Run("lookpath empty path nil error", func(t *testing.T) {
		env := &fakeEnv{lookupPaths: map[string]string{"notify-send": ""}}
		x := env.adapter()
		err := x.Notify(context.Background(), "t", "b", "normal")
		assertTypedError(t, err, ErrToolMissing, "notify", "notify-send")
		if len(env.calls) != 0 {
			t.Fatalf("runner called despite empty path")
		}
	})
}

func TestNotifyRunnerFailureIsTypedAndSingleAttempt(t *testing.T) {
	runnerErr := errors.New("dbus unavailable")
	env := &fakeEnv{runErr: runnerErr}
	x := env.adapter()
	err := x.Notify(context.Background(), "t", "b", "normal")
	assertTypedError(t, err, ErrNotifyFailed, "notify", "notify-send")
	if len(env.calls) != 1 {
		t.Fatalf("calls = %d, want 1 (no retry)", len(env.calls))
	}
	if errors.Is(err, runnerErr) {
		t.Fatalf("raw runner error should not be retained in error chain")
	}
}

func TestNotifyContextErrorPreserved(t *testing.T) {
	env := &fakeEnv{runErr: context.Canceled}
	x := env.adapter()
	err := x.Notify(context.Background(), "t", "b", "normal")
	assertTypedError(t, err, ErrNotifyFailed, "notify", "notify-send")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled in error chain, got %v", err)
	}
}

func TestNotifyPassesCallerContext(t *testing.T) {
	type key struct{}
	ctx := context.WithValue(context.Background(), key{}, "trace")
	env := &fakeEnv{}
	x := env.adapter()
	if err := x.Notify(ctx, "t", "b", "normal"); err != nil {
		t.Fatalf("Notify returned error: %v", err)
	}
	if got := env.calls[0].ctx.Value(key{}); got != "trace" {
		t.Fatalf("context value = %v, want trace", got)
	}
}

func TestAskPasswordArgsAndSuccess(t *testing.T) {
	env := &fakeEnv{stdout: []byte(" s3cr3t--\r\n")}
	x := env.adapter()
	const prompt = "Enter password --title=evil"
	secret, err := x.AskPassword(context.Background(), prompt)
	if err != nil {
		t.Fatalf("AskPassword returned error: %v", err)
	}
	wantSecret := " s3cr3t--"
	if secret != wantSecret {
		t.Fatalf("secret = %q, want %q", secret, wantSecret)
	}
	if !reflect.DeepEqual(env.lookups, []string{"zenity"}) {
		t.Fatalf("lookups = %v, want [zenity]", env.lookups)
	}
	if len(env.calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(env.calls))
	}
	call := env.calls[0]
	if call.name != "/fake/bin/zenity" {
		t.Fatalf("runner name = %q, want resolved path", call.name)
	}
	wantArgs := []string{"--password", "--title=pscku", "--text=" + prompt}
	if !reflect.DeepEqual(call.args, wantArgs) {
		t.Fatalf("args = %#v, want %#v", call.args, wantArgs)
	}
	for _, a := range call.args {
		if strings.Contains(a, "s3cr3t") {
			t.Fatalf("secret leaked into argv: %q", a)
		}
	}
}

func TestAskPasswordEmptyPromptUsesFixedArgs(t *testing.T) {
	env := &fakeEnv{stdout: []byte("secret\n")}
	x := env.adapter()
	if _, err := x.AskPassword(context.Background(), ""); err != nil {
		t.Fatalf("AskPassword returned error: %v", err)
	}
	wantArgs := []string{"--password", "--title=pscku"}
	if !reflect.DeepEqual(env.calls[0].args, wantArgs) {
		t.Fatalf("args = %#v, want %#v", env.calls[0].args, wantArgs)
	}
}

func TestAskPasswordDashPrefixedPromptCannotBecomeOption(t *testing.T) {
	env := &fakeEnv{stdout: []byte("secret\n")}
	x := env.adapter()
	if _, err := x.AskPassword(context.Background(), "--password"); err != nil {
		t.Fatalf("AskPassword returned error: %v", err)
	}
	wantArgs := []string{"--password", "--title=pscku", "--text=--password"}
	if !reflect.DeepEqual(env.calls[0].args, wantArgs) {
		t.Fatalf("args = %#v, want %#v", env.calls[0].args, wantArgs)
	}
}

func TestAskPasswordPromptLimitsAndSanitization(t *testing.T) {
	env := &fakeEnv{stdout: []byte("secret\n")}
	x := env.adapter()
	prompt := strings.Repeat("é", MaxPromptBytes) + "\x00tail"
	if _, err := x.AskPassword(context.Background(), prompt); err != nil {
		t.Fatalf("AskPassword returned error: %v", err)
	}
	args := env.calls[0].args
	if len(args) != 3 || !strings.HasPrefix(args[2], "--text=") {
		t.Fatalf("args = %#v, want single --text argument", args)
	}
	text := strings.TrimPrefix(args[2], "--text=")
	if len(text) > MaxPromptBytes || !utf8.ValidString(text) {
		t.Fatalf("prompt not limited on UTF-8 boundary: len=%d valid=%v", len(text), utf8.ValidString(text))
	}
	if strings.ContainsRune(text, 0) {
		t.Fatalf("NUL not removed from prompt")
	}
}

func TestAskPasswordTrimsLineEndings(t *testing.T) {
	tests := []struct {
		name string
		out  string
		want string
	}{
		{"lf", "secret\n", "secret"},
		{"crlf", "secret\r\n", "secret"},
		{"cr", "secret\r", "secret"},
		{"no newline", "secret", "secret"},
		{"dash password", "--pass--\n", "--pass--"},
		{"preserves spaces", " secret with spaces \n", " secret with spaces "},
		{"multiple trailing line endings", "secret\r\n\n", "secret"},
		{"space only is not empty", " \n", " "},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := &fakeEnv{stdout: []byte(tc.out)}
			x := env.adapter()
			got, err := x.AskPassword(context.Background(), "Password")
			if err != nil {
				t.Fatalf("AskPassword returned error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAskPasswordRejectsEmptyOutput(t *testing.T) {
	for _, out := range []string{"", "\n", "\r", "\r\n", "\n\n\r\n"} {
		t.Run(fmt.Sprintf("%q", out), func(t *testing.T) {
			env := &fakeEnv{stdout: []byte(out)}
			x := env.adapter()
			secret, err := x.AskPassword(context.Background(), "Password")
			if secret != "" {
				t.Fatalf("secret = %q, want empty", secret)
			}
			assertTypedError(t, err, ErrEmptyPassword, "ask-password", "zenity")
			if len(env.calls) != 1 {
				t.Fatalf("calls = %d, want 1 (no retry)", len(env.calls))
			}
		})
	}
}

func TestAskPasswordRejectsMalformedOutputWithoutLeaking(t *testing.T) {
	tests := []struct {
		name    string
		out     string
		secret  string
		wantErr error
	}{
		{"embedded newline", "top\nsecret-tail\n", "secret-tail", ErrMalformedPassword},
		{"embedded CR", "top\rsecret-tail", "secret-tail", ErrMalformedPassword},
		{"NUL byte", "secret-tail\x00\n", "secret-tail", ErrMalformedPassword},
		{"oversized by one", strings.Repeat("x", MaxPasswordBytes+1), "xxxx", ErrPasswordTooLarge},
		{"oversized with terminator", strings.Repeat("x", MaxPasswordBytes+1) + "\n", "xxxx", ErrPasswordTooLarge},
		{"far oversized", strings.Repeat("x", MaxPasswordBytes+100), "xxxx", ErrPasswordTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := &fakeEnv{stdout: []byte(tc.out)}
			x := env.adapter()
			secret, err := x.AskPassword(context.Background(), "Password")
			if secret != "" {
				t.Fatalf("secret = %q, want empty", secret)
			}
			assertTypedError(t, err, tc.wantErr, "ask-password", "zenity")
			if errorChainContains(err, tc.secret) {
				t.Fatalf("secret leaked in error: %v", err)
			}
			if strings.Contains(fmt.Sprintf("%+v", err), tc.secret) {
				t.Fatalf("secret leaked in formatted error: %+v", err)
			}
			if len(env.calls) != 1 {
				t.Fatalf("calls = %d, want 1 (no retry)", len(env.calls))
			}
		})
	}
}

func TestAskPasswordAcceptsMaximumLengthSecret(t *testing.T) {
	secretText := strings.Repeat("s", MaxPasswordBytes)
	env := &fakeEnv{stdout: []byte(secretText + "\r\n")}
	x := env.adapter()
	got, err := x.AskPassword(context.Background(), "Password")
	if err != nil {
		t.Fatalf("AskPassword returned error: %v", err)
	}
	if got != secretText {
		t.Fatalf("got len %d, want len %d", len(got), len(secretText))
	}
}

func TestAskPasswordMissingZenity(t *testing.T) {
	t.Run("lookpath error", func(t *testing.T) {
		env := &fakeEnv{lookupErr: map[string]error{"zenity": errors.New("not found")}}
		x := env.adapter()
		secret, err := x.AskPassword(context.Background(), "Password")
		if secret != "" {
			t.Fatalf("secret = %q, want empty", secret)
		}
		assertTypedError(t, err, ErrToolMissing, "ask-password", "zenity")
		if len(env.calls) != 0 {
			t.Fatalf("runner called despite missing zenity")
		}
	})

	t.Run("empty path nil error", func(t *testing.T) {
		env := &fakeEnv{lookupPaths: map[string]string{"zenity": ""}}
		x := env.adapter()
		_, err := x.AskPassword(context.Background(), "Password")
		assertTypedError(t, err, ErrToolMissing, "ask-password", "zenity")
		if len(env.calls) != 0 {
			t.Fatalf("runner called despite empty path")
		}
	})
}

func TestAskPasswordRunnerErrorMapsTypedAndRedactsSecret(t *testing.T) {
	const secret = "canary-super-secret"

	t.Run("generic error containing secret", func(t *testing.T) {
		env := &fakeEnv{runErr: errors.New("failed while handling " + secret)}
		x := env.adapter()
		got, err := x.AskPassword(context.Background(), "Password")
		if got != "" {
			t.Fatalf("secret = %q, want empty", got)
		}
		assertTypedError(t, err, ErrRunnerFailed, "ask-password", "zenity")
		if errorChainContains(err, secret) || strings.Contains(fmt.Sprintf("%+v", err), secret) {
			t.Fatalf("secret leaked in error: %v", err)
		}
		if len(env.calls) != 1 {
			t.Fatalf("calls = %d, want 1 (no retry)", len(env.calls))
		}
	})

	t.Run("error with stdout secret zeros buffer", func(t *testing.T) {
		raw := []byte(secret + "\n")
		env := &fakeEnv{runFn: func(context.Context, string, ...string) ([]byte, error) {
			return raw, errors.New("runner failed: " + secret)
		}}
		x := env.adapter()
		got, err := x.AskPassword(context.Background(), "Password")
		if got != "" {
			t.Fatalf("secret = %q, want empty", got)
		}
		assertTypedError(t, err, ErrRunnerFailed, "ask-password", "zenity")
		if errorChainContains(err, secret) || strings.Contains(fmt.Sprintf("%+v", err), secret) {
			t.Fatalf("secret leaked in error: %v", err)
		}
		if !bytes.Equal(raw, make([]byte, len(raw))) {
			t.Fatalf("stdout buffer was not zeroed on runner error: %v", raw)
		}
	})

	for _, tc := range []struct {
		name string
		code exitCodeError
		kind error
	}{
		{"exit 1 is canceled", 1, ErrCanceled},
		{"exit 5 is timeout", 5, ErrTimeout},
		{"exit 126 is runner failure", 126, ErrRunnerFailed},
		{"exit 127 is runner failure", 127, ErrRunnerFailed},
		{"exit 255 is runner failure", 255, ErrRunnerFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := &fakeEnv{runErr: tc.code}
			x := env.adapter()
			got, err := x.AskPassword(context.Background(), "Password")
			if got != "" {
				t.Fatalf("secret = %q, want empty", got)
			}
			assertTypedError(t, err, tc.kind, "ask-password", "zenity")
			if len(env.calls) != 1 {
				t.Fatalf("calls = %d, want 1 (no retry)", len(env.calls))
			}
		})
	}

	t.Run("context canceled", func(t *testing.T) {
		env := &fakeEnv{runErr: context.Canceled}
		x := env.adapter()
		_, err := x.AskPassword(context.Background(), "Password")
		assertTypedError(t, err, ErrCanceled, "ask-password", "zenity")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled in error chain")
		}
		if len(env.calls) != 1 {
			t.Fatalf("calls = %d, want 1 (no retry)", len(env.calls))
		}
	})

	t.Run("context deadline", func(t *testing.T) {
		env := &fakeEnv{runErr: context.DeadlineExceeded}
		x := env.adapter()
		_, err := x.AskPassword(context.Background(), "Password")
		assertTypedError(t, err, ErrTimeout, "ask-password", "zenity")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded in error chain")
		}
	})

	t.Run("cancel error text that includes secret is redacted", func(t *testing.T) {
		env := &fakeEnv{runErr: secretExitError{code: 1, text: "canceled with " + secret}}
		x := env.adapter()
		_, err := x.AskPassword(context.Background(), "Password")
		assertTypedError(t, err, ErrCanceled, "ask-password", "zenity")
		if errorChainContains(err, secret) || strings.Contains(fmt.Sprintf("%+v", err), secret) {
			t.Fatalf("secret leaked in cancel error: %v", err)
		}
	})
}

type secretExitError struct {
	code int
	text string
}

func (e secretExitError) Error() string { return e.text }
func (e secretExitError) ExitCode() int { return e.code }

func TestAskPasswordPassesCallerContext(t *testing.T) {
	type key struct{}
	ctx := context.WithValue(context.Background(), key{}, "trace")
	env := &fakeEnv{stdout: []byte("secret\n")}
	x := env.adapter()
	if _, err := x.AskPassword(ctx, "Password"); err != nil {
		t.Fatalf("AskPassword returned error: %v", err)
	}
	if got := env.calls[0].ctx.Value(key{}); got != "trace" {
		t.Fatalf("context value = %v, want trace", got)
	}
}
