// Package desktop provides the X11 desktop integration adapter for pscku.
//
// The adapter is intentionally small and deterministic: session detection is
// derived only from an environment snapshot, and helper programs are resolved
// through an injectable LookPath function and executed through an injectable
// Runner. Tests therefore never need to launch GUI programs.
package desktop

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"strings"
	"unicode/utf8"
)

const (
	// AppName is the fixed application identity passed to desktop helpers.
	AppName = "pscku"

	// MaxNotifyTitleBytes bounds the notification title argument.
	MaxNotifyTitleBytes = 128
	// MaxNotifyBodyBytes bounds the notification body argument.
	MaxNotifyBodyBytes = 1024
	// MaxPromptBytes bounds the prompt text passed to zenity.
	MaxPromptBytes = 1024
	// MaxPasswordBytes bounds the password accepted from zenity stdout.
	MaxPasswordBytes = 4096

	toolNotifySend = "notify-send"
	toolZenity     = "zenity"
)

// Typed desktop error kinds. Errors returned by this package carry one of
// these values in *Error, so callers can use errors.Is or errors.As.
var (
	ErrInvalidUrgency    = errors.New("invalid urgency")
	ErrToolMissing       = errors.New("tool not found")
	ErrNotifyFailed      = errors.New("notification failed")
	ErrRunnerFailed      = errors.New("runner failed")
	ErrCanceled          = errors.New("password prompt canceled")
	ErrTimeout           = errors.New("password prompt timed out")
	ErrEmptyPassword     = errors.New("empty password")
	ErrMalformedPassword = errors.New("malformed password output")
	ErrPasswordTooLarge  = errors.New("password output too large")
)

// Error is the typed error returned by the desktop adapter.
//
// Error deliberately does not render the underlying cause or any captured
// output. This guarantees that a password captured from zenity stdout can
// never leak through error formatting, even if a Runner includes it in its
// error value.
type Error struct {
	Kind error
	Op   string
	Tool string
	Err  error
}

// Error implements the error interface without including the wrapped cause.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	kind := e.Kind
	if kind == nil {
		kind = errors.New("desktop error")
	}
	var b strings.Builder
	b.WriteString("desktop")
	if e.Op != "" {
		b.WriteByte(' ')
		b.WriteString(e.Op)
	}
	b.WriteString(": ")
	if e.Tool != "" {
		b.WriteString(e.Tool)
		b.WriteString(": ")
	}
	b.WriteString(kind.Error())
	return b.String()
}

// Unwrap exposes only the safe cause explicitly attached by this package.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Is reports whether target matches the typed error kind.
func (e *Error) Is(target error) bool {
	if e == nil || target == nil {
		return false
	}
	if e.Kind == target {
		return true
	}
	return e.Kind != nil && errors.Is(e.Kind, target)
}

// LookPathFunc resolves a helper name to an executable path.
type LookPathFunc func(file string) (string, error)

// Runner executes a helper and returns its standard output. Implementations
// must not merge standard error into the returned bytes.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// RunnerFunc adapts a function to Runner.
type RunnerFunc func(ctx context.Context, name string, args ...string) ([]byte, error)

// Run implements Runner.
func (f RunnerFunc) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if f == nil {
		return nil, errors.New("desktop: nil runner function")
	}
	return f(ctx, name, args...)
}

// ExecRunner is the production Runner backed by os/exec.
//
// Standard error is discarded and standard output is captured with a small
// bounded buffer, so a misbehaving helper cannot grow memory without bound.
type ExecRunner struct{}

// maxRunnerOutputBytes is large enough to detect a password output that
// exceeds MaxPasswordBytes (including an optional CRLF terminator).
const maxRunnerOutputBytes = MaxPasswordBytes + 3

type limitedBuffer struct {
	buf       bytes.Buffer
	remaining int
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	if w.remaining > 0 {
		keep := p
		if len(keep) > w.remaining {
			keep = keep[:w.remaining]
		}
		_, _ = w.buf.Write(keep)
		w.remaining -= len(keep)
	}
	// Report all bytes as consumed so the child pipe keeps draining.
	return len(p), nil
}

// Run implements Runner using exec.CommandContext with a bounded stdout sink.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, name, args...)
	out := &limitedBuffer{remaining: maxRunnerOutputBytes}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return out.buf.Bytes(), err
	}
	return out.buf.Bytes(), nil
}

// X11 is the X11 desktop adapter. Zero-valued LookPath and Runner fields use
// exec.LookPath and ExecRunner respectively; tests should inject fakes for
// both so no real process or GUI helper is ever launched.
type X11 struct {
	LookPath LookPathFunc
	Runner   Runner
}

// NewX11 returns an X11 adapter using the production helper resolutions.
func NewX11() *X11 {
	return &X11{
		LookPath: exec.LookPath,
		Runner:   ExecRunner{},
	}
}

func (x *X11) lookPath() LookPathFunc {
	if x != nil && x.LookPath != nil {
		return x.LookPath
	}
	return exec.LookPath
}

func (x *X11) runner() Runner {
	if x != nil && x.Runner != nil {
		return x.Runner
	}
	return ExecRunner{}
}

// DetectX11 reports whether env describes a usable X11 session.
//
// A non-empty DISPLAY is always required. Wayland and XWayland sessions
// (indicated by a non-empty WAYLAND_DISPLAY or XDG_SESSION_TYPE=wayland) are
// rejected even when DISPLAY is present, unless explicitly overridden with
// PSCKU_FORCE_X11=1 or PSCKU_DESKTOP_BACKEND=x11. An explicit
// PSCKU_DESKTOP_BACKEND=wayland disables X11 unless PSCKU_FORCE_X11=1.
func DetectX11(env map[string]string) bool {
	if len(env) == 0 {
		return false
	}
	if strings.TrimSpace(env["DISPLAY"]) == "" {
		return false
	}

	forced := strings.TrimSpace(env["PSCKU_FORCE_X11"]) == "1"
	backend := strings.ToLower(strings.TrimSpace(env["PSCKU_DESKTOP_BACKEND"]))

	if backend == "wayland" && !forced {
		return false
	}
	override := forced || backend == "x11"

	waylandSession := strings.TrimSpace(env["WAYLAND_DISPLAY"]) != "" ||
		strings.EqualFold(strings.TrimSpace(env["XDG_SESSION_TYPE"]), "wayland")
	if waylandSession {
		return override
	}
	return true
}

// Notify sends a notification through notify-send. urgency must be one of
// "low", "normal", or "critical". Title and body are bounded and are passed as
// separate positional arguments after "--", so dash-prefixed text is never
// interpreted as an option.
func (x *X11) Notify(ctx context.Context, title, body, urgency string) error {
	if !validUrgency(urgency) {
		return &Error{Kind: ErrInvalidUrgency, Op: "notify"}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	title = limitText(title, MaxNotifyTitleBytes)
	body = limitText(body, MaxNotifyBodyBytes)

	path, err := x.lookPath()(toolNotifySend)
	if err != nil || path == "" {
		return &Error{Kind: ErrToolMissing, Op: "notify", Tool: toolNotifySend}
	}

	args := []string{
		"--app-name=" + AppName,
		"--urgency=" + urgency,
		"--",
		title,
		body,
	}
	if _, err := x.runner().Run(ctx, path, args...); err != nil {
		return classifyRunnerError("notify", toolNotifySend, ErrNotifyFailed, err)
	}
	return nil
}

// AskPassword prompts for a password using zenity --password and returns the
// single captured line with trailing CR/LF removed. The secret is never
// included in arguments or returned errors.
func (x *X11) AskPassword(ctx context.Context, prompt string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	path, err := x.lookPath()(toolZenity)
	if err != nil || path == "" {
		return "", &Error{Kind: ErrToolMissing, Op: "ask-password", Tool: toolZenity}
	}

	args := []string{"--password", "--title=" + AppName}
	if p := limitText(prompt, MaxPromptBytes); p != "" {
		args = append(args, "--text="+p)
	}

	raw, err := x.runner().Run(ctx, path, args...)
	if err != nil {
		zeroBytes(raw)
		return "", classifyRunnerError("ask-password", toolZenity, ErrRunnerFailed, err)
	}
	defer zeroBytes(raw)

	if len(raw) > MaxPasswordBytes+2 {
		return "", &Error{Kind: ErrPasswordTooLarge, Op: "ask-password", Tool: toolZenity}
	}

	end := len(raw)
	for end > 0 && (raw[end-1] == '\n' || raw[end-1] == '\r') {
		end--
	}
	if end == 0 {
		return "", &Error{Kind: ErrEmptyPassword, Op: "ask-password", Tool: toolZenity}
	}
	if end > MaxPasswordBytes {
		return "", &Error{Kind: ErrPasswordTooLarge, Op: "ask-password", Tool: toolZenity}
	}
	for _, b := range raw[:end] {
		if b == 0 || b == '\n' || b == '\r' {
			return "", &Error{Kind: ErrMalformedPassword, Op: "ask-password", Tool: toolZenity}
		}
	}

	return string(raw[:end]), nil
}

func validUrgency(u string) bool {
	switch u {
	case "low", "normal", "critical":
		return true
	default:
		return false
	}
}

// limitText removes NUL bytes (which cannot appear in exec arguments) and
// truncates to at most max bytes without splitting a valid UTF-8 rune.
func limitText(s string, max int) string {
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	if len(s) <= max {
		return s
	}
	if !utf8.ValidString(s) {
		return s[:max]
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// classifyRunnerError converts a runner failure into a typed error without
// retaining attacker-controlled or output-derived error text. Context
// cancellation is preserved because those sentinel errors carry no secrets.
func classifyRunnerError(op, tool string, fallback error, err error) error {
	if errors.Is(err, context.Canceled) {
		kind := fallback
		if op == "ask-password" {
			kind = ErrCanceled
		}
		return &Error{Kind: kind, Op: op, Tool: tool, Err: context.Canceled}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		kind := fallback
		if op == "ask-password" {
			kind = ErrTimeout
		}
		return &Error{Kind: kind, Op: op, Tool: tool, Err: context.DeadlineExceeded}
	}

	var coder interface {
		ExitCode() int
	}
	if errors.As(err, &coder) && op == "ask-password" {
		switch coder.ExitCode() {
		case 1:
			return &Error{Kind: ErrCanceled, Op: op, Tool: tool}
		case 5:
			return &Error{Kind: ErrTimeout, Op: op, Tool: tool}
		}
	}
	return &Error{Kind: fallback, Op: op, Tool: tool}
}

// compile-time checks that RunnerFunc and ExecRunner implement Runner.
var (
	_ Runner = RunnerFunc(nil)
	_ Runner = ExecRunner{}
)
