// Package tty implements deterministic terminal detection, interactive
// eligibility checks, and consent prompts for pscku.
//
// Behavior is driven entirely by an Environment value. Production callers use
// System to bind the process standard streams; tests construct an Environment
// with in-memory streams and explicit TTY flags, so no real terminal is needed.
//
// Prompts are written only to stderr and read only when stdin is an interactive
// terminal, --no-input is absent, and the invocation is not unattended. When a
// prompt cannot be displayed and answered interactively, stdin is never read
// and the prompt returns a typed Error carrying the CLI error code (for example
// consent.required, review.required, or choice.required). EOF, a closed input,
// or any unrecognized answer is a cancellation (cancelled).
package tty

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const (
	// maxPromptLineBytes bounds a single prompt response. Input longer than
	// this is rejected as cancelled without growing memory without limit.
	maxPromptLineBytes = 4096
)

// Code is a stable CLI error code associated with a typed Error.
type Code string

const (
	// CodeCancelled identifies user cancellation, EOF, or invalid input.
	CodeCancelled Code = "cancelled"
	// CodeConsentRequired identifies a missing interactive confirmation.
	CodeConsentRequired Code = "consent.required"
	// CodeReviewRequired identifies a missing interactive AUR review approval.
	CodeReviewRequired Code = "review.required"
	// CodeChoiceRequired identifies a required provider choice that could not
	// be made interactively.
	CodeChoiceRequired Code = "choice.required"
	// CodeUnattendedUnsupported identifies a real package mutation refused
	// because an interactive TTY (or a non-unattended, input-enabled run) is
	// required.
	CodeUnattendedUnsupported Code = "policy.unattended_unsupported"
)

// Sentinel errors matched by errors.Is for each CLI error code.
var (
	ErrCancelled             = errors.New("tty: cancelled")
	ErrConsentRequired       = errors.New("tty: consent required")
	ErrReviewRequired        = errors.New("tty: review required")
	ErrChoiceRequired        = errors.New("tty: choice required")
	ErrUnattendedUnsupported = errors.New("tty: unattended mutation unsupported")
)

// Error is a typed prompt or policy failure with a stable CLI error code.
type Error struct {
	Code   Code
	Reason string
}

// Error returns the stable code followed by an optional human-readable reason.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Reason == "" {
		return string(e.Code)
	}
	return string(e.Code) + ": " + e.Reason
}

// Is supports errors.Is against the package sentinel errors and against
// another *Error carrying the same code.
func (e *Error) Is(target error) bool {
	if e == nil || target == nil {
		return false
	}
	switch target {
	case ErrCancelled:
		return e.Code == CodeCancelled
	case ErrConsentRequired:
		return e.Code == CodeConsentRequired
	case ErrReviewRequired:
		return e.Code == CodeReviewRequired
	case ErrChoiceRequired:
		return e.Code == CodeChoiceRequired
	case ErrUnattendedUnsupported:
		return e.Code == CodeUnattendedUnsupported
	}
	if other, ok := target.(*Error); ok {
		return e.Code == other.Code
	}
	return false
}

// TTYState records terminal state for each standard stream independently.
type TTYState struct {
	Stdin  bool
	Stdout bool
	Stderr bool
}

// Environment contains the injectable streams, terminal checks, and invocation
// policy used by this package. A nil *Environment is safe to use and fails
// closed: every check reports unavailable and every prompt refuses without
// reading input.
type Environment struct {
	// Stdin is the prompt input stream.
	Stdin io.Reader
	// Stdout is the process data stream. Prompts never write to it; it is
	// carried here only so tests and callers can verify it stays clean.
	Stdout io.Writer
	// Stderr receives all prompt text.
	Stderr io.Writer

	// TTY reports the terminal state of each standard stream.
	TTY TTYState

	// NoInput corresponds to --no-input: every prompt is disabled even on a
	// TTY and stdin must never be read.
	NoInput bool
	// Unattended marks a run detected as unattended (for example a scripted or
	// service context). Unattended runs are never prompted and cannot perform
	// real package mutations.
	Unattended bool
}

// System returns an Environment bound to the process standard streams using
// real terminal detection. The noInput and unattended flags are supplied by the
// caller's invocation policy.
func System(noInput, unattended bool) *Environment {
	return &Environment{
		Stdin:      os.Stdin,
		Stdout:     os.Stdout,
		Stderr:     os.Stderr,
		TTY:        DetectTTY(),
		NoInput:    noInput,
		Unattended: unattended,
	}
}

// DetectTTY reports the terminal state of os.Stdin, os.Stdout, and os.Stderr
// independently.
func DetectTTY() TTYState {
	return TTYState{
		Stdin:  IsTerminal(os.Stdin),
		Stdout: IsTerminal(os.Stdout),
		Stderr: IsTerminal(os.Stderr),
	}
}

// IsTerminal reports whether f is an interactive terminal. It uses the
// TCGETS terminal ioctl so character devices such as /dev/null are not
// mistaken for terminals.
func IsTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	var termios syscall.Termios
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(syscall.TCGETS),
		uintptr(unsafe.Pointer(&termios)),
	)
	return errno == 0
}

// StdinIsTTY reports whether stdin is a terminal.
func (e *Environment) StdinIsTTY() bool {
	return e != nil && e.TTY.Stdin
}

// StdoutIsTTY reports whether stdout is a terminal.
func (e *Environment) StdoutIsTTY() bool {
	return e != nil && e.TTY.Stdout
}

// StderrIsTTY reports whether stderr is a terminal.
func (e *Environment) StderrIsTTY() bool {
	return e != nil && e.TTY.Stderr
}

// CanPrompt reports whether prompts may be displayed on stderr and input may
// be read from stdin. Both streams must be available, stdin must be a terminal,
// --no-input must be absent, and the run must not be unattended.
func (e *Environment) CanPrompt() bool {
	return e != nil &&
		e.Stdin != nil &&
		e.Stderr != nil &&
		e.TTY.Stdin &&
		!e.NoInput &&
		!e.Unattended
}

// RealMutationEligible reports whether a real package mutation may proceed.
// Real mutations require stdin and stderr to be terminals, --no-input to be
// absent, and the run not to be unattended. Stdout may be redirected (for
// example for --json).
func (e *Environment) RealMutationEligible() bool {
	return e != nil &&
		e.TTY.Stdin &&
		e.TTY.Stderr &&
		!e.NoInput &&
		!e.Unattended
}

// CheckRealMutation returns nil when a real package mutation is allowed.
// Otherwise it returns a *Error with CodeUnattendedUnsupported and a reason
// listing every failed requirement.
func (e *Environment) CheckRealMutation() error {
	if e == nil {
		return &Error{Code: CodeUnattendedUnsupported, Reason: "environment is nil"}
	}
	var reasons []string
	if !e.TTY.Stdin {
		reasons = append(reasons, "stdin is not a terminal")
	}
	if !e.TTY.Stderr {
		reasons = append(reasons, "stderr is not a terminal")
	}
	if e.NoInput {
		reasons = append(reasons, "--no-input disables prompts")
	}
	if e.Unattended {
		reasons = append(reasons, "unattended execution is not supported")
	}
	if len(reasons) > 0 {
		return &Error{
			Code:   CodeUnattendedUnsupported,
			Reason: strings.Join(reasons, "; "),
		}
	}
	return nil
}

// ProviderCandidate is one option displayed by ChooseProvider. Source and
// Version supply the context shown alongside the candidate name.
type ProviderCandidate struct {
	Name    string
	Source  string
	Version string
}

// Confirm presents a default-No y/N confirmation prompt on stderr. Only an
// explicit y or yes (ASCII case-insensitive) confirms. Any other answer, empty
// input, EOF, or a read failure cancels.
//
// If prompting is unavailable (not a TTY, --no-input, unattended, or missing
// streams), stdin is not read and a *Error with CodeConsentRequired is returned.
func (e *Environment) Confirm(prompt string) (bool, error) {
	if !e.CanPrompt() {
		return false, &Error{Code: CodeConsentRequired, Reason: e.promptBlockReason()}
	}
	if err := e.writePrompt(prompt + " [y/N] "); err != nil {
		return false, err
	}
	line, err := e.promptLine()
	if err != nil {
		return false, err
	}
	if strings.EqualFold(line, "y") || strings.EqualFold(line, "yes") {
		return true, nil
	}
	return false, &Error{
		Code:   CodeCancelled,
		Reason: "confirmation requires y or yes",
	}
}

// ConfirmApprove presents an AUR review confirmation prompt on stderr and
// requires the exact literal word approve (lowercase, no surrounding
// whitespace). Any other answer, empty input, EOF, or a read failure cancels.
//
// If prompting is unavailable, stdin is not read and a *Error with
// CodeReviewRequired is returned.
func (e *Environment) ConfirmApprove(prompt string) (bool, error) {
	if !e.CanPrompt() {
		return false, &Error{Code: CodeReviewRequired, Reason: e.promptBlockReason()}
	}
	if err := e.writePrompt(prompt + ` (type "approve" to confirm): `); err != nil {
		return false, err
	}
	line, err := e.promptLine()
	if err != nil {
		return false, err
	}
	if line == "approve" {
		return true, nil
	}
	return false, &Error{
		Code:   CodeCancelled,
		Reason: `review requires the exact word "approve"`,
	}
}

// ConfirmExactID presents a destructive confirmation prompt on stderr and
// requires the response to equal id exactly. The caller is responsible for
// printing the consequences of the action in prompt.
//
// If prompting is unavailable, stdin is not read and a *Error with
// CodeConsentRequired is returned. An empty id or an id containing a line break
// is rejected before any prompt output or input read.
func (e *Environment) ConfirmExactID(prompt, id string) (bool, error) {
	if id == "" || strings.ContainsAny(id, "\r\n") {
		return false, fmt.Errorf("tty: invalid confirmation id")
	}
	if !e.CanPrompt() {
		return false, &Error{Code: CodeConsentRequired, Reason: e.promptBlockReason()}
	}
	if err := e.writePrompt(fmt.Sprintf("%s (type %q to confirm): ", prompt, id)); err != nil {
		return false, err
	}
	line, err := e.promptLine()
	if err != nil {
		return false, err
	}
	if line == id {
		return true, nil
	}
	return false, &Error{
		Code:   CodeCancelled,
		Reason: "confirmation id did not match",
	}
}

// ChooseProvider displays prompt and the numbered candidates on stderr in the
// order supplied, with source and version context, and asks for a candidate
// number. There is no default answer: blank, invalid, out-of-range, EOF, or
// failed input cancels without selecting anything. The returned index is
// zero-based into candidates.
//
// If prompting is unavailable, stdin is not read and a *Error with
// CodeChoiceRequired is returned.
func (e *Environment) ChooseProvider(prompt string, candidates []ProviderCandidate) (int, error) {
	if len(candidates) == 0 {
		return -1, fmt.Errorf("tty: no provider candidates")
	}
	if !e.CanPrompt() {
		return -1, &Error{Code: CodeChoiceRequired, Reason: e.promptBlockReason()}
	}
	var b strings.Builder
	if prompt != "" {
		b.WriteString(prompt)
		b.WriteByte('\n')
	}
	for i, c := range candidates {
		fmt.Fprintf(&b, "  %d) %s (source: %s, version: %s)\n", i+1, c.Name, c.Source, c.Version)
	}
	b.WriteString("Select provider number: ")
	if err := e.writePrompt(b.String()); err != nil {
		return -1, err
	}
	line, err := e.promptLine()
	if err != nil {
		return -1, err
	}
	idx, ok := parseProviderSelection(line, len(candidates))
	if !ok {
		return -1, &Error{
			Code:   CodeCancelled,
			Reason: "provider selection requires a candidate number",
		}
	}
	return idx, nil
}

func (e *Environment) promptBlockReason() string {
	switch {
	case e == nil:
		return "environment is nil"
	case e.NoInput:
		return "--no-input disables prompts"
	case e.Unattended:
		return "unattended execution is not supported"
	case !e.TTY.Stdin:
		return "stdin is not a terminal"
	case e.Stdin == nil:
		return "stdin is not available"
	case e.Stderr == nil:
		return "stderr is not available"
	default:
		return "prompting is unavailable"
	}
}

func (e *Environment) writePrompt(text string) error {
	if _, err := io.WriteString(e.Stderr, text); err != nil {
		return fmt.Errorf("tty: write prompt: %w", err)
	}
	return nil
}

func (e *Environment) promptLine() (string, error) {
	line, err := readLine(e.Stdin, maxPromptLineBytes)
	if err != nil {
		reason := "input could not be read"
		switch {
		case errors.Is(err, io.EOF):
			reason = "input ended before a response was entered"
		case errors.Is(err, errLineTooLong):
			reason = "input line exceeds limit"
		}
		return "", &Error{Code: CodeCancelled, Reason: reason}
	}
	return line, nil
}

var errLineTooLong = errors.New("tty: prompt line too long")

// readLine reads one newline-terminated line from r without reading ahead.
// Reading one byte at a time avoids losing buffered data between sequential
// prompts sharing the same stdin. A partial line terminated only by EOF is
// treated as EOF so cancellation is fail-closed. A closed input stream
// (os.ErrClosed or io.ErrClosedPipe) is classified as EOF; other read errors
// are returned unchanged so callers can distinguish I/O failures.
func readLine(r io.Reader, max int) (string, error) {
	if r == nil {
		return "", io.EOF
	}
	buf := make([]byte, 0, 64)
	var b [1]byte
	for {
		n, err := r.Read(b[:])
		if n > 0 {
			if b[0] == '\n' {
				line := string(buf)
				line = strings.TrimSuffix(line, "\r")
				return line, nil
			}
			if len(buf) >= max {
				return "", errLineTooLong
			}
			buf = append(buf, b[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
				return "", io.EOF
			}
			return "", err
		}
		if n == 0 {
			return "", io.ErrNoProgress
		}
	}
}

// parseProviderSelection accepts only a canonical positive decimal number in
// 1..count. Leading zeroes, signs, whitespace, and extra text are rejected.
func parseProviderSelection(line string, count int) (int, bool) {
	if len(line) == 0 || len(line) > 9 {
		return -1, false
	}
	if len(line) > 1 && line[0] == '0' {
		return -1, false
	}
	for i := 0; i < len(line); i++ {
		if line[i] < '0' || line[i] > '9' {
			return -1, false
		}
	}
	n, err := strconv.Atoi(line)
	if err != nil || n < 1 || n > count {
		return -1, false
	}
	return n - 1, true
}
