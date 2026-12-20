// Package externalsource implements the foundational types, location and URL
// policy, contained local file reader, durable source state, and per-source
// locking for pscku's read-only signed-manifest external sources.
package externalsource

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Canonical error codes understood by the external-source command mapping.
const (
	// CodeSourceUnavailable indicates the external source itself is
	// unavailable (transport, missing local files, or an unusable location).
	CodeSourceUnavailable = "source.unavailable"
	// CodeOfflineMetadataUnavailable indicates offline mode has no verified
	// cached snapshot to replay.
	CodeOfflineMetadataUnavailable = "offline.metadata_unavailable"
	// CodeVerificationFailed indicates a verification, trust, rollback, or
	// config-binding failure.
	CodeVerificationFailed = "verification.failed"
	// CodeStateCorrupt indicates corrupt or insecure durable source state.
	CodeStateCorrupt = "state.corrupt"
	// CodeIOError indicates a local I/O operation failed.
	CodeIOError = "io.error"
	// CodeEnvironmentLockBusy indicates a per-source advisory lock is held or
	// the bounded wait was canceled/expired.
	CodeEnvironmentLockBusy = "environment.lock_busy"
	// CodeCancelled indicates the caller context was canceled.
	CodeCancelled = "cancelled"
)

// Canonical diagnostic identifiers used with Error.Diagnostic.
const (
	DiagnosticConfigMismatch       = "source.config.mismatch"
	DiagnosticManifestRollback     = "source.manifest.rollback"
	DiagnosticManifestEquivocation = "source.manifest.equivocation"
	DiagnosticStateCorrupt         = "source.state.corrupt"
	DiagnosticStateInsecure        = "source.state.insecure"
	DiagnosticLockBusy             = "environment.lock_busy"
)

// Canonical pipeline stages used with Error.Stage.
const (
	StageResolve = "resolve"
	StageFetch   = "fetch"
	StageVerify  = "verify"
	StageState   = "state"
	StageLock    = "lock"
)

// ErrAvailability is the sentinel class for transport/fetch availability
// failures that may trigger read-only stale-cache fallback. Integrity, trust,
// schema, revision, cancellation, and state errors must never wrap it.
var ErrAvailability = errors.New("externalsource: availability failure")

// AvailabilityError wraps a transport/fetch availability cause so callers can
// classify it with errors.Is(err, ErrAvailability). Its Error string omits the
// wrapped cause to avoid echoing raw URLs or transport details.
type AvailabilityError struct {
	Err error
}

// Error implements error safely.
func (e *AvailabilityError) Error() string {
	if e == nil {
		return "externalsource: availability failure"
	}
	return ErrAvailability.Error()
}

// Unwrap returns the underlying transport/fetch error.
func (e *AvailabilityError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Is matches the ErrAvailability sentinel and any wrapped target.
func (e *AvailabilityError) Is(target error) bool {
	if target == ErrAvailability {
		return true
	}
	return e != nil && e.Err != nil && errors.Is(e.Err, target)
}

// WrapAvailability marks err as an availability failure. A nil cause returns
// ErrAvailability itself.
func WrapAvailability(err error) error {
	if err == nil {
		return ErrAvailability
	}
	if errors.Is(err, ErrAvailability) {
		return err
	}
	return &AvailabilityError{Err: err}
}

// IsAvailability reports whether err is classified as an availability error.
func IsAvailability(err error) bool {
	return err != nil && errors.Is(err, ErrAvailability)
}

// Error is the typed external-source error carrying a canonical error code,
// optional diagnostic identifier, safe human message, source identity, stage,
// wrapped cause (for errors.Is/errors.As), and structured details. Error()
// never includes the wrapped cause or details so raw URLs, paths, and upstream
// text cannot leak into output; Unwrap retains the cause for classification.
type Error struct {
	Code       string
	Diagnostic string
	Message    string
	SourceID   string
	Stage      string
	Err        error
	Details    map[string]any
}

// NewError builds a typed Error with the given fields.
func NewError(code, diagnostic, message, sourceID, stage string, cause error, details map[string]any) *Error {
	return &Error{
		Code:       code,
		Diagnostic: diagnostic,
		Message:    message,
		SourceID:   sourceID,
		Stage:      stage,
		Err:        cause,
		Details:    details,
	}
}

// Error implements error. It is safe to show to users: control characters are
// replaced, fields are clipped, and wrapped causes/details are not printed.
func (e *Error) Error() string {
	if e == nil {
		return "externalsource: <nil>"
	}
	var b strings.Builder
	b.WriteString("externalsource: ")
	code := sanitizeField(e.Code, 64)
	if code == "" {
		code = CodeIOError
	}
	b.WriteString(code)
	if stage := sanitizeField(e.Stage, 32); stage != "" {
		b.WriteString(" (stage ")
		b.WriteString(stage)
		b.WriteByte(')')
	}
	if e.Diagnostic != "" {
		if diag := sanitizeField(e.Diagnostic, 128); diag != "" {
			b.WriteString(" [")
			b.WriteString(diag)
			b.WriteByte(']')
		}
	}
	if e.SourceID != "" {
		if id := sanitizeField(e.SourceID, 64); id != "" {
			b.WriteString(" source ")
			b.WriteString(id)
		}
	}
	if msg := sanitizeField(e.Message, 256); msg != "" {
		b.WriteString(": ")
		b.WriteString(msg)
	}
	return b.String()
}

// Unwrap returns the wrapped cause without exposing it in Error().
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// CodeOf extracts the canonical code from the first *Error in err's chain.
func CodeOf(err error) string {
	var ee *Error
	if errors.As(err, &ee) && ee != nil {
		return ee.Code
	}
	return ""
}

// DiagnosticOf extracts the diagnostic from the first *Error in err's chain.
func DiagnosticOf(err error) string {
	var ee *Error
	if errors.As(err, &ee) && ee != nil {
		return ee.Diagnostic
	}
	return ""
}

// AsError extracts a typed *Error from err's chain.
func AsError(err error) (*Error, bool) {
	var ee *Error
	if errors.As(err, &ee) && ee != nil {
		return ee, true
	}
	return nil, false
}

// sanitizeField converts a value into a single-line, bounded display string.
// It keeps printable runes, replaces controls and whitespace runs with a
// single space, and clips to max bytes/runes.
func sanitizeField(s string, max int) string {
	if s == "" || max <= 0 {
		return ""
	}
	var b strings.Builder
	lastSpace := false
	for _, r := range s {
		if r == utf8.RuneError {
			continue
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) || r == '\u2028' || r == '\u2029' {
			if b.Len() > 0 && !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		lastSpace = false
		if b.Len()+utf8.RuneLen(r) > max {
			break
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if r := []rune(out); len(r) > max {
		out = string(r[:max])
	}
	return out
}

func errf(code, diagnostic, message, sourceID, stage string, cause error) *Error {
	return &Error{
		Code:       code,
		Diagnostic: diagnostic,
		Message:    message,
		SourceID:   sourceID,
		Stage:      stage,
		Err:        cause,
	}
}

func cancelledError(stage, sourceID string, cause error) *Error {
	if cause == nil {
		cause = errors.New("context canceled")
	}
	return errf(CodeCancelled, "", "operation canceled", sourceID, stage, cause)
}
