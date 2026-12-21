package logmanage

import (
	"context"
	"strings"
)

const (
	codeLogsCorrupt           = "logs.corrupt"
	codeEnvironmentPermission = "environment.permission"
	codeEnvironmentLockBusy   = "environment.lock_busy"
	codeEnvironmentStateUnav  = "environment.state_unavailable"
	codeIOError               = "io.error"
	codeCancelled             = "cancelled"

	opStatus = "logs.status"
	opShow   = "logs.show"
	opPurge  = "logs.purge"

	reasonLogsUnavailable = "logs_unavailable"
	reasonLogsDirUnsafe   = "logs_dir_unsafe"
	reasonEntryUnsafe     = "entry_unsafe"
	reasonLockUnsafe      = "lock_unsafe"
	reasonLockBusy        = "lock_busy"
	reasonScanLimit       = "scan_limit"
	reasonRevalidateLimit = "revalidate_limit"
	reasonContextCancel   = "context_cancelled"
	reasonPlanChanged     = "plan_changed"
)

// Record-level closed corruption reasons.
const (
	reasonRecordTooLarge    = "record_too_large"
	reasonUnterminated      = "unterminated_record"
	reasonBlankLine         = "blank_line"
	reasonInvalidUTF8       = "invalid_utf8"
	reasonControlCharacter  = "control_character"
	reasonInvalidJSON       = "invalid_json"
	reasonDuplicateKey      = "duplicate_key"
	reasonNotObject         = "not_object"
	reasonTrailingData      = "trailing_data"
	reasonMissingField      = "missing_field"
	reasonUnknownField      = "unknown_field"
	reasonWrongType         = "wrong_type"
	reasonInvalidValue      = "invalid_value"
	reasonFieldTooLarge     = "field_too_large"
	reasonTooManyAttributes = "too_many_attributes"
)

// Error is a bounded typed lifecycle failure. It never contains raw log
// content, paths, causes, or secrets in its text; Err is for errors.Is/As only.
type Error struct {
	Code      string // canonical CLI code: logs.corrupt, environment.*, io.error, cancelled
	Operation string // logs.status | logs.show | logs.purge
	Reason    string // closed reason when contracted ("" where none)
	Stream    Stream // record-level only; empty for directory/budget/null shapes
	File      string // recognized canonical basename only; record-level only
	Line      int    // 1-based line; record-level only
	WaitMS    int    // lock_busy effective wait in milliseconds
	Err       error  // cause for errors.Is/As only; never rendered
}

func boundedToken(s string, max int) string {
	if s == "" || max <= 0 {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < max; i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f || c >= 0x80 || c == '\\' {
			b.WriteByte('_')
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// Error returns bounded code/operation/reason text only; Err is never rendered.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	var b strings.Builder
	b.WriteString("logmanage: ")
	code := boundedToken(e.Code, 64)
	if code == "" {
		code = "error"
	}
	b.WriteString(code)
	if op := boundedToken(e.Operation, 64); op != "" {
		b.WriteString(" operation=")
		b.WriteString(op)
	}
	if reason := boundedToken(e.Reason, 64); reason != "" {
		b.WriteString(" reason=")
		b.WriteString(reason)
	}
	return b.String()
}

// Unwrap returns the wrapped cause for errors.Is/errors.As only.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Details returns the exact contract details object for the typed fields.
func (e *Error) Details() map[string]any {
	if e == nil {
		return map[string]any{}
	}
	switch e.Code {
	case codeEnvironmentStateUnav:
		return map[string]any{
			"operation": e.Operation,
			"reason":    reasonLogsUnavailable,
		}
	case codeEnvironmentPermission:
		return map[string]any{
			"operation": e.Operation,
			"reason":    e.Reason,
		}
	case codeEnvironmentLockBusy:
		return map[string]any{
			"operation": opPurge,
			"reason":    reasonLockBusy,
			"wait_ms":   e.WaitMS,
		}
	case codeLogsCorrupt:
		if e.Stream != "" && e.File != "" && e.Line >= 1 {
			return map[string]any{
				"operation": e.Operation,
				"stream":    string(e.Stream),
				"file":      e.File,
				"line":      e.Line,
				"reason":    e.Reason,
			}
		}
		return map[string]any{
			"operation": e.Operation,
			"stream":    nil,
			"file":      nil,
			"line":      0,
			"reason":    e.Reason,
		}
	case codeIOError:
		return map[string]any{"operation": e.Operation}
	case codeCancelled:
		return map[string]any{
			"operation": e.Operation,
			"reason":    e.Reason,
		}
	default:
		d := map[string]any{}
		if e.Operation != "" {
			d["operation"] = e.Operation
		}
		if e.Reason != "" {
			d["reason"] = e.Reason
		}
		return d
	}
}

func newStateUnavailableErr(op string) *Error {
	return &Error{Code: codeEnvironmentStateUnav, Operation: op, Reason: reasonLogsUnavailable}
}

func newPermissionErr(op, reason string, cause error) *Error {
	return &Error{Code: codeEnvironmentPermission, Operation: op, Reason: reason, Err: cause}
}

func newLockBusyErr(waitMS int, cause error) *Error {
	return &Error{
		Code:      codeEnvironmentLockBusy,
		Operation: opPurge,
		Reason:    reasonLockBusy,
		WaitMS:    waitMS,
		Err:       cause,
	}
}

func newCorruptRecordErr(stream Stream, file string, line int, reason string) *Error {
	return &Error{
		Code:      codeLogsCorrupt,
		Operation: opShow,
		Reason:    reason,
		Stream:    stream,
		File:      file,
		Line:      line,
	}
}

func newCorruptDirErr(op, reason string) *Error {
	return &Error{Code: codeLogsCorrupt, Operation: op, Reason: reason}
}

func newIOError(op string, cause error) *Error {
	return &Error{Code: codeIOError, Operation: op, Err: cause}
}

func newCancelledErr(op, reason string) *Error {
	return &Error{Code: codeCancelled, Operation: op, Reason: reason}
}

func checkContext(ctx context.Context, op string) *Error {
	if ctx != nil && ctx.Err() != nil {
		return newCancelledErr(op, reasonContextCancel)
	}
	return nil
}
