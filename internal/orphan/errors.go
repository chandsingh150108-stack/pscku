package orphan

import "pscku/internal/pacparse"

// Error is a pure selection/metadata/config/preflight failure. Code is an
// existing planner/CLI mapping code (never arbitrary text). Reason is a closed
// token. Subject/Field may contain only a validated package/field token.
type Error struct {
	Code    string
	Reason  string
	Subject string
	Field   string
	Details map[string]any
}

// Closed reason/error tokens used by the pure orphan package.
const (
	reasonInstalledMetadataInvalid  = "installed_metadata_invalid"
	reasonInstalledReasonUnknown    = "installed_reason_unknown"
	reasonGraphLimitExceeded        = "graph_limit_exceeded"
	reasonTargetLimitExceeded       = "target_limit_exceeded"
	reasonTooManyValues             = "too_many_values"
	reasonValueBytesExceeded        = "value_bytes_exceeded"
	reasonInvalidHoldPkgPattern     = "invalid_holdpkg_pattern"
	reasonUnsupportedHoldPkgPattern = "unsupported_holdpkg_pattern"
	reasonInvalidTarget             = "invalid_target"
	reasonInvalidValue              = "invalid_value"
)

const maxErrorTokenBytes = 64

// Error returns a fixed bounded message derived only from Code and Reason. It
// never includes Subject, Field, Details, or raw input text.
func (e *Error) Error() string {
	if e == nil {
		return "orphan: error"
	}
	code := boundedErrorToken(e.Code)
	reason := boundedErrorToken(e.Reason)
	switch {
	case code != "" && reason != "":
		return "orphan: " + code + ": " + reason
	case code != "":
		return "orphan: " + code
	case reason != "":
		return "orphan: " + reason
	default:
		return "orphan: refused"
	}
}

func boundedErrorToken(s string) string {
	if len(s) == 0 || len(s) > maxErrorTokenBytes {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '.', c == '_', c == '-':
		default:
			return ""
		}
	}
	return s
}

func metadataError(field, subject string) *Error {
	return &Error{
		Code:    "policy.refused",
		Reason:  reasonInstalledMetadataInvalid,
		Subject: safePackageSubject(subject),
		Field:   field,
	}
}

func graphLimitError() *Error {
	return &Error{
		Code:   "policy.refused",
		Reason: reasonGraphLimitExceeded,
	}
}

func targetLimitError() *Error {
	return &Error{
		Code:   "policy.refused",
		Reason: reasonTargetLimitExceeded,
	}
}

func holdPatternError(reason string) *Error {
	return &Error{
		Code:   "config.syntax",
		Reason: reason,
		Field:  "HoldPkg",
	}
}

func safePackageSubject(name string) string {
	if pacparse.ValidatePackageName(name) != nil {
		return ""
	}
	return name
}

func asOrphanError(err error) *Error {
	if err == nil {
		return nil
	}
	if oe, ok := err.(*Error); ok {
		return oe
	}
	return &Error{Code: "policy.refused", Reason: reasonInstalledMetadataInvalid}
}
