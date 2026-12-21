package orphanacq

// Error carries an existing canonical CLI error code plus a closed reason token.
// Raw child stdout/stderr, raw config text, paths, and environment values are
// never included in Error(), Subject, Field, or Details.
type Error struct {
	Code    string
	Reason  string
	Subject string
	Field   string
	Details map[string]any
}

const maxErrorTokenBytes = 64

// Closed bounded reason tokens used by this package.
const (
	reasonConfigUnreadable      = "pacman_config_unreadable"
	reasonConfigSyntax          = "pacman_config_syntax"
	reasonLocalDBUnavailable    = "local_db_unavailable"
	reasonLocalDBVersionInvalid = "local_db_version_invalid"
	reasonSyncDBUnavailable     = "sync_db_unavailable"
	reasonSyncRepoMissing       = "sync_repository_missing"
	reasonPreflightPermission   = "orphan_preflight_permission"
	reasonPacmanUnavailable     = "pacman_unavailable"
	reasonRunnerUnavailable     = "runner_unavailable"
	reasonQueryCancelled        = "orphan_query_cancelled"
	reasonMetadataInvalid       = "installed_metadata_invalid"
	reasonAlternateRootUnsup    = "alternate_root_unsupported"
)

// Error returns a fixed bounded message derived only from Code and Reason. It
// never includes Subject, Field, Details, or raw input text.
func (e *Error) Error() string {
	if e == nil {
		return "orphanacq: error"
	}
	code := boundedErrorToken(e.Code)
	reason := boundedErrorToken(e.Reason)
	switch {
	case code != "" && reason != "":
		return "orphanacq: " + code + ": " + reason
	case code != "":
		return "orphanacq: " + code
	case reason != "":
		return "orphanacq: " + reason
	default:
		return "orphanacq: refused"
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

func reasonError(code, reason string) *Error {
	return &Error{
		Code:    code,
		Reason:  reason,
		Details: map[string]any{"operation": "remove", "reason": reason},
	}
}

func configUnreadableError() *Error {
	return reasonError("config.unreadable", reasonConfigUnreadable)
}

func configSyntaxError(reason, field string) *Error {
	if reason == "" {
		reason = reasonConfigSyntax
	}
	return &Error{
		Code:    "config.syntax",
		Reason:  reason,
		Field:   field,
		Details: map[string]any{"operation": "remove", "reason": reason},
	}
}

func rootOverrideError() *Error {
	return &Error{
		Code:    "policy.root_override_denied",
		Reason:  reasonAlternateRootUnsup,
		Details: map[string]any{"operation": "remove", "reason": reasonAlternateRootUnsup},
	}
}

func metadataInvalidError() *Error {
	return reasonError("policy.refused", reasonMetadataInvalid)
}

func queryFailureError(reason string) *Error {
	return reasonError("source.unavailable", reason)
}

func preflightPermissionError() *Error {
	return reasonError("environment.permission", reasonPreflightPermission)
}

func missingToolError(reason string) *Error {
	if reason == "" {
		reason = reasonPacmanUnavailable
	}
	return reasonError("environment.missing_tool", reason)
}

func cancelledError() *Error {
	return reasonError("cancelled", reasonQueryCancelled)
}
