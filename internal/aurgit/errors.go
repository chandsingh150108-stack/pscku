// Package aurgit implements the fixed, controlled Git boundary for pscku's AUR
// review and build workflows.
//
// It invokes only the fixed /usr/bin/git executable directly (never a shell),
// with a closed argv prefix and a controlled environment built from scratch.
// Workspaces are fresh private directories containing a bare repository and
// private home/tmp/config directories; nothing is cached persistently.
//
// Untrusted Git trees are validated strictly before use: only regular blobs
// with mode 100644 or 100755 and safe relative paths are accepted. Materialized
// trees are written without following symlinks and re-snapshotted so that the
// resulting files exactly match the reviewed tree.
package aurgit

import "errors"

// GitPath is the only executable this package ever runs.
const GitPath = "/usr/bin/git"

// Canonical CLI error codes emitted by aurgit operations.
const (
	CodeSourceUnavailable  = "source.unavailable"
	CodeUpstreamFailed     = "upstream.failed"
	CodeReviewNotFound     = "review.not_found"
	CodeVerificationFailed = "verification.failed"
	CodeMissingTool        = "environment.missing_tool"
	// CodeEnvironmentMissingTool is an alias for CodeMissingTool.
	CodeEnvironmentMissingTool = CodeMissingTool
	CodeIOError                = "io.error"
	CodeRuntimeError           = "runtime.error"
	CodeCancelled              = "cancelled"
)

// Canonical planner diagnostic code paired with unsafe Git trees.
const (
	DiagnosticUnsafeTree = "planner.review.unsafe_tree"
	// DiagnosticReviewUnsafeTree is an alias for DiagnosticUnsafeTree.
	DiagnosticReviewUnsafeTree = DiagnosticUnsafeTree
)

// Error is the typed error returned by aurgit operations. Its Error string is
// safe for user-facing output: it includes only stable codes, the fixed
// operation name, a package/commit identity where applicable, and a short
// deterministic reason. Raw Git output, argv, environment contents, and the
// wrapped cause are never interpolated.
type Error struct {
	Code       string
	Diagnostic string
	Op         string
	Pkgbase    string
	Commit     string
	Reason     string
	Err        error
}

// Error implements error with a deterministic, sanitized message.
func (e *Error) Error() string {
	if e == nil {
		return "aurgit: <nil error>"
	}
	msg := "aurgit: " + e.Code
	if e.Op != "" {
		msg += " [" + e.Op + "]"
	}
	if e.Reason != "" {
		msg += ": " + e.Reason
	}
	if e.Diagnostic != "" {
		msg += " (" + e.Diagnostic + ")"
	}
	return msg
}

// Unwrap returns the wrapped cause for errors.Is/errors.As. The cause is not
// interpolated into Error().
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// CodeOf extracts the typed aurgit error code from err, or "" when err does not
// wrap an *Error.
func CodeOf(err error) string {
	var ae *Error
	if errors.As(err, &ae) && ae != nil {
		return ae.Code
	}
	return ""
}

func newError(code, op, pkgbase, commit, reason string, err error) *Error {
	return &Error{
		Code:    code,
		Op:      op,
		Pkgbase: pkgbase,
		Commit:  commit,
		Reason:  reason,
		Err:     err,
	}
}

func verificationError(op, pkgbase, commit, reason string, err error) *Error {
	return &Error{
		Code:       CodeVerificationFailed,
		Diagnostic: DiagnosticUnsafeTree,
		Op:         op,
		Pkgbase:    pkgbase,
		Commit:     commit,
		Reason:     reason,
		Err:        err,
	}
}
