// Package errs implements the canonical pscku v1 error, diagnostic, and
// JSON output envelope contract.
//
// Errors carry a stable dot-namespaced code, a deterministic family, and an
// exit status derived from that family. Wrapped causes are retained for
// errors.Is/errors.As but are never interpolated into human or JSON output,
// and free-form text/details are sanitized to avoid leaking secrets or raw
// argv/environment dumps.
package errs

import (
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// SchemaOutputV1 is the canonical JSON envelope schema identifier.
const SchemaOutputV1 = "pscku.output.v1"

// Exit statuses defined by the CLI v1 contract.
const (
	ExitSuccess     = 0
	ExitRuntime     = 1
	ExitUsage       = 2
	ExitConfig      = 3
	ExitNotFound    = 4
	ExitPolicy      = 5
	ExitInterrupted = 130
)

// Canonical error-code families.
const (
	FamilySuccess     = "success"
	FamilyUsage       = "usage"
	FamilyConfig      = "config"
	FamilyNotFound    = "not_found"
	FamilyPolicy      = "policy"
	FamilyRuntime     = "runtime"
	FamilyInterrupted = "interrupted"
)

// Canonical diagnostic severities.
const (
	SeverityWarning = "warning"
	SeverityError   = "error"
)

// Canonical diagnostic stages.
const (
	StageResolve        = "resolve"
	StageFetch          = "fetch"
	StageVerify         = "verify"
	StageBuild          = "build"
	StageElevateInstall = "elevate_install"
	StageRecordState    = "record_state"
	StageAll            = "all"
)

// Canonical diagnostic retryability values.
const (
	RetryNone              = "none"
	RetryBoundedIdempotent = "bounded_idempotent"
	RetryAfterReplan       = "after_replan"
)

// Canonical error codes from cli-contract.md section 8.2.
const (
	// Usage (exit 2).
	CodeUsageNoCommand       = "usage.no_command"
	CodeUsageUnknownCommand  = "usage.unknown_command"
	CodeUsageUnknownFlag     = "usage.unknown_flag"
	CodeUsageMissingArgument = "usage.missing_argument"
	CodeUsageInvalidArgument = "usage.invalid_argument"
	CodeUsageInvalidTarget   = "usage.invalid_target"
	CodeUsageConflict        = "usage.conflict"
	CodeUsageUnsupportedFlag = "usage.unsupported_flag"

	// Config/environment (exit 3).
	CodeConfigUnreadable            = "config.unreadable"
	CodeConfigPermission            = "config.permission"
	CodeConfigSyntax                = "config.syntax"
	CodeConfigDuplicateKey          = "config.duplicate_key"
	CodeConfigLimit                 = "config.limit"
	CodeConfigSchemaMissing         = "config.schema_missing"
	CodeConfigSchemaUnsupported     = "config.schema_unsupported"
	CodeConfigUnknownKey            = "config.unknown_key"
	CodeConfigType                  = "config.type"
	CodeConfigEnum                  = "config.enum"
	CodeConfigRange                 = "config.range"
	CodeConfigProfileUnknown        = "config.profile_unknown"
	CodeConfigIncludeCycle          = "config.include_cycle"
	CodeConfigIncludeForbiddenKey   = "config.include_forbidden_key"
	CodeConfigEnvValue              = "config.env_value"
	CodeEnvironmentUnsupported      = "environment.unsupported"
	CodeEnvironmentMissingTool      = "environment.missing_tool"
	CodeEnvironmentPermission       = "environment.permission"
	CodeEnvironmentLockBusy         = "environment.lock_busy"
	CodeEnvironmentStateUnavailable = "environment.state_unavailable"
	CodeElevationUnavailable        = "elevation.unavailable"
	CodeSandboxUnavailable          = "sandbox.unavailable"
	CodeOfflineRefused              = "offline.refused"
	CodeOfflineMetadataUnavailable  = "offline.metadata_unavailable"
	CodeSourceUnavailable           = "source.unavailable"

	// Not found (exit 4).
	CodePackageNotFound        = "package.not_found"
	CodeRepositoryNotFound     = "repository.not_found"
	CodeSourceNotFound         = "source.not_found"
	CodeReviewNotFound         = "review.not_found"
	CodeDependencyUnresolved   = "dependency.unresolved"
	CodeStateOperationNotFound = "state.operation_not_found"

	// Refused/policy (exit 5).
	CodeConsentRequired                    = "consent.required"
	CodeChoiceRequired                     = "choice.required"
	CodeReviewRequired                     = "review.required"
	CodeVerificationFailed                 = "verification.failed"
	CodePolicyRefused                      = "policy.refused"
	CodePolicyHoldPkg                      = "policy.holdpkg"
	CodePolicyRootOverrideDenied           = "policy.root_override_denied"
	CodePolicyRootExecutionDenied          = "policy.root_execution_denied"
	CodePolicyVerifiedStagingUnavailable   = "policy.verified_staging_unavailable"
	CodePolicyUnattendedUnsupported        = "policy.unattended_unsupported"
	CodePolicySourceUnsupported            = "policy.source_unsupported"
	CodePolicyMetadataUnavailable          = "policy.metadata_unavailable"
	CodePolicyInstallAfterBuildUnsupported = "policy.install_after_build_unsupported"
	CodePlanStale                          = "plan.stale"
	CodeStateUnresolvedOperation           = "state.unresolved_operation"
	CodeElevationDenied                    = "elevation.denied"
	CodeHelperRejected                     = "helper.rejected"
	CodeSourceExists                       = "source.exists"
	CodeCancelled                          = "cancelled"

	// Runtime (exit 1).
	CodeRuntimeError           = "runtime.error"
	CodeIOError                = "io.error"
	CodeUpstreamFailed         = "upstream.failed"
	CodeBuildFailed            = "build.failed"
	CodeTransactionFailed      = "transaction.failed"
	CodeTransactionPartial     = "transaction.partial"
	CodeTransactionUnknown     = "transaction.unknown"
	CodeTransactionInterrupted = "transaction.interrupted"
	CodeStateCorrupt           = "state.corrupt"
	CodeCacheCorrupt           = "cache.corrupt"
	CodeCacheLimit             = "cache.limit"
	CodeLogsCorrupt            = "logs.corrupt"
	CodeDoctorFindings         = "doctor.findings"

	// Interrupted (exit 130).
	CodeInterrupted = "interrupted"
)

// canonicalFamilies maps every documented canonical code to its family.
var canonicalFamilies = map[string]string{
	// Usage.
	CodeUsageNoCommand:       FamilyUsage,
	CodeUsageUnknownCommand:  FamilyUsage,
	CodeUsageUnknownFlag:     FamilyUsage,
	CodeUsageMissingArgument: FamilyUsage,
	CodeUsageInvalidArgument: FamilyUsage,
	CodeUsageInvalidTarget:   FamilyUsage,
	CodeUsageConflict:        FamilyUsage,
	CodeUsageUnsupportedFlag: FamilyUsage,

	// Config/environment.
	CodeConfigUnreadable:            FamilyConfig,
	CodeConfigPermission:            FamilyConfig,
	CodeConfigSyntax:                FamilyConfig,
	CodeConfigDuplicateKey:          FamilyConfig,
	CodeConfigLimit:                 FamilyConfig,
	CodeConfigSchemaMissing:         FamilyConfig,
	CodeConfigSchemaUnsupported:     FamilyConfig,
	CodeConfigUnknownKey:            FamilyConfig,
	CodeConfigType:                  FamilyConfig,
	CodeConfigEnum:                  FamilyConfig,
	CodeConfigRange:                 FamilyConfig,
	CodeConfigProfileUnknown:        FamilyConfig,
	CodeConfigIncludeCycle:          FamilyConfig,
	CodeConfigIncludeForbiddenKey:   FamilyConfig,
	CodeConfigEnvValue:              FamilyConfig,
	CodeEnvironmentUnsupported:      FamilyConfig,
	CodeEnvironmentMissingTool:      FamilyConfig,
	CodeEnvironmentPermission:       FamilyConfig,
	CodeEnvironmentLockBusy:         FamilyConfig,
	CodeEnvironmentStateUnavailable: FamilyConfig,
	CodeElevationUnavailable:        FamilyConfig,
	CodeSandboxUnavailable:          FamilyConfig,
	CodeOfflineRefused:              FamilyConfig,
	CodeOfflineMetadataUnavailable:  FamilyConfig,
	CodeSourceUnavailable:           FamilyConfig,

	// Not found.
	CodePackageNotFound:        FamilyNotFound,
	CodeRepositoryNotFound:     FamilyNotFound,
	CodeSourceNotFound:         FamilyNotFound,
	CodeReviewNotFound:         FamilyNotFound,
	CodeDependencyUnresolved:   FamilyNotFound,
	CodeStateOperationNotFound: FamilyNotFound,

	// Refused/policy.
	CodeConsentRequired:                    FamilyPolicy,
	CodeChoiceRequired:                     FamilyPolicy,
	CodeReviewRequired:                     FamilyPolicy,
	CodeVerificationFailed:                 FamilyPolicy,
	CodePolicyRefused:                      FamilyPolicy,
	CodePolicyHoldPkg:                      FamilyPolicy,
	CodePolicyRootOverrideDenied:           FamilyPolicy,
	CodePolicyRootExecutionDenied:          FamilyPolicy,
	CodePolicyVerifiedStagingUnavailable:   FamilyPolicy,
	CodePolicyUnattendedUnsupported:        FamilyPolicy,
	CodePolicySourceUnsupported:            FamilyPolicy,
	CodePolicyMetadataUnavailable:          FamilyPolicy,
	CodePolicyInstallAfterBuildUnsupported: FamilyPolicy,
	CodePlanStale:                          FamilyPolicy,
	CodeStateUnresolvedOperation:           FamilyPolicy,
	CodeElevationDenied:                    FamilyPolicy,
	CodeHelperRejected:                     FamilyPolicy,
	CodeSourceExists:                       FamilyPolicy,
	CodeCancelled:                          FamilyPolicy,

	// Runtime.
	CodeRuntimeError:           FamilyRuntime,
	CodeIOError:                FamilyRuntime,
	CodeUpstreamFailed:         FamilyRuntime,
	CodeBuildFailed:            FamilyRuntime,
	CodeTransactionFailed:      FamilyRuntime,
	CodeTransactionPartial:     FamilyRuntime,
	CodeTransactionUnknown:     FamilyRuntime,
	CodeTransactionInterrupted: FamilyRuntime,
	CodeStateCorrupt:           FamilyRuntime,
	CodeCacheCorrupt:           FamilyRuntime,
	CodeCacheLimit:             FamilyRuntime,
	CodeLogsCorrupt:            FamilyRuntime,
	CodeDoctorFindings:         FamilyRuntime,

	// Interrupted.
	CodeInterrupted: FamilyInterrupted,
}

// Error is a typed canonical pscku error. Its public fields serialize with
// lowercase snake_case JSON names. The wrapped cause is intentionally not
// serialized or included in Error() text.
type Error struct {
	Code      string         `json:"code"`
	Family    string         `json:"family"`
	ExitCode  int            `json:"exit_code"`
	Message   string         `json:"message"`
	Subject   string         `json:"subject,omitempty"`
	Details   map[string]any `json:"details"`
	Hint      string         `json:"hint,omitempty"`
	Retryable string         `json:"retryable,omitempty"`

	cause error
}

// Diagnostic is the canonical shared planner/CLI diagnostic object. Optional
// fields are omitted when empty.
type Diagnostic struct {
	Severity  string         `json:"severity"`
	Code      string         `json:"code"`
	Stage     string         `json:"stage"`
	Message   string         `json:"message"`
	Subject   string         `json:"subject,omitempty"`
	Details   map[string]any `json:"details"`
	Hint      string         `json:"hint,omitempty"`
	Retryable string         `json:"retryable,omitempty"`
}

// Warning is the envelope warnings entry.
type Warning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// EnvelopeError is the exact failure error object in pscku.output.v1:
// code, message, and details only.
type EnvelopeError struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details"`
}

// Envelope is the canonical pscku.output.v1 JSON response. Struct field order
// defines deterministic safe output ordering: schema, ok, command, data,
// error, warnings.
type Envelope struct {
	Schema   string         `json:"schema"`
	OK       bool           `json:"ok"`
	Command  *string        `json:"command"`
	Data     any            `json:"data"`
	Error    *EnvelopeError `json:"error"`
	Warnings []Warning      `json:"warnings"`
}

// NewError constructs a canonical typed error from a code and message.
// Invalid or empty codes fall back to runtime.error; unknown well-formed codes
// are preserved and map safely to the runtime family (exit 1).
func NewError(code, message string) *Error {
	e := &Error{
		Code:    code,
		Message: message,
		Details: map[string]any{},
	}
	n := e.normalized()
	return &n
}

// New is an alias for NewError.
func New(code, message string) *Error {
	return NewError(code, message)
}

// NewErrorWithDetails constructs an error with sanitized machine details.
func NewErrorWithDetails(code, message string, details map[string]any) *Error {
	e := &Error{
		Code:    code,
		Message: message,
		Details: details,
	}
	n := e.normalized()
	return &n
}

// NewErrorWithCause constructs an error wrapping cause. The cause is available
// via Unwrap for errors.Is/errors.As but its text is never emitted.
func NewErrorWithCause(code, message string, cause error) *Error {
	return WrapError(code, message, cause)
}

// WrapError constructs a canonical error wrapping cause. Cause text is never
// included in Error(), JSON, or sanitized details.
func WrapError(code, message string, cause error) *Error {
	e := NewError(code, message)
	e.cause = cause
	return e
}

// Wrap is an alias for WrapError with conventional cause-first ordering.
func Wrap(cause error, code, message string) *Error {
	return WrapError(code, message, cause)
}

// NewUsageError constructs a usage-family error. If code is empty it defaults
// to usage.invalid_argument.
func NewUsageError(code, message string) *Error {
	if code == "" {
		code = CodeUsageInvalidArgument
	}
	return NewError(code, message)
}

// NewConfigError constructs a config/environment-family error.
func NewConfigError(code, message string) *Error {
	return NewError(code, message)
}

// NewNotFoundError constructs a not-found-family error.
func NewNotFoundError(code, message string) *Error {
	return NewError(code, message)
}

// NewPolicyError constructs a refused/policy-family error.
func NewPolicyError(code, message string) *Error {
	return NewError(code, message)
}

// NewRuntimeError constructs a runtime-family error. If code is empty it
// defaults to runtime.error.
func NewRuntimeError(code, message string) *Error {
	if code == "" {
		code = CodeRuntimeError
	}
	return NewError(code, message)
}

// NewInterruptedError constructs the canonical interrupted error (exit 130).
func NewInterruptedError(message string) *Error {
	return NewError(CodeInterrupted, message)
}

// WithSubject returns a normalized copy with the given subject.
func (e *Error) WithSubject(subject string) *Error {
	if e == nil {
		return NewError(CodeRuntimeError, "")
	}
	n := e.normalized()
	n.Subject = subject
	n = n.normalized()
	return &n
}

// WithDetails returns a normalized copy with the given details.
func (e *Error) WithDetails(details map[string]any) *Error {
	if e == nil {
		return NewError(CodeRuntimeError, "")
	}
	n := e.normalized()
	n.Details = details
	n = n.normalized()
	return &n
}

// WithHint returns a normalized copy with the given hint.
func (e *Error) WithHint(hint string) *Error {
	if e == nil {
		return NewError(CodeRuntimeError, "")
	}
	n := e.normalized()
	n.Hint = hint
	n = n.normalized()
	return &n
}

// WithRetryable returns a normalized copy with the given retryability value.
func (e *Error) WithRetryable(retryable string) *Error {
	if e == nil {
		return NewError(CodeRuntimeError, "")
	}
	n := e.normalized()
	n.Retryable = retryable
	n = n.normalized()
	return &n
}

// WithCause returns a normalized copy wrapping cause.
func (e *Error) WithCause(cause error) *Error {
	if e == nil {
		return WrapError(CodeRuntimeError, "", cause)
	}
	n := e.normalized()
	n.cause = cause
	return &n
}

// Error implements error. It emits only the sanitized code and message; the
// wrapped cause is never included.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	n := e.normalized()
	if n.Code == "" {
		return n.Message
	}
	return n.Code + ": " + n.Message
}

// Unwrap returns the wrapped cause for errors.Is/errors.As.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// EnvelopeError converts the error to the envelope's error object.
func (e *Error) EnvelopeError() *EnvelopeError {
	if e == nil {
		return nil
	}
	n := e.normalized()
	return &EnvelopeError{
		Code:    n.Code,
		Message: n.Message,
		Details: n.Details,
	}
}

// MarshalJSON sanitizes fields and preserves deterministic field ordering.
func (e Error) MarshalJSON() ([]byte, error) {
	type wire Error
	n := e.normalized()
	return json.Marshal(wire(n))
}

// normalized returns a sanitized copy with deterministic family/exit mapping.
func (e Error) normalized() Error {
	n := e
	if n.Code == "" {
		n.Code = CodeRuntimeError
	} else {
		n.Code = normalizeCode(n.Code)
	}
	n.Family = FamilyForCode(n.Code)
	n.ExitCode = ExitForFamily(n.Family)

	n.Message = truncate(sanitizeMessage(n.Message), maxMessageBytes)
	n.Subject = truncate(sanitizeText(n.Subject), maxSubjectBytes)
	n.Details = sanitizeDetails(n.Details)
	n.Hint = truncate(sanitizeText(n.Hint), maxHintBytes)
	n.Retryable = normalizeRetryable(n.Retryable)
	return n
}

// Normalize converts any error into a canonical *Error. A nil error returns
// nil. Existing *Error values (including wrapped ones found via errors.As)
// are copied and sanitized; unknown errors become runtime.error with a safe
// generic message and the original error retained only as an unexported cause.
func Normalize(err error) *Error {
	if err == nil {
		return nil
	}
	var pe *Error
	if errors.As(err, &pe) && pe != nil {
		n := pe.normalized()
		if err != pe {
			// Keep the outer wrapper as the cause chain so errors.Is/As remain
			// transparent without exposing its text in output.
			n.cause = err
		}
		return &n
	}
	return &Error{
		Code:     CodeRuntimeError,
		Family:   FamilyRuntime,
		ExitCode: ExitRuntime,
		Message:  "an unexpected internal error occurred",
		Details:  map[string]any{},
		cause:    err,
	}
}

// ExitCode returns the canonical pscku exit status for err. Nil maps to 0,
// canonical typed errors map deterministically by code family, and unknown or
// untyped errors default safely to 1. Arbitrary ExitCode()/ExitStatus()
// methods on foreign errors are deliberately ignored so raw child statuses are
// never passed through.
func ExitCode(err error) int {
	if err == nil {
		return ExitSuccess
	}
	var pe *Error
	if errors.As(err, &pe) && pe != nil {
		n := pe.normalized()
		return n.ExitCode
	}
	return ExitRuntime
}

// ExitForCode returns the exit status for a code, using documented canonical
// mappings and documented family prefixes. Unknown codes map to 1.
func ExitForCode(code string) int {
	return ExitForFamily(FamilyForCode(code))
}

// ExitForFamily maps a family to its documented exit status. Unknown families
// default safely to 1.
func ExitForFamily(family string) int {
	switch family {
	case FamilySuccess:
		return ExitSuccess
	case FamilyUsage:
		return ExitUsage
	case FamilyConfig:
		return ExitConfig
	case FamilyNotFound:
		return ExitNotFound
	case FamilyPolicy:
		return ExitPolicy
	case FamilyRuntime:
		return ExitRuntime
	case FamilyInterrupted:
		return ExitInterrupted
	default:
		return ExitRuntime
	}
}

// FamilyForCode returns the canonical family for a code. Documented canonical
// codes use the exact table; well-formed codes with a documented family prefix
// fall back to that prefix; everything else is runtime.
func FamilyForCode(code string) string {
	if fam, ok := canonicalFamilies[code]; ok {
		return fam
	}
	if !isValidCode(code) {
		return FamilyRuntime
	}
	switch {
	case code == "interrupted":
		return FamilyInterrupted
	case code == "cancelled":
		return FamilyPolicy
	case strings.HasPrefix(code, "usage."):
		return FamilyUsage
	case strings.HasPrefix(code, "config."),
		strings.HasPrefix(code, "environment."),
		strings.HasPrefix(code, "offline."),
		strings.HasPrefix(code, "sandbox."):
		return FamilyConfig
	case strings.HasPrefix(code, "package."),
		strings.HasPrefix(code, "repository."),
		strings.HasPrefix(code, "dependency."):
		return FamilyNotFound
	case strings.HasPrefix(code, "policy."),
		strings.HasPrefix(code, "consent."),
		strings.HasPrefix(code, "choice."),
		strings.HasPrefix(code, "review."),
		strings.HasPrefix(code, "verification."),
		strings.HasPrefix(code, "plan."),
		strings.HasPrefix(code, "state."),
		strings.HasPrefix(code, "elevation."),
		strings.HasPrefix(code, "helper."),
		strings.HasPrefix(code, "source."):
		return FamilyPolicy
	case strings.HasPrefix(code, "runtime."),
		strings.HasPrefix(code, "io."),
		strings.HasPrefix(code, "upstream."),
		strings.HasPrefix(code, "build."),
		strings.HasPrefix(code, "transaction."),
		strings.HasPrefix(code, "doctor."):
		return FamilyRuntime
	default:
		return FamilyRuntime
	}
}

// IsCanonicalCode reports whether code is one of the documented canonical
// v0.1 error codes.
func IsCanonicalCode(code string) bool {
	_, ok := canonicalFamilies[code]
	return ok
}

// CanonicalCodes returns a sorted copy of all documented canonical error codes.
func CanonicalCodes() []string {
	codes := make([]string, 0, len(canonicalFamilies))
	for code := range canonicalFamilies {
		codes = append(codes, code)
	}
	sort.Strings(codes)
	return codes
}

// NewWarning constructs a sanitized envelope warning.
func NewWarning(code, message string) Warning {
	return Warning{
		Code:    normalizeCode(code),
		Message: truncate(sanitizeMessage(message), maxMessageBytes),
	}
}

// MarshalJSON sanitizes warning fields.
func (w Warning) MarshalJSON() ([]byte, error) {
	type wire Warning
	n := wire{
		Code:    normalizeCode(w.Code),
		Message: truncate(sanitizeMessage(w.Message), maxMessageBytes),
	}
	return json.Marshal(n)
}

// NewDiagnostic constructs a normalized diagnostic of the given severity.
func NewDiagnostic(severity, code, stage, message string) *Diagnostic {
	d := &Diagnostic{
		Severity: severity,
		Code:     code,
		Stage:    stage,
		Message:  message,
		Details:  map[string]any{},
	}
	n := d.normalized()
	return &n
}

// NewErrorDiagnostic constructs a blocking error diagnostic.
func NewErrorDiagnostic(code, stage, message string) *Diagnostic {
	return NewDiagnostic(SeverityError, code, stage, message)
}

// NewWarningDiagnostic constructs a warning diagnostic.
func NewWarningDiagnostic(code, stage, message string) *Diagnostic {
	return NewDiagnostic(SeverityWarning, code, stage, message)
}

// DiagnosticFromError converts err to an error-severity diagnostic for stage.
func DiagnosticFromError(err error, stage string) *Diagnostic {
	if err == nil {
		return nil
	}
	n := Normalize(err)
	return (&Diagnostic{
		Severity:  SeverityError,
		Code:      n.Code,
		Stage:     stage,
		Message:   n.Message,
		Subject:   n.Subject,
		Details:   n.Details,
		Hint:      n.Hint,
		Retryable: n.Retryable,
	}).normalizedCopy()
}

// WithSubject returns a normalized copy with the given subject.
func (d *Diagnostic) WithSubject(subject string) *Diagnostic {
	if d == nil {
		return NewErrorDiagnostic(CodeRuntimeError, StageAll, "")
	}
	n := d.normalized()
	n.Subject = subject
	return n.normalizedCopy()
}

// WithDetails returns a normalized copy with the given details.
func (d *Diagnostic) WithDetails(details map[string]any) *Diagnostic {
	if d == nil {
		return NewErrorDiagnostic(CodeRuntimeError, StageAll, "")
	}
	n := d.normalized()
	n.Details = details
	return n.normalizedCopy()
}

// WithHint returns a normalized copy with the given hint.
func (d *Diagnostic) WithHint(hint string) *Diagnostic {
	if d == nil {
		return NewErrorDiagnostic(CodeRuntimeError, StageAll, "")
	}
	n := d.normalized()
	n.Hint = hint
	return n.normalizedCopy()
}

// WithRetryable returns a normalized copy with the given retryability value.
func (d *Diagnostic) WithRetryable(retryable string) *Diagnostic {
	if d == nil {
		return NewErrorDiagnostic(CodeRuntimeError, StageAll, "")
	}
	n := d.normalized()
	n.Retryable = retryable
	return n.normalizedCopy()
}

// MarshalJSON sanitizes fields and preserves deterministic field ordering.
func (d Diagnostic) MarshalJSON() ([]byte, error) {
	type wire Diagnostic
	n := d.normalized()
	return json.Marshal(wire(n))
}

func (d Diagnostic) normalized() Diagnostic {
	n := d
	if n.Severity != SeverityWarning && n.Severity != SeverityError {
		n.Severity = SeverityError
	}
	n.Code = normalizeCode(n.Code)
	if !isValidStage(n.Stage) {
		n.Stage = StageAll
	}
	n.Message = truncate(sanitizeMessage(n.Message), maxMessageBytes)
	n.Subject = truncate(sanitizeText(n.Subject), maxSubjectBytes)
	n.Details = sanitizeDetails(n.Details)
	n.Hint = truncate(sanitizeText(n.Hint), maxHintBytes)
	n.Retryable = normalizeRetryable(n.Retryable)
	return n
}

func (d Diagnostic) normalizedCopy() *Diagnostic {
	n := d.normalized()
	return &n
}

func isValidStage(stage string) bool {
	switch stage {
	case StageResolve, StageFetch, StageVerify, StageBuild, StageElevateInstall, StageRecordState, StageAll:
		return true
	default:
		return false
	}
}

func normalizeRetryable(retryable string) string {
	switch retryable {
	case "", RetryNone, RetryBoundedIdempotent, RetryAfterReplan:
		return retryable
	default:
		return RetryNone
	}
}

// NewSuccessEnvelope constructs a successful pscku.output.v1 envelope.
func NewSuccessEnvelope(command string, data any) *Envelope {
	cmd := command
	return &Envelope{
		Schema:   SchemaOutputV1,
		OK:       true,
		Command:  &cmd,
		Data:     data,
		Error:    nil,
		Warnings: []Warning{},
	}
}

// NewFailureEnvelope constructs a failed pscku.output.v1 envelope. command may
// be nil when no valid command path could be identified. Any err is normalized
// to a canonical safe error.
func NewFailureEnvelope(command *string, err error) *Envelope {
	var ce *Error
	if err == nil {
		ce = NewError(CodeRuntimeError, "an unexpected internal error occurred")
	} else {
		ce = Normalize(err)
	}
	var cmd *string
	if command != nil {
		c := *command
		cmd = &c
	}
	return &Envelope{
		Schema:   SchemaOutputV1,
		OK:       false,
		Command:  cmd,
		Data:     nil,
		Error:    ce.EnvelopeError(),
		Warnings: []Warning{},
	}
}

// NewFailureEnvelopeForCommand constructs a failure envelope with a non-null
// canonical command path.
func NewFailureEnvelopeForCommand(command string, err error) *Envelope {
	return NewFailureEnvelope(&command, err)
}

// AddWarning appends a sanitized warning and keeps the warnings array non-nil.
func (e *Envelope) AddWarning(code, message string) {
	if e == nil {
		return
	}
	e.Warnings = append(e.Warnings, NewWarning(code, message))
}

// MarshalJSON enforces canonical envelope invariants and stable field order.
func (e Envelope) MarshalJSON() ([]byte, error) {
	type wire Envelope
	w := wire(e)
	if w.Schema == "" {
		w.Schema = SchemaOutputV1
	}
	if w.Warnings == nil {
		w.Warnings = []Warning{}
	}
	if w.OK {
		w.Error = nil
	} else {
		w.Data = nil
	}
	return json.Marshal(w)
}

// MarshalJSON sanitizes envelope error fields.
func (e EnvelopeError) MarshalJSON() ([]byte, error) {
	type wire EnvelopeError
	w := wire(e)
	w.Code = normalizeCode(w.Code)
	w.Message = truncate(sanitizeMessage(w.Message), maxMessageBytes)
	w.Details = sanitizeDetails(w.Details)
	return json.Marshal(w)
}

var validCodeRE = regexp.MustCompile(`^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*$`)

func isValidCode(code string) bool {
	return len(code) <= maxCodeBytes && validCodeRE.MatchString(code)
}

func normalizeCode(code string) string {
	if code == "" || !isValidCode(code) {
		return CodeRuntimeError
	}
	return code
}

const (
	maxCodeBytes         = 128
	maxMessageBytes      = 2048
	maxSubjectBytes      = 512
	maxHintBytes         = 1024
	maxDetailStringBytes = 4096
	maxKeyBytes          = 128
	maxDetailDepth       = 8
	maxDetailEntries     = 256
	maxDetailItems       = 256
	redactedValue        = "[redacted]"
	truncatedValue       = "[truncated]"
	unsupportedValue     = "[unsupported]"
)

var (
	urlUserinfoRE = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://)[^/\s]*@`)
	authHeaderRE  = regexp.MustCompile(`(?i)\b(authorization|proxy-authorization|cookie)\b(\s*[:=]\s*)([^\r\n]+)`)
	bearerRE      = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+`)
	credentialRE  = regexp.MustCompile(`(?i)\b(password|passwd|passphrase|pwd|pass|secret|token|access[_-]?token|refresh[_-]?token|auth[_-]?token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|credential|credentials|askpass|session[_-]?id|authorization|cookie)\b(\s*[=:]\s*)("[^"]*"|'[^']*'|\[[^\]]*\]|[^\s,;)}\]]+)`)
	jsonCredRE    = regexp.MustCompile(`(?i)("(?:password|passwd|passphrase|pwd|pass|secret|token|access[_-]?token|refresh[_-]?token|auth[_-]?token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|credential|credentials|askpass|session[_-]?id|authorization|cookie)"\s*:\s*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^,}\s]+)`)
	privateKeyRE  = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	flagCredRE    = regexp.MustCompile(`(?i)(--?(?:password|passwd|passphrase|token|secret|api-key|askpass)(?:\s+|=))("[^"]*"|'[^']*'|\[[^\]]*\]|[^\s,;)}\]]+)`)
	argvDumpRE    = regexp.MustCompile(`(?i)\b(argv|args)\s*[:=]\s*\[[^\]]*\]`)
	envDumpRE     = regexp.MustCompile(`(?i)\b(env|environ|environment)\s*[:=]\s*\{[^}]*\}`)
	envAssignRE   = regexp.MustCompile(`\b([A-Z][A-Z0-9_]{2,})\s*=\s*("[^"]*"|'[^']*'|\[[^\]]*\]|[^\s,;)}\]]+)`)
	controlMap    = func(r rune) rune {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f:
			return -1
		default:
			return r
		}
	}
)

// SanitizeText removes control characters and redacts obvious credentials,
// URL userinfo, and argv/environment dumps from free-form text.
func SanitizeText(s string) string {
	return sanitizeText(s)
}

func sanitizeText(s string) string {
	if s == "" {
		return ""
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.Map(controlMap, s)
	s = urlUserinfoRE.ReplaceAllString(s, "${1}[redacted]@")
	s = privateKeyRE.ReplaceAllString(s, "[redacted private key]")
	s = jsonCredRE.ReplaceAllString(s, `${1}"[redacted]"`)
	s = authHeaderRE.ReplaceAllString(s, "${1}${2}[redacted]")
	s = bearerRE.ReplaceAllString(s, "${1} [redacted]")
	s = argvDumpRE.ReplaceAllString(s, "${1}: [redacted]")
	s = envDumpRE.ReplaceAllString(s, "${1}: [redacted]")
	s = redactMatches(credentialRE, s, "${1}${2}[redacted]")
	s = redactMatches(flagCredRE, s, "${1}[redacted]")
	s = redactMatches(envAssignRE, s, "${1}=[redacted]")
	return s
}

// redactMatches applies a regexp replacement unless the match already contains
// the redaction marker, keeping sanitization idempotent.
func redactMatches(re *regexp.Regexp, s, template string) string {
	return re.ReplaceAllStringFunc(s, func(match string) string {
		if strings.Contains(match, "[redacted]") {
			return match
		}
		sub := re.FindStringSubmatchIndex(match)
		if sub == nil {
			return match
		}
		var out []byte
		out = re.ExpandString(out, template, match, sub)
		return string(out)
	})
}

func sanitizeMessage(s string) string {
	s = sanitizeText(s)
	if s == "" {
		return "an error occurred"
	}
	return s
}

func truncate(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	cut := max - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// SanitizeDetails returns a deep, non-mutating sanitized copy of details. It
// redacts sensitive keys, sanitizes strings, bounds nesting/entries/items, and
// replaces raw error values with a redaction marker.
func SanitizeDetails(details map[string]any) map[string]any {
	return sanitizeDetails(details)
}

func sanitizeDetails(details map[string]any) map[string]any {
	if details == nil {
		return map[string]any{}
	}
	return sanitizeMap(details, 0)
}

func sanitizeMap(m map[string]any, depth int) map[string]any {
	out := make(map[string]any, len(m))
	if len(m) == 0 {
		return out
	}
	if depth > maxDetailDepth {
		out["_truncated"] = true
		return out
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	count := 0
	for _, k := range keys {
		if count >= maxDetailEntries {
			out["_truncated"] = true
			break
		}
		out[sanitizeKey(k)] = sanitizeEntry(k, m[k], depth+1)
		count++
	}
	return out
}

func sanitizeEntry(key string, v any, depth int) any {
	if isSensitiveKey(key) {
		return redactedValue
	}
	return sanitizeValue(v, depth)
}

func sanitizeKey(k string) string {
	k = strings.ToValidUTF8(k, "\uFFFD")
	k = strings.Map(controlMap, k)
	k = truncate(k, maxKeyBytes)
	if k == "" {
		return "field"
	}
	return k
}

func isSensitiveKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	k = strings.NewReplacer("-", "_", " ", "_").Replace(k)
	switch k {
	case "env", "environ", "environment", "envvars", "env_vars", "environment_variables",
		"argv", "argc", "args", "raw_args", "raw_argv", "cmdline", "command_line",
		"commandline", "prompt_input", "stdin_input", "secret_input":
		return true
	}
	for _, frag := range []string{
		"password", "passwd", "passphrase", "pwd", "pass", "secret", "token",
		"access_token", "refresh_token", "auth_token", "credential",
		"authorization", "cookie", "askpass", "api_key", "apikey", "access_key",
		"private_key", "privatekey", "session_id", "argv", "environ", "cmdline",
	} {
		if strings.Contains(k, frag) {
			return true
		}
	}
	return false
}

func sanitizeValue(v any, depth int) any {
	if depth > maxDetailDepth {
		return truncatedValue
	}
	if v == nil {
		return nil
	}
	if _, ok := v.(error); ok {
		return redactedValue
	}
	switch x := v.(type) {
	case string:
		return truncate(sanitizeText(x), maxDetailStringBytes)
	case bool:
		return x
	case int:
		return x
	case int8:
		return x
	case int16:
		return x
	case int32:
		return x
	case int64:
		return x
	case uint:
		return x
	case uint8:
		return x
	case uint16:
		return x
	case uint32:
		return x
	case uint64:
		return x
	case float32:
		return x
	case float64:
		return x
	case json.Number:
		return x.String()
	case json.RawMessage:
		var decoded any
		if err := json.Unmarshal(x, &decoded); err != nil {
			return redactedValue
		}
		return sanitizeValue(decoded, depth+1)
	case map[string]any:
		return sanitizeMap(x, depth)
	case map[string]string:
		out := make(map[string]any, len(x))
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for i, k := range keys {
			if i >= maxDetailEntries {
				out["_truncated"] = true
				break
			}
			out[sanitizeKey(k)] = sanitizeEntry(k, x[k], depth+1)
		}
		return out
	case []any:
		return sanitizeSliceValue(x, depth)
	case []string:
		items := make([]any, 0, len(x))
		for i, item := range x {
			if i >= maxDetailItems {
				items = append(items, truncatedValue)
				break
			}
			items = append(items, truncate(sanitizeText(item), maxDetailStringBytes))
		}
		return items
	}

	rv := reflect.ValueOf(v)
	for rv.IsValid() && (rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface) {
		if rv.IsNil() {
			return nil
		}
		rv = rv.Elem()
		if rv.IsValid() && rv.CanInterface() {
			if _, ok := rv.Interface().(error); ok {
				return redactedValue
			}
		}
	}
	if !rv.IsValid() {
		return nil
	}
	switch rv.Kind() {
	case reflect.String:
		return truncate(sanitizeText(rv.String()), maxDetailStringBytes)
	case reflect.Bool:
		return rv.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return rv.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return rv.Uint()
	case reflect.Float32, reflect.Float64:
		return rv.Float()
	case reflect.Slice, reflect.Array:
		if rv.Kind() == reflect.Slice && rv.IsNil() {
			return nil
		}
		n := rv.Len()
		items := make([]any, 0, minInt(n, maxDetailItems)+1)
		for i := 0; i < n; i++ {
			if i >= maxDetailItems {
				items = append(items, truncatedValue)
				break
			}
			items = append(items, sanitizeValue(rv.Index(i).Interface(), depth+1))
		}
		return items
	case reflect.Map:
		if rv.Type().Key().Kind() != reflect.String {
			return unsupportedValue
		}
		if rv.IsNil() {
			return nil
		}
		keys := rv.MapKeys()
		names := make([]string, 0, len(keys))
		for _, k := range keys {
			names = append(names, k.String())
		}
		sort.Strings(names)
		out := make(map[string]any, minInt(len(names), maxDetailEntries))
		for i, name := range names {
			if i >= maxDetailEntries {
				out["_truncated"] = true
				break
			}
			keyVal := reflect.ValueOf(name)
			if !keyVal.Type().AssignableTo(rv.Type().Key()) {
				keyVal = keyVal.Convert(rv.Type().Key())
			}
			val := rv.MapIndex(keyVal)
			if !val.IsValid() {
				continue
			}
			out[sanitizeKey(name)] = sanitizeEntry(name, val.Interface(), depth+1)
		}
		return out
	case reflect.Struct:
		b, err := json.Marshal(v)
		if err != nil {
			return redactedValue
		}
		var decoded any
		if err := json.Unmarshal(b, &decoded); err != nil {
			return redactedValue
		}
		return sanitizeValue(decoded, depth+1)
	default:
		return unsupportedValue
	}
}

func sanitizeSliceValue(in []any, depth int) []any {
	if in == nil {
		return nil
	}
	out := make([]any, 0, minInt(len(in), maxDetailItems)+1)
	for i, item := range in {
		if i >= maxDetailItems {
			out = append(out, truncatedValue)
			break
		}
		out = append(out, sanitizeValue(item, depth+1))
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
