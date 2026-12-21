// Package logging implements pscku's local, user-owned structured logging.
//
// Logs are bounded JSON Lines records written below the user state logs
// directory ($XDG_STATE_HOME/pscku/logs/pscku.log and pscku-audit.log). The
// package enforces an allowlisted event/field schema, conservative redaction
// and control-character stripping, private 0700/0600 permissions, ownership
// and symlink checks, serialized append/rotation, and bounded retention.
// Logging is deliberately fail-safe for non-critical operations: callers
// receive an error on sink failure, but no logging failure panics or leaks the
// failed value.
package logging

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// SchemaVersion is the only log record schema version emitted.
	SchemaVersion = "1"
	// RedactionVersion identifies the sanitizer/redactor ruleset.
	RedactionVersion = "1"

	// MaxRecordBytes bounds one serialized JSONL record including its newline.
	MaxRecordBytes = 16 * 1024
	// MaxFieldBytes bounds one string field.
	MaxFieldBytes = 1024
	// MaxAttributes bounds event-specific attributes per record.
	MaxAttributes = 16
	// MaxArrayItems bounds array values such as target_names.
	MaxArrayItems = 16

	// MaxLockWait bounds how long one record waits to acquire its stream lock.
	MaxLockWait = 500 * time.Millisecond
	// MaxScanEntries bounds directory entries examined by one retention scan.
	MaxScanEntries = 1024
	// MaxInputBytes bounds raw string input processed by sanitizer regexes.
	MaxInputBytes = 65536

	// Fixed operational and audit rotation caps/defaults.
	MaxOperationalBytes int64 = 1048576          // 1 MiB
	MaxOperationalFiles       = 5                // active + rotated
	MaxOperationalAge         = 336 * time.Hour  // 14 days
	MaxAuditBytes       int64 = 262144           // 256 KiB
	MaxAuditFiles             = 4                // active + rotated
	MaxAuditAge               = 2160 * time.Hour // 90 days

	// FileName is the operational log file name below the logs directory.
	FileName = "pscku.log"
	// AuditFileName is the security/audit log file name below the logs directory.
	AuditFileName = "pscku-audit.log"

	dirMode  = os.FileMode(0o700)
	fileMode = os.FileMode(0o600)

	maxDetailsBytes = 8 * 1024
	maxDetailDepth  = 4
	maxDetailKeys   = 32
	maxDetailItems  = 32
	maxDetailNodes  = 256

	maxNumericValue = int64(1 << 53)

	// Fixed redaction/truncation markers.
	MarkerSecret     = "[REDACTED:secret]"
	MarkerHeader     = "[REDACTED:header]"
	MarkerToken      = "[REDACTED:token]"
	MarkerPrivateKey = "[REDACTED:private_key]"
	MarkerPersonal   = "[REDACTED:personal]"
	MarkerPath       = "<REDACTED_PATH>"
	MarkerURL        = "<custom-source>"
	MarkerInvalid    = "[REDACTED:invalid]"
	MarkerTruncated  = "[TRUNCATED]"
)

// Level is an allowlisted log level.
type Level string

const (
	LevelDebug Level = "DEBUG"
	LevelInfo  Level = "INFO"
	LevelWarn  Level = "WARN"
	LevelError Level = "ERROR"
)

func (l Level) rank() (int, bool) {
	switch l {
	case LevelDebug:
		return 0, true
	case LevelInfo:
		return 1, true
	case LevelWarn:
		return 2, true
	case LevelError:
		return 3, true
	default:
		return 0, false
	}
}

// Component is an allowlisted logging component.
type Component string

const (
	ComponentCLI         Component = "cli"
	ComponentConfig      Component = "config"
	ComponentPacman      Component = "pacman"
	ComponentAUR         Component = "aur"
	ComponentBuilder     Component = "builder"
	ComponentCache       Component = "cache"
	ComponentExternal    Component = "external"
	ComponentLogging     Component = "logging"
	ComponentDiagnostics Component = "diagnostics"
	ComponentTelemetry   Component = "telemetry"
)

func (c Component) valid() bool {
	switch c {
	case ComponentCLI, ComponentConfig, ComponentPacman, ComponentAUR,
		ComponentBuilder, ComponentCache, ComponentExternal, ComponentLogging,
		ComponentDiagnostics, ComponentTelemetry:
		return true
	default:
		return false
	}
}

// Event is an allowlisted dotted event name.
type Event string

const (
	EventAppStart                   Event = "app.start"
	EventAppExit                    Event = "app.exit"
	EventCommandStart               Event = "command.start"
	EventCommandFinish              Event = "command.finish"
	EventConfigLoad                 Event = "config.load"
	EventRepoRefresh                Event = "repo.refresh"
	EventSourceVerify               Event = "source.verify"
	EventPackageResolve             Event = "package.resolve"
	EventPackagePlan                Event = "package.plan"
	EventTransactionStart           Event = "transaction.start"
	EventTransactionFinish          Event = "transaction.finish"
	EventBuildStart                 Event = "build.start"
	EventBuildFinish                Event = "build.finish"
	EventSecurityVerificationFailed Event = "security.verification_failed"
	EventSecurityOverrideUsed       Event = "security.override_used"
	EventApprovalChanged            Event = "approval.changed"
	EventConsentChanged             Event = "consent.changed"
	EventDiagnosticsExport          Event = "diagnostics.export"
	EventTelemetryQueue             Event = "telemetry.queue"
	EventTelemetryFlush             Event = "telemetry.flush"
	EventLoggingError               Event = "logging.error"
)

type fieldSet map[string]struct{}

func fields(keys ...string) fieldSet {
	s := make(fieldSet, len(keys))
	for _, k := range keys {
		s[k] = struct{}{}
	}
	return s
}

func (s fieldSet) has(key string) bool {
	_, ok := s[key]
	return ok
}

const (
	fieldMode             = "mode"
	fieldProfile          = "profile"
	fieldOperation        = "operation"
	fieldResult           = "result"
	fieldErrorCode        = "error_code"
	fieldDurationMS       = "duration_ms"
	fieldExitCode         = "exit_code"
	fieldTargetCount      = "target_count"
	fieldRequested        = "requested"
	fieldResolved         = "resolved"
	fieldSkipped          = "skipped"
	fieldSourceKind       = "source_kind"
	fieldSourceClass      = "source_class"
	fieldSourceID         = "source_id"
	fieldSandbox          = "sandbox"
	fieldBackend          = "backend"
	fieldArtifactCount    = "artifact_count"
	fieldLogRetained      = "log_retained"
	fieldURLOrigin        = "url_origin"
	fieldPath             = "path"
	fieldAction           = "action"
	fieldApprovalKind     = "approval_kind"
	fieldApprovalID       = "approval_id"
	fieldPurpose          = "purpose"
	fieldPolicyVersion    = "policy_version"
	fieldScope            = "scope"
	fieldDestinationClass = "destination_class"
	fieldByteCount        = "byte_count"
	fieldCategory         = "category"
	fieldRecordCount      = "record_count"
	fieldCommit           = "commit"
	fieldPackageBase      = "package_base"
	fieldArtifactSHA256   = "artifact_sha256"
	fieldOverrideKind     = "override_kind"
	fieldDroppedCount     = "dropped_count"
	fieldTargetNames      = "target_names"
)

var eventSpecs = map[Event]fieldSet{
	EventAppStart:                   fields(fieldMode, fieldProfile, fieldResult, fieldExitCode, fieldDurationMS),
	EventAppExit:                    fields(fieldMode, fieldProfile, fieldResult, fieldExitCode, fieldDurationMS),
	EventCommandStart:               fields(fieldOperation, fieldResult, fieldErrorCode, fieldDurationMS, fieldTargetCount),
	EventCommandFinish:              fields(fieldOperation, fieldResult, fieldErrorCode, fieldDurationMS, fieldTargetCount),
	EventConfigLoad:                 fields(fieldSourceClass, fieldResult, fieldErrorCode),
	EventRepoRefresh:                fields(fieldSourceKind, fieldResult, fieldErrorCode, fieldDurationMS, fieldURLOrigin, fieldSourceID),
	EventSourceVerify:               fields(fieldSourceKind, fieldResult, fieldErrorCode, fieldDurationMS, fieldURLOrigin, fieldSourceID),
	EventPackageResolve:             fields(fieldRequested, fieldResolved, fieldSkipped, fieldSourceKind, fieldResult, fieldErrorCode),
	EventPackagePlan:                fields(fieldRequested, fieldResolved, fieldSkipped, fieldSourceKind, fieldResult, fieldErrorCode),
	EventTransactionStart:           fields(fieldOperation, fieldBackend, fieldResult, fieldErrorCode, fieldExitCode, fieldTargetCount, fieldDurationMS, fieldTargetNames),
	EventTransactionFinish:          fields(fieldOperation, fieldBackend, fieldResult, fieldErrorCode, fieldExitCode, fieldTargetCount, fieldDurationMS, fieldTargetNames),
	EventBuildStart:                 fields(fieldSandbox, fieldResult, fieldErrorCode, fieldExitCode, fieldDurationMS, fieldArtifactCount, fieldLogRetained, fieldPackageBase, fieldCommit),
	EventBuildFinish:                fields(fieldSandbox, fieldResult, fieldErrorCode, fieldExitCode, fieldDurationMS, fieldArtifactCount, fieldLogRetained, fieldPackageBase, fieldCommit),
	EventSecurityVerificationFailed: fields(fieldErrorCode, fieldSourceKind, fieldOperation, fieldArtifactSHA256, fieldTargetNames),
	EventSecurityOverrideUsed:       fields(fieldErrorCode, fieldSourceKind, fieldOperation, fieldOverrideKind, fieldTargetNames),
	EventApprovalChanged:            fields(fieldAction, fieldApprovalKind, fieldApprovalID, fieldPackageBase, fieldCommit),
	EventConsentChanged:             fields(fieldPurpose, fieldAction, fieldPolicyVersion),
	EventDiagnosticsExport:          fields(fieldScope, fieldDestinationClass, fieldResult, fieldByteCount),
	EventTelemetryQueue:             fields(fieldCategory, fieldRecordCount, fieldResult, fieldErrorCode),
	EventTelemetryFlush:             fields(fieldCategory, fieldRecordCount, fieldResult, fieldErrorCode),
	EventLoggingError:               fields(fieldErrorCode, fieldDroppedCount),
}

var auditEvents = map[Event]struct{}{
	EventSecurityVerificationFailed: {},
	EventSecurityOverrideUsed:       {},
	EventApprovalChanged:            {},
	EventConsentChanged:             {},
}

func isAuditEvent(e Event) bool {
	_, ok := auditEvents[e]
	return ok
}

// Rotation bounds a single log stream.
type Rotation struct {
	// MaxBytes is the maximum size of the active file before rotation.
	MaxBytes int64
	// MaxFiles is the maximum number of active + rotated files retained.
	MaxFiles int
	// MaxAge is the maximum age of rotated files (and excess files); 0 uses the
	// stream default, negative is invalid.
	MaxAge time.Duration
}

// Config configures a Logger. Dir is normally DefaultLogDir(). Writer (and
// optionally AuditWriter) may be supplied by tests to capture records without
// touching the filesystem; no files, locks, permissions, or rotation are then
// used. Now is an injectable clock; nil uses time.Now in UTC.
type Config struct {
	Dir          string
	Operational  Rotation
	Audit        Rotation
	Writer       io.Writer
	AuditWriter  io.Writer
	Now          func() time.Time
	AppVersion   string
	Component    Component
	InvocationID string
	Level        Level
	Disabled     bool
	Quiet        bool

	// Euid optionally returns the expected owner UID for directory/file
	// checks. Nil uses os.Geteuid. Used consistently by New, rotation,
	// retention, lock open, and all opened-fd validation. Test seam only.
	Euid func() int

	// LockWait optionally shortens the bounded wait for acquiring a stream
	// lock. Zero uses MaxLockWait. Positive values are clamped to MaxLockWait.
	// Negative values fail New. Test seam only; production always leaves it
	// zero.
	LockWait time.Duration
}

// Fields carries typed, allowlisted event-specific attributes. Pointer fields
// distinguish an absent value from a meaningful zero. Fields not allowed for
// the selected event, or with invalid enum/format values, are dropped rather
// than serialized.
type Fields struct {
	Mode             string
	Profile          string
	Operation        string
	Result           string
	ErrorCode        string
	DurationMS       *int64
	ExitCode         *int
	TargetCount      *int
	Requested        *int
	Resolved         *int
	Skipped          *int
	SourceKind       string
	SourceClass      string
	SourceID         string
	Sandbox          string
	Backend          string
	ArtifactCount    *int
	LogRetained      *bool
	URLOrigin        string
	Path             string
	Action           string
	ApprovalKind     string
	ApprovalID       string
	Purpose          string
	PolicyVersion    string
	Scope            string
	DestinationClass string
	ByteCount        *int64
	Category         string
	RecordCount      *int
	Commit           string
	PackageBase      string
	ArtifactSHA256   string
	OverrideKind     string
	DroppedCount     *int
	TargetNames      []string
}

// Logger is a structured JSONL logger.
type Logger struct {
	disabled     bool
	minLevel     int
	appVersion   string
	component    Component
	invocationID string
	now          func() time.Time
	op           *streamSink
	audit        *streamSink
}

// DefaultLogDir returns the user state logs directory, honoring an absolute
// XDG_STATE_HOME and falling back to an absolute HOME.
func DefaultLogDir() (string, error) {
	return LogDirFromEnv(os.Getenv)
}

// LogDirFromEnv resolves the user state logs directory from an environment
// lookup function. Unset, empty, or relative XDG_STATE_HOME falls back to
// $HOME/.local/state/pscku/logs.
func LogDirFromEnv(getenv func(string) string) (string, error) {
	if getenv == nil {
		return "", errors.New("logging: nil environment lookup")
	}
	if xdg := getenv("XDG_STATE_HOME"); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(xdg, "pscku", "logs"), nil
	}
	if home := getenv("HOME"); home != "" && filepath.IsAbs(home) {
		return filepath.Join(home, ".local", "state", "pscku", "logs"), nil
	}
	return "", errors.New("logging: state directory unavailable")
}

// New validates cfg, prepares the private logs directory when a filesystem
// sink is used, and returns a Logger. Disabled loggers do not create or inspect
// any path. Writer sinks require no directory.
func New(cfg Config) (*Logger, error) {
	l := &Logger{}
	if cfg.Disabled {
		l.disabled = true
		return l, nil
	}

	minLevel := cfg.Level
	if minLevel == "" {
		minLevel = LevelInfo
	}
	rank, ok := minLevel.rank()
	if !ok {
		return nil, errors.New("logging: invalid level")
	}
	if cfg.Quiet && rank < 2 {
		rank = 2
	}
	l.minLevel = rank

	appVersion := cfg.AppVersion
	if appVersion == "" {
		appVersion = "0.0.0"
	}
	if !appVersionRe.MatchString(appVersion) {
		return nil, errors.New("logging: invalid app version")
	}
	l.appVersion = appVersion

	comp := cfg.Component
	if comp == "" {
		comp = ComponentCLI
	}
	if !comp.valid() {
		return nil, errors.New("logging: invalid component")
	}
	l.component = comp

	invocationID := cfg.InvocationID
	if invocationID == "" {
		var buf [16]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, errors.New("logging: generate invocation id failed")
		}
		invocationID = hex.EncodeToString(buf[:])
	} else if !invocationRe.MatchString(invocationID) {
		return nil, errors.New("logging: invalid invocation id")
	}
	l.invocationID = invocationID

	if cfg.Now != nil {
		l.now = cfg.Now
	} else {
		l.now = time.Now
	}

	euid := cfg.Euid
	if euid == nil {
		euid = os.Geteuid
	}
	lockWait := cfg.LockWait
	if lockWait < 0 {
		return nil, errors.New("logging: invalid lock wait")
	}
	if lockWait == 0 || lockWait > MaxLockWait {
		lockWait = MaxLockWait
	}

	opRot, err := normalizeRotation(cfg.Operational, Rotation{
		MaxBytes: MaxOperationalBytes,
		MaxFiles: MaxOperationalFiles,
		MaxAge:   MaxOperationalAge,
	})
	if err != nil {
		return nil, err
	}
	auditRot, err := normalizeRotation(cfg.Audit, Rotation{
		MaxBytes: MaxAuditBytes,
		MaxFiles: MaxAuditFiles,
		MaxAge:   MaxAuditAge,
	})
	if err != nil {
		return nil, err
	}

	if cfg.Writer != nil {
		l.op = &streamSink{writer: cfg.Writer, rotation: opRot, euid: euid, lockWait: lockWait}
		switch {
		case cfg.AuditWriter != nil:
			l.audit = &streamSink{writer: cfg.AuditWriter, rotation: auditRot, euid: euid, lockWait: lockWait}
		default:
			// Share the same sink so operational and audit writes serialize on
			// the same mutex/sequence when a single test writer is injected.
			l.audit = l.op
		}
		return l, nil
	}

	cleanDir, err := cleanLogDir(cfg.Dir)
	if err != nil {
		return nil, err
	}
	if err := ensureLogsDir(cleanDir, euid()); err != nil {
		return nil, err
	}
	l.op = &streamSink{dir: cleanDir, name: FileName, rotation: opRot, euid: euid, lockWait: lockWait}
	l.audit = &streamSink{dir: cleanDir, name: AuditFileName, rotation: auditRot, euid: euid, lockWait: lockWait}
	return l, nil
}

func normalizeRotation(r, cap Rotation) (Rotation, error) {
	if r.MaxBytes < 0 || r.MaxFiles < 0 || r.MaxAge < 0 {
		return Rotation{}, errors.New("logging: invalid rotation policy")
	}
	if r.MaxBytes == 0 || r.MaxBytes > cap.MaxBytes {
		r.MaxBytes = cap.MaxBytes
	}
	if r.MaxFiles == 0 || r.MaxFiles > cap.MaxFiles {
		r.MaxFiles = cap.MaxFiles
	}
	if r.MaxAge == 0 || r.MaxAge > cap.MaxAge {
		r.MaxAge = cap.MaxAge
	}
	return r, nil
}

// Log emits one allowlisted record at level. Unknown events or sink failures
// return an error without panicking and without exposing the attempted value.
// Levels below the configured threshold and disabled loggers are no-ops.
func (l *Logger) Log(level Level, event Event, fields Fields) error {
	if l == nil || l.disabled {
		return nil
	}
	rank, ok := level.rank()
	if !ok {
		return errors.New("logging: invalid level")
	}
	if rank < l.minLevel {
		return nil
	}
	if _, ok := eventSpecs[event]; !ok {
		return errors.New("logging: unknown event")
	}
	sink := l.op
	if isAuditEvent(event) && l.audit != nil {
		sink = l.audit
	}
	if sink == nil {
		return errors.New("logging: no sink")
	}
	return sink.append(l, level, event, fields)
}

// Info logs an INFO record.
func (l *Logger) Info(event Event, fields Fields) error {
	return l.Log(LevelInfo, event, fields)
}

// Warn logs a WARN record.
func (l *Logger) Warn(event Event, fields Fields) error {
	return l.Log(LevelWarn, event, fields)
}

// Error logs an ERROR record.
func (l *Logger) Error(event Event, fields Fields) error {
	return l.Log(LevelError, event, fields)
}

// Debug logs a DEBUG record when explicitly enabled by the configured level.
func (l *Logger) Debug(event Event, fields Fields) error {
	return l.Log(LevelDebug, event, fields)
}

// Secret wraps credential material so accidental formatting or JSON encoding
// always yields a fixed marker.
type Secret string

// String implements fmt.Stringer without revealing the secret.
func (s Secret) String() string { return MarkerSecret }

// GoString implements fmt.GoStringer without revealing the secret.
func (s Secret) GoString() string { return MarkerSecret }

// MarshalJSON implements json.Marshaler without revealing the secret.
func (s Secret) MarshalJSON() ([]byte, error) {
	return json.Marshal(MarkerSecret)
}

// MarshalText implements encoding.TextMarshaler without revealing the secret.
func (s Secret) MarshalText() ([]byte, error) {
	return []byte(MarkerSecret), nil
}

// LogValue implements slog.LogValuer without revealing the secret.
func (s Secret) LogValue() slog.Value {
	return slog.StringValue(MarkerSecret)
}

// outputRecord is the fixed JSON serialization shape. It contains only
// allowlisted fields in deterministic order.
type outputRecord struct {
	SchemaVersion    string    `json:"schema_version"`
	TS               string    `json:"ts"`
	Level            Level     `json:"level"`
	Event            Event     `json:"event"`
	AppVersion       string    `json:"app_version"`
	Component        Component `json:"component"`
	InvocationID     string    `json:"invocation_id,omitempty"`
	Seq              uint64    `json:"seq"`
	Mode             string    `json:"mode,omitempty"`
	Profile          string    `json:"profile,omitempty"`
	Operation        string    `json:"operation,omitempty"`
	Result           string    `json:"result,omitempty"`
	ErrorCode        string    `json:"error_code,omitempty"`
	DurationMS       *int64    `json:"duration_ms,omitempty"`
	ExitCode         *int      `json:"exit_code,omitempty"`
	TargetCount      *int      `json:"target_count,omitempty"`
	Requested        *int      `json:"requested,omitempty"`
	Resolved         *int      `json:"resolved,omitempty"`
	Skipped          *int      `json:"skipped,omitempty"`
	SourceKind       string    `json:"source_kind,omitempty"`
	SourceClass      string    `json:"source_class,omitempty"`
	SourceID         string    `json:"source_id,omitempty"`
	Sandbox          string    `json:"sandbox,omitempty"`
	Backend          string    `json:"backend,omitempty"`
	ArtifactCount    *int      `json:"artifact_count,omitempty"`
	LogRetained      *bool     `json:"log_retained,omitempty"`
	URLOrigin        string    `json:"url_origin,omitempty"`
	Path             string    `json:"path,omitempty"`
	Action           string    `json:"action,omitempty"`
	ApprovalKind     string    `json:"approval_kind,omitempty"`
	ApprovalID       string    `json:"approval_id,omitempty"`
	Purpose          string    `json:"purpose,omitempty"`
	PolicyVersion    string    `json:"policy_version,omitempty"`
	Scope            string    `json:"scope,omitempty"`
	DestinationClass string    `json:"destination_class,omitempty"`
	ByteCount        *int64    `json:"byte_count,omitempty"`
	Category         string    `json:"category,omitempty"`
	RecordCount      *int      `json:"record_count,omitempty"`
	Commit           string    `json:"commit,omitempty"`
	PackageBase      string    `json:"package_base,omitempty"`
	ArtifactSHA256   string    `json:"artifact_sha256,omitempty"`
	OverrideKind     string    `json:"override_kind,omitempty"`
	DroppedCount     *int      `json:"dropped_count,omitempty"`
	TargetNames      []string  `json:"target_names,omitempty"`
	RedactionVersion string    `json:"redaction_version"`
}

func (l *Logger) buildRecord(level Level, event Event, f Fields, seq uint64, now time.Time) ([]byte, error) {
	if seq == 0 {
		seq = 1
	}
	spec, ok := eventSpecs[event]
	if !ok {
		return nil, errors.New("logging: unknown event")
	}

	rec := outputRecord{
		SchemaVersion:    SchemaVersion,
		TS:               now.UTC().Format("2006-01-02T15:04:05.000Z"),
		Level:            level,
		Event:            event,
		AppVersion:       l.appVersion,
		Component:        l.component,
		InvocationID:     l.invocationID,
		Seq:              seq,
		RedactionVersion: RedactionVersion,
	}

	if spec.has(fieldMode) {
		rec.Mode = enumValue(f.Mode, setOf("online", "offline"))
	}
	if spec.has(fieldProfile) {
		rec.Profile = tokenAfterSanitize(f.Profile, profileRe)
	}
	if spec.has(fieldOperation) {
		rec.Operation = enumValue(f.Operation, operations)
	}
	if spec.has(fieldResult) {
		rec.Result = tokenAfterSanitize(f.Result, enumTokenRe)
	}
	if spec.has(fieldErrorCode) {
		rec.ErrorCode = tokenAfterSanitize(f.ErrorCode, errorCodeRe)
	}
	if spec.has(fieldDurationMS) {
		rec.DurationMS = sanitizeInt64Ptr(f.DurationMS)
	}
	if spec.has(fieldExitCode) {
		rec.ExitCode = sanitizeIntPtr(f.ExitCode)
	}
	if spec.has(fieldTargetCount) {
		rec.TargetCount = sanitizeIntPtr(f.TargetCount)
	}
	if spec.has(fieldRequested) {
		rec.Requested = sanitizeIntPtr(f.Requested)
	}
	if spec.has(fieldResolved) {
		rec.Resolved = sanitizeIntPtr(f.Resolved)
	}
	if spec.has(fieldSkipped) {
		rec.Skipped = sanitizeIntPtr(f.Skipped)
	}
	if spec.has(fieldSourceKind) {
		rec.SourceKind = enumValue(f.SourceKind, setOf("official", "aur", "external", "custom"))
	}
	if spec.has(fieldSourceClass) {
		rec.SourceClass = enumValue(f.SourceClass, setOf("default", "user", "env", "flag"))
	}
	if spec.has(fieldSourceID) {
		rec.SourceID = tokenAfterSanitize(f.SourceID, sourceIDRe)
	}
	if spec.has(fieldSandbox) {
		rec.Sandbox = enumValue(f.Sandbox, setOf("bwrap", "nspawn", "podman"))
	}
	if spec.has(fieldBackend) {
		rec.Backend = tokenAfterSanitize(f.Backend, enumTokenRe)
	}
	if spec.has(fieldArtifactCount) {
		rec.ArtifactCount = sanitizeIntPtr(f.ArtifactCount)
	}
	if spec.has(fieldLogRetained) && f.LogRetained != nil {
		v := *f.LogRetained
		rec.LogRetained = &v
	}
	if spec.has(fieldURLOrigin) {
		rec.URLOrigin = sanitizeOrigin(f.URLOrigin)
	}
	if spec.has(fieldPath) {
		rec.Path = sanitizePathField(f.Path)
	}
	if spec.has(fieldAction) {
		rec.Action = enumValue(f.Action, setOf("approve", "reject", "revoke", "grant"))
	}
	if spec.has(fieldApprovalKind) {
		rec.ApprovalKind = tokenAfterSanitize(f.ApprovalKind, enumTokenRe)
	}
	if spec.has(fieldApprovalID) {
		rec.ApprovalID = tokenAfterSanitize(f.ApprovalID, approvalIDRe)
	}
	if spec.has(fieldPurpose) {
		rec.Purpose = enumValue(f.Purpose, setOf("local_logs", "diagnostics", "crash_reports", "usage_telemetry"))
	}
	if spec.has(fieldPolicyVersion) {
		rec.PolicyVersion = tokenAfterSanitize(f.PolicyVersion, policyVersionRe)
	}
	if spec.has(fieldScope) {
		rec.Scope = tokenAfterSanitize(f.Scope, enumTokenRe)
	}
	if spec.has(fieldDestinationClass) {
		rec.DestinationClass = enumValue(f.DestinationClass, setOf("stdout", "file", "preview"))
	}
	if spec.has(fieldByteCount) {
		rec.ByteCount = sanitizeInt64Ptr(f.ByteCount)
	}
	if spec.has(fieldCategory) {
		rec.Category = tokenAfterSanitize(f.Category, enumTokenRe)
	}
	if spec.has(fieldRecordCount) {
		rec.RecordCount = sanitizeIntPtr(f.RecordCount)
	}
	if spec.has(fieldCommit) {
		rec.Commit = hexField(f.Commit, 40, 64)
	}
	if spec.has(fieldPackageBase) {
		rec.PackageBase = tokenAfterSanitize(f.PackageBase, packageNameRe)
	}
	if spec.has(fieldArtifactSHA256) {
		rec.ArtifactSHA256 = hexField(f.ArtifactSHA256, 64)
	}
	if spec.has(fieldOverrideKind) {
		rec.OverrideKind = tokenAfterSanitize(f.OverrideKind, enumTokenRe)
	}
	if spec.has(fieldDroppedCount) {
		rec.DroppedCount = sanitizeIntPtr(f.DroppedCount)
	}
	if spec.has(fieldTargetNames) {
		rec.TargetNames = sanitizeNames(f.TargetNames)
	}

	// Defense in depth: count event-specific attributes and drop any beyond
	// MaxAttributes (allowlists above are smaller, but keep the invariant).
	if attributeCount(rec) > MaxAttributes {
		clearEventFields(&rec)
	}

	data, err := marshalNoEscape(rec)
	if err != nil {
		return nil, errors.New("logging: encode record failed")
	}
	if len(data)+1 > MaxRecordBytes {
		shrunk := rec
		clearEventFields(&shrunk)
		data, err = marshalNoEscape(shrunk)
		if err != nil {
			return nil, errors.New("logging: encode record failed")
		}
	}
	if len(data)+1 > MaxRecordBytes {
		return nil, errors.New("logging: record exceeds size limit")
	}
	line := make([]byte, len(data)+1)
	copy(line, data)
	line[len(data)] = '\n'
	if _, err := validateStrictRecord(line); err != nil {
		return nil, errors.New("logging: record conformance failed")
	}
	return data, nil
}

func attributeCount(r outputRecord) int {
	n := 0
	for _, s := range []string{
		r.Mode, r.Profile, r.Operation, r.Result, r.ErrorCode, r.SourceKind,
		r.SourceClass, r.SourceID, r.Sandbox, r.Backend, r.URLOrigin, r.Path,
		r.Action, r.ApprovalKind, r.ApprovalID, r.Purpose, r.PolicyVersion,
		r.Scope, r.DestinationClass, r.Category, r.Commit, r.PackageBase,
		r.ArtifactSHA256, r.OverrideKind,
	} {
		if s != "" {
			n++
		}
	}
	for _, p := range []*int64{r.DurationMS, r.ByteCount} {
		if p != nil {
			n++
		}
	}
	for _, p := range []*int{r.ExitCode, r.TargetCount, r.Requested, r.Resolved, r.Skipped, r.ArtifactCount, r.RecordCount, r.DroppedCount} {
		if p != nil {
			n++
		}
	}
	if r.LogRetained != nil {
		n++
	}
	if len(r.TargetNames) > 0 {
		n++
	}
	return n
}

func clearEventFields(r *outputRecord) {
	r.Mode = ""
	r.Profile = ""
	r.Operation = ""
	r.Result = ""
	r.ErrorCode = ""
	r.DurationMS = nil
	r.ExitCode = nil
	r.TargetCount = nil
	r.Requested = nil
	r.Resolved = nil
	r.Skipped = nil
	r.SourceKind = ""
	r.SourceClass = ""
	r.SourceID = ""
	r.Sandbox = ""
	r.Backend = ""
	r.ArtifactCount = nil
	r.LogRetained = nil
	r.URLOrigin = ""
	r.Path = ""
	r.Action = ""
	r.ApprovalKind = ""
	r.ApprovalID = ""
	r.Purpose = ""
	r.PolicyVersion = ""
	r.Scope = ""
	r.DestinationClass = ""
	r.ByteCount = nil
	r.Category = ""
	r.RecordCount = nil
	r.Commit = ""
	r.PackageBase = ""
	r.ArtifactSHA256 = ""
	r.OverrideKind = ""
	r.DroppedCount = nil
	r.TargetNames = nil
}

func (r *outputRecord) truncateStrings(limit int) {
	clip := func(s *string) {
		if *s != "" {
			*s = clipString(*s, limit)
		}
	}
	clip(&r.Mode)
	clip(&r.Profile)
	clip(&r.Operation)
	clip(&r.Result)
	clip(&r.ErrorCode)
	clip(&r.SourceKind)
	clip(&r.SourceClass)
	clip(&r.SourceID)
	clip(&r.Sandbox)
	clip(&r.Backend)
	clip(&r.URLOrigin)
	clip(&r.Path)
	clip(&r.Action)
	clip(&r.ApprovalKind)
	clip(&r.ApprovalID)
	clip(&r.Purpose)
	clip(&r.PolicyVersion)
	clip(&r.Scope)
	clip(&r.DestinationClass)
	clip(&r.Category)
	clip(&r.Commit)
	clip(&r.PackageBase)
	clip(&r.ArtifactSHA256)
	clip(&r.OverrideKind)
}

func clipNames(names []string, limit int) []string {
	if len(names) == 0 {
		return nil
	}
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = clipString(n, limit)
	}
	return out
}

func sanitizeIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	if v < 0 {
		return nil
	}
	if int64(v) > maxNumericValue {
		v = int(maxNumericValue)
	}
	return &v
}

func sanitizeInt64Ptr(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	if v < 0 {
		return nil
	}
	if v > maxNumericValue {
		v = maxNumericValue
	}
	return &v
}

func sanitizeNames(names []string) []string {
	if len(names) == 0 || len(names) > MaxArrayItems {
		return nil
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		v := tokenAfterSanitize(n, packageNameRe)
		if v == "" {
			continue
		}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

var (
	appVersionRe     = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$`)
	invocationRe     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	profileRe        = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	enumTokenRe      = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	errorCodeRe      = regexp.MustCompile(`^[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)*$`)
	sourceIDRe       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	approvalIDRe     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	policyVersionRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	packageNameRe    = regexp.MustCompile(`^[A-Za-z0-9@._+/-]{1,128}$`)
	diagnosticCodeRe = regexp.MustCompile(`^[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)+$`)
	detailKeyRe      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	hexRe            = regexp.MustCompile(`^[0-9a-f]+$`)
	symbolicPathRe   = regexp.MustCompile(`^<[A-Z][A-Z0-9_]*>(?:/[A-Za-z0-9._-]+)*$`)
	hostRe           = regexp.MustCompile(`^[A-Za-z0-9.\-:\[\]_]+$`)
	originRe         = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://[A-Za-z0-9.\-:\[\]_]+$`)
)

var operations = setOf(
	"search", "info", "install", "remove", "upgrade", "upgradeable", "list",
	"source.add", "source.list", "source.remove", "source.enable", "source.disable",
	"aur.search", "aur.info", "aur.review", "aur.build", "aur.install",
	"repair", "doctor", "version", "help", "preview", "build", "full-upgrade",
)

func setOf(values ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(values))
	for _, v := range values {
		m[v] = struct{}{}
	}
	return m
}

func enumValue(v string, allowed map[string]struct{}) string {
	if _, ok := allowed[v]; ok {
		return v
	}
	return ""
}

func tokenAfterSanitize(v string, re *regexp.Regexp) string {
	if v == "" || len(v) > MaxInputBytes {
		return ""
	}
	s := sanitizeString(v, MaxFieldBytes)
	if !re.MatchString(s) {
		return ""
	}
	return s
}

func hexField(v string, lengths ...int) string {
	if v == "" {
		return ""
	}
	s := tokenAfterSanitize(v, hexRe)
	if s == "" {
		return ""
	}
	for _, n := range lengths {
		if len(s) == n {
			return s
		}
	}
	return ""
}

// streamSink appends complete lines to either an injected writer or a private
// file with advisory locking and bounded rotation.
type streamSink struct {
	mu       sync.Mutex
	writer   io.Writer
	seq      uint64
	dir      string
	name     string
	rotation Rotation
	euid     func() int
	lockWait time.Duration
}

func (s *streamSink) append(l *Logger, level Level, event Event, f Fields) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.writer != nil {
		s.seq++
		now := l.now()
		line, err := l.buildRecord(level, event, f, s.seq, now)
		if err != nil {
			return err
		}
		payload := make([]byte, 0, len(line)+1)
		payload = append(payload, line...)
		payload = append(payload, '\n')
		n, err := s.writer.Write(payload)
		if err != nil {
			return errors.New("logging: writer failure")
		}
		if n != len(payload) {
			return errors.New("logging: short write")
		}
		return nil
	}

	return s.appendFile(l, level, event, f)
}

// Diagnostic is the shared canonical diagnostic shape. JSON output contains
// only lowercase fields and no schema field.
type Diagnostic struct {
	Severity  string         `json:"severity"`
	Code      string         `json:"code"`
	Stage     string         `json:"stage"`
	Message   string         `json:"message"`
	Subject   string         `json:"subject,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
	Hint      string         `json:"hint,omitempty"`
	Retryable string         `json:"retryable,omitempty"`
}

// SanitizeDiagnostic validates and sanitizes d into canonical form. Uppercase
// enum values, invalid codes/stages/keys, and unsupported/oversized detail
// values fail closed with an error. Secret-like detail keys are always
// replaced with the fixed secret marker regardless of their value.
func SanitizeDiagnostic(d Diagnostic) (Diagnostic, error) {
	if d.Severity != "warning" && d.Severity != "error" {
		return Diagnostic{}, errors.New("logging: invalid diagnostic severity")
	}
	if len(d.Code) > MaxInputBytes || !diagnosticCodeRe.MatchString(d.Code) {
		return Diagnostic{}, errors.New("logging: invalid diagnostic code")
	}
	switch d.Stage {
	case "resolve", "fetch", "verify", "build", "elevate_install", "record_state", "all":
	default:
		return Diagnostic{}, errors.New("logging: invalid diagnostic stage")
	}
	msg := sanitizeString(d.Message, MaxFieldBytes)
	if strings.TrimSpace(msg) == "" {
		return Diagnostic{}, errors.New("logging: empty diagnostic message")
	}
	out := Diagnostic{
		Severity: d.Severity,
		Code:     d.Code,
		Stage:    d.Stage,
		Message:  msg,
	}
	if d.Subject != "" {
		out.Subject = sanitizeString(d.Subject, MaxFieldBytes)
	}
	if d.Hint != "" {
		out.Hint = sanitizeString(d.Hint, MaxFieldBytes)
	}
	if d.Retryable != "" {
		switch d.Retryable {
		case "none", "bounded_idempotent", "after_replan":
			out.Retryable = d.Retryable
		default:
			return Diagnostic{}, errors.New("logging: invalid diagnostic retryable")
		}
	}
	details, err := sanitizeDetails(d.Details)
	if err != nil {
		return Diagnostic{}, err
	}
	if len(details) > 0 {
		out.Details = details
	}
	data, err := marshalNoEscape(out)
	if err != nil {
		return Diagnostic{}, errors.New("logging: encode diagnostic failed")
	}
	if len(data) > MaxRecordBytes {
		return Diagnostic{}, errors.New("logging: diagnostic exceeds size limit")
	}
	return out, nil
}

// RenderDiagnostic returns canonical compact JSON bytes for d, without a
// trailing newline.
func RenderDiagnostic(d Diagnostic) ([]byte, error) {
	n, err := SanitizeDiagnostic(d)
	if err != nil {
		return nil, err
	}
	return marshalNoEscape(n)
}

type detailSanitizer struct {
	nodes int
	bytes int
}

func sanitizeDetails(details map[string]any) (map[string]any, error) {
	if len(details) == 0 {
		return nil, nil
	}
	if len(details) > maxDetailKeys {
		return nil, errors.New("logging: too many diagnostic detail keys")
	}
	ds := &detailSanitizer{}
	out := make(map[string]any, len(details))
	for k, v := range details {
		if len(k) > MaxInputBytes || !detailKeyRe.MatchString(k) {
			return nil, errors.New("logging: invalid diagnostic detail key")
		}
		ds.bytes += len(k)
		if ds.bytes > maxDetailsBytes {
			return nil, errors.New("logging: diagnostic details exceed size limit")
		}
		if isSecretDetailKey(k) {
			out[k] = MarkerSecret
			continue
		}
		sv, err := ds.value(v, 0)
		if err != nil {
			return nil, err
		}
		out[k] = sv
	}
	return out, nil
}

func (ds *detailSanitizer) value(v any, depth int) (any, error) {
	if depth > maxDetailDepth {
		return nil, errors.New("logging: diagnostic details too deep")
	}
	ds.nodes++
	if ds.nodes > maxDetailNodes {
		return nil, errors.New("logging: diagnostic details node limit exceeded")
	}
	switch t := v.(type) {
	case nil:
		return nil, nil
	case string:
		s := sanitizeString(t, MaxFieldBytes)
		ds.bytes += len(s)
		if ds.bytes > maxDetailsBytes {
			return nil, errors.New("logging: diagnostic details exceed size limit")
		}
		return s, nil
	case bool:
		return t, nil
	case int:
		if t < 0 {
			return nil, errors.New("logging: negative detail count")
		}
		return t, nil
	case int64:
		if t < 0 {
			return nil, errors.New("logging: negative detail count")
		}
		return t, nil
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) {
			return nil, errors.New("logging: invalid detail number")
		}
		return t, nil
	case []string:
		if len(t) > maxDetailItems {
			return nil, errors.New("logging: diagnostic detail array too long")
		}
		arr := make([]any, 0, len(t))
		for _, item := range t {
			sv, err := ds.value(item, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, sv)
		}
		return arr, nil
	case []any:
		if len(t) > maxDetailItems {
			return nil, errors.New("logging: diagnostic detail array too long")
		}
		arr := make([]any, 0, len(t))
		for _, item := range t {
			sv, err := ds.value(item, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, sv)
		}
		return arr, nil
	case map[string]any:
		if len(t) > maxDetailKeys {
			return nil, errors.New("logging: too many diagnostic detail keys")
		}
		m := make(map[string]any, len(t))
		for k, item := range t {
			if len(k) > MaxInputBytes || !detailKeyRe.MatchString(k) {
				return nil, errors.New("logging: invalid diagnostic detail key")
			}
			ds.bytes += len(k)
			if ds.bytes > maxDetailsBytes {
				return nil, errors.New("logging: diagnostic details exceed size limit")
			}
			if isSecretDetailKey(k) {
				m[k] = MarkerSecret
				continue
			}
			sv, err := ds.value(item, depth+1)
			if err != nil {
				return nil, err
			}
			m[k] = sv
		}
		return m, nil
	default:
		return nil, errors.New("logging: unsupported diagnostic detail value")
	}
}

func isSecretDetailKey(k string) bool {
	norm := strings.ToLower(strings.ReplaceAll(k, "-", "_"))
	if norm == "env" || norm == "environment" || norm == "config" || norm == "body" || norm == "raw" {
		return true
	}
	for _, pat := range []string{
		"password", "passwd", "passphrase", "secret", "token", "authorization",
		"cookie", "credential", "api_key", "apikey", "access_key", "private_key",
		"privatekey", "session", "signature", "userinfo", "askpass", "sudo",
		"bearer", "auth", "pwd", "pass", "access_token", "refresh_token",
		"auth_token",
	} {
		if strings.Contains(norm, pat) {
			return true
		}
	}
	return false
}

func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Sanitize returns a bounded, control-character-free, conservatively redacted
// form of untrusted text suitable for structured logging/diagnostics.
func Sanitize(s string) string {
	return sanitizeString(s, MaxFieldBytes)
}

var (
	ansiCSIRe = regexp.MustCompile("\x1b\\[[0-?]*[ -/]*[@-~]")
	ansiOSCRe = regexp.MustCompile("\x1b\\][^\x07\x1b]*(?:\x07|\x1b\\\\)?")
	ansi2Re   = regexp.MustCompile("\x1b[@-Z\\\\-_]")

	pemBlockRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	pemOpenRe  = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*`)

	urlRe = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>]+`)

	authHeaderRe   = regexp.MustCompile(`(?im)\b(?:proxy-)?authorization\s*:\s*[^\r\n]*`)
	cookieHeaderRe = regexp.MustCompile(`(?im)\b(?:set-)?cookie\s*:\s*[^\r\n]*`)

	keyValueSecretRe = regexp.MustCompile(`(?i)\b(password|passwd|pwd|pass|passphrase|secret|token|access_token|refresh_token|auth_token|api_key|apikey|api-key|access_key|private_key|client_secret|session_id|auth_token|signature|sig|askpass|authorization|cookie)\b\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;&]+)`)
	jsonSecretRe     = regexp.MustCompile(`(?i)("(?:password|passwd|passphrase|pwd|pass|secret|token|access[_-]?token|refresh[_-]?token|auth[_-]?token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|credential|credentials|askpass|session[_-]?id|authorization|cookie)"\s*:\s*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^,}\s]+)`)
	keySpaceSecretRe = regexp.MustCompile(`(?i)\b(password|passwd|pwd|passphrase|secret|token|access_token|refresh_token|api_key|apikey|api-key|client_secret|session_id|auth_token|signature)\b\s+(?:is\s+)?(?:"[^"]*"|'[^']*'|[A-Za-z0-9._~+/=-]{6,})`)
	queryParamRe     = regexp.MustCompile(`(?i)([?&](?:token|key|sig|signature|password|passwd|secret|code|auth|access_token|x-amz-[a-z0-9-]+)=)[^&\s#]+`)

	bearerRe    = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+`)
	basicRe     = regexp.MustCompile(`(?i)\bbasic\s+[A-Za-z0-9+/=]{4,}`)
	jwtRe       = regexp.MustCompile(`\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	tokenPrefRe = regexp.MustCompile(`(?i)\b(?:(?:sk|pk|rk)-(?:live-|test-)?[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})\b`)

	emailRe = regexp.MustCompile(`(?i)[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}`)
	ipv4Re  = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)
	ipv6Re  = regexp.MustCompile(`(?i)(?:\b(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}\b|\b(?:[0-9a-f]{1,4}:){1,7}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5})?\b)`)

	homePathRe = regexp.MustCompile(`(?i)/(?:home|users)/[^/\s"'<>]+(?:/[^\s"'<>]*)?`)
)

func sanitizeString(s string, max int) string {
	if s == "" {
		return ""
	}
	if max <= 0 {
		max = MaxFieldBytes
	}
	if len(s) > MaxInputBytes {
		s = s[:MaxInputBytes]
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, MarkerInvalid)
	}
	s = ansiCSIRe.ReplaceAllString(s, "")
	s = ansiOSCRe.ReplaceAllString(s, "")
	s = ansi2Re.ReplaceAllString(s, "")
	s = stripInlineControls(s)

	s = pemBlockRe.ReplaceAllString(s, MarkerPrivateKey)
	s = pemOpenRe.ReplaceAllString(s, MarkerPrivateKey)
	s = jsonSecretRe.ReplaceAllString(s, `${1}"`+MarkerSecret+`"`)
	s = authHeaderRe.ReplaceAllString(s, MarkerHeader)
	s = cookieHeaderRe.ReplaceAllString(s, MarkerHeader)
	s = urlRe.ReplaceAllStringFunc(s, sanitizeURLInText)
	s = keyValueSecretRe.ReplaceAllStringFunc(s, redactKeyValue)
	s = keySpaceSecretRe.ReplaceAllStringFunc(s, redactKeyValue)
	s = queryParamRe.ReplaceAllString(s, "${1}"+MarkerSecret)
	s = bearerRe.ReplaceAllString(s, "Bearer "+MarkerToken)
	s = basicRe.ReplaceAllString(s, "Basic "+MarkerToken)
	s = jwtRe.ReplaceAllString(s, MarkerToken)
	s = tokenPrefRe.ReplaceAllString(s, MarkerToken)
	s = emailRe.ReplaceAllString(s, MarkerPersonal)
	s = ipv4Re.ReplaceAllString(s, MarkerPersonal)
	s = ipv6Re.ReplaceAllString(s, MarkerPersonal)
	s = homePathRe.ReplaceAllString(s, MarkerPath)
	s = stripControls(s)
	return clipString(s, max)
}

func redactKeyValue(match string) string {
	idx := strings.IndexAny(match, ":=")
	if idx < 0 {
		return MarkerSecret
	}
	key := strings.TrimSpace(match[:idx])
	if key == "" {
		return MarkerSecret
	}
	return key + "=" + MarkerSecret
}

func sanitizeURLInText(match string) string {
	idx := strings.Index(match, "://")
	if idx <= 0 {
		return MarkerURL
	}
	scheme := strings.ToLower(match[:idx])
	rest := match[idx+3:]
	if cut := strings.IndexAny(rest, "/?#"); cut >= 0 {
		rest = rest[:cut]
	}
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		rest = rest[at+1:]
	}
	rest = strings.TrimRight(rest, ".,;:!?)]}")
	if rest == "" || !hostRe.MatchString(rest) {
		return MarkerURL
	}
	return scheme + "://" + rest
}

func sanitizeOrigin(s string) string {
	if s == "" {
		return ""
	}
	if len(s) > MaxInputBytes {
		return MarkerURL
	}
	s = strings.TrimSpace(s)
	if len(s) > MaxInputBytes {
		return MarkerURL
	}
	if s == MarkerURL || s == "<custom-source>" {
		return MarkerURL
	}
	if strings.ContainsAny(s, "\r\n\x00") {
		return MarkerURL
	}
	m := urlRe.FindString(s)
	if m == "" || m != s {
		// Require an exact URL origin input; anything else fails closed.
		return MarkerURL
	}
	out := sanitizeURLInText(m)
	if len(out) > MaxFieldBytes || !originRe.MatchString(out) {
		return MarkerURL
	}
	return out
}

func sanitizePathField(s string) string {
	if s == "" {
		return ""
	}
	if len(s) > MaxInputBytes {
		return MarkerPath
	}
	s = strings.TrimSpace(s)
	if len(s) > MaxFieldBytes {
		return MarkerPath
	}
	if symbolicPathRe.MatchString(s) {
		return s
	}
	switch s {
	case "/etc/pacman.conf", "/etc/pacman.d/mirrorlist":
		return s
	default:
		return MarkerPath
	}
}

func stripInlineControls(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
		case r >= 0x80 && r <= 0x9f:
		case r == 0x2028 || r == 0x2029:
		case unicode.Is(unicode.Cf, r):
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func stripControls(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
			// drop C0 controls and DEL
		case r >= 0x80 && r <= 0x9f:
			// drop C1 controls
		case r == 0x2028 || r == 0x2029:
			// drop Unicode line/paragraph separators
		case unicode.Is(unicode.Cf, r):
			// drop bidi/format controls in general category Cf
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func clipString(s string, max int) string {
	if max <= 0 {
		max = MaxFieldBytes
	}
	if len(s) <= max {
		return s
	}
	if max <= len(MarkerTruncated) {
		return MarkerTruncated[:max]
	}
	cut := max - len(MarkerTruncated)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + MarkerTruncated
}
