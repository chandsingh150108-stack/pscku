// Package opsjournal implements pscku's durable, pscku-owned operation journal,
// consent records, durable pins, and idempotent state repair helpers.
//
// Layout (all under an injected private root, normally $XDG_STATE_HOME/pscku):
//
//	v1/ops/<operation-id>/intent.json
//	v1/ops/<operation-id>/events/<seq-zero-padded>.json
//	v1/ops/<operation-id>/checkpoint.json
//	v1/consents/<consent-ref>.json
//	v1/pins/<pin-id>.json
//	v1/quarantine/<sha256(target)>/{record.json,payload}
//	v1/repairs/<sha256(action+"\0"+target)>.json
//	v1/locks/state.lock
//
// All durable writes use an exclusively created same-directory temporary file,
// write-all, file fsync, atomic rename (or hard-link create-once), and
// directory fsync. Directories are private (0700) and files are 0600; symlinks,
// non-regular files, wrong owners, and group/world-accessible records fail
// closed. The package operates only on paths beneath the injected pscku
// state root.
package opsjournal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

// Schema versions and record schema identifiers.
const (
	SchemaVersion    = 1
	IntentSchema     = "pscku.operation.intent.v1"
	EventSchema      = "pscku.operation.event.v1"
	CheckpointSchema = "pscku.operation.checkpoint.v1"
	ConsentSchema    = "pscku.consent.v1"
	PinSchema        = "pscku.pin.v1"
	QuarantineSchema = "pscku.quarantine.v1"
	RepairSchema     = "pscku.repair.v1"

	maxRecordBytes = 1 << 20
	maxEventSeq    = 99_999_999
	eventFileWidth = 8
	lockWait       = 2 * time.Second
)

var (
	operationIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	operationKindPatt  = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	eventFileNamePatt  = regexp.MustCompile(`^([0-9]{8})\.json$`)
	sha256HexPattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Code is a stable, typed error code suitable for mapping by callers.
type Code string

const (
	CodeInvalidArgument      Code = "usage.invalid_argument"
	CodeInvalidRecord        Code = "state.invalid_record"
	CodeStateCorrupt         Code = "state.corrupt"
	CodeUnsafeState          Code = "state.unsafe_permissions"
	CodeConflict             Code = "state.conflict"
	CodeInvalidTransition    Code = "state.invalid_transition"
	CodeCheckpointStale      Code = "state.checkpoint_stale"
	CodeSequenceGap          Code = "state.sequence_gap"
	CodeOperationNotFound    Code = "state.operation_not_found"
	CodeConsentNotFound      Code = "state.consent_not_found"
	CodePinNotFound          Code = "state.pin_not_found"
	CodeUnresolvedOperation  Code = "state.unresolved_operation"
	CodeRepairTargetNotFound Code = "state.repair_target_not_found"
	CodeLockBusy             Code = "environment.lock_busy"
	CodeStateUnavailable     Code = "environment.state_unavailable"
	CodeIO                   Code = "io.error"
)

// Error is the typed error returned by this package.
type Error struct {
	Code         Code
	Message      string
	Path         string
	OperationID  string
	OperationIDs []string
	Err          error
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	var b strings.Builder
	b.WriteString("opsjournal: ")
	b.WriteString(string(e.Code))
	if e.Message != "" {
		b.WriteString(": ")
		b.WriteString(e.Message)
	}
	if e.Path != "" {
		b.WriteString(" (")
		b.WriteString(e.Path)
		b.WriteString(")")
	}
	if e.Err != nil {
		b.WriteString(": ")
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

// Unwrap returns the underlying cause, if any.
func (e *Error) Unwrap() error { return e.Err }

func newError(code Code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

func wrapError(code Code, err error, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...), Err: err}
}

func withOperation(e *Error, id string) *Error {
	if e != nil {
		e.OperationID = id
	}
	return e
}

func withPath(e *Error, path string) *Error {
	if e != nil {
		e.Path = path
	}
	return e
}

// CodeOf extracts the typed error code from err.
func CodeOf(err error) (Code, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e.Code, true
	}
	return "", false
}

// IsCode reports whether err is a typed error with the given code.
func IsCode(err error, code Code) bool {
	c, ok := CodeOf(err)
	return ok && c == code
}

// Status is the operation journal state machine state.
type Status string

const (
	StatusIntent             Status = "intent"
	StatusSubmitting         Status = "submitting"
	StatusSucceededVerified  Status = "succeeded_verified"
	StatusNoChangeVerified   Status = "no_change_verified"
	StatusPartial            Status = "partial"
	StatusUnknownNeedsReview Status = "unknown_needs_review"
	StatusAcknowledged       Status = "acknowledged"
	StatusResolved           Status = "resolved"
)

// IsValid reports whether s is a known state.
func (s Status) IsValid() bool {
	switch s {
	case StatusIntent, StatusSubmitting, StatusSucceededVerified, StatusNoChangeVerified,
		StatusPartial, StatusUnknownNeedsReview, StatusAcknowledged, StatusResolved:
		return true
	}
	return false
}

// IsUnresolved reports whether s blocks new mutations until an explicit
// acknowledgment or resolution record exists.
func (s Status) IsUnresolved() bool {
	return s == StatusPartial || s == StatusUnknownNeedsReview
}

func (s Status) isClassification() bool {
	switch s {
	case StatusSucceededVerified, StatusNoChangeVerified, StatusPartial, StatusUnknownNeedsReview:
		return true
	}
	return false
}

// EventKind is a closed operation event vocabulary.
type EventKind string

const (
	EventPlanned              EventKind = "PLANNED"
	EventStaged               EventKind = "STAGED"
	EventAuthorized           EventKind = "AUTHORIZED"
	EventSubmitting           EventKind = "SUBMITTING"
	EventRunningStarted       EventKind = "RUNNING_STARTED"
	EventLaunched             EventKind = "LAUNCHED"
	EventChildExited          EventKind = "CHILD_EXITED"
	EventChildSignaled        EventKind = "CHILD_SIGNALED"
	EventChildLost            EventKind = "CHILD_LOST"
	EventVerificationStarted  EventKind = "VERIFICATION_STARTED"
	EventVerificationEvidence EventKind = "VERIFICATION_EVIDENCE"
	EventClassified           EventKind = "CLASSIFIED"
	EventCleanupStarted       EventKind = "CLEANUP_STARTED"
	EventCleanupDone          EventKind = "CLEANUP_DONE"
	EventResolutionRecorded   EventKind = "RESOLUTION_RECORDED"
)

func (k EventKind) valid() bool {
	switch k {
	case EventPlanned, EventStaged, EventAuthorized, EventSubmitting,
		EventRunningStarted, EventLaunched, EventChildExited, EventChildSignaled,
		EventChildLost, EventVerificationStarted, EventVerificationEvidence,
		EventClassified, EventCleanupStarted, EventCleanupDone, EventResolutionRecorded:
		return true
	}
	return false
}

// Resolution is the closed operator acknowledgment/resolution vocabulary.
type Resolution string

const (
	ResolutionNoChangeVerified        Resolution = "no-change-verified"
	ResolutionPartialAccepted         Resolution = "partial-accepted"
	ResolutionAdministratorWillRepair Resolution = "administrator-will-repair"
)

func (r Resolution) valid() bool {
	switch r {
	case ResolutionNoChangeVerified, ResolutionPartialAccepted, ResolutionAdministratorWillRepair:
		return true
	}
	return false
}

// Disposition records whether a RESOLUTION_RECORDED event acknowledges or
// finally resolves an operation.
type Disposition string

const (
	DispositionAcknowledged Disposition = "acknowledged"
	DispositionResolved     Disposition = "resolved"
)

func (d Disposition) valid() bool {
	return d == DispositionAcknowledged || d == DispositionResolved
}

// ArtifactRef identifies a pscku-managed artifact bound by an intent.
type ArtifactRef struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Intent is the immutable create-once write-ahead record for an operation.
type Intent struct {
	Schema                 string        `json:"schema"`
	SchemaVersion          int           `json:"schema_version"`
	OperationID            string        `json:"operation_id"`
	CreatedAt              time.Time     `json:"created_at"`
	RetryOf                string        `json:"retry_of,omitempty"`
	ParentOperationID      string        `json:"parent_operation_id,omitempty"`
	OperationKind          string        `json:"operation_kind"`
	Targets                []string      `json:"targets,omitempty"`
	PlanDigest             string        `json:"plan_digest,omitempty"`
	RequestDigest          string        `json:"request_digest,omitempty"`
	ContextDigest          string        `json:"context_digest,omitempty"`
	CatalogDigest          string        `json:"catalog_digest,omitempty"`
	SnapshotDigest         string        `json:"snapshot_digest,omitempty"`
	ConfigDigest           string        `json:"config_digest,omitempty"`
	InstalledDigest        string        `json:"installed_digest,omitempty"`
	RootIdentityDigest     string        `json:"root_identity_digest,omitempty"`
	PolicyFingerprint      string        `json:"policy_fingerprint,omitempty"`
	KeyringFingerprint     string        `json:"keyring_fingerprint,omitempty"`
	SourceProvenance       []string      `json:"source_provenance,omitempty"`
	VerificationProvenance []string      `json:"verification_provenance,omitempty"`
	ExpectedBefore         []string      `json:"expected_before,omitempty"`
	ExpectedAfter          []string      `json:"expected_after,omitempty"`
	RefreshBaseline        []string      `json:"refresh_baseline,omitempty"`
	Warnings               []string      `json:"warnings,omitempty"`
	ManualFlags            []string      `json:"manual_flags,omitempty"`
	Artifacts              []ArtifactRef `json:"artifacts,omitempty"`
	ApprovalRefs           []string      `json:"approval_refs,omitempty"`
	ConsentRefs            []string      `json:"consent_refs,omitempty"`
	SourceRevision         string        `json:"source_revision,omitempty"`
	PinIDs                 []string      `json:"pin_ids,omitempty"`
	ElevationMode          string        `json:"elevation_mode,omitempty"`
	HelperProtocolVersion  string        `json:"helper_protocol_version,omitempty"`
	ActionVocabulary       []string      `json:"action_vocabulary,omitempty"`
	TTYAttested            bool          `json:"tty_attested,omitempty"`
	EnvironmentPolicy      string        `json:"environment_policy,omitempty"`
	Postconditions         []string      `json:"postconditions,omitempty"`
	RefreshDriftRules      []string      `json:"refresh_drift_rules,omitempty"`
	ManualEffectFlags      []string      `json:"manual_effect_flags,omitempty"`
}

// Event is an immutable, numbered journal event. Seq is one-based and
// contiguous; RecordedAt is UTC.
type Event struct {
	Schema         string      `json:"schema"`
	SchemaVersion  int         `json:"schema_version"`
	OperationID    string      `json:"operation_id"`
	Seq            uint64      `json:"seq"`
	Kind           EventKind   `json:"kind"`
	RecordedAt     time.Time   `json:"recorded_at"`
	Actor          string      `json:"actor,omitempty"`
	Classification Status      `json:"classification,omitempty"`
	Evidence       []string    `json:"evidence,omitempty"`
	Detail         string      `json:"detail,omitempty"`
	ExitStatus     *int        `json:"exit_status,omitempty"`
	Signal         string      `json:"signal,omitempty"`
	ManualEffects  []string    `json:"manual_effects,omitempty"`
	Resolution     Resolution  `json:"resolution,omitempty"`
	Disposition    Disposition `json:"disposition,omitempty"`
}

// Checkpoint is the atomically replaced derived summary of immutable events.
type Checkpoint struct {
	Schema         string     `json:"schema"`
	SchemaVersion  int        `json:"schema_version"`
	OperationID    string     `json:"operation_id"`
	LastSeq        uint64     `json:"last_seq"`
	State          Status     `json:"state"`
	Classification Status     `json:"classification,omitempty"`
	Resolution     Resolution `json:"resolution,omitempty"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// Operation is a validated intent, its contiguous events, and checkpoint.
type Operation struct {
	Intent     Intent
	Events     []Event
	Checkpoint Checkpoint
}

// UnresolvedOperation summarizes an operation that blocks new mutations.
type UnresolvedOperation struct {
	OperationID    string    `json:"operation_id"`
	State          Status    `json:"state"`
	Classification Status    `json:"classification"`
	LastSeq        uint64    `json:"last_seq"`
	JournalPath    string    `json:"journal_path"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// ConsentKind is the closed consent record kind set.
type ConsentKind string

const (
	ConsentConfirmMutation ConsentKind = "CONFIRM_MUTATION"
	ConsentSourceRemove    ConsentKind = "SOURCE_REMOVE"
	ConsentAURBuildNetwork ConsentKind = "AUR_BUILD_NETWORK"
)

func (k ConsentKind) valid() bool {
	switch k {
	case ConsentConfirmMutation, ConsentSourceRemove, ConsentAURBuildNetwork:
		return true
	}
	return false
}

// Consent is a durable pscku.consent.v1 record.
type Consent struct {
	Schema      string         `json:"schema"`
	ConsentRef  string         `json:"consent_ref"`
	CreatedAt   time.Time      `json:"created_at"`
	Actor       string         `json:"actor"`
	ConsentKind ConsentKind    `json:"consent_kind"`
	Subject     map[string]any `json:"subject"`
	PlanDigest  string         `json:"plan_digest,omitempty"`
	TTYAttested bool           `json:"tty_attested,omitempty"`
}

// Pin is a durable pscku-owned artifact pin/lease.
type Pin struct {
	Schema         string     `json:"schema"`
	SchemaVersion  int        `json:"schema_version"`
	PinID          string     `json:"pin_id"`
	OperationID    string     `json:"operation_id,omitempty"`
	ArtifactDigest string     `json:"artifact_digest"`
	Size           int64      `json:"size,omitempty"`
	Purpose        string     `json:"purpose,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	LeaseUntil     *time.Time `json:"lease_until,omitempty"`
	ReleasedAt     *time.Time `json:"released_at,omitempty"`
}

// RepairOutcome is a bounded CLI-facing repair action result.
type RepairOutcome struct {
	Action string `json:"action"`
	Target string `json:"target"`
	Result string `json:"result"`
}

const (
	RepairActionCheckpointRebuild = "checkpoint_rebuild"
	RepairActionQuarantine        = "quarantine"
	RepairActionReleasePins       = "release_pins"
)

// RepairRecord is an idempotently updated pscku-owned repair audit record.
type RepairRecord struct {
	Schema        string    `json:"schema"`
	SchemaVersion int       `json:"schema_version"`
	Action        string    `json:"action"`
	Target        string    `json:"target"`
	Result        string    `json:"result"`
	RecordedAt    time.Time `json:"recorded_at"`
}

func validRepairAction(action string) bool {
	switch action {
	case RepairActionCheckpointRebuild, RepairActionQuarantine, RepairActionReleasePins:
		return true
	}
	return false
}

// QuarantineRecord is the bounded reason record stored alongside quarantined
// pscku-owned state.
type QuarantineRecord struct {
	Schema        string    `json:"schema"`
	SchemaVersion int       `json:"schema_version"`
	Target        string    `json:"target"`
	SHA256        string    `json:"sha256"`
	Size          int64     `json:"size"`
	Reason        string    `json:"reason"`
	QuarantinedAt time.Time `json:"quarantined_at"`
}

// Options configures Open. Root is the pscku state base directory (for example
// $XDG_STATE_HOME/pscku); records are written under <Root>/v1. An empty Root
// resolves DefaultRoot. An empty Now uses the real UTC clock.
type Options struct {
	Root string
	Now  func() time.Time
}

// DefaultRoot resolves the private pscku durable state base directory from
// XDG_STATE_HOME or HOME. It performs no filesystem writes.
func DefaultRoot() (string, error) {
	if xdg := os.Getenv("XDG_STATE_HOME"); xdg != "" {
		if !filepath.IsAbs(xdg) {
			return "", newError(CodeStateUnavailable, "XDG_STATE_HOME is not absolute")
		}
		return filepath.Join(filepath.Clean(xdg), "pscku"), nil
	}
	home := os.Getenv("HOME")
	if home == "" || !filepath.IsAbs(home) {
		return "", newError(CodeStateUnavailable, "HOME is unavailable or not absolute")
	}
	return filepath.Join(filepath.Clean(home), ".local", "state", "pscku"), nil
}

// Journal is a handle to one pscku durable state root.
type Journal struct {
	root  string
	v1    string
	now   func() time.Time
	mu    sync.Mutex
	hooks atomicHooks
}

// Open prepares the private state root and <root>/v1 directory. It does not
// create records or a lock file. Existing roots/directories must be owned by
// the current user, non-symlink directories, and inaccessible to group/other.
func Open(opts Options) (*Journal, error) {
	root := opts.Root
	if root == "" {
		resolved, err := DefaultRoot()
		if err != nil {
			return nil, err
		}
		root = resolved
	}
	if strings.ContainsRune(root, '\x00') || !filepath.IsAbs(root) {
		return nil, newError(CodeInvalidArgument, "state root must be an absolute path")
	}
	root = filepath.Clean(root)
	if root == string(filepath.Separator) {
		return nil, newError(CodeUnsafeState, "refusing filesystem root as state root")
	}
	exists, err := lstatPrivateDir(root)
	if err != nil {
		return nil, err
	}
	if !exists {
		if mkErr := os.MkdirAll(root, 0o700); mkErr != nil {
			return nil, wrapError(CodeIO, mkErr, "create state root")
		}
		if chErr := os.Chmod(root, 0o700); chErr != nil {
			return nil, wrapError(CodeIO, chErr, "set state root mode")
		}
		exists, err = lstatPrivateDir(root)
		if err != nil {
			return nil, err
		}
		if !exists {
			return nil, newError(CodeStateUnavailable, "state root missing after create")
		}
	}
	j := &Journal{
		root:  root,
		v1:    filepath.Join(root, "v1"),
		now:   opts.Now,
		hooks: defaultAtomicHooks(),
	}
	if j.now == nil {
		j.now = time.Now
	}
	if err := ensurePrivateDir(j.v1, true); err != nil {
		return nil, err
	}
	return j, nil
}

// Root returns the absolute pscku state base directory.
func (j *Journal) Root() string { return j.root }

// VersionDir returns <root>/v1.
func (j *Journal) VersionDir() string { return j.v1 }

func (j *Journal) nowUTC() time.Time {
	return j.now().UTC()
}

// ---------------------------------------------------------------------------
// Private filesystem, validation, and atomic write helpers.
// ---------------------------------------------------------------------------

func validateOwner(path string, info os.FileInfo) *Error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return newError(CodeUnsafeState, "cannot inspect owner of %q", path)
	}
	if euid := os.Geteuid(); int(st.Uid) != euid {
		return newError(CodeUnsafeState, "%q is owned by uid %d, want %d", path, st.Uid, euid)
	}
	return nil
}

func validatePrivateDirInfo(path string, info os.FileInfo) *Error {
	if info.Mode()&os.ModeSymlink != 0 {
		return newError(CodeUnsafeState, "directory %q is a symlink", path)
	}
	if !info.IsDir() {
		return newError(CodeUnsafeState, "%q is not a directory", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return newError(CodeUnsafeState, "directory %q has group/other permissions (%04o)", path, perm)
	}
	if err := validateOwner(path, info); err != nil {
		return err
	}
	return nil
}

func lstatPrivateDir(path string) (bool, *Error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, wrapError(CodeIO, err, "inspect directory %q", path)
	}
	if e := validatePrivateDirInfo(path, info); e != nil {
		return false, withPath(e, path)
	}
	return true, nil
}

func ensurePrivateDir(path string, create bool) *Error {
	exists, err := lstatPrivateDir(path)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	if !create {
		return newError(CodeIO, "directory %q does not exist", path)
	}
	if mkErr := os.Mkdir(path, 0o700); mkErr != nil {
		if errors.Is(mkErr, os.ErrExist) {
			exists, err = lstatPrivateDir(path)
			if err != nil {
				return err
			}
			if exists {
				return nil
			}
		}
		return wrapError(CodeIO, mkErr, "create directory %q", path)
	}
	if chErr := os.Chmod(path, 0o700); chErr != nil {
		return wrapError(CodeIO, chErr, "set directory %q mode", path)
	}
	_, err = lstatPrivateDir(path)
	return err
}

func validatePrivateFileInfo(path string, info os.FileInfo) *Error {
	if !info.Mode().IsRegular() {
		return newError(CodeUnsafeState, "%q is not a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return newError(CodeUnsafeState, "%q has group/other permissions (%04o)", path, perm)
	}
	if err := validateOwner(path, info); err != nil {
		return err
	}
	return nil
}

func readPrivateFile(path string) (data []byte, exists bool, err *Error) {
	f, openErr := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if errors.Is(openErr, os.ErrNotExist) {
		return nil, false, nil
	}
	if openErr != nil {
		if errors.Is(openErr, syscall.ELOOP) {
			return nil, false, withPath(newError(CodeUnsafeState, "refusing symlink"), path)
		}
		return nil, false, withPath(wrapError(CodeIO, openErr, "open file"), path)
	}
	defer f.Close()
	info, statErr := f.Stat()
	if statErr != nil {
		return nil, false, withPath(wrapError(CodeIO, statErr, "stat file"), path)
	}
	if e := validatePrivateFileInfo(path, info); e != nil {
		return nil, false, e
	}
	limited := io.LimitReader(f, maxRecordBytes+1)
	data, readErr := io.ReadAll(limited)
	if readErr != nil {
		return nil, false, withPath(wrapError(CodeIO, readErr, "read file"), path)
	}
	if len(data) > maxRecordBytes {
		return nil, false, withPath(newError(CodeStateCorrupt, "record exceeds maximum size"), path)
	}
	return data, true, nil
}

func decodeStrict(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

type atomicHooks struct {
	syncFile func(*os.File) error
	syncDir  func(*os.File) error
	rename   func(string, string) error
	link     func(string, string) error
}

func defaultAtomicHooks() atomicHooks {
	return atomicHooks{
		syncFile: func(f *os.File) error { return f.Sync() },
		syncDir:  func(f *os.File) error { return f.Sync() },
		rename:   os.Rename,
		link:     os.Link,
	}
}

func (h atomicHooks) normalized() atomicHooks {
	d := defaultAtomicHooks()
	if h.syncFile == nil {
		h.syncFile = d.syncFile
	}
	if h.syncDir == nil {
		h.syncDir = d.syncDir
	}
	if h.rename == nil {
		h.rename = d.rename
	}
	if h.link == nil {
		h.link = d.link
	}
	return h
}

func syncDirPath(dir string, h atomicHooks) *Error {
	d, err := os.Open(dir)
	if err != nil {
		return wrapError(CodeIO, err, "open directory %q for sync", dir)
	}
	syncErr := h.syncDir(d)
	closeErr := d.Close()
	if syncErr != nil {
		return wrapError(CodeIO, syncErr, "sync directory %q", dir)
	}
	if closeErr != nil {
		return wrapError(CodeIO, closeErr, "close directory %q", dir)
	}
	return nil
}

// writeFileAtomic implements temp-in-same-dir, write-all, fsync, atomic
// create-once link or atomic replace rename, and containing directory fsync.
func writeFileAtomic(path string, data []byte, createOnce bool, h atomicHooks) *Error {
	h = h.normalized()
	dir := filepath.Dir(path)
	if err := ensurePrivateDir(dir, false); err != nil {
		return err
	}
	if createOnce {
		if _, err := os.Lstat(path); err == nil {
			return withPath(newError(CodeConflict, "record already exists"), path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return withPath(wrapError(CodeIO, err, "inspect existing record"), path)
		}
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return withPath(wrapError(CodeIO, err, "create temporary file"), path)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return withPath(wrapError(CodeIO, err, "set temporary file mode"), path)
	}
	n, err := tmp.Write(data)
	if err != nil {
		_ = tmp.Close()
		return withPath(wrapError(CodeIO, err, "write temporary file"), path)
	}
	if n != len(data) {
		_ = tmp.Close()
		return withPath(newError(CodeIO, "short write to temporary file (%d of %d bytes)", n, len(data)), path)
	}
	if err := h.syncFile(tmp); err != nil {
		_ = tmp.Close()
		return withPath(wrapError(CodeIO, err, "fsync temporary file"), path)
	}
	if err := tmp.Close(); err != nil {
		return withPath(wrapError(CodeIO, err, "close temporary file"), path)
	}
	if createOnce {
		if err := h.link(tmpName, path); err != nil {
			if errors.Is(err, os.ErrExist) {
				return withPath(newError(CodeConflict, "record already exists"), path)
			}
			return withPath(wrapError(CodeIO, err, "create-once link"), path)
		}
		if err := os.Remove(tmpName); err != nil {
			return withPath(wrapError(CodeIO, err, "remove temporary link"), path)
		}
		cleanup = false
	} else {
		if err := h.rename(tmpName, path); err != nil {
			return withPath(wrapError(CodeIO, err, "atomic rename"), path)
		}
		cleanup = false
	}
	if err := syncDirPath(dir, h); err != nil {
		return err
	}
	return nil
}

func writeJSONAtomic(path string, v any, createOnce bool, h atomicHooks) *Error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return wrapError(CodeInvalidRecord, err, "encode record")
	}
	data = append(data, '\n')
	return writeFileAtomic(path, data, createOnce, h)
}

// ---------------------------------------------------------------------------
// State lock.
// ---------------------------------------------------------------------------

func (j *Journal) withLock(fn func() error) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := ensurePrivateDir(j.v1, true); err != nil {
		return err
	}
	locksDir := filepath.Join(j.v1, "locks")
	if err := ensurePrivateDir(locksDir, true); err != nil {
		return err
	}
	lockPath := filepath.Join(locksDir, "state.lock")
	f, openErr := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if openErr != nil {
		if errors.Is(openErr, syscall.ELOOP) {
			return withPath(newError(CodeUnsafeState, "state lock is a symlink"), lockPath)
		}
		return withPath(wrapError(CodeIO, openErr, "open state lock"), lockPath)
	}
	defer f.Close()
	info, statErr := f.Stat()
	if statErr != nil {
		return withPath(wrapError(CodeIO, statErr, "stat state lock"), lockPath)
	}
	if e := validatePrivateFileInfo(lockPath, info); e != nil {
		return e
	}
	deadline := time.Now().Add(lockWait)
	for {
		flockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if flockErr == nil {
			break
		}
		if flockErr == syscall.EINTR {
			continue
		}
		if flockErr == syscall.EWOULDBLOCK || flockErr == syscall.EAGAIN {
			if !time.Now().Before(deadline) {
				return withPath(newError(CodeLockBusy, "timed out waiting for durable state lock"), lockPath)
			}
			time.Sleep(2 * time.Millisecond)
			continue
		}
		return withPath(wrapError(CodeIO, flockErr, "lock durable state"), lockPath)
	}
	defer func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	}()
	return fn()
}

// ---------------------------------------------------------------------------
// Validation helpers.
// ---------------------------------------------------------------------------

func validateText(field, s string, max int, allowEmpty bool) *Error {
	if !allowEmpty && s == "" {
		return newError(CodeInvalidRecord, "%s must not be empty", field)
	}
	if len(s) > max {
		return newError(CodeInvalidRecord, "%s exceeds %d bytes", field, max)
	}
	if !utf8.ValidString(s) {
		return newError(CodeInvalidRecord, "%s is not valid UTF-8", field)
	}
	if strings.TrimSpace(s) == "" && !allowEmpty {
		return newError(CodeInvalidRecord, "%s must not be blank", field)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return newError(CodeInvalidRecord, "%s contains a control character", field)
		}
	}
	return nil
}

func validateList(field string, values []string, maxItems, maxLen int) *Error {
	if len(values) > maxItems {
		return newError(CodeInvalidRecord, "%s has too many entries (%d > %d)", field, len(values), maxItems)
	}
	for i, v := range values {
		if err := validateText(fmt.Sprintf("%s[%d]", field, i), v, maxLen, false); err != nil {
			return err
		}
	}
	return nil
}

func validateOperationID(field, id string) *Error {
	if !operationIDPattern.MatchString(id) {
		return newError(CodeInvalidArgument, "%s %q is not a valid operation id", field, id)
	}
	return nil
}

func validateConsentRef(ref string) *Error {
	if !operationIDPattern.MatchString(ref) {
		return newError(CodeInvalidArgument, "consent_ref %q is not a safe state key", ref)
	}
	return nil
}

func validatePinID(id string) *Error {
	if !operationIDPattern.MatchString(id) {
		return newError(CodeInvalidArgument, "pin_id %q is not a safe state key", id)
	}
	return nil
}

func validateSHA256(field, value string, required bool) *Error {
	if value == "" {
		if required {
			return newError(CodeInvalidRecord, "%s must not be empty", field)
		}
		return nil
	}
	if !sha256HexPattern.MatchString(value) {
		return newError(CodeInvalidRecord, "%s must be a lowercase 64-char SHA-256 hex digest", field)
	}
	return nil
}

func validateTimestamp(field string, t time.Time) *Error {
	if t.IsZero() {
		return newError(CodeInvalidRecord, "%s must be set", field)
	}
	if _, off := t.Zone(); off != 0 {
		return newError(CodeInvalidRecord, "%s must be UTC", field)
	}
	if y := t.Year(); y < 1970 || y > 9999 {
		return newError(CodeInvalidRecord, "%s has out-of-range year %d", field, y)
	}
	return nil
}

func normalizeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func validatePersistedTimestamp(field string, t time.Time) *Error {
	if !t.IsZero() {
		if _, off := t.Zone(); off != 0 {
			return newError(CodeInvalidRecord, "%s must be UTC", field)
		}
	}
	return nil
}

func validatePersistedPinTimestamps(p Pin) *Error {
	if err := validatePersistedTimestamp("created_at", p.CreatedAt); err != nil {
		return err
	}
	if p.LeaseUntil != nil {
		if err := validatePersistedTimestamp("lease_until", *p.LeaseUntil); err != nil {
			return err
		}
	}
	if p.ReleasedAt != nil {
		if err := validatePersistedTimestamp("released_at", *p.ReleasedAt); err != nil {
			return err
		}
	}
	return nil
}

func normalizeIntentShape(in Intent) Intent {
	if in.Schema == "" {
		in.Schema = IntentSchema
	}
	if in.SchemaVersion == 0 {
		in.SchemaVersion = SchemaVersion
	}
	if !in.CreatedAt.IsZero() {
		in.CreatedAt = in.CreatedAt.UTC()
	}
	in.Targets = normalizeStrings(in.Targets)
	in.SourceProvenance = normalizeStrings(in.SourceProvenance)
	in.VerificationProvenance = normalizeStrings(in.VerificationProvenance)
	in.ExpectedBefore = normalizeStrings(in.ExpectedBefore)
	in.ExpectedAfter = normalizeStrings(in.ExpectedAfter)
	in.RefreshBaseline = normalizeStrings(in.RefreshBaseline)
	in.Warnings = normalizeStrings(in.Warnings)
	in.ManualFlags = normalizeStrings(in.ManualFlags)
	in.ApprovalRefs = normalizeStrings(in.ApprovalRefs)
	in.ConsentRefs = normalizeStrings(in.ConsentRefs)
	in.PinIDs = normalizeStrings(in.PinIDs)
	in.ActionVocabulary = normalizeStrings(in.ActionVocabulary)
	in.Postconditions = normalizeStrings(in.Postconditions)
	in.RefreshDriftRules = normalizeStrings(in.RefreshDriftRules)
	in.ManualEffectFlags = normalizeStrings(in.ManualEffectFlags)
	if len(in.Artifacts) == 0 {
		in.Artifacts = nil
	} else {
		cp := make([]ArtifactRef, len(in.Artifacts))
		copy(cp, in.Artifacts)
		in.Artifacts = cp
	}
	return in
}

func validateIntent(in Intent) *Error {
	if in.Schema != IntentSchema {
		return newError(CodeInvalidRecord, "intent schema must be %q", IntentSchema)
	}
	if in.SchemaVersion != SchemaVersion {
		return newError(CodeInvalidRecord, "intent schema_version %d unsupported", in.SchemaVersion)
	}
	if err := validateOperationID("operation_id", in.OperationID); err != nil {
		return err
	}
	if err := validateTimestamp("created_at", in.CreatedAt); err != nil {
		return err
	}
	if in.RetryOf != "" {
		if !operationIDPattern.MatchString(in.RetryOf) || in.RetryOf == in.OperationID {
			return newError(CodeInvalidRecord, "retry_of is not a valid distinct operation id")
		}
	}
	if in.ParentOperationID != "" {
		if !operationIDPattern.MatchString(in.ParentOperationID) || in.ParentOperationID == in.OperationID {
			return newError(CodeInvalidRecord, "parent_operation_id is not a valid distinct operation id")
		}
	}
	if !operationKindPatt.MatchString(in.OperationKind) {
		return newError(CodeInvalidRecord, "operation_kind %q is not a valid closed token", in.OperationKind)
	}
	for field, values := range map[string][]string{
		"targets":                 in.Targets,
		"source_provenance":       in.SourceProvenance,
		"verification_provenance": in.VerificationProvenance,
		"expected_before":         in.ExpectedBefore,
		"expected_after":          in.ExpectedAfter,
		"refresh_baseline":        in.RefreshBaseline,
		"warnings":                in.Warnings,
		"manual_flags":            in.ManualFlags,
		"approval_refs":           in.ApprovalRefs,
		"consent_refs":            in.ConsentRefs,
		"pin_ids":                 in.PinIDs,
		"action_vocabulary":       in.ActionVocabulary,
		"postconditions":          in.Postconditions,
		"refresh_drift_rules":     in.RefreshDriftRules,
		"manual_effect_flags":     in.ManualEffectFlags,
	} {
		if err := validateList(field, values, 256, 1024); err != nil {
			return err
		}
	}
	for field, value := range map[string]string{
		"plan_digest":          in.PlanDigest,
		"request_digest":       in.RequestDigest,
		"context_digest":       in.ContextDigest,
		"catalog_digest":       in.CatalogDigest,
		"snapshot_digest":      in.SnapshotDigest,
		"config_digest":        in.ConfigDigest,
		"installed_digest":     in.InstalledDigest,
		"root_identity_digest": in.RootIdentityDigest,
		"policy_fingerprint":   in.PolicyFingerprint,
		"keyring_fingerprint":  in.KeyringFingerprint,
	} {
		if err := validateSHA256(field, value, false); err != nil {
			return err
		}
	}
	for field, value := range map[string]string{
		"source_revision":         in.SourceRevision,
		"elevation_mode":          in.ElevationMode,
		"helper_protocol_version": in.HelperProtocolVersion,
		"environment_policy":      in.EnvironmentPolicy,
	} {
		if err := validateText(field, value, 256, true); err != nil {
			return err
		}
	}
	for i, a := range in.Artifacts {
		if err := validateText(fmt.Sprintf("artifacts[%d].name", i), a.Name, 256, false); err != nil {
			return err
		}
		if strings.ContainsAny(a.Name, `/\`) || a.Name == "." || a.Name == ".." {
			return newError(CodeInvalidRecord, "artifacts[%d].name must be a basename", i)
		}
		if err := validateSHA256(fmt.Sprintf("artifacts[%d].sha256", i), a.SHA256, true); err != nil {
			return err
		}
		if a.Size < 0 {
			return newError(CodeInvalidRecord, "artifacts[%d].size must be non-negative", i)
		}
	}
	return nil
}

func intentsEqual(a, b Intent, ignoreCreatedAt bool) bool {
	if ignoreCreatedAt {
		a.CreatedAt = time.Time{}
		b.CreatedAt = time.Time{}
	}
	ab, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return false
	}
	return bytes.Equal(ab, bb)
}

func normalizeEventShape(ev Event) Event {
	if ev.Schema == "" {
		ev.Schema = EventSchema
	}
	if ev.SchemaVersion == 0 {
		ev.SchemaVersion = SchemaVersion
	}
	if !ev.RecordedAt.IsZero() {
		ev.RecordedAt = ev.RecordedAt.UTC()
	}
	ev.Evidence = normalizeStrings(ev.Evidence)
	ev.ManualEffects = normalizeStrings(ev.ManualEffects)
	return ev
}

func validateEventStatic(ev Event) *Error {
	if ev.Schema != EventSchema {
		return newError(CodeInvalidRecord, "event schema must be %q", EventSchema)
	}
	if ev.SchemaVersion != SchemaVersion {
		return newError(CodeInvalidRecord, "event schema_version %d unsupported", ev.SchemaVersion)
	}
	if err := validateOperationID("operation_id", ev.OperationID); err != nil {
		return err
	}
	if ev.Seq == 0 || ev.Seq > maxEventSeq {
		return newError(CodeInvalidRecord, "event seq %d is out of range", ev.Seq)
	}
	if err := validateTimestamp("recorded_at", ev.RecordedAt); err != nil {
		return err
	}
	if !ev.Kind.valid() {
		return newError(CodeInvalidRecord, "event kind %q is not valid", ev.Kind)
	}
	if err := validateText("actor", ev.Actor, 256, true); err != nil {
		return err
	}
	if err := validateText("detail", ev.Detail, 4096, true); err != nil {
		return err
	}
	if err := validateList("evidence", ev.Evidence, 64, 1024); err != nil {
		return err
	}
	if err := validateList("manual_effects", ev.ManualEffects, 64, 512); err != nil {
		return err
	}
	if ev.Kind == EventClassified {
		if !ev.Classification.isClassification() {
			return newError(CodeInvalidRecord, "CLASSIFIED event requires a valid classification")
		}
	} else if ev.Classification != "" {
		return newError(CodeInvalidRecord, "classification is only allowed on CLASSIFIED events")
	}
	if ev.Kind == EventResolutionRecorded {
		if !ev.Resolution.valid() {
			return newError(CodeInvalidRecord, "RESOLUTION_RECORDED requires a valid resolution")
		}
		if !ev.Disposition.valid() {
			return newError(CodeInvalidRecord, "RESOLUTION_RECORDED requires a disposition")
		}
		if strings.TrimSpace(ev.Actor) == "" {
			return newError(CodeInvalidRecord, "RESOLUTION_RECORDED requires an actor")
		}
	} else if ev.Resolution != "" || ev.Disposition != "" {
		return newError(CodeInvalidRecord, "resolution/disposition are only allowed on RESOLUTION_RECORDED events")
	}
	if ev.Kind == EventChildSignaled {
		if err := validateText("signal", ev.Signal, 64, false); err != nil {
			return err
		}
	} else if ev.Signal != "" {
		return newError(CodeInvalidRecord, "signal is only allowed on CHILD_SIGNALED events")
	}
	if ev.ExitStatus != nil {
		if ev.Kind != EventChildExited {
			return newError(CodeInvalidRecord, "exit_status is only allowed on CHILD_EXITED events")
		}
		if *ev.ExitStatus < -1 || *ev.ExitStatus > 255 {
			return newError(CodeInvalidRecord, "exit_status %d is out of range", *ev.ExitStatus)
		}
	}
	if len(ev.ManualEffects) > 0 && ev.Kind != EventVerificationEvidence && ev.Kind != EventClassified {
		return newError(CodeInvalidRecord, "manual_effects are only allowed on verification/classification events")
	}
	return nil
}

func eventsEqual(a, b Event) bool {
	ab, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return false
	}
	return bytes.Equal(ab, bb)
}

func validateCheckpointStatic(cp Checkpoint) *Error {
	if cp.Schema != CheckpointSchema {
		return newError(CodeStateCorrupt, "checkpoint schema must be %q", CheckpointSchema)
	}
	if cp.SchemaVersion != SchemaVersion {
		return newError(CodeStateCorrupt, "checkpoint schema_version %d unsupported", cp.SchemaVersion)
	}
	if err := validateOperationID("operation_id", cp.OperationID); err != nil {
		return newError(CodeStateCorrupt, "checkpoint operation_id is invalid")
	}
	if cp.LastSeq > maxEventSeq {
		return newError(CodeStateCorrupt, "checkpoint last_seq is out of range")
	}
	if !cp.State.IsValid() {
		return newError(CodeStateCorrupt, "checkpoint state %q is invalid", cp.State)
	}
	if cp.Classification != "" && !cp.Classification.isClassification() {
		return newError(CodeStateCorrupt, "checkpoint classification %q is invalid", cp.Classification)
	}
	if cp.Resolution != "" && !cp.Resolution.valid() {
		return newError(CodeStateCorrupt, "checkpoint resolution %q is invalid", cp.Resolution)
	}
	if err := validateTimestamp("updated_at", cp.UpdatedAt); err != nil {
		return newError(CodeStateCorrupt, "checkpoint updated_at is invalid")
	}
	return nil
}

func checkpointEqual(a, b Checkpoint) bool {
	return a.Schema == b.Schema &&
		a.SchemaVersion == b.SchemaVersion &&
		a.OperationID == b.OperationID &&
		a.LastSeq == b.LastSeq &&
		a.State == b.State &&
		a.Classification == b.Classification &&
		a.Resolution == b.Resolution &&
		a.UpdatedAt.Equal(b.UpdatedAt)
}

func applyEvent(cp *Checkpoint, ev Event) *Error {
	invalid := func(format string, args ...any) *Error {
		e := newError(CodeInvalidTransition, format, args...)
		e.OperationID = ev.OperationID
		return e
	}
	switch ev.Kind {
	case EventPlanned, EventStaged, EventAuthorized:
		if cp.State != StatusIntent {
			return invalid("event %s is only valid in intent state (state=%s)", ev.Kind, cp.State)
		}
	case EventSubmitting:
		if cp.State != StatusIntent {
			return invalid("event SUBMITTING is only valid in intent state (state=%s)", cp.State)
		}
		cp.State = StatusSubmitting
	case EventRunningStarted, EventLaunched, EventChildExited, EventChildSignaled,
		EventChildLost, EventVerificationStarted, EventVerificationEvidence:
		if cp.State != StatusSubmitting {
			return invalid("event %s requires submitting state (state=%s)", ev.Kind, cp.State)
		}
	case EventClassified:
		if cp.State != StatusSubmitting {
			return invalid("event CLASSIFIED requires submitting state (state=%s)", cp.State)
		}
		cp.State = ev.Classification
		cp.Classification = ev.Classification
	case EventCleanupStarted, EventCleanupDone:
		switch cp.State {
		case StatusIntent, StatusSubmitting, StatusSucceededVerified, StatusNoChangeVerified,
			StatusPartial, StatusUnknownNeedsReview, StatusAcknowledged:
		default:
			return invalid("event %s is not valid in state %s", ev.Kind, cp.State)
		}
	case EventResolutionRecorded:
		switch ev.Disposition {
		case DispositionAcknowledged:
			if cp.State != StatusPartial && cp.State != StatusUnknownNeedsReview {
				return invalid("acknowledgment requires an unresolved operation (state=%s)", cp.State)
			}
			cp.State = StatusAcknowledged
		case DispositionResolved:
			if cp.State != StatusPartial && cp.State != StatusUnknownNeedsReview && cp.State != StatusAcknowledged {
				return invalid("resolution requires unresolved or acknowledged operation (state=%s)", cp.State)
			}
			cp.State = StatusResolved
		default:
			return invalid("invalid resolution disposition %q", ev.Disposition)
		}
		cp.Resolution = ev.Resolution
	default:
		return invalid("unknown event kind %q", ev.Kind)
	}
	cp.LastSeq = ev.Seq
	cp.UpdatedAt = ev.RecordedAt
	return nil
}

func deriveCheckpoint(intent Intent, events []Event) (Checkpoint, *Error) {
	cp := Checkpoint{
		Schema:        CheckpointSchema,
		SchemaVersion: SchemaVersion,
		OperationID:   intent.OperationID,
		LastSeq:       0,
		State:         StatusIntent,
		UpdatedAt:     intent.CreatedAt,
	}
	for i, ev := range events {
		if ev.Seq != uint64(i+1) {
			return Checkpoint{}, newError(CodeStateCorrupt, "event sequence mismatch at index %d", i)
		}
		if err := applyEvent(&cp, ev); err != nil {
			return Checkpoint{}, err
		}
	}
	return cp, nil
}

func normalizeConsentShape(c Consent) Consent {
	if c.Schema == "" {
		c.Schema = ConsentSchema
	}
	if !c.CreatedAt.IsZero() {
		c.CreatedAt = c.CreatedAt.UTC()
	}
	return c
}

func validateConsent(c Consent) *Error {
	if c.Schema != ConsentSchema {
		return newError(CodeInvalidRecord, "consent schema must be %q", ConsentSchema)
	}
	if err := validateConsentRef(c.ConsentRef); err != nil {
		return err
	}
	if err := validateTimestamp("created_at", c.CreatedAt); err != nil {
		return err
	}
	if err := validateText("actor", c.Actor, 256, false); err != nil {
		return err
	}
	if !c.ConsentKind.valid() {
		return newError(CodeInvalidRecord, "consent_kind %q is not valid", c.ConsentKind)
	}
	if len(c.Subject) == 0 {
		return newError(CodeInvalidRecord, "subject must be a non-empty object")
	}
	// Round-trip the subject as a JSON object to reject unsupported values and
	// ensure it encodes as an object rather than null/array.
	raw, err := json.Marshal(c.Subject)
	if err != nil {
		return wrapError(CodeInvalidRecord, err, "encode subject")
	}
	if len(raw) > maxRecordBytes/2 {
		return newError(CodeInvalidRecord, "subject is too large")
	}
	if err := validateSHA256("plan_digest", c.PlanDigest, false); err != nil {
		return err
	}
	return nil
}

func consentEqual(a, b Consent) bool {
	ab, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return false
	}
	return bytes.Equal(ab, bb)
}

func normalizePinShape(p Pin) Pin {
	if p.Schema == "" {
		p.Schema = PinSchema
	}
	if p.SchemaVersion == 0 {
		p.SchemaVersion = SchemaVersion
	}
	if !p.CreatedAt.IsZero() {
		p.CreatedAt = p.CreatedAt.UTC()
	}
	if p.LeaseUntil != nil {
		t := p.LeaseUntil.UTC()
		p.LeaseUntil = &t
	}
	if p.ReleasedAt != nil {
		t := p.ReleasedAt.UTC()
		p.ReleasedAt = &t
	}
	return p
}

func validatePin(p Pin) *Error {
	if p.Schema != PinSchema {
		return newError(CodeInvalidRecord, "pin schema must be %q", PinSchema)
	}
	if p.SchemaVersion != SchemaVersion {
		return newError(CodeInvalidRecord, "pin schema_version %d unsupported", p.SchemaVersion)
	}
	if err := validatePinID(p.PinID); err != nil {
		return err
	}
	if p.OperationID != "" {
		if !operationIDPattern.MatchString(p.OperationID) {
			return newError(CodeInvalidRecord, "operation_id %q is invalid", p.OperationID)
		}
	}
	if err := validateSHA256("artifact_digest", p.ArtifactDigest, true); err != nil {
		return err
	}
	if p.Size < 0 {
		return newError(CodeInvalidRecord, "pin size must be non-negative")
	}
	if err := validateText("purpose", p.Purpose, 256, true); err != nil {
		return err
	}
	if err := validateTimestamp("created_at", p.CreatedAt); err != nil {
		return err
	}
	if p.LeaseUntil != nil {
		if err := validateTimestamp("lease_until", *p.LeaseUntil); err != nil {
			return err
		}
		if p.LeaseUntil.Before(p.CreatedAt) {
			return newError(CodeInvalidRecord, "lease_until must not precede created_at")
		}
	}
	if p.ReleasedAt != nil {
		if err := validateTimestamp("released_at", *p.ReleasedAt); err != nil {
			return err
		}
		if p.ReleasedAt.Before(p.CreatedAt) {
			return newError(CodeInvalidRecord, "released_at must not precede created_at")
		}
	}
	return nil
}

func pinsEqual(a, b Pin) bool {
	ab, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return false
	}
	return bytes.Equal(ab, bb)
}

func validateRepairRecord(r RepairRecord) *Error {
	if r.Schema != RepairSchema {
		return newError(CodeInvalidRecord, "repair record schema must be %q", RepairSchema)
	}
	if r.SchemaVersion != SchemaVersion {
		return newError(CodeInvalidRecord, "repair record schema_version unsupported")
	}
	if !validRepairAction(r.Action) {
		return newError(CodeInvalidRecord, "repair action %q is invalid", r.Action)
	}
	if err := validateText("target", r.Target, 2048, false); err != nil {
		return err
	}
	if err := validateText("result", r.Result, 64, false); err != nil {
		return err
	}
	if err := validateTimestamp("recorded_at", r.RecordedAt); err != nil {
		return err
	}
	return nil
}

func validateQuarantineRecord(r QuarantineRecord) *Error {
	if r.Schema != QuarantineSchema {
		return newError(CodeInvalidRecord, "quarantine record schema must be %q", QuarantineSchema)
	}
	if r.SchemaVersion != SchemaVersion {
		return newError(CodeInvalidRecord, "quarantine record schema_version unsupported")
	}
	if err := validateRelativeStateTarget(r.Target); err != nil {
		return err
	}
	if err := validateSHA256("sha256", r.SHA256, true); err != nil {
		return err
	}
	if r.Size < 0 {
		return newError(CodeInvalidRecord, "quarantine size must be non-negative")
	}
	if err := validateText("reason", r.Reason, 512, false); err != nil {
		return err
	}
	if err := validateTimestamp("quarantined_at", r.QuarantinedAt); err != nil {
		return err
	}
	return nil
}

func corruptIfInvalid(e *Error) *Error {
	if e != nil && (e.Code == CodeInvalidRecord || e.Code == CodeInvalidArgument) {
		e.Code = CodeStateCorrupt
	}
	return e
}

// ---------------------------------------------------------------------------
// Operations: intent, events, checkpoint, unresolved blocking.
// ---------------------------------------------------------------------------

func (j *Journal) opsDir() string { return filepath.Join(j.v1, "ops") }

func (j *Journal) opDir(id string) string { return filepath.Join(j.opsDir(), id) }

func (j *Journal) eventPath(id string, seq uint64) string {
	return filepath.Join(j.opDir(id), "events", fmt.Sprintf("%0*d.json", eventFileWidth, seq))
}

func (j *Journal) checkpointPath(id string) string {
	return filepath.Join(j.opDir(id), "checkpoint.json")
}

func (j *Journal) intentPath(id string) string {
	return filepath.Join(j.opDir(id), "intent.json")
}

func (j *Journal) readOperationComponents(id string) (Intent, []Event, Checkpoint, *Error) {
	exists, err := lstatPrivateDir(j.opsDir())
	if err != nil {
		return Intent{}, nil, Checkpoint{}, err
	}
	if !exists {
		e := newError(CodeOperationNotFound, "operation %q not found", id)
		return Intent{}, nil, Checkpoint{}, withOperation(e, id)
	}
	opDir := j.opDir(id)
	exists, err = lstatPrivateDir(opDir)
	if err != nil {
		return Intent{}, nil, Checkpoint{}, err
	}
	if !exists {
		e := newError(CodeOperationNotFound, "operation %q not found", id)
		return Intent{}, nil, Checkpoint{}, withOperation(e, id)
	}
	intentData, found, err := readPrivateFile(filepath.Join(opDir, "intent.json"))
	if err != nil {
		return Intent{}, nil, Checkpoint{}, err
	}
	if !found {
		return Intent{}, nil, Checkpoint{}, withOperation(newError(CodeStateCorrupt, "operation %q is missing intent.json", id), id)
	}
	var intent Intent
	if decErr := decodeStrict(intentData, &intent); decErr != nil {
		return Intent{}, nil, Checkpoint{}, withOperation(wrapError(CodeStateCorrupt, decErr, "decode intent"), id)
	}
	if e := corruptIfInvalid(validatePersistedTimestamp("created_at", intent.CreatedAt)); e != nil {
		return Intent{}, nil, Checkpoint{}, withOperation(e, id)
	}
	intent = normalizeIntentShape(intent)
	if e := corruptIfInvalid(validateIntent(intent)); e != nil {
		return Intent{}, nil, Checkpoint{}, withOperation(e, id)
	}
	if intent.OperationID != id {
		return Intent{}, nil, Checkpoint{}, withOperation(newError(CodeStateCorrupt, "intent operation_id %q does not match directory %q", intent.OperationID, id), id)
	}

	eventsDir := filepath.Join(opDir, "events")
	exists, err = lstatPrivateDir(eventsDir)
	if err != nil {
		return Intent{}, nil, Checkpoint{}, err
	}
	if !exists {
		return Intent{}, nil, Checkpoint{}, withOperation(newError(CodeStateCorrupt, "operation %q is missing events directory", id), id)
	}
	entries, readErr := os.ReadDir(eventsDir)
	if readErr != nil {
		return Intent{}, nil, Checkpoint{}, withOperation(wrapError(CodeIO, readErr, "read events directory"), id)
	}
	type seqEntry struct {
		seq  uint64
		name string
	}
	var seqs []seqEntry
	for _, ent := range entries {
		name := ent.Name()
		if strings.HasPrefix(name, ".") {
			continue // ignore hidden temporary leftovers; never evidence
		}
		if ent.IsDir() {
			return Intent{}, nil, Checkpoint{}, withOperation(newError(CodeStateCorrupt, "unexpected directory in events: %q", name), id)
		}
		m := eventFileNamePatt.FindStringSubmatch(name)
		if m == nil {
			return Intent{}, nil, Checkpoint{}, withOperation(newError(CodeStateCorrupt, "unexpected event file name %q", name), id)
		}
		seq, parseErr := strconv.ParseUint(m[1], 10, 64)
		if parseErr != nil || seq == 0 {
			return Intent{}, nil, Checkpoint{}, withOperation(newError(CodeStateCorrupt, "invalid event sequence in %q", name), id)
		}
		seqs = append(seqs, seqEntry{seq: seq, name: name})
	}
	sort.Slice(seqs, func(i, k int) bool { return seqs[i].seq < seqs[k].seq })
	for i, se := range seqs {
		if se.seq != uint64(i+1) {
			return Intent{}, nil, Checkpoint{}, withOperation(newError(CodeStateCorrupt, "event sequence gap or duplicate at %q (want seq %d)", se.name, i+1), id)
		}
	}
	events := make([]Event, 0, len(seqs))
	for _, se := range seqs {
		data, found, err := readPrivateFile(filepath.Join(eventsDir, se.name))
		if err != nil {
			return Intent{}, nil, Checkpoint{}, err
		}
		if !found {
			return Intent{}, nil, Checkpoint{}, withOperation(newError(CodeStateCorrupt, "event file %q disappeared", se.name), id)
		}
		var ev Event
		if decErr := decodeStrict(data, &ev); decErr != nil {
			return Intent{}, nil, Checkpoint{}, withOperation(wrapError(CodeStateCorrupt, decErr, "decode event %q", se.name), id)
		}
		if e := corruptIfInvalid(validatePersistedTimestamp("recorded_at", ev.RecordedAt)); e != nil {
			return Intent{}, nil, Checkpoint{}, withOperation(e, id)
		}
		ev = normalizeEventShape(ev)
		if e := corruptIfInvalid(validateEventStatic(ev)); e != nil {
			return Intent{}, nil, Checkpoint{}, withOperation(e, id)
		}
		if ev.OperationID != id {
			return Intent{}, nil, Checkpoint{}, withOperation(newError(CodeStateCorrupt, "event %q operation_id %q does not match %q", se.name, ev.OperationID, id), id)
		}
		if ev.Seq != se.seq {
			return Intent{}, nil, Checkpoint{}, withOperation(newError(CodeStateCorrupt, "event %q seq %d does not match filename", se.name, ev.Seq), id)
		}
		events = append(events, ev)
	}
	cp, derr := deriveCheckpoint(intent, events)
	if derr != nil {
		if derr.Code == CodeInvalidTransition {
			derr.Code = CodeStateCorrupt
		}
		return Intent{}, nil, Checkpoint{}, withOperation(derr, id)
	}
	return intent, events, cp, nil
}

func (j *Journal) readCheckpoint(id string) (*Checkpoint, bool, *Error) {
	data, found, err := readPrivateFile(j.checkpointPath(id))
	if err != nil {
		return nil, false, err
	}
	if !found {
		return nil, false, nil
	}
	var cp Checkpoint
	if decErr := decodeStrict(data, &cp); decErr != nil {
		return nil, true, withOperation(wrapError(CodeStateCorrupt, decErr, "decode checkpoint"), id)
	}
	if e := validateCheckpointStatic(cp); e != nil {
		return nil, true, withOperation(e, id)
	}
	return &cp, true, nil
}

func (j *Journal) loadOperationUnlocked(id string) (*Operation, *Error) {
	intent, events, expected, err := j.readOperationComponents(id)
	if err != nil {
		return nil, err
	}
	cp, found, err := j.readCheckpoint(id)
	if err != nil {
		return nil, withOperation(err, id)
	}
	if !found {
		return nil, withOperation(newError(CodeCheckpointStale, "operation %q is missing checkpoint.json", id), id)
	}
	if !checkpointEqual(*cp, expected) {
		return nil, withOperation(newError(CodeCheckpointStale, "operation %q checkpoint does not match event log", id), id)
	}
	if cp.OperationID != id {
		return nil, withOperation(newError(CodeStateCorrupt, "checkpoint operation_id %q does not match directory %q", cp.OperationID, id), id)
	}
	return &Operation{Intent: intent, Events: events, Checkpoint: *cp}, nil
}

// LoadOperation loads, validates, and replays an operation. Missing, stale, or
// corrupt checkpoints fail closed; use RebuildCheckpoint to repair a derived
// checkpoint from valid events.
func (j *Journal) LoadOperation(operationID string) (*Operation, error) {
	if err := validateOperationID("operation_id", operationID); err != nil {
		return nil, err
	}
	op, err := j.loadOperationUnlocked(operationID)
	if err != nil {
		return nil, err
	}
	return op, nil
}

// CreateOperation creates a durable write-ahead intent and initial checkpoint.
// Replaying the same operation ID with an identical intent is idempotent and
// returns the existing operation; a conflicting intent fails closed.
func (j *Journal) CreateOperation(intent Intent) (*Operation, error) {
	createdProvided := !intent.CreatedAt.IsZero()
	if err := validateOperationID("operation_id", intent.OperationID); err != nil {
		return nil, err
	}
	intent = normalizeIntentShape(intent)
	if !createdProvided {
		intent.CreatedAt = j.nowUTC()
	}
	if err := validateIntent(intent); err != nil {
		return nil, err
	}
	var result *Operation
	err := j.withLock(func() error {
		if err := ensurePrivateDir(j.opsDir(), true); err != nil {
			return err
		}
		opDir := j.opDir(intent.OperationID)
		exists, err := lstatPrivateDir(opDir)
		if err != nil {
			return err
		}
		if exists {
			op, lerr := j.loadOperationUnlocked(intent.OperationID)
			if lerr != nil {
				return lerr
			}
			if intentsEqual(intent, op.Intent, !createdProvided) {
				result = op
				return nil
			}
			return withOperation(newError(CodeConflict, "operation %q already exists with different intent", intent.OperationID), intent.OperationID)
		}
		if err := ensurePrivateDir(opDir, true); err != nil {
			return err
		}
		success := false
		defer func() {
			if !success {
				_ = os.Remove(filepath.Join(opDir, "checkpoint.json"))
				_ = os.Remove(filepath.Join(opDir, "intent.json"))
				_ = os.Remove(filepath.Join(opDir, "events"))
				_ = os.Remove(opDir)
			}
		}()
		if err := ensurePrivateDir(filepath.Join(opDir, "events"), true); err != nil {
			return err
		}
		if err := writeJSONAtomic(filepath.Join(opDir, "intent.json"), intent, true, j.hooks); err != nil {
			return withOperation(err, intent.OperationID)
		}
		cp, derr := deriveCheckpoint(intent, nil)
		if derr != nil {
			return derr
		}
		if err := writeJSONAtomic(filepath.Join(opDir, "checkpoint.json"), cp, true, j.hooks); err != nil {
			return withOperation(err, intent.OperationID)
		}
		success = true
		result = &Operation{Intent: intent, Events: []Event{}, Checkpoint: cp}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// AppendEvent compares-and-sets an event at ev.Seq. Appending the exact same
// event at an already-written sequence is idempotent; conflicting content at
// the same sequence fails closed; sequences beyond last_seq+1 are rejected.
// The event record is made durable before the derived checkpoint is replaced.
func (j *Journal) AppendEvent(operationID string, ev Event) (*Event, error) {
	if err := validateOperationID("operation_id", operationID); err != nil {
		return nil, err
	}
	if ev.OperationID == "" {
		ev.OperationID = operationID
	}
	if ev.OperationID != operationID {
		return nil, newError(CodeInvalidArgument, "event operation_id %q does not match argument %q", ev.OperationID, operationID)
	}
	if ev.Seq == 0 {
		return nil, newError(CodeInvalidArgument, "event seq must be >= 1")
	}
	if ev.Seq > maxEventSeq {
		return nil, newError(CodeInvalidArgument, "event seq out of range")
	}
	ev = normalizeEventShape(ev)
	var result Event
	err := j.withLock(func() error {
		op, lerr := j.loadOperationUnlocked(operationID)
		if lerr != nil {
			return lerr
		}
		last := op.Checkpoint.LastSeq
		if ev.Seq <= last {
			existing := op.Events[ev.Seq-1]
			if ev.RecordedAt.IsZero() {
				ev.RecordedAt = existing.RecordedAt
			}
			if ev.RecordedAt.IsZero() {
				return newError(CodeInvalidRecord, "recorded_at must be set")
			}
			if err := validateEventStatic(ev); err != nil {
				return err
			}
			if eventsEqual(existing, ev) {
				result = existing
				return nil
			}
			return withOperation(newError(CodeConflict, "conflicting event at seq %d", ev.Seq), operationID)
		}
		if ev.Seq > last+1 {
			return withOperation(newError(CodeSequenceGap, "event seq %d leaves a gap after %d", ev.Seq, last), operationID)
		}
		if ev.RecordedAt.IsZero() {
			ev.RecordedAt = j.nowUTC()
		}
		ev.RecordedAt = ev.RecordedAt.UTC()
		if err := validateEventStatic(ev); err != nil {
			return err
		}
		nextCP := op.Checkpoint
		if err := applyEvent(&nextCP, ev); err != nil {
			return err
		}
		nextCP.Schema = CheckpointSchema
		nextCP.SchemaVersion = SchemaVersion
		nextCP.OperationID = operationID
		if err := writeJSONAtomic(j.eventPath(operationID, ev.Seq), ev, true, j.hooks); err != nil {
			return withOperation(err, operationID)
		}
		if err := writeJSONAtomic(j.checkpointPath(operationID), nextCP, false, j.hooks); err != nil {
			return withOperation(err, operationID)
		}
		result = ev
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func lastResolutionEvent(events []Event) *Event {
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].Kind == EventResolutionRecorded {
			return &events[i]
		}
	}
	return nil
}

func sameStringSlice(a, b []string) bool {
	a = normalizeStrings(a)
	b = normalizeStrings(b)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (j *Journal) recordResolution(operationID string, resolution Resolution, actor string, evidence []string, disposition Disposition) (*Operation, error) {
	if err := validateOperationID("operation_id", operationID); err != nil {
		return nil, err
	}
	if !resolution.valid() {
		return nil, newError(CodeInvalidArgument, "resolution %q is not valid", resolution)
	}
	if err := validateText("actor", actor, 256, false); err != nil {
		err.Code = CodeInvalidArgument
		return nil, err
	}
	evidence = normalizeStrings(evidence)
	if err := validateList("evidence", evidence, 64, 1024); err != nil {
		err.Code = CodeInvalidArgument
		return nil, err
	}
	var updated *Operation
	err := j.withLock(func() error {
		op, lerr := j.loadOperationUnlocked(operationID)
		if lerr != nil {
			return lerr
		}
		state := op.Checkpoint.State
		if state == StatusAcknowledged || state == StatusResolved {
			last := lastResolutionEvent(op.Events)
			if last != nil && last.Resolution == resolution && last.Actor == actor &&
				last.Disposition == disposition && sameStringSlice(last.Evidence, evidence) {
				updated = op
				return nil
			}
			if !(state == StatusAcknowledged && disposition == DispositionResolved) {
				return withOperation(newError(CodeInvalidTransition, "operation %q is already %s", operationID, state), operationID)
			}
		} else if !state.IsUnresolved() {
			return withOperation(newError(CodeInvalidTransition, "operation %q in state %s cannot be acknowledged/resolved", operationID, state), operationID)
		}
		ev := Event{
			Schema:        EventSchema,
			SchemaVersion: SchemaVersion,
			OperationID:   operationID,
			Seq:           op.Checkpoint.LastSeq + 1,
			Kind:          EventResolutionRecorded,
			RecordedAt:    j.nowUTC(),
			Actor:         actor,
			Evidence:      evidence,
			Resolution:    resolution,
			Disposition:   disposition,
		}
		if err := validateEventStatic(ev); err != nil {
			return err
		}
		nextCP := op.Checkpoint
		if err := applyEvent(&nextCP, ev); err != nil {
			return err
		}
		nextCP.Schema = CheckpointSchema
		nextCP.SchemaVersion = SchemaVersion
		nextCP.OperationID = operationID
		if err := writeJSONAtomic(j.eventPath(operationID, ev.Seq), ev, true, j.hooks); err != nil {
			return withOperation(err, operationID)
		}
		if err := writeJSONAtomic(j.checkpointPath(operationID), nextCP, false, j.hooks); err != nil {
			return withOperation(err, operationID)
		}
		nextEvents := make([]Event, len(op.Events)+1)
		copy(nextEvents, op.Events)
		nextEvents[len(op.Events)] = ev
		updated = &Operation{Intent: op.Intent, Events: nextEvents, Checkpoint: nextCP}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// AcknowledgeOperation appends an explicit RESOLUTION_RECORDED acknowledgment
// for an unresolved operation without rewriting or purging prior events. The
// operation becomes non-blocking in the acknowledged state.
func (j *Journal) AcknowledgeOperation(operationID string, resolution Resolution, actor string, evidence []string) (*Operation, error) {
	return j.recordResolution(operationID, resolution, actor, evidence, DispositionAcknowledged)
}

// ResolveOperation appends an explicit RESOLUTION_RECORDED final resolution for
// an unresolved or acknowledged operation without rewriting prior events.
func (j *Journal) ResolveOperation(operationID string, resolution Resolution, actor string, evidence []string) (*Operation, error) {
	return j.recordResolution(operationID, resolution, actor, evidence, DispositionResolved)
}

// UnresolvedOperations returns PARTIAL and UNKNOWN_NEEDS_REVIEW operations
// sorted by operation id. Corrupt, gapped, or stale journals fail closed.
func (j *Journal) UnresolvedOperations() ([]UnresolvedOperation, error) {
	exists, err := lstatPrivateDir(j.opsDir())
	if err != nil {
		return nil, err
	}
	if !exists {
		return []UnresolvedOperation{}, nil
	}
	entries, readErr := os.ReadDir(j.opsDir())
	if readErr != nil {
		return nil, wrapError(CodeIO, readErr, "read operations directory")
	}
	var out []UnresolvedOperation
	for _, ent := range entries {
		name := ent.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if ent.Type()&os.ModeSymlink != 0 {
			return nil, withPath(newError(CodeUnsafeState, "operation entry %q is a symlink", name), filepath.Join(j.opsDir(), name))
		}
		if !ent.IsDir() {
			return nil, newError(CodeStateCorrupt, "unexpected non-directory entry in operations: %q", name)
		}
		if !operationIDPattern.MatchString(name) {
			return nil, newError(CodeStateCorrupt, "invalid operation directory name %q", name)
		}
		op, lerr := j.loadOperationUnlocked(name)
		if lerr != nil {
			return nil, lerr
		}
		if !op.Checkpoint.State.IsUnresolved() {
			continue
		}
		out = append(out, UnresolvedOperation{
			OperationID:    name,
			State:          op.Checkpoint.State,
			Classification: op.Checkpoint.Classification,
			LastSeq:        op.Checkpoint.LastSeq,
			JournalPath:    filepath.ToSlash(filepath.Join("ops", name)),
			UpdatedAt:      op.Checkpoint.UpdatedAt,
		})
	}
	sort.Slice(out, func(i, k int) bool { return out[i].OperationID < out[k].OperationID })
	if out == nil {
		out = []UnresolvedOperation{}
	}
	return out, nil
}

// CheckMutationAllowed fails with state.unresolved_operation while any
// operation remains PARTIAL or UNKNOWN_NEEDS_REVIEW. It also fails closed on
// corrupt/stale journal state.
func (j *Journal) CheckMutationAllowed() error {
	unresolved, err := j.UnresolvedOperations()
	if err != nil {
		return err
	}
	if len(unresolved) == 0 {
		return nil
	}
	ids := make([]string, len(unresolved))
	for i, op := range unresolved {
		ids[i] = op.OperationID
	}
	sort.Strings(ids)
	e := newError(CodeUnresolvedOperation, "unresolved operations require explicit acknowledgment/resolution: %s", strings.Join(ids, ", "))
	e.OperationIDs = ids
	if len(ids) > 0 {
		e.OperationID = ids[0]
	}
	return e
}

// ---------------------------------------------------------------------------
// Consent records.
// ---------------------------------------------------------------------------

func (j *Journal) consentsDir() string { return filepath.Join(j.v1, "consents") }

func (j *Journal) consentPath(ref string) string {
	return filepath.Join(j.consentsDir(), ref+".json")
}

// SaveConsent creates a durable pscku.consent.v1 record under
// <root>/v1/consents/<consent-ref>.json. Identical replay is idempotent;
// differing content for an existing ref fails closed. Consent records are
// never deleted by this package.
func (j *Journal) SaveConsent(consent Consent) (*Consent, error) {
	createdProvided := !consent.CreatedAt.IsZero()
	if err := validateConsentRef(consent.ConsentRef); err != nil {
		return nil, err
	}
	consent = normalizeConsentShape(consent)
	if !createdProvided {
		consent.CreatedAt = j.nowUTC()
	}
	if err := validateConsent(consent); err != nil {
		return nil, err
	}
	var result Consent
	err := j.withLock(func() error {
		if err := ensurePrivateDir(j.consentsDir(), true); err != nil {
			return err
		}
		path := j.consentPath(consent.ConsentRef)
		data, found, rerr := readPrivateFile(path)
		if rerr != nil {
			return rerr
		}
		if found {
			var existing Consent
			if decErr := decodeStrict(data, &existing); decErr != nil {
				return wrapError(CodeStateCorrupt, decErr, "decode consent %q", consent.ConsentRef)
			}
			if e := corruptIfInvalid(validatePersistedTimestamp("created_at", existing.CreatedAt)); e != nil {
				return e
			}
			existing = normalizeConsentShape(existing)
			if e := corruptIfInvalid(validateConsent(existing)); e != nil {
				return e
			}
			if existing.ConsentRef != consent.ConsentRef {
				return newError(CodeStateCorrupt, "consent_ref %q does not match file name", existing.ConsentRef)
			}
			if !createdProvided {
				consent.CreatedAt = existing.CreatedAt
			}
			if consentEqual(consent, existing) {
				result = existing
				return nil
			}
			return newError(CodeConflict, "consent %q already exists with different content", consent.ConsentRef)
		}
		if err := writeJSONAtomic(path, consent, true, j.hooks); err != nil {
			return err
		}
		result = consent
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

// LoadConsent reads and validates one durable consent record.
func (j *Journal) LoadConsent(ref string) (*Consent, error) {
	if err := validateConsentRef(ref); err != nil {
		return nil, err
	}
	data, found, err := readPrivateFile(j.consentPath(ref))
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, newError(CodeConsentNotFound, "consent %q not found", ref)
	}
	var c Consent
	if decErr := decodeStrict(data, &c); decErr != nil {
		return nil, wrapError(CodeStateCorrupt, decErr, "decode consent %q", ref)
	}
	if e := corruptIfInvalid(validatePersistedTimestamp("created_at", c.CreatedAt)); e != nil {
		return nil, e
	}
	c = normalizeConsentShape(c)
	if e := corruptIfInvalid(validateConsent(c)); e != nil {
		return nil, e
	}
	if c.ConsentRef != ref {
		return nil, newError(CodeStateCorrupt, "consent_ref %q does not match file name %q", c.ConsentRef, ref)
	}
	return &c, nil
}

// ListConsents returns all durable consents sorted by consent_ref.
func (j *Journal) ListConsents() ([]Consent, error) {
	exists, err := lstatPrivateDir(j.consentsDir())
	if err != nil {
		return nil, err
	}
	if !exists {
		return []Consent{}, nil
	}
	entries, readErr := os.ReadDir(j.consentsDir())
	if readErr != nil {
		return nil, wrapError(CodeIO, readErr, "read consents directory")
	}
	var refs []string
	for _, ent := range entries {
		name := ent.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if ent.IsDir() || !strings.HasSuffix(name, ".json") {
			return nil, newError(CodeStateCorrupt, "unexpected entry in consents directory: %q", name)
		}
		ref := strings.TrimSuffix(name, ".json")
		if !operationIDPattern.MatchString(ref) {
			return nil, newError(CodeStateCorrupt, "invalid consent file name %q", name)
		}
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	out := make([]Consent, 0, len(refs))
	for _, ref := range refs {
		c, lerr := j.LoadConsent(ref)
		if lerr != nil {
			return nil, lerr
		}
		out = append(out, *c)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Pins/leases.
// ---------------------------------------------------------------------------

func (j *Journal) pinsDir() string { return filepath.Join(j.v1, "pins") }

func (j *Journal) pinPath(pinID string) string {
	return filepath.Join(j.pinsDir(), pinID+".json")
}

// CreatePin durably creates a pscku-owned pin/lease record. Identical replay
// is idempotent; differing content for an existing pin fails closed.
func (j *Journal) CreatePin(pin Pin) (*Pin, error) {
	createdProvided := !pin.CreatedAt.IsZero()
	if err := validatePinID(pin.PinID); err != nil {
		return nil, err
	}
	pin = normalizePinShape(pin)
	if !createdProvided {
		pin.CreatedAt = j.nowUTC()
	}
	if err := validatePin(pin); err != nil {
		return nil, err
	}
	var result Pin
	err := j.withLock(func() error {
		if err := ensurePrivateDir(j.pinsDir(), true); err != nil {
			return err
		}
		path := j.pinPath(pin.PinID)
		data, found, rerr := readPrivateFile(path)
		if rerr != nil {
			return rerr
		}
		if found {
			var existing Pin
			if decErr := decodeStrict(data, &existing); decErr != nil {
				return wrapError(CodeStateCorrupt, decErr, "decode pin %q", pin.PinID)
			}
			if e := corruptIfInvalid(validatePersistedPinTimestamps(existing)); e != nil {
				return e
			}
			existing = normalizePinShape(existing)
			if e := corruptIfInvalid(validatePin(existing)); e != nil {
				return e
			}
			if existing.PinID != pin.PinID {
				return newError(CodeStateCorrupt, "pin_id %q does not match file name", existing.PinID)
			}
			if !createdProvided {
				pin.CreatedAt = existing.CreatedAt
			}
			if pinsEqual(pin, existing) {
				result = existing
				return nil
			}
			return newError(CodeConflict, "pin %q already exists with different content", pin.PinID)
		}
		if err := writeJSONAtomic(path, pin, true, j.hooks); err != nil {
			return err
		}
		result = pin
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

// LoadPin reads and validates one pin record.
func (j *Journal) LoadPin(pinID string) (*Pin, error) {
	if err := validatePinID(pinID); err != nil {
		return nil, err
	}
	data, found, err := readPrivateFile(j.pinPath(pinID))
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, newError(CodePinNotFound, "pin %q not found", pinID)
	}
	var p Pin
	if decErr := decodeStrict(data, &p); decErr != nil {
		return nil, wrapError(CodeStateCorrupt, decErr, "decode pin %q", pinID)
	}
	if e := corruptIfInvalid(validatePersistedPinTimestamps(p)); e != nil {
		return nil, e
	}
	p = normalizePinShape(p)
	if e := corruptIfInvalid(validatePin(p)); e != nil {
		return nil, e
	}
	if p.PinID != pinID {
		return nil, newError(CodeStateCorrupt, "pin_id %q does not match file name %q", p.PinID, pinID)
	}
	return &p, nil
}

// ListPins returns all pins sorted by pin_id.
func (j *Journal) ListPins() ([]Pin, error) {
	exists, err := lstatPrivateDir(j.pinsDir())
	if err != nil {
		return nil, err
	}
	if !exists {
		return []Pin{}, nil
	}
	entries, readErr := os.ReadDir(j.pinsDir())
	if readErr != nil {
		return nil, wrapError(CodeIO, readErr, "read pins directory")
	}
	var ids []string
	for _, ent := range entries {
		name := ent.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if ent.IsDir() || !strings.HasSuffix(name, ".json") {
			return nil, newError(CodeStateCorrupt, "unexpected entry in pins directory: %q", name)
		}
		id := strings.TrimSuffix(name, ".json")
		if !operationIDPattern.MatchString(id) {
			return nil, newError(CodeStateCorrupt, "invalid pin file name %q", name)
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]Pin, 0, len(ids))
	for _, id := range ids {
		p, lerr := j.LoadPin(id)
		if lerr != nil {
			return nil, lerr
		}
		out = append(out, *p)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Repair records and idempotent pscku-owned recovery actions.
// ---------------------------------------------------------------------------

func (j *Journal) repairsDir() string { return filepath.Join(j.v1, "repairs") }

func (j *Journal) quarantineDir() string { return filepath.Join(j.v1, "quarantine") }

func repairRecordID(action, target string) string {
	sum := sha256.Sum256([]byte(action + "\x00" + target))
	return hex.EncodeToString(sum[:])
}

func (j *Journal) repairRecordPath(action, target string) string {
	return filepath.Join(j.repairsDir(), repairRecordID(action, target)+".json")
}

// recordRepairLocked updates a deterministic repair audit record under
// <root>/v1/repairs. Caller holds the durable state lock.
func (j *Journal) recordRepairLocked(action, target, result string, at time.Time) error {
	if err := ensurePrivateDir(j.repairsDir(), true); err != nil {
		return err
	}
	rec := RepairRecord{
		Schema:        RepairSchema,
		SchemaVersion: SchemaVersion,
		Action:        action,
		Target:        target,
		Result:        result,
		RecordedAt:    at.UTC(),
	}
	if err := validateRepairRecord(rec); err != nil {
		return err
	}
	path := j.repairRecordPath(action, target)
	data, found, rerr := readPrivateFile(path)
	if rerr != nil {
		return rerr
	}
	if found {
		var existing RepairRecord
		if decErr := decodeStrict(data, &existing); decErr != nil {
			return wrapError(CodeStateCorrupt, decErr, "decode repair record")
		}
		if e := corruptIfInvalid(validateRepairRecord(existing)); e != nil {
			return e
		}
		if existing.Action != action || existing.Target != target {
			return newError(CodeStateCorrupt, "repair record identity mismatch")
		}
	}
	if err := writeJSONAtomic(path, rec, false, j.hooks); err != nil {
		return err
	}
	return nil
}

// LoadRepairRecord reads the deterministic repair audit record for an
// action/target pair.
func (j *Journal) LoadRepairRecord(action, target string) (*RepairRecord, error) {
	if !validRepairAction(action) {
		return nil, newError(CodeInvalidArgument, "repair action %q is invalid", action)
	}
	if err := validateText("target", target, 2048, false); err != nil {
		return nil, err
	}
	data, found, err := readPrivateFile(j.repairRecordPath(action, target))
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, newError(CodeOperationNotFound, "repair record not found")
	}
	var rec RepairRecord
	if decErr := decodeStrict(data, &rec); decErr != nil {
		return nil, wrapError(CodeStateCorrupt, decErr, "decode repair record")
	}
	if e := corruptIfInvalid(validateRepairRecord(rec)); e != nil {
		return nil, e
	}
	if rec.Action != action || rec.Target != target {
		return nil, newError(CodeStateCorrupt, "repair record identity mismatch")
	}
	return &rec, nil
}

// RebuildCheckpoint rebuilds a missing, stale, or corrupt derived
// checkpoint.json from a valid contiguous immutable event log. Events are
// never modified. Rebuilding an up-to-date checkpoint is a no-op.
func (j *Journal) RebuildCheckpoint(operationID string) (RepairOutcome, error) {
	if err := validateOperationID("operation_id", operationID); err != nil {
		return RepairOutcome{}, err
	}
	outcome := RepairOutcome{Action: RepairActionCheckpointRebuild, Target: operationID, Result: "ok"}
	err := j.withLock(func() error {
		intent, events, expected, cerr := j.readOperationComponents(operationID)
		if cerr != nil {
			return cerr
		}
		if expected.OperationID != intent.OperationID || expected.LastSeq != uint64(len(events)) {
			return newError(CodeStateCorrupt, "derived checkpoint mismatch")
		}
		cp, found, rerr := j.readCheckpoint(operationID)
		if rerr != nil && rerr.Code != CodeStateCorrupt {
			return rerr
		}
		if found && rerr == nil && cp != nil && checkpointEqual(*cp, expected) {
			return j.recordRepairLocked(outcome.Action, outcome.Target, outcome.Result, j.nowUTC())
		}
		if werr := writeJSONAtomic(j.checkpointPath(operationID), expected, false, j.hooks); werr != nil {
			return withOperation(werr, operationID)
		}
		return j.recordRepairLocked(outcome.Action, outcome.Target, outcome.Result, j.nowUTC())
	})
	if err != nil {
		return RepairOutcome{}, err
	}
	return outcome, nil
}

func validateRelativeStateTarget(target string) *Error {
	if target == "" {
		return newError(CodeInvalidArgument, "quarantine target must not be empty")
	}
	if len(target) > 2048 {
		return newError(CodeInvalidArgument, "quarantine target is too long")
	}
	if !utf8.ValidString(target) || strings.ContainsRune(target, '\x00') {
		return newError(CodeInvalidArgument, "quarantine target is invalid")
	}
	for _, r := range target {
		if r < 0x20 || r == 0x7f {
			return newError(CodeInvalidArgument, "quarantine target contains a control character")
		}
	}
	if strings.Contains(target, `\`) {
		return newError(CodeInvalidArgument, "quarantine target must not contain backslashes")
	}
	if filepath.IsAbs(target) || filepath.Clean(target) != target {
		return newError(CodeInvalidArgument, "quarantine target must be a clean relative state path")
	}
	parts := strings.Split(target, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return newError(CodeInvalidArgument, "quarantine target contains an unsafe path component")
		}
	}
	if parts[0] == "locks" || parts[0] == "quarantine" {
		return newError(CodeInvalidArgument, "quarantine target must not be in %s", parts[0])
	}
	return nil
}

func fileSHA256(path string) (string, int64, *Error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return "", 0, withPath(newError(CodeUnsafeState, "refusing symlink"), path)
		}
		return "", 0, withPath(wrapError(CodeIO, err, "open file"), path)
	}
	defer f.Close()
	info, statErr := f.Stat()
	if statErr != nil {
		return "", 0, withPath(wrapError(CodeIO, statErr, "stat file"), path)
	}
	if e := validatePrivateFileInfo(path, info); e != nil {
		return "", 0, e
	}
	h := sha256.New()
	n, copyErr := io.Copy(h, f)
	if copyErr != nil {
		return "", 0, withPath(wrapError(CodeIO, copyErr, "hash file"), path)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func (j *Journal) validateStateRelativeTarget(target string) (string, *Error) {
	if err := validateRelativeStateTarget(target); err != nil {
		return "", err
	}
	if err := ensurePrivateDir(j.v1, false); err != nil {
		return "", err
	}
	parts := strings.Split(target, "/")
	cur := j.v1
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		info, lerr := os.Lstat(cur)
		if errors.Is(lerr, os.ErrNotExist) {
			return cur, withPath(newError(CodeRepairTargetNotFound, "quarantine target does not exist"), target)
		}
		if lerr != nil {
			return "", withPath(wrapError(CodeIO, lerr, "inspect quarantine target"), cur)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", withPath(newError(CodeUnsafeState, "quarantine target traverses a symlink"), cur)
		}
		if i < len(parts)-1 {
			if e := validatePrivateDirInfo(cur, info); e != nil {
				return "", e
			}
		} else {
			if !info.Mode().IsRegular() {
				return "", withPath(newError(CodeUnsafeState, "quarantine target is not a regular file"), cur)
			}
			if e := validatePrivateFileInfo(cur, info); e != nil {
				return "", e
			}
		}
	}
	return cur, nil
}

// Quarantine moves a specific corrupt pscku-owned state/journal file into
// <root>/v1/quarantine with a bounded reason record, without rewriting or
// resetting history. target is a clean path relative to <root>/v1 and cannot
// escape the state root or touch locks/quarantine. Repeating the same request
// after the source was moved is idempotent.
func (j *Journal) Quarantine(target, reason string) (RepairOutcome, error) {
	if err := validateRelativeStateTarget(target); err != nil {
		return RepairOutcome{}, err
	}
	if err := validateText("reason", reason, 512, false); err != nil {
		err.Code = CodeInvalidArgument
		return RepairOutcome{}, err
	}
	outcome := RepairOutcome{Action: RepairActionQuarantine, Target: target, Result: "ok"}
	err := j.withLock(func() error {
		if err := ensurePrivateDir(j.v1, false); err != nil {
			return err
		}
		sourcePath := filepath.Join(j.v1, filepath.FromSlash(target))
		_, statErr := os.Lstat(sourcePath)
		targetHash := sha256.Sum256([]byte(target))
		qDir := filepath.Join(j.quarantineDir(), hex.EncodeToString(targetHash[:]))
		recordPath := filepath.Join(qDir, "record.json")
		payloadPath := filepath.Join(qDir, "payload")

		if errors.Is(statErr, os.ErrNotExist) {
			// Idempotent replay: source already quarantined must have a valid
			// matching record and payload.
			recData, recFound, rerr := readPrivateFile(recordPath)
			if rerr != nil {
				return rerr
			}
			if !recFound {
				return withPath(newError(CodeRepairTargetNotFound, "quarantine target does not exist"), target)
			}
			var rec QuarantineRecord
			if decErr := decodeStrict(recData, &rec); decErr != nil {
				return wrapError(CodeStateCorrupt, decErr, "decode quarantine record")
			}
			if e := corruptIfInvalid(validateQuarantineRecord(rec)); e != nil {
				return e
			}
			if rec.Target != target {
				return newError(CodeStateCorrupt, "quarantine record target mismatch")
			}
			if _, pfound, perr := readPrivateFile(payloadPath); perr != nil {
				return perr
			} else if !pfound {
				return newError(CodeStateCorrupt, "quarantined payload is missing")
			}
			return j.recordRepairLocked(outcome.Action, outcome.Target, outcome.Result, j.nowUTC())
		}
		if statErr != nil {
			return withPath(wrapError(CodeIO, statErr, "inspect quarantine target"), sourcePath)
		}
		if _, verr := j.validateStateRelativeTarget(target); verr != nil {
			return verr
		}
		info, statErr := os.Lstat(sourcePath)
		if statErr != nil {
			return withPath(wrapError(CodeIO, statErr, "inspect quarantine target"), sourcePath)
		}
		if e := validatePrivateFileInfo(sourcePath, info); e != nil {
			return e
		}
		digest, size, herr := fileSHA256(sourcePath)
		if herr != nil {
			return herr
		}
		if qExists, qerr := lstatPrivateDir(qDir); qerr != nil {
			return qerr
		} else if qExists {
			// Existing destination without a usable record must fail closed.
			if recData, pfound, perr := readPrivateFile(recordPath); perr != nil {
				return perr
			} else if pfound && len(recData) > 0 {
				return withPath(newError(CodeConflict, "quarantine destination already exists for target"), target)
			}
			return withPath(newError(CodeStateCorrupt, "quarantine destination exists without record"), target)
		}
		if err := ensurePrivateDir(j.quarantineDir(), true); err != nil {
			return err
		}
		if err := ensurePrivateDir(qDir, true); err != nil {
			return err
		}
		rec := QuarantineRecord{
			Schema:        QuarantineSchema,
			SchemaVersion: SchemaVersion,
			Target:        target,
			SHA256:        digest,
			Size:          size,
			Reason:        reason,
			QuarantinedAt: j.nowUTC(),
		}
		if err := validateQuarantineRecord(rec); err != nil {
			_ = os.Remove(qDir)
			return err
		}
		h := j.hooks.normalized()
		if err := h.rename(sourcePath, payloadPath); err != nil {
			_ = os.Remove(payloadPath)
			_ = os.Remove(qDir)
			return withPath(wrapError(CodeIO, err, "move target to quarantine"), target)
		}
		if err := writeJSONAtomic(recordPath, rec, true, j.hooks); err != nil {
			// Best-effort rollback keeps the original file visible if the
			// reason record cannot be made durable.
			_ = h.rename(payloadPath, sourcePath)
			_ = os.Remove(recordPath)
			_ = os.Remove(payloadPath)
			_ = os.Remove(qDir)
			return err
		}
		if err := syncDirPath(filepath.Dir(sourcePath), h); err != nil {
			return err
		}
		if err := syncDirPath(qDir, h); err != nil {
			return err
		}
		return j.recordRepairLocked(outcome.Action, outcome.Target, outcome.Result, j.nowUTC())
	})
	if err != nil {
		return RepairOutcome{}, err
	}
	return outcome, nil
}

func (j *Journal) pinReleaseCandidate(pin *Pin, now time.Time) (bool, *Error) {
	if pin.ReleasedAt != nil {
		return false, nil
	}
	if pin.OperationID == "" {
		if pin.LeaseUntil != nil && !now.Before(*pin.LeaseUntil) {
			return true, nil
		}
		return false, nil
	}
	op, err := j.loadOperationUnlocked(pin.OperationID)
	if err != nil {
		if IsCode(err, CodeOperationNotFound) {
			if pin.LeaseUntil != nil && !now.Before(*pin.LeaseUntil) {
				return true, nil
			}
			// Safe extra pin: cannot prove no active child references it.
			return false, nil
		}
		// Corrupt/stale journal state fails closed.
		return false, err
	}
	switch op.Checkpoint.State {
	case StatusPartial, StatusUnknownNeedsReview, StatusIntent, StatusSubmitting:
		// Unresolved operations or possible active children protect the pin.
		return false, nil
	case StatusSucceededVerified, StatusNoChangeVerified, StatusAcknowledged, StatusResolved:
		return true, nil
	default:
		return false, newError(CodeStateCorrupt, "unknown operation state %q", op.Checkpoint.State)
	}
}

// ReleasePins releases stale pscku-owned pins/leases by updating their durable
// record with released_at (records are retained). Pins referenced by
// unresolved or in-flight operations, or not proven stale, are preserved.
// ReleasePins is idempotent; already released pins are skipped.
func (j *Journal) ReleasePins() ([]RepairOutcome, error) {
	var outcomes []RepairOutcome
	err := j.withLock(func() error {
		exists, err := lstatPrivateDir(j.pinsDir())
		if err != nil {
			return err
		}
		if !exists {
			outcomes = []RepairOutcome{}
			return nil
		}
		entries, readErr := os.ReadDir(j.pinsDir())
		if readErr != nil {
			return wrapError(CodeIO, readErr, "read pins directory")
		}
		var ids []string
		for _, ent := range entries {
			name := ent.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			if ent.IsDir() || !strings.HasSuffix(name, ".json") {
				return newError(CodeStateCorrupt, "unexpected entry in pins directory: %q", name)
			}
			id := strings.TrimSuffix(name, ".json")
			if !operationIDPattern.MatchString(id) {
				return newError(CodeStateCorrupt, "invalid pin file name %q", name)
			}
			ids = append(ids, id)
		}
		sort.Strings(ids)
		now := j.nowUTC()
		var toRelease []Pin
		for _, id := range ids {
			p, lerr := j.LoadPin(id)
			if lerr != nil {
				return lerr
			}
			stale, cerr := j.pinReleaseCandidate(p, now)
			if cerr != nil {
				return cerr
			}
			if stale {
				toRelease = append(toRelease, *p)
			}
		}
		outcomes = make([]RepairOutcome, 0, len(toRelease))
		for _, p := range toRelease {
			releasedAt := now
			p.ReleasedAt = &releasedAt
			if verr := validatePin(p); verr != nil {
				return verr
			}
			if werr := writeJSONAtomic(j.pinPath(p.PinID), p, false, j.hooks); werr != nil {
				return werr
			}
			outcome := RepairOutcome{Action: RepairActionReleasePins, Target: p.PinID, Result: "ok"}
			if rerr := j.recordRepairLocked(outcome.Action, outcome.Target, outcome.Result, now); rerr != nil {
				return rerr
			}
			outcomes = append(outcomes, outcome)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return outcomes, nil
}
