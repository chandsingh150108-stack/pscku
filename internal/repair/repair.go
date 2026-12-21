// Package repair implements pscku-owned recovery operations for the v1 CLI
// contract (Section 3.10) and security-model STATE-10.
//
// Every action is explicit, idempotent, confirmation-gated, and restricted to
// pscku-owned state and disposable cache paths under caller-supplied private
// roots. The package never invokes pacman, never elevates, and never traverses
// or mutates pacman databases, caches, locks (db.lck), keyrings, or package
// files. Only known pscku subdirectories are examined; symlinks are never
// followed and unexpected types are quarantined rather than removed.
//
// State root layout (typically $XDG_STATE_HOME/pscku/v1):
//
//	ops/<operation-id>/intent.json
//	ops/<operation-id>/events/<zero-padded-seq>.json   (immutable numbered events)
//	ops/<operation-id>/checkpoint.json                 (derived; rebuildable)
//	pins/<name>.json, leases/<name>.json               (durable pins/leases)
//	locks/state.lock                                   (persistent flock file)
//	quarantine/<id>/{reason.json,item}                 (preserved corrupt files)
//	consents/, approvals/, sources/, keyrings/         (never touched)
//
// Cache root layout (typically $XDG_CACHE_HOME/pscku/v1):
//
//	.lock                                              (exclusive maintenance flock)
//	tmp/                                               (transient leftovers)
//	workspaces/                                        (transient workspaces)
//	blobs/sha256/<2-hex>/<62-hex>                      (canonical immutable blobs)
//	entries/**/*.json                                  (entry metadata)
//	quarantine/<id>/{reason.json,item}                 (preserved corrupt entries)
//	usage.json                                         (recomputed derived usage)
//	git/, locks/, and unknown top-level entries        (not bulk-maintained here)
//
// Ordinary cache read/verify quarantine is intentionally not performed here;
// only the explicit CacheMaintenance action performs bulk maintenance under the
// exclusive cache lock.
package repair

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"pscku/internal/cacheentry"
	"pscku/internal/externalsource"
)

// Schema identifiers used by pscku-owned repair state records.
const (
	IntentSchema           = "pscku.operation.intent.v1"
	EventSchema            = "pscku.operation.event.v1"
	CheckpointSchema       = "pscku.operation.checkpoint.v1"
	QuarantineReasonSchema = "pscku.quarantine.reason.v1"
	PinSchema              = "pscku.pin.v1"
	LeaseSchema            = "pscku.lease.v1"
	CacheEntrySchema       = "pscku.cache.entry.v1"
	CacheUsageSchema       = "pscku.cache.usage.v1"
)

// Action names in Result.Repaired, matching CLI contract Section 3.10.
const (
	ActionCheckpointRebuild    = "checkpoint_rebuild"
	ActionQuarantine           = "quarantine"
	ActionReleasePins          = "release_pins"
	ActionCacheMaintenance     = "cache_maintenance"
	ActionAcknowledgeOperation = "acknowledge_operation"
)

// Resolution values accepted by --acknowledge-operation/--resolution.
const (
	ResolutionNoChangeVerified        = "no-change-verified"
	ResolutionPartialAccepted         = "partial-accepted"
	ResolutionAdministratorWillRepair = "administrator-will-repair"
)

// Typed exit/code constants aligned with the CLI error families.
const (
	CodeUsageInvalidArgument        = "usage.invalid_argument"
	CodeUsageMissingArgument        = "usage.missing_argument"
	CodeConsentRequired             = "consent.required"
	CodeCancelled                   = "cancelled"
	CodeOperationNotFound           = "state.operation_not_found"
	CodeStateCorrupt                = "state.corrupt"
	CodeIOError                     = "io.error"
	CodeEnvironmentLockBusy         = "environment.lock_busy"
	CodeEnvironmentPermission       = "environment.permission"
	CodeEnvironmentStateUnavailable = "environment.state_unavailable"
)

// Default bounds for bounded scans and cleanup.
const (
	DefaultMaxEntries     = 100000
	DefaultMaxDepth       = 32
	DefaultMaxRecordBytes = 1 << 20
)

// Error is a typed structured repair error with a stable CLI code and exit
// status. Callers can extract it with errors.As.
type Error struct {
	Code     string
	Message  string
	ExitCode int
	Err      error
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Err != nil && e.Message != "" {
		return fmt.Sprintf("repair: %s: %s: %v", e.Code, e.Message, e.Err)
	}
	if e.Message != "" {
		return fmt.Sprintf("repair: %s: %s", e.Code, e.Message)
	}
	if e.Err != nil {
		return fmt.Sprintf("repair: %s: %v", e.Code, e.Err)
	}
	return fmt.Sprintf("repair: %s", e.Code)
}

func (e *Error) Unwrap() error { return e.Err }

func newError(code, message string, exit int, cause error) *Error {
	return &Error{Code: code, Message: message, ExitCode: exit, Err: cause}
}

func errUsageInvalid(msg string, cause error) *Error {
	return newError(CodeUsageInvalidArgument, msg, 2, cause)
}

func errUsageMissing(msg string) *Error {
	return newError(CodeUsageMissingArgument, msg, 2, nil)
}

func errConsentRequired(msg string, cause error) *Error {
	return newError(CodeConsentRequired, msg, 5, cause)
}

func errCancelled(msg string, cause error) *Error {
	return newError(CodeCancelled, msg, 5, cause)
}

func errOperationNotFound(id string) *Error {
	return newError(CodeOperationNotFound, fmt.Sprintf("operation %q was not found", id), 4, nil)
}

func errStateCorrupt(msg string, cause error) *Error {
	return newError(CodeStateCorrupt, msg, 1, cause)
}

func errIO(msg string, cause error) *Error {
	return newError(CodeIOError, msg, 1, cause)
}

func errLockBusy(msg string, cause error) *Error {
	return newError(CodeEnvironmentLockBusy, msg, 3, cause)
}

func errEnvironmentPermission(msg string, cause error) *Error {
	return newError(CodeEnvironmentPermission, msg, 3, cause)
}

func errEnvironmentUnavailable(msg string, cause error) *Error {
	return newError(CodeEnvironmentStateUnavailable, msg, 3, cause)
}

// IsCode reports whether err (or any wrapped error) is a *Error with code.
func IsCode(err error, code string) bool {
	var re *Error
	return errors.As(err, &re) && re.Code == code
}

// ErrNonInteractive may be returned by a Confirmer to signal that no
// interactive terminal/input is available. It maps to consent.required.
var ErrNonInteractive = errors.New("repair: confirmation requires an interactive terminal")

// ErrCancelled may be returned by a Confirmer when the operator declines.
// It maps to cancelled.
var ErrCancelled = errors.New("repair: confirmation cancelled")

// Confirmer is the injected interactive confirmation policy. Implementations
// are responsible for requiring a real TTY, defaulting to no, and accepting
// only an explicit affirmative answer. The library never creates its own
// terminal prompt.
type Confirmer interface {
	Confirm(ctx context.Context, prompt string) (bool, error)
}

// ConfirmerFunc adapts a function to Confirmer.
type ConfirmerFunc func(ctx context.Context, prompt string) (bool, error)

// Confirm implements Confirmer.
func (f ConfirmerFunc) Confirm(ctx context.Context, prompt string) (bool, error) {
	return f(ctx, prompt)
}

// Options selects repair actions and their ownership roots. At least one action
// flag (or AcknowledgeOperation) is required.
//
// StateRoot is required for all actions and should point to the private
// pscku durable-state root (<XDG_STATE_HOME>/pscku/v1). CacheRoot is required
// when CacheMaintenance is set and should point to the private disposable cache
// root (<XDG_CACHE_HOME>/pscku/v1). Roots are never auto-created; a missing
// root is treated as containing no pscku-owned items.
type Options struct {
	StateRoot string
	CacheRoot string

	Checkpoint           bool
	Quarantine           bool
	ReleasePins          bool
	CacheMaintenance     bool
	AcknowledgeOperation string
	Resolution           string

	// CheckOnly performs validation and planning without locks, confirmation,
	// or mutations. Result.Planned holds the would-be actions.
	CheckOnly bool

	// Confirm is the injected interactive confirmation policy for real runs.
	// nil is treated as non-interactive and fails with consent.required before
	// state/cache is read.
	Confirm Confirmer

	// OnExecutionStart is called once after confirmation accepts and before
	// execution begins. Nil is ignored.
	OnExecutionStart func()

	// OnExecutionFinish is called exactly once after execution has started,
	// with nil on success or the final returned repair error, after inner
	// lock/cleanup defers have finalized. Nil is ignored.
	OnExecutionFinish func(err error)

	// LockTimeout bounds lock acquisition. Zero fails fast (nonblocking).
	LockTimeout time.Duration

	// Bounds for scans/cleanup. Zero values select the Default* constants.
	MaxEntries     int
	MaxDepth       int
	MaxRecordBytes int64

	// OrphanGrace preserves unreferenced valid blobs younger than this duration.
	// Zero removes unreferenced orphans immediately under the exclusive lock.
	OrphanGrace time.Duration

	// Now supplies time for deterministic tests; nil uses time.Now.
	Now func() time.Time

	// Actor identifies the operator recorded in acknowledgment events.
	// Empty defaults to "uid:<effective-uid>".
	Actor string
}

// ActionRecord is one repaired or planned action result.
type ActionRecord struct {
	Action string `json:"action"`
	Target string `json:"target"`
	Result string `json:"result"`
}

// CacheUsage describes recomputed usage from real regular cache files.
type CacheUsage struct {
	Schema     string `json:"schema"`
	ComputedAt string `json:"computed_at"`
	Files      int64  `json:"files"`
	Bytes      int64  `json:"bytes"`
}

// Result matches the CLI success data shape. CheckOnly, Planned, and CacheUsage
// are library-only fields excluded from JSON so marshaled success data stays
// exactly {"repaired": [...], "acknowledged_operations": [...]}.
type Result struct {
	Repaired               []ActionRecord `json:"repaired"`
	AcknowledgedOperations []string       `json:"acknowledged_operations"`

	CheckOnly  bool           `json:"-"`
	Planned    []ActionRecord `json:"-"`
	CacheUsage *CacheUsage    `json:"-"`
}

func (r *Result) addRepaired(action, target string) {
	r.Repaired = append(r.Repaired, ActionRecord{Action: action, Target: target, Result: "ok"})
}

// Intent is the immutable operation intent record at ops/<id>/intent.json.
type Intent struct {
	Schema      string `json:"schema"`
	OperationID string `json:"operation_id"`
	CreatedAt   string `json:"created_at,omitempty"`
	Operation   string `json:"operation,omitempty"`
	PlanDigest  string `json:"plan_digest,omitempty"`
}

// Event is one immutable numbered operation event.
type Event struct {
	Schema         string   `json:"schema"`
	OperationID    string   `json:"operation_id"`
	Seq            int64    `json:"seq"`
	At             string   `json:"at"`
	Kind           string   `json:"kind"`
	Phase          string   `json:"phase,omitempty"`
	Classification string   `json:"classification,omitempty"`
	Resolution     string   `json:"resolution,omitempty"`
	Actor          string   `json:"actor,omitempty"`
	Evidence       string   `json:"evidence,omitempty"`
	Artifacts      []string `json:"artifacts,omitempty"`
	Workspace      string   `json:"workspace,omitempty"`
}

// Checkpoint is the derived summary of the event log. It is a cache/index and
// is never authoritative over immutable events.
type Checkpoint struct {
	Schema         string `json:"schema"`
	OperationID    string `json:"operation_id"`
	LastSeq        int64  `json:"last_seq"`
	Phase          string `json:"phase,omitempty"`
	Classification string `json:"classification,omitempty"`
	Unresolved     bool   `json:"unresolved"`
	Resolution     string `json:"resolution,omitempty"`
}

// QuarantineReason is the bounded reason record stored alongside a quarantined
// file/directory/symlink.
type QuarantineReason struct {
	Schema        string `json:"schema"`
	OriginalPath  string `json:"original_path"`
	Reason        string `json:"reason"`
	Detail        string `json:"detail,omitempty"`
	Size          int64  `json:"size,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	QuarantinedAt string `json:"quarantined_at"`
}

// Pin describes a durable pin or lease protecting cached bytes/workspaces.
type Pin struct {
	Schema      string `json:"schema"`
	ID          string `json:"id,omitempty"`
	Digest      string `json:"digest,omitempty"`
	OperationID string `json:"operation_id,omitempty"`
	PID         int    `json:"pid,omitempty"`
	Target      string `json:"target,omitempty"`
	Workspace   string `json:"workspace,omitempty"`
	CreatedAt   string `json:"created_at,omitempty"`
	ExpiresAt   string `json:"expires_at,omitempty"`
}

// CacheEntry is pscku cache entry metadata under entries/.
type CacheEntry struct {
	Schema    string `json:"schema"`
	Key       string `json:"key"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	CreatedAt string `json:"created_at,omitempty"`
}

// ValidateOperationID checks the documented operation-id grammar:
// ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$.
func ValidateOperationID(id string) error {
	if len(id) == 0 || len(id) > 128 {
		return fmt.Errorf("operation id must be 1..128 ASCII bytes")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i > 0 && (c == '.' || c == '_' || c == '-') {
			ok = true
		}
		if !ok {
			return fmt.Errorf("operation id contains illegal character %q", c)
		}
	}
	return nil
}

// ValidateResolution checks the closed resolution enum.
func ValidateResolution(r string) error {
	switch r {
	case ResolutionNoChangeVerified, ResolutionPartialAccepted, ResolutionAdministratorWillRepair:
		return nil
	default:
		return fmt.Errorf("invalid resolution %q", r)
	}
}

func validateResolution(r string) error { return ValidateResolution(r) }

// Run executes the explicitly selected repair actions.
func Run(ctx context.Context, opts Options) (result *Result, finalErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, errCancelled("repair cancelled before start", err)
	}

	cfg, err := normalizeOptions(opts)
	if err != nil {
		return nil, err
	}

	hasStateAction := cfg.Checkpoint || cfg.Quarantine || cfg.ReleasePins || cfg.AcknowledgeOperation != ""
	if !hasStateAction && !cfg.CacheMaintenance {
		return nil, errUsageMissing("at least one repair action flag is required")
	}
	if cfg.AcknowledgeOperation != "" {
		if err := ValidateOperationID(cfg.AcknowledgeOperation); err != nil {
			return nil, errUsageInvalid("invalid operation id: "+err.Error(), err)
		}
		if cfg.Resolution == "" {
			return nil, errUsageMissing("--acknowledge-operation requires --resolution")
		}
		if err := validateResolution(cfg.Resolution); err != nil {
			return nil, errUsageInvalid(err.Error(), err)
		}
	} else if cfg.Resolution != "" {
		return nil, errUsageInvalid("--resolution requires --acknowledge-operation", nil)
	}
	if cfg.StateRoot == "" {
		return nil, errEnvironmentUnavailable("state root is not configured", nil)
	}
	if err := validateRootPathSyntax(cfg.StateRoot); err != nil {
		return nil, err
	}
	if cfg.CacheMaintenance {
		if cfg.CacheRoot == "" {
			return nil, errEnvironmentUnavailable("cache root is not configured", nil)
		}
		if err := validateRootPathSyntax(cfg.CacheRoot); err != nil {
			return nil, err
		}
		if rootsOverlap(cfg.StateRoot, cfg.CacheRoot) {
			return nil, errUsageInvalid("state and cache roots must be distinct and not nested", nil)
		}
	}

	result = &Result{
		Repaired:               []ActionRecord{},
		AcknowledgedOperations: []string{},
		CheckOnly:              cfg.CheckOnly,
	}
	if cfg.CheckOnly {
		result.Planned = []ActionRecord{}
	}

	// Noninteractive policy fails closed before reading/mutating state.
	if !cfg.CheckOnly && cfg.Confirm == nil {
		return nil, errConsentRequired("interactive confirmation policy is unavailable", nil)
	}

	// Build a read-only preview so the confirmation prompt describes the
	// planned owned actions. Validation errors fail closed before confirmation.
	var preview []ActionRecord
	if hasStateAction {
		planned, err := previewStateActions(ctx, cfg)
		if err != nil {
			return nil, err
		}
		preview = append(preview, planned...)
	}
	if cfg.CacheMaintenance {
		planned, usage, err := previewCacheMaintenance(ctx, cfg)
		if err != nil {
			return nil, err
		}
		preview = append(preview, planned...)
		if cfg.CheckOnly {
			result.CacheUsage = usage
		}
	}

	if cfg.CheckOnly {
		result.Planned = append(result.Planned, preview...)
		return result, nil
	}

	if err := askConfirmation(ctx, cfg.Confirm, preview); err != nil {
		return nil, err
	}

	// Execution is now authorized. Invoke the start hook once before any
	// state/cache action, then register an outer finalizer so the finish hook
	// observes the final returned error after all inner closure/lock/cleanup
	// defers have completed.
	if cfg.OnExecutionStart != nil {
		cfg.OnExecutionStart()
	}
	if cfg.OnExecutionFinish != nil {
		defer func() {
			cfg.OnExecutionFinish(finalErr)
		}()
	}

	// Execute state actions under the short exclusive state lock, revalidating
	// state after acquiring it. Run inside a closure so the deferred unlock and
	// close complete before any separate cache-maintenance lock section starts.
	if hasStateAction {
		if err := func() error {
			stateRoot, exists, err := openPrivateRoot(cfg.StateRoot)
			if err != nil {
				return err
			}
			if exists {
				defer stateRoot.close()
				unlock, err := acquireRootLock(ctx, stateRoot, "locks", "state.lock", cfg.LockTimeout)
				if err != nil {
					return err
				}
				defer unlock()
			} else if cfg.AcknowledgeOperation != "" {
				return errOperationNotFound(cfg.AcknowledgeOperation)
			}

			if cfg.Checkpoint {
				recs, err := applyCheckpoint(ctx, stateRoot, exists, cfg)
				if err != nil {
					return err
				}
				result.Repaired = append(result.Repaired, recs...)
			}
			if cfg.Quarantine {
				recs, err := applyQuarantine(ctx, stateRoot, exists, cfg)
				if err != nil {
					return err
				}
				result.Repaired = append(result.Repaired, recs...)
			}
			if cfg.ReleasePins {
				recs, err := applyReleasePins(ctx, stateRoot, exists, cfg)
				if err != nil {
					return err
				}
				result.Repaired = append(result.Repaired, recs...)
			}
			if cfg.AcknowledgeOperation != "" {
				recs, acknowledged, err := applyAcknowledge(ctx, stateRoot, exists, cfg)
				if err != nil {
					return err
				}
				result.Repaired = append(result.Repaired, recs...)
				if acknowledged {
					result.AcknowledgedOperations = append(result.AcknowledgedOperations, cfg.AcknowledgeOperation)
				}
			}
			return nil
		}(); err != nil {
			return nil, err
		}
	}

	// Cache maintenance is a separate exclusive bulk action: acquire the
	// exclusive cache-maintenance lock first, briefly take the state lock to
	// snapshot references, release state, then clean under the cache lock.
	if cfg.CacheMaintenance {
		recs, usage, err := executeCacheMaintenance(ctx, cfg)
		if err != nil {
			return nil, err
		}
		result.Repaired = append(result.Repaired, recs...)
		result.CacheUsage = usage
	}

	if result.Repaired == nil {
		result.Repaired = []ActionRecord{}
	}
	if result.AcknowledgedOperations == nil {
		result.AcknowledgedOperations = []string{}
	}
	return result, nil
}

func normalizeOptions(o Options) (Options, error) {
	if o.MaxEntries <= 0 {
		o.MaxEntries = DefaultMaxEntries
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = DefaultMaxDepth
	}
	if o.MaxRecordBytes <= 0 {
		o.MaxRecordBytes = DefaultMaxRecordBytes
	}
	if o.OrphanGrace < 0 {
		return o, errUsageInvalid("orphan grace must not be negative", nil)
	}
	if o.LockTimeout < 0 {
		return o, errUsageInvalid("lock timeout must not be negative", nil)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Actor == "" {
		o.Actor = "uid:" + strconv.Itoa(os.Geteuid())
	}
	if len(o.Actor) > 128 || containsControl(o.Actor) {
		return o, errUsageInvalid("actor must be bounded printable text", nil)
	}
	if o.StateRoot != "" {
		o.StateRoot = filepath.Clean(o.StateRoot)
	}
	if o.CacheRoot != "" {
		o.CacheRoot = filepath.Clean(o.CacheRoot)
	}
	return o, nil
}

func validateRootPathSyntax(p string) error {
	if p == "" {
		return errEnvironmentUnavailable("root path is empty", nil)
	}
	if strings.IndexByte(p, 0) >= 0 {
		return errUsageInvalid("root path contains NUL", nil)
	}
	if !filepath.IsAbs(p) {
		return errEnvironmentUnavailable("root path must be absolute", nil)
	}
	return nil
}

func rootsOverlap(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if ca == cb {
		return true
	}
	return pathWithin(ca, cb) || pathWithin(cb, ca)
}

func pathWithin(child, parent string) bool {
	if parent == string(filepath.Separator) {
		return true
	}
	return strings.HasPrefix(child, parent+string(filepath.Separator))
}

func askConfirmation(ctx context.Context, confirmer Confirmer, planned []ActionRecord) error {
	if err := ctx.Err(); err != nil {
		return errCancelled("repair cancelled before confirmation", err)
	}
	if confirmer == nil {
		return errConsentRequired("interactive confirmation policy is unavailable", nil)
	}
	var b strings.Builder
	b.WriteString("pscku repair will perform only pscku-owned actions and never touches pacman DB, cache, db.lck, keyring, or package files.\n")
	if len(planned) == 0 {
		b.WriteString("No pscku-owned changes are currently needed.\n")
	} else {
		const maxShown = 32
		for i, r := range planned {
			if i >= maxShown {
				fmt.Fprintf(&b, "- ... and %d more action(s)\n", len(planned)-maxShown)
				break
			}
			fmt.Fprintf(&b, "- %s %s\n", r.Action, r.Target)
		}
	}
	b.WriteString("Confirm (default no; type y/yes only to proceed)?")
	ok, err := confirmer.Confirm(ctx, b.String())
	if err != nil {
		switch {
		case errors.Is(err, ErrNonInteractive), errors.Is(err, io.EOF):
			return errConsentRequired("interactive confirmation is required", err)
		case errors.Is(err, ErrCancelled), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			return errCancelled("repair cancelled by confirmation policy", err)
		default:
			return errConsentRequired("confirmation failed closed", err)
		}
	}
	if !ok {
		return errCancelled("repair declined by operator", nil)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Low-level private filesystem helpers (fd-relative, no symlink traversal)
// ---------------------------------------------------------------------------

// Linux O_PATH constant (not exported by syscall). Used only to fstat entries
// without following symlinks or opening devices/FIFOs for I/O.
const oPath = 0x200000

type fsDir struct {
	file *os.File
	path string
}

func (d *fsDir) fd() int { return int(d.file.Fd()) }

func (d *fsDir) close() error {
	if d == nil || d.file == nil {
		return nil
	}
	err := d.file.Close()
	d.file = nil
	return err
}

type fileMeta struct {
	info    os.FileInfo
	mode    os.FileMode
	perm    os.FileMode
	size    int64
	uid     uint32
	nlink   uint64
	dev     uint64
	ino     uint64
	modTime time.Time
}

func (m fileMeta) regular() bool { return m.mode.IsRegular() }
func (m fileMeta) dir() bool     { return m.mode.IsDir() }
func (m fileMeta) symlink() bool { return m.mode&os.ModeSymlink != 0 }

func makeMeta(info os.FileInfo) (fileMeta, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileMeta{}, errors.New("unsupported file stat")
	}
	return fileMeta{
		info:    info,
		mode:    info.Mode(),
		perm:    info.Mode().Perm(),
		size:    info.Size(),
		uid:     st.Uid,
		nlink:   uint64(st.Nlink),
		dev:     uint64(st.Dev),
		ino:     uint64(st.Ino),
		modTime: info.ModTime(),
	}, nil
}

func validateName(name string) error {
	if name == "" || name == "." || name == ".." {
		return errors.New("invalid empty or dot path component")
	}
	if strings.IndexByte(name, 0) >= 0 || strings.IndexByte(name, '/') >= 0 {
		return fmt.Errorf("invalid path component %q", name)
	}
	return nil
}

func checkDirMeta(path string, m fileMeta) error {
	if m.symlink() {
		return errEnvironmentPermission(fmt.Sprintf("directory %q is a symlink", path), nil)
	}
	if !m.dir() {
		return errEnvironmentPermission(fmt.Sprintf("path %q is not a directory", path), nil)
	}
	if m.uid != uint32(os.Geteuid()) {
		return errEnvironmentPermission(fmt.Sprintf("directory %q is owned by uid %d, want %d", path, m.uid, os.Geteuid()), nil)
	}
	if m.perm != 0o700 || m.mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errEnvironmentPermission(fmt.Sprintf("directory %q has mode %04o, want exactly 0700", path, m.perm), nil)
	}
	return nil
}

func checkFileMeta(path string, m fileMeta) error {
	if m.symlink() {
		return errEnvironmentPermission(fmt.Sprintf("file %q is a symlink", path), nil)
	}
	if !m.regular() {
		return errEnvironmentPermission(fmt.Sprintf("path %q is not a regular file", path), nil)
	}
	if m.perm&0o022 != 0 {
		return errEnvironmentPermission(fmt.Sprintf("file %q has group/world write permissions (%04o)", path, m.perm), nil)
	}
	if m.uid != uint32(os.Geteuid()) {
		return errEnvironmentPermission(fmt.Sprintf("file %q is owned by uid %d, want %d", path, m.uid, os.Geteuid()), nil)
	}
	return nil
}

func openPrivateRoot(path string) (*fsDir, bool, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, false, nil
		}
		return nil, false, errEnvironmentPermission(fmt.Sprintf("cannot open private root %q: %v", path, err), err)
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, false, errIO(fmt.Sprintf("stat root %q", path), err)
	}
	m, err := makeMeta(info)
	if err != nil {
		f.Close()
		return nil, false, errEnvironmentPermission(fmt.Sprintf("inspect root %q: %v", path, err), err)
	}
	if err := checkDirMeta(path, m); err != nil {
		f.Close()
		return nil, false, err
	}
	return &fsDir{file: f, path: path}, true, nil
}

func lstatEntry(dir *fsDir, name string) (fileMeta, error) {
	if err := validateName(name); err != nil {
		return fileMeta{}, errEnvironmentPermission(fmt.Sprintf("invalid entry name %q", name), err)
	}
	fd, err := syscall.Openat(dir.fd(), name, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fileMeta{}, &os.PathError{Op: "openat", Path: filepath.Join(dir.path, name), Err: err}
	}
	f := os.NewFile(uintptr(fd), name)
	info, statErr := f.Stat()
	_ = f.Close()
	if statErr != nil {
		return fileMeta{}, &os.PathError{Op: "fstat", Path: filepath.Join(dir.path, name), Err: statErr}
	}
	m, metaErr := makeMeta(info)
	if metaErr != nil {
		return fileMeta{}, &os.PathError{Op: "fstat", Path: filepath.Join(dir.path, name), Err: metaErr}
	}
	return m, nil
}

func (d *fsDir) openChildDir(name string, create bool) (*fsDir, error) {
	if err := validateName(name); err != nil {
		return nil, errEnvironmentPermission(fmt.Sprintf("invalid directory component %q", name), err)
	}
	flags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	fd, err := syscall.Openat(d.fd(), name, flags, 0)
	created := false
	if err != nil && errors.Is(err, syscall.ENOENT) && create {
		mkErr := syscall.Mkdirat(d.fd(), name, 0o700)
		if mkErr == nil {
			created = true
		} else if !errors.Is(mkErr, syscall.EEXIST) {
			return nil, errIO(fmt.Sprintf("create directory %q", filepath.Join(d.path, name)), mkErr)
		}
		fd, err = syscall.Openat(d.fd(), name, flags, 0)
	}
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, &os.PathError{Op: "openat", Path: filepath.Join(d.path, name), Err: err}
		}
		return nil, errEnvironmentPermission(fmt.Sprintf("cannot open directory %q: %v", filepath.Join(d.path, name), err), err)
	}
	childPath := filepath.Join(d.path, name)
	f := os.NewFile(uintptr(fd), childPath)
	info, statErr := f.Stat()
	if statErr != nil {
		f.Close()
		return nil, errIO(fmt.Sprintf("stat directory %q", childPath), statErr)
	}
	m, metaErr := makeMeta(info)
	if metaErr != nil {
		f.Close()
		return nil, errEnvironmentPermission(fmt.Sprintf("inspect directory %q: %v", childPath, metaErr), metaErr)
	}
	if created {
		if chErr := f.Chmod(0o700); chErr != nil {
			f.Close()
			return nil, errIO(fmt.Sprintf("chmod directory %q", childPath), chErr)
		}
		info, statErr = f.Stat()
		if statErr != nil {
			f.Close()
			return nil, errIO(fmt.Sprintf("stat directory %q", childPath), statErr)
		}
		m, metaErr = makeMeta(info)
		if metaErr != nil {
			f.Close()
			return nil, errEnvironmentPermission(fmt.Sprintf("inspect directory %q: %v", childPath, metaErr), metaErr)
		}
	}
	if err := checkDirMeta(childPath, m); err != nil {
		f.Close()
		return nil, err
	}
	return &fsDir{file: f, path: childPath}, nil
}

// listNamesSorted reads at most maxNames directory entries in bounded batches
// via Readdirnames, then sorts the bounded set deterministically. Callers pass
// the remaining scan-entry budget plus one probe entry so an oversized
// directory stops at the limit instead of accumulating every name.
func (d *fsDir) listNamesSorted(ctx context.Context, maxNames int) ([]string, error) {
	if maxNames < 1 {
		maxNames = 1
	}
	capHint := maxNames
	if capHint > 256 {
		capHint = 256
	}
	names := make([]string, 0, capHint)
	const batchMax = 256
	for len(names) < maxNames {
		if err := ctx.Err(); err != nil {
			return nil, errCancelled("repair cancelled during scan", err)
		}
		batch := maxNames - len(names)
		if batch > batchMax {
			batch = batchMax
		}
		chunk, err := d.file.Readdirnames(batch)
		if len(chunk) > 0 {
			names = append(names, chunk...)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errIO(fmt.Sprintf("list directory %q", d.path), err)
		}
		if len(chunk) == 0 {
			break
		}
	}
	sort.Strings(names)
	return names, nil
}

func (d *fsDir) openRegularRead(name string) (*os.File, fileMeta, error) {
	if err := validateName(name); err != nil {
		return nil, fileMeta{}, errEnvironmentPermission(fmt.Sprintf("invalid file name %q", name), err)
	}
	fd, err := syscall.Openat(d.fd(), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fileMeta{}, errEnvironmentPermission(fmt.Sprintf("refusing symlink %q", filepath.Join(d.path, name)), err)
		}
		return nil, fileMeta{}, &os.PathError{Op: "openat", Path: filepath.Join(d.path, name), Err: err}
	}
	f := os.NewFile(uintptr(fd), filepath.Join(d.path, name))
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fileMeta{}, errIO(fmt.Sprintf("stat file %q", filepath.Join(d.path, name)), err)
	}
	m, err := makeMeta(info)
	if err != nil {
		f.Close()
		return nil, fileMeta{}, errEnvironmentPermission(fmt.Sprintf("inspect file %q: %v", filepath.Join(d.path, name), err), err)
	}
	if err := checkFileMeta(filepath.Join(d.path, name), m); err != nil {
		f.Close()
		return nil, fileMeta{}, err
	}
	return f, m, nil
}

var (
	errSymlink        = errors.New("symlink")
	errUnexpectedType = errors.New("unexpected file type")
	errOversized      = errors.New("record exceeds size bound")
)

func readRegularBounded(dir *fsDir, name string, max int64) ([]byte, fileMeta, error) {
	m, err := lstatEntry(dir, name)
	if err != nil {
		return nil, fileMeta{}, err
	}
	if m.symlink() {
		return nil, m, errSymlink
	}
	if !m.regular() {
		return nil, m, errUnexpectedType
	}
	if err := checkFileMeta(filepath.Join(dir.path, name), m); err != nil {
		return nil, m, err
	}
	if max > 0 && m.size > max {
		return nil, m, errOversized
	}
	f, fm, err := dir.openRegularRead(name)
	if err != nil {
		return nil, fileMeta{}, err
	}
	defer f.Close()
	if max > 0 && fm.size > max {
		return nil, fm, errOversized
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, fm, errIO(fmt.Sprintf("read file %q", filepath.Join(dir.path, name)), err)
	}
	if max > 0 && int64(len(data)) > max {
		return nil, fm, errOversized
	}
	return data, fm, nil
}

func writeFileAtomic(dir *fsDir, name string, data []byte, overwrite bool) error {
	if err := validateName(name); err != nil {
		return errUsageInvalid("invalid output name", err)
	}
	if !overwrite {
		if _, err := lstatEntry(dir, name); err == nil {
			return errStateCorrupt(fmt.Sprintf("refusing to overwrite existing record %q", name), nil)
		} else if !errors.Is(err, os.ErrNotExist) {
			return errIO(fmt.Sprintf("inspect output %q", filepath.Join(dir.path, name)), err)
		}
	} else {
		if m, err := lstatEntry(dir, name); err == nil {
			if m.symlink() || !m.regular() {
				return errEnvironmentPermission(fmt.Sprintf("refusing to replace unsafe path %q", filepath.Join(dir.path, name)), nil)
			}
			if err := checkFileMeta(filepath.Join(dir.path, name), m); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return errIO(fmt.Sprintf("inspect output %q", filepath.Join(dir.path, name)), err)
		}
	}

	var tmpName string
	var tmpFile *os.File
	for i := 0; i < 32; i++ {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			return errIO("generate temp name", err)
		}
		tmpName = ".tmp-" + hex.EncodeToString(b)
		fd, err := syscall.Openat(dir.fd(), tmpName, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
		if err != nil {
			if errors.Is(err, syscall.EEXIST) {
				continue
			}
			return errIO(fmt.Sprintf("create temp in %q", dir.path), err)
		}
		tmpFile = os.NewFile(uintptr(fd), filepath.Join(dir.path, tmpName))
		break
	}
	if tmpFile == nil {
		return errIO("create temp", errors.New("exhausted temp name attempts"))
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = syscall.Unlinkat(dir.fd(), tmpName)
		}
	}()
	if err := tmpFile.Chmod(0o600); err != nil {
		tmpFile.Close()
		return errIO("chmod temp", err)
	}
	for rest := data; len(rest) > 0; {
		n, err := tmpFile.Write(rest)
		if err != nil {
			tmpFile.Close()
			return errIO("write temp", err)
		}
		rest = rest[n:]
	}
	if err := tmpFile.Sync(); err != nil {
		tmpFile.Close()
		return errIO("fsync temp", err)
	}
	if err := tmpFile.Close(); err != nil {
		return errIO("close temp", err)
	}
	if err := syscall.Renameat(dir.fd(), tmpName, dir.fd(), name); err != nil {
		return errIO(fmt.Sprintf("rename temp to %q", name), err)
	}
	cleanup = false
	if err := dir.file.Sync(); err != nil {
		return errIO(fmt.Sprintf("fsync directory %q", dir.path), err)
	}
	return nil
}

func unlinkEntry(dir *fsDir, name string) error {
	if err := validateName(name); err != nil {
		return errUsageInvalid("invalid unlink name", err)
	}
	if err := syscall.Unlinkat(dir.fd(), name); err != nil {
		return errIO(fmt.Sprintf("unlink %q", filepath.Join(dir.path, name)), err)
	}
	return nil
}

func removeEmptyDir(path string) error {
	if err := syscall.Rmdir(path); err != nil {
		return errIO(fmt.Sprintf("rmdir %q", path), err)
	}
	return nil
}

func openRelativeDir(root *fsDir, rel string, createFinal bool) (*fsDir, error) {
	if rel == "" || rel == "." {
		return root, nil
	}
	parts := strings.Split(rel, "/")
	cur := root
	ownedIntermediate := false
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			if ownedIntermediate {
				cur.close()
			}
			return nil, errEnvironmentPermission(fmt.Sprintf("unsafe relative path %q", rel), nil)
		}
		create := createFinal && i == len(parts)-1
		next, err := cur.openChildDir(part, create)
		if err != nil {
			if ownedIntermediate {
				cur.close()
			}
			return nil, err
		}
		if ownedIntermediate {
			cur.close()
		}
		cur = next
		ownedIntermediate = true
	}
	return cur, nil
}

// ---------------------------------------------------------------------------
// Locks
// ---------------------------------------------------------------------------

func acquireRootLock(ctx context.Context, root *fsDir, subdir, name string, timeout time.Duration) (func(), error) {
	// The configured root and lock parent directory must be strict private
	// directories: real directory, euid-owned, exact 0700, no special bits and
	// no symlink. openPrivateRoot/openChildDir enforce this; revalidate the
	// opened descriptors here so the create-capable lock helper never acts on
	// an unvalidated directory handle.
	if err := checkOpenPrivateDir(root, root.path); err != nil {
		return nil, err
	}
	var lockDir *fsDir
	var err error
	closeLockDir := false
	if subdir == "" {
		lockDir = root
	} else {
		lockDir, err = root.openChildDir(subdir, true)
		if err != nil {
			return nil, err
		}
		closeLockDir = true
		if err := checkOpenPrivateDir(lockDir, lockDir.path); err != nil {
			lockDir.close()
			return nil, err
		}
	}
	if err := validateName(name); err != nil {
		if closeLockDir {
			lockDir.close()
		}
		return nil, errEnvironmentPermission("invalid lock name", err)
	}
	lockPath := filepath.Join(lockDir.path, name)
	closeParent := func() {
		if closeLockDir {
			lockDir.close()
			closeLockDir = false
		}
	}

	// Pre-validate an existing lock entry through an O_PATH no-follow handle so
	// a symlink, hardlink, special-bit mode, wrong owner, wrong mode or
	// non-regular file fails closed before any read/write open or chmod.
	if m, lerr := lstatEntry(lockDir, name); lerr == nil {
		if err := checkLockFileMeta(lockPath, m); err != nil {
			closeParent()
			return nil, err
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		closeParent()
		return nil, errEnvironmentPermission(fmt.Sprintf("inspect lock %q: %v", lockPath, lerr), lerr)
	}

	// Open an existing lock without O_CREAT, or create it exactly once with
	// O_CREAT|O_EXCL. Existing lock inodes are never recreated or chmodded.
	var f *os.File
	created := false
	for attempt := 0; attempt < 8; attempt++ {
		fd, oerr := syscall.Openat(lockDir.fd(), name, syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if oerr == nil {
			f = os.NewFile(uintptr(fd), lockPath)
			break
		}
		if !errors.Is(oerr, syscall.ENOENT) {
			closeParent()
			return nil, errEnvironmentPermission(fmt.Sprintf("open lock %q: %v", lockPath, oerr), oerr)
		}
		cfd, cerr := syscall.Openat(lockDir.fd(), name, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
		if cerr == nil {
			f = os.NewFile(uintptr(cfd), lockPath)
			created = true
			break
		}
		if errors.Is(cerr, syscall.EEXIST) {
			continue
		}
		closeParent()
		return nil, errEnvironmentPermission(fmt.Sprintf("create lock %q: %v", lockPath, cerr), cerr)
	}
	if f == nil {
		closeParent()
		return nil, errEnvironmentPermission(fmt.Sprintf("lock %q changed concurrently while opening", lockPath), nil)
	}
	fail := func(err error) (func(), error) {
		_ = f.Close()
		closeParent()
		return nil, err
	}
	if created {
		// Only the descriptor for a newly created inode may establish the
		// exact 0600 mode (openat creation mode is subject to umask).
		if err := syscall.Fchmod(int(f.Fd()), 0o600); err != nil {
			return fail(errIO(fmt.Sprintf("chmod new lock %q", lockPath), err))
		}
	}
	info, statErr := f.Stat()
	if statErr != nil {
		return fail(errIO("stat lock", statErr))
	}
	m, metaErr := makeMeta(info)
	if metaErr != nil {
		return fail(errEnvironmentPermission("inspect lock", metaErr))
	}
	if err := checkLockFileMeta(lockPath, m); err != nil {
		return fail(err)
	}
	closeParent()

	ok, err := flockWithTimeout(ctx, f, timeout)
	if err != nil {
		f.Close()
		return nil, err
	}
	if !ok {
		f.Close()
		return nil, errLockBusy(fmt.Sprintf("lock %q is busy", name), nil)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func checkOpenPrivateDir(dir *fsDir, path string) error {
	if dir == nil || dir.file == nil {
		return errEnvironmentPermission(fmt.Sprintf("directory %q is unavailable", path), nil)
	}
	info, err := dir.file.Stat()
	if err != nil {
		return errIO(fmt.Sprintf("stat directory %q", path), err)
	}
	m, err := makeMeta(info)
	if err != nil {
		return errEnvironmentPermission(fmt.Sprintf("inspect directory %q: %v", path, err), err)
	}
	return checkDirMeta(path, m)
}

func checkLockFileMeta(path string, m fileMeta) error {
	if m.symlink() {
		return errEnvironmentPermission(fmt.Sprintf("lock %q is a symlink", path), nil)
	}
	if !m.regular() {
		return errEnvironmentPermission(fmt.Sprintf("lock %q is not a regular file", path), nil)
	}
	if m.uid != uint32(os.Geteuid()) {
		return errEnvironmentPermission(fmt.Sprintf("lock %q is owned by uid %d, want %d", path, m.uid, os.Geteuid()), nil)
	}
	if m.nlink != 1 {
		return errEnvironmentPermission(fmt.Sprintf("lock %q has %d links, want 1", path, m.nlink), nil)
	}
	if m.perm != 0o600 || m.mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errEnvironmentPermission(fmt.Sprintf("lock %q has mode %04o, want exactly 0600", path, m.perm), nil)
	}
	return nil
}

func flockWithTimeout(ctx context.Context, f *os.File, timeout time.Duration) (bool, error) {
	fd := int(f.Fd())
	try := func() (bool, error) {
		for {
			err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
			if err == nil {
				return true, nil
			}
			if err == syscall.EINTR {
				continue
			}
			if err == syscall.EWOULDBLOCK || err == syscall.EAGAIN {
				return false, nil
			}
			return false, errLockBusy("flock unavailable or failed", err)
		}
	}
	ok, err := try()
	if err != nil || ok || timeout <= 0 {
		return ok, err
	}
	deadline := time.Now().Add(timeout)
	for {
		if err := ctx.Err(); err != nil {
			return false, errCancelled("cancelled while waiting for lock", err)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false, nil
		}
		sleep := 10 * time.Millisecond
		if remaining < sleep {
			sleep = remaining
		}
		t := time.NewTimer(sleep)
		select {
		case <-ctx.Done():
			t.Stop()
			return false, errCancelled("cancelled while waiting for lock", ctx.Err())
		case <-t.C:
		}
		ok, err := try()
		if err != nil || ok {
			return ok, err
		}
	}
}

// ---------------------------------------------------------------------------
// Strict JSON parsing and shared validators
// ---------------------------------------------------------------------------

func decodeStrictJSON(data []byte, out any, max int64) (reason string, err error) {
	if max > 0 && int64(len(data)) > max {
		return "oversized", fmt.Errorf("record is %d bytes, limit %d", len(data), max)
	}
	if len(data) == 0 {
		return "empty_record", errors.New("empty record")
	}
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		return "bom_not_allowed", errors.New("UTF-8 BOM is not allowed")
	}
	if !utf8.Valid(data) {
		return "invalid_utf8", errors.New("record is not valid UTF-8")
	}
	if reason, err := validateJSONTokens(data); err != nil {
		return reason, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		if strings.Contains(err.Error(), "unknown field") {
			return "unknown_field", err
		}
		return "invalid_json", err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return "trailing_data", errors.New("trailing JSON data")
	}
	return "", nil
}

func validateJSONTokens(data []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if _, reason, err := parseJSONValue(dec, 0); err != nil {
		return reason, err
	}
	tok, err := dec.Token()
	if err == io.EOF {
		return "", nil
	}
	if err != nil {
		return "invalid_json", err
	}
	_ = tok
	return "trailing_data", errors.New("trailing data after JSON value")
}

func parseJSONValue(dec *json.Decoder, depth int) (any, string, error) {
	if depth > 64 {
		return nil, "depth_exceeded", errors.New("JSON nesting exceeds bound")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, "invalid_json", err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			seen := make(map[string]struct{})
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, "invalid_json", err
				}
				key, ok := kt.(string)
				if !ok {
					return nil, "invalid_json", errors.New("object key is not a string")
				}
				if _, dup := seen[key]; dup {
					return nil, "duplicate_key", fmt.Errorf("duplicate object key %q", key)
				}
				seen[key] = struct{}{}
				if _, reason, err := parseJSONValue(dec, depth+1); err != nil {
					return nil, reason, err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return nil, "invalid_json", err
			}
			if d, ok := end.(json.Delim); !ok || d != '}' {
				return nil, "invalid_json", errors.New("unterminated object")
			}
			return nil, "", nil
		case '[':
			for dec.More() {
				if _, reason, err := parseJSONValue(dec, depth+1); err != nil {
					return nil, reason, err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return nil, "invalid_json", err
			}
			if d, ok := end.(json.Delim); !ok || d != ']' {
				return nil, "invalid_json", errors.New("unterminated array")
			}
			return nil, "", nil
		default:
			return nil, "invalid_json", errors.New("unexpected JSON delimiter")
		}
	case nil:
		return nil, "null_not_allowed", errors.New("null values are not allowed")
	default:
		return tok, "", nil
	}
}

func parseTimestamp(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, errors.New("empty timestamp")
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func formatTimestamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func validLowerHex(s string, length int) bool {
	if len(s) != length {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

func safeToken(s string, maxLen int, allowLower bool) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if allowLower && c >= 'a' && c <= 'z' {
			ok = true
		}
		if !ok {
			return false
		}
	}
	return true
}

func containsControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func boundedText(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) || containsControl(s) {
		return false
	}
	return true
}

func sanitizeDetail(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > 256 {
		s = s[:256]
	}
	return s
}

func validateIntent(in *Intent, dirID string) (string, error) {
	if in.Schema != IntentSchema {
		return "schema_mismatch", fmt.Errorf("intent schema %q is not %q", in.Schema, IntentSchema)
	}
	if in.OperationID != dirID {
		return "operation_id_mismatch", fmt.Errorf("intent operation_id %q does not match directory %q", in.OperationID, dirID)
	}
	if in.CreatedAt != "" {
		if _, err := parseTimestamp(in.CreatedAt); err != nil {
			return "invalid_timestamp", err
		}
	}
	if in.Operation != "" && !safeToken(in.Operation, 64, true) {
		return "invalid_field", errors.New("intent operation is malformed")
	}
	if in.PlanDigest != "" && !validLowerHex(in.PlanDigest, 64) {
		return "invalid_field", errors.New("intent plan_digest is not a lowercase sha256 hex string")
	}
	return "", nil
}

func validateEvent(ev *Event, dirID string, expectedSeq int64) (string, error) {
	if ev.Schema != EventSchema {
		return "schema_mismatch", fmt.Errorf("event schema %q is not %q", ev.Schema, EventSchema)
	}
	if ev.OperationID != dirID {
		return "operation_id_mismatch", fmt.Errorf("event operation_id %q does not match directory %q", ev.OperationID, dirID)
	}
	if ev.Seq != expectedSeq || ev.Seq <= 0 {
		return "seq_mismatch", fmt.Errorf("event seq %d does not match filename sequence %d", ev.Seq, expectedSeq)
	}
	if ev.At != "" {
		if _, err := parseTimestamp(ev.At); err != nil {
			return "invalid_timestamp", err
		}
	}
	if !safeToken(ev.Kind, 64, true) {
		return "invalid_field", errors.New("event kind is malformed")
	}
	if ev.Phase != "" && !safeToken(ev.Phase, 64, true) {
		return "invalid_field", errors.New("event phase is malformed")
	}
	if ev.Classification != "" && !safeToken(ev.Classification, 64, true) {
		return "invalid_field", errors.New("event classification is malformed")
	}
	if ev.Resolution != "" {
		if err := validateResolution(ev.Resolution); err != nil {
			return "invalid_field", err
		}
	}
	if ev.Kind == "RESOLUTION_RECORDED" && ev.Resolution == "" {
		return "invalid_field", errors.New("RESOLUTION_RECORDED event requires a resolution")
	}
	if !boundedText(ev.Actor, 128) {
		return "invalid_field", errors.New("event actor is malformed or too long")
	}
	if !boundedText(ev.Evidence, 4096) {
		return "invalid_field", errors.New("event evidence is malformed or too long")
	}
	for _, d := range ev.Artifacts {
		if !validLowerHex(d, 64) {
			return "invalid_field", fmt.Errorf("artifact digest %q is not a lowercase sha256 hex string", d)
		}
	}
	if ev.Workspace != "" && !safeToken(ev.Workspace, 128, true) {
		return "invalid_field", errors.New("event workspace is malformed")
	}
	return "", nil
}

func validateCheckpoint(cp *Checkpoint, dirID string) (string, error) {
	if cp.Schema != CheckpointSchema {
		return "schema_mismatch", fmt.Errorf("checkpoint schema %q is not %q", cp.Schema, CheckpointSchema)
	}
	if cp.OperationID != dirID {
		return "operation_id_mismatch", fmt.Errorf("checkpoint operation_id %q does not match directory %q", cp.OperationID, dirID)
	}
	if cp.LastSeq < 0 {
		return "invalid_field", errors.New("checkpoint last_seq is negative")
	}
	if cp.Phase != "" && !safeToken(cp.Phase, 64, true) {
		return "invalid_field", errors.New("checkpoint phase is malformed")
	}
	if cp.Classification != "" && !safeToken(cp.Classification, 64, true) {
		return "invalid_field", errors.New("checkpoint classification is malformed")
	}
	if cp.Resolution != "" {
		if err := validateResolution(cp.Resolution); err != nil {
			return "invalid_field", err
		}
	}
	return "", nil
}

func validatePinRecord(p *Pin) (string, error) {
	if p.Schema != PinSchema && p.Schema != LeaseSchema {
		return "schema_mismatch", fmt.Errorf("pin/lease schema %q is unsupported", p.Schema)
	}
	if p.ID != "" && !safeToken(p.ID, 128, true) {
		return "invalid_field", errors.New("pin id is malformed")
	}
	if p.Digest != "" && !validLowerHex(p.Digest, 64) {
		return "invalid_field", errors.New("pin digest is not a lowercase sha256 hex string")
	}
	if p.OperationID != "" {
		if err := ValidateOperationID(p.OperationID); err != nil {
			return "invalid_field", err
		}
	}
	if p.PID < 0 {
		return "invalid_field", errors.New("pin pid is negative")
	}
	if !boundedText(p.Target, 512) {
		return "invalid_field", errors.New("pin target is malformed or too long")
	}
	if p.Workspace != "" && !safeToken(p.Workspace, 128, true) {
		return "invalid_field", errors.New("pin workspace is malformed")
	}
	if p.CreatedAt != "" {
		if _, err := parseTimestamp(p.CreatedAt); err != nil {
			return "invalid_timestamp", err
		}
	}
	if p.ExpiresAt != "" {
		if _, err := parseTimestamp(p.ExpiresAt); err != nil {
			return "invalid_timestamp", err
		}
	}
	if p.Digest == "" && p.OperationID == "" && p.PID == 0 && p.Target == "" && p.Workspace == "" {
		return "invalid_field", errors.New("pin/lease does not reference anything")
	}
	return "", nil
}

func validateCacheEntry(e *CacheEntry) (string, error) {
	if e.Schema != CacheEntrySchema {
		return "schema_mismatch", fmt.Errorf("cache entry schema %q is not %q", e.Schema, CacheEntrySchema)
	}
	if !safeToken(e.Key, 128, true) {
		return "invalid_field", errors.New("cache entry key is malformed")
	}
	if !validLowerHex(e.Digest, 64) {
		return "invalid_field", errors.New("cache entry digest is not a lowercase sha256 hex string")
	}
	if e.Size < 0 {
		return "invalid_field", errors.New("cache entry size is negative")
	}
	if e.CreatedAt != "" {
		if _, err := parseTimestamp(e.CreatedAt); err != nil {
			return "invalid_timestamp", err
		}
	}
	return "", nil
}

func deriveCheckpoint(opID string, events []Event) Checkpoint {
	cp := Checkpoint{
		Schema:      CheckpointSchema,
		OperationID: opID,
		LastSeq:     0,
	}
	for _, ev := range events {
		cp.LastSeq = ev.Seq
		if ev.Phase != "" {
			cp.Phase = ev.Phase
		}
		if ev.Classification != "" {
			cp.Classification = ev.Classification
			switch ev.Classification {
			case "PARTIAL", "UNKNOWN_NEEDS_REVIEW":
				cp.Unresolved = true
				cp.Resolution = ""
			default:
				cp.Unresolved = false
			}
		}
		if ev.Resolution != "" {
			cp.Resolution = ev.Resolution
			if ev.Kind == "RESOLUTION_RECORDED" {
				cp.Unresolved = false
			}
		}
	}
	return cp
}

func checkpointsEqual(a, b Checkpoint) bool {
	return a.Schema == b.Schema &&
		a.OperationID == b.OperationID &&
		a.LastSeq == b.LastSeq &&
		a.Phase == b.Phase &&
		a.Classification == b.Classification &&
		a.Unresolved == b.Unresolved &&
		a.Resolution == b.Resolution
}

// ---------------------------------------------------------------------------
// Limits and state scanning
// ---------------------------------------------------------------------------

type scanLimits struct {
	maxEntries int
	maxDepth   int
	count      int
}

func (l *scanLimits) add(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return errCancelled("repair cancelled during scan", err)
	}
	l.count++
	if l.count > l.maxEntries {
		return errIO(fmt.Sprintf("scan exceeded bounded entry limit %d", l.maxEntries), nil)
	}
	return nil
}

// remainingNames returns the bounded number of directory names that may still
// be enumerated, plus one probe entry so callers observe an over-limit
// condition after reading only the remaining scan budget.
func (l *scanLimits) remainingNames() int {
	remaining := l.maxEntries - l.count
	if remaining < 0 {
		remaining = 0
	}
	return remaining + 1
}

type corruptItem struct {
	Rel    string
	Reason string
	Detail string
	Size   int64
	SHA256 string
}

type stateScan struct {
	ops        []*opState
	corrupt    []corruptItem
	structural []string
	pins       []*pinState
	pinCorrupt []corruptItem
	pinErrors  []string
}

type opState struct {
	ID string

	Intent   Intent
	IntentOK bool

	Events   []Event
	EventsOK bool
	LastSeq  int64
	Derived  Checkpoint
	Terminal bool

	CheckpointExists bool
	CheckpointValid  bool
	CheckpointStale  bool
}

type pinState struct {
	Rel     string
	Kind    string
	Pin     Pin
	Expires *time.Time
	Created *time.Time
}

type ObjectsConfig struct {
	MaxEntries     int
	MaxDepth       int
	MaxRecordBytes int64
	Now            time.Time
	OrphanGrace    time.Duration
	LockTimeout    time.Duration
	Actor          string
}

func toObjectsConfig(cfg Options) *ObjectsConfig {
	return &ObjectsConfig{
		MaxEntries:     cfg.MaxEntries,
		MaxDepth:       cfg.MaxDepth,
		MaxRecordBytes: cfg.MaxRecordBytes,
		Now:            cfg.Now().UTC(),
		OrphanGrace:    cfg.OrphanGrace,
		LockTimeout:    cfg.LockTimeout,
		Actor:          cfg.Actor,
	}
}

func scanState(ctx context.Context, root *fsDir, cb *ObjectsConfig) (*stateScan, error) {
	scan := &stateScan{}
	lim := &scanLimits{maxEntries: cb.MaxEntries, maxDepth: cb.MaxDepth}
	if err := scanOperationsDir(ctx, root, scan, lim, cb); err != nil {
		return nil, err
	}
	if err := scanPinsDirs(ctx, root, scan, lim, cb); err != nil {
		return nil, err
	}
	return scan, nil
}

func scanOperationsDir(ctx context.Context, root *fsDir, scan *stateScan, lim *scanLimits, cfg *ObjectsConfig) error {
	meta, err := lstatEntry(root, "ops")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return errIO("inspect ops directory", err)
	}
	if meta.symlink() || !meta.dir() {
		return errEnvironmentPermission("ops path is not a private directory", nil)
	}
	opsDir, err := root.openChildDir("ops", false)
	if err != nil {
		return err
	}
	defer opsDir.close()
	names, err := opsDir.listNamesSorted(ctx, lim.remainingNames())
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := lim.add(ctx); err != nil {
			return err
		}
		rel := "ops/" + name
		m, err := lstatEntry(opsDir, name)
		if err != nil {
			return errIO("inspect ops entry", err)
		}
		if m.uid != uint32(os.Geteuid()) {
			return errEnvironmentPermission(fmt.Sprintf("%q is not owned by the invoking user", rel), nil)
		}
		if (m.regular() || m.dir()) && m.perm&0o022 != 0 {
			return errEnvironmentPermission(fmt.Sprintf("%q has group/world write permissions (%04o)", rel, m.perm), nil)
		}
		if ValidateOperationID(name) != nil || !m.dir() {
			reason := "invalid_operation_id"
			if m.symlink() {
				reason = "symlink"
			} else if !m.dir() {
				reason = "unexpected_type"
			}
			item := corruptItem{Rel: rel, Reason: reason, Detail: "unexpected entry in ops directory", Size: m.size}
			if m.regular() {
				item.SHA256 = hashMetaFileMaybe(opsDir, name, m.size, cfg.MaxRecordBytes)
			}
			scan.corrupt = append(scan.corrupt, item)
			scan.structural = append(scan.structural, rel+": "+reason)
			continue
		}
		opDir, err := opsDir.openChildDir(name, false)
		if err != nil {
			return err
		}
		op, opCorrupt, opStructural, err := scanOneOperation(ctx, opDir, name, lim, cfg)
		if err != nil {
			opDir.close()
			return err
		}
		opDir.close()
		scan.ops = append(scan.ops, op)
		scan.corrupt = append(scan.corrupt, opCorrupt...)
		scan.structural = append(scan.structural, opStructural...)
	}
	return nil
}

func hashMetaFileMaybe(dir *fsDir, name string, size, max int64) string {
	if size < 0 || size > max {
		return ""
	}
	data, _, err := readRegularBounded(dir, name, max)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func scanOneOperation(ctx context.Context, opDir *fsDir, id string, lim *scanLimits, cfg *ObjectsConfig) (*opState, []corruptItem, []string, error) {
	op := &opState{ID: id, EventsOK: true}
	var corrupt []corruptItem
	var structural []string
	relBase := "ops/" + id

	// Intent.
	if err := lim.add(ctx); err != nil {
		return nil, nil, nil, err
	}
	im, err := lstatEntry(opDir, "intent.json")
	switch {
	case errors.Is(err, os.ErrNotExist):
		structural = append(structural, relBase+"/intent.json: missing_intent")
	case err != nil:
		return nil, nil, nil, errIO("inspect intent", err)
	case im.symlink():
		corrupt = append(corrupt, corruptItem{Rel: relBase + "/intent.json", Reason: "symlink", Detail: "intent is a symlink"})
		structural = append(structural, relBase+"/intent.json: symlink")
	case !im.regular():
		corrupt = append(corrupt, corruptItem{Rel: relBase + "/intent.json", Reason: "unexpected_type", Detail: "intent is not a regular file", Size: im.size})
		structural = append(structural, relBase+"/intent.json: unexpected_type")
	default:
		if err := checkFileMeta(filepath.Join(opDir.path, "intent.json"), im); err != nil {
			return nil, nil, nil, err
		}
		data, fm, rerr := readRegularBounded(opDir, "intent.json", cfg.MaxRecordBytes)
		switch {
		case errors.Is(rerr, errOversized):
			corrupt = append(corrupt, corruptItem{Rel: relBase + "/intent.json", Reason: "oversized", Detail: sanitizeDetail(rerr.Error()), Size: fm.size})
			structural = append(structural, relBase+"/intent.json: oversized")
		case errors.Is(rerr, errSymlink):
			corrupt = append(corrupt, corruptItem{Rel: relBase + "/intent.json", Reason: "symlink", Detail: "intent is a symlink"})
			structural = append(structural, relBase+"/intent.json: symlink")
		case errors.Is(rerr, errUnexpectedType):
			corrupt = append(corrupt, corruptItem{Rel: relBase + "/intent.json", Reason: "unexpected_type", Detail: "intent is not a regular file"})
			structural = append(structural, relBase+"/intent.json: unexpected_type")
		case rerr != nil:
			return nil, nil, nil, rerr
		default:
			var intent Intent
			reason, derr := decodeStrictJSON(data, &intent, cfg.MaxRecordBytes)
			if derr == nil {
				reason, derr = validateIntent(&intent, id)
			}
			if derr != nil {
				sum := sha256.Sum256(data)
				corrupt = append(corrupt, corruptItem{
					Rel: relBase + "/intent.json", Reason: reason, Detail: sanitizeDetail(derr.Error()),
					Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:]),
				})
				structural = append(structural, relBase+"/intent.json: "+reason)
			} else {
				op.Intent = intent
				op.IntentOK = true
			}
		}
	}

	// Events.
	if err := lim.add(ctx); err != nil {
		return nil, nil, nil, err
	}
	em, err := lstatEntry(opDir, "events")
	switch {
	case errors.Is(err, os.ErrNotExist):
		// No events yet is permitted (crash after durable intent before first
		// event); checkpoint can still represent last_seq=0.
	case err != nil:
		return nil, nil, nil, errIO("inspect events", err)
	case em.symlink():
		corrupt = append(corrupt, corruptItem{Rel: relBase + "/events", Reason: "symlink", Detail: "events directory is a symlink"})
		structural = append(structural, relBase+"/events: symlink")
		op.EventsOK = false
	case !em.dir():
		corrupt = append(corrupt, corruptItem{Rel: relBase + "/events", Reason: "unexpected_type", Detail: "events is not a directory", Size: em.size})
		structural = append(structural, relBase+"/events: unexpected_type")
		op.EventsOK = false
	default:
		evDir, err := opDir.openChildDir("events", false)
		if err != nil {
			return nil, nil, nil, err
		}
		names, err := evDir.listNamesSorted(ctx, lim.remainingNames())
		if err != nil {
			evDir.close()
			return nil, nil, nil, err
		}
		seenSeq := make(map[int64]string)
		var parsed []Event
		for _, name := range names {
			if err := lim.add(ctx); err != nil {
				evDir.close()
				return nil, nil, nil, err
			}
			rel := relBase + "/events/" + name
			seq, ok := parseEventFileName(name)
			if !ok {
				m, merr := lstatEntry(evDir, name)
				if merr != nil {
					evDir.close()
					return nil, nil, nil, errIO("inspect event entry", merr)
				}
				if m.uid != uint32(os.Geteuid()) {
					evDir.close()
					return nil, nil, nil, errEnvironmentPermission(fmt.Sprintf("%q is not owned by the invoking user", rel), nil)
				}
				if m.regular() && m.perm&0o022 != 0 {
					evDir.close()
					return nil, nil, nil, errEnvironmentPermission(fmt.Sprintf("%q has group/world write permissions (%04o)", rel, m.perm), nil)
				}
				item := corruptItem{Rel: rel, Reason: "invalid_event_name", Detail: "event filename is not a positive decimal sequence .json", Size: m.size}
				if m.regular() {
					item.SHA256 = hashMetaFileMaybe(evDir, name, m.size, cfg.MaxRecordBytes)
				}
				corrupt = append(corrupt, item)
				structural = append(structural, rel+": invalid_event_name")
				op.EventsOK = false
				continue
			}
			if prev, dup := seenSeq[seq]; dup {
				m, _ := lstatEntry(evDir, name)
				if m.uid != uint32(os.Geteuid()) {
					evDir.close()
					return nil, nil, nil, errEnvironmentPermission(fmt.Sprintf("%q is not owned by the invoking user", rel), nil)
				}
				if m.regular() && m.perm&0o022 != 0 {
					evDir.close()
					return nil, nil, nil, errEnvironmentPermission(fmt.Sprintf("%q has group/world write permissions (%04o)", rel, m.perm), nil)
				}
				item := corruptItem{Rel: rel, Reason: "duplicate_seq", Detail: "duplicate event sequence with " + prev, Size: m.size}
				if m.regular() {
					item.SHA256 = hashMetaFileMaybe(evDir, name, m.size, cfg.MaxRecordBytes)
				}
				corrupt = append(corrupt, item)
				structural = append(structural, rel+": duplicate_seq")
				op.EventsOK = false
				continue
			}
			seenSeq[seq] = rel
			m, merr := lstatEntry(evDir, name)
			if merr != nil {
				evDir.close()
				return nil, nil, nil, errIO("inspect event file", merr)
			}
			if m.symlink() {
				corrupt = append(corrupt, corruptItem{Rel: rel, Reason: "symlink", Detail: "event is a symlink"})
				structural = append(structural, rel+": symlink")
				op.EventsOK = false
				continue
			}
			if !m.regular() {
				corrupt = append(corrupt, corruptItem{Rel: rel, Reason: "unexpected_type", Detail: "event is not a regular file", Size: m.size})
				structural = append(structural, rel+": unexpected_type")
				op.EventsOK = false
				continue
			}
			if err := checkFileMeta(filepath.Join(evDir.path, name), m); err != nil {
				evDir.close()
				return nil, nil, nil, err
			}
			data, fm, rerr := readRegularBounded(evDir, name, cfg.MaxRecordBytes)
			if errors.Is(rerr, errOversized) {
				corrupt = append(corrupt, corruptItem{Rel: rel, Reason: "oversized", Detail: sanitizeDetail(rerr.Error()), Size: fm.size})
				structural = append(structural, rel+": oversized")
				op.EventsOK = false
				continue
			}
			if rerr != nil {
				evDir.close()
				return nil, nil, nil, rerr
			}
			var ev Event
			reason, derr := decodeStrictJSON(data, &ev, cfg.MaxRecordBytes)
			if derr == nil {
				reason, derr = validateEvent(&ev, id, seq)
			}
			if derr != nil {
				sum := sha256.Sum256(data)
				corrupt = append(corrupt, corruptItem{
					Rel: rel, Reason: reason, Detail: sanitizeDetail(derr.Error()),
					Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:]),
				})
				structural = append(structural, rel+": "+reason)
				op.EventsOK = false
				continue
			}
			parsed = append(parsed, ev)
		}
		evDir.close()
		// Contiguous sequence starting at 1.
		if len(seenSeq) > 0 {
			var seqs []int64
			for s := range seenSeq {
				seqs = append(seqs, s)
			}
			sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
			expected := int64(1)
			gap := false
			for _, s := range seqs {
				if s != expected {
					gap = true
					break
				}
				expected++
			}
			if gap || seqs[0] != 1 {
				structural = append(structural, relBase+"/events: event_gap")
				op.EventsOK = false
			}
			op.LastSeq = seqs[len(seqs)-1]
		} else {
			op.LastSeq = 0
		}
		sort.Slice(parsed, func(i, j int) bool { return parsed[i].Seq < parsed[j].Seq })
		op.Events = parsed
	}

	if op.IntentOK && op.EventsOK {
		op.Derived = deriveCheckpoint(id, op.Events)
		op.Terminal = checkpointTerminal(op.Derived)
	}

	// Checkpoint.
	if err := lim.add(ctx); err != nil {
		return nil, nil, nil, err
	}
	cm, err := lstatEntry(opDir, "checkpoint.json")
	switch {
	case errors.Is(err, os.ErrNotExist):
		op.CheckpointExists = false
		op.CheckpointStale = true
	case err != nil:
		return nil, nil, nil, errIO("inspect checkpoint", err)
	case cm.symlink():
		corrupt = append(corrupt, corruptItem{Rel: relBase + "/checkpoint.json", Reason: "symlink", Detail: "checkpoint is a symlink"})
		structural = append(structural, relBase+"/checkpoint.json: symlink")
		op.CheckpointExists = true
		op.CheckpointStale = true
	case !cm.regular():
		corrupt = append(corrupt, corruptItem{Rel: relBase + "/checkpoint.json", Reason: "unexpected_type", Detail: "checkpoint is not a regular file", Size: cm.size})
		structural = append(structural, relBase+"/checkpoint.json: unexpected_type")
		op.CheckpointExists = true
		op.CheckpointStale = true
	default:
		if err := checkFileMeta(filepath.Join(opDir.path, "checkpoint.json"), cm); err != nil {
			return nil, nil, nil, err
		}
		op.CheckpointExists = true
		data, fm, rerr := readRegularBounded(opDir, "checkpoint.json", cfg.MaxRecordBytes)
		if errors.Is(rerr, errOversized) {
			corrupt = append(corrupt, corruptItem{Rel: relBase + "/checkpoint.json", Reason: "oversized", Detail: sanitizeDetail(rerr.Error()), Size: fm.size})
			op.CheckpointStale = true
		} else if rerr != nil {
			return nil, nil, nil, rerr
		} else {
			var cp Checkpoint
			reason, derr := decodeStrictJSON(data, &cp, cfg.MaxRecordBytes)
			if derr == nil {
				reason, derr = validateCheckpoint(&cp, id)
			}
			if derr != nil {
				sum := sha256.Sum256(data)
				corrupt = append(corrupt, corruptItem{
					Rel: relBase + "/checkpoint.json", Reason: reason, Detail: sanitizeDetail(derr.Error()),
					Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:]),
				})
				op.CheckpointStale = true
			} else if op.IntentOK && op.EventsOK {
				op.CheckpointValid = true
				op.CheckpointStale = !checkpointsEqual(cp, op.Derived)
			} else {
				op.CheckpointStale = true
			}
		}
	}
	return op, corrupt, structural, nil
}

func checkpointTerminal(cp Checkpoint) bool {
	if cp.Resolution != "" {
		return true
	}
	switch cp.Classification {
	case "SUCCEEDED_VERIFIED", "NO_CHANGE_VERIFIED", "CANCELLED":
		return true
	default:
		return false
	}
}

func parseEventFileName(name string) (int64, bool) {
	if !strings.HasSuffix(name, ".json") {
		return 0, false
	}
	stem := strings.TrimSuffix(name, ".json")
	if len(stem) == 0 || len(stem) > 18 {
		return 0, false
	}
	for i := 0; i < len(stem); i++ {
		if stem[i] < '0' || stem[i] > '9' {
			return 0, false
		}
	}
	seq, err := strconv.ParseInt(stem, 10, 64)
	if err != nil || seq <= 0 {
		return 0, false
	}
	return seq, true
}

func eventFileName(seq int64) string {
	return fmt.Sprintf("%012d.json", seq)
}

func scanPinsDirs(ctx context.Context, root *fsDir, scan *stateScan, lim *scanLimits, cfg *ObjectsConfig) error {
	for _, kind := range []string{"pins", "leases"} {
		meta, err := lstatEntry(root, kind)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return errIO("inspect "+kind+" directory", err)
		}
		if meta.symlink() || !meta.dir() {
			return errEnvironmentPermission(kind+" path is not a private directory", nil)
		}
		dir, err := root.openChildDir(kind, false)
		if err != nil {
			return err
		}
		err = walkPinsDir(ctx, dir, kind, "", 0, scan, lim, cfg)
		dir.close()
		if err != nil {
			return err
		}
	}
	return nil
}

func walkPinsDir(ctx context.Context, dir *fsDir, kind, prefix string, depth int, scan *stateScan, lim *scanLimits, cfg *ObjectsConfig) error {
	if depth > cfg.MaxDepth {
		return errIO("pin scan exceeded maximum depth", nil)
	}
	names, err := dir.listNamesSorted(ctx, lim.remainingNames())
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := lim.add(ctx); err != nil {
			return err
		}
		rel := kind + "/"
		if prefix != "" {
			rel += prefix + "/"
		}
		rel += name
		m, err := lstatEntry(dir, name)
		if err != nil {
			return errIO("inspect pin entry", err)
		}
		if m.uid != uint32(os.Geteuid()) {
			return errEnvironmentPermission(fmt.Sprintf("%q is not owned by the invoking user", rel), nil)
		}
		if m.dir() && !m.symlink() {
			sub, err := dir.openChildDir(name, false)
			if err != nil {
				return err
			}
			p := name
			if prefix != "" {
				p = prefix + "/" + name
			}
			err = walkPinsDir(ctx, sub, kind, p, depth+1, scan, lim, cfg)
			sub.close()
			if err != nil {
				return err
			}
			continue
		}
		if m.symlink() {
			scan.pinCorrupt = append(scan.pinCorrupt, corruptItem{Rel: rel, Reason: "symlink", Detail: "pin/lease is a symlink"})
			scan.pinErrors = append(scan.pinErrors, rel+": symlink")
			continue
		}
		if !m.regular() {
			scan.pinCorrupt = append(scan.pinCorrupt, corruptItem{Rel: rel, Reason: "unexpected_type", Detail: "pin/lease is not a regular file", Size: m.size})
			scan.pinErrors = append(scan.pinErrors, rel+": unexpected_type")
			continue
		}
		if err := checkFileMeta(filepath.Join(dir.path, name), m); err != nil {
			return err
		}
		if !strings.HasSuffix(name, ".json") {
			scan.pinCorrupt = append(scan.pinCorrupt, corruptItem{Rel: rel, Reason: "invalid_name", Detail: "pin/lease filename must end in .json", Size: m.size, SHA256: hashMetaFileMaybe(dir, name, m.size, cfg.MaxRecordBytes)})
			scan.pinErrors = append(scan.pinErrors, rel+": invalid_name")
			continue
		}
		data, fm, rerr := readRegularBounded(dir, name, cfg.MaxRecordBytes)
		if errors.Is(rerr, errOversized) {
			scan.pinCorrupt = append(scan.pinCorrupt, corruptItem{Rel: rel, Reason: "oversized", Detail: sanitizeDetail(rerr.Error()), Size: fm.size})
			scan.pinErrors = append(scan.pinErrors, rel+": oversized")
			continue
		}
		if rerr != nil {
			return rerr
		}
		var p Pin
		reason, derr := decodeStrictJSON(data, &p, cfg.MaxRecordBytes)
		if derr == nil {
			reason, derr = validatePinRecord(&p)
		}
		if derr != nil {
			sum := sha256.Sum256(data)
			scan.pinCorrupt = append(scan.pinCorrupt, corruptItem{
				Rel: rel, Reason: reason, Detail: sanitizeDetail(derr.Error()),
				Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:]),
			})
			scan.pinErrors = append(scan.pinErrors, rel+": "+reason)
			continue
		}
		ps := &pinState{Rel: rel, Kind: kind, Pin: p}
		if p.ExpiresAt != "" {
			t, _ := parseTimestamp(p.ExpiresAt)
			ps.Expires = &t
		}
		if p.CreatedAt != "" {
			t, _ := parseTimestamp(p.CreatedAt)
			ps.Created = &t
		}
		scan.pins = append(scan.pins, ps)
	}
	return nil
}

// ---------------------------------------------------------------------------
// State action plans and apply functions
// ---------------------------------------------------------------------------

func previewStateActions(ctx context.Context, cfg Options) ([]ActionRecord, error) {
	root, exists, err := openPrivateRoot(cfg.StateRoot)
	if err != nil {
		return nil, err
	}
	if !exists {
		if cfg.AcknowledgeOperation != "" {
			return nil, errOperationNotFound(cfg.AcknowledgeOperation)
		}
		return []ActionRecord{}, nil
	}
	defer root.close()
	oc := toObjectsConfig(cfg)
	scan, err := scanState(ctx, root, oc)
	if err != nil {
		return nil, err
	}
	var planned []ActionRecord
	if cfg.Checkpoint {
		recs, err := planCheckpoint(scan)
		if err != nil {
			return nil, err
		}
		planned = append(planned, recs...)
	}
	if cfg.Quarantine {
		planned = append(planned, planQuarantine(scan)...)
	}
	if cfg.ReleasePins {
		recs, err := planReleasePins(scan, oc.Now)
		if err != nil {
			return nil, err
		}
		planned = append(planned, recs...)
	}
	if cfg.AcknowledgeOperation != "" {
		recs, err := planAcknowledge(scan, cfg.AcknowledgeOperation, cfg.Resolution)
		if err != nil {
			return nil, err
		}
		planned = append(planned, recs...)
	}
	return planned, nil
}

func anyStructuralErrors(scan *stateScan, includePins bool) error {
	if len(scan.structural) > 0 {
		msg := strings.Join(scan.structural, "; ")
		if len(msg) > 512 {
			msg = msg[:512]
		}
		return errStateCorrupt(msg, nil)
	}
	if includePins && len(scan.pinErrors) > 0 {
		msg := strings.Join(scan.pinErrors, "; ")
		if len(msg) > 512 {
			msg = msg[:512]
		}
		return errStateCorrupt(msg, nil)
	}
	return nil
}

func planCheckpoint(scan *stateScan) ([]ActionRecord, error) {
	if err := anyStructuralErrors(scan, false); err != nil {
		return nil, err
	}
	var recs []ActionRecord
	for _, op := range scan.ops {
		if !op.IntentOK || !op.EventsOK {
			return nil, errStateCorrupt(fmt.Sprintf("operation %q journal is not valid for checkpoint rebuild", op.ID), nil)
		}
		if !op.CheckpointExists || op.CheckpointStale {
			recs = append(recs, ActionRecord{Action: ActionCheckpointRebuild, Target: "ops/" + op.ID + "/checkpoint.json", Result: "ok"})
		}
	}
	return recs, nil
}

func applyCheckpoint(ctx context.Context, root *fsDir, exists bool, cfg Options) ([]ActionRecord, error) {
	if !exists {
		return nil, nil
	}
	oc := toObjectsConfig(cfg)
	scan, err := scanState(ctx, root, oc)
	if err != nil {
		return nil, err
	}
	if err := anyStructuralErrors(scan, false); err != nil {
		return nil, err
	}
	var recs []ActionRecord
	for _, op := range scan.ops {
		if err := ctx.Err(); err != nil {
			return recs, errCancelled("repair cancelled during checkpoint rebuild", err)
		}
		if !op.IntentOK || !op.EventsOK {
			return recs, errStateCorrupt(fmt.Sprintf("operation %q journal is not valid for checkpoint rebuild", op.ID), nil)
		}
		if op.CheckpointExists && !op.CheckpointStale {
			continue
		}
		opsDir, err := root.openChildDir("ops", false)
		if err != nil {
			return recs, err
		}
		opDir, err := opsDir.openChildDir(op.ID, false)
		if err != nil {
			opsDir.close()
			return recs, err
		}
		cp := deriveCheckpoint(op.ID, op.Events)
		data, err := json.MarshalIndent(cp, "", "  ")
		if err != nil {
			opDir.close()
			opsDir.close()
			return recs, errIO("encode checkpoint", err)
		}
		data = append(data, '\n')
		err = writeFileAtomic(opDir, "checkpoint.json", data, true)
		opDir.close()
		opsDir.close()
		if err != nil {
			return recs, err
		}
		recs = append(recs, ActionRecord{Action: ActionCheckpointRebuild, Target: "ops/" + op.ID + "/checkpoint.json", Result: "ok"})
	}
	return recs, nil
}

func planQuarantine(scan *stateScan) []ActionRecord {
	items := make([]corruptItem, 0, len(scan.corrupt)+len(scan.pinCorrupt))
	items = append(items, scan.corrupt...)
	items = append(items, scan.pinCorrupt...)
	sort.SliceStable(items, func(i, j int) bool { return items[i].Rel < items[j].Rel })
	recs := make([]ActionRecord, 0, len(items))
	for _, it := range items {
		recs = append(recs, ActionRecord{Action: ActionQuarantine, Target: it.Rel, Result: "ok"})
	}
	return recs
}

func applyQuarantine(ctx context.Context, root *fsDir, exists bool, cfg Options) ([]ActionRecord, error) {
	if !exists {
		return nil, nil
	}
	oc := toObjectsConfig(cfg)
	scan, err := scanState(ctx, root, oc)
	if err != nil {
		return nil, err
	}
	items := make([]corruptItem, 0, len(scan.corrupt)+len(scan.pinCorrupt))
	items = append(items, scan.corrupt...)
	items = append(items, scan.pinCorrupt...)
	sort.SliceStable(items, func(i, j int) bool { return items[i].Rel < items[j].Rel })
	var recs []ActionRecord
	for _, it := range items {
		if err := ctx.Err(); err != nil {
			return recs, errCancelled("repair cancelled during quarantine", err)
		}
		parentRel, base := splitRel(it.Rel)
		parent, err := openRelativeDir(root, parentRel, false)
		if err != nil {
			return recs, err
		}
		err = quarantineItem(root, parent, base, it, oc.Now)
		if parent != root {
			parent.close()
		}
		if err != nil {
			return recs, err
		}
		recs = append(recs, ActionRecord{Action: ActionQuarantine, Target: it.Rel, Result: "ok"})
	}
	return recs, nil
}

func splitRel(rel string) (string, string) {
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		return rel[:i], rel[i+1:]
	}
	return "", rel
}

func quarantineItem(root, srcParent *fsDir, srcName string, it corruptItem, now time.Time) error {
	qroot, err := root.openChildDir("quarantine", true)
	if err != nil {
		return err
	}
	defer qroot.close()
	var qdir *fsDir
	for i := 0; i < 32; i++ {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			return errIO("generate quarantine id", err)
		}
		qname := "q-" + hex.EncodeToString(b)
		if err := syscall.Mkdirat(qroot.fd(), qname, 0o700); err != nil {
			if errors.Is(err, syscall.EEXIST) {
				continue
			}
			return errIO("create quarantine directory", err)
		}
		qdir, err = qroot.openChildDir(qname, false)
		if err != nil {
			return err
		}
		break
	}
	if qdir == nil {
		return errIO("create quarantine directory", errors.New("exhausted quarantine id attempts"))
	}
	defer qdir.close()
	if err := qdir.file.Chmod(0o700); err != nil {
		return errIO("chmod quarantine directory", err)
	}

	reason := QuarantineReason{
		Schema:        QuarantineReasonSchema,
		OriginalPath:  it.Rel,
		Reason:        it.Reason,
		Detail:        sanitizeDetail(it.Detail),
		Size:          it.Size,
		SHA256:        it.SHA256,
		QuarantinedAt: formatTimestamp(now),
	}
	data, err := json.MarshalIndent(reason, "", "  ")
	if err != nil {
		return errIO("encode quarantine reason", err)
	}
	data = append(data, '\n')
	if err := writeFileAtomic(qdir, "reason.json", data, false); err != nil {
		return err
	}
	if err := syscall.Renameat(srcParent.fd(), srcName, qdir.fd(), "item"); err != nil {
		return errIO(fmt.Sprintf("move %q to quarantine", it.Rel), err)
	}
	if err := srcParent.file.Sync(); err != nil {
		return errIO("fsync source directory after quarantine", err)
	}
	if err := qdir.file.Sync(); err != nil {
		return errIO("fsync quarantine directory", err)
	}
	if err := qroot.file.Sync(); err != nil {
		return errIO("fsync quarantine root", err)
	}
	return nil
}

func planReleasePins(scan *stateScan, now time.Time) ([]ActionRecord, error) {
	if err := anyStructuralErrors(scan, true); err != nil {
		return nil, err
	}
	if len(scan.corrupt) > 0 || len(scan.pinCorrupt) > 0 {
		return nil, errStateCorrupt("corrupt pin/journal state must be quarantined before releasing pins", nil)
	}
	refs := buildOpRefs(scan)
	var recs []ActionRecord
	for _, ps := range scan.pins {
		if shouldReleasePin(ps, refs, now) {
			recs = append(recs, ActionRecord{Action: ActionReleasePins, Target: ps.Rel, Result: "ok"})
		}
	}
	sort.SliceStable(recs, func(i, j int) bool { return recs[i].Target < recs[j].Target })
	return recs, nil
}

func applyReleasePins(ctx context.Context, root *fsDir, exists bool, cfg Options) ([]ActionRecord, error) {
	if !exists {
		return nil, nil
	}
	oc := toObjectsConfig(cfg)
	scan, err := scanState(ctx, root, oc)
	if err != nil {
		return nil, err
	}
	if err := anyStructuralErrors(scan, true); err != nil {
		return nil, err
	}
	if len(scan.corrupt) > 0 || len(scan.pinCorrupt) > 0 {
		return nil, errStateCorrupt("corrupt pin/journal state must be quarantined before releasing pins", nil)
	}
	refs := buildOpRefs(scan)
	var recs []ActionRecord
	for _, ps := range scan.pins {
		if err := ctx.Err(); err != nil {
			return recs, errCancelled("repair cancelled while releasing pins", err)
		}
		if !shouldReleasePin(ps, refs, oc.Now) {
			continue
		}
		parentRel, base := splitRel(ps.Rel)
		parent, err := openRelativeDir(root, parentRel, false)
		if err != nil {
			return recs, err
		}
		m, merr := lstatEntry(parent, base)
		if merr != nil {
			if parent != root {
				parent.close()
			}
			if errors.Is(merr, os.ErrNotExist) {
				continue
			}
			return recs, errIO("inspect pin before release", merr)
		}
		if err := checkFileMeta(filepath.Join(parent.path, base), m); err != nil {
			if parent != root {
				parent.close()
			}
			return recs, err
		}
		err = unlinkEntry(parent, base)
		if parent != root {
			parent.close()
		}
		if err != nil {
			return recs, err
		}
		recs = append(recs, ActionRecord{Action: ActionReleasePins, Target: ps.Rel, Result: "ok"})
	}
	return recs, nil
}

func planAcknowledge(scan *stateScan, id, resolution string) ([]ActionRecord, error) {
	op, err := findValidOperation(scan, id)
	if err != nil {
		return nil, err
	}
	need := ackNeedsEvent(op, resolution) || !op.CheckpointExists || op.CheckpointStale
	if !need {
		return nil, nil
	}
	return []ActionRecord{{Action: ActionAcknowledgeOperation, Target: id, Result: "ok"}}, nil
}

func ackNeedsEvent(op *opState, resolution string) bool {
	if op == nil {
		return false
	}
	var hasResolution bool
	var lastResolution string
	for _, ev := range op.Events {
		if ev.Kind == "RESOLUTION_RECORDED" {
			hasResolution = true
			lastResolution = ev.Resolution
		}
	}
	if hasResolution && lastResolution == resolution {
		return false
	}
	return true
}

func findValidOperation(scan *stateScan, id string) (*opState, error) {
	if ValidateOperationID(id) != nil {
		return nil, errUsageInvalid("invalid operation id", nil)
	}
	var found *opState
	for _, op := range scan.ops {
		if op.ID == id {
			found = op
			break
		}
	}
	if found == nil {
		for _, s := range scan.structural {
			if strings.HasPrefix(s, "ops/"+id+"/") || strings.HasPrefix(s, "ops/"+id+":") {
				return nil, errStateCorrupt("operation journal is corrupt: "+s, nil)
			}
		}
		for _, c := range scan.corrupt {
			if c.Rel == "ops/"+id || strings.HasPrefix(c.Rel, "ops/"+id+"/") {
				return nil, errStateCorrupt("operation journal is corrupt: "+c.Rel, nil)
			}
		}
		return nil, errOperationNotFound(id)
	}
	if !found.IntentOK || !found.EventsOK {
		return nil, errStateCorrupt(fmt.Sprintf("operation %q journal is corrupt", id), nil)
	}
	for _, s := range scan.structural {
		if strings.HasPrefix(s, "ops/"+id+"/") || strings.HasPrefix(s, "ops/"+id+":") {
			return nil, errStateCorrupt(fmt.Sprintf("operation %q journal is corrupt: %s", id, s), nil)
		}
	}
	return found, nil
}

func applyAcknowledge(ctx context.Context, root *fsDir, exists bool, cfg Options) ([]ActionRecord, bool, error) {
	id := cfg.AcknowledgeOperation
	if !exists {
		return nil, false, errOperationNotFound(id)
	}
	oc := toObjectsConfig(cfg)
	scan, err := scanState(ctx, root, oc)
	if err != nil {
		return nil, false, err
	}
	op, err := findValidOperation(scan, id)
	if err != nil {
		return nil, false, err
	}
	if err := ctx.Err(); err != nil {
		return nil, false, errCancelled("repair cancelled before acknowledgment", err)
	}
	need := ackNeedsEvent(op, cfg.Resolution)
	recs := []ActionRecord{}
	opsDir, err := root.openChildDir("ops", false)
	if err != nil {
		return nil, false, err
	}
	opDir, err := opsDir.openChildDir(id, false)
	if err != nil {
		opsDir.close()
		return nil, false, err
	}
	defer func() {
		opDir.close()
		opsDir.close()
	}()

	var appended *Event
	if need {
		evDir, err := opDir.openChildDir("events", true)
		if err != nil {
			return nil, false, err
		}
		nextSeq := op.LastSeq + 1
		prior := op.Derived.Classification
		if prior == "" {
			prior = "none"
		}
		ev := Event{
			Schema:      EventSchema,
			OperationID: id,
			Seq:         nextSeq,
			At:          formatTimestamp(oc.Now),
			Kind:        "RESOLUTION_RECORDED",
			Resolution:  cfg.Resolution,
			Actor:       cfg.Actor,
			Evidence:    fmt.Sprintf("read-only-evidence: prior_classification=%s prior_last_seq=%d", prior, op.LastSeq),
		}
		data, err := json.MarshalIndent(ev, "", "  ")
		if err != nil {
			evDir.close()
			return nil, false, errIO("encode resolution event", err)
		}
		data = append(data, '\n')
		name := eventFileName(nextSeq)
		err = writeFileAtomic(evDir, name, data, false)
		evDir.close()
		if err != nil {
			return nil, false, err
		}
		appended = &ev
		recs = append(recs, ActionRecord{Action: ActionAcknowledgeOperation, Target: id, Result: "ok"})
	}

	// Refresh the derived checkpoint from immutable events plus any newly
	// appended resolution event. Prior events are never rewritten or purged.
	events := append([]Event(nil), op.Events...)
	if appended != nil {
		events = append(events, *appended)
	}
	cp := deriveCheckpoint(id, events)
	if !op.CheckpointExists || op.CheckpointStale || appended != nil {
		data, err := json.MarshalIndent(cp, "", "  ")
		if err != nil {
			return recs, true, errIO("encode checkpoint", err)
		}
		data = append(data, '\n')
		if err := writeFileAtomic(opDir, "checkpoint.json", data, true); err != nil {
			return recs, true, err
		}
	}
	return recs, true, nil
}

// ---------------------------------------------------------------------------
// Cache references, pin stale rules, and cache maintenance
// ---------------------------------------------------------------------------

type cacheRefs struct {
	digests       map[string]bool
	workspaces    map[string]bool
	pendingOpIDs  map[string]bool
	resolvedOpIDs map[string]bool
}

func buildOpRefs(scan *stateScan) *cacheRefs {
	refs := &cacheRefs{
		digests:       make(map[string]bool),
		workspaces:    make(map[string]bool),
		pendingOpIDs:  make(map[string]bool),
		resolvedOpIDs: make(map[string]bool),
	}
	for _, op := range scan.ops {
		if !op.IntentOK || !op.EventsOK {
			refs.pendingOpIDs[op.ID] = true
			continue
		}
		if op.Terminal {
			refs.resolvedOpIDs[op.ID] = true
			continue
		}
		refs.pendingOpIDs[op.ID] = true
		for _, ev := range op.Events {
			for _, d := range ev.Artifacts {
				refs.digests[d] = true
			}
			if ev.Workspace != "" {
				refs.workspaces[ev.Workspace] = true
			}
		}
	}
	return refs
}

func buildCacheRefs(scan *stateScan, now time.Time) *cacheRefs {
	refs := buildOpRefs(scan)
	for _, ps := range scan.pins {
		if ps.Expires != nil && !now.Before(*ps.Expires) {
			// Expired pin/lease still protects bytes if its operation remains
			// pending or is missing/unknown, or its referenced child PID is
			// still alive. Only an operation proven terminal may release it.
			pendingOp := ps.Pin.OperationID != "" && refs.pendingOpIDs[ps.Pin.OperationID]
			unknownOp := ps.Pin.OperationID != "" && !refs.pendingOpIDs[ps.Pin.OperationID] && !refs.resolvedOpIDs[ps.Pin.OperationID]
			livePID := ps.Pin.PID > 0 && processAlive(ps.Pin.PID)
			if !pendingOp && !unknownOp && !livePID {
				continue
			}
		}
		if ps.Pin.Digest != "" {
			refs.digests[ps.Pin.Digest] = true
		}
		if ps.Pin.Workspace != "" {
			refs.workspaces[ps.Pin.Workspace] = true
		}
		if ps.Pin.Target != "" && safeToken(ps.Pin.Target, 128, true) {
			refs.workspaces[ps.Pin.Target] = true
		}
	}
	return refs
}

func shouldReleasePin(ps *pinState, refs *cacheRefs, now time.Time) bool {
	p := ps.Pin
	if p.OperationID != "" {
		if refs.pendingOpIDs[p.OperationID] {
			return false
		}
		if !refs.resolvedOpIDs[p.OperationID] {
			// Missing/unknown operation record: retain the pin fail-closed.
			return false
		}
	}
	if p.Digest != "" && refs.digests[p.Digest] {
		return false
	}
	if p.Workspace != "" && refs.workspaces[p.Workspace] {
		return false
	}
	if p.PID > 0 && processAlive(p.PID) {
		return false
	}
	expired := ps.Expires != nil && !now.Before(*ps.Expires)
	opDone := p.OperationID != "" && refs.resolvedOpIDs[p.OperationID]
	pidDead := p.PID > 0 && !processAlive(p.PID)
	return expired || opDone || pidDead
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func previewCacheMaintenance(ctx context.Context, cfg Options) ([]ActionRecord, *CacheUsage, error) {
	refs, err := snapshotRefsReadOnly(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	root, exists, err := openPrivateRoot(cfg.CacheRoot)
	if err != nil {
		return nil, nil, err
	}
	if !exists {
		return []ActionRecord{}, &CacheUsage{Schema: CacheUsageSchema, ComputedAt: formatTimestamp(cfg.Now().UTC())}, nil
	}
	defer root.close()
	oc := toObjectsConfig(cfg)
	recs, usage, err := runCacheMaintenance(ctx, root, refs, cfg, oc, false)
	if err != nil {
		return nil, nil, err
	}
	return recs, usage, nil
}

func snapshotRefsReadOnly(ctx context.Context, cfg Options) (*cacheRefs, error) {
	root, exists, err := openPrivateRoot(cfg.StateRoot)
	if err != nil {
		return nil, err
	}
	if !exists {
		return buildCacheRefs(&stateScan{}, cfg.Now()), nil
	}
	defer root.close()
	oc := toObjectsConfig(cfg)
	scan, err := scanState(ctx, root, oc)
	if err != nil {
		return nil, err
	}
	if err := anyStructuralErrors(scan, true); err != nil {
		return nil, err
	}
	if len(scan.corrupt) > 0 || len(scan.pinCorrupt) > 0 {
		return nil, errStateCorrupt("durable state contains corrupt files; run repair --quarantine before cache maintenance", nil)
	}
	refs := buildCacheRefs(scan, oc.Now)
	if err := protectSourceStateRefs(ctx, root, refs, oc); err != nil {
		return nil, err
	}
	return refs, nil
}

func executeCacheMaintenance(ctx context.Context, cfg Options) ([]ActionRecord, *CacheUsage, error) {
	root, exists, err := openPrivateRoot(cfg.CacheRoot)
	if err != nil {
		return nil, nil, err
	}
	if !exists {
		return []ActionRecord{}, &CacheUsage{Schema: CacheUsageSchema, ComputedAt: formatTimestamp(cfg.Now().UTC())}, nil
	}
	defer root.close()

	// Exclusive cache-maintenance lock first (global maintenance lock .lock).
	unlock, err := acquireRootLock(ctx, root, "", ".lock", cfg.LockTimeout)
	if err != nil {
		return nil, nil, err
	}
	defer unlock()

	// Briefly snapshot durable-state references under the state lock, then
	// release it before any cache scanning/cleanup (short lock sections only).
	refs, err := snapshotRefsUnderStateLock(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	oc := toObjectsConfig(cfg)
	return runCacheMaintenance(ctx, root, refs, cfg, oc, true)
}

func snapshotRefsUnderStateLock(ctx context.Context, cfg Options) (*cacheRefs, error) {
	stateRoot, exists, err := openPrivateRoot(cfg.StateRoot)
	if err != nil {
		return nil, err
	}
	if !exists {
		return buildCacheRefs(&stateScan{}, cfg.Now()), nil
	}
	defer stateRoot.close()
	unlock, err := acquireRootLock(ctx, stateRoot, "locks", "state.lock", cfg.LockTimeout)
	if err != nil {
		return nil, err
	}
	defer unlock()
	oc := toObjectsConfig(cfg)
	scan, err := scanState(ctx, stateRoot, oc)
	if err != nil {
		return nil, err
	}
	if err := anyStructuralErrors(scan, true); err != nil {
		return nil, err
	}
	if len(scan.corrupt) > 0 || len(scan.pinCorrupt) > 0 {
		return nil, errStateCorrupt("durable state contains corrupt files; run repair --quarantine before cache maintenance", nil)
	}
	refs := buildCacheRefs(scan, oc.Now)
	if err := protectSourceStateRefs(ctx, stateRoot, refs, oc); err != nil {
		return nil, err
	}
	return refs, nil
}

// protectSourceStateRefs reads valid pscku.source.state.v1 records under
// <state>/sources/<id>.json and marks their accepted manifest and signature
// blobs as cache references. The sources directory is read-only here. Any
// corrupt, unsupported, or insecure source state fails closed so cache
// maintenance never deletes a potentially referenced external snapshot blob.
func protectSourceStateRefs(ctx context.Context, stateRoot *fsDir, refs *cacheRefs, cfg *ObjectsConfig) error {
	meta, err := lstatEntry(stateRoot, "sources")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return errIO("inspect sources directory", err)
	}
	if err := checkPrivateSourceDir("sources", meta); err != nil {
		return err
	}
	dir, err := stateRoot.openChildDir("sources", false)
	if err != nil {
		return err
	}
	defer dir.close()
	info, err := dir.file.Stat()
	if err != nil {
		return errIO("stat sources directory", err)
	}
	openedMeta, err := makeMeta(info)
	if err != nil {
		return errEnvironmentPermission("inspect sources directory", err)
	}
	if err := checkPrivateSourceDir("sources", openedMeta); err != nil {
		return err
	}

	lim := &scanLimits{maxEntries: cfg.MaxEntries, maxDepth: cfg.MaxDepth}
	names, err := dir.listNamesSorted(ctx, lim.remainingNames())
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := lim.add(ctx); err != nil {
			return err
		}
		rel := "sources/" + name
		if name == "locks" {
			if err := validateSourceLocksDir(ctx, dir, lim); err != nil {
				return err
			}
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			return errStateCorrupt(fmt.Sprintf("source state entry %q must be named <valid-id>.json", rel), nil)
		}
		sourceID := strings.TrimSuffix(name, ".json")
		if !externalsource.ValidSourceID(sourceID) {
			return errStateCorrupt(fmt.Sprintf("source state entry %q has an invalid source id", rel), nil)
		}
		m, err := lstatEntry(dir, name)
		if err != nil {
			return errIO("inspect source state entry "+rel, err)
		}
		if err := checkPrivateSourceFile(rel, m); err != nil {
			return err
		}
		if m.size < 0 || m.size > externalsource.MaxStateBytes {
			return errStateCorrupt(fmt.Sprintf("source state %q exceeds maximum size", rel), nil)
		}
		f, fm, err := dir.openRegularRead(name)
		if err != nil {
			if IsCode(err, CodeEnvironmentPermission) {
				return err
			}
			return errIO("open source state "+rel, err)
		}
		if err := checkPrivateSourceFile(rel, fm); err != nil {
			_ = f.Close()
			return err
		}
		data, rerr := io.ReadAll(io.LimitReader(f, externalsource.MaxStateBytes+1))
		cerr := f.Close()
		if rerr != nil {
			return errIO("read source state "+rel, rerr)
		}
		if cerr != nil {
			return errIO("close source state "+rel, cerr)
		}
		if len(data) > externalsource.MaxStateBytes {
			return errStateCorrupt(fmt.Sprintf("source state %q exceeds maximum size", rel), nil)
		}
		st, derr := externalsource.DecodeState(data)
		if derr != nil {
			return errStateCorrupt(fmt.Sprintf("source state %q is corrupt or unsupported", rel), derr)
		}
		if verr := externalsource.ValidateState(st, sourceID); verr != nil {
			return errStateCorrupt(fmt.Sprintf("source state %q does not match its filename source id", rel), verr)
		}
		refs.digests[st.ManifestBlob] = true
		refs.digests[st.SignatureBlob] = true
	}
	return nil
}

// validateSourceLocksDir validates the optional legacy/known
// <state>/sources/locks directory. Persistent per-source lock files are
// immutable coordination sidecars: repair accepts them only when both the
// directory and every entry satisfy the same private ownership, mode, link,
// and non-symlink constraints as source state files. Any unexpected entry
// fails closed without following symlinks or mutating state.
func validateSourceLocksDir(ctx context.Context, sourcesDir *fsDir, lim *scanLimits) error {
	const rel = "sources/locks"
	meta, err := lstatEntry(sourcesDir, "locks")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return errIO("inspect source locks directory", err)
	}
	if err := checkPrivateSourceDir(rel, meta); err != nil {
		return err
	}
	lockDir, err := sourcesDir.openChildDir("locks", false)
	if err != nil {
		return err
	}
	defer lockDir.close()
	info, err := lockDir.file.Stat()
	if err != nil {
		return errIO("stat source locks directory", err)
	}
	openedMeta, err := makeMeta(info)
	if err != nil {
		return errEnvironmentPermission("inspect source locks directory", err)
	}
	if err := checkPrivateSourceDir(rel, openedMeta); err != nil {
		return err
	}
	names, err := lockDir.listNamesSorted(ctx, lim.remainingNames())
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := lim.add(ctx); err != nil {
			return err
		}
		entryRel := rel + "/" + name
		if !validSourceLockEntryName(name) {
			return errStateCorrupt(fmt.Sprintf("source lock entry %q must be named source-<valid-id>.lock", entryRel), nil)
		}
		m, err := lstatEntry(lockDir, name)
		if err != nil {
			return errIO("inspect source lock entry "+entryRel, err)
		}
		if err := checkPrivateSourceFile(entryRel, m); err != nil {
			return err
		}
	}
	return nil
}

func validSourceLockEntryName(name string) bool {
	if !strings.HasPrefix(name, "source-") || !strings.HasSuffix(name, ".lock") {
		return false
	}
	sourceID := strings.TrimSuffix(strings.TrimPrefix(name, "source-"), ".lock")
	return externalsource.ValidSourceID(sourceID)
}

func checkPrivateSourceDir(rel string, m fileMeta) error {
	if m.symlink() {
		return errEnvironmentPermission(fmt.Sprintf("source state directory %q is a symlink", rel), nil)
	}
	if !m.dir() {
		return errEnvironmentPermission(fmt.Sprintf("source state path %q is not a directory", rel), nil)
	}
	if m.uid != uint32(os.Geteuid()) {
		return errEnvironmentPermission(fmt.Sprintf("source state directory %q is owned by uid %d, want %d", rel, m.uid, os.Geteuid()), nil)
	}
	if m.perm != 0o700 || m.mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errEnvironmentPermission(fmt.Sprintf("source state directory %q has mode %04o, want 0700", rel, m.perm), nil)
	}
	return nil
}

func checkPrivateSourceFile(rel string, m fileMeta) error {
	if m.symlink() {
		return errEnvironmentPermission(fmt.Sprintf("source state file %q is a symlink", rel), nil)
	}
	if !m.regular() {
		return errEnvironmentPermission(fmt.Sprintf("source state entry %q is not a regular file", rel), nil)
	}
	if m.uid != uint32(os.Geteuid()) {
		return errEnvironmentPermission(fmt.Sprintf("source state file %q is owned by uid %d, want %d", rel, m.uid, os.Geteuid()), nil)
	}
	if m.nlink != 1 {
		return errEnvironmentPermission(fmt.Sprintf("source state file %q has %d links, want 1", rel, m.nlink), nil)
	}
	if m.perm != 0o600 || m.mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errEnvironmentPermission(fmt.Sprintf("source state file %q has mode %04o, want 0600", rel, m.perm), nil)
	}
	return nil
}

type blobInfo struct {
	Rel    string
	Digest string
	Size   int64
	Mod    time.Time
}

type cacheRun struct {
	ctx     context.Context
	root    *fsDir
	refs    *cacheRefs
	cfg     Options
	oc      *ObjectsConfig
	apply   bool
	lim     *scanLimits
	recs    []ActionRecord
	now     time.Time
	qwriter *cacheQuarantine
}

type cacheQuarantine struct {
	root  *fsDir
	qroot *fsDir
}

func (cq *cacheQuarantine) ensure() (*fsDir, error) {
	if cq.qroot != nil {
		return cq.qroot, nil
	}
	q, err := cq.root.openChildDir("quarantine", true)
	if err != nil {
		return nil, err
	}
	cq.qroot = q
	return q, nil
}

func (cq *cacheQuarantine) close() {
	if cq.qroot != nil {
		cq.qroot.close()
		cq.qroot = nil
	}
}

func runCacheMaintenance(ctx context.Context, root *fsDir, refs *cacheRefs, cfg Options, oc *ObjectsConfig, apply bool) ([]ActionRecord, *CacheUsage, error) {
	cr := &cacheRun{
		ctx:   ctx,
		root:  root,
		refs:  refs,
		cfg:   cfg,
		oc:    oc,
		apply: apply,
		lim:   &scanLimits{maxEntries: oc.MaxEntries, maxDepth: oc.MaxDepth},
		now:   oc.Now,
	}
	cr.qwriter = &cacheQuarantine{root: root}
	defer cr.qwriter.close()

	// Known cache directories: if present they must be private directories, not
	// symlinks. Missing directories are simply empty.
	for _, name := range []string{"tmp", "workspaces", "blobs", "entries", "quarantine"} {
		if err := cr.checkOptionalDir(name); err != nil {
			return nil, nil, err
		}
	}
	if err := cr.checkOptionalAURRPCEDir(); err != nil {
		return nil, nil, err
	}

	// 1. tmp/ leftovers: remove owned temp files/dirs; quarantine symlinks and
	// unexpected types without following them.
	if err := cr.processRemovableTree("tmp", nil); err != nil {
		return nil, nil, err
	}

	// 2. workspaces/: remove unreferenced owned workspaces; preserve those
	// referenced by unresolved operations or active pins/leases.
	if err := cr.processRemovableTree("workspaces", refs.workspaces); err != nil {
		return nil, nil, err
	}

	// 3. blobs/: validate content hashes; corrupt or malformed items are
	// quarantined, valid blobs are remembered for reference/orphan checks.
	blobs, corruptDigests, err := cr.processBlobs()
	if err != nil {
		return nil, nil, err
	}

	// 4. entries/: validate metadata and references; corrupt/dangling entries
	// are quarantined with reason records, valid ones keep their blobs live.
	referencedByEntries, err := cr.processEntries(blobs, corruptDigests)
	if err != nil {
		return nil, nil, err
	}

	// 5. orphan blobs: valid blobs not referenced by a valid entry, unresolved
	// operation artifact, or active pin/lease are removed (respecting grace).
	for _, b := range blobs {
		if err := ctx.Err(); err != nil {
			return cr.recs, nil, errCancelled("repair cancelled during cache maintenance", err)
		}
		if referencedByEntries[b.Digest] || refs.digests[b.Digest] {
			continue
		}
		if cr.cfg.OrphanGrace > 0 && cr.now.Sub(b.Mod) < cr.cfg.OrphanGrace {
			continue
		}
		if cr.apply {
			parentRel, base := splitRel(b.Rel)
			parent, err := openRelativeDir(root, parentRel, false)
			if err != nil {
				return cr.recs, nil, err
			}
			err = unlinkEntry(parent, base)
			if parent != root {
				parent.close()
			}
			if err != nil {
				return cr.recs, nil, err
			}
		}
		cr.recs = append(cr.recs, ActionRecord{Action: ActionCacheMaintenance, Target: b.Rel, Result: "ok"})
	}

	// 6. Recompute usage from real regular files and persist derived usage.json.
	usage, err := cr.computeUsage()
	if err != nil {
		return cr.recs, nil, err
	}
	if cr.apply {
		data, merr := json.MarshalIndent(usage, "", "  ")
		if merr != nil {
			return cr.recs, nil, errIO("encode cache usage", merr)
		}
		data = append(data, '\n')
		if err := writeFileAtomic(root, "usage.json", data, true); err != nil {
			return cr.recs, nil, err
		}
	}
	cr.recs = append(cr.recs, ActionRecord{Action: ActionCacheMaintenance, Target: "usage", Result: "ok"})
	return cr.recs, usage, nil
}

func (cr *cacheRun) checkOptionalDir(name string) error {
	m, err := lstatEntry(cr.root, name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return errIO("inspect cache directory "+name, err)
	}
	if m.uid != uint32(os.Geteuid()) {
		return errEnvironmentPermission(fmt.Sprintf("cache entry %q is not owned by the invoking user", name), nil)
	}
	if m.symlink() || !m.dir() {
		return errEnvironmentPermission(fmt.Sprintf("cache path %q is not a private directory", name), nil)
	}
	if m.perm&0o022 != 0 {
		return errEnvironmentPermission(fmt.Sprintf("cache directory %q has group/world write permissions (%04o)", name, m.perm), nil)
	}
	return nil
}

func checkPrivateAURRPCEDirMeta(rel string, m fileMeta) error {
	if m.symlink() {
		return errEnvironmentPermission(fmt.Sprintf("directory %q is a symlink", rel), nil)
	}
	if !m.dir() {
		return errEnvironmentPermission(fmt.Sprintf("path %q is not a directory", rel), nil)
	}
	if m.uid != uint32(os.Geteuid()) {
		return errEnvironmentPermission(fmt.Sprintf("directory %q is owned by uid %d, want %d", rel, m.uid, os.Geteuid()), nil)
	}
	if m.perm != 0o700 || m.mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errEnvironmentPermission(fmt.Sprintf("directory %q has mode %04o, want exactly 0700", rel, m.perm), nil)
	}
	return nil
}

// checkPrivateAURRPCFile enforces the strict v0.3 new-entry metadata
// invariants: regular single-link euid-owned file with exact 0600 mode and no
// setuid/setgid/sticky bits, never a symlink.
func checkPrivateAURRPCFile(rel string, m fileMeta) error {
	if m.symlink() {
		return errEnvironmentPermission(fmt.Sprintf("aur-rpc entry %q is a symlink", rel), nil)
	}
	if !m.regular() {
		return errEnvironmentPermission(fmt.Sprintf("aur-rpc entry %q is not a regular file", rel), nil)
	}
	if m.uid != uint32(os.Geteuid()) {
		return errEnvironmentPermission(fmt.Sprintf("aur-rpc entry %q is owned by uid %d, want %d", rel, m.uid, os.Geteuid()), nil)
	}
	if m.nlink != 1 {
		return errEnvironmentPermission(fmt.Sprintf("aur-rpc entry %q has %d links, want 1", rel, m.nlink), nil)
	}
	if m.perm != 0o600 || m.mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errEnvironmentPermission(fmt.Sprintf("aur-rpc entry %q has mode %04o, want exactly 0600", rel, m.perm), nil)
	}
	return nil
}

// checkOptionalAURRPCEDir validates an existing entries/aur-rpc directory as a
// real private 0700 euid-owned directory with no symlink or special bits
// before any cache mutation occurs. A missing directory is allowed; it is
// never created by repair.
func (cr *cacheRun) checkOptionalAURRPCEDir() error {
	meta, err := lstatEntry(cr.root, "entries")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return errIO("inspect entries directory", err)
	}
	if meta.symlink() || !meta.dir() {
		return errEnvironmentPermission("entries path is not a private directory", nil)
	}
	entriesDir, err := cr.root.openChildDir("entries", false)
	if err != nil {
		return err
	}
	defer entriesDir.close()
	m, err := lstatEntry(entriesDir, "aur-rpc")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return errIO("inspect entries/aur-rpc directory", err)
	}
	if err := checkPrivateAURRPCEDirMeta("entries/aur-rpc", m); err != nil {
		return err
	}
	sub, err := entriesDir.openChildDir("aur-rpc", false)
	if err != nil {
		return err
	}
	defer sub.close()
	info, err := sub.file.Stat()
	if err != nil {
		return errIO("stat entries/aur-rpc directory", err)
	}
	om, err := makeMeta(info)
	if err != nil {
		return errEnvironmentPermission("inspect entries/aur-rpc directory", err)
	}
	return checkPrivateAURRPCEDirMeta("entries/aur-rpc", om)
}

func checkCacheKnownEntryMode(rel string, m fileMeta) error {
	if m.uid != uint32(os.Geteuid()) {
		return errEnvironmentPermission(fmt.Sprintf("%q is not owned by the invoking user", rel), nil)
	}
	if (m.regular() || m.dir()) && m.perm&0o022 != 0 {
		return errEnvironmentPermission(fmt.Sprintf("%q has group/world write permissions (%04o)", rel, m.perm), nil)
	}
	return nil
}

func protectedBasename(name string) bool {
	return name == "db.lck"
}

func (cr *cacheRun) quarantineCacheItem(parent *fsDir, name, rel, reason, detail string, size int64, digest string) error {
	if !cr.apply {
		cr.recs = append(cr.recs, ActionRecord{Action: ActionCacheMaintenance, Target: rel, Result: "ok"})
		return nil
	}
	if _, err := cr.qwriter.ensure(); err != nil {
		return err
	}
	q := cr.qwriter.qroot
	var qdir *fsDir
	for i := 0; i < 32; i++ {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			return errIO("generate quarantine id", err)
		}
		qname := "q-" + hex.EncodeToString(b)
		if err := syscall.Mkdirat(q.fd(), qname, 0o700); err != nil {
			if errors.Is(err, syscall.EEXIST) {
				continue
			}
			return errIO("create cache quarantine directory", err)
		}
		opened, err := q.openChildDir(qname, false)
		if err != nil {
			return err
		}
		qdir = opened
		break
	}
	if qdir == nil {
		return errIO("create cache quarantine directory", errors.New("exhausted quarantine id attempts"))
	}
	defer qdir.close()
	if err := qdir.file.Chmod(0o700); err != nil {
		return errIO("chmod cache quarantine directory", err)
	}
	reasonRec := QuarantineReason{
		Schema:        QuarantineReasonSchema,
		OriginalPath:  rel,
		Reason:        reason,
		Detail:        sanitizeDetail(detail),
		Size:          size,
		SHA256:        digest,
		QuarantinedAt: formatTimestamp(cr.now),
	}
	data, err := json.MarshalIndent(reasonRec, "", "  ")
	if err != nil {
		return errIO("encode cache quarantine reason", err)
	}
	data = append(data, '\n')
	if err := writeFileAtomic(qdir, "reason.json", data, false); err != nil {
		return err
	}
	if err := syscall.Renameat(parent.fd(), name, qdir.fd(), "item"); err != nil {
		return errIO(fmt.Sprintf("move %q to cache quarantine", rel), err)
	}
	if err := parent.file.Sync(); err != nil {
		return errIO("fsync cache source directory", err)
	}
	if err := qdir.file.Sync(); err != nil {
		return errIO("fsync cache quarantine directory", err)
	}
	if err := q.file.Sync(); err != nil {
		return errIO("fsync cache quarantine root", err)
	}
	cr.recs = append(cr.recs, ActionRecord{Action: ActionCacheMaintenance, Target: rel, Result: "ok"})
	return nil
}

func (cr *cacheRun) processRemovableTree(area string, protected map[string]bool) error {
	meta, err := lstatEntry(cr.root, area)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return errIO("inspect cache directory "+area, err)
	}
	if meta.symlink() || !meta.dir() {
		return errEnvironmentPermission(fmt.Sprintf("cache path %q is not a private directory", area), nil)
	}
	dir, err := cr.root.openChildDir(area, false)
	if err != nil {
		return err
	}
	defer dir.close()
	names, err := dir.listNamesSorted(cr.ctx, cr.lim.remainingNames())
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := cr.lim.add(cr.ctx); err != nil {
			return err
		}
		if protectedBasename(name) {
			continue
		}
		if protected != nil && protected[name] {
			continue
		}
		rel := area + "/" + name
		m, err := lstatEntry(dir, name)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return errIO("inspect cache entry "+rel, err)
		}
		if err := checkCacheKnownEntryMode(rel, m); err != nil {
			return err
		}
		if m.symlink() {
			if err := cr.quarantineCacheItem(dir, name, rel, "symlink", "unexpected symlink in cache transient area", 0, ""); err != nil {
				return err
			}
			continue
		}
		if m.regular() {
			if cr.apply {
				if err := unlinkEntry(dir, name); err != nil {
					return err
				}
			}
			cr.recs = append(cr.recs, ActionRecord{Action: ActionCacheMaintenance, Target: rel, Result: "ok"})
			continue
		}
		if !m.dir() {
			if err := cr.quarantineCacheItem(dir, name, rel, "unexpected_type", "unexpected non-regular file in cache transient area", m.size, ""); err != nil {
				return err
			}
			continue
		}
		kept, err := cr.clearOwnedDir(dir, name, rel, 1)
		if err != nil {
			return err
		}
		if kept {
			continue
		}
		if cr.apply {
			if err := removeEmptyDir(filepath.Join(dir.path, name)); err != nil {
				return err
			}
		}
		cr.recs = append(cr.recs, ActionRecord{Action: ActionCacheMaintenance, Target: rel, Result: "ok"})
	}
	return nil
}

// clearOwnedDir removes regular files and nested directories under dir/name; it
// quarantines symlinks and non-regular entries instead of following them. It
// returns kept=true when a protected sentinel was encountered and left intact.
func (cr *cacheRun) clearOwnedDir(parent *fsDir, name, rel string, depth int) (bool, error) {
	if depth > cr.oc.MaxDepth {
		return false, errIO("cache cleanup exceeded maximum depth", nil)
	}
	sub, err := parent.openChildDir(name, false)
	if err != nil {
		return false, err
	}
	defer sub.close()
	names, err := sub.listNamesSorted(cr.ctx, cr.lim.remainingNames())
	if err != nil {
		return false, err
	}
	kept := false
	for _, n := range names {
		if err := cr.lim.add(cr.ctx); err != nil {
			return false, err
		}
		if protectedBasename(n) {
			kept = true
			continue
		}
		childRel := rel + "/" + n
		m, err := lstatEntry(sub, n)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return false, errIO("inspect cache entry "+childRel, err)
		}
		if err := checkCacheKnownEntryMode(childRel, m); err != nil {
			return false, err
		}
		if m.symlink() {
			if err := cr.quarantineCacheItem(sub, n, childRel, "symlink", "unexpected symlink in cache transient tree", 0, ""); err != nil {
				return false, err
			}
			continue
		}
		if m.regular() {
			if cr.apply {
				if err := unlinkEntry(sub, n); err != nil {
					return false, err
				}
			}
			continue
		}
		if !m.dir() {
			if err := cr.quarantineCacheItem(sub, n, childRel, "unexpected_type", "unexpected non-regular entry in cache transient tree", m.size, ""); err != nil {
				return false, err
			}
			continue
		}
		childKept, err := cr.clearOwnedDir(sub, n, childRel, depth+1)
		if err != nil {
			return false, err
		}
		if childKept {
			kept = true
			continue
		}
		if cr.apply {
			if err := removeEmptyDir(filepath.Join(sub.path, n)); err != nil {
				return false, err
			}
		}
	}
	return kept, nil
}

func (cr *cacheRun) processBlobs() ([]blobInfo, map[string]bool, error) {
	corruptDigests := make(map[string]bool)
	meta, err := lstatEntry(cr.root, "blobs")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, corruptDigests, nil
		}
		return nil, nil, errIO("inspect blobs directory", err)
	}
	if meta.symlink() || !meta.dir() {
		return nil, nil, errEnvironmentPermission("blobs path is not a private directory", nil)
	}
	dir, err := cr.root.openChildDir("blobs", false)
	if err != nil {
		return nil, nil, err
	}
	defer dir.close()
	var blobs []blobInfo
	names, err := dir.listNamesSorted(cr.ctx, cr.lim.remainingNames())
	if err != nil {
		return nil, nil, err
	}
	for _, name := range names {
		if err := cr.lim.add(cr.ctx); err != nil {
			return nil, nil, err
		}
		rel := "blobs/" + name
		m, err := lstatEntry(dir, name)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, nil, errIO("inspect blob entry "+rel, err)
		}
		if err := checkCacheKnownEntryMode(rel, m); err != nil {
			return nil, nil, err
		}
		if protectedBasename(name) {
			continue
		}
		if m.symlink() {
			if err := cr.quarantineCacheItem(dir, name, rel, "symlink", "symlink in blob store", 0, ""); err != nil {
				return nil, nil, err
			}
			continue
		}
		if name != "sha256" {
			sha := ""
			if m.regular() {
				sha = hashFileStream(cr.ctx, dir, name, m.size)
			}
			if err := cr.quarantineCacheItem(dir, name, rel, "invalid_name", "blob store entry is not the canonical sha256 directory", m.size, sha); err != nil {
				return nil, nil, err
			}
			continue
		}
		if !m.dir() {
			sha := ""
			if m.regular() {
				sha = hashFileStream(cr.ctx, dir, name, m.size)
			}
			if err := cr.quarantineCacheItem(dir, name, rel, "unexpected_type", "blobs/sha256 is not a directory", m.size, sha); err != nil {
				return nil, nil, err
			}
			continue
		}
		shaDir, err := dir.openChildDir(name, false)
		if err != nil {
			return nil, nil, err
		}
		err = cr.scanSha256Dir(shaDir, "blobs/sha256", &blobs, corruptDigests)
		shaDir.close()
		if err != nil {
			return nil, nil, err
		}
	}
	sort.Slice(blobs, func(i, j int) bool { return blobs[i].Rel < blobs[j].Rel })
	return blobs, corruptDigests, nil
}

// scanSha256Dir walks the canonical blobs/sha256/<2-lowercase-hex> shard
// directories. Non-canonical entries are quarantined rather than followed.
func (cr *cacheRun) scanSha256Dir(dir *fsDir, relPrefix string, blobs *[]blobInfo, corruptDigests map[string]bool) error {
	names, err := dir.listNamesSorted(cr.ctx, cr.lim.remainingNames())
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := cr.lim.add(cr.ctx); err != nil {
			return err
		}
		rel := relPrefix + "/" + name
		m, err := lstatEntry(dir, name)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return errIO("inspect blob shard "+rel, err)
		}
		if err := checkCacheKnownEntryMode(rel, m); err != nil {
			return err
		}
		if protectedBasename(name) {
			continue
		}
		if m.symlink() {
			if err := cr.quarantineCacheItem(dir, name, rel, "symlink", "symlink in blob store", 0, ""); err != nil {
				return err
			}
			continue
		}
		if !validLowerHex(name, 2) {
			sha := ""
			if m.regular() {
				sha = hashFileStream(cr.ctx, dir, name, m.size)
			}
			if err := cr.quarantineCacheItem(dir, name, rel, "invalid_name", "blob shard name is not two lowercase hex characters", m.size, sha); err != nil {
				return err
			}
			continue
		}
		if !m.dir() {
			sha := ""
			if m.regular() {
				sha = hashFileStream(cr.ctx, dir, name, m.size)
			}
			if err := cr.quarantineCacheItem(dir, name, rel, "unexpected_type", "blob shard is not a directory", m.size, sha); err != nil {
				return err
			}
			continue
		}
		prefixDir, err := dir.openChildDir(name, false)
		if err != nil {
			return err
		}
		err = cr.scanBlobPrefixDir(prefixDir, rel, name, blobs, corruptDigests)
		prefixDir.close()
		if err != nil {
			return err
		}
	}
	return nil
}

// scanBlobPrefixDir validates blob files named <62-lowercase-hex> below one
// two-character shard directory. The full digest is prefix+basename and must
// equal the SHA-256 of the blob contents.
func (cr *cacheRun) scanBlobPrefixDir(dir *fsDir, relPrefix, prefix string, blobs *[]blobInfo, corruptDigests map[string]bool) error {
	names, err := dir.listNamesSorted(cr.ctx, cr.lim.remainingNames())
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := cr.lim.add(cr.ctx); err != nil {
			return err
		}
		rel := relPrefix + "/" + name
		m, err := lstatEntry(dir, name)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return errIO("inspect blob entry "+rel, err)
		}
		if err := checkCacheKnownEntryMode(rel, m); err != nil {
			return err
		}
		if protectedBasename(name) {
			continue
		}
		if m.symlink() {
			if err := cr.quarantineCacheItem(dir, name, rel, "symlink", "symlink in blob store", 0, ""); err != nil {
				return err
			}
			continue
		}
		if m.dir() {
			if err := cr.quarantineCacheItem(dir, name, rel, "unexpected_type", "unexpected directory in blob shard", 0, ""); err != nil {
				return err
			}
			continue
		}
		if !m.regular() {
			if err := cr.quarantineCacheItem(dir, name, rel, "unexpected_type", "non-regular entry in blob store", m.size, ""); err != nil {
				return err
			}
			continue
		}
		if !validLowerHex(name, 62) {
			sha := hashFileStream(cr.ctx, dir, name, m.size)
			if err := cr.quarantineCacheItem(dir, name, rel, "invalid_name", "blob basename is not the canonical 62 lowercase hex suffix", m.size, sha); err != nil {
				return err
			}
			continue
		}
		full := prefix + name
		if m.nlink != 1 {
			corruptDigests[full] = true
			if err := cr.quarantineCacheItem(dir, name, rel, "hardlink", fmt.Sprintf("blob file has %d links, want 1", m.nlink), m.size, ""); err != nil {
				return err
			}
			continue
		}
		actual, readErr := hashFileAt(cr.ctx, dir, name)
		if readErr != nil {
			return readErr
		}
		if actual != full {
			corruptDigests[full] = true
			if err := cr.quarantineCacheItem(dir, name, rel, "digest_mismatch", "blob content does not match its digest path", m.size, actual); err != nil {
				return err
			}
			continue
		}
		*blobs = append(*blobs, blobInfo{Rel: rel, Digest: full, Size: m.size, Mod: m.modTime})
	}
	return nil
}

func hashFileAt(ctx context.Context, dir *fsDir, name string) (string, error) {
	f, _, err := dir.openRegularRead(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 64*1024)
	for {
		if err := ctx.Err(); err != nil {
			return "", errCancelled("repair cancelled while hashing cache blob", err)
		}
		n, rerr := f.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "", errIO(fmt.Sprintf("read cache blob %q", filepath.Join(dir.path, name)), rerr)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hashFileStream(ctx context.Context, dir *fsDir, name string, size int64) string {
	if size > DefaultMaxRecordBytes {
		return ""
	}
	data, _, err := readRegularBounded(dir, name, DefaultMaxRecordBytes)
	if err != nil {
		return ""
	}
	if err := ctx.Err(); err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (cr *cacheRun) processEntries(blobs []blobInfo, corruptDigests map[string]bool) (map[string]bool, error) {
	referenced := make(map[string]bool)
	meta, err := lstatEntry(cr.root, "entries")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return referenced, nil
		}
		return nil, errIO("inspect entries directory", err)
	}
	if meta.symlink() || !meta.dir() {
		return nil, errEnvironmentPermission("entries path is not a private directory", nil)
	}
	dir, err := cr.root.openChildDir("entries", false)
	if err != nil {
		return nil, err
	}
	defer dir.close()
	blobByDigest := make(map[string]blobInfo, len(blobs))
	for _, b := range blobs {
		if _, ok := blobByDigest[b.Digest]; !ok {
			blobByDigest[b.Digest] = b
		}
	}
	if err := cr.walkEntries(dir, "entries", 0, blobByDigest, corruptDigests, referenced); err != nil {
		return nil, err
	}
	return referenced, nil
}

func (cr *cacheRun) walkEntries(dir *fsDir, relPrefix string, depth int, blobs map[string]blobInfo, corruptDigests map[string]bool, referenced map[string]bool) error {
	if depth > cr.oc.MaxDepth {
		return errIO("entry scan exceeded maximum depth", nil)
	}
	names, err := dir.listNamesSorted(cr.ctx, cr.lim.remainingNames())
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := cr.lim.add(cr.ctx); err != nil {
			return err
		}
		rel := relPrefix + "/" + name
		m, err := lstatEntry(dir, name)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return errIO("inspect cache entry "+rel, err)
		}
		if err := checkCacheKnownEntryMode(rel, m); err != nil {
			return err
		}
		if protectedBasename(name) {
			continue
		}
		if relPrefix == "entries" && name == cacheentry.KindAURRPC {
			if err := checkPrivateAURRPCEDirMeta(rel, m); err != nil {
				return err
			}
			sub, err := dir.openChildDir(name, false)
			if err != nil {
				return err
			}
			info, serr := sub.file.Stat()
			if serr != nil {
				sub.close()
				return errIO("stat entries/aur-rpc directory", serr)
			}
			om, merr := makeMeta(info)
			if merr != nil {
				sub.close()
				return errEnvironmentPermission("inspect entries/aur-rpc directory", merr)
			}
			if cerr := checkPrivateAURRPCEDirMeta(rel, om); cerr != nil {
				sub.close()
				return cerr
			}
			err = cr.walkAURRPCEntries(sub, rel, blobs, corruptDigests, referenced)
			sub.close()
			if err != nil {
				return err
			}
			continue
		}
		if m.symlink() {
			if err := cr.quarantineCacheItem(dir, name, rel, "symlink", "symlink in entry metadata store", 0, ""); err != nil {
				return err
			}
			continue
		}
		if m.dir() {
			sub, err := dir.openChildDir(name, false)
			if err != nil {
				return err
			}
			err = cr.walkEntries(sub, rel, depth+1, blobs, corruptDigests, referenced)
			sub.close()
			if err != nil {
				return err
			}
			continue
		}
		if !m.regular() {
			if err := cr.quarantineCacheItem(dir, name, rel, "unexpected_type", "non-regular entry in entry metadata store", m.size, ""); err != nil {
				return err
			}
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			sha := hashFileStream(cr.ctx, dir, name, m.size)
			if err := cr.quarantineCacheItem(dir, name, rel, "invalid_name", "entry metadata filename must end in .json", m.size, sha); err != nil {
				return err
			}
			continue
		}
		if err := checkFileMeta(filepath.Join(dir.path, name), m); err != nil {
			return err
		}
		data, fm, rerr := readRegularBounded(dir, name, cr.oc.MaxRecordBytes)
		if errors.Is(rerr, errOversized) {
			if err := cr.quarantineCacheItem(dir, name, rel, "oversized", sanitizeDetail(rerr.Error()), fm.size, ""); err != nil {
				return err
			}
			continue
		}
		if rerr != nil {
			return rerr
		}
		var ent CacheEntry
		reason, derr := decodeStrictJSON(data, &ent, cr.oc.MaxRecordBytes)
		if derr == nil {
			reason, derr = validateCacheEntry(&ent)
		}
		if derr != nil {
			sum := sha256.Sum256(data)
			if err := cr.quarantineCacheItem(dir, name, rel, reason, sanitizeDetail(derr.Error()), int64(len(data)), hex.EncodeToString(sum[:])); err != nil {
				return err
			}
			continue
		}
		if corruptDigests[ent.Digest] {
			if err := cr.quarantineCacheItem(dir, name, rel, "referenced_blob_corrupt", "entry references a corrupt blob that was quarantined", int64(len(data)), ""); err != nil {
				return err
			}
			continue
		}
		blob, ok := blobs[ent.Digest]
		if !ok {
			if err := cr.quarantineCacheItem(dir, name, rel, "missing_blob", "entry references a missing blob", int64(len(data)), ""); err != nil {
				return err
			}
			continue
		}
		if ent.Size != blob.Size {
			if err := cr.quarantineCacheItem(dir, name, rel, "size_mismatch", fmt.Sprintf("entry size %d does not match blob size %d", ent.Size, blob.Size), int64(len(data)), ""); err != nil {
				return err
			}
			continue
		}
		referenced[ent.Digest] = true
	}
	return nil
}

func (cr *cacheRun) walkAURRPCEntries(dir *fsDir, relPrefix string, blobs map[string]blobInfo, corruptDigests map[string]bool, referenced map[string]bool) error {
	names, err := dir.listNamesSorted(cr.ctx, cr.lim.remainingNames())
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := cr.lim.add(cr.ctx); err != nil {
			return err
		}
		rel := relPrefix + "/" + name
		m, err := lstatEntry(dir, name)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return errIO("inspect aur-rpc entry "+rel, err)
		}
		if err := checkCacheKnownEntryMode(rel, m); err != nil {
			return err
		}
		if protectedBasename(name) {
			continue
		}
		if m.symlink() {
			if err := cr.quarantineCacheItem(dir, name, rel, "symlink", "symlink in aur-rpc entry store", 0, ""); err != nil {
				return err
			}
			continue
		}
		if m.dir() {
			if err := cr.quarantineCacheItem(dir, name, rel, "unexpected_type", "unexpected directory in aur-rpc entry store", 0, ""); err != nil {
				return err
			}
			continue
		}
		if !m.regular() {
			if err := cr.quarantineCacheItem(dir, name, rel, "unexpected_type", "non-regular entry in aur-rpc entry store", m.size, ""); err != nil {
				return err
			}
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			sha := hashFileStream(cr.ctx, dir, name, m.size)
			if err := cr.quarantineCacheItem(dir, name, rel, "invalid_name", "aur-rpc entry metadata filename must end in .json", m.size, sha); err != nil {
				return err
			}
			continue
		}
		key := strings.TrimSuffix(name, ".json")
		if !validLowerHex(key, 64) {
			sha := hashFileStream(cr.ctx, dir, name, m.size)
			if err := cr.quarantineCacheItem(dir, name, rel, "invalid_name", "aur-rpc entry metadata filename must be 64 lowercase hex characters", m.size, sha); err != nil {
				return err
			}
			continue
		}
		expected, perr := cacheentry.EntryRelPath(cacheentry.KindAURRPC, key)
		if perr != nil || expected != rel {
			sha := hashFileStream(cr.ctx, dir, name, m.size)
			if err := cr.quarantineCacheItem(dir, name, rel, "invalid_name", "aur-rpc entry metadata path binding is invalid", m.size, sha); err != nil {
				return err
			}
			continue
		}
		if err := checkPrivateAURRPCFile(rel, m); err != nil {
			return err
		}
		maxRecord := cr.oc.MaxRecordBytes
		if maxRecord <= 0 || maxRecord > cacheentry.MaxEntryRecordBytes {
			maxRecord = cacheentry.MaxEntryRecordBytes
		}
		data, fm, rerr := readRegularBounded(dir, name, maxRecord)
		if errors.Is(rerr, errOversized) {
			detail := sanitizeDetail(rerr.Error())
			if maxRecord == cacheentry.MaxEntryRecordBytes && fm.size > cacheentry.MaxEntryRecordBytes {
				detail = fmt.Sprintf("entry record exceeds %d bytes", cacheentry.MaxEntryRecordBytes)
			}
			if err := cr.quarantineCacheItem(dir, name, rel, "oversized", detail, fm.size, ""); err != nil {
				return err
			}
			continue
		}
		if rerr != nil {
			return rerr
		}
		ent, perr := cacheentry.ParseNewEntry(data, cacheentry.KindAURRPC, key)
		if perr != nil {
			sum := sha256.Sum256(data)
			reason := cacheEntryQuarantineReason(perr)
			if err := cr.quarantineCacheItem(dir, name, rel, reason, sanitizeDetail(perr.Error()), int64(len(data)), hex.EncodeToString(sum[:])); err != nil {
				return err
			}
			continue
		}
		if corruptDigests[ent.Digest] {
			if err := cr.quarantineCacheItem(dir, name, rel, "referenced_blob_corrupt", "entry references a corrupt blob that was quarantined", int64(len(data)), ""); err != nil {
				return err
			}
			continue
		}
		blob, ok := blobs[ent.Digest]
		if !ok {
			if err := cr.quarantineCacheItem(dir, name, rel, "missing_blob", "entry references a missing blob", int64(len(data)), ""); err != nil {
				return err
			}
			continue
		}
		if ent.Size != blob.Size {
			if err := cr.quarantineCacheItem(dir, name, rel, "size_mismatch", fmt.Sprintf("entry size %d does not match blob size %d", ent.Size, blob.Size), int64(len(data)), ""); err != nil {
				return err
			}
			continue
		}
		referenced[ent.Digest] = true
	}
	return nil
}

func cacheEntryQuarantineReason(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "exceeds 16384"), strings.Contains(s, "exceeds 8388608"),
		strings.Contains(s, "entry record exceeds"), strings.Contains(s, "entry record plus blob"),
		strings.Contains(s, "per-entry byte cap"), strings.Contains(s, "entry size must be between"):
		return "oversized"
	case strings.Contains(s, "unknown field"):
		return "unknown_field"
	case strings.Contains(s, "duplicate field"), strings.Contains(s, "duplicate_key"):
		return "duplicate_key"
	case strings.Contains(s, "must not be null"):
		return "null_not_allowed"
	case strings.Contains(s, "trailing data"):
		return "trailing_data"
	case strings.Contains(s, "byte-order mark"), strings.Contains(s, "BOM"):
		return "bom_not_allowed"
	case strings.Contains(s, "not valid UTF-8"):
		return "invalid_utf8"
	case strings.Contains(s, "empty entry record"):
		return "empty_record"
	case strings.Contains(s, "unsupported entry schema"):
		return "schema_mismatch"
	case strings.Contains(s, "malformed"), strings.Contains(s, "must be a JSON object"), strings.Contains(s, "wrong type"), strings.Contains(s, "must be a string"), strings.Contains(s, "must be an integer"), strings.Contains(s, "must be a 64-bit integer"), strings.Contains(s, "object key"):
		return "invalid_json"
	case strings.Contains(s, "created_at"), strings.Contains(s, "fetched_at"), strings.Contains(s, "last_used_at"), strings.Contains(s, "UTC"), strings.Contains(s, "calendar"), strings.Contains(s, "fractional"):
		return "invalid_timestamp"
	default:
		return "invalid_field"
	}
}

func (cr *cacheRun) computeUsage() (*CacheUsage, error) {
	usage := &CacheUsage{
		Schema:     CacheUsageSchema,
		ComputedAt: formatTimestamp(cr.now),
	}
	seen := make(map[[2]uint64]bool)
	var walk func(dir *fsDir, relPrefix string, depth int) error
	walk = func(dir *fsDir, relPrefix string, depth int) error {
		if depth > cr.oc.MaxDepth {
			return errIO("usage scan exceeded maximum depth", nil)
		}
		names, err := dir.listNamesSorted(cr.ctx, cr.lim.remainingNames())
		if err != nil {
			return err
		}
		for _, name := range names {
			if err := cr.lim.add(cr.ctx); err != nil {
				return err
			}
			if relPrefix == "" && (name == "usage.json" || name == ".lock") {
				continue
			}
			rel := name
			if relPrefix != "" {
				rel = relPrefix + "/" + name
			}
			m, err := lstatEntry(dir, name)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return errIO("inspect cache usage entry "+rel, err)
			}
			if m.symlink() {
				// Never follow symlinks during accounting.
				continue
			}
			if err := checkCacheKnownEntryMode(rel, m); err != nil {
				return err
			}
			if m.dir() {
				sub, err := dir.openChildDir(name, false)
				if err != nil {
					return err
				}
				err = walk(sub, rel, depth+1)
				sub.close()
				if err != nil {
					return err
				}
				continue
			}
			if !m.regular() {
				continue
			}
			key := [2]uint64{m.dev, m.ino}
			if seen[key] {
				continue
			}
			seen[key] = true
			usage.Files++
			usage.Bytes += m.size
		}
		return nil
	}
	if err := walk(cr.root, "", 0); err != nil {
		return nil, err
	}
	return usage, nil
}
