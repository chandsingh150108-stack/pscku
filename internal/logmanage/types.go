package logmanage

// Stream is a closed log stream identifier.
type Stream string

const (
	StreamOperational Stream = "operational"
	StreamAudit       Stream = "audit"
)

// String returns the canonical stream token.
func (s Stream) String() string { return string(s) }

// StatusReport is the exact logs.status data object.
type StatusReport struct {
	Exists         bool          `json:"exists"`
	Truncated      bool          `json:"truncated"`
	ScannedEntries int           `json:"scanned_entries"`
	ScanLimit      int           `json:"scan_limit"`
	UnknownEntries int           `json:"unknown_entries"`
	Streams        StreamsStatus `json:"streams"`
}

type StreamsStatus struct {
	Operational StreamStatus `json:"operational"`
	Audit       StreamStatus `json:"audit"`
}

type StreamStatus struct {
	ActiveExists bool  `json:"active_exists"`
	ActiveBytes  int64 `json:"active_bytes"`
	RotatedFiles int   `json:"rotated_files"`
	RotatedBytes int64 `json:"rotated_bytes"`
	TotalBytes   int64 `json:"total_bytes"`
	LockExists   bool  `json:"lock_exists"`
}

// ShowReport is the exact logs.show data object. Records is always non-nil
// (`[]` when empty).
type ShowReport struct {
	Exists          bool     `json:"exists"`
	Truncated       bool     `json:"truncated"`
	ScannedEntries  int      `json:"scanned_entries"`
	ScanLimit       int      `json:"scan_limit"`
	MaxRecords      int      `json:"max_records"`
	MaxBytes        int64    `json:"max_bytes"`
	ReturnedRecords int      `json:"returned_records"`
	ReturnedBytes   int64    `json:"returned_bytes"`
	UnknownEntries  int      `json:"unknown_entries"`
	Records         []Record `json:"records"`
}

// Record is one validated record entry in deterministic order.
type Record struct {
	Stream Stream  `json:"stream"`
	File   string  `json:"file"` // recognized canonical basename only
	Line   int     `json:"line"` // 1-based line number in that file
	Record Payload `json:"record"`
}

// Payload is the closed canonical validated record. Field order matches
// logging.outputRecord exactly; the reserved legacy path field is absent.
type Payload struct {
	SchemaVersion string `json:"schema_version"`
	TS            string `json:"ts"`
	Level         string `json:"level"`
	Event         string `json:"event"`
	AppVersion    string `json:"app_version"`
	Component     string `json:"component"`
	InvocationID  string `json:"invocation_id,omitempty"`
	Seq           uint64 `json:"seq"`

	Mode             string   `json:"mode,omitempty"`
	Profile          string   `json:"profile,omitempty"`
	Operation        string   `json:"operation,omitempty"`
	Result           string   `json:"result,omitempty"`
	ErrorCode        string   `json:"error_code,omitempty"`
	DurationMS       *int64   `json:"duration_ms,omitempty"`
	ExitCode         *int     `json:"exit_code,omitempty"`
	TargetCount      *int     `json:"target_count,omitempty"`
	Requested        *int     `json:"requested,omitempty"`
	Resolved         *int     `json:"resolved,omitempty"`
	Skipped          *int     `json:"skipped,omitempty"`
	SourceKind       string   `json:"source_kind,omitempty"`
	SourceClass      string   `json:"source_class,omitempty"`
	SourceID         string   `json:"source_id,omitempty"`
	Sandbox          string   `json:"sandbox,omitempty"`
	Backend          string   `json:"backend,omitempty"`
	ArtifactCount    *int     `json:"artifact_count,omitempty"`
	LogRetained      *bool    `json:"log_retained,omitempty"`
	URLOrigin        string   `json:"url_origin,omitempty"`
	Action           string   `json:"action,omitempty"`
	ApprovalKind     string   `json:"approval_kind,omitempty"`
	ApprovalID       string   `json:"approval_id,omitempty"`
	Purpose          string   `json:"purpose,omitempty"`
	PolicyVersion    string   `json:"policy_version,omitempty"`
	Scope            string   `json:"scope,omitempty"`
	DestinationClass string   `json:"destination_class,omitempty"`
	ByteCount        *int64   `json:"byte_count,omitempty"`
	Category         string   `json:"category,omitempty"`
	RecordCount      *int     `json:"record_count,omitempty"`
	Commit           string   `json:"commit,omitempty"`
	PackageBase      string   `json:"package_base,omitempty"`
	ArtifactSHA256   string   `json:"artifact_sha256,omitempty"`
	OverrideKind     string   `json:"override_kind,omitempty"`
	DroppedCount     *int     `json:"dropped_count,omitempty"`
	TargetNames      []string `json:"target_names,omitempty"`

	RedactionVersion string `json:"redaction_version"`
}

// PurgeSummary is the exact nested summary object for dry-run and real purge.
type PurgeSummary struct {
	OperationalFiles        int64 `json:"operational_files"`
	OperationalBytes        int64 `json:"operational_bytes"`
	AuditFiles              int64 `json:"audit_files"`
	AuditBytes              int64 `json:"audit_bytes"`
	TotalFiles              int64 `json:"total_files"`
	TotalBytes              int64 `json:"total_bytes"`
	VanishedFiles           int64 `json:"vanished_files"`
	VanishedBytes           int64 `json:"vanished_bytes"`
	UnknownEntriesPreserved int64 `json:"unknown_entries_preserved"`
	LocksCreated            int   `json:"locks_created"`
}

// PurgeReport is the logs.purge data object (dry-run predicted or real actual).
type PurgeReport struct {
	DryRun  bool         `json:"dry_run"`
	Exists  bool         `json:"exists"`
	Summary PurgeSummary `json:"summary"`
}

// PurgePreview is opaque outside logmanage. Exported fields are for rendering
// only; execution uses only unexported state. A value copy is valid; a
// zero/forged/foreign value has state == nil or mismatched state.logsDir and is
// rejected by Purge as cancelled/plan_changed before locks/creates/unlinks.
type PurgePreview struct {
	Exists  bool
	Summary PurgeSummary
	state   *previewState
}

type dirIdentity struct {
	dev uint64
	ino uint64
}

type leafPlan struct {
	stream Stream
	name   string
	meta   entryMeta
	digest [32]byte
}

type lockSnapshot struct {
	exists bool
	meta   entryMeta
}

type previewState struct {
	valid   bool
	logsDir string
	exists  bool
	dirID   dirIdentity
	leaves  []leafPlan
	locks   [2]lockSnapshot
	unknown int64
	summary PurgeSummary
}
