// Package cachemanage implements the read-only and lifecycle operations for
// the pscku v0.3 cache: bounded status scanning, strict verification with
// findings, deterministic prune planning/preview, and confirmed prune
// execution with preview-drift detection.
//
// All operations are rooted at already-resolved private v1 cache/state roots.
// Read-only operations never create directories, files, locks, temporary
// files, or quarantine entries and never read durable state. Prune planning
// is zero-write; only confirmed real prune execution removes allowlisted
// entries under an exclusive existing-root cache lock.
package cachemanage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"pscku/internal/cache"
	"pscku/internal/cacheentry"
)

const (
	LifecycleMaxScanEntries       = 10000
	LifecycleMaxScanDepth         = 16
	LifecycleMaxReadBytes   int64 = 1073741824 // 1 GiB
	MaxVerifyFindings             = 256
)

// Limits bounds a lifecycle scan/read. Zero or negative values (and values
// above the fixed lifecycle maxima) resolve to the fixed lifecycle bounds;
// positive lower values may be supplied for deterministic fault/limit tests.
type Limits struct {
	MaxScanEntries int
	MaxScanDepth   int
	MaxReadBytes   int64
	MaxFindings    int
	FSOps          *cache.FSOps
}

type StatusReport struct {
	Exists         bool          `json:"exists"`
	Truncated      bool          `json:"truncated"`
	ScannedEntries int           `json:"scanned_entries"`
	ScanLimit      int           `json:"scan_limit"`
	Classes        StatusClasses `json:"classes"`
	Areas          StatusAreas   `json:"areas"`
	TotalFiles     int64         `json:"total_files"`
	TotalBytes     int64         `json:"total_bytes"`
}

type StatusClasses struct {
	AURRPC ClassStatus `json:"aur_rpc"`
}

type ClassStatus struct {
	Entries             int   `json:"entries"`
	EntryBytes          int64 `json:"entry_bytes"`
	ValidEntries        int   `json:"valid_entries"`
	InvalidEntries      int   `json:"invalid_entries"`
	ReferencedBlobs     int   `json:"referenced_blobs"`
	ReferencedBlobBytes int64 `json:"referenced_blob_bytes"`
	MissingBlobs        int   `json:"missing_blobs"`
	TotalBytes          int64 `json:"total_bytes"`
	CapBytes            int64 `json:"cap_bytes"`
	MaxEntryBytes       int64 `json:"max_entry_bytes"`
	OverCap             bool  `json:"over_cap"`
}

type AreaCount struct {
	Files int64 `json:"files"`
	Bytes int64 `json:"bytes"`
}

type StatusAreas struct {
	Blobs      AreaCount `json:"blobs"`
	Entries    AreaCount `json:"entries"`
	Tmp        AreaCount `json:"tmp"`
	Quarantine AreaCount `json:"quarantine"`
	Locks      AreaCount `json:"locks"`
	Other      AreaCount `json:"other"`
}

type VerifyReport struct {
	Exists         bool  `json:"exists"`
	Verified       bool  `json:"verified"`
	CheckedEntries int   `json:"checked_entries"`
	CheckedBlobs   int   `json:"checked_blobs"`
	CheckedBytes   int64 `json:"checked_bytes"`
	ScannedEntries int   `json:"scanned_entries"`
}

type Finding struct {
	Code    string `json:"code"`
	Path    string `json:"path"`
	Message string `json:"message"`
	Digest  string `json:"digest,omitempty"`
}

type PruneSummary struct {
	TempFiles            int64 `json:"temp_files"`
	TempBytes            int64 `json:"temp_bytes"`
	QuarantineEntries    int64 `json:"quarantine_entries"`
	QuarantineBytes      int64 `json:"quarantine_bytes"`
	CorruptEntries       int64 `json:"corrupt_entries"`
	CorruptEntryBytes    int64 `json:"corrupt_entry_bytes"`
	OrphanBlobs          int64 `json:"orphan_blobs"`
	OrphanBlobBytes      int64 `json:"orphan_blob_bytes"`
	EvictedAUREntries    int64 `json:"evicted_aur_entries"`
	EvictedAUREntryBytes int64 `json:"evicted_aur_entry_bytes"`
	EvictedAURBlobBytes  int64 `json:"evicted_aur_blob_bytes"`
	ProtectedBlobs       int64 `json:"protected_blobs"`
	RemainingAUREntries  int64 `json:"remaining_aur_entries"`
	RemainingAURBytes    int64 `json:"remaining_aur_bytes"`
	RemainingAUROverCap  bool  `json:"remaining_aur_over_cap"`
}

type PruneReport struct {
	DryRun  bool         `json:"dry_run"`
	Exists  bool         `json:"exists"`
	Summary PruneSummary `json:"summary"`
}

// Exported handle carrying the preview result; plan items and their fields
// are unexported and cannot be constructed or modified outside cachemanage.
type PrunePreview struct {
	Exists  bool
	Summary PruneSummary
	plan    []prunePlanItem
}

type prunePlanItem struct {
	relPath  string
	kind     string
	category string
	size     int64
	digest   string
	meta     fileMeta
}

// Error is a typed fail-closed lifecycle error carrying a canonical pscku
// error code, bounded non-content fields, and verification/prune details.
type Error struct {
	Code              string
	Operation         string
	IncompleteScan    bool
	ScannedEntries    int
	ScanLimit         int
	ReadLimit         int64
	CheckedEntries    int
	CheckedBlobs      int
	CheckedBytes      int64
	Findings          []Finding
	FindingsTruncated bool
	Reason            string
	Err               error
}

const (
	codeCacheCorrupt          = "cache.corrupt"
	codeCacheLimit            = "cache.limit"
	codeCancelled             = "cancelled"
	codeEnvironmentPermission = "environment.permission"
	codeEnvironmentLockBusy   = "environment.lock_busy"
	codeEnvironmentStateUnav  = "environment.state_unavailable"
	codeIOError               = "io.error"
	codeStateCorrupt          = "state.corrupt"
	codeUsageInvalid          = "usage.invalid_argument"

	opStatus = "cache.status"
	opVerify = "cache.verify"
	opPrune  = "cache.prune"
)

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

// Error returns a bounded description built only from sanitized fields; the
// wrapped cause is never interpolated.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	var b strings.Builder
	b.WriteString("cachemanage: ")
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
	if e.IncompleteScan {
		b.WriteString(" incomplete_scan=true")
	}
	return b.String()
}

// Unwrap exposes the underlying cause for errors.Is/errors.As.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Details returns the exact bounded JSON details object for the error.
func (e *Error) Details() map[string]any {
	if e == nil {
		return map[string]any{}
	}
	if e.Code == codeCacheCorrupt {
		if e.Operation == opPrune {
			scanLimit := e.ScanLimit
			if scanLimit <= 0 {
				scanLimit = LifecycleMaxScanEntries
			}
			readLimit := e.ReadLimit
			if readLimit <= 0 {
				readLimit = LifecycleMaxReadBytes
			}
			return map[string]any{
				"operation":       opPrune,
				"incomplete_scan": e.IncompleteScan,
				"scanned_entries": e.ScannedEntries,
				"scan_limit":      scanLimit,
				"read_limit":      readLimit,
			}
		}
		scanLimit := e.ScanLimit
		if scanLimit <= 0 {
			scanLimit = LifecycleMaxScanEntries
		}
		findings := make([]any, 0, len(e.Findings))
		for _, f := range e.Findings {
			m := map[string]any{
				"code":    f.Code,
				"path":    f.Path,
				"message": f.Message,
			}
			if f.Digest != "" {
				m["digest"] = f.Digest
			}
			findings = append(findings, m)
		}
		return map[string]any{
			"incomplete_scan":    e.IncompleteScan,
			"scanned_entries":    e.ScannedEntries,
			"scan_limit":         scanLimit,
			"checked_entries":    e.CheckedEntries,
			"checked_blobs":      e.CheckedBlobs,
			"checked_bytes":      e.CheckedBytes,
			"findings":           findings,
			"findings_truncated": e.FindingsTruncated,
		}
	}
	d := map[string]any{}
	if op := boundedToken(e.Operation, 64); op != "" {
		d["operation"] = op
	}
	if reason := boundedToken(e.Reason, 64); reason != "" {
		d["reason"] = reason
	}
	return d
}

// MarshalJSON renders the exact bounded details object for this error.
func (e *Error) MarshalJSON() ([]byte, error) {
	return json.Marshal(e.Details())
}

type resolvedLimits struct {
	maxScanEntries int
	maxScanDepth   int
	maxReadBytes   int64
	maxFindings    int
	fs             *fsRunner
}

func resolveLimits(l Limits) resolvedLimits {
	r := resolvedLimits{
		maxScanEntries: l.MaxScanEntries,
		maxScanDepth:   l.MaxScanDepth,
		maxReadBytes:   l.MaxReadBytes,
		maxFindings:    l.MaxFindings,
		fs:             newFSRunner(l.FSOps),
	}
	if r.maxScanEntries <= 0 || r.maxScanEntries > LifecycleMaxScanEntries {
		r.maxScanEntries = LifecycleMaxScanEntries
	}
	if r.maxScanDepth <= 0 || r.maxScanDepth > LifecycleMaxScanDepth {
		r.maxScanDepth = LifecycleMaxScanDepth
	}
	if r.maxReadBytes <= 0 || r.maxReadBytes > LifecycleMaxReadBytes {
		r.maxReadBytes = LifecycleMaxReadBytes
	}
	if r.maxFindings <= 0 || r.maxFindings > MaxVerifyFindings {
		r.maxFindings = MaxVerifyFindings
	}
	return r
}

// ---------------------------------------------------------------------------
// Injectable filesystem seam with bounded relative labels
// ---------------------------------------------------------------------------

type fsRunner struct {
	ops cache.FSOps
}

func newFSRunner(in *cache.FSOps) *fsRunner {
	def := cache.DefaultFSOps()
	out := def
	if in != nil {
		out = *in
		if out.OpenAt == nil {
			out.OpenAt = def.OpenAt
		}
		if out.Write == nil {
			out.Write = def.Write
		}
		if out.Fchmod == nil {
			out.Fchmod = def.Fchmod
		}
		if out.Fsync == nil {
			out.Fsync = def.Fsync
		}
		if out.FsyncDir == nil {
			out.FsyncDir = def.FsyncDir
		}
		if out.Close == nil {
			out.Close = def.Close
		}
		if out.RenameAt == nil {
			out.RenameAt = def.RenameAt
		}
		if out.UnlinkAt == nil {
			out.UnlinkAt = def.UnlinkAt
		}
		if out.Random == nil {
			out.Random = def.Random
		}
	}
	return &fsRunner{ops: out}
}

func (f *fsRunner) emit(call cache.FSCall) {
	if f.ops.Trace != nil {
		f.ops.Trace(call)
	}
}

func (f *fsRunner) openAt(dirfd int, dir, name string, flags int, mode uint32) (int, error) {
	fd, err := f.ops.OpenAt(dirfd, name, flags, mode)
	f.emit(cache.FSCall{Op: "openat", Dir: dir, Path: name, Flags: flags, Mode: mode, Err: err})
	return fd, err
}

func (f *fsRunner) close(fd int, dir, name string) error {
	err := f.ops.Close(fd)
	f.emit(cache.FSCall{Op: "close", Dir: dir, Path: name, Err: err})
	return err
}

func (f *fsRunner) closeIgnore(fd int, dir, name string) {
	_ = f.close(fd, dir, name)
}

func (f *fsRunner) unlinkAt(dirfd int, dir, name string, flags int) error {
	err := f.ops.UnlinkAt(dirfd, name, flags)
	f.emit(cache.FSCall{Op: "unlinkat", Dir: dir, Path: name, Flags: flags, Err: err})
	return err
}

func (f *fsRunner) fsyncDir(fd int, label string) error {
	err := f.ops.FsyncDir(fd)
	f.emit(cache.FSCall{Op: "fsyncdir", Dir: label, Path: label, Err: err})
	return err
}

const (
	atRemovedir  = 0x200
	oPathFlag    = 0x200000
	dirOpenFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	fileROFlags  = syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
)

func joinRel(dir, name string) string {
	if dir == "" || dir == "." {
		return name
	}
	return dir + "/" + name
}

// ---------------------------------------------------------------------------
// Low-level metadata and directory helpers (fd-relative, no symlink follows)
// ---------------------------------------------------------------------------

type fileMeta struct {
	typ     uint32
	perm    uint32
	size    int64
	uid     uint32
	nlink   uint64
	dev     uint64
	ino     uint64
	modTime time.Time
}

func (m fileMeta) regular() bool { return m.typ == syscall.S_IFREG }
func (m fileMeta) dir() bool     { return m.typ == syscall.S_IFDIR }
func (m fileMeta) symlink() bool { return m.typ == syscall.S_IFLNK }

func metaFromStat(st *syscall.Stat_t) fileMeta {
	return fileMeta{
		typ:     st.Mode & syscall.S_IFMT,
		perm:    st.Mode & 0o7777,
		size:    st.Size,
		uid:     st.Uid,
		nlink:   uint64(st.Nlink),
		dev:     uint64(st.Dev),
		ino:     uint64(st.Ino),
		modTime: time.Unix(st.Mtim.Sec, st.Mtim.Nsec),
	}
}

func (f *fsRunner) lstatAt(dirfd int, dir, name string) (fileMeta, bool, error) {
	fd, err := f.openAt(dirfd, dir, name, oPathFlag|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return fileMeta{}, false, nil
		}
		return fileMeta{}, false, err
	}
	var st syscall.Stat_t
	if ferr := syscall.Fstat(fd, &st); ferr != nil {
		f.closeIgnore(fd, dir, name)
		return fileMeta{}, false, ferr
	}
	if cerr := f.close(fd, dir, name); cerr != nil {
		return fileMeta{}, false, cerr
	}
	return metaFromStat(&st), true, nil
}

func (f *fsRunner) fstatFD(fd int) (fileMeta, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return fileMeta{}, err
	}
	return metaFromStat(&st), nil
}

func isPrivateDirMeta(m fileMeta) bool {
	return m.dir() && int(m.uid) == os.Geteuid() && m.perm == 0o700
}

func isStrictBlobMeta(m fileMeta) bool {
	return m.regular() && m.nlink == 1 && int(m.uid) == os.Geteuid() && m.perm == 0o400
}

func isStrictEntryMeta(m fileMeta) bool {
	return m.regular() && m.nlink == 1 && int(m.uid) == os.Geteuid() && m.perm == 0o600
}

func isStrictLockMeta(m fileMeta) bool {
	return m.regular() && m.nlink == 1 && int(m.uid) == os.Geteuid() && m.perm == 0o600
}

func isUnsafeDirError(err error) bool {
	return errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) ||
		errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)
}

// openRootDir opens an existing cache root read-only and validates it as a
// private 0700 euid-owned real directory. Absent root returns exists=false.
func openRootDir(cacheRoot string) (int, bool, *Error) {
	clean, verr := validateRootPath(cacheRoot)
	if verr != nil {
		return -1, false, verr
	}
	fd, err := syscall.Open(clean, dirOpenFlags, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return -1, false, nil
		}
		if isUnsafeDirError(err) {
			return -1, false, &Error{Code: codeEnvironmentPermission, Reason: "unsafe_cache_root", Err: err}
		}
		return -1, false, &Error{Code: codeIOError, Reason: "open_cache_root", Err: err}
	}
	var st syscall.Stat_t
	if ferr := syscall.Fstat(fd, &st); ferr != nil {
		_ = syscall.Close(fd)
		return -1, false, &Error{Code: codeIOError, Reason: "stat_cache_root", Err: ferr}
	}
	m := metaFromStat(&st)
	if !isPrivateDirMeta(m) {
		_ = syscall.Close(fd)
		return -1, false, &Error{Code: codeEnvironmentPermission, Reason: "unsafe_cache_root"}
	}
	return fd, true, nil
}

func validateRootPath(root string) (string, *Error) {
	if root == "" || strings.IndexByte(root, 0) >= 0 || !filepath.IsAbs(root) {
		return "", &Error{Code: codeEnvironmentStateUnav, Reason: "invalid_cache_root"}
	}
	clean := filepath.Clean(root)
	if clean == string(filepath.Separator) {
		return "", &Error{Code: codeEnvironmentStateUnav, Reason: "invalid_cache_root"}
	}
	return clean, nil
}

// listDirNames lists a directory fd deterministically (sorted, no "."/".."),
// reading at most maxNames entries in bounded getdents batches. The caller
// bounds maxNames by the remaining lifecycle scan budget (typically remaining
// entries + 1) so a huge directory stops at the limit without accumulating all
// entries.
func listDirNames(fd int, maxNames int) ([]string, error) {
	if maxNames <= 0 {
		return nil, nil
	}
	capHint := maxNames
	if capHint > 128 {
		capHint = 128
	}
	names := make([]string, 0, capHint)
	buf := make([]byte, 32*1024)
	for len(names) < maxNames {
		n, err := syscall.ReadDirent(fd, buf)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return nil, err
		}
		if n <= 0 {
			break
		}
		remaining := maxNames - len(names)
		_, _, names = syscall.ParseDirent(buf[:n], remaining, names)
		if len(names) >= maxNames {
			break
		}
	}
	sort.Strings(names)
	return names, nil
}

// openPrivateDirChildAt opens an existing child directory via O_NOFOLLOW and
// validates it as a private 0700 euid-owned real directory. It returns
// exists=false when absent.
func openPrivateDirChildAt(f *fsRunner, parentFD int, parentLabel, name, label string) (int, bool, bool, error) {
	fd, err := f.openAt(parentFD, parentLabel, name, dirOpenFlags, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return -1, false, false, nil
		}
		if isUnsafeDirError(err) {
			return -1, false, true, err
		}
		return -1, false, false, err
	}
	m, err := f.fstatFD(fd)
	if err != nil {
		f.closeIgnore(fd, label, label)
		return -1, true, false, err
	}
	if !isPrivateDirMeta(m) {
		f.closeIgnore(fd, label, label)
		return -1, true, true, syscall.ENOTDIR
	}
	return fd, true, false, nil
}

// ---------------------------------------------------------------------------
// Bounded reads and read-byte budget
// ---------------------------------------------------------------------------

var (
	errIncompleteLimit = errors.New("cachemanage: lifecycle bound exceeded")
	errReadTooLarge    = errors.New("cachemanage: record exceeds cap")
)

type readBudget struct {
	used int64
	max  int64
}

func (b *readBudget) remaining() int64 {
	if b == nil {
		return LifecycleMaxReadBytes
	}
	if b.used >= b.max {
		return 0
	}
	return b.max - b.used
}

func (b *readBudget) charge(n int64) error {
	if b == nil || n <= 0 {
		return nil
	}
	if n > b.max-b.used {
		return errIncompleteLimit
	}
	b.used += n
	return nil
}

func readFDExact(f *fsRunner, fd int, max int64, budget *readBudget, ctx context.Context) ([]byte, error) {
	if max < 0 {
		max = 0
	}
	data := make([]byte, 0, int(max))
	buf := make([]byte, 32*1024)
	var total int64
	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, &Error{Code: codeCancelled, Reason: "context_cancelled", Err: err}
			}
		}
		n, err := syscall.Read(fd, buf)
		if n > 0 {
			total += int64(n)
			if total > max {
				return nil, errReadTooLarge
			}
			if budget != nil {
				if cerr := budget.charge(int64(n)); cerr != nil {
					return nil, errIncompleteLimit
				}
			}
			data = append(data, buf[:n]...)
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if errors.Is(err, io.EOF) || (err == nil && n == 0) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	return data, nil
}

func hashFD(f *fsRunner, fd int, expectedSize int64, capture bool, budget *readBudget, ctx context.Context) (string, []byte, int64, error) {
	h := sha256.New()
	var data []byte
	if capture && expectedSize >= 0 && expectedSize <= cacheentry.MaxEntryBytes {
		data = make([]byte, 0, int(expectedSize))
	}
	buf := make([]byte, 64*1024)
	var total int64
	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return "", nil, total, &Error{Code: codeCancelled, Reason: "context_cancelled", Err: err}
			}
		}
		n, err := syscall.Read(fd, buf)
		if n > 0 {
			total += int64(n)
			if budget != nil {
				if cerr := budget.charge(int64(n)); cerr != nil {
					return "", nil, total, errIncompleteLimit
				}
			}
			_, _ = h.Write(buf[:n])
			if capture {
				data = append(data, buf[:n]...)
			}
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if errors.Is(err, io.EOF) || (err == nil && n == 0) {
			break
		}
		if err != nil {
			return "", nil, total, err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), data, total, nil
}

// ---------------------------------------------------------------------------
// Path validation and findings path sanitization
// ---------------------------------------------------------------------------

func validLowerHexString(s string, length int) bool {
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

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

const maxFindingPathBytes = 256

func isRFC3986Unreserved(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
		b == '-' || b == '.' || b == '_' || b == '~'
}

func appendSanitizedComponent(dst []byte, comp string) ([]byte, bool) {
	const hexDigits = "0123456789ABCDEF"
	if comp == "" {
		return dst, true
	}
	if comp == "." || comp == ".." {
		for i := 0; i < len(comp); i++ {
			if len(dst)+3 > maxFindingPathBytes {
				return dst, false
			}
			dst = append(dst, '%', hexDigits[comp[i]>>4], hexDigits[comp[i]&0x0f])
		}
		return dst, true
	}
	for i := 0; i < len(comp); i++ {
		b := comp[i]
		if isRFC3986Unreserved(b) {
			if len(dst)+1 > maxFindingPathBytes {
				return dst, false
			}
			dst = append(dst, b)
			continue
		}
		if len(dst)+3 > maxFindingPathBytes {
			return dst, false
		}
		dst = append(dst, '%', hexDigits[b>>4], hexDigits[b&0x0f])
	}
	return dst, true
}

// sanitizeFindingPath renders an untrusted relative path component-by-component
// as bounded ASCII with uppercase percent escapes and no leading slash.
func sanitizeFindingPath(rel string) string {
	if rel == "" {
		return ""
	}
	parts := strings.Split(rel, "/")
	out := make([]byte, 0, len(rel))
	for i, part := range parts {
		if i > 0 {
			if len(out)+1 > maxFindingPathBytes {
				break
			}
			out = append(out, '/')
		}
		next, ok := appendSanitizedComponent(out, part)
		out = next
		if !ok {
			break
		}
	}
	return string(out)
}

// ---------------------------------------------------------------------------
// Small shared helpers
// ---------------------------------------------------------------------------

func newError(code, op, reason string, cause error) *Error {
	return &Error{Code: code, Operation: op, Reason: reason, Err: cause}
}

func withOp(e *Error, op string) *Error {
	if e == nil {
		return nil
	}
	if e.Operation == "" {
		e.Operation = op
	}
	return e
}

func wrapContextErr(ctx context.Context, op string) *Error {
	if ctx == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return &Error{Code: codeCancelled, Operation: op, Reason: "context_cancelled", Err: err}
	}
	return nil
}

func pruneIncompleteError(scanned int, lim resolvedLimits, reason string, cause error) *Error {
	return &Error{
		Code:           codeCacheCorrupt,
		Operation:      opPrune,
		IncompleteScan: true,
		ScannedEntries: scanned,
		ScanLimit:      lim.maxScanEntries,
		ReadLimit:      lim.maxReadBytes,
		Reason:         reason,
		Err:            cause,
	}
}
