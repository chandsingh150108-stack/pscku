// Package cacherefs extracts durable-state cache references read-only.
//
// It is self-contained: it never imports internal/repair and never creates or
// modifies durable state, state directories, or state lock files. The scanner
// mirrors the validation semantics used by repair --cache-maintenance for
// operations, events, checkpoints, pins, leases, source state, and optional
// legacy source locks, but reports typed fail-closed errors instead of
// quarantining anything.
package cacherefs

import (
	"bytes"
	"context"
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

	"pscku/internal/externalsource"
	"pscku/internal/locks"
)

// Refs is the read-only snapshot of durable-state references.
type Refs struct {
	Digests       map[string]bool
	Workspaces    map[string]bool
	PendingOpIDs  map[string]bool
	ResolvedOpIDs map[string]bool
}

// Limits bounds a read-only reference scan. Zero or negative values select
// repair-compatible defaults.
type Limits struct {
	MaxScanEntries int
	MaxScanDepth   int
	MaxReadBytes   int64
	MaxRecordBytes int64
}

// Error is a typed fail-closed cacherefs error carrying a canonical pscku code.
// Limit errors additionally carry the observed scan/read bound context.
type Error struct {
	Code           string
	Operation      string
	Reason         string
	ScannedEntries int
	ScanLimit      int
	ReadLimit      int64
	DepthLimit     int
	Err            error
}

func boundedErrorToken(s string, max int) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= max {
			break
		}
		if r < 0x20 || r == 0x7f {
			b.WriteByte('_')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Error implements error with bounded fields only.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	var b strings.Builder
	b.WriteString("cacherefs: ")
	code := boundedErrorToken(e.Code, 64)
	if code == "" {
		code = "error"
	}
	b.WriteString(code)
	if op := boundedErrorToken(e.Operation, 64); op != "" {
		b.WriteString(": ")
		b.WriteString(op)
	}
	if reason := boundedErrorToken(e.Reason, 64); reason != "" {
		b.WriteString(": ")
		b.WriteString(reason)
	}
	if e.Err != nil {
		b.WriteString(": ")
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

// Unwrap exposes the underlying cause, if any.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

const (
	codeCancelled      = "cancelled"
	codeStateCorrupt   = "state.corrupt"
	codeIOError        = "io.error"
	codeLockBusy       = "environment.lock_busy"
	codePermission     = "environment.permission"
	codeStateUnavail   = "environment.state_unavailable"
	snapshotOperation  = "state.snapshot"
	defaultMaxEntries  = 100000
	defaultMaxDepth    = 32
	defaultMaxReadByte = int64(1) << 30
	defaultMaxRecord   = int64(1) << 20
)

func caErr(code, reason string, cause error) *Error {
	return &Error{Code: code, Operation: snapshotOperation, Reason: reason, Err: cause}
}

func errStateCorrupt(reason string, cause error) *Error {
	return caErr(codeStateCorrupt, reason, cause)
}

func errPerm(reason string, cause error) *Error {
	return caErr(codePermission, reason, cause)
}

func errIO(reason string, cause error) *Error {
	return caErr(codeIOError, reason, cause)
}

func errUnavailable(reason string, cause error) *Error {
	return caErr(codeStateUnavail, reason, cause)
}

func errLockBusy(reason string, cause error) *Error {
	return caErr(codeLockBusy, reason, cause)
}

func errCancelled(reason string, cause error) *Error {
	return caErr(codeCancelled, reason, cause)
}

func newRefs() Refs {
	return Refs{
		Digests:       make(map[string]bool),
		Workspaces:    make(map[string]bool),
		PendingOpIDs:  make(map[string]bool),
		ResolvedOpIDs: make(map[string]bool),
	}
}

type scanConfig struct {
	maxEntries     int
	maxDepth       int
	maxReadBytes   int64
	maxRecordBytes int64
}

func normalizeLimits(l Limits) scanConfig {
	cfg := scanConfig{
		maxEntries:     l.MaxScanEntries,
		maxDepth:       l.MaxScanDepth,
		maxReadBytes:   l.MaxReadBytes,
		maxRecordBytes: l.MaxRecordBytes,
	}
	if cfg.maxEntries <= 0 || cfg.maxEntries > defaultMaxEntries {
		cfg.maxEntries = defaultMaxEntries
	}
	if cfg.maxDepth <= 0 || cfg.maxDepth > defaultMaxDepth {
		cfg.maxDepth = defaultMaxDepth
	}
	if cfg.maxReadBytes <= 0 || cfg.maxReadBytes > defaultMaxReadByte {
		cfg.maxReadBytes = defaultMaxReadByte
	}
	if cfg.maxRecordBytes <= 0 || cfg.maxRecordBytes > defaultMaxRecord {
		cfg.maxRecordBytes = defaultMaxRecord
	}
	return cfg
}

func validateStateRoot(p string) (string, error) {
	if p == "" {
		return "", errUnavailable("invalid_state_root", errors.New("state root is empty"))
	}
	if strings.IndexByte(p, 0) >= 0 {
		return "", errUnavailable("invalid_state_root", errors.New("state root contains NUL"))
	}
	if !filepath.IsAbs(p) {
		return "", errUnavailable("invalid_state_root", errors.New("state root must be absolute"))
	}
	clean := filepath.Clean(p)
	if clean == string(filepath.Separator) {
		return "", errUnavailable("invalid_state_root", errors.New("state root must not be the filesystem root"))
	}
	return clean, nil
}

// SnapshotReadOnly performs a bounded read-only scan of stateRoot
// (<state>/pscku/v1) without acquiring or creating any lock. The caller holds
// the applicable lock (for example repair holds its create-capable exclusive
// state lock).
func SnapshotReadOnly(ctx context.Context, stateRoot string, now time.Time, limits Limits) (Refs, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Refs{}, errCancelled("context_cancelled", err)
	}
	clean, err := validateStateRoot(stateRoot)
	if err != nil {
		return Refs{}, err
	}
	cfg := normalizeLimits(limits)
	refs := newRefs()

	root, exists, err := openPrivateRoot(clean)
	if err != nil {
		return Refs{}, err
	}
	if !exists {
		return refs, nil
	}
	defer root.close()

	lim := &scanLimits{maxEntries: cfg.maxEntries, maxDepth: cfg.maxDepth, maxReadBytes: cfg.maxReadBytes}
	budget := &readBudget{max: cfg.maxReadBytes, lim: lim}
	ops, err := scanOperationsDir(ctx, root, lim, budget, cfg)
	if err != nil {
		return Refs{}, err
	}
	pins, err := scanPinsDirs(ctx, root, lim, budget, cfg)
	if err != nil {
		return Refs{}, err
	}
	applyOpRefs(&refs, ops)
	applyPinRefs(&refs, pins, now.UTC())
	srcLim := &scanLimits{maxEntries: cfg.maxEntries, maxDepth: cfg.maxDepth, maxReadBytes: cfg.maxReadBytes}
	budget.lim = srcLim
	if err := protectSourceRefs(ctx, root, &refs, srcLim, budget, cfg); err != nil {
		return Refs{}, err
	}
	return refs, nil
}

// SnapshotUnderExistingStateLock opens an existing
// <stateRoot>/locks/state.lock read-only with a shared flock only, scans state
// read-only, and releases the state lock before returning. If the lock is
// absent it proceeds read-only. It never creates state directories or lock
// files.
func SnapshotUnderExistingStateLock(ctx context.Context, stateRoot string, now time.Time, limits Limits) (Refs, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		// Cancellation during the lock-acquisition phase maps to lock_busy per
		// the documented lock contract.
		return Refs{}, errLockBusy("context_cancelled", err)
	}
	clean, err := validateStateRoot(stateRoot)
	if err != nil {
		return Refs{}, err
	}
	mgr, err := locks.NewRoots(clean, clean)
	if err != nil {
		return Refs{}, errUnavailable("invalid_state_root", err)
	}

	lock, lockErr := mgr.AcquireExisting(mgr.StateLockPath(), locks.Shared, locks.Options{
		Wait:    locks.DefaultShortWait,
		Purpose: "state",
	})
	if lockErr != nil {
		switch {
		case errors.Is(lockErr, locks.ErrAbsent):
			lock = nil
		case errors.Is(lockErr, locks.ErrBusy):
			return Refs{}, errLockBusy("state_lock_busy", lockErr)
		default:
			return Refs{}, errPerm("state_lock_unavailable", lockErr)
		}
	}
	if lock == nil {
		return SnapshotReadOnly(ctx, clean, now, limits)
	}

	if cerr := ctx.Err(); cerr != nil {
		_ = lock.Release()
		return Refs{}, errLockBusy("context_cancelled", cerr)
	}
	refs, scanErr := SnapshotReadOnly(ctx, clean, now, limits)
	relErr := lock.Release()
	if scanErr != nil {
		return Refs{}, scanErr
	}
	if relErr != nil {
		return Refs{}, errIO("state_lock_release", relErr)
	}
	return refs, nil
}

// ---------------------------------------------------------------------------
// Low-level read-only filesystem helpers (fd-relative, no symlink traversal)
// ---------------------------------------------------------------------------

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

func checkDirMeta(path string, m fileMeta) *Error {
	if m.symlink() {
		return errPerm("directory_symlink", fmt.Errorf("directory %q is a symlink", path))
	}
	if !m.dir() {
		return errPerm("not_directory", fmt.Errorf("path %q is not a directory", path))
	}
	if m.uid != uint32(os.Geteuid()) {
		return errPerm("directory_owner", fmt.Errorf("directory %q is owned by uid %d, want %d", path, m.uid, os.Geteuid()))
	}
	if m.perm != 0o700 || m.mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errPerm("directory_permissions", fmt.Errorf("directory %q has mode %04o, want 0700", path, m.perm))
	}
	return nil
}

func checkFileMeta(path string, m fileMeta) *Error {
	if m.symlink() {
		return errPerm("file_symlink", fmt.Errorf("file %q is a symlink", path))
	}
	if !m.regular() {
		return errPerm("not_regular_file", fmt.Errorf("path %q is not a regular file", path))
	}
	if m.perm&0o022 != 0 {
		return errPerm("file_permissions", fmt.Errorf("file %q has group/world write permissions (%04o)", path, m.perm))
	}
	if m.uid != uint32(os.Geteuid()) {
		return errPerm("file_owner", fmt.Errorf("file %q is owned by uid %d, want %d", path, m.uid, os.Geteuid()))
	}
	return nil
}

func openPrivateRoot(path string) (*fsDir, bool, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, false, nil
		}
		return nil, false, errPerm("root_open", fmt.Errorf("cannot open private root: %v", err))
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, false, errIO("stat_root", err)
	}
	m, err := makeMeta(info)
	if err != nil {
		f.Close()
		return nil, false, errPerm("inspect_root", err)
	}
	if cerr := checkDirMeta(path, m); cerr != nil {
		f.Close()
		return nil, false, cerr
	}
	return &fsDir{file: f, path: path}, true, nil
}

func lstatEntry(dir *fsDir, name string) (fileMeta, error) {
	if err := validateName(name); err != nil {
		return fileMeta{}, errPerm("invalid_name", err)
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

func (d *fsDir) openChildDir(name string) (*fsDir, error) {
	if err := validateName(name); err != nil {
		return nil, errPerm("invalid_name", err)
	}
	flags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	fd, err := syscall.Openat(d.fd(), name, flags, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, &os.PathError{Op: "openat", Path: filepath.Join(d.path, name), Err: err}
		}
		return nil, errPerm("open_directory", fmt.Errorf("cannot open directory %q: %v", filepath.Join(d.path, name), err))
	}
	childPath := filepath.Join(d.path, name)
	f := os.NewFile(uintptr(fd), childPath)
	info, statErr := f.Stat()
	if statErr != nil {
		f.Close()
		return nil, errIO("stat_directory", statErr)
	}
	m, metaErr := makeMeta(info)
	if metaErr != nil {
		f.Close()
		return nil, errPerm("inspect_directory", metaErr)
	}
	if cerr := checkDirMeta(childPath, m); cerr != nil {
		f.Close()
		return nil, cerr
	}
	return &fsDir{file: f, path: childPath}, nil
}

// listNamesSorted reads at most maxNames directory entries in batches via
// Readdirnames, then sorts the bounded set deterministically.
func (d *fsDir) listNamesSorted(ctx context.Context, maxNames int) ([]string, error) {
	if maxNames < 1 {
		maxNames = 1
	}
	capHint := maxNames
	if capHint > 256 {
		capHint = 256
	}
	names := make([]string, 0, capHint)
	for len(names) < maxNames {
		if err := ctx.Err(); err != nil {
			return nil, errCancelled("context_cancelled", err)
		}
		batch := maxNames - len(names)
		if batch > 256 {
			batch = 256
		}
		chunk, err := d.file.Readdirnames(batch)
		if len(chunk) > 0 {
			names = append(names, chunk...)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errIO("list_directory", err)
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
		return nil, fileMeta{}, errPerm("invalid_name", err)
	}
	fd, err := syscall.Openat(d.fd(), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fileMeta{}, errPerm("file_symlink", fmt.Errorf("refusing symlink %q", filepath.Join(d.path, name)))
		}
		return nil, fileMeta{}, &os.PathError{Op: "openat", Path: filepath.Join(d.path, name), Err: err}
	}
	f := os.NewFile(uintptr(fd), filepath.Join(d.path, name))
	info, statErr := f.Stat()
	if statErr != nil {
		f.Close()
		return nil, fileMeta{}, errIO("stat_file", statErr)
	}
	m, metaErr := makeMeta(info)
	if metaErr != nil {
		f.Close()
		return nil, fileMeta{}, errPerm("inspect_file", metaErr)
	}
	if cerr := checkFileMeta(filepath.Join(d.path, name), m); cerr != nil {
		f.Close()
		return nil, fileMeta{}, cerr
	}
	return f, m, nil
}

var (
	errSymlink        = errors.New("symlink")
	errUnexpectedType = errors.New("unexpected file type")
	errOversized      = errors.New("record exceeds size bound")
)

type readBudget struct {
	max  int64
	used int64
	lim  *scanLimits
}

func (b *readBudget) limitError(reason string, cause error) *Error {
	e := &Error{
		Code:      codeStateCorrupt,
		Operation: snapshotOperation,
		Reason:    reason,
		ReadLimit: b.max,
		Err:       cause,
	}
	if b.lim != nil {
		e.ScannedEntries = b.lim.count
		e.ScanLimit = b.lim.maxEntries
		e.DepthLimit = b.lim.maxDepth
	}
	return e
}

func (b *readBudget) ensure(n int64) *Error {
	if n <= 0 {
		return nil
	}
	if b.max > 0 && n > b.max-b.used {
		return b.limitError("read_limit", fmt.Errorf("state read limit %d exceeded", b.max))
	}
	return nil
}

func (b *readBudget) charge(n int64) *Error {
	if n <= 0 {
		return nil
	}
	if err := b.ensure(n); err != nil {
		return err
	}
	b.used += n
	return nil
}

func readRegularBounded(dir *fsDir, name string, max int64, budget *readBudget) ([]byte, fileMeta, error) {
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
	if cerr := checkFileMeta(filepath.Join(dir.path, name), m); cerr != nil {
		return nil, m, cerr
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
	if budget != nil {
		if berr := budget.ensure(fm.size); berr != nil {
			return nil, fm, berr
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, fm, errIO("read_record", err)
	}
	if max > 0 && int64(len(data)) > max {
		return nil, fm, errOversized
	}
	if budget != nil {
		if berr := budget.charge(int64(len(data))); berr != nil {
			return nil, fm, berr
		}
	}
	return data, fm, nil
}

func mapReadErr(err error) *Error {
	if err == nil {
		return nil
	}
	var ce *Error
	if errors.As(err, &ce) {
		return ce
	}
	switch {
	case errors.Is(err, errSymlink):
		return errStateCorrupt("symlink", err)
	case errors.Is(err, errUnexpectedType):
		return errStateCorrupt("unexpected_type", err)
	case errors.Is(err, errOversized):
		return errStateCorrupt("oversized", err)
	default:
		return errIO("read_record", err)
	}
}

func mapOpenDirErr(err error) *Error {
	if err == nil {
		return nil
	}
	var ce *Error
	if errors.As(err, &ce) {
		return ce
	}
	return errIO("open_directory", err)
}

// ---------------------------------------------------------------------------
// Strict JSON parsing and shared validators (mirroring repair)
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

// Durable state record shapes (mirroring repair).
type intentRecord struct {
	Schema      string `json:"schema"`
	OperationID string `json:"operation_id"`
	CreatedAt   string `json:"created_at,omitempty"`
	Operation   string `json:"operation,omitempty"`
	PlanDigest  string `json:"plan_digest,omitempty"`
}

type eventRecord struct {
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

type checkpointRecord struct {
	Schema         string `json:"schema"`
	OperationID    string `json:"operation_id"`
	LastSeq        int64  `json:"last_seq"`
	Phase          string `json:"phase,omitempty"`
	Classification string `json:"classification,omitempty"`
	Unresolved     bool   `json:"unresolved"`
	Resolution     string `json:"resolution,omitempty"`
}

type pinRecord struct {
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

const (
	intentSchema     = "pscku.operation.intent.v1"
	eventSchema      = "pscku.operation.event.v1"
	checkpointSchema = "pscku.operation.checkpoint.v1"
	pinSchema        = "pscku.pin.v1"
	leaseSchema      = "pscku.lease.v1"
)

func validateOperationID(id string) error {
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

func validResolution(r string) bool {
	switch r {
	case "no-change-verified", "partial-accepted", "administrator-will-repair":
		return true
	default:
		return false
	}
}

func validateIntent(in *intentRecord, dirID string) (string, error) {
	if in.Schema != intentSchema {
		return "schema_mismatch", fmt.Errorf("intent schema %q is not %q", in.Schema, intentSchema)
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

func validateEvent(ev *eventRecord, dirID string, expectedSeq int64) (string, error) {
	if ev.Schema != eventSchema {
		return "schema_mismatch", fmt.Errorf("event schema %q is not %q", ev.Schema, eventSchema)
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
	if ev.Resolution != "" && !validResolution(ev.Resolution) {
		return "invalid_field", fmt.Errorf("invalid resolution %q", ev.Resolution)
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

func validateCheckpoint(cp *checkpointRecord, dirID string) (string, error) {
	if cp.Schema != checkpointSchema {
		return "schema_mismatch", fmt.Errorf("checkpoint schema %q is not %q", cp.Schema, checkpointSchema)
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
	if cp.Resolution != "" && !validResolution(cp.Resolution) {
		return "invalid_field", fmt.Errorf("invalid resolution %q", cp.Resolution)
	}
	return "", nil
}

func validatePinRecord(p *pinRecord) (string, error) {
	if p.Schema != pinSchema && p.Schema != leaseSchema {
		return "schema_mismatch", fmt.Errorf("pin/lease schema %q is unsupported", p.Schema)
	}
	if p.ID != "" && !safeToken(p.ID, 128, true) {
		return "invalid_field", errors.New("pin id is malformed")
	}
	if p.Digest != "" && !validLowerHex(p.Digest, 64) {
		return "invalid_field", errors.New("pin digest is not a lowercase sha256 hex string")
	}
	if p.OperationID != "" {
		if err := validateOperationID(p.OperationID); err != nil {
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

func deriveCheckpoint(opID string, events []eventRecord) checkpointRecord {
	cp := checkpointRecord{
		Schema:      checkpointSchema,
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

func checkpointTerminal(cp checkpointRecord) bool {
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

// ---------------------------------------------------------------------------
// Bounded scan state
// ---------------------------------------------------------------------------

type scanLimits struct {
	maxEntries   int
	maxDepth     int
	maxReadBytes int64
	count        int
}

// remainingNames returns the bounded number of names that may still be
// enumerated, plus one probe entry so callers observe an over-limit condition.
func (l *scanLimits) remainingNames() int {
	remaining := l.maxEntries - l.count
	if remaining < 0 {
		remaining = 0
	}
	return remaining + 1
}

func (l *scanLimits) add(ctx context.Context) *Error {
	if err := ctx.Err(); err != nil {
		return errCancelled("context_cancelled", err)
	}
	l.count++
	if l.count > l.maxEntries {
		return &Error{
			Code:           codeStateCorrupt,
			Operation:      snapshotOperation,
			Reason:         "scan_limit",
			ScannedEntries: l.count - 1,
			ScanLimit:      l.maxEntries,
			ReadLimit:      l.maxReadBytes,
			DepthLimit:     l.maxDepth,
			Err:            fmt.Errorf("scan exceeded bounded entry limit %d", l.maxEntries),
		}
	}
	return nil
}

type opResult struct {
	ID       string
	Events   []eventRecord
	Terminal bool
}

type pinEntry struct {
	Pin     pinRecord
	Expires *time.Time
}

func applyOpRefs(refs *Refs, ops []opResult) {
	for _, op := range ops {
		if op.Terminal {
			refs.ResolvedOpIDs[op.ID] = true
			continue
		}
		refs.PendingOpIDs[op.ID] = true
		for _, ev := range op.Events {
			for _, d := range ev.Artifacts {
				refs.Digests[d] = true
			}
			if ev.Workspace != "" {
				refs.Workspaces[ev.Workspace] = true
			}
		}
	}
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func applyPinRefs(refs *Refs, pins []pinEntry, now time.Time) {
	for _, pe := range pins {
		p := pe.Pin
		if pe.Expires != nil && !now.Before(*pe.Expires) {
			pendingOp := p.OperationID != "" && refs.PendingOpIDs[p.OperationID]
			unknownOp := p.OperationID != "" && !refs.PendingOpIDs[p.OperationID] && !refs.ResolvedOpIDs[p.OperationID]
			livePID := p.PID > 0 && processAlive(p.PID)
			if !pendingOp && !unknownOp && !livePID {
				continue
			}
		}
		if p.Digest != "" {
			refs.Digests[p.Digest] = true
		}
		if p.Workspace != "" {
			refs.Workspaces[p.Workspace] = true
		}
		if p.Target != "" && safeToken(p.Target, 128, true) {
			refs.Workspaces[p.Target] = true
		}
	}
}

func scanOperationsDir(ctx context.Context, root *fsDir, lim *scanLimits, budget *readBudget, cfg scanConfig) ([]opResult, error) {
	meta, err := lstatEntry(root, "ops")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, errIO("inspect_ops", err)
	}
	if meta.symlink() || !meta.dir() {
		return nil, errPerm("ops_not_private_directory", nil)
	}
	opsDir, err := root.openChildDir("ops")
	if err != nil {
		return nil, mapOpenDirErr(err)
	}
	defer opsDir.close()
	names, err := opsDir.listNamesSorted(ctx, lim.remainingNames())
	if err != nil {
		return nil, err
	}
	var out []opResult
	for _, name := range names {
		if lerr := lim.add(ctx); lerr != nil {
			return nil, lerr
		}
		m, err := lstatEntry(opsDir, name)
		if err != nil {
			return nil, errIO("inspect_ops_entry", err)
		}
		if m.uid != uint32(os.Geteuid()) {
			return nil, errPerm("ops_entry_owner", nil)
		}
		if (m.regular() || m.dir()) && m.perm&0o022 != 0 {
			return nil, errPerm("ops_entry_permissions", nil)
		}
		if validateOperationID(name) != nil || !m.dir() {
			reason := "invalid_operation_id"
			if m.symlink() {
				reason = "symlink"
			} else if !m.dir() {
				reason = "unexpected_type"
			}
			return nil, errStateCorrupt(reason, nil)
		}
		opDir, err := opsDir.openChildDir(name)
		if err != nil {
			return nil, mapOpenDirErr(err)
		}
		op, opErr := scanOneOperation(ctx, opDir, name, lim, budget, cfg)
		_ = opDir.close()
		if opErr != nil {
			return nil, opErr
		}
		out = append(out, op)
	}
	return out, nil
}

func scanOneOperation(ctx context.Context, opDir *fsDir, id string, lim *scanLimits, budget *readBudget, cfg scanConfig) (opResult, error) {
	// Intent.
	if lerr := lim.add(ctx); lerr != nil {
		return opResult{}, lerr
	}
	im, err := lstatEntry(opDir, "intent.json")
	switch {
	case errors.Is(err, os.ErrNotExist):
		return opResult{}, errStateCorrupt("missing_intent", nil)
	case err != nil:
		return opResult{}, errIO("inspect_intent", err)
	case im.symlink():
		return opResult{}, errStateCorrupt("symlink", nil)
	case !im.regular():
		return opResult{}, errStateCorrupt("unexpected_type", nil)
	default:
		if cerr := checkFileMeta(filepath.Join(opDir.path, "intent.json"), im); cerr != nil {
			return opResult{}, cerr
		}
		data, _, rerr := readRegularBounded(opDir, "intent.json", cfg.maxRecordBytes, budget)
		if rerr != nil {
			return opResult{}, mapReadErr(rerr)
		}
		var intent intentRecord
		reason, derr := decodeStrictJSON(data, &intent, cfg.maxRecordBytes)
		if derr == nil {
			reason, derr = validateIntent(&intent, id)
		}
		if derr != nil {
			if reason == "" {
				reason = "invalid_json"
			}
			return opResult{}, errStateCorrupt(reason, derr)
		}
	}

	// Events.
	if lerr := lim.add(ctx); lerr != nil {
		return opResult{}, lerr
	}
	var parsedEvents []eventRecord
	em, err := lstatEntry(opDir, "events")
	switch {
	case errors.Is(err, os.ErrNotExist):
		// No events yet is permitted.
	case err != nil:
		return opResult{}, errIO("inspect_events", err)
	case em.symlink():
		return opResult{}, errStateCorrupt("symlink", nil)
	case !em.dir():
		return opResult{}, errStateCorrupt("unexpected_type", nil)
	default:
		evDir, err := opDir.openChildDir("events")
		if err != nil {
			return opResult{}, mapOpenDirErr(err)
		}
		names, err := evDir.listNamesSorted(ctx, lim.remainingNames())
		if err != nil {
			evDir.close()
			return opResult{}, err
		}
		seenSeq := make(map[int64]string)
		for _, name := range names {
			if lerr := lim.add(ctx); lerr != nil {
				evDir.close()
				return opResult{}, lerr
			}
			seq, ok := parseEventFileName(name)
			if !ok {
				m, merr := lstatEntry(evDir, name)
				if merr != nil {
					evDir.close()
					return opResult{}, errIO("inspect_event_entry", merr)
				}
				if m.uid != uint32(os.Geteuid()) {
					evDir.close()
					return opResult{}, errPerm("event_entry_owner", nil)
				}
				if m.regular() && m.perm&0o022 != 0 {
					evDir.close()
					return opResult{}, errPerm("event_entry_permissions", nil)
				}
				evDir.close()
				return opResult{}, errStateCorrupt("invalid_event_name", nil)
			}
			if _, dup := seenSeq[seq]; dup {
				m, _ := lstatEntry(evDir, name)
				if m.uid != uint32(os.Geteuid()) {
					evDir.close()
					return opResult{}, errPerm("event_entry_owner", nil)
				}
				if m.regular() && m.perm&0o022 != 0 {
					evDir.close()
					return opResult{}, errPerm("event_entry_permissions", nil)
				}
				evDir.close()
				return opResult{}, errStateCorrupt("duplicate_seq", nil)
			}
			seenSeq[seq] = name
			m, merr := lstatEntry(evDir, name)
			if merr != nil {
				evDir.close()
				return opResult{}, errIO("inspect_event_file", merr)
			}
			if m.symlink() {
				evDir.close()
				return opResult{}, errStateCorrupt("symlink", nil)
			}
			if !m.regular() {
				evDir.close()
				return opResult{}, errStateCorrupt("unexpected_type", nil)
			}
			if cerr := checkFileMeta(filepath.Join(evDir.path, name), m); cerr != nil {
				evDir.close()
				return opResult{}, cerr
			}
			data, _, rerr := readRegularBounded(evDir, name, cfg.maxRecordBytes, budget)
			if rerr != nil {
				evDir.close()
				return opResult{}, mapReadErr(rerr)
			}
			var ev eventRecord
			reason, derr := decodeStrictJSON(data, &ev, cfg.maxRecordBytes)
			if derr == nil {
				reason, derr = validateEvent(&ev, id, seq)
			}
			if derr != nil {
				evDir.close()
				if reason == "" {
					reason = "invalid_json"
				}
				return opResult{}, errStateCorrupt(reason, derr)
			}
			parsedEvents = append(parsedEvents, ev)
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
				return opResult{}, errStateCorrupt("event_gap", nil)
			}
		}
		sort.Slice(parsedEvents, func(i, j int) bool { return parsedEvents[i].Seq < parsedEvents[j].Seq })
	}

	// Checkpoint.
	if lerr := lim.add(ctx); lerr != nil {
		return opResult{}, lerr
	}
	cm, err := lstatEntry(opDir, "checkpoint.json")
	switch {
	case errors.Is(err, os.ErrNotExist):
		// Missing derived checkpoint is permitted.
	case err != nil:
		return opResult{}, errIO("inspect_checkpoint", err)
	case cm.symlink():
		return opResult{}, errStateCorrupt("symlink", nil)
	case !cm.regular():
		return opResult{}, errStateCorrupt("unexpected_type", nil)
	default:
		if cerr := checkFileMeta(filepath.Join(opDir.path, "checkpoint.json"), cm); cerr != nil {
			return opResult{}, cerr
		}
		data, _, rerr := readRegularBounded(opDir, "checkpoint.json", cfg.maxRecordBytes, budget)
		if rerr != nil {
			return opResult{}, mapReadErr(rerr)
		}
		var cp checkpointRecord
		reason, derr := decodeStrictJSON(data, &cp, cfg.maxRecordBytes)
		if derr == nil {
			reason, derr = validateCheckpoint(&cp, id)
		}
		if derr != nil {
			if reason == "" {
				reason = "invalid_json"
			}
			return opResult{}, errStateCorrupt(reason, derr)
		}
	}

	derived := deriveCheckpoint(id, parsedEvents)
	return opResult{ID: id, Events: parsedEvents, Terminal: checkpointTerminal(derived)}, nil
}

func scanPinsDirs(ctx context.Context, root *fsDir, lim *scanLimits, budget *readBudget, cfg scanConfig) ([]pinEntry, error) {
	var pins []pinEntry
	for _, kind := range []string{"pins", "leases"} {
		meta, err := lstatEntry(root, kind)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, errIO("inspect_"+kind, err)
		}
		if meta.symlink() || !meta.dir() {
			return nil, errPerm(kind+"_not_private_directory", nil)
		}
		dir, err := root.openChildDir(kind)
		if err != nil {
			return nil, mapOpenDirErr(err)
		}
		err = walkPinsDir(ctx, dir, kind, 0, &pins, lim, budget, cfg)
		_ = dir.close()
		if err != nil {
			return nil, err
		}
	}
	return pins, nil
}

func walkPinsDir(ctx context.Context, dir *fsDir, kind string, depth int, pins *[]pinEntry, lim *scanLimits, budget *readBudget, cfg scanConfig) error {
	if depth > cfg.maxDepth {
		return &Error{
			Code:           codeStateCorrupt,
			Operation:      snapshotOperation,
			Reason:         "depth_limit",
			ScannedEntries: lim.count,
			ScanLimit:      lim.maxEntries,
			ReadLimit:      budget.max,
			DepthLimit:     cfg.maxDepth,
			Err:            fmt.Errorf("pin scan exceeded maximum depth %d", cfg.maxDepth),
		}
	}
	_ = kind
	names, err := dir.listNamesSorted(ctx, lim.remainingNames())
	if err != nil {
		return err
	}
	for _, name := range names {
		if lerr := lim.add(ctx); lerr != nil {
			return lerr
		}
		m, err := lstatEntry(dir, name)
		if err != nil {
			return errIO("inspect_pin_entry", err)
		}
		if m.uid != uint32(os.Geteuid()) {
			return errPerm("pin_entry_owner", nil)
		}
		if m.dir() && !m.symlink() {
			sub, err := dir.openChildDir(name)
			if err != nil {
				return mapOpenDirErr(err)
			}
			err = walkPinsDir(ctx, sub, kind, depth+1, pins, lim, budget, cfg)
			_ = sub.close()
			if err != nil {
				return err
			}
			continue
		}
		if m.symlink() {
			return errStateCorrupt("symlink", nil)
		}
		if !m.regular() {
			return errStateCorrupt("unexpected_type", nil)
		}
		if cerr := checkFileMeta(filepath.Join(dir.path, name), m); cerr != nil {
			return cerr
		}
		if !strings.HasSuffix(name, ".json") {
			return errStateCorrupt("invalid_name", nil)
		}
		data, _, rerr := readRegularBounded(dir, name, cfg.maxRecordBytes, budget)
		if rerr != nil {
			return mapReadErr(rerr)
		}
		var p pinRecord
		reason, derr := decodeStrictJSON(data, &p, cfg.maxRecordBytes)
		if derr == nil {
			reason, derr = validatePinRecord(&p)
		}
		if derr != nil {
			if reason == "" {
				reason = "invalid_json"
			}
			return errStateCorrupt(reason, derr)
		}
		pe := pinEntry{Pin: p}
		if p.ExpiresAt != "" {
			t, _ := parseTimestamp(p.ExpiresAt)
			pe.Expires = &t
		}
		*pins = append(*pins, pe)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Source state and optional legacy source-lock validation
// ---------------------------------------------------------------------------

func protectSourceRefs(ctx context.Context, stateRoot *fsDir, refs *Refs, lim *scanLimits, budget *readBudget, cfg scanConfig) error {
	_ = cfg
	meta, err := lstatEntry(stateRoot, "sources")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return errIO("inspect_sources", err)
	}
	if err := checkPrivateSourceDir("sources", meta); err != nil {
		return err
	}
	dir, err := stateRoot.openChildDir("sources")
	if err != nil {
		return mapOpenDirErr(err)
	}
	defer dir.close()
	info, err := dir.file.Stat()
	if err != nil {
		return errIO("stat_sources_directory", err)
	}
	openedMeta, err := makeMeta(info)
	if err != nil {
		return errPerm("inspect_sources_directory", err)
	}
	if err := checkPrivateSourceDir("sources", openedMeta); err != nil {
		return err
	}

	names, err := dir.listNamesSorted(ctx, lim.remainingNames())
	if err != nil {
		return err
	}
	for _, name := range names {
		if lerr := lim.add(ctx); lerr != nil {
			return lerr
		}
		if name == "locks" {
			if err := validateSourceLocksDir(ctx, dir, lim); err != nil {
				return err
			}
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			return errStateCorrupt("invalid_source_entry_name", nil)
		}
		sourceID := strings.TrimSuffix(name, ".json")
		if !externalsource.ValidSourceID(sourceID) {
			return errStateCorrupt("invalid_source_id", nil)
		}
		m, err := lstatEntry(dir, name)
		if err != nil {
			return errIO("inspect_source_state", err)
		}
		if err := checkPrivateSourceFile(name, m); err != nil {
			return err
		}
		if m.size < 0 || m.size > externalsource.MaxStateBytes {
			return errStateCorrupt("source_state_oversized", nil)
		}
		f, fm, err := dir.openRegularRead(name)
		if err != nil {
			var ce *Error
			if errors.As(err, &ce) {
				return ce
			}
			return errIO("open_source_state", err)
		}
		if err := checkPrivateSourceFile(name, fm); err != nil {
			_ = f.Close()
			return err
		}
		if berr := budget.ensure(fm.size); berr != nil {
			_ = f.Close()
			return berr
		}
		data, rerr := io.ReadAll(io.LimitReader(f, externalsource.MaxStateBytes+1))
		cerr := f.Close()
		if rerr != nil {
			return errIO("read_source_state", rerr)
		}
		if cerr != nil {
			return errIO("close_source_state", cerr)
		}
		if len(data) > externalsource.MaxStateBytes {
			return errStateCorrupt("source_state_oversized", nil)
		}
		if berr := budget.charge(int64(len(data))); berr != nil {
			return berr
		}
		st, derr := externalsource.DecodeState(data)
		if derr != nil {
			return errStateCorrupt("source_state_corrupt", derr)
		}
		if verr := externalsource.ValidateState(st, sourceID); verr != nil {
			return errStateCorrupt("source_state_mismatch", verr)
		}
		refs.Digests[st.ManifestBlob] = true
		refs.Digests[st.SignatureBlob] = true
	}
	return nil
}

func validateSourceLocksDir(ctx context.Context, sourcesDir *fsDir, lim *scanLimits) error {
	const rel = "sources/locks"
	meta, err := lstatEntry(sourcesDir, "locks")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return errIO("inspect_source_locks", err)
	}
	if err := checkPrivateSourceDir(rel, meta); err != nil {
		return err
	}
	lockDir, err := sourcesDir.openChildDir("locks")
	if err != nil {
		return mapOpenDirErr(err)
	}
	defer lockDir.close()
	info, err := lockDir.file.Stat()
	if err != nil {
		return errIO("stat_source_locks", err)
	}
	openedMeta, err := makeMeta(info)
	if err != nil {
		return errPerm("inspect_source_locks", err)
	}
	if err := checkPrivateSourceDir(rel, openedMeta); err != nil {
		return err
	}
	names, err := lockDir.listNamesSorted(ctx, lim.remainingNames())
	if err != nil {
		return err
	}
	for _, name := range names {
		if lerr := lim.add(ctx); lerr != nil {
			return lerr
		}
		if !validSourceLockEntryName(name) {
			return errStateCorrupt("invalid_source_lock_name", nil)
		}
		m, err := lstatEntry(lockDir, name)
		if err != nil {
			return errIO("inspect_source_lock", err)
		}
		if err := checkPrivateSourceFile(rel+"/"+name, m); err != nil {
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

func checkPrivateSourceDir(rel string, m fileMeta) *Error {
	if m.symlink() {
		return errPerm("source_directory_symlink", fmt.Errorf("source state directory %q is a symlink", rel))
	}
	if !m.dir() {
		return errPerm("source_not_directory", fmt.Errorf("source state path %q is not a directory", rel))
	}
	if m.uid != uint32(os.Geteuid()) {
		return errPerm("source_directory_owner", fmt.Errorf("source state directory %q is owned by uid %d, want %d", rel, m.uid, os.Geteuid()))
	}
	if m.perm != 0o700 || m.mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errPerm("source_directory_permissions", fmt.Errorf("source state directory %q has mode %04o, want 0700", rel, m.perm))
	}
	return nil
}

func checkPrivateSourceFile(rel string, m fileMeta) *Error {
	if m.symlink() {
		return errPerm("source_file_symlink", fmt.Errorf("source state file %q is a symlink", rel))
	}
	if !m.regular() {
		return errPerm("source_not_regular_file", fmt.Errorf("source state entry %q is not a regular file", rel))
	}
	if m.uid != uint32(os.Geteuid()) {
		return errPerm("source_file_owner", fmt.Errorf("source state file %q is owned by uid %d, want %d", rel, m.uid, os.Geteuid()))
	}
	if m.nlink != 1 {
		return errPerm("source_file_links", fmt.Errorf("source state file %q has %d links, want 1", rel, m.nlink))
	}
	if m.perm != 0o600 || m.mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errPerm("source_file_permissions", fmt.Errorf("source state file %q has mode %04o, want 0600", rel, m.perm))
	}
	return nil
}
