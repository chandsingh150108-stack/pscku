// Durable approval record storage for pscku.
//
// Records are stored at <ApprovalsDir>/<approval-key>.json where the key is the
// lowercase SHA-256 hex digest of pkgbase + "\x00" + commit. The directory must
// be a private owner-only (0700) directory; records must be owner-only (0600)
// regular files with a single link and no symlinked path components. Writes use
// a persistent sidecar lock (<key>.json.lock), reload under that lock, and
// create the record exactly once via a same-directory temporary file, file
// fsync, atomic rename, and directory fsync. Existing corrupt, unsafe, or
// differing records are never overwritten.
package aurreview

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"pscku/internal/aurbuild"
	"pscku/internal/paths"
)

const (
	storeCodeVerificationFailed = "verification.failed"
	storeCodeStateUnavailable   = "environment.state_unavailable"
	storeCodeLockBusy           = "environment.lock_busy"
	storeCodeIO                 = "io.error"

	// ScanWarningApprovalCorrupt is emitted by FindPrior for corrupt, unsafe,
	// or key-mismatched approval records that are skipped.
	ScanWarningApprovalCorrupt = "review.approval_corrupt"
	// ScanWarningScanLimit is emitted by FindPrior when the bounded scan of
	// approval records exceeds its entry or byte budget.
	ScanWarningScanLimit = "review.scan_limit"

	maxStoreReasonBytes = 512
	maxScanEntries      = 10000
	maxScanBytes        = 64 << 20 // 64 MiB
	maxScanWarnings     = 64
	storeLockWait       = 2 * time.Second
	storeLockPoll       = 10 * time.Millisecond
)

// StoreError is the typed error returned by Store operations. Code is one of
// "verification.failed", "environment.state_unavailable",
// "environment.lock_busy", or "io.error". Diagnostic carries the canonical
// planner diagnostic when applicable (DiagnosticInvalidApproval for
// verification.failed).
type StoreError struct {
	Code       string
	Diagnostic DiagnosticCode
	Reason     string
	Err        error
}

// Error implements error.
func (e *StoreError) Error() string {
	if e == nil {
		return "aurreview: <nil store error>"
	}
	var b strings.Builder
	b.WriteString("aurreview: ")
	b.WriteString(e.Code)
	if e.Reason != "" {
		b.WriteString(": ")
		b.WriteString(e.Reason)
	}
	if e.Diagnostic != "" {
		fmt.Fprintf(&b, " (%s)", e.Diagnostic)
	}
	if e.Err != nil {
		b.WriteString(": ")
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

// Unwrap returns the underlying error cause, if any.
func (e *StoreError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// CodeOfStoreError extracts the typed store error code from err.
func CodeOfStoreError(err error) (string, bool) {
	var se *StoreError
	if errors.As(err, &se) {
		return se.Code, true
	}
	return "", false
}

// ScanWarning reports a bounded warning encountered during FindPrior.
type ScanWarning struct {
	Code    string
	Message string
}

// PriorScan is the result of scanning durable approvals for a pkgbase.
type PriorScan struct {
	Approval *Approval
	Warnings []ScanWarning
}

// Store is a handle to a durable approval directory.
type Store struct {
	ApprovalsDir string
	Now          func() time.Time
}

// NewStore returns a Store rooted at approvalsDir. A nil now defaults to
// time.Now.
func NewStore(approvalsDir string, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{ApprovalsDir: approvalsDir, Now: now}
}

func (s *Store) clock() time.Time {
	if s != nil && s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func boundReason(s string) string {
	if len(s) <= maxStoreReasonBytes {
		return s
	}
	cut := maxStoreReasonBytes - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func storeInvalidApproval(reason string, cause error) *StoreError {
	err := ErrInvalidApproval
	if cause != nil {
		err = fmt.Errorf("%w: %s", ErrInvalidApproval, boundReason(cause.Error()))
	}
	return &StoreError{
		Code:       storeCodeVerificationFailed,
		Diagnostic: DiagnosticInvalidApproval,
		Reason:     boundReason(reason),
		Err:        err,
	}
}

func storeStateUnavailable(reason string, err error) *StoreError {
	return &StoreError{
		Code:   storeCodeStateUnavailable,
		Reason: boundReason(reason),
		Err:    err,
	}
}

func storeIOError(reason string, err error) *StoreError {
	return &StoreError{
		Code:   storeCodeIO,
		Reason: boundReason(reason),
		Err:    err,
	}
}

func storeLockBusy(reason string, err error) *StoreError {
	return &StoreError{
		Code:   storeCodeLockBusy,
		Reason: boundReason(reason),
		Err:    err,
	}
}

func storeContextIOError(ctx context.Context) *StoreError {
	err := ctx.Err()
	return storeIOError("operation canceled: "+err.Error(), err)
}

func (s *Store) approvalsDir() (string, *StoreError) {
	if s == nil || s.ApprovalsDir == "" {
		return "", storeStateUnavailable("approvals directory is not configured", nil)
	}
	dir := s.ApprovalsDir
	if !filepath.IsAbs(dir) || strings.ContainsRune(dir, 0) {
		return "", storeStateUnavailable("approvals directory must be an absolute path", nil)
	}
	return filepath.Clean(dir), nil
}

// checkApprovalsDir verifies that dir, when present, is a private 0700
// directory owned by the effective UID with no symlinked components. A missing
// directory is reported as exists=false with no error.
func checkApprovalsDir(dir string) (bool, *StoreError) {
	err := paths.CheckPrivateDirForUID(dir, os.Geteuid())
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, storeStateUnavailable("approvals directory is not private or is inaccessible: "+err.Error(), err)
}

func openApprovalsDirFd(dir string) (*os.File, error) {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := checkPrivateDirFDInfo(info); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func checkPrivateDirFDInfo(info os.FileInfo) error {
	if info == nil {
		return errors.New("missing directory information")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("approvals path is not a real directory")
	}
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errors.New("approvals directory has special mode bits")
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		return fmt.Errorf("approvals directory has mode %04o, want 0700", perm)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot inspect approvals directory owner")
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("approvals directory is owned by uid %d, want %d", st.Uid, os.Geteuid())
	}
	return nil
}

// openRecordFile opens name fd-relative to dirfd without following symlinks.
// O_NONBLOCK avoids blocking on a FIFO before its file type can be checked.
func openRecordFile(dirfd int, name string) (*os.File, os.FileInfo, bool, *StoreError) {
	fd, err := syscall.Openat(dirfd, name,
		syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ENOENT):
			return nil, nil, true, nil
		case errors.Is(err, syscall.ELOOP),
			errors.Is(err, syscall.EACCES),
			errors.Is(err, syscall.EPERM),
			errors.Is(err, syscall.ENOTDIR),
			errors.Is(err, syscall.ENXIO):
			return nil, nil, false, storeInvalidApproval(
				"approval record is a symlink, non-regular, or inaccessible: "+err.Error(), err)
		default:
			return nil, nil, false, storeIOError("open approval record: "+err.Error(), err)
		}
	}
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		_ = syscall.Close(fd)
		return nil, nil, false, storeIOError("open approval record: invalid file descriptor", nil)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, false, storeIOError("stat approval record: "+err.Error(), err)
	}
	return f, info, false, nil
}

func validateRecordInfo(info os.FileInfo) error {
	if info == nil {
		return errors.New("missing file information")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("record is not a regular file")
	}
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errors.New("record has special mode bits")
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		return fmt.Errorf("record has mode %04o, want 0600", perm)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot inspect record owner and link count")
	}
	if st.Nlink != 1 {
		return fmt.Errorf("record has %d links, want 1", st.Nlink)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("record is owned by uid %d, want %d", st.Uid, os.Geteuid())
	}
	if info.Size() < 0 || info.Size() > MaxApprovalBytes {
		return fmt.Errorf("record size %d exceeds maximum %d", info.Size(), MaxApprovalBytes)
	}
	return nil
}

func readApprovalRecordData(f *os.File) ([]byte, *StoreError) {
	data, err := io.ReadAll(io.LimitReader(f, int64(MaxApprovalBytes)+1))
	if err != nil {
		return nil, storeIOError("read approval record: "+err.Error(), err)
	}
	if len(data) > MaxApprovalBytes {
		return nil, storeInvalidApproval(
			fmt.Sprintf("approval record exceeds %d bytes", MaxApprovalBytes), nil)
	}
	return data, nil
}

func loadRecordAt(dirfd int, key, pkgbase, commit string) (*Approval, bool, *StoreError) {
	f, info, missing, serr := openRecordFile(dirfd, key+".json")
	if serr != nil {
		return nil, false, serr
	}
	if missing {
		return nil, false, nil
	}
	defer f.Close()

	if err := validateRecordInfo(info); err != nil {
		return nil, false, storeInvalidApproval("approval record is unsafe or malformed: "+err.Error(), err)
	}
	data, serr := readApprovalRecordData(f)
	if serr != nil {
		return nil, false, serr
	}
	a, err := ParseApproval(data)
	if err != nil {
		return nil, false, storeInvalidApproval("invalid approval record: "+err.Error(), err)
	}
	if ApprovalKey(a.Pkgbase, a.Commit) != key {
		return nil, false, storeInvalidApproval("approval record key does not match its filename", nil)
	}
	if a.Pkgbase != pkgbase || a.Commit != commit {
		return nil, false, storeInvalidApproval("approval record pkgbase or commit does not match request", nil)
	}
	return a, true, nil
}

// Load returns the approval record for the exact pkgbase and commit. A missing
// approvals directory or record returns (nil, false, nil). Any existing record
// that is malformed, corrupt, insecure, or bound to a different key returns a
// *StoreError with code verification.failed and DiagnosticInvalidApproval.
func (s *Store) Load(ctx context.Context, pkgbase, commit string) (*Approval, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, false, storeContextIOError(ctx)
	}
	if err := aurbuild.ValidatePackageName(pkgbase); err != nil {
		return nil, false, storeInvalidApproval("invalid pkgbase: "+err.Error(), err)
	}
	if err := ValidateCommit(commit); err != nil {
		return nil, false, storeInvalidApproval("invalid commit: "+err.Error(), err)
	}
	dir, serr := s.approvalsDir()
	if serr != nil {
		return nil, false, serr
	}
	exists, serr := checkApprovalsDir(dir)
	if serr != nil {
		return nil, false, serr
	}
	if !exists {
		return nil, false, nil
	}
	dirFile, err := openApprovalsDirFd(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, storeStateUnavailable("open approvals directory: "+err.Error(), err)
	}
	defer dirFile.Close()

	if err := ctx.Err(); err != nil {
		return nil, false, storeContextIOError(ctx)
	}
	key := ApprovalKey(pkgbase, commit)
	a, found, serr := loadRecordAt(int(dirFile.Fd()), key, pkgbase, commit)
	if serr != nil {
		return nil, false, serr
	}
	if !found {
		return nil, false, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, false, storeContextIOError(ctx)
	}
	return a, true, nil
}

func sameApprovalFiles(a, b *Approval) bool {
	if a == nil || b == nil || len(a.Files) != len(b.Files) {
		return false
	}
	for i := range a.Files {
		if a.Files[i] != b.Files[i] {
			return false
		}
	}
	return true
}

func copyApproval(a *Approval) *Approval {
	if a == nil {
		return nil
	}
	out := *a
	out.Files = append([]File(nil), a.Files...)
	return &out
}

// SaveResult reports whether SaveWithStatus created a new durable record.
type SaveResult struct {
	Created bool
}

// Save durably stores a validated approval record exactly once per
// (pkgbase, commit) key. If a valid identical record already exists (ignoring
// created_at), the existing record is returned unchanged. If an existing record
// differs or is corrupt/unsafe, Save fails closed and never overwrites it.
func (s *Store) Save(ctx context.Context, a *Approval) (*Approval, error) {
	stored, _, err := s.SaveWithStatus(ctx, a)
	return stored, err
}

// SaveWithStatus behaves exactly like Save and additionally reports whether
// this call created and durably persisted a new approval record. Created is
// true only after a new record write (rename and directory fsync) succeeds; an
// identical existing record returns Created=false with a nil error. On any
// error the returned approval is nil and the result is zero.
func (s *Store) SaveWithStatus(ctx context.Context, a *Approval) (*Approval, SaveResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if a == nil {
		return nil, SaveResult{}, storeInvalidApproval("nil approval", nil)
	}
	stored := copyApproval(a)
	if stored.CreatedAt == "" {
		stored.CreatedAt = s.clock().UTC().Format(time.RFC3339Nano)
	}
	if err := ValidateApproval(stored); err != nil {
		return nil, SaveResult{}, storeInvalidApproval("invalid approval: "+err.Error(), err)
	}
	data, err := MarshalApproval(stored)
	if err != nil {
		return nil, SaveResult{}, storeInvalidApproval("marshal approval: "+err.Error(), err)
	}
	dir, serr := s.approvalsDir()
	if serr != nil {
		return nil, SaveResult{}, serr
	}
	if err := paths.EnsurePrivateDir(dir); err != nil {
		return nil, SaveResult{}, storeStateUnavailable("ensure private approvals directory: "+err.Error(), err)
	}
	dirFile, err := openApprovalsDirFd(dir)
	if err != nil {
		return nil, SaveResult{}, storeStateUnavailable("open approvals directory: "+err.Error(), err)
	}
	defer dirFile.Close()
	dirfd := int(dirFile.Fd())

	key := ApprovalKey(stored.Pkgbase, stored.Commit)
	lockName := key + ".json.lock"
	lockFile, serr := acquireRecordLock(ctx, dirfd, lockName)
	if serr != nil {
		return nil, SaveResult{}, serr
	}
	defer releaseRecordLock(lockFile)

	if err := ctx.Err(); err != nil {
		return nil, SaveResult{}, storeContextIOError(ctx)
	}
	existing, found, serr := loadRecordAt(dirfd, key, stored.Pkgbase, stored.Commit)
	if serr != nil {
		return nil, SaveResult{}, serr
	}
	if found {
		if existing.Pkgbase != stored.Pkgbase || existing.Commit != stored.Commit ||
			!sameApprovalFiles(existing, stored) {
			return nil, SaveResult{}, storeInvalidApproval(
				"existing approval record differs from requested approval; refusing to overwrite", nil)
		}
		return existing, SaveResult{Created: false}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, SaveResult{}, storeContextIOError(ctx)
	}
	if serr := writeNewRecord(dirfd, key+".json", key, data); serr != nil {
		return nil, SaveResult{}, serr
	}
	return stored, SaveResult{Created: true}, nil
}

// acquireRecordLock acquires an exclusive advisory flock on the persistent
// sidecar lock file relative to dirfd. It waits at most storeLockWait, polling
// and respecting ctx. The lock file is never unlinked.
func acquireRecordLock(ctx context.Context, dirfd int, lockName string) (*os.File, *StoreError) {
	fd, err := syscall.Openat(dirfd, lockName,
		syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, storeStateUnavailable("open approval lock: "+err.Error(), err)
	}
	f := os.NewFile(uintptr(fd), lockName)
	if f == nil {
		_ = syscall.Close(fd)
		return nil, storeStateUnavailable("open approval lock: invalid file descriptor", nil)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, storeStateUnavailable("stat approval lock: "+err.Error(), err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, storeStateUnavailable("approval lock is not a regular file", nil)
	}
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		_ = f.Close()
		return nil, storeStateUnavailable("approval lock has special mode bits", nil)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		_ = f.Close()
		return nil, storeStateUnavailable("cannot inspect approval lock owner", nil)
	}
	if st.Nlink != 1 {
		_ = f.Close()
		return nil, storeStateUnavailable(fmt.Sprintf("approval lock has %d links, want 1", st.Nlink), nil)
	}
	if int(st.Uid) != os.Geteuid() {
		_ = f.Close()
		return nil, storeStateUnavailable(
			fmt.Sprintf("approval lock is owned by uid %d, want %d", st.Uid, os.Geteuid()), nil)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, storeStateUnavailable("set approval lock mode: "+err.Error(), err)
	}

	deadline := time.Now().Add(storeLockWait)
	fd = int(f.Fd())
	for {
		if err := ctx.Err(); err != nil {
			_ = f.Close()
			return nil, storeLockBusy("context canceled while waiting for approval lock", err)
		}
		err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return f, nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			_ = f.Close()
			return nil, storeIOError("acquire approval lock: "+err.Error(), err)
		}
		now := time.Now()
		if !now.Before(deadline) {
			_ = f.Close()
			return nil, storeLockBusy("approval record lock is busy after bounded wait", nil)
		}
		wait := storeLockPoll
		if remaining := deadline.Sub(now); remaining < wait {
			wait = remaining
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			_ = f.Close()
			return nil, storeLockBusy("context canceled while waiting for approval lock", ctx.Err())
		case <-timer.C:
		}
	}
}

func releaseRecordLock(f *os.File) {
	if f == nil {
		return
	}
	fd := int(f.Fd())
	for {
		err := syscall.Flock(fd, syscall.LOCK_UN)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		break
	}
	// Never unlink the persistent sidecar lock file.
	_ = f.Close()
}

func createRecordTemp(dirfd int, key string) (*os.File, string, *StoreError) {
	for attempt := 0; attempt < 16; attempt++ {
		var b [16]byte
		if _, err := crand.Read(b[:]); err != nil {
			return nil, "", storeIOError("generate temp record name: "+err.Error(), err)
		}
		name := "." + key + ".tmp." + hex.EncodeToString(b[:])
		fd, err := syscall.Openat(dirfd, name,
			syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
		if err == nil {
			f := os.NewFile(uintptr(fd), name)
			if f == nil {
				_ = syscall.Close(fd)
				_ = syscall.Unlinkat(dirfd, name)
				return nil, "", storeIOError("create temp approval record: invalid file descriptor", nil)
			}
			return f, name, nil
		}
		if errors.Is(err, syscall.EEXIST) {
			continue
		}
		return nil, "", storeIOError("create temp approval record: "+err.Error(), err)
	}
	return nil, "", storeIOError("create temp approval record: name collisions exhausted", nil)
}

func writeAllFile(f *os.File, data []byte) error {
	for len(data) > 0 {
		n, err := f.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func fsyncFD(fd int) error {
	for {
		err := syscall.Fsync(fd)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return err
	}
}

func writeNewRecord(dirfd int, targetName, key string, data []byte) *StoreError {
	f, tempName, serr := createRecordTemp(dirfd, key)
	if serr != nil {
		return serr
	}
	closed := false
	cleanup := func() {
		if !closed {
			_ = f.Close()
			closed = true
		}
		_ = syscall.Unlinkat(dirfd, tempName)
	}
	if err := f.Chmod(0o600); err != nil {
		cleanup()
		return storeIOError("set temp approval record mode: "+err.Error(), err)
	}
	info, err := f.Stat()
	if err != nil {
		cleanup()
		return storeIOError("stat temp approval record: "+err.Error(), err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() ||
		info.Mode().Perm() != 0o600 {
		cleanup()
		return storeIOError("temp approval record has unexpected type or mode", nil)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 || int(st.Uid) != os.Geteuid() {
		cleanup()
		return storeIOError("temp approval record has unexpected owner or link count", nil)
	}
	if err := writeAllFile(f, data); err != nil {
		cleanup()
		return storeIOError("write temp approval record: "+err.Error(), err)
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return storeIOError("sync temp approval record: "+err.Error(), err)
	}
	if err := f.Close(); err != nil {
		closed = true
		_ = syscall.Unlinkat(dirfd, tempName)
		return storeIOError("close temp approval record: "+err.Error(), err)
	}
	closed = true
	if err := syscall.Renameat(dirfd, tempName, dirfd, targetName); err != nil {
		_ = syscall.Unlinkat(dirfd, tempName)
		return storeIOError("rename approval record into place: "+err.Error(), err)
	}
	if err := fsyncFD(dirfd); err != nil {
		return storeIOError("sync approvals directory: "+err.Error(), err)
	}
	return nil
}

func isApprovalRecordName(name string) bool {
	if len(name) != 64+len(".json") || !strings.HasSuffix(name, ".json") {
		return false
	}
	for i := 0; i < 64; i++ {
		c := name[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

// FindPrior scans durable approvals for pkgbase and returns the valid record
// with the greatest created_at (UTC), breaking ties by greatest commit byte
// order. Corrupt, unsafe, or key-mismatched records are skipped with bounded
// review.approval_corrupt warnings. If the scan exceeds 10000 matching entries
// or 64 MiB of record bytes, no approval is returned and a review.scan_limit
// warning is emitted.
func (s *Store) FindPrior(ctx context.Context, pkgbase string) (PriorScan, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return PriorScan{}, storeContextIOError(ctx)
	}
	if err := aurbuild.ValidatePackageName(pkgbase); err != nil {
		return PriorScan{}, storeInvalidApproval("invalid pkgbase: "+err.Error(), err)
	}
	dir, serr := s.approvalsDir()
	if serr != nil {
		return PriorScan{}, serr
	}
	exists, serr := checkApprovalsDir(dir)
	if serr != nil {
		return PriorScan{}, serr
	}
	if !exists {
		return PriorScan{}, nil
	}
	dirFile, err := openApprovalsDirFd(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PriorScan{}, nil
		}
		return PriorScan{}, storeStateUnavailable("open approvals directory: "+err.Error(), err)
	}
	defer dirFile.Close()

	names, limit, serr := listApprovalRecordNames(ctx, dirFile)
	if serr != nil {
		return PriorScan{}, serr
	}
	if limit {
		return PriorScan{Warnings: []ScanWarning{{
			Code:    ScanWarningScanLimit,
			Message: fmt.Sprintf("approval scan exceeds %d matching entries", maxScanEntries),
		}}}, nil
	}
	sort.Strings(names)
	dirfd := int(dirFile.Fd())

	var warnings []ScanWarning
	addWarning := func(message string) {
		if len(warnings) >= maxScanWarnings {
			return
		}
		warnings = append(warnings, ScanWarning{
			Code:    ScanWarningApprovalCorrupt,
			Message: boundReason(message),
		})
	}
	limitScan := func(message string) (PriorScan, error) {
		return PriorScan{Warnings: []ScanWarning{{
			Code:    ScanWarningScanLimit,
			Message: boundReason(message),
		}}}, nil
	}

	var totalBytes int64
	var best *Approval
	var bestTime time.Time
	var bestCommit string
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return PriorScan{}, storeContextIOError(ctx)
		}
		f, info, missing, serr := openRecordFile(dirfd, name)
		if serr != nil {
			if serr.Code == storeCodeVerificationFailed {
				addWarning(name + ": " + serr.Reason)
				continue
			}
			return PriorScan{}, serr
		}
		if missing {
			continue
		}
		size := info.Size()
		if size > 0 {
			if size > maxScanBytes-totalBytes {
				_ = f.Close()
				return limitScan(fmt.Sprintf("approval scan exceeds %d bytes", maxScanBytes))
			}
			totalBytes += size
		}
		if err := validateRecordInfo(info); err != nil {
			_ = f.Close()
			addWarning(name + ": unsafe or malformed record: " + err.Error())
			continue
		}
		data, serr := readApprovalRecordData(f)
		_ = f.Close()
		if serr != nil {
			if serr.Code == storeCodeVerificationFailed {
				addWarning(name + ": " + serr.Reason)
				continue
			}
			return PriorScan{}, serr
		}
		if err := ctx.Err(); err != nil {
			return PriorScan{}, storeContextIOError(ctx)
		}
		a, err := ParseApproval(data)
		if err != nil {
			addWarning(name + ": invalid approval record: " + err.Error())
			continue
		}
		key := strings.TrimSuffix(name, ".json")
		if ApprovalKey(a.Pkgbase, a.Commit) != key {
			addWarning(name + ": approval record key does not match its filename")
			continue
		}
		if a.Pkgbase != pkgbase {
			continue
		}
		created, err := time.Parse(time.RFC3339Nano, a.CreatedAt)
		if err != nil {
			addWarning(name + ": invalid created_at: " + err.Error())
			continue
		}
		if best == nil || created.After(bestTime) ||
			(created.Equal(bestTime) && a.Commit > bestCommit) {
			best = a
			bestTime = created
			bestCommit = a.Commit
		}
	}
	return PriorScan{Approval: best, Warnings: warnings}, nil
}

func listApprovalRecordNames(ctx context.Context, dirFile *os.File) ([]string, bool, *StoreError) {
	var names []string
	for {
		if err := ctx.Err(); err != nil {
			return nil, false, storeContextIOError(ctx)
		}
		entries, err := dirFile.ReadDir(256)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, false, storeStateUnavailable("read approvals directory: "+err.Error(), err)
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return nil, false, storeContextIOError(ctx)
			}
			name := entry.Name()
			if !isApprovalRecordName(name) {
				continue
			}
			if len(names) >= maxScanEntries {
				return nil, true, nil
			}
			names = append(names, name)
		}
	}
	return names, false, nil
}
