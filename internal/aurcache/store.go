package aurcache

import (
	"context"
	"crypto/sha256"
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

	"pscku/internal/cache"
	"pscku/internal/cacheentry"
	"pscku/internal/locks"
)

// Store provides the read-only and mutation operations for the disposable
// AUR RPC metadata cache class. It performs no filesystem writes during
// construction or Load, and never acquires or creates locks during Load when
// the persistent maintenance lock is absent.
type Store struct {
	cacheRoot string
	lk        *locks.Manager
	now       func() time.Time
	fsOps     *cache.FSOps
}

// NewStore constructs a Store over an already-resolved cache root. It
// performs no filesystem, directory, lock, or temp-file I/O.
func NewStore(cacheRoot string, lk *locks.Manager, now func() time.Time, fsOps *cache.FSOps) (*Store, error) {
	if cacheRoot == "" || strings.IndexByte(cacheRoot, 0) >= 0 {
		return nil, fmt.Errorf("aurcache: invalid cache root")
	}
	if !filepath.IsAbs(cacheRoot) {
		return nil, fmt.Errorf("aurcache: cache root must be absolute")
	}
	cleaned := filepath.Clean(cacheRoot)
	if cleaned == string(filepath.Separator) {
		return nil, fmt.Errorf("aurcache: refusing filesystem root as cache root")
	}
	if lk == nil {
		return nil, fmt.Errorf("aurcache: locks manager is required")
	}
	if now == nil {
		now = time.Now
	}
	return &Store{
		cacheRoot: cleaned,
		lk:        lk,
		now:       now,
		fsOps:     fsOps,
	}, nil
}

func validateOperation(op Op) error {
	if op != OpSearch && op != OpInfo {
		return &Error{
			Code:      "usage.invalid_argument",
			Operation: operationName(op),
			Reason:    "invalid_operation",
		}
	}
	return nil
}

func validateCacheKey(op Op, key string) error {
	if len(key) != 64 {
		return &Error{
			Code:      "usage.invalid_argument",
			Operation: operationName(op),
			Reason:    "invalid_key",
		}
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return &Error{
			Code:      "usage.invalid_argument",
			Operation: operationName(op),
			Reason:    "invalid_key",
		}
	}
	return nil
}

func (s *Store) nowUTC() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

func nonNilContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func permissionError(op Op, reason string, cause error) *Error {
	joined := ErrUnsafeLayout
	if cause != nil {
		joined = errors.Join(ErrUnsafeLayout, cause)
	}
	return &Error{
		Code:      "environment.permission",
		Operation: operationName(op),
		Reason:    reason,
		Err:       joined,
	}
}

func cacheCorruptError(op Op, reason string, cause error) *Error {
	joined := ErrCorrupt
	if cause != nil {
		joined = errors.Join(ErrCorrupt, cause)
	}
	return &Error{
		Code:      "cache.corrupt",
		Operation: operationName(op),
		Reason:    reason,
		Err:       joined,
	}
}

func ioError(op Op, reason string, cause error) *Error {
	if reason == "" {
		reason = "io_failed"
	}
	return &Error{
		Code:      "io.error",
		Operation: operationName(op),
		Reason:    reason,
		Err:       cause,
	}
}

func cancelledError(op Op, cause error) *Error {
	return &Error{
		Code:      "cancelled",
		Operation: operationName(op),
		Reason:    "context_cancelled",
		Err:       cause,
	}
}

func limitError(op Op, limit string, capBytes, required int64, reason string) *Error {
	return &Error{
		Code:          "cache.limit",
		Operation:     operationName(op),
		Limit:         limit,
		CapBytes:      capBytes,
		RequiredBytes: required,
		Reason:        reason,
		Err:           ErrLimit,
	}
}

func (s *Store) mapLockError(op Op, err error, reason string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, locks.ErrBusy) {
		return &Error{
			Code:      "environment.lock_busy",
			Operation: operationName(op),
			Reason:    reason,
			Err:       err,
		}
	}
	if errors.Is(err, locks.ErrUnsafe) || errors.Is(err, locks.ErrInvalidPath) {
		return permissionError(op, reason, err)
	}
	return ioError(op, reason, err)
}

func mapCacheUnsafe(op Op, err error, reason string) error {
	if errors.Is(err, cache.ErrLockBusy) {
		return &Error{
			Code:      "environment.lock_busy",
			Operation: operationName(op),
			Reason:    reason,
			Err:       err,
		}
	}
	if errors.Is(err, cache.ErrUnsafePath) {
		return permissionError(op, reason, err)
	}
	return ioError(op, reason, err)
}

func mapCacheBlobLockError(op Op, err error) error {
	if errors.Is(err, cache.ErrLockBusy) {
		return &Error{
			Code:      "environment.lock_busy",
			Operation: operationName(op),
			Reason:    "cache_blob_lock_failed",
			Err:       err,
		}
	}
	if errors.Is(err, cache.ErrUnsafePath) {
		return permissionError(op, "cache_blob_lock_failed", err)
	}
	return ioError(op, "cache_blob_lock_failed", err)
}

// Load reads and validates one cached snapshot for op/key.
func (s *Store) Load(ctx context.Context, op Op, key string) (Loaded, error) {
	if s == nil {
		return Loaded{}, ioError(op, "store_unavailable", errors.New("nil store"))
	}
	if err := validateOperation(op); err != nil {
		return Loaded{}, err
	}
	if err := validateCacheKey(op, key); err != nil {
		return Loaded{}, err
	}
	ctx = nonNilContext(ctx)
	if err := ctx.Err(); err != nil {
		return Loaded{}, cancelledError(op, err)
	}

	release, err := s.acquireExistingMaintenance(op)
	if err != nil {
		return Loaded{}, err
	}
	if release != nil {
		defer release()
	}
	return s.loadEntryReadOnly(ctx, op, key)
}

func (s *Store) acquireExistingMaintenance(op Op) (func(), error) {
	lock, err := s.lk.AcquireExisting(
		s.lk.GlobalMaintenancePath(),
		locks.Shared,
		locks.Options{Wait: locks.DefaultShortWait, Purpose: "cache-maintenance"},
	)
	if err != nil {
		if errors.Is(err, locks.ErrAbsent) {
			return nil, nil
		}
		return nil, s.mapLockError(op, err, "cache_maintenance_lock_failed")
	}
	return func() { _ = lock.Release() }, nil
}

func (s *Store) loadEntryReadOnly(ctx context.Context, op Op, key string) (Loaded, error) {
	if err := ctx.Err(); err != nil {
		return Loaded{}, cancelledError(op, err)
	}
	view, exists, err := cache.OpenReadOnly(s.cacheRoot)
	if err != nil {
		return Loaded{}, mapCacheUnsafe(op, err, "unsafe_cache_layout")
	}
	if !exists {
		return Loaded{}, fmt.Errorf("%w: cache root absent", ErrMiss)
	}
	defer func() { _ = view.Close() }()

	rootFd, ok, err := openRootReadOnly(s.cacheRoot, op)
	if err != nil {
		return Loaded{}, err
	}
	if !ok {
		return Loaded{}, fmt.Errorf("%w: cache root absent", ErrMiss)
	}
	defer syscall.Close(rootFd)

	entriesFd, ok, err := openChildPrivateDirReadOnly(rootFd, "entries", op)
	if err != nil {
		return Loaded{}, err
	}
	if !ok {
		return Loaded{}, fmt.Errorf("%w: entries directory absent", ErrMiss)
	}
	defer syscall.Close(entriesFd)

	aurFd, ok, err := openChildPrivateDirReadOnly(entriesFd, cacheentry.KindAURRPC, op)
	if err != nil {
		return Loaded{}, err
	}
	if !ok {
		return Loaded{}, fmt.Errorf("%w: aur-rpc directory absent", ErrMiss)
	}
	defer syscall.Close(aurFd)

	record, err := readEntryRecordAt(aurFd, key, op)
	if err != nil {
		return Loaded{}, err
	}
	entry, err := cacheentry.ParseNewEntry(record, cacheentry.KindAURRPC, key)
	if err != nil {
		return Loaded{}, cacheCorruptError(op, "invalid_entry", err)
	}
	if int64(len(record))+entry.Size > cacheentry.MaxEntryBytes {
		return Loaded{}, cacheCorruptError(op, "entry_bounds_exceeded", nil)
	}

	blob, err := view.OpenBlobReadOnly(entry.Digest, cacheentry.MaxEntryBytes)
	if err != nil {
		switch {
		case errors.Is(err, cache.ErrNotFound):
			return Loaded{}, fmt.Errorf("%w: snapshot blob absent", ErrMiss)
		case errors.Is(err, cache.ErrUnsafePath):
			return Loaded{}, permissionError(op, "unsafe_blob_layout", err)
		case errors.Is(err, cache.ErrInvalidDigest):
			return Loaded{}, cacheCorruptError(op, "invalid_digest", err)
		case errors.Is(err, cache.ErrCorrupt), errors.Is(err, cache.ErrTooLarge):
			return Loaded{}, cacheCorruptError(op, "blob_corrupt", err)
		default:
			return Loaded{}, ioError(op, "blob_read_failed", err)
		}
	}
	defer func() { _ = blob.Close() }()

	if blob.Info().Size != entry.Size {
		return Loaded{}, cacheCorruptError(op, "blob_size_mismatch", nil)
	}
	if int64(len(record))+blob.Info().Size > cacheentry.MaxEntryBytes {
		return Loaded{}, cacheCorruptError(op, "combined_bounds_exceeded", nil)
	}

	snap, err := DecodeSnapshotExpected(blob.Bytes(), op)
	if err != nil {
		reason := "snapshot_invalid"
		var ae *Error
		if errors.As(err, &ae) && ae != nil && ae.Reason != "" {
			reason = ae.Reason
		}
		return Loaded{}, cacheCorruptError(op, reason, err)
	}
	return Loaded{Entry: entry, Snapshot: snap}, nil
}

func openRootReadOnly(root string, op Op) (int, bool, error) {
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ENOENT):
			return -1, false, nil
		case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR),
			errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
			return -1, false, permissionError(op, "unsafe_cache_root", err)
		default:
			return -1, false, ioError(op, "open_cache_root_failed", err)
		}
	}
	if err := validatePrivateDirFd(fd, op, "unsafe_cache_root"); err != nil {
		_ = syscall.Close(fd)
		return -1, false, err
	}
	return fd, true, nil
}

func openChildPrivateDirReadOnly(parentFd int, name string, op Op) (int, bool, error) {
	fd, err := syscall.Openat(parentFd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ENOENT):
			return -1, false, nil
		case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR),
			errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
			return -1, false, permissionError(op, "unsafe_cache_directory", err)
		default:
			return -1, false, ioError(op, "open_cache_directory_failed", err)
		}
	}
	if err := validatePrivateDirFd(fd, op, "unsafe_cache_directory"); err != nil {
		_ = syscall.Close(fd)
		return -1, false, err
	}
	return fd, true, nil
}

func validatePrivateDirFd(fd int, op Op, reason string) error {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return ioError(op, "stat_cache_directory_failed", err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return permissionError(op, reason, nil)
	}
	if int(st.Uid) != os.Geteuid() {
		return permissionError(op, reason, nil)
	}
	if st.Mode&0o7777 != 0o700 {
		return permissionError(op, reason, nil)
	}
	return nil
}

func validateStrictRegularFd(fd int, mode uint32, op Op, reason string) error {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return ioError(op, "stat_entry_failed", err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		st.Nlink != 1 ||
		int(st.Uid) != os.Geteuid() ||
		st.Mode&0o7777 != mode {
		return permissionError(op, reason, nil)
	}
	return nil
}

func readEntryRecordAt(dirFd int, key string, op Op) ([]byte, error) {
	name := key + ".json"
	fd, err := syscall.Openat(dirFd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ENOENT):
			return nil, fmt.Errorf("%w: entry absent", ErrMiss)
		case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR),
			errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
			return nil, permissionError(op, "unsafe_entry_layout", err)
		default:
			return nil, ioError(op, "open_entry_failed", err)
		}
	}
	if err := validateStrictRegularFd(fd, 0o600, op, "unsafe_entry_layout"); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	data, rerr := io.ReadAll(io.LimitReader(f, cacheentry.MaxEntryRecordBytes+1))
	cerr := f.Close()
	if rerr != nil {
		return nil, ioError(op, "read_entry_failed", rerr)
	}
	if cerr != nil {
		return nil, ioError(op, "close_entry_failed", cerr)
	}
	if int64(len(data)) > cacheentry.MaxEntryRecordBytes {
		return nil, cacheCorruptError(op, "entry_record_too_large", nil)
	}
	return data, nil
}

type preparedCommit struct {
	key        string
	snapshot   Snapshot
	blob       []byte
	digest     string
	entry      cacheentry.Entry
	record     []byte
	recordSize int64
}

type pendingCommit struct {
	key      string
	snapshot Snapshot
}

func strictEntryTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

func canonicalEntryRecordBytes(e cacheentry.Entry) []byte {
	return []byte(fmt.Sprintf(
		"{\"schema\":\"%s\",\"kind\":\"%s\",\"key\":\"%s\",\"digest\":\"%s\",\"size\":%d,\"created_at\":\"%s\",\"fetched_at\":\"%s\",\"last_used_at\":\"%s\"}\n",
		e.Schema, e.Kind, e.Key, e.Digest, e.Size,
		strictEntryTime(e.CreatedAt), strictEntryTime(e.FetchedAt), strictEntryTime(e.LastUsedAt),
	))
}

func (s *Store) prepareCommit(op Op, key string, snap Snapshot, now time.Time) (preparedCommit, error) {
	if err := validateCacheKey(op, key); err != nil {
		return preparedCommit{}, err
	}
	encoded, err := EncodeSnapshot(snap)
	if err != nil {
		reason := "snapshot_invalid"
		var ae *Error
		if errors.As(err, &ae) && ae != nil && ae.Reason != "" {
			reason = ae.Reason
		}
		return preparedCommit{}, cacheCorruptError(op, reason, err)
	}
	if snap.Operation != op {
		return preparedCommit{}, cacheCorruptError(op, "operation_mismatch", nil)
	}
	if now.IsZero() {
		return preparedCommit{}, cacheCorruptError(op, "invalid_timestamp", nil)
	}
	now = now.UTC().Truncate(time.Second)
	sum := sha256.Sum256(encoded)
	digest := hex.EncodeToString(sum[:])

	entry := cacheentry.Entry{
		Schema:     cacheentry.SchemaEntryV1,
		Kind:       cacheentry.KindAURRPC,
		Key:        key,
		Digest:     digest,
		Size:       int64(len(encoded)),
		CreatedAt:  now,
		FetchedAt:  now,
		LastUsedAt: now,
	}
	recordLen := int64(len(canonicalEntryRecordBytes(entry)))
	if recordLen > cacheentry.MaxEntryRecordBytes {
		return preparedCommit{}, limitError(op, "entry_record", cacheentry.MaxEntryRecordBytes, recordLen, "entry_record_exceeded")
	}
	combined := recordLen + int64(len(encoded))
	if combined > cacheentry.MaxEntryBytes {
		return preparedCommit{}, limitError(op, "entry", cacheentry.MaxEntryBytes, combined, "entry_size_exceeded")
	}
	if err := cacheentry.ValidateNewEntry(entry, cacheentry.KindAURRPC, key); err != nil {
		return preparedCommit{}, cacheCorruptError(op, "invalid_entry", err)
	}
	record, err := cacheentry.EncodeEntry(entry)
	if err != nil {
		return preparedCommit{}, cacheCorruptError(op, "invalid_entry", err)
	}
	if int64(len(record)) > cacheentry.MaxEntryRecordBytes {
		return preparedCommit{}, limitError(op, "entry_record", cacheentry.MaxEntryRecordBytes, int64(len(record)), "entry_record_exceeded")
	}
	if int64(len(record))+int64(len(encoded)) > cacheentry.MaxEntryBytes {
		return preparedCommit{}, limitError(op, "entry", cacheentry.MaxEntryBytes, int64(len(record))+int64(len(encoded)), "entry_size_exceeded")
	}
	return preparedCommit{
		key:        key,
		snapshot:   snap,
		blob:       encoded,
		digest:     digest,
		entry:      entry,
		record:     record,
		recordSize: int64(len(record)),
	}, nil
}

// Commit validates and atomically publishes one snapshot blob and entry
// record under the exclusive maintenance lock.
func (s *Store) Commit(ctx context.Context, op Op, key string, snap Snapshot, now time.Time) (cacheentry.Entry, error) {
	entries, err := s.commitMany(ctx, op, []pendingCommit{{key: key, snapshot: snap}}, now)
	if err != nil {
		return cacheentry.Entry{}, err
	}
	if len(entries) != 1 {
		return cacheentry.Entry{}, ioError(op, "commit_result_missing", nil)
	}
	return entries[0], nil
}

func (s *Store) validateExistingCacheReadOnly(op Op) (bool, error) {
	info, err := os.Lstat(s.cacheRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return false, permissionError(op, "unsafe_cache_root", err)
		}
		return false, ioError(op, "stat_cache_root_failed", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, permissionError(op, "unsafe_cache_root", nil)
	}
	view, exists, verr := cache.OpenReadOnly(s.cacheRoot)
	if verr != nil {
		return false, mapCacheUnsafe(op, verr, "unsafe_cache_layout")
	}
	if view != nil {
		_ = view.Close()
	}
	return exists, nil
}

func (s *Store) commitMany(ctx context.Context, op Op, items []pendingCommit, now time.Time) ([]cacheentry.Entry, error) {
	if s == nil {
		return nil, ioError(op, "store_unavailable", errors.New("nil store"))
	}
	if err := validateOperation(op); err != nil {
		return nil, err
	}
	ctx = nonNilContext(ctx)
	if err := ctx.Err(); err != nil {
		return nil, cancelledError(op, err)
	}
	if len(items) == 0 {
		return []cacheentry.Entry{}, nil
	}
	prepared := make([]preparedCommit, len(items))
	for i, item := range items {
		pc, err := s.prepareCommit(op, item.key, item.snapshot, now)
		if err != nil {
			return nil, err
		}
		prepared[i] = pc
	}
	if os.Geteuid() == 0 {
		return nil, permissionError(op, "root_writes_denied", nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, cancelledError(op, err)
	}

	cfg := cache.Config{
		MaxBlobSize: cacheentry.MaxEntryBytes,
		Now:         s.now,
		FSOps:       s.fsOps,
	}
	rootExists, err := s.validateExistingCacheReadOnly(op)
	if err != nil {
		return nil, err
	}
	if !rootExists {
		// Lazy root/known-directory creation is permitted only for
		// non-euid-0 writers; euid 0 was rejected above.
		c, oerr := cache.Open(s.cacheRoot, cfg)
		if oerr != nil {
			return nil, mapCacheUnsafe(op, oerr, "unsafe_cache_layout")
		}
		if eerr := c.EnsurePrivateDir("entries/" + cacheentry.KindAURRPC); eerr != nil {
			_ = c.Close()
			if errors.Is(eerr, cache.ErrUnsafePath) {
				return nil, permissionError(op, "unsafe_cache_layout", eerr)
			}
			return nil, ioError(op, "ensure_cache_directory_failed", eerr)
		}
		_ = c.Close()
	}

	maint, err := s.lk.AcquireInExistingRoot(
		s.lk.GlobalMaintenancePath(),
		locks.Exclusive,
		locks.Options{Wait: locks.DefaultShortWait, Purpose: "cache-maintenance"},
	)
	if err != nil {
		return nil, s.mapLockError(op, err, "cache_maintenance_lock_failed")
	}
	defer func() { _ = maint.Release() }()

	c, err := cache.Open(s.cacheRoot, cfg)
	if err != nil {
		return nil, mapCacheUnsafe(op, err, "unsafe_cache_layout")
	}
	defer func() { _ = c.Close() }()
	if err := c.EnsurePrivateDir("entries/" + cacheentry.KindAURRPC); err != nil {
		if errors.Is(err, cache.ErrUnsafePath) {
			return nil, permissionError(op, "unsafe_cache_layout", err)
		}
		return nil, ioError(op, "ensure_cache_directory_failed", err)
	}

	results := make([]cacheentry.Entry, 0, len(prepared))
	for i := range prepared {
		if err := ctx.Err(); err != nil {
			return nil, cancelledError(op, err)
		}
		entry, err := s.commitOneLocked(ctx, op, c, prepared[i])
		if err != nil {
			return nil, err
		}
		results = append(results, entry)
	}
	return results, nil
}

func (s *Store) commitOneLocked(ctx context.Context, op Op, c *cache.Cache, pc preparedCommit) (cacheentry.Entry, error) {
	if err := s.publishBlob(ctx, op, c, pc.digest, pc.blob); err != nil {
		return cacheentry.Entry{}, err
	}
	scanned, blobSizes, err := s.scanAURClass(op)
	if err != nil {
		return cacheentry.Entry{}, err
	}
	if err := s.enforceClassCap(op, c, scanned, blobSizes, pc.key, pc.recordSize, pc.digest, int64(len(pc.blob))); err != nil {
		return cacheentry.Entry{}, err
	}
	rel, err := cacheentry.EntryRelPath(cacheentry.KindAURRPC, pc.key)
	if err != nil {
		return cacheentry.Entry{}, cacheCorruptError(op, "invalid_key", err)
	}
	entryLockPath, err := s.lk.CacheResourcePath(locks.ResourceEntry, pc.key)
	if err != nil {
		return cacheentry.Entry{}, ioError(op, "entry_lock_path_failed", err)
	}
	entryLock, err := s.lk.AcquireInExistingRoot(
		entryLockPath,
		locks.Exclusive,
		locks.Options{Wait: locks.DefaultShortWait, Purpose: "cache-entry"},
	)
	if err != nil {
		return cacheentry.Entry{}, s.mapLockError(op, err, "cache_entry_lock_failed")
	}
	defer func() { _ = entryLock.Release() }()
	if err := c.WriteFileAtomic(rel, pc.record, 0o600); err != nil {
		if errors.Is(err, cache.ErrUnsafePath) {
			return cacheentry.Entry{}, permissionError(op, "unsafe_entry_layout", err)
		}
		return cacheentry.Entry{}, ioError(op, "write_entry_failed", err)
	}
	return pc.entry, nil
}

type blobInspection int

const (
	blobMissing blobInspection = iota
	blobValid
	blobCorrupt
)

func blobRelPath(digest string) string {
	return "blobs/sha256/" + digest[:2] + "/" + digest[2:]
}

func (s *Store) inspectExistingBlob(op Op, digest string) (blobInspection, string, error) {
	view, exists, err := cache.OpenReadOnly(s.cacheRoot)
	if err != nil {
		return blobMissing, "", mapCacheUnsafe(op, err, "unsafe_cache_layout")
	}
	if !exists {
		return blobMissing, "", nil
	}
	defer func() { _ = view.Close() }()
	_, err = view.VerifyBlobReadOnly(digest, cacheentry.MaxEntryBytes)
	if err == nil {
		return blobValid, "", nil
	}
	switch {
	case errors.Is(err, cache.ErrNotFound):
		return blobMissing, "", nil
	case errors.Is(err, cache.ErrUnsafePath):
		return blobMissing, "", permissionError(op, "unsafe_blob_layout", err)
	case errors.Is(err, cache.ErrTooLarge):
		return blobCorrupt, "existing_oversized_blob", nil
	case errors.Is(err, cache.ErrCorrupt):
		return blobCorrupt, "existing_digest_mismatch", nil
	case errors.Is(err, cache.ErrInvalidDigest):
		return blobCorrupt, "existing_digest_mismatch", nil
	default:
		return blobCorrupt, "existing_read_error", nil
	}
}

func (s *Store) publishBlob(ctx context.Context, op Op, c *cache.Cache, digest string, blob []byte) error {
	ctx = nonNilContext(ctx)
	for attempt := 0; attempt < 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return cancelledError(op, err)
		}
		// One strict per-digest blob lock is held across inspection, quarantine,
		// and publication. QuarantineIfCorruptLocked re-verifies under the same
		// held lock without reacquiring it, so there is no handoff window or
		// self-deadlock and stale corruption never quarantines valid bytes.
		unlock, err := c.AcquireBlobLock(ctx, digest)
		if err != nil {
			return mapCacheBlobLockError(op, err)
		}
		state, reason, inspectErr := s.inspectExistingBlob(op, digest)
		if inspectErr != nil {
			unlock()
			return inspectErr
		}
		switch state {
		case blobValid:
			unlock()
			return nil
		case blobMissing:
			shard := "blobs/sha256/" + digest[:2]
			if err := c.EnsurePrivateDir(shard); err != nil {
				unlock()
				if errors.Is(err, cache.ErrUnsafePath) {
					return permissionError(op, "unsafe_blob_layout", err)
				}
				return ioError(op, "ensure_blob_shard_failed", err)
			}
			if err := c.WriteFileAtomic(blobRelPath(digest), blob, 0o400); err != nil {
				unlock()
				if errors.Is(err, cache.ErrUnsafePath) {
					return permissionError(op, "unsafe_blob_layout", err)
				}
				return ioError(op, "write_blob_failed", err)
			}
			unlock()
			return nil
		case blobCorrupt:
			_, moved, qerr := c.QuarantineIfCorruptLocked(digest, reason)
			unlock()
			if qerr != nil {
				if errors.Is(qerr, cache.ErrUnsafePath) {
					return permissionError(op, "unsafe_blob_layout", qerr)
				}
				return ioError(op, "quarantine_blob_failed", qerr)
			}
			if !moved {
				// The blob was replaced with valid bytes (or removed) while
				// this lock was held; re-inspect on the next attempt.
				continue
			}
			continue
		}
	}
	return ioError(op, "blob_publish_retry_exhausted", nil)
}

type scannedEntry struct {
	key        string
	entry      cacheentry.Entry
	recordSize int64
}

func (s *Store) scanAURClass(op Op) ([]scannedEntry, map[string]int64, error) {
	rootFd, ok, err := openRootReadOnly(s.cacheRoot, op)
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return nil, nil, ioError(op, "cache_root_missing", nil)
	}
	defer syscall.Close(rootFd)
	entriesFd, ok, err := openChildPrivateDirReadOnly(rootFd, "entries", op)
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return nil, nil, ioError(op, "entries_directory_missing", nil)
	}
	defer syscall.Close(entriesFd)
	aurFd, ok, err := openChildPrivateDirReadOnly(entriesFd, cacheentry.KindAURRPC, op)
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return nil, nil, ioError(op, "aur_rpc_directory_missing", nil)
	}
	dirFile := os.NewFile(uintptr(aurFd), cacheentry.KindAURRPC)
	defer func() { _ = dirFile.Close() }()
	names := make([]string, 0, 32)
	observed := 0
	for {
		batch, rerr := dirFile.Readdirnames(128)
		for _, name := range batch {
			observed++
			if observed > 10000 {
				return nil, nil, limitError(op, "scan", 10000, int64(observed), "accounting_scan_limit")
			}
			names = append(names, name)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, nil, ioError(op, "scan_entries_failed", rerr)
		}
	}
	sort.Strings(names)

	scanned := make([]scannedEntry, 0, len(names))
	digests := make(map[string]struct{})
	for _, name := range names {
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		key := strings.TrimSuffix(name, ".json")
		if len(key) != 64 {
			continue
		}
		if err := validateCacheKey(op, key); err != nil {
			continue
		}
		entry, recordSize, valid, err := readScannedEntryAt(aurFd, key, op)
		if err != nil {
			return nil, nil, err
		}
		if !valid {
			continue
		}
		scanned = append(scanned, scannedEntry{key: key, entry: entry, recordSize: recordSize})
		digests[entry.Digest] = struct{}{}
	}

	blobSizes := make(map[string]int64, len(digests))
	if len(digests) == 0 {
		return scanned, blobSizes, nil
	}
	view, exists, err := cache.OpenReadOnly(s.cacheRoot)
	if err != nil {
		return nil, nil, mapCacheUnsafe(op, err, "unsafe_cache_layout")
	}
	if !exists {
		return nil, nil, ioError(op, "cache_root_missing", nil)
	}
	defer func() { _ = view.Close() }()
	for digest := range digests {
		stat, err := view.BlobStat(digest)
		if err != nil {
			if errors.Is(err, cache.ErrUnsafePath) {
				return nil, nil, permissionError(op, "unsafe_blob_layout", err)
			}
			return nil, nil, ioError(op, "blob_stat_failed", err)
		}
		if !stat.Exists {
			continue
		}
		if !stat.Valid {
			return nil, nil, permissionError(op, "unsafe_blob_layout", nil)
		}
		blobSizes[digest] = stat.Size
	}
	return scanned, blobSizes, nil
}

func readScannedEntryAt(dirFd int, key string, op Op) (cacheentry.Entry, int64, bool, error) {
	name := key + ".json"
	fd, err := syscall.Openat(dirFd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ENOENT):
			return cacheentry.Entry{}, 0, false, nil
		case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR),
			errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
			return cacheentry.Entry{}, 0, false, permissionError(op, "unsafe_entry_layout", err)
		default:
			return cacheentry.Entry{}, 0, false, ioError(op, "open_entry_failed", err)
		}
	}
	if err := validateStrictRegularFd(fd, 0o600, op, "unsafe_entry_layout"); err != nil {
		_ = syscall.Close(fd)
		return cacheentry.Entry{}, 0, false, err
	}
	f := os.NewFile(uintptr(fd), name)
	data, rerr := io.ReadAll(io.LimitReader(f, cacheentry.MaxEntryRecordBytes+1))
	cerr := f.Close()
	if rerr != nil {
		return cacheentry.Entry{}, 0, false, ioError(op, "read_entry_failed", rerr)
	}
	if cerr != nil {
		return cacheentry.Entry{}, 0, false, ioError(op, "close_entry_failed", cerr)
	}
	if int64(len(data)) > cacheentry.MaxEntryRecordBytes {
		return cacheentry.Entry{}, 0, false, nil
	}
	entry, perr := cacheentry.ParseNewEntry(data, cacheentry.KindAURRPC, key)
	if perr != nil {
		return cacheentry.Entry{}, 0, false, nil
	}
	return entry, int64(len(data)), true, nil
}

func (s *Store) enforceClassCap(op Op, c *cache.Cache, scanned []scannedEntry, blobSizes map[string]int64, newKey string, newRecordSize int64, newDigest string, newBlobSize int64) error {
	type digestRef struct {
		count int
		size  int64
		known bool
	}
	refs := make(map[string]*digestRef)
	addDigest := func(d string, size int64, known bool) {
		ref := refs[d]
		if ref == nil {
			ref = &digestRef{}
			refs[d] = ref
		}
		ref.count++
		if !ref.known && known {
			ref.size = size
			ref.known = true
		}
	}
	remaining := make([]scannedEntry, 0, len(scanned))
	var projected int64
	for _, e := range scanned {
		if e.key == newKey {
			continue
		}
		remaining = append(remaining, e)
		projected += e.recordSize
		size, known := blobSizes[e.entry.Digest]
		addDigest(e.entry.Digest, size, known)
	}
	projected += newRecordSize
	addDigest(newDigest, newBlobSize, true)
	for _, ref := range refs {
		if ref.known {
			projected += ref.size
		}
	}

	sort.Slice(remaining, func(i, j int) bool {
		a, b := remaining[i].entry, remaining[j].entry
		if !a.LastUsedAt.Equal(b.LastUsedAt) {
			return a.LastUsedAt.Before(b.LastUsedAt)
		}
		if !a.FetchedAt.Equal(b.FetchedAt) {
			return a.FetchedAt.Before(b.FetchedAt)
		}
		return remaining[i].key < remaining[j].key
	})

	for _, cand := range remaining {
		if projected <= cacheentry.MetadataClassCapBytes {
			break
		}
		rel, err := cacheentry.EntryRelPath(cacheentry.KindAURRPC, cand.key)
		if err != nil {
			return cacheCorruptError(op, "invalid_key", err)
		}
		if err := c.RemoveFile(rel); err != nil {
			if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, cache.ErrNotFound) {
				if errors.Is(err, cache.ErrUnsafePath) {
					return permissionError(op, "unsafe_entry_layout", err)
				}
				return ioError(op, "evict_entry_failed", err)
			}
		}
		projected -= cand.recordSize
		if ref := refs[cand.entry.Digest]; ref != nil {
			ref.count--
			if ref.count <= 0 {
				if ref.known {
					projected -= ref.size
				}
				delete(refs, cand.entry.Digest)
			}
		}
	}
	if projected > cacheentry.MetadataClassCapBytes {
		return limitError(op, "class", cacheentry.MetadataClassCapBytes, projected, "class_cap_exceeded")
	}
	return nil
}

// Touch updates last_used_at on an existing valid online hit when it is old
// enough, using shared maintenance and exclusive entry locks.
func (s *Store) Touch(ctx context.Context, op Op, key string, now time.Time) error {
	if s == nil {
		return ioError(op, "store_unavailable", errors.New("nil store"))
	}
	if err := validateOperation(op); err != nil {
		return err
	}
	if err := validateCacheKey(op, key); err != nil {
		return err
	}
	ctx = nonNilContext(ctx)
	if err := ctx.Err(); err != nil {
		return cancelledError(op, err)
	}
	now = now.UTC().Truncate(time.Second)
	if now.IsZero() {
		return nil
	}

	loaded, err := s.Load(ctx, op, key)
	if err != nil {
		if isMissOrCorrupt(err) {
			return nil
		}
		return err
	}
	if !touchEligible(now, loaded.Entry) {
		return nil
	}
	if os.Geteuid() == 0 {
		return nil
	}

	cfg := cache.Config{
		MaxBlobSize: cacheentry.MaxEntryBytes,
		Now:         s.now,
		FSOps:       s.fsOps,
	}
	maint, err := s.lk.AcquireInExistingRoot(
		s.lk.GlobalMaintenancePath(),
		locks.Shared,
		locks.Options{Wait: locks.DefaultShortWait, Purpose: "cache-maintenance"},
	)
	if err != nil {
		return s.mapLockError(op, err, "cache_maintenance_lock_failed")
	}
	defer func() { _ = maint.Release() }()

	c, err := cache.Open(s.cacheRoot, cfg)
	if err != nil {
		return mapCacheUnsafe(op, err, "unsafe_cache_layout")
	}
	defer func() { _ = c.Close() }()

	entryLockPath, err := s.lk.CacheResourcePath(locks.ResourceEntry, key)
	if err != nil {
		return ioError(op, "entry_lock_path_failed", err)
	}
	entryLock, err := s.lk.AcquireInExistingRoot(
		entryLockPath,
		locks.Exclusive,
		locks.Options{Wait: locks.DefaultShortWait, Purpose: "cache-entry"},
	)
	if err != nil {
		return s.mapLockError(op, err, "cache_entry_lock_failed")
	}
	defer func() { _ = entryLock.Release() }()

	loaded, err = s.loadEntryReadOnly(ctx, op, key)
	if err != nil {
		if isMissOrCorrupt(err) {
			return nil
		}
		return err
	}
	if !touchEligible(now, loaded.Entry) {
		return nil
	}
	updated := loaded.Entry
	updated.LastUsedAt = now
	record, err := cacheentry.EncodeEntry(updated)
	if err != nil {
		return cacheCorruptError(op, "invalid_entry", err)
	}
	rel, err := cacheentry.EntryRelPath(cacheentry.KindAURRPC, key)
	if err != nil {
		return cacheCorruptError(op, "invalid_key", err)
	}
	if err := c.WriteFileAtomic(rel, record, 0o600); err != nil {
		if errors.Is(err, cache.ErrUnsafePath) {
			return permissionError(op, "unsafe_entry_layout", err)
		}
		return ioError(op, "write_entry_failed", err)
	}
	return nil
}

func touchEligible(now time.Time, entry cacheentry.Entry) bool {
	if now.Before(entry.FetchedAt) {
		return false
	}
	if now.Sub(entry.LastUsedAt) < LastUsedTouchInterval {
		return false
	}
	return true
}

func isMissOrCorrupt(err error) bool {
	if errors.Is(err, ErrMiss) || errors.Is(err, ErrCorrupt) {
		return true
	}
	var ae *Error
	if errors.As(err, &ae) && ae != nil && ae.Code == "cache.corrupt" {
		return true
	}
	return false
}
