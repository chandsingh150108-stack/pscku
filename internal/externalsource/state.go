package externalsource

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"pscku/internal/external"
	"pscku/internal/paths"
	"pscku/internal/strictjson"
)

const (
	// SchemaStateV1 is the only supported durable source state schema.
	SchemaStateV1 = "pscku.source.state.v1"

	// MaxStateBytes bounds a durable source state document.
	MaxStateBytes = 64 << 10

	stateTimeLayout = "2006-01-02T15:04:05Z"
)

// State is the durable pscku.source.state.v1 record for one source. It binds
// the accepted manifest/signature blobs and revision memory to the source trust
// and location via ConfigSHA256.
type State struct {
	Schema              string
	SourceID            string
	ConfigSHA256        string
	Revision            int64
	GeneratedAt         time.Time
	FetchedAt           time.Time
	VerifiedAt          time.Time
	VerifiedFingerprint string
	ManifestBlob        string
	SignatureBlob       string
	ManifestSize        int64
	SignatureSize       int64
}

var stateKeys = []string{
	"schema",
	"source_id",
	"config_sha256",
	"revision",
	"generated_at",
	"fetched_at",
	"verified_at",
	"verified_fingerprint",
	"manifest_blob",
	"signature_blob",
	"manifest_size",
	"signature_size",
}

func stateErr(message string, cause error) *Error {
	return errf(CodeStateCorrupt, DiagnosticStateCorrupt, message, "", StageState, cause)
}

func stateInsecureErr(message string, cause error) *Error {
	return errf(CodeStateCorrupt, DiagnosticStateInsecure, message, "", StageState, cause)
}

func validateStateTime(name string, t time.Time) error {
	if t.IsZero() {
		return fmt.Errorf("%s is unset", name)
	}
	if t.Nanosecond() != 0 {
		return fmt.Errorf("%s must not contain fractional seconds", name)
	}
	if _, off := t.Zone(); off != 0 {
		return fmt.Errorf("%s must be UTC", name)
	}
	if t.Year() < 1 || t.Year() > 9999 {
		return fmt.Errorf("%s must use a four-digit year", name)
	}
	s := t.UTC().Format(stateTimeLayout)
	parsed, err := time.Parse(stateTimeLayout, s)
	if err != nil || !parsed.Equal(t) || parsed.UTC().Format(stateTimeLayout) != s {
		return fmt.Errorf("%s must be exactly UTC RFC3339 YYYY-MM-DDTHH:MM:SSZ", name)
	}
	return nil
}

// ValidateState validates st against the pscku.source.state.v1 schema and
// verifies that its SourceID matches expectedSourceID.
func ValidateState(st *State, expectedSourceID string) error {
	if st == nil {
		return stateErr("source state is nil", nil)
	}
	if err := validateSourceID(expectedSourceID); err != nil {
		return stateErr("expected source id is invalid", err)
	}
	if st.Schema != SchemaStateV1 {
		return stateErr("unsupported source state schema", nil)
	}
	if err := validateSourceID(st.SourceID); err != nil {
		return stateErr("source state source_id is invalid", err)
	}
	if st.SourceID != expectedSourceID {
		return stateErr("source state source_id does not match expected source", nil)
	}
	if err := ValidateConfigFingerprint(st.ConfigSHA256); err != nil {
		return stateErr("source state config_sha256 is invalid", err)
	}
	if st.Revision < 1 || st.Revision > external.MaxRevision {
		return stateErr("source state revision is out of range", nil)
	}
	if err := validateStateTime("generated_at", st.GeneratedAt); err != nil {
		return stateErr("source state generated_at is invalid", err)
	}
	if err := validateStateTime("fetched_at", st.FetchedAt); err != nil {
		return stateErr("source state fetched_at is invalid", err)
	}
	if err := validateStateTime("verified_at", st.VerifiedAt); err != nil {
		return stateErr("source state verified_at is invalid", err)
	}
	normFP, err := normalizeFingerprint(st.VerifiedFingerprint)
	if err != nil || normFP != st.VerifiedFingerprint {
		return stateErr("source state verified_fingerprint must be uppercase full 40 or 64 hex", nil)
	}
	if !lowerSHA256HexRE.MatchString(st.ManifestBlob) {
		return stateErr("source state manifest_blob is invalid", nil)
	}
	if !lowerSHA256HexRE.MatchString(st.SignatureBlob) {
		return stateErr("source state signature_blob is invalid", nil)
	}
	if st.ManifestSize <= 0 {
		return stateErr("source state manifest_size must be positive", nil)
	}
	if st.SignatureSize <= 0 {
		return stateErr("source state signature_size must be positive", nil)
	}
	return nil
}

type stateWire struct {
	Schema              string `json:"schema"`
	SourceID            string `json:"source_id"`
	ConfigSHA256        string `json:"config_sha256"`
	Revision            int64  `json:"revision"`
	GeneratedAt         string `json:"generated_at"`
	FetchedAt           string `json:"fetched_at"`
	VerifiedAt          string `json:"verified_at"`
	VerifiedFingerprint string `json:"verified_fingerprint"`
	ManifestBlob        string `json:"manifest_blob"`
	SignatureBlob       string `json:"signature_blob"`
	ManifestSize        int64  `json:"manifest_size"`
	SignatureSize       int64  `json:"signature_size"`
}

// EncodeState validates st and encodes it as canonical pscku.source.state.v1
// JSON bounded by MaxStateBytes.
func EncodeState(st *State) ([]byte, error) {
	if st == nil {
		return nil, stateErr("source state is nil", nil)
	}
	if err := ValidateState(st, st.SourceID); err != nil {
		return nil, err
	}
	wire := stateWire{
		Schema:              st.Schema,
		SourceID:            st.SourceID,
		ConfigSHA256:        st.ConfigSHA256,
		Revision:            st.Revision,
		GeneratedAt:         st.GeneratedAt.UTC().Format(stateTimeLayout),
		FetchedAt:           st.FetchedAt.UTC().Format(stateTimeLayout),
		VerifiedAt:          st.VerifiedAt.UTC().Format(stateTimeLayout),
		VerifiedFingerprint: st.VerifiedFingerprint,
		ManifestBlob:        st.ManifestBlob,
		SignatureBlob:       st.SignatureBlob,
		ManifestSize:        st.ManifestSize,
		SignatureSize:       st.SignatureSize,
	}
	data, err := json.Marshal(wire)
	if err != nil {
		return nil, stateErr("cannot encode source state", err)
	}
	if len(data) > MaxStateBytes {
		return nil, stateErr("source state exceeds maximum size", nil)
	}
	return data, nil
}

// DecodeState strictly decodes and validates a pscku.source.state.v1 document.
// It rejects BOM, invalid UTF-8, duplicate keys, nulls, unknown or missing
// keys, trailing data, wrong types, and oversized input.
func DecodeState(data []byte) (*State, error) {
	if len(data) == 0 {
		return nil, stateErr("source state is empty", nil)
	}
	if len(data) > MaxStateBytes {
		return nil, stateErr("source state exceeds maximum size", nil)
	}
	var raw map[string]json.RawMessage
	opts := strictjson.Options{
		MaxBytes:           MaxStateBytes,
		MaxDepth:           4,
		DisallowNull:       true,
		AllowUnknownFields: true,
	}
	if err := strictjson.UnmarshalWithOptions(data, &raw, opts); err != nil {
		return nil, stateErr("source state is not strict JSON", err)
	}
	if raw == nil {
		return nil, stateErr("source state must be a JSON object", nil)
	}
	want := make(map[string]struct{}, len(stateKeys))
	for _, k := range stateKeys {
		want[k] = struct{}{}
	}
	for k := range raw {
		if _, ok := want[k]; !ok {
			return nil, stateErr("source state contains an unknown key", nil)
		}
	}
	for _, k := range stateKeys {
		if _, ok := raw[k]; !ok {
			return nil, stateErr("source state is missing a required key", nil)
		}
	}

	var st State
	var err error
	if st.Schema, err = decodeStateString(raw["schema"], "schema"); err != nil {
		return nil, err
	}
	if st.SourceID, err = decodeStateString(raw["source_id"], "source_id"); err != nil {
		return nil, err
	}
	if st.ConfigSHA256, err = decodeStateString(raw["config_sha256"], "config_sha256"); err != nil {
		return nil, err
	}
	if st.Revision, err = decodeStateInt64(raw["revision"], "revision"); err != nil {
		return nil, err
	}
	generatedRaw, err := decodeStateString(raw["generated_at"], "generated_at")
	if err != nil {
		return nil, err
	}
	if st.GeneratedAt, err = decodeStateTime(generatedRaw, "generated_at"); err != nil {
		return nil, err
	}
	fetchedRaw, err := decodeStateString(raw["fetched_at"], "fetched_at")
	if err != nil {
		return nil, err
	}
	if st.FetchedAt, err = decodeStateTime(fetchedRaw, "fetched_at"); err != nil {
		return nil, err
	}
	verifiedRaw, err := decodeStateString(raw["verified_at"], "verified_at")
	if err != nil {
		return nil, err
	}
	if st.VerifiedAt, err = decodeStateTime(verifiedRaw, "verified_at"); err != nil {
		return nil, err
	}
	if st.VerifiedFingerprint, err = decodeStateString(raw["verified_fingerprint"], "verified_fingerprint"); err != nil {
		return nil, err
	}
	if st.ManifestBlob, err = decodeStateString(raw["manifest_blob"], "manifest_blob"); err != nil {
		return nil, err
	}
	if st.SignatureBlob, err = decodeStateString(raw["signature_blob"], "signature_blob"); err != nil {
		return nil, err
	}
	if st.ManifestSize, err = decodeStateInt64(raw["manifest_size"], "manifest_size"); err != nil {
		return nil, err
	}
	if st.SignatureSize, err = decodeStateInt64(raw["signature_size"], "signature_size"); err != nil {
		return nil, err
	}
	if err := ValidateState(&st, st.SourceID); err != nil {
		return nil, err
	}
	return &st, nil
}

func decodeStateString(raw json.RawMessage, field string) (string, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", stateErr("source state field has wrong type: "+field, err)
	}
	return s, nil
}

func decodeStateInt64(raw json.RawMessage, field string) (int64, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return 0, stateErr("source state integer field is empty: "+field, nil)
	}
	digits := s
	neg := false
	if strings.HasPrefix(digits, "-") {
		neg = true
		digits = digits[1:]
	}
	if digits == "" {
		return 0, stateErr("source state integer field is malformed: "+field, nil)
	}
	if len(digits) > 1 && digits[0] == '0' {
		return 0, stateErr("source state integer field has leading zero: "+field, nil)
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, stateErr("source state integer field is malformed: "+field, nil)
		}
	}
	literal := digits
	if neg {
		literal = "-" + digits
	}
	v, err := strconv.ParseInt(literal, 10, 64)
	if err != nil {
		return 0, stateErr("source state integer field is out of range: "+field, err)
	}
	return v, nil
}

func decodeStateTime(raw, field string) (time.Time, error) {
	if len(raw) != len(stateTimeLayout) {
		return time.Time{}, stateErr("source state timestamp has wrong format: "+field, nil)
	}
	t, err := time.Parse(stateTimeLayout, raw)
	if err != nil {
		return time.Time{}, stateErr("source state timestamp is not a valid UTC time: "+field, err)
	}
	t = t.UTC()
	if err := validateStateTime(field, t); err != nil {
		return time.Time{}, stateErr("source state timestamp is invalid: "+field, err)
	}
	if t.UTC().Format(stateTimeLayout) != raw {
		return time.Time{}, stateErr("source state timestamp is not canonical RFC3339 UTC: "+field, nil)
	}
	return t, nil
}

const (
	walkDirFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW
)

func sysOpenatRetry(dirfd int, name string, flags int, mode uint32) (int, error) {
	for {
		fd, err := syscall.Openat(dirfd, name, flags, mode)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return fd, err
	}
}

func sysFstat(fd int) (*syscall.Stat_t, error) {
	var st syscall.Stat_t
	for {
		err := syscall.Fstat(fd, &st)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return &st, nil
	}
}

func sysFsync(fd int) error {
	for {
		err := syscall.Fsync(fd)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return err
	}
}

func sysWriteAll(fd int, data []byte) error {
	for len(data) > 0 {
		n, err := syscall.Write(fd, data)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// openDirNoFollow walks a clean absolute directory path from "/" using
// component-wise openat O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC. Missing components
// surface as syscall.ENOENT; symlinks surface as syscall.ELOOP.
func openDirNoFollow(dir string) (int, error) {
	if dir == "" || !strings.HasPrefix(dir, "/") || filepath.Clean(dir) != dir {
		return -1, syscall.EINVAL
	}
	cur, err := syscall.Open("/", walkDirFlags, 0)
	if err != nil {
		return -1, err
	}
	trimmed := strings.TrimPrefix(dir, "/")
	if trimmed == "" {
		return cur, nil
	}
	for _, part := range strings.Split(trimmed, "/") {
		if part == "" || part == "." || part == ".." {
			_ = syscall.Close(cur)
			return -1, syscall.EINVAL
		}
		next, err := sysOpenatRetry(cur, part, walkDirFlags, 0)
		_ = syscall.Close(cur)
		if err != nil {
			return -1, err
		}
		cur = next
	}
	return cur, nil
}

func checkPrivateParentFD(fd int) error {
	st, err := sysFstat(fd)
	if err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return errors.New("state parent is not a directory")
	}
	if st.Mode&0o7777 != 0o700 {
		return fmt.Errorf("state parent directory mode is %04o, want 0700", st.Mode&0o7777)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("state parent directory is owned by uid %d, want %d", st.Uid, os.Geteuid())
	}
	return nil
}

// LoadStateReadOnly reads and validates durable source state without creating
// any directory, lock, or temporary file. A missing parent directory or state
// file returns (nil, false, nil). Corrupt or insecure state returns a typed
// state.corrupt error and is never auto-reset, repaired, or rewritten.
func LoadStateReadOnly(ctx context.Context, statePath, sourceID string) (*State, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, false, cancelledError(StageState, sourceID, err)
	}
	if err := validateSourceID(sourceID); err != nil {
		return nil, false, errf(CodeStateCorrupt, DiagnosticStateCorrupt, "invalid expected source id", "", StageState, err)
	}
	if err := validateCleanAbsolutePath("state path", statePath); err != nil {
		return nil, false, stateInsecureErr("invalid source state path", err)
	}
	base := filepath.Base(statePath)
	if base == "." || base == "/" || base == string(filepath.Separator) || base == "" {
		return nil, false, stateInsecureErr("invalid source state file name", nil)
	}
	parent := filepath.Dir(statePath)

	parentFd, err := openDirNoFollow(parent)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, false, nil
		}
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) ||
			errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return nil, false, stateInsecureErr("source state parent path is unsafe or inaccessible", err)
		}
		return nil, false, errf(CodeIOError, "", "cannot open source state parent directory", "", StageState, err)
	}
	defer closeFDIgnore(parentFd)

	if err := ctx.Err(); err != nil {
		return nil, false, cancelledError(StageState, sourceID, err)
	}
	if err := checkPrivateParentFD(parentFd); err != nil {
		return nil, false, stateInsecureErr("source state parent directory is not private", err)
	}

	fd, err := sysOpenatRetry(parentFd, base, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ENOENT):
			return nil, false, nil
		case errors.Is(err, syscall.ELOOP):
			return nil, false, stateInsecureErr("source state file is a symlink", err)
		case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
			return nil, false, stateInsecureErr("source state file is inaccessible", err)
		default:
			return nil, false, errf(CodeIOError, "", "cannot open source state file", "", StageState, err)
		}
	}
	file := os.NewFile(uintptr(fd), base)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, false, errf(CodeIOError, "", "invalid source state file descriptor", "", StageState, nil)
	}
	closed := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
	}()

	st, err := sysFstat(fd)
	if err != nil {
		return nil, false, errf(CodeIOError, "", "cannot inspect source state file", "", StageState, err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, false, stateInsecureErr("source state entry is not a regular file", nil)
	}
	if st.Nlink != 1 {
		return nil, false, stateInsecureErr("source state file must have exactly one link", nil)
	}
	if st.Mode&0o7777 != 0o600 {
		return nil, false, stateInsecureErr("source state file mode must be 0600", nil)
	}
	if int(st.Uid) != os.Geteuid() {
		return nil, false, stateInsecureErr("source state file owner mismatch", nil)
	}
	if st.Size < 0 || st.Size > MaxStateBytes {
		return nil, false, stateErr("source state file exceeds maximum size", nil)
	}

	data, err := readBoundedFile(ctx, file, MaxStateBytes)
	if err != nil {
		var ee *Error
		if errors.As(err, &ee) {
			return nil, false, err
		}
		return nil, false, errf(CodeIOError, "", "cannot read source state file", "", StageState, err)
	}
	if err := file.Close(); err != nil {
		closed = true
		return nil, false, errf(CodeIOError, "", "cannot close source state file", "", StageState, err)
	}
	closed = true

	state, err := DecodeState(data)
	if err != nil {
		return nil, false, err
	}
	if err := ValidateState(state, sourceID); err != nil {
		return nil, false, err
	}
	return state, true, nil
}

func readBoundedFile(ctx context.Context, f *os.File, max int64) ([]byte, error) {
	out := make([]byte, 0, 4096)
	tmp := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			return nil, cancelledError(StageState, "", err)
		}
		remaining := max - int64(len(out))
		if remaining < 0 {
			return nil, stateErr("source state file exceeds maximum size", nil)
		}
		readSize := len(tmp)
		if remaining < int64(readSize) {
			if remaining < int64(len(tmp))-1 {
				readSize = int(remaining) + 1
			} else {
				readSize = int(remaining)
			}
		}
		n, err := f.Read(tmp[:readSize])
		if n > 0 {
			if int64(len(out))+int64(n) > max {
				return nil, stateErr("source state file exceeds maximum size", nil)
			}
			out = append(out, tmp[:n]...)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return nil, err
		}
		if n == 0 {
			return nil, io.ErrNoProgress
		}
	}
}

// WriteStateAtomic validates and atomically replaces statePath. The parent
// directory is ensured private via paths.EnsurePrivateDir. A same-directory
// temporary file is created exclusively with mode 0600, written completely,
// fsynced, closed, renamed into place, and the directory is fsynced. Existing
// symlinks or non-regular entries at statePath are refused.
func WriteStateAtomic(statePath string, state *State) error {
	data, err := EncodeState(state)
	if err != nil {
		return err
	}
	if state == nil {
		return stateErr("source state is nil", nil)
	}
	if err := validateCleanAbsolutePath("source state path", statePath); err != nil {
		return stateInsecureErr("invalid source state path", err)
	}
	base := filepath.Base(statePath)
	if base == "." || base == "/" || base == "" {
		return stateInsecureErr("invalid source state file name", nil)
	}
	parent := filepath.Dir(statePath)
	if err := paths.EnsurePrivateDir(parent); err != nil {
		for _, target := range []error{
			paths.ErrPathInvalid, paths.ErrNotAbsolute, paths.ErrUnsafePath,
			paths.ErrSymlink, paths.ErrNotDirectory, paths.ErrNotRegular,
			paths.ErrNotPrivate, paths.ErrWrongOwner, paths.ErrInvalidMode,
		} {
			if errors.Is(err, target) {
				return stateInsecureErr("source state directory is unsafe or not private", err)
			}
		}
		return errf(CodeIOError, "", "cannot prepare source state directory", state.SourceID, StageState, err)
	}

	parentFd, err := openDirNoFollow(parent)
	if err != nil {
		return errf(CodeIOError, "", "cannot open source state directory", state.SourceID, StageState, err)
	}
	defer closeFDIgnore(parentFd)
	if err := checkPrivateParentFD(parentFd); err != nil {
		return stateInsecureErr("source state directory is not private", err)
	}
	if err := checkExistingStateTarget(parentFd, base); err != nil {
		return err
	}

	tempName := ""
	fd := -1
	cleanup := func() {
		if fd >= 0 {
			_ = syscall.Close(fd)
			fd = -1
		}
		if tempName != "" {
			_ = syscall.Unlinkat(parentFd, tempName)
			tempName = ""
		}
	}
	defer cleanup()

	for attempt := 0; attempt < 16; attempt++ {
		var rnd [16]byte
		if _, rerr := rand.Read(rnd[:]); rerr != nil {
			return errf(CodeIOError, "", "cannot generate source state temp name", state.SourceID, StageState, rerr)
		}
		name := ".pscku-state-" + hex.EncodeToString(rnd[:]) + ".tmp"
		tfd, oerr := sysOpenatRetry(parentFd, name,
			syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0o600)
		if errors.Is(oerr, syscall.EEXIST) {
			continue
		}
		if oerr != nil {
			return errf(CodeIOError, "", "cannot create source state temp file", state.SourceID, StageState, oerr)
		}
		fd = tfd
		tempName = name
		break
	}
	if fd < 0 {
		return errf(CodeIOError, "", "cannot create source state temp file", state.SourceID, StageState, nil)
	}
	if err := syscall.Fchmod(fd, 0o600); err != nil {
		return errf(CodeIOError, "", "cannot set source state temp mode", state.SourceID, StageState, err)
	}
	tst, err := sysFstat(fd)
	if err != nil {
		return errf(CodeIOError, "", "cannot inspect source state temp file", state.SourceID, StageState, err)
	}
	if tst.Mode&syscall.S_IFMT != syscall.S_IFREG || tst.Nlink != 1 ||
		int(tst.Uid) != os.Geteuid() || tst.Mode&0o7777 != 0o600 {
		return stateInsecureErr("source state temp file is not private", nil)
	}
	if err := sysWriteAll(fd, data); err != nil {
		return errf(CodeIOError, "", "cannot write source state temp file", state.SourceID, StageState, err)
	}
	if err := sysFsync(fd); err != nil {
		return errf(CodeIOError, "", "cannot fsync source state temp file", state.SourceID, StageState, err)
	}
	if err := syscall.Close(fd); err != nil {
		fd = -1
		return errf(CodeIOError, "", "cannot close source state temp file", state.SourceID, StageState, err)
	}
	fd = -1
	if err := checkExistingStateTarget(parentFd, base); err != nil {
		return err
	}
	for {
		err = syscall.Renameat(parentFd, tempName, parentFd, base)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		break
	}
	if err != nil {
		return errf(CodeIOError, "", "cannot publish source state file", state.SourceID, StageState, err)
	}
	tempName = ""
	if err := sysFsync(parentFd); err != nil {
		return errf(CodeIOError, "", "cannot fsync source state directory", state.SourceID, StageState, err)
	}
	return nil
}

func checkExistingStateTarget(parentFd int, base string) error {
	fd, err := sysOpenatRetry(parentFd, base, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return stateInsecureErr("refusing to replace a symlinked source state file", err)
		}
		return stateInsecureErr("existing source state path is unsafe", err)
	}
	defer closeFDIgnore(fd)
	st, err := sysFstat(fd)
	if err != nil {
		return errf(CodeIOError, "", "cannot inspect existing source state file", "", StageState, err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return stateInsecureErr("refusing to replace a non-regular source state entry", nil)
	}
	if st.Nlink != 1 {
		return stateInsecureErr("refusing to replace a multiply-linked source state file", nil)
	}
	if st.Mode&0o7777 != 0o600 {
		return stateInsecureErr("refusing to replace an insecure source state file", nil)
	}
	if int(st.Uid) != os.Geteuid() {
		return stateInsecureErr("refusing to replace a source state file with wrong owner", nil)
	}
	return nil
}

func closeFDIgnore(fd int) {
	if fd >= 0 {
		_ = syscall.Close(fd)
	}
}
