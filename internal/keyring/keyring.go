// Package keyring manages pscku's per-source OpenPGP public keyring under
// $XDG_STATE_HOME/pscku/v1/keyrings/<id>/.
//
// The package is deliberately small and stdlib-only. It never resolves gpg via
// PATH and never reads a user's GnuPG configuration or agent state: every gpg
// invocation uses the fixed absolute /usr/bin/gpg path, an allowlisted
// environment, and a private homedir under the injected state root. Public key
// material is imported only from explicit, bounded key files and is published
// atomically with private 0700/0600 permissions and no symlinks.
package keyring

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// GPGBinary is the fixed absolute gpg executable. It is never looked up
	// through PATH.
	GPGBinary = "/usr/bin/gpg"

	// KeyringsSubdir is the path of the managed keyring tree relative to the
	// injected pscku state root ($XDG_STATE_HOME/pscku).
	KeyringsSubdir = "v1/keyrings"

	// DefaultTimeout bounds every gpg invocation.
	DefaultTimeout = 30 * time.Second

	// MaxKeyFiles bounds the number of --key-file inputs accepted per import.
	MaxKeyFiles = 32
	// MaxKeyFileBytes bounds each input key file (default; Manager may lower or
	// raise it up to MaxAllowedKeyFileBytes).
	MaxKeyFileBytes = 1 << 20
	// MaxAllowedKeyFileBytes is the hard upper bound a Manager may configure.
	MaxAllowedKeyFileBytes = 8 << 20
	// MaxTotalKeyBytes bounds the sum of all input key files in one import.
	MaxTotalKeyBytes = 8 << 20
	// MaxGPGOutputBytes bounds child stdout retained and parsed.
	MaxGPGOutputBytes = 4 << 20
	// MaxKeyringFileBytes bounds individual files copied from an existing
	// managed keyring.
	MaxKeyringFileBytes = 32 << 20
	// maxPackets bounds the number of OpenPGP packets in an input key file.
	maxPackets = 4096
)

// Typed error kinds. Errors returned by this package are *Error values whose
// Kind matches one of these sentinels, so callers can use errors.Is.
var (
	ErrInvalidArgument     = errors.New("invalid argument")
	ErrInvalidSourceID     = errors.New("invalid source id")
	ErrInvalidFingerprint  = errors.New("invalid fingerprint")
	ErrFingerprintMismatch = errors.New("fingerprint mismatch")
	ErrKeyringNotFound     = errors.New("keyring not found")
	ErrKeyFileTooLarge     = errors.New("key file too large")
	ErrKeyFileTooMany      = errors.New("too many key files")
	ErrSymlink             = errors.New("symlink rejected")
	ErrInsecurePath        = errors.New("insecure path or permissions")
	ErrMalformedKey        = errors.New("malformed key material")
	ErrSecretKey           = errors.New("secret key material rejected")
	ErrExpiredKey          = errors.New("expired key")
	ErrRevokedKey          = errors.New("revoked key")
	ErrDisabledKey         = errors.New("disabled key")
	ErrInvalidKey          = errors.New("invalid key")
	ErrGPG                 = errors.New("gpg invocation failed")
	ErrGPGStatus           = errors.New("unexpected gpg status")
	ErrGPGOutput           = errors.New("malformed gpg output")
	ErrOutputTooLarge      = errors.New("gpg output too large")
	ErrTimeout             = errors.New("gpg invocation timed out")
	ErrCanceled            = errors.New("operation canceled")
	ErrIO                  = errors.New("io failure")
	ErrNoRunner            = errors.New("nil runner")
)

// Error is the deterministic typed error returned by this package. Its message
// never includes raw gpg output or key material; Detail is bounded and
// sanitized.
type Error struct {
	Kind        error
	Op          string
	SourceID    string
	Fingerprint string
	Detail      string
	cause       error
}

func sanitizeDetail(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		if r == '\t' || r == '\n' || r == '\r' {
			r = ' '
		}
		if !unicode.IsPrint(r) {
			r = '?'
		}
		if b.Len() >= 4*200 {
			break
		}
		b.WriteRune(r)
	}
	out := b.String()
	if utf8.RuneCountInString(out) > 200 {
		runes := []rune(out)
		out = string(runes[:200]) + "..."
	}
	return out
}

// Error implements the error interface.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	kind := e.Kind
	if kind == nil {
		kind = errors.New("keyring error")
	}
	var b strings.Builder
	b.WriteString("keyring")
	if e.Op != "" {
		b.WriteByte(' ')
		b.WriteString(e.Op)
	}
	if e.SourceID != "" {
		b.WriteString(" [")
		b.WriteString(e.SourceID)
		b.WriteByte(']')
	}
	b.WriteString(": ")
	b.WriteString(kind.Error())
	if e.Fingerprint != "" {
		b.WriteString(" (")
		b.WriteString(e.Fingerprint)
		b.WriteByte(')')
	}
	if d := sanitizeDetail(e.Detail); d != "" {
		b.WriteString(": ")
		b.WriteString(d)
	}
	return b.String()
}

// Unwrap exposes only safe underlying causes explicitly attached by this
// package (never raw child output or key bytes).
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// Is reports whether target matches the typed error kind.
func (e *Error) Is(target error) bool {
	if e == nil || target == nil {
		return false
	}
	if e.Kind == target {
		return true
	}
	return e.Kind != nil && errors.Is(e.Kind, target)
}

func newErr(op string, kind error, detail string) *Error {
	return &Error{Kind: kind, Op: op, Detail: detail}
}

func newErrCause(op string, kind error, detail string, cause error) *Error {
	return &Error{Kind: kind, Op: op, Detail: detail, cause: cause}
}

func attachSource(err error, sourceID string) error {
	if err == nil {
		return nil
	}
	var ke *Error
	if errors.As(err, &ke) {
		if ke.SourceID == "" {
			ke.SourceID = sourceID
		}
		return err
	}
	return err
}

// Runner abstracts external command execution. Tests inject a fake
// implementation so no real gpg process is ever started.
//
// Run executes name with args and exactly env (os.Environ format). The runner
// must not add or inherit environment variables and must not use a shell.
type Runner interface {
	Run(ctx context.Context, name string, args []string, env []string) ([]byte, error)
}

// RunnerFunc adapts a function to Runner.
type RunnerFunc func(ctx context.Context, name string, args []string, env []string) ([]byte, error)

// Run implements Runner.
func (f RunnerFunc) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	if f == nil {
		return nil, errors.New("keyring: nil runner function")
	}
	return f(ctx, name, args, env)
}

type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	remaining := w.limit - w.buf.Len()
	if remaining < 0 {
		remaining = 0
	}
	if len(p) > remaining {
		w.overflow = true
		if remaining > 0 {
			_, _ = w.buf.Write(p[:remaining])
		}
		return len(p), nil
	}
	_, _ = w.buf.Write(p)
	return len(p), nil
}

// ExecRunner is the production Runner. It executes the fixed gpg path with
// exactly the supplied environment, an empty stdin, a fixed working directory,
// discarded stderr, and a bounded stdout buffer. The child cannot inherit
// parent environment variables through this runner.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if name != GPGBinary {
		return nil, newErr("exec", ErrInvalidArgument, "executable must be the fixed gpg path")
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append([]string(nil), env...)
	cmd.Dir = "/"
	cmd.Stdin = nil
	out := &limitedBuffer{limit: MaxGPGOutputBytes}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	if out.overflow {
		return nil, newErr("exec", ErrOutputTooLarge, "gpg output exceeded limit")
	}
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return out.buf.Bytes(), ctxErr
		}
		return out.buf.Bytes(), err
	}
	return out.buf.Bytes(), nil
}

// SanitizedEnv returns the complete allowlisted child environment for a gpg
// invocation. homedir must be the private per-source/staging GnuPG homedir and
// tmpdir a private directory under the state root. No parent variables are
// inherited.
func SanitizedEnv(homedir, tmpdir string) ([]string, error) {
	for _, p := range []string{homedir, tmpdir} {
		if p == "" || strings.ContainsRune(p, 0) {
			return nil, newErr("environment", ErrInvalidArgument, "empty or NUL path")
		}
		for _, r := range p {
			if r < 0x20 || r == 0x7f {
				return nil, newErr("environment", ErrInvalidArgument, "control character in path")
			}
		}
		clean := filepath.Clean(p)
		if !filepath.IsAbs(clean) || clean == string(filepath.Separator) {
			return nil, newErr("environment", ErrInvalidArgument, "path must be absolute and not root")
		}
	}
	return []string{
		"HOME=" + filepath.Clean(homedir),
		"GNUPGHOME=" + filepath.Clean(homedir),
		"TMPDIR=" + filepath.Clean(tmpdir),
		"LC_ALL=C",
		"LANG=C",
	}, nil
}

// Manager owns the managed per-source keyring tree under StateRoot
// ($XDG_STATE_HOME/pscku). Zero-valued Now, Timeout, and MaxKeyFileBytes use
// deterministic safe defaults; Runner must be injected.
type Manager struct {
	StateRoot       string
	Runner          Runner
	Now             func() time.Time
	Timeout         time.Duration
	MaxKeyFileBytes int64
}

// New returns a Manager rooted at stateRoot using runner.
func New(stateRoot string, runner Runner) *Manager {
	return &Manager{StateRoot: stateRoot, Runner: runner}
}

func (m *Manager) now() time.Time {
	if m != nil && m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) timeout() time.Duration {
	if m != nil && m.Timeout > 0 {
		return m.Timeout
	}
	return DefaultTimeout
}

func (m *Manager) maxKeyFileBytes() int64 {
	if m != nil && m.MaxKeyFileBytes > 0 {
		if m.MaxKeyFileBytes > MaxAllowedKeyFileBytes {
			return MaxAllowedKeyFileBytes
		}
		return m.MaxKeyFileBytes
	}
	return MaxKeyFileBytes
}

func (m *Manager) stateRoot() (string, error) {
	if m == nil {
		return "", newErr("manager", ErrInvalidArgument, "nil manager")
	}
	root := m.StateRoot
	if root == "" {
		return "", newErr("manager", ErrInvalidArgument, "empty state root")
	}
	if strings.ContainsRune(root, 0) {
		return "", newErr("manager", ErrInvalidArgument, "state root contains NUL")
	}
	for _, r := range root {
		if r < 0x20 || r == 0x7f {
			return "", newErr("manager", ErrInvalidArgument, "state root contains control character")
		}
	}
	clean := filepath.Clean(root)
	if !filepath.IsAbs(clean) || clean == string(filepath.Separator) {
		return "", newErr("manager", ErrInvalidArgument, "state root must be an absolute non-root path")
	}
	return clean, nil
}

var sourceIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

var reservedSourceIDs = map[string]struct{}{
	"official": {},
	"external": {},
	"aur":      {},
	"local":    {},
}

// ValidateSourceID checks the v1 source identifier grammar and reserved names.
// The accepted grammar cannot contain path separators or traversal sequences.
func ValidateSourceID(id string) error {
	if !sourceIDRE.MatchString(id) {
		return newErr("validate source id", ErrInvalidSourceID, "source id must match ^[a-z0-9][a-z0-9_-]{0,31}$")
	}
	if _, reserved := reservedSourceIDs[id]; reserved {
		return newErr("validate source id", ErrInvalidSourceID, "source id is reserved")
	}
	return nil
}

// KeyringDir returns the managed keyring path for sourceID under stateRoot.
func KeyringDir(stateRoot, sourceID string) (string, error) {
	if err := ValidateSourceID(sourceID); err != nil {
		return "", err
	}
	if stateRoot == "" || strings.ContainsRune(stateRoot, 0) {
		return "", newErr("keyring dir", ErrInvalidArgument, "invalid state root")
	}
	clean := filepath.Clean(stateRoot)
	if !filepath.IsAbs(clean) || clean == string(filepath.Separator) {
		return "", newErr("keyring dir", ErrInvalidArgument, "state root must be an absolute non-root path")
	}
	return filepath.Join(clean, "v1", "keyrings", sourceID), nil
}

// KeyringDir returns the managed keyring path for sourceID.
func (m *Manager) KeyringDir(sourceID string) (string, error) {
	root, err := m.stateRoot()
	if err != nil {
		return "", err
	}
	return KeyringDir(root, sourceID)
}

// NormalizeFingerprint validates a full OpenPGP fingerprint (40 or 64 hex
// characters) and returns it upper-cased. No whitespace or separators are
// accepted.
func NormalizeFingerprint(raw string) (string, error) {
	if len(raw) != 40 && len(raw) != 64 {
		return "", newErr("normalize fingerprint", ErrInvalidFingerprint, "fingerprint must be 40 or 64 hex characters")
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f') {
			continue
		}
		return "", newErr("normalize fingerprint", ErrInvalidFingerprint, "fingerprint contains non-hex character")
	}
	return strings.ToUpper(raw), nil
}

// NormalizeFingerprints validates a non-empty list of unique full
// fingerprints, returning normalized uppercase values in input order.
func NormalizeFingerprints(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, newErr("normalize fingerprints", ErrInvalidFingerprint, "at least one fingerprint is required")
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		fpr, err := NormalizeFingerprint(item)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[fpr]; dup {
			return nil, &Error{Kind: ErrInvalidFingerprint, Op: "normalize fingerprints", Fingerprint: fpr, Detail: "duplicate fingerprint"}
		}
		seen[fpr] = struct{}{}
		out = append(out, fpr)
	}
	return out, nil
}

// ValidateKeyMaterial pre-scans key file bytes without invoking gpg. It accepts
// binary or ASCII-armored public key material consisting only of public-key
// transferable-key packets and rejects secret/private key packets, private
// armor, malformed framing, and unknown packet types.
func ValidateKeyMaterial(data []byte) error {
	if len(data) == 0 {
		return newErr("validate key material", ErrMalformedKey, "empty key file")
	}
	if len(data) > MaxKeyFileBytes {
		return newErr("validate key material", ErrKeyFileTooLarge, "key file exceeds size limit")
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return newErr("validate key material", ErrMalformedKey, "empty key file")
	}
	body := data
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) || bytes.HasPrefix(trimmed, []byte("-----END ")) {
		decoded, err := decodeArmor(trimmed)
		if err != nil {
			return err
		}
		body = decoded
	} else if bytes.HasPrefix(trimmed, []byte("-----")) {
		return newErr("validate key material", ErrMalformedKey, "unrecognized armor header")
	}
	if err := scanPackets(body); err != nil {
		return err
	}
	return nil
}

func decodeArmor(data []byte) ([]byte, error) {
	text := string(data)
	lines := strings.Split(text, "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	if len(lines) < 3 {
		return nil, newErr("validate key material", ErrMalformedKey, "truncated ASCII armor")
	}
	begin := lines[0]
	const prefix = "-----BEGIN "
	const suffix = "-----"
	if !strings.HasPrefix(begin, prefix) || !strings.HasSuffix(begin, suffix) || len(begin) <= len(prefix)+len(suffix) {
		return nil, newErr("validate key material", ErrMalformedKey, "malformed armor begin line")
	}
	blockType := begin[len(prefix) : len(begin)-len(suffix)]
	if strings.Contains(blockType, "PRIVATE") || strings.Contains(blockType, "SECRET") {
		return nil, newErr("validate key material", ErrSecretKey, "private or secret key armor is not allowed")
	}
	if blockType != "PGP PUBLIC KEY BLOCK" {
		return nil, newErr("validate key material", ErrMalformedKey, "unsupported armor block type")
	}
	endMarker := "-----END PGP PUBLIC KEY BLOCK-----"

	idx := 1
	// Optional armor headers end at a blank line. GnuPG emits a blank line even
	// without headers; accept headers or an immediately following blank line.
	for idx < len(lines) && lines[idx] != "" {
		line := lines[idx]
		if !strings.Contains(line, ":") {
			// No header separator: treat this line as the first body line.
			break
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return nil, newErr("validate key material", ErrMalformedKey, "malformed armor header")
		}
		for _, r := range line[:colon] {
			if !(r >= 'A' && r <= 'Z') && !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' {
				return nil, newErr("validate key material", ErrMalformedKey, "malformed armor header name")
			}
		}
		idx++
	}
	if idx < len(lines) && lines[idx] == "" {
		idx++
	}

	var b64 strings.Builder
	foundEnd := false
	for ; idx < len(lines); idx++ {
		line := lines[idx]
		if line == endMarker {
			foundEnd = true
			idx++
			break
		}
		if strings.HasPrefix(line, "-----") {
			return nil, newErr("validate key material", ErrMalformedKey, "unexpected armor delimiter")
		}
		if line == "" {
			return nil, newErr("validate key material", ErrMalformedKey, "blank line inside armor body")
		}
		if strings.HasPrefix(line, "=") {
			// CRC24 line must be the final line before the footer.
			crcLine := line
			idx++
			if idx >= len(lines) || lines[idx] != endMarker {
				return nil, newErr("validate key material", ErrMalformedKey, "armor checksum not followed by end line")
			}
			foundEnd = true
			idx++
			if len(crcLine) != 5 {
				return nil, newErr("validate key material", ErrMalformedKey, "malformed armor checksum")
			}
			raw, err := base64.StdEncoding.DecodeString(crcLine[1:])
			if err != nil || len(raw) != 3 {
				return nil, newErr("validate key material", ErrMalformedKey, "malformed armor checksum")
			}
			dataBytes, decErr := base64.StdEncoding.DecodeString(b64.String())
			if decErr != nil || len(dataBytes) == 0 {
				return nil, newErr("validate key material", ErrMalformedKey, "invalid base64 armor body")
			}
			want := uint32(raw[0])<<16 | uint32(raw[1])<<8 | uint32(raw[2])
			if crc24(dataBytes) != want {
				return nil, newErr("validate key material", ErrMalformedKey, "armor checksum mismatch")
			}
			for _, rest := range lines[idx:] {
				if strings.TrimSpace(rest) != "" {
					return nil, newErr("validate key material", ErrMalformedKey, "trailing data after armor")
				}
			}
			return dataBytes, nil
		}
		b64.WriteString(line)
	}
	if !foundEnd {
		return nil, newErr("validate key material", ErrMalformedKey, "missing armor end line")
	}
	for _, rest := range lines[idx:] {
		if strings.TrimSpace(rest) != "" {
			return nil, newErr("validate key material", ErrMalformedKey, "trailing data after armor")
		}
	}
	decoded, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil || len(decoded) == 0 {
		return nil, newErr("validate key material", ErrMalformedKey, "invalid base64 armor body")
	}
	return decoded, nil
}

func crc24(data []byte) uint32 {
	crc := uint32(0xB704CE)
	for _, b := range data {
		crc ^= uint32(b) << 16
		for i := 0; i < 8; i++ {
			crc <<= 1
			if crc&0x1000000 != 0 {
				crc ^= 0x1864CFB
			}
		}
	}
	return crc & 0xFFFFFF
}

func scanPackets(data []byte) error {
	off := 0
	packets := 0
	sawPublicKey := false
	for off < len(data) {
		if packets >= maxPackets {
			return newErr("validate key material", ErrMalformedKey, "too many OpenPGP packets")
		}
		h := data[off]
		off++
		if h&0x80 == 0 {
			return newErr("validate key material", ErrMalformedKey, "invalid OpenPGP packet header")
		}
		var tag byte
		var length uint64
		if h&0x40 == 0 {
			// Old-format packet header.
			tag = (h >> 2) & 0x0f
			if tag == 5 || tag == 7 {
				return newErr("validate key material", ErrSecretKey, "secret key packet is not allowed")
			}
			if tag == 0 {
				return newErr("validate key material", ErrMalformedKey, "reserved packet tag")
			}
			switch h & 0x03 {
			case 0:
				if off+1 > len(data) {
					return newErr("validate key material", ErrMalformedKey, "truncated packet length")
				}
				length = uint64(data[off])
				off++
			case 1:
				if off+2 > len(data) {
					return newErr("validate key material", ErrMalformedKey, "truncated packet length")
				}
				length = uint64(data[off])<<8 | uint64(data[off+1])
				off += 2
			case 2:
				if off+4 > len(data) {
					return newErr("validate key material", ErrMalformedKey, "truncated packet length")
				}
				length = uint64(data[off])<<24 | uint64(data[off+1])<<16 | uint64(data[off+2])<<8 | uint64(data[off+3])
				off += 4
			default:
				return newErr("validate key material", ErrMalformedKey, "indeterminate packet length")
			}
		} else {
			// New-format packet header.
			tag = h & 0x3f
			if tag == 5 || tag == 7 {
				return newErr("validate key material", ErrSecretKey, "secret key packet is not allowed")
			}
			if tag == 0 {
				return newErr("validate key material", ErrMalformedKey, "reserved packet tag")
			}
			if off >= len(data) {
				return newErr("validate key material", ErrMalformedKey, "truncated packet length")
			}
			first := data[off]
			off++
			switch {
			case first < 192:
				length = uint64(first)
			case first < 224:
				if off >= len(data) {
					return newErr("validate key material", ErrMalformedKey, "truncated packet length")
				}
				second := data[off]
				off++
				length = uint64(first-192)<<8 + uint64(second) + 192
			case first == 255:
				if off+4 > len(data) {
					return newErr("validate key material", ErrMalformedKey, "truncated packet length")
				}
				length = uint64(data[off])<<24 | uint64(data[off+1])<<16 | uint64(data[off+2])<<8 | uint64(data[off+3])
				off += 4
			default:
				return newErr("validate key material", ErrMalformedKey, "partial packet length not allowed")
			}
		}
		switch tag {
		case 2: // signature
		case 6: // public key
			sawPublicKey = true
			if length < 6 {
				return newErr("validate key material", ErrMalformedKey, "truncated public key packet")
			}
		case 13: // user id
			if length == 0 {
				return newErr("validate key material", ErrMalformedKey, "empty user id packet")
			}
		case 14: // public subkey
			if length < 6 {
				return newErr("validate key material", ErrMalformedKey, "truncated public subkey packet")
			}
		case 17: // user attribute
		default:
			return newErr("validate key material", ErrMalformedKey, "unsupported OpenPGP packet type")
		}
		if length > uint64(len(data)-off) {
			return newErr("validate key material", ErrMalformedKey, "truncated packet body")
		}
		off += int(length)
		packets++
	}
	if packets == 0 {
		return newErr("validate key material", ErrMalformedKey, "no OpenPGP packets")
	}
	if !sawPublicKey {
		return newErr("validate key material", ErrMalformedKey, "no public key packet")
	}
	return nil
}

// readBoundedFile reads path without following symlinks. It rejects
// non-regular files and files larger than max.
func readBoundedFile(path string, max int64, op string, requirePrivate bool) ([]byte, error) {
	if path == "" || strings.ContainsRune(path, 0) {
		return nil, newErr(op, ErrInvalidArgument, "invalid path")
	}
	linfo, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, newErr(op, ErrIO, "file does not exist")
		}
		return nil, newErrCause(op, ErrIO, "stat failed", err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, newErr(op, ErrSymlink, "symlink not allowed")
	}
	if !linfo.Mode().IsRegular() {
		return nil, newErr(op, ErrInsecurePath, "not a regular file")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, newErr(op, ErrSymlink, "symlink not allowed")
		}
		return nil, newErrCause(op, ErrIO, "open failed", err)
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return nil, newErrCause(op, ErrIO, "stat failed", err)
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, newErr(op, ErrInsecurePath, "file changed during open")
	}
	if requirePrivate {
		if err := checkPrivateFileInfo(finfo); err != nil {
			return nil, attachOp(err, op)
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, newErrCause(op, ErrIO, "read failed", err)
	}
	if int64(len(data)) > max {
		return nil, newErr(op, ErrKeyFileTooLarge, "file exceeds size limit")
	}
	return data, nil
}

func attachOp(err error, op string) error {
	if err == nil {
		return nil
	}
	var ke *Error
	if errors.As(err, &ke) {
		if ke.Op == "" {
			ke.Op = op
		}
		return err
	}
	return newErrCause(op, ErrIO, "failed", err)
}

// --- filesystem safety helpers ---

var errPathNotFound = errors.New("path not found")

func isSpecialMode(mode os.FileMode) bool {
	return mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0
}

func checkOwner(path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return newErr("filesystem", ErrInsecurePath, "unsupported file metadata")
	}
	if int(st.Uid) != os.Geteuid() {
		return newErr("filesystem", ErrInsecurePath, "path is not owned by current user")
	}
	return nil
}

func checkUserDirInfo(path string, info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return newErr("filesystem", ErrSymlink, "directory is a symlink")
	}
	if !info.IsDir() {
		return newErr("filesystem", ErrInsecurePath, "path is not a directory")
	}
	if err := checkOwner(path, info); err != nil {
		return err
	}
	if info.Mode().Perm()&0o022 != 0 || isSpecialMode(info.Mode()) {
		return newErr("filesystem", ErrInsecurePath, "directory is group/world writable or has special mode bits")
	}
	return nil
}

func checkExactPrivateDirInfo(path string, info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return newErr("filesystem", ErrSymlink, "directory is a symlink")
	}
	if !info.IsDir() {
		return newErr("filesystem", ErrInsecurePath, "path is not a directory")
	}
	if err := checkOwner(path, info); err != nil {
		return err
	}
	if info.Mode().Perm() != 0o700 || isSpecialMode(info.Mode()) {
		return newErr("filesystem", ErrInsecurePath, "managed keyring directory must be mode 0700")
	}
	return nil
}

func checkPrivateFileInfo(info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return newErr("filesystem", ErrSymlink, "file is a symlink")
	}
	if !info.Mode().IsRegular() {
		return newErr("filesystem", ErrInsecurePath, "path is not a regular file")
	}
	if err := checkOwner("", info); err != nil {
		return err
	}
	if info.Mode().Perm() != 0o600 || isSpecialMode(info.Mode()) {
		return newErr("filesystem", ErrInsecurePath, "managed keyring file must be mode 0600")
	}
	return nil
}

func pathParts(abs string) []string {
	vol := filepath.VolumeName(abs)
	rest := abs[len(vol):]
	rest = strings.TrimPrefix(rest, string(filepath.Separator))
	if rest == "" {
		return nil
	}
	parts := strings.Split(rest, string(filepath.Separator))
	out := parts[:0]
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// walkAbs walks every component of abs from the filesystem root, rejecting
// symlink components. Existing ancestors must be directories. When create is
// true missing components are created 0700; otherwise missing components yield
// errPathNotFound. checkFinal validates abs itself when it exists.
func walkAbs(abs string, create bool, checkFinal func(string, os.FileInfo) error) error {
	clean := filepath.Clean(abs)
	if !filepath.IsAbs(clean) {
		return newErr("filesystem", ErrInvalidArgument, "path must be absolute")
	}
	vol := filepath.VolumeName(clean)
	cur := vol + string(filepath.Separator)
	parts := pathParts(clean)
	if len(parts) == 0 {
		return newErr("filesystem", ErrInvalidArgument, "invalid root path")
	}
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		created := false
		if errors.Is(err, os.ErrNotExist) {
			if !create {
				return errPathNotFound
			}
			if mkErr := os.Mkdir(cur, 0o700); mkErr != nil {
				if !errors.Is(mkErr, os.ErrExist) {
					return newErrCause("filesystem", ErrIO, "create directory failed", mkErr)
				}
			} else {
				created = true
				if chErr := os.Chmod(cur, 0o700); chErr != nil {
					return newErrCause("filesystem", ErrIO, "chmod directory failed", chErr)
				}
			}
			info, err = os.Lstat(cur)
		}
		if err != nil {
			return newErrCause("filesystem", ErrIO, "stat directory failed", err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return newErr("filesystem", ErrSymlink, "path component is a symlink")
		}
		if !info.IsDir() {
			return newErr("filesystem", ErrInsecurePath, "path component is not a directory")
		}
		if i == len(parts)-1 && checkFinal != nil {
			if err := checkFinal(cur, info); err != nil {
				return err
			}
		}
		_ = created
	}
	return nil
}

func ensureStateRoot(root string, create bool) error {
	return walkAbs(root, create, checkUserDirInfo)
}

func ensureChildDir(base, name string, create bool, exactPrivate bool) (string, error) {
	child := filepath.Join(base, name)
	info, err := os.Lstat(child)
	if errors.Is(err, os.ErrNotExist) {
		if !create {
			return "", errPathNotFound
		}
		if mkErr := os.Mkdir(child, 0o700); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return "", newErrCause("filesystem", ErrIO, "create directory failed", mkErr)
		}
		if chErr := os.Chmod(child, 0o700); chErr != nil {
			return "", newErrCause("filesystem", ErrIO, "chmod directory failed", chErr)
		}
		info, err = os.Lstat(child)
	}
	if err != nil {
		return "", newErrCause("filesystem", ErrIO, "stat directory failed", err)
	}
	if exactPrivate {
		if err := checkExactPrivateDirInfo(child, info); err != nil {
			return "", err
		}
	} else {
		if err := checkUserDirInfo(child, info); err != nil {
			return "", err
		}
	}
	return child, nil
}

// ensureTree creates/validates $state/v1/keyrings and returns their paths.
func (m *Manager) ensureTree(create bool) (root, v1dir, keyringsBase string, err error) {
	root, err = m.stateRoot()
	if err != nil {
		return "", "", "", err
	}
	if err := ensureStateRoot(root, create); err != nil {
		return "", "", "", err
	}
	v1dir, err = ensureChildDir(root, "v1", create, false)
	if err != nil {
		return "", "", "", err
	}
	keyringsBase, err = ensureChildDir(v1dir, "keyrings", create, true)
	if err != nil {
		return "", "", "", err
	}
	return root, v1dir, keyringsBase, nil
}

func writePrivateFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return newErrCause("filesystem", ErrIO, "create private file failed", err)
	}
	if chErr := f.Chmod(0o600); chErr != nil {
		_ = f.Close()
		return newErrCause("filesystem", ErrIO, "chmod private file failed", chErr)
	}
	if _, wErr := f.Write(data); wErr != nil {
		_ = f.Close()
		return newErrCause("filesystem", ErrIO, "write private file failed", wErr)
	}
	if sErr := f.Sync(); sErr != nil {
		_ = f.Close()
		return newErrCause("filesystem", ErrIO, "sync private file failed", sErr)
	}
	if cErr := f.Close(); cErr != nil {
		return newErrCause("filesystem", ErrIO, "close private file failed", cErr)
	}
	return nil
}

func syncDir(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return newErrCause("filesystem", ErrIO, "open directory for sync failed", err)
	}
	err = f.Sync()
	closeErr := f.Close()
	if err != nil {
		return newErrCause("filesystem", ErrIO, "sync directory failed", err)
	}
	if closeErr != nil {
		return newErrCause("filesystem", ErrIO, "close directory failed", closeErr)
	}
	return nil
}

func allowedKeyringFile(name string) bool {
	switch name {
	case "pubring.kbx", "pubring.gpg", "trustdb.gpg":
		return true
	}
	return false
}

func isSecretKeyringName(name string) bool {
	return name == "private-keys-v1.d" || name == "secring.gpg" || name == "private-keys-v1.d.gpg"
}

func isEphemeralGPGName(name string) bool {
	return name == "random_seed" || name == "S.gpg-agent" || strings.HasPrefix(name, "S.gpg-agent.")
}

// copyManagedKeyring validates an existing managed keyring directory and copies
// its public keyring files into dst (mode 0700, owned by us). It returns true
// if at least one public keyring file was copied.
func copyManagedKeyring(target, dst string) (bool, error) {
	info, err := os.Lstat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, newErr("keyring", ErrKeyringNotFound, "managed keyring directory does not exist")
		}
		return false, newErrCause("keyring", ErrIO, "stat managed keyring failed", err)
	}
	if err := checkExactPrivateDirInfo(target, info); err != nil {
		return false, err
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		return false, newErrCause("keyring", ErrIO, "read managed keyring failed", err)
	}
	if len(entries) == 0 {
		return false, newErr("keyring", ErrInsecurePath, "managed keyring directory is empty")
	}
	sawPubring := false
	for _, entry := range entries {
		name := entry.Name()
		if isSecretKeyringName(name) {
			return false, newErr("keyring", ErrSecretKey, "managed keyring contains secret key material")
		}
		if !allowedKeyringFile(name) {
			return false, newErr("keyring", ErrInsecurePath, "managed keyring contains unexpected entry")
		}
		path := filepath.Join(target, name)
		linfo, err := os.Lstat(path)
		if err != nil {
			return false, newErrCause("keyring", ErrIO, "stat managed keyring file failed", err)
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			return false, newErr("keyring", ErrSymlink, "managed keyring file is a symlink")
		}
		if !linfo.Mode().IsRegular() {
			return false, newErr("keyring", ErrInsecurePath, "managed keyring entry is not a regular file")
		}
		if err := checkPrivateFileInfo(linfo); err != nil {
			return false, err
		}
		data, err := readBoundedFile(path, MaxKeyringFileBytes, "keyring", true)
		if err != nil {
			return false, err
		}
		if err := writePrivateFile(filepath.Join(dst, name), data); err != nil {
			return false, err
		}
		if name == "pubring.kbx" || name == "pubring.gpg" {
			sawPubring = true
		}
	}
	if !sawPubring {
		return false, newErr("keyring", ErrInsecurePath, "managed keyring has no public keyring file")
	}
	return true, nil
}

// --- gpg invocation and parsing ---

func gpgBaseArgs(home string) []string {
	return []string{
		"--batch",
		"--no-tty",
		"--no-options",
		"--no-autostart",
		"--homedir", home,
	}
}

func contextErr(op, sourceID string, ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return &Error{Kind: ErrTimeout, Op: op, SourceID: sourceID}
		}
		return &Error{Kind: ErrCanceled, Op: op, SourceID: sourceID}
	}
	return nil
}

func (m *Manager) runGPG(ctx context.Context, op, sourceID, home, tmpdir string, extra []string) ([]byte, error) {
	if m.Runner == nil {
		return nil, &Error{Kind: ErrNoRunner, Op: op, SourceID: sourceID}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := contextErr(op, sourceID, ctx); err != nil {
		return nil, err
	}
	env, err := SanitizedEnv(home, tmpdir)
	if err != nil {
		return nil, attachSource(err, sourceID)
	}
	callCtx, cancel := context.WithTimeout(ctx, m.timeout())
	defer cancel()
	args := append(gpgBaseArgs(home), extra...)
	out, runErr := m.Runner.Run(callCtx, GPGBinary, args, env)
	if runErr != nil {
		var ke *Error
		if errors.As(runErr, &ke) {
			return nil, attachSource(runErr, sourceID)
		}
		if errors.Is(callCtx.Err(), context.DeadlineExceeded) || errors.Is(runErr, context.DeadlineExceeded) {
			return nil, &Error{Kind: ErrTimeout, Op: op, SourceID: sourceID}
		}
		if errors.Is(callCtx.Err(), context.Canceled) || errors.Is(runErr, context.Canceled) {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, &Error{Kind: ErrTimeout, Op: op, SourceID: sourceID}
			}
			return nil, &Error{Kind: ErrCanceled, Op: op, SourceID: sourceID}
		}
		return nil, &Error{Kind: ErrGPG, Op: op, SourceID: sourceID, Detail: "child process failed"}
	}
	if err := callCtx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, &Error{Kind: ErrTimeout, Op: op, SourceID: sourceID}
		}
		return nil, &Error{Kind: ErrCanceled, Op: op, SourceID: sourceID}
	}
	if len(out) > MaxGPGOutputBytes {
		return nil, &Error{Kind: ErrOutputTooLarge, Op: op, SourceID: sourceID}
	}
	_ = callCtx
	return out, nil
}

// splitStrictLines splits output, rejecting NUL bytes, missing final newline,
// and blank lines.
func splitStrictLines(out []byte, allowEmpty bool) ([]string, error) {
	if len(out) == 0 {
		return nil, nil
	}
	if bytes.IndexByte(out, 0) >= 0 {
		return nil, newErr("parse gpg output", ErrGPGOutput, "NUL byte in output")
	}
	if !bytes.HasSuffix(out, []byte("\n")) {
		return nil, newErr("parse gpg output", ErrGPGOutput, "truncated output without newline")
	}
	raw := strings.Split(string(out[:len(out)-1]), "\n")
	lines := make([]string, 0, len(raw))
	for _, l := range raw {
		l = strings.TrimSuffix(l, "\r")
		if l == "" && !allowEmpty {
			return nil, newErr("parse gpg output", ErrGPGOutput, "unexpected empty line")
		}
		lines = append(lines, l)
	}
	return lines, nil
}

func parseImportStatus(out []byte) error {
	lines, err := splitStrictLines(out, false)
	if err != nil {
		return err
	}
	if len(lines) == 0 {
		return newErr("parse import status", ErrGPGStatus, "empty import status")
	}
	sawRes := false
	sawOK := false
	for _, line := range lines {
		const prefix = "[GNUPG:] "
		if !strings.HasPrefix(line, prefix) {
			return newErr("parse import status", ErrGPGOutput, "line does not start with gpg status prefix")
		}
		rest := line[len(prefix):]
		tag, argText, _ := strings.Cut(rest, " ")
		fields := strings.Fields(argText)
		switch tag {
		case "KEY_CONSIDERED":
			// Benign per-key progress status emitted by modern gpg on import.
			if len(fields) < 1 {
				return newErr("parse import status", ErrGPGStatus, "malformed KEY_CONSIDERED")
			}
			if _, err := normalizeStatusFingerprint(fields[0]); err != nil {
				return err
			}
		case "IMPORT_OK":
			if len(fields) < 1 || len(fields) > 2 {
				return newErr("parse import status", ErrGPGStatus, "malformed IMPORT_OK")
			}
			// GnuPG status format is IMPORT_OK <reason> [<fingerprint>],
			// while older fixtures historically emitted fingerprint first.
			// Accept at most one numeric reason, validate bit 16 (secret key),
			// and validate an optional fingerprint.
			var reasonRaw, fpRaw string
			if len(fields) == 2 {
				if _, err := strconv.ParseUint(fields[0], 10, 64); err == nil {
					reasonRaw, fpRaw = fields[0], fields[1]
				} else {
					fpRaw, reasonRaw = fields[0], fields[1]
				}
			} else {
				reasonRaw = fields[0]
				if _, err := strconv.ParseUint(reasonRaw, 10, 64); err != nil {
					return newErr("parse import status", ErrGPGStatus, "malformed IMPORT_OK result")
				}
			}
			reason, err := strconv.ParseUint(reasonRaw, 10, 64)
			if err != nil {
				return newErr("parse import status", ErrGPGStatus, "malformed IMPORT_OK result")
			}
			if reason&16 != 0 {
				return newErr("parse import status", ErrSecretKey, "import reported secret key material")
			}
			if fpRaw != "" {
				if _, err := normalizeStatusFingerprint(fpRaw); err != nil {
					return err
				}
			}
			sawOK = true
		case "IMPORT_RES":
			if sawRes {
				return newErr("parse import status", ErrGPGStatus, "duplicate IMPORT_RES")
			}
			sawRes = true
			if len(fields) != 14 && len(fields) != 15 {
				return newErr("parse import status", ErrGPGStatus, "malformed IMPORT_RES field count")
			}
			vals := make([]uint64, len(fields))
			for i, f := range fields {
				v, err := strconv.ParseUint(f, 10, 64)
				if err != nil {
					return newErr("parse import status", ErrGPGStatus, "malformed IMPORT_RES value")
				}
				vals[i] = v
			}
			// GnuPG 2.4 IMPORT_RES: count,no_user_id,imported,rsa,unchanged,
			// n_uids,n_subk,n_sigs,n_revoc,sec_read,sec_imported,sec_dups,
			// skipped_new_keys,not_imported[,skipped_v3_keys].
			if vals[9] != 0 || vals[10] != 0 || vals[11] != 0 {
				return newErr("parse import status", ErrSecretKey, "import reported secret key material")
			}
			if vals[13] != 0 {
				return newErr("parse import status", ErrGPGStatus, "key material was not imported")
			}
			if vals[0]+vals[2] == 0 {
				return newErr("parse import status", ErrGPGStatus, "import reported no keys")
			}
		case "IMPORT_PROBLEM", "IMPORT_CHECK", "NODATA", "ERROR", "UNEXPECTED":
			return newErr("parse import status", ErrGPGStatus, "gpg reported "+tag)
		default:
			return newErr("parse import status", ErrGPGStatus, "unexpected gpg status tag")
		}
	}
	if !sawRes {
		return newErr("parse import status", ErrGPGStatus, "missing IMPORT_RES")
	}
	if !sawOK {
		return newErr("parse import status", ErrGPGStatus, "missing IMPORT_OK")
	}
	return nil
}

func normalizeStatusFingerprint(raw string) (string, error) {
	fpr, err := NormalizeFingerprint(raw)
	if err != nil {
		return "", newErr("parse gpg status", ErrGPGOutput, "invalid fingerprint in status output")
	}
	return fpr, nil
}

func checkPrimaryRecord(fields []string, now time.Time) error {
	if len(fields) < 7 {
		return newErr("parse gpg output", ErrGPGOutput, "truncated public key record")
	}
	validity := fields[1]
	if strings.ContainsAny(validity, "rdi") || strings.ContainsRune(validity, 'e') {
		switch {
		case strings.ContainsRune(validity, 'r'):
			return newErr("parse gpg output", ErrRevokedKey, "primary key is revoked")
		case strings.ContainsRune(validity, 'd'):
			return newErr("parse gpg output", ErrDisabledKey, "primary key is disabled")
		case strings.ContainsRune(validity, 'e'):
			return newErr("parse gpg output", ErrExpiredKey, "primary key is expired")
		default:
			return newErr("parse gpg output", ErrInvalidKey, "primary key is invalid")
		}
	}
	expiry := fields[6]
	if expiry != "" && expiry != "-" {
		ts, err := strconv.ParseInt(expiry, 10, 64)
		if err != nil || ts < 0 {
			return newErr("parse gpg output", ErrGPGOutput, "malformed key expiry field")
		}
		if ts > 0 && now.Unix() >= ts {
			return newErr("parse gpg output", ErrExpiredKey, "primary key expiry has passed")
		}
	}
	return nil
}

func parseListKeys(out []byte, now time.Time) ([]string, error) {
	lines, err := splitStrictLines(out, false)
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return []string{}, nil
	}
	var fprs []string
	seen := make(map[string]struct{})
	lastKey := ""
	pendingPrimary := false
	for _, line := range lines {
		if line == "" {
			return nil, newErr("parse gpg output", ErrGPGOutput, "empty line in colon listing")
		}
		fields := strings.Split(line, ":")
		if len(fields) < 2 {
			return nil, newErr("parse gpg output", ErrGPGOutput, "malformed colon record")
		}
		record := fields[0]
		switch record {
		case "pub":
			if pendingPrimary {
				return nil, newErr("parse gpg output", ErrGPGOutput, "public key record without fingerprint")
			}
			if err := checkPrimaryRecord(fields, now); err != nil {
				return nil, err
			}
			lastKey = "pub"
			pendingPrimary = true
		case "sub":
			if pendingPrimary {
				return nil, newErr("parse gpg output", ErrGPGOutput, "public key record without fingerprint")
			}
			lastKey = "sub"
		case "fpr":
			if len(fields) <= 9 || fields[9] == "" {
				return nil, newErr("parse gpg output", ErrGPGOutput, "malformed fingerprint record")
			}
			fpr, err := NormalizeFingerprint(fields[9])
			if err != nil {
				return nil, newErr("parse gpg output", ErrGPGOutput, "invalid fingerprint in listing")
			}
			switch lastKey {
			case "pub":
				if !pendingPrimary {
					return nil, newErr("parse gpg output", ErrGPGOutput, "duplicate primary fingerprint record")
				}
				if _, dup := seen[fpr]; dup {
					return nil, newErr("parse gpg output", ErrGPGOutput, "duplicate primary key in listing")
				}
				seen[fpr] = struct{}{}
				fprs = append(fprs, fpr)
				pendingPrimary = false
			case "sub":
				// Subkey fingerprints are validated but not treated as primary.
			default:
				return nil, newErr("parse gpg output", ErrGPGOutput, "fingerprint record without key record")
			}
		case "uid", "uat", "sig", "rev":
			if pendingPrimary {
				return nil, newErr("parse gpg output", ErrGPGOutput, "public key record without fingerprint")
			}
		case "grp", "cfg", "tru":
			// Benign auxiliary records.
		default:
			return nil, newErr("parse gpg output", ErrGPGOutput, "unexpected colon record type")
		}
	}
	if pendingPrimary {
		return nil, newErr("parse gpg output", ErrGPGOutput, "public key record without fingerprint")
	}
	return fprs, nil
}

func parseListSecret(out []byte) error {
	lines, err := splitStrictLines(out, false)
	if err != nil {
		return err
	}
	for _, line := range lines {
		if line == "" {
			return newErr("parse gpg output", ErrGPGOutput, "empty line in secret listing")
		}
		fields := strings.Split(line, ":")
		if len(fields) < 2 {
			return newErr("parse gpg output", ErrGPGOutput, "malformed colon record")
		}
		switch fields[0] {
		case "sec", "ssb":
			return newErr("parse gpg output", ErrSecretKey, "secret key found in managed keyring")
		case "tru", "cfg":
			// Benign auxiliary records.
		default:
			return newErr("parse gpg output", ErrGPGOutput, "unexpected record in secret key listing")
		}
	}
	return nil
}

func (m *Manager) listKeys(ctx context.Context, op, sourceID, home, tmpdir string) ([]string, error) {
	out, err := m.runGPG(ctx, op, sourceID, home, tmpdir, []string{
		"--with-colons", "--fixed-list-mode", "--fingerprint", "--list-keys",
	})
	if err != nil {
		return nil, err
	}
	fprs, err := parseListKeys(out, m.now())
	if err != nil {
		return nil, attachSource(err, sourceID)
	}
	return fprs, nil
}

func (m *Manager) rejectSecretKeys(ctx context.Context, op, sourceID, home, tmpdir string) error {
	out, err := m.runGPG(ctx, op, sourceID, home, tmpdir, []string{
		"--with-colons", "--fixed-list-mode", "--fingerprint", "--list-secret-keys",
	})
	if err != nil {
		return err
	}
	if err := parseListSecret(out); err != nil {
		return attachSource(err, sourceID)
	}
	return nil
}

func (m *Manager) importFile(ctx context.Context, sourceID, home, tmpdir, stagedFile string) error {
	out, err := m.runGPG(ctx, "import key", sourceID, home, tmpdir, []string{
		"--status-fd", "1", "--import", stagedFile,
	})
	if err != nil {
		return err
	}
	if err := parseImportStatus(out); err != nil {
		return attachSource(err, sourceID)
	}
	return nil
}

// --- staging and publication ---

type staging struct {
	root string
	home string
	tmp  string
	in   string
}

func newStaging(keyringsBase, sourceID string) (*staging, error) {
	root, err := os.MkdirTemp(keyringsBase, ".tmp-"+sourceID+"-")
	if err != nil {
		return nil, newErrCause("staging", ErrIO, "create staging directory failed", err)
	}
	if chErr := os.Chmod(root, 0o700); chErr != nil {
		_ = os.RemoveAll(root)
		return nil, newErrCause("staging", ErrIO, "secure staging directory failed", chErr)
	}
	rootInfo, err := os.Lstat(root)
	if err != nil {
		_ = os.RemoveAll(root)
		return nil, newErrCause("staging", ErrIO, "stat staging directory failed", err)
	}
	if err := checkExactPrivateDirInfo(root, rootInfo); err != nil {
		_ = os.RemoveAll(root)
		return nil, err
	}
	s := &staging{root: root}
	for _, pair := range []struct {
		name string
		ptr  *string
	}{
		{"home", &s.home},
		{"tmp", &s.tmp},
		{"in", &s.in},
	} {
		p := filepath.Join(root, pair.name)
		if mkErr := os.Mkdir(p, 0o700); mkErr != nil {
			_ = os.RemoveAll(root)
			return nil, newErrCause("staging", ErrIO, "create staging subdirectory failed", mkErr)
		}
		if chErr := os.Chmod(p, 0o700); chErr != nil {
			_ = os.RemoveAll(root)
			return nil, newErrCause("staging", ErrIO, "secure staging subdirectory failed", chErr)
		}
		info, stErr := os.Lstat(p)
		if stErr != nil {
			_ = os.RemoveAll(root)
			return nil, newErrCause("staging", ErrIO, "stat staging subdirectory failed", stErr)
		}
		if err := checkExactPrivateDirInfo(p, info); err != nil {
			_ = os.RemoveAll(root)
			return nil, err
		}
		*pair.ptr = p
	}
	return s, nil
}

func (s *staging) cleanup() {
	if s != nil && s.root != "" {
		_ = os.RemoveAll(s.root)
	}
}

// finalizeStagedHome validates gpg-produced files, removes ephemeral files, and
// enforces 0600 regular-file permissions before atomic publication.
func finalizeStagedHome(home string) (bool, error) {
	entries, err := os.ReadDir(home)
	if err != nil {
		return false, newErrCause("finalize keyring", ErrIO, "read staged homedir failed", err)
	}
	sawPubring := false
	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(home, name)
		info, err := os.Lstat(path)
		if err != nil {
			return false, newErrCause("finalize keyring", ErrIO, "stat staged entry failed", err)
		}
		if isSecretKeyringName(name) {
			return false, newErr("finalize keyring", ErrSecretKey, "staged homedir contains secret key material")
		}
		if isEphemeralGPGName(name) {
			if info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return false, newErr("finalize keyring", ErrInsecurePath, "unexpected ephemeral gpg entry")
			}
			if rmErr := os.Remove(path); rmErr != nil {
				return false, newErrCause("finalize keyring", ErrIO, "remove ephemeral gpg file failed", rmErr)
			}
			continue
		}
		if !allowedKeyringFile(name) {
			return false, newErr("finalize keyring", ErrInsecurePath, "staged homedir contains unexpected entry")
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return false, newErr("finalize keyring", ErrSymlink, "staged keyring file is a symlink")
		}
		if !info.Mode().IsRegular() {
			return false, newErr("finalize keyring", ErrInsecurePath, "staged keyring entry is not a regular file")
		}
		if err := checkOwner(path, info); err != nil {
			return false, err
		}
		if chErr := os.Chmod(path, 0o600); chErr != nil {
			return false, newErrCause("finalize keyring", ErrIO, "chmod staged keyring file failed", chErr)
		}
		postInfo, err := os.Lstat(path)
		if err != nil {
			return false, newErrCause("finalize keyring", ErrIO, "stat staged keyring file failed", err)
		}
		if err := checkPrivateFileInfo(postInfo); err != nil {
			return false, err
		}
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			return false, newErrCause("finalize keyring", ErrIO, "open staged keyring file failed", err)
		}
		syncErr := f.Sync()
		closeErr := f.Close()
		if syncErr != nil {
			return false, newErrCause("finalize keyring", ErrIO, "sync staged keyring file failed", syncErr)
		}
		if closeErr != nil {
			return false, newErrCause("finalize keyring", ErrIO, "close staged keyring file failed", closeErr)
		}
		if name == "pubring.kbx" || name == "pubring.gpg" {
			sawPubring = true
		}
	}
	if !sawPubring {
		return false, newErr("finalize keyring", ErrGPGOutput, "gpg did not produce a public keyring file")
	}
	if err := syncDir(home); err != nil {
		return false, err
	}
	return true, nil
}

// publish atomically (single rename when the target is new; rollback-protected
// two-step swap when replacing) publishes staged home at target.
func publish(home, target, keyringsBase, sourceID string, replace bool) error {
	if _, err := os.Lstat(home); err != nil {
		return newErrCause("publish keyring", ErrIO, "stat staged homedir failed", err)
	}
	info, err := os.Lstat(target)
	targetExists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return newErrCause("publish keyring", ErrIO, "stat target failed", err)
	}
	if targetExists {
		if info.Mode()&os.ModeSymlink != 0 {
			return newErr("publish keyring", ErrSymlink, "target keyring is a symlink")
		}
		if err := checkExactPrivateDirInfo(target, info); err != nil {
			return err
		}
		if !replace {
			return newErr("publish keyring", ErrInsecurePath, "target keyring appeared unexpectedly")
		}
		backupRoot, err := os.MkdirTemp(keyringsBase, ".old-"+sourceID+"-")
		if err != nil {
			return newErrCause("publish keyring", ErrIO, "create backup directory failed", err)
		}
		cleanupBackup := true
		defer func() {
			if cleanupBackup {
				_ = os.RemoveAll(backupRoot)
			}
		}()
		if chErr := os.Chmod(backupRoot, 0o700); chErr != nil {
			return newErrCause("publish keyring", ErrIO, "secure backup directory failed", chErr)
		}
		backup := filepath.Join(backupRoot, "old")
		if err := os.Rename(target, backup); err != nil {
			return newErrCause("publish keyring", ErrIO, "move old keyring aside failed", err)
		}
		if err := os.Rename(home, target); err != nil {
			restoreErr := os.Rename(backup, target)
			if restoreErr != nil {
				return newErrCause("publish keyring", ErrIO, "publish failed and old keyring restore failed", err)
			}
			return newErrCause("publish keyring", ErrIO, "publish keyring failed", err)
		}
		if err := syncDir(keyringsBase); err != nil {
			return err
		}
		_ = os.RemoveAll(backupRoot)
		cleanupBackup = false
	} else {
		if err := os.Rename(home, target); err != nil {
			return newErrCause("publish keyring", ErrIO, "publish keyring failed", err)
		}
		if err := syncDir(target); err != nil {
			return err
		}
		if err := syncDir(keyringsBase); err != nil {
			return err
		}
	}
	finalInfo, err := os.Lstat(target)
	if err != nil {
		return newErrCause("publish keyring", ErrIO, "stat published keyring failed", err)
	}
	if err := checkExactPrivateDirInfo(target, finalInfo); err != nil {
		return err
	}
	return nil
}

// --- public operations ---

// ImportResult describes a successful keyring import.
type ImportResult struct {
	SourceID     string   `json:"source_id"`
	KeyringDir   string   `json:"keyring_dir"`
	Fingerprints []string `json:"fingerprints"`
	Imported     []string `json:"imported"`
}

// VerifyResult describes a validated existing managed keyring.
type VerifyResult struct {
	SourceID     string   `json:"source_id"`
	KeyringDir   string   `json:"keyring_dir"`
	Fingerprints []string `json:"fingerprints"`
}

type keyFileInput struct {
	data []byte
}

func (m *Manager) readKeyFiles(keyFiles []string) ([]keyFileInput, error) {
	if len(keyFiles) == 0 {
		return nil, newErr("import keyring", ErrInvalidArgument, "at least one key file is required")
	}
	if len(keyFiles) > MaxKeyFiles {
		return nil, newErr("import keyring", ErrKeyFileTooMany, "too many key files")
	}
	maxFile := m.maxKeyFileBytes()
	var total int64
	inputs := make([]keyFileInput, 0, len(keyFiles))
	for _, path := range keyFiles {
		if path == "" || strings.ContainsRune(path, 0) {
			return nil, newErr("read key file", ErrInvalidArgument, "invalid key file path")
		}
		data, err := readBoundedFile(path, maxFile, "read key file", false)
		if err != nil {
			return nil, err
		}
		total += int64(len(data))
		if total > MaxTotalKeyBytes {
			return nil, newErr("read key file", ErrKeyFileTooLarge, "total key file bytes exceed limit")
		}
		if err := ValidateKeyMaterial(data); err != nil {
			return nil, err
		}
		inputs = append(inputs, keyFileInput{data: data})
	}
	return inputs, nil
}

func normalizeKeyMap(fprs []string) map[string]struct{} {
	set := make(map[string]struct{}, len(fprs))
	for _, f := range fprs {
		set[f] = struct{}{}
	}
	return set
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Import imports explicit public key files into a managed per-source keyring
// and publishes it atomically only after every configured fingerprint resolves
// to a valid primary key in the resulting keyring and every primary key in the
// keyring is configured. Existing keys in the managed keyring are preserved
// and validated on replacement.
func (m *Manager) Import(ctx context.Context, sourceID string, keyFiles []string, fingerprints []string) (*ImportResult, error) {
	if err := ValidateSourceID(sourceID); err != nil {
		return nil, attachSource(err, sourceID)
	}
	expected, err := NormalizeFingerprints(fingerprints)
	if err != nil {
		return nil, attachSource(err, sourceID)
	}
	if m == nil {
		return nil, newErr("import keyring", ErrInvalidArgument, "nil manager")
	}
	if m.Runner == nil {
		return nil, &Error{Kind: ErrNoRunner, Op: "import keyring", SourceID: sourceID}
	}
	if err := contextErr("import keyring", sourceID, ctx); err != nil {
		return nil, err
	}
	inputs, err := m.readKeyFiles(keyFiles)
	if err != nil {
		return nil, attachSource(err, sourceID)
	}
	root, _, keyringsBase, err := m.ensureTree(true)
	if err != nil {
		return nil, attachSource(err, sourceID)
	}
	target, err := KeyringDir(root, sourceID)
	if err != nil {
		return nil, attachSource(err, sourceID)
	}

	st, err := newStaging(keyringsBase, sourceID)
	if err != nil {
		return nil, attachSource(err, sourceID)
	}
	defer st.cleanup()

	existing := false
	if info, lerr := os.Lstat(target); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, &Error{Kind: ErrSymlink, Op: "import keyring", SourceID: sourceID, Detail: "target keyring is a symlink"}
		}
		if !info.IsDir() {
			return nil, &Error{Kind: ErrInsecurePath, Op: "import keyring", SourceID: sourceID, Detail: "target keyring is not a directory"}
		}
		existing = true
		if _, err := copyManagedKeyring(target, st.home); err != nil {
			return nil, attachSource(err, sourceID)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return nil, newErrCause("import keyring", ErrIO, "stat target keyring failed", lerr)
	}

	before := map[string]struct{}{}
	if existing {
		fprs, err := m.listKeys(ctx, "inspect existing keyring", sourceID, st.home, st.tmp)
		if err != nil {
			return nil, attachSource(err, sourceID)
		}
		if err := m.rejectSecretKeys(ctx, "inspect existing keyring", sourceID, st.home, st.tmp); err != nil {
			return nil, attachSource(err, sourceID)
		}
		before = normalizeKeyMap(fprs)
	}

	for i, input := range inputs {
		staged := filepath.Join(st.in, fmt.Sprintf("%02d.key", i))
		if err := writePrivateFile(staged, input.data); err != nil {
			return nil, attachSource(err, sourceID)
		}
		if err := m.importFile(ctx, sourceID, st.home, st.tmp, staged); err != nil {
			return nil, attachSource(err, sourceID)
		}
	}

	afterFprs, err := m.listKeys(ctx, "list imported keys", sourceID, st.home, st.tmp)
	if err != nil {
		return nil, attachSource(err, sourceID)
	}
	if err := m.rejectSecretKeys(ctx, "inspect imported keys", sourceID, st.home, st.tmp); err != nil {
		return nil, attachSource(err, sourceID)
	}
	if _, err := finalizeStagedHome(st.home); err != nil {
		return nil, attachSource(err, sourceID)
	}

	after := normalizeKeyMap(afterFprs)
	expectedSet := normalizeKeyMap(expected)
	newFprs := make(map[string]struct{})
	for fpr := range after {
		if _, ok := before[fpr]; !ok {
			newFprs[fpr] = struct{}{}
		}
	}
	for _, fpr := range sortedKeys(newFprs) {
		if _, ok := expectedSet[fpr]; !ok {
			return nil, &Error{Kind: ErrFingerprintMismatch, Op: "import keyring", SourceID: sourceID, Fingerprint: fpr, Detail: "imported primary key fingerprint is not configured"}
		}
	}
	for _, fpr := range sortedKeys(after) {
		if _, ok := expectedSet[fpr]; !ok {
			return nil, &Error{Kind: ErrFingerprintMismatch, Op: "import keyring", SourceID: sourceID, Fingerprint: fpr, Detail: "managed keyring contains unlisted primary key"}
		}
	}
	for _, fpr := range expected {
		if _, ok := after[fpr]; !ok {
			return nil, &Error{Kind: ErrFingerprintMismatch, Op: "import keyring", SourceID: sourceID, Fingerprint: fpr, Detail: "configured fingerprint missing from managed keyring"}
		}
	}

	if err := publish(st.home, target, keyringsBase, sourceID, existing); err != nil {
		return nil, attachSource(err, sourceID)
	}

	return &ImportResult{
		SourceID:     sourceID,
		KeyringDir:   target,
		Fingerprints: sortedKeys(after),
		Imported:     sortedKeys(newFprs),
	}, nil
}

func (m *Manager) inspectExisting(ctx context.Context, op, sourceID string, expected []string, requireExact bool) (*VerifyResult, error) {
	if err := contextErr(op, sourceID, ctx); err != nil {
		return nil, err
	}
	root, err := m.stateRoot()
	if err != nil {
		return nil, attachSource(err, sourceID)
	}
	target, err := KeyringDir(root, sourceID)
	if err != nil {
		return nil, attachSource(err, sourceID)
	}
	_, _, keyringsBase, err := m.ensureTree(false)
	if err != nil {
		if errors.Is(err, errPathNotFound) {
			return nil, &Error{Kind: ErrKeyringNotFound, Op: op, SourceID: sourceID, Detail: "managed keyring directory does not exist"}
		}
		return nil, attachSource(err, sourceID)
	}
	info, lerr := os.Lstat(target)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return nil, &Error{Kind: ErrKeyringNotFound, Op: op, SourceID: sourceID, Detail: "managed keyring does not exist"}
		}
		return nil, newErrCause(op, ErrIO, "stat managed keyring failed", lerr)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, &Error{Kind: ErrSymlink, Op: op, SourceID: sourceID, Detail: "managed keyring is a symlink"}
	}
	if err := checkExactPrivateDirInfo(target, info); err != nil {
		return nil, attachSource(err, sourceID)
	}

	st, err := newStaging(keyringsBase, "verify-"+sourceID)
	if err != nil {
		return nil, attachSource(err, sourceID)
	}
	defer st.cleanup()
	if _, err := copyManagedKeyring(target, st.home); err != nil {
		return nil, attachSource(err, sourceID)
	}
	fprs, err := m.listKeys(ctx, op, sourceID, st.home, st.tmp)
	if err != nil {
		return nil, attachSource(err, sourceID)
	}
	if err := m.rejectSecretKeys(ctx, op, sourceID, st.home, st.tmp); err != nil {
		return nil, attachSource(err, sourceID)
	}

	set := normalizeKeyMap(fprs)
	if expected != nil {
		expectedSet := normalizeKeyMap(expected)
		for _, fpr := range expected {
			if _, ok := set[fpr]; !ok {
				return nil, &Error{Kind: ErrFingerprintMismatch, Op: op, SourceID: sourceID, Fingerprint: fpr, Detail: "configured fingerprint missing from managed keyring"}
			}
		}
		if requireExact {
			for _, fpr := range sortedKeys(set) {
				if _, ok := expectedSet[fpr]; !ok {
					return nil, &Error{Kind: ErrFingerprintMismatch, Op: op, SourceID: sourceID, Fingerprint: fpr, Detail: "managed keyring contains unlisted primary key"}
				}
			}
		}
	}
	return &VerifyResult{
		SourceID:     sourceID,
		KeyringDir:   target,
		Fingerprints: sortedKeys(set),
	}, nil
}

// Verify validates an existing managed keyring without importing key material.
// Every configured fingerprint must resolve to a valid primary key and the
// managed keyring must not contain unlisted primary keys.
func (m *Manager) Verify(ctx context.Context, sourceID string, fingerprints []string) (*VerifyResult, error) {
	if err := ValidateSourceID(sourceID); err != nil {
		return nil, attachSource(err, sourceID)
	}
	expected, err := NormalizeFingerprints(fingerprints)
	if err != nil {
		return nil, attachSource(err, sourceID)
	}
	if m == nil {
		return nil, newErr("verify keyring", ErrInvalidArgument, "nil manager")
	}
	if m.Runner == nil {
		return nil, &Error{Kind: ErrNoRunner, Op: "verify keyring", SourceID: sourceID}
	}
	return m.inspectExisting(ctx, "verify keyring", sourceID, expected, true)
}

// Fingerprints lists the validated primary key fingerprints in an existing
// managed keyring, sorted ascending. It does not modify the keyring.
func (m *Manager) Fingerprints(ctx context.Context, sourceID string) ([]string, error) {
	if err := ValidateSourceID(sourceID); err != nil {
		return nil, attachSource(err, sourceID)
	}
	if m == nil {
		return nil, newErr("list keyring fingerprints", ErrInvalidArgument, "nil manager")
	}
	if m.Runner == nil {
		return nil, &Error{Kind: ErrNoRunner, Op: "list keyring fingerprints", SourceID: sourceID}
	}
	res, err := m.inspectExisting(ctx, "list keyring fingerprints", sourceID, nil, false)
	if err != nil {
		return nil, err
	}
	return res.Fingerprints, nil
}
