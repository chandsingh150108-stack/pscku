// Package sigverify implements detached OpenPGP verification for external
// manifest bytes and deterministic rollback/equivocation tracking for accepted
// source revisions.
//
// Verification is deliberately strict and fail-closed. The production verifier
// invokes the fixed absolute /usr/bin/gpg binary with a sanitized environment,
// an explicit private managed keyring, and --status-fd machine parsing. Only a
// cryptographically valid detached signature over the exact raw manifest bytes
// made by a key whose full primary fingerprint is in the configured allowlist
// is accepted. Missing, unknown, expired, revoked, disabled, weak-algorithm,
// tampered, or non-detached signatures are rejected.
//
// The revision helpers contain no network code. They operate on an injectable
// per-source RevisionStore and deterministically reject lower revisions and
// same-revision/different-digest equivocation while accepting identical
// idempotent bytes.
package sigverify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	// GPGPath is the fixed absolute GnuPG executable used for verification.
	// It is never resolved through PATH or caller configuration.
	GPGPath = "/usr/bin/gpg"

	// StatusFD is the child file descriptor reserved for --status-fd output.
	StatusFD = 3

	// ManagedKeyringFile is the default keyring file name inside the private
	// per-source managed keyring directory.
	ManagedKeyringFile = "pubring.kbx"

	// DefaultMaxManifestBytes is the default bounded manifest size (4 MiB).
	DefaultMaxManifestBytes = 4 << 20
	// DefaultMaxSignatureBytes is the default bounded detached signature size
	// (64 KiB), matching the default registry limit.
	DefaultMaxSignatureBytes = 64 << 10
	// DefaultMaxStatusBytes bounds the captured --status-fd output.
	DefaultMaxStatusBytes = 256 << 10
	// DefaultMaxDiagnosticBytes bounds captured stdout/stderr from gpg.
	DefaultMaxDiagnosticBytes = 64 << 10
	// MaxStatusLineBytes bounds a single --status-fd line.
	MaxStatusLineBytes = 8 << 10
	// MaxSignatures bounds the number of signature records in one status stream.
	MaxSignatures = 16
	// DefaultClockSkewTolerance is the tolerated future skew for signature
	// creation timestamps.
	DefaultClockSkewTolerance = 5 * time.Minute

	// maxUIDBytes bounds the signer user ID copied into a verdict.
	maxUIDBytes = 512
	// maxKeyringBytes bounds the managed public keyring file size inspected by
	// validation.
	maxKeyringBytes = 16 << 20

	// PolicyDetachedManifestV1 identifies the external manifest verification
	// policy recorded in verdicts.
	PolicyDetachedManifestV1 = "external-manifest-detached-openpgp-fingerprint-allowlist"
)

// Sentinel verification errors. Callers classify outcomes with errors.Is.
var (
	ErrUnsigned            = errors.New("sigverify: missing detached signature")
	ErrInvalidSignature    = errors.New("sigverify: invalid signature")
	ErrUnknownKey          = errors.New("sigverify: unknown signing key")
	ErrKeyExpired          = errors.New("sigverify: signing key expired")
	ErrSignatureExpired    = errors.New("sigverify: signature expired")
	ErrKeyRevoked          = errors.New("sigverify: signing key revoked")
	ErrKeyDisabled         = errors.New("sigverify: signing key disabled")
	ErrFingerprintMismatch = errors.New("sigverify: signing key fingerprint is not allowlisted")
	ErrNotDetached         = errors.New("sigverify: signature is not detached")
	ErrUnsupportedAlgo     = errors.New("sigverify: unsupported or weak signature algorithm")
	ErrMalformedStatus     = errors.New("sigverify: malformed gpg status output")
	ErrUnexpectedOutput    = errors.New("sigverify: unexpected gpg output")
	ErrVerifierFailed      = errors.New("sigverify: gpg verifier failed")
	ErrInvalidRequest      = errors.New("sigverify: invalid verification request")
	ErrLimitExceeded       = errors.New("sigverify: input or output limit exceeded")
	ErrKeyringInsecure     = errors.New("sigverify: managed keyring path is not secure")
)

// Sentinel revision-state errors. Callers classify outcomes with errors.Is.
var (
	ErrRevisionRollback       = errors.New("sigverify: manifest revision rollback rejected")
	ErrRevisionEquivocation   = errors.New("sigverify: same-revision manifest equivocation rejected")
	ErrRevisionInvalid        = errors.New("sigverify: invalid revision record or candidate")
	ErrRevisionSourceMismatch = errors.New("sigverify: revision source id mismatch")
	ErrRevisionState          = errors.New("sigverify: revision state failure")
)

var (
	sourceIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	sha256RE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

var reservedSourceIDs = map[string]struct{}{
	"official": {},
	"external": {},
	"aur":      {},
	"local":    {},
}

// ValidateSourceID checks the fixed v1 source identifier grammar and reserved
// names.
func ValidateSourceID(id string) error {
	if !sourceIDRE.MatchString(id) {
		return fmt.Errorf("%w: invalid source id %q", ErrInvalidRequest, id)
	}
	if _, reserved := reservedSourceIDs[id]; reserved {
		return fmt.Errorf("%w: reserved source id %q", ErrInvalidRequest, id)
	}
	return nil
}

// NormalizeFingerprint validates a full 40- or 64-hex-character OpenPGP
// fingerprint and returns its uppercase form. Short key IDs and whitespace are
// rejected.
func NormalizeFingerprint(raw string) (string, error) {
	if len(raw) != 40 && len(raw) != 64 {
		return "", fmt.Errorf("%w: fingerprint must be 40 or 64 hex characters", ErrInvalidRequest)
	}
	if !isHexString(raw) {
		return "", fmt.Errorf("%w: fingerprint must be hexadecimal", ErrInvalidRequest)
	}
	return strings.ToUpper(raw), nil
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			continue
		}
		return false
	}
	return true
}

// DigestSHA256 returns the lowercase hexadecimal SHA-256 digest of data.
func DigestSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateAbsoluteCleanPath(what, p string) error {
	if p == "" {
		return fmt.Errorf("%w: %s path is empty", ErrInvalidRequest, what)
	}
	if len(p) > 4096 {
		return fmt.Errorf("%w: %s path is too long", ErrInvalidRequest, what)
	}
	if hasControl(p) {
		return fmt.Errorf("%w: %s path contains control characters", ErrInvalidRequest, what)
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("%w: %s path must be absolute", ErrInvalidRequest, what)
	}
	if filepath.Clean(p) != p {
		return fmt.Errorf("%w: %s path must be clean", ErrInvalidRequest, what)
	}
	return nil
}

func validateNoSymlinkComponents(path string) error {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return fmt.Errorf("%w: path %q is not absolute", ErrKeyringInsecure, path)
	}
	volume := filepath.VolumeName(clean)
	rest := strings.TrimPrefix(clean, volume)
	parts := strings.Split(strings.TrimPrefix(rest, string(filepath.Separator)), string(filepath.Separator))
	cur := volume + string(filepath.Separator)
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return fmt.Errorf("%w: inspect %q: %v", ErrKeyringInsecure, cur, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: path component %q is a symlink", ErrKeyringInsecure, cur)
		}
	}
	return nil
}

func ownedByEuid(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return int(st.Uid) == os.Geteuid()
}

func validatePrivateDir(path string) error {
	if err := validateNoSymlinkComponents(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("%w: stat directory %q: %v", ErrKeyringInsecure, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: %q is not a directory", ErrKeyringInsecure, path)
	}
	if info.Mode().Perm() != 0o700 {
		return fmt.Errorf("%w: directory %q mode is %04o, want 0700", ErrKeyringInsecure, path, info.Mode().Perm())
	}
	if !ownedByEuid(info) {
		return fmt.Errorf("%w: directory %q is not owned by the invoking user", ErrKeyringInsecure, path)
	}
	return nil
}

// ValidateKeyring validates the managed private per-source keyring directory
// and its keyring file. file may be empty to select
// <root>/ManagedKeyringFile. It returns the resolved keyring file path.
//
// The root directory must be absolute, clean, owned by the effective UID, mode
// 0700, with no symlinked path components. The keyring file must be a regular,
// non-symlinked, effective-UID-owned 0600 file directly inside root.
func ValidateKeyring(root, file string) (string, error) {
	if err := validateAbsoluteCleanPath("keyring root", root); err != nil {
		return "", fmt.Errorf("%w: %w", ErrKeyringInsecure, err)
	}
	if err := validatePrivateDir(root); err != nil {
		return "", err
	}
	if file == "" {
		file = filepath.Join(root, ManagedKeyringFile)
	} else {
		if err := validateAbsoluteCleanPath("keyring file", file); err != nil {
			return "", fmt.Errorf("%w: %w", ErrKeyringInsecure, err)
		}
		if filepath.Dir(file) != root {
			return "", fmt.Errorf("%w: keyring file %q is not directly inside %q", ErrKeyringInsecure, file, root)
		}
	}
	base := filepath.Base(file)
	if base == "" || base == "." || base == ".." || strings.ContainsAny(base, `/\`) {
		return "", fmt.Errorf("%w: invalid keyring file name", ErrKeyringInsecure)
	}
	if err := validateNoSymlinkComponents(file); err != nil {
		return "", err
	}
	info, err := os.Lstat(file)
	if err != nil {
		return "", fmt.Errorf("%w: stat keyring file %q: %v", ErrKeyringInsecure, file, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: keyring file %q is not a regular file", ErrKeyringInsecure, file)
	}
	if info.Mode().Perm() != 0o600 {
		return "", fmt.Errorf("%w: keyring file %q mode is %04o, want 0600", ErrKeyringInsecure, file, info.Mode().Perm())
	}
	if !ownedByEuid(info) {
		return "", fmt.Errorf("%w: keyring file %q is not owned by the invoking user", ErrKeyringInsecure, file)
	}
	if info.Size() > maxKeyringBytes {
		return "", fmt.Errorf("%w: keyring file %q exceeds %d bytes", ErrLimitExceeded, file, maxKeyringBytes)
	}
	return file, nil
}

// VerifyMaterial is passed to a GPGVerifier. Manifest and Signature are the
// exact raw bytes that must be bound to the detached signature.
type VerifyMaterial struct {
	SourceID          string
	Manifest          []byte
	Signature         []byte
	KeyringRoot       string
	KeyringFile       string
	MaxManifestBytes  int
	MaxSignatureBytes int
}

// GPGResult is the bounded raw result of a verifier invocation.
type GPGResult struct {
	ExitCode int
	Status   []byte
	Stdout   []byte
	Stderr   []byte
}

// GPGVerifier verifies detached signature bytes over exact manifest bytes
// against a managed keyring. Production callers use GPGCommandVerifier; tests
// inject fakes returning synthetic status fixtures.
type GPGVerifier interface {
	VerifyDetached(ctx context.Context, material VerifyMaterial) (GPGResult, error)
}

// VerifyRequest binds the exact manifest and signature bytes to the configured
// fingerprint allowlist and managed keyring root.
type VerifyRequest struct {
	SourceID           string
	Manifest           []byte
	Signature          []byte
	Fingerprints       []string
	KeyringRoot        string
	KeyringFile        string
	MaxManifestBytes   int
	MaxSignatureBytes  int
	Now                time.Time
	ClockSkewTolerance time.Duration
}

// VerifiedSigner describes one accepted signature.
type VerifiedSigner struct {
	Fingerprint        string `json:"fingerprint"`
	SigningFingerprint string `json:"signing_fingerprint"`
	UID                string `json:"uid,omitempty"`
}

// Verdict is the bounded result of a successful detached verification.
type Verdict struct {
	Verified           bool             `json:"verified"`
	Policy             string           `json:"policy"`
	SignatureSource    string           `json:"signature_source"`
	SourceID           string           `json:"source_id"`
	Fingerprint        string           `json:"fingerprint"`
	SigningFingerprint string           `json:"signing_fingerprint"`
	UID                string           `json:"uid,omitempty"`
	Signers            []VerifiedSigner `json:"signers"`
	ManifestSHA256     string           `json:"manifest_sha256"`
	ManifestBytes      int              `json:"manifest_bytes"`
	SignatureSHA256    string           `json:"signature_sha256"`
	SignatureBytes     int              `json:"signature_bytes"`
	KeyringRoot        string           `json:"keyring_root"`
}

func normalizeVerifyLimits(req VerifyRequest) (int, int, error) {
	maxManifest := req.MaxManifestBytes
	if maxManifest < 0 {
		return 0, 0, fmt.Errorf("%w: MaxManifestBytes must not be negative", ErrInvalidRequest)
	}
	if maxManifest == 0 {
		maxManifest = DefaultMaxManifestBytes
	}
	if maxManifest > 16<<20 {
		return 0, 0, fmt.Errorf("%w: MaxManifestBytes exceeds hard limit", ErrInvalidRequest)
	}
	maxSig := req.MaxSignatureBytes
	if maxSig < 0 {
		return 0, 0, fmt.Errorf("%w: MaxSignatureBytes must not be negative", ErrInvalidRequest)
	}
	if maxSig == 0 {
		maxSig = DefaultMaxSignatureBytes
	}
	if maxSig > 1<<20 {
		return 0, 0, fmt.Errorf("%w: MaxSignatureBytes exceeds hard limit", ErrInvalidRequest)
	}
	return maxManifest, maxSig, nil
}

func normalizeAllowlist(fps []string) (map[string]struct{}, error) {
	if len(fps) == 0 {
		return nil, fmt.Errorf("%w: at least one full fingerprint is required", ErrInvalidRequest)
	}
	if len(fps) > 32 {
		return nil, fmt.Errorf("%w: too many fingerprints", ErrInvalidRequest)
	}
	allow := make(map[string]struct{}, len(fps))
	for i, raw := range fps {
		fpr, err := NormalizeFingerprint(raw)
		if err != nil {
			return nil, fmt.Errorf("fingerprint %d: %w", i, err)
		}
		allow[fpr] = struct{}{}
	}
	return allow, nil
}

// VerifyDetached verifies the detached signature over the exact manifest
// bytes against the configured fingerprint allowlist and managed keyring root.
// It fails closed on any missing, malformed, mismatched, expired, revoked,
// disabled, unknown-key, weak-algorithm, or non-detached condition.
func VerifyDetached(ctx context.Context, verifier GPGVerifier, req VerifyRequest) (Verdict, error) {
	if ctx == nil {
		return Verdict{}, fmt.Errorf("%w: nil context", ErrInvalidRequest)
	}
	if verifier == nil {
		return Verdict{}, fmt.Errorf("%w: nil verifier", ErrInvalidRequest)
	}
	if err := ValidateSourceID(req.SourceID); err != nil {
		return Verdict{}, err
	}
	allow, err := normalizeAllowlist(req.Fingerprints)
	if err != nil {
		return Verdict{}, err
	}
	maxManifest, maxSig, err := normalizeVerifyLimits(req)
	if err != nil {
		return Verdict{}, err
	}
	if len(req.Signature) == 0 {
		return Verdict{}, fmt.Errorf("%w: detached signature bytes are empty", ErrUnsigned)
	}
	if len(req.Manifest) > maxManifest {
		return Verdict{}, fmt.Errorf("%w: manifest size %d exceeds limit %d", ErrLimitExceeded, len(req.Manifest), maxManifest)
	}
	if len(req.Signature) > maxSig {
		return Verdict{}, fmt.Errorf("%w: signature size %d exceeds limit %d", ErrLimitExceeded, len(req.Signature), maxSig)
	}

	keyringFile, err := ValidateKeyring(req.KeyringRoot, req.KeyringFile)
	if err != nil {
		return Verdict{}, err
	}
	if err := ctx.Err(); err != nil {
		return Verdict{}, fmt.Errorf("%w: %w", ErrVerifierFailed, err)
	}

	now := req.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	tolerance := req.ClockSkewTolerance
	if tolerance < 0 {
		return Verdict{}, fmt.Errorf("%w: negative clock skew tolerance", ErrInvalidRequest)
	}
	if tolerance == 0 {
		tolerance = DefaultClockSkewTolerance
	}

	manifestDigest := DigestSHA256(req.Manifest)
	sigDigest := DigestSHA256(req.Signature)

	material := VerifyMaterial{
		SourceID:          req.SourceID,
		Manifest:          req.Manifest,
		Signature:         req.Signature,
		KeyringRoot:       req.KeyringRoot,
		KeyringFile:       keyringFile,
		MaxManifestBytes:  maxManifest,
		MaxSignatureBytes: maxSig,
	}
	result, err := verifier.VerifyDetached(ctx, material)
	if err != nil {
		return Verdict{}, fmt.Errorf("%w: %w", ErrVerifierFailed, err)
	}

	if len(result.Status) > DefaultMaxStatusBytes ||
		len(result.Stdout) > DefaultMaxDiagnosticBytes ||
		len(result.Stderr) > DefaultMaxDiagnosticBytes {
		return Verdict{}, fmt.Errorf("%w: verifier output exceeds bounds", ErrLimitExceeded)
	}
	if len(result.Stdout) != 0 {
		return Verdict{}, fmt.Errorf("%w: verifier produced stdout", ErrUnexpectedOutput)
	}

	parsed, err := ParseStatus(result.Status)
	if err != nil {
		return Verdict{}, err
	}
	if len(parsed.Failures) > 0 {
		return Verdict{}, parsed.Failures[0]
	}
	if result.ExitCode != 0 {
		return Verdict{}, fmt.Errorf("%w: gpg exited with status %d", ErrVerifierFailed, result.ExitCode)
	}
	if len(parsed.Signatures) == 0 {
		return Verdict{}, fmt.Errorf("%w: no valid detached signature record", ErrMalformedStatus)
	}

	verdict := Verdict{
		Verified:        true,
		Policy:          PolicyDetachedManifestV1,
		SignatureSource: "detached",
		SourceID:        req.SourceID,
		ManifestSHA256:  manifestDigest,
		ManifestBytes:   len(req.Manifest),
		SignatureSHA256: sigDigest,
		SignatureBytes:  len(req.Signature),
		KeyringRoot:     req.KeyringRoot,
		Signers:         make([]VerifiedSigner, 0, len(parsed.Signatures)),
	}

	for _, sig := range parsed.Signatures {
		primary := sig.PrimaryFingerprint
		if primary == "" {
			primary = sig.SigningFingerprint
		}
		if _, ok := allow[primary]; !ok {
			return Verdict{}, fmt.Errorf("%w: signer %s", ErrFingerprintMismatch, primary)
		}
		if sig.SigTimestamp > 0 {
			created := time.Unix(sig.SigTimestamp, 0).UTC()
			if created.After(now.Add(tolerance)) {
				return Verdict{}, fmt.Errorf("%w: signature creation time is in the future", ErrInvalidSignature)
			}
		}
		if sig.SigExpire > 0 {
			expires := time.Unix(sig.SigExpire, 0).UTC()
			if !now.Before(expires) {
				return Verdict{}, fmt.Errorf("%w: signature expired at %s", ErrSignatureExpired, expires.Format(time.RFC3339))
			}
		}
		signer := VerifiedSigner{
			Fingerprint:        primary,
			SigningFingerprint: sig.SigningFingerprint,
			UID:                sig.UID,
		}
		verdict.Signers = append(verdict.Signers, signer)
		if verdict.Fingerprint == "" {
			verdict.Fingerprint = signer.Fingerprint
			verdict.SigningFingerprint = signer.SigningFingerprint
			verdict.UID = signer.UID
		}
	}

	return verdict, nil
}

// ParsedSignature is one complete, cryptographically valid signature record
// from gpg --status-fd output.
type ParsedSignature struct {
	KeyID              string
	UID                string
	SigningFingerprint string
	PrimaryFingerprint string
	SigTimestamp       int64
	SigExpire          int64
	PubkeyAlgo         int
	HashAlgo           int
}

// ParsedStatus is the strict machine-readable result of --status-fd output.
// Failures are ordered; non-empty Failures always rejects the verification.
type ParsedStatus struct {
	Signatures []ParsedSignature
	Failures   []error
}

type statusGroup struct {
	seen       bool
	hasFailure bool
	good       bool
	valid      bool
	keyID      string
	uid        string
	signingFpr string
	primaryFpr string
	sigTime    int64
	sigExpire  int64
	pubkeyAlgo int
	hashAlgo   int
}

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrMalformedStatus}, args...)...)
}

func (g *statusGroup) recordFailure() {
	g.hasFailure = true
}

func normalizeStatusFingerprint(raw string) (string, error) {
	if len(raw) != 40 && len(raw) != 64 || !isHexString(raw) {
		return "", malformed("invalid fingerprint %q", raw)
	}
	return strings.ToUpper(raw), nil
}

func parseStatusKeyID(raw string) (string, error) {
	if len(raw) != 8 && len(raw) != 16 && len(raw) != 40 && len(raw) != 64 || !isHexString(raw) {
		return "", malformed("invalid key id %q", raw)
	}
	return strings.ToUpper(raw), nil
}

func parseStatusUID(rest string) (string, error) {
	uid := strings.TrimSpace(rest)
	if len(uid) > maxUIDBytes {
		return "", fmt.Errorf("%w: signer UID exceeds %d bytes", ErrLimitExceeded, maxUIDBytes)
	}
	if !utf8.ValidString(uid) || hasControl(uid) {
		return "", malformed("invalid signer UID")
	}
	return uid, nil
}

func splitKeyIDAndUID(args string) (keyID, uid string, err error) {
	line := strings.TrimSpace(args)
	if line == "" {
		return "", "", malformed("missing key id")
	}
	idx := strings.IndexAny(line, " \t")
	if idx < 0 {
		keyID = line
		uid = ""
	} else {
		keyID = line[:idx]
		uid = line[idx+1:]
	}
	keyID, err = parseStatusKeyID(keyID)
	if err != nil {
		return "", "", err
	}
	uid, err = parseStatusUID(uid)
	if err != nil {
		return "", "", err
	}
	return keyID, uid, nil
}

func parseIntField(name, raw string, bits int) (int64, error) {
	if raw == "" {
		return 0, malformed("empty %s", name)
	}
	v, err := strconv.ParseInt(raw, 10, bits)
	if err != nil || v < 0 {
		return 0, malformed("invalid %s %q", name, raw)
	}
	return v, nil
}

func parseHexField(name, raw string) (int64, error) {
	if raw == "" {
		return 0, malformed("empty %s", name)
	}
	v, err := strconv.ParseUint(raw, 16, 32)
	if err != nil {
		return 0, malformed("invalid %s %q", name, raw)
	}
	return int64(v), nil
}

func isWeakHashAlgo(algo int) bool {
	// 1=MD5, 2=SHA1, 3=RIPEMD160. Stronger GnuPG digest IDs start at 8
	// (SHA256, SHA384, SHA512, SHA224, SHA3*).
	return algo == 1 || algo == 2 || algo == 3
}

// ParseStatus strictly parses gpg --status-fd output. Unknown or malformed
// status lines are rejected. Security-relevant failure statuses are collected
// as typed errors in ParsedStatus.Failures. All returned signature records are
// retained and must each be accepted by policy.
func ParseStatus(data []byte) (*ParsedStatus, error) {
	if len(data) > DefaultMaxStatusBytes {
		return nil, fmt.Errorf("%w: status output exceeds %d bytes", ErrLimitExceeded, DefaultMaxStatusBytes)
	}
	if !utf8.Valid(data) {
		return nil, malformed("status output is not valid UTF-8")
	}
	res := &ParsedStatus{}
	if len(data) == 0 {
		return res, nil
	}

	lines := bytes.Split(data, []byte{'\n'})
	var cur *statusGroup
	ensureGroup := func() *statusGroup {
		if cur == nil {
			cur = &statusGroup{}
		}
		cur.seen = true
		return cur
	}
	finalize := func() error {
		if cur == nil {
			return nil
		}
		g := cur
		cur = nil
		if !g.seen {
			if g.hasFailure {
				return nil
			}
			return malformed("empty signature record")
		}
		if g.hasFailure {
			return nil
		}
		if !g.good || !g.valid {
			return malformed("incomplete signature record (need GOODSIG and VALIDSIG)")
		}
		if len(res.Signatures) >= MaxSignatures {
			return fmt.Errorf("%w: too many signatures in status output", ErrLimitExceeded)
		}
		res.Signatures = append(res.Signatures, ParsedSignature{
			KeyID:              g.keyID,
			UID:                g.uid,
			SigningFingerprint: g.signingFpr,
			PrimaryFingerprint: g.primaryFpr,
			SigTimestamp:       g.sigTime,
			SigExpire:          g.sigExpire,
			PubkeyAlgo:         g.pubkeyAlgo,
			HashAlgo:           g.hashAlgo,
		})
		return nil
	}

	for i, rawLine := range lines {
		if i == len(lines)-1 && len(rawLine) == 0 {
			continue
		}
		if len(rawLine) == 0 {
			return nil, malformed("blank status line")
		}
		if len(rawLine) > MaxStatusLineBytes {
			return nil, fmt.Errorf("%w: status line exceeds %d bytes", ErrLimitExceeded, MaxStatusLineBytes)
		}
		line := string(rawLine)
		if strings.HasSuffix(line, "\r") {
			line = strings.TrimSuffix(line, "\r")
		}
		if hasControl(line) {
			return nil, malformed("control character in status line")
		}
		if !strings.HasPrefix(line, "[GNUPG:] ") {
			return nil, malformed("status line missing [GNUPG:] prefix")
		}
		rest := strings.TrimPrefix(line, "[GNUPG:] ")
		keyword, args := rest, ""
		if idx := strings.IndexAny(rest, " \t"); idx >= 0 {
			keyword = rest[:idx]
			args = strings.TrimLeft(rest[idx+1:], " \t")
		}
		if keyword == "" {
			return nil, malformed("missing status keyword")
		}

		switch keyword {
		case "NEWSIG":
			if args != "" {
				return nil, malformed("NEWSIG takes no arguments")
			}
			if err := finalize(); err != nil {
				return nil, err
			}
			cur = &statusGroup{}
		case "GOODSIG":
			g := ensureGroup()
			if g.good {
				return nil, malformed("duplicate GOODSIG in signature record")
			}
			keyID, uid, err := splitKeyIDAndUID(args)
			if err != nil {
				return nil, err
			}
			g.keyID = keyID
			g.uid = uid
			g.good = true
		case "BADSIG":
			g := ensureGroup()
			keyID, _, err := splitKeyIDAndUID(args)
			if err != nil {
				return nil, err
			}
			g.recordFailure()
			res.Failures = append(res.Failures, fmt.Errorf("%w: BADSIG from key %s", ErrInvalidSignature, keyID))
		case "EXPSIG":
			g := ensureGroup()
			keyID, _, err := splitKeyIDAndUID(args)
			if err != nil {
				return nil, err
			}
			g.recordFailure()
			res.Failures = append(res.Failures, fmt.Errorf("%w: EXPSIG from key %s", ErrSignatureExpired, keyID))
		case "EXPKEYSIG":
			g := ensureGroup()
			keyID, _, err := splitKeyIDAndUID(args)
			if err != nil {
				return nil, err
			}
			g.recordFailure()
			res.Failures = append(res.Failures, fmt.Errorf("%w: EXPKEYSIG from key %s", ErrKeyExpired, keyID))
		case "REVKEYSIG":
			g := ensureGroup()
			keyID, _, err := splitKeyIDAndUID(args)
			if err != nil {
				return nil, err
			}
			g.recordFailure()
			res.Failures = append(res.Failures, fmt.Errorf("%w: REVKEYSIG from key %s", ErrKeyRevoked, keyID))
		case "ERRSIG":
			g := ensureGroup()
			parts := strings.Fields(args)
			if len(parts) != 6 && len(parts) != 7 {
				return nil, malformed("ERRSIG requires 6 or 7 fields")
			}
			if parts[0] != "?" {
				if _, err := parseStatusKeyID(parts[0]); err != nil {
					return nil, err
				}
			}
			if _, err := parseIntField("ERRSIG pkalgo", parts[1], 32); err != nil {
				return nil, err
			}
			if _, err := parseIntField("ERRSIG hashalgo", parts[2], 32); err != nil {
				return nil, err
			}
			if _, err := parseHexField("ERRSIG sigclass", parts[3]); err != nil {
				return nil, err
			}
			if _, err := parseIntField("ERRSIG timestamp", parts[4], 64); err != nil {
				return nil, err
			}
			rc, err := parseIntField("ERRSIG rc", parts[5], 32)
			if err != nil {
				return nil, err
			}
			if len(parts) == 7 && parts[6] != "-" {
				if _, err := normalizeStatusFingerprint(parts[6]); err != nil {
					return nil, err
				}
			}
			g.recordFailure()
			switch rc {
			case 9:
				res.Failures = append(res.Failures, fmt.Errorf("%w: ERRSIG rc=9 for key %s", ErrUnknownKey, parts[0]))
			case 153:
				res.Failures = append(res.Failures, fmt.Errorf("%w: ERRSIG rc=153 for key %s", ErrKeyExpired, parts[0]))
			case 154:
				res.Failures = append(res.Failures, fmt.Errorf("%w: ERRSIG rc=154 for key %s", ErrSignatureExpired, parts[0]))
			case 252:
				res.Failures = append(res.Failures, fmt.Errorf("%w: ERRSIG rc=252 for key %s", ErrKeyDisabled, parts[0]))
			default:
				res.Failures = append(res.Failures, fmt.Errorf("%w: ERRSIG rc=%d for key %s", ErrInvalidSignature, rc, parts[0]))
			}
		case "NO_PUBKEY":
			g := ensureGroup()
			keyID, err := parseStatusKeyID(args)
			if err != nil {
				return nil, err
			}
			g.recordFailure()
			res.Failures = append(res.Failures, fmt.Errorf("%w: NO_PUBKEY %s", ErrUnknownKey, keyID))
		case "VALIDSIG":
			g := ensureGroup()
			if g.valid {
				return nil, malformed("duplicate VALIDSIG in signature record")
			}
			parts := strings.Fields(args)
			if len(parts) != 9 && len(parts) != 10 {
				return nil, malformed("VALIDSIG requires 9 or 10 fields")
			}
			fpr, err := normalizeStatusFingerprint(parts[0])
			if err != nil {
				return nil, err
			}
			if parts[1] == "" || hasControl(parts[1]) || len(parts[1]) > 64 {
				return nil, malformed("invalid VALIDSIG date")
			}
			sigTime, err := parseIntField("VALIDSIG timestamp", parts[2], 64)
			if err != nil {
				return nil, err
			}
			sigExpire, err := parseIntField("VALIDSIG expire", parts[3], 64)
			if err != nil {
				return nil, err
			}
			sigVersion, err := parseIntField("VALIDSIG version", parts[4], 32)
			if err != nil {
				return nil, err
			}
			if sigVersion == 0 {
				return nil, malformed("invalid VALIDSIG version")
			}
			if _, err := parseIntField("VALIDSIG reserved", parts[5], 32); err != nil {
				return nil, err
			}
			pkAlgo, err := parseIntField("VALIDSIG pubkey algo", parts[6], 32)
			if err != nil {
				return nil, err
			}
			hashAlgo, err := parseIntField("VALIDSIG hash algo", parts[7], 32)
			if err != nil {
				return nil, err
			}
			if _, err := parseHexField("VALIDSIG sig class", parts[8]); err != nil {
				return nil, err
			}
			primary := fpr
			if len(parts) == 10 {
				primary, err = normalizeStatusFingerprint(parts[9])
				if err != nil {
					return nil, err
				}
			}
			g.valid = true
			g.signingFpr = fpr
			g.primaryFpr = primary
			g.sigTime = sigTime
			g.sigExpire = sigExpire
			g.pubkeyAlgo = int(pkAlgo)
			g.hashAlgo = int(hashAlgo)
			if hashAlgo == 0 || pkAlgo == 0 || isWeakHashAlgo(g.hashAlgo) {
				g.recordFailure()
				res.Failures = append(res.Failures, fmt.Errorf("%w: pubkey=%d hash=%d", ErrUnsupportedAlgo, pkAlgo, hashAlgo))
			}
		case "KEYEXPIRED":
			if _, err := parseIntField("KEYEXPIRED timestamp", args, 64); err != nil {
				return nil, err
			}
			if cur != nil {
				cur.recordFailure()
			}
			res.Failures = append(res.Failures, fmt.Errorf("%w: KEYEXPIRED", ErrKeyExpired))
		case "SIGEXPIRED":
			if _, err := parseIntField("SIGEXPIRED timestamp", args, 64); err != nil {
				return nil, err
			}
			if cur != nil {
				cur.recordFailure()
			}
			res.Failures = append(res.Failures, fmt.Errorf("%w: SIGEXPIRED", ErrSignatureExpired))
		case "KEYREVOKED":
			if cur != nil {
				cur.recordFailure()
			}
			res.Failures = append(res.Failures, fmt.Errorf("%w: KEYREVOKED", ErrKeyRevoked))
		case "KEY_DISABLED":
			if cur != nil {
				cur.recordFailure()
			}
			res.Failures = append(res.Failures, fmt.Errorf("%w: KEY_DISABLED", ErrKeyDisabled))
		case "NODATA":
			if cur != nil {
				cur.recordFailure()
			}
			res.Failures = append(res.Failures, fmt.Errorf("%w: gpg reported NODATA", ErrUnsigned))
		case "UNEXPECTED":
			if cur != nil {
				cur.recordFailure()
			}
			res.Failures = append(res.Failures, fmt.Errorf("%w: gpg reported UNEXPECTED", ErrUnexpectedOutput))
		case "PLAINTEXT":
			return nil, fmt.Errorf("%w: gpg reported inline/cleartext PLAINTEXT data", ErrNotDetached)
		case "FAILURE":
			parts := strings.Fields(args)
			if len(parts) < 2 {
				return nil, malformed("FAILURE requires location and code")
			}
			if cur != nil {
				cur.recordFailure()
			}
			res.Failures = append(res.Failures, fmt.Errorf("%w: FAILURE %s/%s", ErrVerifierFailed, parts[0], parts[1]))
		case "WARNING":
			parts := strings.Fields(args)
			if len(parts) < 1 {
				return nil, malformed("WARNING requires code")
			}
			if cur != nil {
				cur.recordFailure()
			}
			res.Failures = append(res.Failures, fmt.Errorf("%w: gpg WARNING %s", ErrVerifierFailed, parts[0]))
		case "ERROR":
			if cur != nil {
				cur.recordFailure()
			}
			res.Failures = append(res.Failures, fmt.Errorf("%w: gpg ERROR", ErrVerifierFailed))
		case "SIG_ID", "PUBKEY_ALGO", "HASH_ALGO", "TRUST_UNDEFINED", "TRUST_NEVER",
			"TRUST_MARGINAL", "TRUST_FULLY", "TRUST_ULTIMATE", "KEY_CONSIDERED",
			"NOTATION_NAME", "NOTATION_DATA", "POLICY_URL", "SIG_SUBPACKET", "UID_HINT":
			_ = ensureGroup()
			if args == "" && (keyword == "SIG_ID" || keyword == "PUBKEY_ALGO" || keyword == "HASH_ALGO" || keyword == "KEY_CONSIDERED") {
				return nil, malformed("%s requires arguments", keyword)
			}
			if keyword == "PUBKEY_ALGO" || keyword == "HASH_ALGO" {
				if _, err := parseIntField(keyword, strings.Fields(args)[0], 32); err != nil {
					return nil, err
				}
			}
			if keyword == "KEY_CONSIDERED" {
				parts := strings.Fields(args)
				if len(parts) < 2 {
					return nil, malformed("KEY_CONSIDERED requires fingerprint and flags")
				}
				if _, err := normalizeStatusFingerprint(parts[0]); err != nil {
					return nil, err
				}
			}
		case "ATTRIBUTE":
			return nil, malformed("unexpected ATTRIBUTE status")
		default:
			return nil, malformed("unknown status keyword %q", keyword)
		}
	}

	if err := finalize(); err != nil {
		return nil, err
	}
	return res, nil
}

// InvocationRequest contains validated absolute paths used to build the fixed
// /usr/bin/gpg detached-verification invocation.
type InvocationRequest struct {
	Homedir       string
	KeyringFile   string
	SignaturePath string
	ManifestPath  string
}

// Invocation is one fully specified gpg process invocation. Path is always the
// fixed GPGPath, Env is a complete sanitized allowlist (never inherited), and
// StatusFD is the child descriptor receiving --status-fd output.
type Invocation struct {
	Path     string
	Args     []string
	Env      []string
	Dir      string
	StatusFD int
}

// BuildInvocation builds the fixed, shell-free /usr/bin/gpg verification
// invocation. All option values and file operands are explicit absolute paths;
// inherited environment variables are never consulted or forwarded.
func BuildInvocation(req InvocationRequest) (Invocation, error) {
	if err := validateAbsoluteCleanPath("homedir", req.Homedir); err != nil {
		return Invocation{}, err
	}
	if err := validateAbsoluteCleanPath("keyring file", req.KeyringFile); err != nil {
		return Invocation{}, err
	}
	if err := validateAbsoluteCleanPath("signature", req.SignaturePath); err != nil {
		return Invocation{}, err
	}
	if err := validateAbsoluteCleanPath("manifest", req.ManifestPath); err != nil {
		return Invocation{}, err
	}
	if filepath.Dir(req.KeyringFile) != req.Homedir {
		return Invocation{}, fmt.Errorf("%w: keyring file must be inside managed homedir", ErrInvalidRequest)
	}
	if req.SignaturePath == req.ManifestPath || req.SignaturePath == req.KeyringFile || req.ManifestPath == req.KeyringFile {
		return Invocation{}, fmt.Errorf("%w: invocation paths must be distinct", ErrInvalidRequest)
	}

	args := []string{
		"--no-options",
		"--homedir", req.Homedir,
		"--no-default-keyring",
		"--keyring", req.KeyringFile,
		"--batch",
		"--no-tty",
		"--no-autostart",
		"--no-auto-check-trustdb",
		"--no-auto-key-retrieve",
		"--disable-dirmngr",
		"--quiet",
		"--status-fd=" + strconv.Itoa(StatusFD),
		"--verify",
		"--",
		req.SignaturePath,
		req.ManifestPath,
	}
	env := []string{
		"HOME=" + req.Homedir,
		"GNUPGHOME=" + req.Homedir,
		"LC_ALL=C",
		"LANG=C",
		"PATH=/usr/bin:/bin",
		"TZ=UTC",
	}
	return Invocation{
		Path:     GPGPath,
		Args:     args,
		Env:      env,
		Dir:      req.Homedir,
		StatusFD: StatusFD,
	}, nil
}

// ProcessResult is the bounded result of executing an Invocation.
type ProcessResult struct {
	ExitCode int
	Status   []byte
	Stdout   []byte
	Stderr   []byte
}

// ProcessRunner executes a fixed Invocation. Production uses os/exec directly;
// tests inject a fake runner to avoid invoking real gpg.
type ProcessRunner interface {
	Run(ctx context.Context, inv Invocation) (ProcessResult, error)
}

// GPGCommandVerifier is the fixed /usr/bin/gpg implementation of GPGVerifier.
// Runner is injectable for tests; nil selects the default os/exec runner.
type GPGCommandVerifier struct {
	Runner ProcessRunner
}

// NewGPGVerifier returns a verifier backed by the fixed /usr/bin/gpg binary.
func NewGPGVerifier() *GPGCommandVerifier {
	return &GPGCommandVerifier{}
}

// VerifyDetached writes the exact manifest and signature bytes into a fresh
// private temporary directory, builds the fixed gpg invocation, and executes
// it. The managed keyring directory is passed as the private GPG homedir.
func (v *GPGCommandVerifier) VerifyDetached(ctx context.Context, material VerifyMaterial) (GPGResult, error) {
	if ctx == nil {
		return GPGResult{}, fmt.Errorf("%w: nil context", ErrInvalidRequest)
	}
	if v == nil {
		return GPGResult{}, fmt.Errorf("%w: nil verifier", ErrInvalidRequest)
	}
	if len(material.Signature) == 0 {
		return GPGResult{}, fmt.Errorf("%w: detached signature bytes are empty", ErrUnsigned)
	}
	maxManifest := material.MaxManifestBytes
	if maxManifest <= 0 {
		maxManifest = DefaultMaxManifestBytes
	}
	maxSig := material.MaxSignatureBytes
	if maxSig <= 0 {
		maxSig = DefaultMaxSignatureBytes
	}
	if len(material.Manifest) > maxManifest {
		return GPGResult{}, fmt.Errorf("%w: manifest exceeds %d bytes", ErrLimitExceeded, maxManifest)
	}
	if len(material.Signature) > maxSig {
		return GPGResult{}, fmt.Errorf("%w: signature exceeds %d bytes", ErrLimitExceeded, maxSig)
	}
	keyringFile, err := ValidateKeyring(material.KeyringRoot, material.KeyringFile)
	if err != nil {
		return GPGResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return GPGResult{}, fmt.Errorf("%w: %w", ErrVerifierFailed, err)
	}

	tmpDir, err := os.MkdirTemp("", "pscku-sigverify-")
	if err != nil {
		return GPGResult{}, fmt.Errorf("%w: create private temp dir: %w", ErrVerifierFailed, err)
	}
	defer os.RemoveAll(tmpDir)
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		return GPGResult{}, fmt.Errorf("%w: secure temp dir: %w", ErrVerifierFailed, err)
	}

	manifestPath := filepath.Join(tmpDir, "manifest.json")
	signaturePath := filepath.Join(tmpDir, "manifest.json.sig")
	if err := writeExactFile(manifestPath, material.Manifest); err != nil {
		return GPGResult{}, fmt.Errorf("%w: write manifest bytes: %w", ErrVerifierFailed, err)
	}
	if err := writeExactFile(signaturePath, material.Signature); err != nil {
		return GPGResult{}, fmt.Errorf("%w: write signature bytes: %w", ErrVerifierFailed, err)
	}

	inv, err := BuildInvocation(InvocationRequest{
		Homedir:       material.KeyringRoot,
		KeyringFile:   keyringFile,
		SignaturePath: signaturePath,
		ManifestPath:  manifestPath,
	})
	if err != nil {
		return GPGResult{}, err
	}

	runner := v.Runner
	if runner == nil {
		runner = execRunner{}
	}
	result, err := runner.Run(ctx, inv)
	if err != nil {
		return GPGResult{}, err
	}
	return GPGResult(result), nil
}

func writeExactFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	written := 0
	for written < len(data) {
		n, werr := f.Write(data[written:])
		written += n
		if werr != nil {
			f.Close()
			return werr
		}
		if n == 0 {
			f.Close()
			return io.ErrShortWrite
		}
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err != nil {
		return err
	} else if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return errors.New("written verification file is not a regular 0600 file")
	}
	return nil
}

type cappedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		b.limit = DefaultMaxDiagnosticBytes
	}
	remaining := b.limit - b.buf.Len()
	if remaining <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		b.buf.Write(p[:remaining])
		b.truncated = true
		return len(p), nil
	}
	b.buf.Write(p)
	return len(p), nil
}

func (b *cappedBuffer) Bytes() []byte {
	return append([]byte(nil), b.buf.Bytes()...)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, inv Invocation) (ProcessResult, error) {
	if ctx == nil {
		return ProcessResult{}, fmt.Errorf("%w: nil context", ErrInvalidRequest)
	}
	if inv.Path != GPGPath {
		return ProcessResult{}, fmt.Errorf("%w: verifier path %q is not fixed %q", ErrInvalidRequest, inv.Path, GPGPath)
	}
	if inv.StatusFD != StatusFD {
		return ProcessResult{}, fmt.Errorf("%w: status fd must be %d", ErrInvalidRequest, StatusFD)
	}
	if len(inv.Env) == 0 {
		return ProcessResult{}, fmt.Errorf("%w: empty child environment", ErrInvalidRequest)
	}

	statusR, statusW, err := os.Pipe()
	if err != nil {
		return ProcessResult{}, fmt.Errorf("sigverify: create status pipe: %w", err)
	}

	cmd := exec.CommandContext(ctx, inv.Path, inv.Args...)
	cmd.Env = append([]string(nil), inv.Env...)
	cmd.Dir = inv.Dir
	stdout := &cappedBuffer{limit: DefaultMaxDiagnosticBytes}
	stderr := &cappedBuffer{limit: DefaultMaxDiagnosticBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.ExtraFiles = []*os.File{statusW}
	cmd.WaitDelay = 2 * time.Second

	if err := cmd.Start(); err != nil {
		statusR.Close()
		statusW.Close()
		return ProcessResult{}, fmt.Errorf("sigverify: start fixed gpg: %w", err)
	}
	_ = statusW.Close()

	type statusRead struct {
		data      []byte
		truncated bool
		err       error
	}
	statusCh := make(chan statusRead, 1)
	go func() {
		var buf bytes.Buffer
		truncated := false
		chunk := make([]byte, 32<<10)
		for {
			n, rerr := statusR.Read(chunk)
			if n > 0 {
				if buf.Len()+n > DefaultMaxStatusBytes {
					if remain := DefaultMaxStatusBytes - buf.Len(); remain > 0 {
						buf.Write(chunk[:remain])
					}
					truncated = true
				} else {
					buf.Write(chunk[:n])
				}
			}
			if rerr == io.EOF {
				statusCh <- statusRead{data: append([]byte(nil), buf.Bytes()...), truncated: truncated}
				return
			}
			if rerr != nil {
				statusCh <- statusRead{data: append([]byte(nil), buf.Bytes()...), truncated: truncated, err: rerr}
				return
			}
		}
	}()

	waitErr := cmd.Wait()
	var sr statusRead
	select {
	case sr = <-statusCh:
	case <-time.After(2 * time.Second):
		_ = statusR.Close()
		<-statusCh
		return ProcessResult{}, fmt.Errorf("%w: status pipe did not close", ErrVerifierFailed)
	}
	_ = statusR.Close()

	if sr.err != nil {
		return ProcessResult{}, fmt.Errorf("sigverify: read status pipe: %w", sr.err)
	}
	if sr.truncated || stdout.truncated || stderr.truncated {
		return ProcessResult{}, fmt.Errorf("%w: verifier output exceeded bounds", ErrLimitExceeded)
	}

	exitCode := 0
	if waitErr != nil {
		if ctx.Err() != nil {
			return ProcessResult{}, fmt.Errorf("%w: %w", ErrVerifierFailed, ctx.Err())
		}
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return ProcessResult{}, fmt.Errorf("sigverify: wait fixed gpg: %w", waitErr)
		}
	}
	return ProcessResult{
		ExitCode: exitCode,
		Status:   sr.data,
		Stdout:   stdout.Bytes(),
		Stderr:   stderr.Bytes(),
	}, nil
}

// Revision constants and errors.
const (
	// CurrentRevisionSchemaVersion is the only revision record schema version.
	CurrentRevisionSchemaVersion = 1
	// MaxRevision is the largest valid manifest revision (2^53-1).
	MaxRevision int64 = (1 << 53) - 1

	maxRevisionRecordBytes = 64 << 10
)

// RevisionRecord is the durable last-accepted revision and raw manifest digest
// for one source ID. Namespacing is by SourceID.
type RevisionRecord struct {
	SchemaVersion  int    `json:"schema_version"`
	SourceID       string `json:"source_id"`
	Revision       int64  `json:"revision"`
	ManifestSHA256 string `json:"manifest_sha256"`
}

// RevisionCandidate is a verified manifest's source ID, revision, and raw
// manifest SHA-256 digest to evaluate against persisted state.
type RevisionCandidate struct {
	SourceID       string
	Revision       int64
	ManifestSHA256 string
}

// RevisionOutcome classifies a revision evaluation.
type RevisionOutcome string

const (
	RevisionAccepted             RevisionOutcome = "accepted"
	RevisionIdempotent           RevisionOutcome = "idempotent"
	RevisionRejectedRollback     RevisionOutcome = "rejected_rollback"
	RevisionRejectedEquivocation RevisionOutcome = "rejected_equivocation"
)

func validateRevisionSourceID(id string) error {
	if !sourceIDRE.MatchString(id) {
		return fmt.Errorf("%w: invalid source id %q", ErrRevisionInvalid, id)
	}
	if _, reserved := reservedSourceIDs[id]; reserved {
		return fmt.Errorf("%w: reserved source id %q", ErrRevisionInvalid, id)
	}
	return nil
}

func validateRevisionFields(sourceID string, revision int64, digest string) error {
	if err := validateRevisionSourceID(sourceID); err != nil {
		return err
	}
	if revision < 1 || revision > MaxRevision {
		return fmt.Errorf("%w: revision %d out of range 1..%d", ErrRevisionInvalid, revision, MaxRevision)
	}
	if !sha256RE.MatchString(digest) {
		return fmt.Errorf("%w: manifest digest must be 64 lowercase hex characters", ErrRevisionInvalid)
	}
	return nil
}

// ValidateRevisionRecord checks all persisted record invariants.
func ValidateRevisionRecord(r RevisionRecord) error {
	if r.SchemaVersion != CurrentRevisionSchemaVersion {
		return fmt.Errorf("%w: unsupported schema_version %d", ErrRevisionInvalid, r.SchemaVersion)
	}
	return validateRevisionFields(r.SourceID, r.Revision, r.ManifestSHA256)
}

func validateRevisionCandidate(c RevisionCandidate) error {
	return validateRevisionFields(c.SourceID, c.Revision, c.ManifestSHA256)
}

// EvaluateRevision deterministically compares candidate against the persisted
// current record. It rejects lower revisions (rollback) and same-revision
// different digests (equivocation), accepts higher revisions, and accepts
// identical same-revision bytes as idempotent without changing the record.
// On rejection, the existing record (if any) is returned unchanged with a
// non-nil error.
func EvaluateRevision(current *RevisionRecord, candidate RevisionCandidate) (RevisionRecord, RevisionOutcome, error) {
	if err := validateRevisionCandidate(candidate); err != nil {
		return RevisionRecord{}, "", err
	}
	if current == nil {
		return RevisionRecord{
			SchemaVersion:  CurrentRevisionSchemaVersion,
			SourceID:       candidate.SourceID,
			Revision:       candidate.Revision,
			ManifestSHA256: candidate.ManifestSHA256,
		}, RevisionAccepted, nil
	}
	if err := ValidateRevisionRecord(*current); err != nil {
		return RevisionRecord{}, "", fmt.Errorf("%w: %w", ErrRevisionState, err)
	}
	if current.SourceID != candidate.SourceID {
		return *current, "", fmt.Errorf("%w: stored %q, candidate %q", ErrRevisionSourceMismatch, current.SourceID, candidate.SourceID)
	}
	switch {
	case candidate.Revision < current.Revision:
		return *current, RevisionRejectedRollback, fmt.Errorf("%w: candidate %d is lower than accepted %d", ErrRevisionRollback, candidate.Revision, current.Revision)
	case candidate.Revision == current.Revision:
		if candidate.ManifestSHA256 == current.ManifestSHA256 {
			return *current, RevisionIdempotent, nil
		}
		return *current, RevisionRejectedEquivocation, fmt.Errorf("%w: revision %d has different digest", ErrRevisionEquivocation, candidate.Revision)
	default:
		return RevisionRecord{
			SchemaVersion:  CurrentRevisionSchemaVersion,
			SourceID:       candidate.SourceID,
			Revision:       candidate.Revision,
			ManifestSHA256: candidate.ManifestSHA256,
		}, RevisionAccepted, nil
	}
}

// RevisionStore is a per-source durable revision memory abstraction. It
// performs no network access. LoadRevision must return found=false only when
// no record exists for sourceID; corrupt or unreadable state must return an
// error. SaveRevision must durably and atomically persist record for its
// SourceID and must not silently reset or overwrite unrelated sources.
type RevisionStore interface {
	LoadRevision(ctx context.Context, sourceID string) (record RevisionRecord, found bool, err error)
	SaveRevision(ctx context.Context, record RevisionRecord) error
}

// RevisionTracker loads, evaluates, and durably commits per-source revision
// state through an injected RevisionStore. In-process operations are
// serialized; callers must also hold the documented per-source refresh lock
// across a fetch/verify/accept cycle to serialize concurrent processes.
type RevisionTracker struct {
	store RevisionStore
	mu    sync.Mutex
}

// NewRevisionTracker returns a tracker over store. A nil store fails closed.
func NewRevisionTracker(store RevisionStore) (*RevisionTracker, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: nil revision store", ErrRevisionState)
	}
	return &RevisionTracker{store: store}, nil
}

func (t *RevisionTracker) run(ctx context.Context, candidate RevisionCandidate, save bool) (RevisionRecord, RevisionOutcome, error) {
	if t == nil || t.store == nil {
		return RevisionRecord{}, "", fmt.Errorf("%w: nil revision tracker", ErrRevisionState)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return RevisionRecord{}, "", fmt.Errorf("%w: %w", ErrRevisionState, err)
	}
	if err := validateRevisionCandidate(candidate); err != nil {
		return RevisionRecord{}, "", err
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	current, found, err := t.store.LoadRevision(ctx, candidate.SourceID)
	if err != nil {
		return RevisionRecord{}, "", fmt.Errorf("%w: load source %q revision: %w", ErrRevisionState, candidate.SourceID, err)
	}
	var currentPtr *RevisionRecord
	if found {
		if err := ValidateRevisionRecord(current); err != nil {
			return RevisionRecord{}, "", fmt.Errorf("%w: corrupt stored revision for %q: %w", ErrRevisionState, candidate.SourceID, err)
		}
		if current.SourceID != candidate.SourceID {
			return RevisionRecord{}, "", fmt.Errorf("%w: store returned source %q for %q", ErrRevisionSourceMismatch, current.SourceID, candidate.SourceID)
		}
		currentPtr = &current
	} else if current != (RevisionRecord{}) {
		return RevisionRecord{}, "", fmt.Errorf("%w: store returned record with found=false", ErrRevisionState)
	}

	next, outcome, evalErr := EvaluateRevision(currentPtr, candidate)
	if evalErr != nil {
		return next, outcome, evalErr
	}
	if save && outcome == RevisionAccepted {
		if err := t.store.SaveRevision(ctx, next); err != nil {
			return RevisionRecord{}, "", fmt.Errorf("%w: save source %q revision: %w", ErrRevisionState, candidate.SourceID, err)
		}
	}
	return next, outcome, nil
}

// Check evaluates candidate against persisted state without persisting a new
// revision.
func (t *RevisionTracker) Check(ctx context.Context, candidate RevisionCandidate) (RevisionRecord, RevisionOutcome, error) {
	return t.run(ctx, candidate, false)
}

// Accept evaluates candidate and durably saves it when it is a higher (or
// first) revision. Identical same-revision bytes are idempotent and do not
// rewrite state; rollback and equivocation are rejected without saving.
func (t *RevisionTracker) Accept(ctx context.Context, candidate RevisionCandidate) (RevisionRecord, RevisionOutcome, error) {
	return t.run(ctx, candidate, true)
}

// EncodeRevisionRecord validates and deterministically JSON-encodes a record
// (with a trailing newline) for durable storage.
func EncodeRevisionRecord(r RevisionRecord) ([]byte, error) {
	if err := ValidateRevisionRecord(r); err != nil {
		return nil, err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("%w: encode revision record: %v", ErrRevisionInvalid, err)
	}
	return append(data, '\n'), nil
}

// DecodeRevisionRecord strictly decodes and validates a revision record:
// valid UTF-8 without BOM, bounded size, no duplicate/unknown/missing keys, no
// null values, no trailing data, and exact field types.
func DecodeRevisionRecord(data []byte) (RevisionRecord, error) {
	if len(data) == 0 {
		return RevisionRecord{}, fmt.Errorf("%w: empty revision record", ErrRevisionInvalid)
	}
	if len(data) > maxRevisionRecordBytes {
		return RevisionRecord{}, fmt.Errorf("%w: revision record exceeds %d bytes", ErrLimitExceeded, maxRevisionRecordBytes)
	}
	if !utf8.Valid(data) {
		return RevisionRecord{}, fmt.Errorf("%w: revision record is not valid UTF-8", ErrRevisionInvalid)
	}
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return RevisionRecord{}, fmt.Errorf("%w: revision record must not contain a BOM", ErrRevisionInvalid)
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return RevisionRecord{}, fmt.Errorf("%w: parse revision record: %v", ErrRevisionInvalid, err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return RevisionRecord{}, fmt.Errorf("%w: revision record must be a JSON object", ErrRevisionInvalid)
	}
	raw := make(map[string]json.RawMessage, 4)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return RevisionRecord{}, fmt.Errorf("%w: parse revision record key: %v", ErrRevisionInvalid, err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return RevisionRecord{}, fmt.Errorf("%w: revision record key is not a string", ErrRevisionInvalid)
		}
		if _, dup := raw[key]; dup {
			return RevisionRecord{}, fmt.Errorf("%w: duplicate revision record key %q", ErrRevisionInvalid, key)
		}
		switch key {
		case "schema_version", "source_id", "revision", "manifest_sha256":
		default:
			return RevisionRecord{}, fmt.Errorf("%w: unknown revision record key %q", ErrRevisionInvalid, key)
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return RevisionRecord{}, fmt.Errorf("%w: parse revision record value: %v", ErrRevisionInvalid, err)
		}
		if bytes.Equal(bytes.TrimSpace(val), []byte("null")) {
			return RevisionRecord{}, fmt.Errorf("%w: revision record key %q must not be null", ErrRevisionInvalid, key)
		}
		raw[key] = val
	}
	end, err := dec.Token()
	if err != nil {
		return RevisionRecord{}, fmt.Errorf("%w: parse revision record end: %v", ErrRevisionInvalid, err)
	}
	if delim, ok := end.(json.Delim); !ok || delim != '}' {
		return RevisionRecord{}, fmt.Errorf("%w: revision record object is not properly closed", ErrRevisionInvalid)
	}
	if _, err := dec.Token(); err != io.EOF {
		return RevisionRecord{}, fmt.Errorf("%w: revision record has trailing data", ErrRevisionInvalid)
	}
	for _, required := range []string{"schema_version", "source_id", "revision", "manifest_sha256"} {
		if _, ok := raw[required]; !ok {
			return RevisionRecord{}, fmt.Errorf("%w: missing revision record key %q", ErrRevisionInvalid, required)
		}
	}

	var rec RevisionRecord
	if err := json.Unmarshal(raw["schema_version"], &rec.SchemaVersion); err != nil {
		return RevisionRecord{}, fmt.Errorf("%w: schema_version must be an integer", ErrRevisionInvalid)
	}
	if err := json.Unmarshal(raw["revision"], &rec.Revision); err != nil {
		return RevisionRecord{}, fmt.Errorf("%w: revision must be an integer", ErrRevisionInvalid)
	}
	if err := json.Unmarshal(raw["source_id"], &rec.SourceID); err != nil {
		return RevisionRecord{}, fmt.Errorf("%w: source_id must be a string", ErrRevisionInvalid)
	}
	if err := json.Unmarshal(raw["manifest_sha256"], &rec.ManifestSHA256); err != nil {
		return RevisionRecord{}, fmt.Errorf("%w: manifest_sha256 must be a string", ErrRevisionInvalid)
	}
	if err := ValidateRevisionRecord(rec); err != nil {
		return RevisionRecord{}, err
	}
	return rec, nil
}
