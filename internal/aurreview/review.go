// Package aurreview implements strict AUR approval records, deterministic file
// digests, change detection against previously approved trees, and review-gate
// error mapping for pscku.
//
// The approval schema ("pscku.aur.approval.v1") binds a package base, an exact
// full commit SHA, and the complete deterministically ordered list of reviewed
// files with git-style mode (100644 or 100755) and SHA-256 content hash. Any
// file addition, modification, deletion, rename, or mode change invalidates an
// approval and requires re-review.
//
// This package performs no git, network, build, shell, or package-manager
// operations. It validates untrusted record bytes strictly (duplicate members,
// null values, unknown keys, trailing data, and oversized inputs are rejected)
// and provides pure filesystem hash helpers over regular files only.
package aurreview

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"pscku/internal/aurbuild"
)

const (
	// SchemaApprovalV1 is the exact approval record schema identifier.
	SchemaApprovalV1 = "pscku.aur.approval.v1"

	// ModeRegular is the git-style mode for a non-executable regular file.
	ModeRegular = "100644"
	// ModeExecutable is the git-style mode for an executable regular file.
	ModeExecutable = "100755"

	// MaxApprovalBytes bounds an encoded approval record accepted by
	// ParseApproval.
	MaxApprovalBytes = 16 << 20 // 16 MiB
	// MaxFiles bounds the number of entries in an approval file list.
	MaxFiles = 100000
	// MaxPathBytes bounds a recorded file path.
	MaxPathBytes = 4096
	// MaxPathDepth bounds the number of slash-separated path components.
	MaxPathDepth = 256
	// maxComponentBytes bounds one path component.
	maxComponentBytes = 255
	// maxJSONDepth bounds JSON nesting accepted by the strict scanner.
	maxJSONDepth = 32

	// exitReviewRequired is the documented CLI exit status for a missing
	// required approval.
	exitReviewRequired = 5
	// exitReviewNotFound is the documented CLI exit status for an explicitly
	// queried missing approval record.
	exitReviewNotFound = 4
	// exitVerificationFailed is the documented CLI exit status for an existing
	// mismatched or invalid approval record.
	exitVerificationFailed = 5
)

// ReviewCode is a documented CLI error code returned by the review gate.
type ReviewCode string

const (
	// CodeReviewRequired is returned when a required approval does not exist.
	CodeReviewRequired ReviewCode = "review.required"
	// CodeReviewNotFound is returned when an explicitly queried/referenced
	// approval record does not exist.
	CodeReviewNotFound ReviewCode = "review.not_found"
	// CodeVerificationFailed is returned when an existing approval record is
	// malformed, mismatched, or invalidated by a change.
	CodeVerificationFailed ReviewCode = "verification.failed"
)

// DiagnosticCode is the canonical planner diagnostic code paired with a
// ReviewCode.
type DiagnosticCode string

const (
	// DiagnosticReviewRequired accompanies CodeReviewRequired.
	DiagnosticReviewRequired DiagnosticCode = "planner.review.required"
	// DiagnosticReviewNotFound accompanies CodeReviewNotFound.
	DiagnosticReviewNotFound DiagnosticCode = "planner.review.not_found"
	// DiagnosticInvalidApproval accompanies CodeVerificationFailed for an
	// existing mismatched/invalid approval record.
	DiagnosticInvalidApproval DiagnosticCode = "planner.review.invalid_approval"
)

// Sentinel errors classify review-gate and validation failures. They are
// exposed through errors.Is, including from ReviewError values.
var (
	// ErrReviewRequired reports a missing required approval record.
	ErrReviewRequired = errors.New("aurreview: approval required")
	// ErrReviewNotFound reports an explicitly queried missing approval record.
	ErrReviewNotFound = errors.New("aurreview: approval not found")
	// ErrInvalidApproval reports a malformed, mismatched, or invalidated
	// approval record.
	ErrInvalidApproval = errors.New("aurreview: invalid approval")
	// ErrInvalidPath reports an unsafe approval file path.
	ErrInvalidPath = errors.New("aurreview: invalid path")
	// ErrInvalidFile reports an invalid approval file entry.
	ErrInvalidFile = errors.New("aurreview: invalid file entry")
	// ErrUnsupportedFileType reports a symlink or non-regular filesystem entry
	// encountered by the hashing helpers.
	ErrUnsupportedFileType = errors.New("aurreview: unsupported file type")
)

// File is one reviewed file entry in an approval record.
type File struct {
	Path   string `json:"path"`
	Mode   string `json:"mode"`
	SHA256 string `json:"sha256"`
}

// FileEntry is an alias for File.
type FileEntry = File

// Approval is the strict "pscku.aur.approval.v1" record. Files must be in
// strictly ascending byte order by Path with no duplicates.
type Approval struct {
	Schema    string `json:"schema"`
	Pkgbase   string `json:"pkgbase"`
	Commit    string `json:"commit"`
	Files     []File `json:"files"`
	CreatedAt string `json:"created_at"`
}

// ReviewError is the typed error returned by the approval gate. It carries both
// the documented CLI error code and planner diagnostic code.
type ReviewError struct {
	Code       ReviewCode
	Diagnostic DiagnosticCode
	ExitCode   int
	Pkgbase    string
	Commit     string
	Reason     string
	Changes    []Change
	err        error
}

// Error implements error.
func (e *ReviewError) Error() string {
	if e == nil {
		return "aurreview: <nil review error>"
	}
	msg := fmt.Sprintf("aurreview: %s: %s (%s, exit %d)",
		e.Code, e.Reason, e.Diagnostic, e.ExitCode)
	if len(e.Changes) > 0 {
		const maxShown = 8
		parts := make([]string, 0, maxShown+1)
		for i, change := range e.Changes {
			if i == maxShown {
				parts = append(parts, fmt.Sprintf("... (%d total)", len(e.Changes)))
				break
			}
			parts = append(parts, fmt.Sprintf("%s %q", change.Kind, change.Path))
		}
		msg += ": changes: " + strings.Join(parts, ", ")
	}
	return msg
}

// Unwrap returns the classifying sentinel error.
func (e *ReviewError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

// ValidateCommit checks that commit is an exact full 40- or 64-character
// lowercase hexadecimal object name. Abbreviated names, refs, branch names,
// uppercase hexadecimal, and other values are rejected.
func ValidateCommit(commit string) error {
	if len(commit) != 40 && len(commit) != 64 {
		return fmt.Errorf("%w: commit must be a full 40- or 64-character lowercase hexadecimal SHA: %q",
			ErrInvalidApproval, commit)
	}
	for i := 0; i < len(commit); i++ {
		c := commit[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return fmt.Errorf("%w: commit must contain only lowercase hexadecimal characters: %q",
			ErrInvalidApproval, commit)
	}
	return nil
}

// ApprovalKey returns the lowercase hexadecimal SHA-256 of
// pkgbase + "\x00" + commit, as specified for the durable approval record
// filename key.
func ApprovalKey(pkgbase, commit string) string {
	sum := sha256.Sum256([]byte(pkgbase + "\x00" + commit))
	return hex.EncodeToString(sum[:])
}

// ValidatePath checks that path is a safe relative slash-separated file path.
// It rejects empty paths, absolute paths, drive prefixes, backslashes, NUL and
// other control characters, invalid UTF-8, empty components, "." or ".."
// components, trailing slashes, overlong components/paths, and excessive depth.
// No normalization or rewriting is performed.
func ValidatePath(path string) error {
	fail := func(reason string) error {
		return fmt.Errorf("%w: %s: %q", ErrInvalidPath, reason, path)
	}
	if path == "" {
		return fail("empty path")
	}
	if len(path) > MaxPathBytes {
		return fail(fmt.Sprintf("path exceeds %d bytes", MaxPathBytes))
	}
	if !utf8.ValidString(path) {
		return fail("invalid UTF-8")
	}
	for _, r := range path {
		if r == 0 || r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return fail("contains control character")
		}
	}
	if path[0] == '/' {
		return fail("absolute path")
	}
	if strings.ContainsRune(path, '\\') {
		return fail("contains backslash separator")
	}
	if len(path) >= 2 && isASCIILetter(path[0]) && path[1] == ':' {
		return fail("drive-qualified path")
	}
	if strings.HasSuffix(path, "/") {
		return fail("trailing slash")
	}
	parts := strings.Split(path, "/")
	if len(parts) > MaxPathDepth {
		return fail(fmt.Sprintf("path depth exceeds %d components", MaxPathDepth))
	}
	for _, part := range parts {
		if part == "" {
			return fail("empty path component")
		}
		if part == "." {
			return fail("dot component")
		}
		if part == ".." {
			return fail("parent traversal component")
		}
		if len(part) > maxComponentBytes {
			return fail(fmt.Sprintf("component exceeds %d bytes", maxComponentBytes))
		}
	}
	return nil
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// ValidateFile checks one file entry: path safety, exact mode, and a
// 64-character lowercase hexadecimal SHA-256 digest.
func ValidateFile(f File) error {
	if err := ValidatePath(f.Path); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidFile, err)
	}
	if f.Mode != ModeRegular && f.Mode != ModeExecutable {
		return fmt.Errorf("%w: file %q: invalid mode %q (want %s or %s)",
			ErrInvalidFile, f.Path, f.Mode, ModeRegular, ModeExecutable)
	}
	if !isLowerHexSHA256(f.SHA256) {
		return fmt.Errorf("%w: file %q: sha256 must be 64 lowercase hexadecimal characters",
			ErrInvalidFile, f.Path)
	}
	return nil
}

func isLowerHexSHA256(s string) bool {
	if len(s) != 64 {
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

// ValidateFiles validates each entry, rejects duplicates, and requires strict
// ascending byte ordering by path. An empty slice is accepted; approval records
// separately require a non-empty file list.
func ValidateFiles(files []File) error {
	if len(files) > MaxFiles {
		return fmt.Errorf("%w: file count %d exceeds maximum %d",
			ErrInvalidApproval, len(files), MaxFiles)
	}
	for i, f := range files {
		if err := ValidateFile(f); err != nil {
			return fmt.Errorf("file %d: %w", i, err)
		}
		if i > 0 {
			prev := files[i-1].Path
			if f.Path == prev {
				return fmt.Errorf("%w: duplicate path %q", ErrInvalidApproval, f.Path)
			}
			if f.Path < prev {
				return fmt.Errorf("%w: files are not in deterministic ascending path order (%q before %q)",
					ErrInvalidApproval, f.Path, prev)
			}
		}
	}
	return nil
}

// ValidateApproval checks every approval schema invariant: exact schema,
// valid pkgbase, exact full commit SHA, UTC RFC 3339 created_at, non-empty
// deterministically ordered file list with unique safe paths, exact modes, and
// lowercase SHA-256 digests.
func ValidateApproval(a *Approval) error {
	if a == nil {
		return fmt.Errorf("%w: nil approval", ErrInvalidApproval)
	}
	if a.Schema != SchemaApprovalV1 {
		return fmt.Errorf("%w: unsupported schema %q (want %q)",
			ErrInvalidApproval, a.Schema, SchemaApprovalV1)
	}
	if err := aurbuild.ValidatePackageName(a.Pkgbase); err != nil {
		return fmt.Errorf("%w: invalid pkgbase %q: %v", ErrInvalidApproval, a.Pkgbase, err)
	}
	if err := ValidateCommit(a.Commit); err != nil {
		return err
	}
	if err := validateCreatedAt(a.CreatedAt); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidApproval, err)
	}
	if len(a.Files) == 0 {
		return fmt.Errorf("%w: files list is empty", ErrInvalidApproval)
	}
	if len(a.Files) > MaxFiles {
		return fmt.Errorf("%w: file count %d exceeds maximum %d",
			ErrInvalidApproval, len(a.Files), MaxFiles)
	}
	if err := ValidateFiles(a.Files); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidApproval, err)
	}
	return nil
}

func validateCreatedAt(s string) error {
	if s == "" {
		return errors.New("created_at is empty")
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return fmt.Errorf("created_at %q is not valid RFC 3339: %v", s, err)
	}
	if t.IsZero() {
		return errors.New("created_at is the zero time")
	}
	if _, off := t.Zone(); off != 0 {
		return fmt.Errorf("created_at %q must be UTC", s)
	}
	return nil
}

// ParseApproval strictly parses and validates approval JSON bytes. It rejects
// oversized input, invalid UTF-8, a UTF-8 BOM, duplicate object members, null
// values, unknown keys, missing fields, excessive nesting, and trailing data.
func ParseApproval(data []byte) (*Approval, error) {
	if len(data) > MaxApprovalBytes {
		return nil, fmt.Errorf("%w: record exceeds %d bytes", ErrInvalidApproval, MaxApprovalBytes)
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: record is not valid UTF-8", ErrInvalidApproval)
	}
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, fmt.Errorf("%w: record must not contain a UTF-8 byte-order mark", ErrInvalidApproval)
	}
	if err := scanStrictJSON(data); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidApproval, err)
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var a Approval
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("%w: decode approval: %v", ErrInvalidApproval, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("%w: record contains trailing data", ErrInvalidApproval)
		}
		return nil, fmt.Errorf("%w: record contains trailing data: %v", ErrInvalidApproval, err)
	}
	if err := ValidateApproval(&a); err != nil {
		return nil, err
	}
	return &a, nil
}

// MarshalApproval validates a and returns deterministic indented JSON with a
// trailing newline.
func MarshalApproval(a *Approval) ([]byte, error) {
	if err := ValidateApproval(a); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("%w: encode approval: %v", ErrInvalidApproval, err)
	}
	return append(data, '\n'), nil
}

// scanStrictJSON walks the complete JSON token stream, rejecting duplicate
// object member names, null values, excessive nesting, and trailing input.
func scanStrictJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := scanJSONValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return errors.New("record contains trailing data")
		}
		return fmt.Errorf("record contains trailing data: %v", err)
	}
	return nil
}

func scanJSONValue(dec *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("JSON nesting exceeds maximum depth of %d", maxJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			seen := make(map[string]struct{})
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := keyTok.(string)
				if !ok {
					return errors.New("object member name is not a string")
				}
				if _, dup := seen[key]; dup {
					return fmt.Errorf("duplicate JSON member %q", key)
				}
				seen[key] = struct{}{}
				if err := scanJSONValue(dec, depth+1); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return err
			}
			if end != json.Delim('}') {
				return errors.New("object is not properly closed")
			}
		case '[':
			for dec.More() {
				if err := scanJSONValue(dec, depth+1); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return err
			}
			if end != json.Delim(']') {
				return errors.New("array is not properly closed")
			}
		default:
			return fmt.Errorf("unexpected JSON delimiter %q", t)
		}
	case nil:
		return errors.New("null value is not allowed")
	default:
		return nil
	}
	return nil
}

// canonicalFiles validates each entry, rejects duplicate paths, and returns a
// copy sorted in ascending byte order by path.
func canonicalFiles(files []File) ([]File, error) {
	if len(files) > MaxFiles {
		return nil, fmt.Errorf("%w: file count %d exceeds maximum %d",
			ErrInvalidApproval, len(files), MaxFiles)
	}
	seen := make(map[string]struct{}, len(files))
	out := make([]File, len(files))
	for i, f := range files {
		if err := ValidateFile(f); err != nil {
			return nil, err
		}
		if _, dup := seen[f.Path]; dup {
			return nil, fmt.Errorf("%w: duplicate path %q", ErrInvalidApproval, f.Path)
		}
		seen[f.Path] = struct{}{}
		out[i] = f
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// SortFiles returns a copy of files sorted in ascending byte order by path. It
// does not validate entries; use ValidateFiles or NewApproval when validation is
// required.
func SortFiles(files []File) []File {
	out := make([]File, len(files))
	copy(out, files)
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// NewApproval constructs a validated approval record with deterministic file
// ordering. files may be supplied in any order; duplicates and invalid entries
// are rejected. createdAt is converted to UTC and formatted as RFC 3339.
func NewApproval(pkgbase, commit string, files []File, createdAt time.Time) (*Approval, error) {
	if createdAt.IsZero() {
		return nil, fmt.Errorf("%w: created_at must not be zero", ErrInvalidApproval)
	}
	canonical, err := canonicalFiles(files)
	if err != nil {
		return nil, err
	}
	a := &Approval{
		Schema:    SchemaApprovalV1,
		Pkgbase:   pkgbase,
		Commit:    commit,
		Files:     canonical,
		CreatedAt: createdAt.UTC().Format(time.RFC3339Nano),
	}
	if err := ValidateApproval(a); err != nil {
		return nil, err
	}
	return a, nil
}

// DigestFiles returns the deterministic lowercase hexadecimal SHA-256 digest of
// the canonical sorted file entries. Each sorted entry is hashed as
// path + "\x00" + mode + "\x00" + sha256 + "\n"; since validated paths contain no
// NUL/control characters and modes/digests are fixed forms, the encoding is
// unambiguous. Input order does not affect the digest; duplicates and invalid
// entries are rejected.
func DigestFiles(files []File) (string, error) {
	canonical, err := canonicalFiles(files)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, f := range canonical {
		_, _ = fmt.Fprintf(h, "%s\x00%s\x00%s\n", f.Path, f.Mode, f.SHA256)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// FilesDigest returns the deterministic digest of the approval's validated file
// list.
func (a *Approval) FilesDigest() (string, error) {
	if err := ValidateApproval(a); err != nil {
		return "", err
	}
	return DigestFiles(a.Files)
}

// ChangeKind classifies one difference between a prior approval and the current
// reviewed file set.
type ChangeKind string

const (
	// ChangeAdded reports a current file absent from the prior approval.
	ChangeAdded ChangeKind = "added"
	// ChangeModified reports a content SHA-256 change at an approved path.
	ChangeModified ChangeKind = "modified"
	// ChangeDeleted reports an approved file absent from the current set.
	ChangeDeleted ChangeKind = "deleted"
	// ChangeModeChanged reports a mode change between 100644 and 100755.
	ChangeModeChanged ChangeKind = "mode_changed"
)

// Change is a reported difference/risk between a prior approval and current
// files. Prior is nil for added files; Current is nil for deleted files.
type Change struct {
	Kind    ChangeKind `json:"kind"`
	Path    string     `json:"path"`
	Prior   *File      `json:"prior,omitempty"`
	Current *File      `json:"current,omitempty"`
}

// Comparison reports all differences between a prior file set and current
// files in deterministic path/kind order. Any change invalidates an approval.
type Comparison struct {
	Changes []Change `json:"changes"`
}

// Unchanged reports whether there are no differences.
func (c Comparison) Unchanged() bool { return len(c.Changes) == 0 }

// Invalidated reports whether any change invalidates the prior approval.
func (c Comparison) Invalidated() bool { return len(c.Changes) != 0 }

// CompareFiles compares prior and current file sets. Both sets are validated
// (entries, duplicates, safe paths, exact modes, SHA-256) and compared by path;
// input order is ignored. A rename is reported as a deletion plus an addition. A
// same-path content change is reported as modified and a same-path executable
// bit change as mode_changed (both are reported when both change).
func CompareFiles(prior, current []File) (Comparison, error) {
	before, err := canonicalFiles(prior)
	if err != nil {
		return Comparison{}, fmt.Errorf("prior files: %w", err)
	}
	after, err := canonicalFiles(current)
	if err != nil {
		return Comparison{}, fmt.Errorf("current files: %w", err)
	}

	beforeByPath := make(map[string]File, len(before))
	for _, f := range before {
		beforeByPath[f.Path] = f
	}
	afterByPath := make(map[string]File, len(after))
	for _, f := range after {
		afterByPath[f.Path] = f
	}
	paths := make([]string, 0, len(beforeByPath)+len(afterByPath))
	seen := make(map[string]struct{}, len(beforeByPath)+len(afterByPath))
	for p := range beforeByPath {
		seen[p] = struct{}{}
		paths = append(paths, p)
	}
	for p := range afterByPath {
		if _, ok := seen[p]; ok {
			continue
		}
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var comparison Comparison
	for _, path := range paths {
		oldFile, inPrior := beforeByPath[path]
		newFile, inCurrent := afterByPath[path]
		switch {
		case inPrior && !inCurrent:
			priorCopy := oldFile
			comparison.Changes = append(comparison.Changes, Change{
				Kind:  ChangeDeleted,
				Path:  path,
				Prior: &priorCopy,
			})
		case !inPrior && inCurrent:
			currentCopy := newFile
			comparison.Changes = append(comparison.Changes, Change{
				Kind:    ChangeAdded,
				Path:    path,
				Current: &currentCopy,
			})
		default:
			priorCopy := oldFile
			currentCopy := newFile
			if oldFile.SHA256 != newFile.SHA256 {
				comparison.Changes = append(comparison.Changes, Change{
					Kind:    ChangeModified,
					Path:    path,
					Prior:   &priorCopy,
					Current: &currentCopy,
				})
			}
			if oldFile.Mode != newFile.Mode {
				comparison.Changes = append(comparison.Changes, Change{
					Kind:    ChangeModeChanged,
					Path:    path,
					Prior:   &priorCopy,
					Current: &currentCopy,
				})
			}
		}
	}
	return comparison, nil
}

// CompareApproval validates a and compares its approved file set against the
// current file set.
func CompareApproval(a *Approval, current []File) (Comparison, error) {
	if err := ValidateApproval(a); err != nil {
		return Comparison{}, err
	}
	return CompareFiles(a.Files, current)
}

// EvaluateReview evaluates whether the exact pkgbase+commit build is authorized
// by approval against the current reviewed file set, returning a typed
// *ReviewError (wrapped as error) with the documented review code,
// planner diagnostic, and exit status on failure. A nil approval means no record
// exists: it maps to review.required (exit 5) normally, or review.not_found
// (exit 4) when explicitlyQueried is true. Any existing but malformed, invalid,
// pkgbase/commit-mismatched, or file-set-mismatched record maps to
// verification.failed (exit 5) with diagnostic planner.review.invalid_approval;
// invalid records are never mapped to review.required. Malformed arguments
// (invalid pkgbase, commit, or current file entries) return ordinary validation
// errors, not approval-state errors.
func EvaluateReview(pkgbase, commit string, current []File, approval *Approval, explicitlyQueried bool) error {
	if err := aurbuild.ValidatePackageName(pkgbase); err != nil {
		return fmt.Errorf("aurreview: invalid pkgbase: %w", err)
	}
	if err := ValidateCommit(commit); err != nil {
		return err
	}
	canonicalCurrent, err := canonicalFiles(current)
	if err != nil {
		return fmt.Errorf("aurreview: current files: %w", err)
	}

	if approval == nil {
		if explicitlyQueried {
			return &ReviewError{
				Code:       CodeReviewNotFound,
				Diagnostic: DiagnosticReviewNotFound,
				ExitCode:   exitReviewNotFound,
				Pkgbase:    pkgbase,
				Commit:     commit,
				Reason:     "queried approval record does not exist",
				err:        ErrReviewNotFound,
			}
		}
		return &ReviewError{
			Code:       CodeReviewRequired,
			Diagnostic: DiagnosticReviewRequired,
			ExitCode:   exitReviewRequired,
			Pkgbase:    pkgbase,
			Commit:     commit,
			Reason:     "no approval record exists for exact pkgbase and commit",
			err:        ErrReviewRequired,
		}
	}

	invalid := func(reason string, changes []Change) error {
		return &ReviewError{
			Code:       CodeVerificationFailed,
			Diagnostic: DiagnosticInvalidApproval,
			ExitCode:   exitVerificationFailed,
			Pkgbase:    pkgbase,
			Commit:     commit,
			Reason:     reason,
			Changes:    changes,
			err:        ErrInvalidApproval,
		}
	}

	if err := ValidateApproval(approval); err != nil {
		return invalid("approval record is invalid: "+err.Error(), nil)
	}
	if approval.Pkgbase != pkgbase {
		return invalid(fmt.Sprintf("approval pkgbase %q does not match %q", approval.Pkgbase, pkgbase), nil)
	}
	if approval.Commit != commit {
		return invalid(fmt.Sprintf("approval commit %s does not match %s", approval.Commit, commit), nil)
	}
	comparison, err := CompareFiles(approval.Files, canonicalCurrent)
	if err != nil {
		return invalid("compare approval files: "+err.Error(), nil)
	}
	if comparison.Invalidated() {
		return invalid("approved file set differs from current files; re-review required", comparison.Changes)
	}
	return nil
}

// RequireApproval is an alias for EvaluateReview.
func RequireApproval(pkgbase, commit string, current []File, approval *Approval, explicitlyQueried bool) error {
	return EvaluateReview(pkgbase, commit, current, approval, explicitlyQueried)
}

// HashBytes returns the lowercase hexadecimal SHA-256 digest of data.
func HashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// HashReader streams r through SHA-256 and returns the lowercase hexadecimal
// digest.
func HashReader(r io.Reader) (string, error) {
	if r == nil {
		return "", errors.New("aurreview: nil reader")
	}
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", fmt.Errorf("aurreview: hash reader: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// HashFile streams the regular file at path through SHA-256 and returns the
// lowercase hexadecimal digest. Symlinks and non-regular files are rejected; the
// file is opened without following symlinks.
func HashFile(path string) (string, error) {
	f, _, err := openRegularNoFollow(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	digest, err := HashReader(f)
	if err != nil {
		return "", fmt.Errorf("aurreview: hash file %q: %w", path, err)
	}
	return digest, nil
}

// FileMode returns the git-style approval mode for a regular file: ModeExecutable
// (100755) if any execute bit is set, otherwise ModeRegular (100644). Symlinks
// and non-regular files are rejected.
func FileMode(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("aurreview: stat %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: %q is a symlink", ErrUnsupportedFileType, path)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: %q is not a regular file", ErrUnsupportedFileType, path)
	}
	return modeFromPerm(info.Mode().Perm()), nil
}

func modeFromPerm(perm os.FileMode) string {
	if perm&0o111 != 0 {
		return ModeExecutable
	}
	return ModeRegular
}

func openRegularNoFollow(path string) (*os.File, os.FileInfo, error) {
	if path == "" {
		return nil, nil, errors.New("aurreview: empty file path")
	}
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, nil, fmt.Errorf("aurreview: stat %q: %w", path, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("%w: %q is a symlink", ErrUnsupportedFileType, path)
	}
	if !linfo.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: %q is not a regular file", ErrUnsupportedFileType, path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("aurreview: open %q: %w", path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("aurreview: fstat %q: %w", path, err)
	}
	if !info.Mode().IsRegular() || !os.SameFile(linfo, info) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: %q changed while opening", ErrUnsupportedFileType, path)
	}
	return f, info, nil
}

// SnapshotFiles hashes every regular file under root into a deterministically
// sorted approval file list with slash-separated relative paths. The root must
// be a real directory (not a symlink). Symlinks, devices, FIFOs, sockets, and
// other non-regular entries are rejected so a link substitution can never be
// silently approved. Empty directories contribute no entries.
func SnapshotFiles(root string) ([]File, error) {
	if root == "" {
		return nil, errors.New("aurreview: empty snapshot root")
	}
	info, err := os.Lstat(root)
	if err != nil {
		return nil, fmt.Errorf("aurreview: stat root %q: %w", root, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: root %q is a symlink", ErrUnsupportedFileType, root)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("aurreview: root %q is not a directory", root)
	}

	var files []File
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return fmt.Errorf("aurreview: relative path for %q: %w", path, err)
		}
		if rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %q is a symlink", ErrUnsupportedFileType, relSlash)
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%w: %q is not a regular file", ErrUnsupportedFileType, relSlash)
		}
		if err := ValidatePath(relSlash); err != nil {
			return err
		}
		digest, mode, err := hashRegular(path)
		if err != nil {
			return err
		}
		files = append(files, File{Path: relSlash, Mode: mode, SHA256: digest})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

func hashRegular(path string) (digest, mode string, err error) {
	f, info, err := openRegularNoFollow(path)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	digest, err = HashReader(f)
	if err != nil {
		return "", "", fmt.Errorf("aurreview: hash file %q: %w", path, err)
	}
	return digest, modeFromPerm(info.Mode().Perm()), nil
}
