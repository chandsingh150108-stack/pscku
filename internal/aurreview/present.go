package aurreview

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"

	"pscku/internal/aurbuild"
)

// MaxReviewBytes bounds the complete rendered review text.
const MaxReviewBytes = 8 << 20 // 8 MiB

// CommitOrigin identifies how the review commit was chosen.
type CommitOrigin string

const (
	// CommitExplicit means the user explicitly supplied the commit.
	CommitExplicit CommitOrigin = "explicit"
	// CommitResolvedHead means the commit was resolved from the repository HEAD.
	CommitResolvedHead CommitOrigin = "resolved_head"
)

// ErrReviewTooLarge reports that rendering exceeded MaxReviewBytes.
var ErrReviewTooLarge = errors.New("aurreview: rendered review exceeds size limit")

// ReviewInput is the complete untrusted input used to construct an immutable
// Review.
type ReviewInput struct {
	Pkgbase      string
	Commit       string
	CommitOrigin CommitOrigin
	Files        []File
	PriorCommit  string
	PriorFiles   []File
	Diff         Diff
	Risks        []RiskFinding
	SRCINFO      *aurbuild.SRCINFO
	Warnings     []ScanWarning
}

// Review is an immutable, validated review presentation model. All slices are
// private copies and getters return defensive copies.
type Review struct {
	pkgbase      string
	commit       string
	commitOrigin CommitOrigin
	files        []File
	priorCommit  string
	priorFiles   []File
	diff         Diff
	risks        []RiskFinding
	srcinfo      *aurbuild.SRCINFO
	warnings     []ScanWarning
}

func cloneFileDiff(fd FileDiff) FileDiff {
	out := fd
	out.Changes = make([]Change, len(fd.Changes))
	for i, change := range fd.Changes {
		copied := change
		if change.Prior != nil {
			p := *change.Prior
			copied.Prior = &p
		}
		if change.Current != nil {
			c := *change.Current
			copied.Current = &c
		}
		out.Changes[i] = copied
	}
	return out
}

func cloneDiff(d Diff) Diff {
	out := Diff{Files: make([]FileDiff, len(d.Files))}
	for i, fd := range d.Files {
		out.Files[i] = cloneFileDiff(fd)
	}
	return out
}

func cloneSRCINFO(info *aurbuild.SRCINFO) *aurbuild.SRCINFO {
	if info == nil {
		return nil
	}
	out := *info
	out.Packages = make([]aurbuild.Package, len(info.Packages))
	for i, pkg := range info.Packages {
		out.Packages[i] = cloneSRCINFOPackage(pkg)
	}
	out.Depends = append([]string(nil), info.Depends...)
	out.MakeDepends = append([]string(nil), info.MakeDepends...)
	out.CheckDepends = append([]string(nil), info.CheckDepends...)
	out.OptDepends = append([]string(nil), info.OptDepends...)
	out.Conflicts = append([]string(nil), info.Conflicts...)
	out.Provides = append([]string(nil), info.Provides...)
	out.Replaces = append([]string(nil), info.Replaces...)
	out.Unknown = cloneStringSliceMap(info.Unknown)
	return &out
}

func cloneSRCINFOPackage(pkg aurbuild.Package) aurbuild.Package {
	out := pkg
	out.Depends = append([]string(nil), pkg.Depends...)
	out.MakeDepends = append([]string(nil), pkg.MakeDepends...)
	out.CheckDepends = append([]string(nil), pkg.CheckDepends...)
	out.OptDepends = append([]string(nil), pkg.OptDepends...)
	out.Conflicts = append([]string(nil), pkg.Conflicts...)
	out.Provides = append([]string(nil), pkg.Provides...)
	out.Replaces = append([]string(nil), pkg.Replaces...)
	out.Unknown = cloneStringSliceMap(pkg.Unknown)
	return out
}

func cloneStringSliceMap(in map[string][]string) map[string][]string {
	if in == nil {
		return nil
	}
	out := make(map[string][]string, len(in))
	for k, values := range in {
		out[k] = append([]string(nil), values...)
	}
	return out
}

func validRiskSeverity(sev RiskSeverity) bool {
	return sev == RiskSeverityHigh || sev == RiskSeverityMedium || sev == RiskSeverityLow
}

func compareRiskFindings(a, b RiskFinding) int {
	if a.Path != b.Path {
		if a.Path < b.Path {
			return -1
		}
		return 1
	}
	if a.Line != b.Line {
		if a.Line < b.Line {
			return -1
		}
		return 1
	}
	rank := func(sev RiskSeverity) int {
		switch sev {
		case RiskSeverityHigh:
			return 0
		case RiskSeverityMedium:
			return 1
		default:
			return 2
		}
	}
	if ra, rb := rank(a.Severity), rank(b.Severity); ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	if a.Code != b.Code {
		if a.Code < b.Code {
			return -1
		}
		return 1
	}
	if a.Message != b.Message {
		if a.Message < b.Message {
			return -1
		}
		return 1
	}
	return 0
}

// NewReview validates input and returns an immutable Review with deterministic
// ordering of files, diff entries, risks, and warnings.
func NewReview(input ReviewInput) (*Review, error) {
	if err := aurbuild.ValidatePackageName(input.Pkgbase); err != nil {
		return nil, fmt.Errorf("aurreview: invalid pkgbase: %w", err)
	}
	if err := ValidateCommit(input.Commit); err != nil {
		return nil, err
	}
	if input.CommitOrigin != CommitExplicit && input.CommitOrigin != CommitResolvedHead {
		return nil, fmt.Errorf("aurreview: invalid commit origin %q", input.CommitOrigin)
	}
	files, err := canonicalFiles(input.Files)
	if err != nil {
		return nil, fmt.Errorf("aurreview: current files: %w", err)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%w: current files list is empty", ErrInvalidApproval)
	}
	var priorFiles []File
	if input.PriorCommit != "" {
		if err := ValidateCommit(input.PriorCommit); err != nil {
			return nil, fmt.Errorf("aurreview: prior commit: %w", err)
		}
		priorFiles, err = canonicalFiles(input.PriorFiles)
		if err != nil {
			return nil, fmt.Errorf("aurreview: prior files: %w", err)
		}
		if len(priorFiles) == 0 {
			return nil, fmt.Errorf("%w: prior files list is empty", ErrInvalidApproval)
		}
	} else if len(input.PriorFiles) > 0 {
		return nil, fmt.Errorf("aurreview: prior files require a prior commit")
	}

	diff := cloneDiff(input.Diff)
	for _, fd := range diff.Files {
		if err := ValidatePath(fd.Path); err != nil {
			return nil, fmt.Errorf("aurreview: diff path: %w", err)
		}
	}
	sort.SliceStable(diff.Files, func(i, j int) bool {
		return diff.Files[i].Path < diff.Files[j].Path
	})

	risks := append([]RiskFinding(nil), input.Risks...)
	for _, risk := range risks {
		if !validRiskSeverity(risk.Severity) {
			return nil, fmt.Errorf("aurreview: invalid risk severity %q", risk.Severity)
		}
		if risk.Line < 0 {
			return nil, fmt.Errorf("aurreview: invalid risk line %d", risk.Line)
		}
	}
	sort.SliceStable(risks, func(i, j int) bool {
		return compareRiskFindings(risks[i], risks[j]) < 0
	})

	warnings := append([]ScanWarning(nil), input.Warnings...)
	sort.SliceStable(warnings, func(i, j int) bool {
		if warnings[i].Code != warnings[j].Code {
			return warnings[i].Code < warnings[j].Code
		}
		return warnings[i].Message < warnings[j].Message
	})

	return &Review{
		pkgbase:      input.Pkgbase,
		commit:       input.Commit,
		commitOrigin: input.CommitOrigin,
		files:        files,
		priorCommit:  input.PriorCommit,
		priorFiles:   priorFiles,
		diff:         diff,
		risks:        risks,
		srcinfo:      cloneSRCINFO(input.SRCINFO),
		warnings:     warnings,
	}, nil
}

// Pkgbase returns the reviewed pkgbase.
func (r *Review) Pkgbase() string {
	if r == nil {
		return ""
	}
	return r.pkgbase
}

// Commit returns the reviewed commit SHA.
func (r *Review) Commit() string {
	if r == nil {
		return ""
	}
	return r.commit
}

// CommitOrigin returns how the reviewed commit was selected.
func (r *Review) CommitOrigin() CommitOrigin {
	if r == nil {
		return ""
	}
	return r.commitOrigin
}

// Files returns a copy of the deterministically ordered current file list.
func (r *Review) Files() []File {
	if r == nil {
		return nil
	}
	return append([]File(nil), r.files...)
}

// PriorCommit returns the prior commit SHA, or "" when there is none.
func (r *Review) PriorCommit() string {
	if r == nil {
		return ""
	}
	return r.priorCommit
}

// PriorFiles returns a copy of the ordered prior file list.
func (r *Review) PriorFiles() []File {
	if r == nil {
		return nil
	}
	return append([]File(nil), r.priorFiles...)
}

// Diff returns a deep copy of the review diff.
func (r *Review) Diff() Diff {
	if r == nil {
		return Diff{}
	}
	return cloneDiff(r.diff)
}

// Risks returns a copy of the deterministically ordered risk findings.
func (r *Review) Risks() []RiskFinding {
	if r == nil {
		return nil
	}
	return append([]RiskFinding(nil), r.risks...)
}

// Warnings returns a copy of the ordered scan warnings.
func (r *Review) Warnings() []ScanWarning {
	if r == nil {
		return nil
	}
	return append([]ScanWarning(nil), r.warnings...)
}

// RenderText writes the complete deterministic review presentation to w. All
// untrusted strings are control-escaped. Rendering is bounded by MaxReviewBytes
// and fails closed without writing a partial presentation when the bound is
// exceeded.
func (r *Review) RenderText(w io.Writer) error {
	if r == nil {
		return errors.New("aurreview: nil review")
	}
	if w == nil {
		return errors.New("aurreview: nil review writer")
	}
	rend := &reviewRenderer{max: MaxReviewBytes}
	rend.render(r)
	if rend.err != nil {
		return rend.err
	}
	text := rend.buf.String()
	n, err := io.WriteString(w, text)
	if err != nil {
		return fmt.Errorf("aurreview: render review: %w", err)
	}
	if n != len(text) {
		return fmt.Errorf("aurreview: render review: %w", io.ErrShortWrite)
	}
	return nil
}

type reviewRenderer struct {
	buf  strings.Builder
	size int
	max  int
	err  error
}

func (r *reviewRenderer) write(s string) {
	if r.err != nil {
		return
	}
	if len(s) > r.max-r.size {
		r.err = fmt.Errorf("%w (%d bytes)", ErrReviewTooLarge, MaxReviewBytes)
		return
	}
	r.buf.WriteString(s)
	r.size += len(s)
}

func (r *reviewRenderer) writeString(s string) {
	r.writeEscaped(s, false)
}

func (r *reviewRenderer) writeEscaped(s string, preserveNewlineTab bool) {
	if r.err != nil {
		return
	}
	chunk := make([]byte, 0, 256)
	flush := func() {
		if len(chunk) > 0 && r.err == nil {
			r.write(string(chunk))
		}
		chunk = chunk[:0]
	}
	for i := 0; i < len(s) && r.err == nil; {
		run, size := utf8.DecodeRuneInString(s[i:])
		if run == utf8.RuneError && size == 1 && s[i] >= 0x80 {
			chunk = appendHexEscape(chunk, s[i])
			i++
		} else {
			chunk = appendEscapedRune(chunk, s[i:i+size], run, preserveNewlineTab)
			i += size
		}
		if len(chunk) >= 200 {
			flush()
		}
	}
	flush()
}

func appendEscapedRune(dst []byte, raw string, run rune, preserveNewlineTab bool) []byte {
	if run == utf8.RuneError && len(raw) == 1 && raw[0] >= 0x80 {
		return appendHexEscape(dst, raw[0])
	}
	if preserveNewlineTab && (run == '\n' || run == '\t') {
		return append(dst, raw...)
	}
	if run < 0x20 || run == 0x7f {
		return appendHexEscape(dst, byte(run))
	}
	if run >= 0x80 && run <= 0x9f {
		const hex = "0123456789abcdef"
		return append(dst, '\\', 'u', '0', '0', hex[(run>>4)&0xf], hex[run&0xf])
	}
	return append(dst, raw...)
}

func appendHexEscape(dst []byte, b byte) []byte {
	const hex = "0123456789abcdef"
	return append(dst, '\\', 'x', hex[b>>4], hex[b&0xf])
}

// escapeControlString escapes C0/C1/DEL control characters. When
// preserveNewlineTab is true, newline and tab are kept verbatim.
func escapeControlString(s string, preserveNewlineTab bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		run, size := utf8.DecodeRuneInString(s[i:])
		if run == utf8.RuneError && size == 1 && s[i] >= 0x80 {
			b.Write(appendHexEscape(nil, s[i]))
			i++
			continue
		}
		raw := s[i : i+size]
		b.Write(appendEscapedRune(nil, raw, run, preserveNewlineTab))
		i += size
	}
	return b.String()
}

func escapeSingleLine(s string) string {
	return escapeControlString(s, false)
}

func (r *reviewRenderer) render(review *Review) {
	r.write("PACKAGE REVIEW\n")
	r.write("Pkgbase: ")
	r.writeString(review.pkgbase)
	r.write("\nCommit: ")
	r.writeString(review.commit)
	r.write("\nCommit origin: ")
	r.writeString(string(review.commitOrigin))
	r.write("\nPrior commit: ")
	if review.priorCommit == "" {
		r.write("none")
	} else {
		r.writeString(review.priorCommit)
	}
	r.write("\n")

	r.write(fmt.Sprintf("\nFiles (%d):\n", len(review.files)))
	for _, f := range review.files {
		r.write("  ")
		r.writeString(f.Mode)
		r.write(" ")
		r.writeString(f.SHA256)
		r.write(" ")
		r.writeString(f.Path)
		r.write("\n")
	}
	if review.priorCommit != "" {
		r.write(fmt.Sprintf("\nPrior files (%d):\n", len(review.priorFiles)))
		for _, f := range review.priorFiles {
			r.write("  ")
			r.writeString(f.Mode)
			r.write(" ")
			r.writeString(f.SHA256)
			r.write(" ")
			r.writeString(f.Path)
			r.write("\n")
		}
	}

	r.write(fmt.Sprintf("\nWarnings (%d):\n", len(review.warnings)))
	if len(review.warnings) == 0 {
		r.write("  none\n")
	} else {
		for _, warning := range review.warnings {
			r.write("  [")
			r.writeString(warning.Code)
			r.write("] ")
			r.writeString(warning.Message)
			r.write("\n")
		}
	}

	r.write(fmt.Sprintf("\nRisks (%d):\n", len(review.risks)))
	if len(review.risks) == 0 {
		r.write("  none\n")
	} else {
		for _, risk := range review.risks {
			r.write("  ")
			r.writeString(string(risk.Severity))
			r.write(" ")
			r.writeString(risk.Code)
			r.write(" ")
			r.writeString(risk.Path)
			if risk.Line > 0 {
				r.write(fmt.Sprintf(":%d", risk.Line))
			}
			r.write(" - ")
			r.writeString(risk.Message)
			r.write("\n")
		}
	}

	if review.srcinfo != nil {
		r.renderSRCINFO(review.srcinfo)
	}

	r.write(fmt.Sprintf("\nDiff files (%d):\n", len(review.diff.Files)))
	if len(review.diff.Files) == 0 {
		r.write("  none\n")
	}
	for _, fd := range review.diff.Files {
		r.write("\n=== File: ")
		r.writeString(fd.Path)
		r.write(" ===\n")
		if len(fd.Changes) > 0 {
			r.write("Changes: ")
			for i, change := range fd.Changes {
				if i > 0 {
					r.write(", ")
				}
				r.writeString(string(change.Kind))
			}
			r.write("\n")
		}
		if fd.Binary {
			r.write("Binary: true\n")
		}
		if fd.AddedLines > 0 || fd.RemovedLines > 0 {
			r.write(fmt.Sprintf("Lines: +%d -%d\n", fd.AddedLines, fd.RemovedLines))
		}
		if fd.Unified != "" {
			r.write("Unified diff:\n")
			r.writeEscaped(fd.Unified, true)
			if !strings.HasSuffix(fd.Unified, "\n") {
				r.write("\n")
			}
		}
		if fd.Omitted != "" {
			r.write("Notice: ")
			r.writeString(fd.Omitted)
			r.write("\n")
		}
	}
}

func (r *reviewRenderer) renderSRCINFO(info *aurbuild.SRCINFO) {
	r.write("\nSRCINFO:\n")
	r.write("  pkgbase: ")
	r.writeString(info.Pkgbase)
	r.write("\n  pkgver: ")
	r.writeString(info.Pkgver)
	r.write("\n  pkgrel: ")
	r.writeString(info.Pkgrel)
	if info.Epoch != "" {
		r.write("\n  epoch: ")
		r.writeString(info.Epoch)
	}
	r.write("\n  packages: ")
	for i, pkg := range info.Packages {
		if i > 0 {
			r.write(", ")
		}
		r.writeString(pkg.Name)
	}
	r.write("\n")
}
