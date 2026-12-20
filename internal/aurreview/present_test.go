package aurreview

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"pscku/internal/aurbuild"
)

const (
	presentCommitA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	presentCommitB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

type failWriter struct{}

func (failWriter) Write(p []byte) (int, error) {
	return 0, errors.New("write failed")
}

func renderReviewText(t *testing.T, review *Review) string {
	t.Helper()
	var buf bytes.Buffer
	if err := review.RenderText(&buf); err != nil {
		t.Fatalf("RenderText() error = %v", err)
	}
	return buf.String()
}

func TestRenderNewBaseCompleteDeterministic(t *testing.T) {
	files := []File{
		diffFile("b.txt", ModeRegular, diffHashA),
		diffFile("a.txt", ModeExecutable, diffHashB),
	}
	contents := map[string][]byte{
		"a.txt": []byte("a line\n"),
		"b.txt": []byte("b line\n"),
	}
	diff, err := DiffFiles(nil, files, nil, contents, DefaultDiffOptions())
	if err != nil {
		t.Fatalf("DiffFiles() error = %v", err)
	}
	risks := []RiskFinding{
		{Code: "z.code", Severity: RiskSeverityLow, Path: "z.txt", Message: "low risk"},
		{Code: "a.code", Severity: RiskSeverityHigh, Path: "a.txt", Line: 2, Message: "high risk"},
	}
	warnings := []ScanWarning{
		{Code: "w2", Message: "second warning"},
		{Code: "w1", Message: "first warning"},
	}
	srcinfo := &aurbuild.SRCINFO{
		Pkgbase:  "demo",
		Pkgver:   "1.0",
		Pkgrel:   "1",
		Packages: []aurbuild.Package{{Name: "demo"}},
	}
	input := ReviewInput{
		Pkgbase:      "demo",
		Commit:       presentCommitA,
		CommitOrigin: CommitExplicit,
		Files:        files,
		Diff:         diff,
		Risks:        risks,
		SRCINFO:      srcinfo,
		Warnings:     warnings,
	}
	review, err := NewReview(input)
	if err != nil {
		t.Fatalf("NewReview() error = %v", err)
	}
	first := renderReviewText(t, review)
	second := renderReviewText(t, review)
	if first != second {
		t.Fatal("RenderText is not deterministic for the same review")
	}

	wants := []string{
		"PACKAGE REVIEW\n",
		"Pkgbase: demo\n",
		"Commit: " + presentCommitA + "\n",
		"Commit origin: explicit\n",
		"Prior commit: none\n",
		"Files (2):\n",
		"  " + ModeExecutable + " " + diffHashB + " a.txt\n",
		"  " + ModeRegular + " " + diffHashA + " b.txt\n",
		"Warnings (2):\n",
		"  [w1] first warning\n",
		"  [w2] second warning\n",
		"Risks (2):\n",
		"  high a.code a.txt:2 - high risk\n",
		"  low z.code z.txt - low risk\n",
		"SRCINFO:\n",
		"  pkgver: 1.0\n",
		"Diff files (2):\n",
		"=== File: a.txt ===\n",
		"--- /dev/null\n+++ b/a.txt\n",
		"+a line\n",
		"=== File: b.txt ===\n",
		"--- /dev/null\n+++ b/b.txt\n",
		"+b line\n",
	}
	for _, want := range wants {
		if !strings.Contains(first, want) {
			t.Errorf("rendered review missing %q:\n%s", want, first)
		}
	}
	if strings.Index(first, "a.txt") > strings.Index(first, "=== File: b.txt ===") {
		t.Errorf("diff files not sorted by path:\n%s", first)
	}
	if strings.Index(first, "  [w1]") > strings.Index(first, "  [w2]") {
		t.Errorf("warnings not deterministically ordered:\n%s", first)
	}

	// Reordering input slices must yield identical output.
	revDiff := Diff{Files: []FileDiff{diff.Files[1], diff.Files[0]}}
	revInput := ReviewInput{
		Pkgbase:      input.Pkgbase,
		Commit:       input.Commit,
		CommitOrigin: input.CommitOrigin,
		Files:        []File{files[1], files[0]},
		Diff:         revDiff,
		Risks:        []RiskFinding{risks[1], risks[0]},
		SRCINFO:      srcinfo,
		Warnings:     []ScanWarning{warnings[1], warnings[0]},
	}
	revReview, err := NewReview(revInput)
	if err != nil {
		t.Fatalf("NewReview(reordered) error = %v", err)
	}
	if got := renderReviewText(t, revReview); got != first {
		t.Fatalf("rendered review depends on input order:\nfirst:\n%s\nreordered:\n%s", first, got)
	}

	// Mutating caller-owned inputs after NewReview must not affect the review.
	files[0].Path = "mutated.txt"
	diff.Files[0].Unified = "+mutated\n"
	risks[0].Message = "mutated risk"
	warnings[0].Message = "mutated warning"
	srcinfo.Pkgver = "mutated"
	if got := renderReviewText(t, review); got != first {
		t.Fatalf("review was mutated through caller inputs:\n%s", got)
	}
	gotFiles := review.Files()
	gotFiles[0].Path = "again.txt"
	if got := renderReviewText(t, review); got != first {
		t.Fatal("review Files() getter did not return a defensive copy")
	}
}

func TestRenderPriorCommitAndDeletion(t *testing.T) {
	prior := []File{diffFile("p.txt", ModeRegular, diffHashA), diffFile("d.txt", ModeRegular, diffHashA)}
	current := []File{diffFile("p.txt", ModeRegular, diffHashB)}
	diff, err := DiffFiles(prior, current,
		map[string][]byte{"p.txt": []byte("old\n"), "d.txt": []byte("gone\n")},
		map[string][]byte{"p.txt": []byte("new\n")}, DefaultDiffOptions())
	if err != nil {
		t.Fatalf("DiffFiles() error = %v", err)
	}
	review, err := NewReview(ReviewInput{
		Pkgbase:      "demo",
		Commit:       presentCommitA,
		CommitOrigin: CommitResolvedHead,
		Files:        current,
		PriorCommit:  presentCommitB,
		PriorFiles:   prior,
		Diff:         diff,
	})
	if err != nil {
		t.Fatalf("NewReview() error = %v", err)
	}
	out := renderReviewText(t, review)
	for _, want := range []string{
		"Commit origin: resolved_head\n",
		"Prior commit: " + presentCommitB + "\n",
		"Prior files (2):\n",
		"  " + ModeRegular + " " + diffHashA + " d.txt\n",
		"=== File: d.txt ===\n",
		"Notice: file deleted",
		"=== File: p.txt ===\n",
		"-old\n+new\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("prior review missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Prior commit: none") {
		t.Errorf("prior review must not show none:\n%s", out)
	}
}

func TestNewReviewValidation(t *testing.T) {
	validFiles := []File{diffFile("a.txt", ModeRegular, diffHashA)}
	base := func() ReviewInput {
		return ReviewInput{
			Pkgbase:      "demo",
			Commit:       presentCommitA,
			CommitOrigin: CommitExplicit,
			Files:        validFiles,
		}
	}
	bad := []struct {
		name   string
		mutate func(*ReviewInput)
	}{
		{"pkgbase", func(in *ReviewInput) { in.Pkgbase = "Bad Name!" }},
		{"commit", func(in *ReviewInput) { in.Commit = "abc" }},
		{"origin empty", func(in *ReviewInput) { in.CommitOrigin = "" }},
		{"origin unknown", func(in *ReviewInput) { in.CommitOrigin = "guess" }},
		{"empty files", func(in *ReviewInput) { in.Files = nil }},
		{"invalid file", func(in *ReviewInput) { in.Files = []File{{Path: "../x", Mode: ModeRegular, SHA256: diffHashA}} }},
		{"duplicate file", func(in *ReviewInput) { in.Files = []File{validFiles[0], validFiles[0]} }},
		{"prior commit invalid", func(in *ReviewInput) { in.PriorCommit = "xyz" }},
		{"prior commit no files", func(in *ReviewInput) { in.PriorCommit = presentCommitB }},
		{"prior files no commit", func(in *ReviewInput) { in.PriorFiles = validFiles }},
		{"bad risk severity", func(in *ReviewInput) {
			in.Risks = []RiskFinding{{Code: "x", Severity: "critical", Path: "a.txt"}}
		}},
		{"negative risk line", func(in *ReviewInput) {
			in.Risks = []RiskFinding{{Code: "x", Severity: RiskSeverityLow, Path: "a.txt", Line: -1}}
		}},
		{"bad diff path", func(in *ReviewInput) {
			in.Diff = Diff{Files: []FileDiff{{Path: "../x"}}}
		}},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			in := base()
			tc.mutate(&in)
			if review, err := NewReview(in); err == nil {
				t.Fatalf("NewReview() succeeded = %+v, want error", review)
			}
		})
	}
	if _, err := NewReview(base()); err != nil {
		t.Fatalf("NewReview(valid) error = %v", err)
	}
}

func TestRenderSanitizesUntrustedStrings(t *testing.T) {
	review, err := NewReview(ReviewInput{
		Pkgbase:      "demo",
		Commit:       presentCommitA,
		CommitOrigin: CommitExplicit,
		Files:        []File{diffFile("f.txt", ModeRegular, diffHashA)},
		Diff: Diff{Files: []FileDiff{{
			Path: "f.txt",
			Unified: "--- a/f.txt\n+++ b/f.txt\n@@ -1,1 +1,1 @@\n" +
				"-old\x1b[31mred\x07\n+new\u0085line\r\n",
		}}},
		Risks: []RiskFinding{{
			Code:     "r\x1b[31m",
			Severity: RiskSeverityMedium,
			Path:     "f.txt",
			Message:  "risk \x1b[31mmsg\x07\ninjected",
		}},
		Warnings: []ScanWarning{{
			Code:    "w\x1b",
			Message: "warn\nFAKE\x07\x7f\u0085",
		}},
		SRCINFO: &aurbuild.SRCINFO{
			Pkgbase: "demo",
			Pkgver:  "1.0\x1b[31m\nFAKE",
			Pkgrel:  "1",
		},
	})
	if err != nil {
		t.Fatalf("NewReview() error = %v", err)
	}
	out := renderReviewText(t, review)
	for _, forbidden := range []rune{'\x1b', '\x07', '\x7f', '\u0085', '\r'} {
		if strings.ContainsRune(out, forbidden) {
			t.Errorf("rendered output contains raw control %U:\n%q", forbidden, out)
		}
	}
	if strings.Contains(out, "msg\ninjected") || strings.Contains(out, "warn\nFAKE") || strings.Contains(out, "1.0\x1b") {
		t.Errorf("untrusted newline/control injection survived:\n%q", out)
	}
	for _, want := range []string{
		`\x1b[31mred\x07`,
		`\u0085line\x0d`,
		`risk \x1b[31mmsg\x07\x0ainjected`,
		`warn\x0aFAKE\x07\x7f\u0085`,
		`1.0\x1b[31m\x0aFAKE`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered output missing escaped form %q:\n%s", want, out)
		}
	}
}

func TestRenderSizeLimitAndErrors(t *testing.T) {
	big := strings.Repeat("x", MaxReviewBytes+1)
	review, err := NewReview(ReviewInput{
		Pkgbase:      "demo",
		Commit:       presentCommitA,
		CommitOrigin: CommitExplicit,
		Files:        []File{diffFile("a.txt", ModeRegular, diffHashA)},
		Diff:         Diff{Files: []FileDiff{{Path: "a.txt", Unified: big}}},
	})
	if err != nil {
		t.Fatalf("NewReview() error = %v", err)
	}
	var buf bytes.Buffer
	err = review.RenderText(&buf)
	if !errors.Is(err, ErrReviewTooLarge) {
		t.Fatalf("RenderText() error = %v, want ErrReviewTooLarge", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("failed RenderText wrote %d partial bytes", buf.Len())
	}

	small, err := NewReview(ReviewInput{
		Pkgbase:      "demo",
		Commit:       presentCommitA,
		CommitOrigin: CommitExplicit,
		Files:        []File{diffFile("a.txt", ModeRegular, diffHashA)},
	})
	if err != nil {
		t.Fatalf("NewReview() error = %v", err)
	}
	if err := small.RenderText(failWriter{}); err == nil || !strings.Contains(err.Error(), "render review") {
		t.Fatalf("RenderText(failWriter) error = %v, want write error", err)
	}
	if err := small.RenderText(nil); err == nil {
		t.Fatal("RenderText(nil writer) must error")
	}
	var nilReview *Review
	if err := nilReview.RenderText(&buf); err == nil {
		t.Fatal("nil Review.RenderText must error")
	}
}
