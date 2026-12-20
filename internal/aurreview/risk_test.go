package aurreview

import (
	"reflect"
	"strings"
	"testing"

	"pscku/internal/aurbuild"
)

func riskParseSRCINFO(t *testing.T, text string) *aurbuild.SRCINFO {
	t.Helper()
	info, err := aurbuild.ParseSRCINFO(strings.NewReader(text))
	if err != nil {
		t.Fatalf("ParseSRCINFO() error = %v", err)
	}
	return info
}

func riskHas(findings []RiskFinding, code string, severity RiskSeverity, path string) bool {
	for _, f := range findings {
		if f.Code == code && f.Severity == severity && f.Path == path {
			return true
		}
	}
	return false
}

func TestHighlightRisksFilesAndSRCINFO(t *testing.T) {
	files := []File{
		diffFile("demo.install", ModeRegular, diffHashA),
		diffFile("hooks/99-demo.hook", ModeRegular, diffHashA),
		diffFile("patches/fix.diff", ModeRegular, diffHashA),
		diffFile("run.sh", ModeExecutable, diffHashA),
		diffFile("script.sh", ModeRegular, diffHashA),
		diffFile("readme.txt", ModeRegular, diffHashA),
	}
	contents := map[string][]byte{
		"script.sh": []byte("#!/bin/sh\necho hi\n"),
		"run.sh":    []byte("echo hi\n"),
	}
	info := riskParseSRCINFO(t, `pkgbase = demo
pkgver = 1.0
pkgrel = 1
source = git+https://alice:s3cret@example.com/demo.git?token=QUERY#frag
source = https://example.com/file.tar.gz?X-Amz-Signature=QUERY
source = /abs/path?token=ABS
source = file:///local/file?token=FILE
source = ../rel
source = ~/home
md5sums = 1111 2222 3333 4444 5555 6666
sha1sums = 1111 2222 3333 4444 5555 6666
sha224sums = 1111 2222 3333 4444 5555 6666
sha256sums = SKIP 2222 3333 4444 5555 6666
validpgpkeys = ABCDEF0123456789
install = demo.install
changelog = CHANGELOG
weird_key = value
`)
	facts := aurbuild.RiskFactsFromSRCINFO(info)
	got := HighlightRisks(RiskInput{Files: files, Contents: contents, SRCINFO: info, Facts: facts})

	checks := []struct {
		code     string
		severity RiskSeverity
		path     string
	}{
		{RiskCodeInstallFile, RiskSeverityHigh, "demo.install"},
		{RiskCodeHook, RiskSeverityHigh, "hooks/99-demo.hook"},
		{RiskCodePatch, RiskSeverityMedium, "patches/fix.diff"},
		{RiskCodeExecutable, RiskSeverityMedium, "run.sh"},
		{RiskCodeShebang, RiskSeverityMedium, "script.sh"},
		{RiskCodeSkipChecksum, RiskSeverityHigh, ".SRCINFO"},
		{RiskCodeWeakChecksum, RiskSeverityHigh, ".SRCINFO"},
		{RiskCodeVCSSource, RiskSeverityMedium, ".SRCINFO"},
		{RiskCodeLocalSource, RiskSeverityHigh, ".SRCINFO"},
		{RiskCodeValidPGPKeys, RiskSeverityMedium, ".SRCINFO"},
		{RiskCodeInstallField, RiskSeverityMedium, ".SRCINFO"},
		{RiskCodeChangelogField, RiskSeverityMedium, ".SRCINFO"},
		{RiskCodeUnknownKey, RiskSeverityLow, ".SRCINFO"},
	}
	for _, check := range checks {
		if !riskHas(got, check.code, check.severity, check.path) {
			t.Errorf("missing risk %s/%s at %s in %+v", check.code, check.severity, check.path, got)
		}
	}
	if riskHas(got, RiskCodeChecksumCount, RiskSeverityMedium, ".SRCINFO") {
		t.Errorf("matching checksum/source counts must not report mismatch: %+v", got)
	}
	weakCount := 0
	for _, f := range got {
		if f.Code == RiskCodeWeakChecksum {
			weakCount++
		}
	}
	if weakCount != 3 {
		t.Errorf("weak checksum findings = %d, want 3 (md5/sha1/sha224)", weakCount)
	}

	// Messages must not contain raw credentials, userinfo, queries, or fragments.
	for _, f := range got {
		for _, forbidden := range []string{"s3cret", "alice", "QUERY", "X-Amz", "token=", "?token", "#frag", "ABS", "FILE"} {
			if strings.Contains(f.Message, forbidden) {
				t.Errorf("risk message leaks %q: %s", forbidden, f.Message)
			}
		}
		if strings.ContainsAny(f.Message, "\x1b\x00") {
			t.Errorf("risk message contains raw control: %q", f.Message)
		}
	}
	foundVCS := false
	for _, f := range got {
		if f.Code == RiskCodeVCSSource {
			foundVCS = true
			if !strings.Contains(f.Message, "git+https://example.com/demo.git") {
				t.Errorf("VCS redaction unexpected: %s", f.Message)
			}
		}
	}
	if !foundVCS {
		t.Fatal("VCS source finding missing")
	}

	// Deterministic ordering and input-order independence.
	for i := 1; i < len(got); i++ {
		if compareRiskFindings(got[i-1], got[i]) > 0 {
			t.Fatalf("findings not sorted at %d: %+v then %+v", i, got[i-1], got[i])
		}
	}
	reversed := []File{files[5], files[4], files[3], files[2], files[1], files[0]}
	got2 := HighlightRisks(RiskInput{Files: reversed, Contents: contents, SRCINFO: info, Facts: facts})
	if !reflect.DeepEqual(got, got2) {
		t.Fatalf("HighlightRisks not deterministic:\n%+v\n%+v", got, got2)
	}

	// Facts are derived when only SRCINFO is supplied.
	got3 := HighlightRisks(RiskInput{Files: files, Contents: contents, SRCINFO: info})
	if !reflect.DeepEqual(got, got3) {
		t.Fatalf("HighlightRisks without explicit Facts differs:\n%+v\n%+v", got, got3)
	}
}

func TestHighlightRisksChecksumMismatchAndLimits(t *testing.T) {
	info := riskParseSRCINFO(t, `pkgbase = demo
pkgver = 1
source = https://example.com/a
source = https://example.com/b
sha256sums = aaa bbb
sha512sums = aaa
md5sums = aaa bbb
`)
	got := HighlightRisks(RiskInput{SRCINFO: info, Facts: aurbuild.RiskFactsFromSRCINFO(info)})
	mismatch := 0
	for _, f := range got {
		if f.Code == RiskCodeChecksumCount {
			mismatch++
			if f.Severity != RiskSeverityMedium || f.Path != ".SRCINFO" {
				t.Errorf("mismatch finding = %+v", f)
			}
			if !strings.Contains(f.Message, "sha512sums") || !strings.Contains(f.Message, "1 values for 2 sources") {
				t.Errorf("mismatch message = %q", f.Message)
			}
		}
	}
	if mismatch != 1 {
		t.Fatalf("checksum mismatch findings = %d, want 1: %+v", mismatch, got)
	}

	// Without source facts, checksum counts are not determinable.
	noSources := riskParseSRCINFO(t, "pkgbase = demo\npkgver = 1\nsha256sums = aaa\n")
	for _, f := range HighlightRisks(RiskInput{SRCINFO: noSources, Facts: aurbuild.RiskFactsFromSRCINFO(noSources)}) {
		if f.Code == RiskCodeChecksumCount {
			t.Fatalf("must not report mismatch without source counts: %+v", f)
		}
	}

	if got := HighlightRisks(RiskInput{}); len(got) != 0 {
		t.Fatalf("empty input risks = %+v, want none", got)
	}
}

func TestHighlightRisksUnknownKeysAndExecutables(t *testing.T) {
	files := []File{
		diffFile("hooks/a", ModeRegular, diffHashA),
		diffFile("tool", ModeExecutable, diffHashA),
		diffFile("quiet.txt", ModeRegular, diffHashA),
	}
	contents := map[string][]byte{
		"tool":      []byte("#!/bin/bash\n"),
		"quiet.txt": []byte("plain text\n"),
	}
	info := riskParseSRCINFO(t, "pkgbase = demo\npkgver = 1\nz_key = 1\na_key = 2\n")
	got := HighlightRisks(RiskInput{
		Files:    files,
		Contents: contents,
		SRCINFO:  info,
		Facts:    aurbuild.RiskFactsFromSRCINFO(info),
	})
	if !riskHas(got, RiskCodeHook, RiskSeverityHigh, "hooks/a") {
		t.Errorf("hooks dir risk missing: %+v", got)
	}
	if !riskHas(got, RiskCodeExecutable, RiskSeverityMedium, "tool") {
		t.Errorf("executable risk missing: %+v", got)
	}
	if riskHas(got, RiskCodeShebang, RiskSeverityMedium, "tool") {
		t.Errorf("executable script should not duplicate shebang finding: %+v", got)
	}
	var unknown []string
	for _, f := range got {
		if f.Code == RiskCodeUnknownKey {
			unknown = append(unknown, f.Message)
		}
		if f.Path == "quiet.txt" {
			t.Errorf("plain file unexpectedly flagged: %+v", f)
		}
	}
	if len(unknown) != 2 || !strings.Contains(unknown[0], "a_key") || !strings.Contains(unknown[1], "z_key") {
		t.Errorf("unknown keys = %v", unknown)
	}
}

func TestRedactSource(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"https://user:pass@example.com/path?token=secret#frag", "https://example.com/path"},
		{"git+https://user:pass@example.com/repo.git?x=1", "git+https://example.com/repo.git"},
		{"https://user:pass@/path?secret=x", "https://<redacted>/path"},
		{"ssh://git@example.com/repo", "ssh://example.com/repo"},
		{"file:///abs/file?token=x", "file:/abs/file"},
		{"local.patch?token=x", "local.patch"},
		{"name::https://u:p@example.com/a?q=1", "https://example.com/a"},
	}
	for _, tc := range cases {
		got := redactSource(tc.raw)
		if got != tc.want {
			t.Errorf("redactSource(%q) = %q, want %q", tc.raw, got, tc.want)
		}
		for _, forbidden := range []string{"user", "pass", "secret", "token", "q=1", "u:p"} {
			if strings.Contains(got, forbidden) {
				t.Errorf("redactSource(%q) leaked %q: %q", tc.raw, forbidden, got)
			}
		}
	}
}
