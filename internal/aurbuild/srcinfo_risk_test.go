package aurbuild

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestRiskFactsFromSRCINFO(t *testing.T) {
	info := parseSRCINFOForTest(t, `pkgbase = demo-base
pkgver = 1.0
pkgrel = 1
source = https://example.com/demo.tar.gz
source = local.patch
source_x86_64 = https://example.com/demo-x86_64.tar.gz
source_aarch64 = https://example.com/demo-aarch64.tar.gz
md5sums = oldweak
sha1sums = weak1
sha224sums = h224
sha256sums = abc123 SKIP
sha256sums_x86_64 = def456
sha384sums = h384
sha512sums_aarch64 = armhash
validpgpkeys = ABCDEF1234
validpgpkeys = 1234ABCDEF
install = demo.install
changelog = ChangeLog
zz_unknown = z
aa_unknown = a
pkgname = demo
source = pkg-local.tar.gz
sha256sums = pkgSKIP  	 pkgHash
install = demo-sub.install
aa_unknown = a2
`)

	got := RiskFactsFromSRCINFO(info)
	want := RiskFacts{
		Sources: []FieldValue{
			{Package: "demo-base", Key: "source", Value: "https://example.com/demo.tar.gz"},
			{Package: "demo-base", Key: "source", Value: "local.patch"},
			{Package: "demo-base", Key: "source_aarch64", Value: "https://example.com/demo-aarch64.tar.gz"},
			{Package: "demo-base", Key: "source_x86_64", Value: "https://example.com/demo-x86_64.tar.gz"},
			{Package: "demo", Key: "source", Value: "pkg-local.tar.gz"},
		},
		ValidPGPKeys: []FieldValue{
			{Package: "demo-base", Key: "validpgpkeys", Value: "ABCDEF1234"},
			{Package: "demo-base", Key: "validpgpkeys", Value: "1234ABCDEF"},
		},
		InstallScripts: []FieldValue{
			{Package: "demo-base", Key: "install", Value: "demo.install"},
			{Package: "demo", Key: "install", Value: "demo-sub.install"},
		},
		Changelog: []FieldValue{
			{Package: "demo-base", Key: "changelog", Value: "ChangeLog"},
		},
		Checksums: []ChecksumField{
			{Package: "demo-base", Key: "md5sums", Algorithm: "md5", Values: []string{"oldweak"}},
			{Package: "demo-base", Key: "sha1sums", Algorithm: "sha1", Values: []string{"weak1"}},
			{Package: "demo-base", Key: "sha224sums", Algorithm: "sha224", Values: []string{"h224"}},
			{Package: "demo-base", Key: "sha256sums", Algorithm: "sha256", Values: []string{"abc123", "SKIP"}},
			{Package: "demo-base", Key: "sha256sums_x86_64", Algorithm: "sha256", Architecture: "x86_64", Values: []string{"def456"}},
			{Package: "demo-base", Key: "sha384sums", Algorithm: "sha384", Values: []string{"h384"}},
			{Package: "demo-base", Key: "sha512sums_aarch64", Algorithm: "sha512", Architecture: "aarch64", Values: []string{"armhash"}},
			{Package: "demo", Key: "sha256sums", Algorithm: "sha256", Values: []string{"pkgSKIP", "pkgHash"}},
		},
		UnknownKeys: []string{"aa_unknown", "zz_unknown"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("RiskFacts mismatch\n got: %#v\nwant: %#v", got, want)
	}
	if got2 := RiskFactsFromSRCINFO(info); !reflect.DeepEqual(got, got2) {
		t.Fatalf("RiskFactsFromSRCINFO not deterministic:\n first: %#v\nsecond: %#v", got, got2)
	}
}

func TestRiskFactsFromSRCINFOInvalidSuffixesAreUnknownKeys(t *testing.T) {
	info := &SRCINFO{
		Pkgbase: "base",
		Unknown: map[string][]string{
			"source_":                {"empty-suffix"},
			"sha256sums_bad/arch":    {"bad-suffix"},
			"sha256sums_x86_64":      {"good"},
			"source_valid-arch_name": {"ok"},
		},
	}
	got := RiskFactsFromSRCINFO(info)
	if len(got.Checksums) != 1 || got.Checksums[0].Key != "sha256sums_x86_64" || got.Checksums[0].Architecture != "x86_64" {
		t.Fatalf("unexpected checksums: %#v", got.Checksums)
	}
	if len(got.Sources) != 1 || got.Sources[0].Key != "source_valid-arch_name" {
		t.Fatalf("unexpected sources: %#v", got.Sources)
	}
	wantUnknown := []string{"sha256sums_bad/arch", "source_"}
	if !reflect.DeepEqual(got.UnknownKeys, wantUnknown) {
		t.Fatalf("UnknownKeys = %#v, want %#v", got.UnknownKeys, wantUnknown)
	}
}

func TestRiskFactsFromSRCINFOCaps(t *testing.T) {
	sourceValues := make([]string, 0, maxRiskFieldEntries+10)
	pgpValues := make([]string, 0, maxRiskFieldEntries+10)
	installValues := make([]string, 0, maxRiskFieldEntries+10)
	changelogValues := make([]string, 0, maxRiskFieldEntries+10)
	for i := 0; i < maxRiskFieldEntries+10; i++ {
		sourceValues = append(sourceValues, fmt.Sprintf("source-%d", i))
		pgpValues = append(pgpValues, fmt.Sprintf("key-%d", i))
		installValues = append(installValues, fmt.Sprintf("install-%d", i))
		changelogValues = append(changelogValues, fmt.Sprintf("change-%d", i))
	}
	checksumTokens := make([]string, 0, maxRiskChecksumValues+10)
	for i := 0; i < maxRiskChecksumValues+10; i++ {
		checksumTokens = append(checksumTokens, fmt.Sprintf("hash-%d", i))
	}

	info := &SRCINFO{
		Pkgbase: "caps",
		Unknown: map[string][]string{
			"source":       sourceValues,
			"validpgpkeys": pgpValues,
			"install":      installValues,
			"changelog":    changelogValues,
			"sha256sums":   {strings.Join(checksumTokens, " ")},
		},
	}
	for i := 0; i < maxRiskChecksumFields+5; i++ {
		info.Unknown[fmt.Sprintf("sha256sums_a%03d", i)] = []string{"v"}
	}
	for i := 0; i < maxRiskUnknownKeys+10; i++ {
		info.Unknown[fmt.Sprintf("u%03d", i)] = []string{"x"}
	}

	got := RiskFactsFromSRCINFO(info)
	if len(got.Sources) != maxRiskFieldEntries {
		t.Fatalf("Sources len = %d, want %d", len(got.Sources), maxRiskFieldEntries)
	}
	if got.Sources[0].Value != "source-0" || got.Sources[len(got.Sources)-1].Value != fmt.Sprintf("source-%d", maxRiskFieldEntries-1) {
		t.Fatalf("Sources order/cap unexpected: first=%q last=%q", got.Sources[0].Value, got.Sources[len(got.Sources)-1].Value)
	}
	if len(got.ValidPGPKeys) != maxRiskFieldEntries {
		t.Fatalf("ValidPGPKeys len = %d, want %d", len(got.ValidPGPKeys), maxRiskFieldEntries)
	}
	if len(got.InstallScripts) != maxRiskFieldEntries {
		t.Fatalf("InstallScripts len = %d, want %d", len(got.InstallScripts), maxRiskFieldEntries)
	}
	if len(got.Changelog) != maxRiskFieldEntries {
		t.Fatalf("Changelog len = %d, want %d", len(got.Changelog), maxRiskFieldEntries)
	}
	if len(got.Checksums) != maxRiskChecksumFields {
		t.Fatalf("Checksums len = %d, want %d", len(got.Checksums), maxRiskChecksumFields)
	}
	var baseChecksum *ChecksumField
	for i := range got.Checksums {
		if got.Checksums[i].Package == "caps" && got.Checksums[i].Key == "sha256sums" {
			baseChecksum = &got.Checksums[i]
			break
		}
	}
	if baseChecksum == nil {
		t.Fatalf("base sha256sums field missing from capped checksums: %#v", got.Checksums[:3])
	}
	if len(baseChecksum.Values) != maxRiskChecksumValues {
		t.Fatalf("checksum values len = %d, want %d", len(baseChecksum.Values), maxRiskChecksumValues)
	}
	if baseChecksum.Values[0] != "hash-0" || baseChecksum.Values[len(baseChecksum.Values)-1] != fmt.Sprintf("hash-%d", maxRiskChecksumValues-1) {
		t.Fatalf("checksum order/cap unexpected: first=%q last=%q", baseChecksum.Values[0], baseChecksum.Values[len(baseChecksum.Values)-1])
	}
	if len(got.UnknownKeys) != maxRiskUnknownKeys {
		t.Fatalf("UnknownKeys len = %d, want %d", len(got.UnknownKeys), maxRiskUnknownKeys)
	}
	if got.UnknownKeys[0] != "u000" || got.UnknownKeys[len(got.UnknownKeys)-1] != fmt.Sprintf("u%03d", maxRiskUnknownKeys-1) {
		t.Fatalf("UnknownKeys sorted/capped unexpected: first=%q last=%q", got.UnknownKeys[0], got.UnknownKeys[len(got.UnknownKeys)-1])
	}
	if got2 := RiskFactsFromSRCINFO(info); !reflect.DeepEqual(got, got2) {
		t.Fatalf("capped RiskFactsFromSRCINFO not deterministic")
	}
}

func TestRiskFactsFromSRCINFONil(t *testing.T) {
	if got := RiskFactsFromSRCINFO(nil); !reflect.DeepEqual(got, RiskFacts{}) {
		t.Fatalf("RiskFactsFromSRCINFO(nil) = %#v, want zero value", got)
	}
}

func TestClassifySource(t *testing.T) {
	cases := []struct {
		raw      string
		kind     string
		scheme   string
		host     string
		path     string
		hasUser  bool
		hasQuery bool
		hasFrag  bool
	}{
		{"https://example.com/pkg.tar.gz", SourceKindRemote, "https", "example.com", "/pkg.tar.gz", false, false, false},
		{"http://example.com", SourceKindRemote, "http", "example.com", "", false, false, false},
		{"https://user:pass@example.com:8443/a/b?x=1#frag", SourceKindRemote, "https", "example.com:8443", "/a/b", true, true, true},
		{"HTTPS://Example.COM/A", SourceKindRemote, "https", "Example.COM", "/A", false, false, false},
		{"git+https://user@example.com/repo.git", SourceKindVCS, "git+https", "example.com", "/repo.git", true, false, false},
		{"git+ssh://git@github.com:22/foo/bar.git", SourceKindVCS, "git+ssh", "github.com:22", "/foo/bar.git", true, false, false},
		{"svn+https://example.com/svn/trunk", SourceKindVCS, "svn+https", "example.com", "/svn/trunk", false, false, false},
		{"hg+https://example.com/hg", SourceKindVCS, "hg+https", "example.com", "/hg", false, false, false},
		{"bzr+ssh://example.com/branch", SourceKindVCS, "bzr+ssh", "example.com", "/branch", false, false, false},
		{"git://example.com/repo", SourceKindVCS, "git", "example.com", "/repo", false, false, false},
		{"ssh://git@example.com/repo", SourceKindVCS, "ssh", "example.com", "/repo", true, false, false},
		{"src.tar.gz::https://user:secret@example.com/src.tar.gz?token=abc#frag", SourceKindRemote, "https", "example.com", "/src.tar.gz", true, true, true},
		{"src.tar.gz::git+https://example.com/repo", SourceKindVCS, "git+https", "example.com", "/repo", false, false, false},
		{"https://[::1]:8443/x", SourceKindRemote, "https", "[::1]:8443", "/x", false, false, false},
		{"file:///tmp/src.tar.gz", SourceKindLocal, "file", "", "/tmp/src.tar.gz", false, false, false},
		{"file://localhost/tmp/src.tar.gz", SourceKindLocal, "file", "localhost", "/tmp/src.tar.gz", false, false, false},
		{"file:/tmp/src.tar.gz", SourceKindLocal, "file", "", "/tmp/src.tar.gz", false, false, false},
		{"/abs/path.tar.gz", SourceKindLocal, "", "", "/abs/path.tar.gz", false, false, false},
		{"./rel/path", SourceKindLocal, "", "", "./rel/path", false, false, false},
		{"../up/path", SourceKindLocal, "", "", "../up/path", false, false, false},
		{"~/home/path", SourceKindLocal, "", "", "~/home/path", false, false, false},
		{"plain.tar.gz", SourceKindLocal, "", "", "plain.tar.gz", false, false, false},
		{"foo::bar.patch", SourceKindLocal, "", "", "bar.patch", false, false, false},
		{"?query", SourceKindLocal, "", "", "", false, true, false},
		{"#frag", SourceKindLocal, "", "", "", false, false, true},
		{"", SourceKindUnknown, "", "", "", false, false, false},
		{"ftp://example.com/file", SourceKindUnknown, "ftp", "example.com", "/file", false, false, false},
		{"://bad", SourceKindUnknown, "", "bad", "", false, false, false},
		{"https://user@example.com/path", SourceKindRemote, "https", "example.com", "/path", true, false, false},
		{"https://example.com/a/@user", SourceKindRemote, "https", "example.com", "/a/@user", false, false, false},
		{"file://", SourceKindLocal, "file", "", "", false, false, false},
		{"git+file:///srv/repo", SourceKindVCS, "git+file", "", "/srv/repo", false, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			got := ClassifySource(tc.raw)
			want := SourceClass{
				Raw:      tc.raw,
				Kind:     tc.kind,
				Scheme:   tc.scheme,
				Host:     tc.host,
				Path:     tc.path,
				HasUser:  tc.hasUser,
				HasQuery: tc.hasQuery,
				HasFrag:  tc.hasFrag,
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("ClassifySource(%q)\n got: %#v\nwant: %#v", tc.raw, got, want)
			}
			if got.HasUser && strings.Contains(got.Host, "user") {
				t.Fatalf("ClassifySource(%q) leaked userinfo into Host %q", tc.raw, got.Host)
			}
			if got.HasUser && strings.Contains(got.Host, "pass") {
				t.Fatalf("ClassifySource(%q) leaked password into Host %q", tc.raw, got.Host)
			}
		})
	}
}
