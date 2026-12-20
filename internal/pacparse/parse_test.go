package pacparse

import (
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

func stringPtr(s string) *string { return &s }

func requireNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func requireErrorKind(t *testing.T, err error, line int, kinds ...error) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	if !errors.Is(err, ErrMalformed) {
		t.Fatalf("error %v does not wrap ErrMalformed", err)
	}
	for _, kind := range kinds {
		if kind != nil && !errors.Is(err, kind) {
			t.Fatalf("error %v does not wrap %v", err, kind)
		}
	}
	if line > 0 {
		var pe *ParseError
		if !errors.As(err, &pe) {
			t.Fatalf("error %T is not *ParseError", err)
		}
		if pe.Line != line {
			t.Fatalf("error line = %d, want %d (%v)", pe.Line, line, err)
		}
	}
}

func TestValidateNamesAndReasons(t *testing.T) {
	validNames := []string{
		"a", "linux", "gcc-libs", "python-pip", "0ad", "foo@bar", "foo.bar_baz+1-2",
		"Upper-Case", "@scope", "_under", "+plus", strings.Repeat("a", 255),
	}
	for _, name := range validNames {
		if err := ValidatePackageName(name); err != nil {
			t.Errorf("ValidatePackageName(%q) = %v, want nil", name, err)
		}
	}
	invalidNames := []string{
		"", "-foo", ".foo", "foo/bar", "foo bar", "foo\nbar", "foo!", strings.Repeat("a", 256),
	}
	for _, name := range invalidNames {
		err := ValidatePackageName(name)
		if !errors.Is(err, ErrInvalidName) {
			t.Errorf("ValidatePackageName(%q) = %v, want ErrInvalidName", name, err)
		}
	}

	if err := ValidateRepositoryName(strings.Repeat("r", 64)); err != nil {
		t.Errorf("64-byte repository rejected: %v", err)
	}
	if err := ValidateRepositoryName(strings.Repeat("r", 65)); !errors.Is(err, ErrInvalidRepository) {
		t.Errorf("65-byte repository error = %v, want ErrInvalidRepository", err)
	}
	for _, repo := range []string{"", "-repo", ".repo", "repo/name", "repo name"} {
		if err := ValidateRepositoryName(repo); !errors.Is(err, ErrInvalidRepository) {
			t.Errorf("ValidateRepositoryName(%q) = %v, want ErrInvalidRepository", repo, err)
		}
	}

	cases := []struct {
		raw  string
		want InstallReason
	}{
		{"Explicitly installed", InstallReasonExplicit},
		{"Installed as a dependency for another package", InstallReasonDependency},
		{"Unknown", InstallReasonUnknown},
		{"explicit", InstallReasonExplicit},
		{"dependency", InstallReasonDependency},
		{"unknown", InstallReasonUnknown},
		{"Localized or future text", InstallReasonUnknown},
		{"", InstallReasonUnknown},
	}
	for _, tc := range cases {
		if got := ParseInstallReason(tc.raw); got != tc.want {
			t.Errorf("ParseInstallReason(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestParseSearchHeaderValid(t *testing.T) {
	cases := []struct {
		name string
		line string
		want SearchRecord
	}{
		{
			name: "minimal",
			line: "core/base 3-3",
			want: SearchRecord{Repository: "core", Name: "base", Version: "3-3"},
		},
		{
			name: "groups then installed real order",
			line: "extra/xf86-input-libinput 1.5.0-3 (xorg-drivers xorg) [installed]",
			want: SearchRecord{
				Repository: "extra", Name: "xf86-input-libinput", Version: "1.5.0-3",
				Groups: []string{"xorg-drivers", "xorg"}, Installed: true, InstalledVersion: "1.5.0-3",
			},
		},
		{
			name: "installed version",
			line: "core/linux 7.3.9.arch1-1 [installed: 7.3.8.arch1-1]",
			want: SearchRecord{
				Repository: "core", Name: "linux", Version: "7.3.9.arch1-1",
				Installed: true, InstalledVersion: "7.3.8.arch1-1",
			},
		},
		{
			name: "installed then groups conceptual order",
			line: "extra/foo 1:2.0-1~rc1+git [installed] (g1 g2)",
			want: SearchRecord{
				Repository: "extra", Name: "foo", Version: "1:2.0-1~rc1+git",
				Groups: []string{"g1", "g2"}, Installed: true, InstalledVersion: "1:2.0-1~rc1+git",
			},
		},
		{
			name: "special package name",
			line: "custom_repo/foo@bar.baz_qux+1 20260101-1",
			want: SearchRecord{Repository: "custom_repo", Name: "foo@bar.baz_qux+1", Version: "20260101-1"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseSearchHeader(tc.line)
			requireNoErr(t, err)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ParseSearchHeader(%q)\n got: %#v\nwant: %#v", tc.line, got, tc.want)
			}
			if got.Description != nil {
				t.Fatalf("header parser inferred a description: %q", *got.Description)
			}
		})
	}
}

func TestParseSearchHeaderInvalid(t *testing.T) {
	cases := []struct {
		name string
		line string
		kind error
	}{
		{"empty", "", ErrMalformed},
		{"no space", "core/base", ErrMalformed},
		{"leading space", " core/base 3-3", ErrMalformed},
		{"trailing space", "core/base 3-3 ", ErrMalformed},
		{"double space", "core/base  3-3", ErrMalformed},
		{"missing repo", "/base 3-3", ErrMalformed},
		{"missing name", "core/ 3-3", ErrMalformed},
		{"extra slash", "core/a/b 3-3", ErrMalformed},
		{"invalid repo", "-core/base 3-3", ErrInvalidRepository},
		{"invalid name", "core/.base 3-3", ErrInvalidName},
		{"invalid version", "core/base 3-3!", ErrInvalidVersion},
		{"empty group list", "core/base 3-3 ()", ErrMalformed},
		{"space group list", "core/base 3-3 ( )", ErrMalformed},
		{"double space group", "core/base 3-3 (a  b)", ErrMalformed},
		{"unclosed group", "core/base 3-3 (a", ErrMalformed},
		{"invalid group", "core/base 3-3 (a/b)", ErrInvalidName},
		{"duplicate groups", "core/base 3-3 (a) (b)", ErrMalformed},
		{"empty installed version", "core/base 3-3 [installed: ]", ErrMalformed},
		{"installed no space", "core/base 3-3 [installed:1.0]", ErrMalformed},
		{"duplicate installed", "core/base 3-3 [installed] [installed]", ErrMalformed},
		{"unclosed installed", "core/base 3-3 [installed", ErrMalformed},
		{"unknown suffix", "core/base 3-3 extra", ErrMalformed},
		{"trailing suffix junk", "core/base 3-3 [installed]junk", ErrMalformed},
		{"control", "core/base 3-3\x1b[31m", ErrControlChar},
		{"invalid utf8", "core/base 3-3\xff", ErrInvalidUTF8},
		{"oversized", "core/base " + strings.Repeat("1", MaxLineBytes), ErrLineTooLong},
		{"too many groups", "core/base 3-3 (" + strings.Repeat("g ", 257) + "g)", ErrTooManyGroups},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseSearchHeader(tc.line)
			requireErrorKind(t, err, 0, tc.kind)
		})
	}
}

func TestParseSearchFull(t *testing.T) {
	input := "" +
		"core/base 3-3 [installed]\n" +
		"    Minimal package set to define a basic Arch Linux installation\n" +
		"extra/xf86-input-libinput 1.5.0-3 (xorg-drivers xorg) [installed]\n" +
		"    X.org libinput input driver\n" +
		"core/linux 7.3.9.arch1-1 [installed: 7.3.8.arch1-1]\n" +
		"    The Linux kernel and modules\n" +
		"extra/foo 1.0 [installed] (g1 g2)\n" +
		"    Multi-line wrapped\n" +
		"    description here\n" +
		"extra/dup 1.0\n" +
		"    duplicate from extra\n" +
		"core/dup 2.0\n" +
		"    duplicate from core\n" +
		"extra/empty-desc 1-1\n" +
		"    \n"

	got, err := ParseSearch(input)
	requireNoErr(t, err)
	if len(got) != 7 {
		t.Fatalf("len(records) = %d, want 7", len(got))
	}

	if got[0].Repository != "core" || got[0].Name != "base" || got[0].Version != "3-3" || !got[0].Installed || got[0].InstalledVersion != "3-3" {
		t.Fatalf("unexpected first record: %#v", got[0])
	}
	if got[0].Description == nil || *got[0].Description != "Minimal package set to define a basic Arch Linux installation" {
		t.Fatalf("unexpected first description: %#v", got[0].Description)
	}
	if !reflect.DeepEqual(got[1].Groups, []string{"xorg-drivers", "xorg"}) {
		t.Fatalf("groups = %#v", got[1].Groups)
	}
	if got[2].InstalledVersion != "7.3.8.arch1-1" || got[2].Version != "7.3.9.arch1-1" {
		t.Fatalf("installed version not preserved raw: %#v", got[2])
	}
	if got[3].Description == nil || *got[3].Description != "Multi-line wrapped description here" {
		t.Fatalf("wrapped description = %#v", got[3].Description)
	}
	if got[4].Name != "dup" || got[4].Repository != "extra" || got[5].Name != "dup" || got[5].Repository != "core" {
		t.Fatalf("duplicate records were collapsed or reordered: %#v %#v", got[4], got[5])
	}
	if got[6].Description == nil || *got[6].Description != "" {
		t.Fatalf("empty description = %#v, want pointer to empty string", got[6].Description)
	}

	// Empty, leading/trailing blank input is an empty non-nil result.
	empty, err := ParseSearch("\n\n")
	requireNoErr(t, err)
	if empty == nil || len(empty) != 0 {
		t.Fatalf("empty ParseSearch = %#v, want non-nil empty slice", empty)
	}
}

func TestParseSearchInvalidAndBoundaries(t *testing.T) {
	boundaryDesc := "core/base 3-3\n    " + strings.Repeat("a", MaxLineBytes-4)
	got, err := ParseSearch(boundaryDesc)
	requireNoErr(t, err)
	if len(got) != 1 || got[0].Description == nil || len(*got[0].Description) != MaxLineBytes-4 {
		t.Fatalf("boundary description not preserved: len=%d", func() int {
			if len(got) == 1 && got[0].Description != nil {
				return len(*got[0].Description)
			}
			return -1
		}())
	}

	cases := []struct {
		name string
		in   string
		kind error
		line int
	}{
		{"missing description", "core/base 3-3\n", ErrMalformed, 1},
		{"description before header", "    orphan\n", ErrMalformed, 1},
		{"wrong indent", "core/base 3-3\n  desc\n", ErrMalformed, 2},
		{"malformed second header", "core/base 3-3\n    desc\nbad\n", ErrMalformed, 3},
		{"control in description", "core/base 3-3\n    desc\x1b[0m\n", ErrControlChar, 2},
		{"CRLF control", "core/base 3-3\r\n    desc\r\n", ErrControlChar, 1},
		{"NUL", "core/base 3-3\n    a\x00b\n", ErrControlChar, 2},
		{"invalid utf8", "core/base 3-3\n    desc \xff\n", ErrInvalidUTF8, 2},
		{"oversized line", "core/base 3-3\n    " + strings.Repeat("a", MaxLineBytes-3) + "\n", ErrLineTooLong, 2},
		{"oversized header", "core/base " + strings.Repeat("1", MaxLineBytes) + "\n    d\n", ErrLineTooLong, 1},
		{"header blank then next", "core/base 3-3\n\n    late desc\n", ErrMalformed, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseSearch(tc.in)
			requireErrorKind(t, err, tc.line, tc.kind)
		})
	}
}

func TestParseInfoSiBlock(t *testing.T) {
	input := "" +
		"Repository      : core\n" +
		"Name            : pacman\n" +
		"Version         : 7.1.0.r9.g54d9411-4\n" +
		"Description     : A library-based package manager with dependency support\n" +
		"Architecture    : x86_64\n" +
		"URL             : https://www.archlinux.org/pacman/\n" +
		"Licenses        : GPL-2.0-or-later\n" +
		"Groups          : None\n" +
		"Provides        : libalpm.so=16-64\n" +
		"Depends On      : bash  coreutils  curl  libcurl.so=4-64\n" +
		"Optional Deps   : base-devel: required to use makepkg\n" +
		"                  perl-locale-gettext: translation support in makepkg-template\n" +
		"Conflicts With  : None\n" +
		"Replaces        : None\n" +
		"Download Size   : 969.97 KiB\n" +
		"Installed Size  : 5160.86 KiB\n" +
		"Packager        : Pierre Schmitz <pierre@archlinux.org>\n" +
		"Build Date      : Sat Oct 24 18:39:41 2026\n" +
		"Validated By    : SHA-256 Sum  Signature\n"

	recs, err := ParseInfo(input)
	requireNoErr(t, err)
	if len(recs) != 1 {
		t.Fatalf("len(recs) = %d, want 1", len(recs))
	}
	r := recs[0]
	if r.Repository != "core" || r.Name != "pacman" || r.Version != "7.1.0.r9.g54d9411-4" {
		t.Fatalf("core fields = %#v", r)
	}
	if r.Description == nil || *r.Description != "A library-based package manager with dependency support" {
		t.Fatalf("description = %#v", r.Description)
	}
	if r.Architecture != "x86_64" || r.URL != "https://www.archlinux.org/pacman/" {
		t.Fatalf("url/arch = %#v", r)
	}
	if !reflect.DeepEqual(r.Licenses, []string{"GPL-2.0-or-later"}) {
		t.Fatalf("licenses = %#v", r.Licenses)
	}
	if r.Groups == nil || len(r.Groups) != 0 {
		t.Fatalf("Groups None = %#v, want non-nil empty", r.Groups)
	}
	if !reflect.DeepEqual(r.Provides, []string{"libalpm.so=16-64"}) {
		t.Fatalf("provides = %#v", r.Provides)
	}
	if !reflect.DeepEqual(r.DependsOn, []string{"bash", "coreutils", "curl", "libcurl.so=4-64"}) {
		t.Fatalf("depends = %#v", r.DependsOn)
	}
	if !reflect.DeepEqual(r.OptionalDeps, []string{
		"base-devel: required to use makepkg",
		"perl-locale-gettext: translation support in makepkg-template",
	}) {
		t.Fatalf("optional deps = %#v", r.OptionalDeps)
	}
	if r.ConflictsWith == nil || len(r.ConflictsWith) != 0 || r.Replaces == nil || len(r.Replaces) != 0 {
		t.Fatalf("None lists = %#v %#v", r.ConflictsWith, r.Replaces)
	}
	if r.DownloadSize != "969.97 KiB" || r.InstalledSize != "5160.86 KiB" {
		t.Fatalf("sizes = %q %q", r.DownloadSize, r.InstalledSize)
	}
	if r.Packager != "Pierre Schmitz <pierre@archlinux.org>" || r.BuildDate != "Sat Oct 24 18:39:41 2026" {
		t.Fatalf("packager/date = %q %q", r.Packager, r.BuildDate)
	}
	if !reflect.DeepEqual(r.ValidatedBy, []string{"SHA-256 Sum", "Signature"}) {
		t.Fatalf("validated by = %#v", r.ValidatedBy)
	}
	if r.InstallReason != InstallReasonUnknown || r.InstallReasonText != "" {
		t.Fatalf("missing install reason inferred: %q %q", r.InstallReason, r.InstallReasonText)
	}
	if !r.HasField("Optional Deps") || r.HasField("Install Reason") {
		t.Fatalf("HasField mismatch")
	}
	f, ok := r.LookupField("Optional Deps")
	if !ok || f.Value != "base-devel: required to use makepkg" || !reflect.DeepEqual(f.Continuation, []string{"perl-locale-gettext: translation support in makepkg-template"}) {
		t.Fatalf("LookupField(Optional Deps) = %#v, %v", f, ok)
	}
	if len(r.Fields) != 18 || r.Fields[0].Label != "Repository" || r.Fields[len(r.Fields)-1].Label != "Validated By" {
		t.Fatalf("field order/count = %d first=%q last=%q", len(r.Fields), r.Fields[0].Label, r.Fields[len(r.Fields)-1].Label)
	}
}

func TestParseInfoSiiAndLocalReasons(t *testing.T) {
	sii := "" +
		"Repository      : core\n" +
		"Name            : pacman\n" +
		"Version         : 7.1.0.r9.g54d9411-4\n" +
		"Description     : None\n" +
		"Architecture    : x86_64\n" +
		"URL             : https://example.invalid/\n" +
		"Licenses        : GPL-2.0-or-later  MIT\n" +
		"Groups          : base  base-devel\n" +
		"Provides        : libalpm.so=16-64\n" +
		"Depends On      : bash  coreutils\n" +
		"Optional Deps   : None\n" +
		"Required By     : appstream-glib  arch-audit\n" +
		"Optional For    : osbuild\n" +
		"Conflicts With  : None\n" +
		"Replaces        : None\n" +
		"Download Size   : 969.97 KiB\n" +
		"Installed Size  : 5160.86 KiB\n" +
		"Packager        : Pierre Schmitz <pierre@archlinux.org>\n" +
		"Build Date      : Sat Oct 24 18:39:41 2026\n" +
		"MD5 Sum         : None\n" +
		"SHA-256 Sum     : e7b847d2989de38ec17ce9e2ca2a7b585ca61604dda0c73bc285b44005b234b1\n" +
		"Signatures      : 76A5EF9054449A5C\n" +
		"Extended Data   : pkgtype=pkg\n"
	explicit := "Name            : app\nVersion         : 1.0-1\nDescription     : Explicit\nInstall Reason  : Explicitly installed\n"
	dependency := "Name            : lib\nVersion         : 2.0-1\nDescription     : Library\nInstall Reason  : Installed as a dependency for another package\n"
	unrecognized := "Name            : odd\nVersion         : 3.0-1\nInstall Reason  : Future localized reason\n"
	absent := "Name            : bare\nVersion         : 4.0-1\n"
	// Same package repeated across two selectors remains two distinct records.
	input := sii + "\n" + explicit + "\n" + dependency + "\n" + unrecognized + "\n" + absent + "\n" + explicit

	recs, err := ParseInfo(input)
	requireNoErr(t, err)
	if len(recs) != 6 {
		t.Fatalf("len(recs) = %d, want 6", len(recs))
	}
	s := recs[0]
	if s.Description != nil {
		t.Fatalf("Description None parsed as %q, want nil", *s.Description)
	}
	if !reflect.DeepEqual(s.Licenses, []string{"GPL-2.0-or-later", "MIT"}) {
		t.Fatalf("licenses = %#v", s.Licenses)
	}
	if !reflect.DeepEqual(s.Groups, []string{"base", "base-devel"}) {
		t.Fatalf("groups = %#v", s.Groups)
	}
	if s.OptionalDeps == nil || len(s.OptionalDeps) != 0 {
		t.Fatalf("Optional Deps None = %#v", s.OptionalDeps)
	}
	if !reflect.DeepEqual(s.RequiredBy, []string{"appstream-glib", "arch-audit"}) ||
		!reflect.DeepEqual(s.OptionalFor, []string{"osbuild"}) {
		t.Fatalf("required/optional = %#v %#v", s.RequiredBy, s.OptionalFor)
	}
	if s.MD5Sum != "None" || s.SHA256Sum != "e7b847d2989de38ec17ce9e2ca2a7b585ca61604dda0c73bc285b44005b234b1" {
		t.Fatalf("sums = %q %q", s.MD5Sum, s.SHA256Sum)
	}
	if !reflect.DeepEqual(s.Signatures, []string{"76A5EF9054449A5C"}) || !reflect.DeepEqual(s.ExtendedData, []string{"pkgtype=pkg"}) {
		t.Fatalf("signatures/extended = %#v %#v", s.Signatures, s.ExtendedData)
	}

	if recs[1].InstallReason != InstallReasonExplicit || recs[1].InstallReasonText != "Explicitly installed" {
		t.Fatalf("explicit reason = %q/%q", recs[1].InstallReason, recs[1].InstallReasonText)
	}
	if recs[2].InstallReason != InstallReasonDependency || recs[2].InstallReasonText != "Installed as a dependency for another package" {
		t.Fatalf("dependency reason = %q/%q", recs[2].InstallReason, recs[2].InstallReasonText)
	}
	if recs[3].InstallReason != InstallReasonUnknown || recs[3].InstallReasonText != "Future localized reason" {
		t.Fatalf("unrecognized reason = %q/%q", recs[3].InstallReason, recs[3].InstallReasonText)
	}
	if recs[4].InstallReason != InstallReasonUnknown || recs[4].InstallReasonText != "" {
		t.Fatalf("absent reason = %q/%q", recs[4].InstallReason, recs[4].InstallReasonText)
	}
	if recs[5].Name != "app" || recs[5].Version != "1.0-1" {
		t.Fatalf("duplicate record lost: %#v", recs[5])
	}

	empty, err := ParseInfo("\n\n")
	requireNoErr(t, err)
	if empty == nil || len(empty) != 0 {
		t.Fatalf("empty ParseInfo = %#v", empty)
	}

	onlyRequired, err := ParseInfo("Name : foo\nVersion : 1:1.0-1~rc+git\n")
	requireNoErr(t, err)
	if len(onlyRequired) != 1 {
		t.Fatalf("len = %d", len(onlyRequired))
	}
	r := onlyRequired[0]
	if r.Licenses != nil || r.Description != nil || r.Repository != "" {
		t.Fatalf("absent fields were synthesized: %#v", r)
	}
	if r.Version != "1:1.0-1~rc+git" {
		t.Fatalf("raw version not preserved: %q", r.Version)
	}
}

func TestParseInfoInvalidAndBoundaries(t *testing.T) {
	base := "Name : foo\nVersion : 1.0-1\n"
	boundary := "Name : foo\nVersion : 1.0-1\nDescription : " + strings.Repeat("a", MaxLineBytes-len("Description : "))
	rec, err := ParseInfoBlock(boundary)
	requireNoErr(t, err)
	if rec.Description == nil || len(*rec.Description) != MaxLineBytes-len("Description : ") {
		t.Fatalf("boundary description not preserved")
	}

	name255 := strings.Repeat("a", 255)
	rec, err = ParseInfoBlock("Name : " + name255 + "\nVersion : 1.0\n")
	requireNoErr(t, err)
	if rec.Name != name255 {
		t.Fatalf("255-byte name not preserved")
	}
	repo64 := strings.Repeat("r", 64)
	rec, err = ParseInfoBlock("Repository : " + repo64 + "\nName : foo\nVersion : 1.0\n")
	requireNoErr(t, err)
	if rec.Repository != repo64 {
		t.Fatalf("64-byte repo not preserved")
	}

	cases := []struct {
		name string
		in   string
		kind error
		line int
	}{
		{"no colon", "Name foo\nVersion : 1\n", ErrMalformed, 1},
		{"empty label", ": foo\nName : foo\nVersion : 1\n", ErrMalformed, 1},
		{"no space after colon", "Name:foo\nVersion : 1\n", ErrMalformed, 1},
		{"bad label digit start", "1Name : foo\nName : foo\nVersion : 1\n", ErrMalformed, 1},
		{"bad label underscore", "Na_me : foo\nName : foo\nVersion : 1\n", ErrMalformed, 1},
		{"bad label double space", "Bad  Label : foo\nName : foo\nVersion : 1\n", ErrMalformed, 1},
		{"bad label too long", strings.Repeat("A", 65) + " : foo\nName : foo\nVersion : 1\n", ErrMalformed, 1},
		{"duplicate field", base + "Name : bar\n", ErrDuplicateField, 3},
		{"continuation first", "    orphan\nName : foo\nVersion : 1\n", ErrContinuationWithoutField, 1},
		{"blank continuation", base + "    \n", ErrMalformed, 3},
		{"missing Name", "Version : 1.0\n", ErrMissingField, 0},
		{"missing Version", "Name : foo\n", ErrMissingField, 0},
		{"invalid Name", "Name : .foo\nVersion : 1.0\n", ErrInvalidName, 1},
		{"invalid Version", "Name : foo\nVersion : 1.0!\n", ErrInvalidVersion, 2},
		{"invalid Repository", "Repository : -core\nName : foo\nVersion : 1.0\n", ErrInvalidRepository, 1},
		{"name too long", "Name : " + strings.Repeat("a", 256) + "\nVersion : 1.0\n", ErrInvalidName, 1},
		{"repo too long", "Repository : " + strings.Repeat("r", 65) + "\nName : foo\nVersion : 1\n", ErrInvalidRepository, 1},
		{"version too long", "Name : foo\nVersion : " + strings.Repeat("1", 256) + "\n", ErrInvalidVersion, 2},
		{"control char", "Name : foo\x1b[0m\nVersion : 1.0\n", ErrControlChar, 1},
		{"invalid utf8", "Name : foo\nVersion : 1.0\nDescription : bad \xff\n", ErrInvalidUTF8, 3},
		{"oversized line", "Name : foo\nVersion : 1.0\nDescription : " + strings.Repeat("a", MaxLineBytes) + "\n", ErrLineTooLong, 3},
		{"empty list line", base + "Licenses : \n", ErrMalformed, 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseInfo(tc.in)
			requireErrorKind(t, err, tc.line, tc.kind)
		})
	}

	if _, err := ParseInfoBlock("Name : foo\n\nVersion : 1.0\n"); !errors.Is(err, ErrMalformed) {
		t.Fatalf("internal blank line error = %v", err)
	}
	if _, err := ParseInfoBlock("  \n"); !errors.Is(err, ErrContinuationWithoutField) {
		t.Fatalf("whitespace-only block error = %v", err)
	}
	if _, err := ParseInfoBlock(""); !errors.Is(err, ErrMalformed) {
		t.Fatalf("empty block error = %v", err)
	}
}

func TestParseListAndReasons(t *testing.T) {
	input := "" +
		"zlib 1:1.3.1-2\n" +
		"base 3-3\n" +
		"base 3-3\n" +
		"foo@bar_baz+1 20260101-1~rc+git\n" +
		"Upper-Case 1.0-1\n" +
		"\n"

	got, err := ParseList(input)
	requireNoErr(t, err)
	if len(got) != 5 {
		t.Fatalf("len = %d, want 5", len(got))
	}
	wantNames := []string{"Upper-Case", "base", "base", "foo@bar_baz+1", "zlib"}
	for i, want := range wantNames {
		if got[i].Name != want {
			t.Fatalf("record %d name = %q, want %q", i, got[i].Name, want)
		}
		if got[i].Reason != InstallReasonUnknown {
			t.Fatalf("record %d reason = %q, want unknown", i, got[i].Reason)
		}
	}
	if got[4].Version != "1:1.3.1-2" || got[3].Version != "20260101-1~rc+git" {
		t.Fatalf("raw versions not preserved: %#v", got)
	}

	empty, err := ParseList("\n")
	requireNoErr(t, err)
	if empty == nil || len(empty) != 0 {
		t.Fatalf("empty ParseList = %#v", empty)
	}

	explicit, err := ParseExplicitList("b 2.0\na 1.0\n")
	requireNoErr(t, err)
	if len(explicit) != 2 || explicit[0].Name != "a" || explicit[0].Reason != InstallReasonExplicit || explicit[1].Reason != InstallReasonExplicit {
		t.Fatalf("explicit = %#v", explicit)
	}
	dependency, err := ParseDependencyList("c 3.0\n")
	requireNoErr(t, err)
	if len(dependency) != 1 || dependency[0].Reason != InstallReasonDependency {
		t.Fatalf("dependency = %#v", dependency)
	}

	classified, err := ParseListWithReasons(
		"unknown 1.0\norphan 1.0\nlib 1.0\napp 1.0\n",
		"app 1.0\n",
		"lib 1.0\n",
	)
	requireNoErr(t, err)
	wantReasons := []InstallReason{
		InstallReasonExplicit,   // app
		InstallReasonDependency, // lib
		InstallReasonUnknown,    // orphan (not assumed dependency)
		InstallReasonUnknown,    // unknown
	}
	if len(classified) != 4 {
		t.Fatalf("classified len = %d", len(classified))
	}
	for i, want := range wantReasons {
		if classified[i].Reason != want {
			t.Fatalf("classified[%d] (%s) reason = %q, want %q", i, classified[i].Name, classified[i].Reason, want)
		}
	}

	if _, err := ParseListWithReasons("app 1.0\n", "app 1.0\n", "app 1.0\n"); !errors.Is(err, ErrConflictingReason) {
		t.Fatalf("conflicting reason error = %v", err)
	}
	if _, err := ParseListWithReasons("app 1.0\n", "missing 1.0\n", ""); !errors.Is(err, ErrInconsistentList) {
		t.Fatalf("missing explicit subset error = %v", err)
	}
	if _, err := ParseListWithReasons("app 1.0\n", "", "app 2.0\n"); !errors.Is(err, ErrInconsistentList) {
		t.Fatalf("version mismatch dependency error = %v", err)
	}
	if _, err := ParseListWithReasons("app 1.0\n", "app 1.0\napp 1.0\n", ""); !errors.Is(err, ErrInconsistentList) {
		t.Fatalf("duplicate explicit error = %v", err)
	}
}

func TestParseListInvalidAndBoundaries(t *testing.T) {
	name255 := strings.Repeat("a", 255)
	ver255 := strings.Repeat("1", 255)
	rec, err := ParseListLine(name255 + " " + ver255)
	requireNoErr(t, err)
	if rec.Name != name255 || rec.Version != ver255 || rec.Reason != InstallReasonUnknown {
		t.Fatalf("boundary list record not preserved: %#v", rec)
	}
	if _, err := ParseListLine(strings.Repeat("a", 256) + " 1.0"); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("256-byte name error = %v", err)
	}
	if _, err := ParseListLine("foo " + strings.Repeat("1", 256)); !errors.Is(err, ErrInvalidVersion) {
		t.Fatalf("256-byte version error = %v", err)
	}

	cases := []struct {
		name string
		line string
		kind error
	}{
		{"empty", "", ErrMalformed},
		{"one token", "foo", ErrMalformed},
		{"three tokens", "foo 1.0 extra", ErrMalformed},
		{"double space", "foo  1.0", ErrMalformed},
		{"leading space", " foo 1.0", ErrMalformed},
		{"trailing space", "foo 1.0 ", ErrMalformed},
		{"tab", "foo\t1.0", ErrControlChar},
		{"leading hyphen", "-foo 1.0", ErrInvalidName},
		{"leading dot", ".foo 1.0", ErrInvalidName},
		{"slash name", "foo/bar 1.0", ErrInvalidName},
		{"bad version", "foo 1.0!", ErrInvalidVersion},
		{"NUL", "foo 1.0\x00", ErrControlChar},
		{"invalid utf8", "foo 1.0\xff", ErrInvalidUTF8},
		{"oversized", strings.Repeat("a", MaxLineBytes+1), ErrLineTooLong},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseListLine(tc.line)
			requireErrorKind(t, err, 0, tc.kind)
		})
	}

	_, err = ParseList("base 3-3\nbad line extra\n")
	requireErrorKind(t, err, 2, ErrMalformed)
	_, err = ParseExplicitList("base 3-3\n" + strings.Repeat("a", MaxLineBytes+1) + "\n")
	requireErrorKind(t, err, 2, ErrLineTooLong)
}

func TestParseUpgradeable(t *testing.T) {
	input := "" +
		"zlib 1:1.3.0-1 -> 1:1.3.1-2\n" +
		"linux 7.3.8.arch1-1 -> 7.3.9.arch1-1 [ignored]\n" +
		"base 3-2 -> 3-3\n" +
		"\n" +
		"base 3-2 -> 3-3\n"

	got, err := ParseUpgradeable(input)
	requireNoErr(t, err)
	if len(got) != 4 {
		t.Fatalf("len = %d, want 4", len(got))
	}
	if got[0].Name != "base" || got[0].CurrentVersion != "3-2" || got[0].CandidateVersion != "3-3" || got[0].Ignored {
		t.Fatalf("got[0] = %#v", got[0])
	}
	if got[1].Name != "base" || got[1].Ignored {
		t.Fatalf("duplicate base not preserved stably: %#v", got[1])
	}
	if got[2].Name != "linux" || !got[2].Ignored || got[2].CurrentVersion != "7.3.8.arch1-1" || got[2].CandidateVersion != "7.3.9.arch1-1" {
		t.Fatalf("got[2] = %#v", got[2])
	}
	if got[3].Name != "zlib" || got[3].CurrentVersion != "1:1.3.0-1" || got[3].CandidateVersion != "1:1.3.1-2" {
		t.Fatalf("raw versions changed: %#v", got[3])
	}

	empty, err := ParseUpgradeable("\n\n")
	requireNoErr(t, err)
	if empty == nil || len(empty) != 0 {
		t.Fatalf("empty ParseUpgradeable = %#v", empty)
	}

	cases := []struct {
		name string
		line string
		kind error
	}{
		{"empty", "", ErrMalformed},
		{"missing arrow", "foo 1.0 2.0", ErrMalformed},
		{"wrong arrow", "foo 1.0 => 2.0", ErrMalformed},
		{"missing new", "foo 1.0 ->", ErrMalformed},
		{"extra token", "foo 1.0 -> 2.0 extra", ErrMalformed},
		{"bad ignored marker", "foo 1.0 -> 2.0 [ignored", ErrMalformed},
		{"ignored case", "foo 1.0 -> 2.0 [Ignored]", ErrMalformed},
		{"two ignored", "foo 1.0 -> 2.0 [ignored] [ignored]", ErrMalformed},
		{"double space", "foo  1.0 -> 2.0", ErrMalformed},
		{"leading space", " foo 1.0 -> 2.0", ErrMalformed},
		{"trailing space", "foo 1.0 -> 2.0 ", ErrMalformed},
		{"tab", "foo\t1.0 -> 2.0", ErrControlChar},
		{"invalid name", ".foo 1.0 -> 2.0", ErrInvalidName},
		{"invalid old version", "foo 1.0! -> 2.0", ErrInvalidVersion},
		{"invalid new version", "foo 1.0 -> 2.0!", ErrInvalidVersion},
		{"control", "foo 1.0 -> 2.0\x1b", ErrControlChar},
		{"invalid utf8", "foo 1.0 -> 2.0\xff", ErrInvalidUTF8},
		{"oversized", "foo 1.0 -> " + strings.Repeat("1", MaxLineBytes) + "", ErrLineTooLong},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseUpgradeableLine(tc.line)
			requireErrorKind(t, err, 0, tc.kind)
		})
	}

	_, err = ParseUpgradeable("base 3-2 -> 3-3\nbad\n")
	requireErrorKind(t, err, 2, ErrMalformed)
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestReaderFunctions(t *testing.T) {
	searchInput := "core/base 3-3 [installed]\n    desc\n"
	gotSearch, err := ParseSearchReader(strings.NewReader(searchInput))
	requireNoErr(t, err)
	if len(gotSearch) != 1 || gotSearch[0].Name != "base" {
		t.Fatalf("ParseSearchReader = %#v", gotSearch)
	}

	infoInput := "Name : foo\nVersion : 1.0\n"
	gotInfo, err := ParseInfoReader(strings.NewReader(infoInput))
	requireNoErr(t, err)
	if len(gotInfo) != 1 || gotInfo[0].Name != "foo" {
		t.Fatalf("ParseInfoReader = %#v", gotInfo)
	}

	gotList, err := ParseListReader(strings.NewReader("foo 1.0\n"))
	requireNoErr(t, err)
	if len(gotList) != 1 || gotList[0].Name != "foo" {
		t.Fatalf("ParseListReader = %#v", gotList)
	}
	gotExplicit, err := ParseExplicitListReader(strings.NewReader("foo 1.0\n"))
	requireNoErr(t, err)
	if len(gotExplicit) != 1 || gotExplicit[0].Reason != InstallReasonExplicit {
		t.Fatalf("ParseExplicitListReader = %#v", gotExplicit)
	}
	gotDep, err := ParseDependencyListReader(strings.NewReader("foo 1.0\n"))
	requireNoErr(t, err)
	if len(gotDep) != 1 || gotDep[0].Reason != InstallReasonDependency {
		t.Fatalf("ParseDependencyListReader = %#v", gotDep)
	}

	gotUp, err := ParseUpgradeableReader(strings.NewReader("foo 1.0 -> 2.0\n"))
	requireNoErr(t, err)
	if len(gotUp) != 1 || gotUp[0].Name != "foo" {
		t.Fatalf("ParseUpgradeableReader = %#v", gotUp)
	}

	var nilReader io.Reader
	if _, err := ParseSearchReader(nilReader); !errors.Is(err, ErrNilReader) {
		t.Fatalf("nil reader error = %v", err)
	}
	if _, err := ParseInfoReader(failingReader{}); err == nil {
		t.Fatalf("failing reader returned nil error")
	}
	if _, err := ParseListReader(failingReader{}); err == nil {
		t.Fatalf("failing reader returned nil error")
	}
}

func TestParseInfoBlockAcceptsTrailingBlankLines(t *testing.T) {
	rec, err := ParseInfoBlock("\nName : foo\nVersion : 1.0\n\n")
	requireNoErr(t, err)
	if rec.Name != "foo" || rec.Version != "1.0" {
		t.Fatalf("rec = %#v", rec)
	}
}

func TestSearchDescriptionPointerIsIndependent(t *testing.T) {
	input := "core/a 1.0\n    first\ncore/b 2.0\n    second\n"
	recs, err := ParseSearch(input)
	requireNoErr(t, err)
	if len(recs) != 2 || recs[0].Description == nil || recs[1].Description == nil {
		t.Fatalf("recs = %#v", recs)
	}
	if *recs[0].Description != "first" || *recs[1].Description != "second" {
		t.Fatalf("descriptions = %q %q", *recs[0].Description, *recs[1].Description)
	}
	// Mutating one returned string pointer must not affect the other or input.
	*recs[0].Description = "changed"
	if *recs[1].Description != "second" {
		t.Fatalf("description pointers alias: %q", *recs[1].Description)
	}
}

func TestLookupFieldReturnsCopy(t *testing.T) {
	rec, err := ParseInfoBlock("Name : foo\nVersion : 1.0\nOptional Deps : dep: desc\n                dep2: desc2\n")
	requireNoErr(t, err)
	f, ok := rec.LookupField("Optional Deps")
	if !ok {
		t.Fatalf("missing field")
	}
	f.Continuation[0] = "changed"
	again, ok := rec.LookupField("Optional Deps")
	if !ok || again.Continuation[0] != "dep2: desc2" {
		t.Fatalf("LookupField returned internal storage: %#v", again)
	}
}

func TestSearchHeaderVersionAndNameBoundaries(t *testing.T) {
	name := strings.Repeat("a", 255)
	version := strings.Repeat("1", 255)
	rec, err := ParseSearchHeader("core/" + name + " " + version)
	requireNoErr(t, err)
	if rec.Name != name || rec.Version != version {
		t.Fatalf("boundary record not preserved")
	}
	if _, err := ParseSearchHeader("core/" + strings.Repeat("a", 256) + " 1.0"); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("256-byte name error = %v", err)
	}
	if _, err := ParseSearchHeader("core/foo " + strings.Repeat("1", 256)); !errors.Is(err, ErrInvalidVersion) {
		t.Fatalf("256-byte version error = %v", err)
	}
	if _, err := ParseSearchHeader(strings.Repeat("r", 65) + "/foo 1.0"); !errors.Is(err, ErrInvalidRepository) {
		t.Fatalf("65-byte repo error = %v", err)
	}
}
