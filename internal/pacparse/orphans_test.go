package pacparse

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func orphanTestBlock(omit string, overrides map[string]string, extra ...string) string {
	labels := []string{
		"Name", "Version", "Architecture", "Provides", "Depends On",
		"Optional Deps", "Install Reason", "Backup Files",
	}
	defaults := map[string]string{
		"Name":           "demo",
		"Version":        "1.0-1",
		"Architecture":   "x86_64",
		"Provides":       "None",
		"Depends On":     "None",
		"Optional Deps":  "None",
		"Install Reason": "Explicitly installed",
		"Backup Files":   "None",
	}
	var lines []string
	for _, label := range labels {
		if label == omit {
			continue
		}
		value := defaults[label]
		if v, ok := overrides[label]; ok {
			value = v
		}
		lines = append(lines, fmt.Sprintf("%-16s: %s", label, value))
	}
	lines = append(lines, extra...)
	return strings.Join(lines, "\n") + "\n"
}

func orphanMinimalBlock(name string) string {
	return "Name : " + name + "\n" +
		"Version : 1.0-1\n" +
		"Architecture : x86_64\n" +
		"Provides : None\n" +
		"Depends On : None\n" +
		"Optional Deps : None\n" +
		"Install Reason : Explicitly installed\n" +
		"Backup Files : None\n"
}

func readOrphanFixture(t *testing.T, rel string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "orphans", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read fixture %s: %v", rel, err)
	}
	return data
}

func TestParseQiiValidFixtures(t *testing.T) {
	basic, err := ParseQii(string(readOrphanFixture(t, "local-qii/valid-basic.txt")))
	requireNoErr(t, err)
	if len(basic) != 2 {
		t.Fatalf("valid-basic records = %d, want 2", len(basic))
	}
	app := basic[0]
	if app.Name != "app" || app.Version != "1.0-1" || app.Architecture != "x86_64" || app.InstallReason != InstallReasonExplicit {
		t.Fatalf("app record = %#v", app)
	}
	if !reflect.DeepEqual(app.Provides, []string{"app=1.0-1"}) {
		t.Fatalf("app provides = %#v", app.Provides)
	}
	if !reflect.DeepEqual(app.DependsOn, []string{"lib>=1.0", "zlib"}) {
		t.Fatalf("app depends = %#v", app.DependsOn)
	}
	if app.OptionalDeps == nil || len(app.OptionalDeps) != 0 || app.BackupFiles == nil || len(app.BackupFiles) != 0 {
		t.Fatalf("app None lists = optional %#v backup %#v", app.OptionalDeps, app.BackupFiles)
	}
	lib := basic[1]
	if lib.Name != "lib" || lib.Version != "1:2.3.4-5" || lib.InstallReason != InstallReasonDependency {
		t.Fatalf("lib record = %#v", lib)
	}
	if !reflect.DeepEqual(lib.Provides, []string{"lib.so=1-64"}) {
		t.Fatalf("lib provides = %#v", lib.Provides)
	}
	if len(app.Fields) == 0 || app.Fields[0].Label != "Name" || app.Fields[len(app.Fields)-1].Label != "Backup Files" {
		t.Fatalf("field order not preserved: %#v", app.Fields)
	}

	opt, err := ParseQii(string(readOrphanFixture(t, "local-qii/valid-optdepends-provides.txt")))
	requireNoErr(t, err)
	if len(opt) != 1 {
		t.Fatalf("valid-optdepends-provides records = %d", len(opt))
	}
	if !reflect.DeepEqual(opt[0].Provides, []string{"demo=2:1.2.3-4", "virt=1.2-1", "bare"}) {
		t.Fatalf("provides raw = %#v", opt[0].Provides)
	}
	if !reflect.DeepEqual(opt[0].DependsOn, []string{"lib>=1.0", "other=2:3.4-5", "plain"}) {
		t.Fatalf("depends raw = %#v", opt[0].DependsOn)
	}
	if len(opt[0].OptionalDeps) != 3 {
		t.Fatalf("optional deps = %#v", opt[0].OptionalDeps)
	}
	wantOptional := []OptionalDependency{
		{Name: "opt", Constraint: ">=1", Description: "feature one"},
		{Name: "opt2", Constraint: "=2.0-1", Description: "feature two"},
		{Name: "tool", Description: "no version constraint"},
	}
	for i, raw := range opt[0].OptionalDeps {
		got, err := ParseOptionalDependency(raw)
		requireNoErr(t, err)
		if got != wantOptional[i] {
			t.Fatalf("optional[%d] = %#v, want %#v", i, got, wantOptional[i])
		}
	}

	none, err := ParseQii(string(readOrphanFixture(t, "local-qii/valid-none-sentinels.txt")))
	requireNoErr(t, err)
	if len(none) != 1 {
		t.Fatalf("valid-none-sentinels records = %d", len(none))
	}
	if none[0].Provides == nil || none[0].DependsOn == nil || none[0].OptionalDeps == nil || none[0].BackupFiles == nil {
		t.Fatalf("None sentinel produced nil list: %#v", none[0])
	}
	if len(none[0].Provides) != 0 || len(none[0].DependsOn) != 0 || len(none[0].OptionalDeps) != 0 || len(none[0].BackupFiles) != 0 {
		t.Fatalf("None sentinel produced entries: %#v", none[0])
	}

	unknown, err := ParseQii(string(readOrphanFixture(t, "local-qii/valid-unknown-reason.txt")))
	requireNoErr(t, err)
	if len(unknown) != 1 || unknown[0].InstallReason != InstallReasonUnknown || unknown[0].InstallReasonText != "Future localized reason" {
		t.Fatalf("unknown reason record = %#v", unknown)
	}

	backup, err := ParseQii(string(readOrphanFixture(t, "local-qii/valid-backup-states.txt")))
	requireNoErr(t, err)
	if len(backup) != 1 || len(backup[0].BackupFiles) != 4 {
		t.Fatalf("backup record = %#v", backup)
	}
	wantStates := []string{"modified", "unmodified", "unreadable", "missing"}
	for i, raw := range backup[0].BackupFiles {
		entry, err := ParseBackupEntry(raw)
		requireNoErr(t, err)
		if entry.State != wantStates[i] || !strings.HasPrefix(entry.Path, "/etc/demo/") {
			t.Fatalf("backup entry[%d] = %#v", i, entry)
		}
	}

	markers, err := ParseQii(string(readOrphanFixture(t, "local-qii/valid-installed-markers.txt")))
	requireNoErr(t, err)
	if len(markers) != 1 || len(markers[0].OptionalDeps) != 4 {
		t.Fatalf("markers record = %#v", markers)
	}
	wantMarkerOptional := []OptionalDependency{
		{Name: "optlib"},
		{Name: "optver", Constraint: "=1.0-1"},
		{Name: "optdesc", Description: "extra feature"},
		{Name: "optdescver", Constraint: ">=2", Description: "another feature"},
	}
	for i, raw := range markers[0].OptionalDeps {
		got, err := ParseOptionalDependency(raw)
		requireNoErr(t, err)
		if got != wantMarkerOptional[i] {
			t.Fatalf("marker optional[%d] = %#v, want %#v", i, got, wantMarkerOptional[i])
		}
	}
}

func TestParseQiiInvalidFixtures(t *testing.T) {
	cases := []struct {
		file string
		kind error
	}{
		{"local-qii/invalid-missing-name.txt", ErrMissingField},
		{"local-qii/invalid-missing-version.txt", ErrMissingField},
		{"local-qii/invalid-missing-architecture.txt", ErrMissingField},
		{"local-qii/invalid-missing-reason.txt", ErrMissingField},
		{"local-qii/invalid-missing-depends.txt", ErrMissingField},
		{"local-qii/invalid-missing-optdepends.txt", ErrMissingField},
		{"local-qii/invalid-missing-provides.txt", ErrMissingField},
		{"local-qii/invalid-missing-backup.txt", ErrMissingField},
		{"local-qii/invalid-duplicate-field.txt", ErrDuplicateField},
		{"local-qii/invalid-duplicate-package.txt", ErrDuplicatePackage},
		{"local-qii/invalid-continuation-scalar.txt", ErrMalformed},
		{"local-qii/invalid-architecture-none.txt", ErrMalformed},
		{"local-qii/invalid-control.txt", ErrControlChar},
		{"local-qii/invalid-utf8.bin", ErrInvalidUTF8},
		{"local-qii/invalid-backup-suffix.txt", ErrMalformed},
		{"local-qii/invalid-optional-marker.txt", ErrMalformed},
		{"local-qii/invalid-optional-desc-too-long.txt", ErrMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			recs, err := ParseQii(string(readOrphanFixture(t, tc.file)))
			requireErrorKind(t, err, 0, tc.kind)
			if recs != nil {
				t.Fatalf("invalid fixture returned partial records: %#v", recs)
			}
		})
	}

	got, err := ParseNameList(string(readOrphanFixture(t, "sync-slq/valid-names.txt")))
	requireNoErr(t, err)
	if !reflect.DeepEqual(got, []string{"Upper-Case", "base", "foo@bar_baz+1", "zlib"}) {
		t.Fatalf("valid-names = %#v", got)
	}
	dups, err := ParseNameList(string(readOrphanFixture(t, "sync-slq/valid-duplicate-names.txt")))
	requireNoErr(t, err)
	if !reflect.DeepEqual(dups, []string{"base", "zlib"}) || dups == nil {
		t.Fatalf("valid-duplicate-names = %#v", dups)
	}
	syncCases := []struct {
		file string
		kind error
	}{
		{"sync-slq/invalid-empty-line.txt", ErrMalformed},
		{"sync-slq/invalid-whitespace.txt", ErrInvalidName},
		{"sync-slq/invalid-control.txt", ErrControlChar},
		{"sync-slq/invalid-utf8.bin", ErrInvalidUTF8},
		{"sync-slq/invalid-name.txt", ErrInvalidName},
	}
	for _, tc := range syncCases {
		t.Run(tc.file, func(t *testing.T) {
			names, err := ParseNameList(string(readOrphanFixture(t, tc.file)))
			requireErrorKind(t, err, 0, tc.kind)
			if names != nil {
				t.Fatalf("invalid sync fixture returned partial names: %#v", names)
			}
		})
	}
}

func TestParseQiiInstallReasonMapping(t *testing.T) {
	cases := []struct {
		raw  string
		want InstallReason
	}{
		{"", InstallReasonExplicit},
		{"0", InstallReasonExplicit},
		{"1", InstallReasonDependency},
		{"Unknown", InstallReasonUnknown},
		{"Explicitly installed", InstallReasonUnknown},
		{"Installed as a dependency for another package", InstallReasonUnknown},
		{"Localized future reason", InstallReasonUnknown},
		{"2", InstallReasonUnknown},
		{" 1 ", InstallReasonUnknown},
	}
	for _, tc := range cases {
		if got := ParseQiiInstallReason(tc.raw); got != tc.want {
			t.Errorf("ParseQiiInstallReason(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	parse := func(reason string) ([]InfoRecord, error) {
		return ParseQii(orphanTestBlock("", map[string]string{"Install Reason": reason}))
	}
	for _, tc := range []struct {
		reason string
		want   InstallReason
	}{
		{"Explicitly installed", InstallReasonExplicit},
		{"Installed as a dependency for another package", InstallReasonDependency},
		{"0", InstallReasonExplicit},
		{"1", InstallReasonDependency},
		{"Unknown", InstallReasonUnknown},
		{"dependency", InstallReasonUnknown},
		{"localized", InstallReasonUnknown},
	} {
		recs, err := parse(tc.reason)
		requireNoErr(t, err)
		if len(recs) != 1 || recs[0].InstallReason != tc.want || recs[0].InstallReasonText != tc.reason {
			t.Fatalf("reason %q parsed as %#v, want %q", tc.reason, recs, tc.want)
		}
	}

	if _, err := ParseQii(orphanTestBlock("Install Reason", nil)); !errors.Is(err, ErrMissingField) {
		t.Fatalf("missing Install Reason error = %v", err)
	}
	if _, err := ParseQii(orphanTestBlock("", map[string]string{"Install Reason": ""})); !errors.Is(err, ErrMalformed) {
		t.Fatalf("empty Install Reason error = %v", err)
	}
	if _, err := ParseQii(orphanTestBlock("", nil, "Install Reason  : Explicitly installed")); !errors.Is(err, ErrDuplicateField) {
		t.Fatalf("duplicate Install Reason error = %v", err)
	}
	if _, err := ParseQii(orphanTestBlock("", map[string]string{"Install Reason": "Explicitly installed\n                extra"})); !errors.Is(err, ErrMalformed) {
		t.Fatalf("continuation Install Reason error = %v", err)
	}
}

func TestParseQiiRequiredFieldsAndArchitecture(t *testing.T) {
	for _, label := range []string{
		"Name", "Version", "Architecture", "Install Reason",
		"Depends On", "Optional Deps", "Provides", "Backup Files",
	} {
		t.Run("missing-"+label, func(t *testing.T) {
			recs, err := ParseQii(orphanTestBlock(label, nil))
			if !errors.Is(err, ErrMissingField) {
				t.Fatalf("missing %s error = %v, want ErrMissingField", label, err)
			}
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("missing %s error %v does not wrap ErrMalformed", label, err)
			}
			if recs != nil {
				t.Fatalf("missing %s returned partial records", label)
			}
		})
	}

	for _, bad := range []string{
		"None", "", "-x86_64", ".x86_64", "_x86_64", "x86 64", "x86@64",
		strings.Repeat("a", 65), "x86\xc3\xa9",
	} {
		t.Run("architecture-"+fmt.Sprintf("%q", bad), func(t *testing.T) {
			_, err := ParseQii(orphanTestBlock("", map[string]string{"Architecture": bad}))
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("architecture %q error = %v, want ErrMalformed", bad, err)
			}
		})
	}
	for _, good := range []string{"x86_64", "aarch64", "any", "armv7h", strings.Repeat("a", 64)} {
		t.Run("architecture-ok-"+good, func(t *testing.T) {
			recs, err := ParseQii(orphanTestBlock("", map[string]string{"Architecture": good}))
			requireNoErr(t, err)
			if len(recs) != 1 || recs[0].Architecture != good {
				t.Fatalf("architecture %q record = %#v", good, recs)
			}
		})
	}

	// Scalar required fields must not use continuations.
	for _, label := range []string{"Architecture", "Install Reason"} {
		t.Run("scalar-continuation-"+label, func(t *testing.T) {
			value := "x86_64"
			if label == "Install Reason" {
				value = "Explicitly installed"
			}
			_, err := ParseQii(orphanTestBlock("", map[string]string{label: value + "\n                extra"}))
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("continuation on %s error = %v", label, err)
			}
		})
	}

	// Duplicate scalar and list fields.
	for _, extra := range []string{
		"Architecture    : aarch64",
		"Provides        : other",
		"Depends On      : other",
		"Optional Deps   : other",
		"Backup Files    : /etc/x [modified]",
	} {
		t.Run("duplicate-"+strings.Fields(extra)[0], func(t *testing.T) {
			_, err := ParseQii(orphanTestBlock("", nil, extra))
			if !errors.Is(err, ErrDuplicateField) {
				t.Fatalf("duplicate field error = %v, want ErrDuplicateField", err)
			}
		})
	}

	// Name and Version continuations are rejected by the existing grammar or
	// strict scalar check; either way no partial record is returned.
	if recs, err := ParseQii(orphanTestBlock("", map[string]string{"Name": "demo\n                more"})); err == nil || recs != nil {
		t.Fatalf("Name continuation accepted: %#v, %v", recs, err)
	}
	if recs, err := ParseQii(orphanTestBlock("", map[string]string{"Version": "1.0-1\n                more"})); err == nil || recs != nil {
		t.Fatalf("Version continuation accepted: %#v, %v", recs, err)
	}
}

func TestParseQiiDuplicatesControlsAndBounds(t *testing.T) {
	// Duplicate package names across blocks.
	dup := orphanTestBlock("", nil) + "\n" + orphanTestBlock("", nil)
	recs, err := ParseQii(dup)
	if !errors.Is(err, ErrDuplicatePackage) || !errors.Is(err, ErrMalformed) {
		t.Fatalf("duplicate package error = %v", err)
	}
	if recs != nil {
		t.Fatalf("duplicate package returned partial records")
	}

	// Grammar/control/UTF-8 rejection.
	valid := orphanTestBlock("", nil)
	invalidCases := []struct {
		name string
		in   string
		kind error
	}{
		{"nul", orphanTestBlock("", map[string]string{"Provides": "bad\x00value"}), ErrControlChar},
		{"del", orphanTestBlock("", map[string]string{"Provides": "bad\x7fvalue"}), ErrControlChar},
		{"esc", orphanTestBlock("", map[string]string{"Provides": "bad\x1bvalue"}), ErrControlChar},
		{"c1", orphanTestBlock("", map[string]string{"Provides": "bad\u0085value"}), ErrControlChar},
		{"invalid utf8", orphanTestBlock("", map[string]string{"Provides": "bad\xffvalue"}), ErrInvalidUTF8},
		{"crlf", strings.ReplaceAll(valid, "\n", "\r\n"), ErrControlChar},
		{"bom", "\ufeff" + valid, ErrMalformed},
		{"blank continuation", valid + "                \n", ErrMalformed},
		{"missing space after colon", strings.Replace(valid, "Name            : demo", "Name:demo", 1), ErrMalformed},
		{"non ascii value", orphanTestBlock("", map[string]string{"Provides": "bäd"}), ErrInvalidName},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseQii(tc.in)
			requireErrorKind(t, err, 0, tc.kind)
		})
	}

	// Name and version boundaries.
	name255 := strings.Repeat("a", 255)
	if recs, err := ParseQii(orphanTestBlock("", map[string]string{"Name": name255})); err != nil || len(recs) != 1 || recs[0].Name != name255 {
		t.Fatalf("255-byte name: %#v, %v", recs, err)
	}
	if _, err := ParseQii(orphanTestBlock("", map[string]string{"Name": strings.Repeat("a", 256)})); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("256-byte name error = %v", err)
	}
	ver255 := strings.Repeat("1", 255)
	if recs, err := ParseQii(orphanTestBlock("", map[string]string{"Version": ver255})); err != nil || len(recs) != 1 || recs[0].Version != ver255 {
		t.Fatalf("255-byte version: %#v, %v", recs, err)
	}
	if _, err := ParseQii(orphanTestBlock("", map[string]string{"Version": strings.Repeat("1", 256)})); !errors.Is(err, ErrInvalidVersion) {
		t.Fatalf("256-byte version error = %v", err)
	}

	// Line boundary: accepted at MaxQiiLineBytes, rejected at +1.
	prefix := "Name : line-boundary\nVersion : 1.0-1\nArchitecture : x86_64\nDescription : "
	descPrefix := "Description : "
	descLen := MaxQiiLineBytes - len(descPrefix)
	lineExact := prefix + strings.Repeat("a", descLen) + "\n" +
		"Provides : None\nDepends On : None\nOptional Deps : None\nInstall Reason : Explicitly installed\nBackup Files : None\n"
	if recs, err := ParseQii(lineExact); err != nil || len(recs) != 1 {
		t.Fatalf("MaxQiiLineBytes boundary rejected: %v", err)
	}
	linePlus := prefix + strings.Repeat("a", descLen+1) + "\n" +
		"Provides : None\nDepends On : None\nOptional Deps : None\nInstall Reason : Explicitly installed\nBackup Files : None\n"
	if _, err := ParseQii(linePlus); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("MaxQiiLineBytes+1 error = %v, want ErrLineTooLong", err)
	}

	// Existing ParseInfo line bound remains MaxLineBytes.
	infoPrefix := "Name : foo\nVersion : 1.0-1\nDescription : "
	infoDescPrefix := "Description : "
	infoExact := infoPrefix + strings.Repeat("a", MaxLineBytes-len(infoDescPrefix)) + "\n"
	if recs, err := ParseInfo(infoExact); err != nil || len(recs) != 1 {
		t.Fatalf("ParseInfo MaxLineBytes boundary rejected: %v", err)
	}
	infoPlus := infoPrefix + strings.Repeat("a", MaxLineBytes-len(infoDescPrefix)+1) + "\n"
	if _, err := ParseInfo(infoPlus); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("ParseInfo MaxLineBytes+1 error = %v", err)
	}

	// Input boundary: accepted at MaxQiiInputBytes, rejected at +1.
	exactInput := orphanTestQiiExactLength(t, MaxQiiInputBytes)
	if recs, err := ParseQii(exactInput); err != nil || len(recs) != 1 {
		t.Fatalf("MaxQiiInputBytes boundary rejected: %v", err)
	}
	if _, err := ParseQii(exactInput + "a"); !errors.Is(err, ErrInputTooLarge) {
		t.Fatalf("MaxQiiInputBytes+1 error = %v, want ErrInputTooLarge", err)
	}

	// Record boundary: 16384 accepted, 16385 rejected.
	records := make([]string, 0, MaxQiiRecords+1)
	for i := 0; i < MaxQiiRecords; i++ {
		records = append(records, orphanMinimalBlock(fmt.Sprintf("p%05d", i)))
	}
	exactRecords := strings.Join(records, "\n")
	recs, err = ParseQii(exactRecords)
	if err != nil || len(recs) != MaxQiiRecords {
		t.Fatalf("MaxQiiRecords boundary: len=%d err=%v", len(recs), err)
	}
	overRecords := append(records, orphanMinimalBlock("p99999"))
	recs, err = ParseQii(strings.Join(overRecords, "\n"))
	if !errors.Is(err, ErrTooManyRecords) || !errors.Is(err, ErrMalformed) {
		t.Fatalf("MaxQiiRecords+1 error = %v, want ErrTooManyRecords", err)
	}
	if recs != nil {
		t.Fatalf("record overflow returned partial records")
	}
}

func orphanTestQiiExactLength(t *testing.T, total int) string {
	t.Helper()
	prefix := "Name : big\nVersion : 1.0-1\nArchitecture : x86_64\nDescription : a\n"
	suffix := "Provides : None\nDepends On : None\nOptional Deps : None\nInstall Reason : Explicitly installed\nBackup Files : None\n"
	remaining := total - len(prefix) - len(suffix)
	if remaining < 3 {
		t.Fatalf("target length %d too small", total)
	}
	var b strings.Builder
	b.Grow(total)
	b.WriteString(prefix)
	maxLineTotal := MaxQiiLineBytes + 1 // leading space + content + newline
	for remaining > 0 {
		if remaining < 3 {
			t.Fatalf("internal remainder %d", remaining)
		}
		take := remaining
		if take > maxLineTotal {
			take = maxLineTotal
			if after := remaining - take; after < 3 {
				take = remaining - 3
			}
		}
		b.WriteByte(' ')
		b.WriteString(strings.Repeat("a", take-2))
		b.WriteByte('\n')
		remaining -= take
	}
	b.WriteString(suffix)
	got := b.String()
	if len(got) != total {
		t.Fatalf("generated length = %d, want %d", len(got), total)
	}
	return got
}

func TestRelationTokenParsers(t *testing.T) {
	deps := []struct {
		raw  string
		want Dependency
	}{
		{"foo", Dependency{Name: "foo"}},
		{"libfoo.so=1-64", Dependency{Name: "libfoo.so", Constraint: "=1-64"}},
		{"gcc-libs>=13-1", Dependency{Name: "gcc-libs", Constraint: ">=13-1"}},
		{"foo<=2:1.2-3~rc1", Dependency{Name: "foo", Constraint: "<=2:1.2-3~rc1"}},
		{"foo>1", Dependency{Name: "foo", Constraint: ">1"}},
		{"foo<2", Dependency{Name: "foo", Constraint: "<2"}},
		{"foo=1", Dependency{Name: "foo", Constraint: "=1"}},
		{"foo@bar_baz+1", Dependency{Name: "foo@bar_baz+1"}},
	}
	for _, tc := range deps {
		got, err := ParseDependency(tc.raw)
		requireNoErr(t, err)
		if got != tc.want {
			t.Fatalf("ParseDependency(%q) = %#v, want %#v", tc.raw, got, tc.want)
		}
	}
	badDeps := []struct {
		name string
		raw  string
		kind error
	}{
		{"empty", "", ErrMalformed},
		{"too long", strings.Repeat("a", 513), ErrMalformed},
		{"trailing >=", "foo>=", ErrInvalidVersion},
		{"trailing <=", "foo<=", ErrInvalidVersion},
		{"trailing >", "foo>", ErrInvalidVersion},
		{"double operator", "foo>>1", ErrInvalidVersion},
		{"double equals", "foo==1", ErrInvalidVersion},
		{"trailing operator", "foo>=1>", ErrInvalidVersion},
		{"whitespace", "foo >=1", ErrMalformed},
		{"space in version", "foo=1 2", ErrMalformed},
		{"control", "foo=1\x00", ErrControlChar},
		{"invalid utf8", "foo=1\xff", ErrInvalidUTF8},
		{"invalid name", ".foo>=1", ErrInvalidName},
		{"no name", ">=1", ErrInvalidName},
		{"invalid version", "foo=1!", ErrInvalidVersion},
	}
	for _, tc := range badDeps {
		t.Run("dep-"+tc.name, func(t *testing.T) {
			_, err := ParseDependency(tc.raw)
			requireErrorKind(t, err, 0, tc.kind)
		})
	}

	provisions := []struct {
		raw  string
		want Provision
	}{
		{"foo", Provision{Name: "foo"}},
		{"virt=1.2-1", Provision{Name: "virt", Version: "1.2-1"}},
		{"libfoo.so=1-64", Provision{Name: "libfoo.so", Version: "1-64"}},
		{"foo=2:1.2.3-4", Provision{Name: "foo", Version: "2:1.2.3-4"}},
	}
	for _, tc := range provisions {
		got, err := ParseProvision(tc.raw)
		requireNoErr(t, err)
		if got != tc.want {
			t.Fatalf("ParseProvision(%q) = %#v, want %#v", tc.raw, got, tc.want)
		}
	}
	badProvisions := []struct {
		name string
		raw  string
		kind error
	}{
		{"empty", "", ErrMalformed},
		{"too long", strings.Repeat("a", 512), ErrMalformed},
		{"greater", "foo>1", ErrMalformed},
		{"less", "foo<1", ErrMalformed},
		{"ge", "foo>=1", ErrMalformed},
		{"le", "foo<=1", ErrMalformed},
		{"extra equals", "foo=1=2", ErrMalformed},
		{"empty version", "foo=", ErrInvalidVersion},
		{"whitespace", "foo =1", ErrMalformed},
		{"control", "foo=1\x1b", ErrControlChar},
		{"invalid utf8", "foo=\xff", ErrInvalidUTF8},
		{"invalid name", "-foo=1", ErrInvalidName},
		{"invalid version", "foo=1!", ErrInvalidVersion},
		{"invalid epoch", "foo=:1", ErrInvalidVersion},
	}
	for _, tc := range badProvisions {
		t.Run("prov-"+tc.name, func(t *testing.T) {
			_, err := ParseProvision(tc.raw)
			requireErrorKind(t, err, 0, tc.kind)
		})
	}
}

func TestParseBackupAndOptionalEntries(t *testing.T) {
	validBackups := []struct {
		raw  string
		want BackupFile
	}{
		{"/etc/foo.conf [modified]", BackupFile{Path: "/etc/foo.conf", State: "modified"}},
		{"/etc/foo.conf [unmodified]", BackupFile{Path: "/etc/foo.conf", State: "unmodified"}},
		{"/etc/foo.conf [unreadable]", BackupFile{Path: "/etc/foo.conf", State: "unreadable"}},
		{"/etc/foo.conf [missing]", BackupFile{Path: "/etc/foo.conf", State: "missing"}},
		{"/etc/with space.conf [modified]", BackupFile{Path: "/etc/with space.conf", State: "modified"}},
		{"/" + strings.Repeat("a", 4095) + " [modified]", BackupFile{Path: "/" + strings.Repeat("a", 4095), State: "modified"}},
	}
	for _, tc := range validBackups {
		got, err := ParseBackupEntry(tc.raw)
		requireNoErr(t, err)
		if got != tc.want {
			t.Fatalf("ParseBackupEntry(%q) = %#v, want %#v", tc.raw, got, tc.want)
		}
	}
	badBackups := []struct {
		name string
		raw  string
		kind error
	}{
		{"empty", "", ErrMalformed},
		{"relative", "etc/foo.conf [modified]", ErrMalformed},
		{"dirty parent", "/etc/../foo.conf [modified]", ErrMalformed},
		{"dirty double slash", "/etc//foo.conf [modified]", ErrMalformed},
		{"dirty trailing slash", "/etc/foo/ [modified]", ErrMalformed},
		{"missing suffix", "/etc/foo.conf", ErrMalformed},
		{"unknown suffix", "/etc/foo.conf [unknown]", ErrMalformed},
		{"malformed suffix", "/etc/foo.conf [modified", ErrMalformed},
		{"multiple suffixes", "/etc/foo.conf [modified] [missing]", ErrMalformed},
		{"trailing text", "/etc/foo.conf [modified] extra", ErrMalformed},
		{"nul", "/etc/foo\x00.conf [modified]", ErrControlChar},
		{"control", "/etc/foo\x1b.conf [modified]", ErrControlChar},
		{"invalid utf8", "/etc/foo\xff.conf [modified]", ErrInvalidUTF8},
		{"path too long", "/" + strings.Repeat("a", 4096) + " [modified]", ErrMalformed},
		{"entry too long", "/" + strings.Repeat("a", 4101) + " [modified]", ErrMalformed},
	}
	for _, tc := range badBackups {
		t.Run("backup-"+tc.name, func(t *testing.T) {
			_, err := ParseBackupEntry(tc.raw)
			requireErrorKind(t, err, 0, tc.kind)
		})
	}

	validOptional := []struct {
		raw  string
		want OptionalDependency
	}{
		{"foo", OptionalDependency{Name: "foo"}},
		{"foo: description", OptionalDependency{Name: "foo", Description: "description"}},
		{"foo>=2: feature", OptionalDependency{Name: "foo", Constraint: ">=2", Description: "feature"}},
		{"foo=1:2.0-1: epoch feature", OptionalDependency{Name: "foo", Constraint: "=1:2.0-1", Description: "epoch feature"}},
		{"foo [installed]", OptionalDependency{Name: "foo"}},
		{"foo>=2: feature [installed]", OptionalDependency{Name: "foo", Constraint: ">=2", Description: "feature"}},
		{"foo=1.0-1 [installed: 2:1.0-2]", OptionalDependency{Name: "foo", Constraint: "=1.0-1"}},
		{"foo: feature [installed: 1.0-1]", OptionalDependency{Name: "foo", Description: "feature"}},
		{"foo: " + strings.Repeat("a", 4096), OptionalDependency{Name: "foo", Description: strings.Repeat("a", 4096)}},
	}
	for _, tc := range validOptional {
		got, err := ParseOptionalDependency(tc.raw)
		requireNoErr(t, err)
		if got != tc.want {
			t.Fatalf("ParseOptionalDependency(%q) = %#v, want %#v", tc.raw, got, tc.want)
		}
	}
	badOptional := []struct {
		name string
		raw  string
		kind error
	}{
		{"empty", "", ErrMalformed},
		{"description too long", "foo: " + strings.Repeat("a", 4097), ErrMalformed},
		{"entry too long", "foo: " + strings.Repeat("a", 6145), ErrMalformed},
		{"malformed marker empty version", "foo: desc [installed: ]", ErrInvalidVersion},
		{"malformed marker no close", "foo: desc [installed: 1", ErrMalformed},
		{"malformed marker no space", "foo: desc [installed:1]", ErrMalformed},
		{"duplicate marker", "foo [installed] [installed]", ErrMalformed},
		{"unknown trailing marker", "foo: desc [installed]", nil},
		{"leading whitespace", " foo", ErrMalformed},
		{"trailing whitespace", "foo ", ErrMalformed},
		{"whitespace around core", "foo >=1", ErrMalformed},
		{"control", "foo: bad\x1b", ErrControlChar},
		{"invalid utf8", "foo: bad\xff", ErrInvalidUTF8},
		{"invalid core", "foo>>1", ErrInvalidVersion},
	}
	for _, tc := range badOptional {
		if tc.name == "unknown trailing marker" {
			continue
		}
		t.Run("optional-"+tc.name, func(t *testing.T) {
			_, err := ParseOptionalDependency(tc.raw)
			requireErrorKind(t, err, 0, tc.kind)
		})
	}
}

func TestParseNameListValidAndInvalid(t *testing.T) {
	empty, err := ParseNameList("")
	requireNoErr(t, err)
	if empty == nil || len(empty) != 0 {
		t.Fatalf("empty ParseNameList = %#v", empty)
	}

	got, err := ParseNameList("zlib\nbase\nbase\nfoo@bar_baz+1\nUpper-Case\n")
	requireNoErr(t, err)
	want := []string{"Upper-Case", "base", "foo@bar_baz+1", "zlib"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseNameList = %#v, want %#v", got, want)
	}
	withoutFinalLF, err := ParseNameList("zlib\nbase")
	requireNoErr(t, err)
	if !reflect.DeepEqual(withoutFinalLF, []string{"base", "zlib"}) {
		t.Fatalf("missing final LF = %#v", withoutFinalLF)
	}
	name255 := strings.Repeat("a", 255)
	got, err = ParseNameList(name255 + "\n")
	requireNoErr(t, err)
	if !reflect.DeepEqual(got, []string{name255}) {
		t.Fatalf("255-byte name = %#v", got)
	}

	invalid := []struct {
		name string
		in   string
		kind error
	}{
		{"only newline", "\n", ErrMalformed},
		{"internal blank", "base\n\nzlib\n", ErrMalformed},
		{"trailing blank", "base\n\n", ErrMalformed},
		{"leading space", " base\n", ErrInvalidName},
		{"trailing space", "base \n", ErrInvalidName},
		{"extra columns", "base 1.0-1\n", ErrInvalidName},
		{"tab", "base\t\n", ErrControlChar},
		{"nul", "base\x00\n", ErrControlChar},
		{"esc", "base\x1b\n", ErrControlChar},
		{"invalid utf8", "base\xff\n", ErrInvalidUTF8},
		{"leading dash", "-base\n", ErrInvalidName},
		{"leading dot", ".base\n", ErrInvalidName},
		{"repo token", "core/base\n", ErrInvalidName},
		{"constraint token", "base>=1\n", ErrInvalidName},
		{"path", "/usr/bin/base\n", ErrInvalidName},
		{"too long name", strings.Repeat("a", 256) + "\n", ErrInvalidName},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			names, err := ParseNameList(tc.in)
			requireErrorKind(t, err, 0, tc.kind)
			if names != nil {
				t.Fatalf("invalid name list returned partial output: %#v", names)
			}
		})
	}

	// Line bound: exact MaxLineBytes passes the line check but is an invalid
	// name; +1 fails the line bound first.
	lineExact := strings.Repeat("a", MaxLineBytes) + "\n"
	if _, err := ParseNameList(lineExact); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("MaxLineBytes name line error = %v, want ErrInvalidName", err)
	}
	linePlus := strings.Repeat("a", MaxLineBytes+1) + "\n"
	if _, err := ParseNameList(linePlus); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("MaxLineBytes+1 name line error = %v, want ErrLineTooLong", err)
	}

	// Input bound: exactly 4 MiB of valid duplicate lines accepted, +1 rejected.
	unit := strings.Repeat("a", 255) + "\n"
	lineCount := MaxNameListInputBytes / len(unit)
	exactInput := strings.Repeat(unit, lineCount)
	if len(exactInput) != MaxNameListInputBytes {
		t.Fatalf("generated exact input length = %d", len(exactInput))
	}
	names, err := ParseNameList(exactInput)
	requireNoErr(t, err)
	if !reflect.DeepEqual(names, []string{strings.Repeat("a", 255)}) {
		t.Fatalf("4 MiB exact input result = %#v", names)
	}
	if _, err := ParseNameList(exactInput + "x"); !errors.Is(err, ErrInputTooLarge) {
		t.Fatalf("MaxNameListInputBytes+1 error = %v", err)
	}

	// Record bound: 131072 records accepted, 131073 rejected.
	records := strings.Repeat("a\n", MaxNameListRecords)
	names, err = ParseNameList(records)
	requireNoErr(t, err)
	if !reflect.DeepEqual(names, []string{"a"}) {
		t.Fatalf("MaxNameListRecords result = %#v", names)
	}
	over := strings.Repeat("a\n", MaxNameListRecords+1)
	if _, err := ParseNameList(over); !errors.Is(err, ErrTooManyRecords) || !errors.Is(err, ErrMalformed) {
		t.Fatalf("MaxNameListRecords+1 error = %v, want ErrTooManyRecords", err)
	}
}

type orphanRepeatReader struct {
	remaining int
	readBytes int
}

func (r *orphanRepeatReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if n > r.remaining {
		n = r.remaining
	}
	for i := 0; i < n; i++ {
		p[i] = 'a'
	}
	r.remaining -= n
	r.readBytes += n
	return n, nil
}

func TestOrphanReaderBoundsAndErrors(t *testing.T) {
	validQii := orphanMinimalBlock("demo")
	recs, err := ParseQiiReader(strings.NewReader(validQii))
	requireNoErr(t, err)
	if len(recs) != 1 || recs[0].Name != "demo" {
		t.Fatalf("ParseQiiReader = %#v", recs)
	}
	names, err := ParseNameListReader(strings.NewReader("zlib\nbase\n"))
	requireNoErr(t, err)
	if !reflect.DeepEqual(names, []string{"base", "zlib"}) {
		t.Fatalf("ParseNameListReader = %#v", names)
	}

	var nilReader io.Reader
	if _, err := ParseQiiReader(nilReader); !errors.Is(err, ErrNilReader) {
		t.Fatalf("nil Qii reader error = %v", err)
	}
	if _, err := ParseNameListReader(nilReader); !errors.Is(err, ErrNilReader) {
		t.Fatalf("nil name list reader error = %v", err)
	}
	if _, err := ParseQiiReader(failingReader{}); err == nil {
		t.Fatalf("failing Qii reader returned nil error")
	}
	if _, err := ParseNameListReader(failingReader{}); err == nil {
		t.Fatalf("failing name list reader returned nil error")
	}

	qiiReader := &orphanRepeatReader{remaining: MaxQiiInputBytes + 5}
	if _, err := ParseQiiReader(qiiReader); !errors.Is(err, ErrInputTooLarge) {
		t.Fatalf("oversized Qii reader error = %v", err)
	}
	if qiiReader.readBytes > MaxQiiInputBytes+1 {
		t.Fatalf("Qii reader consumed %d bytes, want at most %d", qiiReader.readBytes, MaxQiiInputBytes+1)
	}
	nameReader := &orphanRepeatReader{remaining: MaxNameListInputBytes + 5}
	if _, err := ParseNameListReader(nameReader); !errors.Is(err, ErrInputTooLarge) {
		t.Fatalf("oversized name reader error = %v", err)
	}
	if nameReader.readBytes > MaxNameListInputBytes+1 {
		t.Fatalf("name reader consumed %d bytes, want at most %d", nameReader.readBytes, MaxNameListInputBytes+1)
	}
}

func TestOrphanJSONTags(t *testing.T) {
	cases := []struct {
		value any
		want  string
	}{
		{Dependency{Name: "foo"}, `{"name":"foo"}`},
		{Dependency{Name: "foo", Constraint: ">=2"}, `{"name":"foo","constraint":">=2"}`},
		{Provision{Name: "virt"}, `{"name":"virt"}`},
		{Provision{Name: "virt", Version: "1.2-1"}, `{"name":"virt","version":"1.2-1"}`},
		{OptionalDependency{Name: "opt"}, `{"name":"opt"}`},
		{OptionalDependency{Name: "opt", Constraint: ">=1", Description: "feature"}, `{"name":"opt","constraint":">=1","description":"feature"}`},
		{BackupFile{Path: "/etc/foo.conf", State: "unreadable"}, `{"path":"/etc/foo.conf","state":"unreadable"}`},
	}
	for _, tc := range cases {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(tc.value); err != nil {
			t.Fatalf("json encode %#v: %v", tc.value, err)
		}
		if got := strings.TrimSpace(buf.String()); got != tc.want {
			t.Fatalf("json encode(%#v) = %s, want %s", tc.value, got, tc.want)
		}
	}
}

type orphanFixtureManifest struct {
	Schema string `json:"schema"`
	Files  []struct {
		Path           string            `json:"path"`
		Synthetic      bool              `json:"synthetic"`
		Origin         string            `json:"origin"`
		Command        string            `json:"command"`
		Environment    map[string]string `json:"environment"`
		PacmanVersion  string            `json:"pacman_version"`
		LibalpmVersion string            `json:"libalpm_version"`
		LineEndings    string            `json:"line_endings"`
		SHA256         string            `json:"sha256"`
		Size           int               `json:"size"`
		CreationDate   string            `json:"creation_date"`
	} `json:"files"`
}

func TestLocalSnapshotFixtureIntegrity(t *testing.T) {
	base := filepath.Join("testdata", "orphans")
	manifestData, err := os.ReadFile(filepath.Join(base, "manifest.json"))
	requireNoErr(t, err)
	var manifest orphanFixtureManifest
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if manifest.Schema != "pscku.pacparse.orphans.fixtures.v1" {
		t.Fatalf("manifest schema = %q", manifest.Schema)
	}
	recorded := make(map[string]struct{}, len(manifest.Files))
	for _, entry := range manifest.Files {
		if _, dup := recorded[entry.Path]; dup {
			t.Fatalf("duplicate manifest entry %q", entry.Path)
		}
		recorded[entry.Path] = struct{}{}
		if !entry.Synthetic {
			t.Fatalf("%s: synthetic must be true", entry.Path)
		}
		if !strings.Contains(entry.Origin, "not captured from a live host") || !strings.Contains(entry.Origin, "pacman 7.1.0") {
			t.Fatalf("%s: incomplete origin %q", entry.Path, entry.Origin)
		}
		wantCommand := "pacman -Slq --color never"
		if strings.HasPrefix(entry.Path, "local-qii/") {
			wantCommand = "pacman -Qii --color never"
		}
		if entry.Command != wantCommand {
			t.Fatalf("%s: command = %q, want %q", entry.Path, entry.Command, wantCommand)
		}
		if len(entry.Environment) != 2 || entry.Environment["LC_ALL"] != "C" || entry.Environment["LANG"] != "C" {
			t.Fatalf("%s: environment = %#v", entry.Path, entry.Environment)
		}
		if entry.PacmanVersion != "7.1.0" || entry.LibalpmVersion != "16.0.1" {
			t.Fatalf("%s: versions = %q/%q", entry.Path, entry.PacmanVersion, entry.LibalpmVersion)
		}
		if entry.LineEndings != "LF" {
			t.Fatalf("%s: line_endings = %q", entry.Path, entry.LineEndings)
		}
		if _, err := time.Parse("2006-01-02", entry.CreationDate); err != nil {
			t.Fatalf("%s: creation_date %q invalid: %v", entry.Path, entry.CreationDate, err)
		}
		data, err := os.ReadFile(filepath.Join(base, filepath.FromSlash(entry.Path)))
		if err != nil {
			t.Fatalf("%s: read listed fixture: %v", entry.Path, err)
		}
		if len(data) != entry.Size {
			t.Fatalf("%s: size = %d, manifest %d", entry.Path, len(data), entry.Size)
		}
		if strings.ContainsRune(string(data), '\r') {
			t.Fatalf("%s: fixture contains CR bytes", entry.Path)
		}
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != entry.SHA256 {
			t.Fatalf("%s: sha256 = %s, manifest %s", entry.Path, got, entry.SHA256)
		}
	}

	var actual []string
	err = filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(base, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "manifest.json" {
			return nil
		}
		actual = append(actual, rel)
		if _, ok := recorded[rel]; !ok {
			t.Fatalf("unrecorded fixture file %q", rel)
		}
		return nil
	})
	requireNoErr(t, err)
	if len(actual) != len(recorded) {
		t.Fatalf("fixture files = %d, manifest entries = %d", len(actual), len(recorded))
	}
}
