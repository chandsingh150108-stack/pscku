package pacparse

import (
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
)

// These tests are independently derived from the v0.5 orphan architecture
// contract (§2.3 and §5) and the deterministic test strategy (§4.1). They use
// only package-local helpers defined in this file so they do not depend on the
// shape of the existing orphan tests.

func indepNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func indepFail(t *testing.T, err error, kind error) *ParseError {
	t.Helper()
	if err == nil {
		t.Fatalf("expected an error, got nil")
	}
	if !errors.Is(err, ErrMalformed) {
		t.Fatalf("error %v does not wrap ErrMalformed", err)
	}
	var pe *ParseError
	if !errors.As(err, &pe) {
		t.Fatalf("error %T (%v) is not *ParseError", err, err)
	}
	if kind != nil && !errors.Is(err, kind) {
		t.Fatalf("error %v does not wrap %v", err, kind)
	}
	return pe
}

// indepQiiBlock builds an orphan-mode -Qii block with all required labels.
// overrides replace individual values; omit removes labels entirely.
func indepQiiBlock(overrides map[string]string, omit ...string) string {
	order := []string{
		"Name",
		"Version",
		"Architecture",
		"Install Reason",
		"Depends On",
		"Optional Deps",
		"Provides",
		"Backup Files",
	}
	defaults := map[string]string{
		"Name":           "indep-demo",
		"Version":        "1.0-1",
		"Architecture":   "x86_64",
		"Install Reason": "Explicitly installed",
		"Depends On":     "None",
		"Optional Deps":  "None",
		"Provides":       "None",
		"Backup Files":   "None",
	}
	skip := make(map[string]bool, len(omit))
	for _, label := range omit {
		skip[label] = true
	}
	var b strings.Builder
	for _, label := range order {
		if skip[label] {
			continue
		}
		value := defaults[label]
		if v, ok := overrides[label]; ok {
			value = v
		}
		b.WriteString(label)
		b.WriteString(" : ")
		b.WriteString(value)
		b.WriteByte('\n')
	}
	return b.String()
}

func indepManyQiiBlocks(t *testing.T, n int) string {
	t.Helper()
	var b strings.Builder
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(indepQiiBlock(map[string]string{
			"Name":           fmt.Sprintf("indep%05d", i),
			"Install Reason": "1",
		}))
	}
	return b.String()
}

// indepPaddedQii returns a valid single-record -Qii input of exactly size
// bytes. It pads with continuation lines attached to an ignored non-required
// field, keeping each line within MaxQiiLineBytes.
func indepPaddedQii(size int) string {
	base := "Name : big\n" +
		"Version : 1.0-1\n" +
		"Architecture : x86_64\n" +
		"Install Reason : 1\n" +
		"Depends On : None\n" +
		"Optional Deps : None\n" +
		"Provides : None\n" +
		"Backup Files : None\n" +
		"Replaces : None\n"
	var b strings.Builder
	b.Grow(size)
	b.WriteString(base)
	remaining := size - len(base)
	maxChunk := MaxQiiLineBytes + 1 // includes trailing LF
	for remaining > 0 {
		if remaining <= 2 {
			// Trailing blank lines are legal and simply finalize the block.
			b.WriteString(strings.Repeat("\n", remaining))
			break
		}
		chunk := remaining
		if chunk > maxChunk {
			chunk = maxChunk
		}
		b.WriteByte(' ')
		b.WriteString(strings.Repeat("a", chunk-2))
		b.WriteByte('\n')
		remaining -= chunk
	}
	return b.String()
}

// indepExactNameListInput is a valid -Slq input of exactly
// MaxNameListInputBytes bytes containing MaxNameListRecords duplicate lines.
func indepExactNameListInput() string {
	line := strings.Repeat("a", 31) // 31 + LF = 32 bytes per record
	return strings.Repeat(line+"\n", MaxNameListRecords)
}

type indepCountingReader struct {
	r    io.Reader
	read int
}

func (c *indepCountingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.read += n
	return n, err
}

type indepSpongeReader struct {
	remaining int
	read      int
	chunk     byte
}

func (r *indepSpongeReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if n > r.remaining {
		n = r.remaining
	}
	for i := 0; i < n; i++ {
		p[i] = r.chunk
	}
	r.remaining -= n
	r.read += n
	return n, nil
}

type indepErrReader struct{ err error }

func (r indepErrReader) Read([]byte) (int, error) { return 0, r.err }

func TestIndependentOrphanCapsAndExistingParserUnchanged(t *testing.T) {
	if MaxQiiInputBytes != 16*1024*1024 {
		t.Fatalf("MaxQiiInputBytes = %d, want 16 MiB", MaxQiiInputBytes)
	}
	if MaxQiiRecords != 16384 {
		t.Fatalf("MaxQiiRecords = %d, want 16384", MaxQiiRecords)
	}
	if MaxQiiLineBytes != 1*1024*1024 {
		t.Fatalf("MaxQiiLineBytes = %d, want 1 MiB", MaxQiiLineBytes)
	}
	if MaxNameListInputBytes != 4*1024*1024 {
		t.Fatalf("MaxNameListInputBytes = %d, want 4 MiB", MaxNameListInputBytes)
	}
	if MaxNameListRecords != 131072 {
		t.Fatalf("MaxNameListRecords = %d, want 131072", MaxNameListRecords)
	}
	if MaxLineBytes != 64*1024 {
		t.Fatalf("MaxLineBytes = %d, want 64 KiB", MaxLineBytes)
	}
	if MaxInputBytes != 64*1024*1024 {
		t.Fatalf("MaxInputBytes = %d, want 64 MiB", MaxInputBytes)
	}

	// Existing ParseInfo still requires only Name and Version.
	rec, err := ParseInfoBlock("Name : info-only\nVersion : 3:2.0-1\n")
	indepNoErr(t, err)
	if rec.Name != "info-only" || rec.Version != "3:2.0-1" {
		t.Fatalf("ParseInfoBlock minimal record = %#v", rec)
	}

	// Existing ParseInfo preserves duplicate records; ParseQii alone rejects
	// duplicate packages across its blocks.
	block := indepQiiBlock(nil)
	duplicated := block + "\n" + block
	infoRecs, err := ParseInfo(duplicated)
	indepNoErr(t, err)
	if len(infoRecs) != 2 || infoRecs[0].Name != "indep-demo" || infoRecs[1].Name != "indep-demo" {
		t.Fatalf("ParseInfo duplicate packages = %#v", infoRecs)
	}
	qiiRecs, err := ParseQii(duplicated)
	pe := indepFail(t, err, ErrDuplicatePackage)
	if qiiRecs != nil {
		t.Fatalf("ParseQii returned partial records on duplicate: %#v", qiiRecs)
	}
	if pe.Field != "Name" {
		t.Fatalf("duplicate package error field = %q, want Name", pe.Field)
	}

	// Parsing Architecture is a Qii-only check; ParseInfo keeps its old
	// pass-through behavior.
	noneArch := indepQiiBlock(map[string]string{"Architecture": "None"})
	infoNone, err := ParseInfo(noneArch)
	indepNoErr(t, err)
	if len(infoNone) != 1 || infoNone[0].Architecture != "None" {
		t.Fatalf("ParseInfo Architecture None = %#v", infoNone)
	}
	qiiNone, err := ParseQii(noneArch)
	indepFail(t, err, ErrMalformed)
	if qiiNone != nil {
		t.Fatalf("ParseQii Architecture None returned records: %#v", qiiNone)
	}

	// Existing 64 KiB line bound remains in force for ParseInfo.
	const descPrefix = "Description : "
	infoPrefix := "Name : foo\nVersion : 1.0-1\n" + descPrefix
	infoBoundary := infoPrefix + strings.Repeat("a", MaxLineBytes-len(descPrefix)) + "\n"
	infoBoundaryRecs, err := ParseInfo(infoBoundary)
	indepNoErr(t, err)
	if len(infoBoundaryRecs) != 1 || infoBoundaryRecs[0].Description == nil ||
		len(*infoBoundaryRecs[0].Description) != MaxLineBytes-len(descPrefix) {
		t.Fatalf("ParseInfo boundary description was not preserved")
	}
	infoOver := infoPrefix + strings.Repeat("a", MaxLineBytes-len(descPrefix)+1) + "\n"
	if _, err := ParseInfo(infoOver); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("ParseInfo over-boundary error = %v, want ErrLineTooLong", err)
	}

	// The larger Qii line bound does not leak into ParseInfo.
	qiiPrefix := indepQiiBlock(nil) + descPrefix
	longValue := (MaxLineBytes - len(descPrefix)) + 4096 // > 64 KiB, < 1 MiB
	longInput := qiiPrefix + strings.Repeat("b", longValue) + "\n"
	if _, err := ParseInfo(longInput); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("ParseInfo long Qii-style line error = %v, want ErrLineTooLong", err)
	}
	qiiRecs, err = ParseQii(longInput)
	indepNoErr(t, err)
	if len(qiiRecs) != 1 || qiiRecs[0].Description == nil || len(*qiiRecs[0].Description) != longValue {
		t.Fatalf("ParseQii long line record = %#v", qiiRecs)
	}
}

func TestIndependentParseQiiRequiredLabelsAndListSentinels(t *testing.T) {
	required := []string{
		"Name",
		"Version",
		"Architecture",
		"Install Reason",
		"Depends On",
		"Optional Deps",
		"Provides",
		"Backup Files",
	}
	for _, label := range required {
		t.Run("missing-"+label, func(t *testing.T) {
			recs, err := ParseQii(indepQiiBlock(nil, label))
			indepFail(t, err, ErrMissingField)
			if recs != nil {
				t.Fatalf("returned records on missing %s: %#v", label, recs)
			}
		})
	}

	// Literal None produces non-nil, zero-length list slices.
	recs, err := ParseQii(indepQiiBlock(map[string]string{"Name": "none-lists"}))
	indepNoErr(t, err)
	if len(recs) != 1 {
		t.Fatalf("records = %d, want 1", len(recs))
	}
	rec := recs[0]
	if rec.DependsOn == nil || len(rec.DependsOn) != 0 {
		t.Fatalf("DependsOn None = %#v, want non-nil empty", rec.DependsOn)
	}
	if rec.OptionalDeps == nil || len(rec.OptionalDeps) != 0 {
		t.Fatalf("OptionalDeps None = %#v, want non-nil empty", rec.OptionalDeps)
	}
	if rec.Provides == nil || len(rec.Provides) != 0 {
		t.Fatalf("Provides None = %#v, want non-nil empty", rec.Provides)
	}
	if rec.BackupFiles == nil || len(rec.BackupFiles) != 0 {
		t.Fatalf("BackupFiles None = %#v, want non-nil empty", rec.BackupFiles)
	}
	for _, label := range required {
		if !rec.HasField(label) {
			t.Fatalf("parsed record is missing field %q", label)
		}
	}

	// An empty list value is malformed, never another spelling of None.
	for _, label := range []string{"Depends On", "Optional Deps", "Provides", "Backup Files"} {
		t.Run("empty-"+label, func(t *testing.T) {
			recs, err := ParseQii(indepQiiBlock(map[string]string{label: ""}))
			pe := indepFail(t, err, ErrMalformed)
			if pe.Field != label {
				t.Fatalf("error field = %q, want %q", pe.Field, label)
			}
			if recs != nil {
				t.Fatalf("returned partial records: %#v", recs)
			}
		})
	}
}

func TestIndependentParseQiiArchitectureAndScalarContinuations(t *testing.T) {
	valid := []string{
		"x86_64",
		"any",
		"a",
		"A0._-z",
		"A" + strings.Repeat("b", 63), // 64 bytes
	}
	for _, arch := range valid {
		t.Run("valid-arch-"+arch, func(t *testing.T) {
			recs, err := ParseQii(indepQiiBlock(map[string]string{"Architecture": arch}))
			indepNoErr(t, err)
			if len(recs) != 1 || recs[0].Architecture != arch {
				t.Fatalf("Architecture %q parsed as %#v", arch, recs)
			}
		})
	}

	invalid := []string{
		"None",
		"",
		"-arch",
		"_arch",
		".arch",
		"arch ",
		"arch with space",
		"arch/x",
		"arch+1",
		"arché",
		"A" + strings.Repeat("b", 64), // 65 bytes
	}
	for _, arch := range invalid {
		t.Run("invalid-arch-"+arch, func(t *testing.T) {
			recs, err := ParseQii(indepQiiBlock(map[string]string{"Architecture": arch}))
			indepFail(t, err, ErrMalformed)
			if recs != nil {
				t.Fatalf("returned partial records: %#v", recs)
			}
		})
	}

	// Required scalar fields reject continuation lines.
	scalars := []string{"Name", "Version", "Architecture", "Install Reason"}
	baseValue := map[string]string{
		"Name":           "cont-name",
		"Version":        "1.0-1",
		"Architecture":   "x86_64",
		"Install Reason": "1",
	}
	for _, label := range scalars {
		t.Run("continuation-"+label, func(t *testing.T) {
			value := baseValue[label] + "\n    continuation"
			recs, err := ParseQii(indepQiiBlock(map[string]string{label: value}))
			pe := indepFail(t, err, ErrMalformed)
			if pe.Field != label {
				t.Fatalf("continuation error field = %q, want %q", pe.Field, label)
			}
			if recs != nil {
				t.Fatalf("returned partial records: %#v", recs)
			}
		})
	}
}

func TestIndependentParseQiiInstallReasonMapping(t *testing.T) {
	rawCases := []struct {
		raw  string
		want InstallReason
	}{
		{"", InstallReasonExplicit},
		{"0", InstallReasonExplicit},
		{"1", InstallReasonDependency},
		{"2", InstallReasonUnknown},
		{"01", InstallReasonUnknown},
		{" 1", InstallReasonUnknown},
		{"Unknown", InstallReasonUnknown},
		{"Explicitly installed", InstallReasonUnknown},
		{"future-token", InstallReasonUnknown},
	}
	for _, tc := range rawCases {
		got := ParseQiiInstallReason(tc.raw)
		if got != tc.want {
			t.Fatalf("ParseQiiInstallReason(%q) = %q, want %q", tc.raw, got, tc.want)
		}
		if tc.raw != "1" && got == InstallReasonDependency {
			t.Fatalf("ParseQiiInstallReason(%q) unexpectedly mapped to dependency", tc.raw)
		}
	}
	// Existing rendered parser remains separate from the raw-token parser.
	if got := ParseInstallReason("explicit"); got != InstallReasonExplicit {
		t.Fatalf("ParseInstallReason(explicit) = %q, want explicit", got)
	}
	if got := ParseQiiInstallReason("explicit"); got != InstallReasonUnknown {
		t.Fatalf("ParseQiiInstallReason(explicit) = %q, want unknown", got)
	}

	qiiCases := []struct {
		label string
		raw   string
		want  InstallReason
	}{
		{"rendered-explicit", "Explicitly installed", InstallReasonExplicit},
		{"rendered-dependency", "Installed as a dependency for another package", InstallReasonDependency},
		{"raw-0", "0", InstallReasonExplicit},
		{"raw-1", "1", InstallReasonDependency},
		{"unknown-word", "Unknown", InstallReasonUnknown},
		{"raw-2", "2", InstallReasonUnknown},
		{"lowercase-unknown", "unknown", InstallReasonUnknown},
		{"localized", "Installé explicitement", InstallReasonUnknown},
		{"future-rendered", "Explicitly installed in future format", InstallReasonUnknown},
		{"raw-enum-word", "dependency", InstallReasonUnknown},
		{"raw-enum-word-explicit", "explicit", InstallReasonUnknown},
	}
	for _, tc := range qiiCases {
		t.Run(tc.label, func(t *testing.T) {
			recs, err := ParseQii(indepQiiBlock(map[string]string{
				"Name":           "reason-case",
				"Install Reason": tc.raw,
			}))
			indepNoErr(t, err)
			if len(recs) != 1 {
				t.Fatalf("records = %d, want 1", len(recs))
			}
			if recs[0].InstallReason != tc.want {
				t.Fatalf("InstallReason(%q) = %q, want %q", tc.raw, recs[0].InstallReason, tc.want)
			}
			if recs[0].InstallReasonText != tc.raw {
				t.Fatalf("InstallReasonText = %q, want %q", recs[0].InstallReasonText, tc.raw)
			}
		})
	}

	// Required label missing, empty value, whitespace-only, and continuation
	// all fail closed.
	t.Run("missing-label", func(t *testing.T) {
		recs, err := ParseQii(indepQiiBlock(nil, "Install Reason"))
		pe := indepFail(t, err, ErrMissingField)
		if pe.Field != "Install Reason" || recs != nil {
			t.Fatalf("missing reason: field=%q recs=%#v", pe.Field, recs)
		}
	})
	for name, value := range map[string]string{
		"empty":             "",
		"whitespace-only":   "   ",
		"continuation":      "1\n    continued",
		"continuation-only": "\n    1",
	} {
		t.Run(name, func(t *testing.T) {
			recs, err := ParseQii(indepQiiBlock(map[string]string{"Install Reason": value}))
			pe := indepFail(t, err, ErrMalformed)
			if pe.Field != "Install Reason" {
				t.Fatalf("error field = %q, want Install Reason", pe.Field)
			}
			if recs != nil {
				t.Fatalf("returned partial records: %#v", recs)
			}
		})
	}
}

func TestIndependentParseQiiDuplicateHandling(t *testing.T) {
	duplicateCases := []struct {
		field string
		line  string
	}{
		{"Name", "Name : other\n"},
		{"Version", "Version : 2.0-1\n"},
		{"Architecture", "Architecture : aarch64\n"},
		{"Install Reason", "Install Reason : 0\n"},
		{"Depends On", "Depends On : None\n"},
		{"Optional Deps", "Optional Deps : None\n"},
		{"Provides", "Provides : None\n"},
		{"Backup Files", "Backup Files : None\n"},
	}
	for _, tc := range duplicateCases {
		t.Run("duplicate-field-"+tc.field, func(t *testing.T) {
			recs, err := ParseQii(indepQiiBlock(nil) + tc.line)
			pe := indepFail(t, err, ErrDuplicateField)
			if pe.Field != tc.field {
				t.Fatalf("error field = %q, want %q", pe.Field, tc.field)
			}
			if errors.Is(err, ErrDuplicatePackage) {
				t.Fatalf("duplicate field error unexpectedly matched ErrDuplicatePackage")
			}
			if recs != nil {
				t.Fatalf("returned partial records: %#v", recs)
			}
		})
	}

	t.Run("distinct-blocks-accepted", func(t *testing.T) {
		input := indepQiiBlock(map[string]string{"Name": "first"}) +
			"\n" +
			indepQiiBlock(map[string]string{"Name": "second"})
		recs, err := ParseQii(input)
		indepNoErr(t, err)
		if len(recs) != 2 || recs[0].Name != "first" || recs[1].Name != "second" {
			t.Fatalf("distinct blocks = %#v", recs)
		}
	})

	t.Run("duplicate-package-blocks", func(t *testing.T) {
		input := indepQiiBlock(map[string]string{"Name": "same-pkg", "Version": "1-1"}) +
			"\n" +
			indepQiiBlock(map[string]string{"Name": "same-pkg", "Version": "2-1"})
		recs, err := ParseQii(input)
		pe := indepFail(t, err, ErrDuplicatePackage)
		if pe.Field != "Name" {
			t.Fatalf("duplicate package error field = %q, want Name", pe.Field)
		}
		if pe.Line == 0 {
			t.Fatalf("duplicate package error has no line number")
		}
		if recs != nil {
			t.Fatalf("returned partial records on duplicate package: %#v", recs)
		}
	})

	t.Run("duplicate-name-in-second-block", func(t *testing.T) {
		// A repeated Name without a blank separator is also a duplicate field
		// within one block, not a second record.
		input := indepQiiBlock(map[string]string{"Name": "same-pkg"}) +
			indepQiiBlock(map[string]string{"Name": "same-pkg"})
		recs, err := ParseQii(input)
		indepFail(t, err, ErrDuplicateField)
		if recs != nil {
			t.Fatalf("returned partial records: %#v", recs)
		}
	})
}

func TestIndependentParseQiiCompleteRecordAndInnerValidation(t *testing.T) {
	input := "Name : alpha\n" +
		"Version : 1:2.3.4-5\n" +
		"Architecture : x86_64\n" +
		"Provides : alpha=1:2.3.4-5  virt  alt=2.0-1\n" +
		"Depends On : libfoo>=1.0  libbar=2:3.0-1  bare\n" +
		"Optional Deps : opt>=1: note [installed]\n" +
		"                opt2=2.0-1: extra [installed: 3.0-1]\n" +
		"                plain\n" +
		"Install Reason : 0\n" +
		"Backup Files : /etc/alpha.conf [modified]\n" +
		"                /etc/alpha/state.dat [unreadable]\n"
	recs, err := ParseQii(input)
	indepNoErr(t, err)
	if len(recs) != 1 {
		t.Fatalf("records = %d, want 1", len(recs))
	}
	rec := recs[0]
	if rec.Name != "alpha" || rec.Version != "1:2.3.4-5" || rec.Architecture != "x86_64" {
		t.Fatalf("scalar fields = %#v", rec)
	}
	if rec.InstallReason != InstallReasonExplicit || rec.InstallReasonText != "0" {
		t.Fatalf("reason = %q text=%q", rec.InstallReason, rec.InstallReasonText)
	}
	if want := []string{"alpha=1:2.3.4-5", "virt", "alt=2.0-1"}; !reflect.DeepEqual(rec.Provides, want) {
		t.Fatalf("Provides = %#v, want %#v", rec.Provides, want)
	}
	if want := []string{"libfoo>=1.0", "libbar=2:3.0-1", "bare"}; !reflect.DeepEqual(rec.DependsOn, want) {
		t.Fatalf("DependsOn = %#v, want %#v", rec.DependsOn, want)
	}
	if want := []string{
		"opt>=1: note [installed]",
		"opt2=2.0-1: extra [installed: 3.0-1]",
		"plain",
	}; !reflect.DeepEqual(rec.OptionalDeps, want) {
		t.Fatalf("OptionalDeps = %#v, want %#v", rec.OptionalDeps, want)
	}
	if want := []string{"/etc/alpha.conf [modified]", "/etc/alpha/state.dat [unreadable]"}; !reflect.DeepEqual(rec.BackupFiles, want) {
		t.Fatalf("BackupFiles = %#v, want %#v", rec.BackupFiles, want)
	}
	optField, ok := rec.LookupField("Optional Deps")
	if !ok || len(optField.Continuation) != 2 {
		t.Fatalf("Optional Deps field = %#v, ok=%v", optField, ok)
	}

	innerErrors := []struct {
		name  string
		label string
		value string
	}{
		{"depends-double-op", "Depends On", "lib>>1"},
		{"depends-bad-version", "Depends On", "lib=1!"},
		{"depends-empty", "Depends On", ""},
		{"provides-operator", "Provides", "virt>1"},
		{"provides-empty-version", "Provides", "virt="},
		{"provides-empty", "Provides", ""},
		{"optional-malformed-marker", "Optional Deps", "opt [installed: 1.0"},
		{"optional-empty", "Optional Deps", ""},
		{"backup-unknown-state", "Backup Files", "/etc/x.conf [deleted]"},
		{"backup-relative", "Backup Files", "etc/x.conf [modified]"},
		{"backup-empty", "Backup Files", ""},
	}
	for _, tc := range innerErrors {
		t.Run(tc.name, func(t *testing.T) {
			recs, err := ParseQii(indepQiiBlock(map[string]string{tc.label: tc.value}))
			pe := indepFail(t, err, ErrMalformed)
			if pe.Field != tc.label {
				t.Fatalf("error field = %q, want %q", pe.Field, tc.label)
			}
			if recs != nil {
				t.Fatalf("returned partial records: %#v", recs)
			}
		})
	}
}

func TestIndependentRelationTokenValidation(t *testing.T) {
	validDeps := []struct {
		raw  string
		want Dependency
	}{
		{"foo", Dependency{Name: "foo"}},
		{"foo>=1", Dependency{Name: "foo", Constraint: ">=1"}},
		{"foo<=2.0-1", Dependency{Name: "foo", Constraint: "<=2.0-1"}},
		{"foo=1:2.3-4", Dependency{Name: "foo", Constraint: "=1:2.3-4"}},
		{"foo>1", Dependency{Name: "foo", Constraint: ">1"}},
		{"foo<1", Dependency{Name: "foo", Constraint: "<1"}},
		{"libfoo.so=1-64", Dependency{Name: "libfoo.so", Constraint: "=1-64"}},
		{"foo@bar_baz+1", Dependency{Name: "foo@bar_baz+1"}},
		{"a>=1:2.0-3~rc1", Dependency{Name: "a", Constraint: ">=1:2.0-3~rc1"}},
	}
	for _, tc := range validDeps {
		got, err := ParseDependency(tc.raw)
		indepNoErr(t, err)
		if got != tc.want {
			t.Fatalf("ParseDependency(%q) = %#v, want %#v", tc.raw, got, tc.want)
		}
	}
	// Exact raw dependency length boundary: 255 + 2 + 255 = 512 bytes.
	depName255 := strings.Repeat("d", 255)
	depBound255 := strings.Repeat("1", 255)
	depExact := depName255 + ">=" + depBound255
	if len(depExact) != 512 {
		t.Fatalf("dependency fixture length = %d, want 512", len(depExact))
	}
	gotDep, err := ParseDependency(depExact)
	indepNoErr(t, err)
	if gotDep != (Dependency{Name: depName255, Constraint: ">=" + depBound255}) {
		t.Fatalf("exact-length dependency = %#v", gotDep)
	}

	invalidDeps := []struct {
		name string
		raw  string
		kind error
	}{
		{"empty", "", ErrMalformed},
		{"over-512", strings.Repeat("a", 513), ErrMalformed},
		{"leading-space", " foo", ErrMalformed},
		{"trailing-space", "foo ", ErrMalformed},
		{"space-before-op", "foo >=1", ErrMalformed},
		{"space-after-op", "foo>= 1", ErrMalformed},
		{"internal-space", "foo bar", ErrMalformed},
		{"nul", "foo\x00>=1", ErrControlChar},
		{"tab", "foo\tbar", ErrControlChar},
		{"newline", "foo\nbar", ErrControlChar},
		{"esc", "foo>=1\x1b", ErrControlChar},
		{"del", "foo=\x7f", ErrControlChar},
		{"c1-control", "foo=\u0085", ErrControlChar},
		{"invalid-utf8-value", "foo=\xff", ErrInvalidUTF8},
		{"invalid-utf8-name", "foo\xff", ErrInvalidUTF8},
		{"dangling-ge", "foo>=", ErrInvalidVersion},
		{"dangling-le", "foo<=", ErrInvalidVersion},
		{"dangling-eq", "foo=", ErrInvalidVersion},
		{"dangling-gt", "foo>", ErrInvalidVersion},
		{"dangling-lt", "foo<", ErrInvalidVersion},
		{"double-gt", "foo>>1", ErrInvalidVersion},
		{"eq-gt", "foo=>1", ErrInvalidVersion},
		{"lt-gt", "foo<>1", ErrInvalidVersion},
		{"double-eq", "foo==1", ErrInvalidVersion},
		{"trailing-op", "foo>=1>2", ErrInvalidVersion},
		{"bad-version-char", "foo=1!", ErrInvalidVersion},
		{"empty-epoch", "foo=:1", ErrInvalidVersion},
		{"non-numeric-epoch", "foo=a:1", ErrInvalidVersion},
		{"multiple-colons", "foo=1:2:3", ErrInvalidVersion},
		{"invalid-name-dot", ".foo>=1", ErrInvalidName},
		{"invalid-name-bang", "foo!>=1", ErrInvalidName},
		{"empty-name", ">=1", ErrInvalidName},
	}
	for _, tc := range invalidDeps {
		t.Run("dep-"+tc.name, func(t *testing.T) {
			got, err := ParseDependency(tc.raw)
			indepFail(t, err, tc.kind)
			if got != (Dependency{}) {
				t.Fatalf("failed ParseDependency returned %#v", got)
			}
		})
	}

	validProvisions := []struct {
		raw  string
		want Provision
	}{
		{"foo", Provision{Name: "foo"}},
		{"virt=1.2-1", Provision{Name: "virt", Version: "1.2-1"}},
		{"foo=1:2.3-4~rc1", Provision{Name: "foo", Version: "1:2.3-4~rc1"}},
		{"foo=a", Provision{Name: "foo", Version: "a"}},
	}
	for _, tc := range validProvisions {
		got, err := ParseProvision(tc.raw)
		indepNoErr(t, err)
		if got != tc.want {
			t.Fatalf("ParseProvision(%q) = %#v, want %#v", tc.raw, got, tc.want)
		}
	}
	// Exact raw provision length boundary: 255 + 1 + 255 = 511 bytes.
	provName255 := strings.Repeat("p", 255)
	provVer255 := strings.Repeat("1", 255)
	provExact := provName255 + "=" + provVer255
	if len(provExact) != 511 {
		t.Fatalf("provision fixture length = %d, want 511", len(provExact))
	}
	gotProv, err := ParseProvision(provExact)
	indepNoErr(t, err)
	if gotProv != (Provision{Name: provName255, Version: provVer255}) {
		t.Fatalf("exact-length provision = %#v", gotProv)
	}

	invalidProvisions := []struct {
		name string
		raw  string
		kind error
	}{
		{"empty", "", ErrMalformed},
		{"over-511", strings.Repeat("a", 512), ErrMalformed},
		{"greater", "foo>1", ErrMalformed},
		{"less", "foo<1", ErrMalformed},
		{"ge", "foo>=1", ErrMalformed},
		{"le", "foo<=1", ErrMalformed},
		{"extra-equals", "foo=1=2", ErrMalformed},
		{"double-equals", "foo==1", ErrMalformed},
		{"leading-space", " foo=1", ErrMalformed},
		{"trailing-space", "foo=1 ", ErrMalformed},
		{"op-space", "foo =1", ErrMalformed},
		{"empty-version", "foo=", ErrInvalidVersion},
		{"bad-version-char", "foo=1!2", ErrInvalidVersion},
		{"empty-epoch", "foo=:1", ErrInvalidVersion},
		{"non-numeric-epoch", "foo=a:1", ErrInvalidVersion},
		{"multiple-colons", "foo=1:2:3", ErrInvalidVersion},
		{"nul", "foo=\x00", ErrControlChar},
		{"esc", "foo=\x1b", ErrControlChar},
		{"tab", "foo=\t", ErrControlChar},
		{"invalid-utf8", "foo=\xff", ErrInvalidUTF8},
		{"invalid-name-dash", "-foo=1", ErrInvalidName},
		{"invalid-name-dot", ".foo", ErrInvalidName},
	}
	for _, tc := range invalidProvisions {
		t.Run("prov-"+tc.name, func(t *testing.T) {
			got, err := ParseProvision(tc.raw)
			indepFail(t, err, tc.kind)
			if got != (Provision{}) {
				t.Fatalf("failed ParseProvision returned %#v", got)
			}
		})
	}
}

func TestIndependentOptionalDependencyMarkersAndCaps(t *testing.T) {
	valid := []struct {
		name string
		raw  string
		want OptionalDependency
	}{
		{"bare", "opt", OptionalDependency{Name: "opt"}},
		{"version-constraint", "opt>=1", OptionalDependency{Name: "opt", Constraint: ">=1"}},
		{"epoch-constraint", "opt=1:2.0-1", OptionalDependency{Name: "opt", Constraint: "=1:2.0-1"}},
		{"installed-marker", "opt [installed]", OptionalDependency{Name: "opt"}},
		{"installed-marker-with-constraint", "opt>=2 [installed]", OptionalDependency{Name: "opt", Constraint: ">=2"}},
		{"installed-version-marker", "opt=1.0-1 [installed: 2:1.0-2]", OptionalDependency{Name: "opt", Constraint: "=1.0-1"}},
		{"description", "opt: feature note", OptionalDependency{Name: "opt", Description: "feature note"}},
		{"description-installed", "opt>=1: feature note [installed]", OptionalDependency{Name: "opt", Constraint: ">=1", Description: "feature note"}},
		{"description-installed-version", "opt=1.0-1: feature note [installed: 2.0-2]", OptionalDependency{Name: "opt", Constraint: "=1.0-1", Description: "feature note"}},
		{"bare-installed-version", "opt [installed: 1.0-1]", OptionalDependency{Name: "opt"}},
		{"description-colon", "opt: key: value", OptionalDependency{Name: "opt", Description: "key: value"}},
		{"epoch-constraint-description", "libfoo>=1:2.0-3: epoch note", OptionalDependency{Name: "libfoo", Constraint: ">=1:2.0-3", Description: "epoch note"}},
	}
	for _, tc := range valid {
		t.Run("valid-"+tc.name, func(t *testing.T) {
			got, err := ParseOptionalDependency(tc.raw)
			indepNoErr(t, err)
			if got != tc.want {
				t.Fatalf("ParseOptionalDependency(%q) = %#v, want %#v", tc.raw, got, tc.want)
			}
		})
	}

	// Marker version length boundary is the version token cap (255).
	markerVersion255 := "opt [installed: " + strings.Repeat("1", 255) + "]"
	got, err := ParseOptionalDependency(markerVersion255)
	indepNoErr(t, err)
	if got != (OptionalDependency{Name: "opt"}) {
		t.Fatalf("255-byte marker version = %#v", got)
	}

	// Description boundary 4096 accepted; 4097 rejected.
	desc4096 := "opt: " + strings.Repeat("d", 4096)
	got, err = ParseOptionalDependency(desc4096)
	indepNoErr(t, err)
	if got.Name != "opt" || got.Description != strings.Repeat("d", 4096) {
		t.Fatalf("4096-byte description = %#v", got)
	}

	invalid := []struct {
		name string
		raw  string
		kind error
	}{
		{"empty", "", ErrMalformed},
		{"entry-over-6144", "opt: " + strings.Repeat("x", 6145), ErrMalformed},
		{"raw-over-6144", strings.Repeat("a", 6145), ErrMalformed},
		{"description-4097", "opt: " + strings.Repeat("d", 4097), ErrMalformed},
		{"leading-space", " opt", ErrMalformed},
		{"trailing-space", "opt ", ErrMalformed},
		{"core-space", "opt >=1", ErrMalformed},
		{"description-trailing-space", "opt: note ", ErrMalformed},
		{"control-esc", "opt: bad\x1b", ErrControlChar},
		{"nul", "opt\x00", ErrControlChar},
		{"invalid-utf8", "opt: bad\xff", ErrInvalidUTF8},
		{"invalid-core-name", ".opt", ErrInvalidName},
		{"invalid-core-version", "opt>>1", ErrInvalidVersion},
		{"marker-missing-close", "opt [installed: 1.0", ErrMalformed},
		{"marker-missing-space", "opt [installed:1.0]", ErrMalformed},
		{"marker-wrong-case", "opt [Installed]", ErrMalformed},
		{"marker-trailing-text", "opt [installed] trailing", ErrMalformed},
		{"marker-empty-version", "opt [installed: ]", ErrInvalidVersion},
		{"marker-invalid-version", "opt [installed: bad!ver]", ErrInvalidVersion},
		{"marker-version-256", "opt [installed: " + strings.Repeat("1", 256) + "]", ErrInvalidVersion},
		{"duplicate-installed-marker", "opt [installed] [installed]", ErrMalformed},
		{"duplicate-version-marker", "opt [installed: 1.0] [installed: 2.0]", ErrMalformed},
		{"mixed-duplicate-marker", "opt [installed: 1.0] [installed]", ErrMalformed},
		{"marker-before-description", "opt [installed]: desc", ErrMalformed},
	}
	for _, tc := range invalid {
		t.Run("invalid-"+tc.name, func(t *testing.T) {
			got, err := ParseOptionalDependency(tc.raw)
			indepFail(t, err, tc.kind)
			if got != (OptionalDependency{}) {
				t.Fatalf("failed ParseOptionalDependency returned %#v", got)
			}
		})
	}
}

func TestIndependentBackupEntryStatesAndPaths(t *testing.T) {
	valid := []struct {
		name string
		raw  string
		want BackupFile
	}{
		{"modified", "/etc/foo.conf [modified]", BackupFile{Path: "/etc/foo.conf", State: "modified"}},
		{"unmodified", "/var/lib/foo [unmodified]", BackupFile{Path: "/var/lib/foo", State: "unmodified"}},
		{"unreadable", "/etc/foo/unreadable [unreadable]", BackupFile{Path: "/etc/foo/unreadable", State: "unreadable"}},
		{"missing", "/etc/foo/missing [missing]", BackupFile{Path: "/etc/foo/missing", State: "missing"}},
		{"root", "/ [modified]", BackupFile{Path: "/", State: "modified"}},
		{"space-in-path", "/etc/with space.conf [modified]", BackupFile{Path: "/etc/with space.conf", State: "modified"}},
	}
	for _, tc := range valid {
		t.Run("valid-"+tc.name, func(t *testing.T) {
			got, err := ParseBackupEntry(tc.raw)
			indepNoErr(t, err)
			if got != tc.want {
				t.Fatalf("ParseBackupEntry(%q) = %#v, want %#v", tc.raw, got, tc.want)
			}
		})
	}
	// Path length boundary 4096 accepted.
	path4096 := "/" + strings.Repeat("p", 4095)
	got, err := ParseBackupEntry(path4096 + " [unreadable]")
	indepNoErr(t, err)
	if got != (BackupFile{Path: path4096, State: "unreadable"}) {
		t.Fatalf("4096-byte path = %#v", got)
	}

	invalid := []struct {
		name string
		raw  string
		kind error
	}{
		{"empty", "", ErrMalformed},
		{"missing-suffix", "/etc/foo.conf", ErrMalformed},
		{"unknown-suffix", "/etc/foo.conf [unknown]", ErrMalformed},
		{"deleted-suffix", "/etc/foo.conf [deleted]", ErrMalformed},
		{"case-sensitive-suffix", "/etc/foo.conf [Modified]", ErrMalformed},
		{"unclosed-suffix", "/etc/foo.conf [modified", ErrMalformed},
		{"missing-bracket", "/etc/foo.conf modified]", ErrMalformed},
		{"trailing-text", "/etc/foo.conf [modified] extra", ErrMalformed},
		{"multiple-suffixes", "/etc/foo.conf [missing] [modified]", ErrMalformed},
		{"relative-path", "etc/foo.conf [modified]", ErrMalformed},
		{"dirty-parent", "/etc/../foo.conf [modified]", ErrMalformed},
		{"dirty-double-slash", "/etc//foo.conf [modified]", ErrMalformed},
		{"dirty-trailing-slash", "/etc/foo/ [modified]", ErrMalformed},
		{"nul", "/etc/foo\x00.conf [modified]", ErrControlChar},
		{"control", "/etc/foo\x1b.conf [modified]", ErrControlChar},
		{"tab", "/etc/foo\tbar [modified]", ErrControlChar},
		{"invalid-utf8", "/etc/foo\xff.conf [modified]", ErrInvalidUTF8},
		{"path-4097", "/" + strings.Repeat("p", 4096) + " [modified]", ErrMalformed},
		{"entry-4113", "/" + strings.Repeat("p", 4101) + " [modified]", ErrMalformed},
	}
	for _, tc := range invalid {
		t.Run("invalid-"+tc.name, func(t *testing.T) {
			got, err := ParseBackupEntry(tc.raw)
			indepFail(t, err, tc.kind)
			if got != (BackupFile{}) {
				t.Fatalf("failed ParseBackupEntry returned %#v", got)
			}
		})
	}
}

func TestIndependentParseNameListSemantics(t *testing.T) {
	name255 := strings.Repeat("a", 255)
	valid := []struct {
		name string
		in   string
		want []string
	}{
		{"empty-input", "", []string{}},
		{"unsorted", "zlib\nbase\nacl\n", []string{"acl", "base", "zlib"}},
		{"duplicates", "zlib\nbase\nzlib\nbase\n", []string{"base", "zlib"}},
		{"no-final-lf", "zlib\nbase", []string{"base", "zlib"}},
		{"single-final-lf", "base\n", []string{"base"}},
		{"bytewise-order", "+x\n_z\n@y\nZz\n0a\naz\n", []string{"+x", "0a", "@y", "Zz", "_z", "az"}},
		{"allowed-name-chars", "A0b.c_d+e-f\n", []string{"A0b.c_d+e-f"}},
		{"name-255", name255 + "\n", []string{name255}},
	}
	for _, tc := range valid {
		t.Run("valid-"+tc.name, func(t *testing.T) {
			got, err := ParseNameList(tc.in)
			indepNoErr(t, err)
			if got == nil {
				t.Fatalf("ParseNameList(%q) returned nil slice", tc.in)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ParseNameList(%q) = %#v, want %#v", tc.in, got, tc.want)
			}
		})
	}

	invalid := []struct {
		name string
		in   string
		kind error
	}{
		{"blank-only", "\n", ErrMalformed},
		{"leading-blank", "\nfoo\n", ErrMalformed},
		{"internal-blank", "foo\n\nbar\n", ErrMalformed},
		{"trailing-extra-blank", "foo\n\n", ErrMalformed},
		{"leading-whitespace", " foo\n", ErrInvalidName},
		{"trailing-whitespace", "foo \n", ErrInvalidName},
		{"internal-space", "foo bar\n", ErrInvalidName},
		{"tab-control", "foo\tbar\n", ErrControlChar},
		{"esc-control", "foo\x1b\n", ErrControlChar},
		{"nul-control", "foo\x00\n", ErrControlChar},
		{"crlf", "foo\r\n", ErrControlChar},
		{"c1-control", "foo\u0085bar\n", ErrControlChar},
		{"invalid-utf8", "foo\n" + string([]byte{0xff, 0xfe}) + "\n", ErrInvalidUTF8},
		{"non-ascii-name", "café\n", ErrInvalidName},
		{"leading-hyphen", "-foo\n", ErrInvalidName},
		{"leading-dot", ".foo\n", ErrInvalidName},
		{"repo-separator", "core/foo\n", ErrInvalidName},
		{"constraint-token", "foo>=1\n", ErrInvalidName},
		{"extra-column", "foo 1.0-1\n", ErrInvalidName},
		{"name-256", strings.Repeat("a", 256) + "\n", ErrInvalidName},
	}
	for _, tc := range invalid {
		t.Run("invalid-"+tc.name, func(t *testing.T) {
			got, err := ParseNameList(tc.in)
			indepFail(t, err, tc.kind)
			if got != nil {
				t.Fatalf("failed ParseNameList returned %#v", got)
			}
		})
	}
}

func TestIndependentParseNameListCapsAndLineBounds(t *testing.T) {
	// Record count boundary: exactly MaxNameListRecords lines accepted,
	// MaxNameListRecords+1 rejected.
	exactRecords := strings.Repeat("a\n", MaxNameListRecords)
	names, err := ParseNameList(exactRecords)
	indepNoErr(t, err)
	if !reflect.DeepEqual(names, []string{"a"}) {
		t.Fatalf("exact-record names = %#v, want [a]", names)
	}
	overRecords := exactRecords + "a\n"
	names, err = ParseNameList(overRecords)
	indepFail(t, err, ErrTooManyRecords)
	if names != nil {
		t.Fatalf("over-record ParseNameList returned partial names: %#v", names)
	}

	// Input byte boundary: exactly 4 MiB accepted (also exactly the record
	// count), one byte more rejected before parsing.
	exactInput := indepExactNameListInput()
	if len(exactInput) != MaxNameListInputBytes {
		t.Fatalf("exact name-list input length = %d, want %d", len(exactInput), MaxNameListInputBytes)
	}
	line31 := strings.Repeat("a", 31)
	names, err = ParseNameList(exactInput)
	indepNoErr(t, err)
	if !reflect.DeepEqual(names, []string{line31}) {
		t.Fatalf("exact-input names = %#v, want [%q]", names, line31)
	}
	overInput := exactInput + "\n"
	names, err = ParseNameList(overInput)
	indepFail(t, err, ErrInputTooLarge)
	if names != nil {
		t.Fatalf("over-input ParseNameList returned partial names: %#v", names)
	}

	// Reader exact bound and bounded over-cap consumption.
	reader := &indepCountingReader{r: strings.NewReader(exactInput)}
	names, err = ParseNameListReader(reader)
	indepNoErr(t, err)
	if !reflect.DeepEqual(names, []string{line31}) {
		t.Fatalf("ParseNameListReader exact names = %#v", names)
	}
	if reader.read != len(exactInput) {
		t.Fatalf("ParseNameListReader read %d bytes for exact input, want %d", reader.read, len(exactInput))
	}
	big := &indepSpongeReader{remaining: MaxNameListInputBytes + 64, chunk: 'a'}
	names, err = ParseNameListReader(big)
	indepFail(t, err, ErrInputTooLarge)
	if names != nil {
		t.Fatalf("over-cap ParseNameListReader returned partial names: %#v", names)
	}
	if big.read > MaxNameListInputBytes+1 {
		t.Fatalf("ParseNameListReader consumed %d bytes, want at most %d", big.read, MaxNameListInputBytes+1)
	}

	// Line bound: a line of exactly MaxLineBytes passes line validation but
	// still fails package-name validation; MaxLineBytes+1 fails line length.
	exactLine := strings.Repeat("a", MaxLineBytes)
	names, err = ParseNameList(exactLine + "\n")
	indepFail(t, err, ErrInvalidName)
	if errors.Is(err, ErrLineTooLong) {
		t.Fatalf("exact MaxLineBytes line unexpectedly matched ErrLineTooLong: %v", err)
	}
	if names != nil {
		t.Fatalf("overlong-name ParseNameList returned partial names: %#v", names)
	}
	overLine := exactLine + "a\n"
	names, err = ParseNameList(overLine)
	indepFail(t, err, ErrLineTooLong)
	if names != nil {
		t.Fatalf("over-long-line ParseNameList returned partial names: %#v", names)
	}
}

func TestIndependentParseQiiCapsAndLineBounds(t *testing.T) {
	// Qii line bound is 1 MiB, distinct from existing MaxLineBytes.
	const descPrefix = "Description : "
	valueLen := MaxQiiLineBytes - len(descPrefix)
	lineExact := indepQiiBlock(nil) + descPrefix + strings.Repeat("d", valueLen) + "\n"
	recs, err := ParseQii(lineExact)
	indepNoErr(t, err)
	if len(recs) != 1 || recs[0].Description == nil || len(*recs[0].Description) != valueLen {
		t.Fatalf("exact MaxQiiLineBytes record = %#v", recs)
	}
	lineOver := indepQiiBlock(nil) + descPrefix + strings.Repeat("d", valueLen+1) + "\n"
	recs, err = ParseQii(lineOver)
	indepFail(t, err, ErrLineTooLong)
	if recs != nil {
		t.Fatalf("over-line ParseQii returned partial records: %#v", recs)
	}

	// Record count boundary: MaxQiiRecords accepted, one more rejected.
	exactRecords := indepManyQiiBlocks(t, MaxQiiRecords)
	recs, err = ParseQii(exactRecords)
	indepNoErr(t, err)
	if len(recs) != MaxQiiRecords {
		t.Fatalf("exact record count = %d, want %d", len(recs), MaxQiiRecords)
	}
	if recs[0].Name != "indep00000" || recs[len(recs)-1].Name != fmt.Sprintf("indep%05d", MaxQiiRecords-1) {
		t.Fatalf("record order first=%q last=%q", recs[0].Name, recs[len(recs)-1].Name)
	}
	overRecords := exactRecords + "\n" + indepQiiBlock(map[string]string{"Name": "indep-extra"})
	recs, err = ParseQii(overRecords)
	indepFail(t, err, ErrTooManyRecords)
	if recs != nil {
		t.Fatalf("over-record ParseQii returned partial records: %#v", recs)
	}

	// Input byte boundary: exactly 16 MiB accepted; one more byte rejected.
	exactInput := indepPaddedQii(MaxQiiInputBytes)
	if len(exactInput) != MaxQiiInputBytes {
		t.Fatalf("exact Qii input length = %d, want %d", len(exactInput), MaxQiiInputBytes)
	}
	recs, err = ParseQii(exactInput)
	indepNoErr(t, err)
	if len(recs) != 1 || recs[0].Name != "big" || recs[0].Architecture != "x86_64" || recs[0].InstallReason != InstallReasonDependency {
		t.Fatalf("exact Qii input records = %#v", recs)
	}
	overInput := exactInput + "\n"
	recs, err = ParseQii(overInput)
	indepFail(t, err, ErrInputTooLarge)
	if recs != nil {
		t.Fatalf("over-input ParseQii returned partial records: %#v", recs)
	}

	// Reader exact cap and bounded over-cap consumption.
	reader := &indepCountingReader{r: strings.NewReader(exactInput)}
	recs, err = ParseQiiReader(reader)
	indepNoErr(t, err)
	if len(recs) != 1 || recs[0].Name != "big" {
		t.Fatalf("ParseQiiReader exact records = %#v", recs)
	}
	if reader.read != len(exactInput) {
		t.Fatalf("ParseQiiReader read %d bytes for exact input, want %d", reader.read, len(exactInput))
	}
	big := &indepSpongeReader{remaining: MaxQiiInputBytes + 64, chunk: 'a'}
	recs, err = ParseQiiReader(big)
	indepFail(t, err, ErrInputTooLarge)
	if recs != nil {
		t.Fatalf("over-cap ParseQiiReader returned partial records: %#v", recs)
	}
	if big.read > MaxQiiInputBytes+1 {
		t.Fatalf("ParseQiiReader consumed %d bytes, want at most %d", big.read, MaxQiiInputBytes+1)
	}
}

func TestIndependentOrphanReaders(t *testing.T) {
	validQii := indepQiiBlock(map[string]string{"Name": "reader-demo"})
	recs, err := ParseQiiReader(strings.NewReader(validQii))
	indepNoErr(t, err)
	if len(recs) != 1 || recs[0].Name != "reader-demo" {
		t.Fatalf("ParseQiiReader = %#v", recs)
	}
	names, err := ParseNameListReader(strings.NewReader("zlib\nbase\n"))
	indepNoErr(t, err)
	if !reflect.DeepEqual(names, []string{"base", "zlib"}) {
		t.Fatalf("ParseNameListReader = %#v", names)
	}

	var nilReader io.Reader
	if _, err := ParseQiiReader(nilReader); !errors.Is(err, ErrNilReader) {
		t.Fatalf("nil Qii reader error = %v, want ErrNilReader", err)
	}
	if _, err := ParseNameListReader(nilReader); !errors.Is(err, ErrNilReader) {
		t.Fatalf("nil name-list reader error = %v, want ErrNilReader", err)
	}

	boom := errors.New("independent reader failure")
	if _, err := ParseQiiReader(indepErrReader{err: boom}); !errors.Is(err, boom) {
		t.Fatalf("failing Qii reader error = %v, want wrapped reader failure", err)
	}
	if _, err := ParseNameListReader(indepErrReader{err: boom}); !errors.Is(err, boom) {
		t.Fatalf("failing name-list reader error = %v, want wrapped reader failure", err)
	}
}
