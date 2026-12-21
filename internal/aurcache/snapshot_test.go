package aurcache_test

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"pscku/internal/aur"
	"pscku/internal/aurcache"
)

func acStrPtr(s string) *string { return &s }

func acItem(name, pkgbase, version string, desc *string) aurcache.SnapshotItem {
	return aurcache.SnapshotItem{Name: name, PackageBase: pkgbase, Version: version, Description: desc}
}

func acRequireCodedError(t *testing.T, err error, code string, exit int) *aurcache.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %s (exit %d), got nil", code, exit)
	}
	var ae *aurcache.Error
	if !errors.As(err, &ae) {
		t.Fatalf("error type = %T (%v), want *aurcache.Error", err, err)
	}
	if ae.Code != code {
		t.Fatalf("error code = %q, want %q (err: %v)", ae.Code, code, err)
	}
	if ae.ExitCode() != exit {
		t.Fatalf("error exit = %d, want %d (code %s)", ae.ExitCode(), exit, code)
	}
	if ae.Reason == "" {
		t.Fatalf("error reason is empty for code %s", code)
	}
	return ae
}

func acRequireCorrupt(t *testing.T, err error) *aurcache.Error {
	t.Helper()
	if err == nil {
		t.Fatal("expected corruption error, got nil")
	}
	if !errors.Is(err, aurcache.ErrCorrupt) {
		t.Fatalf("error does not match ErrCorrupt: %v", err)
	}
	return acRequireCodedError(t, err, "cache.corrupt", 1)
}

const (
	acGoldenSearchJSON = `{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"Alpha","pkgbase":"Alpha","version":"1.0-1","description":null},{"name":"alpha","pkgbase":"alpha-base","version":"2.0-1","description":"says \"hi\" \\ <tag> & café / path"},{"name":"zeta","pkgbase":"zeta","version":"1.0-1","description":"line"}]}`
	acSimpleItemJSON   = `{"name":"alpha","pkgbase":"alpha","version":"1-1","description":null}`
	acValidSearchJSON  = `{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[` + acSimpleItemJSON + `]}`
)

func acConflictRows() []aur.Package {
	return []aur.Package{
		{
			ID:          9,
			Name:        "zeta",
			Version:     "1.0-1",
			Description: "line",
			URL:         "https://secret.example/?q=SECRET-TERM",
			Depends:     []string{"hidden-dependency"},
			Maintainer:  acStrPtr("SECRET-MAINTAINER"),
		},
		{
			ID:             1,
			Name:           "alpha",
			PackageBase:    "alpha-base",
			Version:        "2.0-1",
			Description:    "says \"hi\" \\ <tag> & café / path",
			PackageBaseID:  77,
			NumVotes:       123,
			Popularity:     1.5,
			Keywords:       []string{"SECRET-KEYWORD"},
			License:        []string{"MIT"},
			LastModified:   123456789,
			FirstSubmitted: 123,
		},
		{
			// Exact duplicate normalized row (different ignored extras).
			Name:        "alpha",
			PackageBase: "alpha-base",
			Version:     "2.0-1",
			Description: "says \"hi\" \\ <tag> & café / path",
			ID:          99,
			Groups:      []string{"other"},
		},
		{
			ID:          2,
			Name:        "Alpha",
			PackageBase: "Alpha",
			Version:     "1.0-1",
			Description: "",
			URL:         "https://another.example/SECRET-URL",
		},
	}
}

func TestNormalizeSearchGoldenCanonical(t *testing.T) {
	rows := acConflictRows()
	before := append([]aur.Package(nil), rows...)

	snap, err := aurcache.NormalizeSearch(rows)
	if err != nil {
		t.Fatalf("NormalizeSearch error: %v", err)
	}
	if snap.Schema != aurcache.SnapshotSchemaV1 || snap.Operation != aurcache.OpSearch {
		t.Fatalf("snapshot header = %q/%q", snap.Schema, snap.Operation)
	}
	if len(snap.Items) != 3 {
		t.Fatalf("item count = %d, want 3 (duplicates removed)", len(snap.Items))
	}
	wantItems := []aurcache.SnapshotItem{
		acItem("Alpha", "Alpha", "1.0-1", nil),
		acItem("alpha", "alpha-base", "2.0-1", acStrPtr("says \"hi\" \\ <tag> & café / path")),
		acItem("zeta", "zeta", "1.0-1", acStrPtr("line")),
	}
	if !reflect.DeepEqual(snap.Items, wantItems) {
		t.Fatalf("items = %#v, want %#v", snap.Items, wantItems)
	}
	if !reflect.DeepEqual(rows, before) {
		t.Fatal("NormalizeSearch mutated input rows")
	}

	encoded, err := aurcache.EncodeSnapshot(snap)
	if err != nil {
		t.Fatalf("EncodeSnapshot error: %v", err)
	}
	if string(encoded) != acGoldenSearchJSON {
		t.Fatalf("encoded snapshot:\n got: %s\nwant: %s", encoded, acGoldenSearchJSON)
	}
	if bytes.HasSuffix(encoded, []byte("\n")) {
		t.Fatal("canonical encoding has trailing newline")
	}
	if bytes.Contains(encoded, []byte("SECRET")) {
		t.Fatalf("snapshot retained upstream extra fields: %s", encoded)
	}

	// Reordered input and duplicates normalize to byte-identical output.
	reordered, err := aurcache.NormalizeSearch([]aur.Package{rows[2], rows[3], rows[0], rows[1]})
	if err != nil {
		t.Fatal(err)
	}
	again, err := aurcache.EncodeSnapshot(reordered)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded, again) {
		t.Fatalf("equivalent input encoded differently:\n%s\n%s", encoded, again)
	}

	decoded, err := aurcache.DecodeSnapshotExpected(encoded, aurcache.OpSearch)
	if err != nil {
		t.Fatalf("DecodeSnapshotExpected error: %v", err)
	}
	if !reflect.DeepEqual(decoded, snap) {
		t.Fatalf("decoded = %#v, want %#v", decoded, snap)
	}
	anyDecoded, err := aurcache.DecodeSnapshotAny(encoded)
	if err != nil {
		t.Fatalf("DecodeSnapshotAny error: %v", err)
	}
	if !reflect.DeepEqual(anyDecoded, snap) {
		t.Fatalf("DecodeSnapshotAny = %#v, want %#v", anyDecoded, snap)
	}
}

func TestNormalizeCanonicalItemOrdering(t *testing.T) {
	rows := []aur.Package{
		{Name: "pkg", PackageBase: "baseB", Version: "1"},
		{Name: "pkg", PackageBase: "baseA", Version: "2"},
		{Name: "pkg", PackageBase: "baseA", Version: "1", Description: "z"},
		{Name: "pkg", PackageBase: "baseA", Version: "1"},
		{Name: "pkg", PackageBase: "baseA", Version: "1", Description: "a"},
		{Name: "pkg", PackageBase: "baseA", Version: "1", Description: "a"}, // duplicate
	}
	snap, err := aurcache.NormalizeSearch(rows)
	if err != nil {
		t.Fatalf("NormalizeSearch error: %v", err)
	}
	want := []aurcache.SnapshotItem{
		acItem("pkg", "baseA", "1", nil),
		acItem("pkg", "baseA", "1", acStrPtr("a")),
		acItem("pkg", "baseA", "1", acStrPtr("z")),
		acItem("pkg", "baseB", "1", nil),
		acItem("pkg", "baseA", "2", nil),
	}
	if !reflect.DeepEqual(snap.Items, want) {
		t.Fatalf("order = %#v, want %#v", snap.Items, want)
	}
	// Encoding and decoding enforce the same order.
	encoded, err := aurcache.EncodeSnapshot(snap)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := aurcache.DecodeSnapshotExpected(encoded, aurcache.OpSearch)
	if err != nil || !reflect.DeepEqual(decoded.Items, want) {
		t.Fatalf("round trip order = %#v, err = %v", decoded.Items, err)
	}
}

func TestNormalizeValidationAndBounds(t *testing.T) {
	for _, rows := range [][]aur.Package{nil, {}} {
		if _, err := aurcache.NormalizeSearch(rows); err == nil {
			t.Fatal("NormalizeSearch accepted empty rows")
		} else {
			acRequireCodedError(t, err, "upstream.failed", 1)
		}
		if _, err := aurcache.NormalizeInfo(rows); err == nil {
			t.Fatal("NormalizeInfo accepted empty rows")
		} else {
			acRequireCodedError(t, err, "upstream.failed", 1)
		}
	}

	// Search 500/501 and info 4096/4097 item-count boundaries.
	search500 := make([]aur.Package, aurcache.MaxSearchSnapshotItems)
	for i := range search500 {
		search500[i] = aur.Package{Name: fmt.Sprintf("pkg-%04d", i), Version: "1-1"}
	}
	if snap, err := aurcache.NormalizeSearch(search500); err != nil || len(snap.Items) != 500 {
		t.Fatalf("NormalizeSearch(500) len/err = %d/%v", len(snap.Items), err)
	}
	search501 := make([]aur.Package, aurcache.MaxSearchSnapshotItems+1)
	for i := range search501 {
		search501[i] = aur.Package{Name: fmt.Sprintf("pkg-%04d", i), Version: "1-1"}
	}
	if _, err := aurcache.NormalizeSearch(search501); err == nil {
		t.Fatal("NormalizeSearch(501) succeeded")
	} else {
		acRequireCodedError(t, err, "usage.invalid_argument", 2)
	}
	// Raw upstream count is bounded even when rows would deduplicate.
	dup501 := make([]aur.Package, aurcache.MaxSearchSnapshotItems+1)
	for i := range dup501 {
		dup501[i] = aur.Package{Name: "same", Version: "1-1"}
	}
	if _, err := aurcache.NormalizeSearch(dup501); err == nil {
		t.Fatal("NormalizeSearch(501 duplicates) succeeded")
	} else {
		acRequireCodedError(t, err, "usage.invalid_argument", 2)
	}

	info4096 := make([]aur.Package, aurcache.MaxInfoSnapshotItems)
	for i := range info4096 {
		info4096[i] = aur.Package{Name: fmt.Sprintf("pkg-%04d", i), Version: "1-1"}
	}
	if snap, err := aurcache.NormalizeInfo(info4096); err != nil || len(snap.Items) != 4096 {
		t.Fatalf("NormalizeInfo(4096) len/err = %d/%v", len(snap.Items), err)
	}
	info4097 := make([]aur.Package, aurcache.MaxInfoSnapshotItems+1)
	for i := range info4097 {
		info4097[i] = aur.Package{Name: fmt.Sprintf("pkg-%04d", i), Version: "1-1"}
	}
	if _, err := aurcache.NormalizeInfo(info4097); err == nil {
		t.Fatal("NormalizeInfo(4097) succeeded")
	} else {
		acRequireCodedError(t, err, "upstream.failed", 1)
	}

	// String length/grammar boundaries.
	maxName := strings.Repeat("a", aurcache.MaxPackageNameBytes)
	maxVersion := strings.Repeat("v", aurcache.MaxVersionBytes)
	maxDesc := strings.Repeat("d", aurcache.MaxDescriptionBytes)
	validRows := []aur.Package{
		{Name: maxName, Version: maxVersion, Description: maxDesc},
		{Name: "a+b@c_d", PackageBase: "pkg.base", Version: "1.0.0-1:beta+git~2@x_y", Description: "naïve café 😀"},
		{Name: "+leading", Version: "1"},
		{Name: "@leading", Version: "1"},
		{Name: "_leading", Version: "1"},
	}
	snap, err := aurcache.NormalizeInfo(validRows)
	if err != nil {
		t.Fatalf("valid boundary rows rejected: %v", err)
	}
	if len(snap.Items) != len(validRows) {
		t.Fatalf("valid rows count = %d, want %d", len(snap.Items), len(validRows))
	}
	if encoded, err := aurcache.EncodeSnapshot(snap); err != nil {
		t.Fatalf("EncodeSnapshot(valid boundary) error: %v", err)
	} else if _, err := aurcache.DecodeSnapshotExpected(encoded, aurcache.OpInfo); err != nil {
		t.Fatalf("DecodeSnapshotExpected(valid boundary) error: %v", err)
	}

	invalidRows := []struct {
		name string
		row  aur.Package
	}{
		{"empty name", aur.Package{Name: "", Version: "1"}},
		{"name slash", aur.Package{Name: "bad/name", Version: "1"}},
		{"name backslash", aur.Package{Name: "bad\\name", Version: "1"}},
		{"name space", aur.Package{Name: "bad name", Version: "1"}},
		{"leading dash", aur.Package{Name: "-foo", Version: "1"}},
		{"leading dot", aur.Package{Name: ".foo", Version: "1"}},
		{"name unicode", aur.Package{Name: "päck", Version: "1"}},
		{"name control", aur.Package{Name: "foo\x01", Version: "1"}},
		{"name too long", aur.Package{Name: strings.Repeat("a", aurcache.MaxPackageNameBytes+1), Version: "1"}},
		{"pkgbase invalid", aur.Package{Name: "ok", PackageBase: "SECRET/bad", Version: "1"}},
		{"pkgbase too long", aur.Package{Name: "ok", PackageBase: strings.Repeat("b", aurcache.MaxPackageNameBytes+1), Version: "1"}},
		{"version empty", aur.Package{Name: "ok", Version: ""}},
		{"version slash", aur.Package{Name: "ok", Version: "1/2"}},
		{"version space", aur.Package{Name: "ok", Version: "1 2"}},
		{"version control", aur.Package{Name: "ok", Version: "1\x02"}},
		{"version too long", aur.Package{Name: "ok", Version: strings.Repeat("v", aurcache.MaxVersionBytes+1)}},
		{"description NUL", aur.Package{Name: "ok", Version: "1", Description: "SECRET-DESC\x00"}},
		{"description C0", aur.Package{Name: "ok", Version: "1", Description: "SECRET-DESC\n"}},
		{"description DEL", aur.Package{Name: "ok", Version: "1", Description: "SECRET-DESC\x7f"}},
		{"description C1", aur.Package{Name: "ok", Version: "1", Description: "SECRET-DESC\u0085"}},
		{"description invalid utf8", aur.Package{Name: "ok", Version: "1", Description: "SECRET-DESC\xff"}},
		{"description too long", aur.Package{Name: "ok", Version: "1", Description: strings.Repeat("d", aurcache.MaxDescriptionBytes+1)}},
	}
	for _, tc := range invalidRows {
		t.Run(tc.name, func(t *testing.T) {
			for _, norm := range []func([]aur.Package) (aurcache.Snapshot, error){aurcache.NormalizeSearch, aurcache.NormalizeInfo} {
				_, err := norm([]aur.Package{tc.row})
				if err == nil {
					t.Fatal("invalid row accepted")
				}
				acRequireCodedError(t, err, "upstream.failed", 1)
				if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "bad/name") {
					t.Fatalf("error leaked row content: %q", err.Error())
				}
			}
		})
	}
}

func TestDecodeAcceptsStrictWhitespaceAndFieldOrder(t *testing.T) {
	data := []byte(" \n\t{\n  \"operation\": \"search\",\n  \"items\": [\n    {\"description\": null, \"version\": \"1.0-1\", \"pkgbase\": \"Alpha\", \"name\": \"Alpha\"}\n  ],\n  \"schema\": \"pscku.aur.snapshot.v1\"\n}\r\n")
	before := append([]byte(nil), data...)
	snap, err := aurcache.DecodeSnapshotExpected(data, aurcache.OpSearch)
	if err != nil {
		t.Fatalf("strict whitespace decode error: %v", err)
	}
	if !bytes.Equal(data, before) {
		t.Fatal("DecodeSnapshotExpected mutated input bytes")
	}
	want := aurcache.Snapshot{
		Schema:    aurcache.SnapshotSchemaV1,
		Operation: aurcache.OpSearch,
		Items:     []aurcache.SnapshotItem{acItem("Alpha", "Alpha", "1.0-1", nil)},
	}
	if !reflect.DeepEqual(snap, want) {
		t.Fatalf("decoded = %#v, want %#v", snap, want)
	}
	// Escaped object keys decode to the same field names.
	escaped := []byte(`{"sch\u0065ma":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"alpha","version":"1-1","description":null}]}`)
	escapedDecoded, err := aurcache.DecodeSnapshotExpected(escaped, aurcache.OpSearch)
	if err != nil {
		t.Fatalf("escaped key decode error: %v", err)
	}
	if escapedDecoded.Items[0].Name != "alpha" {
		t.Fatalf("escaped key decoded unexpectedly: %#v", escapedDecoded)
	}
}

func TestDecodeRejectCases(t *testing.T) {
	valid := acValidSearchJSON
	cases := []struct {
		name string
		data []byte
	}{
		{"empty", []byte{}},
		{"bom", append([]byte{0xef, 0xbb, 0xbf}, []byte(valid)...)},
		{"invalid utf8", []byte(strings.Replace(valid, `"alpha"`, "\"al\xffpha\"", 1))},
		{"top null", []byte(`null`)},
		{"top array", []byte(`[]`)},
		{"truncated", []byte(`{"schema":`)},
		{"trailing token", []byte(valid + ` x`)},
		{"trailing object", []byte(valid + `{}`)},
		{"trailing comma top", []byte(valid[:len(valid)-1] + `,}`)},
		{"raw control outside string", []byte(valid + "\x01")},
		{"missing schema", []byte(`{"operation":"search","items":[` + acSimpleItemJSON + `]}`)},
		{"missing operation", []byte(`{"schema":"pscku.aur.snapshot.v1","items":[` + acSimpleItemJSON + `]}`)},
		{"missing items", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search"}`)},
		{"unknown top field", []byte(valid[:len(valid)-1] + `,"extra":1}`)},
		{"duplicate top key", []byte(valid[:len(valid)-1] + `,"schema":"pscku.aur.snapshot.v1"}`)},
		{"duplicate escaped top key", []byte(valid[:len(valid)-1] + `,"sch\u0065ma":"pscku.aur.snapshot.v1"}`)},
		{"schema null", []byte(`{"schema":null,"operation":"search","items":[` + acSimpleItemJSON + `]}`)},
		{"schema number", []byte(`{"schema":1,"operation":"search","items":[` + acSimpleItemJSON + `]}`)},
		{"schema wrong value", []byte(`{"schema":"pscku.aur.snapshot.v2","operation":"search","items":[` + acSimpleItemJSON + `]}`)},
		{"operation null", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":null,"items":[` + acSimpleItemJSON + `]}`)},
		{"operation wrong value", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"bogus","items":[` + acSimpleItemJSON + `]}`)},
		{"items null", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":null}`)},
		{"items object", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":{}}`)},
		{"items string", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":"x"}`)},
		{"empty items", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[]}`)},
		{"item null", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[null]}`)},
		{"item empty object", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{}]}`)},
		{"item missing name", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"pkgbase":"alpha","version":"1-1","description":null}]}`)},
		{"item missing pkgbase", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","version":"1-1","description":null}]}`)},
		{"item missing version", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"alpha","description":null}]}`)},
		{"item missing description", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"alpha","version":"1-1"}]}`)},
		{"item unknown field", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"alpha","version":"1-1","description":null,"extra":1}]}`)},
		{"item duplicate name", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","name":"beta","pkgbase":"alpha","version":"1-1","description":null}]}`)},
		{"item duplicate escaped name", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","na\u006de":"alpha","pkgbase":"alpha","version":"1-1","description":null}]}`)},
		{"name null", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":null,"pkgbase":"alpha","version":"1-1","description":null}]}`)},
		{"name number", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":1,"pkgbase":"alpha","version":"1-1","description":null}]}`)},
		{"pkgbase null", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":null,"version":"1-1","description":null}]}`)},
		{"version false", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"alpha","version":false,"description":null}]}`)},
		{"description number", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"alpha","version":"1-1","description":1}]}`)},
		{"description empty string", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"alpha","version":"1-1","description":""}]}`)},
		{"description NUL escape", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"alpha","version":"1-1","description":"\u0000"}]}`)},
		{"description C0 escape", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"alpha","version":"1-1","description":"\u0001"}]}`)},
		{"description newline escape", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"alpha","version":"1-1","description":"\u000a"}]}`)},
		{"description DEL escape", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"alpha","version":"1-1","description":"\u007f"}]}`)},
		{"description C1 escape", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"alpha","version":"1-1","description":"\u0085"}]}`)},
		{"description raw newline", []byte("{\"schema\":\"pscku.aur.snapshot.v1\",\"operation\":\"search\",\"items\":[{\"name\":\"alpha\",\"pkgbase\":\"alpha\",\"version\":\"1-1\",\"description\":\"a\nb\"}]}")},
		{"description too long", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"alpha","version":"1-1","description":"` + strings.Repeat("d", aurcache.MaxDescriptionBytes+1) + `"}]}`)},
		{"name too long", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"` + strings.Repeat("a", aurcache.MaxPackageNameBytes+1) + `","pkgbase":"alpha","version":"1-1","description":null}]}`)},
		{"name invalid slash", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"bad/name","pkgbase":"alpha","version":"1-1","description":null}]}`)},
		{"name leading dash", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"-bad","pkgbase":"alpha","version":"1-1","description":null}]}`)},
		{"pkgbase invalid", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"bad name","version":"1-1","description":null}]}`)},
		{"version invalid slash", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"alpha","version":"1/1","description":null}]}`)},
		{"version too long", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"alpha","version":"` + strings.Repeat("v", aurcache.MaxVersionBytes+1) + `","description":null}]}`)},
		{"bad escape", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"al\qpha","pkgbase":"alpha","version":"1-1","description":null}]}`)},
		{"lone high surrogate", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"alpha","version":"1-1","description":"\ud800"}]}`)},
		{"lone low surrogate", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"alpha","version":"1-1","description":"\udc00"}]}`)},
		{"bad unicode hex", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"alpha","pkgbase":"alpha","version":"1-1","description":"\u12g4"}]}`)},
		{"out of order items", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"beta","pkgbase":"beta","version":"1-1","description":null},{"name":"alpha","pkgbase":"alpha","version":"1-1","description":null}]}`)},
		{"duplicate items", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[` + acSimpleItemJSON + `,` + acSimpleItemJSON + `]}`)},
		{"items trailing comma", []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[` + acSimpleItemJSON + `,]}`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := aurcache.DecodeSnapshotAny(tc.data)
			acRequireCorrupt(t, err)
		})
	}

	// Expected-operation enforcement.
	if _, err := aurcache.DecodeSnapshotExpected([]byte(valid), aurcache.OpInfo); err == nil {
		t.Fatal("DecodeSnapshotExpected accepted wrong operation")
	} else {
		acRequireCorrupt(t, err)
	}
	if _, err := aurcache.DecodeSnapshotExpected([]byte(valid), aurcache.Op("bogus")); err == nil {
		t.Fatal("DecodeSnapshotExpected accepted invalid expected operation")
	} else {
		acRequireCorrupt(t, err)
	}

	// Errors never echo snapshot content.
	secret := []byte(`{"schema":"pscku.aur.snapshot.v1","operation":"search","items":[{"name":"SECRET/NAME","pkgbase":"alpha","version":"1-1","description":"SECRET-DESC"}]}`)
	_, err := aurcache.DecodeSnapshotAny(secret)
	ae := acRequireCorrupt(t, err)
	if strings.Contains(ae.Error(), "SECRET") {
		t.Fatalf("decode error leaked snapshot content: %q", ae.Error())
	}
}

func acJSONDoc(op string, items []string) []byte {
	var b strings.Builder
	b.WriteString(`{"schema":"pscku.aur.snapshot.v1","operation":"`)
	b.WriteString(op)
	b.WriteString(`","items":[`)
	for i, item := range items {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(item)
	}
	b.WriteString(`]}`)
	return []byte(b.String())
}

func acItemJSON(i int) string {
	return fmt.Sprintf(`{"name":"pkg-%04d","pkgbase":"pkg-%04d","version":"1-1","description":null}`, i, i)
}

func TestDecodeItemCountBounds(t *testing.T) {
	items500 := make([]string, 500)
	for i := range items500 {
		items500[i] = acItemJSON(i)
	}
	data500 := acJSONDoc("search", items500)
	if snap, err := aurcache.DecodeSnapshotExpected(data500, aurcache.OpSearch); err != nil || len(snap.Items) != 500 {
		t.Fatalf("decode 500 search items = %d, err = %v", len(snap.Items), err)
	}
	if _, err := aurcache.DecodeSnapshotExpected(data500, aurcache.OpInfo); err == nil {
		t.Fatal("search snapshot accepted as info")
	} else {
		acRequireCorrupt(t, err)
	}

	items501 := append(append([]string(nil), items500...), acItemJSON(500))
	_, err := aurcache.DecodeSnapshotAny(acJSONDoc("search", items501))
	acRequireCorrupt(t, err)

	items4096 := make([]string, aurcache.MaxInfoSnapshotItems)
	for i := range items4096 {
		items4096[i] = acItemJSON(i)
	}
	data4096 := acJSONDoc("info", items4096)
	if snap, err := aurcache.DecodeSnapshotExpected(data4096, aurcache.OpInfo); err != nil || len(snap.Items) != 4096 {
		t.Fatalf("decode 4096 info items = %d, err = %v", len(snap.Items), err)
	}
	if _, err := aurcache.DecodeSnapshotAny(data4096); err != nil {
		t.Fatalf("DecodeSnapshotAny(4096 info) error: %v", err)
	}
	items4097 := append(append([]string(nil), items4096...), acItemJSON(4096))
	_, err = aurcache.DecodeSnapshotAny(acJSONDoc("info", items4097))
	acRequireCorrupt(t, err)
}

func TestInfoSnapshotRoundTrip(t *testing.T) {
	rows := []aur.Package{
		{Name: "pkg-b", PackageBase: "pkg-b", Version: "2-1", Description: "B"},
		{Name: "pkg-a", Version: "1-1"},
	}
	snap, err := aurcache.NormalizeInfo(rows)
	if err != nil {
		t.Fatal(err)
	}
	data, err := aurcache.EncodeSnapshot(snap)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasSuffix(data, []byte("\n")) || bytes.Contains(data, []byte(" ")) {
		t.Fatalf("non-canonical info encoding: %q", data)
	}
	decoded, err := aurcache.DecodeSnapshotExpected(data, aurcache.OpInfo)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded, snap) {
		t.Fatalf("info roundtrip = %#v, want %#v", decoded, snap)
	}
	if _, err := aurcache.DecodeSnapshotExpected(data, aurcache.OpSearch); err == nil {
		t.Fatal("info snapshot accepted for search operation")
	} else {
		acRequireCorrupt(t, err)
	}
	if anyDecoded, err := aurcache.DecodeSnapshotAny(data); err != nil || !reflect.DeepEqual(anyDecoded, snap) {
		t.Fatalf("DecodeSnapshotAny(info) = %#v, err = %v", anyDecoded, err)
	}
}

func TestEncodeRejectsInvalidSnapshots(t *testing.T) {
	validItems := []aurcache.SnapshotItem{acItem("alpha", "alpha", "1-1", nil)}
	largeSearch := make([]aurcache.SnapshotItem, aurcache.MaxSearchSnapshotItems+1)
	for i := range largeSearch {
		largeSearch[i] = acItem(fmt.Sprintf("pkg-%04d", i), fmt.Sprintf("pkg-%04d", i), "1-1", nil)
	}
	cases := []struct {
		name string
		snap aurcache.Snapshot
	}{
		{"wrong schema", aurcache.Snapshot{Schema: "bad", Operation: aurcache.OpSearch, Items: validItems}},
		{"wrong operation", aurcache.Snapshot{Schema: aurcache.SnapshotSchemaV1, Operation: aurcache.Op("bogus"), Items: validItems}},
		{"nil items", aurcache.Snapshot{Schema: aurcache.SnapshotSchemaV1, Operation: aurcache.OpSearch}},
		{"empty items", aurcache.Snapshot{Schema: aurcache.SnapshotSchemaV1, Operation: aurcache.OpSearch, Items: []aurcache.SnapshotItem{}}},
		{"too many search", aurcache.Snapshot{Schema: aurcache.SnapshotSchemaV1, Operation: aurcache.OpSearch, Items: largeSearch}},
		{"unsorted", aurcache.Snapshot{Schema: aurcache.SnapshotSchemaV1, Operation: aurcache.OpSearch, Items: []aurcache.SnapshotItem{
			acItem("beta", "beta", "1-1", nil), acItem("alpha", "alpha", "1-1", nil),
		}}},
		{"duplicate", aurcache.Snapshot{Schema: aurcache.SnapshotSchemaV1, Operation: aurcache.OpSearch, Items: []aurcache.SnapshotItem{
			acItem("alpha", "alpha", "1-1", nil), acItem("alpha", "alpha", "1-1", nil),
		}}},
		{"invalid name", aurcache.Snapshot{Schema: aurcache.SnapshotSchemaV1, Operation: aurcache.OpSearch, Items: []aurcache.SnapshotItem{
			acItem("bad/name", "alpha", "1-1", nil),
		}}},
		{"invalid pkgbase", aurcache.Snapshot{Schema: aurcache.SnapshotSchemaV1, Operation: aurcache.OpSearch, Items: []aurcache.SnapshotItem{
			acItem("alpha", "bad name", "1-1", nil),
		}}},
		{"invalid version", aurcache.Snapshot{Schema: aurcache.SnapshotSchemaV1, Operation: aurcache.OpSearch, Items: []aurcache.SnapshotItem{
			acItem("alpha", "alpha", "1/1", nil),
		}}},
		{"empty description", aurcache.Snapshot{Schema: aurcache.SnapshotSchemaV1, Operation: aurcache.OpSearch, Items: []aurcache.SnapshotItem{
			acItem("alpha", "alpha", "1-1", acStrPtr("")),
		}}},
		{"description control", aurcache.Snapshot{Schema: aurcache.SnapshotSchemaV1, Operation: aurcache.OpSearch, Items: []aurcache.SnapshotItem{
			acItem("alpha", "alpha", "1-1", acStrPtr("bad\x01")),
		}}},
		{"description C1", aurcache.Snapshot{Schema: aurcache.SnapshotSchemaV1, Operation: aurcache.OpSearch, Items: []aurcache.SnapshotItem{
			acItem("alpha", "alpha", "1-1", acStrPtr("bad\u0085")),
		}}},
		{"description invalid utf8", aurcache.Snapshot{Schema: aurcache.SnapshotSchemaV1, Operation: aurcache.OpSearch, Items: []aurcache.SnapshotItem{
			acItem("alpha", "alpha", "1-1", acStrPtr("bad\xff")),
		}}},
		{"description too long", aurcache.Snapshot{Schema: aurcache.SnapshotSchemaV1, Operation: aurcache.OpSearch, Items: []aurcache.SnapshotItem{
			acItem("alpha", "alpha", "1-1", acStrPtr(strings.Repeat("d", aurcache.MaxDescriptionBytes+1))),
		}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := aurcache.EncodeSnapshot(tc.snap)
			if out != nil {
				t.Fatalf("EncodeSnapshot returned bytes %q on error", out)
			}
			acRequireCorrupt(t, err)
		})
	}
}
