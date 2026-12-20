package external_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"pscku/internal/external"
)

const (
	v02ContractValidSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	v02ContractSchemaID = "pscku.manifest.v1"
)

func v02ContractLimits() external.Limits {
	return external.Limits{
		ManifestBytes:   1 << 20,
		SignatureBytes:  1 << 16,
		MaxPackages:     1024,
		MaxPackageBytes: 1 << 30,
	}
}

func v02ContractPackageMap(name, arch string) map[string]any {
	filename := name + "-1.0-1-" + arch + ".pkg.tar.zst"
	return map[string]any{
		"name":     name,
		"version":  "1.0-1",
		"arch":     arch,
		"filename": filename,
		"url":      "packages/" + filename,
		"sha256":   v02ContractValidSHA,
		"size":     4096,
	}
}

func v02ContractPackageMapDefault() map[string]any {
	return v02ContractPackageMap("example-cli", "x86_64")
}

func v02ContractManifestMap() map[string]any {
	return map[string]any{
		"schema":       v02ContractSchemaID,
		"name":         "example",
		"revision":     42,
		"generated_at": "2026-12-20T00:00:00Z",
		"packages":     []any{v02ContractPackageMapDefault()},
	}
}

func v02ContractMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}

func v02ContractManifestJSON(t *testing.T) []byte {
	t.Helper()
	return v02ContractMarshal(t, v02ContractManifestMap())
}

func v02ContractManifestJSONMut(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	m := v02ContractManifestMap()
	mutate(m)
	return v02ContractMarshal(t, m)
}

func v02ContractPackageJSONMut(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	p := v02ContractPackageMapDefault()
	mutate(p)
	m := v02ContractManifestMap()
	m["packages"] = []any{p}
	return v02ContractMarshal(t, m)
}

func v02ContractAccept(t *testing.T, data []byte, limits external.Limits) *external.Manifest {
	t.Helper()
	m, err := external.Parse(data, limits)
	if err != nil {
		t.Fatalf("Parse() error = %v; want success for %s", err, data)
	}
	if m == nil {
		t.Fatalf("Parse() = nil, nil; want manifest")
	}
	if err := external.ValidateManifest(m, limits); err != nil {
		t.Fatalf("ValidateManifest(parsed) error = %v", err)
	}
	return m
}

func v02ContractReject(t *testing.T, data []byte, limits external.Limits) {
	t.Helper()
	m, err := external.Parse(data, limits)
	if err == nil {
		t.Fatalf("Parse() = %+v, nil; want error for %s", m, data)
	}
	if m != nil {
		t.Fatalf("Parse() returned partial manifest %+v on error: %v", m, err)
	}
}

type v02ContractInvalidCase struct {
	name string
	data []byte
}

func v02ContractRunRejects(t *testing.T, limits external.Limits, cases []v02ContractInvalidCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v02ContractReject(t, tc.data, limits)
		})
	}
}

func TestV02ContractSchemaIdentityAndLegacyKeys(t *testing.T) {
	if external.SchemaV1 != v02ContractSchemaID {
		t.Fatalf("SchemaV1 = %q, want %q", external.SchemaV1, v02ContractSchemaID)
	}
	if external.MaxRevision != (1<<53)-1 {
		t.Fatalf("MaxRevision = %d, want %d", external.MaxRevision, int64((1<<53)-1))
	}

	lim := v02ContractLimits()
	valid := v02ContractManifestJSON(t)
	if m := v02ContractAccept(t, valid, lim); m.Schema != v02ContractSchemaID {
		t.Fatalf("Schema = %q, want %q", m.Schema, v02ContractSchemaID)
	}

	// A JSON escape that decodes to the exact schema identifier is the same
	// JSON string value.
	escaped := strings.Replace(
		string(valid),
		`"schema":"`+v02ContractSchemaID+`"`,
		`"schema":"pscku.manifest.\u0076\u0031"`,
		1,
	)
	if escaped == string(valid) {
		t.Fatal("failed to construct escaped schema fixture")
	}
	if m := v02ContractAccept(t, []byte(escaped), lim); m.Schema != v02ContractSchemaID {
		t.Fatalf("escaped schema decoded to %q", m.Schema)
	}

	schemaCases := []v02ContractInvalidCase{}
	addSchema := func(name, schema string) {
		schemaCases = append(schemaCases, v02ContractInvalidCase{
			name: name,
			data: v02ContractManifestJSONMut(t, func(m map[string]any) { m["schema"] = schema }),
		})
	}
	addSchema("trailing space", v02ContractSchemaID+" ")
	addSchema("leading space", " "+v02ContractSchemaID)
	addSchema("trailing newline", v02ContractSchemaID+"\n")
	addSchema("trailing NUL", v02ContractSchemaID+"\x00")
	addSchema("trailing zero width space", v02ContractSchemaID+"\u200b")
	addSchema("v10 suffix", "pscku.manifest.v10")
	addSchema("v0", "pscku.manifest.v0")
	addSchema("v1.0", "pscku.manifest.v1.0")
	addSchema("missing product", "manifest.v1")
	addSchema("slash form", "pscku/manifest/v1")
	addSchema("mixed prefix case", "PSCKU.manifest.v1")
	addSchema("mixed version case", "pscku.MANIFEST.v1")
	addSchema("fullwidth digit", "pscku.manifest.v\uff11")
	for _, value := range []any{true, nil, []any{v02ContractSchemaID}, map[string]any{"id": v02ContractSchemaID}} {
		value := value
		schemaCases = append(schemaCases, v02ContractInvalidCase{
			name: "wrong schema type",
			data: v02ContractManifestJSONMut(t, func(m map[string]any) { m["schema"] = value }),
		})
	}

	for _, legacyKey := range []string{"schemaVersion", "schema_id", "manifest_version", "$schema"} {
		legacyKey := legacyKey
		schemaCases = append(schemaCases,
			v02ContractInvalidCase{
				name: "legacy key only " + legacyKey,
				data: v02ContractManifestJSONMut(t, func(m map[string]any) {
					delete(m, "schema")
					m[legacyKey] = v02ContractSchemaID
				}),
			},
			v02ContractInvalidCase{
				name: "legacy key alongside schema " + legacyKey,
				data: v02ContractManifestJSONMut(t, func(m map[string]any) {
					m[legacyKey] = v02ContractSchemaID
				}),
			},
		)
	}

	v02ContractRunRejects(t, lim, schemaCases)
}

func TestV02ContractStrictJSONDuplicatesTrailingAndControls(t *testing.T) {
	lim := v02ContractLimits()
	valid := v02ContractManifestJSON(t)
	limAtMax := lim
	limAtMax.ManifestBytes = 16 << 20
	v02ContractAccept(t, valid, limAtMax)

	// Leading and allowed trailing JSON whitespace are accepted.
	wrapped := append([]byte(" \r\n\t"), valid...)
	wrapped = append(wrapped, []byte("\r\n\t ")...)
	v02ContractAccept(t, wrapped, lim)

	if m := v02ContractAccept(t, valid, lim); len(m.Packages) != 1 {
		t.Fatalf("valid manifest has %d packages, want 1", len(m.Packages))
	}

	raw := string(valid)
	dupTopEscaped := strings.Replace(raw, `"name":"example"`, `"name":"example","na\u006de":"other"`, 1)
	if dupTopEscaped == raw {
		t.Fatal("failed to construct escaped duplicate top-level fixture")
	}
	dupPkgEscaped := strings.Replace(raw, `"name":"example-cli"`, `"name":"example-cli","na\u006de":"dup"`, 1)
	if dupPkgEscaped == raw {
		t.Fatal("failed to construct escaped duplicate package fixture")
	}
	dupDigestEscaped := strings.Replace(raw, `"sha256":"`+v02ContractValidSHA+`"`, `"sha256":"`+v02ContractValidSHA+`","sh\u0061\u0032\u0035\u0036":"`+v02ContractValidSHA+`"`, 1)
	if dupDigestEscaped == raw {
		t.Fatal("failed to construct escaped duplicate digest fixture")
	}
	dupPackages := strings.Replace(raw, `"packages":[`, `"packages":[],"packages":[`, 1)
	if dupPackages == raw {
		t.Fatal("failed to construct duplicate packages fixture")
	}

	rawControlInString := strings.Replace(raw, `"example"`, "\"exa\x01mple\"", 1)
	if rawControlInString == raw {
		t.Fatal("failed to construct raw control fixture")
	}
	rawNewlineInString := strings.Replace(raw, `"example"`, "\"exa\nmple\"", 1)
	if rawNewlineInString == raw {
		t.Fatal("failed to construct raw newline fixture")
	}

	cases := []v02ContractInvalidCase{
		{name: "duplicate top-level via unicode escape", data: []byte(dupTopEscaped)},
		{name: "duplicate package key via unicode escape", data: []byte(dupPkgEscaped)},
		{name: "duplicate digest key via unicode escape", data: []byte(dupDigestEscaped)},
		{name: "duplicate packages key", data: []byte(dupPackages)},
		{name: "duplicate key after null", data: []byte(strings.Replace(raw, `"name":"example"`, `"name":null,"name":"example"`, 1))},
		{name: "trailing NUL", data: append(append([]byte(nil), valid...), 0x00)},
		{name: "trailing vertical tab", data: append(append([]byte(nil), valid...), 0x0b)},
		{name: "trailing form feed", data: append(append([]byte(nil), valid...), 0x0c)},
		{name: "trailing unit separator", data: append(append([]byte(nil), valid...), 0x1f)},
		{name: "trailing DEL", data: append(append([]byte(nil), valid...), 0x7f)},
		{name: "trailing line comment", data: append(append([]byte(nil), valid...), []byte("// comment")...)},
		{name: "trailing block comment", data: append(append([]byte(nil), valid...), []byte("/* comment */")...)},
		{name: "trailing true scalar", data: append(append([]byte(nil), valid...), []byte("true")...)},
		{name: "trailing string scalar", data: append(append([]byte(nil), valid...), []byte(`"x"`)...)},
		{name: "trailing array", data: append(append([]byte(nil), valid...), []byte("[1]")...)},
		{name: "trailing null", data: append(append([]byte(nil), valid...), []byte("null")...)},
		{name: "trailing invalid utf8", data: append(append([]byte(nil), valid...), 0xff)},
		{name: "BOM after leading whitespace", data: append([]byte(" \n"), append([]byte{0xef, 0xbb, 0xbf}, valid...)...)},
		{name: "raw control byte in JSON string", data: []byte(rawControlInString)},
		{name: "raw newline in JSON string", data: []byte(rawNewlineInString)},
		{name: "trailing comma in object", data: []byte(strings.Replace(raw, `}`, `,}`, 1))},
		{name: "trailing comma in packages", data: []byte(strings.Replace(raw, `],"revision"`, `,],"revision"`, 1))},
		{name: "escaped NUL in manifest name", data: v02ContractManifestJSONMut(t, func(m map[string]any) {
			m["name"] = "exa\u0000mple"
		})},
		{name: "escaped newline in manifest name", data: v02ContractManifestJSONMut(t, func(m map[string]any) {
			m["name"] = "exa\nmple"
		})},
		{name: "escaped tab in package filename", data: v02ContractPackageJSONMut(t, func(p map[string]any) {
			p["filename"] = "pkg\tname.pkg.tar.zst"
		})},
		{name: "empty input", data: nil},
		{name: "only JSON whitespace", data: []byte(" \t\r\n")},
		{name: "empty object", data: []byte("{}")},
		{name: "unclosed nested array", data: []byte(`{"schema":"pscku.manifest.v1","name":"example","revision":1,"generated_at":"2026-12-20T00:00:00Z","packages":[[[`)},
		{name: "duplicate key in nested array object", data: []byte(`{"schema":"pscku.manifest.v1","name":"example","revision":1,"generated_at":"2026-12-20T00:00:00Z","packages":[{"a":1,"\u0061":2}]}`)},
	}
	v02ContractRunRejects(t, lim, cases)

	// Rejections for fields that decode to control characters, not only raw
	// JSON control bytes.
	escapedControls := []v02ContractInvalidCase{
		{name: "URL escaped NUL", data: v02ContractPackageJSONMut(t, func(p map[string]any) {
			p["url"] = "packages/a\x00b"
		})},
		{name: "URL escaped newline", data: v02ContractPackageJSONMut(t, func(p map[string]any) {
			p["url"] = "packages/a\nb"
		})},
		{name: "URL escaped tab", data: v02ContractPackageJSONMut(t, func(p map[string]any) {
			p["url"] = "https://example.com/a\tb"
		})},
	}
	v02ContractRunRejects(t, lim, escapedControls)
}

func TestV02ContractMissingExtraAndWrongTypedFields(t *testing.T) {
	lim := v02ContractLimits()

	topCases := []v02ContractInvalidCase{
		{name: "top-level true", data: []byte("true")},
		{name: "top-level false", data: []byte("false")},
		{name: "top-level number", data: []byte("1")},
		{name: "top-level array of object", data: []byte("[{}]")},
		{name: "top-level empty array", data: []byte("[]")},
	}
	for _, entry := range []struct {
		field string
		value any
	}{
		{"name", []any{"example"}},
		{"name", map[string]any{"v": "example"}},
		{"name", false},
		{"name", nil},
		{"revision", []any{1}},
		{"revision", map[string]any{"v": 1}},
		{"revision", nil},
		{"generated_at", true},
		{"generated_at", []any{"2026-12-20T00:00:00Z"}},
		{"generated_at", map[string]any{"v": "2026-12-20T00:00:00Z"}},
		{"generated_at", nil},
		{"packages", true},
		{"packages", 1},
		{"packages", ""},
		{"packages", nil},
	} {
		entry := entry
		topCases = append(topCases, v02ContractInvalidCase{
			name: "top field " + entry.field + " wrong type",
			data: v02ContractManifestJSONMut(t, func(m map[string]any) { m[entry.field] = entry.value }),
		})
	}
	for _, element := range []any{[]any{}, map[string]any{}, true, 1, "x", nil} {
		element := element
		topCases = append(topCases, v02ContractInvalidCase{
			name: "package element invalid type",
			data: v02ContractManifestJSONMut(t, func(m map[string]any) { m["packages"] = []any{element} }),
		})
	}
	for _, extraKey := range []string{"", " ", "name ", "packages_", "manifest", "nаme", "dependencies"} {
		extraKey := extraKey
		topCases = append(topCases, v02ContractInvalidCase{
			name: "unknown top-level key " + extraKey,
			data: v02ContractManifestJSONMut(t, func(m map[string]any) { m[extraKey] = "x" }),
		})
	}
	topCases = append(topCases,
		v02ContractInvalidCase{name: "only packages key missing others", data: []byte(`{"packages":[]}`)},
		v02ContractInvalidCase{name: "package object missing all keys", data: v02ContractManifestJSONMut(t, func(m map[string]any) { m["packages"] = []any{map[string]any{}} })},
	)
	v02ContractRunRejects(t, lim, topCases)

	pkgFields := []string{"name", "version", "arch", "filename", "url", "sha256", "size"}
	pkgCases := []v02ContractInvalidCase{}
	for _, field := range pkgFields {
		field := field
		for _, value := range []any{[]any{}, map[string]any{}, true, nil} {
			value := value
			if field == "url" && value == nil {
				// Existing tests already cover a null url field.
				continue
			}
			pkgCases = append(pkgCases, v02ContractInvalidCase{
				name: "package field " + field + " wrong type",
				data: v02ContractPackageJSONMut(t, func(p map[string]any) { p[field] = value }),
			})
		}
	}
	for _, extraKey := range []string{"", " ", " checksum", "sha_256", "depends", "Name"} {
		extraKey := extraKey
		pkgCases = append(pkgCases, v02ContractInvalidCase{
			name: "unknown package key " + extraKey,
			data: v02ContractPackageJSONMut(t, func(p map[string]any) { p[extraKey] = "x" }),
		})
	}
	v02ContractRunRejects(t, lim, pkgCases)
}

func TestV02ContractNumericLimitsAndBoundaries(t *testing.T) {
	lim := v02ContractLimits()
	valid := v02ContractManifestJSON(t)

	// Manifest byte limit counts all raw bytes, including legal JSON whitespace.
	baseLen := len(valid)
	limBytes := lim
	limBytes.ManifestBytes = int64(baseLen + 16)
	padded := append(append([]byte(nil), valid...), bytes.Repeat([]byte(" \t\r\n"), 4)...)
	if len(padded) != baseLen+16 {
		t.Fatalf("padded length = %d, want %d", len(padded), baseLen+16)
	}
	if _, err := external.Parse(padded, limBytes); err != nil {
		t.Fatalf("Parse() at exact manifest byte limit error = %v", err)
	}
	limOver := limBytes
	limOver.ManifestBytes = int64(len(padded)) - 1
	v02ContractReject(t, padded, limOver)
	limOneOver := limBytes
	limOneOver.ManifestBytes = int64(len(padded)) + 1
	if _, err := external.Parse(padded, limOneOver); err != nil {
		t.Fatalf("Parse() below +1 byte limit error = %v", err)
	}
	over := append(append([]byte(nil), padded...), ' ')
	limExact := limBytes
	limExact.ManifestBytes = int64(len(over))
	if _, err := external.Parse(over, limExact); err != nil {
		t.Fatalf("Parse() at padded+1 exact limit error = %v", err)
	}
	limExact.ManifestBytes = int64(len(over) - 1)
	v02ContractReject(t, over, limExact)

	// Package count at, and one above, the configured boundary.
	pkgA := v02ContractPackageMap("pkg-a", "x86_64")
	pkgB := v02ContractPackageMap("pkg-b", "x86_64")
	pkgC := v02ContractPackageMap("pkg-c", "x86_64")
	twoPkgs := v02ContractManifestJSONMut(t, func(m map[string]any) {
		m["packages"] = []any{pkgA, pkgB}
	})
	threePkgs := v02ContractManifestJSONMut(t, func(m map[string]any) {
		m["packages"] = []any{pkgA, pkgB, pkgC}
	})
	limPkgs := lim
	limPkgs.MaxPackages = 2
	if m := v02ContractAccept(t, twoPkgs, limPkgs); len(m.Packages) != 2 {
		t.Fatalf("len(Packages) = %d, want 2", len(m.Packages))
	}
	v02ContractReject(t, threePkgs, limPkgs)
	limPkgs.MaxPackages = 3
	v02ContractAccept(t, threePkgs, limPkgs)
	limPkgs.MaxPackages = 1
	v02ContractAccept(t, valid, limPkgs)
	v02ContractReject(t, twoPkgs, limPkgs)

	// Package size boundary with a small configured maximum.
	limSize := lim
	limSize.MaxPackageBytes = 4096
	atLimit := v02ContractPackageJSONMut(t, func(p map[string]any) { p["size"] = 4096 })
	v02ContractAccept(t, atLimit, limSize)
	overLimit := v02ContractPackageJSONMut(t, func(p map[string]any) { p["size"] = 4097 })
	v02ContractReject(t, overLimit, limSize)
	limSize.MaxPackageBytes = 4097
	v02ContractAccept(t, overLimit, limSize)
	limSize.MaxPackageBytes = 4096

	// Hard-cap package size boundary (16 GiB) and its +1 neighbor.
	hardLim := lim
	hardLim.MaxPackageBytes = 16 << 30
	atHardCap := v02ContractPackageJSONMut(t, func(p map[string]any) { p["size"] = int64(16 << 30) })
	v02ContractAccept(t, atHardCap, hardLim)
	overHardCap := v02ContractPackageJSONMut(t, func(p map[string]any) { p["size"] = int64(16<<30) + 1 })
	v02ContractReject(t, overHardCap, hardLim)

	// ValidateLimits exact hard caps and one over, plus MaxRevision as a
	// package-byte limit (above the documented 16 GiB cap).
	capTests := []struct {
		name    string
		limits  external.Limits
		wantErr bool
	}{
		{name: "all max caps", limits: external.Limits{ManifestBytes: 16 << 20, SignatureBytes: 1 << 20, MaxPackages: 65536, MaxPackageBytes: 16 << 30}},
		{name: "all min caps", limits: external.Limits{ManifestBytes: 1, SignatureBytes: 1, MaxPackages: 1, MaxPackageBytes: 1}},
		{name: "manifest max+1", limits: external.Limits{ManifestBytes: (16 << 20) + 1, SignatureBytes: 1 << 16, MaxPackages: 1, MaxPackageBytes: 1}, wantErr: true},
		{name: "signature max+1", limits: external.Limits{ManifestBytes: 1 << 10, SignatureBytes: (1 << 20) + 1, MaxPackages: 1, MaxPackageBytes: 1}, wantErr: true},
		{name: "packages max+1", limits: external.Limits{ManifestBytes: 1 << 10, SignatureBytes: 1 << 16, MaxPackages: 65537, MaxPackageBytes: 1}, wantErr: true},
		{name: "package bytes max+1", limits: external.Limits{ManifestBytes: 1 << 10, SignatureBytes: 1 << 16, MaxPackages: 1, MaxPackageBytes: (16 << 30) + 1}, wantErr: true},
		{name: "package bytes max revision", limits: external.Limits{ManifestBytes: 1 << 10, SignatureBytes: 1 << 16, MaxPackages: 1, MaxPackageBytes: external.MaxRevision}, wantErr: true},
		{name: "negative min", limits: external.Limits{ManifestBytes: 1 << 10, SignatureBytes: 1 << 16, MaxPackages: 1, MaxPackageBytes: -1}, wantErr: true},
	}
	for _, tc := range capTests {
		t.Run("ValidateLimits "+tc.name, func(t *testing.T) {
			err := external.ValidateLimits(tc.limits)
			if tc.wantErr && err == nil {
				t.Fatalf("ValidateLimits(%+v) error = nil; want error", tc.limits)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidateLimits(%+v) error = %v", tc.limits, err)
			}
		})
	}

	// ValidateManifest enforces the same package-byte boundary on structs.
	mAtLimit := &external.Manifest{
		Schema:      v02ContractSchemaID,
		Name:        "example",
		Revision:    1,
		GeneratedAt: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC),
		Packages: []external.Package{{
			Name:     "example-cli",
			Version:  "1",
			Arch:     "x86_64",
			Filename: "example-cli-1-x86_64.pkg.tar.zst",
			URL:      "packages/example-cli-1-x86_64.pkg.tar.zst",
			SHA256:   v02ContractValidSHA,
			Size:     4096,
		}},
	}
	if err := external.ValidateManifest(mAtLimit, limSize); err != nil {
		t.Fatalf("ValidateManifest(at size limit) error = %v", err)
	}
	mOver := *mAtLimit
	mOver.Packages = append([]external.Package(nil), mAtLimit.Packages...)
	mOver.Packages[0].Size = 4097
	if err := external.ValidateManifest(&mOver, limSize); err == nil {
		t.Fatal("ValidateManifest(size limit+1) error = nil; want error")
	}

	// Integer syntax and bounds.
	intCases := []v02ContractInvalidCase{
		{name: "revision negative zero", data: v02ContractManifestJSONMut(t, func(m map[string]any) {
			m["revision"] = json.RawMessage("-0")
		})},
		{name: "revision leading zero", data: []byte(strings.Replace(string(valid), `"revision":42`, `"revision":042`, 1))},
		{name: "revision plus sign", data: []byte(strings.Replace(string(valid), `"revision":42`, `"revision":+42`, 1))},
		{name: "revision negative overflow", data: v02ContractManifestJSONMut(t, func(m map[string]any) {
			m["revision"] = json.RawMessage("-9223372036854775809")
		})},
		{name: "revision max plus one", data: v02ContractManifestJSONMut(t, func(m map[string]any) {
			m["revision"] = json.RawMessage("9007199254740992")
		})},
		{name: "size negative zero", data: v02ContractPackageJSONMut(t, func(p map[string]any) {
			p["size"] = json.RawMessage("-0")
		})},
		{name: "size leading zero", data: []byte(strings.Replace(string(valid), `"size":4096`, `"size":04096`, 1))},
		{name: "size int64 minimum", data: v02ContractPackageJSONMut(t, func(p map[string]any) {
			p["size"] = json.RawMessage("-9223372036854775808")
		})},
		{name: "size negative overflow", data: v02ContractPackageJSONMut(t, func(p map[string]any) {
			p["size"] = json.RawMessage("-9223372036854775809")
		})},
	}
	v02ContractRunRejects(t, lim, intCases)

	// Revision boundaries accepted on struct validation.
	mAtLimit.Revision = 1
	if err := external.ValidateManifest(mAtLimit, limSize); err != nil {
		t.Fatalf("ValidateManifest(revision 1) error = %v", err)
	}
	mAtLimit.Revision = external.MaxRevision
	if err := external.ValidateManifest(mAtLimit, limSize); err != nil {
		t.Fatalf("ValidateManifest(MaxRevision) error = %v", err)
	}
	mAtLimit.Revision = external.MaxRevision + 1
	if err := external.ValidateManifest(mAtLimit, limSize); err == nil {
		t.Fatal("ValidateManifest(MaxRevision+1) error = nil; want error")
	}
}

func TestV02ContractURLAdversarial(t *testing.T) {
	lim := v02ContractLimits()
	validURLs := []string{
		"a",
		"pkg/a:b@c+d~e",
		"dir/.hidden/file",
		"a..b/c..d",
		"packages/a%252fb",
		"https://example.com",
		"https://example.com/",
		"https://example.com:1/pkg",
		"https://example.com:65535/pkg",
		"https://[2001:db8::1]:8443/pkg",
		"https://example.com/a/.../b",
		"a/" + strings.Repeat("b", 2046), // exactly 2048 bytes
	}
	for _, rawURL := range validURLs {
		rawURL := rawURL
		t.Run("valid "+rawURL, func(t *testing.T) {
			if err := external.ValidatePackageURLReference(rawURL); err != nil {
				t.Fatalf("ValidatePackageURLReference(%q) error = %v", rawURL, err)
			}
			data := v02ContractPackageJSONMut(t, func(p map[string]any) { p["url"] = rawURL })
			if _, err := external.Parse(data, lim); err != nil {
				t.Fatalf("Parse() with URL %q error = %v", rawURL, err)
			}
		})
	}

	invalidURLs := []string{
		// Schemes and non-HTTPS.
		"ws://example.com/x",
		"wss://example.com/x",
		"gopher://example.com/x",
		"sftp://example.com/x",
		"https+foo://example.com/x",
		"HtTpS://example.com/x",
		"https:////example.com/x",
		"https://",
		"ssh:git@example.com/x",
		// Userinfo.
		"https://user@example.com/x",
		"https://user:@example.com/x",
		"https://:pass@example.com/x",
		"https://user:pass@[::1]/x",
		// Query/fragment.
		"pkg?x=1",
		"pkg#",
		"https://example.com/x?",
		"https://example.com/x#",
		"packages/a?b#c",
		// Backslashes and encoded separators.
		`packages/a\b`,
		`https://example.com\@evil/x`,
		"packages/%2E%2e/x",
		"packages/%2f/x",
		"packages/%5C/x",
		"packages/%00/x",
		// Raw and Unicode control/space characters.
		"packages/a\x01b",
		"packages/a\rb",
		"packages/a\x7fb",
		"packages/a\u0085b",
		"packages/a\u00a0b",
		"packages/a\u2028b",
		"packages/a\xffb",
		// Malformed hosts, ports, and paths.
		"https://[::1/x",
		"https://[::1]:bad/x",
		"https://example.com:abc/x",
		"https://example.com:-1/x",
		"https://[::1]x/y",
		"https://%65xample.com/x",
		"https://[v1.fe80::]/x",
		"https://example.com/path with space",
		"https://example.com/%zz",
		"https://example.com/%2",
		"packages/%",
		"packages/a/..",
		"packages/./a",
		"https://example.com/a/../",
		"https://example.com/./",
		"a/" + strings.Repeat("b", 2047), // 2049 bytes
	}
	for _, rawURL := range invalidURLs {
		rawURL := rawURL
		t.Run("invalid "+rawURL, func(t *testing.T) {
			if err := external.ValidatePackageURLReference(rawURL); err == nil {
				t.Fatalf("ValidatePackageURLReference(%q) error = nil; want error", rawURL)
			}
		})
	}

	// Verify a representative subset through Parse as well, including JSON
	// escapes that decode into forbidden URL characters.
	parseURLs := []string{
		"https://user@example.com/x",
		"https://example.com:abc/x",
		`packages/a\b`,
		"packages/a\x00b",
		"packages/a\nb",
		"packages/a?x=1",
		"https://example.com/x#frag",
		"packages/%2e%2e/x",
	}
	for _, rawURL := range parseURLs {
		rawURL := rawURL
		t.Run("parse rejects URL "+rawURL, func(t *testing.T) {
			data := v02ContractPackageJSONMut(t, func(p map[string]any) { p["url"] = rawURL })
			v02ContractReject(t, data, lim)
		})
	}
}

func TestV02ContractURLPortAndPercentHardening(t *testing.T) {
	lim := v02ContractLimits()

	validURLs := []string{
		"https://host",
		"https://host:443",
		"https://example.com:1/pkg",
		"https://example.com:0443/pkg",
		"https://example.com:65535/pkg",
		"https://[2001:db8::1]/pkg",
		"https://[2001:db8::1]:1/pkg",
		"https://[::1]:65535/pkg",
		"packages/example-cli-1.0-1-x86_64.pkg.tar.zst",
		"packages/a%252fb",
		"packages/a%41b",
	}
	for _, rawURL := range validURLs {
		rawURL := rawURL
		t.Run("v02Contract valid hardened "+rawURL, func(t *testing.T) {
			if err := external.ValidatePackageURLReference(rawURL); err != nil {
				t.Fatalf("ValidatePackageURLReference(%q) error = %v", rawURL, err)
			}
			data := v02ContractPackageJSONMut(t, func(p map[string]any) { p["url"] = rawURL })
			if _, err := external.Parse(data, lim); err != nil {
				t.Fatalf("Parse() with URL %q error = %v", rawURL, err)
			}
		})
	}

	invalidURLs := []string{
		// Malformed, multi-colon, empty, zero, and out-of-range ports.
		"https://example.com:443:444/x",
		"https://example.com:65536/x",
		"https://example.com:0/x",
		"https://example.com:/x",
		"https://example.com:",
		"https://example.com:abc/x",
		"https://example.com:+443/x",
		"https://example.com:-1/x",
		"https://example.com:999999999999999999999/x",
		"https://[2001:db8::1]:/x",
		"https://[2001:db8::1]:0/x",
		"https://[2001:db8::1]:65536/x",
		"https://[2001:db8::1]:443:444/x",
		"https://[2001:db8::1]:abc/x",
		"https://[2001:db8::1]443/x",
		"https://2001:db8::1/x",
		// Percent-encoded control and whitespace bytes.
		"https://example.com/%0a",
		"https://example.com/%0A",
		"https://example.com/%0d",
		"https://example.com/%09",
		"https://example.com/%20",
		"https://example.com/%7f",
		"https://example.com/%7F",
		"https://example.com/a%00b",
		"https://example.com/a%0ab",
		"packages/a%20b",
		"packages/a%09b",
		"https://exa%20mple.com/x",
		"https://example.com/%c2%a0",
		"https://example.com/%c2%85",
		// Percent-encoded dot segments, separators, and invalid UTF-8.
		"https://example.com/a%2e/b",
		"https://example.com/a%2eb",
		"https://example.com/%2E%2E/x",
		"https://example.com/a%2fb",
		"https://example.com/a%2Fb",
		"https://example.com/a%5cb",
		"https://example.com/a%5Cb",
		"packages/%2e%2e/x",
		"packages/a%2fb",
		"packages/a%5Cb",
		"https://example.com/%ff",
		"https://example.com/%c0%ae%c0%ae/x",
	}
	for _, rawURL := range invalidURLs {
		rawURL := rawURL
		t.Run("v02Contract invalid hardened "+rawURL, func(t *testing.T) {
			if err := external.ValidatePackageURLReference(rawURL); err == nil {
				t.Fatalf("ValidatePackageURLReference(%q) error = nil; want error", rawURL)
			}
		})
	}

	for _, rawURL := range []string{
		"https://example.com:443:444/x",
		"https://example.com:65536/x",
		"https://example.com:/x",
		"https://[2001:db8::1]:/x",
		"https://example.com/%0a",
		"https://example.com/%20",
		"https://example.com/%7f",
		"https://example.com/%2e%2e/x",
		"packages/a%20b",
	} {
		rawURL := rawURL
		t.Run("v02Contract parse rejects hardened "+rawURL, func(t *testing.T) {
			data := v02ContractPackageJSONMut(t, func(p map[string]any) { p["url"] = rawURL })
			v02ContractReject(t, data, lim)
		})
	}
}

func TestV02ContractDigestsLengthsAndDuplicatePackages(t *testing.T) {
	lim := v02ContractLimits()

	// Digest length/hex-case boundaries.
	validDigests := []string{
		v02ContractValidSHA,
		strings.Repeat("0", 64),
		strings.Repeat("f", 64),
	}
	for _, digest := range validDigests {
		data := v02ContractPackageJSONMut(t, func(p map[string]any) { p["sha256"] = digest })
		v02ContractAccept(t, data, lim)
	}
	invalidDigests := []string{
		strings.Repeat("a", 32),
		strings.Repeat("a", 40),
		strings.Repeat("a", 128),
		"0x" + strings.Repeat("a", 62),
		strings.Repeat("a", 63) + "A",
		"A" + strings.Repeat("a", 63),
		strings.Repeat("a", 32) + "A" + strings.Repeat("a", 31),
		" " + strings.Repeat("a", 64),
		strings.Repeat("a", 64) + "\n",
		strings.Repeat("z", 64),
		strings.Repeat("\uff46", 64),
		strings.Repeat("a", 32) + "\x00" + strings.Repeat("a", 31),
	}
	for _, digest := range invalidDigests {
		digest := digest
		t.Run("invalid digest", func(t *testing.T) {
			data := v02ContractPackageJSONMut(t, func(p map[string]any) { p["sha256"] = digest })
			v02ContractReject(t, data, lim)
		})
	}

	// String length boundaries not covered by the base fixtures.
	longVersion := strings.Repeat("v", 255)
	if m := v02ContractAccept(t, v02ContractPackageJSONMut(t, func(p map[string]any) { p["version"] = longVersion }), lim); m.Packages[0].Version != longVersion {
		t.Fatal("255-byte version was not preserved")
	}
	v02ContractReject(t, v02ContractPackageJSONMut(t, func(p map[string]any) {
		p["version"] = strings.Repeat("v", 256)
	}), lim)

	fileName255 := "a" + strings.Repeat("b", 255-len(".pkg.tar")-1) + ".pkg.tar"
	if len(fileName255) != 255 {
		t.Fatalf("fixture filename length = %d, want 255", len(fileName255))
	}
	v02ContractAccept(t, v02ContractPackageJSONMut(t, func(p map[string]any) { p["filename"] = fileName255 }), lim)
	fileName256 := "a" + strings.Repeat("b", 256-len(".pkg.tar.zst")-1) + ".pkg.tar.zst"
	if len(fileName256) != 256 {
		t.Fatalf("fixture filename length = %d, want 256", len(fileName256))
	}
	v02ContractReject(t, v02ContractPackageJSONMut(t, func(p map[string]any) { p["filename"] = fileName256 }), lim)

	longURL := "a/" + strings.Repeat("b", 2046)
	if len(longURL) != 2048 {
		t.Fatalf("fixture URL length = %d, want 2048", len(longURL))
	}
	v02ContractAccept(t, v02ContractPackageJSONMut(t, func(p map[string]any) { p["url"] = longURL }), lim)
	v02ContractReject(t, v02ContractPackageJSONMut(t, func(p map[string]any) { p["url"] = longURL + "b" }), lim)

	// Duplicate package entries: duplicate (name, arch) at first/third, exact
	// duplicate pair, and duplicate filename across names/arches.
	first := v02ContractPackageMap("dup", "any")
	second := v02ContractPackageMap("other", "x86_64")
	third := v02ContractPackageMap("dup", "any")
	third["filename"] = "third.pkg.tar.zst"
	third["url"] = "packages/third.pkg.tar.zst"
	caseDupThird := v02ContractManifestJSONMut(t, func(m map[string]any) {
		m["packages"] = []any{first, second, third}
	})
	dupPair := v02ContractPackageMap("dup", "any")
	dupPair["version"] = "2.0-1"
	dupPair["filename"] = "different.pkg.tar.zst"
	dupPair["url"] = "packages/different.pkg.tar.zst"
	dupPair["size"] = 1
	caseDupPair := v02ContractManifestJSONMut(t, func(m map[string]any) {
		m["packages"] = []any{first, dupPair}
	})
	dupFilename1 := v02ContractPackageMap("one", "x86_64")
	dupFilename2 := v02ContractPackageMap("two", "x86_64")
	dupFilename2["filename"] = dupFilename1["filename"]
	dupFilename2["url"] = dupFilename1["url"]
	caseDupFilename := v02ContractManifestJSONMut(t, func(m map[string]any) {
		m["packages"] = []any{dupFilename1, dupFilename2}
	})
	sameNameArch := v02ContractPackageMap("same", "x86_64")
	sameNameAny := v02ContractPackageMap("same", "any")
	sameNameAny["filename"] = sameNameArch["filename"]
	sameNameAny["url"] = sameNameArch["url"]
	caseDupFilenameArch := v02ContractManifestJSONMut(t, func(m map[string]any) {
		m["packages"] = []any{sameNameArch, sameNameAny}
	})
	// Same filename reused across different names is still a duplicate.
	reuseName := v02ContractPackageMap("third-name", "x86_64")
	reuseName["filename"] = sameNameArch["filename"]
	reuseName["url"] = sameNameArch["url"]
	caseDupFilenameCrossName := v02ContractManifestJSONMut(t, func(m map[string]any) {
		m["packages"] = []any{sameNameArch, reuseName}
	})
	v02ContractRunRejects(t, lim, []v02ContractInvalidCase{
		{name: "duplicate name+arch first and third", data: caseDupThird},
		{name: "duplicate name+arch differing fields", data: caseDupPair},
		{name: "duplicate filename different names", data: caseDupFilename},
		{name: "duplicate filename same name different arch", data: caseDupFilenameArch},
		{name: "duplicate filename cross name same arch", data: caseDupFilenameCrossName},
	})

	// Duplicate detection is exact and case-sensitive; distinct spellings
	// remain valid separate entries.
	caseUpper := v02ContractPackageMap("Case", "x86_64")
	caseLower := v02ContractPackageMap("case", "x86_64")
	caseMistyped := v02ContractManifestJSONMut(t, func(m map[string]any) {
		m["packages"] = []any{caseUpper, caseLower}
	})
	if m := v02ContractAccept(t, caseMistyped, lim); len(m.Packages) != 2 {
		t.Fatalf("case-distinct packages count = %d, want 2", len(m.Packages))
	}
}

func TestV02ContractMalformedBytesNeverPanic(t *testing.T) {
	lim := v02ContractLimits()
	valid := v02ContractManifestJSON(t)

	check := func(label string, data []byte) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("%s: panic for %q: %v", label, data, r)
			}
		}()
		m, err := external.Parse(data, lim)
		if err == nil {
			if m == nil {
				t.Fatalf("%s: Parse(%q) returned nil manifest with nil error", label, data)
			}
			if verr := external.ValidateManifest(m, lim); verr != nil {
				t.Fatalf("%s: accepted invalid manifest for %q: %v", label, data, verr)
			}
		} else if m != nil {
			t.Fatalf("%s: Parse(%q) returned partial manifest %+v with error %v", label, data, m, err)
		}
		_ = external.ValidatePackageURLReference(string(data))
	}

	for b := 0; b < 256; b++ {
		check("single byte", []byte{byte(b)})
	}
	for i := 0; i < len(valid); i++ {
		prefix := valid[:i]
		check("truncated prefix", prefix)
		if m, err := external.Parse(prefix, lim); err == nil || m != nil {
			t.Fatalf("Parse(valid[:%d]) = %+v, %v; want error", i, m, err)
		}
	}
	for i := 0; i < len(valid); i++ {
		for _, mask := range []byte{0x01, 0x20, 0x80} {
			mutated := append([]byte(nil), valid...)
			mutated[i] ^= mask
			check("byte mutation", mutated)
		}
	}

	var state uint64 = 0x9e3779b97f4a7c15
	next := func() uint64 {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		return state
	}
	jsonPrefix := []byte(`{"schema":"pscku.manifest.v1","name":"example","revision":1,"generated_at":"2026-12-20T00:00:00Z","packages":[`)
	for n := 0; n < 512; n++ {
		length := int(next() % 257)
		buf := make([]byte, length)
		for i := range buf {
			buf[i] = byte(next())
		}
		if n%2 == 0 && len(buf) > 0 {
			copy(buf, jsonPrefix)
		}
		check("deterministic random bytes", buf)
	}

	tails := [][]byte{
		{0x00},
		{0xff},
		[]byte("\x0b"),
		[]byte("[1]"),
		[]byte(`{"x":`),
		[]byte(`"unterminated`),
	}
	for _, tail := range tails {
		data := append(append([]byte(nil), valid...), tail...)
		check("valid plus malformed tail", data)
	}

	// ValidateLimits/ValidateManifest also tolerate extreme values without
	// panics or partial success.
	for _, l := range []external.Limits{
		{},
		{ManifestBytes: -1, SignatureBytes: -1, MaxPackages: -1, MaxPackageBytes: -1},
		{ManifestBytes: 1<<63 - 1, SignatureBytes: 1<<63 - 1, MaxPackages: 1<<63 - 1, MaxPackageBytes: 1<<63 - 1},
	} {
		if err := external.ValidateLimits(l); err == nil {
			t.Fatalf("ValidateLimits(%+v) error = nil; want error", l)
		}
		if err := external.ValidateManifest(nil, l); err == nil {
			t.Fatalf("ValidateManifest(nil, %+v) error = nil; want error", l)
		}
	}
}
