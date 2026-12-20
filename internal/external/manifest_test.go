package external

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const validSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func testLimits() Limits {
	return Limits{
		ManifestBytes:   1 << 20,
		SignatureBytes:  1 << 16,
		MaxPackages:     1024,
		MaxPackageBytes: 1 << 30,
	}
}

func validPackageMapFor(name, arch string) map[string]any {
	filename := name + "-1.2.3-1-" + arch + ".pkg.tar.zst"
	return map[string]any{
		"name":     name,
		"version":  "1.2.3-1",
		"arch":     arch,
		"filename": filename,
		"url":      "packages/" + filename,
		"sha256":   validSHA,
		"size":     1048576,
	}
}

func validPackageMap() map[string]any {
	return validPackageMapFor("example-cli", "x86_64")
}

func validManifestMap() map[string]any {
	return map[string]any{
		"schema":       SchemaV1,
		"name":         "example",
		"revision":     42,
		"generated_at": "2026-12-20T00:00:00Z",
		"packages":     []any{validPackageMap()},
	}
}

func marshalJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal JSON: %v", err)
	}
	return b
}

func validManifestJSON(t *testing.T) []byte {
	t.Helper()
	return marshalJSON(t, validManifestMap())
}

func packageVariantJSON(t *testing.T, mutate func(p map[string]any)) []byte {
	t.Helper()
	p := validPackageMap()
	mutate(p)
	m := validManifestMap()
	m["packages"] = []any{p}
	return marshalJSON(t, m)
}

func manifestVariantJSON(t *testing.T, mutate func(m map[string]any)) []byte {
	t.Helper()
	m := validManifestMap()
	mutate(m)
	return marshalJSON(t, m)
}

type invalidManifestCase struct {
	name string
	data func(t *testing.T) []byte
}

func runInvalidManifestCases(t *testing.T, cases []invalidManifestCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := tc.data(t)
			m, err := Parse(data, testLimits())
			if err == nil {
				t.Fatalf("Parse() = %+v, nil; want error", m)
			}
			if m != nil {
				t.Fatalf("Parse() returned partial manifest %+v on error", m)
			}
		})
	}
}

func TestParseValid(t *testing.T) {
	t.Run("one package", func(t *testing.T) {
		data := validManifestJSON(t)
		m, err := Parse(data, testLimits())
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if m.Schema != SchemaV1 || m.Name != "example" || m.Revision != 42 {
			t.Fatalf("unexpected manifest header: %+v", m)
		}
		wantTime := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
		if !m.GeneratedAt.Equal(wantTime) || m.GeneratedAt.Nanosecond() != 0 {
			t.Fatalf("GeneratedAt = %v, want %v", m.GeneratedAt, wantTime)
		}
		if len(m.Packages) != 1 {
			t.Fatalf("len(Packages) = %d, want 1", len(m.Packages))
		}
		p := m.Packages[0]
		if p.Name != "example-cli" || p.Version != "1.2.3-1" || p.Arch != "x86_64" ||
			p.Filename != "example-cli-1.2.3-1-x86_64.pkg.tar.zst" ||
			p.URL != "packages/example-cli-1.2.3-1-x86_64.pkg.tar.zst" ||
			p.SHA256 != validSHA || p.Size != 1048576 {
			t.Fatalf("unexpected package: %+v", p)
		}
	})

	t.Run("zero packages", func(t *testing.T) {
		data := manifestVariantJSON(t, func(m map[string]any) {
			m["packages"] = []any{}
		})
		m, err := Parse(data, testLimits())
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if len(m.Packages) != 0 {
			t.Fatalf("len(Packages) = %d, want 0", len(m.Packages))
		}
	})

	t.Run("multiple packages including same name different arch", func(t *testing.T) {
		p1 := validPackageMapFor("example-cli", "any")
		p1["url"] = "https://example.com/pkg/example-cli.pkg.tar.zst"
		p2 := validPackageMapFor("example-cli", "x86_64")
		p3 := validPackageMapFor("other", "x86_64")
		data := manifestVariantJSON(t, func(m map[string]any) {
			m["packages"] = []any{p1, p2, p3}
		})
		m, err := Parse(data, testLimits())
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if len(m.Packages) != 3 {
			t.Fatalf("len(Packages) = %d, want 3", len(m.Packages))
		}
	})

	t.Run("boundary revision and package size", func(t *testing.T) {
		lim := testLimits()
		lim.ManifestBytes = 16 << 20
		lim.SignatureBytes = 1 << 20
		lim.MaxPackages = 65536
		lim.MaxPackageBytes = 16 << 30
		p := validPackageMap()
		p["size"] = json.RawMessage("17179869184")
		data := manifestVariantJSON(t, func(m map[string]any) {
			m["revision"] = json.RawMessage("9007199254740991")
			m["packages"] = []any{p}
		})
		m, err := Parse(data, lim)
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if m.Revision != MaxRevision || m.Packages[0].Size != 16<<30 {
			t.Fatalf("unexpected boundary manifest: %+v", m)
		}
	})

	t.Run("valid timestamp leap day and trailing whitespace", func(t *testing.T) {
		data := manifestVariantJSON(t, func(m map[string]any) {
			m["generated_at"] = "2000-02-29T23:59:59Z"
		})
		data = append(data, []byte(" \n\t\r ")...)
		m, err := Parse(data, testLimits())
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		want := time.Date(2000, 2, 29, 23, 59, 59, 0, time.UTC)
		if !m.GeneratedAt.Equal(want) {
			t.Fatalf("GeneratedAt = %v, want %v", m.GeneratedAt, want)
		}
	})

	t.Run("all supported package extensions and URL forms", func(t *testing.T) {
		exts := []string{
			".pkg.tar",
			".pkg.tar.gz",
			".pkg.tar.bz2",
			".pkg.tar.xz",
			".pkg.tar.zst",
			".pkg.tar.lzo",
			".pkg.tar.lrz",
			".pkg.tar.lz4",
			".pkg.tar.lz",
			".pkg.tar.Z",
		}
		urls := []string{
			"pkg/archive",
			"https://example.com/pkg/archive",
			"https://example.com:8443/pkg/archive",
			"https://[2001:db8::1]/pkg/archive",
			"packages/@scope/pkg:1",
		}
		for i, ext := range exts {
			p := validPackageMap()
			p["filename"] = "pkg-1.0-1-x86_64" + ext
			p["url"] = urls[i%len(urls)]
			data := manifestVariantJSON(t, func(m map[string]any) {
				m["packages"] = []any{p}
			})
			if _, err := Parse(data, testLimits()); err != nil {
				t.Fatalf("extension %q: Parse() error = %v", ext, err)
			}
		}
	})

	t.Run("valid names boundaries", func(t *testing.T) {
		tests := []struct {
			manifestName string
			pkgName      string
			version      string
			arch         string
		}{
			{"a", "a", "1", "a"},
			{strings.Repeat("a", 64), strings.Repeat("a", 255), "1:2.3~rc1-4+git_@", strings.Repeat("A", 32)},
			{"Example_1.2-3", "@scope_name+plus", "1.0.0-1", "any"},
			{"A0", "+pkg", "v1.0", "x86_64"},
		}
		for _, tc := range tests {
			p := validPackageMap()
			p["name"] = tc.pkgName
			p["version"] = tc.version
			p["arch"] = tc.arch
			data := manifestVariantJSON(t, func(m map[string]any) {
				m["name"] = tc.manifestName
				m["packages"] = []any{p}
			})
			if _, err := Parse(data, testLimits()); err != nil {
				t.Fatalf("name case %+v: Parse() error = %v", tc, err)
			}
		}
	})

	t.Run("filename max length and leading characters", func(t *testing.T) {
		ext := ".pkg.tar.zst"
		longName := "a" + strings.Repeat("b", 255-len(ext)-1) + ext
		if len(longName) != 255 {
			t.Fatalf("test filename length = %d, want 255", len(longName))
		}
		for _, filename := range []string{
			longName,
			"@pkg.pkg.tar",
			"_pkg.pkg.tar",
			"+pkg.pkg.tar",
			"pkg:1.pkg.tar",
		} {
			p := validPackageMap()
			p["filename"] = filename
			data := manifestVariantJSON(t, func(m map[string]any) {
				m["packages"] = []any{p}
			})
			if _, err := Parse(data, testLimits()); err != nil {
				t.Fatalf("filename %q: Parse() error = %v", filename, err)
			}
		}
	})
}

func TestParseRejectsSchemaAndKeys(t *testing.T) {
	unknownTopKeys := []string{
		"schema_version",
		"description",
		"relation",
		"name_extra",
		"Schema",
		"Name",
		"Revision",
		"Generated_at",
		"Packages",
	}
	cases := make([]invalidManifestCase, 0, len(unknownTopKeys)+16)
	for _, key := range unknownTopKeys {
		key := key
		cases = append(cases, invalidManifestCase{
			name: "top-level extra/miscased key " + key,
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m[key] = "x" })
			},
		})
	}
	for _, key := range []string{"schema", "name", "revision", "generated_at", "packages"} {
		key := key
		cases = append(cases, invalidManifestCase{
			name: "missing top-level key " + key,
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { delete(m, key) })
			},
		})
	}
	for _, key := range []string{"schema", "name", "revision", "generated_at", "packages"} {
		key := key
		variant := strings.ToUpper(key[:1]) + key[1:]
		cases = append(cases, invalidManifestCase{
			name: "top-level key renamed to case variant " + variant,
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) {
					v := m[key]
					delete(m, key)
					m[variant] = v
				})
			},
		})
	}
	legacyPackageKeys := []string{
		"description",
		"depends",
		"provides",
		"conflicts",
		"replaces",
		"relation",
		"Name",
		"Arch",
		"Filename",
		"SHA256",
		"Size",
	}
	for _, key := range legacyPackageKeys {
		key := key
		cases = append(cases, invalidManifestCase{
			name: "package extra/miscased key " + key,
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p[key] = "x" })
			},
		})
	}
	for _, key := range packageKeys {
		key := key
		cases = append(cases, invalidManifestCase{
			name: "missing package key " + key,
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { delete(p, key) })
			},
		})
	}
	for _, key := range []string{"name", "version", "arch", "filename", "url", "sha256", "size"} {
		key := key
		variant := strings.ToUpper(key[:1]) + key[1:]
		if variant == key {
			variant = key + "_"
		}
		cases = append(cases, invalidManifestCase{
			name: "package key renamed to " + variant,
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) {
					v := p[key]
					delete(p, key)
					p[variant] = v
				})
			},
		})
	}
	cases = append(cases,
		invalidManifestCase{
			name: "legacy schema_version instead of schema",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) {
					delete(m, "schema")
					m["schema_version"] = 1
				})
			},
		},
		invalidManifestCase{
			name: "schema_version alongside schema",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["schema_version"] = 1 })
			},
		},
		invalidManifestCase{
			name: "wrong schema version string",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["schema"] = "pscku.manifest.v2" })
			},
		},
		invalidManifestCase{
			name: "wrong schema case",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["schema"] = "PSCKU.MANIFEST.V1" })
			},
		},
		invalidManifestCase{
			name: "empty schema",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["schema"] = "" })
			},
		},
		invalidManifestCase{
			name: "numeric schema",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["schema"] = 1 })
			},
		},
	)
	runInvalidManifestCases(t, cases)
}

func TestParseRejectsStrictJSON(t *testing.T) {
	cases := []invalidManifestCase{
		{
			name: "empty input",
			data: func(t *testing.T) []byte { return []byte{} },
		},
		{
			name: "whitespace only",
			data: func(t *testing.T) []byte { return []byte("  \n\t") },
		},
		{
			name: "syntax error",
			data: func(t *testing.T) []byte { return []byte(`{"schema":"pscku.manifest.v1"`) },
		},
		{
			name: "top-level array",
			data: func(t *testing.T) []byte { return []byte(`[]`) },
		},
		{
			name: "top-level null",
			data: func(t *testing.T) []byte { return []byte(`null`) },
		},
		{
			name: "top-level string",
			data: func(t *testing.T) []byte { return []byte(`"manifest"`) },
		},
		{
			name: "invalid UTF-8",
			data: func(t *testing.T) []byte { return []byte{0xff, 0xfe, '{', '}'} },
		},
		{
			name: "UTF-8 BOM",
			data: func(t *testing.T) []byte {
				return append([]byte{0xEF, 0xBB, 0xBF}, validManifestJSON(t)...)
			},
		},
		{
			name: "trailing JSON object",
			data: func(t *testing.T) []byte {
				return append(validManifestJSON(t), []byte(`{}`)...)
			},
		},
		{
			name: "trailing garbage",
			data: func(t *testing.T) []byte {
				return append(validManifestJSON(t), []byte(` trailing`)...)
			},
		},
		{
			name: "duplicate top-level member",
			data: func(t *testing.T) []byte {
				valid := string(validManifestJSON(t))
				return []byte(strings.Replace(valid, `{`, `{"name":"duplicate",`, 1))
			},
		},
		{
			name: "duplicate package member",
			data: func(t *testing.T) []byte {
				valid := string(validManifestJSON(t))
				return []byte(strings.Replace(valid, `"version":`, `"version":"0","version":`, 1))
			},
		},
		{
			name: "excessive nesting",
			data: func(t *testing.T) []byte {
				depth := maxJSONDepth + 2
				return []byte(strings.Repeat("[", depth) + strings.Repeat("]", depth))
			},
		},
		{
			name: "null top-level name",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["name"] = nil })
			},
		},
		{
			name: "null revision",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["revision"] = nil })
			},
		},
		{
			name: "null packages",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["packages"] = nil })
			},
		},
		{
			name: "null package element",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["packages"] = []any{nil} })
			},
		},
		{
			name: "null package field",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["url"] = nil })
			},
		},
		{
			name: "packages object not array",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["packages"] = map[string]any{} })
			},
		},
		{
			name: "packages string not array",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["packages"] = "[]" })
			},
		},
		{
			name: "package element not object",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["packages"] = []any{"x"} })
			},
		},
	}
	runInvalidManifestCases(t, cases)
}

func TestParseRejectsWrongTypesAndNumbers(t *testing.T) {
	cases := []invalidManifestCase{
		{
			name: "name wrong type",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["name"] = 5 })
			},
		},
		{
			name: "revision string",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["revision"] = "42" })
			},
		},
		{
			name: "revision bool",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["revision"] = true })
			},
		},
		{
			name: "revision float",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["revision"] = json.RawMessage("1.0") })
			},
		},
		{
			name: "revision fractional",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["revision"] = json.RawMessage("1.5") })
			},
		},
		{
			name: "revision exponent",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["revision"] = json.RawMessage("1e2") })
			},
		},
		{
			name: "revision uppercase exponent",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["revision"] = json.RawMessage("1E2") })
			},
		},
		{
			name: "revision negative",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["revision"] = -1 })
			},
		},
		{
			name: "revision zero",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["revision"] = 0 })
			},
		},
		{
			name: "revision above max",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["revision"] = json.RawMessage("9007199254740992") })
			},
		},
		{
			name: "revision overflows int64",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["revision"] = json.RawMessage("18446744073709551616") })
			},
		},
		{
			name: "generated_at wrong type",
			data: func(t *testing.T) []byte {
				return manifestVariantJSON(t, func(m map[string]any) { m["generated_at"] = 1 })
			},
		},
		{
			name: "package name wrong type",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["name"] = 1 })
			},
		},
		{
			name: "package version wrong type",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["version"] = 1 })
			},
		},
		{
			name: "package arch wrong type",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["arch"] = 1 })
			},
		},
		{
			name: "package filename wrong type",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["filename"] = 1 })
			},
		},
		{
			name: "package url wrong type",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["url"] = 1 })
			},
		},
		{
			name: "package sha256 wrong type",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["sha256"] = 1 })
			},
		},
		{
			name: "package size string",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["size"] = "1048576" })
			},
		},
		{
			name: "package size bool",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["size"] = true })
			},
		},
		{
			name: "package size float",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["size"] = json.RawMessage("1.0") })
			},
		},
		{
			name: "package size fraction",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["size"] = json.RawMessage("1.5") })
			},
		},
		{
			name: "package size exponent",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["size"] = json.RawMessage("1e3") })
			},
		},
		{
			name: "package size zero",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["size"] = 0 })
			},
		},
		{
			name: "package size negative",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["size"] = -1 })
			},
		},
		{
			name: "package size above limit",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["size"] = int64(1<<30) + 1 })
			},
		},
		{
			name: "package size above max revision",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["size"] = json.RawMessage("9007199254740992") })
			},
		},
	}
	runInvalidManifestCases(t, cases)
}

func TestParseRejectsInvalidGeneratedAt(t *testing.T) {
	valid := []string{
		"2026-12-20T00:00:00Z",
		"2000-02-29T23:59:59Z",
		"1970-01-01T00:00:00Z",
	}
	for _, ts := range valid {
		data := manifestVariantJSON(t, func(m map[string]any) { m["generated_at"] = ts })
		if _, err := Parse(data, testLimits()); err != nil {
			t.Fatalf("timestamp %q: Parse() error = %v", ts, err)
		}
	}
	invalid := []string{
		"",
		"2026-12-20",
		"2026-12-20T00:00:00",
		"2026-12-20T00:00:00+00:00",
		"2026-12-20T00:00:00-00:00",
		"2026-12-20T00:00:00z",
		"2026-12-20t00:00:00Z",
		"2026-12-20 00:00:00Z",
		"2026-12-20T00:00:00.000Z",
		"2026-13-01T00:00:00Z",
		"2026-00-01T00:00:00Z",
		"2026-01-00T00:00:00Z",
		"2026-01-32T00:00:00Z",
		"2026-02-29T00:00:00Z",
		"2026-04-31T00:00:00Z",
		"2026-01-01T24:00:00Z",
		"2026-01-01T00:60:00Z",
		"2026-01-01T00:00:60Z",
		"2026-1-01T00:00:00Z",
		"2026-01-01T00:00:00ZZ",
		" 2026-01-01T00:00:00Z",
		"2026-01-01T00:00:00Z ",
	}
	for _, ts := range invalid {
		ts := ts
		t.Run(ts, func(t *testing.T) {
			data := manifestVariantJSON(t, func(m map[string]any) { m["generated_at"] = ts })
			parseMustFail(t, data, testLimits())
		})
	}
}

func TestParseRejectsInvalidNamesVersionsArch(t *testing.T) {
	manifestNames := []string{
		"",
		".hidden",
		"-bad",
		"bad name",
		"bad/name",
		`bad\name`,
		"bad:name",
		strings.Repeat("a", 65),
		"café",
		"bad\nname",
	}
	for _, name := range manifestNames {
		name := name
		t.Run("manifest name "+name, func(t *testing.T) {
			data := manifestVariantJSON(t, func(m map[string]any) { m["name"] = name })
			parseMustFail(t, data, testLimits())
		})
	}

	packageNames := []string{
		"",
		".bad",
		"-bad",
		"bad name",
		"bad/name",
		"bad:name",
		"bad%name",
		strings.Repeat("a", 256),
		"café",
		"bad\nname",
	}
	for _, name := range packageNames {
		name := name
		t.Run("package name "+name, func(t *testing.T) {
			data := packageVariantJSON(t, func(p map[string]any) { p["name"] = name })
			parseMustFail(t, data, testLimits())
		})
	}

	versions := []string{
		"",
		"1.0 bad",
		"bad/version",
		"bad%version",
		"bad\nversion",
		strings.Repeat("1", 256),
		"v1.0!",
	}
	for _, version := range versions {
		version := version
		t.Run("version "+version, func(t *testing.T) {
			data := packageVariantJSON(t, func(p map[string]any) { p["version"] = version })
			parseMustFail(t, data, testLimits())
		})
	}

	arches := []string{
		"",
		"x86-64",
		"x86.64",
		"x86 64",
		"x86/64",
		strings.Repeat("a", 33),
		"café",
	}
	for _, arch := range arches {
		arch := arch
		t.Run("arch "+arch, func(t *testing.T) {
			data := packageVariantJSON(t, func(p map[string]any) { p["arch"] = arch })
			parseMustFail(t, data, testLimits())
		})
	}
}

func TestParseRejectsInvalidFilenames(t *testing.T) {
	filenames := []string{
		"",
		".pkg.tar",
		"-pkg.pkg.tar",
		":pkg.pkg.tar",
		"pkg.pkg.tar.",
		"pkg.pkg.tar.zstd",
		"pkg.pkg.tar.ZST",
		"pkg.pkg.tar.gz2",
		"pkg.tar.gz",
		"pkg.pkg.tar.lzma",
		"pkg.pkg.tar.xz.",
		"pkg.pkg.tar..",
		"dir/pkg.pkg.tar",
		`dir\pkg.pkg.tar`,
		"pkg%2e.pkg.tar",
		"pkg?.pkg.tar",
		"pkg#.pkg.tar",
		"pkg name.pkg.tar",
		"pkg\tname.pkg.tar",
		"pkg\nname.pkg.tar",
		"pkg\x00name.pkg.tar",
		"pkg..pkg.tar",
		"..pkg.pkg.tar",
		"../pkg.pkg.tar",
		strings.Repeat("a", 256),
		strings.Repeat("a", 248) + ".pkg.tar.zst",
	}
	for _, filename := range filenames {
		filename := filename
		t.Run(filename, func(t *testing.T) {
			data := packageVariantJSON(t, func(p map[string]any) { p["filename"] = filename })
			parseMustFail(t, data, testLimits())
		})
	}
}

func TestParseRejectsInvalidSHA256(t *testing.T) {
	hashes := []string{
		"",
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.Repeat("A", 64),
		strings.Repeat("g", 64),
		" " + strings.Repeat("a", 63),
	}
	for _, hash := range hashes {
		hash := hash
		t.Run(hash, func(t *testing.T) {
			data := packageVariantJSON(t, func(p map[string]any) { p["sha256"] = hash })
			parseMustFail(t, data, testLimits())
		})
	}
}

func TestParseRejectsInvalidPackageURLs(t *testing.T) {
	urls := []string{
		"",
		"http://example.com/pkg.tar.zst",
		"HTTPS://example.com/pkg.tar.zst",
		"ftp://example.com/pkg.tar.zst",
		"file:///tmp/pkg.tar.zst",
		"javascript:alert(1)",
		"data:application/octet-stream;base64,AAAA",
		"/absolute/pkg.tar.zst",
		"//example.com/pkg.tar.zst",
		"https://example.com/pkg.tar.zst?v=1",
		"https://example.com/pkg.tar.zst#frag",
		"https://user:pass@example.com/pkg.tar.zst",
		"https://example.com/%2e%2e/pkg.tar.zst",
		"https://example.com/a%2fb.pkg.tar.zst",
		"https://example.com/a%5cb.pkg.tar.zst",
		"https://example.com/a%00b.pkg.tar.zst",
		"https://example.com/../pkg.tar.zst",
		"https:///pkg.tar.zst",
		`https://example.com\pkg.tar.zst`,
		"pkg/../pkg.tar.zst",
		"pkg/./pkg.tar.zst",
		"pkg\nname.pkg.tar.zst",
		"https://example.com/" + strings.Repeat("a", 2048),
	}
	for _, rawURL := range urls {
		rawURL := rawURL
		t.Run(rawURL, func(t *testing.T) {
			data := packageVariantJSON(t, func(p map[string]any) { p["url"] = rawURL })
			parseMustFail(t, data, testLimits())
		})
	}
}

func TestParseRejectsDuplicates(t *testing.T) {
	cases := []invalidManifestCase{
		{
			name: "duplicate (name, arch)",
			data: func(t *testing.T) []byte {
				p1 := validPackageMapFor("dup", "x86_64")
				p2 := validPackageMapFor("dup", "x86_64")
				p2["filename"] = "other.pkg.tar.zst"
				p2["url"] = "other.pkg.tar.zst"
				data := manifestVariantJSON(t, func(m map[string]any) {
					m["packages"] = []any{p1, p2}
				})
				return data
			},
		},
		{
			name: "duplicate filename",
			data: func(t *testing.T) []byte {
				p1 := validPackageMapFor("one", "x86_64")
				p2 := validPackageMapFor("two", "x86_64")
				p2["filename"] = p1["filename"]
				p2["url"] = p1["url"]
				data := manifestVariantJSON(t, func(m map[string]any) {
					m["packages"] = []any{p1, p2}
				})
				return data
			},
		},
	}
	runInvalidManifestCases(t, cases)
}

func parseMustFail(t *testing.T, data []byte, limits Limits) {
	t.Helper()
	m, err := Parse(data, limits)
	if err == nil {
		t.Fatalf("Parse() = %+v, nil; want error", m)
	}
	if m != nil {
		t.Fatalf("Parse() returned partial manifest %+v on error", m)
	}
}

func TestValidateLimits(t *testing.T) {
	valid := []Limits{
		{ManifestBytes: 1, SignatureBytes: 1, MaxPackages: 1, MaxPackageBytes: 1},
		{ManifestBytes: 16 << 20, SignatureBytes: 1 << 20, MaxPackages: 65536, MaxPackageBytes: 16 << 30},
	}
	for _, l := range valid {
		if err := ValidateLimits(l); err != nil {
			t.Fatalf("ValidateLimits(%+v) error = %v", l, err)
		}
	}

	mutations := []struct {
		name string
		set  func(l *Limits)
	}{
		{"manifest bytes zero", func(l *Limits) { l.ManifestBytes = 0 }},
		{"manifest bytes negative", func(l *Limits) { l.ManifestBytes = -1 }},
		{"manifest bytes over cap", func(l *Limits) { l.ManifestBytes = (16 << 20) + 1 }},
		{"signature bytes zero", func(l *Limits) { l.SignatureBytes = 0 }},
		{"signature bytes negative", func(l *Limits) { l.SignatureBytes = -1 }},
		{"signature bytes over cap", func(l *Limits) { l.SignatureBytes = (1 << 20) + 1 }},
		{"max packages zero", func(l *Limits) { l.MaxPackages = 0 }},
		{"max packages negative", func(l *Limits) { l.MaxPackages = -1 }},
		{"max packages over cap", func(l *Limits) { l.MaxPackages = 65537 }},
		{"max package bytes zero", func(l *Limits) { l.MaxPackageBytes = 0 }},
		{"max package bytes negative", func(l *Limits) { l.MaxPackageBytes = -1 }},
		{"max package bytes over cap", func(l *Limits) { l.MaxPackageBytes = (16 << 30) + 1 }},
		{"max package bytes huge", func(l *Limits) { l.MaxPackageBytes = MaxRevision + 1 }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			l := testLimits()
			tc.set(&l)
			if err := ValidateLimits(l); err == nil {
				t.Fatalf("ValidateLimits(%+v) error = nil; want error", l)
			}
		})
	}
}

func TestParseRejectsInvalidLimits(t *testing.T) {
	data := validManifestJSON(t)
	mutations := []func(l *Limits){
		func(l *Limits) { l.ManifestBytes = 0 },
		func(l *Limits) { l.ManifestBytes = (16 << 20) + 1 },
		func(l *Limits) { l.SignatureBytes = 0 },
		func(l *Limits) { l.SignatureBytes = (1 << 20) + 1 },
		func(l *Limits) { l.MaxPackages = 0 },
		func(l *Limits) { l.MaxPackages = 65537 },
		func(l *Limits) { l.MaxPackageBytes = 0 },
		func(l *Limits) { l.MaxPackageBytes = (16 << 30) + 1 },
	}
	for i, mutate := range mutations {
		l := testLimits()
		mutate(&l)
		m, err := Parse(data, l)
		if err == nil || m != nil {
			t.Fatalf("case %d: Parse() = %+v, %v; want nil, error", i, m, err)
		}
	}
}

func TestParseManifestBytesLimit(t *testing.T) {
	data := validManifestJSON(t)
	lim := testLimits()
	lim.ManifestBytes = int64(len(data))
	if _, err := Parse(data, lim); err != nil {
		t.Fatalf("Parse() at exact byte limit error = %v", err)
	}
	lim.ManifestBytes = int64(len(data)) - 1
	parseMustFail(t, data, lim)

	lim = testLimits()
	lim.ManifestBytes = 1
	if m, err := Parse([]byte("[]"), lim); err == nil || m != nil {
		t.Fatalf("Parse() over byte limit = %+v, %v; want error", m, err)
	}
}

func TestParsePackageCountLimitBeforeDecoding(t *testing.T) {
	one := manifestVariantJSON(t, func(m map[string]any) {
		m["packages"] = []any{validPackageMap()}
	})
	lim := testLimits()
	lim.MaxPackages = 1
	if _, err := Parse(one, lim); err != nil {
		t.Fatalf("Parse() at package count limit error = %v", err)
	}

	two := manifestVariantJSON(t, func(m map[string]any) {
		m["packages"] = []any{
			validPackageMapFor("one", "x86_64"),
			validPackageMapFor("two", "x86_64"),
		}
	})
	m, err := Parse(two, lim)
	if err == nil || m != nil {
		t.Fatalf("Parse() over package count limit = %+v, %v; want error", m, err)
	}
	if !strings.Contains(err.Error(), "package count") {
		t.Fatalf("Parse() error = %v; want package count message", err)
	}

	// The count check must run before package decoding: a malformed package in
	// an over-limit manifest still reports the package count failure.
	threeBad := manifestVariantJSON(t, func(m map[string]any) {
		bad := validPackageMap()
		bad["size"] = "not-an-integer"
		m["packages"] = []any{validPackageMapFor("one", "x86_64"), bad}
	})
	_, err = Parse(threeBad, lim)
	if err == nil || !strings.Contains(err.Error(), "package count") {
		t.Fatalf("Parse() over-limit malformed manifest error = %v; want package count message", err)
	}

	lim.MaxPackages = 2
	if _, err := Parse(two, lim); err != nil {
		t.Fatalf("Parse() at package count limit 2 error = %v", err)
	}
}

func validManifestStruct() *Manifest {
	return &Manifest{
		Schema:      SchemaV1,
		Name:        "example",
		Revision:    42,
		GeneratedAt: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC),
		Packages: []Package{{
			Name:     "example-cli",
			Version:  "1.2.3-1",
			Arch:     "x86_64",
			Filename: "example-cli-1.2.3-1-x86_64.pkg.tar.zst",
			URL:      "packages/example-cli-1.2.3-1-x86_64.pkg.tar.zst",
			SHA256:   validSHA,
			Size:     1048576,
		}},
	}
}

func TestValidateManifest(t *testing.T) {
	if err := ValidateManifest(validManifestStruct(), testLimits()); err != nil {
		t.Fatalf("ValidateManifest(valid) error = %v", err)
	}
	empty := validManifestStruct()
	empty.Packages = nil
	if err := ValidateManifest(empty, testLimits()); err != nil {
		t.Fatalf("ValidateManifest(empty packages) error = %v", err)
	}
	if err := ValidateManifest(nil, testLimits()); err == nil {
		t.Fatal("ValidateManifest(nil) error = nil; want error")
	}

	lim := testLimits()
	lim.MaxPackages = 0
	if err := ValidateManifest(validManifestStruct(), lim); err == nil {
		t.Fatal("ValidateManifest(invalid limits) error = nil; want error")
	}

	mutations := []struct {
		name string
		set  func(m *Manifest)
	}{
		{"nil schema", func(m *Manifest) { m.Schema = "" }},
		{"wrong schema", func(m *Manifest) { m.Schema = "pscku.manifest.v2" }},
		{"invalid name", func(m *Manifest) { m.Name = ".bad" }},
		{"revision zero", func(m *Manifest) { m.Revision = 0 }},
		{"revision above max", func(m *Manifest) { m.Revision = MaxRevision + 1 }},
		{"zero generated_at", func(m *Manifest) { m.GeneratedAt = time.Time{} }},
		{"fractional generated_at", func(m *Manifest) {
			m.GeneratedAt = m.GeneratedAt.Add(500 * time.Millisecond)
		}},
		{"non-UTC generated_at", func(m *Manifest) {
			m.GeneratedAt = time.Date(2026, 12, 20, 0, 0, 0, 0, time.FixedZone("offset", 3600))
		}},
		{"generated_at year too large", func(m *Manifest) {
			m.GeneratedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
		}},
		{"invalid package name", func(m *Manifest) { m.Packages[0].Name = ".bad" }},
		{"invalid package version", func(m *Manifest) { m.Packages[0].Version = "1 0" }},
		{"invalid package arch", func(m *Manifest) { m.Packages[0].Arch = "x86-64" }},
		{"invalid package filename", func(m *Manifest) { m.Packages[0].Filename = "../bad" }},
		{"invalid package URL", func(m *Manifest) { m.Packages[0].URL = "http://example.com/pkg" }},
		{"invalid package sha256", func(m *Manifest) { m.Packages[0].SHA256 = strings.Repeat("A", 64) }},
		{"package size zero", func(m *Manifest) { m.Packages[0].Size = 0 }},
		{"package size negative", func(m *Manifest) { m.Packages[0].Size = -1 }},
		{"package size above limit", func(m *Manifest) { m.Packages[0].Size = 1<<30 + 1 }},
		{"duplicate package name arch", func(m *Manifest) {
			m.Packages = append(m.Packages, Package{
				Name:     m.Packages[0].Name,
				Version:  "2",
				Arch:     m.Packages[0].Arch,
				Filename: "other.pkg.tar.zst",
				URL:      "other.pkg.tar.zst",
				SHA256:   validSHA,
				Size:     1,
			})
		}},
		{"duplicate filename", func(m *Manifest) {
			m.Packages = append(m.Packages, Package{
				Name:     "other",
				Version:  "2",
				Arch:     "x86_64",
				Filename: m.Packages[0].Filename,
				URL:      "other.pkg.tar.zst",
				SHA256:   validSHA,
				Size:     1,
			})
		}},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			m := validManifestStruct()
			p := m.Packages[0]
			m.Packages = []Package{p}
			tc.set(m)
			if err := ValidateManifest(m, testLimits()); err == nil {
				t.Fatalf("ValidateManifest() error = nil; want error")
			}
		})
	}

	tooMany := validManifestStruct()
	lim = testLimits()
	lim.MaxPackages = 2
	tooMany.Packages = append(tooMany.Packages, tooMany.Packages[0])
	tooMany.Packages[1].Arch = "any"
	tooMany.Packages[1].Filename = "other.pkg.tar.zst"
	tooMany.Packages = append(tooMany.Packages, tooMany.Packages[0])
	tooMany.Packages[2].Name = "third"
	tooMany.Packages[2].Filename = "third.pkg.tar.zst"
	if err := ValidateManifest(tooMany, lim); err == nil || !strings.Contains(err.Error(), "package count") {
		t.Fatalf("ValidateManifest(too many packages) error = %v; want package count error", err)
	}
}

func TestValidatePackageURLReference(t *testing.T) {
	valid := []string{
		"packages/example-cli-1.2.3-1-x86_64.pkg.tar.zst",
		"pkg.tar.zst",
		"a/b/c.pkg.tar",
		"packages/@scope/pkg:1.pkg.tar",
		"https://example.com/pkg.tar.zst",
		"https://example.com/path/to/pkg.pkg.tar.zst",
		"https://example.com:8443/pkg",
		"https://[2001:db8::1]/pkg",
		"https://host",
		"https://example.com/" + strings.Repeat("a", 2048-len("https://example.com/")),
	}
	for _, raw := range valid {
		if err := ValidatePackageURLReference(raw); err != nil {
			t.Fatalf("ValidatePackageURLReference(%q) error = %v", raw, err)
		}
	}

	invalid := []string{
		"",
		strings.Repeat("a", 2049),
		"https://example.com/" + strings.Repeat("a", 2049),
		"https://example.com/pkg?v=1",
		"packages/pkg?x=1",
		"https://example.com/pkg#fragment",
		"packages/pkg#frag",
		"https://user:pass@example.com/pkg",
		"https://@example.com/pkg",
		`https://example.com\pkg`,
		`packages\pkg`,
		"https://example.com/pkg name",
		"packages/pkg\tname",
		"packages/pkg\nname",
		"packages/pkg\x00name",
		"packages/pkg\x7fname",
		"packages/pkg\u00a0name",
		"https://example.com/%2e%2e/pkg",
		"https://example.com/%2E%2E/pkg",
		"https://example.com/a%2fb",
		"https://example.com/a%2Fb",
		"https://example.com/a%5cb",
		"https://example.com/a%5Cb",
		"https://example.com/a%00b",
		"packages/%2e/pkg",
		"packages/%2f/pkg",
		"packages/%5c/pkg",
		"packages/%00/pkg",
		"https://example.com/../pkg",
		"https://example.com/a/./b",
		"https://example.com/.",
		"../pkg",
		"a/../pkg",
		"a/./pkg",
		"./pkg",
		"a/..",
		"/absolute/pkg",
		"//example.com/pkg",
		"http://example.com/pkg",
		"HTTPS://example.com/pkg",
		"Http://example.com/pkg",
		"file:///tmp/pkg",
		"ftp://example.com/pkg",
		"javascript:alert(1)",
		"data:text/plain,hello",
		"mailto:user@example.com",
		"https:example.com/pkg",
		"https:/example.com/pkg",
		"pkg:1/file",
		"https:///pkg",
		"https://",
		"https://:443/pkg",
		"packages/%zz",
		"packages/%",
	}
	for _, raw := range invalid {
		raw := raw
		t.Run(raw, func(t *testing.T) {
			if err := ValidatePackageURLReference(raw); err == nil {
				t.Fatalf("ValidatePackageURLReference(%q) error = nil; want error", raw)
			}
		})
	}
}

func TestResolve(t *testing.T) {
	m := &Manifest{
		Schema: SchemaV1,
		Name:   "example",
		Packages: []Package{
			{Name: "alpha", Version: "2", Arch: "any"},
			{Name: "alpha", Version: "1", Arch: "x86_64"},
			{Name: "beta", Version: "3", Arch: "any"},
			{Name: "gamma", Version: "4", Arch: "aarch64"},
		},
	}

	got, ok := m.Resolve("alpha", "x86_64")
	if !ok || got.Arch != "x86_64" || got.Version != "1" {
		t.Fatalf("Resolve(alpha, x86_64) = %+v, %v; want exact x86_64 match", got, ok)
	}
	got, ok = m.Resolve("alpha", "aarch64")
	if !ok || got.Arch != "any" || got.Version != "2" {
		t.Fatalf("Resolve(alpha, aarch64) = %+v, %v; want any fallback", got, ok)
	}
	got, ok = m.Resolve("beta", "x86_64")
	if !ok || got.Arch != "any" || got.Version != "3" {
		t.Fatalf("Resolve(beta, x86_64) = %+v, %v; want any match", got, ok)
	}
	if got, ok := m.Resolve("gamma", "x86_64"); ok || got != (Package{}) {
		t.Fatalf("Resolve(gamma, x86_64) = %+v, %v; want zero, false", got, ok)
	}
	if got, ok := m.Resolve("missing", "x86_64"); ok || got != (Package{}) {
		t.Fatalf("Resolve(missing, x86_64) = %+v, %v; want zero, false", got, ok)
	}
	var nilManifest *Manifest
	if got, ok := nilManifest.Resolve("alpha", "x86_64"); ok || got != (Package{}) {
		t.Fatalf("nil Manifest.Resolve() = %+v, %v; want zero, false", got, ok)
	}
}
