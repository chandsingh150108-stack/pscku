package external

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const validSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type fakeFetcher struct {
	called int
	gotURL string
	gotCtx context.Context
	data   []byte
	err    error
}

func (f *fakeFetcher) Fetch(ctx context.Context, u string) ([]byte, error) {
	f.called++
	f.gotCtx = ctx
	f.gotURL = u
	if f.err != nil {
		return nil, f.err
	}
	return f.data, nil
}

func validManifestMap() map[string]any {
	return map[string]any{
		"schema_version": 1,
		"name":           "example",
		"description":    "Example external source",
		"packages":       []any{validPackageMap("example-cli")},
	}
}

func validPackageMap(name string) map[string]any {
	return map[string]any{
		"name":        name,
		"version":     "1.2.3-1",
		"description": "Example CLI",
		"url":         "https://example.com/pkg/example-cli-1.2.3-1-x86_64.pkg.tar.zst",
		"filename":    "example-cli-1.2.3-1-x86_64.pkg.tar.zst",
		"sha256":      validSHA,
		"size":        1048576,
		"depends":     []string{"glibc"},
		"provides":    []string{"example"},
		"conflicts":   []string{"example-old"},
	}
}

func marshalManifest(t *testing.T, m map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return b
}

func validManifestJSON(t *testing.T) []byte {
	t.Helper()
	return marshalManifest(t, validManifestMap())
}

func packageVariantJSON(t *testing.T, mutate func(p map[string]any)) []byte {
	t.Helper()
	p := validPackageMap("example-cli")
	mutate(p)
	m := validManifestMap()
	m["packages"] = []any{p}
	return marshalManifest(t, m)
}

func TestParseManifestValid(t *testing.T) {
	data := validManifestJSON(t)
	m, err := ParseManifest(data)
	if err != nil {
		t.Fatalf("ParseManifest() error = %v", err)
	}
	if m.SchemaVersion != 1 || m.Name != "example" || m.Description != "Example external source" {
		t.Fatalf("unexpected manifest header: %+v", m)
	}
	if len(m.Packages) != 1 {
		t.Fatalf("len(Packages) = %d, want 1", len(m.Packages))
	}
	p := m.Packages[0]
	if p.Name != "example-cli" || p.Version != "1.2.3-1" || p.SHA256 != validSHA || p.Size != 1048576 {
		t.Fatalf("unexpected package: %+v", p)
	}
	if p.Filename != "example-cli-1.2.3-1-x86_64.pkg.tar.zst" {
		t.Fatalf("unexpected filename: %q", p.Filename)
	}
	if len(p.Depends) != 1 || p.Depends[0] != "glibc" || len(p.Provides) != 1 || len(p.Conflicts) != 1 {
		t.Fatalf("unexpected dependency metadata: %+v", p)
	}
}

func TestParseManifestValidVariants(t *testing.T) {
	tests := []struct {
		name string
		data func(t *testing.T) []byte
	}{
		{
			name: "empty packages",
			data: func(t *testing.T) []byte {
				m := validManifestMap()
				m["packages"] = []any{}
				return marshalManifest(t, m)
			},
		},
		{
			name: "http package url and zero size",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) {
					p["url"] = "http://example.com/example.pkg.tar.zst"
					p["size"] = 0
				})
			},
		},
		{
			name: "trailing whitespace",
			data: func(t *testing.T) []byte {
				return append(validManifestJSON(t), []byte(" \n\t\r ")...)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseManifest(tc.data(t)); err != nil {
				t.Fatalf("ParseManifest() error = %v", err)
			}
		})
	}
}

func TestParseManifestValidationFailures(t *testing.T) {
	tests := []struct {
		name string
		data func(t *testing.T) []byte
	}{
		{
			name: "syntax error",
			data: func(t *testing.T) []byte { return []byte(`{"schema_version":1`) },
		},
		{
			name: "wrong top-level type",
			data: func(t *testing.T) []byte { return []byte(`[]`) },
		},
		{
			name: "null manifest",
			data: func(t *testing.T) []byte { return []byte(`null`) },
		},
		{
			name: "invalid utf8",
			data: func(t *testing.T) []byte { return []byte{0xff, 0xfe, '{', '}'} },
		},
		{
			name: "unknown top-level field",
			data: func(t *testing.T) []byte {
				m := validManifestMap()
				m["extra"] = true
				return marshalManifest(t, m)
			},
		},
		{
			name: "unknown package field",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["extra"] = true })
			},
		},
		{
			name: "trailing json object",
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
			name: "missing schema version",
			data: func(t *testing.T) []byte {
				m := validManifestMap()
				delete(m, "schema_version")
				return marshalManifest(t, m)
			},
		},
		{
			name: "unsupported schema version 2",
			data: func(t *testing.T) []byte {
				m := validManifestMap()
				m["schema_version"] = 2
				return marshalManifest(t, m)
			},
		},
		{
			name: "schema version wrong type",
			data: func(t *testing.T) []byte {
				m := validManifestMap()
				m["schema_version"] = "1"
				return marshalManifest(t, m)
			},
		},
		{
			name: "empty manifest name",
			data: func(t *testing.T) []byte {
				m := validManifestMap()
				m["name"] = ""
				return marshalManifest(t, m)
			},
		},
		{
			name: "manifest name with slash",
			data: func(t *testing.T) []byte {
				m := validManifestMap()
				m["name"] = "bad/name"
				return marshalManifest(t, m)
			},
		},
		{
			name: "manifest name starting with dot",
			data: func(t *testing.T) []byte {
				m := validManifestMap()
				m["name"] = ".hidden"
				return marshalManifest(t, m)
			},
		},
		{
			name: "manifest name too long",
			data: func(t *testing.T) []byte {
				m := validManifestMap()
				m["name"] = strings.Repeat("a", 65)
				return marshalManifest(t, m)
			},
		},
		{
			name: "duplicate package names",
			data: func(t *testing.T) []byte {
				p1 := validPackageMap("dup")
				p2 := validPackageMap("dup")
				p2["filename"] = "dup-2.pkg.tar.zst"
				m := validManifestMap()
				m["packages"] = []any{p1, p2}
				return marshalManifest(t, m)
			},
		},
		{
			name: "empty package name",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["name"] = "" })
			},
		},
		{
			name: "package name starting with dot",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["name"] = ".bad" })
			},
		},
		{
			name: "package name starting with hyphen",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["name"] = "-bad" })
			},
		},
		{
			name: "package name with whitespace",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["name"] = "bad name" })
			},
		},
		{
			name: "package name with slash",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["name"] = "bad/name" })
			},
		},
		{
			name: "package name too long",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["name"] = strings.Repeat("a", 256) })
			},
		},
		{
			name: "empty version",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["version"] = "" })
			},
		},
		{
			name: "invalid version characters",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["version"] = "1.0 bad" })
			},
		},
		{
			name: "sha256 empty",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["sha256"] = "" })
			},
		},
		{
			name: "sha256 short",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["sha256"] = strings.Repeat("a", 63) })
			},
		},
		{
			name: "sha256 long",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["sha256"] = strings.Repeat("a", 65) })
			},
		},
		{
			name: "sha256 uppercase",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["sha256"] = strings.Repeat("A", 64) })
			},
		},
		{
			name: "sha256 non-hex",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["sha256"] = strings.Repeat("g", 64) })
			},
		},
		{
			name: "filename empty",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["filename"] = "" })
			},
		},
		{
			name: "filename with slash",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["filename"] = "dir/pkg.tar.zst" })
			},
		},
		{
			name: "filename with backslash",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["filename"] = `dir\pkg.tar.zst` })
			},
		},
		{
			name: "filename with dot dot",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["filename"] = "..pkg.tar.zst" })
			},
		},
		{
			name: "filename with dot dot path",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["filename"] = "../pkg.tar.zst" })
			},
		},
		{
			name: "filename with space",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["filename"] = "pkg name.tar.zst" })
			},
		},
		{
			name: "filename with control character",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["filename"] = "pkg\n.tar.zst" })
			},
		},
		{
			name: "negative size",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["size"] = -1 })
			},
		},
		{
			name: "size wrong type",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["size"] = "100" })
			},
		},
		{
			name: "empty package url",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["url"] = "" })
			},
		},
		{
			name: "package url ftp scheme",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["url"] = "ftp://example.com/pkg.tar.zst" })
			},
		},
		{
			name: "package url file scheme",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["url"] = "file:///tmp/pkg.tar.zst" })
			},
		},
		{
			name: "package url javascript scheme",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["url"] = "javascript:alert(1)" })
			},
		},
		{
			name: "package url relative",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["url"] = "pkg/pkg.tar.zst" })
			},
		},
		{
			name: "package url missing host",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["url"] = "https:///pkg.tar.zst" })
			},
		},
		{
			name: "package url userinfo",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["url"] = "https://user:pass@example.com/pkg.tar.zst" })
			},
		},
		{
			name: "package url backslash",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["url"] = `https://example.com\pkg.tar.zst` })
			},
		},
		{
			name: "package url too long",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) {
					p["url"] = "https://example.com/" + strings.Repeat("a", 2048)
				})
			},
		},
		{
			name: "package url query",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) {
					p["url"] = "https://example.com/pkg.tar.zst?download=1"
				})
			},
		},
		{
			name: "package url fragment",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) {
					p["url"] = "https://example.com/pkg.tar.zst#fragment"
				})
			},
		},
		{
			name: "package url encoded dot segment",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) {
					p["url"] = "https://example.com/%2e%2e/pkg.tar.zst"
				})
			},
		},
		{
			name: "package url encoded slash",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) {
					p["url"] = "https://example.com/a%2fb.pkg.tar.zst"
				})
			},
		},
		{
			name: "package url encoded backslash",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) {
					p["url"] = "https://example.com/a%5cb.pkg.tar.zst"
				})
			},
		},
		{
			name: "package url dot segment",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) {
					p["url"] = "https://example.com/../pkg.tar.zst"
				})
			},
		},
		{
			name: "package url control character",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) {
					p["url"] = "https://example.com/pkg\n.tar.zst"
				})
			},
		},
		{
			name: "filename too long",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) {
					p["filename"] = strings.Repeat("a", 256)
				})
			},
		},
		{
			name: "filename with percent",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) {
					p["filename"] = "pkg%2e.tar.zst"
				})
			},
		},
		{
			name: "duplicate filenames",
			data: func(t *testing.T) []byte {
				p1 := validPackageMap("one")
				p2 := validPackageMap("two")
				p2["filename"] = p1["filename"]
				m := validManifestMap()
				m["packages"] = []any{p1, p2}
				return marshalManifest(t, m)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if m, err := ParseManifest(tc.data(t)); err == nil {
				t.Fatalf("ParseManifest() = %+v, nil; want error", m)
			}
		})
	}
}

func TestParseManifestSizeLimit(t *testing.T) {
	data := bytes.Repeat([]byte{' '}, MaxManifestBytes+1)
	if _, err := ParseManifest(data); err == nil {
		t.Fatal("ParseManifest() error = nil; want size limit error")
	}
}

func TestParseManifestDuplicateJSONMembers(t *testing.T) {
	valid := string(validManifestJSON(t))
	tests := []struct {
		name string
		data string
	}{
		{
			name: "duplicate top-level member",
			data: strings.Replace(valid, `{`, `{"name":"duplicate",`, 1),
		},
		{
			name: "duplicate package member",
			data: strings.Replace(valid, `"version":`, `"version":"0","version":`, 1),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if m, err := ParseManifest([]byte(tc.data)); err == nil {
				t.Fatalf("ParseManifest() = %+v, nil; want error", m)
			}
		})
	}
}

func TestParseManifestRejectsNullValues(t *testing.T) {
	tests := []struct {
		name string
		data func(t *testing.T) []byte
	}{
		{
			name: "null top-level description",
			data: func(t *testing.T) []byte {
				m := validManifestMap()
				m["description"] = nil
				return marshalManifest(t, m)
			},
		},
		{
			name: "null package description",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["description"] = nil })
			},
		},
		{
			name: "null package depends",
			data: func(t *testing.T) []byte {
				return packageVariantJSON(t, func(p map[string]any) { p["depends"] = nil })
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if m, err := ParseManifest(tc.data(t)); err == nil {
				t.Fatalf("ParseManifest() = %+v, nil; want error", m)
			}
		})
	}
}

func TestParseManifestRejectsBOM(t *testing.T) {
	data := append([]byte{0xEF, 0xBB, 0xBF}, validManifestJSON(t)...)
	if m, err := ParseManifest(data); err == nil {
		t.Fatalf("ParseManifest() = %+v, nil; want BOM error", m)
	}
}

func TestParseManifestRejectsExcessiveNesting(t *testing.T) {
	depth := maxJSONDepth + 2
	data := []byte(strings.Repeat("[", depth) + strings.Repeat("]", depth))
	if m, err := ParseManifest(data); err == nil {
		t.Fatalf("ParseManifest() = %+v, nil; want nesting depth error", m)
	}
}

func TestResolve(t *testing.T) {
	m := &Manifest{
		SchemaVersion: 1,
		Name:          "example",
		Packages: []Package{
			{Name: "alpha", Version: "1"},
			{Name: "beta", Version: "2"},
		},
	}

	got, ok := m.Resolve("beta")
	if !ok || got == nil {
		t.Fatalf("Resolve(beta) = %v, %v; want package, true", got, ok)
	}
	if got.Name != "beta" || got.Version != "2" {
		t.Fatalf("Resolve(beta) = %+v", got)
	}
	if got, ok := m.Resolve("missing"); ok || got != nil {
		t.Fatalf("Resolve(missing) = %v, %v; want nil, false", got, ok)
	}
	var nilManifest *Manifest
	if got, ok := nilManifest.Resolve("alpha"); ok || got != nil {
		t.Fatalf("nil Manifest.Resolve(alpha) = %v, %v; want nil, false", got, ok)
	}
}

func TestLoadValid(t *testing.T) {
	data := validManifestJSON(t)
	for _, sourceURL := range []string{
		"https://example.com/manifest.json",
		"http://example.com/manifest.json",
	} {
		t.Run(sourceURL, func(t *testing.T) {
			f := &fakeFetcher{data: data}
			m, err := Load(context.Background(), sourceURL, f)
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if f.called != 1 || f.gotURL != sourceURL {
				t.Fatalf("fetcher called %d times with %q, want 1 time with %q", f.called, f.gotURL, sourceURL)
			}
			if f.gotCtx == nil {
				t.Fatal("fetcher received nil context")
			}
			if m.Name != "example" || len(m.Packages) != 1 {
				t.Fatalf("unexpected manifest: %+v", m)
			}
		})
	}
}

func TestLoadFailures(t *testing.T) {
	fetchErr := errors.New("boom")
	tests := []struct {
		name     string
		ctx      context.Context
		url      string
		fetcher  Fetcher
		wantCall bool
	}{
		{
			name:     "empty source url",
			url:      "",
			fetcher:  &fakeFetcher{data: validManifestJSON(t)},
			wantCall: false,
		},
		{
			name:     "ftp source url",
			url:      "ftp://example.com/manifest.json",
			fetcher:  &fakeFetcher{data: validManifestJSON(t)},
			wantCall: false,
		},
		{
			name:     "file source url",
			url:      "file:///tmp/manifest.json",
			fetcher:  &fakeFetcher{data: validManifestJSON(t)},
			wantCall: false,
		},
		{
			name:     "relative source url",
			url:      "/manifest.json",
			fetcher:  &fakeFetcher{data: validManifestJSON(t)},
			wantCall: false,
		},
		{
			name:     "source url missing host",
			url:      "https:///manifest.json",
			fetcher:  &fakeFetcher{data: validManifestJSON(t)},
			wantCall: false,
		},
		{
			name:     "source url userinfo",
			url:      "https://user:pass@example.com/manifest.json",
			fetcher:  &fakeFetcher{data: validManifestJSON(t)},
			wantCall: false,
		},
		{
			name:     "source url backslash",
			url:      `https://example.com\manifest.json`,
			fetcher:  &fakeFetcher{data: validManifestJSON(t)},
			wantCall: false,
		},
		{
			name:     "source url too long",
			url:      "https://example.com/" + strings.Repeat("a", 2048),
			fetcher:  &fakeFetcher{data: validManifestJSON(t)},
			wantCall: false,
		},
		{
			name:     "nil fetcher",
			url:      "https://example.com/manifest.json",
			fetcher:  nil,
			wantCall: false,
		},
		{
			name:     "source url query",
			url:      "https://example.com/manifest.json?v=1",
			fetcher:  &fakeFetcher{data: validManifestJSON(t)},
			wantCall: false,
		},
		{
			name:     "source url fragment",
			url:      "https://example.com/manifest.json#frag",
			fetcher:  &fakeFetcher{data: validManifestJSON(t)},
			wantCall: false,
		},
		{
			name:     "source url encoded traversal",
			url:      "https://example.com/%2e%2e/manifest.json",
			fetcher:  &fakeFetcher{data: validManifestJSON(t)},
			wantCall: false,
		},
		{
			name:     "source url control character",
			url:      "https://example.com/manifest\n.json",
			fetcher:  &fakeFetcher{data: validManifestJSON(t)},
			wantCall: false,
		},
		{
			name:     "fetch error",
			url:      "https://example.com/manifest.json",
			fetcher:  &fakeFetcher{err: fetchErr},
			wantCall: true,
		},
		{
			name:     "oversized manifest",
			url:      "https://example.com/manifest.json",
			fetcher:  &fakeFetcher{data: bytes.Repeat([]byte{' '}, MaxManifestBytes+1)},
			wantCall: true,
		},
		{
			name:     "malformed manifest",
			url:      "https://example.com/manifest.json",
			fetcher:  &fakeFetcher{data: []byte(`not json`)},
			wantCall: true,
		},
		{
			name: "invalid package manifest",
			url:  "https://example.com/manifest.json",
			fetcher: &fakeFetcher{data: packageVariantJSON(t, func(p map[string]any) {
				p["sha256"] = strings.Repeat("A", 64)
			})},
			wantCall: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := tc.fetcher.(*fakeFetcher)
			ctx := tc.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			m, err := Load(ctx, tc.url, tc.fetcher)
			if err == nil {
				t.Fatalf("Load() = %+v, nil; want error", m)
			}
			if f != nil {
				if called := f.called > 0; called != tc.wantCall {
					t.Fatalf("fetcher called = %v, want %v", called, tc.wantCall)
				}
			}
			if tc.name == "fetch error" && !errors.Is(err, fetchErr) {
				t.Fatalf("Load() error = %v; want wrapping %v", err, fetchErr)
			}
		})
	}
}

func TestLoadNilContext(t *testing.T) {
	f := &fakeFetcher{data: validManifestJSON(t)}
	//nolint:staticcheck // deliberately verify nil context is normalized.
	if _, err := Load(nil, "https://example.com/manifest.json", f); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
}
