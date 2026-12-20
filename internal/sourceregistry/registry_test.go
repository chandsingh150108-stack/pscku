package sourceregistry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
)

const (
	fp40Lower = "0123456789abcdef0123456789abcdef01234567"
	fp40Upper = "0123456789ABCDEF0123456789ABCDEF01234567"
	fp64Mixed = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF"
	fp64Upper = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
	fp40Other = "FEDCBA9876543210FEDCBA9876543210FEDCBA98"
)

func newTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	base := t.TempDir()
	dir := filepath.Join(base, "config", "pscku")
	path := filepath.Join(dir, "sources.json")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open(%q): %v", path, err)
	}
	return s, path
}

func testSource(id string) Source {
	return Source{
		ID:             id,
		Kind:           KindManifest,
		Location:       "https://example.invalid/" + id + "/manifest.json",
		Fingerprints:   []string{fp40Upper},
		AllowedOrigins: []string{},
		Enabled:        true,
		Limits:         DefaultLimits(),
	}
}

func assertCode(t *testing.T, err error, wantCode string, wantExit int) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error with code %q, got nil", wantCode)
	}
	var re *Error
	if !errors.As(err, &re) {
		t.Fatalf("error %v is not *Error", err)
	}
	if re.Code() != wantCode {
		t.Fatalf("error code = %q, want %q (err=%v)", re.Code(), wantCode, err)
	}
	if re.ExitCode() != wantExit {
		t.Fatalf("error exit = %d, want %d (err=%v)", re.ExitCode(), wantExit, err)
	}
	if got := CodeOf(err); got != wantCode {
		t.Fatalf("CodeOf() = %q, want %q", got, wantCode)
	}
	if got := ExitCodeOf(err); got != wantExit {
		t.Fatalf("ExitCodeOf() = %d, want %d", got, wantExit)
	}
	return re
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("mode of %s = %04o, want %04o", path, got, want)
	}
}

func assertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasSuffix(name, ".tmp") || strings.HasPrefix(name, ".sources-") {
			t.Fatalf("leftover temp file %q in %s", name, dir)
		}
	}
}

func readFileBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}

func validSourceMap() map[string]any {
	return map[string]any{
		"id":              "example",
		"kind":            "manifest",
		"location":        "https://example.invalid/manifest.json",
		"fingerprints":    []any{fp40Lower},
		"allowed_origins": []any{},
		"enabled":         true,
		"limits": map[string]any{
			"manifest_bytes":    float64(ManifestBytesDefault),
			"signature_bytes":   float64(SignatureBytesDefault),
			"max_packages":      float64(MaxPackagesDefault),
			"max_package_bytes": float64(MaxPackageBytesDefault),
			"staleness_seconds": float64(StalenessSecondsDefault),
		},
	}
}

func validRegistryMap() map[string]any {
	return map[string]any{
		"schema":  SchemaV1,
		"sources": []any{validSourceMap()},
	}
}

func marshalMap(t *testing.T, m map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func validDocJSON(t *testing.T) []byte {
	t.Helper()
	return marshalMap(t, validRegistryMap())
}

func TestNewSourceDefaultsAndNormalization(t *testing.T) {
	src, err := NewSource("example", "https://example.invalid/manifest.json",
		[]string{fp40Lower, fp64Mixed}, []string{"https://cdn.example.invalid"})
	if err != nil {
		t.Fatalf("NewSource: %v", err)
	}
	if src.Kind != KindManifest {
		t.Fatalf("kind = %q, want manifest", src.Kind)
	}
	if !src.Enabled {
		t.Fatal("NewSource should default Enabled=true")
	}
	if src.Limits != DefaultLimits() {
		t.Fatalf("limits = %+v, want defaults %+v", src.Limits, DefaultLimits())
	}
	if len(src.Fingerprints) != 2 || src.Fingerprints[0] != fp40Upper || src.Fingerprints[1] != fp64Upper {
		t.Fatalf("fingerprints = %v, want normalized uppercase", src.Fingerprints)
	}
	if len(src.AllowedOrigins) != 1 || src.AllowedOrigins[0] != "https://cdn.example.invalid" {
		t.Fatalf("allowed origins = %v", src.AllowedOrigins)
	}
}

func TestRoundTripSaveLoadModesAndAtomicCleanup(t *testing.T) {
	oldUmask := syscall.Umask(0o022)
	defer syscall.Umask(oldUmask)

	s, path := newTestStore(t)
	reg := NewRegistry()
	src1 := testSource("zeta")
	src1.Fingerprints = []string{fp40Lower}
	src1.AllowedOrigins = []string{"https://cdn.example.invalid", "https://cdn.example.invalid:8443"}
	src2 := testSource("alpha")
	src2.Enabled = false
	src2.Fingerprints = []string{fp64Mixed, fp40Other}
	src2.Location = "/srv/example-packages"
	reg.Sources = []Source{src1, src2}

	if err := s.Save(reg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	dir := filepath.Dir(path)
	assertMode(t, dir, 0o700)
	assertMode(t, path, 0o600)
	assertMode(t, path+".lock", 0o600)
	assertNoTempFiles(t, dir)

	// Verify no leftover temp files and only expected entries.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected sources.json and lock file, got %d entries", len(entries))
	}
	data := readFileBytes(t, path)
	if !bytes.HasSuffix(data, []byte("\n")) {
		t.Fatal("registry file should end with newline")
	}
	if !strings.Contains(string(data), "\"schema\": \"pscku.sources.v1\"") {
		t.Fatalf("unexpected serialized registry: %s", data)
	}

	loaded, err := s.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Schema != SchemaV1 || len(loaded.Sources) != 2 {
		t.Fatalf("unexpected loaded registry: %+v", loaded)
	}
	// Registry order preserved (not sorted).
	if loaded.Sources[0].ID != "zeta" || loaded.Sources[1].ID != "alpha" {
		t.Fatalf("registry order changed: %s, %s", loaded.Sources[0].ID, loaded.Sources[1].ID)
	}
	if loaded.Sources[0].Fingerprints[0] != fp40Upper {
		t.Fatalf("fingerprint not normalized uppercase: %v", loaded.Sources[0].Fingerprints)
	}
	if loaded.Sources[1].Fingerprints[0] != fp64Upper || loaded.Sources[1].Fingerprints[1] != fp40Other {
		t.Fatalf("unexpected fingerprints: %v", loaded.Sources[1].Fingerprints)
	}
	if loaded.Sources[0].Enabled != true || loaded.Sources[1].Enabled != false {
		t.Fatalf("unexpected enabled flags: %+v", loaded.Sources)
	}
	if loaded.Sources[0].Limits != DefaultLimits() {
		t.Fatalf("limits not round-tripped: %+v", loaded.Sources[0].Limits)
	}
	if len(loaded.Sources[0].AllowedOrigins) != 2 {
		t.Fatalf("allowed origins not round-tripped: %v", loaded.Sources[0].AllowedOrigins)
	}

	// Package-level helpers also work.
	loaded2, err := Load(path)
	if err != nil {
		t.Fatalf("Load(path): %v", err)
	}
	if len(loaded2.Sources) != 2 {
		t.Fatalf("Load(path) sources = %d", len(loaded2.Sources))
	}
}

func TestLoadMissingIsEmptyAndReadOnly(t *testing.T) {
	s, path := newTestStore(t)
	reg, err := s.Load()
	if err != nil {
		t.Fatalf("Load missing: %v", err)
	}
	if reg.Schema != SchemaV1 || reg.Sources == nil || len(reg.Sources) != 0 {
		t.Fatalf("expected empty valid registry, got %+v", reg)
	}
	list, err := s.List()
	if err != nil {
		t.Fatalf("List missing: %v", err)
	}
	if list == nil || len(list) != 0 {
		t.Fatalf("List missing = %#v, want empty non-nil", list)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("Load must not create registry file: %v", err)
	}
	if _, err := os.Lstat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatalf("Load must not create registry directory: %v", err)
	}
}

func TestParseStrictValidAndNormalization(t *testing.T) {
	data := append(validDocJSON(t), []byte(" \n\t\r")...)
	reg, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse valid: %v", err)
	}
	if reg.Schema != SchemaV1 || len(reg.Sources) != 1 {
		t.Fatalf("unexpected registry: %+v", reg)
	}
	src := reg.Sources[0]
	if src.ID != "example" || src.Kind != KindManifest || !src.Enabled {
		t.Fatalf("unexpected source: %+v", src)
	}
	if src.Fingerprints[0] != fp40Upper {
		t.Fatalf("fingerprint = %v, want uppercase", src.Fingerprints)
	}
	if src.AllowedOrigins == nil || len(src.AllowedOrigins) != 0 {
		t.Fatalf("allowed_origins = %#v, want empty non-nil", src.AllowedOrigins)
	}
	if src.Limits != DefaultLimits() {
		t.Fatalf("limits = %+v", src.Limits)
	}

	// Empty sources array is valid and non-nil.
	empty, err := Parse([]byte(`{"schema":"pscku.sources.v1","sources":[]}`))
	if err != nil {
		t.Fatalf("Parse empty sources: %v", err)
	}
	if empty.Sources == nil || len(empty.Sources) != 0 {
		t.Fatalf("empty sources = %#v", empty.Sources)
	}

	// Local source with 64-hex fingerprint is valid; local requires fingerprint too.
	local := validRegistryMap()
	srcMap := local["sources"].([]any)[0].(map[string]any)
	srcMap["location"] = "/srv/packages"
	srcMap["fingerprints"] = []any{fp64Mixed}
	srcMap["allowed_origins"] = []any{}
	if _, err := Parse(marshalMap(t, local)); err != nil {
		t.Fatalf("Parse local source: %v", err)
	}
}

func TestParseRejectsStrictSchemaViolations(t *testing.T) {
	tests := []struct {
		name     string
		data     func(t *testing.T) []byte
		wantCode string
	}{
		{
			name:     "empty input",
			data:     func(t *testing.T) []byte { return []byte{} },
			wantCode: CodeConfigSyntax,
		},
		{
			name:     "invalid utf8",
			data:     func(t *testing.T) []byte { return []byte{'{', 0xff, '}'} },
			wantCode: CodeConfigSyntax,
		},
		{
			name:     "utf8 bom",
			data:     func(t *testing.T) []byte { return append([]byte{0xEF, 0xBB, 0xBF}, validDocJSON(t)...) },
			wantCode: CodeConfigSyntax,
		},
		{
			name:     "trailing object",
			data:     func(t *testing.T) []byte { return append(validDocJSON(t), []byte(` {}`)...) },
			wantCode: CodeConfigSyntax,
		},
		{
			name:     "trailing garbage",
			data:     func(t *testing.T) []byte { return append(validDocJSON(t), []byte(` x`)...) },
			wantCode: CodeConfigSyntax,
		},
		{
			name:     "top-level null",
			data:     func(t *testing.T) []byte { return []byte(`null`) },
			wantCode: CodeConfigSyntax,
		},
		{
			name:     "top-level array",
			data:     func(t *testing.T) []byte { return []byte(`[]`) },
			wantCode: CodeConfigSyntax,
		},
		{
			name:     "top-level string",
			data:     func(t *testing.T) []byte { return []byte(`"x"`) },
			wantCode: CodeConfigSyntax,
		},
		{
			name: "duplicate top-level key",
			data: func(t *testing.T) []byte {
				return []byte(`{"schema":"pscku.sources.v1","schema":"pscku.sources.v1","sources":[]}`)
			},
			wantCode: CodeConfigDuplicateKey,
		},
		{
			name: "duplicate source key",
			data: func(t *testing.T) []byte {
				return []byte(`{"schema":"pscku.sources.v1","sources":[{"id":"a","id":"b"}]}`)
			},
			wantCode: CodeConfigDuplicateKey,
		},
		{
			name: "duplicate escaped key",
			data: func(t *testing.T) []byte {
				return []byte(`{"schema":"pscku.sources.v1","\u0073chema":"pscku.sources.v1","sources":[]}`)
			},
			wantCode: CodeConfigDuplicateKey,
		},
		{
			name: "unknown top-level field",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["extra"] = true
				return marshalMap(t, m)
			},
			wantCode: CodeConfigUnknownKey,
		},
		{
			name: "unknown source field",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["trust"] = "all"
				return marshalMap(t, m)
			},
			wantCode: CodeConfigUnknownKey,
		},
		{
			name: "unknown limits field",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["limits"].(map[string]any)["extra"] = 1
				return marshalMap(t, m)
			},
			wantCode: CodeConfigUnknownKey,
		},
		{
			name: "case-variant source field",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				src := m["sources"].([]any)[0].(map[string]any)
				src["ID"] = src["id"]
				delete(src, "id")
				return marshalMap(t, m)
			},
			wantCode: CodeConfigUnknownKey,
		},
		{
			name: "missing schema",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				delete(m, "schema")
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSchemaMissing,
		},
		{
			name: "wrong schema",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["schema"] = "pscku.sources.v2"
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSchemaUnsupported,
		},
		{
			name: "null schema",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["schema"] = nil
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "missing sources",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				delete(m, "sources")
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "null sources",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"] = nil
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "sources wrong type",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"] = map[string]any{}
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "source null element",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"] = []any{nil}
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "duplicate source ids",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				dup := validSourceMap()
				m["sources"] = []any{validSourceMap(), dup}
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "unsigned no fingerprint",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["fingerprints"] = []any{}
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "fingerprints null",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["fingerprints"] = nil
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "fingerprints wrong type",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["fingerprints"] = "abc"
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "null fingerprint element",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["fingerprints"] = []any{nil}
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "allowed_origins null",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["allowed_origins"] = nil
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "limits missing",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				delete(m["sources"].([]any)[0].(map[string]any), "limits")
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "limits null",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["limits"] = nil
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "limits missing field",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				delete(m["sources"].([]any)[0].(map[string]any)["limits"].(map[string]any), "manifest_bytes")
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "limits null field",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["limits"].(map[string]any)["manifest_bytes"] = nil
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "limits float",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["limits"].(map[string]any)["manifest_bytes"] = 1.5
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "limits string",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["limits"].(map[string]any)["manifest_bytes"] = "1048576"
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "limits bool",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["limits"].(map[string]any)["manifest_bytes"] = true
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "limits out of range",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["limits"].(map[string]any)["manifest_bytes"] = float64(ManifestBytesMax + 1)
				return marshalMap(t, m)
			},
			wantCode: CodeConfigRange,
		},
		{
			name: "enabled wrong type",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["enabled"] = "true"
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "enabled null",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["enabled"] = nil
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "id number",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["id"] = 5
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "id reserved",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["id"] = "aur"
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "id uppercase",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["id"] = "Example"
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "location http",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["location"] = "http://example.invalid/manifest.json"
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "location file URL",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["location"] = "file:///srv/manifest.json"
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "location relative local path",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["location"] = "srv/packages"
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "location traversal",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["location"] = "/srv/../etc"
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "allowed origin with path",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["allowed_origins"] = []any{"https://cdn.example.invalid/path"}
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "kind pacman-repo",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["kind"] = "pacman-repo"
				return marshalMap(t, m)
			},
			wantCode: CodeSourceUnsupported,
		},
		{
			name: "kind unknown",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				m["sources"].([]any)[0].(map[string]any)["kind"] = "other"
				return marshalMap(t, m)
			},
			wantCode: CodeSourceUnsupported,
		},
		{
			name: "kind pacman-repo with missing fields still unsupported",
			data: func(t *testing.T) []byte {
				return []byte(`{"schema":"pscku.sources.v1","sources":[{"kind":"pacman-repo"}]}`)
			},
			wantCode: CodeSourceUnsupported,
		},
		{
			name: "missing one source field",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				delete(m["sources"].([]any)[0].(map[string]any), "enabled")
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
		{
			name: "all-or-nothing second source invalid",
			data: func(t *testing.T) []byte {
				m := validRegistryMap()
				bad := validSourceMap()
				bad["id"] = "BAD ID"
				bad["fingerprints"] = []any{fp40Lower} // still invalid id
				// Use a distinct invalid value that doesn't collide with the valid one.
				bad["id"] = "9"
				bad["location"] = "not-absolute"
				m["sources"] = []any{validSourceMap(), bad}
				return marshalMap(t, m)
			},
			wantCode: CodeConfigSyntax,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reg, err := Parse(tc.data(t))
			if reg != nil {
				t.Fatalf("Parse returned non-nil registry on error: %+v", reg)
			}
			wantExit := 3
			if tc.wantCode == CodeSourceUnsupported {
				wantExit = 5
			}
			assertCode(t, err, tc.wantCode, wantExit)
		})
	}
}

func TestParseCredentialsErrorDoesNotEchoSecret(t *testing.T) {
	m := validRegistryMap()
	m["sources"].([]any)[0].(map[string]any)["location"] = "https://user:supersecret@example.invalid/manifest.json"
	_, err := Parse(marshalMap(t, m))
	if err == nil {
		t.Fatal("expected error for credential URL")
	}
	if strings.Contains(err.Error(), "supersecret") || strings.Contains(err.Error(), "user:") {
		t.Fatalf("error leaked credentials: %v", err)
	}
	assertCode(t, err, CodeConfigSyntax, 3)
}

func TestLocationAndOriginValidation(t *testing.T) {
	validLocations := []string{
		"https://example.invalid/manifest.json",
		"https://example.invalid:8443/a/b/manifest.json",
		"https://[2001:db8::1]/manifest.json",
		"https://[2001:db8::1]:8443/m.json",
		"https://Example.COM:443/dir/manifest.json",
		"https://127.0.0.1/manifest.json",
		"/srv/packages",
		"/srv/packages with space",
	}
	for _, loc := range validLocations {
		src := testSource("example")
		src.Location = loc
		if err := ValidateSource(src); err != nil {
			t.Errorf("location %q should be valid: %v", loc, err)
		}
	}

	invalidLocations := []string{
		"",
		"relative/path",
		"http://example.invalid/manifest.json",
		"ftp://example.invalid/manifest.json",
		"file:///srv/manifest.json",
		"HTTPS://example.invalid/manifest.json",
		"https://user:secret@example.invalid/manifest.json",
		"https://example.invalid",
		"https://example.invalid/",
		"https://example.invalid/manifest.json/",
		"https://example.invalid//manifest.json",
		"https://example.invalid/a//b.json",
		"https://example.invalid/./manifest.json",
		"https://example.invalid/a/./b.json",
		"https://example.invalid/a/%00b.json",
		"https://example.invalid/manifest.json?x=1",
		"https://example.invalid/manifest.json#frag",
		`https://example.invalid\manifest.json`,
		"https://example.invalid/manifest.json\n",
		"https://example.invalid/../manifest.json",
		"https://example.invalid/%2e%2e/manifest.json",
		"https://example.invalid/%2Fmanifest.json",
		"https://example.invalid/%5Cmanifest.json",
		"https:///manifest.json",
		"https://example.invalid:0/manifest.json",
		"https://example.invalid:65536/manifest.json",
		"https://example.invalid:/manifest.json",
		"https://-bad.example.invalid/manifest.json",
		"https://foo..bar/manifest.json",
		"/",
		"/srv/packages/",
		"//host/path",
		"//srv/packages",
		"/srv//packages",
		"/srv/./packages",
		"/srv/../etc",
		"/srv/\x00packages",
		"/srv/\x1fpackages",
		"/srv/\\packages",
	}
	for _, loc := range invalidLocations {
		src := testSource("example")
		src.Location = loc
		if err := ValidateSource(src); err == nil {
			t.Errorf("location %q should be invalid", loc)
		}
	}

	validOrigins := []string{
		"https://cdn.example.invalid",
		"https://cdn.example.invalid:8443",
		"https://127.0.0.1:8443",
		"https://[2001:db8::1]",
	}
	for _, origin := range validOrigins {
		src := testSource("example")
		src.AllowedOrigins = []string{origin}
		if err := ValidateSource(src); err != nil {
			t.Errorf("origin %q should be valid: %v", origin, err)
		}
	}

	invalidOrigins := []string{
		"",
		"http://cdn.example.invalid",
		"https://cdn.example.invalid/",
		"https://cdn.example.invalid/path",
		"https://cdn.example.invalid?x=1",
		"https://cdn.example.invalid#frag",
		"https://user@cdn.example.invalid",
		"https://user:pass@cdn.example.invalid",
		"https://:443",
		"https://CDN.example.invalid",
		"https://cdn.example.invalid:0",
		"https://cdn.example.invalid:65536",
		"https://cdn.example.invalid:abc",
		"https://cdn.example.invalid:",
		"https://bad-.example.invalid",
		"https://example.invalid\\",
		"https://example.invalid\n",
		"https://example.invalid:443:444",
	}
	for _, origin := range invalidOrigins {
		src := testSource("example")
		src.AllowedOrigins = []string{origin}
		if err := ValidateSource(src); err == nil {
			t.Errorf("origin %q should be invalid", origin)
		}
	}
}

func TestLocationLengthBoundaries(t *testing.T) {
	remotePrefix := "https://example.invalid/"
	remoteMax := remotePrefix + strings.Repeat("a", 2048-len(remotePrefix))
	if len(remoteMax) != 2048 {
		t.Fatalf("remote boundary fixture length = %d, want 2048", len(remoteMax))
	}
	src := testSource("example")
	src.Location = remoteMax
	if err := ValidateSource(src); err != nil {
		t.Fatalf("2048-byte remote location should be valid: %v", err)
	}
	src.Location = remoteMax + "a"
	if err := ValidateSource(src); err == nil {
		t.Fatal("2049-byte remote location should be invalid")
	}

	localMax := "/" + strings.Repeat("a", 4096-1)
	if len(localMax) != 4096 {
		t.Fatalf("local boundary fixture length = %d, want 4096", len(localMax))
	}
	src.Location = localMax
	if err := ValidateSource(src); err != nil {
		t.Fatalf("4096-byte local location should be valid: %v", err)
	}
	src.Location = localMax + "a"
	if err := ValidateSource(src); err == nil {
		t.Fatal("4097-byte local location should be invalid")
	}
}

func TestValidateSourceIDsFingerprintsAndLimits(t *testing.T) {
	validIDs := []string{"a", "0", "example", "my-source_1", strings.Repeat("a", 32)}
	for _, id := range validIDs {
		src := testSource(id)
		if err := ValidateSource(src); err != nil {
			t.Errorf("id %q should be valid: %v", id, err)
		}
	}
	invalidIDs := []string{
		"", "A", "Example", "-x", "_x", ".x", "x y", "x/y", "x.y",
		"official", "external", "aur", "local",
		strings.Repeat("a", 33), "é", "x\n",
	}
	for _, id := range invalidIDs {
		src := testSource(id)
		if err := ValidateSource(src); err == nil {
			t.Errorf("id %q should be invalid", id)
		}
	}

	validFPs := []string{fp40Lower, fp40Upper, fp64Mixed, fp64Upper}
	for _, fp := range validFPs {
		src := testSource("example")
		src.Fingerprints = []string{fp}
		if err := ValidateSource(src); err != nil {
			t.Errorf("fingerprint %q should be valid: %v", fp, err)
		}
	}
	badFPs := []string{
		"", "abc", strings.Repeat("a", 39), strings.Repeat("a", 41),
		strings.Repeat("a", 63), strings.Repeat("a", 65),
		strings.Repeat("g", 40), " " + strings.Repeat("a", 40),
		"0x" + strings.Repeat("a", 38),
	}
	for _, fp := range badFPs {
		src := testSource("example")
		src.Fingerprints = []string{fp}
		if err := ValidateSource(src); err == nil {
			t.Errorf("fingerprint %q should be invalid", fp)
		}
	}
	// Empty and duplicate fingerprints (including case-insensitive duplicates).
	for _, fps := range [][]string{nil, {}, {fp40Lower, fp40Upper}, {fp64Mixed, fp64Upper}} {
		src := testSource("example")
		src.Fingerprints = fps
		if err := ValidateSource(src); err == nil {
			t.Errorf("fingerprints %v should be invalid", fps)
		}
	}
	// Duplicate allowed origins.
	dupOrigin := testSource("example")
	dupOrigin.AllowedOrigins = []string{"https://cdn.example.invalid", "https://cdn.example.invalid"}
	if err := ValidateSource(dupOrigin); err == nil {
		t.Fatal("duplicate allowed origins should be invalid")
	}

	// Limit boundaries.
	limits := DefaultLimits()
	for _, set := range []func(*Limits){
		func(l *Limits) { l.ManifestBytes = ManifestBytesMin },
		func(l *Limits) { l.SignatureBytes = SignatureBytesMin },
		func(l *Limits) { l.MaxPackages = MaxPackagesMin },
		func(l *Limits) { l.MaxPackageBytes = MaxPackageBytesMin },
		func(l *Limits) { l.StalenessSeconds = StalenessSecondsMin },
	} {
		l := limits
		set(&l)
		src := testSource("example")
		src.Limits = l
		if err := ValidateSource(src); err != nil {
			t.Errorf("min limits %+v should be valid: %v", l, err)
		}
	}
	maxLimits := Limits{
		ManifestBytes:    ManifestBytesMax,
		SignatureBytes:   SignatureBytesMax,
		MaxPackages:      MaxPackagesMax,
		MaxPackageBytes:  MaxPackageBytesMax,
		StalenessSeconds: StalenessSecondsMax,
	}
	src := testSource("example")
	src.Limits = maxLimits
	if err := ValidateSource(src); err != nil {
		t.Fatalf("max limits should be valid: %v", err)
	}

	badLimits := []Limits{
		func() Limits { l := limits; l.ManifestBytes = 0; return l }(),
		func() Limits { l := limits; l.ManifestBytes = -1; return l }(),
		func() Limits { l := limits; l.ManifestBytes = ManifestBytesMax + 1; return l }(),
		func() Limits { l := limits; l.SignatureBytes = 0; return l }(),
		func() Limits { l := limits; l.SignatureBytes = SignatureBytesMax + 1; return l }(),
		func() Limits { l := limits; l.MaxPackages = 0; return l }(),
		func() Limits { l := limits; l.MaxPackages = MaxPackagesMax + 1; return l }(),
		func() Limits { l := limits; l.MaxPackageBytes = 0; return l }(),
		func() Limits { l := limits; l.MaxPackageBytes = MaxPackageBytesMax + 1; return l }(),
		func() Limits { l := limits; l.StalenessSeconds = 0; return l }(),
		func() Limits { l := limits; l.StalenessSeconds = StalenessSecondsMax + 1; return l }(),
	}
	for _, bl := range badLimits {
		s := testSource("example")
		s.Limits = bl
		if err := ValidateSource(s); err == nil {
			t.Errorf("limits %+v should be invalid", bl)
		}
	}
}

func TestAddListDuplicateAndTypedErrors(t *testing.T) {
	s, path := newTestStore(t)

	first, err := NewSource("example", "https://example.invalid/manifest.json",
		[]string{fp40Lower}, []string{"https://cdn.example.invalid"})
	if err != nil {
		t.Fatalf("NewSource: %v", err)
	}
	added, err := s.Add(first)
	if err != nil {
		t.Fatalf("Add first: %v", err)
	}
	if added.ID != "example" || added.Fingerprints[0] != fp40Upper {
		t.Fatalf("added = %+v", added)
	}
	second := testSource("second")
	if _, err := s.Add(second); err != nil {
		t.Fatalf("Add second: %v", err)
	}

	list, err := s.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 2 || list[0].ID != "example" || list[1].ID != "second" {
		t.Fatalf("unexpected list: %+v", list)
	}

	before := readFileBytes(t, path)
	_, err = s.Add(testSource("example"))
	re := assertCode(t, err, CodeSourceExists, 5)
	if !errors.Is(err, ErrSourceExists) {
		t.Fatal("errors.Is(err, ErrSourceExists) = false")
	}
	if !strings.Contains(re.Error(), "example") {
		t.Fatalf("unexpected error message: %v", re)
	}
	after := readFileBytes(t, path)
	if !bytes.Equal(before, after) {
		t.Fatal("duplicate Add modified the registry")
	}
	assertNoTempFiles(t, filepath.Dir(path))

	// Unsupported kind is rejected before any write (and typed with exit 5).
	before = readFileBytes(t, path)
	pac := testSource("pacrepo")
	pac.Kind = "pacman-repo"
	_, err = s.Add(pac)
	assertCode(t, err, CodeSourceUnsupported, 5)
	if !errors.Is(err, ErrSourceUnsupported) {
		t.Fatal("errors.Is(err, ErrSourceUnsupported) = false")
	}
	if !bytes.Equal(before, readFileBytes(t, path)) {
		t.Fatal("unsupported kind modified the registry")
	}

	// Invalid field Add returns usage.invalid_argument and does not write.
	invalid := testSource("badloc")
	invalid.Location = "http://example.invalid/manifest.json"
	_, err = s.Add(invalid)
	assertCode(t, err, CodeInvalidArgument, 2)
	if !bytes.Equal(before, readFileBytes(t, path)) {
		t.Fatal("invalid Add modified the registry")
	}
}

func TestAddInvalidDoesNotCreateRegistry(t *testing.T) {
	s, path := newTestStore(t)
	src := testSource("bad")
	src.Fingerprints = nil
	if _, err := s.Add(src); err == nil {
		t.Fatal("expected invalid Add error")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("invalid Add created registry file: %v", err)
	}
	if _, err := os.Lstat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatalf("invalid Add created registry directory: %v", err)
	}
}

func TestEnableDisableRemoveAndIdempotence(t *testing.T) {
	s, path := newTestStore(t)
	for _, id := range []string{"one", "two", "three"} {
		if _, err := s.Add(testSource(id)); err != nil {
			t.Fatalf("Add(%s): %v", id, err)
		}
	}

	disabled, err := s.Disable("two")
	if err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if disabled.Enabled {
		t.Fatal("Disable returned enabled=true")
	}
	loaded, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Sources[1].ID != "two" || loaded.Sources[1].Enabled {
		t.Fatalf("unexpected registry after disable: %+v", loaded.Sources)
	}
	if loaded.Sources[0].Enabled != true || loaded.Sources[2].Enabled != true {
		t.Fatalf("Disable changed unrelated entries: %+v", loaded.Sources)
	}
	if loaded.Sources[0].Fingerprints[0] != fp40Upper {
		t.Fatal("Disable lost unrelated field")
	}

	// Idempotent disable does not rewrite the file.
	before := readFileBytes(t, path)
	disabledAgain, err := s.Disable("two")
	if err != nil {
		t.Fatalf("Disable idempotent: %v", err)
	}
	if disabledAgain.Enabled {
		t.Fatal("Disable idempotent returned enabled=true")
	}
	if !bytes.Equal(before, readFileBytes(t, path)) {
		t.Fatal("idempotent Disable rewrote the registry")
	}

	enabled, err := s.Enable("two")
	if err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if !enabled.Enabled {
		t.Fatal("Enable returned enabled=false")
	}
	before = readFileBytes(t, path)
	enabledAgain, err := s.Enable("two")
	if err != nil {
		t.Fatalf("Enable idempotent: %v", err)
	}
	if !enabledAgain.Enabled {
		t.Fatal("Enable idempotent returned enabled=false")
	}
	if !bytes.Equal(before, readFileBytes(t, path)) {
		t.Fatal("idempotent Enable rewrote the registry")
	}

	// Missing IDs return typed not-found errors without changing the file.
	for _, id := range []string{"missing", "Official"} {
		_, err := s.Enable(id)
		if id == "Official" {
			assertCode(t, err, CodeInvalidArgument, 2)
		} else {
			assertCode(t, err, CodeSourceNotFound, 4)
			if !errors.Is(err, ErrSourceNotFound) {
				t.Fatal("errors.Is(err, ErrSourceNotFound) = false")
			}
		}
		_, err = s.Disable(id)
		if err == nil {
			t.Fatalf("Disable(%q) should fail", id)
		}
		if err := s.Remove(id); err == nil {
			t.Fatalf("Remove(%q) should fail", id)
		}
		if !bytes.Equal(before, readFileBytes(t, path)) {
			t.Fatal("missing-id operation modified registry")
		}
	}

	// Remove middle preserves order of remaining entries.
	if err := s.Remove("two"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	loaded, err = s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Sources) != 2 || loaded.Sources[0].ID != "one" || loaded.Sources[1].ID != "three" {
		t.Fatalf("unexpected order after remove: %+v", loaded.Sources)
	}
	// Re-add appends at end.
	if _, err := s.Add(testSource("two")); err != nil {
		t.Fatalf("re-Add: %v", err)
	}
	loaded, _ = s.Load()
	if len(loaded.Sources) != 3 || loaded.Sources[2].ID != "two" {
		t.Fatalf("re-add did not append: %+v", loaded.Sources)
	}

	// Removing all produces an empty JSON array, not null.
	for _, id := range []string{"one", "three", "two"} {
		if err := s.Remove(id); err != nil {
			t.Fatalf("Remove(%s): %v", id, err)
		}
	}
	data := readFileBytes(t, path)
	if !strings.Contains(string(data), `"sources": []`) {
		t.Fatalf("empty registry should encode sources as []: %s", data)
	}
	loaded, err = s.Load()
	if err != nil {
		t.Fatalf("Load empty: %v", err)
	}
	if loaded.Sources == nil || len(loaded.Sources) != 0 {
		t.Fatalf("empty sources = %#v", loaded.Sources)
	}
}

func TestSaveRollbackOnInvalidAndExistingCorrupt(t *testing.T) {
	s, path := newTestStore(t)
	if _, err := s.Add(testSource("one")); err != nil {
		t.Fatal(err)
	}
	original := readFileBytes(t, path)

	// Invalid in-memory registry must not modify the file.
	badReg := NewRegistry()
	bad := testSource("bad")
	bad.Kind = "pacman-repo"
	badReg.Sources = []Source{bad}
	assertCode(t, s.Save(badReg), CodeSourceUnsupported, 5)
	if !bytes.Equal(original, readFileBytes(t, path)) {
		t.Fatal("invalid Save modified registry")
	}
	if err := s.Save(nil); err == nil {
		t.Fatal("Save(nil) should fail")
	}
	if !bytes.Equal(original, readFileBytes(t, path)) {
		t.Fatal("nil Save modified registry")
	}

	// A valid replacement still works.
	replacement := NewRegistry()
	replacement.Sources = []Source{testSource("replacement")}
	if err := s.Save(replacement); err != nil {
		t.Fatalf("Save replacement: %v", err)
	}
	loaded, err := s.Load()
	if err != nil || len(loaded.Sources) != 1 || loaded.Sources[0].ID != "replacement" {
		t.Fatalf("unexpected after replacement: %+v, %v", loaded, err)
	}
}

func TestCorruptExistingFailsClosedWithoutTruncation(t *testing.T) {
	cases := []struct {
		name     string
		content  string
		wantCode string
	}{
		{"syntax error", `{"schema":`, CodeConfigSyntax},
		{"trailing data", string(validDocJSON(t)) + ` {}`, CodeConfigSyntax},
		{"duplicate key", `{"schema":"pscku.sources.v1","schema":"pscku.sources.v1","sources":[]}`, CodeConfigDuplicateKey},
		{"unknown field", `{"schema":"pscku.sources.v1","sources":[],"extra":1}`, CodeConfigUnknownKey},
		{"wrong schema", `{"schema":"pscku.sources.v2","sources":[]}`, CodeConfigSchemaUnsupported},
		{"null value", `{"schema":"pscku.sources.v1","sources":null}`, CodeConfigSyntax},
		{"pacman-repo kind", func() string {
			m := validRegistryMap()
			m["sources"].([]any)[0].(map[string]any)["kind"] = "pacman-repo"
			return string(marshalMap(t, m))
		}(), CodeSourceUnsupported},
		{"duplicate id", func() string {
			m := validRegistryMap()
			m["sources"] = []any{validSourceMap(), validSourceMap()}
			return string(marshalMap(t, m))
		}(), CodeConfigSyntax},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			dir := filepath.Join(base, "pscku")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "sources.json")
			content := []byte(tc.content)
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0o600); err != nil {
				t.Fatal(err)
			}
			s, err := Open(path)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}

			wantExit := 3
			if tc.wantCode == CodeSourceUnsupported {
				wantExit = 5
			}
			_, err = s.Load()
			assertCode(t, err, tc.wantCode, wantExit)
			if _, err := s.Add(testSource("new")); err == nil {
				t.Fatal("Add on corrupt registry should fail")
			}
			if _, err := s.Enable("new"); err == nil {
				t.Fatal("Enable on corrupt registry should fail")
			}
			if err := s.Save(NewRegistry()); err == nil {
				t.Fatal("Save over corrupt registry should fail")
			}
			if got := readFileBytes(t, path); !bytes.Equal(got, content) {
				t.Fatalf("corrupt registry was modified: %q", got)
			}
			assertNoTempFiles(t, dir)
		})
	}
}

func TestInsecureRegistryPathsFailClosed(t *testing.T) {
	t.Run("wrong file mode", func(t *testing.T) {
		s, path := newTestStore(t)
		if _, err := s.Add(testSource("one")); err != nil {
			t.Fatal(err)
		}
		original := readFileBytes(t, path)
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := s.Load()
		assertCode(t, err, CodeConfigPermission, 3)
		if !errors.Is(err, ErrInsecure) {
			t.Fatal("errors.Is(err, ErrInsecure) = false")
		}
		_, err = s.Add(testSource("two"))
		assertCode(t, err, CodeConfigPermission, 3)
		if err := s.Save(NewRegistry()); err == nil {
			t.Fatal("Save over wrong-mode registry should fail")
		}
		if got := readFileBytes(t, path); !bytes.Equal(got, original) {
			t.Fatal("wrong-mode registry content changed")
		}
		assertMode(t, path, 0o644)
	})

	t.Run("wrong directory mode", func(t *testing.T) {
		s, path := newTestStore(t)
		if _, err := s.Add(testSource("one")); err != nil {
			t.Fatal(err)
		}
		original := readFileBytes(t, path)
		dir := filepath.Dir(path)
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		_, err := s.Load()
		assertCode(t, err, CodeConfigPermission, 3)
		_, err = s.Add(testSource("two"))
		assertCode(t, err, CodeConfigPermission, 3)
		if got := readFileBytes(t, path); !bytes.Equal(got, original) {
			t.Fatal("wrong-dir-mode registry content changed")
		}
		assertMode(t, dir, 0o755)
	})

	t.Run("registry file symlink", func(t *testing.T) {
		base := t.TempDir()
		dir := filepath.Join(base, "pscku")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(base, "target.json")
		content := []byte(`{"schema":"pscku.sources.v1","sources":[]}`)
		if err := os.WriteFile(target, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(target, 0o600); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "sources.json")
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Load()
		assertCode(t, err, CodeConfigPermission, 3)
		if _, err := s.Add(testSource("one")); err == nil {
			t.Fatal("Add over symlink should fail")
		}
		if err := s.Save(NewRegistry()); err == nil {
			t.Fatal("Save over symlink should fail")
		}
		if got := readFileBytes(t, target); !bytes.Equal(got, content) {
			t.Fatal("symlink target was modified")
		}
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("registry symlink was replaced: %v %v", info, err)
		}
	})

	t.Run("parent directory symlink", func(t *testing.T) {
		base := t.TempDir()
		real := filepath.Join(base, "real")
		if err := os.Mkdir(real, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(real, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(base, "link")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(link, "sources.json")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Load()
		assertCode(t, err, CodeConfigPermission, 3)
		if _, err := s.Add(testSource("one")); err == nil {
			t.Fatal("Add through symlinked parent should fail")
		}
		if _, err := os.Lstat(filepath.Join(real, "sources.json")); !os.IsNotExist(err) {
			t.Fatalf("wrote through symlinked parent: %v", err)
		}
	})

	t.Run("registry path is directory", func(t *testing.T) {
		s, path := newTestStore(t)
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o700); err != nil {
			t.Fatal(err)
		}
		// Ensure the created leaf dir is 0700 before it is checked as a path.
		_, err := s.Load()
		assertCode(t, err, CodeConfigPermission, 3)
	})

	t.Run("lock file symlink", func(t *testing.T) {
		s, path := newTestStore(t)
		if _, err := s.Add(testSource("one")); err != nil {
			t.Fatal(err)
		}
		original := readFileBytes(t, path)
		lockPath := path + ".lock"
		if err := os.Remove(lockPath); err != nil {
			t.Fatal(err)
		}
		victim := filepath.Join(t.TempDir(), "victim")
		victimContent := []byte("untouched")
		if err := os.WriteFile(victim, victimContent, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(victim, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, lockPath); err != nil {
			t.Fatal(err)
		}
		_, err := s.Enable("one")
		assertCode(t, err, CodeConfigPermission, 3)
		if got := readFileBytes(t, path); !bytes.Equal(got, original) {
			t.Fatal("registry changed with symlinked lock")
		}
		if got := readFileBytes(t, victim); !bytes.Equal(got, victimContent) {
			t.Fatal("symlinked lock victim changed")
		}
	})

	t.Run("hard-linked registry file", func(t *testing.T) {
		s, path := newTestStore(t)
		if _, err := s.Add(testSource("one")); err != nil {
			t.Fatal(err)
		}
		original := readFileBytes(t, path)
		link := filepath.Join(t.TempDir(), "other-link")
		if err := os.Link(path, link); err != nil {
			t.Skipf("hard links unavailable: %v", err)
		}
		// The registry now has nlink=2 and must fail closed.
		_, err := s.Load()
		assertCode(t, err, CodeConfigPermission, 3)
		if _, err := s.Add(testSource("two")); err == nil {
			t.Fatal("Add on hard-linked registry should fail")
		}
		if got := readFileBytes(t, path); !bytes.Equal(got, original) {
			t.Fatal("hard-linked registry content changed")
		}
	})

	t.Run("missing parent component not symlink traversal", func(t *testing.T) {
		base := t.TempDir()
		path := filepath.Join(base, "a", "b", "sources.json")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Load(); err != nil {
			t.Fatalf("Load missing nested path: %v", err)
		}
		if _, err := s.Add(testSource("one")); err != nil {
			t.Fatalf("Add nested path: %v", err)
		}
		assertMode(t, filepath.Dir(path), 0o700)
		assertMode(t, filepath.Dir(filepath.Dir(path)), 0o700)
	})
}

func TestValidateProgrammaticErrors(t *testing.T) {
	if err := Validate(nil); err == nil {
		t.Fatal("Validate(nil) should fail")
	}
	badSchema := &Registry{Schema: "pscku.sources.v2", Sources: []Source{}}
	assertCode(t, Validate(badSchema), CodeInvalidArgument, 2)
	badKind := NewRegistry()
	badKind.Sources = []Source{testSource("x")}
	badKind.Sources[0].Kind = "pacman-repo"
	assertCode(t, Validate(badKind), CodeSourceUnsupported, 5)
	dup := NewRegistry()
	dup.Sources = []Source{testSource("x"), testSource("x")}
	assertCode(t, Validate(dup), CodeInvalidArgument, 2)
	if err := Validate(&Registry{Schema: SchemaV1, Sources: []Source{}}); err != nil {
		t.Fatalf("valid empty registry rejected: %v", err)
	}
	if _, err := Parse([]byte(`{"schema":"pscku.sources.v1","sources":[]} `)); err != nil {
		t.Fatalf("valid registry with trailing whitespace rejected: %v", err)
	}
}

func TestOpenPathValidation(t *testing.T) {
	for _, p := range []string{"", "relative/sources.json", "/tmp/../tmp/sources.json", "/", "/tmp//sources.json", "/tmp/a/"} {
		if _, err := Open(p); err == nil {
			t.Errorf("Open(%q) should fail", p)
		}
	}
	if _, err := Open("/tmp/sources\x00.json"); err == nil {
		t.Fatal("Open with NUL should fail")
	}
	s, err := Open("/tmp/sources.json")
	if err != nil {
		t.Fatalf("valid absolute path rejected: %v", err)
	}
	if s.Path() != "/tmp/sources.json" {
		t.Fatalf("Path() = %q", s.Path())
	}
}

func TestDefaultPath(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/tmp/xdg-config")
	t.Setenv("HOME", "/home/example")
	got, err := DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath: %v", err)
	}
	if want := "/tmp/xdg-config/pscku/sources.json"; got != want {
		t.Fatalf("DefaultPath() = %q, want %q", got, want)
	}

	t.Setenv("XDG_CONFIG_HOME", "relative")
	got, err = DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath relative XDG: %v", err)
	}
	if want := "/home/example/.config/pscku/sources.json"; got != want {
		t.Fatalf("DefaultPath() = %q, want %q", got, want)
	}
}

func TestConcurrentDistinctAdds(t *testing.T) {
	s, path := newTestStore(t)
	if err := s.Save(NewRegistry()); err != nil {
		t.Fatal(err)
	}
	const n = 12
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("src%02d", i)
		st, err := Open(path)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		wg.Add(1)
		go func(id string, st *Store) {
			defer wg.Done()
			<-start
			_, err := st.Add(testSource(id))
			errs <- err
		}(id, st)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Add failed: %v", err)
		}
	}
	list, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != n {
		t.Fatalf("concurrent Adds lost updates: got %d sources, want %d", len(list), n)
	}
	seen := make(map[string]bool, n)
	for _, src := range list {
		if seen[src.ID] {
			t.Fatalf("duplicate id in final registry: %s", src.ID)
		}
		seen[src.ID] = true
	}
	for i := 0; i < n; i++ {
		if !seen[fmt.Sprintf("src%02d", i)] {
			t.Fatalf("missing source src%02d", i)
		}
	}
	assertNoTempFiles(t, filepath.Dir(path))
}

func TestConcurrentDuplicateAdd(t *testing.T) {
	s, path := newTestStore(t)
	if err := s.Save(NewRegistry()); err != nil {
		t.Fatal(err)
	}
	const n = 8
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func(st *Store) {
			defer wg.Done()
			<-start
			_, err := st.Add(testSource("same"))
			errs <- err
		}(st)
	}
	close(start)
	wg.Wait()
	close(errs)
	success := 0
	exists := 0
	for err := range errs {
		if err == nil {
			success++
			continue
		}
		if CodeOf(err) == CodeSourceExists && ExitCodeOf(err) == 5 {
			exists++
			continue
		}
		t.Fatalf("unexpected concurrent Add error: %v", err)
	}
	if success != 1 || exists != n-1 {
		t.Fatalf("success=%d exists=%d, want 1 and %d", success, exists, n-1)
	}
	list, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Sources) != 1 {
		t.Fatalf("expected one source, got %d", len(list.Sources))
	}
}

func TestZeroRegistrySerializesArraysNotNull(t *testing.T) {
	s, path := newTestStore(t)
	src := testSource("one")
	src.AllowedOrigins = nil
	reg := &Registry{Schema: SchemaV1, Sources: []Source{src}}
	if err := s.Save(reg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	data := string(readFileBytes(t, path))
	if strings.Contains(data, "null") {
		t.Fatalf("registry contains null: %s", data)
	}
	if !strings.Contains(data, `"allowed_origins": []`) {
		t.Fatalf("allowed_origins not serialized as []: %s", data)
	}
}

func TestMaxRegistrySize(t *testing.T) {
	big := bytes.Repeat([]byte(" "), MaxRegistryBytes+1)
	_, err := Parse(big)
	assertCode(t, err, CodeConfigLimit, 3)

	// Oversized existing file fails closed.
	base := t.TempDir()
	dir := filepath.Join(base, "pscku")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sources.json")
	if err := os.WriteFile(path, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Load()
	assertCode(t, err, CodeConfigLimit, 3)
}
