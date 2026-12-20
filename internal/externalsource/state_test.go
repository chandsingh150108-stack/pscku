package externalsource

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var (
	testStateTime1 = time.Date(2026, 12, 20, 1, 2, 3, 0, time.UTC)
	testStateTime2 = time.Date(2026, 12, 20, 1, 2, 4, 0, time.UTC)
	testStateTime3 = time.Date(2026, 12, 20, 1, 2, 5, 0, time.UTC)
)

func validState(sourceID string) *State {
	return &State{
		Schema:              SchemaStateV1,
		SourceID:            sourceID,
		ConfigSHA256:        strings.Repeat("12", 32),
		Revision:            42,
		GeneratedAt:         testStateTime1,
		FetchedAt:           testStateTime2,
		VerifiedAt:          testStateTime3,
		VerifiedFingerprint: strings.Repeat("AB", 20),
		ManifestBlob:        strings.Repeat("ab", 32),
		SignatureBlob:       strings.Repeat("cd", 32),
		ManifestSize:        1234,
		SignatureSize:       567,
	}
}

func TestStateEncodeDecodeRoundTrip(t *testing.T) {
	st := validState("example")
	if err := ValidateState(st, "example"); err != nil {
		t.Fatalf("ValidateState(valid) error = %v", err)
	}
	data, err := EncodeState(st)
	if err != nil {
		t.Fatalf("EncodeState error = %v", err)
	}
	if len(data) == 0 || len(data) > MaxStateBytes {
		t.Fatalf("encoded state length = %d", len(data))
	}
	data2, err := EncodeState(st)
	if err != nil {
		t.Fatalf("second EncodeState error = %v", err)
	}
	if !bytes.Equal(data, data2) {
		t.Fatalf("EncodeState is not deterministic")
	}
	got, err := DecodeState(data)
	if err != nil {
		t.Fatalf("DecodeState error = %v", err)
	}
	if *got != *st {
		// time.Time values carry monotonic/location details; compare fields.
		if got.Schema != st.Schema || got.SourceID != st.SourceID ||
			got.ConfigSHA256 != st.ConfigSHA256 || got.Revision != st.Revision ||
			!got.GeneratedAt.Equal(st.GeneratedAt) || !got.FetchedAt.Equal(st.FetchedAt) ||
			!got.VerifiedAt.Equal(st.VerifiedAt) ||
			got.VerifiedFingerprint != st.VerifiedFingerprint ||
			got.ManifestBlob != st.ManifestBlob || got.SignatureBlob != st.SignatureBlob ||
			got.ManifestSize != st.ManifestSize || got.SignatureSize != st.SignatureSize {
			t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", got, st)
		}
	}
	if got.GeneratedAt.Location() != time.UTC || got.FetchedAt.Location() != time.UTC || got.VerifiedAt.Location() != time.UTC {
		t.Fatalf("decoded times not UTC")
	}
	// Decoding different source IDs is rejected by ValidateState.
	if _, err := DecodeState(data); err != nil {
		t.Fatalf("DecodeState error = %v", err)
	}
	if err := ValidateState(got, "other"); err == nil {
		t.Fatalf("ValidateState accepted source id mismatch")
	}
}

func TestEncodeStateValidation(t *testing.T) {
	if _, err := EncodeState(nil); err == nil {
		t.Fatalf("EncodeState(nil) = nil error")
	}
	bad := validState("example")
	bad.Revision = 0
	if _, err := EncodeState(bad); err == nil {
		t.Fatalf("EncodeState(invalid) = nil error")
	}
}

func TestValidateStateFieldRules(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*State)
	}{
		{"nil", func(s *State) {}},
		{"schema", func(s *State) { s.Schema = "pscku.source.state.v2" }},
		{"source id uppercase", func(s *State) { s.SourceID = "Example" }},
		{"source id reserved", func(s *State) { s.SourceID = "official" }},
		{"config sha short", func(s *State) { s.ConfigSHA256 = strings.Repeat("a", 63) }},
		{"config sha uppercase", func(s *State) { s.ConfigSHA256 = strings.Repeat("A", 64) }},
		{"revision zero", func(s *State) { s.Revision = 0 }},
		{"revision negative", func(s *State) { s.Revision = -1 }},
		{"revision too large", func(s *State) { s.Revision = int64(1 << 53) }},
		{"generated zero", func(s *State) { s.GeneratedAt = time.Time{} }},
		{"generated nanos", func(s *State) { s.GeneratedAt = testStateTime1.Add(time.Nanosecond) }},
		{"fetched offset zone", func(s *State) {
			s.FetchedAt = time.Date(2026, 12, 20, 1, 2, 4, 0, time.FixedZone("X", 3600))
		}},
		{"verified year zero", func(s *State) { s.VerifiedAt = time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC) }},
		{"fingerprint lowercase", func(s *State) { s.VerifiedFingerprint = strings.Repeat("ab", 20) }},
		{"fingerprint short", func(s *State) { s.VerifiedFingerprint = strings.Repeat("AB", 19) }},
		{"manifest blob uppercase", func(s *State) { s.ManifestBlob = strings.Repeat("AB", 32) }},
		{"manifest blob short", func(s *State) { s.ManifestBlob = strings.Repeat("ab", 31) }},
		{"signature blob short", func(s *State) { s.SignatureBlob = strings.Repeat("cd", 31) }},
		{"manifest size zero", func(s *State) { s.ManifestSize = 0 }},
		{"manifest size negative", func(s *State) { s.ManifestSize = -5 }},
		{"signature size zero", func(s *State) { s.SignatureSize = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "nil" {
				if err := ValidateState(nil, "example"); err == nil {
					t.Fatalf("ValidateState(nil) = nil")
				}
				return
			}
			st := validState("example")
			tc.mod(st)
			err := ValidateState(st, "example")
			if err == nil {
				t.Fatalf("ValidateState() = nil, want error")
			}
			if CodeOf(err) != CodeStateCorrupt {
				t.Fatalf("CodeOf(err) = %q, want %q", CodeOf(err), CodeStateCorrupt)
			}
		})
	}
	st := validState("example")
	if err := ValidateState(st, "bad id"); err == nil {
		t.Fatalf("invalid expected source id accepted")
	}
	// 64-hex uppercase fingerprints are valid.
	st64 := validState("example")
	st64.VerifiedFingerprint = strings.Repeat("CD", 32)
	if err := ValidateState(st64, "example"); err != nil {
		t.Fatalf("64-hex fingerprint rejected: %v", err)
	}
	if err := ValidateState(st, "other"); err == nil {
		t.Fatalf("mismatched expected source accepted")
	}
}

func rawStateMap(t *testing.T, st *State) map[string]any {
	t.Helper()
	data, err := EncodeState(st)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func encodeAnyMap(t *testing.T, m map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDecodeStateRejectsInvalidDocuments(t *testing.T) {
	st := validState("example")
	valid, err := EncodeState(st)
	if err != nil {
		t.Fatal(err)
	}

	structured := []struct {
		name string
		mod  func(map[string]any)
	}{
		{"unknown key", func(m map[string]any) { m["extra"] = 1 }},
		{"missing schema", func(m map[string]any) { delete(m, "schema") }},
		{"missing blob", func(m map[string]any) { delete(m, "manifest_blob") }},
		{"null source id", func(m map[string]any) { m["source_id"] = nil }},
		{"null revision", func(m map[string]any) { m["revision"] = nil }},
		{"schema wrong", func(m map[string]any) { m["schema"] = "pscku.source.state.v2" }},
		{"source id reserved", func(m map[string]any) { m["source_id"] = "official" }},
		{"source id traversal", func(m map[string]any) { m["source_id"] = "../example" }},
		{"revision string", func(m map[string]any) { m["revision"] = "42" }},
		{"revision float", func(m map[string]any) { m["revision"] = json.Number("42.0") }},
		{"revision bool", func(m map[string]any) { m["revision"] = true }},
		{"revision zero", func(m map[string]any) { m["revision"] = json.Number("0") }},
		{"revision max plus one", func(m map[string]any) { m["revision"] = json.Number("9007199254740992") }},
		{"revision negative", func(m map[string]any) { m["revision"] = json.Number("-1") }},
		{"manifest size zero", func(m map[string]any) { m["manifest_size"] = json.Number("0") }},
		{"manifest size negative", func(m map[string]any) { m["manifest_size"] = json.Number("-5") }},
		{"manifest size float", func(m map[string]any) { m["manifest_size"] = 1234.5 }},
		{"manifest size string", func(m map[string]any) { m["manifest_size"] = "1234" }},
		{"signature size zero", func(m map[string]any) { m["signature_size"] = json.Number("0") }},
		{"config sha uppercase", func(m map[string]any) { m["config_sha256"] = strings.Repeat("A", 64) }},
		{"config sha short", func(m map[string]any) { m["config_sha256"] = strings.Repeat("a", 63) }},
		{"fingerprint lowercase", func(m map[string]any) { m["verified_fingerprint"] = strings.Repeat("ab", 20) }},
		{"fingerprint short", func(m map[string]any) { m["verified_fingerprint"] = strings.Repeat("A", 40)[:39] }},
		{"manifest blob uppercase", func(m map[string]any) { m["manifest_blob"] = strings.Repeat("A", 64) }},
		{"signature blob short", func(m map[string]any) { m["signature_blob"] = "abc" }},
		{"generated wrong zone", func(m map[string]any) { m["generated_at"] = "2026-12-20T01:02:03+00:00" }},
		{"generated fractional", func(m map[string]any) { m["generated_at"] = "2026-12-20T01:02:03.000Z" }},
		{"generated lowercase z", func(m map[string]any) { m["generated_at"] = "2026-12-20T01:02:03z" }},
		{"generated missing Z", func(m map[string]any) { m["generated_at"] = "2026-12-20T01:02:03" }},
		{"generated invalid date", func(m map[string]any) { m["generated_at"] = "2026-02-30T01:02:03Z" }},
		{"fetched zero year", func(m map[string]any) { m["fetched_at"] = "0000-01-01T00:00:00Z" }},
		{"verified number time", func(m map[string]any) { m["verified_at"] = 123 }},
		{"source id number", func(m map[string]any) { m["source_id"] = 7 }},
		{"schema array", func(m map[string]any) { m["schema"] = []any{} }},
	}
	for _, tc := range structured {
		t.Run(tc.name, func(t *testing.T) {
			m := rawStateMap(t, st)
			tc.mod(m)
			data := encodeAnyMap(t, m)
			if got, err := DecodeState(data); err == nil {
				t.Fatalf("DecodeState() = %+v, nil; want error (data=%s)", got, data)
			} else if CodeOf(err) != CodeStateCorrupt {
				t.Fatalf("CodeOf(err) = %q, want %q", CodeOf(err), CodeStateCorrupt)
			}
		})
	}

	rawCases := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"whitespace only", []byte("   ")},
		{"bom", append([]byte{0xEF, 0xBB, 0xBF}, valid...)},
		{"invalid utf8", append([]byte(`{"schema":"`), 0xff, '"', '}')},
		{"top array", []byte(`[]`)},
		{"top null", []byte(`null`)},
		{"duplicate key", bytes.Replace(valid, []byte(`"schema":"pscku.source.state.v1"`), []byte(`"schema":"pscku.source.state.v1","schema":"pscku.source.state.v1"`), 1)},
		{"trailing data", append(append([]byte(nil), valid...), []byte(`{}`)...)},
		{"trailing junk", append(append([]byte(nil), valid...), []byte(` x`)...)},
		{"oversized", bytes.Repeat([]byte(" "), MaxStateBytes+1)},
		{"floating literal", bytes.Replace(valid, []byte(`"revision":42`), []byte(`"revision":4.2e1`), 1)},
		{"exponent literal", bytes.Replace(valid, []byte(`"revision":42`), []byte(`"revision":42e0`), 1)},
	}
	for _, tc := range rawCases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := DecodeState(tc.data); err == nil {
				t.Fatalf("DecodeState() = %+v, nil; want error", got)
			}
		})
	}
	if got, err := DecodeState(append(append([]byte(nil), valid...), '\n')); err != nil {
		t.Fatalf("DecodeState(valid with trailing whitespace) error = %v", err)
	} else if got.SourceID != "example" {
		t.Fatalf("unexpected decoded state %+v", got)
	}
}

func TestLoadStateMissingDoesNotCreate(t *testing.T) {
	base := t.TempDir()
	statePath := filepath.Join(base, "sources", "example.json")
	st, found, err := LoadStateReadOnly(context.Background(), statePath, "example")
	if err != nil || found || st != nil {
		t.Fatalf("missing parent LoadStateReadOnly = (%+v, %v, %v), want (nil,false,nil)", st, found, err)
	}
	if _, statErr := os.Lstat(filepath.Join(base, "sources")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("missing parent was created: %v", statErr)
	}
	parent := filepath.Join(base, "sources")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	st, found, err = LoadStateReadOnly(context.Background(), statePath, "example")
	if err != nil || found || st != nil {
		t.Fatalf("missing file LoadStateReadOnly = (%+v, %v, %v), want (nil,false,nil)", st, found, err)
	}
}

func TestWriteAndLoadStateAtomic(t *testing.T) {
	base := t.TempDir()
	statePath := filepath.Join(base, "sources", "example.json")
	st := validState("example")
	if err := WriteStateAtomic(statePath, st); err != nil {
		t.Fatalf("WriteStateAtomic error = %v", err)
	}
	parentInfo, err := os.Lstat(filepath.Dir(statePath))
	if err != nil {
		t.Fatal(err)
	}
	if parentInfo.Mode().Perm() != 0o700 {
		t.Fatalf("parent mode = %04o, want 0700", parentInfo.Mode().Perm())
	}
	fileInfo, err := os.Lstat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !fileInfo.Mode().IsRegular() || fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode = %v, want regular 0600", fileInfo.Mode())
	}
	entries, err := os.ReadDir(filepath.Dir(statePath))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "example.json" {
		t.Fatalf("unexpected state dir entries: %v", entries)
	}

	got, found, err := LoadStateReadOnly(context.Background(), statePath, "example")
	if err != nil || !found || got == nil {
		t.Fatalf("LoadStateReadOnly = (%+v, %v, %v)", got, found, err)
	}
	if got.Revision != st.Revision || got.ManifestBlob != st.ManifestBlob ||
		got.VerifiedFingerprint != st.VerifiedFingerprint ||
		!got.FetchedAt.Equal(st.FetchedAt) || !got.VerifiedAt.Equal(st.VerifiedAt) {
		t.Fatalf("loaded state mismatch: %+v", got)
	}

	// Atomic replacement over an existing valid file.
	updated := validState("example")
	updated.Revision = 43
	updated.FetchedAt = testStateTime2.Add(time.Hour)
	updated.VerifiedAt = testStateTime3.Add(time.Hour)
	if err := WriteStateAtomic(statePath, updated); err != nil {
		t.Fatalf("WriteStateAtomic(replace) error = %v", err)
	}
	got, found, err = LoadStateReadOnly(context.Background(), statePath, "example")
	if err != nil || !found || got.Revision != 43 || !got.FetchedAt.Equal(updated.FetchedAt) {
		t.Fatalf("replaced state mismatch: %+v, found=%v, err=%v", got, found, err)
	}

	// Invalid state is rejected before creating any parent or file.
	freshPath := filepath.Join(base, "fresh", "example.json")
	bad := validState("example")
	bad.Revision = 0
	if err := WriteStateAtomic(freshPath, bad); err == nil {
		t.Fatalf("WriteStateAtomic(invalid) = nil error")
	}
	if _, statErr := os.Lstat(filepath.Join(base, "fresh")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("invalid write created parent directory: %v", statErr)
	}
	if _, _, err := LoadStateReadOnly(context.Background(), statePath, "other"); err == nil {
		t.Fatalf("LoadStateReadOnly accepted source id mismatch")
	}
}

func TestStateRejectsCorruptAndInsecureFiles(t *testing.T) {
	base := t.TempDir()
	newPrivateDir := func(name string) string {
		dir := filepath.Join(base, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	writeFile := func(path string, data []byte, mode os.FileMode) {
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	validBytes, err := EncodeState(validState("example"))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("corrupt json", func(t *testing.T) {
		dir := newPrivateDir("corrupt")
		path := filepath.Join(dir, "example.json")
		writeFile(path, []byte("{bad"), 0o600)
		_, _, err := LoadStateReadOnly(context.Background(), path, "example")
		if err == nil || CodeOf(err) != CodeStateCorrupt {
			t.Fatalf("err = %v, want state.corrupt", err)
		}
		got, _ := os.ReadFile(path)
		if string(got) != "{bad" {
			t.Fatalf("corrupt state was rewritten: %q", got)
		}
	})

	t.Run("symlink state", func(t *testing.T) {
		dir := newPrivateDir("symlink")
		target := filepath.Join(dir, "target.json")
		writeFile(target, validBytes, 0o600)
		path := filepath.Join(dir, "example.json")
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadStateReadOnly(context.Background(), path, "example"); err == nil || CodeOf(err) != CodeStateCorrupt {
			t.Fatalf("Load symlink err = %v, want state.corrupt", err)
		}
		if err := WriteStateAtomic(path, validState("example")); err == nil || CodeOf(err) != CodeStateCorrupt {
			t.Fatalf("Write symlink err = %v, want state.corrupt", err)
		}
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("symlink was replaced: %v, %v", info, err)
		}
	})

	t.Run("directory state", func(t *testing.T) {
		dir := newPrivateDir("dirstate")
		path := filepath.Join(dir, "example.json")
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadStateReadOnly(context.Background(), path, "example"); err == nil || CodeOf(err) != CodeStateCorrupt {
			t.Fatalf("Load dir err = %v, want state.corrupt", err)
		}
		if err := WriteStateAtomic(path, validState("example")); err == nil || CodeOf(err) != CodeStateCorrupt {
			t.Fatalf("Write dir err = %v, want state.corrupt", err)
		}
		if info, err := os.Lstat(path); err != nil || !info.IsDir() {
			t.Fatalf("state directory was replaced: %v, %v", info, err)
		}
	})

	t.Run("wrong file mode", func(t *testing.T) {
		dir := newPrivateDir("mode")
		path := filepath.Join(dir, "example.json")
		writeFile(path, validBytes, 0o644)
		if _, _, err := LoadStateReadOnly(context.Background(), path, "example"); err == nil || CodeOf(err) != CodeStateCorrupt {
			t.Fatalf("Load mode err = %v, want state.corrupt", err)
		}
		if err := WriteStateAtomic(path, validState("example")); err == nil || CodeOf(err) != CodeStateCorrupt {
			t.Fatalf("Write insecure existing file err = %v, want state.corrupt", err)
		}
		got, _ := os.ReadFile(path)
		if !bytes.Equal(got, validBytes) {
			t.Fatalf("insecure existing state was rewritten")
		}
	})

	t.Run("multiply linked", func(t *testing.T) {
		dir := newPrivateDir("hardlink")
		path := filepath.Join(dir, "example.json")
		other := filepath.Join(dir, "other.json")
		writeFile(path, validBytes, 0o600)
		if err := os.Link(path, other); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadStateReadOnly(context.Background(), path, "example"); err == nil || CodeOf(err) != CodeStateCorrupt {
			t.Fatalf("Load hardlink err = %v, want state.corrupt", err)
		}
		if err := WriteStateAtomic(path, validState("example")); err == nil || CodeOf(err) != CodeStateCorrupt {
			t.Fatalf("Write hardlink err = %v, want state.corrupt", err)
		}
	})

	t.Run("oversized file", func(t *testing.T) {
		dir := newPrivateDir("oversize")
		path := filepath.Join(dir, "example.json")
		huge := append(append([]byte(nil), validBytes...), bytes.Repeat([]byte(" "), MaxStateBytes)...)
		writeFile(path, huge, 0o600)
		if _, _, err := LoadStateReadOnly(context.Background(), path, "example"); err == nil || CodeOf(err) != CodeStateCorrupt {
			t.Fatalf("Load oversized err = %v, want state.corrupt", err)
		}
	})

	t.Run("insecure parent mode", func(t *testing.T) {
		dir := newPrivateDir("parentmode")
		path := filepath.Join(dir, "example.json")
		writeFile(path, validBytes, 0o600)
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadStateReadOnly(context.Background(), path, "example"); err == nil || CodeOf(err) != CodeStateCorrupt {
			t.Fatalf("Load parent mode err = %v, want state.corrupt", err)
		}
		if err := WriteStateAtomic(path, validState("example")); err == nil || CodeOf(err) != CodeStateCorrupt {
			t.Fatalf("Write parent mode err = %v, want state.corrupt", err)
		}
	})

	t.Run("symlinked parent", func(t *testing.T) {
		realDir := newPrivateDir("realparent")
		path := filepath.Join(realDir, "example.json")
		writeFile(path, validBytes, 0o600)
		linkDir := filepath.Join(base, "linkparent")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(linkDir, "example.json")
		if _, _, err := LoadStateReadOnly(context.Background(), linkPath, "example"); err == nil || CodeOf(err) != CodeStateCorrupt {
			t.Fatalf("Load symlink parent err = %v, want state.corrupt", err)
		}
		if err := WriteStateAtomic(linkPath, validState("example")); err == nil || CodeOf(err) != CodeStateCorrupt {
			t.Fatalf("Write symlink parent err = %v, want state.corrupt", err)
		}
	})

	t.Run("canceled context", func(t *testing.T) {
		dir := newPrivateDir("cancel")
		path := filepath.Join(dir, "example.json")
		writeFile(path, validBytes, 0o600)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, _, err := LoadStateReadOnly(ctx, path, "example")
		if err == nil || CodeOf(err) != CodeCancelled || !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled Load err = %v", err)
		}
	})
}
