package aurreview

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testCommit40 = "0123456789abcdef0123456789abcdef01234567"
	testCommit64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testSHA1     = "a1b2c3d4e5f60718a1b2c3d4e5f60718a1b2c3d4e5f60718a1b2c3d4e5f60718"
	testSHA2     = "2222222222222222222222222222222222222222222222222222222222222222"
	testSHA3     = "3333333333333333333333333333333333333333333333333333333333333333"
	testTime     = "2026-12-20T12:34:56Z"
)

func sampleFiles() []File {
	return []File{
		{Path: "PKGBUILD", Mode: ModeRegular, SHA256: testSHA1},
		{Path: "scripts/build.sh", Mode: ModeExecutable, SHA256: testSHA2},
	}
}

func sampleApproval(pkgbase, commit string, files []File) *Approval {
	return &Approval{
		Schema:    SchemaApprovalV1,
		Pkgbase:   pkgbase,
		Commit:    commit,
		Files:     files,
		CreatedAt: testTime,
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}

func sampleMap() map[string]any {
	return map[string]any{
		"schema":     SchemaApprovalV1,
		"pkgbase":    "example",
		"commit":     testCommit40,
		"files":      []any{map[string]any{"path": "PKGBUILD", "mode": ModeRegular, "sha256": testSHA1}},
		"created_at": testTime,
	}
}

func marshalSampleMap(t *testing.T, m map[string]any) []byte {
	t.Helper()
	return mustJSON(t, m)
}

func TestValidateCommit(t *testing.T) {
	for _, c := range []string{testCommit40, testCommit64} {
		if err := ValidateCommit(c); err != nil {
			t.Errorf("ValidateCommit(%q) = %v, want nil", c, err)
		}
	}
	invalid := []string{
		"",
		"abc1234",
		testCommit40[:39],
		testCommit40 + "0",
		strings.ToUpper(testCommit40),
		"g" + testCommit40[1:],
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		"main",
		"HEAD",
		testCommit40 + "\n",
	}
	for _, c := range invalid {
		if err := ValidateCommit(c); !errors.Is(err, ErrInvalidApproval) {
			t.Errorf("ValidateCommit(%q) = %v, want ErrInvalidApproval", c, err)
		}
	}
}

func TestValidatePath(t *testing.T) {
	valid := []string{
		"PKGBUILD",
		".SRCINFO",
		"scripts/build.sh",
		"a/b/c-d_e+f.g@h",
		"spaces in name.txt",
		"unicode-é.txt",
		strings.Repeat("a", maxComponentBytes),
	}
	for _, p := range valid {
		if err := ValidatePath(p); err != nil {
			t.Errorf("ValidatePath(%q) = %v, want nil", p, err)
		}
	}

	deep := strings.Repeat("a/", MaxPathDepth) + "b"
	invalid := []string{
		"",
		"/etc/passwd",
		"../x",
		"a/../b",
		"./a",
		"a/./b",
		"a//b",
		"a/",
		"a\\b",
		"\\a",
		"C:foo",
		"c:/foo",
		"a\x00b",
		"a\nb",
		"a\rb",
		"a\tb",
		"a\x7fb",
		"a\u0085b",
		string([]byte{'a', 0xff, 'b'}),
		strings.Repeat("a", maxComponentBytes+1),
		strings.Repeat("a", MaxPathBytes+1),
		deep,
	}
	for _, p := range invalid {
		err := ValidatePath(p)
		if err == nil {
			t.Errorf("ValidatePath(%q) = nil, want error", p)
			continue
		}
		if !errors.Is(err, ErrInvalidPath) {
			t.Errorf("ValidatePath(%q) = %v, want ErrInvalidPath", p, err)
		}
	}
}

func TestValidateFile(t *testing.T) {
	valid := []File{
		{Path: "PKGBUILD", Mode: ModeRegular, SHA256: testSHA1},
		{Path: "run.sh", Mode: ModeExecutable, SHA256: testSHA2},
	}
	for _, f := range valid {
		if err := ValidateFile(f); err != nil {
			t.Errorf("ValidateFile(%+v) = %v, want nil", f, err)
		}
	}

	cases := []struct {
		name string
		file File
		want error
	}{
		{"empty path", File{Path: "", Mode: ModeRegular, SHA256: testSHA1}, ErrInvalidPath},
		{"traversal path", File{Path: "../PKGBUILD", Mode: ModeRegular, SHA256: testSHA1}, ErrInvalidPath},
		{"control path", File{Path: "PKG\nBUILD", Mode: ModeRegular, SHA256: testSHA1}, ErrInvalidPath},
		{"empty mode", File{Path: "PKGBUILD", Mode: "", SHA256: testSHA1}, ErrInvalidFile},
		{"legacy mode", File{Path: "PKGBUILD", Mode: "100664", SHA256: testSHA1}, ErrInvalidFile},
		{"octal mode", File{Path: "PKGBUILD", Mode: "0644", SHA256: testSHA1}, ErrInvalidFile},
		{"long mode", File{Path: "PKGBUILD", Mode: "1006444", SHA256: testSHA1}, ErrInvalidFile},
		{"short sha", File{Path: "PKGBUILD", Mode: ModeRegular, SHA256: testSHA1[:63]}, ErrInvalidFile},
		{"long sha", File{Path: "PKGBUILD", Mode: ModeRegular, SHA256: testSHA1 + "0"}, ErrInvalidFile},
		{"uppercase sha", File{Path: "PKGBUILD", Mode: ModeRegular, SHA256: strings.ToUpper(testSHA1)}, ErrInvalidFile},
		{"nonhex sha", File{Path: "PKGBUILD", Mode: ModeRegular, SHA256: "g" + testSHA1[1:]}, ErrInvalidFile},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateFile(tc.file)
			if err == nil {
				t.Fatal("ValidateFile() = nil, want error")
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("ValidateFile() = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestValidateApproval(t *testing.T) {
	if err := ValidateApproval(sampleApproval("example", testCommit40, sampleFiles())); err != nil {
		t.Fatalf("valid approval rejected: %v", err)
	}
	if err := ValidateApproval(sampleApproval("example", testCommit64, sampleFiles())); err != nil {
		t.Fatalf("valid sha256-commit approval rejected: %v", err)
	}
	for _, ts := range []string{"2026-12-20T12:34:56Z", "2026-12-20T12:34:56.123456789Z", "2026-12-20T12:34:56+00:00"} {
		a := sampleApproval("example", testCommit40, sampleFiles())
		a.CreatedAt = ts
		if err := ValidateApproval(a); err != nil {
			t.Errorf("created_at %q rejected: %v", ts, err)
		}
	}

	if err := ValidateApproval(nil); !errors.Is(err, ErrInvalidApproval) {
		t.Fatalf("nil approval error = %v, want ErrInvalidApproval", err)
	}

	tests := []struct {
		name   string
		mutate func(*Approval)
	}{
		{"wrong schema", func(a *Approval) { a.Schema = "pscku.aur.approval.v2" }},
		{"empty schema", func(a *Approval) { a.Schema = "" }},
		{"empty pkgbase", func(a *Approval) { a.Pkgbase = "" }},
		{"bad pkgbase path", func(a *Approval) { a.Pkgbase = "../evil" }},
		{"bad pkgbase leading dot", func(a *Approval) { a.Pkgbase = ".hidden" }},
		{"short commit", func(a *Approval) { a.Commit = "abc1234" }},
		{"uppercase commit", func(a *Approval) { a.Commit = strings.ToUpper(testCommit40) }},
		{"branch commit", func(a *Approval) { a.Commit = "main" }},
		{"missing created_at", func(a *Approval) { a.CreatedAt = "" }},
		{"invalid created_at", func(a *Approval) { a.CreatedAt = "yesterday" }},
		{"non-UTC created_at", func(a *Approval) { a.CreatedAt = "2026-12-20T12:34:56+02:00" }},
		{"zero created_at", func(a *Approval) { a.CreatedAt = "0001-01-01T00:00:00Z" }},
		{"empty files", func(a *Approval) { a.Files = nil }},
		{"duplicate path", func(a *Approval) {
			a.Files = []File{
				{Path: "PKGBUILD", Mode: ModeRegular, SHA256: testSHA1},
				{Path: "PKGBUILD", Mode: ModeRegular, SHA256: testSHA2},
			}
		}},
		{"unsorted files", func(a *Approval) {
			a.Files = []File{
				{Path: "z", Mode: ModeRegular, SHA256: testSHA1},
				{Path: "a", Mode: ModeRegular, SHA256: testSHA2},
			}
		}},
		{"bad file mode", func(a *Approval) { a.Files[1].Mode = "100600" }},
		{"bad file sha", func(a *Approval) { a.Files[0].SHA256 = "abc" }},
		{"bad file path", func(a *Approval) { a.Files[0].Path = "/PKGBUILD" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := sampleApproval("example", testCommit40, sampleFiles())
			tc.mutate(a)
			err := ValidateApproval(a)
			if err == nil {
				t.Fatal("ValidateApproval() = nil, want error")
			}
			if !errors.Is(err, ErrInvalidApproval) {
				t.Fatalf("ValidateApproval() = %v, want ErrInvalidApproval", err)
			}
		})
	}
}

func TestValidateFiles(t *testing.T) {
	if err := ValidateFiles(nil); err != nil {
		t.Errorf("empty file list rejected: %v", err)
	}
	if err := ValidateFiles(sampleFiles()); err != nil {
		t.Fatalf("valid files rejected: %v", err)
	}
	if err := ValidateFiles([]File{sampleFiles()[1], sampleFiles()[0]}); !errors.Is(err, ErrInvalidApproval) {
		t.Errorf("unsorted files error = %v, want ErrInvalidApproval", err)
	}
	dup := []File{sampleFiles()[0], sampleFiles()[0]}
	if err := ValidateFiles(dup); !errors.Is(err, ErrInvalidApproval) {
		t.Errorf("duplicate files error = %v, want ErrInvalidApproval", err)
	}
}

func TestParseApprovalStrict(t *testing.T) {
	a := sampleApproval("example", testCommit40, sampleFiles())
	data, err := MarshalApproval(a)
	if err != nil {
		t.Fatalf("MarshalApproval: %v", err)
	}
	if !bytes.HasSuffix(data, []byte("\n")) {
		t.Fatal("MarshalApproval output must end with newline")
	}
	parsed, err := ParseApproval(data)
	if err != nil {
		t.Fatalf("ParseApproval(roundtrip): %v", err)
	}
	if parsed.Schema != a.Schema || parsed.Pkgbase != a.Pkgbase || parsed.Commit != a.Commit || parsed.CreatedAt != a.CreatedAt {
		t.Fatalf("roundtrip mismatch: %+v", parsed)
	}
	if len(parsed.Files) != len(a.Files) || parsed.Files[0] != a.Files[0] || parsed.Files[1] != a.Files[1] {
		t.Fatalf("roundtrip files mismatch: %+v", parsed.Files)
	}

	if _, err := MarshalApproval(nil); !errors.Is(err, ErrInvalidApproval) {
		t.Errorf("MarshalApproval(nil) = %v, want ErrInvalidApproval", err)
	}

	valid := marshalSampleMap(t, sampleMap())
	if _, err := ParseApproval(valid); err != nil {
		t.Fatalf("ParseApproval(valid map) = %v", err)
	}

	tests := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"unknown top-level field", marshalSampleMap(t, func() map[string]any {
			m := sampleMap()
			m["extra"] = true
			return m
		}())},
		{"unknown file field", marshalSampleMap(t, func() map[string]any {
			m := sampleMap()
			m["files"] = []any{map[string]any{
				"path": "PKGBUILD", "mode": ModeRegular, "sha256": testSHA1, "extra": 1,
			}}
			return m
		}())},
		{"missing schema", marshalSampleMap(t, func() map[string]any {
			m := sampleMap()
			delete(m, "schema")
			return m
		}())},
		{"missing created_at", marshalSampleMap(t, func() map[string]any {
			m := sampleMap()
			delete(m, "created_at")
			return m
		}())},
		{"missing files", marshalSampleMap(t, func() map[string]any {
			m := sampleMap()
			delete(m, "files")
			return m
		}())},
		{"null created_at", []byte(fmt.Sprintf(
			`{"schema":%q,"pkgbase":"example","commit":%q,"files":[{"path":"PKGBUILD","mode":%q,"sha256":%q}],"created_at":null}`,
			SchemaApprovalV1, testCommit40, ModeRegular, testSHA1))},
		{"null files", []byte(fmt.Sprintf(
			`{"schema":%q,"pkgbase":"example","commit":%q,"files":null,"created_at":%q}`,
			SchemaApprovalV1, testCommit40, testTime))},
		{"duplicate top-level key", []byte(fmt.Sprintf(
			`{"schema":%q,"schema":%q,"pkgbase":"example","commit":%q,"files":[{"path":"PKGBUILD","mode":%q,"sha256":%q}],"created_at":%q}`,
			SchemaApprovalV1, SchemaApprovalV1, testCommit40, ModeRegular, testSHA1, testTime))},
		{"duplicate nested key", []byte(fmt.Sprintf(
			`{"schema":%q,"pkgbase":"example","commit":%q,"files":[{"path":"PKGBUILD","path":"PKGBUILD","mode":%q,"sha256":%q}],"created_at":%q}`,
			SchemaApprovalV1, testCommit40, ModeRegular, testSHA1, testTime))},
		{"trailing data", append(append([]byte{}, valid...), []byte(` {}`)...)},
		{"trailing garbage", append(append([]byte{}, valid...), []byte(`x`)...)},
		{"bom", append([]byte{0xEF, 0xBB, 0xBF}, valid...)},
		{"invalid utf8", []byte{0xff, '{', '}'}},
		{"wrong type", []byte(`[]`)},
		{"deep nesting", bytes.Repeat([]byte("["), maxJSONDepth+2)},
		{"oversized", bytes.Repeat([]byte(" "), MaxApprovalBytes+1)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseApproval(tc.data)
			if err == nil {
				t.Fatal("ParseApproval() = nil, want error")
			}
			if !errors.Is(err, ErrInvalidApproval) {
				t.Fatalf("ParseApproval() = %v, want ErrInvalidApproval", err)
			}
		})
	}
}

func TestApprovalKey(t *testing.T) {
	key := ApprovalKey("example", testCommit40)
	sum := sha256.Sum256([]byte("example\x00" + testCommit40))
	want := hex.EncodeToString(sum[:])
	if key != want {
		t.Fatalf("ApprovalKey = %q, want %q", key, want)
	}
	if len(key) != 64 || strings.ToLower(key) != key {
		t.Fatalf("ApprovalKey = %q, want 64 lowercase hex", key)
	}
	if ApprovalKey("other", testCommit40) == key {
		t.Fatal("ApprovalKey must bind pkgbase")
	}
	if ApprovalKey("example", testCommit64) == key {
		t.Fatal("ApprovalKey must bind commit")
	}
}

func expectedFilesDigest(t *testing.T, files []File) string {
	t.Helper()
	h := sha256.New()
	for _, f := range files {
		fmt.Fprintf(h, "%s\x00%s\x00%s\n", f.Path, f.Mode, f.SHA256)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestDigestFilesDeterministic(t *testing.T) {
	files := sampleFiles()
	digest, err := DigestFiles(files)
	if err != nil {
		t.Fatalf("DigestFiles: %v", err)
	}
	if want := expectedFilesDigest(t, files); digest != want {
		t.Fatalf("DigestFiles = %q, want %q", digest, want)
	}

	// Input order must not affect the digest.
	reversed := []File{files[1], files[0]}
	revDigest, err := DigestFiles(reversed)
	if err != nil {
		t.Fatalf("DigestFiles(reversed): %v", err)
	}
	if revDigest != digest {
		t.Fatalf("DigestFiles order-dependent: %q != %q", revDigest, digest)
	}

	// Every semantic change must alter the digest.
	variants := map[string][]File{
		"path": {
			{Path: "PKGBUILD2", Mode: ModeRegular, SHA256: testSHA1},
			files[1],
		},
		"mode": {
			{Path: "PKGBUILD", Mode: ModeExecutable, SHA256: testSHA1},
			files[1],
		},
		"sha256": {
			{Path: "PKGBUILD", Mode: ModeRegular, SHA256: testSHA3},
			files[1],
		},
		"added":   append(append([]File{}, files...), File{Path: "extra", Mode: ModeRegular, SHA256: testSHA3}),
		"deleted": files[:1],
	}
	for name, variant := range variants {
		got, err := DigestFiles(variant)
		if err != nil {
			t.Errorf("DigestFiles(%s): %v", name, err)
			continue
		}
		if got == digest {
			t.Errorf("DigestFiles(%s) did not change digest", name)
		}
	}

	if _, err := DigestFiles([]File{files[0], files[0]}); !errors.Is(err, ErrInvalidApproval) {
		t.Errorf("DigestFiles(duplicate) = %v, want ErrInvalidApproval", err)
	}
	bad := []File{{Path: "../x", Mode: ModeRegular, SHA256: testSHA1}}
	if _, err := DigestFiles(bad); !errors.Is(err, ErrInvalidPath) {
		t.Errorf("DigestFiles(bad path) = %v, want ErrInvalidPath", err)
	}

	a := sampleApproval("example", testCommit40, files)
	ad, err := a.FilesDigest()
	if err != nil {
		t.Fatalf("FilesDigest: %v", err)
	}
	if ad != digest {
		t.Fatalf("FilesDigest = %q, want %q", ad, digest)
	}
	if _, err := (&Approval{}).FilesDigest(); !errors.Is(err, ErrInvalidApproval) {
		t.Errorf("invalid FilesDigest = %v, want ErrInvalidApproval", err)
	}
}

func TestNewApproval(t *testing.T) {
	input := []File{sampleFiles()[1], sampleFiles()[0]}
	origFirst := input[0]
	loc := time.FixedZone("UTC+2", 2*60*60)
	created := time.Date(2026, 12, 20, 14, 34, 56, 0, loc)
	a, err := NewApproval("example", testCommit40, input, created)
	if err != nil {
		t.Fatalf("NewApproval: %v", err)
	}
	if a.Schema != SchemaApprovalV1 {
		t.Fatalf("schema = %q", a.Schema)
	}
	if a.CreatedAt != "2026-12-20T12:34:56Z" {
		t.Fatalf("created_at = %q, want UTC Z", a.CreatedAt)
	}
	if len(a.Files) != 2 || a.Files[0].Path != "PKGBUILD" || a.Files[1].Path != "scripts/build.sh" {
		t.Fatalf("files not sorted: %+v", a.Files)
	}
	if input[0] != origFirst {
		t.Fatal("NewApproval mutated input slice")
	}
	if _, err := NewApproval("example", testCommit40, input, time.Time{}); !errors.Is(err, ErrInvalidApproval) {
		t.Errorf("zero time = %v, want ErrInvalidApproval", err)
	}
	dup := []File{sampleFiles()[0], sampleFiles()[0]}
	if _, err := NewApproval("example", testCommit40, dup, created); !errors.Is(err, ErrInvalidApproval) {
		t.Errorf("duplicate files = %v, want ErrInvalidApproval", err)
	}
	if _, err := NewApproval("example", testCommit40, nil, created); !errors.Is(err, ErrInvalidApproval) {
		t.Errorf("empty files = %v, want ErrInvalidApproval", err)
	}
	if _, err := NewApproval(".bad", testCommit40, sampleFiles(), created); !errors.Is(err, ErrInvalidApproval) {
		t.Errorf("bad pkgbase = %v, want ErrInvalidApproval", err)
	}
}

func TestCompareFiles(t *testing.T) {
	base := sampleFiles()

	unchanged, err := CompareFiles(base, []File{base[1], base[0]})
	if err != nil {
		t.Fatalf("CompareFiles(unchanged): %v", err)
	}
	if !unchanged.Unchanged() || unchanged.Invalidated() || len(unchanged.Changes) != 0 {
		t.Fatalf("unchanged comparison = %+v", unchanged)
	}

	// Added file.
	addedCurrent := append(append([]File{}, base...), File{Path: "PKGBUILD.patch", Mode: ModeRegular, SHA256: testSHA3})
	added, err := CompareFiles(base, addedCurrent)
	if err != nil {
		t.Fatalf("CompareFiles(added): %v", err)
	}
	if !added.Invalidated() || len(added.Changes) != 1 {
		t.Fatalf("added comparison = %+v", added)
	}
	if c := added.Changes[0]; c.Kind != ChangeAdded || c.Path != "PKGBUILD.patch" || c.Prior != nil || c.Current == nil || c.Current.SHA256 != testSHA3 {
		t.Fatalf("added change = %+v", c)
	}

	// Deleted file.
	deleted, err := CompareFiles(base, base[:1])
	if err != nil {
		t.Fatalf("CompareFiles(deleted): %v", err)
	}
	if len(deleted.Changes) != 1 {
		t.Fatalf("deleted comparison = %+v", deleted)
	}
	if c := deleted.Changes[0]; c.Kind != ChangeDeleted || c.Path != "scripts/build.sh" || c.Prior == nil || c.Current != nil {
		t.Fatalf("deleted change = %+v", c)
	}

	// Modified content.
	modifiedCurrent := []File{base[0], {Path: base[1].Path, Mode: base[1].Mode, SHA256: testSHA3}}
	modified, err := CompareFiles(base, modifiedCurrent)
	if err != nil {
		t.Fatalf("CompareFiles(modified): %v", err)
	}
	if len(modified.Changes) != 1 || modified.Changes[0].Kind != ChangeModified || modified.Changes[0].Path != base[1].Path {
		t.Fatalf("modified comparison = %+v", modified)
	}

	// Mode change only.
	modeCurrent := []File{base[0], {Path: base[1].Path, Mode: ModeRegular, SHA256: base[1].SHA256}}
	modeChanged, err := CompareFiles(base, modeCurrent)
	if err != nil {
		t.Fatalf("CompareFiles(mode): %v", err)
	}
	if len(modeChanged.Changes) != 1 || modeChanged.Changes[0].Kind != ChangeModeChanged || modeChanged.Changes[0].Path != base[1].Path {
		t.Fatalf("mode comparison = %+v", modeChanged)
	}

	// Content and mode change both reported deterministically.
	bothCurrent := []File{base[0], {Path: base[1].Path, Mode: ModeRegular, SHA256: testSHA3}}
	both, err := CompareFiles(base, bothCurrent)
	if err != nil {
		t.Fatalf("CompareFiles(both): %v", err)
	}
	if len(both.Changes) != 2 || both.Changes[0].Kind != ChangeModified || both.Changes[1].Kind != ChangeModeChanged {
		t.Fatalf("both comparison = %+v", both)
	}

	// Rename is reported as deletion plus addition in path order.
	renamedCurrent := []File{base[0], {Path: "scripts/new.sh", Mode: base[1].Mode, SHA256: base[1].SHA256}}
	renamed, err := CompareFiles(base, renamedCurrent)
	if err != nil {
		t.Fatalf("CompareFiles(rename): %v", err)
	}
	if len(renamed.Changes) != 2 ||
		renamed.Changes[0].Kind != ChangeDeleted || renamed.Changes[0].Path != "scripts/build.sh" ||
		renamed.Changes[1].Kind != ChangeAdded || renamed.Changes[1].Path != "scripts/new.sh" {
		t.Fatalf("rename comparison = %+v", renamed.Changes)
	}

	// Multiple changes sorted deterministically by path.
	multi, err := CompareFiles(base, []File{
		{Path: "zzz-added", Mode: ModeRegular, SHA256: testSHA3},
		{Path: "PKGBUILD", Mode: ModeRegular, SHA256: testSHA3},
	})
	if err != nil {
		t.Fatalf("CompareFiles(multi): %v", err)
	}
	if len(multi.Changes) != 3 {
		t.Fatalf("multi changes = %+v", multi.Changes)
	}
	wantPaths := []string{"PKGBUILD", "scripts/build.sh", "zzz-added"}
	wantKinds := []ChangeKind{ChangeModified, ChangeDeleted, ChangeAdded}
	for i := range wantPaths {
		if multi.Changes[i].Path != wantPaths[i] || multi.Changes[i].Kind != wantKinds[i] {
			t.Fatalf("multi change[%d] = %+v, want %s %s", i, multi.Changes[i], wantKinds[i], wantPaths[i])
		}
	}

	// Validation failures.
	dup := []File{base[0], base[0]}
	if _, err := CompareFiles(dup, base); !errors.Is(err, ErrInvalidApproval) {
		t.Errorf("CompareFiles(duplicate prior) = %v, want ErrInvalidApproval", err)
	}
	if _, err := CompareFiles(base, dup); !errors.Is(err, ErrInvalidApproval) {
		t.Errorf("CompareFiles(duplicate current) = %v, want ErrInvalidApproval", err)
	}
	if _, err := CompareFiles(base, []File{{Path: base[0].Path, Mode: "100600", SHA256: testSHA1}}); !errors.Is(err, ErrInvalidFile) {
		t.Errorf("CompareFiles(invalid current) = %v, want ErrInvalidFile", err)
	}

	// CompareApproval.
	approval := sampleApproval("example", testCommit40, base)
	match, err := CompareApproval(approval, base)
	if err != nil || !match.Unchanged() {
		t.Fatalf("CompareApproval(match) = %+v, %v", match, err)
	}
	diff, err := CompareApproval(approval, modifiedCurrent)
	if err != nil || !diff.Invalidated() || len(diff.Changes) != 1 {
		t.Fatalf("CompareApproval(diff) = %+v, %v", diff, err)
	}
	if _, err := CompareApproval(nil, base); !errors.Is(err, ErrInvalidApproval) {
		t.Errorf("CompareApproval(nil) = %v, want ErrInvalidApproval", err)
	}
	if _, err := CompareApproval(sampleApproval("example", "bad", base), base); !errors.Is(err, ErrInvalidApproval) {
		t.Errorf("CompareApproval(invalid approval) = %v, want ErrInvalidApproval", err)
	}
}

func TestEvaluateReview(t *testing.T) {
	base := sampleFiles()
	approval := sampleApproval("example", testCommit40, base)

	// Matching approval passes.
	if err := EvaluateReview("example", testCommit40, base, approval, false); err != nil {
		t.Fatalf("EvaluateReview(match) = %v, want nil", err)
	}
	if err := EvaluateReview("example", testCommit40, []File{base[1], base[0]}, approval, true); err != nil {
		t.Fatalf("EvaluateReview(match unordered current) = %v, want nil", err)
	}
	if err := RequireApproval("example", testCommit40, base, approval, false); err != nil {
		t.Fatalf("RequireApproval(match) = %v, want nil", err)
	}

	checkReviewError := func(t *testing.T, err error, code ReviewCode, diag DiagnosticCode, exit int, sentinel error, otherSentinel error) *ReviewError {
		t.Helper()
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		var reviewErr *ReviewError
		if !errors.As(err, &reviewErr) {
			t.Fatalf("error %T %v is not *ReviewError", err, err)
		}
		if reviewErr.Code != code {
			t.Errorf("Code = %q, want %q", reviewErr.Code, code)
		}
		if reviewErr.Diagnostic != diag {
			t.Errorf("Diagnostic = %q, want %q", reviewErr.Diagnostic, diag)
		}
		if reviewErr.ExitCode != exit {
			t.Errorf("ExitCode = %d, want %d", reviewErr.ExitCode, exit)
		}
		if !errors.Is(err, sentinel) {
			t.Errorf("errors.Is(%v, %v) = false, want true", err, sentinel)
		}
		if otherSentinel != nil && errors.Is(err, otherSentinel) {
			t.Errorf("errors.Is(%v, %v) = true, want false", err, otherSentinel)
		}
		if reviewErr.Reason == "" {
			t.Error("Reason is empty")
		}
		if reviewErr.Error() == "" {
			t.Error("Error() is empty")
		}
		return reviewErr
	}

	t.Run("missing required approval", func(t *testing.T) {
		err := EvaluateReview("example", testCommit40, base, nil, false)
		checkReviewError(t, err, CodeReviewRequired, DiagnosticReviewRequired, 5, ErrReviewRequired, ErrInvalidApproval)
		var reviewErr *ReviewError
		errors.As(err, &reviewErr)
		if reviewErr.Pkgbase != "example" || reviewErr.Commit != testCommit40 {
			t.Errorf("identity = %q %q", reviewErr.Pkgbase, reviewErr.Commit)
		}
	})

	t.Run("explicitly queried missing approval", func(t *testing.T) {
		err := EvaluateReview("example", testCommit40, base, nil, true)
		checkReviewError(t, err, CodeReviewNotFound, DiagnosticReviewNotFound, 4, ErrReviewNotFound, ErrReviewRequired)
	})

	t.Run("invalid approval record", func(t *testing.T) {
		bad := sampleApproval("example", testCommit40, base)
		bad.Schema = "wrong"
		err := EvaluateReview("example", testCommit40, base, bad, false)
		checkReviewError(t, err, CodeVerificationFailed, DiagnosticInvalidApproval, 5, ErrInvalidApproval, ErrReviewRequired)
	})

	t.Run("pkgbase mismatch", func(t *testing.T) {
		other := sampleApproval("other", testCommit40, base)
		err := EvaluateReview("example", testCommit40, base, other, false)
		checkReviewError(t, err, CodeVerificationFailed, DiagnosticInvalidApproval, 5, ErrInvalidApproval, ErrReviewRequired)
	})

	t.Run("commit mismatch", func(t *testing.T) {
		other := sampleApproval("example", testCommit64, base)
		err := EvaluateReview("example", testCommit40, base, other, false)
		checkReviewError(t, err, CodeVerificationFailed, DiagnosticInvalidApproval, 5, ErrInvalidApproval, ErrReviewRequired)
	})

	fileChangeCases := []struct {
		name      string
		current   []File
		wantKinds []ChangeKind
	}{
		{
			name: "added",
			current: append(append([]File{}, base...),
				File{Path: "newfile", Mode: ModeRegular, SHA256: testSHA3}),
			wantKinds: []ChangeKind{ChangeAdded},
		},
		{
			name:      "modified",
			current:   []File{base[0], {Path: base[1].Path, Mode: base[1].Mode, SHA256: testSHA3}},
			wantKinds: []ChangeKind{ChangeModified},
		},
		{
			name:      "deleted",
			current:   base[:1],
			wantKinds: []ChangeKind{ChangeDeleted},
		},
		{
			name:      "mode changed",
			current:   []File{base[0], {Path: base[1].Path, Mode: ModeRegular, SHA256: base[1].SHA256}},
			wantKinds: []ChangeKind{ChangeModeChanged},
		},
		{
			name: "rename",
			current: []File{
				base[0],
				{Path: "scripts/renamed.sh", Mode: base[1].Mode, SHA256: base[1].SHA256},
			},
			wantKinds: []ChangeKind{ChangeDeleted, ChangeAdded},
		},
	}
	for _, tc := range fileChangeCases {
		t.Run("file change "+tc.name, func(t *testing.T) {
			err := EvaluateReview("example", testCommit40, tc.current, approval, false)
			reviewErr := checkReviewError(t, err, CodeVerificationFailed, DiagnosticInvalidApproval, 5, ErrInvalidApproval, ErrReviewRequired)
			if len(reviewErr.Changes) != len(tc.wantKinds) {
				t.Fatalf("Changes = %+v, want kinds %v", reviewErr.Changes, tc.wantKinds)
			}
			for i, kind := range tc.wantKinds {
				if reviewErr.Changes[i].Kind != kind {
					t.Errorf("Changes[%d].Kind = %q, want %q", i, reviewErr.Changes[i].Kind, kind)
				}
			}
		})
	}

	t.Run("malformed arguments are not review-state errors", func(t *testing.T) {
		cases := []struct {
			name     string
			pkgbase  string
			commit   string
			current  []File
			approval *Approval
		}{
			{"bad pkgbase", "../evil", testCommit40, base, nil},
			{"bad commit", "example", "abc1234", base, nil},
			{"duplicate current file", "example", testCommit40, []File{base[0], base[0]}, nil},
			{"invalid current path", "example", testCommit40, []File{{Path: "/abs", Mode: ModeRegular, SHA256: testSHA1}}, nil},
		}
		for _, tc := range cases {
			err := EvaluateReview(tc.pkgbase, tc.commit, tc.current, tc.approval, false)
			if err == nil {
				t.Errorf("%s: expected error", tc.name)
				continue
			}
			var reviewErr *ReviewError
			if errors.As(err, &reviewErr) {
				t.Errorf("%s: malformed input mapped to ReviewError %+v", tc.name, reviewErr)
			}
		}
	})
}

func TestHashHelpers(t *testing.T) {
	if got := HashBytes(nil); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("HashBytes(empty) = %q", got)
	}
	if got := HashBytes([]byte("abc")); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("HashBytes(abc) = %q", got)
	}
	got, err := HashReader(bytes.NewReader([]byte("abc")))
	if err != nil || got != HashBytes([]byte("abc")) {
		t.Fatalf("HashReader = %q, %v", got, err)
	}
	if _, err := HashReader(nil); err == nil {
		t.Fatal("HashReader(nil) must fail")
	}

	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	digest, err := HashFile(file)
	if err != nil {
		t.Fatalf("HashFile: %v", err)
	}
	if digest != HashBytes([]byte("abc")) {
		t.Fatalf("HashFile = %q, want sha256(abc)", digest)
	}
	mode, err := FileMode(file)
	if err != nil || mode != ModeRegular {
		t.Fatalf("FileMode = %q, %v, want %s", mode, err, ModeRegular)
	}
	if err := os.Chmod(file, 0o755); err != nil {
		t.Fatal(err)
	}
	mode, err = FileMode(file)
	if err != nil || mode != ModeExecutable {
		t.Fatalf("FileMode(exec) = %q, %v, want %s", mode, err, ModeExecutable)
	}
	if err := os.Chmod(file, 0o700); err != nil {
		t.Fatal(err)
	}
	mode, err = FileMode(file)
	if err != nil || mode != ModeExecutable {
		t.Fatalf("FileMode(0700) = %q, %v, want %s", mode, err, ModeExecutable)
	}

	// Symlinks and directories are rejected.
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, err := HashFile(link); !errors.Is(err, ErrUnsupportedFileType) {
		t.Errorf("HashFile(symlink) = %v, want ErrUnsupportedFileType", err)
	}
	if _, err := FileMode(link); !errors.Is(err, ErrUnsupportedFileType) {
		t.Errorf("FileMode(symlink) = %v, want ErrUnsupportedFileType", err)
	}
	if _, err := HashFile(dir); !errors.Is(err, ErrUnsupportedFileType) {
		t.Errorf("HashFile(dir) = %v, want ErrUnsupportedFileType", err)
	}
	if _, err := FileMode(dir); !errors.Is(err, ErrUnsupportedFileType) {
		t.Errorf("FileMode(dir) = %v, want ErrUnsupportedFileType", err)
	}
	if _, err := HashFile(filepath.Join(dir, "missing")); err == nil {
		t.Error("HashFile(missing) must fail")
	}
	if _, err := HashFile(""); err == nil {
		t.Error("HashFile(empty path) must fail")
	}
	if _, err := FileMode(""); err == nil {
		t.Error("FileMode(empty path) must fail")
	}
}

func TestSnapshotFiles(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel, content string, mode os.FileMode) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("PKGBUILD", "pkgver=1\n", 0o644)
	mustWrite("scripts/build.sh", "#!/bin/sh\necho hi\n", 0o755)
	mustWrite("a/b/nested.txt", "nested", 0o600)
	if err := os.MkdirAll(filepath.Join(root, "empty", "dir"), 0o755); err != nil {
		t.Fatal(err)
	}

	files, err := SnapshotFiles(root)
	if err != nil {
		t.Fatalf("SnapshotFiles: %v", err)
	}
	if len(files) != 3 {
		t.Fatalf("SnapshotFiles returned %d files: %+v", len(files), files)
	}
	wantPaths := []string{"PKGBUILD", "a/b/nested.txt", "scripts/build.sh"}
	wantModes := []string{ModeRegular, ModeRegular, ModeExecutable}
	wantBodies := []string{"pkgver=1\n", "nested", "#!/bin/sh\necho hi\n"}
	for i := range files {
		if files[i].Path != wantPaths[i] {
			t.Errorf("files[%d].Path = %q, want %q", i, files[i].Path, wantPaths[i])
		}
		if files[i].Mode != wantModes[i] {
			t.Errorf("files[%d].Mode = %q, want %q", i, files[i].Mode, wantModes[i])
		}
		if files[i].SHA256 != HashBytes([]byte(wantBodies[i])) {
			t.Errorf("files[%d].SHA256 = %q, want hash of body", i, files[i].SHA256)
		}
	}
	if err := ValidateFiles(files); err != nil {
		t.Fatalf("snapshot does not satisfy ValidateFiles: %v", err)
	}

	approval, err := NewApproval("example", testCommit40, files, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("NewApproval(snapshot): %v", err)
	}
	if err := EvaluateReview("example", testCommit40, files, approval, false); err != nil {
		t.Fatalf("EvaluateReview(snapshot) = %v", err)
	}

	// A symlink anywhere in the tree is rejected.
	linkRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(linkRoot, "real"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(linkRoot, "real"), filepath.Join(linkRoot, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := SnapshotFiles(linkRoot); !errors.Is(err, ErrUnsupportedFileType) {
		t.Errorf("SnapshotFiles(tree with symlink) = %v, want ErrUnsupportedFileType", err)
	}

	// Symlink root and non-directory root are rejected.
	rootLink := filepath.Join(t.TempDir(), "rootlink")
	if err := os.Symlink(root, rootLink); err != nil {
		t.Fatal(err)
	}
	if _, err := SnapshotFiles(rootLink); !errors.Is(err, ErrUnsupportedFileType) {
		t.Errorf("SnapshotFiles(symlink root) = %v, want ErrUnsupportedFileType", err)
	}
	notDir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notDir, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := SnapshotFiles(notDir); err == nil {
		t.Error("SnapshotFiles(file root) must fail")
	}
	if _, err := SnapshotFiles(""); err == nil {
		t.Error("SnapshotFiles(empty root) must fail")
	}
	if _, err := SnapshotFiles(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("SnapshotFiles(missing root) must fail")
	}

	// Empty directory snapshots to an empty list.
	emptyRoot := t.TempDir()
	empty, err := SnapshotFiles(emptyRoot)
	if err != nil {
		t.Fatalf("SnapshotFiles(empty): %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("SnapshotFiles(empty) = %+v, want empty", empty)
	}
}

func TestSyntheticTreeChangeInvalidatesApproval(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string, mode os.FileMode) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	write("PKGBUILD", "pkgname=example\npkgver=1\n", 0o644)
	write("run.sh", "#!/bin/sh\necho ok\n", 0o755)

	files, err := SnapshotFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	approval, err := NewApproval("example", testCommit40, files, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}

	assertInvalid := func(t *testing.T, wantKind ChangeKind) {
		t.Helper()
		current, err := SnapshotFiles(root)
		if err != nil {
			t.Fatalf("SnapshotFiles: %v", err)
		}
		cmp, err := CompareApproval(approval, current)
		if err != nil {
			t.Fatalf("CompareApproval: %v", err)
		}
		if !cmp.Invalidated() {
			t.Fatal("approval not invalidated")
		}
		found := false
		for _, c := range cmp.Changes {
			if c.Kind == wantKind {
				found = true
			}
		}
		if !found {
			t.Fatalf("changes = %+v, want kind %s", cmp.Changes, wantKind)
		}
		err = EvaluateReview("example", testCommit40, current, approval, false)
		var reviewErr *ReviewError
		if !errors.As(err, &reviewErr) || reviewErr.Code != CodeVerificationFailed || reviewErr.Diagnostic != DiagnosticInvalidApproval || reviewErr.ExitCode != 5 {
			t.Fatalf("EvaluateReview after change = %#v, want verification.failed/planner.review.invalid_approval/5", err)
		}
		if !errors.Is(err, ErrInvalidApproval) {
			t.Fatalf("error %v does not wrap ErrInvalidApproval", err)
		}
		if len(reviewErr.Changes) == 0 {
			t.Fatal("ReviewError changes are empty")
		}
	}

	t.Run("content modified", func(t *testing.T) {
		write("PKGBUILD", "pkgname=example\npkgver=1\n_evil=1\n", 0o644)
		assertInvalid(t, ChangeModified)
	})

	t.Run("mode changed", func(t *testing.T) {
		if err := os.Chmod(filepath.Join(root, "PKGBUILD"), 0o755); err != nil {
			t.Fatal(err)
		}
		assertInvalid(t, ChangeModeChanged)
	})

	t.Run("added", func(t *testing.T) {
		write("example.install", "post_install() { :; }\n", 0o644)
		assertInvalid(t, ChangeAdded)
	})

	// Reset to a fresh tree for deletion and rename.
	freshRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(freshRoot, "PKGBUILD"), []byte("pkgver=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(freshRoot, "old.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	fresh, err := SnapshotFiles(freshRoot)
	if err != nil {
		t.Fatal(err)
	}
	freshApproval, err := NewApproval("example", testCommit40, fresh, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("deleted file", func(t *testing.T) {
		if err := os.Remove(filepath.Join(freshRoot, "old.sh")); err != nil {
			t.Fatal(err)
		}
		current, err := SnapshotFiles(freshRoot)
		if err != nil {
			t.Fatal(err)
		}
		cmp, err := CompareApproval(freshApproval, current)
		if err != nil {
			t.Fatal(err)
		}
		if len(cmp.Changes) != 1 || cmp.Changes[0].Kind != ChangeDeleted {
			t.Fatalf("changes = %+v, want deleted", cmp.Changes)
		}
		if err := EvaluateReview("example", testCommit40, current, freshApproval, false); !errors.Is(err, ErrInvalidApproval) {
			t.Fatalf("EvaluateReview after delete = %v, want ErrInvalidApproval", err)
		}
	})
}

func TestReviewErrorErrorMethodNilSafe(t *testing.T) {
	var e *ReviewError
	if e.Error() == "" {
		t.Fatal("nil ReviewError.Error() returned empty string")
	}
	if e.Unwrap() != nil {
		t.Fatal("nil ReviewError.Unwrap() must be nil")
	}
}
