package aurreview

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"pscku/internal/aurbuild"
)

const (
	v02ContractCommitA = "1111111111111111111111111111111111111111"
	v02ContractCommitB = "2222222222222222222222222222222222222222"
	v02ContractCommitC = "3333333333333333333333333333333333333333"
	v02ContractCommitD = "4444444444444444444444444444444444444444"
	v02ContractTime1   = "2026-01-01T00:00:00Z"
	v02ContractTime2   = "2026-01-02T00:00:00Z"
)

var (
	v02ContractSHA1 = strings.Repeat("a", 64)
	v02ContractSHA2 = strings.Repeat("b", 64)
	v02ContractSHA3 = strings.Repeat("c", 64)
)

func v02ContractFiles() []File {
	return []File{
		{Path: "PKGBUILD", Mode: ModeRegular, SHA256: v02ContractSHA1},
	}
}

func v02ContractApproval(pkgbase, commit, createdAt string) *Approval {
	return v02ContractApprovalWithFiles(pkgbase, commit, createdAt, v02ContractFiles()...)
}

func v02ContractApprovalWithFiles(pkgbase, commit, createdAt string, files ...File) *Approval {
	return &Approval{
		Schema:    SchemaApprovalV1,
		Pkgbase:   pkgbase,
		Commit:    commit,
		Files:     files,
		CreatedAt: createdAt,
	}
}

func v02ContractApprovalMap() map[string]any {
	return map[string]any{
		"schema":  SchemaApprovalV1,
		"pkgbase": "example",
		"commit":  v02ContractCommitA,
		"files": []any{
			map[string]any{
				"path":   "PKGBUILD",
				"mode":   ModeRegular,
				"sha256": v02ContractSHA1,
			},
		},
		"created_at": v02ContractTime1,
	}
}

func v02ContractJSONMap(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return data
}

func v02ContractMarshal(t *testing.T, a *Approval) []byte {
	t.Helper()
	data, err := MarshalApproval(a)
	if err != nil {
		t.Fatalf("MarshalApproval: %v", err)
	}
	return data
}

func v02ContractMkdir(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "state", "v1", "approvals")
}

func v02ContractEnsureDir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("MkdirAll(%q): %v", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("Chmod(%q): %v", dir, err)
	}
}

func v02ContractWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("WriteFile(%q): %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("Chmod(%q): %v", path, err)
	}
}

func v02ContractWantStoreError(t *testing.T, err error, wantCode string) *StoreError {
	t.Helper()
	if err == nil {
		t.Fatalf("expected StoreError code %q, got nil", wantCode)
	}
	var se *StoreError
	if !errors.As(err, &se) {
		t.Fatalf("error %T %v is not *StoreError", err, err)
	}
	if se.Code != wantCode {
		t.Fatalf("StoreError.Code = %q, want %q (reason %q)", se.Code, wantCode, se.Reason)
	}
	if se.Reason == "" {
		t.Fatal("StoreError.Reason is empty")
	}
	if len(se.Reason) > maxStoreReasonBytes {
		t.Fatalf("StoreError.Reason length %d exceeds %d", len(se.Reason), maxStoreReasonBytes)
	}
	return se
}

func v02ContractRender(t *testing.T, review *Review) string {
	t.Helper()
	var buf bytes.Buffer
	if err := review.RenderText(&buf); err != nil {
		t.Fatalf("RenderText() error = %v", err)
	}
	return buf.String()
}

type v02ContractFileInfo struct {
	name string
	size int64
	mode os.FileMode
	sys  any
}

func (i v02ContractFileInfo) Name() string {
	if i.name == "" {
		return "v02-contract"
	}
	return i.name
}

func (i v02ContractFileInfo) Size() int64        { return i.size }
func (i v02ContractFileInfo) Mode() os.FileMode  { return i.mode }
func (i v02ContractFileInfo) ModTime() time.Time { return time.Time{} }
func (i v02ContractFileInfo) IsDir() bool        { return i.mode.IsDir() }
func (i v02ContractFileInfo) Sys() any           { return i.sys }

type v02ContractContext struct {
	nilCalls int
	calls    int
	err      error
	done     <-chan struct{}
}

func (c *v02ContractContext) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *v02ContractContext) Done() <-chan struct{}       { return c.done }
func (c *v02ContractContext) Value(any) any               { return nil }
func (c *v02ContractContext) Err() error {
	c.calls++
	if c.calls > c.nilCalls {
		return c.err
	}
	return nil
}

type v02ContractShortWriter struct {
	limit int
	wrote int
}

func (w *v02ContractShortWriter) Write(p []byte) (int, error) {
	if w.limit <= 0 {
		return 0, nil
	}
	n := len(p)
	if n > w.limit {
		n = w.limit
	}
	w.limit -= n
	w.wrote += n
	return n, nil
}

type v02ContractErrWriter struct {
	err   error
	wrote int
}

func (w *v02ContractErrWriter) Write(p []byte) (int, error) {
	w.wrote += len(p)
	return len(p), w.err
}

func TestV02ContractApprovalSchemaStrictness(t *testing.T) {
	validBytes := v02ContractMarshal(t, v02ContractApproval("example", v02ContractCommitA, v02ContractTime1))
	parsed, err := ParseApproval(validBytes)
	if err != nil {
		t.Fatalf("ParseApproval(valid) error = %v", err)
	}
	if parsed.Schema != SchemaApprovalV1 || parsed.Pkgbase != "example" ||
		parsed.Commit != v02ContractCommitA || parsed.CreatedAt != v02ContractTime1 ||
		len(parsed.Files) != 1 || parsed.Files[0] != (File{Path: "PKGBUILD", Mode: ModeRegular, SHA256: v02ContractSHA1}) {
		t.Fatalf("ParseApproval(valid) = %+v", parsed)
	}

	t.Run("exact schema version", func(t *testing.T) {
		for _, schema := range []string{
			"",
			"pscku.aur.approval.v2",
			"pscku.aur.approval.v1 ",
			"PSCKU.AUR.APPROVAL.V1",
			SchemaApprovalV1 + "0",
		} {
			m := v02ContractApprovalMap()
			m["schema"] = schema
			if _, err := ParseApproval(v02ContractJSONMap(t, m)); err == nil || !errors.Is(err, ErrInvalidApproval) {
				t.Errorf("schema %q: ParseApproval error = %v, want ErrInvalidApproval", schema, err)
			}
		}
	})

	t.Run("missing fields", func(t *testing.T) {
		for _, key := range []string{"schema", "pkgbase", "commit", "files", "created_at"} {
			m := v02ContractApprovalMap()
			delete(m, key)
			if _, err := ParseApproval(v02ContractJSONMap(t, m)); err == nil || !errors.Is(err, ErrInvalidApproval) {
				t.Errorf("missing top-level %q: error = %v, want ErrInvalidApproval", key, err)
			}
		}
		for _, key := range []string{"path", "mode", "sha256"} {
			m := v02ContractApprovalMap()
			file := m["files"].([]any)[0].(map[string]any)
			delete(file, key)
			if _, err := ParseApproval(v02ContractJSONMap(t, m)); err == nil || !errors.Is(err, ErrInvalidApproval) {
				t.Errorf("missing file member %q: error = %v, want ErrInvalidApproval", key, err)
			}
		}
	})

	t.Run("unknown keys", func(t *testing.T) {
		m := v02ContractApprovalMap()
		m["extra"] = true
		if _, err := ParseApproval(v02ContractJSONMap(t, m)); err == nil || !errors.Is(err, ErrInvalidApproval) {
			t.Errorf("unknown top-level key: error = %v, want ErrInvalidApproval", err)
		}
		m = v02ContractApprovalMap()
		file := m["files"].([]any)[0].(map[string]any)
		file["extra"] = 1
		if _, err := ParseApproval(v02ContractJSONMap(t, m)); err == nil || !errors.Is(err, ErrInvalidApproval) {
			t.Errorf("unknown file key: error = %v, want ErrInvalidApproval", err)
		}
	})

	t.Run("wrong field types", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(map[string]any)
		}{
			{"schema number", func(m map[string]any) { m["schema"] = 123 }},
			{"pkgbase array", func(m map[string]any) { m["pkgbase"] = []any{"example"} }},
			{"commit bool", func(m map[string]any) { m["commit"] = true }},
			{"files string", func(m map[string]any) { m["files"] = "not-an-array" }},
			{"files element", func(m map[string]any) { m["files"] = []any{42} }},
			{"file path number", func(m map[string]any) {
				m["files"].([]any)[0].(map[string]any)["path"] = 7
			}},
			{"file mode bool", func(m map[string]any) {
				m["files"].([]any)[0].(map[string]any)["mode"] = false
			}},
			{"file sha256 array", func(m map[string]any) {
				m["files"].([]any)[0].(map[string]any)["sha256"] = []any{"x"}
			}},
			{"created_at number", func(m map[string]any) { m["created_at"] = 123 }},
			{"created_at object", func(m map[string]any) { m["created_at"] = map[string]any{} }},
		}
		for _, tc := range cases {
			m := v02ContractApprovalMap()
			tc.mutate(m)
			if _, err := ParseApproval(v02ContractJSONMap(t, m)); err == nil || !errors.Is(err, ErrInvalidApproval) {
				t.Errorf("%s: error = %v, want ErrInvalidApproval", tc.name, err)
			}
		}
	})

	t.Run("null values rejected everywhere", func(t *testing.T) {
		for _, key := range []string{"schema", "pkgbase", "commit", "files", "created_at"} {
			m := v02ContractApprovalMap()
			m[key] = nil
			if _, err := ParseApproval(v02ContractJSONMap(t, m)); err == nil || !errors.Is(err, ErrInvalidApproval) {
				t.Errorf("null top-level %q: error = %v, want ErrInvalidApproval", key, err)
			}
		}
		for _, key := range []string{"path", "mode", "sha256"} {
			m := v02ContractApprovalMap()
			file := m["files"].([]any)[0].(map[string]any)
			file[key] = nil
			if _, err := ParseApproval(v02ContractJSONMap(t, m)); err == nil || !errors.Is(err, ErrInvalidApproval) {
				t.Errorf("null file member %q: error = %v, want ErrInvalidApproval", key, err)
			}
		}
		m := v02ContractApprovalMap()
		m["files"] = []any{map[string]any{
			"path": "PKGBUILD", "mode": ModeRegular, "sha256": v02ContractSHA1,
		}, nil}
		if _, err := ParseApproval(v02ContractJSONMap(t, m)); err == nil || !errors.Is(err, ErrInvalidApproval) {
			t.Errorf("null file entry: error = %v, want ErrInvalidApproval", err)
		}
	})

	t.Run("truncated and corrupt JSON", func(t *testing.T) {
		for _, cut := range []int{1, len(validBytes) / 2, len(validBytes) - 2, len(validBytes) - 3} {
			if cut <= 0 || cut >= len(validBytes) {
				continue
			}
			if _, err := ParseApproval(validBytes[:cut]); err == nil || !errors.Is(err, ErrInvalidApproval) {
				t.Errorf("truncate at %d: error = %v, want ErrInvalidApproval", cut, err)
			}
		}
		corrupt := [][]byte{
			[]byte(`{`),
			[]byte(`{"schema":`),
			[]byte(`{"schema":"x",}`),
			[]byte(`{"schema":"x" "pkgbase":"y"}`),
			[]byte(`{"schema":"\q"}`),
			append(append([]byte{}, validBytes...), 'x'),
			append(append([]byte{}, validBytes...), []byte(`{}`)...),
			append(append([]byte{}, validBytes...), 0),
			[]byte(`[]`),
			[]byte(`null`),
			[]byte(`true`),
			[]byte{0xff, '{', '}'},
		}
		for i, data := range corrupt {
			if _, err := ParseApproval(data); err == nil || !errors.Is(err, ErrInvalidApproval) {
				t.Errorf("corrupt[%d] %q: error = %v, want ErrInvalidApproval", i, data, err)
			}
		}
	})

	t.Run("wrong pkgbase and commit binding", func(t *testing.T) {
		bad := []struct {
			name   string
			mutate func(*Approval)
		}{
			{"pkgbase traversal", func(a *Approval) { a.Pkgbase = "../example" }},
			{"pkgbase slash", func(a *Approval) { a.Pkgbase = "example/sub" }},
			{"pkgbase NUL", func(a *Approval) { a.Pkgbase = "exam\x00ple" }},
			{"pkgbase newline", func(a *Approval) { a.Pkgbase = "exam\nple" }},
			{"commit uppercase 64", func(a *Approval) { a.Commit = strings.Repeat("A", 64) }},
			{"commit slash 40", func(a *Approval) { a.Commit = strings.Repeat("a", 39) + "/" }},
			{"commit newline 40", func(a *Approval) { a.Commit = strings.Repeat("a", 39) + "\n" }},
			{"commit branch", func(a *Approval) { a.Commit = "main" }},
		}
		for _, tc := range bad {
			a := v02ContractApproval("example", v02ContractCommitA, v02ContractTime1)
			tc.mutate(a)
			if err := ValidateApproval(a); err == nil || !errors.Is(err, ErrInvalidApproval) {
				t.Errorf("%s: ValidateApproval error = %v, want ErrInvalidApproval", tc.name, err)
			}
		}
		ok := v02ContractApproval("example", strings.Repeat("a", 64), v02ContractTime1)
		if err := ValidateApproval(ok); err != nil {
			t.Errorf("64-character lowercase commit rejected: %v", err)
		}
	})
}

func TestV02ContractStoreRejectsUnsafePathsAndBindings(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	dir := filepath.Join(base, "state", "v1", "approvals")
	v02ContractEnsureDir(t, dir)
	store := NewStore(dir, nil)

	badPkgbases := []string{
		"",
		"../escape",
		"a/b",
		".hidden",
		"-dash",
		"bad name",
		"nul\x00x",
		"line\nbreak",
	}
	for i, pkgbase := range badPkgbases {
		if a, found, err := store.Load(ctx, pkgbase, v02ContractCommitA); err == nil || a != nil || found {
			t.Errorf("Load bad pkgbase[%d] = (%+v, %v, %v), want error", i, a, found, err)
		} else {
			v02ContractWantStoreError(t, err, storeCodeVerificationFailed)
			if !errors.Is(err, ErrInvalidApproval) {
				t.Errorf("Load bad pkgbase[%d] error %v does not wrap ErrInvalidApproval", i, err)
			}
		}
		if scan, err := store.FindPrior(ctx, pkgbase); err == nil {
			t.Errorf("FindPrior bad pkgbase[%d] succeeded: %+v", i, scan)
		} else {
			v02ContractWantStoreError(t, err, storeCodeVerificationFailed)
		}
		if got, err := store.Save(ctx, v02ContractApproval(pkgbase, v02ContractCommitA, v02ContractTime1)); err == nil || got != nil {
			t.Errorf("Save bad pkgbase[%d] = (%+v, %v), want error", i, got, err)
		} else {
			v02ContractWantStoreError(t, err, storeCodeVerificationFailed)
		}
	}

	badCommits := []string{
		"",
		"short",
		strings.Repeat("A", 40),
		strings.Repeat("a", 39),
		strings.Repeat("a", 41),
		strings.Repeat("a", 39) + "/",
		strings.Repeat("a", 39) + "\n",
		"HEAD",
	}
	for i, commit := range badCommits {
		if a, found, err := store.Load(ctx, "example", commit); err == nil || a != nil || found {
			t.Errorf("Load bad commit[%d] = (%+v, %v, %v), want error", i, a, found, err)
		} else {
			v02ContractWantStoreError(t, err, storeCodeVerificationFailed)
			if !errors.Is(err, ErrInvalidApproval) {
				t.Errorf("Load bad commit[%d] error %v does not wrap ErrInvalidApproval", i, err)
			}
		}
		if got, err := store.Save(ctx, v02ContractApproval("example", commit, v02ContractTime1)); err == nil || got != nil {
			t.Errorf("Save bad commit[%d] = (%+v, %v), want error", i, got, err)
		} else {
			v02ContractWantStoreError(t, err, storeCodeVerificationFailed)
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	if len(entries) != 0 {
		t.Fatalf("invalid inputs left entries in approvals dir: %+v", entries)
	}
	if _, err := os.Lstat(filepath.Join(base, "state", "v1", "escape")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("path traversal target exists or stat failed: %v", err)
	}
}

func TestV02ContractStoreApprovalsDirAndSymlinkSecurity(t *testing.T) {
	ctx := context.Background()

	t.Run("relative and NUL approvals directories", func(t *testing.T) {
		wd, err := os.Getwd()
		if err != nil {
			t.Fatalf("Getwd: %v", err)
		}
		if err := os.Chdir(t.TempDir()); err != nil {
			t.Fatalf("Chdir: %v", err)
		}
		defer func() {
			if err := os.Chdir(wd); err != nil {
				t.Fatalf("restore Chdir: %v", err)
			}
		}()
		dirs := []string{
			"",
			filepath.Join("relative", "approvals"),
			"/tmp/v02-contract\x00bad",
		}
		for _, dir := range dirs {
			store := NewStore(dir, nil)
			if _, _, err := store.Load(ctx, "example", v02ContractCommitA); err == nil {
				t.Errorf("Load with dir %q succeeded", dir)
			} else {
				v02ContractWantStoreError(t, err, storeCodeStateUnavailable)
			}
			if scan, err := store.FindPrior(ctx, "example"); err == nil {
				t.Errorf("FindPrior with dir %q succeeded: %+v", dir, scan)
			} else {
				v02ContractWantStoreError(t, err, storeCodeStateUnavailable)
			}
			if saved, err := store.Save(ctx, v02ContractApproval("example", v02ContractCommitA, v02ContractTime1)); err == nil || saved != nil {
				t.Errorf("Save with dir %q = (%+v, %v), want error", dir, saved, err)
			} else {
				v02ContractWantStoreError(t, err, storeCodeStateUnavailable)
			}
		}
		if _, err := os.Lstat("relative"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("relative approvals directory side effect exists: %v", err)
		}
	})

	t.Run("nil store", func(t *testing.T) {
		var store *Store
		if _, _, err := store.Load(ctx, "example", v02ContractCommitA); err == nil {
			t.Fatal("nil Store.Load succeeded")
		} else {
			v02ContractWantStoreError(t, err, storeCodeStateUnavailable)
		}
		if scan, err := store.FindPrior(ctx, "example"); err == nil {
			t.Fatalf("nil Store.FindPrior succeeded: %+v", scan)
		} else {
			v02ContractWantStoreError(t, err, storeCodeStateUnavailable)
		}
		if saved, err := store.Save(ctx, v02ContractApproval("example", v02ContractCommitA, v02ContractTime1)); err == nil || saved != nil {
			t.Fatalf("nil Store.Save = (%+v, %v), want error", saved, err)
		} else {
			v02ContractWantStoreError(t, err, storeCodeStateUnavailable)
		}
	})

	t.Run("intermediate symlink component", func(t *testing.T) {
		base := t.TempDir()
		realDir := filepath.Join(base, "real")
		v02ContractEnsureDir(t, realDir)
		link := filepath.Join(base, "link")
		if err := os.Symlink(realDir, link); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		store := NewStore(filepath.Join(link, "approvals"), nil)
		if _, _, err := store.Load(ctx, "example", v02ContractCommitA); err == nil {
			t.Fatal("Load through symlinked component succeeded")
		} else {
			v02ContractWantStoreError(t, err, storeCodeStateUnavailable)
		}
		if scan, err := store.FindPrior(ctx, "example"); err == nil {
			t.Fatalf("FindPrior through symlinked component succeeded: %+v", scan)
		} else {
			v02ContractWantStoreError(t, err, storeCodeStateUnavailable)
		}
		if saved, err := store.Save(ctx, v02ContractApproval("example", v02ContractCommitA, v02ContractTime1)); err == nil || saved != nil {
			t.Fatalf("Save through symlinked component = (%+v, %v), want error", saved, err)
		} else {
			v02ContractWantStoreError(t, err, storeCodeStateUnavailable)
		}
		if _, err := os.Lstat(filepath.Join(realDir, "approvals")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Save followed symlinked parent and created target: %v", err)
		}
	})

	t.Run("unsafe directory mode rejected by scan", func(t *testing.T) {
		dir := v02ContractMkdir(t)
		v02ContractEnsureDir(t, dir)
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		store := NewStore(dir, nil)
		if scan, err := store.FindPrior(ctx, "example"); err == nil {
			t.Fatalf("FindPrior on 0755 dir succeeded: %+v", scan)
		} else {
			v02ContractWantStoreError(t, err, storeCodeStateUnavailable)
		}
	})
}

func TestV02ContractStoreInfoSecurityValidation(t *testing.T) {
	euid := uint32(os.Geteuid())
	validRecord := v02ContractFileInfo{
		mode: 0o600,
		size: 64,
		sys:  &syscall.Stat_t{Nlink: 1, Uid: euid},
	}
	if err := validateRecordInfo(validRecord); err != nil {
		t.Fatalf("validateRecordInfo(valid) = %v", err)
	}
	exactSize := validRecord
	exactSize.size = MaxApprovalBytes
	if err := validateRecordInfo(exactSize); err != nil {
		t.Fatalf("validateRecordInfo(MaxApprovalBytes) = %v", err)
	}

	recordCases := []struct {
		name string
		info v02ContractFileInfo
	}{
		{"symlink", v02ContractFileInfo{mode: os.ModeSymlink | 0o600, size: 1, sys: &syscall.Stat_t{Nlink: 1, Uid: euid}}},
		{"directory", v02ContractFileInfo{mode: os.ModeDir | 0o600, size: 1, sys: &syscall.Stat_t{Nlink: 1, Uid: euid}}},
		{"fifo", v02ContractFileInfo{mode: os.ModeNamedPipe | 0o600, size: 1, sys: &syscall.Stat_t{Nlink: 1, Uid: euid}}},
		{"mode 0644", v02ContractFileInfo{mode: 0o644, size: 1, sys: &syscall.Stat_t{Nlink: 1, Uid: euid}}},
		{"mode 0400", v02ContractFileInfo{mode: 0o400, size: 1, sys: &syscall.Stat_t{Nlink: 1, Uid: euid}}},
		{"mode 0700", v02ContractFileInfo{mode: 0o700, size: 1, sys: &syscall.Stat_t{Nlink: 1, Uid: euid}}},
		{"setuid", v02ContractFileInfo{mode: os.ModeSetuid | 0o600, size: 1, sys: &syscall.Stat_t{Nlink: 1, Uid: euid}}},
		{"setgid", v02ContractFileInfo{mode: os.ModeSetgid | 0o600, size: 1, sys: &syscall.Stat_t{Nlink: 1, Uid: euid}}},
		{"sticky", v02ContractFileInfo{mode: os.ModeSticky | 0o600, size: 1, sys: &syscall.Stat_t{Nlink: 1, Uid: euid}}},
		{"nlink zero", v02ContractFileInfo{mode: 0o600, size: 1, sys: &syscall.Stat_t{Nlink: 0, Uid: euid}}},
		{"nlink two", v02ContractFileInfo{mode: 0o600, size: 1, sys: &syscall.Stat_t{Nlink: 2, Uid: euid}}},
		{"wrong owner", v02ContractFileInfo{mode: 0o600, size: 1, sys: &syscall.Stat_t{Nlink: 1, Uid: euid + 1}}},
		{"missing sys", v02ContractFileInfo{mode: 0o600, size: 1, sys: nil}},
		{"bad sys type", v02ContractFileInfo{mode: 0o600, size: 1, sys: "not-stat"}},
		{"negative size", v02ContractFileInfo{mode: 0o600, size: -1, sys: &syscall.Stat_t{Nlink: 1, Uid: euid}}},
		{"oversized", v02ContractFileInfo{mode: 0o600, size: MaxApprovalBytes + 1, sys: &syscall.Stat_t{Nlink: 1, Uid: euid}}},
	}
	for _, tc := range recordCases {
		if err := validateRecordInfo(tc.info); err == nil {
			t.Errorf("validateRecordInfo(%s) = nil, want error", tc.name)
		}
	}

	validDir := v02ContractFileInfo{
		mode: os.ModeDir | 0o700,
		sys:  &syscall.Stat_t{Uid: euid},
	}
	if err := checkPrivateDirFDInfo(validDir); err != nil {
		t.Fatalf("checkPrivateDirFDInfo(valid) = %v", err)
	}
	if err := checkPrivateDirFDInfo(nil); err == nil {
		t.Fatal("checkPrivateDirFDInfo(nil) = nil, want error")
	}
	dirCases := []struct {
		name string
		info v02ContractFileInfo
	}{
		{"symlink", v02ContractFileInfo{mode: os.ModeSymlink | os.ModeDir | 0o700, sys: &syscall.Stat_t{Uid: euid}}},
		{"regular", v02ContractFileInfo{mode: 0o700, sys: &syscall.Stat_t{Uid: euid}}},
		{"mode 0755", v02ContractFileInfo{mode: os.ModeDir | 0o755, sys: &syscall.Stat_t{Uid: euid}}},
		{"setuid", v02ContractFileInfo{mode: os.ModeDir | os.ModeSetuid | 0o700, sys: &syscall.Stat_t{Uid: euid}}},
		{"setgid", v02ContractFileInfo{mode: os.ModeDir | os.ModeSetgid | 0o700, sys: &syscall.Stat_t{Uid: euid}}},
		{"sticky", v02ContractFileInfo{mode: os.ModeDir | os.ModeSticky | 0o700, sys: &syscall.Stat_t{Uid: euid}}},
		{"wrong owner", v02ContractFileInfo{mode: os.ModeDir | 0o700, sys: &syscall.Stat_t{Uid: euid + 1}}},
		{"missing sys", v02ContractFileInfo{mode: os.ModeDir | 0o700, sys: nil}},
		{"bad sys type", v02ContractFileInfo{mode: os.ModeDir | 0o700, sys: 42}},
	}
	for _, tc := range dirCases {
		if err := checkPrivateDirFDInfo(tc.info); err == nil {
			t.Errorf("checkPrivateDirFDInfo(%s) = nil, want error", tc.name)
		}
	}
}

func TestV02ContractStoreLoadRecordSafetyAndSaveBinding(t *testing.T) {
	ctx := context.Background()

	t.Run("readable but wrong mode", func(t *testing.T) {
		dir := v02ContractMkdir(t)
		v02ContractEnsureDir(t, dir)
		store := NewStore(dir, nil)
		key := ApprovalKey("example", v02ContractCommitA)
		target := filepath.Join(dir, key+".json")
		v02ContractWriteFile(t, target, v02ContractMarshal(t, v02ContractApproval("example", v02ContractCommitA, v02ContractTime1)), 0o400)
		if a, found, err := store.Load(ctx, "example", v02ContractCommitA); err == nil || a != nil || found {
			t.Fatalf("Load mode 0400 = (%+v, %v, %v), want verification error", a, found, err)
		} else {
			se := v02ContractWantStoreError(t, err, storeCodeVerificationFailed)
			if se.Diagnostic != DiagnosticInvalidApproval {
				t.Fatalf("Diagnostic = %q, want %q", se.Diagnostic, DiagnosticInvalidApproval)
			}
		}
	})

	t.Run("oversized record", func(t *testing.T) {
		dir := v02ContractMkdir(t)
		v02ContractEnsureDir(t, dir)
		store := NewStore(dir, nil)
		key := ApprovalKey("example", v02ContractCommitA)
		target := filepath.Join(dir, key+".json")
		f, err := os.OpenFile(target, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatalf("OpenFile: %v", err)
		}
		if err := f.Chmod(0o600); err != nil {
			f.Close()
			t.Fatalf("Chmod: %v", err)
		}
		if err := f.Truncate(MaxApprovalBytes + 1); err != nil {
			f.Close()
			t.Fatalf("Truncate: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if a, found, err := store.Load(ctx, "example", v02ContractCommitA); err == nil || a != nil || found {
			t.Fatalf("Load oversized = (%+v, %v, %v), want verification error", a, found, err)
		} else {
			se := v02ContractWantStoreError(t, err, storeCodeVerificationFailed)
			if se.Diagnostic != DiagnosticInvalidApproval {
				t.Fatalf("Diagnostic = %q, want %q", se.Diagnostic, DiagnosticInvalidApproval)
			}
		}
	})

	t.Run("save refuses wrong-key existing record without overwrite", func(t *testing.T) {
		dir := v02ContractMkdir(t)
		v02ContractEnsureDir(t, dir)
		store := NewStore(dir, nil)
		keyA := ApprovalKey("example", v02ContractCommitA)
		target := filepath.Join(dir, keyA+".json")
		other := v02ContractApproval("example", v02ContractCommitB, v02ContractTime1)
		otherBytes := v02ContractMarshal(t, other)
		v02ContractWriteFile(t, target, otherBytes, 0o600)
		got, err := store.Save(ctx, v02ContractApproval("example", v02ContractCommitA, v02ContractTime1))
		if err == nil || got != nil {
			t.Fatalf("Save over wrong-key record = (%+v, %v), want error", got, err)
		}
		se := v02ContractWantStoreError(t, err, storeCodeVerificationFailed)
		if se.Diagnostic != DiagnosticInvalidApproval {
			t.Fatalf("Diagnostic = %q, want %q", se.Diagnostic, DiagnosticInvalidApproval)
		}
		after, readErr := os.ReadFile(target)
		if readErr != nil {
			t.Fatalf("ReadFile: %v", readErr)
		}
		if !bytes.Equal(after, otherBytes) {
			t.Fatalf("wrong-key record was modified:\nbefore=%q\nafter=%q", otherBytes, after)
		}
	})
}

func TestV02ContractStoreAtomicFailureAndConcurrency(t *testing.T) {
	ctx := context.Background()

	t.Run("validation failure before mkdir leaves no directory", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state", "v1", "approvals")
		store := NewStore(dir, func() time.Time { return time.Time{} })
		got, err := store.Save(ctx, v02ContractApproval("example", v02ContractCommitA, ""))
		if err == nil || got != nil {
			t.Fatalf("Save with zero clock = (%+v, %v), want error", got, err)
		}
		se := v02ContractWantStoreError(t, err, storeCodeVerificationFailed)
		if se.Diagnostic != DiagnosticInvalidApproval {
			t.Fatalf("Diagnostic = %q, want %q", se.Diagnostic, DiagnosticInvalidApproval)
		}
		if _, statErr := os.Lstat(dir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("failed validation created approvals dir: %v", statErr)
		}
	})

	t.Run("rename failure cleans temp and leaves target untouched", func(t *testing.T) {
		dir := v02ContractMkdir(t)
		v02ContractEnsureDir(t, dir)
		dirFile, err := os.Open(dir)
		if err != nil {
			t.Fatalf("Open dir: %v", err)
		}
		defer dirFile.Close()
		key := ApprovalKey("example", v02ContractCommitA)
		targetName := key + ".json"
		targetDir := filepath.Join(dir, targetName)
		if err := os.Mkdir(targetDir, 0o700); err != nil {
			t.Fatalf("Mkdir target: %v", err)
		}
		data := v02ContractMarshal(t, v02ContractApproval("example", v02ContractCommitA, v02ContractTime1))
		serr := writeNewRecord(int(dirFile.Fd()), targetName, key, data)
		if serr == nil {
			t.Fatal("writeNewRecord over target directory succeeded")
		}
		if serr.Code != storeCodeIO {
			t.Fatalf("writeNewRecord StoreError.Code = %q, want %q (reason %q)", serr.Code, storeCodeIO, serr.Reason)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir: %v", err)
		}
		if len(entries) != 1 || entries[0].Name() != targetName || !entries[0].IsDir() {
			t.Fatalf("rename failure left partial/temp entries: %+v", entries)
		}
		info, err := os.Lstat(targetDir)
		if err != nil || !info.IsDir() {
			t.Fatalf("target directory changed: %v, %v", info, err)
		}
	})

	t.Run("concurrent identical saves converge", func(t *testing.T) {
		dir := v02ContractMkdir(t)
		fixed := time.Date(2026, 8, 9, 10, 11, 12, 13, time.UTC)
		store := NewStore(dir, func() time.Time { return fixed })
		const workers = 4
		start := make(chan struct{})
		results := make(chan *Approval, workers)
		errs := make(chan error, workers)
		for i := 0; i < workers; i++ {
			go func() {
				<-start
				got, err := store.Save(ctx, v02ContractApproval("example", v02ContractCommitA, ""))
				results <- got
				errs <- err
			}()
		}
		close(start)
		wantCreated := fixed.Format(time.RFC3339Nano)
		for i := 0; i < workers; i++ {
			err := <-errs
			got := <-results
			if err != nil {
				t.Fatalf("concurrent Save[%d]: %v", i, err)
			}
			if got == nil || got.CreatedAt != wantCreated || got.Pkgbase != "example" || got.Commit != v02ContractCommitA {
				t.Fatalf("concurrent Save[%d] = %+v, want CreatedAt %q", i, got, wantCreated)
			}
		}
		key := ApprovalKey("example", v02ContractCommitA)
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir: %v", err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if strings.Contains(name, ".tmp.") {
				t.Fatalf("concurrent save left temp entry %q", name)
			}
			if name != key+".json" && name != key+".json.lock" {
				t.Fatalf("unexpected concurrent save entry %q", name)
			}
		}
		loaded, found, err := store.Load(ctx, "example", v02ContractCommitA)
		if err != nil || !found || loaded == nil || loaded.CreatedAt != wantCreated {
			t.Fatalf("Load after concurrent saves = (%+v, %v, %v)", loaded, found, err)
		}
	})

	t.Run("caller slice mutation after save does not change stored record", func(t *testing.T) {
		dir := v02ContractMkdir(t)
		store := NewStore(dir, nil)
		a := v02ContractApproval("example", v02ContractCommitA, v02ContractTime1)
		saved, err := store.Save(ctx, a)
		if err != nil {
			t.Fatalf("Save: %v", err)
		}
		a.Files[0].Path = "mutated.txt"
		saved.Files[0].Path = "also-mutated.txt"
		loaded, found, err := store.Load(ctx, "example", v02ContractCommitA)
		if err != nil || !found || loaded == nil {
			t.Fatalf("Load = (%+v, %v, %v)", loaded, found, err)
		}
		if len(loaded.Files) != 1 || loaded.Files[0].Path != "PKGBUILD" || loaded.Files[0].SHA256 != v02ContractSHA1 {
			t.Fatalf("stored record changed through caller slice: %+v", loaded.Files)
		}
	})
}

func TestV02ContractStoreSidecarLockSecurityAndCancellation(t *testing.T) {
	ctx := context.Background()

	t.Run("symlink and hardlinked sidecar locks are rejected", func(t *testing.T) {
		dir := v02ContractMkdir(t)
		v02ContractEnsureDir(t, dir)
		store := NewStore(dir, nil)
		key := ApprovalKey("example", v02ContractCommitA)
		lockPath := filepath.Join(dir, key+".json.lock")
		targetPath := filepath.Join(dir, key+".json")
		a := v02ContractApproval("example", v02ContractCommitA, v02ContractTime1)

		realLock := filepath.Join(t.TempDir(), "real.lock")
		v02ContractWriteFile(t, realLock, []byte("x"), 0o600)
		if err := os.Symlink(realLock, lockPath); err != nil {
			t.Fatalf("Symlink lock: %v", err)
		}
		if got, err := store.Save(ctx, a); err == nil || got != nil {
			t.Fatalf("Save with symlink lock = (%+v, %v), want error", got, err)
		} else {
			v02ContractWantStoreError(t, err, storeCodeStateUnavailable)
		}
		if _, err := os.Lstat(targetPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("record created despite symlink lock: %v", err)
		}
		if err := os.Remove(lockPath); err != nil {
			t.Fatalf("Remove symlink lock: %v", err)
		}

		other := filepath.Join(t.TempDir(), "other.lock")
		v02ContractWriteFile(t, other, []byte("x"), 0o600)
		if err := os.Link(other, lockPath); err != nil {
			t.Fatalf("Link lock: %v", err)
		}
		if got, err := store.Save(ctx, a); err == nil || got != nil {
			t.Fatalf("Save with hardlinked lock = (%+v, %v), want error", got, err)
		} else {
			v02ContractWantStoreError(t, err, storeCodeStateUnavailable)
		}
		if _, err := os.Lstat(targetPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("record created despite hardlinked lock: %v", err)
		}
	})

	t.Run("contended lock blocks even idempotent save and honors cancel", func(t *testing.T) {
		dir := v02ContractMkdir(t)
		store := NewStore(dir, nil)
		a := v02ContractApproval("example", v02ContractCommitA, v02ContractTime1)
		if _, err := store.Save(ctx, a); err != nil {
			t.Fatalf("initial Save: %v", err)
		}
		key := ApprovalKey("example", v02ContractCommitA)
		target := filepath.Join(dir, key+".json")
		lockPath := filepath.Join(dir, key+".json.lock")
		before, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		holder, err := os.OpenFile(lockPath, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("open lock holder: %v", err)
		}
		defer holder.Close()
		if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			t.Fatalf("flock holder: %v", err)
		}
		defer func() { _ = syscall.Flock(int(holder.Fd()), syscall.LOCK_UN) }()

		ctxCancel, cancel := context.WithCancel(context.Background())
		cancelled := make(chan struct{})
		go func() {
			time.Sleep(25 * time.Millisecond)
			cancel()
			close(cancelled)
		}()
		start := time.Now()
		got, err := store.Save(ctxCancel, a)
		elapsed := time.Since(start)
		<-cancelled
		if err == nil || got != nil {
			t.Fatalf("contended Save = (%+v, %v), want lock_busy", got, err)
		}
		se := v02ContractWantStoreError(t, err, storeCodeLockBusy)
		if se.Diagnostic != "" {
			t.Fatalf("lock_busy Diagnostic = %q, want empty", se.Diagnostic)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error %v does not wrap context.Canceled", err)
		}
		if elapsed > time.Second {
			t.Fatalf("contended Save took %s, want prompt cancellation", elapsed)
		}
		after, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile after: %v", err)
		}
		if !bytes.Equal(before, after) {
			t.Fatalf("contended Save modified existing record")
		}
	})

	t.Run("cancel after lock acquisition leaves no partial record", func(t *testing.T) {
		dir := v02ContractMkdir(t)
		store := NewStore(dir, nil)
		a := v02ContractApproval("example", v02ContractCommitA, v02ContractTime1)
		cctx := &v02ContractContext{
			nilCalls: 1,
			err:      context.Canceled,
			done:     make(chan struct{}),
		}
		got, err := store.Save(cctx, a)
		if err == nil || got != nil {
			t.Fatalf("Save with post-lock cancellation = (%+v, %v), want error", got, err)
		}
		v02ContractWantStoreError(t, err, storeCodeIO)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error %v does not wrap context.Canceled", err)
		}
		key := ApprovalKey("example", v02ContractCommitA)
		target := filepath.Join(dir, key+".json")
		if _, statErr := os.Lstat(target); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("record created after post-lock cancel: %v", statErr)
		}
		entries, readErr := os.ReadDir(dir)
		if readErr != nil {
			t.Fatalf("ReadDir: %v", readErr)
		}
		for _, entry := range entries {
			if strings.Contains(entry.Name(), ".tmp.") {
				t.Fatalf("post-lock cancel left temp entry %q", entry.Name())
			}
			if entry.Name() != key+".json.lock" {
				t.Fatalf("post-lock cancel left unexpected entry %q", entry.Name())
			}
		}
		if _, err := store.Save(ctx, a); err != nil {
			t.Fatalf("lock was not released after post-lock cancel: %v", err)
		}
		if _, _, err := store.Load(ctx, "example", v02ContractCommitA); err != nil {
			t.Fatalf("Load after retry: %v", err)
		}
	})
}

func TestV02ContractPriorScanOrderingWarningsAndCancellation(t *testing.T) {
	ctx := context.Background()
	dir := v02ContractMkdir(t)
	store := NewStore(dir, nil)

	records := []*Approval{
		v02ContractApproval("alpha", v02ContractCommitA, "2026-06-01T00:00:00.5Z"),
		v02ContractApproval("alpha", v02ContractCommitB, "2026-06-01T00:00:00.500000000Z"),
		v02ContractApproval("alpha", v02ContractCommitC, "2026-06-01T00:00:00.499999999Z"),
		v02ContractApproval("beta", v02ContractCommitD, "2030-01-01T00:00:00Z"),
	}
	for _, rec := range records {
		if _, err := store.Save(ctx, rec); err != nil {
			t.Fatalf("Save %s/%s: %v", rec.Pkgbase, rec.Commit, err)
		}
	}

	used := make(map[string]bool)
	for _, rec := range records {
		used[ApprovalKey(rec.Pkgbase, rec.Commit)] = true
	}
	nextName := func(start int) string {
		for i := start; ; i++ {
			name := fmt.Sprintf("%064x", i)
			if !used[name] {
				used[name] = true
				return name + ".json"
			}
		}
	}
	badNames := struct {
		wrongMode string
		symlink   string
		hardlink  string
		directory string
	}{
		wrongMode: nextName(1),
		symlink:   nextName(2),
		hardlink:  nextName(3),
		directory: nextName(4),
	}
	validBytes := v02ContractMarshal(t, v02ContractApproval("alpha", v02ContractCommitA, v02ContractTime2))
	v02ContractWriteFile(t, filepath.Join(dir, badNames.wrongMode), validBytes, 0o644)

	realSymlinkTarget := filepath.Join(t.TempDir(), "real.json")
	v02ContractWriteFile(t, realSymlinkTarget, validBytes, 0o600)
	if err := os.Symlink(realSymlinkTarget, filepath.Join(dir, badNames.symlink)); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	hardlinkPath := filepath.Join(dir, badNames.hardlink)
	v02ContractWriteFile(t, hardlinkPath, validBytes, 0o600)
	if err := os.Link(hardlinkPath, filepath.Join(t.TempDir(), "outside-link.json")); err != nil {
		t.Fatalf("Link: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, badNames.directory), 0o700); err != nil {
		t.Fatalf("Mkdir record dir: %v", err)
	}
	// Non-matching names must be ignored even when corrupt.
	v02ContractWriteFile(t, filepath.Join(dir, strings.Repeat("A", 64)+".json"), []byte("{broken"), 0o600)

	scan, err := store.FindPrior(ctx, "alpha")
	if err != nil {
		t.Fatalf("FindPrior: %v", err)
	}
	if scan.Approval == nil || scan.Approval.Commit != v02ContractCommitB {
		t.Fatalf("FindPrior approval = %+v, want commit B (same-instant tie break)", scan.Approval)
	}
	if scan.Approval.CreatedAt != "2026-06-01T00:00:00.500000000Z" {
		t.Fatalf("FindPrior CreatedAt = %q", scan.Approval.CreatedAt)
	}
	if len(scan.Warnings) != 4 {
		t.Fatalf("FindPrior warnings = %+v, want 4", scan.Warnings)
	}
	var joined strings.Builder
	for _, warning := range scan.Warnings {
		if warning.Code != ScanWarningApprovalCorrupt {
			t.Errorf("warning code = %q, want %q", warning.Code, ScanWarningApprovalCorrupt)
		}
		if warning.Message == "" || len(warning.Message) > maxStoreReasonBytes {
			t.Errorf("warning message length %d is not bounded/nonempty", len(warning.Message))
		}
		joined.WriteString(warning.Message)
		joined.WriteByte('\n')
	}
	for name, badName := range map[string]string{
		"wrong mode": badNames.wrongMode,
		"symlink":    badNames.symlink,
		"hardlink":   badNames.hardlink,
		"directory":  badNames.directory,
	} {
		if !strings.Contains(joined.String(), badName) {
			t.Errorf("warning for %s record %q missing from %q", name, badName, joined.String())
		}
	}

	t.Run("cancel after initial context check", func(t *testing.T) {
		cctx := &v02ContractContext{
			nilCalls: 2,
			err:      context.Canceled,
			done:     make(chan struct{}),
		}
		scan, err := store.FindPrior(cctx, "alpha")
		if err == nil {
			t.Fatalf("FindPrior with mid-scan cancellation succeeded: %+v", scan)
		}
		v02ContractWantStoreError(t, err, storeCodeIO)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error %v does not wrap context.Canceled", err)
		}
		if scan.Approval != nil || len(scan.Warnings) != 0 {
			t.Fatalf("canceled scan returned partial result %+v", scan)
		}
	})
}

func TestV02ContractDiffBoundsMissingAndBinaryText(t *testing.T) {
	t.Run("per-file and total input exact boundaries", func(t *testing.T) {
		big := bytes.Repeat([]byte("x"), maxDiffFileBytes)
		cur := []File{{Path: "huge.txt", Mode: ModeRegular, SHA256: v02ContractSHA2}}
		got, err := DiffFiles(nil, cur, nil, map[string][]byte{"huge.txt": big}, DefaultDiffOptions())
		if err != nil {
			t.Fatalf("DiffFiles at exact per-file limit: %v", err)
		}
		if len(got.Files) != 1 || got.Files[0].AddedLines != 1 || got.Files[0].RemovedLines != 0 {
			t.Fatalf("exact per-file diff = %+v", got)
		}
		if !strings.Contains(got.Files[0].Unified, "\\ No newline at end of file\n") {
			t.Fatalf("exact per-file diff missing no-newline marker")
		}
		over := append(append([]byte{}, big...), 'x')
		got, err = DiffFiles(nil, cur, nil, map[string][]byte{"huge.txt": over}, DefaultDiffOptions())
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("DiffFiles over per-file limit error = %v, want exceeds error", err)
		}
		if len(got.Files) != 0 {
			t.Fatalf("failed per-file limit returned partial diff: %+v", got)
		}

		small := []File{{Path: "small.txt", Mode: ModeRegular, SHA256: v02ContractSHA2}}
		content := []byte("abc")
		opts := DefaultDiffOptions()
		opts.MaxInputBytes = int64(len(content))
		if _, err := DiffFiles(nil, small, nil, map[string][]byte{"small.txt": content}, opts); err != nil {
			t.Fatalf("DiffFiles at exact total input limit: %v", err)
		}
		opts.MaxInputBytes = int64(len(content)) - 1
		got, err = DiffFiles(nil, small, nil, map[string][]byte{"small.txt": content}, opts)
		if err == nil || !strings.Contains(err.Error(), "total input") {
			t.Fatalf("DiffFiles over total input limit error = %v, want total input error", err)
		}
		if len(got.Files) != 0 {
			t.Fatalf("failed total input limit returned partial diff: %+v", got)
		}
	})

	t.Run("negative limits rejected", func(t *testing.T) {
		cur := []File{{Path: "a.txt", Mode: ModeRegular, SHA256: v02ContractSHA2}}
		for _, key := range []string{"context", "input", "output", "lines"} {
			opts := DefaultDiffOptions()
			switch key {
			case "context":
				opts.ContextLines = -1
			case "input":
				opts.MaxInputBytes = -1
			case "output":
				opts.MaxOutputBytes = -1
			case "lines":
				opts.MaxLines = -1
			}
			if _, err := DiffFiles(nil, cur, nil, map[string][]byte{"a.txt": []byte("a\n")}, opts); err == nil {
				t.Errorf("negative %s limit accepted", key)
			}
		}
	})

	t.Run("output byte and line exact boundaries fail closed", func(t *testing.T) {
		prior := []File{{Path: "t.txt", Mode: ModeRegular, SHA256: v02ContractSHA1}}
		current := []File{{Path: "t.txt", Mode: ModeRegular, SHA256: v02ContractSHA2}}
		priorContent := map[string][]byte{"t.txt": []byte("one\ntwo\nthree\n")}
		currentContent := map[string][]byte{"t.txt": []byte("one\nTWO\nthree\n")}
		base, err := DiffFiles(prior, current, priorContent, currentContent, DefaultDiffOptions())
		if err != nil {
			t.Fatalf("DiffFiles baseline: %v", err)
		}
		if len(base.Files) != 1 || base.Files[0].Unified == "" {
			t.Fatalf("baseline diff unexpected: %+v", base)
		}
		renderedBytes := len(base.Files[0].Unified)
		renderedLines := strings.Count(base.Files[0].Unified, "\n")
		if renderedBytes == 0 || renderedLines < 2 {
			t.Fatalf("baseline bounds too small: bytes=%d lines=%d", renderedBytes, renderedLines)
		}

		opts := DefaultDiffOptions()
		opts.MaxOutputBytes = renderedBytes
		if _, err := DiffFiles(prior, current, priorContent, currentContent, opts); err != nil {
			t.Fatalf("DiffFiles at exact output byte limit: %v", err)
		}
		opts.MaxOutputBytes = renderedBytes - 1
		got, err := DiffFiles(prior, current, priorContent, currentContent, opts)
		if err == nil || !strings.Contains(err.Error(), "byte limit") {
			t.Fatalf("DiffFiles over output byte limit error = %v, want byte limit", err)
		}
		if len(got.Files) != 0 {
			t.Fatalf("failed output byte limit returned partial diff: %+v", got)
		}

		opts = DefaultDiffOptions()
		opts.MaxLines = renderedLines
		if _, err := DiffFiles(prior, current, priorContent, currentContent, opts); err != nil {
			t.Fatalf("DiffFiles at exact line limit: %v", err)
		}
		opts.MaxLines = renderedLines - 1
		got, err = DiffFiles(prior, current, priorContent, currentContent, opts)
		if err == nil || !strings.Contains(err.Error(), "line limit") {
			t.Fatalf("DiffFiles over line limit error = %v, want line limit", err)
		}
		if len(got.Files) != 0 {
			t.Fatalf("failed line limit returned partial diff: %+v", got)
		}
	})

	t.Run("binary versus text is hash-only in both directions", func(t *testing.T) {
		prior := []File{{Path: "b.bin", Mode: ModeRegular, SHA256: v02ContractSHA1}}
		current := []File{{Path: "b.bin", Mode: ModeRegular, SHA256: v02ContractSHA2}}
		diff, err := DiffFiles(prior, current,
			map[string][]byte{"b.bin": []byte{0x00, 0x01, 'b'}},
			map[string][]byte{"b.bin": []byte("now text\n")},
			DefaultDiffOptions())
		if err != nil {
			t.Fatalf("DiffFiles(binary->text): %v", err)
		}
		fd := diff.Files[0]
		if !fd.Binary || fd.Unified != "" || fd.AddedLines != 0 || fd.RemovedLines != 0 {
			t.Fatalf("binary->text diff = %+v", fd)
		}
		if !strings.Contains(fd.Omitted, "binary or non-UTF-8 content") ||
			!strings.Contains(fd.Omitted, v02ContractSHA1) ||
			!strings.Contains(fd.Omitted, v02ContractSHA2) {
			t.Fatalf("binary->text notice = %q", fd.Omitted)
		}
		if strings.ContainsAny(fd.Omitted, "\x00") {
			t.Fatalf("binary->text notice leaks NUL: %q", fd.Omitted)
		}
	})

	t.Run("empty added file and missing content handling", func(t *testing.T) {
		cur := []File{{Path: "empty.txt", Mode: ModeRegular, SHA256: v02ContractSHA2}}
		diff, err := DiffFiles(nil, cur, nil, map[string][]byte{"empty.txt": []byte{}}, DefaultDiffOptions())
		if err != nil {
			t.Fatalf("DiffFiles(empty added): %v", err)
		}
		fd := diff.Files[0]
		if fd.Unified != "--- /dev/null\n+++ b/empty.txt\n" || fd.AddedLines != 0 || fd.RemovedLines != 0 || fd.Omitted != "" {
			t.Fatalf("empty added diff = %+v", fd)
		}

		if got, err := DiffFiles(nil, cur, nil, map[string][]byte{}, DefaultDiffOptions()); err == nil {
			t.Fatalf("DiffFiles missing added content succeeded: %+v", got)
		} else if !strings.Contains(err.Error(), "missing current content") {
			t.Fatalf("missing added content error = %v", err)
		}

		deletedPrior := []File{{Path: "gone.txt", Mode: ModeRegular, SHA256: v02ContractSHA1}}
		deleted, err := DiffFiles(deletedPrior, nil, nil, nil, DefaultDiffOptions())
		if err != nil {
			t.Fatalf("DiffFiles(deleted metadata only): %v", err)
		}
		if len(deleted.Files) != 1 || deleted.Files[0].Unified != "" ||
			!strings.Contains(deleted.Files[0].Omitted, "file deleted") ||
			!strings.Contains(deleted.Files[0].Omitted, v02ContractSHA1) {
			t.Fatalf("deleted metadata-only diff = %+v", deleted)
		}

		modePrior := []File{{Path: "run.sh", Mode: ModeRegular, SHA256: v02ContractSHA1}}
		modeCurrent := []File{{Path: "run.sh", Mode: ModeExecutable, SHA256: v02ContractSHA1}}
		modeDiff, err := DiffFiles(modePrior, modeCurrent, nil, nil, DefaultDiffOptions())
		if err != nil {
			t.Fatalf("DiffFiles(mode only metadata): %v", err)
		}
		if len(modeDiff.Files) != 1 || modeDiff.Files[0].Unified != "" ||
			!strings.Contains(modeDiff.Files[0].Omitted, "mode changed 100644 -> 100755") {
			t.Fatalf("mode-only metadata diff = %+v", modeDiff)
		}
	})

	t.Run("zero context default and control escaping", func(t *testing.T) {
		prior := []File{{Path: "f.txt", Mode: ModeRegular, SHA256: v02ContractSHA1}}
		current := []File{{Path: "f.txt", Mode: ModeRegular, SHA256: v02ContractSHA2}}
		diff, err := DiffFiles(prior, current,
			map[string][]byte{"f.txt": []byte("1\n2\n3\n4\n5\n")},
			map[string][]byte{"f.txt": []byte("1\n2\nthree\n4\n5\n")},
			DiffOptions{})
		if err != nil {
			t.Fatalf("DiffFiles(DiffOptions{}): %v", err)
		}
		unified := diff.Files[0].Unified
		if !strings.Contains(unified, "@@ -3,1 +3,1 @@\n-3\n+three\n") {
			t.Fatalf("zero-context diff unexpected:\n%s", unified)
		}
		if strings.Contains(unified, " 2\n") || strings.Contains(unified, " 4\n") {
			t.Fatalf("DiffOptions{} included context lines:\n%s", unified)
		}

		raw := "a\tb\nc\rd\x1b[31m\x7f\u0085\xffend"
		wantSingle := "a\\x09b\\x0ac\\x0dd\\x1b[31m\\x7f\\u0085\\xffend"
		if got := escapeControlString(raw, false); got != wantSingle {
			t.Fatalf("escapeControlString(false) = %q, want %q", got, wantSingle)
		}
		wantPreserved := "a\tb\nc\\x0dd\\x1b[31m\\x7f\\u0085\\xffend"
		if got := escapeControlString(raw, true); got != wantPreserved {
			t.Fatalf("escapeControlString(true) = %q, want %q", got, wantPreserved)
		}

		content := []byte("visible\x1b[31mred\x1b[0m\r\b\x7f\u0085\tend\n")
		added := []File{{Path: "ansi.txt", Mode: ModeRegular, SHA256: v02ContractSHA2}}
		diff, err = DiffFiles(nil, added, nil, map[string][]byte{"ansi.txt": content}, DefaultDiffOptions())
		if err != nil {
			t.Fatalf("DiffFiles(ANSI): %v", err)
		}
		escaped := diff.Files[0].Unified
		for _, want := range []string{`\x1b[31mred\x1b[0m\x0d\x08\x7f\u0085`, "\tend\n"} {
			if !strings.Contains(escaped, want) {
				t.Errorf("escaped diff missing %q:\n%s", want, escaped)
			}
		}
		for _, forbidden := range []rune{'\x1b', '\r', '\b', '\x7f', '\u0085'} {
			if strings.ContainsRune(escaped, forbidden) {
				t.Errorf("escaped diff contains raw control %U:\n%s", forbidden, escaped)
			}
		}
	})
}

func TestV02ContractRiskCompletenessAndRedaction(t *testing.T) {
	t.Run("file pattern coverage including patch extensions", func(t *testing.T) {
		files := []File{
			{Path: "foo.INSTALL", Mode: ModeRegular, SHA256: v02ContractSHA1},
			{Path: "sub/bar.HOOK", Mode: ModeRegular, SHA256: v02ContractSHA1},
			{Path: "hooks/readme.txt", Mode: ModeRegular, SHA256: v02ContractSHA1},
			{Path: "patches/fix.diff", Mode: ModeRegular, SHA256: v02ContractSHA1},
			{Path: "patches/fix.patch", Mode: ModeRegular, SHA256: v02ContractSHA1},
			{Path: "notpatches/fix.diff", Mode: ModeRegular, SHA256: v02ContractSHA1},
			{Path: "patches/notes.txt", Mode: ModeRegular, SHA256: v02ContractSHA1},
			{Path: "bin/tool", Mode: ModeExecutable, SHA256: v02ContractSHA1},
			{Path: "bin/plain", Mode: ModeExecutable, SHA256: v02ContractSHA1},
			{Path: "script", Mode: ModeRegular, SHA256: v02ContractSHA1},
			{Path: "quiet.txt", Mode: ModeRegular, SHA256: v02ContractSHA1},
		}
		contents := map[string][]byte{
			"bin/tool":  []byte("#!/bin/sh\n"),
			"bin/plain": []byte("plain\n"),
			"script":    []byte("#!\n"),
			"quiet.txt": []byte("fine\n"),
		}
		got := HighlightRisks(RiskInput{Files: files, Contents: contents})
		has := func(code string, sev RiskSeverity, path string) *RiskFinding {
			for i := range got {
				if got[i].Code == code && got[i].Severity == sev && got[i].Path == path {
					return &got[i]
				}
			}
			return nil
		}
		require := func(code string, sev RiskSeverity, path string) RiskFinding {
			t.Helper()
			f := has(code, sev, path)
			if f == nil {
				t.Errorf("missing risk %s/%s at %q in %+v", code, sev, path, got)
				return RiskFinding{}
			}
			return *f
		}
		require(RiskCodeInstallFile, RiskSeverityHigh, "foo.INSTALL")
		require(RiskCodeHook, RiskSeverityHigh, "sub/bar.HOOK")
		require(RiskCodeHook, RiskSeverityHigh, "hooks/readme.txt")
		require(RiskCodePatch, RiskSeverityMedium, "patches/fix.diff")
		require(RiskCodePatch, RiskSeverityMedium, "patches/fix.patch")
		tool := require(RiskCodeExecutable, RiskSeverityMedium, "bin/tool")
		if !strings.Contains(tool.Message, "with shebang") {
			t.Errorf("tool executable message = %q, want shebang mention", tool.Message)
		}
		if f := has(RiskCodeShebang, RiskSeverityMedium, "bin/tool"); f != nil {
			t.Errorf("executable tool also emitted duplicate shebang finding: %+v", *f)
		}
		plain := require(RiskCodeExecutable, RiskSeverityMedium, "bin/plain")
		if strings.Contains(plain.Message, "with shebang") {
			t.Errorf("plain executable message = %q, unexpected shebang mention", plain.Message)
		}
		require(RiskCodeShebang, RiskSeverityMedium, "script")
		for _, path := range []string{"notpatches/fix.diff", "patches/notes.txt", "quiet.txt"} {
			for _, f := range got {
				if f.Path == path {
					t.Errorf("unexpected risk for %q: %+v", path, f)
				}
			}
		}
		for i := 1; i < len(got); i++ {
			if compareRiskFindings(got[i-1], got[i]) > 0 {
				t.Fatalf("risk findings not sorted at %d: %+v then %+v", i, got[i-1], got[i])
			}
		}
	})

	t.Run("arch checksums weak algorithms and redaction", func(t *testing.T) {
		longPath := "/" + strings.Repeat("a", 300) + "?token=LONG"
		facts := aurbuild.RiskFacts{
			Sources: []aurbuild.FieldValue{
				{Package: "demo", Key: "source", Value: "https://example.com/a"},
				{Package: "demo", Key: "source", Value: "https://user:s3cret@example.com/b?token=QUERY#frag"},
				{Package: "demo", Key: "source_x86_64", Value: "git+https://alice:pass@example.com/repo.git?token=SECRET#frag"},
				{Package: "demo", Key: "source_x86_64", Value: "/opt/local?secret=ABS#frag"},
				{Package: "demo", Key: "source", Value: longPath},
			},
			Checksums: []aurbuild.ChecksumField{
				{Package: "demo", Key: "sha256sums", Algorithm: "sha256", Values: []string{"aaa", "bbb", "ccc"}},
				{Package: "demo", Key: "sha512sums_x86_64", Algorithm: "sha512", Architecture: "x86_64", Values: []string{"a", "b", "c"}},
				{Package: "demo", Key: "md5sums", Algorithm: "MD5", Values: []string{"SKIP", "bbb", "ccc"}},
			},
			ValidPGPKeys: []aurbuild.FieldValue{
				{Package: "demo", Key: "validpgpkeys", Value: "ABCDEF0123456789"},
			},
			InstallScripts: []aurbuild.FieldValue{
				{Package: "demo", Key: "install", Value: "https://user:pass@example.com/install?token=INSTSECRET#frag"},
			},
			Changelog: []aurbuild.FieldValue{
				{Package: "demo", Key: "changelog", Value: "file:///tmp/log?secret=CHANGSECRET#frag"},
			},
			UnknownKeys: []string{"weird\x1b[31m", "other\nkey"},
		}
		got := HighlightRisks(RiskInput{Facts: facts})
		find := func(code string) []RiskFinding {
			var out []RiskFinding
			for _, f := range got {
				if f.Code == code {
					out = append(out, f)
				}
			}
			return out
		}
		for _, code := range []string{
			RiskCodeVCSSource,
			RiskCodeLocalSource,
			RiskCodeWeakChecksum,
			RiskCodeSkipChecksum,
			RiskCodeChecksumCount,
			RiskCodeValidPGPKeys,
			RiskCodeInstallField,
			RiskCodeChangelogField,
			RiskCodeUnknownKey,
		} {
			if len(find(code)) == 0 {
				t.Errorf("missing risk code %s in %+v", code, got)
			}
		}
		if weak := find(RiskCodeWeakChecksum); len(weak) != 1 || !strings.Contains(weak[0].Message, "algorithm md5") {
			t.Errorf("uppercase MD5 weak findings = %+v, want one normalized md5 finding", weak)
		}
		mismatch := find(RiskCodeChecksumCount)
		if len(mismatch) != 1 || !strings.Contains(mismatch[0].Message, "sha512sums_x86_64") ||
			!strings.Contains(mismatch[0].Message, "3 values for 5 sources") {
			t.Errorf("arch checksum mismatch findings = %+v, want 3 values for 5 sources", mismatch)
		}
		var vcsMessages, localMessages []string
		for _, f := range find(RiskCodeVCSSource) {
			vcsMessages = append(vcsMessages, f.Message)
		}
		for _, f := range find(RiskCodeLocalSource) {
			localMessages = append(localMessages, f.Message)
		}
		if len(vcsMessages) != 1 || !strings.Contains(vcsMessages[0], "git+https://example.com/repo.git") {
			t.Errorf("VCS redacted messages = %v", vcsMessages)
		}
		foundLocal := false
		foundLong := false
		for _, message := range localMessages {
			if strings.Contains(message, "/opt/local") {
				foundLocal = true
			}
			if strings.HasSuffix(message, "...") && len(message) < 400 {
				foundLong = true
			}
			if len(message) > 400 {
				t.Errorf("bounded long local message too large (%d bytes)", len(message))
			}
		}
		if !foundLocal {
			t.Errorf("local redacted messages = %v, missing /opt/local", localMessages)
		}
		if !foundLong {
			t.Errorf("local redacted messages = %v, missing truncated long label", localMessages)
		}
		for _, f := range got {
			for _, forbidden := range []string{
				"s3cret", "alice", ":pass@", "QUERY", "SECRET", "ABS", "INSTSECRET",
				"CHANGSECRET", "LONG", "token=", "secret=", "#frag", "user:",
			} {
				if strings.Contains(f.Message, forbidden) {
					t.Errorf("risk %s message leaks %q: %q", f.Code, forbidden, f.Message)
				}
			}
			for _, r := range []rune{'\x1b', '\n', '\r', '\t', '\x7f', '\u0085'} {
				if strings.ContainsRune(f.Message, r) {
					t.Errorf("risk %s message contains raw control %U: %q", f.Code, r, f.Message)
				}
			}
		}
		unknown := find(RiskCodeUnknownKey)
		if len(unknown) != 2 {
			t.Errorf("unknown key findings = %+v, want 2", unknown)
		}
		for _, f := range unknown {
			if !strings.Contains(f.Message, `\x1b[31m`) && !strings.Contains(f.Message, `\x0a`) {
				t.Errorf("unknown key message not control-escaped: %q", f.Message)
			}
		}
	})
}

func TestV02ContractRendererBoundsStreamsEscapingAndSecrets(t *testing.T) {
	makeReview := func(t *testing.T, unified string) *Review {
		t.Helper()
		review, err := NewReview(ReviewInput{
			Pkgbase:      "demo",
			Commit:       v02ContractCommitA,
			CommitOrigin: CommitExplicit,
			Files:        []File{{Path: "a.txt", Mode: ModeRegular, SHA256: v02ContractSHA1}},
			Diff:         Diff{Files: []FileDiff{{Path: "a.txt", Unified: unified}}},
		})
		if err != nil {
			t.Fatalf("NewReview: %v", err)
		}
		return review
	}

	t.Run("exact rendered byte boundary and overflow fail closed", func(t *testing.T) {
		probe := v02ContractRender(t, makeReview(t, "x\n"))
		baseLen := len(probe) - len("x\n")
		targetLen := MaxReviewBytes - baseLen
		if targetLen <= 0 {
			t.Fatalf("invalid computed target length %d", targetLen)
		}
		exactUnified := strings.Repeat("x", targetLen-1) + "\n"
		exact := makeReview(t, exactUnified)
		var buf bytes.Buffer
		if err := exact.RenderText(&buf); err != nil {
			t.Fatalf("RenderText at exact limit: %v", err)
		}
		if buf.Len() != MaxReviewBytes {
			t.Fatalf("rendered length = %d, want %d", buf.Len(), MaxReviewBytes)
		}
		overflow := makeReview(t, strings.Repeat("x", targetLen)+"\n")
		buf.Reset()
		if err := overflow.RenderText(&buf); !errors.Is(err, ErrReviewTooLarge) {
			t.Fatalf("RenderText over limit error = %v, want ErrReviewTooLarge", err)
		}
		if buf.Len() != 0 {
			t.Fatalf("overflow RenderText wrote partial output of %d bytes", buf.Len())
		}
	})

	t.Run("short and erroring writers", func(t *testing.T) {
		review := makeReview(t, "+line\n")
		short := &v02ContractShortWriter{limit: 1}
		if err := review.RenderText(short); !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("RenderText(short writer) error = %v, want io.ErrShortWrite", err)
		}
		if short.wrote != 1 {
			t.Fatalf("short writer received %d bytes, want 1", short.wrote)
		}
		shortZero := &v02ContractShortWriter{}
		if err := review.RenderText(shortZero); !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("RenderText(zero-byte writer) error = %v, want io.ErrShortWrite", err)
		}
		sinkErr := errors.New("sink failed")
		errWriter := &v02ContractErrWriter{err: sinkErr}
		if err := review.RenderText(errWriter); !errors.Is(err, sinkErr) {
			t.Fatalf("RenderText(error writer) error = %v, want wrapped sink error", err)
		}
		if errWriter.wrote == 0 {
			t.Fatal("error writer received no bytes")
		}
	})

	t.Run("writes only to supplied writer", func(t *testing.T) {
		review := makeReview(t, "+line\n")
		stdoutFile, err := os.CreateTemp(t.TempDir(), "stdout")
		if err != nil {
			t.Fatalf("CreateTemp stdout: %v", err)
		}
		stderrFile, err := os.CreateTemp(t.TempDir(), "stderr")
		if err != nil {
			stdoutFile.Close()
			t.Fatalf("CreateTemp stderr: %v", err)
		}
		oldStdout, oldStderr := os.Stdout, os.Stderr
		os.Stdout, os.Stderr = stdoutFile, stderrFile
		var buf bytes.Buffer
		renderErr := review.RenderText(&buf)
		os.Stdout, os.Stderr = oldStdout, oldStderr
		_ = stdoutFile.Close()
		_ = stderrFile.Close()
		if renderErr != nil {
			t.Fatalf("RenderText: %v", renderErr)
		}
		if buf.Len() == 0 {
			t.Fatal("supplied writer received no output")
		}
		for name, path := range map[string]string{"stdout": stdoutFile.Name(), "stderr": stderrFile.Name()} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatalf("Stat %s: %v", name, err)
			}
			if info.Size() != 0 {
				t.Errorf("RenderText wrote %d bytes to %s", info.Size(), name)
			}
		}
	})

	t.Run("escaping across all fields and no risk secret leakage", func(t *testing.T) {
		info, err := aurbuild.ParseSRCINFO(strings.NewReader(
			"pkgbase = demo\n" +
				"pkgver = 1.0\n" +
				"pkgrel = 1\n" +
				"source = git+https://user:supersecret@example.com/repo.git?token=QUERYSECRET#fragmentsecret\n" +
				"source = /opt/local?token=LOCALSECRET\n" +
				"md5sums = SKIP\n",
		))
		if err != nil {
			t.Fatalf("ParseSRCINFO: %v", err)
		}
		files := []File{{Path: "a.txt", Mode: ModeRegular, SHA256: v02ContractSHA2}}
		contents := map[string][]byte{"a.txt": []byte("safe\x1b[31mred\x1b[0m\r\nend\n")}
		diff, err := DiffFiles(nil, files, nil, contents, DefaultDiffOptions())
		if err != nil {
			t.Fatalf("DiffFiles: %v", err)
		}
		risks := HighlightRisks(RiskInput{Files: files, Contents: contents, SRCINFO: info})
		risks = append(risks, RiskFinding{
			Code:     "manual\x1b",
			Severity: RiskSeverityLow,
			Path:     "bad\x1b[31m\npath",
			Line:     1,
			Message:  "manual\r\nFAKE",
		})
		diff.Files[0].Omitted = "omitted\x1b[31m\r\nFAKE"
		review, err := NewReview(ReviewInput{
			Pkgbase:      "demo",
			Commit:       v02ContractCommitA,
			CommitOrigin: CommitExplicit,
			Files:        files,
			Diff:         diff,
			Risks:        risks,
			SRCINFO:      info,
			Warnings:     []ScanWarning{{Code: "warn\x1b", Message: "warning\r\nFAKE"}},
		})
		if err != nil {
			t.Fatalf("NewReview: %v", err)
		}
		out := v02ContractRender(t, review)
		for _, forbidden := range []string{
			"supersecret", "QUERYSECRET", "fragmentsecret", "LOCALSECRET",
			"user:", "token=", "?token",
		} {
			if strings.Contains(out, forbidden) {
				t.Errorf("rendered review leaks secret %q:\n%s", forbidden, out)
			}
		}
		for _, r := range []rune{'\x1b', '\r', '\x07', '\x7f', '\u0085'} {
			if strings.ContainsRune(out, r) {
				t.Errorf("rendered review contains raw control %U:\n%q", r, out)
			}
		}
		for _, want := range []string{
			`git+https://example.com/repo.git`,
			`/opt/local`,
			`safe\x1b[31mred\x1b[0m\x0d`,
			`bad\x1b[31m\x0apath`,
			`manual\x0d\x0aFAKE`,
			`omitted\x1b[31m\x0d\x0aFAKE`,
			`warning\x0d\x0aFAKE`,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("rendered review missing escaped/redacted form %q:\n%s", want, out)
			}
		}
	})
}

func TestV02ContractReviewImmutableDeepCopies(t *testing.T) {
	priorFiles := []File{{Path: "old.txt", Mode: ModeRegular, SHA256: v02ContractSHA1}}
	currentFiles := []File{{Path: "new.txt", Mode: ModeExecutable, SHA256: v02ContractSHA2}}
	currentFile := currentFiles[0]
	diff := Diff{Files: []FileDiff{{
		Path:    "new.txt",
		Changes: []Change{{Kind: ChangeAdded, Path: "new.txt", Current: &currentFile}},
		Unified: "--- /dev/null\n+++ b/new.txt\n",
	}}}
	risks := []RiskFinding{{Code: "c", Severity: RiskSeverityMedium, Path: "new.txt", Message: "msg"}}
	warnings := []ScanWarning{{Code: "w", Message: "warn"}}
	srcinfo := &aurbuild.SRCINFO{
		Pkgbase: "demo",
		Pkgver:  "1",
		Pkgrel:  "1",
		Packages: []aurbuild.Package{{
			Name:    "demo",
			Depends: []string{"glibc"},
			Unknown: map[string][]string{"k": {"v"}},
		}},
		Depends: []string{"base"},
		Unknown: map[string][]string{"x": {"y"}},
	}
	review, err := NewReview(ReviewInput{
		Pkgbase:      "demo",
		Commit:       v02ContractCommitA,
		CommitOrigin: CommitExplicit,
		Files:        currentFiles,
		PriorCommit:  v02ContractCommitB,
		PriorFiles:   priorFiles,
		Diff:         diff,
		Risks:        risks,
		Warnings:     warnings,
		SRCINFO:      srcinfo,
	})
	if err != nil {
		t.Fatalf("NewReview: %v", err)
	}
	before := v02ContractRender(t, review)

	priorFiles[0].Path = "mutated-old.txt"
	currentFiles[0].Path = "mutated-new.txt"
	currentFile.SHA256 = v02ContractSHA3
	diff.Files[0].Unified = "mutated unified"
	diff.Files[0].Changes[0].Current.Path = "mutated-pointer.txt"
	risks[0].Message = "mutated risk"
	warnings[0].Message = "mutated warning"
	srcinfo.Pkgbase = "mutated"
	srcinfo.Packages[0].Name = "mutated-pkg"
	srcinfo.Packages[0].Depends[0] = "mutated-dep"
	srcinfo.Packages[0].Unknown["k"][0] = "mutated-unknown"
	srcinfo.Depends[0] = "mutated-base-dep"
	srcinfo.Unknown["x"][0] = "mutated-base-unknown"

	if after := v02ContractRender(t, review); after != before {
		t.Fatalf("review changed after caller mutations:\nbefore:\n%s\nafter:\n%s", before, after)
	}

	gotFiles := review.Files()
	gotFiles[0].Path = "getter-mutated.txt"
	gotPrior := review.PriorFiles()
	gotPrior[0].Path = "getter-mutated-old.txt"
	gotDiff := review.Diff()
	gotDiff.Files[0].Unified = "getter-mutated unified"
	gotDiff.Files[0].Changes[0].Current.Path = "getter-mutated-pointer.txt"
	gotRisks := review.Risks()
	gotRisks[0].Message = "getter-mutated risk"
	gotWarnings := review.Warnings()
	gotWarnings[0].Message = "getter-mutated warning"

	if after := v02ContractRender(t, review); after != before {
		t.Fatalf("review changed after getter mutations:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if review.Files()[0].Path != "new.txt" || review.PriorFiles()[0].Path != "old.txt" ||
		review.Diff().Files[0].Changes[0].Current.Path != "new.txt" ||
		review.Risks()[0].Message != "msg" || review.Warnings()[0].Message != "warn" {
		t.Fatal("getters did not return independent defensive copies")
	}
}
