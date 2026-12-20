package repodb

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"
)

func samplePackages() []Package {
	return []Package{
		{
			Name:        "alpha",
			Version:     "1.2.3-1",
			Description: "Alpha package",
			Arch:        "x86_64",
			Filename:    "alpha-1.2.3-1-x86_64.pkg.tar.zst",
			Depends:     []string{"glibc>=2.38", "zlib"},
			Provides:    []string{"alpha-lib=1.2.3"},
			Conflicts:   []string{"alpha-old"},
			Replaces:    []string{"alpha-legacy"},
			Size:        4096,
			SHA256:      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			MD5:         "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		},
		{
			Name:        "beta",
			Version:     "0.1-1",
			Description: "Beta package",
			Arch:        "any",
			Filename:    "beta-0.1-1-any.pkg.tar.zst",
			Depends:     []string{"alpha"},
			Provides:    nil,
			Conflicts:   nil,
			Replaces:    nil,
			Size:        128,
			SHA256:      "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
			MD5:         "dddddddddddddddddddddddddddddddd",
		},
	}
}

type archiveEntry struct {
	Header tar.Header
	Body   string
}

func readArchive(t *testing.T, data []byte) []archiveEntry {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer zr.Close()
	if !zr.ModTime.IsZero() {
		t.Fatalf("gzip ModTime = %v, want zero", zr.ModTime)
	}
	tr := tar.NewReader(zr)
	var entries []archiveEntry
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("tar.Next: %v", err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		entries = append(entries, archiveEntry{Header: *hdr, Body: string(body)})
	}
	if err := zr.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return entries
}

func parseDesc(body string) map[string]string {
	fields := map[string]string{}
	blocks := strings.Split(body, "\n\n")
	for _, block := range blocks {
		if block == "" {
			continue
		}
		lines := strings.SplitN(block, "\n", 2)
		key := strings.TrimSuffix(strings.TrimPrefix(lines[0], "%"), "%")
		value := ""
		if len(lines) == 2 {
			value = lines[1]
		}
		fields[key] = value
	}
	return fields
}

func TestBuildSyncDBArchiveContentAndHeaders(t *testing.T) {
	var buf bytes.Buffer
	pkgs := samplePackages()
	if err := BuildSyncDB(&buf, pkgs); err != nil {
		t.Fatalf("BuildSyncDB: %v", err)
	}
	entries := readArchive(t, buf.Bytes())
	// Entries are sorted by <name>-<version>/desc.
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2", len(entries))
	}
	wantNames := []string{"alpha-1.2.3-1/desc", "beta-0.1-1/desc"}
	for i, e := range entries {
		if e.Header.Name != wantNames[i] {
			t.Errorf("entry %d name = %q, want %q", i, e.Header.Name, wantNames[i])
		}
		if e.Header.Typeflag != tar.TypeReg {
			t.Errorf("entry %q Typeflag = %d, want reg", e.Header.Name, e.Header.Typeflag)
		}
		if e.Header.Mode != 0o644 {
			t.Errorf("entry %q Mode = %o, want 644", e.Header.Name, e.Header.Mode)
		}
		if e.Header.Uid != 0 || e.Header.Gid != 0 {
			t.Errorf("entry %q uid/gid = %d/%d, want 0/0", e.Header.Name, e.Header.Uid, e.Header.Gid)
		}
		if !e.Header.ModTime.Equal(time.Unix(0, 0)) {
			t.Errorf("entry %q ModTime = %v, want epoch", e.Header.Name, e.Header.ModTime)
		}
		if e.Header.Format != tar.FormatUSTAR {
			t.Errorf("entry %q Format = %v, want USTAR", e.Header.Name, e.Header.Format)
		}
	}

	alpha := parseDesc(entries[0].Body)
	wantAlpha := map[string]string{
		"NAME":      "alpha",
		"VERSION":   "1.2.3-1",
		"DESC":      "Alpha package",
		"ARCH":      "x86_64",
		"FILENAME":  "alpha-1.2.3-1-x86_64.pkg.tar.zst",
		"CSIZE":     "4096",
		"SHA256SUM": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"MD5SUM":    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"DEPENDS":   "glibc>=2.38 zlib",
		"PROVIDES":  "alpha-lib=1.2.3",
		"CONFLICTS": "alpha-old",
		"REPLACES":  "alpha-legacy",
	}
	if !reflect.DeepEqual(alpha, wantAlpha) {
		t.Errorf("alpha desc fields = %#v, want %#v", alpha, wantAlpha)
	}
	// Header ordering and blank-line separators.
	wantOrder := []string{"%NAME%", "%VERSION%", "%DESC%", "%ARCH%", "%FILENAME%", "%CSIZE%", "%SHA256SUM%", "%MD5SUM%", "%DEPENDS%", "%PROVIDES%", "%CONFLICTS%", "%REPLACES%"}
	last := -1
	for _, key := range wantOrder {
		idx := strings.Index(entries[0].Body, key)
		if idx <= last {
			t.Errorf("field %s out of order or missing in body:\n%s", key, entries[0].Body)
		}
		last = idx
	}
	if !strings.HasSuffix(entries[0].Body, "%REPLACES%\nalpha-legacy\n\n") {
		t.Errorf("body does not end with blank-line separated REPLACES field: %q", entries[0].Body)
	}

	beta := parseDesc(entries[1].Body)
	wantBeta := map[string]string{
		"NAME":      "beta",
		"VERSION":   "0.1-1",
		"DESC":      "Beta package",
		"ARCH":      "any",
		"FILENAME":  "beta-0.1-1-any.pkg.tar.zst",
		"CSIZE":     "128",
		"SHA256SUM": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		"MD5SUM":    "dddddddddddddddddddddddddddddddd",
		"DEPENDS":   "alpha",
		"PROVIDES":  "",
		"CONFLICTS": "",
		"REPLACES":  "",
	}
	if !reflect.DeepEqual(beta, wantBeta) {
		t.Errorf("beta desc fields = %#v, want %#v", beta, wantBeta)
	}
}

func TestBuildSyncDBDeterministicAndOrderIndependent(t *testing.T) {
	pkgs := samplePackages()
	var a, b, c bytes.Buffer
	if err := BuildSyncDB(&a, pkgs); err != nil {
		t.Fatalf("first build: %v", err)
	}
	if err := BuildSyncDB(&b, pkgs); err != nil {
		t.Fatalf("second build: %v", err)
	}
	reversed := []Package{pkgs[1], pkgs[0]}
	if err := BuildSyncDB(&c, reversed); err != nil {
		t.Fatalf("reversed build: %v", err)
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("repeated builds produced different bytes")
	}
	if !bytes.Equal(a.Bytes(), c.Bytes()) {
		t.Fatal("package input order affected archive bytes")
	}
	// gzip header mtime must be zero for reproducibility.
	if len(a.Bytes()) < 10 {
		t.Fatal("archive too short")
	}
	for i := 4; i < 8; i++ {
		if a.Bytes()[i] != 0 {
			t.Fatalf("gzip header mtime byte %d = %d, want 0", i, a.Bytes()[i])
		}
	}
}

func TestBuildSyncDBEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := BuildSyncDB(&buf, nil); err != nil {
		t.Fatalf("BuildSyncDB(empty): %v", err)
	}
	if entries := readArchive(t, buf.Bytes()); len(entries) != 0 {
		t.Fatalf("got %d entries, want 0", len(entries))
	}
}

func TestDescForEmptyFields(t *testing.T) {
	got := string(DescFor(Package{Name: "x", Version: "1", Arch: "any", Filename: "x.pkg"}))
	for _, key := range []string{"%NAME%", "%VERSION%", "%DESC%", "%ARCH%", "%FILENAME%", "%CSIZE%", "%SHA256SUM%", "%MD5SUM%", "%DEPENDS%", "%PROVIDES%", "%CONFLICTS%", "%REPLACES%"} {
		if !strings.Contains(got, key+"\n") {
			t.Errorf("missing %s in desc:\n%s", key, got)
		}
	}
}

func TestBuildSyncDBRejectsInvalidPackages(t *testing.T) {
	base := Package{Name: "ok", Version: "1-1", Arch: "any", Filename: "ok-1-1-any.pkg.tar.zst", Size: 1}
	cases := []struct {
		name string
		mod  func(*Package)
	}{
		{"empty name", func(p *Package) { p.Name = "" }},
		{"empty version", func(p *Package) { p.Version = "" }},
		{"empty arch", func(p *Package) { p.Arch = "" }},
		{"empty filename", func(p *Package) { p.Filename = "" }},
		{"name slash", func(p *Package) { p.Name = "a/b" }},
		{"name traversal", func(p *Package) { p.Name = ".." }},
		{"version slash", func(p *Package) { p.Version = "1/../../x" }},
		{"version backslash", func(p *Package) { p.Version = `1\..\x` }},
		{"filename traversal", func(p *Package) { p.Filename = "../evil" }},
		{"filename newline", func(p *Package) { p.Filename = "a\n%NAME% b" }},
		{"description newline", func(p *Package) { p.Description = "line1\nline2" }},
		{"description NUL", func(p *Package) { p.Description = "a\x00b" }},
		{"dependency newline", func(p *Package) { p.Depends = []string{"a\nb"} }},
		{"dependency empty", func(p *Package) { p.Provides = []string{""} }},
		{"conflict control", func(p *Package) { p.Conflicts = []string{"a\x01b"} }},
		{"replace NUL", func(p *Package) { p.Replaces = []string{"a\x00b"} }},
		{"negative size", func(p *Package) { p.Size = -1 }},
		{"sha256 newline", func(p *Package) { p.SHA256 = "ab\ncd" }},
		{"md5 newline", func(p *Package) { p.MD5 = "ab\rcd" }},
		{"too long entry name", func(p *Package) { p.Name = strings.Repeat("a", 96) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := base
			tc.mod(&p)
			var buf bytes.Buffer
			if err := BuildSyncDB(&buf, []Package{p}); err == nil {
				t.Fatalf("BuildSyncDB accepted invalid package %#v", p)
			}
			if buf.Len() != 0 {
				t.Errorf("wrote %d bytes on rejected input, want 0", buf.Len())
			}
		})
	}
}

func TestBuildSyncDBRejectsDuplicateAndNil(t *testing.T) {
	p := Package{Name: "dup", Version: "1-1", Arch: "any", Filename: "dup.pkg"}
	var buf bytes.Buffer
	if err := BuildSyncDB(&buf, []Package{p, p}); err == nil {
		t.Fatal("expected duplicate entry error")
	}
	if err := BuildSyncDB(nil, []Package{p}); err == nil {
		t.Fatal("expected nil writer error")
	}
}

type failWriter struct {
	remaining int
	err       error
}

func (f *failWriter) Write(p []byte) (int, error) {
	if len(p) <= f.remaining {
		f.remaining -= len(p)
		return len(p), nil
	}
	n := f.remaining
	f.remaining = 0
	return n, f.err
}

func TestBuildSyncDBPropagatesWriteError(t *testing.T) {
	wantErr := errors.New("disk full")
	err := BuildSyncDB(&failWriter{remaining: 4, err: wantErr}, samplePackages())
	if err == nil {
		t.Fatal("expected error from failing writer")
	}
	if !errors.Is(err, wantErr) {
		t.Errorf("error = %v, want wrapping %v", err, wantErr)
	}
}
