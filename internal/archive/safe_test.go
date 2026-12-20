package archive

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type tarFixture struct {
	name string
	typ  byte
	mode int64
	link string
	body []byte
}

func buildTar(t *testing.T, entries ...tarFixture) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		mode := e.mode
		if mode == 0 {
			if e.typ == tar.TypeDir {
				mode = 0o755
			} else {
				mode = 0o644
			}
		}
		h := &tar.Header{
			Name:     e.name,
			Typeflag: e.typ,
			Mode:     mode,
			Linkname: e.link,
			ModTime:  time.Unix(1700000000, 0),
		}
		switch e.typ {
		case tar.TypeReg, tar.TypeRegA:
			h.Size = int64(len(e.body))
		case tar.TypeChar, tar.TypeBlock:
			h.Devmajor = 1
			h.Devminor = 3
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatalf("write tar header %q (type %d): %v", e.name, e.typ, err)
		}
		if len(e.body) > 0 && (e.typ == tar.TypeReg || e.typ == tar.TypeRegA) {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("write tar body %q: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}
	return buf.Bytes()
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatalf("write gzip data: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close gzip writer: %v", err)
	}
	return buf.Bytes()
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %q: %v", path, err)
	}
	return string(b)
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %q: %v", dir, err)
	}
	if len(entries) != 0 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("directory %q is not empty: %v", dir, names)
	}
}

func assertNotExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("path %q should not exist, Lstat err = %v", path, err)
	}
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %q: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("mode of %q = %04o, want %04o", path, got, want)
	}
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		t.Fatalf("mode of %q retains special bits: %v", path, info.Mode())
	}
}

func TestSHA256Helpers(t *testing.T) {
	const (
		emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
		abcHash   = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	)
	if got := SHA256String(""); got != emptyHash {
		t.Fatalf("SHA256String(empty) = %s, want %s", got, emptyHash)
	}
	if got := SHA256String("abc"); got != abcHash {
		t.Fatalf("SHA256String(abc) = %s, want %s", got, abcHash)
	}
	got, err := SHA256Reader(strings.NewReader("abc"))
	if err != nil || got != abcHash {
		t.Fatalf("SHA256Reader(abc) = %q, %v; want %q, nil", got, err, abcHash)
	}

	file := filepath.Join(t.TempDir(), "payload.bin")
	if err := os.WriteFile(file, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = SHA256File(file)
	if err != nil || got != abcHash {
		t.Fatalf("SHA256File = %q, %v; want %q, nil", got, err, abcHash)
	}

	for _, tc := range []struct {
		name     string
		actual   string
		expected string
		want     bool
	}{
		{"string match", "abc", abcHash, true},
		{"string match uppercase", "abc", strings.ToUpper(abcHash), true},
		{"string mismatch", "abc", strings.Repeat("0", 64), false},
		{"empty string match", "", emptyHash, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ok, err := VerifySHA256String(tc.actual, tc.expected)
			if err != nil {
				t.Fatalf("VerifySHA256String error: %v", err)
			}
			if ok != tc.want {
				t.Fatalf("VerifySHA256String = %v, want %v", ok, tc.want)
			}
		})
	}

	ok, err := VerifySHA256File(file, abcHash)
	if err != nil || !ok {
		t.Fatalf("VerifySHA256File match = %v, %v", ok, err)
	}
	ok, err = VerifySHA256File(file, strings.Repeat("0", 64))
	if err != nil || ok {
		t.Fatalf("VerifySHA256File mismatch = %v, %v; want false, nil", ok, err)
	}
	ok, err = VerifySHA256(strings.NewReader("abc"), abcHash)
	if err != nil || !ok {
		t.Fatalf("VerifySHA256 match = %v, %v", ok, err)
	}
	ok, err = VerifySHA256(strings.NewReader("abc"), strings.Repeat("1", 64))
	if err != nil || ok {
		t.Fatalf("VerifySHA256 mismatch = %v, %v; want false, nil", ok, err)
	}

	ok, err = EqualSHA256Hex(abcHash, strings.ToUpper(abcHash))
	if err != nil || !ok {
		t.Fatalf("EqualSHA256Hex case-insensitive match = %v, %v", ok, err)
	}
	ok, err = EqualSHA256Hex(abcHash, strings.Repeat("0", 64))
	if err != nil || ok {
		t.Fatalf("EqualSHA256Hex mismatch = %v, %v; want false, nil", ok, err)
	}

	for _, bad := range []string{"", abcHash[:63], abcHash + "0", strings.Repeat("z", 64), " " + abcHash[1:]} {
		if _, err := VerifySHA256String("abc", bad); !errors.Is(err, ErrInvalidChecksum) {
			t.Fatalf("VerifySHA256String with malformed checksum %q: err = %v, want ErrInvalidChecksum", bad, err)
		}
		if _, err := EqualSHA256Hex(bad, abcHash); !errors.Is(err, ErrInvalidChecksum) {
			t.Fatalf("EqualSHA256Hex with malformed checksum %q: err = %v, want ErrInvalidChecksum", bad, err)
		}
	}
	if _, err := VerifySHA256File(filepath.Join(t.TempDir(), "missing"), abcHash); err == nil {
		t.Fatal("VerifySHA256File on missing file unexpectedly succeeded")
	}
}

func TestValidateEntryPath(t *testing.T) {
	valid := []struct {
		name string
		typ  byte
		want []string
	}{
		{"file.txt", tar.TypeReg, []string{"file.txt"}},
		{"a/b/c.txt", tar.TypeReg, []string{"a", "b", "c.txt"}},
		{"a/", tar.TypeDir, []string{"a"}},
		{"a/b/", tar.TypeDir, []string{"a", "b"}},
	}
	for _, tc := range valid {
		parts, err := validateEntryPath(tc.name, tc.typ)
		if err != nil {
			t.Fatalf("validateEntryPath(%q) error: %v", tc.name, err)
		}
		if strings.Join(parts, "/") != strings.Join(tc.want, "/") {
			t.Fatalf("validateEntryPath(%q) = %v, want %v", tc.name, parts, tc.want)
		}
	}

	deep := strings.Repeat("d/", maxPathDepth+1) + "file"
	invalid := []struct {
		name string
		typ  byte
	}{
		{"", tar.TypeReg},
		{"bad\x00name", tar.TypeReg},
		{"bad\nname", tar.TypeReg},
		{"bad\tname", tar.TypeReg},
		{"/etc/passwd", tar.TypeReg},
		{"\\windows\\system32\\x", tar.TypeReg},
		{"C:/Windows/x", tar.TypeReg},
		{"../escape.txt", tar.TypeReg},
		{"a/../../escape.txt", tar.TypeReg},
		{"./file.txt", tar.TypeReg},
		{"a/./file.txt", tar.TypeReg},
		{"a//b.txt", tar.TypeReg},
		{"%2e%2e/escape.txt", tar.TypeReg},
		{"a/%2fescape.txt", tar.TypeReg},
		{"a/%5Cescape.txt", tar.TypeReg},
		{"a/%2E%2E/escape.txt", tar.TypeReg},
		{"bad\xffname", tar.TypeReg},
		{"bad\u0085name", tar.TypeReg},
		{"a/", tar.TypeReg},
		{"a//", tar.TypeDir},
		{"dir/.", tar.TypeDir},
		{strings.Repeat("a", maxComponentBytes+1), tar.TypeReg},
		{strings.Repeat("a", maxPathBytes+1), tar.TypeReg},
		{deep, tar.TypeReg},
	}
	for _, tc := range invalid {
		parts, err := validateEntryPath(tc.name, tc.typ)
		if err == nil {
			t.Fatalf("validateEntryPath(%q) = %v, nil; want ErrInvalidPath", tc.name, parts)
		}
		if !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("validateEntryPath(%q) error = %v, want ErrInvalidPath", tc.name, err)
		}
	}
}

func TestExtractTarNestedFilesAndModes(t *testing.T) {
	archive := buildTar(t,
		tarFixture{name: "a/", typ: tar.TypeDir, mode: 0o777},
		tarFixture{name: "a/b/c.txt", typ: tar.TypeReg, mode: 0o600, body: []byte("hello")},
		tarFixture{name: "a/run.sh", typ: tar.TypeReg, mode: 0o4755, body: []byte("#!/bin/sh\n")},
		tarFixture{name: "implicit/deep/file.txt", typ: tar.TypeReg, mode: 0o666, body: []byte("deep")},
	)

	t.Run("default modes sanitize archive metadata", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "out")
		if err := ExtractTar(bytes.NewReader(archive), dest, Options{}); err != nil {
			t.Fatalf("ExtractTar: %v", err)
		}
		if got := readFile(t, filepath.Join(dest, "a", "b", "c.txt")); got != "hello" {
			t.Fatalf("a/b/c.txt = %q, want hello", got)
		}
		if got := readFile(t, filepath.Join(dest, "a", "run.sh")); got != "#!/bin/sh\n" {
			t.Fatalf("a/run.sh = %q", got)
		}
		if got := readFile(t, filepath.Join(dest, "implicit", "deep", "file.txt")); got != "deep" {
			t.Fatalf("implicit/deep/file.txt = %q, want deep", got)
		}
		assertMode(t, filepath.Join(dest, "a"), 0o755)
		assertMode(t, filepath.Join(dest, "a", "b"), 0o755)
		assertMode(t, filepath.Join(dest, "implicit"), 0o755)
		assertMode(t, filepath.Join(dest, "implicit", "deep"), 0o755)
		assertMode(t, filepath.Join(dest, "a", "b", "c.txt"), 0o644)
		assertMode(t, filepath.Join(dest, "a", "run.sh"), 0o644)
		assertMode(t, filepath.Join(dest, "implicit", "deep", "file.txt"), 0o644)
	})

	t.Run("preserve executable only normalizes exec bit", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "out")
		if err := ExtractTar(bytes.NewReader(archive), dest, Options{PreserveExecutable: true}); err != nil {
			t.Fatalf("ExtractTar: %v", err)
		}
		assertMode(t, filepath.Join(dest, "a"), 0o755)
		assertMode(t, filepath.Join(dest, "a", "run.sh"), 0o755)
		assertMode(t, filepath.Join(dest, "a", "b", "c.txt"), 0o644)
		assertMode(t, filepath.Join(dest, "implicit", "deep", "file.txt"), 0o644)
	})
}

func TestExtractTarGz(t *testing.T) {
	payload := buildTar(t,
		tarFixture{name: "nested/", typ: tar.TypeDir},
		tarFixture{name: "nested/file.txt", typ: tar.TypeReg, body: []byte("gzip payload")},
	)
	dest := filepath.Join(t.TempDir(), "out")
	if err := ExtractTarGz(bytes.NewReader(gzipBytes(t, payload)), dest, Options{}); err != nil {
		t.Fatalf("ExtractTarGz: %v", err)
	}
	if got := readFile(t, filepath.Join(dest, "nested", "file.txt")); got != "gzip payload" {
		t.Fatalf("nested/file.txt = %q, want gzip payload", got)
	}

	badDest := filepath.Join(t.TempDir(), "bad")
	if err := ExtractTarGz(strings.NewReader("not a gzip stream"), badDest, Options{}); err == nil {
		t.Fatal("ExtractTarGz accepted invalid gzip data")
	}
	assertNotExist(t, filepath.Join(badDest, "nested", "file.txt"))
}

func TestExtractTarRejectsUnsafePaths(t *testing.T) {
	cases := []struct {
		name string
	}{
		{"empty-name"},
		{"parent-traversal"},
		{"nested-traversal"},
		{"absolute-path"},
		{"unc-like-path"},
		{"double-slash"},
		{"dot-prefix"},
		{"dot-component"},
		{"backslash-traversal"},
		{"drive-prefixed"},
		{"encoded-traversal"},
		{"encoded-slash"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			dest := filepath.Join(base, "dest")
			if err := os.MkdirAll(dest, 0o755); err != nil {
				t.Fatal(err)
			}

			name := ""
			switch tc.name {
			case "empty-name":
				name = ""
			case "parent-traversal":
				name = "../escaped.txt"
			case "nested-traversal":
				name = "a/../../escaped.txt"
			case "absolute-path":
				name = filepath.Join(base, "abs-escaped.txt")
			case "unc-like-path":
				name = "//server/share/escaped.txt"
			case "double-slash":
				name = "a//b.txt"
			case "dot-prefix":
				name = "./dot.txt"
			case "dot-component":
				name = "a/./b.txt"
			case "backslash-traversal":
				name = "a\\..\\escaped.txt"
			case "drive-prefixed":
				name = "C:/drive.txt"
			case "encoded-traversal":
				name = "%2e%2e/escaped.txt"
			case "encoded-slash":
				name = "a/%2fescaped.txt"
			}

			archive := buildTar(t, tarFixture{name: name, typ: tar.TypeReg, body: []byte("escape")})
			err := ExtractTar(bytes.NewReader(archive), dest, Options{})
			if err == nil {
				t.Fatalf("ExtractTar accepted unsafe entry name %q", name)
			}
			if !errors.Is(err, ErrInvalidPath) {
				t.Fatalf("ExtractTar error = %v, want ErrInvalidPath", err)
			}
			assertEmptyDir(t, dest)
			assertNotExist(t, filepath.Join(base, "escaped.txt"))
			assertNotExist(t, filepath.Join(base, "abs-escaped.txt"))
		})
	}
}

func TestExtractTarRejectsUnsupportedEntries(t *testing.T) {
	cases := []struct {
		name string
		typ  byte
		link string
	}{
		{"symlink", tar.TypeSymlink, "target"},
		{"hardlink", tar.TypeLink, "target"},
		{"character-device", tar.TypeChar, ""},
		{"block-device", tar.TypeBlock, ""},
		{"fifo", tar.TypeFifo, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "out")
			archive := buildTar(t, tarFixture{
				name: "entry",
				typ:  tc.typ,
				link: tc.link,
				mode: 0o644,
			})
			err := ExtractTar(bytes.NewReader(archive), dest, Options{})
			if err == nil {
				t.Fatalf("ExtractTar accepted %s entry", tc.name)
			}
			if !errors.Is(err, ErrUnsupportedEntry) {
				t.Fatalf("ExtractTar error = %v, want ErrUnsupportedEntry", err)
			}
			assertEmptyDir(t, dest)
		})
	}
}

func TestExtractTarResourceLimits(t *testing.T) {
	fileA := tarFixture{name: "a.txt", typ: tar.TypeReg, body: []byte("abcd")}
	fileB := tarFixture{name: "b.txt", typ: tar.TypeReg, body: []byte("efgh")}
	fileC := tarFixture{name: "c.txt", typ: tar.TypeReg, body: []byte("i")}
	bigFile := tarFixture{name: "big.txt", typ: tar.TypeReg, body: []byte("12345")}

	cases := []struct {
		name      string
		entries   []tarFixture
		opts      Options
		wantErr   error
		wantFiles map[string]string
	}{
		{
			name:    "max files exceeded",
			entries: []tarFixture{fileA, fileB},
			opts:    Options{MaxFiles: 1},
			wantErr: ErrLimitExceeded,
		},
		{
			name:    "max file size exceeded",
			entries: []tarFixture{bigFile},
			opts:    Options{MaxFiles: 10, MaxTotalBytes: 100, MaxFileSize: 4},
			wantErr: ErrLimitExceeded,
		},
		{
			name:    "max total exceeded after first file",
			entries: []tarFixture{fileA, fileB},
			opts:    Options{MaxFiles: 10, MaxTotalBytes: 6, MaxFileSize: 10},
			wantErr: ErrLimitExceeded,
		},
		{
			name:    "max total exceeded on third file",
			entries: []tarFixture{fileA, fileB, fileC},
			opts:    Options{MaxFiles: 10, MaxTotalBytes: 8, MaxFileSize: 10},
			wantErr: ErrLimitExceeded,
		},
		{
			name:    "exact limits accepted",
			entries: []tarFixture{fileA, fileB},
			opts:    Options{MaxFiles: 2, MaxTotalBytes: 8, MaxFileSize: 4},
			wantFiles: map[string]string{
				"a.txt": "abcd",
				"b.txt": "efgh",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "out")
			archive := buildTar(t, tc.entries...)
			err := ExtractTar(bytes.NewReader(archive), dest, tc.opts)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ExtractTar error = %v, want %v", err, tc.wantErr)
				}
				assertEmptyDir(t, dest)
				return
			}
			if err != nil {
				t.Fatalf("ExtractTar: %v", err)
			}
			for name, want := range tc.wantFiles {
				if got := readFile(t, filepath.Join(dest, name)); got != want {
					t.Fatalf("%s = %q, want %q", name, got, want)
				}
			}
		})
	}

	t.Run("negative limits rejected before destination write", func(t *testing.T) {
		base := t.TempDir()
		dest := filepath.Join(base, "out")
		archive := buildTar(t, fileA)
		for _, opts := range []Options{
			{MaxFiles: -1},
			{MaxTotalBytes: -1},
			{MaxFileSize: -1},
		} {
			if err := ExtractTar(bytes.NewReader(archive), dest, opts); err == nil {
				t.Fatalf("ExtractTar with %+v unexpectedly succeeded", opts)
			}
			assertNotExist(t, dest)
		}
	})
}

func TestExtractTarRejectsSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	dest := filepath.Join(base, "dest")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dest, "link")); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	archive := buildTar(t, tarFixture{name: "link/escaped.txt", typ: tar.TypeReg, body: []byte("bad")})
	err := ExtractTar(bytes.NewReader(archive), dest, Options{})
	if err == nil || !errors.Is(err, ErrUnsafeDestination) {
		t.Fatalf("ExtractTar through symlink parent error = %v, want ErrUnsafeDestination", err)
	}
	assertNotExist(t, filepath.Join(outside, "escaped.txt"))
	if _, err := os.Lstat(filepath.Join(dest, "link")); err != nil {
		t.Fatalf("pre-existing symlink was removed: %v", err)
	}

	// A symlink nested under a real directory must also be rejected.
	if err := os.Mkdir(filepath.Join(dest, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dest, "a", "link")); err != nil {
		t.Fatalf("create nested symlink: %v", err)
	}
	nested := buildTar(t, tarFixture{name: "a/link/escaped.txt", typ: tar.TypeReg, body: []byte("bad")})
	err = ExtractTar(bytes.NewReader(nested), dest, Options{})
	if err == nil || !errors.Is(err, ErrUnsafeDestination) {
		t.Fatalf("ExtractTar through nested symlink error = %v, want ErrUnsafeDestination", err)
	}
	assertNotExist(t, filepath.Join(outside, "escaped.txt"))

	// A final-path symlink must never be overwritten or followed.
	target := filepath.Join(outside, "target.txt")
	if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dest, "final")); err != nil {
		t.Fatalf("create final symlink: %v", err)
	}
	finalArchive := buildTar(t, tarFixture{name: "final", typ: tar.TypeReg, body: []byte("overwrite")})
	err = ExtractTar(bytes.NewReader(finalArchive), dest, Options{})
	if err == nil || !errors.Is(err, ErrUnsafeDestination) {
		t.Fatalf("ExtractTar onto symlink error = %v, want ErrUnsafeDestination", err)
	}
	if got := readFile(t, target); got != "original" {
		t.Fatalf("outside target changed to %q", got)
	}
}

func TestExtractTarDoesNotOverwriteExistingFiles(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "out")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "file.txt"), []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive := buildTar(t, tarFixture{name: "file.txt", typ: tar.TypeReg, body: []byte("replacement")})
	err := ExtractTar(bytes.NewReader(archive), dest, Options{})
	if err == nil || !errors.Is(err, ErrUnsafeDestination) {
		t.Fatalf("ExtractTar overwrite error = %v, want ErrUnsafeDestination", err)
	}
	if got := readFile(t, filepath.Join(dest, "file.txt")); got != "original" {
		t.Fatalf("existing file changed to %q", got)
	}
}

func TestExtractTarGzRejectsCorruptStream(t *testing.T) {
	payload := buildTar(t, tarFixture{
		name: "nested/file.txt",
		typ:  tar.TypeReg,
		body: []byte("gzip payload"),
	})
	good := gzipBytes(t, payload)

	t.Run("bad crc trailer", func(t *testing.T) {
		corrupt := append([]byte(nil), good...)
		corrupt[len(corrupt)-5] ^= 0xff
		dest := filepath.Join(t.TempDir(), "out")
		if err := ExtractTarGz(bytes.NewReader(corrupt), dest, Options{}); err == nil {
			t.Fatal("ExtractTarGz accepted a corrupt gzip CRC")
		}
		assertEmptyDir(t, dest)
	})

	t.Run("truncated trailer", func(t *testing.T) {
		truncated := good[:len(good)-8]
		dest := filepath.Join(t.TempDir(), "out")
		if err := ExtractTarGz(bytes.NewReader(truncated), dest, Options{}); err == nil {
			t.Fatal("ExtractTarGz accepted a truncated gzip trailer")
		}
		assertEmptyDir(t, dest)
	})

	t.Run("truncated tar body removes partial file", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "out")
		// Keep the tar header and only part of the file payload.
		truncated := payload[:513]
		if err := ExtractTar(bytes.NewReader(truncated), dest, Options{}); err == nil {
			t.Fatal("ExtractTar accepted a truncated tar entry")
		}
		assertEmptyDir(t, dest)
	})
}

func TestExtractTarCleansUpOnFailure(t *testing.T) {
	t.Run("invalid path cleanup removes earlier entries", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "out")
		archive := buildTar(t,
			tarFixture{name: "dir/ok.txt", typ: tar.TypeReg, body: []byte("ok")},
			tarFixture{name: "../bad.txt", typ: tar.TypeReg, body: []byte("bad")},
		)
		err := ExtractTar(bytes.NewReader(archive), dest, Options{})
		if err == nil || !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("ExtractTar error = %v, want ErrInvalidPath", err)
		}
		assertEmptyDir(t, dest)
	})

	t.Run("unsupported entry cleanup removes earlier entries", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "out")
		archive := buildTar(t,
			tarFixture{name: "safe/nested.txt", typ: tar.TypeReg, body: []byte("ok")},
			tarFixture{name: "link", typ: tar.TypeSymlink, link: "../outside"},
		)
		err := ExtractTar(bytes.NewReader(archive), dest, Options{})
		if err == nil || !errors.Is(err, ErrUnsupportedEntry) {
			t.Fatalf("ExtractTar error = %v, want ErrUnsupportedEntry", err)
		}
		assertEmptyDir(t, dest)
	})

	t.Run("cleanup preserves pre-existing content", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "out")
		preexistingDir := filepath.Join(dest, "existing")
		if err := os.MkdirAll(preexistingDir, 0o755); err != nil {
			t.Fatal(err)
		}
		keep := filepath.Join(preexistingDir, "keep.txt")
		if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		archive := buildTar(t,
			tarFixture{name: "existing/new/nested.txt", typ: tar.TypeReg, body: []byte("new")},
			tarFixture{name: "../bad.txt", typ: tar.TypeReg, body: []byte("bad")},
		)
		err := ExtractTar(bytes.NewReader(archive), dest, Options{})
		if err == nil || !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("ExtractTar error = %v, want ErrInvalidPath", err)
		}
		if got := readFile(t, keep); got != "keep" {
			t.Fatalf("pre-existing keep.txt = %q, want keep", got)
		}
		assertNotExist(t, filepath.Join(preexistingDir, "new"))
	})
}
