//go:build linux

package externalsource

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func makeLocalRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatalf("chmod root: %v", err)
	}
	return root
}

func writeLocalFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func TestLocalReaderReadsContainedRegularFile(t *testing.T) {
	reader := NewLocalReader()
	if reader == nil {
		t.Fatal("NewLocalReader returned nil")
	}
	root := makeLocalRoot(t)
	content := []byte(`{"schema":"pscku.manifest.v1"}`)
	writeLocalFile(t, filepath.Join(root, "manifest.json"), content, 0o600)
	writeLocalFile(t, filepath.Join(root, "manifest.json.sig"), []byte("sig-bytes"), 0o600)

	got, err := reader.ReadFile(context.Background(), root, "manifest.json", 1<<20)
	if err != nil {
		t.Fatalf("ReadFile error = %v", err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("ReadFile = %q, want %q", got, content)
	}

	exact, err := reader.ReadFile(context.Background(), root, "manifest.json.sig", 9)
	if err != nil || string(exact) != "sig-bytes" {
		t.Fatalf("exact-limit read = %q, %v", exact, err)
	}
	if _, err := reader.ReadFile(context.Background(), root, "manifest.json.sig", 8); err == nil {
		t.Fatalf("oversize exact-limit read succeeded")
	}
	if _, err := reader.ReadFile(context.Background(), root, "missing.json", 1<<20); err == nil {
		t.Fatalf("missing file read succeeded")
	}
	if _, err := reader.ReadFile(context.Background(), root, "manifest.json", 0); err == nil {
		t.Fatalf("zero maxBytes read succeeded")
	}

	// A world-readable (non-writable) root owned by the caller is accepted.
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadFile(context.Background(), root, "manifest.json", 1<<20); err != nil {
		t.Fatalf("0755 root read error = %v", err)
	}
}

func TestLocalReaderRejectsInvalidRootAndName(t *testing.T) {
	reader := LocalFilesystem{}
	root := makeLocalRoot(t)
	writeLocalFile(t, filepath.Join(root, "manifest.json"), []byte("x"), 0o600)

	invalidRoots := []string{
		"",
		"/",
		"relative/path",
		"/a/../b",
		root + "/",
		"/a\x00b",
		"/a\x01b",
		`/a\b`,
		root + "/./sub",
	}
	for _, r := range invalidRoots {
		if _, err := reader.ReadFile(context.Background(), r, "manifest.json", 1<<20); err == nil {
			t.Fatalf("invalid root %q accepted", r)
		}
	}
	invalidNames := []string{
		"",
		".",
		"..",
		"a/b",
		"/manifest.json",
		"sub/manifest.json",
		`a\b`,
		"manifest.json\x00",
		"bad\nname",
		strings.Repeat("a", 256),
	}
	for _, n := range invalidNames {
		if _, err := reader.ReadFile(context.Background(), root, n, 1<<20); err == nil {
			t.Fatalf("invalid name %q accepted", n)
		}
	}
}

func TestLocalReaderRejectsSymlinks(t *testing.T) {
	reader := LocalFilesystem{}
	parent := makeLocalRoot(t)
	realRoot := filepath.Join(parent, "real")
	if err := os.Mkdir(realRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	writeLocalFile(t, filepath.Join(realRoot, "manifest.json"), []byte("inside"), 0o600)

	// Symlinked root directory.
	linkRoot := filepath.Join(parent, "link-root")
	if err := os.Symlink(realRoot, linkRoot); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadFile(context.Background(), linkRoot, "manifest.json", 1<<20); err == nil {
		t.Fatalf("symlinked root accepted")
	}

	// Symlinked ancestor component.
	realParent := filepath.Join(parent, "real-parent")
	if err := os.Mkdir(filepath.Join(realParent, "sub"), 0o700); err != nil {
		if err := os.Mkdir(realParent, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(realParent, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeLocalFile(t, filepath.Join(realParent, "sub", "manifest.json"), []byte("nested"), 0o600)
	linkParent := filepath.Join(parent, "link-parent")
	if err := os.Symlink(realParent, linkParent); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadFile(context.Background(), filepath.Join(linkParent, "sub"), "manifest.json", 1<<20); err == nil {
		t.Fatalf("symlinked ancestor accepted")
	}

	// Symlinked manifest file inside a valid root.
	outside := filepath.Join(parent, "outside.json")
	writeLocalFile(t, outside, []byte("outside"), 0o600)
	root2 := filepath.Join(parent, "root2")
	if err := os.Mkdir(root2, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root2, "manifest.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadFile(context.Background(), root2, "manifest.json", 1<<20); err == nil {
		t.Fatalf("symlinked manifest accepted")
	}
	got, err := os.ReadFile(outside)
	if err != nil || string(got) != "outside" {
		t.Fatalf("outside target modified: %q, %v", got, err)
	}
}

func TestLocalReaderRejectsNonRegularAndOversize(t *testing.T) {
	reader := LocalFilesystem{}
	root := makeLocalRoot(t)

	if err := os.Mkdir(filepath.Join(root, "manifest.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadFile(context.Background(), root, "manifest.json", 1<<20); err == nil {
		t.Fatalf("directory entry accepted as file")
	}
	if err := os.Remove(filepath.Join(root, "manifest.json")); err != nil {
		t.Fatal(err)
	}

	fifoPath := filepath.Join(root, "manifest.json")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if _, err := reader.ReadFile(context.Background(), root, "manifest.json", 1<<20); err == nil {
		t.Fatalf("fifo entry accepted as file")
	}
	if err := os.Remove(fifoPath); err != nil {
		t.Fatal(err)
	}

	writeLocalFile(t, fifoPath, []byte("0123456789"), 0o600)
	if _, err := reader.ReadFile(context.Background(), root, "manifest.json", 9); err == nil {
		t.Fatalf("oversize file accepted")
	}
	got, err := reader.ReadFile(context.Background(), root, "manifest.json", 10)
	if err != nil || string(got) != "0123456789" {
		t.Fatalf("exact-size read = %q, %v", got, err)
	}
}

func TestLocalReaderRejectsWritableDirectories(t *testing.T) {
	reader := LocalFilesystem{}
	for _, mode := range []os.FileMode{0o770, 0o707, 0o777} {
		root := makeLocalRoot(t)
		writeLocalFile(t, filepath.Join(root, "manifest.json"), []byte("x"), 0o600)
		t.Cleanup(func() { _ = os.Chmod(root, 0o700) })
		if err := os.Chmod(root, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := reader.ReadFile(context.Background(), root, "manifest.json", 1<<20); err == nil {
			t.Fatalf("root with mode %04o accepted", mode)
		}
	}

	// A non-sticky group/world-writable ancestor must be rejected even when
	// the source root itself is private.
	parent := makeLocalRoot(t)
	pub := filepath.Join(parent, "pub")
	if err := os.Mkdir(pub, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(pub, 0o700) })
	if err := os.Chmod(pub, 0o777); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(pub, "source")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	writeLocalFile(t, filepath.Join(root, "manifest.json"), []byte("x"), 0o600)
	if _, err := reader.ReadFile(context.Background(), root, "manifest.json", 1<<20); err == nil {
		t.Fatalf("world-writable ancestor accepted")
	}
}

func TestLocalReaderContextCancellation(t *testing.T) {
	reader := LocalFilesystem{}
	root := makeLocalRoot(t)
	writeLocalFile(t, filepath.Join(root, "manifest.json"), []byte("x"), 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := reader.ReadFile(ctx, root, "manifest.json", 1<<20)
	if err == nil {
		t.Fatal("canceled context read succeeded")
	}
	if CodeOf(err) != CodeCancelled {
		t.Fatalf("CodeOf(err) = %q, want %q: %v", CodeOf(err), CodeCancelled, err)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error does not wrap context.Canceled: %v", err)
	}
}
