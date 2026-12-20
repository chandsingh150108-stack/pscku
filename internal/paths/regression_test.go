package paths

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRegressionEnsurePrivateDirRejectsWritableIntermediate(t *testing.T) {
	root := t.TempDir()
	ancestor := filepath.Join(root, "pscku")
	if err := os.Mkdir(ancestor, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ancestor, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(filepath.Join(ancestor, "v1", "ops")); err == nil {
		t.Fatal("group/world-writable intermediate directory was accepted")
	}
}

func TestRegressionValidateConfigPathRejectsURISchemes(t *testing.T) {
	for _, bad := range []string{"file:relative.json", "a:b.json", "https://example.invalid/c.json"} {
		if err := ValidateConfigPath(bad); err == nil {
			t.Fatalf("URI-like config path %q accepted", bad)
		}
	}
}
