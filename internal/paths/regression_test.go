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
