package externalsource

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func newManagedKeyringDir(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "keyring")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeRingFile(t *testing.T, dir, name string, data []byte, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
	return path
}

func TestPrepareIsolatedKeyringSelectsCopiesAndCleans(t *testing.T) {
	for _, ring := range []string{"pubring.kbx", "pubring.gpg"} {
		t.Run(ring, func(t *testing.T) {
			dir := newManagedKeyringDir(t)
			ringBytes := []byte("synthetic-public-ring\x00\xff")
			writeRingFile(t, dir, ring, ringBytes, 0o600)
			writeRingFile(t, dir, "trustdb.gpg", []byte("trustdb"), 0o600)

			iso, err := prepareIsolatedKeyring(context.Background(), "example", dir)
			if err != nil {
				t.Fatalf("prepareIsolatedKeyring: %v", err)
			}
			defer iso.remove()
			if iso.Homedir == dir || filepath.Dir(iso.RingFile) != iso.Homedir {
				t.Fatalf("isolated keyring not in fresh temp homedir: %+v", iso)
			}
			if iso.RingName != ring || filepath.Base(iso.RingFile) != ring {
				t.Fatalf("ring name = %q file=%q, want %q", iso.RingName, iso.RingFile, ring)
			}
			dirInfo, err := os.Lstat(iso.Homedir)
			if err != nil {
				t.Fatalf("lstat temp homedir: %v", err)
			}
			if !dirInfo.IsDir() || dirInfo.Mode().Perm() != 0o700 {
				t.Fatalf("temp homedir mode = %v, want dir 0700", dirInfo.Mode())
			}
			fileInfo, err := os.Lstat(iso.RingFile)
			if err != nil {
				t.Fatalf("lstat isolated ring: %v", err)
			}
			if !fileInfo.Mode().IsRegular() || fileInfo.Mode().Perm() != 0o600 {
				t.Fatalf("isolated ring mode = %v, want regular 0600", fileInfo.Mode())
			}
			got, err := os.ReadFile(iso.RingFile)
			if err != nil {
				t.Fatalf("read isolated ring: %v", err)
			}
			if !bytes.Equal(got, ringBytes) {
				t.Fatalf("isolated ring bytes = %q, want %q", got, ringBytes)
			}
			// Only the single ring file is copied; trustdb.gpg is not copied.
			entries, err := os.ReadDir(iso.Homedir)
			if err != nil {
				t.Fatalf("read temp homedir: %v", err)
			}
			if len(entries) != 1 || entries[0].Name() != ring {
				t.Fatalf("temp homedir entries = %v, want only %s", entries, ring)
			}
			tempPath := iso.Homedir
			iso.remove()
			if _, err := os.Lstat(tempPath); !os.IsNotExist(err) {
				t.Fatalf("temp homedir still exists after remove: %v", err)
			}
		})
	}
}

func TestPrepareIsolatedKeyringRejectsInvalidLayouts(t *testing.T) {
	realBase := t.TempDir()
	if err := os.Chmod(realBase, 0o700); err != nil {
		t.Fatal(err)
	}

	type setup func(t *testing.T) string
	cases := []struct {
		name  string
		setup setup
	}{
		{
			name: "both rings",
			setup: func(t *testing.T) string {
				dir := newManagedKeyringDir(t)
				writeRingFile(t, dir, "pubring.kbx", []byte("kbx"), 0o600)
				writeRingFile(t, dir, "pubring.gpg", []byte("gpg"), 0o600)
				return dir
			},
		},
		{
			name: "missing ring only trustdb",
			setup: func(t *testing.T) string {
				dir := newManagedKeyringDir(t)
				writeRingFile(t, dir, "trustdb.gpg", []byte("trust"), 0o600)
				return dir
			},
		},
		{
			name: "empty dir",
			setup: func(t *testing.T) string {
				return newManagedKeyringDir(t)
			},
		},
		{
			name: "unexpected regular entry",
			setup: func(t *testing.T) string {
				dir := newManagedKeyringDir(t)
				writeRingFile(t, dir, "pubring.kbx", []byte("kbx"), 0o600)
				writeRingFile(t, dir, "notes.txt", []byte("x"), 0o600)
				return dir
			},
		},
		{
			name: "secret secring",
			setup: func(t *testing.T) string {
				dir := newManagedKeyringDir(t)
				writeRingFile(t, dir, "pubring.kbx", []byte("kbx"), 0o600)
				writeRingFile(t, dir, "secring.gpg", []byte("secret"), 0o600)
				return dir
			},
		},
		{
			name: "secret private-keys dir",
			setup: func(t *testing.T) string {
				dir := newManagedKeyringDir(t)
				writeRingFile(t, dir, "pubring.kbx", []byte("kbx"), 0o600)
				if err := os.Mkdir(filepath.Join(dir, "private-keys-v1.d"), 0o700); err != nil {
					t.Fatal(err)
				}
				return dir
			},
		},
		{
			name: "ring symlink",
			setup: func(t *testing.T) string {
				dir := newManagedKeyringDir(t)
				target := writeRingFile(t, realBase, "target-ring", []byte("ring"), 0o600)
				if err := os.Symlink(target, filepath.Join(dir, "pubring.kbx")); err != nil {
					t.Fatal(err)
				}
				return dir
			},
		},
		{
			name: "ring not regular",
			setup: func(t *testing.T) string {
				dir := newManagedKeyringDir(t)
				if err := os.Mkdir(filepath.Join(dir, "pubring.kbx"), 0o700); err != nil {
					t.Fatal(err)
				}
				return dir
			},
		},
		{
			name: "ring insecure mode",
			setup: func(t *testing.T) string {
				dir := newManagedKeyringDir(t)
				writeRingFile(t, dir, "pubring.kbx", []byte("kbx"), 0o644)
				return dir
			},
		},
		{
			name: "ring hard linked",
			setup: func(t *testing.T) string {
				dir := newManagedKeyringDir(t)
				path := writeRingFile(t, dir, "pubring.kbx", []byte("kbx"), 0o600)
				if err := os.Link(path, filepath.Join(dir, "other-link")); err != nil {
					// If link creation is unsupported skip via fatal only on
					// unexpected error; Linux temp dirs support hard links.
					t.Fatal(err)
				}
				return dir
			},
		},
		{
			name: "dir insecure mode",
			setup: func(t *testing.T) string {
				dir := newManagedKeyringDir(t)
				writeRingFile(t, dir, "pubring.kbx", []byte("kbx"), 0o600)
				if err := os.Chmod(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				return dir
			},
		},
		{
			name: "dir symlink",
			setup: func(t *testing.T) string {
				realDir := newManagedKeyringDir(t)
				writeRingFile(t, realDir, "pubring.kbx", []byte("kbx"), 0o600)
				link := filepath.Join(realBase, "linked-keyring")
				if err := os.Symlink(realDir, link); err != nil {
					t.Fatal(err)
				}
				return link
			},
		},
		{
			name: "missing dir",
			setup: func(t *testing.T) string {
				return filepath.Join(realBase, "missing-keyring")
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := tc.setup(t)
			iso, err := prepareIsolatedKeyring(context.Background(), "example", dir)
			if err == nil {
				iso.remove()
				t.Fatalf("prepareIsolatedKeyring succeeded for %s", tc.name)
			}
			if CodeOf(err) != CodeVerificationFailed {
				t.Fatalf("error = %v, want verification.failed", err)
			}
			var ee *Error
			if !errors.As(err, &ee) || ee.Stage != StageVerify {
				t.Fatalf("typed error mismatch: %#v", ee)
			}
		})
	}
}

func TestPrepareIsolatedKeyringCanceledContext(t *testing.T) {
	dir := newManagedKeyringDir(t)
	writeRingFile(t, dir, "pubring.kbx", []byte("kbx"), 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := prepareIsolatedKeyring(ctx, "example", dir); err == nil || CodeOf(err) != CodeCancelled {
		t.Fatalf("canceled prepareIsolatedKeyring error = %v, want cancelled", err)
	}
}
