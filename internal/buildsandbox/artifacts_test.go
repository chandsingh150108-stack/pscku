package buildsandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"syscall"
	"testing"
)

func writeArtifact(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func requireOutputInvalid(t *testing.T, err error) *Error {
	t.Helper()
	return requireTypedError(t, err, ErrBuildFailed, "build.failed", "build.output_invalid", 1)
}

func TestDefaultArtifactPolicy(t *testing.T) {
	names := []string{"foo", "bar"}
	policy := DefaultArtifactPolicy(names)
	if policy.MaxArtifacts != 128 {
		t.Errorf("MaxArtifacts = %d, want 128", policy.MaxArtifacts)
	}
	if policy.MaxFileBytes != 4<<30 {
		t.Errorf("MaxFileBytes = %d, want 4 GiB", policy.MaxFileBytes)
	}
	if policy.MaxTotalBytes != 16<<30 {
		t.Errorf("MaxTotalBytes = %d, want 16 GiB", policy.MaxTotalBytes)
	}
	if policy.MaxLogBytes != 64<<20 {
		t.Errorf("MaxLogBytes = %d, want 64 MiB", policy.MaxLogBytes)
	}
	if !reflect.DeepEqual(policy.PackageNames, names) {
		t.Errorf("PackageNames = %#v, want %#v", policy.PackageNames, names)
	}
	names[0] = "mutated"
	if policy.PackageNames[0] != "foo" {
		t.Errorf("PackageNames aliased input: %#v", policy.PackageNames)
	}
	for _, ext := range []string{".pkg.tar", ".pkg.tar.gz", ".pkg.tar.bz2", ".pkg.tar.xz", ".pkg.tar.zst", ".pkg.tar.lrz", ".pkg.tar.lzo", ".pkg.tar.lz4", ".pkg.tar.lz", ".pkg.tar.Z"} {
		found := false
		for _, got := range policy.Extensions {
			if got == ext {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Extensions missing %q: %#v", ext, policy.Extensions)
		}
	}
}

func TestValidateArtifactPolicy(t *testing.T) {
	base := DefaultArtifactPolicy([]string{"foo"})
	cases := []struct {
		name string
		edit func(*ArtifactPolicy)
	}{
		{"zero artifacts", func(p *ArtifactPolicy) { p.MaxArtifacts = 0 }},
		{"negative artifacts", func(p *ArtifactPolicy) { p.MaxArtifacts = -1 }},
		{"unreasonable artifacts", func(p *ArtifactPolicy) { p.MaxArtifacts = maxReasonableArtifacts + 1 }},
		{"zero file bytes", func(p *ArtifactPolicy) { p.MaxFileBytes = 0 }},
		{"negative file bytes", func(p *ArtifactPolicy) { p.MaxFileBytes = -1 }},
		{"unreasonable file bytes", func(p *ArtifactPolicy) { p.MaxFileBytes = maxReasonableBytes + 1 }},
		{"zero total bytes", func(p *ArtifactPolicy) { p.MaxTotalBytes = 0 }},
		{"negative total bytes", func(p *ArtifactPolicy) { p.MaxTotalBytes = -1 }},
		{"zero log bytes", func(p *ArtifactPolicy) { p.MaxLogBytes = 0 }},
		{"negative log bytes", func(p *ArtifactPolicy) { p.MaxLogBytes = -1 }},
		{"no extensions", func(p *ArtifactPolicy) { p.Extensions = nil }},
		{"extension without dot", func(p *ArtifactPolicy) { p.Extensions = []string{"pkg.tar.zst"} }},
		{"extension separator", func(p *ArtifactPolicy) { p.Extensions = []string{".pkg/tar"} }},
		{"extension dotdot", func(p *ArtifactPolicy) { p.Extensions = []string{".pkg..tar"} }},
		{"extension space", func(p *ArtifactPolicy) { p.Extensions = []string{".pkg tar"} }},
		{"bad package name", func(p *ArtifactPolicy) { p.PackageNames = []string{"../evil"} }},
		{"empty package name", func(p *ArtifactPolicy) { p.PackageNames = []string{""} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			policy := base
			policy.Extensions = append([]string(nil), base.Extensions...)
			policy.PackageNames = append([]string(nil), base.PackageNames...)
			tc.edit(&policy)
			dir := t.TempDir()
			writeArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.zst", "payload")
			_, err := CollectArtifacts(dir, policy)
			requireOutputInvalid(t, err)
		})
	}
}

func TestCollectArtifactsHashesSizesAndSorts(t *testing.T) {
	dir := t.TempDir()
	writeArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.zst", "second")
	writeArtifact(t, dir, "foo-2-1-x86_64.pkg.tar.xz", "first")
	writeArtifact(t, dir, "foo-3-1-x86_64.pkg.tar", "third")
	writeArtifact(t, dir, "build.log", "ignored log content")

	policy := DefaultArtifactPolicy([]string{"foo"})
	got, err := CollectArtifacts(dir, policy)
	if err != nil {
		t.Fatalf("CollectArtifacts() error = %v", err)
	}
	wantNames := []string{
		"foo-1-1-x86_64.pkg.tar.zst",
		"foo-2-1-x86_64.pkg.tar.xz",
		"foo-3-1-x86_64.pkg.tar",
	}
	if len(got) != len(wantNames) {
		t.Fatalf("CollectArtifacts() len = %d, want %d: %+v", len(got), len(wantNames), got)
	}
	contents := map[string]string{
		"foo-1-1-x86_64.pkg.tar.zst": "second",
		"foo-2-1-x86_64.pkg.tar.xz":  "first",
		"foo-3-1-x86_64.pkg.tar":     "third",
	}
	for i, name := range wantNames {
		a := got[i]
		if a.Filename != name {
			t.Errorf("artifact[%d].Filename = %q, want %q", i, a.Filename, name)
		}
		content := contents[name]
		sum := sha256.Sum256([]byte(content))
		if a.SHA256 != hex.EncodeToString(sum[:]) {
			t.Errorf("artifact %q SHA256 = %q, want %q", name, a.SHA256, hex.EncodeToString(sum[:]))
		}
		if a.Size != int64(len(content)) {
			t.Errorf("artifact %q Size = %d, want %d", name, a.Size, len(content))
		}
	}
}

func TestCollectArtifactsAcceptsLz4AndLzExtensions(t *testing.T) {
	dir := t.TempDir()
	writeArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.lz4", "lz4")
	writeArtifact(t, dir, "foo-2-1-x86_64.pkg.tar.lz", "lz")
	got, err := CollectArtifacts(dir, DefaultArtifactPolicy([]string{"foo"}))
	if err != nil {
		t.Fatalf("CollectArtifacts() error = %v", err)
	}
	want := []string{"foo-1-1-x86_64.pkg.tar.lz4", "foo-2-1-x86_64.pkg.tar.lz"}
	if len(got) != len(want) {
		t.Fatalf("CollectArtifacts() len = %d, want %d: %+v", len(got), len(want), got)
	}
	for i, name := range want {
		if got[i].Filename != name {
			t.Errorf("artifact[%d].Filename = %q, want %q", i, got[i].Filename, name)
		}
	}
}

func TestCollectArtifactsJSONTags(t *testing.T) {
	data, err := json.Marshal(Artifact{Filename: "foo-1-1-x86_64.pkg.tar.zst", SHA256: "abc", Size: 7})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if string(data) != `{"filename":"foo-1-1-x86_64.pkg.tar.zst","sha256":"abc","size":7}` {
		t.Fatalf("Artifact JSON = %s", data)
	}
}

func TestCollectArtifactsEmptyPackageNamesAllowsAnySafeName(t *testing.T) {
	dir := t.TempDir()
	writeArtifact(t, dir, "anything-1-1-x86_64.pkg.tar.zst", "payload")
	policy := DefaultArtifactPolicy(nil)
	got, err := CollectArtifacts(dir, policy)
	if err != nil {
		t.Fatalf("CollectArtifacts() error = %v", err)
	}
	if len(got) != 1 || got[0].Filename != "anything-1-1-x86_64.pkg.tar.zst" {
		t.Fatalf("unexpected artifacts: %+v", got)
	}
}

func TestCollectArtifactsRejectsUnsafeOutput(t *testing.T) {
	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		writeArtifact(t, dir, "real-1-1-x86_64.pkg.tar.zst", "payload")
		if err := os.Symlink("real-1-1-x86_64.pkg.tar.zst", filepath.Join(dir, "foo-1-1-x86_64.pkg.tar.zst")); err != nil {
			t.Fatal(err)
		}
		_, err := CollectArtifacts(dir, DefaultArtifactPolicy([]string{"foo"}))
		requireOutputInvalid(t, err)
	})

	t.Run("symlink log", func(t *testing.T) {
		dir := t.TempDir()
		writeArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.zst", "payload")
		if err := os.Symlink("foo-1-1-x86_64.pkg.tar.zst", filepath.Join(dir, "build.log")); err != nil {
			t.Fatal(err)
		}
		_, err := CollectArtifacts(dir, DefaultArtifactPolicy([]string{"foo"}))
		requireOutputInvalid(t, err)
	})

	t.Run("directory entry", func(t *testing.T) {
		dir := t.TempDir()
		writeArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.zst", "payload")
		if err := os.Mkdir(filepath.Join(dir, "extra"), 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := CollectArtifacts(dir, DefaultArtifactPolicy([]string{"foo"}))
		requireOutputInvalid(t, err)
	})

	t.Run("fifo entry", func(t *testing.T) {
		dir := t.TempDir()
		writeArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.zst", "payload")
		if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o600); err != nil {
			t.Skipf("mkfifo unavailable: %v", err)
		}
		_, err := CollectArtifacts(dir, DefaultArtifactPolicy([]string{"foo"}))
		requireOutputInvalid(t, err)
	})

	t.Run("unexpected extension", func(t *testing.T) {
		dir := t.TempDir()
		writeArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.zst", "payload")
		writeArtifact(t, dir, "foo-1-1.txt", "unexpected")
		_, err := CollectArtifacts(dir, DefaultArtifactPolicy([]string{"foo"}))
		requireOutputInvalid(t, err)
	})

	t.Run("unexpected package prefix", func(t *testing.T) {
		dir := t.TempDir()
		writeArtifact(t, dir, "bar-1-1-x86_64.pkg.tar.zst", "payload")
		_, err := CollectArtifacts(dir, DefaultArtifactPolicy([]string{"foo"}))
		requireOutputInvalid(t, err)
	})

	t.Run("unsafe filename", func(t *testing.T) {
		dir := t.TempDir()
		writeArtifact(t, dir, "foo..bad-1-1-x86_64.pkg.tar.zst", "payload")
		_, err := CollectArtifacts(dir, DefaultArtifactPolicy([]string{"foo"}))
		requireOutputInvalid(t, err)
	})

	t.Run("control filename", func(t *testing.T) {
		dir := t.TempDir()
		writeArtifact(t, dir, "foo-1\n-1-x86_64.pkg.tar.zst", "payload")
		_, err := CollectArtifacts(dir, DefaultArtifactPolicy([]string{"foo"}))
		requireOutputInvalid(t, err)
	})

	t.Run("hard link", func(t *testing.T) {
		dir := t.TempDir()
		path := writeArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.zst", "payload")
		outside := t.TempDir()
		if err := os.Link(path, filepath.Join(outside, "link")); err != nil {
			t.Skipf("hard link unavailable: %v", err)
		}
		_, err := CollectArtifacts(dir, DefaultArtifactPolicy([]string{"foo"}))
		requireOutputInvalid(t, err)
	})

	t.Run("missing output dir", func(t *testing.T) {
		_, err := CollectArtifacts(filepath.Join(t.TempDir(), "missing"), DefaultArtifactPolicy([]string{"foo"}))
		requireOutputInvalid(t, err)
	})
}

func TestCollectArtifactsPolicyLimitsAndLogs(t *testing.T) {
	t.Run("only logs means no artifacts", func(t *testing.T) {
		dir := t.TempDir()
		writeArtifact(t, dir, "build.log", "log")
		_, err := CollectArtifacts(dir, DefaultArtifactPolicy([]string{"foo"}))
		requireOutputInvalid(t, err)
	})

	t.Run("empty dir", func(t *testing.T) {
		_, err := CollectArtifacts(t.TempDir(), DefaultArtifactPolicy([]string{"foo"}))
		requireOutputInvalid(t, err)
	})

	t.Run("oversized log", func(t *testing.T) {
		dir := t.TempDir()
		writeArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.zst", "payload")
		writeArtifact(t, dir, "build.log", "12345")
		policy := DefaultArtifactPolicy([]string{"foo"})
		policy.MaxLogBytes = 4
		_, err := CollectArtifacts(dir, policy)
		requireOutputInvalid(t, err)
	})

	t.Run("log at limit ignored", func(t *testing.T) {
		dir := t.TempDir()
		writeArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.zst", "payload")
		writeArtifact(t, dir, "build.log", "1234")
		policy := DefaultArtifactPolicy([]string{"foo"})
		policy.MaxLogBytes = 4
		got, err := CollectArtifacts(dir, policy)
		if err != nil {
			t.Fatalf("CollectArtifacts() error = %v", err)
		}
		if len(got) != 1 || got[0].Filename != "foo-1-1-x86_64.pkg.tar.zst" {
			t.Fatalf("unexpected artifacts: %+v", got)
		}
	})

	t.Run("zero byte artifact", func(t *testing.T) {
		dir := t.TempDir()
		writeArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.zst", "")
		_, err := CollectArtifacts(dir, DefaultArtifactPolicy([]string{"foo"}))
		requireOutputInvalid(t, err)
	})

	t.Run("file byte limit", func(t *testing.T) {
		dir := t.TempDir()
		writeArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.zst", "12345")
		policy := DefaultArtifactPolicy([]string{"foo"})
		policy.MaxFileBytes = 4
		_, err := CollectArtifacts(dir, policy)
		requireOutputInvalid(t, err)
	})

	t.Run("total byte limit", func(t *testing.T) {
		dir := t.TempDir()
		writeArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.zst", "12345")
		writeArtifact(t, dir, "foo-2-1-x86_64.pkg.tar.zst", "67890")
		policy := DefaultArtifactPolicy([]string{"foo"})
		policy.MaxFileBytes = 10
		policy.MaxTotalBytes = 8
		_, err := CollectArtifacts(dir, policy)
		requireOutputInvalid(t, err)
	})

	t.Run("artifact count limit", func(t *testing.T) {
		dir := t.TempDir()
		writeArtifact(t, dir, "foo-1-1-x86_64.pkg.tar.zst", "a")
		writeArtifact(t, dir, "foo-2-1-x86_64.pkg.tar.zst", "b")
		writeArtifact(t, dir, "foo-3-1-x86_64.pkg.tar.zst", "c")
		policy := DefaultArtifactPolicy([]string{"foo"})
		policy.MaxArtifacts = 2
		_, err := CollectArtifacts(dir, policy)
		requireOutputInvalid(t, err)
	})

	t.Run("scanned entry cap", func(t *testing.T) {
		dir := t.TempDir()
		names := make([]string, 0, maxScannedArtifactEntries+1)
		for i := 0; i < maxScannedArtifactEntries+1; i++ {
			name := filepath.Join(dir, "entry-"+itoa(i))
			if err := os.WriteFile(name, nil, 0o644); err != nil {
				t.Fatal(err)
			}
			names = append(names, name)
		}
		sort.Strings(names)
		_, err := CollectArtifacts(dir, DefaultArtifactPolicy(nil))
		requireOutputInvalid(t, err)
	})
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}

func TestCollectArtifactsErrorIsTyped(t *testing.T) {
	_, err := CollectArtifacts(t.TempDir(), DefaultArtifactPolicy([]string{"foo"}))
	var typed *Error
	if !errors.As(err, &typed) {
		t.Fatalf("error %T is not *Error", err)
	}
	if !errors.Is(err, ErrBuildFailed) {
		t.Fatalf("error %v does not match ErrBuildFailed", err)
	}
	if typed.ExitCode() != 1 {
		t.Fatalf("ExitCode() = %d, want 1", typed.ExitCode())
	}
}
