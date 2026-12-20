package app

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"pscku/internal/cliargs"
	"pscku/internal/errs"
)

type rootAdmissionFakeFileInfo struct {
	mode os.FileMode
	sys  any
}

func (f rootAdmissionFakeFileInfo) Name() string       { return "fake" }
func (f rootAdmissionFakeFileInfo) Size() int64        { return 0 }
func (f rootAdmissionFakeFileInfo) Mode() os.FileMode  { return f.mode }
func (f rootAdmissionFakeFileInfo) ModTime() time.Time { return time.Unix(0, 0) }
func (f rootAdmissionFakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f rootAdmissionFakeFileInfo) Sys() any           { return f.sys }

func TestRootOwnedNonWritableModesAndOwners(t *testing.T) {
	rootStat := func(uid uint32) *syscall.Stat_t { return &syscall.Stat_t{Uid: uid} }
	cases := []struct {
		name string
		info os.FileInfo
		want bool
	}{
		{name: "root-owned 0755 dir", info: rootAdmissionFakeFileInfo{mode: os.ModeDir | 0o755, sys: rootStat(0)}, want: true},
		{name: "root-owned 0644 file", info: rootAdmissionFakeFileInfo{mode: 0o644, sys: rootStat(0)}, want: true},
		{name: "root-owned group-writable", info: rootAdmissionFakeFileInfo{mode: os.ModeDir | 0o775, sys: rootStat(0)}, want: false},
		{name: "root-owned world-writable", info: rootAdmissionFakeFileInfo{mode: os.ModeDir | 0o757, sys: rootStat(0)}, want: false},
		{name: "root-owned symlink", info: rootAdmissionFakeFileInfo{mode: os.ModeSymlink | 0o777, sys: rootStat(0)}, want: false},
		{name: "non-root owner", info: rootAdmissionFakeFileInfo{mode: os.ModeDir | 0o755, sys: rootStat(1000)}, want: false},
		{name: "missing stat", info: rootAdmissionFakeFileInfo{mode: os.ModeDir | 0o755, sys: "not-stat"}, want: false},
		{name: "nil info", info: nil, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := rootOwnedNonWritable(tc.info); got != tc.want {
				t.Fatalf("rootOwnedNonWritable() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRootAdmitsPathRejectsEmptyRelativeAndInvalidInputs(t *testing.T) {
	for _, path := range []string{"", ".", "relative/path", "etc/passwd"} {
		if rootAdmitsPath(path) {
			t.Fatalf("rootAdmitsPath(%q) = true, want false", path)
		}
	}
}

func rootPathComponentIsRootOwnedNonWritable(path string) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return false
	}
	return info.Mode().Perm()&0o022 == 0
}

func TestRootAdmitsPathSystemPathsAndMissingDescendant(t *testing.T) {
	if !rootPathComponentIsRootOwnedNonWritable("/") || !rootPathComponentIsRootOwnedNonWritable("/etc") {
		t.Skip("host does not provide root-owned non-writable / and /etc")
	}
	if !rootAdmitsPath("/") {
		t.Fatal("rootAdmitsPath(/) = false, want true")
	}
	if !rootAdmitsPath("/etc") {
		t.Fatal("rootAdmitsPath(/etc) = false, want true")
	}
	missing := "/etc/pscku-root-admission-missing-component"
	if _, err := os.Lstat(missing); err == nil {
		t.Skipf("%s unexpectedly exists on host", missing)
	} else if !os.IsNotExist(err) {
		t.Skipf("cannot verify %s is missing: %v", missing, err)
	}
	if !rootAdmitsPath(missing) {
		t.Fatal("rootAdmitsPath(missing child under admitted /etc) = false, want true")
	}
	if !rootAdmitsPath(filepath.Join(missing, "deeper", "child")) {
		t.Fatal("rootAdmitsPath(descendant of missing child under admitted /etc) = false, want true")
	}

	// A root-owned non-writable regular file is accepted as the final path,
	// but using it as an intermediate component must fail with ENOTDIR.
	if !rootPathComponentIsRootOwnedNonWritable("/etc/passwd") {
		t.Skip("host does not provide root-owned non-writable /etc/passwd")
	}
	info, err := os.Lstat("/etc/passwd")
	if err != nil || !info.Mode().IsRegular() {
		t.Skip("host /etc/passwd is not a regular file")
	}
	if !rootAdmitsPath("/etc/passwd") {
		t.Fatal("rootAdmitsPath(/etc/passwd) = false, want true")
	}
	if rootAdmitsPath("/etc/passwd/child") {
		t.Fatal("rootAdmitsPath(/etc/passwd/child) = true, want false for ENOTDIR")
	}
}

func TestRootAdmitsPathRejectsWritableAncestorAndUserOwnedPaths(t *testing.T) {
	info, err := os.Lstat("/tmp")
	if err != nil {
		t.Skip("/tmp is unavailable")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Skip("/tmp is a symlink on host")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || info.Mode().Perm()&0o022 == 0 {
		t.Skip("host /tmp is not a root-owned group/world-writable directory")
	}
	if rootAdmitsPath("/tmp") {
		t.Fatal("rootAdmitsPath(/tmp) = true, want false for writable ancestor")
	}
	if rootAdmitsPath("/tmp/pscku-root-admission-missing/child") {
		t.Fatal("rootAdmitsPath(missing path under writable /tmp) = true, want false")
	}

	temp := t.TempDir()
	if rootAdmitsPath(temp) {
		t.Fatalf("rootAdmitsPath(%q) = true, want false for user-owned temp path", temp)
	}
}

func TestRootAdmitsPathRejectsSymlinkComponents(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	linkInfo, err := os.Lstat(link)
	if err != nil {
		t.Fatalf("lstat symlink: %v", err)
	}
	if rootOwnedNonWritable(linkInfo) {
		t.Fatal("rootOwnedNonWritable(symlink FileInfo) = true, want false")
	}
	if rootAdmitsPath(link) {
		t.Fatal("rootAdmitsPath(symlink) = true, want false")
	}
	if rootAdmitsPath(filepath.Join(link, "child")) {
		t.Fatal("rootAdmitsPath(path through symlink) = true, want false")
	}

	// A system-level intermediate symlink (for example /bin -> usr/bin)
	// must reject both the link itself and descendants that traverse it.
	for _, candidate := range []string{"/bin", "/sbin", "/lib", "/lib64", "/var/run"} {
		ci, err := os.Lstat(candidate)
		if err != nil || ci.Mode()&os.ModeSymlink == 0 {
			continue
		}
		if rootAdmitsPath(candidate) {
			t.Fatalf("rootAdmitsPath(%s) = true, want false for symlink component", candidate)
		}
		descendant := filepath.Join(candidate, "pscku-root-admission-descendant")
		if rootAdmitsPath(descendant) {
			t.Fatalf("rootAdmitsPath(%s) = true, want false through intermediate symlink", descendant)
		}
		return
	}
	t.Skip("host has no suitable root-owned intermediate symlink to test")
}

func TestRootReadOnlyAdmissionUsesEuidSeamAndPreservesErrorPolicy(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	env := map[string]string{
		"HOME":            home,
		"XDG_CONFIG_HOME": filepath.Join(root, "config"),
		"XDG_STATE_HOME":  filepath.Join(root, "state"),
		"XDG_CACHE_HOME":  filepath.Join(root, "cache"),
	}
	lookup := func(key string) (string, bool) {
		v, ok := env[key]
		return v, ok
	}

	a := New(Deps{LookupEnv: lookup, Euid: func() int { return 0 }})
	fail := a.rootReadOnlyAdmission("source.list", cliargs.Options{})
	if fail == nil {
		t.Fatal("rootReadOnlyAdmission for user-owned XDG paths returned nil, want denial")
	}
	if fail.err.Code != errs.CodePolicyRootExecutionDenied {
		t.Fatalf("rootReadOnlyAdmission error code = %q, want %q", fail.err.Code, errs.CodePolicyRootExecutionDenied)
	}

	nonRoot := New(Deps{LookupEnv: lookup, Euid: func() int { return 1000 }})
	if fail := nonRoot.rootReadOnlyAdmission("source.list", cliargs.Options{}); fail != nil {
		t.Fatalf("rootReadOnlyAdmission as non-root returned failure: %+v", fail)
	}
}
