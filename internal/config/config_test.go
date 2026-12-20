package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

// --- test helpers -----------------------------------------------------------

func envMap(kv map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := kv[k]
		return v, ok
	}
}

func writeTestFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func realDeps(t *testing.T, env map[string]string) Deps {
	t.Helper()
	return Deps{
		LookupEnv:        envMap(env),
		Euid:             os.Geteuid,
		SystemConfigPath: filepath.Join(t.TempDir(), "missing-system.json"),
	}
}

func loadBytes(t *testing.T, data []byte, opts Options, deps Deps) (*Effective, error) {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	writeTestFile(t, p, string(data), 0o600)
	opts.ConfigPath = p
	return Load(opts, deps)
}

func loadContent(t *testing.T, content string, env map[string]string) (*Effective, error) {
	t.Helper()
	return loadBytes(t, []byte(content), Options{}, realDeps(t, env))
}

func requireError(t *testing.T, err error, code, path string) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error code %s at %s, got nil", code, path)
	}
	var ce *Error
	if !errors.As(err, &ce) {
		t.Fatalf("expected *Error, got %T: %v", err, err)
	}
	if ce.Code != code {
		t.Fatalf("error code = %q, want %q (err: %v)", ce.Code, code, err)
	}
	if path != "" && ce.Path != path {
		t.Fatalf("error path = %q, want %q (err: %v)", ce.Path, path, err)
	}
	return ce
}

func checkOrder(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("order = %#v, want %#v", got, want)
	}
}

func assertDefaults(t *testing.T, e *Effective) {
	t.Helper()
	if e.Schema != SchemaV1 {
		t.Fatalf("schema = %q, want %q", e.Schema, SchemaV1)
	}
	if e.Profile != DefaultProfile {
		t.Fatalf("profile = %q, want %q", e.Profile, DefaultProfile)
	}
	if e.UI.Color != ColorAuto {
		t.Fatalf("ui.color = %q, want %q", e.UI.Color, ColorAuto)
	}
	if e.UI.Verbosity != VerbosityNormal {
		t.Fatalf("ui.verbosity = %q, want %q", e.UI.Verbosity, VerbosityNormal)
	}
	if e.Network.Offline {
		t.Fatalf("network.offline = true, want false")
	}
	checkOrder(t, e.Sources.Order, SourceOfficial, SourceExternal, SourceAUR)
	if e.AUR.Build.Backend != BackendBwrap || e.AUR.Build.Network || e.AUR.Build.InstallAfterBuild {
		t.Fatalf("unexpected aur.build defaults: %+v", e.AUR.Build)
	}
	if err := e.ValidateAURBuild(); err != nil {
		t.Fatalf("default ValidateAURBuild: %v", err)
	}
}

// fakeFS is an injectable Open seam for ownership tests that cannot chown as
// an unprivileged test process.
type fakeEntry struct {
	data      []byte
	mode      os.FileMode
	uid       uint32
	regular   bool
	canonical string
	err       error
	present   bool
}

type fakeFS struct {
	files  map[string]fakeEntry
	opened []string
}

func newFakeFS() *fakeFS {
	return &fakeFS{files: make(map[string]fakeEntry)}
}

func (f *fakeFS) add(path, content string, uid uint32, mode os.FileMode) {
	f.files[path] = fakeEntry{
		data:    []byte(content),
		mode:    mode,
		uid:     uid,
		regular: true,
		present: true,
	}
}

func (f *fakeFS) addEntry(path string, e fakeEntry) {
	e.present = true
	f.files[path] = e
}

func (f *fakeFS) open(path string, maxBytes int) (OpenedFile, error) {
	f.opened = append(f.opened, path)
	e, ok := f.files[path]
	if !ok || !e.present {
		return OpenedFile{}, os.ErrNotExist
	}
	if e.err != nil {
		return OpenedFile{}, e.err
	}
	if len(e.data) > maxBytes {
		return OpenedFile{}, ErrTooLarge
	}
	return OpenedFile{
		Path:          path,
		CanonicalPath: e.canonical,
		Data:          append([]byte(nil), e.data...),
		Mode:          e.mode,
		UID:           e.uid,
		Regular:       e.regular,
	}, nil
}

func (f *fakeFS) deps(env map[string]string, sysPath string, euid int) Deps {
	return Deps{
		LookupEnv:        envMap(env),
		Euid:             func() int { return euid },
		Open:             f.open,
		SystemConfigPath: sysPath,
	}
}

// --- defaults and basic valid config ---------------------------------------

func TestMinimalConfigDefaults(t *testing.T) {
	e, err := loadContent(t, `{"schema":"pscku.config.v1"}`, nil)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	assertDefaults(t, e)
	if e.Selection != SelectionExplicit {
		t.Fatalf("selection = %q, want %q", e.Selection, SelectionExplicit)
	}
	if len(e.Files) != 1 || e.Files[0].Role != "explicit" {
		t.Fatalf("unexpected files metadata: %+v", e.Files)
	}
}

func TestMissingDefaultFilesAreSkipped(t *testing.T) {
	home := t.TempDir()
	env := map[string]string{"HOME": home}
	e, err := Load(Options{}, realDeps(t, env))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	assertDefaults(t, e)
	if e.Selection != SelectionSystemUser {
		t.Fatalf("selection = %q, want %q", e.Selection, SelectionSystemUser)
	}
}

func TestFullValidConfig(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "pscku")
	writeTestFile(t, filepath.Join(confDir, "config.json"), `{
	  "schema": "pscku.config.v1",
	  "profile": "work",
	  "include": ["conf.d/output.json"],
	  "profiles": {
	    "work": {
	      "ui": {"color": "always"},
	      "aur": {"build": {"network": true}}
	    },
	    "offline-review": {
	      "network": {"offline": true},
	      "aur": {"build": {"backend": "bwrap", "network": false}}
	    }
	  },
	  "ui": {"color": "auto", "verbosity": "normal"},
	  "network": {"offline": false},
	  "sources": {"order": ["official", "external", "aur"]},
	  "aur": {"build": {"backend": "bwrap", "network": false, "install_after_build": false}}
	}`, 0o600)
	writeTestFile(t, filepath.Join(confDir, "conf.d", "output.json"), `{
	  "schema": "pscku.config.v1",
	  "ui": {"color": "never"}
	}`, 0o600)

	env := map[string]string{"XDG_CONFIG_HOME": dir}
	e, err := Load(Options{}, realDeps(t, env))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if e.Profile != "work" {
		t.Fatalf("profile = %q, want work", e.Profile)
	}
	// User file overrides its include, then profile work overlays color always.
	if e.UI.Color != ColorAlways {
		t.Fatalf("ui.color = %q, want %q", e.UI.Color, ColorAlways)
	}
	if !e.AUR.Build.Network {
		t.Fatalf("aur.build.network = false, want true from profile work")
	}
	if err := e.ValidateAURBuild(); !IsCode(err, CodePolicyRefused) {
		t.Fatalf("ValidateAURBuild = %v, want %s", err, CodePolicyRefused)
	}
}

// --- source selection -------------------------------------------------------

func TestExplicitSelectionReplacesDiscovery(t *testing.T) {
	dir := t.TempDir()
	sysPath := filepath.Join(dir, "system.json")
	userPath := filepath.Join(dir, "user.json")
	explicit := filepath.Join(dir, "explicit.json")
	fs := newFakeFS()
	fs.add(sysPath, `not-json`, 0, 0o600)
	fs.add(userPath, `not-json`, 1000, 0o600)
	fs.add(explicit, `{"schema":"pscku.config.v1","ui":{"color":"never"}}`, 1000, 0o600)
	env := map[string]string{
		"XDG_CONFIG_HOME": dir,
		"PSCKU_CONFIG":    userPath,
	}
	deps := fs.deps(env, sysPath, 1000)
	e, err := Load(Options{ConfigPath: explicit}, deps)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if e.UI.Color != ColorNever {
		t.Fatalf("ui.color = %q, want never", e.UI.Color)
	}
	if e.Selection != SelectionExplicit {
		t.Fatalf("selection = %q, want explicit", e.Selection)
	}
	if !reflect.DeepEqual(fs.opened, []string{explicit}) {
		t.Fatalf("opened = %#v, want only explicit config", fs.opened)
	}
}

func TestEnvironmentConfigSelection(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, "env-config.json")
	fs := newFakeFS()
	fs.add(envPath, `{"schema":"pscku.config.v1","network":{"offline":true}}`, 1000, 0o600)
	deps := fs.deps(map[string]string{"PSCKU_CONFIG": envPath}, filepath.Join(dir, "missing.json"), 1000)
	e, err := Load(Options{}, deps)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !e.Network.Offline || e.Selection != SelectionEnvironment || e.ConfigPath != envPath {
		t.Fatalf("unexpected effective config: %+v", e)
	}
	if !reflect.DeepEqual(fs.opened, []string{envPath}) {
		t.Fatalf("opened = %#v, want only PSCKU_CONFIG path", fs.opened)
	}
}

func TestNoConfigIgnoresConfigAndProfileEnv(t *testing.T) {
	dir := t.TempDir()
	fs := newFakeFS()
	userPath := filepath.Join(dir, "pscku", "config.json")
	fs.add(userPath, `not-json`, 1000, 0o600)
	env := map[string]string{
		"XDG_CONFIG_HOME": dir,
		"PSCKU_CONFIG":    userPath,
		"PSCKU_PROFILE":   "work",
		"PSCKU_OFFLINE":   "1",
	}
	deps := fs.deps(env, filepath.Join(dir, "system.json"), 1000)
	e, err := Load(Options{NoConfig: true}, deps)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(fs.opened) != 0 {
		t.Fatalf("opened files with --no-config: %#v", fs.opened)
	}
	if e.Selection != SelectionNone || e.Profile != DefaultProfile {
		t.Fatalf("selection/profile = %q/%q", e.Selection, e.Profile)
	}
	if e.UI.Color != ColorAuto || e.UI.Verbosity != VerbosityNormal {
		t.Fatalf("presentation defaults not applied: %+v", e.UI)
	}
	if !e.Network.Offline {
		t.Fatalf("PSCKU_OFFLINE must still apply with --no-config")
	}
}

func TestNoConfigConflicts(t *testing.T) {
	deps := realDeps(t, nil)
	_, err := Load(Options{NoConfig: true, ConfigPath: "/tmp/x.json"}, deps)
	requireError(t, err, CodeUsageConflict, "")
	_, err = Load(Options{NoConfig: true, Profile: "work"}, deps)
	requireError(t, err, CodeUsageConflict, "")
}

func TestExplicitConfigErrors(t *testing.T) {
	deps := realDeps(t, nil)
	missing := filepath.Join(t.TempDir(), "no-such.json")
	_, err := Load(Options{ConfigPath: missing}, deps)
	ce := requireError(t, err, CodeUnreadable, "/")
	if ce.File != missing {
		t.Fatalf("error file = %q, want %q", ce.File, missing)
	}
	_, err = Load(Options{ConfigPath: "-"}, deps)
	requireError(t, err, CodeUnreadable, "/")

	// Existing but unreadable default user config is an error, not a skip.
	dir := t.TempDir()
	userPath := filepath.Join(dir, "pscku", "config.json")
	fs := newFakeFS()
	fs.addEntry(userPath, fakeEntry{err: os.ErrPermission, present: true})
	depsFake := fs.deps(map[string]string{"XDG_CONFIG_HOME": dir}, filepath.Join(dir, "sys.json"), 1000)
	_, err = Load(Options{}, depsFake)
	requireError(t, err, CodePermission, "/")
}

func TestNoCwdAutoLoad(t *testing.T) {
	dir := t.TempDir()
	fs := newFakeFS()
	env := map[string]string{"XDG_CONFIG_HOME": dir}
	deps := fs.deps(env, filepath.Join(dir, "sys.json"), 1000)
	e, err := Load(Options{}, deps)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	assertDefaults(t, e)
	wantUser := filepath.Join(dir, "pscku", "config.json")
	want := []string{filepath.Join(dir, "sys.json"), wantUser}
	if !reflect.DeepEqual(fs.opened, want) {
		t.Fatalf("opened = %#v, want %#v", fs.opened, want)
	}
	for _, p := range fs.opened {
		if p == "config.json" || p == "./config.json" {
			t.Fatalf("loader attempted cwd-relative config path %q", p)
		}
	}
}

func TestXDGResolution(t *testing.T) {
	t.Run("absolute XDG wins over HOME", func(t *testing.T) {
		xdg := t.TempDir()
		home := t.TempDir()
		writeTestFile(t, filepath.Join(xdg, "pscku", "config.json"),
			`{"schema":"pscku.config.v1","ui":{"color":"never"}}`, 0o600)
		writeTestFile(t, filepath.Join(home, ".config", "pscku", "config.json"),
			`{"schema":"pscku.config.v1","ui":{"color":"always"}}`, 0o600)
		e, err := Load(Options{}, realDeps(t, map[string]string{
			"XDG_CONFIG_HOME": xdg,
			"HOME":            home,
		}))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if e.UI.Color != ColorNever {
			t.Fatalf("ui.color = %q, want never from XDG config", e.UI.Color)
		}
	})

	t.Run("relative XDG ignored and HOME used", func(t *testing.T) {
		home := t.TempDir()
		writeTestFile(t, filepath.Join(home, ".config", "pscku", "config.json"),
			`{"schema":"pscku.config.v1","ui":{"color":"always"}}`, 0o600)
		e, err := Load(Options{}, realDeps(t, map[string]string{
			"XDG_CONFIG_HOME": "relative/xdg",
			"HOME":            home,
		}))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if e.UI.Color != ColorAlways {
			t.Fatalf("ui.color = %q, want always from HOME fallback", e.UI.Color)
		}
	})

	t.Run("unusable bases skip user layer with warning", func(t *testing.T) {
		e, err := Load(Options{}, realDeps(t, map[string]string{
			"XDG_CONFIG_HOME": "relative",
			"HOME":            "relative-home",
		}))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		assertDefaults(t, e)
		if len(e.Warnings) != 1 || e.Warnings[0].Code != "config.user_layer_skipped" {
			t.Fatalf("warnings = %+v, want user_layer_skipped", e.Warnings)
		}
	})
}

// --- ownership, mode, regular-file and symlink admission --------------------

func TestFileAdmissionRealFS(t *testing.T) {
	valid := `{"schema":"pscku.config.v1","ui":{"color":"never"}}`
	deps := realDeps(t, nil)

	t.Run("0644 accepted", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "config.json")
		writeTestFile(t, p, valid, 0o644)
		if _, err := Load(Options{ConfigPath: p}, deps); err != nil {
			t.Fatalf("Load: %v", err)
		}
	})

	for _, mode := range []os.FileMode{0o664, 0o662, 0o646, 0o602, 0o620} {
		mode := mode
		t.Run(fmt.Sprintf("mode %04o rejected", mode), func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "config.json")
			writeTestFile(t, p, valid, 0o600)
			if err := os.Chmod(p, mode); err != nil {
				t.Fatal(err)
			}
			_, err := Load(Options{ConfigPath: p}, deps)
			requireError(t, err, CodePermission, "/")
		})
	}

	t.Run("symlink to valid target accepted", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "real.json")
		link := filepath.Join(dir, "link.json")
		writeTestFile(t, target, valid, 0o600)
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		e, err := Load(Options{ConfigPath: link}, deps)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if e.UI.Color != ColorNever {
			t.Fatalf("ui.color = %q", e.UI.Color)
		}
	})

	t.Run("symlink target mode checked", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "real.json")
		link := filepath.Join(dir, "link.json")
		writeTestFile(t, target, valid, 0o600)
		if err := os.Chmod(target, 0o664); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		_, err := Load(Options{ConfigPath: link}, deps)
		requireError(t, err, CodePermission, "/")
	})

	t.Run("directory rejected", func(t *testing.T) {
		_, err := Load(Options{ConfigPath: t.TempDir()}, deps)
		requireError(t, err, CodeUnreadable, "/")
	})

	t.Run("broken symlink rejected", func(t *testing.T) {
		dir := t.TempDir()
		link := filepath.Join(dir, "broken.json")
		if err := os.Symlink(filepath.Join(dir, "missing.json"), link); err != nil {
			t.Fatal(err)
		}
		_, err := Load(Options{ConfigPath: link}, deps)
		requireError(t, err, CodeUnreadable, "/")
	})

	t.Run("symlink to directory rejected", func(t *testing.T) {
		dir := t.TempDir()
		sub := filepath.Join(dir, "sub")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "dirlink.json")
		if err := os.Symlink(sub, link); err != nil {
			t.Fatal(err)
		}
		_, err := Load(Options{ConfigPath: link}, deps)
		requireError(t, err, CodeUnreadable, "/")
	})

	t.Run("fifo rejected", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "fifo.json")
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Skipf("mkfifo unavailable: %v", err)
		}
		_, err := Load(Options{ConfigPath: p}, deps)
		requireError(t, err, CodeUnreadable, "/")
	})
}

func TestOwnershipChecksInjected(t *testing.T) {
	const euid = 1000
	valid := `{"schema":"pscku.config.v1"}`

	t.Run("system config must be root owned", func(t *testing.T) {
		dir := t.TempDir()
		sysPath := filepath.Join(dir, "sys.json")
		fs := newFakeFS()
		fs.add(sysPath, valid, 1001, 0o600)
		_, err := Load(Options{}, fs.deps(map[string]string{"XDG_CONFIG_HOME": dir}, sysPath, euid))
		ce := requireError(t, err, CodePermission, "/")
		if ce.File != sysPath {
			t.Fatalf("error file = %q, want %q", ce.File, sysPath)
		}
	})

	t.Run("root owned system config accepted", func(t *testing.T) {
		dir := t.TempDir()
		sysPath := filepath.Join(dir, "sys.json")
		fs := newFakeFS()
		fs.add(sysPath, `{"schema":"pscku.config.v1","ui":{"color":"never"}}`, 0, 0o600)
		e, err := Load(Options{}, fs.deps(map[string]string{"XDG_CONFIG_HOME": dir}, sysPath, euid))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if e.UI.Color != ColorNever {
			t.Fatalf("ui.color = %q", e.UI.Color)
		}
	})

	t.Run("user config owned by other user rejected", func(t *testing.T) {
		dir := t.TempDir()
		userPath := filepath.Join(dir, "pscku", "config.json")
		fs := newFakeFS()
		fs.add(userPath, valid, 1001, 0o600)
		_, err := Load(Options{}, fs.deps(map[string]string{"XDG_CONFIG_HOME": dir}, filepath.Join(dir, "sys.json"), euid))
		requireError(t, err, CodePermission, "/")
	})

	t.Run("user config owned by euid or root accepted", func(t *testing.T) {
		for _, uid := range []uint32{euid, 0} {
			dir := t.TempDir()
			userPath := filepath.Join(dir, "pscku", "config.json")
			fs := newFakeFS()
			fs.add(userPath, valid, uid, 0o600)
			if _, err := Load(Options{}, fs.deps(map[string]string{"XDG_CONFIG_HOME": dir}, filepath.Join(dir, "sys.json"), euid)); err != nil {
				t.Fatalf("uid %d: Load: %v", uid, err)
			}
		}
	})

	t.Run("explicit config owned by other user rejected", func(t *testing.T) {
		dir := t.TempDir()
		explicit := filepath.Join(dir, "explicit.json")
		fs := newFakeFS()
		fs.add(explicit, valid, 1001, 0o600)
		_, err := Load(Options{ConfigPath: explicit}, fs.deps(nil, filepath.Join(dir, "sys.json"), euid))
		requireError(t, err, CodePermission, "/")
	})

	t.Run("injected mode and regular-file checks", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "config.json")
		fs := newFakeFS()
		fs.add(p, valid, euid, 0o664)
		_, err := Load(Options{ConfigPath: p}, fs.deps(nil, filepath.Join(dir, "sys.json"), euid))
		requireError(t, err, CodePermission, "/")

		fs2 := newFakeFS()
		fs2.addEntry(p, fakeEntry{data: []byte(valid), mode: 0o600, uid: euid, regular: false})
		_, err = Load(Options{ConfigPath: p}, fs2.deps(nil, filepath.Join(dir, "sys.json"), euid))
		requireError(t, err, CodeUnreadable, "/")
	})

	t.Run("include inherits root layer ownership requirement", func(t *testing.T) {
		dir := t.TempDir()
		sysPath := filepath.Join(dir, "sys.json")
		sysChild := filepath.Join(dir, "sys-child.json")
		fs := newFakeFS()
		fs.add(sysPath, `{"schema":"pscku.config.v1","include":["sys-child.json"]}`, 0, 0o600)
		fs.add(sysChild, valid, euid, 0o600)
		_, err := Load(Options{}, fs.deps(map[string]string{"XDG_CONFIG_HOME": dir}, sysPath, euid))
		ce := requireError(t, err, CodePermission, "/")
		if len(ce.Chain) != 2 || ce.File != sysChild {
			t.Fatalf("unexpected include error location: file=%q chain=%#v", ce.File, ce.Chain)
		}

		// User root may include a root-owned file.
		userDir := t.TempDir()
		userPath := filepath.Join(userDir, "pscku", "config.json")
		userChild := filepath.Join(userDir, "pscku", "child.json")
		fs2 := newFakeFS()
		fs2.add(userPath, `{"schema":"pscku.config.v1","include":["child.json"]}`, euid, 0o600)
		fs2.add(userChild, `{"schema":"pscku.config.v1","ui":{"color":"never"}}`, 0, 0o600)
		e, err := Load(Options{}, fs2.deps(map[string]string{"XDG_CONFIG_HOME": userDir}, filepath.Join(userDir, "sys.json"), euid))
		if err != nil {
			t.Fatalf("user include root owned: %v", err)
		}
		if e.UI.Color != ColorNever {
			t.Fatalf("ui.color = %q", e.UI.Color)
		}
	})
}

// --- strict JSON, schema, enums, unknown keys, limits -----------------------

func TestStrictRejections(t *testing.T) {
	validPrefix := `{"schema":"pscku.config.v1"`
	tests := []struct {
		name string
		data []byte
		code string
		path string
	}{
		{"duplicate_root", []byte(`{"schema":"pscku.config.v1","schema":"pscku.config.v1"}`), CodeDuplicateKey, "/schema"},
		{"duplicate_escaped_key", []byte(`{"schema":"pscku.config.v1","\u0073chema":"pscku.config.v1"}`), CodeDuplicateKey, "/schema"},
		{"duplicate_nested", []byte(`{"schema":"pscku.config.v1","ui":{"color":"auto","\u0063olor":"never"}}`), CodeDuplicateKey, "/ui/color"},
		{"trailing_comma", []byte(`{"schema":"pscku.config.v1",}`), CodeSyntax, ""},
		{"comment", []byte(`{/*comment*/"schema":"pscku.config.v1"}`), CodeSyntax, ""},
		{"trailing_data", []byte(`{"schema":"pscku.config.v1"} {}`), CodeSyntax, ""},
		{"single_quotes", []byte(`{'schema':'pscku.config.v1'}`), CodeSyntax, ""},
		{"nan_literal", []byte(`{"schema":NaN}`), CodeSyntax, ""},
		{"bad_escape", []byte(`{"schema":"\x"}`), CodeSyntax, "/schema"},
		{"unpaired_high_surrogate", []byte(`{"schema":"\ud800"}`), CodeSyntax, "/schema"},
		{"unpaired_low_surrogate", []byte(`{"schema":"\udc00"}`), CodeSyntax, "/schema"},
		{"bad_surrogate_pair", []byte(`{"schema":"\ud800\u0041"}`), CodeSyntax, "/schema"},
		{"bom", append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"schema":"pscku.config.v1"}`)...), CodeSyntax, "/"},
		{"invalid_utf8", []byte("{\"schema\":\"pscku.config.v1\",\"ui\":{\"color\":\"\xff\"}}"), CodeSyntax, "/"},
		{"schema_missing", []byte(`{}`), CodeSchemaMissing, "/schema"},
		{"schema_wrong_type", []byte(`{"schema":1}`), CodeType, "/schema"},
		{"schema_unsupported", []byte(`{"schema":"pscku.config.v2"}`), CodeSchemaUnsupported, "/schema"},
		{"root_array", []byte(`[]`), CodeType, "/"},
		{"root_null", []byte(`null`), CodeType, "/"},
		{"root_string", []byte(`"x"`), CodeType, "/"},
		{"root_bool", []byte(`true`), CodeType, "/"},

		{"null_color", []byte(`{"schema":"pscku.config.v1","ui":{"color":null}}`), CodeType, "/ui/color"},
		{"ui_type", []byte(`{"schema":"pscku.config.v1","ui":"x"}`), CodeType, "/ui"},
		{"color_bool", []byte(`{"schema":"pscku.config.v1","ui":{"color":false}}`), CodeType, "/ui/color"},
		{"verbosity_number", []byte(`{"schema":"pscku.config.v1","ui":{"verbosity":1}}`), CodeType, "/ui/verbosity"},
		{"offline_string", []byte(`{"schema":"pscku.config.v1","network":{"offline":"yes"}}`), CodeType, "/network/offline"},
		{"offline_null", []byte(`{"schema":"pscku.config.v1","network":{"offline":null}}`), CodeType, "/network/offline"},
		{"order_string", []byte(`{"schema":"pscku.config.v1","sources":{"order":"official"}}`), CodeType, "/sources/order"},
		{"order_elem_number", []byte(`{"schema":"pscku.config.v1","sources":{"order":["official",1,"aur"]}}`), CodeType, "/sources/order/1"},
		{"backend_bool", []byte(`{"schema":"pscku.config.v1","aur":{"build":{"backend":true}}}`), CodeType, "/aur/build/backend"},
		{"build_network_string", []byte(`{"schema":"pscku.config.v1","aur":{"build":{"network":"no"}}}`), CodeType, "/aur/build/network"},
		{"install_after_null", []byte(`{"schema":"pscku.config.v1","aur":{"build":{"install_after_build":null}}}`), CodeType, "/aur/build/install_after_build"},
		{"profiles_array", []byte(`{"schema":"pscku.config.v1","profiles":[]}`), CodeType, "/profiles"},
		{"profile_value_string", []byte(`{"schema":"pscku.config.v1","profiles":{"work":"x"}}`), CodeType, "/profiles/work"},
		{"include_string", []byte(`{"schema":"pscku.config.v1","include":"x"}`), CodeType, "/include"},
		{"include_elem_number", []byte(`{"schema":"pscku.config.v1","include":["a",2]}`), CodeType, "/include/1"},

		{"color_case", []byte(`{"schema":"pscku.config.v1","ui":{"color":"Auto"}}`), CodeEnum, "/ui/color"},
		{"color_space", []byte(`{"schema":"pscku.config.v1","ui":{"color":"never "}}`), CodeEnum, "/ui/color"},
		{"verbosity_enum", []byte(`{"schema":"pscku.config.v1","ui":{"verbosity":"loud"}}`), CodeEnum, "/ui/verbosity"},
		{"order_duplicate", []byte(`{"schema":"pscku.config.v1","sources":{"order":["official","official","aur"]}}`), CodeEnum, "/sources/order"},
		{"order_partial", []byte(`{"schema":"pscku.config.v1","sources":{"order":["official","external"]}}`), CodeEnum, "/sources/order"},
		{"order_extra", []byte(`{"schema":"pscku.config.v1","sources":{"order":["official","external","aur","official"]}}`), CodeEnum, "/sources/order"},
		{"order_unknown", []byte(`{"schema":"pscku.config.v1","sources":{"order":["official","external","unknown"]}}`), CodeEnum, "/sources/order"},
		{"backend_unknown", []byte(`{"schema":"pscku.config.v1","aur":{"build":{"backend":"docker"}}}`), CodeEnum, "/aur/build/backend"},
		{"root_profile_invalid", []byte(`{"schema":"pscku.config.v1","profile":"Bad!"}`), CodeEnum, "/profile"},
		{"profile_decl_invalid", []byte(`{"schema":"pscku.config.v1","profiles":{"Work":{}}}`), CodeEnum, "/profiles/Work"},

		{"unknown_root", []byte(validPrefix + `,"unknown":1}`), CodeUnknownKey, "/unknown"},
		{"unknown_dangerous_pacman", []byte(validPrefix + `,"pacman":{"nodeps":true}}`), CodeUnknownKey, "/pacman"},
		{"unknown_ui_nodeps", []byte(validPrefix + `,"ui":{"nodeps":true}}`), CodeUnknownKey, "/ui/nodeps"},
		{"unknown_network_stale", []byte(validPrefix + `,"network":{"allow_stale":true}}`), CodeUnknownKey, "/network/allow_stale"},
		{"unknown_sources_allow", []byte(validPrefix + `,"sources":{"allow":true}}`), CodeUnknownKey, "/sources/allow"},
		{"unknown_aur_sandbox", []byte(validPrefix + `,"aur":{"sandbox":{}}}`), CodeUnknownKey, "/aur/sandbox"},
		{"unknown_build_disable_sandbox", []byte(validPrefix + `,"aur":{"build":{"disable_sandbox":true}}}`), CodeUnknownKey, "/aur/build/disable_sandbox"},
		{"unknown_elevation", []byte(validPrefix + `,"elevation":{"helper":"/tmp/x"}}`), CodeUnknownKey, "/elevation"},
		{"unknown_helper", []byte(validPrefix + `,"helper":{"path":"/tmp/x"}}`), CodeUnknownKey, "/helper"},
		{"unknown_signature", []byte(validPrefix + `,"signature":{"policy":"TrustAll"}}`), CodeUnknownKey, "/signature"},
		{"unknown_hooks", []byte(validPrefix + `,"hooks":{}}`), CodeUnknownKey, "/hooks"},
		{"profile_include_forbidden", []byte(`{"schema":"pscku.config.v1","profiles":{"work":{"include":["x.json"]}}}`), CodeUnknownKey, "/profiles/work/include"},
		{"profile_schema_forbidden", []byte(`{"schema":"pscku.config.v1","profiles":{"work":{"schema":"pscku.config.v1"}}}`), CodeUnknownKey, "/profiles/work/schema"},
		{"profile_profiles_forbidden", []byte(`{"schema":"pscku.config.v1","profiles":{"work":{"profiles":{}}}}`), CodeUnknownKey, "/profiles/work/profiles"},
		{"profile_profile_forbidden", []byte(`{"schema":"pscku.config.v1","profiles":{"work":{"profile":"work"}}}`), CodeUnknownKey, "/profiles/work/profile"},

		{"long_string", []byte(`{"schema":"` + strings.Repeat("a", MaxStringBytes+1) + `"}`), CodeLimit, "/schema"},
		{"deep_nesting", []byte(validPrefix + `,"x":` + strings.Repeat("[", MaxJSONDepth+1) + strings.Repeat("]", MaxJSONDepth+1) + `}`), CodeLimit, ""},
		{"array_too_long", []byte(validPrefix + `,"include":[` + repeatedJSONStrings("x", MaxArrayElements+1) + `]}`), CodeLimit, ""},
		{"include_too_many", []byte(validPrefix + `,"include":[` + repeatedJSONStrings("x", MaxIncludeEntries+1) + `]}`), CodeLimit, "/include"},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadBytes(t, tc.data, Options{}, realDeps(t, nil))
			requireError(t, err, tc.code, tc.path)
		})
	}
}

func repeatedJSONStrings(s string, n int) string {
	parts := make([]string, n)
	q, _ := json.Marshal(s)
	for i := range parts {
		parts[i] = string(q)
	}
	return strings.Join(parts, ",")
}

func TestProfilesTooMany(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"schema":"pscku.config.v1","profiles":{`)
	for i := 0; i <= MaxProfiles; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"p%d":{}`, i)
	}
	b.WriteString(`}}`)
	_, err := loadContent(t, b.String(), nil)
	requireError(t, err, CodeLimit, "/profiles")
}

func TestParserValidEscapesAndNumbers(t *testing.T) {
	v, err := parseStrictJSON([]byte(`{"s":"\ud83d\ude00","t":"a\/b\n","n":-1.25e+3,"b":true,"z":null}`))
	if err != nil {
		t.Fatalf("parseStrictJSON: %v", err)
	}
	found := map[string]jsonValue{}
	for _, m := range v.object {
		found[m.key] = m.val
	}
	if found["s"].strVal != "😀" {
		t.Fatalf("surrogate pair decoded to %q", found["s"].strVal)
	}
	if found["t"].strVal != "a/b\n" {
		t.Fatalf("escapes decoded to %q", found["t"].strVal)
	}
	if found["n"].kind != kindNumber || found["n"].numRaw != "-1.25e+3" {
		t.Fatalf("number = %+v", found["n"])
	}
	if found["b"].kind != kindBool || !found["b"].boolVal || found["z"].kind != kindNull {
		t.Fatalf("literal parse mismatch")
	}
}

// --- profiles and precedence ------------------------------------------------

func TestProfileSelectionPrecedence(t *testing.T) {
	content := `{
	  "schema": "pscku.config.v1",
	  "profile": "file",
	  "profiles": {
	    "file": {"ui": {"color": "never"}},
	    "env": {"ui": {"color": "always"}},
	    "cli": {"network": {"offline": true}}
	  }
	}`
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	writeTestFile(t, p, content, 0o600)
	deps := realDeps(t, nil)

	t.Run("CLI profile wins over environment and file", func(t *testing.T) {
		e, err := Load(Options{ConfigPath: p, Profile: "cli"}, func() Deps {
			d := deps
			d.LookupEnv = envMap(map[string]string{"PSCKU_PROFILE": "env"})
			return d
		}())
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if e.Profile != "cli" || e.UI.Color != ColorAuto || !e.Network.Offline {
			t.Fatalf("unexpected effective: profile=%q ui=%+v offline=%v", e.Profile, e.UI, e.Network.Offline)
		}
	})

	t.Run("environment profile wins over file", func(t *testing.T) {
		e, err := Load(Options{ConfigPath: p}, func() Deps {
			d := deps
			d.LookupEnv = envMap(map[string]string{"PSCKU_PROFILE": "env"})
			return d
		}())
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if e.Profile != "env" || e.UI.Color != ColorAlways {
			t.Fatalf("unexpected effective: profile=%q ui=%+v", e.Profile, e.UI)
		}
	})

	t.Run("file profile used last", func(t *testing.T) {
		e, err := Load(Options{ConfigPath: p}, deps)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if e.Profile != "file" || e.UI.Color != ColorNever {
			t.Fatalf("unexpected effective: profile=%q ui=%+v", e.Profile, e.UI)
		}
	})
}

func TestProfileErrors(t *testing.T) {
	content := `{"schema":"pscku.config.v1","profiles":{"work":{"ui":{"color":"never"}}}}`
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	writeTestFile(t, p, content, 0o600)

	_, err := Load(Options{ConfigPath: p, Profile: "missing"}, realDeps(t, nil))
	ce := requireError(t, err, CodeProfileUnknown, "/profile")
	if ce.Source != "command line" {
		t.Fatalf("source = %q", ce.Source)
	}
	if !strings.Contains(ce.Hint, "work") {
		t.Fatalf("hint should list available profile work: %q", ce.Hint)
	}

	_, err = Load(Options{ConfigPath: p}, func() Deps {
		d := realDeps(t, nil)
		d.LookupEnv = envMap(map[string]string{"PSCKU_PROFILE": "missing"})
		return d
	}())
	ce = requireError(t, err, CodeProfileUnknown, "/profile")
	if ce.Source != "environment PSCKU_PROFILE" {
		t.Fatalf("source = %q", ce.Source)
	}

	_, err = Load(Options{ConfigPath: p, Profile: "Bad!"}, realDeps(t, nil))
	requireError(t, err, CodeProfileUnknown, "/profile")

	_, err = Load(Options{ConfigPath: p}, func() Deps {
		d := realDeps(t, nil)
		d.LookupEnv = envMap(map[string]string{"PSCKU_PROFILE": "Bad!"})
		return d
	}())
	requireError(t, err, CodeEnvValue, "/profile")

	_, err = loadContent(t, `{"schema":"pscku.config.v1","profile":"missing"}`, nil)
	ce = requireError(t, err, CodeProfileUnknown, "/profile")
	if ce.Source != "configuration file" {
		t.Fatalf("source = %q", ce.Source)
	}
}

func TestDefaultProfileOverlayAndUnselectedValidation(t *testing.T) {
	e, err := loadContent(t, `{"schema":"pscku.config.v1","profiles":{"default":{"ui":{"color":"never"}}}}`, nil)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if e.Profile != DefaultProfile || e.UI.Color != ColorNever {
		t.Fatalf("default profile overlay not applied: profile=%q color=%q", e.Profile, e.UI.Color)
	}

	_, err = loadContent(t, `{"schema":"pscku.config.v1","profiles":{"bad":{"ui":{"color":"nope"}}}}`, nil)
	requireError(t, err, CodeEnum, "/profiles/bad/ui/color")
}

func TestProfileLayerMerging(t *testing.T) {
	const euid = 1000
	dir := t.TempDir()
	sysPath := filepath.Join(dir, "sys.json")
	xdg := filepath.Join(dir, "xdg")
	userPath := filepath.Join(xdg, "pscku", "config.json")

	t.Run("user overriding system profile and root profile retained", func(t *testing.T) {
		fs := newFakeFS()
		fs.add(sysPath, `{
		  "schema":"pscku.config.v1",
		  "profile":"work",
		  "profiles":{"work":{"ui":{"color":"never"},"network":{"offline":true}}}
		}`, 0, 0o600)
		fs.add(userPath, `{
		  "schema":"pscku.config.v1",
		  "profiles":{"work":{"ui":{"color":"always"}}}
		}`, euid, 0o600)
		e, err := Load(Options{}, fs.deps(map[string]string{"XDG_CONFIG_HOME": xdg}, sysPath, euid))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if e.Profile != "work" || e.UI.Color != ColorAlways || !e.Network.Offline {
			t.Fatalf("unexpected effective: %+v", e)
		}
	})

	t.Run("user root profile default overrides system profile", func(t *testing.T) {
		fs := newFakeFS()
		fs.add(sysPath, `{
		  "schema":"pscku.config.v1",
		  "profile":"work",
		  "profiles":{"work":{"ui":{"color":"never"}}}
		}`, 0, 0o600)
		fs.add(userPath, `{
		  "schema":"pscku.config.v1",
		  "profile":"default"
		}`, euid, 0o600)
		e, err := Load(Options{}, fs.deps(map[string]string{"XDG_CONFIG_HOME": xdg}, sysPath, euid))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if e.Profile != DefaultProfile || e.UI.Color != ColorAuto {
			t.Fatalf("unexpected effective: profile=%q color=%q", e.Profile, e.UI.Color)
		}
	})

	t.Run("merged profiles across layers capped", func(t *testing.T) {
		var sys, user strings.Builder
		sys.WriteString(`{"schema":"pscku.config.v1","profiles":{`)
		user.WriteString(`{"schema":"pscku.config.v1","profiles":{`)
		// 20 distinct profiles in each file => 40 merged.
		for i := 0; i < 20; i++ {
			if i > 0 {
				sys.WriteByte(',')
				user.WriteByte(',')
			}
			fmt.Fprintf(&sys, `"s%d":{}`, i)
			fmt.Fprintf(&user, `"u%d":{}`, i)
		}
		sys.WriteString(`}}`)
		user.WriteString(`}}`)
		fs := newFakeFS()
		fs.add(sysPath, sys.String(), 0, 0o600)
		fs.add(userPath, user.String(), euid, 0o600)
		_, err := Load(Options{}, fs.deps(map[string]string{"XDG_CONFIG_HOME": xdg}, sysPath, euid))
		requireError(t, err, CodeLimit, "/profiles")
	})
}

func TestSourcesOrderAndShadowWarning(t *testing.T) {
	e, err := loadContent(t, `{"schema":"pscku.config.v1","sources":{"order":["external","official","aur"]}}`, nil)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	checkOrder(t, e.Sources.Order, SourceExternal, SourceOfficial, SourceAUR)
	if len(e.Warnings) != 1 || e.Warnings[0].Code != "config.shadowing" || e.Warnings[0].Path != "/sources/order" {
		t.Fatalf("warnings = %+v, want shadow warning", e.Warnings)
	}

	e, err = loadContent(t, `{"schema":"pscku.config.v1","sources":{"order":["official","aur","external"]}}`, nil)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(e.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %+v", e.Warnings)
	}

	// Profile array replaces base array as a whole.
	e, err = loadContent(t, `{
	  "schema":"pscku.config.v1",
	  "profile":"work",
	  "profiles":{"work":{"sources":{"order":["aur","official","external"]}}}
	}`, nil)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	checkOrder(t, e.Sources.Order, SourceAUR, SourceOfficial, SourceExternal)
	if len(e.Warnings) != 0 {
		t.Fatalf("unexpected warnings for aur/official/external: %+v", e.Warnings)
	}
}

func TestAURBuildSettingsAndPolicy(t *testing.T) {
	for _, backend := range []string{BackendBwrap, BackendNspawn, BackendPodman} {
		e, err := loadContent(t, fmt.Sprintf(`{"schema":"pscku.config.v1","aur":{"build":{"backend":%q}}}`, backend), nil)
		if err != nil {
			t.Fatalf("backend %s rejected at parse: %v", backend, err)
		}
		if e.AUR.Build.Backend != backend {
			t.Fatalf("backend = %q, want %q", e.AUR.Build.Backend, backend)
		}
		err = e.ValidateAURBuild()
		if backend == BackendBwrap {
			if err != nil {
				t.Fatalf("bwrap ValidateAURBuild: %v", err)
			}
		} else {
			requireError(t, err, CodeSandboxUnavailable, "/aur/build/backend")
		}
	}

	t.Run("network true flagged policy.refused", func(t *testing.T) {
		e, err := loadContent(t, `{"schema":"pscku.config.v1","aur":{"build":{"network":true}}}`, nil)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if !e.AUR.Build.Network {
			t.Fatalf("network = false, want true")
		}
		requireError(t, e.ValidateAURBuild(), CodePolicyRefused, "/aur/build/network")
	})

	t.Run("install_after_build true flagged", func(t *testing.T) {
		e, err := loadContent(t, `{"schema":"pscku.config.v1","aur":{"build":{"install_after_build":true}}}`, nil)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		requireError(t, e.ValidateAURBuild(), CodePolicyInstallAfter, "/aur/build/install_after_build")
	})

	t.Run("profile can turn network true off or on", func(t *testing.T) {
		off, err := loadContent(t, `{
		  "schema":"pscku.config.v1",
		  "profile":"work",
		  "aur":{"build":{"network":true}},
		  "profiles":{"work":{"aur":{"build":{"network":false}}}}
		}`, nil)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if off.AUR.Build.Network {
			t.Fatalf("effective network = true, want false")
		}
		if err := off.ValidateAURBuild(); err != nil {
			t.Fatalf("ValidateAURBuild: %v", err)
		}

		on, err := loadContent(t, `{
		  "schema":"pscku.config.v1",
		  "profile":"work",
		  "profiles":{"work":{"aur":{"build":{"network":true}}}}
		}`, nil)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		requireError(t, on.ValidateAURBuild(), CodePolicyRefused, "/aur/build/network")
	})
}

// --- environment and CLI overrides ------------------------------------------

func TestOfflineEnvironmentAndCLI(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	writeTestFile(t, p, `{"schema":"pscku.config.v1","network":{"offline":false}}`, 0o600)

	for _, tc := range []struct {
		val  string
		want bool
	}{
		{"true", true}, {"1", true}, {"false", false}, {"0", false},
	} {
		deps := realDeps(t, map[string]string{"PSCKU_OFFLINE": tc.val})
		e, err := Load(Options{ConfigPath: p}, deps)
		if err != nil {
			t.Fatalf("PSCKU_OFFLINE=%q: %v", tc.val, err)
		}
		if e.Network.Offline != tc.want {
			t.Fatalf("PSCKU_OFFLINE=%q: offline=%v, want %v", tc.val, e.Network.Offline, tc.want)
		}
	}

	for _, bad := range []string{"", "yes", "TRUE", " true", "2"} {
		deps := realDeps(t, map[string]string{"PSCKU_OFFLINE": bad})
		_, err := Load(Options{ConfigPath: p}, deps)
		requireError(t, err, CodeEnvValue, "/network/offline")
	}

	// Explicit CLI value overrides a valid env value.
	deps := realDeps(t, map[string]string{"PSCKU_OFFLINE": "1"})
	f := false
	e, err := Load(Options{ConfigPath: p, Offline: &f}, deps)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if e.Network.Offline {
		t.Fatalf("CLI --offline=false did not override env")
	}

	// Invalid env remains an error even with a CLI override (fail closed).
	deps = realDeps(t, map[string]string{"PSCKU_OFFLINE": "yes"})
	_, err = Load(Options{ConfigPath: p, Offline: &f}, deps)
	requireError(t, err, CodeEnvValue, "/network/offline")
}

func TestPresentationOverridesAndNoColor(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	writeTestFile(t, p, `{"schema":"pscku.config.v1","ui":{"color":"auto","verbosity":"normal"}}`, 0o600)

	t.Run("NO_COLOR resolves auto to never", func(t *testing.T) {
		e, err := Load(Options{ConfigPath: p}, realDeps(t, map[string]string{"NO_COLOR": "1"}))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if e.UI.Color != ColorNever {
			t.Fatalf("color = %q, want never", e.UI.Color)
		}
	})

	t.Run("NO_COLOR does not override explicit always", func(t *testing.T) {
		pAlways := filepath.Join(dir, "always.json")
		writeTestFile(t, pAlways, `{"schema":"pscku.config.v1","ui":{"color":"always"}}`, 0o600)
		e, err := Load(Options{ConfigPath: pAlways}, realDeps(t, map[string]string{"NO_COLOR": "1"}))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if e.UI.Color != ColorAlways {
			t.Fatalf("color = %q, want always", e.UI.Color)
		}
	})

	t.Run("empty NO_COLOR ignored", func(t *testing.T) {
		e, err := Load(Options{ConfigPath: p}, realDeps(t, map[string]string{"NO_COLOR": ""}))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if e.UI.Color != ColorAuto {
			t.Fatalf("color = %q, want auto", e.UI.Color)
		}
	})

	t.Run("CLI color and verbosity override profile and file", func(t *testing.T) {
		writeTestFile(t, p, `{
		  "schema":"pscku.config.v1",
		  "profile":"work",
		  "profiles":{"work":{"ui":{"color":"never","verbosity":"quiet"}}}
		}`, 0o600)
		color := "always"
		verb := "verbose"
		e, err := Load(Options{ConfigPath: p, Color: &color, Verbosity: &verb},
			realDeps(t, map[string]string{"NO_COLOR": "1"}))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if e.UI.Color != ColorAlways || e.UI.Verbosity != VerbosityVerbose {
			t.Fatalf("ui = %+v", e.UI)
		}
	})

	t.Run("invalid CLI values rejected", func(t *testing.T) {
		badColor := "rainbow"
		_, err := Load(Options{ConfigPath: p, Color: &badColor}, realDeps(t, nil))
		requireError(t, err, CodeUsageInvalidArg, "/ui/color")
		badVerb := "loud"
		_, err = Load(Options{ConfigPath: p, Verbosity: &badVerb}, realDeps(t, nil))
		requireError(t, err, CodeUsageInvalidArg, "/ui/verbosity")
	})
}

func TestEmptyEnvSelectionsIgnoredAndUnknownPSCKU(t *testing.T) {
	dir := t.TempDir()
	userPath := filepath.Join(dir, "pscku", "config.json")
	writeTestFile(t, userPath, `{
	  "schema":"pscku.config.v1",
	  "profile":"work",
	  "profiles":{"work":{"ui":{"color":"never"}}}
	}`, 0o600)
	e, err := Load(Options{}, realDeps(t, map[string]string{
		"XDG_CONFIG_HOME":        dir,
		"PSCKU_CONFIG":           "",
		"PSCKU_PROFILE":          "",
		"PSCKU_ELEVATE":          "/tmp/evil",
		"PSCKU_DESKTOP_OVERRIDE": "x",
	}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if e.Selection != SelectionSystemUser || e.Profile != "work" || e.UI.Color != ColorNever {
		t.Fatalf("unexpected effective: selection=%q profile=%q color=%q", e.Selection, e.Profile, e.UI.Color)
	}
}

// --- includes ---------------------------------------------------------------

func TestIncludeOrderingAndRelativeResolution(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "config.json")
	writeTestFile(t, root, `{
	  "schema":"pscku.config.v1",
	  "include":["a.json","b.json"],
	  "ui":{"color":"never"}
	}`, 0o600)
	writeTestFile(t, filepath.Join(dir, "a.json"), `{
	  "schema":"pscku.config.v1",
	  "include":["sub/c.json"]
	}`, 0o600)
	writeTestFile(t, filepath.Join(dir, "sub", "c.json"), `{
	  "schema":"pscku.config.v1",
	  "ui":{"verbosity":"quiet"}
	}`, 0o600)
	// a.json overrides c.json; b.json overrides a.json; root overrides all includes.
	writeTestFile(t, filepath.Join(dir, "b.json"), `{
	  "schema":"pscku.config.v1",
	  "ui":{"color":"always"},
	  "network":{"offline":true}
	}`, 0o600)
	// Use an include chain in a subdirectory to verify relative resolution:
	// replace a.json to include sub/c.json and set verbosity itself.
	writeTestFile(t, filepath.Join(dir, "a.json"), `{
	  "schema":"pscku.config.v1",
	  "include":["sub/c.json"],
	  "ui":{"verbosity":"verbose"}
	}`, 0o600)
	// sub/c includes ../d.json to verify resolution relative to sub/.
	writeTestFile(t, filepath.Join(dir, "sub", "c.json"), `{
	  "schema":"pscku.config.v1",
	  "include":["../d.json"]
	}`, 0o600)
	writeTestFile(t, filepath.Join(dir, "d.json"), `{
	  "schema":"pscku.config.v1",
	  "ui":{"verbosity":"quiet"}
	}`, 0o600)

	e, err := Load(Options{ConfigPath: root}, realDeps(t, nil))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if e.UI.Color != ColorNever {
		t.Fatalf("color = %q, want never (root overrides b)", e.UI.Color)
	}
	if e.UI.Verbosity != VerbosityVerbose {
		t.Fatalf("verbosity = %q, want verbose (a overrides c)", e.UI.Verbosity)
	}
	if !e.Network.Offline {
		t.Fatalf("offline = false, want true from b")
	}
	if len(e.Files) != 5 {
		t.Fatalf("loaded files = %d, want 5", len(e.Files))
	}
}

func TestIncludeProfilesMergeAndForbiddenKeys(t *testing.T) {
	t.Run("included profile merges with root profile", func(t *testing.T) {
		dir := t.TempDir()
		root := filepath.Join(dir, "config.json")
		writeTestFile(t, root, `{
		  "schema":"pscku.config.v1",
		  "include":["inc.json"],
		  "profile":"work",
		  "profiles":{"work":{"network":{"offline":true}}}
		}`, 0o600)
		writeTestFile(t, filepath.Join(dir, "inc.json"), `{
		  "schema":"pscku.config.v1",
		  "profiles":{"work":{"ui":{"color":"never"}}}
		}`, 0o600)
		e, err := Load(Options{ConfigPath: root}, realDeps(t, nil))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if e.UI.Color != ColorNever || !e.Network.Offline {
			t.Fatalf("unexpected effective: color=%q offline=%v", e.UI.Color, e.Network.Offline)
		}
	})

	t.Run("included file cannot set profile", func(t *testing.T) {
		dir := t.TempDir()
		root := filepath.Join(dir, "config.json")
		inc := filepath.Join(dir, "inc.json")
		writeTestFile(t, root, `{"schema":"pscku.config.v1","include":["inc.json"]}`, 0o600)
		writeTestFile(t, inc, `{"schema":"pscku.config.v1","profile":"work"}`, 0o600)
		_, err := Load(Options{ConfigPath: root}, realDeps(t, nil))
		ce := requireError(t, err, CodeIncludeForbiddenKey, "/profile")
		if ce.File != inc {
			t.Fatalf("file = %q, want %q", ce.File, inc)
		}
		if len(ce.Chain) != 2 || ce.Chain[0] != root || ce.Chain[1] != inc {
			t.Fatalf("chain = %#v, want [%s %s]", ce.Chain, root, inc)
		}
	})

	t.Run("included file missing schema", func(t *testing.T) {
		dir := t.TempDir()
		root := filepath.Join(dir, "config.json")
		inc := filepath.Join(dir, "inc.json")
		writeTestFile(t, root, `{"schema":"pscku.config.v1","include":["inc.json"]}`, 0o600)
		writeTestFile(t, inc, `{}`, 0o600)
		_, err := Load(Options{ConfigPath: root}, realDeps(t, nil))
		ce := requireError(t, err, CodeSchemaMissing, "/schema")
		if ce.File != inc || len(ce.Chain) != 2 {
			t.Fatalf("unexpected error location: file=%q chain=%#v", ce.File, ce.Chain)
		}
	})

	t.Run("profile overlay cannot include", func(t *testing.T) {
		dir := t.TempDir()
		root := filepath.Join(dir, "config.json")
		writeTestFile(t, root, `{
		  "schema":"pscku.config.v1",
		  "profiles":{"work":{"include":["inc.json"]}}
		}`, 0o600)
		_, err := Load(Options{ConfigPath: root}, realDeps(t, nil))
		requireError(t, err, CodeUnknownKey, "/profiles/work/include")
	})
}

func TestIncludeCycleAndDuplicates(t *testing.T) {
	t.Run("cycle", func(t *testing.T) {
		dir := t.TempDir()
		a := filepath.Join(dir, "a.json")
		b := filepath.Join(dir, "b.json")
		writeTestFile(t, a, `{"schema":"pscku.config.v1","include":["b.json"]}`, 0o600)
		writeTestFile(t, b, `{"schema":"pscku.config.v1","include":["a.json"]}`, 0o600)
		_, err := Load(Options{ConfigPath: a}, realDeps(t, nil))
		ce := requireError(t, err, CodeIncludeCycle, "/")
		if len(ce.Chain) != 3 || ce.Chain[0] != a || ce.Chain[2] != a {
			t.Fatalf("chain = %#v, want a -> b -> a", ce.Chain)
		}
	})

	t.Run("duplicate include", func(t *testing.T) {
		dir := t.TempDir()
		root := filepath.Join(dir, "config.json")
		a := filepath.Join(dir, "a.json")
		writeTestFile(t, root, `{"schema":"pscku.config.v1","include":["a.json","a.json"]}`, 0o600)
		writeTestFile(t, a, `{"schema":"pscku.config.v1"}`, 0o600)
		_, err := Load(Options{ConfigPath: root}, realDeps(t, nil))
		ce := requireError(t, err, CodeIncludeCycle, "/")
		if len(ce.Chain) != 2 {
			t.Fatalf("chain = %#v, want root -> a", ce.Chain)
		}
	})

	t.Run("symlink alias to already loaded file is a cycle/duplicate", func(t *testing.T) {
		dir := t.TempDir()
		a := filepath.Join(dir, "a.json")
		link := filepath.Join(dir, "a-link.json")
		writeTestFile(t, a, `{"schema":"pscku.config.v1","include":["a-link.json"]}`, 0o600)
		if err := os.Symlink(a, link); err != nil {
			t.Fatal(err)
		}
		_, err := Load(Options{ConfigPath: a}, realDeps(t, nil))
		requireError(t, err, CodeIncludeCycle, "/")
	})
}

func TestIncludePathsRejected(t *testing.T) {
	paths := []string{
		"",
		"https://example.invalid/config.json",
		"file:relative.json",
		"a\nb",
		"a\x00b",
		"a\x7fb",
	}
	for _, p := range paths {
		p := p
		t.Run(fmt.Sprintf("%q", p), func(t *testing.T) {
			q, _ := json.Marshal(p)
			content := `{"schema":"pscku.config.v1","include":[` + string(q) + `]}`
			_, err := loadContent(t, content, nil)
			requireError(t, err, CodeSyntax, "/include/0")
		})
	}
}

func TestIncludeMissingAndNoExpansion(t *testing.T) {
	t.Run("missing include is unreadable with chain", func(t *testing.T) {
		dir := t.TempDir()
		root := filepath.Join(dir, "config.json")
		missing := filepath.Join(dir, "missing.json")
		writeTestFile(t, root, `{"schema":"pscku.config.v1","include":["missing.json"]}`, 0o600)
		_, err := Load(Options{ConfigPath: root}, realDeps(t, nil))
		ce := requireError(t, err, CodeUnreadable, "/")
		if ce.File != missing || len(ce.Chain) != 2 {
			t.Fatalf("unexpected error location: file=%q chain=%#v", ce.File, ce.Chain)
		}
	})

	t.Run("no glob expansion", func(t *testing.T) {
		dir := t.TempDir()
		root := filepath.Join(dir, "config.json")
		writeTestFile(t, root, `{"schema":"pscku.config.v1","include":["*.json"]}`, 0o600)
		writeTestFile(t, filepath.Join(dir, "other.json"), `{"schema":"pscku.config.v1"}`, 0o600)
		_, err := Load(Options{ConfigPath: root}, realDeps(t, map[string]string{"HOME": dir}))
		ce := requireError(t, err, CodeUnreadable, "/")
		if ce.File != filepath.Join(dir, "*.json") {
			t.Fatalf("include path was expanded: %q", ce.File)
		}
	})

	t.Run("no tilde expansion", func(t *testing.T) {
		dir := t.TempDir()
		root := filepath.Join(dir, "config.json")
		writeTestFile(t, root, `{"schema":"pscku.config.v1","include":["~/x.json"]}`, 0o600)
		_, err := Load(Options{ConfigPath: root}, realDeps(t, map[string]string{"HOME": dir}))
		ce := requireError(t, err, CodeUnreadable, "/")
		want := filepath.Join(dir, "~", "x.json")
		if ce.File != want {
			t.Fatalf("include path = %q, want literal %q", ce.File, want)
		}
	})
}

func TestIncludeLimits(t *testing.T) {
	t.Run("depth 8 allowed", func(t *testing.T) {
		dir := t.TempDir()
		root := filepath.Join(dir, "config.json")
		n := make([]string, MaxIncludeDepth+1)
		for i := range n {
			n[i] = filepath.Join(dir, fmt.Sprintf("d%d.json", i))
		}
		writeTestFile(t, root, `{"schema":"pscku.config.v1","include":["d0.json"]}`, 0o600)
		for i := 0; i < MaxIncludeDepth; i++ {
			next := fmt.Sprintf("d%d.json", i+1)
			if i == MaxIncludeDepth-1 {
				// d7 (depth 8) has no further include.
				writeTestFile(t, n[i], `{"schema":"pscku.config.v1"}`, 0o600)
			} else {
				writeTestFile(t, n[i], fmt.Sprintf(`{"schema":"pscku.config.v1","include":[%q]}`, next), 0o600)
			}
		}
		if _, err := Load(Options{ConfigPath: root}, realDeps(t, nil)); err != nil {
			t.Fatalf("depth 8 should be allowed: %v", err)
		}
		// Add one more include at depth 8 => rejected.
		writeTestFile(t, n[MaxIncludeDepth-1], `{"schema":"pscku.config.v1","include":["d9.json"]}`, 0o600)
		_, err := Load(Options{ConfigPath: root}, realDeps(t, nil))
		requireError(t, err, CodeLimit, "/include/0")
	})

	t.Run("file count 16 allowed and 17 rejected", func(t *testing.T) {
		dir := t.TempDir()
		root := filepath.Join(dir, "config.json")
		incs := make([]string, MaxLoadedFiles-1)
		for i := range incs {
			name := fmt.Sprintf("i%d.json", i)
			incs[i] = `"` + name + `"`
			writeTestFile(t, filepath.Join(dir, name), `{"schema":"pscku.config.v1"}`, 0o600)
		}
		writeTestFile(t, root, `{"schema":"pscku.config.v1","include":[`+strings.Join(incs, ",")+`]}`, 0o600)
		if _, err := Load(Options{ConfigPath: root}, realDeps(t, nil)); err != nil {
			t.Fatalf("16 total files should be allowed: %v", err)
		}
		extraName := "extra.json"
		writeTestFile(t, filepath.Join(dir, extraName), `{"schema":"pscku.config.v1"}`, 0o600)
		incs = append(incs, `"`+extraName+`"`)
		writeTestFile(t, root, `{"schema":"pscku.config.v1","include":[`+strings.Join(incs, ",")+`]}`, 0o600)
		_, err := Load(Options{ConfigPath: root}, realDeps(t, nil))
		requireError(t, err, CodeLimit, "/")
	})

	t.Run("per-file size limit", func(t *testing.T) {
		content := `{"schema":"pscku.config.v1"}` + strings.Repeat(" ", MaxFileBytes)
		_, err := loadContent(t, content, nil)
		requireError(t, err, CodeLimit, "")
	})

	t.Run("total bytes limit", func(t *testing.T) {
		dir := t.TempDir()
		root := filepath.Join(dir, "config.json")
		var incs []string
		// 5 * 230 KiB > 1 MiB total; each file is under 256 KiB.
		pad := strings.Repeat(" ", 230*1024)
		for i := 0; i < 5; i++ {
			name := fmt.Sprintf("big%d.json", i)
			incs = append(incs, `"`+name+`"`)
			writeTestFile(t, filepath.Join(dir, name), `{"schema":"pscku.config.v1"}`+pad, 0o600)
		}
		writeTestFile(t, root, `{"schema":"pscku.config.v1","include":[`+strings.Join(incs, ",")+`]}`, 0o600)
		_, err := Load(Options{ConfigPath: root}, realDeps(t, nil))
		requireError(t, err, CodeLimit, "/")
	})
}

// --- precedence worked example and frozen snapshot --------------------------

func TestPrecedenceWorkedExample(t *testing.T) {
	const euid = 1000
	dir := t.TempDir()
	sysPath := filepath.Join(dir, "etc-pscku-config.json")
	xdg := filepath.Join(dir, "xdg")
	userPath := filepath.Join(xdg, "pscku", "config.json")
	outputPath := filepath.Join(xdg, "pscku", "conf.d", "output.json")

	fs := newFakeFS()
	fs.add(sysPath, `{
	  "schema":"pscku.config.v1",
	  "ui":{"color":"never"},
	  "network":{"offline":true}
	}`, 0, 0o600)
	fs.add(userPath, `{
	  "schema":"pscku.config.v1",
	  "profile":"work",
	  "include":["conf.d/output.json"],
	  "profiles":{
	    "work":{"ui":{"color":"always"},"aur":{"build":{"network":true}}}
	  },
	  "ui":{"color":"auto"},
	  "network":{"offline":false},
	  "aur":{"build":{"network":false}}
	}`, euid, 0o600)
	fs.add(outputPath, `{
	  "schema":"pscku.config.v1",
	  "ui":{"color":"always"}
	}`, euid, 0o600)

	deps := fs.deps(map[string]string{
		"XDG_CONFIG_HOME": xdg,
		"PSCKU_OFFLINE":   "1",
	}, sysPath, euid)
	color := ColorNever
	e, err := Load(Options{Color: &color}, deps)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if e.Profile != "work" {
		t.Fatalf("profile = %q, want work", e.Profile)
	}
	if e.UI.Color != ColorNever {
		t.Fatalf("ui.color = %q, want never (CLI)", e.UI.Color)
	}
	if !e.Network.Offline {
		t.Fatalf("network.offline = false, want true (PSCKU_OFFLINE=1)")
	}
	if !e.AUR.Build.Network || e.AUR.Build.Backend != BackendBwrap {
		t.Fatalf("aur.build = %+v, want network true backend bwrap", e.AUR.Build)
	}
	checkOrder(t, e.Sources.Order, SourceOfficial, SourceExternal, SourceAUR)
	if e.Selection != SelectionSystemUser {
		t.Fatalf("selection = %q", e.Selection)
	}
	if len(e.Files) != 3 {
		t.Fatalf("files = %d, want 3", len(e.Files))
	}
	requireError(t, e.ValidateAURBuild(), CodePolicyRefused, "/aur/build/network")

	// Without CLI color, profile work selects color always.
	deps2 := fs.deps(map[string]string{"XDG_CONFIG_HOME": xdg}, sysPath, euid)
	e2, err := Load(Options{}, deps2)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if e2.UI.Color != ColorAlways {
		t.Fatalf("ui.color = %q, want always", e2.UI.Color)
	}
	if e2.Network.Offline {
		t.Fatalf("network.offline = true, want false from user base when env unset")
	}
}

func TestFrozenEffectiveSnapshot(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	writeTestFile(t, p, `{"schema":"pscku.config.v1","ui":{"color":"never"}}`, 0o600)
	e, err := Load(Options{ConfigPath: p}, realDeps(t, nil))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	writeTestFile(t, p, `{"schema":"pscku.config.v1","ui":{"color":"always"}}`, 0o600)
	if e.UI.Color != ColorNever {
		t.Fatalf("effective snapshot changed after file rewrite: %q", e.UI.Color)
	}
	e2, err := Load(Options{ConfigPath: p}, realDeps(t, nil))
	if err != nil {
		t.Fatalf("second Load: %v", err)
	}
	if e2.UI.Color != ColorAlways {
		t.Fatalf("second Load color = %q, want always", e2.UI.Color)
	}

	// Mutating a returned slice must not poison later loads.
	e2.Sources.Order[0] = "tampered"
	e3, err := loadContent(t, `{"schema":"pscku.config.v1"}`, nil)
	if err != nil {
		t.Fatalf("third Load: %v", err)
	}
	checkOrder(t, e3.Sources.Order, SourceOfficial, SourceExternal, SourceAUR)
}
