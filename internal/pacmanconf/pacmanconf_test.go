package pacmanconf

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestParseOptionsRepositoriesCommentsAndDuplicateKeys(t *testing.T) {
	input := "\ufeff# comment line\n" +
		"   # indented comment\n" +
		"[options]\n" +
		"Architecture = x86_64 # trailing comment\n" +
		"Architecture = aarch64\n" +
		"RootDir = /\n" +
		"DBPath = /var/lib/pacman\n" +
		"CacheDir = /var/cache/pacman/pkg\n" +
		"GPGDir = /etc/pacman.d/gnupg\n" +
		"LogFile = /var/log/pacman.log\n" +
		"HookDir = /usr/share/libalpm/hooks/\n" +
		"HookDir = /etc/pacman.d/hooks/\n" +
		"Color\n" +
		"ParallelDownloads = 5\n" +
		"ParallelDownloads = 7\n" +
		"SigLevel = Required\n" +
		"SigLevel = DatabaseOptional\n" +
		"CheckSpace = true\n" +
		"CustomOption = alpha\n" +
		"CustomOption = beta\n" +
		"BareFlag\n" +
		"\n" +
		"[core]\n" +
		"Server = https://mirror.example.org/core/os/$arch?token=a=b=c#fragment\n" +
		"Server = https://backup.example.org/core/os/$arch\n" +
		"SigLevel = Required PackageOptional\n" +
		"Usage = Sync Search\n" +
		"RepoExtra = kept\n" +
		"\n" +
		"[extra]\n" +
		"Server = https://mirror.example.org/extra/os/$arch\n"

	cfg, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	o := cfg.Options
	if !reflect.DeepEqual(o.Architecture, []string{"x86_64", "aarch64"}) {
		t.Errorf("Architecture = %#v", o.Architecture)
	}
	if o.RootDir != "/" || o.DBPath != "/var/lib/pacman" || o.CacheDir != "/var/cache/pacman/pkg" ||
		o.GPGDir != "/etc/pacman.d/gnupg" || o.LogFile != "/var/log/pacman.log" || o.HookDir != "/etc/pacman.d/hooks/" {
		t.Errorf("scalar options wrong: %+v", o)
	}
	if !o.Color || !o.CheckSpace {
		t.Errorf("expected Color and CheckSpace true, got %+v", o)
	}
	if o.ParallelDownloads != 7 {
		t.Errorf("ParallelDownloads = %d, want 7", o.ParallelDownloads)
	}
	if !reflect.DeepEqual(o.SigLevel, []string{"Required", "DatabaseOptional"}) {
		t.Errorf("SigLevel = %#v", o.SigLevel)
	}
	if got := o.Extra["CustomOption"]; !reflect.DeepEqual(got, []string{"alpha", "beta"}) {
		t.Errorf("CustomOption = %#v", got)
	}
	if got := o.Extra["BareFlag"]; !reflect.DeepEqual(got, []string{"true"}) {
		t.Errorf("BareFlag = %#v", got)
	}
	if len(cfg.Repositories) != 2 {
		t.Fatalf("got %d repositories, want 2", len(cfg.Repositories))
	}
	core := cfg.Repositories[0]
	if core.Name != "core" {
		t.Errorf("repo name = %q", core.Name)
	}
	wantServers := []string{
		"https://mirror.example.org/core/os/$arch?token=a=b=c#fragment",
		"https://backup.example.org/core/os/$arch",
	}
	if !reflect.DeepEqual(core.Servers, wantServers) {
		t.Errorf("Servers = %#v", core.Servers)
	}
	if !reflect.DeepEqual(core.SigLevel, []string{"Required", "PackageOptional"}) {
		t.Errorf("repo SigLevel = %#v", core.SigLevel)
	}
	if !reflect.DeepEqual(core.Usage, []string{"Sync", "Search"}) {
		t.Errorf("repo Usage = %#v", core.Usage)
	}
	if got := core.Extra["RepoExtra"]; !reflect.DeepEqual(got, []string{"kept"}) {
		t.Errorf("RepoExtra = %#v", got)
	}
	if cfg.Repositories[1].Name != "extra" || len(cfg.Repositories[1].Servers) != 1 {
		t.Errorf("extra repo = %+v", cfg.Repositories[1])
	}
}

func TestParseDuplicateRepoSectionsMerge(t *testing.T) {
	input := `[options]
CheckSpace = false
[core]
Server = https://one.example.org/$repo/os/$arch
[core]
Server = https://two.example.org/$repo/os/$arch
Usage = Install
[options]
CheckSpace
Color = yes
`
	cfg, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(cfg.Repositories) != 1 {
		t.Fatalf("got %d repositories, want merged 1", len(cfg.Repositories))
	}
	core := cfg.Repositories[0]
	if want := []string{
		"https://one.example.org/$repo/os/$arch",
		"https://two.example.org/$repo/os/$arch",
	}; !reflect.DeepEqual(core.Servers, want) {
		t.Errorf("Servers = %#v, want %#v", core.Servers, want)
	}
	if !reflect.DeepEqual(core.Usage, []string{"Install"}) {
		t.Errorf("Usage = %#v", core.Usage)
	}
	if !cfg.Options.CheckSpace || !cfg.Options.Color {
		t.Errorf("merged options = %+v", cfg.Options)
	}
}

func TestParseInlineUnknownAndURLValuesWithEquals(t *testing.T) {
	input := `[options]
X-Repo = https://example.test/a?x=1&y=2
[myrepo]
Server = https://user:pass@mirror.example.test/path?foo=bar&baz=qux
`
	cfg, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := cfg.Options.Extra["X-Repo"]; !reflect.DeepEqual(got, []string{"https://example.test/a?x=1&y=2"}) {
		t.Errorf("X-Repo = %#v", got)
	}
	want := "https://user:pass@mirror.example.test/path?foo=bar&baz=qux"
	if got := cfg.Repositories[0].Servers; !reflect.DeepEqual(got, []string{want}) {
		t.Errorf("Servers = %#v, want [%q]", got, want)
	}
}

func TestLoadRelativeLiteralInclude(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "pacman.conf"), `[options]
Include = options.conf
[core]
Include = mirrors/core.conf
`)
	writeFile(t, filepath.Join(dir, "options.conf"), `Architecture = x86_64
Color
Custom = included
`)
	writeFile(t, filepath.Join(dir, "mirrors", "core.conf"), `Server = https://a.example.org/$repo/os/$arch
Server = https://b.example.org/$repo/os/$arch
`)

	cfg, err := Load(filepath.Join(dir, "pacman.conf"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !reflect.DeepEqual(cfg.Options.Architecture, []string{"x86_64"}) || !cfg.Options.Color {
		t.Errorf("options = %+v", cfg.Options)
	}
	if got := cfg.Options.Extra["Custom"]; !reflect.DeepEqual(got, []string{"included"}) {
		t.Errorf("Custom = %#v", got)
	}
	if len(cfg.Repositories) != 1 || cfg.Repositories[0].Name != "core" {
		t.Fatalf("repositories = %+v", cfg.Repositories)
	}
	if want := []string{
		"https://a.example.org/$repo/os/$arch",
		"https://b.example.org/$repo/os/$arch",
	}; !reflect.DeepEqual(cfg.Repositories[0].Servers, want) {
		t.Errorf("Servers = %#v, want %#v", cfg.Repositories[0].Servers, want)
	}
}

func TestLoadRelativeIncludeGlobOrderAndNoMatchIgnored(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "pacman.conf"), `[options]
Include = conf.d/*.conf
Include = conf.d/none-*.conf
[core]
Include = mirrors.d/*.conf
`)
	writeFile(t, filepath.Join(dir, "conf.d", "20-second.conf"), "ParallelDownloads = 2\n")
	writeFile(t, filepath.Join(dir, "conf.d", "10-first.conf"), "ParallelDownloads = 4\nArchitecture = x86_64\n")
	writeFile(t, filepath.Join(dir, "mirrors.d", "20-b.conf"), "Server = https://b.example.org/$repo\n")
	writeFile(t, filepath.Join(dir, "mirrors.d", "10-a.conf"), "Server = https://a.example.org/$repo\n")

	cfg, err := Load(filepath.Join(dir, "pacman.conf"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Options.ParallelDownloads != 2 {
		t.Errorf("ParallelDownloads = %d, want 2 (lexical glob order)", cfg.Options.ParallelDownloads)
	}
	if !reflect.DeepEqual(cfg.Options.Architecture, []string{"x86_64"}) {
		t.Errorf("Architecture = %#v", cfg.Options.Architecture)
	}
	if len(cfg.Repositories) != 1 {
		t.Fatalf("repositories = %+v", cfg.Repositories)
	}
	want := []string{"https://a.example.org/$repo", "https://b.example.org/$repo"}
	if !reflect.DeepEqual(cfg.Repositories[0].Servers, want) {
		t.Errorf("Servers = %#v, want %#v", cfg.Repositories[0].Servers, want)
	}
}

func TestLoadNestedRelativeIncludeUsesIncludingFileDir(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "pacman.conf"), `[options]
Include = sub/a.conf
`)
	writeFile(t, filepath.Join(dir, "sub", "a.conf"), `Include = deeper/b.conf
`)
	writeFile(t, filepath.Join(dir, "sub", "deeper", "b.conf"), `Color
HookDir = /hooks/dir
`)
	cfg, err := Load(filepath.Join(dir, "pacman.conf"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Options.Color || cfg.Options.HookDir != "/hooks/dir" {
		t.Errorf("options = %+v", cfg.Options)
	}
}

func TestLoadMissingLiteralIncludeErrors(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "pacman.conf"), "[options]\nInclude = does-not-exist.conf\n")
	if _, err := Load(filepath.Join(dir, "pacman.conf")); err == nil {
		t.Fatal("expected error for missing literal Include")
	}
}

func TestLoadIncludeCycleErrors(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "pacman.conf"), "[options]\nInclude = a.conf\n")
	writeFile(t, filepath.Join(dir, "a.conf"), "Include = b.conf\n")
	writeFile(t, filepath.Join(dir, "b.conf"), "Include = a.conf\n")
	_, err := Load(filepath.Join(dir, "pacman.conf"))
	if err == nil {
		t.Fatal("expected include cycle error")
	}
	if !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected cycle error, got: %v", err)
	}
}

func TestLoadSelfIncludeCycleErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pacman.conf")
	writeFile(t, path, "[options]\nInclude = pacman.conf\n")
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected cycle error, got: %v", err)
	}
}

func TestLoadIncludeDepthLimitErrors(t *testing.T) {
	dir := t.TempDir()
	const count = maxIncludeDepth + 2
	for i := 0; i < count; i++ {
		content := "Color\n"
		if i+1 < count {
			content = "Include = f" + itoa(i+1) + ".conf\n"
		}
		writeFile(t, filepath.Join(dir, "f"+itoa(i)+".conf"), content)
	}
	_, err := Load(filepath.Join(dir, "f0.conf"))
	if err == nil || !strings.Contains(err.Error(), "depth") {
		t.Fatalf("expected depth limit error, got: %v", err)
	}
}

func TestParseErrors(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"invalid bool", "[options]\nColor = maybe\n", "Color"},
		{"invalid int", "[options]\nParallelDownloads = many\n", "ParallelDownloads"},
		{"negative int", "[options]\nParallelDownloads = -1\n", "ParallelDownloads"},
		{"missing scalar value", "[options]\nRootDir\n", "RootDir"},
		{"empty section", "[ ]\n", "section"},
		{"malformed section", "[options\n", "section"},
		{"entry outside section", "Color\n", "before any section"},
		{"missing include path", "[options]\nInclude = \n", "Include"},
		{"missing server value", "[core]\nServer =\n", "Server"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tc.input))
			if err == nil {
				t.Fatalf("expected error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestParseBooleanForms(t *testing.T) {
	cases := []struct {
		input string
		check bool
		color bool
	}{
		{"[options]\nColor\nCheckSpace\n", true, true},
		{"[options]\nColor = true\nCheckSpace = yes\n", true, true},
		{"[options]\nColor = false\nCheckSpace = no\n", false, false},
		{"[options]\nColor = 1\nCheckSpace = 0\n", false, true},
		{"[options]\nColor = on\nCheckSpace = off\n", false, true},
	}
	for _, tc := range cases {
		cfg, err := Parse(strings.NewReader(tc.input))
		if err != nil {
			t.Fatalf("Parse(%q): %v", tc.input, err)
		}
		if cfg.Options.Color != tc.color || cfg.Options.CheckSpace != tc.check {
			t.Errorf("Parse(%q) = Color:%v CheckSpace:%v, want %v/%v",
				tc.input, cfg.Options.Color, cfg.Options.CheckSpace, tc.color, tc.check)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}
