package pacmanconf

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLoadStrictValidConfigIncludesArchitectureAutoAndHoldPkg(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "pacman.conf"), `[options]
Architecture = auto
DBPath = /var/lib/pacman
HoldPkg = pacman glibc
holdpkg = foo* bar?
Include = conf.d/*.conf
[core]
Include = mirrors.d/*.conf
`)
	writeFile(t, filepath.Join(dir, "conf.d", "10-options.conf"), `Color
Include = nested/more.conf
`)
	writeFile(t, filepath.Join(dir, "conf.d", "nested", "more.conf"), "Architecture = x86_64\n")
	writeFile(t, filepath.Join(dir, "mirrors.d", "core.conf"), "Server = https://mirror.example.org/$repo/os/$arch\n")

	cfg, err := LoadStrict(filepath.Join(dir, "pacman.conf"))
	if err != nil {
		t.Fatalf("LoadStrict: %v", err)
	}
	if want := []string{"auto", "x86_64"}; !reflect.DeepEqual(cfg.Options.Architecture, want) {
		t.Errorf("Architecture = %#v, want %#v", cfg.Options.Architecture, want)
	}
	if !cfg.Options.Color {
		t.Error("included Color option was not applied")
	}
	if cfg.Options.DBPath != "/var/lib/pacman" {
		t.Errorf("DBPath = %q", cfg.Options.DBPath)
	}
	if want := []string{"pacman glibc"}; !reflect.DeepEqual(cfg.Options.Extra["HoldPkg"], want) {
		t.Errorf("HoldPkg extra = %#v, want raw %#v", cfg.Options.Extra["HoldPkg"], want)
	}
	if want := []string{"foo* bar?"}; !reflect.DeepEqual(cfg.Options.Extra["holdpkg"], want) {
		t.Errorf("holdpkg extra = %#v, want raw %#v", cfg.Options.Extra["holdpkg"], want)
	}
	if len(cfg.Repositories) != 1 {
		t.Fatalf("repositories = %#v", cfg.Repositories)
	}
	core := cfg.Repositories[0]
	if core.Name != "core" {
		t.Errorf("repository name = %q", core.Name)
	}
	if want := []string{"https://mirror.example.org/$repo/os/$arch"}; !reflect.DeepEqual(core.Servers, want) {
		t.Errorf("Servers = %#v, want %#v", core.Servers, want)
	}
}

func TestLoadStrictUnmatchedIncludeGlobErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pacman.conf")
	writeFile(t, path, "[options]\nArchitecture = x86_64\nInclude = conf.d/none-*.conf\n")

	if _, err := LoadStrict(path); err == nil || !strings.Contains(err.Error(), "Include glob") {
		t.Fatalf("LoadStrict error = %v, want unmatched Include glob error", err)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("Load must still ignore unmatched glob: %v", err)
	}
}

func TestLoadStrictDuplicateRepositorySectionErrors(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "pacman.conf"), `[options]
Architecture = x86_64
[core]
Server = https://one.example.org/$repo/os/$arch
Include = duplicate.conf
`)
	writeFile(t, filepath.Join(dir, "duplicate.conf"), `[core]
Server = https://two.example.org/$repo/os/$arch
`)

	if _, err := LoadStrict(filepath.Join(dir, "pacman.conf")); err == nil || !strings.Contains(err.Error(), "duplicate repository section") {
		t.Fatalf("LoadStrict error = %v, want duplicate repository section error", err)
	}
}

func TestLoadStrictDBPathValidation(t *testing.T) {
	cases := []struct {
		name    string
		entry   string
		wantErr bool
	}{
		{"relative", "DBPath = var/lib/pacman\n", true},
		{"dot relative", "DBPath = ./var/lib/pacman\n", true},
		{"absolute", "DBPath = /var/lib/pacman\n", false},
		{"missing", "", false},
		{"empty", "DBPath =\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pacman.conf")
			writeFile(t, path, "[options]\nArchitecture = x86_64\n"+tc.entry)
			_, err := LoadStrict(path)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "DBPath") {
					t.Fatalf("LoadStrict error = %v, want DBPath error", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadStrict: %v", err)
			}
		})
	}
}

func TestLoadStrictArchitectureValidation(t *testing.T) {
	cases := []struct {
		name    string
		entry   string
		wantErr bool
	}{
		{"missing", "", true},
		{"empty", "Architecture =\n", true},
		{"auto", "Architecture = auto\n", false},
		{"explicit", "Architecture = x86_64\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pacman.conf")
			writeFile(t, path, "[options]\nDBPath = /var/lib/pacman\n"+tc.entry)
			_, err := LoadStrict(path)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "Architecture") {
					t.Fatalf("LoadStrict error = %v, want Architecture error", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadStrict: %v", err)
			}
		})
	}
}

func TestLoadStrictHoldPkgValidation(t *testing.T) {
	tooMany := make([]string, 65)
	for i := range tooMany {
		tooMany[i] = "pkg" + itoa(i)
	}
	totalOver := make([]string, 17)
	for i := range totalOver {
		totalOver[i] = strings.Repeat(string(rune('a'+i)), 256)
	}
	cases := []struct {
		name  string
		entry string
		want  string
	}{
		{"invalid unclosed bracket", "HoldPkg = [", "invalid_holdpkg_pattern"},
		{"invalid non-ascii", "HoldPkg = café", "invalid_holdpkg_pattern"},
		{"unsupported negated class", "HoldPkg = [^a]", "unsupported_holdpkg_pattern"},
		{"unsupported backslash", `HoldPkg = foo\*`, "unsupported_holdpkg_pattern"},
		{"case-insensitive key", "holdpkg = [^a]", "unsupported_holdpkg_pattern"},
		{"too many patterns", "HoldPkg = " + strings.Join(tooMany, " "), "invalid_holdpkg_pattern"},
		{"pattern too long", "HoldPkg = " + strings.Repeat("a", 257), "invalid_holdpkg_pattern"},
		{"total bytes too large", "HoldPkg = " + strings.Join(totalOver, " "), "invalid_holdpkg_pattern"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pacman.conf")
			writeFile(t, path, "[options]\nArchitecture = x86_64\n"+tc.entry+"\n")
			_, err := LoadStrict(path)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("LoadStrict error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestLoadStrictHoldPkgLimitsAccepted(t *testing.T) {
	maxCount := make([]string, 64)
	for i := range maxCount {
		maxCount[i] = "a"
	}
	maxTotal := make([]string, 16)
	for i := range maxTotal {
		maxTotal[i] = strings.Repeat(string(rune('a'+i)), 256)
	}
	cases := []struct {
		name  string
		entry string
	}{
		{"empty value", "HoldPkg ="},
		{"max count", "HoldPkg = " + strings.Join(maxCount, " ")},
		{"max pattern bytes", "HoldPkg = " + strings.Repeat("a", 256)},
		{"max total bytes", "HoldPkg = " + strings.Join(maxTotal, " ")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pacman.conf")
			writeFile(t, path, "[options]\nArchitecture = x86_64\n"+tc.entry+"\n")
			if _, err := LoadStrict(path); err != nil {
				t.Fatalf("LoadStrict: %v", err)
			}
		})
	}
}

func TestLoadStrictHoldPkgErrorDoesNotEchoPattern(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pacman.conf")
	writeFile(t, path, "[options]\nArchitecture = x86_64\nHoldPkg = [^TOPSECRET]\n")
	_, err := LoadStrict(path)
	if err == nil {
		t.Fatal("expected HoldPkg error")
	}
	if strings.Contains(err.Error(), "TOPSECRET") {
		t.Fatalf("error echoed raw pattern: %v", err)
	}
}

func TestLoadStrictIncludeCycleAndDepthStillError(t *testing.T) {
	t.Run("cycle", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "pacman.conf"), "[options]\nArchitecture = x86_64\nInclude = a.conf\n")
		writeFile(t, filepath.Join(dir, "a.conf"), "Include = b.conf\n")
		writeFile(t, filepath.Join(dir, "b.conf"), "Include = a.conf\n")
		if _, err := LoadStrict(filepath.Join(dir, "pacman.conf")); err == nil || !strings.Contains(err.Error(), "cycle") {
			t.Fatalf("LoadStrict error = %v, want cycle error", err)
		}
	})
	t.Run("depth", func(t *testing.T) {
		dir := t.TempDir()
		const count = maxIncludeDepth + 2
		for i := 0; i < count; i++ {
			content := "Color\n"
			if i+1 < count {
				content = "Include = f" + itoa(i+1) + ".conf\n"
			}
			writeFile(t, filepath.Join(dir, "f"+itoa(i)+".conf"), content)
		}
		if _, err := LoadStrict(filepath.Join(dir, "f0.conf")); err == nil || !strings.Contains(err.Error(), "depth") {
			t.Fatalf("LoadStrict error = %v, want depth error", err)
		}
	})
}
