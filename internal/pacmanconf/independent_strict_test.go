package pacmanconf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const (
	indStrictMaxHoldPatterns          = 64
	indStrictMaxHoldPatternBytes      = 256
	indStrictMaxHoldTotalPatternBytes = 4096
)

func indStrictWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func indStrictConfig(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	indStrictWrite(t, path, content)
	return path
}

func indStrictRequireError(t *testing.T, err error, wantSubstring string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error containing %q, got nil", wantSubstring)
	}
	if wantSubstring != "" && !strings.Contains(err.Error(), wantSubstring) {
		t.Fatalf("error = %q, want substring %q", err.Error(), wantSubstring)
	}
	if len(err.Error()) > 16384 {
		t.Fatalf("error length %d is not bounded: %q", len(err.Error()), err.Error())
	}
	if !errors.Is(err, ErrStrictSyntax) {
		t.Fatalf("error = %v does not wrap ErrStrictSyntax", err)
	}
	var se *StrictSyntaxError
	if !errors.As(err, &se) || se == nil {
		t.Fatalf("error type = %T (%v), want *StrictSyntaxError", err, err)
	}
}

func indStrictRequireLoadStrictOK(t *testing.T, path string) *Config {
	t.Helper()
	strictCfg, err := LoadStrict(path)
	if err != nil {
		t.Fatalf("LoadStrict(%s): %v", path, err)
	}
	plainCfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load(%s): %v", path, err)
	}
	if !reflect.DeepEqual(strictCfg, plainCfg) {
		t.Fatalf("valid config diverged between LoadStrict and Load:\nstrict=%+v\nplain=%+v", strictCfg, plainCfg)
	}
	return strictCfg
}

func TestIndependentStrictValidIncludesAndLoadParity(t *testing.T) {
	dir := t.TempDir()
	mainPath := indStrictConfig(t, dir, "pacman.conf", `[options]
Architecture = auto
DBPath = /var/lib/pacman
HoldPkg = pacman
holdpkg = glibc* foo?bar
Include = conf.d/*.conf
[core]
Server = https://direct.example.org/$repo/os/$arch
Include = mirrors/core/*.conf
[extra]
Include = mirrors/extra/extra.conf
`)
	indStrictWrite(t, filepath.Join(dir, "conf.d", "10-first.conf"), "Color\nInclude = nested/deep.conf\n")
	indStrictWrite(t, filepath.Join(dir, "conf.d", "20-second.conf"), "CacheDir = /var/cache/pacman/pkg\nHoLdPkG = [a-c]x\n")
	indStrictWrite(t, filepath.Join(dir, "conf.d", "nested", "deep.conf"), "CheckSpace = yes\nInclude = deeper/leaf.conf\n")
	indStrictWrite(t, filepath.Join(dir, "conf.d", "nested", "deeper", "leaf.conf"), "ParallelDownloads = 4\n")
	indStrictWrite(t, filepath.Join(dir, "mirrors", "core", "10-b.conf"), "Server = https://b.example.org/$repo/os/$arch\n")
	indStrictWrite(t, filepath.Join(dir, "mirrors", "core", "05-a.conf"), "Server = https://a.example.org/$repo/os/$arch\n")
	indStrictWrite(t, filepath.Join(dir, "mirrors", "extra", "extra.conf"), "Server = https://extra.example.org/$repo\nUsage = Sync Search\n")

	cfg := indStrictRequireLoadStrictOK(t, mainPath)
	if want := []string{"auto"}; !reflect.DeepEqual(cfg.Options.Architecture, want) {
		t.Errorf("Architecture = %#v, want explicit %#v without host fallback", cfg.Options.Architecture, want)
	}
	if cfg.Options.DBPath != "/var/lib/pacman" {
		t.Errorf("DBPath = %q", cfg.Options.DBPath)
	}
	if cfg.Options.CacheDir != "/var/cache/pacman/pkg" {
		t.Errorf("CacheDir = %q", cfg.Options.CacheDir)
	}
	if !cfg.Options.Color || !cfg.Options.CheckSpace {
		t.Errorf("included boolean options not applied: Color=%v CheckSpace=%v", cfg.Options.Color, cfg.Options.CheckSpace)
	}
	if cfg.Options.ParallelDownloads != 4 {
		t.Errorf("ParallelDownloads = %d, want nested included value 4", cfg.Options.ParallelDownloads)
	}
	if got := cfg.Options.Extra["HoldPkg"]; !reflect.DeepEqual(got, []string{"pacman"}) {
		t.Errorf("HoldPkg extra = %#v", got)
	}
	if got := cfg.Options.Extra["holdpkg"]; !reflect.DeepEqual(got, []string{"glibc* foo?bar"}) {
		t.Errorf("holdpkg extra = %#v", got)
	}
	if got := cfg.Options.Extra["HoLdPkG"]; !reflect.DeepEqual(got, []string{"[a-c]x"}) {
		t.Errorf("HoLdPkG extra = %#v", got)
	}
	if len(cfg.Repositories) != 2 {
		t.Fatalf("repositories = %#v, want core and extra", cfg.Repositories)
	}
	core, extra := cfg.Repositories[0], cfg.Repositories[1]
	if core.Name != "core" || extra.Name != "extra" {
		t.Fatalf("repository order = [%q, %q], want [core, extra]", core.Name, extra.Name)
	}
	wantServers := []string{
		"https://direct.example.org/$repo/os/$arch",
		"https://a.example.org/$repo/os/$arch",
		"https://b.example.org/$repo/os/$arch",
	}
	if !reflect.DeepEqual(core.Servers, wantServers) {
		t.Errorf("core Servers = %#v, want %#v (direct then lexical glob order)", core.Servers, wantServers)
	}
	if want := []string{"https://extra.example.org/$repo"}; !reflect.DeepEqual(extra.Servers, want) {
		t.Errorf("extra Servers = %#v, want %#v", extra.Servers, want)
	}
	if want := []string{"Sync", "Search"}; !reflect.DeepEqual(extra.Usage, want) {
		t.Errorf("extra Usage = %#v, want %#v", extra.Usage, want)
	}
}

func TestIndependentStrictIncludeFailuresAndLoadParity(t *testing.T) {
	t.Run("unmatched glob", func(t *testing.T) {
		dir := t.TempDir()
		secret := "INDEP_GLOB_SECRET_41"
		path := indStrictConfig(t, dir, "pacman.conf",
			"[options]\nArchitecture = auto\nDBPath = /var/lib/pacman\nInclude = missing.d/*"+secret+".conf\n")
		strictCfg, err := LoadStrict(path)
		indStrictRequireError(t, err, "Include glob")
		if strictCfg != nil {
			t.Fatalf("LoadStrict returned config %+v alongside error", strictCfg)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error echoed glob secret: %v", err)
		}
		if len(err.Error()) > 1024 {
			t.Fatalf("error length %d is not bounded: %q", len(err.Error()), err.Error())
		}
		plainCfg, err := Load(path)
		if err != nil {
			t.Fatalf("Load changed behavior for unmatched glob: %v", err)
		}
		if want := []string{"auto"}; !reflect.DeepEqual(plainCfg.Options.Architecture, want) {
			t.Fatalf("Load() Architecture = %#v, want %#v", plainCfg.Options.Architecture, want)
		}
		if len(plainCfg.Repositories) != 0 {
			t.Fatalf("Load() repositories = %#v, want none", plainCfg.Repositories)
		}
	})

	t.Run("duplicate repository section direct", func(t *testing.T) {
		dir := t.TempDir()
		path := indStrictConfig(t, dir, "pacman.conf", `[options]
Architecture = x86_64
[core]
Server = https://one.example.org/$repo
[core]
Server = https://two.example.org/$repo
`)
		_, err := LoadStrict(path)
		indStrictRequireError(t, err, "duplicate repository section")
		plainCfg, err := Load(path)
		if err != nil {
			t.Fatalf("Load changed behavior for duplicate repo section: %v", err)
		}
		if len(plainCfg.Repositories) != 1 {
			t.Fatalf("Load() repositories = %#v, want merged single repo", plainCfg.Repositories)
		}
		want := []string{"https://one.example.org/$repo", "https://two.example.org/$repo"}
		if !reflect.DeepEqual(plainCfg.Repositories[0].Servers, want) {
			t.Fatalf("Load() merged servers = %#v, want %#v", plainCfg.Repositories[0].Servers, want)
		}
	})

	t.Run("duplicate repository section via include", func(t *testing.T) {
		dir := t.TempDir()
		path := indStrictConfig(t, dir, "pacman.conf", `[options]
Architecture = x86_64
[core]
Server = https://one.example.org/$repo
Include = duplicate.conf
`)
		indStrictWrite(t, filepath.Join(dir, "duplicate.conf"), "[core]\nServer = https://two.example.org/$repo\n")
		_, err := LoadStrict(path)
		indStrictRequireError(t, err, "duplicate repository section")
		plainCfg, err := Load(path)
		if err != nil {
			t.Fatalf("Load changed behavior for included duplicate repo section: %v", err)
		}
		if len(plainCfg.Repositories) != 1 || len(plainCfg.Repositories[0].Servers) != 2 {
			t.Fatalf("Load() repositories = %#v, want merged single repo with two servers", plainCfg.Repositories)
		}
	})

	t.Run("missing literal include", func(t *testing.T) {
		dir := t.TempDir()
		path := indStrictConfig(t, dir, "pacman.conf",
			"[options]\nArchitecture = x86_64\nInclude = absent-literal.conf\n")
		if _, err := LoadStrict(path); err == nil {
			t.Fatal("LoadStrict accepted missing literal Include")
		}
		if _, err := Load(path); err == nil {
			t.Fatal("Load changed behavior for missing literal Include")
		}
	})

	t.Run("include cycle", func(t *testing.T) {
		dir := t.TempDir()
		path := indStrictConfig(t, dir, "pacman.conf", "[options]\nArchitecture = x86_64\nInclude = a.conf\n")
		indStrictWrite(t, filepath.Join(dir, "a.conf"), "Include = b.conf\n")
		indStrictWrite(t, filepath.Join(dir, "b.conf"), "Include = a.conf\n")
		_, err := LoadStrict(path)
		indStrictRequireError(t, err, "cycle")
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "cycle") {
			t.Fatalf("Load() error = %v, want unchanged cycle error", err)
		}
	})

	buildChain := func(t *testing.T, count int) string {
		t.Helper()
		dir := t.TempDir()
		indStrictWrite(t, filepath.Join(dir, "f0.conf"),
			"[options]\nArchitecture = x86_64\nDBPath = /var/lib/pacman\nInclude = f1.conf\n")
		for i := 1; i < count; i++ {
			content := fmt.Sprintf("Include = f%d.conf\n", i+1)
			if i == count-1 {
				content = "Color\n"
			}
			indStrictWrite(t, filepath.Join(dir, fmt.Sprintf("f%d.conf", i)), content)
		}
		return filepath.Join(dir, "f0.conf")
	}

	t.Run("include depth boundary accepted", func(t *testing.T) {
		path := buildChain(t, maxIncludeDepth)
		cfg := indStrictRequireLoadStrictOK(t, path)
		if !cfg.Options.Color {
			t.Fatalf("deepest included option not applied")
		}
	})

	t.Run("include depth exceeded", func(t *testing.T) {
		path := buildChain(t, maxIncludeDepth+1)
		_, err := LoadStrict(path)
		indStrictRequireError(t, err, "depth")
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "depth") {
			t.Fatalf("Load() error = %v, want unchanged depth error", err)
		}
	})
}

func TestIndependentStrictDBPathAndArchitecture(t *testing.T) {
	t.Run("dbpath absolute rule", func(t *testing.T) {
		secret := "INDEP_DBPATH_SECRET_72"
		cases := []struct {
			name      string
			entry     string
			strictOK  bool
			wantValue string
		}{
			{name: "relative", entry: "DBPath = var/lib/pacman\n", strictOK: false, wantValue: "var/lib/pacman"},
			{name: "dot relative", entry: "DBPath = ./var/lib/" + secret + "\n", strictOK: false, wantValue: "./var/lib/" + secret},
			{name: "parent relative", entry: "DBPath = ../" + secret + "\n", strictOK: false, wantValue: "../" + secret},
			{name: "absolute", entry: "DBPath = /var/lib/pacman\n", strictOK: true, wantValue: "/var/lib/pacman"},
			{name: "missing", entry: "", strictOK: true, wantValue: ""},
			{name: "empty value", entry: "DBPath =\n", strictOK: true, wantValue: ""},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				path := indStrictConfig(t, t.TempDir(), "pacman.conf",
					"[options]\nArchitecture = x86_64\n"+tc.entry)
				strictCfg, strictErr := LoadStrict(path)
				plainCfg, loadErr := Load(path)
				if loadErr != nil {
					t.Fatalf("Load() changed behavior: %v", loadErr)
				}
				if tc.strictOK {
					if strictErr != nil {
						t.Fatalf("LoadStrict() error = %v", strictErr)
					}
					if !reflect.DeepEqual(strictCfg, plainCfg) {
						t.Fatalf("LoadStrict config != Load config")
					}
				} else {
					indStrictRequireError(t, strictErr, "DBPath")
					if strictCfg != nil {
						t.Fatalf("LoadStrict returned config alongside error: %+v", strictCfg)
					}
					if strings.Contains(strictErr.Error(), secret) {
						t.Fatalf("error echoed DBPath secret: %v", strictErr)
					}
					if len(strictErr.Error()) > 512 {
						t.Fatalf("error length %d is not bounded: %q", len(strictErr.Error()), strictErr.Error())
					}
				}
				if plainCfg.Options.DBPath != tc.wantValue {
					t.Fatalf("Load() DBPath = %q, want %q", plainCfg.Options.DBPath, tc.wantValue)
				}
			})
		}
	})

	t.Run("architecture required and explicit auto accepted", func(t *testing.T) {
		cases := []struct {
			name     string
			entry    string
			strictOK bool
			loadOK   bool
			wantArch []string
			wantLen  int
		}{
			{name: "missing", entry: "", strictOK: false, loadOK: true, wantLen: 0},
			{name: "empty value", entry: "Architecture =\n", strictOK: false, loadOK: true, wantLen: 0},
			{name: "whitespace value", entry: "Architecture =    \n", strictOK: false, loadOK: true, wantLen: 0},
			{name: "bare flag", entry: "Architecture\n", strictOK: false, loadOK: false, wantLen: 0},
			{name: "explicit auto", entry: "Architecture = auto\n", strictOK: true, loadOK: true, wantArch: []string{"auto"}, wantLen: 1},
			{name: "explicit x86_64", entry: "Architecture = x86_64\n", strictOK: true, loadOK: true, wantArch: []string{"x86_64"}, wantLen: 1},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				path := indStrictConfig(t, t.TempDir(), "pacman.conf",
					"[options]\nDBPath = /var/lib/pacman\n"+tc.entry)
				strictCfg, strictErr := LoadStrict(path)
				plainCfg, loadErr := Load(path)
				if tc.loadOK {
					if loadErr != nil {
						t.Fatalf("Load() changed behavior: %v", loadErr)
					}
					if len(plainCfg.Options.Architecture) != tc.wantLen {
						t.Fatalf("Load() Architecture = %#v (len %d), want len %d", plainCfg.Options.Architecture, len(plainCfg.Options.Architecture), tc.wantLen)
					}
					if tc.wantArch != nil && !reflect.DeepEqual(plainCfg.Options.Architecture, tc.wantArch) {
						t.Fatalf("Load() Architecture = %#v, want %#v", plainCfg.Options.Architecture, tc.wantArch)
					}
				} else {
					if loadErr == nil {
						t.Fatal("Load() changed behavior: accepted bare Architecture without value")
					}
					if !strings.Contains(loadErr.Error(), "Architecture") {
						t.Fatalf("Load() error = %v, want Architecture error", loadErr)
					}
				}
				if tc.strictOK {
					if strictErr != nil {
						t.Fatalf("LoadStrict() error = %v", strictErr)
					}
					if !reflect.DeepEqual(strictCfg, plainCfg) {
						t.Fatalf("LoadStrict config != Load config")
					}
					if !reflect.DeepEqual(strictCfg.Options.Architecture, tc.wantArch) {
						t.Fatalf("LoadStrict Architecture = %#v, want %#v", strictCfg.Options.Architecture, tc.wantArch)
					}
				} else {
					indStrictRequireError(t, strictErr, "Architecture")
					if strictCfg != nil {
						t.Fatalf("LoadStrict returned config alongside error: %+v", strictCfg)
					}
					if len(strictErr.Error()) > 512 {
						t.Fatalf("error length %d is not bounded: %q", len(strictErr.Error()), strictErr.Error())
					}
				}
			})
		}
	})
}

func TestIndependentStrictHoldPkgRulesAndCaps(t *testing.T) {
	t.Run("supported mixed case and whitespace options", func(t *testing.T) {
		path := indStrictConfig(t, t.TempDir(), "pacman.conf",
			"[options]\nArchitecture = x86_64\nDBPath = /var/lib/pacman\n"+
				"HoLdPkG =\t  pacman   glibc*   foo?bar\n"+
				"holdpkg = [a-c]x  [!z]q\n"+
				"HOLDPKG =\n")
		cfg := indStrictRequireLoadStrictOK(t, path)
		if got := cfg.Options.Extra["HoLdPkG"]; !reflect.DeepEqual(got, []string{"pacman   glibc*   foo?bar"}) {
			t.Errorf("HoLdPkG extra = %#v", got)
		}
	})

	t.Run("unsupported and invalid patterns fail closed without echo", func(t *testing.T) {
		secret := "INDEP_HOLD_SECRET_58"
		cases := []struct {
			name  string
			key   string
			value string
			want  string
		}{
			{name: "unclosed class", key: "HoldPkg", value: "[" + secret, want: "invalid_holdpkg_pattern"},
			{name: "caret negation unsupported", key: "holdpkg", value: "[^" + secret + "]", want: "unsupported_holdpkg_pattern"},
			{name: "backslash unsupported", key: "HOLDPKG", value: `foo\*` + secret, want: "unsupported_holdpkg_pattern"},
			{name: "posix class unsupported", key: "HoLdPkG", value: "[[:alpha:]]" + secret, want: "unsupported_holdpkg_pattern"},
			{name: "stray closing bracket", key: "HoldPkg", value: "foo]" + secret, want: "invalid_holdpkg_pattern"},
			{name: "non ascii", key: "HoldPkg", value: "café" + secret, want: "invalid_holdpkg_pattern"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				path := indStrictConfig(t, t.TempDir(), "pacman.conf",
					fmt.Sprintf("[options]\nArchitecture = x86_64\nDBPath = /var/lib/pacman\n%s = %s\n", tc.key, tc.value))
				_, err := LoadStrict(path)
				indStrictRequireError(t, err, tc.want)
				if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), tc.value) {
					t.Fatalf("error echoed raw pattern: %v", err)
				}
				if strings.ContainsAny(err.Error(), "\n\r\x00") {
					t.Fatalf("error contains control characters: %q", err.Error())
				}
				if len(err.Error()) > 1024 {
					t.Fatalf("error length %d is not bounded: %q", len(err.Error()), err.Error())
				}
				plainCfg, loadErr := Load(path)
				if loadErr != nil {
					t.Fatalf("Load() changed behavior for HoldPkg config: %v", loadErr)
				}
				if plainCfg == nil {
					t.Fatal("Load() returned nil config without error")
				}
			})
		}
	})

	t.Run("caps boundaries accepted", func(t *testing.T) {
		countPatterns := make([]string, indStrictMaxHoldPatterns)
		for i := range countPatterns {
			countPatterns[i] = strings.Repeat("k", 64)
		}
		cases := []struct {
			name  string
			entry string
		}{
			{name: "empty value", entry: "HoldPkg =\n"},
			{name: "max pattern bytes", entry: "HoldPkg = " + strings.Repeat("m", indStrictMaxHoldPatternBytes) + "\n"},
			{name: "max count and total bytes", entry: "hOlDpKg = " + strings.Join(countPatterns, " ") + "\n"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				path := indStrictConfig(t, t.TempDir(), "pacman.conf",
					"[options]\nArchitecture = x86_64\nDBPath = /var/lib/pacman\n"+tc.entry)
				indStrictRequireLoadStrictOK(t, path)
			})
		}
	})

	t.Run("caps over limit rejected", func(t *testing.T) {
		tooMany := make([]string, indStrictMaxHoldPatterns+1)
		for i := range tooMany {
			tooMany[i] = "a"
		}
		overTotal := make([]string, indStrictMaxHoldPatterns)
		for i := range overTotal {
			overTotal[i] = strings.Repeat("r", 65)
		}
		cases := []struct {
			name  string
			entry string
		}{
			{name: "too many patterns", entry: "HoldPkg = " + strings.Join(tooMany, " ") + "\n"},
			{name: "pattern too long", entry: "holdpkg = " + strings.Repeat("b", indStrictMaxHoldPatternBytes+1) + "\n"},
			{name: "total bytes too large", entry: "HOLDPKG = " + strings.Join(overTotal, " ") + "\n"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				path := indStrictConfig(t, t.TempDir(), "pacman.conf",
					"[options]\nArchitecture = x86_64\nDBPath = /var/lib/pacman\n"+tc.entry)
				_, err := LoadStrict(path)
				indStrictRequireError(t, err, "invalid_holdpkg_pattern")
				if len(err.Error()) > 1024 {
					t.Fatalf("error length %d is not bounded: %q", len(err.Error()), err.Error())
				}
				for _, raw := range []string{strings.Repeat("b", indStrictMaxHoldPatternBytes+1), strings.Repeat("r", 65)} {
					if strings.Contains(err.Error(), raw) {
						t.Fatalf("error echoed raw pattern: %v", err)
					}
				}
				plainCfg, loadErr := Load(path)
				if loadErr != nil {
					t.Fatalf("Load() changed behavior for over-limit HoldPkg: %v", loadErr)
				}
				if plainCfg == nil {
					t.Fatal("Load() returned nil config without error")
				}
			})
		}
	})
}

func TestIndependentStrictErrorsBoundedNoSecretEcho(t *testing.T) {
	secret := "INDEP_ERROR_SECRET_6d"
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{
			name:    "relative dbpath value",
			content: "[options]\nArchitecture = x86_64\nDBPath = relative/" + secret + "\n",
			want:    "DBPath",
		},
		{
			name:    "holdpkg invalid pattern",
			content: "[options]\nArchitecture = x86_64\nDBPath = /var/lib/pacman\nHoldPkg = [" + secret + "\n",
			want:    "invalid_holdpkg_pattern",
		},
		{
			name:    "holdpkg unsupported pattern",
			content: "[options]\nArchitecture = x86_64\nDBPath = /var/lib/pacman\nholdpkg = [^" + secret + "]\n",
			want:    "unsupported_holdpkg_pattern",
		},
		{
			name:    "unmatched include glob",
			content: "[options]\nArchitecture = x86_64\nDBPath = /var/lib/pacman\nInclude = none/*" + secret + ".conf\n",
			want:    "Include glob",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := indStrictConfig(t, t.TempDir(), "pacman.conf", tc.content)
			_, err := LoadStrict(path)
			indStrictRequireError(t, err, tc.want)
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("error echoed secret %q: %v", secret, err)
			}
			if len(err.Error()) > 512 {
				t.Fatalf("error length %d is not bounded: %q", len(err.Error()), err.Error())
			}
			if strings.ContainsAny(err.Error(), "\n\r\x00") {
				t.Fatalf("error contains control characters: %q", err.Error())
			}
		})
	}
}

func TestIndependentStrictIOErrorsUnclassified(t *testing.T) {
	secret := "INDEP_IO_SECRET_93"
	missing := filepath.Join(t.TempDir(), secret+".conf")
	_, err := LoadStrict(missing)
	if err == nil {
		t.Fatal("LoadStrict accepted missing file")
	}
	var se *StrictSyntaxError
	if errors.As(err, &se) || errors.Is(err, ErrStrictSyntax) {
		t.Fatalf("missing file classified as strict syntax: %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("strict open error echoed path secret: %v", err)
	}

	dir := filepath.Join(t.TempDir(), secret+"_dir")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	_, err = LoadStrict(dir)
	if err == nil {
		t.Fatal("LoadStrict accepted directory")
	}
	if errors.As(err, &se) || errors.Is(err, ErrStrictSyntax) {
		t.Fatalf("read error classified as strict syntax: %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("strict read error echoed path secret: %v", err)
	}
}
