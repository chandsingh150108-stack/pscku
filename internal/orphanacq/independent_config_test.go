package orphanacq

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"pscku/internal/pacmanconf"
	"pscku/internal/plannerbridge"
)

func indAssertZeroResolved(t *testing.T, resolved plannerbridge.ResolvedConfig) {
	t.Helper()
	if !reflect.DeepEqual(resolved, plannerbridge.ResolvedConfig{}) {
		t.Fatalf("failed ResolveConfig returned partial/default config: %#v", resolved)
	}
}

func TestIndependentResolveConfigLoaderFailures(t *testing.T) {
	t.Run("nil loader", func(t *testing.T) {
		resolved, err := ResolveConfig(nil)
		indRequireAcqError(t, err, "config.unreadable", "pacman_config_unreadable")
		indAssertZeroResolved(t, resolved)
	})

	t.Run("loader returns error", func(t *testing.T) {
		const secret = "TOP_SECRET_LOADER_ERROR"
		resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) {
			return nil, errors.New(secret)
		})
		indRequireAcqError(t, err, "config.unreadable", "pacman_config_unreadable")
		indAssertZeroResolved(t, resolved)
		indAssertNoLeak(t, err, secret)
	})

	t.Run("loader returns nil config nil error", func(t *testing.T) {
		resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) {
			return nil, nil
		})
		indRequireAcqError(t, err, "config.unreadable", "pacman_config_unreadable")
		indAssertZeroResolved(t, resolved)
	})

	t.Run("loader error wins when config also returned", func(t *testing.T) {
		resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) {
			return indPacmanConfig("/var/lib/pacman", []string{"core"}), errors.New("SECRET_PARTIAL_CONFIG")
		})
		indRequireAcqError(t, err, "config.unreadable", "pacman_config_unreadable")
		indAssertZeroResolved(t, resolved)
		indAssertNoLeak(t, err, "SECRET_PARTIAL_CONFIG")
	})
}

func TestIndependentResolveConfigSyntaxAndRootGates(t *testing.T) {
	cases := []struct {
		name       string
		mutate     func(*pacmanconf.Config)
		wantCode   string
		wantReason string
		secrets    []string
	}{
		{
			name:       "relative explicit DBPath",
			mutate:     func(c *pacmanconf.Config) { c.Options.DBPath = "var/lib/pacman" },
			wantCode:   "config.syntax",
			wantReason: "pacman_config_syntax",
			secrets:    []string{"var/lib/pacman"},
		},
		{
			name:       "dot DBPath",
			mutate:     func(c *pacmanconf.Config) { c.Options.DBPath = "." },
			wantCode:   "config.syntax",
			wantReason: "pacman_config_syntax",
		},
		{
			name:       "dotdot DBPath",
			mutate:     func(c *pacmanconf.Config) { c.Options.DBPath = ".." },
			wantCode:   "config.syntax",
			wantReason: "pacman_config_syntax",
		},
		{
			name:       "unclean absolute DBPath",
			mutate:     func(c *pacmanconf.Config) { c.Options.DBPath = "/var/lib/../SECRET_PACMAN" },
			wantCode:   "config.syntax",
			wantReason: "pacman_config_syntax",
			secrets:    []string{"/var/lib/../SECRET_PACMAN"},
		},
		{
			name:       "trailing slash DBPath",
			mutate:     func(c *pacmanconf.Config) { c.Options.DBPath = "/var/lib/pacman/" },
			wantCode:   "config.syntax",
			wantReason: "pacman_config_syntax",
		},
		{
			name:       "missing Architecture",
			mutate:     func(c *pacmanconf.Config) { c.Options.Architecture = nil },
			wantCode:   "config.syntax",
			wantReason: "pacman_config_syntax",
		},
		{
			name:       "whitespace-only Architecture entries",
			mutate:     func(c *pacmanconf.Config) { c.Options.Architecture = []string{"", "   ", "\t"} },
			wantCode:   "config.syntax",
			wantReason: "pacman_config_syntax",
		},
		{
			name:       "RootDir alternate absolute",
			mutate:     func(c *pacmanconf.Config) { c.Options.RootDir = "/SECRET_ALT_ROOT" },
			wantCode:   "policy.root_override_denied",
			wantReason: "alternate_root_unsupported",
			secrets:    []string{"SECRET_ALT_ROOT"},
		},
		{
			name:       "RootDir alternate relative",
			mutate:     func(c *pacmanconf.Config) { c.Options.RootDir = "SECRET_REL_ROOT" },
			wantCode:   "policy.root_override_denied",
			wantReason: "alternate_root_unsupported",
			secrets:    []string{"SECRET_REL_ROOT"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := indPacmanConfig("/var/lib/pacman", []string{"core"})
			tc.mutate(cfg)
			resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
			indRequireAcqError(t, err, tc.wantCode, tc.wantReason)
			indAssertZeroResolved(t, resolved)
			indAssertNoLeak(t, err, tc.secrets...)
			if resolved.Architecture != "" || len(resolved.AllowedArchitectures) != 0 {
				t.Fatalf("host/default architecture substituted: %q %#v", resolved.Architecture, resolved.AllowedArchitectures)
			}
		})
	}

	t.Run("missing architecture never falls back to host arch", func(t *testing.T) {
		cfg := indPacmanConfig("/var/lib/pacman", []string{"core"})
		cfg.Options.Architecture = nil
		resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
		indRequireAcqError(t, err, "config.syntax", "pacman_config_syntax")
		if resolved.Architecture != "" || resolved.AllowedArchitectures != nil {
			t.Fatalf("host architecture fallback appeared: %#v", resolved)
		}
	})

	valid := []struct {
		name   string
		mutate func(*pacmanconf.Config)
		check  func(*testing.T, plannerbridge.ResolvedConfig)
	}{
		{
			name:   "empty RootDir treated as host root",
			mutate: func(c *pacmanconf.Config) { c.Options.RootDir = "" },
			check: func(t *testing.T, r plannerbridge.ResolvedConfig) {
				if r.Root.Kind != "HOST" || r.Root.RootPath != "/" || !r.Root.AllowsHostMutation {
					t.Fatalf("root = %#v", r.Root)
				}
			},
		},
		{
			name:   "slash RootDir accepted",
			mutate: func(c *pacmanconf.Config) { c.Options.RootDir = "/" },
			check: func(t *testing.T, r plannerbridge.ResolvedConfig) {
				if r.Root.Kind != "HOST" || r.Root.RootPath != "/" || !r.Root.AllowsHostMutation {
					t.Fatalf("root = %#v", r.Root)
				}
			},
		},
		{
			name:   "empty DBPath defaults clean absolute",
			mutate: func(c *pacmanconf.Config) { c.Options.DBPath = "" },
			check: func(t *testing.T, r plannerbridge.ResolvedConfig) {
				if r.Root.DBPath != "/var/lib/pacman" {
					t.Fatalf("DBPath = %q, want /var/lib/pacman", r.Root.DBPath)
				}
			},
		},
		{
			name:   "explicit absolute clean DBPath preserved",
			mutate: func(c *pacmanconf.Config) { c.Options.DBPath = "/var/lib/pacman" },
			check: func(t *testing.T, r plannerbridge.ResolvedConfig) {
				if r.Root.DBPath != "/var/lib/pacman" {
					t.Fatalf("DBPath = %q", r.Root.DBPath)
				}
			},
		},
		{
			name:   "explicit auto architecture preserved",
			mutate: func(c *pacmanconf.Config) { c.Options.Architecture = []string{"auto"} },
			check: func(t *testing.T, r plannerbridge.ResolvedConfig) {
				if r.Architecture != "auto" || !reflect.DeepEqual(r.AllowedArchitectures, []string{"auto"}) {
					t.Fatalf("architecture = %q %#v, want auto without host substitution", r.Architecture, r.AllowedArchitectures)
				}
			},
		},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			cfg := indPacmanConfig("/var/lib/pacman", []string{"core"})
			tc.mutate(cfg)
			resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
			if err != nil {
				t.Fatalf("ResolveConfig: %v", err)
			}
			if resolved.Schema == "" || resolved.ConfigFingerprint == "" || resolved.Root.RootFingerprint == "" {
				t.Fatalf("resolved identity incomplete: %#v", resolved)
			}
			tc.check(t, resolved)
		})
	}
}

func TestIndependentResolveConfigHoldPkgCompilation(t *testing.T) {
	tooMany := make([]string, 0, 65)
	for i := 0; i < 65; i++ {
		tooMany = append(tooMany, fmt.Sprintf("SECRET_PAT_%02d", i))
	}
	totalOver := make([]string, 0, 17)
	overPattern := "SECRET_TOTAL_" + strings.Repeat("a", 256-len("SECRET_TOTAL_"))
	for i := 0; i < 17; i++ {
		totalOver = append(totalOver, overPattern)
	}

	cases := []struct {
		name       string
		patterns   []string
		wantReason string
		secrets    []string
	}{
		{name: "valid patterns including duplicates", patterns: []string{"pacman glibc", "pacman"}},
		{name: "unsupported negated class", patterns: []string{"SECRET[^a]"}, wantReason: "unsupported_holdpkg_pattern", secrets: []string{"SECRET"}},
		{name: "unsupported backslash", patterns: []string{`SECRET\*`}, wantReason: "unsupported_holdpkg_pattern", secrets: []string{"SECRET"}},
		{name: "invalid unclosed bracket", patterns: []string{"SECRET["}, wantReason: "invalid_holdpkg_pattern", secrets: []string{"SECRET"}},
		{name: "invalid non-ASCII", patterns: []string{"SECRETcafé"}, wantReason: "invalid_holdpkg_pattern", secrets: []string{"SECRET"}},
		{name: "too many patterns", patterns: tooMany, wantReason: "invalid_holdpkg_pattern", secrets: []string{"SECRET"}},
		{name: "pattern exceeds per-pattern cap", patterns: []string{"SECRET_" + strings.Repeat("a", 257-len("SECRET_"))}, wantReason: "invalid_holdpkg_pattern", secrets: []string{"SECRET"}},
		{name: "patterns exceed total byte cap", patterns: totalOver, wantReason: "invalid_holdpkg_pattern", secrets: []string{"SECRET"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := indPacmanConfig("/var/lib/pacman", []string{"core"})
			cfg.Options.Extra["HoldPkg"] = append([]string(nil), tc.patterns...)
			resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
			if tc.wantReason == "" {
				if err != nil {
					t.Fatalf("ResolveConfig: %v", err)
				}
				if !reflect.DeepEqual(resolved.HoldPkg, []string{"glibc", "pacman"}) {
					t.Fatalf("HoldPkg = %#v, want sorted unique [glibc pacman]", resolved.HoldPkg)
				}
				if resolved.ConfigFingerprint == "" || resolved.Root.RootFingerprint == "" {
					t.Fatalf("fingerprints empty: config=%q root=%q", resolved.ConfigFingerprint, resolved.Root.RootFingerprint)
				}
				return
			}
			indRequireAcqError(t, err, "config.syntax", tc.wantReason)
			indAssertZeroResolved(t, resolved)
			indAssertNoLeak(t, err, tc.secrets...)
		})
	}
}

func TestIndependentResolveConfigAdaptationMappingAndFingerprint(t *testing.T) {
	t.Run("duplicate repositories map config.syntax", func(t *testing.T) {
		cfg := indPacmanConfig("/var/lib/pacman", []string{"core", "core"})
		resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
		indRequireAcqError(t, err, "config.syntax", "pacman_config_syntax")
		indAssertZeroResolved(t, resolved)
	})

	for _, repo := range []string{"bad/name", "-bad", "bad name", "", ".", ".."} {
		t.Run(fmt.Sprintf("invalid repository %q", repo), func(t *testing.T) {
			cfg := indPacmanConfig("/var/lib/pacman", []string{repo})
			resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
			indRequireAcqError(t, err, "config.syntax", "pacman_config_syntax")
			indAssertZeroResolved(t, resolved)
			if repo != "" && repo != "." && repo != ".." && strings.Contains(err.Error(), repo) {
				t.Fatalf("raw invalid repo name leaked in error: %v", err)
			}
		})
	}

	t.Run("valid config preserves repo order and ignore fields", func(t *testing.T) {
		cfg := indPacmanConfig("/var/lib/pacman", []string{"zeta", "core"})
		cfg.Options.Extra["IgnorePkg"] = []string{"vim bash", "vim"}
		cfg.Options.Extra["IgnoreGroup"] = []string{"base-devel"}
		resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
		if err != nil {
			t.Fatalf("ResolveConfig: %v", err)
		}
		if len(resolved.OfficialRepos) != 2 || resolved.OfficialRepos[0].Name != "zeta" || resolved.OfficialRepos[1].Name != "core" {
			t.Fatalf("repo order = %#v", resolved.OfficialRepos)
		}
		if !reflect.DeepEqual(resolved.IgnorePkg, []string{"bash", "vim"}) {
			t.Fatalf("IgnorePkg = %#v", resolved.IgnorePkg)
		}
		if !reflect.DeepEqual(resolved.IgnoreGroup, []string{"base-devel"}) {
			t.Fatalf("IgnoreGroup = %#v", resolved.IgnoreGroup)
		}
		if resolved.Schema == "" || resolved.ConfigFingerprint == "" || resolved.Root.RootFingerprint == "" {
			t.Fatalf("identity fields empty: %#v", resolved)
		}
	})

	t.Run("IgnorePkg participates in config fingerprint", func(t *testing.T) {
		base := indPacmanConfig("/var/lib/pacman", []string{"core"})
		withIgnore := indPacmanConfig("/var/lib/pacman", []string{"core"})
		withIgnore.Options.Extra["IgnorePkg"] = []string{"vim"}
		a, err := ResolveConfig(func() (*pacmanconf.Config, error) { return base, nil })
		if err != nil {
			t.Fatalf("ResolveConfig base: %v", err)
		}
		b, err := ResolveConfig(func() (*pacmanconf.Config, error) { return withIgnore, nil })
		if err != nil {
			t.Fatalf("ResolveConfig withIgnore: %v", err)
		}
		if a.ConfigFingerprint == b.ConfigFingerprint {
			t.Fatalf("ConfigFingerprint unchanged by IgnorePkg: %q", a.ConfigFingerprint)
		}
	})
}

func TestIndependentResolveConfigRealLoadStrictClassification(t *testing.T) {
	write := func(t *testing.T, dir, name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write: %v", err)
		}
		return path
	}

	syntaxCases := []struct {
		name       string
		content    string
		wantReason string
		wantField  string
		secrets    []string
	}{
		{
			name:       "unmatched include glob",
			content:    "[options]\nArchitecture = x86_64\nInclude = none/*IND_SECRET_GLOB.conf\n",
			wantReason: "pacman_config_syntax",
			wantField:  "config",
			secrets:    []string{"IND_SECRET_GLOB"},
		},
		{
			name:       "duplicate repository section",
			content:    "[options]\nArchitecture = x86_64\n[IND_SECRET_REPO]\n[IND_SECRET_REPO]\n",
			wantReason: "pacman_config_syntax",
			wantField:  "repositories",
			secrets:    []string{"IND_SECRET_REPO"},
		},
		{
			name:       "malformed syntax",
			content:    "[options]\nArchitecture = x86_64\n[IND_SECRET_UNTERM\n",
			wantReason: "pacman_config_syntax",
			wantField:  "config",
			secrets:    []string{"IND_SECRET_UNTERM"},
		},
		{
			name:       "relative dbpath",
			content:    "[options]\nArchitecture = x86_64\nDBPath = relative/IND_SECRET_DB\n",
			wantReason: "pacman_config_syntax",
			wantField:  "db_path",
			secrets:    []string{"IND_SECRET_DB"},
		},
		{
			name:       "missing architecture",
			content:    "[options]\nDBPath = /var/lib/pacman\n",
			wantReason: "pacman_config_syntax",
			wantField:  "architecture",
		},
		{
			name:       "bad holdpkg invalid",
			content:    "[options]\nArchitecture = x86_64\nHoldPkg = [IND_SECRET_HOLD\n",
			wantReason: "invalid_holdpkg_pattern",
			wantField:  "HoldPkg",
			secrets:    []string{"IND_SECRET_HOLD"},
		},
		{
			name:       "bad holdpkg unsupported",
			content:    "[options]\nArchitecture = x86_64\nHoldPkg = [^IND_SECRET_HOLD]\n",
			wantReason: "unsupported_holdpkg_pattern",
			wantField:  "HoldPkg",
			secrets:    []string{"IND_SECRET_HOLD"},
		},
	}
	for _, tc := range syntaxCases {
		t.Run(tc.name, func(t *testing.T) {
			path := write(t, t.TempDir(), "pacman.conf", tc.content)
			resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) {
				return pacmanconf.LoadStrict(path)
			})
			ae := indRequireAcqError(t, err, "config.syntax", tc.wantReason)
			indAssertZeroResolved(t, resolved)
			if ae.Field != tc.wantField {
				t.Fatalf("Field = %q, want %q", ae.Field, tc.wantField)
			}
			indAssertNoLeak(t, err, append(tc.secrets, path)...)
			if resolved.Architecture != "" || len(resolved.AllowedArchitectures) != 0 {
				t.Fatalf("host/default architecture substituted: %#v", resolved)
			}
		})
	}

	t.Run("missing config file maps config.unreadable", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "IND_SECRET_MISSING.conf")
		resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) {
			return pacmanconf.LoadStrict(path)
		})
		indRequireAcqError(t, err, "config.unreadable", "pacman_config_unreadable")
		indAssertZeroResolved(t, resolved)
		indAssertNoLeak(t, err, "IND_SECRET_MISSING", path)
	})

	t.Run("config read failure maps config.unreadable", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "IND_SECRET_DIR")
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) {
			return pacmanconf.LoadStrict(path)
		})
		indRequireAcqError(t, err, "config.unreadable", "pacman_config_unreadable")
		indAssertZeroResolved(t, resolved)
		indAssertNoLeak(t, err, "IND_SECRET_DIR", path)
	})
}
