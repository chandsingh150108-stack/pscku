package orphanacq

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"pscku/internal/pacmanconf"
)

func strictConfigFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func TestStrictConfigIncludeAndRepoFailures(t *testing.T) {
	t.Run("unmatched include glob rejected by LoadStrict", func(t *testing.T) {
		dir := t.TempDir()
		path := strictConfigFile(t, dir, "pacman.conf", "[options]\nArchitecture = x86_64\nInclude = missing/*.conf\n")
		if _, err := pacmanconf.LoadStrict(path); err == nil {
			t.Fatal("LoadStrict accepted unmatched Include glob")
		}
	})

	t.Run("duplicate repo section rejected by LoadStrict", func(t *testing.T) {
		dir := t.TempDir()
		path := strictConfigFile(t, dir, "pacman.conf", "[options]\nArchitecture = x86_64\n[core]\nInclude = dup.conf\n")
		strictConfigFile(t, dir, "dup.conf", "[core]\nServer = https://example.org/$repo/os/$arch\n")
		if _, err := pacmanconf.LoadStrict(path); err == nil {
			t.Fatal("LoadStrict accepted duplicate repository section")
		}
	})

	t.Run("malformed syntax rejected by LoadStrict", func(t *testing.T) {
		dir := t.TempDir()
		path := strictConfigFile(t, dir, "pacman.conf", "[options]\nArchitecture = x86_64\n[unterminated\n")
		if _, err := pacmanconf.LoadStrict(path); err == nil {
			t.Fatal("LoadStrict accepted malformed section syntax")
		}
	})

	t.Run("duplicate repo via parsed config maps config.syntax", func(t *testing.T) {
		cfg := testPacmanConfig("/var/lib/pacman", []string{"core", "core"})
		_, err := ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
		requireAcqError(t, err, "config.syntax", "pacman_config_syntax")
	})

	t.Run("invalid repo name via parsed config maps config.syntax", func(t *testing.T) {
		for _, name := range []string{"bad/name", "-bad", "bad name", ""} {
			cfg := testPacmanConfig("/var/lib/pacman", []string{name})
			_, err := ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
			ae := requireAcqError(t, err, "config.syntax", "pacman_config_syntax")
			if strings.Contains(err.Error(), name) && name != "" {
				t.Fatalf("config error leaked raw repo name %q: %v", name, err)
			}
			if ae.Details["operation"] != "remove" || ae.Details["reason"] != "pacman_config_syntax" {
				t.Fatalf("details = %#v", ae.Details)
			}
		}
	})
}

func TestStrictConfigArchitectureAndDBPath(t *testing.T) {
	cases := []struct {
		name       string
		mutate     func(*pacmanconf.Config)
		wantErr    bool
		wantCode   string
		wantReason string
	}{
		{"missing architecture", func(c *pacmanconf.Config) { c.Options.Architecture = nil }, true, "config.syntax", "pacman_config_syntax"},
		{"empty architecture", func(c *pacmanconf.Config) { c.Options.Architecture = []string{""} }, true, "config.syntax", "pacman_config_syntax"},
		{"whitespace architecture", func(c *pacmanconf.Config) { c.Options.Architecture = []string{" ", ""} }, true, "config.syntax", "pacman_config_syntax"},
		{"explicit auto architecture", func(c *pacmanconf.Config) { c.Options.Architecture = []string{"auto"} }, false, "", ""},
		{"relative dbpath", func(c *pacmanconf.Config) { c.Options.DBPath = "var/lib/pacman" }, true, "config.syntax", "pacman_config_syntax"},
		{"dot dbpath", func(c *pacmanconf.Config) { c.Options.DBPath = "." }, true, "config.syntax", "pacman_config_syntax"},
		{"dotdot dbpath", func(c *pacmanconf.Config) { c.Options.DBPath = ".." }, true, "config.syntax", "pacman_config_syntax"},
		{"unclean absolute dbpath", func(c *pacmanconf.Config) { c.Options.DBPath = "/var/lib/../pacman" }, true, "config.syntax", "pacman_config_syntax"},
		{"empty dbpath defaults", func(c *pacmanconf.Config) { c.Options.DBPath = "" }, false, "", ""},
		{"valid absolute clean", func(c *pacmanconf.Config) { c.Options.DBPath = "/var/lib/pacman" }, false, "", ""},
		{"valid empty rootdir", func(c *pacmanconf.Config) { c.Options.RootDir = "" }, false, "", ""},
		{"valid slash rootdir", func(c *pacmanconf.Config) { c.Options.RootDir = "/" }, false, "", ""},
		{"rootdir alternate", func(c *pacmanconf.Config) { c.Options.RootDir = "/alt" }, true, "policy.root_override_denied", "alternate_root_unsupported"},
		{"rootdir relative", func(c *pacmanconf.Config) { c.Options.RootDir = "alt" }, true, "policy.root_override_denied", "alternate_root_unsupported"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testPacmanConfig("/var/lib/pacman", []string{"core"})
			cfg.Options.DBPath = "/var/lib/pacman"
			tc.mutate(cfg)
			resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("ResolveConfig: %v", err)
				}
				if tc.name == "explicit auto architecture" {
					if resolved.Architecture != "auto" || !reflect.DeepEqual(resolved.AllowedArchitectures, []string{"auto"}) {
						t.Fatalf("auto architecture = %q / %#v; host fallback must not occur", resolved.Architecture, resolved.AllowedArchitectures)
					}
				}
				if tc.name == "valid empty rootdir" || tc.name == "valid slash rootdir" {
					if resolved.Root.Kind != "HOST" || resolved.Root.RootPath != "/" || !resolved.Root.AllowsHostMutation {
						t.Fatalf("root = %#v", resolved.Root)
					}
				}
				if tc.name == "valid absolute clean" && resolved.Root.DBPath != "/var/lib/pacman" {
					t.Fatalf("DBPath = %q", resolved.Root.DBPath)
				}
				return
			}
			ae := requireAcqError(t, err, tc.wantCode, tc.wantReason)
			if resolved.Schema != "" || resolved.Root.DBPath != "" || len(resolved.OfficialRepos) != 0 {
				t.Fatalf("failed resolution returned partial config: %#v", resolved)
			}
			if tc.wantCode == "policy.root_override_denied" {
				wantDetails := map[string]any{"operation": "remove", "reason": "alternate_root_unsupported"}
				if !reflect.DeepEqual(ae.Details, wantDetails) {
					t.Fatalf("details = %#v, want exactly %#v", ae.Details, wantDetails)
				}
			}
			if strings.Contains(ae.Subject, "/alt") || strings.Contains(fmtDetails(ae.Details), "/alt") {
				t.Fatalf("error leaked alternate root text: %#v", ae)
			}
		})
	}

	t.Run("host architecture is not substituted when missing", func(t *testing.T) {
		cfg := testPacmanConfig("/var/lib/pacman", []string{"core"})
		cfg.Options.Architecture = nil
		resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
		if err == nil {
			t.Fatalf("ResolveConfig succeeded with missing Architecture: %#v", resolved)
		}
		if resolved.Architecture != "" || len(resolved.AllowedArchitectures) != 0 {
			t.Fatalf("host architecture substituted: %q %#v", resolved.Architecture, resolved.AllowedArchitectures)
		}
	})
}

func fmtDetails(d map[string]any) string {
	var b strings.Builder
	for k, v := range d {
		b.WriteString(k)
		b.WriteString("=")
		b.WriteString(strings.TrimSpace(strings.ReplaceAll(strings.TrimSpace(toString(v)), "\n", " ")))
		b.WriteString(";")
	}
	return b.String()
}

func toString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func TestStrictConfigHoldPkgRules(t *testing.T) {
	tooMany := make([]string, 65)
	for i := range tooMany {
		tooMany[i] = "p" + string(rune('a'+(i/26))) + string(rune('a'+(i%26)))
	}
	totalOver := make([]string, 17)
	for i := range totalOver {
		totalOver[i] = strings.Repeat(string(rune('a'+i)), 256)
	}

	cases := []struct {
		name       string
		patterns   []string
		wantCode   string
		wantReason string
	}{
		{"valid stars questions", []string{"foo*", "bar?", "glibc"}, "", ""},
		{"valid simple class", []string{"lib[0-9]"}, "", ""},
		{"empty pattern list", []string{}, "", ""},
		{"unsupported negated class", []string{"[^a]"}, "config.syntax", "unsupported_holdpkg_pattern"},
		{"unsupported backslash", []string{`foo\*`}, "config.syntax", "unsupported_holdpkg_pattern"},
		{"invalid bracket", []string{"["}, "config.syntax", "invalid_holdpkg_pattern"},
		{"invalid non-ascii", []string{"café"}, "config.syntax", "invalid_holdpkg_pattern"},
		{"too many patterns", tooMany, "config.syntax", "invalid_holdpkg_pattern"},
		{"pattern too long", []string{strings.Repeat("a", 257)}, "config.syntax", "invalid_holdpkg_pattern"},
		{"total bytes too large", totalOver, "config.syntax", "invalid_holdpkg_pattern"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testPacmanConfig("/var/lib/pacman", []string{"core"})
			cfg.Options.Extra["HoldPkg"] = []string{strings.Join(tc.patterns, " ")}
			resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
			if tc.wantCode == "" {
				if err != nil {
					t.Fatalf("ResolveConfig: %v", err)
				}
				if resolved.Schema == "" {
					t.Fatalf("resolved config empty: %#v", resolved)
				}
				return
			}
			ae := requireAcqError(t, err, tc.wantCode, tc.wantReason)
			if ae.Field != "HoldPkg" {
				t.Fatalf("field = %q, want HoldPkg", ae.Field)
			}
			if len(tc.patterns) == 1 && tc.patterns[0] != "" && strings.Contains(err.Error(), tc.patterns[0]) && tc.patterns[0] != "[" {
				// Patterns may be long/special; raw content must never be echoed.
				if strings.ContainsAny(tc.patterns[0], "TOPSECRET") || tc.name == "unsupported negated class" || tc.name == "unsupported backslash" {
					t.Fatalf("error leaked raw pattern: %v", err)
				}
			}
		})
	}

	t.Run("LoadStrict rejects HoldPkg rule violations", func(t *testing.T) {
		dir := t.TempDir()
		for _, tc := range []struct {
			name string
			line string
		}{
			{"unsupported negated", "HoldPkg = [^TOPSECRET]\n"},
			{"unsupported backslash", "HoldPkg = foo\\*\n"},
			{"invalid bracket", "HoldPkg = [\n"},
		} {
			path := strictConfigFile(t, dir, tc.name+".conf", "[options]\nArchitecture = x86_64\n"+tc.line)
			if _, err := pacmanconf.LoadStrict(path); err == nil {
				t.Fatalf("LoadStrict accepted %s", tc.name)
			}
		}
	})
}

func TestOrphanConfigLoaderFailures(t *testing.T) {
	t.Run("nil loader", func(t *testing.T) {
		resolved, err := ResolveConfig(nil)
		ae := requireAcqError(t, err, "config.unreadable", "pacman_config_unreadable")
		if len(ae.Details) != 2 || ae.Details["operation"] != "remove" || ae.Details["reason"] != "pacman_config_unreadable" {
			t.Fatalf("details = %#v", ae.Details)
		}
		if resolved.Schema != "" || resolved.Root.DBPath != "" || resolved.Root.RootPath != "" || len(resolved.OfficialRepos) != 0 || len(resolved.HoldPkg) != 0 {
			t.Fatalf("synthetic fallback returned: %#v", resolved)
		}
	})

	t.Run("loader error", func(t *testing.T) {
		_, err := ResolveConfig(func() (*pacmanconf.Config, error) {
			return nil, errors.New("TOP_SECRET loader error")
		})
		ae := requireAcqError(t, err, "config.unreadable", "pacman_config_unreadable")
		if strings.Contains(err.Error(), "TOP_SECRET") || strings.Contains(fmtDetails(ae.Details), "TOP_SECRET") || strings.Contains(ae.Subject, "TOP_SECRET") {
			t.Fatalf("loader error leaked raw text: %#v / %v", ae, err)
		}
	})

	t.Run("loader returns nil config", func(t *testing.T) {
		resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) { return nil, nil })
		requireAcqError(t, err, "config.unreadable", "pacman_config_unreadable")
		if resolved.Schema != "" || resolved.Root.DBPath != "" || len(resolved.OfficialRepos) != 0 {
			t.Fatalf("synthetic fallback returned: %#v", resolved)
		}
	})

	t.Run("strict loader integration", func(t *testing.T) {
		dir := t.TempDir()
		path := strictConfigFile(t, dir, "pacman.conf", `[options]
Architecture = x86_64
RootDir = /
DBPath = /var/lib/pacman
HoldPkg = pacman glibc
Include = conf.d/*.conf
[core]
Server = https://example.org/$repo/os/$arch
[extra]
Server = https://example.org/$repo/os/$arch
`)
		strictConfigFile(t, dir, "conf.d/options.conf", "Color\n")
		resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) {
			return pacmanconf.LoadStrict(path)
		})
		if err != nil {
			t.Fatalf("ResolveConfig: %v", err)
		}
		if len(resolved.OfficialRepos) != 2 || resolved.OfficialRepos[0].Name != "core" || resolved.OfficialRepos[1].Name != "extra" {
			t.Fatalf("repos = %#v", resolved.OfficialRepos)
		}
		if resolved.Architecture != "x86_64" || !reflect.DeepEqual(resolved.AllowedArchitectures, []string{"x86_64"}) {
			t.Fatalf("architecture = %q %#v", resolved.Architecture, resolved.AllowedArchitectures)
		}
		if !reflect.DeepEqual(resolved.HoldPkg, []string{"glibc", "pacman"}) {
			t.Fatalf("HoldPkg = %#v", resolved.HoldPkg)
		}
		if resolved.Root.Kind != "HOST" || resolved.Root.RootPath != "/" || resolved.Root.DBPath != "/var/lib/pacman" || !resolved.Root.AllowsHostMutation {
			t.Fatalf("root = %#v", resolved.Root)
		}
		if resolved.ConfigFingerprint == "" || resolved.Root.RootFingerprint == "" {
			t.Fatalf("fingerprints config=%q root=%q", resolved.ConfigFingerprint, resolved.Root.RootFingerprint)
		}
	})

	t.Run("strict loader syntax failures map config.syntax", func(t *testing.T) {
		cases := []struct {
			name       string
			content    string
			wantReason string
			wantField  string
			secrets    []string
		}{
			{
				name:       "unmatched include glob",
				content:    "[options]\nArchitecture = x86_64\nInclude = none/*SECRET_GLOB.conf\n",
				wantReason: "pacman_config_syntax",
				wantField:  "config",
				secrets:    []string{"SECRET_GLOB"},
			},
			{
				name:       "duplicate repository section",
				content:    "[options]\nArchitecture = x86_64\n[SECRET_REPO]\n[SECRET_REPO]\n",
				wantReason: "pacman_config_syntax",
				wantField:  "repositories",
				secrets:    []string{"SECRET_REPO"},
			},
			{
				name:       "malformed syntax",
				content:    "[options]\nArchitecture = x86_64\n[SECRET_UNTERM\n",
				wantReason: "pacman_config_syntax",
				wantField:  "config",
				secrets:    []string{"SECRET_UNTERM"},
			},
			{
				name:       "relative dbpath",
				content:    "[options]\nArchitecture = x86_64\nDBPath = relative/SECRET_DB\n",
				wantReason: "pacman_config_syntax",
				wantField:  "db_path",
				secrets:    []string{"SECRET_DB"},
			},
			{
				name:       "missing architecture",
				content:    "[options]\nDBPath = /var/lib/pacman\n",
				wantReason: "pacman_config_syntax",
				wantField:  "architecture",
			},
			{
				name:       "empty architecture",
				content:    "[options]\nArchitecture =\nDBPath = /var/lib/pacman\n",
				wantReason: "pacman_config_syntax",
				wantField:  "architecture",
			},
			{
				name:       "invalid holdpkg",
				content:    "[options]\nArchitecture = x86_64\nHoldPkg = [SECRET_HOLD\n",
				wantReason: "invalid_holdpkg_pattern",
				wantField:  "HoldPkg",
				secrets:    []string{"SECRET_HOLD"},
			},
			{
				name:       "unsupported holdpkg",
				content:    "[options]\nArchitecture = x86_64\nHoldPkg = [^SECRET_HOLD]\n",
				wantReason: "unsupported_holdpkg_pattern",
				wantField:  "HoldPkg",
				secrets:    []string{"SECRET_HOLD"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				path := strictConfigFile(t, t.TempDir(), "pacman.conf", tc.content)
				resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) {
					return pacmanconf.LoadStrict(path)
				})
				ae := requireAcqError(t, err, "config.syntax", tc.wantReason)
				if ae.Field != tc.wantField {
					t.Fatalf("Field = %q, want %q", ae.Field, tc.wantField)
				}
				if !reflect.DeepEqual(ae.Details, map[string]any{"operation": "remove", "reason": tc.wantReason}) {
					t.Fatalf("details = %#v", ae.Details)
				}
				if resolved.Schema != "" || resolved.Root.DBPath != "" || len(resolved.OfficialRepos) != 0 {
					t.Fatalf("failed resolution returned partial config: %#v", resolved)
				}
				for _, secret := range tc.secrets {
					if strings.Contains(err.Error(), secret) {
						t.Fatalf("error leaked raw config %q: %v", secret, err)
					}
					if strings.Contains(fmtDetails(ae.Details), secret) || strings.Contains(ae.Subject, secret) {
						t.Fatalf("error leaked raw config %q: %#v", secret, ae)
					}
				}
			})
		}
	})

	t.Run("strict loader IO failures map config.unreadable", func(t *testing.T) {
		dir := t.TempDir()
		missing := filepath.Join(dir, "SECRET_MISSING.conf")
		resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) {
			return pacmanconf.LoadStrict(missing)
		})
		ae := requireAcqError(t, err, "config.unreadable", "pacman_config_unreadable")
		if resolved.Schema != "" || resolved.Root.DBPath != "" || len(resolved.OfficialRepos) != 0 {
			t.Fatalf("failed resolution returned partial config: %#v", resolved)
		}
		if strings.Contains(err.Error(), "SECRET_MISSING") || strings.Contains(fmtDetails(ae.Details), "SECRET_MISSING") {
			t.Fatalf("error leaked path: %v / %#v", err, ae)
		}

		readDir := filepath.Join(dir, "SECRET_READ_DIR")
		if err := os.MkdirAll(readDir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		resolved, err = ResolveConfig(func() (*pacmanconf.Config, error) {
			return pacmanconf.LoadStrict(readDir)
		})
		requireAcqError(t, err, "config.unreadable", "pacman_config_unreadable")
		if resolved.Schema != "" || resolved.Root.DBPath != "" || len(resolved.OfficialRepos) != 0 {
			t.Fatalf("failed resolution returned partial config: %#v", resolved)
		}
		if strings.Contains(err.Error(), "SECRET_READ_DIR") {
			t.Fatalf("error leaked path: %v", err)
		}
	})
}

func TestNoProductionConfigPathSeam(t *testing.T) {
	files := []string{"acquire.go", "preflight.go", "errors.go"}
	for _, name := range files {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.CallExpr:
				sel, ok := n.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				ident, ok := sel.X.(*ast.Ident)
				if !ok {
					return true
				}
				if ident.Name == "os" && (sel.Sel.Name == "Getenv" || sel.Sel.Name == "LookupEnv") {
					t.Errorf("%s calls os.%s; orphanacq must not read environment", name, sel.Sel.Name)
				}
				if ident.Name == "os" && sel.Sel.Name == "Getenv" {
					t.Errorf("%s calls os.Getenv", name)
				}
				if ident.Name == "pacmanconf" && sel.Sel.Name == "LoadStrict" {
					t.Errorf("%s calls pacmanconf.LoadStrict directly; config loading must be injected", name)
				}
				if ident.Name == "os" && sel.Sel.Name == "Args" {
					t.Errorf("%s reads os.Args", name)
				}
			case *ast.SelectorExpr:
				if ident, ok := n.X.(*ast.Ident); ok && ident.Name == "os" && n.Sel.Name == "Args" {
					t.Errorf("%s reads os.Args", name)
				}
			case *ast.BasicLit:
				if n.Kind == token.STRING && strings.Contains(n.Value, "PSCKU_") {
					t.Errorf("%s contains PSCKU_ literal %s", name, n.Value)
				}
			}
			return true
		})
	}

	// ResolveConfig must use only the injected loader; no config path parameter
	// exists in the public API.
	if _, err := ResolveConfig(nil); err == nil {
		t.Fatal("ResolveConfig(nil) must fail closed")
	}
}
