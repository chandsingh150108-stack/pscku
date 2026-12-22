package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pscku/internal/pacmanconf"
)

// TestBugfixStrictConfigErrorMappingRealLoadStrict drives the app's injected
// strict orphan config loader with real pacmanconf.LoadStrict files. Strict
// parse/validation failures must map to config.syntax (exit 3) with a bounded
// no-secret reason, while missing/read failures must map to config.unreadable.
func TestBugfixStrictConfigErrorMappingRealLoadStrict(t *testing.T) {
	writeConfig := func(t *testing.T, dir, name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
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
			name:       "unmatched include",
			content:    "[options]\nArchitecture = x86_64\nInclude = none/*APP_SECRET_GLOB.conf\n",
			wantReason: "pacman_config_syntax",
			wantField:  "config",
			secrets:    []string{"APP_SECRET_GLOB"},
		},
		{
			name:       "duplicate repo",
			content:    "[options]\nArchitecture = x86_64\n[APP_SECRET_REPO]\n[APP_SECRET_REPO]\n",
			wantReason: "pacman_config_syntax",
			wantField:  "repositories",
			secrets:    []string{"APP_SECRET_REPO"},
		},
		{
			name:       "malformed syntax",
			content:    "[options]\nArchitecture = x86_64\n[APP_SECRET_SECTION\n",
			wantReason: "pacman_config_syntax",
			wantField:  "config",
			secrets:    []string{"APP_SECRET_SECTION"},
		},
		{
			name:       "relative dbpath",
			content:    "[options]\nArchitecture = x86_64\nDBPath = relative/APP_SECRET_DB\n",
			wantReason: "pacman_config_syntax",
			wantField:  "db_path",
			secrets:    []string{"APP_SECRET_DB"},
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
			content:    "[options]\nArchitecture = x86_64\nHoldPkg = [APP_SECRET_HOLD\n",
			wantReason: "invalid_holdpkg_pattern",
			wantField:  "HoldPkg",
			secrets:    []string{"APP_SECRET_HOLD"},
		},
		{
			name:       "unsupported holdpkg",
			content:    "[options]\nArchitecture = x86_64\nHoldPkg = [^APP_SECRET_HOLD]\n",
			wantReason: "unsupported_holdpkg_pattern",
			wantField:  "HoldPkg",
			secrets:    []string{"APP_SECRET_HOLD"},
		},
	}

	for _, tc := range syntaxCases {
		t.Run(tc.name, func(t *testing.T) {
			p := newIndependentOrphanProbe(t)
			path := writeConfig(t, t.TempDir(), "pacman.conf", tc.content)
			p.env.deps.LoadOrphanConfig = func() (*pacmanconf.Config, error) {
				p.loaderCalls++
				return pacmanconf.LoadStrict(path)
			}
			before := p.snapshot()
			code, env, out, errOut := p.runJSON("--json", "--dry-run", "remove", "--orphans")
			independentRequireFailure(t, code, env, 3, "config.syntax")
			independentRequireDetails(t, env, map[string]any{
				"operation": "remove",
				"reason":    tc.wantReason,
				"field":     tc.wantField,
			})
			for _, secret := range append(tc.secrets, path) {
				if strings.Contains(out, secret) || strings.Contains(errOut, secret) {
					t.Fatalf("strict config failure leaked %q: out=%q err=%q", secret, out, errOut)
				}
			}
			p.requireQuiescent(t, before, 1, 0)
		})
	}

	t.Run("missing file", func(t *testing.T) {
		p := newIndependentOrphanProbe(t)
		path := filepath.Join(t.TempDir(), "APP_SECRET_MISSING.conf")
		p.env.deps.LoadOrphanConfig = func() (*pacmanconf.Config, error) {
			p.loaderCalls++
			return pacmanconf.LoadStrict(path)
		}
		before := p.snapshot()
		code, env, out, errOut := p.runJSON("--json", "--dry-run", "remove", "--orphans")
		independentRequireFailure(t, code, env, 3, "config.unreadable")
		independentRequireDetails(t, env, map[string]any{
			"operation": "remove",
			"reason":    "pacman_config_unreadable",
		})
		if strings.Contains(out, "APP_SECRET_MISSING") || strings.Contains(errOut, "APP_SECRET_MISSING") {
			t.Fatalf("config unreadable leaked path: out=%q err=%q", out, errOut)
		}
		p.requireQuiescent(t, before, 1, 0)
	})

	t.Run("read error", func(t *testing.T) {
		p := newIndependentOrphanProbe(t)
		path := filepath.Join(t.TempDir(), "APP_SECRET_DIR")
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		p.env.deps.LoadOrphanConfig = func() (*pacmanconf.Config, error) {
			p.loaderCalls++
			return pacmanconf.LoadStrict(path)
		}
		before := p.snapshot()
		code, env, out, errOut := p.runJSON("--json", "--dry-run", "remove", "--orphans")
		independentRequireFailure(t, code, env, 3, "config.unreadable")
		independentRequireDetails(t, env, map[string]any{
			"operation": "remove",
			"reason":    "pacman_config_unreadable",
		})
		if strings.Contains(out, "APP_SECRET_DIR") || strings.Contains(errOut, "APP_SECRET_DIR") {
			t.Fatalf("config read failure leaked path: out=%q err=%q", out, errOut)
		}
		p.requireQuiescent(t, before, 1, 0)
	})
}
