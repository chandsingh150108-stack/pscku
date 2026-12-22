package orphanacq

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"pscku/internal/orphan"
	"pscku/internal/pacmanconf"
	"pscku/internal/plannerbridge"
)

func TestPerfAuditResolveConfigStrictSyntaxClassification(t *testing.T) {
	wantDetails := map[string]any{"operation": "remove", "reason": "pacman_config_syntax"}

	t.Run("wrapped bare sentinel maps config.syntax", func(t *testing.T) {
		resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) {
			return nil, fmt.Errorf("wrapped loader failure: %w", pacmanconf.ErrStrictSyntax)
		})
		ae := requireAcqError(t, err, "config.syntax", "pacman_config_syntax")
		if ae.Field != "config" {
			t.Fatalf("Field = %q, want config", ae.Field)
		}
		if !reflect.DeepEqual(ae.Details, wantDetails) {
			t.Fatalf("details = %#v, want exactly %#v", ae.Details, wantDetails)
		}
		indAssertZeroResolved(t, resolved)
	})

	t.Run("joined bare sentinel maps config.syntax without leaking", func(t *testing.T) {
		secret := "SECRET_JOINED_SENTINEL"
		resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) {
			return nil, errors.Join(pacmanconf.ErrStrictSyntax, errors.New(secret))
		})
		ae := requireAcqError(t, err, "config.syntax", "pacman_config_syntax")
		if ae.Field != "config" {
			t.Fatalf("Field = %q, want config", ae.Field)
		}
		if !reflect.DeepEqual(ae.Details, wantDetails) {
			t.Fatalf("details = %#v, want exactly %#v", ae.Details, wantDetails)
		}
		indAssertZeroResolved(t, resolved)
		indAssertNoLeak(t, err, secret)
	})

	t.Run("joined concrete strict error preserves sanitized reason and field", func(t *testing.T) {
		secret := "SECRET_JOINED_CONCRETE"
		resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) {
			strict := &pacmanconf.StrictSyntaxError{
				Reason: "unsupported_holdpkg_pattern",
				Field:  "HoldPkg",
			}
			return nil, errors.Join(strict, errors.New(secret))
		})
		ae := requireAcqError(t, err, "config.syntax", "unsupported_holdpkg_pattern")
		if ae.Field != "HoldPkg" {
			t.Fatalf("Field = %q, want HoldPkg", ae.Field)
		}
		want := map[string]any{"operation": "remove", "reason": "unsupported_holdpkg_pattern"}
		if !reflect.DeepEqual(ae.Details, want) {
			t.Fatalf("details = %#v, want exactly %#v", ae.Details, want)
		}
		indAssertZeroResolved(t, resolved)
		indAssertNoLeak(t, err, secret)
	})

	t.Run("concrete strict error sanitizes raw reason and field", func(t *testing.T) {
		resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) {
			return nil, &pacmanconf.StrictSyntaxError{
				Reason: "bad SECRET_REASON",
				Field:  "/etc/SECRET_PATH",
			}
		})
		ae := requireAcqError(t, err, "config.syntax", "pacman_config_syntax")
		if ae.Field != "config" {
			t.Fatalf("Field = %q, want config", ae.Field)
		}
		if !reflect.DeepEqual(ae.Details, wantDetails) {
			t.Fatalf("details = %#v, want exactly %#v", ae.Details, wantDetails)
		}
		indAssertZeroResolved(t, resolved)
		indAssertNoLeak(t, err, "SECRET_REASON", "SECRET_PATH")
	})

	t.Run("joined non-strict errors remain config.unreadable", func(t *testing.T) {
		resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) {
			return nil, errors.Join(errors.New("SECRET_A"), errors.New("SECRET_B"))
		})
		requireAcqError(t, err, "config.unreadable", "pacman_config_unreadable")
		indAssertZeroResolved(t, resolved)
		indAssertNoLeak(t, err, "SECRET_A", "SECRET_B")
	})
}

func TestPerfAuditResolveConfigRootDirAliasesRejected(t *testing.T) {
	for _, rootDir := range []string{"//", "/.", "/./", "/tmp/..", "/a/../.."} {
		t.Run(fmt.Sprintf("reject %q", rootDir), func(t *testing.T) {
			cfg := testPacmanConfig("/var/lib/pacman", []string{"core"})
			cfg.Options.RootDir = rootDir
			resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
			ae := requireAcqError(t, err, "policy.root_override_denied", "alternate_root_unsupported")
			want := map[string]any{"operation": "remove", "reason": "alternate_root_unsupported"}
			if !reflect.DeepEqual(ae.Details, want) {
				t.Fatalf("details = %#v, want exactly %#v", ae.Details, want)
			}
			indAssertZeroResolved(t, resolved)
			indAssertNoLeak(t, err, rootDir)
		})
	}

	for _, rootDir := range []string{"", "/"} {
		t.Run(fmt.Sprintf("accept %q", rootDir), func(t *testing.T) {
			cfg := testPacmanConfig("/var/lib/pacman", []string{"core"})
			cfg.Options.RootDir = rootDir
			resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
			if err != nil {
				t.Fatalf("ResolveConfig(%q): %v", rootDir, err)
			}
			if resolved.Root.Kind != "HOST" || resolved.Root.RootPath != "/" || !resolved.Root.AllowsHostMutation {
				t.Fatalf("root = %#v", resolved.Root)
			}
		})
	}
}

func TestPerfAuditMapAdaptErrorClosedFieldToken(t *testing.T) {
	cases := []struct {
		name   string
		code   string
		field  any
		hasF   bool
		want   string
		secret string
	}{
		{name: "db_path detail", code: "config.syntax", field: "db_path", hasF: true, want: "db_path"},
		{name: "HoldPkg detail", code: "config.syntax", field: "HoldPkg", hasF: true, want: "HoldPkg"},
		{name: "repositories detail", code: "config.syntax", field: "repositories", hasF: true, want: "repositories"},
		{name: "architecture detail", code: "config.syntax", field: "architecture", hasF: true, want: "architecture"},
		{name: "include detail", code: "config.syntax", field: "include", hasF: true, want: "include"},
		{name: "missing detail fallback", code: "config.syntax", hasF: false, want: "repositories"},
		{name: "non-string detail fallback", code: "config.syntax", field: 7, hasF: true, want: "repositories"},
		{name: "raw path detail fallback", code: "config.syntax", field: "/etc/SECRET_PATH", hasF: true, want: "repositories", secret: "SECRET_PATH"},
		{name: "non-closed token fallback", code: "config.syntax", field: "SECRET_FIELD", hasF: true, want: "repositories", secret: "SECRET_FIELD"},
		{name: "overlong token fallback", code: "config.syntax", field: strings.Repeat("a", maxErrorTokenBytes+1), hasF: true, want: "repositories"},
		{name: "architecture metadata unchanged", code: "planner.metadata.invalid", field: "db_path", hasF: true, want: "architecture"},
		{name: "other code fallback config", code: "planner.other", field: "db_path", hasF: true, want: "config"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			details := map[string]any{}
			if tc.hasF {
				details["field"] = tc.field
			}
			te := &plannerbridge.TypedError{Diagnostic: plannerbridge.Diagnostic{Code: tc.code, Details: details}}
			err := mapAdaptError(te)
			ae := requireAcqError(t, err, "config.syntax", "pacman_config_syntax")
			if ae.Field != tc.want {
				t.Fatalf("Field = %q, want %q", ae.Field, tc.want)
			}
			wantDetails := map[string]any{"operation": "remove", "reason": "pacman_config_syntax"}
			if !reflect.DeepEqual(ae.Details, wantDetails) {
				t.Fatalf("details = %#v, want exactly %#v", ae.Details, wantDetails)
			}
			if tc.secret != "" {
				indAssertNoLeak(t, err, tc.secret)
			}
		})
	}
}

func TestPerfAuditHoldPkgCompileOrderDeterministic(t *testing.T) {
	variants := [][]string{{"[", "[^a]"}, {"[^a]", "["}}
	for i, raw := range variants {
		t.Run(fmt.Sprintf("ResolveConfig variant %d", i), func(t *testing.T) {
			cfg := testPacmanConfig("/var/lib/pacman", []string{"core"})
			cfg.Options.Extra["HoldPkg"] = append([]string(nil), raw...)
			before := append([]string(nil), raw...)
			resolved, err := ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
			ae := requireAcqError(t, err, "config.syntax", "invalid_holdpkg_pattern")
			if ae.Field != "HoldPkg" {
				t.Fatalf("Field = %q, want HoldPkg", ae.Field)
			}
			wantDetails := map[string]any{"operation": "remove", "reason": "invalid_holdpkg_pattern"}
			if !reflect.DeepEqual(ae.Details, wantDetails) {
				t.Fatalf("details = %#v, want exactly %#v", ae.Details, wantDetails)
			}
			indAssertZeroResolved(t, resolved)
			if !reflect.DeepEqual(cfg.Options.Extra["HoldPkg"], before) {
				t.Fatalf("input HoldPkg mutated: got %#v, want %#v", cfg.Options.Extra["HoldPkg"], before)
			}
			indAssertNoLeak(t, err, "[^a]")
		})

		t.Run(fmt.Sprintf("Select variant %d", i), func(t *testing.T) {
			snapshot := orphan.Snapshot{
				Schema:            orphan.SchemaSnapshot,
				Packages:          []orphan.Package{},
				SyncNames:         []string{},
				Repositories:      []string{"core"},
				HoldPkg:           append([]string(nil), raw...),
				Architecture:      []string{"x86_64"},
				DBPath:            "/var/lib/pacman",
				ConfigFingerprint: "sha256:" + strings.Repeat("a", 64),
				RootFingerprint:   "sha256:" + strings.Repeat("b", 64),
			}
			before := append([]string(nil), snapshot.HoldPkg...)
			_, err := orphan.Select(snapshot, orphan.Policy{})
			var oe *orphan.Error
			if !errors.As(err, &oe) || oe == nil {
				t.Fatalf("Select error = %T (%v), want *orphan.Error", err, err)
			}
			if oe.Code != "config.syntax" || oe.Reason != "invalid_holdpkg_pattern" || oe.Field != "HoldPkg" {
				t.Fatalf("Select error = %s/%s field=%q, want config.syntax/invalid_holdpkg_pattern field HoldPkg", oe.Code, oe.Reason, oe.Field)
			}
			if !reflect.DeepEqual(snapshot.HoldPkg, before) {
				t.Fatalf("Select mutated input HoldPkg: got %#v, want %#v", snapshot.HoldPkg, before)
			}
		})
	}

	in := []string{"[^a]", "["}
	got := sortedHoldPatterns(in)
	if !reflect.DeepEqual(in, []string{"[^a]", "["}) {
		t.Fatalf("sortedHoldPatterns mutated input: %#v", in)
	}
	if !reflect.DeepEqual(got, []string{"[", "[^a]"}) {
		t.Fatalf("sortedHoldPatterns = %#v, want sorted copy", got)
	}
}
