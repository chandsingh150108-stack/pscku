package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"pscku/internal/cliargs"
	"pscku/internal/orphanacq"
	"pscku/internal/pacman"
	"pscku/internal/pacmanconf"
)

func TestIndependentOrphanPurePrecedenceAndApplicability(t *testing.T) {
	t.Run("syntax step1 beats conflict policy applicability dependency and euid0", func(t *testing.T) {
		cases := []struct {
			name string
			argv []string
			code string
		}{
			{"unknown flag beats conflict policy", []string{"--json", "--source", "external", "remove", "--orphans", "--orphans", "--bogus"}, "usage.unknown_flag"},
			{"boolean value beats duplicate", []string{"--json", "remove", "--orphans=true", "--orphans"}, "usage.invalid_argument"},
			{"recursive remains unknown", []string{"--json", "remove", "--orphans", "--recursive"}, "usage.unknown_flag"},
			{"no-save remains unknown", []string{"--json", "remove", "--orphans", "--no-save"}, "usage.unknown_flag"},
			{"keep leading dash separate missing argument", []string{"--json", "remove", "--orphans", "--keep", "-x"}, "usage.missing_argument"},
			{"empty keep invalid argument", []string{"--json", "remove", "--orphans", "--keep="}, "usage.invalid_argument"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := newIndependentOrphanProbe(t)
				p.env.euid = 0
				p.setStdin("y\n")
				before := p.snapshot()
				code, env, _, _ := p.runJSON(tc.argv...)
				independentRequireFailure(t, code, env, 2, tc.code)
				p.requireNoLookups(t)
				p.requireNoPathAdmission(t)
				p.requireQuiescent(t, before, 0, 0)
			})
		}
	})

	t.Run("conflicts step2 beat policy applicability dependency and euid0", func(t *testing.T) {
		root := t.TempDir()
		cases := []struct {
			name string
			argv []string
		}{
			{"repeated orphans beats source policy", []string{"--json", "--source", "external", "remove", "--orphans", "--orphans"}},
			{"repeated include beats dependency", []string{"--json", "remove", "--include-foreign", "--include-foreign"}},
			{"repeated root beats root applicability", []string{"--json", "remove", "--orphans", "--root", root, "--root", root}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := newIndependentOrphanProbe(t)
				p.env.euid = 0
				before := p.snapshot()
				code, env, _, _ := p.runJSON(tc.argv...)
				independentRequireFailure(t, code, env, 2, "usage.conflict")
				p.requireNoLookups(t)
				p.requireNoPathAdmission(t)
				p.requireQuiescent(t, before, 0, 0)
			})
		}
	})

	t.Run("source and kind policy step3 beat applicability dependencies and euid0", func(t *testing.T) {
		root := t.TempDir()
		cases := []struct {
			name string
			argv []string
		}{
			{"source external beats root applicability", []string{"--json", "--source", "external", "remove", "--orphans", "--root", root, "--dry-run"}},
			{"source aur beats dependency", []string{"--json", "--source", "aur", "remove", "--include-foreign"}},
			{"kind pacman-repo beats orphans applicability", []string{"--json", "--kind", "pacman-repo", "install", "--orphans"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := newIndependentOrphanProbe(t)
				p.env.euid = 0
				before := p.snapshot()
				code, env, _, _ := p.runJSON(tc.argv...)
				independentRequireFailure(t, code, env, 5, "policy.source_unsupported")
				p.requireNoLookups(t)
				p.requireNoPathAdmission(t)
				p.requireQuiescent(t, before, 0, 0)
			})
		}
	})

	t.Run("root plus orphans applicability step4 beats dependency euid0 and config", func(t *testing.T) {
		root := t.TempDir()
		cases := []struct {
			name     string
			argv     []string
			argIndex float64
		}{
			{"dry-run root after orphans", []string{"--json", "remove", "--orphans", "--root", root, "--include-foreign", "--dry-run"}, 4},
			{"real root before command", []string{"--json", "--root", root, "remove", "--orphans", "--include-foreign", "--yes"}, 2},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := newIndependentOrphanProbe(t)
				p.env.euid = 0
				before := p.snapshot()
				code, env, _, _ := p.runJSON(tc.argv...)
				independentRequireFailure(t, code, env, 2, "usage.unsupported_flag")
				independentRequireDetails(t, env, map[string]any{
					"command":        "remove",
					"option":         "--root",
					"argument_index": tc.argIndex,
				})
				p.requireNoLookups(t)
				p.requireNoPathAdmission(t)
				p.requireQuiescent(t, before, 0, 0)
			})
		}
	})

	t.Run("orphan options on non-remove commands are unsupported before dependency", func(t *testing.T) {
		cases := [][]string{
			{"--json", "search", "--keep", "foo"},
			{"--json", "install", "--include-foreign"},
			{"--json", "install", "--orphans"},
		}
		for _, argv := range cases {
			p := newIndependentOrphanProbe(t)
			p.env.euid = 0
			before := p.snapshot()
			code, env, _, _ := p.runJSON(argv...)
			independentRequireFailure(t, code, env, 2, "usage.unsupported_flag")
			p.requireNoLookups(t)
			p.requireNoPathAdmission(t)
			p.requireQuiescent(t, before, 0, 0)
		}
	})

	t.Run("option dependency step5 beats euid0 config and path access", func(t *testing.T) {
		cases := []struct {
			name     string
			argv     []string
			option   string
			argIndex float64
		}{
			{"include-foreign", []string{"--json", "remove", "--include-foreign"}, "--include-foreign", 3},
			{"include-optional", []string{"--json", "remove", "--include-optional"}, "--include-optional", 3},
			{"keep before command", []string{"--json", "--keep", "foo", "remove"}, "--keep", 2},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := newIndependentOrphanProbe(t)
				p.env.euid = 0
				before := p.snapshot()
				code, env, _, _ := p.runJSON(tc.argv...)
				independentRequireFailure(t, code, env, 2, "usage.missing_argument")
				independentRequireDetails(t, env, map[string]any{
					"command":        "remove",
					"option":         tc.option,
					"missing":        "--orphans",
					"argument_index": tc.argIndex,
				})
				p.requireNoLookups(t)
				p.requireNoPathAdmission(t)
				p.requireQuiescent(t, before, 0, 0)
			})
		}
	})
}

func TestIndependentOrphanEuidZeroEnvironmentFreeRefusal(t *testing.T) {
	t.Run("executed forms refuse environment-free before any side effect", func(t *testing.T) {
		type testCase struct {
			name  string
			argv  []string
			setup func(t *testing.T, p *independentOrphanProbe)
			human bool
		}
		noopSetup := func(t *testing.T, p *independentOrphanProbe) {
			db := orphanDBFixture(t, "core")
			cfg := orphanConfigFixture(t, db, []string{"core"})
			qii := orphanQiiFixture(
				orphanQiiBlock("app", "1.0-1", "x86_64", orphanExplicitReason(), "None", "app=1.0-1", "None", "None"),
			)
			runner := newOrphanAppRunner(orphanSnapshotFixture{QiiStdout: qii, SlqStdout: orphanSlqFixture("app")})
			p.useConfig(cfg, nil)
			p.useRunner(runner)
		}
		cases := []testCase{
			{"json dry-run", []string{"--json", "remove", "--orphans", "--dry-run"}, nil, false},
			{"json real yes", []string{"--json", "remove", "--orphans", "--yes"}, nil, false},
			{"json real tty", []string{"--json", "remove", "--orphans"}, nil, false},
			{"json no-input yes", []string{"--json", "remove", "--orphans", "--no-input", "--yes"}, nil, false},
			{"json zero-candidate no-op", []string{"--json", "remove", "--orphans", "--yes"}, noopSetup, false},
			{"json post-syntax operand", []string{"--json", "remove", "--orphans", "extra"}, nil, false},
			{"json dry-run post-syntax operand", []string{"--json", "remove", "--orphans", "--dry-run", "extra"}, nil, false},
			{"human dry-run", []string{"remove", "--orphans", "--dry-run"}, nil, true},
			{"human real yes", []string{"remove", "--orphans", "--yes"}, nil, true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := newIndependentOrphanProbe(t)
				p.env.euid = 0
				independentStdFixture(t, p)
				if tc.setup != nil {
					tc.setup(t, p)
				}
				p.setStdin("y\n")
				before := p.snapshot()
				if tc.human {
					code, out, errOut := p.env.run(tc.argv...)
					if code != 5 {
						t.Fatalf("exit = %d, want 5; out=%q err=%q", code, out, errOut)
					}
					if out != "" {
						t.Fatalf("human refusal stdout = %q, want empty", out)
					}
					if !strings.Contains(errOut, "policy.root_execution_denied") {
						t.Fatalf("human refusal stderr = %q, want policy.root_execution_denied", errOut)
					}
				} else {
					code, env, out, errOut := p.runJSON(tc.argv...)
					independentRequireFailure(t, code, env, 5, "policy.root_execution_denied")
					independentRequireDetails(t, env, map[string]any{"command": "remove"})
					_ = out
					_ = errOut
				}
				p.requireNoLookups(t)
				p.requireNoPathAdmission(t)
				p.requireQuiescent(t, before, 0, 0)
			})
		}
	})

	t.Run("help and version short-circuit before root gate and load no config", func(t *testing.T) {
		helpCases := [][]string{
			{"--json", "remove", "--orphans", "--help"},
			{"--json", "help", "remove"},
			{"--json", "remove", "-h"},
			{"--json", "remove", "--orphans", "--help", "--bogus"},
		}
		for _, argv := range helpCases {
			p := newIndependentOrphanProbe(t)
			p.env.euid = 0
			before := p.snapshot()
			code, env, _, _ := p.runJSON(argv...)
			if code != 0 {
				t.Fatalf("argv=%v exit = %d, want 0 (envelope=%v)", argv, code, env)
			}
			if env["ok"] != true || env["command"] != "help" {
				t.Fatalf("argv=%v help envelope = %v", argv, env)
			}
			data, ok := env["data"].(map[string]any)
			if !ok || data["topic"] != "remove" {
				t.Fatalf("argv=%v help data = %v, want topic remove", argv, env["data"])
			}
			text, _ := data["text"].(string)
			for _, want := range []string{
				"pscku remove <pkg>... [options]",
				"pscku remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]... [options]",
				"--orphans", "--include-foreign", "--include-optional", "--keep",
			} {
				if !strings.Contains(text, want) {
					t.Fatalf("remove help missing %q:\n%s", want, text)
				}
			}
			for _, forbidden := range []string{"--recursive", "--no-save"} {
				if strings.Contains(text, forbidden) {
					t.Fatalf("remove help advertises forbidden %q:\n%s", forbidden, text)
				}
			}
			p.requireNoLookups(t)
			p.requireNoPathAdmission(t)
			p.requireQuiescent(t, before, 0, 0)
		}

		versionCases := [][]string{
			{"--json", "--version", "--orphans"},
			{"--json", "version", "--orphans"},
		}
		for _, argv := range versionCases {
			p := newIndependentOrphanProbe(t)
			p.env.euid = 0
			before := p.snapshot()
			code, env, _, _ := p.runJSON(argv...)
			if code != 0 || env["ok"] != true || env["command"] != "version" {
				t.Fatalf("argv=%v version exit=%d envelope=%v", argv, code, env)
			}
			p.requireNoLookups(t)
			p.requireNoPathAdmission(t)
			p.requireQuiescent(t, before, 0, 0)
		}

		for _, argv := range [][]string{
			{"--json", "version", "--orphans", "--bogus"},
			{"--json", "--version", "--orphans", "--bogus"},
		} {
			p := newIndependentOrphanProbe(t)
			p.env.euid = 0
			before := p.snapshot()
			code, env, _, _ := p.runJSON(argv...)
			independentRequireFailure(t, code, env, 2, "usage.unknown_flag")
			p.requireNoLookups(t)
			p.requireNoPathAdmission(t)
			p.requireQuiescent(t, before, 0, 0)
		}
	})
}

func TestIndependentOrphanRealPreConfigGateOrder(t *testing.T) {
	t.Run("CLI offline precedes non-TTY elevation config and step9", func(t *testing.T) {
		cases := []struct {
			name  string
			argv  []string
			setup func(t *testing.T, p *independentOrphanProbe)
		}{
			{
				name: "offline yes non-tty",
				argv: []string{"--json", "--yes", "--offline", "remove", "--orphans"},
				setup: func(t *testing.T, p *independentOrphanProbe) {
					p.env.deps.TTY.Stdin = false
					p.env.deps.TTY.Stdout = false
					p.env.deps.TTY.Stderr = false
				},
			},
			{
				name: "offline with operand",
				argv: []string{"--json", "--offline", "--yes", "remove", "--orphans", "extra"},
			},
			{
				name: "offline with missing elevation",
				argv: []string{"--json", "--offline", "--yes", "remove", "--orphans"},
				setup: func(t *testing.T, p *independentOrphanProbe) {
					p.env.deps.Elevation = nil
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := newIndependentOrphanProbe(t)
				independentStdFixture(t, p)
				if tc.setup != nil {
					tc.setup(t, p)
				}
				p.setStdin("y\n")
				before := p.snapshot()
				code, env, _, _ := p.runJSON(tc.argv...)
				independentRequireFailure(t, code, env, 3, "offline.refused")
				p.requireNoLookups(t)
				p.requireNoPathAdmission(t)
				p.requireQuiescent(t, before, 0, 0)
			})
		}
	})

	t.Run("non-TTY and no-input precede config and step9 operands even with yes", func(t *testing.T) {
		cases := []struct {
			name  string
			argv  []string
			setup func(t *testing.T, p *independentOrphanProbe)
		}{
			{
				name: "non-tty real",
				argv: []string{"--json", "--yes", "remove", "--orphans"},
				setup: func(t *testing.T, p *independentOrphanProbe) {
					p.env.deps.TTY.Stdin = false
					p.env.deps.TTY.Stdout = false
					p.env.deps.TTY.Stderr = false
				},
			},
			{
				name: "non-tty yes operand",
				argv: []string{"--json", "--yes", "remove", "--orphans", "extra"},
				setup: func(t *testing.T, p *independentOrphanProbe) {
					p.env.deps.TTY.Stdin = false
					p.env.deps.TTY.Stdout = false
					p.env.deps.TTY.Stderr = false
				},
			},
			{"no-input tty", []string{"--json", "--yes", "--no-input", "remove", "--orphans"}, nil},
			{"no-input tty operand", []string{"--json", "--yes", "--no-input", "remove", "--orphans", "extra"}, nil},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := newIndependentOrphanProbe(t)
				independentStdFixture(t, p)
				if tc.setup != nil {
					tc.setup(t, p)
				}
				p.setStdin("y\n")
				before := p.snapshot()
				code, env, _, _ := p.runJSON(tc.argv...)
				independentRequireFailure(t, code, env, 5, "policy.unattended_unsupported")
				p.requireNoLookups(t)
				p.requireNoPathAdmission(t)
				p.requireQuiescent(t, before, 0, 0)
			})
		}
	})

	t.Run("missing elevation after TTY and before config", func(t *testing.T) {
		p := newIndependentOrphanProbe(t)
		independentStdFixture(t, p)
		p.env.deps.Elevation = nil
		p.setStdin("y\n")
		before := p.snapshot()
		code, env, _, _ := p.runJSON("--json", "--yes", "remove", "--orphans")
		independentRequireFailure(t, code, env, 3, "elevation.unavailable")
		p.requireNoLookups(t)
		p.requireNoPathAdmission(t)
		p.requireQuiescent(t, before, 0, 0)
	})

	t.Run("dry-run skips real pre-config gates", func(t *testing.T) {
		p := newIndependentOrphanProbe(t)
		independentStdFixture(t, p)
		p.env.deps.TTY.Stdin = false
		p.env.deps.TTY.Stdout = false
		p.env.deps.TTY.Stderr = false
		p.env.deps.Elevation = nil
		before := p.snapshot()
		code, env, _, _ := p.runJSON("--json", "--dry-run", "remove", "--orphans", "extra")
		independentRequireFailure(t, code, env, 2, "usage.invalid_argument")
		independentRequireDetails(t, env, map[string]any{
			"command":        "remove",
			"option":         "--orphans",
			"argument_index": float64(5),
		})
		p.requireQuiescent(t, before, 1, 0)

		p2 := newIndependentOrphanProbe(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: orphanStandardQii(),
			SlqStdout: orphanSlqFixture("app", "lib"),
		})
		p2.useConfig(cfg, nil)
		p2.useRunner(runner)
		p2.env.deps.TTY.Stdin = false
		p2.env.deps.TTY.Stdout = false
		p2.env.deps.TTY.Stderr = false
		p2.env.deps.Elevation = nil
		before2 := p2.snapshot()
		code2, env2, _, _ := p2.runJSON("--json", "--dry-run", "remove", "--orphans")
		if code2 != 0 || env2["ok"] != true {
			t.Fatalf("non-TTY orphan dry-run exit=%d envelope=%v", code2, env2)
		}
		assertOrphanQueries(t, runner, 1)
		p2.requireQuiescent(t, before2, 1, 2)
	})

	t.Run("effective config offline precedes strict config and step9 real", func(t *testing.T) {
		p := newIndependentOrphanProbe(t)
		independentStdFixture(t, p)
		writeUserConfig(t, p.env, `{"schema":"pscku.config.v1","network":{"offline":true}}`)
		p.setStdin("y\n")
		before := p.snapshot()
		code, env, _, _ := p.runJSON("--json", "--yes", "remove", "--orphans", "extra")
		independentRequireFailure(t, code, env, 3, "offline.refused")
		p.requireQuiescent(t, before, 0, 0)

		p2 := newIndependentOrphanProbe(t)
		independentStdFixture(t, p2)
		p2.env.env["PSCKU_OFFLINE"] = "true"
		p2.setStdin("y\n")
		before2 := p2.snapshot()
		code2, env2, _, _ := p2.runJSON("--json", "--yes", "remove", "--orphans", "extra")
		independentRequireFailure(t, code2, env2, 3, "offline.refused")
		p2.requireQuiescent(t, before2, 0, 0)

		p3 := newIndependentOrphanProbe(t)
		independentStdFixture(t, p3)
		writeUserConfig(t, p3.env, `{"schema":"pscku.config.v1","network":{"offline":true}}`)
		before3 := p3.snapshot()
		code3, env3, _, _ := p3.runJSON("--json", "--dry-run", "remove", "--orphans", "extra")
		independentRequireFailure(t, code3, env3, 2, "usage.invalid_argument")
		p3.requireQuiescent(t, before3, 1, 0)
	})
}

func TestIndependentOrphanConfigAndRootGates(t *testing.T) {
	t.Run("config load failure fails closed without synthetic fallback", func(t *testing.T) {
		const secret = "INDEPENDENT_RAW_CONFIG_SECRET"
		p := newIndependentOrphanProbe(t)
		independentStdFixture(t, p)
		p.useConfigError(errors.New(secret))
		before := p.snapshot()
		code, env, out, errOut := p.runJSON("--json", "--dry-run", "remove", "--orphans")
		independentRequireFailure(t, code, env, 3, "config.unreadable")
		independentRequireDetails(t, env, map[string]any{
			"operation": "remove",
			"reason":    "pacman_config_unreadable",
		})
		if strings.Contains(out, secret) || strings.Contains(errOut, secret) {
			t.Fatalf("raw loader error leaked: out=%q err=%q", out, errOut)
		}
		p.requireQuiescent(t, before, 1, 0)

		p2 := newIndependentOrphanProbe(t)
		independentStdFixture(t, p2)
		p2.useConfig(nil, nil)
		before2 := p2.snapshot()
		code2, env2, _, _ := p2.runJSON("--json", "--dry-run", "remove", "--orphans")
		independentRequireFailure(t, code2, env2, 3, "config.unreadable")
		independentRequireDetails(t, env2, map[string]any{
			"operation": "remove",
			"reason":    "pacman_config_unreadable",
		})
		p2.requireQuiescent(t, before2, 1, 0)
	})

	t.Run("strict config syntax failures precede queries", func(t *testing.T) {
		cases := []struct {
			name       string
			cfg        func(t *testing.T, db string) *pacmanconf.Config
			wantReason string
			wantField  string
		}{
			{
				name: "missing Architecture",
				cfg: func(t *testing.T, db string) *pacmanconf.Config {
					cfg := orphanConfigFixture(t, db, []string{"core"})
					cfg.Options.Architecture = nil
					return cfg
				},
				wantReason: "pacman_config_syntax",
				wantField:  "architecture",
			},
			{
				name: "relative DBPath",
				cfg: func(t *testing.T, db string) *pacmanconf.Config {
					cfg := orphanConfigFixture(t, db, []string{"core"})
					cfg.Options.DBPath = "relative/db"
					return cfg
				},
				wantReason: "pacman_config_syntax",
				wantField:  "db_path",
			},
			{
				name: "duplicate repositories",
				cfg: func(t *testing.T, db string) *pacmanconf.Config {
					return orphanConfigFixture(t, db, []string{"core", "core"})
				},
				wantReason: "pacman_config_syntax",
				wantField:  "repositories",
			},
			{
				name: "invalid HoldPkg pattern",
				cfg: func(t *testing.T, db string) *pacmanconf.Config {
					return orphanConfigFixture(t, db, []string{"core"}, "[")
				},
				wantReason: "invalid_holdpkg_pattern",
				wantField:  "HoldPkg",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := newIndependentOrphanProbe(t)
				db := orphanDBFixture(t, "core")
				cfg := tc.cfg(t, db)
				runner := newOrphanAppRunner()
				p.useConfig(cfg, nil)
				p.useRunner(runner)
				before := p.snapshot()
				code, env, _, _ := p.runJSON("--json", "--dry-run", "remove", "--orphans")
				independentRequireFailure(t, code, env, 3, "config.syntax")
				independentRequireDetails(t, env, map[string]any{
					"operation": "remove",
					"reason":    tc.wantReason,
					"field":     tc.wantField,
				})
				p.requireQuiescent(t, before, 1, 0)
			})
		}
	})

	t.Run("no-config still requires strict host config", func(t *testing.T) {
		p := newIndependentOrphanProbe(t)
		independentStdFixture(t, p)
		p.useConfigError(errors.New("host config must still be read"))
		before := p.snapshot()
		code, env, _, _ := p.runJSON("--json", "--no-config", "--dry-run", "remove", "--orphans")
		independentRequireFailure(t, code, env, 3, "config.unreadable")
		independentRequireDetails(t, env, map[string]any{
			"operation": "remove",
			"reason":    "pacman_config_unreadable",
		})
		p.requireQuiescent(t, before, 1, 0)
	})

	t.Run("host RootDir non-slash maps alternate_root_unsupported before queries", func(t *testing.T) {
		for _, argv := range [][]string{
			{"--json", "--dry-run", "remove", "--orphans"},
			{"--json", "--yes", "remove", "--orphans"},
		} {
			p := newIndependentOrphanProbe(t)
			db := orphanDBFixture(t, "core")
			cfg := orphanConfigFixture(t, db, []string{"core"})
			cfg.Options.RootDir = "/alt"
			runner := newOrphanAppRunner(orphanSnapshotFixture{
				QiiStdout: orphanStandardQii(),
				SlqStdout: orphanSlqFixture("app", "lib"),
			})
			p.useConfig(cfg, nil)
			p.useRunner(runner)
			p.setStdin("y\n")
			before := p.snapshot()
			code, env, _, _ := p.runJSON(argv...)
			independentRequireFailure(t, code, env, 5, "policy.root_override_denied")
			independentRequireDetails(t, env, map[string]any{
				"operation": "remove",
				"reason":    "alternate_root_unsupported",
			})
			p.requireQuiescent(t, before, 1, 0)
		}
	})

	t.Run("empty host RootDir accepted", func(t *testing.T) {
		p := newIndependentOrphanProbe(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		cfg.Options.RootDir = ""
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: orphanStandardQii(),
			SlqStdout: orphanSlqFixture("app", "lib"),
		})
		p.useConfig(cfg, nil)
		p.useRunner(runner)
		before := p.snapshot()
		code, env, _, _ := p.runJSON("--json", "--dry-run", "remove", "--orphans")
		if code != 0 || env["ok"] != true {
			t.Fatalf("empty RootDir dry-run exit=%d envelope=%v", code, env)
		}
		assertOrphanQueries(t, runner, 1)
		p.requireQuiescent(t, before, 1, 2)
	})

	t.Run("adapted non-host root variants map alternate_root_unsupported", func(t *testing.T) {
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		base, err := orphanacq.ResolveConfig(func() (*pacmanconf.Config, error) { return cfg, nil })
		if err != nil {
			t.Fatalf("baseline ResolveConfig: %v", err)
		}
		cases := []struct {
			name     string
			kind     string
			rootPath string
			allows   bool
		}{
			{"kind not host", "ALTERNATE_ROOT", "/", true},
			{"root path not slash", "HOST", "/mnt/alt", true},
			{"allows host mutation false", "HOST", "/", false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := newIndependentOrphanProbe(t)
				runner := newOrphanAppRunner()
				p.env.deps.OrphanRunner = runner
				a := New(p.env.deps)
				inv := &invocation{app: a, opts: cliargs.Options{DryRun: true}}
				resolved := base
				resolved.Root.Kind = tc.kind
				resolved.Root.RootPath = tc.rootPath
				resolved.Root.AllowsHostMutation = tc.allows
				req := plannerbridgeRequestOrphanForTest()
				res := a.buildOrphanPlan(context.Background(), inv, req, "remove", &resolved)
				if res.failure == nil {
					t.Fatalf("expected root override failure, got plan=%+v", res.plan)
				}
				if res.failure.err.Code != "policy.root_override_denied" || res.failure.exit != 5 {
					t.Fatalf("failure = %+v, want policy.root_override_denied exit 5", res.failure)
				}
				details := res.failure.err.Details
				if len(details) != 2 || details["operation"] != "remove" || details["reason"] != "alternate_root_unsupported" {
					t.Fatalf("details = %#v, want exact operation/reason alternate_root_unsupported", details)
				}
				if runner.callCount() != 0 {
					t.Fatalf("runner calls = %d, want 0", runner.callCount())
				}
				if p.sink.factoryCount() != 0 || p.env.elev.callCount() != 0 {
					t.Fatalf("side effects on adapted root failure: logger=%d elevation=%d", p.sink.factoryCount(), p.env.elev.callCount())
				}
			})
		}
	})
}

func TestIndependentOrphanOperandAndKeepValidation(t *testing.T) {
	t.Run("parser keep syntax remains step1 before config", func(t *testing.T) {
		cases := []struct {
			name string
			argv []string
			code string
		}{
			{"separate leading dash", []string{"--json", "--dry-run", "remove", "--orphans", "--keep", "-x"}, "usage.missing_argument"},
			{"empty attached value", []string{"--json", "--dry-run", "remove", "--orphans", "--keep="}, "usage.invalid_argument"},
			{"control value", []string{"--json", "--dry-run", "remove", "--orphans", "--keep=a\x01b"}, "usage.invalid_argument"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := newIndependentOrphanProbe(t)
				independentStdFixture(t, p)
				before := p.snapshot()
				code, env, _, _ := p.runJSON(tc.argv...)
				independentRequireFailure(t, code, env, 2, tc.code)
				p.requireNoLookups(t)
				p.requireNoPathAdmission(t)
				p.requireQuiescent(t, before, 0, 0)
			})
		}
	})

	t.Run("step9 operand and keep validation after config with exact indexes", func(t *testing.T) {
		cases := []struct {
			name        string
			extra       []string
			wantCode    string
			wantDetails map[string]any
		}{
			{
				name:     "operand",
				extra:    []string{"extra"},
				wantCode: "usage.invalid_argument",
				wantDetails: map[string]any{
					"command":        "remove",
					"option":         "--orphans",
					"argument_index": float64(5),
				},
			},
			{
				name:     "invalid keep occurrence index",
				extra:    []string{"--keep", "dup", "--keep=bad/name", "--keep", "dup"},
				wantCode: "usage.invalid_target",
				wantDetails: map[string]any{
					"option":      "--keep",
					"value_index": float64(2),
				},
			},
			{
				name:     "invalid duplicate after valid occurrence",
				extra:    []string{"--keep", "app", "--keep=bad/name", "--keep", "app"},
				wantCode: "usage.invalid_target",
				wantDetails: map[string]any{
					"option":      "--keep",
					"value_index": float64(2),
				},
			},
			{
				name:     "operand beats invalid keep",
				extra:    []string{"extra", "--keep=bad/name"},
				wantCode: "usage.invalid_argument",
				wantDetails: map[string]any{
					"command":        "remove",
					"option":         "--orphans",
					"argument_index": float64(5),
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := newIndependentOrphanProbe(t)
				independentStdFixture(t, p)
				before := p.snapshot()
				code, env, _, _ := p.runJSON(independentDryRunInvocation(tc.extra...)...)
				independentRequireFailure(t, code, env, 2, tc.wantCode)
				independentRequireDetails(t, env, tc.wantDetails)
				p.requireQuiescent(t, before, 1, 0)
			})
		}
	})

	t.Run("raw keep caps enforced at step9 after config", func(t *testing.T) {
		p := newIndependentOrphanProbe(t)
		independentStdFixture(t, p)
		before := p.snapshot()
		argv := independentDryRunInvocation()
		for i := 0; i < 1025; i++ {
			argv = append(argv, "--keep", "dup")
		}
		code, env, _, _ := p.runJSON(argv...)
		independentRequireFailure(t, code, env, 2, "usage.invalid_argument")
		independentRequireDetails(t, env, map[string]any{
			"option": "--keep",
			"reason": "too_many_values",
		})
		p.requireQuiescent(t, before, 1, 0)

		p2 := newIndependentOrphanProbe(t)
		independentStdFixture(t, p2)
		before2 := p2.snapshot()
		argv2 := independentDryRunInvocation()
		for i := 0; i < 257; i++ {
			argv2 = append(argv2, fmt.Sprintf("--keep=k%03d", i))
		}
		code2, env2, _, _ := p2.runJSON(argv2...)
		independentRequireFailure(t, code2, env2, 2, "usage.invalid_argument")
		independentRequireDetails(t, env2, map[string]any{
			"option": "--keep",
			"reason": "too_many_values",
		})
		p2.requireQuiescent(t, before2, 1, 0)

		p3 := newIndependentOrphanProbe(t)
		independentStdFixture(t, p3)
		before3 := p3.snapshot()
		argv3 := independentDryRunInvocation()
		value := strings.Repeat("b", 255)
		for i := 0; i < 258; i++ {
			argv3 = append(argv3, "--keep="+value)
		}
		code3, env3, _, _ := p3.runJSON(argv3...)
		independentRequireFailure(t, code3, env3, 2, "usage.invalid_argument")
		independentRequireDetails(t, env3, map[string]any{
			"option": "--keep",
			"reason": "value_bytes_exceeded",
		})
		p3.requireQuiescent(t, before3, 1, 0)
	})

	t.Run("valid duplicate keep values accepted and deduped at 1024 boundary", func(t *testing.T) {
		p := newIndependentOrphanProbe(t)
		independentStdFixture(t, p)
		before := p.snapshot()
		argv := independentDryRunInvocation()
		for i := 0; i < 1024; i++ {
			argv = append(argv, "--keep", "app")
		}
		code, env, _, _ := p.runJSON(argv...)
		if code != 0 || env["ok"] != true {
			t.Fatalf("1024 duplicate keep exit=%d envelope=%v", code, env)
		}
		data := env["data"].(map[string]any)
		orphans, ok := data["orphans"].(map[string]any)
		if !ok {
			t.Fatalf("missing orphans object: %v", data)
		}
		keep, ok := orphans["keep"].([]any)
		if !ok || len(keep) != 1 || keep[0] != "app" {
			t.Fatalf("orphans.keep = %#v, want [app]", orphans["keep"])
		}
		assertOrphanQueries(t, p.runner, 1)
		p.requireQuiescent(t, before, 1, 2)
	})

	t.Run("missing keep names package.not_found sorted unique after snapshot", func(t *testing.T) {
		p := newIndependentOrphanProbe(t)
		independentStdFixture(t, p)
		before := p.snapshot()
		code, env, _, _ := p.runJSON(independentDryRunInvocation(
			"--keep", "zeta", "--keep", "alpha", "--keep", "zeta", "--keep", "app",
		)...)
		independentRequireFailure(t, code, env, 4, "package.not_found")
		independentRequireDetails(t, env, map[string]any{
			"operation": "remove",
			"targets":   []any{"alpha", "zeta"},
		})
		p.requireQuiescent(t, before, 1, 2)
	})

	t.Run("config step8 precedes step9 keep validation and step10 missing keep", func(t *testing.T) {
		cases := []struct {
			name  string
			extra []string
		}{
			{"invalid keep", []string{"--keep=bad/name"}},
			{"missing keep", []string{"--keep", "missing"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := newIndependentOrphanProbe(t)
				db := orphanDBFixture(t, "core")
				cfg := orphanConfigFixture(t, db, []string{"core"})
				cfg.Options.RootDir = "/alt"
				runner := newOrphanAppRunner(orphanSnapshotFixture{
					QiiStdout: orphanStandardQii(),
					SlqStdout: orphanSlqFixture("app", "lib"),
				})
				p.useConfig(cfg, nil)
				p.useRunner(runner)
				before := p.snapshot()
				code, env, _, _ := p.runJSON(independentDryRunInvocation(tc.extra...)...)
				independentRequireFailure(t, code, env, 5, "policy.root_override_denied")
				independentRequireDetails(t, env, map[string]any{
					"operation": "remove",
					"reason":    "alternate_root_unsupported",
				})
				p.requireQuiescent(t, before, 1, 0)
			})
		}
	})

	t.Run("euid0 and non-TTY real gates precede keep validation", func(t *testing.T) {
		p := newIndependentOrphanProbe(t)
		p.env.euid = 0
		independentStdFixture(t, p)
		before := p.snapshot()
		code, env, _, _ := p.runJSON("--json", "remove", "--orphans", "--keep=bad/name")
		independentRequireFailure(t, code, env, 5, "policy.root_execution_denied")
		independentRequireDetails(t, env, map[string]any{"command": "remove"})
		p.requireQuiescent(t, before, 0, 0)

		p2 := newIndependentOrphanProbe(t)
		independentStdFixture(t, p2)
		p2.env.deps.TTY.Stdin = false
		p2.env.deps.TTY.Stdout = false
		p2.env.deps.TTY.Stderr = false
		before2 := p2.snapshot()
		code2, env2, _, _ := p2.runJSON("--json", "--yes", "remove", "--orphans", "--keep=bad/name")
		independentRequireFailure(t, code2, env2, 5, "policy.unattended_unsupported")
		p2.requireQuiescent(t, before2, 0, 0)
	})
}

func TestIndependentOrphanAcquisitionAndPreflightFailureMappings(t *testing.T) {
	t.Run("query failures map source.unavailable without leaking child data", func(t *testing.T) {
		cases := []struct {
			name            string
			fixture         orphanSnapshotFixture
			wantReason      string
			wantRunnerCalls int
			wantLeak        string
		}{
			{
				name:            "Qii nonzero",
				fixture:         orphanSnapshotFixture{QiiResult: pacman.Result{ExitCode: 1, Stderr: "RAW_CHILD_SECRET_QII"}},
				wantReason:      "local_db_unavailable",
				wantRunnerCalls: 1,
				wantLeak:        "RAW_CHILD_SECRET_QII",
			},
			{
				name: "Qii stderr on exit zero",
				fixture: orphanSnapshotFixture{
					QiiStdout: orphanStandardQii(),
					QiiResult: pacman.Result{Stderr: "RAW_CHILD_SECRET_QII0"},
				},
				wantReason:      "local_db_unavailable",
				wantRunnerCalls: 1,
				wantLeak:        "RAW_CHILD_SECRET_QII0",
			},
			{
				name:            "Qii runner error",
				fixture:         orphanSnapshotFixture{QiiErr: errors.New("RAW_RUNNER_SECRET_QII")},
				wantReason:      "local_db_unavailable",
				wantRunnerCalls: 1,
				wantLeak:        "RAW_RUNNER_SECRET_QII",
			},
			{
				name: "Slq nonzero",
				fixture: orphanSnapshotFixture{
					QiiStdout: orphanStandardQii(),
					SlqResult: pacman.Result{ExitCode: 1, Stderr: "RAW_CHILD_SECRET_SLQ"},
				},
				wantReason:      "sync_db_unavailable",
				wantRunnerCalls: 2,
				wantLeak:        "RAW_CHILD_SECRET_SLQ",
			},
			{
				name: "Slq stderr on exit zero",
				fixture: orphanSnapshotFixture{
					QiiStdout: orphanStandardQii(),
					SlqResult: pacman.Result{Stdout: orphanSlqFixture("app", "lib"), Stderr: "RAW_CHILD_SECRET_SLQ0"},
				},
				wantReason:      "sync_db_unavailable",
				wantRunnerCalls: 2,
				wantLeak:        "RAW_CHILD_SECRET_SLQ0",
			},
			{
				name: "Slq runner error",
				fixture: orphanSnapshotFixture{
					QiiStdout: orphanStandardQii(),
					SlqErr:    errors.New("RAW_RUNNER_SECRET_SLQ"),
				},
				wantReason:      "sync_db_unavailable",
				wantRunnerCalls: 2,
				wantLeak:        "RAW_RUNNER_SECRET_SLQ",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := newIndependentOrphanProbe(t)
				db := orphanDBFixture(t, "core")
				cfg := orphanConfigFixture(t, db, []string{"core"})
				runner := newOrphanAppRunner(tc.fixture)
				p.useConfig(cfg, nil)
				p.useRunner(runner)
				before := p.snapshot()
				code, env, out, errOut := p.runJSON("--json", "--dry-run", "remove", "--orphans")
				independentRequireFailure(t, code, env, 3, "source.unavailable")
				independentRequireDetails(t, env, map[string]any{
					"operation": "remove",
					"reason":    tc.wantReason,
				})
				if strings.Contains(out, tc.wantLeak) || strings.Contains(errOut, tc.wantLeak) {
					t.Fatalf("raw query error leaked: out=%q err=%q", out, errOut)
				}
				p.requireQuiescent(t, before, 1, tc.wantRunnerCalls)
			})
		}
	})

	t.Run("missing orphan runner executable maps environment.missing_tool", func(t *testing.T) {
		p := newIndependentOrphanProbe(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner()
		runner.fn = func(ctx context.Context, callIndex int, name string, args ...string) (pacman.Result, error) {
			return pacman.Result{}, exec.ErrNotFound
		}
		p.useConfig(cfg, nil)
		p.useRunner(runner)
		before := p.snapshot()
		code, env, _, _ := p.runJSON("--json", "--dry-run", "remove", "--orphans")
		independentRequireFailure(t, code, env, 3, "environment.missing_tool")
		independentRequireDetails(t, env, map[string]any{
			"operation": "remove",
			"reason":    "pacman_unavailable",
		})
		p.requireQuiescent(t, before, 1, 1)
	})

	t.Run("clean-stderr malformed acquisition output fails closed", func(t *testing.T) {
		p := newIndependentOrphanProbe(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: "Name : broken\nVersion : 1.0-1\n",
			SlqStdout: orphanSlqFixture("app", "lib"),
		})
		p.useConfig(cfg, nil)
		p.useRunner(runner)
		before := p.snapshot()
		code, env, out, _ := p.runJSON("--json", "--dry-run", "remove", "--orphans")
		independentRequireFailure(t, code, env, 5, "policy.refused")
		independentRequireDetails(t, env, map[string]any{
			"operation": "remove",
			"reason":    "installed_metadata_invalid",
		})
		if strings.Contains(out, "Name : broken") {
			t.Fatalf("raw malformed Qii output leaked: %s", out)
		}
		p.requireQuiescent(t, before, 1, 1)

		p2 := newIndependentOrphanProbe(t)
		cfg2 := orphanConfigFixture(t, db, []string{"core"})
		runner2 := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: orphanStandardQii(),
			SlqStdout: "bad/name\n",
		})
		p2.useConfig(cfg2, nil)
		p2.useRunner(runner2)
		before2 := p2.snapshot()
		code2, env2, _, _ := p2.runJSON("--json", "--dry-run", "remove", "--orphans")
		independentRequireFailure(t, code2, env2, 3, "source.unavailable")
		independentRequireDetails(t, env2, map[string]any{
			"operation": "remove",
			"reason":    "sync_db_unavailable",
		})
		p2.requireQuiescent(t, before2, 1, 2)
	})

	t.Run("preflight local sync and repository failures map closed reasons before queries", func(t *testing.T) {
		type setupResult struct {
			db    string
			repos []string
		}
		cases := []struct {
			name       string
			setup      func(t *testing.T) setupResult
			wantReason string
		}{
			{
				name: "missing local directory",
				setup: func(t *testing.T) setupResult {
					return setupResult{db: t.TempDir(), repos: []string{"core"}}
				},
				wantReason: "local_db_unavailable",
			},
			{
				name: "missing ALPM marker",
				setup: func(t *testing.T) setupResult {
					db := orphanDBFixture(t, "core")
					if err := os.Remove(filepath.Join(db, "local", "ALPM_DB_VERSION")); err != nil {
						t.Fatalf("remove marker: %v", err)
					}
					return setupResult{db: db, repos: []string{"core"}}
				},
				wantReason: "local_db_version_invalid",
			},
			{
				name: "malformed ALPM marker",
				setup: func(t *testing.T) setupResult {
					db := orphanDBFixture(t, "core")
					if err := os.WriteFile(filepath.Join(db, "local", "ALPM_DB_VERSION"), []byte("not-decimal\n"), 0o644); err != nil {
						t.Fatalf("write marker: %v", err)
					}
					return setupResult{db: db, repos: []string{"core"}}
				},
				wantReason: "local_db_version_invalid",
			},
			{
				name: "unsupported ALPM version",
				setup: func(t *testing.T) setupResult {
					db := orphanDBFixture(t, "core")
					if err := os.WriteFile(filepath.Join(db, "local", "ALPM_DB_VERSION"), []byte("8\n"), 0o644); err != nil {
						t.Fatalf("write marker: %v", err)
					}
					return setupResult{db: db, repos: []string{"core"}}
				},
				wantReason: "local_db_unavailable",
			},
			{
				name: "zero configured repositories",
				setup: func(t *testing.T) setupResult {
					db := orphanDBFixture(t)
					return setupResult{db: db, repos: nil}
				},
				wantReason: "sync_repository_missing",
			},
			{
				name: "missing sync directory",
				setup: func(t *testing.T) setupResult {
					db := orphanDBFixture(t, "core")
					if err := os.RemoveAll(filepath.Join(db, "sync")); err != nil {
						t.Fatalf("remove sync dir: %v", err)
					}
					return setupResult{db: db, repos: []string{"core"}}
				},
				wantReason: "sync_repository_missing",
			},
			{
				name: "missing configured sync db",
				setup: func(t *testing.T) setupResult {
					db := orphanDBFixture(t, "core")
					return setupResult{db: db, repos: []string{"core", "extra"}}
				},
				wantReason: "sync_repository_missing",
			},
			{
				name: "empty sync db",
				setup: func(t *testing.T) setupResult {
					db := orphanDBFixture(t, "core")
					if err := os.WriteFile(filepath.Join(db, "sync", "core.db"), []byte{}, 0o644); err != nil {
						t.Fatalf("empty sync db: %v", err)
					}
					return setupResult{db: db, repos: []string{"core"}}
				},
				wantReason: "sync_db_unavailable",
			},
			{
				name: "symlink sync db",
				setup: func(t *testing.T) setupResult {
					db := orphanDBFixture(t, "core")
					target := filepath.Join(t.TempDir(), "target.db")
					if err := os.WriteFile(target, []byte("synthetic-sync-db\n"), 0o644); err != nil {
						t.Fatalf("write symlink target: %v", err)
					}
					link := filepath.Join(db, "sync", "core.db")
					if err := os.Remove(link); err != nil {
						t.Fatalf("remove sync db: %v", err)
					}
					if err := os.Symlink(target, link); err != nil {
						t.Fatalf("symlink sync db: %v", err)
					}
					return setupResult{db: db, repos: []string{"core"}}
				},
				wantReason: "sync_db_unavailable",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := newIndependentOrphanProbe(t)
				setup := tc.setup(t)
				cfg := orphanConfigFixture(t, setup.db, setup.repos)
				runner := newOrphanAppRunner()
				p.useConfig(cfg, nil)
				p.useRunner(runner)
				before := p.snapshot()
				code, env, _, _ := p.runJSON("--json", "--dry-run", "remove", "--orphans")
				independentRequireFailure(t, code, env, 3, "source.unavailable")
				independentRequireDetails(t, env, map[string]any{
					"operation": "remove",
					"reason":    tc.wantReason,
				})
				p.requireQuiescent(t, before, 1, 0)
			})
		}
	})

	t.Run("preflight permission failure maps environment.permission", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("preflight permission denial requires an unprivileged test process")
		}
		p := newIndependentOrphanProbe(t)
		db := orphanDBFixture(t, "core")
		marker := filepath.Join(db, "local", "ALPM_DB_VERSION")
		if err := os.Chmod(marker, 0); err != nil {
			t.Fatalf("chmod marker: %v", err)
		}
		defer os.Chmod(marker, 0o644)
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner()
		p.useConfig(cfg, nil)
		p.useRunner(runner)
		before := p.snapshot()
		code, env, _, _ := p.runJSON("--json", "--dry-run", "remove", "--orphans")
		independentRequireFailure(t, code, env, 3, "environment.permission")
		independentRequireDetails(t, env, map[string]any{
			"operation": "remove",
			"reason":    "orphan_preflight_permission",
		})
		p.requireQuiescent(t, before, 1, 0)
	})
}

func TestIndependentOrphanPlanFailuresAndUnresolvedOperation(t *testing.T) {
	t.Run("unknown reason and self-dependency block plans without side effects", func(t *testing.T) {
		cases := []struct {
			name       string
			qii        string
			slq        string
			wantReason string
			rawName    string
		}{
			{
				name: "unknown reason",
				qii: orphanQiiFixture(
					orphanQiiBlock("weird", "1.0-1", "x86_64", "Unknown", "None", "None", "None", "None"),
					orphanQiiBlock("orphan", "1.0-1", "x86_64", orphanDependencyReason(), "None", "None", "None", "None"),
				),
				slq:        orphanSlqFixture("weird", "orphan"),
				wantReason: "installed_reason_unknown",
				rawName:    "weird",
			},
			{
				name: "self dependency",
				qii: orphanQiiFixture(
					orphanQiiBlock("selfpkg", "1.0-1", "x86_64", orphanDependencyReason(), "selfpkg", "None", "None", "None"),
				),
				slq:        orphanSlqFixture("selfpkg"),
				wantReason: "installed_metadata_invalid",
				rawName:    "selfpkg",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := newIndependentOrphanProbe(t)
				db := orphanDBFixture(t, "core")
				cfg := orphanConfigFixture(t, db, []string{"core"})
				runner := newOrphanAppRunner(orphanSnapshotFixture{QiiStdout: tc.qii, SlqStdout: tc.slq})
				p.useConfig(cfg, nil)
				p.useRunner(runner)
				before := p.snapshot()
				code, env, out, errOut := p.runJSON("--json", "--dry-run", "remove", "--orphans")
				independentRequireFailure(t, code, env, 5, "policy.refused")
				independentRequireDetails(t, env, map[string]any{
					"operation": "remove",
					"reason":    tc.wantReason,
				})
				if strings.Contains(out, tc.rawName) || strings.Contains(errOut, tc.rawName) {
					t.Fatalf("raw package name leaked: out=%q err=%q", out, errOut)
				}
				p.requireQuiescent(t, before, 1, 2)
			})
		}
	})

	t.Run("257 candidates fail target_limit_exceeded before dry-run success", func(t *testing.T) {
		p := newIndependentOrphanProbe(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		names := make([]string, 0, 257)
		blocks := make([]string, 0, 257)
		for i := 0; i < 257; i++ {
			name := fmt.Sprintf("p%03d", i)
			names = append(names, name)
			blocks = append(blocks, orphanQiiBlock(name, "1.0-1", "x86_64", orphanDependencyReason(), "None", "None", "None", "None"))
		}
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: orphanQiiFixture(blocks...),
			SlqStdout: orphanSlqFixture(names...),
		})
		p.useConfig(cfg, nil)
		p.useRunner(runner)
		before := p.snapshot()
		code, env, _, _ := p.runJSON("--json", "--dry-run", "remove", "--orphans")
		independentRequireFailure(t, code, env, 5, "policy.refused")
		independentRequireDetails(t, env, map[string]any{
			"operation": "remove",
			"reason":    "target_limit_exceeded",
		})
		p.requireQuiescent(t, before, 1, 2)
	})

	t.Run("unresolved operation blocks real but dry-run warns read-only", func(t *testing.T) {
		const id = "independent-op-orphan"

		p := newIndependentOrphanProbe(t)
		checkpoint := independentWriteUnresolvedCheckpoint(t, p.env, id)
		independentStdFixture(t, p)
		before := p.snapshot()
		code, env, _, _ := p.runJSON("--json", "--dry-run", "remove", "--orphans")
		if code != 0 || env["ok"] != true {
			t.Fatalf("dry-run with unresolved operation exit=%d envelope=%v", code, env)
		}
		rawWarnings, ok := env["warnings"].([]any)
		if !ok {
			t.Fatalf("warnings missing/not array: %v", env["warnings"])
		}
		found := false
		for _, raw := range rawWarnings {
			entry, ok := raw.(map[string]any)
			if ok && entry["code"] == "planner.recovery.unresolved_operation" {
				found = true
			}
		}
		if !found {
			t.Fatalf("dry-run warnings missing unresolved operation: %v", env["warnings"])
		}
		if _, err := os.Stat(checkpoint); err != nil {
			t.Fatalf("unresolved checkpoint removed/mutated: %v", err)
		}
		p.requireQuiescent(t, before, 1, 2)

		p2 := newIndependentOrphanProbe(t)
		independentWriteUnresolvedCheckpoint(t, p2.env, id)
		independentStdFixture(t, p2)
		p2.setStdin("y\n")
		before2 := p2.snapshot()
		code2, env2, _, _ := p2.runJSON("--json", "--yes", "remove", "--orphans")
		independentRequireFailure(t, code2, env2, 5, "state.unresolved_operation")
		details := envelopeErrorDetails(t, env2)
		ids, ok := details["operation_ids"].([]any)
		if !ok {
			t.Fatalf("details missing operation_ids: %v", details)
		}
		foundID := false
		for _, raw := range ids {
			if raw == id {
				foundID = true
			}
		}
		if !foundID {
			t.Fatalf("details operation_ids = %v, want %q", ids, id)
		}
		p2.requireQuiescent(t, before2, 1, 2)
	})

	t.Run("caller cancellation maps cancelled without runner elevation or logs", func(t *testing.T) {
		p := newIndependentOrphanProbe(t)
		independentStdFixture(t, p)
		before := p.snapshot()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		code, env, _, _ := p.runContextJSON(ctx, "--json", "--dry-run", "remove", "--orphans")
		independentRequireFailure(t, code, env, 5, "cancelled")
		independentRequireDetails(t, env, map[string]any{
			"operation": "remove",
			"reason":    "orphan_query_cancelled",
		})
		p.requireQuiescent(t, before, 1, 0)
	})
}

func TestIndependentOrphanOrdinaryRootBehaviorUnchanged(t *testing.T) {
	alt := t.TempDir()

	t.Run("ordinary remove install upgrade dry-run keep root", func(t *testing.T) {
		type check struct {
			name   string
			runner func() func(ctx context.Context, name string, args ...string) (pacman.Result, error)
			argv   []string
		}
		cases := []check{
			{
				name:   "remove",
				runner: removeUpgradeRunner,
				argv:   []string{"--json", "--dry-run", "--root", alt, "remove", "app"},
			},
			{
				name: "install",
				runner: func() func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
					return installRunner("1.0-1", "other 0.1-1\n")
				},
				argv: []string{"--json", "--dry-run", "--root", alt, "install", "app"},
			},
			{
				name:   "upgrade",
				runner: removeUpgradeRunner,
				argv:   []string{"--json", "--dry-run", "--root", alt, "upgrade"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				e.runner.fn = tc.runner()
				code, out, errOut := e.run(tc.argv...)
				if code != 0 {
					t.Fatalf("ordinary %s dry-run with --root exit=%d stderr=%s", tc.name, code, errOut)
				}
				env := decodeEnvelope(t, out)
				if env["ok"] != true {
					t.Fatalf("ordinary %s dry-run envelope=%v", tc.name, env)
				}
				if strings.Contains(out, `"orphans"`) {
					t.Fatalf("ordinary %s output unexpectedly contains orphans: %s", tc.name, out)
				}
				foundRoot := false
				for _, call := range e.runner.recorded() {
					if containsArg(call.args, "--root") && containsArg(call.args, alt) {
						foundRoot = true
					}
				}
				if !foundRoot {
					t.Fatalf("ordinary %s did not pass --root %s to official runner: %+v", tc.name, alt, e.runner.recorded())
				}
			})
		}
	})

	t.Run("ordinary real root override refusal keeps previous details", func(t *testing.T) {
		cases := [][]string{
			{"--json", "--root", alt, "remove", "app"},
			{"--json", "--root", alt, "install", "app"},
			{"--json", "--root", alt, "upgrade"},
		}
		for _, argv := range cases {
			e := newTestEnv(t)
			e.runner.fn = removeUpgradeRunner()
			code, out, _ := e.run(argv...)
			if code != 5 {
				t.Fatalf("argv=%v exit=%d want 5", argv, code)
			}
			env := decodeEnvelope(t, out)
			if got := envelopeErrorCode(t, env); got != "policy.root_override_denied" {
				t.Fatalf("argv=%v code=%q want policy.root_override_denied", argv, got)
			}
			details := envelopeErrorDetails(t, env)
			if details["option"] != "--root" || details["root"] != alt {
				t.Fatalf("argv=%v details=%v, want option --root and root %q", argv, details, alt)
			}
			if _, exists := details["reason"]; exists {
				t.Fatalf("ordinary root refusal changed to orphan reason: %v", details)
			}
			if e.runner.callCount() != 0 || e.elev.callCount() != 0 {
				t.Fatalf("argv=%v ordinary root refusal had side effects: runner=%d elevation=%d", argv, e.runner.callCount(), e.elev.callCount())
			}
		}
	})
}
