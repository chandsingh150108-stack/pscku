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

	"pscku/internal/elevation"
	"pscku/internal/errs"
	"pscku/internal/pacman"
	"pscku/internal/pacmanconf"
)

func TestOrphansEuidZeroEnvironmentFreeRefusal(t *testing.T) {
	cases := []struct {
		name string
		argv []string
	}{
		{"json dry-run", []string{"--json", "remove", "--orphans", "--dry-run"}},
		{"json real yes", []string{"--json", "remove", "--orphans", "--yes"}},
		{"json no-input yes", []string{"--json", "remove", "--orphans", "--no-input", "--yes"}},
		{"json post-syntax operand", []string{"--json", "remove", "--orphans", "extra"}},
		{"human dry-run", []string{"remove", "--orphans", "--dry-run"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := orphanAppEnv(t)
			e.euid = 0
			_, cfg, runner := orphanStandardFixture(t)
			loaderCalls := new(int)
			e.deps.LoadOrphanConfig = func() (*pacmanconf.Config, error) {
				*loaderCalls++
				return cfg, nil
			}
			e.deps.OrphanRunner = runner
			lookupCalls := 0
			envLookup := e.deps.LookupEnv
			e.deps.LookupEnv = func(key string) (string, bool) {
				lookupCalls++
				return envLookup(key)
			}
			stdin := newOrphanTrackingReader("y\n")
			e.deps.Stdin = stdin
			sink := &orphanLogSink{}
			sink.install(e)

			code, out, errOut := e.run(tc.argv...)
			if code != 5 {
				t.Fatalf("exit=%d want 5 out=%q err=%q", code, out, errOut)
			}
			if strings.Contains(tc.name, "json") {
				env := decodeEnvelope(t, out)
				if got := envelopeErrorCode(t, env); got != errs.CodePolicyRootExecutionDenied {
					t.Fatalf("code=%s want %s", got, errs.CodePolicyRootExecutionDenied)
				}
				orphanDetailsEqual(t, envelopeErrorDetails(t, env), map[string]any{"command": "remove"})
			} else {
				if out != "" || !strings.Contains(errOut, errs.CodePolicyRootExecutionDenied) {
					t.Fatalf("human refusal out=%q err=%q", out, errOut)
				}
			}
			if lookupCalls != 0 {
				t.Fatalf("LookupEnv calls=%d, want 0", lookupCalls)
			}
			if *loaderCalls != 0 {
				t.Fatalf("strict config loader calls=%d, want 0", *loaderCalls)
			}
			if runner.callCount() != 0 {
				t.Fatalf("runner calls=%d, want 0", runner.callCount())
			}
			if stdin.readCount() != 0 {
				t.Fatalf("stdin reads=%d, want 0", stdin.readCount())
			}
			if e.elev.callCount() != 0 {
				t.Fatalf("elevation calls=%d, want 0", e.elev.callCount())
			}
			if sink.factoryCount() != 0 {
				t.Fatalf("logger factory calls=%d, want 0", sink.factoryCount())
			}
			if _, err := os.Lstat(logsTestPaths(t, e).LogsDir); !os.IsNotExist(err) {
				t.Fatalf("euid-0 orphan refusal created logs dir: %v", err)
			}
		})
	}

	t.Run("help and version short-circuit before gate", func(t *testing.T) {
		for _, argv := range [][]string{
			{"--json", "remove", "--orphans", "--help"},
			{"--json", "version", "--orphans"},
		} {
			e := orphanAppEnv(t)
			e.euid = 0
			_, cfg, runner := orphanStandardFixture(t)
			loaderCalls := orphanConfigLoaderCounter(e, cfg, nil)
			e.deps.OrphanRunner = runner
			stdin := newOrphanTrackingReader("")
			e.deps.Stdin = stdin
			sink := &orphanLogSink{}
			sink.install(e)
			code, _, _ := e.run(argv...)
			if code != 0 {
				t.Fatalf("argv=%v exit=%d want 0", argv, code)
			}
			if *loaderCalls != 0 || runner.callCount() != 0 || stdin.readCount() != 0 || sink.factoryCount() != 0 {
				t.Fatalf("help/version had side effects: loader=%d runner=%d stdin=%d logger=%d",
					*loaderCalls, runner.callCount(), stdin.readCount(), sink.factoryCount())
			}
		}
	})
}

func TestOrphansValidationOrderAndGates(t *testing.T) {
	t.Run("root with orphans is applicability step 4 even euid0", func(t *testing.T) {
		e := orphanAppEnv(t)
		e.euid = 0
		root := t.TempDir()
		_, cfg, runner := orphanStandardFixture(t)
		loaderCalls := orphanConfigLoaderCounter(e, cfg, nil)
		e.deps.OrphanRunner = runner
		code, out, _ := e.run("--json", "remove", "--orphans", "--root", root, "--dry-run")
		if code != 2 {
			t.Fatalf("exit=%d want 2", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeUsageUnsupportedFlag {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		if details["command"] != "remove" || details["option"] != "--root" || details["argument_index"] != float64(4) {
			t.Fatalf("details=%v", details)
		}
		if *loaderCalls != 0 || runner.callCount() != 0 {
			t.Fatalf("side effects before root applicability refusal")
		}
	})

	t.Run("option dependency precedes euid gate", func(t *testing.T) {
		e := orphanAppEnv(t)
		e.euid = 0
		code, out, _ := e.run("--json", "remove", "--include-foreign")
		if code != 2 {
			t.Fatalf("exit=%d want 2", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeUsageMissingArgument {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		if details["command"] != "remove" || details["missing"] != "--orphans" || details["option"] != "--include-foreign" {
			t.Fatalf("details=%v", details)
		}
	})

	t.Run("real non-TTY gates precede config and step9 operand validation", func(t *testing.T) {
		for _, argv := range [][]string{
			{"--json", "remove", "--orphans", "extra"},
			{"--json", "--yes", "remove", "--orphans", "extra"},
			{"--json", "remove", "--orphans", "--yes", "extra"},
		} {
			e := orphanAppEnv(t)
			e.enableTTY()
			e.deps.TTY.Stdin = false
			_, cfg, runner := orphanStandardFixture(t)
			loaderCalls := orphanConfigLoaderCounter(e, cfg, nil)
			e.deps.OrphanRunner = runner
			stdin := newOrphanTrackingReader("y\n")
			e.deps.Stdin = stdin
			code, out, _ := e.run(argv...)
			if code != 5 {
				t.Fatalf("argv=%v exit=%d want 5", argv, code)
			}
			env := decodeEnvelope(t, out)
			if got := envelopeErrorCode(t, env); got != errs.CodePolicyUnattendedUnsupported {
				t.Fatalf("argv=%v code=%s", argv, got)
			}
			if *loaderCalls != 0 || runner.callCount() != 0 || stdin.readCount() != 0 || e.elev.callCount() != 0 {
				t.Fatalf("pre-config TTY gate had side effects")
			}
		}
	})

	t.Run("no-input on TTY refused before config", func(t *testing.T) {
		e := orphanAppEnv(t)
		_, cfg, runner := orphanStandardFixture(t)
		loaderCalls := orphanConfigLoaderCounter(e, cfg, nil)
		e.deps.OrphanRunner = runner
		code, out, _ := e.run("--json", "--yes", "--no-input", "remove", "--orphans")
		if code != 5 {
			t.Fatalf("exit=%d want 5", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodePolicyUnattendedUnsupported {
			t.Fatalf("code=%s", got)
		}
		if *loaderCalls != 0 || runner.callCount() != 0 {
			t.Fatalf("no-input gate had side effects")
		}
	})

	t.Run("real CLI offline before config", func(t *testing.T) {
		e := orphanAppEnv(t)
		_, cfg, runner := orphanStandardFixture(t)
		loaderCalls := orphanConfigLoaderCounter(e, cfg, nil)
		e.deps.OrphanRunner = runner
		code, out, _ := e.run("--json", "--offline", "remove", "--orphans")
		if code != 3 {
			t.Fatalf("exit=%d want 3", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeOfflineRefused {
			t.Fatalf("code=%s", got)
		}
		if *loaderCalls != 0 || runner.callCount() != 0 {
			t.Fatalf("CLI offline gate had side effects")
		}
	})

	t.Run("missing elevation boundary after TTY gate", func(t *testing.T) {
		e := orphanAppEnv(t)
		e.deps.Elevation = nil
		_, cfg, runner := orphanStandardFixture(t)
		loaderCalls := orphanConfigLoaderCounter(e, cfg, nil)
		e.deps.OrphanRunner = runner
		code, out, _ := e.run("--json", "--yes", "remove", "--orphans")
		if code != 3 {
			t.Fatalf("exit=%d want 3", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeElevationUnavailable {
			t.Fatalf("code=%s", got)
		}
		if *loaderCalls != 0 || runner.callCount() != 0 {
			t.Fatalf("elevation gate had side effects")
		}
	})

	t.Run("effective config offline before strict config and acquisition", func(t *testing.T) {
		e := orphanAppEnv(t)
		writeUserConfig(t, e, `{"schema":"pscku.config.v1","network":{"offline":true}}`)
		_, cfg, runner := orphanStandardFixture(t)
		loaderCalls := orphanConfigLoaderCounter(e, cfg, nil)
		e.deps.OrphanRunner = runner
		code, out, _ := e.run("--json", "--yes", "remove", "--orphans")
		if code != 3 {
			t.Fatalf("exit=%d want 3", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeOfflineRefused {
			t.Fatalf("code=%s", got)
		}
		if *loaderCalls != 0 || runner.callCount() != 0 {
			t.Fatalf("effective offline gate had side effects: loader=%d runner=%d", *loaderCalls, runner.callCount())
		}
	})

	t.Run("dry-run strict config failure precedes step9 operand validation", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		cfg.Options.RootDir = "/alt"
		loaderCalls := orphanConfigLoaderCounter(e, cfg, nil)
		runner := newOrphanAppRunner()
		e.deps.OrphanRunner = runner
		code, out, _ := e.run("--json", "--dry-run", "remove", "--orphans", "extra")
		if code != 5 {
			t.Fatalf("exit=%d want 5", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodePolicyRootOverrideDenied {
			t.Fatalf("code=%s", got)
		}
		orphanDetailsEqual(t, envelopeErrorDetails(t, env), map[string]any{
			"operation": "remove",
			"reason":    "alternate_root_unsupported",
		})
		if *loaderCalls != 1 || runner.callCount() != 0 {
			t.Fatalf("loader=%d runner=%d", *loaderCalls, runner.callCount())
		}
	})

	t.Run("dry-run operand rejected with exact argument index after config", func(t *testing.T) {
		e := orphanAppEnv(t)
		_, cfg, runner := orphanStandardFixture(t)
		loaderCalls := orphanConfigLoaderCounter(e, cfg, nil)
		e.deps.OrphanRunner = runner
		code, out, _ := e.run("--json", "--dry-run", "remove", "--orphans", "extra")
		if code != 2 {
			t.Fatalf("exit=%d want 2", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeUsageInvalidArgument {
			t.Fatalf("code=%s", got)
		}
		orphanDetailsEqual(t, envelopeErrorDetails(t, env), map[string]any{
			"command":        "remove",
			"option":         "--orphans",
			"argument_index": float64(5),
		})
		if *loaderCalls != 1 || runner.callCount() != 0 {
			t.Fatalf("loader=%d runner=%d", *loaderCalls, runner.callCount())
		}
	})

	t.Run("operand after terminator uses 1-based argv index", func(t *testing.T) {
		e := orphanAppEnv(t)
		_, cfg, runner := orphanStandardFixture(t)
		orphanConfigLoaderCounter(e, cfg, nil)
		e.deps.OrphanRunner = runner
		code, out, _ := e.run("--json", "--dry-run", "remove", "--orphans", "--", "extra")
		if code != 2 {
			t.Fatalf("exit=%d want 2", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeUsageInvalidArgument {
			t.Fatalf("code=%s", got)
		}
		orphanDetailsEqual(t, envelopeErrorDetails(t, env), map[string]any{
			"command":        "remove",
			"option":         "--orphans",
			"argument_index": float64(6),
		})
		if runner.callCount() != 0 {
			t.Fatalf("runner called")
		}
	})
}

func TestOrphansRootConfigAndLoaderMappings(t *testing.T) {
	cases := []struct {
		name       string
		cfgFunc    func(t *testing.T, db string) (*pacmanconf.Config, error)
		wantExit   int
		wantCode   string
		wantReason string
		wantRaw    string
	}{
		{
			name: "loader error config.unreadable",
			cfgFunc: func(t *testing.T, db string) (*pacmanconf.Config, error) {
				return nil, errors.New("TOP_SECRET_CONFIG_ERROR")
			},
			wantExit:   3,
			wantCode:   errs.CodeConfigUnreadable,
			wantReason: "pacman_config_unreadable",
			wantRaw:    "TOP_SECRET_CONFIG_ERROR",
		},
		{
			name: "nil config config.unreadable",
			cfgFunc: func(t *testing.T, db string) (*pacmanconf.Config, error) {
				return nil, nil
			},
			wantExit:   3,
			wantCode:   errs.CodeConfigUnreadable,
			wantReason: "pacman_config_unreadable",
		},
		{
			name: "host RootDir alternate policy.root_override_denied",
			cfgFunc: func(t *testing.T, db string) (*pacmanconf.Config, error) {
				cfg := orphanConfigFixture(t, db, []string{"core"})
				cfg.Options.RootDir = "/alternate"
				return cfg, nil
			},
			wantExit:   5,
			wantCode:   errs.CodePolicyRootOverrideDenied,
			wantReason: "alternate_root_unsupported",
		},
		{
			name: "relative DBPath config.syntax",
			cfgFunc: func(t *testing.T, db string) (*pacmanconf.Config, error) {
				cfg := orphanConfigFixture(t, db, []string{"core"})
				cfg.Options.DBPath = "relative/db"
				return cfg, nil
			},
			wantExit:   3,
			wantCode:   errs.CodeConfigSyntax,
			wantReason: "pacman_config_syntax",
		},
		{
			name: "missing Architecture config.syntax",
			cfgFunc: func(t *testing.T, db string) (*pacmanconf.Config, error) {
				cfg := orphanConfigFixture(t, db, []string{"core"})
				cfg.Options.Architecture = nil
				return cfg, nil
			},
			wantExit:   3,
			wantCode:   errs.CodeConfigSyntax,
			wantReason: "pacman_config_syntax",
		},
		{
			name: "invalid HoldPkg config.syntax",
			cfgFunc: func(t *testing.T, db string) (*pacmanconf.Config, error) {
				return orphanConfigFixture(t, db, []string{"core"}, "["), nil
			},
			wantExit:   3,
			wantCode:   errs.CodeConfigSyntax,
			wantReason: "invalid_holdpkg_pattern",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := orphanAppEnv(t)
			db := orphanDBFixture(t, "core")
			cfg, err := tc.cfgFunc(t, db)
			loaderCalls := new(int)
			e.deps.LoadOrphanConfig = func() (*pacmanconf.Config, error) {
				*loaderCalls++
				return cfg, err
			}
			runner := newOrphanAppRunner()
			e.deps.OrphanRunner = runner
			code, out, errOut := e.run("--json", "--dry-run", "remove", "--orphans")
			if code != tc.wantExit {
				t.Fatalf("exit=%d want %d out=%q err=%q", code, tc.wantExit, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if got := envelopeErrorCode(t, env); got != tc.wantCode {
				t.Fatalf("code=%s want %s details=%v", got, tc.wantCode, envelopeErrorDetails(t, env))
			}
			details := envelopeErrorDetails(t, env)
			if details["operation"] != "remove" || details["reason"] != tc.wantReason {
				t.Fatalf("details=%v reason want %s", details, tc.wantReason)
			}
			if tc.wantCode == errs.CodePolicyRootOverrideDenied {
				orphanDetailsEqual(t, details, map[string]any{"operation": "remove", "reason": "alternate_root_unsupported"})
			}
			if *loaderCalls != 1 {
				t.Fatalf("loader calls=%d want 1", *loaderCalls)
			}
			if runner.callCount() != 0 {
				t.Fatalf("runner calls=%d want 0", runner.callCount())
			}
			if tc.wantRaw != "" && (strings.Contains(out, tc.wantRaw) || strings.Contains(errOut, tc.wantRaw)) {
				t.Fatalf("raw loader error leaked: out=%q err=%q", out, errOut)
			}
		})
	}
}

func TestOrphansKeepValidationCapsAndNotFound(t *testing.T) {
	t.Run("malformed keep value index after valid duplicate", func(t *testing.T) {
		e := orphanAppEnv(t)
		_, cfg, runner := orphanStandardFixture(t)
		loaderCalls := orphanConfigLoaderCounter(e, cfg, nil)
		e.deps.OrphanRunner = runner
		code, out, _ := e.run("--json", "--dry-run", "remove", "--orphans", "--keep", "dup", "--keep=-x", "--keep", "dup")
		if code != 2 {
			t.Fatalf("exit=%d want 2", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeUsageInvalidTarget {
			t.Fatalf("code=%s details=%v", got, envelopeErrorDetails(t, env))
		}
		orphanDetailsEqual(t, envelopeErrorDetails(t, env), map[string]any{
			"option":      "--keep",
			"value_index": float64(2),
		})
		if *loaderCalls != 1 || runner.callCount() != 0 {
			t.Fatalf("loader=%d runner=%d", *loaderCalls, runner.callCount())
		}
	})

	t.Run("parser rejects empty keep", func(t *testing.T) {
		e := orphanAppEnv(t)
		_, cfg, runner := orphanStandardFixture(t)
		loaderCalls := orphanConfigLoaderCounter(e, cfg, nil)
		e.deps.OrphanRunner = runner
		code, out, _ := e.run("--json", "--dry-run", "remove", "--orphans", "--keep=")
		if code != 2 {
			t.Fatalf("exit=%d want 2", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeUsageInvalidArgument {
			t.Fatalf("code=%s", got)
		}
		if *loaderCalls != 0 || runner.callCount() != 0 {
			t.Fatalf("loader=%d runner=%d", *loaderCalls, runner.callCount())
		}
	})

	t.Run("raw occurrence cap 1024 accepted and duplicates deduped", func(t *testing.T) {
		e := orphanAppEnv(t)
		_, cfg, runner := orphanStandardFixture(t)
		orphanConfigLoaderCounter(e, cfg, nil)
		e.deps.OrphanRunner = runner
		argv := []string{"--json", "--dry-run", "remove", "--orphans"}
		for i := 0; i < 1024; i++ {
			argv = append(argv, "--keep", "lib")
		}
		code, out, errOut := e.run(argv...)
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		data := env["data"].(map[string]any)
		orphans := data["orphans"].(map[string]any)
		keep := orphans["keep"].([]any)
		if len(keep) != 1 || keep[0] != "lib" {
			t.Fatalf("keep=%v", keep)
		}
		if orphans["no_op"] != true {
			t.Fatalf("orphans=%v", orphans)
		}
		assertOrphanQueries(t, runner, 1)
	})

	t.Run("1025 raw occurrences rejected at step9", func(t *testing.T) {
		e := orphanAppEnv(t)
		_, cfg, runner := orphanStandardFixture(t)
		loaderCalls := orphanConfigLoaderCounter(e, cfg, nil)
		e.deps.OrphanRunner = runner
		argv := []string{"--json", "--dry-run", "remove", "--orphans"}
		for i := 0; i < 1025; i++ {
			argv = append(argv, "--keep", "dup")
		}
		code, out, _ := e.run(argv...)
		if code != 2 {
			t.Fatalf("exit=%d want 2", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeUsageInvalidArgument {
			t.Fatalf("code=%s", got)
		}
		orphanDetailsEqual(t, envelopeErrorDetails(t, env), map[string]any{
			"option": "--keep",
			"reason": "too_many_values",
		})
		if *loaderCalls != 1 || runner.callCount() != 0 {
			t.Fatalf("loader=%d runner=%d", *loaderCalls, runner.callCount())
		}
	})

	t.Run("257 distinct keep names rejected", func(t *testing.T) {
		e := orphanAppEnv(t)
		_, cfg, runner := orphanStandardFixture(t)
		orphanConfigLoaderCounter(e, cfg, nil)
		e.deps.OrphanRunner = runner
		argv := []string{"--json", "--dry-run", "remove", "--orphans"}
		for i := 0; i < 257; i++ {
			argv = append(argv, fmt.Sprintf("--keep=p%03d", i))
		}
		code, out, _ := e.run(argv...)
		if code != 2 {
			t.Fatalf("exit=%d want 2", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeUsageInvalidArgument {
			t.Fatalf("code=%s details=%v", got, envelopeErrorDetails(t, env))
		}
		orphanDetailsEqual(t, envelopeErrorDetails(t, env), map[string]any{
			"option": "--keep",
			"reason": "too_many_values",
		})
		if runner.callCount() != 0 {
			t.Fatalf("runner calls=%d want 0", runner.callCount())
		}
	})

	t.Run("raw keep byte cap rejected before dedup", func(t *testing.T) {
		e := orphanAppEnv(t)
		_, cfg, runner := orphanStandardFixture(t)
		orphanConfigLoaderCounter(e, cfg, nil)
		e.deps.OrphanRunner = runner
		value := strings.Repeat("b", 255)
		argv := []string{"--json", "--dry-run", "remove", "--orphans"}
		for i := 0; i < 258; i++ {
			argv = append(argv, "--keep="+value)
		}
		code, out, _ := e.run(argv...)
		if code != 2 {
			t.Fatalf("exit=%d want 2", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeUsageInvalidArgument {
			t.Fatalf("code=%s", got)
		}
		orphanDetailsEqual(t, envelopeErrorDetails(t, env), map[string]any{
			"option": "--keep",
			"reason": "value_bytes_exceeded",
		})
		if runner.callCount() != 0 {
			t.Fatalf("runner calls=%d want 0", runner.callCount())
		}
	})

	t.Run("missing keep names sorted details package.not_found", func(t *testing.T) {
		e := orphanAppEnv(t)
		_, cfg, runner := orphanStandardFixture(t)
		orphanConfigLoaderCounter(e, cfg, nil)
		e.deps.OrphanRunner = runner
		code, out, _ := e.run("--json", "--dry-run", "remove", "--orphans", "--keep", "zeta", "--keep", "alpha", "--keep", "zeta")
		if code != 4 {
			t.Fatalf("exit=%d want 4 out=%q", code, out)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodePackageNotFound {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		targets, ok := details["targets"].([]any)
		if !ok || len(details) != 2 || details["operation"] != "remove" || len(targets) != 2 ||
			targets[0] != "alpha" || targets[1] != "zeta" {
			t.Fatalf("details=%v", details)
		}
		assertOrphanQueries(t, runner, 1)
		if e.elev.callCount() != 0 {
			t.Fatalf("elevation called")
		}
	})

	t.Run("config failure precedes missing keep lookup", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		cfg.Options.RootDir = "/alternate"
		loaderCalls := orphanConfigLoaderCounter(e, cfg, nil)
		runner := newOrphanAppRunner()
		e.deps.OrphanRunner = runner
		code, out, _ := e.run("--json", "--dry-run", "remove", "--orphans", "--keep", "missing")
		if code != 5 {
			t.Fatalf("exit=%d want 5", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodePolicyRootOverrideDenied {
			t.Fatalf("code=%s", got)
		}
		if *loaderCalls != 1 || runner.callCount() != 0 {
			t.Fatalf("loader=%d runner=%d", *loaderCalls, runner.callCount())
		}
	})
}

func TestOrphansAcquisitionAndSelectionFailureMappings(t *testing.T) {
	t.Run("Qii failure stops before second query", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiResult: pacmanResultFailure(1, "RAW_SECRET_STDERR"),
			SlqStdout: orphanSlqFixture("app", "lib"),
		})
		installOrphanFixture(e, cfg, runner)
		code, out, errOut := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 3 {
			t.Fatalf("exit=%d want 3", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeSourceUnavailable {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		if details["operation"] != "remove" || details["reason"] != "local_db_unavailable" {
			t.Fatalf("details=%v", details)
		}
		if runner.callCount() != 1 {
			t.Fatalf("runner calls=%d want 1", runner.callCount())
		}
		if strings.Contains(out, "RAW_SECRET_STDERR") || strings.Contains(errOut, "RAW_SECRET_STDERR") {
			t.Fatalf("raw stderr leaked: out=%q err=%q", out, errOut)
		}
	})

	t.Run("Slq stderr on exit0 fails closed sync_db_unavailable", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: orphanStandardQii(),
			SlqResult: pacman.Result{Stderr: "RAW_STDERR_SECRET"},
		})
		installOrphanFixture(e, cfg, runner)
		code, out, errOut := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 3 {
			t.Fatalf("exit=%d want 3 out=%q", code, out)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeSourceUnavailable {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		if details["reason"] != "sync_db_unavailable" {
			t.Fatalf("details=%v", details)
		}
		if runner.callCount() != 2 {
			t.Fatalf("runner calls=%d want 2", runner.callCount())
		}
		if strings.Contains(out, "RAW_STDERR_SECRET") || strings.Contains(errOut, "RAW_STDERR_SECRET") {
			t.Fatalf("raw stderr leaked")
		}
	})

	t.Run("missing runner binary maps environment.missing_tool", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner()
		runner.fn = func(ctx context.Context, callIndex int, name string, args ...string) (pacman.Result, error) {
			return pacman.Result{}, exec.ErrNotFound
		}
		installOrphanFixture(e, cfg, runner)
		code, out, _ := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 3 {
			t.Fatalf("exit=%d want 3", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeEnvironmentMissingTool {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		if details["reason"] != "pacman_unavailable" {
			t.Fatalf("details=%v", details)
		}
	})

	t.Run("malformed Qii maps policy.refused installed_metadata_invalid", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: "Name : broken\nVersion : 1.0-1\n",
			SlqStdout: orphanSlqFixture("broken"),
		})
		installOrphanFixture(e, cfg, runner)
		code, out, _ := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 5 {
			t.Fatalf("exit=%d want 5", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodePolicyRefused {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		if details["operation"] != "remove" || details["reason"] != "installed_metadata_invalid" {
			t.Fatalf("details=%v", details)
		}
		if runner.callCount() != 1 {
			t.Fatalf("runner calls=%d want 1", runner.callCount())
		}
	})

	t.Run("preflight missing sync db fails before queries", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core", "extra"})
		runner := newOrphanAppRunner()
		installOrphanFixture(e, cfg, runner)
		code, out, _ := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 3 {
			t.Fatalf("exit=%d want 3", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeSourceUnavailable {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		if details["reason"] != "sync_repository_missing" {
			t.Fatalf("details=%v", details)
		}
		if runner.callCount() != 0 {
			t.Fatalf("runner calls=%d", runner.callCount())
		}
	})

	t.Run("zero configured repos fail closed sync_repository_missing", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t)
		cfg := orphanConfigFixture(t, db, nil)
		runner := newOrphanAppRunner()
		installOrphanFixture(e, cfg, runner)
		code, out, _ := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 3 {
			t.Fatalf("exit=%d want 3", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeSourceUnavailable {
			t.Fatalf("code=%s", got)
		}
		if reason := envelopeErrorDetails(t, env)["reason"]; reason != "sync_repository_missing" {
			t.Fatalf("reason=%v", reason)
		}
		if runner.callCount() != 0 {
			t.Fatalf("runner calls=%d", runner.callCount())
		}
	})

	t.Run("empty Slq output fails closed sync_db_unavailable even include-foreign", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: orphanStandardQii(),
			SlqStdout: "",
		})
		installOrphanFixture(e, cfg, runner)
		code, out, _ := e.run("--json", "--dry-run", "remove", "--orphans", "--include-foreign")
		if code != 3 {
			t.Fatalf("exit=%d want 3", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeSourceUnavailable {
			t.Fatalf("code=%s", got)
		}
		if reason := envelopeErrorDetails(t, env)["reason"]; reason != "sync_db_unavailable" {
			t.Fatalf("reason=%v", reason)
		}
	})

	t.Run("unknown install reason fails policy.refused", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		qii := orphanQiiFixture(
			orphanQiiBlock("weird", "1.0-1", "x86_64", "Unknown", "None", "None", "None", "None"),
			orphanQiiBlock("orphan", "1.0-1", "x86_64", orphanDependencyReason(), "None", "None", "None", "None"),
		)
		runner := newOrphanAppRunner(orphanSnapshotFixture{QiiStdout: qii, SlqStdout: orphanSlqFixture("weird", "orphan")})
		installOrphanFixture(e, cfg, runner)
		code, out, _ := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 5 {
			t.Fatalf("exit=%d want 5", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodePolicyRefused {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		if details["operation"] != "remove" || details["reason"] != "installed_reason_unknown" {
			t.Fatalf("details=%v", details)
		}
	})

	t.Run("self dependency fails installed_metadata_invalid", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		qii := orphanQiiFixture(
			orphanQiiBlock("selfpkg", "1.0-1", "x86_64", orphanDependencyReason(), "selfpkg", "None", "None", "None"),
		)
		runner := newOrphanAppRunner(orphanSnapshotFixture{QiiStdout: qii, SlqStdout: orphanSlqFixture("selfpkg")})
		installOrphanFixture(e, cfg, runner)
		code, out, _ := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 5 {
			t.Fatalf("exit=%d want 5", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodePolicyRefused {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		if details["operation"] != "remove" || details["reason"] != "installed_metadata_invalid" {
			t.Fatalf("details=%v", details)
		}
	})

	t.Run("257 candidates hit target limit before success", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		var blocks []string
		names := make([]string, 0, 257)
		for i := 0; i < 257; i++ {
			name := fmt.Sprintf("p%03d", i)
			names = append(names, name)
			blocks = append(blocks, orphanQiiBlock(name, "1.0-1", "x86_64", orphanDependencyReason(), "None", "None", "None", "None"))
		}
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: orphanQiiFixture(blocks...),
			SlqStdout: orphanSlqFixture(names...),
		})
		installOrphanFixture(e, cfg, runner)
		code, out, _ := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 5 {
			t.Fatalf("exit=%d want 5", code)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodePolicyRefused {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		if details["operation"] != "remove" || details["reason"] != "target_limit_exceeded" {
			t.Fatalf("details=%v", details)
		}
		if e.elev.callCount() != 0 {
			t.Fatalf("elevation called")
		}
	})
}

func TestOrphansDirectHelperDefense(t *testing.T) {
	names := make([]string, 0, 258)
	for i := 0; i < 258; i++ {
		prefix := fmt.Sprintf("p%03d", i)
		names = append(names, prefix+strings.Repeat("a", 255-len(prefix)))
	}
	if _, err := elevation.NewRequest(elevation.ActionRemove, names...); err == nil {
		t.Fatal("elevation accepted over-limit orphan names")
	} else if fail := mapError(err); fail == nil || fail.err.Code != errs.CodeHelperRejected || fail.exit != 5 {
		t.Fatalf("mapped helper defense failure = %#v", fail)
	} else if len(fail.err.Details) != 0 {
		t.Fatalf("helper defense details leaked raw names: %v", fail.err.Details)
	}
}

func pacmanResultFailure(exit int, stderr string) pacman.Result {
	return pacman.Result{ExitCode: exit, Stderr: stderr}
}

var _ = filepath.Join
