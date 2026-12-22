package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pscku/internal/errs"
	"pscku/internal/orphanacq"
	"pscku/internal/pacman"
	"pscku/internal/pacmanconf"
	"pscku/internal/plannerbridge"
)

func TestOrphanConfirmationNilStderrFailsClosedWithoutPanic(t *testing.T) {
	e := orphanAppEnv(t)
	db := orphanDBFixture(t, "core")
	orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
	cfg := orphanConfigFixture(t, db, []string{"core"})
	runner := newOrphanAppRunner(orphanSnapshotFixture{
		QiiStdout: orphanStandardQii(),
		SlqStdout: orphanSlqFixture("app", "lib"),
	})
	installOrphanFixture(e, cfg, runner)
	stdin := newOrphanTrackingReader("y\n")
	e.deps.Stdin = stdin
	e.deps.Stderr = nil
	sink := &orphanLogSink{}
	sink.install(e)
	before := snapshotTree(t, e.root)

	code, out, _ := e.run("--json", "remove", "--orphans")
	if code != 5 {
		t.Fatalf("exit=%d want 5 out=%q", code, out)
	}
	env := decodeEnvelope(t, out)
	independentRequireFailure(t, code, env, 5, "consent.required")
	if runner.callCount() != 2 {
		t.Fatalf("runner calls=%d want 2", runner.callCount())
	}
	if stdin.readCount() != 0 {
		t.Fatalf("nil stderr confirmation read stdin %d times", stdin.readCount())
	}
	if e.elev.callCount() != 0 || sink.factoryCount() != 0 {
		t.Fatalf("nil stderr confirmation side effects elevation=%d logger=%d", e.elev.callCount(), sink.factoryCount())
	}
	if _, err := os.Lstat(logsTestPaths(t, e).LogsDir); !os.IsNotExist(err) {
		t.Fatalf("nil stderr confirmation created logs dir: %v", err)
	}
	assertTreeUnchanged(t, "nil stderr confirmation", before, snapshotTree(t, e.root))
}

func TestOrphanPromptWriterNilSafe(t *testing.T) {
	cases := []struct {
		name string
		w    *orphanPromptWriter
	}{
		{name: "nil underlying writer", w: newOrphanPromptWriter(nil)},
		{name: "zero struct", w: &orphanPromptWriter{written: make(chan struct{})}},
		{name: "nil receiver", w: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n, err := tc.w.Write([]byte("prompt"))
			if n != 0 || err == nil {
				t.Fatalf("Write() = (%d, %v), want (0, non-nil error)", n, err)
			}
		})
	}
}

func TestOrphanRemoveCancellationAfterPlanBoundaries(t *testing.T) {
	t.Run("cancel at end of first plan prevents dry-run success", func(t *testing.T) {
		e := orphanAppEnv(t)
		_, cfg, _ := independentFreshStandardFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		runner := newOrphanAppRunner()
		runner.fn = func(runCtx context.Context, callIndex int, name string, args ...string) (pacman.Result, error) {
			switch callIndex {
			case 0:
				return pacman.Result{Stdout: orphanStandardQii()}, nil
			case 1:
				cancel()
				return pacman.Result{Stdout: orphanSlqFixture("app", "lib")}, nil
			default:
				return pacman.Result{ExitCode: 1}, errors.New("unexpected post-cancel query")
			}
		}
		installOrphanFixture(e, cfg, runner)
		stdin := newOrphanTrackingReader("")
		e.deps.Stdin = stdin
		sink := &orphanLogSink{}
		sink.install(e)
		before := snapshotTree(t, e.root)

		app := New(e.deps)
		code := app.Run(ctx, []string{"--json", "--dry-run", "remove", "--orphans"})
		out := e.stdout.String()
		env := decodeEnvelope(t, out)
		independentRequireFailure(t, code, env, 5, errs.CodeCancelled)
		if runner.callCount() != 2 {
			t.Fatalf("runner calls=%d want 2", runner.callCount())
		}
		if stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("dry-run first-plan cancel side effects stdin=%d elevation=%d logger=%d",
				stdin.readCount(), e.elev.callCount(), sink.factoryCount())
		}
		if _, err := os.Lstat(logsTestPaths(t, e).LogsDir); !os.IsNotExist(err) {
			t.Fatalf("dry-run first-plan cancel created logs dir: %v", err)
		}
		assertTreeUnchanged(t, "first plan cancellation dry-run", before, snapshotTree(t, e.root))
	})

	t.Run("cancel at end of first plan prevents real mutation", func(t *testing.T) {
		e := orphanAppEnv(t)
		_, cfg, _ := independentFreshStandardFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		runner := newOrphanAppRunner()
		runner.fn = func(runCtx context.Context, callIndex int, name string, args ...string) (pacman.Result, error) {
			switch callIndex {
			case 0:
				return pacman.Result{Stdout: orphanStandardQii()}, nil
			case 1:
				cancel()
				return pacman.Result{Stdout: orphanSlqFixture("app", "lib")}, nil
			default:
				return pacman.Result{ExitCode: 1}, errors.New("unexpected post-cancel query")
			}
		}
		installOrphanFixture(e, cfg, runner)
		stdin := newOrphanTrackingReader("y\n")
		e.deps.Stdin = stdin
		sink := &orphanLogSink{}
		sink.install(e)
		before := snapshotTree(t, e.root)

		app := New(e.deps)
		code := app.Run(ctx, []string{"--json", "--yes", "remove", "--orphans"})
		out := e.stdout.String()
		errOut := e.stderr.String()
		env := decodeEnvelope(t, out)
		independentRequireFailure(t, code, env, 5, errs.CodeCancelled)
		if strings.Contains(out+errOut, "Apply remove plan") {
			t.Fatalf("first-plan cancellation reached confirmation: out=%q err=%q", out, errOut)
		}
		if runner.callCount() != 2 {
			t.Fatalf("runner calls=%d want 2", runner.callCount())
		}
		if stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("real first-plan cancel side effects stdin=%d elevation=%d logger=%d",
				stdin.readCount(), e.elev.callCount(), sink.factoryCount())
		}
		if _, err := os.Lstat(logsTestPaths(t, e).LogsDir); !os.IsNotExist(err) {
			t.Fatalf("real first-plan cancel created logs dir: %v", err)
		}
		assertTreeUnchanged(t, "first plan cancellation real", before, snapshotTree(t, e.root))
	})

	t.Run("cancel at end of second plan prevents elevation and logs", func(t *testing.T) {
		e := orphanAppEnv(t)
		_, cfg, _ := independentFreshStandardFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		runner := newOrphanAppRunner()
		runner.fn = func(runCtx context.Context, callIndex int, name string, args ...string) (pacman.Result, error) {
			switch callIndex {
			case 0, 2:
				return pacman.Result{Stdout: orphanStandardQii()}, nil
			case 1:
				return pacman.Result{Stdout: orphanSlqFixture("app", "lib")}, nil
			case 3:
				cancel()
				return pacman.Result{Stdout: orphanSlqFixture("app", "lib")}, nil
			default:
				return pacman.Result{ExitCode: 1}, errors.New("unexpected post-cancel query")
			}
		}
		installOrphanFixture(e, cfg, runner)
		stdin := newOrphanTrackingReader("y\n")
		e.deps.Stdin = stdin
		sink := &orphanLogSink{}
		sink.install(e)
		before := snapshotTree(t, e.root)

		app := New(e.deps)
		code := app.Run(ctx, []string{"--json", "--yes", "remove", "--orphans"})
		out := e.stdout.String()
		env := decodeEnvelope(t, out)
		independentRequireFailure(t, code, env, 5, errs.CodeCancelled)
		if runner.callCount() != 4 {
			t.Fatalf("runner calls=%d want 4 (two snapshots)", runner.callCount())
		}
		if stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("second-plan cancel side effects stdin=%d elevation=%d logger=%d",
				stdin.readCount(), e.elev.callCount(), sink.factoryCount())
		}
		if _, err := os.Lstat(logsTestPaths(t, e).LogsDir); !os.IsNotExist(err) {
			t.Fatalf("second-plan cancel created logs dir: %v", err)
		}
		assertTreeUnchanged(t, "second plan cancellation", before, snapshotTree(t, e.root))
	})
}

func TestOfflineRefusedPreservesConfigWarnings(t *testing.T) {
	e := orphanAppEnv(t)
	e.env["XDG_CONFIG_HOME"] = "relative-config"
	e.env["HOME"] = "relative-home"
	e.env["PSCKU_OFFLINE"] = "true"
	db := orphanDBFixture(t, "core")
	orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
	cfg := orphanConfigFixture(t, db, []string{"core"})
	runner := newOrphanAppRunner(orphanSnapshotFixture{
		QiiStdout: orphanStandardQii(),
		SlqStdout: orphanSlqFixture("app", "lib"),
	})
	installOrphanFixture(e, cfg, runner)
	stdin := newOrphanTrackingReader("y\n")
	e.deps.Stdin = stdin
	sink := &orphanLogSink{}
	sink.install(e)
	before := snapshotTree(t, e.root)

	code, out, errOut := e.run("--json", "remove", "--orphans")
	if code != 3 {
		t.Fatalf("exit=%d want 3 out=%q err=%q", code, out, errOut)
	}
	env := decodeEnvelope(t, out)
	independentRequireFailure(t, code, env, 3, errs.CodeOfflineRefused)
	warnings := orphanWarningEntries(t, env)
	if len(warnings) != 1 {
		t.Fatalf("warnings=%v want 1 config warning", warnings)
	}
	if warnings[0]["code"] != "config.user_layer_skipped" {
		t.Fatalf("warning code=%v want config.user_layer_skipped", warnings[0]["code"])
	}
	if msg, _ := warnings[0]["message"].(string); msg == "" {
		t.Fatalf("warning message empty: %v", warnings[0])
	}
	if runner.callCount() != 0 || stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
		t.Fatalf("offline refusal side effects runner=%d stdin=%d elevation=%d logger=%d",
			runner.callCount(), stdin.readCount(), e.elev.callCount(), sink.factoryCount())
	}
	if _, err := os.Lstat(logsTestPaths(t, e).LogsDir); !os.IsNotExist(err) {
		t.Fatalf("offline refusal created logs dir: %v", err)
	}
	assertTreeUnchanged(t, "offline refusal warnings", before, snapshotTree(t, e.root))
}

func TestRealLoadStrictOrphanConfigSyntaxFieldEnvelopes(t *testing.T) {
	cases := []struct {
		name       string
		content    string
		wantReason string
		wantField  string
		secret     string
	}{
		{
			name:       "db_path",
			content:    "[options]\nArchitecture = x86_64\nDBPath = relative/IND_STRICT_DB_SECRET\n",
			wantReason: "pacman_config_syntax",
			wantField:  "db_path",
			secret:     "IND_STRICT_DB_SECRET",
		},
		{
			name:       "architecture",
			content:    "[options]\nDBPath = /var/lib/pacman\n",
			wantReason: "pacman_config_syntax",
			wantField:  "architecture",
		},
		{
			name:       "HoldPkg",
			content:    "[options]\nArchitecture = x86_64\nDBPath = /var/lib/pacman\nHoldPkg = [IND_STRICT_HOLD_SECRET\n",
			wantReason: "invalid_holdpkg_pattern",
			wantField:  "HoldPkg",
			secret:     "IND_STRICT_HOLD_SECRET",
		},
		{
			name:       "repositories",
			content:    "[options]\nArchitecture = x86_64\nDBPath = /var/lib/pacman\n[IND_STRICT_REPO_SECRET]\n[IND_STRICT_REPO_SECRET]\n",
			wantReason: "pacman_config_syntax",
			wantField:  "repositories",
			secret:     "IND_STRICT_REPO_SECRET",
		},
		{
			name:       "config",
			content:    "[options]\nArchitecture = x86_64\nDBPath = /var/lib/pacman\n[IND_STRICT_SECTION_SECRET\n",
			wantReason: "pacman_config_syntax",
			wantField:  "config",
			secret:     "IND_STRICT_SECTION_SECRET",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := orphanAppEnv(t)
			path := filepath.Join(t.TempDir(), "pacman.conf")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatalf("write pacman.conf: %v", err)
			}
			e.deps.LoadOrphanConfig = func() (*pacmanconf.Config, error) {
				return pacmanconf.LoadStrict(path)
			}
			runner := newOrphanAppRunner(orphanSnapshotFixture{
				QiiStdout: orphanStandardQii(),
				SlqStdout: orphanSlqFixture("app", "lib"),
			})
			e.deps.OrphanRunner = runner
			stdin := newOrphanTrackingReader("y\n")
			e.deps.Stdin = stdin
			sink := &orphanLogSink{}
			sink.install(e)
			before := snapshotTree(t, e.root)

			code, out, errOut := e.run("--json", "--dry-run", "remove", "--orphans")
			if code != 3 {
				t.Fatalf("exit=%d want 3 out=%q err=%q", code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			independentRequireFailure(t, code, env, 3, errs.CodeConfigSyntax)
			independentRequireDetails(t, env, map[string]any{
				"operation": "remove",
				"reason":    tc.wantReason,
				"field":     tc.wantField,
			})
			if tc.secret != "" && strings.Contains(out+errOut, tc.secret) {
				t.Fatalf("config syntax envelope leaked secret %q: out=%q err=%q", tc.secret, out, errOut)
			}
			if runner.callCount() != 0 || stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
				t.Fatalf("config syntax side effects runner=%d stdin=%d elevation=%d logger=%d",
					runner.callCount(), stdin.readCount(), e.elev.callCount(), sink.factoryCount())
			}
			assertTreeUnchanged(t, "config syntax "+tc.name, before, snapshotTree(t, e.root))
		})
	}
}

func TestOrphanConfigSyntaxFieldValidationAndNonConfigStability(t *testing.T) {
	t.Run("mapOrphanAcqError bounded field", func(t *testing.T) {
		cases := []struct {
			name      string
			field     string
			wantField string
			wantSet   bool
		}{
			{name: "valid", field: "db_path", wantField: "db_path", wantSet: true},
			{name: "max length", field: strings.Repeat("a", 64), wantField: strings.Repeat("a", 64), wantSet: true},
			{name: "empty", field: "", wantSet: false},
			{name: "invalid alphabet", field: "db/path/SECRET", wantSet: false},
			{name: "too long", field: strings.Repeat("a", 65), wantSet: false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fail := mapOrphanAcqError(&orphanacq.Error{
					Code:   errs.CodeConfigSyntax,
					Reason: "pacman_config_syntax",
					Field:  tc.field,
					Details: map[string]any{
						"operation": "remove",
						"reason":    "pacman_config_syntax",
					},
				})
				if fail == nil || fail.err.Code != errs.CodeConfigSyntax || fail.exit != 3 {
					t.Fatalf("mapped failure=%+v want config.syntax exit 3", fail)
				}
				got := fail.err.Details["field"]
				if tc.wantSet {
					if got != tc.wantField {
						t.Fatalf("field=%v want %q", got, tc.wantField)
					}
				} else if _, ok := fail.err.Details["field"]; ok {
					t.Fatalf("invalid field unexpectedly included: %v", fail.err.Details)
				}
				if strings.Contains(fail.err.Message+" "+fail.err.Hint, "SECRET") {
					t.Fatalf("mapped failure leaked secret: %+v", fail.err)
				}
			})
		}
	})

	t.Run("non-config acquisition errors unchanged", func(t *testing.T) {
		fail := mapOrphanAcqError(&orphanacq.Error{
			Code:    errs.CodeSourceUnavailable,
			Reason:  "local_db_unavailable",
			Field:   "db_path",
			Details: map[string]any{"operation": "remove", "reason": "local_db_unavailable"},
		})
		if fail == nil || fail.err.Code != errs.CodeSourceUnavailable || fail.exit != errs.ExitForCode(errs.CodeSourceUnavailable) {
			t.Fatalf("mapped failure=%+v", fail)
		}
		independentRequireDetailsMap(t, fail.err.Details, map[string]any{
			"operation": "remove",
			"reason":    "local_db_unavailable",
		})
	})

	t.Run("mapOrphanTypedFailure config.syntax field", func(t *testing.T) {
		valid := mapOrphanTypedFailure(&plannerbridge.TypedError{
			Diagnostic: plannerbridge.Diagnostic{
				Code: "config.syntax",
				Details: map[string]any{
					"operation": "remove",
					"reason":    "pacman_config_syntax",
					"field":     "architecture",
				},
			},
			Hint: plannerbridge.ErrorHint{CLICode: errs.CodeConfigSyntax, ExitCode: 3},
		})
		if valid == nil || valid.err.Code != errs.CodeConfigSyntax || valid.exit != 3 {
			t.Fatalf("typed config failure=%+v", valid)
		}
		independentRequireDetailsMap(t, valid.err.Details, map[string]any{
			"operation": "remove",
			"reason":    "pacman_config_syntax",
			"field":     "architecture",
		})

		invalid := mapOrphanTypedFailure(&plannerbridge.TypedError{
			Diagnostic: plannerbridge.Diagnostic{
				Code: "config.syntax",
				Details: map[string]any{
					"operation": "remove",
					"reason":    "pacman_config_syntax",
					"field":     "raw/SECRET field",
				},
			},
			Hint: plannerbridge.ErrorHint{CLICode: errs.CodeConfigSyntax, ExitCode: 3},
		})
		if invalid == nil {
			t.Fatal("invalid-field typed config error did not map")
		}
		independentRequireDetailsMap(t, invalid.err.Details, map[string]any{
			"operation": "remove",
			"reason":    "pacman_config_syntax",
		})

		nonConfig := mapOrphanTypedFailure(&plannerbridge.TypedError{
			Diagnostic: plannerbridge.Diagnostic{
				Code: "policy.refused",
				Details: map[string]any{
					"operation": "remove",
					"reason":    "installed_metadata_invalid",
					"field":     "db_path",
				},
			},
			Hint: plannerbridge.ErrorHint{CLICode: errs.CodePolicyRefused, ExitCode: 5},
		})
		if nonConfig == nil || nonConfig.err.Code != errs.CodePolicyRefused || nonConfig.exit != 5 {
			t.Fatalf("typed non-config failure=%+v", nonConfig)
		}
		independentRequireDetailsMap(t, nonConfig.err.Details, map[string]any{
			"operation": "remove",
			"reason":    "installed_metadata_invalid",
		})
	})
}

func independentRequireDetailsMap(t *testing.T, got, want map[string]any) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("details=%#v want exact %#v", got, want)
	}
	for k, wv := range want {
		if gv, ok := got[k]; !ok || gv != wv {
			t.Fatalf("details[%q]=%#v want %#v (all=%#v)", k, gv, wv, got)
		}
	}
}
