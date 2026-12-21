package app

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"pscku/internal/elevation"
	"pscku/internal/errs"
	"pscku/internal/pacman"
	"pscku/internal/pacmanconf"
)

func TestOrphansInProcessRealSuccessJourney(t *testing.T) {
	for _, yes := range []bool{false, true} {
		name := "interactive confirmation"
		if yes {
			name = "--yes skips only pscku prompt"
		}
		t.Run(name, func(t *testing.T) {
			e := orphanAppEnv(t)
			e.deps.AppVersion = "0.5.0-test"
			e.deps.InvocationID = "0123456789abcdef0123456789abcdef"
			db := orphanDBFixture(t, "core")
			orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
			cfg := orphanConfigFixture(t, db, []string{"core"})
			runner := newOrphanAppRunner(orphanSnapshotFixture{
				QiiStdout: orphanStandardQii(),
				SlqStdout: orphanSlqFixture("app", "lib"),
			})
			loaderCalls := new(int)
			e.deps.LoadOrphanConfig = func() (*pacmanconf.Config, error) {
				*loaderCalls++
				return cfg, nil
			}
			e.deps.OrphanRunner = runner
			stdin := newOrphanTrackingReader("y\n")
			e.deps.Stdin = stdin
			sink := &orphanLogSink{}
			sink.install(e)

			argv := []string{"--json", "remove", "--orphans"}
			if yes {
				argv = []string{"--json", "--yes", "remove", "--orphans"}
			}
			code, out, errOut := e.run(argv...)
			if code != 0 {
				t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if env["ok"] != true || env["command"] != "remove" {
				t.Fatalf("envelope=%v", env)
			}
			data := env["data"].(map[string]any)
			if data["dry_run"] != false || data["operation"] != "remove" || data["completed"] != true {
				t.Fatalf("completed data=%v", data)
			}
			if _, exists := data["freshness"]; exists {
				t.Fatalf("completed data has freshness: %v", data)
			}
			if _, exists := data["plan_digest"]; exists {
				t.Fatalf("completed data has top-level plan_digest: %v", data)
			}
			removed := data["changes"].(map[string]any)["removed"].([]any)
			if len(removed) != 1 {
				t.Fatalf("changes.removed=%v", removed)
			}
			rem := removed[0].(map[string]any)
			if len(rem) != 3 || rem["name"] != "lib" || rem["version"] != "1.0-1" || rem["source"] != nil {
				t.Fatalf("removed[0]=%v", rem)
			}
			orphans := data["orphans"].(map[string]any)
			if orphans["no_op"] != false || len(orphans["candidates"].([]any)) != 1 || len(orphans["protected"].([]any)) != 1 {
				t.Fatalf("orphans=%v", orphans)
			}

			// Strict config resolution runs for step 8 and fresh on
			// revalidation; both snapshots execute the fixed two-query vector.
			if *loaderCalls != 2 {
				t.Fatalf("strict config loader calls=%d want 2", *loaderCalls)
			}
			assertOrphanQueries(t, runner, 2)
			if e.elev.callCount() != 1 {
				t.Fatalf("elevation calls=%d want 1", e.elev.callCount())
			}
			req := e.elev.calls[0]
			if req.Action != elevation.ActionRemove || len(req.Operands) != 1 || req.Operands[0] != "lib" {
				t.Fatalf("elevation request=%+v", req)
			}
			if yes && stdin.readCount() != 0 {
				t.Fatalf("--yes read stdin %d times", stdin.readCount())
			}
			if !yes && stdin.readCount() == 0 {
				t.Fatalf("interactive confirmation did not read stdin")
			}
			if !yes && !strings.Contains(errOut, "Apply remove plan ") {
				t.Fatalf("interactive run missing prompt: %q", errOut)
			}
			if yes && strings.Contains(errOut, "Apply remove plan ") {
				t.Fatalf("--yes run prompted: %q", errOut)
			}
			if !strings.Contains(errOut, "remove --orphans plan ") {
				t.Fatalf("real run missing stderr preview: %q", errOut)
			}
			if sink.factoryCount() != 1 {
				t.Fatalf("logger factory calls=%d want 1", sink.factoryCount())
			}
		})
	}
}

func TestOrphansInProcessNoOpAndDigestJourneys(t *testing.T) {
	noOpFixture := func(t *testing.T) (string, *pacmanconf.Config, *orphanAppRunner) {
		t.Helper()
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		qii := orphanQiiFixture(
			orphanQiiBlock("app", "1.0-1", "x86_64", orphanExplicitReason(), "lib", "app=1.0-1", "None", "None"),
			orphanQiiBlock("lib", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib=1.0-1", "None", "None"),
		)
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: qii,
			SlqStdout: orphanSlqFixture("app", "lib"),
		})
		return db, cfg, runner
	}

	t.Run("real no-op JSON terminal and matching supplied digest", func(t *testing.T) {
		e := orphanAppEnv(t)
		_, cfg, runner := noOpFixture(t)
		installOrphanFixture(e, cfg, runner)
		stdin := newOrphanTrackingReader("y\n")
		e.deps.Stdin = stdin
		sink := &orphanLogSink{}
		sink.install(e)

		code, out, errOut := e.run("--json", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("real no-op exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		data := env["data"].(map[string]any)
		if data["dry_run"] != false || data["completed"] != true || data["operation"] != "remove" {
			t.Fatalf("no-op data=%v", data)
		}
		if _, ok := data["freshness"]; ok {
			t.Fatalf("no-op completed data has freshness: %v", data)
		}
		if _, ok := data["plan_digest"]; ok {
			t.Fatalf("no-op completed data has plan_digest: %v", data)
		}
		if removed := data["changes"].(map[string]any)["removed"].([]any); len(removed) != 0 {
			t.Fatalf("no-op removed=%v", removed)
		}
		orphans := data["orphans"].(map[string]any)
		if orphans["no_op"] != true || len(orphans["candidates"].([]any)) != 0 {
			t.Fatalf("no-op orphans=%v", orphans)
		}
		assertOrphanQueries(t, runner, 1)
		if stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("no-op side effects stdin=%d elevation=%d logger=%d", stdin.readCount(), e.elev.callCount(), sink.factoryCount())
		}

		// Obtain dry-run digest; matching supplied digest on real no-op still
		// succeeds with no second snapshot/prompt/elevation/logs.
		code, dryOut, _ := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("dry-run no-op exit=%d", code)
		}
		dryData := decodeEnvelope(t, dryOut)["data"].(map[string]any)
		digest := dryData["plan_digest"].(string)
		if dryData["requires_confirmation"] != false {
			t.Fatalf("no-op dry-run requires_confirmation=%v", dryData["requires_confirmation"])
		}
		if fresh, ok := dryData["freshness"].([]any); !ok || len(fresh) != 1 {
			t.Fatalf("no-op dry-run freshness=%v", dryData["freshness"])
		}
		code, out, _ = e.run("--json", "--plan-digest", digest, "remove", "--orphans")
		if code != 0 {
			t.Fatalf("real no-op matching digest exit=%d out=%q", code, out)
		}
		if decodeEnvelope(t, out)["data"].(map[string]any)["orphans"].(map[string]any)["no_op"] != true {
			t.Fatalf("matching digest no-op envelope=%q", out)
		}
		// Three snapshot acquisitions total: real no-op, dry-run, matching real.
		assertOrphanQueries(t, runner, 3)
		if stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("matching digest no-op side effects")
		}
	})

	t.Run("supplied digest mismatch dry-run and real", func(t *testing.T) {
		wrong := "sha256:" + strings.Repeat("0", 64)
		cases := []struct {
			name   string
			argv   []string
			noOp   bool
			wantCh int
		}{
			{"non-noop dry-run", []string{"--json", "--dry-run", "--plan-digest", wrong, "remove", "--orphans"}, false, 2},
			{"non-noop real before prompt", []string{"--json", "--plan-digest", wrong, "remove", "--orphans"}, false, 2},
			{"no-op dry-run", []string{"--json", "--dry-run", "--plan-digest", wrong, "remove", "--orphans"}, true, 2},
			{"no-op real", []string{"--json", "--plan-digest", wrong, "remove", "--orphans"}, true, 2},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := orphanAppEnv(t)
				db := orphanDBFixture(t, "core")
				orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
				cfg := orphanConfigFixture(t, db, []string{"core"})
				var runner *orphanAppRunner
				if tc.noOp {
					qii := orphanQiiFixture(
						orphanQiiBlock("app", "1.0-1", "x86_64", orphanExplicitReason(), "lib", "app=1.0-1", "None", "None"),
						orphanQiiBlock("lib", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib=1.0-1", "None", "None"),
					)
					runner = newOrphanAppRunner(orphanSnapshotFixture{QiiStdout: qii, SlqStdout: orphanSlqFixture("app", "lib")})
				} else {
					runner = newOrphanAppRunner(orphanSnapshotFixture{QiiStdout: orphanStandardQii(), SlqStdout: orphanSlqFixture("app", "lib")})
				}
				installOrphanFixture(e, cfg, runner)
				stdin := newOrphanTrackingReader("y\n")
				e.deps.Stdin = stdin
				sink := &orphanLogSink{}
				sink.install(e)
				code, out, _ := e.run(tc.argv...)
				if code != 5 {
					t.Fatalf("exit=%d want 5 out=%q", code, out)
				}
				env := decodeEnvelope(t, out)
				if got := envelopeErrorCode(t, env); got != errs.CodePlanStale {
					t.Fatalf("code=%s", got)
				}
				details := envelopeErrorDetails(t, env)
				if details["operation"] != "remove" || details["reason"] != "plan_digest_mismatch" ||
					details["expected_plan_digest"] != wrong || !orphanDigestRE.MatchString(details["actual_plan_digest"].(string)) {
					t.Fatalf("details=%v", details)
				}
				if runner.callCount() != tc.wantCh || stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
					t.Fatalf("mismatch side effects runner=%d stdin=%d elev=%d logger=%d",
						runner.callCount(), stdin.readCount(), e.elev.callCount(), sink.factoryCount())
				}
			})
		}
	})
}

func TestOrphansConfirmationDeclineEOFInvalidAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
	}{
		{"decline", "n\n"},
		{"empty line", "\n"},
		{"invalid", "nope\n"},
		{"EOF", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := orphanAppEnv(t)
			db := orphanDBFixture(t, "core")
			orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
			cfg := orphanConfigFixture(t, db, []string{"core"})
			runner := newOrphanAppRunner(orphanSnapshotFixture{
				QiiStdout: orphanStandardQii(),
				SlqStdout: orphanSlqFixture("app", "lib"),
			})
			installOrphanFixture(e, cfg, runner)
			stdin := newOrphanTrackingReader(tc.input)
			e.deps.Stdin = stdin
			sink := &orphanLogSink{}
			sink.install(e)
			code, out, errOut := e.run("--json", "remove", "--orphans")
			if code != 5 {
				t.Fatalf("exit=%d want 5 out=%q err=%q", code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if got := envelopeErrorCode(t, env); got != errs.CodeCancelled {
				t.Fatalf("code=%s", got)
			}
			if !strings.Contains(errOut, "remove --orphans plan ") || !strings.Contains(errOut, "Apply remove plan ") {
				t.Fatalf("missing preview/prompt: %q", errOut)
			}
			if runner.callCount() != 2 {
				t.Fatalf("runner calls=%d want 2 (no second snapshot)", runner.callCount())
			}
			if e.elev.callCount() != 0 || sink.factoryCount() != 0 {
				t.Fatalf("confirmation failure side effects elevation=%d logger=%d", e.elev.callCount(), sink.factoryCount())
			}
		})
	}

	t.Run("context cancellation during confirmation", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: orphanStandardQii(),
			SlqStdout: orphanSlqFixture("app", "lib"),
		})
		installOrphanFixture(e, cfg, runner)
		blocking := &orphanBlockingReader{started: make(chan struct{}), release: make(chan struct{})}
		e.deps.Stdin = blocking
		sink := &orphanLogSink{}
		sink.install(e)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		app := New(e.deps)
		done := make(chan int, 1)
		go func() {
			done <- app.Run(ctx, []string{"--json", "remove", "--orphans"})
		}()
		<-blocking.started
		cancel()
		select {
		case code := <-done:
			if code != 5 {
				t.Fatalf("cancel during confirmation exit=%d want 5", code)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("cancellation during confirmation did not return")
		}
		close(blocking.release)
		env := decodeEnvelope(t, e.stdout.String())
		if got := envelopeErrorCode(t, env); got != errs.CodeCancelled {
			t.Fatalf("code=%s", got)
		}
		if runner.callCount() != 2 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("confirmation cancellation side effects runner=%d elev=%d logger=%d",
				runner.callCount(), e.elev.callCount(), sink.factoryCount())
		}
	})
}

type orphanBlockingReader struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (r *orphanBlockingReader) Read([]byte) (int, error) {
	r.once.Do(func() { close(r.started) })
	<-r.release
	return 0, io.EOF
}

func TestOrphansRevalidationDriftFailureAndCancellation(t *testing.T) {
	t.Run("second snapshot digest drift maps plan_context_drift", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		secondQii := orphanQiiFixture(
			orphanQiiBlock("app", "1.0-1", "x86_64", orphanDependencyReason(), "None", "app=1.0-1", "None", "None"),
			orphanQiiBlock("lib", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib=1.0-1", "None", "None"),
		)
		runner := newOrphanAppRunner(
			orphanSnapshotFixture{QiiStdout: orphanStandardQii(), SlqStdout: orphanSlqFixture("app", "lib")},
			orphanSnapshotFixture{QiiStdout: secondQii, SlqStdout: orphanSlqFixture("app", "lib")},
		)
		installOrphanFixture(e, cfg, runner)
		sink := &orphanLogSink{}
		sink.install(e)
		code, out, _ := e.run("--json", "--yes", "remove", "--orphans")
		if code != 5 {
			t.Fatalf("exit=%d want 5 out=%q", code, out)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodePlanStale {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		if details["operation"] != "remove" || details["reason"] != "plan_context_drift" {
			t.Fatalf("details=%v", details)
		}
		expected, _ := details["expected_plan_digest"].(string)
		actual, _ := details["actual_plan_digest"].(string)
		if !orphanDigestRE.MatchString(expected) || !orphanDigestRE.MatchString(actual) || expected == actual {
			t.Fatalf("drift digests expected=%q actual=%q", expected, actual)
		}
		assertOrphanQueries(t, runner, 2)
		if e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("drift side effects elevation=%d logger=%d", e.elev.callCount(), sink.factoryCount())
		}
	})

	t.Run("second snapshot failure maps plan.stale revalidation_failed", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner()
		runner.fn = func(ctx context.Context, callIndex int, name string, args ...string) (pacman.Result, error) {
			if callIndex >= 2 {
				return pacman.Result{ExitCode: 1, Stderr: "SECOND_SNAPSHOT_SECRET"}, nil
			}
			if callIndex == 0 {
				return pacman.Result{Stdout: orphanStandardQii()}, nil
			}
			return pacman.Result{Stdout: orphanSlqFixture("app", "lib")}, nil
		}
		installOrphanFixture(e, cfg, runner)
		sink := &orphanLogSink{}
		sink.install(e)
		code, out, errOut := e.run("--json", "--yes", "remove", "--orphans")
		if code != 5 {
			t.Fatalf("exit=%d want 5 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodePlanStale {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		if details["operation"] != "remove" || details["reason"] != "revalidation_failed" ||
			!orphanDigestRE.MatchString(details["expected_plan_digest"].(string)) {
			t.Fatalf("details=%v", details)
		}
		if runner.callCount() != 3 {
			t.Fatalf("runner calls=%d want 3", runner.callCount())
		}
		if e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("revalidation failure side effects")
		}
		if strings.Contains(out+errOut, "SECOND_SNAPSHOT_SECRET") {
			t.Fatalf("raw child output leaked")
		}
	})

	t.Run("cancellation during revalidation maps cancelled", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		runner := newOrphanAppRunner()
		runner.fn = func(runCtx context.Context, callIndex int, name string, args ...string) (pacman.Result, error) {
			if callIndex >= 2 {
				cancel()
				return pacman.Result{}, context.Canceled
			}
			if callIndex == 0 {
				return pacman.Result{Stdout: orphanStandardQii()}, nil
			}
			return pacman.Result{Stdout: orphanSlqFixture("app", "lib")}, nil
		}
		installOrphanFixture(e, cfg, runner)
		sink := &orphanLogSink{}
		sink.install(e)
		e.stdout.Reset()
		e.stderr.Reset()
		app := New(e.deps)
		code := app.Run(ctx, []string{"--json", "--yes", "remove", "--orphans"})
		if code != 5 {
			t.Fatalf("exit=%d want 5 out=%q err=%q", code, e.stdout.String(), e.stderr.String())
		}
		env := decodeEnvelope(t, e.stdout.String())
		if got := envelopeErrorCode(t, env); got != errs.CodeCancelled {
			t.Fatalf("code=%s", got)
		}
		if runner.callCount() != 3 {
			t.Fatalf("runner calls=%d want 3", runner.callCount())
		}
		if e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("revalidation cancellation side effects")
		}
	})
}

func TestOrphansMissingElevationAndHelperFailures(t *testing.T) {
	t.Run("helper nonzero exit emits completed failure and logs", func(t *testing.T) {
		e := orphanAppEnv(t)
		e.deps.AppVersion = "0.5.0-test"
		e.deps.InvocationID = "0123456789abcdef0123456789abcdef"
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: orphanStandardQii(),
			SlqStdout: orphanSlqFixture("app", "lib"),
		})
		installOrphanFixture(e, cfg, runner)
		sink := &orphanLogSink{}
		sink.install(e)
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			return elevation.Result{ExitCode: 7}, nil
		}
		code, out, _ := e.run("--json", "--yes", "remove", "--orphans")
		if code != 1 {
			t.Fatalf("exit=%d want 1 out=%q", code, out)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeTransactionFailed {
			t.Fatalf("code=%s", got)
		}
		if details := envelopeErrorDetails(t, env); details["helper_exit_code"] != float64(7) {
			t.Fatalf("details=%v", details)
		}
		if sink.factoryCount() != 1 {
			t.Fatalf("logger factory=%d want 1", sink.factoryCount())
		}
		recs := sink.records(t)
		if len(recs) != 4 {
			t.Fatalf("log records=%d want 4: %v", len(recs), recs)
		}
		for _, idx := range []int{0, 1} {
			if got := recs[idx]["target_count"]; got != float64(1) {
				t.Fatalf("record %d target_count=%v", idx, got)
			}
		}
		if recs[2]["result"] != "failure" || recs[2]["error_code"] != errs.CodeTransactionFailed ||
			recs[2]["exit_code"] != float64(7) {
			t.Fatalf("transaction.finish=%v", recs[2])
		}
		if recs[3]["result"] != "failure" || recs[3]["error_code"] != errs.CodeTransactionFailed {
			t.Fatalf("command.finish=%v", recs[3])
		}
		if recs[0]["operation"] != "remove" || recs[1]["operation"] != "remove" || recs[1]["backend"] != "pacman" {
			t.Fatalf("records operation/backend wrong: %v", recs)
		}
	})

	t.Run("elevation request failure before boundary creates no logs", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: orphanStandardQii(),
			SlqStdout: orphanSlqFixture("app", "lib"),
		})
		installOrphanFixture(e, cfg, runner)
		sink := &orphanLogSink{}
		sink.install(e)
		// Craft a final plan with an invalid (duplicate) ActionRemove target by
		// invoking the execution helper directly; request validation must fail
		// before the logging boundary and elevation call.
		shouldNever := errors.New("elevation called after invalid request")
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			return elevation.Result{}, shouldNever
		}
		app := New(e.deps)
		p := logsTestPaths(t, e)
		inv := &invocation{app: app, opts: cliargsOptionsOrphansRealForTest(), p: p}
		req := plannerbridgeRequestOrphanForTest()
		finalPlan := plannerbridgePlanWithRemoveNames("dup", "dup")
		out := app.executeOfficialMutation(context.Background(), inv, "remove", req, finalPlan)
		if out.fail == nil || out.fail.err.Code != errs.CodeHelperRejected {
			t.Fatalf("execution outcome=%+v", out)
		}
		if e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("invalid request reached elevation or logger: elev=%d logger=%d", e.elev.callCount(), sink.factoryCount())
		}
		if _, err := os.Lstat(filepath.Join(p.LogsDir, "pscku.log")); !os.IsNotExist(err) {
			t.Fatalf("invalid request created log file: %v", err)
		}
	})
}
