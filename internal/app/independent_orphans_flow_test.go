package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"pscku/internal/elevation"
	"pscku/internal/errs"
	"pscku/internal/pacman"
)

func TestIndependentOrphansDigestParityAndFreshnessExclusion(t *testing.T) {
	e := orphanAppEnv(t)
	db := orphanDBFixture(t, "extra", "core")
	orphanSetRepoMtime(t, db, "extra", fixedNow.Add(-time.Hour))
	orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
	cfg := orphanConfigFixture(t, db, []string{"extra", "core"})
	runner := newOrphanAppRunner(orphanSnapshotFixture{
		QiiStdout: orphanStandardQii(),
		SlqStdout: orphanSlqFixture("app", "lib"),
	})
	installOrphanFixture(e, cfg, runner)

	runDryDigest := func(t *testing.T, flags ...string) (string, map[string]any) {
		t.Helper()
		argv := append([]string{}, flags...)
		argv = append(argv, "--json", "--dry-run", "remove", "--orphans")
		code, out, errOut := e.run(argv...)
		if code != 0 {
			t.Fatalf("argv=%v exit=%d want 0 out=%q err=%q", argv, code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		data := env["data"].(map[string]any)
		digest, _ := data["plan_digest"].(string)
		if !orphanDigestRE.MatchString(digest) {
			t.Fatalf("argv=%v plan_digest=%q", argv, digest)
		}
		return digest, data
	}

	baseDigest, _ := runDryDigest(t)

	// Stale and unknown/epoch freshness never change the snapshot/plan digest.
	orphanSetRepoMtime(t, db, "extra", fixedNow.Add(-25*time.Hour))
	orphanSetRepoMtime(t, db, "core", time.Unix(0, 0).UTC())
	staleDigest, staleData := runDryDigest(t)
	if staleDigest != baseDigest {
		t.Fatalf("stale/unknown freshness changed digest: %s vs %s", staleDigest, baseDigest)
	}
	fresh := staleData["freshness"].([]any)
	if len(fresh) != 2 {
		t.Fatalf("freshness=%v", fresh)
	}
	if fresh[0].(map[string]any)["stale"] != true || fresh[1].(map[string]any)["stale"] != true {
		t.Fatalf("stale freshness entries=%v", fresh)
	}
	if fresh[1].(map[string]any)["fetched_at"] != nil {
		t.Fatalf("unknown epoch fetched_at=%v want nil", fresh[1].(map[string]any)["fetched_at"])
	}

	// Clock rollback is stale with unknown age and does not change the digest.
	orphanSetRepoMtime(t, db, "extra", fixedNow.Add(-time.Hour))
	orphanSetRepoMtime(t, db, "core", fixedNow.Add(time.Hour))
	rollbackDigest, rollbackData := runDryDigest(t)
	if rollbackDigest != baseDigest {
		t.Fatalf("rollback freshness changed digest: %s vs %s", rollbackDigest, baseDigest)
	}
	if rollbackData["freshness"].([]any)[1].(map[string]any)["age_seconds"] != nil {
		t.Fatalf("rollback freshness age should be null: %v", rollbackData["freshness"])
	}

	// Offline dry-run shares the same digest as online dry-run.
	orphanSetRepoMtime(t, db, "extra", fixedNow.Add(-time.Hour))
	orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
	offlineDigest, offlineData := runDryDigest(t, "--offline")
	if offlineDigest != baseDigest {
		t.Fatalf("offline dry-run changed digest: %s vs %s", offlineDigest, baseDigest)
	}
	for i, raw := range offlineData["freshness"].([]any) {
		entry := raw.(map[string]any)
		if entry["offline"] != true || entry["stale"] != true {
			t.Fatalf("offline freshness[%d]=%v want offline/stale true", i, entry)
		}
	}

	// Real online execution with the same snapshot/policy must show the same
	// digest in its preview and omit digest/freshness from completed data.
	e.deps.Stdin = newOrphanTrackingReader("y\n")
	sink := &orphanLogSink{}
	sink.install(e)
	beforeCalls := runner.callCount()
	code, out, errOut := e.run("--json", "--yes", "remove", "--orphans")
	if code != 0 {
		t.Fatalf("real exit=%d want 0 out=%q err=%q", code, out, errOut)
	}
	if delta := runner.callCount() - beforeCalls; delta != 4 {
		t.Fatalf("real snapshot query delta=%d want 4", delta)
	}
	env := decodeEnvelope(t, out)
	completed := env["data"].(map[string]any)
	if _, ok := completed["plan_digest"]; ok {
		t.Fatalf("completed data has top-level plan_digest: %v", completed)
	}
	if _, ok := completed["freshness"]; ok {
		t.Fatalf("completed data has freshness: %v", completed)
	}
	if completed["completed"] != true || completed["dry_run"] != false || completed["operation"] != "remove" {
		t.Fatalf("completed fields=%v", completed)
	}
	realPreviewDigest := independentPreviewDigest(t, errOut)
	if realPreviewDigest != baseDigest {
		t.Fatalf("real preview digest=%s want dry-run/offline digest %s", realPreviewDigest, baseDigest)
	}
	if e.elev.callCount() != 1 || !reflect.DeepEqual(e.elev.calls[0].Operands, []string{"lib"}) {
		t.Fatalf("elevation=%+v", e.elev.calls)
	}
	if sink.factoryCount() != 1 {
		t.Fatalf("logger factory=%d want 1", sink.factoryCount())
	}

	// Repository order is bound into the digest even though freshness is not.
	orphanSetRepoMtime(t, db, "extra", fixedNow.Add(-time.Hour))
	orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
	installOrphanFixture(e, orphanConfigFixture(t, db, []string{"core", "extra"}), runner)
	orderDigest, _ := runDryDigest(t)
	if orderDigest == baseDigest {
		t.Fatalf("repository order change did not change digest: %s", orderDigest)
	}
}

func TestIndependentOrphansSuppliedDigestMismatchBeforePrompt(t *testing.T) {
	wrong := "sha256:" + strings.Repeat("a", 64)
	cases := []struct {
		name string
		noOp bool
		argv []string
	}{
		{"non-noop dry-run", false, []string{"--json", "--dry-run", "--plan-digest", wrong, "remove", "--orphans"}},
		{"non-noop real", false, []string{"--json", "--plan-digest", wrong, "remove", "--orphans"}},
		{"no-op dry-run", true, []string{"--json", "--dry-run", "--plan-digest", wrong, "remove", "--orphans"}},
		{"no-op real", true, []string{"--json", "--plan-digest", wrong, "remove", "--orphans"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := orphanAppEnv(t)
			var runner *orphanAppRunner
			if tc.noOp {
				db := orphanDBFixture(t, "core")
				orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
				cfg := orphanConfigFixture(t, db, []string{"core"})
				qii := orphanQiiFixture(
					orphanQiiBlock("app", "1.0-1", "x86_64", orphanExplicitReason(), "lib", "app=1.0-1", "None", "None"),
					orphanQiiBlock("lib", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib=1.0-1", "None", "None"),
				)
				runner = newOrphanAppRunner(orphanSnapshotFixture{
					QiiStdout: qii,
					SlqStdout: orphanSlqFixture("app", "lib"),
				})
				installOrphanFixture(e, cfg, runner)
			} else {
				_, cfg, r := independentFreshStandardFixture(t)
				runner = r
				installOrphanFixture(e, cfg, runner)
			}
			stdin := newOrphanTrackingReader("y\n")
			e.deps.Stdin = stdin
			sink := &orphanLogSink{}
			sink.install(e)
			before := snapshotTree(t, e.root)

			code, out, errOut := e.run(tc.argv...)
			if code != 5 {
				t.Fatalf("exit=%d want 5 out=%q err=%q", code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if env["data"] != nil {
				t.Fatalf("failure data must be null: %v", env)
			}
			if got := envelopeErrorCode(t, env); got != errs.CodePlanStale {
				t.Fatalf("code=%s want plan.stale", got)
			}
			details := envelopeErrorDetails(t, env)
			if details["operation"] != "remove" || details["reason"] != "plan_digest_mismatch" ||
				details["expected_plan_digest"] != wrong {
				t.Fatalf("details=%v", details)
			}
			actual, _ := details["actual_plan_digest"].(string)
			if !orphanDigestRE.MatchString(actual) {
				t.Fatalf("actual_plan_digest=%q", actual)
			}
			if runner.callCount() != 2 {
				t.Fatalf("runner calls=%d want 2 (one snapshot)", runner.callCount())
			}
			if stdin.readCount() != 0 {
				t.Fatalf("digest mismatch read stdin %d times", stdin.readCount())
			}
			if e.elev.callCount() != 0 || sink.factoryCount() != 0 {
				t.Fatalf("digest mismatch side effects elevation=%d logger=%d", e.elev.callCount(), sink.factoryCount())
			}
			if strings.Contains(errOut, "remove --orphans plan") || strings.Contains(errOut, "Apply remove plan") ||
				strings.Contains(errOut, "no orphan candidates") {
				t.Fatalf("digest mismatch emitted preview/prompt: %q", errOut)
			}
			if strings.Contains(out, "remove --orphans plan") || strings.Contains(out, "Apply remove plan") {
				t.Fatalf("digest mismatch stdout contains preview/prompt: %q", out)
			}
			if _, err := os.Lstat(logsTestPaths(t, e).LogsDir); !os.IsNotExist(err) {
				t.Fatalf("digest mismatch created logs dir: %v", err)
			}
			assertTreeUnchanged(t, "digest mismatch", before, snapshotTree(t, e.root))
		})
	}

	t.Run("matching supplied digest dry-run proceeds", func(t *testing.T) {
		e := orphanAppEnv(t)
		_, cfg, runner := independentFreshStandardFixture(t)
		installOrphanFixture(e, cfg, runner)
		code, out, errOut := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("baseline dry-run exit=%d out=%q err=%q", code, out, errOut)
		}
		digest := decodeEnvelope(t, out)["data"].(map[string]any)["plan_digest"].(string)
		code, out, errOut = e.run("--json", "--dry-run", "--plan-digest", digest, "remove", "--orphans")
		if code != 0 {
			t.Fatalf("matching dry-run exit=%d out=%q err=%q", code, out, errOut)
		}
		data := decodeEnvelope(t, out)["data"].(map[string]any)
		if data["plan_digest"] != digest || data["dry_run"] != true {
			t.Fatalf("matching dry-run data=%v", data)
		}
		assertOrphanQueries(t, runner, 2)
	})
}

func TestIndependentOrphansSecondSnapshotRevalidationSemantics(t *testing.T) {
	t.Run("interactive confirmation then second snapshot drift maps plan_context_drift", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		secondQii := orphanQiiFixture(
			orphanQiiBlock("app", "1.0-1", "x86_64", orphanExplicitReason(), "None", "app=1.0-1", "None", "None"),
			orphanQiiBlock("lib", "2.0-1", "x86_64", orphanDependencyReason(), "None", "lib=2.0-1", "None", "None"),
		)
		runner := newOrphanAppRunner(
			orphanSnapshotFixture{QiiStdout: orphanStandardQii(), SlqStdout: orphanSlqFixture("app", "lib")},
			orphanSnapshotFixture{QiiStdout: secondQii, SlqStdout: orphanSlqFixture("app", "lib")},
		)
		installOrphanFixture(e, cfg, runner)
		stdin := newOrphanTrackingReader("y\n")
		e.deps.Stdin = stdin
		sink := &orphanLogSink{}
		sink.install(e)
		before := snapshotTree(t, e.root)

		code, out, errOut := e.run("--json", "remove", "--orphans")
		if code != 5 {
			t.Fatalf("exit=%d want 5 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		if env["data"] != nil {
			t.Fatalf("failure data must be null: %v", env)
		}
		if got := envelopeErrorCode(t, env); got != errs.CodePlanStale {
			t.Fatalf("code=%s want plan.stale", got)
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
		if first := independentPreviewDigest(t, errOut); first != expected {
			t.Fatalf("preview digest=%s want expected %s", first, expected)
		}
		prompt := "Apply remove plan " + expected + "? [y/N] "
		if !strings.Contains(errOut, prompt) {
			t.Fatalf("stderr missing confirmation prompt %q: %q", prompt, errOut)
		}
		if strings.Contains(out, "remove --orphans plan") || strings.Contains(out, "Apply remove plan") {
			t.Fatalf("stdout polluted with preview/prompt: %q", out)
		}
		if runner.callCount() != 4 {
			t.Fatalf("runner calls=%d want 4 (two snapshots)", runner.callCount())
		}
		if stdin.readCount() == 0 {
			t.Fatalf("interactive confirmation did not read stdin")
		}
		if e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("drift side effects elevation=%d logger=%d", e.elev.callCount(), sink.factoryCount())
		}
		if _, err := os.Lstat(logsTestPaths(t, e).LogsDir); !os.IsNotExist(err) {
			t.Fatalf("drift created logs dir: %v", err)
		}
		assertTreeUnchanged(t, "revalidation drift", before, snapshotTree(t, e.root))
	})

	for _, mode := range []string{"runner failure", "malformed metadata"} {
		t.Run("second snapshot "+mode+" maps revalidation_failed", func(t *testing.T) {
			e := orphanAppEnv(t)
			_, cfg, standardRunner := independentFreshStandardFixture(t)
			runner := standardRunner
			runner.fixtures = nil
			runner.fn = func(ctx context.Context, callIndex int, name string, args ...string) (pacman.Result, error) {
				switch callIndex {
				case 0:
					return pacman.Result{Stdout: orphanStandardQii()}, nil
				case 1:
					return pacman.Result{Stdout: orphanSlqFixture("app", "lib")}, nil
				}
				if mode == "runner failure" {
					return pacman.Result{ExitCode: 1, Stderr: "SECOND_RAW_SECRET"}, nil
				}
				return pacman.Result{Stdout: "Name : broken\nVersion : 1.0-1\n"}, nil
			}
			installOrphanFixture(e, cfg, runner)
			stdin := newOrphanTrackingReader("y\n")
			e.deps.Stdin = stdin
			sink := &orphanLogSink{}
			sink.install(e)
			before := snapshotTree(t, e.root)

			code, out, errOut := e.run("--json", "--yes", "remove", "--orphans")
			if code != 5 {
				t.Fatalf("exit=%d want 5 out=%q err=%q", code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if env["data"] != nil {
				t.Fatalf("failure data must be null: %v", env)
			}
			if got := envelopeErrorCode(t, env); got != errs.CodePlanStale {
				t.Fatalf("code=%s want plan.stale", got)
			}
			details := envelopeErrorDetails(t, env)
			if details["operation"] != "remove" || details["reason"] != "revalidation_failed" {
				t.Fatalf("details=%v", details)
			}
			expected, _ := details["expected_plan_digest"].(string)
			if !orphanDigestRE.MatchString(expected) {
				t.Fatalf("expected_plan_digest=%q", expected)
			}
			if first := independentPreviewDigest(t, errOut); first != expected {
				t.Fatalf("preview digest=%s want expected %s", first, expected)
			}
			if mode == "runner failure" && strings.Contains(out+errOut, "SECOND_RAW_SECRET") {
				t.Fatalf("raw second-snapshot stderr leaked: out=%q err=%q", out, errOut)
			}
			if strings.Contains(out, "remove --orphans plan") || strings.Contains(out, "Apply remove plan") {
				t.Fatalf("stdout polluted with preview/prompt: %q", out)
			}
			if runner.callCount() != 3 {
				t.Fatalf("runner calls=%d want 3", runner.callCount())
			}
			if stdin.readCount() != 0 {
				t.Fatalf("--yes revalidation failure read stdin %d times", stdin.readCount())
			}
			if e.elev.callCount() != 0 || sink.factoryCount() != 0 {
				t.Fatalf("revalidation failure side effects elevation=%d logger=%d", e.elev.callCount(), sink.factoryCount())
			}
			if _, err := os.Lstat(logsTestPaths(t, e).LogsDir); !os.IsNotExist(err) {
				t.Fatalf("revalidation failure created logs dir: %v", err)
			}
			assertTreeUnchanged(t, "revalidation failure", before, snapshotTree(t, e.root))
		})
	}

	t.Run("context cancellation during second snapshot maps cancelled not stale", func(t *testing.T) {
		e := orphanAppEnv(t)
		_, cfg, runner := independentFreshStandardFixture(t)
		runner.fixtures = nil
		secondStarted := make(chan struct{})
		var once sync.Once
		runner.fn = func(runCtx context.Context, callIndex int, name string, args ...string) (pacman.Result, error) {
			switch callIndex {
			case 0:
				return pacman.Result{Stdout: orphanStandardQii()}, nil
			case 1:
				return pacman.Result{Stdout: orphanSlqFixture("app", "lib")}, nil
			}
			once.Do(func() { close(secondStarted) })
			<-runCtx.Done()
			return pacman.Result{}, runCtx.Err()
		}
		installOrphanFixture(e, cfg, runner)
		stdin := newOrphanTrackingReader("y\n")
		e.deps.Stdin = stdin
		sink := &orphanLogSink{}
		sink.install(e)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		app := New(e.deps)
		done := make(chan int, 1)
		go func() {
			done <- app.Run(ctx, []string{"--json", "--yes", "remove", "--orphans"})
		}()
		select {
		case <-secondStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("second snapshot did not start")
		}
		cancel()
		var code int
		select {
		case code = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("cancelled revalidation did not return")
		}
		if code != 5 {
			t.Fatalf("exit=%d want 5 out=%q err=%q", code, e.stdout.String(), e.stderr.String())
		}
		env := decodeEnvelope(t, e.stdout.String())
		if env["data"] != nil {
			t.Fatalf("failure data must be null: %v", env)
		}
		if got := envelopeErrorCode(t, env); got != errs.CodeCancelled {
			t.Fatalf("code=%s want cancelled", got)
		}
		if runner.callCount() != 3 {
			t.Fatalf("runner calls=%d want 3", runner.callCount())
		}
		if stdin.readCount() != 0 {
			t.Fatalf("--yes context cancellation read stdin %d times", stdin.readCount())
		}
		if e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("cancellation side effects elevation=%d logger=%d", e.elev.callCount(), sink.factoryCount())
		}
		if _, err := os.Lstat(logsTestPaths(t, e).LogsDir); !os.IsNotExist(err) {
			t.Fatalf("cancellation created logs dir: %v", err)
		}
	})
}

func TestIndependentOrphansHelperOperandsLimitsAndDirectDefense(t *testing.T) {
	t.Run("helper gets exact sorted second-plan names with no flags or batching", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		firstQii := orphanQiiFixture(
			orphanQiiBlock("zeta", "1.0-1", "x86_64", orphanDependencyReason(), "None", "zeta=1.0-1", "None", "None"),
			orphanQiiBlock("app", "1.0-1", "x86_64", orphanExplicitReason(), "None", "app=1.0-1", "None", "None"),
			orphanQiiBlock("keepme", "1.0-1", "x86_64", orphanDependencyReason(), "None", "keepme=1.0-1", "None", "None"),
			orphanQiiBlock("alpha", "1.0-1", "x86_64", orphanDependencyReason(), "None", "alpha=1.0-1", "None", "None"),
			orphanQiiBlock("mu", "1.0-1", "x86_64", orphanDependencyReason(), "None", "mu=1.0-1", "None", "None"),
		)
		secondQii := orphanQiiFixture(
			orphanQiiBlock("mu", "1.0-1", "x86_64", orphanDependencyReason(), "None", "mu=1.0-1", "None", "None"),
			orphanQiiBlock("app", "1.0-1", "x86_64", orphanExplicitReason(), "None", "app=1.0-1", "None", "None"),
			orphanQiiBlock("zeta", "1.0-1", "x86_64", orphanDependencyReason(), "None", "zeta=1.0-1", "None", "None"),
			orphanQiiBlock("alpha", "1.0-1", "x86_64", orphanDependencyReason(), "None", "alpha=1.0-1", "None", "None"),
			orphanQiiBlock("keepme", "1.0-1", "x86_64", orphanDependencyReason(), "None", "keepme=1.0-1", "None", "None"),
		)
		runner := newOrphanAppRunner(
			orphanSnapshotFixture{QiiStdout: firstQii, SlqStdout: orphanSlqFixture("alpha", "zeta", "mu", "keepme", "app")},
			orphanSnapshotFixture{QiiStdout: secondQii, SlqStdout: orphanSlqFixture("zeta", "mu", "keepme", "alpha", "app")},
		)
		installOrphanFixture(e, cfg, runner)
		stdin := newOrphanTrackingReader("y\n")
		e.deps.Stdin = stdin

		code, out, errOut := e.run("--json", "--yes", "--keep", "keepme", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		data := decodeEnvelope(t, out)["data"].(map[string]any)
		removed := data["changes"].(map[string]any)["removed"].([]any)
		wantNames := []string{"alpha", "mu", "zeta"}
		if len(removed) != len(wantNames) {
			t.Fatalf("changes.removed=%v want %v", removed, wantNames)
		}
		for i, want := range wantNames {
			item := removed[i].(map[string]any)
			if item["name"] != want || item["version"] != "1.0-1" || item["source"] != nil {
				t.Fatalf("removed[%d]=%v want %s", i, item, want)
			}
		}
		if e.elev.callCount() != 1 {
			t.Fatalf("elevation calls=%d want 1 (no batching)", e.elev.callCount())
		}
		req := e.elev.calls[0]
		if req.Action != elevation.ActionRemove {
			t.Fatalf("elevation action=%q want remove", req.Action)
		}
		if !reflect.DeepEqual(req.Operands, wantNames) {
			t.Fatalf("elevation operands=%v want %v", req.Operands, wantNames)
		}
		args := req.Args()
		wantArgs := []string{"remove", "alpha", "mu", "zeta"}
		if !reflect.DeepEqual(args, wantArgs) {
			t.Fatalf("helper args=%v want %v", args, wantArgs)
		}
		for _, arg := range args {
			if strings.HasPrefix(arg, "-") || arg == "--orphans" || arg == "--keep" || arg == "keepme" || arg == "app" {
				t.Fatalf("helper args contain flag/keep/protected: %v", args)
			}
		}
		if runner.callCount() != 4 {
			t.Fatalf("runner calls=%d want 4", runner.callCount())
		}
		if stdin.readCount() != 0 {
			t.Fatalf("--yes read stdin %d times", stdin.readCount())
		}
	})

	t.Run("257 candidates planner refusal target_limit_exceeded before dry-run success", func(t *testing.T) {
		_, _, runner, cfg := independentCandidateFixture(t, 257)
		e := orphanAppEnv(t)
		installOrphanFixture(e, cfg, runner)
		stdin := newOrphanTrackingReader("y\n")
		e.deps.Stdin = stdin
		sink := &orphanLogSink{}
		sink.install(e)
		before := snapshotTree(t, e.root)

		code, out, errOut := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 5 {
			t.Fatalf("exit=%d want 5 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		if env["data"] != nil {
			t.Fatalf("failure data must be null: %v", env)
		}
		if got := envelopeErrorCode(t, env); got != errs.CodePolicyRefused {
			t.Fatalf("code=%s want policy.refused", got)
		}
		orphanDetailsEqual(t, envelopeErrorDetails(t, env), map[string]any{
			"operation": "remove",
			"reason":    "target_limit_exceeded",
		})
		if warnings := orphanWarningEntries(t, env); len(warnings) != 0 {
			t.Fatalf("planner refusal warnings=%v want none (no backup warning)", warnings)
		}
		if strings.Contains(errOut, "remove --orphans plan") || strings.Contains(out, "remove --orphans plan") {
			t.Fatalf("planner refusal emitted preview: out=%q err=%q", out, errOut)
		}
		if strings.Contains(out+errOut, "p000") || strings.Contains(out+errOut, "p256") {
			t.Fatalf("planner refusal echoed raw target names: out=%q err=%q", out, errOut)
		}
		if runner.callCount() != 2 {
			t.Fatalf("runner calls=%d want 2", runner.callCount())
		}
		if stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("planner refusal side effects stdin=%d elev=%d logger=%d",
				stdin.readCount(), e.elev.callCount(), sink.factoryCount())
		}
		if _, err := os.Lstat(logsTestPaths(t, e).LogsDir); !os.IsNotExist(err) {
			t.Fatalf("planner refusal created logs dir: %v", err)
		}
		assertTreeUnchanged(t, "planner target refusal", before, snapshotTree(t, e.root))
	})

	t.Run("256 candidates boundary proceeds in one elevation request", func(t *testing.T) {
		_, names, runner, cfg := independentCandidateFixture(t, 256)
		e := orphanAppEnv(t)
		installOrphanFixture(e, cfg, runner)
		stdin := newOrphanTrackingReader("y\n")
		e.deps.Stdin = stdin

		code, out, errOut := e.run("--json", "--yes", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		data := decodeEnvelope(t, out)["data"].(map[string]any)
		removed := data["changes"].(map[string]any)["removed"].([]any)
		if len(removed) != 256 {
			t.Fatalf("changes.removed len=%d want 256", len(removed))
		}
		for i, want := range names {
			item := removed[i].(map[string]any)
			if item["name"] != want || item["version"] != "1.0-1" || item["source"] != nil {
				t.Fatalf("removed[%d]=%v want %s", i, item, want)
			}
		}
		if e.elev.callCount() != 1 {
			t.Fatalf("elevation calls=%d want 1 (no batching/splitting)", e.elev.callCount())
		}
		req := e.elev.calls[0]
		if req.Action != elevation.ActionRemove || !reflect.DeepEqual(req.Operands, names) {
			t.Fatalf("elevation request action=%q operands(len=%d)=%v want %v",
				req.Action, len(req.Operands), req.Operands[:minIntIndependent(4, len(req.Operands))], names[:4])
		}
		if runner.callCount() != 4 {
			t.Fatalf("runner calls=%d want 4", runner.callCount())
		}
		if stdin.readCount() != 0 {
			t.Fatalf("--yes read stdin %d times", stdin.readCount())
		}
	})

	t.Run("direct helper defense synthetic over 64KiB and over target count", func(t *testing.T) {
		// 256 max-length valid remove names fit the 64 KiB budget and are
		// accepted by direct request validation.
		boundary := make([]string, 0, 256)
		for i := 0; i < 256; i++ {
			prefix := fmt.Sprintf("b%03d", i)
			boundary = append(boundary, prefix+strings.Repeat("z", 255-len(prefix)))
		}
		if _, err := elevation.NewRequest(elevation.ActionRemove, boundary...); err != nil {
			t.Fatalf("direct helper rejected valid 256-name boundary: %v", err)
		}

		// 258 max-length synthetic names exceed both count and total bytes.
		over := make([]string, 0, 258)
		total := 0
		for i := 0; i < 258; i++ {
			prefix := fmt.Sprintf("s%03d", i)
			name := prefix + strings.Repeat("q", 255-len(prefix))
			over = append(over, name)
			total += len(name)
		}
		if total <= 65536 {
			t.Fatalf("synthetic remove names total=%d, want >65536", total)
		}
		_, err := elevation.NewRequest(elevation.ActionRemove, over...)
		if err == nil {
			t.Fatal("direct helper accepted over-limit synthetic remove names")
		}
		fail := mapError(err)
		if fail == nil || fail.err.Code != errs.CodeHelperRejected || fail.exit != 5 {
			t.Fatalf("mapped helper defense failure=%#v want helper.rejected exit 5", fail)
		}
		if len(fail.err.Details) != 0 {
			t.Fatalf("helper defense leaked details: %v", fail.err.Details)
		}
		if strings.Contains(fail.err.Message, "s000") || strings.Contains(fail.err.Message, strings.Repeat("q", 16)) {
			t.Fatalf("helper defense error echoed synthetic names: %q", fail.err.Message)
		}

		// 128 syntactically valid install operands each below per-operand
		// limits exceed only the 64 KiB total operand cap (count <= 256).
		repo := strings.Repeat("r", 64)
		version := strings.Repeat("v", 255)
		installOperands := make([]string, 0, 128)
		total = 0
		for i := 0; i < 128; i++ {
			prefix := fmt.Sprintf("p%03d", i)
			name := prefix + strings.Repeat("a", 255-len(prefix))
			operand := repo + "/" + name + "=" + version
			installOperands = append(installOperands, operand)
			total += len(operand)
		}
		if total <= 65536 {
			t.Fatalf("synthetic install operands total=%d, want >65536", total)
		}
		if _, err := elevation.NewRequest(elevation.ActionInstall, installOperands[0]); err != nil {
			t.Fatalf("single synthetic install operand rejected: %v", err)
		}
		_, err = elevation.NewRequest(elevation.ActionInstall, installOperands...)
		if err == nil {
			t.Fatal("direct helper accepted valid-count operands over 64 KiB total")
		}
		fail = mapError(err)
		if fail == nil || fail.err.Code != errs.CodeHelperRejected || fail.exit != 5 {
			t.Fatalf("mapped 64KiB helper defense failure=%#v", fail)
		}
		if len(fail.err.Details) != 0 {
			t.Fatalf("64KiB helper defense leaked details: %v", fail.err.Details)
		}
		if strings.Contains(fail.err.Message, installOperands[0]) {
			t.Fatalf("64KiB helper defense echoed operand: %q", fail.err.Message)
		}
	})
}

func minIntIndependent(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestIndependentOrphansPermissionTTYAndOutputStreams(t *testing.T) {
	t.Run("preflight permission maps environment.permission before queries", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("preflight permission denial requires an unprivileged euid")
		}
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		syncPath := filepath.Join(db, "sync", "core.db")
		if err := os.Chmod(syncPath, 0); err != nil {
			t.Fatalf("chmod sync db: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(syncPath, 0o600) })
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: orphanStandardQii(),
			SlqStdout: orphanSlqFixture("app", "lib"),
		})
		loaderCalls := orphanConfigLoaderCounter(e, cfg, nil)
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
		if env["data"] != nil {
			t.Fatalf("failure data must be null: %v", env)
		}
		if got := envelopeErrorCode(t, env); got != errs.CodeEnvironmentPermission {
			t.Fatalf("code=%s want environment.permission", got)
		}
		details := envelopeErrorDetails(t, env)
		if !reflect.DeepEqual(details, map[string]any{
			"operation": "remove",
			"reason":    "orphan_preflight_permission",
		}) {
			t.Fatalf("details=%v", details)
		}
		if *loaderCalls != 1 {
			t.Fatalf("config loader calls=%d want 1", *loaderCalls)
		}
		if runner.callCount() != 0 {
			t.Fatalf("runner calls=%d want 0", runner.callCount())
		}
		if stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("permission refusal side effects stdin=%d elev=%d logger=%d",
				stdin.readCount(), e.elev.callCount(), sink.factoryCount())
		}
		if strings.Contains(out+errOut, db) {
			t.Fatalf("permission failure leaked DB path %q: out=%q err=%q", db, out, errOut)
		}
		if strings.Contains(errOut, "remove --orphans plan") {
			t.Fatalf("permission failure emitted preview: %q", errOut)
		}
		if _, err := os.Lstat(logsTestPaths(t, e).LogsDir); !os.IsNotExist(err) {
			t.Fatalf("permission refusal created logs dir: %v", err)
		}
		assertTreeUnchanged(t, "preflight permission", before, snapshotTree(t, e.root))
	})

	realGateCases := []struct {
		name   string
		stdin  bool
		stdout bool
		stderr bool
		opts   []string
		noOp   bool
	}{
		{"stdin not tty", false, true, true, []string{"--yes"}, false},
		{"stderr not tty", true, true, false, []string{"--yes"}, false},
		{"no-input on tty", true, true, true, []string{"--yes", "--no-input"}, false},
		{"no-op non-tty still refused", false, true, true, []string{"--yes"}, true},
	}
	for _, tc := range realGateCases {
		t.Run("real gate "+tc.name, func(t *testing.T) {
			e := orphanAppEnv(t)
			e.deps.TTY.Stdin = tc.stdin
			e.deps.TTY.Stdout = tc.stdout
			e.deps.TTY.Stderr = tc.stderr
			var runner *orphanAppRunner
			var loaderCalls *int
			if tc.noOp {
				db := orphanDBFixture(t, "core")
				orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
				cfg := orphanConfigFixture(t, db, []string{"core"})
				qii := orphanQiiFixture(
					orphanQiiBlock("app", "1.0-1", "x86_64", orphanExplicitReason(), "lib", "app=1.0-1", "None", "None"),
					orphanQiiBlock("lib", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib=1.0-1", "None", "None"),
				)
				runner = newOrphanAppRunner(orphanSnapshotFixture{
					QiiStdout: qii,
					SlqStdout: orphanSlqFixture("app", "lib"),
				})
				loaderCalls = orphanConfigLoaderCounter(e, cfg, nil)
				e.deps.OrphanRunner = runner
			} else {
				_, cfg, r := independentFreshStandardFixture(t)
				runner = r
				loaderCalls = orphanConfigLoaderCounter(e, cfg, nil)
				e.deps.OrphanRunner = runner
			}
			stdin := newOrphanTrackingReader("y\n")
			e.deps.Stdin = stdin
			sink := &orphanLogSink{}
			sink.install(e)
			before := snapshotTree(t, e.root)
			argv := append([]string{"--json"}, tc.opts...)
			argv = append(argv, "remove", "--orphans")

			code, out, errOut := e.run(argv...)
			if code != 5 {
				t.Fatalf("exit=%d want 5 out=%q err=%q", code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			if env["data"] != nil {
				t.Fatalf("failure data must be null: %v", env)
			}
			if got := envelopeErrorCode(t, env); got != errs.CodePolicyUnattendedUnsupported {
				t.Fatalf("code=%s want policy.unattended_unsupported", got)
			}
			details := envelopeErrorDetails(t, env)
			if len(details) == 0 {
				t.Fatalf("unattended refusal missing bounded details")
			}
			if *loaderCalls != 0 {
				t.Fatalf("strict config loader calls=%d want 0 before TTY gate", *loaderCalls)
			}
			if runner.callCount() != 0 {
				t.Fatalf("runner calls=%d want 0 before TTY gate", runner.callCount())
			}
			if stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
				t.Fatalf("TTY gate side effects stdin=%d elev=%d logger=%d",
					stdin.readCount(), e.elev.callCount(), sink.factoryCount())
			}
			if strings.Contains(errOut, "remove --orphans plan") || strings.Contains(errOut, "Apply remove plan") {
				t.Fatalf("TTY gate emitted preview/prompt: %q", errOut)
			}
			if _, err := os.Lstat(logsTestPaths(t, e).LogsDir); !os.IsNotExist(err) {
				t.Fatalf("TTY gate created logs dir: %v", err)
			}
			assertTreeUnchanged(t, "TTY gate", before, snapshotTree(t, e.root))
		})
	}

	streamFixture := func(t *testing.T) (*testEnv, *orphanAppRunner, *orphanTrackingReader, *orphanLogSink) {
		t.Helper()
		e := orphanAppEnv(t)
		_, cfg, runner := independentFreshStandardFixture(t)
		installOrphanFixture(e, cfg, runner)
		stdin := newOrphanTrackingReader("y\n")
		e.deps.Stdin = stdin
		sink := &orphanLogSink{}
		sink.install(e)
		return e, runner, stdin, sink
	}
	standardPreview := func(digest string) string {
		return "remove --orphans plan " + digest + "\n" +
			"include_foreign=false include_optional=false keep=none\n" +
			"will remove (1):\n" +
			"  lib 1.0-1 classification=seed reason=dependency foreign=false optional=false optional_of=- required_by=-\n" +
			"protected (1):\n" +
			"  app 1.0-1 reasons=explicit required_by=- optional_of=-\n" +
			"hold exclusions: none\n" +
			"backup: modified backup files may be saved as .pacsave during removal\n"
	}
	const backupWarning = "pscku: warning: modified backup files may be saved as .pacsave during removal [remove.backup_files]\n"

	t.Run("JSON real writes only envelope stdout while preview prompt warnings stderr", func(t *testing.T) {
		e, runner, stdin, sink := streamFixture(t)
		code, out, errOut := e.run("--json", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		digest := independentPreviewDigest(t, errOut)
		prompt := "Apply remove plan " + digest + "? [y/N] "
		if !strings.HasPrefix(errOut, standardPreview(digest)+prompt) {
			t.Fatalf("stderr prefix=%q want preview then prompt %q", errOut, standardPreview(digest)+prompt)
		}
		if !strings.HasSuffix(errOut, backupWarning) {
			t.Fatalf("stderr suffix missing warning: %q", errOut)
		}
		env := decodeEnvelope(t, out)
		data := env["data"].(map[string]any)
		if data["completed"] != true || data["dry_run"] != false || data["operation"] != "remove" {
			t.Fatalf("completed data=%v", data)
		}
		if strings.Contains(out, "remove --orphans plan") || strings.Contains(out, "Apply remove plan") ||
			strings.Contains(out, "pscku: warning:") {
			t.Fatalf("JSON stdout contains preview/prompt/warning: %q", out)
		}
		if e.elev.callCount() != 1 || !reflect.DeepEqual(e.elev.calls[0].Operands, []string{"lib"}) {
			t.Fatalf("elevation=%+v", e.elev.calls)
		}
		if runner.callCount() != 4 || stdin.readCount() == 0 || sink.factoryCount() != 1 {
			t.Fatalf("streams side effects runner=%d stdin=%d logger=%d",
				runner.callCount(), stdin.readCount(), sink.factoryCount())
		}
	})

	t.Run("human real preview stderr and stdout empty", func(t *testing.T) {
		e, runner, stdin, sink := streamFixture(t)
		code, out, errOut := e.run("remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		if out != "" {
			t.Fatalf("human real success wrote stdout: %q", out)
		}
		digest := independentPreviewDigest(t, errOut)
		prompt := "Apply remove plan " + digest + "? [y/N] "
		if !strings.HasPrefix(errOut, standardPreview(digest)+prompt) {
			t.Fatalf("stderr prefix=%q want preview then prompt", errOut)
		}
		if !strings.HasSuffix(errOut, backupWarning) {
			t.Fatalf("stderr suffix missing warning: %q", errOut)
		}
		if e.elev.callCount() != 1 || !reflect.DeepEqual(e.elev.calls[0].Operands, []string{"lib"}) {
			t.Fatalf("elevation=%+v", e.elev.calls)
		}
		if runner.callCount() != 4 || stdin.readCount() == 0 || sink.factoryCount() != 1 {
			t.Fatalf("human real side effects runner=%d stdin=%d logger=%d",
				runner.callCount(), stdin.readCount(), sink.factoryCount())
		}
	})

	t.Run("non-TTY dry-run preview stdout no prompt and warning stderr", func(t *testing.T) {
		e := newTestEnv(t) // all TTY flags false
		_, cfg, runner := independentFreshStandardFixture(t)
		installOrphanFixture(e, cfg, runner)
		stdin := newOrphanTrackingReader("y\n")
		e.deps.Stdin = stdin
		sink := &orphanLogSink{}
		sink.install(e)

		code, out, errOut := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("JSON dry-run exit=%d out=%q err=%q", code, out, errOut)
		}
		digest := decodeEnvelope(t, out)["data"].(map[string]any)["plan_digest"].(string)
		if errOut != backupWarning {
			t.Fatalf("JSON dry-run stderr=%q want warning only", errOut)
		}
		if strings.Contains(out, "remove --orphans plan") || strings.Contains(out, "Apply remove plan") {
			t.Fatalf("JSON dry-run stdout polluted: %q", out)
		}
		assertOrphanQueries(t, runner, 1)

		code, out, errOut = e.run("--dry-run", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("human dry-run exit=%d out=%q err=%q", code, out, errOut)
		}
		if out != standardPreview(digest) {
			t.Fatalf("human dry-run preview=%q want %q", out, standardPreview(digest))
		}
		if errOut != backupWarning {
			t.Fatalf("human dry-run stderr=%q want warning only", errOut)
		}
		if strings.Contains(out+errOut, "Apply remove plan") {
			t.Fatalf("non-TTY dry-run prompted: out=%q err=%q", out, errOut)
		}
		if stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("non-TTY dry-run side effects stdin=%d elev=%d logger=%d",
				stdin.readCount(), e.elev.callCount(), sink.factoryCount())
		}
		assertOrphanQueries(t, runner, 2)
	})

	t.Run("real mutation requires stdin and stderr TTY but not stdout TTY", func(t *testing.T) {
		e := orphanAppEnv(t)
		e.deps.TTY.Stdout = false
		_, cfg, runner := independentFreshStandardFixture(t)
		installOrphanFixture(e, cfg, runner)
		stdin := newOrphanTrackingReader("y\n")
		e.deps.Stdin = stdin
		sink := &orphanLogSink{}
		sink.install(e)

		code, out, errOut := e.run("--json", "--yes", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		data := decodeEnvelope(t, out)["data"].(map[string]any)
		if data["completed"] != true || data["dry_run"] != false || data["operation"] != "remove" {
			t.Fatalf("completed data=%v", data)
		}
		if strings.Contains(errOut, "Apply remove plan") {
			t.Fatalf("--yes prompted: %q", errOut)
		}
		if e.elev.callCount() != 1 || !reflect.DeepEqual(e.elev.calls[0].Operands, []string{"lib"}) {
			t.Fatalf("elevation=%+v", e.elev.calls)
		}
		if runner.callCount() != 4 || stdin.readCount() != 0 || sink.factoryCount() != 1 {
			t.Fatalf("stdout-nonTTY side effects runner=%d stdin=%d logger=%d",
				runner.callCount(), stdin.readCount(), sink.factoryCount())
		}
	})
}
