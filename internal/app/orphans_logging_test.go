package app

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"pscku/internal/elevation"
	"pscku/internal/errs"
	"pscku/internal/pacman"
)

func TestOrphansLoggingSuccessExactFieldsAndTargetCount(t *testing.T) {
	clock := newMutateTestClock(fixedNow)
	e := orphanAppEnv(t)
	e.deps.Now = clock.Now
	e.deps.AppVersion = mutateTestAppVersion
	e.deps.InvocationID = mutateTestInvocationID
	e.env["PSCKU_CANARY"] = "ORPHAN_LOG_CANARY_SECRET"
	db := orphanDBFixture(t, "core")
	orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
	cfg := orphanConfigFixture(t, db, []string{"core"})
	qii := orphanQiiFixture(
		orphanQiiBlock("app", "1.0-1", "x86_64", orphanExplicitReason(), "None", "app=1.0-1", "None", "None"),
		orphanQiiBlock("lib1", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib1=1.0-1", "None", "None"),
		orphanQiiBlock("lib2", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib2=1.0-1", "None", "None"),
		orphanQiiBlock("keeper", "1.0-1", "x86_64", orphanDependencyReason(), "None", "keeper=1.0-1", "None", "None"),
	)
	runner := newOrphanAppRunner(orphanSnapshotFixture{
		QiiStdout: qii,
		SlqStdout: orphanSlqFixture("app", "keeper", "lib1", "lib2"),
	})
	installOrphanFixture(e, cfg, runner)
	sink := &orphanLogSink{}
	sink.install(e)
	e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
		clock.Advance(250 * time.Millisecond)
		return elevation.Result{ExitCode: 0}, nil
	}
	e.setStdin("")

	code, out, errOut := e.run("--json", "--yes", "remove", "--orphans", "--keep", "keeper")
	if code != 0 {
		t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
	}
	env := decodeEnvelope(t, out)
	data := env["data"].(map[string]any)
	removed := data["changes"].(map[string]any)["removed"].([]any)
	if len(removed) != 2 || removed[0].(map[string]any)["name"] != "lib1" || removed[1].(map[string]any)["name"] != "lib2" {
		t.Fatalf("removed=%v", removed)
	}
	warnings := orphanWarningEntries(t, env)
	if len(warnings) != 1 || warnings[0]["code"] != "remove.backup_files" {
		t.Fatalf("unexpected warnings=%v", warnings)
	}
	if e.elev.callCount() != 1 {
		t.Fatalf("elevation calls=%d want 1", e.elev.callCount())
	}
	if got := e.elev.calls[0].Operands; len(got) != 2 || got[0] != "lib1" || got[1] != "lib2" {
		t.Fatalf("elevation operands=%v", got)
	}
	if sink.factoryCount() != 1 {
		t.Fatalf("logger factory calls=%d want 1", sink.factoryCount())
	}
	if sink.auditText() != "" {
		t.Fatalf("audit sink received mutation records: %q", sink.auditText())
	}
	recs := sink.records(t)
	if len(recs) != 4 {
		t.Fatalf("records=%d want 4: %v", len(recs), recs)
	}
	wantEvents := []string{"command.start", "transaction.start", "transaction.finish", "command.finish"}
	for i, want := range wantEvents {
		if recs[i]["event"] != want {
			t.Fatalf("record %d event=%v want %s", i, recs[i]["event"], want)
		}
		mutateTestAssertEnvelope(t, recs[i], want, i+1, "INFO")
		if recs[i]["target_count"] != float64(2) {
			t.Fatalf("record %d target_count=%v want 2", i, recs[i]["target_count"])
		}
	}
	mutateTestExactKeys(t, recs[0], "operation", "target_count")
	mutateTestExactKeys(t, recs[1], "operation", "backend", "target_count")
	mutateTestExactKeys(t, recs[2], "operation", "backend", "target_count", "result", "duration_ms", "exit_code")
	mutateTestExactKeys(t, recs[3], "operation", "target_count", "result", "duration_ms")
	for i := range recs {
		if recs[i]["operation"] != "remove" {
			t.Fatalf("record %d operation=%v", i, recs[i]["operation"])
		}
	}
	if recs[1]["backend"] != "pacman" || recs[2]["backend"] != "pacman" {
		t.Fatalf("transaction backend wrong: %v / %v", recs[1]["backend"], recs[2]["backend"])
	}
	if recs[2]["result"] != "success" || recs[3]["result"] != "success" ||
		recs[2]["duration_ms"] != float64(250) || recs[3]["duration_ms"] != float64(250) ||
		recs[2]["exit_code"] != float64(0) {
		t.Fatalf("finish fields wrong: %v / %v", recs[2], recs[3])
	}
	raw := sink.opText() + sink.auditText()
	for _, forbidden := range []string{
		"lib1", "lib2", "keeper", "target_names", "orphan", "foreign", "optional",
		"ORPHAN_LOG_CANARY_SECRET", "PSCKU_CANARY",
	} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("log leaked %q: %s", forbidden, raw)
		}
	}
}

func TestOrphansLoggingPreBoundarySilenceAndNoArtifacts(t *testing.T) {
	t.Run("dry-run success", func(t *testing.T) {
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
		before := snapshotTree(t, e.root)
		code, _, errOut := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 err=%q", code, errOut)
		}
		assertOrphanLogsSilent(t, e, sink, before)
		if e.elev.callCount() != 0 {
			t.Fatalf("dry-run elevation calls=%d", e.elev.callCount())
		}
	})

	t.Run("real no-op", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		qii := orphanQiiFixture(
			orphanQiiBlock("app", "1.0-1", "x86_64", orphanExplicitReason(), "lib", "app=1.0-1", "None", "None"),
			orphanQiiBlock("lib", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib=1.0-1", "None", "None"),
		)
		runner := newOrphanAppRunner(orphanSnapshotFixture{QiiStdout: qii, SlqStdout: orphanSlqFixture("app", "lib")})
		installOrphanFixture(e, cfg, runner)
		sink := &orphanLogSink{}
		sink.install(e)
		before := snapshotTree(t, e.root)
		code, _, errOut := e.run("--json", "--yes", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 err=%q", code, errOut)
		}
		assertOrphanLogsSilent(t, e, sink, before)
		if e.elev.callCount() != 0 {
			t.Fatalf("no-op elevation calls=%d", e.elev.callCount())
		}
	})

	t.Run("confirmation decline", func(t *testing.T) {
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
		e.setStdin("n\n")
		before := snapshotTree(t, e.root)
		code, _, _ := e.run("--json", "remove", "--orphans")
		if code != 5 {
			t.Fatalf("decline exit=%d want 5", code)
		}
		assertOrphanLogsSilent(t, e, sink, before)
		if e.elev.callCount() != 0 {
			t.Fatalf("decline elevation calls=%d", e.elev.callCount())
		}
	})

	t.Run("non-TTY refusal", func(t *testing.T) {
		e := orphanAppEnv(t)
		e.deps.TTY.Stdin = false
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner()
		installOrphanFixture(e, cfg, runner)
		sink := &orphanLogSink{}
		sink.install(e)
		before := snapshotTree(t, e.root)
		code, _, _ := e.run("--json", "--yes", "remove", "--orphans")
		if code != 5 {
			t.Fatalf("non-TTY exit=%d want 5", code)
		}
		assertOrphanLogsSilent(t, e, sink, before)
		if runner.callCount() != 0 || e.elev.callCount() != 0 {
			t.Fatalf("non-TTY side effects")
		}
	})

	t.Run("euid0 dry-run", func(t *testing.T) {
		e := orphanAppEnv(t)
		e.euid = 0
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner()
		installOrphanFixture(e, cfg, runner)
		sink := &orphanLogSink{}
		sink.install(e)
		before := snapshotTree(t, e.root)
		code, _, _ := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 5 {
			t.Fatalf("euid0 exit=%d want 5", code)
		}
		assertOrphanLogsSilent(t, e, sink, before)
	})

	t.Run("root with orphans applicability", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner()
		installOrphanFixture(e, cfg, runner)
		sink := &orphanLogSink{}
		sink.install(e)
		before := snapshotTree(t, e.root)
		code, _, _ := e.run("--json", "--dry-run", "remove", "--orphans", "--root", t.TempDir())
		if code != 2 {
			t.Fatalf("root+orphans exit=%d want 2", code)
		}
		assertOrphanLogsSilent(t, e, sink, before)
	})

	t.Run("digest mismatch", func(t *testing.T) {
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
		before := snapshotTree(t, e.root)
		code, _, _ := e.run("--json", "--plan-digest", "sha256:"+strings.Repeat("0", 64), "remove", "--orphans")
		if code != 5 {
			t.Fatalf("digest mismatch exit=%d want 5", code)
		}
		assertOrphanLogsSilent(t, e, sink, before)
		if e.elev.callCount() != 0 {
			t.Fatalf("digest mismatch elevation calls=%d", e.elev.callCount())
		}
	})

	t.Run("second snapshot failure", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner()
		runner.fn = func(ctx context.Context, callIndex int, name string, args ...string) (pacman.Result, error) {
			if callIndex >= 2 {
				return pacman.Result{ExitCode: 1}, nil
			}
			if callIndex == 0 {
				return pacman.Result{Stdout: orphanStandardQii()}, nil
			}
			return pacman.Result{Stdout: orphanSlqFixture("app", "lib")}, nil
		}
		installOrphanFixture(e, cfg, runner)
		sink := &orphanLogSink{}
		sink.install(e)
		before := snapshotTree(t, e.root)
		code, _, _ := e.run("--json", "--yes", "remove", "--orphans")
		if code != 5 {
			t.Fatalf("revalidation failure exit=%d want 5", code)
		}
		assertOrphanLogsSilent(t, e, sink, before)
		if e.elev.callCount() != 0 {
			t.Fatalf("revalidation failure elevation calls=%d", e.elev.callCount())
		}
	})

	t.Run("preflight and query failure", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core", "extra"})
		runner := newOrphanAppRunner()
		installOrphanFixture(e, cfg, runner)
		sink := &orphanLogSink{}
		sink.install(e)
		before := snapshotTree(t, e.root)
		code, _, _ := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 3 {
			t.Fatalf("preflight failure exit=%d want 3", code)
		}
		assertOrphanLogsSilent(t, e, sink, before)
	})

	t.Run("invalid keep usage", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner()
		installOrphanFixture(e, cfg, runner)
		sink := &orphanLogSink{}
		sink.install(e)
		before := snapshotTree(t, e.root)
		code, _, _ := e.run("--json", "--dry-run", "remove", "--orphans", "--keep=-x")
		if code != 2 {
			t.Fatalf("invalid keep exit=%d want 2", code)
		}
		assertOrphanLogsSilent(t, e, sink, before)
	})
}

func assertOrphanLogsSilent(t *testing.T, e *testEnv, sink *orphanLogSink, before map[string]string) {
	t.Helper()
	if sink.factoryCount() != 0 {
		t.Fatalf("logger factory calls=%d want 0", sink.factoryCount())
	}
	if sink.opText() != "" || sink.auditText() != "" {
		t.Fatalf("logs written on excluded path: op=%q audit=%q", sink.opText(), sink.auditText())
	}
	logsDir := logsTestPaths(t, e).LogsDir
	if _, err := os.Lstat(logsDir); !os.IsNotExist(err) {
		t.Fatalf("excluded path created logs dir %q: %v", logsDir, err)
	}
	assertTreeUnchanged(t, "excluded orphan path", before, snapshotTree(t, e.root))
}

func TestOrphansLoggingPostBoundaryFinishAndNonFatal(t *testing.T) {
	t.Run("elevation run error emits finish records once", func(t *testing.T) {
		clock := newMutateTestClock(fixedNow)
		e := orphanAppEnv(t)
		e.deps.Now = clock.Now
		e.deps.AppVersion = mutateTestAppVersion
		e.deps.InvocationID = mutateTestInvocationID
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
			clock.Advance(80 * time.Millisecond)
			return elevation.Result{ExitCode: -1}, &elevation.Error{
				Kind: elevation.ErrCanceled, Code: errs.CodeCancelled,
				Exit: errs.ExitPolicy, Op: "elevate", ProcessExit: -1,
			}
		}
		code, out, errOut := e.run("--json", "--yes", "remove", "--orphans")
		if code != 5 {
			t.Fatalf("exit=%d want 5 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeCancelled {
			t.Fatalf("code=%s", got)
		}
		recs := sink.records(t)
		if len(recs) != 4 {
			t.Fatalf("records=%d want 4: %v", len(recs), recs)
		}
		mutateTestAssertEnvelope(t, recs[2], "transaction.finish", 3, "WARN")
		mutateTestAssertEnvelope(t, recs[3], "command.finish", 4, "WARN")
		if recs[2]["result"] != "cancelled" || recs[2]["error_code"] != errs.CodeCancelled ||
			recs[3]["result"] != "cancelled" || recs[3]["error_code"] != errs.CodeCancelled {
			t.Fatalf("finish failure mapping wrong: %v / %v", recs[2], recs[3])
		}
		if got := mutateTestInt(t, recs[2], "duration_ms"); got != 80 {
			t.Fatalf("transaction duration=%d want 80", got)
		}
		if got := mutateTestInt(t, recs[3], "duration_ms"); got != 80 {
			t.Fatalf("command duration=%d want 80", got)
		}
	})

	t.Run("logger factory failure and sink failures are non-fatal", func(t *testing.T) {
		cases := []struct {
			name  string
			setup func(*orphanLogSink)
		}{
			{"factory error", func(s *orphanLogSink) { s.factoryErr = errors.New("factory secret") }},
			{"write error", func(s *orphanLogSink) { s.writeErr = errors.New("write secret") }},
			{"short writer", func(s *orphanLogSink) { s.shortWrite = true }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := orphanAppEnv(t)
				e.deps.AppVersion = mutateTestAppVersion
				e.deps.InvocationID = mutateTestInvocationID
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
				tc.setup(sink)
				code, out, errOut := e.run("--json", "--yes", "remove", "--orphans")
				if code != 0 {
					t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
				}
				env := decodeEnvelope(t, out)
				if env["ok"] != true {
					t.Fatalf("envelope not success: %v", env)
				}
				data := env["data"].(map[string]any)
				if data["completed"] != true || data["dry_run"] != false {
					t.Fatalf("completed data=%v", data)
				}
				if e.elev.callCount() != 1 {
					t.Fatalf("elevation calls=%d want 1", e.elev.callCount())
				}
				if tc.name == "factory error" {
					if sink.factoryCount() != 1 {
						t.Fatalf("factory calls=%d want 1", sink.factoryCount())
					}
					if sink.opText() != "" || sink.auditText() != "" {
						t.Fatalf("factory failure wrote logs")
					}
				}
				if strings.Contains(out+errOut, "factory secret") || strings.Contains(out+errOut, "write secret") {
					t.Fatalf("raw logging error leaked: out=%q err=%q", out, errOut)
				}
			})
		}
	})

	t.Run("post-boundary failure with logging failure keeps result failure", func(t *testing.T) {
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
		sink.writeErr = errors.New("sink failure secret")
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			return elevation.Result{ExitCode: 9}, nil
		}
		code, out, errOut := e.run("--json", "--yes", "remove", "--orphans")
		if code != 1 {
			t.Fatalf("exit=%d want 1 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeTransactionFailed {
			t.Fatalf("code=%s", got)
		}
		if strings.Contains(out+errOut, "sink failure secret") {
			t.Fatalf("raw sink failure leaked")
		}
		if e.elev.callCount() != 1 {
			t.Fatalf("elevation calls=%d", e.elev.callCount())
		}
	})
}
