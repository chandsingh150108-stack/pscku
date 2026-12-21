package app

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestIndependentOrphansJSONShapeOrderAndOrdinaryCompatibility(t *testing.T) {
	t.Run("dry-run rich JSON exact additive orphans and freshness", func(t *testing.T) {
		e := orphanAppEnv(t)
		f := newIndependentRichFixture(t)
		f.install(e)
		stdin := newOrphanTrackingReader("y\n")
		e.deps.Stdin = stdin
		sink := &orphanLogSink{}
		sink.install(e)
		argv := append([]string{"--json", "--dry-run"}, independentRichArgs()...)
		argv = append(argv, "remove", "--orphans")
		code, out, errOut := e.run(argv...)
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		if env["ok"] != true || env["command"] != "remove" || env["error"] != nil {
			t.Fatalf("envelope=%v", env)
		}
		data, ok := env["data"].(map[string]any)
		if !ok {
			t.Fatalf("data=%T", env["data"])
		}
		if _, hasOrphans := data["orphans"]; !hasOrphans {
			t.Fatalf("dry-run missing orphans: %v", data)
		}
		ordered := independentDecodeOrderedJSON(t, out)
		independentAssertObjectFields(t, ordered, []any{"data"},
			"dry_run", "operation", "plan_digest", "requires_confirmation", "requires_review",
			"changes", "manual_effect_flags", "freshness", "orphans")
		independentAssertObjectFields(t, ordered, []any{"data", "changes"}, "install", "upgrade", "remove")
		independentAssertObjectFields(t, ordered, []any{"data", "changes", "remove", 0}, "name", "version", "source", "action")
		independentAssertObjectFields(t, ordered, []any{"data", "freshness", 0},
			"source", "offline", "stale", "fetched_at", "revision", "age_seconds")
		independentAssertObjectFields(t, ordered, []any{"data", "freshness", 0, "source"}, "kind", "id")
		independentAssertObjectFields(t, ordered, []any{"data", "orphans"},
			"include_foreign", "include_optional", "keep", "no_op", "candidates", "protected")
		independentAssertObjectFields(t, ordered, []any{"data", "orphans", "candidates", 0},
			"name", "version", "classification", "reason", "foreign", "optional", "optional_of", "required_by")
		independentAssertObjectFields(t, ordered, []any{"data", "orphans", "protected", 0},
			"name", "version", "reasons", "required_by", "optional_of")

		digest, _ := data["plan_digest"].(string)
		if !orphanDigestRE.MatchString(digest) {
			t.Fatalf("plan_digest=%q", digest)
		}
		if data["dry_run"] != true || data["operation"] != "remove" ||
			data["requires_confirmation"] != true || data["requires_review"] != false {
			t.Fatalf("dry-run fields=%v", data)
		}
		if !reflect.DeepEqual(data["manual_effect_flags"], []any{"hooks", "scriptlets", ".pacnew", "reboot"}) {
			t.Fatalf("manual_effect_flags=%v", data["manual_effect_flags"])
		}
		changes, ok := data["changes"].(map[string]any)
		if !ok {
			t.Fatalf("changes=%T", data["changes"])
		}
		if !reflect.DeepEqual(changes["install"], []any{}) || !reflect.DeepEqual(changes["upgrade"], []any{}) {
			t.Fatalf("empty change arrays install=%#v upgrade=%#v", changes["install"], changes["upgrade"])
		}
		if !reflect.DeepEqual(changes["remove"], independentRichDryRunRemoved()) {
			t.Fatalf("changes.remove=%#v", changes["remove"])
		}
		wantFresh := []any{
			map[string]any{
				"source":  map[string]any{"kind": "official", "id": "extra"},
				"offline": false, "stale": false,
				"fetched_at": "2026-12-19T10:00:00Z", "revision": nil, "age_seconds": float64(86400),
			},
			map[string]any{
				"source":  map[string]any{"kind": "official", "id": "core"},
				"offline": false, "stale": true,
				"fetched_at": "2026-12-19T09:59:59Z", "revision": nil, "age_seconds": float64(86401),
			},
		}
		if !reflect.DeepEqual(data["freshness"], wantFresh) {
			t.Fatalf("freshness=%#v want %#v", data["freshness"], wantFresh)
		}
		if !reflect.DeepEqual(data["orphans"], independentRichOrphansOutput()) {
			t.Fatalf("orphans=%#v want %#v", data["orphans"], independentRichOrphansOutput())
		}
		warnings := orphanWarningEntries(t, env)
		if len(warnings) != len(independentRichWarningCodes()) {
			t.Fatalf("warnings=%v", warnings)
		}
		for i, code := range independentRichWarningCodes() {
			if warnings[i]["code"] != code {
				t.Fatalf("warning[%d] code=%v want %s", i, warnings[i]["code"], code)
			}
		}
		if errOut != independentRichWarningsStderr() {
			t.Fatalf("stderr=%q want %q", errOut, independentRichWarningsStderr())
		}
		if strings.Contains(out+errOut, "planner.orphan.") {
			t.Fatalf("internal planner.orphan diagnostic leaked: out=%q err=%q", out, errOut)
		}
		assertOrphanQueries(t, f.runner, 1)
		if stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("dry-run side effects stdin=%d elevation=%d logger=%d",
				stdin.readCount(), e.elev.callCount(), sink.factoryCount())
		}

		// Repeated invocation is byte-identical and keeps identical digest.
		code2, out2, errOut2 := e.run(argv...)
		if code2 != 0 || out2 != out || errOut2 != errOut {
			t.Fatalf("repeated dry-run not byte-identical: code=%d\nout1=%q\nout2=%q\nerr1=%q\nerr2=%q",
				code2, out, out2, errOut, errOut2)
		}
		assertOrphanQueries(t, f.runner, 2)
	})

	t.Run("completed rich JSON has no freshness or plan_digest and exact orphans", func(t *testing.T) {
		e := orphanAppEnv(t)
		e.deps.AppVersion = "0.5.0-test"
		e.deps.InvocationID = "0123456789abcdef0123456789abcdef"
		f := newIndependentRichFixture(t)
		f.install(e)
		stdin := newOrphanTrackingReader("y\n")
		e.deps.Stdin = stdin
		sink := &orphanLogSink{}
		sink.install(e)
		argv := append([]string{"--json", "--yes"}, independentRichArgs()...)
		argv = append(argv, "remove", "--orphans")
		code, out, errOut := e.run(argv...)
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		if env["ok"] != true || env["command"] != "remove" {
			t.Fatalf("envelope=%v", env)
		}
		data, ok := env["data"].(map[string]any)
		if !ok {
			t.Fatalf("data=%T", env["data"])
		}
		if _, exists := data["freshness"]; exists {
			t.Fatalf("completed data has freshness: %v", data)
		}
		if _, exists := data["plan_digest"]; exists {
			t.Fatalf("completed data has top-level plan_digest: %v", data)
		}
		ordered := independentDecodeOrderedJSON(t, out)
		independentAssertObjectFields(t, ordered, []any{"data"},
			"dry_run", "operation", "completed", "changes", "manual_effect_flags", "orphans")
		independentAssertObjectFields(t, ordered, []any{"data", "changes"}, "installed", "upgraded", "removed")
		independentAssertObjectFields(t, ordered, []any{"data", "changes", "removed", 0}, "name", "version", "source")
		independentAssertObjectFields(t, ordered, []any{"data", "orphans"},
			"include_foreign", "include_optional", "keep", "no_op", "candidates", "protected")
		if data["dry_run"] != false || data["operation"] != "remove" || data["completed"] != true {
			t.Fatalf("completed fields=%v", data)
		}
		if !reflect.DeepEqual(data["manual_effect_flags"], []any{"hooks", "scriptlets", ".pacnew", "reboot"}) {
			t.Fatalf("manual_effect_flags=%v", data["manual_effect_flags"])
		}
		changes := data["changes"].(map[string]any)
		if !reflect.DeepEqual(changes["installed"], []any{}) || !reflect.DeepEqual(changes["upgraded"], []any{}) {
			t.Fatalf("completed empty arrays installed=%#v upgraded=%#v", changes["installed"], changes["upgraded"])
		}
		if !reflect.DeepEqual(changes["removed"], independentRichCompletedRemoved()) {
			t.Fatalf("changes.removed=%#v want %#v", changes["removed"], independentRichCompletedRemoved())
		}
		if !reflect.DeepEqual(data["orphans"], independentRichOrphansOutput()) {
			t.Fatalf("completed orphans=%#v want %#v", data["orphans"], independentRichOrphansOutput())
		}
		warnings := orphanWarningEntries(t, env)
		if len(warnings) != len(independentRichWarningCodes()) {
			t.Fatalf("warnings=%v", warnings)
		}
		for i, code := range independentRichWarningCodes() {
			if warnings[i]["code"] != code {
				t.Fatalf("warning[%d] code=%v want %s", i, warnings[i]["code"], code)
			}
		}
		// Real stdout carries only the single JSON envelope; preview and
		// warnings stay on stderr, and --yes suppresses the confirmation prompt.
		if strings.Contains(out, "remove --orphans plan ") || strings.Contains(out, "Apply remove plan") {
			t.Fatalf("preview/prompt leaked to JSON stdout: %q", out)
		}
		previewDigest := independentPreviewDigest(t, errOut)
		if errOut != independentRichPreview(previewDigest)+independentRichWarningsStderr() {
			t.Fatalf("real stderr=%q want preview then warnings", errOut)
		}
		if strings.Contains(errOut, "Apply remove plan") {
			t.Fatalf("--yes run prompted: %q", errOut)
		}
		if len(f.runner.recorded()) != 4 {
			t.Fatalf("runner calls=%d want 4", len(f.runner.recorded()))
		}
		assertOrphanQueries(t, f.runner, 2)
		if stdin.readCount() != 0 {
			t.Fatalf("--yes read stdin %d times", stdin.readCount())
		}
		if e.elev.callCount() != 1 {
			t.Fatalf("elevation calls=%d want 1", e.elev.callCount())
		}
		req := e.elev.calls[0]
		if req.Action != "remove" {
			t.Fatalf("elevation action=%q want remove", req.Action)
		}
		wantOperands := []string{"cyca", "cycb", "flib", "leaf", "lib", "tool"}
		if !reflect.DeepEqual(req.Operands, wantOperands) {
			t.Fatalf("elevation operands=%v want %v", req.Operands, wantOperands)
		}
		if sink.factoryCount() != 1 {
			t.Fatalf("logger factory calls=%d want 1", sink.factoryCount())
		}
		records := sink.records(t)
		if len(records) != 4 {
			t.Fatalf("log records=%d want 4: %v", len(records), records)
		}
		for i, event := range []string{"command.start", "transaction.start", "transaction.finish", "command.finish"} {
			if records[i]["event"] != event {
				t.Fatalf("log[%d] event=%v want %s (%v)", i, records[i]["event"], event, records[i])
			}
			if records[i]["operation"] != "remove" {
				t.Fatalf("log[%d] operation=%v want remove", i, records[i]["operation"])
			}
			if records[i]["target_count"] != float64(6) {
				t.Fatalf("log[%d] target_count=%v want 6", i, records[i]["target_count"])
			}
		}
		if strings.Contains(sink.opText()+sink.auditText(), "planner.orphan.") {
			t.Fatalf("internal planner.orphan diagnostic logged: %q", sink.opText())
		}
	})

	t.Run("ordinary remove fields remain byte-compatible without orphans", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		e.runner.fn = removeUpgradeRunner()

		code, out, errOut := e.run("--json", "--dry-run", "remove", "app")
		if code != 0 {
			t.Fatalf("ordinary dry-run exit=%d out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		data := env["data"].(map[string]any)
		if _, exists := data["orphans"]; exists {
			t.Fatalf("ordinary remove dry-run has orphans: %v", data)
		}
		if strings.Contains(out, `"orphans"`) {
			t.Fatalf("ordinary remove stdout has orphans: %q", out)
		}
		ordered := independentDecodeOrderedJSON(t, out)
		independentAssertObjectFields(t, ordered, []any{"data"},
			"dry_run", "operation", "plan_digest", "requires_confirmation", "requires_review",
			"changes", "manual_effect_flags", "freshness")
		independentAssertObjectFields(t, ordered, []any{"data", "changes"}, "install", "upgrade", "remove")
		independentAssertObjectFields(t, ordered, []any{"data", "changes", "remove", 0}, "name", "version", "source", "action")
		rem := data["changes"].(map[string]any)["remove"].([]any)[0].(map[string]any)
		if rem["name"] != "app" || rem["version"] != "1.0-1" || rem["action"] != "remove" || rem["source"] != nil {
			t.Fatalf("ordinary remove change=%v", rem)
		}
		if len(data["changes"].(map[string]any)["remove"].([]any)) != 1 {
			t.Fatalf("ordinary remove changes=%v", data["changes"])
		}
		if data["dry_run"] != true || data["operation"] != "remove" || data["requires_confirmation"] != true {
			t.Fatalf("ordinary dry-run fields=%v", data)
		}
		if _, hasFresh := data["freshness"].([]any); !hasFresh {
			t.Fatalf("ordinary dry-run freshness missing/non-array: %v", data["freshness"])
		}
		if _, hasDigest := data["plan_digest"].(string); !hasDigest {
			t.Fatalf("ordinary dry-run plan_digest missing")
		}

		code, out, errOut = e.run("--json", "--yes", "remove", "app")
		if code != 0 {
			t.Fatalf("ordinary real exit=%d out=%q err=%q", code, out, errOut)
		}
		env = decodeEnvelope(t, out)
		completed := env["data"].(map[string]any)
		ordered = independentDecodeOrderedJSON(t, out)
		independentAssertObjectFields(t, ordered, []any{"data"},
			"dry_run", "operation", "completed", "changes", "manual_effect_flags")
		independentAssertObjectFields(t, ordered, []any{"data", "changes"}, "installed", "upgraded", "removed")
		independentAssertObjectFields(t, ordered, []any{"data", "changes", "removed", 0}, "name", "version", "source")
		if _, exists := completed["orphans"]; exists {
			t.Fatalf("ordinary completed has orphans: %v", completed)
		}
		if _, exists := completed["freshness"]; exists {
			t.Fatalf("ordinary completed has freshness: %v", completed)
		}
		if _, exists := completed["plan_digest"]; exists {
			t.Fatalf("ordinary completed has plan_digest: %v", completed)
		}
		if strings.Contains(out, `"orphans"`) || strings.Contains(out, "remove --orphans") {
			t.Fatalf("ordinary completed stdout polluted: %q", out)
		}
		gotRemoved := completed["changes"].(map[string]any)["removed"]
		wantRemoved := []any{map[string]any{"name": "app", "version": "1.0-1", "source": nil}}
		if !reflect.DeepEqual(gotRemoved, wantRemoved) {
			t.Fatalf("ordinary completed removed=%#v want %#v", gotRemoved, wantRemoved)
		}
		if e.elev.callCount() != 1 || !reflect.DeepEqual(e.elev.calls[0].Operands, []string{"app"}) {
			t.Fatalf("ordinary elevation=%+v", e.elev.calls)
		}
	})
}

func TestIndependentOrphansHumanPreviewAndNoOpText(t *testing.T) {
	t.Run("rich human dry-run preview exact template stdout warnings stderr", func(t *testing.T) {
		e := orphanAppEnv(t)
		f := newIndependentRichFixture(t)
		f.install(e)
		stdin := newOrphanTrackingReader("y\n")
		e.deps.Stdin = stdin
		sink := &orphanLogSink{}
		sink.install(e)
		argv := append([]string{"--dry-run"}, independentRichArgs()...)
		argv = append(argv, "remove", "--orphans")
		code, out, errOut := e.run(argv...)
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		digest := independentPreviewDigest(t, out)
		if out != independentRichPreview(digest) {
			t.Fatalf("preview=%q\nwant %q", out, independentRichPreview(digest))
		}
		if errOut != independentRichWarningsStderr() {
			t.Fatalf("stderr=%q want %q", errOut, independentRichWarningsStderr())
		}
		if strings.Contains(out, "Apply remove plan") || strings.Contains(out, "pscku: warning:") {
			t.Fatalf("preview stdout contains prompt/warnings: %q", out)
		}
		if strings.Contains(errOut, "remove --orphans plan ") {
			t.Fatalf("preview duplicated on stderr: %q", errOut)
		}
		if stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("dry-run side effects stdin=%d elev=%d logger=%d",
				stdin.readCount(), e.elev.callCount(), sink.factoryCount())
		}
		assertOrphanQueries(t, f.runner, 1)
	})

	t.Run("protected zero header always printed and empty lists render dash", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		qii := orphanQiiFixture(
			orphanQiiBlock("lib1", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib1=1.0-1", "None", "None"),
			orphanQiiBlock("lib2", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib2=1.0-1", "None", "/etc/lib2.conf [unreadable]"),
		)
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: qii,
			SlqStdout: orphanSlqFixture("lib1", "lib2"),
		})
		installOrphanFixture(e, cfg, runner)
		stdin := newOrphanTrackingReader("y\n")
		e.deps.Stdin = stdin
		sink := &orphanLogSink{}
		sink.install(e)
		code, out, errOut := e.run("--dry-run", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		digest := independentPreviewDigest(t, out)
		want := "remove --orphans plan " + digest + "\n" +
			"include_foreign=false include_optional=false keep=none\n" +
			"will remove (2):\n" +
			"  lib1 1.0-1 classification=seed reason=dependency foreign=false optional=false optional_of=- required_by=-\n" +
			"  lib2 1.0-1 classification=seed reason=dependency foreign=false optional=false optional_of=- required_by=-\n" +
			"protected (0):\n" +
			"hold exclusions: none\n" +
			"backup: modified backup files may be saved as .pacsave during removal\n"
		if out != want {
			t.Fatalf("preview=%q\nwant %q", out, want)
		}
		if strings.Contains(out, "opt-in:") {
			t.Fatalf("inactive opt-in line present: %q", out)
		}
		wantErr := "pscku: warning: modified backup files may be saved as .pacsave during removal [remove.backup_files]\n"
		if errOut != wantErr {
			t.Fatalf("stderr=%q want %q", errOut, wantErr)
		}
		assertOrphanQueries(t, runner, 1)
		if stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("dry-run side effects stdin=%d elev=%d logger=%d",
				stdin.readCount(), e.elev.callCount(), sink.factoryCount())
		}
	})

	t.Run("real no-op exact two lines never prompts second snapshots or logs", func(t *testing.T) {
		e := orphanAppEnv(t)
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
		installOrphanFixture(e, cfg, runner)
		stdin := newOrphanTrackingReader("y\n")
		e.deps.Stdin = stdin
		sink := &orphanLogSink{}
		sink.install(e)

		// Obtain the deterministic no-op digest from the same configuration.
		code, outJSON, errJSON := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("dry-run no-op exit=%d out=%q err=%q", code, outJSON, errJSON)
		}
		env := decodeEnvelope(t, outJSON)
		dryData := env["data"].(map[string]any)
		digest, _ := dryData["plan_digest"].(string)
		if !orphanDigestRE.MatchString(digest) {
			t.Fatalf("no-op dry-run plan_digest=%q", digest)
		}
		if dryData["requires_confirmation"] != false {
			t.Fatalf("no-op dry-run requires_confirmation=%v", dryData["requires_confirmation"])
		}
		if removed := dryData["changes"].(map[string]any)["remove"].([]any); len(removed) != 0 {
			t.Fatalf("no-op dry-run changes.remove=%v", removed)
		}
		orphans := dryData["orphans"].(map[string]any)
		if orphans["no_op"] != true || len(orphans["candidates"].([]any)) != 0 {
			t.Fatalf("no-op dry-run orphans=%v", orphans)
		}
		assertOrphanQueries(t, runner, 1)

		code, out, errOut := e.run("remove", "--orphans")
		if code != 0 {
			t.Fatalf("real no-op exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		wantOut := "remove --orphans plan " + digest + "\nno orphan candidates; nothing to remove\n"
		if out != wantOut {
			t.Fatalf("real no-op stdout=%q want %q", out, wantOut)
		}
		if errOut != "" {
			t.Fatalf("real no-op stderr=%q want empty (no prompt/warnings)", errOut)
		}
		if strings.Contains(out+errOut, "will remove") || strings.Contains(out+errOut, "protected") ||
			strings.Contains(out+errOut, "hold exclusions") || strings.Contains(out+errOut, "opt-in:") ||
			strings.Contains(out+errOut, "backup:") || strings.Contains(out+errOut, "Apply remove plan") {
			t.Fatalf("no-op output contained non-noop/prompt text: out=%q err=%q", out, errOut)
		}
		// Real no-op added exactly one snapshot (2 queries), no second snapshot.
		assertOrphanQueries(t, runner, 2)
		if stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("real no-op side effects stdin=%d elev=%d logger=%d",
				stdin.readCount(), e.elev.callCount(), sink.factoryCount())
		}
		if _, err := os.Lstat(logsTestPaths(t, e).LogsDir); !os.IsNotExist(err) {
			t.Fatalf("real no-op created logs dir: %v", err)
		}
	})
}

func TestIndependentOrphansFreshnessBoundaries(t *testing.T) {
	cases := []struct {
		name        string
		mtime       time.Time
		offline     bool
		wantStale   bool
		wantFetched any
		wantAge     any
	}{
		{
			"exactly 24h fresh",
			fixedNow.Add(-24 * time.Hour), false, false,
			"2026-12-19T10:00:00Z", float64(86400),
		},
		{
			"24h+1s stale",
			fixedNow.Add(-24*time.Hour - time.Second), false, true,
			"2026-12-19T09:59:59Z", float64(86401),
		},
		{
			"rollback clock stale unknown age",
			fixedNow.Add(time.Hour), false, true,
			"2026-12-20T11:00:00Z", nil,
		},
		{
			"unknown epoch stale unknown fetched",
			time.Unix(0, 0).UTC(), false, true,
			nil, nil,
		},
		{
			"offline fresh data stale",
			fixedNow.Add(-time.Hour), true, true,
			"2026-12-20T09:00:00Z", float64(3600),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := orphanAppEnv(t)
			db := orphanDBFixture(t, "core")
			if err := os.Chtimes(filepath.Join(db, "sync", "core.db"), tc.mtime, tc.mtime); err != nil {
				t.Fatalf("set mtime: %v", err)
			}
			cfg := orphanConfigFixture(t, db, []string{"core"})
			runner := newOrphanAppRunner(orphanSnapshotFixture{
				QiiStdout: orphanStandardQii(),
				SlqStdout: orphanSlqFixture("app", "lib"),
			})
			installOrphanFixture(e, cfg, runner)
			argv := []string{"--json", "--dry-run"}
			if tc.offline {
				argv = append([]string{"--offline"}, argv...)
			}
			argv = append(argv, "remove", "--orphans")
			code, out, errOut := e.run(argv...)
			if code != 0 {
				t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			data := env["data"].(map[string]any)
			fresh := data["freshness"].([]any)
			if len(fresh) != 1 {
				t.Fatalf("freshness=%v", fresh)
			}
			wantFresh := map[string]any{
				"source":      map[string]any{"kind": "official", "id": "core"},
				"offline":     tc.offline,
				"stale":       tc.wantStale,
				"fetched_at":  tc.wantFetched,
				"revision":    nil,
				"age_seconds": tc.wantAge,
			}
			if !reflect.DeepEqual(fresh[0], wantFresh) {
				t.Fatalf("freshness[0]=%#v want %#v", fresh[0], wantFresh)
			}
			warnings := orphanWarningEntries(t, env)
			wantCodes := []string{"remove.backup_files"}
			wantErr := "pscku: warning: modified backup files may be saved as .pacsave during removal [remove.backup_files]\n"
			if tc.wantStale {
				wantCodes = []string{"metadata.stale", "remove.backup_files"}
				wantErr = "pscku: warning: using existing sync databases; orphan classification may be stale; refresh is never automatic [metadata.stale]\n" + wantErr
			}
			if len(warnings) != len(wantCodes) {
				t.Fatalf("warnings=%v want codes %v", warnings, wantCodes)
			}
			for i, wantCode := range wantCodes {
				if warnings[i]["code"] != wantCode {
					t.Fatalf("warning[%d] code=%v want %s", i, warnings[i]["code"], wantCode)
				}
			}
			if errOut != wantErr {
				t.Fatalf("stderr=%q want %q", errOut, wantErr)
			}
			if strings.Contains(out+errOut, "planner.orphan.") {
				t.Fatalf("internal diagnostic leaked")
			}
			assertOrphanQueries(t, runner, 1)
		})
	}
}

func TestIndependentOrphansWarningOrderConfigPrependAndNoOp(t *testing.T) {
	t.Run("config warning prepended before fixed warnings in order and stderr format", func(t *testing.T) {
		e := orphanAppEnv(t)
		e.env["XDG_CONFIG_HOME"] = "relative-config"
		e.env["HOME"] = "relative-home"
		f := newIndependentRichFixture(t)
		f.install(e)
		argv := append([]string{"--json", "--dry-run"}, independentRichArgs()...)
		argv = append(argv, "remove", "--orphans")
		code, out, errOut := e.run(argv...)
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		warnings := orphanWarningEntries(t, env)
		if len(warnings) != 6 {
			t.Fatalf("warnings=%v want 6 including prepended config warning", warnings)
		}
		if warnings[0]["code"] != "config.user_layer_skipped" {
			t.Fatalf("warning[0] code=%v want config.user_layer_skipped (%v)", warnings[0]["code"], warnings)
		}
		if msg, _ := warnings[0]["message"].(string); msg == "" {
			t.Fatalf("config warning message empty: %v", warnings[0])
		}
		wantFixed := map[string]string{
			"metadata.stale":          "using existing sync databases; orphan classification may be stale; refresh is never automatic",
			"remove.include_foreign":  "--include-foreign allows removal of foreign packages",
			"remove.include_optional": "--include-optional allows removal of optional dependencies",
			"remove.hold_excluded":    "one or more dependency packages matching HoldPkg were protected",
			"remove.backup_files":     "modified backup files may be saved as .pacsave during removal",
		}
		codes := independentRichWarningCodes()
		for i, wantCode := range codes {
			entry := warnings[i+1]
			if entry["code"] != wantCode {
				t.Fatalf("warning[%d] code=%v want %s", i+1, entry["code"], wantCode)
			}
			if entry["message"] != wantFixed[wantCode] {
				t.Fatalf("warning[%d] message=%q want %q", i+1, entry["message"], wantFixed[wantCode])
			}
		}
		var wantErr strings.Builder
		for _, w := range warnings {
			fmt.Fprintf(&wantErr, "pscku: warning: %s [%s]\n", w["message"], w["code"])
		}
		if errOut != wantErr.String() {
			t.Fatalf("stderr=%q want %q", errOut, wantErr.String())
		}
		if strings.Contains(out+errOut, "planner.orphan.") {
			t.Fatalf("internal planner.orphan diagnostic leaked: out=%q err=%q", out, errOut)
		}
	})

	noOpFixture := func(t *testing.T) (*testEnv, *orphanAppRunner) {
		t.Helper()
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-25*time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"}, "held*")
		qii := orphanQiiFixture(
			orphanQiiBlock("app", "1.0-1", "x86_64", orphanExplicitReason(), "lib", "app=1.0-1", "None", "None"),
			orphanQiiBlock("lib", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib=1.0-1", "None", "None"),
			orphanQiiBlock("heldlib", "1.0-1", "x86_64", orphanDependencyReason(), "None", "heldlib=1.0-1", "None", "None"),
		)
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: qii,
			SlqStdout: orphanSlqFixture("app", "lib", "heldlib"),
		})
		installOrphanFixture(e, cfg, runner)
		return e, runner
	}
	noOpWarningsStderr := "pscku: warning: using existing sync databases; orphan classification may be stale; refresh is never automatic [metadata.stale]\n" +
		"pscku: warning: --include-foreign allows removal of foreign packages [remove.include_foreign]\n" +
		"pscku: warning: --include-optional allows removal of optional dependencies [remove.include_optional]\n" +
		"pscku: warning: one or more dependency packages matching HoldPkg were protected [remove.hold_excluded]\n"

	t.Run("no-op JSON allows stale opt-in and hold warnings but never backup", func(t *testing.T) {
		e, runner := noOpFixture(t)
		stdin := newOrphanTrackingReader("y\n")
		e.deps.Stdin = stdin
		sink := &orphanLogSink{}
		sink.install(e)
		code, out, errOut := e.run("--json", "--dry-run", "--include-foreign", "--include-optional", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		orphans := env["data"].(map[string]any)["orphans"].(map[string]any)
		if orphans["no_op"] != true || len(orphans["candidates"].([]any)) != 0 {
			t.Fatalf("no-op orphans=%v", orphans)
		}
		warnings := orphanWarningEntries(t, env)
		wantCodes := []string{"metadata.stale", "remove.include_foreign", "remove.include_optional", "remove.hold_excluded"}
		if len(warnings) != len(wantCodes) {
			t.Fatalf("warnings=%v want %v", warnings, wantCodes)
		}
		for i, want := range wantCodes {
			if warnings[i]["code"] != want {
				t.Fatalf("warning[%d] code=%v want %s", i, warnings[i]["code"], want)
			}
		}
		if errOut != noOpWarningsStderr {
			t.Fatalf("stderr=%q want %q", errOut, noOpWarningsStderr)
		}
		if strings.Contains(out+errOut, "remove.backup_files") || strings.Contains(out+errOut, ".pacsave") {
			t.Fatalf("no-op emitted backup warning: out=%q err=%q", out, errOut)
		}
		if strings.Contains(out+errOut, "planner.orphan.") {
			t.Fatalf("internal diagnostic leaked")
		}
		assertOrphanQueries(t, runner, 1)
		if stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("no-op dry-run side effects")
		}
	})

	t.Run("real human no-op stale opt-in hold warnings stderr and exact stdout", func(t *testing.T) {
		e, runner := noOpFixture(t)
		stdin := newOrphanTrackingReader("y\n")
		e.deps.Stdin = stdin
		sink := &orphanLogSink{}
		sink.install(e)
		code, out, errOut := e.run("--include-foreign", "--include-optional", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		digest := independentPreviewDigest(t, out)
		wantOut := "remove --orphans plan " + digest + "\nno orphan candidates; nothing to remove\n"
		if out != wantOut {
			t.Fatalf("real no-op stdout=%q want %q", out, wantOut)
		}
		if errOut != noOpWarningsStderr {
			t.Fatalf("stderr=%q want %q", errOut, noOpWarningsStderr)
		}
		if strings.Contains(out+errOut, "remove.backup_files") || strings.Contains(out+errOut, ".pacsave") {
			t.Fatalf("no-op emitted backup warning")
		}
		if strings.Contains(errOut, "Apply remove plan") {
			t.Fatalf("real no-op prompted: %q", errOut)
		}
		assertOrphanQueries(t, runner, 1)
		if stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("real no-op side effects stdin=%d elev=%d logger=%d",
				stdin.readCount(), e.elev.callCount(), sink.factoryCount())
		}
	})
}

func TestIndependentOrphansWarningSuccessExitUnchanged(t *testing.T) {
	// Warnings never change ok/exit/data; a stale warning on a successful
	// dry-run still exits 0 with the same plan data as when freshness is fresh.
	e := orphanAppEnv(t)
	db := orphanDBFixture(t, "core")
	cfg := orphanConfigFixture(t, db, []string{"core"})
	runner := newOrphanAppRunner(orphanSnapshotFixture{
		QiiStdout: orphanStandardQii(),
		SlqStdout: orphanSlqFixture("app", "lib"),
	})
	installOrphanFixture(e, cfg, runner)
	orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
	code, freshOut, freshErr := e.run("--json", "--dry-run", "remove", "--orphans")
	if code != 0 {
		t.Fatalf("fresh exit=%d err=%q", code, freshErr)
	}
	freshEnv := decodeEnvelope(t, freshOut)
	freshData := freshEnv["data"].(map[string]any)
	orphanSetRepoMtime(t, db, "core", fixedNow.Add(-25*time.Hour))
	code, staleOut, staleErr := e.run("--json", "--dry-run", "remove", "--orphans")
	if code != 0 {
		t.Fatalf("stale exit=%d err=%q", code, staleErr)
	}
	staleEnv := decodeEnvelope(t, staleOut)
	if staleEnv["ok"] != true {
		t.Fatalf("stale ok=%v", staleEnv["ok"])
	}
	staleData := staleEnv["data"].(map[string]any)
	if freshData["plan_digest"] != staleData["plan_digest"] {
		t.Fatalf("metadata.stale/freshness changed plan digest: fresh=%v stale=%v",
			freshData["plan_digest"], staleData["plan_digest"])
	}
	if !reflect.DeepEqual(freshData["changes"], staleData["changes"]) ||
		!reflect.DeepEqual(freshData["orphans"], staleData["orphans"]) {
		t.Fatalf("metadata.stale changed plan data")
	}
	staleWarnings := orphanWarningEntries(t, staleEnv)
	if len(staleWarnings) == 0 || staleWarnings[0]["code"] != "metadata.stale" {
		t.Fatalf("stale warnings=%v", staleWarnings)
	}
	if strings.Contains(freshErr, "metadata.stale") {
		t.Fatalf("fresh run unexpectedly warned stale: %q", freshErr)
	}
	if !strings.Contains(staleErr, "pscku: warning: using existing sync databases; orphan classification may be stale; refresh is never automatic [metadata.stale]\n") {
		t.Fatalf("stale stderr missing exact warning: %q", staleErr)
	}
}
