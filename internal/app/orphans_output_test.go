package app

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"pscku/internal/errs"
	"pscku/internal/pacmanconf"
)

var orphanDigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func TestOrphansDryRunOutputShapesAndFreshness(t *testing.T) {
	e := orphanAppEnv(t)
	db := orphanDBFixture(t, "extra", "core")
	orphanSetRepoMtime(t, db, "extra", fixedNow.Add(-24*time.Hour))
	orphanSetRepoMtime(t, db, "core", fixedNow.Add(-24*time.Hour-time.Second))
	cfg := orphanConfigFixture(t, db, []string{"extra", "core"})
	runner := newOrphanAppRunner(orphanSnapshotFixture{
		QiiStdout: orphanStandardQii(),
		SlqStdout: orphanSlqFixture("app", "lib"),
	})
	installOrphanFixture(e, cfg, runner)
	sink := &orphanLogSink{}
	sink.install(e)
	stdin := newOrphanTrackingReader("y\n")
	e.deps.Stdin = stdin
	before := snapshotTree(t, db)

	code, out, errOut := e.run("--json", "--dry-run", "remove", "--orphans")
	if code != 0 {
		t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
	}
	env := decodeEnvelope(t, out)
	if env["ok"] != true || env["command"] != "remove" {
		t.Fatalf("envelope=%v", env)
	}
	data := env["data"].(map[string]any)
	digest, _ := data["plan_digest"].(string)
	if !orphanDigestRE.MatchString(digest) {
		t.Fatalf("plan_digest=%q", digest)
	}
	if data["dry_run"] != true || data["operation"] != "remove" ||
		data["requires_confirmation"] != true || data["requires_review"] != false {
		t.Fatalf("dry-run data=%v", data)
	}
	if flags := data["manual_effect_flags"].([]any); len(flags) != 4 ||
		flags[0] != "hooks" || flags[1] != "scriptlets" || flags[2] != ".pacnew" || flags[3] != "reboot" {
		t.Fatalf("manual_effect_flags=%v", flags)
	}
	removes := data["changes"].(map[string]any)["remove"].([]any)
	if len(removes) != 1 {
		t.Fatalf("changes.remove=%v", removes)
	}
	rem := removes[0].(map[string]any)
	if len(rem) != 4 || rem["name"] != "lib" || rem["version"] != "1.0-1" ||
		rem["source"] != nil || rem["action"] != "remove" {
		t.Fatalf("remove change=%v", rem)
	}

	// Freshness entries follow configured repo order and use app Now.
	fresh := data["freshness"].([]any)
	if len(fresh) != 2 {
		t.Fatalf("freshness=%v", fresh)
	}
	wantFresh := []struct {
		id    string
		stale bool
		fetch string
		age   float64
	}{
		{"extra", false, "2026-12-19T10:00:00Z", 86400},
		{"core", true, "2026-12-19T09:59:59Z", 86401},
	}
	for i, want := range wantFresh {
		entry := fresh[i].(map[string]any)
		src := entry["source"].(map[string]any)
		if src["kind"] != "official" || src["id"] != want.id {
			t.Fatalf("fresh[%d] source=%v", i, src)
		}
		if entry["offline"] != false || entry["stale"] != want.stale ||
			entry["fetched_at"] != want.fetch || entry["age_seconds"] != want.age ||
			entry["revision"] != nil {
			t.Fatalf("fresh[%d]=%v", i, entry)
		}
	}

	// Exact orphans DTO shape and non-null arrays.
	orphans := data["orphans"].(map[string]any)
	if len(orphans) != 6 || orphans["include_foreign"] != false || orphans["include_optional"] != false ||
		orphans["no_op"] != false {
		t.Fatalf("orphans=%v", orphans)
	}
	if keep, ok := orphans["keep"].([]any); !ok || len(keep) != 0 {
		t.Fatalf("orphans.keep=%#v", orphans["keep"])
	}
	cands := orphans["candidates"].([]any)
	if len(cands) != 1 {
		t.Fatalf("candidates=%v", cands)
	}
	cand := cands[0].(map[string]any)
	if len(cand) != 8 || cand["name"] != "lib" || cand["version"] != "1.0-1" ||
		cand["classification"] != "seed" || cand["reason"] != "dependency" ||
		cand["foreign"] != false || cand["optional"] != false {
		t.Fatalf("candidate=%v", cand)
	}
	for _, key := range []string{"optional_of", "required_by"} {
		if arr, ok := cand[key].([]any); !ok || len(arr) != 0 {
			t.Fatalf("candidate.%s=%#v", key, cand[key])
		}
	}
	protected := orphans["protected"].([]any)
	if len(protected) != 1 {
		t.Fatalf("protected=%v", protected)
	}
	prot := protected[0].(map[string]any)
	if len(prot) != 5 || prot["name"] != "app" || prot["version"] != "1.0-1" {
		t.Fatalf("protected[0]=%v", prot)
	}
	reasons := prot["reasons"].([]any)
	if len(reasons) != 1 || reasons[0] != "explicit" {
		t.Fatalf("protected reasons=%v", reasons)
	}
	for _, key := range []string{"required_by", "optional_of"} {
		if arr, ok := prot[key].([]any); !ok || len(arr) != 0 {
			t.Fatalf("protected.%s=%#v", key, prot[key])
		}
	}
	// Additive fields remain appended at the end of the dry-run object.
	if strings.Index(out, `"freshness"`) < 0 || strings.Index(out, `"orphans"`) < strings.Index(out, `"freshness"`) {
		t.Fatalf("orphans field not appended after freshness: %s", out)
	}

	// Exact fixed warning order/messages and stderr format.
	warnings := orphanWarningEntries(t, env)
	if len(warnings) != 2 {
		t.Fatalf("warnings=%v", warnings)
	}
	if warnings[0]["code"] != "metadata.stale" || warnings[0]["message"] != "using existing sync databases; orphan classification may be stale; refresh is never automatic" ||
		warnings[1]["code"] != "remove.backup_files" || warnings[1]["message"] != "modified backup files may be saved as .pacsave during removal" {
		t.Fatalf("warnings=%v", warnings)
	}
	wantErr := "pscku: warning: using existing sync databases; orphan classification may be stale; refresh is never automatic [metadata.stale]\n" +
		"pscku: warning: modified backup files may be saved as .pacsave during removal [remove.backup_files]\n"
	if errOut != wantErr {
		t.Fatalf("stderr=%q want %q", errOut, wantErr)
	}

	assertOrphanQueries(t, runner, 1)
	if e.elev.callCount() != 0 || stdin.readCount() != 0 || sink.factoryCount() != 0 {
		t.Fatalf("dry-run side effects elevation=%d stdin=%d logger=%d", e.elev.callCount(), stdin.readCount(), sink.factoryCount())
	}
	assertTreeUnchanged(t, "orphan dry-run", before, snapshotTree(t, db))

	// Repeated dry-run yields the identical digest and only the two exact queries.
	code, out2, _ := e.run("--json", "--dry-run", "remove", "--orphans")
	if code != 0 {
		t.Fatalf("second dry-run exit=%d", code)
	}
	env2 := decodeEnvelope(t, out2)
	if env2["data"].(map[string]any)["plan_digest"] != digest {
		t.Fatalf("dry-run digest not deterministic: %v vs %v", env2["data"].(map[string]any)["plan_digest"], digest)
	}
	assertOrphanQueries(t, runner, 2)
}

func TestOrphansFreshnessBoundaries(t *testing.T) {
	freshMtime := fixedNow.Add(-time.Hour)
	cases := []struct {
		name        string
		mtime       time.Time
		offline     bool
		wantStale   bool
		wantFetched string
		wantAge     any
	}{
		{"exactly 24h is fresh", fixedNow.Add(-24 * time.Hour), false, false, "2026-12-19T10:00:00Z", float64(86400)},
		{"24h+1s is stale", fixedNow.Add(-24*time.Hour - time.Second), false, true, "2026-12-19T09:59:59Z", float64(86401)},
		{"rollback is stale with unknown age", fixedNow.Add(time.Hour), false, true, "2026-12-20T11:00:00Z", nil},
		{"unknown epoch is stale null fetched", time.Unix(0, 0).UTC(), false, true, "", nil},
		{"offline fresh data is stale", freshMtime, true, true, "2026-12-20T09:00:00Z", float64(3600)},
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
			argv := []string{"--json", "--dry-run", "remove", "--orphans"}
			if tc.offline {
				argv = append([]string{"--offline"}, argv...)
			}
			code, out, errOut := e.run(argv...)
			if code != 0 {
				t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
			}
			env := decodeEnvelope(t, out)
			fresh := env["data"].(map[string]any)["freshness"].([]any)[0].(map[string]any)
			if fresh["offline"] != tc.offline || fresh["stale"] != tc.wantStale {
				t.Fatalf("freshness=%v want offline=%v stale=%v", fresh, tc.offline, tc.wantStale)
			}
			if tc.wantFetched == "" {
				if fresh["fetched_at"] != nil {
					t.Fatalf("fetched_at=%v want null", fresh["fetched_at"])
				}
			} else if fresh["fetched_at"] != tc.wantFetched {
				t.Fatalf("fetched_at=%v want %s", fresh["fetched_at"], tc.wantFetched)
			}
			if tc.wantAge == nil {
				if fresh["age_seconds"] != nil {
					t.Fatalf("age_seconds=%v want null", fresh["age_seconds"])
				}
			} else if fresh["age_seconds"] != tc.wantAge {
				t.Fatalf("age_seconds=%v want %v", fresh["age_seconds"], tc.wantAge)
			}
			warnings := orphanWarningEntries(t, env)
			hasStale := false
			for _, w := range warnings {
				if w["code"] == "metadata.stale" {
					hasStale = true
				}
			}
			if hasStale != tc.wantStale {
				t.Fatalf("stale warning=%v, want %v (warnings=%v)", hasStale, tc.wantStale, warnings)
			}
		})
	}
}

func TestOrphansWarningOrderMessagesConfigPrependAndNoOp(t *testing.T) {
	t.Run("all fixed warnings with config warning prepended", func(t *testing.T) {
		e := orphanAppEnv(t)
		// Force an existing config-layer warning without affecting state/cache.
		e.env["XDG_CONFIG_HOME"] = "relative-config"
		e.env["HOME"] = "relative-home"
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-25*time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"}, "held*")
		qii := orphanQiiFixture(
			orphanQiiBlock("app", "1.0-1", "x86_64", orphanExplicitReason(), "None", "app=1.0-1", "None", "None"),
			orphanQiiBlock("lib", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib=1.0-1", "None", "None"),
			orphanQiiBlock("heldpkg", "1.0-1", "x86_64", orphanDependencyReason(), "None", "heldpkg=1.0-1", "None", "None"),
		)
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: qii,
			SlqStdout: orphanSlqFixture("app", "lib", "heldpkg"),
		})
		installOrphanFixture(e, cfg, runner)
		code, out, errOut := e.run("--json", "--dry-run", "remove", "--orphans", "--include-foreign", "--include-optional")
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		warnings := orphanWarningEntries(t, env)
		wantCodes := []string{
			"config.user_layer_skipped",
			"metadata.stale",
			"remove.include_foreign",
			"remove.include_optional",
			"remove.hold_excluded",
			"remove.backup_files",
		}
		if len(warnings) != len(wantCodes) {
			t.Fatalf("warnings=%v want codes %v", warnings, wantCodes)
		}
		wantFixed := map[string]string{
			"metadata.stale":          "using existing sync databases; orphan classification may be stale; refresh is never automatic",
			"remove.include_foreign":  "--include-foreign allows removal of foreign packages",
			"remove.include_optional": "--include-optional allows removal of optional dependencies",
			"remove.hold_excluded":    "one or more dependency packages matching HoldPkg were protected",
			"remove.backup_files":     "modified backup files may be saved as .pacsave during removal",
		}
		var wantStderr strings.Builder
		for i, codeWant := range wantCodes {
			if warnings[i]["code"] != codeWant {
				t.Fatalf("warning[%d] code=%v want %s (warnings=%v)", i, warnings[i]["code"], codeWant, warnings)
			}
			msg := warnings[i]["message"].(string)
			if fixed, ok := wantFixed[codeWant]; ok && msg != fixed {
				t.Fatalf("warning %s message=%q want %q", codeWant, msg, fixed)
			}
			wantStderr.WriteString(fmt.Sprintf("pscku: warning: %s [%s]\n", msg, codeWant))
		}
		if errOut != wantStderr.String() {
			t.Fatalf("stderr=%q want %q", errOut, wantStderr.String())
		}
		if strings.Contains(out+errOut, "planner.orphan.") {
			t.Fatalf("internal orphan diagnostic leaked")
		}
	})

	t.Run("no-op allows stale opt-in and hold but never backup warning", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-25*time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"}, "held*")
		qii := orphanQiiFixture(
			orphanQiiBlock("app", "1.0-1", "x86_64", orphanExplicitReason(), "lib", "app=1.0-1", "None", "None"),
			orphanQiiBlock("lib", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib=1.0-1", "None", "None"),
			orphanQiiBlock("heldpkg", "1.0-1", "x86_64", orphanDependencyReason(), "None", "heldpkg=1.0-1", "None", "None"),
		)
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: qii,
			SlqStdout: orphanSlqFixture("app", "lib", "heldpkg"),
		})
		installOrphanFixture(e, cfg, runner)
		code, out, _ := e.run("--json", "--dry-run", "remove", "--orphans", "--include-foreign", "--include-optional")
		if code != 0 {
			t.Fatalf("exit=%d want 0", code)
		}
		env := decodeEnvelope(t, out)
		data := env["data"].(map[string]any)
		orphans := data["orphans"].(map[string]any)
		if orphans["no_op"] != true || len(orphans["candidates"].([]any)) != 0 || data["requires_confirmation"] != false {
			t.Fatalf("no-op data=%v", data)
		}
		warnings := orphanWarningEntries(t, env)
		wantCodes := []string{"metadata.stale", "remove.include_foreign", "remove.include_optional", "remove.hold_excluded"}
		if len(warnings) != len(wantCodes) {
			t.Fatalf("warnings=%v", warnings)
		}
		for i, want := range wantCodes {
			if warnings[i]["code"] != want {
				t.Fatalf("warning[%d]=%v want %s", i, warnings[i], want)
			}
		}
	})

	t.Run("cycle internal planner diagnostics are never user-facing", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		qii := orphanQiiFixture(
			orphanQiiBlock("a", "1.0-1", "x86_64", orphanDependencyReason(), "b", "a=1.0-1", "None", "None"),
			orphanQiiBlock("b", "1.0-1", "x86_64", orphanDependencyReason(), "a", "b=1.0-1", "None", "None"),
		)
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: qii,
			SlqStdout: orphanSlqFixture("a", "b"),
		})
		installOrphanFixture(e, cfg, runner)
		code, out, errOut := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		if strings.Contains(out+errOut, "planner.orphan.") || strings.Contains(out+errOut, "planner.orphan.cycle") {
			t.Fatalf("internal cycle diagnostic leaked: out=%q err=%q", out, errOut)
		}
		env := decodeEnvelope(t, out)
		orphans := env["data"].(map[string]any)["orphans"].(map[string]any)
		cands := orphans["candidates"].([]any)
		if len(cands) != 2 {
			t.Fatalf("candidates=%v", cands)
		}
		for _, raw := range cands {
			c := raw.(map[string]any)
			if c["classification"] != "cycle" {
				t.Fatalf("candidate classification=%v", c)
			}
		}
	})
}

func TestOrphansHumanPreviewAndStreams(t *testing.T) {
	t.Run("human dry-run preview exact with hold and opt-ins", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-25*time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"}, "held*")
		qii := orphanQiiFixture(
			orphanQiiBlock("app", "1.0-1", "x86_64", orphanExplicitReason(), "None", "app=1.0-1", "None", "None"),
			orphanQiiBlock("lib", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib=1.0-1", "None", "None"),
			orphanQiiBlock("heldpkg", "1.0-1", "x86_64", orphanDependencyReason(), "None", "heldpkg=1.0-1", "None", "None"),
		)
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: qii,
			SlqStdout: orphanSlqFixture("app", "lib", "heldpkg"),
		})
		installOrphanFixture(e, cfg, runner)
		code, out, errOut := e.run("--dry-run", "remove", "--orphans", "--include-foreign", "--include-optional")
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		if len(lines) != 11 {
			t.Fatalf("preview lines=%d: %q", len(lines), out)
		}
		if !strings.HasPrefix(lines[0], "remove --orphans plan sha256:") || !orphanDigestRE.MatchString(strings.TrimPrefix(lines[0], "remove --orphans plan ")) {
			t.Fatalf("header=%q", lines[0])
		}
		wantRest := []string{
			"include_foreign=true include_optional=true keep=none",
			"will remove (1):",
			"  lib 1.0-1 classification=seed reason=dependency foreign=false optional=false optional_of=- required_by=-",
			"protected (2):",
			"  app 1.0-1 reasons=explicit required_by=- optional_of=-",
			"  heldpkg 1.0-1 reasons=hold required_by=- optional_of=-",
			"hold exclusions: heldpkg",
			"opt-in: --include-foreign permits removal of foreign packages",
			"opt-in: --include-optional permits removal of optional dependencies",
			"backup: modified backup files may be saved as .pacsave during removal",
		}
		for i, want := range wantRest {
			if lines[i+1] != want {
				t.Fatalf("line %d=%q want %q\nfull=%q", i+1, lines[i+1], want, out)
			}
		}
		wantErr := "pscku: warning: using existing sync databases; orphan classification may be stale; refresh is never automatic [metadata.stale]\n" +
			"pscku: warning: --include-foreign allows removal of foreign packages [remove.include_foreign]\n" +
			"pscku: warning: --include-optional allows removal of optional dependencies [remove.include_optional]\n" +
			"pscku: warning: one or more dependency packages matching HoldPkg were protected [remove.hold_excluded]\n" +
			"pscku: warning: modified backup files may be saved as .pacsave during removal [remove.backup_files]\n"
		if errOut != wantErr {
			t.Fatalf("stderr=%q want %q", errOut, wantErr)
		}
	})

	t.Run("protected zero header always printed", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		qii := orphanQiiFixture(
			orphanQiiBlock("lib1", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib1=1.0-1", "None", "None"),
			orphanQiiBlock("lib2", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib2=1.0-1", "None", "None"),
		)
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: qii,
			SlqStdout: orphanSlqFixture("lib1", "lib2"),
		})
		installOrphanFixture(e, cfg, runner)
		code, out, errOut := e.run("--dry-run", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 err=%q", code, errOut)
		}
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		if len(lines) != 8 {
			t.Fatalf("preview=%q", out)
		}
		wantRest := []string{
			"include_foreign=false include_optional=false keep=none",
			"will remove (2):",
			"  lib1 1.0-1 classification=seed reason=dependency foreign=false optional=false optional_of=- required_by=-",
			"  lib2 1.0-1 classification=seed reason=dependency foreign=false optional=false optional_of=- required_by=-",
			"protected (0):",
			"hold exclusions: none",
			"backup: modified backup files may be saved as .pacsave during removal",
		}
		for i, want := range wantRest {
			if lines[i+1] != want {
				t.Fatalf("line %d=%q want %q", i+1, lines[i+1], want)
			}
		}
		wantErr := "pscku: warning: modified backup files may be saved as .pacsave during removal [remove.backup_files]\n"
		if errOut != wantErr {
			t.Fatalf("stderr=%q want %q", errOut, wantErr)
		}
	})

	t.Run("real no-op writes exact two-line text stdout and never prompts", func(t *testing.T) {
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

		code, out, errOut := e.run("remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		if len(lines) != 2 || !strings.HasPrefix(lines[0], "remove --orphans plan sha256:") ||
			lines[1] != "no orphan candidates; nothing to remove" {
			t.Fatalf("no-op human output=%q", out)
		}
		if errOut != "" {
			t.Fatalf("no-op stderr=%q", errOut)
		}
		assertOrphanQueries(t, runner, 1)
		if stdin.readCount() != 0 || e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("no-op side effects stdin=%d elevation=%d logger=%d", stdin.readCount(), e.elev.callCount(), sink.factoryCount())
		}
	})

	t.Run("JSON real preview and prompt on stderr while stdout is one envelope", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: orphanStandardQii(),
			SlqStdout: orphanSlqFixture("app", "lib"),
		})
		installOrphanFixture(e, cfg, runner)
		e.setStdin("y\n")
		code, out, errOut := e.run("--json", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		data := env["data"].(map[string]any)
		digest := data["plan_digest"]
		if data["dry_run"] != false || data["completed"] != true {
			t.Fatalf("completed data=%v", data)
		}
		if _, hasFresh := data["freshness"]; hasFresh {
			t.Fatalf("completed data has freshness: %v", data)
		}
		if _, hasDigest := data["plan_digest"]; hasDigest {
			t.Fatalf("completed data has top-level plan_digest: %v", data)
		}
		if !strings.Contains(errOut, "remove --orphans plan ") || !strings.Contains(errOut, "Apply remove plan ") ||
			!strings.Contains(errOut, "? [y/N] ") {
			t.Fatalf("stderr missing preview/prompt: %q", errOut)
		}
		if strings.Index(errOut, "remove --orphans plan ") > strings.Index(errOut, "Apply remove plan ") {
			t.Fatalf("preview not before prompt: %q", errOut)
		}
		_ = digest
		if e.elev.callCount() != 1 {
			t.Fatalf("elevation calls=%d want 1", e.elev.callCount())
		}
		req := e.elev.calls[0]
		if req.Action != "remove" || len(req.Operands) != 1 || req.Operands[0] != "lib" {
			t.Fatalf("elevation request=%+v", req)
		}
	})

	t.Run("human real preview on stderr and stdout reserved", func(t *testing.T) {
		e := orphanAppEnv(t)
		db := orphanDBFixture(t, "core")
		orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
		cfg := orphanConfigFixture(t, db, []string{"core"})
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: orphanStandardQii(),
			SlqStdout: orphanSlqFixture("app", "lib"),
		})
		installOrphanFixture(e, cfg, runner)
		e.setStdin("y\n")
		code, out, errOut := e.run("remove", "--orphans")
		if code != 0 {
			t.Fatalf("exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		if out != "" {
			t.Fatalf("human real success wrote stdout data: %q", out)
		}
		if !strings.Contains(errOut, "remove --orphans plan ") || !strings.Contains(errOut, "Apply remove plan ") {
			t.Fatalf("human real stderr missing preview/prompt: %q", errOut)
		}
		if e.elev.callCount() != 1 || len(e.elev.calls[0].Operands) != 1 || e.elev.calls[0].Operands[0] != "lib" {
			t.Fatalf("elevation calls=%+v", e.elev.calls)
		}
	})
}

func TestOrphansDigestExclusionsAndOrdinaryRemoveCompatibility(t *testing.T) {
	db := orphanDBFixture(t, "core", "extra")
	orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))
	orphanSetRepoMtime(t, db, "extra", fixedNow.Add(-time.Hour))
	baseCfg := func() *pacmanconf.Config { return orphanConfigFixture(t, db, []string{"core"}) }
	run := func(t *testing.T, cfg *pacmanconf.Config, qii string, extraArgs ...string) string {
		t.Helper()
		e := orphanAppEnv(t)
		runner := newOrphanAppRunner(orphanSnapshotFixture{
			QiiStdout: qii,
			SlqStdout: orphanSlqFixture("app", "lib"),
		})
		installOrphanFixture(e, cfg, runner)
		argv := append([]string{"--json", "--dry-run"}, extraArgs...)
		argv = append(argv, "remove", "--orphans")
		code, out, errOut := e.run(argv...)
		if code != 0 {
			t.Fatalf("argv=%v exit=%d want 0 out=%q err=%q", argv, code, out, errOut)
		}
		return decodeEnvelope(t, out)["data"].(map[string]any)["plan_digest"].(string)
	}

	dFresh := run(t, baseCfg(), orphanStandardQii())

	// Freshness mtime/age changes do not change the plan digest.
	orphanSetRepoMtime(t, db, "core", fixedNow.Add(-25*time.Hour))
	dStale := run(t, baseCfg(), orphanStandardQii())
	if dStale != dFresh {
		t.Fatalf("stale freshness changed digest: %s vs %s", dStale, dFresh)
	}
	orphanSetRepoMtime(t, db, "core", fixedNow.Add(-time.Hour))

	// Offline dry-run shares the same digest as online dry-run.
	dOffline := run(t, baseCfg(), orphanStandardQii(), "--offline")
	if dOffline != dFresh {
		t.Fatalf("offline dry-run changed digest: %s vs %s", dOffline, dFresh)
	}

	// Backup metadata/path/state changes are excluded from the snapshot digest.
	qiiBackup := orphanQiiFixture(
		orphanQiiBlock("app", "1.0-1", "x86_64", orphanExplicitReason(), "None", "app=1.0-1", "None", "/etc/app.conf [modified]"),
		orphanQiiBlock("lib", "1.0-1", "x86_64", orphanDependencyReason(), "None", "lib=1.0-1", "None", "/etc/lib.conf [unreadable]"),
	)
	dBackup := run(t, baseCfg(), qiiBackup)
	if dBackup != dFresh {
		t.Fatalf("backup metadata changed digest: %s vs %s", dBackup, dFresh)
	}

	// Keep input order/duplicates normalize to the same canonical policy digest.
	dKeep1 := run(t, baseCfg(), orphanStandardQii(), "--keep", "app", "--keep", "app")
	dKeep2 := run(t, baseCfg(), orphanStandardQii(), "--keep", "app")
	if dKeep1 != dKeep2 {
		t.Fatalf("duplicate/reordered keep changed digest: %s vs %s", dKeep1, dKeep2)
	}
	if dKeep1 == dFresh {
		t.Fatalf("keep policy did not change digest: %s", dKeep1)
	}

	// Repository order is bound into the snapshot/plan digest.
	dOrder1 := run(t, orphanConfigFixture(t, db, []string{"core", "extra"}), orphanStandardQii())
	dOrder2 := run(t, orphanConfigFixture(t, db, []string{"extra", "core"}), orphanStandardQii())
	if dOrder1 == dOrder2 {
		t.Fatalf("repository order change did not change digest: %s", dOrder1)
	}

	// Ordinary remove output has no additive orphans field.
	eOrd := newTestEnv(t)
	eOrd.enableTTY()
	eOrd.runner.fn = removeUpgradeRunner()
	code, out, _ := eOrd.run("--json", "--dry-run", "remove", "app")
	if code != 0 {
		t.Fatalf("ordinary remove exit=%d", code)
	}
	if strings.Contains(out, `"orphans"`) {
		t.Fatalf("ordinary remove output contains orphans: %s", out)
	}
}

func TestOrphansUnresolvedOperation(t *testing.T) {
	t.Run("dry-run warning and real blocked", func(t *testing.T) {
		e := orphanAppEnv(t)
		stateV1 := filepath.Join(e.root, "state", "pscku", "v1")
		opDir := filepath.Join(stateV1, "ops", "op-orphan")
		if err := os.MkdirAll(opDir, 0o700); err != nil {
			t.Fatalf("mkdir unresolved op: %v", err)
		}
		if err := os.Chmod(opDir, 0o700); err != nil {
			t.Fatalf("chmod unresolved op: %v", err)
		}
		if err := os.WriteFile(filepath.Join(opDir, "checkpoint.json"),
			[]byte(`{"schema":"pscku.operation.checkpoint.v1","state":"partial","classification":"PARTIAL"}`), 0o600); err != nil {
			t.Fatalf("write unresolved checkpoint: %v", err)
		}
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

		code, out, errOut := e.run("--json", "--dry-run", "remove", "--orphans")
		if code != 0 {
			t.Fatalf("dry-run exit=%d want 0 out=%q err=%q", code, out, errOut)
		}
		env := decodeEnvelope(t, out)
		found := false
		for _, w := range orphanWarningEntries(t, env) {
			if w["code"] == "planner.recovery.unresolved_operation" {
				found = true
			}
		}
		if !found {
			t.Fatalf("dry-run unresolved warning missing: %v", env["warnings"])
		}
		if e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("dry-run unresolved side effects")
		}

		code, out, _ = e.run("--json", "--yes", "remove", "--orphans")
		if code != 5 {
			t.Fatalf("real unresolved exit=%d want 5 out=%q", code, out)
		}
		env = decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != errs.CodeStateUnresolvedOperation {
			t.Fatalf("code=%s", got)
		}
		details := envelopeErrorDetails(t, env)
		foundID := false
		if ids, ok := details["operation_ids"].([]any); ok {
			for _, id := range ids {
				if id == "op-orphan" {
					foundID = true
				}
			}
		}
		if !foundID {
			t.Fatalf("details missing operation_ids: %v", details)
		}
		if e.elev.callCount() != 0 || sink.factoryCount() != 0 {
			t.Fatalf("blocked real unresolved had elevation/log side effects")
		}
	})
}
