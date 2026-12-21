package app

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"pscku/internal/elevation"
	"pscku/internal/logging"
	"pscku/internal/pacman"
	"pscku/internal/pacmanconf"
)

// Golden ordinary-remove plan digests captured from the pre-v0.5 tree at
// commit 597466c using newTestEnv's fixed pacman configuration and fixedNow.
// v0.5 must not change the ordinary remove request/context/plan digest domain.
const (
	indOrdGoldenDigestSingle = "sha256:0e133db0d13c19e5a8baae1cd3ac08b01f3254851cae0071c7ac5711f47bbada"
	indOrdGoldenDigestMulti  = "sha256:a2bd77939e38c18e946ba25112130a277adb64f9ae710a48a1413d4509ac35a7"
	indOrdGoldenDigestHeld   = "sha256:de4d4f1ae1fbfad77720f56d5469f4653f401ebc4b48d67de530ff7800869946"
)

func indOrdHasArg(args []string, want string) bool {
	for _, arg := range args {
		if arg == want {
			return true
		}
	}
	return false
}

func indOrdPacmanConfig(hold ...string) *pacmanconf.Config {
	cfg := &pacmanconf.Config{
		Options: pacmanconf.Options{
			Architecture: []string{"x86_64"},
			RootDir:      "/",
			DBPath:       "/var/lib/pacman",
			CacheDir:     "/var/cache/pacman/pkg",
			GPGDir:       "/etc/pacman.d/gnupg",
		},
		Repositories: []pacmanconf.Repository{{Name: "core"}, {Name: "extra"}},
	}
	if len(hold) > 0 {
		cfg.Options.Extra = map[string][]string{"HoldPkg": {strings.Join(hold, " ")}}
	}
	return cfg
}

func indOrdInstalledRunner(installed string) func(context.Context, string, ...string) (pacman.Result, error) {
	return func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if name != "pacman" {
			return pacman.Result{ExitCode: 1}, nil
		}
		if indOrdHasArg(args, "-Q") {
			return pacman.Result{Stdout: installed}, nil
		}
		return pacman.Result{ExitCode: 1, Stderr: "unexpected"}, nil
	}
}

func indOrdData(t *testing.T, env map[string]any) map[string]any {
	t.Helper()
	data, ok := env["data"].(map[string]any)
	if !ok {
		t.Fatalf("data is not an object: %v", env)
	}
	return data
}

func indOrdErrorDetails(t *testing.T, env map[string]any) map[string]any {
	t.Helper()
	errObj, ok := env["error"].(map[string]any)
	if !ok {
		t.Fatalf("error is not an object: %v", env)
	}
	details, ok := errObj["details"].(map[string]any)
	if !ok {
		t.Fatalf("error details is not an object: %v", errObj)
	}
	return details
}

func indOrdWarnings(t *testing.T, env map[string]any) []map[string]any {
	t.Helper()
	raw, ok := env["warnings"].([]any)
	if !ok {
		t.Fatalf("warnings is not an array: %v", env)
	}
	out := make([]map[string]any, 0, len(raw))
	for i, item := range raw {
		w, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("warning[%d] is not an object: %T", i, item)
		}
		out = append(out, w)
	}
	return out
}

func indOrdHasKey(m map[string]any, key string) bool {
	_, ok := m[key]
	return ok
}

func indOrdAssertExactKeys(t *testing.T, label string, m map[string]any, want ...string) {
	t.Helper()
	if len(m) != len(want) {
		t.Fatalf("%s keys = %v, want exactly %v", label, indOrdMapKeys(m), want)
	}
	for _, key := range want {
		if _, ok := m[key]; !ok {
			t.Fatalf("%s missing key %q: %v", label, key, m)
		}
	}
}

func indOrdMapKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for key := range m {
		out = append(out, key)
	}
	return out
}

func indOrdAssertOnlyInstalledQueries(t *testing.T, calls []recordedCall) {
	t.Helper()
	for i, call := range calls {
		if call.name != "pacman" {
			t.Fatalf("call %d executable = %q, want pacman", i, call.name)
		}
		if indOrdHasArg(call.args, "-Qii") || indOrdHasArg(call.args, "-Slq") || indOrdHasArg(call.args, "--orphans") {
			t.Fatalf("ordinary remove issued orphan query vector in call %d: %v", i, call.args)
		}
	}
}

// --- independent logging fixture --------------------------------------------

type indOrdClock struct {
	mu  sync.Mutex
	now time.Time
}

func newIndOrdClock(start time.Time) *indOrdClock {
	return &indOrdClock{now: start}
}

func (c *indOrdClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *indOrdClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type indOrdLogSink struct {
	op           bytes.Buffer
	audit        bytes.Buffer
	factoryCalls int
	lastCfg      logging.Config
}

func (s *indOrdLogSink) install(e *testEnv) {
	e.deps.NewLogger = func(cfg logging.Config) (*logging.Logger, error) {
		s.factoryCalls++
		s.lastCfg = cfg
		return logging.New(logging.Config{
			Writer:       &s.op,
			AuditWriter:  &s.audit,
			Now:          cfg.Now,
			AppVersion:   cfg.AppVersion,
			Component:    cfg.Component,
			InvocationID: cfg.InvocationID,
			Level:        cfg.Level,
			Quiet:        cfg.Quiet,
		})
	}
}

func indOrdDecodeLogRecords(t *testing.T, raw string) []map[string]any {
	t.Helper()
	if raw == "" {
		return nil
	}
	if !strings.HasSuffix(raw, "\n") {
		t.Fatalf("log buffer is not newline terminated: %q", raw)
	}
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	recs := make([]map[string]any, 0, len(lines))
	for i, line := range lines {
		if line == "" {
			t.Fatalf("blank log line %d: %q", i+1, raw)
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode log line %d %q: %v", i+1, line, err)
		}
		recs = append(recs, rec)
	}
	return recs
}

var indOrdLogCommonKeys = []string{
	"schema_version", "ts", "level", "event", "app_version", "component",
	"invocation_id", "seq", "redaction_version",
}

func indOrdAssertLogKeys(t *testing.T, rec map[string]any, extra ...string) {
	t.Helper()
	want := make([]string, 0, len(indOrdLogCommonKeys)+len(extra))
	want = append(want, indOrdLogCommonKeys...)
	want = append(want, extra...)
	intersection := make(map[string]struct{}, len(want))
	for _, key := range want {
		intersection[key] = struct{}{}
	}
	if len(rec) != len(intersection) {
		t.Fatalf("log record keys = %v, want exactly %v", indOrdMapKeys(rec), want)
	}
	for key := range rec {
		if _, ok := intersection[key]; !ok {
			t.Fatalf("unexpected log field %q in %v", key, rec)
		}
	}
}

func indOrdLogInt(t *testing.T, rec map[string]any, key string) int64 {
	t.Helper()
	v, ok := rec[key]
	if !ok {
		t.Fatalf("missing log field %q in %v", key, rec)
	}
	f, ok := v.(float64)
	if !ok {
		t.Fatalf("log field %q = %v (%T), want number", key, v, v)
	}
	return int64(f)
}

// --- tests ------------------------------------------------------------------

func TestIndependentOrdinaryRemoveOperandAndTargetValidation(t *testing.T) {
	t.Run("missing operand refused in dry-run and real mode", func(t *testing.T) {
		cases := []struct {
			name string
			argv []string
		}{
			{"dry-run", []string{"--json", "--dry-run", "remove"}},
			{"real", []string{"--json", "--yes", "remove"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				e.enableTTY()
				e.runner.fn = indOrdInstalledRunner("app 1.0-1\n")

				code, out, errOut := e.run(tc.argv...)
				if code != 2 {
					t.Fatalf("exit=%d want 2 stderr=%s out=%s", code, errOut, out)
				}
				env := decodeEnvelope(t, out)
				if env["command"] != "remove" {
					t.Fatalf("command=%v want remove", env["command"])
				}
				if got := envelopeErrorCode(t, env); got != "usage.missing_argument" {
					t.Fatalf("code=%s want usage.missing_argument", got)
				}
				details := indOrdErrorDetails(t, env)
				if details["operation"] != "REMOVE" {
					t.Fatalf("details=%v want operation REMOVE", details)
				}
				if e.runner.callCount() != 0 || e.elev.callCount() != 0 {
					t.Fatalf("missing operand had side effects: runner=%d elevation=%d", e.runner.callCount(), e.elev.callCount())
				}
			})
		}
	})

	t.Run("invalid and uninstalled targets", func(t *testing.T) {
		cases := []struct {
			name       string
			argv       []string
			wantExit   int
			wantCode   string
			wantRunner int
		}{
			{"repository-qualified", []string{"--json", "--dry-run", "remove", "core/app"}, 2, "usage.invalid_target", 0},
			{"version-constraint", []string{"--json", "--dry-run", "remove", "app=1.0-1"}, 2, "usage.invalid_argument", 0},
			{"option-like after separator", []string{"--json", "--dry-run", "remove", "--", "-app"}, 2, "usage.invalid_target", 0},
			{"path-like", []string{"--json", "--dry-run", "remove", "some/path"}, 2, "usage.invalid_target", 0},
			{"duplicate target", []string{"--json", "--dry-run", "remove", "app", "app"}, 2, "usage.invalid_argument", 0},
			{"missing installed", []string{"--json", "--dry-run", "remove", "missing"}, 4, "package.not_found", 1},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				e.enableTTY()
				e.runner.fn = indOrdInstalledRunner("app 1.0-1\n")

				code, out, errOut := e.run(tc.argv...)
				if code != tc.wantExit {
					t.Fatalf("exit=%d want %d stderr=%s out=%s", code, tc.wantExit, errOut, out)
				}
				env := decodeEnvelope(t, out)
				if env["command"] != "remove" {
					t.Fatalf("command=%v want remove", env["command"])
				}
				if got := envelopeErrorCode(t, env); got != tc.wantCode {
					t.Fatalf("code=%s want %s", got, tc.wantCode)
				}
				if e.runner.callCount() != tc.wantRunner {
					t.Fatalf("runner calls=%d want %d: %v", e.runner.callCount(), tc.wantRunner, e.runner.recorded())
				}
				if e.elev.callCount() != 0 {
					t.Fatalf("elevation called for rejected remove")
				}
				if tc.wantRunner > 0 {
					details := indOrdErrorDetails(t, env)
					if details["operation"] != "remove" || details["plan_status"] != "BLOCKED" {
						t.Fatalf("blocked details=%v", details)
					}
					diags, ok := details["diagnostics"].([]any)
					if !ok || len(diags) == 0 {
						t.Fatalf("diagnostics missing: %v", details)
					}
					first, ok := diags[0].(map[string]any)
					if !ok || first["code"] != "planner.package.not_found" || first["stage"] != "resolve" {
						t.Fatalf("blocked diagnostic=%v", diags[0])
					}
				}
			})
		}
	})
}

func TestIndependentOrdinaryRemoveQueryShapeAndGoldenDigest(t *testing.T) {
	t.Run("single target dry-run shape, query vector, and pre-v0.5 digest", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		e.runner.fn = indOrdInstalledRunner("app 1.0-1\nother 2.0-1\n")

		code, out, errOut := e.run("--json", "--dry-run", "remove", "app")
		if code != 0 {
			t.Fatalf("exit=%d stderr=%s out=%s", code, errOut, out)
		}
		if errOut != "" {
			t.Fatalf("dry-run success stderr=%q want empty", errOut)
		}
		env := decodeEnvelope(t, out)
		if env["ok"] != true || env["command"] != "remove" {
			t.Fatalf("envelope=%v", env)
		}
		data := indOrdData(t, env)
		if len(data) != 8 {
			t.Fatalf("dry-run data keys=%v, want exactly 8 ordinary keys", indOrdMapKeys(data))
		}
		for _, key := range []string{
			"dry_run", "operation", "plan_digest", "requires_confirmation",
			"requires_review", "changes", "manual_effect_flags", "freshness",
		} {
			if !indOrdHasKey(data, key) {
				t.Fatalf("dry-run data missing %q: %v", key, data)
			}
		}
		if indOrdHasKey(data, "orphans") {
			t.Fatalf("ordinary remove dry-run data has orphans: %v", data)
		}
		if strings.Contains(out, `"orphans"`) {
			t.Fatalf("ordinary remove output mentions orphans: %s", out)
		}
		if data["dry_run"] != true || data["operation"] != "remove" ||
			data["requires_confirmation"] != true || data["requires_review"] != false {
			t.Fatalf("dry-run data=%v", data)
		}
		if data["plan_digest"] != indOrdGoldenDigestSingle {
			t.Fatalf("plan_digest=%v want pre-v0.5 golden %s", data["plan_digest"], indOrdGoldenDigestSingle)
		}
		flags, ok := data["manual_effect_flags"].([]any)
		if !ok || len(flags) != 4 || flags[0] != "hooks" || flags[1] != "scriptlets" ||
			flags[2] != ".pacnew" || flags[3] != "reboot" {
			t.Fatalf("manual_effect_flags=%v", data["manual_effect_flags"])
		}
		freshness, ok := data["freshness"].([]any)
		if !ok || len(freshness) != 0 {
			t.Fatalf("freshness=%#v want []", data["freshness"])
		}
		changes, ok := data["changes"].(map[string]any)
		if !ok {
			t.Fatalf("changes=%T", data["changes"])
		}
		indOrdAssertExactKeys(t, "changes", changes, "install", "upgrade", "remove")
		for _, key := range []string{"install", "upgrade"} {
			arr, ok := changes[key].([]any)
			if !ok || len(arr) != 0 {
				t.Fatalf("changes.%s=%#v want []", key, changes[key])
			}
		}
		removes, ok := changes["remove"].([]any)
		if !ok || len(removes) != 1 {
			t.Fatalf("changes.remove=%#v", changes["remove"])
		}
		rem, ok := removes[0].(map[string]any)
		if !ok {
			t.Fatalf("remove entry type=%T", removes[0])
		}
		indOrdAssertExactKeys(t, "remove entry", rem, "name", "version", "source", "action")
		if rem["name"] != "app" || rem["version"] != "1.0-1" || rem["action"] != "remove" || rem["source"] != nil {
			t.Fatalf("remove entry=%v", rem)
		}
		if warnings := indOrdWarnings(t, env); len(warnings) != 0 {
			t.Fatalf("unexpected warnings=%v", warnings)
		}

		// Repeating the same dry-run yields the identical golden digest.
		code, out2, errOut2 := e.run("--json", "--dry-run", "remove", "app")
		if code != 0 || errOut2 != "" {
			t.Fatalf("second dry-run exit=%d stderr=%q", code, errOut2)
		}
		data2 := indOrdData(t, decodeEnvelope(t, out2))
		if data2["plan_digest"] != indOrdGoldenDigestSingle {
			t.Fatalf("second plan_digest=%v want golden %s", data2["plan_digest"], indOrdGoldenDigestSingle)
		}

		calls := e.runner.recorded()
		if len(calls) != 2 {
			t.Fatalf("runner calls=%d want 2: %v", len(calls), calls)
		}
		for i, call := range calls {
			if call.name != "pacman" || len(call.args) != 3 ||
				call.args[0] != "-Q" || call.args[1] != "--color" || call.args[2] != "never" {
				t.Fatalf("call %d = %+v, want pacman [-Q --color never]", i, call)
			}
		}
		indOrdAssertOnlyInstalledQueries(t, calls)
		if e.elev.callCount() != 0 {
			t.Fatalf("dry-run invoked elevation")
		}
	})

	t.Run("supplied digest mismatch stays plan.stale", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		e.runner.fn = indOrdInstalledRunner("app 1.0-1\nother 2.0-1\n")
		wrong := "sha256:" + strings.Repeat("0", 64)

		code, out, errOut := e.run("--json", "--dry-run", "--plan-digest", wrong, "remove", "app")
		if code != 5 {
			t.Fatalf("exit=%d want 5 stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != "plan.stale" {
			t.Fatalf("code=%s want plan.stale", got)
		}
		details := indOrdErrorDetails(t, env)
		if details["operation"] != "remove" || details["reason"] != "plan_digest_mismatch" ||
			details["expected_plan_digest"] != wrong || details["actual_plan_digest"] != indOrdGoldenDigestSingle {
			t.Fatalf("stale details=%v", details)
		}
		if e.elev.callCount() != 0 {
			t.Fatalf("digest mismatch invoked elevation")
		}
		indOrdAssertOnlyInstalledQueries(t, e.runner.recorded())
	})
}

func TestIndependentOrdinaryRemoveHoldPkgWarningAndPrecedence(t *testing.T) {
	newHeldEnv := func(t *testing.T) *testEnv {
		t.Helper()
		e := newTestEnv(t)
		e.enableTTY()
		e.deps.PacmanConfig = indOrdPacmanConfig("app", "held*")
		e.runner.fn = indOrdInstalledRunner("app 1.0-1\nother 2.0-1\n")
		return e
	}

	t.Run("interactive dry-run emits HoldPkg warning only for held target", func(t *testing.T) {
		e := newHeldEnv(t)

		code, out, errOut := e.run("--json", "--dry-run", "remove", "app")
		if code != 0 {
			t.Fatalf("held dry-run exit=%d stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		data := indOrdData(t, env)
		if data["plan_digest"] != indOrdGoldenDigestHeld {
			t.Fatalf("held plan_digest=%v want pre-v0.5 golden %s", data["plan_digest"], indOrdGoldenDigestHeld)
		}
		warnings := indOrdWarnings(t, env)
		msg := "removal target app matches HoldPkg; pacman's preserved HoldPkg prompt remains final"
		if len(warnings) != 1 || warnings[0]["code"] != "planner.hold.target" || warnings[0]["message"] != msg {
			t.Fatalf("held warnings=%v", warnings)
		}
		if !strings.Contains(errOut, "pscku: warning: "+msg+" [planner.hold.target]") {
			t.Fatalf("held stderr missing warning line: %q", errOut)
		}

		code, out, errOut = e.run("--json", "--dry-run", "remove", "other")
		if code != 0 || errOut != "" {
			t.Fatalf("non-held dry-run exit=%d stderr=%q", code, errOut)
		}
		env = decodeEnvelope(t, out)
		if warnings := indOrdWarnings(t, env); len(warnings) != 0 {
			t.Fatalf("non-held warnings=%v want none", warnings)
		}
	})

	t.Run("real interactive held removal proceeds to unchanged helper boundary", func(t *testing.T) {
		e := newHeldEnv(t)
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			return elevation.Result{ExitCode: 0}, nil
		}

		code, out, errOut := e.run("--json", "--yes", "remove", "app")
		if code != 0 {
			t.Fatalf("held real exit=%d stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		warnings := indOrdWarnings(t, env)
		if len(warnings) != 1 || warnings[0]["code"] != "planner.hold.target" {
			t.Fatalf("held real warnings=%v", warnings)
		}
		if e.elev.callCount() != 1 {
			t.Fatalf("elevation calls=%d want 1", e.elev.callCount())
		}
		req := e.elev.calls[0]
		if req.Action != elevation.ActionRemove || len(req.Operands) != 1 || req.Operands[0] != "app" {
			t.Fatalf("held elevation request=%+v", req)
		}
		if !strings.Contains(errOut, "[planner.hold.target]") || !strings.Contains(errOut, "remove plan "+indOrdGoldenDigestHeld) {
			t.Fatalf("held real stderr missing warning/plan summary: %q", errOut)
		}
		indOrdAssertOnlyInstalledQueries(t, e.runner.recorded())
	})

	t.Run("non-TTY gate wins over HoldPkg planning", func(t *testing.T) {
		e := newTestEnv(t)
		e.deps.PacmanConfig = indOrdPacmanConfig("app")
		e.runner.fn = indOrdInstalledRunner("app 1.0-1\n")
		missingConfig := filepath.Join(e.root, "missing-config.json")

		code, out, _ := e.run("--json", "--yes", "--config", missingConfig, "remove", "app")
		if code != 5 {
			t.Fatalf("non-TTY held exit=%d want 5 out=%s", code, out)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != "policy.unattended_unsupported" {
			t.Fatalf("non-TTY held code=%s want policy.unattended_unsupported", got)
		}
		if e.runner.callCount() != 0 || e.elev.callCount() != 0 {
			t.Fatalf("non-TTY held removal had side effects: runner=%d elevation=%d", e.runner.callCount(), e.elev.callCount())
		}
	})

	t.Run("no-input gate wins over HoldPkg planning", func(t *testing.T) {
		e := newHeldEnv(t)
		e.setStdin("y\n")
		code, out, _ := e.run("--json", "--yes", "--no-input", "remove", "app")
		if code != 5 {
			t.Fatalf("no-input held exit=%d want 5 out=%s", code, out)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != "policy.unattended_unsupported" {
			t.Fatalf("no-input held code=%s want policy.unattended_unsupported", got)
		}
		if e.runner.callCount() != 0 || e.elev.callCount() != 0 {
			t.Fatalf("no-input held removal had side effects: runner=%d elevation=%d", e.runner.callCount(), e.elev.callCount())
		}
	})
}

func TestIndependentOrdinaryRemoveGatesTTYOfflineRootAndEuid(t *testing.T) {
	t.Run("non-TTY real remove refusal precedes config and planner", func(t *testing.T) {
		e := newTestEnv(t)
		e.runner.fn = indOrdInstalledRunner("app 1.0-1\n")
		missingConfig := filepath.Join(e.root, "missing-config.json")

		code, out, _ := e.run("--json", "--yes", "--config", missingConfig, "remove", "app")
		if code != 5 {
			t.Fatalf("exit=%d want 5 out=%s", code, out)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != "policy.unattended_unsupported" {
			t.Fatalf("code=%s want policy.unattended_unsupported", got)
		}
		if e.runner.callCount() != 0 || e.elev.callCount() != 0 {
			t.Fatalf("non-TTY refusal had side effects")
		}
	})

	t.Run("CLI offline real remove refused before config and planner", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		e.runner.fn = indOrdInstalledRunner("app 1.0-1\n")
		missingConfig := filepath.Join(e.root, "missing-config.json")

		code, out, _ := e.run("--json", "--yes", "--offline", "--config", missingConfig, "remove", "app")
		if code != 3 {
			t.Fatalf("exit=%d want 3 out=%s", code, out)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != "offline.refused" {
			t.Fatalf("code=%s want offline.refused", got)
		}
		details := indOrdErrorDetails(t, env)
		if details["option"] != "--offline" || details["offline"] != true {
			t.Fatalf("offline details=%v", details)
		}
		if e.runner.callCount() != 0 || e.elev.callCount() != 0 {
			t.Fatalf("offline refusal had side effects")
		}
	})

	t.Run("effective config offline refusal precedes target planning", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		e.runner.fn = indOrdInstalledRunner("app 1.0-1\n")
		offlineConfig := filepath.Join(e.root, "offline.json")
		fileMode600(t, offlineConfig, `{"schema":"pscku.config.v1","network":{"offline":true}}`)

		code, out, _ := e.run("--json", "--yes", "--config", offlineConfig, "remove", "missing")
		if code != 3 {
			t.Fatalf("exit=%d want 3 out=%s", code, out)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != "offline.refused" {
			t.Fatalf("code=%s want offline.refused", got)
		}
		if e.runner.callCount() != 0 || e.elev.callCount() != 0 {
			t.Fatalf("effective offline refusal had side effects")
		}
	})

	t.Run("real remove with alternate root denied", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		e.runner.fn = indOrdInstalledRunner("app 1.0-1\n")

		code, out, _ := e.run("--json", "--yes", "--root", e.root, "remove", "app")
		if code != 5 {
			t.Fatalf("exit=%d want 5 out=%s", code, out)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != "policy.root_override_denied" {
			t.Fatalf("code=%s want policy.root_override_denied", got)
		}
		details := indOrdErrorDetails(t, env)
		if details["option"] != "--root" || details["root"] != e.root {
			t.Fatalf("root details=%v", details)
		}
		if e.runner.callCount() != 0 || e.elev.callCount() != 0 {
			t.Fatalf("root override refusal had side effects")
		}
	})

	t.Run("dry-run remove with alternate root remains read-only supported", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		e.runner.fn = indOrdInstalledRunner("app 1.0-1\n")
		wantRoot := e.root
		if resolved, err := filepath.EvalSymlinks(e.root); err == nil {
			wantRoot = resolved
		}

		code, out, errOut := e.run("--json", "--dry-run", "--root", wantRoot, "remove", "app")
		if code != 0 {
			t.Fatalf("root dry-run exit=%d stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		data := indOrdData(t, env)
		if data["operation"] != "remove" || data["dry_run"] != true || indOrdHasKey(data, "orphans") {
			t.Fatalf("root dry-run data=%v", data)
		}
		calls := e.runner.recorded()
		if len(calls) != 1 {
			t.Fatalf("root dry-run calls=%d want 1: %v", len(calls), calls)
		}
		wantArgs := []string{"--root", wantRoot, "-Q", "--color", "never"}
		if calls[0].name != "pacman" || len(calls[0].args) != len(wantArgs) {
			t.Fatalf("root dry-run call=%+v, want pacman %v", calls[0], wantArgs)
		}
		for i := range wantArgs {
			if calls[0].args[i] != wantArgs[i] {
				t.Fatalf("root dry-run args=%v, want %v", calls[0].args, wantArgs)
			}
		}
		indOrdAssertOnlyInstalledQueries(t, calls)
		if e.elev.callCount() != 0 {
			t.Fatalf("root dry-run invoked elevation")
		}
	})

	t.Run("euid zero real remove refused before config and planner", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		e.euid = 0
		e.runner.fn = indOrdInstalledRunner("app 1.0-1\n")

		code, out, _ := e.run("--json", "--yes", "remove", "app")
		if code != 5 {
			t.Fatalf("exit=%d want 5 out=%s", code, out)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != "policy.root_execution_denied" {
			t.Fatalf("code=%s want policy.root_execution_denied", got)
		}
		details := indOrdErrorDetails(t, env)
		if details["command"] != "remove" {
			t.Fatalf("euid zero details=%v", details)
		}
		if e.runner.callCount() != 0 || e.elev.callCount() != 0 {
			t.Fatalf("euid zero refusal had side effects")
		}
	})
}

func TestIndependentOrdinaryRemoveConfirmationOrderAndCompletedShape(t *testing.T) {
	t.Run("confirmation and elevation preserve exact target order", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		e.runner.fn = indOrdInstalledRunner("zeta 1.0-1\nalpha 2.0-1\nbeta 0.5-1\n")
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			return elevation.Result{ExitCode: 0}, nil
		}

		// Dry-run golden: request order is semantic and must keep the v0.5-pre
		// digest.
		code, out, errOut := e.run("--json", "--dry-run", "remove", "zeta", "alpha")
		if code != 0 || errOut != "" {
			t.Fatalf("dry-run exit=%d stderr=%q out=%s", code, errOut, out)
		}
		data := indOrdData(t, decodeEnvelope(t, out))
		if data["plan_digest"] != indOrdGoldenDigestMulti {
			t.Fatalf("multi-target plan_digest=%v want pre-v0.5 golden %s", data["plan_digest"], indOrdGoldenDigestMulti)
		}
		removes := data["changes"].(map[string]any)["remove"].([]any)
		if len(removes) != 2 || removes[0].(map[string]any)["name"] != "zeta" || removes[1].(map[string]any)["name"] != "alpha" {
			t.Fatalf("dry-run remove order=%v", removes)
		}

		e.setStdin("y\n")
		code, out, errOut = e.run("--json", "remove", "zeta", "alpha")
		if code != 0 {
			t.Fatalf("real remove exit=%d stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		if env["ok"] != true || env["command"] != "remove" {
			t.Fatalf("real envelope=%v", env)
		}
		data = indOrdData(t, env)
		indOrdAssertExactKeys(t, "completed data", data, "dry_run", "operation", "completed", "changes", "manual_effect_flags")
		if data["dry_run"] != false || data["operation"] != "remove" || data["completed"] != true {
			t.Fatalf("completed data=%v", data)
		}
		if indOrdHasKey(data, "orphans") {
			t.Fatalf("completed data has orphans: %v", data)
		}
		changes := data["changes"].(map[string]any)
		indOrdAssertExactKeys(t, "completed changes", changes, "installed", "upgraded", "removed")
		for _, key := range []string{"installed", "upgraded"} {
			if arr, ok := changes[key].([]any); !ok || len(arr) != 0 {
				t.Fatalf("completed changes.%s=%#v want []", key, changes[key])
			}
		}
		removed, ok := changes["removed"].([]any)
		if !ok || len(removed) != 2 {
			t.Fatalf("completed changes.removed=%#v", changes["removed"])
		}
		for i, wantName := range []string{"zeta", "alpha"} {
			entry, ok := removed[i].(map[string]any)
			if !ok {
				t.Fatalf("removed[%d] type=%T", i, removed[i])
			}
			indOrdAssertExactKeys(t, "removed entry", entry, "name", "version", "source")
			if entry["name"] != wantName || entry["source"] != nil {
				t.Fatalf("removed[%d]=%v want name=%s", i, entry, wantName)
			}
		}
		flags, ok := data["manual_effect_flags"].([]any)
		if !ok || len(flags) != 4 || flags[0] != "hooks" || flags[1] != "scriptlets" ||
			flags[2] != ".pacnew" || flags[3] != "reboot" {
			t.Fatalf("completed manual_effect_flags=%v", data["manual_effect_flags"])
		}
		if warnings := indOrdWarnings(t, env); len(warnings) != 0 {
			t.Fatalf("unexpected warnings=%v", warnings)
		}

		if e.elev.callCount() != 1 {
			t.Fatalf("elevation calls=%d want 1", e.elev.callCount())
		}
		req := e.elev.calls[0]
		if req.Action != elevation.ActionRemove {
			t.Fatalf("elevation action=%q want remove", req.Action)
		}
		if len(req.Operands) != 2 || req.Operands[0] != "zeta" || req.Operands[1] != "alpha" {
			t.Fatalf("elevation operands=%v want [zeta alpha] in original order", req.Operands)
		}

		if !strings.Contains(errOut, "remove plan "+indOrdGoldenDigestMulti) {
			t.Fatalf("stderr missing plan digest golden: %q", errOut)
		}
		zetaIdx := strings.Index(errOut, "  remove zeta 1.0-1\n")
		alphaIdx := strings.Index(errOut, "  remove alpha 2.0-1\n")
		if zetaIdx < 0 || alphaIdx < 0 || zetaIdx >= alphaIdx {
			t.Fatalf("stderr plan summary order wrong: %q", errOut)
		}
		if !strings.Contains(errOut, "Apply remove plan "+indOrdGoldenDigestMulti+"?") ||
			!strings.Contains(errOut, "[y/N]") {
			t.Fatalf("stderr missing confirmation prompt: %q", errOut)
		}

		calls := e.runner.recorded()
		if len(calls) != 3 {
			t.Fatalf("runner calls=%d want 3 (dry-run + real revalidation pair): %v", len(calls), calls)
		}
		for i, call := range calls {
			if call.name != "pacman" || len(call.args) != 3 ||
				call.args[0] != "-Q" || call.args[1] != "--color" || call.args[2] != "never" {
				t.Fatalf("call %d=%+v, want pacman [-Q --color never]", i, call)
			}
		}
		indOrdAssertOnlyInstalledQueries(t, calls)
	})

	t.Run("declined confirmation cancels without elevation or revalidation query", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		e.runner.fn = indOrdInstalledRunner("app 1.0-1\n")
		e.setStdin("n\n")

		code, out, errOut := e.run("--json", "remove", "app")
		if code != 5 {
			t.Fatalf("declined exit=%d want 5 stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		if got := envelopeErrorCode(t, env); got != "cancelled" {
			t.Fatalf("declined code=%s want cancelled", got)
		}
		if e.elev.callCount() != 0 {
			t.Fatalf("declined confirmation invoked elevation")
		}
		if e.runner.callCount() != 1 {
			t.Fatalf("declined runner calls=%d want 1 initial plan query: %v", e.runner.callCount(), e.runner.recorded())
		}
		indOrdAssertOnlyInstalledQueries(t, e.runner.recorded())
	})
}

func TestIndependentOrdinaryRemoveLoggingEventsUnchanged(t *testing.T) {
	t.Run("success emits four unchanged remove events with exact target_count", func(t *testing.T) {
		const (
			appVersion   = "0.5.0-independent-test"
			invocationID = "0123456789abcdef0123456789abcdef"
		)
		clock := newIndOrdClock(fixedNow)
		e := newTestEnv(t)
		e.enableTTY()
		e.deps.Now = clock.Now
		e.deps.AppVersion = appVersion
		e.deps.InvocationID = invocationID
		sink := &indOrdLogSink{}
		sink.install(e)
		e.runner.fn = indOrdInstalledRunner("zeta 1.0-1\nalpha 2.0-1\nbeta 0.5-1\n")
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			clock.Advance(1500 * time.Millisecond)
			return elevation.Result{ExitCode: 0}, nil
		}

		code, out, errOut := e.run("--json", "--yes", "remove", "zeta", "alpha")
		if code != 0 {
			t.Fatalf("exit=%d stderr=%s out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		if env["ok"] != true {
			t.Fatalf("envelope=%v", env)
		}
		if e.elev.callCount() != 1 {
			t.Fatalf("elevation calls=%d want 1", e.elev.callCount())
		}
		req := e.elev.calls[0]
		if req.Action != elevation.ActionRemove || len(req.Operands) != 2 ||
			req.Operands[0] != "zeta" || req.Operands[1] != "alpha" {
			t.Fatalf("elevation request=%+v", req)
		}
		if sink.factoryCalls != 1 {
			t.Fatalf("logger factory calls=%d want 1", sink.factoryCalls)
		}
		if sink.lastCfg.Component != logging.ComponentCLI || sink.lastCfg.AppVersion != appVersion ||
			sink.lastCfg.InvocationID != invocationID {
			t.Fatalf("logger config=%+v", sink.lastCfg)
		}
		if sink.audit.Len() != 0 {
			t.Fatalf("audit stream received events: %q", sink.audit.String())
		}

		recs := indOrdDecodeLogRecords(t, sink.op.String())
		wantEvents := []string{"command.start", "transaction.start", "transaction.finish", "command.finish"}
		if len(recs) != len(wantEvents) {
			t.Fatalf("log records=%d want %d: %q", len(recs), len(wantEvents), sink.op.String())
		}
		for i, wantEvent := range wantEvents {
			rec := recs[i]
			if rec["event"] != wantEvent {
				t.Fatalf("record %d event=%v want %s", i, rec["event"], wantEvent)
			}
			if rec["seq"] != float64(i+1) {
				t.Fatalf("record %d seq=%v want %d", i, rec["seq"], i+1)
			}
			if rec["schema_version"] != "1" || rec["redaction_version"] != "1" {
				t.Fatalf("record %d schema/redaction=%v/%v", i, rec["schema_version"], rec["redaction_version"])
			}
			if rec["level"] != "INFO" || rec["app_version"] != appVersion ||
				rec["component"] != "cli" || rec["invocation_id"] != invocationID {
				t.Fatalf("record %d envelope fields=%v", i, rec)
			}
			if ts, _ := rec["ts"].(string); ts == "" {
				t.Fatalf("record %d missing ts", i)
			}
		}

		indOrdAssertLogKeys(t, recs[0], "operation", "target_count")
		if recs[0]["operation"] != "remove" || indOrdLogInt(t, recs[0], "target_count") != 2 {
			t.Fatalf("command.start=%v", recs[0])
		}
		indOrdAssertLogKeys(t, recs[1], "operation", "backend", "target_count")
		if recs[1]["operation"] != "remove" || recs[1]["backend"] != "pacman" ||
			indOrdLogInt(t, recs[1], "target_count") != 2 {
			t.Fatalf("transaction.start=%v", recs[1])
		}
		indOrdAssertLogKeys(t, recs[2], "operation", "backend", "target_count", "result", "duration_ms", "exit_code")
		if recs[2]["operation"] != "remove" || recs[2]["backend"] != "pacman" ||
			indOrdLogInt(t, recs[2], "target_count") != 2 || recs[2]["result"] != "success" ||
			indOrdLogInt(t, recs[2], "duration_ms") != 1500 || indOrdLogInt(t, recs[2], "exit_code") != 0 {
			t.Fatalf("transaction.finish=%v", recs[2])
		}
		indOrdAssertLogKeys(t, recs[3], "operation", "target_count", "result", "duration_ms")
		if recs[3]["operation"] != "remove" || indOrdLogInt(t, recs[3], "target_count") != 2 ||
			recs[3]["result"] != "success" || indOrdLogInt(t, recs[3], "duration_ms") != 1500 {
			t.Fatalf("command.finish=%v", recs[3])
		}
	})

	t.Run("dry-run creates no logger and emits no events", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		sink := &indOrdLogSink{}
		sink.install(e)
		e.runner.fn = indOrdInstalledRunner("app 1.0-1\n")

		code, out, errOut := e.run("--json", "--dry-run", "remove", "app")
		if code != 0 || errOut != "" {
			t.Fatalf("dry-run exit=%d stderr=%q out=%s", code, errOut, out)
		}
		if sink.factoryCalls != 0 || sink.op.Len() != 0 || sink.audit.Len() != 0 {
			t.Fatalf("dry-run logging side effects: factory=%d op=%q audit=%q", sink.factoryCalls, sink.op.String(), sink.audit.String())
		}
		if e.elev.callCount() != 0 {
			t.Fatalf("dry-run invoked elevation")
		}
	})

	t.Run("declined confirmation creates no logger and emits no events", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		sink := &indOrdLogSink{}
		sink.install(e)
		e.runner.fn = indOrdInstalledRunner("app 1.0-1\n")
		e.setStdin("n\n")

		code, out, _ := e.run("--json", "remove", "app")
		if code != 5 {
			t.Fatalf("declined exit=%d want 5 out=%s", code, out)
		}
		if got := envelopeErrorCode(t, decodeEnvelope(t, out)); got != "cancelled" {
			t.Fatalf("declined code=%s want cancelled", got)
		}
		if sink.factoryCalls != 0 || sink.op.Len() != 0 || sink.audit.Len() != 0 {
			t.Fatalf("declined logging side effects: factory=%d op=%q audit=%q", sink.factoryCalls, sink.op.String(), sink.audit.String())
		}
		if e.elev.callCount() != 0 {
			t.Fatalf("declined confirmation invoked elevation")
		}
	})
}

func TestIndependentOrdinaryRemoveHelpAndOrphanOptionIsolation(t *testing.T) {
	t.Run("remove help includes ordinary and orphan usage but keeps ordinary guidance", func(t *testing.T) {
		e := newTestEnv(t)
		e.runner.fn = indOrdInstalledRunner("app 1.0-1\n")
		missingConfig := filepath.Join(e.root, "missing-config.json")

		forms := [][]string{
			{"--json", "help", "remove"},
			{"--json", "remove", "--help"},
			{"--json", "remove", "-h"},
			{"--json", "--help", "remove"},
			{"--json", "--config", missingConfig, "help", "remove"},
		}
		var firstText string
		for _, argv := range forms {
			code, out, errOut := e.run(argv...)
			if code != 0 || errOut != "" {
				t.Fatalf("argv=%v exit=%d stderr=%q out=%s", argv, code, errOut, out)
			}
			env := decodeEnvelope(t, out)
			if env["ok"] != true || env["command"] != "help" {
				t.Fatalf("argv=%v envelope=%v", argv, env)
			}
			data := indOrdData(t, env)
			if data["topic"] != "remove" {
				t.Fatalf("argv=%v topic=%v want remove", argv, data["topic"])
			}
			text, ok := data["text"].(string)
			if !ok {
				t.Fatalf("argv=%v help text type=%T", argv, data["text"])
			}
			if firstText == "" {
				firstText = text
			} else if text != firstText {
				t.Fatalf("argv=%v help text differs from first form", argv)
			}
		}
		usageOrdinary := "pscku remove <pkg>... [options]"
		usageOrphans := "pscku remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]... [options]"
		if !strings.Contains(firstText, "Usage:\n  "+usageOrdinary+"\n  "+usageOrphans+"\n") {
			t.Fatalf("remove help missing both usage lines:\n%s", firstText)
		}
		for _, want := range []string{
			"Plan or remove exact installed package names",
			"--dry-run", "--yes", "--plan-digest",
			"--orphans", "--include-foreign", "--include-optional", "--keep <pkg>",
			"protected-root orphan cleanup mode", "takes zero operands", "read-only preview",
		} {
			if !strings.Contains(firstText, want) {
				t.Fatalf("remove help missing %q:\n%s", want, firstText)
			}
		}
		for _, deny := range []string{"--recursive", "--no-save", "--noconfirm", "--nosave", "-Rns"} {
			if strings.Contains(firstText, deny) {
				t.Fatalf("remove help advertises forbidden %q:\n%s", deny, firstText)
			}
		}
		if e.runner.callCount() != 0 || e.elev.callCount() != 0 {
			t.Fatalf("help had side effects")
		}

		code, out, errOut := e.run("--json", "help")
		if code != 0 || errOut != "" {
			t.Fatalf("root help exit=%d stderr=%q", code, errOut)
		}
		rootText := indOrdData(t, decodeEnvelope(t, out))["text"].(string)
		if !strings.Contains(rootText, "Plan or remove exact installed package names") {
			t.Fatalf("root help missing remove summary:\n%s", rootText)
		}
		for _, orphanOnly := range []string{"--orphans", "--include-foreign", "--include-optional", "--keep <pkg>"} {
			if strings.Contains(rootText, orphanOnly) {
				t.Fatalf("root help unexpectedly advertises %q:\n%s", orphanOnly, rootText)
			}
		}
	})

	t.Run("orphan-only options without --orphans require --orphans on ordinary remove", func(t *testing.T) {
		cases := []struct {
			name    string
			argv    []string
			wantOpt string
		}{
			{"include-foreign", []string{"--json", "--dry-run", "remove", "--include-foreign", "app"}, "--include-foreign"},
			{"include-optional", []string{"--json", "--dry-run", "remove", "--include-optional", "app"}, "--include-optional"},
			{"keep", []string{"--json", "--dry-run", "remove", "--keep=app", "app"}, "--keep"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				e.enableTTY()
				e.runner.fn = indOrdInstalledRunner("app 1.0-1\n")

				code, out, errOut := e.run(tc.argv...)
				if code != 2 {
					t.Fatalf("exit=%d want 2 stderr=%s out=%s", code, errOut, out)
				}
				env := decodeEnvelope(t, out)
				if env["command"] != "remove" {
					t.Fatalf("command=%v want remove", env["command"])
				}
				if got := envelopeErrorCode(t, env); got != "usage.missing_argument" {
					t.Fatalf("code=%s want usage.missing_argument", got)
				}
				details := indOrdErrorDetails(t, env)
				if details["command"] != "remove" || details["option"] != tc.wantOpt || details["missing"] != "--orphans" {
					t.Fatalf("dependency details=%v", details)
				}
				if e.runner.callCount() != 0 || e.elev.callCount() != 0 {
					t.Fatalf("unsupported orphan option had side effects")
				}
			})
		}
	})

	t.Run("removed recursive and no-save flags remain unknown on ordinary remove", func(t *testing.T) {
		for _, flag := range []string{"--recursive", "--no-save"} {
			t.Run(flag, func(t *testing.T) {
				e := newTestEnv(t)
				e.enableTTY()
				e.runner.fn = indOrdInstalledRunner("app 1.0-1\n")

				code, out, errOut := e.run("--json", "--dry-run", "remove", flag, "app")
				if code != 2 {
					t.Fatalf("exit=%d want 2 stderr=%s out=%s", code, errOut, out)
				}
				env := decodeEnvelope(t, out)
				if got := envelopeErrorCode(t, env); got != "usage.unknown_flag" {
					t.Fatalf("code=%s want usage.unknown_flag", got)
				}
				if e.runner.callCount() != 0 || e.elev.callCount() != 0 {
					t.Fatalf("unknown flag had side effects")
				}
			})
		}
	})
}

func TestIndependentNonRemoveCommandsUnaffectedByV05Options(t *testing.T) {
	t.Run("install basics unaffected", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
			if name != "pacman" {
				return pacman.Result{ExitCode: 1}, nil
			}
			if indOrdHasArg(args, "-Si") {
				return pacman.Result{Stdout: infoBlock("core", "app", "1.0-1", "x86_64")}, nil
			}
			if indOrdHasArg(args, "-Q") {
				return pacman.Result{Stdout: "other 0.1-1\n"}, nil
			}
			return pacman.Result{ExitCode: 1, Stderr: "unexpected"}, nil
		}
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			return elevation.Result{ExitCode: 0}, nil
		}

		code, out, errOut := e.run("--json", "--dry-run", "install", "app")
		if code != 0 || errOut != "" {
			t.Fatalf("install dry-run exit=%d stderr=%q out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		data := indOrdData(t, env)
		if data["operation"] != "install" || data["dry_run"] != true || indOrdHasKey(data, "orphans") {
			t.Fatalf("install dry-run data=%v", data)
		}
		installs := data["changes"].(map[string]any)["install"].([]any)
		if len(installs) != 1 {
			t.Fatalf("install changes=%v", installs)
		}
		entry := installs[0].(map[string]any)
		if entry["name"] != "app" || entry["version"] != "1.0-1" || entry["action"] != "install" ||
			entry["source"].(map[string]any)["id"] != "core" {
			t.Fatalf("install entry=%v", entry)
		}
		if e.elev.callCount() != 0 {
			t.Fatalf("install dry-run invoked elevation")
		}

		code, out, _ = e.run("--json", "--yes", "install", "app")
		if code != 0 {
			t.Fatalf("install real exit=%d", code)
		}
		env = decodeEnvelope(t, out)
		data = indOrdData(t, env)
		if data["completed"] != true || data["operation"] != "install" || indOrdHasKey(data, "orphans") {
			t.Fatalf("install completed data=%v", data)
		}
		installed := data["changes"].(map[string]any)["installed"].([]any)
		if len(installed) != 1 || installed[0].(map[string]any)["name"] != "app" {
			t.Fatalf("install completed changes=%v", data["changes"])
		}
		if e.elev.callCount() != 1 || e.elev.calls[0].Action != elevation.ActionInstall ||
			len(e.elev.calls[0].Operands) != 1 || e.elev.calls[0].Operands[0] != "app" {
			t.Fatalf("install elevation calls=%+v", e.elev.calls)
		}
		indOrdAssertOnlyInstalledQueries(t, e.runner.recorded())
	})

	t.Run("upgrade basics unaffected", func(t *testing.T) {
		e := newTestEnv(t)
		e.enableTTY()
		e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
			if name != "pacman" {
				return pacman.Result{ExitCode: 1}, nil
			}
			if indOrdHasArg(args, "-Qu") {
				return pacman.Result{Stdout: "app 1.0-1 -> 2.0-1\n"}, nil
			}
			if indOrdHasArg(args, "-Si") {
				return pacman.Result{Stdout: infoBlock("core", "app", "2.0-1", "x86_64")}, nil
			}
			if indOrdHasArg(args, "-Q") {
				return pacman.Result{Stdout: "app 1.0-1\n"}, nil
			}
			return pacman.Result{ExitCode: 1, Stderr: "unexpected"}, nil
		}
		e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
			return elevation.Result{ExitCode: 0}, nil
		}

		code, out, errOut := e.run("--json", "--dry-run", "upgrade")
		if code != 0 || errOut != "" {
			t.Fatalf("upgrade dry-run exit=%d stderr=%q out=%s", code, errOut, out)
		}
		env := decodeEnvelope(t, out)
		data := indOrdData(t, env)
		if data["operation"] != "upgrade" || data["dry_run"] != true || indOrdHasKey(data, "orphans") {
			t.Fatalf("upgrade dry-run data=%v", data)
		}
		ups := data["changes"].(map[string]any)["upgrade"].([]any)
		if len(ups) != 1 {
			t.Fatalf("upgrade changes=%v", ups)
		}
		entry := ups[0].(map[string]any)
		if entry["name"] != "app" || entry["from_version"] != "1.0-1" || entry["to_version"] != "2.0-1" ||
			entry["source"].(map[string]any)["id"] != "core" {
			t.Fatalf("upgrade entry=%v", entry)
		}
		if e.elev.callCount() != 0 {
			t.Fatalf("upgrade dry-run invoked elevation")
		}

		code, out, _ = e.run("--json", "--yes", "upgrade")
		if code != 0 {
			t.Fatalf("upgrade real exit=%d", code)
		}
		env = decodeEnvelope(t, out)
		data = indOrdData(t, env)
		if data["completed"] != true || data["operation"] != "upgrade" || indOrdHasKey(data, "orphans") {
			t.Fatalf("upgrade completed data=%v", data)
		}
		upgraded := data["changes"].(map[string]any)["upgraded"].([]any)
		if len(upgraded) != 1 || upgraded[0].(map[string]any)["name"] != "app" {
			t.Fatalf("upgrade completed changes=%v", data["changes"])
		}
		if e.elev.callCount() != 1 || e.elev.calls[0].Action != elevation.ActionFullUpgrade ||
			len(e.elev.calls[0].Operands) != 0 {
			t.Fatalf("upgrade elevation calls=%+v", e.elev.calls)
		}
		indOrdAssertOnlyInstalledQueries(t, e.runner.recorded())
	})

	t.Run("v0.5 orphan options are unsupported on install and upgrade", func(t *testing.T) {
		cases := []struct {
			argv    []string
			wantCmd string
		}{
			{[]string{"--json", "--dry-run", "install", "--orphans", "app"}, "install"},
			{[]string{"--json", "--dry-run", "install", "--include-foreign", "app"}, "install"},
			{[]string{"--json", "--dry-run", "install", "--include-optional", "app"}, "install"},
			{[]string{"--json", "--dry-run", "install", "--keep=app", "app"}, "install"},
			{[]string{"--json", "--dry-run", "upgrade", "--orphans"}, "upgrade"},
			{[]string{"--json", "--dry-run", "upgrade", "--keep=app"}, "upgrade"},
		}
		for _, tc := range cases {
			e := newTestEnv(t)
			e.enableTTY()
			e.runner.fn = indOrdInstalledRunner("app 1.0-1\n")
			code, out, errOut := e.run(tc.argv...)
			if code != 2 {
				t.Fatalf("argv=%v exit=%d want 2 stderr=%s out=%s", tc.argv, code, errOut, out)
			}
			env := decodeEnvelope(t, out)
			if env["command"] != tc.wantCmd {
				t.Fatalf("argv=%v command=%v want %s", tc.argv, env["command"], tc.wantCmd)
			}
			if got := envelopeErrorCode(t, env); got != "usage.unsupported_flag" {
				t.Fatalf("argv=%v code=%s want usage.unsupported_flag", tc.argv, got)
			}
			if e.runner.callCount() != 0 || e.elev.callCount() != 0 {
				t.Fatalf("argv=%v had side effects", tc.argv)
			}
		}
	})

	t.Run("cache and logs basics unaffected", func(t *testing.T) {
		cases := []struct {
			name    string
			argv    []string
			wantCmd string
			check   func(t *testing.T, data map[string]any)
		}{
			{
				name: "cache status", argv: []string{"--json", "cache", "status"}, wantCmd: "cache.status",
				check: func(t *testing.T, data map[string]any) {
					if data["exists"] != false {
						t.Fatalf("cache status data=%v", data)
					}
				},
			},
			{
				name: "cache verify", argv: []string{"--json", "cache", "verify"}, wantCmd: "cache.verify",
				check: func(t *testing.T, data map[string]any) {
					if data["exists"] != false || data["verified"] != true {
						t.Fatalf("cache verify data=%v", data)
					}
				},
			},
			{
				name: "logs status", argv: []string{"--json", "logs", "status"}, wantCmd: "logs.status",
				check: func(t *testing.T, data map[string]any) {
					if data["exists"] != false {
						t.Fatalf("logs status data=%v", data)
					}
				},
			},
			{
				name: "logs show", argv: []string{"--json", "logs", "show"}, wantCmd: "logs.show",
				check: func(t *testing.T, data map[string]any) {
					if data["exists"] != false {
						t.Fatalf("logs show data=%v", data)
					}
				},
			},
			{
				name: "logs purge dry-run", argv: []string{"--json", "logs", "purge", "--dry-run"}, wantCmd: "logs.purge",
				check: func(t *testing.T, data map[string]any) {
					if data["dry_run"] != true || data["exists"] != false {
						t.Fatalf("logs purge data=%v", data)
					}
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				code, out, errOut := e.run(tc.argv...)
				if code != 0 || errOut != "" {
					t.Fatalf("exit=%d stderr=%q out=%s", code, errOut, out)
				}
				env := decodeEnvelope(t, out)
				if env["ok"] != true || env["command"] != tc.wantCmd {
					t.Fatalf("envelope=%v", env)
				}
				tc.check(t, indOrdData(t, env))
				if e.runner.callCount() != 0 || e.elev.callCount() != 0 {
					t.Fatalf("command had runner/elevation side effects")
				}
			})
		}
	})

	t.Run("cache and logs reject v0.5 orphan options", func(t *testing.T) {
		cases := []struct {
			argv    []string
			wantCmd string
			wantOpt string
		}{
			{[]string{"--json", "cache", "status", "--orphans"}, "cache.status", "--orphans"},
			{[]string{"--json", "cache", "verify", "--include-foreign"}, "cache.verify", "--include-foreign"},
			{[]string{"--json", "cache", "status", "--include-optional"}, "cache.status", "--include-optional"},
			{[]string{"--json", "cache", "status", "--keep=app"}, "cache.status", "--keep"},
			{[]string{"--json", "logs", "status", "--orphans"}, "logs.status", "--orphans"},
			{[]string{"--json", "logs", "show", "--include-optional"}, "logs.show", "--include-optional"},
			{[]string{"--json", "logs", "purge", "--dry-run", "--keep=app"}, "logs.purge", "--keep"},
		}
		for _, tc := range cases {
			e := newTestEnv(t)
			code, out, errOut := e.run(tc.argv...)
			if code != 2 {
				t.Fatalf("argv=%v exit=%d want 2 stderr=%s out=%s", tc.argv, code, errOut, out)
			}
			env := decodeEnvelope(t, out)
			if env["command"] != tc.wantCmd {
				t.Fatalf("argv=%v command=%v want %s", tc.argv, env["command"], tc.wantCmd)
			}
			if got := envelopeErrorCode(t, env); got != "usage.unsupported_flag" {
				t.Fatalf("argv=%v code=%s want usage.unsupported_flag", tc.argv, got)
			}
			details := indOrdErrorDetails(t, env)
			if details["command"] != tc.wantCmd || details["option"] != tc.wantOpt {
				t.Fatalf("argv=%v details=%v", tc.argv, details)
			}
			if e.runner.callCount() != 0 || e.elev.callCount() != 0 {
				t.Fatalf("argv=%v had side effects", tc.argv)
			}
		}
	})
}
