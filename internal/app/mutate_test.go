package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pscku/internal/elevation"
	"pscku/internal/pacman"
	"pscku/internal/tty"
)

func infoBlock(repo, name, version, arch string) string {
	return "Repository : " + repo + "\nName : " + name + "\nVersion : " + version + "\nArchitecture : " + arch + "\nDescription : test package\n"
}

func installRunner(version string, installed string) func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
	return func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if name != "pacman" {
			return pacman.Result{ExitCode: 1}, nil
		}
		if containsArg(args, "-Si") {
			return pacman.Result{Stdout: infoBlock("core", "app", version, "x86_64")}, nil
		}
		if containsArg(args, "-Q") {
			return pacman.Result{Stdout: installed}, nil
		}
		return pacman.Result{ExitCode: 1, Stderr: "unexpected"}, nil
	}
}

func TestDryRunPlanDeterministicAndPlanDigest(t *testing.T) {
	e := newTestEnv(t)
	e.enableTTY()
	e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")

	code, out, errOut := e.run("--json", "--dry-run", "install", "app")
	if code != 0 {
		t.Fatalf("dry-run install exit=%d stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	if env["command"] != "install" || env["ok"] != true {
		t.Fatalf("dry-run envelope = %v", env)
	}
	data := env["data"].(map[string]any)
	if data["dry_run"] != true || data["operation"] != "install" || data["requires_review"] != false || data["requires_confirmation"] != true {
		t.Fatalf("dry-run data = %v", data)
	}
	digest, _ := data["plan_digest"].(string)
	if !strings.HasPrefix(digest, "sha256:") || len(digest) != 71 {
		t.Fatalf("plan_digest = %q", digest)
	}
	changes := data["changes"].(map[string]any)
	installs := changes["install"].([]any)
	if len(installs) != 1 {
		t.Fatalf("install changes = %v", installs)
	}
	ch := installs[0].(map[string]any)
	if ch["name"] != "app" || ch["version"] != "1.0-1" || ch["action"] != "install" {
		t.Fatalf("install change = %v", ch)
	}
	if ch["source"].(map[string]any)["id"] != "core" {
		t.Fatalf("install source = %v", ch["source"])
	}
	flags := data["manual_effect_flags"].([]any)
	if len(flags) != 4 {
		t.Fatalf("manual_effect_flags = %v", flags)
	}
	if len(data["freshness"].([]any)) == 0 {
		t.Fatalf("freshness missing: %v", data)
	}
	if e.elev.callCount() != 0 {
		t.Fatalf("dry-run invoked elevation")
	}

	// Same inputs produce the identical plan digest.
	code, out2, _ := e.run("--json", "--dry-run", "install", "app")
	if code != 0 {
		t.Fatalf("second dry-run exit=%d", code)
	}
	env2 := decodeEnvelope(t, out2)
	if env2["data"].(map[string]any)["plan_digest"] != digest {
		t.Fatalf("plan digest not deterministic")
	}

	// Supplied matching digest succeeds; mismatch fails plan.stale with exit 5.
	code, out, _ = e.run("--json", "--dry-run", "--plan-digest", digest, "install", "app")
	if code != 0 {
		t.Fatalf("dry-run matching digest exit=%d", code)
	}
	wrong := "sha256:" + strings.Repeat("0", 64)
	code, out, _ = e.run("--json", "--dry-run", "--plan-digest", wrong, "install", "app")
	if code != 5 {
		t.Fatalf("dry-run digest mismatch exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "plan.stale" {
		t.Fatalf("digest mismatch code = %s", c)
	}
	if e.elev.callCount() != 0 {
		t.Fatalf("digest mismatch invoked elevation")
	}
}

func TestMutationGatesRefuseBeforeConfigAndPlanner(t *testing.T) {
	e := newTestEnv(t)
	missingConfig := filepath.Join(e.root, "missing-config.json")
	e.runner.fn = installRunner("1.0-1", "")

	cases := []struct {
		name     string
		setup    func()
		argv     []string
		wantExit int
		wantCode string
	}{
		{
			name:     "non-tty",
			setup:    func() { e.deps.TTY = ttyStateFalse() },
			argv:     []string{"--json", "--config", missingConfig, "install", "app"},
			wantExit: 5,
			wantCode: "policy.unattended_unsupported",
		},
		{
			name: "no-input on tty",
			setup: func() {
				e.enableTTY()
				e.setStdin("\n")
			},
			argv:     []string{"--json", "--no-input", "--config", missingConfig, "install", "app"},
			wantExit: 5,
			wantCode: "policy.unattended_unsupported",
		},
		{
			name: "yes plus no-input",
			setup: func() {
				e.enableTTY()
				e.setStdin("\n")
			},
			argv:     []string{"--json", "--yes", "--no-input", "--config", missingConfig, "install", "app"},
			wantExit: 5,
			wantCode: "policy.unattended_unsupported",
		},
		{
			name:     "offline mutation",
			setup:    func() { e.enableTTY() },
			argv:     []string{"--json", "--offline", "--config", missingConfig, "install", "app"},
			wantExit: 3,
			wantCode: "offline.refused",
		},
		{
			name:     "root override mutation",
			setup:    func() { e.enableTTY() },
			argv:     []string{"--json", "--root", "/tmp", "--config", missingConfig, "install", "app"},
			wantExit: 5,
			wantCode: "policy.root_override_denied",
		},
		{
			name: "euid zero mutation",
			setup: func() {
				e.enableTTY()
				e.euid = 0
			},
			argv:     []string{"--json", "--config", missingConfig, "remove", "app"},
			wantExit: 5,
			wantCode: "policy.root_execution_denied",
		},
		{
			name: "missing elevation boundary",
			setup: func() {
				e.enableTTY()
				e.euid = os.Geteuid()
				e.deps.Elevation = nil
			},
			argv:     []string{"--json", "--config", missingConfig, "install", "app"},
			wantExit: 3,
			wantCode: "elevation.unavailable",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e.euid = os.Geteuid()
			e.deps.Elevation = e.elev
			tc.setup()
			code, out, errOut := e.run(tc.argv...)
			if code != tc.wantExit {
				t.Fatalf("exit=%d want %d stderr=%s", code, tc.wantExit, errOut)
			}
			env := decodeEnvelope(t, out)
			if c := envelopeErrorCode(t, env); c != tc.wantCode {
				t.Fatalf("code=%s want %s", c, tc.wantCode)
			}
			if e.runner.callCount() != 0 {
				t.Fatalf("planner/pacman runner called despite pre-config refusal: %v", e.runner.recorded())
			}
			if e.elev.callCount() != 0 {
				t.Fatalf("elevation called despite refusal")
			}
		})
	}

	// Effective config offline is refused before planning as well.
	e.euid = os.Geteuid()
	e.deps.Elevation = e.elev
	e.enableTTY()
	offlineConfig := filepath.Join(e.root, "offline.json")
	fileMode600(t, offlineConfig, `{"schema":"pscku.config.v1","network":{"offline":true}}`)
	code, out, _ := e.run("--json", "--config", offlineConfig, "install", "app")
	if code != 3 {
		t.Fatalf("config offline mutation exit=%d want 3", code)
	}
	env := decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "offline.refused" {
		t.Fatalf("config offline mutation code = %s", c)
	}
	if e.runner.callCount() != 0 {
		t.Fatalf("runner called for effective offline mutation")
	}
}

func ttyStateFalse() tty.TTYState { return tty.TTYState{} }

func TestRealInstallConfirmationAndElevation(t *testing.T) {
	e := newTestEnv(t)
	e.enableTTY()
	e.runner.fn = installRunner("1.0-1", "other 0.1-1\n")

	// Explicit y confirms and invokes only the fixed helper request.
	e.setStdin("y\n")
	code, out, errOut := e.run("--json", "install", "app")
	if code != 0 {
		t.Fatalf("install exit=%d stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	if env["command"] != "install" || env["ok"] != true {
		t.Fatalf("install envelope = %v", env)
	}
	data := env["data"].(map[string]any)
	if data["dry_run"] != false || data["completed"] != true || data["operation"] != "install" {
		t.Fatalf("completed data = %v", data)
	}
	changes := data["changes"].(map[string]any)
	installed := changes["installed"].([]any)
	if len(installed) != 1 || installed[0].(map[string]any)["name"] != "app" {
		t.Fatalf("installed changes = %v", installed)
	}
	if len(data["manual_effect_flags"].([]any)) != 4 {
		t.Fatalf("completed manual_effect_flags = %v", data["manual_effect_flags"])
	}
	if !strings.Contains(errOut, "install plan") || !strings.Contains(errOut, "[y/N]") {
		t.Fatalf("stderr missing plan/confirmation prompt: %q", errOut)
	}
	if e.elev.callCount() != 1 {
		t.Fatalf("elevation calls = %d, want 1", e.elev.callCount())
	}
	req := e.elev.calls[0]
	if req.Action != elevation.ActionInstall || len(req.Operands) != 1 || req.Operands[0] != "app" {
		t.Fatalf("elevation request = %+v", req)
	}

	// --yes skips only pscku's prompt; elevation still receives one request.
	e.setStdin("")
	before := e.elev.callCount()
	code, out, _ = e.run("--json", "--yes", "install", "app")
	if code != 0 {
		t.Fatalf("install --yes exit=%d", code)
	}
	if e.elev.callCount() != before+1 {
		t.Fatalf("elevation not called for --yes install")
	}

	// Decline is cancelled with exit 5 and no elevation.
	e.setStdin("n\n")
	before = e.elev.callCount()
	code, out, _ = e.run("--json", "install", "app")
	if code != 5 {
		t.Fatalf("declined install exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "cancelled" {
		t.Fatalf("declined code = %s", c)
	}
	if e.elev.callCount() != before {
		t.Fatalf("declined install invoked elevation")
	}

	// Elevation denial maps deterministically to elevation.denied exit 5.
	e.setStdin("y\n")
	e.elev.fn = func(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error) {
		return elevation.Result{}, &elevation.Error{Kind: elevation.ErrDenied, Code: "elevation.denied", Exit: 5, Op: "elevate"}
	}
	code, out, _ = e.run("--json", "--yes", "install", "app")
	if code != 5 {
		t.Fatalf("elevation denied exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "elevation.denied" {
		t.Fatalf("elevation denied code = %s", c)
	}
}

func removeUpgradeRunner() func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
	return func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if name != "pacman" {
			return pacman.Result{ExitCode: 1}, nil
		}
		if containsArg(args, "-Q") {
			return pacman.Result{Stdout: "app 1.0-1\n"}, nil
		}
		if containsArg(args, "-Qu") {
			return pacman.Result{Stdout: "app 1.0-1 -> 2.0-1\n"}, nil
		}
		if containsArg(args, "-Si") {
			return pacman.Result{Stdout: infoBlock("core", "app", "2.0-1", "x86_64")}, nil
		}
		return pacman.Result{ExitCode: 1, Stderr: "unexpected"}, nil
	}
}

func TestRemoveUpgradePlanAndExecution(t *testing.T) {
	e := newTestEnv(t)
	e.enableTTY()
	e.runner.fn = removeUpgradeRunner()

	// Remove dry-run.
	code, out, errOut := e.run("--json", "--dry-run", "remove", "app")
	if code != 0 {
		t.Fatalf("remove dry-run exit=%d stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	data := env["data"].(map[string]any)
	changes := data["changes"].(map[string]any)
	removes := changes["remove"].([]any)
	if len(removes) != 1 {
		t.Fatalf("remove changes = %v", removes)
	}
	rem := removes[0].(map[string]any)
	if rem["name"] != "app" || rem["version"] != "1.0-1" || rem["action"] != "remove" || rem["source"] != nil {
		t.Fatalf("remove change = %v", rem)
	}

	// Real remove uses only helper action remove.
	code, out, _ = e.run("--json", "--yes", "remove", "app")
	if code != 0 {
		t.Fatalf("remove --yes exit=%d", code)
	}
	if e.elev.callCount() != 1 {
		t.Fatalf("remove elevation calls = %d", e.elev.callCount())
	}
	req := e.elev.calls[0]
	if req.Action != elevation.ActionRemove || len(req.Operands) != 1 || req.Operands[0] != "app" {
		t.Fatalf("remove elevation request = %+v", req)
	}
	env = decodeEnvelope(t, out)
	completed := env["data"].(map[string]any)
	if len(completed["changes"].(map[string]any)["removed"].([]any)) != 1 {
		t.Fatalf("remove completed data = %v", completed)
	}

	// Upgrade dry-run maps installed -> candidate.
	code, out, errOut = e.run("--json", "--dry-run", "upgrade")
	if code != 0 {
		t.Fatalf("upgrade dry-run exit=%d stderr=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	data = env["data"].(map[string]any)
	ups := data["changes"].(map[string]any)["upgrade"].([]any)
	if len(ups) != 1 {
		t.Fatalf("upgrade changes = %v", ups)
	}
	up := ups[0].(map[string]any)
	if up["name"] != "app" || up["from_version"] != "1.0-1" || up["to_version"] != "2.0-1" || up["source"].(map[string]any)["id"] != "core" {
		t.Fatalf("upgrade change = %v", up)
	}

	// Real full upgrade uses the closed full-upgrade action with no operands.
	before := e.elev.callCount()
	code, out, _ = e.run("--json", "--yes", "upgrade")
	if code != 0 {
		t.Fatalf("upgrade --yes exit=%d", code)
	}
	if e.elev.callCount() != before+1 {
		t.Fatalf("upgrade elevation not called")
	}
	upReq := e.elev.calls[len(e.elev.calls)-1]
	if upReq.Action != elevation.ActionFullUpgrade || len(upReq.Operands) != 0 {
		t.Fatalf("upgrade elevation request = %+v", upReq)
	}
	env = decodeEnvelope(t, out)
	if len(env["data"].(map[string]any)["changes"].(map[string]any)["upgraded"].([]any)) != 1 {
		t.Fatalf("upgrade completed data = %v", env["data"])
	}

	// Upgrade rejects operands.
	code, out, _ = e.run("--json", "--dry-run", "upgrade", "extra")
	if code != 2 {
		t.Fatalf("upgrade operand exit=%d want 2", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "usage.invalid_argument" {
		t.Fatalf("upgrade operand code = %s", c)
	}

	// Missing remove target blocks with canonical diagnostics and exit 4.
	code, out, _ = e.run("--json", "--dry-run", "remove", "missing")
	if code != 4 {
		t.Fatalf("missing remove exit=%d want 4", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "package.not_found" {
		t.Fatalf("missing remove code = %s", c)
	}
	details := env["error"].(map[string]any)["details"].(map[string]any)
	if details["operation"] != "remove" || details["plan_status"] != "BLOCKED" {
		t.Fatalf("blocked remove details = %v", details)
	}
	diags := details["diagnostics"].([]any)
	if len(diags) == 0 || diags[0].(map[string]any)["stage"] != "resolve" {
		t.Fatalf("blocked diagnostics = %v", diags)
	}
}

func TestRealMutationRevalidationDriftFailsStale(t *testing.T) {
	e := newTestEnv(t)
	e.enableTTY()
	calls := 0
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Si") {
			calls++
			version := "1.0-1"
			if calls > 1 {
				version = "2.0-1"
			}
			return pacman.Result{Stdout: infoBlock("core", "app", version, "x86_64")}, nil
		}
		if containsArg(args, "-Q") {
			return pacman.Result{Stdout: ""}, nil
		}
		return pacman.Result{ExitCode: 1}, nil
	}
	code, out, _ := e.run("--json", "--yes", "install", "app")
	if code != 5 {
		t.Fatalf("drift exit=%d want 5", code)
	}
	env := decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "plan.stale" {
		t.Fatalf("drift code = %s", c)
	}
	if e.elev.callCount() != 0 {
		t.Fatalf("drift invoked elevation")
	}
}
