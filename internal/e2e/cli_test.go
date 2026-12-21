package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pscku/internal/aur"
	"pscku/internal/doctor"
	"pscku/internal/elevation"
	"pscku/internal/pacman"
)

func minimalPublicKeyBytes() []byte {
	// New-format OpenPGP public-key packet (tag 6) with a six-byte body.
	return []byte{0xC6, 6, 0, 0, 0, 0, 0, 0}
}

func infoBlock(repo, name, version, arch string) string {
	return "Repository : " + repo + "\nName : " + name + "\nVersion : " + version + "\nArchitecture : " + arch + "\nDescription : test package\n"
}

func readRegistrySources(t *testing.T, path string) []any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read registry %s: %v", path, err)
	}
	var reg map[string]any
	if err := json.Unmarshal(data, &reg); err != nil {
		t.Fatalf("decode registry %s: %v", path, err)
	}
	sources, ok := reg["sources"].([]any)
	if !ok {
		t.Fatalf("registry sources is not an array: %v", reg)
	}
	return sources
}

func TestHelpAndVersionContractsWithoutConfig(t *testing.T) {
	e := newTestEnv(t)
	missingConfig := filepath.Join(e.root, "missing-config.json")

	cases := []struct {
		name    string
		argv    []string
		command string
		topic   string
	}{
		{"version command", []string{"--json", "--config", missingConfig, "version"}, "version", ""},
		{"version flag", []string{"--json", "--config", missingConfig, "--version"}, "version", ""},
		{"help command", []string{"--json", "--config", missingConfig, "help"}, "help", "pscku"},
		{"help group", []string{"--json", "--config", missingConfig, "help", "source"}, "help", "source"},
		{"help command path", []string{"--json", "--config", missingConfig, "help", "source", "add"}, "help", "source.add"},
	}
	var version string
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := e.run(tc.argv...)
			env, data := requireSuccessEnvelope(t, code, out, errOut, tc.command)
			if strings.TrimSpace(errOut) != "" {
				t.Fatalf("success diagnostic leaked to stderr: %q", errOut)
			}
			if len(env["warnings"].([]any)) != 0 {
				t.Fatalf("unexpected warnings: %v", env["warnings"])
			}
			if tc.command == "version" {
				if data["name"] != "pscku" {
					t.Fatalf("version data name = %v", data["name"])
				}
				v, _ := data["version"].(string)
				if v == "" {
					t.Fatalf("version data version is empty: %v", data)
				}
				version = v
				if len(data) != 2 {
					t.Fatalf("version JSON data must be exactly name/version: %v", data)
				}
			} else {
				if data["topic"] != tc.topic {
					t.Fatalf("help topic = %v, want %q", data["topic"], tc.topic)
				}
				text, _ := data["text"].(string)
				if !strings.Contains(text, "Usage:") || !strings.Contains(text, "pscku") {
					t.Fatalf("help text missing usage: %q", text)
				}
			}
			assertNoSecretLeak(t, out, errOut)
		})
	}

	// Human output goes to stdout only and never requires configuration.
	code, out, errOut := e.run("--config", missingConfig, "version")
	if code != 0 || errOut != "" {
		t.Fatalf("human version exit=%d stderr=%q", code, errOut)
	}
	if version != "" && strings.TrimSpace(out) != "pscku "+version {
		t.Fatalf("human version = %q, want pscku %s", out, version)
	}

	code, out, errOut = e.run("--config", missingConfig, "help")
	if code != 0 || errOut != "" || !strings.Contains(out, "Usage:") || !strings.Contains(out, "pscku") {
		t.Fatalf("human help exit=%d out=%q stderr=%q", code, out, errOut)
	}
}

func TestUnknownCommandAndFlagContracts(t *testing.T) {
	e := newTestEnv(t)

	code, out, errOut := e.run("--json", "bogus")
	requireErrorEnvelope(t, code, out, errOut, 2, "usage.unknown_command", nil)
	assertNoSecretLeak(t, out, errOut)

	code, out, errOut = e.run("bogus")
	requireHumanError(t, code, out, errOut, 2, "usage.unknown_command")
	assertNoSecretLeak(t, out, errOut)

	code, out, errOut = e.run("--json", "--definitely-unknown")
	requireErrorEnvelope(t, code, out, errOut, 2, "usage.unknown_flag", nil)

	// --json is honored by the argv pre-scan even when it follows the bad flag.
	code, out, errOut = e.run("--definitely-unknown", "--json")
	requireErrorEnvelope(t, code, out, errOut, 2, "usage.unknown_flag", nil)

	code, out, errOut = e.run("--no-such-flag", "--json", "list")
	requireErrorEnvelope(t, code, out, errOut, 2, "usage.unknown_flag", "list")

	code, out, errOut = e.run("--no-such-flag")
	requireHumanError(t, code, out, errOut, 2, "usage.unknown_flag")

	// Bare non-TTY invocation is usage.no_command exit 2, not help.
	code, out, errOut = e.run("--json")
	requireErrorEnvelope(t, code, out, errOut, 2, "usage.no_command", nil)
}

func TestOfficialSearchSuccessEmptyAndArgvSafety(t *testing.T) {
	e := newTestEnv(t)
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Ss") {
			return pacman.Result{Stdout: "core/app 1.0-1\n    Fast app\n"}, nil
		}
		return pacman.Result{ExitCode: 1, Stderr: "unexpected query"}, nil
	}

	code, out, errOut := e.run("--json", "--source", "official", "search", "app")
	if code != 0 {
		t.Fatalf("search exit=%d stderr=%s", code, errOut)
	}
	env, data := requireSuccessEnvelope(t, code, out, errOut, "search")
	if errOut != "" {
		t.Fatalf("explicit official search should have no stderr diagnostics: %q", errOut)
	}
	if len(env["warnings"].([]any)) != 0 {
		t.Fatalf("unexpected warnings: %v", env["warnings"])
	}
	items := data["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("search items = %v", items)
	}
	item := items[0].(map[string]any)
	if item["name"] != "app" || item["version"] != "1.0-1" || item["description"] != "Fast app" {
		t.Fatalf("search item = %v", item)
	}
	src := item["source"].(map[string]any)
	if src["kind"] != "official" || src["id"] != "core" {
		t.Fatalf("search source = %v", src)
	}
	if len(data["freshness"].([]any)) == 0 {
		t.Fatalf("search freshness missing")
	}
	calls := e.runner.recorded()
	if len(calls) != 1 {
		t.Fatalf("search pacman calls = %v, want 1", calls)
	}
	assertReadOnlyPacmanCall(t, calls[0].name, calls[0].args)
	assertShimCalls(t, [][]string{calls[0].args}, [][]string{{"-Ss", "--color", "never", "--", "app"}})

	// Multiple terms are literal, ERE-escaped, and passed as separate argv entries.
	e.resetCalls()
	code, out, errOut = e.run("--json", "--source", "official", "search", "a.b", "app")
	if code != 0 {
		t.Fatalf("multi-term search exit=%d stderr=%s", code, errOut)
	}
	requireSuccessEnvelope(t, code, out, errOut, "search")
	calls = e.runner.recorded()
	if len(calls) != 1 {
		t.Fatalf("multi-term calls = %v", calls)
	}
	assertReadOnlyPacmanCall(t, calls[0].name, calls[0].args)
	assertShimCalls(t, [][]string{calls[0].args}, [][]string{{"-Ss", "--color", "never", "--", `a\.b`, "app"}})

	// Empty search is a successful empty result.
	e.resetCalls()
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		return pacman.Result{ExitCode: 1, Stderr: "error: no packages found\n"}, nil
	}
	code, out, errOut = e.run("--json", "--source", "official", "search", "nomatch")
	if code != 0 {
		t.Fatalf("empty search exit=%d stderr=%s", code, errOut)
	}
	_, data = requireSuccessEnvelope(t, code, out, errOut, "search")
	if items := data["items"].([]any); len(items) != 0 {
		t.Fatalf("empty search items = %v", items)
	}
	calls = e.runner.recorded()
	if len(calls) != 1 {
		t.Fatalf("empty search calls = %v", calls)
	}
	assertReadOnlyPacmanCall(t, calls[0].name, calls[0].args)
	assertShimCalls(t, [][]string{calls[0].args}, [][]string{{"-Ss", "--color", "never", "--", "nomatch"}})

	// Human empty result writes to stdout only.
	code, out, errOut = e.run("--source", "official", "search", "nomatch")
	if code != 0 || out != "No results.\n" || errOut != "" {
		t.Fatalf("human empty search exit=%d out=%q stderr=%q", code, out, errOut)
	}

	// Human success table stays on stdout.
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		return pacman.Result{Stdout: "core/app 1.0-1\n    Fast app\n"}, nil
	}
	code, out, errOut = e.run("--source", "official", "search", "app")
	if code != 0 || errOut != "" || !strings.Contains(out, "core") || !strings.Contains(out, "app") || !strings.Contains(out, "1.0-1") {
		t.Fatalf("human search exit=%d out=%q stderr=%q", code, out, errOut)
	}
}

func TestOfficialInfoSuccessAndNotFound(t *testing.T) {
	e := newTestEnv(t)
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Si") {
			return pacman.Result{Stdout: infoBlock("core", "app", "1.0-1", "x86_64")}, nil
		}
		if containsArg(args, "-Q") {
			return pacman.Result{Stdout: "app 1.0-1\n"}, nil
		}
		return pacman.Result{ExitCode: 1, Stderr: "unexpected query"}, nil
	}

	code, out, errOut := e.run("--json", "--source", "official", "info", "app")
	if code != 0 {
		t.Fatalf("info exit=%d stderr=%s", code, errOut)
	}
	_, data := requireSuccessEnvelope(t, code, out, errOut, "info")
	if errOut != "" {
		t.Fatalf("info success stderr = %q", errOut)
	}
	items := data["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("info items = %v", items)
	}
	item := items[0].(map[string]any)
	if item["name"] != "app" || item["version"] != "1.0-1" || item["arch"] != "x86_64" ||
		item["installed"] != true || item["installed_version"] != "1.0-1" {
		t.Fatalf("info item = %v", item)
	}
	calls := e.runner.recorded()
	if len(calls) != 2 {
		t.Fatalf("info calls = %v, want 2", calls)
	}
	for _, call := range calls {
		assertReadOnlyPacmanCall(t, call.name, call.args)
	}
	assertShimCalls(t, [][]string{calls[0].args, calls[1].args}, [][]string{
		{"-Si", "--color", "never", "--", "app"},
		{"-Q", "--color", "never"},
	})

	// Not found maps to exit 4 and package.not_found with target details.
	e.resetCalls()
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		return pacman.Result{ExitCode: 1, Stderr: "error: target not found: missing\n"}, nil
	}
	code, out, errOut = e.run("--json", "--source", "official", "info", "missing")
	_, details := requireErrorEnvelope(t, code, out, errOut, 4, "package.not_found", "info")
	targets, ok := details["targets"].([]any)
	if !ok || len(targets) != 1 || targets[0] != "missing" {
		t.Fatalf("not-found details = %v", details)
	}
	calls = e.runner.recorded()
	if len(calls) != 1 {
		t.Fatalf("not-found calls = %v, want only -Si", calls)
	}
	assertReadOnlyPacmanCall(t, calls[0].name, calls[0].args)
	assertShimCalls(t, [][]string{calls[0].args}, [][]string{{"-Si", "--color", "never", "--", "missing"}})

	// Human not-found keeps stdout empty and diagnostics on stderr.
	code, out, errOut = e.run("--source", "official", "info", "missing")
	requireHumanError(t, code, out, errOut, 4, "package.not_found")
}

func TestOfficialListAndUpgradeableContracts(t *testing.T) {
	e := newTestEnv(t)
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Q") {
			return pacman.Result{Stdout: "zlib 1.3-1\napp 1.0-1\n"}, nil
		}
		return pacman.Result{ExitCode: 1, Stderr: "unexpected query"}, nil
	}
	code, out, errOut := e.run("--json", "list")
	if code != 0 {
		t.Fatalf("list exit=%d stderr=%s", code, errOut)
	}
	_, data := requireSuccessEnvelope(t, code, out, errOut, "list")
	if errOut != "" {
		t.Fatalf("list success stderr = %q", errOut)
	}
	items := data["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("list items = %v", items)
	}
	if items[0].(map[string]any)["name"] != "app" || items[1].(map[string]any)["name"] != "zlib" {
		t.Fatalf("list order = %v", items)
	}
	if items[0].(map[string]any)["reason"] != "unknown" {
		t.Fatalf("list reason = %v", items[0])
	}
	calls := e.runner.recorded()
	if len(calls) != 1 {
		t.Fatalf("list calls = %v", calls)
	}
	assertReadOnlyPacmanCall(t, calls[0].name, calls[0].args)
	assertShimCalls(t, [][]string{calls[0].args}, [][]string{{"-Q", "--color", "never"}})

	// Empty installed list succeeds and human output stays on stdout.
	e.resetCalls()
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		return pacman.Result{}, nil
	}
	code, out, errOut = e.run("--json", "list")
	if code != 0 {
		t.Fatalf("empty list exit=%d stderr=%s", code, errOut)
	}
	_, data = requireSuccessEnvelope(t, code, out, errOut, "list")
	if len(data["items"].([]any)) != 0 {
		t.Fatalf("empty list items = %v", data["items"])
	}
	code, out, errOut = e.run("list")
	if code != 0 || out != "No installed packages.\n" || errOut != "" {
		t.Fatalf("human empty list exit=%d out=%q stderr=%q", code, out, errOut)
	}

	// Upgradeable success enriches source repository with a read-only -Si call.
	e.resetCalls()
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Qu") {
			return pacman.Result{Stdout: "app 1.0-1 -> 2.0-1 [ignored]\n"}, nil
		}
		if containsArg(args, "-Si") {
			return pacman.Result{Stdout: infoBlock("core", "app", "2.0-1", "x86_64")}, nil
		}
		return pacman.Result{ExitCode: 1, Stderr: "unexpected query"}, nil
	}
	code, out, errOut = e.run("--json", "upgradeable")
	if code != 0 {
		t.Fatalf("upgradeable exit=%d stderr=%s", code, errOut)
	}
	_, data = requireSuccessEnvelope(t, code, out, errOut, "upgradeable")
	if errOut != "" {
		t.Fatalf("upgradeable success stderr = %q", errOut)
	}
	items = data["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("upgradeable items = %v", items)
	}
	up := items[0].(map[string]any)
	if up["name"] != "app" || up["current_version"] != "1.0-1" || up["candidate_version"] != "2.0-1" || up["ignored"] != true {
		t.Fatalf("upgradeable item = %v", up)
	}
	if up["source"].(map[string]any)["id"] != "core" {
		t.Fatalf("upgradeable source = %v", up["source"])
	}
	calls = e.runner.recorded()
	if len(calls) != 2 {
		t.Fatalf("upgradeable calls = %v, want 2", calls)
	}
	for _, call := range calls {
		assertReadOnlyPacmanCall(t, call.name, call.args)
	}
	assertShimCalls(t, [][]string{calls[0].args, calls[1].args}, [][]string{
		{"-Qu", "--color", "never"},
		{"-Si", "--color", "never", "--", "app"},
	})

	// Empty upgradeable succeeds without enrichment.
	e.resetCalls()
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		return pacman.Result{ExitCode: 1, Stderr: "error: nothing to do\n"}, nil
	}
	code, out, errOut = e.run("--json", "upgradeable")
	if code != 0 {
		t.Fatalf("empty upgradeable exit=%d stderr=%s", code, errOut)
	}
	_, data = requireSuccessEnvelope(t, code, out, errOut, "upgradeable")
	if len(data["items"].([]any)) != 0 {
		t.Fatalf("empty upgradeable items = %v", data["items"])
	}
	calls = e.runner.recorded()
	if len(calls) != 1 {
		t.Fatalf("empty upgradeable calls = %v", calls)
	}
	assertReadOnlyPacmanCall(t, calls[0].name, calls[0].args)
	assertShimCalls(t, [][]string{calls[0].args}, [][]string{{"-Qu", "--color", "never"}})
	code, out, errOut = e.run("upgradeable")
	if code != 0 || errOut != "" || !strings.Contains(out, "No available official upgrades") {
		t.Fatalf("human empty upgradeable exit=%d out=%q stderr=%q", code, out, errOut)
	}
}

func TestDryRunPlanDigestsDeterministic(t *testing.T) {
	t.Run("install", func(t *testing.T) {
		e := newTestEnv(t)
		e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
			if containsArg(args, "-Si") {
				return pacman.Result{Stdout: infoBlock("core", "app", "1.0-1", "x86_64")}, nil
			}
			if containsArg(args, "-Q") {
				return pacman.Result{Stdout: "other 0.1-1\n"}, nil
			}
			return pacman.Result{ExitCode: 1, Stderr: "unexpected query"}, nil
		}
		var digest string
		for i := 0; i < 2; i++ {
			code, out, errOut := e.run("--json", "--dry-run", "install", "app")
			if code != 0 {
				t.Fatalf("dry-run install #%d exit=%d stderr=%s", i+1, code, errOut)
			}
			_, data := requireSuccessEnvelope(t, code, out, errOut, "install")
			if errOut != "" {
				t.Fatalf("dry-run stderr = %q", errOut)
			}
			if data["dry_run"] != true || data["operation"] != "install" || data["requires_confirmation"] != true || data["requires_review"] != false {
				t.Fatalf("dry-run data = %v", data)
			}
			d, _ := data["plan_digest"].(string)
			if !strings.HasPrefix(d, "sha256:") || len(d) != 71 {
				t.Fatalf("plan_digest = %q", d)
			}
			if digest == "" {
				digest = d
			} else if d != digest {
				t.Fatalf("plan digest changed: %q vs %q", d, digest)
			}
			installs := data["changes"].(map[string]any)["install"].([]any)
			if len(installs) != 1 {
				t.Fatalf("install changes = %v", installs)
			}
			ch := installs[0].(map[string]any)
			if ch["name"] != "app" || ch["version"] != "1.0-1" || ch["action"] != "install" || ch["source"].(map[string]any)["id"] != "core" {
				t.Fatalf("install change = %v", ch)
			}
			if len(data["manual_effect_flags"].([]any)) != 4 || len(data["freshness"].([]any)) == 0 {
				t.Fatalf("dry-run metadata = %v", data)
			}
			for _, call := range e.runner.recorded() {
				assertReadOnlyPacmanCall(t, call.name, call.args)
			}
			if e.elev.callCount() != 0 {
				t.Fatalf("dry-run invoked elevation")
			}
		}
		// Digest mismatch fails closed without elevation.
		wrong := "sha256:" + strings.Repeat("0", 64)
		code, out, errOut := e.run("--json", "--dry-run", "--plan-digest", wrong, "install", "app")
		requireErrorEnvelope(t, code, out, errOut, 5, "plan.stale", "install")
		if e.elev.callCount() != 0 {
			t.Fatalf("digest mismatch invoked elevation")
		}
	})

	t.Run("remove", func(t *testing.T) {
		e := newTestEnv(t)
		e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
			if containsArg(args, "-Q") {
				return pacman.Result{Stdout: "app 1.0-1\n"}, nil
			}
			return pacman.Result{ExitCode: 1, Stderr: "unexpected query"}, nil
		}
		var digest string
		for i := 0; i < 2; i++ {
			code, out, errOut := e.run("--json", "--dry-run", "remove", "app")
			if code != 0 {
				t.Fatalf("dry-run remove #%d exit=%d stderr=%s", i+1, code, errOut)
			}
			_, data := requireSuccessEnvelope(t, code, out, errOut, "remove")
			d, _ := data["plan_digest"].(string)
			if !strings.HasPrefix(d, "sha256:") || len(d) != 71 {
				t.Fatalf("remove plan_digest = %q", d)
			}
			if digest == "" {
				digest = d
			} else if d != digest {
				t.Fatalf("remove plan digest changed: %q vs %q", d, digest)
			}
			removes := data["changes"].(map[string]any)["remove"].([]any)
			if len(removes) != 1 {
				t.Fatalf("remove changes = %v", removes)
			}
			rem := removes[0].(map[string]any)
			if rem["name"] != "app" || rem["version"] != "1.0-1" || rem["action"] != "remove" || rem["source"] != nil {
				t.Fatalf("remove change = %v", rem)
			}
			for _, call := range e.runner.recorded() {
				assertReadOnlyPacmanCall(t, call.name, call.args)
			}
			if e.elev.callCount() != 0 {
				t.Fatalf("remove dry-run invoked elevation")
			}
		}
	})

	t.Run("upgrade", func(t *testing.T) {
		e := newTestEnv(t)
		e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
			switch {
			case containsArg(args, "-Q"):
				return pacman.Result{Stdout: "app 1.0-1\n"}, nil
			case containsArg(args, "-Qu"):
				return pacman.Result{Stdout: "app 1.0-1 -> 2.0-1\n"}, nil
			case containsArg(args, "-Si"):
				return pacman.Result{Stdout: infoBlock("core", "app", "2.0-1", "x86_64")}, nil
			default:
				return pacman.Result{ExitCode: 1, Stderr: "unexpected query"}, nil
			}
		}
		var digest string
		for i := 0; i < 2; i++ {
			code, out, errOut := e.run("--json", "--dry-run", "upgrade")
			if code != 0 {
				t.Fatalf("dry-run upgrade #%d exit=%d stderr=%s", i+1, code, errOut)
			}
			_, data := requireSuccessEnvelope(t, code, out, errOut, "upgrade")
			d, _ := data["plan_digest"].(string)
			if !strings.HasPrefix(d, "sha256:") || len(d) != 71 {
				t.Fatalf("upgrade plan_digest = %q", d)
			}
			if digest == "" {
				digest = d
			} else if d != digest {
				t.Fatalf("upgrade plan digest changed: %q vs %q", d, digest)
			}
			ups := data["changes"].(map[string]any)["upgrade"].([]any)
			if len(ups) != 1 {
				t.Fatalf("upgrade changes = %v", ups)
			}
			up := ups[0].(map[string]any)
			if up["name"] != "app" || up["from_version"] != "1.0-1" || up["to_version"] != "2.0-1" ||
				up["source"].(map[string]any)["id"] != "core" {
				t.Fatalf("upgrade change = %v", up)
			}
			for _, call := range e.runner.recorded() {
				assertReadOnlyPacmanCall(t, call.name, call.args)
			}
			if e.elev.callCount() != 0 {
				t.Fatalf("upgrade dry-run invoked elevation")
			}
		}
	})
}

func TestMutationRefusalGatesBeforePlanning(t *testing.T) {
	type gateCase struct {
		name       string
		setup      func(t *testing.T, e *testEnv) func()
		argv       []string
		configFile string
		wantExit   int
		wantCode   string
		command    string
	}
	cases := []gateCase{
		{
			name:     "non-tty install",
			setup:    func(t *testing.T, e *testEnv) func() { return nil },
			argv:     []string{"--json", "install", "app"},
			wantExit: 5,
			wantCode: "policy.unattended_unsupported",
			command:  "install",
		},
		{
			name:     "non-tty remove",
			setup:    func(t *testing.T, e *testEnv) func() { return nil },
			argv:     []string{"--json", "remove", "app"},
			wantExit: 5,
			wantCode: "policy.unattended_unsupported",
			command:  "remove",
		},
		{
			name:     "non-tty upgrade",
			setup:    func(t *testing.T, e *testEnv) func() { return nil },
			argv:     []string{"--json", "upgrade"},
			wantExit: 5,
			wantCode: "policy.unattended_unsupported",
			command:  "upgrade",
		},
		{
			name: "no-input on tty",
			setup: func(t *testing.T, e *testEnv) func() {
				e.enableTTY()
				tr := newTrackingReader("y\n")
				e.deps.Stdin = tr
				return func() {
					if tr.readCount() != 0 {
						t.Fatalf("--no-input refusal read stdin %d times", tr.readCount())
					}
				}
			},
			argv:     []string{"--json", "--no-input", "install", "app"},
			wantExit: 5,
			wantCode: "policy.unattended_unsupported",
			command:  "install",
		},
		{
			name: "root override",
			setup: func(t *testing.T, e *testEnv) func() {
				e.enableTTY()
				return nil
			},
			argv:     []string{"--json", "--root", "/tmp", "install", "app"},
			wantExit: 5,
			wantCode: "policy.root_override_denied",
			command:  "install",
		},
		{
			name: "offline flag",
			setup: func(t *testing.T, e *testEnv) func() {
				e.enableTTY()
				return nil
			},
			argv:     []string{"--json", "--offline", "install", "app"},
			wantExit: 3,
			wantCode: "offline.refused",
			command:  "install",
		},
		{
			name: "effective config offline",
			setup: func(t *testing.T, e *testEnv) func() {
				e.enableTTY()
				return nil
			},
			argv:       []string{"--json", "--config", "", "install", "app"},
			configFile: "offline-config.json",
			wantExit:   3,
			wantCode:   "offline.refused",
			command:    "install",
		},
		{
			name: "euid zero",
			setup: func(t *testing.T, e *testEnv) func() {
				e.enableTTY()
				e.euid = 0
				return nil
			},
			argv:     []string{"--json", "install", "app"},
			wantExit: 5,
			wantCode: "policy.root_execution_denied",
			command:  "install",
		},
		{
			name: "missing elevation boundary",
			setup: func(t *testing.T, e *testEnv) func() {
				e.enableTTY()
				e.deps.Elevation = nil
				return nil
			},
			argv:     []string{"--json", "install", "app"},
			wantExit: 3,
			wantCode: "elevation.unavailable",
			command:  "install",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			verify := tc.setup(t, e)
			argv := append([]string(nil), tc.argv...)
			if tc.configFile != "" {
				path := filepath.Join(e.root, tc.configFile)
				fileMode600(t, path, `{"schema":"pscku.config.v1","network":{"offline":true}}`)
				argv[2] = path
			}
			code, out, errOut := e.run(argv...)
			requireErrorEnvelope(t, code, out, errOut, tc.wantExit, tc.wantCode, tc.command)
			if verify != nil {
				verify()
			}
			if e.runner.callCount() != 0 {
				t.Fatalf("refusal invoked pacman runner: %v", e.runner.recorded())
			}
			if e.elev.callCount() != 0 {
				t.Fatalf("refusal invoked elevation")
			}
			assertNoSecretLeak(t, out, errOut)
		})
	}
}

func TestRealInstallConfirmationAndFakeElevation(t *testing.T) {
	e := newTestEnv(t)
	e.enableTTY()
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Si") {
			return pacman.Result{Stdout: infoBlock("core", "app", "1.0-1", "x86_64")}, nil
		}
		if containsArg(args, "-Q") {
			return pacman.Result{Stdout: "other 0.1-1\n"}, nil
		}
		return pacman.Result{ExitCode: 1, Stderr: "unexpected query"}, nil
	}

	e.setStdin("y\n")
	code, out, errOut := e.run("--json", "install", "app")
	_, data := requireSuccessEnvelope(t, code, out, errOut, "install")
	if data["dry_run"] != false || data["completed"] != true || data["operation"] != "install" {
		t.Fatalf("completed data = %v", data)
	}
	installed := data["changes"].(map[string]any)["installed"].([]any)
	if len(installed) != 1 || installed[0].(map[string]any)["name"] != "app" {
		t.Fatalf("installed changes = %v", installed)
	}
	if !strings.Contains(errOut, "install plan") || !strings.Contains(errOut, "[y/N]") {
		t.Fatalf("stderr missing plan/confirmation prompt: %q", errOut)
	}
	if e.elev.callCount() != 1 {
		t.Fatalf("elevation calls = %d, want 1", e.elev.callCount())
	}
	req := e.elev.recorded()[0]
	if req.Action != elevation.ActionInstall || len(req.Operands) != 1 || req.Operands[0] != "app" {
		t.Fatalf("elevation request = %+v", req)
	}
	assertNoSecretLeak(t, out, errOut)

	// Declining confirmation cancels with exit 5 and no elevation.
	before := e.elev.callCount()
	e.setStdin("n\n")
	code, out, errOut = e.run("--json", "install", "app")
	requireErrorEnvelope(t, code, out, errOut, 5, "cancelled", "install")
	if e.elev.callCount() != before {
		t.Fatalf("declined install invoked elevation")
	}

	// --yes suppresses pscku's prompt but still calls the fixed elevation client.
	e.setStdin("")
	code, out, errOut = e.run("--json", "--yes", "install", "app")
	requireSuccessEnvelope(t, code, out, errOut, "install")
	if e.elev.callCount() != before+1 {
		t.Fatalf("--yes install elevation calls = %d, want %d", e.elev.callCount(), before+1)
	}
}

func TestSourceRegistryLifecycleWithTempXDG(t *testing.T) {
	e := newTestEnv(t)
	fpr := strings.Repeat("a", 40)
	e.gpg.fpr = strings.ToUpper(fpr)
	keyPath := filepath.Join(e.root, "pubkey.gpg")
	if err := os.WriteFile(keyPath, minimalPublicKeyBytes(), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatalf("chmod key file: %v", err)
	}
	location := "https://example.invalid/manifest.json"
	regPath := filepath.Join(e.root, "config", "pscku", "sources.json")
	keyDir := filepath.Join(e.root, "state", "pscku", "v1", "keyrings", "example")
	stateFile := filepath.Join(e.root, "state", "pscku", "v1", "sources", "example.json")

	code, out, errOut := e.run("--json", "source", "list")
	_, data := requireSuccessEnvelope(t, code, out, errOut, "source.list")
	if len(data["sources"].([]any)) != 0 {
		t.Fatalf("initial sources = %v", data["sources"])
	}
	code, out, errOut = e.run("source", "list")
	if code != 0 || out != "No external sources configured.\n" || errOut != "" {
		t.Fatalf("human empty source list exit=%d out=%q stderr=%q", code, out, errOut)
	}

	// Missing trust material fails closed without creating the registry.
	code, out, errOut = e.run("--json", "source", "add", "fresh", location, "--fingerprint", fpr)
	requireErrorEnvelope(t, code, out, errOut, 5, "verification.failed", "source.add")
	if _, err := os.Lstat(regPath); !os.IsNotExist(err) {
		t.Fatalf("registry created on failed trust validation: %v", err)
	}

	code, out, errOut = e.run("--json", "source", "add", "example", location,
		"--fingerprint", fpr,
		"--allowed-origin", "https://example.invalid",
		"--key-file", keyPath)
	_, data = requireSuccessEnvelope(t, code, out, errOut, "source.add")
	src := data["source"].(map[string]any)
	if src["id"] != "example" || src["kind"] != "manifest" || src["location"] != location || src["enabled"] != true {
		t.Fatalf("source add data = %v", src)
	}
	fps := src["fingerprints"].([]any)
	if len(fps) != 1 || fps[0] != strings.ToUpper(fpr) {
		t.Fatalf("source fingerprints = %v", fps)
	}
	limits := src["limits"].(map[string]any)
	if limits["manifest_bytes"] != float64(1048576) || limits["staleness_seconds"] != float64(86400) {
		t.Fatalf("source default limits = %v", limits)
	}
	if e.gpg.callCount() == 0 {
		t.Fatalf("expected fake keyring runner invocation")
	}
	for _, entry := range e.gpg.environment() {
		key := entry
		if i := strings.IndexByte(entry, '='); i >= 0 {
			key = entry[:i]
		}
		switch key {
		case "HOME", "GNUPGHOME", "TMPDIR", "LC_ALL", "LANG":
		default:
			t.Fatalf("unexpected gpg environment entry %q", entry)
		}
	}
	info, err := os.Lstat(regPath)
	if err != nil || info.Mode().Perm() != 0o600 || !info.Mode().IsRegular() {
		t.Fatalf("registry stat = %v, %v", info, err)
	}
	kinfo, err := os.Lstat(keyDir)
	if err != nil || !kinfo.IsDir() || kinfo.Mode().Perm() != 0o700 {
		t.Fatalf("keyring dir stat = %v, %v", kinfo, err)
	}

	gpgCalls := e.gpg.callCount()
	code, out, errOut = e.run("--json", "source", "add", "example", location, "--fingerprint", fpr, "--key-file", keyPath)
	requireErrorEnvelope(t, code, out, errOut, 5, "source.exists", "source.add")
	if e.gpg.callCount() != gpgCalls {
		t.Fatalf("duplicate source add invoked keyring runner")
	}

	code, out, errOut = e.run("--json", "source", "list")
	_, data = requireSuccessEnvelope(t, code, out, errOut, "source.list")
	list := data["sources"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["id"] != "example" {
		t.Fatalf("source list = %v", list)
	}

	code, out, errOut = e.run("--json", "source", "disable", "example")
	_, data = requireSuccessEnvelope(t, code, out, errOut, "source.disable")
	if data["source"].(map[string]any)["enabled"] != false {
		t.Fatalf("disable result = %v", data)
	}
	code, out, errOut = e.run("--json", "source", "disable", "example")
	_, data = requireSuccessEnvelope(t, code, out, errOut, "source.disable")
	if data["source"].(map[string]any)["enabled"] != false {
		t.Fatalf("idempotent disable result = %v", data)
	}
	code, out, errOut = e.run("--json", "source", "enable", "example")
	_, data = requireSuccessEnvelope(t, code, out, errOut, "source.enable")
	if data["source"].(map[string]any)["enabled"] != true {
		t.Fatalf("enable result = %v", data)
	}

	code, out, errOut = e.run("--json", "source", "enable", "missing")
	requireErrorEnvelope(t, code, out, errOut, 4, "source.not_found", "source.enable")
	code, out, errOut = e.run("--json", "source", "remove", "missing")
	requireErrorEnvelope(t, code, out, errOut, 4, "source.not_found", "source.remove")

	code, out, errOut = e.run("--json", "source", "remove", "example", "--yes")
	requireErrorEnvelope(t, code, out, errOut, 2, "usage.unsupported_flag", "source.remove")

	// Create durable source state that removal must delete only after confirmation.
	if err := os.MkdirAll(filepath.Dir(stateFile), 0o700); err != nil {
		t.Fatalf("mkdir sources state: %v", err)
	}
	if err := os.Chmod(filepath.Dir(stateFile), 0o700); err != nil {
		t.Fatalf("chmod sources state: %v", err)
	}
	fileMode600(t, stateFile, `{"schema":"pscku.source.state.v1"}`)

	// Non-TTY remove fails consent.required without mutation.
	code, out, errOut = e.run("--json", "source", "remove", "example")
	requireErrorEnvelope(t, code, out, errOut, 5, "consent.required", "source.remove")
	if sources := readRegistrySources(t, regPath); len(sources) != 1 {
		t.Fatalf("registry changed on refused remove: %v", sources)
	}
	if _, err := os.Lstat(stateFile); err != nil {
		t.Fatalf("state deleted on refused remove: %v", err)
	}

	// Wrong typed id cancels with no deletion; prompt goes to stderr.
	e.enableTTY()
	e.setStdin("wrong-id\n")
	code, out, errOut = e.run("--json", "source", "remove", "example")
	requireErrorEnvelope(t, code, out, errOut, 5, "cancelled", "source.remove")
	if !strings.Contains(errOut, `type "example" to confirm`) {
		t.Fatalf("source remove prompt missing from stderr: %q", errOut)
	}
	if _, err := os.Lstat(keyDir); err != nil {
		t.Fatalf("keyring deleted on cancelled confirmation: %v", err)
	}

	// Exact typed id removes the entry, state, keyring, and records consent.
	e.setStdin("example\n")
	code, out, errOut = e.run("--json", "source", "remove", "example")
	_, data = requireSuccessEnvelope(t, code, out, errOut, "source.remove")
	removed := data["removed"].(map[string]any)
	if removed["id"] != "example" {
		t.Fatalf("remove data = %v", data)
	}
	if sources := readRegistrySources(t, regPath); len(sources) != 0 {
		t.Fatalf("registry not updated after remove: %v", sources)
	}
	if _, err := os.Lstat(keyDir); !os.IsNotExist(err) {
		t.Fatalf("managed keyring still present: %v", err)
	}
	if _, err := os.Lstat(stateFile); !os.IsNotExist(err) {
		t.Fatalf("source state still present: %v", err)
	}
	consents, err := os.ReadDir(filepath.Join(e.root, "state", "pscku", "v1", "consents"))
	if err != nil || len(consents) != 1 || !strings.HasPrefix(consents[0].Name(), "source-remove-example-") {
		t.Fatalf("consent records = %v, %v", consents, err)
	}
	assertNoSecretLeak(t, out, errOut)
}

func TestAURMetadataAndFailClosedGates(t *testing.T) {
	e := newTestEnv(t)
	e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
		switch query {
		case "foo":
			return []aur.Package{
				{ID: 1, Name: "zeta", PackageBase: "zeta", Version: "2-1", Description: "z desc"},
				{ID: 2, Name: "alpha", PackageBase: "alpha", Version: "1-1"},
			}, nil
		case "bar":
			return []aur.Package{
				{ID: 1, Name: "zeta", PackageBase: "zeta", Version: "2-1", Description: "z desc"},
			}, nil
		default:
			return nil, nil
		}
	}
	e.aur.infoFn = func(ctx context.Context, names ...string) ([]aur.Package, error) {
		out := make([]aur.Package, 0, len(names))
		for _, name := range names {
			if name == "missing" {
				continue
			}
			out = append(out, aur.Package{ID: 1, Name: name, PackageBase: name, Version: "1-1", Description: "desc"})
		}
		return out, nil
	}

	code, out, errOut := e.run("--json", "aur", "search", "foo", "bar")
	if code != 0 {
		t.Fatalf("aur search exit=%d stderr=%s", code, errOut)
	}
	_, data := requireSuccessEnvelope(t, code, out, errOut, "aur.search")
	if errOut != "" {
		t.Fatalf("aur search success stderr = %q", errOut)
	}
	items := data["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("aur search intersection items = %v", items)
	}
	item := items[0].(map[string]any)
	if item["name"] != "zeta" || item["version"] != "2-1" || item["arch"] != "unknown" {
		t.Fatalf("aur search item = %v", item)
	}
	if item["source"].(map[string]any)["kind"] != "aur" || item["source"].(map[string]any)["id"] != "aur" {
		t.Fatalf("aur source ref = %v", item["source"])
	}
	fresh := data["freshness"].([]any)
	if len(fresh) != 1 || fresh[0].(map[string]any)["source"].(map[string]any)["kind"] != "aur" {
		t.Fatalf("aur freshness = %v", fresh)
	}
	e.aur.mu.Lock()
	searchCalls := append([]string(nil), e.aur.searchCalls...)
	e.aur.mu.Unlock()
	if len(searchCalls) != 2 || searchCalls[0] != "foo" || searchCalls[1] != "bar" {
		t.Fatalf("aur search client calls = %v", searchCalls)
	}

	e.resetCalls()
	code, out, errOut = e.run("--json", "aur", "info", "alpha")
	if code != 0 {
		t.Fatalf("aur info exit=%d stderr=%s", code, errOut)
	}
	_, data = requireSuccessEnvelope(t, code, out, errOut, "aur.info")
	items = data["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("aur info items = %v", items)
	}
	inf := items[0].(map[string]any)
	if inf["name"] != "alpha" || inf["installed"] != false || inf["installed_version"] != nil {
		t.Fatalf("aur info item = %v", inf)
	}
	e.aur.mu.Lock()
	infoCalls := append([][]string(nil), e.aur.infoCalls...)
	e.aur.mu.Unlock()
	if len(infoCalls) != 1 || len(infoCalls[0]) != 1 || infoCalls[0][0] != "alpha" {
		t.Fatalf("aur info client calls = %v", infoCalls)
	}

	e.resetCalls()
	code, out, errOut = e.run("--json", "aur", "search", "nomatch")
	if code != 0 {
		t.Fatalf("empty aur search exit=%d stderr=%s", code, errOut)
	}
	_, data = requireSuccessEnvelope(t, code, out, errOut, "aur.search")
	if len(data["items"].([]any)) != 0 {
		t.Fatalf("empty aur search items = %v", data["items"])
	}

	e.resetCalls()
	code, out, errOut = e.run("--json", "aur", "info", "alpha", "missing")
	_, details := requireErrorEnvelope(t, code, out, errOut, 4, "package.not_found", "aur.info")
	missing := details["missing"].([]any)
	if len(missing) != 1 || missing[0] != "missing" {
		t.Fatalf("aur info missing details = %v", details)
	}

	// v0.3 offline AUR metadata replays valid cached entries read-only with
	// zero cache/state writes and no client calls.
	e.resetCalls()
	beforeSearch := e.aur.searchCallCount()
	beforeInfo := e.aur.infoCallCount()
	offlineBefore := snapshotTree(t, e.root)

	code, out, errOut = e.run("--json", "--offline", "aur", "search", "foo")
	_, data = requireSuccessEnvelope(t, code, out, errOut, "aur.search")
	if errOut != "" {
		t.Fatalf("offline aur search stderr = %q", errOut)
	}
	items = data["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("offline aur search items = %v", items)
	}
	osAlpha := items[0].(map[string]any)
	osZeta := items[1].(map[string]any)
	if osAlpha["name"] != "alpha" || osAlpha["version"] != "1-1" || osAlpha["arch"] != "unknown" || osAlpha["description"] != nil {
		t.Fatalf("offline aur search alpha = %v", osAlpha)
	}
	if osZeta["name"] != "zeta" || osZeta["version"] != "2-1" || osZeta["arch"] != "unknown" || osZeta["description"] != "z desc" {
		t.Fatalf("offline aur search zeta = %v", osZeta)
	}
	fresh = data["freshness"].([]any)
	if len(fresh) != 1 {
		t.Fatalf("offline aur search freshness = %v", fresh)
	}
	osFresh := fresh[0].(map[string]any)
	if osFresh["offline"] != true || osFresh["stale"] != true || osFresh["revision"] != nil ||
		osFresh["fetched_at"] != "2026-12-20T10:00:00Z" || osFresh["age_seconds"] != float64(0) {
		t.Fatalf("offline aur search freshness = %v", osFresh)
	}
	if src := osFresh["source"].(map[string]any); src["kind"] != "aur" || src["id"] != "aur" {
		t.Fatalf("offline aur search freshness source = %v", src)
	}

	code, out, errOut = e.run("--json", "--offline", "aur", "info", "alpha")
	_, data = requireSuccessEnvelope(t, code, out, errOut, "aur.info")
	if errOut != "" {
		t.Fatalf("offline aur info stderr = %q", errOut)
	}
	items = data["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("offline aur info items = %v", items)
	}
	oiInfo := items[0].(map[string]any)
	if oiInfo["name"] != "alpha" || oiInfo["version"] != "1-1" || oiInfo["arch"] != "unknown" ||
		oiInfo["description"] != "desc" || oiInfo["installed"] != false || oiInfo["installed_version"] != nil {
		t.Fatalf("offline aur info item = %v", oiInfo)
	}
	fresh = data["freshness"].([]any)
	if len(fresh) != 1 {
		t.Fatalf("offline aur info freshness = %v", fresh)
	}
	osInfoFresh := fresh[0].(map[string]any)
	if osInfoFresh["offline"] != true || osInfoFresh["stale"] != true || osInfoFresh["revision"] != nil ||
		osInfoFresh["fetched_at"] != "2026-12-20T10:00:00Z" || osInfoFresh["age_seconds"] != float64(0) {
		t.Fatalf("offline aur info freshness = %v", osInfoFresh)
	}

	// Explicit global --source aur reuses the same canonical cache entries.
	code, out, errOut = e.run("--json", "--offline", "--source", "aur", "search", "foo")
	_, data = requireSuccessEnvelope(t, code, out, errOut, "search")
	if got := data["items"].([]any); len(got) != 2 || got[0].(map[string]any)["name"] != "alpha" || got[1].(map[string]any)["name"] != "zeta" {
		t.Fatalf("offline global aur search items = %v", got)
	}
	code, out, errOut = e.run("--json", "--offline", "--source", "aur", "info", "alpha")
	_, data = requireSuccessEnvelope(t, code, out, errOut, "info")
	if got := data["items"].([]any); len(got) != 1 || got[0].(map[string]any)["name"] != "alpha" {
		t.Fatalf("offline global aur info items = %v", got)
	}

	// Human replay renders the table/note on stdout only.
	code, out, errOut = e.run("--offline", "aur", "search", "foo")
	if code != 0 || errOut != "" || !strings.Contains(out, "alpha") || !strings.Contains(out, "zeta") ||
		!strings.Contains(out, "AUR freshness: offline=true stale=true fetched_at=2026-12-20T10:00:00Z revision=null age_seconds=0") {
		t.Fatalf("human offline aur search exit=%d out=%q stderr=%q", code, out, errOut)
	}

	if e.aur.searchCallCount() != beforeSearch || e.aur.infoCallCount() != beforeInfo {
		t.Fatalf("offline AUR replay invoked client")
	}
	if after := snapshotTree(t, e.root); !equalStrings(offlineBefore, after) {
		t.Fatalf("offline AUR replay modified filesystem:\nbefore=%v\nafter=%v", offlineBefore, after)
	}

	// Empty isolated cache still fails closed offline with bounded details and
	// no echoed query terms or targets.
	miss := newTestEnv(t)
	missBefore := snapshotTree(t, miss.root)
	code, out, errOut = miss.run("--json", "--offline", "aur", "search", "secretturm")
	_, missDetails := requireErrorEnvelope(t, code, out, errOut, 3, "offline.metadata_unavailable", "aur.search")
	if len(missDetails) != 2 || missDetails["operation"] != "aur.search" || missDetails["offline"] != true {
		t.Fatalf("offline empty search details = %v", missDetails)
	}
	if strings.Contains(out+errOut, "secretturm") {
		t.Fatalf("offline empty search leaked term: stdout=%q stderr=%q", out, errOut)
	}
	code, out, errOut = miss.run("--json", "--offline", "aur", "info", "secretpkg")
	_, missDetails = requireErrorEnvelope(t, code, out, errOut, 3, "offline.metadata_unavailable", "aur.info")
	if len(missDetails) != 2 || missDetails["operation"] != "aur.info" || missDetails["offline"] != true {
		t.Fatalf("offline empty info details = %v", missDetails)
	}
	if strings.Contains(out+errOut, "secretpkg") {
		t.Fatalf("offline empty info leaked target: stdout=%q stderr=%q", out, errOut)
	}
	if miss.aur.searchCallCount() != 0 || miss.aur.infoCallCount() != 0 {
		t.Fatalf("offline empty cache invoked AUR client")
	}
	if after := snapshotTree(t, miss.root); !equalStrings(missBefore, after) {
		t.Fatalf("offline empty cache modified filesystem:\nbefore=%v\nafter=%v", missBefore, after)
	}

	// Non-TTY review, offline build, and install fail closed without client,
	// runner, elevation, or GPG calls and without filesystem side effects.
	e.resetCalls()
	gpgBefore := e.gpg.callCount()
	beforeTree := snapshotTree(t, e.root)

	code, out, errOut = e.run("--json", "aur", "review", "foo")
	_, details = requireErrorEnvelope(t, code, out, errOut, 5, "review.required", "aur.review")
	if len(details) != 3 || details["operation"] != "aur.review" ||
		details["pkgbase"] != "foo" || details["reason"] != "interactive_review_required" {
		t.Fatalf("aur review details = %v", details)
	}
	if _, legacy := details["implemented"]; legacy {
		t.Fatalf("aur review must not report legacy implemented detail: %v", details)
	}

	code, out, errOut = e.run("--json", "--offline", "aur", "build", "foo")
	_, details = requireErrorEnvelope(t, code, out, errOut, 3, "source.unavailable", "aur.build")
	if len(details) != 3 || details["operation"] != "aur.build" ||
		details["pkgbase"] != "foo" || details["offline"] != true {
		t.Fatalf("aur build offline details = %v", details)
	}

	code, out, errOut = e.run("--json", "aur", "install", "foo")
	_, details = requireErrorEnvelope(t, code, out, errOut, 5, "policy.verified_staging_unavailable", "aur.install")
	if len(details) != 2 || details["pkgbase"] != "foo" {
		t.Fatalf("aur install details = %v", details)
	}
	hint, _ := details["hint"].(string)
	if !strings.Contains(hint, "no local package path is passed to root") {
		t.Fatalf("aur install details hint = %q", hint)
	}
	if !strings.Contains(errOut, "no local package path is passed to root") {
		t.Fatalf("aur install stderr missing fail-closed hint: %q", errOut)
	}
	if e.runner.callCount() != 0 || e.elev.callCount() != 0 || e.gpg.callCount() != gpgBefore ||
		e.aur.searchCallCount() != 0 || e.aur.infoCallCount() != 0 {
		t.Fatalf("fail-closed AUR command invoked external boundary")
	}
	if after := snapshotTree(t, e.root); !equalStrings(beforeTree, after) {
		t.Fatalf("fail-closed AUR command modified filesystem:\nbefore=%v\nafter=%v", beforeTree, after)
	}

	// Invalid pkgbase is a usage error before any gate work.
	code, out, errOut = e.run("--json", "aur", "review", "bad/name")
	requireErrorEnvelope(t, code, out, errOut, 2, "usage.invalid_target", "aur.review")
	code, out, errOut = e.run("--offline", "aur", "build", "foo")
	requireHumanError(t, code, out, errOut, 3, "source.unavailable")
	assertNoSecretLeak(t, out, errOut)
}

func newFakeDoctor(t *testing.T, e *testEnv, osName string) *doctor.Doctor {
	t.Helper()
	return &doctor.Doctor{
		LookPath: func(file string) (string, error) {
			switch file {
			case "pacman", "pacman-conf", "sudo":
				return "/usr/bin/" + file, nil
			default:
				return "", errors.New("not found")
			}
		},
		Runner: &fakeDoctorRunner{},
		Lstat: func(path string) (os.FileInfo, error) {
			if strings.HasPrefix(path, e.root) {
				return os.Lstat(path)
			}
			return nil, os.ErrNotExist
		},
		HostLoader: func(ctx context.Context) (doctor.HostInfo, error) {
			return doctor.HostInfo{
				OS:         osName,
				Arch:       "amd64",
				ArchLinux:  osName == "linux",
				Indicators: []string{"/etc/os-release"},
			}, nil
		},
	}
}

func TestDoctorIsReadOnly(t *testing.T) {
	e := newTestEnv(t)
	e.deps.Doctor = newFakeDoctor(t, e, "linux")
	before := snapshotTree(t, e.root)

	code, out, errOut := e.run("--json", "doctor")
	_, data := requireSuccessEnvelope(t, code, out, errOut, "doctor")
	if errOut != "" {
		t.Fatalf("doctor success stderr = %q", errOut)
	}
	if data["healthy"] != true {
		t.Fatalf("doctor healthy = %v", data)
	}
	checks := data["checks"].([]any)
	if len(checks) == 0 {
		t.Fatalf("doctor checks empty")
	}
	foundHost := false
	for _, raw := range checks {
		c := raw.(map[string]any)
		if c["status"] == "error" {
			t.Fatalf("healthy doctor returned error check: %v", c)
		}
		if c["id"] == "host.platform" && c["status"] == "ok" {
			foundHost = true
		}
	}
	if !foundHost {
		t.Fatalf("host.platform check missing/not ok: %v", checks)
	}
	if after := snapshotTree(t, e.root); !equalStrings(before, after) {
		t.Fatalf("doctor JSON run modified filesystem:\nbefore=%v\nafter=%v", before, after)
	}

	// Human doctor writes the table to stdout and leaves stderr clean.
	code, out, errOut = e.run("doctor")
	if code != 0 || errOut != "" || !strings.Contains(out, "host.platform") {
		t.Fatalf("human doctor exit=%d out=%q stderr=%q", code, out, errOut)
	}
	if after := snapshotTree(t, e.root); !equalStrings(before, after) {
		t.Fatalf("doctor human run modified filesystem:\nbefore=%v\nafter=%v", before, after)
	}

	// Error findings map to doctor.findings exit 1 and remain read-only.
	e.deps.Doctor = newFakeDoctor(t, e, "windows")
	code, out, errOut = e.run("--json", "doctor")
	_, details := requireErrorEnvelope(t, code, out, errOut, 1, "doctor.findings", "doctor")
	checks = details["checks"].([]any)
	if len(checks) == 0 {
		t.Fatalf("doctor.findings details missing checks")
	}
	if after := snapshotTree(t, e.root); !equalStrings(before, after) {
		t.Fatalf("doctor finding run modified filesystem:\nbefore=%v\nafter=%v", before, after)
	}

	code, out, errOut = e.run("--json", "doctor", "extra")
	requireErrorEnvelope(t, code, out, errOut, 2, "usage.invalid_argument", "doctor")
	assertNoSecretLeak(t, out, errOut)
}

func writeRepairOperation(t *testing.T, stateV1, id string) string {
	t.Helper()
	opDir := filepath.Join(stateV1, "ops", id)
	eventsDir := filepath.Join(opDir, "events")
	mkdirPrivate(t, eventsDir)
	intent := `{"schema":"pscku.operation.intent.v1","operation_id":"` + id + `","created_at":"2026-12-20T10:00:00Z","operation":"INSTALL"}`
	fileMode600(t, filepath.Join(opDir, "intent.json"), intent)
	event := `{"schema":"pscku.operation.event.v1","operation_id":"` + id + `","seq":1,"at":"2026-12-20T10:00:00Z","kind":"STAGED"}`
	fileMode600(t, filepath.Join(eventsDir, "00000001.json"), event)
	return opDir
}

func TestRepairConfirmationContract(t *testing.T) {
	e := newTestEnv(t)
	stateV1 := filepath.Join(e.root, "state", "pscku", "v1")
	opDir := writeRepairOperation(t, stateV1, "op-1")
	checkpointPath := filepath.Join(opDir, "checkpoint.json")

	// Non-TTY JSON repair fails consent.required without creating a checkpoint.
	code, out, errOut := e.run("--json", "repair", "--checkpoint")
	requireErrorEnvelope(t, code, out, errOut, 5, "consent.required", "repair")
	if _, err := os.Lstat(checkpointPath); !os.IsNotExist(err) {
		t.Fatalf("checkpoint created without confirmation: %v", err)
	}

	// Non-TTY human repair keeps stdout empty and reports on stderr.
	code, out, errOut = e.run("repair", "--checkpoint")
	requireHumanError(t, code, out, errOut, 5, "consent.required")

	// Declined confirmation cancels and writes nothing; prompt goes to stderr.
	e.enableTTY()
	e.setStdin("n\n")
	code, out, errOut = e.run("--json", "repair", "--checkpoint")
	requireErrorEnvelope(t, code, out, errOut, 5, "cancelled", "repair")
	if !strings.Contains(errOut, "[y/N]") {
		t.Fatalf("repair confirmation prompt missing from stderr: %q", errOut)
	}
	if _, err := os.Lstat(checkpointPath); !os.IsNotExist(err) {
		t.Fatalf("checkpoint created on declined confirmation")
	}

	// Explicit confirmation rebuilds the checkpoint and returns structured data.
	e.setStdin("y\n")
	code, out, errOut = e.run("--json", "repair", "--checkpoint")
	_, data := requireSuccessEnvelope(t, code, out, errOut, "repair")
	repaired := data["repaired"].([]any)
	if len(repaired) != 1 {
		t.Fatalf("repair data = %v", data)
	}
	rec := repaired[0].(map[string]any)
	if rec["action"] != "checkpoint_rebuild" || rec["target"] != "ops/op-1/checkpoint.json" || rec["result"] != "ok" {
		t.Fatalf("repair record = %v", rec)
	}
	if ack, ok := data["acknowledged_operations"].([]any); !ok || len(ack) != 0 {
		t.Fatalf("acknowledged_operations = %v", data["acknowledged_operations"])
	}
	cpData, err := os.ReadFile(checkpointPath)
	if err != nil || !strings.Contains(string(cpData), "op-1") {
		t.Fatalf("checkpoint not written correctly: %v %q", err, string(cpData))
	}

	// Missing acknowledgment target is not-found exit 4.
	e.setStdin("y\n")
	code, out, errOut = e.run("--json", "repair", "--acknowledge-operation", "missing-op", "--resolution", "no-change-verified")
	requireErrorEnvelope(t, code, out, errOut, 4, "state.operation_not_found", "repair")
	assertNoSecretLeak(t, out, errOut)
}

func TestOutputSeparationAndSecretHygiene(t *testing.T) {
	e := newTestEnv(t)
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		return pacman.Result{
			ExitCode: 2,
			Stderr:   "error: boom\nraw=" + rawSecretToken + " " + secretEnvName + "=" + secretEnvValue + "\n",
		}, nil
	}

	code, out, errOut := e.run("--json", "--source", "official", "search", "app")
	requireErrorEnvelope(t, code, out, errOut, 1, "runtime.error", "search")
	assertNoSecretLeak(t, out, errOut)

	code, out, errOut = e.run("--source", "official", "search", "app")
	requireHumanError(t, code, out, errOut, 1, "runtime.error")
	assertNoSecretLeak(t, out, errOut)

	// AUR client errors are sanitized before reaching either stream.
	e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
		return nil, errors.New("upstream boom token=" + rawSecretToken + " " + secretEnvName + "=" + secretEnvValue)
	}
	code, out, errOut = e.run("--json", "aur", "search", "foo")
	requireErrorEnvelope(t, code, out, errOut, 1, "upstream.failed", "aur.search")
	assertNoSecretLeak(t, out, errOut)

	// Warnings are machine data in the JSON envelope and human diagnostics on
	// stderr. An absent external registry contributes no warning in auto mode.
	e.resetCalls()
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		return pacman.Result{Stdout: "core/app 1.0-1\n    Fast app\n"}, nil
	}
	e.aur.searchFn = func(ctx context.Context, query string) ([]aur.Package, error) {
		return nil, errors.New("upstream boom token=" + rawSecretToken + " " + secretEnvName + "=" + secretEnvValue)
	}
	code, out, errOut = e.run("--json", "search", "app")
	env, data := requireSuccessEnvelope(t, code, out, errOut, "search")
	warnings := env["warnings"].([]any)
	if len(warnings) != 1 || warnings[0].(map[string]any)["code"] != "upstream.failed" {
		t.Fatalf("auto search warnings = %v, want upstream.failed", warnings)
	}
	if !strings.Contains(errOut, "upstream.failed") {
		t.Fatalf("human warning missing from stderr: %q", errOut)
	}
	for _, raw := range data["freshness"].([]any) {
		if raw.(map[string]any)["source"].(map[string]any)["kind"] == "external" {
			t.Fatalf("empty external registry reported external freshness: %v", raw)
		}
	}
	assertNoSecretLeak(t, out, errOut)

	// Human warning text stays on stderr while only requested data is on stdout.
	code, out, errOut = e.run("search", "app")
	if code != 0 {
		t.Fatalf("human auto search exit=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "app") || strings.Contains(out, "upstream.failed") || strings.Contains(out, "source.unavailable") {
		t.Fatalf("human stdout contaminated by warning: %q", out)
	}
	if !strings.Contains(errOut, "upstream.failed") {
		t.Fatalf("human warning missing from stderr: %q", errOut)
	}
	assertNoSecretLeak(t, out, errOut)
}

// --- Built-binary contract tests ---------------------------------------------

func TestBinaryHelpVersionAndUsageContracts(t *testing.T) {
	b := newBinaryEnv(t, "success")
	missingConfig := filepath.Join(b.root, "missing-config.json")

	code, out, errOut := b.run("--json", "--config", missingConfig, "version")
	_, data := requireSuccessEnvelope(t, code, out, errOut, "version")
	if data["name"] != "pscku" || data["version"] == "" {
		t.Fatalf("binary version data = %v", data)
	}
	version, _ := data["version"].(string)
	if errOut != "" {
		t.Fatalf("binary JSON version stderr = %q", errOut)
	}
	assertNoSecretLeak(t, out, errOut)

	code, out, errOut = b.run("--config", missingConfig, "version")
	if code != 0 || errOut != "" || strings.TrimSpace(out) != "pscku "+version {
		t.Fatalf("binary human version exit=%d out=%q stderr=%q", code, out, errOut)
	}

	code, out, errOut = b.run("--json", "--config", missingConfig, "help")
	_, data = requireSuccessEnvelope(t, code, out, errOut, "help")
	if data["topic"] != "pscku" || !strings.Contains(data["text"].(string), "Usage:") {
		t.Fatalf("binary help data = %v", data)
	}
	if errOut != "" {
		t.Fatalf("binary JSON help stderr = %q", errOut)
	}

	code, out, errOut = b.run("--config", missingConfig, "help")
	if code != 0 || errOut != "" || !strings.Contains(out, "Usage:") {
		t.Fatalf("binary human help exit=%d out=%q stderr=%q", code, out, errOut)
	}

	code, out, errOut = b.run("--json", "bogus")
	requireErrorEnvelope(t, code, out, errOut, 2, "usage.unknown_command", nil)
	assertNoSecretLeak(t, out, errOut)

	code, out, errOut = b.run("bogus")
	requireHumanError(t, code, out, errOut, 2, "usage.unknown_command")

	code, out, errOut = b.run("--json", "--not-a-real-flag")
	requireErrorEnvelope(t, code, out, errOut, 2, "usage.unknown_flag", nil)
	assertNoSecretLeak(t, out, errOut)

	code, out, errOut = b.run("--not-a-real-flag", "--json")
	requireErrorEnvelope(t, code, out, errOut, 2, "usage.unknown_flag", nil)

	code, out, errOut = b.run("--json")
	requireErrorEnvelope(t, code, out, errOut, 2, "usage.no_command", nil)
	b.assertNoShimCalls()
}

func TestBinaryOfficialReadOnlyAndDryRunWithShims(t *testing.T) {
	b := newBinaryEnv(t, "success")

	code, out, errOut := b.run("--json", "--no-config", "--source", "official", "search", "app")
	_, data := requireSuccessEnvelope(t, code, out, errOut, "search")
	items := data["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["name"] != "app" {
		t.Fatalf("binary search items = %v", items)
	}
	if errOut != "" {
		t.Fatalf("binary search stderr = %q", errOut)
	}
	calls := b.shimCalls()
	assertShimCalls(t, calls, [][]string{{"-Ss", "--color", "never", "--", "app"}})
	assertReadOnlyPacmanCall(t, "pacman", calls[0])

	// Adapted shim call assertions also verify binary list and upgradeable queries.
	b.resetShimLog()
	code, out, errOut = b.run("--json", "--no-config", "list")
	_, data = requireSuccessEnvelope(t, code, out, errOut, "list")
	items = data["items"].([]any)
	if len(items) != 2 || items[0].(map[string]any)["name"] != "app" || items[1].(map[string]any)["name"] != "zlib" {
		t.Fatalf("binary list items = %v", items)
	}
	calls = b.shimCalls()
	assertShimCalls(t, calls, [][]string{{"-Q", "--color", "never"}})
	assertReadOnlyPacmanCall(t, "pacman", calls[0])

	// Dry-run install uses only read-only pacman queries and is digest-deterministic.
	binEnv := newBinaryEnv(t, "dryrun")
	code, out, errOut = binEnv.run("--json", "--no-config", "--dry-run", "install", "app")
	_, data = requireSuccessEnvelope(t, code, out, errOut, "install")
	digest, _ := data["plan_digest"].(string)
	if !strings.HasPrefix(digest, "sha256:") || len(digest) != 71 || data["dry_run"] != true {
		t.Fatalf("binary dry-run data = %v", data)
	}
	installs := data["changes"].(map[string]any)["install"].([]any)
	if len(installs) != 1 || installs[0].(map[string]any)["name"] != "app" {
		t.Fatalf("binary dry-run install changes = %v", installs)
	}
	dryCalls := binEnv.shimCalls()
	if len(dryCalls) == 0 {
		t.Fatalf("binary dry-run made no pacman shim calls")
	}
	for _, call := range dryCalls {
		assertReadOnlyPacmanCall(t, "pacman", call)
	}
	binEnv.resetShimLog()
	code, out, errOut = binEnv.run("--json", "--no-config", "--dry-run", "install", "app")
	_, data = requireSuccessEnvelope(t, code, out, errOut, "install")
	if data["plan_digest"] != digest {
		t.Fatalf("binary dry-run digest changed: %v vs %v", data["plan_digest"], digest)
	}
	assertNoSecretLeak(t, out, errOut)
}

func TestBinaryMutationRefusalsAndFailClosedSurfaces(t *testing.T) {
	b := newBinaryEnv(t, "success")
	rootExe := os.Geteuid() == 0

	cases := []struct {
		name        string
		argv        []string
		wantExit    int
		wantCode    string
		wantCommand any
	}{
		{
			name: "non-tty install",
			argv: []string{"--json", "--no-config", "install", "app"},
			wantExit: func() int {
				if rootExe {
					return 5
				}
				return 5
			}(),
			wantCode: func() string {
				if rootExe {
					return "policy.root_execution_denied"
				}
				return "policy.unattended_unsupported"
			}(),
			wantCommand: "install",
		},
		{
			name:        "root override",
			argv:        []string{"--json", "--no-config", "--root", "/tmp", "install", "app"},
			wantExit:    5,
			wantCode:    map[bool]string{true: "policy.root_execution_denied", false: "policy.root_override_denied"}[rootExe],
			wantCommand: "install",
		},
		{
			name:        "offline",
			argv:        []string{"--json", "--no-config", "--offline", "install", "app"},
			wantExit:    map[bool]int{true: 5, false: 3}[rootExe],
			wantCode:    map[bool]string{true: "policy.root_execution_denied", false: "offline.refused"}[rootExe],
			wantCommand: "install",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := b.run(tc.argv...)
			requireErrorEnvelope(t, code, out, errOut, tc.wantExit, tc.wantCode, tc.wantCommand)
			b.assertNoShimCalls()
			assertNoSecretLeak(t, out, errOut)
		})
	}

	// AUR offline metadata and refusal gates never touch network/git/GPG.
	// aur build must stay offline here so a regression can never reach the
	// live AUR/git boundaries from the built-binary test.
	code, out, errOut := b.run("--json", "--offline", "aur", "search", "foo")
	requireErrorEnvelope(t, code, out, errOut, 3, "offline.metadata_unavailable", "aur.search")
	assertNoSecretLeak(t, out, errOut)

	code, out, errOut = b.run("--json", "aur", "review", "foo")
	_, reviewDetails := requireErrorEnvelope(t, code, out, errOut, 5, "review.required", "aur.review")
	if len(reviewDetails) != 3 || reviewDetails["operation"] != "aur.review" ||
		reviewDetails["pkgbase"] != "foo" || reviewDetails["reason"] != "interactive_review_required" {
		t.Fatalf("binary aur review details = %v", reviewDetails)
	}
	if _, legacy := reviewDetails["implemented"]; legacy {
		t.Fatalf("binary aur review must not report legacy implemented detail: %v", reviewDetails)
	}
	assertNoSecretLeak(t, out, errOut)

	code, out, errOut = b.run("--json", "--offline", "aur", "build", "foo")
	_, buildDetails := requireErrorEnvelope(t, code, out, errOut, 3, "source.unavailable", "aur.build")
	if len(buildDetails) != 3 || buildDetails["operation"] != "aur.build" ||
		buildDetails["pkgbase"] != "foo" || buildDetails["offline"] != true {
		t.Fatalf("binary offline aur build details = %v", buildDetails)
	}
	assertNoSecretLeak(t, out, errOut)

	code, out, errOut = b.run("--json", "aur", "install", "foo")
	_, installDetails := requireErrorEnvelope(t, code, out, errOut, 5, "policy.verified_staging_unavailable", "aur.install")
	if len(installDetails) != 2 || installDetails["pkgbase"] != "foo" {
		t.Fatalf("binary aur install details = %v", installDetails)
	}
	installHint, _ := installDetails["hint"].(string)
	if !strings.Contains(installHint, "no local package path is passed to root") {
		t.Fatalf("binary aur install details hint = %q", installHint)
	}
	if !strings.Contains(errOut, "no local package path is passed to root") {
		t.Fatalf("binary aur install stderr missing fail-closed hint: %q", errOut)
	}
	assertNoSecretLeak(t, out, errOut)

	// Source list works with isolated XDG paths and never invokes keyring tools.
	code, out, errOut = b.run("--json", "source", "list")
	_, data := requireSuccessEnvelope(t, code, out, errOut, "source.list")
	if len(data["sources"].([]any)) != 0 {
		t.Fatalf("binary source list = %v", data["sources"])
	}
	assertNoSecretLeak(t, out, errOut)
	b.assertNoShimCalls()
}

func TestBinaryNotFoundSecretHygiene(t *testing.T) {
	b := newBinaryEnv(t, "notfound_secret")

	code, out, errOut := b.run("--json", "--no-config", "--source", "official", "info", "missing")
	_, details := requireErrorEnvelope(t, code, out, errOut, 4, "package.not_found", "info")
	targets, ok := details["targets"].([]any)
	if !ok || len(targets) != 1 || targets[0] != "missing" {
		t.Fatalf("binary not-found details = %v", details)
	}
	assertNoSecretLeak(t, out, errOut)

	code, out, errOut = b.run("--no-config", "--source", "official", "info", "missing")
	requireHumanError(t, code, out, errOut, 4, "package.not_found")
	assertNoSecretLeak(t, out, errOut)

	calls := b.shimCalls()
	if len(calls) != 2 {
		t.Fatalf("binary not-found shim calls = %v, want 2", calls)
	}
	want := []string{"-Si", "--color", "never", "--", "missing"}
	for _, call := range calls {
		if !equalStrings(call, want) {
			t.Fatalf("binary not-found call = %v, want %v", call, want)
		}
		assertReadOnlyPacmanCall(t, "pacman", call)
	}
}
