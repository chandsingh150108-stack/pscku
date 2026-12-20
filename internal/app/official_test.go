package app

import (
	"context"
	"strings"
	"testing"

	"pscku/internal/pacman"
)

func containsArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

func indexOfArg(args []string, want string) int {
	for i, a := range args {
		if a == want {
			return i
		}
	}
	return -1
}

func TestOfficialSearchInfoListUpgradeable(t *testing.T) {
	e := newTestEnv(t)
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if name != "pacman" {
			t.Fatalf("unexpected binary %q", name)
		}
		if containsArg(args, "-Ss") {
			return pacman.Result{Stdout: "core/app 1.0-1\n    Fast app\n"}, nil
		}
		if containsArg(args, "-Si") {
			// Both info and upgradeable enrichment use -Si.
			if containsArg(args, "app") {
				return pacman.Result{Stdout: "Repository : core\nName : app\nVersion : 1.0-1\nArchitecture : x86_64\nDescription : Fast app\n"}, nil
			}
			return pacman.Result{ExitCode: 1, Stderr: "error: target not found\n"}, nil
		}
		if containsArg(args, "-Q") {
			return pacman.Result{Stdout: "app 1.0-1\nzlib 1.3-1\n"}, nil
		}
		if containsArg(args, "-Qu") {
			return pacman.Result{Stdout: "app 1.0-1 -> 2.0-1 [ignored]\n"}, nil
		}
		t.Fatalf("unexpected pacman args: %v", args)
		return pacman.Result{}, nil
	}

	// Search (official only) is literal AND, bounded to fixed read-only argv.
	code, out, errOut := e.run("--json", "--source", "official", "search", "app")
	if code != 0 {
		t.Fatalf("search exit=%d stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	if env["command"] != "search" || env["ok"] != true {
		t.Fatalf("search envelope = %v", env)
	}
	data := env["data"].(map[string]any)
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
		t.Fatalf("search freshness missing: %v", data)
	}
	// Regex metacharacters are escaped as literal fixed strings.
	code, _, errOut = e.run("--json", "--source", "official", "search", "a.b")
	if code != 0 {
		t.Fatalf("literal search exit=%d stderr=%s", code, errOut)
	}
	calls := e.runner.recorded()
	searchArgs := calls[len(calls)-1].args
	if idx := indexOfArg(searchArgs, "--"); idx < 0 || idx+1 >= len(searchArgs) || searchArgs[idx+1] != `a\.b` {
		t.Fatalf("search args not escaped after --: %v", searchArgs)
	}
	if containsArg(searchArgs, "-Sy") || containsArg(searchArgs, "--noconfirm") {
		t.Fatalf("forbidden pacman flag in search args: %v", searchArgs)
	}

	// Info maps installed state and metadata.
	code, out, errOut = e.run("--json", "--source", "official", "info", "app")
	if code != 0 {
		t.Fatalf("info exit=%d stderr=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	data = env["data"].(map[string]any)
	items = data["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("info items = %v", items)
	}
	info := items[0].(map[string]any)
	if info["name"] != "app" || info["installed"] != true || info["installed_version"] != "1.0-1" || info["arch"] != "x86_64" {
		t.Fatalf("info item = %v", info)
	}

	// List sorted by package name with unknown reason.
	code, out, errOut = e.run("--json", "list")
	if code != 0 {
		t.Fatalf("list exit=%d stderr=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	data = env["data"].(map[string]any)
	items = data["items"].([]any)
	if len(items) != 2 || items[0].(map[string]any)["name"] != "app" || items[1].(map[string]any)["name"] != "zlib" {
		t.Fatalf("list items = %v", items)
	}
	if items[0].(map[string]any)["reason"] != "unknown" {
		t.Fatalf("list reason = %v", items[0])
	}

	// Upgradeable retains ignored marker and enriches source repository.
	code, out, errOut = e.run("--json", "upgradeable")
	if code != 0 {
		t.Fatalf("upgradeable exit=%d stderr=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	data = env["data"].(map[string]any)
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

	// Human output is deterministic table text on stdout.
	code, out, _ = e.run("--source", "official", "search", "app")
	if code != 0 || !strings.Contains(out, "app") || !strings.Contains(out, "1.0-1") {
		t.Fatalf("human search exit=%d out=%q", code, out)
	}
}

func TestOfficialNoMatchesAndValidationErrors(t *testing.T) {
	e := newTestEnv(t)
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Ss") {
			return pacman.Result{ExitCode: 1}, nil
		}
		t.Fatalf("unexpected args: %v", args)
		return pacman.Result{}, nil
	}
	code, out, errOut := e.run("--json", "--source", "official", "search", "nomatch")
	if code != 0 {
		t.Fatalf("empty search exit=%d stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	data := env["data"].(map[string]any)
	if len(data["items"].([]any)) != 0 {
		t.Fatalf("no-match items = %v", data["items"])
	}

	// Invalid official target is a usage error before any runner call.
	before := e.runner.callCount()
	code, out, _ = e.run("--json", "--source", "official", "info", "bad name")
	if code != 2 {
		t.Fatalf("invalid target exit = %d, want 2", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "usage.invalid_target" {
		t.Fatalf("invalid target code = %s", c)
	}
	if e.runner.callCount() != before {
		t.Fatalf("runner invoked for invalid target")
	}

	// Empty search term is a usage error.
	code, _, _ = e.run("--json", "--source", "official", "search", "")
	if code != 2 {
		t.Fatalf("empty term exit = %d, want 2", code)
	}

	// Explicit external selection with an empty registry succeeds with no
	// results for search, and reports package.not_found for a missing info
	// target without invoking the official runner.
	code, out, errOut = e.run("--json", "--source", "external", "search", "foo")
	if code != 0 {
		t.Fatalf("external source search exit=%d want 0 stderr=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	data = env["data"].(map[string]any)
	if len(data["items"].([]any)) != 0 || len(data["freshness"].([]any)) != 0 {
		t.Fatalf("empty external search data = %v", data)
	}
	code, out, _ = e.run("--json", "--source", "external", "info", "foo")
	if code != 4 {
		t.Fatalf("external source info exit=%d want 4", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "package.not_found" {
		t.Fatalf("external source info code = %s", c)
	}
	if e.runner.callCount() != before {
		t.Fatalf("runner invoked for external-only empty registry queries")
	}
}

func TestOfficialReadOnlyRootPassesRootFlag(t *testing.T) {
	e := newTestEnv(t)
	altRoot := t.TempDir()
	e.runner.fn = func(ctx context.Context, name string, args ...string) (pacman.Result, error) {
		if containsArg(args, "-Q") {
			return pacman.Result{Stdout: "app 1.0-1\n"}, nil
		}
		t.Fatalf("unexpected args: %v", args)
		return pacman.Result{}, nil
	}
	code, _, errOut := e.run("--json", "--root", altRoot, "list")
	if code != 0 {
		t.Fatalf("list --root exit=%d stderr=%s", code, errOut)
	}
	calls := e.runner.recorded()
	args := calls[len(calls)-1].args
	if len(args) < 2 || args[0] != "--root" || args[1] == "" || args[1] != altRoot {
		t.Fatalf("rooted args = %v, want --root %s prefix", args, altRoot)
	}
	if !containsArg(args, "-Q") {
		t.Fatalf("list args missing -Q: %v", args)
	}
}
