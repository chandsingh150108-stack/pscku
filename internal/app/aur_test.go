package app

import (
	"context"
	"path/filepath"
	"testing"

	"pscku/internal/aur"
)

func TestAURSearchAndInfoMetadataOnly(t *testing.T) {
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
	env := decodeEnvelope(t, out)
	if env["command"] != "aur.search" || env["ok"] != true {
		t.Fatalf("aur search envelope = %v", env)
	}
	data := env["data"].(map[string]any)
	items := data["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("aur search intersection items = %v", items)
	}
	item := items[0].(map[string]any)
	if item["name"] != "zeta" || item["version"] != "2-1" || item["arch"] != "unknown" {
		t.Fatalf("aur search item = %v", item)
	}
	src := item["source"].(map[string]any)
	if src["kind"] != "aur" || src["id"] != "aur" {
		t.Fatalf("aur source ref = %v", src)
	}
	fresh := data["freshness"].([]any)
	if len(fresh) != 1 || fresh[0].(map[string]any)["source"].(map[string]any)["kind"] != "aur" {
		t.Fatalf("aur freshness = %v", fresh)
	}

	code, out, errOut = e.run("--json", "aur", "info", "alpha")
	if code != 0 {
		t.Fatalf("aur info exit=%d stderr=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	data = env["data"].(map[string]any)
	items = data["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("aur info items = %v", items)
	}
	inf := items[0].(map[string]any)
	if inf["name"] != "alpha" || inf["installed"] != false || inf["installed_version"] != nil {
		t.Fatalf("aur info item = %v", inf)
	}

	// Missing AUR names fail the whole command without partial results.
	code, out, _ = e.run("--json", "aur", "info", "alpha", "missing")
	if code != 4 {
		t.Fatalf("aur info missing exit=%d want 4", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "package.not_found" {
		t.Fatalf("aur info missing code = %s", c)
	}
}

func TestAURValidationOfflineAndFailClosedGates(t *testing.T) {
	e := newTestEnv(t)

	// AUR query minimum length validation occurs before any client call.
	code, out, _ := e.run("--json", "aur", "search", "a")
	if code != 2 {
		t.Fatalf("short AUR query exit=%d want 2", code)
	}
	env := decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "usage.invalid_argument" {
		t.Fatalf("short AUR query code = %s", c)
	}
	if len(e.aur.searchCalls) != 0 {
		t.Fatalf("AUR client called for invalid query")
	}

	// Offline AUR metadata has no cache and fails closed without client calls.
	code, out, _ = e.run("--json", "aur", "search", "--offline", "foo")
	if code != 3 {
		t.Fatalf("offline aur search exit=%d want 3", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "offline.metadata_unavailable" {
		t.Fatalf("offline aur search code = %s", c)
	}
	if len(e.aur.searchCalls) != 0 {
		t.Fatalf("AUR client called in offline mode")
	}

	// Review/build/install fail closed with documented codes and no calls.
	code, out, _ = e.run("--json", "aur", "review", "foo")
	if code != 5 {
		t.Fatalf("aur review exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "review.required" {
		t.Fatalf("aur review code = %s", c)
	}
	if !containsDetailsBool(env, "implemented", false) {
		t.Fatalf("aur review details = %v", env["error"])
	}

	code, out, _ = e.run("--json", "aur", "build", "foo")
	if code != 5 {
		t.Fatalf("aur build exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "policy.refused" {
		t.Fatalf("aur build code = %s", c)
	}

	code, out, _ = e.run("--json", "aur", "install", "foo")
	if code != 5 {
		t.Fatalf("aur install exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "policy.verified_staging_unavailable" {
		t.Fatalf("aur install code = %s", c)
	}

	// Invalid pkgbase and missing operands are usage errors.
	code, out, _ = e.run("--json", "aur", "review", "bad/name")
	if code != 2 {
		t.Fatalf("invalid pkgbase exit=%d want 2", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "usage.invalid_target" {
		t.Fatalf("invalid pkgbase code = %s", c)
	}
	code, out, _ = e.run("--json", "aur", "build")
	if code != 2 {
		t.Fatalf("missing pkgbase exit=%d want 2", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "usage.missing_argument" {
		t.Fatalf("missing pkgbase code = %s", c)
	}

	// Unsupported AUR options are rejected by cliargs.
	code, out, _ = e.run("--json", "aur", "search", "foo", "--root", "/tmp")
	if code != 2 {
		t.Fatalf("aur --root exit=%d want 2", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "usage.unsupported_flag" {
		t.Fatalf("aur --root code = %s", c)
	}
	code, out, _ = e.run("--json", "aur", "build", "foo", "--yes")
	if code != 2 {
		t.Fatalf("aur --yes exit=%d want 2", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "usage.unsupported_flag" {
		t.Fatalf("aur --yes code = %s", c)
	}

	// Root execution of AUR mutating commands is refused before config load.
	e.euid = 0
	code, out, _ = e.run("--json", "--config", filepath.Join(e.root, "missing.json"), "aur", "build", "foo")
	if code != 5 {
		t.Fatalf("root aur build exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "policy.root_execution_denied" {
		t.Fatalf("root aur build code = %s", c)
	}
}

func containsDetailsBool(env map[string]any, key string, want bool) bool {
	errObj, ok := env["error"].(map[string]any)
	if !ok {
		return false
	}
	details, ok := errObj["details"].(map[string]any)
	if !ok {
		return false
	}
	v, ok := details[key].(bool)
	return ok && v == want
}
