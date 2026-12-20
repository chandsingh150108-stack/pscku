package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pscku/internal/sourceregistry"
)

func minimalPublicKeyBytes() []byte {
	// New-format OpenPGP public-key packet (tag 6) with a six-byte body.
	return []byte{0xC6, 6, 0, 0, 0, 0, 0, 0}
}

func readRegistry(t *testing.T, path string) sourceregistry.Registry {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read registry: %v", err)
	}
	var reg sourceregistry.Registry
	if err := json.Unmarshal(data, &reg); err != nil {
		t.Fatalf("decode registry: %v", err)
	}
	return reg
}

func TestSourceRegistryAddListEnableDisableRemove(t *testing.T) {
	e := newTestEnv(t)
	fpr := strings.Repeat("a", 40)
	e.gpg.fpr = strings.ToUpper(fpr)
	keyPath := filepath.Join(e.root, "pubkey.gpg")
	if err := os.WriteFile(keyPath, minimalPublicKeyBytes(), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	location := "https://example.invalid/manifest.json"

	// Empty list works before any registry exists.
	code, out, errOut := e.run("--json", "source", "list")
	if code != 0 {
		t.Fatalf("source list exit=%d stderr=%s", code, errOut)
	}
	env := decodeEnvelope(t, out)
	data := env["data"].(map[string]any)
	if len(data["sources"].([]any)) != 0 {
		t.Fatalf("initial sources = %v", data["sources"])
	}

	// Add with explicit key file and fingerprint imports public key material.
	code, out, errOut = e.run("--json", "source", "add", "example", location,
		"--fingerprint", fpr,
		"--allowed-origin", "https://example.invalid",
		"--key-file", keyPath)
	if code != 0 {
		t.Fatalf("source add exit=%d stderr=%s out=%s", code, errOut, out)
	}
	env = decodeEnvelope(t, out)
	if env["command"] != "source.add" || env["ok"] != true {
		t.Fatalf("source add envelope = %v", env)
	}
	src := env["data"].(map[string]any)["source"].(map[string]any)
	if src["id"] != "example" || src["kind"] != "manifest" || src["location"] != location || src["enabled"] != true {
		t.Fatalf("source add data = %v", src)
	}
	fps := src["fingerprints"].([]any)
	if len(fps) != 1 || fps[0] != strings.ToUpper(fpr) {
		t.Fatalf("fingerprints = %v", fps)
	}
	limits := src["limits"].(map[string]any)
	if limits["manifest_bytes"] != float64(1048576) || limits["staleness_seconds"] != float64(86400) {
		t.Fatalf("default limits = %v", limits)
	}
	if len(e.gpg.calls) == 0 {
		t.Fatalf("expected keyring import to invoke gpg runner")
	}
	for _, entry := range e.gpg.lastEnv {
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

	// Registry and managed keyring paths and modes are strict.
	regPath := filepath.Join(e.root, "config", "pscku", "sources.json")
	info, err := os.Lstat(regPath)
	if err != nil || info.Mode().Perm() != 0o600 || !info.Mode().IsRegular() {
		t.Fatalf("registry stat = %v, %v", info, err)
	}
	keyDir := filepath.Join(e.root, "state", "pscku", "v1", "keyrings", "example")
	kinfo, err := os.Lstat(keyDir)
	if err != nil || !kinfo.IsDir() || kinfo.Mode().Perm() != 0o700 {
		t.Fatalf("keyring dir stat = %v, %v", kinfo, err)
	}
	lockFile := filepath.Join(e.root, "state", "pscku", "v1", "locks", "source-example.lock")
	if info, err := os.Lstat(lockFile); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("source lock stat = %v, %v", info, err)
	}

	// Duplicate id fails closed before further keyring work.
	gpgCalls := len(e.gpg.calls)
	code, out, _ = e.run("--json", "source", "add", "example", location, "--fingerprint", fpr, "--key-file", keyPath)
	if code != 5 {
		t.Fatalf("duplicate source add exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "source.exists" {
		t.Fatalf("duplicate code = %s", c)
	}
	if len(e.gpg.calls) != gpgCalls {
		t.Fatalf("duplicate add invoked keyring runner")
	}

	// List returns registry order and all source fields.
	code, out, errOut = e.run("--json", "source", "list")
	if code != 0 {
		t.Fatalf("source list exit=%d stderr=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	list := env["data"].(map[string]any)["sources"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["id"] != "example" {
		t.Fatalf("source list = %v", list)
	}

	// Disable/enable are idempotent and return the updated source.
	code, out, errOut = e.run("--json", "source", "disable", "example")
	if code != 0 {
		t.Fatalf("disable exit=%d stderr=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	if env["data"].(map[string]any)["source"].(map[string]any)["enabled"] != false {
		t.Fatalf("disable result = %v", env["data"])
	}
	code, out, errOut = e.run("--json", "source", "disable", "example")
	if code != 0 {
		t.Fatalf("idempotent disable exit=%d stderr=%s", code, errOut)
	}
	code, out, errOut = e.run("--json", "source", "enable", "example")
	if code != 0 {
		t.Fatalf("enable exit=%d stderr=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	if env["data"].(map[string]any)["source"].(map[string]any)["enabled"] != true {
		t.Fatalf("enable result = %v", env["data"])
	}

	// Missing source yields source.not_found exit 4.
	code, out, _ = e.run("--json", "source", "enable", "missing")
	if code != 4 {
		t.Fatalf("missing enable exit=%d want 4", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "source.not_found" {
		t.Fatalf("missing enable code = %s", c)
	}

	// Create durable source state that remove must delete after confirmation.
	stateFile := filepath.Join(e.root, "state", "pscku", "v1", "sources", "example.json")
	if err := os.MkdirAll(filepath.Dir(stateFile), 0o700); err != nil {
		t.Fatalf("mkdir sources state: %v", err)
	}
	fileMode600(t, stateFile, `{"schema":"pscku.source.state.v1"}`)

	// --yes is rejected for source remove at parse time.
	code, out, _ = e.run("--json", "source", "remove", "example", "--yes")
	if code != 2 {
		t.Fatalf("source remove --yes exit=%d want 2", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "usage.unsupported_flag" {
		t.Fatalf("source remove --yes code = %s", c)
	}

	// Non-TTY remove fails consent.required without deleting anything.
	code, out, _ = e.run("--json", "source", "remove", "example")
	if code != 5 {
		t.Fatalf("non-TTY source remove exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "consent.required" {
		t.Fatalf("non-TTY remove code = %s", c)
	}
	if reg := readRegistry(t, regPath); len(reg.Sources) != 1 {
		t.Fatalf("registry changed on refused remove: %+v", reg)
	}

	// Wrong typed id cancels without deletion.
	e.enableTTY()
	e.setStdin("wrong-id\n")
	code, out, errOut = e.run("--json", "source", "remove", "example")
	if code != 5 {
		t.Fatalf("wrong id remove exit=%d stderr=%s", code, errOut)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "cancelled" {
		t.Fatalf("wrong id code = %s", c)
	}
	if _, err := os.Lstat(keyDir); err != nil {
		t.Fatalf("keyring deleted on cancelled confirmation: %v", err)
	}

	// Exact typed id removes the entry, state, keyring, and records consent.
	e.setStdin("example\n")
	code, out, errOut = e.run("--json", "source", "remove", "example")
	if code != 0 {
		t.Fatalf("source remove exit=%d stderr=%s out=%s", code, errOut, out)
	}
	env = decodeEnvelope(t, out)
	removed := env["data"].(map[string]any)["removed"].(map[string]any)
	if removed["id"] != "example" {
		t.Fatalf("remove data = %v", env["data"])
	}
	if reg := readRegistry(t, regPath); len(reg.Sources) != 0 {
		t.Fatalf("registry not updated: %+v", reg)
	}
	if _, err := os.Lstat(keyDir); !os.IsNotExist(err) {
		t.Fatalf("managed keyring still present: %v", err)
	}
	if info, err := os.Lstat(lockFile); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("persistent source lock must remain after remove: %v, %v", info, err)
	}
	if _, err := os.Lstat(stateFile); !os.IsNotExist(err) {
		t.Fatalf("source state still present: %v", err)
	}
	consents, err := os.ReadDir(filepath.Join(e.root, "state", "pscku", "v1", "consents"))
	if err != nil || len(consents) != 1 || !strings.HasPrefix(consents[0].Name(), "source-remove-example-") {
		t.Fatalf("consent records = %v, %v", consents, err)
	}
}

func TestSourceAddTrustFailuresAndPolicyGates(t *testing.T) {
	e := newTestEnv(t)
	fpr := strings.Repeat("B", 40)
	location := "https://example.invalid/manifest.json"

	// No --key-file and no pre-existing managed keyring fails closed.
	code, out, _ := e.run("--json", "source", "add", "fresh", location, "--fingerprint", fpr)
	if code != 5 {
		t.Fatalf("source add without trust exit=%d want 5", code)
	}
	env := decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "verification.failed" {
		t.Fatalf("missing keyring code = %s", c)
	}
	regPath := filepath.Join(e.root, "config", "pscku", "sources.json")
	if _, err := os.Lstat(regPath); !os.IsNotExist(err) {
		t.Fatalf("registry created on failed trust validation: %v", err)
	}

	// Unsupported kind pacman-repo fails before config/path side effects.
	e.euid = 0
	code, out, _ = e.run("--json", "source", "add", "repo", location, "--kind", "pacman-repo", "--fingerprint", fpr)
	if code != 5 {
		t.Fatalf("pacman-repo kind exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "policy.source_unsupported" {
		t.Fatalf("pacman-repo code = %s", c)
	}

	// Running source mutations as euid 0 is refused before config/registry.
	e.euid = 0
	code, out, _ = e.run("--json", "source", "add", "rootid", location, "--fingerprint", fpr)
	if code != 5 {
		t.Fatalf("root source add exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "policy.root_execution_denied" {
		t.Fatalf("root source add code = %s", c)
	}
	if _, err := os.Lstat(regPath); !os.IsNotExist(err) {
		t.Fatalf("registry created under root denial: %v", err)
	}
}
