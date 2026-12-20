package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pscku/internal/doctor"
	"pscku/internal/tty"
)

func ttyFalse() tty.TTYState { return tty.TTYState{} }

func mkdirPrivateTest(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

type fakeDoctorRunner struct {
	calls []string
}

func (f *fakeDoctorRunner) Run(ctx context.Context, name string, args ...string) (doctor.Result, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	switch filepath.Base(name) {
	case "pacman":
		return doctor.Result{Stdout: "Pacman v6.1.0 - libalpm v14.0.0\n"}, nil
	case "pacman-conf":
		return doctor.Result{Stdout: "pacman-conf v6.1.0\n"}, nil
	default:
		return doctor.Result{ExitCode: 1}, errors.New("unexpected tool")
	}
}

func fakeDoctorLookPath(file string) (string, error) {
	switch file {
	case "pacman", "pacman-conf", "sudo":
		return "/usr/bin/" + file, nil
	default:
		return "", errors.New("not found")
	}
}

func newTestDoctor(t *testing.T, e *testEnv, osName string) *doctor.Doctor {
	t.Helper()
	return &doctor.Doctor{
		LookPath: fakeDoctorLookPath,
		Runner:   &fakeDoctorRunner{},
		Lstat: func(path string) (os.FileInfo, error) {
			if strings.HasPrefix(path, e.root) {
				return os.Lstat(path)
			}
			return nil, os.ErrNotExist
		},
		HostLoader: func(ctx context.Context) (doctor.HostInfo, error) {
			return doctor.HostInfo{OS: osName, Arch: "amd64", ArchLinux: osName == "linux", Indicators: []string{"/etc/os-release"}}, nil
		},
	}
}

func TestDoctorHealthyAndFindingMappings(t *testing.T) {
	e := newTestEnv(t)
	e.deps.Doctor = newTestDoctor(t, e, "linux")

	code, out, errOut := e.run("--json", "doctor")
	if code != 0 {
		t.Fatalf("doctor exit=%d stderr=%s out=%s", code, errOut, out)
	}
	env := decodeEnvelope(t, out)
	if env["command"] != "doctor" || env["ok"] != true {
		t.Fatalf("doctor envelope = %v", env)
	}
	data := env["data"].(map[string]any)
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
		t.Fatalf("host.platform check not ok: %v", checks)
	}

	// Human doctor table renders check rows.
	e.enableTTY()
	code, out, _ = e.run("doctor")
	if code != 0 || !strings.Contains(out, "host.platform") {
		t.Fatalf("human doctor exit=%d out=%q", code, out)
	}

	// An error finding makes the envelope fail with doctor.findings exit 1.
	e.deps.TTY = ttyFalse()
	e.deps.Doctor = newTestDoctor(t, e, "windows")
	code, out, _ = e.run("--json", "doctor")
	if code != 1 {
		t.Fatalf("doctor findings exit=%d want 1", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "doctor.findings" {
		t.Fatalf("doctor findings code = %s", c)
	}
	details := env["error"].(map[string]any)["details"].(map[string]any)
	checks = details["checks"].([]any)
	if len(checks) == 0 {
		t.Fatalf("doctor findings details missing checks")
	}

	// Doctor rejects operands.
	code, out, _ = e.run("--json", "doctor", "extra")
	if code != 2 {
		t.Fatalf("doctor extra operand exit=%d want 2", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "usage.invalid_argument" {
		t.Fatalf("doctor operand code = %s", c)
	}
}

func writeRepairOperation(t *testing.T, stateV1, id string) string {
	t.Helper()
	opDir := filepath.Join(stateV1, "ops", id)
	eventsDir := filepath.Join(opDir, "events")
	mkdirPrivateTest(t, eventsDir)
	intent := `{"schema":"pscku.operation.intent.v1","operation_id":"` + id + `","created_at":"2026-12-20T10:00:00Z","operation":"INSTALL"}`
	fileMode600(t, filepath.Join(opDir, "intent.json"), intent)
	ev := `{"schema":"pscku.operation.event.v1","operation_id":"` + id + `","seq":1,"at":"2026-12-20T10:00:00Z","kind":"STAGED"}`
	fileMode600(t, filepath.Join(eventsDir, "00000001.json"), ev)
	return opDir
}

func TestRepairCheckpointConfirmationAndGates(t *testing.T) {
	e := newTestEnv(t)
	stateV1 := filepath.Join(e.root, "state", "pscku", "v1")
	opDir := writeRepairOperation(t, stateV1, "op-1")

	// Non-TTY repair fails consent.required without creating a checkpoint.
	code, out, _ := e.run("--json", "repair", "--checkpoint")
	if code != 5 {
		t.Fatalf("non-TTY repair exit=%d want 5", code)
	}
	env := decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "consent.required" {
		t.Fatalf("non-TTY repair code = %s", c)
	}
	if _, err := os.Lstat(filepath.Join(opDir, "checkpoint.json")); !os.IsNotExist(err) {
		t.Fatalf("checkpoint created without confirmation")
	}

	// Decline cancels with exit 5 and still writes nothing.
	e.enableTTY()
	e.setStdin("n\n")
	code, out, _ = e.run("--json", "repair", "--checkpoint")
	if code != 5 {
		t.Fatalf("declined repair exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "cancelled" {
		t.Fatalf("declined repair code = %s", c)
	}
	if _, err := os.Lstat(filepath.Join(opDir, "checkpoint.json")); !os.IsNotExist(err) {
		t.Fatalf("checkpoint created on decline")
	}

	// Typed yes rebuilds checkpoint and returns structured result.
	e.setStdin("y\n")
	code, out, errOut := e.run("--json", "repair", "--checkpoint")
	if code != 0 {
		t.Fatalf("repair exit=%d stderr=%s out=%s", code, errOut, out)
	}
	env = decodeEnvelope(t, out)
	data := env["data"].(map[string]any)
	repaired := data["repaired"].([]any)
	if len(repaired) != 1 || repaired[0].(map[string]any)["action"] != "checkpoint_rebuild" || repaired[0].(map[string]any)["result"] != "ok" {
		t.Fatalf("repair data = %v", data)
	}
	if _, ok := data["acknowledged_operations"].([]any); !ok {
		t.Fatalf("acknowledged_operations missing: %v", data)
	}
	cpData, err := os.ReadFile(filepath.Join(opDir, "checkpoint.json"))
	if err != nil || !strings.Contains(string(cpData), "op-1") {
		t.Fatalf("checkpoint not written: %v %q", err, string(cpData))
	}

	// Missing acknowledgment target maps to state.operation_not_found exit 4.
	e.setStdin("y\n")
	code, out, _ = e.run("--json", "repair", "--acknowledge-operation", "missing-op", "--resolution", "no-change-verified")
	if code != 4 {
		t.Fatalf("ack missing exit=%d want 4", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "state.operation_not_found" {
		t.Fatalf("ack missing code = %s", c)
	}

	// Root execution refused before config loading.
	e.euid = 0
	e.enableTTY()
	e.setStdin("y\n")
	code, out, _ = e.run("--json", "--config", filepath.Join(e.root, "missing-config.json"), "repair", "--checkpoint")
	if code != 5 {
		t.Fatalf("root repair exit=%d want 5", code)
	}
	env = decodeEnvelope(t, out)
	if c := envelopeErrorCode(t, env); c != "policy.root_execution_denied" {
		t.Fatalf("root repair code = %s", c)
	}
}

func TestRepairCacheMaintenance(t *testing.T) {
	e := newTestEnv(t)
	stateV1 := filepath.Join(e.root, "state", "pscku", "v1")
	cacheV1 := filepath.Join(e.root, "cache", "pscku", "v1")
	mkdirPrivateTest(t, stateV1)
	mkdirPrivateTest(t, filepath.Join(cacheV1, "tmp"))
	stale := filepath.Join(cacheV1, "tmp", "stale.tmp")
	fileMode600(t, stale, "orphan")
	e.enableTTY()
	e.setStdin("y\n")

	code, out, errOut := e.run("--json", "repair", "--cache-maintenance")
	if code != 0 {
		t.Fatalf("cache maintenance exit=%d stderr=%s out=%s", code, errOut, out)
	}
	env := decodeEnvelope(t, out)
	repaired := env["data"].(map[string]any)["repaired"].([]any)
	found := false
	for _, raw := range repaired {
		if raw.(map[string]any)["action"] == "cache_maintenance" {
			found = true
		}
	}
	if !found {
		t.Fatalf("cache maintenance action missing: %v", repaired)
	}
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale pscku cache temp file not removed: %v", err)
	}
}
