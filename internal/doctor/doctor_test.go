package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

var expectedCheckIDs = []string{
	"host.platform",
	"pacman.version",
	"pacmanconf.version",
	"config.load",
	"paths.effective",
	"pacman.lock",
	"registry.load",
	"state.load",
	"state.unresolved",
	"state.permissions",
	"cache.permissions",
	"helper.capability",
	"elevation.capability",
	"offline.capability",
}

type runnerCall struct {
	name string
	args []string
}

type fakeRunner struct {
	calls []runnerCall
	fn    func(ctx context.Context, name string, args ...string) (Result, error)
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) (Result, error) {
	f.calls = append(f.calls, runnerCall{name: name, args: append([]string(nil), args...)})
	if f.fn == nil {
		return Result{}, errors.New("doctor test: unexpected runner call")
	}
	return f.fn(ctx, name, args...)
}

func healthyRunnerFunc() func(ctx context.Context, name string, args ...string) (Result, error) {
	return func(ctx context.Context, name string, args ...string) (Result, error) {
		if ctx == nil {
			return Result{}, errors.New("nil context")
		}
		if len(args) != 1 || args[0] != "--version" {
			return Result{}, fmt.Errorf("unexpected args %v", args)
		}
		switch name {
		case "/usr/bin/pacman":
			return Result{Stdout: "Pacman v7.1.0 - libalpm v16.0.1\n"}, nil
		case "/usr/bin/pacman-conf":
			return Result{Stdout: "v1.0.0\n"}, nil
		default:
			return Result{}, fmt.Errorf("unexpected tool %s", name)
		}
	}
}

type fakeLookPath struct {
	calls []string
	paths map[string]string
	errs  map[string]error
}

func (f *fakeLookPath) LookPath(name string) (string, error) {
	f.calls = append(f.calls, name)
	if err, ok := f.errs[name]; ok {
		return "", err
	}
	if p, ok := f.paths[name]; ok {
		return p, nil
	}
	return "", os.ErrNotExist
}

type fakeFileInfo struct {
	name  string
	mode  os.FileMode
	uid   uint32
	size  int64
	noSys bool
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return f.size }
func (f fakeFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeFileInfo) Sys() any {
	if f.noSys {
		return nil
	}
	return &syscall.Stat_t{Uid: f.uid}
}

type lstatResult struct {
	info os.FileInfo
	err  error
}

type fakeLstat struct {
	calls     []string
	overrides map[string]lstatResult
}

func (f *fakeLstat) Lstat(path string) (os.FileInfo, error) {
	f.calls = append(f.calls, path)
	if result, ok := f.overrides[path]; ok {
		return result.info, result.err
	}
	return os.Lstat(path)
}

type fixture struct {
	dir       string
	stateRoot string
	cacheRoot string
	lockPath  string

	runner *fakeRunner
	look   *fakeLookPath
	lstat  *fakeLstat
	d      *Doctor

	host        HostInfo
	hostErr     error
	cfg         ConfigSummary
	cfgErr      error
	registry    RegistrySummary
	registryErr error
	state       StateSummary
	stateErr    error

	hostCalls     int
	configCalls   int
	registryCalls int
	stateCalls    int
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	stateRoot := filepath.Join(dir, "state")
	cacheRoot := filepath.Join(dir, "cache")
	if err := os.Mkdir(stateRoot, 0o700); err != nil {
		t.Fatalf("mkdir state root: %v", err)
	}
	if err := os.Chmod(stateRoot, 0o700); err != nil {
		t.Fatalf("chmod state root: %v", err)
	}
	if err := os.Mkdir(cacheRoot, 0o700); err != nil {
		t.Fatalf("mkdir cache root: %v", err)
	}
	if err := os.Chmod(cacheRoot, 0o700); err != nil {
		t.Fatalf("chmod cache root: %v", err)
	}

	f := &fixture{
		dir:       dir,
		stateRoot: stateRoot,
		cacheRoot: cacheRoot,
		lockPath:  filepath.Join(dir, "db.lck"),
		runner:    &fakeRunner{fn: healthyRunnerFunc()},
		look: &fakeLookPath{
			paths: map[string]string{
				"pacman":      "/usr/bin/pacman",
				"pacman-conf": "/usr/bin/pacman-conf",
				"sudo":        "/usr/bin/sudo",
			},
			errs: map[string]error{
				"doas":   os.ErrNotExist,
				"pkexec": os.ErrNotExist,
			},
		},
		lstat: &fakeLstat{overrides: map[string]lstatResult{
			DefaultHelperPath: {info: fakeFileInfo{name: "pscku-helper", mode: 0o755, uid: 0}},
		}},
		host: HostInfo{
			OS:         "linux",
			Arch:       "amd64",
			ArchLinux:  true,
			Indicators: []string{"/etc/arch-release"},
		},
		cfg: ConfigSummary{
			Source:  "user",
			Offline: false,
			Paths: Paths{
				RootDir:      "/",
				DBPath:       filepath.Join(dir, "pacman-db"),
				CacheDir:     filepath.Join(dir, "pacman-cache"),
				GPGDir:       filepath.Join(dir, "gnupg"),
				LogFile:      filepath.Join(dir, "pacman.log"),
				HookDir:      filepath.Join(dir, "hooks"),
				LockFile:     filepath.Join(dir, "db.lck"),
				StateRoot:    stateRoot,
				CacheRoot:    cacheRoot,
				ConfigRoot:   filepath.Join(dir, "config"),
				RegistryFile: filepath.Join(dir, "config", "sources.json"),
			},
		},
		registry: RegistrySummary{Sources: 2, Enabled: 1},
		state: StateSummary{
			Exists:            true,
			InstalledPackages: 3,
			Sources:           1,
		},
	}
	f.d = &Doctor{
		LookPath: f.look.LookPath,
		Runner:   f.runner,
		Lstat:    f.lstat.Lstat,
		HostLoader: func(ctx context.Context) (HostInfo, error) {
			f.hostCalls++
			if ctx == nil {
				return HostInfo{}, errors.New("nil context")
			}
			return f.host, f.hostErr
		},
		ConfigLoader: func(ctx context.Context) (ConfigSummary, error) {
			f.configCalls++
			if ctx == nil {
				return ConfigSummary{}, errors.New("nil context")
			}
			return f.cfg, f.cfgErr
		},
		RegistryLoader: func(ctx context.Context) (RegistrySummary, error) {
			f.registryCalls++
			if ctx == nil {
				return RegistrySummary{}, errors.New("nil context")
			}
			return f.registry, f.registryErr
		},
		StateLoader: func(ctx context.Context) (StateSummary, error) {
			f.stateCalls++
			if ctx == nil {
				return StateSummary{}, errors.New("nil context")
			}
			return f.state, f.stateErr
		},
	}
	return f
}

func findCheck(t *testing.T, report Report, id string) Check {
	t.Helper()
	for _, c := range report.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("check %q not found in report; checks=%v", id, checkIDs(report))
	return Check{}
}

func checkIDs(report Report) []string {
	ids := make([]string, 0, len(report.Checks))
	for _, c := range report.Checks {
		ids = append(ids, c.ID)
	}
	return ids
}

func assertOrder(t *testing.T, report Report) {
	t.Helper()
	if got := checkIDs(report); !reflect.DeepEqual(got, expectedCheckIDs) {
		t.Fatalf("check order/ids = %v, want %v", got, expectedCheckIDs)
	}
}

func snapshotTree(t *testing.T, root string) map[string]string {
	t.Helper()
	snap := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		value := fmt.Sprintf("%s|%d", info.Mode().String(), info.Size())
		switch {
		case info.Mode().IsRegular():
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			value += "|" + string(data)
		case info.Mode()&os.ModeSymlink != 0:
			target, readErr := os.Readlink(path)
			if readErr != nil {
				return readErr
			}
			value += "|" + target
		}
		snap[rel] = value
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot tree: %v", err)
	}
	return snap
}

func assertNoSecret(t *testing.T, report Report, secrets ...string) {
	t.Helper()
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	text := string(data)
	for _, secret := range secrets {
		if secret != "" && strings.Contains(text, secret) {
			t.Fatalf("report leaked secret %q: %s", secret, text)
		}
	}
	for _, r := range text {
		if r == '\x1b' {
			t.Fatalf("report contains escape character: %q", text)
		}
	}
}

func TestRunHealthyDeterministicAndZeroSideEffects(t *testing.T) {
	f := newFixture(t)
	before := snapshotTree(t, f.dir)

	report := f.d.Run(context.Background())
	after := snapshotTree(t, f.dir)

	if !report.Healthy {
		t.Fatalf("healthy report expected, got checks=%+v", report.Checks)
	}
	if report.HasErrors() {
		t.Fatalf("HasErrors() = true for healthy report")
	}
	if got := report.OverallStatus(); got != StatusOK {
		t.Fatalf("OverallStatus() = %q, want ok", got)
	}
	assertOrder(t, report)
	for _, c := range report.Checks {
		if c.Status != StatusOK {
			t.Errorf("check %s status = %q, want ok (message=%q details=%v)", c.ID, c.Status, c.Message, c.Details)
		}
	}
	if got, want := f.hostCalls, 1; got != want {
		t.Errorf("host loader calls = %d, want %d", got, want)
	}
	if got, want := f.configCalls, 1; got != want {
		t.Errorf("config loader calls = %d, want %d", got, want)
	}
	if got, want := f.registryCalls, 1; got != want {
		t.Errorf("registry loader calls = %d, want %d", got, want)
	}
	if got, want := f.stateCalls, 1; got != want {
		t.Errorf("state loader calls = %d, want %d", got, want)
	}

	if got, want := len(f.runner.calls), 2; got != want {
		t.Fatalf("runner calls = %d, want %d: %+v", got, want, f.runner.calls)
	}
	for i, want := range []struct {
		name string
		args []string
	}{
		{"/usr/bin/pacman", []string{"--version"}},
		{"/usr/bin/pacman-conf", []string{"--version"}},
	} {
		call := f.runner.calls[i]
		if call.name != want.name || !reflect.DeepEqual(call.args, want.args) {
			t.Errorf("runner call %d = %s %v, want %s %v", i, call.name, call.args, want.name, want.args)
		}
	}
	wantLook := []string{"pacman", "pacman-conf", "doas", "pkexec", "sudo"}
	if !reflect.DeepEqual(f.look.calls, wantLook) {
		t.Errorf("LookPath calls = %v, want %v", f.look.calls, wantLook)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("doctor modified temp tree:\nbefore=%v\nafter=%v", before, after)
	}
	if _, err := os.Lstat(f.lockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("doctor created or changed lock path: err=%v", err)
	}

	if got := findCheck(t, report, "pacman.version").Details["version"]; got != "7.1.0" {
		t.Errorf("pacman version = %v, want 7.1.0", got)
	}
	if got := findCheck(t, report, "pacman.version").Details["libalpm"]; got != "16.0.1" {
		t.Errorf("libalpm version = %v, want 16.0.1", got)
	}
	if got := findCheck(t, report, "pacmanconf.version").Details["version"]; got != "1.0.0" {
		t.Errorf("pacman-conf version = %v, want 1.0.0", got)
	}
	if got := findCheck(t, report, "paths.effective").Details["lock_file"]; got != f.lockPath {
		t.Errorf("lock_file detail = %v, want %v", got, f.lockPath)
	}
	if got := findCheck(t, report, "offline.capability").Details["network_probe"]; got != "not_performed" {
		t.Errorf("network_probe = %v, want not_performed", got)
	}
	if got := findCheck(t, report, "offline.capability").Details["doctor_network_access"]; got != false {
		t.Errorf("doctor_network_access = %v, want false", got)
	}

	second := f.d.Run(context.Background())
	if !reflect.DeepEqual(report, second) {
		t.Fatalf("second run differs:\nfirst=%#v\nsecond=%#v", report, second)
	}
	if got, want := len(f.runner.calls), 4; got != want {
		t.Fatalf("runner calls after second run = %d, want %d", got, want)
	}
}

func TestWarningsRemainHealthy(t *testing.T) {
	f := newFixture(t)
	f.host.ArchLinux = false
	f.host.Indicators = []string{"/etc/os-release"}
	f.look.errs["pacman-conf"] = os.ErrNotExist
	f.look.errs["sudo"] = os.ErrNotExist
	f.lstat.overrides[DefaultHelperPath] = lstatResult{err: os.ErrNotExist}
	f.cfg.Paths.StateRoot = filepath.Join(f.dir, "missing-state")

	report := f.d.Run(context.Background())
	if !report.Healthy {
		t.Fatalf("health should remain true with warnings only: %+v", report.Checks)
	}
	if report.HasErrors() {
		t.Fatalf("HasErrors() = true with warnings only")
	}
	if got := report.OverallStatus(); got != StatusWarn {
		t.Fatalf("OverallStatus() = %q, want warn", got)
	}
	assertOrder(t, report)
	for _, id := range []string{
		"host.platform",
		"pacmanconf.version",
		"state.permissions",
		"helper.capability",
		"elevation.capability",
	} {
		if c := findCheck(t, report, id); c.Status != StatusWarn {
			t.Errorf("check %s status = %q, want warn (message=%q)", id, c.Status, c.Message)
		}
	}
	if c := findCheck(t, report, "state.permissions"); c.Details["exists"] != false {
		t.Errorf("missing state root details[exists] = %v, want false", c.Details["exists"])
	}
	if _, err := os.Stat(f.cfg.Paths.StateRoot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("doctor created missing state root: err=%v", err)
	}
}

func TestToolProbeFailureClasses(t *testing.T) {
	t.Run("pacman missing is error", func(t *testing.T) {
		f := newFixture(t)
		f.look.errs["pacman"] = os.ErrNotExist
		report := f.d.Run(context.Background())
		if report.Healthy {
			t.Fatalf("healthy = true, want false")
		}
		c := findCheck(t, report, "pacman.version")
		if c.Status != StatusError || c.Details["available"] != false {
			t.Fatalf("pacman check = %+v, want error/unavailable", c)
		}
		if len(f.runner.calls) != 1 || f.runner.calls[0].name != "/usr/bin/pacman-conf" {
			t.Errorf("runner calls = %+v, want only pacman-conf", f.runner.calls)
		}
		assertOrder(t, report)
	})

	t.Run("pacman-conf missing is warning", func(t *testing.T) {
		f := newFixture(t)
		f.look.errs["pacman-conf"] = os.ErrNotExist
		report := f.d.Run(context.Background())
		if !report.Healthy {
			t.Fatalf("healthy = false, want true for optional warning")
		}
		c := findCheck(t, report, "pacmanconf.version")
		if c.Status != StatusWarn || c.Details["available"] != false {
			t.Fatalf("pacman-conf check = %+v, want warn/unavailable", c)
		}
		if len(f.runner.calls) != 1 || f.runner.calls[0].name != "/usr/bin/pacman" {
			t.Errorf("runner calls = %+v, want only pacman", f.runner.calls)
		}
	})

	t.Run("runner error is bounded and sanitized", func(t *testing.T) {
		f := newFixture(t)
		const secretPassword = "supersecret"
		const secretURLPass = "hunter2"
		const secretBearer = "topsecret"
		f.runner.fn = func(ctx context.Context, name string, args ...string) (Result, error) {
			if name == "/usr/bin/pacman" {
				result := Result{
					Stdout:   "raw-child-stdout",
					Stderr:   "raw-child-stderr",
					ExitCode: 7,
				}
				return result, fmt.Errorf("failed\npassword=%s https://alice:%s@example.test/x Authorization: Bearer %s\x1b[31mred\x1b[0m %s",
					secretPassword, secretURLPass, secretBearer, strings.Repeat("A", 4096))
			}
			return healthyRunnerFunc()(ctx, name, args...)
		}
		report := f.d.Run(context.Background())
		if report.Healthy {
			t.Fatalf("healthy = true, want false")
		}
		c := findCheck(t, report, "pacman.version")
		if c.Status != StatusError {
			t.Fatalf("status = %q, want error", c.Status)
		}
		if c.Details["exit_code"] != 7 {
			t.Errorf("exit_code = %v, want 7", c.Details["exit_code"])
		}
		reason, ok := c.Details["reason"].(string)
		if !ok || reason == "" {
			t.Fatalf("reason missing/not string: %#v", c.Details)
		}
		if len(reason) > maxReasonBytes {
			t.Errorf("reason length = %d, want <= %d", len(reason), maxReasonBytes)
		}
		if !utf8.ValidString(reason) {
			t.Errorf("reason is not valid UTF-8")
		}
		for _, forbidden := range []string{secretPassword, secretURLPass, secretBearer, "\n", "\x1b", "raw-child"} {
			if strings.Contains(reason, forbidden) {
				t.Errorf("reason leaked %q: %q", forbidden, reason)
			}
		}
		assertNoSecret(t, report, secretPassword, secretURLPass, secretBearer, "raw-child-stdout", "raw-child-stderr")
	})

	t.Run("pacman-conf runner failure is warning", func(t *testing.T) {
		f := newFixture(t)
		f.runner.fn = func(ctx context.Context, name string, args ...string) (Result, error) {
			if name == "/usr/bin/pacman-conf" {
				return Result{ExitCode: 2}, errors.New("query failed token=abc123")
			}
			return healthyRunnerFunc()(ctx, name, args...)
		}
		report := f.d.Run(context.Background())
		if !report.Healthy {
			t.Fatalf("healthy = false, want true")
		}
		c := findCheck(t, report, "pacmanconf.version")
		if c.Status != StatusWarn || c.Details["exit_code"] != 2 {
			t.Fatalf("check = %+v, want warn exit_code=2", c)
		}
		assertNoSecret(t, report, "abc123")
	})

	t.Run("unrecognized output does not leak raw stdout", func(t *testing.T) {
		f := newFixture(t)
		f.runner.fn = func(ctx context.Context, name string, args ...string) (Result, error) {
			if name == "/usr/bin/pacman" {
				return Result{Stdout: "garbage-secret-supersecret\nraw line"}, nil
			}
			return healthyRunnerFunc()(ctx, name, args...)
		}
		report := f.d.Run(context.Background())
		if !report.Healthy {
			t.Fatalf("healthy = false, want true for warning")
		}
		c := findCheck(t, report, "pacman.version")
		if c.Status != StatusWarn {
			t.Fatalf("status = %q, want warn", c.Status)
		}
		assertNoSecret(t, report, "garbage-secret-supersecret", "raw line")
	})

	t.Run("unsafe lookup path is rejected before runner", func(t *testing.T) {
		f := newFixture(t)
		f.look.paths["pacman"] = "relative/pacman"
		report := f.d.Run(context.Background())
		if report.Healthy {
			t.Fatalf("healthy = true, want false")
		}
		c := findCheck(t, report, "pacman.version")
		if c.Status != StatusError {
			t.Fatalf("status = %q, want error", c.Status)
		}
		for _, call := range f.runner.calls {
			if call.name == "relative/pacman" {
				t.Fatalf("runner executed unsafe path: %+v", f.runner.calls)
			}
		}
	})

	t.Run("nil runner and nil lookpath fail closed", func(t *testing.T) {
		f := newFixture(t)
		f.d.Runner = nil
		report := f.d.Run(context.Background())
		if report.Healthy {
			t.Fatalf("healthy = true with nil runner, want false")
		}
		if c := findCheck(t, report, "pacman.version"); c.Status != StatusError {
			t.Fatalf("pacman check = %+v, want error", c)
		}
		if len(f.runner.calls) != 0 {
			t.Fatalf("runner calls = %d, want 0", len(f.runner.calls))
		}

		f2 := newFixture(t)
		f2.d.LookPath = nil
		report2 := f2.d.Run(context.Background())
		if report2.Healthy {
			t.Fatalf("healthy = true with nil LookPath, want false")
		}
		for _, id := range []string{"pacman.version", "pacmanconf.version", "elevation.capability"} {
			if c := findCheck(t, report2, id); c.Status != StatusError {
				t.Errorf("%s status = %q, want error", id, c.Status)
			}
		}
		if len(f2.runner.calls) != 0 {
			t.Fatalf("runner calls = %d, want 0 with nil LookPath", len(f2.runner.calls))
		}
	})
}

func TestLoaderFailuresAndSanitization(t *testing.T) {
	t.Run("host loader failure", func(t *testing.T) {
		f := newFixture(t)
		f.hostErr = errors.New("probe failed token=hostsecret")
		report := f.d.Run(context.Background())
		if report.Healthy {
			t.Fatalf("healthy = true, want false")
		}
		c := findCheck(t, report, "host.platform")
		if c.Status != StatusError {
			t.Fatalf("host check = %+v, want error", c)
		}
		assertNoSecret(t, report, "hostsecret")
	})

	t.Run("host non-linux and linux non-arch", func(t *testing.T) {
		f := newFixture(t)
		f.host.OS = "darwin"
		report := f.d.Run(context.Background())
		if report.Healthy {
			t.Fatalf("healthy = true for non-linux, want false")
		}
		if c := findCheck(t, report, "host.platform"); c.Status != StatusError {
			t.Fatalf("non-linux status = %q, want error", c.Status)
		}

		f2 := newFixture(t)
		f2.host.ArchLinux = false
		report2 := f2.d.Run(context.Background())
		if !report2.Healthy {
			t.Fatalf("healthy = false for linux non-arch warning")
		}
		if c := findCheck(t, report2, "host.platform"); c.Status != StatusWarn {
			t.Fatalf("non-arch status = %q, want warn", c.Status)
		}
	})

	t.Run("config loader failure degrades dependent checks", func(t *testing.T) {
		f := newFixture(t)
		const secret = "cfgsecret"
		f.cfgErr = fmt.Errorf("bad config password=%s\nHOME=/home/alice PSCKU_OFFLINE=true %s", secret, strings.Repeat("B", 4096))
		report := f.d.Run(context.Background())
		if report.Healthy {
			t.Fatalf("healthy = true, want false")
		}
		for _, id := range []string{
			"config.load",
		} {
			if c := findCheck(t, report, id); c.Status != StatusError {
				t.Errorf("%s status = %q, want error", id, c.Status)
			}
		}
		for _, id := range []string{
			"paths.effective",
			"pacman.lock",
			"state.permissions",
			"cache.permissions",
			"offline.capability",
		} {
			if c := findCheck(t, report, id); c.Status != StatusWarn {
				t.Errorf("%s status = %q, want warn", id, c.Status)
			}
		}
		if c := findCheck(t, report, "registry.load"); c.Status != StatusOK {
			t.Errorf("registry.load status = %q, want ok despite config failure", c.Status)
		}
		if c := findCheck(t, report, "state.load"); c.Status != StatusOK {
			t.Errorf("state.load status = %q, want ok despite config failure", c.Status)
		}
		reason := findCheck(t, report, "config.load").Details["reason"].(string)
		if len(reason) > maxReasonBytes || !utf8.ValidString(reason) {
			t.Errorf("config reason not bounded/valid: len=%d", len(reason))
		}
		assertNoSecret(t, report, secret, "/home/alice", "PSCKU_OFFLINE=true")
		assertOrder(t, report)
	})

	t.Run("registry loader failure and inconsistent summary", func(t *testing.T) {
		f := newFixture(t)
		f.registryErr = errors.New("registry secret=regsecret\r\nboom")
		report := f.d.Run(context.Background())
		if report.Healthy {
			t.Fatalf("healthy = true, want false")
		}
		if c := findCheck(t, report, "registry.load"); c.Status != StatusError {
			t.Fatalf("registry status = %q, want error", c.Status)
		}
		assertNoSecret(t, report, "regsecret")

		f2 := newFixture(t)
		f2.registry = RegistrySummary{Sources: 1, Enabled: 2}
		report2 := f2.d.Run(context.Background())
		if report2.Healthy {
			t.Fatalf("healthy = true for inconsistent registry summary, want false")
		}
		if c := findCheck(t, report2, "registry.load"); c.Status != StatusError {
			t.Fatalf("registry status = %q, want error", c.Status)
		}
	})

	t.Run("state loader failure and inconsistent summary", func(t *testing.T) {
		f := newFixture(t)
		f.stateErr = errors.New("state corrupt token=statesecret")
		report := f.d.Run(context.Background())
		if report.Healthy {
			t.Fatalf("healthy = true, want false")
		}
		if c := findCheck(t, report, "state.load"); c.Status != StatusError {
			t.Fatalf("state status = %q, want error", c.Status)
		}
		if c := findCheck(t, report, "state.unresolved"); c.Status != StatusWarn {
			t.Fatalf("unresolved status = %q, want warn", c.Status)
		}
		assertNoSecret(t, report, "statesecret")

		f2 := newFixture(t)
		f2.state = StateSummary{Exists: true, InstalledPackages: -1}
		report2 := f2.d.Run(context.Background())
		if report2.Healthy {
			t.Fatalf("healthy = true for inconsistent state summary, want false")
		}
		if c := findCheck(t, report2, "state.load"); c.Status != StatusError {
			t.Fatalf("state status = %q, want error", c.Status)
		}
	})

	t.Run("unresolved operations are error with deterministic ids", func(t *testing.T) {
		f := newFixture(t)
		f.state.UnresolvedOperations = 2
		f.state.UnresolvedIDs = []string{"op_b", "op_a", "bad\nid"}
		report := f.d.Run(context.Background())
		if report.Healthy {
			t.Fatalf("healthy = true with unresolved operations, want false")
		}
		c := findCheck(t, report, "state.unresolved")
		if c.Status != StatusError {
			t.Fatalf("status = %q, want error", c.Status)
		}
		if c.Details["count"] != 3 {
			t.Errorf("count = %v, want 3 (sanitized id list exceeds declared count)", c.Details["count"])
		}
		ops, ok := c.Details["operations"].([]string)
		if !ok {
			t.Fatalf("operations detail type = %T, want []string", c.Details["operations"])
		}
		want := []string{"bad id", "op_a", "op_b"}
		if !reflect.DeepEqual(ops, want) {
			t.Errorf("operations = %v, want %v", ops, want)
		}
		if ops[0] != strings.Join(strings.Fields(ops[0]), " ") || strings.Contains(ops[0], "\n") {
			t.Errorf("operation id not sanitized: %q", ops[0])
		}
	})

	t.Run("unresolved ids truncated deterministically", func(t *testing.T) {
		f := newFixture(t)
		f.state.UnresolvedOperations = 20
		for i := 19; i >= 0; i-- {
			f.state.UnresolvedIDs = append(f.state.UnresolvedIDs, fmt.Sprintf("op-%02d", i))
		}
		report := f.d.Run(context.Background())
		c := findCheck(t, report, "state.unresolved")
		if c.Status != StatusError {
			t.Fatalf("status = %q, want error", c.Status)
		}
		ops := c.Details["operations"].([]string)
		if len(ops) != maxListItems {
			t.Errorf("len(operations) = %d, want %d", len(ops), maxListItems)
		}
		if c.Details["operations_truncated"] != true {
			t.Errorf("operations_truncated = %v, want true", c.Details["operations_truncated"])
		}
		sorted := append([]string(nil), ops...)
		sort.Strings(sorted)
		if !reflect.DeepEqual(sorted, ops) {
			t.Errorf("operations not sorted: %v", ops)
		}
	})
}

func TestPathsAndPermissionChecks(t *testing.T) {
	t.Run("effective paths invalid and missing", func(t *testing.T) {
		f := newFixture(t)
		f.cfg.Paths.DBPath = "relative/db"
		report := f.d.Run(context.Background())
		if report.Healthy {
			t.Fatalf("healthy = true, want false")
		}
		c := findCheck(t, report, "paths.effective")
		if c.Status != StatusError || c.Details["field"] != "db_path" {
			t.Fatalf("paths check = %+v, want error field=db_path", c)
		}

		f2 := newFixture(t)
		f2.cfg.Paths = Paths{}
		report2 := f2.d.Run(context.Background())
		if !report2.Healthy {
			t.Fatalf("healthy = false for missing path warnings, want true")
		}
		for _, id := range []string{"paths.effective", "pacman.lock", "state.permissions", "cache.permissions"} {
			if c := findCheck(t, report2, id); c.Status != StatusWarn {
				t.Errorf("%s status = %q, want warn", id, c.Status)
			}
		}
	})

	t.Run("lock path derived from db path", func(t *testing.T) {
		f := newFixture(t)
		dbPath := filepath.Join(f.dir, "derived-db")
		f.cfg.Paths = Paths{DBPath: dbPath, StateRoot: f.stateRoot, CacheRoot: f.cacheRoot}
		report := f.d.Run(context.Background())
		if !report.Healthy {
			t.Fatalf("healthy = false, checks=%+v", report.Checks)
		}
		pathsCheck := findCheck(t, report, "paths.effective")
		wantLock := filepath.Join(dbPath, "db.lck")
		if pathsCheck.Details["lock_file"] != wantLock {
			t.Errorf("lock_file = %v, want %v", pathsCheck.Details["lock_file"], wantLock)
		}
		lockCheck := findCheck(t, report, "pacman.lock")
		if lockCheck.Status != StatusOK || lockCheck.Details["present"] != false {
			t.Fatalf("lock check = %+v, want ok/present=false", lockCheck)
		}
	})

	t.Run("directory permission table", func(t *testing.T) {
		type testCase struct {
			name       string
			path       string
			result     lstatResult
			wantStatus Status
			wantMsg    string
		}
		euid := uint32(os.Geteuid())
		otherUID := uint32(1)
		if otherUID == euid {
			otherUID = 0
		}
		cases := []testCase{
			{
				name:       "symlink",
				path:       "/fake/state-symlink",
				result:     lstatResult{info: fakeFileInfo{name: "state", mode: os.ModeSymlink | 0o777, uid: euid}},
				wantStatus: StatusError,
				wantMsg:    "symlink",
			},
			{
				name:       "not a directory",
				path:       "/fake/state-file",
				result:     lstatResult{info: fakeFileInfo{name: "state", mode: 0o644, uid: euid}},
				wantStatus: StatusError,
				wantMsg:    "not a directory",
			},
			{
				name:       "wrong owner",
				path:       "/fake/state-owner",
				result:     lstatResult{info: fakeFileInfo{name: "state", mode: os.ModeDir | 0o700, uid: otherUID}},
				wantStatus: StatusError,
				wantMsg:    "not owned",
			},
			{
				name:       "owner unknown",
				path:       "/fake/state-nosys",
				result:     lstatResult{info: fakeFileInfo{name: "state", mode: os.ModeDir | 0o700, uid: euid, noSys: true}},
				wantStatus: StatusError,
				wantMsg:    "ownership could not be verified",
			},
			{
				name:       "group and world writable",
				path:       "/fake/state-writable",
				result:     lstatResult{info: fakeFileInfo{name: "state", mode: os.ModeDir | 0o777, uid: euid}},
				wantStatus: StatusError,
				wantMsg:    "group/world write",
			},
			{
				name:       "broader than 0700",
				path:       "/fake/state-broad",
				result:     lstatResult{info: fakeFileInfo{name: "state", mode: os.ModeDir | 0o755, uid: euid}},
				wantStatus: StatusWarn,
				wantMsg:    "broader than 0700",
			},
			{
				name:       "missing",
				path:       "/fake/state-missing",
				result:     lstatResult{err: os.ErrNotExist},
				wantStatus: StatusWarn,
				wantMsg:    "does not exist",
			},
			{
				name:       "inspect error",
				path:       "/fake/state-error",
				result:     lstatResult{err: fmt.Errorf("permission denied password=statepass")},
				wantStatus: StatusError,
				wantMsg:    "could not be inspected",
			},
			{
				name:       "private directory",
				path:       "/fake/state-ok",
				result:     lstatResult{info: fakeFileInfo{name: "state", mode: os.ModeDir | 0o700, uid: euid}},
				wantStatus: StatusOK,
				wantMsg:    "is private",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				f := newFixture(t)
				f.cfg.Paths.StateRoot = tc.path
				f.cfg.Paths.CacheRoot = f.cacheRoot
				f.lstat.overrides[tc.path] = tc.result
				report := f.d.Run(context.Background())
				c := findCheck(t, report, "state.permissions")
				if c.Status != tc.wantStatus {
					t.Fatalf("status = %q, want %q (message=%q details=%v)", c.Status, tc.wantStatus, c.Message, c.Details)
				}
				if !strings.Contains(c.Message, tc.wantMsg) {
					t.Errorf("message = %q, want substring %q", c.Message, tc.wantMsg)
				}
				wantHealthy := tc.wantStatus != StatusError
				if report.Healthy != wantHealthy {
					t.Errorf("healthy = %v, want %v", report.Healthy, wantHealthy)
				}
				if tc.wantStatus == StatusError {
					assertNoSecret(t, report, "statepass")
				}
			})
		}
	})

	t.Run("cache permissions symlink is error", func(t *testing.T) {
		f := newFixture(t)
		f.cfg.Paths.CacheRoot = "/fake/cache-symlink"
		f.lstat.overrides["/fake/cache-symlink"] = lstatResult{
			info: fakeFileInfo{name: "cache", mode: os.ModeSymlink | 0o777, uid: uint32(os.Geteuid())},
		}
		report := f.d.Run(context.Background())
		if report.Healthy {
			t.Fatalf("healthy = true, want false")
		}
		c := findCheck(t, report, "cache.permissions")
		if c.Status != StatusError || !strings.Contains(c.Message, "symlink") {
			t.Fatalf("cache check = %+v, want symlink error", c)
		}
	})

	t.Run("pacman lock observations are read-only", func(t *testing.T) {
		f := newFixture(t)
		if err := os.WriteFile(f.lockPath, []byte("held"), 0o644); err != nil {
			t.Fatalf("write lock: %v", err)
		}
		before := snapshotTree(t, f.dir)
		report := f.d.Run(context.Background())
		after := snapshotTree(t, f.dir)
		c := findCheck(t, report, "pacman.lock")
		if c.Status != StatusWarn || c.Details["present"] != true || c.Details["type"] != "file" {
			t.Fatalf("lock check = %+v, want warn/present file", c)
		}
		if !strings.Contains(c.Message, "present") {
			t.Errorf("message = %q, want present advisory", c.Message)
		}
		if !report.Healthy {
			t.Fatalf("healthy = false for lock presence warning, want true")
		}
		if !reflect.DeepEqual(before, after) {
			t.Fatalf("lock check modified tree:\nbefore=%v\nafter=%v", before, after)
		}
		data, err := os.ReadFile(f.lockPath)
		if err != nil || string(data) != "held" {
			t.Fatalf("lock content changed: data=%q err=%v", string(data), err)
		}
	})

	t.Run("pacman lock symlink is error", func(t *testing.T) {
		f := newFixture(t)
		lock := filepath.Join(f.dir, "db.lck")
		if err := os.WriteFile(filepath.Join(f.dir, "target"), []byte("x"), 0o644); err != nil {
			t.Fatalf("write target: %v", err)
		}
		if err := os.Symlink(filepath.Join(f.dir, "target"), lock); err != nil {
			t.Fatalf("symlink lock: %v", err)
		}
		report := f.d.Run(context.Background())
		if report.Healthy {
			t.Fatalf("healthy = true for symlink lock, want false")
		}
		c := findCheck(t, report, "pacman.lock")
		if c.Status != StatusError || c.Details["type"] != "symlink" {
			t.Fatalf("lock check = %+v, want error symlink", c)
		}
	})

	t.Run("pacman lock inspect error is warning", func(t *testing.T) {
		f := newFixture(t)
		f.cfg.Paths.LockFile = "/fake/db.lck"
		f.lstat.overrides["/fake/db.lck"] = lstatResult{err: fmt.Errorf("permission denied\nsecret=locksecret")}
		report := f.d.Run(context.Background())
		if !report.Healthy {
			t.Fatalf("healthy = false for lock inspect warning, want true")
		}
		c := findCheck(t, report, "pacman.lock")
		if c.Status != StatusWarn || c.Details["present"] != true {
			t.Fatalf("lock check = %+v, want warn/present=true", c)
		}
		assertNoSecret(t, report, "locksecret")
	})
}

func TestHelperCapabilityTable(t *testing.T) {
	const helper = DefaultHelperPath
	cases := []struct {
		name       string
		result     lstatResult
		wantStatus Status
		wantMsg    string
	}{
		{
			name:       "safe root 0755",
			result:     lstatResult{info: fakeFileInfo{name: "pscku-helper", mode: 0o755, uid: 0}},
			wantStatus: StatusOK,
			wantMsg:    "is safe",
		},
		{
			name:       "missing",
			result:     lstatResult{err: os.ErrNotExist},
			wantStatus: StatusWarn,
			wantMsg:    "not installed",
		},
		{
			name:       "inspect error",
			result:     lstatResult{err: errors.New("stat failed password=helpersecret")},
			wantStatus: StatusError,
			wantMsg:    "could not be inspected",
		},
		{
			name:       "symlink",
			result:     lstatResult{info: fakeFileInfo{name: "pscku-helper", mode: os.ModeSymlink | 0o777, uid: 0}},
			wantStatus: StatusError,
			wantMsg:    "symlink",
		},
		{
			name:       "directory",
			result:     lstatResult{info: fakeFileInfo{name: "pscku-helper", mode: os.ModeDir | 0o755, uid: 0}},
			wantStatus: StatusError,
			wantMsg:    "regular file",
		},
		{
			name:       "non-root owner",
			result:     lstatResult{info: fakeFileInfo{name: "pscku-helper", mode: 0o755, uid: 1000}},
			wantStatus: StatusError,
			wantMsg:    "owned by root",
		},
		{
			name:       "owner unknown",
			result:     lstatResult{info: fakeFileInfo{name: "pscku-helper", mode: 0o755, uid: 0, noSys: true}},
			wantStatus: StatusError,
			wantMsg:    "ownership could not be verified",
		},
		{
			name:       "setuid",
			result:     lstatResult{info: fakeFileInfo{name: "pscku-helper", mode: os.ModeSetuid | 0o755, uid: 0}},
			wantStatus: StatusError,
			wantMsg:    "setuid",
		},
		{
			name:       "setgid",
			result:     lstatResult{info: fakeFileInfo{name: "pscku-helper", mode: os.ModeSetgid | 0o755, uid: 0}},
			wantStatus: StatusError,
			wantMsg:    "setuid",
		},
		{
			name:       "group writable",
			result:     lstatResult{info: fakeFileInfo{name: "pscku-helper", mode: 0o775, uid: 0}},
			wantStatus: StatusError,
			wantMsg:    "group/world writable",
		},
		{
			name:       "world writable",
			result:     lstatResult{info: fakeFileInfo{name: "pscku-helper", mode: 0o757, uid: 0}},
			wantStatus: StatusError,
			wantMsg:    "group/world writable",
		},
		{
			name:       "not executable",
			result:     lstatResult{info: fakeFileInfo{name: "pscku-helper", mode: 0o644, uid: 0}},
			wantStatus: StatusError,
			wantMsg:    "not executable",
		},
		{
			name:       "nonstandard safe mode",
			result:     lstatResult{info: fakeFileInfo{name: "pscku-helper", mode: 0o750, uid: 0}},
			wantStatus: StatusWarn,
			wantMsg:    "0755",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.lstat.overrides[helper] = tc.result
			report := f.d.Run(context.Background())
			c := findCheck(t, report, "helper.capability")
			if c.Status != tc.wantStatus {
				t.Fatalf("status = %q, want %q (message=%q details=%v)", c.Status, tc.wantStatus, c.Message, c.Details)
			}
			if !strings.Contains(c.Message, tc.wantMsg) {
				t.Errorf("message = %q, want substring %q", c.Message, tc.wantMsg)
			}
			wantHealthy := tc.wantStatus != StatusError
			if report.Healthy != wantHealthy {
				t.Errorf("healthy = %v, want %v", report.Healthy, wantHealthy)
			}
			if tc.wantStatus == StatusError {
				assertNoSecret(t, report, "helpersecret")
			}
			if tc.wantStatus == StatusOK {
				if c.Details["mode"] != "0755" || c.Details["owner_ok"] != true {
					t.Errorf("helper details = %v, want mode=0755 owner_ok=true", c.Details)
				}
			}
		})
	}
}

func TestElevationCapability(t *testing.T) {
	t.Run("detected tools sorted and never executed", func(t *testing.T) {
		f := newFixture(t)
		delete(f.look.errs, "doas")
		f.look.paths["doas"] = "/usr/bin/doas"
		report := f.d.Run(context.Background())
		if !report.Healthy {
			t.Fatalf("healthy = false, want true")
		}
		c := findCheck(t, report, "elevation.capability")
		if c.Status != StatusOK {
			t.Fatalf("status = %q, want ok", c.Status)
		}
		tools := c.Details["tools"].([]string)
		if !reflect.DeepEqual(tools, []string{"doas", "sudo"}) {
			t.Errorf("tools = %v, want [doas sudo]", tools)
		}
		if c.Details["policy_verified"] != false {
			t.Errorf("policy_verified = %v, want false", c.Details["policy_verified"])
		}
		for _, call := range f.runner.calls {
			if call.name == "/usr/bin/sudo" || call.name == "/usr/bin/doas" || call.name == "sudo" || call.name == "doas" {
				t.Fatalf("doctor executed elevation tool: %+v", f.runner.calls)
			}
		}
	})

	t.Run("none found is warning", func(t *testing.T) {
		f := newFixture(t)
		for _, tool := range []string{"doas", "pkexec", "sudo"} {
			f.look.errs[tool] = os.ErrNotExist
		}
		report := f.d.Run(context.Background())
		if !report.Healthy {
			t.Fatalf("healthy = false, want true for warning")
		}
		c := findCheck(t, report, "elevation.capability")
		if c.Status != StatusWarn {
			t.Fatalf("status = %q, want warn", c.Status)
		}
		tools := c.Details["tools"].([]string)
		if len(tools) != 0 {
			t.Errorf("tools = %v, want empty", tools)
		}
	})
}

func TestOfflineCapabilitySummary(t *testing.T) {
	t.Run("offline effective", func(t *testing.T) {
		f := newFixture(t)
		f.cfg.Offline = true
		report := f.d.Run(context.Background())
		if !report.Healthy {
			t.Fatalf("healthy = false, want true")
		}
		c := findCheck(t, report, "offline.capability")
		if c.Status != StatusOK {
			t.Fatalf("status = %q, want ok", c.Status)
		}
		if c.Details["offline"] != true || c.Details["network_capability"] != "offline" {
			t.Errorf("details = %v, want offline true/capability offline", c.Details)
		}
		if c.Details["network_probe"] != "not_performed" || c.Details["doctor_network_access"] != false {
			t.Errorf("details = %v, want no network probe/access", c.Details)
		}
	})

	t.Run("online configuration", func(t *testing.T) {
		f := newFixture(t)
		report := f.d.Run(context.Background())
		c := findCheck(t, report, "offline.capability")
		if c.Status != StatusOK {
			t.Fatalf("status = %q, want ok", c.Status)
		}
		if c.Details["offline"] != false || c.Details["network_capability"] != "online" {
			t.Errorf("details = %v, want offline false/capability online", c.Details)
		}
		if strings.Contains(c.Message, "performs no network access") == false {
			t.Errorf("message = %q, want explicit no network access", c.Message)
		}
	})

	t.Run("config failure leaves capability undetermined", func(t *testing.T) {
		f := newFixture(t)
		f.cfgErr = errors.New("bad config")
		report := f.d.Run(context.Background())
		c := findCheck(t, report, "offline.capability")
		if c.Status != StatusWarn || c.Details["determined"] != false {
			t.Fatalf("check = %+v, want warn/determined=false", c)
		}
		if c.Details["network_probe"] != "not_performed" || c.Details["doctor_network_access"] != false {
			t.Errorf("details = %v, want no network probe/access", c.Details)
		}
	})
}

func TestFailureRunStillZeroSideEffects(t *testing.T) {
	f := newFixture(t)
	if err := os.WriteFile(f.lockPath, []byte("held"), 0o644); err != nil {
		t.Fatalf("write lock: %v", err)
	}
	f.state.UnresolvedOperations = 1
	f.state.UnresolvedIDs = []string{"op-1"}
	f.lstat.overrides[DefaultHelperPath] = lstatResult{
		info: fakeFileInfo{name: "pscku-helper", mode: 0o775, uid: 0},
	}
	f.registryErr = errors.New("bad registry")
	f.runner.fn = func(ctx context.Context, name string, args ...string) (Result, error) {
		if name == "/usr/bin/pacman" {
			return Result{ExitCode: 1}, errors.New("pacman failed")
		}
		return healthyRunnerFunc()(ctx, name, args...)
	}

	before := snapshotTree(t, f.dir)
	report := f.d.Run(context.Background())
	after := snapshotTree(t, f.dir)
	if report.Healthy || !report.HasErrors() {
		t.Fatalf("report should contain errors: healthy=%v", report.Healthy)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("failing doctor modified tree:\nbefore=%v\nafter=%v", before, after)
	}
	for _, call := range f.runner.calls {
		if len(call.args) != 1 || call.args[0] != "--version" {
			t.Fatalf("non-read-only runner invocation: %+v", f.runner.calls)
		}
	}
	for _, name := range f.look.calls {
		switch name {
		case "pacman", "pacman-conf", "doas", "pkexec", "sudo":
		default:
			t.Fatalf("unexpected LookPath tool %q", name)
		}
	}
	entries, err := os.ReadDir(f.stateRoot)
	if err != nil {
		t.Fatalf("read state root: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("state root was modified: %v", entries)
	}
	entries, err = os.ReadDir(f.cacheRoot)
	if err != nil {
		t.Fatalf("read cache root: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("cache root was modified: %v", entries)
	}
}

func TestReportContractAndJSON(t *testing.T) {
	warn := Report{Checks: []Check{
		{ID: "a", Status: StatusOK, Message: "ok"},
		{ID: "b", Status: StatusWarn, Message: "warn"},
	}}
	if warn.OverallStatus() != StatusWarn {
		t.Fatalf("OverallStatus = %q, want warn", warn.OverallStatus())
	}
	if warn.HasErrors() {
		t.Fatalf("HasErrors = true, want false")
	}
	errReport := Report{Healthy: false, Checks: []Check{
		{ID: "a", Status: StatusWarn, Message: "warn"},
		{ID: "b", Status: StatusError, Message: "error"},
	}}
	if errReport.OverallStatus() != StatusError {
		t.Fatalf("OverallStatus = %q, want error", errReport.OverallStatus())
	}
	if !errReport.HasErrors() {
		t.Fatalf("HasErrors = false, want true")
	}

	data, err := json.Marshal(Check{ID: "config.load", Status: StatusOK, Message: "configuration is valid"})
	if err != nil {
		t.Fatalf("marshal check: %v", err)
	}
	if got, want := string(data), `{"id":"config.load","status":"ok","message":"configuration is valid"}`; got != want {
		t.Fatalf("check JSON = %s, want %s", got, want)
	}
	data, err = json.Marshal(Check{
		ID:      "x",
		Status:  StatusWarn,
		Message: "m",
		Details: map[string]any{"k": "v"},
	})
	if err != nil {
		t.Fatalf("marshal check with details: %v", err)
	}
	if !strings.Contains(string(data), `"details":{"k":"v"}`) {
		t.Fatalf("check JSON missing details: %s", data)
	}
	data, err = json.Marshal(Report{Healthy: true, Checks: []Check{{ID: "a", Status: StatusOK, Message: "m"}}})
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	if !strings.Contains(string(data), `{"healthy":true,"checks":[`) {
		t.Fatalf("report JSON = %s", data)
	}
}

func TestBoundedSafeTextAndParsing(t *testing.T) {
	t.Run("sanitize secrets controls and env assignments", func(t *testing.T) {
		err := errors.New("line1\nline2\t\x1b[31mred\x1b[0m password=supersecret token: abc123 Authorization: Bearer xyz https://user:pass@example.com/path HOME=/home/alice PSCKU_OFFLINE=true")
		got := sanitizeReason(err)
		if !utf8.ValidString(got) {
			t.Fatalf("sanitizeReason invalid UTF-8")
		}
		for _, forbidden := range []string{"supersecret", "abc123", "xyz", "user:pass", "/home/alice", "true", "\n", "\t", "\x1b"} {
			if strings.Contains(got, forbidden) {
				t.Errorf("sanitizeReason leaked %q: %q", forbidden, got)
			}
		}
		for _, wanted := range []string{"line1 line2 red", "[redacted]", "https://[redacted]@example.com/path", "HOME=[redacted]", "PSCKU_OFFLINE=[redacted]"} {
			if !strings.Contains(got, wanted) {
				t.Errorf("sanitizeReason = %q, want substring %q", got, wanted)
			}
		}
	})

	t.Run("sanitize reason bounds long and multibyte text", func(t *testing.T) {
		for _, input := range []string{
			strings.Repeat("x", 10000),
			strings.Repeat("é", 10000),
			strings.Repeat("A", 8000) + "\n" + strings.Repeat("B", 8000),
		} {
			got := sanitizeReason(errors.New(input))
			if len(got) > maxReasonBytes {
				t.Errorf("len = %d, want <= %d", len(got), maxReasonBytes)
			}
			if !utf8.ValidString(got) {
				t.Errorf("not valid UTF-8: %q", got[:min(32, len(got))])
			}
		}
		if got := sanitizeReason(nil); got != "" {
			t.Errorf("sanitizeReason(nil) = %q, want empty", got)
		}
	})

	t.Run("sanitize token and version parsing", func(t *testing.T) {
		if got := sanitizeToken("a b/c\x00d-1.2", 64); got != "abcd-1.2" {
			t.Errorf("sanitizeToken = %q", got)
		}
		version, ok := parseToolVersion("pacman", "Pacman v7.1.0 - libalpm v16.0.1\n")
		if !ok || version != "7.1.0" {
			t.Errorf("parse pacman = %q, %v; want 7.1.0,true", version, ok)
		}
		if alpm := parseLibalpmVersion("Pacman v7.1.0 - libalpm v16.0.1\n"); alpm != "16.0.1" {
			t.Errorf("parse libalpm = %q, want 16.0.1", alpm)
		}
		version, ok = parseToolVersion("pacman-conf", "v1.0.0\n")
		if !ok || version != "1.0.0" {
			t.Errorf("parse pacman-conf = %q, %v; want 1.0.0,true", version, ok)
		}
		if _, ok := parseToolVersion("pacman", "not a version\n"); ok {
			t.Errorf("parse garbage succeeded, want false")
		}
		if _, ok := parseToolVersion("pacman", "\n\t"); ok {
			t.Errorf("parse empty succeeded, want false")
		}
	})

	t.Run("exec runner input validation", func(t *testing.T) {
		if _, err := (ExecRunner{}).Run(nil, "/bin/true"); err == nil {
			t.Errorf("ExecRunner nil context succeeded, want error")
		}
		if _, err := (ExecRunner{}).Run(context.Background(), ""); err == nil {
			t.Errorf("ExecRunner empty command succeeded, want error")
		}
	})
}
