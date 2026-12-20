package paths

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func resolveMap(t *testing.T, env map[string]string) Paths {
	t.Helper()
	p, err := Resolve(MapLookup(env))
	if err != nil {
		t.Fatalf("Resolve(%v) error = %v", env, err)
	}
	return p
}

func TestResolveDefaultsFromHome(t *testing.T) {
	home := "/home/tester"
	p := resolveMap(t, map[string]string{"HOME": home})

	want := map[string]string{
		"SystemConfig":        "/etc/pscku/config.json",
		"HelperAuditDir":      "/var/log/pscku",
		"HelperAuditFile":     "/var/log/pscku/helper-audit.jsonl",
		"ConfigBase":          "/home/tester/.config",
		"ConfigDir":           "/home/tester/.config/pscku",
		"UserConfig":          "/home/tester/.config/pscku/config.json",
		"SourcesRegistry":     "/home/tester/.config/pscku/sources.json",
		"StateBase":           "/home/tester/.local/state",
		"StateRoot":           "/home/tester/.local/state/pscku",
		"StateV1Dir":          "/home/tester/.local/state/pscku/v1",
		"StateSourcesDir":     "/home/tester/.local/state/pscku/v1/sources",
		"StateOpsDir":         "/home/tester/.local/state/pscku/v1/ops",
		"StateConsentsDir":    "/home/tester/.local/state/pscku/v1/consents",
		"StateApprovalsDir":   "/home/tester/.local/state/pscku/v1/approvals",
		"StateKeyringsDir":    "/home/tester/.local/state/pscku/v1/keyrings",
		"StatePinsDir":        "/home/tester/.local/state/pscku/v1/pins",
		"StateLocksDir":       "/home/tester/.local/state/pscku/v1/locks",
		"StateAuditDir":       "/home/tester/.local/state/pscku/v1/audit",
		"LogsDir":             "/home/tester/.local/state/pscku/logs",
		"LogFile":             "/home/tester/.local/state/pscku/logs/pscku.log",
		"AuditLog":            "/home/tester/.local/state/pscku/logs/pscku-audit.log",
		"CacheBase":           "/home/tester/.cache",
		"CacheRoot":           "/home/tester/.cache/pscku",
		"CacheDir":            "/home/tester/.cache/pscku/v1",
		"CacheLocksDir":       "/home/tester/.cache/pscku/v1/locks",
		"CacheTmpDir":         "/home/tester/.cache/pscku/v1/tmp",
		"CacheBudgetDir":      "/home/tester/.cache/pscku/v1/budget/reservations",
		"CacheBlobsDir":       "/home/tester/.cache/pscku/v1/blobs",
		"CacheEntriesDir":     "/home/tester/.cache/pscku/v1/entries",
		"CacheGitDir":         "/home/tester/.cache/pscku/v1/git",
		"CacheQuarantineDir":  "/home/tester/.cache/pscku/v1/quarantine",
		"WorkspaceRoot":       "/home/tester/.cache/pscku/v1/workspaces",
		"BuildWorkspaceRoot":  "/home/tester/.cache/pscku/v1/workspaces/build",
		"ReviewWorkspaceRoot": "/home/tester/.cache/pscku/v1/workspaces/review",
	}
	got := map[string]string{
		"SystemConfig":        p.SystemConfig,
		"HelperAuditDir":      p.HelperAuditDir,
		"HelperAuditFile":     p.HelperAuditFile,
		"ConfigBase":          p.ConfigBase,
		"ConfigDir":           p.ConfigDir,
		"UserConfig":          p.UserConfig,
		"SourcesRegistry":     p.SourcesRegistry,
		"StateBase":           p.StateBase,
		"StateRoot":           p.StateRoot,
		"StateV1Dir":          p.StateV1Dir,
		"StateSourcesDir":     p.StateSourcesDir,
		"StateOpsDir":         p.StateOpsDir,
		"StateConsentsDir":    p.StateConsentsDir,
		"StateApprovalsDir":   p.StateApprovalsDir,
		"StateKeyringsDir":    p.StateKeyringsDir,
		"StatePinsDir":        p.StatePinsDir,
		"StateLocksDir":       p.StateLocksDir,
		"StateAuditDir":       p.StateAuditDir,
		"LogsDir":             p.LogsDir,
		"LogFile":             p.LogFile,
		"AuditLog":            p.AuditLog,
		"CacheBase":           p.CacheBase,
		"CacheRoot":           p.CacheRoot,
		"CacheDir":            p.CacheDir,
		"CacheLocksDir":       p.CacheLocksDir,
		"CacheTmpDir":         p.CacheTmpDir,
		"CacheBudgetDir":      p.CacheBudgetDir,
		"CacheBlobsDir":       p.CacheBlobsDir,
		"CacheEntriesDir":     p.CacheEntriesDir,
		"CacheGitDir":         p.CacheGitDir,
		"CacheQuarantineDir":  p.CacheQuarantineDir,
		"WorkspaceRoot":       p.WorkspaceRoot,
		"BuildWorkspaceRoot":  p.BuildWorkspaceRoot,
		"ReviewWorkspaceRoot": p.ReviewWorkspaceRoot,
	}
	for field, wantPath := range want {
		if got[field] != wantPath {
			t.Errorf("%s = %q, want %q", field, got[field], wantPath)
		}
	}
	if !p.ConfigAvailable || !p.StateAvailable || !p.CacheAvailable {
		t.Fatalf("availability = config:%v state:%v cache:%v, want all true",
			p.ConfigAvailable, p.StateAvailable, p.CacheAvailable)
	}
	if err := p.RequireUserConfig(); err != nil {
		t.Errorf("RequireUserConfig() = %v", err)
	}
	if err := p.RequireState(); err != nil {
		t.Errorf("RequireState() = %v", err)
	}
	if err := p.RequireCache(); err != nil {
		t.Errorf("RequireCache() = %v", err)
	}
}

func TestResolveXDGOverrides(t *testing.T) {
	p := resolveMap(t, map[string]string{
		"HOME":            "/home/tester",
		"XDG_CONFIG_HOME": "/cfg",
		"XDG_STATE_HOME":  "/st",
		"XDG_CACHE_HOME":  "/ca",
	})
	checks := []struct{ name, got, want string }{
		{"UserConfig", p.UserConfig, "/cfg/pscku/config.json"},
		{"SourcesRegistry", p.SourcesRegistry, "/cfg/pscku/sources.json"},
		{"StateRoot", p.StateRoot, "/st/pscku"},
		{"StateV1Dir", p.StateV1Dir, "/st/pscku/v1"},
		{"StateKeyringsDir", p.StateKeyringsDir, "/st/pscku/v1/keyrings"},
		{"StateConsentsDir", p.StateConsentsDir, "/st/pscku/v1/consents"},
		{"StateApprovalsDir", p.StateApprovalsDir, "/st/pscku/v1/approvals"},
		{"StateOpsDir", p.StateOpsDir, "/st/pscku/v1/ops"},
		{"LogsDir", p.LogsDir, "/st/pscku/logs"},
		{"LogFile", p.LogFile, "/st/pscku/logs/pscku.log"},
		{"AuditLog", p.AuditLog, "/st/pscku/logs/pscku-audit.log"},
		{"CacheDir", p.CacheDir, "/ca/pscku/v1"},
		{"WorkspaceRoot", p.WorkspaceRoot, "/ca/pscku/v1/workspaces"},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.name, c.got, c.want)
		}
	}
}

func TestResolveXDGWorksWithoutHome(t *testing.T) {
	p := resolveMap(t, map[string]string{
		"XDG_CONFIG_HOME": "/cfg",
		"XDG_STATE_HOME":  "/st",
		"XDG_CACHE_HOME":  "/ca",
	})
	if p.UserConfig != "/cfg/pscku/config.json" {
		t.Errorf("UserConfig = %q", p.UserConfig)
	}
	if p.StateRoot != "/st/pscku" {
		t.Errorf("StateRoot = %q", p.StateRoot)
	}
	if p.CacheDir != "/ca/pscku/v1" {
		t.Errorf("CacheDir = %q", p.CacheDir)
	}
	if !p.ConfigAvailable || !p.StateAvailable || !p.CacheAvailable {
		t.Fatal("XDG-only resolution should be fully available")
	}
}

func TestResolveRelativeAndInvalidXDGFallsBack(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		{"relative", "relative/path"},
		{"dot-relative", "./cfg"},
		{"empty", ""},
		{"tilde-literal", "~/.config"},
		{"control", "/cfg/\nbad"},
		{"nul", "/cfg/\x00bad"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := resolveMap(t, map[string]string{
				"HOME":            "/home/tester",
				"XDG_CONFIG_HOME": tc.value,
				"XDG_STATE_HOME":  tc.value,
				"XDG_CACHE_HOME":  tc.value,
			})
			if p.ConfigBase != "/home/tester/.config" {
				t.Errorf("ConfigBase = %q, want HOME default", p.ConfigBase)
			}
			if p.StateBase != "/home/tester/.local/state" {
				t.Errorf("StateBase = %q, want HOME default", p.StateBase)
			}
			if p.CacheBase != "/home/tester/.cache" {
				t.Errorf("CacheBase = %q, want HOME default", p.CacheBase)
			}
		})
	}
}

func TestResolveUnavailableBases(t *testing.T) {
	p := resolveMap(t, map[string]string{})
	if p.ConfigAvailable || p.StateAvailable || p.CacheAvailable {
		t.Fatalf("availability = %v/%v/%v, want all false", p.ConfigAvailable, p.StateAvailable, p.CacheAvailable)
	}
	if p.UserConfig != "" || p.SourcesRegistry != "" || p.StateRoot != "" || p.CacheDir != "" || p.LogsDir != "" || p.WorkspaceRoot != "" {
		t.Fatalf("unavailable paths should be empty: %+v", p)
	}
	if p.SystemConfig != SystemConfigPath {
		t.Errorf("SystemConfig = %q, want fixed path", p.SystemConfig)
	}
	if !errors.Is(p.RequireUserConfig(), ErrConfigUnavailable) {
		t.Error("RequireUserConfig should report ErrConfigUnavailable")
	}
	if !errors.Is(p.RequireState(), ErrStateUnavailable) {
		t.Error("RequireState should report ErrStateUnavailable")
	}
	if !errors.Is(p.RequireCache(), ErrCacheUnavailable) {
		t.Error("RequireCache should report ErrCacheUnavailable")
	}
}

func TestResolvePartialBasesAndRelativeHome(t *testing.T) {
	p := resolveMap(t, map[string]string{
		"HOME":            "relative-home",
		"XDG_CONFIG_HOME": "/cfg",
	})
	if !p.ConfigAvailable || p.UserConfig != "/cfg/pscku/config.json" {
		t.Errorf("ConfigAvailable=%v UserConfig=%q", p.ConfigAvailable, p.UserConfig)
	}
	if p.StateAvailable || p.CacheAvailable {
		t.Error("state/cache should be unavailable with relative HOME and no XDG overrides")
	}
	if p.StateRoot != "" || p.CacheDir != "" || p.LogsDir != "" {
		t.Error("unavailable state/cache fields should be empty")
	}
	if p.SystemConfig != "/etc/pscku/config.json" {
		t.Errorf("SystemConfig = %q", p.SystemConfig)
	}
}

func TestResolveIsDeterministicAndIgnoresUnknownEnv(t *testing.T) {
	env := map[string]string{
		"HOME":            "/home/tester",
		"XDG_CONFIG_HOME": "/home/tester/custom/../.config",
		"PSCKU_CONFIG":    "/should/not/be/used",
		"PSCKU_PROFILE":   "work",
		"PSCKU_OFFLINE":   "1",
	}
	first := resolveMap(t, env)
	for i := 0; i < 5; i++ {
		next := resolveMap(t, env)
		if next != first {
			t.Fatalf("Resolve not deterministic:\nfirst=%+v\nnext=%+v", first, next)
		}
	}
	if first.UserConfig != "/home/tester/.config/pscku/config.json" {
		t.Errorf("UserConfig = %q, want cleaned XDG config path", first.UserConfig)
	}
}

func TestResolveNeverUsesCwdForConfigDiscovery(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	trap := t.TempDir()
	if err := os.MkdirAll(filepath.Join(trap, "pscku"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(trap, "pscku", "config.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(trap); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chdir(cwd); err != nil {
			t.Fatalf("restore cwd: %v", err)
		}
	}()

	p := resolveMap(t, map[string]string{"HOME": "/home/tester"})
	if strings.HasPrefix(p.UserConfig, trap) {
		t.Fatalf("UserConfig = %q unexpectedly derived from cwd %q", p.UserConfig, trap)
	}
	if p.UserConfig != "/home/tester/.config/pscku/config.json" {
		t.Errorf("UserConfig = %q", p.UserConfig)
	}
	sel, err := SelectConfig(p, ConfigSelectionInput{})
	if err != nil {
		t.Fatalf("SelectConfig error = %v", err)
	}
	if strings.HasPrefix(sel.UserConfig, trap) {
		t.Fatalf("SelectConfig UserConfig = %q unexpectedly derived from cwd", sel.UserConfig)
	}
}

func TestValidateConfigPathAndResolveExplicit(t *testing.T) {
	invalid := []string{
		"",
		"-",
		"a\x00b",
		"a\nb",
		"https://example.invalid/config.json",
		"file:///tmp/config.json",
		strings.Repeat("a", MaxPathBytes+1),
	}
	for _, in := range invalid {
		if err := ValidateConfigPath(in); !errors.Is(err, ErrPathInvalid) {
			t.Errorf("ValidateConfigPath(%q) = %v, want ErrPathInvalid", in, err)
		}
	}
	for _, valid := range []string{"config.json", "./config.json", "/etc/pscku/config.json", "conf.d/x.json"} {
		if err := ValidateConfigPath(valid); err != nil {
			t.Errorf("ValidateConfigPath(%q) = %v, want nil", valid, err)
		}
	}

	got, err := ResolveExplicitConfig("conf/config.json", "/start/dir")
	if err != nil {
		t.Fatalf("ResolveExplicitConfig relative error = %v", err)
	}
	if got != "/start/dir/conf/config.json" {
		t.Errorf("relative explicit = %q", got)
	}
	got, err = ResolveExplicitConfig("/abs/../etc/pscku/config.json", "/ignored")
	if err != nil {
		t.Fatalf("ResolveExplicitConfig absolute error = %v", err)
	}
	if got != "/etc/pscku/config.json" {
		t.Errorf("absolute explicit = %q", got)
	}
	if _, err := ResolveExplicitConfig("relative.json", ""); !errors.Is(err, ErrPathInvalid) {
		t.Errorf("relative without startup dir = %v, want ErrPathInvalid", err)
	}
	if _, err := ResolveExplicitConfig("relative.json", "relative-cwd"); !errors.Is(err, ErrPathInvalid) {
		t.Errorf("relative with relative startup dir = %v, want ErrPathInvalid", err)
	}
}

func TestSelectConfigPrecedence(t *testing.T) {
	p := resolveMap(t, map[string]string{"HOME": "/home/tester"})

	sel, err := SelectConfig(p, ConfigSelectionInput{})
	if err != nil {
		t.Fatal(err)
	}
	if !sel.LoadSystem || !sel.LoadUser || sel.SystemConfig != SystemConfigPath || sel.UserConfig != p.UserConfig {
		t.Errorf("auto discovery selection = %+v", sel)
	}

	sel, err = SelectConfig(p, ConfigSelectionInput{CLIConfig: "cli.json", EnvConfig: "env.json", StartupDir: "/start"})
	if err != nil {
		t.Fatal(err)
	}
	if sel.Explicit != "/start/cli.json" || sel.LoadSystem || sel.LoadUser {
		t.Errorf("CLI precedence selection = %+v", sel)
	}

	sel, err = SelectConfig(p, ConfigSelectionInput{EnvConfig: "/env.json"})
	if err != nil {
		t.Fatal(err)
	}
	if sel.Explicit != "/env.json" || sel.LoadSystem || sel.LoadUser {
		t.Errorf("env selection = %+v", sel)
	}

	sel, err = SelectConfig(p, ConfigSelectionInput{NoConfig: true, EnvConfig: "/env.json", StartupDir: "/start"})
	if err != nil {
		t.Fatal(err)
	}
	if !sel.NoConfig || sel.Explicit != "" || sel.LoadSystem || sel.LoadUser {
		t.Errorf("no-config selection = %+v", sel)
	}

	if _, err := SelectConfig(p, ConfigSelectionInput{NoConfig: true, CLIConfig: "/x.json"}); !errors.Is(err, ErrConfigConflict) {
		t.Errorf("no-config+config error = %v, want ErrConfigConflict", err)
	}

	noHome := resolveMap(t, map[string]string{})
	sel, err = SelectConfig(noHome, ConfigSelectionInput{})
	if err != nil {
		t.Fatal(err)
	}
	if !sel.LoadSystem || sel.LoadUser || sel.UserConfig != "" {
		t.Errorf("no-home discovery selection = %+v", sel)
	}
}

func TestRootAndPathPolicyDecisions(t *testing.T) {
	for _, bad := range []string{"relative", "-", "a\x00b", "/bad\npath", strings.Repeat("a", MaxPathBytes+1)} {
		if _, err := DecideRoot(bad); !errors.Is(err, ErrInvalidRoot) {
			t.Errorf("DecideRoot(%q) error = %v, want ErrInvalidRoot", bad, err)
		}
	}
	host, err := DecideRoot("")
	if err != nil {
		t.Fatal(err)
	}
	if host.Kind != RootKindHost || host.Path != "/" || host.OverrideSet || !host.AllowsHostMutation {
		t.Errorf("host root decision = %+v", host)
	}
	alt, err := DecideRoot("/mnt/alt/../altroot")
	if err != nil {
		t.Fatal(err)
	}
	if alt.Kind != RootKindAlternate || alt.Path != "/mnt/altroot" || !alt.OverrideSet || alt.AllowsHostMutation {
		t.Errorf("alternate root decision = %+v", alt)
	}
	altSlash, err := DecideRoot("/")
	if err != nil {
		t.Fatal(err)
	}
	if altSlash.Kind != RootKindAlternate || altSlash.AllowsHostMutation || !altSlash.OverrideSet {
		t.Errorf("--root / must remain alternate read-only decision: %+v", altSlash)
	}

	// Precedence: --root mutation refusal wins over offline refusal.
	pol, err := DecidePathPolicy(PathPolicyInput{RootOverride: "/mnt/altroot", Offline: true, Mutating: true})
	if err != nil {
		t.Fatal(err)
	}
	if pol.RefusalCode != "policy.root_override_denied" || pol.AllowHostMutation || pol.AllowCacheWrite || pol.AllowStateWrite {
		t.Errorf("alternate+offline mutation policy = %+v", pol)
	}
	pol, err = DecidePathPolicy(PathPolicyInput{Offline: true, Mutating: true})
	if err != nil {
		t.Fatal(err)
	}
	if pol.RefusalCode != "offline.refused" || pol.AllowHostMutation || pol.AllowCacheWrite || pol.AllowStateWrite {
		t.Errorf("offline mutation policy = %+v", pol)
	}
	pol, err = DecidePathPolicy(PathPolicyInput{DryRun: true, Mutating: true})
	if err != nil {
		t.Fatal(err)
	}
	if pol.RefusalCode != "" || pol.AllowHostMutation || pol.AllowCacheWrite || pol.AllowStateWrite {
		t.Errorf("dry-run mutation policy = %+v", pol)
	}
	pol, err = DecidePathPolicy(PathPolicyInput{Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	if pol.RefusalCode != "" || pol.AllowHostMutation || !pol.AllowCacheWrite || !pol.AllowStateWrite {
		t.Errorf("offline read-only policy = %+v", pol)
	}
	pol, err = DecidePathPolicy(PathPolicyInput{Mutating: true})
	if err != nil {
		t.Fatal(err)
	}
	if pol.RefusalCode != "" || !pol.AllowHostMutation || !pol.AllowCacheWrite || !pol.AllowStateWrite {
		t.Errorf("host mutation policy = %+v", pol)
	}
}

func TestParseOfflineValue(t *testing.T) {
	val, err := ParseOfflineValue("", false)
	if err != nil || val {
		t.Errorf("unset offline = %v, %v", val, err)
	}
	for _, tc := range []struct {
		raw  string
		want bool
	}{{"true", true}, {"1", true}, {"false", false}, {"0", false}} {
		got, err := ParseOfflineValue(tc.raw, true)
		if err != nil || got != tc.want {
			t.Errorf("ParseOfflineValue(%q) = %v, %v; want %v, nil", tc.raw, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "TRUE", "False", " true", "true ", "yes", "2"} {
		if _, err := ParseOfflineValue(bad, true); !errors.Is(err, ErrInvalidOffline) {
			t.Errorf("ParseOfflineValue(%q) error = %v, want ErrInvalidOffline", bad, err)
		}
	}
}

func TestWorkspacePathsAt(t *testing.T) {
	w, err := WorkspacePathsAt("/work/../work/item")
	if err != nil {
		t.Fatal(err)
	}
	if w.Root != "/work/item" || w.Home != "/work/item/home" || w.Tmp != "/work/item/tmp" ||
		w.Packages != "/work/item/packages" || w.Sources != "/work/item/sources" ||
		w.SourcePackages != "/work/item/srcpackages" || w.Logs != "/work/item/logs" ||
		w.Build != "/work/item/build" {
		t.Errorf("unexpected workspace paths: %+v", w)
	}
	for _, bad := range []string{"", "relative", "/bad\x00x"} {
		if _, err := WorkspacePathsAt(bad); err == nil {
			t.Errorf("WorkspacePathsAt(%q) succeeded, want error", bad)
		}
	}
}

func TestEnsurePrivateDirCreatesWith0700DespiteUmask(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)

	root := t.TempDir()
	target := filepath.Join(root, "state", "pscku", "v1")
	if err := EnsurePrivateDir(target); err != nil {
		t.Fatalf("EnsurePrivateDir error = %v", err)
	}
	for _, dir := range []string{filepath.Join(root, "state"), filepath.Join(root, "state", "pscku"), target} {
		info, err := os.Lstat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() {
			t.Fatalf("%q is not a directory", dir)
		}
		if perm := info.Mode().Perm(); perm != 0o700 {
			t.Errorf("%q mode = %04o, want 0700", dir, perm)
		}
	}
	if err := CheckPrivateDir(target); err != nil {
		t.Errorf("CheckPrivateDir after create = %v", err)
	}
	// Idempotent when the directory already exists privately.
	if err := EnsurePrivateDir(target); err != nil {
		t.Errorf("second EnsurePrivateDir = %v", err)
	}
	if err := EnsurePrivateDirForUID(target, os.Geteuid()+1); !errors.Is(err, ErrWrongOwner) {
		t.Errorf("EnsurePrivateDirForUID wrong uid = %v, want ErrWrongOwner", err)
	}
	if err := CheckPrivateDirForUID(target, os.Geteuid()+1); !errors.Is(err, ErrWrongOwner) {
		t.Errorf("CheckPrivateDirForUID wrong uid = %v, want ErrWrongOwner", err)
	}
}

func TestEnsurePrivateDirRejectsInvalidAndUnsafePaths(t *testing.T) {
	if err := EnsurePrivateDir("relative/dir"); !errors.Is(err, ErrNotAbsolute) {
		t.Errorf("relative path = %v, want ErrNotAbsolute", err)
	}
	if err := EnsurePrivateDir(""); !errors.Is(err, ErrPathInvalid) {
		t.Errorf("empty path = %v, want ErrPathInvalid", err)
	}
	if err := EnsurePrivateDir("/bad\x00path"); !errors.Is(err, ErrPathInvalid) {
		t.Errorf("NUL path = %v, want ErrPathInvalid", err)
	}

	root := t.TempDir()
	// Existing directory with loose permissions is refused, not chmodded.
	loose := filepath.Join(root, "loose")
	if err := os.Mkdir(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivateDir(loose); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("CheckPrivateDir(0755) = %v, want ErrNotPrivate", err)
	}
	if err := EnsurePrivateDir(loose); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("EnsurePrivateDir(0755) = %v, want ErrNotPrivate", err)
	}
	info, err := os.Lstat(loose)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Errorf("unsafe existing mode was repaired to %04o", info.Mode().Perm())
	}

	// Symlink as final component.
	private := filepath.Join(root, "private")
	if err := EnsurePrivateDir(private); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(private, link); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivateDir(link); !errors.Is(err, ErrSymlink) {
		t.Errorf("CheckPrivateDir(symlink) = %v, want ErrSymlink", err)
	}
	if err := EnsurePrivateDir(link); !errors.Is(err, ErrSymlink) {
		t.Errorf("EnsurePrivateDir(symlink) = %v, want ErrSymlink", err)
	}
	// Symlink as a parent component.
	if err := EnsurePrivateDir(filepath.Join(link, "child")); !errors.Is(err, ErrSymlink) {
		t.Errorf("EnsurePrivateDir(symlink parent) = %v, want ErrSymlink", err)
	}
	// Non-directory component.
	notDir := filepath.Join(root, "file")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(filepath.Join(notDir, "child")); !errors.Is(err, ErrNotDirectory) {
		t.Errorf("EnsurePrivateDir(non-dir parent) = %v, want ErrNotDirectory", err)
	}
	if err := CheckPrivateDir(notDir); !errors.Is(err, ErrNotDirectory) {
		t.Errorf("CheckPrivateDir(file) = %v, want ErrNotDirectory", err)
	}
}

func TestPrivateFileHelpersEnforceModesAndNoSymlinks(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)

	root := t.TempDir()
	dir := filepath.Join(root, "private")
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}

	if err := ValidatePrivateFileMode(0o644); !errors.Is(err, ErrInvalidMode) {
		t.Errorf("ValidatePrivateFileMode(0644) = %v, want ErrInvalidMode", err)
	}
	if err := ValidatePrivateFileMode(0o700); !errors.Is(err, ErrInvalidMode) {
		t.Errorf("ValidatePrivateFileMode(0700) = %v, want ErrInvalidMode", err)
	}
	if err := ValidatePrivateFileMode(0o600); err != nil {
		t.Errorf("ValidatePrivateFileMode(0600) = %v", err)
	}
	if err := ValidatePrivateFileMode(0o400); err != nil {
		t.Errorf("ValidatePrivateFileMode(0400) = %v", err)
	}

	path := filepath.Join(dir, "data.json")
	f, err := CreatePrivateFile(path, 0o600)
	if err != nil {
		t.Fatalf("CreatePrivateFile error = %v", err)
	}
	if _, err := f.Write([]byte("secret-free")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("created file mode = %04o, want 0600", info.Mode().Perm())
	}
	if err := CheckPrivateFile(path); err != nil {
		t.Errorf("CheckPrivateFile = %v", err)
	}
	if err := CheckPrivateFileForUID(path, os.Geteuid()+1); !errors.Is(err, ErrWrongOwner) {
		t.Errorf("CheckPrivateFileForUID wrong uid = %v, want ErrWrongOwner", err)
	}
	if _, err := CreatePrivateFile(path, 0o600); err == nil {
		t.Error("CreatePrivateFile overwrote existing file")
	}
	if _, err := CreatePrivateFile(filepath.Join(dir, "bad"), 0o644); !errors.Is(err, ErrInvalidMode) {
		t.Errorf("CreatePrivateFile(0644) = %v, want ErrInvalidMode", err)
	}

	// Parent must be a private directory.
	loose := filepath.Join(root, "loose")
	if err := os.Mkdir(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := CreatePrivateFile(filepath.Join(loose, "x"), 0o600); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("CreatePrivateFile in loose dir = %v, want ErrNotPrivate", err)
	}

	// Symlink target is rejected and never followed/written.
	target := filepath.Join(dir, "target.json")
	if err := WritePrivateFile(target, []byte("original"), 0o600); err != nil {
		t.Fatalf("WritePrivateFile error = %v", err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivateFile(link); !errors.Is(err, ErrSymlink) {
		t.Errorf("CheckPrivateFile(symlink) = %v, want ErrSymlink", err)
	}
	if _, err := CreatePrivateFile(link, 0o600); err == nil {
		t.Error("CreatePrivateFile succeeded on symlink")
	}
	if _, err := OpenPrivateFile(link, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600); err == nil {
		t.Error("OpenPrivateFile succeeded on symlink")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "original" {
		t.Errorf("symlink target modified: %q", got)
	}

	// Existing file with loose mode is refused and not truncated by OpenPrivateFile.
	looseFile := filepath.Join(dir, "loose.json")
	if err := os.WriteFile(looseFile, []byte("keep"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(looseFile, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivateFile(looseFile); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("CheckPrivateFile(0666) = %v, want ErrNotPrivate", err)
	}
	if _, err := OpenPrivateFile(looseFile, os.O_WRONLY|os.O_TRUNC, 0); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("OpenPrivateFile(loose) = %v, want ErrNotPrivate", err)
	}
	got, err = os.ReadFile(looseFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "keep" {
		t.Errorf("rejected loose file was modified: %q", got)
	}

	// OpenPrivateFile creates a missing private file and can append to it.
	logPath := filepath.Join(dir, "log.jsonl")
	lf, err := OpenPrivateFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("OpenPrivateFile create = %v", err)
	}
	if _, err := lf.Write([]byte("one\n")); err != nil {
		t.Fatal(err)
	}
	if err := lf.Close(); err != nil {
		t.Fatal(err)
	}
	lf, err = OpenPrivateFile(logPath, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatalf("OpenPrivateFile append = %v", err)
	}
	if _, err := lf.Write([]byte("two\n")); err != nil {
		t.Fatal(err)
	}
	if err := lf.Close(); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "one\ntwo\n" {
		t.Errorf("append contents = %q", got)
	}
	info, err = os.Lstat(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("log file mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestDerivedStatePathsValidateIDs(t *testing.T) {
	p := resolveMap(t, map[string]string{"HOME": "/home/tester"})
	key := strings.Repeat("ab", 32)

	got, err := p.SourceStatePath("example_1")
	if err != nil || got != "/home/tester/.local/state/pscku/v1/sources/example_1.json" {
		t.Errorf("SourceStatePath = %q, %v", got, err)
	}
	got, err = p.SourceKeyringDir("example-1")
	if err != nil || got != "/home/tester/.local/state/pscku/v1/keyrings/example-1" {
		t.Errorf("SourceKeyringDir = %q, %v", got, err)
	}
	got, err = p.ApprovalRecordPath(key)
	if err != nil || got != "/home/tester/.local/state/pscku/v1/approvals/"+key+".json" {
		t.Errorf("ApprovalRecordPath = %q, %v", got, err)
	}
	got, err = p.ConsentRecordPath("consent-ref_1")
	if err != nil || got != "/home/tester/.local/state/pscku/v1/consents/consent-ref_1.json" {
		t.Errorf("ConsentRecordPath = %q, %v", got, err)
	}
	got, err = p.OperationDir("op-123.abc")
	if err != nil || got != "/home/tester/.local/state/pscku/v1/ops/op-123.abc" {
		t.Errorf("OperationDir = %q, %v", got, err)
	}

	for _, badID := range []string{"../x", "UPPER", "", "official", "external", "aur", "local", "-lead", "a/b", "a" + string(rune(0))} {
		if ValidSourceID(badID) {
			t.Errorf("ValidSourceID(%q) = true, want false", badID)
		}
		if _, err := p.SourceStatePath(badID); !errors.Is(err, ErrInvalidID) {
			t.Errorf("SourceStatePath(%q) = %v, want ErrInvalidID", badID, err)
		}
		if _, err := p.SourceKeyringDir(badID); !errors.Is(err, ErrInvalidID) {
			t.Errorf("SourceKeyringDir(%q) = %v, want ErrInvalidID", badID, err)
		}
	}
	for _, badKey := range []string{"", "abc", strings.ToUpper(key), key + "0", "../" + key} {
		if _, err := p.ApprovalRecordPath(badKey); !errors.Is(err, ErrInvalidID) {
			t.Errorf("ApprovalRecordPath(%q) = %v, want ErrInvalidID", badKey, err)
		}
	}
	for _, badRef := range []string{"", "../x", ".hidden", "-lead", "a/b", strings.Repeat("a", 129)} {
		if _, err := p.ConsentRecordPath(badRef); !errors.Is(err, ErrInvalidID) {
			t.Errorf("ConsentRecordPath(%q) = %v, want ErrInvalidID", badRef, err)
		}
		if _, err := p.OperationDir(badRef); !errors.Is(err, ErrInvalidID) {
			t.Errorf("OperationDir(%q) = %v, want ErrInvalidID", badRef, err)
		}
	}

	unavailable := resolveMap(t, map[string]string{})
	if _, err := unavailable.SourceStatePath("example"); !errors.Is(err, ErrStateUnavailable) {
		t.Errorf("unavailable SourceStatePath = %v, want ErrStateUnavailable", err)
	}
	if _, err := unavailable.SourceKeyringDir("example"); !errors.Is(err, ErrStateUnavailable) {
		t.Errorf("unavailable SourceKeyringDir = %v, want ErrStateUnavailable", err)
	}
	if _, err := unavailable.ApprovalRecordPath(strings.Repeat("a", 64)); !errors.Is(err, ErrStateUnavailable) {
		t.Errorf("unavailable ApprovalRecordPath = %v, want ErrStateUnavailable", err)
	}
}
