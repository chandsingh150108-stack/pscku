package buildsandbox

import (
	"context"
	"errors"
	"io/fs"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

const (
	testWorkDir = "/srv/pscku-test/work"
	testOutDir  = "/srv/pscku-test/out"
	testPkgbase = "demo-pkg"
	testCommit  = "0123456789abcdef0123456789abcdef01234567"
)

type fakeHost struct {
	lookPath  map[string]string
	lookErr   map[string]error
	lstat     map[string]FileMeta
	lstatErr  map[string]error
	files     map[string][]byte
	fileErr   map[string]error
	dirs      map[string][]string
	dirErr    map[string]error
	lookCalls []string
}

func newValidFakeHost() *fakeHost {
	f := &fakeHost{
		lookPath: map[string]string{BwrapPath: BwrapPath},
		lookErr:  map[string]error{},
		lstat:    map[string]FileMeta{},
		lstatErr: map[string]error{},
		files:    map[string][]byte{},
		fileErr:  map[string]error{},
		dirs:     map[string][]string{},
		dirErr:   map[string]error{},
	}
	f.lstat[RootfsTemplatePath] = FileMeta{IsDir: true, Mode: fs.ModeDir | 0o755}
	f.lstat[RootfsTemplatePath+MakepkgPath] = FileMeta{Mode: 0o755}
	f.lstat[RootfsTemplatePath+MakepkgConfPath] = FileMeta{Mode: 0o644}
	f.lstat[testWorkDir] = FileMeta{IsDir: true, Mode: fs.ModeDir | 0o700}
	f.lstat[testOutDir] = FileMeta{IsDir: true, Mode: fs.ModeDir | 0o700}

	f.files["/proc/sys/user/max_user_namespaces"] = []byte("60483\n")
	f.files["/proc/sys/kernel/unprivileged_userns_clone"] = []byte("1\n")
	f.files["/proc/sys/kernel/seccomp/actions_avail"] = []byte("kill_process kill_thread trap errno user_notif trace log allow\n")
	f.files["/proc/self/status"] = []byte("Name:\tpscku\nNoNewPrivs:\t0\n")
	f.files["/proc/filesystems"] = []byte("nodev\tsysfs\nnodev\tproc\nnodev\toverlay\n")
	f.files["/sys/fs/cgroup/cgroup.controllers"] = []byte("cpuset cpu io memory pids\n")

	dbDir := RootfsTemplatePath + RootfsPackageDBPath
	f.dirs[dbDir] = []string{
		"ALPM_DB_VERSION",
		"base-devel-1-1",
		"checktool-2-1",
		"gcc-15-1",
		"provider-1-1",
	}
	f.addPackageDesc(dbDir+"/base-devel-1-1/desc", "%NAME%\nbase-devel\n\n%VERSION%\n1-1\n")
	f.addPackageDesc(dbDir+"/checktool-2-1/desc", "%NAME%\nchecktool\n\n%VERSION%\n2-1\n")
	f.addPackageDesc(dbDir+"/gcc-15-1/desc", "%NAME%\ngcc\n\n%VERSION%\n15-1\n")
	f.addPackageDesc(dbDir+"/provider-1-1/desc", "%NAME%\nprovider\n\n%VERSION%\n1-1\n\n%PROVIDES%\nvirtual-dep\nvirtual-versioned=2.5\n")
	return f
}

func (f *fakeHost) addPackageDesc(path, desc string) {
	f.files[path] = []byte(desc)
	f.lstat[path] = FileMeta{Mode: 0o644, Size: int64(len(desc))}
}

func (f *fakeHost) Host() Host {
	return Host{
		LookPath: func(path string) (string, error) {
			f.lookCalls = append(f.lookCalls, path)
			if err := f.lookErr[path]; err != nil {
				return "", err
			}
			if resolved, ok := f.lookPath[path]; ok {
				return resolved, nil
			}
			return "", fs.ErrNotExist
		},
		Lstat: func(path string) (FileMeta, error) {
			if err := f.lstatErr[path]; err != nil {
				return FileMeta{}, err
			}
			if meta, ok := f.lstat[path]; ok {
				return meta, nil
			}
			return FileMeta{}, fs.ErrNotExist
		},
		ReadFile: func(path string) ([]byte, error) {
			if err := f.fileErr[path]; err != nil {
				return nil, err
			}
			if data, ok := f.files[path]; ok {
				return data, nil
			}
			return nil, fs.ErrNotExist
		},
		ReadDir: func(path string) ([]string, error) {
			if err := f.dirErr[path]; err != nil {
				return nil, err
			}
			if entries, ok := f.dirs[path]; ok {
				return append([]string(nil), entries...), nil
			}
			return nil, fs.ErrNotExist
		},
	}
}

func validRequest() Request {
	return Request{
		Config:       DefaultConfig(),
		WorkspaceDir: testWorkDir,
		OutputDir:    testOutDir,
	}
}

func allCaps() Capabilities {
	return Capabilities{
		UserNamespaces: true,
		Seccomp:        true,
		NoNewPrivs:     true,
		DieWithParent:  true,
		OverlayFS:      true,
		CgroupV2:       true,
	}
}

func requireTypedError(t *testing.T, err, kind error, code, diagnostic string, exitCode int) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	if !errors.Is(err, kind) {
		t.Fatalf("error %v does not match kind %v", err, kind)
	}
	var typed *Error
	if !errors.As(err, &typed) {
		t.Fatalf("error %T is not *Error", err)
	}
	if typed.Code != code {
		t.Errorf("Error.Code = %q, want %q", typed.Code, code)
	}
	if CodeOf(err) != code {
		t.Errorf("CodeOf = %q, want %q", CodeOf(err), code)
	}
	if diagnostic != "" && typed.Diagnostic != diagnostic {
		t.Errorf("Error.Diagnostic = %q, want %q", typed.Diagnostic, diagnostic)
	}
	if DiagnosticOf(err) != typed.Diagnostic {
		t.Errorf("DiagnosticOf = %q, want %q", DiagnosticOf(err), typed.Diagnostic)
	}
	if typed.ExitCode() != exitCode {
		t.Errorf("ExitCode = %d, want %d", typed.ExitCode(), exitCode)
	}
	return typed
}

func TestConfigDefaultsAndDecode(t *testing.T) {
	def := DefaultConfig()
	if def.Backend != BackendBwrap || def.Network || def.InstallAfterBuild {
		t.Fatalf("DefaultConfig() = %+v, want bwrap/false/false", def)
	}
	if err := CheckConfig(def); err != nil {
		t.Fatalf("CheckConfig(default) = %v", err)
	}

	valid := []struct {
		name string
		data string
		want Config
	}{
		{name: "empty object defaults", data: `{}`, want: DefaultConfig()},
		{name: "explicit safe", data: `{"backend":"bwrap","network":false,"install_after_build":false}`, want: DefaultConfig()},
		{name: "whitespace", data: " \n\t{ \"backend\" : \"bwrap\" }\n", want: DefaultConfig()},
		{name: "nspawn schema valid", data: `{"backend":"nspawn"}`, want: Config{Backend: BackendNspawn}},
		{name: "podman schema valid", data: `{"backend":"podman"}`, want: Config{Backend: BackendPodman}},
		{name: "network true schema valid", data: `{"network":true}`, want: Config{Backend: BackendBwrap, Network: true}},
		{name: "install true schema valid", data: `{"install_after_build":true}`, want: Config{Backend: BackendBwrap, InstallAfterBuild: true}},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DecodeConfig([]byte(tc.data))
			if err != nil {
				t.Fatalf("DecodeConfig() error = %v", err)
			}
			if got != tc.want {
				t.Fatalf("DecodeConfig() = %+v, want %+v", got, tc.want)
			}
		})
	}

	invalid := []struct {
		name string
		data []byte
		code string
	}{
		{name: "empty", data: nil, code: "config.syntax"},
		{name: "bom", data: append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{}`)...), code: "config.syntax"},
		{name: "invalid utf8", data: []byte{0xff, 0xfe}, code: "config.syntax"},
		{name: "malformed", data: []byte(`{`), code: "config.syntax"},
		{name: "trailing data", data: []byte(`{} {}`), code: "config.syntax"},
		{name: "root array", data: []byte(`[]`), code: "config.type"},
		{name: "root string", data: []byte(`"bwrap"`), code: "config.type"},
		{name: "root null", data: []byte(`null`), code: "config.type"},
		{name: "backend number", data: []byte(`{"backend":1}`), code: "config.type"},
		{name: "backend null", data: []byte(`{"backend":null}`), code: "config.type"},
		{name: "backend object", data: []byte(`{"backend":{}}`), code: "config.type"},
		{name: "network string", data: []byte(`{"network":"false"}`), code: "config.type"},
		{name: "network null", data: []byte(`{"network":null}`), code: "config.type"},
		{name: "install number", data: []byte(`{"install_after_build":0}`), code: "config.type"},
		{name: "backend invalid enum", data: []byte(`{"backend":"docker"}`), code: "config.enum"},
		{name: "backend uppercase enum", data: []byte(`{"backend":"BWRAP"}`), code: "config.enum"},
		{name: "backend path", data: []byte(`{"backend":"/usr/bin/bwrap"}`), code: "config.enum"},
		{name: "unknown backend path key", data: []byte(`{"backend_path":"/usr/bin/bwrap"}`), code: "config.unknown_key"},
		{name: "unknown unsafe key", data: []byte(`{"unsafe":true}`), code: "config.unknown_key"},
		{name: "duplicate key", data: []byte(`{"network":false,"network":true}`), code: "config.duplicate_key"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeConfig(tc.data)
			requireTypedError(t, err, ErrConfig, tc.code, tc.code, 3)
		})
	}
}

func TestCheckConfigSemanticGates(t *testing.T) {
	for _, backend := range []Backend{BackendNspawn, BackendPodman} {
		t.Run(string(backend), func(t *testing.T) {
			err := CheckConfig(Config{Backend: backend})
			requireTypedError(t, err, ErrSandboxUnavailable, "sandbox.unavailable", "build.sandbox_unavailable", 3)
		})
	}

	err := CheckConfig(Config{Backend: BackendBwrap, Network: true})
	requireTypedError(t, err, ErrPolicyRefused, "policy.refused", "policy.refused", 5)

	err = CheckConfig(Config{Backend: BackendBwrap, InstallAfterBuild: true})
	requireTypedError(t, err, ErrInstallAfterBuildUnsupported, "policy.install_after_build_unsupported", "policy.install_after_build_unsupported", 5)

	err = ValidateConfig(Config{Backend: ""})
	requireTypedError(t, err, ErrConfig, "config.enum", "config.enum", 3)

	// Decoded but unsupported/disallowed effective values fail at CheckConfig.
	cfg, err := DecodeConfig([]byte(`{"backend":"nspawn"}`))
	if err != nil {
		t.Fatalf("DecodeConfig(nspawn) = %v", err)
	}
	err = CheckConfig(cfg)
	requireTypedError(t, err, ErrSandboxUnavailable, "sandbox.unavailable", "build.sandbox_unavailable", 3)

	cfg, err = DecodeConfig([]byte(`{"network":true}`))
	if err != nil {
		t.Fatalf("DecodeConfig(network=true) = %v", err)
	}
	err = CheckConfig(cfg)
	requireTypedError(t, err, ErrPolicyRefused, "policy.refused", "policy.refused", 5)

	cfg, err = DecodeConfig([]byte(`{"install_after_build":true}`))
	if err != nil {
		t.Fatalf("DecodeConfig(install_after_build=true) = %v", err)
	}
	err = CheckConfig(cfg)
	requireTypedError(t, err, ErrInstallAfterBuildUnsupported, "policy.install_after_build_unsupported", "policy.install_after_build_unsupported", 5)

	// Backend rejection takes precedence over later semantic gates.
	err = CheckConfig(Config{Backend: BackendPodman, Network: true, InstallAfterBuild: true})
	requireTypedError(t, err, ErrSandboxUnavailable, "sandbox.unavailable", "build.sandbox_unavailable", 3)
}

func TestMakepkgArgsAndForbiddenValidation(t *testing.T) {
	got := MakepkgArgs()
	want := []string{"--cleanbuild", "--log"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("MakepkgArgs() = %#v, want %#v", got, want)
	}
	if err := ValidateMakepkgArgs(got); err != nil {
		t.Fatalf("ValidateMakepkgArgs(default) = %v", err)
	}

	got = MakepkgArgs(MakepkgOptions{NoCheck: true})
	want = []string{"--cleanbuild", "--log", "--nocheck"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("MakepkgArgs(NoCheck) = %#v, want %#v", got, want)
	}
	if err := ValidateMakepkgArgs(got); err != nil {
		t.Fatalf("ValidateMakepkgArgs(nocheck) = %v", err)
	}

	// Fresh slices on every call.
	got[0] = "--install"
	if again := MakepkgArgs(); !reflect.DeepEqual(again, []string{"--cleanbuild", "--log"}) {
		t.Fatalf("MakepkgArgs() returned shared storage: %#v", again)
	}

	forbidden := []string{
		"--install", "-i", "--syncdeps", "-s", "--noconfirm",
		"--skipinteg", "--skipchecksums", "--skippgpcheck", "--nodeps", "-d",
		"--force", "-f", "--ignorearch", "-A", "--config", "--config=/tmp/evil.conf",
		"--needed", "--", "-c", "--nobuild", "--packagelist", "--rmdeps", "--asdeps",
		"--clean", "--cleanbuild --install", "bwrap", "/usr/bin/makepkg", "sh",
	}
	for _, arg := range forbidden {
		err := ValidateMakepkgArgs([]string{arg})
		requireTypedError(t, err, ErrForbiddenMakepkgArg, "policy.refused", "policy.refused", 5)
	}

	err := ValidateMakepkgArgs([]string{"--cleanbuild", "--cleanbuild"})
	requireTypedError(t, err, ErrForbiddenMakepkgArg, "policy.refused", "policy.refused", 5)
}

func TestBuildEnvFixedAllowlist(t *testing.T) {
	t.Setenv("LD_PRELOAD", "/tmp/canary-ld.so")
	t.Setenv("LD_LIBRARY_PATH", "/tmp/canary-lib")
	t.Setenv("BASH_ENV", "/tmp/canary-env.sh")
	t.Setenv("HOME", "/home/canary")
	t.Setenv("TMPDIR", "/tmp/canary")
	t.Setenv("MAKEPKG_CONF", "/tmp/canary-makepkg.conf")
	t.Setenv("PACMAN_AUTH", "sudo")
	t.Setenv("SSH_AUTH_SOCK", "/tmp/canary-ssh.sock")
	t.Setenv("GNUPGHOME", "/tmp/canary-gnupg")
	t.Setenv("SUDO_ASKPASS", "/tmp/canary-askpass")
	t.Setenv("PSCKU_ELEVATE", "sudo")
	t.Setenv("PSCKU_DESKTOP_OVERRIDE", "x11")
	t.Setenv("HTTP_PROXY", "http://canary-token@proxy.invalid")
	t.Setenv("SECRET_CANARY_TOKEN", "top-secret-value")

	env := BuildEnv()
	want := []string{
		"HOME=/home/builder",
		"TMPDIR=/tmp",
		"PATH=/usr/bin",
		"LC_ALL=C",
		"LANG=C",
		"PWD=/work",
		"PKGDEST=/out",
		"SRCPKGDEST=/out",
		"LOGDEST=/out",
		"SRCDEST=/work/src",
		"BUILDDIR=/work/build",
		"MAKEPKG_CONF=/etc/makepkg.conf",
	}
	if !reflect.DeepEqual(env, want) {
		t.Fatalf("BuildEnv() = %#v, want %#v", env, want)
	}
	for _, entry := range env {
		for _, canary := range []string{
			"canary", "top-secret-value", "LD_", "BASH_ENV", "PACMAN_AUTH",
			"SSH_AUTH_SOCK", "GNUPGHOME", "SUDO_", "PSCKU_", "PROXY",
		} {
			if strings.Contains(entry, canary) {
				t.Errorf("BuildEnv() leaked %q in %q", canary, entry)
			}
		}
		if strings.HasPrefix(entry, "MAKEPKG_CONF=") && entry != "MAKEPKG_CONF=/etc/makepkg.conf" {
			t.Errorf("BuildEnv() used caller MAKEPKG_CONF: %q", entry)
		}
	}

	env[0] = "HOME=/tmp/mutated"
	if again := BuildEnv(); again[0] != "HOME=/home/builder" {
		t.Fatalf("BuildEnv() returned shared storage: %q", again[0])
	}
}

func TestSandboxArgsFixedIsolation(t *testing.T) {
	args, err := SandboxArgs(testWorkDir, testOutDir, false)
	if err != nil {
		t.Fatalf("SandboxArgs() error = %v", err)
	}

	requiredPairs := [][2]string{
		{"--hostname", SandboxHostname},
		{"--cap-drop", "ALL"},
		{"--seccomp", strconv.Itoa(SeccompFD)},
		{"--overlay-src", RootfsTemplatePath},
		{"--tmp-overlay", "/"},
		{"--proc", "/proc"},
		{"--dev", "/dev"},
		{"--size", strconv.FormatInt(TmpfsLimitBytes, 10)},
		{"--perms", "0700"},
		{"--tmpfs", SandboxTmpDir},
		{"--tmpfs", SandboxHomeDir},
		{"--tmpfs", SandboxRunDir},
		{"--chdir", SandboxWorkDir},
	}
	for _, pair := range requiredPairs {
		if !hasPair(args, pair[0], pair[1]) {
			t.Errorf("SandboxArgs() missing pair %q %q", pair[0], pair[1])
		}
	}
	requiredFlags := []string{
		"--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
		"--unshare-cgroup", "--unshare-net", "--die-with-parent", "--new-session",
		"--clearenv",
	}
	for _, flag := range requiredFlags {
		if !hasArg(args, flag) {
			t.Errorf("SandboxArgs() missing flag %q", flag)
		}
	}

	// Namespace isolation is present and never uses -try or --unshare-all.
	for _, a := range args {
		if strings.HasPrefix(a, "--unshare-") {
			if strings.HasSuffix(a, "-try") {
				t.Errorf("SandboxArgs() uses forbidden try-namespace %q", a)
			}
			if a == "--unshare-all" {
				t.Errorf("SandboxArgs() uses forbidden --unshare-all")
			}
		}
		if a == "--share-net" || a == "--dev-bind" || a == "--bind-try" || a == "--ro-bind-try" {
			t.Errorf("SandboxArgs() contains forbidden flag %q", a)
		}
	}
	if hasArg(args, "--not-a-security-boundary") {
		t.Errorf("SandboxArgs() weakens sandbox with --not-a-security-boundary")
	}

	// Only the private workspace and output directories are bind-mounted.
	bindCount := 0
	for i := 0; i < len(args)-2; i++ {
		if args[i] != "--bind" {
			continue
		}
		bindCount++
		src, dst := args[i+1], args[i+2]
		switch {
		case src == testWorkDir && dst == SandboxWorkDir:
		case src == testOutDir && dst == SandboxOutputDir:
		default:
			t.Errorf("unexpected bind %q -> %q", src, dst)
		}
	}
	if bindCount != 2 {
		t.Errorf("bind count = %d, want 2", bindCount)
	}

	// The environment is passed via --clearenv + fixed --setenv pairs.
	clearIdx := indexOfArg(args, "--clearenv")
	if clearIdx < 0 {
		t.Fatal("missing --clearenv")
	}
	var gotEnv []string
	for i := 0; i < len(args)-2; i++ {
		if args[i] != "--setenv" {
			continue
		}
		if i < clearIdx {
			t.Errorf("--setenv appears before --clearenv")
		}
		gotEnv = append(gotEnv, args[i+1]+"="+args[i+2])
	}
	if !reflect.DeepEqual(gotEnv, BuildEnv()) {
		t.Errorf("--setenv env = %#v, want %#v", gotEnv, BuildEnv())
	}

	// Fixed command separator and safe makepkg tail.
	sep := indexOfArg(args, "--")
	if sep < 0 || sep+1 >= len(args) {
		t.Fatalf("missing -- command separator: %#v", args)
	}
	if args[sep+1] != MakepkgPath {
		t.Errorf("command after -- = %q, want %q", args[sep+1], MakepkgPath)
	}
	tail := args[sep+2:]
	if !reflect.DeepEqual(tail, []string{"--cleanbuild", "--log"}) {
		t.Errorf("makepkg tail = %#v, want --cleanbuild --log", tail)
	}
	if err := ValidateMakepkgArgs(tail); err != nil {
		t.Errorf("generated makepkg args rejected: %v", err)
	}
	for _, a := range args {
		for _, forbidden := range []string{
			"--install", "--syncdeps", "--noconfirm", "--skipinteg",
			"--skipchecksums", "--skippgpcheck", "--nodeps", "--force",
			"--ignorearch", "--config", "/bin/sh", "bash", "sh",
		} {
			if a == forbidden {
				t.Errorf("SandboxArgs() contains forbidden argument %q", a)
			}
		}
	}

	// Order: all namespaces before lockdown; overlay-src immediately before tmp-overlay.
	if indexOfArg(args, "--unshare-user") > indexOfArg(args, "--cap-drop") {
		t.Errorf("namespace flags must precede lockdown flags")
	}
	if !hasSeq(args, "--overlay-src", RootfsTemplatePath, "--tmp-overlay", "/") {
		t.Errorf("expected overlay-src immediately followed by tmp-overlay /")
	}
	if indexOfArg(args, "--clearenv") > indexOfArg(args, "--chdir") {
		t.Errorf("expected --clearenv before --chdir")
	}

	// NoCheck adds only --nocheck to the makepkg tail.
	argsNoCheck, err := SandboxArgs(testWorkDir, testOutDir, false, MakepkgOptions{NoCheck: true})
	if err != nil {
		t.Fatalf("SandboxArgs(NoCheck) error = %v", err)
	}
	sep = indexOfArg(argsNoCheck, "--")
	if !reflect.DeepEqual(argsNoCheck[sep+2:], []string{"--cleanbuild", "--log", "--nocheck"}) {
		t.Errorf("makepkg tail = %#v, want --cleanbuild --log --nocheck", argsNoCheck[sep+2:])
	}

	// Network approval removes --unshare-net while keeping all other isolation.
	argsNet, err := SandboxArgs(testWorkDir, testOutDir, true)
	if err != nil {
		t.Fatalf("SandboxArgs(network) error = %v", err)
	}
	if hasArg(argsNet, "--unshare-net") {
		t.Errorf("network-approved SandboxArgs() still contains --unshare-net")
	}
	for _, flag := range []string{"--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup", "--die-with-parent", "--new-session", "--cap-drop", "--seccomp"} {
		if !hasArg(argsNet, flag) {
			t.Errorf("network-approved SandboxArgs() missing isolation flag %q", flag)
		}
	}
	if hasArg(argsNet, "--share-net") {
		t.Errorf("SandboxArgs() must not use --share-net")
	}
}

func TestSandboxArgsPathValidation(t *testing.T) {
	badCases := []struct {
		name string
		work string
		out  string
	}{
		{name: "relative workspace", work: "relative/work", out: testOutDir},
		{name: "relative output", work: testWorkDir, out: "relative/out"},
		{name: "unclean workspace", work: testWorkDir + "/../work", out: testOutDir},
		{name: "root workspace", work: "/", out: testOutDir},
		{name: "empty output", work: testWorkDir, out: ""},
		{name: "control char", work: testWorkDir + "\n", out: testOutDir},
		{name: "equal dirs", work: testWorkDir, out: testWorkDir},
		{name: "nested dirs", work: testWorkDir, out: testWorkDir + "/out"},
		{name: "protected dir", work: "/home", out: testOutDir},
		{name: "rootfs inside", work: RootfsTemplatePath + "/work", out: testOutDir},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := SandboxArgs(tc.work, tc.out, false)
			requireTypedError(t, err, ErrInvalidRequest, "policy.refused", "policy.refused", 5)
		})
	}
}

func TestPreflightSuccessAndCapabilityProbe(t *testing.T) {
	f := newValidFakeHost()
	req := validRequest()
	req.BuildDeps = []string{"gcc>=13", "base-devel"}
	req.CheckDeps = []string{"checktool"}

	res, err := Preflight(f.Host(), req)
	if err != nil {
		t.Fatalf("Preflight() error = %v", err)
	}
	if res.Backend != BackendBwrap {
		t.Errorf("Backend = %q, want bwrap", res.Backend)
	}
	if res.RootfsTemplate != RootfsTemplatePath {
		t.Errorf("RootfsTemplate = %q, want %q", res.RootfsTemplate, RootfsTemplatePath)
	}
	if res.WorkspaceDir != testWorkDir || res.OutputDir != testOutDir {
		t.Errorf("unexpected workspace/output result: %+v", res)
	}
	if !reflect.DeepEqual(res.Capabilities, allCaps()) {
		t.Errorf("Capabilities = %+v, want all true", res.Capabilities)
	}
	if len(f.lookCalls) != 1 || f.lookCalls[0] != BwrapPath {
		t.Errorf("LookPath calls = %#v, want only fixed %q", f.lookCalls, BwrapPath)
	}

	caps := ProbeCapabilities(f.Host())
	if !reflect.DeepEqual(caps, allCaps()) {
		t.Errorf("ProbeCapabilities() = %+v, want all true", caps)
	}
}

func TestPreflightFailsClosedOnHostAndRootfs(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func(*testing.T, *fakeHost, *Request)
		kind     error
		code     string
		diag     string
		exitCode int
	}{
		{
			name: "missing bwrap",
			mutate: func(_ *testing.T, f *fakeHost, _ *Request) {
				delete(f.lookPath, BwrapPath)
			},
			kind: ErrSandboxUnavailable, code: "sandbox.unavailable", diag: "build.sandbox_unavailable", exitCode: 3,
		},
		{
			name: "untrusted bwrap path",
			mutate: func(_ *testing.T, f *fakeHost, _ *Request) {
				f.lookPath[BwrapPath] = "/tmp/bwrap"
			},
			kind: ErrSandboxUnavailable, code: "sandbox.unavailable", diag: "build.sandbox_unavailable", exitCode: 3,
		},
		{
			name: "lookpath error",
			mutate: func(_ *testing.T, f *fakeHost, _ *Request) {
				f.lookErr[BwrapPath] = errors.New("executable file not found")
			},
			kind: ErrSandboxUnavailable, code: "sandbox.unavailable", diag: "build.sandbox_unavailable", exitCode: 3,
		},
		{
			name: "missing rootfs",
			mutate: func(_ *testing.T, f *fakeHost, _ *Request) {
				delete(f.lstat, RootfsTemplatePath)
			},
			kind: ErrSandboxUnavailable, code: "sandbox.unavailable", diag: "build.sandbox_unavailable", exitCode: 3,
		},
		{
			name: "rootfs symlink",
			mutate: func(_ *testing.T, f *fakeHost, _ *Request) {
				f.lstat[RootfsTemplatePath] = FileMeta{IsDir: true, IsSymlink: true, Mode: fs.ModeDir | 0o755}
			},
			kind: ErrSandboxUnavailable, code: "sandbox.unavailable", diag: "build.sandbox_unavailable", exitCode: 3,
		},
		{
			name: "rootfs not dir",
			mutate: func(_ *testing.T, f *fakeHost, _ *Request) {
				f.lstat[RootfsTemplatePath] = FileMeta{Mode: 0o644}
			},
			kind: ErrSandboxUnavailable, code: "sandbox.unavailable", diag: "build.sandbox_unavailable", exitCode: 3,
		},
		{
			name: "rootfs group writable",
			mutate: func(_ *testing.T, f *fakeHost, _ *Request) {
				f.lstat[RootfsTemplatePath] = FileMeta{IsDir: true, Mode: fs.ModeDir | 0o775}
			},
			kind: ErrSandboxUnavailable, code: "sandbox.unavailable", diag: "build.sandbox_unavailable", exitCode: 3,
		},
		{
			name: "rootfs missing makepkg",
			mutate: func(_ *testing.T, f *fakeHost, _ *Request) {
				delete(f.lstat, RootfsTemplatePath+MakepkgPath)
			},
			kind: ErrSandboxUnavailable, code: "sandbox.unavailable", diag: "build.sandbox_unavailable", exitCode: 3,
		},
		{
			name: "rootfs makepkg not executable",
			mutate: func(_ *testing.T, f *fakeHost, _ *Request) {
				f.lstat[RootfsTemplatePath+MakepkgPath] = FileMeta{Mode: 0o644}
			},
			kind: ErrSandboxUnavailable, code: "sandbox.unavailable", diag: "build.sandbox_unavailable", exitCode: 3,
		},
		{
			name: "rootfs makepkg symlink",
			mutate: func(_ *testing.T, f *fakeHost, _ *Request) {
				f.lstat[RootfsTemplatePath+MakepkgPath] = FileMeta{IsSymlink: true, Mode: 0o755}
			},
			kind: ErrSandboxUnavailable, code: "sandbox.unavailable", diag: "build.sandbox_unavailable", exitCode: 3,
		},
		{
			name: "rootfs missing makepkg conf",
			mutate: func(_ *testing.T, f *fakeHost, _ *Request) {
				delete(f.lstat, RootfsTemplatePath+MakepkgConfPath)
			},
			kind: ErrSandboxUnavailable, code: "sandbox.unavailable", diag: "build.sandbox_unavailable", exitCode: 3,
		},
		{
			name: "rootfs makepkg conf dir",
			mutate: func(_ *testing.T, f *fakeHost, _ *Request) {
				f.lstat[RootfsTemplatePath+MakepkgConfPath] = FileMeta{IsDir: true, Mode: fs.ModeDir | 0o644}
			},
			kind: ErrSandboxUnavailable, code: "sandbox.unavailable", diag: "build.sandbox_unavailable", exitCode: 3,
		},
		{
			name: "missing host probes",
			mutate: func(_ *testing.T, _ *fakeHost, req *Request) {
				_ = req
			},
			kind: ErrSandboxUnavailable, code: "sandbox.unavailable", diag: "build.sandbox_unavailable", exitCode: 3,
		},
		{
			name: "missing workspace",
			mutate: func(_ *testing.T, f *fakeHost, _ *Request) {
				delete(f.lstat, testWorkDir)
			},
			kind: ErrInvalidRequest, code: "policy.refused", diag: "policy.refused", exitCode: 5,
		},
		{
			name: "workspace symlink",
			mutate: func(_ *testing.T, f *fakeHost, _ *Request) {
				f.lstat[testWorkDir] = FileMeta{IsDir: true, IsSymlink: true, Mode: fs.ModeDir | 0o700}
			},
			kind: ErrInvalidRequest, code: "policy.refused", diag: "policy.refused", exitCode: 5,
		},
		{
			name: "workspace not dir",
			mutate: func(_ *testing.T, f *fakeHost, _ *Request) {
				f.lstat[testWorkDir] = FileMeta{Mode: 0o700}
			},
			kind: ErrInvalidRequest, code: "policy.refused", diag: "policy.refused", exitCode: 5,
		},
		{
			name: "workspace not private",
			mutate: func(_ *testing.T, f *fakeHost, _ *Request) {
				f.lstat[testWorkDir] = FileMeta{IsDir: true, Mode: fs.ModeDir | 0o755}
			},
			kind: ErrInvalidRequest, code: "policy.refused", diag: "policy.refused", exitCode: 5,
		},
		{
			name: "output not private",
			mutate: func(_ *testing.T, f *fakeHost, _ *Request) {
				f.lstat[testOutDir] = FileMeta{IsDir: true, Mode: fs.ModeDir | 0o750}
			},
			kind: ErrInvalidRequest, code: "policy.refused", diag: "policy.refused", exitCode: 5,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newValidFakeHost()
			req := validRequest()
			tc.mutate(t, f, &req)
			host := f.Host()
			if tc.name == "missing host probes" {
				host = Host{}
			}
			_, err := Preflight(host, req)
			requireTypedError(t, err, tc.kind, tc.code, tc.diag, tc.exitCode)
		})
	}
}

func TestPreflightUnsupportedBackendAndConfigGatesBeforeProbing(t *testing.T) {
	for _, backend := range []Backend{BackendNspawn, BackendPodman} {
		t.Run(string(backend), func(t *testing.T) {
			f := newValidFakeHost()
			req := validRequest()
			req.Config = Config{Backend: backend}
			_, err := Preflight(f.Host(), req)
			requireTypedError(t, err, ErrSandboxUnavailable, "sandbox.unavailable", "build.sandbox_unavailable", 3)
			if len(f.lookCalls) != 0 {
				t.Errorf("LookPath was called before backend gate: %#v", f.lookCalls)
			}
		})
	}

	f := newValidFakeHost()
	req := validRequest()
	req.Config = Config{Backend: BackendBwrap, Network: true}
	_, err := Preflight(f.Host(), req)
	requireTypedError(t, err, ErrPolicyRefused, "policy.refused", "policy.refused", 5)
	if len(f.lookCalls) != 0 {
		t.Errorf("LookPath was called before network config gate: %#v", f.lookCalls)
	}

	f = newValidFakeHost()
	req = validRequest()
	req.Config = Config{Backend: BackendBwrap, InstallAfterBuild: true}
	_, err = Preflight(f.Host(), req)
	requireTypedError(t, err, ErrInstallAfterBuildUnsupported, "policy.install_after_build_unsupported", "policy.install_after_build_unsupported", 5)
	if len(f.lookCalls) != 0 {
		t.Errorf("LookPath was called before install_after_build gate: %#v", f.lookCalls)
	}
}

func TestPreflightRootfsDependencies(t *testing.T) {
	t.Run("all present", func(t *testing.T) {
		f := newValidFakeHost()
		req := validRequest()
		req.BuildDeps = []string{"gcc>=13", "base-devel"}
		req.CheckDeps = []string{"checktool"}
		if _, err := Preflight(f.Host(), req); err != nil {
			t.Fatalf("Preflight() error = %v", err)
		}
	})

	t.Run("no deps skips package db", func(t *testing.T) {
		f := newValidFakeHost()
		delete(f.dirs, RootfsTemplatePath+RootfsPackageDBPath)
		req := validRequest()
		if _, err := Preflight(f.Host(), req); err != nil {
			t.Fatalf("Preflight() with no deps error = %v", err)
		}
	})

	t.Run("missing build dep", func(t *testing.T) {
		f := newValidFakeHost()
		req := validRequest()
		req.BuildDeps = []string{"missingdep>=2"}
		req.Pkgbase = testPkgbase
		_, err := Preflight(f.Host(), req)
		typed := requireTypedError(t, err, ErrDependencyUnmet, "build.failed", "planner.build.dependency_unmet", 1)
		if typed.Details["dependency"] != "missingdep" {
			t.Errorf("Details[dependency] = %q, want missingdep", typed.Details["dependency"])
		}
		if typed.Details["dependency_kind"] != "build" {
			t.Errorf("Details[dependency_kind] = %q, want build", typed.Details["dependency_kind"])
		}
		if typed.Details["pkgbase"] != testPkgbase {
			t.Errorf("Details[pkgbase] = %q, want %q", typed.Details["pkgbase"], testPkgbase)
		}
	})

	t.Run("missing check dep", func(t *testing.T) {
		f := newValidFakeHost()
		req := validRequest()
		req.CheckDeps = []string{"missingcheck"}
		_, err := Preflight(f.Host(), req)
		typed := requireTypedError(t, err, ErrDependencyUnmet, "build.failed", "planner.build.dependency_unmet", 1)
		if typed.Details["dependency"] != "missingcheck" || typed.Details["dependency_kind"] != "check" {
			t.Errorf("unexpected details: %+v", typed.Details)
		}
	})

	t.Run("missing package db fails closed", func(t *testing.T) {
		f := newValidFakeHost()
		delete(f.dirs, RootfsTemplatePath+RootfsPackageDBPath)
		req := validRequest()
		req.BuildDeps = []string{"gcc"}
		_, err := Preflight(f.Host(), req)
		typed := requireTypedError(t, err, ErrSandboxUnavailable, "sandbox.unavailable", "build.sandbox_unavailable", 3)
		if typed.Details["reason"] != "rootfs_metadata_invalid" {
			t.Errorf("Details[reason] = %q, want rootfs_metadata_invalid", typed.Details["reason"])
		}
	})

	t.Run("invalid dependency name", func(t *testing.T) {
		f := newValidFakeHost()
		req := validRequest()
		req.BuildDeps = []string{"../etc/passwd"}
		_, err := Preflight(f.Host(), req)
		requireTypedError(t, err, ErrDependencyUnmet, "build.failed", "planner.build.dependency_unmet", 1)
	})

	t.Run("empty dependency name", func(t *testing.T) {
		f := newValidFakeHost()
		req := validRequest()
		req.BuildDeps = []string{"  "}
		_, err := Preflight(f.Host(), req)
		requireTypedError(t, err, ErrDependencyUnmet, "build.failed", "planner.build.dependency_unmet", 1)
	})
}

func TestPreflightCapabilityFailures(t *testing.T) {
	cases := []struct {
		name        string
		mutate      func(*fakeHost, *Request)
		wantMissing string
	}{
		{
			name: "userns limit zero",
			mutate: func(f *fakeHost, _ *Request) {
				f.files["/proc/sys/user/max_user_namespaces"] = []byte("0\n")
			},
			wantMissing: "user namespaces",
		},
		{
			name: "unprivileged userns disabled",
			mutate: func(f *fakeHost, _ *Request) {
				f.files["/proc/sys/kernel/unprivileged_userns_clone"] = []byte("0\n")
			},
			wantMissing: "user namespaces",
		},
		{
			name: "apparmor userns restriction",
			mutate: func(f *fakeHost, _ *Request) {
				f.files["/proc/sys/kernel/apparmor_restrict_unprivileged_userns"] = []byte("1\n")
			},
			wantMissing: "user namespaces",
		},
		{
			name: "seccomp unavailable",
			mutate: func(f *fakeHost, _ *Request) {
				f.files["/proc/sys/kernel/seccomp/actions_avail"] = []byte("kill_process trace\n")
			},
			wantMissing: "seccomp",
		},
		{
			name: "no-new-privs unavailable",
			mutate: func(f *fakeHost, _ *Request) {
				f.files["/proc/self/status"] = []byte("Name:\tpscku\n")
			},
			wantMissing: "no-new-privs",
		},
		{
			name: "die-with-parent unavailable",
			mutate: func(_ *fakeHost, req *Request) {
				caps := allCaps()
				caps.DieWithParent = false
				req.Capabilities = &caps
			},
			wantMissing: "die-with-parent",
		},
		{
			name: "overlayfs unavailable",
			mutate: func(f *fakeHost, _ *Request) {
				f.files["/proc/filesystems"] = []byte("nodev\tsysfs\nnodev\tproc\n")
			},
			wantMissing: "overlayfs",
		},
		{
			name: "cgroup v2 unavailable",
			mutate: func(f *fakeHost, _ *Request) {
				f.files["/sys/fs/cgroup/cgroup.controllers"] = []byte("\n")
			},
			wantMissing: "cgroup v2",
		},
		{
			name: "proc status unreadable",
			mutate: func(f *fakeHost, _ *Request) {
				f.fileErr["/proc/self/status"] = fs.ErrNotExist
			},
			wantMissing: "no-new-privs",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newValidFakeHost()
			req := validRequest()
			tc.mutate(f, &req)
			_, err := Preflight(f.Host(), req)
			typed := requireTypedError(t, err, ErrSandboxUnavailable, "sandbox.unavailable", "build.sandbox_unavailable", 3)
			if got := typed.Details["missing_capabilities"]; !strings.Contains(got, tc.wantMissing) {
				t.Errorf("missing_capabilities = %q, want it to contain %q", got, tc.wantMissing)
			}
		})
	}
}

func TestPrepareFixedInvocation(t *testing.T) {
	f := newValidFakeHost()
	req := validRequest()
	req.Pkgbase = testPkgbase
	req.Commit = testCommit

	inv, err := Prepare(context.Background(), f.Host(), req)
	if err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}
	if inv.Binary != BwrapPath {
		t.Errorf("Binary = %q, want %q", inv.Binary, BwrapPath)
	}
	if inv.Dir != "/" {
		t.Errorf("Dir = %q, want /", inv.Dir)
	}
	if inv.Backend != BackendBwrap {
		t.Errorf("Backend = %q, want bwrap", inv.Backend)
	}
	if inv.NetworkEnabled {
		t.Errorf("NetworkEnabled = true by default")
	}
	if inv.SeccompFD != 3 {
		t.Errorf("SeccompFD = %d, want 3", inv.SeccompFD)
	}
	if inv.RootfsTemplate != RootfsTemplatePath {
		t.Errorf("RootfsTemplate = %q, want %q", inv.RootfsTemplate, RootfsTemplatePath)
	}
	wantArgs, err := SandboxArgs(testWorkDir, testOutDir, false)
	if err != nil {
		t.Fatalf("SandboxArgs() error = %v", err)
	}
	if !reflect.DeepEqual(inv.Args, wantArgs) {
		t.Errorf("Args mismatch:\n got %#v\nwant %#v", inv.Args, wantArgs)
	}
	if !reflect.DeepEqual(inv.Env, BuildEnv()) {
		t.Errorf("Env = %#v, want %#v", inv.Env, BuildEnv())
	}
	if hasArg(inv.Args, "--unshare-net") == false {
		t.Errorf("default invocation must include --unshare-net")
	}
	argv := inv.Argv()
	if len(argv) != len(inv.Args)+1 || argv[0] != BwrapPath {
		t.Errorf("Argv() = %#v, want [%s ...]", argv, BwrapPath)
	}
	if !reflect.DeepEqual(argv[1:], inv.Args) {
		t.Errorf("Argv() tail does not match Args")
	}

	// NoCheck is carried into the makepkg tail.
	req.MakepkgOptions = MakepkgOptions{NoCheck: true}
	inv, err = Prepare(context.Background(), f.Host(), req)
	if err != nil {
		t.Fatalf("Prepare(NoCheck) error = %v", err)
	}
	sep := indexOfArg(inv.Args, "--")
	if !reflect.DeepEqual(inv.Args[sep+2:], []string{"--cleanbuild", "--log", "--nocheck"}) {
		t.Errorf("makepkg tail = %#v, want nocheck tail", inv.Args[sep+2:])
	}
}

func TestPrepareNetworkApprovalGate(t *testing.T) {
	t.Run("default no network does not call approver", func(t *testing.T) {
		f := newValidFakeHost()
		called := false
		req := validRequest()
		req.NetworkApprover = NetworkApproverFunc(func(context.Context, NetworkApprovalRequest) (bool, error) {
			called = true
			return true, nil
		})
		inv, err := Prepare(context.Background(), f.Host(), req)
		if err != nil {
			t.Fatalf("Prepare() error = %v", err)
		}
		if called {
			t.Errorf("approver called without AllowNetwork")
		}
		if inv.NetworkEnabled || !hasArg(inv.Args, "--unshare-net") {
			t.Errorf("default must keep network disabled")
		}
	})

	denied := []struct {
		name string
		req  func(Request) Request
	}{
		{
			name: "no tty",
			req: func(r Request) Request {
				r.TTY = TTYState{}
				r.NetworkApprover = NetworkApproverFunc(func(context.Context, NetworkApprovalRequest) (bool, error) { return true, nil })
				return r
			},
		},
		{
			name: "stdin not tty",
			req: func(r Request) Request {
				r.TTY = TTYState{Stdin: false, Stderr: true}
				r.NetworkApprover = NetworkApproverFunc(func(context.Context, NetworkApprovalRequest) (bool, error) { return true, nil })
				return r
			},
		},
		{
			name: "stderr not tty",
			req: func(r Request) Request {
				r.TTY = TTYState{Stdin: true, Stderr: false}
				r.NetworkApprover = NetworkApproverFunc(func(context.Context, NetworkApprovalRequest) (bool, error) { return true, nil })
				return r
			},
		},
		{
			name: "no-input",
			req: func(r Request) Request {
				r.NoInput = true
				r.TTY = TTYState{Stdin: true, Stderr: true}
				r.NetworkApprover = NetworkApproverFunc(func(context.Context, NetworkApprovalRequest) (bool, error) { return true, nil })
				return r
			},
		},
		{
			name: "nil approver",
			req: func(r Request) Request {
				r.TTY = TTYState{Stdin: true, Stderr: true}
				r.NetworkApprover = nil
				return r
			},
		},
		{
			name: "approver declines",
			req: func(r Request) Request {
				r.TTY = TTYState{Stdin: true, Stderr: true}
				r.NetworkApprover = NetworkApproverFunc(func(context.Context, NetworkApprovalRequest) (bool, error) { return false, nil })
				return r
			},
		},
		{
			name: "approver error",
			req: func(r Request) Request {
				r.TTY = TTYState{Stdin: true, Stderr: true}
				r.NetworkApprover = NetworkApproverFunc(func(context.Context, NetworkApprovalRequest) (bool, error) {
					return false, errors.New("prompt failed")
				})
				return r
			},
		},
	}
	for _, tc := range denied {
		t.Run(tc.name, func(t *testing.T) {
			f := newValidFakeHost()
			req := validRequest()
			req.AllowNetwork = true
			req = tc.req(req)
			_, err := Prepare(context.Background(), f.Host(), req)
			requireTypedError(t, err, ErrNetworkApprovalRequired, "consent.required", "build.network_approval_required", 5)
		})
	}

	t.Run("approver not called when tty missing", func(t *testing.T) {
		f := newValidFakeHost()
		called := false
		req := validRequest()
		req.AllowNetwork = true
		req.TTY = TTYState{Stdin: true, Stderr: false}
		req.NetworkApprover = NetworkApproverFunc(func(context.Context, NetworkApprovalRequest) (bool, error) {
			called = true
			return true, nil
		})
		_, err := Prepare(context.Background(), f.Host(), req)
		requireTypedError(t, err, ErrNetworkApprovalRequired, "consent.required", "build.network_approval_required", 5)
		if called {
			t.Errorf("approver was called without stdin+stderr TTYs")
		}
	})

	t.Run("approved network removes unshare-net", func(t *testing.T) {
		f := newValidFakeHost()
		var gotReq NetworkApprovalRequest
		called := 0
		req := validRequest()
		req.AllowNetwork = true
		req.TTY = TTYState{Stdin: true, Stderr: true}
		req.Pkgbase = testPkgbase
		req.Commit = testCommit
		req.NetworkApprover = NetworkApproverFunc(func(_ context.Context, r NetworkApprovalRequest) (bool, error) {
			called++
			gotReq = r
			return true, nil
		})
		inv, err := Prepare(context.Background(), f.Host(), req)
		if err != nil {
			t.Fatalf("Prepare(approved network) error = %v", err)
		}
		if called != 1 {
			t.Errorf("approver called %d times, want 1", called)
		}
		if gotReq.ConsentKind != ConsentKindAURBuildNetwork || gotReq.Pkgbase != testPkgbase || gotReq.Commit != testCommit {
			t.Errorf("approval request = %+v", gotReq)
		}
		if !inv.NetworkEnabled {
			t.Errorf("NetworkEnabled = false, want true")
		}
		if hasArg(inv.Args, "--unshare-net") {
			t.Errorf("approved network invocation still has --unshare-net")
		}
		for _, flag := range []string{"--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup", "--overlay-src", "--die-with-parent", "--seccomp"} {
			if !hasArg(inv.Args, flag) {
				t.Errorf("approved network invocation lost isolation flag %q", flag)
			}
		}
	})

	t.Run("config network true cannot be overridden by allow-network", func(t *testing.T) {
		f := newValidFakeHost()
		called := false
		req := validRequest()
		req.Config.Network = true
		req.AllowNetwork = true
		req.TTY = TTYState{Stdin: true, Stderr: true}
		req.NetworkApprover = NetworkApproverFunc(func(context.Context, NetworkApprovalRequest) (bool, error) {
			called = true
			return true, nil
		})
		_, err := Prepare(context.Background(), f.Host(), req)
		requireTypedError(t, err, ErrPolicyRefused, "policy.refused", "policy.refused", 5)
		if called {
			t.Errorf("approver called despite refused config network")
		}
	})

	t.Run("unsupported backend never calls approver", func(t *testing.T) {
		f := newValidFakeHost()
		called := false
		req := validRequest()
		req.Config.Backend = BackendNspawn
		req.AllowNetwork = true
		req.TTY = TTYState{Stdin: true, Stderr: true}
		req.NetworkApprover = NetworkApproverFunc(func(context.Context, NetworkApprovalRequest) (bool, error) {
			called = true
			return true, nil
		})
		_, err := Prepare(context.Background(), f.Host(), req)
		requireTypedError(t, err, ErrSandboxUnavailable, "sandbox.unavailable", "build.sandbox_unavailable", 3)
		if called {
			t.Errorf("approver called despite unsupported backend")
		}
	})

	t.Run("canceled context", func(t *testing.T) {
		f := newValidFakeHost()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := Prepare(ctx, f.Host(), validRequest())
		requireTypedError(t, err, ErrCanceled, "cancelled", "cancelled", 5)
	})

	t.Run("nil context", func(t *testing.T) {
		f := newValidFakeHost()
		_, err := Prepare(nil, f.Host(), validRequest())
		requireTypedError(t, err, ErrInvalidRequest, "policy.refused", "policy.refused", 5)
	})
}

type runnerCall struct {
	dir  string
	env  []string
	name string
	args []string
}

type fakeRunner struct {
	calls []runnerCall
	err   error
}

func (f *fakeRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) error {
	f.calls = append(f.calls, runnerCall{
		dir:  dir,
		env:  append([]string(nil), env...),
		name: name,
		args: append([]string(nil), args...),
	})
	return f.err
}

func TestBuildInjectedRunner(t *testing.T) {
	t.Run("success uses only fixed bwrap invocation", func(t *testing.T) {
		f := newValidFakeHost()
		r := &fakeRunner{}
		req := validRequest()
		if err := Build(context.Background(), r, f.Host(), req); err != nil {
			t.Fatalf("Build() error = %v", err)
		}
		if len(r.calls) != 1 {
			t.Fatalf("runner calls = %d, want 1", len(r.calls))
		}
		call := r.calls[0]
		if call.name != BwrapPath {
			t.Errorf("runner command = %q, want fixed %q", call.name, BwrapPath)
		}
		if call.dir != "/" {
			t.Errorf("runner dir = %q, want /", call.dir)
		}
		if !reflect.DeepEqual(call.env, BuildEnv()) {
			t.Errorf("runner env = %#v, want fixed allowlist", call.env)
		}
		wantArgs, err := SandboxArgs(testWorkDir, testOutDir, false)
		if err != nil {
			t.Fatalf("SandboxArgs() error = %v", err)
		}
		if !reflect.DeepEqual(call.args, wantArgs) {
			t.Errorf("runner args mismatch:\n got %#v\nwant %#v", call.args, wantArgs)
		}
		sep := indexOfArg(call.args, "--")
		if sep < 0 || call.args[sep+1] != MakepkgPath {
			t.Errorf("runner args do not execute fixed makepkg in sandbox")
		}
		if hasArg(call.args, "--install") || hasArg(call.args, "--syncdeps") || hasArg(call.args, "--noconfirm") {
			t.Errorf("runner args contain forbidden makepkg flag")
		}
	})

	t.Run("preflight failure never calls runner", func(t *testing.T) {
		f := newValidFakeHost()
		delete(f.lookPath, BwrapPath)
		r := &fakeRunner{}
		err := Build(context.Background(), r, f.Host(), validRequest())
		requireTypedError(t, err, ErrSandboxUnavailable, "sandbox.unavailable", "build.sandbox_unavailable", 3)
		if len(r.calls) != 0 {
			t.Errorf("runner called %d times on preflight failure; no host fallback allowed", len(r.calls))
		}
	})

	t.Run("network approval denial never calls runner", func(t *testing.T) {
		f := newValidFakeHost()
		r := &fakeRunner{}
		req := validRequest()
		req.AllowNetwork = true
		req.TTY = TTYState{Stdin: true, Stderr: true}
		req.NetworkApprover = NetworkApproverFunc(func(context.Context, NetworkApprovalRequest) (bool, error) {
			return false, nil
		})
		err := Build(context.Background(), r, f.Host(), req)
		requireTypedError(t, err, ErrNetworkApprovalRequired, "consent.required", "build.network_approval_required", 5)
		if len(r.calls) != 0 {
			t.Errorf("runner called %d times on denied network approval", len(r.calls))
		}
	})

	t.Run("runner failure maps to build.failed", func(t *testing.T) {
		f := newValidFakeHost()
		sentinel := errors.New("sandbox process failed")
		r := &fakeRunner{err: sentinel}
		err := Build(context.Background(), r, f.Host(), validRequest())
		typed := requireTypedError(t, err, ErrBuildFailed, "build.failed", "build.failed", 1)
		if !errors.Is(err, sentinel) {
			t.Errorf("build.failed error does not wrap runner cause")
		}
		if typed.Message == "" {
			t.Errorf("missing message")
		}
		if len(r.calls) != 1 {
			t.Errorf("runner calls = %d, want 1", len(r.calls))
		}
	})

	t.Run("nil runner and nil context", func(t *testing.T) {
		f := newValidFakeHost()
		err := Build(context.Background(), nil, f.Host(), validRequest())
		requireTypedError(t, err, ErrInvalidRequest, "policy.refused", "policy.refused", 5)
		r := &fakeRunner{}
		err = Build(nil, r, f.Host(), validRequest())
		requireTypedError(t, err, ErrInvalidRequest, "policy.refused", "policy.refused", 5)
		if len(r.calls) != 0 {
			t.Errorf("runner called with nil context")
		}
	})
}

func hasArg(args []string, target string) bool {
	return indexOfArg(args, target) >= 0
}

func indexOfArg(args []string, target string) int {
	for i, a := range args {
		if a == target {
			return i
		}
	}
	return -1
}

func hasPair(args []string, first, second string) bool {
	return hasSeq(args, first, second)
}

func hasSeq(args []string, seq ...string) bool {
	if len(seq) == 0 || len(seq) > len(args) {
		return false
	}
	for i := 0; i+len(seq) <= len(args); i++ {
		match := true
		for j := range seq {
			if args[i+j] != seq[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func TestPreflightRequirementsAndProvides(t *testing.T) {
	t.Run("explicit requirements are authoritative", func(t *testing.T) {
		f := newValidFakeHost()
		req := validRequest()
		req.BuildDeps = []string{"missing-legacy-dep"}
		req.Requirements = []Requirement{
			{Name: "gcc", Constraint: ">=13", Kind: "build", DeclaringPackage: testPkgbase},
		}
		if _, err := Preflight(f.Host(), req); err != nil {
			t.Fatalf("Preflight() error = %v", err)
		}
	})

	t.Run("provides satisfy requirements", func(t *testing.T) {
		f := newValidFakeHost()
		req := validRequest()
		req.Requirements = []Requirement{
			{Name: "virtual-dep", Kind: "build", DeclaringPackage: testPkgbase},
			{Name: "virtual-versioned", Constraint: ">=2", Kind: "check", DeclaringPackage: testPkgbase},
		}
		if _, err := Preflight(f.Host(), req); err != nil {
			t.Fatalf("Preflight() error = %v", err)
		}
	})

	t.Run("legacy version constraint is enforced", func(t *testing.T) {
		f := newValidFakeHost()
		req := validRequest()
		req.BuildDeps = []string{"gcc>=20"}
		req.Pkgbase = testPkgbase
		_, err := Preflight(f.Host(), req)
		typed := requireTypedError(t, err, ErrDependencyUnmet, "build.failed", "planner.build.dependency_unmet", 1)
		if len(typed.Unmet) != 1 {
			t.Fatalf("Unmet = %+v, want one issue", typed.Unmet)
		}
		issue := typed.Unmet[0]
		if issue.Name != "gcc" || issue.Constraint != ">=20" || issue.Kind != "build" || issue.DeclaringPackage != testPkgbase || issue.Reason != "version_unmet" {
			t.Errorf("Unmet[0] = %+v", issue)
		}
		if typed.Details["dependency"] != "gcc" || typed.Details["dependency_kind"] != "build" || typed.Details["pkgbase"] != testPkgbase {
			t.Errorf("legacy details = %+v", typed.Details)
		}
	})

	t.Run("unversioned provide cannot satisfy versioned dependency", func(t *testing.T) {
		f := newValidFakeHost()
		req := validRequest()
		req.Requirements = []Requirement{
			{Name: "virtual-dep", Constraint: ">=1", Kind: "build", DeclaringPackage: testPkgbase},
		}
		_, err := Preflight(f.Host(), req)
		typed := requireTypedError(t, err, ErrDependencyUnmet, "build.failed", "planner.build.dependency_unmet", 1)
		if len(typed.Unmet) != 1 || typed.Unmet[0].Reason != "version_unmet" {
			t.Fatalf("Unmet = %+v, want version_unmet", typed.Unmet)
		}
	})

	t.Run("invalid constraint reports invalid_version", func(t *testing.T) {
		f := newValidFakeHost()
		req := validRequest()
		req.Requirements = []Requirement{
			{Name: "gcc", Constraint: ">>1", Kind: "build", DeclaringPackage: testPkgbase},
		}
		_, err := Preflight(f.Host(), req)
		typed := requireTypedError(t, err, ErrDependencyUnmet, "build.failed", "planner.build.dependency_unmet", 1)
		if len(typed.Unmet) != 1 || typed.Unmet[0].Reason != "invalid_version" {
			t.Fatalf("Unmet = %+v, want invalid_version", typed.Unmet)
		}
	})

	t.Run("multiple unmet with declaring packages", func(t *testing.T) {
		f := newValidFakeHost()
		req := validRequest()
		req.Pkgbase = testPkgbase
		req.Requirements = []Requirement{
			{Name: "gcc", Constraint: ">=20", Kind: "build", DeclaringPackage: testPkgbase},
			{Name: "missing-check", Kind: "check", DeclaringPackage: testPkgbase},
			{Name: "bare-versioned", Kind: "build", DeclaringPackage: testPkgbase},
		}
		_, err := Preflight(f.Host(), req)
		typed := requireTypedError(t, err, ErrDependencyUnmet, "build.failed", "planner.build.dependency_unmet", 1)
		if len(typed.Unmet) != 3 {
			t.Fatalf("Unmet len = %d, want 3: %+v", len(typed.Unmet), typed.Unmet)
		}
		if typed.Unmet[0].Name != "bare-versioned" || typed.Unmet[1].Name != "gcc" || typed.Unmet[2].Name != "missing-check" {
			t.Errorf("Unmet order = %+v", typed.Unmet)
		}
		if !strings.Contains(typed.Message, "3 unmet") || !strings.Contains(typed.Message, "2 build") || !strings.Contains(typed.Message, "1 check") {
			t.Errorf("Message missing counts: %q", typed.Message)
		}
		if typed.Details["dependency"] != "bare-versioned" || typed.Details["dependency_kind"] != "build" || typed.Details["pkgbase"] != testPkgbase {
			t.Errorf("Details = %+v", typed.Details)
		}
		issues := DependencyIssues(err)
		if !reflect.DeepEqual(issues, typed.Unmet) {
			t.Errorf("DependencyIssues() = %+v, want %+v", issues, typed.Unmet)
		}
	})
}

func TestPreflightMalformedRootfsMetadataFailsClosed(t *testing.T) {
	dbDir := RootfsTemplatePath + RootfsPackageDBPath
	cases := []struct {
		name   string
		mutate func(*fakeHost)
	}{
		{
			name: "missing version",
			mutate: func(f *fakeHost) {
				f.addPackageDesc(dbDir+"/gcc-15-1/desc", "%NAME%\ngcc\n")
			},
		},
		{
			name: "missing name",
			mutate: func(f *fakeHost) {
				f.addPackageDesc(dbDir+"/gcc-15-1/desc", "%VERSION%\n15-1\n")
			},
		},
		{
			name: "invalid name",
			mutate: func(f *fakeHost) {
				f.addPackageDesc(dbDir+"/gcc-15-1/desc", "%NAME%\n../evil\n\n%VERSION%\n15-1\n")
			},
		},
		{
			name: "malformed provides",
			mutate: func(f *fakeHost) {
				f.addPackageDesc(dbDir+"/gcc-15-1/desc", "%NAME%\ngcc\n\n%VERSION%\n15-1\n\n%PROVIDES%\nbad name\n")
			},
		},
		{
			name: "desc symlink",
			mutate: func(f *fakeHost) {
				f.lstat[dbDir+"/gcc-15-1/desc"] = FileMeta{IsSymlink: true, Mode: fs.ModeSymlink | 0o644, Size: 10}
			},
		},
		{
			name: "desc directory",
			mutate: func(f *fakeHost) {
				f.lstat[dbDir+"/gcc-15-1/desc"] = FileMeta{IsDir: true, Mode: fs.ModeDir | 0o755}
			},
		},
		{
			name: "desc lstat oversized",
			mutate: func(f *fakeHost) {
				f.lstat[dbDir+"/gcc-15-1/desc"] = FileMeta{Mode: 0o644, Size: maxRootfsDescBytes + 1}
			},
		},
		{
			name: "desc read oversized",
			mutate: func(f *fakeHost) {
				f.files[dbDir+"/gcc-15-1/desc"] = []byte(strings.Repeat("a", maxRootfsDescBytes+1))
				f.lstat[dbDir+"/gcc-15-1/desc"] = FileMeta{Mode: 0o644, Size: 10}
			},
		},
		{
			name: "unsafe entry",
			mutate: func(f *fakeHost) {
				f.dirs[dbDir] = append(f.dirs[dbDir], "../escape")
			},
		},
		{
			name: "too many entries",
			mutate: func(f *fakeHost) {
				f.dirs[dbDir] = make([]string, maxRootfsPackageEntries+1)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newValidFakeHost()
			req := validRequest()
			req.BuildDeps = []string{"gcc"}
			tc.mutate(f)
			_, err := Preflight(f.Host(), req)
			typed := requireTypedError(t, err, ErrSandboxUnavailable, "sandbox.unavailable", "build.sandbox_unavailable", 3)
			if typed.Details["reason"] != "rootfs_metadata_invalid" {
				t.Errorf("Details[reason] = %q, want rootfs_metadata_invalid", typed.Details["reason"])
			}
		})
	}
}

func TestPrepareInvocationNoPreflightOrApproval(t *testing.T) {
	res := PreflightResult{
		Backend:        BackendBwrap,
		RootfsTemplate: RootfsTemplatePath,
		Capabilities:   allCaps(),
	}
	req := validRequest()
	req.MakepkgOptions = MakepkgOptions{NoCheck: true}
	req.AllowNetwork = true
	called := false
	req.NetworkApprover = NetworkApproverFunc(func(context.Context, NetworkApprovalRequest) (bool, error) {
		called = true
		return true, nil
	})

	inv, err := PrepareInvocation(res, req, true)
	if err != nil {
		t.Fatalf("PrepareInvocation() error = %v", err)
	}
	if called {
		t.Errorf("PrepareInvocation called NetworkApprover")
	}
	if !inv.NetworkEnabled {
		t.Errorf("NetworkEnabled = false, want true")
	}
	if hasArg(inv.Args, "--unshare-net") {
		t.Errorf("network-approved invocation still contains --unshare-net")
	}
	wantArgs, err := SandboxArgs(testWorkDir, testOutDir, true, MakepkgOptions{NoCheck: true})
	if err != nil {
		t.Fatalf("SandboxArgs() error = %v", err)
	}
	if !reflect.DeepEqual(inv.Args, wantArgs) {
		t.Errorf("Args mismatch:\n got %#v\nwant %#v", inv.Args, wantArgs)
	}
	if !reflect.DeepEqual(inv.Env, BuildEnv()) {
		t.Errorf("Env = %#v, want BuildEnv()", inv.Env)
	}
	if inv.Binary != BwrapPath || inv.Dir != "/" || inv.SeccompFD != SeccompFD || inv.Backend != BackendBwrap || inv.RootfsTemplate != RootfsTemplatePath {
		t.Errorf("unexpected invocation metadata: %+v", inv)
	}

	req.AllowNetwork = false
	inv, err = PrepareInvocation(res, req, false)
	if err != nil {
		t.Fatalf("PrepareInvocation(default network) error = %v", err)
	}
	if called {
		t.Errorf("PrepareInvocation called NetworkApprover without approval flag")
	}
	if inv.NetworkEnabled || !hasArg(inv.Args, "--unshare-net") {
		t.Errorf("default invocation must keep network disabled")
	}

	t.Run("config gates still validated", func(t *testing.T) {
		bad := validRequest()
		bad.Config.Network = true
		_, err := PrepareInvocation(res, bad, true)
		requireTypedError(t, err, ErrPolicyRefused, "policy.refused", "policy.refused", 5)

		bad = validRequest()
		bad.Config = Config{Backend: BackendPodman}
		_, err = PrepareInvocation(res, bad, false)
		requireTypedError(t, err, ErrSandboxUnavailable, "sandbox.unavailable", "build.sandbox_unavailable", 3)
	})
}
