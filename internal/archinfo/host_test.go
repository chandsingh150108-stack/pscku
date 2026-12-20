package archinfo

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const archOSRelease = `NAME="Arch Linux"
PRETTY_NAME="Arch Linux"
ID=arch
BUILD_ID=rolling
ANSI_COLOR="38;2;23;147;209"
HOME_URL="https://archlinux.org/"
DOCUMENTATION_URL="https://wiki.archlinux.org/"
SUPPORT_URL="https://bbs.archlinux.org/"
BUG_REPORT_URL="https://gitlab.archlinux.org/groups/archlinux/-/issues"
PRIVACY_POLICY_URL="https://terms.archlinux.org/docs/privacy-policy/"
LOGO=archlinux-logo
`

const pacmanVersionOutput = ` .--.                  Pacman v7.1.0 - libalpm v16.0.1
/ _.-' .-.  .-.  .-.   Copyright (C) 2006-2025 Pacman Development Team
\  '-. '-'  '-'  '-'   Copyright (C) 2002-2006 Judd Vinet
 '--'
`

const pacmanConfVersionOutput = "pacman-conf v1.0.0\n"

type fakeResponse struct {
	stdout string
	stderr string
	exit   int
	err    error
}

type invocation struct {
	name string
	args []string
}

type fixture struct {
	osRelease    []byte
	osErr        error
	kernel       string
	kernelErr    error
	merged       bool
	mergedErr    error
	systemd      bool
	systemdErr   error
	architecture string
	archErr      error
	missing      map[string]bool
	lookErr      map[string]error
	tools        map[string]fakeResponse
}

func baseFixture() fixture {
	return fixture{
		osRelease:    []byte(archOSRelease),
		kernel:       "7.3.8-arch1-1\n",
		merged:       true,
		systemd:      true,
		architecture: "x86_64",
		missing:      map[string]bool{},
		lookErr:      map[string]error{},
		tools: map[string]fakeResponse{
			"pacman":      {stdout: pacmanVersionOutput},
			"pacman-conf": {stdout: pacmanConfVersionOutput},
			"getconf":     {stdout: "glibc 2.44\n"},
		},
	}
}

func sourcesFrom(t *testing.T, fx fixture) (Sources, *[]invocation) {
	t.Helper()
	calls := &[]invocation{}
	src := Sources{
		ReadOSRelease: func() ([]byte, error) {
			if fx.osErr != nil {
				return nil, fx.osErr
			}
			return append([]byte(nil), fx.osRelease...), nil
		},
		ReadUnameRelease: func() (string, error) {
			return fx.kernel, fx.kernelErr
		},
		CheckMergedUSR: func() (bool, error) {
			return fx.merged, fx.mergedErr
		},
		CheckSystemd: func() (bool, error) {
			return fx.systemd, fx.systemdErr
		},
		ReadArchitecture: func() (string, error) {
			return fx.architecture, fx.archErr
		},
		LookPath: func(name string) (string, error) {
			if err, ok := fx.lookErr[name]; ok {
				return "", err
			}
			if fx.missing[name] {
				return "", errors.New("executable file not found in $PATH")
			}
			return "/usr/bin/" + name, nil
		},
		Runner: RunnerFunc(func(ctx context.Context, name string, args ...string) (CommandResult, error) {
			if ctx == nil {
				t.Fatalf("runner received nil context")
			}
			copied := append([]string(nil), args...)
			*calls = append(*calls, invocation{name: name, args: copied})
			resp, ok := fx.tools[name]
			if !ok {
				return CommandResult{ExitCode: 127}, errors.New("not found")
			}
			return CommandResult{Stdout: resp.stdout, Stderr: resp.stderr, ExitCode: resp.exit}, resp.err
		}),
	}
	return src, calls
}

func hasReason(info HostInfo, code string, severity Severity) bool {
	for _, r := range info.Reasons {
		if r.Code == code && r.Severity == severity {
			return true
		}
	}
	return false
}

func findReason(info HostInfo, code string) (Reason, bool) {
	for _, r := range info.Reasons {
		if r.Code == code {
			return r, true
		}
	}
	return Reason{}, false
}

func TestParseOSReleaseArchFixture(t *testing.T) {
	rel, err := ParseOSRelease([]byte(archOSRelease))
	if err != nil {
		t.Fatalf("ParseOSRelease: %v", err)
	}
	if rel.ID != "arch" || rel.BuildID != "rolling" {
		t.Fatalf("identity = %+v", rel)
	}
	if rel.Name != "Arch Linux" || rel.PrettyName != "Arch Linux" {
		t.Errorf("names = %q / %q", rel.Name, rel.PrettyName)
	}
	if rel.ANSIColor != "38;2;23;147;209" || rel.Logo != "archlinux-logo" {
		t.Errorf("extended fields = %+v", rel)
	}
	if rel.HomeURL != "https://archlinux.org/" || rel.PrivacyPolicyURL != "https://terms.archlinux.org/docs/privacy-policy/" {
		t.Errorf("urls = %+v", rel)
	}
	if len(rel.IDLike) != 0 || rel.Extra != nil {
		t.Errorf("unexpected ID_LIKE/Extra: %+v / %+v", rel.IDLike, rel.Extra)
	}
}

func TestParseOSReleaseQuotingEscapesCommentsAndBOM(t *testing.T) {
	input := "\ufeff# first comment\n" +
		"; second comment\r\n" +
		"\r\n" +
		"NAME='Arch Linux'\r\n" +
		"PRETTY_NAME=\"Arch \\\"Linux\\\" \\\\ Edition\"\r\n" +
		"ID=arch\r\n" +
		"ID_LIKE=\"arch linux\"\r\n" +
		"HOME_URL=https://archlinux.org/ # trailing comment\r\n" +
		"ESCAPED=Arch\\ Linux\r\n" +
		"EMPTY=\r\n" +
		"QUOTED_EMPTY=\"\"\r\n" +
		"ANSI_COLOR='38;2;23;147;209'\r\n" +
		"LITERAL_HASH=value#literal\r\n" +
		"CUSTOM_KEY=kept\r\n"

	rel, err := ParseOSRelease([]byte(input))
	if err != nil {
		t.Fatalf("ParseOSRelease: %v", err)
	}
	if rel.Name != "Arch Linux" {
		t.Errorf("NAME = %q", rel.Name)
	}
	if rel.PrettyName != `Arch "Linux" \ Edition` {
		t.Errorf("PRETTY_NAME = %q", rel.PrettyName)
	}
	if rel.ID != "arch" {
		t.Errorf("ID = %q", rel.ID)
	}
	if !reflect.DeepEqual(rel.IDLike, []string{"arch", "linux"}) {
		t.Errorf("ID_LIKE = %#v", rel.IDLike)
	}
	if rel.HomeURL != "https://archlinux.org/" {
		t.Errorf("HOME_URL = %q", rel.HomeURL)
	}
	if rel.ANSIColor != "38;2;23;147;209" {
		t.Errorf("ANSI_COLOR = %q", rel.ANSIColor)
	}
	if rel.Extra["ESCAPED"] != "Arch Linux" || rel.Extra["EMPTY"] != "" ||
		rel.Extra["QUOTED_EMPTY"] != "" || rel.Extra["LITERAL_HASH"] != "value#literal" ||
		rel.Extra["CUSTOM_KEY"] != "kept" {
		t.Errorf("Extra = %#v", rel.Extra)
	}
}

func TestParseOSReleaseMalformed(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{name: "missing equals", data: []byte("ID\n")},
		{name: "lowercase key", data: []byte("id=arch\n")},
		{name: "empty key", data: []byte("=arch\n")},
		{name: "leading whitespace", data: []byte(" ID=arch\n")},
		{name: "space before equals", data: []byte("ID =arch\n")},
		{name: "unterminated double quote", data: []byte("ID=\"arch\n")},
		{name: "unterminated single quote", data: []byte("ID='arch\n")},
		{name: "trailing after double quote", data: []byte("ID=\"arch\"junk\n")},
		{name: "comment without separator", data: []byte("ID=\"arch\"#junk\n")},
		{name: "trailing unquoted whitespace text", data: []byte("ID= arch\n")},
		{name: "duplicate key", data: []byte("ID=arch\nID=manjaro\n")},
		{name: "semicolon metacharacter", data: []byte("ID=arch;reboot\n")},
		{name: "dollar expansion syntax", data: []byte("ID=$HOME\n")},
		{name: "backtick", data: []byte("ID=`id`\n")},
		{name: "unterminated unquoted escape", data: []byte("ID=arch\\\n")},
		{name: "unterminated double quote escape", data: []byte("ID=\"arch\\")},
		{name: "NUL control", data: []byte("ID=ar\x00ch\n")},
		{name: "embedded CR control", data: []byte("ID=\"ar\rch\"\n")},
		{name: "invalid UTF-8", data: []byte{'I', 'D', '=', 0xff, '\n'}},
		{name: "overlong line", data: []byte("ID=\"" + strings.Repeat("a", MaxOSReleaseLineBytes) + "\"\n")},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseOSRelease(tc.data)
			if err == nil {
				t.Fatalf("expected error")
			}
			if !errors.Is(err, ErrInvalidOSRelease) {
				t.Fatalf("error = %v, want ErrInvalidOSRelease", err)
			}
		})
	}
}

func TestParseOSReleaseBounds(t *testing.T) {
	tooMany := make([]string, MaxOSReleaseLines+1)
	for i := range tooMany {
		tooMany[i] = "X=1"
	}
	if _, err := ParseOSRelease([]byte(strings.Join(tooMany, "\n"))); !errors.Is(err, ErrInvalidOSRelease) {
		t.Errorf("too many lines error = %v", err)
	}

	tooLarge := bytes.Repeat([]byte("#"), MaxOSReleaseBytes+1)
	if _, err := ParseOSRelease(tooLarge); !errors.Is(err, ErrOSReleaseTooLarge) {
		t.Errorf("oversized data error = %v", err)
	}

	if _, err := ParseOSReleaseReader(nil); err == nil {
		t.Errorf("nil reader accepted")
	}
	if _, err := ParseOSReleaseReader(bytes.NewReader(tooLarge)); !errors.Is(err, ErrOSReleaseTooLarge) {
		t.Errorf("oversized reader error = %v", err)
	}
	rel, err := ParseOSReleaseReader(strings.NewReader("ID=arch\n"))
	if err != nil || rel.ID != "arch" {
		t.Errorf("small reader = %+v, %v", rel, err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestParseOSReleaseReaderIOError(t *testing.T) {
	if _, err := ParseOSReleaseReader(failingReader{}); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("error = %v", err)
	}
}

func FuzzParseOSRelease(f *testing.F) {
	f.Add([]byte(archOSRelease))
	f.Add([]byte("ID=arch\nID_LIKE=\"arch linux\"\n"))
	f.Add([]byte("ID=\"unterminated"))
	f.Add([]byte("ID=arch;rm -rf /\n"))
	f.Add([]byte{0xef, 0xbb, 0xbf, 'I', 'D', '=', 'a', 'r', 'c', 'h', '\r', '\n'})
	f.Fuzz(func(t *testing.T, data []byte) {
		rel, err := ParseOSRelease(data)
		if err == nil {
			if len(rel.ID) > MaxOSReleaseBytes {
				t.Fatalf("unbounded ID")
			}
		}
	})
}

func TestCheckMergedUSR(t *testing.T) {
	newRoot := func(t *testing.T) string {
		t.Helper()
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "usr", "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, "usr", "lib"), 0o755); err != nil {
			t.Fatal(err)
		}
		links := map[string]string{
			"bin":   "usr/bin",
			"sbin":  "usr/bin",
			"lib":   "usr/lib",
			"lib64": "usr/lib",
		}
		for name, target := range links {
			if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}

	root := newRoot(t)
	ok, err := CheckMergedUSR(root)
	if err != nil || !ok {
		t.Fatalf("merged root = %v, %v", ok, err)
	}

	t.Run("missing lib64", func(t *testing.T) {
		root := newRoot(t)
		if err := os.Remove(filepath.Join(root, "lib64")); err != nil {
			t.Fatal(err)
		}
		if ok, err := CheckMergedUSR(root); err != nil || ok {
			t.Fatalf("got %v, %v", ok, err)
		}
	})

	t.Run("wrong target", func(t *testing.T) {
		root := newRoot(t)
		if err := os.Remove(filepath.Join(root, "bin")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("usr/lib", filepath.Join(root, "bin")); err != nil {
			t.Fatal(err)
		}
		if ok, err := CheckMergedUSR(root); err != nil || ok {
			t.Fatalf("got %v, %v", ok, err)
		}
	})

	t.Run("directory instead of symlink", func(t *testing.T) {
		root := newRoot(t)
		if err := os.Remove(filepath.Join(root, "sbin")); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(root, "sbin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if ok, err := CheckMergedUSR(root); err != nil || ok {
			t.Fatalf("got %v, %v", ok, err)
		}
	})

	t.Run("empty root", func(t *testing.T) {
		if _, err := CheckMergedUSR("  "); err == nil {
			t.Fatalf("expected error")
		}
	})
}

func TestVersionParsers(t *testing.T) {
	version, libalpm, err := ParsePacmanVersion(pacmanVersionOutput)
	if err != nil || version != "7.1.0" || libalpm != "16.0.1" {
		t.Fatalf("pacman version = %q, %q, %v", version, libalpm, err)
	}
	version, libalpm, err = ParsePacmanVersion("pacman 6.0.2\n")
	if err != nil || version != "6.0.2" || libalpm != "" {
		t.Fatalf("older pacman version = %q, %q, %v", version, libalpm, err)
	}
	if _, _, err := ParsePacmanVersion("!!!"); err == nil {
		t.Errorf("malformed pacman output accepted")
	}
	if _, _, err := ParsePacmanVersion(strings.Repeat("x", MaxToolOutputBytes+1)); err == nil {
		t.Errorf("oversized pacman output accepted")
	}

	confVersion, err := ParsePacmanConfVersion(pacmanConfVersionOutput)
	if err != nil || confVersion != "1.0.0" {
		t.Fatalf("pacman-conf version = %q, %v", confVersion, err)
	}
	confVersion, err = ParsePacmanConfVersion("v1.0.0\n")
	if err != nil || confVersion != "1.0.0" {
		t.Fatalf("bare pacman-conf version = %q, %v", confVersion, err)
	}
	confVersion, err = ParsePacmanConfVersion("pacman-conf 1.0.0\n")
	if err != nil || confVersion != "1.0.0" {
		t.Fatalf("unprefixed pacman-conf version = %q, %v", confVersion, err)
	}
	if _, err := ParsePacmanConfVersion("nonsense words\n"); err == nil {
		t.Errorf("malformed pacman-conf output accepted")
	}
	if _, err := ParsePacmanConfVersion(strings.Repeat("x", MaxToolOutputBytes+1)); err == nil {
		t.Errorf("oversized pacman-conf output accepted")
	}

	glibcVersion, err := ParseGLIBCVersion("glibc 2.44\n")
	if err != nil || glibcVersion != "2.44" {
		t.Fatalf("glibc version = %q, %v", glibcVersion, err)
	}
	if _, err := ParseGLIBCVersion("musl 1.2.5\n"); err == nil {
		t.Errorf("non-glibc output accepted")
	}
	if _, err := ParseGLIBCVersion(strings.Repeat("x", MaxToolOutputBytes+1)); err == nil {
		t.Errorf("oversized glibc output accepted")
	}
}

func TestCollectOfficialArch(t *testing.T) {
	src, calls := sourcesFrom(t, baseFixture())
	info := Collect(context.Background(), src)

	if info.Class != ClassArch || !info.Class.Supported() || info.Class.RequiresOptIn() {
		t.Fatalf("class = %q", info.Class)
	}
	if info.OSRelease.ID != "arch" || info.OSRelease.BuildID != "rolling" {
		t.Errorf("os-release = %+v", info.OSRelease)
	}
	if info.KernelRelease != "7.3.8-arch1-1" {
		t.Errorf("kernel = %q", info.KernelRelease)
	}
	if info.Architecture != "x86_64" {
		t.Errorf("architecture = %q", info.Architecture)
	}
	if !info.Features.Systemd || !info.Features.MergedUSR || !info.Features.X8664 || !info.Features.GLIBC || info.Features.GLIBCVersion != "2.44" {
		t.Errorf("features = %+v", info.Features)
	}
	if !info.Pacman.Available || info.Pacman.Path != "/usr/bin/pacman" || info.Pacman.Version != "7.1.0" || info.Pacman.LibalpmVersion != "16.0.1" {
		t.Errorf("pacman = %+v", info.Pacman)
	}
	if !info.PacmanConf.Available || info.PacmanConf.Path != "/usr/bin/pacman-conf" || info.PacmanConf.Version != "1.0.0" {
		t.Errorf("pacman-conf = %+v", info.PacmanConf)
	}
	if err := info.CompatibilityError(); err != nil {
		t.Errorf("CompatibilityError = %v", err)
	}
	if len(info.Errors()) != 0 {
		t.Errorf("errors = %+v", info.Errors())
	}
	if !hasReason(info, "host.arch", SeverityInfo) {
		t.Errorf("missing host.arch info reason: %+v", info.Reasons)
	}

	wantCalls := []invocation{
		{name: "pacman", args: []string{"--version"}},
		{name: "pacman-conf", args: []string{"--version"}},
		{name: "getconf", args: []string{"GNU_LIBC_VERSION"}},
	}
	if !reflect.DeepEqual(*calls, wantCalls) {
		t.Errorf("calls = %#v, want %#v", *calls, wantCalls)
	}
}

func TestCollectDeterministic(t *testing.T) {
	src, _ := sourcesFrom(t, baseFixture())
	first := Collect(context.Background(), src)
	second := Collect(nil, src)
	if !reflect.DeepEqual(first, second) {
		t.Errorf("results differ:\nfirst=%+v\nsecond=%+v", first, second)
	}
}

func TestCollectArchWarningsKeepCompatibility(t *testing.T) {
	fx := baseFixture()
	fx.missing["pacman-conf"] = true
	fx.systemd = false
	fx.architecture = "aarch64"
	fx.tools["getconf"] = fakeResponse{stdout: "musl 1.2.5\n"}
	fx.osRelease = []byte(strings.Replace(archOSRelease, "BUILD_ID=rolling", "BUILD_ID=snapshot-2026", 1))
	fx.kernelErr = errors.New("procfs unavailable")

	src, _ := sourcesFrom(t, fx)
	info := Collect(context.Background(), src)

	if info.Class != ClassArch {
		t.Fatalf("class = %q", info.Class)
	}
	if info.Features.Systemd || info.Features.X8664 || info.Features.GLIBC || info.Features.GLIBCVersion != "" {
		t.Errorf("features = %+v", info.Features)
	}
	if !info.Features.MergedUSR {
		t.Errorf("MergedUSR unexpectedly false")
	}
	if info.PacmanConf.Available {
		t.Errorf("pacman-conf unexpectedly available")
	}
	if info.KernelRelease != "" {
		t.Errorf("kernel release = %q", info.KernelRelease)
	}
	for _, want := range []string{
		"tool.pacman_conf_missing",
		"feature.systemd_missing",
		"feature.non_x86_64",
		"feature.glibc_unavailable",
		"os_release.build_id_non_rolling",
		"kernel_release.unavailable",
	} {
		if !hasReason(info, want, SeverityWarning) {
			t.Errorf("missing warning %s in %+v", want, info.Reasons)
		}
	}
	if err := info.CompatibilityError(); err != nil {
		t.Errorf("warnings should not fail compatibility: %v", err)
	}
}

func TestCollectArchMissingLayoutOrTool(t *testing.T) {
	t.Run("unmerged usr", func(t *testing.T) {
		fx := baseFixture()
		fx.merged = false
		src, _ := sourcesFrom(t, fx)
		info := Collect(context.Background(), src)
		if info.Class != ClassUnsupported {
			t.Fatalf("class = %q", info.Class)
		}
		if info.Features.MergedUSR {
			t.Errorf("MergedUSR = true")
		}
		if !hasReason(info, "layout.unmerged_usr", SeverityError) || !hasReason(info, "host.unsupported", SeverityError) {
			t.Errorf("reasons = %+v", info.Reasons)
		}
		err := info.CompatibilityError()
		if err == nil || !errors.Is(err, ErrUnsupportedHost) {
			t.Fatalf("CompatibilityError = %v", err)
		}
		var compat *CompatibilityError
		if !errors.As(err, &compat) || compat.Class != ClassUnsupported || len(compat.Reasons) == 0 {
			t.Errorf("compat error = %#v", compat)
		}
	})

	t.Run("merged checker error", func(t *testing.T) {
		fx := baseFixture()
		fx.mergedErr = errors.New("permission denied")
		src, _ := sourcesFrom(t, fx)
		info := Collect(context.Background(), src)
		if info.Class != ClassUnsupported || !hasReason(info, "probe.merged_usr_failed", SeverityError) {
			t.Errorf("class/reasons = %q %+v", info.Class, info.Reasons)
		}
	})

	t.Run("missing pacman", func(t *testing.T) {
		fx := baseFixture()
		fx.missing["pacman"] = true
		src, calls := sourcesFrom(t, fx)
		info := Collect(context.Background(), src)
		if info.Class != ClassUnsupported {
			t.Fatalf("class = %q", info.Class)
		}
		if info.Pacman.Available || info.Pacman.Version != "" {
			t.Errorf("pacman = %+v", info.Pacman)
		}
		if !hasReason(info, "tool.pacman_missing", SeverityError) {
			t.Errorf("reasons = %+v", info.Reasons)
		}
		for _, call := range *calls {
			if call.name == "pacman" {
				t.Errorf("missing pacman was executed: %#v", call)
			}
		}
	})
}

func TestCollectToolProbeFailures(t *testing.T) {
	t.Run("unparsed pacman version", func(t *testing.T) {
		fx := baseFixture()
		fx.tools["pacman"] = fakeResponse{stdout: "not a version banner\n"}
		src, _ := sourcesFrom(t, fx)
		info := Collect(context.Background(), src)
		if info.Class != ClassArch {
			t.Fatalf("class = %q", info.Class)
		}
		if !info.Pacman.Available || info.Pacman.Version != "" {
			t.Errorf("pacman = %+v", info.Pacman)
		}
		if !hasReason(info, "tool.pacman_version_unparsed", SeverityWarning) {
			t.Errorf("reasons = %+v", info.Reasons)
		}
		if err := info.CompatibilityError(); err != nil {
			t.Errorf("unexpected compatibility error: %v", err)
		}
	})

	t.Run("failed pacman version probe", func(t *testing.T) {
		fx := baseFixture()
		fx.tools["pacman"] = fakeResponse{exit: 1, stderr: "denied", err: errors.New("exit status 1")}
		src, _ := sourcesFrom(t, fx)
		info := Collect(context.Background(), src)
		if info.Class != ClassArch {
			t.Fatalf("class = %q", info.Class)
		}
		if !info.Pacman.Available || info.Pacman.Version != "" {
			t.Errorf("pacman = %+v", info.Pacman)
		}
		if !hasReason(info, "tool.pacman_version_failed", SeverityWarning) {
			t.Errorf("reasons = %+v", info.Reasons)
		}
	})

	t.Run("no runner configured", func(t *testing.T) {
		fx := baseFixture()
		src, _ := sourcesFrom(t, fx)
		src.Runner = nil
		info := Collect(context.Background(), src)
		if info.Class != ClassArch {
			t.Fatalf("class = %q", info.Class)
		}
		if !info.Pacman.Available || info.Pacman.Version != "" {
			t.Errorf("pacman = %+v", info.Pacman)
		}
		for _, want := range []string{
			"tool.pacman_version_unavailable",
			"tool.pacman_conf_version_unavailable",
			"feature.glibc_unavailable",
		} {
			if !hasReason(info, want, SeverityWarning) {
				t.Errorf("missing warning %s in %+v", want, info.Reasons)
			}
		}
	})
}

func TestCollectDerivatives(t *testing.T) {
	manjaro := []byte("NAME=\"Manjaro\"\nID=manjaro\nID_LIKE=arch\n")

	t.Run("arch derivative", func(t *testing.T) {
		fx := baseFixture()
		fx.osRelease = manjaro
		fx.systemd = false
		src, _ := sourcesFrom(t, fx)
		info := Collect(context.Background(), src)
		if info.Class != ClassDerivative || info.Class.Supported() || !info.Class.RequiresOptIn() {
			t.Fatalf("class = %q", info.Class)
		}
		if !hasReason(info, "host.derivative", SeverityWarning) {
			t.Errorf("reasons = %+v", info.Reasons)
		}
		if !hasReason(info, "feature.systemd_missing", SeverityWarning) {
			t.Errorf("missing systemd warning: %+v", info.Reasons)
		}
		if err := info.CompatibilityError(); err != nil {
			t.Errorf("warnings should not fail compatibility: %v", err)
		}
	})

	t.Run("case-insensitive ID_LIKE", func(t *testing.T) {
		fx := baseFixture()
		fx.osRelease = []byte("ID=EndeavourOS\nID_LIKE=\"ARCH\"\n")
		src, _ := sourcesFrom(t, fx)
		info := Collect(context.Background(), src)
		if info.Class != ClassDerivative {
			t.Fatalf("class = %q", info.Class)
		}
	})

	t.Run("derivative unmerged layout", func(t *testing.T) {
		fx := baseFixture()
		fx.osRelease = manjaro
		fx.merged = false
		src, _ := sourcesFrom(t, fx)
		info := Collect(context.Background(), src)
		if info.Class != ClassUnsupported {
			t.Fatalf("class = %q", info.Class)
		}
		if !hasReason(info, "layout.unmerged_usr", SeverityError) || !hasReason(info, "host.unsupported", SeverityError) {
			t.Errorf("reasons = %+v", info.Reasons)
		}
		if err := info.CompatibilityError(); err == nil || !errors.Is(err, ErrUnsupportedHost) {
			t.Errorf("CompatibilityError = %v", err)
		}
	})

	t.Run("derivative missing pacman", func(t *testing.T) {
		fx := baseFixture()
		fx.osRelease = manjaro
		fx.missing["pacman"] = true
		src, _ := sourcesFrom(t, fx)
		info := Collect(context.Background(), src)
		if info.Class != ClassUnsupported || !hasReason(info, "tool.pacman_missing", SeverityError) {
			t.Errorf("class/reasons = %q %+v", info.Class, info.Reasons)
		}
	})
}

func TestCollectNonArchAndUntrusted(t *testing.T) {
	t.Run("non-arch without pacman", func(t *testing.T) {
		fx := baseFixture()
		fx.osRelease = []byte("NAME=Fedora\nID=fedora\nID_LIKE=\"fedora\"\n")
		fx.missing["pacman"] = true
		fx.missing["pacman-conf"] = true
		src, _ := sourcesFrom(t, fx)
		info := Collect(context.Background(), src)
		if info.Class != ClassUnsupported {
			t.Fatalf("class = %q", info.Class)
		}
		if !hasReason(info, "host.unsupported", SeverityError) || !hasReason(info, "tool.pacman_missing", SeverityError) {
			t.Errorf("reasons = %+v", info.Reasons)
		}
		r, _ := findReason(info, "host.unsupported")
		if !strings.Contains(r.Message, "fedora") {
			t.Errorf("host.unsupported message = %q", r.Message)
		}
		err := info.CompatibilityError()
		if err == nil || !errors.Is(err, ErrUnsupportedHost) {
			t.Errorf("CompatibilityError = %v", err)
		}
	})

	t.Run("untrusted arch-like with pacman tools", func(t *testing.T) {
		fx := baseFixture()
		fx.osRelease = []byte("NAME=Alpine\nID=alpine\n")
		src, _ := sourcesFrom(t, fx)
		info := Collect(context.Background(), src)
		if info.Class != ClassUntrusted || info.Class.Supported() || !info.Class.RequiresOptIn() {
			t.Fatalf("class = %q", info.Class)
		}
		if !hasReason(info, "host.untrusted", SeverityWarning) {
			t.Errorf("reasons = %+v", info.Reasons)
		}
		if err := info.CompatibilityError(); err != nil {
			t.Errorf("untrusted warning should not fail compatibility: %v", err)
		}
	})

	t.Run("non-arch pacman without pacman-conf", func(t *testing.T) {
		fx := baseFixture()
		fx.osRelease = []byte("ID=alpine\n")
		fx.missing["pacman-conf"] = true
		src, _ := sourcesFrom(t, fx)
		info := Collect(context.Background(), src)
		if info.Class != ClassUnsupported {
			t.Fatalf("class = %q", info.Class)
		}
		if !hasReason(info, "tool.pacman_conf_missing", SeverityError) || !hasReason(info, "host.unsupported", SeverityError) {
			t.Errorf("reasons = %+v", info.Reasons)
		}
	})

	t.Run("non-arch unmerged layout", func(t *testing.T) {
		fx := baseFixture()
		fx.osRelease = []byte("ID=alpine\n")
		fx.merged = false
		src, _ := sourcesFrom(t, fx)
		info := Collect(context.Background(), src)
		if info.Class != ClassUnsupported || !hasReason(info, "layout.unmerged_usr", SeverityError) {
			t.Errorf("class/reasons = %q %+v", info.Class, info.Reasons)
		}
	})
}

func TestCollectOSReleaseFailures(t *testing.T) {
	t.Run("missing file", func(t *testing.T) {
		fx := baseFixture()
		fx.osErr = errors.New("open /etc/os-release: no such file")
		src, _ := sourcesFrom(t, fx)
		info := Collect(context.Background(), src)
		if info.Class != ClassUnsupported {
			t.Fatalf("class = %q", info.Class)
		}
		if !hasReason(info, "os_release.unavailable", SeverityError) || !hasReason(info, "host.unsupported", SeverityError) {
			t.Errorf("reasons = %+v", info.Reasons)
		}
	})

	t.Run("malformed file", func(t *testing.T) {
		fx := baseFixture()
		fx.osRelease = []byte("ID=\"unterminated\n")
		src, _ := sourcesFrom(t, fx)
		info := Collect(context.Background(), src)
		if info.Class != ClassUnsupported {
			t.Fatalf("class = %q", info.Class)
		}
		if !hasReason(info, "os_release.invalid", SeverityError) || !hasReason(info, "host.unsupported", SeverityError) {
			t.Errorf("reasons = %+v", info.Reasons)
		}
	})

	t.Run("empty ID", func(t *testing.T) {
		fx := baseFixture()
		fx.osRelease = []byte("NAME=Unknown\n")
		src, _ := sourcesFrom(t, fx)
		info := Collect(context.Background(), src)
		if info.Class != ClassUnsupported {
			t.Fatalf("class = %q", info.Class)
		}
		if !hasReason(info, "os_release.id_missing", SeverityError) || !hasReason(info, "host.unsupported", SeverityError) {
			t.Errorf("reasons = %+v", info.Reasons)
		}
	})

	t.Run("probe failures are isolated", func(t *testing.T) {
		fx := baseFixture()
		fx.systemdErr = errors.New("stat failed")
		fx.archErr = errors.New("arch failed")
		fx.kernel = "bad\x01kernel"
		src, _ := sourcesFrom(t, fx)
		info := Collect(context.Background(), src)
		if info.Class != ClassArch {
			t.Fatalf("class = %q", info.Class)
		}
		for _, want := range []string{
			"feature.systemd_unavailable",
			"feature.architecture_unavailable",
			"kernel_release.invalid",
		} {
			if !hasReason(info, want, SeverityWarning) {
				t.Errorf("missing warning %s in %+v", want, info.Reasons)
			}
		}
		if info.KernelRelease != "" || info.Architecture != "" || info.Features.X8664 {
			t.Errorf("invalid probes leaked into info: %+v", info)
		}
	})

	t.Run("invalid architecture text", func(t *testing.T) {
		fx := baseFixture()
		fx.architecture = "x86_64 extra"
		src, _ := sourcesFrom(t, fx)
		info := Collect(context.Background(), src)
		if !hasReason(info, "feature.architecture_invalid", SeverityWarning) || info.Architecture != "" {
			t.Errorf("info/reasons = %+v %+v", info, info.Reasons)
		}
	})
}

func TestCollectNoSourcesNeverTouchesHost(t *testing.T) {
	// On an Arch host, any accidental fallback to DefaultSources would classify
	// this as ClassArch. It must remain unsupported and report missing probes.
	info := Collect(context.Background(), Sources{})
	if info.Class != ClassUnsupported {
		t.Fatalf("class = %q", info.Class)
	}
	for _, want := range []string{
		"probe.os_release_unavailable",
		"probe.merged_usr_unavailable",
		"probe.kernel_release_unavailable",
		"probe.systemd_unavailable",
		"probe.architecture_unavailable",
	} {
		if !hasReason(info, want, SeverityError) && !hasReason(info, want, SeverityWarning) {
			t.Errorf("missing probe reason %s in %+v", want, info.Reasons)
		}
	}
	if info.Pacman.Available || info.PacmanConf.Available {
		t.Errorf("tools unexpectedly available: %+v %+v", info.Pacman, info.PacmanConf)
	}
}
