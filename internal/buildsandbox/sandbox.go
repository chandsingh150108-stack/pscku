// Package buildsandbox implements the fixed, unprivileged v1 AUR build sandbox
// policy and command construction.
//
// The package is deliberately pure and injectable: host capability and
// filesystem checks use an injected Host, external execution uses an injected
// Runner, and interactive network approval uses an injected NetworkApprover.
// It never invokes bwrap, makepkg, a shell, or the network itself. The fixed
// policy is:
//
//   - backend is always the fixed /usr/bin/bwrap executable;
//   - the rootfs template is the fixed /usr/lib/pscku/buildroot directory and
//     is mounted through a fresh writable overlay;
//   - private HOME, TMPDIR, /run, /work, and /out are created per invocation;
//   - host home, /root, /run, host sockets, host devices, and the host network
//     are not exposed by default;
//   - the child environment is built from a fixed allowlist and bwrap clears
//     the inherited environment;
//   - makepkg only receives the baseline --cleanbuild --log flags and optional
//     --nocheck; install, sync-dependency, auto-confirm, and integrity-bypass
//     flags are not representable and are rejected by validation;
//   - network access is disabled with --unshare-net unless the per-invocation
//     --allow-network request is explicitly approved by an interactive
//     stdin+stderr TTY NetworkApprover;
//   - recognized config keys fail closed: nspawn/podman backends are
//     unsupported (sandbox.unavailable, exit 3), aur.build.network=true is
//     policy.refused (exit 5), and aur.build.install_after_build=true is
//     policy.install_after_build_unsupported (exit 5).
//
// Production callers construct DefaultHost() and an ExecRunner-like Runner;
// tests inject fakes and never run bwrap or makepkg.
package buildsandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// BackendBwrap is the only supported v1 build backend.
	BackendBwrap Backend = "bwrap"
	// BackendNspawn is recognized by config but unsupported in v1.
	BackendNspawn Backend = "nspawn"
	// BackendPodman is recognized by config but unsupported in v1.
	BackendPodman Backend = "podman"

	// BwrapPath is the fixed bubblewrap executable path. No configurable
	// executable path is accepted.
	BwrapPath = "/usr/bin/bwrap"
	// MakepkgPath is the fixed makepkg path inside the sandbox rootfs.
	MakepkgPath = "/usr/bin/makepkg"
	// RootfsTemplatePath is the fixed administrator-provisioned rootfs
	// template path. It must be an immutable template provisioned outside the
	// build with all required build/check dependencies.
	RootfsTemplatePath = "/usr/lib/pscku/buildroot"
	// RootfsPackageDBPath is the package database directory inside the fixed
	// rootfs template.
	RootfsPackageDBPath = "/var/lib/pacman/local"
	// MakepkgConfPath is the controlled makepkg.conf path inside the rootfs.
	MakepkgConfPath = "/etc/makepkg.conf"

	// Fixed paths inside the sandbox.
	SandboxWorkDir   = "/work"
	SandboxHomeDir   = "/home/builder"
	SandboxTmpDir    = "/tmp"
	SandboxOutputDir = "/out"
	SandboxRunDir    = "/run"
	SandboxHostname  = "pscku-build"

	// SeccompFD is the fixed file descriptor passed to bwrap --seccomp. The
	// runner must provide the compiled cBPF filter on this descriptor.
	SeccompFD = 3

	// Fixed tmpfs limits applied before the corresponding --tmpfs arguments.
	TmpfsLimitBytes = 512 << 20 // 512 MiB for private /tmp
	HomeLimitBytes  = 64 << 20  // 64 MiB for private HOME
	RunLimitBytes   = 16 << 20  // 16 MiB for private /run

	// ConsentKindAURBuildNetwork is the consent record kind for a per-build
	// network approval.
	ConsentKindAURBuildNetwork = "AUR_BUILD_NETWORK"

	maxErrorCauseBytes = 256
	maxArgEchoBytes    = 96
)

// Sentinel error kinds. Typed errors returned by this package match one of
// these via errors.Is and also carry a documented CLI code and exit status.
var (
	ErrConfig                       = errors.New("buildsandbox: invalid config")
	ErrSandboxUnavailable           = errors.New("buildsandbox: sandbox unavailable")
	ErrPolicyRefused                = errors.New("buildsandbox: policy refused")
	ErrInstallAfterBuildUnsupported = errors.New("buildsandbox: install after build unsupported")
	ErrNetworkApprovalRequired      = errors.New("buildsandbox: network approval required")
	ErrForbiddenMakepkgArg          = errors.New("buildsandbox: forbidden makepkg argument")
	ErrDependencyUnmet              = errors.New("buildsandbox: build dependency unmet")
	ErrInvalidRequest               = errors.New("buildsandbox: invalid build request")
	ErrBuildFailed                  = errors.New("buildsandbox: build failed")
	ErrCanceled                     = errors.New("buildsandbox: canceled")
)

// Error is the typed error returned by this package.
//
// Code is the canonical CLI error code (for example "sandbox.unavailable",
// "policy.refused", "consent.required", "config.enum", or "build.failed").
// Diagnostic is the stage diagnostic code where the contract defines one.
type Error struct {
	Kind       error
	Code       string
	Diagnostic string
	Message    string
	Details    map[string]string
	Unmet      []UnmetDependency
	Err        error
}

// Error implements error without exposing unbounded or control-laden text.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	msg := e.Message
	if msg == "" {
		if e.Kind != nil {
			msg = e.Kind.Error()
		} else {
			msg = "error"
		}
	}
	var b strings.Builder
	b.WriteString("buildsandbox: ")
	b.WriteString(sanitizeText(msg, maxErrorCauseBytes))
	if e.Code != "" {
		b.WriteString(" [")
		b.WriteString(e.Code)
		b.WriteByte(']')
	}
	if e.Err != nil {
		b.WriteString(": ")
		b.WriteString(sanitizeText(e.Err.Error(), maxErrorCauseBytes))
	}
	return b.String()
}

// Unwrap exposes the wrapped cause.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Is matches this error's typed Kind, wrapping kind, or underlying cause.
func (e *Error) Is(target error) bool {
	if e == nil || target == nil {
		return false
	}
	if e.Kind == target {
		return true
	}
	if e.Kind != nil && errors.Is(e.Kind, target) {
		return true
	}
	return e.Err != nil && errors.Is(e.Err, target)
}

// ExitCode returns the canonical CLI exit status for this error's code.
func (e *Error) ExitCode() int {
	if e == nil {
		return 0
	}
	return exitCodeFor(e.Code)
}

// CodeOf returns the documented code of err, or "" if err is not a typed
// buildsandbox error.
func CodeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// DiagnosticOf returns the stage diagnostic of err, or "" if err is not a
// typed buildsandbox error.
func DiagnosticOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Diagnostic
	}
	return ""
}

func exitCodeFor(code string) int {
	switch code {
	case "sandbox.unavailable", "config.enum", "config.type", "config.unknown_key",
		"config.syntax", "config.duplicate_key":
		return 3
	case "policy.refused", "policy.install_after_build_unsupported",
		"consent.required", "cancelled":
		return 5
	case "build.failed":
		return 1
	default:
		return 1
	}
}

// Backend identifies a build backend. The config schema accepts bwrap, nspawn,
// and podman; only bwrap is supported in v1.
type Backend string

// Config is the recognized aur.build configuration table.
type Config struct {
	Backend           Backend
	Network           bool
	InstallAfterBuild bool
}

// DefaultConfig returns the safe v1 defaults: fixed bwrap backend, no build
// network, and no automatic installation after build.
func DefaultConfig() Config {
	return Config{Backend: BackendBwrap}
}

// ValidateConfig validates schema enum values only. It does not perform the
// semantic fail-closed checks (unsupported backend, network, install after
// build); use CheckConfig for those.
func ValidateConfig(c Config) error {
	switch c.Backend {
	case BackendBwrap, BackendNspawn, BackendPodman:
		return nil
	default:
		return configError("config.enum", "aur.build.backend must be one of bwrap, nspawn, podman", nil)
	}
}

// CheckConfig validates the config and fails closed for recognized but
// disallowed effective values:
//
//   - nspawn/podman: sandbox.unavailable (exit 3, diagnostic
//     build.sandbox_unavailable) because v1 supports only fixed bwrap;
//   - network=true: policy.refused (exit 5); network requires per-invocation
//     --allow-network plus interactive approval;
//   - install_after_build=true: policy.install_after_build_unsupported (exit 5).
func CheckConfig(c Config) error {
	if err := ValidateConfig(c); err != nil {
		return err
	}
	if c.Backend != BackendBwrap {
		return sandboxUnavailableError(
			fmt.Sprintf("build backend %q is recognized but unsupported in v1; fixed bwrap is required", string(c.Backend)),
			nil,
		)
	}
	if c.Network {
		return &Error{
			Kind:       ErrPolicyRefused,
			Code:       "policy.refused",
			Diagnostic: "policy.refused",
			Message:    "aur.build.network=true is refused in v1; network builds require per-invocation --allow-network with interactive approval",
		}
	}
	if c.InstallAfterBuild {
		return &Error{
			Kind:       ErrInstallAfterBuildUnsupported,
			Code:       "policy.install_after_build_unsupported",
			Diagnostic: "policy.install_after_build_unsupported",
			Message:    "aur.build.install_after_build=true is not supported in v1; installation is always a separate explicit step",
		}
	}
	return nil
}

// DecodeConfig strictly decodes a JSON object representing the aur.build
// configuration table. It accepts only backend (string), network (bool), and
// install_after_build (bool). Unknown keys, duplicate keys, null, wrong types,
// invalid UTF-8/BOM, malformed JSON, trailing data, and invalid enum values
// return typed config errors. Missing fields use safe defaults.
func DecodeConfig(data []byte) (Config, error) {
	cfg := DefaultConfig()
	if len(data) == 0 {
		return Config{}, configError("config.syntax", "aur.build config is empty", nil)
	}
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return Config{}, configError("config.syntax", "aur.build config must not contain a BOM", nil)
	}
	if !utf8.Valid(data) {
		return Config{}, configError("config.syntax", "aur.build config is not valid UTF-8", nil)
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return Config{}, configError("config.syntax", "invalid aur.build config JSON", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return Config{}, configError("config.type", "aur.build config must be a JSON object", nil)
	}

	seen := make(map[string]bool)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return Config{}, configError("config.syntax", "invalid aur.build config JSON", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return Config{}, configError("config.syntax", "invalid aur.build config key", nil)
		}
		if seen[key] {
			return Config{}, configError("config.duplicate_key", "duplicate aur.build config key", nil)
		}
		seen[key] = true

		valTok, err := dec.Token()
		if err != nil {
			return Config{}, configError("config.syntax", "invalid aur.build config value", err)
		}
		switch key {
		case "backend":
			s, ok := valTok.(string)
			if !ok {
				return Config{}, configError("config.type", "aur.build.backend must be a string", nil)
			}
			cfg.Backend = Backend(s)
		case "network":
			b, ok := valTok.(bool)
			if !ok {
				return Config{}, configError("config.type", "aur.build.network must be a boolean", nil)
			}
			cfg.Network = b
		case "install_after_build":
			b, ok := valTok.(bool)
			if !ok {
				return Config{}, configError("config.type", "aur.build.install_after_build must be a boolean", nil)
			}
			cfg.InstallAfterBuild = b
		default:
			return Config{}, configError("config.unknown_key", "unknown aur.build config key", nil)
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return Config{}, configError("config.syntax", "invalid aur.build config JSON", err)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return Config{}, configError("config.syntax", "invalid aur.build config JSON", nil)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Config{}, configError("config.syntax", "trailing data after aur.build config object", err)
	}
	if err := ValidateConfig(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// MakepkgOptions selects the small closed set of additive safe makepkg flags.
type MakepkgOptions struct {
	NoCheck bool // --nocheck
}

// MakepkgArgs returns the fixed safe makepkg argument list: --cleanbuild --log,
// plus --nocheck only when explicitly requested. It always returns a fresh
// slice and never emits --install, --syncdeps, --noconfirm, integrity-bypass,
// dependency-bypass, architecture-bypass, or arbitrary configuration flags.
func MakepkgArgs(opts ...MakepkgOptions) []string {
	var o MakepkgOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	args := []string{"--cleanbuild", "--log"}
	if o.NoCheck {
		args = append(args, "--nocheck")
	}
	return args
}

var allowedMakepkgArgs = map[string]struct{}{
	"--cleanbuild": {},
	"--log":        {},
	"--nocheck":    {},
}

// ValidateMakepkgArgs rejects any makepkg argument outside the closed allowlist
// (including --install, --syncdeps, --noconfirm, --skipinteg, --skipchecksums,
// --skippgpcheck, --nodeps, --force, --ignorearch, --config, and raw options).
func ValidateMakepkgArgs(args []string) error {
	seen := make(map[string]bool, len(args))
	for _, arg := range args {
		if _, ok := allowedMakepkgArgs[arg]; !ok {
			return &Error{
				Kind:       ErrForbiddenMakepkgArg,
				Code:       "policy.refused",
				Diagnostic: "policy.refused",
				Message:    fmt.Sprintf("makepkg argument %q is not allowed in the fixed sandbox build", sanitizeText(arg, maxArgEchoBytes)),
			}
		}
		if seen[arg] {
			return &Error{
				Kind:       ErrForbiddenMakepkgArg,
				Code:       "policy.refused",
				Diagnostic: "policy.refused",
				Message:    fmt.Sprintf("duplicate makepkg argument %q is not allowed", arg),
			}
		}
		seen[arg] = true
	}
	return nil
}

// BuildEnv returns a fresh copy of the fixed sandbox child environment. It
// never reads the caller's environment: HOME and TMPDIR are private sandbox
// paths, PATH and locale are fixed, outputs go to dedicated /out paths, and the
// controlled rootfs makepkg.conf is selected.
func BuildEnv() []string {
	return []string{
		"HOME=" + SandboxHomeDir,
		"TMPDIR=" + SandboxTmpDir,
		"PATH=/usr/bin",
		"LC_ALL=C",
		"LANG=C",
		"PWD=" + SandboxWorkDir,
		"PKGDEST=" + SandboxOutputDir,
		"SRCPKGDEST=" + SandboxOutputDir,
		"LOGDEST=" + SandboxOutputDir,
		"SRCDEST=" + SandboxWorkDir + "/src",
		"BUILDDIR=" + SandboxWorkDir + "/build",
		"MAKEPKG_CONF=" + MakepkgConfPath,
	}
}

// SandboxArgs constructs the fixed bwrap argument vector for a fresh private
// workspace and output directory. networkApproved must be true only after the
// per-invocation interactive approval in Prepare; it removes --unshare-net,
// yielding the documented reduced network isolation mode. All other isolation
// flags are fixed and never include --unshare-*-try or --unshare-all.
func SandboxArgs(workspaceDir, outputDir string, networkApproved bool, opts ...MakepkgOptions) ([]string, error) {
	if err := validateWorkspaceAndOutput(workspaceDir, outputDir); err != nil {
		return nil, err
	}
	margs := MakepkgArgs(opts...)
	if err := ValidateMakepkgArgs(margs); err != nil {
		return nil, err
	}

	args := make([]string, 0, 64)
	args = append(args,
		"--unshare-user",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--unshare-cgroup",
	)
	if !networkApproved {
		args = append(args, "--unshare-net")
	}
	args = append(args,
		"--hostname", SandboxHostname,
		"--die-with-parent",
		"--new-session",
		"--cap-drop", "ALL",
		"--seccomp", strconv.Itoa(SeccompFD),
		"--overlay-src", RootfsTemplatePath,
		"--tmp-overlay", "/",
		"--proc", "/proc",
		"--dev", "/dev",
		"--size", strconv.FormatInt(TmpfsLimitBytes, 10),
		"--perms", "0700",
		"--tmpfs", SandboxTmpDir,
		"--size", strconv.FormatInt(HomeLimitBytes, 10),
		"--perms", "0700",
		"--tmpfs", SandboxHomeDir,
		"--size", strconv.FormatInt(RunLimitBytes, 10),
		"--perms", "0700",
		"--tmpfs", SandboxRunDir,
		"--bind", workspaceDir, SandboxWorkDir,
		"--bind", outputDir, SandboxOutputDir,
		"--clearenv",
	)
	for _, entry := range BuildEnv() {
		key, value, ok := splitEnvEntry(entry)
		if !ok {
			return nil, invalidRequestError("invalid fixed environment entry")
		}
		args = append(args, "--setenv", key, value)
	}
	args = append(args, "--chdir", SandboxWorkDir, "--", MakepkgPath)
	args = append(args, margs...)
	return args, nil
}

// FileMeta is the injectable filesystem metadata used by preflight. It avoids
// requiring real filesystem access in tests.
type FileMeta struct {
	IsDir     bool
	IsSymlink bool
	Mode      fs.FileMode
	Size      int64
}

// Host holds injectable host probes. Preflight and capability probing call
// only these functions; tests inject fakes and never inspect the real host or
// execute bwrap/makepkg.
type Host struct {
	LookPath func(string) (string, error)
	Lstat    func(string) (FileMeta, error)
	ReadFile func(string) ([]byte, error)
	ReadDir  func(string) ([]string, error)
}

// DefaultHost returns the production host probes backed by os/exec and os.
func DefaultHost() Host {
	return Host{
		LookPath: exec.LookPath,
		Lstat: func(path string) (FileMeta, error) {
			info, err := os.Lstat(path)
			if err != nil {
				return FileMeta{}, err
			}
			return FileMeta{
				IsDir:     info.IsDir(),
				IsSymlink: info.Mode()&fs.ModeSymlink != 0,
				Mode:      info.Mode(),
				Size:      info.Size(),
			}, nil
		},
		ReadFile: os.ReadFile,
		ReadDir: func(path string) ([]string, error) {
			entries, err := os.ReadDir(path)
			if err != nil {
				return nil, err
			}
			names := make([]string, 0, len(entries))
			for _, entry := range entries {
				names = append(names, entry.Name())
			}
			sort.Strings(names)
			return names, nil
		},
	}
}

// Capabilities models the host isolation primitives required by the fixed v1
// sandbox. ProbeCapabilities derives them from injected host metadata; callers
// and tests may supply an explicit override in Request.
type Capabilities struct {
	UserNamespaces bool
	Seccomp        bool
	NoNewPrivs     bool
	DieWithParent  bool
	OverlayFS      bool
	CgroupV2       bool
}

// ProbeCapabilities derives sandbox capabilities from injected host metadata.
// It reads only the documented proc/sys files; no command is executed.
func ProbeCapabilities(h Host) Capabilities {
	var caps Capabilities
	if h.ReadFile == nil {
		return caps
	}
	read := func(path string) (string, error) {
		b, err := h.ReadFile(path)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}

	if v, err := read("/proc/sys/user/max_user_namespaces"); err == nil {
		if n, perr := strconv.Atoi(strings.TrimSpace(v)); perr == nil && n > 0 {
			caps.UserNamespaces = true
			if clone, err := read("/proc/sys/kernel/unprivileged_userns_clone"); err == nil {
				if strings.TrimSpace(clone) != "1" {
					caps.UserNamespaces = false
				}
			} else if !errors.Is(err, fs.ErrNotExist) {
				caps.UserNamespaces = false
			}
			if caps.UserNamespaces {
				if restrict, err := read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"); err == nil {
					if strings.TrimSpace(restrict) != "0" {
						caps.UserNamespaces = false
					}
				} else if !errors.Is(err, fs.ErrNotExist) {
					caps.UserNamespaces = false
				}
			}
		}
	}

	if v, err := read("/proc/sys/kernel/seccomp/actions_avail"); err == nil {
		for _, field := range strings.Fields(v) {
			if field == "allow" {
				caps.Seccomp = true
				break
			}
		}
	}

	if status, err := read("/proc/self/status"); err == nil {
		for _, line := range strings.Split(status, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "NoNewPrivs:") {
				caps.NoNewPrivs = true
				break
			}
		}
		// PR_SET_PDEATHSIG required by --die-with-parent is available on the
		// supported Linux kernels when proc status metadata is readable.
		caps.DieWithParent = true
	}

	if filesystems, err := read("/proc/filesystems"); err == nil {
		for _, line := range strings.Split(filesystems, "\n") {
			fields := strings.Fields(line)
			if len(fields) > 0 && fields[len(fields)-1] == "overlay" {
				caps.OverlayFS = true
				break
			}
		}
	}

	if controllers, err := read("/sys/fs/cgroup/cgroup.controllers"); err == nil &&
		strings.TrimSpace(controllers) != "" {
		caps.CgroupV2 = true
	}
	return caps
}

// TTYState reports whether stdin and stderr are interactive terminals.
type TTYState struct {
	Stdin  bool
	Stderr bool
}

// NetworkApprovalRequest is passed to the interactive NetworkApprover.
type NetworkApprovalRequest struct {
	ConsentKind string
	Pkgbase     string
	Commit      string
}

// NetworkApprover obtains explicit per-invocation interactive approval for a
// network-enabled build. Implementations are responsible for prompting the
// user (default decline) and, on approval, recording an AUR_BUILD_NETWORK
// consent and audit entry. Returning false (or an error) fails closed.
type NetworkApprover interface {
	ApproveNetwork(ctx context.Context, req NetworkApprovalRequest) (bool, error)
}

// NetworkApproverFunc adapts a function to NetworkApprover.
type NetworkApproverFunc func(ctx context.Context, req NetworkApprovalRequest) (bool, error)

// ApproveNetwork implements NetworkApprover.
func (f NetworkApproverFunc) ApproveNetwork(ctx context.Context, req NetworkApprovalRequest) (bool, error) {
	if f == nil {
		return false, errors.New("buildsandbox: nil network approver")
	}
	return f(ctx, req)
}

// Request describes a single fixed-sandbox build request.
type Request struct {
	Config         Config
	WorkspaceDir   string
	OutputDir      string
	BuildDeps      []string
	CheckDeps      []string
	Requirements   []Requirement
	MakepkgOptions MakepkgOptions

	// Capabilities, when non-nil, overrides metadata probing (used for
	// deterministic capability injection and tests).
	Capabilities *Capabilities

	// Network approval inputs for --allow-network.
	AllowNetwork    bool
	TTY             TTYState
	NoInput         bool
	NetworkApprover NetworkApprover
	Pkgbase         string
	Commit          string
}

// PreflightResult is the result of a successful preflight.
type PreflightResult struct {
	Backend        Backend
	RootfsTemplate string
	Capabilities   Capabilities
	WorkspaceDir   string
	OutputDir      string
}

// Preflight performs pure/injectable fail-closed checks before any build:
// config gates, private workspace/output metadata, fixed bwrap availability,
// fixed rootfs template identity, required rootfs build/check dependencies,
// and required sandbox capabilities. It never falls back to host makepkg,
// plain chroot, fakeroot, or an external backend.
func Preflight(h Host, req Request) (PreflightResult, error) {
	var res PreflightResult
	if err := CheckConfig(req.Config); err != nil {
		return res, err
	}
	if err := validateWorkspaceAndOutput(req.WorkspaceDir, req.OutputDir); err != nil {
		return res, err
	}
	if h.LookPath == nil || h.Lstat == nil {
		return res, sandboxUnavailableError("host preflight probes are unavailable", nil)
	}
	if err := checkPrivateHostDir(h, "workspace", req.WorkspaceDir); err != nil {
		return res, err
	}
	if err := checkPrivateHostDir(h, "output", req.OutputDir); err != nil {
		return res, err
	}
	if err := checkBwrap(h); err != nil {
		return res, err
	}
	if err := checkRootfsTemplate(h); err != nil {
		return res, err
	}
	if err := checkRootfsDependencies(h, req); err != nil {
		return res, err
	}

	caps := ProbeCapabilities(h)
	if req.Capabilities != nil {
		caps = *req.Capabilities
	}
	if err := checkCapabilities(caps); err != nil {
		return res, err
	}

	res = PreflightResult{
		Backend:        req.Config.Backend,
		RootfsTemplate: RootfsTemplatePath,
		Capabilities:   caps,
		WorkspaceDir:   req.WorkspaceDir,
		OutputDir:      req.OutputDir,
	}
	return res, nil
}

// Invocation is a fully constructed, fixed bwrap invocation.
type Invocation struct {
	Binary         string
	Args           []string
	Env            []string
	Dir            string
	Backend        Backend
	NetworkEnabled bool
	SeccompFD      int
	RootfsTemplate string
	WorkspaceDir   string
	OutputDir      string
	Capabilities   Capabilities
}

// Argv returns a fresh slice containing Binary followed by Args.
func (inv Invocation) Argv() []string {
	out := make([]string, 0, len(inv.Args)+1)
	out = append(out, inv.Binary)
	out = append(out, inv.Args...)
	return out
}

// Prepare runs preflight, handles explicit per-invocation network approval,
// and constructs the fixed sandbox invocation. Network remains disabled by
// default; AllowNetwork requires stdin and stderr TTYs, no --no-input, and an
// explicit NetworkApprover returning true.
func Prepare(ctx context.Context, h Host, req Request) (Invocation, error) {
	if ctx == nil {
		return Invocation{}, invalidRequestError("nil context")
	}
	if err := ctx.Err(); err != nil {
		return Invocation{}, canceledError(err)
	}
	res, err := Preflight(h, req)
	if err != nil {
		return Invocation{}, err
	}

	networkEnabled := false
	if req.AllowNetwork {
		if err := approveNetwork(ctx, req); err != nil {
			return Invocation{}, err
		}
		networkEnabled = true
	}

	return PrepareInvocation(res, req, networkEnabled)
}

// PrepareInvocation constructs the fixed sandbox invocation from an already
// successful PreflightResult and an already-decided networkApproved flag. It
// re-validates the config gates with CheckConfig and never re-runs Preflight
// host probing or prompts NetworkApprover.
func PrepareInvocation(res PreflightResult, req Request, networkApproved bool) (Invocation, error) {
	if err := CheckConfig(req.Config); err != nil {
		return Invocation{}, err
	}
	args, err := SandboxArgs(req.WorkspaceDir, req.OutputDir, networkApproved, req.MakepkgOptions)
	if err != nil {
		return Invocation{}, err
	}
	backend := res.Backend
	if backend == "" {
		backend = req.Config.Backend
	}
	rootfs := res.RootfsTemplate
	if rootfs == "" {
		rootfs = RootfsTemplatePath
	}
	return Invocation{
		Binary:         BwrapPath,
		Args:           args,
		Env:            BuildEnv(),
		Dir:            "/",
		Backend:        backend,
		NetworkEnabled: networkApproved,
		SeccompFD:      SeccompFD,
		RootfsTemplate: rootfs,
		WorkspaceDir:   req.WorkspaceDir,
		OutputDir:      req.OutputDir,
		Capabilities:   res.Capabilities,
	}, nil
}

// Runner executes a prepared invocation. Implementations must execute Binary
// with exactly Args and Env in Dir and must not add inherited environment
// variables or otherwise run host makepkg as a fallback.
type Runner interface {
	Run(ctx context.Context, dir string, env []string, name string, args ...string) error
}

// Build prepares the fixed sandbox invocation and runs it through the injected
// Runner. Preflight failure returns before the Runner is called; runner failure
// maps to build.failed (exit 1). There is no unsandboxed fallback.
func Build(ctx context.Context, r Runner, h Host, req Request) error {
	if ctx == nil {
		return invalidRequestError("nil context")
	}
	if r == nil {
		return invalidRequestError("nil runner")
	}
	inv, err := Prepare(ctx, h, req)
	if err != nil {
		return err
	}
	if err := r.Run(ctx, inv.Dir, inv.Env, inv.Binary, inv.Args...); err != nil {
		return &Error{
			Kind:       ErrBuildFailed,
			Code:       "build.failed",
			Diagnostic: "build.failed",
			Message:    "sandboxed makepkg build failed",
			Err:        err,
		}
	}
	return nil
}

func approveNetwork(ctx context.Context, req Request) error {
	if req.NoInput || !req.TTY.Stdin || !req.TTY.Stderr || req.NetworkApprover == nil {
		return networkApprovalError(nil)
	}
	approved, err := req.NetworkApprover.ApproveNetwork(ctx, NetworkApprovalRequest{
		ConsentKind: ConsentKindAURBuildNetwork,
		Pkgbase:     req.Pkgbase,
		Commit:      req.Commit,
	})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return canceledError(ctxErr)
		}
		return networkApprovalError(err)
	}
	if !approved {
		return networkApprovalError(nil)
	}
	if err := ctx.Err(); err != nil {
		return canceledError(err)
	}
	return nil
}

func networkApprovalError(err error) error {
	return &Error{
		Kind:       ErrNetworkApprovalRequired,
		Code:       "consent.required",
		Diagnostic: "build.network_approval_required",
		Message:    "network-enabled build requires explicit per-invocation interactive stdin+stderr TTY approval (default no)",
		Err:        err,
	}
}

func checkBwrap(h Host) error {
	resolved, err := h.LookPath(BwrapPath)
	if err != nil {
		return sandboxUnavailableError("required fixed bwrap executable is unavailable", err)
	}
	if filepath.Clean(resolved) != BwrapPath {
		return sandboxUnavailableError("bwrap resolved to an untrusted path; fixed /usr/bin/bwrap is required", nil)
	}
	return nil
}

func checkRootfsTemplate(h Host) error {
	meta, err := h.Lstat(RootfsTemplatePath)
	if err != nil {
		return sandboxUnavailableError("fixed rootfs template is unavailable", err)
	}
	if meta.IsSymlink {
		return sandboxUnavailableError("fixed rootfs template must not be a symlink", nil)
	}
	if !meta.IsDir {
		return sandboxUnavailableError("fixed rootfs template is not a directory", nil)
	}
	if meta.Mode.Perm()&0o022 != 0 {
		return sandboxUnavailableError("fixed rootfs template must not be writable by group or others", nil)
	}

	makepkgMeta, err := h.Lstat(RootfsTemplatePath + MakepkgPath)
	if err != nil {
		return sandboxUnavailableError("fixed rootfs template does not provide /usr/bin/makepkg", err)
	}
	if makepkgMeta.IsSymlink || makepkgMeta.IsDir || makepkgMeta.Mode.Perm()&0o111 == 0 {
		return sandboxUnavailableError("fixed rootfs /usr/bin/makepkg is not a regular executable", nil)
	}

	confMeta, err := h.Lstat(RootfsTemplatePath + MakepkgConfPath)
	if err != nil {
		return sandboxUnavailableError("fixed rootfs template does not provide a controlled /etc/makepkg.conf", err)
	}
	if confMeta.IsSymlink || confMeta.IsDir {
		return sandboxUnavailableError("fixed rootfs /etc/makepkg.conf must be a regular file", nil)
	}
	return nil
}

const (
	maxRootfsPackageEntries = 10000
	maxRootfsDescBytes      = 64 << 10
)

func checkRootfsDependencies(h Host, req Request) error {
	reqs, err := requestRequirements(req)
	if err != nil {
		return err
	}
	if len(reqs) == 0 {
		return nil
	}
	installed, err := readRootfsPackages(h)
	if err != nil {
		return invalidRootfsMetadataError(err)
	}
	unmet := FindUnmetDependencies(installed, reqs)
	if len(unmet) > 0 {
		return dependencyUnmetListError(unmet, req.Pkgbase)
	}
	return nil
}

// requestRequirements returns the authoritative Requirements when present, or
// converts the legacy BuildDeps/CheckDeps lists into Requirements.
func requestRequirements(req Request) ([]Requirement, error) {
	if len(req.Requirements) > 0 {
		out := make([]Requirement, 0, len(req.Requirements))
		seen := make(map[string]bool)
		for _, r := range req.Requirements {
			if r.Kind != DependencyKindBuild && r.Kind != DependencyKindCheck {
				return nil, dependencyUnmetError(r.Name, r.Kind, req.Pkgbase, errors.New("invalid dependency kind"))
			}
			if !validDependencyName(r.Name) {
				return nil, dependencyUnmetError(r.Name, r.Kind, req.Pkgbase, errors.New("invalid dependency name"))
			}
			key := strings.Join([]string{r.Kind, r.DeclaringPackage, r.Name, r.Constraint}, "\x00")
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, r)
		}
		return out, nil
	}

	var out []Requirement
	seen := make(map[string]bool)
	add := func(list []string, kind string) error {
		for _, raw := range list {
			dep := strings.TrimSpace(raw)
			if dep == "" {
				return dependencyUnmetError("", kind, req.Pkgbase, errors.New("empty dependency name"))
			}
			name := dep
			constraint := ""
			if i := strings.IndexAny(dep, "<>="); i >= 0 {
				name = strings.TrimSpace(dep[:i])
				constraint = strings.TrimSpace(dep[i:])
			}
			if !validDependencyName(name) {
				return dependencyUnmetError(name, kind, req.Pkgbase, errors.New("invalid dependency name"))
			}
			key := strings.Join([]string{kind, req.Pkgbase, name, constraint}, "\x00")
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, Requirement{
				Name:             name,
				Constraint:       constraint,
				Kind:             kind,
				DeclaringPackage: req.Pkgbase,
			})
		}
		return nil
	}
	if err := add(req.BuildDeps, DependencyKindBuild); err != nil {
		return nil, err
	}
	if err := add(req.CheckDeps, DependencyKindCheck); err != nil {
		return nil, err
	}
	return out, nil
}

// readRootfsPackages reads and validates the fixed rootfs local package
// database. The scan is bounded by entry count and desc file size, and every
// desc file must be a regular non-symlink file within bounds.
func readRootfsPackages(h Host) ([]InstalledPackage, error) {
	if h.ReadDir == nil || h.ReadFile == nil || h.Lstat == nil {
		return nil, errors.New("rootfs package metadata probe is unavailable")
	}
	dbDir := RootfsTemplatePath + RootfsPackageDBPath
	entries, err := h.ReadDir(dbDir)
	if err != nil {
		return nil, fmt.Errorf("read rootfs package database: %w", err)
	}
	if len(entries) > maxRootfsPackageEntries {
		return nil, fmt.Errorf("rootfs package database exceeds %d entries", maxRootfsPackageEntries)
	}
	names := append([]string(nil), entries...)
	sort.Strings(names)
	installed := make([]InstalledPackage, 0, len(names))
	for _, entry := range names {
		if entry == "ALPM_DB_VERSION" {
			continue
		}
		if !safeRootfsDBEntry(entry) {
			return nil, errors.New("unsafe rootfs package database entry")
		}
		descPath := dbDir + "/" + entry + "/desc"
		if !pathWithin(descPath, dbDir) {
			return nil, errors.New("rootfs package metadata path escapes database directory")
		}
		meta, err := h.Lstat(descPath)
		if err != nil {
			return nil, fmt.Errorf("stat rootfs package metadata: %w", err)
		}
		if meta.IsSymlink || meta.IsDir || meta.Mode&fs.ModeType != 0 {
			return nil, errors.New("rootfs package metadata is not a regular file")
		}
		if meta.Size < 0 || meta.Size > maxRootfsDescBytes {
			return nil, fmt.Errorf("rootfs package metadata size %d is out of bounds", meta.Size)
		}
		desc, err := h.ReadFile(descPath)
		if err != nil {
			return nil, fmt.Errorf("read rootfs package metadata: %w", err)
		}
		if len(desc) > maxRootfsDescBytes {
			return nil, fmt.Errorf("rootfs package metadata exceeds %d bytes", maxRootfsDescBytes)
		}
		pkg, err := parsePackageDesc(desc)
		if err != nil {
			return nil, fmt.Errorf("parse rootfs package metadata: %w", err)
		}
		installed = append(installed, pkg)
	}
	return installed, nil
}

func safeRootfsDBEntry(entry string) bool {
	if entry == "" || entry == "." || entry == ".." {
		return false
	}
	if !utf8.ValidString(entry) || hasControlChar(entry) {
		return false
	}
	if strings.ContainsAny(entry, "/\\") || strings.Contains(entry, "..") {
		return false
	}
	return true
}

func parsePackageDesc(desc []byte) (InstalledPackage, error) {
	if len(desc) == 0 {
		return InstalledPackage{}, errors.New("empty package metadata")
	}
	if !utf8.Valid(desc) || bytes.IndexByte(desc, 0) >= 0 {
		return InstalledPackage{}, errors.New("package metadata is not valid text")
	}
	sections := make(map[string][]string)
	current := ""
	for _, raw := range strings.Split(string(desc), "\n") {
		line := strings.TrimSuffix(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			current = ""
			continue
		}
		if hasControlChar(trimmed) {
			return InstalledPackage{}, errors.New("package metadata contains control characters")
		}
		if isDescSectionHeader(trimmed) {
			current = trimmed
			continue
		}
		if current == "" {
			return InstalledPackage{}, errors.New("package metadata has a value outside a section")
		}
		sections[current] = append(sections[current], trimmed)
	}
	names := sections["%NAME%"]
	if len(names) != 1 || !validDependencyName(names[0]) {
		return InstalledPackage{}, errors.New("package metadata is missing a valid %NAME%")
	}
	versions := sections["%VERSION%"]
	if len(versions) != 1 || versions[0] == "" {
		return InstalledPackage{}, errors.New("package metadata is missing a valid %VERSION%")
	}
	var provides []Provide
	for _, entry := range sections["%PROVIDES%"] {
		name := entry
		ver := ""
		if eq := strings.IndexByte(entry, '='); eq >= 0 {
			name = strings.TrimSpace(entry[:eq])
			ver = strings.TrimSpace(entry[eq+1:])
			if ver == "" || strings.Contains(entry[eq+1:], "=") {
				return InstalledPackage{}, errors.New("package metadata has a malformed %PROVIDES% entry")
			}
		}
		if !validDependencyName(name) {
			return InstalledPackage{}, errors.New("package metadata has an invalid %PROVIDES% name")
		}
		provides = append(provides, Provide{Name: name, Version: ver})
	}
	return InstalledPackage{
		Name:     names[0],
		Version:  versions[0],
		Provides: provides,
	}, nil
}

func isDescSectionHeader(line string) bool {
	if len(line) < 3 || line[0] != '%' || line[len(line)-1] != '%' {
		return false
	}
	for i := 1; i < len(line)-1; i++ {
		c := line[i]
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return false
	}
	return true
}

func invalidRootfsMetadataError(err error) error {
	e := sandboxUnavailableError("fixed rootfs package metadata is invalid", err)
	if typed, ok := e.(*Error); ok {
		typed.Details = map[string]string{"reason": "rootfs_metadata_invalid"}
	}
	return e
}

func dependencyUnmetListError(unmet []UnmetDependency, pkgbase string) error {
	first := unmet[0]
	details := map[string]string{}
	if first.Name != "" {
		details["dependency"] = sanitizeText(first.Name, maxErrorCauseBytes)
	}
	if first.Kind != "" {
		details["dependency_kind"] = first.Kind
	}
	pb := pkgbase
	if pb == "" {
		pb = first.DeclaringPackage
	}
	if pb != "" {
		details["pkgbase"] = sanitizeText(pb, maxErrorCauseBytes)
	}

	buildCount, checkCount := 0, 0
	for _, u := range unmet {
		switch u.Kind {
		case DependencyKindBuild:
			buildCount++
		case DependencyKindCheck:
			checkCount++
		}
	}
	msg := fmt.Sprintf("build/check dependency unmet in fixed rootfs: %d unmet (%d build, %d check)", len(unmet), buildCount, checkCount)
	if first.Name != "" {
		msg += "; first: " + sanitizeText(first.Name, maxErrorCauseBytes)
	}
	if first.Kind != "" {
		msg += " (" + first.Kind + ")"
	}
	return &Error{
		Kind:       ErrDependencyUnmet,
		Code:       "build.failed",
		Diagnostic: "planner.build.dependency_unmet",
		Message:    msg,
		Details:    details,
		Unmet:      append([]UnmetDependency(nil), unmet...),
	}
}

func validDependencyName(name string) bool {
	if len(name) == 0 || len(name) > 255 {
		return false
	}
	if name[0] == '-' || name[0] == '.' {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '@', '.', '_', '+', '-':
			continue
		default:
			return false
		}
	}
	return true
}

func checkCapabilities(caps Capabilities) error {
	var missing []string
	if !caps.UserNamespaces {
		missing = append(missing, "user namespaces")
	}
	if !caps.Seccomp {
		missing = append(missing, "seccomp")
	}
	if !caps.NoNewPrivs {
		missing = append(missing, "no-new-privs")
	}
	if !caps.DieWithParent {
		missing = append(missing, "die-with-parent")
	}
	if !caps.OverlayFS {
		missing = append(missing, "overlayfs")
	}
	if !caps.CgroupV2 {
		missing = append(missing, "cgroup v2")
	}
	if len(missing) > 0 {
		err := sandboxUnavailableError(
			"required fixed bwrap sandbox capability unavailable: "+strings.Join(missing, ", "),
			nil,
		)
		if typed, ok := err.(*Error); ok {
			typed.Details = map[string]string{"missing_capabilities": strings.Join(missing, ",")}
		}
		return err
	}
	return nil
}

func checkPrivateHostDir(h Host, label, path string) error {
	meta, err := h.Lstat(path)
	if err != nil {
		return invalidRequestError(label + " directory is unavailable: " + sanitizeText(err.Error(), maxErrorCauseBytes))
	}
	if meta.IsSymlink {
		return invalidRequestError(label + " directory must not be a symlink")
	}
	if !meta.IsDir {
		return invalidRequestError(label + " path must be a directory")
	}
	if meta.Mode.Perm() != 0o700 {
		return invalidRequestError(label + " directory must have private mode 0700")
	}
	return nil
}

func validateWorkspaceAndOutput(workspaceDir, outputDir string) error {
	if err := validateHostDirPath("workspace", workspaceDir); err != nil {
		return err
	}
	if err := validateHostDirPath("output", outputDir); err != nil {
		return err
	}
	if workspaceDir == outputDir {
		return invalidRequestError("workspace and output directories must be distinct")
	}
	if pathWithin(workspaceDir, outputDir) || pathWithin(outputDir, workspaceDir) {
		return invalidRequestError("workspace and output directories must not be nested")
	}
	return nil
}

func validateHostDirPath(label, path string) error {
	if path == "" {
		return invalidRequestError(label + " directory path is empty")
	}
	if !utf8.ValidString(path) || hasControlChar(path) {
		return invalidRequestError(label + " directory path contains control or invalid characters")
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return invalidRequestError(label + " directory must be a clean absolute non-root path")
	}
	switch path {
	case "/root", "/home", "/tmp", "/var/tmp", "/run", "/dev", "/proc", "/sys",
		"/etc", "/usr", "/var", "/boot":
		return invalidRequestError(label + " directory must be a dedicated private directory")
	}
	if path == RootfsTemplatePath || pathWithin(path, RootfsTemplatePath) {
		return invalidRequestError(label + " directory must not be inside the fixed rootfs template")
	}
	return nil
}

func pathWithin(path, base string) bool {
	return path == base || strings.HasPrefix(path, base+string(filepath.Separator))
}

func splitEnvEntry(entry string) (string, string, bool) {
	i := strings.IndexByte(entry, '=')
	if i <= 0 || strings.IndexByte(entry, 0) >= 0 {
		return "", "", false
	}
	return entry[:i], entry[i+1:], true
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func sanitizeText(s string, maxBytes int) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			r = '?'
		}
		if b.Len()+utf8.RuneLen(r) > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func configError(code, msg string, err error) error {
	return &Error{
		Kind:       ErrConfig,
		Code:       code,
		Diagnostic: code,
		Message:    msg,
		Err:        err,
	}
}

func sandboxUnavailableError(msg string, err error) error {
	return &Error{
		Kind:       ErrSandboxUnavailable,
		Code:       "sandbox.unavailable",
		Diagnostic: "build.sandbox_unavailable",
		Message:    msg,
		Err:        err,
	}
}

func dependencyUnmetError(name, kind, pkgbase string, err error) error {
	details := map[string]string{}
	if name != "" {
		details["dependency"] = sanitizeText(name, maxErrorCauseBytes)
	}
	if kind != "" {
		details["dependency_kind"] = kind
	}
	if pkgbase != "" {
		details["pkgbase"] = sanitizeText(pkgbase, maxErrorCauseBytes)
	}
	msg := "build/check dependency unmet in fixed rootfs"
	if name != "" {
		msg += ": " + sanitizeText(name, maxErrorCauseBytes)
	}
	if kind != "" {
		msg += " (" + kind + ")"
	}
	return &Error{
		Kind:       ErrDependencyUnmet,
		Code:       "build.failed",
		Diagnostic: "planner.build.dependency_unmet",
		Message:    msg,
		Details:    details,
		Err:        err,
	}
}

func invalidRequestError(msg string) error {
	return &Error{
		Kind:       ErrInvalidRequest,
		Code:       "policy.refused",
		Diagnostic: "policy.refused",
		Message:    msg,
	}
}

func canceledError(err error) error {
	return &Error{
		Kind:       ErrCanceled,
		Code:       "cancelled",
		Diagnostic: "cancelled",
		Message:    "build canceled",
		Err:        err,
	}
}
