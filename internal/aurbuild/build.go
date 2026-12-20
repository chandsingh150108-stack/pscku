// Package aurbuild provides helpers for safely cloning, inspecting, auditing,
// and building packages from the Arch User Repository (AUR).
//
// The package enforces a small number of defensive invariants: AUR package
// names are validated before being used in URLs or filesystem paths, build
// workspaces are created with 0700 permissions, builds refuse to run as root,
// child processes receive a sanitized environment, and makepkg is never asked
// to install packages or escalate privileges.
//
// Important limitation: AuditPKGBUILD is a best-effort static heuristic for
// obvious dangerous patterns. It is NOT a sandbox and must not be treated as a
// security boundary. Its findings are advisory warnings only; they are never a
// blocking security verdict and never by themselves authorize execution.
// PKGBUILD scripts can trivially evade line-based pattern checks through
// variables, aliases, encoding, line continuations, or helper scripts. Actually
// executing a PKGBUILD must be isolated (for example in the fixed v1 bwrap
// sandbox, not on the host).
//
// This package provides low-level, unprivileged helpers. It never invokes a
// shell, never adds makepkg install/sync-dependency/integrity-bypass flags, and
// never falls back to unsandboxed host execution. Callers are responsible for
// supplying a Runner that executes makepkg inside the fixed v1 bwrap sandbox
// and for passing an allowlisted environment (including private HOME/TMPDIR).
package aurbuild

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	aurCloneBase    = "https://aur.archlinux.org/"
	maxPackageLen   = 255
	maxSRCINFOBytes = 8 << 20
	maxSRCINFOLine  = 4 << 20
)

var (
	// ErrInvalidPackageName is returned when a package name does not satisfy
	// the conservative AUR/pacman name rules enforced by this package.
	ErrInvalidPackageName = errors.New("aurbuild: invalid AUR package name")

	// ErrRoot is returned by Build when the effective user is root.
	ErrRoot = errors.New("aurbuild: refusing to build as root")
)

// ValidatePackageName checks that name is a safe AUR package name.
//
// Accepted names are 1..255 bytes, consist only of ASCII letters, digits and
// the characters '@', '.', '_', '+' and '-', and do not start with '-' or '.'.
// In particular path separators, whitespace, control characters, and leading
// dots (including "." and "..") are rejected.
func ValidatePackageName(name string) error {
	if len(name) == 0 || len(name) > maxPackageLen {
		return fmt.Errorf("%w: length must be 1..%d: %q", ErrInvalidPackageName, maxPackageLen, name)
	}
	if name[0] == '-' || name[0] == '.' {
		return fmt.Errorf("%w: cannot start with %q: %q", ErrInvalidPackageName, name[:1], name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '@', '.', '_', '+', '-':
			continue
		}
		return fmt.Errorf("%w: illegal character %q: %q", ErrInvalidPackageName, c, name)
	}
	return nil
}

// ValidPackageName reports whether name is an acceptable AUR package name.
func ValidPackageName(name string) bool {
	return ValidatePackageName(name) == nil
}

// Runner abstracts external command execution (git, makepkg). Tests inject a
// fake implementation so no real git, makepkg, or network access is needed.
//
// Run executes name with args in working directory dir using exactly env as
// the process environment. Implementations must not implicitly add or
// reintroduce environment variables that the caller removed.
type Runner interface {
	Run(ctx context.Context, dir string, env []string, name string, args ...string) error
}

// Prepare creates a private (0700) workspace directory under root, validates
// pkg, and clones the AUR package into that workspace using:
//
//	git clone --depth=1 https://aur.archlinux.org/<pkg>.git <dir>
//
// The absolute path of the workspace is returned. If the clone fails, the
// workspace is removed before returning the error.
func Prepare(ctx context.Context, r Runner, root, pkg string) (string, error) {
	if ctx == nil {
		return "", errors.New("aurbuild: nil context")
	}
	if r == nil {
		return "", errors.New("aurbuild: nil runner")
	}
	if err := ValidatePackageName(pkg); err != nil {
		return "", err
	}
	if root == "" {
		return "", errors.New("aurbuild: empty workspace root")
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("aurbuild: prepare %s: %w", pkg, err)
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("aurbuild: resolve workspace root %q: %w", root, err)
	}
	if err := os.MkdirAll(absRoot, 0o700); err != nil {
		return "", fmt.Errorf("aurbuild: create workspace root %q: %w", absRoot, err)
	}
	info, err := os.Stat(absRoot)
	if err != nil {
		return "", fmt.Errorf("aurbuild: stat workspace root %q: %w", absRoot, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("aurbuild: workspace root %q is not a directory", absRoot)
	}

	prefixPkg := pkg
	if len(prefixPkg) > 48 {
		prefixPkg = prefixPkg[:48]
	}
	dir, err := os.MkdirTemp(absRoot, "aurbuild-"+prefixPkg+"-")
	if err != nil {
		return "", fmt.Errorf("aurbuild: create workspace: %w", err)
	}
	// MkdirTemp already uses 0700, but enforce it explicitly in case of
	// platform or filesystem differences.
	if err := os.Chmod(dir, 0o700); err != nil {
		rmErr := os.RemoveAll(dir)
		return "", errors.Join(fmt.Errorf("aurbuild: secure workspace: %w", err), rmErr)
	}

	url := aurCloneBase + pkg + ".git"
	args := []string{"clone", "--depth=1", url, dir}
	// Disable prompts, user/system Git configuration, and credential helpers.
	env := currentEnv(
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	)
	if err := r.Run(ctx, absRoot, env, "git", args...); err != nil {
		rmErr := os.RemoveAll(dir)
		cloneErr := fmt.Errorf("aurbuild: clone %s: %w", pkg, err)
		if rmErr != nil {
			return "", errors.Join(cloneErr, fmt.Errorf("aurbuild: cleanup workspace: %w", rmErr))
		}
		return "", cloneErr
	}
	return dir, nil
}

// SanitizeEnv returns a copy of env with dangerous or process-influencing
// variables removed. Entries are in os.Environ format ("KEY=VALUE").
//
// Malformed entries (missing '=', empty key, or containing NUL) are dropped.
// The input slice is never modified. Variables removed include dynamic loader
// variables (all "LD_*"), shell startup/function hooks (BASH_ENV, ENV,
// BASH_FUNC_*, ...), git configuration/redirection variables (all "GIT_*"),
// privilege helper variables (all "SUDO_*", PSCKU_ELEVATE,
// PSCKU_DESKTOP_OVERRIDE), interpreter injection prefixes ("PYTHON*",
// "PERL*"), credential/agent variables (SSH_*, GNUPGHOME, ASKPASS, ...),
// proxy variables, make flag injection, and makepkg configuration/output/path
// overrides such as MAKEPKG_CONF, PACMAN_AUTH, PKGDEST, SRCDEST, BUILDDIR,
// DESTDIR, PKGEXT. Caller TMPDIR/TEMP/TMP and display/session variables are
// also dropped, as is the caller HOME. PATH and ordinary variables are
// preserved; production callers must provide the fixed private HOME/TMPDIR
// from the sandbox.
func SanitizeEnv(env []string) []string {
	if env == nil {
		return nil
	}
	out := make([]string, 0, len(env))
	for _, entry := range env {
		if entry == "" || strings.IndexByte(entry, 0) >= 0 {
			continue
		}
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			continue
		}
		key := entry[:eq]
		if isDangerousEnv(key) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

var dangerousEnvExact = map[string]struct{}{
	// Shell startup, globbing, and tracing hooks.
	"BASH_ENV":       {},
	"ENV":            {},
	"CDPATH":         {},
	"GLOBIGNORE":     {},
	"IFS":            {},
	"SHELLOPTS":      {},
	"BASHOPTS":       {},
	"PS4":            {},
	"PROMPT_COMMAND": {},
	"BASH_XTRACEFD":  {},
	"ZDOTDIR":        {},
	"FPATH":          {},
	"CONFIG_SHELL":   {},
	"LESSOPEN":       {},
	"LESSCLOSE":      {},
	// Dynamic linker / libc helpers not covered by the LD_ prefix.
	"GCONV_PATH":       {},
	"LOCPATH":          {},
	"MALLOC_TRACE":     {},
	"RES_OPTIONS":      {},
	"HOSTALIASES":      {},
	"LOCALDOMAIN":      {},
	"NLSPATH":          {},
	"GETCONF_DIR":      {},
	"RESOLV_HOST_CONF": {},
	// Build tool configuration, flag injection, and package-manager auth.
	"MAKEFLAGS":    {},
	"MFLAGS":       {},
	"GNUMAKEFLAGS": {},
	"MAKEPKG_CONF": {},
	"PACMAN_AUTH":  {},
	"PACMAN":       {},
	"PACMAN_CONF":  {},
	// makepkg path/output overrides and generic install root overrides.
	"PKGDEST":    {},
	"SRCDEST":    {},
	"SRCPKGDEST": {},
	"LOGDEST":    {},
	"BUILDDIR":   {},
	"PKGEXT":     {},
	"SRCEXT":     {},
	"DESTDIR":    {},
	// Privilege/elevation hooks and credential/agent variables.
	"PSCKU_ELEVATE":          {},
	"PSCKU_DESKTOP_OVERRIDE": {},
	"SUDO_ASKPASS":           {},
	"ASKPASS":                {},
	"SSH_ASKPASS":            {},
	"SSH_AUTH_SOCK":          {},
	"SSH_AGENT_PID":          {},
	"GNUPGHOME":              {},
	"GPG_AGENT_INFO":         {},
	// Caller home, temporary, display, session, and proxy environment.
	"HOME":                     {},
	"TMPDIR":                   {},
	"TEMP":                     {},
	"TMP":                      {},
	"DISPLAY":                  {},
	"WAYLAND_DISPLAY":          {},
	"DBUS_SESSION_BUS_ADDRESS": {},
	"XAUTHORITY":               {},
	"HTTP_PROXY":               {},
	"HTTPS_PROXY":              {},
	"FTP_PROXY":                {},
	"ALL_PROXY":                {},
	"NO_PROXY":                 {},
	"http_proxy":               {},
	"https_proxy":              {},
	"ftp_proxy":                {},
	"all_proxy":                {},
	"no_proxy":                 {},
}

var dangerousEnvPrefixes = []string{
	"LD_",        // LD_PRELOAD, LD_LIBRARY_PATH, LD_AUDIT, LD_DEBUG, ...
	"BASH_FUNC_", // exported bash function definitions (%% suffix)
	"GIT_",       // GIT_DIR, GIT_WORK_TREE, GIT_CONFIG_*, GIT_SSH_COMMAND, ...
	"SUDO_",      // SUDO_ASKPASS, SUDO_EDITOR, ...
	"SSH_",       // SSH_AUTH_SOCK, SSH_ASKPASS, SSH_CONFIG, ...
	"GPG_",       // GPG_AGENT_INFO, GPG_TTY, ...
	"PYTHON",     // PYTHONPATH, PYTHONSTARTUP, PYTHONHOME, ...
	"PERL",       // PERL5LIB, PERL5OPT, PERLLIB, ...
	"PIP_",       // PIP_INDEX_URL, PIP_EXTRA_INDEX_URL, ...
	"CURL_",      // CURL_HOME, CURL_CONFIG, ...
	"WGET",       // WGETRC, ...
}

func isDangerousEnv(key string) bool {
	if _, ok := dangerousEnvExact[key]; ok {
		return true
	}
	for _, prefix := range dangerousEnvPrefixes {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

// currentEnv returns a sanitized copy of the process environment with extra
// trusted entries appended.
func currentEnv(extra ...string) []string {
	env := SanitizeEnv(os.Environ())
	if len(extra) > 0 {
		env = append(env, extra...)
	}
	return env
}

// SRCINFO is the parsed representation of a makepkg .SRCINFO file.
//
// Base-level dependency slices reflect fields declared before the first
// pkgname section. Per-package fields (including dependency overrides) are
// stored in Packages. Unknown keys are preserved in Unknown without error.
type SRCINFO struct {
	Pkgbase      string
	Pkgver       string
	Pkgrel       string
	Epoch        string
	Packages     []Package
	Depends      []string
	MakeDepends  []string
	CheckDepends []string
	OptDepends   []string
	Conflicts    []string
	Provides     []string
	Replaces     []string
	Unknown      map[string][]string
}

// Package describes one pkgname section of a .SRCINFO file.
type Package struct {
	Name         string
	Depends      []string
	MakeDepends  []string
	CheckDepends []string
	OptDepends   []string
	Conflicts    []string
	Provides     []string
	Replaces     []string
	Unknown      map[string][]string
}

// PackageNames returns the names of all packages declared in the .SRCINFO in
// declaration order. For a non-split package this contains the single pkgname
// (which may differ from Pkgbase for split-style metadata).
func (s *SRCINFO) PackageNames() []string {
	if s == nil {
		return nil
	}
	names := make([]string, 0, len(s.Packages))
	for _, p := range s.Packages {
		names = append(names, p.Name)
	}
	return names
}

// ParseSRCINFO parses a .SRCINFO stream.
//
// It supports pkgbase/pkgver/pkgrel/epoch, multiple pkgname sections, the
// depends/makedepends/checkdepends/optdepends/conflicts/provides/replaces
// fields with repeated keys, and arbitrary unknown keys (retained in Unknown).
// Blank lines and lines starting with '#' are ignored. Malformed lines return
// an error that includes the line number.
func ParseSRCINFO(r io.Reader) (*SRCINFO, error) {
	if r == nil {
		return nil, errors.New("aurbuild: nil SRCINFO reader")
	}
	info := &SRCINFO{}
	limited := &io.LimitedReader{R: r, N: maxSRCINFOBytes + 1}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 0, 64*1024), maxSRCINFOLine)

	var cur *Package
	firstLine := true
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := scanner.Text()
		if firstLine {
			line = strings.TrimPrefix(line, "\uFEFF")
			firstLine = false
		}
		line = strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		eq := strings.IndexByte(trimmed, '=')
		if eq < 0 {
			return nil, fmt.Errorf("aurbuild: SRCINFO line %d: missing '='", lineNo)
		}
		key := strings.TrimSpace(trimmed[:eq])
		value := strings.TrimSpace(trimmed[eq+1:])
		if key == "" {
			return nil, fmt.Errorf("aurbuild: SRCINFO line %d: empty key", lineNo)
		}

		switch key {
		case "pkgname":
			info.Packages = append(info.Packages, Package{Name: value})
			cur = &info.Packages[len(info.Packages)-1]
		case "pkgbase":
			info.Pkgbase = value
		case "pkgver":
			info.Pkgver = value
		case "pkgrel":
			info.Pkgrel = value
		case "epoch":
			info.Epoch = value
		default:
			if cur != nil {
				if routeDependencyKey(key, value,
					&cur.Depends, &cur.MakeDepends, &cur.CheckDepends,
					&cur.OptDepends, &cur.Conflicts, &cur.Provides, &cur.Replaces) {
					continue
				}
				if cur.Unknown == nil {
					cur.Unknown = make(map[string][]string)
				}
				cur.Unknown[key] = append(cur.Unknown[key], value)
				continue
			}
			if routeDependencyKey(key, value,
				&info.Depends, &info.MakeDepends, &info.CheckDepends,
				&info.OptDepends, &info.Conflicts, &info.Provides, &info.Replaces) {
				continue
			}
			if info.Unknown == nil {
				info.Unknown = make(map[string][]string)
			}
			info.Unknown[key] = append(info.Unknown[key], value)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("aurbuild: read SRCINFO: %w", err)
	}
	if maxSRCINFOBytes+1-limited.N > maxSRCINFOBytes {
		return nil, fmt.Errorf("aurbuild: SRCINFO exceeds %d bytes", maxSRCINFOBytes)
	}
	return info, nil
}

func routeDependencyKey(
	key, value string,
	depends, makeDepends, checkDepends, optDepends, conflicts, provides, replaces *[]string,
) bool {
	switch key {
	case "depends":
		*depends = append(*depends, value)
	case "makedepends":
		*makeDepends = append(*makeDepends, value)
	case "checkdepends":
		*checkDepends = append(*checkDepends, value)
	case "optdepends":
		*optDepends = append(*optDepends, value)
	case "conflicts":
		*conflicts = append(*conflicts, value)
	case "provides":
		*provides = append(*provides, value)
	case "replaces":
		*replaces = append(*replaces, value)
	default:
		return false
	}
	return true
}

// Severity classifies an audit finding.
type Severity string

const (
	SeverityHigh   Severity = "high"
	SeverityMedium Severity = "medium"
	SeverityLow    Severity = "low"
)

// Audit rule identifiers.
const (
	RulePrivilegeEscalation = "privilege-escalation"
	RuleRemoteShellExec     = "remote-shell-exec"
	RuleSystemService       = "system-service"
	RuleSetuid              = "setuid"
	RuleChownRoot           = "chown-root"
	RuleWriteOutsidePkgdir  = "write-outside-pkgdir"
)

// Finding is one heuristic warning produced by AuditPKGBUILD.
type Finding struct {
	Line     int
	Severity Severity
	Rule     string
	Message  string
}

var (
	rePrivEsc = regexp.MustCompile(`\b(?:sudo|pkexec|doas)\b`)

	reRemotePipe = regexp.MustCompile(
		`\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:(?:/\S*/)?env\s+(?:\S+=\S+\s+)*)?(?:/\S*/)?(?:ba|z|da|k)?sh\b`)
	reRemoteProcSub = regexp.MustCompile(
		`\b(?:ba|z|da|k)?sh\b[^|;&]*<\(\s*(?:curl|wget)\b`)
	reRemoteSubshell = regexp.MustCompile(
		`\b(?:(?:ba|z|da|k)?sh|eval)\b[^|;&]*(?:-c\s*)?["']?\$\(\s*(?:curl|wget)\b`)

	reSystemctl = regexp.MustCompile(`\bsystemctl\b`)

	reChmodNumericSetuid = regexp.MustCompile(
		`\bchmod\b(?:\s+-\S+)*\s+0?[2467][0-7]{3}\b`)
	reChmodSymbolicSetuid = regexp.MustCompile(
		`\bchmod\b[^;&|]*\s[ugoa]*[+=][rwxXst]*s[rwxXst]*\b`)
	// install accepts setuid/setgid modes through short -m (standalone, attached,
	// or grouped in a short-option cluster such as -Dm4755) and long --mode
	// (with '=' or whitespace).
	reInstallSetuid = regexp.MustCompile(
		`\binstall\b[^;&|]*(?:` +
			`--mode(?:=|\s+)0?[2467][0-7]{3}\b` +
			`|\s-[bcCdDpsTvZ]*m\s*0?[2467][0-7]{3}\b` +
			`)`)

	reChownRoot = regexp.MustCompile(
		`\bchown\b[^;&|]*\s(?:root|0)(?:[:.][^\s;&|]*)?(?:\s|$)`)
	// install accepts root ownership through short -o (including clustered
	// forms) and long --owner (with '=' or whitespace).
	reInstallRootOwner = regexp.MustCompile(
		`\binstall\b[^;&|]*(?:` +
			`--owner(?:=|\s+)(?:root|0)\b` +
			`|\s-[bcCdDpsTvZ]*o\s*(?:root|0)\b` +
			`)`)

	reRedirect = regexp.MustCompile(
		`(?:^|[^<>&0-9]|[0-9])(?:>>?|&>>?)\s*("[^"]*"|'[^']*'|[^\s;&|()<>]+)`)
)

// AuditPKGBUILD performs a best-effort static heuristic audit of PKGBUILD
// source text and returns findings in line order.
//
// It warns about obvious occurrences of privilege escalation (sudo/pkexec),
// remote scripts piped or substituted into a shell (curl|sh, wget|bash and
// related forms), systemctl usage, setuid/setgid modes, root ownership changes,
// and writes/commands targeting paths outside $pkgdir (including absolute
// paths, $HOME/~, and parent-directory escapes).
//
// Findings are advisory warning-severity review hints only: they are never
// blocking by themselves, never change success/exit status, and never authorize
// execution. This is NOT a sandbox and NOT a security boundary. It is line-based
// and can both miss obfuscated behavior and report false positives (for example,
// a string literal mentioning "sudo"). Comments are ignored, but line
// continuations and command substitutions spanning multiple lines are not
// reassembled. Never rely on this function to decide whether a PKGBUILD is
// safe to execute.
func AuditPKGBUILD(src string) []Finding {
	var findings []Finding
	lines := strings.Split(src, "\n")
	for i, raw := range lines {
		lineNo := i + 1
		raw = strings.TrimSuffix(raw, "\r")
		code := stripShellComment(raw)
		if strings.TrimSpace(code) == "" {
			continue
		}

		seen := make(map[string]bool)
		add := func(sev Severity, rule, msg string) {
			if seen[rule] {
				return
			}
			seen[rule] = true
			findings = append(findings, Finding{
				Line:     lineNo,
				Severity: sev,
				Rule:     rule,
				Message:  msg,
			})
		}

		if rePrivEsc.MatchString(code) {
			add(SeverityHigh, RulePrivilegeEscalation,
				"invokes sudo/pkexec/doas; package builds must not escalate privileges")
		}
		if reRemotePipe.MatchString(code) || reRemoteProcSub.MatchString(code) || reRemoteSubshell.MatchString(code) {
			add(SeverityHigh, RuleRemoteShellExec,
				"downloads and executes a remote script in a shell; inspect source and verify checksums")
		}
		if reSystemctl.MatchString(code) {
			add(SeverityHigh, RuleSystemService,
				"invokes systemctl; packages must not manage system services during build or install")
		}
		if reChmodNumericSetuid.MatchString(code) || reChmodSymbolicSetuid.MatchString(code) || reInstallSetuid.MatchString(code) {
			add(SeverityHigh, RuleSetuid,
				"sets setuid/setgid permissions; this is unusual and potentially dangerous")
		}
		if reChownRoot.MatchString(code) || reInstallRootOwner.MatchString(code) {
			add(SeverityHigh, RuleChownRoot,
				"changes file ownership to root; package files should not require root ownership")
		}
		if target, ok := findWriteOutsidePkgdir(code); ok {
			add(SeverityMedium, RuleWriteOutsidePkgdir,
				fmt.Sprintf("writes to %q outside $pkgdir; package files should be installed under $pkgdir", target))
		}
	}
	return findings
}

// stripShellComment removes a shell comment from a single line while
// respecting simple single/double quotes and backslash escapes. It is a
// heuristic helper, not a full shell parser.
func stripShellComment(line string) string {
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if c == '#' && !inSingle && !inDouble {
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' || line[i-1] == ';' || line[i-1] == '(' {
				return line[:i]
			}
		}
	}
	return line
}

func findWriteOutsidePkgdir(code string) (string, bool) {
	for _, m := range reRedirect.FindAllStringSubmatch(code, -1) {
		target := strings.Trim(m[1], `"'`)
		if outsidePkgdir(target) {
			return target, true
		}
	}

	for _, seg := range splitShellSegments(code) {
		tokens := shellWords(seg)
		cmd, args := firstCommand(tokens)
		if cmd == "" {
			continue
		}
		for _, target := range writeTargets(cmd, args) {
			if outsidePkgdir(target) {
				return target, true
			}
		}
	}
	return "", false
}

func writeTargets(cmd string, args []string) []string {
	switch cmd {
	case "cp", "mv", "install", "ln":
		var targets []string
		if t, ok := targetDirectory(args); ok {
			targets = append(targets, t)
		}
		ops := nonOptionOperands(args)
		if cmd == "install" && (hasFlag(args, 'd') || hasLongFlag(args, "--directory")) {
			targets = append(targets, ops...)
			return targets
		}
		if cmd == "mv" {
			// Moving anything outside $pkgdir modifies the system.
			targets = append(targets, ops...)
			return targets
		}
		if len(ops) > 0 {
			targets = append(targets, ops[len(ops)-1])
		}
		return targets
	case "rm", "rmdir", "unlink", "touch", "truncate", "chmod", "chown", "chgrp", "tee", "mkdir":
		return nonOptionOperands(args)
	case "sed":
		return sedTargets(args)
	case "dd":
		var targets []string
		for _, a := range args {
			if strings.HasPrefix(a, "of=") {
				targets = append(targets, strings.TrimPrefix(a, "of="))
			}
		}
		return targets
	case "curl":
		return outputOptionValues(args, 'o', "--output")
	case "wget":
		return outputOptionValues(args, 'O', "--output-document")
	}
	return nil
}

func targetDirectory(args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-t" || a == "--target-directory" {
			if i+1 < len(args) {
				return args[i+1], true
			}
		}
		if strings.HasPrefix(a, "--target-directory=") {
			return strings.TrimPrefix(a, "--target-directory="), true
		}
	}
	return "", false
}

func nonOptionOperands(args []string) []string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		if a == "--" {
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			continue
		}
		out = append(out, a)
	}
	return out
}

func hasFlag(args []string, short byte) bool {
	for _, a := range args {
		if len(a) >= 2 && a[0] == '-' && a[1] != '-' {
			for i := 1; i < len(a); i++ {
				if a[i] == short {
					return true
				}
			}
		}
	}
	return false
}

func hasLongFlag(args []string, long string) bool {
	for _, a := range args {
		if a == long || strings.HasPrefix(a, long+"=") {
			return true
		}
	}
	return false
}

func sedTargets(args []string) []string {
	inPlace := false
	hasExpr := false
	for _, a := range args {
		if a == "-i" || strings.HasPrefix(a, "-i") || a == "--in-place" || strings.HasPrefix(a, "--in-place=") {
			inPlace = true
		}
		if a == "-e" || a == "--expression" || strings.HasPrefix(a, "--expression=") ||
			(strings.HasPrefix(a, "-e") && len(a) > 2) {
			hasExpr = true
		}
	}
	if !inPlace {
		return nil
	}
	ops := nonOptionOperands(args)
	if !hasExpr && len(ops) > 0 {
		// The first operand is the sed script unless -e/--expression was used.
		ops = ops[1:]
	}
	return ops
}

func outputOptionValues(args []string, short byte, long string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if a == long {
			if i+1 < len(args) {
				out = append(out, args[i+1])
				i++
			}
			continue
		}
		if strings.HasPrefix(a, long+"=") {
			out = append(out, strings.TrimPrefix(a, long+"="))
			continue
		}
		if len(a) >= 2 && a[0] == '-' && a[1] == short {
			if len(a) > 2 {
				out = append(out, a[2:])
			} else if i+1 < len(args) {
				out = append(out, args[i+1])
				i++
			}
		}
	}
	return out
}

func outsidePkgdir(raw string) bool {
	t := strings.TrimSpace(strings.Trim(raw, `"'`))
	if t == "" {
		return false
	}
	if hasParentDirSegment(t) {
		return true
	}
	switch t {
	case "/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty":
		return false
	}
	if strings.HasPrefix(t, "/dev/fd/") || strings.HasPrefix(t, "/dev/std") {
		return false
	}
	if underVar(t, "$pkgdir") || underVar(t, "${pkgdir}") {
		return false
	}
	if strings.HasPrefix(t, "/") {
		return true
	}
	if t == "~" || strings.HasPrefix(t, "~/") {
		return true
	}
	if strings.HasPrefix(t, "$HOME") || strings.HasPrefix(t, "${HOME}") {
		return true
	}
	return false
}

// hasParentDirSegment reports whether any '/'-separated path segment is
// exactly "..". It catches parent-directory escapes such as "..", "../x",
// "foo/..", "$pkgdir/../etc", and "/..", while ignoring names that merely
// contain dots (for example "foo..bar" or "...").
func hasParentDirSegment(t string) bool {
	for _, seg := range strings.Split(t, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func underVar(t, prefix string) bool {
	if !strings.HasPrefix(t, prefix) {
		return false
	}
	rest := t[len(prefix):]
	return rest == "" || strings.HasPrefix(rest, "/")
}

func splitShellSegments(s string) []string {
	var segs []string
	start := 0
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble && (c == ';' || c == '|' || c == '&') {
			if i > start {
				segs = append(segs, s[start:i])
			}
			if i+1 < len(s) && (s[i+1] == c || s[i+1] == '&' || s[i+1] == '|') {
				i++
			}
			start = i + 1
		}
	}
	if start < len(s) {
		segs = append(segs, s[start:])
	}
	return segs
}

func shellWords(s string) []string {
	var words []string
	var b strings.Builder
	inSingle, inDouble, escaped := false, false, false
	have := false
	flush := func() {
		if have {
			words = append(words, b.String())
			b.Reset()
			have = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			b.WriteByte(c)
			have = true
			escaped = false
			continue
		}
		switch {
		case c == '\\' && !inSingle:
			escaped = true
			have = true
		case c == '\'' && !inDouble:
			inSingle = !inSingle
			have = true
		case c == '"' && !inSingle:
			inDouble = !inDouble
			have = true
		case (c == ' ' || c == '\t') && !inSingle && !inDouble:
			flush()
		default:
			b.WriteByte(c)
			have = true
		}
	}
	flush()
	return words
}

func firstCommand(tokens []string) (string, []string) {
	for i := 0; i < len(tokens); i++ {
		t := tokens[i]
		if t == "" {
			continue
		}
		switch t {
		case "then", "else", "elif", "do", "if", "while", "until", "for", "case", "in", "{", "}", "(", ")", "!":
			continue
		}
		if isAssignment(t) {
			continue
		}
		switch t {
		case "command", "builtin", "exec", "nohup", "time", "sudo", "pkexec", "doas", "env":
			wrapper := t
			for i+1 < len(tokens) {
				n := tokens[i+1]
				if strings.HasPrefix(n, "-") {
					i++
					continue
				}
				if (wrapper == "env" || wrapper == "sudo" || wrapper == "doas") && isAssignment(n) {
					i++
					continue
				}
				break
			}
			continue
		}
		return filepath.Base(t), tokens[i+1:]
	}
	return "", nil
}

func isAssignment(t string) bool {
	eq := strings.IndexByte(t, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := t[i]
		if c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
			continue
		}
		if i > 0 && c >= '0' && c <= '9' {
			continue
		}
		return false
	}
	return true
}

// BuildOptions controls the small, closed set of additive makepkg flags
// returned by BuildArgs. Flags that install, sync dependencies, bypass
// integrity/architecture/dependency checks, or auto-confirm prompts are not
// representable.
type BuildOptions struct {
	NoCheck bool // --nocheck
}

// BuildArgs returns makepkg arguments for opts. It returns a fresh slice on
// every call and accepts at most one BuildOptions value; with none the default
// flags are returned.
//
// The fixed baseline is --cleanbuild --log (fresh source tree, controlled build
// log); --nocheck is added only when explicitly requested. BuildArgs never
// emits install or sync-dependency flags, privilege-escalating flags, integrity
// or architecture/dependency bypass flags, or automatic confirmation flags.
func BuildArgs(opts ...BuildOptions) []string {
	var o BuildOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	args := []string{"--cleanbuild", "--log"}
	if o.NoCheck {
		args = append(args, "--nocheck")
	}
	return args
}

// geteuid is indirected so tests can exercise the root-refusal path without
// changing the test process credentials.
var geteuid = os.Geteuid

// withoutEnv returns a copy of env omitting entries whose key is in keys.
func withoutEnv(env []string, keys ...string) []string {
	skip := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		skip[k] = struct{}{}
	}
	out := make([]string, 0, len(env))
	for _, entry := range env {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			continue
		}
		if _, drop := skip[entry[:eq]]; drop {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// Build runs makepkg in dir using the supplied Runner.
//
// Build refuses to run when os.Geteuid() == 0 (returning ErrRoot) before
// touching the workspace or invoking the Runner, requires a non-nil Runner and
// an existing workspace directory, removes dangerous environment variables and
// caller HOME, and pins a deterministic C locale. Optional opts (at most one is
// meaningful) select BuildArgs flags; with no opts, default flags are used.
//
// Build never invokes a shell, never emits install/sync-dependency or
// integrity-bypass flags, and contains no unsandboxed or network-enabled
// fallback. In production the injected Runner must execute makepkg inside the
// fixed v1 bwrap sandbox with a private HOME/TMPDIR, network disconnected, and
// the fixed administrator-provisioned rootfs supplying build/check
// dependencies.
func Build(ctx context.Context, r Runner, dir string, opts ...BuildOptions) error {
	if ctx == nil {
		return errors.New("aurbuild: nil context")
	}
	if r == nil {
		return errors.New("aurbuild: nil runner")
	}
	if geteuid() == 0 {
		return ErrRoot
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("aurbuild: build %s: %w", dir, err)
	}
	if dir == "" {
		return errors.New("aurbuild: empty workspace directory")
	}
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("aurbuild: workspace %q: %w", dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("aurbuild: workspace %q is not a directory", dir)
	}

	var o BuildOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	args := BuildArgs(o)
	env := SanitizeEnv(os.Environ())
	// Caller HOME is untrusted build input; the fixed sandbox supplies its own
	// private HOME. SanitizeEnv already drops caller TMPDIR/TEMP/TMP.
	env = withoutEnv(env, "HOME", "LC_ALL", "LANG", "LANGUAGE")
	env = append(env, "LC_ALL=C", "LANG=C")
	if err := r.Run(ctx, dir, env, "makepkg", args...); err != nil {
		return fmt.Errorf("aurbuild: makepkg in %s: %w", dir, err)
	}
	return nil
}
