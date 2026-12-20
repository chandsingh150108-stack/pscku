// Package archinfo provides deterministic, read-only Arch Linux host
// classification for pscku preflight and doctor diagnostics.
//
// All host-dependent observations are supplied through Sources. Tests and
// callers that need hermetic behavior provide their own Sources; Collect never
// falls back to host files or commands for fields those Sources leave unset.
// DefaultSources wires the production probes, which only read files and run
// fixed read-only version/glibc queries through an unprivileged exec runner.
//
// Classification follows docs/research/arch-compatibility.md:
//   - ClassArch: official Arch identity (ID=arch), merged /usr, host pacman.
//   - ClassDerivative: Arch-like labels (ID_LIKE contains "arch") with baseline
//     layout and pacman; best-effort/opt-in only.
//   - ClassUntrusted: pacman and pacman-conf present without an Arch identity
//     (for example bootstrap installations on another distribution); advisory
//     diagnostics only without explicit opt-in.
//   - ClassUnsupported: non-Arch hosts, missing baseline layout/tools, or
//     unreadable/malformed host identity.
//
// The package never mutates the host, never invokes a shell, and uses only the
// Go standard library.
package archinfo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"
)

const (
	// DefaultOSReleasePath is the standard os-release location.
	DefaultOSReleasePath = "/etc/os-release"
	// DefaultKernelReleasePath is the Linux procfs source for `uname -r`.
	DefaultKernelReleasePath = "/proc/sys/kernel/osrelease"

	// MaxOSReleaseBytes is the maximum accepted raw os-release size.
	MaxOSReleaseBytes = 64 * 1024
	// MaxOSReleaseLineBytes is the maximum accepted single line length.
	MaxOSReleaseLineBytes = 8 * 1024
	// MaxOSReleaseLines is the maximum accepted number of lines.
	MaxOSReleaseLines = 1024
	// MaxToolOutputBytes bounds captured command output and parser input.
	MaxToolOutputBytes = 64 * 1024

	maxKernelReleaseBytes = 512
	maxKeyLen             = 128
	maxToolVersionLen     = 128
	maxArchitectureLen    = 64
)

// Sentinel errors returned (possibly wrapped) by this package.
var (
	// ErrOSReleaseTooLarge indicates that os-release exceeded MaxOSReleaseBytes.
	ErrOSReleaseTooLarge = errors.New("archinfo: os-release exceeds maximum size")
	// ErrInvalidOSRelease indicates malformed os-release syntax or content.
	ErrInvalidOSRelease = errors.New("archinfo: malformed os-release")
	// ErrUnsupportedHost is matched by CompatibilityError values.
	ErrUnsupportedHost = errors.New("archinfo: unsupported host")
)

// Severity classifies a Reason. Info explains a positive classification,
// Warning marks a best-effort deviation, and Error makes the host incompatible.
type Severity string

const (
	SeverityInfo    Severity = "info"
	SeverityWarning Severity = "warning"
	SeverityError   Severity = "error"
)

// Classification is the deterministic host support classification.
type Classification string

const (
	// ClassArch is official Arch Linux with merged /usr and pacman available.
	ClassArch Classification = "arch"
	// ClassDerivative is an Arch-based derivative (ID_LIKE=arch) with baseline
	// layout and pacman. It is best-effort and requires explicit opt-in.
	ClassDerivative Classification = "derivative"
	// ClassUntrusted has pacman and pacman-conf but no Arch identity. It is
	// treated as Arch-like/untrusted and requires explicit opt-in.
	ClassUntrusted Classification = "untrusted"
	// ClassUnsupported is a non-Arch host or one missing baseline layout/tools.
	ClassUnsupported Classification = "unsupported"
)

// String returns the class token.
func (c Classification) String() string { return string(c) }

// Supported reports whether the host is the release-gated official Arch class.
func (c Classification) Supported() bool { return c == ClassArch }

// RequiresOptIn reports whether package operations need an explicit
// unsupported-host opt-in. Read-only diagnostics remain available for
// derivatives and untrusted Arch-like hosts.
func (c Classification) RequiresOptIn() bool {
	return c == ClassDerivative || c == ClassUntrusted
}

// Reason is an explicit, structured explanation of a probe result or
// classification decision.
type Reason struct {
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
}

// Features reports detected host capabilities relevant to pscku preflight.
type Features struct {
	Systemd      bool   `json:"systemd"`
	MergedUSR    bool   `json:"merged_usr"`
	X8664        bool   `json:"x86_64"`
	GLIBC        bool   `json:"glibc"`
	GLIBCVersion string `json:"glibc_version,omitempty"`
}

// ToolInfo describes a probed host executable and its parsed version.
type ToolInfo struct {
	Name           string `json:"name"`
	Available      bool   `json:"available"`
	Path           string `json:"path,omitempty"`
	Version        string `json:"version,omitempty"`
	LibalpmVersion string `json:"libalpm_version,omitempty"`
}

// OSRelease is the parsed os-release identity and metadata.
type OSRelease struct {
	ID               string            `json:"id"`
	IDLike           []string          `json:"id_like,omitempty"`
	Name             string            `json:"name,omitempty"`
	PrettyName       string            `json:"pretty_name,omitempty"`
	Version          string            `json:"version,omitempty"`
	VersionID        string            `json:"version_id,omitempty"`
	VersionCodename  string            `json:"version_codename,omitempty"`
	BuildID          string            `json:"build_id,omitempty"`
	Variant          string            `json:"variant,omitempty"`
	VariantID        string            `json:"variant_id,omitempty"`
	HomeURL          string            `json:"home_url,omitempty"`
	SupportURL       string            `json:"support_url,omitempty"`
	BugReportURL     string            `json:"bug_report_url,omitempty"`
	PrivacyPolicyURL string            `json:"privacy_policy_url,omitempty"`
	DocumentationURL string            `json:"documentation_url,omitempty"`
	Logo             string            `json:"logo,omitempty"`
	ANSIColor        string            `json:"ansi_color,omitempty"`
	CPEName          string            `json:"cpe_name,omitempty"`
	Extra            map[string]string `json:"extra,omitempty"`
}

// HostInfo is the complete read-only host snapshot returned by Collect.
type HostInfo struct {
	Class         Classification `json:"class"`
	OSRelease     OSRelease      `json:"os_release"`
	KernelRelease string         `json:"kernel_release,omitempty"`
	Architecture  string         `json:"architecture,omitempty"`
	Pacman        ToolInfo       `json:"pacman"`
	PacmanConf    ToolInfo       `json:"pacman_conf"`
	Features      Features       `json:"features"`
	Reasons       []Reason       `json:"reasons"`
}

// CompatibilityError is a structured error containing all error-severity
// reasons from a HostInfo. It matches ErrUnsupportedHost via errors.Is.
type CompatibilityError struct {
	Class   Classification `json:"class"`
	Reasons []Reason       `json:"reasons"`
}

// Error renders the class and error reasons deterministically.
func (e *CompatibilityError) Error() string {
	var b strings.Builder
	b.WriteString("archinfo: unsupported host")
	if e.Class != "" {
		b.WriteString(" (")
		b.WriteString(string(e.Class))
		b.WriteString(")")
	}
	for _, r := range e.Reasons {
		b.WriteString(": ")
		b.WriteString(r.Code)
		if r.Message != "" {
			b.WriteString(": ")
			b.WriteString(r.Message)
		}
	}
	return b.String()
}

// Is makes errors.Is(err, ErrUnsupportedHost) true for compatibility errors.
func (e *CompatibilityError) Is(target error) bool {
	return target == ErrUnsupportedHost
}

// CompatibilityError returns a structured error when HostInfo has any
// error-severity reason; nil otherwise. Warnings and info reasons do not fail
// compatibility for read-only diagnostics.
func (h HostInfo) CompatibilityError() error {
	var errs []Reason
	for _, r := range h.Reasons {
		if r.Severity == SeverityError {
			errs = append(errs, r)
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return &CompatibilityError{Class: h.Class, Reasons: errs}
}

// Warnings returns all warning-severity reasons in their original order.
func (h HostInfo) Warnings() []Reason {
	var out []Reason
	for _, r := range h.Reasons {
		if r.Severity == SeverityWarning {
			out = append(out, r)
		}
	}
	return out
}

// Errors returns all error-severity reasons in their original order.
func (h HostInfo) Errors() []Reason {
	var out []Reason
	for _, r := range h.Reasons {
		if r.Severity == SeverityError {
			out = append(out, r)
		}
	}
	return out
}

// CommandResult is the captured outcome of an injected command invocation.
type CommandResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// Runner executes a command without a shell and returns captured output.
// Implementations used for host probes must be read-only.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (CommandResult, error)
}

// RunnerFunc adapts a function to Runner.
type RunnerFunc func(ctx context.Context, name string, args ...string) (CommandResult, error)

// Run invokes f.
func (f RunnerFunc) Run(ctx context.Context, name string, args ...string) (CommandResult, error) {
	return f(ctx, name, args...)
}

// Sources contains all injectable host probes. A nil field is treated as an
// unavailable probe; Collect never silently substitutes a real host reader.
type Sources struct {
	// ReadOSRelease returns raw /etc/os-release bytes, normally bounded to
	// MaxOSReleaseBytes.
	ReadOSRelease func() ([]byte, error)
	// ReadUnameRelease returns the kernel release string (uname -r equivalent).
	ReadUnameRelease func() (string, error)
	// CheckMergedUSR reports whether the root filesystem is merged-/usr.
	CheckMergedUSR func() (bool, error)
	// CheckSystemd reports whether systemd boot is detected
	// (/run/systemd/system exists).
	CheckSystemd func() (bool, error)
	// ReadArchitecture returns the host architecture label (for example
	// "x86_64", or runtime.GOARCH's "amd64" alias).
	ReadArchitecture func() (string, error)
	// LookPath resolves executable availability. When nil, availability is
	// inferred from Runner results.
	LookPath func(name string) (string, error)
	// Runner executes fixed read-only version and libc probes.
	Runner Runner
}

// DefaultSources returns production probes. They perform read-only file access
// and unprivileged, fixed read-only command probes only.
func DefaultSources() Sources {
	return Sources{
		ReadOSRelease: func() ([]byte, error) {
			data, err := readBoundedFile(DefaultOSReleasePath, MaxOSReleaseBytes)
			if err != nil {
				if errors.Is(err, errFileLimit) {
					return nil, fmt.Errorf("%w: %s", ErrOSReleaseTooLarge, DefaultOSReleasePath)
				}
				return nil, err
			}
			return data, nil
		},
		ReadUnameRelease: func() (string, error) {
			data, err := readBoundedFile(DefaultKernelReleasePath, maxKernelReleaseBytes)
			if err != nil {
				return "", err
			}
			return strings.TrimSpace(string(data)), nil
		},
		CheckMergedUSR: func() (bool, error) {
			return CheckMergedUSR("/")
		},
		CheckSystemd: defaultSystemdBooted,
		ReadArchitecture: func() (string, error) {
			return defaultArchitecture(), nil
		},
		LookPath: exec.LookPath,
		Runner:   execRunner{},
	}
}

// Detect collects host information using production DefaultSources. It is
// read-only and suitable for doctor/preflight diagnostics.
func Detect(ctx context.Context) HostInfo {
	return Collect(ctx, DefaultSources())
}

var (
	errFileLimit = errors.New("file exceeds size limit")
)

func readBoundedFile(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(data) > max {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", errFileLimit, path, max)
	}
	return data, nil
}

func defaultSystemdBooted() (bool, error) {
	info, err := os.Stat("/run/systemd/system")
	if err == nil {
		return info.IsDir(), nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("stat /run/systemd/system: %w", err)
}

func defaultArchitecture() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	case "386":
		return "i686"
	default:
		return runtime.GOARCH
	}
}

// limitedBuffer retains at most max bytes and discards the remainder while
// reporting full writes so child processes are not terminated by short writes.
type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if b.max <= 0 {
		return n, nil
	}
	if remaining := b.max - b.buf.Len(); remaining > 0 {
		if len(p) > remaining {
			p = p[:remaining]
		}
		_, _ = b.buf.Write(p)
	}
	return n, nil
}

func (b *limitedBuffer) String() string { return b.buf.String() }

// execRunner is the production Runner. It never uses a shell and is only
// invoked by DefaultSources for fixed read-only probes.
type execRunner struct{}

func (execRunner) Run(ctx context.Context, name string, args ...string) (CommandResult, error) {
	if ctx == nil {
		return CommandResult{}, errors.New("archinfo: nil context")
	}
	if strings.TrimSpace(name) == "" {
		return CommandResult{}, errors.New("archinfo: empty command name")
	}

	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = withCLocale(os.Environ())
	stdout := &limitedBuffer{max: MaxToolOutputBytes}
	stderr := &limitedBuffer{max: MaxToolOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	res := CommandResult{Stdout: stdout.String(), Stderr: stderr.String()}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		}
		return res, err
	}
	return res, nil
}

func withCLocale(environ []string) []string {
	out := make([]string, 0, len(environ)+2)
	for _, entry := range environ {
		key := entry
		if i := strings.IndexByte(entry, '='); i >= 0 {
			key = entry[:i]
		}
		switch key {
		case "LC_ALL", "LANG", "LC_MESSAGES", "LANGUAGE":
			continue
		}
		out = append(out, entry)
	}
	return append(out, "LC_ALL=C", "LANG=C")
}

// ParseOSReleaseReader reads at most MaxOSReleaseBytes from r and parses it.
func ParseOSReleaseReader(r io.Reader) (OSRelease, error) {
	if r == nil {
		return OSRelease{}, errors.New("archinfo: nil os-release reader")
	}
	data, err := io.ReadAll(io.LimitReader(r, MaxOSReleaseBytes+1))
	if err != nil {
		return OSRelease{}, fmt.Errorf("archinfo: read os-release: %w", err)
	}
	if len(data) > MaxOSReleaseBytes {
		return OSRelease{}, fmt.Errorf("%w: exceeds %d bytes", ErrOSReleaseTooLarge, MaxOSReleaseBytes)
	}
	return ParseOSRelease(data)
}

// ParseOSRelease parses os-release bytes without a shell, variable expansion,
// command substitution, or environment access. The input is bounded by
// MaxOSReleaseBytes. Comments, blank lines, CRLF, an initial UTF-8 BOM,
// single-quoted literals, double-quoted values with backslash-escaped literal
// characters, and backslash-escaped unquoted values are accepted.
//
// Values are validated as UTF-8 and may not contain control characters.
// Duplicate keys, invalid keys, missing '=', unterminated quotes, trailing
// garbage, shell metacharacters in unquoted values, and oversized input are
// rejected with ErrInvalidOSRelease or ErrOSReleaseTooLarge.
func ParseOSRelease(data []byte) (OSRelease, error) {
	if len(data) > MaxOSReleaseBytes {
		return OSRelease{}, fmt.Errorf("%w: exceeds %d bytes", ErrOSReleaseTooLarge, MaxOSReleaseBytes)
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	if !utf8.Valid(data) {
		return OSRelease{}, fmt.Errorf("%w: input is not valid UTF-8", ErrInvalidOSRelease)
	}

	text := string(data)
	if strings.HasSuffix(text, "\n") {
		text = strings.TrimSuffix(text, "\n")
	}
	lines := strings.Split(text, "\n")
	if len(lines) > MaxOSReleaseLines {
		return OSRelease{}, fmt.Errorf("%w: exceeds %d lines", ErrInvalidOSRelease, MaxOSReleaseLines)
	}

	values := make(map[string]string)
	for i, raw := range lines {
		lineNo := i + 1
		raw = strings.TrimSuffix(raw, "\r")
		if len(raw) > MaxOSReleaseLineBytes {
			return OSRelease{}, fmt.Errorf("%w: line %d exceeds %d bytes", ErrInvalidOSRelease, lineNo, MaxOSReleaseLineBytes)
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if raw[0] == ' ' || raw[0] == '\t' {
			return OSRelease{}, fmt.Errorf("%w: line %d: unexpected leading whitespace", ErrInvalidOSRelease, lineNo)
		}

		eq := strings.IndexByte(raw, '=')
		if eq < 0 {
			return OSRelease{}, fmt.Errorf("%w: line %d: missing '='", ErrInvalidOSRelease, lineNo)
		}
		key := raw[:eq]
		if !validOSReleaseKey(key) {
			return OSRelease{}, fmt.Errorf("%w: line %d: invalid key %q", ErrInvalidOSRelease, lineNo, key)
		}
		if _, dup := values[key]; dup {
			return OSRelease{}, fmt.Errorf("%w: line %d: duplicate key %q", ErrInvalidOSRelease, lineNo, key)
		}
		value, err := parseOSReleaseValue(raw[eq+1:])
		if err != nil {
			return OSRelease{}, fmt.Errorf("%w: line %d: %v", ErrInvalidOSRelease, lineNo, err)
		}
		values[key] = value
	}

	var rel OSRelease
	rel.ID = values["ID"]
	rel.IDLike = strings.Fields(values["ID_LIKE"])
	rel.Name = values["NAME"]
	rel.PrettyName = values["PRETTY_NAME"]
	rel.Version = values["VERSION"]
	rel.VersionID = values["VERSION_ID"]
	rel.VersionCodename = values["VERSION_CODENAME"]
	rel.BuildID = values["BUILD_ID"]
	rel.Variant = values["VARIANT"]
	rel.VariantID = values["VARIANT_ID"]
	rel.HomeURL = values["HOME_URL"]
	rel.SupportURL = values["SUPPORT_URL"]
	rel.BugReportURL = values["BUG_REPORT_URL"]
	rel.PrivacyPolicyURL = values["PRIVACY_POLICY_URL"]
	rel.DocumentationURL = values["DOCUMENTATION_URL"]
	rel.Logo = values["LOGO"]
	rel.ANSIColor = values["ANSI_COLOR"]
	rel.CPEName = values["CPE_NAME"]

	known := map[string]struct{}{
		"ID": {}, "ID_LIKE": {}, "NAME": {}, "PRETTY_NAME": {}, "VERSION": {},
		"VERSION_ID": {}, "VERSION_CODENAME": {}, "BUILD_ID": {}, "VARIANT": {},
		"VARIANT_ID": {}, "HOME_URL": {}, "SUPPORT_URL": {}, "BUG_REPORT_URL": {},
		"PRIVACY_POLICY_URL": {}, "DOCUMENTATION_URL": {}, "LOGO": {},
		"ANSI_COLOR": {}, "CPE_NAME": {},
	}
	for k, v := range values {
		if _, ok := known[k]; ok {
			continue
		}
		if rel.Extra == nil {
			rel.Extra = make(map[string]string)
		}
		rel.Extra[k] = v
	}
	return rel, nil
}

func validOSReleaseKey(key string) bool {
	if len(key) == 0 || len(key) > maxKeyLen {
		return false
	}
	if !((key[0] >= 'A' && key[0] <= 'Z') || key[0] == '_') {
		return false
	}
	for i := 1; i < len(key); i++ {
		c := key[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func forbiddenControl(c byte) bool { return c < 0x20 || c == 0x7f }

func parseOSReleaseValue(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	switch v[0] {
	case '"':
		return parseDoubleQuotedValue(v)
	case '\'':
		return parseSingleQuotedValue(v)
	default:
		return parseUnquotedValue(v)
	}
}

func parseDoubleQuotedValue(v string) (string, error) {
	var b strings.Builder
	for i := 1; i < len(v); i++ {
		c := v[i]
		switch {
		case c == '"':
			if err := validateTrailing(v[i+1:]); err != nil {
				return "", err
			}
			return b.String(), nil
		case c == '\\':
			i++
			if i >= len(v) {
				return "", errors.New("trailing backslash in double-quoted value")
			}
			esc := v[i]
			if forbiddenControl(esc) {
				return "", errors.New("control character in double-quoted escape")
			}
			b.WriteByte(esc)
		default:
			if forbiddenControl(c) {
				return "", errors.New("control character in double-quoted value")
			}
			b.WriteByte(c)
		}
	}
	return "", errors.New("unterminated double-quoted value")
}

func parseSingleQuotedValue(v string) (string, error) {
	for i := 1; i < len(v); i++ {
		c := v[i]
		if c == '\'' {
			if err := validateTrailing(v[i+1:]); err != nil {
				return "", err
			}
			return v[1:i], nil
		}
		if forbiddenControl(c) {
			return "", errors.New("control character in single-quoted value")
		}
	}
	return "", errors.New("unterminated single-quoted value")
}

func parseUnquotedValue(v string) (string, error) {
	var b strings.Builder
	i := 0
	for i < len(v) {
		c := v[i]
		if c == ' ' || c == '\t' {
			break
		}
		if c == '\\' {
			i++
			if i >= len(v) {
				return "", errors.New("trailing backslash in unquoted value")
			}
			esc := v[i]
			if forbiddenControl(esc) {
				return "", errors.New("control character in unquoted escape")
			}
			b.WriteByte(esc)
			i++
			continue
		}
		if forbiddenControl(c) {
			return "", errors.New("control character in unquoted value")
		}
		switch c {
		case '"', '\'', '`', '$', ';', '&', '|', '<', '>', '(', ')':
			return "", fmt.Errorf("unquoted value contains shell metacharacter %q", c)
		}
		b.WriteByte(c)
		i++
	}
	if err := validateTrailing(v[i:]); err != nil {
		return "", err
	}
	return b.String(), nil
}

func validateTrailing(rest string) error {
	if rest == "" {
		return nil
	}
	i := 0
	for i < len(rest) && (rest[i] == ' ' || rest[i] == '\t') {
		i++
	}
	if i == len(rest) {
		return nil
	}
	if i == 0 {
		return fmt.Errorf("unexpected content %q after value", rest)
	}
	if rest[i] == '#' || rest[i] == ';' {
		return nil
	}
	return fmt.Errorf("unexpected trailing content %q", rest[i:])
}

// CheckMergedUSR verifies that root has the Arch merged-/usr layout: /bin and
// /sbin are symlinks to usr/bin, and /lib and /lib64 are symlinks to usr/lib.
// It inspects only metadata and symlink targets, never follows symlinks for
// writes, and returns (false, nil) for missing or mismatched entries.
func CheckMergedUSR(root string) (bool, error) {
	if strings.TrimSpace(root) == "" {
		return false, errors.New("archinfo: empty merged-usr root")
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return false, fmt.Errorf("archinfo: resolve root %q: %w", root, err)
	}
	checks := []struct {
		name string
		want string
	}{
		{name: "bin", want: "usr/bin"},
		{name: "sbin", want: "usr/bin"},
		{name: "lib", want: "usr/lib"},
		{name: "lib64", want: "usr/lib"},
	}
	for _, check := range checks {
		path := filepath.Join(rootAbs, check.name)
		info, err := os.Lstat(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return false, nil
			}
			return false, fmt.Errorf("archinfo: lstat %s: %w", path, err)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return false, nil
		}
		target, err := os.Readlink(path)
		if err != nil {
			return false, fmt.Errorf("archinfo: readlink %s: %w", path, err)
		}
		var resolved string
		if filepath.IsAbs(target) {
			resolved = filepath.Clean(target)
		} else {
			resolved = filepath.Clean(filepath.Join(filepath.Dir(path), target))
		}
		if resolved != filepath.Join(rootAbs, check.want) {
			return false, nil
		}
	}
	return true, nil
}

// parseVersionToken validates a version token, optionally prefixed with "v".
// Version strings are kept opaque; only safe display/token characters are kept.
func parseVersionToken(tok string) (string, bool) {
	tok = strings.Trim(tok, "()[]{}.,;:")
	if len(tok) > 1 && (tok[0] == 'v' || tok[0] == 'V') && tok[1] >= '0' && tok[1] <= '9' {
		tok = tok[1:]
	}
	if len(tok) == 0 || len(tok) > maxToolVersionLen {
		return "", false
	}
	if tok[0] < '0' || tok[0] > '9' {
		return "", false
	}
	for i := 1; i < len(tok); i++ {
		c := tok[i]
		if (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
			continue
		}
		switch c {
		case '.', '+', '~', ':', '_', '-':
			continue
		default:
			return "", false
		}
	}
	return tok, true
}

func scanToolVersion(output string, names ...string) (string, bool) {
	if len(output) > MaxToolOutputBytes {
		output = output[:MaxToolOutputBytes]
	}
	fields := strings.Fields(output)
	for i := 0; i+1 < len(fields); i++ {
		word := strings.ToLower(strings.Trim(fields[i], "(),;:[]"))
		for _, name := range names {
			if word == name {
				if v, ok := parseVersionToken(fields[i+1]); ok {
					return v, true
				}
			}
		}
	}
	return "", false
}

// ParsePacmanVersion extracts the pacman and libalpm version tokens from
// `pacman --version` output. It tolerates the ASCII-art banner and multiple
// lines without relying on fixed spacing.
func ParsePacmanVersion(output string) (version, libalpm string, err error) {
	if len(output) > MaxToolOutputBytes {
		return "", "", fmt.Errorf("archinfo: pacman version output exceeds %d bytes", MaxToolOutputBytes)
	}
	version, ok := scanToolVersion(output, "pacman")
	if !ok {
		return "", "", errors.New("archinfo: pacman version not found in --version output")
	}
	libalpm, _ = scanToolVersion(output, "libalpm")
	return version, libalpm, nil
}

// ParsePacmanConfVersion extracts the version token from `pacman-conf
// --version` output, accepting both "pacman-conf v1.0.0" and a bare "v1.0.0".
func ParsePacmanConfVersion(output string) (string, error) {
	if len(output) > MaxToolOutputBytes {
		return "", fmt.Errorf("archinfo: pacman-conf version output exceeds %d bytes", MaxToolOutputBytes)
	}
	if v, ok := scanToolVersion(output, "pacman-conf"); ok {
		return v, nil
	}
	// Accept the older/terser bare-version form on a single non-empty line.
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) == 1 {
			if v, ok := parseVersionToken(fields[0]); ok {
				return v, nil
			}
		}
		break
	}
	return "", errors.New("archinfo: pacman-conf version not found in --version output")
}

// ParseGLIBCVersion extracts the version from `getconf GNU_LIBC_VERSION`
// output such as "glibc 2.44".
func ParseGLIBCVersion(output string) (string, error) {
	if len(output) > MaxToolOutputBytes {
		return "", fmt.Errorf("archinfo: glibc version output exceeds %d bytes", MaxToolOutputBytes)
	}
	if v, ok := scanToolVersion(output, "glibc"); ok {
		return v, nil
	}
	return "", errors.New("archinfo: glibc version not found in getconf output")
}

type toolProbeStatus int

const (
	probeStatusOK toolProbeStatus = iota
	probeStatusNotFound
	probeStatusNoRunner
	probeStatusCommandFailed
	probeStatusUnparsed
)

type versionParser func(output string) (version, libalpm string, err error)

type toolProbe struct {
	tool   ToolInfo
	status toolProbeStatus
	detail string
}

func probeVersionTool(ctx context.Context, sources Sources, name string, args []string, parse versionParser) toolProbe {
	probe := toolProbe{tool: ToolInfo{Name: name}}
	found := false

	if sources.LookPath != nil {
		path, err := sources.LookPath(name)
		if err != nil || strings.TrimSpace(path) == "" {
			probe.status = probeStatusNotFound
			if err != nil {
				probe.detail = err.Error()
			}
			return probe
		}
		probe.tool.Path = path
		probe.tool.Available = true
		found = true
	}

	if sources.Runner == nil {
		probe.status = probeStatusNoRunner
		if !found {
			probe.tool.Available = false
		}
		return probe
	}

	res, err := sources.Runner.Run(ctx, name, args...)
	if err != nil || res.ExitCode != 0 {
		if err != nil {
			probe.detail = err.Error()
		} else {
			probe.detail = fmt.Sprintf("exit code %d", res.ExitCode)
		}
		if !found {
			if commandNotFound(err, res) {
				probe.tool.Available = false
				probe.status = probeStatusNotFound
			} else {
				probe.tool.Available = false
				probe.status = probeStatusCommandFailed
			}
			return probe
		}
		probe.status = probeStatusCommandFailed
		return probe
	}
	if !found {
		probe.tool.Available = true
	}

	version, libalpm, err := parse(res.Stdout)
	if err != nil {
		probe.status = probeStatusUnparsed
		probe.detail = err.Error()
		return probe
	}
	probe.tool.Version = version
	probe.tool.LibalpmVersion = libalpm
	probe.status = probeStatusOK
	return probe
}

func commandNotFound(err error, res CommandResult) bool {
	if res.ExitCode == 127 {
		return true
	}
	if err == nil {
		return false
	}
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
		return true
	}
	var execErr *exec.Error
	if errors.As(err, &execErr) {
		return true
	}
	return false
}

// Collect probes the host using only the supplied Sources and returns a
// deterministic classification, feature flags, tool versions, and explicit
// reasons. Nil Sources fields are reported as unavailable probes and never
// trigger real host access.
func Collect(ctx context.Context, sources Sources) HostInfo {
	if ctx == nil {
		ctx = context.Background()
	}

	info := HostInfo{}
	var reasons []Reason
	add := func(code string, severity Severity, format string, args ...any) {
		reasons = append(reasons, Reason{
			Code:     code,
			Severity: severity,
			Message:  fmt.Sprintf(format, args...),
		})
	}

	// os-release identity.
	osOK := false
	if sources.ReadOSRelease == nil {
		add("probe.os_release_unavailable", SeverityError, "os-release reader is not configured")
	} else {
		data, err := sources.ReadOSRelease()
		if err != nil {
			add("os_release.unavailable", SeverityError, "cannot read os-release: %v", err)
		} else {
			rel, parseErr := ParseOSRelease(data)
			if parseErr != nil {
				add("os_release.invalid", SeverityError, "cannot parse os-release: %v", parseErr)
			} else {
				info.OSRelease = rel
				osOK = true
			}
		}
	}

	// Kernel release.
	if sources.ReadUnameRelease == nil {
		add("probe.kernel_release_unavailable", SeverityWarning, "kernel release reader is not configured")
	} else {
		release, err := sources.ReadUnameRelease()
		if err != nil {
			add("kernel_release.unavailable", SeverityWarning, "cannot read kernel release: %v", err)
		} else {
			release = strings.TrimSpace(release)
			switch {
			case release == "":
				add("kernel_release.empty", SeverityWarning, "kernel release probe returned an empty string")
			case len(release) > maxKernelReleaseBytes || !printableASCII(release):
				add("kernel_release.invalid", SeverityWarning, "kernel release probe returned invalid text")
			default:
				info.KernelRelease = release
			}
		}
	}

	// Merged /usr layout.
	merged := false
	if sources.CheckMergedUSR == nil {
		add("probe.merged_usr_unavailable", SeverityError, "merged-usr checker is not configured")
	} else {
		ok, err := sources.CheckMergedUSR()
		if err != nil {
			add("probe.merged_usr_failed", SeverityError, "merged-usr check failed: %v", err)
		} else {
			merged = ok
		}
	}
	info.Features.MergedUSR = merged

	// systemd boot.
	systemd := false
	if sources.CheckSystemd == nil {
		add("probe.systemd_unavailable", SeverityWarning, "systemd boot probe is not configured")
	} else {
		ok, err := sources.CheckSystemd()
		if err != nil {
			add("feature.systemd_unavailable", SeverityWarning, "systemd boot probe failed: %v", err)
		} else {
			systemd = ok
			if !ok {
				add("feature.systemd_missing", SeverityWarning, "systemd boot not detected (/run/systemd/system is absent)")
			}
		}
	}
	info.Features.Systemd = systemd

	// Architecture.
	architecture := ""
	if sources.ReadArchitecture == nil {
		add("probe.architecture_unavailable", SeverityWarning, "architecture reader is not configured")
	} else {
		raw, err := sources.ReadArchitecture()
		if err != nil {
			add("feature.architecture_unavailable", SeverityWarning, "architecture probe failed: %v", err)
		} else {
			architecture = normalizeArchitecture(raw)
			if architecture == "" {
				add("feature.architecture_invalid", SeverityWarning, "architecture probe returned invalid text")
			} else {
				info.Architecture = architecture
			}
		}
	}
	info.Features.X8664 = architecture == "x86_64"
	if architecture != "" && !info.Features.X8664 {
		add("feature.non_x86_64", SeverityWarning, "host architecture %q is not x86_64; only x86_64 is release-gated", architecture)
	}

	// Host tools.
	pacmanProbe := probeVersionTool(ctx, sources, "pacman", []string{"--version"},
		func(output string) (string, string, error) {
			version, libalpm, err := ParsePacmanVersion(output)
			return version, libalpm, err
		})
	info.Pacman = pacmanProbe.tool
	addToolProbeReason(&reasons, "pacman", pacmanProbe)

	pacmanConfProbe := probeVersionTool(ctx, sources, "pacman-conf", []string{"--version"},
		func(output string) (string, string, error) {
			version, err := ParsePacmanConfVersion(output)
			return version, "", err
		})
	info.PacmanConf = pacmanConfProbe.tool
	addToolProbeReason(&reasons, "pacman-conf", pacmanConfProbe)

	// glibc (via read-only getconf probe).
	glibcProbe := probeVersionTool(ctx, sources, "getconf", []string{"GNU_LIBC_VERSION"},
		func(output string) (string, string, error) {
			version, err := ParseGLIBCVersion(output)
			return version, "", err
		})
	if glibcProbe.status == probeStatusOK && glibcProbe.tool.Version != "" {
		info.Features.GLIBC = true
		info.Features.GLIBCVersion = glibcProbe.tool.Version
	} else {
		switch glibcProbe.status {
		case probeStatusUnparsed:
			add("feature.glibc_unavailable", SeverityWarning, "getconf GNU_LIBC_VERSION output did not report glibc")
		case probeStatusCommandFailed:
			add("feature.glibc_unavailable", SeverityWarning, "getconf GNU_LIBC_VERSION probe failed: %s", glibcProbe.detail)
		case probeStatusNoRunner:
			add("feature.glibc_unavailable", SeverityWarning, "glibc version runner is not configured")
		case probeStatusNotFound:
			add("feature.glibc_unavailable", SeverityWarning, "cannot verify glibc: getconf is not available")
		}
	}

	// Classification.
	id := strings.ToLower(strings.TrimSpace(info.OSRelease.ID))
	idLike := normalizeTokens(info.OSRelease.IDLike)
	hasArchLike := containsToken(idLike, "arch")

	switch {
	case !osOK:
		info.Class = ClassUnsupported
		add("host.unsupported", SeverityError, "host identity could not be established because os-release is unavailable or malformed")
	case id == "":
		info.Class = ClassUnsupported
		add("os_release.id_missing", SeverityError, "os-release does not define ID")
		add("host.unsupported", SeverityError, "host os-release does not identify an operating system")
	case id == "arch":
		if !merged {
			add("layout.unmerged_usr", SeverityError, "official Arch identity requires a merged /usr layout (/bin, /sbin, /lib, /lib64 symlinks into /usr)")
		}
		if !info.Pacman.Available {
			add("tool.pacman_missing", SeverityError, "official Arch identity requires host pacman")
		}
		if merged && info.Pacman.Available {
			info.Class = ClassArch
			if buildID := strings.TrimSpace(info.OSRelease.BuildID); buildID != "" && buildID != "rolling" {
				add("os_release.build_id_non_rolling", SeverityWarning, "os-release BUILD_ID=%q is not \"rolling\"; host may be a snapshot or derivative", buildID)
			}
			add("host.arch", SeverityInfo, "official Arch Linux detected (ID=arch, merged /usr, pacman available)")
		} else {
			info.Class = ClassUnsupported
			add("host.unsupported", SeverityError, "Arch identity is present but required baseline layout/tools are missing")
		}
	case hasArchLike:
		if !merged {
			add("layout.unmerged_usr", SeverityError, "Arch-based derivative requires a merged /usr layout")
		}
		if !info.Pacman.Available {
			add("tool.pacman_missing", SeverityError, "Arch-based derivative requires host pacman")
		}
		if merged && info.Pacman.Available {
			info.Class = ClassDerivative
			add("host.derivative", SeverityWarning, "Arch-based derivative detected (ID=%q, ID_LIKE=%q); best-effort only, not official Arch", id, strings.Join(info.OSRelease.IDLike, " "))
		} else {
			info.Class = ClassUnsupported
			add("host.unsupported", SeverityError, "Arch-based derivative does not meet baseline layout/tool requirements")
		}
	default:
		if info.Pacman.Available && info.PacmanConf.Available && merged {
			info.Class = ClassUntrusted
			add("host.untrusted", SeverityWarning, "pacman and pacman-conf are present without an Arch identity (ID=%q); host is Arch-like/untrusted and requires explicit opt-in", id)
		} else {
			info.Class = ClassUnsupported
			if !merged {
				add("layout.unmerged_usr", SeverityError, "non-Arch host does not have a merged /usr layout")
			}
			if !info.Pacman.Available {
				add("tool.pacman_missing", SeverityError, "pacman is not available")
			} else if !info.PacmanConf.Available {
				add("tool.pacman_conf_missing", SeverityError, "pacman-conf is not available")
			}
			add("host.unsupported", SeverityError, "distribution ID=%q (ID_LIKE=%q) is not Arch Linux or an Arch-based derivative", id, strings.Join(info.OSRelease.IDLike, " "))
		}
	}

	// Arch and derivative classes remain usable for diagnostics if pacman-conf
	// is absent, but configuration resolution needs it, so surface a warning.
	if (info.Class == ClassArch || info.Class == ClassDerivative) && !info.PacmanConf.Available {
		add("tool.pacman_conf_missing", SeverityWarning, "pacman-conf is not available; configuration resolution will be limited")
	}

	info.Reasons = reasons
	return info
}

func addToolProbeReason(reasons *[]Reason, name string, probe toolProbe) {
	add := func(code string, severity Severity, format string, args ...any) {
		*reasons = append(*reasons, Reason{
			Code:     code,
			Severity: severity,
			Message:  fmt.Sprintf(format, args...),
		})
	}
	switch probe.status {
	case probeStatusCommandFailed:
		if probe.tool.Available {
			detail := probe.detail
			if detail == "" {
				detail = "command failed"
			}
			add("tool."+safeReasonComponent(name)+"_version_failed", SeverityWarning, "%s is present but version probe failed: %s", name, detail)
		}
	case probeStatusUnparsed:
		add("tool."+safeReasonComponent(name)+"_version_unparsed", SeverityWarning, "%s --version output did not contain a parseable version", name)
	case probeStatusNoRunner:
		if probe.tool.Available {
			add("tool."+safeReasonComponent(name)+"_version_unavailable", SeverityWarning, "%s is present but no version runner is configured", name)
		}
	}
}

func safeReasonComponent(name string) string {
	name = strings.ToLower(name)
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			b.WriteByte(c)
		case c == '-':
			b.WriteByte('_')
		}
	}
	return b.String()
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func normalizeArchitecture(raw string) string {
	arch := strings.ToLower(strings.TrimSpace(raw))
	if arch == "" || len(arch) > maxArchitectureLen || !printableASCII(arch) || strings.ContainsAny(arch, " \t") {
		return ""
	}
	switch arch {
	case "amd64", "x86-64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	case "386", "i386":
		return "i686"
	default:
		return arch
	}
}

func normalizeTokens(tokens []string) []string {
	out := make([]string, 0, len(tokens))
	for _, token := range tokens {
		token = strings.ToLower(strings.TrimSpace(token))
		if token != "" {
			out = append(out, token)
		}
	}
	return out
}

func containsToken(tokens []string, want string) bool {
	for _, token := range tokens {
		if token == want {
			return true
		}
	}
	return false
}
