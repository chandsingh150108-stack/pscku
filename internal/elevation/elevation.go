// Package elevation implements the unprivileged client side of pscku's fixed
// helper elevation boundary.
//
// # Fixed boundary
//
// There is exactly one privileged pscku executable: the fixed root-owned,
// non-setuid helper at HelperPath ("/usr/lib/pscku/pscku-helper"). This package
// never invokes that helper directly and never invokes any package manager,
// shell, or direct elevation target. It launches only the helper path, only
// through one administrator-configured fixed system elevator (sudo, doas, or
// pkexec) with a fixed absolute executable path. There is no fallback chain, no
// retry with another elevator, no helper path configuration, no PATH-based
// helper/elevator selection, and no direct package-manager invocation anywhere
// in this package.
//
// The fixed elevator command lines are:
//
//	sudo   : /usr/bin/sudo   --                         /usr/lib/pscku/pscku-helper <action> [operands...]
//	doas   : /usr/bin/doas                              /usr/lib/pscku/pscku-helper <action> [operands...]
//	pkexec : /usr/bin/pkexec --disable-internal-agent   /usr/lib/pscku/pscku-helper <action> [operands...]
//
// sudo receives a terminating "--" and pkexec receives its fixed
// --disable-internal-agent option before the helper path. doas has no "--" in
// its documented synopsis and is invoked with only its fixed absolute helper
// path and validated operands, so no option parsing is exposed. No sudo
// askpass, stdin-password, login, preserve-environment, or shell flag is ever
// supplied. The package never reads, prompts for, stores, forwards, or logs
// passwords, askpass output, GUI prompts, or authentication secrets;
// authentication is owned entirely by the administrator-configured system
// elevator.
//
// # Closed request grammar
//
// Requests are validated locally (and independently by the helper on the
// privileged side) against a closed action set:
//
//	install <targets...>      one to 256 validated install targets
//	remove <name>...          one to 256 exact package names
//	full-upgrade              no operands
//
// Install targets are an optional single "repo/" qualifier (repo is 1..64 ASCII
// bytes matching ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$, not "local"), an exact
// package name matching ^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$, and an optional
// version constraint using one of >=, <=, =, >, or < followed by a
// 1..255-byte version token matching ^[A-Za-z0-9@._+~:-]{1,255}$. Remove
// operands are exact package names only (no repository qualifier or version
// constraint). Duplicate operands, empty lists where operands are required,
// operands for full-upgrade, leading '-' or '.', bare '-', paths, URLs, '..',
// whitespace, control bytes, shell metacharacters, non-ASCII bytes, and
// oversized counts/tokens are rejected before any availability check or
// process spawn. Invalid requests map to ErrRejected / "helper.rejected" (5).
//
// # Environment, working directory, and stdio mapping
//
// The child environment is built exclusively from this fixed allowlist; the
// caller's environment is never read or copied:
//
//	LC_ALL=C
//	LANG=C
//	PATH=/usr/bin:/bin
//
// This guarantees that inherited loader variables (LD_*), shell hooks,
// SUDO_ASKPASS/ASKPASS, PSCKU_ELEVATE, and a caller-controlled PATH cannot
// influence selection or the child. Helper and elevator paths are absolute
// constants and are verified through the injected LookPath function, which is
// only ever called with those fixed absolute paths; a missing executable or a
// returned path that differs from the fixed path is refused as unavailable.
//
// The working directory is always "/" (WorkingDirectory). It is never the
// caller's current directory.
//
// Streams are represented by Streams{Stdin, Stderr}. There is deliberately no
// stdout field: interactive mutations require both stdin and stderr to be
// interactive terminals (checked through the injected TTY function), and the
// child receives:
//
//	stdin  <- pscku stdin TTY
//	stdout -> pscku stderr TTY  (never pscku stdout)
//	stderr -> pscku stderr TTY
//
// Thus helper/elevator/pacman output and prompts can never contaminate pscku
// stdout, which remains reserved for requested data or one JSON envelope. A
// non-TTY, missing stream, or nil stream fails closed before availability
// checks or execution with ErrUnattended / "policy.unattended_unsupported" (5).
// Running this client with euid 0 is refused before any spawn with ErrRoot /
// "policy.root_execution_denied" (5).
//
// # Outcome mapping and secret handling
//
// Runner results and errors are mapped to typed, canonical errors without
// ever rendering the underlying runner/lookpath error text, raw environment,
// argv, or child output. Error.Error is built only from fixed package strings:
//
//	condition                                            sentinel         canonical code                  exit
//	invalid/unsupported request grammar                  ErrRejected      helper.rejected                 5
//	helper-owned rejection/protocol exit 64 or 65        ErrRejected      helper.rejected                 5
//	busy (runner EBUSY/ETXTBSY or helper exit 75)        ErrBusy          environment.lock_busy           3
//	context canceled/deadline, or pkexec exit 126        ErrCanceled      cancelled                       5
//	pkexec exit 127, sudo/doas exit 1, permission error  ErrDenied        elevation.denied                5
//	invalid elevator, missing/mismatched fixed helper    ErrUnavailable   elevation.unavailable           3
//	or elevator, spawn error/ENOENT, sudo/doas 126/127
//	other non-zero helper/elevator exit or signal        ErrExit          transaction.failed              1
//	non-TTY/missing interactive streams                  ErrUnattended    policy.unattended_unsupported    5
//	client invoked with euid 0                           ErrRoot          policy.root_execution_denied     5
//
// The raw process exit status is retained only in the typed Error.ProcessExit
// field (and Result.ExitCode) for bounded caller diagnostics; it is never used
// as pscku's canonical exit status. The Error type never retains or exposes a
// runner error, lookpath error, stderr/stdout text, environment, or password.
//
// Helper-owned exit numbers 64/65/75 follow the sysexits-style range so they do
// not collide with sudo/doas generic status 1 or pkexec's 126/127 semantics;
// the authoritative privileged helper repeats all validation and owns its own
// audit/fail-closed behavior.
package elevation

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"unsafe"
)

const (
	// HelperPath is the fixed root-owned, non-setuid v1 helper path.
	HelperPath = "/usr/lib/pscku/pscku-helper"

	// SudoPath, DoasPath, and PkexecPath are the fixed absolute paths of the
	// supported administrator-configured system elevators. No other path is
	// accepted and no PATH lookup is used to choose among them.
	SudoPath   = "/usr/bin/sudo"
	DoasPath   = "/usr/bin/doas"
	PkexecPath = "/usr/bin/pkexec"

	// WorkingDirectory is the fixed child working directory.
	WorkingDirectory = "/"

	// FixedPathValue is the fixed PATH value supplied to the fixed system
	// elevator. It is an absolute, root-owned system directory list and is
	// never derived from the caller's environment.
	FixedPathValue = "/usr/bin:/bin"

	// Canonical pscku exit statuses used by Error.Exit. Raw child statuses are
	// never passed through as canonical statuses.
	CanonicalExitSuccess     = 0
	CanonicalExitRuntime     = 1
	CanonicalExitEnvironment = 3
	CanonicalExitRefused     = 5

	// Fixed helper/elevator protocol exit numbers recognized by the client.
	// The helper uses its own range (64/65/75) distinct from sudo/doas generic
	// failure (1) and pkexec authentication semantics (126/127).
	HelperExitRejected      = 64
	HelperExitProtocolError = 65
	HelperExitBusy          = 75
	ElevatorExitDismissed   = 126
	ElevatorExitDenied      = 127

	maxPackageTargets   = 256
	maxOperandTotalSize = 64 * 1024
	maxInstallOperand   = 64 + 1 + 255 + 2 + 255
	maxPackageNameLen   = 255
)

// Canonical error-code strings from the CLI v1 contract.
const (
	CodeHelperRejected              = "helper.rejected"
	CodeEnvironmentLockBusy         = "environment.lock_busy"
	CodeCancelled                   = "cancelled"
	CodeElevationDenied             = "elevation.denied"
	CodeElevationUnavailable        = "elevation.unavailable"
	CodeTransactionFailed           = "transaction.failed"
	CodePolicyUnattendedUnsupported = "policy.unattended_unsupported"
	CodePolicyRootExecutionDenied   = "policy.root_execution_denied"
)

// Sentinel error kinds returned (possibly wrapped) by this package.
var (
	// ErrRejected indicates an invalid/unsupported closed helper request or a
	// privileged helper rejection. ErrInvalidRequest is an alias.
	ErrRejected       = errors.New("elevation: helper request rejected")
	ErrInvalidRequest = ErrRejected
	// ErrBusy indicates a busy elevation/helper resource.
	ErrBusy = errors.New("elevation: busy")
	// ErrCanceled indicates canceled/timed-out authentication or elevation.
	ErrCanceled = errors.New("elevation: canceled")
	// ErrDenied indicates authentication or elevation policy denial.
	ErrDenied = errors.New("elevation: denied")
	// ErrUnavailable indicates an absent/unusable fixed helper, elevator, or
	// failed process launch.
	ErrUnavailable = errors.New("elevation: unavailable")
	// ErrExit indicates the helper/elevator exited unsuccessfully with a
	// generic non-zero status or signal.
	ErrExit = errors.New("elevation: helper exited unsuccessfully")
	// ErrUnattended indicates a non-interactive/missing stream pair.
	ErrUnattended = errors.New("elevation: interactive TTY required")
	// ErrRoot indicates an attempt to use the elevation client with euid 0.
	ErrRoot = errors.New("elevation: root orchestration refused")
)

// Fixed reason tokens attached to typed errors. They are closed constants and
// never contain caller-controlled text, environment values, or child output.
const (
	reasonInvalidAction     = "invalid_action"
	reasonInvalidOperands   = "invalid_operands"
	reasonDuplicateOperand  = "duplicate_operand"
	reasonInvalidElevator   = "invalid_elevator"
	reasonRootInvocation    = "root_invocation"
	reasonStdinNotTTY       = "stdin_not_tty"
	reasonStderrNotTTY      = "stderr_not_tty"
	reasonContextCanceled   = "context_canceled"
	reasonContextTimeout    = "context_deadline"
	reasonPkexecDismissed   = "pkexec_dismissed"
	reasonPkexecDenied      = "pkexec_denied"
	reasonAuthOrPolicyDeny  = "auth_or_policy_denied"
	reasonElevatorExecError = "elevator_exec_failed"
	reasonPermission        = "permission_denied"
	reasonSpawnFailure      = "spawn_failed"
	reasonRunnerBusy        = "runner_busy"
	reasonHelperRejected    = "helper_rejected"
	reasonHelperProtocol    = "helper_protocol_error"
	reasonHelperBusy        = "helper_busy"
	reasonHelperExit        = "helper_exit"
	reasonLookPathFailed    = "lookpath_failed"
	reasonPathMismatch      = "path_mismatch"
)

// Error is the typed error returned by this package.
//
// Error deliberately renders only fixed sentinel/reason strings. It never
// stores or formats an underlying runner/lookpath error, child output, argv,
// environment, or any credential, so secrets cannot leak through formatting.
type Error struct {
	// Kind is the typed sentinel (for example ErrDenied or ErrCanceled).
	Kind error
	// Code is the canonical pscku error code string.
	Code string
	// Exit is the canonical pscku exit status (1, 3, or 5).
	Exit int
	// Op is a fixed operation token ("validate", "elevate").
	Op string
	// Elevator is the selected fixed elevator kind, if any.
	Elevator ElevatorKind
	// ProcessExit is the raw helper/elevator process exit status when known.
	// It is diagnostic data only and is never used as pscku's exit status.
	ProcessExit int
	// Reason is a closed, fixed reason token.
	Reason string
}

// Error implements error without including any untrusted or captured text.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	kind := e.Kind
	if kind == nil {
		kind = errors.New("elevation: error")
	}
	if e.Op != "" {
		return "elevation: " + e.Op + ": " + kind.Error()
	}
	return kind.Error()
}

// Unwrap exposes only the typed sentinel kind.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Kind
}

// Is reports whether target matches the typed sentinel kind.
func (e *Error) Is(target error) bool {
	if e == nil || target == nil {
		return false
	}
	if e.Kind == target {
		return true
	}
	return e.Kind != nil && errors.Is(e.Kind, target)
}

func newError(kind error, code string, exit int, op string, elevator ElevatorKind, processExit int, reason string) *Error {
	return &Error{
		Kind:        kind,
		Code:        code,
		Exit:        exit,
		Op:          op,
		Elevator:    sanitizeElevator(elevator),
		ProcessExit: processExit,
		Reason:      reason,
	}
}

// sanitizeElevator restricts Error.Elevator to the fixed enum so an invalid
// caller-supplied value can never be retained in error formatting.
func sanitizeElevator(kind ElevatorKind) ElevatorKind {
	switch kind {
	case ElevatorSudo, ElevatorDoas, ElevatorPkexec:
		return kind
	default:
		return ""
	}
}

// Action is one of the closed v1 helper actions.
type Action string

const (
	// ActionInstall maps to the helper action "install".
	ActionInstall Action = "install"
	// ActionRemove maps to the helper action "remove".
	ActionRemove Action = "remove"
	// ActionFullUpgrade maps to the helper action "full-upgrade".
	ActionFullUpgrade Action = "full-upgrade"
)

// Request is a validated closed helper request: an action plus exact operands.
type Request struct {
	Action   Action
	Operands []string
}

var (
	// packageNameRE follows the CLI contract package-name grammar and rejects
	// leading '-', leading '.', paths, whitespace, control bytes, non-ASCII,
	// and shell metacharacters.
	packageNameRE = regexp.MustCompile(`^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$`)
	// repoNameRE validates the optional single repository qualifier.
	repoNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	// versionTokenRE validates the optional install version constraint token.
	versionTokenRE = regexp.MustCompile(`^[A-Za-z0-9@._+~:-]{1,255}$`)
)

// NewRequest validates action and operands against the closed helper grammar
// and returns a request that owns a copy of operands.
func NewRequest(action Action, operands ...string) (Request, error) {
	req := Request{Action: action, Operands: cloneStrings(operands)}
	if err := validateRequest(req); err != nil {
		return Request{}, err
	}
	return req, nil
}

// ParseArgs parses the helper argv form "<action> [operands...]" strictly and
// returns a validated Request. No generic option parser is used; unknown
// actions, options, extra operands, and malformed targets are rejected.
func ParseArgs(args []string) (Request, error) {
	if len(args) == 0 {
		return Request{}, rejectedError(reasonInvalidAction)
	}
	return NewRequest(Action(args[0]), args[1:]...)
}

// Validate revalidates a Request value, rejecting a manually mutated request.
func (r Request) Validate() error {
	return validateRequest(r)
}

// Args returns a fresh helper argv slice: action followed by operands.
func (r Request) Args() []string {
	args := make([]string, 0, 1+len(r.Operands))
	args = append(args, string(r.Action))
	args = append(args, r.Operands...)
	return args
}

func validateRequest(req Request) error {
	switch req.Action {
	case ActionInstall:
		if err := validateOperands(req.Operands, true); err != nil {
			return err
		}
	case ActionRemove:
		if err := validateOperands(req.Operands, false); err != nil {
			return err
		}
	case ActionFullUpgrade:
		if len(req.Operands) != 0 {
			return rejectedError(reasonInvalidOperands)
		}
	default:
		return rejectedError(reasonInvalidAction)
	}
	return nil
}

func validateOperands(operands []string, allowInstallSyntax bool) error {
	if len(operands) == 0 {
		return rejectedError(reasonInvalidOperands)
	}
	if len(operands) > maxPackageTargets {
		return rejectedError(reasonInvalidOperands)
	}
	total := 0
	for _, operand := range operands {
		if operand == "" {
			return rejectedError(reasonInvalidOperands)
		}
		if len(operand) > maxInstallOperand {
			return rejectedError(reasonInvalidOperands)
		}
		total += len(operand)
		if total > maxOperandTotalSize {
			return rejectedError(reasonInvalidOperands)
		}
		if allowInstallSyntax {
			if err := validateInstallOperand(operand); err != nil {
				return err
			}
		} else if !validatePackageName(operand) {
			return rejectedError(reasonInvalidOperands)
		}
	}
	seen := make(map[string]struct{}, len(operands))
	for _, operand := range operands {
		if _, dup := seen[operand]; dup {
			return rejectedError(reasonDuplicateOperand)
		}
		seen[operand] = struct{}{}
	}
	return nil
}

func validateInstallOperand(operand string) error {
	namePart := operand
	if idx := strings.IndexAny(operand, "<>="); idx >= 0 {
		namePart = operand[:idx]
		rest := operand[idx:]
		var version string
		switch {
		case strings.HasPrefix(rest, ">="), strings.HasPrefix(rest, "<="):
			version = rest[2:]
		case strings.HasPrefix(rest, "="), strings.HasPrefix(rest, ">"), strings.HasPrefix(rest, "<"):
			version = rest[1:]
		default:
			return rejectedError(reasonInvalidOperands)
		}
		if !versionTokenRE.MatchString(version) {
			return rejectedError(reasonInvalidOperands)
		}
	}
	if strings.Count(namePart, "/") > 1 {
		return rejectedError(reasonInvalidOperands)
	}
	if slash := strings.IndexByte(namePart, '/'); slash >= 0 {
		repo := namePart[:slash]
		name := namePart[slash+1:]
		if !repoNameRE.MatchString(repo) || strings.EqualFold(repo, "local") || !validatePackageName(name) {
			return rejectedError(reasonInvalidOperands)
		}
		return nil
	}
	if !validatePackageName(namePart) {
		return rejectedError(reasonInvalidOperands)
	}
	return nil
}

func validatePackageName(name string) bool {
	return len(name) > 0 && len(name) <= maxPackageNameLen && packageNameRE.MatchString(name)
}

func rejectedError(reason string) *Error {
	return newError(ErrRejected, CodeHelperRejected, CanonicalExitRefused, "validate", "", 0, reason)
}

// ElevatorKind selects exactly one administrator-configured fixed system
// elevator. There is no automatic selection, probing chain, or fallback.
type ElevatorKind string

const (
	// ElevatorSudo selects fixed /usr/bin/sudo.
	ElevatorSudo ElevatorKind = "sudo"
	// ElevatorDoas selects fixed /usr/bin/doas.
	ElevatorDoas ElevatorKind = "doas"
	// ElevatorPkexec selects fixed /usr/bin/pkexec.
	ElevatorPkexec ElevatorKind = "pkexec"
)

func elevatorCommand(kind ElevatorKind) (path string, prefix []string, err error) {
	switch kind {
	case ElevatorSudo:
		// "sudo --" terminates sudo's options before the fixed helper path.
		return SudoPath, []string{"--", HelperPath}, nil
	case ElevatorDoas:
		// doas has no documented "--" option; the fixed absolute helper path
		// starts with '/' so it cannot be parsed as an option.
		return DoasPath, []string{HelperPath}, nil
	case ElevatorPkexec:
		// Do not pass --keep-cwd; never pass a username or action override.
		return PkexecPath, []string{"--disable-internal-agent", HelperPath}, nil
	default:
		return "", nil, newError(ErrUnavailable, CodeElevationUnavailable, CanonicalExitEnvironment, "elevate", kind, 0, reasonInvalidElevator)
	}
}

// LookPathFunc resolves an executable path. The client only calls it with
// fixed absolute helper/elevator constants; tests inject fakes.
type LookPathFunc func(file string) (string, error)

// UIDFunc returns the effective UID. Tests inject a fake so euid-0 refusal is
// deterministic without running as root.
type UIDFunc func() int

// TTYFunc reports whether fd is an interactive terminal. Tests inject a fake
// so no real terminal is required.
type TTYFunc func(fd uintptr) bool

// Runner executes a fully specified child command. Implementations must not use
// a shell, mutate Env/Dir, or inherit the process environment when Env is
// empty; tests inject fakes and never execute a real elevator or helper.
type Runner interface {
	Run(ctx context.Context, cmd Command) (Result, error)
}

// RunnerFunc adapts a function to Runner.
type RunnerFunc func(ctx context.Context, cmd Command) (Result, error)

// Run implements Runner.
func (f RunnerFunc) Run(ctx context.Context, cmd Command) (Result, error) {
	if f == nil {
		return Result{}, newError(ErrUnavailable, CodeElevationUnavailable, CanonicalExitEnvironment, "elevate", "", 0, reasonSpawnFailure)
	}
	return f(ctx, cmd)
}

// Result is the outcome of a helper/elevator invocation.
type Result struct {
	// ExitCode is the raw process exit status (0 on success). Raw statuses are
	// never used as pscku canonical exit statuses.
	ExitCode int
}

// Command is the complete, sanitized child invocation specification.
type Command struct {
	Path   string
	Args   []string
	Env    []string
	Dir    string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// ExecRunner is the production Runner backed by os/exec. It never uses a
// shell and always sets a non-nil environment so an empty allowlist cannot
// accidentally inherit the caller's environment.
type ExecRunner struct{}

// Run implements Runner with exec.CommandContext using the exact argument
// vector and environment supplied in cmd.
func (ExecRunner) Run(ctx context.Context, cmd Command) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cmd.Path == "" {
		return Result{}, newError(ErrUnavailable, CodeElevationUnavailable, CanonicalExitEnvironment, "elevate", "", 0, reasonSpawnFailure)
	}
	c := exec.CommandContext(ctx, cmd.Path, cmd.Args...)
	env := cmd.Env
	if env == nil {
		env = []string{}
	}
	c.Env = append([]string{}, env...)
	dir := cmd.Dir
	if dir == "" {
		dir = WorkingDirectory
	}
	c.Dir = dir
	c.Stdin = cmd.Stdin
	c.Stdout = cmd.Stdout
	c.Stderr = cmd.Stderr

	err := c.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return Result{ExitCode: exitErr.ExitCode()}, err
		}
		return Result{}, err
	}
	return Result{ExitCode: 0}, nil
}

// Streams are the only caller-supplied stdio streams. Stdout is deliberately
// absent: child stdout is always mapped to pscku's stderr so pscku stdout stays
// reserved for requested data or one JSON envelope.
type Streams struct {
	// Stdin must be an interactive terminal and is passed as child stdin.
	Stdin *os.File
	// Stderr must be an interactive terminal and is passed as child stdout and
	// child stderr.
	Stderr *os.File
}

// Client is the fixed elevation boundary client. Elevator must be one of the
// fixed ElevatorKind values. Nil LookPath, Runner, Euid, or IsTTY fields fall
// back to production defaults in NewClient; tests should inject fakes for all
// of them and must never execute a real elevator/helper.
type Client struct {
	Elevator ElevatorKind
	LookPath LookPathFunc
	Runner   Runner
	Euid     UIDFunc
	IsTTY    TTYFunc
}

// NewClient returns a Client for one explicitly configured fixed system
// elevator, using production defaults for availability, execution, UID, and
// TTY checks. No default elevator is guessed and no fallback is configured.
func NewClient(elevator ElevatorKind) (*Client, error) {
	if _, _, err := elevatorCommand(elevator); err != nil {
		return nil, err
	}
	return &Client{
		Elevator: elevator,
		LookPath: exec.LookPath,
		Runner:   ExecRunner{},
		Euid:     os.Geteuid,
		IsTTY:    isTerminal,
	}, nil
}

// FixedEnvironment returns a fresh copy of the fixed allowlisted child
// environment. It never reads the caller's environment.
func FixedEnvironment() []string {
	return []string{
		"LC_ALL=C",
		"LANG=C",
		"PATH=" + FixedPathValue,
	}
}

func (c *Client) lookPath() LookPathFunc {
	if c != nil && c.LookPath != nil {
		return c.LookPath
	}
	return exec.LookPath
}

func (c *Client) runner() Runner {
	if c != nil && c.Runner != nil {
		return c.Runner
	}
	return ExecRunner{}
}

func (c *Client) euid() int {
	if c != nil && c.Euid != nil {
		return c.Euid()
	}
	return os.Geteuid()
}

func (c *Client) isTTY() TTYFunc {
	if c != nil && c.IsTTY != nil {
		return c.IsTTY
	}
	return isTerminal
}

func isTerminal(fd uintptr) bool {
	if fd == ^uintptr(0) {
		return false
	}
	var termios syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&termios)))
	return errno == 0
}

// RunArgs parses the closed helper argv grammar and runs it. It is provided
// for callers that already hold helper args; it performs the same validation
// as Run before any availability check or spawn.
func (c *Client) RunArgs(ctx context.Context, args []string, streams Streams) (Result, error) {
	req, err := ParseArgs(args)
	if err != nil {
		return Result{}, err
	}
	return c.runValidated(ctx, req, streams)
}

// Run validates req and executes it through the fixed helper/elevator boundary.
// It never retries and never falls back to another command or elevator.
func (c *Client) Run(ctx context.Context, req Request, streams Streams) (Result, error) {
	validated, err := NewRequest(req.Action, req.Operands...)
	if err != nil {
		return Result{}, err
	}
	return c.runValidated(ctx, validated, streams)
}

func (c *Client) runValidated(ctx context.Context, req Request, streams Streams) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	elevator := c.elevatorKind()

	if err := ctx.Err(); err != nil {
		return Result{}, classifyContextError(err, elevator)
	}
	if c.euid() == 0 {
		return Result{}, newError(ErrRoot, CodePolicyRootExecutionDenied, CanonicalExitRefused, "elevate", elevator, 0, reasonRootInvocation)
	}
	if streams.Stdin == nil || streams.Stderr == nil {
		reason := reasonStdinNotTTY
		if streams.Stdin != nil {
			reason = reasonStderrNotTTY
		}
		return Result{}, newError(ErrUnattended, CodePolicyUnattendedUnsupported, CanonicalExitRefused, "elevate", elevator, 0, reason)
	}
	isTTY := c.isTTY()
	if !isTTY(streams.Stdin.Fd()) {
		return Result{}, newError(ErrUnattended, CodePolicyUnattendedUnsupported, CanonicalExitRefused, "elevate", elevator, 0, reasonStdinNotTTY)
	}
	if !isTTY(streams.Stderr.Fd()) {
		return Result{}, newError(ErrUnattended, CodePolicyUnattendedUnsupported, CanonicalExitRefused, "elevate", elevator, 0, reasonStderrNotTTY)
	}

	elevatorPath, prefixArgs, cmdErr := elevatorCommand(elevator)
	if cmdErr != nil {
		return Result{}, cmdErr
	}
	lookPath := c.lookPath()
	if err := verifyFixedPath(lookPath, HelperPath, elevator); err != nil {
		return Result{}, err
	}
	if err := verifyFixedPath(lookPath, elevatorPath, elevator); err != nil {
		return Result{}, err
	}

	helperArgs := req.Args()
	args := make([]string, 0, len(prefixArgs)+len(helperArgs))
	args = append(args, prefixArgs...)
	args = append(args, helperArgs...)
	cmd := Command{
		Path:   elevatorPath,
		Args:   args,
		Env:    FixedEnvironment(),
		Dir:    WorkingDirectory,
		Stdin:  streams.Stdin,
		Stdout: streams.Stderr,
		Stderr: streams.Stderr,
	}

	res, err := c.runner().Run(ctx, cmd)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			return Result{}, classifyContextError(err, elevator)
		}
	}
	if exitCode := extractExitCode(res, err); exitCode != 0 {
		return Result{ExitCode: exitCode}, classifyExit(exitCode, elevator)
	}
	if err != nil {
		return Result{}, classifyRunError(err, elevator)
	}
	return Result{ExitCode: 0}, nil
}

func (c *Client) elevatorKind() ElevatorKind {
	if c == nil {
		return ""
	}
	return c.Elevator
}

func verifyFixedPath(lookPath LookPathFunc, want string, elevator ElevatorKind) *Error {
	resolved, err := lookPath(want)
	if err != nil {
		return newError(ErrUnavailable, CodeElevationUnavailable, CanonicalExitEnvironment, "elevate", elevator, 0, reasonLookPathFailed)
	}
	if resolved != want {
		return newError(ErrUnavailable, CodeElevationUnavailable, CanonicalExitEnvironment, "elevate", elevator, 0, reasonPathMismatch)
	}
	return nil
}

type exitCoder interface {
	ExitCode() int
}

func extractExitCode(res Result, err error) int {
	if res.ExitCode != 0 {
		return res.ExitCode
	}
	if err != nil {
		var coder exitCoder
		if errors.As(err, &coder) {
			if code := coder.ExitCode(); code != 0 {
				return code
			}
		}
	}
	return 0
}

func classifyContextError(err error, elevator ElevatorKind) *Error {
	reason := reasonContextCanceled
	if errors.Is(err, context.DeadlineExceeded) {
		reason = reasonContextTimeout
	}
	return newError(ErrCanceled, CodeCancelled, CanonicalExitRefused, "elevate", elevator, 0, reason)
}

func classifyExit(code int, elevator ElevatorKind) *Error {
	switch code {
	case HelperExitBusy:
		return newError(ErrBusy, CodeEnvironmentLockBusy, CanonicalExitEnvironment, "elevate", elevator, code, reasonHelperBusy)
	case HelperExitRejected:
		return newError(ErrRejected, CodeHelperRejected, CanonicalExitRefused, "elevate", elevator, code, reasonHelperRejected)
	case HelperExitProtocolError:
		return newError(ErrRejected, CodeHelperRejected, CanonicalExitRefused, "elevate", elevator, code, reasonHelperProtocol)
	}
	switch elevator {
	case ElevatorPkexec:
		switch code {
		case ElevatorExitDismissed:
			return newError(ErrCanceled, CodeCancelled, CanonicalExitRefused, "elevate", elevator, code, reasonPkexecDismissed)
		case ElevatorExitDenied:
			return newError(ErrDenied, CodeElevationDenied, CanonicalExitRefused, "elevate", elevator, code, reasonPkexecDenied)
		}
	case ElevatorSudo, ElevatorDoas:
		// sudo/doas status 1 is their generic authentication/policy failure.
		// It is never treated as success or as proof that a package
		// transaction ran; statuses 126/127 indicate the fixed helper could
		// not be executed/found.
		switch code {
		case 1:
			return newError(ErrDenied, CodeElevationDenied, CanonicalExitRefused, "elevate", elevator, code, reasonAuthOrPolicyDeny)
		case ElevatorExitDismissed, ElevatorExitDenied:
			return newError(ErrUnavailable, CodeElevationUnavailable, CanonicalExitEnvironment, "elevate", elevator, code, reasonElevatorExecError)
		}
	}
	return newError(ErrExit, CodeTransactionFailed, CanonicalExitRuntime, "elevate", elevator, code, reasonHelperExit)
}

func classifyRunError(err error, elevator ElevatorKind) *Error {
	switch {
	case errors.Is(err, syscall.EBUSY), errors.Is(err, syscall.ETXTBSY):
		return newError(ErrBusy, CodeEnvironmentLockBusy, CanonicalExitEnvironment, "elevate", elevator, 0, reasonRunnerBusy)
	case errors.Is(err, os.ErrPermission), errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return newError(ErrDenied, CodeElevationDenied, CanonicalExitRefused, "elevate", elevator, 0, reasonPermission)
	case errors.Is(err, os.ErrNotExist), errors.Is(err, exec.ErrNotFound), errors.Is(err, syscall.ENOENT):
		return newError(ErrUnavailable, CodeElevationUnavailable, CanonicalExitEnvironment, "elevate", elevator, 0, reasonSpawnFailure)
	default:
		return newError(ErrUnavailable, CodeElevationUnavailable, CanonicalExitEnvironment, "elevate", elevator, 0, reasonSpawnFailure)
	}
}

func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// Compile-time checks that RunnerFunc and ExecRunner implement Runner.
var (
	_ Runner = RunnerFunc(nil)
	_ Runner = ExecRunner{}
)
