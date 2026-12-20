// Package pacman provides a small, safe backend around the system pacman CLI.
//
// All command execution goes through an injectable Runner so the package can be
// tested without touching the host system or running privileged commands.
// Transactional operations (install, remove, upgrade) require an Elevator (for
// example sudo) unless they are dry-runs using pacman's --print mode.
package pacman

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"unicode"
)

const pacmanBinary = "pacman"

// Sentinel errors returned (possibly wrapped) by this package.
var (
	// ErrRunnerRequired indicates that a Backend was created without a Runner.
	ErrRunnerRequired = errors.New("pacman: runner is required")
	// ErrInvalidArgument indicates a generic invalid argument (for example an
	// empty package list or an unsafe search query).
	ErrInvalidArgument = errors.New("pacman: invalid argument")
	// ErrInvalidPackageName indicates that a package name failed validation.
	ErrInvalidPackageName = errors.New("pacman: invalid package name")
	// ErrElevatorRequired indicates that a real transaction was requested
	// without an Elevator/root boundary.
	ErrElevatorRequired = errors.New("pacman: elevator required for transactional operation")
	// ErrCommandFailed indicates that the runner/elevator reported a failed
	// command, a non-zero exit code, or an execution error.
	ErrCommandFailed = errors.New("pacman: command failed")
	// ErrInvalidOutput indicates that pacman output could not be parsed.
	ErrInvalidOutput = errors.New("pacman: invalid command output")
)

// Result is the captured outcome of a command invocation.
type Result struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// Runner executes a command and returns its captured output. Implementations
// must not invoke a shell; arguments are passed as a vector.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (Result, error)
}

// CommandError describes a failed runner/elevator invocation. It matches both
// ErrCommandFailed and any underlying error passed to Err.
type CommandError struct {
	Command  string
	Args     []string
	ExitCode int
	Stderr   string
	Err      error
}

func (e *CommandError) Error() string {
	var b strings.Builder
	b.WriteString("pacman: command failed")
	if e.Command != "" {
		b.WriteString(": ")
		b.WriteString(e.Command)
		for _, arg := range e.Args {
			b.WriteString(" ")
			b.WriteString(arg)
		}
	}
	if e.ExitCode != 0 {
		fmt.Fprintf(&b, " (exit code %d)", e.ExitCode)
	}
	if stderr := strings.TrimSpace(e.Stderr); stderr != "" {
		b.WriteString(": ")
		b.WriteString(stderr)
	}
	if e.Err != nil {
		b.WriteString(": ")
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

// Unwrap exposes the underlying execution error.
func (e *CommandError) Unwrap() error { return e.Err }

// Is makes errors.Is(err, ErrCommandFailed) true for every CommandError while
// still allowing errors.Is checks against the underlying error.
func (e *CommandError) Is(target error) bool {
	if target == ErrCommandFailed {
		return true
	}
	return e.Err != nil && errors.Is(e.Err, target)
}

// ExecRunner executes commands directly via os/exec. It is the production
// runner and is intentionally never used by the package tests.
type ExecRunner struct{}

// Run starts the named command with the provided argument vector (no shell).
func (ExecRunner) Run(ctx context.Context, name string, args ...string) (Result, error) {
	if ctx == nil {
		return Result{}, fmt.Errorf("%w: nil context", ErrInvalidArgument)
	}
	if name == "" {
		return Result{}, fmt.Errorf("%w: empty command name", ErrInvalidArgument)
	}

	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	res := Result{
		Stdout: stdout.String(),
		Stderr: stderr.String(),
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		}
		return res, err
	}
	return res, nil
}

// Elevator executes a command across a privilege boundary (for example via
// sudo). Implementations must pass arguments as a vector and must not invoke
// a shell.
type Elevator interface {
	Run(ctx context.Context, runner Runner, name string, args ...string) (Result, error)
}

// ElevatorFunc adapts a function to the Elevator interface.
type ElevatorFunc func(ctx context.Context, runner Runner, name string, args ...string) (Result, error)

// Run implements Elevator.
func (f ElevatorFunc) Run(ctx context.Context, runner Runner, name string, args ...string) (Result, error) {
	if f == nil {
		return Result{}, fmt.Errorf("%w: nil elevator function", ErrInvalidArgument)
	}
	return f(ctx, runner, name, args...)
}

// SudoElevator runs commands through sudo. Binary defaults to "sudo" when
// empty. The "--" terminator prevents command/option confusion.
type SudoElevator struct {
	Binary string
}

// Run executes runner.Run with the sudo binary, a "--" option terminator, the
// target command, and its arguments.
func (e SudoElevator) Run(ctx context.Context, runner Runner, name string, args ...string) (Result, error) {
	if runner == nil {
		return Result{}, fmt.Errorf("%w: elevator requires a runner", ErrInvalidArgument)
	}
	if name == "" {
		return Result{}, fmt.Errorf("%w: empty command name", ErrInvalidArgument)
	}
	binary := e.Binary
	if binary == "" {
		binary = "sudo"
	}
	sudoArgs := make([]string, 0, len(args)+2)
	sudoArgs = append(sudoArgs, "--", name)
	sudoArgs = append(sudoArgs, args...)
	return runner.Run(ctx, binary, sudoArgs...)
}

var packageNameRE = regexp.MustCompile(`^[a-z0-9@._+][a-z0-9@._+-]*$`)

// ValidatePackageName checks that name is a safe Arch package name: lowercase
// ASCII letters/digits plus '@', '.', '_', '+', '-', not empty, not starting
// with '-', no whitespace/control characters, and no path separators.
func ValidatePackageName(name string) error {
	if name == "" {
		return fmt.Errorf("%w: empty name", ErrInvalidPackageName)
	}
	if strings.HasPrefix(name, "-") {
		return fmt.Errorf("%w: %q starts with '-'", ErrInvalidPackageName, name)
	}
	if name == "." || name == ".." {
		return fmt.Errorf("%w: %q is not a valid name", ErrInvalidPackageName, name)
	}
	if strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("%w: %q contains a path separator", ErrInvalidPackageName, name)
	}
	if strings.ContainsFunc(name, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return fmt.Errorf("%w: %q contains whitespace or control characters", ErrInvalidPackageName, name)
	}
	if !packageNameRE.MatchString(name) {
		return fmt.Errorf("%w: %q contains disallowed characters", ErrInvalidPackageName, name)
	}
	return nil
}

// IsValidPackageName reports whether ValidatePackageName accepts name.
func IsValidPackageName(name string) bool {
	return ValidatePackageName(name) == nil
}

func validateSearchQuery(query string) error {
	if query == "" {
		return fmt.Errorf("%w: empty search query", ErrInvalidArgument)
	}
	if strings.HasPrefix(query, "-") {
		return fmt.Errorf("%w: search query %q starts with '-'", ErrInvalidArgument, query)
	}
	if strings.ContainsAny(query, `/\`) {
		return fmt.Errorf("%w: search query %q contains a path separator", ErrInvalidArgument, query)
	}
	if strings.ContainsFunc(query, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return fmt.Errorf("%w: search query %q contains whitespace or control characters", ErrInvalidArgument, query)
	}
	return nil
}

func validatePackageList(pkgs []string) error {
	if len(pkgs) == 0 {
		return fmt.Errorf("%w: at least one package is required", ErrInvalidArgument)
	}
	for _, pkg := range pkgs {
		if err := ValidatePackageName(pkg); err != nil {
			return err
		}
	}
	return nil
}

// TransactionOptions controls install, remove, and upgrade argument building
// and execution.
type TransactionOptions struct {
	// Yes adds --noconfirm. It is omitted when false.
	Yes bool
	// DryRun adds --print and executes without an Elevator.
	DryRun bool
}

func transactionFlags(opts TransactionOptions) []string {
	flags := make([]string, 0, 2)
	if opts.Yes {
		flags = append(flags, "--noconfirm")
	}
	if opts.DryRun {
		flags = append(flags, "--print")
	}
	return flags
}

// BuildSearchArgs builds safe arguments for `pacman -Ss`.
func BuildSearchArgs(query string) ([]string, error) {
	if err := validateSearchQuery(query); err != nil {
		return nil, err
	}
	return []string{"-Ss", "--", query}, nil
}

// BuildInfoArgs builds safe arguments for `pacman -Si`.
func BuildInfoArgs(pkg string) ([]string, error) {
	if err := ValidatePackageName(pkg); err != nil {
		return nil, err
	}
	return []string{"-Si", "--", pkg}, nil
}

// BuildInstalledArgs builds arguments for `pacman -Q`.
func BuildInstalledArgs() []string {
	return []string{"-Q"}
}

// BuildUpgradeableArgs builds arguments for `pacman -Qu`.
func BuildUpgradeableArgs() []string {
	return []string{"-Qu"}
}

// BuildInstallArgs builds safe arguments for `pacman -S`. Targets are placed
// after "--" and every package name is validated.
func BuildInstallArgs(pkgs []string, opts TransactionOptions) ([]string, error) {
	if err := validatePackageList(pkgs); err != nil {
		return nil, err
	}
	args := make([]string, 0, 3+len(pkgs))
	args = append(args, "-S")
	args = append(args, transactionFlags(opts)...)
	args = append(args, "--")
	args = append(args, pkgs...)
	return args, nil
}

// BuildRemoveArgs builds safe arguments for `pacman -R`.
func BuildRemoveArgs(pkgs []string, opts TransactionOptions) ([]string, error) {
	if err := validatePackageList(pkgs); err != nil {
		return nil, err
	}
	args := make([]string, 0, 3+len(pkgs))
	args = append(args, "-R")
	args = append(args, transactionFlags(opts)...)
	args = append(args, "--")
	args = append(args, pkgs...)
	return args, nil
}

// BuildUpgradeArgs builds safe arguments for a full system upgrade
// (`pacman -Syu`).
func BuildUpgradeArgs(opts TransactionOptions) ([]string, error) {
	args := make([]string, 0, 3)
	args = append(args, "-Syu")
	args = append(args, transactionFlags(opts)...)
	return args, nil
}

// InstalledPackage is a package reported by `pacman -Q`.
type InstalledPackage struct {
	Name    string
	Version string
}

// UpgradeablePackage is a package reported by `pacman -Qu`.
type UpgradeablePackage struct {
	Name       string
	OldVersion string
	NewVersion string
}

// ParseInstalledLine parses a single `name version` line.
func ParseInstalledLine(line string) (InstalledPackage, error) {
	line = strings.TrimSpace(line)
	if strings.ContainsFunc(line, unicode.IsControl) {
		return InstalledPackage{}, fmt.Errorf("%w: control character in line", ErrInvalidOutput)
	}
	fields := strings.Fields(line)
	if len(fields) != 2 {
		return InstalledPackage{}, fmt.Errorf("%w: expected \"name version\", got %q", ErrInvalidOutput, line)
	}
	if err := ValidatePackageName(fields[0]); err != nil {
		return InstalledPackage{}, fmt.Errorf("%w: %v", ErrInvalidOutput, err)
	}
	if fields[1] == "" {
		return InstalledPackage{}, fmt.Errorf("%w: empty version", ErrInvalidOutput)
	}
	return InstalledPackage{Name: fields[0], Version: fields[1]}, nil
}

// ParseUpgradeableLine parses a single `name old -> new` line.
func ParseUpgradeableLine(line string) (UpgradeablePackage, error) {
	line = strings.TrimSpace(line)
	if strings.ContainsFunc(line, unicode.IsControl) {
		return UpgradeablePackage{}, fmt.Errorf("%w: control character in line", ErrInvalidOutput)
	}
	fields := strings.Fields(line)
	if len(fields) != 4 || fields[2] != "->" {
		return UpgradeablePackage{}, fmt.Errorf("%w: expected \"name old -> new\", got %q", ErrInvalidOutput, line)
	}
	if err := ValidatePackageName(fields[0]); err != nil {
		return UpgradeablePackage{}, fmt.Errorf("%w: %v", ErrInvalidOutput, err)
	}
	if fields[1] == "" || fields[3] == "" {
		return UpgradeablePackage{}, fmt.Errorf("%w: empty version in %q", ErrInvalidOutput, line)
	}
	return UpgradeablePackage{
		Name:       fields[0],
		OldVersion: fields[1],
		NewVersion: fields[3],
	}, nil
}

// ParseInstalled parses full `pacman -Q` output. Blank lines are ignored.
func ParseInstalled(output string) ([]InstalledPackage, error) {
	packages := make([]InstalledPackage, 0)
	for i, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		pkg, err := ParseInstalledLine(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		packages = append(packages, pkg)
	}
	return packages, nil
}

// ParseUpgradeable parses full `pacman -Qu` output. Blank lines are ignored.
func ParseUpgradeable(output string) ([]UpgradeablePackage, error) {
	packages := make([]UpgradeablePackage, 0)
	for i, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		pkg, err := ParseUpgradeableLine(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		packages = append(packages, pkg)
	}
	return packages, nil
}

// Backend is a safe wrapper around the system pacman CLI.
type Backend struct {
	runner   Runner
	elevator Elevator
}

// New creates a Backend. elevator may be nil; in that case read-only
// operations and dry-run transactions work, but real transactions return
// ErrElevatorRequired.
func New(runner Runner, elevator Elevator) (*Backend, error) {
	if runner == nil {
		return nil, ErrRunnerRequired
	}
	return &Backend{runner: runner, elevator: elevator}, nil
}

func cloneArgs(args []string) []string {
	if args == nil {
		return nil
	}
	out := make([]string, len(args))
	copy(out, args)
	return out
}

func wrapCommandResult(res Result, err error, name string, args []string) (Result, error) {
	if err == nil && res.ExitCode == 0 {
		return res, nil
	}
	var cmdErr *CommandError
	if errors.As(err, &cmdErr) {
		return res, err
	}
	return res, &CommandError{
		Command:  name,
		Args:     cloneArgs(args),
		ExitCode: res.ExitCode,
		Stderr:   res.Stderr,
		Err:      err,
	}
}

func (b *Backend) run(ctx context.Context, name string, args ...string) (Result, error) {
	res, err := b.runner.Run(ctx, name, args...)
	return wrapCommandResult(res, err, name, args)
}

// Search runs `pacman -Ss <query>` and returns stdout.
func (b *Backend) Search(ctx context.Context, query string) (string, error) {
	args, err := BuildSearchArgs(query)
	if err != nil {
		return "", err
	}
	res, err := b.run(ctx, pacmanBinary, args...)
	if err != nil {
		return res.Stdout, err
	}
	return res.Stdout, nil
}

// Info runs `pacman -Si <pkg>` and returns stdout.
func (b *Backend) Info(ctx context.Context, pkg string) (string, error) {
	args, err := BuildInfoArgs(pkg)
	if err != nil {
		return "", err
	}
	res, err := b.run(ctx, pacmanBinary, args...)
	if err != nil {
		return res.Stdout, err
	}
	return res.Stdout, nil
}

// Installed runs `pacman -Q` and parses the installed package list.
func (b *Backend) Installed(ctx context.Context) ([]InstalledPackage, error) {
	res, err := b.run(ctx, pacmanBinary, BuildInstalledArgs()...)
	if err != nil {
		return nil, err
	}
	return ParseInstalled(res.Stdout)
}

// Upgradeable runs `pacman -Qu` and parses the upgradeable package list.
func (b *Backend) Upgradeable(ctx context.Context) ([]UpgradeablePackage, error) {
	res, err := b.run(ctx, pacmanBinary, BuildUpgradeableArgs()...)
	if err != nil {
		return nil, err
	}
	return ParseUpgradeable(res.Stdout)
}

func (b *Backend) runTransaction(ctx context.Context, opts TransactionOptions, args []string) (Result, error) {
	if opts.DryRun {
		return b.run(ctx, pacmanBinary, args...)
	}
	if b.elevator == nil {
		return Result{}, fmt.Errorf("%w: %s", ErrElevatorRequired, strings.Join(append([]string{pacmanBinary}, args...), " "))
	}
	res, err := b.elevator.Run(ctx, b.runner, pacmanBinary, args...)
	return wrapCommandResult(res, err, pacmanBinary, args)
}

// Install installs the given packages. A non-dry-run call requires an
// Elevator; a dry-run call uses --print and runs without elevation.
func (b *Backend) Install(ctx context.Context, pkgs []string, opts TransactionOptions) (Result, error) {
	args, err := BuildInstallArgs(pkgs, opts)
	if err != nil {
		return Result{}, err
	}
	return b.runTransaction(ctx, opts, args)
}

// Remove removes the given packages. A non-dry-run call requires an Elevator;
// a dry-run call uses --print and runs without elevation.
func (b *Backend) Remove(ctx context.Context, pkgs []string, opts TransactionOptions) (Result, error) {
	args, err := BuildRemoveArgs(pkgs, opts)
	if err != nil {
		return Result{}, err
	}
	return b.runTransaction(ctx, opts, args)
}

// Upgrade performs a full system upgrade (`pacman -Syu`). A non-dry-run call
// requires an Elevator; a dry-run call uses --print and runs without
// elevation.
func (b *Backend) Upgrade(ctx context.Context, opts TransactionOptions) (Result, error) {
	args, err := BuildUpgradeArgs(opts)
	if err != nil {
		return Result{}, err
	}
	return b.runTransaction(ctx, opts, args)
}
