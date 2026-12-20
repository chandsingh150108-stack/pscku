// Package pacman provides a small, safe backend around the system pacman CLI.
//
// Read-only operations and dry-run/print previews run unprivileged through an
// injectable Runner. Real package mutations never run pacman directly: they are
// expressed as closed helper actions (install, remove, full-upgrade) passed to
// an optional Elevator/root boundary. Tests supply fake implementations and
// never execute pacman, sudo, or a package transaction.
package pacman

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	pacmanBinary = "pacman"

	// HelperPath is the fixed root-owned, non-setuid v1 helper path. The
	// unprivileged backend never launches pacman across the privilege boundary;
	// it passes a closed helper action to the Elevator instead.
	HelperPath = "/usr/lib/pscku/pscku-helper"

	maxPackageTargets   = 256
	maxPackageNameLen   = 255
	maxSearchTerms      = 16
	maxSearchTermLen    = 256
	maxTotalOperandSize = 64 * 1024
)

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

// CommandError describes a failed runner or elevator invocation. It matches
// both ErrCommandFailed and any underlying error passed to Err.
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
// runner and is intentionally never invoked with a real command by tests.
type ExecRunner struct{}

// Run starts the named command with the provided argument vector (no shell).
// It pins LC_ALL/LANG to C for stable pacman output parsing.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) (Result, error) {
	if ctx == nil {
		return Result{}, fmt.Errorf("%w: nil context", ErrInvalidArgument)
	}
	if name == "" {
		return Result{}, fmt.Errorf("%w: empty command name", ErrInvalidArgument)
	}

	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = withCLocale(os.Environ())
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

func withCLocale(environ []string) []string {
	out := make([]string, 0, len(environ)+2)
	for _, entry := range environ {
		key := entry
		if i := strings.IndexByte(entry, '='); i >= 0 {
			key = entry[:i]
		}
		if key == "LC_ALL" || key == "LANG" {
			continue
		}
		out = append(out, entry)
	}
	out = append(out, "LC_ALL=C", "LANG=C")
	return out
}

// Elevator is the root boundary for real package mutations. The backend only
// calls it with the fixed HelperPath and a validated closed helper request
// (action followed by operands); it never asks an elevator to run pacman with
// caller-controlled flags. Implementations launch the fixed system helper via
// administrator-configured elevation and must not invoke a shell or fall back to
// direct pacman elevation.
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

var packageNameRE = regexp.MustCompile(`^[a-z0-9@._+-]+$`)

// ValidatePackageName checks that name is a safe Arch package name: lowercase
// ASCII letters/digits plus '@', '.', '_', '+', '-'; not empty; not starting
// with '-' or '.'; no whitespace/control characters; and no path separators.
func ValidatePackageName(name string) error {
	if name == "" {
		return fmt.Errorf("%w: empty name", ErrInvalidPackageName)
	}
	if len(name) > maxPackageNameLen {
		return fmt.Errorf("%w: name exceeds %d bytes", ErrInvalidPackageName, maxPackageNameLen)
	}
	if strings.HasPrefix(name, "-") {
		return fmt.Errorf("%w: %q starts with '-'", ErrInvalidPackageName, name)
	}
	if strings.HasPrefix(name, ".") {
		return fmt.Errorf("%w: %q starts with '.'", ErrInvalidPackageName, name)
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
	if len(query) > maxSearchTermLen {
		return fmt.Errorf("%w: search query exceeds %d bytes", ErrInvalidArgument, maxSearchTermLen)
	}
	if !utf8.ValidString(query) {
		return fmt.Errorf("%w: search query is not valid UTF-8", ErrInvalidArgument)
	}
	if strings.HasPrefix(query, "-") {
		return fmt.Errorf("%w: search query starts with '-'", ErrInvalidArgument)
	}
	if strings.HasPrefix(query, ".") {
		return fmt.Errorf("%w: search query starts with '.'", ErrInvalidArgument)
	}
	if strings.ContainsAny(query, `/\`) {
		return fmt.Errorf("%w: search query contains a path separator", ErrInvalidArgument)
	}
	if strings.ContainsFunc(query, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return fmt.Errorf("%w: search query contains whitespace or control characters", ErrInvalidArgument)
	}
	return nil
}

func validatePackageList(pkgs []string) error {
	if len(pkgs) == 0 {
		return fmt.Errorf("%w: at least one package is required", ErrInvalidArgument)
	}
	if len(pkgs) > maxPackageTargets {
		return fmt.Errorf("%w: too many package targets (max %d)", ErrInvalidArgument, maxPackageTargets)
	}
	total := 0
	for _, pkg := range pkgs {
		if err := ValidatePackageName(pkg); err != nil {
			return err
		}
		total += len(pkg)
		if total > maxTotalOperandSize {
			return fmt.Errorf("%w: total package operand size exceeds %d bytes", ErrInvalidArgument, maxTotalOperandSize)
		}
	}
	return nil
}

// escapeSearchTerm escapes POSIX ERE metacharacters so a search term is matched
// literally by pacman -Ss. User regex/ERE syntax is never exposed.
func escapeSearchTerm(term string) string {
	var b strings.Builder
	b.Grow(len(term) + 8)
	for i := 0; i < len(term); i++ {
		switch term[i] {
		case '\\', '.', '^', '$', '[', ']', '*', '+', '?', '(', ')', '|', '{', '}':
			b.WriteByte('\\')
		}
		b.WriteByte(term[i])
	}
	return b.String()
}

// TransactionOptions controls dry-run/print behavior for install, remove, and
// upgrade. Real mutations are interactive and preserve pacman prompts; there is
// deliberately no caller-controlled option that maps to pacman's unattended
// confirmation flag.
type TransactionOptions struct {
	// DryRun uses pacman --print and executes through the unprivileged Runner.
	DryRun bool
}

// BuildSearchArgs builds safe arguments for `pacman -Ss` from one literal
// search term. The term is ERE-escaped so user regex syntax is never
// interpreted.
func BuildSearchArgs(query string) ([]string, error) {
	return BuildSearchTermsArgs([]string{query})
}

// BuildSearchTermsArgs builds safe arguments for `pacman -Ss` from one to
// sixteen literal search terms, all of which pacman ANDs together. Each term
// is validated independently, ERE-escaped, and passed as a separate argv
// element after `--`.
func BuildSearchTermsArgs(terms []string) ([]string, error) {
	if len(terms) == 0 {
		return nil, fmt.Errorf("%w: at least one search term is required", ErrInvalidArgument)
	}
	if len(terms) > maxSearchTerms {
		return nil, fmt.Errorf("%w: too many search terms (max %d)", ErrInvalidArgument, maxSearchTerms)
	}
	args := make([]string, 0, 5+len(terms))
	args = append(args, "-Ss", "--color", "never", "--")
	for _, term := range terms {
		if err := validateSearchQuery(term); err != nil {
			return nil, err
		}
		args = append(args, escapeSearchTerm(term))
	}
	return args, nil
}

// BuildInfoArgs builds safe arguments for `pacman -Si`.
func BuildInfoArgs(pkg string) ([]string, error) {
	if err := ValidatePackageName(pkg); err != nil {
		return nil, err
	}
	return []string{"-Si", "--color", "never", "--", pkg}, nil
}

// BuildInstalledArgs builds arguments for `pacman -Q`.
func BuildInstalledArgs() []string {
	return []string{"-Q", "--color", "never"}
}

// BuildUpgradeableArgs builds arguments for `pacman -Qu`.
func BuildUpgradeableArgs() []string {
	return []string{"-Qu", "--color", "never"}
}

// BuildInstallArgs builds safe arguments for `pacman -S`. The canonical
// interactive form is `pacman -S --needed --color never -- <pkgs>`; DryRun adds
// `--print`. Every target is validated and placed after `--`.
func BuildInstallArgs(pkgs []string, opts TransactionOptions) ([]string, error) {
	if err := validatePackageList(pkgs); err != nil {
		return nil, err
	}
	args := make([]string, 0, 6+len(pkgs))
	args = append(args, "-S", "--needed", "--color", "never")
	if opts.DryRun {
		args = append(args, "--print")
	}
	args = append(args, "--")
	args = append(args, pkgs...)
	return args, nil
}

// BuildRemoveArgs builds safe arguments for `pacman -R`. The canonical
// interactive form is `pacman -R --color never -- <pkgs>`; DryRun adds
// `--print`. Recursive and no-save variants are not part of v1.
func BuildRemoveArgs(pkgs []string, opts TransactionOptions) ([]string, error) {
	if err := validatePackageList(pkgs); err != nil {
		return nil, err
	}
	args := make([]string, 0, 5+len(pkgs))
	args = append(args, "-R", "--color", "never")
	if opts.DryRun {
		args = append(args, "--print")
	}
	args = append(args, "--")
	args = append(args, pkgs...)
	return args, nil
}

// BuildUpgradeArgs builds safe arguments for a full system upgrade.
// The canonical interactive form is `pacman -Syu --color never`. DryRun uses
// existing cached sync databases without refreshing them (`-Su --print`); it
// never emits standalone `-Sy` or refresh flags.
func BuildUpgradeArgs(opts TransactionOptions) ([]string, error) {
	if opts.DryRun {
		return []string{"-Su", "--color", "never", "--print"}, nil
	}
	return []string{"-Syu", "--color", "never"}, nil
}

// HelperAction is the closed v1 helper request action set.
type HelperAction string

const (
	// HelperActionInstall maps to `pacman -S --needed --color never -- <targets>`.
	HelperActionInstall HelperAction = "install"
	// HelperActionRemove maps to `pacman -R --color never -- <names>`.
	HelperActionRemove HelperAction = "remove"
	// HelperActionFullUpgrade maps to `pacman -Syu --color never` with no operands.
	HelperActionFullUpgrade HelperAction = "full-upgrade"
)

// HelperRequest is a closed, validated request passed across the elevation
// boundary to the fixed helper. Operands are exact package targets/names, never
// raw flags, paths, URLs, or override options.
type HelperRequest struct {
	Action   HelperAction
	Operands []string
}

// BuildHelperRequest validates action and operands against the closed helper
// grammar and returns a copy owned by the request.
func BuildHelperRequest(action HelperAction, operands ...string) (HelperRequest, error) {
	req := HelperRequest{
		Action:   action,
		Operands: cloneStrings(operands),
	}
	if _, err := req.PacmanArgs(); err != nil {
		return HelperRequest{}, err
	}
	return req, nil
}

// Args returns the helper command vector: the action followed by its operands.
func (r HelperRequest) Args() []string {
	args := make([]string, 0, 1+len(r.Operands))
	args = append(args, string(r.Action))
	args = append(args, r.Operands...)
	return args
}

// PacmanArgs maps a validated helper request to the fixed canonical pacman
// invocation used by the root helper. It revalidates the request so a manually
// constructed value cannot bypass the closed grammar.
func (r HelperRequest) PacmanArgs() ([]string, error) {
	switch r.Action {
	case HelperActionInstall:
		return BuildInstallArgs(r.Operands, TransactionOptions{})
	case HelperActionRemove:
		return BuildRemoveArgs(r.Operands, TransactionOptions{})
	case HelperActionFullUpgrade:
		if len(r.Operands) != 0 {
			return nil, fmt.Errorf("%w: full-upgrade takes no operands", ErrInvalidArgument)
		}
		return BuildUpgradeArgs(TransactionOptions{})
	default:
		return nil, fmt.Errorf("%w: unknown helper action %q", ErrInvalidArgument, string(r.Action))
	}
}

// InstalledPackage is a package reported by `pacman -Q`.
type InstalledPackage struct {
	Name    string
	Version string
}

// UpgradeablePackage is a package reported by `pacman -Qu`. Ignored reflects
// pacman's trailing "[ignored]" marker (IgnorePkg or repository lacking Upgrade
// usage).
type UpgradeablePackage struct {
	Name       string
	OldVersion string
	NewVersion string
	Ignored    bool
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

// ParseUpgradeableLine parses a single `name old -> new` line, accepting
// pacman's optional trailing `[ignored]` marker.
func ParseUpgradeableLine(line string) (UpgradeablePackage, error) {
	line = strings.TrimSpace(line)
	if strings.ContainsFunc(line, unicode.IsControl) {
		return UpgradeablePackage{}, fmt.Errorf("%w: control character in line", ErrInvalidOutput)
	}
	fields := strings.Fields(line)
	if len(fields) != 4 && len(fields) != 5 {
		return UpgradeablePackage{}, fmt.Errorf("%w: expected \"name old -> new\", got %q", ErrInvalidOutput, line)
	}
	if fields[2] != "->" {
		return UpgradeablePackage{}, fmt.Errorf("%w: expected \"name old -> new\", got %q", ErrInvalidOutput, line)
	}
	ignored := false
	if len(fields) == 5 {
		if fields[4] != "[ignored]" {
			return UpgradeablePackage{}, fmt.Errorf("%w: unexpected suffix %q", ErrInvalidOutput, fields[4])
		}
		ignored = true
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
		Ignored:    ignored,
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

// Backend is a safe wrapper around the system pacman CLI and the elevation
// boundary for official repository mutations.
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

func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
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
		Args:     cloneStrings(args),
		ExitCode: res.ExitCode,
		Stderr:   res.Stderr,
		Err:      err,
	}
}

func (b *Backend) run(ctx context.Context, name string, args ...string) (Result, error) {
	res, err := b.runner.Run(ctx, name, args...)
	return wrapCommandResult(res, err, name, args)
}

// Search runs `pacman -Ss --color never -- <query>` with literal matching and
// returns stdout.
func (b *Backend) Search(ctx context.Context, query string) (string, error) {
	return b.search(ctx, []string{query})
}

// SearchTerms runs `pacman -Ss --color never -- <term>...` with literal AND
// matching and returns stdout.
func (b *Backend) SearchTerms(ctx context.Context, terms []string) (string, error) {
	return b.search(ctx, terms)
}

func (b *Backend) search(ctx context.Context, terms []string) (string, error) {
	args, err := BuildSearchTermsArgs(terms)
	if err != nil {
		return "", err
	}
	res, err := b.run(ctx, pacmanBinary, args...)
	if err != nil {
		return res.Stdout, err
	}
	return res.Stdout, nil
}

// Info runs `pacman -Si --color never -- <pkg>` and returns stdout.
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

// Installed runs `pacman -Q --color never` and parses the installed list.
func (b *Backend) Installed(ctx context.Context) ([]InstalledPackage, error) {
	res, err := b.run(ctx, pacmanBinary, BuildInstalledArgs()...)
	if err != nil {
		return nil, err
	}
	return ParseInstalled(res.Stdout)
}

// Upgradeable runs `pacman -Qu --color never` and parses the upgradeable list.
func (b *Backend) Upgradeable(ctx context.Context) ([]UpgradeablePackage, error) {
	res, err := b.run(ctx, pacmanBinary, BuildUpgradeableArgs()...)
	if err != nil {
		return nil, err
	}
	return ParseUpgradeable(res.Stdout)
}

func (b *Backend) runElevated(ctx context.Context, req HelperRequest) (Result, error) {
	if b.elevator == nil {
		return Result{}, fmt.Errorf("%w: helper action %q", ErrElevatorRequired, req.Action)
	}
	helperArgs := req.Args()
	res, err := b.elevator.Run(ctx, b.runner, HelperPath, helperArgs...)
	return wrapCommandResult(res, err, HelperPath, helperArgs)
}

// Install installs the given official package targets. A real (non-dry-run)
// call requires an Elevator/root boundary and maps to the closed helper action
// `install`; a dry-run call uses `pacman -S --needed --color never --print` via
// the unprivileged Runner and never elevates.
func (b *Backend) Install(ctx context.Context, pkgs []string, opts TransactionOptions) (Result, error) {
	args, err := BuildInstallArgs(pkgs, opts)
	if err != nil {
		return Result{}, err
	}
	if opts.DryRun {
		return b.run(ctx, pacmanBinary, args...)
	}
	req, err := BuildHelperRequest(HelperActionInstall, pkgs...)
	if err != nil {
		return Result{}, err
	}
	return b.runElevated(ctx, req)
}

// Remove removes exact installed package names. A real (non-dry-run) call
// requires an Elevator/root boundary and maps to the closed helper action
// `remove`; a dry-run call uses `pacman -R --color never --print` via the
// unprivileged Runner and never elevates. Recursive/no-save variants are not
// part of v1.
func (b *Backend) Remove(ctx context.Context, pkgs []string, opts TransactionOptions) (Result, error) {
	args, err := BuildRemoveArgs(pkgs, opts)
	if err != nil {
		return Result{}, err
	}
	if opts.DryRun {
		return b.run(ctx, pacmanBinary, args...)
	}
	req, err := BuildHelperRequest(HelperActionRemove, pkgs...)
	if err != nil {
		return Result{}, err
	}
	return b.runElevated(ctx, req)
}

// Upgrade performs a full system upgrade. A real (non-dry-run) call requires an
// Elevator/root boundary and maps to the closed helper action `full-upgrade`;
// a dry-run call uses existing cached sync databases without refreshing via
// `pacman -Su --color never --print` and never elevates.
func (b *Backend) Upgrade(ctx context.Context, opts TransactionOptions) (Result, error) {
	args, err := BuildUpgradeArgs(opts)
	if err != nil {
		return Result{}, err
	}
	if opts.DryRun {
		return b.run(ctx, pacmanBinary, args...)
	}
	req, err := BuildHelperRequest(HelperActionFullUpgrade)
	if err != nil {
		return Result{}, err
	}
	return b.runElevated(ctx, req)
}
