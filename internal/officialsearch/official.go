// Package officialsearch implements read-only adapters around the system
// pacman CLI for official-repository search, info, installed listing, and
// upgradeable queries.
//
// Every operation is read-only: the package only invokes pacman with a fixed
// argv (search/info/installed/upgradeable query flags), never uses a shell,
// never elevates privileges, never refreshes sync databases (-Sy is
// forbidden), and never performs network I/O. Callers inject a Runner so tests
// use fakes and never execute a host pacman process.
package officialsearch

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"pscku/internal/pacman"
)

const (
	pacmanBinary = "pacman"

	maxSearchTerms      = 16
	maxSearchTermLen    = 256
	maxPackageTargets   = 256
	maxPackageNameLen   = 255
	maxRepositoryLen    = 64
	maxVersionLen       = 255
	maxArchLen          = 64
	maxTotalOperandSize = 64 * 1024

	// KindOfficial is the SourceRef kind for official pacman repositories.
	KindOfficial = "official"

	// DefaultStaleAfter is the default age after which a sync database is
	// labelled stale. A zero or negative Options.StaleAfter selects it.
	DefaultStaleAfter = 24 * time.Hour

	// List reasons as defined by the CLI contract. A plain `pacman -Q` query
	// does not expose install reasons, so the adapter reports unknown and never
	// guesses dependency.
	ReasonExplicit   = "explicit"
	ReasonDependency = "dependency"
	ReasonUnknown    = "unknown"
)

// Result and Runner are aliases of the pacman backend types so the production
// ExecRunner and the pacman backend types compose directly while tests still
// inject a fake Runner.
type (
	Result = pacman.Result
	Runner = pacman.Runner
)

// Sentinel errors returned (possibly wrapped) by this package.
var (
	// ErrRunnerRequired indicates that a Service was created without a Runner.
	ErrRunnerRequired = errors.New("officialsearch: runner is required")
	// ErrInvalidArgument indicates invalid search terms or options.
	ErrInvalidArgument = errors.New("officialsearch: invalid argument")
	// ErrInvalidTarget indicates an invalid package/repository target.
	ErrInvalidTarget = errors.New("officialsearch: invalid target")
	// ErrInvalidOutput indicates that pacman output could not be parsed or
	// violated the expected metadata shape.
	ErrInvalidOutput = errors.New("officialsearch: invalid command output")
	// ErrCommandFailed indicates that the runner reported a failed invocation,
	// a non-zero exit code, or an execution error that was not a benign empty
	// result.
	ErrCommandFailed = errors.New("officialsearch: command failed")
	// ErrPackageNotFound indicates that an info target did not resolve to any
	// package metadata. Missing targets fail the whole command.
	ErrPackageNotFound = errors.New("officialsearch: package not found")
)

// CommandError describes a failed read-only pacman invocation. It matches both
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
	b.WriteString("officialsearch: command failed")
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
		if len(stderr) > 4096 {
			stderr = stderr[:4096] + "..."
		}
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

// Is matches ErrCommandFailed and delegates to the underlying error.
func (e *CommandError) Is(target error) bool {
	if target == ErrCommandFailed {
		return true
	}
	return e.Err != nil && errors.Is(e.Err, target)
}

// PackageNotFoundError reports one or more requested info targets that did not
// resolve. Targets contains the missing target strings when they are known.
type PackageNotFoundError struct {
	Targets []string
}

// Error implements error.
func (e *PackageNotFoundError) Error() string {
	if len(e.Targets) == 0 {
		return "officialsearch: package not found"
	}
	return "officialsearch: package not found: " + strings.Join(e.Targets, ", ")
}

// Is makes errors.Is(err, ErrPackageNotFound) true.
func (e *PackageNotFoundError) Is(target error) bool {
	return target == ErrPackageNotFound
}

// Code returns the canonical CLI contract error code.
func (e *PackageNotFoundError) Code() string { return "package.not_found" }

// SourceRef identifies a metadata source. For official repositories Kind is
// "official" and ID is the pacman repository name.
type SourceRef struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// SearchItem is one official repository search result.
type SearchItem struct {
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	Arch        string    `json:"arch"`
	Description *string   `json:"description"`
	Source      SourceRef `json:"source"`
}

// InfoItem is one official repository package metadata entry with installed
// state joined by exact package name.
type InfoItem struct {
	Name             string    `json:"name"`
	Version          string    `json:"version"`
	Arch             string    `json:"arch"`
	Description      *string   `json:"description"`
	Source           SourceRef `json:"source"`
	Installed        bool      `json:"installed"`
	InstalledVersion *string   `json:"installed_version"`
}

// ListItem is one installed local package from `pacman -Q`.
type ListItem struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Reason  string `json:"reason"`
}

// UpgradeableItem is one available official repository upgrade from
// `pacman -Qu`. Ignored reflects pacman's trailing "[ignored]" marker
// (IgnorePkg/IgnoreGroup or a repository without Upgrade usage) and is
// preserved rather than dropped.
type UpgradeableItem struct {
	Name             string    `json:"name"`
	CurrentVersion   string    `json:"current_version"`
	CandidateVersion string    `json:"candidate_version"`
	Source           SourceRef `json:"source"`
	Ignored          bool      `json:"ignored"`
}

// DataFreshness labels cached/offline/stale metadata. FetchedAt is a UTC
// RFC 3339 timestamp pointer (nil when unknown), Revision is an integer/string
// or nil, and AgeSeconds is nil when age is unknown (including clock rollback).
type DataFreshness struct {
	Source     SourceRef `json:"source"`
	Offline    bool      `json:"offline"`
	Stale      bool      `json:"stale"`
	FetchedAt  *string   `json:"fetched_at"`
	Revision   any       `json:"revision"`
	AgeSeconds *int64    `json:"age_seconds"`
}

// SearchData is the contract data shape for `search`.
type SearchData struct {
	Items     []SearchItem    `json:"items"`
	Freshness []DataFreshness `json:"freshness"`
}

// InfoData is the contract data shape for `info`.
type InfoData struct {
	Items     []InfoItem      `json:"items"`
	Freshness []DataFreshness `json:"freshness"`
}

// ListData is the contract data shape for `list`.
type ListData struct {
	Items []ListItem `json:"items"`
}

// UpgradeableData is the contract data shape for `upgradeable`.
type UpgradeableData struct {
	Items     []UpgradeableItem `json:"items"`
	Freshness []DataFreshness   `json:"freshness"`
}

// SyncDBMetadata describes the local cached sync database metadata supplied by
// the caller (for example from pacman-conf DBPath plus file last-sync/mtime
// observations). FetchedAt zero means unknown age. Revision may be an integer,
// a string, or nil.
type SyncDBMetadata struct {
	FetchedAt time.Time
	Revision  any
}

// Options configures read-only official repository queries. All fields are
// optional. RepositoryOrder is the resolved pacman repository order and is used
// for deterministic flattening and freshness ordering. SyncDatabases maps
// repository names to local sync database metadata. Installed, when non-nil,
// supplies installed package versions to Info and avoids a `pacman -Q` query.
// PackageRepositories, when non-nil, maps package names to repository names for
// Upgradeable and avoids `pacman -Si` source enrichment.
type Options struct {
	RepositoryOrder     []string
	SyncDatabases       map[string]SyncDBMetadata
	Offline             bool
	Now                 func() time.Time
	StaleAfter          time.Duration
	Installed           map[string]string
	PackageRepositories map[string]string
}

// Service executes read-only official repository queries through an injected
// Runner.
type Service struct {
	runner   Runner
	opts     Options
	repoRank map[string]int
}

// New creates a Service with a required Runner. The runner must execute an argv
// vector without a shell; this package only passes fixed read-only pacman
// commands. Options are copied so later caller mutation cannot affect queries.
func New(runner Runner, opts Options) (*Service, error) {
	if runner == nil {
		return nil, ErrRunnerRequired
	}
	s := &Service{runner: runner}
	s.opts = opts
	s.opts.RepositoryOrder = append([]string(nil), opts.RepositoryOrder...)
	s.opts.SyncDatabases = cloneSyncDBMap(opts.SyncDatabases)
	s.opts.Installed = cloneStringMapIfNonNil(opts.Installed)
	s.opts.PackageRepositories = cloneStringMapIfNonNil(opts.PackageRepositories)
	s.repoRank = make(map[string]int, len(s.opts.RepositoryOrder))
	for _, repo := range s.opts.RepositoryOrder {
		if repo == "" {
			continue
		}
		if _, seen := s.repoRank[repo]; seen {
			continue
		}
		s.repoRank[repo] = len(s.repoRank)
	}
	return s, nil
}

func cloneSyncDBMap(in map[string]SyncDBMetadata) map[string]SyncDBMetadata {
	if in == nil {
		return nil
	}
	out := make(map[string]SyncDBMetadata, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneStringMapIfNonNil(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

var (
	packageNameRE  = regexp.MustCompile(`^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$`)
	repoNameRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	versionRE      = regexp.MustCompile(`^[A-Za-z0-9@._+~:-]{1,255}$`)
	archRE         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	searchHeaderRE = regexp.MustCompile(`^([^/\s]+)/([^\s]+)\s+([^\s]+)(?:\s+\[installed(?::[^\]\r\n]*)?\])?(?:\s+\([^()\r\n]+\))?(?:\s+\[installed(?::[^\]\r\n]*)?\])?$`)
)

func containsControl(s string) bool {
	return strings.ContainsFunc(s, unicode.IsControl)
}

func validatePackageNameValue(name string) error {
	if name == "" {
		return errors.New("empty package name")
	}
	if len(name) > maxPackageNameLen {
		return fmt.Errorf("package name exceeds %d bytes", maxPackageNameLen)
	}
	if strings.HasPrefix(name, "-") {
		return fmt.Errorf("%q starts with '-'", name)
	}
	if strings.HasPrefix(name, ".") {
		return fmt.Errorf("%q starts with '.'", name)
	}
	if strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("%q contains a path separator", name)
	}
	if !packageNameRE.MatchString(name) {
		return fmt.Errorf("%q contains disallowed characters", name)
	}
	return nil
}

// ValidatePackageName validates an exact official package name per the CLI
// contract. Exact case is preserved.
func ValidatePackageName(name string) error {
	if err := validatePackageNameValue(name); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidTarget, err)
	}
	return nil
}

func validateRepoNameValue(repo string, rejectLocal bool) error {
	if repo == "" {
		return errors.New("empty repository name")
	}
	if len(repo) > maxRepositoryLen {
		return fmt.Errorf("repository name exceeds %d bytes", maxRepositoryLen)
	}
	if strings.HasPrefix(repo, "-") || strings.HasPrefix(repo, ".") {
		return fmt.Errorf("%q starts with '-' or '.'", repo)
	}
	if strings.ContainsAny(repo, `/\`) {
		return fmt.Errorf("%q contains a path separator", repo)
	}
	if !repoNameRE.MatchString(repo) {
		return fmt.Errorf("%q contains disallowed characters", repo)
	}
	if rejectLocal && repo == "local" {
		return errors.New("local is not a sync repository")
	}
	return nil
}

func validateVersionValue(v string) error {
	if v == "" {
		return errors.New("empty version")
	}
	if len(v) > maxVersionLen {
		return fmt.Errorf("version exceeds %d bytes", maxVersionLen)
	}
	if containsControl(v) {
		return errors.New("version contains control characters")
	}
	if !versionRE.MatchString(v) {
		return fmt.Errorf("%q contains disallowed characters", v)
	}
	return nil
}

func validateArchValue(arch string) error {
	if arch == "" {
		return errors.New("empty architecture")
	}
	if len(arch) > maxArchLen {
		return fmt.Errorf("architecture exceeds %d bytes", maxArchLen)
	}
	if containsControl(arch) {
		return errors.New("architecture contains control characters")
	}
	if !archRE.MatchString(arch) {
		return fmt.Errorf("%q contains disallowed characters", arch)
	}
	return nil
}

func validateSearchTermValue(term string) error {
	if term == "" {
		return errors.New("empty search term")
	}
	if len(term) == 1 && term == "-" {
		return errors.New("bare '-' is not a valid search term")
	}
	if len(term) > maxSearchTermLen {
		return fmt.Errorf("search term exceeds %d bytes", maxSearchTermLen)
	}
	if !utf8.ValidString(term) {
		return errors.New("search term is not valid UTF-8")
	}
	if strings.HasPrefix(term, "-") {
		return fmt.Errorf("search term %q starts with '-'", term)
	}
	if strings.HasPrefix(term, ".") {
		return fmt.Errorf("search term %q starts with '.'", term)
	}
	if strings.ContainsAny(term, `/\`) {
		return fmt.Errorf("search term %q contains a path separator", term)
	}
	if strings.ContainsFunc(term, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return fmt.Errorf("search term %q contains whitespace or control characters", term)
	}
	return nil
}

func validateSearchTerms(terms []string) error {
	if len(terms) == 0 {
		return fmt.Errorf("%w: at least one search term is required", ErrInvalidArgument)
	}
	if len(terms) > maxSearchTerms {
		return fmt.Errorf("%w: too many search terms (max %d)", ErrInvalidArgument, maxSearchTerms)
	}
	total := 0
	for i, term := range terms {
		if err := validateSearchTermValue(term); err != nil {
			return fmt.Errorf("%w: term %d: %v", ErrInvalidArgument, i+1, err)
		}
		total += len(term)
		if total > maxTotalOperandSize {
			return fmt.Errorf("%w: total search operand size exceeds %d bytes", ErrInvalidArgument, maxTotalOperandSize)
		}
	}
	return nil
}

// ValidateSearchTerm validates one search term per the CLI contract.
func ValidateSearchTerm(term string) error {
	if err := validateSearchTermValue(term); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidArgument, err)
	}
	return nil
}

type parsedTarget struct {
	raw  string
	repo string
	name string
}

func parseTargetValue(raw string) (parsedTarget, error) {
	if raw == "" {
		return parsedTarget{}, errors.New("empty target")
	}
	if len(raw) > maxRepositoryLen+1+maxPackageNameLen {
		return parsedTarget{}, errors.New("target exceeds maximum length")
	}
	if containsControl(raw) {
		return parsedTarget{}, errors.New("target contains control characters")
	}
	if strings.ContainsFunc(raw, unicode.IsSpace) {
		return parsedTarget{}, errors.New("target contains whitespace")
	}
	if raw == "-" {
		return parsedTarget{}, errors.New("bare '-' is not a valid target")
	}
	if strings.Count(raw, "/") > 1 {
		return parsedTarget{}, errors.New("target contains more than one '/'")
	}
	if idx := strings.IndexByte(raw, '/'); idx >= 0 {
		repo := raw[:idx]
		name := raw[idx+1:]
		if err := validateRepoNameValue(repo, true); err != nil {
			return parsedTarget{}, fmt.Errorf("repository: %v", err)
		}
		if err := validatePackageNameValue(name); err != nil {
			return parsedTarget{}, fmt.Errorf("package: %v", err)
		}
		return parsedTarget{raw: raw, repo: repo, name: name}, nil
	}
	if err := validatePackageNameValue(raw); err != nil {
		return parsedTarget{}, err
	}
	return parsedTarget{raw: raw, name: raw}, nil
}

func validateTargetList(targets []string) ([]parsedTarget, error) {
	if len(targets) == 0 {
		return nil, fmt.Errorf("%w: at least one package target is required", ErrInvalidTarget)
	}
	if len(targets) > maxPackageTargets {
		return nil, fmt.Errorf("%w: too many package targets (max %d)", ErrInvalidTarget, maxPackageTargets)
	}
	parsed := make([]parsedTarget, 0, len(targets))
	total := 0
	for i, target := range targets {
		p, err := parseTargetValue(target)
		if err != nil {
			return nil, fmt.Errorf("%w: target %d: %v", ErrInvalidTarget, i+1, err)
		}
		total += len(target)
		if total > maxTotalOperandSize {
			return nil, fmt.Errorf("%w: total package operand size exceeds %d bytes", ErrInvalidTarget, maxTotalOperandSize)
		}
		parsed = append(parsed, p)
	}
	return parsed, nil
}

// ValidateTarget validates one package name or repo/name official target.
func ValidateTarget(target string) error {
	if _, err := parseTargetValue(target); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidTarget, err)
	}
	return nil
}

// escapeSearchTerm escapes POSIX ERE metacharacters so pacman -Ss matches the
// term literally. Terms are still passed as separate argv elements after `--`.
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

// BuildSearchArgs builds fixed safe arguments for `pacman -Ss` from one to
// sixteen literal search terms. Every term is validated, ERE-escaped, and
// placed after `--` in its own argv element.
func BuildSearchArgs(terms []string) ([]string, error) {
	if err := validateSearchTerms(terms); err != nil {
		return nil, err
	}
	args := make([]string, 0, 4+len(terms))
	args = append(args, "-Ss", "--color", "never", "--")
	for _, term := range terms {
		args = append(args, escapeSearchTerm(term))
	}
	return args, nil
}

// BuildInfoArgs builds fixed safe arguments for `pacman -Si` for one or more
// validated package targets (name or repo/name). Targets are preserved in order
// and placed after `--`.
func BuildInfoArgs(targets []string) ([]string, error) {
	if _, err := validateTargetList(targets); err != nil {
		return nil, err
	}
	return infoArgs(targets), nil
}

func infoArgs(targets []string) []string {
	args := make([]string, 0, 4+len(targets))
	args = append(args, "-Si", "--color", "never", "--")
	args = append(args, targets...)
	return args
}

// BuildInstalledArgs builds fixed safe arguments for `pacman -Q`.
func BuildInstalledArgs() []string {
	return []string{"-Q", "--color", "never"}
}

// BuildUpgradeableArgs builds fixed safe arguments for `pacman -Qu`. It never
// adds refresh flags or operands.
func BuildUpgradeableArgs() []string {
	return []string{"-Qu", "--color", "never"}
}

func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func (s *Service) commandError(res Result, err error, args []string) error {
	return &CommandError{
		Command:  pacmanBinary,
		Args:     cloneStrings(args),
		ExitCode: res.ExitCode,
		Stderr:   res.Stderr,
		Err:      err,
	}
}

func (s *Service) runRaw(ctx context.Context, args ...string) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return s.runner.Run(ctx, pacmanBinary, args...)
}

func (s *Service) now() time.Time {
	if s.opts.Now != nil {
		return s.opts.Now()
	}
	return time.Now()
}

func (s *Service) ready() error {
	if s == nil || s.runner == nil {
		return ErrRunnerRequired
	}
	return nil
}

func isBenignNoMatch(res Result, err error) bool {
	// A benign empty result only occurs when pacman exits 1 with no stdout.
	if res.ExitCode != 1 {
		return false
	}
	if strings.TrimSpace(res.Stdout) != "" {
		return false
	}
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			return false
		}
	}
	stderr := strings.ToLower(strings.TrimSpace(res.Stderr))
	if stderr == "" {
		return true
	}
	return strings.Contains(stderr, "no packages found") ||
		strings.Contains(stderr, "no packages match") ||
		strings.Contains(stderr, "nothing to do")
}

func isNotFoundStderr(stderr string) bool {
	low := strings.ToLower(stderr)
	return strings.Contains(low, "target not found") ||
		strings.Contains(low, "was not found") ||
		strings.Contains(low, "could not find or read package") ||
		strings.Contains(low, "package not found")
}

func isInfoNotFound(res Result, err error) bool {
	if err == nil && res.ExitCode == 0 {
		return false
	}
	return isNotFoundStderr(res.Stderr)
}

type rawSearch struct {
	repo        string
	name        string
	version     string
	description string
}

func parseSearchOutput(output string) ([]rawSearch, error) {
	items := make([]rawSearch, 0)
	current := -1
	for i, raw := range strings.Split(output, "\n") {
		lineNo := i + 1
		if !utf8.ValidString(raw) {
			return nil, fmt.Errorf("%w: search output line %d is not valid UTF-8", ErrInvalidOutput, lineNo)
		}
		if containsControl(raw) {
			return nil, fmt.Errorf("%w: search output line %d contains control characters", ErrInvalidOutput, lineNo)
		}
		if strings.TrimSpace(raw) == "" {
			current = -1
			continue
		}
		if raw[0] == ' ' || raw[0] == '\t' {
			if current < 0 {
				return nil, fmt.Errorf("%w: search output line %d has a description without a package header", ErrInvalidOutput, lineNo)
			}
			desc := strings.TrimSpace(raw)
			if desc == "" {
				continue
			}
			if items[current].description == "" {
				items[current].description = desc
			} else {
				items[current].description += "\n" + desc
			}
			continue
		}
		m := searchHeaderRE.FindStringSubmatch(raw)
		if m == nil {
			return nil, fmt.Errorf("%w: search output line %d has an invalid header %q", ErrInvalidOutput, lineNo, raw)
		}
		repo, name, version := m[1], m[2], m[3]
		if err := validateRepoNameValue(repo, true); err != nil {
			return nil, fmt.Errorf("%w: search output line %d: repository: %v", ErrInvalidOutput, lineNo, err)
		}
		if err := validatePackageNameValue(name); err != nil {
			return nil, fmt.Errorf("%w: search output line %d: package: %v", ErrInvalidOutput, lineNo, err)
		}
		if err := validateVersionValue(version); err != nil {
			return nil, fmt.Errorf("%w: search output line %d: version: %v", ErrInvalidOutput, lineNo, err)
		}
		items = append(items, rawSearch{
			repo:    repo,
			name:    name,
			version: version,
		})
		current = len(items) - 1
	}
	return items, nil
}

type rawInfo struct {
	repo         string
	name         string
	version      string
	architecture string
	description  string
}

func parseInfoOutput(output string) ([]rawInfo, error) {
	blocks := make([]rawInfo, 0)
	fields := make(map[string]string)
	seen := make(map[string]bool)
	lastKey := ""

	finalize := func(lineNo int) error {
		if len(seen) == 0 {
			fields = make(map[string]string)
			seen = make(map[string]bool)
			lastKey = ""
			return nil
		}
		required := []string{"Repository", "Name", "Version", "Architecture"}
		for _, key := range required {
			if !seen[key] || strings.TrimSpace(fields[key]) == "" {
				return fmt.Errorf("%w: info output block ending at line %d is missing required field %q", ErrInvalidOutput, lineNo, key)
			}
		}
		repo := strings.TrimSpace(fields["Repository"])
		name := strings.TrimSpace(fields["Name"])
		version := strings.TrimSpace(fields["Version"])
		arch := strings.TrimSpace(fields["Architecture"])
		if err := validateRepoNameValue(repo, true); err != nil {
			return fmt.Errorf("%w: info output block ending at line %d: repository: %v", ErrInvalidOutput, lineNo, err)
		}
		if err := validatePackageNameValue(name); err != nil {
			return fmt.Errorf("%w: info output block ending at line %d: package: %v", ErrInvalidOutput, lineNo, err)
		}
		if err := validateVersionValue(version); err != nil {
			return fmt.Errorf("%w: info output block ending at line %d: version: %v", ErrInvalidOutput, lineNo, err)
		}
		if err := validateArchValue(arch); err != nil {
			return fmt.Errorf("%w: info output block ending at line %d: architecture: %v", ErrInvalidOutput, lineNo, err)
		}
		blocks = append(blocks, rawInfo{
			repo:         repo,
			name:         name,
			version:      version,
			architecture: arch,
			description:  fields["Description"],
		})
		fields = make(map[string]string)
		seen = make(map[string]bool)
		lastKey = ""
		return nil
	}

	for i, raw := range strings.Split(output, "\n") {
		lineNo := i + 1
		if !utf8.ValidString(raw) {
			return nil, fmt.Errorf("%w: info output line %d is not valid UTF-8", ErrInvalidOutput, lineNo)
		}
		if containsControl(raw) {
			return nil, fmt.Errorf("%w: info output line %d contains control characters", ErrInvalidOutput, lineNo)
		}
		if strings.TrimSpace(raw) == "" {
			if err := finalize(lineNo); err != nil {
				return nil, err
			}
			continue
		}
		if raw[0] == ' ' || raw[0] == '\t' {
			if lastKey == "" || !seen[lastKey] {
				return nil, fmt.Errorf("%w: info output line %d has a continuation without a field", ErrInvalidOutput, lineNo)
			}
			cont := strings.TrimSpace(raw)
			if cont == "" {
				continue
			}
			if fields[lastKey] == "" {
				fields[lastKey] = cont
			} else {
				fields[lastKey] += "\n" + cont
			}
			continue
		}
		idx := strings.IndexByte(raw, ':')
		if idx < 0 {
			return nil, fmt.Errorf("%w: info output line %d is not a labeled field", ErrInvalidOutput, lineNo)
		}
		label := strings.TrimSpace(raw[:idx])
		value := strings.TrimSpace(raw[idx+1:])
		if label == "" {
			return nil, fmt.Errorf("%w: info output line %d has an empty field label", ErrInvalidOutput, lineNo)
		}
		if seen[label] {
			return nil, fmt.Errorf("%w: info output line %d has duplicate field %q", ErrInvalidOutput, lineNo, label)
		}
		seen[label] = true
		fields[label] = value
		lastKey = label
	}
	if err := finalize(len(strings.Split(output, "\n"))); err != nil {
		return nil, err
	}
	return blocks, nil
}

type installedEntry struct {
	name    string
	version string
}

func parseInstalledOutput(output string) ([]installedEntry, error) {
	entries := make([]installedEntry, 0)
	for i, raw := range strings.Split(output, "\n") {
		lineNo := i + 1
		if !utf8.ValidString(raw) {
			return nil, fmt.Errorf("%w: installed output line %d is not valid UTF-8", ErrInvalidOutput, lineNo)
		}
		if containsControl(raw) {
			return nil, fmt.Errorf("%w: installed output line %d contains control characters", ErrInvalidOutput, lineNo)
		}
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("%w: installed output line %d expected \"name version\", got %q", ErrInvalidOutput, lineNo, line)
		}
		if err := validatePackageNameValue(fields[0]); err != nil {
			return nil, fmt.Errorf("%w: installed output line %d: package: %v", ErrInvalidOutput, lineNo, err)
		}
		if err := validateVersionValue(fields[1]); err != nil {
			return nil, fmt.Errorf("%w: installed output line %d: version: %v", ErrInvalidOutput, lineNo, err)
		}
		entries = append(entries, installedEntry{name: fields[0], version: fields[1]})
	}
	return entries, nil
}

type rawUpgradeable struct {
	name      string
	current   string
	candidate string
	ignored   bool
}

func parseUpgradeableOutput(output string) ([]rawUpgradeable, error) {
	entries := make([]rawUpgradeable, 0)
	for i, raw := range strings.Split(output, "\n") {
		lineNo := i + 1
		if !utf8.ValidString(raw) {
			return nil, fmt.Errorf("%w: upgradeable output line %d is not valid UTF-8", ErrInvalidOutput, lineNo)
		}
		if containsControl(raw) {
			return nil, fmt.Errorf("%w: upgradeable output line %d contains control characters", ErrInvalidOutput, lineNo)
		}
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 4 && len(fields) != 5 {
			return nil, fmt.Errorf("%w: upgradeable output line %d expected \"name old -> new\", got %q", ErrInvalidOutput, lineNo, line)
		}
		if fields[2] != "->" {
			return nil, fmt.Errorf("%w: upgradeable output line %d expected \"name old -> new\", got %q", ErrInvalidOutput, lineNo, line)
		}
		ignored := false
		if len(fields) == 5 {
			if fields[4] != "[ignored]" {
				return nil, fmt.Errorf("%w: upgradeable output line %d has unexpected suffix %q", ErrInvalidOutput, lineNo, fields[4])
			}
			ignored = true
		}
		if err := validatePackageNameValue(fields[0]); err != nil {
			return nil, fmt.Errorf("%w: upgradeable output line %d: package: %v", ErrInvalidOutput, lineNo, err)
		}
		if err := validateVersionValue(fields[1]); err != nil {
			return nil, fmt.Errorf("%w: upgradeable output line %d: current version: %v", ErrInvalidOutput, lineNo, err)
		}
		if err := validateVersionValue(fields[3]); err != nil {
			return nil, fmt.Errorf("%w: upgradeable output line %d: candidate version: %v", ErrInvalidOutput, lineNo, err)
		}
		entries = append(entries, rawUpgradeable{
			name:      fields[0],
			current:   fields[1],
			candidate: fields[3],
			ignored:   ignored,
		})
	}
	return entries, nil
}

func matchesSearchTerms(item rawSearch, lowerTerms []string) bool {
	name := strings.ToLower(item.name)
	desc := strings.ToLower(item.description)
	for _, term := range lowerTerms {
		if !strings.Contains(name, term) && !strings.Contains(desc, term) {
			return false
		}
	}
	return true
}

func (s *Service) compareRepo(a, b string) int {
	ai, aok := s.repoRank[a]
	bi, bok := s.repoRank[b]
	switch {
	case aok && bok:
		if ai < bi {
			return -1
		}
		if ai > bi {
			return 1
		}
		return strings.Compare(a, b)
	case aok:
		return -1
	case bok:
		return 1
	default:
		return strings.Compare(a, b)
	}
}

func (s *Service) sortSearchItems(items []SearchItem) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if c := s.compareRepo(a.Source.ID, b.Source.ID); c != 0 {
			return c < 0
		}
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c < 0
		}
		if c := strings.Compare(a.Arch, b.Arch); c != 0 {
			return c < 0
		}
		return a.Version < b.Version
	})
}

func (s *Service) sortInfoItems(items []InfoItem) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if c := s.compareRepo(a.Source.ID, b.Source.ID); c != 0 {
			return c < 0
		}
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c < 0
		}
		if c := strings.Compare(a.Arch, b.Arch); c != 0 {
			return c < 0
		}
		return a.Version < b.Version
	})
}

func (s *Service) sortUpgradeableItems(items []UpgradeableItem) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if c := s.compareRepo(a.Source.ID, b.Source.ID); c != 0 {
			return c < 0
		}
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c < 0
		}
		if c := strings.Compare(a.CurrentVersion, b.CurrentVersion); c != 0 {
			return c < 0
		}
		if c := strings.Compare(a.CandidateVersion, b.CandidateVersion); c != 0 {
			return c < 0
		}
		if a.Ignored != b.Ignored {
			return !a.Ignored
		}
		return false
	})
}

func (s *Service) uniqueRepos(repos []string) []string {
	seen := make(map[string]bool, len(repos))
	out := make([]string, 0, len(repos))
	for _, repo := range repos {
		if repo == "" || seen[repo] {
			continue
		}
		seen[repo] = true
		out = append(out, repo)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return s.compareRepo(out[i], out[j]) < 0
	})
	return out
}

func (s *Service) freshnessFor(repos []string) []DataFreshness {
	repos = s.uniqueRepos(repos)
	out := make([]DataFreshness, 0, len(repos))
	now := s.now().UTC()
	threshold := s.opts.StaleAfter
	if threshold <= 0 {
		threshold = DefaultStaleAfter
	}
	for _, repo := range repos {
		meta, ok := s.opts.SyncDatabases[repo]
		f := DataFreshness{
			Source:   SourceRef{Kind: KindOfficial, ID: repo},
			Offline:  s.opts.Offline,
			Stale:    s.opts.Offline,
			Revision: nil,
		}
		if ok {
			f.Revision = meta.Revision
			if !meta.FetchedAt.IsZero() {
				fetched := meta.FetchedAt.UTC()
				formatted := fetched.Format(time.RFC3339)
				f.FetchedAt = &formatted
				if now.Before(fetched) {
					// Clock rollback or unsynchronized clock: unknown age, stale.
					f.Stale = true
				} else {
					elapsed := now.Sub(fetched)
					age := int64(elapsed / time.Second)
					f.AgeSeconds = &age
					if elapsed > threshold {
						f.Stale = true
					}
				}
			} else {
				f.Stale = true
			}
		} else {
			// Missing local sync database metadata is unknown, never fresh.
			f.Stale = true
		}
		if s.opts.Offline {
			f.Stale = true
		}
		out = append(out, f)
	}
	return out
}

func (s *Service) configuredRepos() []string {
	if len(s.opts.RepositoryOrder) > 0 {
		return s.uniqueRepos(s.opts.RepositoryOrder)
	}
	if len(s.opts.SyncDatabases) == 0 {
		return []string{}
	}
	repos := make([]string, 0, len(s.opts.SyncDatabases))
	for repo := range s.opts.SyncDatabases {
		repos = append(repos, repo)
	}
	return s.uniqueRepos(repos)
}

func newNotFoundError(targets []string) *PackageNotFoundError {
	return &PackageNotFoundError{Targets: cloneStrings(targets)}
}

// Search runs `pacman -Ss --color never -- <escaped-term>...` over existing
// local sync databases, applies literal fixed-string AND filtering over package
// name and description metadata, and returns deterministic contract items. A
// no-match result is successful with an empty items array.
func (s *Service) Search(ctx context.Context, terms []string) (SearchData, error) {
	if err := s.ready(); err != nil {
		return SearchData{}, err
	}
	args, err := BuildSearchArgs(terms)
	if err != nil {
		return SearchData{}, err
	}
	res, runErr := s.runRaw(ctx, args...)
	if runErr != nil || res.ExitCode != 0 {
		if isBenignNoMatch(res, runErr) {
			return SearchData{Items: []SearchItem{}, Freshness: []DataFreshness{}}, nil
		}
		return SearchData{}, s.commandError(res, runErr, args)
	}
	raw, err := parseSearchOutput(res.Stdout)
	if err != nil {
		return SearchData{}, err
	}
	lowerTerms := make([]string, len(terms))
	for i, term := range terms {
		lowerTerms[i] = strings.ToLower(term)
	}
	items := make([]SearchItem, 0, len(raw))
	for _, r := range raw {
		if !matchesSearchTerms(r, lowerTerms) {
			continue
		}
		var desc *string
		if r.description != "" {
			d := r.description
			desc = &d
		}
		items = append(items, SearchItem{
			Name:        r.name,
			Version:     r.version,
			Arch:        "unknown",
			Description: desc,
			Source:      SourceRef{Kind: KindOfficial, ID: r.repo},
		})
	}
	s.sortSearchItems(items)
	repos := make([]string, 0, len(items))
	for _, item := range items {
		repos = append(repos, item.Source.ID)
	}
	return SearchData{
		Items:     items,
		Freshness: s.freshnessFor(repos),
	}, nil
}

func missingTargets(parsed []parsedTarget, blocks []rawInfo) []string {
	missing := make([]string, 0)
	for _, target := range parsed {
		found := false
		for _, block := range blocks {
			if block.name == target.name && (target.repo == "" || block.repo == target.repo) {
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, target.raw)
		}
	}
	return missing
}

func (s *Service) installedVersions(ctx context.Context) (map[string]string, error) {
	if s.opts.Installed != nil {
		return s.opts.Installed, nil
	}
	args := BuildInstalledArgs()
	res, runErr := s.runRaw(ctx, args...)
	if runErr != nil || res.ExitCode != 0 {
		return nil, s.commandError(res, runErr, args)
	}
	entries, err := parseInstalledOutput(res.Stdout)
	if err != nil {
		return nil, err
	}
	versions := make(map[string]string, len(entries))
	for _, entry := range entries {
		versions[entry.name] = entry.version
	}
	return versions, nil
}

// Info runs `pacman -Si --color never -- <targets>...` and joins installed
// state from `pacman -Q` (or Options.Installed) by exact package name. Every
// requested target must resolve; a missing target fails the whole command with
// a typed PackageNotFoundError.
func (s *Service) Info(ctx context.Context, targets []string) (InfoData, error) {
	if err := s.ready(); err != nil {
		return InfoData{}, err
	}
	parsed, err := validateTargetList(targets)
	if err != nil {
		return InfoData{}, err
	}
	args := infoArgs(targets)
	res, runErr := s.runRaw(ctx, args...)
	if runErr != nil || res.ExitCode != 0 {
		if isInfoNotFound(res, runErr) {
			return InfoData{}, newNotFoundError(targets)
		}
		return InfoData{}, s.commandError(res, runErr, args)
	}
	blocks, err := parseInfoOutput(res.Stdout)
	if err != nil {
		return InfoData{}, err
	}
	if len(blocks) == 0 {
		return InfoData{}, newNotFoundError(targets)
	}
	if missing := missingTargets(parsed, blocks); len(missing) > 0 {
		return InfoData{}, newNotFoundError(missing)
	}
	installed, err := s.installedVersions(ctx)
	if err != nil {
		return InfoData{}, err
	}
	items := make([]InfoItem, 0, len(blocks))
	for _, block := range blocks {
		var desc *string
		if block.description != "" {
			d := block.description
			desc = &d
		}
		item := InfoItem{
			Name:        block.name,
			Version:     block.version,
			Arch:        block.architecture,
			Description: desc,
			Source:      SourceRef{Kind: KindOfficial, ID: block.repo},
		}
		if version, ok := installed[block.name]; ok {
			item.Installed = true
			v := version
			item.InstalledVersion = &v
		}
		items = append(items, item)
	}
	s.sortInfoItems(items)
	repos := make([]string, 0, len(items))
	for _, item := range items {
		repos = append(repos, item.Source.ID)
	}
	return InfoData{
		Items:     items,
		Freshness: s.freshnessFor(repos),
	}, nil
}

// List runs `pacman -Q --color never`, parses installed packages, and returns
// them sorted by package-name bytes. Because -Q does not report install reason,
// every item carries reason "unknown" rather than guessing dependency.
func (s *Service) List(ctx context.Context) (ListData, error) {
	if err := s.ready(); err != nil {
		return ListData{}, err
	}
	args := BuildInstalledArgs()
	res, runErr := s.runRaw(ctx, args...)
	if runErr != nil || res.ExitCode != 0 {
		return ListData{}, s.commandError(res, runErr, args)
	}
	entries, err := parseInstalledOutput(res.Stdout)
	if err != nil {
		return ListData{}, err
	}
	items := make([]ListItem, 0, len(entries))
	for _, entry := range entries {
		items = append(items, ListItem{
			Name:    entry.name,
			Version: entry.version,
			Reason:  ReasonUnknown,
		})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if c := strings.Compare(items[i].Name, items[j].Name); c != 0 {
			return c < 0
		}
		return items[i].Version < items[j].Version
	})
	return ListData{Items: items}, nil
}

func chunkNames(names []string) [][]string {
	var batches [][]string
	current := make([]string, 0, maxPackageTargets)
	total := 0
	for _, name := range names {
		if len(current) >= maxPackageTargets || (len(current) > 0 && total+len(name) > maxTotalOperandSize) {
			batches = append(batches, current)
			current = make([]string, 0, maxPackageTargets)
			total = 0
		}
		current = append(current, name)
		total += len(name)
	}
	if len(current) > 0 {
		batches = append(batches, current)
	}
	return batches
}

func (s *Service) chooseBetterRepo(existing, candidate string) string {
	if existing == "" {
		return candidate
	}
	if candidate == "" {
		return existing
	}
	if s.compareRepo(candidate, existing) < 0 {
		return candidate
	}
	return existing
}

func (s *Service) collectRepos(blocks []rawInfo, out map[string]string) {
	for _, block := range blocks {
		out[block.name] = s.chooseBetterRepo(out[block.name], block.repo)
	}
}

func (s *Service) resolveUpgradeRepositories(ctx context.Context, raw []rawUpgradeable) (map[string]string, error) {
	out := make(map[string]string)
	if s.opts.PackageRepositories != nil {
		for _, entry := range raw {
			if repo, ok := s.opts.PackageRepositories[entry.name]; ok {
				out[entry.name] = repo
			}
		}
		return out, nil
	}
	if len(raw) == 0 {
		return out, nil
	}
	seen := make(map[string]bool, len(raw))
	names := make([]string, 0, len(raw))
	for _, entry := range raw {
		if seen[entry.name] {
			continue
		}
		seen[entry.name] = true
		names = append(names, entry.name)
	}
	sort.Strings(names)
	for _, batch := range chunkNames(names) {
		args, err := BuildInfoArgs(batch)
		if err != nil {
			return nil, err
		}
		res, runErr := s.runRaw(ctx, args...)
		if runErr != nil || res.ExitCode != 0 {
			if strings.TrimSpace(res.Stdout) != "" {
				if blocks, parseErr := parseInfoOutput(res.Stdout); parseErr == nil {
					s.collectRepos(blocks, out)
				}
			}
			if isInfoNotFound(res, runErr) {
				continue
			}
			return nil, s.commandError(res, runErr, args)
		}
		blocks, err := parseInfoOutput(res.Stdout)
		if err != nil {
			return nil, err
		}
		s.collectRepos(blocks, out)
	}
	return out, nil
}

// Upgradeable runs `pacman -Qu --color never` over existing local sync
// databases, never refreshes them, and enriches each item's official source
// repository through Options.PackageRepositories or a read-only `pacman -Si`
// lookup. Ignored entries are retained with Ignored=true.
func (s *Service) Upgradeable(ctx context.Context) (UpgradeableData, error) {
	if err := s.ready(); err != nil {
		return UpgradeableData{}, err
	}
	args := BuildUpgradeableArgs()
	res, runErr := s.runRaw(ctx, args...)
	if runErr != nil || res.ExitCode != 0 {
		if isBenignNoMatch(res, runErr) {
			return UpgradeableData{
				Items:     []UpgradeableItem{},
				Freshness: s.freshnessFor(s.configuredRepos()),
			}, nil
		}
		return UpgradeableData{}, s.commandError(res, runErr, args)
	}
	raw, err := parseUpgradeableOutput(res.Stdout)
	if err != nil {
		return UpgradeableData{}, err
	}
	repos, err := s.resolveUpgradeRepositories(ctx, raw)
	if err != nil {
		return UpgradeableData{}, err
	}
	items := make([]UpgradeableItem, 0, len(raw))
	for _, entry := range raw {
		repo := repos[entry.name]
		if repo == "" {
			return UpgradeableData{}, fmt.Errorf("%w: no official repository resolved for %s", ErrInvalidOutput, entry.name)
		}
		items = append(items, UpgradeableItem{
			Name:             entry.name,
			CurrentVersion:   entry.current,
			CandidateVersion: entry.candidate,
			Source:           SourceRef{Kind: KindOfficial, ID: repo},
			Ignored:          entry.ignored,
		})
	}
	s.sortUpgradeableItems(items)
	freshnessRepos := make([]string, 0, len(items))
	for _, item := range items {
		freshnessRepos = append(freshnessRepos, item.Source.ID)
	}
	if len(items) == 0 {
		freshnessRepos = s.configuredRepos()
	}
	return UpgradeableData{
		Items:     items,
		Freshness: s.freshnessFor(freshnessRepos),
	}, nil
}
