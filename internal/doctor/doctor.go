// Package doctor implements pscku's local, read-only diagnostics.
//
// Doctor performs no network access, writes, cache/state/lock creation or
// deletion, elevation, or package transactions. It only inspects configured
// paths and invokes injected read-only capability probes. Production callers
// supply loaders for configuration, source registry, and durable state, or use
// New for the stdlib-only host/pacman/helper probes. Tests inject fake
// LookPath, Runner, host/config/registry/state loaders, and Lstat functions.
//
// Check output follows the v1 CLI contract: each check has an id, status
// ("ok", "warn", or "error"), bounded message, and optional details object.
// Failure text is sanitized, truncated, and never includes raw child output,
// environment dumps, or credential-like values.
package doctor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

const (
	// DefaultHelperPath is the fixed, root-owned, non-setuid v1 helper path.
	// Doctor never executes or resolves this path from PATH.
	DefaultHelperPath = "/usr/lib/pscku/pscku-helper"

	maxCaptureBytes = 64 * 1024
	maxReasonBytes  = 240
	maxPathBytes    = 512
	maxVersionBytes = 64
	maxListItems    = 16
	maxListText     = 128
	maxRawErrorText = 16 * 1024
)

// Status is the severity of a doctor check.
type Status string

const (
	StatusOK    Status = "ok"
	StatusWarn  Status = "warn"
	StatusError Status = "error"
)

// Check is one deterministic diagnostic entry.
type Check struct {
	ID      string         `json:"id"`
	Status  Status         `json:"status"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

// Report is the structured result of a doctor run. Healthy is true when no
// check has status "error"; warnings do not make the report unhealthy.
type Report struct {
	Healthy bool    `json:"healthy"`
	Checks  []Check `json:"checks"`
}

// OverallStatus returns the highest-severity status in the report.
func (r Report) OverallStatus() Status {
	status := StatusOK
	for _, c := range r.Checks {
		switch c.Status {
		case StatusError:
			return StatusError
		case StatusWarn:
			status = StatusWarn
		}
	}
	return status
}

// HasErrors reports whether any check has status "error".
func (r Report) HasErrors() bool {
	for _, c := range r.Checks {
		if c.Status == StatusError {
			return true
		}
	}
	return false
}

// Result is the bounded outcome of a read-only command invocation.
type Result struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// Runner executes a read-only command without a shell and returns bounded
// captured output. Doctor only invokes fixed tool names with "--version".
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (Result, error)
}

// RunnerFunc adapts a function to Runner.
type RunnerFunc func(ctx context.Context, name string, args ...string) (Result, error)

// Run implements Runner.
func (f RunnerFunc) Run(ctx context.Context, name string, args ...string) (Result, error) {
	if f == nil {
		return Result{}, errors.New("doctor: nil runner function")
	}
	return f(ctx, name, args...)
}

// ExecRunner is the production Runner backed by os/exec. It never uses a
// shell, pins a fixed C locale, and bounds stdout/stderr capture.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) (Result, error) {
	if ctx == nil {
		return Result{}, errors.New("doctor: nil context")
	}
	if name == "" {
		return Result{}, errors.New("doctor: empty command name")
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = withCLocale(os.Environ())
	stdout := &limitedBuffer{remaining: maxCaptureBytes}
	stderr := &limitedBuffer{remaining: maxCaptureBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	res := Result{Stdout: stdout.String(), Stderr: stderr.String()}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		}
		return res, err
	}
	return res, nil
}

type limitedBuffer struct {
	buf       bytes.Buffer
	remaining int
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	if w.remaining > 0 {
		keep := p
		if len(keep) > w.remaining {
			keep = keep[:w.remaining]
		}
		_, _ = w.buf.Write(keep)
		w.remaining -= len(keep)
	}
	// Report all bytes consumed so the child pipe keeps draining.
	return len(p), nil
}

func (w *limitedBuffer) String() string { return w.buf.String() }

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

// LookPathFunc resolves an executable name for availability diagnostics.
// Doctor never uses it to select the fixed helper path or to execute an
// elevation tool.
type LookPathFunc func(file string) (string, error)

// LstatFunc performs a no-follow path inspection.
type LstatFunc func(path string) (os.FileInfo, error)

// HostInfo describes local host/Arch indicators.
type HostInfo struct {
	OS         string
	Arch       string
	ArchLinux  bool
	Indicators []string
}

// Paths holds effective package and pscku directory paths reported by the
// configuration loader. Field values are diagnostic summaries; Doctor never
// writes to them.
type Paths struct {
	RootDir      string
	DBPath       string
	CacheDir     string
	GPGDir       string
	LogFile      string
	HookDir      string
	LockFile     string
	StateRoot    string
	CacheRoot    string
	ConfigRoot   string
	RegistryFile string
}

// ConfigSummary is the validated effective configuration summary supplied by
// an injected loader. Offline is the effective offline state after applying
// CLI/environment/config precedence. Paths are sanitized before display.
type ConfigSummary struct {
	Source  string
	Offline bool
	Paths   Paths
}

// RegistrySummary is the validated source registry summary supplied by an
// injected loader.
type RegistrySummary struct {
	Sources int
	Enabled int
}

// StateSummary is the validated state summary supplied by an injected loader.
// UnresolvedOperations counts unresolved transaction/journal entries and
// UnresolvedIDs optionally lists their safe opaque identifiers.
type StateSummary struct {
	Exists               bool
	InstalledPackages    int
	Sources              int
	UnresolvedOperations int
	UnresolvedIDs        []string
}

// Loader function types. Implementations must be read-only and must not create,
// lock, delete, or repair files, or perform network access.
type (
	HostLoader     func(ctx context.Context) (HostInfo, error)
	ConfigLoader   func(ctx context.Context) (ConfigSummary, error)
	RegistryLoader func(ctx context.Context) (RegistrySummary, error)
	StateLoader    func(ctx context.Context) (StateSummary, error)
)

// Doctor is the injectable read-only diagnostic runner.
//
// Zero-valued LookPath/Runner fields fail closed for the corresponding probe
// rather than launching a real process. Nil Lstat and HostLoader fields use
// os.Lstat and DetectHost. Nil config/registry/state loaders produce warnings
// because Doctor cannot inspect those stores without a loader.
type Doctor struct {
	LookPath       LookPathFunc
	Runner         Runner
	Lstat          LstatFunc
	HostLoader     HostLoader
	ConfigLoader   ConfigLoader
	RegistryLoader RegistryLoader
	StateLoader    StateLoader

	// helperPath is overridable only inside this package for tests. Production
	// callers always inspect the fixed DefaultHelperPath.
	helperPath string
}

// New returns a Doctor with stdlib-only production probes for host, executable
// lookup, read-only commands, and path inspection. Callers must supply
// ConfigLoader, RegistryLoader, and StateLoader.
func New() *Doctor {
	return &Doctor{
		LookPath:   exec.LookPath,
		Runner:     ExecRunner{},
		Lstat:      os.Lstat,
		HostLoader: DetectHost,
	}
}

func (d *Doctor) lstat() LstatFunc {
	if d != nil && d.Lstat != nil {
		return d.Lstat
	}
	return os.Lstat
}

func (d *Doctor) helper() string {
	if d != nil && strings.TrimSpace(d.helperPath) != "" {
		return d.helperPath
	}
	return DefaultHelperPath
}

// Run executes all checks in a fixed deterministic order and returns the
// structured report. It performs no writes, network access, elevation,
// locking, or package transactions.
func (d *Doctor) Run(ctx context.Context) Report {
	if ctx == nil {
		ctx = context.Background()
	}
	if d == nil {
		d = &Doctor{}
	}

	checks := make([]Check, 0, 14)
	checks = append(checks, d.checkHost(ctx))
	checks = append(checks, d.checkToolVersion(ctx, "pacman.version", "pacman", true))
	checks = append(checks, d.checkToolVersion(ctx, "pacmanconf.version", "pacman-conf", false))

	cfg, cfgLoaded, configCheck := d.checkConfig(ctx)
	checks = append(checks, configCheck)
	checks = append(checks, d.checkPaths(cfg, cfgLoaded))
	checks = append(checks, d.checkPacmanLock(cfg, cfgLoaded))
	checks = append(checks, d.checkRegistry(ctx))

	state, stateLoaded, stateCheck := d.checkState(ctx)
	checks = append(checks, stateCheck)
	checks = append(checks, checkUnresolved(state, stateLoaded))
	checks = append(checks, d.checkDir("state.permissions", "state root", pathsFor(cfg, cfgLoaded).StateRoot, cfgLoaded))
	checks = append(checks, d.checkDir("cache.permissions", "cache root", pathsFor(cfg, cfgLoaded).CacheRoot, cfgLoaded))
	checks = append(checks, d.checkHelper())
	checks = append(checks, d.checkElevation())
	checks = append(checks, checkOffline(cfg, cfgLoaded))

	healthy := true
	for _, c := range checks {
		if c.Status == StatusError {
			healthy = false
			break
		}
	}
	return Report{Healthy: healthy, Checks: checks}
}

func (d *Doctor) checkHost(ctx context.Context) Check {
	const id = "host.platform"
	loader := d.HostLoader
	if loader == nil {
		loader = DetectHost
	}
	info, err := loader(ctx)
	if err != nil {
		return Check{
			ID:      id,
			Status:  StatusError,
			Message: "host platform could not be determined",
			Details: map[string]any{"reason": sanitizeReason(err)},
		}
	}
	osName := sanitizeToken(info.OS, 32)
	arch := sanitizeToken(info.Arch, 32)
	details := map[string]any{
		"os":         osName,
		"arch":       arch,
		"arch_linux": info.ArchLinux,
	}
	if indicators := sanitizeIndicators(info.Indicators); len(indicators) > 0 {
		details["indicators"] = indicators
	}
	switch {
	case osName == "":
		return Check{ID: id, Status: StatusWarn, Message: "host operating system is unknown", Details: details}
	case osName != "linux":
		return Check{ID: id, Status: StatusError, Message: "unsupported host operating system; pscku requires Linux", Details: details}
	case !info.ArchLinux:
		return Check{ID: id, Status: StatusWarn, Message: "Arch Linux host indicators were not found", Details: details}
	default:
		return Check{ID: id, Status: StatusOK, Message: "Arch Linux host detected", Details: details}
	}
}

func (d *Doctor) checkToolVersion(ctx context.Context, id, tool string, required bool) Check {
	details := map[string]any{"tool": tool}
	if d == nil || d.LookPath == nil {
		details["available"] = false
		return Check{
			ID:      id,
			Status:  StatusError,
			Message: tool + " executable lookup is not configured",
			Details: details,
		}
	}
	path, err := d.LookPath(tool)
	if err != nil || strings.TrimSpace(path) == "" {
		status := StatusWarn
		message := tool + " executable is not available"
		if required {
			status = StatusError
			message = tool + " executable is required but was not found"
		}
		details["available"] = false
		return Check{ID: id, Status: status, Message: message, Details: details}
	}
	if !isSafeExecutablePath(path) {
		details["available"] = false
		return Check{
			ID:      id,
			Status:  StatusError,
			Message: tool + " executable lookup returned an unsafe path",
			Details: details,
		}
	}
	details["available"] = true
	details["path"] = safePath(path)

	if d.Runner == nil {
		return Check{
			ID:      id,
			Status:  StatusError,
			Message: tool + " version runner is not configured",
			Details: details,
		}
	}
	res, err := d.Runner.Run(ctx, path, "--version")
	if err != nil || res.ExitCode != 0 {
		status := StatusWarn
		if required {
			status = StatusError
		}
		if res.ExitCode != 0 {
			details["exit_code"] = res.ExitCode
		}
		if err != nil {
			details["reason"] = sanitizeReason(err)
		}
		return Check{
			ID:      id,
			Status:  status,
			Message: tool + " version query failed",
			Details: details,
		}
	}
	version, ok := parseToolVersion(tool, res.Stdout)
	if !ok {
		return Check{
			ID:      id,
			Status:  StatusWarn,
			Message: tool + " version output was not recognized",
			Details: details,
		}
	}
	details["version"] = version
	if tool == "pacman" {
		if alpm := parseLibalpmVersion(res.Stdout); alpm != "" {
			details["libalpm"] = alpm
		}
	}
	return Check{ID: id, Status: StatusOK, Message: tool + " is available", Details: details}
}

func (d *Doctor) checkConfig(ctx context.Context) (ConfigSummary, bool, Check) {
	const id = "config.load"
	if d == nil || d.ConfigLoader == nil {
		return ConfigSummary{}, false, Check{
			ID:      id,
			Status:  StatusWarn,
			Message: "configuration loader is not configured",
			Details: map[string]any{"configured": false},
		}
	}
	cfg, err := d.ConfigLoader(ctx)
	if err != nil {
		return ConfigSummary{}, false, Check{
			ID:      id,
			Status:  StatusError,
			Message: "configuration could not be loaded",
			Details: map[string]any{"reason": sanitizeReason(err)},
		}
	}
	source := sanitizeToken(cfg.Source, 64)
	if source == "" {
		source = "unknown"
	}
	return cfg, true, Check{
		ID:      id,
		Status:  StatusOK,
		Message: "configuration is valid",
		Details: map[string]any{
			"source":  source,
			"offline": cfg.Offline,
		},
	}
}

func pathsFor(cfg ConfigSummary, loaded bool) Paths {
	if !loaded {
		return Paths{}
	}
	return normalizePaths(cfg.Paths)
}

func normalizePaths(p Paths) Paths {
	if p.LockFile == "" && p.DBPath != "" {
		p.LockFile = filepath.Join(p.DBPath, "db.lck")
	}
	return p
}

func (d *Doctor) checkPaths(cfg ConfigSummary, loaded bool) Check {
	const id = "paths.effective"
	if !loaded {
		return Check{
			ID:      id,
			Status:  StatusWarn,
			Message: "effective package paths are unavailable because configuration was not loaded",
			Details: map[string]any{"available": false},
		}
	}
	paths := normalizePaths(cfg.Paths)
	fields := []struct {
		name  string
		value string
	}{
		{"root_dir", paths.RootDir},
		{"db_path", paths.DBPath},
		{"cache_dir", paths.CacheDir},
		{"gpg_dir", paths.GPGDir},
		{"log_file", paths.LogFile},
		{"hook_dir", paths.HookDir},
		{"lock_file", paths.LockFile},
		{"state_root", paths.StateRoot},
		{"cache_root", paths.CacheRoot},
		{"config_root", paths.ConfigRoot},
		{"registry_file", paths.RegistryFile},
	}
	provided := 0
	for _, field := range fields {
		if field.value == "" {
			continue
		}
		provided++
		if !isSafeAbsolutePath(field.value) {
			return Check{
				ID:      id,
				Status:  StatusError,
				Message: "effective package path is invalid",
				Details: map[string]any{
					"field": field.name,
					"path":  safePath(field.value),
				},
			}
		}
	}
	if provided == 0 {
		return Check{
			ID:      id,
			Status:  StatusWarn,
			Message: "effective package paths were not reported",
			Details: map[string]any{"available": false},
		}
	}
	details := make(map[string]any, provided)
	for _, field := range fields {
		if field.value != "" {
			details[field.name] = safePath(field.value)
		}
	}
	return Check{ID: id, Status: StatusOK, Message: "effective package paths resolved", Details: details}
}

func (d *Doctor) checkPacmanLock(cfg ConfigSummary, loaded bool) Check {
	const id = "pacman.lock"
	if !loaded {
		return Check{
			ID:      id,
			Status:  StatusWarn,
			Message: "package lock status is unavailable because configuration was not loaded",
			Details: map[string]any{"available": false},
		}
	}
	lock := normalizePaths(cfg.Paths).LockFile
	if lock == "" {
		return Check{
			ID:      id,
			Status:  StatusWarn,
			Message: "package lock path was not reported",
			Details: map[string]any{"configured": false},
		}
	}
	if !isSafeAbsolutePath(lock) {
		return Check{
			ID:      id,
			Status:  StatusError,
			Message: "package lock path is invalid",
			Details: map[string]any{"path": safePath(lock)},
		}
	}
	info, err := d.lstat()(lock)
	if errors.Is(err, os.ErrNotExist) {
		return Check{
			ID:      id,
			Status:  StatusOK,
			Message: "pacman database lock is not present",
			Details: map[string]any{
				"path":    safePath(lock),
				"present": false,
			},
		}
	}
	if err != nil || info == nil {
		details := map[string]any{
			"path":    safePath(lock),
			"present": true,
		}
		if err != nil {
			details["reason"] = sanitizeReason(err)
		}
		return Check{
			ID:      id,
			Status:  StatusWarn,
			Message: "pacman database lock could not be inspected",
			Details: details,
		}
	}
	mode := info.Mode()
	details := map[string]any{
		"path":    safePath(lock),
		"present": true,
		"type":    fileKind(mode),
		"mode":    modeString(mode),
	}
	if mode&os.ModeSymlink != 0 || !mode.IsRegular() {
		return Check{
			ID:      id,
			Status:  StatusError,
			Message: "pacman database lock has an unexpected file type",
			Details: details,
		}
	}
	// Presence is advisory: doctor never treats a lock as stale and never
	// removes it.
	return Check{
		ID:      id,
		Status:  StatusWarn,
		Message: "pacman database lock is present; inspect the holder before any mutation",
		Details: details,
	}
}

func (d *Doctor) checkRegistry(ctx context.Context) Check {
	const id = "registry.load"
	if d == nil || d.RegistryLoader == nil {
		return Check{
			ID:      id,
			Status:  StatusWarn,
			Message: "source registry loader is not configured",
			Details: map[string]any{"configured": false},
		}
	}
	sum, err := d.RegistryLoader(ctx)
	if err != nil {
		return Check{
			ID:      id,
			Status:  StatusError,
			Message: "source registry could not be loaded",
			Details: map[string]any{"reason": sanitizeReason(err)},
		}
	}
	if sum.Sources < 0 || sum.Enabled < 0 || sum.Enabled > sum.Sources {
		return Check{
			ID:      id,
			Status:  StatusError,
			Message: "source registry summary is inconsistent",
			Details: map[string]any{
				"sources": sum.Sources,
				"enabled": sum.Enabled,
			},
		}
	}
	return Check{
		ID:      id,
		Status:  StatusOK,
		Message: "source registry is valid",
		Details: map[string]any{
			"sources": sum.Sources,
			"enabled": sum.Enabled,
		},
	}
}

func (d *Doctor) checkState(ctx context.Context) (StateSummary, bool, Check) {
	const id = "state.load"
	if d == nil || d.StateLoader == nil {
		return StateSummary{}, false, Check{
			ID:      id,
			Status:  StatusWarn,
			Message: "state loader is not configured",
			Details: map[string]any{"configured": false},
		}
	}
	sum, err := d.StateLoader(ctx)
	if err != nil {
		return StateSummary{}, false, Check{
			ID:      id,
			Status:  StatusError,
			Message: "state could not be loaded",
			Details: map[string]any{"reason": sanitizeReason(err)},
		}
	}
	if sum.InstalledPackages < 0 || sum.Sources < 0 || sum.UnresolvedOperations < 0 {
		return StateSummary{}, false, Check{
			ID:      id,
			Status:  StatusError,
			Message: "state summary is inconsistent",
			Details: map[string]any{
				"exists":                sum.Exists,
				"installed_packages":    sum.InstalledPackages,
				"sources":               sum.Sources,
				"unresolved_operations": sum.UnresolvedOperations,
			},
		}
	}
	return sum, true, Check{
		ID:      id,
		Status:  StatusOK,
		Message: "state is valid",
		Details: map[string]any{
			"exists":             sum.Exists,
			"installed_packages": sum.InstalledPackages,
			"sources":            sum.Sources,
		},
	}
}

func checkUnresolved(sum StateSummary, loaded bool) Check {
	const id = "state.unresolved"
	if !loaded {
		return Check{
			ID:      id,
			Status:  StatusWarn,
			Message: "unresolved transaction state is unavailable because state was not loaded",
			Details: map[string]any{"available": false},
		}
	}
	count := sum.UnresolvedOperations
	ids, truncated := sanitizeList(sum.UnresolvedIDs, maxListItems, maxListText)
	if len(ids) > count {
		count = len(ids)
	}
	details := map[string]any{"count": count}
	if len(ids) > 0 {
		details["operations"] = ids
	}
	if truncated {
		details["operations_truncated"] = true
	}
	if count > 0 {
		return Check{
			ID:      id,
			Status:  StatusError,
			Message: "unresolved transaction state requires review",
			Details: details,
		}
	}
	return Check{
		ID:      id,
		Status:  StatusOK,
		Message: "no unresolved transaction state detected",
		Details: details,
	}
}

func (d *Doctor) checkDir(id, label, path string, loaded bool) Check {
	if !loaded {
		return Check{
			ID:      id,
			Status:  StatusWarn,
			Message: label + " path is unavailable because configuration was not loaded",
			Details: map[string]any{"available": false},
		}
	}
	if path == "" {
		return Check{
			ID:      id,
			Status:  StatusWarn,
			Message: label + " path was not reported",
			Details: map[string]any{"configured": false},
		}
	}
	if !isSafeAbsolutePath(path) {
		return Check{
			ID:      id,
			Status:  StatusError,
			Message: label + " path is invalid",
			Details: map[string]any{"path": safePath(path), "exists": false, "type": "invalid"},
		}
	}
	info, err := d.lstat()(path)
	if errors.Is(err, os.ErrNotExist) {
		return Check{
			ID:      id,
			Status:  StatusWarn,
			Message: label + " does not exist; doctor did not create it",
			Details: map[string]any{
				"path":   safePath(path),
				"exists": false,
				"type":   "missing",
			},
		}
	}
	if err != nil || info == nil {
		details := map[string]any{
			"path":   safePath(path),
			"exists": false,
			"type":   "unreadable",
		}
		if err != nil {
			details["reason"] = sanitizeReason(err)
		}
		return Check{
			ID:      id,
			Status:  StatusError,
			Message: label + " could not be inspected",
			Details: details,
		}
	}
	mode := info.Mode()
	details := map[string]any{
		"path":   safePath(path),
		"exists": true,
		"type":   fileKind(mode),
		"mode":   modeString(mode),
	}
	if mode&os.ModeSymlink != 0 {
		return Check{ID: id, Status: StatusError, Message: label + " must not be a symlink", Details: details}
	}
	if !info.IsDir() {
		return Check{ID: id, Status: StatusError, Message: label + " is not a directory", Details: details}
	}
	uid, ok := ownerUID(info)
	if !ok {
		return Check{
			ID:      id,
			Status:  StatusError,
			Message: label + " ownership could not be verified",
			Details: details,
		}
	}
	details["owner_ok"] = uid == uint32(os.Geteuid())
	if uid != uint32(os.Geteuid()) {
		return Check{ID: id, Status: StatusError, Message: label + " is not owned by the current user", Details: details}
	}
	perm := mode.Perm()
	if perm&0o022 != 0 {
		return Check{ID: id, Status: StatusError, Message: label + " has group/world write permissions", Details: details}
	}
	if perm&0o077 != 0 {
		return Check{ID: id, Status: StatusWarn, Message: label + " permissions are broader than 0700", Details: details}
	}
	return Check{ID: id, Status: StatusOK, Message: label + " is private", Details: details}
}

func (d *Doctor) checkHelper() Check {
	const id = "helper.capability"
	path := d.helper()
	info, err := d.lstat()(path)
	if errors.Is(err, os.ErrNotExist) {
		return Check{
			ID:      id,
			Status:  StatusWarn,
			Message: "pscku helper is not installed",
			Details: map[string]any{
				"path":      safePath(path),
				"available": false,
			},
		}
	}
	if err != nil || info == nil {
		details := map[string]any{
			"path":      safePath(path),
			"available": false,
		}
		if err != nil {
			details["reason"] = sanitizeReason(err)
		}
		return Check{
			ID:      id,
			Status:  StatusError,
			Message: "pscku helper path could not be inspected",
			Details: details,
		}
	}
	mode := info.Mode()
	details := map[string]any{
		"path":      safePath(path),
		"available": true,
		"type":      fileKind(mode),
		"mode":      modeString(mode),
	}
	if mode&os.ModeSymlink != 0 {
		return Check{ID: id, Status: StatusError, Message: "pscku helper must not be a symlink", Details: details}
	}
	if !mode.IsRegular() {
		return Check{ID: id, Status: StatusError, Message: "pscku helper is not a regular file", Details: details}
	}
	uid, ok := ownerUID(info)
	if !ok {
		return Check{
			ID:      id,
			Status:  StatusError,
			Message: "pscku helper ownership could not be verified",
			Details: details,
		}
	}
	details["owner_ok"] = uid == 0
	if uid != 0 {
		return Check{ID: id, Status: StatusError, Message: "pscku helper must be owned by root", Details: details}
	}
	details["setuid"] = mode&os.ModeSetuid != 0
	details["setgid"] = mode&os.ModeSetgid != 0
	if mode&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return Check{
			ID:      id,
			Status:  StatusError,
			Message: "pscku helper must not be setuid or setgid",
			Details: details,
		}
	}
	perm := mode.Perm()
	if perm&0o022 != 0 {
		return Check{ID: id, Status: StatusError, Message: "pscku helper must not be group/world writable", Details: details}
	}
	if perm&0o111 == 0 {
		return Check{ID: id, Status: StatusError, Message: "pscku helper is not executable", Details: details}
	}
	if perm != 0o755 {
		return Check{
			ID:      id,
			Status:  StatusWarn,
			Message: "pscku helper permissions differ from expected 0755",
			Details: details,
		}
	}
	return Check{ID: id, Status: StatusOK, Message: "pscku helper path is safe", Details: details}
}

var elevatorTools = []string{"doas", "pkexec", "sudo"}

func (d *Doctor) checkElevation() Check {
	const id = "elevation.capability"
	if d == nil || d.LookPath == nil {
		return Check{
			ID:      id,
			Status:  StatusError,
			Message: "elevation executable lookup is not configured",
			Details: map[string]any{"checked": false, "policy_verified": false},
		}
	}
	found := make([]string, 0, len(elevatorTools))
	for _, tool := range elevatorTools {
		if path, err := d.LookPath(tool); err == nil && strings.TrimSpace(path) != "" {
			found = append(found, tool)
		}
	}
	details := map[string]any{
		"tools":           found,
		"policy_verified": false,
	}
	if len(found) == 0 {
		return Check{
			ID:      id,
			Status:  StatusWarn,
			Message: "no supported system elevation executable was found; package mutations are unavailable",
			Details: details,
		}
	}
	// Presence is only a capability hint; pscku never selects or invokes these
	// paths itself. Administrator-configured policy is not verified here.
	return Check{
		ID:      id,
		Status:  StatusOK,
		Message: "system elevation executables detected for administrator-configured helper launch",
		Details: details,
	}
}

func checkOffline(cfg ConfigSummary, loaded bool) Check {
	const id = "offline.capability"
	if !loaded {
		return Check{
			ID:      id,
			Status:  StatusWarn,
			Message: "offline/network capability is undetermined because configuration was not loaded",
			Details: map[string]any{
				"determined":            false,
				"network_probe":         "not_performed",
				"doctor_network_access": false,
			},
		}
	}
	capability := "online"
	if cfg.Offline {
		capability = "offline"
	}
	details := map[string]any{
		"offline":               cfg.Offline,
		"network_capability":    capability,
		"network_probe":         "not_performed",
		"doctor_network_access": false,
	}
	if cfg.Offline {
		return Check{
			ID:      id,
			Status:  StatusOK,
			Message: "offline mode is effective; doctor performs no network access",
			Details: details,
		}
	}
	return Check{
		ID:      id,
		Status:  StatusOK,
		Message: "online configuration is effective; doctor performs no network access",
		Details: details,
	}
}

// DetectHost reports local host/Arch indicators using only runtime metadata and
// read-only inspection of fixed /etc files. It never invokes a process.
func DetectHost(ctx context.Context) (HostInfo, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return HostInfo{}, err
		}
	}
	info := HostInfo{OS: runtime.GOOS, Arch: runtime.GOARCH}
	if runtime.GOOS != "linux" {
		return info, nil
	}
	if _, err := os.Stat("/etc/arch-release"); err == nil {
		info.ArchLinux = true
		info.Indicators = append(info.Indicators, "/etc/arch-release")
	} else if !errors.Is(err, os.ErrNotExist) {
		return HostInfo{}, fmt.Errorf("inspect /etc/arch-release: %w", err)
	}
	id, like, found, err := readOSRelease("/etc/os-release")
	if err != nil {
		return HostInfo{}, err
	}
	if found && (id == "arch" || hasToken(like, "arch")) {
		info.ArchLinux = true
		if !containsString(info.Indicators, "/etc/os-release") {
			info.Indicators = append(info.Indicators, "/etc/os-release")
		}
	}
	sort.Strings(info.Indicators)
	return info, nil
}

func readOSRelease(path string) (id, like string, found bool, err error) {
	f, openErr := os.OpenFile(path, os.O_RDONLY|syscall.O_CLOEXEC, 0)
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return "", "", false, nil
		}
		return "", "", false, fmt.Errorf("read %s: %w", path, openErr)
	}
	defer f.Close()
	data, readErr := io.ReadAll(io.LimitReader(f, maxCaptureBytes))
	if readErr != nil {
		return "", "", false, fmt.Errorf("read %s: %w", path, readErr)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		switch strings.TrimSpace(key) {
		case "ID":
			id = strings.ToLower(strings.TrimSpace(value))
		case "ID_LIKE":
			like = strings.ToLower(strings.TrimSpace(value))
		}
	}
	return id, like, true, nil
}

func hasToken(list, want string) bool {
	for _, token := range strings.Fields(list) {
		if token == want {
			return true
		}
	}
	return false
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

var (
	pacmanVersionRE     = regexp.MustCompile(`(?i)\bpacman\s+v?([0-9][0-9A-Za-z._+~:-]{0,63})`)
	pacmanConfVersionRE = regexp.MustCompile(`(?i)\bpacman-conf\s+v?([0-9][0-9A-Za-z._+~:-]{0,63})`)
	bareVersionRE       = regexp.MustCompile(`(?i)(?:^|\s)v?([0-9][0-9A-Za-z._+~:-]{0,63})`)
	libalpmVersionRE    = regexp.MustCompile(`(?i)\blibalpm\s+v?([0-9][0-9A-Za-z._+~:-]{0,63})`)

	ansiEscapeRE  = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	secretValueRE = regexp.MustCompile(`(?i)\b(password|passwd|pass|secret|token|api[_-]?key|credential|credentials|authorization)\b(\s*[:=]\s*)([^\s,;]+)`)
	urlCredRE     = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@`)
	authSchemeRE  = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+`)
	envAssignRE   = regexp.MustCompile(`\b([A-Z][A-Z0-9_]{1,})\s*=\s*([^\s,;]+)`)
)

func parseToolVersion(tool, output string) (string, bool) {
	output = firstBytes(output, maxCaptureBytes)
	if strings.TrimSpace(output) == "" {
		return "", false
	}
	var match []string
	switch tool {
	case "pacman":
		match = pacmanVersionRE.FindStringSubmatch(output)
	case "pacman-conf":
		match = pacmanConfVersionRE.FindStringSubmatch(output)
		if len(match) < 2 {
			match = bareVersionRE.FindStringSubmatch(output)
		}
	default:
		match = bareVersionRE.FindStringSubmatch(output)
	}
	if len(match) < 2 || match[1] == "" {
		return "", false
	}
	return sanitizeToken(match[1], maxVersionBytes), true
}

func parseLibalpmVersion(output string) string {
	output = firstBytes(output, maxCaptureBytes)
	match := libalpmVersionRE.FindStringSubmatch(output)
	if len(match) < 2 {
		return ""
	}
	return sanitizeToken(match[1], maxVersionBytes)
}

func isSafeAbsolutePath(path string) bool {
	if path == "" || !filepath.IsAbs(path) {
		return false
	}
	for _, r := range path {
		if r == 0 || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func isSafeExecutablePath(path string) bool {
	if !isSafeAbsolutePath(path) {
		return false
	}
	return !strings.ContainsRune(path, 0)
}

func sanitizeReason(err error) string {
	if err == nil {
		return ""
	}
	return boundedSafeText(err.Error(), maxReasonBytes)
}

func safePath(path string) string {
	return boundedSafeText(path, maxPathBytes)
}

func boundedSafeText(s string, max int) string {
	if s == "" {
		return ""
	}
	if max <= 0 {
		return ""
	}
	s = firstBytes(s, maxRawErrorText)
	s = ansiEscapeRE.ReplaceAllString(s, "")
	s = authSchemeRE.ReplaceAllString(s, "${1} [redacted]")
	s = secretValueRE.ReplaceAllString(s, "${1}${2}[redacted]")
	s = urlCredRE.ReplaceAllString(s, "${1}[redacted]@")
	s = envAssignRE.ReplaceAllString(s, "${1}=[redacted]")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || unicode.IsControl(r) || !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
	fields := strings.Fields(s)
	s = strings.Join(fields, " ")
	if len(s) == 0 {
		return ""
	}
	if len(s) > max {
		if max <= 3 {
			return s[:max]
		}
		s = truncateUTF8Bytes(s, max-3) + "..."
	}
	return s
}

func firstBytes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	return truncateUTF8Bytes(s, max)
}

func truncateUTF8Bytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 0 {
		return ""
	}
	i := 0
	for i < len(s) {
		_, size := utf8.DecodeRuneInString(s[i:])
		if i+size > max {
			break
		}
		i += size
	}
	return s[:i]
}

func sanitizeToken(s string, max int) string {
	if s == "" || max <= 0 {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == '-' || r == '+' || r == ':' || r == '~' {
			b.WriteRune(r)
			if b.Len() >= max {
				break
			}
		}
	}
	return b.String()
}

func sanitizeIndicators(in []string) []string {
	items := make([]string, 0, len(in))
	for _, value := range in {
		sanitized := boundedSafeText(value, maxListText)
		if sanitized != "" {
			items = append(items, sanitized)
		}
	}
	sort.Strings(items)
	if len(items) > maxListItems {
		items = items[:maxListItems]
	}
	return items
}

func sanitizeList(in []string, maxItems, maxBytes int) ([]string, bool) {
	items := make([]string, 0, len(in))
	for _, value := range in {
		sanitized := boundedSafeText(value, maxBytes)
		if sanitized != "" {
			items = append(items, sanitized)
		}
	}
	sort.Strings(items)
	if maxItems <= 0 || len(items) <= maxItems {
		return items, false
	}
	return items[:maxItems], true
}

func fileKind(mode os.FileMode) string {
	switch {
	case mode&os.ModeSymlink != 0:
		return "symlink"
	case mode.IsDir():
		return "directory"
	case mode.IsRegular():
		return "file"
	case mode&os.ModeNamedPipe != 0:
		return "fifo"
	case mode&os.ModeSocket != 0:
		return "socket"
	case mode&os.ModeDevice != 0:
		return "device"
	default:
		return "other"
	}
}

func modeString(mode os.FileMode) string {
	return fmt.Sprintf("%04o", mode.Perm())
}

func ownerUID(info os.FileInfo) (uint32, bool) {
	if info == nil {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, false
	}
	return st.Uid, true
}
