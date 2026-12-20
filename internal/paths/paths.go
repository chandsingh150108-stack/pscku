// Package paths resolves pscku's fixed v1 configuration, state, cache, log,
// and workspace locations and provides conservative helpers for creating and
// validating private directories and files.
//
// Resolution is deterministic and based only on an injected environment
// lookup: XDG base directories are used when they are absolute and well formed,
// otherwise the documented $HOME-based defaults apply. User configuration is
// never discovered from the current working directory or a project directory.
// Explicit config paths may be relative, but only when the caller supplies the
// process start directory explicitly to ResolveExplicitConfig.
//
// The package performs no I/O during path resolution and stores no secret
// material. Directory and file helpers create entries with explicit owner-only
// modes (0700 directories, 0600 files, 0400 immutable blobs) independent of the
// process umask, refuse symlinked path components, and refuse existing entries
// owned by another UID or lacking private permissions.
package paths

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

const (
	// AppName is the fixed application directory name.
	AppName = "pscku"
	// VersionDir is the durable state/cache schema directory for v1.
	VersionDir = "v1"
	// MaxPathBytes is the contract limit for path operands.
	MaxPathBytes = 4096

	// PrivateDirMode is the required mode for pscku-owned private directories.
	PrivateDirMode os.FileMode = 0o700
	// PrivateFileMode is the required mode for pscku-owned private files.
	PrivateFileMode os.FileMode = 0o600
	// ImmutableBlobMode is the explicit read-only mode for content-addressed
	// immutable cache blobs.
	ImmutableBlobMode os.FileMode = 0o400

	// SystemConfigPath is the fixed, non-XDG-searched system config location.
	SystemConfigPath = "/etc/pscku/config.json"
	// HelperAuditDir is the fixed root-owned helper audit directory.
	HelperAuditDir = "/var/log/pscku"
	// HelperAuditFile is the fixed root-owned helper audit sink.
	HelperAuditFile = "/var/log/pscku/helper-audit.jsonl"
)

// Stable sentinel errors. Callers may wrap or test them with errors.Is.
var (
	ErrPathInvalid       = errors.New("paths: invalid path")
	ErrNotAbsolute       = errors.New("paths: path is not absolute")
	ErrUnsafePath        = errors.New("paths: unsafe path")
	ErrSymlink           = errors.New("paths: symlink is not allowed")
	ErrNotDirectory      = errors.New("paths: path is not a directory")
	ErrNotRegular        = errors.New("paths: path is not a regular file")
	ErrNotPrivate        = errors.New("paths: path does not have private permissions")
	ErrWrongOwner        = errors.New("paths: path is owned by an unexpected uid")
	ErrInvalidMode       = errors.New("paths: invalid private file mode")
	ErrConfigUnavailable = errors.New("paths: user config directory unavailable")
	ErrStateUnavailable  = errors.New("paths: state directory unavailable")
	ErrCacheUnavailable  = errors.New("paths: cache directory unavailable")
	ErrInvalidRoot       = errors.New("paths: invalid root path")
	ErrInvalidOffline    = errors.New("paths: invalid PSCKU_OFFLINE value")
	ErrInvalidID         = errors.New("paths: invalid identifier")
	ErrConfigConflict    = errors.New("paths: conflicting config selection")
)

// LookupFunc returns an environment value and whether it is present.
type LookupFunc func(key string) (string, bool)

// OSLookup reads the process environment using os.LookupEnv.
func OSLookup(key string) (string, bool) { return os.LookupEnv(key) }

// MapLookup adapts a static map to a LookupFunc. A missing key is unset; a
// present empty value is reported as present with an empty string.
func MapLookup(env map[string]string) LookupFunc {
	return func(key string) (string, bool) {
		v, ok := env[key]
		return v, ok
	}
}

// Resolver resolves paths from an injectable environment lookup.
type Resolver struct {
	// LookupEnv supplies environment values. Nil defaults to os.LookupEnv.
	LookupEnv LookupFunc
	// Euid is an optional injectable effective-UID lookup for callers.
	// Path resolution itself does not perform ownership checks.
	Euid func() int
}

// NewResolver returns a resolver backed by the process environment.
func NewResolver() *Resolver {
	return &Resolver{LookupEnv: os.LookupEnv, Euid: os.Geteuid}
}

// NewResolverWithEnv returns a resolver using lookup. A nil lookup defaults to
// os.LookupEnv.
func NewResolverWithEnv(lookup LookupFunc) *Resolver {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	return &Resolver{LookupEnv: lookup, Euid: os.Geteuid}
}

func (r *Resolver) lookup(key string) (string, bool) {
	if r == nil || r.LookupEnv == nil {
		return os.LookupEnv(key)
	}
	return r.LookupEnv(key)
}

// UsableAbsolutePath reports whether value is a non-empty absolute path within
// the contract size bound and contains no NUL/control bytes. The returned value
// is lexically cleaned; no filesystem or tilde/glob/URI expansion is performed.
func UsableAbsolutePath(value string) (string, bool) {
	if value == "" || len(value) > MaxPathBytes || hasControl(value) {
		return "", false
	}
	if !filepath.IsAbs(value) {
		return "", false
	}
	clean := filepath.Clean(value)
	if clean == "" || clean == "." || !filepath.IsAbs(clean) {
		return "", false
	}
	return clean, true
}

// XDGBaseDir resolves one XDG base directory from lookup. envName is used when
// its value is a usable absolute path; otherwise HOME joined with
// homeFallback is used. Relative, empty, malformed, or missing values fall
// back exactly as documented by the XDG base directory rules.
func XDGBaseDir(lookup LookupFunc, envName, homeFallback string) (string, bool) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if raw, ok := lookup(envName); ok {
		if base, ok := UsableAbsolutePath(raw); ok {
			return base, true
		}
	}
	rawHome, ok := lookup("HOME")
	if !ok {
		return "", false
	}
	home, ok := UsableAbsolutePath(rawHome)
	if !ok {
		return "", false
	}
	joined := filepath.Join(home, homeFallback)
	base, ok := UsableAbsolutePath(joined)
	if !ok {
		return "", false
	}
	return base, true
}

// Paths is the deterministic set of pscku v1 locations. Fields belonging to an
// unavailable base directory are left empty and their *Available flag is
// false. Fixed system paths are always populated.
type Paths struct {
	// Fixed system/root paths.
	SystemConfig    string
	HelperAuditDir  string
	HelperAuditFile string

	// User configuration and managed external-source registry.
	ConfigBase      string
	ConfigDir       string
	UserConfig      string
	SourcesRegistry string
	ConfigAvailable bool

	// Durable state and durable subdirectories under <state>/pscku/v1.
	StateBase         string
	StateRoot         string
	StateV1Dir        string
	StateSourcesDir   string
	StateOpsDir       string
	StateConsentsDir  string
	StateApprovalsDir string
	StateKeyringsDir  string
	StatePinsDir      string
	StateLocksDir     string
	StateAuditDir     string
	StateAvailable    bool

	// Logs live directly under <state>/pscku/logs.
	LogsDir  string
	LogFile  string
	AuditLog string

	// Disposable cache under <cache>/pscku/v1.
	CacheBase          string
	CacheRoot          string
	CacheDir           string
	CacheLocksDir      string
	CacheTmpDir        string
	CacheBudgetDir     string
	CacheBlobsDir      string
	CacheEntriesDir    string
	CacheGitDir        string
	CacheQuarantineDir string
	CacheAvailable     bool

	// Workspace roots are disposable, private, and live under the cache root.
	WorkspaceRoot       string
	BuildWorkspaceRoot  string
	ReviewWorkspaceRoot string
}

// Resolve resolves paths using lookup. Invalid XDG values fall back to HOME
// defaults rather than returning an error; missing bases are represented by
// empty fields and Available flags.
func Resolve(lookup LookupFunc) (Paths, error) {
	return (&Resolver{LookupEnv: lookup}).Resolve()
}

// Resolve resolves all documented pscku v1 paths deterministically from the
// resolver's environment.
func (r *Resolver) Resolve() (Paths, error) {
	p := Paths{
		SystemConfig:    SystemConfigPath,
		HelperAuditDir:  HelperAuditDir,
		HelperAuditFile: HelperAuditFile,
	}

	if base, ok := XDGBaseDir(r.lookup, "XDG_CONFIG_HOME", ".config"); ok {
		p.ConfigBase = base
		p.ConfigDir = filepath.Join(base, AppName)
		p.UserConfig = filepath.Join(p.ConfigDir, "config.json")
		p.SourcesRegistry = filepath.Join(p.ConfigDir, "sources.json")
		p.ConfigAvailable = true
	}

	if base, ok := XDGBaseDir(r.lookup, "XDG_STATE_HOME", filepath.Join(".local", "state")); ok {
		p.StateBase = base
		p.StateRoot = filepath.Join(base, AppName)
		p.StateV1Dir = filepath.Join(p.StateRoot, VersionDir)
		p.StateSourcesDir = filepath.Join(p.StateV1Dir, "sources")
		p.StateOpsDir = filepath.Join(p.StateV1Dir, "ops")
		p.StateConsentsDir = filepath.Join(p.StateV1Dir, "consents")
		p.StateApprovalsDir = filepath.Join(p.StateV1Dir, "approvals")
		p.StateKeyringsDir = filepath.Join(p.StateV1Dir, "keyrings")
		p.StatePinsDir = filepath.Join(p.StateV1Dir, "pins")
		p.StateLocksDir = filepath.Join(p.StateV1Dir, "locks")
		p.StateAuditDir = filepath.Join(p.StateV1Dir, "audit")
		p.StateAvailable = true

		p.LogsDir = filepath.Join(p.StateRoot, "logs")
		p.LogFile = filepath.Join(p.LogsDir, "pscku.log")
		p.AuditLog = filepath.Join(p.LogsDir, "pscku-audit.log")
	}

	if base, ok := XDGBaseDir(r.lookup, "XDG_CACHE_HOME", ".cache"); ok {
		p.CacheBase = base
		p.CacheRoot = filepath.Join(base, AppName)
		p.CacheDir = filepath.Join(p.CacheRoot, VersionDir)
		p.CacheLocksDir = filepath.Join(p.CacheDir, "locks")
		p.CacheTmpDir = filepath.Join(p.CacheDir, "tmp")
		p.CacheBudgetDir = filepath.Join(p.CacheDir, "budget", "reservations")
		p.CacheBlobsDir = filepath.Join(p.CacheDir, "blobs")
		p.CacheEntriesDir = filepath.Join(p.CacheDir, "entries")
		p.CacheGitDir = filepath.Join(p.CacheDir, "git")
		p.CacheQuarantineDir = filepath.Join(p.CacheDir, "quarantine")
		p.CacheAvailable = true

		p.WorkspaceRoot = filepath.Join(p.CacheDir, "workspaces")
		p.BuildWorkspaceRoot = filepath.Join(p.WorkspaceRoot, "build")
		p.ReviewWorkspaceRoot = filepath.Join(p.WorkspaceRoot, "review")
	}

	return p, nil
}

// RequireUserConfig returns ErrConfigUnavailable when no user config base can
// be resolved.
func (p Paths) RequireUserConfig() error {
	if !p.ConfigAvailable || p.UserConfig == "" {
		return ErrConfigUnavailable
	}
	return nil
}

// RequireState returns ErrStateUnavailable when the durable state root cannot
// be resolved.
func (p Paths) RequireState() error {
	if !p.StateAvailable || p.StateRoot == "" {
		return ErrStateUnavailable
	}
	return nil
}

// RequireCache returns ErrCacheUnavailable when the disposable cache root
// cannot be resolved.
func (p Paths) RequireCache() error {
	if !p.CacheAvailable || p.CacheDir == "" {
		return ErrCacheUnavailable
	}
	return nil
}

// WorkspacePaths holds the controlled subdirectories of one build workspace.
// No untrusted package name, URL, or metadata value is joined into these paths.
type WorkspacePaths struct {
	Root           string
	Home           string
	Tmp            string
	Packages       string
	Sources        string
	SourcePackages string
	Logs           string
	Build          string
}

// WorkspacePathsAt derives the fixed controlled subdirectories for a workspace
// root. The root must be a clean absolute path; no directory is created.
func WorkspacePathsAt(root string) (WorkspacePaths, error) {
	clean, err := cleanAbsPath(root)
	if err != nil {
		return WorkspacePaths{}, err
	}
	return WorkspacePaths{
		Root:           clean,
		Home:           filepath.Join(clean, "home"),
		Tmp:            filepath.Join(clean, "tmp"),
		Packages:       filepath.Join(clean, "packages"),
		Sources:        filepath.Join(clean, "sources"),
		SourcePackages: filepath.Join(clean, "srcpackages"),
		Logs:           filepath.Join(clean, "logs"),
		Build:          filepath.Join(clean, "build"),
	}, nil
}

// --- Config selection and explicit path validation ---

// ValidateConfigPath performs pure validation of a literal --config or
// PSCKU_CONFIG value. Relative paths are permitted and are resolved only
// against an explicit startup directory by ResolveExplicitConfig. No tilde,
// environment, glob, or URI expansion is performed.
func ValidateConfigPath(path string) error {
	if path == "" {
		return fmt.Errorf("%w: empty config path", ErrPathInvalid)
	}
	if path == "-" {
		return fmt.Errorf("%w: standard input is not a config source", ErrPathInvalid)
	}
	if len(path) > MaxPathBytes {
		return fmt.Errorf("%w: config path exceeds %d bytes", ErrPathInvalid, MaxPathBytes)
	}
	if hasControl(path) {
		return fmt.Errorf("%w: config path contains control characters", ErrPathInvalid)
	}
	if uriLikeConfigPath(path) {
		return fmt.Errorf("%w: URIs are not config paths", ErrPathInvalid)
	}
	return nil
}

func uriLikeConfigPath(v string) bool {
	if strings.Contains(v, "://") {
		return true
	}
	colon := strings.IndexByte(v, ':')
	if colon < 0 {
		return false
	}
	slash := strings.IndexByte(v, '/')
	return slash < 0 || colon < slash
}

// ResolveExplicitConfig resolves an explicit config path. Absolute paths are
// cleaned and returned as-is; relative paths are joined to startupDir, which
// the caller must supply explicitly. This function never reads the process
// working directory.
func ResolveExplicitConfig(path, startupDir string) (string, error) {
	if err := ValidateConfigPath(path); err != nil {
		return "", err
	}
	if filepath.IsAbs(path) {
		clean := filepath.Clean(path)
		if _, ok := UsableAbsolutePath(clean); !ok {
			return "", fmt.Errorf("%w: invalid explicit config path", ErrPathInvalid)
		}
		return clean, nil
	}
	base, ok := UsableAbsolutePath(startupDir)
	if !ok {
		return "", fmt.Errorf("%w: relative config path requires an absolute startup directory", ErrPathInvalid)
	}
	joined := filepath.Join(base, path)
	clean, ok := UsableAbsolutePath(joined)
	if !ok {
		return "", fmt.Errorf("%w: invalid explicit config path", ErrPathInvalid)
	}
	return clean, nil
}

// ConfigSelection describes which config layers an invocation should load.
type ConfigSelection struct {
	NoConfig     bool
	Explicit     string
	SystemConfig string
	UserConfig   string
	LoadSystem   bool
	LoadUser     bool
}

// ConfigSelectionInput contains the already-parsed selection inputs. EnvConfig
// is the caller-provided PSCKU_CONFIG value (empty means unset). StartupDir is
// the process start directory used only for relative explicit paths.
type ConfigSelectionInput struct {
	NoConfig   bool
	CLIConfig  string
	EnvConfig  string
	StartupDir string
}

// SelectConfig applies the documented config source precedence without
// touching the filesystem: --no-config disables all layers; --config overrides
// PSCKU_CONFIG; otherwise PSCKU_CONFIG selects a single explicit layer; else
// system and user discovery paths are returned. CWD-only discovery does not
// exist.
func SelectConfig(p Paths, in ConfigSelectionInput) (ConfigSelection, error) {
	if in.NoConfig {
		if in.CLIConfig != "" {
			return ConfigSelection{}, ErrConfigConflict
		}
		return ConfigSelection{NoConfig: true}, nil
	}
	explicit := in.CLIConfig
	if explicit == "" {
		explicit = in.EnvConfig
	}
	if explicit != "" {
		resolved, err := ResolveExplicitConfig(explicit, in.StartupDir)
		if err != nil {
			return ConfigSelection{}, err
		}
		return ConfigSelection{Explicit: resolved}, nil
	}
	out := ConfigSelection{
		SystemConfig: p.SystemConfig,
		LoadSystem:   true,
	}
	if p.ConfigAvailable && p.UserConfig != "" {
		out.UserConfig = p.UserConfig
		out.LoadUser = true
	}
	return out, nil
}

// --- Pure root, alternate-root, and offline path decisions ---

// RootKind identifies whether a plan targets the host root or an alternate
// read-only root.
type RootKind string

const (
	RootKindHost      RootKind = "host"
	RootKindAlternate RootKind = "alternate_root"
)

// RootDecision is the pure result of interpreting a --root override.
type RootDecision struct {
	Kind               RootKind
	Path               string
	OverrideSet        bool
	AllowsHostMutation bool
}

// ValidateRootPath purely validates an alternate --root operand: non-empty,
// absolute, bounded, free of NUL/control bytes, and not "-". Existence,
// directory type, and root ownership are filesystem checks owned by callers.
func ValidateRootPath(path string) error {
	if path == "" {
		return fmt.Errorf("%w: empty root path", ErrInvalidRoot)
	}
	if path == "-" {
		return fmt.Errorf("%w: %q is not a root directory", ErrInvalidRoot, "-")
	}
	if len(path) > MaxPathBytes {
		return fmt.Errorf("%w: root path exceeds %d bytes", ErrInvalidRoot, MaxPathBytes)
	}
	if hasControl(path) {
		return fmt.Errorf("%w: root path contains control characters", ErrInvalidRoot)
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%w: root path must be absolute", ErrInvalidRoot)
	}
	if filepath.Clean(path) == "" {
		return fmt.Errorf("%w: empty cleaned root path", ErrInvalidRoot)
	}
	return nil
}

// DecideRoot classifies a root override without filesystem access. An unset
// override selects the host root ("/"). Any non-empty override selects an
// alternate read-only root and never authorizes host mutation, even when the
// supplied path is "/", matching the contract rule that real mutations with
// --root fail closed.
func DecideRoot(rootOverride string) (RootDecision, error) {
	if rootOverride == "" {
		return RootDecision{
			Kind:               RootKindHost,
			Path:               string(filepath.Separator),
			OverrideSet:        false,
			AllowsHostMutation: true,
		}, nil
	}
	if err := ValidateRootPath(rootOverride); err != nil {
		return RootDecision{}, err
	}
	return RootDecision{
		Kind:               RootKindAlternate,
		Path:               filepath.Clean(rootOverride),
		OverrideSet:        true,
		AllowsHostMutation: false,
	}, nil
}

// ParseOfflineValue parses a PSCKU_OFFLINE environment value strictly. An
// unset variable yields false with no error; a present value must be exactly
// "true", "false", "1", or "0".
func ParseOfflineValue(raw string, present bool) (bool, error) {
	if !present {
		return false, nil
	}
	switch raw {
	case "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	default:
		return false, fmt.Errorf("%w: expected true, false, 1, or 0", ErrInvalidOffline)
	}
}

// PathPolicyInput describes the pure mode decision inputs for an invocation.
type PathPolicyInput struct {
	RootOverride string
	Offline      bool
	DryRun       bool
	Mutating     bool
}

// PathPolicy is a pure path/mutation disposition decision.
type PathPolicy struct {
	Root              RootDecision
	RefusalCode       string
	AllowHostMutation bool
	AllowCacheWrite   bool
	AllowStateWrite   bool
}

// DecidePathPolicy evaluates root/alternate-root/offline path decisions purely.
// Mutation refusal precedence follows the CLI contract: an alternate --root
// mutation fails with policy.root_override_denied before offline.refused.
// Dry-run and refused modes never authorize cache or state writes; a plan may
// authorize host mutation only for an online, non-dry-run mutation without
// --root.
func DecidePathPolicy(in PathPolicyInput) (PathPolicy, error) {
	root, err := DecideRoot(in.RootOverride)
	if err != nil {
		return PathPolicy{}, err
	}
	out := PathPolicy{Root: root}
	switch {
	case in.Mutating && root.OverrideSet:
		out.RefusalCode = "policy.root_override_denied"
	case in.Mutating && in.Offline:
		out.RefusalCode = "offline.refused"
	}
	if out.RefusalCode == "" {
		out.AllowCacheWrite = !in.DryRun
		out.AllowStateWrite = !in.DryRun
		out.AllowHostMutation = in.Mutating && !in.DryRun && !in.Offline && !root.OverrideSet
	}
	return out, nil
}

// --- Safe private directory and file helpers ---

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func cleanAbsPath(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%w: empty path", ErrPathInvalid)
	}
	if len(path) > MaxPathBytes {
		return "", fmt.Errorf("%w: path exceeds %d bytes", ErrPathInvalid, MaxPathBytes)
	}
	if hasControl(path) {
		return "", fmt.Errorf("%w: path contains control characters", ErrPathInvalid)
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%w: path is not absolute", ErrNotAbsolute)
	}
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return "", fmt.Errorf("%w: path is not absolute", ErrNotAbsolute)
	}
	return clean, nil
}

func splitAbsPath(clean string) []string {
	trimmed := strings.TrimPrefix(clean, string(filepath.Separator))
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, string(filepath.Separator))
}

func uidOf(info os.FileInfo) (int, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

func checkPrivateDirInfo(path string, info os.FileInfo, uid int) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %q", ErrSymlink, path)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %q", ErrNotDirectory, path)
	}
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fmt.Errorf("%w: %q has special mode bits", ErrNotPrivate, path)
	}
	if perm := info.Mode().Perm(); perm != PrivateDirMode {
		return fmt.Errorf("%w: directory %q has mode %04o, want %04o", ErrNotPrivate, path, perm, PrivateDirMode)
	}
	owner, ok := uidOf(info)
	if !ok {
		return fmt.Errorf("%w: cannot read owner of %q", ErrWrongOwner, path)
	}
	if owner != uid {
		return fmt.Errorf("%w: directory %q is owned by uid %d, want %d", ErrWrongOwner, path, owner, uid)
	}
	return nil
}

func checkDirComponent(path string, info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %q", ErrSymlink, path)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %q", ErrNotDirectory, path)
	}
	return nil
}

// checkDirComponents walks every component of clean, rejecting symlinks and
// non-directory components. It does not impose private mode/ownership checks on
// non-pscku ancestors such as /tmp or $HOME.
func checkDirComponents(clean string) error {
	cur := string(filepath.Separator)
	for _, part := range splitAbsPath(clean) {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return fmt.Errorf("paths: lstat %q: %w", cur, err)
		}
		if err := checkDirComponent(cur, info); err != nil {
			return err
		}
	}
	return nil
}

// CheckPrivateDir validates an existing pscku-owned directory for the current
// effective UID: no symlinked components, a directory, exact mode 0700, and
// owner equal to the effective UID.
func CheckPrivateDir(path string) error {
	return CheckPrivateDirForUID(path, os.Geteuid())
}

// CheckPrivateDirForUID is CheckPrivateDir with an explicit expected owner UID.
func CheckPrivateDirForUID(path string, uid int) error {
	clean, err := cleanAbsPath(path)
	if err != nil {
		return err
	}
	if err := checkDirComponents(clean); err != nil {
		return err
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return fmt.Errorf("paths: lstat %q: %w", clean, err)
	}
	return checkPrivateDirInfo(clean, info, uid)
}

// EnsurePrivateDir ensures path exists as a private directory. Missing
// components are created one at a time with explicit mode 0700 (chmodded to
// defeat umask) and verified. Existing components must not be symlinks or
// non-directories; the final directory must be owner-only mode 0700 and owned
// by the current effective UID. Existing unsafe directories are refused rather
// than repaired.
func EnsurePrivateDir(path string) error {
	return EnsurePrivateDirForUID(path, os.Geteuid())
}

// EnsurePrivateDirForUID is EnsurePrivateDir with an explicit expected owner
// UID for newly created and final directory checks.
func EnsurePrivateDirForUID(path string, uid int) error {
	clean, err := cleanAbsPath(path)
	if err != nil {
		return err
	}
	cur := string(filepath.Separator)
	for _, part := range splitAbsPath(clean) {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err == nil {
			if err := checkDirComponent(cur, info); err != nil {
				return err
			}
			if info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
				return fmt.Errorf("%w: existing directory %q has group/world write permissions", ErrNotPrivate, cur)
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("paths: lstat %q: %w", cur, err)
		}
		if mkErr := os.Mkdir(cur, PrivateDirMode); mkErr != nil {
			if errors.Is(mkErr, os.ErrExist) {
				info, lerr := os.Lstat(cur)
				if lerr != nil {
					return fmt.Errorf("paths: lstat %q: %w", cur, lerr)
				}
				if err := checkDirComponent(cur, info); err != nil {
					return err
				}
				continue
			}
			return fmt.Errorf("paths: create directory %q: %w", cur, mkErr)
		}
		if chErr := os.Chmod(cur, PrivateDirMode); chErr != nil {
			return fmt.Errorf("paths: chmod directory %q: %w", cur, chErr)
		}
		info, err = os.Lstat(cur)
		if err != nil {
			return fmt.Errorf("paths: lstat %q: %w", cur, err)
		}
		if err := checkPrivateDirInfo(cur, info, uid); err != nil {
			return err
		}
	}
	return CheckPrivateDirForUID(clean, uid)
}

// ValidatePrivateFileMode validates an explicit mode for a pscku-owned file.
// Only 0600 and the immutable-blob mode 0400 are accepted.
func ValidatePrivateFileMode(mode os.FileMode) error {
	if mode&(os.ModeType|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fmt.Errorf("%w: mode %04o has non-regular bits", ErrInvalidMode, mode)
	}
	switch mode.Perm() {
	case PrivateFileMode, ImmutableBlobMode:
		return nil
	default:
		return fmt.Errorf("%w: mode %04o, want %04o or %04o", ErrInvalidMode, mode.Perm(), PrivateFileMode, ImmutableBlobMode)
	}
}

func checkPrivateFileInfo(path string, info os.FileInfo, uid int) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %q", ErrSymlink, path)
	}
	if !info.Mode().IsRegular() || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fmt.Errorf("%w: %q", ErrNotRegular, path)
	}
	if err := ValidatePrivateFileMode(info.Mode().Perm()); err != nil {
		return fmt.Errorf("%w: file %q has mode %04o", ErrNotPrivate, path, info.Mode().Perm())
	}
	owner, ok := uidOf(info)
	if !ok {
		return fmt.Errorf("%w: cannot read owner of %q", ErrWrongOwner, path)
	}
	if owner != uid {
		return fmt.Errorf("%w: file %q is owned by uid %d, want %d", ErrWrongOwner, path, owner, uid)
	}
	return nil
}

// CheckPrivateFile validates an existing pscku-owned regular file: no
// symlinked parent components, non-symlink regular file, owner equal to the
// effective UID, and mode 0600 or 0400.
func CheckPrivateFile(path string) error {
	return CheckPrivateFileForUID(path, os.Geteuid())
}

// CheckPrivateFileForUID is CheckPrivateFile with an explicit expected UID.
func CheckPrivateFileForUID(path string, uid int) error {
	clean, err := cleanAbsPath(path)
	if err != nil {
		return err
	}
	if clean == string(filepath.Separator) {
		return fmt.Errorf("%w: %q", ErrNotRegular, clean)
	}
	if err := checkDirComponents(filepath.Dir(clean)); err != nil {
		return err
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return fmt.Errorf("paths: lstat %q: %w", clean, err)
	}
	return checkPrivateFileInfo(clean, info, uid)
}

// CreatePrivateFile exclusively creates a new pscku-owned file with an
// explicit mode inside an existing private parent directory. It uses
// O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC and enforces the exact requested mode
// independent of umask. An existing path (including a symlink) is an error.
func CreatePrivateFile(path string, mode os.FileMode) (*os.File, error) {
	clean, err := cleanAbsPath(path)
	if err != nil {
		return nil, err
	}
	if err := ValidatePrivateFileMode(mode); err != nil {
		return nil, err
	}
	parent := filepath.Dir(clean)
	if err := CheckPrivateDir(parent); err != nil {
		return nil, fmt.Errorf("paths: private parent for %q: %w", clean, err)
	}
	flags := os.O_RDWR | os.O_CREATE | os.O_EXCL | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	f, err := os.OpenFile(clean, flags, mode)
	if err != nil {
		return nil, fmt.Errorf("paths: create private file %q: %w", clean, err)
	}
	cleanup := func(cause error) (*os.File, error) {
		closeErr := f.Close()
		removeErr := os.Remove(clean)
		if closeErr != nil || removeErr != nil {
			return nil, errors.Join(cause, closeErr, removeErr)
		}
		return nil, cause
	}
	if err := f.Chmod(mode); err != nil {
		return cleanup(fmt.Errorf("paths: chmod private file %q: %w", clean, err))
	}
	info, err := f.Stat()
	if err != nil {
		return cleanup(fmt.Errorf("paths: stat private file %q: %w", clean, err))
	}
	if err := checkPrivateFileInfo(clean, info, os.Geteuid()); err != nil {
		return cleanup(err)
	}
	return f, nil
}

// WritePrivateFile exclusively creates a new private file and writes data to
// it. It does not overwrite an existing path.
func WritePrivateFile(path string, data []byte, mode os.FileMode) error {
	f, err := CreatePrivateFile(path, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("paths: write private file %q: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("paths: sync private file %q: %w", path, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("paths: close private file %q: %w", path, err)
	}
	return nil
}

// OpenPrivateFile opens or creates a private file without following symlinks.
// The parent directory must already be a valid private directory. If O_CREATE
// is set, a new file is created exclusively with mode (0600 or 0400); an
// existing path is validated before use, and O_TRUNC is applied only after
// that validation succeeds. Created files have their exact mode enforced
// independent of umask.
func OpenPrivateFile(path string, flag int, mode os.FileMode) (*os.File, error) {
	clean, err := cleanAbsPath(path)
	if err != nil {
		return nil, err
	}
	parent := filepath.Dir(clean)
	if err := CheckPrivateDir(parent); err != nil {
		return nil, fmt.Errorf("paths: private parent for %q: %w", clean, err)
	}
	if flag&os.O_CREATE != 0 {
		if err := ValidatePrivateFileMode(mode); err != nil {
			return nil, err
		}
		createFlags := flag | os.O_EXCL | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
		createFlags &^= os.O_TRUNC
		f, err := os.OpenFile(clean, createFlags, mode)
		if err == nil {
			if chErr := f.Chmod(mode); chErr != nil {
				_ = f.Close()
				_ = os.Remove(clean)
				return nil, fmt.Errorf("paths: chmod private file %q: %w", clean, chErr)
			}
			info, statErr := f.Stat()
			if statErr != nil {
				_ = f.Close()
				_ = os.Remove(clean)
				return nil, fmt.Errorf("paths: stat private file %q: %w", clean, statErr)
			}
			if valErr := checkPrivateFileInfo(clean, info, os.Geteuid()); valErr != nil {
				_ = f.Close()
				_ = os.Remove(clean)
				return nil, valErr
			}
			return f, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("paths: create private file %q: %w", clean, err)
		}
		// Fall through to validate and open the existing path.
	}
	openFlags := flag &^ (os.O_CREATE | os.O_EXCL | os.O_TRUNC)
	openFlags |= syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	f, err := os.OpenFile(clean, openFlags, 0)
	if err != nil {
		return nil, fmt.Errorf("paths: open private file %q: %w", clean, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("paths: stat private file %q: %w", clean, err)
	}
	if err := checkPrivateFileInfo(clean, info, os.Geteuid()); err != nil {
		_ = f.Close()
		return nil, err
	}
	if flag&os.O_TRUNC != 0 {
		if err := f.Truncate(0); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("paths: truncate private file %q: %w", clean, err)
		}
	}
	return f, nil
}

// --- Safe derived state paths ---

var (
	sourceIDPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	safeRefPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	approvalKeyPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

var reservedSourceIDs = map[string]struct{}{
	"official": {},
	"external": {},
	"aur":      {},
	"local":    {},
}

// ValidSourceID reports whether id is a documented safe non-reserved source
// identifier suitable for use as a state/keyring path component.
func ValidSourceID(id string) bool {
	if !sourceIDPattern.MatchString(id) {
		return false
	}
	_, reserved := reservedSourceIDs[id]
	return !reserved
}

func requireStatePath(root, name string, p Paths) (string, error) {
	if err := p.RequireState(); err != nil {
		return "", err
	}
	if root == "" {
		return "", fmt.Errorf("%w: %s directory unavailable", ErrStateUnavailable, name)
	}
	return root, nil
}

// SourceStatePath returns the durable state record path for a validated source
// id: <state>/pscku/v1/sources/<id>.json.
func (p Paths) SourceStatePath(id string) (string, error) {
	if !ValidSourceID(id) {
		return "", fmt.Errorf("%w: source id", ErrInvalidID)
	}
	dir, err := requireStatePath(p.StateSourcesDir, "state sources", p)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, id+".json"), nil
}

// SourceKeyringDir returns the managed per-source keyring directory path:
// <state>/pscku/v1/keyrings/<id>/.
func (p Paths) SourceKeyringDir(id string) (string, error) {
	if !ValidSourceID(id) {
		return "", fmt.Errorf("%w: source id", ErrInvalidID)
	}
	dir, err := requireStatePath(p.StateKeyringsDir, "state keyrings", p)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, id), nil
}

// ApprovalRecordPath returns the approval record path for a lowercase 64-hex
// approval key: <state>/pscku/v1/approvals/<key>.json.
func (p Paths) ApprovalRecordPath(key string) (string, error) {
	if !approvalKeyPattern.MatchString(key) {
		return "", fmt.Errorf("%w: approval key", ErrInvalidID)
	}
	dir, err := requireStatePath(p.StateApprovalsDir, "state approvals", p)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, key+".json"), nil
}

// ConsentRecordPath returns the consent record path for a safe opaque consent
// reference: <state>/pscku/v1/consents/<ref>.json.
func (p Paths) ConsentRecordPath(ref string) (string, error) {
	if !safeRefPattern.MatchString(ref) {
		return "", fmt.Errorf("%w: consent reference", ErrInvalidID)
	}
	dir, err := requireStatePath(p.StateConsentsDir, "state consents", p)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, ref+".json"), nil
}

// OperationDir returns the operation state directory for a safe opaque
// operation id: <state>/pscku/v1/ops/<operation-id>/.
func (p Paths) OperationDir(id string) (string, error) {
	if !safeRefPattern.MatchString(id) {
		return "", fmt.Errorf("%w: operation id", ErrInvalidID)
	}
	dir, err := requireStatePath(p.StateOpsDir, "state ops", p)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, id), nil
}
