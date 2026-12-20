// Package config implements strict loading and resolution of pscku v1
// configuration documents ("pscku.config.v1").
//
// Configuration is strict JSON only (RFC 8259 subset): the root is an object,
// UTF-8 is required, byte-order marks and invalid UTF-8 are rejected, duplicate
// member names are rejected at every object depth, null values are invalid, and
// unknown keys are errors. Strings are data only and are never expanded or
// evaluated. No current-working-directory config is ever auto-discovered.
//
// Loading is all-or-nothing. Every selected file, included file, and declared
// profile is validated before an immutable effective configuration is returned.
// The effective configuration is a frozen snapshot for one invocation; this
// package never creates, edits, or repairs configuration files.
//
// File admission checks regular-file type, ownership, and group/world-writable
// mode on the opened file descriptor (so a symlink is followed to its final
// target and the target is checked). System config files and files included
// from them must be owned by UID 0; user and explicit config files (and their
// includes) must be owned by the effective UID or UID 0. Configuration symlinks
// are allowed when their target satisfies the same checks.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// SchemaV1 is the only supported configuration schema identifier.
const SchemaV1 = "pscku.config.v1"

// DefaultProfile is the built-in profile name used when no profile is selected.
const DefaultProfile = "default"

// SystemConfigPath is the fixed administrator configuration path. It is not
// searched through XDG_CONFIG_DIRS.
const SystemConfigPath = "/etc/pscku/config.json"

// Resource limits from docs/research/config-format.md (section 10.3).
const (
	MaxFileBytes      = 256 * 1024
	MaxTotalBytes     = 1024 * 1024
	MaxLoadedFiles    = 16
	MaxIncludeDepth   = 8
	MaxJSONDepth      = 32
	MaxStringBytes    = 4096
	MaxArrayElements  = 1024
	MaxProfiles       = 32
	MaxIncludeEntries = 16
)

// Closed enum values.
const (
	ColorAuto   = "auto"
	ColorAlways = "always"
	ColorNever  = "never"

	VerbosityQuiet   = "quiet"
	VerbosityNormal  = "normal"
	VerbosityVerbose = "verbose"

	SourceOfficial = "official"
	SourceExternal = "external"
	SourceAUR      = "aur"

	BackendBwrap  = "bwrap"
	BackendNspawn = "nspawn"
	BackendPodman = "podman"
)

// Config source selection labels.
const (
	SelectionNone        = "none"
	SelectionExplicit    = "explicit"
	SelectionEnvironment = "environment"
	SelectionSystemUser  = "system+user"
)

// Canonical error codes used by this package.
const (
	CodeUnreadable          = "config.unreadable"
	CodePermission          = "config.permission"
	CodeSyntax              = "config.syntax"
	CodeDuplicateKey        = "config.duplicate_key"
	CodeLimit               = "config.limit"
	CodeSchemaMissing       = "config.schema_missing"
	CodeSchemaUnsupported   = "config.schema_unsupported"
	CodeUnknownKey          = "config.unknown_key"
	CodeType                = "config.type"
	CodeEnum                = "config.enum"
	CodeRange               = "config.range"
	CodeProfileUnknown      = "config.profile_unknown"
	CodeIncludeCycle        = "config.include_cycle"
	CodeIncludeForbiddenKey = "config.include_forbidden_key"
	CodeEnvValue            = "config.env_value"
	CodeUsageConflict       = "usage.conflict"
	CodeUsageInvalidArg     = "usage.invalid_argument"
	CodeSandboxUnavailable  = "sandbox.unavailable"
	CodePolicyRefused       = "policy.refused"
	CodePolicyInstallAfter  = "policy.install_after_build_unsupported"
)

// ErrTooLarge is returned by the default opener when a file exceeds the per-file
// byte limit. Injected openers may return it or simply return oversized data,
// which the loader also rejects with config.limit.
var ErrTooLarge = errors.New("config: file exceeds maximum size")

// Error is the typed configuration/policy error returned by this package. Code
// is a canonical pscku diagnostic code; Path is a JSON-Pointer-style key path
// when the failure is attributable to a field; Chain names the include chain
// when the failure came from an included file.
type Error struct {
	Code    string
	Message string
	File    string
	Path    string
	Line    int
	Column  int
	Hint    string
	Chain   []string
	Source  string
	Err     error
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	var b strings.Builder
	b.WriteString("config: ")
	b.WriteString(e.Message)
	b.WriteString(" [")
	b.WriteString(e.Code)
	b.WriteString("]")
	if e.File != "" {
		b.WriteString(" (")
		b.WriteString(e.File)
		if e.Line > 0 {
			fmt.Fprintf(&b, ":%d:%d", e.Line, e.Column)
		}
		b.WriteString(")")
	}
	if e.Path != "" && e.Path != "/" {
		b.WriteString(" at ")
		b.WriteString(e.Path)
	}
	if e.Source != "" {
		b.WriteString(" from ")
		b.WriteString(e.Source)
	}
	if len(e.Chain) > 1 {
		b.WriteString(" via ")
		b.WriteString(strings.Join(e.Chain, " -> "))
	}
	if e.Hint != "" {
		b.WriteString("; hint: ")
		b.WriteString(e.Hint)
	}
	return b.String()
}

// Unwrap exposes an underlying filesystem error, if any.
func (e *Error) Unwrap() error { return e.Err }

// CodeOf returns the typed canonical error code carried by err, or "" when err
// does not contain a *Error.
func CodeOf(err error) string {
	var ce *Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

// IsCode reports whether err contains a *Error with the given canonical code.
func IsCode(err error, code string) bool {
	return err != nil && CodeOf(err) == code
}

// UIConfig holds presentation settings. Color is the resolved effective color:
// an effective "auto" with non-empty NO_COLOR is resolved to "never" so callers
// cannot accidentally ignore NO_COLOR. Explicit "always" (config, profile, or
// CLI) is preserved.
type UIConfig struct {
	Color     string
	Verbosity string
}

// NetworkConfig holds network settings.
type NetworkConfig struct {
	Offline bool
}

// SourcesConfig holds read-only source ordering for search/info.
type SourcesConfig struct {
	Order []string
}

// AURConfig holds AUR settings.
type AURConfig struct {
	Build BuildConfig
}

// BuildConfig holds the closed-schema aur.build settings. Loading accepts all
// schema-valid values; callers must invoke Effective.ValidateAURBuild before a
// build so v1 policy refusals happen at the documented stage.
type BuildConfig struct {
	Backend           string
	Network           bool
	InstallAfterBuild bool
}

// Warning is a non-fatal configuration diagnostic.
type Warning struct {
	Code    string
	Path    string
	Message string
	File    string
}

// FileInfo describes one loaded configuration file (root or include).
type FileInfo struct {
	Path          string
	CanonicalPath string
	Role          string // "system", "user", "explicit", or "include"
	Depth         int
	Bytes         int
	Chain         []string
}

// Effective is the frozen resolved configuration for one invocation. Loading
// never re-reads files after this value is returned.
type Effective struct {
	Schema     string
	Profile    string
	UI         UIConfig
	Network    NetworkConfig
	Sources    SourcesConfig
	AUR        AURConfig
	Warnings   []Warning
	Files      []FileInfo
	Selection  string
	ConfigPath string
}

// Options carries CLI selections and explicit CLI value overrides. Empty string
// fields mean "not supplied".
type Options struct {
	NoConfig   bool
	ConfigPath string // --config PATH
	Profile    string // --profile NAME
	Offline    *bool  // explicit CLI --offline value
	Color      *string
	Verbosity  *string
}

// Deps injects environment, identity, and file-read seams for deterministic
// tests. Zero-valued fields select production defaults.
type Deps struct {
	LookupEnv        func(string) (string, bool)
	Euid             func() int
	Open             func(path string, maxBytes int) (OpenedFile, error)
	SystemConfigPath string
}

// OpenedFile is the raw result of opening and reading a config file once. The
// loader performs regular-file/ownership/mode admission checks on these
// metadata before parsing Data.
type OpenedFile struct {
	Path          string
	CanonicalPath string
	Data          []byte
	Mode          os.FileMode
	UID           uint32
	Regular       bool
}

func (d Deps) normalized() Deps {
	if d.LookupEnv == nil {
		d.LookupEnv = os.LookupEnv
	}
	if d.Euid == nil {
		d.Euid = os.Geteuid
	}
	if d.Open == nil {
		d.Open = OpenFile
	}
	if d.SystemConfigPath == "" {
		d.SystemConfigPath = SystemConfigPath
	}
	return d
}

// OpenFile is the production file opener. It opens each path once following
// symlinks to the final target, checks the opened file descriptor with fstat,
// rejects non-regular files without blocking (O_NONBLOCK), and reads at most
// maxBytes+1 bytes. Admission policy (owner/mode) is applied by the loader on
// the returned metadata.
func OpenFile(path string, maxBytes int) (OpenedFile, error) {
	if path == "" || strings.IndexByte(path, 0) >= 0 {
		return OpenedFile{}, fmt.Errorf("config: invalid path")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return OpenedFile{}, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return OpenedFile{}, err
	}
	var uid uint32
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		uid = st.Uid
	}
	opened := OpenedFile{
		Path:    path,
		Mode:    fi.Mode().Perm(),
		UID:     uid,
		Regular: fi.Mode().IsRegular(),
	}
	if !opened.Regular {
		return opened, nil
	}
	if maxBytes <= 0 {
		maxBytes = MaxFileBytes
	}
	if fi.Size() > int64(maxBytes) {
		return OpenedFile{}, ErrTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		return OpenedFile{}, err
	}
	if len(data) > maxBytes {
		return OpenedFile{}, ErrTooLarge
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	canon := filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		canon = resolved
	}
	opened.Data = data
	opened.CanonicalPath = canon
	return opened, nil
}

var (
	profileNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	uriSchemeRE   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
)

func validProfileName(s string) bool {
	return profileNameRE.MatchString(s)
}

func validIncludePath(s string) *string {
	if s == "" {
		m := "include path must not be empty"
		return &m
	}
	for _, r := range s {
		if r == 0 || r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			m := "include path must not contain NUL or control characters"
			return &m
		}
	}
	if strings.Contains(s, "://") || uriSchemeRE.MatchString(s) {
		m := "include path must be a literal filesystem path, not a URI"
		return &m
	}
	return nil
}

// --- partial parsed settings and merge helpers -----------------------------

type partialUI struct {
	color     *string
	verbosity *string
}

type partialNetwork struct {
	offline *bool
}

type partialSources struct {
	order *[]string
}

type partialBuild struct {
	backend           *string
	network           *bool
	installAfterBuild *bool
}

type partialAUR struct {
	build *partialBuild
}

type partialSettings struct {
	ui      *partialUI
	network *partialNetwork
	sources *partialSources
	aur     *partialAUR
}

func (dst *partialSettings) merge(src partialSettings) {
	if src.ui != nil {
		if dst.ui == nil {
			dst.ui = &partialUI{}
		}
		if src.ui.color != nil {
			v := *src.ui.color
			dst.ui.color = &v
		}
		if src.ui.verbosity != nil {
			v := *src.ui.verbosity
			dst.ui.verbosity = &v
		}
	}
	if src.network != nil {
		if dst.network == nil {
			dst.network = &partialNetwork{}
		}
		if src.network.offline != nil {
			v := *src.network.offline
			dst.network.offline = &v
		}
	}
	if src.sources != nil {
		if dst.sources == nil {
			dst.sources = &partialSources{}
		}
		if src.sources.order != nil {
			v := append([]string(nil), (*src.sources.order)...)
			dst.sources.order = &v
		}
	}
	if src.aur != nil {
		if dst.aur == nil {
			dst.aur = &partialAUR{}
		}
		if src.aur.build != nil {
			if dst.aur.build == nil {
				dst.aur.build = &partialBuild{}
			}
			if src.aur.build.backend != nil {
				v := *src.aur.build.backend
				dst.aur.build.backend = &v
			}
			if src.aur.build.network != nil {
				v := *src.aur.build.network
				dst.aur.build.network = &v
			}
			if src.aur.build.installAfterBuild != nil {
				v := *src.aur.build.installAfterBuild
				dst.aur.build.installAfterBuild = &v
			}
		}
	}
}

func (p partialSettings) clone() partialSettings {
	var out partialSettings
	out.merge(p)
	return out
}

func sortedNames(m map[string]partialSettings) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// --- loaded snapshot --------------------------------------------------------

// Loaded is the merged, validated result of loading config files but before
// profile/environment/CLI/default resolution. Fields are intentionally opaque
// to callers outside the package; use Load or LoadFiles followed by Resolve.
type Loaded struct {
	base        partialSettings
	profiles    map[string]partialSettings
	rootProfile *string
	noConfig    bool
	files       []FileInfo
	warnings    []Warning
	selection   string
	configPath  string
}

// Load is the full pure entry point: it selects sources, strictly loads and
// merges config files, selects the profile, applies environment and CLI
// overrides, and returns the frozen effective configuration. All environment
// and file reads go through deps.
func Load(opts Options, deps Deps) (*Effective, error) {
	loaded, err := LoadFiles(opts, deps)
	if err != nil {
		return nil, err
	}
	return Resolve(loaded, opts, deps)
}

type rootDesc struct {
	path        string
	requireRoot bool
	role        string
	missingOK   bool
}

// LoadFiles performs source selection and strict file loading/merging only. It
// does not resolve the active profile, environment overrides, or defaults.
func LoadFiles(opts Options, deps Deps) (*Loaded, error) {
	d := deps.normalized()
	if err := validateOptionConflicts(opts); err != nil {
		return nil, err
	}

	st := &loadState{
		deps:    d,
		visited: make(map[string]string),
	}
	loaded := &Loaded{
		profiles: make(map[string]partialSettings),
	}

	if opts.NoConfig {
		loaded.noConfig = true
		loaded.selection = SelectionNone
		return loaded, nil
	}

	var roots []rootDesc
	switch {
	case opts.ConfigPath != "":
		if !validExplicitConfigPath(opts.ConfigPath) {
			return nil, &Error{
				Code:    CodeUnreadable,
				Message: "configuration path is not a usable non-URI path within 4096 bytes",
				Path:    "/",
			}
		}
		roots = append(roots, rootDesc{path: opts.ConfigPath, role: "explicit"})
		loaded.selection = SelectionExplicit
		loaded.configPath = opts.ConfigPath
	default:
		if v, ok := d.LookupEnv("PSCKU_CONFIG"); ok && v != "" {
			if !validExplicitConfigPath(v) {
				return nil, &Error{
					Code:    CodeUnreadable,
					Message: "PSCKU_CONFIG is not a usable non-URI path within 4096 bytes",
					Path:    "/",
					Source:  "environment PSCKU_CONFIG",
				}
			}
			roots = append(roots, rootDesc{path: v, role: "explicit"})
			loaded.selection = SelectionEnvironment
			loaded.configPath = v
		} else {
			loaded.selection = SelectionSystemUser
			sysPath := d.SystemConfigPath
			roots = append(roots, rootDesc{
				path:        sysPath,
				requireRoot: true,
				role:        "system",
				missingOK:   true,
			})
			if userPath, ok := userConfigPath(d.LookupEnv); ok {
				roots = append(roots, rootDesc{
					path: userPath,
					role: "user",
					// requireRoot false: owned by euid or root.
					missingOK: true,
				})
			} else {
				loaded.warnings = append(loaded.warnings, Warning{
					Code:    "config.user_layer_skipped",
					Path:    "/",
					Message: "user configuration layer skipped: neither XDG_CONFIG_HOME nor HOME provides a usable absolute base directory",
				})
			}
		}
	}

	for _, r := range roots {
		layer, err := st.loadFile(r.path, r.requireRoot, true, 0, []string{r.path}, r.missingOK, r.role)
		if err != nil {
			return nil, err
		}
		if layer == nil {
			continue
		}
		mergeLayer(loaded, layer)
	}

	if len(loaded.profiles) > MaxProfiles {
		return nil, &Error{
			Code:    CodeLimit,
			Path:    "/profiles",
			Message: fmt.Sprintf("merged configuration defines more than %d profiles", MaxProfiles),
		}
	}
	loaded.files = append([]FileInfo(nil), st.files...)
	return loaded, nil
}

func userConfigPath(lookup func(string) (string, bool)) (string, bool) {
	if v, ok := lookup("XDG_CONFIG_HOME"); ok && usableAbsolutePath(v) {
		return filepath.Join(v, "pscku", "config.json"), true
	}
	if v, ok := lookup("HOME"); ok && usableAbsolutePath(v) {
		return filepath.Join(v, ".config", "pscku", "config.json"), true
	}
	return "", false
}

const maxConfigPathBytes = 4096

func usableAbsolutePath(v string) bool {
	if v == "" || len(v) > maxConfigPathBytes || !filepath.IsAbs(v) {
		return false
	}
	for _, r := range v {
		if r == 0 || r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validExplicitConfigPath(v string) bool {
	if v == "-" {
		return false
	}
	if usableAbsolutePath(v) {
		return !uriLikeConfigPath(v)
	}
	if v == "" || len(v) > maxConfigPathBytes || filepath.IsAbs(v) || containsControlRune(v) {
		return false
	}
	return !uriLikeConfigPath(v)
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

func containsControlRune(v string) bool {
	for _, r := range v {
		if r == 0 || r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func mergeLayer(dst, src *Loaded) {
	dst.base.merge(src.base)
	for _, name := range sortedNames(src.profiles) {
		p := dst.profiles[name]
		p.merge(src.profiles[name])
		dst.profiles[name] = p
	}
	if src.rootProfile != nil {
		v := *src.rootProfile
		dst.rootProfile = &v
	}
}

func validateOptionConflicts(opts Options) *Error {
	if opts.NoConfig && opts.ConfigPath != "" {
		return &Error{
			Code:    CodeUsageConflict,
			Message: "--no-config cannot be combined with --config",
		}
	}
	if opts.NoConfig && opts.Profile != "" {
		return &Error{
			Code:    CodeUsageConflict,
			Message: "--no-config cannot be combined with --profile",
		}
	}
	return nil
}

type loadState struct {
	deps       Deps
	count      int
	totalBytes int64
	visited    map[string]string
	files      []FileInfo
}

func mapOpenError(path string, err error, chain []string, source string) *Error {
	code := CodeUnreadable
	msg := fmt.Sprintf("cannot read configuration file %q", path)
	if errors.Is(err, os.ErrPermission) {
		code = CodePermission
		msg = fmt.Sprintf("cannot read configuration file %q: permission denied", path)
	} else if errors.Is(err, ErrTooLarge) {
		code = CodeLimit
		msg = fmt.Sprintf("configuration file %q exceeds %d bytes", path, MaxFileBytes)
	}
	return &Error{
		Code:    code,
		Message: msg,
		File:    path,
		Path:    "/",
		Chain:   append([]string(nil), chain...),
		Source:  source,
		Err:     err,
	}
}

func (st *loadState) loadFile(path string, requireRoot, isRoot bool, depth int, chain []string, missingOK bool, role string) (*Loaded, error) {
	if path == "" || path == "-" || strings.IndexByte(path, 0) >= 0 {
		return nil, &Error{
			Code:    CodeUnreadable,
			Message: "invalid configuration path",
			File:    path,
			Path:    "/",
			Chain:   append([]string(nil), chain...),
		}
	}
	f, err := st.deps.Open(path, MaxFileBytes)
	if err != nil {
		if missingOK && errors.Is(err, os.ErrNotExist) {
			if info, lerr := os.Lstat(path); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
				return nil, mapOpenError(path, err, chain, "")
			}
			return nil, nil
		}
		return nil, mapOpenError(path, err, chain, "")
	}

	// Acquisition admission checks run before parsing any bytes.
	if !f.Regular {
		return nil, &Error{
			Code:    CodeUnreadable,
			Message: fmt.Sprintf("configuration path %q is not a regular file", path),
			File:    path,
			Path:    "/",
			Chain:   append([]string(nil), chain...),
		}
	}
	if f.Mode.Perm()&0o022 != 0 {
		return nil, &Error{
			Code:    CodePermission,
			Message: fmt.Sprintf("configuration file %q must not be group- or world-writable (mode %04o)", path, f.Mode.Perm()),
			File:    path,
			Path:    "/",
			Chain:   append([]string(nil), chain...),
		}
	}
	euid := uint32(st.deps.Euid())
	if requireRoot {
		if f.UID != 0 {
			return nil, &Error{
				Code:    CodePermission,
				Message: fmt.Sprintf("system configuration file %q must be owned by root (UID 0), got UID %d", path, f.UID),
				File:    path,
				Path:    "/",
				Chain:   append([]string(nil), chain...),
			}
		}
	} else if f.UID != 0 && f.UID != euid {
		return nil, &Error{
			Code:    CodePermission,
			Message: fmt.Sprintf("configuration file %q must be owned by the effective UID (%d) or root, got UID %d", path, euid, f.UID),
			File:    path,
			Path:    "/",
			Chain:   append([]string(nil), chain...),
		}
	}

	canon := f.CanonicalPath
	if canon == "" {
		if abs, err := filepath.Abs(path); err == nil {
			canon = filepath.Clean(abs)
		} else {
			canon = filepath.Clean(path)
		}
	} else {
		canon = filepath.Clean(canon)
	}
	if prev, seen := st.visited[canon]; seen {
		return nil, &Error{
			Code:    CodeIncludeCycle,
			Message: fmt.Sprintf("configuration file %q is included more than once or cyclically (first loaded via %s)", path, prev),
			File:    path,
			Path:    "/",
			Chain:   append([]string(nil), chain...),
			Hint:    "remove the duplicate or cyclic include",
		}
	}
	if st.count+1 > MaxLoadedFiles {
		return nil, &Error{
			Code:    CodeLimit,
			Message: fmt.Sprintf("configuration loads more than %d files (including includes)", MaxLoadedFiles),
			File:    path,
			Path:    "/",
			Chain:   append([]string(nil), chain...),
		}
	}
	if len(f.Data) > MaxFileBytes {
		return nil, &Error{
			Code:    CodeLimit,
			Message: fmt.Sprintf("configuration file %q exceeds %d bytes", path, MaxFileBytes),
			File:    path,
			Path:    "/",
			Chain:   append([]string(nil), chain...),
		}
	}
	if st.totalBytes+int64(len(f.Data)) > MaxTotalBytes {
		return nil, &Error{
			Code:    CodeLimit,
			Message: fmt.Sprintf("total configuration bytes exceed %d", MaxTotalBytes),
			File:    path,
			Path:    "/",
			Chain:   append([]string(nil), chain...),
		}
	}
	st.count++
	st.totalBytes += int64(len(f.Data))
	st.visited[canon] = strings.Join(chain, " -> ")

	doc, perr := parseDocument(f.Data, path, chain, isRoot)
	if perr != nil {
		return nil, perr
	}
	st.files = append(st.files, FileInfo{
		Path:          path,
		CanonicalPath: canon,
		Role:          role,
		Depth:         depth,
		Bytes:         len(f.Data),
		Chain:         append([]string(nil), chain...),
	})

	layer := &Loaded{profiles: make(map[string]partialSettings)}
	for i, entry := range doc.Include {
		if depth >= MaxIncludeDepth {
			return nil, &Error{
				Code:    CodeLimit,
				Message: fmt.Sprintf("maximum include depth %d exceeded", MaxIncludeDepth),
				File:    path,
				Path:    jsonPtr("/include", strconv.Itoa(i)),
				Chain:   append([]string(nil), chain...),
				Hint:    "reduce include nesting",
			}
		}
		childPath := resolveIncludePath(path, entry)
		childChain := append(append([]string(nil), chain...), childPath)
		child, err := st.loadFile(childPath, requireRoot, false, depth+1, childChain, false, "include")
		if err != nil {
			return nil, err
		}
		if child != nil {
			mergeLayer(layer, child)
		}
	}

	layer.base.merge(doc.Settings)
	for _, name := range sortedDocProfileNames(doc.Profiles) {
		p := layer.profiles[name]
		p.merge(doc.Profiles[name])
		layer.profiles[name] = p
	}
	if isRoot && doc.Profile != nil {
		v := *doc.Profile
		layer.rootProfile = &v
	}
	return layer, nil
}

func sortedDocProfileNames(m map[string]partialSettings) []string {
	return sortedNames(m)
}

func resolveIncludePath(includingPath, entry string) string {
	if filepath.IsAbs(entry) {
		return entry
	}
	abs, err := filepath.Abs(includingPath)
	if err != nil {
		abs = includingPath
	}
	return filepath.Join(filepath.Dir(abs), entry)
}

// --- resolution -------------------------------------------------------------

func defaultEffective() *Effective {
	return &Effective{
		Schema:  SchemaV1,
		Profile: DefaultProfile,
		UI: UIConfig{
			Color:     ColorAuto,
			Verbosity: VerbosityNormal,
		},
		Network: NetworkConfig{Offline: false},
		Sources: SourcesConfig{Order: []string{SourceOfficial, SourceExternal, SourceAUR}},
		AUR: AURConfig{Build: BuildConfig{
			Backend:           BackendBwrap,
			Network:           false,
			InstallAfterBuild: false,
		}},
	}
}

func applyPartial(e *Effective, p partialSettings) {
	if p.ui != nil {
		if p.ui.color != nil {
			e.UI.Color = *p.ui.color
		}
		if p.ui.verbosity != nil {
			e.UI.Verbosity = *p.ui.verbosity
		}
	}
	if p.network != nil && p.network.offline != nil {
		e.Network.Offline = *p.network.offline
	}
	if p.sources != nil && p.sources.order != nil {
		e.Sources.Order = append([]string(nil), (*p.sources.order)...)
	}
	if p.aur != nil && p.aur.build != nil {
		if p.aur.build.backend != nil {
			e.AUR.Build.Backend = *p.aur.build.backend
		}
		if p.aur.build.network != nil {
			e.AUR.Build.Network = *p.aur.build.network
		}
		if p.aur.build.installAfterBuild != nil {
			e.AUR.Build.InstallAfterBuild = *p.aur.build.installAfterBuild
		}
	}
}

// Resolve applies profile selection, allowlisted environment overrides, CLI
// value overrides, built-in defaults, and final config-level checks to a loaded
// snapshot. It performs no file reads.
func Resolve(loaded *Loaded, opts Options, deps Deps) (*Effective, error) {
	d := deps.normalized()
	if err := validateOptionConflicts(opts); err != nil {
		return nil, err
	}
	if loaded == nil {
		loaded = &Loaded{profiles: make(map[string]partialSettings)}
	}

	noConfig := opts.NoConfig || loaded.noConfig
	effPartial := loaded.base.clone()

	profileName, err := selectProfile(loaded, opts, d, noConfig)
	if err != nil {
		return nil, err
	}
	if p, ok := loaded.profiles[profileName]; ok {
		effPartial.merge(p)
	}

	e := defaultEffective()
	e.Profile = profileName
	e.Selection = loaded.selection
	if e.Selection == "" {
		e.Selection = SelectionNone
	}
	e.ConfigPath = loaded.configPath
	applyPartial(e, effPartial)

	// Allowlisted environment overrides (PSCKU_OFFLINE still applies with
	// --no-config, as documented).
	if v, ok := d.LookupEnv("PSCKU_OFFLINE"); ok {
		b, perr := parseOfflineEnv(v)
		if perr != nil {
			return nil, perr
		}
		e.Network.Offline = b
	}
	if opts.Offline != nil {
		e.Network.Offline = *opts.Offline
	}

	// CLI presentation overrides.
	if opts.Color != nil {
		if !validColor(*opts.Color) {
			return nil, &Error{
				Code:    CodeUsageInvalidArg,
				Path:    "/ui/color",
				Source:  "command line",
				Message: "invalid --color value",
				Hint:    `expected "auto", "always", or "never"`,
			}
		}
		e.UI.Color = *opts.Color
	}
	if opts.Verbosity != nil {
		if !validVerbosity(*opts.Verbosity) {
			return nil, &Error{
				Code:    CodeUsageInvalidArg,
				Path:    "/ui/verbosity",
				Source:  "command line",
				Message: "invalid --verbosity value",
				Hint:    `expected "quiet", "normal", or "verbose"`,
			}
		}
		e.UI.Verbosity = *opts.Verbosity
	}
	if v, ok := d.LookupEnv("NO_COLOR"); ok && v != "" {
		if e.UI.Color == ColorAuto {
			e.UI.Color = ColorNever
		}
	}

	e.Sources.Order = append([]string(nil), e.Sources.Order...)
	e.Warnings = append([]Warning(nil), loaded.warnings...)
	if hasSourceShadowing(e.Sources.Order) {
		e.Warnings = append(e.Warnings, Warning{
			Code:    "config.shadowing",
			Path:    "/sources/order",
			Message: `"external" sources are ordered before "official" repositories; official packages may be shadowed`,
		})
	}
	e.Files = make([]FileInfo, 0, len(loaded.files))
	for _, fi := range loaded.files {
		fi.Chain = append([]string(nil), fi.Chain...)
		e.Files = append(e.Files, fi)
	}
	return e, nil
}

func selectProfile(loaded *Loaded, opts Options, d Deps, noConfig bool) (string, *Error) {
	if noConfig {
		// --no-config forces built-in "default" and ignores PSCKU_PROFILE and
		// any file profile.
		return DefaultProfile, nil
	}
	if opts.Profile != "" {
		if !validProfileName(opts.Profile) {
			return "", &Error{
				Code:    CodeProfileUnknown,
				Path:    "/profile",
				Source:  "command line",
				Message: "invalid profile name on command line",
				Hint:    "profile names must match ^[a-z0-9][a-z0-9_-]{0,31}$",
			}
		}
		return checkProfileExists(loaded, opts.Profile, "command line")
	}
	if v, ok := d.LookupEnv("PSCKU_PROFILE"); ok && v != "" {
		if !validProfileName(v) {
			return "", &Error{
				Code:    CodeEnvValue,
				Path:    "/profile",
				Source:  "environment PSCKU_PROFILE",
				Message: "invalid profile name in PSCKU_PROFILE",
				Hint:    "profile names must match ^[a-z0-9][a-z0-9_-]{0,31}$",
			}
		}
		return checkProfileExists(loaded, v, "environment PSCKU_PROFILE")
	}
	if loaded.rootProfile != nil {
		return checkProfileExists(loaded, *loaded.rootProfile, "configuration file")
	}
	return DefaultProfile, nil
}

func checkProfileExists(loaded *Loaded, name, source string) (string, *Error) {
	if name == DefaultProfile {
		return name, nil
	}
	if _, ok := loaded.profiles[name]; !ok {
		available := []string{DefaultProfile}
		for _, n := range sortedNames(loaded.profiles) {
			if n != DefaultProfile {
				available = append(available, n)
			}
		}
		sort.Strings(available)
		return "", &Error{
			Code:    CodeProfileUnknown,
			Path:    "/profile",
			Source:  source,
			Message: fmt.Sprintf("profile %q selected from %s is not defined", clip(name, 64), source),
			Hint:    "available profiles: " + strings.Join(available, ", "),
		}
	}
	return name, nil
}

func parseOfflineEnv(v string) (bool, *Error) {
	switch v {
	case "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	default:
		return false, &Error{
			Code:    CodeEnvValue,
			Path:    "/network/offline",
			Source:  "environment PSCKU_OFFLINE",
			Message: "invalid PSCKU_OFFLINE value",
			Hint:    `expected "true", "false", "1", or "0"`,
		}
	}
}

func validColor(v string) bool {
	return v == ColorAuto || v == ColorAlways || v == ColorNever
}

func validVerbosity(v string) bool {
	return v == VerbosityQuiet || v == VerbosityNormal || v == VerbosityVerbose
}

func hasSourceShadowing(order []string) bool {
	if len(order) != 3 {
		return false
	}
	official, external := -1, -1
	for i, s := range order {
		switch s {
		case SourceOfficial:
			official = i
		case SourceExternal:
			external = i
		}
	}
	return official >= 0 && external >= 0 && external < official
}

// ValidateAURBuild checks the effective AUR build settings at the documented
// pre-build stage. Schema-valid non-bwrap backends fail sandbox.unavailable;
// effective network=true fails policy.refused; effective
// install_after_build=true fails policy.install_after_build_unsupported.
// Non-build commands may load those values without failing Config resolution.
func (e *Effective) ValidateAURBuild() error {
	if e == nil {
		return &Error{Code: CodePolicyRefused, Message: "nil effective configuration"}
	}
	b := e.AUR.Build
	if b.Backend != BackendBwrap {
		return &Error{
			Code:    CodeSandboxUnavailable,
			Path:    "/aur/build/backend",
			Message: fmt.Sprintf("AUR build backend %q is recognized but unsupported in v1; only %q is available", clip(b.Backend, 64), BackendBwrap),
			Hint:    `set aur.build.backend to "bwrap"`,
		}
	}
	if b.Network {
		return &Error{
			Code:    CodePolicyRefused,
			Path:    "/aur/build/network",
			Message: "configuration cannot enable AUR build network in v1",
			Hint:    "builds are network-disabled; use --allow-network with interactive TTY confirmation per invocation",
		}
	}
	if b.InstallAfterBuild {
		return &Error{
			Code:    CodePolicyInstallAfter,
			Path:    "/aur/build/install_after_build",
			Message: "aur.build.install_after_build=true is unsupported in v1",
			Hint:    "installation is a separate explicit step",
		}
	}
	return nil
}

// --- strict JSON parser -----------------------------------------------------

type valueKind uint8

const (
	kindNull valueKind = iota
	kindBool
	kindString
	kindNumber
	kindArray
	kindObject
)

func (k valueKind) String() string {
	switch k {
	case kindNull:
		return "null"
	case kindBool:
		return "boolean"
	case kindString:
		return "string"
	case kindNumber:
		return "number"
	case kindArray:
		return "array"
	case kindObject:
		return "object"
	default:
		return "unknown"
	}
}

type jsonValue struct {
	kind    valueKind
	boolVal bool
	strVal  string
	numRaw  string
	array   []jsonValue
	object  []objectMember
	line    int
	col     int
}

type objectMember struct {
	key     string
	keyLine int
	keyCol  int
	val     jsonValue
}

type parser struct {
	data  []byte
	pos   int
	line  int
	col   int
	depth int
	stack []string
}

func newParser(data []byte) *parser {
	return &parser{data: data, line: 1, col: 1}
}

func (p *parser) curPath() string {
	if len(p.stack) == 0 {
		return "/"
	}
	var b strings.Builder
	for _, tok := range p.stack {
		b.WriteByte('/')
		b.WriteString(escapePointerToken(tok))
	}
	return b.String()
}

func (p *parser) errPath(code, path, msg string, line, col int) *Error {
	return &Error{Code: code, Message: msg, Path: path, Line: line, Column: col}
}

func (p *parser) errAt(code, msg string, line, col int) *Error {
	return p.errPath(code, p.curPath(), msg, line, col)
}

func (p *parser) advance() byte {
	c := p.data[p.pos]
	p.pos++
	if c == '\n' {
		p.line++
		p.col = 1
	} else {
		p.col++
	}
	return c
}

func (p *parser) skipWS() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.advance()
		default:
			return
		}
	}
}

// parseStrictJSON parses one RFC 8259 JSON value with pscku's strict subset:
// no duplicate object keys, no trailing data, bounded depth/strings/arrays.
func parseStrictJSON(data []byte) (*jsonValue, *Error) {
	p := newParser(data)
	p.skipWS()
	if p.pos >= len(p.data) {
		return nil, p.errAt(CodeSyntax, "empty JSON document", 1, 1)
	}
	v, err := p.parseValue()
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return nil, p.errAt(CodeSyntax, "trailing data after root JSON value", p.line, p.col)
	}
	return &v, nil
}

func (p *parser) parseValue() (jsonValue, *Error) {
	p.skipWS()
	if p.pos >= len(p.data) {
		return jsonValue{}, p.errAt(CodeSyntax, "unexpected end of input", p.line, p.col)
	}
	switch c := p.data[p.pos]; {
	case c == '{':
		return p.parseObject()
	case c == '[':
		return p.parseArray()
	case c == '"':
		s, line, col, err := p.parseString()
		if err != nil {
			return jsonValue{}, err
		}
		return jsonValue{kind: kindString, strVal: s, line: line, col: col}, nil
	case c == 't':
		return p.parseLiteral("true", kindBool, true)
	case c == 'f':
		return p.parseLiteral("false", kindBool, false)
	case c == 'n':
		return p.parseLiteral("null", kindNull, false)
	case c == '-' || (c >= '0' && c <= '9'):
		return p.parseNumber()
	default:
		return jsonValue{}, p.errAt(CodeSyntax, fmt.Sprintf("unexpected character %q", c), p.line, p.col)
	}
}

func (p *parser) parseLiteral(lit string, kind valueKind, boolVal bool) (jsonValue, *Error) {
	line, col := p.line, p.col
	if !bytes.HasPrefix(p.data[p.pos:], []byte(lit)) {
		return jsonValue{}, p.errAt(CodeSyntax, fmt.Sprintf("invalid JSON literal (expected %q)", lit), line, col)
	}
	for i := 0; i < len(lit); i++ {
		p.advance()
	}
	return jsonValue{kind: kind, boolVal: boolVal, line: line, col: col}, nil
}

func (p *parser) parseNumber() (jsonValue, *Error) {
	line, col := p.line, p.col
	start := p.pos
	if p.data[p.pos] == '-' {
		p.advance()
		if p.pos >= len(p.data) {
			return jsonValue{}, p.errAt(CodeSyntax, "invalid JSON number", line, col)
		}
	}
	switch c := p.data[p.pos]; {
	case c == '0':
		p.advance()
	case c >= '1' && c <= '9':
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.advance()
		}
	default:
		return jsonValue{}, p.errAt(CodeSyntax, "invalid JSON number", line, col)
	}
	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		p.advance()
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return jsonValue{}, p.errAt(CodeSyntax, "invalid JSON number fraction", line, col)
		}
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.advance()
		}
	}
	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		p.advance()
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.advance()
		}
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return jsonValue{}, p.errAt(CodeSyntax, "invalid JSON number exponent", line, col)
		}
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.advance()
		}
	}
	return jsonValue{kind: kindNumber, numRaw: string(p.data[start:p.pos]), line: line, col: col}, nil
}

func (p *parser) parseString() (string, int, int, *Error) {
	startLine, startCol := p.line, p.col
	if p.pos >= len(p.data) || p.data[p.pos] != '"' {
		return "", startLine, startCol, p.errAt(CodeSyntax, "expected string", startLine, startCol)
	}
	p.advance() // opening quote
	var b strings.Builder
	for {
		if p.pos >= len(p.data) {
			return "", startLine, startCol, p.errAt(CodeSyntax, "unterminated string", startLine, startCol)
		}
		c := p.data[p.pos]
		if c == '"' {
			p.advance()
			break
		}
		if c < 0x20 {
			return "", startLine, startCol, p.errAt(CodeSyntax, "unescaped control character in string", p.line, p.col)
		}
		if c == '\\' {
			p.advance()
			if p.pos >= len(p.data) {
				return "", startLine, startCol, p.errAt(CodeSyntax, "unterminated escape sequence", p.line, p.col)
			}
			esc := p.data[p.pos]
			switch esc {
			case '"', '\\', '/':
				p.advance()
				b.WriteByte(esc)
			case 'b':
				p.advance()
				b.WriteByte('\b')
			case 'f':
				p.advance()
				b.WriteByte('\f')
			case 'n':
				p.advance()
				b.WriteByte('\n')
			case 'r':
				p.advance()
				b.WriteByte('\r')
			case 't':
				p.advance()
				b.WriteByte('\t')
			case 'u':
				p.advance()
				r1, err := p.parseHex4()
				if err != nil {
					return "", startLine, startCol, err
				}
				var r rune
				if utf16.IsSurrogate(r1) {
					if r1 >= 0xDC00 && r1 <= 0xDFFF {
						return "", startLine, startCol, p.errAt(CodeSyntax, "unpaired low surrogate in string escape", p.line, p.col)
					}
					if p.pos+2 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
						return "", startLine, startCol, p.errAt(CodeSyntax, "unpaired high surrogate in string escape", p.line, p.col)
					}
					p.advance()
					p.advance()
					r2, err := p.parseHex4()
					if err != nil {
						return "", startLine, startCol, err
					}
					if r2 < 0xDC00 || r2 > 0xDFFF {
						return "", startLine, startCol, p.errAt(CodeSyntax, "invalid surrogate pair in string escape", p.line, p.col)
					}
					r = utf16.DecodeRune(r1, r2)
				} else {
					r = r1
				}
				b.WriteRune(r)
			default:
				return "", startLine, startCol, p.errAt(CodeSyntax, fmt.Sprintf("invalid escape sequence \\%c", esc), p.line, p.col)
			}
		} else {
			// Global UTF-8 validation already passed; copy the byte.
			b.WriteByte(c)
			p.advance()
		}
		if b.Len() > MaxStringBytes {
			return "", startLine, startCol, p.errAt(CodeLimit, fmt.Sprintf("string exceeds %d bytes", MaxStringBytes), startLine, startCol)
		}
	}
	return b.String(), startLine, startCol, nil
}

func (p *parser) parseHex4() (rune, *Error) {
	if p.pos+4 > len(p.data) {
		return 0, p.errAt(CodeSyntax, "truncated \\u escape", p.line, p.col)
	}
	var r rune
	for i := 0; i < 4; i++ {
		c := p.data[p.pos]
		var d rune
		switch {
		case c >= '0' && c <= '9':
			d = rune(c - '0')
		case c >= 'a' && c <= 'f':
			d = rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = rune(c-'A') + 10
		default:
			return 0, p.errAt(CodeSyntax, "invalid hex digit in \\u escape", p.line, p.col)
		}
		r = r*16 + d
		p.advance()
	}
	return r, nil
}

func (p *parser) parseObject() (jsonValue, *Error) {
	startLine, startCol := p.line, p.col
	p.advance() // {
	p.depth++
	if p.depth > MaxJSONDepth {
		p.depth--
		return jsonValue{}, p.errAt(CodeLimit, fmt.Sprintf("JSON nesting depth exceeds %d", MaxJSONDepth), startLine, startCol)
	}
	defer func() { p.depth-- }()

	v := jsonValue{kind: kindObject, line: startLine, col: startCol}
	p.skipWS()
	if p.pos >= len(p.data) {
		return jsonValue{}, p.errAt(CodeSyntax, "unterminated object", p.line, p.col)
	}
	if p.data[p.pos] == '}' {
		p.advance()
		return v, nil
	}
	seen := make(map[string]struct{})
	for {
		p.skipWS()
		if p.pos >= len(p.data) {
			return jsonValue{}, p.errAt(CodeSyntax, "unterminated object", p.line, p.col)
		}
		if p.data[p.pos] != '"' {
			return jsonValue{}, p.errAt(CodeSyntax, "expected object key string", p.line, p.col)
		}
		keyLine, keyCol := p.line, p.col
		key, _, _, err := p.parseString()
		if err != nil {
			return jsonValue{}, err
		}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return jsonValue{}, p.errAt(CodeSyntax, "expected ':' after object key", p.line, p.col)
		}
		p.advance()
		p.skipWS()
		if _, dup := seen[key]; dup {
			return jsonValue{}, p.errPath(CodeDuplicateKey, jsonPtr(p.curPath(), key), fmt.Sprintf("duplicate object key %q", clip(key, 64)), keyLine, keyCol)
		}
		seen[key] = struct{}{}

		p.stack = append(p.stack, key)
		val, verr := p.parseValue()
		p.stack = p.stack[:len(p.stack)-1]
		if verr != nil {
			return jsonValue{}, verr
		}
		v.object = append(v.object, objectMember{key: key, keyLine: keyLine, keyCol: keyCol, val: val})
		p.skipWS()
		if p.pos >= len(p.data) {
			return jsonValue{}, p.errAt(CodeSyntax, "unterminated object", p.line, p.col)
		}
		switch p.data[p.pos] {
		case ',':
			p.advance()
			p.skipWS()
			if p.pos < len(p.data) && p.data[p.pos] == '}' {
				return jsonValue{}, p.errAt(CodeSyntax, "trailing comma in object", p.line, p.col)
			}
		case '}':
			p.advance()
			return v, nil
		default:
			return jsonValue{}, p.errAt(CodeSyntax, "expected ',' or '}' in object", p.line, p.col)
		}
	}
}

func (p *parser) parseArray() (jsonValue, *Error) {
	startLine, startCol := p.line, p.col
	p.advance() // [
	p.depth++
	if p.depth > MaxJSONDepth {
		p.depth--
		return jsonValue{}, p.errAt(CodeLimit, fmt.Sprintf("JSON nesting depth exceeds %d", MaxJSONDepth), startLine, startCol)
	}
	defer func() { p.depth-- }()

	v := jsonValue{kind: kindArray, line: startLine, col: startCol}
	p.skipWS()
	if p.pos >= len(p.data) {
		return jsonValue{}, p.errAt(CodeSyntax, "unterminated array", p.line, p.col)
	}
	if p.data[p.pos] == ']' {
		p.advance()
		return v, nil
	}
	for {
		p.skipWS()
		if p.pos >= len(p.data) {
			return jsonValue{}, p.errAt(CodeSyntax, "unterminated array", p.line, p.col)
		}
		if len(v.array) >= MaxArrayElements {
			return jsonValue{}, p.errAt(CodeLimit, fmt.Sprintf("array exceeds %d elements", MaxArrayElements), p.line, p.col)
		}
		p.stack = append(p.stack, strconv.Itoa(len(v.array)))
		val, verr := p.parseValue()
		p.stack = p.stack[:len(p.stack)-1]
		if verr != nil {
			return jsonValue{}, verr
		}
		v.array = append(v.array, val)
		p.skipWS()
		if p.pos >= len(p.data) {
			return jsonValue{}, p.errAt(CodeSyntax, "unterminated array", p.line, p.col)
		}
		switch p.data[p.pos] {
		case ',':
			p.advance()
			p.skipWS()
			if p.pos < len(p.data) && p.data[p.pos] == ']' {
				return jsonValue{}, p.errAt(CodeSyntax, "trailing comma in array", p.line, p.col)
			}
		case ']':
			p.advance()
			return v, nil
		default:
			return jsonValue{}, p.errAt(CodeSyntax, "expected ',' or ']' in array", p.line, p.col)
		}
	}
}

// --- schema validation ------------------------------------------------------

type document struct {
	Profile  *string
	Include  []string
	Profiles map[string]partialSettings
	Settings partialSettings
}

func locate(e *Error, file string, chain []string) *Error {
	if e == nil {
		return nil
	}
	if e.File == "" {
		e.File = file
	}
	if len(e.Chain) == 0 {
		e.Chain = append([]string(nil), chain...)
	}
	return e
}

func parseDocument(data []byte, file string, chain []string, allowProfile bool) (*document, *Error) {
	if len(data) > MaxFileBytes {
		return nil, locate(&Error{
			Code:    CodeLimit,
			Path:    "/",
			Message: fmt.Sprintf("configuration file exceeds %d bytes", MaxFileBytes),
		}, file, chain)
	}
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, locate(&Error{
			Code:    CodeSyntax,
			Path:    "/",
			Line:    1,
			Column:  1,
			Message: "UTF-8 byte-order mark is not allowed",
		}, file, chain)
	}
	if !utf8.Valid(data) {
		return nil, locate(&Error{
			Code:    CodeSyntax,
			Path:    "/",
			Message: "configuration is not valid UTF-8",
		}, file, chain)
	}

	root, perr := parseStrictJSON(data)
	if perr != nil {
		return nil, locate(perr, file, chain)
	}
	if root.kind != kindObject {
		return nil, locate(&Error{
			Code:    CodeType,
			Path:    "/",
			Line:    root.line,
			Column:  root.col,
			Message: fmt.Sprintf("root value must be an object, got %s", root.kind.String()),
		}, file, chain)
	}

	var schemaVal *jsonValue
	for i := range root.object {
		if root.object[i].key == "schema" {
			schemaVal = &root.object[i].val
			break
		}
	}
	if schemaVal == nil {
		return nil, locate(&Error{
			Code:    CodeSchemaMissing,
			Path:    "/schema",
			Message: `required key "schema" is missing`,
			Hint:    fmt.Sprintf("expected %q", SchemaV1),
		}, file, chain)
	}
	if schemaVal.kind != kindString {
		return nil, locate(typeErrorAt("/schema", "string", schemaVal), file, chain)
	}
	if schemaVal.strVal != SchemaV1 {
		return nil, locate(&Error{
			Code:    CodeSchemaUnsupported,
			Path:    "/schema",
			Line:    schemaVal.line,
			Column:  schemaVal.col,
			Message: fmt.Sprintf("unsupported schema %q; expected %q", clip(schemaVal.strVal, 64), SchemaV1),
		}, file, chain)
	}

	doc := &document{Profiles: make(map[string]partialSettings)}
	members := append([]objectMember(nil), root.object...)
	sort.Slice(members, func(i, j int) bool { return members[i].key < members[j].key })
	for i := range members {
		m := &members[i]
		key := m.key
		val := &m.val
		path := jsonPtr("", key)
		switch key {
		case "schema":
			// Already checked.
		case "profile":
			if !allowProfile {
				return nil, locate(&Error{
					Code:    CodeIncludeForbiddenKey,
					Path:    path,
					Line:    m.keyLine,
					Column:  m.keyCol,
					Message: `"profile" is only allowed in a root configuration file, not in an included file`,
				}, file, chain)
			}
			if val.kind != kindString {
				return nil, locate(typeErrorAt(path, "string", val), file, chain)
			}
			if !validProfileName(val.strVal) {
				return nil, locate(&Error{
					Code:    CodeEnum,
					Path:    path,
					Line:    val.line,
					Column:  val.col,
					Message: "invalid profile name in configuration",
					Hint:    "profile names must match ^[a-z0-9][a-z0-9_-]{0,31}$",
				}, file, chain)
			}
			s := val.strVal
			doc.Profile = &s
		case "include":
			inc, err := parseInclude(val, path)
			if err != nil {
				return nil, locate(err, file, chain)
			}
			doc.Include = inc
		case "profiles":
			profs, err := parseProfiles(val, path)
			if err != nil {
				return nil, locate(err, file, chain)
			}
			doc.Profiles = profs
		default:
			if err := parseSetting(key, val, "", &doc.Settings); err != nil {
				return nil, locate(err, file, chain)
			}
		}
	}
	return doc, nil
}

func parseInclude(val *jsonValue, path string) ([]string, *Error) {
	if val.kind != kindArray {
		return nil, typeErrorAt(path, "array", val)
	}
	if len(val.array) > MaxIncludeEntries {
		return nil, &Error{
			Code:    CodeLimit,
			Path:    path,
			Line:    val.line,
			Column:  val.col,
			Message: fmt.Sprintf("include array exceeds %d entries", MaxIncludeEntries),
		}
	}
	out := make([]string, 0, len(val.array))
	for i := range val.array {
		v := &val.array[i]
		p := jsonPtr(path, strconv.Itoa(i))
		if v.kind != kindString {
			return nil, typeErrorAt(p, "string", v)
		}
		if msg := validIncludePath(v.strVal); msg != nil {
			return nil, &Error{
				Code:    CodeSyntax,
				Path:    p,
				Line:    v.line,
				Column:  v.col,
				Message: *msg,
				Hint:    "use a literal filesystem path; no glob, URI, tilde, or variable expansion is performed",
			}
		}
		out = append(out, v.strVal)
	}
	return out, nil
}

func parseProfiles(val *jsonValue, path string) (map[string]partialSettings, *Error) {
	if val.kind != kindObject {
		return nil, typeErrorAt(path, "object", val)
	}
	if len(val.object) > MaxProfiles {
		return nil, &Error{
			Code:    CodeLimit,
			Path:    path,
			Line:    val.line,
			Column:  val.col,
			Message: fmt.Sprintf("profiles object declares more than %d profiles", MaxProfiles),
		}
	}
	out := make(map[string]partialSettings, len(val.object))
	members := append([]objectMember(nil), val.object...)
	sort.Slice(members, func(i, j int) bool { return members[i].key < members[j].key })
	for i := range members {
		m := &members[i]
		name := m.key
		p := jsonPtr(path, name)
		if !validProfileName(name) {
			return nil, &Error{
				Code:    CodeEnum,
				Path:    p,
				Line:    m.keyLine,
				Column:  m.keyCol,
				Message: "invalid profile name in included configuration",
				Hint:    "profile names must match ^[a-z0-9][a-z0-9_-]{0,31}$",
			}
		}
		v := &m.val
		if v.kind != kindObject {
			return nil, typeErrorAt(p, "object", v)
		}
		var ps partialSettings
		inner := append([]objectMember(nil), v.object...)
		sort.Slice(inner, func(a, b int) bool { return inner[a].key < inner[b].key })
		for j := range inner {
			im := &inner[j]
			ip := jsonPtr(p, im.key)
			switch im.key {
			case "schema", "profile", "include", "profiles":
				return nil, &Error{
					Code:    CodeUnknownKey,
					Path:    ip,
					Line:    im.keyLine,
					Column:  im.keyCol,
					Message: fmt.Sprintf("key %q is not allowed in a profile overlay", clip(im.key, 64)),
					Hint:    "profile overlays accept only registered setting keys",
				}
			default:
				if err := parseSetting(im.key, &im.val, p, &ps); err != nil {
					return nil, err
				}
			}
		}
		out[name] = ps
	}
	return out, nil
}

func parseSetting(key string, val *jsonValue, basePath string, dst *partialSettings) *Error {
	path := jsonPtr(basePath, key)
	switch key {
	case "ui":
		if val.kind != kindObject {
			return typeErrorAt(path, "object", val)
		}
		ui := &partialUI{}
		members := sortedMembers(val.object)
		for i := range members {
			m := &members[i]
			p := jsonPtr(path, m.key)
			switch m.key {
			case "color":
				s, err := expectEnum(&m.val, p, []string{ColorAuto, ColorAlways, ColorNever})
				if err != nil {
					return err
				}
				ui.color = &s
			case "verbosity":
				s, err := expectEnum(&m.val, p, []string{VerbosityQuiet, VerbosityNormal, VerbosityVerbose})
				if err != nil {
					return err
				}
				ui.verbosity = &s
			default:
				return unknownKeyError(p, m.key, &m.val)
			}
		}
		dst.ui = ui
	case "network":
		if val.kind != kindObject {
			return typeErrorAt(path, "object", val)
		}
		netw := &partialNetwork{}
		members := sortedMembers(val.object)
		for i := range members {
			m := &members[i]
			p := jsonPtr(path, m.key)
			switch m.key {
			case "offline":
				b, err := expectBool(&m.val, p)
				if err != nil {
					return err
				}
				netw.offline = &b
			default:
				return unknownKeyError(p, m.key, &m.val)
			}
		}
		dst.network = netw
	case "sources":
		if val.kind != kindObject {
			return typeErrorAt(path, "object", val)
		}
		src := &partialSources{}
		members := sortedMembers(val.object)
		for i := range members {
			m := &members[i]
			p := jsonPtr(path, m.key)
			switch m.key {
			case "order":
				order, err := parseSourcesOrder(&m.val, p)
				if err != nil {
					return err
				}
				src.order = &order
			default:
				return unknownKeyError(p, m.key, &m.val)
			}
		}
		dst.sources = src
	case "aur":
		if val.kind != kindObject {
			return typeErrorAt(path, "object", val)
		}
		aur := &partialAUR{}
		members := sortedMembers(val.object)
		for i := range members {
			m := &members[i]
			p := jsonPtr(path, m.key)
			switch m.key {
			case "build":
				build, err := parseBuild(&m.val, p)
				if err != nil {
					return err
				}
				aur.build = build
			default:
				return unknownKeyError(p, m.key, &m.val)
			}
		}
		dst.aur = aur
	default:
		return unknownKeyError(path, key, val)
	}
	return nil
}

func parseBuild(val *jsonValue, path string) (*partialBuild, *Error) {
	if val.kind != kindObject {
		return nil, typeErrorAt(path, "object", val)
	}
	b := &partialBuild{}
	members := sortedMembers(val.object)
	for i := range members {
		m := &members[i]
		p := jsonPtr(path, m.key)
		switch m.key {
		case "backend":
			s, err := expectEnum(&m.val, p, []string{BackendBwrap, BackendNspawn, BackendPodman})
			if err != nil {
				return nil, err
			}
			b.backend = &s
		case "network":
			v, err := expectBool(&m.val, p)
			if err != nil {
				return nil, err
			}
			b.network = &v
		case "install_after_build":
			v, err := expectBool(&m.val, p)
			if err != nil {
				return nil, err
			}
			b.installAfterBuild = &v
		default:
			return nil, unknownKeyError(p, m.key, &m.val)
		}
	}
	return b, nil
}

func parseSourcesOrder(val *jsonValue, path string) ([]string, *Error) {
	if val.kind != kindArray {
		return nil, typeErrorAt(path, "array", val)
	}
	order := make([]string, 0, len(val.array))
	for i := range val.array {
		v := &val.array[i]
		p := jsonPtr(path, strconv.Itoa(i))
		if v.kind != kindString {
			return nil, typeErrorAt(p, "string", v)
		}
		order = append(order, v.strVal)
	}
	valid := func() *Error {
		return &Error{
			Code:    CodeEnum,
			Path:    path,
			Line:    val.line,
			Column:  val.col,
			Message: `sources.order must be a permutation of "official", "external", and "aur"`,
			Hint:    `use exactly one each of "official", "external", and "aur"`,
		}
	}
	if len(order) != 3 {
		return nil, valid()
	}
	seen := make(map[string]struct{}, 3)
	for _, s := range order {
		if s != SourceOfficial && s != SourceExternal && s != SourceAUR {
			return nil, valid()
		}
		if _, dup := seen[s]; dup {
			return nil, valid()
		}
		seen[s] = struct{}{}
	}
	return order, nil
}

func sortedMembers(m []objectMember) []objectMember {
	out := append([]objectMember(nil), m...)
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out
}

func expectBool(val *jsonValue, path string) (bool, *Error) {
	if val.kind != kindBool {
		return false, typeErrorAt(path, "boolean", val)
	}
	return val.boolVal, nil
}

func expectEnum(val *jsonValue, path string, allowed []string) (string, *Error) {
	if val.kind != kindString {
		return "", typeErrorAt(path, "string", val)
	}
	for _, a := range allowed {
		if val.strVal == a {
			return val.strVal, nil
		}
	}
	quoted := make([]string, len(allowed))
	for i, a := range allowed {
		quoted[i] = strconv.Quote(a)
	}
	return "", &Error{
		Code:    CodeEnum,
		Path:    path,
		Line:    val.line,
		Column:  val.col,
		Message: "invalid enum value",
		Hint:    "expected " + strings.Join(quoted, ", "),
	}
}

func typeErrorAt(path, expected string, val *jsonValue) *Error {
	line, col := 0, 0
	if val != nil {
		line, col = val.line, val.col
	}
	got := "value"
	if val != nil {
		got = val.kind.String()
	}
	return &Error{
		Code:    CodeType,
		Path:    path,
		Line:    line,
		Column:  col,
		Message: fmt.Sprintf("expected %s, got %s", expected, got),
	}
}

func unknownKeyError(path, key string, val *jsonValue) *Error {
	hint := "pscku.config.v1 does not define this key"
	if dangerousKey(key) {
		hint = "security-sensitive controls are not configurable in v1; remove this key"
	}
	line, col := 0, 0
	if val != nil {
		line, col = val.line, val.col
	}
	return &Error{
		Code:    CodeUnknownKey,
		Path:    path,
		Line:    line,
		Column:  col,
		Message: fmt.Sprintf("unknown key %q", clip(key, 64)),
		Hint:    hint,
	}
}

var dangerousKeys = map[string]struct{}{
	"nodeps": {}, "overwrite": {}, "dbonly": {}, "noscriptlet": {},
	"noconfirm": {}, "automatic_yes": {}, "skipinteg": {},
	"skipchecksums": {}, "skippgpcheck": {}, "disable_sandbox": {},
	"sandbox": {}, "trustall": {}, "siglevel": {}, "signature_policy": {},
	"helper": {}, "helper_path": {}, "elevation": {}, "elevate": {},
	"desktop": {}, "askpass": {}, "allow_stale": {}, "keep_cwd": {},
	"password": {}, "token": {}, "secret": {}, "credential": {},
	"credentials": {}, "hooks": {}, "hook_policy": {},
}

func dangerousKey(k string) bool {
	_, ok := dangerousKeys[strings.ToLower(k)]
	return ok
}

// --- small helpers ----------------------------------------------------------

func escapePointerToken(tok string) string {
	tok = strings.ReplaceAll(tok, "~", "~0")
	tok = strings.ReplaceAll(tok, "/", "~1")
	return tok
}

func jsonPtr(base, token string) string {
	esc := escapePointerToken(token)
	if base == "" || base == "/" {
		return "/" + esc
	}
	return base + "/" + esc
}

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	i := max
	if i > len(s) {
		i = len(s)
	}
	for i > 0 && i < len(s) && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i] + "..."
}
