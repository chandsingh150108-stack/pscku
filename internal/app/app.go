// Package app implements the pscku v0.1 CLI application on top of the
// verified internal packages. It wires argument parsing, configuration and
// path resolution, read-only official/AUR metadata queries, gated official
// package mutations, the durable source registry, doctor diagnostics, repair,
// and deterministic human/JSON output.
//
// All process interaction is injectable through Deps so tests can use fakes
// and temporary directories without invoking pacman, sudo, gpg, git, makepkg,
// or a real terminal.
package app

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"pscku/internal/aur"
	"pscku/internal/aurcache"
	"pscku/internal/aurgit"
	"pscku/internal/aurmeta"
	"pscku/internal/buildinfo"
	"pscku/internal/buildsandbox"
	"pscku/internal/cachemanage"
	"pscku/internal/cacherefs"
	"pscku/internal/cliargs"
	"pscku/internal/config"
	"pscku/internal/doctor"
	"pscku/internal/elevation"
	"pscku/internal/errs"
	"pscku/internal/externalsource"
	"pscku/internal/httpsfetch"
	"pscku/internal/jsonout"
	"pscku/internal/keyring"
	"pscku/internal/locks"
	"pscku/internal/logging"
	"pscku/internal/logmanage"
	"pscku/internal/officialsearch"
	"pscku/internal/opsjournal"
	"pscku/internal/pacman"
	"pscku/internal/pacmanconf"
	"pscku/internal/paths"
	"pscku/internal/repair"
	"pscku/internal/sigverify"
	"pscku/internal/sourceregistry"
	"pscku/internal/tty"
)

// ElevationRunner is the fixed elevation boundary used for real package
// mutations. *elevation.Client satisfies it.
type ElevationRunner interface {
	Run(ctx context.Context, req elevation.Request, streams elevation.Streams) (elevation.Result, error)
}

// Deps is the injectable dependency set for an App. Zero-valued function
// fields use conservative production lookups only in fields where that is
// safe; external runners (Runner, AURClient, Elevation, KeyringRunner) are
// never defaulted inside New so tests and unconfigured builds fail closed
// instead of spawning real tools. RunMain supplies the real runners.
type Deps struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer

	// StdinFile and StderrFile are the terminal streams handed to the fixed
	// elevation boundary for real interactive mutations.
	StdinFile  *os.File
	StderrFile *os.File

	TTY tty.TTYState

	LookupEnv func(string) (string, bool)
	Euid      func() int
	Now       func() time.Time

	// Lstat and ReadDir are optional test seams for root read-only admission.
	// Nil selects os.Lstat and a bounded O_NOFOLLOW directory read.
	Lstat   func(string) (os.FileInfo, error)
	ReadDir func(string) ([]os.DirEntry, error)

	Runner        pacman.Runner
	OrphanRunner  pacman.Runner
	AURClient     aurmeta.Client
	Elevation     ElevationRunner
	KeyringRunner keyring.Runner

	// GitRunner, BuildHost, and BuildRunner are AUR review/build seams. They
	// are never defaulted inside New; RunMain wires the fixed production
	// implementations and tests inject deterministic fakes.
	GitRunner   aurgit.Runner
	BuildHost   buildsandbox.Host
	BuildRunner buildsandbox.InvocationRunner

	PacmanConfig     *pacmanconf.Config
	LoadPacmanConfig func() (*pacmanconf.Config, error)
	// LoadOrphanConfig is the strict host pacman configuration seam for orphan
	// removal. Nil defaults to pacmanconf.LoadStrict("/etc/pacman.conf").
	LoadOrphanConfig func() (*pacmanconf.Config, error)

	SyncDatabases    map[string]officialsearch.SyncDBMetadata
	SystemConfigPath string

	// ExternalServices constructs the verified external-source loader for one
	// read-only invocation. RunMain wires the production HTTPS fetcher, GPG
	// verifier, and verified cache; tests inject fakes.
	ExternalServices func(p paths.Paths, offline bool, now func() time.Time, validate func(context.Context, string, string) (bool, error)) (externalsource.Loader, error)
	// InstalledPackages supplies exact installed package versions for external
	// info. When nil, the read-only official package list service is used.
	InstalledPackages func(ctx context.Context, root string) (map[string]string, error)

	Doctor *doctor.Doctor

	// CacheLimits is an optional test seam for cache lifecycle limits and
	// filesystem fault injection. The zero value resolves to the fixed
	// contract defaults; it is never populated from config or CLI input.
	CacheLimits cachemanage.Limits

	// NewLogger optionally constructs the per-invocation logger. Nil uses
	// logging.New. It is called lazily at most once per App.Run after
	// eligibility.
	NewLogger func(logging.Config) (*logging.Logger, error)
	// AppVersion optionally overrides buildinfo.VersionString for log records.
	AppVersion string
	// InvocationID is passed verbatim in logging.Config; empty lets
	// logging.New generate one fresh 128-bit hex ID per logger/session.
	InvocationID string
	// LogLimits is the optional logmanage limit/fault seam.
	LogLimits logmanage.Limits
}

// App is the testable pscku CLI application.
type App struct {
	deps             Deps
	pacmanInjected   bool
	systemConfigPath string
}

// New constructs an App from injected dependencies.
func New(deps Deps) *App {
	if deps.LookupEnv == nil {
		deps.LookupEnv = os.LookupEnv
	}
	if deps.Euid == nil {
		deps.Euid = os.Geteuid
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	return &App{
		deps:             deps,
		pacmanInjected:   deps.PacmanConfig != nil || deps.LoadPacmanConfig != nil,
		systemConfigPath: deps.SystemConfigPath,
	}
}

// RunMain is the production wrapper using the process standard streams,
// environment, effective UID, real terminal state, fixed sudo elevator, and
// real pacman/AUR/keyring runners.
func RunMain(ctx context.Context, argv []string) int {
	if ctx == nil {
		ctx = context.Background()
	}
	detected := tty.DetectTTY()
	var elev ElevationRunner
	if client, err := elevation.NewClient(elevation.ElevatorSudo); err == nil {
		elev = client
	}
	deps := Deps{
		Stdin:            os.Stdin,
		Stdout:           os.Stdout,
		Stderr:           os.Stderr,
		StdinFile:        os.Stdin,
		StderrFile:       os.Stderr,
		TTY:              detected,
		LookupEnv:        os.LookupEnv,
		Euid:             os.Geteuid,
		Now:              time.Now,
		Runner:           pacman.ExecRunner{},
		OrphanRunner:     pacman.LimitedExecRunner{},
		AURClient:        aur.New(aur.DefaultBaseURL),
		Elevation:        elev,
		KeyringRunner:    keyring.ExecRunner{},
		GitRunner:        aurgit.ExecRunner{},
		BuildHost:        buildsandbox.DefaultHost(),
		BuildRunner:      buildsandbox.NewBwrapRunner(),
		SystemConfigPath: config.SystemConfigPath,
		ExternalServices: func(p paths.Paths, offline bool, now func() time.Time, validate func(context.Context, string, string) (bool, error)) (externalsource.Loader, error) {
			return externalsource.New(externalsource.Options{
				Fetcher:        externalsource.NewHTTPSFetcher(httpsfetch.Config{}),
				Verifier:       sigverify.NewGPGVerifier(),
				CacheRoot:      p.CacheDir,
				LocksDir:       p.StateLocksDir,
				Now:            now,
				ValidateSource: validate,
			})
		},
	}
	return New(deps).Run(ctx, argv)
}

type appFailure struct {
	err  jsonout.Error
	exit int
}

type outcome struct {
	data     any
	warnings []jsonout.Warning
	human    func(*jsonout.Writer) error
	verbose  func(*jsonout.Writer) error
	fail     *appFailure
}

type invocation struct {
	app            *App
	opts           cliargs.Options
	eff            *config.Effective
	p              paths.Paths
	log            *logSession
	operandIndexes []int
}

func (inv *invocation) effectiveOffline() bool {
	if inv == nil {
		return false
	}
	if inv.opts.Offline {
		return true
	}
	return inv.eff != nil && inv.eff.Network.Offline
}

// Run parses argv, executes the selected command, and returns the process exit
// status. Help/version/usage outcomes never load configuration.
func (a *App) Run(ctx context.Context, argv []string) int {
	if ctx == nil {
		ctx = context.Background()
	}
	res, parseErr := cliargs.ParseWithTerminals(argv, a.deps.TTY.Stdin, a.deps.TTY.Stdout)
	if parseErr != nil {
		command := ""
		opts := cliargs.Options{}
		if res != nil {
			opts = res.Options
			command = res.Command
		}
		failOut := outcome{fail: mapCLIError(parseErr)}
		// Pure parse/usage failures are step 1 outcomes: emit without any
		// environment lookup for presentation color.
		return a.emitNoEnv(command, opts, nil, failOut)
	}
	opts := res.Options
	switch res.Outcome {
	case cliargs.OutcomeHelp:
		return a.emitNoEnv("help", opts, nil, helpOutcome(res.Help))
	case cliargs.OutcomeVersion:
		if len(res.Operands) > 0 {
			return a.emitNoEnv("version", opts, nil, outcome{fail: newFailure(
				errs.CodeUsageInvalidArgument, "version does not accept operands",
				"run 'pscku version' without operands", nil, errs.ExitUsage)})
		}
		return a.emitNoEnv("version", opts, nil, versionOutcome())
	}
	if res.Command == "" {
		return a.emitNoEnv("", opts, nil, outcome{fail: newFailure(errs.CodeUsageNoCommand, "no command was specified", "run 'pscku --help' for usage", nil, -1)})
	}

	// logs.* is a dedicated unprivileged branch before config loading and the
	// generic paths resolution used by other commands. It never loads config or
	// writes structured logs.
	if strings.HasPrefix(res.Command, "logs.") {
		return a.runLogs(ctx, res.Command, opts, res.Operands)
	}

	// Orphan-mode euid-0 refusal is step 6 and must be environment-free: no
	// LookupEnv, path resolution/stat, config load, runner, prompt, or stdin.
	if res.Command == "remove" && opts.Orphans && a.deps.Euid() == 0 {
		return a.emitNoEnv(res.Command, opts, nil, outcome{fail: newFailure(
			errs.CodePolicyRootExecutionDenied,
			"refusing to run orphan cleanup as root",
			"run pscku as an unprivileged user; orphan cleanup is always refused as root",
			map[string]any{"command": "remove"}, -1)})
	}

	// Side-effect-free euid-0 gate before config loading for
	// mutating/build/state-writing commands and read-only invocations that
	// would access non-root-owned or group/world-writable paths.
	if a.deps.Euid() == 0 {
		if isMutatingCommand(res.Command, opts) {
			return a.emit(res.Command, opts, nil, outcome{fail: newFailure(
				errs.CodePolicyRootExecutionDenied,
				"refusing to orchestrate a mutating pscku operation as root",
				"run pscku as an unprivileged user; the fixed helper is the only root component",
				map[string]any{"command": res.Command}, -1)})
		}
		if isRootReadOnlyCommand(res.Command, opts) {
			if fail := a.rootReadOnlyAdmission(res.Command, opts); fail != nil {
				return a.emit(res.Command, opts, nil, outcome{fail: fail})
			}
		}
	}

	var eff *config.Effective
	var preWarnings []jsonout.Warning
	isSource := strings.HasPrefix(res.Command, "source.")
	isCache := strings.HasPrefix(res.Command, "cache.")
	if !isSource && !isCache {
		// Pre-config mutation gates: alternate root, offline, non-TTY, and
		// missing elevation boundary are refused before config/planner reads.
		if isPackageMutation(res.Command) && !opts.DryRun {
			if fail := a.preConfigPackageMutationGate(opts); fail != nil {
				return a.emit(res.Command, opts, nil, outcome{fail: fail})
			}
			if a.deps.Elevation == nil {
				return a.emit(res.Command, opts, nil, outcome{fail: newFailure(
					errs.CodeElevationUnavailable,
					"fixed helper elevation boundary is not configured",
					"real package mutations require the fixed pscku helper elevation client",
					map[string]any{"command": res.Command}, -1)})
			}
		}
		loaded, err := a.loadConfig(opts)
		if err != nil {
			return a.emit(res.Command, opts, nil, outcome{fail: mapError(err)})
		}
		eff = loaded
		for _, warning := range eff.Warnings {
			preWarnings = append(preWarnings, jsonout.Warning{Code: warning.Code, Message: warning.Message})
		}
		if isPackageMutation(res.Command) && !opts.DryRun && invEffectiveOffline(opts, eff) {
			refused := outcome{fail: newFailure(
				errs.CodeOfflineRefused,
				"real package mutations are refused in offline mode",
				"run online, or use --dry-run with cached metadata",
				map[string]any{"operation": res.Command, "offline": true}, -1)}
			if len(preWarnings) > 0 {
				refused.warnings = append([]jsonout.Warning(nil), preWarnings...)
			}
			return a.emit(res.Command, opts, eff, refused)
		}
	}

	p, _ := paths.Resolve(a.deps.LookupEnv)
	inv := &invocation{app: a, opts: opts, eff: eff, p: p, operandIndexes: append([]int(nil), res.OperandIndexes...)}

	var out outcome
	switch res.Command {
	case "search":
		out = a.cmdSearch(ctx, inv, res.Operands)
	case "info":
		out = a.cmdInfo(ctx, inv, res.Operands)
	case "list":
		out = a.cmdList(ctx, inv, res.Operands)
	case "upgradeable":
		out = a.cmdUpgradeable(ctx, inv, res.Operands)
	case "install", "remove", "upgrade":
		out = a.cmdPackageMutation(ctx, inv, res.Command, res.Operands)
	case "source.add":
		out = a.cmdSourceAdd(ctx, inv, res.Operands)
	case "source.list":
		out = a.cmdSourceList(ctx, inv, res.Operands)
	case "source.remove":
		out = a.cmdSourceRemove(ctx, inv, res.Operands)
	case "source.enable":
		out = a.cmdSourceEnableDisable(ctx, inv, res.Operands, true)
	case "source.disable":
		out = a.cmdSourceEnableDisable(ctx, inv, res.Operands, false)
	case "aur.search":
		out = a.cmdAURSearch(ctx, inv, res.Operands)
	case "aur.info":
		out = a.cmdAURInfo(ctx, inv, res.Operands)
	case "aur.review":
		out = a.cmdAURReview(ctx, inv, res.Operands)
	case "aur.build":
		out = a.cmdAURBuild(ctx, inv, res.Operands)
	case "aur.install":
		out = a.cmdAURInstall(ctx, inv, res.Operands)
	case "doctor":
		out = a.cmdDoctor(ctx, inv, res.Operands)
	case "repair":
		out = a.cmdRepair(ctx, inv, res.Operands)
	case "cache.status":
		out = a.cmdCacheStatus(ctx, inv, res.Operands)
	case "cache.verify":
		out = a.cmdCacheVerify(ctx, inv, res.Operands)
	case "cache.prune":
		out = a.cmdCachePrune(ctx, inv, res.Operands)
	default:
		out = outcome{fail: newFailure(errs.CodeUsageUnknownCommand, "unknown command", "run 'pscku --help'", map[string]any{"command": res.Command}, -1)}
	}
	if len(preWarnings) > 0 {
		out.warnings = append(preWarnings, out.warnings...)
	}
	return a.emit(res.Command, opts, eff, out)
}

func invEffectiveOffline(opts cliargs.Options, eff *config.Effective) bool {
	if opts.Offline {
		return true
	}
	return eff != nil && eff.Network.Offline
}

func isPackageMutation(command string) bool {
	switch command {
	case "install", "remove", "upgrade":
		return true
	}
	return false
}

func isMutatingCommand(command string, opts cliargs.Options) bool {
	switch command {
	case "install", "remove", "upgrade":
		return !opts.DryRun
	case "source.add", "source.remove", "source.enable", "source.disable",
		"aur.review", "aur.build", "aur.install", "repair", "cache.prune":
		return true
	}
	return false
}

func (a *App) preConfigPackageMutationGate(opts cliargs.Options) *appFailure {
	if opts.RootSet {
		return newFailure(
			errs.CodePolicyRootOverrideDenied,
			"real package mutations cannot use --root",
			"run without --root; alternate-root planning is read-only with --dry-run and --root is never forwarded to the helper",
			map[string]any{"option": "--root", "root": opts.Root}, -1)
	}
	if opts.Offline {
		return newFailure(
			errs.CodeOfflineRefused,
			"real package mutations are refused in offline mode",
			"run online, or use --dry-run with cached metadata",
			map[string]any{"option": "--offline", "offline": true}, -1)
	}
	env := a.ttyEnv(opts)
	if err := env.CheckRealMutation(); err != nil {
		return mapError(err)
	}
	return nil
}

func (a *App) ttyEnv(opts cliargs.Options) *tty.Environment {
	return &tty.Environment{
		Stdin:   a.deps.Stdin,
		Stdout:  a.writerOut(),
		Stderr:  a.deps.Stderr,
		TTY:     a.deps.TTY,
		NoInput: opts.NoInput,
	}
}

func (a *App) writerOut() io.Writer {
	if a.deps.Stdout == nil {
		return io.Discard
	}
	return a.deps.Stdout
}

func (a *App) writerErr() io.Writer {
	if a.deps.Stderr == nil {
		return io.Discard
	}
	return a.deps.Stderr
}

func (a *App) loadConfig(opts cliargs.Options) (*config.Effective, error) {
	co := config.Options{NoConfig: opts.NoConfig}
	if opts.ConfigSet {
		co.ConfigPath = opts.Config
	}
	if opts.ProfileSet {
		co.Profile = opts.Profile
	}
	if opts.Offline {
		v := true
		co.Offline = &v
	}
	if opts.NoColor {
		v := config.ColorNever
		co.Color = &v
	} else if opts.ColorSet {
		v := opts.Color
		co.Color = &v
	}
	if opts.Quiet {
		v := config.VerbosityQuiet
		co.Verbosity = &v
	} else if opts.Verbose {
		v := config.VerbosityVerbose
		co.Verbosity = &v
	}
	deps := config.Deps{
		LookupEnv:        a.deps.LookupEnv,
		Euid:             a.deps.Euid,
		SystemConfigPath: a.systemConfigPath,
	}
	return config.Load(co, deps)
}

func (a *App) buildWriterOptions(opts cliargs.Options, eff *config.Effective) jsonout.Options {
	return a.buildWriterOptionsWithEnv(opts, eff, true)
}

func (a *App) buildWriterOptionsWithEnv(opts cliargs.Options, eff *config.Effective, readEnv bool) jsonout.Options {
	colorMode := config.ColorAuto
	verbosity := config.VerbosityNormal
	if eff != nil {
		colorMode = eff.UI.Color
		verbosity = eff.UI.Verbosity
	}
	if opts.NoColor {
		colorMode = config.ColorNever
	} else if opts.ColorSet {
		colorMode = opts.Color
	}
	if opts.Quiet {
		verbosity = config.VerbosityQuiet
	} else if opts.Verbose {
		verbosity = config.VerbosityVerbose
	}
	noColorEnv := false
	termDumb := false
	// Only consult presentation environment values when color auto is actually
	// observable on an interactive stderr. This keeps pre-path refusals free of
	// environment lookups while preserving precedence behavior.
	if readEnv && colorMode == config.ColorAuto && !opts.JSON && !opts.NoColor && a.deps.TTY.Stderr {
		if v, ok := a.deps.LookupEnv("NO_COLOR"); ok && v != "" {
			noColorEnv = true
		}
		if v, ok := a.deps.LookupEnv("TERM"); ok && v == "dumb" {
			termDumb = true
		}
	}
	var color jsonout.ColorMode
	switch colorMode {
	case config.ColorAlways:
		color = jsonout.ColorAlways
	case config.ColorNever:
		color = jsonout.ColorNever
	default:
		color = jsonout.ColorAuto
	}
	noColor := opts.JSON || opts.NoColor || colorMode == config.ColorNever
	if !readEnv && colorMode == config.ColorAuto {
		// Environment-free emission never consults NO_COLOR/TERM; for auto
		// color only, fail safe to uncolored output. Explicit CLI --color
		// values (always/never) and --no-color take precedence per contract.
		noColor = true
		color = jsonout.ColorNever
	}
	return jsonout.Options{
		JSON:        opts.JSON,
		Quiet:       verbosity == config.VerbosityQuiet,
		Verbose:     verbosity == config.VerbosityVerbose,
		NoColor:     noColor,
		Color:       color,
		StdoutIsTTY: a.deps.TTY.Stdout,
		StderrIsTTY: a.deps.TTY.Stderr,
		NoColorEnv:  noColorEnv,
		TermDumb:    termDumb,
	}
}

func (a *App) emit(command string, opts cliargs.Options, eff *config.Effective, out outcome) int {
	return a.emitWithEnv(command, opts, eff, out, true)
}

func (a *App) emitNoEnv(command string, opts cliargs.Options, eff *config.Effective, out outcome) int {
	return a.emitWithEnv(command, opts, eff, out, false)
}

func (a *App) emitWithEnv(command string, opts cliargs.Options, eff *config.Effective, out outcome, readEnv bool) int {
	w := jsonout.New(a.writerOut(), a.writerErr(), a.buildWriterOptionsWithEnv(opts, eff, readEnv))
	if out.fail != nil {
		exit := out.fail.exit
		if exit == 0 {
			exit = errs.ExitRuntime
		}
		_ = w.EmitError(command, out.fail.err, out.warnings...)
		return exit
	}
	if out.verbose != nil {
		_ = out.verbose(w)
	}
	if out.human != nil && !w.JSONMode() {
		_ = out.human(w)
	}
	if err := w.EmitSuccess(command, out.data, out.warnings...); err != nil {
		return errs.ExitRuntime
	}
	return errs.ExitSuccess
}

func helpOutcome(topic *cliargs.HelpTopic) outcome {
	t := ""
	text := ""
	if topic != nil {
		t = topic.Topic
		text = topic.Text
	}
	data := struct {
		Topic string `json:"topic"`
		Text  string `json:"text"`
	}{Topic: t, Text: text}
	return outcome{
		data: data,
		human: func(w *jsonout.Writer) error {
			return w.WriteData(text)
		},
	}
}

func versionOutcome() outcome {
	info := buildinfo.Info()
	data := info.Data()
	return outcome{
		data: data,
		human: func(w *jsonout.Writer) error {
			return w.WriteData(buildinfo.Text())
		},
	}
}

// --- failure construction and error mapping ---------------------------------

func newFailure(code, message, hint string, details map[string]any, exit int) *appFailure {
	ce := errs.NewErrorWithDetails(code, message, details)
	if exit < 0 {
		exit = errs.ExitCode(ce)
	}
	if exit == 0 {
		exit = errs.ExitRuntime
	}
	return &appFailure{
		err: jsonout.Error{
			Code:    ce.Code,
			Message: ce.Message,
			Details: ce.Details,
			Hint:    hint,
		},
		exit: exit,
	}
}

func isRootReadOnlyCommand(command string, opts cliargs.Options) bool {
	switch command {
	case "search", "info", "list", "upgradeable", "source.list",
		"aur.search", "aur.info", "doctor", "cache.status", "cache.verify":
		return true
	case "install", "remove", "upgrade":
		return opts.DryRun
	}
	return false
}

// rootReadOnlyAdmission enforces the side-effect-free euid-0 read-only path
// admission gate before config loading or command I/O. Every accessed
// config/registry/state/cache/alternate-root path (or its nearest existing
// ancestor when absent) must be root-owned without group/world write bits.
// cache status/verify inspect only the existing cache paths they read and
// never config or state paths; cache.* commands skip config loading entirely.
func (a *App) rootReadOnlyAdmission(command string, opts cliargs.Options) *appFailure {
	if a.deps.Euid() != 0 {
		return nil
	}
	p, _ := paths.Resolve(a.deps.LookupEnv)
	base, addAURCache := a.rootReadOnlyBasePaths(p, command, opts)
	// Validate every known path (including the locks directory itself and
	// every existing ancestor) before opening or enumerating any directory.
	for _, path := range base {
		if !a.rootAdmitsPath(path) {
			return denyRootReadOnly(command)
		}
	}
	// Only after locks/ and all of its ancestors are admitted may the directory
	// be opened and read, with a fixed small entry bound and no symlink
	// following. Enumeration failures and excessive lock counts fail closed.
	if addAURCache && p.CacheAvailable && p.CacheDir != "" && p.CacheLocksDir != "" {
		names, err := a.readAdmittedCacheLockNames(p.CacheLocksDir)
		if err != nil {
			return denyRootReadOnly(command)
		}
		for _, name := range names {
			if !a.rootAdmitsPath(filepath.Join(p.CacheLocksDir, name)) {
				return denyRootReadOnly(command)
			}
		}
	}
	return nil
}

func denyRootReadOnly(command string) *appFailure {
	return newFailure(
		errs.CodePolicyRootExecutionDenied,
		"refusing to read non-root-owned or group/world-writable paths as root",
		"run pscku as an unprivileged user; root read-only access requires root-owned, non-writable config/registry/state/cache/root paths",
		map[string]any{"command": command}, -1)
}

// rootReadOnlyPaths returns the exact path set checked by root read-only
// admission for command. cache status/verify inspect only existing cache paths
// and never config or state paths; AUR metadata reads add the cache path set
// plus config paths only when config is loaded. On euid 0, existing lock paths
// are enumerated only after the locks directory and its ancestors are
// admitted; bounded safety is also enforced by rootReadOnlyAdmission.
func (a *App) rootReadOnlyPaths(p paths.Paths, command string, opts cliargs.Options) []string {
	checked, addAURCache := a.rootReadOnlyBasePaths(p, command, opts)
	if !addAURCache || !p.CacheAvailable || p.CacheDir == "" {
		return checked
	}
	add := func(path string) {
		if path != "" {
			checked = append(checked, path)
		}
	}
	if a.deps.Euid() == 0 {
		if p.CacheLocksDir == "" || !a.rootAdmitsPath(p.CacheLocksDir) {
			return checked
		}
		names, err := a.readAdmittedCacheLockNames(p.CacheLocksDir)
		if err != nil {
			return checked
		}
		for _, name := range names {
			add(filepath.Join(p.CacheLocksDir, name))
		}
		return checked
	}
	addExistingCacheLockPaths(add, p.CacheLocksDir)
	return checked
}

// rootReadOnlyBasePaths returns the exact known path set excluding existing
// lock entries that require directory enumeration. The second result reports
// whether AUR cache read paths apply to the command.
func (a *App) rootReadOnlyBasePaths(p paths.Paths, command string, opts cliargs.Options) ([]string, bool) {
	var checked []string
	add := func(path string) {
		if path != "" {
			checked = append(checked, path)
		}
	}
	cacheReadCommand := command == "cache.status" || command == "cache.verify"
	if !cacheReadCommand && !opts.NoConfig {
		switch {
		case opts.ConfigSet && opts.Config != "":
			add(admissionAbsPath(opts.Config))
		default:
			if v, ok := a.deps.LookupEnv("PSCKU_CONFIG"); ok && v != "" {
				add(admissionAbsPath(v))
			} else {
				add(p.SystemConfig)
				if p.ConfigAvailable && p.UserConfig != "" {
					add(p.UserConfig)
				}
			}
		}
	}
	needRegistry := false
	needState := false
	needCache := false
	addAURCache := false
	sel := opts.EffectiveSource()
	switch command {
	case "cache.status", "cache.verify":
		addAURCache = true
	case "source.list":
		needRegistry = true
	case "doctor":
		needRegistry = true
		needState = true
		needCache = true
	case "search", "info":
		if !opts.NoConfig && (sel == "external" || sel == "auto") {
			needRegistry = true
			needState = true
			needCache = true
		}
		if sel == "aur" || sel == "auto" {
			addAURCache = true
		}
	case "aur.search", "aur.info":
		addAURCache = true
	case "install", "remove", "upgrade":
		needState = true
		needCache = true
	}
	if needRegistry && p.ConfigAvailable && p.SourcesRegistry != "" {
		add(p.SourcesRegistry)
		add(p.ConfigDir)
	}
	if needState && p.StateAvailable {
		add(p.StateRoot)
		add(p.StateV1Dir)
		add(p.StateSourcesDir)
		add(p.StateKeyringsDir)
		add(p.StateLocksDir)
	}
	if needCache && p.CacheAvailable {
		add(p.CacheRoot)
		add(p.CacheDir)
		add(p.CacheBlobsDir)
	}
	if addAURCache {
		addAURCacheKnownReadPaths(add, p)
	}
	if opts.RootSet && opts.Root != "" {
		add(opts.Root)
	}
	return checked, addAURCache
}

// addAURCacheReadPaths appends the exact existing cache path set consulted by
// cache status/verify and cache-backed AUR metadata reads. It never adds
// config or state paths and never creates anything.
func addAURCacheReadPaths(add func(string), p paths.Paths) {
	if !p.CacheAvailable || p.CacheDir == "" {
		return
	}
	addAURCacheKnownReadPaths(add, p)
	addExistingCacheLockPaths(add, p.CacheLocksDir)
}

func addAURCacheKnownReadPaths(add func(string), p paths.Paths) {
	if !p.CacheAvailable || p.CacheDir == "" {
		return
	}
	add(p.CacheBase)
	add(p.CacheRoot)
	add(p.CacheDir)
	add(p.CacheBlobsDir)
	add(p.CacheEntriesDir)
	if p.CacheEntriesDir != "" {
		add(filepath.Join(p.CacheEntriesDir, "aur-rpc"))
	}
	add(p.CacheTmpDir)
	add(p.CacheQuarantineDir)
	add(p.CacheLocksDir)
	add(filepath.Join(p.CacheDir, ".lock"))
	add(p.WorkspaceRoot)
	add(p.CacheGitDir)
}

const maxAdmittedCacheLockEntries = 64

var errTooManyCacheLocks = errors.New("cache locks directory exceeds the fixed admission bound")

// addExistingCacheLockPaths appends existing lock entries under the cache
// locks directory without following symlinks or creating anything. The
// directory read is bounded to a fixed small lock count.
func addExistingCacheLockPaths(add func(string), locksDir string) {
	if locksDir == "" {
		return
	}
	names, err := readCacheLockNamesBounded(locksDir, maxAdmittedCacheLockEntries)
	if err != nil {
		return
	}
	for _, name := range names {
		if !validCacheLockEntryName(name) {
			continue
		}
		add(filepath.Join(locksDir, name))
	}
}

func validCacheLockEntryName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.IndexByte(name, 0) >= 0 || strings.ContainsRune(name, filepath.Separator) {
		return false
	}
	return true
}

func readCacheLockNamesBounded(locksDir string, max int) ([]string, error) {
	if locksDir == "" {
		return nil, nil
	}
	if max <= 0 {
		return nil, errTooManyCacheLocks
	}
	fd, err := syscall.Open(locksDir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, nil
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), locksDir)
	defer f.Close()
	names, err := f.Readdirnames(max + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > max {
		return nil, errTooManyCacheLocks
	}
	sort.Strings(names)
	return names, nil
}

func (a *App) readAdmittedCacheLockNames(locksDir string) ([]string, error) {
	if locksDir == "" {
		return nil, nil
	}
	if a.deps.ReadDir == nil {
		return readCacheLockNamesBounded(locksDir, maxAdmittedCacheLockEntries)
	}
	entries, err := a.deps.ReadDir(locksDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if len(entries) > maxAdmittedCacheLockEntries {
		return nil, errTooManyCacheLocks
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry == nil {
			return nil, errors.New("nil cache lock directory entry")
		}
		name := entry.Name()
		if !validCacheLockEntryName(name) {
			return nil, errors.New("invalid cache lock entry name")
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

func admissionAbsPath(path string) string {
	if path == "" {
		return ""
	}
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	if wd, err := os.Getwd(); err == nil {
		return filepath.Join(wd, path)
	}
	return path
}

func rootAdmitsPath(path string) bool {
	return rootAdmitsPathWith(os.Lstat, path)
}

func (a *App) rootAdmitsPath(path string) bool {
	if a != nil && a.deps.Lstat != nil {
		return rootAdmitsPathWith(a.deps.Lstat, path)
	}
	return rootAdmitsPathWith(os.Lstat, path)
}

func rootAdmitsPathWith(lstat func(string) (os.FileInfo, error), path string) bool {
	if lstat == nil {
		lstat = os.Lstat
	}
	clean := filepath.Clean(path)
	if clean == "" || clean == "." || !filepath.IsAbs(clean) {
		return false
	}
	volume := filepath.VolumeName(clean)
	rest := strings.TrimPrefix(clean[len(volume):], string(filepath.Separator))
	cur := volume + string(filepath.Separator)

	// The root component itself must be present, root-owned, and
	// non-writable; an unexpected failure there is never admitted.
	info, err := lstat(cur)
	if err != nil || !rootOwnedNonWritable(info) {
		return false
	}
	if rest == "" {
		return true
	}
	for _, component := range strings.Split(rest, string(filepath.Separator)) {
		if component == "" {
			continue
		}
		cur = filepath.Join(cur, component)
		info, err := lstat(cur)
		if err == nil {
			if !rootOwnedNonWritable(info) {
				return false
			}
			continue
		}
		if errors.Is(err, syscall.ENOTDIR) {
			return false
		}
		if errors.Is(err, syscall.ENOENT) || os.IsNotExist(err) {
			// Every existing ancestor was already admitted (root-owned and
			// non-writable), so a non-root user cannot create this missing
			// component or any of its descendants.
			return true
		}
		return false
	}
	return true
}

func rootOwnedNonWritable(info os.FileInfo) bool {
	if info == nil || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	if st.Uid != 0 {
		return false
	}
	return info.Mode().Perm()&0o022 == 0
}

func aurCacheOperation(op string) string {
	switch op {
	case "aur.search", "aur.info":
		return op
	case "search":
		return "aur.search"
	case "info":
		return "aur.info"
	default:
		return "aur.search"
	}
}

// mapCacheLibraryError defensively maps typed cache/AUR-cache errors surfaced
// outside the dedicated handlers. It never preempts the existing AUR meta,
// repair, or external-source mappings, and it never includes raw causes,
// query terms, targets, or filesystem content.
func mapCacheLibraryError(err error) *appFailure {
	if err == nil {
		return nil
	}
	var am *aurmeta.Error
	if errors.As(err, &am) {
		return nil
	}
	var rep *repair.Error
	if errors.As(err, &rep) {
		return nil
	}
	var ext *externalsource.Error
	if errors.As(err, &ext) {
		return nil
	}
	var cm *cachemanage.Error
	if errors.As(err, &cm) && cm != nil {
		return mapCacheManageError(cm)
	}
	var ac *aurcache.Error
	if errors.As(err, &ac) && ac != nil {
		return mapAURCacheError(ac)
	}
	var cr *cacherefs.Error
	if errors.As(err, &cr) && cr != nil {
		return mapCacheRefsError(cr)
	}
	var busy *locks.BusyError
	if errors.As(err, &busy) && busy != nil {
		return newFailure(
			errs.CodeEnvironmentLockBusy,
			"pscku lock is busy",
			"wait for the concurrent pscku operation to finish and retry",
			map[string]any{"reason": "lock_busy"},
			errs.ExitConfig)
	}
	var unavail *locks.UnavailableError
	if errors.As(err, &unavail) && unavail != nil {
		return newFailure(
			errs.CodeEnvironmentPermission,
			"pscku lock path is unavailable or unsafe",
			"ensure the configured private directory is owned by your user and is not a symlink",
			map[string]any{"reason": "lock_unavailable"},
			errs.ExitConfig)
	}
	return nil
}

func mapAURCacheError(e *aurcache.Error) *appFailure {
	if e == nil {
		return nil
	}
	code := e.Code
	if !errs.IsCanonicalCode(code) {
		code = errs.CodeRuntimeError
	}
	op := aurCacheOperation(e.Operation)
	reason := boundedAURReason(e.Reason)
	details := map[string]any{"operation": op}
	if reason != "" {
		details["reason"] = reason
	}
	switch code {
	case errs.CodeCacheLimit:
		limit := boundedAURReason(e.Limit)
		limitDetails := map[string]any{
			"operation":      op,
			"limit":          limit,
			"cap_bytes":      int64(e.CapBytes),
			"required_bytes": int64(e.RequiredBytes),
		}
		return newFailure(
			errs.CodeCacheLimit,
			"AUR metadata cache limit exceeded",
			"reduce the AUR query or prune disposable AUR cache entries before retrying",
			limitDetails,
			errs.ExitRuntime)
	case errs.CodeOfflineMetadataUnavailable:
		return newFailure(
			code,
			"AUR metadata cache is unavailable offline",
			"run without --offline to fetch AUR metadata",
			map[string]any{"operation": op, "offline": true},
			errs.ExitConfig)
	case errs.CodeEnvironmentPermission:
		return newFailure(
			code,
			"AUR metadata cache path is unsafe or inaccessible",
			"ensure the disposable AUR cache directory is private and owned by your user; symlinks, foreign ownership, and non-private modes are refused",
			details, errs.ExitConfig)
	case errs.CodeEnvironmentLockBusy:
		return newFailure(
			code,
			"AUR metadata cache lock is busy",
			"wait for the concurrent pscku cache operation to finish and retry",
			details, errs.ExitConfig)
	case errs.CodeEnvironmentStateUnavailable:
		return newFailure(
			code,
			"AUR metadata cache directory is unavailable",
			"ensure HOME or XDG_CACHE_HOME is set to a private absolute path",
			details, errs.ExitConfig)
	case errs.CodeIOError:
		return newFailure(
			code,
			"AUR metadata cache operation failed",
			"check disposable cache filesystem availability and retry",
			details, errs.ExitRuntime)
	case errs.CodeCacheCorrupt:
		return newFailure(
			code,
			"AUR metadata cache content is corrupt",
			"run pscku cache verify or prune the disposable AUR cache",
			details, errs.ExitRuntime)
	case errs.CodeCancelled:
		return newFailure(
			code,
			"AUR metadata operation was cancelled",
			"",
			details, errs.ExitPolicy)
	case errs.CodeUpstreamFailed:
		return newFailure(
			code,
			"AUR upstream metadata request failed",
			"retry when the AUR upstream is reachable",
			details, errs.ExitRuntime)
	case errs.CodeUsageInvalidArgument:
		return newFailure(
			code,
			"AUR metadata cache request is invalid",
			"supply valid AUR search terms or package targets",
			details, errs.ExitUsage)
	default:
		return newFailure(
			errs.CodeRuntimeError,
			"AUR metadata cache operation failed",
			"",
			details, errs.ExitRuntime)
	}
}

func mapCacheManageError(e *cachemanage.Error) *appFailure {
	if e == nil {
		return nil
	}
	code := e.Code
	if !errs.IsCanonicalCode(code) {
		code = errs.CodeRuntimeError
	}
	details := e.Details()
	message := "cache operation failed"
	hint := ""
	exit := errs.ExitForCode(code)
	switch code {
	case errs.CodeCacheCorrupt:
		if e.Operation == "cache.prune" {
			message = "cache prune failed: cache scan could not complete safely"
			hint = "repair or remove unsafe/corrupt disposable cache content and retry; no state was modified"
		} else {
			message = "cache verification failed: cache content is corrupt or unsafe"
			hint = "inspect bounded findings with --verbose and repair or prune the disposable cache"
		}
	case errs.CodeCacheLimit:
		message = "cache operation exceeded a fixed limit"
		hint = "reduce disposable cache content and retry"
		exit = errs.ExitRuntime
	case errs.CodeEnvironmentPermission:
		message = "cache path is unsafe or inaccessible"
		hint = "ensure the configured cache and state paths are private directories owned by your user"
		exit = errs.ExitConfig
	case errs.CodeEnvironmentLockBusy:
		message = "cache lock is busy"
		hint = "wait for the concurrent pscku operation to finish and retry"
		exit = errs.ExitConfig
	case errs.CodeEnvironmentStateUnavailable:
		message = "required pscku cache or state directory is unavailable"
		hint = "ensure HOME or the XDG base directories are set to private absolute paths"
		exit = errs.ExitConfig
	case errs.CodeIOError:
		message = "cache operation failed"
		hint = "check disposable cache filesystem availability and retry"
		exit = errs.ExitRuntime
	case errs.CodeStateCorrupt:
		message = "durable pscku state is corrupt"
		hint = "inspect durable pscku state; cache maintenance never rewrites corrupt state"
		exit = errs.ExitRuntime
	case errs.CodeCancelled:
		message = "cache operation was cancelled"
		exit = errs.ExitPolicy
	case errs.CodeUsageInvalidArgument:
		message = "invalid cache operation argument"
		exit = errs.ExitUsage
	default:
		code = errs.CodeRuntimeError
		exit = errs.ExitRuntime
	}
	return newFailure(code, message, hint, details, exit)
}

func mapCacheRefsError(e *cacherefs.Error) *appFailure {
	if e == nil {
		return nil
	}
	code := e.Code
	if !errs.IsCanonicalCode(code) {
		code = errs.CodeRuntimeError
	}
	details := map[string]any{}
	if e.Operation != "" {
		details["operation"] = boundedAURReason(e.Operation)
	}
	if e.Reason != "" {
		details["reason"] = boundedAURReason(e.Reason)
	}
	message := "durable pscku state reference snapshot failed"
	hint := ""
	exit := errs.ExitForCode(code)
	switch code {
	case errs.CodeStateCorrupt:
		message = "durable pscku state is corrupt"
		hint = "inspect durable pscku state; cache maintenance never rewrites corrupt state"
		exit = errs.ExitRuntime
	case errs.CodeIOError:
		message = "durable pscku state reference snapshot failed"
		hint = "check durable state filesystem availability and retry"
		exit = errs.ExitRuntime
	case errs.CodeEnvironmentLockBusy:
		message = "durable pscku state lock is busy"
		hint = "wait for the concurrent pscku operation to finish and retry"
		exit = errs.ExitConfig
	case errs.CodeEnvironmentPermission:
		message = "durable pscku state path is unsafe or inaccessible"
		hint = "ensure the durable state directory is a private directory owned by your user"
		exit = errs.ExitConfig
	case errs.CodeEnvironmentStateUnavailable:
		message = "required pscku state directory is unavailable"
		hint = "ensure HOME or XDG_STATE_HOME is set to a private absolute path"
		exit = errs.ExitConfig
	case errs.CodeCancelled:
		message = "durable pscku state reference snapshot was cancelled"
		exit = errs.ExitPolicy
	default:
		code = errs.CodeRuntimeError
		message = "durable pscku state reference snapshot failed"
		exit = errs.ExitRuntime
	}
	return newFailure(code, message, hint, details, exit)
}

func mapCLIError(err *cliargs.Error) *appFailure {
	if err == nil {
		return newFailure(errs.CodeRuntimeError, "an unexpected internal error occurred", "", nil, errs.ExitRuntime)
	}
	details := cloneDetails(err.Details)
	return newFailure(err.Code, err.Message, err.Hint, details, err.ExitCode)
}

func cloneDetails(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// mapError converts any error from the verified packages or process boundary
// into a deterministic canonical failure without echoing raw child output,
// environment data, or credentials.
func mapError(err error) *appFailure {
	if err == nil {
		return nil
	}
	var cliErr *cliargs.Error
	if errors.As(err, &cliErr) {
		return mapCLIError(cliErr)
	}
	var errsErr *errs.Error
	if errors.As(err, &errsErr) {
		return &appFailure{
			err: jsonout.Error{
				Code:    errsErr.Code,
				Message: errsErr.Message,
				Details: cloneDetails(errsErr.Details),
				Hint:    errsErr.Hint,
			},
			exit: errs.ExitCode(errsErr),
		}
	}
	if fail := mapLogsError(err); fail != nil {
		return fail
	}
	if fail := mapCacheLibraryError(err); fail != nil {
		return fail
	}
	var aurMetaErr *aurmeta.Error
	if errors.As(err, &aurMetaErr) && aurMetaErr != nil && aurMetaErr.ErrorCode != errs.CodeCancelled &&
		(errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return newFailure(errs.CodeCancelled, "operation was canceled", "", nil, errs.ExitPolicy)
	}
	if fail := mapAURError(err); fail != nil {
		return fail
	}
	if fail := mapExternalError(err); fail != nil {
		return fail
	}
	if fail := mapPlannerError(err); fail != nil {
		return fail
	}
	var cfgErr *config.Error
	if errors.As(err, &cfgErr) {
		details := map[string]any{}
		if cfgErr.Path != "" {
			details["field"] = cfgErr.Path
		}
		if cfgErr.Source != "" {
			details["source"] = cfgErr.Source
		}
		code := cfgErr.Code
		if code == "" {
			code = errs.CodeConfigUnreadable
		}
		return newFailure(code, cfgErr.Message, cfgErr.Hint, details, errs.ExitForCode(code))
	}
	var regErr *sourceregistry.Error
	if errors.As(err, &regErr) {
		code := regErr.Code()
		message := registryMessage(code)
		return newFailure(code, message, registryHint(code), nil, regErr.ExitCode())
	}
	var krErr *keyring.Error
	if errors.As(err, &krErr) {
		return newFailure(
			errs.CodeVerificationFailed,
			"source key material validation failed",
			"supply a valid explicit public key file matching every --fingerprint; secret/private keys, malformed, missing, expired, or revoked keys are refused",
			map[string]any{"reason": keyringFailureReason(krErr)},
			errs.ExitPolicy)
	}
	var repErr *repair.Error
	if errors.As(err, &repErr) {
		msg := repErr.Message
		if msg == "" {
			msg = "repair operation failed"
		}
		return newFailure(repErr.Code, msg, "", nil, repErr.ExitCode)
	}
	var ttyErr *tty.Error
	if errors.As(err, &ttyErr) {
		code := string(ttyErr.Code)
		if code == "" {
			code = errs.CodeCancelled
		}
		msg := ttyErrorMessage(code)
		hint := ""
		if code == errs.CodeConsentRequired || code == errs.CodeReviewRequired {
			hint = "run on an interactive TTY without --no-input and type the requested confirmation explicitly"
		}
		details := map[string]any{}
		if ttyErr.Reason != "" {
			details["reason"] = ttyErr.Reason
		}
		return newFailure(code, msg, hint, details, errs.ExitForCode(code))
	}
	var opErr *opsjournal.Error
	if errors.As(err, &opErr) {
		code := string(opErr.Code)
		if !errs.IsCanonicalCode(code) {
			code = errs.CodeRuntimeError
		}
		message := "durable pscku state operation failed"
		if code == errs.CodeStateUnresolvedOperation {
			message = "prior unresolved operations require explicit repair acknowledgment/resolution"
		}
		return newFailure(code, message, "", nil, errs.ExitForCode(code))
	}
	var elevErr *elevation.Error
	if errors.As(err, &elevErr) {
		code := elevErr.Code
		if code == "" {
			code = errs.CodeElevationUnavailable
		}
		exit := elevErr.Exit
		if exit == 0 {
			exit = errs.ExitForCode(code)
		}
		details := map[string]any{}
		if elevErr.ProcessExit != 0 {
			details["helper_exit_code"] = elevErr.ProcessExit
		}
		return newFailure(code, elevationErrorMessage(code), "", details, exit)
	}
	if fail := mapOfficialSearchError(err); fail != nil {
		return fail
	}
	if errors.Is(err, paths.ErrStateUnavailable) || errors.Is(err, paths.ErrConfigUnavailable) || errors.Is(err, paths.ErrCacheUnavailable) {
		return newFailure(errs.CodeEnvironmentStateUnavailable, "required pscku state/config/cache directory is unavailable", "ensure HOME or the XDG base directories are set to private absolute paths", nil, errs.ExitConfig)
	}
	if errors.Is(err, paths.ErrInvalidOffline) {
		return newFailure(errs.CodeConfigEnvValue, "invalid PSCKU_OFFLINE value", "use true, false, 1, or 0", nil, errs.ExitConfig)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return newFailure(errs.CodeCancelled, "operation was canceled", "", nil, errs.ExitPolicy)
	}
	return newFailure(errs.CodeRuntimeError, "an unexpected internal error occurred", "", nil, errs.ExitRuntime)
}

// mapPlannerError is assigned by mutate.go during package initialization.
var mapPlannerError = func(err error) *appFailure { return nil }

func hintFromDetails(details map[string]any) string {
	if h, ok := details["hint"].(string); ok {
		return h
	}
	return ""
}

func registryMessage(code string) string {
	switch code {
	case errs.CodeSourceExists:
		return "the configured source already exists"
	case errs.CodeSourceNotFound:
		return "the requested source was not found"
	case errs.CodePolicySourceUnsupported:
		return "the source kind is recognized but unsupported in v1"
	case errs.CodeUsageInvalidArgument:
		return "invalid source registry argument"
	case errs.CodeConfigSyntax, errs.CodeConfigDuplicateKey, errs.CodeConfigUnknownKey,
		errs.CodeConfigLimit, errs.CodeConfigRange, errs.CodeConfigType,
		errs.CodeConfigSchemaMissing, errs.CodeConfigSchemaUnsupported:
		return "the source registry is invalid or corrupt"
	case errs.CodeConfigUnreadable, errs.CodeConfigPermission:
		return "the source registry is unreadable or has unsafe permissions"
	case errs.CodeIOError:
		return "the source registry could not be persisted"
	default:
		return "source registry operation failed"
	}
}

func registryHint(code string) string {
	switch code {
	case errs.CodeSourceExists:
		return "choose a different source id or remove the existing entry first"
	case errs.CodeSourceNotFound:
		return "run 'pscku source list' to see configured source ids"
	case errs.CodePolicySourceUnsupported:
		return "v1 accepts only signed manifest sources with at least one fingerprint"
	}
	return ""
}

func keyringFailureReason(err *keyring.Error) string {
	switch {
	case errors.Is(err, keyring.ErrFingerprintMismatch):
		return "fingerprint_mismatch"
	case errors.Is(err, keyring.ErrSecretKey):
		return "secret_key_rejected"
	case errors.Is(err, keyring.ErrMalformedKey), errors.Is(err, keyring.ErrInvalidKey):
		return "malformed_key"
	case errors.Is(err, keyring.ErrExpiredKey):
		return "expired_key"
	case errors.Is(err, keyring.ErrRevokedKey):
		return "revoked_key"
	case errors.Is(err, keyring.ErrDisabledKey):
		return "disabled_key"
	case errors.Is(err, keyring.ErrKeyringNotFound):
		return "keyring_not_found"
	case errors.Is(err, keyring.ErrKeyFileTooLarge), errors.Is(err, keyring.ErrKeyFileTooMany):
		return "key_file_limit"
	case errors.Is(err, keyring.ErrSymlink), errors.Is(err, keyring.ErrInsecurePath):
		return "insecure_key_material_path"
	case errors.Is(err, keyring.ErrNoRunner):
		return "keyring_runner_unavailable"
	default:
		return "key_verification_failed"
	}
}

func ttyErrorMessage(code string) string {
	switch code {
	case errs.CodeConsentRequired:
		return "interactive confirmation on a TTY is required"
	case errs.CodeCancelled:
		return "operation was cancelled"
	case errs.CodeReviewRequired:
		return "interactive AUR review approval is required"
	case errs.CodeChoiceRequired:
		return "an interactive provider choice is required"
	case errs.CodePolicyUnattendedUnsupported:
		return "non-interactive package mutations are not supported in v1"
	default:
		return "interactive prompt could not be completed"
	}
}

func elevationErrorMessage(code string) string {
	switch code {
	case errs.CodeHelperRejected:
		return "the privileged helper rejected the request"
	case errs.CodeElevationDenied:
		return "system elevation authentication or policy denied the request"
	case errs.CodeElevationUnavailable:
		return "the fixed pscku helper or system elevator is unavailable"
	case errs.CodePolicyUnattendedUnsupported:
		return "an interactive TTY is required for elevation"
	case errs.CodePolicyRootExecutionDenied:
		return "refusing to elevate from a root pscku process"
	case errs.CodeCancelled:
		return "elevation was cancelled"
	case errs.CodeTransactionFailed:
		return "package transaction failed"
	case errs.CodeEnvironmentLockBusy:
		return "package manager or helper is busy"
	default:
		return "elevation failed"
	}
}

func mapOfficialSearchError(err error) *appFailure {
	if err == nil {
		return nil
	}
	var notFound *officialsearch.PackageNotFoundError
	if errors.As(err, &notFound) {
		details := map[string]any{}
		if len(notFound.Targets) > 0 {
			details["targets"] = append([]string(nil), notFound.Targets...)
		}
		return newFailure(errs.CodePackageNotFound, "one or more requested official package targets were not found", "verify package and repository names", details, errs.ExitNotFound)
	}
	if errors.Is(err, officialsearch.ErrInvalidTarget) {
		return newFailure(errs.CodeUsageInvalidTarget, "invalid package target", "supply a valid package name or repo/name target", nil, errs.ExitUsage)
	}
	if errors.Is(err, officialsearch.ErrInvalidArgument) {
		return newFailure(errs.CodeUsageInvalidArgument, "invalid search query or argument", "supply valid literal search terms and package targets", nil, errs.ExitUsage)
	}
	if errors.Is(err, officialsearch.ErrRunnerRequired) {
		return newFailure(errs.CodeEnvironmentMissingTool, "official package query runner is not configured", "use RunMain or inject a pacman runner", nil, errs.ExitConfig)
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, exec.ErrNotFound) {
		return newFailure(errs.CodeEnvironmentMissingTool, "required pacman executable was not found", "install pacman or ensure it is available on the system", nil, errs.ExitConfig)
	}
	if errors.Is(err, officialsearch.ErrInvalidOutput) {
		return newFailure(errs.CodeRuntimeError, "official package query returned malformed output", "verify the local pacman installation and locale", nil, errs.ExitRuntime)
	}
	var cmdErr *officialsearch.CommandError
	if errors.As(err, &cmdErr) {
		details := map[string]any{}
		if cmdErr.ExitCode != 0 {
			details["exit_code"] = cmdErr.ExitCode
		}
		return newFailure(errs.CodeRuntimeError, "official package query failed", "check that pacman and its local databases are available", details, errs.ExitRuntime)
	}
	if errors.Is(err, officialsearch.ErrCommandFailed) {
		return newFailure(errs.CodeRuntimeError, "official package query failed", "check that pacman and its local databases are available", nil, errs.ExitRuntime)
	}
	return nil
}

func (a *App) now() time.Time {
	if a.deps.Now != nil {
		return a.deps.Now()
	}
	return time.Now()
}

func (a *App) loadPacmanConfig() (*pacmanconf.Config, error) {
	if a.deps.PacmanConfig != nil {
		return a.deps.PacmanConfig, nil
	}
	if a.deps.LoadPacmanConfig != nil {
		return a.deps.LoadPacmanConfig()
	}
	return pacmanconf.Load("/etc/pacman.conf")
}

func cloneSyncDB(in map[string]officialsearch.SyncDBMetadata) map[string]officialsearch.SyncDBMetadata {
	if in == nil {
		return nil
	}
	out := make(map[string]officialsearch.SyncDBMetadata, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
