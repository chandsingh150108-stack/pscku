// Package cliargs implements the pure pscku v0.1 command-line grammar,
// option metadata, applicability matrix, and help-topic resolution defined by
// docs/design/cli-contract.md Sections 2-4, 4.3, and 3.12.
//
// The package is deliberately pure: it examines only the argv slice supplied
// by the caller. It performs no environment, configuration, filesystem,
// network, or terminal access, and it never consults the process state. Bare
// invocation handling that depends on terminal detection is provided by
// ResolveBare/ParseWithTerminals, which accept the terminal booleans as
// arguments.
//
// Validation order is deterministic:
//
//  1. argv token syntax, option value syntax, and command-path recognition;
//  2. help/version short-circuits once a valid command path is known;
//  3. repeated-option and cross-option conflicts (usage.conflict);
//  4. pre-config policy exceptions (--source external|aur on a mutating
//     command and --kind pacman-repo);
//  5. command/option applicability (usage.unsupported_flag), including
//     --root combined with --orphans on remove;
//  6. required option dependencies and option-level required options
//     (usage.missing_argument), including orphan-only options requiring
//     --orphans on remove.
//
// No operand target or --keep value validation (Section 5 / v0.5 step 9) is
// performed here; operands, raw --keep occurrences, and their argument/value
// indexes are returned verbatim for the caller's validation layer.
package cliargs

import (
	"fmt"
	"sort"
	"strings"
)

// Stable CLI error codes used by this package.
const (
	CodeNoCommand               = "usage.no_command"
	CodeUnknownCommand          = "usage.unknown_command"
	CodeUnknownFlag             = "usage.unknown_flag"
	CodeMissingArgument         = "usage.missing_argument"
	CodeInvalidArgument         = "usage.invalid_argument"
	CodeInvalidTarget           = "usage.invalid_target"
	CodeConflict                = "usage.conflict"
	CodeUnsupportedFlag         = "usage.unsupported_flag"
	CodePolicySourceUnsupported = "policy.source_unsupported"
)

// Stable CLI exit statuses used by this package's errors.
const (
	ExitSuccess = 0
	ExitUsage   = 2
	ExitPolicy  = 5
)

// Error is a typed CLI-contract error. ExitCode is the stable process exit
// status associated with Code; JSON records whether --json was recognized by
// the argv pre-scan before parsing failed.
type Error struct {
	Code     string
	Message  string
	Hint     string
	ExitCode int
	Details  map[string]any
	JSON     bool
}

// Error implements the error interface. Details and hints are intentionally
// omitted from Error() to keep human diagnostic formatting caller-controlled
// and deterministic.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.Code + ": " + e.Message
}

// IsUsage reports whether the error belongs to the CLI usage family.
func (e *Error) IsUsage() bool {
	return e != nil && e.ExitCode == ExitUsage
}

func usageError(code, message, hint string, details map[string]any) *Error {
	if details == nil {
		details = map[string]any{}
	}
	return &Error{
		Code:     code,
		Message:  message,
		Hint:     hint,
		ExitCode: ExitUsage,
		Details:  details,
	}
}

func policyError(code, message, hint string, details map[string]any) *Error {
	if details == nil {
		details = map[string]any{}
	}
	return &Error{
		Code:     code,
		Message:  message,
		Hint:     hint,
		ExitCode: ExitPolicy,
		Details:  details,
	}
}

// Outcome identifies what the caller should do after a successful Parse.
type Outcome string

const (
	// OutcomeExecute means the invocation selected a normal command.
	OutcomeExecute Outcome = "execute"
	// OutcomeHelp means a help response (root, group, or command) was resolved.
	OutcomeHelp Outcome = "help"
	// OutcomeVersion means version information should be printed.
	OutcomeVersion Outcome = "version"
	// OutcomeBare means argv was empty. The caller must consult terminal
	// state before deciding between concise help and usage.no_command; see
	// ResolveBare and ParseWithTerminals.
	OutcomeBare Outcome = "bare"
)

// HelpKind identifies the level of a resolved help topic.
type HelpKind string

const (
	HelpRoot    HelpKind = "root"
	HelpGroup   HelpKind = "group"
	HelpCommand HelpKind = "command"
)

// HelpTopic is a resolved help request. Topic is the canonical dotted command
// path, group path, or "pscku" at the root.
type HelpTopic struct {
	Topic string
	Path  []string
	Kind  HelpKind
	Text  string
}

// Options holds the parsed option values. Boolean options are true when
// present. Value options have a corresponding Set boolean so an empty string
// is never ambiguous.
type Options struct {
	Help    bool
	Version bool
	JSON    bool

	Color    string
	ColorSet bool
	NoColor  bool

	Quiet   bool
	Verbose bool
	NoInput bool

	Config     string
	ConfigSet  bool
	NoConfig   bool
	Profile    string
	ProfileSet bool

	Offline bool
	Root    string
	RootSet bool

	DryRun     bool
	Yes        bool
	PlanDigest string
	DigestSet  bool

	Source    string
	SourceSet bool

	Kind    string
	KindSet bool

	Fingerprints   []string
	AllowedOrigins []string
	KeyFiles       []string

	Commit    string
	CommitSet bool

	AllowNetwork bool

	Checkpoint           bool
	Quarantine           bool
	ReleasePins          bool
	CacheMaintenance     bool
	AcknowledgeOperation string
	AcknowledgeSet       bool
	Resolution           string
	ResolutionSet        bool

	// Orphan-mode options (v0.5 remove --orphans).
	Orphans         bool
	IncludeForeign  bool
	IncludeOptional bool
	// Keep retains the raw --keep values in occurrence order, including
	// duplicates and values that fail package-name validation or raw bounds.
	// Step-9 validation, deduplication, and caps belong to the caller.
	Keep []string

	// Occurrences retains one record per recognized option occurrence in argv
	// order with argument/value index metadata for later validation steps.
	Occurrences []OptionOccurrence
	// KeepArguments retains raw --keep occurrences with their 1-based value
	// occurrence indexes before deduplication or bounds validation.
	KeepArguments []KeepArgument
}

// OptionOccurrence records one recognized option occurrence together with the
// 1-based argv indexes needed by caller validation steps.
type OptionOccurrence struct {
	Name  string
	Value string
	// ArgumentIndex is the 1-based argv index of the option token.
	ArgumentIndex int
	// ValueIndex is the 1-based ordinal among occurrences of this option
	// (1 for the first occurrence, 2 for the second, and so on).
	ValueIndex int
	// ValueArgumentIndex is the 1-based argv index of a separate-form value
	// token; it is 0 when the value was attached with '=' or the option is a
	// flag.
	ValueArgumentIndex int
}

// KeepArgument records one raw --keep occurrence. ValueIndex is the 1-based
// keep occurrence used in usage.invalid_target details; ArgumentIndex is the
// 1-based argv index of the --keep token; ValueArgumentIndex is the 1-based
// argv index of a separate value token (0 when supplied with '=').
type KeepArgument struct {
	Value              string
	ValueIndex         int
	ArgumentIndex      int
	ValueArgumentIndex int
}

// EffectiveColor returns the effective color mode touched by CLI option
// parsing only. --no-color behaves as --color=never and wins over --color=auto;
// --color=always combined with --no-color is rejected during parsing.
func (o Options) EffectiveColor() string {
	if o.NoColor {
		return "never"
	}
	if o.ColorSet {
		return o.Color
	}
	return "auto"
}

// EffectiveSource returns the effective --source value, defaulting to auto.
func (o Options) EffectiveSource() string {
	if o.SourceSet {
		return o.Source
	}
	return "auto"
}

// EffectiveKind returns the effective --kind value, defaulting to manifest.
func (o Options) EffectiveKind() string {
	if o.KindSet {
		return o.Kind
	}
	return "manifest"
}

// Result is the pure parse result. On error, Result is still non-nil and
// carries the pre-scanned JSON flag, any recognized command path, and any
// valid options seen so the caller can build a JSON envelope.
type Result struct {
	Outcome     Outcome
	Bare        bool
	CommandPath []string
	Command     string
	IsGroup     bool
	Options     Options
	Operands    []string
	// OperandIndexes holds the 1-based argv argument index for each operand in
	// Operands order so callers can emit exact argument_index details.
	OperandIndexes []int
	Help           *HelpTopic
	Terminated     bool
}

// JSONRequested reports whether --json was recognized by the argv pre-scan.
func (r *Result) JSONRequested() bool {
	return r != nil && r.Options.JSON
}

// OptionArity tells whether an option takes a value.
type OptionArity int

const (
	OptionFlag OptionArity = iota
	OptionValue
)

func (a OptionArity) String() string {
	if a == OptionValue {
		return "value"
	}
	return "flag"
}

// OptionSpec is exported command-line option metadata.
type OptionSpec struct {
	Name              string
	Short             string
	Arity             OptionArity
	Repeatable        bool
	ValueName         string
	AllowedValues     []string
	Default           string
	RejectLeadingDash bool
	Description       string
}

func (s OptionSpec) clone() OptionSpec {
	out := s
	if s.AllowedValues != nil {
		out.AllowedValues = append([]string(nil), s.AllowedValues...)
	}
	return out
}

func (s OptionSpec) displayName() string {
	if s.Short != "" {
		return s.Short + ", " + s.Name
	}
	return s.Name
}

func (s OptionSpec) usageLabel() string {
	label := s.Name
	if s.Arity == OptionValue {
		valueName := s.ValueName
		if valueName == "" {
			valueName = "<value>"
		}
		label += " " + valueName
	}
	if s.Repeatable {
		label += " (repeatable)"
	}
	return label
}

// CommandSpec is exported command metadata.
type CommandSpec struct {
	Path     []string
	Name     string
	Dotted   string
	Group    string
	Summary  string
	Usage    string
	Operands string
	Mutating bool
}

func (s CommandSpec) clone() CommandSpec {
	out := s
	if s.Path != nil {
		out.Path = append([]string(nil), s.Path...)
	}
	return out
}

// GroupSpec is exported command-group metadata.
type GroupSpec struct {
	Name        string
	Summary     string
	Subcommands []string
}

func (s GroupSpec) clone() GroupSpec {
	out := s
	if s.Subcommands != nil {
		out.Subcommands = append([]string(nil), s.Subcommands...)
	}
	return out
}

// Applicability describes how a known option relates to a command.
type Applicability int

const (
	ApplicabilityUnknown Applicability = iota
	ApplicabilityAllowed
	// ApplicabilityIgnored is used for operational options accepted and
	// ignored by the help and version commands.
	ApplicabilityIgnored
	ApplicabilityUnsupported
	// ApplicabilitySourceOnMutation marks --source on install/remove/upgrade:
	// external/aur is a pre-config policy refusal and other values are an
	// unsupported flag.
	ApplicabilitySourceOnMutation
)

func (a Applicability) String() string {
	switch a {
	case ApplicabilityAllowed:
		return "allowed"
	case ApplicabilityIgnored:
		return "ignored"
	case ApplicabilityUnsupported:
		return "unsupported"
	case ApplicabilitySourceOnMutation:
		return "source_on_mutation"
	default:
		return "unknown"
	}
}

var optionSpecs = []OptionSpec{
	{
		Name:        "--help",
		Short:       "-h",
		Arity:       OptionFlag,
		Description: "Show help for the selected root, group, or command without loading configuration.",
	},
	{
		Name:        "--version",
		Arity:       OptionFlag,
		Description: "Print version information and exit without loading configuration.",
	},
	{
		Name:        "--json",
		Arity:       OptionFlag,
		Description: "Emit one pscku.output.v1 JSON envelope on stdout; disables color, progress, and pager.",
	},
	{
		Name:          "--color",
		Arity:         OptionValue,
		ValueName:     "<auto|always|never>",
		AllowedValues: []string{"auto", "always", "never"},
		Default:       "auto",
		Description:   "Control ANSI color for human output.",
	},
	{
		Name:        "--no-color",
		Arity:       OptionFlag,
		Description: "Equivalent to --color=never; conflicts with --color=always.",
	},
	{
		Name:        "--quiet",
		Arity:       OptionFlag,
		Description: "Suppress non-essential human progress and chatter; conflicts with --verbose.",
	},
	{
		Name:        "--verbose",
		Arity:       OptionFlag,
		Description: "Add diagnostics on stderr only; conflicts with --quiet.",
	},
	{
		Name:        "--no-input",
		Arity:       OptionFlag,
		Description: "Disable every prompt, including confirmation, choice, review, and elevation prompts.",
	},
	{
		Name:              "--config",
		Arity:             OptionValue,
		ValueName:         "<path>",
		RejectLeadingDash: true,
		Description:       "Use only this configuration file and its includes; conflicts with --no-config.",
	},
	{
		Name:        "--no-config",
		Arity:       OptionFlag,
		Description: "Disable configuration discovery, PSCKU_CONFIG/PSCKU_PROFILE, profiles, and the source registry.",
	},
	{
		Name:              "--profile",
		Arity:             OptionValue,
		ValueName:         "<name>",
		RejectLeadingDash: true,
		Description:       "Select a named configuration profile; conflicts with --no-config.",
	},
	{
		Name:        "--offline",
		Arity:       OptionFlag,
		Description: "Make no network attempts; uses verified cached metadata for read-only queries.",
	},
	{
		Name:              "--root",
		Arity:             OptionValue,
		ValueName:         "<path>",
		RejectLeadingDash: true,
		Description:       "Select an unprivileged read-only alternate package root.",
	},
	{
		Name:        "--dry-run",
		Arity:       OptionFlag,
		Description: "Produce a read-only preview without confirmation, elevation, or durable mutation.",
	},
	{
		Name:        "--yes",
		Arity:       OptionFlag,
		Description: "Suppress pscku's confirmation prompt for a resolved, revalidated plan on an interactive TTY.",
	},
	{
		Name:              "--plan-digest",
		Arity:             OptionValue,
		ValueName:         "<sha256:64-hex>",
		RejectLeadingDash: true,
		Description:       "Bind execution or dry-run comparison to a prior plan_digest.",
	},
	{
		Name:        "--orphans",
		Arity:       OptionFlag,
		Description: "Select the protected-root orphan cleanup mode on remove; takes zero operands and rejects --root.",
	},
	{
		Name:        "--include-foreign",
		Arity:       OptionFlag,
		Description: "Allow removal of foreign packages as an orphan-only opt-in; requires --orphans.",
	},
	{
		Name:        "--include-optional",
		Arity:       OptionFlag,
		Description: "Allow removal of optional dependencies as an orphan-only opt-in; requires --orphans.",
	},
	{
		Name:              "--keep",
		Arity:             OptionValue,
		Repeatable:        true,
		ValueName:         "<pkg>",
		RejectLeadingDash: true,
		Description:       "Protect exact installed package names as repeatable orphan-only roots; requires --orphans.",
	},
	{
		Name:          "--source",
		Arity:         OptionValue,
		ValueName:     "<auto|official|external|aur>",
		AllowedValues: []string{"auto", "official", "external", "aur"},
		Default:       "auto",
		Description:   "Restrict read-only search/info source selection; unsupported on mutations.",
	},
	{
		Name:          "--kind",
		Arity:         OptionValue,
		ValueName:     "<manifest>",
		AllowedValues: []string{"manifest"},
		Default:       "manifest",
		Description:   "Select the external-source format for source add; pacman-repo is recognized but unsupported in v1.",
	},
	{
		Name:        "--fingerprint",
		Arity:       OptionValue,
		Repeatable:  true,
		ValueName:   "<40-or-64-hex>",
		Description: "Trusted full OpenPGP fingerprint for source add; required at least once; normalized uppercase.",
	},
	{
		Name:        "--allowed-origin",
		Arity:       OptionValue,
		Repeatable:  true,
		ValueName:   "<https-origin>",
		Description: "Optional exact HTTPS origin allowed for source artifacts.",
	},
	{
		Name:              "--key-file",
		Arity:             OptionValue,
		Repeatable:        true,
		ValueName:         "<path>",
		RejectLeadingDash: true,
		Description:       "Literal public-key file to import into the managed per-source keyring.",
	},
	{
		Name:        "--commit",
		Arity:       OptionValue,
		ValueName:   "<full-sha>",
		Description: "Pin AUR review/build to an exact full 40- or 64-lowercase-hex commit object.",
	},
	{
		Name:        "--allow-network",
		Arity:       OptionFlag,
		Description: "Request network for one aur build; requires explicit interactive TTY confirmation.",
	},
	{
		Name:        "--checkpoint",
		Arity:       OptionFlag,
		Description: "Repair action: rebuild a missing or stale checkpoint from the immutable event log.",
	},
	{
		Name:        "--quarantine",
		Arity:       OptionFlag,
		Description: "Repair action: quarantine corrupt pscku-owned state/journal files with a reason record.",
	},
	{
		Name:        "--release-pins",
		Arity:       OptionFlag,
		Description: "Repair action: release stale pscku pins/leases that are not referenced.",
	},
	{
		Name:        "--cache-maintenance",
		Arity:       OptionFlag,
		Description: "Repair action: maintain only pscku-owned cache temp/orphans/usage/quarantine.",
	},
	{
		Name:        "--acknowledge-operation",
		Arity:       OptionValue,
		ValueName:   "<operation-id>",
		Description: "Repair action: record operator acknowledgment for an unresolved operation; requires --resolution.",
	},
	{
		Name:          "--resolution",
		Arity:         OptionValue,
		ValueName:     "<no-change-verified|partial-accepted|administrator-will-repair>",
		AllowedValues: []string{"no-change-verified", "partial-accepted", "administrator-will-repair"},
		Description:   "Resolution recorded with --acknowledge-operation.",
	},
}

var commandSpecs = []CommandSpec{
	{
		Path:     []string{"search"},
		Name:     "search",
		Dotted:   "search",
		Summary:  "Search selected sources for packages",
		Usage:    "pscku search <term>... [options]",
		Operands: "<term>... (1-16 literal terms)",
	},
	{
		Path:     []string{"info"},
		Name:     "info",
		Dotted:   "info",
		Summary:  "Show metadata for package targets",
		Usage:    "pscku info <target>... [options]",
		Operands: "<target>... (one or more package targets)",
	},
	{
		Path:     []string{"install"},
		Name:     "install",
		Dotted:   "install",
		Summary:  "Plan or install official repository packages",
		Usage:    "pscku install <target>... [options]",
		Operands: "<target>... (one or more official package targets)",
		Mutating: true,
	},
	{
		Path:    []string{"remove"},
		Name:    "remove",
		Dotted:  "remove",
		Summary: "Plan or remove exact installed package names",
		Usage: "pscku remove <pkg>... [options]\n" +
			"pscku remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]... [options]",
		Operands: "<pkg>... (one or more exact installed package names; remove --orphans takes zero operands)",
		Mutating: true,
	},
	{
		Path:     []string{"upgrade"},
		Name:     "upgrade",
		Dotted:   "upgrade",
		Summary:  "Plan or perform a full official system upgrade",
		Usage:    "pscku upgrade [options]",
		Mutating: true,
	},
	{
		Path:    []string{"upgradeable"},
		Name:    "upgradeable",
		Dotted:  "upgradeable",
		Summary: "List available official upgrades from existing sync databases",
		Usage:   "pscku upgradeable [options]",
	},
	{
		Path:    []string{"list"},
		Name:    "list",
		Dotted:  "list",
		Summary: "List installed packages from the local package database",
		Usage:   "pscku list [options]",
	},
	{
		Path:     []string{"source", "add"},
		Name:     "add",
		Dotted:   "source.add",
		Group:    "source",
		Summary:  "Record an external source in the pscku source registry",
		Usage:    "pscku source add <id> <location> [options]",
		Operands: "<id> <location>",
		Mutating: true,
	},
	{
		Path:    []string{"source", "list"},
		Name:    "list",
		Dotted:  "source.list",
		Group:   "source",
		Summary: "List configured external sources in registry order",
		Usage:   "pscku source list [options]",
	},
	{
		Path:     []string{"source", "remove"},
		Name:     "remove",
		Dotted:   "source.remove",
		Group:    "source",
		Summary:  "Remove an external source and its rollback state after confirmation",
		Usage:    "pscku source remove <id> [options]",
		Operands: "<id>",
		Mutating: true,
	},
	{
		Path:     []string{"source", "enable"},
		Name:     "enable",
		Dotted:   "source.enable",
		Group:    "source",
		Summary:  "Enable a configured external source",
		Usage:    "pscku source enable <id> [options]",
		Operands: "<id>",
		Mutating: true,
	},
	{
		Path:     []string{"source", "disable"},
		Name:     "disable",
		Dotted:   "source.disable",
		Group:    "source",
		Summary:  "Disable a configured external source",
		Usage:    "pscku source disable <id> [options]",
		Operands: "<id>",
		Mutating: true,
	},
	{
		Path:     []string{"aur", "search"},
		Name:     "search",
		Dotted:   "aur.search",
		Group:    "aur",
		Summary:  "Search AUR package metadata",
		Usage:    "pscku aur search <query>... [options]",
		Operands: "<query>... (1-16 terms, each at least 2 characters)",
	},
	{
		Path:     []string{"aur", "info"},
		Name:     "info",
		Dotted:   "aur.info",
		Group:    "aur",
		Summary:  "Show exact AUR metadata for package bases",
		Usage:    "pscku aur info <pkgbase>... [options]",
		Operands: "<pkgbase>... (one or more AUR package names or bases)",
	},
	{
		Path:     []string{"aur", "review"},
		Name:     "review",
		Dotted:   "aur.review",
		Group:    "aur",
		Summary:  "Review files and diff for an AUR commit and record typed approval",
		Usage:    "pscku aur review <pkgbase> [options]",
		Operands: "<pkgbase>",
		Mutating: true,
	},
	{
		Path:     []string{"aur", "build"},
		Name:     "build",
		Dotted:   "aur.build",
		Group:    "aur",
		Summary:  "Build an approved AUR commit in the unprivileged bwrap sandbox",
		Usage:    "pscku aur build <pkgbase> [options]",
		Operands: "<pkgbase>",
		Mutating: true,
	},
	{
		Path:     []string{"aur", "install"},
		Name:     "install",
		Dotted:   "aur.install",
		Group:    "aur",
		Summary:  "Explicit AUR install step (refused in v1 until verified staging exists)",
		Usage:    "pscku aur install <pkgbase> [options]",
		Operands: "<pkgbase>",
		Mutating: true,
	},
	{
		Path:    []string{"cache", "status"},
		Name:    "status",
		Dotted:  "cache.status",
		Group:   "cache",
		Summary: "Inspect cache areas, entries, and capacity without mutating the cache",
		Usage:   "pscku cache status [options]",
	},
	{
		Path:    []string{"cache", "verify"},
		Name:    "verify",
		Dotted:  "cache.verify",
		Group:   "cache",
		Summary: "Verify cache entries, blobs, and layout integrity read-only",
		Usage:   "pscku cache verify [options]",
	},
	{
		Path:     []string{"cache", "prune"},
		Name:     "prune",
		Dotted:   "cache.prune",
		Group:    "cache",
		Summary:  "Prune disposable cache temp, quarantine, corrupt entries, and orphan blobs",
		Usage:    "pscku cache prune [--dry-run] [options]",
		Mutating: true,
	},
	{
		Path:    []string{"logs", "status"},
		Name:    "status",
		Dotted:  "logs.status",
		Group:   "logs",
		Summary: "Show log layout, entry counts, and sizes read-only",
		Usage:   "pscku logs status [options]",
	},
	{
		Path:    []string{"logs", "show"},
		Name:    "show",
		Dotted:  "logs.show",
		Group:   "logs",
		Summary: "Validate and display bounded log records read-only",
		Usage:   "pscku logs show [options]",
	},
	{
		Path:     []string{"logs", "purge"},
		Name:     "purge",
		Dotted:   "logs.purge",
		Group:    "logs",
		Summary:  "Preview or confirm removal of canonical pscku log files",
		Usage:    "pscku logs purge [--dry-run] [options]",
		Mutating: true,
	},
	{
		Path:     []string{"repair"},
		Name:     "repair",
		Dotted:   "repair",
		Summary:  "Perform idempotent pscku-owned recovery or acknowledgment",
		Usage:    "pscku repair [action-options]",
		Mutating: true,
	},
	{
		Path:    []string{"doctor"},
		Name:    "doctor",
		Dotted:  "doctor",
		Summary: "Run local read-only offline diagnostics",
		Usage:   "pscku doctor [options]",
	},
	{
		Path:    []string{"version"},
		Name:    "version",
		Dotted:  "version",
		Summary: "Print version information without loading configuration",
		Usage:   "pscku version",
	},
	{
		Path:    []string{"help"},
		Name:    "help",
		Dotted:  "help",
		Summary: "Show help for the root, a group, or a command",
		Usage:   "pscku help [command...]",
	},
}

var groupSpecs = []GroupSpec{
	{
		Name:        "source",
		Summary:     "Manage pscku's external-source registry",
		Subcommands: []string{"source.add", "source.list", "source.remove", "source.enable", "source.disable"},
	},
	{
		Name:        "aur",
		Summary:     "Search, inspect, review, and build AUR packages",
		Subcommands: []string{"aur.search", "aur.info", "aur.review", "aur.build", "aur.install"},
	},
	{
		Name:        "cache",
		Summary:     "Inspect, verify, or prune the pscku cache (status, verify, prune)",
		Subcommands: []string{"cache.status", "cache.verify", "cache.prune"},
	},
	{
		Name:        "logs",
		Summary:     "Inspect or purge pscku user logs (status, show, purge)",
		Subcommands: []string{"logs.status", "logs.show", "logs.purge"},
	},
}

var (
	optionByName     = buildOptionIndex()
	commandByDotted  = buildCommandIndex()
	groupByName      = buildGroupIndex()
	topLevelCommands = buildTopLevelIndex()
)

func buildOptionIndex() map[string]*OptionSpec {
	m := make(map[string]*OptionSpec, len(optionSpecs))
	for i := range optionSpecs {
		spec := &optionSpecs[i]
		m[spec.Name] = spec
		if spec.Short != "" {
			m[spec.Short] = spec
		}
	}
	return m
}

func buildCommandIndex() map[string]*CommandSpec {
	m := make(map[string]*CommandSpec, len(commandSpecs))
	for i := range commandSpecs {
		m[commandSpecs[i].Dotted] = &commandSpecs[i]
	}
	return m
}

func buildGroupIndex() map[string]*GroupSpec {
	m := make(map[string]*GroupSpec, len(groupSpecs))
	for i := range groupSpecs {
		m[groupSpecs[i].Name] = &groupSpecs[i]
	}
	return m
}

type topLevelSpec struct {
	group   *GroupSpec
	command *CommandSpec
}

func buildTopLevelIndex() map[string]topLevelSpec {
	m := make(map[string]topLevelSpec)
	for i := range groupSpecs {
		m[groupSpecs[i].Name] = topLevelSpec{group: &groupSpecs[i]}
	}
	for i := range commandSpecs {
		if commandSpecs[i].Group == "" {
			m[commandSpecs[i].Name] = topLevelSpec{command: &commandSpecs[i]}
		}
	}
	return m
}

// AllCommands returns a copy of all full command metadata in contract order.
func AllCommands() []CommandSpec {
	out := make([]CommandSpec, len(commandSpecs))
	for i := range commandSpecs {
		out[i] = commandSpecs[i].clone()
	}
	return out
}

// AllGroups returns a copy of all command-group metadata.
func AllGroups() []GroupSpec {
	out := make([]GroupSpec, len(groupSpecs))
	for i := range groupSpecs {
		out[i] = groupSpecs[i].clone()
	}
	return out
}

// LookupCommand returns metadata for an exact command path such as
// ["source", "add"] or ["search"].
func LookupCommand(path []string) (CommandSpec, bool) {
	dotted := strings.Join(path, ".")
	spec, ok := commandByDotted[dotted]
	if !ok {
		return CommandSpec{}, false
	}
	return spec.clone(), true
}

// LookupCommandDotted returns metadata for a canonical dotted command path.
func LookupCommandDotted(dotted string) (CommandSpec, bool) {
	spec, ok := commandByDotted[dotted]
	if !ok {
		return CommandSpec{}, false
	}
	return spec.clone(), true
}

// LookupGroup returns metadata for a command group.
func LookupGroup(name string) (GroupSpec, bool) {
	spec, ok := groupByName[name]
	if !ok {
		return GroupSpec{}, false
	}
	return spec.clone(), true
}

// AllOptions returns a copy of all option metadata in contract order.
func AllOptions() []OptionSpec {
	out := make([]OptionSpec, len(optionSpecs))
	for i := range optionSpecs {
		out[i] = optionSpecs[i].clone()
	}
	return out
}

// LookupOption returns option metadata by long name or the -h short alias.
func LookupOption(name string) (OptionSpec, bool) {
	spec, ok := optionByName[name]
	if !ok {
		return OptionSpec{}, false
	}
	return spec.clone(), true
}

// ApplicabilityOf returns the documented applicability relation between a
// known option and a full dotted command path. The boolean is false when
// either the option or command is unknown.
func ApplicabilityOf(optionName, command string) (Applicability, bool) {
	opt, ok := optionByName[optionName]
	if !ok {
		return ApplicabilityUnknown, false
	}
	if _, ok := commandByDotted[command]; !ok {
		return ApplicabilityUnknown, false
	}
	return applicabilityFor(opt.Name, command), true
}

// OptionsForCommand returns the options that are accepted with meaningful
// behavior by the given full dotted command, in metadata order. Operational
// options that help/version silently ignore are omitted, as are unsupported
// options.
func OptionsForCommand(command string) []OptionSpec {
	if _, ok := commandByDotted[command]; !ok {
		return nil
	}
	var out []OptionSpec
	for i := range optionSpecs {
		spec := &optionSpecs[i]
		a := applicabilityFor(spec.Name, command)
		if a == ApplicabilityAllowed || a == ApplicabilitySourceOnMutation {
			out = append(out, spec.clone())
		}
	}
	return out
}

func isSourceCommand(command string) bool {
	return strings.HasPrefix(command, "source.")
}

func isAURCommand(command string) bool {
	return strings.HasPrefix(command, "aur.")
}

func isCacheCommand(command string) bool {
	return strings.HasPrefix(command, "cache.")
}

func isLogsCommand(command string) bool {
	return strings.HasPrefix(command, "logs.")
}

func isHelpOrVersionCommand(command string) bool {
	return command == "help" || command == "version"
}

func applicabilityFor(optionName, command string) Applicability {
	switch optionName {
	case "--help", "--version", "--json", "--color", "--no-color":
		return ApplicabilityAllowed
	case "--quiet", "--verbose", "--no-input":
		if isHelpOrVersionCommand(command) {
			return ApplicabilityIgnored
		}
		return ApplicabilityAllowed
	case "--config", "--no-config", "--profile":
		if isSourceCommand(command) || isCacheCommand(command) || isLogsCommand(command) {
			return ApplicabilityUnsupported
		}
		if isHelpOrVersionCommand(command) {
			return ApplicabilityIgnored
		}
		return ApplicabilityAllowed
	case "--offline":
		switch command {
		case "search", "info", "install", "remove", "upgrade",
			"upgradeable", "list", "doctor",
			"aur.search", "aur.info", "aur.review", "aur.build", "aur.install":
			return ApplicabilityAllowed
		}
		if isHelpOrVersionCommand(command) {
			return ApplicabilityIgnored
		}
		return ApplicabilityUnsupported
	case "--root":
		switch command {
		case "search", "info", "list", "upgradeable", "doctor",
			"install", "remove", "upgrade":
			return ApplicabilityAllowed
		}
		if isHelpOrVersionCommand(command) {
			return ApplicabilityIgnored
		}
		return ApplicabilityUnsupported
	case "--source":
		if isHelpOrVersionCommand(command) {
			return ApplicabilityIgnored
		}
		switch command {
		case "search", "info":
			return ApplicabilityAllowed
		case "install", "remove", "upgrade":
			return ApplicabilitySourceOnMutation
		default:
			return ApplicabilityUnsupported
		}
	case "--dry-run":
		if isHelpOrVersionCommand(command) {
			return ApplicabilityIgnored
		}
		switch command {
		case "install", "remove", "upgrade", "cache.prune", "logs.purge":
			return ApplicabilityAllowed
		default:
			return ApplicabilityUnsupported
		}
	case "--orphans", "--include-foreign", "--include-optional", "--keep":
		if isHelpOrVersionCommand(command) {
			return ApplicabilityIgnored
		}
		if command == "remove" {
			return ApplicabilityAllowed
		}
		return ApplicabilityUnsupported
	case "--yes", "--plan-digest":
		if isHelpOrVersionCommand(command) {
			return ApplicabilityIgnored
		}
		switch command {
		case "install", "remove", "upgrade":
			return ApplicabilityAllowed
		default:
			return ApplicabilityUnsupported
		}
	case "--kind", "--fingerprint", "--allowed-origin", "--key-file":
		if isHelpOrVersionCommand(command) {
			return ApplicabilityIgnored
		}
		if command == "source.add" {
			return ApplicabilityAllowed
		}
		return ApplicabilityUnsupported
	case "--commit":
		if isHelpOrVersionCommand(command) {
			return ApplicabilityIgnored
		}
		if command == "aur.review" || command == "aur.build" {
			return ApplicabilityAllowed
		}
		return ApplicabilityUnsupported
	case "--allow-network":
		if isHelpOrVersionCommand(command) {
			return ApplicabilityIgnored
		}
		if command == "aur.build" {
			return ApplicabilityAllowed
		}
		return ApplicabilityUnsupported
	case "--checkpoint", "--quarantine", "--release-pins", "--cache-maintenance",
		"--acknowledge-operation", "--resolution":
		if isHelpOrVersionCommand(command) {
			return ApplicabilityIgnored
		}
		if command == "repair" {
			return ApplicabilityAllowed
		}
		return ApplicabilityUnsupported
	default:
		return ApplicabilityUnsupported
	}
}

// Parse parses argv (without argv[0]) according to the v0.1 invocation
// grammar. It is pure and deterministic. On error, the returned *Result is
// still non-nil and carries the pre-scanned --json state and any identified
// command path; the returned *Error also records JSON.
func Parse(argv []string) (res *Result, err *Error) {
	jsonPre := prescanFlag(argv, "--json")
	res = &Result{Options: Options{JSON: jsonPre}}
	err = parseInto(argv, res, jsonPre)
	if err != nil {
		err.JSON = res.Options.JSON
		return res, err
	}
	return res, nil
}

// ParseWithTerminals is Parse plus bare-invocation resolution using caller
// supplied terminal booleans. No terminal is inspected by this package.
func ParseWithTerminals(argv []string, stdinTTY, stdoutTTY bool) (*Result, *Error) {
	res, err := Parse(argv)
	if err != nil {
		return res, err
	}
	return ResolveBare(res, stdinTTY, stdoutTTY)
}

// ResolveBare resolves an OutcomeBare result. With both stdin and stdout
// terminals it becomes root help; otherwise it returns usage.no_command.
func ResolveBare(res *Result, stdinTTY, stdoutTTY bool) (*Result, *Error) {
	if res == nil || res.Outcome != OutcomeBare {
		return res, nil
	}
	if stdinTTY && stdoutTTY {
		topic := makeHelpTopic(nil, HelpRoot)
		res.Outcome = OutcomeHelp
		res.Help = &topic
		return res, nil
	}
	return res, usageError(
		CodeNoCommand,
		"no command was specified",
		"run 'pscku --help' or 'pscku help' for usage",
		nil,
	)
}

type indexedError struct {
	index int
	err   *Error
}

type positional struct {
	token string
	index int
}

type occurrence struct {
	spec          *OptionSpec
	value         string
	index         int
	valueIndex    int
	valueArgIndex int // 1-based argv index of separate value token; 0 attached/flag
}

func prescanFlag(argv []string, flag string) bool {
	for _, token := range argv {
		if token == "--" {
			break
		}
		if token == flag {
			return true
		}
	}
	return false
}

func prescanHelpFlag(argv []string) bool {
	for _, token := range argv {
		if token == "--" {
			break
		}
		if token == "--help" || token == "-h" {
			return true
		}
	}
	return false
}

func parseInto(argv []string, res *Result, jsonPre bool) *Error {
	helpFlag := prescanHelpFlag(argv)
	versionFlag := prescanFlag(argv, "--version")

	var syntaxErrs []indexedError
	var occurrences []occurrence
	var positionals []positional
	terminated := false
	occCounts := make(map[string]int, len(optionSpecs))
	recordOccurrence := func(spec *OptionSpec, value string, index, valueArgIndex int) {
		occCounts[spec.Name]++
		occurrences = append(occurrences, occurrence{
			spec:          spec,
			value:         value,
			index:         index,
			valueIndex:    occCounts[spec.Name],
			valueArgIndex: valueArgIndex,
		})
	}

	for i := 0; i < len(argv); i++ {
		token := argv[i]
		if terminated {
			positionals = append(positionals, positional{token: token, index: i})
			continue
		}
		if token == "--" {
			terminated = true
			res.Terminated = true
			continue
		}
		if strings.HasPrefix(token, "--") {
			name, raw, hasValue := strings.Cut(token, "=")
			specPtr, ok := optionByName[name]
			if !ok {
				syntaxErrs = append(syntaxErrs, indexedError{
					index: i,
					err:   unknownOptionError(name, i),
				})
				continue
			}
			spec := *specPtr
			if spec.Arity == OptionFlag {
				if hasValue {
					syntaxErrs = append(syntaxErrs, indexedError{
						index: i,
						err: usageError(
							CodeInvalidArgument,
							fmt.Sprintf("option %s does not take a value", quoteToken(spec.Name)),
							fmt.Sprintf("pass %s without '=value'", quoteToken(spec.Name)),
							map[string]any{"option": spec.Name, "argument_index": i + 1},
						),
					})
					continue
				}
				recordOccurrence(specPtr, "", i, 0)
				continue
			}

			optionIndex := i
			var value string
			valueArgIndex := 0
			if hasValue {
				value = raw
			} else {
				if i+1 >= len(argv) || strings.HasPrefix(argv[i+1], "-") {
					syntaxErrs = append(syntaxErrs, indexedError{
						index: optionIndex,
						err:   missingValueError(spec, optionIndex, i+1 >= len(argv)),
					})
					continue
				}
				i++
				value = argv[i]
				valueArgIndex = i + 1
			}
			normalized, verr := validateOptionValue(spec, value, optionIndex)
			if verr != nil {
				syntaxErrs = append(syntaxErrs, indexedError{index: optionIndex, err: verr})
				continue
			}
			recordOccurrence(specPtr, normalized, optionIndex, valueArgIndex)
			continue
		}
		if strings.HasPrefix(token, "-") {
			if token == "-h" {
				recordOccurrence(optionByName["--help"], "", i, 0)
				continue
			}
			if strings.HasPrefix(token, "-h=") {
				syntaxErrs = append(syntaxErrs, indexedError{
					index: i,
					err: usageError(
						CodeInvalidArgument,
						"option '-h' does not take a value",
						"pass '-h' without '=value'",
						map[string]any{"option": "--help", "argument_index": i + 1},
					),
				})
				continue
			}
			display := token
			if eq := strings.IndexByte(display, '='); eq >= 0 {
				display = display[:eq]
			}
			syntaxErrs = append(syntaxErrs, indexedError{
				index: i,
				err:   unknownOptionError(display, i),
			})
			continue
		}
		positionals = append(positionals, positional{token: token, index: i})
	}

	buildOptions(&res.Options, occurrences, jsonPre)

	// Resolve the command path from positional tokens (including tokens after
	// --, which still occupy positional positions).
	var commandPath []string
	var groupPathOnly bool
	var groupIndex = -1
	var cmdErr *indexedError
	var operands []string
	var operandPositionals []positional

	if len(positionals) > 0 {
		top := positionals[0]
		topSpec, ok := topLevelCommands[top.token]
		if !ok {
			cmdErr = &indexedError{
				index: top.index,
				err:   unknownCommandError(top.token, top.index),
			}
		} else if topSpec.group != nil {
			if len(positionals) == 1 {
				commandPath = []string{top.token}
				groupPathOnly = true
				groupIndex = top.index
				res.CommandPath = append([]string(nil), commandPath...)
				res.Command = top.token
				res.IsGroup = true
			} else {
				sub := positionals[1]
				dotted := top.token + "." + sub.token
				full, ok := commandByDotted[dotted]
				if !ok {
					cmdErr = &indexedError{
						index: sub.index,
						err:   unknownSubcommandError(top.token, sub.token, sub.index),
					}
				} else {
					commandPath = append([]string(nil), full.Path...)
					operandPositionals = positionals[2:]
					operands = positionalTokens(operandPositionals)
					res.CommandPath = append([]string(nil), commandPath...)
					res.Command = full.Dotted
					res.IsGroup = false
				}
			}
		} else {
			full := topSpec.command
			commandPath = append([]string(nil), full.Path...)
			operandPositionals = positionals[1:]
			operands = positionalTokens(operandPositionals)
			res.CommandPath = append([]string(nil), commandPath...)
			res.Command = full.Dotted
			res.IsGroup = false
		}
	}
	res.Operands = operands
	res.OperandIndexes = positionalIndexes(operandPositionals)

	// --help wins over all non-command-path validation once the selected path
	// is valid (root, group, or command). An unknown command path still wins.
	if helpFlag && cmdErr == nil {
		return applyHelpOutcome(res, commandPath, groupPathOnly)
	}

	// Token/value syntax errors and unknown command paths are deterministic by
	// earliest offending argument index.
	if earliest := earliestError(syntaxErrs, cmdErr); earliest != nil {
		return earliest
	}

	// Version flag and the version command ignore operational flags and do not
	// load configuration.
	if versionFlag || (len(commandPath) == 1 && commandPath[0] == "version") {
		res.Outcome = OutcomeVersion
		return nil
	}

	// The help command resolves its topic from operands; operational flags are
	// accepted and ignored by this layer.
	if len(commandPath) == 1 && commandPath[0] == "help" {
		topic, herr := ResolveHelp(res.Operands)
		if herr != nil {
			return herr
		}
		res.Outcome = OutcomeHelp
		res.Help = &topic
		return nil
	}

	if len(commandPath) == 0 {
		if len(argv) == 0 {
			res.Outcome = OutcomeBare
			res.Bare = true
			return nil
		}
		return usageError(
			CodeNoCommand,
			"no command was specified",
			"run 'pscku --help' or 'pscku help' for usage",
			nil,
		)
	}

	if groupPathOnly {
		return usageError(
			CodeMissingArgument,
			fmt.Sprintf("command group %s requires a subcommand", quoteToken(commandPath[0])),
			fmt.Sprintf("run %s to list subcommands", quoteToken("pscku "+commandPath[0]+" --help")),
			map[string]any{
				"command":        commandPath[0],
				"argument_index": groupIndex + 2,
			},
		)
	}

	// 1. Repeated-option and cross-option conflicts.
	if cerr := checkDuplicatesAndConflicts(occurrences, &res.Options); cerr != nil {
		return cerr
	}

	// 2. Pre-config policy exceptions.
	if perr := checkPreConfigPolicy(&res.Options, res.Command); perr != nil {
		return perr
	}

	// 3. Command/option applicability.
	if aerr := checkApplicability(occurrences, res.Command); aerr != nil {
		return aerr
	}

	// 4. Required option dependencies and option-level required options.
	if derr := checkOptionDependencies(&res.Options, res.Command, occurrences); derr != nil {
		return derr
	}

	res.Outcome = OutcomeExecute
	return nil
}

func positionalTokens(in []positional) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i := range in {
		out[i] = in[i].token
	}
	return out
}

func positionalIndexes(in []positional) []int {
	if len(in) == 0 {
		return nil
	}
	out := make([]int, len(in))
	for i := range in {
		out[i] = in[i].index + 1
	}
	return out
}

func earliestError(syntaxErrs []indexedError, cmdErr *indexedError) *Error {
	var best *indexedError
	for i := range syntaxErrs {
		candidate := &syntaxErrs[i]
		if best == nil || candidate.index < best.index {
			best = candidate
		}
	}
	if cmdErr != nil {
		if best == nil || cmdErr.index < best.index {
			best = cmdErr
		}
	}
	if best == nil {
		return nil
	}
	return best.err
}

func applyHelpOutcome(res *Result, commandPath []string, groupPathOnly bool) *Error {
	switch {
	case len(commandPath) == 0:
		topic := makeHelpTopic(nil, HelpRoot)
		res.Outcome = OutcomeHelp
		res.Help = &topic
	case groupPathOnly:
		topic := makeHelpTopic(commandPath, HelpGroup)
		res.Outcome = OutcomeHelp
		res.Help = &topic
	default:
		topic := makeHelpTopic(commandPath, HelpCommand)
		res.Outcome = OutcomeHelp
		res.Help = &topic
	}
	return nil
}

func buildOptions(opts *Options, occurrences []occurrence, jsonPre bool) {
	opts.JSON = jsonPre
	for _, occ := range occurrences {
		opts.Occurrences = append(opts.Occurrences, OptionOccurrence{
			Name:               occ.spec.Name,
			Value:              occ.value,
			ArgumentIndex:      occ.index + 1,
			ValueIndex:         occ.valueIndex,
			ValueArgumentIndex: occ.valueArgIndex,
		})
		switch occ.spec.Name {
		case "--help":
			opts.Help = true
		case "--version":
			opts.Version = true
		case "--json":
			opts.JSON = true
		case "--color":
			opts.Color = occ.value
			opts.ColorSet = true
		case "--no-color":
			opts.NoColor = true
		case "--quiet":
			opts.Quiet = true
		case "--verbose":
			opts.Verbose = true
		case "--no-input":
			opts.NoInput = true
		case "--config":
			opts.Config = occ.value
			opts.ConfigSet = true
		case "--no-config":
			opts.NoConfig = true
		case "--profile":
			opts.Profile = occ.value
			opts.ProfileSet = true
		case "--offline":
			opts.Offline = true
		case "--root":
			opts.Root = occ.value
			opts.RootSet = true
		case "--dry-run":
			opts.DryRun = true
		case "--yes":
			opts.Yes = true
		case "--plan-digest":
			opts.PlanDigest = occ.value
			opts.DigestSet = true
		case "--orphans":
			opts.Orphans = true
		case "--include-foreign":
			opts.IncludeForeign = true
		case "--include-optional":
			opts.IncludeOptional = true
		case "--keep":
			opts.Keep = append(opts.Keep, occ.value)
			opts.KeepArguments = append(opts.KeepArguments, KeepArgument{
				Value:              occ.value,
				ValueIndex:         occ.valueIndex,
				ArgumentIndex:      occ.index + 1,
				ValueArgumentIndex: occ.valueArgIndex,
			})
		case "--source":
			opts.Source = occ.value
			opts.SourceSet = true
		case "--kind":
			opts.Kind = occ.value
			opts.KindSet = true
		case "--fingerprint":
			opts.Fingerprints = append(opts.Fingerprints, occ.value)
		case "--allowed-origin":
			opts.AllowedOrigins = append(opts.AllowedOrigins, occ.value)
		case "--key-file":
			opts.KeyFiles = append(opts.KeyFiles, occ.value)
		case "--commit":
			opts.Commit = occ.value
			opts.CommitSet = true
		case "--allow-network":
			opts.AllowNetwork = true
		case "--checkpoint":
			opts.Checkpoint = true
		case "--quarantine":
			opts.Quarantine = true
		case "--release-pins":
			opts.ReleasePins = true
		case "--cache-maintenance":
			opts.CacheMaintenance = true
		case "--acknowledge-operation":
			opts.AcknowledgeOperation = occ.value
			opts.AcknowledgeSet = true
		case "--resolution":
			opts.Resolution = occ.value
			opts.ResolutionSet = true
		}
	}
}

func checkDuplicatesAndConflicts(occurrences []occurrence, opts *Options) *Error {
	counts := make(map[string]int, len(optionSpecs))
	for _, occ := range occurrences {
		if occ.spec.Repeatable {
			continue
		}
		counts[occ.spec.Name]++
		if counts[occ.spec.Name] > 1 {
			return usageError(
				CodeConflict,
				fmt.Sprintf("option %s may be specified only once", quoteToken(occ.spec.Name)),
				"remove the repeated option",
				map[string]any{
					"option":         occ.spec.Name,
					"argument_index": occ.index + 1,
				},
			)
		}
	}

	if opts.ConfigSet && opts.NoConfig {
		return conflictPairError("--config", "--no-config")
	}
	if opts.ProfileSet && opts.NoConfig {
		return conflictPairError("--profile", "--no-config")
	}
	if opts.Quiet && opts.Verbose {
		return conflictPairError("--quiet", "--verbose")
	}
	if opts.NoColor && opts.ColorSet && opts.Color == "always" {
		return conflictPairError("--no-color", "--color=always")
	}
	return nil
}

func conflictPairError(a, b string) *Error {
	return usageError(
		CodeConflict,
		fmt.Sprintf("options %s and %s cannot be combined", quoteToken(a), quoteToken(b)),
		fmt.Sprintf("remove one of %s or %s", quoteToken(a), quoteToken(b)),
		map[string]any{"options": []string{a, b}},
	)
}

func checkPreConfigPolicy(opts *Options, command string) *Error {
	if opts.KindSet && opts.Kind == "pacman-repo" && !isCacheCommand(command) && !isLogsCommand(command) {
		return policyError(
			CodePolicySourceUnsupported,
			"source kind 'pacman-repo' is recognized but unsupported in v1",
			"use '--kind manifest' with signed manifest sources",
			map[string]any{
				"command": command,
				"option":  "--kind",
				"kind":    "pacman-repo",
			},
		)
	}
	if opts.SourceSet && (opts.Source == "external" || opts.Source == "aur") {
		switch command {
		case "install", "remove", "upgrade":
			return policyError(
				CodePolicySourceUnsupported,
				fmt.Sprintf("source %s is not supported for mutating command %s", quoteToken(opts.Source), quoteToken(command)),
				"install, remove, and upgrade operate on official repositories only",
				map[string]any{
					"command": command,
					"option":  "--source",
					"source":  opts.Source,
				},
			)
		}
	}
	return nil
}

func checkApplicability(occurrences []occurrence, command string) *Error {
	hasOrphans := false
	for _, occ := range occurrences {
		if occ.spec.Name == "--orphans" {
			hasOrphans = true
			break
		}
	}
	for _, occ := range occurrences {
		if command == "remove" && hasOrphans && occ.spec.Name == "--root" {
			return usageError(
				CodeUnsupportedFlag,
				"option '--root' is not supported with '--orphans'",
				"orphan cleanup runs only against the host root; remove --root or omit --orphans",
				map[string]any{
					"command":        command,
					"option":         "--root",
					"argument_index": occ.index + 1,
				},
			)
		}
		rel := applicabilityFor(occ.spec.Name, command)
		switch rel {
		case ApplicabilityAllowed:
			continue
		case ApplicabilitySourceOnMutation:
			return usageError(
				CodeUnsupportedFlag,
				fmt.Sprintf("option '--source' is not supported by mutating command %s", quoteToken(command)),
				"source selection applies only to read-only search and info; external and aur are refused for mutations",
				map[string]any{
					"command":        command,
					"option":         "--source",
					"argument_index": occ.index + 1,
				},
			)
		case ApplicabilityUnsupported, ApplicabilityIgnored, ApplicabilityUnknown:
			return usageError(
				CodeUnsupportedFlag,
				fmt.Sprintf("option %s is not supported by command %s", quoteToken(occ.spec.Name), quoteToken(command)),
				unsupportedFlagHint(command, occ.spec.Name),
				map[string]any{
					"command":        command,
					"option":         occ.spec.Name,
					"argument_index": occ.index + 1,
				},
			)
		}
	}
	return nil
}

func unsupportedFlagHint(command, option string) string {
	if isSourceCommand(command) {
		return "source subcommands accept only common presentation flags and source add options"
	}
	if isCacheCommand(command) {
		if command == "cache.prune" && option == "--yes" {
			return "cache prune supports --dry-run for read-only previews and does not accept --yes"
		}
		return "cache subcommands accept only common presentation flags and --dry-run on cache prune"
	}
	if isLogsCommand(command) {
		if command == "logs.purge" && option == "--yes" {
			return "logs purge supports --dry-run for read-only previews; there is no unattended purge mode"
		}
		return "logs subcommands accept only common presentation flags and --dry-run on logs purge"
	}
	if isAURCommand(command) && (option == "--root" || option == "--source") {
		return "aur commands do not accept --root or --source"
	}
	return fmt.Sprintf("run 'pscku help %s' to see the options accepted by this command", command)
}

func checkOptionDependencies(opts *Options, command string, occurrences []occurrence) *Error {
	switch command {
	case "remove":
		if !opts.Orphans {
			var earliest *occurrence
			for i := range occurrences {
				switch occurrences[i].spec.Name {
				case "--include-foreign", "--include-optional", "--keep":
					if earliest == nil || occurrences[i].index < earliest.index {
						earliest = &occurrences[i]
					}
				}
			}
			if earliest != nil {
				return usageError(
					CodeMissingArgument,
					fmt.Sprintf("option %s requires '--orphans' on 'remove'", quoteToken(earliest.spec.Name)),
					"add --orphans to select orphan cleanup mode, or remove the orphan-only option",
					map[string]any{
						"command":        "remove",
						"option":         earliest.spec.Name,
						"missing":        "--orphans",
						"argument_index": earliest.index + 1,
					},
				)
			}
		}
	case "repair":
		hasAction := opts.Checkpoint || opts.Quarantine || opts.ReleasePins ||
			opts.CacheMaintenance || opts.AcknowledgeSet
		if !hasAction {
			return usageError(
				CodeMissingArgument,
				"repair requires at least one action option",
				"use one or more of --checkpoint, --quarantine, --release-pins, --cache-maintenance, or --acknowledge-operation with --resolution",
				map[string]any{"command": "repair"},
			)
		}
		if opts.AcknowledgeSet && !opts.ResolutionSet {
			return usageError(
				CodeMissingArgument,
				"option '--acknowledge-operation' requires '--resolution'",
				"add --resolution <no-change-verified|partial-accepted|administrator-will-repair>",
				map[string]any{"command": "repair", "option": "--acknowledge-operation", "missing": "--resolution"},
			)
		}
		if opts.ResolutionSet && !opts.AcknowledgeSet {
			return usageError(
				CodeMissingArgument,
				"option '--resolution' requires '--acknowledge-operation'",
				"add --acknowledge-operation <operation-id>",
				map[string]any{"command": "repair", "option": "--resolution", "missing": "--acknowledge-operation"},
			)
		}
	case "source.add":
		if len(opts.Fingerprints) == 0 {
			return usageError(
				CodeMissingArgument,
				"option '--fingerprint' is required at least once for 'source add'",
				"supply one or more full 40- or 64-hex OpenPGP fingerprints with --fingerprint",
				map[string]any{"command": "source.add", "option": "--fingerprint"},
			)
		}
	}
	return nil
}

func missingValueError(spec OptionSpec, index int, atEnd bool) *Error {
	message := fmt.Sprintf("option %s requires a value", quoteToken(spec.Name))
	hint := fmt.Sprintf("provide a value after %s or use %s=value", quoteToken(spec.Name), quoteToken(spec.Name))
	if !atEnd {
		if spec.RejectLeadingDash {
			hint = fmt.Sprintf("option %s does not accept values beginning with '-'", quoteToken(spec.Name))
		} else {
			hint = fmt.Sprintf("a separate value must not begin with '-'; use %s=value for a value beginning with '-' when that option allows it", quoteToken(spec.Name))
		}
	}
	return usageError(
		CodeMissingArgument,
		message,
		hint,
		map[string]any{
			"option":         spec.Name,
			"argument_index": index + 1,
		},
	)
}

func validateOptionValue(spec OptionSpec, raw string, index int) (string, *Error) {
	invalid := func(reason, hint string) (string, *Error) {
		return "", usageError(
			CodeInvalidArgument,
			fmt.Sprintf("invalid value for option %s: %s", quoteToken(spec.Name), reason),
			hint,
			map[string]any{
				"option":         spec.Name,
				"argument_index": index + 1,
			},
		)
	}

	if raw == "" {
		return invalid("value must not be empty", "provide a non-empty value")
	}

	switch spec.Name {
	case "--color":
		if !oneOf(raw, "auto", "always", "never") {
			return invalid("expected one of auto, always, never", "use --color auto|always|never")
		}
		return raw, nil
	case "--config":
		if raw == "-" || strings.HasPrefix(raw, "-") {
			return invalid("path must not begin with '-'", "provide a literal config path")
		}
		if strings.Contains(raw, "://") {
			return invalid("URL config paths are not accepted", "provide a local filesystem path")
		}
		if reason, ok := validateLiteralPath(raw); !ok {
			return invalid(reason, "provide a literal path of at most 4096 bytes without control characters")
		}
		return raw, nil
	case "--profile":
		if !validProfileName(raw) {
			return invalid("profile name must match ^[a-z0-9][a-z0-9_-]{0,31}$", "use a lowercase profile name up to 32 characters")
		}
		return raw, nil
	case "--root":
		if strings.HasPrefix(raw, "-") {
			return invalid("path must not begin with '-'", "provide an absolute directory path")
		}
		if !strings.HasPrefix(raw, "/") {
			return invalid("path must be absolute", "provide an absolute directory path beginning with '/'")
		}
		if reason, ok := validateLiteralPath(raw); !ok {
			return invalid(reason, "provide an absolute path of at most 4096 bytes without control characters")
		}
		return raw, nil
	case "--plan-digest":
		if strings.HasPrefix(raw, "-") {
			return invalid("digest must not begin with '-'", "provide a canonical sha256:<64 lowercase hex> digest")
		}
		if !validPlanDigest(raw) {
			return invalid("expected sha256: followed by 64 lowercase hexadecimal characters", "copy the plan_digest exactly from a dry-run result")
		}
		return raw, nil
	case "--source":
		if !oneOf(raw, "auto", "official", "external", "aur") {
			return invalid("expected one of auto, official, external, aur", "use --source auto|official|external|aur")
		}
		return raw, nil
	case "--kind":
		if raw != "manifest" && raw != "pacman-repo" {
			return invalid("expected manifest (the only supported kind in v1)", "use --kind manifest")
		}
		return raw, nil
	case "--fingerprint":
		if !isHexLength(raw, 40) && !isHexLength(raw, 64) {
			return invalid("expected exactly 40 or 64 hexadecimal characters", "provide a full OpenPGP fingerprint")
		}
		return strings.ToUpper(raw), nil
	case "--allowed-origin":
		if !validHTTPSOrigin(raw) {
			return invalid("expected an exact https://host[:port] origin without path, query, fragment, or userinfo", "use an origin such as https://example.invalid")
		}
		return raw, nil
	case "--key-file":
		if raw == "-" || strings.HasPrefix(raw, "-") {
			return invalid("path must not begin with '-'", "provide a literal regular file path")
		}
		if reason, ok := validateLiteralPath(raw); !ok {
			return invalid(reason, "provide a literal path of at most 4096 bytes without control characters")
		}
		return raw, nil
	case "--commit":
		if !isLowerHexLength(raw, 40) && !isLowerHexLength(raw, 64) {
			return invalid("expected exactly 40 or 64 lowercase hexadecimal characters", "provide a full commit object SHA")
		}
		return raw, nil
	case "--acknowledge-operation":
		if !validOperationID(raw) {
			return invalid("operation id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", "use the opaque operation id emitted by pscku")
		}
		return raw, nil
	case "--resolution":
		if !oneOf(raw, "no-change-verified", "partial-accepted", "administrator-will-repair") {
			return invalid("expected one of no-change-verified, partial-accepted, administrator-will-repair", "use a documented repair resolution value")
		}
		return raw, nil
	}
	if containsControlOrNUL(raw) {
		return invalid("value must not contain control characters", "remove control characters from the value")
	}
	return raw, nil
}

func validateLiteralPath(raw string) (string, bool) {
	if len(raw) > 4096 {
		return "path exceeds 4096 bytes", false
	}
	if containsControlOrNUL(raw) {
		return "path must not contain NUL or control characters", false
	}
	return "", true
}

func containsControlOrNUL(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == 0 || s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func oneOf(value string, allowed ...string) bool {
	for _, a := range allowed {
		if value == a {
			return true
		}
	}
	return false
}

func isHexLength(s string, length int) bool {
	if len(s) != length {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			continue
		}
		return false
	}
	return true
}

func isLowerHexLength(s string, length int) bool {
	if len(s) != length {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

func validPlanDigest(s string) bool {
	const prefix = "sha256:"
	if !strings.HasPrefix(s, prefix) {
		return false
	}
	return isLowerHexLength(s[len(prefix):], 64)
}

func validProfileName(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 0 {
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
				return false
			}
			continue
		}
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func validOperationID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 0 {
			if !isASCIIAlnum(c) {
				return false
			}
			continue
		}
		if !(isASCIIAlnum(c) || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func isASCIIAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func validHTTPSOrigin(raw string) bool {
	if containsControlOrNUL(raw) {
		return false
	}
	const scheme = "https://"
	if !strings.HasPrefix(raw, scheme) {
		return false
	}
	rest := raw[len(scheme):]
	if rest == "" {
		return false
	}
	if strings.ContainsAny(rest, "/?#@\\ \t\r\n") {
		return false
	}
	if strings.HasPrefix(rest, "[") {
		end := strings.IndexByte(rest, ']')
		if end <= 1 {
			return false
		}
		host := rest[1:end]
		if !validBracketHost(host) {
			return false
		}
		after := rest[end+1:]
		if after == "" {
			return true
		}
		if !strings.HasPrefix(after, ":") {
			return false
		}
		return validPort(after[1:])
	}
	if strings.Count(rest, ":") > 1 {
		return false
	}
	host, port, hasPort := strings.Cut(rest, ":")
	if !validOriginHost(host) {
		return false
	}
	if hasPort {
		return validPort(port)
	}
	return true
}

func validOriginHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if isASCIIAlnum(c) || c == '.' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func validBracketHost(host string) bool {
	if host == "" {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == ':' || c == '.' {
			continue
		}
		return false
	}
	return true
}

func validPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	value := 0
	for i := 0; i < len(port); i++ {
		c := port[i]
		if c < '0' || c > '9' {
			return false
		}
		value = value*10 + int(c-'0')
	}
	return value >= 1 && value <= 65535
}

func unknownOptionError(name string, index int) *Error {
	sanitized := sanitizeToken(name)
	hint := ""
	if removed, ok := removedOptionHints[sanitized]; ok {
		hint = removed
	} else if strings.HasPrefix(sanitized, "-") && !strings.HasPrefix(sanitized, "--") && len(sanitized) > 1 {
		hint = "only '-h' is a v1 short option; use the documented long option instead"
	} else {
		suggestion := closestMatch(sanitized, optionNames())
		if suggestion != "" {
			hint = fmt.Sprintf("did you mean %s?", quoteToken(suggestion))
		} else {
			hint = "run 'pscku help' to list valid commands and options"
		}
	}
	return usageError(
		CodeUnknownFlag,
		fmt.Sprintf("unknown option %s", quoteToken(name)),
		hint,
		map[string]any{
			"option":         sanitized,
			"argument_index": index + 1,
		},
	)
}

func unknownCommandError(token string, index int) *Error {
	suggestion := closestMatch(sanitizeToken(token), topLevelNames())
	hint := "run 'pscku help' to list available commands"
	if suggestion != "" {
		hint = fmt.Sprintf("did you mean %s?", quoteToken(suggestion))
	}
	return usageError(
		CodeUnknownCommand,
		fmt.Sprintf("unknown command %s", quoteToken(token)),
		hint,
		map[string]any{
			"command":        sanitizeToken(token),
			"argument_index": index + 1,
		},
	)
}

func unknownSubcommandError(group, sub string, index int) *Error {
	candidates := subcommandNames(group)
	suggestion := closestMatch(sanitizeToken(sub), candidates)
	hint := fmt.Sprintf("run %s to list subcommands", quoteToken("pscku "+group+" --help"))
	if suggestion != "" {
		hint = fmt.Sprintf("did you mean %s?", quoteToken("pscku "+group+" "+suggestion))
	}
	return usageError(
		CodeUnknownCommand,
		fmt.Sprintf("unknown command %s", quoteToken(group+" "+sub)),
		hint,
		map[string]any{
			"command":        sanitizeToken(group + "." + sub),
			"argument_index": index + 1,
		},
	)
}

var removedOptionHints = map[string]string{
	"--aur":         "AUR work is selected only through the 'pscku aur' command group",
	"--no-aur":      "AUR work is selected only through the 'pscku aur' command group",
	"--recursive":   "recursive remove is deferred and not a v1 option",
	"--no-save":     "no-save remove is deferred and not a v1 option",
	"--allow-stale": "stale metadata overrides are not supported in v1",
}

func optionNames() []string {
	out := make([]string, 0, len(optionSpecs))
	for i := range optionSpecs {
		out = append(out, optionSpecs[i].Name)
	}
	return out
}

func topLevelNames() []string {
	out := make([]string, 0, len(topLevelCommands))
	for name := range topLevelCommands {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func subcommandNames(group string) []string {
	out := make([]string, 0, 5)
	for dotted := range commandByDotted {
		if strings.HasPrefix(dotted, group+".") {
			out = append(out, strings.TrimPrefix(dotted, group+"."))
		}
	}
	sort.Strings(out)
	return out
}

func closestMatch(input string, candidates []string) string {
	if input == "" {
		return ""
	}
	lowered := strings.ToLower(input)
	best := ""
	bestDist := -1
	for _, cand := range candidates {
		dist := editDistance(lowered, strings.ToLower(cand))
		maxAllowed := 2
		if len(cand) > 8 {
			maxAllowed = 3
		}
		if dist > maxAllowed {
			continue
		}
		if bestDist == -1 || dist < bestDist || (dist == bestDist && cand < best) {
			best = cand
			bestDist = dist
		}
	}
	return best
}

func editDistance(a, b string) int {
	if a == b {
		return 0
	}
	if len(a) == 0 {
		return len(b)
	}
	if len(b) == 0 {
		return len(a)
	}
	prev := make([]int, len(b)+1)
	curr := make([]int, len(b)+1)
	for j := 0; j <= len(b); j++ {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		curr[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			del := prev[j] + 1
			ins := curr[j-1] + 1
			sub := prev[j-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			curr[j] = m
		}
		prev, curr = curr, prev
	}
	return prev[len(b)]
}

func sanitizeToken(s string) string {
	const max = 64
	if len(s) > max {
		s = s[:max]
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			b.WriteByte('?')
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func quoteToken(s string) string {
	return "'" + sanitizeToken(s) + "'"
}

// ResolveHelp resolves accepted help-topic forms: no tokens (root),
// group/command names, space-separated paths such as ["source", "add"], and a
// single canonical dotted token such as "source.add". Unknown topics are
// usage.unknown_command; extra or syntactically invalid topic tokens are
// usage.invalid_argument.
func ResolveHelp(args []string) (HelpTopic, *Error) {
	path, kind, err := resolveHelpPath(args)
	if err != nil {
		return HelpTopic{}, err
	}
	return makeHelpTopic(path, kind), nil
}

func resolveHelpPath(args []string) ([]string, HelpKind, *Error) {
	if len(args) == 0 {
		return nil, HelpRoot, nil
	}

	var path []string
	if len(args) == 1 && strings.Contains(args[0], ".") {
		parts := strings.Split(args[0], ".")
		for _, part := range parts {
			if part == "" || !validTopicSegment(part) {
				return nil, "", usageError(
					CodeInvalidArgument,
					"invalid help topic token",
					"use a canonical command path such as 'source.add' or space-separated 'source add'",
					map[string]any{"argument_index": 1},
				)
			}
		}
		path = parts
	} else {
		for i, token := range args {
			if token == "" || strings.Contains(token, ".") || !validTopicSegment(token) {
				return nil, "", usageError(
					CodeInvalidArgument,
					"invalid or extra help topic token",
					"use a canonical command path such as 'source.add' or space-separated 'source add'",
					map[string]any{"argument_index": i + 1},
				)
			}
		}
		path = append([]string(nil), args...)
	}

	if len(path) == 0 {
		return nil, HelpRoot, nil
	}

	group, isGroup := groupByName[path[0]]
	if isGroup {
		if len(path) == 1 {
			return []string{group.Name}, HelpGroup, nil
		}
		if len(path) > 2 {
			return nil, "", usageError(
				CodeInvalidArgument,
				"extra help topic tokens after a group subcommand",
				fmt.Sprintf("use 'pscku help %s' or 'pscku help %s.<subcommand>'", group.Name, group.Name),
				map[string]any{"argument_index": 3},
			)
		}
		dotted := group.Name + "." + path[1]
		if _, ok := commandByDotted[dotted]; ok {
			return []string{group.Name, path[1]}, HelpCommand, nil
		}
		return nil, "", unknownHelpTopicError(dotted, subcommandNames(group.Name), 2)
	}

	if _, ok := commandByDotted[path[0]]; ok {
		if len(path) > 1 {
			return nil, "", usageError(
				CodeInvalidArgument,
				"extra help topic tokens after a command",
				fmt.Sprintf("use 'pscku help %s' for command help", path[0]),
				map[string]any{"argument_index": 2},
			)
		}
		return []string{path[0]}, HelpCommand, nil
	}

	return nil, "", unknownHelpTopicError(path[0], topLevelNames(), 1)
}

func unknownHelpTopicError(name string, candidates []string, argIndex int) *Error {
	suggestion := closestMatch(name, candidates)
	hint := "run 'pscku help' to list commands and groups"
	if suggestion != "" {
		hint = fmt.Sprintf("did you mean %s?", quoteToken(suggestion))
	}
	return usageError(
		CodeUnknownCommand,
		fmt.Sprintf("unknown help topic %s", quoteToken(name)),
		hint,
		map[string]any{
			"topic":          sanitizeToken(name),
			"argument_index": argIndex,
		},
	)
}

func validTopicSegment(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func makeHelpTopic(path []string, kind HelpKind) HelpTopic {
	topic := "pscku"
	var pathCopy []string
	if len(path) > 0 {
		pathCopy = append([]string(nil), path...)
		topic = strings.Join(path, ".")
	}
	return HelpTopic{
		Topic: topic,
		Path:  pathCopy,
		Kind:  kind,
		Text:  buildHelpText(path, kind),
	}
}

func buildHelpText(path []string, kind HelpKind) string {
	switch kind {
	case HelpRoot:
		return buildRootHelp()
	case HelpGroup:
		if len(path) > 0 {
			if group, ok := groupByName[path[0]]; ok {
				return buildGroupHelp(group)
			}
		}
	case HelpCommand:
		dotted := strings.Join(path, ".")
		if spec, ok := commandByDotted[dotted]; ok {
			return buildCommandHelp(spec)
		}
	}
	return buildRootHelp()
}

func buildRootHelp() string {
	var b strings.Builder
	b.WriteString("pscku - Arch Linux package workflow CLI\n\n")
	b.WriteString("Usage:\n")
	b.WriteString("  pscku [options] <command> [command-arguments and options] [--] [operands...]\n")
	b.WriteString("  pscku help [command...]\n\n")
	b.WriteString("Commands and groups:\n")
	for _, entry := range topLevelRootOrder() {
		if entry.group != nil {
			fmt.Fprintf(&b, "  %-14s %s\n", entry.name, entry.summary)
		} else if entry.command != nil {
			fmt.Fprintf(&b, "  %-14s %s\n", entry.name, entry.summary)
		}
	}
	b.WriteString("\nCommon options:\n")
	writeOptionList(&b, rootCommonOptions())
	b.WriteString("\nRun 'pscku help <command>' or 'pscku <command> --help' for command help.\n")
	b.WriteString("Help and version responses never load configuration.\n")
	return b.String()
}

type rootEntry struct {
	name    string
	summary string
	group   *GroupSpec
	command *CommandSpec
}

func topLevelRootOrder() []rootEntry {
	entries := make([]rootEntry, 0, len(groupSpecs)+len(commandSpecs))
	for i := range commandSpecs {
		spec := &commandSpecs[i]
		if spec.Group != "" {
			continue
		}
		if spec.Name == "repair" {
			// Place groups before repair/doctor/version/help in contract order.
			for _, groupName := range []string{"source", "aur", "cache", "logs"} {
				group := groupByName[groupName]
				entries = append(entries, rootEntry{name: group.Name, summary: group.Summary, group: group})
			}
		}
		entries = append(entries, rootEntry{name: spec.Name, summary: spec.Summary, command: spec})
	}
	return entries
}

func buildGroupHelp(group *GroupSpec) string {
	var b strings.Builder
	fmt.Fprintf(&b, "pscku %s - %s\n\n", group.Name, group.Summary)
	fmt.Fprintf(&b, "Usage:\n  pscku %s <%s> [options] [--] [operands...]\n\n", group.Name, strings.Join(groupSubcommandNames(group), "|"))
	b.WriteString("Subcommands:\n")
	for _, dotted := range group.Subcommands {
		spec := commandByDotted[dotted]
		if spec == nil {
			continue
		}
		fmt.Fprintf(&b, "  %-10s %s\n", spec.Name, spec.Summary)
	}
	b.WriteString("\nCommon options:\n")
	writeOptionList(&b, groupCommonOptions(group.Name))
	fmt.Fprintf(&b, "\nRun 'pscku help %s.<subcommand>' or 'pscku %s <subcommand> --help' for details.\n", group.Name, group.Name)
	return b.String()
}

func groupSubcommandNames(group *GroupSpec) []string {
	names := make([]string, 0, len(group.Subcommands))
	for _, dotted := range group.Subcommands {
		if dot := strings.LastIndexByte(dotted, '.'); dot >= 0 {
			names = append(names, dotted[dot+1:])
		}
	}
	return names
}

func groupCommonOptions(group string) []OptionSpec {
	groupSpec, ok := groupByName[group]
	if !ok {
		return nil
	}
	var out []OptionSpec
	for i := range optionSpecs {
		spec := &optionSpecs[i]
		allowedForAll := true
		for _, dotted := range groupSpec.Subcommands {
			a := applicabilityFor(spec.Name, dotted)
			if a != ApplicabilityAllowed && a != ApplicabilitySourceOnMutation {
				allowedForAll = false
				break
			}
		}
		if allowedForAll {
			out = append(out, spec.clone())
		}
	}
	return out
}

func buildCommandHelp(spec *CommandSpec) string {
	var b strings.Builder
	fmt.Fprintf(&b, "pscku %s - %s\n\n", strings.Join(spec.Path, " "), spec.Summary)
	b.WriteString("Usage:\n")
	for _, line := range strings.Split(spec.Usage, "\n") {
		fmt.Fprintf(&b, "  %s\n", line)
	}
	b.WriteString("\n")
	if spec.Operands != "" {
		b.WriteString("Operands:\n")
		fmt.Fprintf(&b, "  %s\n\n", spec.Operands)
	}
	if spec.Mutating {
		if spec.Dotted == "logs.purge" {
			b.WriteString("Mutation:\n  This command is mutating and can unlink canonical pscku log files; --dry-run is supported for a read-only zero-write preview.\n  Interactive confirmation defaults to No; there is no unattended purge mode.\n\n")
		} else {
			b.WriteString("Mutation:\n  This command can mutate package or pscku-owned state; use --dry-run where supported for a read-only preview.\n\n")
		}
	} else {
		b.WriteString("Mutation:\n  Read-only command.\n\n")
	}
	b.WriteString("Options:\n")
	writeOptionList(&b, OptionsForCommand(spec.Dotted))
	fmt.Fprintf(&b, "\nRun 'pscku help' for the command overview.\n")
	return b.String()
}

func rootCommonOptions() []OptionSpec {
	names := []string{
		"--help", "--version", "--json", "--color", "--no-color",
		"--quiet", "--verbose", "--no-input", "--config", "--no-config",
		"--profile", "--offline", "--root",
	}
	out := make([]OptionSpec, 0, len(names))
	for _, name := range names {
		if spec, ok := optionByName[name]; ok {
			out = append(out, spec.clone())
		}
	}
	return out
}

func writeOptionList(b *strings.Builder, specs []OptionSpec) {
	for _, spec := range specs {
		label := spec.usageLabel()
		if spec.Short != "" {
			label = spec.Short + ", " + label
		}
		fmt.Fprintf(b, "  %-34s %s\n", label, spec.Description)
	}
}
