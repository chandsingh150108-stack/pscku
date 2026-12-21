# pscku v0.5 orphan-removal architecture and algorithm contract

**Status:** Normative implementation contract for the additive v0.5
`pscku remove --orphans` feature. It defines the read-only metadata acquisition,
pure dependency matching, deterministic protected-root selection, planner/app
integration, digest binding, error/limit rules, and compatibility guarantees.

This document owns no Go implementation. It specifies exact files, exported
packages/types/functions, dependency direction, and observable behavior that the
implementation MUST satisfy. It is consistent with:

- [`../research/remove-orphans.md`](../research/remove-orphans.md) (pacman
  orphan/removal semantics and R-01..R-21 fixtures),
- [`../research/dependency-providers.md`](../research/dependency-providers.md)
  (relation grammar, versioned/unversioned provides, all-satisfier matching),
- [`../research/pacman-backend.md`](../research/pacman-backend.md) (fixed argv,
  no shell, read-only queries, resolved config),
- [`cli-contract.md`](cli-contract.md),
  [`security-model.md`](security-model.md),
  [`transaction-planner.md`](transaction-planner.md),
  [`logging-integration-v0.4.md`](logging-integration-v0.4.md).

**Normative language.** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119.
All fixed limits, error/exit mappings, command vectors, type/field names, and
digest bindings in this document are normative. Package names/versions are raw
ASCII byte strings; bytewise ordering is Go string ordering over ASCII, never
locale collation.

## 1. Fixed v0.5 scope

### 1.1 In scope

1. `pscku remove --orphans` with optional repeatable `--keep <pkg>` and optional
   `--include-foreign` / `--include-optional` opt-ins.
2. Bounded, read-only metadata acquisition through the existing
   `pacman.Runner` interface using exactly:
   - `pacman -Qii --color never`
   - `pacman -Slq --color never`
3. Fail-closed resolution of the host pacman configuration and read-only
   preflight checks before either pacman query.
4. Pure relation parsing/matching using `internal/version`, deterministic
   protected-root closure, candidate SCC categorization, and stable diagnostics.
5. Additive `plannerbridge` selection context for zero-target `REMOVE`, bound
   into request/context/plan digests, and additive app/CLI wiring.
6. Reuse of the existing elevation `ActionRemove` (`remove <exact names...>`)
   with the second revalidated plan's sorted names, existing 256-operand /
   64 KiB limits, and no batching.

### 1.2 Explicit non-goals and unchanged boundaries

- **No helper action/grammar change.** `helperproto` and `elevation` keep exactly
  `install`, `remove`, and `full-upgrade`; no `remove-orphans`, `-Rs`, `-Rn`,
  `--include-*`, `--keep`, or recursive/no-save operand reaches the helper.
- **No new logging schema/events/fields.** Existing `internal/logging` and
  `logging_session.go` are unchanged. Orphan executions log only through the
  existing wrapper around `a.deps.Elevation.Run` with `operation="remove"` and
  `target_count` equal to the exact count of remove targets in the revalidated
  plan. `target_names` stays nil; no target names, snapshot data, or plan
  contents are logged.
- **No durable requested/keep store.** v0.5 has no pscku state file, database,
  cache entry, config key, or env var for requested/keep packages. `--keep` is
  the only explicit requested/keep input; explicit `%REASON%` packages are roots
  from pacman's local database. A dependency-reason package that the user
  previously requested cannot be inferred and must be supplied with `--keep`.
- **No new state/cache/config paths or files.** Acquisition and selection are
  read-only and in-memory. No lock, cache, journal, approval, consent, or keep
  file is created or read.
- **No network or sync refresh.** No `-Sy`, `-Fy`, mirror access, or metadata
  download is performed by orphan detection. Existing sync database files are
  classified as-is.
- **No alternate root.** `--root` combined with `--orphans` is rejected for both
  dry-run and real invocations. A pacman configuration whose resolved
  `RootDir`/root identity is not the host `/` is also rejected.
- **No `--recursive`, `--no-save`, targeted remove + `--orphans` combination,
  `-Rc`, `-Rnn`, `-Rss`, `--nodeps`, `--dbonly`, `--noscriptlet`, standalone
  `-D --asexplicit`, or automatic `--noconfirm`.**
- **euid 0 refusal.** Every executed `remove --orphans` invocation, including
  `--dry-run`, is refused at euid 0 with `policy.root_execution_denied` (exit
  `5`) before config loading, path resolution, pacman invocation, or elevation.
  Help/version short-circuits retain their existing exit-`0` behavior.

### 1.3 Terminology

- **Snapshot:** validated state from one `pacman -Qii` result, one
  `pacman -Slq` result, and the resolved config/root fingerprints.
- **Protected root:** a package that MUST be kept (and whose required closure
  MUST be kept) before candidates are chosen.
- **Reach:** least fixed point of protected roots plus all installed satisfiers
  of their runtime `depends`.
- **Candidate:** an installed package with install reason `dependency` that is
  not in Reach.
- **Satisfier:** every installed package satisfying a relation by literal
  name/version or by a matching `provides` entry; all satisfiers count.

## 2. Packages, files, exported APIs, and dependency direction

New pure algorithm code lives in `internal/orphan`; bounded I/O acquisition
lives in `internal/orphanacq`. Neither package imports `internal/app` or
`internal/elevation`/`internal/helperproto`.

Dependency direction (MUST):

```text
internal/app ──────────────► internal/orphanacq ──► internal/pacman
     │                              │  ├──────────► internal/pacparse
     │                              │  ├──────────► internal/pacmanconf
     │                              │  └──────────► internal/plannerbridge
     ├──────────────────────────────┴─────────────► internal/plannerbridge
     │                                                   │
     │                                                   ├──► internal/orphan
     │                                                   ├──► internal/planner
     │                                                   ├──► internal/version
     │                                                   └──► internal/pacmanconf
     └──► internal/cliargs / internal/errs / internal/jsonout
internal/orphan ──► internal/version, internal/pacparse (pure parsers only)
internal/plannerbridge ──► internal/orphan (pure types/functions only)
internal/orphan MUST NOT import pacman, os/exec, context, filesystem, network,
logging, elevation, helperproto, app, or plannerbridge.
```

`internal/orphanacq` imports `plannerbridge` only for
`ResolvedConfig`/`AdaptPacmanConfig` and conversion helpers. There is no cycle:
`plannerbridge` imports `orphan`; `orphan` does not import `plannerbridge`.

### 2.1 `internal/pacparse` additions

File: `internal/pacparse/parse.go` (or new `internal/pacparse/orphan.go` in the
same package; no change to existing function behavior).

New exported constants:

```go
const (
    MaxQiiInputBytes      = 16 * 1024 * 1024 // 16 MiB
    MaxQiiRecords         = 32768
    MaxNameListInputBytes = 4 * 1024 * 1024  // 4 MiB
    MaxNameListRecords    = 131072
)
```

Existing `MaxLineBytes = 64 KiB`, `MaxInputBytes = 64 MiB`, and all existing
sentinel errors remain unchanged. Add sentinel `ErrTooManyRecords`.

New exported functions:

```go
// ParseQii parses complete `pacman -Qii --color never` output for orphan
// acquisition. It enforces MaxQiiInputBytes, MaxQiiRecords, all existing
// pacparse per-line/per-block validation (UTF-8, control characters, duplicate
// labels, label syntax, Name/Version syntax), and the orphan required-field
// contract in Section 4.5.
func ParseQii(input string) ([]InfoRecord, error)

func ParseQiiReader(r io.Reader) ([]InfoRecord, error)

// ParseNameList parses complete `pacman -Slq --color never` output: one valid
// package name per non-empty LF-terminated line, deduplicated and sorted by
// package-name bytes. Empty input returns a non-nil empty slice.
func ParseNameList(input string) ([]string, error)

func ParseNameListReader(r io.Reader) ([]string, error)

// ParseQiiInstallReason maps one required -Qii "Install Reason" field value.
// "" is an error. "Explicitly installed" or "0" -> explicit;
// "Installed as a dependency for another package" or "1" -> dependency;
// "Unknown" or any other non-empty value -> unknown, nil error (the unknown
// value is a selection blocker in internal/orphan).
func ParseQiiInstallReason(raw string) (InstallReason, error)
```

`ParseQii` MUST call/retain the existing `ParseInfo` grammar (it MUST NOT create
a looser second parser). It rejects blocks without any of `Name`, `Version`,
`Architecture`, `Install Reason`, `Depends On`, `Optional Deps`, `Provides`, or
`Backup Files`. Scalar required fields `Architecture` and `Install Reason` MUST
not use continuation lines; `Architecture` MUST match
`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`. List fields use the existing `None`
sentinel distinction (`nil` absent vs non-nil empty). `ParseNameList` rejects
internal blank lines, leading/trailing whitespace, control characters, invalid
UTF-8, invalid package names, and more than `MaxNameListRecords` names; a single
final LF is normal. `ParseNameListReader` reads at most
`MaxNameListInputBytes+1` bytes; `ParseQiiReader` reads at most
`MaxQiiInputBytes+1` bytes.

### 2.2 `internal/pacman` bounded production runner

File: new `internal/pacman/limited_runner.go`; existing `Runner`, `Result`,
`ExecRunner`, `Backend`, and all builders are unchanged.

```go
// ErrOutputLimit is returned when bounded capture exceeds its fixed cap.
var ErrOutputLimit = errors.New("pacman: output limit exceeded")

// LimitedExecRunner implements Runner using os/exec without a shell and with
// bounded stdout/stderr capture. It pins LC_ALL=C/LANG=C like ExecRunner.
type LimitedExecRunner struct {
    MaxStdoutBytes int64
    MaxStderrBytes int64
}

func (LimitedExecRunner) Run(ctx context.Context, name string, args ...string) (Result, error)
```

`LimitedExecRunner` MUST stop buffering beyond `MaxStdoutBytes`/`MaxStderrBytes`
(keep at most cap+1 bytes for detection), return `ErrOutputLimit` (and may return
a bounded partial `Result`), and otherwise mirror `ExecRunner`'s result/error
contract. It does not alter `ExecRunner` defaults for other commands.

`internal/app.Deps` adds an optional test/production seam:

```go
// OrphanRunner, when non-nil, is used only for orphan metadata acquisition.
// RunMain wires LimitedExecRunner with the fixed capture caps
// (MaxQiiStdoutBytes/MaxQiiStderrBytes, the largest caps needed by either
// query). If nil, tests use the existing Runner seam; returned Results are
// still checked against the per-query caps in Section 4.4.
OrphanRunner pacman.Runner
```

### 2.3 `internal/orphan` pure package

Files and exported API (exact names/signatures; unexported helpers allowed):

`internal/orphan/types.go`:

```go
const (
    SchemaSnapshot = "pscku.orphan.snapshot.v1"
    SchemaPolicy   = "pscku.orphan.policy.v1"

    MaxDependencyTokenBytes        = 512
    MaxProvisionTokenBytes         = 511
    MaxOptionalEntryBytes          = 6144
    MaxOptionalDescriptionBytes    = 4096
    MaxBackupPathBytes             = 4096
    MaxBackupEntryBytes            = 4112
    MaxRelationEntriesPerPackage   = 4096
    MaxBackupFilesPerPackage       = 4096
    MaxHoldPatternBytes            = 1024
    MaxHoldPatterns                = 1024
    MaxKeepEntries                 = 256
    MaxKeepBytes                   = 65536
    MaxSelectionTargets            = 256
    MaxSelectionTargetBytes        = 65536
)

type InstallReason string

const (
    ReasonExplicit   InstallReason = "explicit"
    ReasonDependency InstallReason = "dependency"
    ReasonUnknown    InstallReason = "unknown"
)

type Dependency struct {
    Name       string `json:"name"`
    Constraint string `json:"constraint,omitempty"` // "" or op+bound, e.g. ">=2"
}

type Provision struct {
    Name    string `json:"name"`
    Version string `json:"version,omitempty"` // empty = unversioned `name`; non-empty = `name=version`
}

type OptionalDependency struct {
    Name        string `json:"name"`
    Constraint  string `json:"constraint,omitempty"`
    Description string `json:"description,omitempty"` // informational only
}

type BackupFile struct {
    Path  string `json:"path"`
    State string `json:"state"` // "modified" | "unmodified" | "missing"
}

type Package struct {
    Name         string               `json:"name"`
    Version      string               `json:"version"`
    Arch         string               `json:"arch"`
    Reason       InstallReason        `json:"reason"`
    Depends      []Dependency         `json:"depends"`
    OptionalDeps []OptionalDependency `json:"optional_deps"`
    Provides     []Provision          `json:"provides"`
    BackupFiles  []BackupFile         `json:"backup_files"`
}

type Snapshot struct {
    Schema            string    `json:"schema"`
    Packages          []Package `json:"packages"` // sorted by Name, unique
    SyncNames         []string  `json:"sync_names"`
    HoldPkg           []string  `json:"hold_pkg"`
    ConfigFingerprint string    `json:"config_fingerprint"`
    RootFingerprint   string    `json:"root_fingerprint"`
}

type Policy struct {
    IncludeForeign  bool     `json:"include_foreign"`
    IncludeOptional bool     `json:"include_optional"`
    Keep            []string `json:"keep"` // sorted unique installed package names
}

type Category string

const (
    CategoryCycle   Category = "cycle"
    CategorySeed    Category = "seed"
    CategoryCascade Category = "cascade"
)

type Candidate struct {
    Name     string   `json:"name"`
    Version  string   `json:"version"`
    Category Category `json:"category"`
}

type Protection struct {
    Package        string   `json:"package"`
    Reasons        []string `json:"reasons"`                   // sorted unique: explicit, keep, hold, foreign, optional, required_by
    OptionalOwners []string `json:"optional_owners,omitempty"` // sorted unique
    HoldPatterns   []string `json:"hold_patterns,omitempty"`   // sorted unique matched patterns
}

type Warning struct {
    Code    string         `json:"code"`
    Subject string         `json:"subject,omitempty"`
    Reason  string         `json:"reason"`
    Details map[string]any `json:"details,omitempty"`
}

type Selection struct {
    Targets           []Candidate  `json:"targets"` // sorted by Name
    Protected         []Protection `json:"protected"` // sorted by Package
    Warnings          []Warning    `json:"warnings"`
    SnapshotDigest    string       `json:"snapshot_digest"`    // "sha256:<64 lowercase hex>"
    PolicyFingerprint string       `json:"policy_fingerprint"` // "sha256:<64 lowercase hex>"
}

func (s Selection) TargetNames() []string // sorted names of Targets
```

`internal/orphan/errors.go`:

```go
// Error is a pure selection/metadata failure. Code is an existing planner/CLI
// mapping code (never arbitrary text). Reason is a closed token. Subject and
// Field may contain only a validated package/field token.
type Error struct {
    Code    string
    Reason  string
    Subject string
    Field   string
    Details map[string]any
}

func (e *Error) Error() string // fixed message from Code/Reason; no raw output
```

`internal/orphan/parse.go`:

```go
func ParseDependency(raw string) (Dependency, error)
func ParseProvision(raw string) (Provision, error)
func ParseOptionalDependency(raw string) (OptionalDependency, error)
func ParseBackupEntry(raw string) (BackupFile, error)
func PackageFromInfo(rec pacparse.InfoRecord) (Package, error)
func SnapshotFromRecords(records []pacparse.InfoRecord, syncNames, holdPkg []string,
    configFingerprint, rootFingerprint string) (Snapshot, error)
func NormalizePolicy(p Policy) (Policy, error)
```

`internal/orphan/match.go`:

```go
// Satisfies reports whether pkg satisfies dep by literal name/version or by
// any valid provides entry. It returns the matched provision raw spelling ("" for
// literal) for diagnostics. All matching packages are satisfiers; no provider
// choice is made.
func Satisfies(pkg Package, dep Dependency) (matched bool, matchedProvision string, err error)

func MatchingProvision(pkg Package, dep Dependency) (Provision, bool, error)
```

`internal/orphan/fnmatch.go`:

```go
type HoldPattern struct { /* unexported compiled atoms */ }

func CompileHoldPattern(pattern string) (HoldPattern, error)
func (p HoldPattern) Match(name string) bool
func (p HoldPattern) String() string
func MatchHold(pattern, name string) (bool, error) // CompileHoldPattern + Match
```

`internal/orphan/snapshot.go`:

```go
func SnapshotDigest(s Snapshot) (string, error)
func PolicyFingerprint(p Policy) (string, error)
```

`internal/orphan/select.go`:

```go
func Select(s Snapshot, p Policy) (Selection, error)
```

`Select` MUST be pure, deterministic, and free of map-iteration ordering; every
input slice is validated, copied/ordered, or rejected. It must not mutate its
inputs.

### 2.4 `internal/orphanacq` bounded acquisition package

Files:

- `internal/orphanacq/acquire.go`
- `internal/orphanacq/preflight.go`
- `internal/orphanacq/errors.go`

Exported API:

```go
// Error carries an existing canonical CLI error code plus a closed reason token.
// Raw child stdout/stderr, raw config text, paths, and environment values are
// never included.
type Error struct {
    Code    string // canonical existing CLI code, e.g. "runtime.error", "source.unavailable", "config.syntax", "cancelled"
    Reason  string
    Subject string
    Field   string
    Details map[string]any
}

func (e *Error) Error() string

type LoadConfigFunc func() (*pacmanconf.Config, error)

// Constants are the fixed non-configurable acquisition caps.
const (
    MaxQiiStdoutBytes     = pacparse.MaxQiiInputBytes   // 16 MiB
    MaxQiiStderrBytes     = 1 * 1024 * 1024             // 1 MiB
    MaxSyncStdoutBytes    = pacparse.MaxNameListInputBytes // 4 MiB
    MaxSyncStderrBytes    = 1 * 1024 * 1024             // 1 MiB
)

type Acquirer struct {
    Runner     pacman.Runner
    LoadConfig LoadConfigFunc
    // Test seams; nil uses os.Lstat/os.Open.
    Lstat func(string) (os.FileInfo, error)
    Open  func(string) (*os.File, error)
}

type Result struct {
    Config         plannerbridge.ResolvedConfig
    Snapshot       orphan.Snapshot
    Installed      plannerbridge.InstalledState
}

func New(runner pacman.Runner, load LoadConfigFunc) (*Acquirer, error)
func (a *Acquirer) Acquire(ctx context.Context) (*Result, error)
func CheckPreflight(cfg plannerbridge.ResolvedConfig) error // uses production fs when called directly
```

`Acquire` has no options that loosen caps, add network, accept `--root`, select a
config path, or write files.

### 2.5 `internal/plannerbridge` additions

File: `internal/plannerbridge/bridge.go` (additive types/functions; existing
ordinary behavior preserved).

```go
type SelectionMode string

const SelectionModeOrphans SelectionMode = "ORPHANS"

type OrphanOptions struct {
    IncludeForeign  bool     `json:"include_foreign"`
    IncludeOptional bool     `json:"include_optional"`
    Keep            []string `json:"keep"`
}

type SelectionSpec struct {
    Mode    SelectionMode `json:"mode"`
    Orphans OrphanOptions `json:"orphans"`
}

// ParseOrphanSelection validates canonical keep/opt-in input:
// - keep count <= orphan.MaxKeepEntries, total bytes <= orphan.MaxKeepBytes
// - each keep is a valid package name; duplicates rejected usage.invalid_argument
// - Keep is sorted bytewise and non-nil.
func ParseOrphanSelection(includeForeign, includeOptional bool, keep []string) (SelectionSpec, error)
```

Additive fields (all `omitempty`; nil/empty preserves existing canonical bytes):

```go
type Request struct {
    // ... existing fields unchanged ...
    Selection *SelectionSpec `json:"selection,omitempty"`
}

type ParseOptions struct {
    // ... existing fields unchanged ...
    Selection *SelectionSpec
}

type OrphanContext struct {
    Snapshot orphan.Snapshot `json:"snapshot"`
    Policy   orphan.Policy   `json:"policy"`
}

type Input struct {
    // ... existing fields unchanged ...
    Orphan *OrphanContext `json:"orphan,omitempty"`
}
```

Optional additive node field (ordinary remove leaves it empty/omitted):

```go
type ResolvedNode struct {
    // ... existing fields unchanged ...
    OrphanCategory string `json:"orphan_category,omitempty"` // "cycle"|"seed"|"cascade" for orphan selection
}
```

New internal constants/functions in plannerbridge:
- `selectionOrphan = "ORPHAN_SELECTION"` (value of `ResolvedNode.SelectionReason`
  for orphan-selected remove nodes),
- `validateOrphanConfig(ResolvedConfig) error`,
- `resolveRemoveOrphans(req, input, reqDigest, ctxDigest, diagnostics) (*Plan, error)`,
- `diagnosticFromOrphanError(*orphan.Error) Diagnostic`,
- `validateOrphanInstalled(orphan.Selection, InstalledAdapter) error`.

Existing `FixedPolicyV1`, `DefaultPolicyV1`, `FixedPolicyFingerprintV1`, and
`ResolvedConfig`/`InstalledState`/`Catalog` field sets MUST NOT change (adding
fields would change existing plan/context digests). Orphan policy is bound
through `Selection`/`OrphanContext`, not `FixedPolicyV1`.

### 2.6 CLI/app files

- `internal/cliargs/parse.go`: add options `--orphans`,
  `--include-foreign`, `--include-optional`, `--keep` and validation.
- `internal/app/app.go`: orphan euid/root gates; selection handoff.
- `internal/app/mutate.go`: no-op terminal, second-plan target extraction for
  `ActionRemove`, logging unchanged.
- new `internal/app/orphans.go`: `buildOrphanPlan` and orphan failure mapping.

`internal/logging`, `internal/elevation`, `internal/helperproto`,
`internal/planner`, `internal/officialsearch`, and `internal/pacmanconf` code
are not modified by this feature. `internal/version` is used as-is.

## 3. CLI options and validation order

### 3.1 New options

| Option | Arity/repeat | Applicable command | Rules |
| --- | --- | --- | --- |
| `--orphans` | flag, non-repeatable | `remove` only | Selects orphan mode. Zero package operands required; any operand is `usage.invalid_argument` (`2`). Cannot repeat (`usage.conflict`, `2`). |
| `--include-foreign` | flag, non-repeatable | `remove` with `--orphans` | Requires `--orphans`; otherwise `usage.missing_argument` (`2`) with `option:"--include-foreign"`, `missing:"--orphans"`. |
| `--include-optional` | flag, non-repeatable | `remove` with `--orphans` | Requires `--orphans`; otherwise `usage.missing_argument` (`2`) with matching details. |
| `--keep <pkg>` | value, repeatable | `remove` with `--orphans` | Requires `--orphans`; otherwise `usage.missing_argument` (`2`). Value is an exact installed package name, not repo-qualified/constraint/path/group/option-like; invalid names/duplicates are `usage.invalid_target`/`usage.invalid_argument` (`2`) in request parsing. Values starting with `-` are rejected as option values. |

`--orphans`/opt-ins are rejected on every other command as
`usage.unsupported_flag` (`2`). Existing `--recursive`/`--no-save` remain
unknown flags (`usage.unknown_flag`, `2`).

Existing `--dry-run`, `--yes`, `--plan-digest`, config/profile, `--offline`,
`--root` (subject to rejection), presentation flags, and `--no-input` retain
their existing applicability to `remove`.

### 3.2 Deterministic ordering

The existing validation order remains; orphan-specific additions are:

1. Pure argv/option syntax, duplicate/conflict, applicability, and option
   dependency (`--include-*`/`--keep` require `--orphans`): exit `2`.
2. euid-0 side-effect-free gate: if `command=="remove"` and
   `opts.Orphans && euid==0`, return `policy.root_execution_denied` (`5`)
   **regardless of `--dry-run`**, before config loading, path resolution, pacman
   invocation, or elevation. Details are the existing bounded
   `{"command":"remove"}` (no config/state read). Help/version remain exit `0`.
3. Pre-config root gate: for non-root `remove --orphans`, if `--root` is set,
   return `policy.root_override_denied` (`5`) for both dry-run and real
   invocations, before config loading/acquisition. (For real mutations the
   existing pre-config gate also orders `--root` before `--offline`,
   unattended/TTY, and elevation checks.)
4. Existing pre-config real package-mutation gates for `!DryRun`: `--root`
   (`policy.root_override_denied`), CLI `--offline` (`offline.refused`, `3`),
   unattended/non-TTY/`--no-input` (`policy.unattended_unsupported`, `5`), and
   missing `Elevation` (`elevation.unavailable`, `3`). No config/pacman query
   runs before these fail.
5. Config loading and strict fail-closed pacman configuration adaptation
   (Section 4.1); effective-config offline refusal for real mutations
   (`offline.refused`, `3`) immediately after config load.
6. Operand/selection validation (`plannerbridge.ParseRequest`): operands with
   `--orphans` (`usage.invalid_argument`, `2`); invalid/duplicate/oversized
   `--keep` (`usage.invalid_target` or `usage.invalid_argument`, `2`). For real
   mutations these occur after the step-4 gates.
7. Acquisition (snapshot #1), pure planning, digest check, dry-run/no-op,
   confirmation, acquisition (snapshot #2) revalidation, digest equality, helper
   execution.

The CLI unattended/non-TTY gate remains before config/acquisition and therefore
wins over all metadata/plan errors for real mutations.

## 4. Bounded read-only metadata acquisition

### 4.1 Config resolution and host identity

`Acquirer.Acquire` MUST obtain configuration only through the injected
`LoadConfig` (app passes `a.loadPacmanConfig`, which uses
`Deps.PacmanConfig`/`LoadPacmanConfig` or `pacmanconf.Load("/etc/pacman.conf")`).
There is **no synthetic fallback** analogous to `plannerConfigFromObserved`:

- nil loader/error/nil config -> `orphanacq.Error{Code:"config.unreadable",
  Reason:"pacman_config_unreadable"}`, exit `3`. No default repos, RootDir,
  DBPath, or HoldPkg may be invented.
- Before `plannerbridge.AdaptPacmanConfig`, resolve `Architecture = auto` with
  the same rule already used by mutation planning (`strings.EqualFold("auto")`
  -> host architecture; other entries trimmed; if empty keep absent so
  `AdaptPacmanConfig` fails closed). Use a shared pure helper
  `plannerbridge.ResolvePacmanArchitectures(configured []string) []string`
  (move/delegate the existing app helper; behavior unchanged).
- `plannerbridge.AdaptPacmanConfig` is authoritative for repositories, HoldPkg,
  RootDir/DBPath/CacheDir, root and config fingerprints. Its typed failures map
  through existing `mapError`/`ClassifyCode` (`config.syntax` -> exit `3`;
  `planner.metadata.invalid` -> `source.unavailable`, exit `3`).
- Require the resolved root identity to be the host root: canonical
  `Root.Kind=="HOST"`, `Root.RootPath=="/"`, `Root.AllowsHostMutation==true`,
  and `Root.DBPath` absolute/clean. Any non-host/alternate resolved root
  (including a configured non-`/` `RootDir`) fails closed with
  `policy.root_override_denied` (`5`), reason `alternate_root_unsupported`.
- `cfg.HoldPkg` (already sorted unique by `AdaptPacmanConfig`) is carried into
  the snapshot; patterns are compiled by `orphan.CompileHoldPattern` during
  selection. Unsupported/invalid patterns fail closed (Section 7.5).
- `cfg.ConfigFingerprint` and `cfg.Root.RootFingerprint` MUST be present and are
  included in the snapshot/digests.

No config directive is modified. `IgnorePkg`/`IgnoreGroup` remain in the
config fingerprint but do not filter orphan selection.

### 4.2 Read-only preflight (before pacman)

Preflight runs before invoking either pacman query, uses only `lstat`/bounded
`open` (`O_RDONLY|O_NOFOLLOW|O_CLOEXEC`), and creates/changes nothing. It MUST
prevent pacman from creating or updating local database metadata:

1. `<DBPath>/local` MUST exist as a real directory (not symlink), readable.
2. `<DBPath>/local/ALPM_DB_VERSION` MUST exist as a regular non-symlink file,
   readable, size `1..32` bytes. Its content after removing at most one final
   `\n` MUST match `^[0-9]{1,18}$` (bytewise ASCII digits, no spaces). Missing,
   non-regular, symlink, unreadable, oversized, or malformed -> fail closed.
3. `cfg.OfficialRepos` MUST contain at least one configured repository, and
   every repository name was already validated by `AdaptPacmanConfig`. For each
   configured repository `<repo>`, `<DBPath>/sync/<repo>.db` MUST exist as a
   regular non-symlink file, size `>=1`, and be openable read-only. `<DBPath>/sync`
   itself MUST be a real directory (not symlink).
4. A permission error (`EACCES`/`EPERM`) maps to `environment.permission` (`3`)
   with reason `orphan_preflight_permission`. Missing/unsafe/malformed local DB
   marker or sync DBs map to `source.unavailable` (`3`) with closed reasons
   `local_db_unavailable`, `local_db_version_invalid`,
   `sync_database_unavailable`, or `sync_repository_missing`. Details may name
   the repository/field but never raw file content or raw child output.

No lock (`db.lck`) is acquired, created, probed as authority, or deleted. No
directory is created on failure.

### 4.3 Fixed command vectors and order

After config resolution and preflight pass, `Acquire` runs exactly two process
invocations through `pacman.Runner.Run(ctx, "pacman", args...)`:

1. `pacman -Qii --color never`
2. `pacman -Slq --color never`

No `--`, operands, config/root/dbpath/cachedir overrides, `-Sy`, `-y`, `--json`,
`-p`, or refresh flags are passed. `ExecRunner`/`LimitedExecRunner` pins
`LC_ALL=C`/`LANG=C`. No shell is used. The same runner must be used for both
queries. If the first query fails, the second MUST NOT run. If context is
canceled between queries, return `cancelled` (`5`) without starting the next
query.

Both results are validated before parsing:

- `Res.ExitCode == 0` and `err == nil` required. Nonzero/runner error:
  - `ctx.Err()!=nil` or `errors.Is(err, context.Canceled/DeadlineExceeded)` ->
    `cancelled` (`5`), reason `orphan_query_cancelled`;
  - missing executable (`errors.Is(err, exec.ErrNotFound)` or the runner's
    bounded capture sentinel equivalent) -> `environment.missing_tool` (`3`),
    reason `pacman_unavailable`;
  - `pacman.ErrOutputLimit` -> `runtime.error` (`1`), reason
    `orphan_output_limit`;
  - all other runner/nonzero exits -> `runtime.error` (`1`), reason
    `orphan_query_failed`, with bounded non-content details
    `{"query":"info"|"synclist"}` only.
- Raw stderr is never parsed, echoed, logged, or placed in error details.
- Stdout/stderr byte lengths MUST be within fixed caps (Section 4.4). A content
  limit failure is `runtime.error` (`1`), reason `orphan_output_limit`.
- Successful `-Qii` stdout must parse with `pacparse.ParseQii`; successful
  `-Slq` stdout with `pacparse.ParseNameList`. Parser errors (malformed,
  control character, invalid UTF-8, duplicate/missing field, invalid name,
  too many records, input too large) are `runtime.error` (`1`), reason
  `orphan_metadata_invalid`, with a bounded parser-error kind token only.
  No stdout/stderr content is included.
- Non-empty bounded stderr on a zero-exit query is ignored for parsing and never
  surfaced raw; any actual failure manifests as nonzero exit/parser failure.

No query writes cache, state, logs, approval, consent, or journal. No network
call occurs.

### 4.4 Fixed acquisition/snapshot caps

All caps are compiled constants, non-configurable by CLI/config/env. Existing
`pacparse.MaxLineBytes = 65536` and `MaxInputBytes = 64 MiB` remain for existing
parsers.

| Cap | Value | Applies to |
| --- | --- | --- |
| `MaxQiiStdoutBytes` / `pacparse.MaxQiiInputBytes` | `16777216` (16 MiB) | `pacman -Qii` stdout and parser input |
| `MaxQiiStderrBytes` | `1048576` (1 MiB) | `pacman -Qii` stderr |
| `MaxSyncStdoutBytes` / `pacparse.MaxNameListInputBytes` | `4194304` (4 MiB) | `pacman -Slq` stdout and parser input |
| `MaxSyncStderrBytes` | `1048576` (1 MiB) | `pacman -Slq` stderr |
| `MaxQiiRecords` | `32768` | installed package blocks |
| `MaxNameListRecords` | `131072` | sync package names (before/after dedup count input) |
| `MaxDependencyTokenBytes` | `512` | one `depends` token |
| `MaxProvisionTokenBytes` | `511` | one `provides` token |
| `MaxOptionalEntryBytes` | `6144` | one raw `Optional Deps` entry |
| `MaxOptionalDescriptionBytes` | `4096` | optional dependency description |
| `MaxBackupEntryBytes` / `MaxBackupPathBytes` | `4112` / `4096` | one `Backup Files` entry/path |
| `MaxRelationEntriesPerPackage` | `4096` | each of depends/optdepends/provides per package |
| `MaxBackupFilesPerPackage` | `4096` | backup files per package |
| `MaxInstalledPackages` | `32768` | snapshot package count (same cap as `MaxQiiRecords`) |
| `MaxHoldPatternBytes` | `1024` | one compiled HoldPkg pattern |
| `MaxHoldPatterns` | `1024` | configured HoldPkg pattern count |
| `MaxKeepEntries` / `MaxKeepBytes` | `256` / `65536` | `--keep` request input |
| `MaxSelectionTargets` / `MaxSelectionTargetBytes` | `256` / `65536` | final helper `remove` operand list |

The production `Deps.OrphanRunner` is wired as one
`pacman.LimitedExecRunner{MaxStdoutBytes: MaxQiiStdoutBytes, MaxStderrBytes: MaxQiiStderrBytes}`
(the larger stdout cap is used so a single bounded runner serves both fixed
queries). The acquirer additionally enforces the tighter per-query caps
(`MaxSyncStdoutBytes` for `-Slq`) on every returned `Result`, including fake
runners in tests. Even a fake result exceeding a per-query cap fails
`runtime.error`.

### 4.5 Required `-Qii` fields, reason mapping, and record validation

Every parsed `-Qii` record MUST satisfy, before snapshot construction:

| Field | Requirement |
| --- | --- |
| `Name` | Required; `pacparse` name grammar; non-empty; unique across snapshot. Duplicate package name -> fail closed. |
| `Version` | Required; `pacparse` version grammar; non-empty; also valid for `internal/version` token grammar (`version.ParseConstraint("="+v)`). |
| `Architecture` | Required label, single-line non-empty, `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`. |
| `Install Reason` | Required label, single-line non-empty. Exact LC_ALL=C mapping: `"Explicitly installed"` or `"0"` -> `explicit`; `"Installed as a dependency for another package"` or `"1"` -> `dependency`; `"Unknown"` or any other nonempty value -> `unknown` (valid parse, selection blocker); empty/missing label/continuation -> malformed fail closed. Raw local-DB `%REASON%` missing and `0` are both rendered by pacman as `Explicitly installed`; missing raw reason is therefore explicit, raw `1` is dependency, any other raw value is rendered/treated as unknown and blocks automatic mutation. |
| `Depends On` | Required label; `None` -> empty; every entry parsed by `ParseDependency`; invalid token -> fail closed metadata blocker. |
| `Optional Deps` | Required label; `None` -> empty; every entry parsed by `ParseOptionalDependency`; descriptions never match. |
| `Provides` | Required label; `None` -> empty; every entry parsed by `ParseProvision`; invalid operator/version -> fail closed. |
| `Backup Files` | Required label; `None` -> empty; every entry parsed by `ParseBackupEntry`; availability is required even though backup paths are not graph edges. |
| Other labels | `Conflicts With`, `Replaces`, `Required By`, `Optional For`, `Groups`, license/size/date/etc are preserved by `pacparse` where existing but ignored by orphan graph/matching. `makedepends`/`checkdepends` are not local `-Qii` runtime fields and are ignored. |

Existing `pacparse` rejects duplicate labels, malformed labels, control
characters, invalid UTF-8, continuation without field, and lines/input over
limits. `ParseQii` adds required-label/record-count checks. `PackageFromInfo`
adds relation-token/backup/enum checks.

Raw reason mapping contract (same semantics as libalpm's local reader, used for
any raw `%REASON%` token or normalized reason fixture): missing/empty raw reason
and `0` -> `explicit`; `1` -> `dependency`; any other value -> `unknown`
selection blocker. The fixed `-Qii` acquisition path requires the `Install
Reason` label (missing label/empty value is malformed output, R-21) and maps its
LC_ALL=C rendering, where pacman renders missing/0 raw reason as `Explicitly
installed`.

### 4.6 Snapshot and installed-state construction

`SnapshotFromRecords`:

1. Converts each record with `PackageFromInfo` (fail closed on any invalid token).
2. Rejects duplicate names; sorts packages bytewise by `Name`.
3. Validates/canonicalizes `syncNames` via `ParseNameList` output: deduplicate
   and sort bytewise; each name valid; count/bytes caps.
4. Canonicalizes `HoldPkg` patterns: whitespace/empty already handled by config
   adaptation; reject NUL/control/non-ASCII or length > `MaxHoldPatternBytes`;
   sort unique bytewise; count <= `MaxHoldPatterns`.
5. Sets `Schema = SchemaSnapshot`, fingerprints from resolved config.
6. Records each list field as non-nil (empty slice) consistently for canonical
   JSON; preserves parser order within a package's `Depends`, `Provides`,
   `OptionalDeps`, `BackupFiles` (declaration order), sorted packages/sync
   names/patterns.

`Acquirer` builds `plannerbridge.InstalledState` from the same snapshot:

- `SnapshotID = SnapshotDigest(snapshot)`.
- For each package in snapshot order: `InstalledPackage{Name, Version, Arch,
  Reason: string(Reason), Provides: provision tokens ("name" or
  "name=version"), Depends: []planner.Dependency{Name,Constraint}, Conflicts:
  nil, Replaces: nil, SourceClass:"LOCAL", SourceID:""}`.
- Empty slices remain non-nil where existing adapters expect deterministic JSON
  (`Depends`/`Provides` empty slices; exact JSON equality with existing
  `InstalledState` canonicalization is handled by `plannerbridge`).
- `Input.Catalog` for orphan planning is a minimal deterministically built
  catalog: `SnapshotID = SnapshotDigest`, `AcquisitionMode = "OFFLINE"` if
  effective offline else `"ONLINE"`, `Offline = effectiveOffline()`,
  `Packages = []`, `MissingMetadata=false`, `Stale=false`, `Sources` = one
  `SourceSnapshot{ID: repo, State: SourceValid}` per configured repo in config
  order. No catalog is fetched.

## 5. Pure relation parsing and matching

### 5.1 Dependency token

`ParseDependency(raw string) (Dependency, error)`:

- raw length 1..`MaxDependencyTokenBytes`; reject whitespace, control,
  non-ASCII, or any byte outside the combined name/operator/version grammar.
- Find the first byte in `<`, `>`, `=`. If none: `Name=raw`, `Constraint=""`.
- If present: name prefix non-empty; longest operator at that position (`>=`,
  `<=`, `=`, `>`, `<`); bound remainder non-empty; bound valid via
  `version.ParseConstraint(op+bound)`. Reject extra operator characters and
  malformed/whitespace tokens. `Name` validated with the same package-name
  grammar as `pacparse.ValidatePackageName`; `Constraint = op+bound`.
- Do not normalize versions or release/epoch semantics.

### 5.2 Provision token

`ParseProvision(raw string) (Provision, error)`:

- raw length 1..`MaxProvisionTokenBytes`; reject `<`, `>`, `>=`, `<=` anywhere
  (only unversioned `name` or `name=version` allowed).
- Split at first `=`; more than one `=` rejected.
- Name non-empty and package-name valid. If `=` present, version non-empty,
  valid via `version.ParseConstraint("="+version)`; preserve raw version bytes.
- Unversioned (`Version == ""`) is distinct from any versioned provision.

### 5.3 Optional dependency and description

`ParseOptionalDependency(raw string) (OptionalDependency, error)`:

- raw length 1..`MaxOptionalEntryBytes`; reject control/empty.
- Strip exactly one trailing pacman installed marker if present:
  `" [installed]"` or `" [installed: <version>]"` where `<version>` is a valid
  version token (optional bounded length <=255). The marker is presentation
  only and is not stored/matched. An unrecognized trailing `" [installed..."`
  marker or malformed version is a token failure (fail closed).
- Split the remainder at the first `": "` (colon followed by space). The left
  part is dependency core; the right part is `Description` (length <=
  `MaxOptionalDescriptionBytes`, valid UTF-8/no control already guaranteed by
  pacparse; preserved informationally). No `": "` means empty description.
  A leading `": "` or empty dependency core fails closed. Colons inside an epoch
  version (not followed by space) do not split.
- Parse dependency core with `ParseDependency`; description text is never used
  for matching, edge creation, or protection decisions.

### 5.4 Backup Files entry

`ParseBackupEntry(raw string) (BackupFile, error)`:

- raw length 1..`MaxBackupEntryBytes`; reject control/empty.
- Recognize exactly one trailing state suffix: `" [modified]"`,
  `" [unmodified]"`, or `" [missing]"`; state is stored lowercase. Unknown
  suffix or missing suffix fails closed (pacman `-Qii` contract drift).
- Path prefix length 1..`MaxBackupPathBytes`, absolute (`/`), no NUL/control,
  clean (no `.`/`..`/empty path components) and preserved as raw.
- Backups are not requirement edges and do not protect/removes packages; they
  are available for backup-risk warnings.

### 5.5 Matching rules (`internal/version`)

All matching is pure and uses `internal/version` (`Compare`,
`ParseConstraint`, `CheckConstraint`):

1. **Literal match:** `pkg.Name == dep.Name` byte-exactly. If
   `dep.Constraint == ""` -> true. Otherwise
   `version.CheckConstraint(pkg.Version, dep.Constraint)` must be true; a version
   parse/check error is a fail-closed metadata error, never silently false.
2. **Provisions match:** any `prov` in `pkg.Provides` with `prov.Name ==
   dep.Name`:
   - unversioned dependency (`Constraint == ""`): any matching provision (with
     or without version) matches;
   - versioned dependency: provision MUST be versioned (`prov.Version != ""`)
     AND `version.CheckConstraint(prov.Version, dep.Constraint)` true. An
     unversioned `provides=foo` NEVER satisfies `foo>=1` or any versioned
     constraint. The provision's version (not the package's own version) is
     compared. Invalid provision constraints fail closed at snapshot build.
3. **Package satisfies dependency** if literal OR any provision matches. All
   packages in the snapshot satisfying a dependency are satisfiers; no provider
   is selected, ranked, preferred, or dropped. A package can satisfy a
   dependency via both literal and provides; package-level edge is added once.
4. **Self edge:** for every package `p` and every dependency `d` in
   `p.Depends`, if `Satisfies(p, d)` is true (by literal or by its own
   `provides`), the snapshot is a fail-closed blocker (Section 7.1 step 5). A
   self-provide with no self-satisfying dependency (R-20) is not an edge and is
   allowed.
5. **Excluded fields:** `Conflicts With`, `Replaces`, `Groups`, `Required By`,
   `Optional For`, `Backup Files`, `makedepends`, and `checkdepends` never create
   requirement or optional-reference edges. `Optional Deps` only create optional
   protection roots when optional inclusion is off; they never create required
   edges.

## 6. Digests and canonicalization

All digests use SHA-256 over exact UTF-8 JSON bytes with deterministic field
order produced by Go struct field order and no HTML escaping (`json.Marshal`),
formatted `"sha256:" + 64 lowercase hex` (same convention as `plannerbridge`).

### 6.1 Snapshot digest

`SnapshotDigest(s Snapshot)` validates and hashes:

```json
{
  "schema": "pscku.orphan.snapshot.v1",
  "packages": [
    {"name": "...", "version": "...", "arch": "...", "reason": "explicit|dependency|unknown",
     "depends": [{"name": "...", "constraint": "..."}],
     "optional_deps": [{"name": "...", "constraint": "...", "description": "..."}],
     "provides": [{"name": "...", "version": "..."}],
     "backup_files": [{"path": "...", "state": "modified|unmodified|missing"}]}
  ],
  "sync_names": ["..."],
  "hold_pkg": ["..."],
  "config_fingerprint": "sha256:...",
  "root_fingerprint": "sha256:..."
}
```

- `packages` sorted bytewise by `name`; `sync_names` deduped/sorted; `hold_pkg`
  sorted unique.
- Within a package, relation/backup arrays preserve validated parse/declaration
  order. Empty arrays serialize as `[]` (never `null`).
- Omitting optional empty `constraint`/`description`/`version` via struct tags is
  deterministic; canonicalization MUST use the exact `orphan` struct tags above.
- Any change to installed package metadata, install reason, sync name locality
  set, HoldPkg patterns, config fingerprint, or root fingerprint changes the
  snapshot digest.

### 6.2 Policy/keep fingerprint

`PolicyFingerprint(p Policy)` validates `NormalizePolicy(p)` and hashes:

```json
{
  "schema": "pscku.orphan.policy.v1",
  "include_foreign": false,
  "include_optional": false,
  "keep": ["..."]
}
```

`keep` is sorted bytewise and unique; empty `keep` serializes as `[]`. This one
fingerprint binds both opt-ins and explicit keep input. `Selection` returns this
fingerprint and `SnapshotDigest`.

### 6.3 Planner digest binding and ordinary compatibility

- `plannerbridge.RequestDigest`: `canonicalRequest` adds a `selection` field
  **only when `req.Selection != nil`**. Its canonical JSON is
  `{"mode":"ORPHANS","orphans":{"include_foreign":bool,"include_optional":bool,"keep":[sorted unique names]}}`
  with `keep` non-null `[]`. When `Selection == nil`, the previous field set and
  bytes are unchanged, so all existing ordinary request digests remain exact.
- `plannerbridge.ContextDigest`: adds an `orphan` field **only when
  `input.Orphan != nil`** with:
  `{"snapshot_digest":"sha256:...","policy_fingerprint":"sha256:..."}`.
  The digest values are computed from `input.Orphan.Snapshot` and
  `input.Orphan.Policy` (or verified equal to `orphan.SnapshotDigest`/
  `PolicyFingerprint`). When `Orphan == nil`, the previous context JSON bytes and
  digest are unchanged.
- `PlanDigest` continues to cover `request_digest`, `context_digest`, nodes,
  actions, diagnostics, etc. Therefore an orphan plan digest binds the exact
  selected sorted names, snapshot digest, config/root fingerprints, policy/keep
  fingerprint, request selection, and plan content. Re-running with a changed
  snapshot/config/keep produces a different plan digest and fails stale-plan
  comparison.
- Ordinary remove (`Selection == nil`, `Input.Orphan == nil`) has identical
  request/context/plan bytes and digests, identical `ResolvedNode` JSON (new
  `orphan_category` is omitted when empty), and identical execution/logging
  behavior.

## 7. Deterministic protected-root selection algorithm

### 7.1 Inputs and validation

`Select(s Snapshot, p Policy) (Selection, error)` operates only on `Snapshot`
and `Policy`:

1. Validate snapshot schema, non-empty config/root fingerprints, unique sorted
   package names, valid package/version/arch/reason/relations/backups/caps.
   Invalid -> `*orphan.Error{Code:"planner.metadata.invalid", Reason:...}`.
2. Validate policy with `NormalizePolicy`: `keep` entries are valid package
   names, no duplicates, count/bytes within caps, sorted unique. Invalid ->
   `Code:"usage.invalid_argument"`.
3. Compile every `s.HoldPkg` pattern with `CompileHoldPattern` (Section 7.5).
   Any compile error -> `Code:"config.syntax", Reason:"invalid_holdpkg_pattern"`
   (unsupported syntax reason `unsupported_holdpkg_pattern`). Fail closed; never
   treat an uninterpretable pattern as no-match.
4. **Unknown reason blocker:** if any package has `ReasonUnknown`, return
   `*orphan.Error{Code:"planner.metadata.invalid",
   Reason:"install_reason_unknown", Subject:<package>}`. This is the R-03
   fail-closed blocker: no selection is returned, so no mutation plan exists.
   The package is conceptually protected, reported, and automatic planning is
   blocked.
5. **Self-edge blocker:** if any package has a dependency satisfied by itself
   (Section 5.5), return `Code:"planner.metadata.invalid",
   Reason:"self_dependency", Subject:<package>` (R-21 fail-closed).
6. **Missing keep target:** every `p.Keep` name MUST exist in `s.Packages`;
   otherwise return `Code:"planner.package.not_found",
   Reason:"keep_not_installed", Subject:<keep>` (CLI `package.not_found`, `4`).
7. Build maps/slices deterministically: package names sorted bytewise; adjacency
   lists sorted unique; sync-name set exact byte match; hold pattern list sorted
   unique (already canonical, validate).

Any invalid dependency/provide/optional/backup token already fails in snapshot
building with `planner.metadata.invalid`; `Select` revalidates defensively.

### 7.2 Protected roots

For every installed package `p` in `L`:

- **explicit**: `p.Reason == ReasonExplicit` -> protected root.
- **unknown**: `p.Reason == ReasonUnknown` is already a blocker (never reaches
  candidate selection). It is also treated as protected for reporting.
- **keep/requested**: `p.Name` in `p.Keep` (explicit `--keep` only; no durable
  store) -> protected root with reason `keep`.
- **hold**: any compiled `HoldPkg` pattern matches `p.Name` -> protected root
  with reason `hold` and matched pattern recorded.
- **foreign**: when `!include_foreign` and `p.Name` is not in `SyncNames`
  (literal name absent from every configured sync DB's package-name union) ->
  protected root with reason `foreign`.
- **optional**: when `!include_optional`, for every installed owner `q` and
  every `d` in `q.OptionalDeps`, every installed package `r` where
  `Satisfies(r, Dependency{Name:d.Name,Constraint:d.Constraint})` is true is a
  protected root with reason `optional` and owner `q` recorded. If multiple
  owners/satisfiers, all are recorded; optional never chooses one provider.

A protected root can have multiple reasons; reasons and owners are sorted
unique for deterministic output. With `include_foreign=true`, foreign packages
are not roots by foreign status (but explicit/keep/hold/optional rules still
apply). With `include_optional=true`, optional references are ignored for root
protection and do not create required edges (but explicit/keep/hold/foreign rules
still apply).

### 7.3 Forward required closure (Reach)

Build required edges `q -> r` for every installed `q` and every `d` in
`q.Depends`, for every installed `r` where `Satisfies(r, d)` is true. All
satisfiers yield edges; no single provider is selected. Self edges are blocked
earlier.

`Reach` is the least fixed point starting from all protected roots and following
`q -> r` edges (if `q` is kept, every satisfier `r` of every required dependency
of `q` is kept). Iteration order is deterministic (sorted queue/adjacency), but
the resulting set is order-independent. Every package in `Reach` receives a
`Protection` entry with sorted root reasons and `required_by` reasons when it was
added solely via closure (immediate kept dependers sorted unique). If a package
is a root and also required, both reasons are retained.

### 7.4 Candidates and SCC categorization

Candidate set `R = { p in L | p.Reason == ReasonDependency && p.Name not in Reach }`.
Explicit packages are always roots; unknown packages block; therefore only
dependency-reason packages outside Reach can be candidates.

Build the candidate dependency graph induced by `R`: for each `q in R`, each
`r in R` where `r` is a satisfier of a `d in q.Depends`, add edge `q -> r`
(duplicates collapsed). Compute strongly connected components deterministically
(Tarjan/Kosaraju with nodes/edges visited in sorted name order). Since self edges
are blocked, a cyclic SCC has size >1.

Categorize each candidate with precedence **cycle > seed > cascade**:

1. `cycle`: candidate belongs to an SCC of size >1 in `R` (all members are
   `cycle`, even if also otherwise seed/cascade).
2. `seed`: candidate is not in a cycle and has no incoming required edge from
   any other candidate in `R` (equivalently no incoming required edge from any
   installed package: any kept/pre-protected depender would have placed it in
   Reach). Top-level orphan.
3. `cascade`: candidate is not in a cycle and has at least one incoming required
   edge from another candidate in `R` (required only by other candidates,
   including chains; acyclic).

`Selection.Targets` contains every candidate sorted bytewise by name with its
category/version. No candidate is omitted for being a provider; all satisfiers
outside Reach are candidates independently (provider conservatism: never select
one provider for retention/removal or perform redundant-provider cleanup).

### 7.5 HoldPkg matching (no `path.Match`)

`path.Match` MUST NOT be used for HoldPkg in orphan mode (it differs from libc
`fnmatch(pattern, name, 0)` in escaping, character classes, malformed-pattern
behavior, and separator assumptions). Existing ordinary planner code may retain
its historical behavior; orphan selection uses only `internal/orphan/fnmatch.go`.

Recommended implementation: a pure Go bytewise C-locale `fnmatch(0)` engine
(no cgo, preserving `CGO_ENABLED=0`) with conservative fail-closed compilation.
The v0.5 supported pattern subset MUST be exactly interpretable with libc
`fnmatch(..., 0)` in C locale over ASCII package names:

- literal ASCII bytes `0x20..0x7e` except `*`, `?`, `[`, `]` (outside bracket),
  and `\`;
- `*` matches zero or more bytes (including any byte since package names have no
  `/`, and `FNM_PATHNAME`/`FNM_PERIOD` are not set);
- `?` matches exactly one byte;
- bracket expression `[...]`: optional leading `!` negation, non-empty list of
  literal ASCII bytes and inclusive ranges `a-z` (byte order), with literal `]`
  allowed only as the first member after optional `!`, and literal `-` allowed
  only first/last; no escaping inside brackets.
- pattern length 1..`MaxHoldPatternBytes`; control/NUL/non-ASCII rejected.

The following constructs MUST fail closed at compile time with
`config.syntax` (`unsupported_holdpkg_pattern` / `invalid_holdpkg_pattern`),
never silently return "no match": backslash escapes, `^` negation, POSIX
character classes `[:...:]`, collating `[. .]`, equivalence `[= =]`, nested or
unclosed brackets, empty brackets `[]`/`[!]`, malformed/descending ranges,
control/NUL/non-ASCII bytes, and length overflow. This conservative fail-closed
behavior is acceptable parity; no pattern is accepted unless its semantics are
the supported subset above. Matching uses deterministic DP/backtracking bounded
by pattern/name lengths (no exponential blowup). Golden tests SHOULD compare the
supported subset against libc `fnmatch(..., 0)` in C locale.

All installed packages matching any compiled pattern are protected roots. As an
invariant, any selected candidate matching a hold pattern is a fail-closed
blocker `planner.hold.refused` (CLI `policy.holdpkg`, exit `5`); normal
algorithm never produces such a candidate. Plan `HoldPkg` flag stays false
because held packages are never targets in orphan mode.

### 7.6 Warnings, no-op, and output determinism

`Selection.Warnings` are generated deterministically, sorted by code then
subject bytewise:

- `planner.orphan.cycle` (warning): one per cyclic SCC with members sorted
  bytewise in details `{"cycle_members":[...]}` and subject the first member.
- `planner.orphan.foreign_protected` (warning): one aggregate when
  `!include_foreign` and at least one protected root has reason `foreign`;
  details `{"package_count": n}`.
- `planner.orphan.optional_protected` (warning): one aggregate when
  `!include_optional` and at least one protected root has reason `optional`;
  details `{"package_count": n}`.
- `planner.orphan.foreign_removed` (warning): one per selected candidate that is
  foreign when `include_foreign=true`; subject = package name; fixed message
  "foreign package selected by explicit --include-foreign".
- `planner.orphan.optional_removed` (warning): one per selected candidate that
  is optional-referenced by any installed package when `include_optional=true`;
  subject = package name; fixed message "optional dependency selected by explicit
  --include-optional".
- Backup warning is added by `plannerbridge`: if any selected target has
  non-empty `BackupFiles`, one warning `remove.backup_files` with fixed message
  "modified files may be saved as .pacsave" and bounded
  `{"package_count": n}`. This warning is informational; `.pacsave` behavior is
  pacman's.

No-op: when valid selection yields zero targets (and no error), `Selection`
returns an empty `Targets` slice, `SnapshotDigest`, `PolicyFingerprint`, and any
applicable protection warnings (e.g., foreign/optional protected). This is a
successful no-op, not an error. The planner produces a `RESOLVED` plan with zero
nodes/actions; the app exits successfully without confirmation, second snapshot,
elevation, or logging.

Determinism: no map iteration may affect output order, warnings, diagnostics, or
digests. All package/candidate/protected/warning lists are explicitly sorted.

## 8. Planner bridge integration

### 8.1 Request parsing and shape validation

- Existing `ParseRequest(op, rawTargets, opts)` behavior is unchanged when
  `opts.Selection == nil`.
- When `opts.Selection != nil`:
  - `op != OperationRemove` -> `usage.invalid_argument` (`2`).
  - `len(rawTargets) != 0` -> `usage.invalid_argument` (`2`),
    details `{"operation":"remove","option":"--orphans"}`; orphan mode never
    combines explicit targets with selection.
  - only `SelectionModeOrphans` accepted; `opts.Selection.Orphans.Keep`
    validated/normalized with `ParseOrphanSelection` (invalid package name ->
    `usage.invalid_target` (`2`); duplicate/overlimit -> `usage.invalid_argument`
    (`2`)); keep is sorted unique non-nil; `req.Selection` is a defensive copy.
- `validateRequestShape` enforces the same rules for manually constructed
  `Request` values: `OperationRemove` with `Selection != nil` requires zero
  targets, valid mode, canonical keep; `OperationRemove` with `Selection == nil`
  retains the existing one-or-more target requirement; selection on any other
  operation is rejected.

### 8.2 `Resolve` remove branch

In `resolveRemove`:

- If `req.Selection == nil`: require `input.Orphan == nil` (if present, fail
  closed `planner.metadata.invalid` reason `orphan_context_without_selection`),
  then execute the existing ordinary remove implementation byte-for-byte. This
  preserves ordinary targets, HoldPkg warning/refusal behavior, nodes/actions,
  and digests.
- If `req.Selection != nil`: call `resolveRemoveOrphans` (below). If
  `input.Orphan == nil` -> blocked `internal.invariant`/`planner.metadata.invalid`
  diagnostic (fail closed; app always supplies context).

`resolveRemoveOrphans(req, input, reqDigest, ctxDigest, diagnostics)`:

1. `validateOrphanConfig(input.Config)`:
   - validate repo names, architecture nonempty, root canonical host (`Kind ==
     "HOST"` or empty default, `RootPath == "/"`, `AllowsHostMutation`), no
     alternate root; failure -> blocked diagnostic with existing code
     `policy.root_override_denied` (`5`) for non-host root or `config.syntax`
     (`3`).
   - Do NOT validate HoldPkg via `path.Match`; `orphan.Select` compiles patterns
     via `CompileHoldPattern` and reports `config.syntax`.
2. Validate `input.Orphan`:
   - snapshot schema/fingerprints/packages valid (defensive);
   - `input.Orphan.Policy` normalized equals the normalized policy derived from
     `req.Selection.Orphans` (include flags + sorted unique keep); mismatch ->
     blocked `planner.metadata.invalid` reason `selection_context_mismatch`.
   - RequestDigest already includes `req.Selection`; ContextDigest includes
     `input.Orphan.Snapshot` digest and policy fingerprint.
3. Call `orphan.Select(input.Orphan.Snapshot, input.Orphan.Policy)`:
   - on `*orphan.Error`, convert with `diagnosticFromOrphanError` (stage
     `RESOLVE`, severity `error`, existing code mapped by `ClassifyCode`, fixed
     bounded message/hint; details include only `reason`, validated
     subject/field, and safe `snapshot_digest` metadata; no raw output), append,
     return blocked plan via `buildBlockedPlan` and first blocking error.
   - `Select`'s returned `SnapshotDigest`/`PolicyFingerprint` MUST equal the
     values recomputed from the snapshot/policy; mismatch -> blocked
     `internal.invariant`.
4. `AdaptInstalled(input.Installed)` as existing. Verify every selection target
   exists in adapted installed packages with matching name/version/arch and
   reason `dependency`; missing/mismatch -> blocked `planner.metadata.invalid`
   reason `installed_selection_mismatch`. (The app derives both from the same
   snapshot; this is defense against caller-crafted mismatched Input.)
5. Enforce helper `remove` limits on selection target names: count <=256 and sum
   of byte lengths <=65536. Exceeded -> blocked diagnostic code
   `planner.action.target_limit` (existing `planner.action.*` mapping ->
   `policy.refused`, exit `5`) with details `{"target_count": n}` or
   `{"target_bytes": n}`; hint to narrow with `--keep`/dry-run. Never batch.
6. Build `ResolvedNode` per selection target in sorted target order:
   - `PackageRef{SourceRank:-1, SourceID: inst.SourceID, Name, Version, Arch}`,
   - `Name/Version/Arch`, `Action: ActionRemove`,
   - `Reason: reasonDependency` (existing `"DEPENDENCY"` value),
   - `SourceKind:"LOCAL"`, `SourceRank:-1`, `Via: viaNotApplicable`,
   - `SelectionReason: selectionOrphan` (`"ORPHAN_SELECTION"`),
   - `OrphanCategory: string(candidate.Category)`,
   - `NodeID = makeNodeID(...)` existing algorithm.
   One `PlannedAction{Action:ActionRemove, NodeIDs:[nodeID], Phase:phaseRemove,
   RequiresElevation:true, TTYRequired:true, HoldPkg:false}` per node;
   prerequisites none; edges nil/empty; groups nil/empty (same shape as ordinary
   remove).
7. Verify no selected name matches any compiled HoldPkg pattern; if it does,
   block `planner.hold.refused` -> `policy.holdpkg` (`5`) (defense).
8. Convert `Selection.Warnings` to warning `Diagnostic`s (stage `RESOLVE`;
   warning severity -> `HintForDiagnostic` exit `0`), add backup warning if
   selected targets have `BackupFiles`; sort diagnostics via existing
   `sortDiagnostics`.
9. `finalizePlan` with `status` (`RESOLVED` unless diagnostics contain error),
   root from `canonicalRoot(input.Config.Root)`, `stagesFor(status, req,
   len(nodes)>0)`, `unchanged=nil`, `hold=false`. Plan digest computed by
   existing `ComputePlanDigest`; includes request digest (selection policy/keep),
   context digest (snapshot/policy/config/root), nodes with categories, warnings.
   No new `Plan` fields are added.

`diagnosticFromOrphanError` mapping (all existing codes; no new CLI error codes):

| orphan.Error Code / Reason | Diagnostic code | CLI code (family) | Exit |
| --- | --- | --- | --- |
| `planner.metadata.invalid` (unknown reason, self-edge, invalid metadata tokens, version/arch/duplicate, context mismatch, installed mismatch) | `planner.metadata.invalid` | `source.unavailable` (environment) | `3` |
| `config.syntax` (`invalid_holdpkg_pattern`, `unsupported_holdpkg_pattern`) | `config.syntax` | `config.syntax` (environment) | `3` |
| `planner.package.not_found` (`keep_not_installed`) | `planner.package.not_found` | `package.not_found` (not_found) | `4` |
| `planner.hold.refused` (`hold_candidate`) | `planner.hold.refused` | `policy.holdpkg` (policy) | `5` |
| `planner.action.target_limit` | `planner.action.target_limit` | `policy.refused` (policy) | `5` |
| `usage.invalid_argument`/`usage.invalid_target` (defensive policy validation) | same | same | `2` |

`HintForDiagnostic` for warning severity always yields exit `0`, so new
`planner.orphan.*` warning codes cannot fail a resolved plan.

### 8.3 Planner precedence and gates

Orphan planning uses the existing `evaluateGates` behavior:

- Real `remove` with `--offline` or effective config offline is refused
  `offline.refused` (`3`) before acquisition/snapshot #1 (pre-config CLI
  `--offline`; post-config effective offline). Dry-run offline is allowed
  (acquisition is local-only and needs no network).
- `unresolved_operations` check occurs as existing: dry-run warning, real
  mutation blocked `state.unresolved_operation` (`5`) before execution; orphan
  snapshot still may be acquired for dry-run only after config; real blocked
  plan never elevates.
- Alternate-root non-dryrun gate and root path checks: `--root` is already
  rejected pre-config; config root non-`/` is blocked in
  `validateOrphanConfig` as above.
- Blocked plan handling in app (`planBlockedFailure`) and unresolved
  diagnostics remain unchanged; no confirmation/elevation/logging for blocked
  plans.

## 9. App/CLI integration and exact execution sequence

### 9.1 App gates and buildPlan branch

Files: `internal/app/app.go`, `internal/app/orphans.go`,
`internal/app/mutate.go`, `internal/cliargs/parse.go`.

1. `cliargs` adds the four options/fields and checks:
   - `--orphans`/opt-ins only applicable to `remove`; other commands
     `usage.unsupported_flag` (`2`).
   - `--include-foreign`/`--include-optional`/`--keep` require `--orphans`
     (`usage.missing_argument`, `2` in `checkOptionDependencies`).
   - repeated `--orphans`/opt-in flags `usage.conflict` (`2`); `--keep` is
     repeatable (no duplicate-option conflict; duplicate values caught during
     request parsing as `usage.invalid_argument`).
   - option value parser rejects empty/control/NUL for `--keep`; package-name
     grammar/limit validation is in `plannerbridge.ParseOrphanSelection`
     (produces `usage.invalid_target`/`usage.invalid_argument`).
2. `App.Run` euid gate: before config loading, if `a.deps.Euid()==0 &&
   res.Command=="remove" && opts.Orphans`, emit `policy.root_execution_denied`
   (`5`) details `{"command":"remove"}`. This applies to `--dry-run` and
   `--root` combinations; it is side-effect-free and precedes root read-only
   admission. (Pure syntax errors identified by `cliargs.Parse` still occur
   before this gate per existing validation order; help/version remain exit `0`.)
3. `App.Run` orphan root gate for non-root: after euid gate, before config for
   both dry-run and real:
   `if res.Command=="remove" && opts.Orphans && opts.RootSet` -> return
   `policy.root_override_denied` (`5`), details
   `{"option":"--root","root":opts.Root}` (bounded path format as existing
   failure; do not echo alternate-root path into logs). Existing pre-config real
   mutation gate still runs its root/offline/TTY/elevation checks; no
   acquisition happens before all these gates.
4. `cmdPackageMutation` builds selection spec for `remove --orphans` after config
   loading and real-mutation pre-config gates:
   - `spec, err := plannerbridge.ParseOrphanSelection(inv.opts.IncludeForeign,
     inv.opts.IncludeOptional, inv.opts.Keep)`; error -> `mapError`.
   - `plannerbridge.ParseRequest(op, operands, ParseOptions{..., Selection:
     &spec})`; operands with `--orphans` -> `usage.invalid_argument`.
   - ordinary remove passes `Selection:nil` exactly as before.
5. `buildPlan` branches immediately:
   `if req.Operation == OperationRemove && req.Selection != nil { return
   a.buildOrphanPlan(ctx, inv, req, command) }`.
   `buildOrphanPlan` (new `internal/app/orphans.go`):
   - Resolve/root check: `resolveReadOnlyRoot` not used for orphan (`--root`
     rejected); root is `""`.
   - Select runner: `a.deps.OrphanRunner` if non-nil else `a.deps.Runner`; if
     nil -> `environment.missing_tool` (`3`) (same as runner required mapping).
   - Construct `orphanacq.New(runner, a.loadPacmanConfig)` (fail closed if runner
     nil); call `Acquire(ctx)`.
   - Map `*orphanacq.Error` through `mapOrphanAcquireError` to existing
     `newFailure` with its canonical Code/Reason (Section 4 error table) and no
     raw output.
   - Read `UnresolvedOperations` via existing `a.readUnresolvedOperations(inv)`
     (same gate/errors).
   - Build `plannerbridge.Input`:
     `Config: acq.Config`, `Installed: acq.Installed`, `Orphan:
     &plannerbridge.OrphanContext{Snapshot: acq.Snapshot, Policy:
     orphan.Policy{IncludeForeign: spec.Orphans.IncludeForeign,
     IncludeOptional: spec.Orphans.IncludeOptional, Keep:
     append([]string(nil), spec.Orphans.Keep...)}}`, deterministic minimal
     `Catalog` (Section 4.6), `UnresolvedOperations`.
   - Call `plannerbridge.Resolve(req, input)`; convert plan/errors exactly as
     `buildPlan` does (`planBlockedFailure`, `mapError`), return `planResult`.
6. Acquisition failure mapping:

| Acquisition condition | CLI error code | Exit | Reason detail |
| --- | --- | --- | --- |
| config load/adapt failure | existing `mapError` (`config.unreadable`/`config.syntax`/`source.unavailable`) | `3` | fixed bounded |
| non-host resolved config root | `policy.root_override_denied` | `5` | `alternate_root_unsupported` |
| preflight missing/unsafe local marker or sync DB | `source.unavailable` | `3` | fixed preflight reason |
| preflight permission | `environment.permission` | `3` | `orphan_preflight_permission` |
| runner nil/missing executable | `environment.missing_tool` | `3` | `runner_unavailable`/`pacman_unavailable` |
| runner nonzero/exec failure | `runtime.error` | `1` | `orphan_query_failed` |
| output cap exceeded | `runtime.error` | `1` | `orphan_output_limit` |
| parser/control/duplicate/missing/record cap/relation metadata invalid | `runtime.error` (parse) or `planner.metadata.invalid` blocked (relation/reason/self-edge) | `1` or `3` | fixed parser/metadata reason |
| context canceled/deadline | `cancelled` | `5` | `orphan_query_cancelled` |
| HoldPkg unsupported/invalid pattern | `config.syntax` | `3` | `invalid_holdpkg_pattern`/`unsupported_holdpkg_pattern` |
| missing `--keep` package | `package.not_found` | `4` | `keep_not_installed` |
| helper target limit exceeded | `policy.refused` | `5` | `planner.action.target_limit` |

### 9.2 Exact command flow (snapshot #1 → no-op/confirmation → snapshot #2 → helper)

`cmdPackageMutation` retains the existing sequence with orphan-specific
branches:

1. **Request** built as Section 9.1 (after pre-config/euid/root/config gates).
2. **Snapshot #1 and first plan:** `first := a.buildPlan(ctx, inv, req, command)`.
   For orphan remove this acquires a fresh snapshot (`-Qii` then `-Slq` per
   Section 4.3), runs pure selection/planner, and returns plan or failure.
   Acquisition/config/preflight/selection blockers fail here; no elevation or
   logging.
3. **First plan digest check:** if `--plan-digest` set and
   `plan.PlanDigest != inv.opts.PlanDigest` -> `plan.stale` (`5`) existing
   `stalePlanFailure` details (`plan_digest_mismatch`), no second snapshot.
4. **Dry-run terminal:** if `--dry-run`, return `buildDryRunData(plan, command,
   first.fresh)` as existing (data changes remove list, plan_digest,
   warnings). For orphan dry-run `fresh` is empty/nil (no network metadata);
   `manual_effect_flags` remains existing. Dry-run never prompts, confirms,
   elevates, logs, writes state/cache, or runs a second snapshot. If selection
   is no-op, changes empty, `requires_confirmation:false`, plan_digest still
   present and bound.
5. **No-op terminal (real):** if `req.Operation==OperationRemove &&
   req.Selection != nil` and the resolved plan has zero `ActionRemove` nodes
   (zero selected candidates; no blocked diagnostics/failure), return success
   terminal immediately:
   - no stderr confirmation prompt;
   - no second snapshot;
   - no `elevation.NewRequest`/`Elevation.Run`;
   - no structured logging events (actual-operation boundary not crossed);
   - data = existing `buildCompletedData(plan, command)` (`dry_run:false`,
     `completed:true`, `changes.removed:[]`, `operation:"remove"`, manual flags),
     warnings = `planWarningList(plan)`.
   `--yes`/`--plan-digest` do not create a mutation; digest was already checked.
6. **Summary/confirmation:** existing behavior prints `planSummaryText(command,
   plan)` to stderr (never stdout; for orphan it lists sorted `remove name
   version`), and unless `--yes`, asks existing `env.Confirm("Apply remove plan
   <digest>?")` on TTY (default No). Declined/cancel/EOF -> `cancelled` (`5`);
   no second snapshot/elevation/logging.
7. **Snapshot #2 revalidation:** `second := a.buildPlan(ctx, inv, req, command)`
   performs a fresh config load, preflight, `-Qii` + `-Slq` acquisition, and
   selection/planning exactly like snapshot #1.
   - If `second.failure != nil`: existing mapping converts it to `plan.stale`
     (`5`) with reason `"revalidation_failed"` and includes bounded diagnostics
     from the second failure; no elevation. (This includes second snapshot
     acquisition/parse/cancellation failure; it is treated as revalidation
     failure, not a mutation attempt.)
   - If `second.plan == nil || second.plan.PlanDigest != plan.PlanDigest`: fail
     `plan.stale` (`5`), reason `"plan_context_drift"`, details expected/actual
     digest; no elevation.
   - If `--plan-digest` set and second digest != requested -> `plan.stale`,
     reason `"plan_digest_mismatch"`; no elevation.
   - On equal digest, use **second plan** as `finalPlan`.
8. **Execute:** `executeOfficialMutation(ctx, inv, command, req, finalPlan)`:
   - For orphan selection (`req.Operation==OperationRemove &&
     req.Selection!=nil`), elevation operands MUST be the sorted exact package
     names of `finalPlan.Nodes` with `Action==ActionRemove` (second plan
     targets), NOT `req.Targets` (empty). They are already bytewise sorted by
     selection; re-extract in node order and pass to
     `elevation.NewRequest(elevation.ActionRemove, names...)`.
   - Ordinary remove continues to use `targetRawList(req)` exactly as existing.
   - `elevation.NewRequest` and helper revalidate exact remove grammar:
     1..256 unique exact package names, total operand bytes <=65536, no
     repo/version/options/paths; no batching or splitting. Any validation failure
     maps `helper.rejected` (`5`) before spawn. Orphan planner already blocks
     >256/64KiB (`policy.refused`); the helper/elevation check remains defense.
   - Helper maps to `pacman -R --color never -- <names...>`; no `-Rs`, `-Rn`,
     `-s`, `-c`, `--noconfirm`, `--nodeps`, `--dbonly`, `--noscriptlet`.
   - Confirmation/elevation/TTY behavior is existing: interactive stdin+stderr
     TTY required; non-TTY/real orphan already failed pre-config
     `policy.unattended_unsupported`; interactive pacman prompts preserved;
     HoldPkg prompt default No remains final if pacman config changed between
     snapshot and helper; exit status mapping unchanged.
9. **Logging:** unchanged placement around `a.deps.Elevation.Run`:
   - Only after all gates, second plan/digest equality, `elevation.NewRequest`,
     non-nil Elevation check. Dry-run, no-op, blocked, stale, cancelled, or
     failed-before-boundary invocations emit no events and create no logs.
   - `sess.commandStart("remove", targetCount)` and
     `sess.transactionStart("remove", targetCount)` before capturing start time;
     `targetCount = planTargetCount(finalPlan)` = exact number of
     `ActionInstall/Upgrade/Remove` nodes (for orphan, number of selected remove
     names). No target names, no `target_names`, no snapshot/policy/keep details.
   - Existing finish result/error/duration/exit-code mapping, operation
     `"remove"`, backend `"pacman"`. No schema/event/field change, no new log
     operation token.
10. **No other writes:** no durable journal/state/keep record; no cache; no new
    config/env. Existing logging may create its normal user log files only at
    the existing Elevation boundary. Existing operation result data
    `buildCompletedData(finalPlan, command)` reports removed names/versions.

### 9.3 Dry-run/JSON compatibility

- `dryRunData` remains the same schema/fields. For orphan dry-run,
  `operation:"remove"`, `changes.remove` sorted by name, `source:null` (LOCAL),
  `plan_digest` binds selection snapshot/policy/keep.
- Additive optional `orphan_category string json:"orphan_category,omitempty"`
  on `packageChange` (remove changes only; omitted for ordinary remove so output
  bytes remain unchanged). For orphan dry-run each remove change carries its
  `cycle`/`seed`/`cascade` category.
- Existing warnings array uses `planWarningList(plan)`; selection warning codes
  (`planner.orphan.*`, `remove.backup_files`) appear there unchanged.
- Completed `remove` data adds no required field; ordinary remove output is
  byte-identical.

## 10. Concurrency, TOCTOU, and residual limitations

- **Double snapshot is advisory-to-final-check, not transactional.** Snapshot #1
  acquires `-Qii` then `-Slq` without a pacman lock; a concurrent root pacman
  transaction or config/sync-DB change can occur between queries or between
  snapshot #1 and #2. The two separate read-only queries are not atomic: a
  package/sync DB may change between them. Any resulting difference changes the
  snapshot/context/plan digest; snapshot #2 catches changes before elevation
  and fails `plan.stale`. Changes after snapshot #2 and before/during helper
  execution remain possible; pacman's pre-commit dependency checks, HoldPkg
  prompt/default-No, lock handling, and exit status are final authority. pscku
  never claims atomic rollback or removes locks.
- **No pscku lock around preview/selection.** Read-only orphan previews may run
  concurrently; real executions serialize at pacman's `db.lck` inside the helper.
  A concurrent mutation can make the second plan stale or pacman's transaction
  fail; pscku reports it without retry/replan automatically.
- **Sync DB freshness/locality.** Foreign status uses the literal name set from
  existing `<DBPath>/sync/<repo>.db` files (`-Slq`) without refresh. Stale/missing
  sync databases can misclassify foreign; missing/unreadable configured sync DBs
  fail preflight closed (`source.unavailable`), and zero configured repos fail
  closed. Sync DB names do not prove AUR provenance; "foreign" is only literal
  absence from configured sync DBs.
- **Install reason limitations.** pacman exposes only explicit/dependency/unknown;
  reinstall/upgrade preserves old dependency reason. Without a durable requested
  store, a previously user-requested package with dependency reason is treated as
  a candidate unless supplied via `--keep`. `Unknown` reason blocks all automatic
  orphan planning (R-03) rather than guessing. v0.5 never rewrites `%REASON%` and
  does not call `pacman -D --asexplicit`.
- **Optional/reference semantics.** Optional protection uses installed packages'
  `Optional Deps` current snapshot and `[installed]` markers are ignored. With
  `--include-optional`, optional references neither protect nor create required
  edges; removing them can affect optional features of kept packages and emits
  warnings. With default protection, removing an optional owner may leave its
  optional dependency protected until a later run (`--orphans` again) or explicit
  `--include-optional`; this is deliberate conservative behavior.
- **HoldPkg config drift/parity.** Orphan protection uses compiled patterns from
  the snapshot config; pacman reads current config at helper execution. If config
  changes to hold a target after snapshot #2, pacman's interactive `HoldPkg`
  prompt (default No; `--noconfirm` never used) refuses. Unsupported pattern
  syntax fails closed rather than risking mismatch with libc `fnmatch(0)`.
- **Backup/filesystem effects.** `Backup Files` availability/state is captured
  for warnings only; pacman performs `.pacsave` behavior. Preview cannot prove
  filesystem permissions, mountpoints, hooks/scriptlets, or post-removal state.
  `Backup Files` state is part of snapshot digest; filesystem changes can cause
  replan conservatively.
- **`--keep` is not durable and not a pacman reason change.** It protects only
  the current invocation's protected roots and closure; it does not alter
  `%REASON%` or persist across invocations. Exceeding helper limits cannot be
  worked around by batching; fail closed and narrow the selection with `--keep`
  (more kept packages reduce targets) or defer.
- **No network, no alternate root, no recursive/no-save.** `--orphans` cannot
  inspect chroot/alternate roots, must be run as an unprivileged user on host
  config, and never passes recursive/no-save semantics to pacman. Backup files
  use normal `pacman -R` semantics.
- **Logging is non-fatal and unchanged.** Only existing user log sinks/events;
  logging failure never affects outcome; no target/snapshot/policy content is
  logged; root never logs.

## 11. R-01..R-21 behavior table (v0.5 orphan mode)

Notation: `E` explicit, `D` dependency, `U` unknown; default policy is
`include_foreign=false`, `include_optional=false`, `keep=[]`, HoldPkg from config.
Targets listed are sorted bytewise. Ordinary targeted remove behavior remains
unchanged for non-`--orphans` invocations.

| Fixture | Scenario | v0.5 `remove --orphans` result |
| --- | --- | --- |
| `R-01` | `E app` no deps; `D lib` no deps | Targets `[lib]` (seed). `app` protected explicit. |
| `R-02` | `E app` deps `[lib]`; `D lib` | Targets `[]` (no-op); `lib` in Reach from explicit `app`. |
| `R-03` | `U weird`; `D orphan` | Fail closed blocker `planner.metadata.invalid`/`install_reason_unknown` subject `weird`; no mutation plan (`source.unavailable`, exit `3`). `weird` reported kept/protected; `orphan` not executed. |
| `R-04` | `E app` deps `[virt>=2]`; `D p1` provides `[virt=2.1]`; `D p2` provides `[virt=1.0]` | `p1` protected via versioned provision satisfying `>=2`; `p2` not a satisfier -> candidate seed, targets `[p2]`. Unversioned provide would not satisfy versioned dep. |
| `R-05` | `E app` deps `[virt]`; `D p1`/`p2` provide `[virt]` | Both `p1` and `p2` are satisfiers in Reach; targets `[]`; no provider choice/redundant cleanup. |
| `R-06` | `E app` optdep `[opt: tool]`; `D tool`; `D lib` | Default: `tool` optional-protected root (owner `app`), `lib` candidate -> targets `[lib]`; warning optional protected. `--include-optional`: targets `[lib,tool]` (both seed) with optional-removed warning for `tool`. |
| `R-07` | `D O` depends `[lib]`; `D lib`; `E app` deps `[lib]`; `D extra` | `lib` Reach via `app`; `O`/`extra` seed candidates; targets `[O,extra]`. Without `app`: targets `[O,lib]`; `O` seed, `lib` cascade. |
| `R-08` | `D A` deps `[B]`; `D B` deps `[A]`; no explicit dependers | Candidates `A`,`B` in one cyclic SCC -> both category `cycle`, targets `[A,B]`, cycle warning. |
| `R-09` | `E app` deps `[A]`; `D A` deps `[B]`; `D B` deps `[A]` | Cycle reachable from explicit `app`: `A`,`B` in Reach; targets `[]`. |
| `R-10` | `E app`; `D foobar`; `HoldPkg=[foo*]` | `foobar` matches HoldPkg (supported `*`) -> protected root hold; targets `[]`. Targeted `remove foobar` (without `--orphans`) retains existing HoldPkg warning/prompt behavior. |
| `R-11` | `D reqpkg` deps `[sub]`; `--keep reqpkg`; `D sub`; `D orphan` | `reqpkg` keep root, `sub` Reach via required closure; targets `[orphan]`. Without `--keep`, `reqpkg` would be candidate (no durable requested store). |
| `R-12` | `D foreign-dep` not in S; `E app`; `D foreign-needed` not in S but `app` deps; `D native-orphan` in S | Default: `foreign-dep` + `foreign-needed` protected roots foreign (latter also Reach from app), `native-orphan` candidate seed -> targets `[native-orphan]`. `--include-foreign`: `foreign-dep` candidate seed, `native-orphan` candidate seed; `foreign-needed` still Reach via explicit `app`; targets `[foreign-dep,native-orphan]`, foreign-removed warning for `foreign-dep`. |
| `R-13` | `D same-name` local `2-1`, sync S has `same-name` `1-1`; `D dropped` absent from S; `E app` | Locality is literal name only: `same-name` native; `dropped` foreign protected; if no deps/reach, targets `[same-name]`. No AUR label inferred. |
| `R-14` | `E app` deps `[old]`; `D old`; `E app2` deps `[libfoo.so=1-64]`; `D libfoo` provides `[libfoo.so=1-64]` | Both `old` and `libfoo` are Reach from explicit packages; targets `[]`; versioned soname provision matches exactly via literal/provides model. Targeted removal of `libfoo` remains ordinary remove (unchanged). |
| `R-15` | `E app` deps `[dep, explicit-dep]`; `D dep`; `E explicit-dep` | Orphan sweep: `app` root reaches `dep`; `explicit-dep` explicit root; targets `[]`. (No `-Rss`/explicit cascade.) |
| `R-16` | `E app` deps `[dep]`; `D dep`; `E keeper` optdep `[dep: optional feature]` | Default: `dep` Reach via `app` and optional-protected root by `keeper`; targets `[]`. Orphan selection roots `app` explicit anyway; optional protection remains recorded for `keeper`. `--include-optional` does not remove `app`-reachable `dep` in orphan sweep. |
| `R-17` | `E app` deps `[dep]`; `D dep`; `dep` has backup file | `dep` Reach via `app` -> targets `[]`; if `dep` were a candidate, plan warning `remove.backup_files` (fixed message, count) and normal pacman `-R` preserves modified backup as `.pacsave`; no simulation. |
| `R-18` | Dry-run plus execution contract | Dry-run uses snapshot #1, no prompt/elevation/logging, returns digest-bound plan with optional `orphan_category`; real revalidates via snapshot #2 then uses exact sorted second-plan names with existing helper `ActionRemove` (`pacman -R --color never -- names`), <=256/64 KiB, no `-Rs`/`-Rn`, no shell/pipe; stale/drift -> `plan.stale` no elevation. |
| `R-19` | Empty candidate set (no orphans) | Selection targets `[]`; dry-run succeeds with empty remove changes / `requires_confirmation:false`; real returns terminal no-op success without confirmation, snapshot #2, helper, or logging; no `pacman -Qdtq` exit-1 ambiguity is used because queries are `-Qii`/`-Slq`. |
| `R-20` | `D selfprov` provides `[selfprov]` no deps; `E app` conflict/replaces; `D buildonly` with build/check deps only | Self-provide alone creates no edge/self-edge; `conflicts`/`replaces`/makedepends/checkdepends excluded; `selfprov` (and `buildonly` if dependency-reason with no runtime deps) remain seed candidates unless protected; targets contain them sorted. A package whose own `Depends` is satisfied by itself would instead block (Section 7.1). |
| `R-21` | Corrupt local DB entry, missing sync DB, unresolvable/invalid HoldPkg config, or read error during snapshot | Fail closed structured error/blocked plan before any mutation plan: malformed `-Qii`/`-Slq`/control/duplicate/size -> `runtime.error` (1); preflight missing/unsafe sync/local DB -> `source.unavailable` (3); permission -> `environment.permission` (3); invalid/unsupported HoldPkg -> `config.syntax` (3); invalid relation/unknown reason/self-edge -> `planner.metadata.invalid` blocked (`source.unavailable`, 3); cancellation -> `cancelled` (5). No elevation, no logs, no package changes, never infer no-holds/non-foreign from missing data. |

## 12. Required compatibility and test obligations

Implementation MUST include deterministic tests (fake `pacman.Runner`, temp
filesystem/config fixtures, no host pacman/elevation) covering:

1. **Acquisition/preflight:** exact argv for both queries (`pacman -Qii --color
   never`, `pacman -Slq --color never`), no shell/network/refresh, output caps
   for stdout/stderr, nonzero exits, cancellation before/between/after queries,
   malformed/control/UTF-8/duplicate/missing-field/too-many-record failures,
   missing/invalid `ALPM_DB_VERSION`, missing/symlink/unreadable sync DBs,
   missing config no synthetic fallback, non-host `RootDir` rejection, `--root`
   + `--orphans` rejection for dry-run/real, euid-0 refusal for dry-run/real.
2. **Parsing/matching:** versioned vs unversioned literal and provides, all
   satisfiers, optional description/installed-marker stripping (including epoch
   colon and no-description cases), backup suffix parsing, excluded fields,
   invalid token fail-closed, self-provide vs self-dependency.
3. **Selection:** R-01..R-21, SCC cycle>seed>cascade precedence, seed/cascade
   chains, provider conservatism, `--keep` roots/closure/missing keep, foreign
   and optional default/opt-in matrices, HoldPkg fnmatch supported subset and
   conservative fail-closed unsupported syntax (differential tests against libc
   `fnmatch(...,0)` in C locale recommended), no-op empty result, target
   count/byte limit blocker, deterministic byte-identical selection/warnings/
   digests across shuffled map/slice input.
4. **Planner/app integration:** ordinary remove request/context/plan digests
   unchanged when selection nil (golden old digests); orphan RequestDigest/
   ContextDigest/PlanDigest bind snapshot+policy+keep; zero-target selection
   request accepted only with Selection; snapshot #1/#2 drift -> `plan.stale`;
   dry-run no prompt/no elevation/no logs; real no-op no confirmation/no second
   snapshot/no elevation/no logs; execution uses second-plan sorted names;
   >256/64KiB blocks `policy.refused`; helper receives existing
   `remove <names...>` only; logging events only after Elevation boundary with
   `operation="remove"` and exact `target_count`, no target names/new fields;
   cancellation/refusal before boundary emits no logs.

The implementation MUST NOT modify `internal/helperproto`, `internal/elevation`
grammar/actions, `internal/logging` schema/events, durable state/cache/config
paths, or ordinary remove behavior/digests when selection context is nil.
