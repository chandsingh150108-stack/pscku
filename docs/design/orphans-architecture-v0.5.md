# pscku v0.5 orphan-removal architecture and algorithm contract

**Status:** Normative implementation contract for the additive v0.5
`pscku remove --orphans` feature. It defines the fixed package ownership,
read-only metadata acquisition, strict pacman configuration, pure dependency
matching, deterministic protected-root selection, planner/app integration,
digest binding, output/preview/warning/revalidation/logging flows, error/limit
rules, and compatibility guarantees.

This document is subordinate to and conforms to the normative audit-resolution
appendix [`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md),
which supersedes any conflicting wording in the v0.5 planning records. It is
consistent with:

- [`orphans-cli-v0.5.md`](orphans-cli-v0.5.md) (CLI/UX contract, where not
  superseded by the audit resolutions),
- [`orphans-test-v0.5.md`](orphans-test-v0.5.md),
- [`orphans-release-v0.5.md`](orphans-release-v0.5.md),
- [`../research/remove-orphans.md`](../research/remove-orphans.md) (pacman
  orphan/removal semantics and R-01..R-21 fixtures),
- [`../research/dependency-providers.md`](../research/dependency-providers.md)
  (relation grammar, versioned/unversioned provides, all-satisfier matching),
- [`../research/pacman-backend.md`](../research/pacman-backend.md) (fixed argv,
  no shell, read-only queries, resolved config),
- [`cli-contract.md`](cli-contract.md),
  [`security-model.md`](security-model.md),
  [`transaction-planner.md`](transaction-planner.md),
  [`logging-integration-v0.4.md`](logging-integration-v0.4.md),
  [`logs-cli-v0.4.md`](logs-cli-v0.4.md).

This document owns no Go implementation. It specifies exact files, exported
packages/types/functions, dependency direction, and observable behavior that the
implementation MUST satisfy.

**Normative language.** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119.
All constants, names, byte bounds, error codes, reasons, details keys, ordering,
and exit statuses below are normative. All timestamps are UTC. "Bytewise" means
ascending unsigned UTF-8 byte order. Arrays described as sorted are never
`null`; they are `[]` when empty. Package names/versions are raw ASCII byte
strings; ordering is Go string ordering over ASCII, never locale collation.

## 1. Fixed v0.5 scope

### 1.1 In scope

1. `pscku remove --orphans` with optional repeatable `--keep <pkg>` and optional
   `--include-foreign` / `--include-optional` opt-ins. `--orphans` takes zero
   operands; any operand (including after `--`) is `usage.invalid_argument`.
2. Bounded, read-only metadata acquisition through one injected
   `pacman.Runner` in exactly this order and argv:
   1. `pacman -Qii --color never`
   2. `pacman -Slq --color never`
   Same runner for both; the first failure prevents the second call. No shell,
   no operands, no `--`, no `-Sy`/refresh, no config/root/dbpath/cache overrides.
3. Strict fail-closed resolution of host pacman configuration
   (`pacmanconf.LoadStrict`) and read-only preflight checks before either
   pacman query.
4. Pure relation parsing/matching using `internal/version` and strict parser
   additions in `internal/pacparse`, deterministic protected-root closure,
   iterative candidate SCC categorization, all-satisfier provider conservatism,
   and stable diagnostics.
5. Additive `plannerbridge` selection/request/context/install-adapter fields,
   digest binding with orphan domain separation, and an orphan remove resolve
   branch. Existing ordinary canonical bytes/digests are unchanged.
6. Additive app/CLI wiring: `Deps.OrphanRunner`, `Deps.LoadOrphanConfig`,
   `internal/app/orphans.go`, `internal/cliargs` options/applicability/help, and
   app dispatch/gates.
7. Reuse of the existing elevation `ActionRemove` (`remove <exact names...>`)
   with the second revalidated plan's sorted candidate names, existing
   256-operand / 64 KiB limits, and no batching.

### 1.2 Explicit non-goals and unchanged boundaries

- **No helper action/grammar change.** `internal/helperproto`, `cmd/pscku-helper`,
  and `internal/elevation` keep exactly `install`, `remove`, and `full-upgrade`;
  no `remove-orphans`, `-Rs`, `-Rn`, `-Rc`, `-Rss`, `--include-*`, `--keep`, or
  recursive/no-save operand reaches the helper.
- **No new logging schema/events/fields.** Production logging schema/event
  packages and `internal/logging`/`logging_session.go` are unchanged. Orphan
  executions log only through the existing wrapper around `a.deps.Elevation.Run`
  with `operation="remove"`, `backend="pacman"`, and `target_count` equal to the
  exact final helper operand count. `target_names` stays nil; no package, keep,
  foreign, optional, snapshot, or plan content is logged.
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
  classified as-is; sync freshness is inferred only from existing sync-DB file
  mtimes and is advisory.
- **No alternate root.** `--root` combined with `--orphans` is a pure
  applicability error `usage.unsupported_flag` (`2`) at validation step 4 for
  both dry-run and real invocations, before euid/config/alternate DB access.
  After config resolution, raw host `RootDir` MUST be empty or exactly `/`
  (aliases such as `//`, `/.`, `/./`, and `/tmp/..` are rejected); if it is not,
  or an adapted resolved root is not host `/` (`Root.Kind != "HOST"`,
  `Root.RootPath != "/"`, or `Root.AllowsHostMutation != true`), it fails
  `policy.root_override_denied` (`5`) with details exactly
  `{"operation":"remove","reason":"alternate_root_unsupported"}` before any
  query. `DBPath` must be absolute and clean.
- **No `--recursive`, `--no-save`, targeted remove + `--orphans` combination,
  `-Rc`, `-Rnn`, `-Rss`, `--nodeps`, `--dbonly`, `--noscriptlet`, standalone
  `-D --asexplicit`, or automatic `--noconfirm`.** `--recursive`/`--no-save`
  remain `usage.unknown_flag` (`2`) everywhere, including with `--orphans`.
- **euid 0 refusal is environment-free.** Every executed `remove --orphans`
  invocation, including `--dry-run`, zero-candidate no-op, and cases with
  post-syntax operands, refuses euid `0` with `policy.root_execution_denied`
  (exit `5`) and details exactly `{"command":"remove"}`. This occurs at
  validation step 6 before environment lookup, path resolution/stat, config
  load, runner/pacman invocation, prompt, or stdin read. The error emitter MUST
  perform no `LookupEnv` (for example no `NO_COLOR`/`TERM` lookup) and MUST use
  the existing no-env log/error emission pattern. Help/version short-circuits
  still exit `0` before this gate. Root read-only admission is never used for
  orphan mode and root creates no logger.
- **Ordinary `remove <pkg>...` is unchanged.** Existing parser/config behavior,
  ordinary remove request/context/plan canonical bytes and digests, ordinary
  remove output bytes, ordinary `--root` behavior, ordinary helper/elevation
  mapping, and the v0.4 logging schema remain unchanged except where this
  contract freezes a new orphan-mode rule.

### 1.3 Terminology

- **Snapshot:** validated state from one `pacman -Qii` result, one
  `pacman -Slq` result, resolved configured repository order, HoldPkg patterns,
  architecture, canonical DBPath, and config/root fingerprints.
- **Protected root:** a package that MUST be kept (and whose required closure
  MUST be kept) before candidates are chosen.
- **Reach:** least fixed point of protected roots plus all installed satisfiers
  of their runtime `depends`.
- **Candidate:** an installed package with install reason `dependency` that is
  not in Reach.
- **Satisfier:** every installed package satisfying a relation by literal
  name/version or by a matching `provides` entry; all satisfiers count; no
  provider is selected or ranked.
- **Classification:** candidate category with precedence `cycle` > `seed` >
  `cascade`.

## 2. Fixed package ownership, dependencies, and APIs

### 2.1 Ownership (fixed)

| Location | Ownership |
| --- | --- |
| `internal/orphan` (new, pure) | Pure graph/model/selection/digest/fnmatch code. MUST NOT import I/O, process, network, `internal/app`, elevation, or `internal/plannerbridge` packages. Pure parser/version imports only. |
| `internal/orphanacq` (new) | Bounded read-only acquisition: strict config adaptation, preflight, single-runner invocation, parsing delegation, snapshot/installed-state construction, per-repo sync-DB mtime observation. |
| `internal/pacparse` (additive) | Strict `-Qii` / `-Slq` parser additions and reason/backup/relation validation; existing parser behavior retained. |
| `internal/pacmanconf` (additive) | Add `LoadStrict(path string) (*Config, error)`; existing `Load` behavior and tests unchanged. |
| `internal/pacman/limited_runner.go` (new fixed bounded production runner) | `LimitedExecRunner`: fixed executable, sanitized environment/cwd, per-query caps, deadlines, process cleanup. |
| `internal/plannerbridge` (additive) | Selection/request/context/install-adapter fields, digest binding/domain separation, orphan resolve branch. Existing ordinary canonical bytes/digests unchanged. |
| `internal/app/orphans.go` (new app wiring) | Strict config seam, orphan acquisition/planning/output/preview/warnings/freshness/revalidation mapping. |
| `internal/cliargs` and `internal/app` (changes) | CLI options/applicability/help/occurrence metadata and app dispatch/gates/terminal flows. |
| `internal/officialsearch` | **Not modified.** No orphan snapshot code or tests are added there. |
| `internal/orphans` | **Must not exist.** No package, file, or test path uses this name. |

The existing fixed helper (`cmd/pscku-helper`), `internal/elevation`,
`internal/helperproto`, `go.mod`, `internal/planner`, `internal/version`, and
production logging schema/event packages are not changed for v0.5 scope.
`internal/orphanacq` holds the strict config adaptation and acquisition logic;
no I/O or process code lives in `internal/orphan`.

### 2.2 Dependency direction (MUST)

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
     ├──► internal/cliargs / internal/errs / internal/jsonout
     └──► internal/orphan (read-only DTO/type use only)
internal/orphan ──► internal/version, internal/pacparse (pure parser code only)
internal/pacmanconf (LoadStrict only) ──► internal/orphan (fnmatch compiler only)
internal/plannerbridge ──► internal/orphan (pure types/functions only)
```

`internal/orphan` MUST NOT import `pacman`, `os`, `os/exec`, `context`,
filesystem/network packages, logging, elevation, helperproto, app, pacmanconf,
or plannerbridge. `internal/orphanacq` imports `plannerbridge` for
`ResolvedConfig`/conversion helpers; there is no cycle: `plannerbridge` imports
`orphan`; `orphan` does not import `plannerbridge`; `orphan` does not import
`pacmanconf`. `pacmanconf.LoadStrict` imports only the pure `orphan` fnmatch
compiler (no cycle).

### 2.3 `internal/pacparse` additive APIs

File: new `internal/pacparse/orphan.go` in package `pacparse` (no change to
existing function behavior). Existing `MaxLineBytes = 64 KiB`,
`MaxInputBytes = 64 MiB`, `InstallReason`, `ParseInstallReason`, and all
existing sentinel errors remain unchanged for existing callers.

New exported constants:

```go
const (
    MaxQiiInputBytes      = 16 * 1024 * 1024 // 16 MiB
    MaxQiiRecords         = 16384
    MaxQiiLineBytes       = 1 * 1024 * 1024  // 1 MiB
    MaxNameListInputBytes = 4 * 1024 * 1024  // 4 MiB
    MaxNameListRecords    = 131072
)
```

New sentinel errors:

```go
var (
    ErrTooManyRecords   = errors.New("pacparse: too many records")
    ErrDuplicatePackage = errors.New("pacparse: duplicate package name")
)
```

New exported types (JSON tags are part of the canonical orphan snapshot/API;
`internal/orphan` aliases them):

```go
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
    State string `json:"state"` // "modified" | "unmodified" | "unreadable" | "missing"
}
```

New exported functions:

```go
// ParseQii parses complete `pacman -Qii --color never` output for orphan
// acquisition. It reuses ParseInfo grammar, enforces MaxQiiInputBytes,
// MaxQiiLineBytes, MaxQiiRecords, existing per-line/block validation, required
// orphan labels, and duplicate-package rejection (ErrDuplicatePackage).
func ParseQii(input string) ([]InfoRecord, error)

func ParseQiiReader(r io.Reader) ([]InfoRecord, error)

// ParseNameList parses complete `pacman -Slq --color never` output: one valid
// package name per LF-terminated non-empty line, deduplicated and sorted
// bytewise. Empty input yields a non-nil empty slice; acquisition decides
// empty-output fail-closed handling. Enforces MaxNameListInputBytes/Records.
func ParseNameList(input string) ([]string, error)

func ParseNameListReader(r io.Reader) ([]string, error)

// ParseQiiInstallReason maps a raw local-DB %REASON% token / raw reason value.
// missing ("" or empty) or "0" -> InstallReasonExplicit; "1" ->
// InstallReasonDependency; any other non-empty value -> InstallReasonUnknown.
// It never maps an unrecognized value to dependency and never returns an error.
func ParseQiiInstallReason(raw string) InstallReason

func ParseDependency(raw string) (Dependency, error)
func ParseProvision(raw string) (Provision, error)
func ParseOptionalDependency(raw string) (OptionalDependency, error)
func ParseBackupEntry(raw string) (BackupFile, error)
```

Parser contract:

- `ParseQii` MUST call/retain the existing `ParseInfo` grammar (it MUST NOT
  create a looser second parser). It is field-aware for required labels:
  `Name`, `Version`, `Architecture`, `Install Reason`, `Depends On`,
  `Optional Deps`, `Provides`, `Backup Files`. Missing/duplicate/continuation
  on required scalar fields fails closed. It rejects literal `Architecture`
  `None`; `Architecture` must match
  `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; scalar required fields `Architecture`
  and `Install Reason` MUST NOT use continuation lines. List fields use the
  existing `None` sentinel distinction (`nil` absent vs non-nil empty).
- `Install Reason` output label remains required and its scalar value must be
  non-empty. For the LC_ALL=C rendered `-Qii` value, `ParseQii` maps
  `"Explicitly installed"` -> `explicit` and `"Installed as a dependency for
  another package"` -> `dependency`; raw numeric `"0"`/`"1"` map per
  `ParseQiiInstallReason`; any other non-empty value (`"Unknown"`, localized,
  future, other raw) -> `unknown` and never dependency. Missing label/empty
  value/continuation fails closed.
- Duplicate package names across `ParseQii` records fail with
  `ErrDuplicatePackage`. More than `MaxQiiRecords` records fail with
  `ErrTooManyRecords`. Lines longer than `MaxQiiLineBytes` fail with
  `ErrLineTooLong`; input/read exceeding `MaxQiiInputBytes` fails with
  `ErrInputTooLarge`. `ParseQiiReader` reads at most `MaxQiiInputBytes+1`
  bytes; `ParseNameListReader` reads at most `MaxNameListInputBytes+1`.
- `ParseNameList` deduplicates and sorts literal names bytewise; it rejects
  internal blank lines, leading/trailing whitespace, control characters,
  invalid UTF-8, invalid package names (`ErrInvalidName`), more than
  `MaxNameListRecords` names (`ErrTooManyRecords`), and oversized input/line.
  A single final LF is normal. Duplicate literal lines are allowed and
  deduplicated.
- Backup `Backup Files` entry statuses accepted exactly: `[modified]`,
  `[unmodified]`, `[unreadable]`, `[missing]`. Malformed/unknown suffix fails
  closed. `Path` is absolute, clean, non-empty, and preserved raw. Backup
  metadata is graph-inert and excluded from the snapshot digest.
- `ParseOptionalDependency`: accepts trailing markers `" [installed]"` and
  `" [installed: <version>]"` (marker presentation-only, not stored/matched);
  unrecognized/malformed marker fails closed. Entry max `6144` bytes;
  description max `4096` bytes; description is informational and never used
  for matching/edges/protection. Wrapping-prone `COLUMNS` is never inherited
  (runner env is sanitized).
- `ParseDependency`: raw length `1..512`; package-name grammar and
  `version.ParseConstraint` validation; first operator byte in `<`, `>`, `=`;
  longest operator (`>=`, `<=`, `=`, `>`, `<`); no normalization.
- `ParseProvision`: raw length `1..511`; only unversioned `name` or
  `name=version`; `<`/`>`/extra `=` rejected; version validated via
  `version.ParseConstraint("="+version)`; raw version bytes preserved.
- `ParseBackupEntry`: raw length `1..4112`; path length `1..4096`, absolute,
  clean, no NUL/control; exactly one accepted state suffix.

### 2.4 `internal/pacman` bounded production runner

File: new `internal/pacman/limited_runner.go`; existing `Runner`, `Result`,
`ExecRunner`, `Backend`, and builders are unchanged. Constants are compiled,
non-configurable, non-env-overridable:

```go
const (
    LimitedPacmanPath      = "/usr/bin/pacman"
    LimitedQueryTimeout    = 10 * time.Second   // per query
    LimitedAcquireTimeout  = 20 * time.Second   // total acquisition
    LimitedQiiStdoutBytes  = 16 * 1024 * 1024   // 16 MiB
    LimitedQiiStderrBytes  = 1 * 1024 * 1024    // 1 MiB
    LimitedSyncStdoutBytes = 4 * 1024 * 1024    // 4 MiB
    LimitedSyncStderrBytes = 1 * 1024 * 1024    // 1 MiB
)

var (
    ErrOutputLimit     = errors.New("pacman: output limit exceeded")
    ErrQueryDeadline   = errors.New("pacman: query deadline exceeded")
    ErrInvalidQuery    = errors.New("pacman: invalid orphan query vector")
)

// LimitedExecRunner implements Runner for orphan acquisition without a shell.
// It validates the exact allowed argv vectors, executes fixed /usr/bin/pacman
// (never PATH lookup), and imposes the fixed caps/deadlines below.
type LimitedExecRunner struct{}

func (LimitedExecRunner) Run(ctx context.Context, name string, args ...string) (Result, error)
```

`LimitedExecRunner` contract:

- Accepts only `name == "pacman"` with exact argv either
  `["-Qii", "--color", "never"]` or `["-Slq", "--color", "never"]`; anything
  else returns `ErrInvalidQuery` without spawning. No shell, no operands, no
  `--`, no `-Sy`/refresh, no config/root/dbpath/cache overrides.
- Executes fixed `/usr/bin/pacman` (never PATH), `cwd` `/`, stdin `nil`,
  environment allowlist exactly `LC_ALL=C` and `LANG=C` (no `PATH`, `LD_*`,
  `BASH_ENV`, `PACMAN_AUTH`, `SUDO_*`, `PSCKU_*`, proxies, secrets, `COLUMNS`).
- Bounded stdout/stderr for each query: `-Qii` stdout 16 MiB / stderr 1 MiB;
  `-Slq` stdout 4 MiB / stderr 1 MiB (keep at most cap+1 bytes for detection).
  On cap overflow or timeout, stop buffering, drain/discard bounded data, kill
  the child process (best-effort process-group SIGKILL cancellation; normal
  exits do not signal the process group), and wait using `WaitDelay`; never
  leave a running/unreaped child or open pipe. Residual upstream race: if
  cancellation or timeout coincides with child exit, os/exec may invoke the
  cancellation callback after the child has been reaped; the best-effort
  process-group SIGKILL to -PGID could therefore theoretically signal a
  recycled PID/PGID. Eliminating this requires kernel process-group handles or
  custom reap sequencing outside the current bounded runner design.
- Per-query deadline 10 s derived from the caller context; total acquisition
  deadline 20 s enforced by `orphanacq`. Caller context cancellation/deadline
  propagates to the child. Internal deadline expiry returns `ErrQueryDeadline`
  (a bounded runner failure mapped by the query error table); caller
  cancellation maps `cancelled` (`5`).
- On cap overflow returns `ErrOutputLimit` (with no capped content); `Result`
  may hold only bounded partial data. Non-empty stderr, nonzero exit, or any
  runner error fails the query even on exit 0. Raw stderr/stdout is never
  parsed, echoed, logged, or placed in error details.

### 2.5 `internal/pacmanconf` additive API

```go
// LoadStrict parses pacman.conf with strict orphan-mode validation:
// unmatched Include globs and duplicate repository section names are errors;
// orphan-mode validation rejects non-absolute explicit DBPath, empty/missing
// Architecture (no host fallback), and HoldPkg patterns that fail compilation
// under internal/orphan's fnmatch compiler/caps. Existing Load behavior and
// tests are unchanged for ordinary commands.
func LoadStrict(path string) (*Config, error)
```

`LoadStrict` applies the orphan fnmatch compiler (`CompileHoldPatterns`) and
HoldPkg cap checks (patterns <= `MaxHoldPatterns`, each <=
`MaxHoldPatternBytes`, total <= `MaxHoldTotalPatternBytes`); invalid/unsupported/
over-limit patterns fail with `config.syntax`-class errors. Ordinary
`pacmanconf.Load` and ordinary planner `path.Match` behavior are unchanged.

### 2.6 `internal/orphan` pure package API

Files and exported APIs (exact names/signatures; unexported helpers allowed):

`internal/orphan/types.go`:

```go
const (
    SchemaSnapshot = "pscku.orphan.snapshot.v1"
    SchemaPolicy   = "pscku.orphan.policy.v1"
    DomainDigest   = "pscku.orphan.digest.v1"

    MaxDependencyTokenBytes        = 512
    MaxProvisionTokenBytes         = 511
    MaxOptionalEntryBytes          = 6144
    MaxOptionalDescriptionBytes    = 4096
    MaxBackupPathBytes             = 4096
    MaxBackupEntryBytes            = 4112
    MaxRelationEntriesPerPackage   = 4096
    MaxBackupFilesPerPackage       = 4096

    // Fixed graph/output/hold/keep caps (normative; see Section 6.2).
    MaxInstalledPackages           = 16384
    MaxDependencyEdges             = 262144
    MaxProvenanceEntries           = 262144
    MaxRelationEntriesTotal        = 131072
    MaxSelectionOutputBytes        = 16 * 1024 * 1024
    MaxKeepOccurrences             = 1024
    MaxKeepEntries                 = 256
    MaxKeepRawBytes                = 65536
    MaxSelectionTargets            = 256
    MaxSelectionTargetBytes        = 65536
    MaxHoldPatterns                = 64
    MaxHoldPatternBytes            = 256
    MaxHoldTotalPatternBytes       = 4096
    MaxHoldMatchWork               = 67108864
    MaxDependencyMatchWork         = 67108864
)

type InstallReason = pacparse.InstallReason

const (
    ReasonExplicit   = pacparse.InstallReasonExplicit
    ReasonDependency = pacparse.InstallReasonDependency
    ReasonUnknown    = pacparse.InstallReasonUnknown
)

type Dependency         = pacparse.Dependency
type Provision          = pacparse.Provision
type OptionalDependency = pacparse.OptionalDependency
type BackupFile         = pacparse.BackupFile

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
    SyncNames         []string  `json:"sync_names"` // sorted unique literal names
    Repositories      []string  `json:"repositories"` // configured order
    HoldPkg           []string  `json:"hold_pkg"` // sorted unique patterns
    Architecture      []string  `json:"architecture"` // resolved architecture list
    DBPath            string    `json:"db_path"` // canonical absolute clean
    ConfigFingerprint string    `json:"config_fingerprint"`
    RootFingerprint   string    `json:"root_fingerprint"`
}

type Policy struct {
    IncludeForeign  bool     `json:"include_foreign"`
    IncludeOptional bool     `json:"include_optional"`
    Keep            []string `json:"keep"` // sorted unique validated names, non-nil
}

type Category string

const (
    CategoryCycle   Category = "cycle"
    CategorySeed    Category = "seed"
    CategoryCascade Category = "cascade"
)

// Candidate is the exact public `orphans.candidates[]` DTO.
type Candidate struct {
    Name           string   `json:"name"`
    Version        string   `json:"version"`
    Classification Category `json:"classification"`
    Reason         string   `json:"reason"` // always "dependency"
    Foreign        bool     `json:"foreign"`
    Optional       bool     `json:"optional"`
    OptionalOf     []string `json:"optional_of"`
    RequiredBy     []string `json:"required_by"`
}

// Protected is the exact public `orphans.protected[]` DTO.
type Protected struct {
    Name       string   `json:"name"`
    Version    string   `json:"version"`
    Reasons    []string `json:"reasons"` // sorted unique subset of explicit|foreign|hold|keep|optional|required_by
    RequiredBy []string `json:"required_by"`
    OptionalOf []string `json:"optional_of"`
}

// Output is the exact public `data.orphans` DTO (orphan mode only).
type Output struct {
    IncludeForeign  bool        `json:"include_foreign"`
    IncludeOptional bool        `json:"include_optional"`
    Keep            []string    `json:"keep"`
    NoOp            bool        `json:"no_op"`
    Candidates      []Candidate `json:"candidates"`
    Protected       []Protected `json:"protected"`
}

// ProtectedProvenance holds internal provenance not serialized in Output.
type ProtectedProvenance struct {
    Package        string   `json:"package"`
    HoldPatterns   []string `json:"hold_patterns"`
    OptionalOwners []string `json:"optional_owners"`
}

// Warning is an internal selection warning; `planner.orphan.*` codes are never
// user-facing warnings.
type Warning struct {
    Code    string         `json:"code"`
    Subject string         `json:"subject,omitempty"`
    Reason  string         `json:"reason,omitempty"`
    Details map[string]any `json:"details,omitempty"`
}

// Selection is the complete pure selection result. Output() returns the exact
// public orphans object DTO.
type Selection struct {
    IncludeForeign    bool
    IncludeOptional   bool
    Keep              []string
    NoOp              bool
    Candidates        []Candidate
    Protected         []Protected
    Provenance        []ProtectedProvenance
    HoldExclusions    []string // sorted installed dependency-reason packages protected by HoldPkg
    Warnings          []Warning // internal only; never emitted to user output/logs
    SnapshotDigest    string // "sha256:<64 lowercase hex>"
    PolicyFingerprint string // "sha256:<64 lowercase hex>"
}

func (s Selection) Output() Output
func (s Selection) TargetNames() []string // sorted candidate names
```

`internal/orphan/errors.go`:

```go
// Error is a pure selection/metadata/config/preflight failure. Code is an
// existing planner/CLI mapping code (never arbitrary text). Reason is a closed
// token. Subject/Field may contain only a validated package/field token.
type Error struct {
    Code    string
    Reason  string
    Subject string
    Field   string
    Details map[string]any
}

func (e *Error) Error() string // fixed bounded message from Code/Reason; no raw output
```

`internal/orphan/parse.go`:

```go
type SnapshotSource struct {
    Records           []pacparse.InfoRecord
    SyncNames         []string
    Repositories      []string
    HoldPkg           []string
    Architecture      []string
    DBPath            string
    ConfigFingerprint string
    RootFingerprint   string
}

func PackageFromInfo(rec pacparse.InfoRecord) (Package, error)
func SnapshotFromRecords(src SnapshotSource) (Snapshot, error)
func NormalizePolicy(p Policy) (Policy, error)
```

`internal/orphan/match.go`:

```go
// Satisfies reports whether pkg satisfies dep by literal name/version or any
// valid provides entry. It returns the matched provision raw spelling ("" for
// literal) for diagnostics. All matching packages are satisfiers; no provider
// choice is made.
func Satisfies(pkg Package, dep Dependency) (matched bool, matchedProvision string, err error)

func MatchingProvision(pkg Package, dep Dependency) (Provision, bool, error)
```

`internal/orphan/fnmatch.go`:

```go
type HoldPattern struct { /* unexported compiled atoms */ }

func CompileHoldPattern(pattern string) (HoldPattern, error)
func CompileHoldPatterns(patterns []string) ([]HoldPattern, error) // enforces MaxHoldPatterns/MaxHoldPatternBytes/MaxHoldTotalPatternBytes
func (p HoldPattern) Match(name string) bool
func (p HoldPattern) String() string
func MatchHold(pattern, name string) (bool, error) // CompileHoldPattern + Match
```

`internal/orphan/snapshot.go`:

```go
// SnapshotDigest hashes the canonical orphan snapshot+policy document described
// in Section 7.1 (installed semantic fields excluding backup state, sync name
// set, repository order, HoldPkg patterns, DBPath/architecture/config/root
// fingerprints, policy opt-ins/keep, and the orphan-mode domain).
func SnapshotDigest(s Snapshot, p Policy) (string, error)

func PolicyFingerprint(p Policy) (string, error)
```

`internal/orphan/select.go`:

```go
func Select(s Snapshot, p Policy) (Selection, error)
```

`Select` MUST be pure, deterministic, and free of map-iteration ordering; every
input slice is validated, copied/ordered, or rejected. It must not mutate its
inputs. Internal digest/fingerprint computations are cached; repeated digest
work is avoided.

### 2.7 `internal/orphanacq` bounded acquisition package

Files: `internal/orphanacq/acquire.go`, `internal/orphanacq/preflight.go`,
`internal/orphanacq/errors.go`.

```go
// Error carries an existing canonical CLI error code plus a closed reason token.
// Raw child stdout/stderr, raw config text, paths, and environment values are
// never included.
type Error struct {
    Code    string // canonical existing CLI-family code, e.g. "source.unavailable", "policy.refused", "config.syntax", "policy.root_override_denied", "cancelled"
    Reason  string
    Subject string
    Field   string
    Details map[string]any
}

func (e *Error) Error() string

type LoadConfigFunc func() (*pacmanconf.Config, error)

// Fixed non-configurable acquisition caps.
const (
    MaxQiiStdoutBytes   = pacparse.MaxQiiInputBytes       // 16 MiB
    MaxQiiStderrBytes   = 1 * 1024 * 1024                 // 1 MiB
    MaxSyncStdoutBytes  = pacparse.MaxNameListInputBytes  // 4 MiB
    MaxSyncStderrBytes  = 1 * 1024 * 1024                 // 1 MiB
)

// SyncDBObservation records one configured repository's sync DB observation
// in configured repository order for dry-run freshness (outside all digests).
type SyncDBObservation struct {
    Repo       string
    FetchedAt  time.Time // UTC sync-DB file mtime
    Valid      bool      // false = mtime missing/zero/pre-epoch/invalid (rollback is Valid with fetched_at kept)
}

type Result struct {
    Config           plannerbridge.ResolvedConfig
    Snapshot         orphan.Snapshot
    Installed        plannerbridge.InstalledState
    SyncObservations []SyncDBObservation // configured repo order; outside digest
}

// ResolveConfig performs strict orphan config resolution/adaptation:
// - calls load (must be the app injected LoadOrphanConfig or LoadStrict default);
// - rejects nil loader/error/nil config as config.unreadable (no synthetic
//   default repos/RootDir/DBPath/HoldPkg);
// - uses pacmanconf.LoadStrict semantics/validation and plannerbridge
//   adaptation; maps config.syntax/config.unreadable;
// - validates HoldPkg via orphan.CompileHoldPatterns/caps (config.syntax);
// - enforces host root identity and absolute clean DBPath (policy.root_override_denied
//   with details {"operation":"remove","reason":"alternate_root_unsupported"}).
func ResolveConfig(load LoadConfigFunc) (plannerbridge.ResolvedConfig, error)

type Acquirer struct {
    Runner pacman.Runner
    Config plannerbridge.ResolvedConfig // already resolved/validated strict host config
    Policy orphan.Policy                // normalized policy bound into SnapshotID/digests
    // Test seams; nil uses os.Lstat/os.Open.
    Lstat func(string) (os.FileInfo, error)
    Open  func(string) (*os.File, error)
}

func New(runner pacman.Runner, config plannerbridge.ResolvedConfig, policy orphan.Policy) (*Acquirer, error)
func (a *Acquirer) Acquire(ctx context.Context) (*Result, error)
func CheckPreflight(cfg plannerbridge.ResolvedConfig) error // uses production fs when called directly
```

`Acquire` has no options that loosen caps, add network, accept `--root`, select
a config path, or write files. `New` fails closed if `Runner` is nil
(`environment.missing_tool`/bounded reason). `Acquire` uses the single configured
`Runner` for both fixed queries, enforces total 20 s acquisition deadline and
per-query 10 s deadline, and never calls the second query after a first failure
or caller cancellation.

### 2.8 `internal/plannerbridge` additive APIs

File: `internal/plannerbridge/bridge.go` (additive types/functions; existing
ordinary behavior and field sets preserved).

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

// ParseOrphanSelection validates and canonicalizes orphan keep/opt-in input:
// - each keep is a valid exact package name (usage.invalid_target on malformed);
// - duplicates are allowed here and deduplicated after validation;
// - raw caps: distinct entries <= MaxKeepEntries, raw/recorded bytes <=
//   MaxKeepRawBytes (usage.invalid_argument with reason too_many_values or
//   value_bytes_exceeded);
// - returns keep sorted bytewise and non-nil; Mode is SelectionModeOrphans.
func ParseOrphanSelection(includeForeign, includeOptional bool, keep []string) (SelectionSpec, error)

// OrphanResolution exposes the exact validated selection used by a resolved
// orphan remove plan so the app can build the output DTO, preview, and warnings
// without recomputing or duplicating selection.
type OrphanResolution struct {
    Plan      *Plan
    Selection *orphan.Selection // nil for non-orphan resolutions
}

// ResolveOrphan is the additive app-facing orphan resolve entry point; it uses
// the same resolveRemoveOrphans path as Resolve and preserves ordinary Resolve
// behavior when req.Selection == nil.
func ResolveOrphan(req Request, input Input) (OrphanResolution, error)
```

Additive fields are appended at the end of existing structures with `omitempty`
so ordinary canonical JSON bytes and digests remain byte-identical:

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

type ResolvedNode struct {
    // ... existing fields unchanged ...
    OrphanCategory string `json:"orphan_category,omitempty"` // "cycle"|"seed"|"cascade" for orphan selection, appended last
}
```

New internal constants/functions/fields:
- `selectionOrphan = "ORPHAN_SELECTION"` (value of `ResolvedNode.SelectionReason`
  for orphan-selected remove nodes),
- `validateOrphanConfig(ResolvedConfig) error`,
- `resolveRemoveOrphans(req Request, input Input, reqDigest, ctxDigest string, diagnostics []Diagnostic) (*Plan, error)`,
- `diagnosticFromOrphanError(*orphan.Error) Diagnostic`,
- `validateOrphanInstalled(orphan.Selection, InstalledAdapter) error`.

Existing `FixedPolicyV1`, `DefaultPolicyV1`, `FixedPolicyFingerprintV1`, and
`ResolvedConfig`/`InstalledState`/`Catalog` field sets MUST NOT change (adding
fields would change existing plan/context digests). Orphan policy is bound
through `Selection`/`OrphanContext`, not `FixedPolicyV1`.

### 2.9 CLI/app files

- `internal/cliargs/parse.go`: add options `--orphans`, `--include-foreign`,
  `--include-optional`, `--keep` and validation/applicability/help/occurrence
  metadata.
- `internal/app/app.go`: env-free orphan euid gate, ordering, dispatch to
  orphan mutation path.
- `internal/app/mutate.go`: no-op terminal, second-plan target extraction for
  `ActionRemove`, dry-run/completed `orphans` data append, warning/preview flow,
  logging unchanged.
- new `internal/app/orphans.go`: strict config seam resolution,
  `buildOrphanPlan`, acquisition failure mapping, output/preview/warning/
  freshness/revalidation helpers.
- `internal/pacmanconf/pacmanconf.go`: additive `LoadStrict` only.
- `internal/officialsearch` is not modified; `internal/orphans` must not exist.

## 3. CLI options, applicability, keep bounds, and validation order

### 3.1 New options and keep values

| Option | Arity/repeat | Applicable command | Rules |
| --- | --- | --- | --- |
| `--orphans` | flag, non-repeatable | `remove` only | Selects orphan mode. Zero operands required; any operand (including after `--`) is `usage.invalid_argument` (`2`) at step 9. Repeat is `usage.conflict` (`2`). |
| `--include-foreign` | flag, non-repeatable | `remove` with `--orphans` | Requires `--orphans`; on ordinary `remove` `usage.missing_argument` (`2`) with `missing:"--orphans"`; on other commands `usage.unsupported_flag` (`2`). Repeat is `usage.conflict` (`2`). |
| `--include-optional` | flag, non-repeatable | `remove` with `--orphans` | Same rules as `--include-foreign`. |
| `--keep <pkg>` | value, repeatable | `remove` with `--orphans` | Requires `--orphans`; separate-form value beginning with `-` -> parser `usage.missing_argument` (existing missing-value behavior); empty/control-containing value -> `usage.invalid_argument` (empty and NUL/ASCII C0/DEL controls at parser option-value validation; Unicode Cc/Cf control/format characters and invalid UTF-8 at validation step 9); otherwise malformed package name -> `usage.invalid_target` with details `{"option":"--keep","value_index":<1-based keep occurrence>}`. Exact installed package-name grammar (`1..255` bytes, `^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$`), no repo/constraint/group/path/option-like. Duplicate values are allowed and deduplicated only after each value validates. |

- `--recursive` and `--no-save` remain unknown flags (`usage.unknown_flag`,
  exit `2`) everywhere, including with `--orphans`.
- `--root` combined with `--orphans` is always pure applicability
  `usage.unsupported_flag` (`2`) at step 4, before euid/config/alternate DB
  access, with a valid root value; parser syntax/duplicate errors are earlier.
  Details use command `"remove"`, option `"--root"` (existing bounded details
  including `argument_index`). Ordinary remove retains its existing `--root`
  behavior.
- Keep raw bounds (normative, enforced at step 9): at most **1024 raw
  occurrences** (`MaxKeepOccurrences`), at most **64 KiB (65536) total raw
  `--keep` value bytes across occurrences before dedup** (`MaxKeepRawBytes`),
  and at most **256 distinct names after dedup** (`MaxKeepEntries`). Violations
  are `usage.invalid_argument` (`2`) with details
  `{"option":"--keep","reason":"too_many_values"}` (occurrence or distinct
  count) or `{"option":"--keep","reason":"value_bytes_exceeded"}` (raw byte
  sum).
- New options are `ApplicabilityIgnored` on help/version, `Allowed` only on the
  `remove --orphans` path, and `Unsupported` elsewhere; on `remove` without
  `--orphans` step 5 dependency error takes precedence over `Unsupported`.
  `remove` help MUST show both usage lines (ordinary and orphan forms):
  `pscku remove <pkg>... [options]` and
  `pscku remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]... [options]`.
- Parser `Option`/`Result` structures MUST retain occurrence and argument/value
  index metadata sufficient to emit exact `argument_index` and `value_index` in
  step 9 and later errors.
- Existing `--dry-run`, `--yes`, `--plan-digest`, config/profile, `--offline`,
  presentation flags, and `--no-input` retain existing applicability to
  `remove`; `--no-config` disables pscku config/profile/registry discovery only
  and does not skip host pacman config, local DB, sync DBs, or HoldPkg.

### 3.2 Deterministic validation order (exact)

All executed `remove --orphans` invocations proceed in this order:

| Step | Check | Failure |
| --- | --- | --- |
| 1 | Pure argv/value syntax, unknown commands/options, missing values, boolean `=value`, help/version short-circuit. | `usage.*` (`2`) or help/version exit `0`; no env/path/config access. |
| 2 | Duplicate/conflict checks (repeated single-occurrence options including `--orphans`, opt-ins; `--keep` repeats allowed). | `usage.conflict` (`2`). |
| 3 | Existing pre-config source/kind policy exceptions (`--source external|aur`, `--kind pacman-repo`). | `policy.source_unsupported` (`5`) as baseline. |
| 4 | Applicability, including `--orphans` on non-`remove`, opt-ins/`--keep` applicability, and `--root` + `--orphans` (`usage.unsupported_flag`, `2`, command `"remove"`, option `"--root"`). | `usage.unsupported_flag` (`2`). |
| 5 | Option dependencies: on `remove` without `--orphans`, `--include-foreign`/`--include-optional`/`--keep` require `--orphans`. | `usage.missing_argument` (`2`, `missing:"--orphans"`). |
| 6 | euid-0 gate (Section 4.1): env-free, side-effect-free. | `policy.root_execution_denied` (`5`, details exactly `{"command":"remove"}`). |
| 7 | Real (not `--dry-run`) pre-config mutation gates in existing order: CLI `--offline` (`offline.refused`, `3`), non-TTY/`--no-input`/unattended (`policy.unattended_unsupported`, `5`), missing elevation boundary (`elevation.unavailable`, `3`). | Existing codes/exits; no prompt/elevation/logs. |
| 8 | Config/environment load (pscku config; strict host orphan config via `LoadOrphanConfig`/`LoadStrict` and adaptation, root-identity check, HoldPkg compile) and effective-config real offline refusal. | `config.syntax`/`config.unreadable` (`3`) / `policy.root_override_denied` (`5`) / `offline.refused` (`3`). |
| 9 | Operand and keep validation: any operand with `--orphans` -> `usage.invalid_argument` details `{"command":"remove","option":"--orphans","argument_index":<first operand 1-based index>}`; keep syntax/value validation, dedup, and raw caps (Section 3.1). | `usage.invalid_argument` / `usage.invalid_target` (`2`). |
| 10 | Read-only snapshot acquisition + plan + keep-installed lookup. Missing keep name -> `package.not_found` (`4`) details `{"operation":"remove","targets":[<sorted missing keep names>]}`. | `source.*`/`config.*`/`policy.*` as Sections 4–6. |
| 11 | Supplied `--plan-digest` comparison. | `plan.stale` (`5`, reason `plan_digest_mismatch`). |
| 12 | Dry-run/no-op return, or real preview -> confirmation unless `--yes` -> second full snapshot/plan revalidation (Section 7.5). | `cancelled`/`plan.stale` (`5`). |
| 13 | Execution and post-boundary logging. | Existing helper/elevation/transaction mappings. |

Real non-TTY/euid gates (steps 6–7) precede step 9; dry-run config errors
(step 8) precede step 9; supplied-digest mismatch (step 11) precedes prompt,
second snapshot, elevation, and logs. `--root` + `--orphans` at step 4 precedes
the euid gate.

## 4. euid/root/config gates, preflight, runner, and error mapping

### 4.1 euid 0 and root gates

- Every executed `remove --orphans` invocation, including `--dry-run`, zero
  candidate no-op, and cases with post-syntax operands, refuses euid `0` at step
  6 with `policy.root_execution_denied` (exit `5`) and details exactly
  `{"command":"remove"}`, before environment lookup, path resolution/stat,
  config load, runner/pacman invocation, prompt, or stdin read.
- The error emitter MUST be environment-free: no `LookupEnv` (including no
  `NO_COLOR`/`TERM` lookup), using the existing no-env log/error emission
  pattern. Help/version short-circuits exit `0` before this gate. Root
  read-only admission is never used for orphan mode and root creates no logger.
- `--root` + `--orphans` is rejected at step 4 (`usage.unsupported_flag`, `2`),
  never reaching config or alternate DB.
- After config resolution (step 8), raw host config `RootDir` MUST be empty or
  exactly `/` (aliases such as `//`, `/.`, `/./`, and `/tmp/..` are rejected);
  if it is anything else, or the adapted resolved root is not host `/`
  (`Root.Kind != "HOST"`, `Root.RootPath != "/"`,
  `Root.AllowsHostMutation != true`), fail `policy.root_override_denied`
  (exit `5`) with details exactly
  `{"operation":"remove","reason":"alternate_root_unsupported"}` before any
  query. `DBPath` must be absolute and clean.
- The CLI error table MUST include both `policy.root_execution_denied` and
  `policy.root_override_denied` rows with those exact details.

### 4.2 Strict orphan pacman configuration

- `pacmanconf.LoadStrict(path string) (*Config, error)` is additive. It rejects
  unmatched `Include` globs and duplicate repository section names, and applies
  the orphan-mode validation: non-absolute explicit `DBPath` -> `config.syntax`;
  empty or missing `Architecture` -> `config.syntax` with **no host fallback**;
  `HoldPkg` patterns compiled by the orphan fnmatch compiler (§6.5), with
  invalid/unsupported/over-limit patterns failing `config.syntax`. Ordinary
  `pacmanconf.Load` behavior and ordinary planner `path.Match` behavior remain
  unchanged.
- In orphan mode, `Architecture = auto` may be resolved only when explicitly
  configured (via the shared pure helper behavior); an empty/missing configured
  architecture list is never replaced with a host default and fails
  `config.syntax`.
- Host config resolution uses `LoadStrict("/etc/pacman.conf")` (or the existing
  configured fixed host path seam) through the app's injected loader; no new
  environment-variable/CLI config path seam is added. No synthetic fallback
  analogous to `plannerConfigFromObserved` exists: strict parse/validation
  failures (`pacmanconf.StrictSyntaxError` and bare/joined `ErrStrictSyntax`
  sentinels: unmatched Include globs, duplicate repo sections, non-absolute
  DBPath, empty/missing Architecture, invalid/unsupported/over-limit HoldPkg,
  with `HoldPkg` patterns sorted before compile validation) fail `config.syntax`
  (`3`) with bounded reason and closed allowlisted `field` details (`config`,
  `include`, `repositories`, `db_path`, `architecture`, `HoldPkg`; unsafe or
  overlong field omitted; joined non-strict errors remain `config.unreadable`);
  nil loader/config or loader I/O errors
  (missing/unreadable config file) fail `config.unreadable` (`3`) reason
  `pacman_config_unreadable`, with no default repos, RootDir, DBPath, or HoldPkg
  invented.
- `plannerbridge.AdaptPacmanConfig` is authoritative for repositories, HoldPkg,
  RootDir/DBPath/CacheDir, root/config fingerprints. Its typed failures map
  through existing `mapError`/`ClassifyCode` (`config.syntax` -> exit `3`;
  `planner.metadata.invalid` -> `source.unavailable`, exit `3`), except root
  override which maps to `policy.root_override_denied` as above.
- No config directive is modified. `IgnorePkg`/`IgnoreGroup` remain in the
  config fingerprint but do not filter orphan selection.

### 4.3 App seams (`internal/app`)

- `Deps.OrphanRunner pacman.Runner` is the orphan runner injection. When nil
  in production wiring the app uses the bounded production
  `pacman.LimitedExecRunner` from `internal/pacman/limited_runner.go` with the
  §4.5 caps. When both `Deps.OrphanRunner` and the test generic
  `Deps.Runner` are nil, production defaults to `LimitedExecRunner`; tests MUST
  inject `OrphanRunner` (or an intentional failing/empty runner) for orphan
  journeys. Missing binary/nil runner fails `environment.missing_tool` (`3`).
- Strict config injection is
  `Deps.LoadOrphanConfig func() (*pacmanconf.Config, error)`; when nil the app
  defaults to `pacmanconf.LoadStrict("/etc/pacman.conf")`. `LoadOrphanConfig` is
  the only orphan config seam. `Deps.PacmanConfig`/`LoadPacmanConfig` remain for
  ordinary commands and are not a production config-path override seam for
  orphan mode.
- The app builder accepts these injected config/runner/elevation/logger/euid/Now
  dependencies. Tests MUST NOT add a production config-path override seam.

### 4.4 Read-only preflight (before either pacman query)

Preflight creates/changes nothing and uses fd-based no-follow open + `fstat`
(`O_RDONLY|O_NOFOLLOW|O_CLOEXEC`/`O_DIRECTORY` as appropriate; test seams
`Lstat`/`Open` may be injected):

1. `<DBPath>/local` MUST be a real readable directory (not symlink).
2. `<DBPath>/sync` MUST be a real directory (not symlink).
3. `<DBPath>/local/ALPM_DB_VERSION` MUST be a regular readable non-symlink
   file of size `1..32` bytes whose content is 1..18 ASCII decimal digits
   optionally followed by exactly one final LF (supported marker value `9`;
   anything else—19+ digits, >32 bytes, extra LF/space/other bytes, non-digits,
   empty, missing, unreadable, or unsafe—fails `local_db_version_invalid`). A
   syntactically valid other integer ALPM marker/pacman DB version value fails
   `local_db_unavailable`.
4. `cfg.OfficialRepos` MUST contain at least one configured repository (zero
   configured repos fail `source.unavailable` reason `sync_repository_missing`).
   Every configured repository name was already validated by
   `AdaptPacmanConfig`; for each configured repository `<repo>`,
   `<DBPath>/sync/<repo>.db` MUST be a regular non-symlink file, size `>= 1`,
   openable read-only; missing repo db -> `sync_repository_missing`; unsafe/
   symlink/non-regular/empty/open failure -> `sync_db_unavailable`.
5. Permission error (`EACCES`/`EPERM`) on any required preflight path maps to
   `environment.permission` (`3`) with reason `orphan_preflight_permission`.
   Missing/unsafe local dir maps `source.unavailable` (`3`) reason
   `local_db_unavailable`; missing/malformed/unsafe marker maps
   `local_db_version_invalid`; missing sync dir or missing configured repo DB
   maps `sync_repository_missing`; symlink/non-regular/empty sync DB maps
   `sync_db_unavailable`; unsupported valid ALPM marker/DB version maps
   `local_db_unavailable`. Details may name the repository/field but never raw
   file content or raw child output.
6. Root identity MUST be host `/` and `DBPath` absolute/clean (checked in
   config resolution and defensively here).
7. Preflight records each configured sync DB's file mtime in configured repo
   order for dry-run freshness observation (outside all digests).

No writes, no locks, no `db.lck` probes, no directory creation on failure.

### 4.5 Fixed query vectors, bounded execution, and error mapping

After config resolution and preflight pass, `Acquirer.Acquire` runs exactly two
invocations through the single configured `Runner` in this exact order/argv:

1. `pacman -Qii --color never`
2. `pacman -Slq --color never`

No shell, operands, `--`, config/root/dbpath/cache overrides, `-Sy`/refresh, or
physical environment access is used. The same runner is used for both queries;
the first failure prevents the second call; context cancellation between
queries returns `cancelled` (`5`) without starting the next query. Every
mapped stdout/stderr byte cap is fixed and non-configurable:

| Cap | Value | Applies to |
| --- | --- | --- |
| `MaxQiiStdoutBytes` / `pacparse.MaxQiiInputBytes` | `16777216` (16 MiB) | `pacman -Qii` stdout and parser input |
| `MaxQiiStderrBytes` | `1048576` (1 MiB) | `pacman -Qii` stderr |
| `MaxSyncStdoutBytes` / `pacparse.MaxNameListInputBytes` | `4194304` (4 MiB) | `pacman -Slq` stdout and parser input |
| `MaxSyncStderrBytes` | `1048576` (1 MiB) | `pacman -Slq` stderr |

The acquirer additionally enforces the tighter per-query caps on every returned
`Result`, including fake runners in tests.

**Stderr + exit 0 fails closed.** Non-empty stderr **or** nonzero exit **or**
runner error fails the query even on exit 0. No stderr text is parsed, echoed,
logged, or placed in error details. Clean-stderr successful stdout is parsed:
`-Qii` via `pacparse.ParseQii`, `-Slq` via `pacparse.ParseNameList`.

Exact error mapping (fail closed):

| Condition | Error code / exit | Reason/details |
| --- | --- | --- |
| `-Qii` nonzero/stderr/runner failure (including cap overflow/timeout/internal deadline) | `source.unavailable` (`3`) | details `{"operation":"remove","reason":"local_db_unavailable"}` |
| `-Slq` nonzero/stderr/runner failure (including cap overflow/timeout/internal deadline) | `source.unavailable` (`3`) | details `{"operation":"remove","reason":"sync_db_unavailable"}` |
| Missing fixed binary or missing/nil runner | `environment.missing_tool` (`3`) | bounded reason `pacman_unavailable`/`runner_unavailable` |
| Preflight `EACCES`/`EPERM` | `environment.permission` (`3`) | reason `orphan_preflight_permission` |
| Missing/unsafe preflight path, marker, or sync DB | `source.unavailable` (`3`) | missing/unsafe local dir -> `local_db_unavailable`; missing/malformed/unsafe marker -> `local_db_version_invalid`; missing sync dir or missing configured repo DB -> `sync_repository_missing`; symlink/non-regular/empty sync DB -> `sync_db_unavailable`; unsupported valid marker/DB version -> `local_db_unavailable` |
| Clean-stderr malformed `-Qii` or `-Slq` output (grammar/control/UTF-8/line/input/record malformed) | `policy.refused` (`5`) | details `{"operation":"remove","reason":"installed_metadata_invalid"}` |
| Zero configured repositories | `source.unavailable` (`3`) | details `{"operation":"remove","reason":"sync_repository_missing"}` |
| Configured repos with empty/invalid `-Slq` names (empty output or invalid-name lines with >=1 configured repo) | `source.unavailable` (`3`) | details `{"operation":"remove","reason":"sync_db_unavailable"}` |
| Unsupported ALPM marker / pacman DB version | `source.unavailable` (`3`) | details `{"operation":"remove","reason":"local_db_unavailable"}` |
| Caller context cancellation/deadline | `cancelled` (`5`) | bounded cancel details |
| Strict config parse/validation failure (`StrictSyntaxError`/`ErrStrictSyntax`) | `config.syntax` (`3`) | bounded reason (`pacman_config_syntax` or `invalid_holdpkg_pattern`/`unsupported_holdpkg_pattern`) and field; no raw config |
| Config loader failure: nil loader/config, missing/unreadable host config, or I/O error | `config.unreadable` (`3`) | reason `pacman_config_unreadable`; no defaults invented |
| Non-host root / raw `RootDir` not empty or exactly `/` (aliases rejected) | `policy.root_override_denied` (`5`) | details exactly `{"operation":"remove","reason":"alternate_root_unsupported"}` |
| HoldPkg unsupported/invalid/over-limit pattern | `config.syntax` (`3`) | reason `unsupported_holdpkg_pattern`/`invalid_holdpkg_pattern` |
| Malformed installed relation/version/provides/optional/backup metadata or self-dependency | `policy.refused` (`5`) | details `{"operation":"remove","reason":"installed_metadata_invalid"}` |
| Unknown install reason | `policy.refused` (`5`) | details `{"operation":"remove","reason":"installed_reason_unknown"}` |
| Dependency-preservation invariant violation | `policy.refused` (`5`) | details `{"operation":"remove","reason":"dependency_preservation_failed"}` |
| Graph/output/hold-work cap exceeded | `policy.refused` (`5`) | details `{"operation":"remove","reason":"graph_limit_exceeded"}` |
| Selection target count/bytes cap exceeded | `policy.refused` (`5`) | details `{"operation":"remove","reason":"target_limit_exceeded"}` |
| Missing `--keep` package(s) | `package.not_found` (`4`) | details `{"operation":"remove","targets":[<sorted missing keep names>]}` |
| HoldPkg matched selected candidate (defense invariant) | `policy.holdpkg` (`5`) | reason `hold_candidate` |
| Supplied digest mismatch / second snapshot failure / second digest drift | `plan.stale` (`5`) | reasons `plan_digest_mismatch`/`revalidation_failed`/`plan_context_drift` |
| Keep syntax/raw bounds | `usage.invalid_target`/`usage.invalid_argument` (`2`) | exact Section 3.1 details |

Configured repositories with empty/invalid sync output MUST fail closed and
never yield "all foreign"/all-removable success; `--include-foreign` never
overrides this fail-closed rule. Zero repos never produces all-foreign success.

### 4.6 Closed reason tokens (stop reasons)

Orphan failures use only these closed reason tokens (details never contain raw
child/config/path/env text):

`local_db_unavailable`, `sync_db_unavailable`, `local_db_version_invalid`,
`sync_repository_missing`, `orphan_preflight_permission`,
`pacman_unavailable`, `runner_unavailable`, `orphan_query_cancelled`,
`installed_metadata_invalid`, `installed_reason_unknown`,
`dependency_preservation_failed`, `graph_limit_exceeded`,
`target_limit_exceeded`, `hold_candidate`, `invalid_holdpkg_pattern`,
`unsupported_holdpkg_pattern`, `keep_not_installed`,
`alternate_root_unsupported`, `plan_digest_mismatch`, `plan_context_drift`,
`revalidation_failed`.

## 5. Parser, snapshot, and installed-state contract

### 5.1 Required `-Qii` fields and record validation

Every parsed `-Qii` record MUST satisfy, before snapshot construction:

| Field | Requirement |
| --- | --- |
| `Name` | Required label; `pacparse` name grammar; non-empty; unique across snapshot. Duplicate package name fails closed with `ErrDuplicatePackage`. |
| `Version` | Required; `pacparse` version grammar; non-empty; valid for `internal/version` token grammar (`version.ParseConstraint("="+v)`). |
| `Architecture` | Required scalar label, single-line non-empty, not literal `None`, matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`. |
| `Install Reason` | Required scalar label, single-line non-empty. Mapping per §2.3/`ParseQiiInstallReason`: raw missing/`0` -> explicit; raw `1` -> dependency; rendered `"Explicitly installed"` -> explicit; rendered `"Installed as a dependency for another package"` -> dependency; any other non-empty value (`"Unknown"`, localized, other raw) -> unknown (valid parse, blocker in `internal/orphan`; never dependency). Missing label/empty value/continuation fails closed. |
| `Depends On` | Required label; `None` -> empty; every entry parsed by `ParseDependency`; invalid token fails closed metadata blocker. |
| `Optional Deps` | Required label; `None` -> empty; every entry parsed by `ParseOptionalDependency`; `[installed]` / `[installed: version]` markers accepted/stripped; malformed marker fails closed; descriptions never match; desc <=4096 bytes, entry <=6144 bytes. |
| `Provides` | Required label; `None` -> empty; every entry parsed by `ParseProvision`; invalid operator/version fails closed. |
| `Backup Files` | Required label; `None` -> empty; every entry parsed by `ParseBackupEntry`; exact states `[modified]`, `[unmodified]`, `[unreadable]`, `[missing]`; malformed/unknown suffix fails closed. Graph-inert and excluded from snapshot digest. |
| Other labels | `Conflicts With`, `Replaces`, `Required By`, `Optional For`, `Groups`, license/size/date/etc are preserved by `pacparse` where existing but ignored by orphan graph/matching. `makedepends`/`checkdepends` are not local `-Qii` runtime fields and are ignored. |

Existing `pacparse` rejects duplicate labels, malformed labels, control
characters, invalid UTF-8, continuation without field, and lines/input over
limits. `ParseQii` adds required-label/record-count/line-bound/duplicate-package
checks. `PackageFromInfo` adds relation-token/backup/enum/architecture checks.

### 5.2 Snapshot and installed-state construction

`SnapshotFromRecords`:

1. Converts each record with `PackageFromInfo` (fail closed on any invalid
   token/architecture/backup/reason/duplicate).
2. Rejects duplicate names; sorts packages bytewise by `Name`; enforces
   `MaxInstalledPackages`.
3. Validates/canonicalizes `syncNames`: deduplicate and sort bytewise; each name
   valid; count/bytes caps (`MaxNameListRecords` etc.).
4. Canonicalizes `HoldPkg` patterns: reject NUL/control/non-ASCII or length >
   `MaxHoldPatternBytes` (256); sort unique bytewise; count <= `MaxHoldPatterns`
   (64); total bytes <= `MaxHoldTotalPatternBytes` (4096).
5. Sets `Schema = SchemaSnapshot`, `Repositories` in configured repo order,
   architecture list, canonical absolute clean `DBPath`, and config/root
   fingerprints from resolved config; all MUST be present.
6. Records each list field as non-nil (empty slice) consistently for canonical
   JSON; preserves parser declaration order within a package's `Depends`,
   `Provides`, `OptionalDeps`, `BackupFiles`; packages/sync names/patterns sorted,
   repositories preserve configured order.

`Acquirer` builds `plannerbridge.InstalledState` from the same snapshot:

- `SnapshotID = orphan.SnapshotDigest(snapshot, policy)` (or the snapshot
  identity; the canonical plan binds snapshot+policy as Section 7.1). For
  installed-state `SnapshotID`, use the domain-separated snapshot digest; the
  app supplies the same policy used for selection so the digest binds both.
- For each package in snapshot order: `InstalledPackage{Name, Version, Arch,
  Reason: string(Reason), Provides: provision tokens ("name" or
  "name=version"), Depends: []planner.Dependency{Name,Constraint}, Conflicts:
  nil, Replaces: nil, SourceClass:"LOCAL", SourceID:""}`.
- Empty slices remain non-nil where existing adapters expect deterministic JSON.
- `Input.Catalog` for orphan planning is a minimal deterministically built
  catalog: `SnapshotID = SnapshotDigest`, `AcquisitionMode = "OFFLINE"` if
  effective offline else `"ONLINE"`, `Offline = effectiveOffline()`,
  `Packages = []`, `MissingMetadata=false`, `Stale=false`, `Sources` = one
  `SourceSnapshot{ID: repo, State: SourceValid}` per configured repo in config
  order. No catalog is fetched. (Catalog/offline affect only plan metadata, not
  orphan request/context/plan digests; see Section 7.1.)

## 6. Pure matching, graph algorithm, caps, blockers, and HoldPkg

### 6.1 Matching rules (`internal/version`)

All matching is pure and uses `internal/version` (`Compare`, `ParseConstraint`,
`CheckConstraint`):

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
4. **Self edge blocker:** for every package `p` and every dependency `d` in
   `p.Depends`, if `Satisfies(p, d)` is true (by literal or by its own
   `provides`), the snapshot is a hard fail-closed blocker
   `policy.refused` (`5`) reason `installed_metadata_invalid`, subject `p`, no
   plan. Self-`provides` without a self-satisfying dependency is harmless and
   does not create an incoming edge.
5. **Excluded fields:** `Conflicts With`, `Replaces`, `Groups`, `Required By`,
   `Optional For`, `Backup Files`, `makedepends`, and `checkdepends` never
   create requirement or optional-reference edges. `Optional Deps` only create
   optional protection roots when optional inclusion is off; they never create
   required edges.

### 6.2 Implementation requirements and fixed caps

Implementation requirements:

- Build one-time indexes by literal name and by provided name; represent edges
  by integer package indices.
- Iterative SCC (no recursive/depth-unbounded traversal); no all-pairs scanning;
  cache normalized digest/fingerprint; avoid repeated digest recomputation; return
  output DTOs separate from selection internals; no map iteration may affect
  order/output/digests.
- Cache satisfier matches per unique `(name,constraint)` key shared across
  `Depends` and `OptionalDeps`; apply duplicate dependency keys once per
  package; charge unique-key candidate scans against `MaxDependencyMatchWork`
  with a deterministic pre-check before provider scanning and overflow-safe
  budgets; over-cap fails closed `policy.refused` (`5`) `graph_limit_exceeded`
  with no plan.
- Deterministic validation without input mutation: sort package copies by name
  before duplicate detection (smallest duplicated name wins) and field
  validation; sort raw `SnapshotSource.Records` by raw Name before duplicate/
  field checks; sort `HoldPkg` patterns before compile validation; validate all
  raw `--keep` occurrences before raw caps and dedup. Enforce
  `MaxRelationEntriesTotal` in `SnapshotFromRecords` and snapshot/digest
  validation APIs as well as selection; relation counts include
  `Depends`+`OptionalDeps`+`Provides`.

Performance checklist: one-time literal/provides indexes; integer-indexed edges;
iterative SCC with no recursion/unbounded depth; no all-pairs scanning; cached
snapshot/policy/selection digests with no per-node recomputation; satisfier
matching cached per unique `(name,constraint)` shared by
`Depends`/`OptionalDeps` with duplicate dependency keys applied once per
package; deterministic pre-check and overflow-safe matching budgets against
`MaxDependencyMatchWork`; relation-total caps enforced in snapshot/digest APIs
and selection; near-cap adversarial fixtures bounded and deterministic.

Fixed caps (all compiled; no CLI/config/env adjustment; no truncation):

| Constant | Value | Failure |
| --- | --- | --- |
| `MaxInstalledPackages` | 16384 | `policy.refused` (`5`) `graph_limit_exceeded` |
| `MaxDependencyEdges` | 262144 | `policy.refused` (`5`) `graph_limit_exceeded` |
| `MaxProvenanceEntries` | 262144 | `policy.refused` (`5`) `graph_limit_exceeded` |
| `MaxRelationEntriesTotal` | 131072 | `policy.refused` (`5`) `graph_limit_exceeded` |
| `MaxSelectionOutputBytes` | 16 MiB | `policy.refused` (`5`) `graph_limit_exceeded` |
| `MaxKeepOccurrences` | 1024 | `usage.invalid_argument` (`2`) `too_many_values` |
| `MaxKeepEntries` | 256 | `usage.invalid_argument` (`2`) `too_many_values` |
| `MaxKeepRawBytes` | 65536 | `usage.invalid_argument` (`2`) `value_bytes_exceeded` |
| `MaxSelectionTargets` | 256 | `policy.refused` (`5`) `target_limit_exceeded` |
| `MaxSelectionTargetBytes` | 65536 | `policy.refused` (`5`) `target_limit_exceeded` |
| `MaxHoldPatterns` | 64 | `config.syntax` for HoldPkg compile limits |
| `MaxHoldPatternBytes` | 256 | `config.syntax` for HoldPkg compile limits |
| `MaxHoldTotalPatternBytes` | 4096 | `config.syntax` for HoldPkg compile limits |
| `MaxHoldMatchWork` | 67108864 | `policy.refused` (`5`) `graph_limit_exceeded` (no plan) |
| `MaxDependencyMatchWork` | 67108864 | `policy.refused` (`5`) `graph_limit_exceeded` (no plan; fixed satisfier-matching work cap) |

- Derived/output caps fail `policy.refused` (exit `5`) reason
  `graph_limit_exceeded`.
- Target caps fail `policy.refused` reason `target_limit_exceeded` (exit `5`)
  before dry-run success, confirmation, elevation, or logs.
- Keep caps fail `usage.invalid_argument` (exit `2`).
- No derived limit truncates output or lists; all fail closed.

### 6.3 Graph blockers and classification

`Select(s Snapshot, p Policy) (Selection, error)` validation order is
deterministic; all blockers produce no executable nodes/plan and no Selection:

1. Validate snapshot schema, non-empty config/root/DBPath/architecture,
   unique sorted package names, valid package/version/arch/reason/relations/
   backups/caps. Malformed relation/version/provides/optional/backup metadata ->
   `policy.refused` (`5`) reason `installed_metadata_invalid`.
2. Validate policy with `NormalizePolicy`: `keep` entries valid package names,
   sorted unique after dedup, count <= `MaxKeepEntries`, bytes <=
   `MaxKeepRawBytes`; invalid -> `usage.invalid_argument`/`usage.invalid_target`.
3. Compile every `s.HoldPkg` pattern with `CompileHoldPattern`/caps (§6.5). Any
   compile/limit error -> `config.syntax` (`3`) reason
   `invalid_holdpkg_pattern`/`unsupported_holdpkg_pattern`; fail closed, never
   treat an uninterpretable pattern as no-match.
4. **Unknown reason blocker:** any package with `ReasonUnknown` ->
   `policy.refused` (`5`) reason `installed_reason_unknown` subject package, no
   plan (R-03).
5. **Self-dependency blocker:** any package with dependency satisfied by itself
   (§6.1) -> `policy.refused` (`5`) reason `installed_metadata_invalid`,
   subject package, no plan.
6. **Missing keep target:** every `p.Keep` name MUST exist in `s.Packages`;
   missing -> Error Code `planner.package.not_found`, Reason
   `keep_not_installed`, Details `{"targets":[<sorted missing keep names>]}`
   (CLI `package.not_found`, `4`).
7. Build canonical candidate/protected/edge sets; enforce caps (including
   serialized `Output()` size <= `MaxSelectionOutputBytes`).

Other blocker classifications:

- Malformed relation/version/provides/self-edge metadata ->
  `policy.refused` (`5`), reason `installed_metadata_invalid`, no plan.
- Dependency-preservation invariant violation (for every package in Reach and
  every `Depends` relation, every installed satisfier MUST be in Reach; no
  candidate may be required by a package in Reach) -> `policy.refused` (`5`),
  reason `dependency_preservation_failed`, no plan.
- All blockers produce no executable nodes/plan.
- Candidate classification precedence: `cycle` > `seed` > `cascade`.

### 6.4 Protected roots, reach, candidates, and classification

Protected roots for every installed package `p` in `L`:

- **explicit**: `p.Reason == ReasonExplicit` -> root reason `explicit`.
- **keep/requested**: `p.Name` in `Policy.Keep` (explicit `--keep`/`Policy.Keep`
  only; no durable store) -> root reason `keep`.
- **hold**: any compiled `HoldPkg` pattern matches `p.Name` -> root reason
  `hold` with matched patterns recorded internally.
- **foreign**: when `!IncludeForeign` and `p.Name` is not in `SyncNames`
  (literal name absent from every configured sync DB's package-name union) ->
  root reason `foreign`.
- **optional**: when `!IncludeOptional`, for every installed owner `q` and
  every `d` in `q.OptionalDeps`, every installed package `r` where
  `Satisfies(r, Dependency{Name:d.Name,Constraint:d.Constraint})` is true is a
  protected root with reason `optional` and owner `q` recorded. All
  owners/satisfiers are recorded; optional never chooses one provider.
- `ReasonUnknown` never reaches selection (blocked earlier).
- A protected root can have multiple reasons; reasons and owners/patterns are
  sorted unique for deterministic output. With `include_foreign=true`, foreign
  packages are not roots by foreign status (explicit/keep/hold/optional rules
  still apply). With `include_optional=true`, optional references are ignored
  for root protection and never create required edges (explicit/keep/hold/
  foreign rules still apply).

Build required edges `q -> r` (integer indices) for every installed `q` and
every `d` in `q.Depends`, for every installed `r` where `Satisfies(r, d)` is
true. All satisfiers yield edges; no single provider is selected. Self edges
are blocked earlier. `Reach` is the least fixed point from all protected roots
following `q -> r` edges (sorted deterministic queue/adjacency; result
order-independent).

Candidate set `R = { p in L | p.Reason == ReasonDependency && p.Name not in
Reach }`. Build induced candidate graph edges between candidates. Compute SCCs
iteratively (explicit stack; deterministic sorted node/edge order). Since self
edges are blocked, a cyclic SCC has size >1.

Categorize each candidate with precedence **cycle > seed > cascade**:

1. `cycle`: candidate belongs to an SCC of size >1 in `R` (all members are
   `cycle`, even if also otherwise seed/cascade).
2. `seed`: not in a cycle and has no incoming required edge from any candidate
   in `R` (equivalently no installed package requires it; any kept/protected
   depender would place it in Reach). Top-level orphan.
3. `cascade`: not in a cycle and has at least one incoming required edge from
   another candidate in `R` (required only by other candidates, including
   chains; acyclic).

Provenance/output rules:

- Every candidate is in `Selection.Candidates` sorted bytewise by `Name`, with
  `Classification`, `Reason:"dependency"`, `Foreign` (literal name absent from
  `SyncNames`), `Optional` (`len(OptionalOf)>0`), `OptionalOf` sorted unique
  all-installed owners whose `optdepends` match it, and `RequiredBy` sorted
  unique installed package names whose `depends` match it (all satisfiers
  count). No candidate is omitted for being a provider.
- Every installed package not in `Candidates` (roots and Reach closure) is in
  `Selection.Protected` sorted bytewise by `Name`, with `Reasons` sorted unique
  subset of `explicit|keep|hold|foreign|optional|required_by`, `RequiredBy`
  sorted unique non-candidate installed package names requiring it via
  `depends`, and `OptionalOf` sorted unique all-installed owners whose
  `optdepends` match it. All arrays are non-null (empty `[]`).
- `Selection.HoldExclusions` is the sorted installed dependency-reason package
  names protected by a `HoldPkg` match (for warning `remove.hold_excluded` and
  preview `hold exclusions`).
- `Selection.NoOp = len(Selection.Candidates) == 0`.
- `Selection.Output()` returns the exact `orphans` DTO shape/order in §7.2.
- No clusters/truncation: if candidate count/bytes exceed target caps
  (`MaxSelectionTargets`/`MaxSelectionTargetBytes`) -> `policy.refused` (`5`)
  reason `target_limit_exceeded`, no plan. If derived graph/output caps exceed
  limits -> `policy.refused` (`5`) reason `graph_limit_exceeded`, no plan.

Internal selection warnings (if produced) use only deterministic,
non-user-facing codes (`planner.orphan.*`) and MUST NOT be emitted to the user,
plan warning list, logs, or JSON output.

### 6.5 HoldPkg matching (no `path.Match`)

- Orphan mode uses only the pure conservative `fnmatch(0)` subset in
  `internal/orphan/fnmatch.go` (no cgo, preserving `CGO_ENABLED=0`). Ordinary
  planner `path.Match` behavior is unchanged.
- Supported pattern subset MUST be exactly:
  - literal ASCII bytes `0x20..0x7e` except `*`, `?`, `[`, `]` (outside
    bracket), and `\`;
  - `*` matches zero or more bytes;
  - `?` matches exactly one byte;
  - bracket expression `[...]`: optional leading `!` negation (no `^` negation),
    non-empty list of literal ASCII bytes and inclusive ranges `a-z` in
    ascending byte order; literal `]` allowed only as first member after
    optional `!`; literal `-` allowed only first/last; no escaping inside
    brackets.
  - pattern length `1..MaxHoldPatternBytes` (256); control/NUL/non-ASCII
    rejected; total patterns <= `MaxHoldPatterns` (64); total pattern bytes <=
    `MaxHoldTotalPatternBytes` (4096).
- Constructs that MUST fail closed at compile time with `config.syntax`
  (`unsupported_holdpkg_pattern`/`invalid_holdpkg_pattern`), never silently
  no-match: backslash escapes, `^` negation, POSIX character classes `[:...:]`,
  collating `[. .]`, equivalence `[= =]`, nested/unclosed brackets, empty
  brackets `[]`/`[!]`, malformed/descending ranges, control/NUL/non-ASCII, and
  length/count/total-byte overflow.
- Matching is deterministic DP/backtracking bounded by pattern/name lengths;
  aggregate match work across selection is capped by `MaxHoldMatchWork`
  (67,108,864) and exceeding it fails `policy.refused` (`5`) reason
  `graph_limit_exceeded` with no plan. Never exponential/unbounded. Compile
  validation sorts patterns first so an invalid/unsupported combination reports
  the same reason/field regardless of input order and never mutates input.
- Differential parity tests compare only the supported subset with libc
  `fnmatch(..., 0)` in C locale; unsupported patterns assert fail-closed.
- All installed packages matching any compiled pattern are protected roots. As a
  defense invariant, if a selected candidate matches a hold pattern, block
  `planner.hold.refused` -> CLI `policy.holdpkg` (`5`, reason `hold_candidate`);
  the normal algorithm never produces such a candidate. Plan `HoldPkg` flag
  stays false because held packages are never targets in orphan mode.

## 7. Digests, freshness, outputs, warnings, preview, revalidation, logging

### 7.1 Snapshot and plan digests

All digests use SHA-256 over exact UTF-8 JSON bytes with deterministic field
order produced by Go struct field order and no HTML escaping (`json.Marshal`),
formatted `"sha256:" + 64 lowercase hex` (same convention as `plannerbridge`).

- **Snapshot digest membership:** `SnapshotDigest(s,p)` canonical JSON has
  explicit orphan domain (`DomainDigest`) and schema, and includes:
  - installed semantic fields for each sorted package: name, version, arch,
    reason, depends, optional_deps, provides — **NOT backup_files/backup state**;
  - sync literal name set (`sync_names` deduped/sorted);
  - repository order (`repositories` in configured order);
  - HoldPkg patterns (sorted unique);
  - architecture list, canonical DBPath, config fingerprint, root fingerprint
    (config/root/DBPath/architecture identities/fingerprints);
  - policy opt-ins (`include_foreign`, `include_optional`) and sorted unique
    `keep`;
  - canonical policy object/rules; normalize duplicates/keep order.
  - Excludes: wall-clock/freshness age, backup status, offline mode, dry-run vs
    real, `--yes`, TTY/presentation, input keep order/duplicates.
- **Policy fingerprint membership:** `PolicyFingerprint(p)` hashes normalized
  policy schema + opt-ins + sorted unique keep + orphan domain; `Selection`
  returns this and `SnapshotDigest` (which also binds policy per above).
- **Request digest:** `plannerbridge.RequestDigest` canonical request adds
  `selection` **only when `req.Selection != nil`**, with canonical JSON
  `{"mode":"ORPHANS","orphans":{"include_foreign":bool,"include_optional":bool,"keep":[sorted unique names]}}`
  and an orphan domain field/schema so the orphan request digest is
  domain-separated and cannot equal any ordinary remove digest. Orphan
  canonicalization **excludes offline** even though ordinary remove includes it:
  online dry-run, `--offline` dry-run, and real online with the same
  snapshot/policy share the same digest. When `Selection == nil`, the previous
  field set and bytes are unchanged, so every ordinary request digest remains
  exact.
- **Context digest:** `plannerbridge.ContextDigest` adds an `orphan` field
  **only when `input.Orphan != nil`** with
  `{"domain":"pscku.orphan.context.v1","snapshot_digest":"sha256:...","policy_fingerprint":"sha256:..."}`.
  Digest values are computed from `input.Orphan.Snapshot` and
  `input.Orphan.Policy` (or verified equal to `orphan.SnapshotDigest`/
  `PolicyFingerprint`). Orphan context canonicalization excludes offline and is
  domain-separated. When `Orphan == nil`, previous context bytes/digest are
  unchanged.
- **Plan digest:** existing `ComputePlanDigest` covers `request_digest`,
  `context_digest`, nodes (including `OrphanCategory`), actions, diagnostics,
  etc. An orphan plan digest therefore binds exact sorted selected names,
  snapshot digest, config/root/DBPath/architecture fingerprints, HoldPkg,
  policy opt-ins/keep, orphan domain, and plan content. Re-running with a changed
  snapshot/config/keep/opt-in produces a different digest and fails stale-plan
  comparison.
- **Ordinary compatibility:** ordinary remove (`Selection == nil`,
  `Input.Orphan == nil`) has byte-identical request/context/plan canonical
  JSON/digests, byte-identical ordinary output, identical `ResolvedNode` JSON
  (`orphan_category` omitted when empty, appended last), and identical
  execution/logging behavior. Append any new `omitempty` fields only at the end
  of existing structures.

- **Per-repo freshness (outside digest):** For configured sync repositories in
  configured repository order, dry-run `Result` records existing
  `DataFreshness` entries: a valid positive sync-DB file mtime sets `fetched_at`
  to UTC RFC 3339 and `revision` to `null`; if `now >= mtime`, `age_seconds` is
  computed in whole seconds from app `Now`; if `now < mtime` (clock rollback),
  `fetched_at` remains the UTC mtime, `age_seconds` is `null`, and `stale` is
  `true`; a missing/unknown/invalid mtime sets `fetched_at` and `age_seconds` to
  `null` with `stale` `true`. `stale = effectiveOffline || unknown/invalid mtime
  || clock rollback (now < mtime) || age > 24h` (strictly greater than 24
  hours). Dry-run `freshness` entries follow configured repo order. Any stale
  entry emits `metadata.stale` warning (both dry-run and real warnings);
  completed data has no `freshness` field. Freshness/metadata never affects the
  snapshot/plan digest, never refreshes sync databases, and never changes the
  candidate set by itself. Local DB snapshot state is acquired/parsed at
  plan/revalidation time and bound into the snapshot/plan digest; it is not a
  freshness field.

### 7.2 Output DTO shapes

- Completed output keeps existing `completedData` fields: **no `freshness` and
  no top-level `plan_digest`**.
- Dry-run keeps existing `dryRunData` fields including `plan_digest` and
  `freshness`.
- Both `dryRunData` and `completedData` add an optional appended
  `Orphans *orphan.Output json:"orphans,omitempty"` field only in orphan mode
  (absent/nil on ordinary remove, preserving ordinary output bytes). Do not add
  any separate `orphan_category` field to packageChange; classification appears
  in `orphans.candidates[]`.
- Exact `orphans` object shape/field order:

```json
{
  "include_foreign": false,
  "include_optional": false,
  "keep": [],
  "no_op": false,
  "candidates": [
    {
      "name": "lib",
      "version": "1.2.3-1",
      "classification": "seed",
      "reason": "dependency",
      "foreign": false,
      "optional": false,
      "optional_of": [],
      "required_by": []
    }
  ],
  "protected": [
    {
      "name": "app",
      "version": "4.5.6-1",
      "reasons": ["explicit"],
      "required_by": [],
      "optional_of": []
    }
  ]
}
```

- Field rules: `include_foreign`/`include_optional`/`no_op` booleans; `keep`
  sorted unique non-null strings; `candidates` sorted bytewise by `name`
  (non-null `[]`); `protected` sorted bytewise by `name` (non-null `[]`);
  `classification` in `seed|cascade|cycle`; candidate `reason` always
  `"dependency"`; candidate `foreign` bool, `optional` bool (`optional_of`
  non-empty), `optional_of`/`required_by` sorted unique non-null strings;
  protected `reasons` sorted unique tokens from
  `explicit|foreign|hold|keep|optional|required_by` (non-null), `required_by`
  and `optional_of` sorted unique non-null strings; `no_op` is true iff
  `candidates` is empty.
- Orphan dry-run: `dry_run:true`, `operation:"remove"`, `plan_digest` present
  and bound, `requires_confirmation = !no_op`, `requires_review:false`,
  `changes.remove` sorted by name with `source:null`, `action:"remove"`,
  `manual_effect_flags` existing array, `freshness` per-repo array in configured
  order (non-null), `orphans` object. Dry-run and no-op never prompt.
- Completed orphan execution: existing completed fields with `dry_run:false`,
  `operation:"remove"`, `completed:true`, `changes.*` arrays preserved;
  `changes.removed` lists final-plan candidates sorted, no `freshness`, no
  top-level `plan_digest`, `orphans` reflects the final revalidated plan.
- Real no-op: `completed:true`, `dry_run:false`, empty `changes.removed`, no
  `freshness`/top-level `plan_digest`, `orphans.no_op:true`; human output is the
  exact two-line no-op text.

### 7.3 Warnings (successful orphan outcomes)

Fixed order, each emitted at most once; existing config warnings are prepended
in their existing order:

1. `metadata.stale`
2. `remove.include_foreign`
3. `remove.include_optional`
4. `remove.hold_excluded`
5. `remove.backup_files` (only when `no_op` is false; always last)

Fixed messages:

| Code | Emission condition | Fixed message |
| --- | --- | --- |
| `metadata.stale` | Any configured sync-DB freshness entry has `stale:true` (effective offline, missing/invalid mtime, clock rollback `now < mtime`, or age > 24h). | `using existing sync databases; orphan classification may be stale; refresh is never automatic` |
| `remove.include_foreign` | `--include-foreign` effective on a successful orphan plan (dry-run/completed, including no-op). | `--include-foreign allows removal of foreign packages` |
| `remove.include_optional` | `--include-optional` effective on a successful orphan plan (dry-run/completed, including no-op). | `--include-optional allows removal of optional dependencies` |
| `remove.hold_excluded` | At least one installed dependency-reason package is protected by a `HoldPkg` match (`HoldExclusions` non-empty). | `one or more dependency packages matching HoldPkg were protected` |
| `remove.backup_files` | Any successful non-no-op orphan plan (`no_op:false`), independent of backup inspection/state. | `modified backup files may be saved as .pacsave during removal` |

- Stale, opt-in, and hold warnings may appear on a no-op; `remove.backup_files`
  never appears on a no-op.
- Internal `planner.orphan.*` diagnostics are never user-facing warnings,
  output, or logs.
- Warning stderr text format is exactly:
  `pscku: warning: <message> [<code>]` (supersedes older `warning [code]: message`
  wording). Warnings also appear in the JSON `warnings` array; warnings never
  change `ok`, exit status, or data fields. Failure envelopes include only
  warnings produced before the failure; a failure before planning yields `[]`.

### 7.4 Human preview and streams

Non-empty human preview is exact:

```text
remove --orphans plan <plan_digest>
include_foreign=<true|false> include_optional=<true|false> keep=<comma-list|none>
will remove (<N>):
  <name> <version> classification=<seed|cascade|cycle> reason=dependency foreign=<true|false> optional=<true|false> optional_of=<comma-list|-> required_by=<comma-list|->
protected (<M>):
  <name> <version> reasons=<comma-list|-> required_by=<comma-list|-> optional_of=<comma-list|->
hold exclusions: <comma-list|none>
opt-in: --include-foreign permits removal of foreign packages
opt-in: --include-optional permits removal of optional dependencies
backup: modified backup files may be saved as .pacsave during removal
```

- `will remove` rows appear in candidate sort order (non-empty preview only).
- The `protected (<M>):` header is always printed for a non-empty plan,
  including `protected (0):`. When `M == 0`, zero entry rows follow the header
  (no placeholder row); when `M > 0`, one row per protected package in sorted
  order. Empty list fields inside a row render `-`.
- `hold exclusions` lists sorted installed dependency-reason packages protected
  by a `HoldPkg` match; `none` when empty.
- Each `opt-in:` line appears only when that opt-in is enabled. The `backup:`
  line appears for every non-empty plan regardless of backup metadata.
- No-op exact two-line text (no `will remove`, `protected`, hold, opt-in, or
  backup lines):

```text
remove --orphans plan <plan_digest>
no orphan candidates; nothing to remove
```

- Streams: human dry-run preview writes stdout; human real non-empty preview
  writes stderr before prompt. JSON real execution still writes preview and
  prompt to stderr while stdout receives only the final JSON envelope. Dry-run
  and no-op never prompt. Real no-op writes its two-line text as requested
  output (human stdout) and no prompt. Warnings use the stderr format above.

### 7.5 Revalidation

- Supplied `--plan-digest` mismatch -> `plan.stale` (`5`) reason
  `plan_digest_mismatch` before prompt (including dry-run and no-op).
- Real non-empty: preview -> confirmation unless `--yes` -> second full
  snapshot/plan (fresh strict config resolution, preflight, both queries,
  selection/planning).
- Context cancellation during revalidation -> `cancelled` (`5`).
- Context cancellation is rechecked after the first plan (before dry-run/no-op/
  preview/confirmation side effects) and after the second plan (before
  elevation/logging); it maps `cancelled` (`5`).
- Real confirmation with nil/unavailable stderr fails closed `consent.required`
  (`5`) without panic, stdin read, elevation, or logging.
- Other second-snapshot acquisition/validation failure -> `plan.stale` (`5`),
  reason `revalidation_failed` (bounded diagnostics may be included).
- Second digest drift -> `plan.stale` (`5`), reason `plan_context_drift`,
  including expected/actual digests when available.
- Failures in revalidation perform no elevation and no logging (and no second
  prompt).
- Real no-op performs no confirmation, second snapshot, elevation, or logs, but
  still enforces supplied-digest mismatch.
- Execution uses the **second/final plan's** exact sorted remove node names.

### 7.6 Logging

- Successful real non-empty execution emits the existing four operational
  events only: `command.start`, `transaction.start`, `transaction.finish`,
  `command.finish`; `operation:"remove"`, `backend:"pacman"`,
  `target_count` equal to the exact final helper operand count. No schema
  version change, no new fields, and no package/keep/foreign/optional/plan names.
- Eligibility only: real non-empty plan after confirmation (or `--yes`),
  second-snapshot/digest revalidation, and elevation request construction; at
  the same boundary immediately around `a.deps.Elevation.Run`.
- Pre-boundary failures/cancellations emit nothing and create no log/lock
  artifacts; root/euid-0/dry-run/no-op/blocked/stale/cancelled/usage/config/
  snapshot/keep errors never call logger factory and never create logs
  directory/state/log/lock files.
- Post-boundary helper failures/cancellations emit the finish events once each
  with existing `result`/`error_code`/`exit_code` mapping. Logging failures are
  non-fatal and never alter exit/output/mutation results.

## 8. Planner bridge integration

### 8.1 Request parsing and shape validation

- Existing `ParseRequest(op, rawTargets, opts)` behavior is unchanged when
  `opts.Selection == nil`.
- When `opts.Selection != nil`:
  - `op != OperationRemove` -> `usage.invalid_argument` (`2`).
  - `len(rawTargets) != 0` -> `usage.invalid_argument` (`2`) (CLI/app step 9
    emits exact details with first operand `argument_index`; plannerbridge
    defensive details include `operation:"remove"`, `option:"--orphans"`).
  - Only `SelectionModeOrphans` accepted; `opts.Selection.Orphans.Keep`
    validated/canonicalized via `ParseOrphanSelection` (malformed package name ->
    `usage.invalid_target` (`2`); over-limit -> `usage.invalid_argument` (`2`);
    duplicates allowed and deduped; sorted unique non-nil); `req.Selection` is a
    defensive copy; `req.Offline` is stored but excluded from orphan request
    digest.
- `validateRequestShape` enforces the same rules for manually constructed
  `Request` values: `OperationRemove` with `Selection != nil` requires zero
  targets, valid mode, canonical keep; `OperationRemove` with `Selection == nil`
  retains existing one-or-more target requirement; selection on any other
  operation is rejected.

### 8.2 `Resolve` remove branch

In `resolveRemove`:

- If `req.Selection == nil`: require `input.Orphan == nil` (if present, fail
  closed `internal.invariant` bounded diagnostic), then execute the existing
  ordinary remove implementation byte-for-byte. This preserves ordinary
  targets, HoldPkg warning/refusal behavior, nodes/actions, and digests.
- If `req.Selection != nil`: call `resolveRemoveOrphans`. If `input.Orphan ==
  nil` -> blocked fail-closed diagnostic (app always supplies context).

`resolveRemoveOrphans(req, input, reqDigest, ctxDigest, diagnostics)`:

1. `validateOrphanConfig(input.Config)`:
   - validate repo names, architecture nonempty, root canonical host
     (`Kind == "HOST"`, `RootPath == "/"`, `AllowsHostMutation == true`, DBPath
     absolute/clean), no alternate root; failure -> blocked diagnostic with
     `policy.root_override_denied` (`5`) for non-host root or `config.syntax`
     (`3`) for config syntax.
   - Do NOT validate HoldPkg via `path.Match`; `orphan.Select` compiles patterns
     via `CompileHoldPattern`/caps and reports `config.syntax`.
2. Validate `input.Orphan` defensively:
   - snapshot schema/fingerprints/packages valid;
   - normalized `input.Orphan.Policy` equals normalized policy derived from
     `req.Selection.Orphans` (include flags + sorted unique keep); mismatch ->
     blocked fail-closed `internal.invariant`/bounded diagnostic, no plan;
   - `SnapshotDigest`/`PolicyFingerprint` binding recomputed and compared as
     section 7.1.
3. Call `orphan.Select(input.Orphan.Snapshot, input.Orphan.Policy)`:
   - on `*orphan.Error`, convert with `diagnosticFromOrphanError` (stage
     `RESOLVE`, severity `error`, bounded fixed message/hint; details contain
     only closed reason, validated subject/field, safe snapshot metadata; no raw
     output), append, return blocked plan with no executable nodes and first
     blocking error.
   - `Select`'s returned `SnapshotDigest`/`PolicyFingerprint` MUST equal values
     recomputed from snapshot/policy; mismatch -> blocked fail-closed invariant
     diagnostic.
4. `AdaptInstalled(input.Installed)` as existing. Verify every selection
   candidate target exists in adapted installed packages with matching
   name/version/arch and reason `dependency`; missing/mismatch -> blocked
   fail-closed invariant diagnostic (defense against caller-crafted mismatched
   Input).
5. Enforce helper/selection target limits on selection candidate names:
   count <= `MaxSelectionTargets` (256), byte sum <= `MaxSelectionTargetBytes`
   (65536). Exceeded -> blocked `policy.refused` (`5`) reason
   `target_limit_exceeded` with details
   `{"operation":"remove","reason":"target_limit_exceeded"}`; no plan; never
   batch/truncate. This precedes dry-run success, confirmation, elevation, logs.
6. Build `ResolvedNode` per selection candidate in sorted candidate order:
   - `PackageRef{SourceRank:-1, SourceID: inst.SourceID, Name, Version, Arch}`,
   - `Name/Version/Arch`, `Action: ActionRemove`,
   - `Reason: reasonDependency` (`"DEPENDENCY"`),
   - `SourceKind:"LOCAL"`, `SourceRank:-1`, `Via: viaNotApplicable`,
   - `SelectionReason: selectionOrphan` (`"ORPHAN_SELECTION"`),
   - `OrphanCategory: string(candidate.Classification)`,
   - `NodeID = makeNodeID(...)` existing algorithm.
   One `PlannedAction{Action:ActionRemove, NodeIDs:[nodeID], Phase:phaseRemove,
   RequiresElevation:true, TTYRequired:true, HoldPkg:false}` per node;
   prerequisites none; edges/groups nil/empty (same shape as ordinary remove).
7. Verify no selected candidate matches any compiled HoldPkg pattern; if matched,
   block `planner.hold.refused` -> `policy.holdpkg` (`5`, reason
   `hold_candidate`) (defense).
8. Do not add user warning diagnostics (`planner.orphan.*` internal only). User
   warnings (`metadata.stale`, `remove.include_*`, `remove.hold_excluded`,
   `remove.backup_files`) are built by app from acquisition/selection per
   §7.3.
9. `finalizePlan` with `status` (`RESOLVED` unless error diagnostics), root from
   `canonicalRoot(input.Config.Root)`, `stagesFor(status, req, len(nodes)>0)`,
   `unchanged=nil`, `hold=false`. Plan digest computed by existing
   `ComputePlanDigest`; includes request digest (selection/policy/keep, domain,
   offline excluded), context digest (snapshot/policy/config/root/domain), nodes
   with categories, diagnostics. No new `Plan` fields.

`diagnosticFromOrphanError` mapping (all existing CLI codes; no new CLI error
codes):

| orphan.Error Code / Reason | Diagnostic code | CLI code (family) | Exit |
| --- | --- | --- | --- |
| `policy.refused` / `installed_metadata_invalid`, `installed_reason_unknown`, `dependency_preservation_failed`, `graph_limit_exceeded` | `policy.refused` | `policy.refused` (policy) | `5` |
| `policy.refused` / `target_limit_exceeded` | `policy.refused` | `policy.refused` (policy) | `5` |
| `config.syntax` / `invalid_holdpkg_pattern`, `unsupported_holdpkg_pattern` | `config.syntax` | `config.syntax` (environment) | `3` |
| `planner.package.not_found` / `keep_not_installed` | `planner.package.not_found` | `package.not_found` (not_found) | `4` |
| `planner.hold.refused` / `hold_candidate` | `planner.hold.refused` | `policy.holdpkg` (policy) | `5` |
| `policy.root_override_denied` / `alternate_root_unsupported` | `policy.root_override_denied` | `policy.root_override_denied` (policy) | `5` |
| `usage.invalid_argument`/`usage.invalid_target` (defensive policy validation) | same | same | `2` |
| `internal.invariant` (caller-crafted inconsistent Input) | `internal.invariant` | `runtime.error` (runtime) | `1` |

`HintForDiagnostic` for warning severity always yields exit `0`; internal
warning diagnostics never become user warnings.

### 8.3 Planner precedence and gates

Orphan planning uses existing `evaluateGates` behavior:

- Real `remove` with CLI `--offline` or effective config offline is refused
  `offline.refused` (`3`) before acquisition/snapshot #1 (CLI `--offline`
  pre-config step 7; post-config effective offline step 8). Dry-run offline is
  allowed (acquisition is local-only and needs no network). Orphan request/
  context/plan canonicalization excludes offline.
- `unresolved_operations` check occurs as existing: dry-run warning, real
  mutation blocked `state.unresolved_operation` (`5`) before execution; blocked
  plan never elevates/logs.
- Alternate-root checks: `--root` already rejected pre-config; config root
  non-`/` blocked in config resolution/`validateOrphanConfig`.
- Blocked plan handling in app (`planBlockedFailure`) and unresolved diagnostics
  remain unchanged; no confirmation/elevation/logging for blocked plans.

## 9. App/CLI integration and exact execution flow

### 9.1 App seams and gates

Files: `internal/app/app.go`, `internal/app/orphans.go`,
`internal/app/mutate.go`, `internal/cliargs/parse.go`.

1. `cliargs` adds the four options/fields and checks:
   - `--orphans`/opt-ins applicable as Section 3.1; `--root` + `--orphans`
     rejected at applicability step 4; `--recursive`/`--no-save` unknown;
     `--include-foreign`/`--include-optional`/`--keep` require `--orphans`
     (`usage.missing_argument` on ordinary remove; `usage.unsupported_flag`
     elsewhere); repeated single-occurrence flags `usage.conflict`; `--keep`
     repeatable with occurrence/value-index metadata; keep value syntax
     validation; help shows both usage lines; new options
     ApplicabilityIgnored on help/version.
   - `cliargs.Parse` performs pure steps 1–5 (including config-independent
     source/kind policy exceptions) before app euid gate.
2. `App.Run` env-free euid-0 gate at step 6: before environment lookup, path
   resolution/stat, config loading, runner/pacman invocation, prompt, or stdin
   read, if `a.deps.Euid()==0 && res.Command=="remove" && opts.Orphans`, emit
   `policy.root_execution_denied` (`5`) details exactly `{"command":"remove"}`
   using the no-env emission pattern (no `LookupEnv`/`NO_COLOR`/`TERM`). This
   applies to `--dry-run`, zero-candidate no-op, and post-syntax operands;
   pure steps 1–5 errors and help/version (exit `0`) precede it. Root constructs
   no logger and uses no root read-only admission.
3. Real pre-config gates at step 7 (only `!DryRun`, existing order): CLI
   `--offline` -> `offline.refused` (`3`); unattended/non-TTY/`--no-input` ->
   `policy.unattended_unsupported` (`5`, even with `--yes`/empty candidates);
   missing fixed elevation -> `elevation.unavailable` (`3`). No config/pacman
   query runs before these fail; `--root` already rejected step 4.
4. Step 8 config/environment load:
   - Load pscku config/profile/env as existing (config warnings captured for
     prepending).
   - Resolve strict host orphan config through `internal/app/orphans.go` using
     `a.deps.LoadOrphanConfig` (nil -> `pacmanconf.LoadStrict("/etc/pacman.conf")`)
     and `orphanacq.ResolveConfig`/`plannerbridge.AdaptPacmanConfig`. This
     enforces strict syntax, no Architecture fallback, non-absolute DBPath
     rejection, HoldPkg compiler/caps, host root identity
     (`policy.root_override_denied` with exact details), and config/root
     fingerprints. Failures map `config.*`/`policy.root_override_denied` before
     operands/keep validation for dry-run too.
   - Immediately after config load, real mutations check effective
     config/`PSCKU_OFFLINE` offline -> `offline.refused` (`3`).
   - `--no-config` disables pscku config/profile/registry only; host pacman
     config, HoldPkg, local/sync DBs are still required.
5. Step 9 operand and keep validation (after config step 8 for dry-run; after
   step 7 gates for real):
   - Any operand with `--orphans` -> `usage.invalid_argument` (`2`) details
     `{"command":"remove","option":"--orphans","argument_index":<first operand
     1-based index>}`.
   - Validate keep package-name grammar using retained occurrence metadata:
     malformed -> `usage.invalid_target` (`2`) details
     `{"option":"--keep","value_index":<1-based occurrence>}`; empty/control
     values already rejected at step 1 `usage.invalid_argument`; separate-form
     `-...` already parser `usage.missing_argument`.
   - Deduplicate after each value validates; enforce raw occurrences <=1024,
     raw total value bytes <=65536 (before dedup), distinct <=256; violations
     `usage.invalid_argument` details `{"option":"--keep","reason":"too_many_values"|"value_bytes_exceeded"}`.
   - Build canonical `SelectionSpec` via
     `plannerbridge.ParseOrphanSelection(...)`; build `Request` via
     `plannerbridge.ParseRequest(OperationRemove, nil, ParseOptions{...,
     Selection:&spec})`. Ordinary remove passes `Selection:nil` exactly as
     before.
6. `buildPlan` branches immediately:
   `if req.Operation == OperationRemove && req.Selection != nil { return
   a.buildOrphanPlan(ctx, inv, req, command, preResolvedConfigOrNil) }`.
   `buildOrphanPlan` (new `internal/app/orphans.go`):
   - `resolveReadOnlyRoot` is not used for orphan; root is `""`.
   - Select runner: `a.deps.OrphanRunner` if non-nil, else test generic
     `a.deps.Runner` if non-nil, else production `pacman.LimitedExecRunner`;
     nil/missing executable maps `environment.missing_tool` (`3`) with bounded
     reason.
   - Use the step-8 resolved strict config for first plan (re-resolve fresh on
     second revalidation plan); construct the same normalized `orphan.Policy`
     from `spec.Orphans` and call `orphanacq.New(runner, cfg, policy)` then
     `Acquire(ctx)`; map `*orphanacq.Error` to existing `newFailure` with its
     canonical Code/Reason/details (Sections 4–6) and no raw output.
   - Read `UnresolvedOperations` via existing `a.readUnresolvedOperations(inv)`
     (same gate/errors).
   - Build `plannerbridge.Input`: `Config: cfg`, `Installed: acq.Installed`,
     `Orphan: &plannerbridge.OrphanContext{Snapshot: acq.Snapshot, Policy:
     orphan.Policy{IncludeForeign: spec.Orphans.IncludeForeign,
     IncludeOptional: spec.Orphans.IncludeOptional, Keep:
     append([]string(nil), spec.Orphans.Keep...)}}`, deterministic minimal
     `Catalog` (Section 5.2), `UnresolvedOperations`.
   - Call `plannerbridge.ResolveOrphan(req, input)` (same path as `Resolve`);
     map plan/errors via existing `planBlockedFailure`/`mapError`; return
     `planResult` carrying acquisition observations/freshness and the returned
     validated `Selection` for app output DTO, preview, and warnings.
   - Missing keep package errors from Select become `package.not_found` (`4`)
     with details `{"operation":"remove","targets":<sorted missing keep names>}`.
7. Acquisition/selection failure mapping table is Section 4.5/8.2: strict
   config parse/validation -> `config.syntax` (`3`); missing/unreadable config
   or loader I/O -> `config.unreadable` (`3` `pacman_config_unreadable`); root
   override -> `policy.root_override_denied` (`5` exact details); preflight
   missing/unsafe local dir -> `local_db_unavailable`, missing/malformed/unsafe
   marker -> `local_db_version_invalid`, missing sync dir/configured repo DB ->
   `sync_repository_missing`, symlink/non-regular/empty sync DB ->
   `sync_db_unavailable`, unsupported valid marker/DB version ->
   `local_db_unavailable`; preflight permission -> `environment.permission` (`3`
   `orphan_preflight_permission`); runner nil/missing binary ->
   `environment.missing_tool` (`3` `runner_unavailable`/`pacman_unavailable`);
   runner nonzero/stderr/cap/timeout -> `source.unavailable` (`3`
   `local_db_unavailable`/`sync_db_unavailable`); clean-stderr malformed
   parser output -> `policy.refused` (`5` `installed_metadata_invalid`);
   relation/reason/self-edge blockers -> `policy.refused` (`5` exact reasons);
   cancellation -> `cancelled` (`5`); HoldPkg -> `config.syntax` (`3`);
   missing keep -> `package.not_found` (`4`); limits -> `policy.refused` (`5`
   `graph_limit_exceeded`/`target_limit_exceeded`). No raw child/config/env
   content in errors.

### 9.2 Exact command flow (snapshot #1 -> dry-run/no-op/confirmation -> snapshot #2 -> helper)

`cmdPackageMutation` retains the existing sequence with orphan-specific
branches using steps in Section 3.2:

1. **Request** built after steps 6–9 (euid/pre-config/config/operands/keep).
2. **Snapshot #1 and first plan:** `first := a.buildPlan(...)`. For orphan
   remove this runs fresh strict config (initial pre-resolved from step 8),
   preflight, `-Qii` then `-Slq` through the single runner, parsing/snapshot,
   pure selection/planner, and returns plan/failure plus selection/freshness
   observations. Acquisition/config/preflight/selection blockers fail here; no
   elevation or logging. Missing keep -> `package.not_found` (`4`).
3. **First plan digest check (step 11):** if `--plan-digest` set and
   `plan.PlanDigest != inv.opts.PlanDigest` -> `plan.stale` (`5`) reason
   `plan_digest_mismatch` with expected/actual details; applies to dry-run and
   no-op; no second snapshot.
4. **Dry-run terminal (step 12):** if `--dry-run`, build existing
   `dryRunData` with appended `Orphans` output, `freshness` from per-repo sync
   observations (configured order, stale rule §7.1), warnings exact §7.3; human
   dry-run preview exact §7.4 to stdout; no prompt/confirm/elevation/logs/
   second snapshot/state/cache writes. No-op dry-run still has digest,
   `requires_confirmation:false`, empty changes, `orphans.no_op:true`, freshness
   entries, allowed stale/opt-in/hold warnings (never backup).
5. **No-op terminal (real, step 12):** if orphan mode and resolved plan has
   zero `ActionRemove` nodes (zero candidates; no blocked diagnostics/failure),
   return success terminal immediately:
   - no stderr confirmation prompt, no stdin read;
   - no second snapshot;
   - no `elevation.NewRequest`/`Elevation.Run`;
   - no structured logging events/logs directory/state/lock files;
   - data = existing `buildCompletedData(finalPlan, command)` with appended
     `orphans` (`no_op:true`, candidates `[]`, protected list) — `dry_run:false`,
     `completed:true`, `changes.removed:[]`, `operation:"remove"`, no
     `freshness`, no top-level `plan_digest`;
   - warnings = fixed warnings (stale/opt-in/hold allowed; never
     `remove.backup_files`);
   - human output = exact two-line no-op text to stdout;
   - `--yes`/`--plan-digest` do not create a mutation; supplied digest already
     checked at step 11.
6. **Preview/confirmation (real non-empty):** build warnings and exact
   deterministic preview; write preview to stderr (JSON real also stderr; stdout
   reserved for final JSON envelope; human non-JSON real preview stderr before
   prompt). Unless `--yes`, prompt on TTY with default No (`Apply remove plan
   <digest>?` existing confirmation); declined/empty/EOF/invalid ->
   `cancelled` (`5`); no second snapshot/elevation/logging. `--yes` skips only
   pscku confirmation, never pacman prompts.
7. **Snapshot #2 revalidation (step 12):** after confirmation (or `--yes`), take
   second full snapshot/plan: fresh strict config resolution, preflight, `-Qii`
   + `-Slq` through single runner, parsing/selection/planning exactly like
   snapshot #1.
   - If second acquisition/validation fails (other than caller cancellation):
     map `plan.stale` (`5`) reason `revalidation_failed` (include bounded
     diagnostics when available); no elevation/logs.
   - Context cancellation during revalidation -> `cancelled` (`5`); no
     elevation/logs.
   - If `second.plan == nil || second.plan.PlanDigest != plan.PlanDigest`:
     `plan.stale` (`5`) reason `plan_context_drift` with expected/actual digest
     when available; no elevation/logs.
   - Supplied `--plan-digest` was matched at step 11; any second drift is
     `plan_context_drift`.
   - On equal digest use second plan as `finalPlan`; output `orphans` reflects
     final plan.
8. **Execute (step 13):** `executeOfficialMutation`:
   - For orphan selection (`req.Operation==OperationRemove &&
     req.Selection!=nil`), elevation operands MUST be the sorted exact package
     names of the **final/second plan** `Nodes` with `Action==ActionRemove`,
     extracted in sorted order (not `req.Targets`, which is empty). They are
     already bytewise sorted; pass to
     `elevation.NewRequest(elevation.ActionRemove, names...)`.
   - Ordinary remove continues to use `targetRawList(req)` exactly as existing.
   - `elevation.NewRequest` and helper revalidate exact remove grammar:
     1..256 unique exact package names, total operand bytes <=65536, no
     repo/version/options/paths; no batching/splitting. Validation failure maps
     `helper.rejected` (`5`) before spawn; planner already blocks
     >256/64KiB (`policy.refused`); helper/elevation remains defense.
   - Helper maps to `pacman -R --color never -- <names...>`; no `-Rs`, `-Rn`,
     `-s`, `-n`, `-c`, `--noconfirm`, `--nodeps`, `--dbonly`, `--noscriptlet`.
   - Confirmation/elevation/TTY behavior existing: interactive stdin+stderr TTY
     required; non-TTY real orphan already failed pre-config
     `policy.unattended_unsupported`; pacman interactive prompts preserved;
     HoldPkg prompt default No remains final if config changed after snapshot;
     exit mapping unchanged.
9. **Logging (step 13):** unchanged placement around
   `a.deps.Elevation.Run`:
   - Only after confirmation, second-plan/digest equality,
     `elevation.NewRequest`, non-nil Elevation, for real non-empty execution.
     Dry-run, no-op, blocked, stale, cancelled, or failed-before-boundary
     invocations emit no events and create no logs/locks.
   - `sess.commandStart("remove", targetCount)` and
     `sess.transactionStart("remove", targetCount)` before capturing start
     time; `targetCount = planTargetCount(finalPlan)` = exact number of final
     `ActionRemove` helper operands. No target names, no `target_names`, no
     snapshot/policy/keep details.
   - Existing finish result/error/duration/exit-code mapping once each;
     operation `"remove"`, backend `"pacman"`; logging failures non-fatal and
     never alter exit/output/mutation results.
10. **No other writes:** no durable journal/state/keep record; no cache; no new
    config/env. Existing logging may create normal user log files only at the
    existing boundary. Completed result data `buildCompletedData(finalPlan,
    command)` reports removed names/versions (and appended `orphans`).

### 9.3 Dry-run/JSON/human compatibility

- `dryRunData` retains existing schema/fields; orphan dry-run adds only
  appended `orphans` DTO and uses per-repo `freshness` in configured order.
  `operation:"remove"`, `changes.remove` sorted by name with `source:null`,
  `action:"remove"`, `plan_digest` binds selection/policy/keep/snapshot/domain,
  `requires_confirmation` true iff non-empty candidate set.
- Completed data retains existing fields with no `freshness` and no top-level
  `plan_digest`; orphan completed adds only appended `orphans` DTO. Ordinary
  remove output is byte-identical (`orphans` omitted).
- Warnings array uses exact fixed order/messages §7.3; precedence config
  warnings first, then `metadata.stale`, include-foreign, include-optional,
  hold-excluded, backup-files.
- JSON real stdout carries only final envelope; preview/prompt/warnings go to
  stderr. Human dry-run preview to stdout; human real preview to stderr before
  prompt; no-op two-line text to requested output (human stdout) with no prompt.
- No `orphan_category` packageChange field is added; classification appears in
  `orphans.candidates[]`.

## 10. Concurrency, TOCTOU, and residual limitations

- **Double snapshot is advisory-to-final-check, not transactional.** Snapshot
  #1 acquires `-Qii` then `-Slq` without a pacman lock; a concurrent root
  pacman transaction or config/sync-DB change can occur between queries or
  between snapshots #1 and #2. The two separate read-only queries are not
  atomic: a package/sync DB may change between them. Any resulting difference
  changes the snapshot/context/plan digest; snapshot #2 catches changes before
  elevation and fails `plan.stale` (`plan_context_drift`/`revalidation_failed`).
  Changes after snapshot #2 and before/during helper execution remain possible;
  pacman's pre-commit dependency checks, HoldPkg prompt/default-No, lock
  handling, and exit status are final authority. pscku never claims atomic
  rollback or removes locks.
- **No pscku lock around preview/selection.** Read-only orphan previews may run
  concurrently; real executions serialize at pacman's `db.lck` inside the
  helper. A concurrent mutation can make the second plan stale or pacman's
  transaction fail; pscku reports it without retry/replan.
- **Sync DB freshness limits.** Foreign status uses the literal name set from
  existing `<DBPath>/sync/<repo>.db` files (`-Slq`) without refresh. Freshness
  is inferred only from existing sync-DB file mtimes; there is no refresh, no
  network metadata, and no guarantee that mtime reflects actual repository
  state. `metadata.stale` is advisory; `fetched_at`/`age_seconds`/`stale` are
  outside all digests. Stale/missing sync databases can misclassify foreign;
  missing sync dir or missing configured repo DB fails `sync_repository_missing`;
  symlink/non-regular/empty sync DB fails `sync_db_unavailable`; preflight
  `EACCES`/`EPERM` fails `environment.permission` reason
  `orphan_preflight_permission`; zero configured repos fail `sync_repository_missing`
  and never yield all-foreign success. Sync DB
  names do not prove AUR provenance; "foreign" is only literal absence from
  configured sync DBs.
- **Future pacman DB compatibility.** Unsupported ALPM marker/pacman DB
  versions fail closed as `local_db_unavailable`; supporting future pacman
  database formats requires a later contract update. Missing/malformed/unsafe
  markers fail closed as `local_db_version_invalid`; unsupported valid marker
  values fail `local_db_unavailable`.
- **Install reason limitations.** pacman exposes explicit/dependency/unknown;
  reinstall/upgrade preserves old dependency reason. Without a durable requested
  store, a previously user-requested package with dependency reason is treated
  as a candidate unless supplied via `--keep`/`Policy.Keep`. `Unknown` reason
  blocks all automatic orphan planning (R-03) rather than guessing. v0.5 never
  rewrites `%REASON%` and does not call `pacman -D --asexplicit`.
- **Optional/reference semantics.** Optional protection uses installed
  packages' `Optional Deps` current snapshot; `[installed]`/`[installed: v]`
  markers are stripped and ignored; descriptions never match. With
  `--include-optional`, optional references neither protect nor create required
  edges; removing them can affect optional features of kept packages and emits
  the opt-in warning. With default protection, removing an optional owner may
  leave its optional dependency protected until a later run or explicit
  `--include-optional`; deliberate conservative behavior.
- **HoldPkg config drift/parity.** Orphan protection uses compiled patterns from
  the snapshot config via the conservative fnmatch subset; pacman reads current
  config at helper execution. Unsupported pattern syntax fails closed
  `config.syntax` rather than risking mismatch with libc `fnmatch(0)`. If config
  changes to hold a target after snapshot #2, pacman's interactive `HoldPkg`
  prompt (default No; `--noconfirm` never used) refuses.
- **Backup/filesystem effects.** `Backup Files` availability/state (`modified`,
  `unmodified`, `unreadable`, `missing`) is parsed for completeness/warnings only
  and is excluded from the snapshot digest; backup metadata is graph-inert.
  `remove.backup_files` warning is emitted for every non-no-op orphan plan
  independent of backup inspection/state; human preview always includes the
  advisory backup line for non-empty plans. pacman performs `.pacsave`
  behavior. Preview cannot prove filesystem permissions, mountpoints,
  hooks/scriptlets, or post-removal state.
- **`--keep` is not durable and not a pacman reason change.** It protects only
  the current invocation's protected roots and closure; it does not alter
  `%REASON%` or persist across invocations. Exceeding helper limits cannot be
  worked around by batching; fail closed and narrow selection with `--keep`
  (more kept packages reduce targets) or defer.
- **No network, no alternate root, no recursive/no-save.** `--orphans` cannot
  inspect chroot/alternate roots, must be run as an unprivileged user on host
  config, and never passes recursive/no-save semantics to pacman. Backup files
  use normal `pacman -R` semantics.
- **Logging is non-fatal and unchanged.** Only existing user log sinks/events;
  logging failure never affects outcome; no target/snapshot/policy content is
  logged; root never logs; eligible only after confirmation/revalidation/
  elevation request boundary for real non-empty plans.

## 11. R-01..R-21 behavior table (v0.5 orphan mode)

Notation: `E` explicit, `D` dependency, `U` unknown; default policy is
`include_foreign=false`, `include_optional=false`, `keep=[]`, HoldPkg from
strict host config. Targets listed are sorted bytewise. R-14..R-18 are orphan
sweep outcomes; targeted-removal tests remain separate ordinary-remove tests.
Ordinary targeted remove behavior remains unchanged for non-`--orphans`
invocations.

| Fixture | Scenario | v0.5 `remove --orphans` result |
| --- | --- | --- |
| `R-01` | `E app` no deps; `D lib` no deps | Targets `[lib]` (seed). `app` protected explicit; `lib` candidate `reason:"dependency"`, `foreign`/`optional` per snapshot. |
| `R-02` | `E app` deps `[lib]`; `D lib` | Targets `[]` (no-op); `lib` in Reach from explicit `app`, protected with `required_by:["app"]`; dry-run succeeds, real returns no-op terminal without prompt/second snapshot/elevation/logs. |
| `R-03` | `U weird`; `D orphan` | Fail closed blocker `policy.refused` (`5`) reason `installed_reason_unknown` subject `weird` (or `installed_metadata_invalid`/`dependency_preservation_failed` for malformed/self-dependency/invariant errors); no mutation plan/nodes, exit `5`; no acquisition mutation, no elevation, no logs. `weird` unknown reason never treated dependency; `orphan` not executed. |
| `R-04` | `E app` deps `[virt>=2]`; `D p1` provides `[virt=2.1]`; `D p2` provides `[virt=1.0]` | `p1` protected via versioned provision satisfying `>=2`; `p2` not satisfier -> candidate seed, targets `[p2]`. Unversioned provide would not satisfy versioned dep. |
| `R-05` | `E app` deps `[virt]`; `D p1`/`p2` provide `[virt]` | Both `p1` and `p2` are satisfiers in Reach; targets `[]`; no provider choice/redundant cleanup. |
| `R-06` | `E app` optdep `[opt: tool]`; `D tool`; `D lib` | Default: `tool` optional-protected root (owner `app`, reasons include `optional`), `lib` candidate -> targets `[lib]`. `--include-optional`: targets `[lib,tool]` (both seed) with `remove.include_optional` warning; optional protection removed; descriptions never match. |
| `R-07` | `D O` depends `[lib]`; `D lib`; `E app` deps `[lib]`; `D extra` | `lib` Reach via `app`; `O`/`extra` seed candidates; targets `[O,extra]`. Without `app`: targets `[O,lib]`; `O` seed, `lib` cascade. |
| `R-08` | `D A` deps `[B]`; `D B` deps `[A]`; no explicit dependers | Candidates `A`,`B` in one cyclic SCC -> both classification `cycle`, targets `[A,B]`; iterative SCC classification; cycle internal warning not user-facing; no extra user warning codes beyond §7.3. |
| `R-09` | `E app` deps `[A]`; `D A` deps `[B]`; `D B` deps `[A]` | Cycle reachable from explicit `app`: `A`,`B` in Reach; targets `[]`. |
| `R-10` | `E app` no deps; `D foobar`; `HoldPkg=[foo*]` | `foobar` matches supported `*` pattern -> protected root reason `hold`; `foobar` in `HoldExclusions`; warning `remove.hold_excluded`; targets `[]`. Targeted `remove foobar` (without `--orphans`) retains existing HoldPkg warning/prompt behavior. Unsupported HoldPkg syntax fails `config.syntax` (`3`). |
| `R-11` | `D reqpkg` deps `[sub]`; `--keep reqpkg` (`Policy.Keep`); `D sub`; `D orphan` | `reqpkg` protected root reason `keep`; `sub` protected Reach via required closure (`required_by:["reqpkg"]`); targets `[orphan]`. No durable requested/keep store exists; without `--keep`/`Policy.Keep`, `reqpkg` would be a candidate. |
| `R-12` | `D foreign-dep` not in S; `E app`; `D foreign-needed` not in S but `app` deps; `D native-orphan` in S | Default: `foreign-dep` + `foreign-needed` protected roots reason `foreign` (latter also Reach from app), `native-orphan` candidate seed -> targets `[native-orphan]`. `--include-foreign`: `foreign-dep` candidate seed, `native-orphan` candidate seed; `foreign-needed` still Reach via explicit `app`; targets `[foreign-dep,native-orphan]`, `remove.include_foreign` warning. Zero configured repos fails `source.unavailable`/`sync_repository_missing`. |
| `R-13` | `D same-name` local `2-1`, sync S has `same-name` `1-1`; `D dropped` absent from S; `E app` | Locality is literal name only: `same-name` native; `dropped` foreign protected; if no deps/reach, targets `[same-name]`. No AUR label inferred. |
| `R-14` | `E app` deps `[old]`; `D old`; `E app2` deps `[libfoo.so=1-64]`; `D libfoo` provides `[libfoo.so=1-64]` | Orphan sweep: both `old` and `libfoo` are Reach from explicit packages; targets `[]`; versioned soname provision matches via literal/provides model. Targeted removal of `libfoo` remains separate ordinary-remove behavior (unchanged). |
| `R-15` | `E app` deps `[dep, explicit-dep]`; `D dep`; `E explicit-dep` | Orphan sweep: `app` root reaches `dep`; `explicit-dep` explicit root; targets `[]`. No `-Rss`/explicit cascade; targeted cascade tests remain separate ordinary-remove tests. |
| `R-16` | `E app` deps `[dep]`; `D dep`; `E keeper` optdep `[dep: optional feature]` | Orphan sweep default: `dep` Reach via `app` and optional-protected root by `keeper` (reasons include `required_by`, `optional`); targets `[]`. `--include-optional` still targets `[]` because `dep` is Reach via explicit `app`; optional protection dropped for `dep`, `keeper` remains explicit. Targeted removal variants remain separate ordinary-remove tests. |
| `R-17` | `E app` deps `[dep]`; `D dep`; `dep` has backup file | Orphan sweep: `dep` Reach via `app` -> targets `[]` (no-op, so `remove.backup_files` not emitted). If `dep` were a candidate, non-empty orphan plan always emits `remove.backup_files` independent of backup metadata; human preview includes backup line; pacman `-R` preserves modified backup as `.pacsave`; backup state excluded from digest. Targeted backup behavior tests remain separate ordinary-remove tests. |
| `R-18` | Dry-run plus execution contract | Orphan sweep dry-run: snapshot #1, no prompt/elevation/logs/second snapshot, data includes `orphans` DTO and per-repo `freshness`, `plan_digest` bound; warnings §7.3; human preview §7.4. Real non-empty: stderr preview -> confirmation unless `--yes` -> second full snapshot/plan revalidation; drift/cancel/failure -> `plan.stale`/`cancelled` with no elevation/logs; equal digest -> helper `ActionRemove` with exact sorted final/second-plan names (`pacman -R --color never -- names`), <=256/64KiB, no `-Rs`/`-Rn`/shell/pipe; post-boundary logging only. Targeted remove variants remain ordinary-remove tests. |
| `R-19` | Empty candidate set (no orphans) | Selection candidates `[]`, `no_op:true`, protected non-candidates listed; dry-run succeeds with empty `changes.remove`, `requires_confirmation:false`, `orphans.no_op:true`, freshness entries; real returns terminal no-op success without confirmation, snapshot #2, helper, or logging; completed data has no freshness/top-level `plan_digest`; human no-op exact two-line text; warnings stale/opt-in/hold allowed, never backup. No `pacman -Qdtq` exit-1 ambiguity is used because queries are `-Qii`/`-Slq`. |
| `R-20` | `D selfprov` provides `[selfprov]` no deps; `E app` conflict/replaces; `D buildonly` with build/check deps only | Self-provide alone creates no edge/self-edge; `conflicts`/`replaces`/`makedepends`/`checkdepends` excluded; `selfprov` (and `buildonly` if dependency-reason with no runtime deps) remain seed candidates unless protected; targets contain them sorted. A package whose own `Depends` is satisfied by itself instead blocks `policy.refused` (`5`) reason `installed_metadata_invalid`, no plan. |
| `R-21` | Corrupt local DB entry, missing sync DB, zero repos, unresolvable/invalid HoldPkg config, unsupported ALPM marker, or read error during snapshot | Fail closed before any plan/query mutation: `-Qii`/`-Slq` nonzero/stderr/runner/cap/timeout -> `source.unavailable` (`3`, `local_db_unavailable`/`sync_db_unavailable`); clean-stderr malformed/control/duplicate/size parser output -> `policy.refused` (`5`, `installed_metadata_invalid`); missing/unsafe local dir -> `local_db_unavailable`; missing/malformed/unsafe marker -> `local_db_version_invalid`; unsupported valid marker/DB version -> `local_db_unavailable`; missing sync dir/missing configured repo DB/zero repos -> `sync_repository_missing`; symlink/non-regular/empty sync DB -> `sync_db_unavailable` (all `source.unavailable`, `3`); permission -> `environment.permission` (`3`, `orphan_preflight_permission`); strict config syntax/validation (invalid/unsupported/over-limit HoldPkg) -> `config.syntax` (`3`); missing/unreadable host config or loader I/O -> `config.unreadable` (`3`, `pacman_config_unreadable`); unknown reason -> `policy.refused` (`5`, `installed_reason_unknown`); self-edge/malformed relation -> `policy.refused` (`5`, `installed_metadata_invalid`); dependency-preservation invariant -> `policy.refused` (`5`, `dependency_preservation_failed`); cancellation -> `cancelled` (`5`); caps -> `policy.refused` (`5`, `graph_limit_exceeded`/`target_limit_exceeded`). No elevation, no logs, no package changes; never infer no-holds/non-foreign from missing data. |

## 12. Required compatibility and test obligations

1. **Package ownership/tests:** tests follow §2.1 packages/files:
   `internal/orphan`, `internal/orphanacq`, `internal/pacparse`, `internal/pacman`,
   `internal/pacmanconf`, `internal/plannerbridge`, `internal/cliargs`,
   `internal/app`, and existing `internal/e2e`. No test imports
   `internal/orphans` or adds acquisition/orphan tests to
   `internal/officialsearch`. No production config path seam is added for tests.
2. **Built-binary vs in-process E2E:** built-binary E2E is limited to
   help/version, pure usage/grammar errors, and refusals requiring no host
   config access. Success and orphan journeys (including exact `-Qii`/`-Slq`
   fake-runner vectors) run in-process at the app E2E layer with injected
   config loader, runner, elevation, logger, euid, and clock; strict config
   loader is `Deps.LoadOrphanConfig`; runner is `Deps.OrphanRunner` (single
   runner for both queries).
3. **Acquisition/preflight tests:** exact argv `["-Qii","--color","never"]` then
   `["-Slq","--color","never"]` (no shell/network/refresh/extra flags/overrides),
   fixed `/usr/bin/pacman` production runner limits, sanitized env/cwd/stdin,
   output caps for stdout/stderr, drain/kill/wait cleanup, per-query/total
   deadlines, nonzero exits, stderr+exit0 fail-closed, cancellation
   before/between/after queries, malformed/control/UTF-8/duplicate/missing-field/
   too-many-record/line-cap failures, missing/invalid `ALPM_DB_VERSION`,
   missing/symlink/unreadable/empty sync DBs, zero configured repos, configured
   repos with empty/invalid `-Slq` names, missing config/no synthetic fallback,
   non-host `RootDir` rejection, `--root` + `--orphans` rejection, env-free
   euid-0 refusal for dry-run/real/no-op/post-syntax operands.
4. **Parsing/matching tests:** `ParseQii` required fields/labels, `Architecture
   None` rejection, duplicate package `ErrDuplicatePackage`, `MaxQiiRecords=16384`,
   `MaxQiiLineBytes=1MiB`, `ParseQiiInstallReason` raw mapping (missing/`0`,
   `1`, other -> unknown never dependency), `ParseNameList` caps/dedup/sort/
   empty handling, `ErrTooManyRecords`; versioned/unversioned literal/provides,
   all satisfiers, optional marker stripping/description limits/epoch colon,
   backup states including `[unreadable]` acceptance/inertness, excluded fields,
   invalid token fail-closed, self-provide vs self-dependency.
5. **Selection tests:** R-01..R-21 with updated outcomes (R-03 unknown reason and
   self-dependency errors produce no plan; R-11 uses `--keep`/`Policy.Keep`
   reason `keep`; R-14..R-18 orphan sweep outcomes; targeted-removal tests
   separate ordinary-remove tests); indexed graph/iterative SCC behavior,
   cycle>seed>cascade precedence, all-satisfier/provider conservatism, foreign
   and optional default/opt-in matrices, HoldPkg supported subset and
   unsupported fail-closed differential parity with libc `fnmatch(...,0)` C
   locale, caps/failures (`graph_limit_exceeded`, `target_limit_exceeded`,
   `MaxHoldMatchWork`, `MaxDependencyMatchWork`), satisfier cache per unique
   `(name,constraint)` with duplicate dependency keys fast, budget boundary/
   overflow and fail-closed over-cap, snapshot/digest relation-total cap,
   deterministic duplicate/snapshot/HoldPkg validation, deterministic
   byte-identical selection/output/warnings/digests across shuffled map/slice
   input.
6. **Digest/output/warning/preview/revalidation tests:** exact `orphans` JSON
   shape/order/types/non-null arrays, completed (no freshness/top-level
   plan_digest) vs dry-run (plan_digest/freshness) fields, freshness
   fields/staleness/offline/rollback/24h rule/config repo order outside digest,
   warning codes/order/exhaustion/messages and exact stderr format
   `pscku: warning: <message> [<code>]`, no `remove.backup_files` on no-op,
   human preview including `protected (0):` header/empty `-` fields/hold
   exclusions/opt-in lines/backup line/no-op exact two lines/stream mapping,
   supplied digest mismatch before prompt, revalidation cancellation/failure/
   drift/no-elevation/no-logs, real no-op terminal with no prompt/second
   snapshot/elevation/logs, digest parity/domain separation/offline excluded/
   keep order+duplicate normalization/backup excluded, ordinary remove
   byte-identical output and canonical digests/diagnostics.
7. **Planner/app integration tests:** ordinary remove request/context/plan
   digests unchanged when selection nil (golden old digests); orphan
   RequestDigest/ContextDigest/PlanDigest bind snapshot+policy+keep+domain;
   zero-target selection accepted only with Selection; snapshot #1/#2 drift and
   failures map `plan.stale`; dry-run no prompt/no elevation/no logs; real no-op
   no confirmation/no second snapshot/no elevation/no logs; execution uses
   second/final-plan sorted names; >256/64KiB blocks `policy.refused`
   `target_limit_exceeded`; helper receives existing `remove <names...>` only;
   logging events only after confirmation/revalidation/elevation request
   boundary with `operation="remove"`, `backend="pacman"`, exact `target_count`,
   no target names/new fields; privacy pre/post boundary (no names in logs);
   cancellation/refusal before boundary emits no logs/creates no log artifacts;
   cancellation rechecked after first and second plans before dry-run/no-op/
   confirmation/elevation/logging; nil stderr confirmation `consent.required`
   without panic/side effects; effective-offline refusal preserves pre-warnings;
   strict config sentinel/bounded field envelope mapping and raw `RootDir`
   alias rejection.
8. **Commands/claims:** test commands only assert what is run; no test results
   are claimed by this architecture contract. Default tests are hermetic; no
   native arm64 runtime run, real pacman transaction, or live-host run is
   required (recorded only if actually run).

The implementation MUST NOT modify `internal/helperproto`,
`internal/elevation` grammar/actions, `internal/logging` schema/events,
durable state/cache/config paths, `internal/officialsearch`, or ordinary remove
behavior/digests/output when selection context is nil. `internal/orphans` MUST
NOT be created. `internal/pacmanconf` changes are limited to additive
`LoadStrict`; `internal/pacman` changes are limited to new
`limited_runner.go`.
