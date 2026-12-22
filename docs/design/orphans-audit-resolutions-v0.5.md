# pscku v0.5 orphan-removal audit resolutions (normative appendix)

**Status:** Normative audit-resolution appendix for pscku v0.5. It resolves the
ten audit streams for `remove --orphans` against
[`orphans-cli-v0.5.md`](orphans-cli-v0.5.md),
[`orphans-architecture-v0.5.md`](orphans-architecture-v0.5.md),
[`orphans-test-v0.5.md`](orphans-test-v0.5.md), and
[`orphans-release-v0.5.md`](orphans-release-v0.5.md). No Go code or other
document is changed by this record.

**Authority and supersession.** This appendix is part of the normative v0.5
contract. Where any wording in the four documents above (or another v0.5
planning record) conflicts with this appendix, this appendix supersedes that
wording. Provisions not contradicted here remain normative. The four documents
MUST be revised to match this appendix before implementation is treated as
planned. Ordinary `remove <pkg>...` behavior, existing parser/config behavior,
the fixed helper, and the v0.4 logging schema remain unchanged except where
this appendix explicitly freezes a new orphan-mode rule.

**Related contracts:** [`cli-contract.md`](cli-contract.md),
[`security-model.md`](security-model.md),
[`transaction-planner.md`](transaction-planner.md),
[`logging-integration-v0.4.md`](logging-integration-v0.4.md),
[`logs-cli-v0.4.md`](logs-cli-v0.4.md),
[`../research/remove-orphans.md`](../research/remove-orphans.md), and
[`cache-audit-resolutions.md`](cache-audit-resolutions.md) (appendix style
precedent only; v0.3 rules are unaffected).

**Normative language.** MUST, MUST NOT, SHOULD, and MAY are used as in RFC
2119. All constants, names, byte bounds, error codes, details keys, ordering,
and exit statuses below are normative. All timestamps are UTC. "Bytewise"
means ascending unsigned UTF-8 byte order. Arrays described as sorted are
never `null`.

## 0. Audit summary, must-fix blockers, and follow-ups

### 0.1 Audit stream summary

| # | Stream | Audit finding (summary) | Resolved in |
| --- | --- | --- | --- |
| A1 | Requirements/scope | Scope is fixed to `remove --orphans`; planning docs drifted on package ownership and non-goals. | 1, 9 |
| A2 | Architecture/API | Acquisition package, runner, parser, planner bridge, and app seams were mixed or unnamed. | 1, 3, 4, 5 |
| A3 | CLI/UX | Keep raw caps, duplicate handling, validation order, help/applicability, preview zero-protected behavior, and warning format were incomplete or contradictory. | 2, 3, 7 |
| A4 | Security/privacy | euid-0 refusal must be environment-free; alternate root and Host `RootDir` must fail closed; strict config and preflight trust boundaries were underspecified. | 3, 4 |
| A5 | Graph/dependencies | Indexing/SCC complexity, fixed caps, self-dependency blocker, category precedence, and error reasons needed normative values. | 6 |
| A6 | Data acquisition | Fixed argv, fixed `/usr/bin/pacman`, sanitized environment, bounded child execution, preflight, stderr fail-closed, and exact error mappings were missing. | 4 |
| A7 | Schema/errors/logging | Parser field/caps, `[unreadable]` backup state, digest membership, freshness, output shapes, warnings, revalidation, and logging boundary needed exact rules. | 5, 7 |
| A8 | Test feasibility | Test plan named `internal/orphans`/`internal/officialsearch`, used a built-binary host-config seam, and had fixture/outcome contradictions. | 8 |
| A9 | Docs/release | Release plan pointed at a nonexistent file, left transaction-planner update conditional, and lacked security-model supersession and final tag/checksum precision. | 9 |
| A10 | Performance bounds | Repeated all-pairs scanning, recursive SCC, repeated digest work, and missing work/output caps risked unbounded plans. | 6 |

### 0.2 Must-fix blockers

| ID | Blocker (fails closed audit) | Resolution |
| --- | --- | --- |
| B01 | Test/release docs reference a nonexistent `internal/orphans` package, modify `internal/officialsearch`, or omit `internal/pacman/limited_runner.go`. | §1, §8, §9 |
| B02 | `--keep` duplicate/raw occurrence/byte caps and error detail indices are inconsistent between CLI, request, and tests. | §2.1, §2.2 |
| B03 | Validation order does not place euid-0, pre-config real gates, config load, and operand/keep validation in one deterministic sequence. | §2.2, §3.1 |
| B04 | euid-0 refusal could read environment (e.g. `NO_COLOR`) or config; `--root`/alternate root/host `RootDir` mapping is incomplete. | §3.1–§3.2 |
| B05 | Strict pacman config/HoldPkg rules and `pacmanconf.LoadStrict` are not frozen; ordinary `path.Match` could leak into orphan mode. | §3.3, §6.4 |
| B06 | Runner is not fixed-executable/env-sanitized/deadline-bounded; non-empty stderr on exit 0 could be ignored; preflight does not prove read-only local/sync DB access. | §4.1–§4.3 |
| B07 | Parser caps/records/line limits, raw reason mapping, backup states, optdepends limits, and `ErrDuplicatePackage` disagree with architecture. | §5 |
| B08 | Graph caps, self-dependency handling, category precedence, and `policy.refused` reasons are unspecified or contradictory. | §6 |
| B09 | Digest membership (especially backup/offline), freshness, completed vs dry-run fields, warning order/format, and logging eligibility boundaries conflict. | §7 |
| B10 | Test plan relies on built-binary host pacman config and mixes ordinary-remove concerns with R-01..R-21 orphan fixtures. | §8 |
| B11 | Release plan cites nonexistent `internal/e2e/external_v02_contract_test.go`, makes transaction-planner update conditional, and lacks orphan security supersession/final checksum procedure. | §9 |

### 0.3 Non-blocking follow-ups (explicitly out of v0.5 implementation)

1. **Durability of requested/keep selection:** no persisted requested/keep set
   exists; `--keep` is per-invocation only. Durable requested-set storage is a
   future feature, not a v0.5 gap to paper over.
2. **Environment coverage:** no native arm64 runtime run, real pacman
   transaction, or live-host run is required in the default test suite; default
   tests are hermetic and any arm64 cross-build or live verification is recorded
   only if actually run.
3. **Sync freshness limits:** freshness is inferred from existing sync-DB file
   mtimes only; there is no refresh, no network metadata, and no guarantee that
   mtime reflects actual repository state. The warning is advisory.
4. **Future pacman DB compatibility:** unsupported ALPM marker/DB versions fail
   closed as `local_db_unavailable`; supporting future pacman database formats
   requires a later contract update.

## 1. Package layout and ownership (fixed)

The only production package/file ownership for v0.5 is:

| Location | Ownership |
| --- | --- |
| `internal/orphan` (new, pure) | Pure graph/model/selection/digest/fnmatch code. MUST NOT import I/O, process, network, `internal/app`, elevation, or `internal/plannerbridge` packages. Pure parser/version imports only. |
| `internal/orphanacq` (new) | Bounded read-only acquisition: strict config adaption, preflight, runner invocation, parsing delegation, snapshot/installed-state construction. |
| `internal/pacparse` (additive) | Strict `-Qii` / `-Slq` parser additions and reason/backup/relation validation; existing parser behavior retained. |
| `internal/pacman/limited_runner.go` (new fixed bounded production runner) | `LimitedExecRunner` fixed executable, environment, caps, deadlines, process cleanup. |
| `internal/plannerbridge` (additive) | Selection/request/context/install adapter fields, digest binding, resolve branch. Existing ordinary canonical bytes/digests unchanged. |
| `internal/app/orphans.go` (new app wiring) | Orphan acquisition/planning/output/revalidation/logging orchestration and strict config seam. |
| `internal/cliargs` and `internal/app` (changes) | CLI options/applicability/help and app dispatch/gates. |
| `internal/officialsearch` | **Not modified.** No orphan snapshot code or tests are added there. |
| `internal/orphans` | **Must not exist.** No package or test path uses this name. |

The existing fixed helper (`cmd/pscku-helper`), `internal/elevation`,
`internal/helperproto`, `go.mod`, and logging production schema/event packages
are not changed for v0.5 scope.

## 2. CLI options, keep bounds, and validation order (fixed)

### 2.1 Grammar, keep values, and applicability

- Only `remove` gains orphan mode. `remove --orphans` takes **zero operands**;
  any operand (including after `--`) is `usage.invalid_argument` at step 9
  below.
- New options: `--orphans` (boolean, no operands), `--include-foreign`,
  `--include-optional`, and repeatable `--keep <pkg>`. `--include-foreign`,
  `--include-optional`, and `--keep` are valid only with `--orphans`.
- `--recursive` and `--no-save` remain unknown flags (`usage.unknown_flag`,
  exit `2`) everywhere, including with `--orphans`.
- Duplicate `--keep` values are allowed and are deduplicated only after each
  value validates. Repeated single-occurrence options (including `--orphans`,
  `--include-foreign`, `--include-optional`) remain `usage.conflict` (`2`).
- `--keep` value parsing:
  - separate-form value beginning with `-` -> parser
    `usage.missing_argument` (existing missing-value behavior);
  - empty or control-containing value -> `usage.invalid_argument`: empty,
    NUL, and ASCII C0/DEL controls are rejected by parser option-value
    validation; Unicode control/format characters (categories Cc/Cf, including
    C1/bidi format controls) and invalid UTF-8 are rejected at validation step
    9 for every raw occurrence before occurrence/byte/distinct caps or dedup,
    with option/value-index details;
  - otherwise malformed package name -> `usage.invalid_target` with details
    `{"option":"--keep","value_index":<1-based keep occurrence>}`.
- `--source` on mutations: valid `external`/`aur` is the pre-config step-3
  `policy.source_unsupported` (`5`); valid `auto`/`official` is applicability
  `usage.unsupported_flag` (`2`) at step 4; unknown/invalid enum values fail
  parser `usage.invalid_argument` (`2`) and missing values fail parser
  `usage.missing_argument` (`2`) at step 1.
- Keep raw bounds: at most **1024 raw occurrences**, at most **64 KiB total raw
  `--keep` value bytes across occurrences (before dedup)**, and at most **256
  distinct names after dedup**. Violations are `usage.invalid_argument` (`2`)
  with details `{"option":"--keep","reason":"too_many_values"}` (occurrence or
  distinct count) or `{"option":"--keep","reason":"value_bytes_exceeded"}`
  (raw byte sum). These raw caps are enforced at step 9.
- `--root` combined with `--orphans` is always pure applicability
  `usage.unsupported_flag` (`2`) at step 4, before euid/config/alternate DB
  access, with a valid root value; parser syntax/duplicate errors are earlier.
  Ordinary remove retains its existing `--root` behavior.
- New options are `ApplicabilityIgnored` on help/version, `Allowed` only on the
  `remove --orphans` path, and `Unsupported` elsewhere (on `remove` without
  `--orphans`, step 5 dependency error takes precedence over `Unsupported`).
  `remove` help MUST show both usage lines (ordinary and orphan forms).
- Parser Option/Result structures MUST retain occurrence and argument/value
  index metadata sufficient to emit exact `argument_index` and `value_index`
  in step 9 and later errors.

### 2.2 Deterministic validation order

All executed `remove --orphans` invocations proceed in this order:

| Step | Check | Failure |
| --- | --- | --- |
| 1 | Pure argv/value syntax, unknown commands/options, missing values, boolean `=value`, help/version short-circuit. | `usage.*` (`2`) or help/version exit `0`; no env/path/config access. |
| 2 | Duplicate/conflict checks. | `usage.conflict` (`2`). |
| 3 | Existing pre-config source/kind policy exceptions (`--source external|aur`, `--kind pacman-repo`). Valid `--source auto|official` on mutations reach applicability `usage.unsupported_flag` (`2`) at step 4; invalid/missing `--source` values fail parser `usage.invalid_argument`/`usage.missing_argument` (`2`) at step 1. | `policy.source_unsupported` (`5`) as baseline for the exceptions. |
| 4 | Applicability, including `--root` + `--orphans` (`usage.unsupported_flag`, `2`, command `"remove"`, option `"--root"`). | `usage.unsupported_flag` (`2`). |
| 5 | Option dependencies: `--include-foreign`/`--include-optional`/`--keep` without `--orphans` on `remove`. | `usage.missing_argument` (`2`, `missing:"--orphans"`). |
| 6 | euid-0 gate (§3.1). | `policy.root_execution_denied` (`5`, exact details). |
| 7 | Real (not `--dry-run`) pre-config mutation gates in existing order: CLI `--offline` (`offline.refused`, `3`), non-TTY/`--no-input`/unattended (`policy.unattended_unsupported`, `5`), missing elevation boundary (`elevation.unavailable`, `3`). | Existing codes/exits; no prompt/elevation/logs. |
| 8 | Config/environment load (strict orphan config; syntax/validation `config.syntax`, missing/unreadable loader `config.unreadable`) and effective-config real offline refusal. | `config.syntax`/`config.unreadable` (`3`) / `offline.refused` (`3`). |
| 9 | Operand and keep validation: any operand with `--orphans` -> `usage.invalid_argument` details `{"command":"remove","option":"--orphans","argument_index":<first operand index>}`; keep syntax/value validation, dedup, and raw caps (§2.1). | `usage.invalid_argument` / `usage.invalid_target` (`2`). |
| 10 | Read-only snapshot acquisition + plan + keep-installed lookup. Missing keep name -> `package.not_found` (`4`) details `{"operation":"remove","targets":[<sorted missing keep names>]}`. | `source.*`/`config.*`/`policy.refused` as §4–§6. |
| 11 | Supplied `--plan-digest` comparison. | `plan.stale` (`5`, `plan_digest_mismatch`). |
| 12 | Dry-run/no-op return, or real preview -> confirmation unless `--yes` -> second full snapshot/plan revalidation (§7.5). | `cancelled`/`plan.stale` (`5`). |
| 13 | Execution and post-boundary logging. | Existing helper/elevation/transaction mappings. |

Real non-TTY/euid gates (steps 6–7) precede step 9; dry-run config errors
(step 8) precede step 9. Supplied-digest mismatch (step 11) precedes prompt,
second snapshot, elevation, and logs.

## 3. euid-0, root/config gates, and strict config (fixed)

### 3.1 euid 0

Every executed `remove --orphans` invocation, including `--dry-run`, zero
candidate no-op, and cases with post-syntax operands, refuses euid `0` with
`policy.root_execution_denied` (exit `5`) and details exactly
`{"command":"remove"}`. This occurs at step 6 before environment lookup, path
resolution/stat, config load, runner/pacman invocation, prompt, or stdin read.
The error emitter MUST be environment-free: it performs no `LookupEnv` (for
example no `NO_COLOR`/`TERM` lookup; use the existing no-env log/error emission
pattern). Help/version short-circuits still exit `0` before this gate. Root
read-only admission is never used for orphan mode and root creates no logger.

### 3.2 Alternate root / host config root

- `--root` + `--orphans` is rejected at step 4 (pure applicability), never
  reaching config or alternate DB.
- After config resolution, raw host config `RootDir` MUST be empty or exactly
  `/`; alias forms such as `//`, `/.`, `/./`, and `/tmp/..` are rejected. If
  `RootDir` is not one of those two values, or the adapted resolved root is not
  host `/` (including root identity not `HOST`, `RootPath != "/"`, or
  `AllowsHostMutation != true`), fail
  `policy.root_override_denied` (exit `5`) with details exactly
  `{"operation":"remove","reason":"alternate_root_unsupported"}` before any
  query. `DBPath` must be absolute and clean.
- The CLI error table MUST include both `policy.root_execution_denied` and
  `policy.root_override_denied` rows with those exact details.

### 3.3 Strict orphan pacman configuration

- Add additive `pacmanconf.LoadStrict(path string) (*Config, error)`. It rejects
  unmatched `Include` globs and duplicate repository section names, and applies
  the orphan-mode validation below. Existing `pacmanconf.Load` behavior and
  existing tests remain unchanged for ordinary commands.
- In orphan mode: non-absolute explicit `DBPath` fails `config.syntax`; empty or
  missing `Architecture` fails `config.syntax` with **no host fallback**;
  `HoldPkg` patterns are compiled by the orphan fnmatch compiler (§6.4), with
  invalid/unsupported/over-limit patterns failing `config.syntax`. Ordinary
  planner `path.Match` behavior is unchanged.
- Host config resolution uses `LoadStrict("/etc/pacman.conf")` (or the existing
  configured fixed host path seam) through the app's injected loader; no new
  environment-variable/CLI config path seam is added. Strict parse/validation
  failures (`pacmanconf.StrictSyntaxError`, and bare or joined
  `ErrStrictSyntax` sentinels) map `config.syntax` (`3`) with bounded reason
  and closed allowlisted `field` details (`config`, `include`, `repositories`,
  `db_path`, `architecture`, `HoldPkg`; unsafe/overlong fields omitted); raw
  config values/paths are never echoed, and joined non-strict errors remain
  `config.unreadable`. Missing/unreadable host config files or loader I/O
  failures (including nil loader/config) map `config.unreadable` (`3`) reason
  `pacman_config_unreadable` with no defaults.

### 3.4 App seams

- `Deps.OrphanRunner` (`pacman.Runner`) is the runner injection; when nil in
  production wiring the app uses the bounded production `pacman.LimitedExecRunner`
  from `internal/pacman/limited_runner.go` with the §4 caps.
- Strict config injection is `Deps.LoadOrphanConfig func() (*pacmanconf.Config, error)`;
  when nil the app defaults to `pacmanconf.LoadStrict("/etc/pacman.conf")`.
- The app builder accepts these injected config/runner/elevation/logger/euid/Now
  dependencies. Tests MUST NOT add a production config-path override seam.

## 4. Bounded acquisition, runner, preflight, and errors (fixed)

### 4.1 Query vectors and production runner

Acquire through the single injected `Runner` in this exact order and argv:

1. `pacman -Qii --color never`
2. `pacman -Slq --color never`

Same runner for both; first failure prevents the second call. No shell, no
operands, no `--`, no `-Sy`/refresh, no config/root/dbpath overrides.

Production `LimitedExecRunner`:

- executes fixed `/usr/bin/pacman` (never PATH lookup);
- `cwd` `/`, stdin `nil`;
- environment allowlist only `LC_ALL=C` and `LANG=C` (no `PATH`, `LD_*`,
  `BASH_ENV`, `PACMAN_AUTH`, `SUDO_*`, `PSCKU_*`, proxy variables, secrets, or
  `COLUMNS`);
- bounded stdout/stderr: `-Qii` stdout 16 MiB / stderr 1 MiB; `-Slq` stdout
  4 MiB / stderr 1 MiB. On cap overflow or timeout, drain/discard bounded data,
  kill the child, and wait using `WaitDelay`; never leave a running/reaped child;
- per-query deadline 10 s and total acquisition deadline 20 s, with
  cancellation-signal-aware context propagation (caller context cancellation
  stops the child). Internal deadline expiry is a bounded runner failure mapped
  by the query table; caller cancellation maps `cancelled` (`5`).

### 4.2 Error mapping (fail closed)

Non-empty stderr **or** nonzero exit **or** runner error fails the query even
on exit 0; no stderr text is parsed, echoed, or logged.

| Condition | Error code / exit | Reason/details |
| --- | --- | --- |
| `-Qii` nonzero/stderr/runner failure | `source.unavailable` (`3`) | reason `local_db_unavailable` |
| `-Slq` nonzero/stderr/runner failure | `source.unavailable` (`3`) | reason `sync_db_unavailable` |
| Missing fixed binary or missing/nil runner | `environment.missing_tool` (`3`) | bounded reason |
| Preflight `EACCES`/`EPERM` | `environment.permission` (`3`) | reason `orphan_preflight_permission` |
| Missing/unsafe preflight path, marker, or sync DB | `source.unavailable` (`3`) | missing/unsafe local dir -> `local_db_unavailable`; missing/malformed/unsafe marker -> `local_db_version_invalid`; missing sync dir or missing configured repo DB -> `sync_repository_missing`; symlink/non-regular/empty sync DB -> `sync_db_unavailable`; unsupported valid marker/DB version -> `local_db_unavailable` |
| Clean-stderr malformed `-Qii` or `-Slq` output | `policy.refused` (`5`) | reason `installed_metadata_invalid` |
| Zero configured repositories | `source.unavailable` (`3`) | reason `sync_repository_missing` |
| Configured repos with empty/invalid `-Slq` names | `source.unavailable` (`3`) | reason `sync_db_unavailable` |
| Unsupported ALPM marker / pacman DB version | `source.unavailable` (`3`) | reason `local_db_unavailable` |
| Caller context cancellation/deadline | `cancelled` (`5`) | bounded cancel details |
| Strict config parse/validation failure (`StrictSyntaxError`/`ErrStrictSyntax`, including bare/joined sentinel) | `config.syntax` (`3`) | bounded reason and closed allowlisted field; no raw config |
| Missing/unreadable host pacman config or loader I/O failure (including nil loader/config) | `config.unreadable` (`3`) | reason `pacman_config_unreadable`; no defaults |

Configured repositories with empty/invalid sync output MUST fail closed and
never yield "all foreign"/all-removable success; `--include-foreign` never
overrides this fail-closed rule. Zero repos never produces all-foreign success.

### 4.3 Read-only preflight

Preflight runs before either pacman query and creates/changes nothing:

- fd-based no-follow open + `fstat` checks: `<DBPath>/local` real readable
  directory; `<DBPath>/sync` real directory; `<DBPath>/local/ALPM_DB_VERSION`
  regular readable non-symlink file of size 1..32 bytes whose content is
  1..18 ASCII decimal digits optionally followed by exactly one final LF (supported
  marker value `9`; anything else—19+ digits, >32 bytes, extra LF/space,
  non-digits, empty, missing, unreadable, or unsafe—fails
  `local_db_version_invalid`, and a valid other integer fails
  `local_db_unavailable`); each configured `<DBPath>/sync/<repo>.db` regular
  non-symlink file, size `>= 1`.
- No writes, no locks, no `db.lck` probes, no directory creation on failure.
- Root identity MUST be host `/`, and `DBPath` absolute/clean.
- Unsupported marker/pacman DB version fails `local_db_unavailable`.

## 5. Parser and snapshot contract (fixed)

### 5.1 `ParseQii` and `ParseQiiInstallReason`

- `ParseQii` reuses `ParseInfo` grammar but is field-aware for required labels:
  `Name`, `Version`, `Architecture`, `Install Reason`, `Depends On`,
  `Optional Deps`, `Provides`, `Backup Files`. Missing/duplicate/continuation on
  required scalar fields fails closed.
- Reject literal `Architecture` `None`; reject duplicate package names with new
  sentinel `ErrDuplicatePackage`.
- Raw `Install Reason` mapping via new `ParseQiiInstallReason`: missing/`0` ->
  `explicit`; `1` -> `dependency`; any other non-empty value -> `unknown`
  (never dependency; unknown blocks planning, §6.3). The `Install Reason`
  output label remains required.
- Cap constants: `MaxQiiInputBytes = 16 MiB`, `MaxQiiRecords = 16384`,
  `MaxQiiLineBytes = 1 MiB`. Existing `MaxLineBytes = 64 KiB` and existing
  parser behavior remain unchanged for existing callers.
- Backup `Backup Files` entry statuses accepted exactly: `[modified]`,
  `[unmodified]`, `[unreadable]`, `[missing]`. Malformed/unknown suffix fails
  closed. Backup metadata is graph-inert and excluded from the snapshot digest
  (§7.1). The CLI always emits `remove.backup_files` on any non-no-op orphan
  plan independent of backup inspection/state.
- Optional dependency markers accept `[installed]` and
  `[installed: version]`; optional description max 4096 bytes and entry max
  6144 bytes. Wrapping-prone `COLUMNS` is not inherited; env is sanitized.

### 5.2 `ParseNameList`

- Caps: `MaxNameListInputBytes = 4 MiB`, `MaxNameListRecords = 131072`, new
  sentinel `ErrTooManyRecords`.
- Deduplicates and sorts literal names; invalid names/lines fail closed.
  Empty acquisition output fails closed at acquisition as
  `source.unavailable`/`sync_db_unavailable` (§4.2), never all-foreign success.

## 6. Graph algorithm, fixed caps, and blockers (fixed)

### 6.1 Implementation requirements

- Build one-time indexes by literal name and by provided name; represent edges
  by integer package indices; iterative SCC (no recursive/depth-unbounded
  traversal); no all-pairs scanning; cache normalized digest/fingerprint; avoid
  repeated digest recomputation; return output DTOs separate from selection
  internals.
- Deterministic validation and matching: sort package copies by name before
  duplicate (smallest duplicated name wins) and field validation; sort raw
  `SnapshotSource.Records` by name before duplicate/field checks; sort
  `HoldPkg` patterns before compile validation and never mutate caller input.
  Cache satisfier match results per unique `(name,constraint)` across
  `Depends`/`OptionalDeps`; apply duplicate dependency keys once per package;
  enforce deterministic pre-check and overflow-safe matching budgets against
  `MaxDependencyMatchWork`, failing closed before provider scans; enforce
  `MaxRelationEntriesTotal` in snapshot construction and snapshot/digest
  validation APIs as well as selection.

### 6.2 Fixed caps

| Constant | Value | Failure |
| --- | --- | --- |
| `MaxInstalledPackages` | 16384 | `policy.refused` (`5`) `graph_limit_exceeded` |
| `MaxDependencyEdges` | 262144 | `policy.refused` `graph_limit_exceeded` |
| `MaxProvenanceEntries` | 262144 | `policy.refused` `graph_limit_exceeded` |
| `MaxRelationEntriesTotal` | 131072 | `policy.refused` `graph_limit_exceeded` |
| `MaxSelectionOutputBytes` | 16 MiB | `policy.refused` `graph_limit_exceeded` |
| `MaxKeepOccurrences` | 1024 | `usage.invalid_argument` `too_many_values` |
| `MaxKeepEntries` | 256 | `usage.invalid_argument` `too_many_values` |
| `MaxKeepRawBytes` | 65536 | `usage.invalid_argument` `value_bytes_exceeded` |
| `MaxSelectionTargets` | 256 | `policy.refused` `target_limit_exceeded` |
| `MaxSelectionTargetBytes` | 65536 | `policy.refused` `target_limit_exceeded` |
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

- Self-dependency (a dependency satisfied by the package itself, including via
  its own `provides`) is a hard fail-closed blocker:
  `policy.refused` (`5`), reason `installed_metadata_invalid`, no plan.
- Self-`provides` without a self-dependency is harmless (does not create an
  incoming edge).
- Unknown install reason -> `policy.refused` (`5`),
  reason `installed_reason_unknown`, no plan.
- Malformed relation/version/provides/self-edge metadata ->
  `policy.refused` (`5`), reason `installed_metadata_invalid`, no plan.
- Dependency-preservation invariant violation -> `policy.refused` (`5`),
  reason `dependency_preservation_failed`, no plan.
- All blockers produce no executable nodes/plan.
- Candidate classification precedence: `cycle` > `seed` > `cascade`.

### 6.4 HoldPkg matching

- Use the conservative pure `fnmatch(0)` subset in `internal/orphan/fnmatch.go`
  (no backslash escaping, no `^` negation, no POSIX classes, no malformed
  brackets/ranges; supported ASCII literals, `*`, `?`, and documented simple
  bracket expressions only). Unsupported/over-limit patterns fail
  `config.syntax`; never silently match or no-match.
- Differential parity tests compare only the supported subset with libc
  `fnmatch` in C locale. Unsupported patterns assert fail-closed.
- Ordinary planner `path.Match` behavior is unchanged.

## 7. Digest, freshness, output, warnings, revalidation, logging (fixed)

### 7.1 Snapshot and plan digests

- Snapshot digest includes installed semantic fields (name, version, arch,
  reason, depends, optdepends, provides — **not backup state**), sync literal
  name set, repository order, HoldPkg patterns, config/root/DBPath/architecture
  fingerprints, policy opt-ins/keep, and the orphan-mode domain.
- Snapshot/plan digest excludes wall-clock/freshness age, backup status,
  offline mode, dry-run vs real, `--yes`, TTY/presentation, and input keep
  order/duplicates.
- Orphan request/context/plan canonicalization excludes offline even though
  ordinary remove includes it; online dry-run, `--offline` dry-run, and real
  online with the same snapshot/policy share the same digest. The orphan digest
  MUST be domain-separated so it cannot equal an ordinary remove digest.
- Ordinary remove canonical JSON/digests remain byte-identical; append any new
  `omitempty` fields at the end of existing structures.
- Per-repo sync-DB freshness for dry-run is recorded in `Result` outside the
  digest: a valid positive sync-DB mtime sets `fetched_at` UTC RFC 3339 and
  `revision` `null`; if `now >= mtime`, `age_seconds` is computed from app
  `Now`; clock rollback (`now < mtime`) keeps `fetched_at` as the UTC mtime
  with `age_seconds:null, stale:true`; missing/unknown/invalid mtime sets
  `fetched_at:null`, `age_seconds:null`, and `stale:true`;
  `stale = effectiveOffline || unknown/invalid mtime || clock rollback
  (now < mtime) || age > 24h`. Dry-run `freshness` entries follow configured
  repo order; any stale entry emits `metadata.stale`; never refresh.

### 7.2 Output shapes

- Completed output keeps existing `completedData` fields: **no `freshness` and
  no top-level `plan_digest`**. Dry-run keeps existing `dryRunData` fields
  including `plan_digest` and `freshness`.
- Both add optional `orphans` only for orphan mode (absent on ordinary remove):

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

- Field types: `include_foreign`/`include_optional`/`no_op` booleans; `keep`
  sorted unique strings; `candidates` sorted by `name` bytewise;
  `protected` sorted by `name` bytewise; `classification` in
  `seed|cascade|cycle`; `reason` always `"dependency"`; `reasons` sorted unique
  tokens from `explicit|foreign|hold|keep|optional|required_by`; `optional_of`
  and `required_by` sorted unique strings; all arrays non-null (empty `[]`).
  `no_op` is true iff `candidates` is empty.

### 7.3 Warnings (successful orphan outcomes)

Fixed order, each emitted at most once:

1. `metadata.stale`
2. `remove.include_foreign`
3. `remove.include_optional`
4. `remove.hold_excluded`
5. `remove.backup_files` (only when `no_op` is false; last)

Messages remain the fixed CLI §5.3 messages:

| Code | Fixed message |
| --- | --- |
| `metadata.stale` | `using existing sync databases; orphan classification may be stale; refresh is never automatic` |
| `remove.include_foreign` | `--include-foreign allows removal of foreign packages` |
| `remove.include_optional` | `--include-optional allows removal of optional dependencies` |
| `remove.hold_excluded` | `one or more dependency packages matching HoldPkg were protected` |
| `remove.backup_files` | `modified backup files may be saved as .pacsave during removal` |

Stale, opt-in, and hold warnings may appear on a no-op; `remove.backup_files`
never appears on a no-op. Existing config warnings are prepended in their
existing order. Internal `planner.orphan.*` diagnostics are never user-facing.
Warning stderr text format is exactly:
`pscku: warning: <message> [<code>]` (this supersedes CLI §5.2/§5.3 wording
using `warning [code]: message`).

### 7.4 Human preview and streams

Non-empty human preview is exact CLI §5.2 format:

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
- `opt-in:` lines appear only when that opt-in is enabled. The `backup:` line
  appears for every non-empty plan regardless of backup metadata.
- No-op exact two-line text (no `will remove`, `protected`, hold, opt-in, or
  backup lines):

```text
remove --orphans plan <plan_digest>
no orphan candidates; nothing to remove
```

- Streams: human dry-run preview writes stdout; human real non-empty preview
  writes stderr before prompt. JSON real execution still writes preview and
  prompt to stderr while stdout receives only the final JSON envelope.
  Dry-run and no-op never prompt. Real no-op writes its two-line text as
  requested output (human stdout) and no prompt.

### 7.5 Revalidation

- Supplied `--plan-digest` mismatch -> `plan.stale` (`5`) reason
  `plan_digest_mismatch` before prompt (also dry-run/no-op).
- Real non-empty: preview -> confirmation unless `--yes` -> second full
  snapshot/plan.
- Context cancellation during revalidation -> `cancelled` (`5`).
- Context cancellation is rechecked after the first plan (before dry-run,
  no-op, preview, or confirmation side effects) and after the second plan
  (before elevation/logging); the cancellation result is `cancelled` (`5`).
- Real confirmation with nil/unavailable stderr fails closed
  `consent.required` (`5`) without panic, stdin read, elevation, or logging.
- Other second-snapshot acquisition/validation failure -> `plan.stale` (`5`),
  reason `revalidation_failed`.
- Second digest drift -> `plan.stale` (`5`), reason `plan_context_drift`.
- Failures in revalidation perform no elevation and no logging. Real no-op
  performs no confirmation, second snapshot, elevation, or logs, but still
  enforces supplied-digest mismatch.

### 7.6 Logging

- Successful real non-empty execution emits the existing four operational
  events only: `command.start`, `transaction.start`, `transaction.finish`,
  `command.finish`; `operation:"remove"`, `backend:"pacman"`,
  `target_count` equal to the exact final helper operand count. No schema
  version change, no new fields, and no package/keep/foreign/optional names.
- Eligibility only: real non-empty plan after confirmation, revalidation, and
  elevation request construction.
- Pre-boundary failures/cancellations emit nothing and create no log/lock
  artifacts. Post-boundary helper failures/cancellations emit the finish events
  once each with existing `result`/`error_code`/`exit_code` mapping.
- Logging failures are non-fatal and never alter exit/output/mutation results.

## 8. Test plan corrections (fixed)

- Test package ownership follows §1: `internal/orphan`, `internal/orphanacq`,
  `internal/pacparse`, `internal/pacman`, `internal/plannerbridge`,
  `internal/cliargs`, `internal/app`, and `internal/e2e`. No test imports
  `internal/orphans` or adds acquisition tests to `internal/officialsearch`.
- No production config path seam is added for tests.
- Built-binary E2E is limited to help/version, pure usage/grammar errors, and
  refusals that require no host config access. Success and orphan journeys
  (including exact `-Qii`/`-Slq` fake-runner vectors) run in-process at the app
  E2E layer with injected config loader, runner, elevation, logger, euid, and
  clock.
- R-01..R-21 pure fixtures must reflect architecture outcomes, specifically:
  R-03 unknown reason and self-dependency errors produce no plan; R-11 uses
  `--keep`/`Policy.Keep` with reason token `keep` (no durable `RequestedKeep`);
  R-14..R-18 are orphan sweep outcomes; targeted-removal tests remain separate
  ordinary-remove tests.
- Add/retain deterministic tests for: exact `orphans` JSON shape/order, human
  preview including zero-protected header, warning codes/order and exact stderr
  format, freshness fields/staleness (including clock rollback keeping
  `fetched_at` with `age_seconds:null, stale:true`, and null only for
  missing/invalid mtime), `--keep` empty/control classification (Unicode Cc/Cf
  controls and invalid UTF-8 -> `usage.invalid_argument`; malformed names ->
  `usage.invalid_target` with `value_index`), `--source` mutation rules
  (`external|aur` pre-config `policy.source_unsupported`, `auto|official`
  `usage.unsupported_flag`, invalid/missing parser errors), strict config
  syntax vs unreadable mapping, preflight sync-DB/marker/permission mapping,
  revalidation cancellation/failure/drift,
  digest parity and domain separation, ordinary remove byte-identical output,
  backup `[unreadable]` acceptance/inertness, HoldPkg supported subset and
  unsupported fail-closed parity, zero-repo and empty-sync fail-closed,
  preflight permission/missing/malformed cases, runner bounded output/deadlines,
  and privacy pre/post execution boundary (no names in logs).
- Post-audit hardening tests MUST cover: keep Unicode Cc/Cf and invalid UTF-8
  rejected before raw caps/dedup; deterministic duplicate/snapshot/HoldPkg
  validation order and no input mutation; satisfier cache with duplicate
  dependency keys fast, budget boundary/overflow, and fail-closed over-cap
  `MaxDependencyMatchWork`; snapshot/digest relation-total cap boundaries;
  strict config `ErrStrictSyntax` sentinel/joined mapping with closed bounded
  field details; raw `RootDir` empty or exactly `/` with aliases rejected;
  cancellation rechecked after first and second plans preventing dry-run/no-op/
  confirmation/elevation/logging; nil stderr confirmation `consent.required`
  without panic; effective-offline refusal preserving pre-warnings; and the
  test-only `internal/pacman` coverage helper behavior.
- Test commands only assert what is run; no test results are claimed by this
  appendix.

## 9. Release/documentation plan corrections (fixed)

`orphans-release-v0.5.md` and affected docs MUST be revised to:

1. **Package names:** replace `internal/orphans` and
   `internal/officialsearch` references with §1 packages; state
   `internal/officialsearch` is unchanged and `internal/orphans` does not exist.
2. **Nonexistent path:** replace `internal/e2e/external_v02_contract_test.go`
   (lines 941, 958) with the actual existing file
   `internal/app/external_v02_contract_test.go` (same lines, `0.4-1` fixture
   version stays unchanged). Do not reference the nonexistent e2e path.
3. **Acquisition vectors/strict config/no built-binary seam:** release test
   checklist must require exact read-only `-Qii --color never` then
   `-Slq --color never`, `pacmanconf.LoadStrict`, and in-process app injection;
   built-binary tests cover only help/version/pure usage/refusals without host
   config access.
4. **Security-model supersession:** `security-model.md` migration MUST state
   that for `remove --orphans` only, v0.5 supersedes prior euid-0 dry-run
   read-only admission and `--root` wording: every executed orphan invocation
   including dry-run refuses euid 0 with `policy.root_execution_denied`; `--root`
   with `--orphans` is `usage.unsupported_flag`; alternate/root config is
   `policy.root_override_denied`. Ordinary commands keep prior rules.
5. **Unconditional transaction-planner update:** make the
   `transaction-planner.md` status-header update unconditional (not conditional
   on extending `internal/planner`): record that v0.5 orphan planning uses
   additive `plannerbridge` selection/context/digest fields, `--recursive`/
   `--no-save` remain deferred, helper is unchanged, and historical text is
   preserved.
6. **Warnings/error details:** document exact warning stderr format, order, and
   messages (§7.3); both new CLI error rows (§3.2); `policy.refused` reasons
   (§4.2, §6.3); `config.syntax` cases (§3.3); `plan.stale` reasons (§7.5);
   completed vs dry-run output shapes and freshness (§7.1–§7.2).
7. **Historical preservation:** keep v0.1–v0.4 release notes, historical
   design/log docs, older `CHANGELOG.md` entries, and `docs/research/remove-orphans.md`
   body unchanged; only line 3 status header of the research file may change.
8. **Version/test checklist:** default `0.5.0`, untagged fallback `0.5.0-dev`,
   fixture versions intentionally unchanged (including the corrected
   `internal/app/external_v02_contract_test.go` path); checklist uses §8 test
   commands and records only observed results.
9. **Final tag/checksum procedure:** annotated unsigned local tag; never force
   push/sign. If the tag is moved to include final docs, on the final clean
   tagged tree re-run `env -u PSCKU_VERSION make release`, verify
   `dist/SHA256SUMS`, run `./dist/pscku --version` and
   `./dist/pscku --json version`, and record final tag target plus which checks
   were re-run versus not re-run. Because build metadata embeds HEAD commit
   SHA/date, the final docs commit SHA and binaries rebuilt from it cannot be
   embedded in the same tagged file (self-reference); authoritative final
   values are `git rev-parse 'v0.5.0^{}'`, clean-tagged-tree release output,
   `dist/SHA256SUMS`, and the external release verification record. Observed
   code-commit/scratch-tag results are labeled as such and not rewritten into
   the final tagged file. No reproducibility claim beyond observed output.
10. **Appendix link:** release plan refers to this appendix as the normative
    resolution record (not optional/nonexistent), and records the corresponding
    revisions to all four v0.5 planning docs.
11. **Finalization completed for v0.5.0:** `docs/release/v0.5.0.md`, the top
    `CHANGELOG.md` `[0.5.0]` section, and release tests document the v0.5.0
    release. Verification is recorded as observed on code commit
    `d65f95fbc82a4248b183f4c796727cef6f85402c` and a clean scratch clone with a
    scratch annotated `v0.5.0` tag, explicitly labeled not final docs-tag
    artifact values. The final release docs commit containing the files is the
    final `v0.5.0` tag target; because build metadata embeds HEAD commit
    SHA/date, that docs commit SHA and binaries rebuilt from it cannot be
    embedded in the same tagged file (self-reference). Authoritative final
    values are therefore recorded externally via `git rev-parse 'v0.5.0^{}'`,
    clean-tagged-tree `env -u PSCKU_VERSION make release` output,
    `dist/SHA256SUMS`, and the release verification record; no final
    observations are rewritten into the tagged file.

## 10. Post-audit hardening resolutions

The following implementation hardening is normative for v0.5.0 and is
reflected in the CLI/architecture/test/release docs:

1. **Keep validation ordering and Unicode controls:** every raw `--keep`
   occurrence is classified before occurrence/byte/distinct caps and dedup;
   Unicode Cc/Cf controls and invalid UTF-8 fail `usage.invalid_argument` with
   option/value-index details; malformed names fail `usage.invalid_target` with
   `value_index`.
2. **Deterministic validation:** duplicate raw package names (smallest
   duplicated name wins), package field validation, `SnapshotFromRecords`
   processing, selection/digest validation, and `HoldPkg` compile validation are
   deterministic in sorted order and do not mutate caller input.
3. **Satisfier cache and dependency work cap:** satisfier matching is cached per
   unique `(name,constraint)` shared by `Depends`/`OptionalDeps`; duplicate
   dependency keys are applied once per package; deterministic pre-check and
   overflow-safe matching budgets charge candidate scans against
   `MaxDependencyMatchWork = 67108864` and fail closed `policy.refused` (`5`)
   `graph_limit_exceeded` with no plan. `MaxRelationEntriesTotal` is enforced
   in `SnapshotFromRecords` and snapshot/digest validation APIs as well as
   selection.
4. **Strict syntax sentinel and bounded field detail:** bare/joined
   `ErrStrictSyntax` and concrete `StrictSyntaxError` map `config.syntax` (`3`)
   with sanitized bounded reason and closed allowlisted `field` detail in CLI
   envelopes; unsafe/overlong fields are omitted; joined non-strict errors
   remain `config.unreadable`.
5. **Raw RootDir:** empty or exactly `/` only; aliases such as `//`, `/.`,
   `/./`, `/tmp/..` fail `policy.root_override_denied` (`5`, details exactly
   `{"operation":"remove","reason":"alternate_root_unsupported"}`).
6. **Cancellation, confirmation, offline warnings:** cancellation is rechecked
   after the first and second plans (preventing dry-run/no-op/confirmation or
   elevation/logging); nil stderr confirmation fails closed `consent.required`
   (`5`) without panic/stdin/elevation/logging; effective-offline refusal
   preserves pre-existing config warnings in the failure envelope.
7. **Bounded runner residual race:** normal exits do not signal the process
   group. Residual upstream race: if cancellation or timeout coincides with
   child exit, os/exec may invoke the cancellation callback after the child has
   been reaped. The best-effort process-group SIGKILL to -PGID could therefore
   theoretically signal a recycled PID/PGID. Eliminating this requires kernel
   process-group handles or custom reap sequencing outside the current bounded
   runner design.
8. **Test-only coverage hygiene:** `internal/pacman` coverage test helpers
   suppress helper-subprocess `GOCOVERDIR` warnings without changing the
   production environment or behavior, so `go test -cover ./internal/pacman`
   passes cleanly.
