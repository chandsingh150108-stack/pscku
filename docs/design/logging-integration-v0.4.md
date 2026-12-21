# pscku v0.4 logging integration contract

**Status:** Normative implementation contract for pscku v0.4. It defines how
existing `internal/logging` is wired into eligible real mutating CLI operations
as best-effort local structured logging, and the internal hardening required
for that wiring. It does not change v0.3 command behavior, output, configuration,
state, cache, or the fixed root helper audit sink. The only log-schema change is
the additive allowlisting of the existing `error_code` field on
`transaction.start`/`transaction.finish`/`build.start`/`build.finish` described
in Section 4.4; schema/redaction versions and file names are unchanged. This
contract itself changes no Go code or other document; the companion
`logs-cli-v0.4.md` event catalog (Section 5.2, aligned via Section 4.4 below)
and test strategy are implementation prerequisites.

**Normative language.** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119.
All event names, field names, tokens, byte limits, paths, and exit-status
mappings are normative. All timestamps are UTC.

**Related contracts:** [`logs-cli-v0.4.md`](logs-cli-v0.4.md) (`logs
status|show|purge` command contract, layout validation, fixed limits,
JSON/human templates), [`logging-test-v0.4.md`](logging-test-v0.4.md) (v0.4
acceptance test strategy), [`cli-contract.md`](cli-contract.md) (invocation grammar,
streams, JSON envelope, exit codes, interaction and logging invariants),
[`security-model.md`](security-model.md) (LOG-01..LOG-07, PRIV-08, STATE
privacy), [`cache-offline-v0.3.md`](cache-offline-v0.3.md) and
[`cache-audit-resolutions.md`](cache-audit-resolutions.md) (v0.3 cache/AUR
contracts), [`../research/logging-privacy.md`](../research/logging-privacy.md)
(data classification and redaction rationale), `internal/logging`,
`internal/logmanage`, `internal/paths`, and the existing CLI implementation
under `internal/app`.

## 1. Scope and fixed decisions

v0.4 adds persistent local structured operation records for a narrowly defined
set of real mutating operations. Logging is local, user-only, best-effort JSONL
under the existing resolved logs directory.

Decisions fixed by this contract:

1. **Only existing sinks; additive field allowlist.** Records are written only
   through the existing `internal/logging` package, using its allowlisted event
   names and fields, `schema_version = "1"`, and `redaction_version = "1"`.
   This contract introduces no new event names, field names, log files, or
   schema/redaction versions. It additively allows the existing `error_code`
   field on `transaction.start`, `transaction.finish`, `build.start`, and
   `build.finish` (Section 4.4) so failure/cancellation finish records can
   carry their canonical codes. `command.start`/`command.finish` already
   allowlist `error_code`. The integration never supplies `error_code` on
   `*.start` or on any `result="success"` record.
2. **Only `paths.LogsDir`.** User logs are written only below
   `paths.Paths.LogsDir` (resolved by `internal/paths` as
   `<state>/pscku/logs`), specifically `paths.Paths.LogFile`
   (`pscku.log`) and `paths.Paths.AuditLog` (`pscku-audit.log`), plus their
   canonical bounded rotations and persistent `.lock` sidecars. The app MUST NOT
   use `logging.DefaultLogDir`, `logging.LogDirFromEnv`, `/tmp`, `/var/log`,
   shell redirection, or a caller/config-selected path. If paths resolution
   makes the logs directory unavailable, logging is skipped.
3. **No telemetry, diagnostics bundles, build-log retention, or streaming.**
   v0.4 emits no network traffic, no telemetry, no diagnostics bundle, no crash
   report, no live log stream, and retains no build stdout/stderr or `.log`
   output. `log_retained` is always `false` for v0.4 build records. The `logs`
   command group (`logs status|show|purge`) is owned by
   [`logs-cli-v0.4.md`](logs-cli-v0.4.md); `logs.*` is always ineligible for
   structured logging and emits no records.
4. **No new configuration or environment surface; default-on.** No
   `pscku.config.v1` keys, profiles, or environment variables are added, and
   this integration adds no CLI commands or flags beyond the `logs` group owned
   by [`logs-cli-v0.4.md`](logs-cli-v0.4.md). In particular, `--quiet`,
   `--verbose`, `--json`, `--no-color`, `--offline`, and `--no-config` do not
   select, disable, or change the persistent log format or location. The
   integration is enabled by default for every eligible operation and defines
   no user-facing logging disable switch. Existing test fixtures that run an
   eligible mutation therefore observe default-on local log side effects under
   their temp state root (Section 3.2).
5. **Helper audit sink unchanged.** `/var/log/pscku/helper-audit.jsonl`, its
   fail-closed pre-spawn write, and the fixed helper are untouched. The helper
   never reads or writes user logs. The user audit file
   `<state>/pscku/logs/pscku-audit.log` remains separate and is not
   tamper-proof.
6. **Eligible real mutations only.** Logging occurs only for the eligible
   operations and insertion boundaries in Sections 3 and 5, after all existing
   preconditions and consent/confirmation gates and only around actual
   mutation/execution. Help, version, read-only queries, dry-runs, offline
   refusals, euid-0 invocations, `cache.*`, `logs.*`, refused/cancelled/
   validation-failed attempts before actual mutation, and all other commands
   produce no log writes and MUST NOT create the logs directory or any log/lock
   file.
7. **Non-fatal, bounded, and non-recursive.** Every logging failure is ignored.
   Logging MUST NOT change exit status, stdout, stderr, JSON/human output,
   warnings, prompts, plan digests, revalidation, locking outcomes, or mutation
   results, and MUST NOT log its own failure (no recursive `logging.error`,
   warning, or retry). Lock acquisition is bounded (Section 7.4): contention
   beyond the fixed bound drops that record without hanging the mutation.
8. **Privacy by construction.** Only the typed fields listed in Section 4 are
   ever supplied. Raw `argv`, operands, environment, configuration, filesystem
   paths, URLs, source locations/IDs, search queries, package target names
   (including `target_names`, which is always nil), raw child output, error
   text, build content, and secrets MUST NOT be logged. An internal integration
   wrapper enforces the per-event field allowlists (Section 4.5);
   `package_base`/`commit` are supplied only on `build.*` and
   `approval.changed`.

## 2. Files, lifecycle, levels, and fixed bounds

### 2.1 Sinks and paths

The app uses only the resolved `Paths` for the invocation:

| Sink | Path | Mode | Contents |
| --- | --- | --- | --- |
| Operational | `inv.p.LogFile` = `<state>/pscku/logs/pscku.log` | dir `0700`, file `0600` | `command.*`, `transaction.*`, `build.*` |
| Audit | `inv.p.AuditLog` = `<state>/pscku/logs/pscku-audit.log` | dir `0700`, file `0600` | `approval.changed` only |
| Locks | `pscku.log.lock`, `pscku-audit.log.lock` | `0600` regular | serialized append/rotation; persistent, never unlinked |
| Rotations | `pscku.log.<n>`, `pscku-audit.log.<n>` (`n` canonical `^[1-9][0-9]{0,17}$`) | `0600` regular | bounded rotation only |

`approval.changed` is already an audit-classified event in `internal/logging`;
it MUST be routed to the audit sink and MUST NOT also appear in the operational
sink. All other integration events route to the operational sink. Production
uses two distinct filesystem sinks and MUST route strictly by event class;
existing test-only single-writer shared-sink behavior is covered in
Section 7.4.

Logging is enabled only when `a.deps.Euid() != 0`, `inv.p.StateAvailable` is
true, `inv.p.LogsDir` is non-empty, and the resolved path matches the paths
package result. A root invocation (including root read-only admission) MUST NOT
read or write user logs and MUST NOT construct a logger.

### 2.2 Lazy construction and no pre-eligibility writes

The app MUST NOT construct a logger, create the logs directory or any state
root component, open a log or lock file, or call the logger factory during
`App.New`, `App.Run` admission, argument parsing, config loading, planning,
revalidation, dry-run, confirmation prompting, or any ineligible command.

A per-invocation log session is created lazily at the first event that is
actually eligible under Section 5. That session:

1. Calls the injected logger factory (or `logging.New` by default) at most once;
2. Constructs `logging.Config` with `Dir: inv.p.LogsDir`,
   `Component: logging.ComponentCLI`, `AppVersion: <resolved>`,
   `InvocationID: a.deps.InvocationID` (empty lets `logging.New` generate),
   `Now: a.now`, `Operational: logging.Rotation{}`, `Audit:
   logging.Rotation{}` (both zero, using package defaults/caps),
   `Euid: a.deps.Euid`, `Quiet: false`, `Disabled: false`, zero `Level`
   (default `INFO`), and zero `LockWait` (default fixed bound);
3. Reuses the returned `*logging.Logger` for all events in that `Run`
   invocation so all records in the invocation use the logger's single
   invocation ID and per-file/per-sink sequence rules (Sections 7.4 and 8.1);
4. If factory construction fails or returns a nil logger, sets its own
   wrapper `inactive` flag and silently skips all remaining events for the
   invocation. It MUST NOT retry, warn, or fall back to another
   directory/sink. The wrapper MUST NOT inspect unexported `logging.Logger`
   fields (including any internal disabled flag) to detect a disabled logger;
   a logger constructed `Disabled: true` by a factory remains opaque and its
   exported methods are zero-I/O no-ops (Section 6).

`logging.New` prepares the private directory/state-root components as specified
in Sections 7.2/7.3 and still does not create the log/lock files until the
first record. The "no writes before eligibility" rule is enforced by lazy
session creation in the app.

### 2.3 Levels

| Event | Level |
| --- | --- |
| `command.start`, `transaction.start`, `build.start` | `INFO` |
| `approval.changed` | `INFO` |
| `command.finish`, `transaction.finish`, `build.finish` with `result=success` | `INFO` |
| `command.finish`, `transaction.finish`, `build.finish` with `result=failure` or `result=cancelled` | `WARN` |

Persistent logging is independent of terminal verbosity flags; `--quiet` does
not suppress successful INFO operation records. (The existing `logging.Config`
`Quiet`/`Level` API and its package tests remain unchanged for other callers.)

### 2.4 Fixed rotation upper bounds and fixed runtime bounds

The existing defaults and hard upper bounds are identical and are compiled
constants; they are not configurable from config, CLI, or environment. Positive
caller/test values below a cap are honored (preserving existing small-limit
package tests). Values above a cap MUST be clamped to the cap; negative values
remain an error; zero selects the default/cap value.

| Stream | `MaxBytes` cap | `MaxFiles` cap (active + rotated) | `MaxAge` cap | Maximum retained log bytes |
| --- | --- | --- | --- | --- |
| Operational | `1048576` (1 MiB) | `5` | `336h` (14 days) | `5242880` (5 MiB) |
| Audit | `262144` (256 KiB) | `4` | `2160h` (90 days) | `1048576` (1 MiB) |

Existing record bounds remain unchanged: `MaxRecordBytes = 16384`,
`MaxFieldBytes = 1024`, `MaxAttributes = 16`, `MaxArrayItems = 16`. Additional
fixed compiled bounds introduced by this hardening:

| Bound | Value | Meaning |
| --- | --- | --- |
| `MaxLockWait` | `500ms` | Maximum wait per record to acquire a stream flock (Section 7.4). |
| `MaxScanEntries` | `1024` | Maximum directory entries examined in one logger retention scan (Section 7.1). |
| `MaxInputBytes` | `65536` (64 KiB) | Maximum raw string input (or raw string array item) processed before regex/redaction work (Section 7.4). |
| `MaxArrayItems` | `16` | Maximum raw `target_names` items accepted for processing; larger arrays are rejected as a whole. |

Rotation keeps complete JSONL lines only, recognizes only exact stream names
and canonical numeric suffixes (Section 7.1), validates every rotation and
retention target before changing any file, and never follows links, deletes
noncanonical/unknown entries, or removes lock sidecars. Writes are bounded in
time by `MaxLockWait`; fsync error semantics are defined in Section 7.4. The
lock files are excluded from the byte/product cap but remain validated private
regular files.

## 3. Eligibility and exclusions

### 3.1 Eligible operations and events

| Operation | Events | Sink | Actual-operation boundary |
| --- | --- | --- | --- |
| Official real `install` / `remove` / `upgrade` | `command.start`, `transaction.start`, `transaction.finish`, `command.finish` | operational | `a.deps.Elevation.Run` call after confirmation, second-plan revalidation, digest checks, request validation, and non-nil elevation gate |
| Real `source add` | `command.start`, `command.finish` | operational | `store.Add(src)` after operand/kind/source validation, registry open/existence checks, state/path checks, source lock, re-read check, and keyring trust/import success; finish after lock release finalizes outcome |
| Real `source remove` | `command.start`, `command.finish` | operational | `store.Remove(id)` after validation, existence check, state/keyring path checks, exact-id confirmation, source lock, and consent-record save success; spans registry removal, owned state/keyring deletion, and lock release finalization |
| Real `source enable` / `source disable` | `command.start`, `command.finish` | operational | `store.Enable(id)` / `store.Disable(id)` after validation, store open, optional lock acquisition; finish after lock release finalizes outcome |
| `aur review` | `approval.changed` only, only when a new durable approval record is created | audit | immediately after `aurreview.Store.SaveWithStatus` reports `SaveResult.Created == true` |
| `aur build` | `build.start`, `build.finish` | operational | immediately before `BuildRunner.RunInvocation` after approval validation/compare, metadata checks, preflight, network consent record (when requested), and `PrepareInvocation`; finish after `CollectArtifacts` (or invocation error) outcome |
| `repair` | `command.start`, `command.finish` | operational | inside `repair.Run` after successful interactive confirmation, around actual state/cache repair execution and all its defers/lock releases |

### 3.2 Always ineligible

The following MUST produce no events and MUST NOT create the logs directory,
state-root components, log files, lock files, or call the logger factory:

- Help and version outcomes (including invalid version operands/usage paths).
- All read-only commands: `search`, `info`, `list`, `upgradeable`, `doctor`,
  `source list`, `aur search`, `aur info`, `cache status`, `cache verify`.
- `--dry-run` for `install`, `remove`, `upgrade`, and `cache prune`.
- All `cache.*` commands (`cache status`, `cache verify`, and `cache prune`
  whether real or `--dry-run`). `repair --cache-maintenance` is a `repair`
  invocation and remains eligible only under Section 5.5 when its confirmation
  gate succeeds.
- All `logs.*` names (all `logs status|show|purge` forms, including
  `logs purge --dry-run`) and unknown commands. `logs.*` never emits structured
  logs and never constructs a logger, even if its own `logs` files exist.
- `aur install` (always fails closed before mutation).
- Any invocation with `a.deps.Euid() == 0`, including root read-only commands.
- Offline refusals, root/root-override refusals, unattended/non-TTY refusals,
  config/usage/validation failures, planner resolution failures, stale plans,
  digest mismatches, revalidation drift, declined/cancelled/EOF/invalid-input
  confirmations, missing/invalid approvals, preflight/sandbox-availability
  failures, network-consent cancellation/persist failures, source
  trust/keyring failures, lock-busy failures before the boundary, approval-save
  failures, repair pre-confirmation validation/preview/decline/cancellation,
  and `repair.CheckOnly`/planning-only calls.
- Logging sink/factory/permission/rotation/fsync/lock-timeout failures (which
  never cause a fallback, warning, counter-event, or recursive record).

An attempt that fails after crossing an actual-operation boundary in Sections
5.1, 5.2, 5.4, or 5.5 IS an executed/attempted mutation and emits its finish
event with `failure` or `cancelled` as specified below. A failed validation or
cancelled confirmation before the boundary is not an event.

**Default-on test-fixture impact.** Because logging is default-on with no test
disable switch, existing tests and fixtures that execute an eligible real
mutation past its Section 5 boundary will now create `<state>/pscku/logs/`
(including any missing `<state>/pscku` components) and its private active
logs/locks under their isolated temp XDG/HOME root. Existing snapshot, cleanup,
and secret-scan helpers MUST account for those generated files when an eligible
mutation succeeds or fails after its boundary; tests MUST NOT assert an
unchanged state tree after an eligible mutation unless they inject a zero-I/O
writer factory or explicitly account for the logs directory. Writes remain
inside temp test roots only. Zero-write and zero-factory-call tests MUST use the
ineligible/refused paths above (including all `logs.*`), which remain strictly
zero-write and never construct a logger.

## 4. Event schema, field mapping, and privacy rules

### 4.1 Per-event fields

Only the fields listed for each event may be supplied. Fields not allowlisted
for an event are dropped by `internal/logging` and MUST NOT be relied on by the
integration. The `error_code` allowlist extension for `transaction.*` and
`build.*` is defined in Section 4.4.

| Event | Fields supplied by integration | Omitted (schema-allowlisted or not) |
| --- | --- | --- |
| `command.start` | `operation`, `target_count` | `result`, `error_code`, `duration_ms` omitted; `exit_code` is not allowlisted for command events |
| `command.finish` | `operation`, `target_count`, `result`, `error_code` (failure/cancel only), `duration_ms` | `exit_code`, `backend`, `sandbox`, `package_base`, `commit` are not allowlisted for command events |
| `transaction.start` | `operation`, `backend="pacman"`, `target_count` | `result`, `error_code`, `duration_ms`, `exit_code` omitted; `target_names` MUST remain nil |
| `transaction.finish` | `operation`, `backend="pacman"`, `target_count`, `result`, `error_code` (failure/cancel only), `duration_ms`, `exit_code` (when available, Section 4.2) | `target_names` MUST remain nil |
| `build.start` | `sandbox="bwrap"`, `package_base`, `commit` | `result`, `error_code`, `duration_ms`, `exit_code`, `artifact_count`, `log_retained` omitted |
| `build.finish` | `sandbox="bwrap"`, `package_base`, `commit`, `result`, `error_code` (failure/cancel only), `duration_ms`, `exit_code` (when available), `artifact_count` (success only), `log_retained=false` | raw build output, filenames, source URLs, paths, scripts omitted/never supplied |
| `approval.changed` | `action="approve"`, `approval_kind="aur_review"`, `approval_id` (64 lowercase hex), `package_base`, `commit` | `result`, errors, paths, prompt text, user identity omitted; no `target_names` |

The fixed envelope fields (`schema_version`, `ts`, `level`, `event`,
`app_version`, `component`, `invocation_id`, `seq`, `redaction_version`) are
produced by `internal/logging` and are not supplied by callers.

### 4.2 Exact value rules

- **`operation`**: one of the allowlisted tokens `"install"`, `"remove"`,
  `"upgrade"`, `"source.add"`, `"source.remove"`, `"source.enable"`,
  `"source.disable"`, `"repair"`. `upgrade` uses `"upgrade"` (not
  `"full-upgrade"`). `build.*` and `approval.changed` have no `operation`
  field.
- **`result`**: omitted on every `*.start`; present only on `*.finish` events
  and MUST be exactly one of:
  - `"success"` when the actual operation returns success;
  - `"cancelled"` when the operation returns/maps to canonical code
    `"cancelled"` (including context cancellation/deadline mapping);
  - `"failure"` for every other unsuccessful outcome.
- **`error_code`**: omitted on every `*.start` and omitted when
  `result="success"`. On failure/cancellation it MUST be present and MUST be the
  canonical CLI error code produced by the existing mapping
  (`appFailure.err.Code`/`errs.Error.Code`), with `"cancelled"` for cancelled
  results, and `"runtime.error"` only as a defensive fallback when no typed
  canonical code exists. `command.finish`, `transaction.finish`, and
  `build.finish` all carry `error_code` on failure/cancel; the `error_code`
  allowlist extension for `transaction.start`/`transaction.finish` and
  `build.start`/`build.finish` is defined in Section 4.4 (start records still
  omit it). Free-form error text, raw cause text, diagnostics messages, and
  paths MUST never be used.
- **`duration_ms`**: non-negative integer milliseconds measured with the
  invocation's injected clock (`Deps.Now`/`a.now`) around the actual operation
  only. **Start-event writing time is excluded:** the start event(s) are
  emitted/written first, then the start timestamp is captured immediately
  before invoking the actual mutating call/execution. Finish-event writing time
  is excluded as well (capture end before emitting finish). If the clock moves
  backward (negative elapsed), omit the field.
  - Official transaction (`command.finish`/`transaction.finish`): from
    immediately before `Elevation.Run` until it returns and its owned
    cleanup/lock-defers within the boundary complete.
  - Source mutations (`command.finish`): from immediately before
    `store.Add`/`store.Remove`/`store.Enable`/`store.Disable` through the
    store result, owned cleanup/keyring/state-path removal, and source-lock
    release finalizing the outcome.
  - `aur build` (`build.finish`): from immediately before
    `BuildRunner.RunInvocation` through both `RunInvocation` and any
    successful-invocation `CollectArtifacts` call completing (including the
    collection error path). On invocations that error before collection, it
    ends when `RunInvocation` returns. Start-event writing time is excluded.
  - `repair` (`command.finish`): from immediately in the app's
    `OnExecutionStart` hook after emitting `command.start` (immediately before
    execution begins) through completion/error of all state/cache execution
    and their defer/lock releases in `OnExecutionFinish`.
- **`target_count`**:
  - Official mutations (`command.*` and `transaction.*`): count of nodes in
    the revalidated final plan whose action is install, upgrade, or remove.
    Never target names and never operands.
  - `source.add`, `source.remove`, `source.enable`, `source.disable`: `1`
    (one source record affected). The source ID and location are never logged.
  - `repair`: count of explicitly requested repair action categories among
    checkpoint, quarantine, release-pins, cache-maintenance, and
    acknowledge-operation (`1..5`). Operation IDs, targets, and repaired
    paths are never logged.
- **`backend`**: fixed literal `"pacman"` on `transaction.*`.
- **`sandbox`**: fixed literal `"bwrap"` on `build.*`. Non-`bwrap` configured
  backends are rejected before the build boundary and emit no build events.
- **`exit_code`**: omitted on all `*.start` and not allowlisted for
  `command.*`/`approval.changed`. When emitted it MUST be a non-negative JSON
  integer within the schema numeric bound; negative/signal statuses, zero
  statuses accompanying an error where no child result is available, and
  unavailable results are omitted.
  - `transaction.finish`: the raw helper/elevation process exit status captured
    from `elevation.Result.ExitCode`. Include it when `Elevation.Run` returned
    a result and (`runErr == nil`, or `runErr != nil` with a non-zero
    non-negative exit status). Omit it when `runErr != nil` and the status is
    `0` (pre-spawn/unavailable setup failure) or negative/signal/unknown.
  - `build.finish`: capture the returned `buildsandbox.BuildResult` even on
    error and use `BuildResult.ExitCode`. Include it when the captured child
    status is non-negative and (`runErr == nil`, or `runErr != nil` with a
    non-zero child status, including a timeout child status). Omit it for
    negative/signal statuses (`ExitCode < 0`), pre-spawn/setup/unavailable
    results where error accompanied status `0`, or when no child result was
    returned. If `RunInvocation` succeeded and `CollectArtifacts` later fails,
    the captured child status (normally `0`) remains available and is included.
    Raw child output is never logged.
- **`artifact_count`**: `build.finish` only, present only when
  `result="success"` and equals the number of validated artifacts returned by
  `CollectArtifacts` (`>= 1`). Omitted on failure/cancel.
- **`log_retained`**: `build.finish` only, always boolean `false` in v0.4
  because pscku retains no build log or child output. Omitted on `build.start`.
- **`package_base` / `commit`**: only on `build.*` and `approval.changed`.
  `package_base` is the validated/resolved AUR pkgbase and `commit` is the
  exact fetched/stored 40- or 64-lowercase-hex commit. These are local C2
  metadata and never used in command/transaction/source/repair events.
- **Approval fields**: `action="approve"` (the only v0.4 action; reject/revoke
  are not implemented), `approval_kind="aur_review"`,
  `approval_id=aurreview.ApprovalKey(pkgbase, commit)` (64 lowercase hex). The
  stored approval returned by `SaveWithStatus` supplies `Pkgbase` and `Commit`
  for `package_base` and `commit`.
- **`target_names`**: MUST be nil/omitted on every integration event
  (`command.*`, `transaction.*`, `build.*`, `approval.changed`), even though
  the existing schema allows the field on `transaction.*` and security events
  for other callers. The integration wrapper never sets it.
- **`source_id`, `url_origin`, `path`**: never supplied by integration events;
  the projection fields `Mode`, `Profile`, `SourceKind`, etc. are likewise not
  supplied unless listed in Section 4.1.

### 4.3 Explicitly forbidden content

Regardless of what a generic sanitizer might redact, the integration MUST NOT
build strings or fields from, and MUST NOT log:

- Raw `argv`, operands, option values/tokens, target lists, package names in
  `command.*`/`transaction.*` (including `target_names`, which MUST be nil),
  search query/terms, source IDs/locations, key-file paths, configuration
  paths/values, profile names, or environment variables.
- Filesystem, workspace, temp, home, cache, state, keyring, or log paths;
  `path`/symbolic-path fields are not used by any integration event.
- URLs, origins, query strings, fragments, headers, response bodies, or
  mirror/endpoint hostnames; `url_origin` is not used.
- Raw child stdout/stderr, helper/pacman/git/build output, error messages
  (`err.Error()`), diagnostics text/details, stack traces, or raw OS errors.
- `PKGBUILD`/`.SRCINFO` content, scripts, diffs, approval file lists/digests,
  artifact filenames/hashes, or build logs.
- Passwords, tokens, cookies, authorization/proxy headers, private keys,
  credentials, email addresses, usernames, hostnames, IP addresses, or any
  value wrapped as secret-like.
- Repair operation IDs, repaired targets/paths, consent references, approval
  prompt/input text, or reviewer identity.

`package_base`/`commit` in `build.*` and `approval.changed` and
`approval_id` in `approval.changed` are the only package/commit/approval
identifiers permitted by this contract, and they are emitted only by the
typed wrapper projection described in Section 4.5. `package_base` and
`commit` are never accepted for source/repair/command/transaction records.
All values are still bounded and sanitized by `internal/logging` as a
defense-in-depth layer; that layer is not a substitute for the field
construction rules above.

### 4.4 Additive schema extension and companion catalog alignment

To let failure/cancellation finish records carry canonical codes, the existing
`error_code` event field is additively allowlisted on four existing events:

| Event | Event-specific allowed fields after extension |
| --- | --- |
| `transaction.start`, `transaction.finish` | `operation`, `backend`, `result`, `error_code`, `exit_code`, `target_count`, `duration_ms`, `target_names` |
| `build.start`, `build.finish` | `sandbox`, `result`, `error_code`, `exit_code`, `duration_ms`, `artifact_count`, `log_retained`, `package_base`, `commit` |

All other event allowlists remain exactly as implemented in
`internal/logging` (`command.*` already includes `error_code`). The field name
is existing, its canonical key slot remains immediately after `result`
(`logging.outputRecord` order), `MaxAttributes` remains `16` (the extended rows
remain at or below 8 event fields), and `schema_version`/`redaction_version`
remain `"1"`. Existing records remain valid; new failure/cancel
`transaction.*`/`build.*` finish records now carry `error_code`.

**`logs-cli-v0.4.md` alignment (reflected in the revised companion contract).**
The revised [`logs-cli-v0.4.md`](logs-cli-v0.4.md) Section 5.2 event catalog
includes `error_code` on the `transaction.start`, `transaction.finish`,
`build.start`, and `build.finish` rows exactly as above (its `build.finish`
example already shows `error_code`). Implementation MUST implement the
additive extension in both `internal/logging` and the strict `logs.show`
validator in the same change; otherwise the validator would reject integration
failure records as `unknown_field`. Its string-control validator likewise
rejects the extended Unicode bidi/format controls covered by Section 7.4 (in
addition to its existing checks) so the two packages share identical record
validity. The contract here is normative for both; `logs.show` must accept
every record this integration emits and reject malformed/non-allowlisted
equivalents.

**Required schema tests.** `internal/logging` tests MUST assert the exact
extended allowlists (acceptance of `error_code` on all four events, rejection
or omission when the event does not allow it, all pre-existing event field
sets unchanged, field ordering with `error_code`), and the `logs.show` strict
validator fixtures MUST include valid/invalid `error_code` cases on all four
events. Existing `logging_test.go`/`regression_test.go` expectations remain
passing.

### 4.5 Integration wrapper field-allowlist API

The app MUST project events through an internal typed logging wrapper (for
example `internal/app` `logSession`) rather than constructing arbitrary
`logging.Fields` at call sites. The wrapper:

1. Accepts only per-event typed parameters (closed-token strings validated
   against the allowed sets), not a general `Fields` map/slice. It exposes at
   least these logical methods (internal names may differ, but signatures/shape
   are normative):
   - `commandStart(operation string, targetCount int)`
   - `commandFinish(operation string, targetCount int, result, errorCode string, durationMS *int64)`
   - `transactionStart(operation string, targetCount int)`
   - `transactionFinish(operation string, targetCount int, result, errorCode string, durationMS *int64, exitCode *int)`
   - `buildStart(pkgbase, commit string)`
   - `buildFinish(pkgbase, commit, result, errorCode string, durationMS *int64, exitCode *int, artifactCount *int)`
   - `approvalChanged(action, approvalKind, approvalID, pkgbase, commit string)`
2. Sets only the fields listed for that event in Section 4.1 (including
   fixed `backend="pacman"`/`sandbox="bwrap"`/`log_retained=false` where
   applicable); every other `logging.Fields` member remains zero/nil. It
   enforces `result`/`error_code` omission rules (no `error_code` on start or
   success; require it on failure/cancel), validates the closed operation/
   result/action tokens before calling, and rejects/drops the record
   (non-fatally) if a projection would violate the allowlist.
3. **Never accepts or sets** `TargetNames`, `SourceID`, `URLOrigin`, `Path`,
   `PackageBase`, or `Commit` except `PackageBase`/`Commit` on the
   `buildStart`/`buildFinish`/`approvalChanged` methods (from validated AUR
   metadata/stored approval only). No method accepts `Err`, raw text, secrets,
   or arbitrary maps.
4. Calls only `Logger.Info`/`Logger.Warn` per Section 2.3, invokes the logger
   at most once per event, ignores any error, and never calls `logging.error`
   or logs its own failure. It uses its own `inactive` flag for
   factory-failure/nil sessions and never reads unexported logger fields
   (including disabled state).

The wrapper provides the single projection point tested for allowlist
compliance and privacy canaries; call sites in Sections 5.1–5.5 MUST use it.

## 5. Per-operation insertion points

### 5.1 Official real `install` / `remove` / `upgrade`

**File/function:** `internal/app/mutate.go`, `cmdPackageMutation`.

All existing gates run first: request parsing, initial plan, digest check,
`--dry-run` return, stderr plan summary, interactive confirmation (unless
`--yes`), second revalidation plan, all digest equality checks, elevation
request construction (`elevation.NewRequest`), and non-nil `Elevation` check.

Actual-operation boundary and insertion:

1. Immediately before `a.deps.Elevation.Run(ctx, elevReq, streams)`, emit
   `command.start` (operation `install`/`remove`/`upgrade`, target_count from
   the revalidated final plan), then `transaction.start` (same operation,
   `backend="pacman"`, same target_count). Start-event writing time is excluded
   from duration: these writes complete before timestamp capture.
2. Capture `started := a.now()` immediately before calling `Elevation.Run`
   (after the start writes). Call `Elevation.Run`, capturing
   `elevRes, runErr`.
3. Derive the same outcome mapping the command already uses:
   - `runErr == nil && elevRes.ExitCode == 0` → `success`, no error code;
   - `runErr == nil && elevRes.ExitCode != 0` → `failure`,
     `error_code="transaction.failed"`;
   - `runErr != nil` → map with the existing `mapError` path; if its canonical
     code is `"cancelled"` then `result="cancelled"` and
     `error_code="cancelled"`, otherwise `result="failure"` and the mapped
     canonical code. Do not log `runErr.Error()`.
4. Immediately after `Elevation.Run` returns and outcome is derived, capture
   the end time, then emit `transaction.finish` followed by `command.finish`
   with the same operation, target_count, result, error_code (failure/cancel
   only), duration from `started` (omit if clock moved backward), and
   `transaction.finish` `exit_code` per Section 4.2 (negative/signal/status-0
   with error/unavailable omitted).
5. `transaction.start`/`command.start` MUST NOT be emitted for any failure
   before the boundary, including dry-run, cancelled confirmation, stale plan,
   revalidation drift, or invalid elevation request. Once start has been
   emitted, both finish events are emitted exactly once (a nil-safe
   finalizer/closure guarantees no early return skips finish) even when
   elevation fails/cancels. Logging failures are ignored and do not skip the
   second finish attempt.
6. Logging writes happen after revalidation and request construction and only
   touch the logs directory; they MUST NOT modify any planner input, plan
   digest, elevation request, or stdout/stderr stream.

### 5.2 Source mutations

**File/functions:** `internal/app/source.go`, `cmdSourceAdd`,
`cmdSourceEnableDisable`, `cmdSourceRemove`.

Common rules: source commands emit only `command.start`/`command.finish` in the
operational sink with `operation` `source.add`/`source.remove`/`source.enable`/
`source.disable` and `target_count=1`. No `transaction.*` events, no source ID,
location, fingerprint, key path, or registry path. Start is emitted only after
the boundary below; start-event write time is excluded from `duration_ms`.
Finish is emitted exactly once after the actual mutation and after any deferred
source-lock release has finalized the returned outcome. The implementation MUST
place execution in an inner function/closure (or equivalent outer finalizer)
whose deferred lock release runs before the outer finish emission, and use a
nil-safe finalizer so every early return after start still emits finish once.
If a lock-release error changes the outcome after the `store` mutation
succeeded, the finish record is `failure` with that mapped canonical code; the
start record remains as written.

- **`source.add`:** Boundary is immediately before `store.Add(src)`, after
  operand count/kind validation, `sourceregistry.NewSource`, store open/list,
  duplicate checks, state availability/path checks, source-lock acquisition and
  under-lock re-list, and successful `ensureSourceTrust` (keyring verify or
  import). Any failure before `store.Add` (including keyring/trust validation
  failure) emits nothing. Emit start immediately before `store.Add`, capture
  start timestamp after the start write, then call `store.Add`. Finish is
  emitted after `store.Add` returns and keyring cleanup/lock release has
  finalized the outcome: `success` only if `store.Add` succeeded and final
  outcome is success; `failure` otherwise with the mapped canonical code.
- **`source.enable` / `source.disable`:** Boundary is immediately before
  `store.Enable(id)` / `store.Disable(id)`, after operand/ID validation, store
  open, and optional source-lock acquisition. Invalid/missing ID, store
  failure, lock-busy, or missing source before the call — validation/lock
  failures before the call emit nothing; an Enable/Disable error after start
  emits start+finish failure. Finish is emitted after lock release finalizes
  the outcome.
- **`source.remove`:** Boundary is immediately before `store.Remove(id)`, after
  operand/ID validation, existence check, state availability and source/keyring
  path checks, exact-ID confirmation `ConfirmExactID`, source-lock acquisition,
  and successful `recordSourceRemoveConsent`. Declined/cancelled/EOF
  confirmation, lock-busy, missing source, and consent-save failure emit
  nothing. Emit start before `store.Remove` and capture the start timestamp
  after the start write. Finish after registry removal,
  `removeOwnedPath(statePath)`, `removeOwnedPath(keyDir)`, and lock release have
  finalized (all inner defers complete): success only if all complete;
  otherwise failure with the mapped canonical code (including cleanup I/O
  failures after registry removal).

`source.list` emits nothing.

### 5.3 AUR review

**File/function:** `internal/app/aur_review.go`, `cmdAURReview`.

- Add a non-breaking creation-observation API to `internal/aurreview`:

  ```go
  // SaveResult reports whether SaveWithStatus created a new durable record.
  type SaveResult struct {
      Created bool
  }

  // SaveWithStatus behaves exactly like Save and additionally reports whether
  // this call created a new durable approval record.
  func (s *Store) SaveWithStatus(ctx context.Context, a *Approval) (*Approval, SaveResult, error)
  ```

  Existing `Save(ctx, a) (*Approval, error)` keeps its signature/behavior and
  delegates to `SaveWithStatus` discarding `SaveResult`; existing tests remain
  compatible. `Created` is `true` only when the call actually wrote and durably
  persisted a new record (under the existing per-key lock, including atomic
  write/rename/fsync success). `Created` is `false` with nil error when an
  identical existing record is returned without writing; on any error the
  result is zero/false and `*Approval` is nil. The observation MUST come from
  the locked create/reload decision in the same `SaveWithStatus` call; the app
  MUST NOT pre-check existence/Load before Save to guess creation (avoiding a
  check/write race).
- Emit exactly one `approval.changed` record to the audit sink only when
  `store.SaveWithStatus(ctx, approval)` returns nil error and
  `SaveResult.Created == true`. If it finds and returns an identical existing
  record without writing (`Created == false`), or returns any error, emit
  nothing.
- Fields (from the stored approval returned): `action="approve"`,
  `approval_kind="aur_review"`,
  `approval_id=aurreview.ApprovalKey(stored.Pkgbase, stored.Commit)`,
  `package_base=stored.Pkgbase`, `commit=stored.Commit`.
- Do NOT emit `command.*` events for `aur review`. Do not emit on validation,
  offline, non-TTY, resolve/fetch/tree/metadata/diff/render failures, declined
  approval prompt, materialization failure, or save failure. The audit event is
  attempted after durable approval persistence; logging failure does not undo
  or fail the approval.

### 5.4 AUR build

**File/function:** `internal/app/aur_build.go`, `cmdAURBuild`.

All existing gates run first: pkgbase/commit validation, config
`ValidateAURBuild`, offline refusal, runner/host availability, resolve/fetch/
tree, approval load/validate/require checks, `.SRCINFO`/architecture/
dependencies, temporary workspace creation/materialization, approval compare,
`buildsandbox.Preflight`, optional interactive network consent and
`recordAURBuildNetworkConsent`, and `PrepareInvocation`.

Insertion:

1. Immediately before `a.deps.BuildRunner.RunInvocation(ctx, invoc)` (after
   `PrepareInvocation` succeeds), emit `build.start` with
   `sandbox="bwrap"`, `package_base=pkgbase`, `commit=commit`. Start-event
   writing time is excluded from duration.
2. Immediately after the start write completes, capture `started := a.now()`
   immediately before `RunInvocation`. Call `RunInvocation`, capturing
   `buildRes, runErr` (the `BuildResult` MUST be captured even when `runErr` is
   non-nil).
3. If `runErr != nil`, skip artifact collection. Capture the end time and emit
   `build.finish` as `failure` or `cancelled` (same mapping rule as
   Section 5.1, using `mapError`), with `error_code` (failure/cancel only),
   duration, optional `exit_code` from the captured `buildRes` per Section 4.2
   (negative/signal/unavailable omitted), no `artifact_count`, and
   `log_retained=false`.
4. If `RunInvocation` succeeds (`runErr == nil`), call `CollectArtifacts` as
   the existing code does, capturing `artifacts, collectErr`. Capture the end
   time **after** `CollectArtifacts` returns so duration spans both
   `RunInvocation` and artifact collection. On `collectErr != nil` emit
   `build.finish` `failure` with the mapped canonical `error_code`, duration
   spanning both calls, captured `exit_code` when available per Section 4.2
   (typically 0), `log_retained=false`, and no `artifact_count`. On success
   emit `build.finish` `success` with `artifact_count=len(artifacts)` (`>=1`),
   `exit_code` per Section 4.2, duration, and `log_retained=false`.
5. Emit `build.finish` exactly once after start on every outcome (nil-safe
   finalizer; no early return) using the wrapper. Any failure before
   `PrepareInvocation` success (including missing/invalid approval, preflight
   failure, consent cancellation/persist failure) emits nothing.
   `build.start`/`build.finish` are the only events; do not emit `command.*` or
   `transaction.*`.
6. `aur install` emits nothing (always fails closed).

### 5.5 Repair

**Files/functions:** `internal/app/misc.go` (`cmdRepair`) and
`internal/repair/repair.go` (`Run`, `Options`).

Add optional, nil-safe execution hooks to `repair.Options` (existing callers
and tests remain valid with nil hooks):

```go
OnExecutionStart  func()
OnExecutionFinish func(err error)
```

Wiring and insertion in `repair.Run`:

1. Pre-execution validation, preview planning, `CheckOnly` return, and the
   interactive `askConfirmation` call all occur before any hook. `CheckOnly`
   and confirmation decline/cancel/EOF/error MUST NOT call either hook, and the
   app emits no log.
2. Immediately after `askConfirmation` returns nil (confirmation accepted) and
   before entering the state-action execution closure or cache-maintenance
   execution section, mark execution started and invoke `OnExecutionStart()`
   exactly once when non-nil. This is the start of the actual repair execution
   phase. In the app hook, emit `command.start` (`operation="repair"`,
   `target_count` = number of requested repair action categories) and **then**
   capture the start timestamp immediately before execution proceeds, so
   start-event writing time is excluded from duration.
3. Guarantee `OnExecutionFinish(err)` is invoked exactly once on every return
   after execution started: with `nil` on successful completion after all
   state/cache actions and their lock releases/cleanup defers complete, or with
   the final returned `repair.Run` error on any failure/cancellation after
   start. Call the finish hook after those inner defers/locks have finalized
   the outcome (an outer finalizer/defer at `Run` scope, not inside the locked
   closure). Hooks are nil-safe independently: each is called only if non-nil;
   if `OnExecutionStart` is nil but execution started, a non-nil
   `OnExecutionFinish` is still called exactly once. Neither hook is called if
   execution did not start (confirmation not accepted/check-only/pre-confirm
   error).
4. The app's hooks emit `command.start` and `command.finish` via the wrapper.
   `command.finish` carries the same operation and `target_count`, mapped
   result/error_code from the final error (using existing `mapError`; nil →
   `success`), and duration; if the clock moved backward omit duration. Hooks
   MUST NOT log target/path lists, operation IDs, repaired record count
   details, or error text.
5. Errors after confirmation but before a write (for example lock busy or
   context cancellation while acquiring execution locks) are part of the
   authorized execution phase and therefore produce start+finish
   `failure`/`cancelled` records. Any pre-confirmation validation/preview error
   or declined confirmation produces no records.
6. Hook callbacks return no error; all logging failures are swallowed inside
   the app hooks and cannot affect repair results, confirmation, locking, or
   output. Hook invocation itself is not logging and must not alter behavior.

## 6. Non-fatal logging behavior

For every integration event:

- The wrapper calls the session logger once; it ignores any returned error.
  There are no retries, no alternate sink/dir fallback, no buffering queue, and
  no attempt to log the logging error.
- A nil/inactive session, factory error, invalid config values, path/permission
  rejection, state-root rejection, append/lock timeout, rotation/retention
  rejection, writer failure, short write, encode/sanitize/emit-conformance
  failure, fsync error, or disk-full condition only causes that record (or all
  records in the invocation) to be omitted/non-fatal. It MUST NOT produce
  `logging.error`, `command.*` failure records, warnings, stderr/stdout text,
  changed exit status, changed JSON envelope, changed human output, or changed
  mutation/consent/lock behavior.
- The integration MUST NOT pass error values, failed field values, or any
  logging error text to another logger, stderr, stdout, warnings, or JSON
  error details.
- Logging MUST NOT recurse: format/sanitize/validate/buildRecord/write failures
  are terminal for that event; logging never invokes the app, CLI output
  writers, or another logger event.
- **Bounded lock wait.** Acquiring a stream lock for a record MUST complete or
  return a bounded error within `MaxLockWait` (500ms) per record (Section 7.4).
  A contended lock therefore drops that record non-fatally rather than hanging
  the mutation.
- **Disabled logger opacity.** The wrapper never accesses unexported
  `logging.Logger` fields. A factory-supplied logger configured `Disabled: true`
  has zero-I/O no-op exported methods; the wrapper may still call them unless
  its own `inactive` flag is set, and no filesystem action occurs.
- Logging is serialized by the logging package's bounded per-file flock. The
  log lock is a leaf lock: logging never acquires pscku state, cache, source,
  elevation, or package locks, and never calls back into command logic.
  Source/repair mutation locks may be held while calling the non-fatal logger,
  but the logger only touches its own logs-directory lock/file paths.

## 7. `internal/logging` hardening requirements

All existing exported types, constants, functions, event/field allowlists
(subject only to the additive `error_code` extension in Section 4.4),
schema/redaction versions, JSON field order, default bounds, and existing
package tests MUST remain compatible. Hardening below is internal validation,
resource bounding, and named additive seams, not a new schema version or user
API surface.

**Additive configuration seams (`logging.Config`).** Add:

```go
// Euid optionally returns the expected owner UID for directory/file checks.
// Nil uses os.Geteuid. Used consistently by New, rotation/retention, and all
// opened-fd validation. Test seam only; production uses Deps.Euid/os.Geteuid.
Euid func() int

// LockWait optionally shortens the bounded wait for acquiring a stream lock.
// Zero uses the fixed MaxLockWait (500ms). Positive values are clamped to
// MaxLockWait; negative/other invalid values fail New. Test seam only; the app
// always leaves it zero and no user config/CLI/env sets it.
LockWait time.Duration
```

`Euid`/`LockWait` never affect `Disabled` or injected-writer zero-filesystem
behavior.

### 7.1 Rotation upper bounds, canonical grammar, and retention/rotation safety

- Add compiled hard caps matching Section 2.4 (`Op` 1 MiB / 5 / 14d, `Audit`
  256 KiB / 4 / 90d). `normalizeRotation` MUST clamp positive values above the
  applicable cap to the cap, keep zero as default, and keep negative rejection.
- Existing test overrides below caps (for example 800/900 bytes, `MaxFiles`
  1/3/4, short ages) MUST continue to work unchanged.
- **Canonical rotation grammar.** Rotation/retention MUST recognize only exact
  stream basenames and canonical numeric suffixes:
  - Active operational name exactly `pscku.log`; audit exactly
    `pscku-audit.log`.
  - Operational rotation exactly `pscku.log.<N>`; audit rotation exactly
    `pscku-audit.log.<N>`, where `<N>` is ASCII bytes matching
    `^[1-9][0-9]{0,17}$` (1–18 digits, first digit `1`–`9`; no sign, leading
    zero, whitespace, dot, or extra suffix).
  - Lock sidecars exactly `pscku.log.lock` / `pscku-audit.log.lock` and are
    never interpreted as rotations or content.
  - Every other directory entry is noncanonical/unknown: examples include
    `pscku.log.0`, `pscku.log.01`, `pscku.log.0001`, `pscku.log.1234567890123456789`
    (>18 digits), `pscku.log.1.tmp`, `pscku.log..1`, compressed names,
    subdirectories, symlinks, sockets, and other files. Noncanonical entries
    MUST be ignored and left byte-for-byte untouched (never validated as
    rotations, opened for content, renamed, removed, or counted for retention).
  - `internal/logging` and `internal/logmanage` (`logs-cli-v0.4.md`) MUST share
    identical parsing/classification semantics and the same canonical regex,
    verified by common fixture/table tests; generated logger rotations use only
    canonical `.N` names.
- **Bounded retention scan.** A retention scan examines at most
  `MaxScanEntries = 1024` directory entries (all entry names, including
  unknown/noncanonical ones). If more than 1024 entries exist, the record write
  MUST fail non-fatally without modifying any log/rotation content or creating
  rotation files. Perform a bounded preflight scan before creating a missing
  lock sidecar so an over-limit directory fails without creating one; repeat
  under the acquired lock, where a newly created persistent lock sidecar from
  this attempt may remain (never unlinked), but no log/rotation mutation occurs.
- **Validate all targets before mutation.** Under the lock, collect and
  validate all recognized canonical rotation entries and every retention/
  rotation target (active, rotation source/destination names, retention
  removal candidates) before any unlink, rename, truncate, or append. Any
  unsafe/invalid recognized target fails the write with no log/rotation content
  changes; noncanonical entries are ignored untouched. Revalidate each target
  immediately before its actual mutation (metadata/type/owner/mode/nlink/
  special bits and, where applicable, device/inode identity) and abort
  remaining mutations on drift. Rotation never splits a complete line; a record
  larger than the effective `MaxBytes`/rotation limit is rejected without
  writing or truncating the active file. Active + rotated count stays within
  `MaxFiles`, per-file size within `MaxBytes`, age cleanup uses the injected
  `Config.Now`.
- Rotation and retention deletions/renames MUST be fd-relative (`unlinkat`/
  `renameat` on the validated logs directory fd, exact canonical names); NEVER
  use path-based `os.Remove`/`os.Rename`/`os.RemoveAll` for log/lock/rotation
  entries. Lock sidecars are never removed.

### 7.2 Permissions, special mode bits, ancestors, dirfd, and state-root creation

- **Logs directory and ancestors (aligned with `logs-cli-v0.4.md`):**
  `Config.Dir` MUST be absolute. Every existing path component from `/` to the
  logs directory is inspected with `lstat` without following symlinks: no
  component may be a symlink or non-directory. Non-pscku ancestors (for example
  `/home`, `/tmp`, `/home/<user>`) are only required to be directories/
  non-symlinks; they are not required to be `0700` or euid-owned by this
  validation. The final logs directory MUST be a real directory owned by the
  effective UID (from `Config.Euid`) with exact permission bits `0700` and no
  `setuid`, `setgid`, or `sticky` bits. Existing unsafe final directories fail
  closed and are never repaired by `chmod`/`chown`.
- **State-root (`<state>/pscku`, the logs directory's immediate parent):**
  - If it exists, it MUST satisfy `paths.CheckPrivateDirForUID(stateRoot, euid)`
    (no symlinked ancestors, real directory, owned by euid, exact `0700`, no
    `setuid`/`setgid`/`sticky`). If it fails these private-directory checks,
    logging MUST be skipped non-fatally (no writes; error returned to caller,
    app ignores) and existing directory metadata is never repaired.
  - If it (or other required path components) is missing, logging.New MAY
    create the missing components via `paths.EnsurePrivateDirForUID` at `0700`
    one component at a time; pre-existence is NOT required. Any creation or
    validation failure (including helper rejection of group/world-writable
    non-sticky existing ancestors) skips logging non-fatally.
  - No directory is created unless `logging.New` is actually invoked for an
    eligible filesystem session.
- **Log, lock, and rotated files:** MUST be regular files, not symlinks,
  owned by the effective UID, exact mode `0600`, link count exactly `1`, and
  have no `setuid`/`setgid`/`sticky` bits. Apply these checks to both
  `lstat`/inspect results and the opened file descriptor's `fstat` before any
  read/write/lock; reject FIFOs, sockets, devices, directories, symlinks, and
  hardlinked/multi-link files. Mismatches fail closed; existing files are never
  repaired or removed.
- **Validated directory fd (`dirfd`) for all file operations.** Open the
  validated logs directory with `O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`,
  `fstat` the dirfd to verify real directory/euid owner/exact `0700`/no special
  bits/same identity as the validated lstat, and use that dirfd for all directory
  reads and file operations. Open/create lock and content files via
  `openat(dirfd, exactName, flags, 0600)` with `O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`
  (plus `O_CREAT|O_EXCL` for new files; append uses `O_WRONLY|O_APPEND`; lock
  open uses `O_RDWR`). Immediately `fstat` the returned fd and verify exact
  type/owner/mode/nlink/special-bits (and expected identity before mutation)
  before any I/O or flock. `O_NONBLOCK` plus fstat rejection prevents FIFO/
  device hangs; reads are bounded (`MaxRecordBytes+2` tail windows only).
- **Ancestor/dirfd revalidation.** Before each append/rotation/retention write
  (after acquiring the stream lock and again immediately before mutation),
  revalidate the logs directory ancestors and final metadata
  (`paths.CheckPrivateDirForUID` with `Config.Euid`), the state-root parent
  rule, and re-open/`fstat` the logs dirfd to confirm identity/metadata; also
  revalidate the lock fd metadata under the lock. Any change fails closed
  without modifying files.
- **Persistent lock sidecars.** Lock sidecars are created/validated via the
  dirfd (`O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`, explicit `0600`,
  `fchmod(0600)` to defeat umask, fstat verified). The logger MUST NEVER unlink
  or remove a lock sidecar, including after a post-create chmod/fstat failure,
  lock timeout, failed write/rotation, or close error; a newly created invalid
  lock remains on disk and subsequent writes fail closed until fixed. Existing
  locks are validated and never chmodded/repaired/unlinked.

### 7.3 Safe directory creation via `internal/paths`

- `internal/logging` MUST NOT create or repair directories with
  `os.MkdirAll`, direct path-based `os.Mkdir`, or equivalent. Filesystem `New`
  uses `paths.EnsurePrivateDirForUID` (or an equivalent paths helper with the
  same semantics) so missing components are created one at a time at `0700`
  (explicit chmod independent of umask), existing components are checked for
  symlinks/non-directories and helper preconditions, and the final directory is
  verified as private with the effective UID. The `<state>/pscku` parent rule
  in Section 7.2 applies before/while ensuring the logs directory.
- `Config.Disabled` and injected `Writer`/`AuditWriter` configurations remain
  zero-filesystem-I/O and MUST NOT inspect or create directories, state-root
  components, locks, or files.
- `New` with a filesystem sink creates only the private directory (and missing
  state-root components via the paths helper) and no log or lock file before
  the first actual record (existing package test behavior).

### 7.4 Streaming, locks, fsync, trailing validation, sanitize/emit conformance

- **Injected-writer path unchanged.** `Config.Writer`/`AuditWriter` streaming
  (including existing single-writer shared-sink behavior when `AuditWriter` is
  nil) MUST remain: no filesystem, lock, permission, rotation, fsync, or
  directory checks; one mutex-serialized complete-line write per record; `seq`
  monotonic per sink (`streamSink`), starting at 1 for a new logger/sink; each
  separate injected writer has its own sink/sequence, while a single shared
  writer without `AuditWriter` shares the sink mutex/sequence (existing
  compatibility); bounded line size; concurrent line-atomic tests preserved.
  Conformance validation (below) applies before writing to either sink.
- **Filesystem sink lock bound.** Serialize each record with the stream's
  per-file sidecar flock acquired through the validated dirfd. Acquisition uses
  non-blocking `flock(LOCK_EX|LOCK_NB)` polling bounded by the effective
  `LockWait` (`Config.LockWait` clamped to `MaxLockWait = 500ms`; zero uses
  `500ms`; wait deadline uses real elapsed time, not the injected record clock,
  so fixed clocks cannot hang). On timeout/error close the lock fd (never
  unlink) and return a bounded error without writing. Lock release/close errors
  are bounded/non-fatal. The app never hangs on logger contention.
- **Strict trailing record validation.** Before appending to an existing
  non-empty active log file, read and strictly validate its trailing record
  (bounded to `MaxRecordBytes+2` tail bytes) under the lock before modifying
  anything:
  - The file MUST end with a newline; a missing final newline is rejected as
    unterminated. The trailing record line including its newline MUST be
    non-blank and at most `MaxRecordBytes` (16384) bytes.
  - The trailing line MUST be one complete, compact, strict JSONL object
    conforming to the same closed schema/field catalog/type/enum/grammar rules
    `logs.show` enforces (Section 4.4 extension included): valid UTF-8 with no
    BOM, no raw/decoded C0/C1/DEL/line-separator/bidi/format controls, no
    leading/trailing whitespace, no duplicate keys at any level, no unknown
    fields/events, no invalid enum/regex/range, at most `MaxAttributes`, and a
    valid `seq` integer `1..max uint64`.
  - Any failure (corrupt JSON, duplicate/unknown field, oversized line, blank
    trailing line, missing newline, invalid `seq`, seq overflow when computing
    next) fails the write non-fatally without modifying the active file or
    creating rotation files. Empty/absent active file starts at `seq=1`.
  - On success, next `seq` is trailing `seq + 1` (overflow rejected). Thus
    `seq` is monotonic per physical active log file across invocations/restarts;
    a fresh active file created after rotation (or first write) starts at `1`.
    Earlier records before the trailing one are not rescanned by the logger
    (bounded-tail contract; `logs.show` still validates whole files).
- **fsync error semantics (propagate consistently).** For the filesystem sink,
  every successful append/create performs `fsync` on the log file fd after the
  complete line write and before close; every directory entry mutation
  (creating active/lock files, rotation renames, retention removals) performs
  `fsync` on the validated logs dirfd after the mutation sequence. All fsync
  errors are returned as fixed bounded errors consistently (never silently
  ignored or selectively best-effort); there is no retry or rollback. Mutations
  that already completed before an fsync error remain on disk; the caller (app)
  ignores the error non-fatally. No fsync is performed on validation-only
  failures or injected-writer sinks.
- **Sanitize/emit conformance.** Every record serialized by `buildRecord`
  MUST pass the strict `logs.show` validation rules (Section 4.4 catalog and
  controls, closed keys, enums/regex/numbers, field/attribute bounds,
  `MaxRecordBytes` including newline, compact single-line JSON, valid UTF-8) as
  a final gate before it is handed to a sink. If validation fails, omit the
  record, return a bounded error, and write nothing (no partial line/retry).
  This applies to both filesystem and injected-writer sinks and all events
  (existing package events included). Existing records/tests must conform.
- **Raw input bounds before regex.** Before any sanitizer regex/redaction work,
  bound raw string inputs: a string/field/item longer than the fixed
  `MaxInputBytes = 65536` (64 KiB) is preclipped to its first 64 KiB (or
  rejected/omitted for strict regex-constrained fields where clipping cannot
  produce a valid token); no regex processes more than 64 KiB. `target_names`
  accepts at most `MaxArrayItems = 16` raw items: an array with more than 16
  items is rejected as a whole (`nil`/omitted) without scanning beyond the
  first 16; each processed item is bounded/clipped to 1024 then regex-validated
  (`^[A-Za-z0-9@._+/-]{1,128}$`), invalid/short items dropped as currently so
  output is either nil or 1..16 valid names. Existing package tests and
  `Sanitize` truncation-marker behavior for ordinary inputs remain preserved.
- **Control stripping.** Sanitization MUST strip all listed C0 controls except
  CR/LF/TAB mapped to spaces, DEL, C1 controls, U+2028/U+2029, all Unicode
  bidi/format controls (general category `Cf`, including at least U+061C,
  U+200E, U+200F, U+202A..U+202E, U+2066..U+2069; and existing
  U+202A..U+202E/U+2066..U+2069 handling), with invalid UTF-8 replaced by the
  fixed invalid marker; ANSI escape sequences stripped as before. Final
  decoded string fields consequently contain none of these controls and remain
  valid UTF-8.
- **URL/path field clip/validate before regex.** `URLOrigin` and `Path` are
  pre-bounded to `MaxInputBytes` and `MaxFieldBytes` before regex evaluation:
  inputs exceeding those limits or not matching the exact allowed grammar fail
  closed to fixed markers (`<custom-source>` / `<REDACTED_PATH>`) before regex
  fields are emitted. `url_origin` must be `<custom-source>` or a bounded
  origin matching `^[a-z][a-z0-9+.-]*://[A-Za-z0-9.\-:\[\]_]+$` with no path/
  query/fragment/userinfo; `path` must match the exact allowed symbolic path or
  `/etc/pacman.conf`/`/etc/pacman.d/mirrorlist`. Never emit a `[TRUNCATED]`
  value in a regex-constrained field; for all regex/enum/numeric-hex fields
  (operation/result/error_code/package_base/commit/id/etc.), final clipped
  value must match its schema regex or the field is omitted. `package_base`
  and `commit` are emitted only where Section 4.1 allows; `target_names` is
  always rejected from integration wrappers. Defense-in-depth regex validation
  applies after sanitization and before emission.

## 8. Deterministic test seams

### 8.1 App dependency and logging seams

Add optional fields to `app.Deps` (zero values preserve production behavior
and existing tests; existing `Deps.Euid` and `Deps.Now` remain the UID/clock
seams):

```go
// NewLogger optionally constructs the per-invocation logger. Nil uses logging.New.
// It is called lazily at most once per App.Run after eligibility.
NewLogger func(logging.Config) (*logging.Logger, error)

// AppVersion optionally overrides buildinfo.VersionString for log records.
AppVersion string

// InvocationID is passed verbatim in logging.Config; empty lets logging.New
// generate a fresh random 128-bit hex ID once for the invocation.
InvocationID string

// LogLimits is the optional logmanage limit/fault seam (mirrors CacheLimits).
LogLimits logmanage.Limits
```

- **Single invocation-ID authority.** The app MUST NOT generate invocation
  IDs. It passes `Deps.InvocationID` verbatim as `logging.Config.InvocationID`
  to the factory/`logging.New`. When empty, `logging.New` is the sole
  generation authority: it generates one 128-bit lowercase-hex invocation ID
  at logger construction for that invocation session, validates it, and uses
  it unchanged for every record in both sinks for that `App.Run`. It is never
  regenerated per event. A new invocation/session with empty ID obtains a new
  generated ID; a non-empty injected ID is passed through unchanged. If an
  injected factory returns its own logger, that logger's ID from its own
  `logging.New`/config is authoritative; the app never reads or rewrites it.
  Tests assert fixed `Deps.InvocationID` passes unchanged and generated IDs are
  valid 32-hex tokens distinct across separate default sessions.
- **App version and config.** The app resolves
  `AppVersion = Deps.AppVersion` if non-empty else
  `buildinfo.VersionString()`. It calls the factory (default `logging.New`)
  with:

  ```go
  logging.Config{
      Dir:          inv.p.LogsDir,
      Component:    logging.ComponentCLI,
      AppVersion:   resolvedAppVersion, // Deps.AppVersion or buildinfo.VersionString()
      InvocationID: a.deps.InvocationID, // verbatim; empty -> logging.New generates once
      Now:          a.now,
      Euid:         a.deps.Euid,        // App.New defaults nil Euid to os.Geteuid
      Operational:  logging.Rotation{}, // zero uses fixed default/cap
      Audit:        logging.Rotation{}, // zero uses fixed default/cap
      Level:        "",                 // default INFO
      Quiet:        false,
      Disabled:     false,
      LockWait:     0,                  // fixed MaxLockWait; tests may override via factory
  }
  ```

  `Config.Euid` is wired through `logging.New` into every owner/ancestor/dirfd
  check and into `paths.CheckPrivateDirForUID`/`EnsurePrivateDirForUID`
  (nil in the package defaults to `os.Geteuid`); `App.New` defaults nil
  `Deps.Euid` to `os.Geteuid`. For `logs.*` commands, the app also copies
  `Deps.LogLimits` into `logmanage` calls with `Euid` filled from `Deps.Euid`
  when `LogLimits.Euid` is nil; zero `LogLimits` uses the fixed logmanage
  defaults. `LogLimits` is never populated from config/CLI/environment.
- **Lazy session and wrapper state.** The session is created at most once per
  `App.Run` at the first eligible event; the factory call count proves
  ineligible/refused commands never construct a logger. The wrapper's own
  `inactive` flag is set on factory error/nil return and never by reading
  unexported `logging.Logger` fields; a disabled logger returned by a factory
  is opaque and its exported methods perform zero I/O.
- **Test factory and determinism.** Tests inject a factory that returns
  `logging.New(logging.Config{Writer: &opBuf, AuditWriter: &auditBuf,
  Now: fixedClock, AppVersion: "0.4.0-test", InvocationID: ...})` to capture
  exact JSONL without touching the filesystem, or returns loggers using
  failing/short writers, a disabled logger, `Config.LockWait` short bounded
  waits, `Config.Euid` foreign owner, or an error to test non-fatal behavior.
  Existing `Deps.Now` is the single clock for record timestamps and
  `duration_ms`; stepped clocks make start-write exclusion, build duration
  including artifact collection, and backward-clock omission deterministic.
  Version/invocation values violating the logging package regexes make logging
  fail closed (skipped). The log session is scoped to one `App.Run`/
  invocation, not shared across separate runs of the same `App`.
- **Package seams.** `logging.Config.Euid` (nil → `os.Geteuid`) is used by all
  package owner/path/dirfd checks so foreign-owner tests need no root/chown;
  `logging.Config.LockWait` (zero → `MaxLockWait`, positive clamped ≤500ms,
  negative rejected) gives deterministic lock-timeout tests without timing
  sleeps/hangs.

### 8.2 Repair/aurreview seams and required test matrix

- `repair.Options.OnExecutionStart func()` and
  `OnExecutionFinish func(err error)` (Section 5.5) are nil-safe deterministic
  seams: tests assert no hook on check-only, pre-confirmation validation
  errors, or declined/cancelled confirmation, and exactly one start and one
  finish (after inner lock/cleanup defers, with final error) after accepted
  confirmation, including when execution fails/cancels and including nil-hook
  combinations.
- `aurreview.Store.SaveWithStatus`/`SaveResult{Created bool}` (Section 5.3) is
  an additive seam; existing `Save` behavior/tests remain unchanged. Tests
  assert `Created=true` only on new durable record, `false` on identical
  existing record with no second write, no event on error/decline, and exactly
  one `approval.changed` audit record on new creation under concurrent/retried
  saves.
- Required deterministic tests MUST cover:
  1. **Eligibility/exclusion and default-on fixtures:** help/version, all
     read-only commands, dry-runs, offline/root/unattended/root-override
     refusals, `cache status|verify|prune` (real and dry-run), `aur install`,
     all `logs.*`, invalid usage/config/plan failures, stale/revalidation
     drift, declined/cancelled confirmations, source keyring/trust failures,
     source-remove consent failure, aur review cancel/save failure, aur build
     approval/preflight/consent failures, and repair check-only/decline/
     pre-confirm errors create no logs directory/state-root component, no
     log/lock files, and call the factory zero times. Existing default-on test
     fixtures running eligible mutations account for generated temp
     `<state>/pscku/logs/` and private files; no writes escape temp roots.
  2. **Exact event mapping/order/fields:** official success/failure/helper
     nonzero/cancel yields
     `command.start, transaction.start, transaction.finish, command.finish`;
     source mutations yield one start/finish pair including lock-release
     failure finalization; aur review yields only one audit `approval.changed`
     on new approval and none on idempotent existing approval/cancel/failure;
     aur build yields start/finish only after gates, with artifact count on
     success and `log_retained:false`, duration spanning RunInvocation +
     CollectArtifacts, captured BuildResult exit code and omission of
     negative/signal/unavailable; repair yields start/finish only after
     confirmation, for success and post-confirm execution failure/cancel.
     Assert exact JSONL lines (fixed field order including new `error_code`
     slot, no extra fields, fixed clock/version/invocation/seq,
     result/error_code/duration/exit_code rules, start-event write time
     excluded with stepped clock, `error_code` present on failure/cancel for
     command/transaction/build and absent on success/start). Assert invocation
     ID single-authority behavior and `seq` monotonic per active file across
     invocations (restart reads validated tail; resets to 1 on new active file
     after rotation) and per injected sink (separate writers independent,
     single shared writer shared sequence).
  3. **Schema extension and conformance:** `internal/logging` exact allowlist
     tests accept `error_code` on `transaction.start/finish` and
     `build.start/finish`, keep all other event schemas/field order unchanged,
     omit it on success/start, reject/drop disallowed fields; `logs.show`
     strict validator fixtures accept valid extended records and reject
     invalid/unknown-field equivalents; every record emitted by all
     integration and existing logging events passes the strict `logs.show`
     validator (including newline, decode, controls, closed keys, numeric/
     regex/enum bounds, `MaxRecordBytes`); sanitize/emit failure omits record
     without partial write.
  4. **Privacy canaries and wrapper enforcement:** place distinct canaries in
     package operands/source IDs/source locations with URL userinfo/query,
     key/config/env paths and values, repair operation IDs/targets, errors,
     child/build output, `PKGBUILD`/`.SRCINFO`, artifact names, and approval
     prompt input; assert none appear in either log file/buffer, that
     `target_names` is never serialized/nil in all integration records,
     `source_id`/`url_origin`/`path` never emitted, and approval only writes
     the audit sink with `approval_id`/pkgbase/commit fields. Unit-test the
     wrapper rejects/omits any projection attempting forbidden fields or
     supplying `package_base`/`commit` outside `build.*`/`approval.changed`,
     and that call sites cannot pass arbitrary `logging.Fields`.
  5. **Non-fatal failures:** factory error/nil return, invalid
     version/invocation, disabled logger (zero I/O, no unexported access),
     failing writer, short write, unsafe/symlink/wrong-mode logs dir,
     group/world-writable/insecure state-root parent, special mode bits,
     hardlinked/symlinked log file, rotation target symlink, corrupt trailing
     record (missing newline/blank/duplicate key/unknown field/oversized/
     invalid JSON), full/capped rotation, bounded lock timeout/drop, fsync
     error, and conformance rejection; assert the command's exit code, stdout,
     stderr, JSON envelope, warnings, prompts, and mutation state are identical
     to the no-logging control and no recursive event/stderr warning appears,
     and no mutation hangs beyond the bounded lock wait.
  6. **Hardening:** rotation caps clamp over-cap requests while small overrides
     work; canonical grammar shared with logmanage (accept exact names and
     `^[1-9][0-9]{0,17}$`; `.0`/`.01`/`.0001`/>18 digits/noncanonical untouched
     and never deleted/renamed/validated as rotations); complete lines and
     bounded retained bytes/files/age; all rotation/retention targets
     validated before any mutation (unsafe target => zero changes); path-based
     delete/rename absent (fd-relative unlinkat/renameat); lock sidecars never
     unlinked even after failure/chmod/verification faults and persist; bounded
     retention scan >1024 entries fails write with no log/rotation changes;
     special-bit/ancestor/state-root rejection and missing state-root
     component creation via `paths`-based per-component `0700`; dirfd
     O_NOFOLLOW/O_CLOEXEC/O_NONBLOCK open + exact-fd metadata validation
     rejects FIFO/device/symlink swap; trailing-record validation; fsync error
     propagation consistent; injected-writer zero-FS behavior and shared-sink
     compatibility; concurrent line-atomic/race writes; raw input 64 KiB
     bound, `target_names` >16 rejection, Unicode bidi/format control
     stripping (U+061C/U+200E/U+200F/U+202A..U+202E/U+2066..U+2069),
     URLOrigin/Path pre-clip/validate without truncated invalid regex; existing
     package compatibility tests.
  7. **Aurreview and source finalization:** `SaveWithStatus`/`SaveResult`
     creation observation (new/idempotent/error/concurrent, no pre-check
     race); existing `Save` compatibility; source add/remove/enable/disable
     finish emission exactly once after all inner defers/lock release, with
     lock-release error finalizing failure and start record preserved.
  8. **Determinism/race:** fixed injected clock/version/invocation and
     `go test -count=1 ./internal/logging ./internal/app ./internal/repair`
     (and existing `go test ./...`) without flaky wall-clock assertions; run
     race detection where supported.

## 9. Additive compatibility and limitations

### 9.1 v0.3 compatibility guarantees and additive changes

- All v0.3 commands, options, exit codes, stdout/stderr rules, JSON envelope
  fields, warnings, prompts, elevation behavior, state/cache/source/approval/
  repair semantics, and `pscku.config.v1` remain unchanged. This integration
  adds no new config key, command, flag, env var, or path; the separate `logs`
  command group is added by [`logs-cli-v0.4.md`](logs-cli-v0.4.md).
- User log locations remain the existing reserved `paths.Paths` paths; the log
  file JSONL schema remains `schema_version="1"` with
  `redaction_version="1"`, existing event/field catalog, and fixed field order.
  The additive `error_code` allowlist extension for `transaction.start/finish`
  and `build.start/finish` (Section 4.4) uses the existing field name/order and
  leaves all existing events/records unchanged; the companion `logs show`
  catalog MUST be amended to match. `internal/logging` exported API and tests
  remain source-compatible; hardening tightens unsafe-path rejection, clamps
  rotation to fixed upper bounds (matching existing defaults), and adds
  optional `Config.Euid`/`Config.LockWait` test seams (zero values preserve
  behavior). Lock sidecars and noncanonical rotation-like entries are never
  removed or modified.
- App/test seams are additive and zero-value compatible: `Deps.NewLogger`,
  `Deps.AppVersion`, `Deps.InvocationID`, `Deps.LogLimits logmanage.Limits`;
  `repair.Options.OnExecutionStart`/`OnExecutionFinish` (nil-safe);
  `aurreview.Store.SaveWithStatus`/`SaveResult` (existing `Save` unchanged).
  Existing `paths` helpers and state formats are reused; missing state-root
  components may be created at `0700` by `logging.New` through
  `paths.EnsurePrivateDirForUID`, while existing unsafe directories are refused
  without repair.
- The helper audit sink `/var/log/pscku/helper-audit.jsonl` and its fail-closed
  semantics are unchanged. No user log is ever forwarded to the helper, and the
  helper never reads user logs.
- Eligible mutations now create `<state>/pscku/logs/` (and missing private
  state-root components) and private log/lock files as an additive local side
  effect after their existing gates; commands and attempts excluded in
  Section 3.2 create none. Logging is default-on, so existing test fixtures
  executing eligible mutations must account for temp-root log artifacts while
  ineligible/refused tests remain zero-write with zero factory calls.

### 9.2 Honest limitations

- Local logging is opportunistic and non-tamper-proof: a same-user attacker
  can delete or alter user logs; no hash chain, forwarding, or external audit
  guarantee is provided. Rotation/caps can discard older records.
- **Best-effort delivery, bounded lock drop.** Sink failures and lock
  contention beyond the fixed `MaxLockWait` (500ms per record) silently drop
  records; there is no guaranteed delivery, warning, retry, buffering, or
  persistent failure indicator, and logging never hangs the mutation. Fsync
  errors are returned to the caller but ignored non-fatally; mutations already
  performed (including bytes written before an fsync/short-write failure) may
  remain, and a corrupt/partial trailing record causes subsequent writes to
  fail closed until the log is repaired/removed externally. There is no
  configuration switch for logging; log inspection/purge is provided only by
  the separate `logs` command group in
  [`logs-cli-v0.4.md`](logs-cli-v0.4.md).
- Records contain only the coarse events/counts described above; they omit
  target names (including `target_names`), package details outside
  `build.*`/`approval.changed`, source IDs/origins/paths, detailed diagnostics,
  failure causes, and payload content. They are not a substitute for `pscku`
  errors, durable operation journals, approvals, or pacman's own logs.
- `approval.changed` records only newly created approvals in v0.4 (observed
  through `SaveWithStatus`); reject/revoke workflows do not exist. An
  idempotent `aur review` returning an existing identical approval emits no
  new event.
- Repair logging starts after confirmation and therefore can record a failure
  when an execution-phase lock/IO/cancellation error occurs before the first
  write; pre-confirmation refusals/cancellations are never logged.
- No build log retention or streaming exists: `build.finish.log_retained` is
  always `false`, and raw build output remains discarded as in v0.3. No
  diagnostics bundle, telemetry, metrics, crash reporting, or log upload is
  emitted or retained.
- Logging is unavailable and silently skipped when the invocation is euid 0,
  the state/log directory is unavailable or fails private/ancestor checks
  (including an existing unsafe `<state>/pscku`), the state-root/logs path
  cannot be created via the safe paths helper, the logger factory fails, or the
  log sink/lock/rotation/fsync/validation fails. No alternate location is
  tried, existing unsafe directories are never repaired, and no user config
  switch can enable/disable logging. Logging is also skipped for an invocation
  if the logs directory exceeds `MaxScanEntries` (1024 entries) for retention
  scans. Noncanonical rotation-like names are never cleaned by the logger and
  remain outside its retention policy.
- Bounded lock wait and fsync semantics are per-record; multi-step rotation/
  retention is not crash-atomic and may leave partial changes on I/O errors,
  with no rollback. Persistent lock sidecars remain on disk even after failed
  writes or invocations, and are never removed by logging or any `logs`
  command.
