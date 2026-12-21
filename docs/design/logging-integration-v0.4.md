# pscku v0.4 logging integration contract

**Status:** Normative implementation contract for pscku v0.4. It defines how
existing `internal/logging` is wired into eligible real mutating CLI operations
as best-effort local structured logging, and the internal hardening required
for that wiring. It does not change v0.3 command behavior, output, configuration,
state, cache, or the fixed root helper audit sink. No Go code or other document
is changed by this design record.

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
`internal/paths`, and the existing CLI implementation under `internal/app`.

## 1. Scope and fixed decisions

v0.4 adds persistent local structured operation records for a narrowly defined
set of real mutating operations. Logging is local, user-only, best-effort JSONL
under the existing resolved logs directory.

Decisions fixed by this contract:

1. **Only existing sinks and schema.** Records are written only through the
   existing `internal/logging` package, using its existing allowlisted events
   and fields, `schema_version = "1"`, and `redaction_version = "1"`. This
   contract introduces no new event names, field names, log files, or schema
   versions.
2. **Only `paths.LogsDir`.** User logs are written only below
   `paths.Paths.LogsDir` (resolved by `internal/paths` as
   `<state>/pscku/logs`), specifically `paths.Paths.LogFile`
   (`pscku.log`) and `paths.Paths.AuditLog` (`pscku-audit.log`), plus their
   bounded `.lock` and numeric rotation files. The app MUST NOT use
   `logging.DefaultLogDir`, `logging.LogDirFromEnv`, `/tmp`, `/var/log`, shell
   redirection, or a caller/config-selected path. If paths resolution makes the
   logs directory unavailable, logging is skipped.
3. **No telemetry, diagnostics bundles, build-log retention, or streaming.**
   v0.4 emits no network traffic, no telemetry, no diagnostics bundle, no crash
   report, no live log stream, and retains no build stdout/stderr or `.log`
   output. `log_retained` is always `false` for v0.4 build records. The `logs`
   command group (`logs status|show|purge`) is owned by
   [`logs-cli-v0.4.md`](logs-cli-v0.4.md); `logs.*` is always ineligible for
   structured logging and emits no records.
4. **No new configuration or environment surface.** No `pscku.config.v1` keys,
   profiles, or environment variables are added, and this integration adds no
   CLI commands or flags beyond the `logs` group owned by
   [`logs-cli-v0.4.md`](logs-cli-v0.4.md). In particular, `--quiet`,
   `--verbose`, `--json`, `--no-color`, `--offline`, and `--no-config` do not
   select, disable, or change the persistent log format or location. The
   integration defines no user-facing logging disable switch.
5. **Helper audit sink unchanged.** `/var/log/pscku/helper-audit.jsonl`, its
   fail-closed pre-spawn write, and the fixed helper are untouched. The helper
   never reads or writes user logs. The user audit file
   `<state>/pscku/logs/pscku-audit.log` remains separate and is not
   tamper-proof.
6. **Eligible real mutations only.** Logging occurs only for the eligible
   operations and insertion boundaries in Sections 3 and 5, after all existing
   preconditions and consent/confirmation gates and only around actual
   mutation/execution. Help, version, read-only queries, dry-runs, offline
   refusals, euid-0 invocations, `cache.*`, refused/cancelled/validation-failed
   attempts before actual mutation, and all other commands produce no log
   writes and MUST NOT create the logs directory or any log/lock file.
7. **Non-fatal and non-recursive.** Every logging failure is ignored. Logging
   MUST NOT change exit status, stdout, stderr, JSON/human output, warnings,
   prompts, plan digests, revalidation, locking outcomes, or mutation results,
   and MUST NOT log its own failure (no recursive `logging.error`, warning, or
   retry).
8. **Privacy by construction.** Only the typed fields listed in Section 4 are
   ever supplied. Raw `argv`, operands, environment, configuration, filesystem
   paths, URLs, source locations/IDs, search queries, package target names in
   command/transaction events, raw child output, error text, build content, and
   secrets MUST NOT be logged.

## 2. Files, lifecycle, levels, and fixed rotation bounds

### 2.1 Sinks and paths

The app uses only the resolved `Paths` for the invocation:

| Sink | Path | Mode | Contents |
| --- | --- | --- | --- |
| Operational | `inv.p.LogFile` = `<state>/pscku/logs/pscku.log` | dir `0700`, file `0600` | `command.*`, `transaction.*`, `build.*` |
| Audit | `inv.p.AuditLog` = `<state>/pscku/logs/pscku-audit.log` | dir `0700`, file `0600` | `approval.changed` only |
| Locks | `pscku.log.lock`, `pscku-audit.log.lock` | `0600` regular | serialized append/rotation |
| Rotations | `pscku.log.<n>`, `pscku-audit.log.<n>` (`n` positive decimal) | `0600` regular | bounded rotation only |

`approval.changed` is already an audit-classified event in `internal/logging`;
it MUST be routed to the audit sink and MUST NOT also appear in the operational
sink. All other integration events route to the operational sink.

Logging is enabled only when `a.deps.Euid() != 0`, `inv.p.StateAvailable` is
true, `inv.p.LogsDir` is non-empty, and the resolved path matches the paths
package result. A root invocation (including root read-only admission) MUST NOT
read or write user logs and MUST NOT construct a logger.

### 2.2 Lazy construction and no pre-eligibility writes

The app MUST NOT construct a logger, create the logs directory, open a log or
lock file, or call the logger factory during `App.New`, `App.Run` admission,
argument parsing, config loading, planning, revalidation, dry-run,
confirmation prompting, or any ineligible command.

A per-invocation log session is created lazily at the first event that is
actually eligible under Section 5. That session:

1. Calls the injected logger factory (or `logging.New` by default) at most once;
2. Uses `logging.Config{Dir: inv.p.LogsDir, Component: logging.ComponentCLI,
   AppVersion: <resolved>, InvocationID: <per-invocation>, Now: a.now}` with
   zero `Rotation` (package defaults/caps), `Quiet: false`, and default
   `LevelInfo`;
3. Reuses the returned `*logging.Logger` for all events in that `Run`
   invocation so `invocation_id` and `seq` are stable per invocation;
4. If factory construction fails, returns a nil logger, or the logger is
   disabled, marks the session disabled for the rest of the invocation and
   silently skips all events. It MUST NOT retry, warn, or fall back to another
   directory/sink.

`logging.New` retains its existing package behavior (with a filesystem sink it
prepares the private directory and does not create the log file until the first
record). The "no writes before eligibility" rule is enforced by lazy session
creation in the app.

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

### 2.4 Fixed rotation upper bounds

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
`MaxFieldBytes = 1024`, `MaxAttributes = 16`, `MaxArrayItems = 16`. Rotation
keeps complete JSONL lines only, validates every rotation target before
changing any file, removes files older than the effective `MaxAge` and numeric
indices `>= MaxFiles`, and never follows links. The lock files are excluded
from the byte/product cap but remain validated private regular files.

## 3. Eligibility and exclusions

### 3.1 Eligible operations and events

| Operation | Events | Sink | Actual-operation boundary |
| --- | --- | --- | --- |
| Official real `install` / `remove` / `upgrade` | `command.start`, `transaction.start`, `transaction.finish`, `command.finish` | operational | `a.deps.Elevation.Run` call after confirmation, second-plan revalidation, digest checks, request validation, and non-nil elevation gate |
| Real `source add` | `command.start`, `command.finish` | operational | `store.Add(src)` after operand/kind/source validation, registry open/existence checks, state/path checks, source lock, re-read check, and keyring trust/import success |
| Real `source remove` | `command.start`, `command.finish` | operational | `store.Remove(id)` after validation, existence check, state/keyring path checks, exact-id confirmation, source lock, and consent-record save success; spans registry removal and owned state/keyring deletion |
| Real `source enable` / `source disable` | `command.start`, `command.finish` | operational | `store.Enable(id)` / `store.Disable(id)` after validation, store open, optional lock acquisition |
| `aur review` | `approval.changed` only, only when a new durable approval record is created | audit | immediately after successful `aurreview.Store.Save` that creates a new record |
| `aur build` | `build.start`, `build.finish` | operational | immediately before `BuildRunner.RunInvocation` after approval validation/compare, metadata checks, preflight, network consent record (when requested), and `PrepareInvocation`; finish includes artifact collection outcome |
| `repair` | `command.start`, `command.finish` | operational | inside `repair.Run` immediately after successful interactive confirmation, around actual state/cache repair execution |

### 3.2 Always ineligible

The following MUST produce no events and MUST NOT create the logs directory,
log files, lock files, or call the logger factory:

- Help and version outcomes (including invalid version operands/usage paths).
- All read-only commands: `search`, `info`, `list`, `upgradeable`, `doctor`,
  `source list`, `aur search`, `aur info`, `cache status`, `cache verify`.
- `--dry-run` for `install`, `remove`, `upgrade`, and `cache prune`.
- All `cache.*` commands (`cache status`, `cache verify`, and `cache prune`
  whether real or `--dry-run`). `repair --cache-maintenance` is a `repair`
  invocation and remains eligible only under Section 5.5 when its confirmation
  gate succeeds.
- All `logs.*` names and unknown commands.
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
- Logging sink/factory/permission/rotation failures (which never cause a
  fallback, warning, counter-event, or recursive record).

An attempt that fails after crossing an actual-operation boundary in Sections
5.1, 5.2, 5.4, or 5.5 IS an executed/attempted mutation and emits its finish
event with `failure` or `cancelled` as specified below. A failed validation or
cancelled confirmation before the boundary is not an event.

## 4. Event schema, field mapping, and privacy rules

### 4.1 Per-event fields

Only the fields listed for each event may be supplied. Fields not allowlisted
for an event are dropped by `internal/logging` and MUST NOT be relied on by the
integration.

| Event | Fields supplied | Omitted / forbidden |
| --- | --- | --- |
| `command.start` | `operation`, `target_count` | `result`, `error_code`, `duration_ms`; `exit_code` is not allowlisted for command events |
| `command.finish` | `operation`, `target_count`, `result`, `error_code` (failure/cancel only), `duration_ms` | `exit_code`, `backend`, `sandbox`, `package_base`, `commit` are not allowlisted for command events |
| `transaction.start` | `operation`, `backend="pacman"`, `target_count` | `target_names` MUST remain nil; no result/duration/exit code |
| `transaction.finish` | `operation`, `backend="pacman"`, `target_count`, `result`, `error_code` (failure/cancel only), `duration_ms`, `exit_code` (when available, Section 4.2) | `target_names` MUST remain nil |
| `build.start` | `sandbox="bwrap"`, `package_base`, `commit` | `result`, `error_code`, `duration_ms`, `exit_code`, `artifact_count`, `log_retained` |
| `build.finish` | `sandbox="bwrap"`, `package_base`, `commit`, `result`, `error_code` (failure/cancel only), `duration_ms`, `exit_code` (when available), `artifact_count` (success only), `log_retained=false` | raw build output, filenames, source URLs, paths, scripts |
| `approval.changed` | `action="approve"`, `approval_kind="aur_review"`, `approval_id` (64 lowercase hex), `package_base`, `commit` | `result`, errors, paths, prompt text, user identity |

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
- **`error_code`**: omitted when `result="success"`. On failure/cancellation it
  MUST be the canonical CLI error code produced by the existing mapping
  (`appFailure.err.Code`/`errs.Error.Code`), with `"cancelled"` for cancelled
  results, and `"runtime.error"` only as a defensive fallback when no typed
  canonical code exists. Free-form error text, raw cause text, diagnostics
  messages, and paths MUST never be used.
- **`duration_ms`**: non-negative integer milliseconds measured with the
  invocation's injected clock (`Deps.Now`) around the actual operation call
  only: from immediately before the mutating call/execution to immediately
  after it and its owned cleanup/lock-defers complete. Start-event writing time
  is excluded. If the clock moves backward (negative elapsed), omit the field.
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
- **`exit_code`**:
  - `transaction.finish`: the bounded helper/elevation process exit status
    from `elevation.Result.ExitCode` when `Elevation.Run` returned a result
    with no error, or when a nonzero result exit status accompanied the error;
    omitted otherwise.
  - `build.finish`: the sandbox child exit status from
    `buildsandbox.BuildResult.ExitCode` when it is non-negative and either the
    runner returned no error or the exit status is nonzero (including timeout
    child status); omitted for negative/signal statuses and pre-spawn setup
    failures. Raw child output is never logged.
  - Not available for `command.*`, `approval.changed`, or `*.start`.
- **`artifact_count`**: `build.finish` only, present only when
  `result="success"` and equals the number of validated artifacts returned by
  `CollectArtifacts` (`>= 1`). Omitted on failure/cancel.
- **`log_retained`**: `build.finish` only, always boolean `false` in v0.4
  because pscku retains no build log or child output.
- **`package_base` / `commit`**: only on `build.*` and `approval.changed`.
  `package_base` is the validated/resolved AUR pkgbase and `commit` is the
  exact fetched/stored 40- or 64-lowercase-hex commit. These are local C2
  metadata and never used in command/transaction events.
- **Approval fields**: `action="approve"` (the only v0.4 action; reject/revoke
  are not implemented), `approval_kind="aur_review"`,
  `approval_id=aurreview.ApprovalKey(stored.Pkgbase, stored.Commit)` (64
  lowercase hex). The stored approval's `Pkgbase` and `Commit` supply
  `package_base` and `commit`.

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
identifiers permitted by this contract. All values are still bounded and
sanitized by `internal/logging` as a defense-in-depth layer; that layer is not
a substitute for the field construction rules above.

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
   `backend="pacman"`, same target_count).
2. Capture `started := a.now()` immediately before calling `Elevation.Run`
   (so logging write time is not counted in duration). Capture the returned
   `elevRes, runErr`.
3. Derive the same outcome mapping the command already uses:
   - `runErr == nil && elevRes.ExitCode == 0` → `success`, no error code;
   - `runErr == nil && elevRes.ExitCode != 0` → `failure`,
     `error_code="transaction.failed"`;
   - `runErr != nil` → map with the existing `mapError` path; if its canonical
     code is `"cancelled"` then `result="cancelled"` and
     `error_code="cancelled"`, otherwise `result="failure"` and the mapped
     canonical code. Do not log `runErr.Error()`.
4. Immediately after `Elevation.Run` returns (and outcome is derived), emit
   `transaction.finish` followed by `command.finish` with the same operation,
   target_count, result, error_code (when not success), duration from
   `started`, and `transaction.finish` `exit_code` per Section 4.2.
5. `transaction.start`/`command.start` MUST NOT be emitted for any failure
   before the boundary, including dry-run, cancelled confirmation, stale plan,
   revalidation drift, or invalid elevation request. Once start has been
   emitted, both finish events are emitted exactly once even when elevation
   fails/cancels.
6. Logging writes happen after revalidation and request construction and only
   touch the logs directory; they MUST NOT modify any planner input, plan
   digest, elevation request, or stdout/stderr stream.

### 5.2 Source mutations

**File/functions:** `internal/app/source.go`, `cmdSourceAdd`,
`cmdSourceEnableDisable`, `cmdSourceRemove`.

Common rules: source commands emit only `command.start`/`command.finish` in the
operational sink with `operation` `source.add`/`source.remove`/`source.enable`/
`source.disable` and `target_count=1`. No `transaction.*` events, no source ID,
location, fingerprint, key path, or registry path. Start must be emitted only
after the boundary below. Finish must be emitted exactly once after the actual
mutation and after any deferred source-lock release has finalized the returned
outcome (for example by moving the body into an inner function and emitting
finish in the caller after all inner defers run, or an equivalent outer
finalizer). If a lock-release error changes the outcome after the `store`
mutation succeeded, the finish record is `failure` with that mapped canonical
code; the start record remains as written.

- **`source.add`:** Boundary is immediately before `store.Add(src)`, after
  operand count/kind validation, `sourceregistry.NewSource`, store open/list,
  duplicate checks, state availability/path checks, source-lock acquisition and
  under-lock re-list, and successful `ensureSourceTrust` (keyring verify or
  import). Any failure before `store.Add` (including keyring/trust validation
  failure) emits nothing. Start immediately before `store.Add`. Finish after
  `store.Add` returns and keyring cleanup/lock release has finalized the
  outcome: success only if `store.Add` succeeded and final outcome is success;
  failure otherwise with the mapped canonical code.
- **`source.enable` / `source.disable`:** Boundary is immediately before
  `store.Enable(id)` / `store.Disable(id)`, after operand/ID validation, store
  open, and optional source-lock acquisition. Invalid/missing ID, store failure,
  lock-busy, or missing source (returned by Enable/Disable after start) —
  validation/lock failures before the call emit nothing; an Enable/Disable
  error after start emits start+finish failure. Finish after lock release
  finalizes the outcome.
- **`source.remove`:** Boundary is immediately before `store.Remove(id)`, after
  operand/ID validation, existence check, state availability and source/keyring
  path checks, exact-ID confirmation `ConfirmExactID`, source-lock acquisition,
  and successful `recordSourceRemoveConsent`. Declined/cancelled/EOF
  confirmation, lock-busy, missing source, and consent-save failure emit
  nothing. Start before `store.Remove`. Finish after registry removal,
  `removeOwnedPath(statePath)`, `removeOwnedPath(keyDir)`, and lock release
  have finalized: success only if all complete; otherwise failure with the
  mapped canonical code (including cleanup I/O failures after the registry
  removal).

`source.list` emits nothing.

### 5.3 AUR review

**File/function:** `internal/app/aur_review.go`, `cmdAURReview`.

- Emit exactly one `approval.changed` record to the audit sink only when
  `store.Save(ctx, approval)` succeeds and a **new** durable approval record
  was written for `(pkgbase, commit)`. If `Save` finds and returns an
  identical existing record without writing, emit nothing. (Implementation may
  use a non-breaking additional `aurreview.Store` status method or equivalent
  creation observation; existing `Store.Save` API/tests remain compatible.)
- Fields: `action="approve"`, `approval_kind="aur_review"`,
  `approval_id=aurreview.ApprovalKey(pkgbase, commit)`, `package_base=pkgbase`,
  `commit=commit` from the stored approval.
- Do NOT emit `command.*` events for `aur review`. Do not emit on validation,
  offline, non-TTY, resolve/fetch/tree/metadata/diff/render failures, declined
  approval prompt, materialization failure, or save failure. The event is
  written after durable approval persistence; logging failure does not undo or
  fail the approval.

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
   `sandbox="bwrap"`, `package_base=pkgbase`, `commit=commit`.
2. Capture `started := a.now()` immediately before `RunInvocation`. Call
   `RunInvocation`, capturing `buildRes, runErr`.
3. If `runErr != nil`, skip artifact collection and emit `build.finish` as
   `failure` or `cancelled` (same mapping rule as Section 5.1, using
   `mapError`), with `error_code`, duration, optional `exit_code` from
   `buildRes`, and `log_retained=false`.
4. If `RunInvocation` succeeds, call `CollectArtifacts` as existing code does.
   On collection error emit `build.finish` `failure` (canonical mapped code,
   duration including collection, optional exit code, `log_retained=false`,
   no `artifact_count`). On success emit `build.finish` `success` with
   `artifact_count=len(artifacts)`, `exit_code` per Section 4.2 (typically 0),
   duration, `log_retained=false`.
5. Any failure before `PrepareInvocation` success (including missing/invalid
   approval, preflight failure, consent cancellation/persist failure) emits
   nothing. `build.start`/`build.finish` are the only events; do not emit
   `command.*` or `transaction.*`.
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
   execution section, invoke `OnExecutionStart()` exactly once. This is the
   start of the actual repair execution phase. Capture the start timestamp in
   the app hook.
3. Guarantee `OnExecutionFinish(err)` is invoked exactly once on every return
   after start: with `nil` on successful completion after all state/cache
   actions and their lock releases/cleanup complete, or with the returned
   `repair.Run` error on any failure/cancellation after start. Hooks are not
   called if start was not called. The app maps the error through the existing
   `mapError` path to derive `result`/`error_code`.
4. The app's hooks emit `command.start` with `operation="repair"` and
   `target_count` = number of requested repair action categories, and
   `command.finish` with the same operation/target_count, mapped
   result/error_code, and duration. Hooks MUST NOT log target/path list,
   operation IDs, repaired record count details, or error text.
5. Errors after confirmation but before a write (for example lock busy or
   context cancellation while acquiring execution locks) are part of the
   authorized execution phase and therefore produce start+finish
   `failure`/`cancelled` records. Any pre-confirmation validation/preview error
   or declined confirmation produces no records.
6. Hook callbacks return no error; all logging failures are swallowed inside
   the app hooks and cannot affect repair results, confirmation, locking, or
   output.

## 6. Non-fatal logging behavior

For every integration event:

- The wrapper calls the session logger once; it ignores any returned error.
  There are no retries, no alternate sink/dir fallback, no buffering queue, and
  no attempt to log the logging error.
- A nil/disabled session, factory error, invalid config values, path/permission
  rejection, flock failure, rotation failure, writer failure, short write,
  encode/sanitize failure, or disk-full condition only causes that record (or
  all records in the invocation) to be omitted. It MUST NOT produce
  `logging.error`, `command.*` failure records, warnings, stderr/stdout text,
  changed exit status, changed JSON envelope, changed human output, or changed
  mutation/consent/lock behavior.
- The integration MUST NOT pass error values, failed field values, or any
  logging error text to another logger, stderr, stdout, warnings, or JSON
  error details.
- Logging MUST NOT recurse: format/sanitize/buildRecord/write failures are
  terminal for that event; logging never invokes the app, CLI output writers,
  or another logger event.
- Logging is serialized by the logging package's existing per-file flock. The
  log lock is a leaf lock: logging never acquires pscku state, cache, source,
  elevation, or package locks, and never calls back into command logic.
  Source/repair mutation locks may be held while calling the non-fatal logger,
  but the logger only touches its own logs-directory lock/file paths.

## 7. `internal/logging` hardening requirements

All existing exported types, constants, functions, event/field allowlists,
schema/redaction versions, JSON field order, default bounds, and existing
package tests MUST remain compatible. Hardening below is internal validation
and resource bounding, not a schema or API change.

### 7.1 Rotation upper bounds and fixed caps

- Add compiled hard caps matching Section 2.4 (`Op` 1 MiB/5/14d, `Audit`
  256 KiB/4/90d). `normalizeRotation` MUST clamp positive values above the
  applicable cap to the cap, keep zero as default, and keep negative rejection.
- Existing test overrides below caps (for example 800/900 bytes, `MaxFiles`
  1/3/4, short ages) MUST continue to work unchanged.
- Rotation/retention scanning must only act on exact stream names and numeric
  rotation suffixes; unrecognized entries are ignored. Rotation must validate
  all target files before moving/removing anything, preserve complete lines,
  and keep the active+rotated count and per-file size within the effective
  cap. Age cleanup uses the injected `Config.Now`.

### 7.2 Permissions, special mode bits, and ancestor checks

- Log directory: must be an absolute path; must pass the paths package's
  private-directory rules (no symlinked component, every existing ancestor is
  a directory, non-pscku ancestors reject group/world-write unless sticky such
  as `/tmp`); final logs directory must be a real directory owned by the current
  effective UID with exact mode `0700` and no `setuid`, `setgid`, or `sticky`
  bits. Existing unsafe final directories fail closed and are never repaired
  by `chmod`.
- Log, lock, and rotated files: must be regular files, not symlinks, owned by
  effective UID, exact mode `0600`, link count exactly `1`, and no
  `setuid`/`setgid`/`sticky` bits. Apply these checks both to `lstat`/inspect
  results and to the opened file descriptor's `fstat` before writing.
- App integration additionally requires the pscku state root ancestor
  (`<state>/pscku`) to satisfy the existing `paths.CheckPrivateDirForUID`
  private-directory check when it exists; if it does not, logging is skipped
  non-fatally.

### 7.3 Safe directory creation via `internal/paths`

- `internal/logging` MUST NOT create or repair the logs directory with
  `os.Mkdir`/`os.MkdirAll` directly. Filesystem `New` uses
  `paths.EnsurePrivateDirForUID` (or an equivalent paths helper) so missing
  components are created one at a time at `0700`, existing components are
  checked for symlinks/non-directories/writable modes, and the final directory
  is verified as private.
- `Config.Disabled` and injected `Writer`/`AuditWriter` configurations remain
  zero-filesystem-I/O and must not inspect or create directories.
- `New` still creates only the private directory and no log file before the
  first actual record (existing package test behavior).

### 7.4 Streaming and revalidation compatibility

- The injected-writer stream path (`Config.Writer`/`AuditWriter`, including the
  existing single-writer shared-sink behavior when `AuditWriter` is nil) MUST
  remain unchanged: no filesystem, lock, permission, or rotation checks; one
  mutex-serialized complete-line write per record; monotonic `seq`; bounded
  line size; concurrent line-atomic tests preserved.
- The filesystem sink MUST revalidate the logs directory/ancestors and the
  target file under the per-file flock immediately before opening, appending,
  rotating, or removing, and MUST validate the opened fd before writing. Do not
  rely solely on a pre-open `lstat`. Use existing `O_NOFOLLOW`/`O_CLOEXEC`
  discipline (`O_EXCL` for new files) and reject symlinks, hardlinks, wrong
  types/modes/owners/special bits, and insecure ancestors. A failed
  revalidation/rotation leaves the active file unchanged where possible and
  returns an error to the caller (which the app ignores non-fatally).
- Logging writes are synchronous best-effort complete records; no live log
  streaming, async queue, or console echo is introduced. App integration MUST
  NOT call logging during plan resolution/revalidation, output streaming, or
  JSON envelope construction; log writes occur only at the Section 5
  boundaries and do not alter plan digests, revalidation inputs, stdout/stderr
  bytes, or exit statuses.

## 8. Deterministic test seams

### 8.1 App dependency seams

Add optional fields to `app.Deps` (zero values preserve production behavior
and existing tests):

```go
// NewLogger optionally constructs the per-invocation logger. Nil uses logging.New.
// It is called lazily at most once per App.Run after eligibility.
NewLogger func(logging.Config) (*logging.Logger, error)

// AppVersion optionally overrides buildinfo.VersionString for log records.
AppVersion string

// InvocationID optionally sets the per-invocation ID; empty lets logging.New
// generate a fresh random 128-bit hex ID for the invocation.
InvocationID string
```

- The logger factory receives `logging.Config` with:
  `Dir: inv.p.LogsDir`, `Component: logging.ComponentCLI`,
  `AppVersion` (Deps override or `buildinfo.VersionString()`),
  `InvocationID` (Deps override or empty for generation by `logging.New`),
  `Now: a.now`, zero `Rotation`, `Level` empty/default (`INFO`),
  `Quiet: false`, `Disabled: false`.
- Tests can inject a factory that returns
  `logging.New(logging.Config{Writer: &opBuf, AuditWriter: &auditBuf,
  Now: fixedClock, AppVersion: "0.4.0-test",
  InvocationID: "test-invocation"})` to capture exact JSONL without touching
  the filesystem, or that returns a logger using failing/short writers, a
  disabled logger, or an error to test non-fatal behavior. Tests can record
  factory call count to prove ineligible commands never construct a logger.
- Existing `Deps.Now` is the single clock for record timestamps and
  `duration_ms`; fixed/stepped test clocks make timestamps, `seq`, and
  durations deterministic. Version/invocation values violating the logging
  package regexes make logging fail closed (skipped).
- The log session is scoped to one `App.Run`/invocation, not shared across
  separate runs of the same `App`.

### 8.2 Repair seams and test matrix

- The optional `repair.Options.OnExecutionStart`/`OnExecutionFinish` hooks
  (Section 5.5) are deterministic seams for asserting no calls on check-only,
  pre-confirmation validation errors, or declined/cancelled confirmation, and
  exactly one start/finish pair after accepted confirmation (including when
  execution fails/cancels).
- Required deterministic tests MUST cover:
  1. **Eligibility/exclusion:** help/version, all read-only commands, dry-runs,
     offline/root/unattended/root-override refusals, `cache status|verify|prune`
     (real and dry-run), `aur install`, `logs.*`, invalid usage/config/plan
     failures, stale/revalidation drift, declined/cancelled confirmations,
     source keyring/trust failures, source-remove consent failure, aur review
     cancel/save failure, aur build approval/preflight/consent failures, and
     repair check-only/decline/pre-confirm errors create no logs directory, no
     log/lock files, and call the factory zero times.
  2. **Exact event mapping/order/fields:** official success/failure/helper
     nonzero/cancel yields
     `command.start, transaction.start, transaction.finish, command.finish`;
     source mutations yield one start/finish pair including lock-release
     failure finalization; aur review yields only one audit `approval.changed`
     on new approval and none on idempotent existing approval/cancel/failure;
     aur build yields start/finish only after gates, with artifact count on
     success and `log_retained:false`; repair yields start/finish only after
     confirmation, for success and post-confirm execution failure/cancel.
     Assert exact JSONL lines (fixed field order, no extra fields, fixed
     clock/version/invocation/seq, result/error_code/duration/exit_code rules).
  3. **Privacy canaries:** place distinct canaries in package operands/source
     IDs/source locations with URL userinfo/query, key/config/env paths and
     values, repair operation IDs/targets, errors, child/build output,
     `PKGBUILD`/`.SRCINFO`, artifact names, and approval prompt input; assert
     none appear in either log file/buffer, that `target_names` is never
     serialized, and that approval only writes the audit sink with
     `approval_id`/pkgbase/commit fields.
  4. **Non-fatal failures:** factory error, invalid version/invocation,
     failing writer, short write, unsafe/symlink/wrong-mode logs dir,
     group/world-writable parent, special mode bits, hardlinked/symlinked log
     file, rotation target symlink, corrupt trailing record, and full/capped
     rotation; assert the command's exit code, stdout, stderr, JSON envelope,
     warnings, prompts, and mutation state are identical to the no-logging
     control and no recursive event/stderr warning appears.
  5. **Hardening:** rotation caps clamp over-cap requests, small overrides work,
     complete lines and bounded retained bytes/files/age, special-bit and
     ancestor rejection, `paths`-based component creation, injected-writer
     zero-FS behavior, concurrent line-atomic writes, and existing package
     compatibility tests.
  6. **Determinism/race:** fixed injected clock/version/invocation and
     `go test -count=1 ./internal/logging ./internal/app ./internal/repair`
     (and existing `go test ./...`) without flaky wall-clock assertions.

## 9. Additive compatibility and limitations

### 9.1 v0.3 compatibility guarantees

- All v0.3 commands, options, exit codes, stdout/stderr rules, JSON envelope
  fields, warnings, prompts, elevation behavior, state/cache/source/approval/
  repair semantics, and `pscku.config.v1` remain unchanged. This integration
  adds no new config key, command, flag, env var, or path; the separate `logs`
  command group is added by [`logs-cli-v0.4.md`](logs-cli-v0.4.md).
- User log locations remain the existing reserved `paths.Paths` paths; the log
  file JSONL schema remains `schema_version="1"` with
  `redaction_version="1"` and the existing allowlisted event/field catalog.
  `internal/logging` exported API and tests remain source-compatible; the
  hardening only tightens unsafe-path rejection and clamps rotation to fixed
  upper bounds (which match existing defaults).
- The helper audit sink `/var/log/pscku/helper-audit.jsonl` and its fail-closed
  semantics are unchanged. No user log is ever forwarded to the helper, and the
  helper never reads user logs.
- Eligible mutations may now create `<state>/pscku/logs/` and its private log
  files as an additive local side effect after their existing gates; commands
  and attempts excluded in Section 3.2 create none. Existing tests that require
  no writes for ineligible/failed attempts remain valid.

### 9.2 Honest limitations

- Local logging is opportunistic and non-tamper-proof: a same-user attacker
  can delete or alter user logs; no hash chain, forwarding, or external audit
  guarantee is provided. Rotation/caps can discard older records.
- Sink failures silently drop records; there is no guaranteed delivery,
  warning, retry, or persistent failure indicator. There is no configuration
  switch for logging; log inspection/purge is provided only by the separate
  `logs` command group in [`logs-cli-v0.4.md`](logs-cli-v0.4.md).
- Records contain only the coarse events/counts described above; they omit
  target names in command/transaction events, detailed diagnostics, failure
  causes, and payload content. They are not a substitute for
  `pscku` errors, durable operation journals, approvals, or pacman's own logs.
- `approval.changed` records only newly created approvals in v0.4; reject/
  revoke workflows do not exist. An idempotent `aur review` returning an
  existing identical approval emits no new event.
- Repair logging starts after confirmation and therefore can record a failure
  when an execution-phase lock/IO/cancellation error occurs before the first
  write; pre-confirmation refusals/cancellations are never logged.
- No build log retention or streaming exists: `build.finish.log_retained` is
  always `false`, and raw build output remains discarded as in v0.3.
- Logging is unavailable and silently skipped when the invocation is euid 0,
  the state/log directory is unavailable or fails private/ancestor checks, the
  logger factory fails, or the log sink/lock/rotation fails. No alternate
  location is tried.
