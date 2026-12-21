# pscku v0.4 logging architecture and Go API design

**Status:** Architecture design record for v0.4 implementation. It fixes package
boundaries, dependency direction, exported/internal Go API spellings, event
sequencing, lock ordering, error mappings, test seams, and compatibility
invariants for the v0.4 logging work. Observable behavior, CLI grammar, JSON
shapes, limits, reasons, and messages remain owned by
[`logs-cli-v0.4.md`](logs-cli-v0.4.md),
[`logging-integration-v0.4.md`](logging-integration-v0.4.md), and
[`logging-test-v0.4.md`](logging-test-v0.4.md); where this record names an
exact API or seam that a contract leaves to architecture, this document is the
spelling of record. The audit resolutions appendix is
[`logging-audit-resolutions-v0.4.md`](logging-audit-resolutions-v0.4.md).

**Normative language.** MUST, MUST NOT, SHOULD, and MAY are used as in RFC
2119. All timestamps are UTC.

**Related contracts and background:** [`cli-contract.md`](cli-contract.md),
[`security-model.md`](security-model.md),
[`../research/logging-privacy.md`](../research/logging-privacy.md),
[`../research/test-strategy.md`](../research/test-strategy.md), and
[`cache-offline-v0.3.md`](cache-offline-v0.3.md).

## 1. Scope and invariants

v0.4 has four coupled workstreams:

1. Harden the existing writer in `internal/logging` (path/dirfd validation,
   bounded locks, rotation/retention validation, trailing-record validation,
   emit conformance, sanitizer bounds, additive `error_code` allowlisting).
2. Add the bounded read-only/mutating log lifecycle package
   `internal/logmanage`, which owns `logs status`, `logs show`, purge preview,
   and confirmed purge execution.
3. Wire `logs.status`, `logs.show`, and `logs.purge` into `internal/cliargs`,
   `internal/app`, and `internal/errs` with no config/state/sibling access,
   euid-0 refusal, TTY consent gates, and `logs.corrupt`.
4. Wire best-effort, non-fatal structured events into eligible mutating app
   commands through a lazy per-invocation logger session and typed wrapper.

Fixed invariants:

- **Schema.** `schema_version = "1"` and `redaction_version = "1"` are
  unchanged. The only record-schema change is the additive extension allowing
  the existing `error_code` field on `transaction.start`,
  `transaction.finish`, `build.start`, and `build.finish`. The existing field
  order, including `error_code` immediately after `result`, is unchanged.
  The legacy `path` field remains in the writer's internal field vocabulary but
  is unreachable: no event allows it and `logs.show` rejects it as
  `unknown_field`.
- **Paths.** User logs exist only under `paths.Resolve().LogsDir`
  (`<state>/pscku/logs`): active `pscku.log` / `pscku-audit.log`, canonical
  rotations `pscku.log.<N>` / `pscku-audit.log.<N>` with
  `N` matching `^[1-9][0-9]{0,17}$`, and persistent sidecars
  `pscku.log.lock` / `pscku-audit.log.lock`. No other storage is read or
  written; the fixed root helper audit sink is untouched.
- **No configuration surface.** No new `pscku.config.v1` keys, environment
  variables, aliases, or logging-disable switches. `logs` options are limited
  to the common presentation flags plus `--dry-run` on `logs.purge`.
- **Fixed limits.** Limits are compiled constants, injected lower values are
  test-only seams, and no user input can raise or lower them.

| Constant | Value | Owner |
| --- | --- | --- |
| `logging.MaxRecordBytes` | `16384` | existing `internal/logging` |
| `logging.MaxFieldBytes` | `1024` | existing `internal/logging` |
| `logging.MaxAttributes` | `16` | existing `internal/logging` |
| `logging.MaxArrayItems` | `16` | existing `internal/logging` |
| `logging.MaxInputBytes` | `65536` | new hardening bound |
| `logging.MaxLockWait` | `500ms` | new per-record lock bound |
| `logging.MaxScanEntries` | `1024` | new retention scan bound |
| `logmanage.MaxScanEntries` | `1024` | new lifecycle scan bound |
| `logmanage.MaxShowRecords` | `512` | new show record bound |
| `logmanage.MaxShowBytes` | `8388608` | new show source-byte bound |
| `logmanage.MaxRecordBytes` | `16384` | mirrors `logging.MaxRecordBytes` |
| `logmanage.PurgeMaxRevalidateBytes` | `67108864` | new preview/under-lock hash bound (each; `<=128 MiB` total) |
| `logmanage.LockWait` | `2000ms` | new real-purge aggregate lock bound |

Byte/count aggregation uses checked/saturating arithmetic; status byte sums
saturate at `9007199254740992` (`2^53`). Purge preview and under-lock
revalidation each have an independent 64 MiB hash budget; any single leaf
larger than 64 MiB is rejected.

- **Zero-write boundary.** `logs.status`, `logs.show`, and `logs.purge
  --dry-run` never create directories, lock sidecars, temp files, or write any
  file. Real confirmed `logs.purge` is the only `logs.*` write path and only
  unlinks validated planned canonical log leaves; lock sidecars and unknown
  entries are never unlinked, and missing lock sidecars may be created `0600`
  after confirmation. `logs.*` commands are always excluded from structured
  logging and never construct a logger.
- **Privacy.** Only typed allowlisted fields are ever supplied by app call
  sites; raw argv, paths, URLs, error text, child output, content, identifiers,
  and secrets are never logged. Error details contain only fixed
  operation/stream/recognized basename/line/reason/limit fields.

## 2. Components, packages, and dependency direction

```text
cmd/pscku
  |
  v
internal/app --------------------------------------------------------------+
  |        |            |             |              |                     |
  |        v            v             v              v                     |
  |   cliargs       config        paths       jsonout/tty/errs            |
  |                                                                       |
  +--> internal/logging      (writer hardening; stdlib + internal/paths)   |
  +--> internal/logmanage   (lifecycle; stdlib + internal/cache FSOps)    |
  +--> internal/repair      (Options hooks only)                          |
  +--> internal/aurreview   (SaveWithStatus only)                         |
  +--> elevation/buildsandbox/plannerbridge/... (unchanged call sites)    |
                                                                          |
internal/cache/fsops.go  <--- additive FSOps fields used by logmanage -----+
```

Dependency rules:

- `internal/logging` imports only the standard library and `internal/paths`.
  It MUST NOT import `internal/logmanage`, `internal/app`, or `internal/errs`.
- `internal/logmanage` imports only the standard library and `internal/cache`
  for the `cache.FSOps` seam type. It MUST NOT import `internal/logging`,
  `internal/app`, `internal/errs`, `internal/repair`, or `internal/paths`; it
  receives an already-resolved absolute `logsDir` string and returns typed
  `*logmanage.Error` values whose canonical code strings are local constants.
- `internal/app` is the only package that maps `logmanage.Error` to `errs`
  codes/details and the only package that constructs `logmanage.Limits` from
  `Deps.LogLimits` plus `Deps.Euid`.
- `internal/cliargs` stays pure (argv/help/applicability only).
- `internal/errs` stays a leaf; it gains one constant/family entry.
- `internal/cache` gains additive optional function fields in `FSOps` but must
  not import `internal/logmanage` or `internal/logging`.
- `cmd/pscku-helper` and the fixed root helper audit sink are untouched.

No new module dependency is required; `go.mod`/`go.sum` MUST remain unchanged.

### 2.1 Exact production file map

**New packages/files**

| Path | Responsibility |
| --- | --- |
| `internal/logmanage/limits.go` | Fixed constants, `Limits`, `Options`, resolution/default/clamp rules, saturating arithmetic helpers. |
| `internal/logmanage/error.go` | Typed `Error`, bounded constructors, `Details()` mapping helpers. |
| `internal/logmanage/types.go` | `Stream`, `StatusReport`, `StreamStatus`, `ShowReport`, `Record`, `Payload`, `PurgeSummary`, `PurgeReport`, opaque `PurgePreview`, internal plan/snapshot types. |
| `internal/logmanage/fs.go` | `fsRunner` wrapper over resolved `cache.FSOps` (OpenAt/Fstat/Read/ReadDirent/Flock/Fchmod/UnlinkAt/Close/Lstat plus Trace); bounded labels only. |
| `internal/logmanage/layout.go` | Canonical names/suffix grammar, entry classification, ancestor/LogsDir validation, streaming scan bound, metadata snapshot/open/identity checks. |
| `internal/logmanage/validate.go` | Strict JSONL record/field/schema validator and closed record-level reason mapping. |
| `internal/logmanage/status.go` | `Status` metadata-only implementation. |
| `internal/logmanage/show.go` | `Show` deterministic ordered strict reader/validator. |
| `internal/logmanage/purge.go` | `PreviewPurge`, plan, revalidation, `Purge` execution and reports. |
| `internal/logmanage/locks.go` | Additive real-purge stream-lock helper (`Options`, `AcquireStreamLocks`, `StreamLocks`, `LockState`), aggregate deadline/cancellation. |
| `internal/logging/hardening.go` | Ancestor/dirfd/private-file validation, file creation/append/fsync, bounded retention scan, fd-relative rotation/retention, bounded flock. |
| `internal/logging/validate.go` | Strict record validator used by trailing validation and emit conformance (same closed tables as `logmanage`). |
| `internal/app/logs.go` | `logs.status`/`logs.show`/`logs.purge` handlers, TTY/consent/prompt helpers, human formatters, error/details mapping, `logs.corrupt`. |
| `internal/app/logging_session.go` | Lazy per-invocation `logSession`, typed allowlist wrapper methods, duration/outcome helpers. |

**Modified production files**

| Path | Exact change |
| --- | --- |
| `internal/logging/logging.go` | Add `Config.Euid`, `Config.LockWait`; export hardening constants; resolve/clamp/validate seams; call hardened sink/validator; update four event allowlists with `error_code`; thread `Euid` into all checks; sanitizer raw-input bounds, full `Cf` stripping, URL/path pre-clip/validate; emit conformance gate; bounded retention/rotation/append/fsync/lock; no path-based removal/rename. |
| `internal/cache/fsops.go` | Additive optional `FSOps` fields `Read`, `ReadDirent`, `Flock`, `Lstat` with `DefaultFSOps` default and `resolveFSOps` fill; extend `FSCall.Op` documentation. Existing fields/behavior unchanged. |
| `internal/app/app.go` | Add `Deps.NewLogger`, `Deps.AppVersion`, `Deps.InvocationID`, `Deps.LogLimits`; add `logs.*` dispatch branch with euid gate/operand rejection/real-purge TTY gate before path resolution/config; skip config load for `logs.*`; add `log *logSession` to `invocation`; no `logs.*` root read-only admission. |
| `internal/app/mutate.go` | Official mutation event boundary, start/finish sequencing, target-count helper, timing/outcome/exit-code rules. |
| `internal/app/source.go` | Source add/remove/enable/disable command start/finish boundaries, inner execution closures/lock-release finalization, finish-once finalizers. |
| `internal/app/aur_review.go` | Use `Store.SaveWithStatus`; emit one audit `approval.changed` only when `SaveResult.Created`. |
| `internal/app/aur_build.go` | Capture `BuildResult`; emit `build.start` before `RunInvocation`, `build.finish` after `CollectArtifacts`/error with duration/exit-code/artifact rules. |
| `internal/app/misc.go` | `cmdRepair` computes requested-category count and wires `repair.Options` hooks to emit command start/finish after confirmation. |
| `internal/cliargs/parse.go` | Add `logs` group/command metadata, help text/order, applicability matrix, `--dry-run` only on `logs.purge`, unsupported-flag hints, `--kind pacman-repo` pre-config exception parity with `cache.*`, operand preservation. |
| `internal/errs/errs.go` | Add `CodeLogsCorrupt = "logs.corrupt"` and map it to `FamilyRuntime` (exit `1`); existing codes/families unchanged. |
| `internal/repair/repair.go` | Add nil-safe `Options.OnExecutionStart func()` and `Options.OnExecutionFinish func(err error)`; invoke exactly once after accepted confirmation with outer finalizer semantics. |
| `internal/aurreview/store.go` | Add `SaveResult{Created bool}` and `SaveWithStatus(ctx, a) (*Approval, SaveResult, error)` in the same locked create/reload path; `Save` delegates and keeps its signature/behavior. |
| `internal/buildinfo/buildinfo.go` | Default `Version` and docs change from `0.3.0` to `0.4.0`. |
| `scripts/build-release.sh` | Untagged/no-override fallback changes from `0.3.0-dev` to `0.4.0-dev`; checksum flow unchanged. |
| `.github/workflows/ci.yml` | `PSCKU_VERSION: 0.4.0` and version grep expectations update to `0.4.0`. |

Files deliberately unchanged: `internal/paths` (reuse `Resolve`,
`CheckPrivateDirForUID`, `EnsurePrivateDirForUID`; read-only strict ancestor
validation lives in `logmanage` and mirrors the writer rule),
`internal/tty` (reuse `Environment.Confirm`; log-specific classification lives
in `internal/app/logs.go`), `go.mod`, `go.sum`, `docs/release/**`, `README.md`.

**Test files (from `logging-test-v0.4.md` §2.1)** — new:
`internal/logging/hardening_test.go`, `internal/logging/bounds_test.go`,
`internal/logging/privacy_canary_test.go`,
`internal/logging/contract_extra_test.go`;
`internal/logmanage/fixtures_test.go`, `limits_test.go`, `status_test.go`,
`show_test.go`, `validation_test.go`, `purge_test.go`, `security_test.go`,
`regression_test.go`, `concurrency_test.go`, `preview_external_test.go`,
`contract_extra_test.go`;
`internal/cliargs/logs_test.go`, `internal/cliargs/logs_contract_extra_test.go`;
`internal/app/logs_test.go`, `logs_consent_test.go`, `logs_privacy_test.go`,
`logs_contract_extra_test.go`, `logging_mutate_test.go`,
`logging_source_test.go`, `logging_aur_review_test.go`,
`logging_aur_build_test.go`, `logging_repair_test.go`,
`logging_integration_extra_test.go`;
`internal/e2e/logs_test.go`, `internal/e2e/logging_test.go`. Modified:
`internal/cliargs/parse_test.go`, `internal/logging/logging_test.go` and/or
`regression_test.go`, `internal/repair/repair_test.go`,
`internal/buildinfo/buildinfo_test.go`, `internal/e2e/cache_test.go`,
`internal/e2e/v02_contract_test.go`.

## 3. `internal/logging` API and hardening

### 3.1 Exported surface

Existing exported types, constants, and functions keep their names and
signatures: `Config`, `Rotation`, `Fields`, `Logger`, `Logger.Log/Info/Warn/
Error/Debug`, `New`, `Secret`, `Diagnostic`, `Sanitize`, `SanitizeDiagnostic`,
`RenderDiagnostic`, `DefaultLogDir`, `LogDirFromEnv`, `Level` constants,
`Component` constants, `Event` constants, `SchemaVersion`,
`RedactionVersion`, `MaxRecordBytes`, `MaxFieldBytes`, `MaxAttributes`,
`MaxArrayItems`, `FileName`, `AuditFileName`, and all marker constants.

Additive fields on `Config`:

```go
type Config struct {
    // ... existing fields unchanged ...

    // Euid optionally returns the expected owner UID for directory/file
    // checks. Nil uses os.Geteuid. Used consistently by New, rotation,
    // retention, lock open, and all opened-fd validation. Test seam only.
    Euid func() int

    // LockWait optionally shortens the bounded wait for acquiring a stream
    // lock. Zero uses MaxLockWait (500ms). Positive values are clamped to
    // MaxLockWait. Negative values fail New. Test seam only; production/app
    // always leave it zero.
    LockWait time.Duration
}
```

New exported constants (additive):

```go
const (
    MaxLockWait    = 500 * time.Millisecond
    MaxScanEntries = 1024
    MaxInputBytes  = 65536

    MaxOperationalBytes int64 = 1048576          // 1 MiB cap/default
    MaxOperationalFiles       = 5                // active + rotated cap/default
    MaxOperationalAge         = 336 * time.Hour  // 14 days cap/default
    MaxAuditBytes       int64 = 262144           // 256 KiB cap/default
    MaxAuditFiles             = 4                // active + rotated cap/default
    MaxAuditAge               = 2160 * time.Hour // 90 days cap/default
)
```

No new exported functions are added to `internal/logging`. The strict
validator in `internal/logging/validate.go` is package-private; `logmanage` has
an equivalent strict validator in its own package with the same closed
tables, and both are covered by mirrored fixture/table tests. Schema/table
changes MUST be applied to both packages in the same change.

Event allowlist extension (only these four rows change):

```go
EventTransactionStart:  fields(..., fieldResult, fieldErrorCode, fieldExitCode, fieldTargetCount, fieldDurationMS, fieldTargetNames)
EventTransactionFinish: fields(..., fieldResult, fieldErrorCode, fieldExitCode, fieldTargetCount, fieldDurationMS, fieldTargetNames)
EventBuildStart:        fields(..., fieldResult, fieldErrorCode, fieldExitCode, fieldDurationMS, fieldArtifactCount, fieldLogRetained, fieldPackageBase, fieldCommit)
EventBuildFinish:       fields(..., fieldResult, fieldErrorCode, fieldExitCode, fieldDurationMS, fieldArtifactCount, fieldLogRetained, fieldPackageBase, fieldCommit)
// command.start and command.finish already include fieldErrorCode; all other rows unchanged.
```

Validation/config resolution order in `New`:

1. `Disabled` returns a no-I/O disabled logger immediately (no path
   inspection/creation; existing behavior).
2. Validate level, app version, component, invocation ID (generate exactly one
   128-bit lowercase-hex ID when `InvocationID == ""`; validate non-empty IDs);
   resolve `Now` (nil -> `time.Now`).
3. Resolve `Euid` (nil -> `os.Geteuid`), validate `LockWait`:
   negative -> error; zero -> `MaxLockWait`; positive > `MaxLockWait` ->
   clamp; positive lower value honored. These values never alter
   `Disabled` or injected-writer behavior.
4. Normalize both rotations with hard caps: zero selects the default/cap,
   positive values above cap clamp to cap, positive below-cap values are
   honored, negative values fail. Defaults equal caps.
5. Injected-writer branch (`cfg.Writer != nil`): construct writer sinks exactly
   as today, including single shared sink/sequence when `AuditWriter == nil`;
   perform zero filesystem/dirfd/lock/fsync/permission work and return.
6. Filesystem branch: require non-empty absolute `Dir`; validate/create with
   the effective UID (never repair existing unsafe paths):
   - existing path chain MUST be real directories with no symlink/non-dir
     components; non-pscku ancestors reject group/world write bits unless
     sticky; `<state>/pscku` (immediate parent) and the logs directory itself
     MUST be real euid-owned `0700` directories with no
     `setuid`/`setgid`/`sticky` bits;
   - missing components (including the logs directory) are created one at a
     time `0700` via `paths.EnsurePrivateDirForUID`; existing unsafe components
     are refused without chmod/chown/repair;
   - no log or lock files are created until the first record write.

### 3.2 Filesystem writer hardening (`hardening.go`)

- The sink stores only `dir`, stream name, rotation policy, lock-wait, UID
  provider, and clock; all entry operations open the validated `LogsDir` with
  `O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`, `fstat`-verify the expected
  private directory/owner/mode/no-special-bits, and record `(dev, ino)`.
  Directory entry access is dirfd-relative (`openat`/`fstat`/`unlinkat`/
  `renameat`); no path-based `os.Remove`, `os.Rename`, `os.RemoveAll`, or
  `os.OpenFile` is used for log/rotation/lock entries.
- Opened file fds are validated immediately: regular, euid-owned, exact `0600`,
  `nlink == 1`, no special bits; content opens add `O_NONBLOCK`; symlinks,
  hardlinks, FIFOs, devices, directories, wrong owner/mode, and special bits
  fail closed with fixed bounded errors. New files are created
  `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`, then `Fchmod(0600)` to defeat umask,
  then `fstat` verified.
- Lock sidecars (`<name>.lock`) are persistent. Existing sidecars are opened
  `O_RDWR|O_NOFOLLOW|O_CLOEXEC`, validated, and locked; missing sidecars are
  created only for a record write. A newly created lock sidecar is NEVER
  unlinked on chmod/fstat/lock/write/rotation failure. Lock acquisition polls
  nonblocking `flock(LOCK_EX|LOCK_NB)` within the effective `LockWait` using
  real elapsed time (not the injected record clock), retrying `EINTR`; busy or
  error returns a fixed bounded error after closing the fd. A timeout drops only
  that record.
- Retention/rotation scan is bounded to `MaxScanEntries = 1024` named entries
  (excluding `.`/`..`) using a bounded directory stream (at most 1025 raw
  named dirents read to detect overflow). Over-limit fails the record
  non-fatally with no log/rotation mutation. A bounded preflight scan runs
  before creating a missing lock sidecar; the scan is repeated under the lock,
  where a sidecar created by this attempt may remain. Unknown/noncanonical
  names are ignored and never validated, opened, renamed, unlinked, or counted.
- Rotation/retention recognize only exact active names and canonical `.<N>`
  rotations (`^[1-9][0-9]{0,17}$`), compare numeric indices numerically, and
  validate every rotation source/destination and retention target before any
  mutation. All renames/unlinks are dirfd-relative on canonical names; lock
  sidecars are never treated as rotations or content.
- Trailing-record validation: before appending to an existing non-empty active
  file, under the lock read at most `MaxRecordBytes+2` tail bytes from the
  opened/validated active fd and strictly validate the trailing line with the
  same closed validator used for emit conformance (`internal/logging/validate.go`):
  newline-terminated, non-blank, `<= MaxRecordBytes` including newline, valid
  UTF-8/no BOM, no forbidden raw/decoded controls, compact JSON object with no
  duplicate/unknown fields, valid enums/regexes/ranges, `<= MaxAttributes`, and
  valid `seq`. Any failure omits the record with no file mutation. Empty or
  absent active file starts at `seq=1`; next `seq` is trailing `seq + 1`
  (overflow rejected). Earlier lines are not rescanned.
- Write sequence: build record -> emit conformance validation -> check record
  fits `MaxBytes` -> if rotation needed, validate all targets and rotate under
  the lock (numeric shifts, canonical names only, fsync dirfd) -> write one
  complete line plus `\n` to active fd -> `fsync` log file fd -> close. A record
  larger than the rotation `MaxBytes` is rejected without writing/truncating.
  Any fsync error is returned consistently as a fixed bounded error; no retry
  or rollback (already-written bytes/mutations may remain).
- Every record serialized by `buildRecord` passes the strict emit conformance
  gate before either filesystem or injected-writer sinks see it; failure omits
  the record and writes nothing. This applies to existing events/tests too.

### 3.3 Sanitizer and bounds changes (`logging.go`)

- Before any sanitizer regex, raw string inputs are bounded to
  `MaxInputBytes = 65536` bytes. Over-limit regex-constrained fields are
  omitted/failed closed rather than emitted with `[TRUNCATED]`. Ordinary
  below-limit `Sanitize` behavior, invalid-UTF-8 marker replacement, and
  clipping to `MaxFieldBytes` with `[TRUNCATED]` remain for non-regex fields.
- `target_names` accepts at most `MaxArrayItems = 16` raw items; an array with
  more than 16 items is rejected as a whole (`nil`) without scanning past the
  first 16. Each item is bounded/clipped to field limits and regex-validated;
  invalid items are dropped so output is nil or 1..16 valid names.
- Control stripping removes C0 (CR/LF/TAB mapped to space), DEL, C1,
  U+2028/U+2029, and all Unicode bidi/format controls in general category `Cf`
  (including at least U+061C, U+200E, U+200F, U+202A..U+202E,
  U+2066..U+2069). ANSI escape stripping and existing markers remain.
- `URLOrigin` and `Path` are pre-bounded to `MaxInputBytes`/`MaxFieldBytes`
  before regex checks; nonmatching/over-limit values fail closed to
  `<custom-source>` / `<REDACTED_PATH>`; regex fields never contain
  `[TRUNCATED]`. Defense-in-depth regex validation runs after sanitization
  before emission.

### 3.4 Log routing and levels (unchanged mechanism)

`Logger.Log` continues to route audit-classified events to the audit sink and
all others to the operational sink; the integration only emits
`approval.changed` on audit. `Info`/`Warn` are used by the app wrapper per
event outcome; `--quiet` never affects persistent logging because the app
configures `Level: ""`, `Quiet: false`. Disabled loggers and injected writers
remain zero-filesystem-I/O and opaque; the app wrapper never reads unexported
`Logger` fields.

## 4. `internal/logmanage` API

### 4.1 Constants, limits, and options

```go
package logmanage

const (
    MaxScanEntries          = 1024
    MaxShowRecords          = 512
    MaxShowBytes      int64 = 8388608
    MaxRecordBytes    int64 = 16384
    PurgeMaxRevalidateBytes int64 = 67108864
    DefaultLockWait          = 2000 * time.Millisecond // exported alias LockWait below
    LockWait                 = 2000 * time.Millisecond

    SatUint53 int64 = 9007199254740992 // 2^53 saturation bound
)

// Limits carries fixed defaults plus optional test-only lower limits/seams.
// Zero or negative numeric values resolve to the fixed defaults; positive
// values below the default are honored for tests; values above the fixed
// default are clamped to the default. It is never populated from config, CLI,
// or environment.
type Limits struct {
    MaxScanEntries          int
    MaxShowRecords          int
    MaxShowBytes            int64
    MaxRecordBytes          int64
    PurgeMaxRevalidateBytes int64
    LockWait                time.Duration
    FSOps                   *cache.FSOps // nil -> cache.DefaultFSOps()
    Euid                    func() int   // nil -> os.Geteuid
}

// Options is the resolved option bundle for the additive real-purge
// stream-lock helper. Zero fields resolve to production defaults. All fields
// are exported because real-purge lock behavior is a package seam; Options is
// never serialized and carries no JSON tags.
type Options struct {
    Euid     func() int
    FSOps    *cache.FSOps
    LockWait time.Duration
}

// LockOptions resolves l into the lock-helper option bundle without mutating l.
func (l Limits) LockOptions() Options
```

Resolution rules: nil `context.Context` is treated as `context.Background()`;
nil `FSOps` resolves to `cache.DefaultFSOps()` without mutating a caller
value; nil `Euid` resolves to `os.Geteuid`; positive lower test limits are
honored; zero/negative limits resolve to defaults; positive values above
defaults clamp to defaults. Empty, relative, or NUL/control-containing
`logsDir` returns typed `environment.state_unavailable` with
`operation` set and `reason:"logs_unavailable"` before any filesystem call.
No API panics on nil preview/context/FSOps/Euid/limits.

### 4.2 Exported API signatures

```go
func Status(ctx context.Context, logsDir string, lim Limits) (StatusReport, error)
func Show(ctx context.Context, logsDir string, lim Limits) (ShowReport, error)
func PreviewPurge(ctx context.Context, logsDir string, lim Limits) (PurgePreview, error)
func Purge(ctx context.Context, logsDir string, lim Limits, preview *PurgePreview) (PurgeReport, error)
```

All functions return `*logmanage.Error` as `error` on non-nil failure. On any
error, partial report data is not returned to the app (app emits `data:null`).
Absent logs directory is success for `Status`, `Show`, and `PreviewPurge` with
`Exists:false` and zero counts; real `Purge` validates the preview and returns
`Exists:false` all-zero success if the directory remains absent.

### 4.3 Types, field names, and JSON tags

```go
// Stream is a closed log stream identifier.
type Stream string

const (
    StreamOperational Stream = "operational"
    StreamAudit       Stream = "audit"
)

func (s Stream) String() string // returns string(s)

// StatusReport is the exact logs.status data object.
type StatusReport struct {
    Exists         bool          `json:"exists"`
    Truncated      bool          `json:"truncated"`
    ScannedEntries int           `json:"scanned_entries"`
    ScanLimit      int           `json:"scan_limit"`
    UnknownEntries int           `json:"unknown_entries"`
    Streams        StreamsStatus `json:"streams"`
}

type StreamsStatus struct {
    Operational StreamStatus `json:"operational"`
    Audit       StreamStatus `json:"audit"`
}

type StreamStatus struct {
    ActiveExists bool  `json:"active_exists"`
    ActiveBytes  int64 `json:"active_bytes"`
    RotatedFiles int   `json:"rotated_files"`
    RotatedBytes int64 `json:"rotated_bytes"`
    TotalBytes   int64 `json:"total_bytes"`
    LockExists   bool  `json:"lock_exists"`
}

// ShowReport is the exact logs.show data object. Records is always non-nil
// (`[]` when empty).
type ShowReport struct {
    Exists          bool     `json:"exists"`
    Truncated       bool     `json:"truncated"`
    ScannedEntries  int      `json:"scanned_entries"`
    ScanLimit       int      `json:"scan_limit"`
    MaxRecords      int      `json:"max_records"`
    MaxBytes        int64    `json:"max_bytes"`
    ReturnedRecords int      `json:"returned_records"`
    ReturnedBytes   int64    `json:"returned_bytes"`
    UnknownEntries  int      `json:"unknown_entries"`
    Records         []Record `json:"records"`
}

// Record is one validated record entry in deterministic order.
type Record struct {
    Stream Stream  `json:"stream"`
    File   string  `json:"file"`   // recognized canonical basename only
    Line   int     `json:"line"`   // 1-based line number in that file
    Record Payload `json:"record"`
}

// Payload is the closed canonical validated record. Field order matches
// logging.outputRecord exactly; the reserved legacy path field is absent.
type Payload struct {
    SchemaVersion string `json:"schema_version"`
    TS            string `json:"ts"`
    Level         string `json:"level"`
    Event         string `json:"event"`
    AppVersion    string `json:"app_version"`
    Component     string `json:"component"`
    InvocationID  string `json:"invocation_id,omitempty"`
    Seq           uint64 `json:"seq"`

    Mode             string   `json:"mode,omitempty"`
    Profile          string   `json:"profile,omitempty"`
    Operation        string   `json:"operation,omitempty"`
    Result           string   `json:"result,omitempty"`
    ErrorCode        string   `json:"error_code,omitempty"`
    DurationMS       *int64   `json:"duration_ms,omitempty"`
    ExitCode         *int     `json:"exit_code,omitempty"`
    TargetCount      *int     `json:"target_count,omitempty"`
    Requested        *int     `json:"requested,omitempty"`
    Resolved         *int     `json:"resolved,omitempty"`
    Skipped          *int     `json:"skipped,omitempty"`
    SourceKind       string   `json:"source_kind,omitempty"`
    SourceClass      string   `json:"source_class,omitempty"`
    SourceID         string   `json:"source_id,omitempty"`
    Sandbox          string   `json:"sandbox,omitempty"`
    Backend          string   `json:"backend,omitempty"`
    ArtifactCount    *int     `json:"artifact_count,omitempty"`
    LogRetained      *bool    `json:"log_retained,omitempty"`
    URLOrigin        string   `json:"url_origin,omitempty"`
    Action           string   `json:"action,omitempty"`
    ApprovalKind     string   `json:"approval_kind,omitempty"`
    ApprovalID       string   `json:"approval_id,omitempty"`
    Purpose          string   `json:"purpose,omitempty"`
    PolicyVersion    string   `json:"policy_version,omitempty"`
    Scope            string   `json:"scope,omitempty"`
    DestinationClass string   `json:"destination_class,omitempty"`
    ByteCount        *int64   `json:"byte_count,omitempty"`
    Category         string   `json:"category,omitempty"`
    RecordCount      *int     `json:"record_count,omitempty"`
    Commit           string   `json:"commit,omitempty"`
    PackageBase      string   `json:"package_base,omitempty"`
    ArtifactSHA256   string   `json:"artifact_sha256,omitempty"`
    OverrideKind     string   `json:"override_kind,omitempty"`
    DroppedCount     *int     `json:"dropped_count,omitempty"`
    TargetNames      []string `json:"target_names,omitempty"`

    RedactionVersion string `json:"redaction_version"`
}

// PurgeSummary is the exact nested summary object for dry-run and real purge.
type PurgeSummary struct {
    OperationalFiles        int64 `json:"operational_files"`
    OperationalBytes        int64 `json:"operational_bytes"`
    AuditFiles              int64 `json:"audit_files"`
    AuditBytes              int64 `json:"audit_bytes"`
    TotalFiles              int64 `json:"total_files"`
    TotalBytes              int64 `json:"total_bytes"`
    VanishedFiles           int64 `json:"vanished_files"`
    VanishedBytes           int64 `json:"vanished_bytes"`
    UnknownEntriesPreserved int64 `json:"unknown_entries_preserved"`
    LocksCreated            int   `json:"locks_created"`
}

// PurgeReport is the logs.purge data object (dry-run predicted or real actual).
type PurgeReport struct {
    DryRun  bool         `json:"dry_run"`
    Exists  bool         `json:"exists"`
    Summary PurgeSummary `json:"summary"`
}

// PurgePreview is opaque outside logmanage. Exported fields are for rendering
// only; execution uses only unexported state. A value copy is valid; a
// zero/forged/foreign value has state == nil or mismatched state.logsDir and is
// rejected by Purge as cancelled/plan_changed before locks/creates/unlinks.
type PurgePreview struct {
    Exists  bool
    Summary PurgeSummary
    state   *previewState // unexported: logsDir, dirDev, dirIno, leaf plan, lock snapshots, valid marker
}
```

`PurgePreview` plan items, directory identity, lock snapshots, and validity
marker are unexported and cannot be constructed or mutated outside
`logmanage`. Mutating exported `Exists`/`Summary` fields never changes the
executed plan; `Purge` builds its returned report from unexported plan
execution.

### 4.4 Typed error

```go
// Error is a bounded typed lifecycle failure. It never contains raw log
// content, paths, causes, or secrets in its text; Err is for errors.Is/As only.
type Error struct {
    Code      string // canonical CLI code: logs.corrupt, environment.*, io.error, cancelled
    Operation string // logs.status | logs.show | logs.purge
    Reason    string // closed reason when contracted ("" where none)
    Stream    Stream // record-level only; empty for directory/budget/null shapes
    File      string // recognized canonical basename only; record-level only
    Line      int    // 1-based line; record-level only
    WaitMS    int    // lock_busy effective wait in milliseconds
    Err       error  // cause for errors.Is/As only; never rendered
}

func (e *Error) Error() string        // bounded code/operation/reason text only
func (e *Error) Unwrap() error        // returns e.Err
func (e *Error) Details() map[string]any
```

`Details()` returns exactly the contract object for the typed fields:

| Code | Details object |
| --- | --- |
| `environment.state_unavailable` | `{"operation":<op>,"reason":"logs_unavailable"}` |
| `environment.permission` | `{"operation":<op>,"reason":"logs_dir_unsafe"\|"entry_unsafe"\|"lock_unsafe"}` |
| `environment.lock_busy` | `{"operation":"logs.purge","reason":"lock_busy","wait_ms":<WaitMS>}` |
| `logs.corrupt` record-level (non-empty Stream/File, Line>=1) | `{"operation":"logs.show","stream":"operational"\|"audit","file":"<canonical basename>","line":<n>,"reason":"<record reason>"}` |
| `logs.corrupt` directory/budget-level | `{"operation":"logs.show"\|"logs.purge","stream":nil,"file":nil,"line":0,"reason":"scan_limit"\|"revalidate_limit"}` |
| `io.error` | `{"operation":<op>}` |
| `cancelled` | `{"operation":<op>,"reason":"context_cancelled"\|"plan_changed"}` |

Record-level closed reasons: `record_too_large`, `unterminated_record`,
`blank_line`, `invalid_utf8`, `control_character`, `invalid_json`,
`duplicate_key`, `not_object`, `trailing_data`, `missing_field`,
`unknown_field`, `wrong_type`, `invalid_value`, `field_too_large`,
`too_many_attributes`. Directory/budget reasons: `scan_limit` (show and
purge), `revalidate_limit` (purge preview only). `logs.status` never returns
`logs.corrupt`.

### 4.5 `cache.FSOps` additive seam

`internal/cache/fsops.go` gains optional fields (zero values defaulted):

```go
type FSOps struct {
    // existing OpenAt, Write, Fchmod, Fstat, Fsync, FsyncDir, Close,
    // RenameAt, UnlinkAt, Random, Trace unchanged ...

    Read       func(fd int, p []byte) (int, error)
    ReadDirent func(fd int, buf []byte) (int, error)
    Flock      func(fd int, how int) error
    Lstat      func(path string) (os.FileInfo, error)
}
```

`DefaultFSOps` supplies real implementations (EINTR-retrying for Read/
ReadDirent/Flock; `os.Lstat` for Lstat); `resolveFSOps` fills nil fields.
`logmanage`'s `fsRunner` routes every filesystem operation it performs through
resolved `FSOps`: ancestor lstat, dirfd open/fstat/close, bounded ReadDirent
scanning, content Read/hash, entries OpenAt/Fstat, lock sidecar OpenAt/Fchmod/
Flock/Close, and UnlinkAt. Trace labels use bounded labels such as `logs`,
`ancestor`, canonical basenames, and `operational`/`audit`; never absolute
host paths. Existing cache/cachemanage routing and behavior are unchanged.

### 4.6 `logmanage` lifecycle behavior

**Layout and scan (`layout.go`).** Every operation validates `logsDir` as a
clean absolute path. Ancestor validation inspects every existing component
from `/` to `LogsDir` without following symlinks: all must be real
directories; non-pscku ancestors reject group/world write bits unless sticky;
`<state>/pscku` (immediate parent), if present, and the final `LogsDir` MUST be
real euid-owned exact `0700` directories with no special bits. Missing
component with no unsafe existing prefix means absence (success, no creation).
Unsafe layouts fail `environment.permission` (`logs_dir_unsafe`). An existing
`LogsDir` is opened read-only with `O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`,
verified via `fstat`, and its `(dev, ino)` identity is retained.

Directory enumeration is streaming and bounded: named entries (`.`/`..`
ignored) are read through `ReadDirent`; at most `MaxScanEntries+1 = 1025`
named raw dirents are read. If a 1025th named entry is observed the directory
is truncated and no further entries are read. At most 1024 examined names are
sorted by basename byte order before classification. Exact classification:

| Basename pattern | Kind | Purge / show rule |
| --- | --- | --- |
| `pscku.log` | operational active log | planned leaf / shown |
| `pscku.log.<N>`, `N` matching `^[1-9][0-9]{0,17}$` | operational rotation (`.999` canonical) | planned leaf / shown |
| `pscku.log.lock` | operational lock sidecar | validated metadata only, preserved, never read as log/unlinked |
| `pscku-audit.log` | audit active log | planned leaf / shown |
| `pscku-audit.log.<N>` | audit rotation | planned leaf / shown |
| `pscku-audit.log.lock` | audit lock sidecar | validated metadata only, preserved, never read as log/unlinked |
| everything else | unknown entry | counted only; never statted/opened/validated/followed/modified |

Recognized entries are metadata-checked via dirfd-relative `O_PATH|O_NOFOLLOW`
open + `fstat` (no content read in status): regular file, euid owner, exact
`0600`, `nlink == 1`, no `setuid`/`setgid`/`sticky`. Failure maps
`environment.permission` with `entry_unsafe` (log) or `lock_unsafe` (lock).
Scan overflow: `Status` succeeds with `Truncated:true` and lower-bound counts
over the first 1024 sorted names; `Show` and `PreviewPurge`/`Purge` fail
`logs.corrupt` (`scan_limit`) with directory-level details before content
reads/preview/removal.

**`Status`.** Metadata-only: opens read-only `LogsDir` (if present), scans,
and counts metadata only. It never opens recognized files for content, never
hashes/parses, never reports `logs.corrupt`, and never locks/writes. Byte sums
saturate at `2^53`; active/rotation bytes and `lock_exists` per stream follow
the contract. Context cancellation during scan returns `cancelled` /
`context_cancelled` with operation `logs.status`.

**`Show`.** Deterministic order: operational stream then audit; within each
stream canonical rotations in descending numeric suffix order, then active
base file last; lines ascending from `1`. Each recognized log file is opened
dirfd-relative `O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`, `fstat`-revalidated
against the scan snapshot (identity, type, mode, owner, nlink, size), and read
over exactly its snapshot size. A missing/raced file, read error, short read,
or early EOF maps `io.error`; unsafe identity/type maps
`environment.permission`/`entry_unsafe`; cancellation maps `cancelled` /
`context_cancelled`.

Strict validation per line, in contract order:

1. Read line up to `MaxRecordBytes+1` bytes including `\n`; length including
   newline > `MaxRecordBytes` -> `record_too_large` (also for bounded
   lookahead lines before the stopping point).
2. Non-empty final line without terminating `\n` -> `unterminated_record`;
   zero-length line (`\n` only) -> `blank_line`.
3. Raw bytes valid UTF-8, no BOM -> else `invalid_utf8`; raw C0 other than
   `\n`, DEL, C1, U+2028/U+2029, or Unicode `Cf` (including U+061C, U+200E,
   U+200F, U+202A..U+202E, U+2066..U+2069) -> `control_character`.
4. Strict JSON parse with no leading/trailing/embedded whitespace around one
   compact object: syntax/whitespace -> `invalid_json`; duplicate keys at any
   level -> `duplicate_key`; non-object top level -> `not_object`; trailing
   tokens/whitespace -> `trailing_data`.
5. Closed JSON typing: null never accepted -> `wrong_type`; unpaired
   surrogates/invalid escapes -> `invalid_value`.
6. Closed keys: required common `schema_version`, `ts`, `level`, `event`,
   `app_version`, `component`, `seq`, `redaction_version`; optional common
   `invocation_id`; event-specific keys only per the revised event catalog
   (including `error_code` on `command.*`, `transaction.*`, `build.*`,
   `config.load`, source/repo events, security/telemetry/logging events as
   listed in `logs-cli-v0.4.md` §5.2). Missing required -> `missing_field`;
   other key -> `unknown_field` (including reserved `path`).
7. Validate common/event field rules, enums, regexes, timestamp calendar,
   numeric ranges (no fraction/exponent), bools; violations -> `wrong_type` or
   `invalid_value`; decoded string > `MaxFieldBytes` -> `field_too_large`;
   forbidden decoded controls/Cf -> `invalid_value`; `target_names` must be a
   JSON array of 1..16 valid strings per catalog.
8. Event-specific attribute count bound `MaxAttributes = 16` enforced as
   `too_many_attributes`.

Any invalid record fails closed on the first invalid record in deterministic
order: `ok:false`, `data:null`, `logs.corrupt`, record-level details, no
partial records. Raw rejected content/decoded invalid values/paths are never
emitted.

Show limits: after 512 returned records stop immediately with `Truncated`
true if unread snapshot bytes remain in the current or any later recognized
non-empty file; no 513th-line read. Byte limit: returned bytes sum raw source
line lengths including `\n`; only one bounded lookahead of at most
`MaxRecordBytes+1` bytes may test next-line fit/oversize; total source read is
at most `MaxShowBytes+MaxRecordBytes+1`. Exceeding `MaxShowBytes` stops with
`Truncated:true` without validating/returning that line; end-of-data with no
remaining bytes leaves `Truncated:false`. Corruption beyond the stop point is
not detected (documented limitation). Absent directory returns `Exists:false`,
`Records: []`.

**`PreviewPurge`.** Read-only zero-write preflight with no locks. Validates
layout, scans within `MaxScanEntries` (overflow -> `logs.corrupt`/
`scan_limit` with null details), validates recognized metadata (lock
sidecars metadata only), and plans every recognized active and canonical
rotation leaf for both streams regardless of JSONL content. Plan order is
deterministic (operational then audit, descending canonical rotations then
active). For each planned leaf it opens dirfd-relative
`O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`, revalidates identity/metadata/
snapshot size, streams SHA-256 over exactly snapshot bytes via `FSOps.Read`,
and records leaf stream/basename/dev/ino/type/mode/owner/nlink/size/digest.
Preview budget `<= PurgeMaxRevalidateBytes` (64 MiB total, checked/
saturating); any single leaf > 64 MiB or total exceed -> `logs.corrupt`
reason `revalidate_limit` with directory/budget null details before output.
Drift/vanished before output -> `cancelled` / `plan_changed`; read errors ->
`io.error`; unsafe -> `environment.permission`; cancellation -> `cancelled` /
`context_cancelled`. Stores LogsDir `(dev, ino)`, leaf plan, existing lock
snapshots, unknown count, and a private valid marker in `previewState`;
returns exported `Exists`/predicted `Summary` (vanished and locks-created
zero).

**`Purge`.** Real confirmed execution using only the opaque preview state:

1. Validate preview: nil, zero (`state == nil`), foreign (different cleaned
   `logsDir`), or invalid -> `cancelled` / `plan_changed` before locks/creates/
   unlinks. Exported summary mutations are ignored.
2. Revalidate `LogsDir` state against the plan: absent-preview still absent ->
   success `Exists:false` all zeros (no locks/creation); absent-preview now
   exists safely -> `cancelled`/`plan_changed`; present-preview now absent ->
   success `Exists:false` all zeros (not vanished counts); present-preview
   directory identity changed/replaced -> `cancelled`/`plan_changed`; any
   unsafe layout -> `environment.permission`/`logs_dir_unsafe`.
3. Acquire both stream locks with `AcquireStreamLocks` through the validated
   dirfd in fixed order operational then audit, one aggregate `LockWait`
   deadline (default 2000ms, lower injected honored). Existing sidecars are
   opened/validated/acquired; missing sidecars created only here with
   dirfd-relative `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`, `Fchmod(0600)`,
   `fstat` verified (regular, euid owner, `0600`, nlink 1, no special bits,
   expected dir-relative dev). Created count `0..2` returned; created sidecars
   persist even on later failure/cancel. Lock sidecars created by this
   invocation are expected/validated state, not "new recognized log" drift,
   during the under-lock rescan. Context cancellation has precedence and
   releases acquired locks -> `cancelled`/`context_cancelled`; aggregate
   deadline expiry -> `environment.lock_busy` with `wait_ms = effective
   LockWait`; unsafe/fake/replaced -> `environment.permission`/`lock_unsafe`.
   Any acquired lock is released in reverse order (audit then operational) on
   failure/cancel; never unlinked.
4. Under both locks revalidate before first unlink: re-open/verify logs dirfd
   identity against plan; re-scan entries bounded (overflow/mismatch/new
   recognized log/planned leaf identity/type/mode/owner/nlink/size drift ->
   `cancelled`/`plan_changed` with zero unlinks; both locks released, created
   lock sidecars remain). New unknown entries are ignored; planned leaf
   confirmed absent is skipped and counted vanished. Unsafe layout/entry/lock ->
   `environment.permission` with corresponding reason.
5. Per remaining leaf immediately before unlink: dirfd-relative open
   `O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`; `fstat` checks regular,
   euid-owned, exact `0600`, nlink 1, no special bits, and identity/size match
   preview snapshot; stream SHA-256 over exactly snapshot bytes and compare
   digest. Under-lock revalidation has an independent 64 MiB hash budget
   (`<= PurgeMaxRevalidateBytes`, checked/saturating); budget exhaustion stops
   further unlinks and returns `cancelled`/`plan_changed` (zero unlinks if
   before first, honest partial progress if after). ENOENT confirmed vanished
   -> skip and add to vanished counts. Drift/digest mismatch -> stop further
   unlinks; before first unlink `cancelled`/`plan_changed` with zero unlinks;
   after partial progress `cancelled`/`plan_changed`, never success. Unsafe
   layout/entry/lock -> `environment.permission`, stop further unlinks.
   Open/read/stat errors -> `io.error`, stop further unlinks.
6. Unlink only the validated planned leaf basename via dirfd-relative
   `UnlinkAt(dirfd, basename, 0)`; ENOENT during unlink -> vanished; other
   unlink errors -> `io.error` stop further unlinks. Increment actual stream
   counts/bytes only on successful unlink; compute totals with checked/
   saturating arithmetic. After unlink(s), fsync the validated `LogsDir`
   directory fd via `FSOps.FsyncDir` after every unlink or after each batch
   (`logs-cli-v0.4.md` §5.3.3 item 5); an fsync failure maps `io.error`
   (exit `1`, operation `logs.purge`), stops further unlinks, and is never
   reported as success.
7. Release locks reverse order; lock files remain. Return success
   `PurgeReport{DryRun:false, Exists:true, Summary: actual}` only when every
   planned leaf was removed or confirmed vanished and no drift/error occurred.
   Partial progress on mid-execution failure is never reported as success;
   retry is idempotent.

### 4.7 Additive stream-lock helper (`locks.go`)

```go
// LockState exposes one acquired lock's validated identity state. No JSON tags.
type LockState struct {
    Stream  Stream
    Dev     uint64
    Ino     uint64
    UID     uint32
    Created bool
}

// StreamLocks holds the two acquired exclusive stream locks and their fds.
type StreamLocks struct {
    // unexported: dirFD, operational/audit acquired lock fd + identity, created count, released flag
}

// AcquireStreamLocks acquires operational then audit sidecar locks through the
// validated logs dirfd using one aggregate bounded deadline.
func AcquireStreamLocks(ctx context.Context, logsDirFD int, opts Options) (*StreamLocks, *Error)

func (s *StreamLocks) Created() int
func (s *StreamLocks) States() []LockState // operational then audit acquisition order
func (s *StreamLocks) Release()            // unlocks/closes audit then operational; never unlinks
```

Behavior: validates/resolves `Options`; checks context before each attempt and
between poll sleeps; acquires nonblocking `flock(LOCK_EX|LOCK_NB)` polling
within one aggregate deadline; cancellation has precedence over timeout.
Created sidecars remain on every failure; release never unlinks. Nil-safe
`Release`. Test-only unexported package clock/sleep hooks (`nowFn`, `sleepFn`)
allow deterministic wait tests without wall sleeps; same-package tests may
replace them and inject `FSOps.Flock`.

## 5. `internal/app` integration API

### 5.1 `Deps` additions and lazy session

```go
// Additive Deps fields (zero values preserve production behavior).
type Deps struct {
    // ... existing fields unchanged ...

    // NewLogger optionally constructs the per-invocation logger. Nil uses
    // logging.New. Called lazily at most once per App.Run after eligibility.
    NewLogger func(logging.Config) (*logging.Logger, error)

    // AppVersion optionally overrides buildinfo.VersionString for log records.
    AppVersion string

    // InvocationID is passed verbatim in logging.Config; empty lets
    // logging.New generate one fresh 128-bit hex ID per logger/session.
    InvocationID string

    // LogLimits is the optional logmanage limit/fault seam (mirrors CacheLimits).
    LogLimits logmanage.Limits

    // Existing seams Euid, Now, LookupEnv, Lstat, ReadDir, TTY, Stdin/Stdout/
    // Stderr, StdinFile/StderrFile remain the app-level test seams.
}
```

`App.New` keeps defaulting nil `Euid` to `os.Geteuid` and nil `Now` to
`time.Now` as today. `App` gains `logLimits()` helper copying `Deps.LogLimits`
and filling `Euid` from `Deps.Euid` when `LogLimits.Euid == nil` (never from
config/CLI/env).

`invocation` gains an unexported `log *logSession`; every `App.Run` creates
one `invocation`, so log sessions are per-run and never shared across runs.
`logSession` fields:

```go
type logSession struct {
    app      *App
    inv      *invocation
    init     bool
    inactive bool
    lg       *logging.Logger
}
```

`func (inv *invocation) logSession() *logSession` lazily allocates the wrapper
without calling the factory. `func (s *logSession) ensure() *logging.Logger`:

- returns nil if `s == nil`, `s.inactive`, or the eligibility gate fails:
  `s.app.deps.Euid() == 0`, `!s.inv.p.StateAvailable`, `s.inv.p.LogsDir == ""`,
  or the resolved `LogsDir` is not consistent with the paths result
  (`filepath.Dir(s.inv.p.LogFile) != s.inv.p.LogsDir` or audit mismatch); no
  factory call and no path access occurs on this gate;
- otherwise on first call (`init` set true) builds and calls the factory
  (nil -> `logging.New`) exactly once with:

```go
logging.Config{
    Dir:          inv.p.LogsDir,
    Component:    logging.ComponentCLI,
    AppVersion:   resolvedAppVersion, // Deps.AppVersion if non-empty else buildinfo.VersionString()
    InvocationID: a.deps.InvocationID, // verbatim; empty -> generated once by logging.New
    Now:          a.now,
    Euid:         a.deps.Euid,
    Operational:  logging.Rotation{},
    Audit:        logging.Rotation{},
    Level:        "",
    Quiet:        false,
    Disabled:     false,
    LockWait:     0,
}
```

- on factory error or nil logger sets `inactive = true` and returns nil; never
  retries, falls back, warns, or logs its own failure;
- returns the same logger for every event in that `App.Run`; never reads
  unexported `Logger` fields; a factory-returned `Disabled` logger remains
  opaque and its exported methods are zero-I/O no-ops.

### 5.2 Typed wrapper API (`logging_session.go`)

Only the wrapper projects events; call sites MUST NOT construct
`logging.Fields` or pass arbitrary maps. Methods return nothing; failures are
swallowed. Each method validates its typed arguments/results before calling
the logger once (`Info` or `Warn`), sets only the contract fields for that
event, and drops the record silently if a projection would violate
allowlists/closed tokens/ranges. `TargetNames`, `SourceID`, `URLOrigin`,
`Path`, and `Err` are never set; `PackageBase`/`Commit` are set only by
`buildStart`, `buildFinish`, and `approvalChanged`. No method accepts raw error
text, secrets, or arbitrary fields.

```go
func (s *logSession) commandStart(operation string, targetCount int)
func (s *logSession) commandFinish(operation string, targetCount int, result, errorCode string, durationMS *int64)
func (s *logSession) transactionStart(operation string, targetCount int)
func (s *logSession) transactionFinish(operation string, targetCount int, result, errorCode string, durationMS *int64, exitCode *int)
func (s *logSession) buildStart(pkgbase, commit string)
func (s *logSession) buildFinish(pkgbase, commit, result, errorCode string, durationMS *int64, exitCode *int, artifactCount *int)
func (s *logSession) approvalChanged(action, approvalKind, approvalID, pkgbase, commit string)
```

Projection rules:

- Closed operations for `command.*`/`transaction.*`: `install`, `remove`,
  `upgrade`, `source.add`, `source.remove`, `source.enable`, `source.disable`,
  `repair` (validate before emission; invalid drops record).
- `result` is omitted on starts; on finishes it must be `success`, `failure`,
  or `cancelled`. `error_code` is omitted on starts and on success; on
  failure/cancel it must be non-empty matching the canonical code token
  grammar, else the record is dropped. `durationMS` nil or negative -> field
  omitted; caller computes negative elapsed as nil. Level is `Info` for start
  and success, `Warn` for failure/cancelled finish.
- `commandStart`: `EventCommandStart`, `Fields{Operation, TargetCount}`.
- `commandFinish`: `EventCommandFinish`, fields `Operation`, `TargetCount`,
  `Result`, `ErrorCode` (failure/cancel only), `DurationMS`; no `ExitCode` or
  backend/sandbox/package/commit fields.
- `transactionStart`: `EventTransactionStart`, fields `Operation`,
  `Backend:"pacman"`, `TargetCount`; `target_names` left nil.
- `transactionFinish`: `EventTransactionFinish`, fields `Operation`,
  `Backend:"pacman"`, `TargetCount`, `Result`, `ErrorCode`, `DurationMS`,
  `ExitCode` (negative pointer dropped defensively); `target_names` nil.
- `buildStart`: validate non-empty `pkgbase`/`commit` (40/64 lowercase hex
  commit; package token regex) and emit `EventBuildStart`,
  `Fields{Sandbox:"bwrap", PackageBase, Commit}` only.
- `buildFinish`: emit `EventBuildFinish` with `Sandbox:"bwrap"`,
  `PackageBase`, `Commit`, `Result`, `ErrorCode` (failure/cancel only),
  `DurationMS`, `ExitCode` (negative omitted), `ArtifactCount` only when
  `result == "success"` (require non-nil and `>= 1`, else drop), and
  `LogRetained` pointer to `false` always. No other fields.
- `approvalChanged`: require `action == "approve"`,
  `approvalKind == "aur_review"`, valid `approvalID` (64 lowercase hex from
  `aurreview.ApprovalKey`), `pkgbase`, `commit`; emit `EventApprovalChanged`
  at `Info` (logging routes it to audit sink); no command/transaction event.

Helper semantics shared by call sites:

```go
// elapsedMS returns nil when end is before start, otherwise milliseconds.
func elapsedMS(start, end time.Time) *int64

// classifyFinishResult maps a final error using the existing mapError path:
// nil -> ("success",""); mapped canonical "cancelled" -> ("cancelled","cancelled");
// other mapped code -> ("failure", code); fallback code runtime.error.
func classifyFinishResult(err error) (result, errorCode string)

// includeExitCode applies contract rules for helper/build child statuses.
func includeExitCode(exit int, runErr error) *int
```

`elapsedMS` yields `0` for zero elapsed and omits negative (backward clock)
durations. Start-event logging time is excluded by capturing `started` only
after start emission; end is captured before finish emission.

### 5.3 `logs.*` app routing (`app.go`, `logs.go`)

`App.Run` adds a dedicated `logs.*` branch before config loading and before
the generic paths resolution used by other commands:

1. Parser/help/version short-circuits remain first (`cliargs.ParseWithTerminals`);
   help/version need no config/env/path/log access.
2. For parsed `logs.status`/`logs.show`/`logs.purge`:
   - if `a.deps.Euid() == 0` return
     `policy.root_execution_denied` (exit `5`, details
     `{"command":"<logs.status|logs.show|logs.purge>"}`) before env lookup,
     path resolution, stat, scan, locks, prompts, or stdin reads (including
     `--dry-run`);
   - reject any operands with `requireNoOperands(command, operands)` ->
     `usage.invalid_argument` (exit `2`, existing details `{"command":...}`)
     after the euid gate;
   - for real `logs.purge` only (not `--dry-run`): evaluate TTY/consent gate
     using `a.ttyEnv(opts)` in order `stdin_not_tty`, `stderr_not_tty`,
     `no_input`, `prompt_unavailable`; failure returns `consent.required`
     (exit `5`, details `{"operation":"logs.purge","reason":"<reason>"}`)
     before path resolution/preflight/preview/prompt/stdin read;
   - resolve `p, _ := paths.Resolve(a.deps.LookupEnv)` (pure env lookup; no
     config/state load), construct `invocation{app: a, opts: opts, p: p}`
     (no effective config), dispatch to `cmdLogsStatus`/`cmdLogsShow`/
     `cmdLogsPurge` using `a.logLimits()`, and emit through existing `a.emit`;
   - `logs.*` are never in `isMutatingCommand`/root read-only admission, never
     load `PSCKU_CONFIG`/`PSCKU_PROFILE`/`PSCKU_OFFLINE`/config/registry, never
     call `logging`/`logSession`, and never write logs.

Handlers:

- `cmdLogsStatus(ctx, inv, operands)` -> absent/`StateAvailable` or empty
  `LogsDir` check -> `logsUnavailableFailure("logs.status")`; else
  `logmanage.Status`; `data: StatusReport`; human `formatLogsStatusHuman`.
- `cmdLogsShow` similarly maps unavailable to `logs_unavailable`, calls
  `logmanage.Show`, returns `ShowReport` data; human `formatLogsShowHuman`
  (plus truncation line when `Truncated`, omitted in JSON); exit 0 on
  truncation.
- `cmdLogsPurge`: `--dry-run` -> unavailable check, `logmanage.PreviewPurge`,
  returns `PurgeReport{DryRun:true, Exists: preview.Exists, Summary:
  preview.Summary}` and human `formatLogsPurgeHuman`; no prompt/preview.
  Real purge: unavailable check (`logs.purge`), context check, preflight
  `PreviewPurge`, write preview to `a.writerErr()` via
  `formatLogsPurgePreview(preview.Exists, preview.Summary)` (both JSON/human);
  write failure -> `io.error` details `{"operation":"logs.purge"}` no changes;
  prompt through `tty.Environment.Confirm(formatLogsPurgePrompt(preview.Summary))`
  with `Stdin` wrapped by app-local capture (bounded capture like
  `cachePromptCapture`, never echoed); prompt/gate classification:
  - consent-required -> `consent.required` reason `prompt_unavailable` (or
    gate reason where applicable);
  - prompt write error/read I/O failure -> `io.error` details
    `{"operation":"logs.purge"}`;
  - `tty.ErrCancelled`: captured line empty -> `cancelled`/`empty_input`;
    `n`/`no` (case-insensitive) -> `declined`; reason "input line exceeds
    limit" -> `overlong_input`; EOF/closed -> `eof`; otherwise
    `invalid_input`;
  - context cancellation before/after prompt -> `cancelled`/
    `context_cancelled`;
  - declined/EOF/etc make no filesystem changes; only ASCII
    case-insensitive `y`/`yes` proceeds.
  On confirmation call `logmanage.Purge(ctx, logsDir, lim, &preview)`; success
  returns `PurgeReport{DryRun:false,...}` and human summary. Preview/prompt
  always go to stderr, stdout receives final human summary or one JSON
  envelope only. `--quiet` never suppresses records/summaries/truncation line;
  `--verbose` adds bounded stderr detail only.

Human formatters (`logs.go`, exact contract text):

```go
func formatLogsStatusHuman(r logmanage.StatusReport) string
func formatLogsShowHuman(r logmanage.ShowReport) string
func formatLogsShowTruncationLine(r logmanage.ShowReport) string
func formatLogsPurgePreview(exists bool, s logmanage.PurgeSummary) string
func formatLogsPurgePrompt(s logmanage.PurgeSummary) string
func formatLogsPurgeHuman(r logmanage.PurgeReport) string
func formatLogsRecordLine(rec logmanage.Record) string
func encodeLogHumanValue(v any) string
```

`formatLogsRecordLine` emits `<stream> <file>:<line> <ts> <level> <event>`
followed only by present event-specific fields in canonical `outputRecord`
order (`mode`, `profile`, `operation`, `result`, `error_code`, `duration_ms`,
`exit_code`, `target_count`, `requested`, `resolved`, `skipped`, `source_kind`,
`source_class`, `source_id`, `sandbox`, `backend`, `artifact_count`,
`log_retained`, `url_origin`, `action`, `approval_kind`, `approval_id`,
`purpose`, `policy_version`, `scope`, `destination_class`, `byte_count`,
`category`, `record_count`, `commit`, `package_base`, `artifact_sha256`,
`override_kind`, `dropped_count`, `target_names`). `encodeLogHumanValue` uses
compact JSON with `SetEscapeHTML(false)` plus explicit escaping of C0/C1, DEL,
U+2028/U+2029, and bidi/format controls; no semantic redaction is applied to
validated values; rejected raw lines are never echoed.

### 5.4 Logs error mapping (`logs.go`)

`mapLogsError(err error) *appFailure` detects `*logmanage.Error` with
`errors.As` and maps exact details; `e.Code` is canonical but fallback to
`runtime.error` if unknown. Messages/hints are fixed bounded strings; no cause,
path, content, or secret is rendered.

| Source | app failure code | Exit | Details |
| --- | --- | --- | --- |
| `logmanage.Error` `logs.corrupt` | `logs.corrupt` | `1` | `e.Details()` (exact record or null directory shape) |
| `environment.state_unavailable` | same | `3` | `{"operation":<op>,"reason":"logs_unavailable"}` |
| `environment.permission` | same | `3` | `{"operation":<op>,"reason":<logs_dir_unsafe\|entry_unsafe\|lock_unsafe>}` |
| `environment.lock_busy` | same | `3` | `{"operation":"logs.purge","reason":"lock_busy","wait_ms":<n>}` |
| `logmanage.Error` `io.error` | `io.error` | `1` | `{"operation":<op>}` |
| `logmanage.Error` `cancelled` | `cancelled` | `5` | `{"operation":<op>,"reason":<context_cancelled\|plan_changed>}` |
| app TTY gate/prompt | `consent.required` | `5` | `{"operation":"logs.purge","reason":<stdin_not_tty\|stderr_not_tty\|no_input\|prompt_unavailable>}` |
| app root gate | `policy.root_execution_denied` | `5` | `{"command":"logs.status"\|"logs.show"\|"logs.purge"}` |
| app operand rejection | `usage.invalid_argument` | `2` | existing `{"command":<op>}` |
| app prompt input outcome | `cancelled` | `5` | `{"operation":"logs.purge","reason":<declined\|empty_input\|eof\|overlong_input\|invalid_input>}` |
| app preview/prompt I/O failure | `io.error` | `1` | `{"operation":"logs.purge"}` |

All failures use `ok:false`, `data:null`, `warnings:[]`; unknown keys are never
emitted. `logs.status` never emits `logs.corrupt`.

### 5.5 `cliargs`, `errs`, `repair`, `aurreview`, and version metadata APIs

**`internal/cliargs` (no new exported functions/types; pure metadata and
applicability changes).** Add command metadata entries in `commandSpecs`
after `cache.prune` and before `repair`:

```go
{Path: []string{"logs", "status"}, Name: "status", Dotted: "logs.status",
 Group: "logs", Summary: "Show log layout, entry counts, and sizes read-only",
 Usage: "pscku logs status [options]", Operands: ""}
{Path: []string{"logs", "show"}, Name: "show", Dotted: "logs.show",
 Group: "logs", Summary: "Validate and display bounded log records read-only",
 Usage: "pscku logs show [options]", Operands: ""}
{Path: []string{"logs", "purge"}, Name: "purge", Dotted: "logs.purge",
 Group: "logs", Summary: "Preview or confirm removal of canonical pscku log files",
 Usage: "pscku logs purge [--dry-run] [options]", Operands: "", Mutating: true}
```

Add `groupSpecs` entry `{Name:"logs", Summary:"Inspect or purge pscku user logs
(status, show, purge)", Subcommands: ["logs.status","logs.show","logs.purge"]}`
after `cache`; `topLevelRootOrder` appends groups in the existing
`source`, `aur`, `cache` loop, extended to `logs` after `cache` and before
`repair`. Group help inherits the generic usage line, yielding exactly
`pscku logs <status|show|purge> [options] [--] [operands...]`; because
`groupCommonOptions` intersects option applicability across all subcommands,
only presentation flags (`-h/--help`, `--version`, `--json`, `--color`,
`--no-color`, `--quiet`, `--verbose`, `--no-input`) are advertised at group
level and `--dry-run` is not. Command topics `logs`, `logs.status`,
`logs.show`, and `logs.purge` resolve through existing help lookup and JSON
`{"topic":"<topic>","text":"<text>"}` conventions. `buildCommandHelp` includes
the `logs.purge` specific wording: mutating, `--dry-run` read-only preview
supported, interactive confirmation defaults to No, never advertises `--yes`.
Command metadata `Operands` stays empty; parser `Result.Operands` (and
`Terminated`) preserves supplied operands for app rejection.

`applicabilityFor` adds an `isLogsCommand` predicate:
- common presentation flags allowed on all three (help/version rules keep
  ignored behavior);
- `--dry-run` allowed only on `logs.purge`, unsupported on `logs.status` and
  `logs.show`;
- `--config`, `--no-config`, `--profile`, `--offline`, `--root`, `--source`,
  `--yes`, `--plan-digest`, `--kind`, `--fingerprint`, `--allowed-origin`,
  `--key-file`, `--commit`, `--allow-network`, `--checkpoint`, `--quarantine`,
  `--release-pins`, `--cache-maintenance`, `--acknowledge-operation`,
  `--resolution` are `ApplicabilityUnsupported` on `logs.*` (existing
  `checkApplicability` emits `usage.unsupported_flag`, details
  `{"command","option","argument_index"}`);
- `checkPreConfigPolicy` treats `logs.*` like `cache.*`: `--kind pacman-repo`
  on `logs.*` is NOT `policy.source_unsupported`; it reaches applicability and
  fails `usage.unsupported_flag`; `--source external|aur` has no mutating
  exception on `logs.*` and fails applicability;
- `unsupportedFlagHint` gains a `logs` branch explaining only common
  presentation flags and `--dry-run` on `logs.purge`, with a specific hint for
  `logs.purge --yes` that no unattended purge mode exists;
- missing `logs` subcommand remains the parser's existing group/path handling,
  producing `usage.missing_argument` with command `"logs"` and generic details
  `{"command":"logs","argument_index":<n>}`; unknown subcommands/dotted
  non-help tokens remain `usage.unknown_command`; no aliases (`logs prune`,
  `logs tail`, `logs follow`, etc.) are added.

**`internal/errs`.** Add `CodeLogsCorrupt = "logs.corrupt"` to the runtime
code constants and `CodeLogsCorrupt: FamilyRuntime` to `canonicalFamilies`.
This makes `IsCanonicalCode("logs.corrupt")` true, includes it in sorted
`CanonicalCodes()`, and maps `ExitForCode`/`ExitForFamily` to exit `1`. No
existing code, family, or exit mapping changes.

**`internal/repair`.** Add only the nil-safe `OnExecutionStart func()` and
`OnExecutionFinish func(err error)` fields to `Options` and invoke them with
the outer-finalizer sequencing in §6. `Run` keeps its `(*Result, error)`
signature; existing callers/tests with zero hooks are unchanged.

**`internal/aurreview`.** Add only `SaveResult{Created bool}` and
`SaveWithStatus(ctx, a) (*Approval, SaveResult, error)` in §6;
`Store.Save(ctx, a) (*Approval, error)` remains source/behavior compatible.

**Version/release metadata.** `buildinfo.Version` default changes from
`0.3.0` to `0.4.0` (human `pscku 0.4.0`, JSON data
`{"name":"pscku","version":"0.4.0"}`); `scripts/build-release.sh` untagged/no
override fallback changes to `0.4.0-dev`; `ci.yml` sets `PSCKU_VERSION: 0.4.0`
and matching version assertions. Historical release notes remain unchanged.

## 6. Event insertion, sequencing, and non-fatal behavior

All events are emitted only after the boundary in
`logging-integration-v0.4.md` §5. Events never emit for help/version, read-only
commands, `--dry-run`, `cache.*`, `logs.*`, `aur.install`, euid-0, offline,
usage/config/plan/confirmation/consent/preflight failures, or any failure
before the boundary. Once a start event is emitted, the corresponding finish
event(s) are emitted exactly once even on error/cancellation (nil-safe
finalizer/closure), unless the logger is inactive (in which case all calls are
silent no-ops).

| Command | Events and order | Boundary and timing |
| --- | --- | --- |
| Official real `install`/`remove`/`upgrade` (`mutate.go`) | `command.start`, `transaction.start`, `transaction.finish`, `command.finish` | After second-plan revalidation/digest checks and non-nil elevation + `NewRequest`; emit both starts, capture `started` immediately before `Elevation.Run`; capture `end` after it returns and outcome derived; emit transaction finish then command finish once. `target_count` = count of final plan `ResolvedNode`s with action install/upgrade/remove. Helper exit 0 + no error -> both success/no error_code; helper exit nonzero no error -> both failure/`transaction.failed`, transaction exit_code=N; `runErr` mapped via `mapError` -> if mapped `cancelled` both `cancelled`/`cancelled`, else failure/mapped code. `transaction.finish.exit_code` include if `runErr==nil` and `exit>=0` or `runErr!=nil && exit>0`; omit negative/zero-with-error/unavailable. No `exit_code` on command.*; no `target_names`. |
| Source add (`source.go`) | `command.start`, `command.finish` | `source.add`: start after trust/keyring success immediately before `store.Add(src)`; `target_count=1`, `operation="source.add"`. Execute `store.Add` and owned keyring cleanup/release inside an inner closure so lock release finalizes outcome before outer finish. `store.Add` error -> failure mapped; lock release error after success -> failure mapped; start remains. Pre-boundary trust/registry/duplicate/lock/keyring failures emit none. |
| Source enable/disable (`source.go`) | `command.start`, `command.finish` | Start immediately before `store.Enable(id)`/`store.Disable(id)` after validation/store open/optional lock acquisition; operation `source.enable`/`source.disable`, `target_count=1`. Run mutation/cleanup/lock release in inner closure; finish once after outcome finalization; lock-busy/missing/validation before call emit none. |
| Source remove (`source.go`) | `command.start`, `command.finish` | Start immediately before `store.Remove(id)` after validation/existence/state-keyring checks/exact-ID confirm/source lock/consent-record save success; `target_count=1`, `operation="source.remove"`. Inner closure spans registry removal, `removeOwnedPath(statePath)`, `removeOwnedPath(keyDir)`, and lock release; finish after all defers are complete; any cleanup/release error finalizes failure mapped; start remains. Pre-boundary failures emit none. |
| AUR review (`aur_review.go`) | one audit `approval.changed` only | Call `SaveWithStatus(ctx, approval)`; emit only when error nil and `SaveResult.Created == true`, using stored approval `action="approve"`, `approval_kind="aur_review"`, `approval_id=aurreview.ApprovalKey(stored.Pkgbase, stored.Commit)`, `package_base=stored.Pkgbase`, `commit=stored.Commit`. Idempotent existing return (`Created=false`) or any save/validation/offline/TTY/resolve/fetch/tree/render/decline failure emits nothing; no command.* events. |
| AUR build (`aur_build.go`) | `build.start`, `build.finish` | After `PrepareInvocation` success immediately before `RunInvocation`: emit `build.start` (`sandbox="bwrap"`, pkgbase, commit); capture `started`; call `RunInvocation` capturing `(buildRes, runErr)`. If `runErr != nil`, skip collection; capture end and emit finish failure/cancelled mapped with error_code/duration/optional exit_code, no artifact_count, `log_retained=false`. If nil, call `CollectArtifacts` capturing `(artifacts, collectErr)`; capture end after collection; success -> finish success, `artifact_count=len(artifacts)` (`>=1`), exit_code from captured buildRes per include rule, duration spans both, `log_retained=false`; collectErr -> finish failure mapped code, duration spans both, captured exit_code when available (typically 0), no artifact_count, `log_retained=false`. Finish exactly once after start; only build events. |
| Repair (`misc.go` + `repair.go`) | `command.start`, `command.finish` | `repair.Run` calls `OnExecutionStart` once only after `askConfirmation` returns nil, before execution; app hook emits `command.start` (`operation="repair"`, `target_count` = requested categories among checkpoint/quarantine/release-pins/cache-maintenance/acknowledge-operation, `1..5`) and THEN captures `started := a.now()` so start write time is excluded. All state/cache actions and cleanup/lock defers complete; outer `Run`-scope finalizer calls `OnExecutionFinish(err)` exactly once with final error/nil after inner defers/lock releases. App hook computes `end`, maps nil -> success/no error_code, error via `mapError` -> cancelled or failure + canonical code, duration from `started` (omit backward), emits `command.finish` same operation/target_count. CheckOnly/pre-confirm errors/declined confirmation call neither hook. Hooks nil-safe independently; OnExecutionFinish called if execution started even when OnExecutionStart nil. Hook callbacks return no error and logging failures are swallowed. |

Non-fatal rules: wrapper ignores logger errors; no retries, buffering, fallback
path/sink, warnings, recursion, or `logging.error`. Logging never changes
command exit, stdout, stderr, JSON/human output, prompts, plan digests,
revalidation, locks, or mutation results. A factory error/nil/disabled logger
leaves operation behavior identical to no-logging.

`aurreview.Store` API addition:

```go
// SaveResult reports whether SaveWithStatus created a new durable record.
type SaveResult struct {
    Created bool
}

// SaveWithStatus behaves exactly like Save and additionally reports whether
// this call created and durably persisted a new approval record.
func (s *Store) SaveWithStatus(ctx context.Context, a *Approval) (*Approval, SaveResult, error)

func (s *Store) Save(ctx context.Context, a *Approval) (*Approval, error)
```

`SaveWithStatus` keeps the existing per-key lock, validation, marshal, load
check, write/rename/fsync path; `Created=true` only after new durable write
succeeds; `Created=false` with nil error for an identical existing record;
zero result/nil approval on error. `Save` delegates discarding `SaveResult`.
The app MUST NOT pre-check existence before Save.

`repair.Options` addition:

```go
type Options struct {
    // ... existing fields unchanged ...

    // OnExecutionStart is called once after confirmation accepts and before
    // execution begins. Nil is ignored.
    OnExecutionStart func()

    // OnExecutionFinish is called exactly once after execution has started,
    // with nil on success or the final returned repair error, after inner
    // lock/cleanup defers have finalized. Nil is ignored.
    OnExecutionFinish func(err error)
}
```

`repair.Run` restructures post-confirmation execution so its returned error is
available to an outer finalizer: call `OnExecutionStart` if non-nil after
`askConfirmation` returns nil; register an outer defer/finalizer that invokes
`OnExecutionFinish` once with the final named error/nil; inner state/cache
closures keep their deferred unlocks/closes so those complete before the outer
finish hook runs. No hook is called before confirmation or for `CheckOnly`.

## 7. Lock ordering, concurrency, and error precedence

### 7.1 Lock order and ownership

- `internal/logging` filesystem writes hold one stream sidecar lock at a time:
  operational event -> `pscku.log.lock`; audit event -> `pscku-audit.log.lock`.
  No single writer operation acquires both stream locks.
- `logs.status`, `logs.show`, and `logs.purge --dry-run` acquire no locks and
  never create sidecars.
- Real `logs.purge` acquires `pscku.log.lock` (operational) then
  `pscku-audit.log.lock` (audit), both through the same validated `LogsDir`
  dirfd, under one aggregate deadline (`LockWait = 2000ms` default, lower
  injected honored). It holds both across under-lock revalidation and unlink
  and releases in reverse order (audit then operational). Partial acquisition
  failure/cancellation releases any acquired lock first; created sidecars are
  never unlinked.
- Logger per-record lock acquisition polls itself with a per-record bound of
  `MaxLockWait = 500ms`; contention drops that record non-fatally. Purge does
  not hold locks across preview, prompt, or preflight; logger never acquires
  state/cache/source/elevation/repair locks and never calls back into command
  logic. Purge acquires only log-stream locks. There is no cycle between
  logger, purge, and mutation locks.
- Preview/prompt happen before real purge locks. Under-lock revalidation
  re-scans/compares identities before the first unlink; a pre-first-unlink
  refusal/drift issues zero unlink calls. After the first successful unlink,
  mid-execution drift/cancel/I/O failure stops further unlinks and returns the
  contracted failure (partial progress is never success; retry is idempotent).
- Directory entry mutations in logging use dirfd-relative `renameat`/
  `unlinkat` and fsync the directory fd; logging never removes lock sidecars or
  unknown entries. Purge unlinks only planned allowlisted leaves and never
  removes locks/directories; purge preview/execution never writes log content
  or renames.

### 7.2 Context cancellation

`logmanage` normalizes nil context to background and checks cancellation at
open/scan entry, during streaming read/hash/scan loops, during lock wait
(before each attempt and between sleeps), before preview/prompt handoff, and
during unlink loop. An already cancelled context returns typed `cancelled`
with operation set and `reason:"context_cancelled"` before writes/removes
(except locks never created if before lock step; created sidecars remain).
Context cancellation in lock wait takes precedence over deadline expiry.
`logs.status`/`logs.show` cancellation returns `cancelled` details
`{"operation":<op>,"reason":"context_cancelled"}` and no partial success data.

### 7.3 Error precedence (`logs.*`)

1. Parser syntax/help/version resolution and applicability/policy errors
   (`usage.*`, help/version exit 0) occur in `cliargs` before app gates.
2. For executed `logs.*`, euid-0 root gate (`policy.root_execution_denied`,
   exit 5) occurs before operand rejection, config/env/path access, stat,
   scan, lock, prompt, or stdin read.
3. Operand rejection (`usage.invalid_argument`, exit 2) occurs after euid gate
   and before real-purge TTY/consent gate, path resolution, and I/O.
4. Real-purge TTY/consent gate (`consent.required`, exit 5, reasons ordered
   `stdin_not_tty`, `stderr_not_tty`, `no_input`, `prompt_unavailable`)
   precedes state/path resolution, preflight, preview, prompt output, and stdin
   read.
5. Path resolution/layout validation: unresolvable logs dir ->
   `environment.state_unavailable`/`logs_unavailable` (exit 3); unsafe layout
   -> `environment.permission` with exact reason (exit 3).
6. Scan/validation/preflight errors follow contract shapes: scan overflow ->
   `logs.corrupt`/`scan_limit` (`show`/`purge`; `status` truncates); purge
   preview budget -> `logs.corrupt`/`revalidate_limit`; show first invalid
   record -> `logs.corrupt` record-level; drift -> `cancelled`/`plan_changed`;
   lock timeout -> `environment.lock_busy` with `wait_ms`; I/O -> `io.error`.
7. Output/query errors: log content/values never appear in any error/details,
   warning, or human diagnostic. `logs.status` never returns `logs.corrupt`.

## 8. Test seams, determinism, and resolved contract note

### 8.1 Seams

- `app.Deps`: `Euid`, `Now`, `TTY`, `Stdin/Stdout/Stderr`, `StdinFile/StderrFile`,
  `LookupEnv`, `Lstat`, `ReadDir`, `CacheLimits`, and new `NewLogger`,
  `AppVersion`, `InvocationID`, `LogLimits`. Tests inject fixed/stepped clocks,
  counting stdin/readers, instrumented env/lstat/dirread, TTY state, and
  `NewLogger` factories returning buffer-backed `logging.New(logging.Config{
  Writer: &opBuf, AuditWriter: &auditBuf, Now: fixedClock, AppVersion:
  "0.4.0-test", InvocationID: ...})` loggers (or failing/short/disabled ones).
- `logging.Config`: `Euid` (nil -> `os.Geteuid`) and `LockWait` (zero ->
  `MaxLockWait`, positive lower honored/clamped, negative error). Tests use
  real temp dirs for symlink/hardlink/mode/owner attacks with injected UID and
  hold a sidecar flock to test bounded lock timeout without sleeps/hangs.
- `logmanage.Limits`: lower positive scan/show/byte/record/revalidate/LockWait
  limits honored, nil `FSOps` -> `cache.DefaultFSOps()`, nil `Euid` ->
  `os.Geteuid`; zero/negative defaults documented. `FSOps` trace records only
  bounded labels and operations actually routed.
- `cache.FSOps` new fields `Read`/`ReadDirent`/`Flock`/`Lstat` enable
  deterministic read, enumeration, lock-wait, and ancestor fault injection;
  purge never writes/renames/creates temp files, so purge tests inject only
  operations it actually uses (`OpenAt`, `Fstat`, `Read`, `ReadDirent`,
  `Flock`, `UnlinkAt`, `FsyncDir`/`Fsync`, `Close`, `Lstat`; no injected
  rename/write for purge). `FSOps.FsyncDir` fault injection is part of the
  purge test seam: an injected fsync failure after unlink(s) MUST be asserted
  to map `io.error` (exit `1`), stop further unlinks, and never report
  success. Logging package filesystem faults use real temp-directory objects
  and lock-wait seam; `logmanage` lock helper exposes unexported `nowFn`/
  `sleepFn` test hooks in addition to `Flock`/`LockWait`.
- `repair.Options` hooks and `aurreview.Store.SaveWithStatus` provide
  deterministic hook/creation assertions.

### 8.2 Resolved contract note (fsync on real purge)

The v0.4 contract set is reconciled on `logs-cli-v0.4.md` §5.3.3 item 5 as
authoritative: real confirmed `logs.purge` MUST call `fsync` on the validated
`LogsDir` directory fd after unlink(s) (per unlink or per batch), via the
injected `FSOps.FsyncDir`/`Fsync` seam. An fsync failure maps `io.error`
(exit `1`, details `{"operation":"logs.purge"}`), stops further unlinks, leaves
honest partial progress, and is never reported as success. `FSOps` fsync/fault
injection is included in the test seams and in `logging-test-v0.4.md`
M9/M7 fault coverage. Preview, `--dry-run`, `status`, and `show` remain
zero-fsync read-only paths. There is no remaining discrepancy between the
architecture, test strategy, and CLI contract on this point.

## 9. Compatibility invariants

- **No new dependencies.** `go.mod`/`go.sum` unchanged; only stdlib plus
  existing internal packages.
- **Existing `internal/logging` callers/tests.** All existing exported
  signatures and JSONL schema/redaction versions/event tables (except the
  additive `error_code` allowlist rows) stay compatible; existing records
  remain valid; existing small rotation overrides below caps still work;
  `Disabled` and injected-writer paths remain zero-filesystem-I/O and preserve
  shared-writer sink/sequence behavior. Over-cap rotation requests now clamp;
  lock waits are bounded; unsafe existing paths fail closed and are never
  repaired.
- **`internal/logmanage` new package.** No existing callers; opaque
  `PurgePreview` cannot be forged; zero/nil/foreign previews fail closed as
  `cancelled`/`plan_changed` with zero writes/locks/unlinks.
- **`internal/errs`.** Only `logs.corrupt` added, canonical family `runtime`,
  exit `1`; all existing canonical codes/families stay unchanged.
- **`internal/cliargs`.** Existing commands/options/help behavior unchanged;
  `logs` group added after `cache` and before `repair` in root help; no aliases,
  `--yes`, `logs prune`, or dotted execute form; operands preserved for app
  rejection.
- **`internal/app` and tests.** Version default becomes `0.4.0`; untagged
  release fallback `0.4.0-dev`; historical release notes unchanged. Logging is
  default-on, so existing test fixtures that execute an eligible mutation past
  its boundary must account for temp-root `<state>/pscku/logs/` artifacts or
  inject zero-I/O writer factories; excluded/refused commands remain
  zero-write/zero-factory-call. No v0.3 output/exit/config/state/cache/helper
  behavior changes except the additive logs directory side effect.
- **`internal/cache`.** Additive optional `FSOps` fields default cleanly; all
  existing cache/cachemanage behavior and tests remain unchanged.
- **`internal/repair` / `internal/aurreview`.** Existing `repair.Run` calls
  and tests work with nil hooks; existing `Save` signature/behavior unchanged;
  only additive `SaveWithStatus`/`SaveResult` and `Options` fields.
- **Helper sink and privacy.** `/var/log/pscku/helper-audit.jsonl` and
  fail-closed helper behavior are untouched; no user log is sent to the helper;
  no telemetry/network/diagnostics/bundle/log retention or streaming is added.
  `logs.*` never emits structured logs and never constructs a logger.

## 10. Documented limitations carried into implementation

Best-effort logging drops on sink/lock failure without retry or warning;
same-user tampering, non-atomic multi-file purge, partial writes on short/fail
sinks, show truncation not detecting corruption beyond the stop point, purge
preview/under-lock 64 MiB budgets, scan limits (1024) and status lower-bound
counts, unknown/noncanonical entries preserved, lock sidecars persistent and
never unlinked, and `logs show` structural-only display (no semantic
redaction) remain as specified in the companion contracts. Real root, live TTY,
network, package tool transactions, crash/power-loss durability, and extended
fuzzing/benchmarks remain outside the default implementation/test gate.
