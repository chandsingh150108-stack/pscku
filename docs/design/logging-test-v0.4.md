# pscku v0.4 logging lifecycle and integration test strategy

**Status:** Normative test strategy companion to
[`logs-cli-v0.4.md`](logs-cli-v0.4.md) and
[`logging-integration-v0.4.md`](logging-integration-v0.4.md) for pscku v0.4. It defines the
deterministic unit, package-lifecycle, app/CLI, built-binary end-to-end,
security/privacy, and release acceptance tests for `internal/logging` hardening,
the new bounded log lifecycle package, the `logs status|show|purge` commands,
and structured logging integration for eligible mutating commands. It adds no
implementation code and does not change v0.1-v0.3 contracts except where v0.4
explicitly adds logging behavior and version metadata.

**Normative language.** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119.
Test file paths, package names, helper names, command names, exit statuses, and
verification commands in this document are normative. All timestamps are UTC;
tests use an injected fixed clock and never assert wall-clock durations.

**Related contracts:** [`logs-cli-v0.4.md`](logs-cli-v0.4.md) (product
contract for `logs status|show|purge`, fixed limits, JSON/human templates,
layout/safety validation and error details),
[`logging-integration-v0.4.md`](logging-integration-v0.4.md) (structured
logging eligibility/mapping, per-event fields, insertion boundaries,
integration hardening and test seams),
[`cli-contract.md`](cli-contract.md) (grammar, envelopes, errors, streams,
consent, euid-0 rules), [`security-model.md`](security-model.md) (path/privacy
invariants), [`cache-cli-test-v0.3.md`](cache-cli-test-v0.3.md) (sibling
lifecycle test patterns), [`../research/logging-privacy.md`](../research/logging-privacy.md),
and [`../research/test-strategy.md`](../research/test-strategy.md).

## 1. Scope, invariants, and test limits

### 1.1 v0.4 behavior under test

1. v0.4 hardens the existing user-owned JSONL logger in `internal/logging`:
   allowlisted schema/events/fields, bounded records, strict `0700`/`0600` path
   checks, symlink/hardlink/owner/mode/special-bit refusal, serialized
   appends/rotation/retention, and fail-safe errors that never leak attempted
   values.
2. v0.4 adds bounded log lifecycle APIs in the new package `internal/logmanage`
   and exposes them through:
   - `pscku logs status [options]`
   - `pscku logs show [options]`
   - `pscku logs purge [--dry-run] [options]`
   - `pscku help logs`, `pscku help logs status`, `pscku help logs show`,
     `pscku help logs purge` (and dotted topic forms where help accepts them)
3. v0.4 wires structured logging into eligible mutating commands with one
   invocation ID, injected clock/writers in tests, operational vs audit stream
   routing, sink failures that never fail the underlying operation, and no
   logging on excluded/refused paths.
4. v0.4 release metadata reports version `0.4.0` (build default, release script
   fallback `0.4.0-dev`, CI, checksums, built-binary smoke checks).

The fixed user log layout remains below `$XDG_STATE_HOME/pscku/logs/` (default
`$HOME/.local/state/pscku/logs/`):

| Entry | Meaning | v0.4 mutation rule |
| --- | --- | --- |
| `pscku.log` | Active operational JSONL stream | Written only by logger; removed only by confirmed real `logs purge`. |
| `pscku.log.<N>` (`N>=1`) | Operational rotations | Created/removed by logger rotation/retention; removed only by confirmed real `logs purge`. |
| `pscku-audit.log`, `pscku-audit.log.<N>` | Active/rotated audit stream | Same rules as operational stream; only audit events are routed here. |
| `pscku.log.lock`, `pscku-audit.log.lock` | Persistent advisory lock sidecars | Never unlinked by logger, status, show, dry-run, or purge; retained with original content/mode/identity. |
| Unknown files/directories or noncanonical names | Not owned by v0.4 log lifecycle | Reported/retained by status/show; never deleted, renamed, truncated, or repaired by purge. |
| `<state>/pscku/v1/**`, config, cache, other state | Durable user data outside logs | Never modified by any `logs.*` command; tested as retained state. |

### 1.2 Invariants every test area must pressure

| ID | Invariant | Required negative/security pressure |
| --- | --- | --- |
| LOG-I1 | User-only logs and no secret/content leakage | Canary secrets in env/config/URLs/child output/fields; control characters; display/JSONL/show output and rotations scanned. |
| LOG-I2 | Read-only commands are zero-write | `logs status`, `logs show`, `logs purge --dry-run`, and all refusals/gates issue zero filesystem writes, lock creation, mkdir, chmod, chown, truncate, rename, or unlink; stdin unread. |
| LOG-I3 | Path confinement fails closed | Symlinked directory/stream/lock/rotation, hardlinked files, wrong owner/mode, special bits, FIFO/device/directory replacements, and path escapes are refused without modifying targets. |
| LOG-I4 | Fixed bounds and deterministic truncation | Record/field/array/detail/scan/read/show limits are fixed and tested at boundary values; no partial record, unbounded allocation, panic, or silent truncation without marker/count. |
| LOG-I5 | Logging is fail-safe and non-fatal | Failing/short/unsafe sinks return bounded errors or no-op; the invoked operation's exit/output/state behavior is unchanged; no raw cause/canary leaks. |
| LOG-I6 | Consent/root gates precede effects | All `logs.*` commands refuse euid 0 before reads/prompts; real purge requires stdin+stderr TTY, no `--no-input`, default-No prompt; refusals/cancels make no changes and read no stdin when gated. |
| LOG-I7 | Purge is allowlist-only and preflight-first | Only canonical active/rotated stream files are removable; locks, unknown entries, and durable state survive; preflight/revalidation failures issue zero unlink calls; drift aborts `cancelled`/`plan_changed`. |
| LOG-I8 | No config dependence and clean help/version | `logs.*`, help, and version never load config/registry/profile/offline env or create log/state/cache paths. |
| LOG-I9 | Release is exactly 0.4.0 | Default build, release script fallback, CI checks, built help/version, and checksums agree on `0.4.0`. |

### 1.3 Test-environment limits (normative)

Default `go test` (including `-race`) MUST run on an ordinary non-root Linux
host and MUST NOT perform:

- real euid 0 execution, `sudo`, `pkexec`, helper elevation, or `setuid`/`setgid`
  binaries/artifacts; root/gate tests use `Deps.Euid` or package UID seams and
  synthetic metadata;
- real terminal device or PTY allocation; TTY tests use `tty.TTYState`,
  in-memory streams, `trackingReader`/`countingReader`, and `--no-input`;
- live or non-loopback network, DNS queries, or TLS; built-binary tests reuse
  the isolated shim harness whose loopback listener only proves zero network
  attempts;
- real pacman/database/keyring/git/gpg/makepkg/bwrap/podman/systemd-nspawn/sudo
  invocations or package transactions; all external tools are fake functions or
  generated fakebin shims;
- writes outside `t.TempDir()`/test-owned temp XDG/HOME/TMPDIR roots, including
  host `$XDG_STATE_HOME`, `/etc/pscku`, `/var/log/pscku`, or the source tree;
- wall-clock sleeps/timing assertions, dependence on host UID 0 / host locale /
  host umask / host clock / host environment, or optional opt-in privileged
  suites.

Built-binary tests may build the real `cmd/pscku` binary once via `TestMain` and
execute it with isolated XDG paths, fakebin tools, and no controlling TTY. Real
TTY confirmation success in a live terminal, real root behavior, real package
transactions, and live network are explicitly outside the default gate.

## 2. Test seams, files, and helper reuse

### 2.1 Normative test file/package map

| Area | Package / file | Status | Primary responsibility |
| --- | --- | --- | --- |
| Logger hardening/bounds | `internal/logging/hardening_test.go` | New | Path attacks, ownership/mode/special-bit refusal, rotations/retention, concurrency/race, disabled/quiet/level no-IO, env path resolution. |
| Logger bounds/faults | `internal/logging/bounds_test.go` | New | Record/field/array/detail limits, truncation/UTF-8/control handling, writer/rotation/lock fault injection, non-fatal bounded errors. |
| Logger privacy regressions | `internal/logging/privacy_canary_test.go` | New (extend existing `regression_test.go`/`logging_test.go` where natural) | Canaries for every event/field/secret form/rotation; JSONL injection and sanitizer idempotence. |
| Bounded lifecycle package | `internal/logmanage/fixtures_test.go`, `limits_test.go`, `status_test.go`, `show_test.go`, `purge_test.go`, `security_test.go`, `regression_test.go`, `concurrency_test.go` | New package/tests | Bounded scan/show/purge APIs, fixed limits, layout validation, preflight/revalidation, lock/retention/zero-write/fault/race matrices. |
| CLI grammar/help | `internal/cliargs/logs_test.go` plus updates to `internal/cliargs/parse_test.go` | New + update | `logs` group/subcommands/help/version grammar, option applicability/conflicts/short-circuit, full applicability coverage. |
| App `logs.*` behavior | `internal/app/logs_test.go` | New | Exact JSON/human shapes, absent/present/corrupt/unsafe/truncated, config isolation, stream separation, color/quiet/verbose, zero-write. |
| App consent/root gates | `internal/app/logs_consent_test.go` | New | TTY/`--no-input`/prompt gates, default-No decline/EOF/overlong, confirm/JSON prompt on stderr, prompt failure, euid-0 refusal, ordering, cancellation. |
| App logs privacy/attacks | `internal/app/logs_privacy_test.go` | New | Layout attacks through `Deps.LogLimits`, error mapping/details, secret/content/path canaries, zero-write snapshots. |
| Logging integration | `internal/app/logging_integration_test.go` | New | Eligible mutating commands with injected writers/clock/invocation ID, routing, no duplicates, excluded/refused zero-write. |
| Repair execution hooks | `internal/repair/repair_test.go` (update with hook coverage) | Update | `repair.Options.OnExecutionStart`/`OnExecutionFinish` called exactly once after accepted confirmation, never on check-only/pre-confirmation errors/declined/cancelled confirmation, including post-confirmation execution failure/cancellation. |
| Integration failure semantics | `internal/app/logging_failure_test.go` | New | Sink open/write/rotation failures non-fatal for operation, no fallback/secret leak, no partial writes. |
| Integration privacy | `internal/app/logging_privacy_test.go` | New | Secret/raw-output canaries across stdout/stderr/envelopes/logs/rotations/state; control injection. |
| Built-binary logs e2e | `internal/e2e/logs_test.go` | New | Help/version/grammar no-config; `logs status/show/purge --dry-run` fixtures; real purge non-TTY/`--no-input` refusal; zero-write/network/shim hygiene. |
| Built-binary logging e2e | `internal/e2e/logging_test.go` | New | Real log files from eligible built-binary mutation, modes/JSONL/routing, sink failure non-fatal, canary scans, version `0.4.0`. |
| Version-sensitive updates | `internal/buildinfo/buildinfo_test.go`, `internal/e2e/cache_test.go`, `internal/e2e/v02_contract_test.go`, `internal/cliargs/parse_test.go` | Update | `0.3.0`/`0.3.0-dev` expectations become `0.4.0`/`0.4.0-dev`; help surfaces add `logs`; historical release notes remain unchanged. |

### 2.2 Existing seams and helpers to reuse

- **`internal/logging`:** `Config{Dir, Operational, Audit, Writer, AuditWriter,
  Now, AppVersion, Component, InvocationID, Level, Disabled, Quiet}`, `New`,
  `Log`, `Info/Warn/Error/Debug`, `Secret`, `Sanitize`, `RenderDiagnostic`,
  `DefaultLogDir`, `LogDirFromEnv`, exported constants (`SchemaVersion`,
  `RedactionVersion`, `MaxRecordBytes`, `MaxFieldBytes`, `MaxAttributes`,
  `MaxArrayItems`, `FileName`, `AuditFileName`, markers). Existing test helpers
  to reuse: `fixedClock`, `intPtr`, `int64Ptr`, `boolPtr`, `readLines`,
  `decodeLine`, `failingWriter`, `shortWriter`.
- **Required new logging seams (testability contract):** `logging.Config`
  accepts an optional `Euid func() int` (nil means `os.Geteuid`) used by owner
  checks so foreign-owner rejection is testable without root/chown; sink file
  failures are exercised with real temp-dir objects (symlinks, hardlinks,
  directory-at-file, mode bits, target collisions) and injected writers, not
  mocks of validation logic. Existing exported logging APIs keep compatible
  signatures.
- **New `internal/logmanage` package (normative API surface):**
  - Fixed default limits from [`logs-cli-v0.4.md`](logs-cli-v0.4.md) Section 1
    and an injectable `Limits` value (mirroring `cachemanage.Limits`):
    `MaxScanEntries=1024`, `MaxShowRecords=512`, `MaxShowBytes=8388608`,
    `MaxRecordBytes=16384`, `PurgeMaxRevalidateBytes=67108864`, and
    `LockWait=2000` ms; plus optional `FSOps *cache.FSOps` and owner UID seam
    `Euid func() int`. There is no directory scan-depth limit (`LogsDir` is a
    flat directory of recognized and unknown entries).
  - `Status(ctx, logsDir string, lim Limits) (StatusReport, error)`
  - `Show(ctx, logsDir string, lim Limits) (ShowReport, error)`
  - `PreviewPurge(ctx, logsDir string, lim Limits) (PurgePreview, error)`
    (zero-write preflight; returned plan opaque/unconstructible outside package)
  - `Purge(ctx, logsDir string, lim Limits, preview *PurgePreview) (PurgeReport, error)`
  - Typed `Error` with bounded canonical `Code`, `Operation`, `Reason`, optional
    scan/read/limit/finding fields, never raw log bytes/secrets/paths.
  - Reuse `cache.FSOps`/`cache.DefaultFSOps()` as the fd-relative syscall seam,
    following the existing `cachemanage` pattern. Adapt the injection helpers
    from `internal/cachemanage/fixtures_test.go` (`injectedFSOps`, `failOpenAt`,
    `failUnlinkAt`, `failFsyncDir`, `cancelOnUnlink`) into
    `internal/logmanage/fixtures_test.go`; they are package-private so
    copy/adapt rather than import test files.
- **App seams to add:** `app.Deps.NewLogger func(logging.Config) (*logging.Logger, error)`
  (called lazily at most once after eligibility; nil uses `logging.New`),
  `app.Deps.AppVersion string` (override for log records), and
  `app.Deps.InvocationID string` (override; empty lets `logging.New` generate a
  fresh 128-bit hex ID), per
  [`logging-integration-v0.4.md`](logging-integration-v0.4.md) Section 8.1.
  Tests inject separate buffers via a `NewLogger` factory returning
  `logging.New(logging.Config{Writer: &opBuf, AuditWriter: &auditBuf, Now:
  fixedClock, AppVersion: "0.4.0-test", InvocationID: ...})`. For `logs.*`,
  `app.Deps.LogLimits logmanage.Limits` is the limit/fault seam mirroring
  `Deps.CacheLimits`. Production invocations generate a fresh invocation ID;
  tests set a fixed 32-hex ID.
- **App test helpers to reuse (`internal/app`):** `newTestEnv`, `envMap`, `euid`
  seam (`Deps.Euid`), `enableTTY`, `setStdin`, `e.run`, `decodeEnvelope`,
  `requireSuccessEnvelope`, `requireErrorEnvelope`, `requireHumanError`,
  `envelopeErrorDetails`, `emittedFailure`, `fixedNow`,
  `snapshotTree`/`assertTreeUnchanged` (add a stricter snapshot variant in
  `logs_test.go` recording mode string/uid/gid/nlink/sha256/symlink target so
  special-bit/hardlink attacks are observable), `cacheAppWrite`, `cacheAppMkdir`,
  `cacheAppRunJSON`, `cacheAppData`, `cacheAppJSONMap`, `cacheAppInt`,
  `countingReader`, `paths.Resolve(envMap(e.env))`.
- **E2E helpers to reuse (`internal/e2e`, same package):** `requireBinary`,
  `newCacheBinaryEnv`/`cacheBinaryEnv` (isolated temp XDG/HOME/TMPDIR, fakebin
  tool shim directory, loopback-only no-network sentinel,
  `runWithStdin`/`runFull` pipe-leftover capture, `shimCalls`/`assertNoShimCalls`,
  `networkAttempts`/`assertNoNetworkAttempts`), `requireSuccessEnvelope`,
  `requireErrorEnvelope`, `requireHumanError`, `decodeEnvelope`,
  `assertNoSecretLeak`, `snapshotTree` (already includes mode/uid/gid/nlink/hash/
  link target), `equalStrings`, `cacheMkdirPrivate`, `cacheWriteFile`,
  `cacheAssertNoSecrets`.

## 3. Deterministic fixtures and snapshot rules

1. **Fixed clock and IDs:** `fixedNow = 2026-12-20T10:00:00Z`; fixed invocation
   ID `0123456789abcdef0123456789abcdef`; app version `0.4.0` or deterministic
   test version; fixed component `cli`. No test derives expected timestamps,
   rotation ages, or sequence numbers from real time/randomness.
2. **Fixture families** (built once in `internal/logmanage/fixtures_test.go`
   and analogous app/e2e helpers):
   - `absent`: no `logs/` directory and no state siblings created.
   - `present`: private `logs/` (`0700`) with operational and audit active files
     plus rotations (`.1`, `.2`), persistent `.lock` sidecars, an unknown regular
     file `notes.txt`, an unknown directory, and a full `<state>/pscku/v1/**`
     sibling tree (sources/approvals/consents/pins/keyrings/ops/locks) plus
     config/cache siblings.
   - `corrupt`: valid private layout containing malformed JSONL, truncated final
     line, empty line, invalid UTF-8/NUL/control data, noncanonical rotation
     names (`.0`, `.01`, `.tmp`, `pscku.log.999`), oversized line, unknown-field
     JSON record, and directory/regular entries in unexpected places.
   - `unsafe-*`: each layout attack below as its own fixture case.
   - `limit-*`: fixtures with exactly `N-1`, `N`, and `N+1` entries/bytes/records
     against injected lower limits and fixed defaults.
   - `secrets`: canary values in env (`PSCKU_TEST_SECRET`), config, URL
     userinfo/query, child stdout/stderr, package/search text, and hand-crafted
     log content. Expected values never appear in forbidden outputs.
3. **Content generation:** Valid records are generated by `logging.New` with
   fixed clock/ID/version through public APIs, not copied ad hoc; corrupt/attack
   files are explicit test bytes. Tests must assert both semantic fields and
   exact serialized shapes where contract templates are fixed.
4. **Tree snapshots:** Zero-write/refusal/retention assertions compare full
   snapshots (path set, file type, full mode bits including special bits, UID/
   GID/nlink where available, symlink target, content sha256, directory entries)
   before and after. Tests also assert no new parent directories (for example
   `$XDG_STATE_HOME/pscku/logs`) were created.

## 4. Acceptance test matrix

### 4.1 `internal/logging` hardening and bounded writer (`hardening_test.go`, `bounds_test.go`, `privacy_canary_test.go`)

| ID | File / case focus | Deterministic assertions |
| --- | --- | --- |
| L1 | Existing schema allowlist plus new hardening coverage (`logging_test.go` retained; `bounds_test.go`) | Every event/field allowlist accepts only documented enum/regex/typed values; disallowed fields dropped; unknown event/invalid level error; exact JSON key order/compact one-line output; `seq` monotonic per stream, starts at 1, restart reads valid tail; overflow rejected; ts UTC millisecond format under fixed clock. |
| L2 | Fixed bounds and truncation (`bounds_test.go`) | Frozen contract constants (`MaxRecordBytes=16 KiB`, `MaxFieldBytes=1 KiB`, `MaxAttributes=16`, `MaxArrayItems=16`, detail byte/depth/key/item/node bounds, operation/audit rotation defaults 1 MiB/5/14d and 256 KiB/4/90d) asserted as literals; oversized strings clipped with `[TRUNCATED]`, valid UTF-8 boundary preserved, invalid UTF-8 becomes marker, `target_names` clipped, whole record never exceeds limit, `Sanitize`/`RenderDiagnostic` reject or bound over-limit/control inputs. |
| L3 | Filesystem permission/type attacks (`hardening_test.go`, subtests per attack) | Existing log dir `0755`/`0777`, group/world-writable parent, symlink log dir, relative/empty dir, symlink log file, symlink rotation/lock target, hardlinked log/lock/rotation, wrong owner via injected `Euid`, file mode `0644`/`0666`/`0400`/`0000`, dir mode wrong, setuid/setgid/sticky special bits on file/dir, directory/FIFO/non-regular file at log/lock/rotation path all fail closed; pre-existing insecure paths are refused, never chmod/chown/repaired; symlink/hardlink target bytes remain identical; no file created after failed rotation; errors use fixed messages and leak no cause/path/value. |
| L4 | Rotation/retention semantics (`hardening_test.go`) | Rotation at exact MaxBytes boundary never splits a record; record larger than rotation limit rejected without writing/truncating current; active+rotations never exceed MaxFiles; numeric rotations only considered; MaxAge removes expired rotations only; unknown files (including nonnumeric suffix/lock/other entries) retained; active log remains valid; sequence resets on rotation; directory fsync failure maps to bounded error without corrupting existing file; umask `0022`/`0077`/`0000` still yields `0700` dir and `0600` files (existing paths never widened). |
| L5 | Fault injection and non-fatal writer behavior (`bounds_test.go`) | `failingWriter`/`shortWriter` errors bounded, no cause/canary in error, no duplicate partial lines; directory targets/chmod/rename/remove/stat/open/read failures handled; corrupt trailing record refuses append and leaves bytes unchanged; lock acquisition failure returns bounded error without writing; disabled logger and below-level/quiet filters perform no filesystem access or directory creation. |
| L6 | Concurrency/race (`hardening_test.go`, run under `-race`) | Existing multi-logger concurrent writes remain complete/unique; add concurrent operational+audit writers and rotation/retention triggers; no interleaved/half lines, duplicate seq, lost complete lines, deadlock; persistent lock sidecars remain. |
| L7 | Privacy canaries and injection (`privacy_canary_test.go`, `regression_test.go`) | All secret canary classes (password/token/authorization/cookie/Bearer/Basic/JWT/PEM/API-key/URL userinfo/query/home path/email/IP/child raw output) across every event/field/detail and direct `Secret` formatting/Marshal/LogValue produce markers only; canary absent from JSONL, rotations, audit, error strings; CR/LF/NUL/ESC/ANSI/Unicode separators/bidi/invalid UTF-8 cannot split a record or inject controls; sanitized output remains valid UTF-8; `SanitizeDiagnostic`/`RenderDiagnostic` bounds/rejects invalid enum/code/stage/detail shapes. |
| L8 | Default path/env resolution (`logging_test.go`/`hardening_test.go`) | Absolute `XDG_STATE_HOME` wins; relative/unset/empty falls back to absolute HOME; missing/relative HOME/nil lookup errors; resolution itself creates nothing and performs no I/O. |
| L9 | API/error compatibility | Existing exported behavior/tests in `logging_test.go` and `regression_test.go` keep passing; new `Euid` seam defaults to `os.Geteuid`; no new module dependency for logging. |

### 4.2 `internal/logmanage` bounded lifecycle APIs (`limits_test.go`, `status_test.go`, `show_test.go`, `purge_test.go`, `security_test.go`, `regression_test.go`, `concurrency_test.go`)

The exact JSON data shapes and human templates are owned by
[`logs-cli-v0.4.md`](logs-cli-v0.4.md). Tests MUST lock them with exact
field-set/type/template assertions on deterministic fixtures (not substring or
fuzzy checks). At minimum the assertions cover: `exists`, `truncated`,
`scanned_entries`, `scan_limit`/read limits, per-stream operational/audit file
and byte counts, corrupt/malformed record counts, lock/unknown/other counts,
total files/bytes for status; bounded ordered records with `truncated`/returned/
malformed counts for show; `dry_run`, `exists`, and exact removed/retained
summary counts/bytes for purge. Counts are integers (not strings), booleans are
booleans, arrays are `[]` not `null` when empty, and failure data is `nil`.

| ID | File / case focus | Deterministic assertions |
| --- | --- | --- |
| M1 | Limits/defaults/API contract (`limits_test.go`) | Exact frozen defaults asserted literally (`MaxScanEntries=1024`, `MaxShowRecords=512`, `MaxShowBytes=8388608`, `MaxRecordBytes=16384`, `PurgeMaxRevalidateBytes=67108864`, `LockWait=2000`); lower positive injected test limits honored; no CLI option or config key raises or lowers limits; context cancellation returns typed `cancelled`; nil/invalid logsDir unavailable/error mapping deterministic; no API panics on nil preview/context/limits. |
| M2 | Status absent/present/corrupt/unsafe/truncated (`status_test.go`) | Absent: success `exists:false`, zero counts, `truncated:false`, fixed scan/limit fields; present fixture exact per-stream/lock/unknown/total counts/bytes, rotations/locks/unknown counted correctly; corrupt fixture reports bounded corrupt/malformed findings/counts without echoing raw bytes or returning partial totals; unsafe layout returns `environment.permission` and no content reads; exact limit boundary sets `truncated:true` with honest lower-bound `scanned_entries==scan_limit`; zero writes/mkdir/lock/temp. |
| M3 | Show bounded and safe display (`show_test.go`) | Absent: success exact empty/absent shape; present: exact deterministic record order and sanitized allowlisted records from operational and audit streams including rotations; malformed/unknown/oversized/too-deep/non-UTF-8/control records skipped/counted under bound, raw line/canary never echoed; injected lower record/byte limits cut at complete record boundary with `truncated:true`, counts <= limits; context cancellation/read error map `cancelled`/`io.error`; zero writes/locks/temp. |
| M4 | Layout attacks across status/show/preview/purge (`security_test.go`) | For each command (including purge preview and real purge): symlinked logs dir, symlink/hardlink/FIFO/directory at active/rotation/lock names, wrong owner via `Euid` seam, mode not exact `0700` dir/`0600` files, special bits setuid/setgid/sticky, path-like/control/overlong names, unknown names matching prefix lookalikes (`pscku.log.` with nonnumeric, `.lock.extra`, nested dirs) fail closed or are retained per contract; no symlink follow/escape; attack targets remain byte-identical; unsafe returns `environment.permission` (exit 3 later) before reading content or writing; canonical allowlist never expands to unknown names. |
| M5 | Purge preflight/preview/dry-run (`purge_test.go`) | Preview on absent/present/corrupt/unsafe/limit fixtures issues zero writes/unlinks/renames/mkdir/lock creation/chmod/temp creation; absent preview success `exists:false`; present preview exact planned removals (only canonical active+rotations for both streams); preview result opaque and cannot be forged from outside; corrupt content/noncanonical names/unknown entries retained or preflight-refused per contract without deleting anything; unsafe preview fails `environment.permission` with zero changes. |
| M6 | Purge execution allowlist/retention/idempotence (`purge_test.go`) | Confirmed/real purge removes exactly canonical active+rotated operational/audit stream files and reports exact counts/bytes; `.lock` sidecars, unknown files/dirs, state tree (`v1/**` approvals/consents/pins/keyrings/sources/ops/state locks), config, cache, and arbitrary sentinel files remain identical (hash/mode/owner/nlink); no truncation/rewrite/rename of retained entries; directory mode stays `0700`; second run succeeds with zero removals/idempotent and no errors; partial allowlist (only one stream present) handled honestly. |
| M7 | Revalidation, `plan_changed`, vanished leaves, deletion faults (`purge_test.go`, `regression_test.go`) | Preflight plan is revalidated fd-relatively immediately before each unlink: identity/device+inode, type, owner, mode (including special bits), `nlink==1`, size, content digest, parent dir identity, and canonical allowlist name. Swap/replace/content change/mode change/new hardlink/symlink insertion after preview or between leaves aborts `cancelled` with reason `plan_changed` (exit 5 later) and issued zero unlink calls for that/remaining targets; vanished confirmed leaf is skipped and actual summary is honest, never reported as removed; cancellation before first unlink issues zero unlinks; injected unlink/fsync/close failure after first unlink returns `io.error` (exit 1), never success, leaves remaining files unmodified for idempotent retry; tests explicitly assert zero unlink calls for every preflight/refusal/`plan_changed` path. |
| M8 | Locks, concurrency, and race (`purge_test.go`, `concurrency_test.go`, run with `-race`) | Persistent stream lock sidecars are acquired/validated in fixed order for real purge, never created by status/show/preview, never unlinked/truncated/temp-modified; busy lock returns `environment.lock_busy` (exit 3) with zero deletion; cancellation while waiting/revalidating returns `cancelled` with zero deletion; concurrent `logging.Logger` writers and status/show/preview/purge runs race-clean, no partial lines/half records/deadlocks/duplicate deletes; lock files retain expected content/mode identity semantics. |
| M9 | Fault injection/error privacy (`regression_test.go`) | `cache.FSOps` injected open/read/getdents/fstat/close/unlink/rename/fsync failures map deterministically to `io.error`/`environment.permission`/`cancelled`/`environment.lock_busy` as contracted; no raw path/content/cause/secret in typed error or rendered details; no panic on hostile FileInfo/corrupt files; cancellation mid-scan/show/preview/purge leaves contract-required zero-write/actual state. |
| M10 | Output privacy (`show_test.go`, `security_test.go`) | Hand-crafted logs containing canaries in unknown fields, malformed lines, filenames, or display strings never reproduce canary in show output/errors; output remains valid JSON/UTF-8 single envelope; controls stripped/escaped; status only reports bounded paths/labels/counts; human output does not dump raw unparsed records. |


**Purge deletion boundary (normative).** Every preflight, refusal, consent, euid-0, lock-busy, cancellation-before-first-unlink, and `plan_changed` path MUST issue zero unlink calls and produce zero partial deletion. Once the first unlink succeeds, an injected unlink/fsync/close I/O fault or cancellation MUST NOT be reported as success: remaining allowlisted files stay unmodified for idempotent retry and the command returns `io.error` (exit 1) or `cancelled` (exit 5) as contracted. Multi-file unlink is not crash-atomic across kernel/power failure; that limitation is documented, not hidden by a success claim.

### 4.3 CLI grammar, help, and version (`internal/cliargs/logs_test.go`, updates to `parse_test.go`)

| ID | Scenario | Key assertions |
| --- | --- | --- |
| C1 | Command/group grammar | Canonical commands `logs.status`, `logs.show`, `logs.purge`; accepted forms: `pscku logs status [options]`, `pscku logs show [options]`, `pscku logs purge [--dry-run] [options]`; group `logs` missing subcommand is `usage.missing_argument` (exit 2) with command `logs`; unknown `logs bogus` is `usage.unknown_command` (exit 2) with hint when applicable; top-level `pscku logs.status` is `usage.unknown_command` while `help logs.status`/`help logs status` works as help topic; no aliases/abbreviations; any operand (including after `--`) rejected `usage.invalid_argument` (exit 2). |
| C2 | Flag applicability/conflicts | Presentation flags `-h/--help`, `--version`, `--json`, `--color`, `--no-color`, `--quiet`, `--verbose`, `--no-input` accepted on all `logs.*`; `--dry-run` allowed only on `logs.purge`; `--config`, `--no-config`, `--profile`, `--offline`, `--root`, `--source`, `--yes`, `--plan-digest`, `--kind`, `--fingerprint`, `--allowed-origin`, `--key-file`, `--commit`, `--allow-network`, repair options, unknown flags rejected with `usage.unsupported_flag`/`usage.unknown_flag` (exit 2); repeats/conflicts (`--quiet --verbose`, `--no-color --color=always`, `--config --no-config`, repeated booleans) are `usage.conflict`; boolean `=value` is `usage.invalid_argument`; missing/repeated value options deterministic. |
| C3 | Help/version short-circuit | Once path valid, `logs status --help --bogus`, `logs purge --help --offline`, `logs show -h --bogus` return help exit 0 without config/log/state access; unknown path before help still fails; `--version --bogus`, `version --bogus`, `help logs.status --bogus` fail `usage.unknown_flag`; bare invocation honors stdin+stdout TTY flags (`usage.no_command` non-TTY vs root help TTY); no real terminal access in parser. |
| C4 | Help content/topics (`parse_test.go` help tests) | Root help lists `logs` group; group help topic `logs` usage/lists `status`, `show`, `purge`; command help topics `logs.status`, `logs.show`, `logs.purge` show exact synopsis/options; purge help advertises `--dry-run` and mutating/default-No warning, never `--yes`; group/commands never advertise unsupported config/offline/root/source/repair options; help JSON data `{"topic":...,"text":...}` exact; human help stdout only, stderr empty. |
| C5 | Metadata/coverage (`parse_test.go`) | `TestApplicabilityMatrixEveryCommand`, `TestAllOptionMetadataApplicabilityCoverage`, help metadata/resolver, and unknown command/flag suggestions include the `logs` group/commands; every option relation matches Section C2; no duplicate command paths or topics. |

### 4.4 App/CLI `logs.*` commands (`logs_test.go`, `logs_consent_test.go`, `logs_privacy_test.go`)

| ID | Scenario | Key assertions |
| --- | --- | --- |
| A1 | Config/environment isolation, no config loading | Malformed/missing user/system config, malformed `sources.json`, invalid `PSCKU_CONFIG`/`PSCKU_PROFILE`/`PSCKU_OFFLINE`, hostile cwd/temp, and `--config`/`--no-config`/`--profile` rejected flags never affect `logs.*`; rejected flags exit 2 before path/log/state reads; `logs.*` never reads config/registry/cache/approvals and never writes state. |
| A2 | Status/show exact JSON/human and display modes (`logs_test.go`) | Absent/present/corrupt/truncated fixtures assert exact JSON data/field sets/types/counts and exact human stdout lines; stdout only data, stderr empty on success; `--json` exactly one trailing-newline envelope on stdout; `--quiet` does not suppress requested data; `--verbose` adds bounded details on stderr only; `--color`/`--no-color`/`NO_COLOR`/`TERM=dumb` precedence and no ANSI in JSON/NO_COLOR; stdin reader reads 0 bytes; tree snapshot unchanged and no logs/state dir created for absent. |
| A3 | Show bounded/malformed handling (`logs_test.go`) | Exact ordered records, truncation marker/count and malformed skip counts on corrupt/limit fixtures; no raw corrupt line/canary/control bytes in stdout/stderr; absent success shape; lower injected `LogLimits` cuts deterministically; zero-write/no lock/temp/mkdir. |
| A4 | Purge dry-run (`logs_test.go`) | `logs purge --dry-run` succeeds without TTY/confirmation/prompt/stdin read on absent/present/corrupt fixtures; exact JSON/human preview summary/counts; zero-write tree snapshot; unsafe layout returns `environment.permission` (3) with zero writes; `--no-input` accepted no-op for dry-run; same preview predicts eventual real summary. |
| A5 | Real purge TTY/consent gates (`logs_consent_test.go`) | Cases: stdin not TTY (stdout/stderr TTY true/false), stderr not TTY, `--no-input` on full TTY, prompt environment unavailable/`Stdin=nil`, all yield `consent.required` (exit 5), details `operation:"logs.purge"` and bounded `reason` (`stdin_not_tty`/`stderr_not_tty`/`no_input`/`prompt_unavailable`), no preview/prompt text emitted, stdin read count 0, tree unchanged, no log/state/cache creation, no runner/elevation/network. `--json` does not imply `--no-input`; on TTY JSON mode preview+prompt go to stderr while stdout receives exactly one final envelope. Operand rejection precedes TTY gate; euid-0 precedes operands/gates. |
| A6 | Interactive confirmation/default-No/cancel/prompt failure (`logs_consent_test.go`) | Inputs `y`, `yes`, `Y`, `YES` confirm and execute real purge; `n`, `no`, empty line, EOF, closed input, >4096-byte line, `maybe`, control/invalid UTF-8, whitespace-only decline/cancel with `cancelled` (exit 5) and appropriate reason, no changes; prompt text ends `[y/N]` (default No) and appears only on stderr; human final summary only stdout, JSON one envelope on stdout with preview/prompt stderr; prompt write/read I/O failure maps `io.error` (exit 1) with no changes/no success; context cancellation during preflight/prompt wait/deletion maps `cancelled` (exit 5) or `io.error` without success; checked reason/exit/ordering per contract. |
| A7 | Euid-0 refusal (`logs_consent_test.go`/`logs_privacy_test.go`) | `logs status`, `logs show`, `logs purge`, `logs purge --dry-run`, with/without operands or `--no-input` all return `policy.root_execution_denied` (exit 5) before config/log/state/stdin access; injected `FSOps` trace records zero filesystem operations; tree unchanged; help/version remain allowed as root with no state/config access; details identify command only. |
| A8 | Error mapping/details/privacy (`logs_privacy_test.go`) | Typed `logmanage`/app errors map to `environment.permission` (3), `environment.state_unavailable` (3), `environment.lock_busy` (3), `consent.required` (5), `cancelled` (5), `plan_changed` details, `io.error` (1), `usage.*` (2); failure envelope has `data:null` and exact code/message/details keys; human error stderr only stdout empty; paths/causes/log contents/secrets never echoed; success/privacy canaries absent across stdout/stderr/envelopes. |
| A9 | Root/layout attack paths through app (`logs_privacy_test.go`) | App-level fixtures for symlink/hardlink/wrong-mode/owner/special-bit/FIFO ops on logs paths produce same fail-closed codes and zero writes as package tests, including lock sidecars; no fallback read/write outside logs; no pacman/git/gpg/elevation/network calls. |
| A10 | Zero-write/refusal snapshots (`logs_test.go`, `logs_consent_test.go`, `logs_privacy_test.go`) | Every success read-only command, dry-run, gate refusal, operand/usage error, config-isolation case, root denial, corrupted/unsafe error, and prompt failure compares full tree snapshots and asserts no new dirs/locks/temps/chmod/rename/unlink; state/cache/config/unknown-file sentinels unchanged. |

### 4.5 Logging integration in app (`logging_integration_test.go`, `logging_failure_test.go`, `logging_privacy_test.go`)

**Eligible vs excluded commands.** The eligibility/mapping table in
[`logging-integration-v0.4.md`](logging-integration-v0.4.md) is normative. Tests MUST cover every
eligible mutating command through real app command handlers with injected
fakes/temp XDG paths, and every excluded/refused class below. At minimum,
eligible real mutating paths are: official real `install`, `remove`, `upgrade`
(`command.start`, `transaction.start`, `transaction.finish`, `command.finish`);
`source add`, `source remove`, `source enable`, `source disable`
(`command.start`, `command.finish`); `aur review` (`approval.changed` only, on
the audit sink, only when a new durable approval record is created, and no
`command.*`); `aur build` (`build.start`, `build.finish` only); and `repair`
(`command.start`, `command.finish` after interactive confirmation;
`repair --cache-maintenance` is a `repair` invocation eligible only under the
integration contract's repair boundary when its confirmation succeeds).
Excluded: all read-only commands (`search`, `info`, `list`, `upgradeable`,
`source list`, `aur search`, `aur info`, `doctor`, `cache status`, `cache
verify`), all `cache.*` commands including real and `--dry-run` `cache prune`,
`aur install`, all `logs.*`, all `--dry-run` paths, help/version, usage errors,
config/environment errors, euid-0/offline/non-TTY/consent/plan refusals, and
any path rejected before the eligible operation begins.

| ID | File / case focus | Key assertions |
| --- | --- | --- |
| I1 | Eligible command records with injected writers/clock/ID (`logging_integration_test.go`) | Table over eligible commands uses a `Deps.NewLogger` factory returning a logger with separate `bytes.Buffer` operational/audit writers, fixed `Now`, fixed `InvocationID`, fixed `AppVersion`, fixed component; records parse as one JSON object per line with exact schema/fields/per-event allowlist; ts fixed UTC ms; same invocation ID across all records of one invocation; `seq` increments independently per stream; exact event mapping per operation: official `install`/`remove`/`upgrade` emits `command.start`, `transaction.start`, `transaction.finish`, `command.finish`; `source add`/`source remove`/`source enable`/`source disable` and `repair` emit `command.start`/`command.finish` only; `aur build` emits `build.start`/`build.finish` only; `aur review` emits only audit `approval.changed` on a new durable approval and no `command.*`; result/error_code/exit_code/duration_ms/target_count/package_base/commit/log_retained/operation fields match the integration contract; no records for excluded/refused paths; no output/envelope changes caused by logging. |
| I2 | Operational vs audit routing (`logging_integration_test.go`) | The only integration audit event is `approval.changed` (new `aur review` approval only); it writes only to the audit writer/files and never operational. Operational events (`command.*`, `transaction.*`, `build.*`) write only to the operational writer/files and never audit. No cross-routing; independent seq; audit file never created for purely operational invocation and vice versa; with real temp `Dir`, file paths are exactly `<state>/pscku/logs/pscku.log`/`pscku-audit.log` (`0700`/`0600`). |
| I3 | Failures, duplicates, and multiplicity (`logging_integration_test.go`) | Operation failure after eligibility logs bounded failure result (`failure` or `cancelled`) and canonical `error_code` once, never raw cause/child output; no duplicate records across JSON/human/quiet/verbose or repeated envelope writes; exactly one record per mapped event/line per invocation; multiple sequential invocations use distinct invocation IDs (or their injected values) and never merge sequences; audit and operational records are complete lines under concurrent/concurrent-ish invocations (race run). |
| I4 | Excluded/refused paths zero logging I/O (`logging_failure_test.go`) | With injected writers and/or temp logs dir plus `FSOps` recording logger path operations: read-only commands, `cache.*` (including real and `--dry-run` `cache prune`), `aur install`, `logs.*`, `--dry-run`, help/version, usage errors, malformed config, euid-0 refusal, offline refusal, TTY/consent refusal, operand/validation errors, and preflight refusals create no logs directory/file/lock, write zero bytes, and leave tree snapshots unchanged; excluded commands never open logs path. |
| I5 | Sink failure is non-fatal (`logging_failure_test.go`) | Inject failing writer/short writer/audit-only failure, `New` failure (logs dir symlink/0755/file blocker/wrong owner via `Euid`), rotation/lock/write failure; eligible operation still performs intended mutation/gate and returns its normal exit/envelope/human output (success or operation-defined error), no panic, no hang, no fallback logging to stdout/stderr, no retry loop, no duplicate write attempt; error/cause/canary not leaked into any output; no partial/corrupt line appended; operation does not claim logging succeeded. |
| I6 | No secret/raw-output canaries (`logging_privacy_test.go`) | Run representative eligible commands with canaries in env/config/URL userinfo/query/token/child stdout/stderr/search terms/package description/home path/control sequences; scan stdout, stderr, JSON envelopes, human output, operational/audit logs, rotated logs, state/cache/config snapshots for raw canary/child output/argv/env; all absent; allowlisted fields only, values sanitized/marked, control chars cannot split JSONL or human lines; log files/rotations under umask `0022` remain private; `logs show` over generated logs exposes no canary/raw child output. |
| I7 | Rotations/size/retention integration (`logging_integration_test.go`) | Inject small rotations via a `Deps.NewLogger` factory returning a logger with small operational/audit rotation config; repeated eligible invocations create bounded rotations with expected names/active limits, no lost/duplicate complete records, retained lock sidecars, and no writes outside temp logs dir; logs never appear under cache/config/workspace/state `v1` other than `logs/`. |
| I8 | State/audit side effects and invocation ID format (`logging_integration_test.go`) | Non-logging durable state mutations remain exact (no extra approvals/consents/pins/config/cache changes from logging); audit records for newly created approvals correspond to existing durable approval records and no consent events are emitted; generated production invocation ID is valid nonempty bounded token when not injected; injected ID passes through unchanged; component/app_version values match contract. |

### 4.6 Built-binary end-to-end (`internal/e2e/logs_test.go`, `internal/e2e/logging_test.go`)

All E-tests build the real binary through existing `requireBinary`/`TestMain`,
use isolated temp `HOME`/`XDG_*`/`TMPDIR`/hostile cwd, fakebin tool shims, and
the existing local loopback no-network sentinel. They must assert zero shim
calls and zero network attempts for logs/help/version/refusal cases, and must
never require a real TTY/root/package tool.

| ID | Scenario | Key assertions |
| --- | --- | --- |
| E1 | Built help/version/logs grammar without config (`logs_test.go`) | `--json` and human help for root/`logs`/each command; JSON topics `pscku`/`logs`/`logs.status`/`logs.show`/`logs.purge`; help text contains usage and rejects advertised unsupported flags; unknown/missing subcommands, operands, rejected flags (`--offline`/`--config`/`--yes`/`--profile`/`--root`) exit 2 with exact codes; malformed config secrets + invalid `PSCKU_*` ignored; version command/flag default is `0.4.0` exact JSON data `{"name":"pscku","version":"0.4.0"}` and human line starts `pscku 0.4.0`; no state/cache dirs created, snapshots unchanged, no shims/network. |
| E2 | Built logs status/show/purge --dry-run lifecycle (`logs_test.go`) | Isolated temp fixtures for absent/present/corrupt/unsafe/truncated; run JSON and human; exact exits/codes/shapes/templates vs fixture counts; zero-write tree snapshots; no stdin consumption (pipe leftover preserved); no prompts; no shims/network/root/pacman. Unsafe fixture returns `environment.permission` exit 3 with no content changes; corrupt/truncated outputs bounded. |
| E3 | Built real purge refusal gates (`logs_test.go`) | Bare `logs purge`, `logs purge --json`, `logs purge --no-input`, `logs purge` with piped `y\n`, and `logs purge` with stdin `/dev/null` all return `consent.required` exit 5 (because stdin/stderr are non-TTY), details/reason exact, no preview/prompt text, stdin pipe leftover still contains `y\n` for piped case, tree byte-identical, one JSON envelope where requested; interactive confirm/default-No/prompt success covered by in-process TTY seams (A6) rather than requiring a PTY. |
| E4 | Built real logging files on eligible mutation (`logging_test.go`) | Seed valid external source registry fixture under temp XDG (mode-valid registry, no tools needed); run `source disable` then `source enable` with `--json`/human; verify only state logs files created (`logs/pscku.log`, audit only if mapped), modes `0700`/`0600`, valid one-object-per-line JSONL, fixed/format-valid invocation IDs (nonempty distinct for two invocations), schema/fields/allowlisted events, operation result matches exit, no duplicate records, no writes outside temp XDG, no shim/network calls, `logs status/show` reflect generated logs and remain zero-write. |
| E5 | Built sink failure non-fatal (`logging_test.go`) | Precreate temp logs dir/paths as symlink, `0755`, or regular-file blocker (and foreign ownership via fixture where injectable is unavailable, so mode/symlink/blocker are used in binary), run eligible `source disable`; operation still succeeds with normal JSON/human output/exit, target/sentinel tree unchanged, no log fallback into stdout/stderr/other dirs, no panic, canaries absent. |
| E6 | Built secret/hygiene/cwd regression (`logs_test.go`, `logging_test.go`) | Hostile cwd, env secret sentinel, URL token/password in rejected `source add` and malformed config errors, secret child output from shims; run logs/help/version/eligible mutation/error commands; `assertNoSecretLeak`/`cacheAssertNoSecrets` pass over stdout/stderr/envelopes/logs and full snapshot; no raw secrets/controls in logs/rotations/show; no shim calls for logs/help/version/refusals; zero network attempts; writable/unsafe cwd never used for logs. |
| E7 | Existing binary journeys/regression (`internal/e2e/*` existing tests + updates) | Existing v0.2/v0.3 CLI/cache/offline/AUR/source/repair journeys continue to pass unchanged except version/help expectations updated for `0.4.0` and addition of `logs` group; no historical release note rewrites; no new module dependency; no package transaction/root/TTY requirement introduced. |

### 4.7 Release metadata and CI checks

Release/version test ownership:

- `internal/buildinfo/buildinfo_test.go`: default `Version`/`VersionString`/
  `Text`/`Data` expectations change from `0.3.0` to `0.4.0` (default human text
  exactly `pscku 0.4.0`; JSON data exact name/version).
- `internal/e2e/v02_contract_test.go`: current compiled default/dev fallback
  constants and subtest expectations become `0.4.0` / `0.4.0-dev`; the release
  script fake-toolchain fallback test asserts `0.4.0-dev` when untagged/no
  override; historical release documentation remains `v0.3.0`.
- `internal/e2e/cache_test.go`: hard-coded built-binary version expectations
  update to `0.4.0`.
- `internal/e2e/logs_test.go` E1 reasserts built default `0.4.0` for logs/help/
  version entry points.
- `.github/workflows/ci.yml`: `PSCKU_VERSION: 0.4.0`, version grep regex
  `^pscku 0\.4\.0( |$)`, JSON grep `'"name":"pscku","version":"0.4.0"'`, plus
  existing gofmt/vet/test/race/build/checksum steps.
- `scripts/build-release.sh`: untagged fallback `0.4.0-dev`; injected
  `PSCKU_VERSION=0.4.0` overrides; checksum generation/verification unchanged.

## 5. Exact verification commands and pass conditions

Run from the repository root with Go 1.23+ and a C compiler available for
`-race` (CI installs Go and runs these equivalents). Do not set `PSCKU_VERSION`
except where shown. Tests must observe no real root, network, TTY, or package
transaction.

| Step | Command | Expected pass condition |
| --- | --- | --- |
| 1 | `go test -count=1 ./internal/logging ./internal/logmanage ./internal/repair ./internal/cliargs ./internal/app ./internal/e2e` | All six packages `ok`, exit 0; no `FAIL`, no `DATA RACE`; no test requires a real TTY/root/network/tool; only documented environment skips (none in CI). |
| 2 | `go test -count=1 ./...` | Every package `ok`, exit 0; default suite offline/non-root with fakes/temp dirs; no host state modified. |
| 3 | `go test -race -count=1 ./...` | Every package `ok`, exit 0; race/concurrency/lock tests (including logging and purge/logger concurrency) clean, zero `DATA RACE`/`FAIL`. |
| 4 | `go vet ./...` | Exit 0, no vet findings. |
| 5 | `make fmt-check` | Exit 0; `gofmt` reports no files. |
| 6 | `env PSCKU_VERSION=0.4.0 make release` | `make test`, `vet`, `fmt-check`, build, and checksum verification succeed; `dist/pscku` and `dist/pscku-helper` built with `CGO_ENABLED=0`; `dist/SHA256SUMS` verification reports `pscku: OK` and `pscku-helper: OK`. |
| 7 | `./dist/pscku version \| grep -Eq '^pscku 0\.4\.0( \|$)'` and `./dist/pscku --json version \| grep -F '"name":"pscku","version":"0.4.0"'` | Both exit 0; human line begins `pscku 0.4.0` (optional commit/date suffix is allowed); JSON envelope data is exactly name/version `0.4.0`. |
| 8 | `(cd dist && sha256sum -c SHA256SUMS)` | Both binary checksum lines end `: OK`; exit 0. |
| 9 | `./dist/pscku --json help logs`, `./dist/pscku --json help logs status`, `./dist/pscku --json help logs.status`, `./dist/pscku --json help logs show`, `./dist/pscku --json help logs.purge`, `./dist/pscku --json logs purge --help` | Exit 0; one envelope with `command:"help"`; topics `logs`, `logs.status`, `logs.status`, `logs.show`, `logs.purge`, `logs.purge`; help text has exact command usage and advertises no unsupported flags. |
| 10 | Isolated XDG smoke (below) | `logs status`/`logs show`/`logs purge --dry-run` absent exit 0 with exact absent JSON shapes and zero writes; real purge with `/dev/null` and `--no-input` exit 5 `consent.required` with `data:null` and state/logs dirs absent; rejected flags exit 2 `usage.unsupported_flag`; help/version no-config/zero-write; no config/state/cache/log dirs created outside the temp root. |
| 11 | `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o /dev/null ./cmd/pscku` and same for `./cmd/pscku-helper` | Both exit 0; report as cross-build only, not native arm64 execution. |
| 12 | `git status --short` and `git diff --check` | No unrelated modified/untracked files in the worktree; `git diff --check` exits 0 (no whitespace errors). For release, `git diff -- go.mod go.sum` is empty (no new dependencies). |

Isolated XDG release smoke (step 10):

```sh
TMP="$(mktemp -d /tmp/pscku-v04-smoke.XXXXXX)"
trap 'rm -rf -- "$TMP"' EXIT
mkdir -m 700 "$TMP/home"
ENVV=(env -i HOME="$TMP/home" XDG_STATE_HOME="$TMP/state" XDG_CACHE_HOME="$TMP/cache" XDG_CONFIG_HOME="$TMP/config" NO_COLOR=1 TERM=dumb TMPDIR="$TMP")

# Absent logs: read-only commands succeed with zero writes.
"${ENVV[@]}" ./dist/pscku --json logs status
"${ENVV[@]}" ./dist/pscku --json logs show
"${ENVV[@]}" ./dist/pscku --json logs purge --dry-run
test ! -e "$TMP/state" && test ! -e "$TMP/cache" && test ! -e "$TMP/config"

# Real purge refusals happen before path creation/prompt/stdin read.
"${ENVV[@]}" ./dist/pscku --json logs purge < /dev/null   # expected exit 5 consent.required
"${ENVV[@]}" ./dist/pscku --json logs purge --no-input     # expected exit 5 consent.required
test ! -e "$TMP/state"

# Rejected flags/config/offline/root are usage errors and never read config.
"${ENVV[@]}" ./dist/pscku --json logs status --offline            # expected exit 2 usage.unsupported_flag
"${ENVV[@]}" ./dist/pscku --json logs status --config /nonexistent # expected exit 2 usage.unsupported_flag
"${ENVV[@]}" ./dist/pscku --json logs purge --yes                 # expected exit 2 usage.unsupported_flag

# Help/version ignore bogus/malformed config and environment without writes.
"${ENVV[@]}" PSCKU_CONFIG=/nonexistent PSCKU_PROFILE=missing PSCKU_OFFLINE=invalid ./dist/pscku --json logs status --help --bogus
"${ENVV[@]}" PSCKU_CONFIG=/nonexistent ./dist/pscku --json --version
"${ENVV[@]}" PSCKU_CONFIG=/nonexistent ./dist/pscku version
test ! -e "$TMP/state" && test ! -e "$TMP/cache" && test ! -e "$TMP/config"
```

Seeded present-layout smoke (step 10 continuation, optional before release):
create only under `$TMP/state/pscku/logs` with modes `0700`/`0600`, write valid
JSONL records plus a persistent `.lock` and unknown file, then run `--json logs
status`, `--json logs show`, `--json logs purge --dry-run` and compare a
checksum/snapshot of `$TMP` before/after (must be identical); real purge remains
non-TTY-refused in shell. Interactive purge success is verified by in-process app
tests (A6), not by a shell smoke test requiring a PTY.

Additional CI expectations (assert by inspecting workflow/script or running
the equivalent commands above):

- `grep -n 'PSCKU_VERSION: 0.4.0' .github/workflows/ci.yml` exits 0 and both
  version/checksum steps are present.
- `grep -n '0.4.0-dev' scripts/build-release.sh` exits 0.
- Local `go test -race -count=1 ./...` plus `make fmt-check`, `make vet`, `make
  release` reproduce the CI job commands with `PSCKU_VERSION=0.4.0`.
- Release evidence must report commands actually run, exact tool versions
  (without secrets), and explicitly list what was not verified (real TTY/root/
  package tools/network/native arm64, if applicable). Never claim a check that
  was not run.

## 6. Limitations and non-goals

- **No real root/euid 0.** Gate behavior is verified with `Deps.Euid` and
  package UID seams; real kernel DAC behavior for foreign-owned paths and real
  root execution/helper audit are not tested. Foreign-owner rejection uses
  injected expected UID rather than `chown` (which would require root).
- **No real TTY.** Prompts use injected `tty.TTYState`, in-memory stdin/stderr,
  and failure/EOF/overlong readers. Real PTY/TTY ioctls, terminal signals, and
  interactive built-binary confirmation are not part of the default gate;
  built-binary real purge only tests non-TTY refusal.
- **No live network/DNS/TLS.** Logging is local; built-binary tests assert zero
  attempts via the existing loopback-only sentinel and shim environment. No
  telemetry, upload, remote diagnostics, or network fallback is implemented or
  tested.
- **No real package/tool transactions.** No real pacman, pacman-conf, git, gpg,
  makepkg, bwrap/podman/systemd-nspawn, sudo/helper, or keyring operations and
  no host package/cache/state mutation. External commands are fakes or fakebin
  shims on temp roots.
- **No real crash/power-loss or storage forensics.** `FSOps`/writer fault
  injection simulates syscall/write/rotation/unlink failures but cannot prove
  crash atomicity, filesystem/disk behavior, secure erasure, backup/snapshot
  deletion, or tamper resistance. Logs remain best-effort user-local records;
  same-user processes and backups can alter/retain copies outside purge's scope.
- **No performance/benchmark or extended fuzzing gate.** Race tests and fixed
  limit boundary tests are correctness gates; wall-clock timing, throughput, and
  long-running fuzz campaigns are separate non-default activities.
- **No claim about future execution.** This strategy defines acceptance tests
  and commands; test results must be recorded from actual runs and must not be
  inferred from this document.
