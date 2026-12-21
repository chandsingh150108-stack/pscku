# pscku v0.4 logging lifecycle and integration test strategy

**Status:** Normative test strategy companion to
[`logs-cli-v0.4.md`](logs-cli-v0.4.md) and
[`logging-integration-v0.4.md`](logging-integration-v0.4.md) for pscku v0.4. It defines the
deterministic unit, package-lifecycle, app/CLI, built-binary end-to-end,
security/privacy, and release acceptance tests for `internal/logging` hardening,
the new bounded log lifecycle package `internal/logmanage`, the
`logs status|show|purge` commands, and structured logging integration for
eligible mutating commands. It adds no implementation code and does not change
v0.1-v0.3 contracts except where v0.4 explicitly adds logging behavior and
version metadata.

The v0.4 architecture design record
[`logging-architecture-v0.4.md`](logging-architecture-v0.4.md) is referenced by
the logging contract set for package boundaries and ownership context, and
lives alongside this document under `docs/design/`. The implementation-seams
section of [`logs-cli-v0.4.md`](logs-cli-v0.4.md) is the normative owner of the
`internal/logmanage` API/seam spellings; Section 2.2 below records the seam
requirements those tests depend on.

**Normative language.** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119.
Test file paths, package names, helper names, command names, exit statuses, and
verification commands in this document are normative. All timestamps are UTC;
tests use an injected fixed/stepped clock and never assert wall-clock durations.
Release metadata targets `0.4.0`; an untagged build with no version override
falls back to `0.4.0-dev`.

**Related contracts:** [`logs-cli-v0.4.md`](logs-cli-v0.4.md) (product
contract for `logs status|show|purge`, fixed limits, JSON/human templates,
layout/safety validation, closed `logs.corrupt` reasons, and error details),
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
   appends/rotation/retention, bounded lock acquisition, and fail-safe errors
   that never leak attempted values.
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

**Normative command distinctions (test-visible behavior):**

- `logs status` is **metadata-only**: it validates `LogsDir` and recognized
  entry metadata via `lstat`/directory-listing style metadata inspection,
  never opens recognized log files for reading, never reads/hashes/parses log
  content, never returns `logs.corrupt` for content findings or scan truncation,
  and never writes/locks. Scan limit is reported as `truncated:true`.
- `logs show` validates records strictly and **fails closed on the first bad
  record** in deterministic order with `logs.corrupt` (exit `1`), `data:null`,
  exact record-level details, and no partial/skipped record list or malformed
  count. It never emits raw rejected line bytes or decoded invalid values.
  Truncation at `MaxShowRecords`/`MaxShowBytes` is success and stops validation
  after the stopping point (documented limitation).
- `logs purge` does **not parse JSONL content** in preview, dry-run, preflight,
  revalidation, or execution. Layout-valid recognized log files with malformed,
  truncated, or otherwise corrupt content are plan-eligible and purgeable when
  their metadata is safe and their bytes can be hashed within
  `PurgeMaxRevalidateBytes`. Unsafe recognized metadata/layout is refused
  (`environment.permission`). Unknown/noncanonical entries, including `.0`,
  `.01`, `.0001`, 19-digit suffixes, regular files, directories, symlinks, and
  FIFOs, are preserved untouched. `.999` is a **canonical rotation** planned
  for purge/show/status.
- `logs show` output is **structural-only**: schema validation plus structural
  JSON/control escaping, with no semantic redaction of allowlisted values. A
  malicious hand-crafted file that satisfies the schema may display arbitrary
  valid allowlisted values; rejected/forbidden raw lines never appear.
- Real purge `plan_changed` and I/O-failure paths guarantee **zero unlink calls
  only before the first successful unlink** (preflight, gate, pre-unlink
  re-plan/revalidation). Once the first unlink succeeds, mid-execution drift,
  cancellation, or unlink/I/O failure may leave partial progress (already
  removed leaves stay removed), MUST issue no further unlinks after the
  failure/drift is observed, and MUST NEVER be reported as success; retry is
  idempotent. Multi-file unlink is not crash-atomic and that limitation is
  documented, not hidden.

The fixed user log layout remains below `$XDG_STATE_HOME/pscku/logs/` (default
`$HOME/.local/state/pscku/logs/`):

| Entry | Meaning | v0.4 mutation rule |
| --- | --- | --- |
| `pscku.log` | Active operational JSONL stream | Written only by logger; removed only by confirmed real `logs purge`. |
| `pscku.log.<N>` (`N>=1`, canonical `^[1-9][0-9]{0,17}$`, including `.999`) | Operational rotations | Created/removed by logger rotation/retention; removed only by confirmed real `logs purge`. |
| `pscku-audit.log`, `pscku-audit.log.<N>` | Active/rotated audit stream | Same rules as operational stream; only audit events are routed here. |
| `pscku.log.lock`, `pscku-audit.log.lock` | Persistent advisory lock sidecars, mode `0600` when present | Never unlinked by logger, status, show, dry-run, or purge; retained with original content/mode/identity. Real purge may create missing sidecars `0600` after confirmation. |
| Noncanonical rotation lookalikes (`.0`, `.01`, `.0001`, 19-digit) and unknown regular files/directories/symlinks/FIFOs | Unknown entries, not owned by v0.4 log lifecycle | Counted by status as unknown; never followed, opened, validated, or modified by show/preview/purge; preserved by purge. |
| `<state>/pscku/v1/**`, config, cache, other state | Durable user data outside logs | Never modified or accessed by any `logs.*` command; tested as retained state with access traces. |

### 1.2 Invariants every test area must pressure

| ID | Invariant | Required negative/security pressure |
| --- | --- | --- |
| LOG-I1 | User-only logs and write-time privacy | Canary secrets in env/config/URLs/child output/fields; control characters; generated JSONL, rotations, audit, errors, and app integration outputs scanned. Generated records never contain raw secrets/child output. |
| LOG-I2 | Read-only commands are zero-write | `logs status`, `logs show`, `logs purge --dry-run`, and all refusals/gates issue zero filesystem writes, lock creation, mkdir, chmod, chown, truncate, rename, unlink, or fsync; stdin unread when gated; expected lock sidecars `0600` are unchanged members of fixture file sets. |
| LOG-I3 | Path confinement fails closed | Symlinked directory/stream/lock/rotation (recognized names), hardlinked recognized files, wrong owner/mode, special bits, recognized FIFO/device/directory replacements, and path escapes are refused without modifying targets. Unknown symlink/FIFO/dir entries are preserved untouched. |
| LOG-I4 | Fixed bounds and deterministic truncation/failure | Record/field/array/detail/scan/read/show limits are fixed and tested at boundary values; show fails closed on first corrupt record with exact details and no partial data; truncation is reported honestly; no unbounded allocation or panic. |
| LOG-I5 | Logging is fail-safe and non-fatal | Failing/short/unsafe sinks return bounded errors or no-op; the invoked operation's exit/output/state behavior is unchanged; no raw cause/canary leaks; partial-write/dropped-record limitations documented. |
| LOG-I6 | Consent/root gates precede effects | All executed `logs.*` commands refuse euid 0 before `LookupEnv`/path resolution/Lstat/ReadDir/open/scan/prompt/stdin; real purge requires stdin TTY, stderr TTY, no `--no-input`, prompt environment in that order; refusals/cancels make no changes and read no stdin when gated. |
| LOG-I7 | Purge is layout-allowlist-only and preflight-first | Only canonical active/rotated stream files are removable; locks, unknown entries, and durable state survive; preflight/pre-first-unlink revalidation failures issue zero unlink calls; drift/failure stops further unlinks, never reports success, and mid-execution partial progress is honest. |
| LOG-I8 | No config/sibling dependence and clean help/version | `logs.*`, help, and version never load config/registry/profile/offline env or access sibling `v1/**`/config/cache paths or create log/state/cache paths. |
| LOG-I9 | Release is exactly 0.4.0 with 0.4.0-dev fallback | Default build, injected release version, CI checks, built help/version, and checksums agree on `0.4.0`; untagged/no-override release-script fallback is exactly `0.4.0-dev`. |
| LOG-I10 | Structural display, not semantic redaction | `logs show` validates against the closed schema and escapes structurally; rejected raw lines are never echoed; schema-valid allowlisted values are displayed without additional semantic redaction (explicitly tested/documented, not falsely asserted absent). |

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
  suites. Lock-timeout tests MUST use the injected bounded-wait seam/FSOps
  flock hook/fake clock (or a very short injected wait) and complete without
  real waits (logs purge `LockWait=2000` ms; logger `MaxLockWait=500` ms); they
  MUST NOT assert elapsed wall-clock values.

Built-binary tests may build the real `cmd/pscku` binary once via `TestMain` and
execute it with isolated XDG paths, fakebin tools, and no controlling TTY. Real
TTY confirmation success in a live terminal, real root behavior, real package
transactions, crash/power-loss filesystem durability, and live network are
explicitly outside the default gate.

## 2. Test seams, files, and helper reuse

### 2.1 Normative test/ownership file map

| Area | Package / file(s) | Status | Primary responsibility |
| --- | --- | --- | --- |
| Logger hardening/bounds | `internal/logging/hardening_test.go`, `internal/logging/bounds_test.go`, `internal/logging/contract_extra_test.go` | New | Path attacks, ownership/mode/special-bit refusal, rotations/retention/caps/sequence scope, concurrency/race, disabled/injected-writer/level behavior, env path resolution, writer/lock/rotation fault injection and bounded errors. |
| Logger privacy regressions | `internal/logging/privacy_canary_test.go` (extend `internal/logging/regression_test.go`/`logging_test.go` where natural) | New + extend | Write-time canaries for every event/field/secret form/rotation; JSONL injection and sanitizer idempotence. |
| Bounded lifecycle package | `internal/logmanage/fixtures_test.go`, `limits_test.go`, `status_test.go`, `show_test.go`, `validation_test.go`, `purge_test.go`, `security_test.go`, `regression_test.go`, `concurrency_test.go`, `contract_extra_test.go` | New package/tests | Bounded status/show/preview/purge APIs, fixed limits, closed corrupt-reason matrix, schema validation, layout/preflight/revalidation, lock/retention/zero-write/fault/race matrices. |
| Preview opacity external test | `internal/logmanage/preview_external_test.go` (`package logmanage_test`) | New | External-package proof that `PurgePreview` plans cannot be constructed/forged; nil/zero/foreign preview `Purge` behavior is fail-closed with zero writes/locks/unlinks. |
| CLI grammar/help | `internal/cliargs/logs_test.go`, `internal/cliargs/logs_contract_extra_test.go` plus updates to `internal/cliargs/parse_test.go` | New + update | `logs` group/subcommands/help/version grammar, option applicability/conflicts/short-circuit, operands preserved for app rejection, full applicability coverage. |
| App `logs.*` behavior | `internal/app/logs_test.go`, `internal/app/logs_contract_extra_test.go` | New | Exact JSON/human shapes, absent/present/corrupt-content/unsafe/truncated, config/sibling isolation, stream separation, color/quiet/verbose, zero-write, new app-local `logsApp*` helpers. |
| App consent/root gates | `internal/app/logs_consent_test.go`, `internal/app/logs_contract_extra_test.go` | New | TTY/`--no-input`/prompt gates, default-No decline/EOF/overlong/invalid, confirm/JSON prompt on stderr, prompt failure, euid-0 ordering before `LookupEnv`/Lstat/stdin, cancellation. |
| App logs privacy/attacks | `internal/app/logs_privacy_test.go`, `internal/app/logs_contract_extra_test.go` | New | Layout attacks through `Deps.LogLimits`/`FSOps`, exact error mapping/details, secret/content/path canaries, zero-write snapshots, no sibling access traces. |
| Logging integration | `internal/app/logging_mutate_test.go`, `internal/app/logging_source_test.go`, `internal/app/logging_aur_review_test.go`, `internal/app/logging_aur_build_test.go`, `internal/app/logging_repair_test.go`, `internal/app/logging_integration_extra_test.go` | New | Eligible mutating commands with injected writers/clock/invocation ID, per-outcome events, routing, no duplicates, duration/call-count determinism, excluded/refused zero-write. |
| Repair execution hooks | `internal/repair/repair_test.go` (update with hook coverage) | Update | `repair.Options.OnExecutionStart`/`OnExecutionFinish` called exactly once after accepted confirmation, never on check-only/pre-confirmation errors/declined/cancelled confirmation, including post-confirmation execution failure/cancellation; requested-category count inputs. |
| Integration failure semantics | `internal/app/logging_mutate_test.go`, `internal/app/logging_source_test.go`, `internal/app/logging_aur_review_test.go`, `internal/app/logging_aur_build_test.go`, `internal/app/logging_repair_test.go`, `internal/app/logging_integration_extra_test.go`, `internal/app/logs_privacy_test.go` | New | Sink open/write/rotation/lock failures non-fatal for operation, no fallback/secret leak, documented partial-write behavior, no retry/recursive event. |
| Integration privacy | `internal/app/logging_mutate_test.go`, `internal/app/logging_source_test.go`, `internal/app/logging_aur_review_test.go`, `internal/app/logging_aur_build_test.go`, `internal/app/logging_repair_test.go`, `internal/app/logging_integration_extra_test.go` | New | Secret/raw-output canaries across stdout/stderr/envelopes/new log files/rotations/new state artifacts; control injection; child-output canaries through fakes. |
| Built-binary logs e2e | `internal/e2e/logs_test.go` | New | Help/version/grammar no-config; `logs status/show/purge --dry-run` fixtures; real purge non-TTY/`--no-input` gate-order refusal; zero-write/network/shim hygiene. |
| Built-binary logging e2e | `internal/e2e/logging_test.go` | New | Real log files from eligible built-binary mutation, modes including lock sidecars, JSONL/routing, sink failure non-fatal, canary scans scoped to output/new artifacts, version `0.4.0`. |
| Version-sensitive updates | `internal/buildinfo/buildinfo_test.go`, `internal/e2e/cache_test.go`, `internal/e2e/v02_contract_test.go`, `internal/e2e/logs_test.go`, `internal/e2e/logging_test.go`, `internal/cliargs/parse_test.go` | Update | `0.3.0`/`0.3.0-dev` expectations become `0.4.0`/`0.4.0-dev`; help surfaces add `logs`; historical release notes remain unchanged. |

**Production ownership/touchpoint map (for verification scope, not test code):**

| Path | Expected owner/responsibility |
| --- | --- |
| `internal/logmanage` | New bounded lifecycle package (`Status`, `Show`, `PreviewPurge`, `Purge`, `Limits`, typed `Error`, opaque `PurgePreview`), tests colocated as above. |
| `internal/logging` | Hardening, `Config.Euid`, bounded lock-wait seam (`Config.LockWait` or chosen equivalent), rotation caps/validation, tests colocated. |
| `internal/app` | `Deps.LogLimits`, `Deps.NewLogger`, `Deps.AppVersion`, `Deps.InvocationID`, `logs.*` handlers, integration hooks/wrappers, tests colocated. |
| `internal/cliargs` | `logs` group grammar/help/applicability metadata and operand preservation. |
| `internal/errs` | Additive runtime code `logs.corrupt` (exit `1`); no existing mapping changed. |
| `internal/paths` / `internal/repair` | Only if helper/seam additions are required by the revised logs-cli/integration implementation seams; repair optional hooks in `repair.Options`. |
| `.github/workflows/ci.yml`, `scripts/build-release.sh`, `internal/buildinfo` | Version `0.4.0`, fallback `0.4.0-dev`, checksum/version checks. |

### 2.2 Existing seams, required new seams, and helper rules

- **`internal/logging` existing surface:** `Config{Dir, Operational, Audit, Writer,
  AuditWriter, Now, AppVersion, Component, InvocationID, Level, Disabled, Quiet}`,
  `New`, `Log`, `Info/Warn/Error/Debug`, `Secret`, `Sanitize`, `RenderDiagnostic`,
  `DefaultLogDir`, `LogDirFromEnv`, exported constants (`SchemaVersion`,
  `RedactionVersion`, `MaxRecordBytes`, `MaxFieldBytes`, `MaxAttributes`,
  `MaxArrayItems`, `FileName`, `AuditFileName`, markers). Existing test helpers
  to reuse: `fixedClock`, `intPtr`, `int64Ptr`, `boolPtr`, `readLines`,
  `decodeLine`, `failingWriter`, `shortWriter`.
- **Required `internal/logging` seams:**
  - `Config.Euid func() int` optional owner-check seam; nil means `os.Geteuid`.
    Used so foreign-owner rejection is testable without root/chown.
  - `Config.LockWait` (bounded lock-acquisition wait) or the equivalent chosen
    bounded-wait seam from the revised logs-cli implementation seams; zero
    selects the fixed `MaxLockWait=500ms` default, positive lower test values
    are honored and clamped to `MaxLockWait`, negative/invalid values fail
    `New`, and lock failure returns a bounded error without hanging. Tests may
    also hold the sidecar `flock` via a test helper.
  - Existing exported logging APIs keep compatible signatures; filesystem
    failures are exercised with real temp-dir objects (symlinks, hardlinks,
    directory-at-file, mode bits, target collisions), injected writers, and the
    bounded-wait seam. Do not claim injection of syscall operations that the
    package does not route through a seam; `syncDir`/fsync failure assertions
    are dropped unless an FS seam exists.
- **New `internal/logmanage` package (normative API surface; exact spellings
  follow [`logs-cli-v0.4.md`](logs-cli-v0.4.md) implementation-seams):**
  - Fixed defaults and injectable `Limits` value (mirroring `cachemanage.Limits`):
    `MaxScanEntries=1024`, `MaxShowRecords=512`, `MaxShowBytes=8388608`,
    `MaxRecordBytes=16384`, `PurgeMaxRevalidateBytes=67108864`, and the bounded
    `LockWait` limit (`2000` ms). `Limits` also carries optional
    `FSOps *cache.FSOps` and owner seam `Euid func() int` (nil selects
    `os.Geteuid`). There is no directory scan-depth limit (`LogsDir` is a flat
    directory of recognized and unknown entries).
  - **Nil/zero/negative rules:** zero `Limits` (or nil `*Limits` if the
    implemented signature uses a pointer) resolves to all fixed defaults;
    nil `FSOps` resolves to `cache.DefaultFSOps()` without mutating a caller
    value; nil `Euid` resolves to `os.Geteuid`; nil `context.Context` is
    treated as `context.Background()` without panic; an already-cancelled
    context yields typed `cancelled` with per-operation details; positive
    lower test limits for scan/show/revalidate/record/LockWait are honored;
    negative numeric limits are rejected or defaulted consistently with the
    implementation seam and asserted once; no API panics on nil
    preview/context/FSOps/Euid/limits. Empty or non-absolute `logsDir` fails
    deterministically as typed `environment.state_unavailable`
    (`operation` set, `reason:"logs_unavailable"`) with zero filesystem calls
    unless the revised implementation-seams states otherwise.
  - `Status(ctx, logsDir string, lim Limits) (StatusReport, error)` —
    metadata-only; never returns `logs.corrupt`.
  - `Show(ctx, logsDir string, lim Limits) (ShowReport, error)` — strict
    fail-closed first-record validation; on error returns no partial report
    data (`data:null` at app layer).
  - `PreviewPurge(ctx, logsDir string, lim Limits) (PurgePreview, error)` —
    zero-write preflight/dry-run plan; `PurgePreview` exposes summary fields
    for rendering but keeps plan items and an internal origin/validity marker
    unexported and unconstructible outside `logmanage`. Preview reports
    `logs.corrupt` only for `scan_limit`/`revalidate_limit` (not JSONL content
    corruption).
  - `Purge(ctx, logsDir string, lim Limits, preview *PurgePreview) (PurgeReport, error)` —
    real confirmed execution using only the opaque preview plan. A nil, zero,
    foreign, or otherwise invalid preview MUST fail closed as typed
    `cancelled`/`plan_changed` (exit `5` at app layer) before locks, creates,
    or unlinks; mutating exported summary fields of a valid preview MUST NOT
    alter the executed plan.
  - Typed `Error` with bounded canonical `Code`, `Operation`, `Reason`,
    optional closed reason/stream/file/line/limit fields, `wait_ms` where
    contracted, never raw log bytes/secrets/paths. Keep typed detail fields
    sufficient for app mapping to exact contract `details` objects.
  - **`FSOps` extension details:** reuse `cache.FSOps` / `cache.DefaultFSOps()`
    as the fd-relative syscall seam, following `cachemanage`'s `fsRunner`
    pattern. Existing `cache.FSOps` routes `OpenAt`, `Write`, `Fchmod`,
    `Fstat`, `Fsync`, `FsyncDir`, `Close`, `RenameAt`, `UnlinkAt`, `Random`,
    and `Trace`. `logmanage` routes every filesystem operation it performs
    through that wrapper; if the revised implementation-seams extends
    `cache.FSOps` (or defines a logmanage superset) it must include only
    operations actually called: `Read` (log content reads/hashes),
    directory enumeration (`ReadDirent` or equivalent) for bounded scanning,
    and a lock-operation hook (for example `Flock(fd, how)` or an equivalent
    injected lock-wait/flock seam) when logmanage acquires flock directly
    rather than via an injectable locks helper. Real purge never writes,
    creates temp files, renames, or truncates log/dir entries, but it MUST
    call directory `fsync` on the validated `LogsDir` dirfd after unlink(s)
    (per unlink or per batch) via `FSOps.FsyncDir`/`Fsync` per
    `logs-cli-v0.4.md` §5.3.3 item 5. Tests MUST therefore include
    `FsyncDir`/`fsync` fault injection for real purge: an injected fsync
    failure after unlink(s) maps `io.error` (exit `1`), stops further unlinks,
    leaves honest partial progress, and is never success. Tests MUST NOT
    assert injected purge `renameat`/`write` faults because those operations
    are not performed; `Trace` records bounded directory/basename labels,
    never absolute host paths, enabling no-open/no-sibling access assertions.
  - Adapt injection helpers from `internal/cachemanage/fixtures_test.go`
    (`injectedFSOps`, `failOpenAt`, `failUnlinkAt`, `cancelOnUnlink`, and any
    still-used helper) into `internal/logmanage/fixtures_test.go`; they are
    package-private so copy/adapt rather than import test files. Keep
    `failFsyncDir`/fsync fault helpers for real purge (directory fsync after
    unlink(s), failure mapping `io.error`, stop further unlinks, never
    success); keep failure injection only for operations actually routed
    through the seam.
- **App seams to add:** `app.Deps.NewLogger func(logging.Config) (*logging.Logger, error)`
  (called lazily at most once after eligibility; nil uses `logging.New`),
  `app.Deps.AppVersion string` (override for log records),
  `app.Deps.InvocationID string` (override; empty lets `logging.New` generate a
  fresh 128-bit hex ID), and `app.Deps.LogLimits logmanage.Limits` (limit/fault
  seam mirroring `Deps.CacheLimits`), per
  [`logging-integration-v0.4.md`](logging-integration-v0.4.md) Section 8.1.
  Tests inject separate buffers via a `NewLogger` factory returning
  `logging.New(logging.Config{Writer: &opBuf, AuditWriter: &auditBuf, Now:
  fixedClock, AppVersion: "0.4.0-test", InvocationID: ...})`. Production
  invocations generate a fresh invocation ID; tests set a fixed 32-hex or
  1..64-char token. `Deps.LogLimits` zero value resolves to fixed defaults;
  its `FSOps`/`Euid` fields are used for app-level trace/fault tests. Existing
  `Deps.Euid`, `Deps.LookupEnv`, `Deps.Lstat`, `Deps.ReadDir`, `Deps.Stdin`,
  and `Deps.TTY` remain the app-level gate/trace seams; euid-0 tests wrap
  `LookupEnv`/`Lstat`/`ReadDir` with call counters or panic hooks and use a
  counting stdin reader.
- **App test helpers to reuse/define (`internal/app`):** Existing reusable
  helpers: `newTestEnv`, `envMap`, `euid` field (`Deps.Euid`), `enableTTY`,
  `setStdin`, `e.run`, `decodeEnvelope`, `envelopeErrorCode`, `emittedFailure`,
  `fixedNow`, `snapshotTree`/`assertTreeUnchanged` (add a stricter snapshot
  variant in `logs_test.go` recording mode string/uid/gid/nlink/sha256/symlink
  target so special-bit/hardlink attacks are observable), `cacheAppWrite`,
  `cacheAppMkdir`, `cacheAppRunJSON`, `cacheAppData`, `cacheAppJSONMap`,
  `cacheAppInt`, `countingReader` (defined in `internal/app/cache_test.go`),
  and `paths.Resolve(envMap(e.env))`. **`requireSuccessEnvelope`,
  `requireErrorEnvelope`, and `requireHumanError` exist only in `internal/e2e`;
  do not reference them from `internal/app` tests.** Define app-local helpers
  in `internal/app/logs_test.go` (or a new app-local helper file owned by that
  test package): `logsAppRequireSuccess(t, code, stdout, stderr, wantCommand)
  (map[string]any, map[string]any)`, `logsAppRequireError(t, code, stdout,
  stderr, wantExit, wantCode, wantCommand) (map[string]any, map[string]any)`,
  `logsAppRequireHumanError(...)`, `logsAppRunJSON(t, e, argv...)`,
  `logsAppStrictSnapshot(...)`/`logsAppAssertUnchanged(...)`, and
  `logsAppFixtures` helpers as needed.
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
   test version; fixed component `cli`. Stepped/backward clocks are explicit
   clock functions, not real time. No test derives expected timestamps,
   rotation ages, or sequence numbers from real time/randomness.
2. **Fixture families** (built once in `internal/logmanage/fixtures_test.go`
   and analogous app/e2e helpers):
   - `absent`: no `logs/` directory and no state siblings created.
   - `present`: private `logs/` (`0700`) with operational and audit active files
     plus rotations including canonical `.1`, `.2`, `.10`, and `.999` (numeric
     ordering fixture places `.10`/`.2`/`.1` explicitly), persistent `.lock`
     sidecars with mode `0600` included in expected file sets, an unknown
     regular file `notes.txt`, an unknown directory, an unknown symlink, an
     unknown FIFO, noncanonical lookalikes (`.0`, `.01`, `.0001`, 19-digit
     suffix), and a full `<state>/pscku/v1/**` sibling tree
     (sources/approvals/consents/pins/keyrings/ops/locks) plus config/cache
     siblings.
   - `corrupt-content`: valid private layout with safe metadata containing
     malformed JSONL, truncated final line, empty line, invalid UTF-8/NUL/
     control data, oversized line, unknown-field JSON record, noncanonical
     names, and unexpected extra entries. Status counts metadata and succeeds;
     show fails closed on the first bad record in deterministic order; purge
     preview/real purge treat recognized files as purgeable (no JSONL parse).
   - `unsafe-*`: each layout attack below as its own fixture case, with expected
     recognized-entry metadata hazards (symlink/hardlink/FIFO/dir/mode/owner/
     special bits) and separate unknown-entry lookalike cases that must remain
     preserved.
   - `limit-*`: fixtures with exactly `N-1`, `N`, and `N+1` entries/bytes/records
     against injected lower limits and fixed defaults, including 1023/1024/1025
     directory entries, show 511/512/513 records, and show-byte exact/exceeded
     boundaries.
   - `secrets`: canary values in env (`PSCKU_TEST_SECRET`), config, URL
     userinfo/query, child stdout/stderr, package/search text, and hand-crafted
     log content. Expected values never appear in forbidden outputs; canary
     scans over app/e2e integration cover only stdout/stderr/envelopes, newly
     written log files/rotations, and newly created/modified artifacts, never
     pre-existing user fixtures containing legitimate data (scan scope is
     computed from a before-tree snapshot or by scanning only test command
     outputs/new logs).
3. **Content generation:** Valid records are generated by `logging.New` with
   fixed clock/ID/version through public APIs, not copied ad hoc; corrupt/attack
   files are explicit test bytes. Schema-valid hand-crafted records used to
   prove show's structural-only display are explicitly retained fixtures and
   excluded from "canary must not appear" leak assertions where their
   allowlisted value is expected to display.
4. **Tree snapshots:** Zero-write/refusal/retention assertions compare full
   snapshots (path set, file type, full mode bits including special bits, UID/
   GID/nlink where available, symlink target, content sha256, directory entries)
   before and after; expected lock sidecars are `0600` in fixture file sets.
   Tests also assert no new parent directories (for example
   `$XDG_STATE_HOME/pscku/logs`) were created. Accessed-path traces assert only
   basenames inside `LogsDir` were touched and no sibling state/config/cache
   path was looked up or opened.

## 4. Acceptance test matrix

### 4.1 `internal/logging` hardening and bounded writer (`hardening_test.go`, `bounds_test.go`, `privacy_canary_test.go`, `contract_extra_test.go`)

| ID | File / case focus | Deterministic assertions |
| --- | --- | --- |
| L1 | Schema allowlist plus hardening coverage (`logging_test.go` retained; `bounds_test.go`) | Every one of the 21 events and every allowlisted field accepts only documented enum/regex/typed values; disallowed fields dropped; unknown event/invalid level error; the additive `error_code` allowlist extension is accepted on `transaction.start`/`transaction.finish`/`build.start`/`build.finish` (with all other event allowlists unchanged); exact JSON key order/compact one-line output; `seq` starts at 1 and is monotonic/unique **within an active file/stream incarnation**; restart reads valid tail seq; sequence resets to 1 after rotation (same `seq` values in different rotation files are permitted and asserted not to be treated as duplicates); overflow rejected; ts UTC millisecond format under fixed clock. |
| L2 | Fixed bounds, rotation caps, and truncation (`bounds_test.go`) | Frozen contract constants (`MaxRecordBytes=16384`, `MaxFieldBytes=1024`, `MaxAttributes=16`, `MaxArrayItems=16`, `MaxLockWait=500ms`, `MaxScanEntries=1024`, detail byte/depth/key/item/node bounds, operation/audit rotation defaults and hard caps 1 MiB/5/14d and 256 KiB/4/90d) asserted as literals; over-cap requested rotation values clamp to caps; positive below-cap test overrides honored; zero selects default; negative rotation values rejected; oversized strings clipped with `[TRUNCATED]`, valid UTF-8 boundary preserved, invalid UTF-8 becomes marker, `target_names` clipped, whole record never exceeds limit, `Sanitize`/`RenderDiagnostic` reject or bound over-limit/control inputs. |
| L3 | Filesystem permission/type attacks (`hardening_test.go`, subtests per attack) | Existing log dir `0755`/`0777`, group/world-writable parent, symlink log dir, relative/empty dir, symlink log file, symlink rotation/lock target (recognized names), hardlinked log/lock/rotation, wrong owner via injected `Config.Euid`, file mode `0644`/`0666`/`0400`/`0000`, dir mode wrong, setuid/setgid/sticky special bits on file/dir, directory/FIFO/non-regular file at recognized log/lock/rotation path all fail closed; pre-existing insecure paths are refused, never chmod/chown/repaired; symlink/hardlink target bytes remain identical; no file created after failed rotation; expected lock sidecars remain `0600`; errors use fixed messages and leak no cause/path/value; unknown entries are ignored/retained by logger (not treated as recognized targets). |
| L4 | Rotation/retention semantics (`hardening_test.go`) | Rotation at exact `MaxBytes` boundary never splits a record; record larger than rotation limit rejected without writing/truncating current; active+rotations never exceed effective `MaxFiles` (lock sidecars excluded from count/bytes but remain `0600`); numeric rotation indices only considered and numeric ordering is used (`.10` is newer/higher than `.2`, not lexicographic); `MaxAge` removes expired rotations only using injected clock (`Chtimes` fixture or stepped clock, no wall-clock assertions); unknown files (including nonnumeric suffix, noncanonical lookalikes, lock sidecars, other entries) retained; active log remains valid JSONL; `seq` resets to 1 on rotation and is unique per file; umask `0022`/`0077`/`0000` still yields `0700` dir and `0600` files/locks (existing paths never widened). Fsync is not asserted as a fault-injected rotation path unless an FS seam exists; crash durability remains a documented limitation. |
| L5 | Fault injection, bounded lock, and non-fatal writer behavior (`bounds_test.go`) | `failingWriter`/`shortWriter` errors bounded, no cause/canary in error, one write attempt/no retry, no duplicate complete record; a short/failed write may leave a partial line at a real sink boundary (documented limitation, not asserted impossible), and a subsequent logger append refuses a corrupt trailing line leaving bytes unchanged while `logs show` reports `unterminated_record`. Real-filesystem failure cases use reachable unsafe targets/collisions (directory/read-only/symlink at open/rotation/lock/stat) without assuming un-routed syscall injection; drop fsync-failure claims. Lock acquisition failure/busy: hold `pscku.log.lock` flock in a test helper, configure `Config.LockWait`/chosen bounded-wait seam (zero selects `MaxLockWait=500ms`, positive lower values honored and clamped to `MaxLockWait`) to expire promptly (or inject the lock hook); logger returns bounded error without writing and test completes without hang/no real wall-clock wait. `Config.Disabled` logger performs zero filesystem access/dir creation at any level; injected `Writer`/`AuditWriter` sinks perform zero filesystem access for any level/quiet/below-level; filesystem `New` prepares the private directory (`0700`) before first record, so below-level/quiet writes after `New` create no log/lock file and perform no write/rotation/fsync (do not assert zero directory at `New` for filesystem sink). |
| L6 | Concurrency/race (`hardening_test.go`, run under `-race`) | Existing multi-logger concurrent writes remain complete/unique per file; add concurrent operational+audit writers and rotation/retention triggers; no interleaved/half lines among successfully accepted writes, no duplicate `seq` within the same file, no lost complete lines except records legitimately discarded by bounded retention capacity (`MaxFiles`/`MaxAge`/`MaxBytes`), no deadlock; persistent lock sidecars remain `0600`; sequence uniqueness is scoped per file, not globally across rotations. Partial-write behavior under injected fault is covered by L5 and not asserted as atomic. |
| L7 | Privacy canaries and injection (`privacy_canary_test.go`, `regression_test.go`) | All secret canary classes (password/token/authorization/cookie/Bearer/Basic/JWT/PEM/API-key/URL userinfo/query/home path/email/IP/child raw output) across every event/field/detail and direct `Secret` formatting/Marshal/LogValue produce markers only; generated logs have canary absent from JSONL, rotations, audit, error strings; CR/LF/NUL/ESC/ANSI/Unicode separators/bidi/invalid UTF-8 cannot split a record or inject controls; sanitized output remains valid UTF-8; `SanitizeDiagnostic`/`RenderDiagnostic` bounds/rejects invalid enum/code/stage/detail shapes. This is write-time privacy; `logs show` structural-only display of malicious schema-valid fixtures is tested separately in M10. |
| L8 | Default path/env resolution (`logging_test.go`/`hardening_test.go`) | Absolute `XDG_STATE_HOME` wins; relative/unset/empty falls back to absolute HOME; missing/relative HOME/nil lookup errors; resolution itself creates nothing and performs no I/O. |
| L9 | API/error compatibility | Existing exported behavior/tests in `logging_test.go` and `regression_test.go` keep passing; new `Config.Euid` defaults to `os.Geteuid`; `Config.LockWait`/chosen bounded-wait seam defaults preserve production behavior; no new module dependency for logging. |

### 4.2 `internal/logmanage` bounded lifecycle APIs (`limits_test.go`, `status_test.go`, `show_test.go`, `validation_test.go`, `purge_test.go`, `security_test.go`, `regression_test.go`, `concurrency_test.go`, `preview_external_test.go`, `contract_extra_test.go`)

The exact JSON data shapes and human templates are owned by
[`logs-cli-v0.4.md`](logs-cli-v0.4.md). Tests MUST lock them with exact
field-set/type/template assertions on deterministic fixtures (not substring or
fuzzy checks). At minimum the assertions cover: `exists`, `truncated`,
`scanned_entries`, `scan_limit`/read limits, per-stream operational/audit file
and byte counts, lock/unknown counts, total files/bytes for status; bounded
ordered records with `truncated`/returned/malformed-free success data (no
malformed/skip counts) for show; `dry_run`, `exists`, and exact
removed/retained/vanished/locks summary counts/bytes for purge. Counts are
integers (not strings), booleans are booleans, arrays are `[]` not `null` when
empty, and failure data is `nil`/`null`.

| ID | File / case focus | Deterministic assertions |
| --- | --- | --- |
| M1 | Limits/defaults/API and nil/context rules (`limits_test.go`) | Exact frozen defaults asserted literally (`MaxScanEntries=1024`, `MaxShowRecords=512`, `MaxShowBytes=8388608`, `MaxRecordBytes=16384`, `PurgeMaxRevalidateBytes=67108864`, `LockWait=2000` ms); lower positive injected test limits honored; zero `Limits` (or nil pointer if used) selects defaults; nil `FSOps`/`Euid` resolve to `cache.DefaultFSOps()`/`os.Geteuid` without mutating caller values; negative numeric limits handled once consistently; no CLI option/config raises or lowers limits; nil context normalized to background without panic and already-cancelled context returns typed `cancelled` with exact per-operation `{"operation":...,"reason":"context_cancelled"}`; empty/relative logsDir returns typed `environment.state_unavailable` with no FS calls; no API panics on nil preview/context/FSOps/Euid/limits; `Purge` nil/zero/foreign preview fails `cancelled`/`plan_changed` with zero locks/writes/unlinks. |
| M2 | Status metadata-only absent/present/corrupt-content/truncated (`status_test.go`) | Absent: success `exists:false`, zero counts, `truncated:false`, fixed scan/limit fields. Present: exact per-stream active/rotation counts and lstat bytes, `.999` counted as canonical rotation, noncanonical `.0/.01/.0001`/19-digit/unknown regular/dir/symlink/FIFO counted only in `unknown_entries`, `lock_exists` reflects `0600` lock sidecars without including lock bytes, total = active+rotated. Corrupt-content fixture: **success** with metadata counts/bytes, no content read/hash/parse, never `logs.corrupt`; injected `FSOps.Trace`/metadata instrumentation proves no read-flag open of recognized log files and no read/write/unlink/lock/fsync (O_PATH metadata inspection is not a content read). Unsafe recognized metadata (symlink/hardlink/FIFO/dir/wrong owner/mode/special bits/lock unsafe) fails `environment.permission` with exact reason `logs_dir_unsafe`/`entry_unsafe`/`lock_unsafe` before content access. Scan boundary: 1023/1024 entries -> `truncated:false`; 1025 entries (sorted ascending basename) -> `scanned_entries==1024`, `truncated:true`, counts honest lower bounds; status never returns `logs.corrupt` for scan truncation. Context cancellation -> `cancelled`/`context_cancelled` exit `5` details operation `logs.status`, no success/partial output; zero writes/mkdir/lock/temp/chmod/unlink and no sibling path access trace. |
| M3 | Show strict fail-closed ordered display (`show_test.go`) | Absent: success exact empty/absent shape. Present: exact deterministic record order — operational first then audit; within stream canonical rotations in descending **numeric** order (`.10` before `.2` before `.1`), active base file last; lines ascending from 1; valid records include all allowlisted schemas/fields tested in M11. **First invalid record in deterministic order** fails `logs.corrupt` exit `1` with `data:null`, details exactly `{"operation":"logs.show","stream":"operational"\|"audit","file":"<recognized-basename>","line":<1-based>,"reason":"<closed reason>"}`, no partial records, no skip/malformed counts, no raw line/decoded value/path in errors, empty human stdout, JSON failure envelope only. Corrupt fixtures assert the first offending stream/file/line by ordering (including a later-file corruption shadowed by an earlier corrupt line). Truncation success: 512-record limit stops before validating/reading record 513; byte limit sums raw source line lengths including `\n`, stops before a record that would exceed `MaxShowBytes` with `truncated:true`, allows only bounded one-line lookahead (`<= MaxRecordBytes+1`) and total read `<= MaxShowBytes+MaxRecordBytes+1`; oversized lookahead still fails `record_too_large`; exact-fit/end-of-data leaves `truncated:false`; corruption after the stopping point is not detected (documented limitation). Read/identity race (disappear -> `io.error`, swap/symlink -> `environment.permission`) and context cancellation -> `cancelled` exit `5` details `{"operation":"logs.show","reason":"context_cancelled"}` with no partial success/writes. No lock/temp/mkdir/chmod/unlink. |
| M4 | Layout attacks and preserved unknowns across status/show/preview/purge (`security_test.go`) | For each command: symlinked logs dir or symlinked/non-directory existing ancestor, symlink/hardlink/FIFO/directory/device at recognized active/rotation/lock names, wrong owner via `Euid` seam, mode not exact `0700` dir/`0600` files/locks, special bits setuid/setgid/sticky all fail closed (`environment.permission` with exact `logs_dir_unsafe`/`entry_unsafe`/`lock_unsafe`) before content read/unlink/prompt/creation where contracted; no symlink follow/escape; attack targets remain byte-identical; zero writes on read-only/dry-run/refusal. Unknown/noncanonical lookalikes (`pscku.log.`, `pscku.log.0`, `.01`, `.0001`, 19-digit, `.tmp`, `.lock.extra`, nested dirs, control/path-like names, unknown symlink/FIFO/dir) are **preserved unknown entries**, counted only by status, ignored by show, never opened/validated/followed, never planned/removed by purge. Canonical allowlist never expands; `.999` is treated as canonical (not in unknown set). Scan-limit behavior per command: status truncates, show/purge fail `logs.corrupt` reason `scan_limit` with exact null details. |
| M5 | Purge preview/preflight/dry-run (`purge_test.go`) | Preview on absent/present/corrupt-content/unsafe/limit fixtures issues zero writes/unlinks/renames/mkdir/lock creation/chmod/temp/fsync; absent success `exists:false` all summary integers 0; present preview plans exactly canonical active+rotations (including `.999`) for both streams and preserves locks/unknowns; **layout-valid corrupt JSONL content is planned without parsing JSONL and never produces `logs.corrupt`**; preflight hashes bytes via opened `O_NOFOLLOW` fd within `PurgeMaxRevalidateBytes`; total >64 MiB boundary (`N+1`, `PurgeMaxRevalidateBytes=67108864`; preview 64 MiB + under-lock revalidation 64 MiB => total invocation `<=128 MiB`) fails `logs.corrupt` details `{"operation":"logs.purge","stream":null,"file":null,"line":0,"reason":"revalidate_limit"}` before output/no unlinks, `N` bytes succeeds; >1024 entries fails `logs.corrupt` details `{"operation":"logs.purge","stream":null,"file":null,"line":0,"reason":"scan_limit"}` no writes; preflight drift/vanished-before-output fails `cancelled`/`plan_changed` exit `5` no writes; unsafe preview `environment.permission` zero changes; context cancellation `cancelled`/`context_cancelled` operation logs.purge zero writes. Preview opacity: external `logmanage_test` cannot construct/forge a `PurgePreview` plan; nil/zero/foreign preview rejected by `Purge` as `cancelled`/`plan_changed` with zero locks/writes/unlinks; modifying exported summary fields does not change execution plan. |
| M6 | Purge execution allowlist/retention/content-agnostic/idempotence (`purge_test.go`) | Confirmed real purge removes exactly canonical active+rotated operational/audit stream files (including `.999`; including files containing malformed/truncated/invalid-UTF-8 content — purge does not parse JSONL) and reports exact actual counts/bytes; `.lock` sidecars (existing or newly created `0600`) remain with expected identity; unknown/noncanonical files, unknown symlink/FIFO/dir targets, state tree `v1/**` approvals/consents/pins/keyrings/sources/ops/state locks, config, cache, and arbitrary sentinels remain byte/mode/owner/nlink identical; no truncation/rewrite/rename of retained entries; logs dir mode stays `0700`; second run succeeds zero removals/idempotent and no errors; partial allowlist (only one stream present) handled honestly; absent logs confirmed success `exists:false` all zeros creating no locks/dirs. Expected file sets include `0600` lock sidecars before/after. |
| M7 | Revalidation, `plan_changed`, vanished leaves, deletion faults (`purge_test.go`, `regression_test.go`) | Preflight/under-lock revalidation checks identity/device+inode/type/mode/owner/nlink/size/content SHA-256/parent dir identity/canonical allowlist basename. **Before first unlink:** preflight drift, new recognized file under locks, changed identity/content/mode/nlink/symlink swap between scan and snapshot, or plan revalidation failure aborts `cancelled` exit `5` details `{"operation":"logs.purge","reason":"plan_changed"}` with data:null, **zero unlink calls** and zero removed files; locks created remain. **After first successful unlink:** simulated mid-execution drift on a later leaf (swap/content/mode/nlink/new hardlink/symlink) aborts `cancelled`/`plan_changed` exit `5`, already removed leaves remain removed (honest partial progress), **no further unlink calls** (current and remaining leaves untouched), never success, retry idempotent. Injected unlink failure after first removal returns `io.error` exit `1` details `{"operation":"logs.purge"}` with data:null, partial removed files remain, no further unlinks attempted, never success; ENOENT during unlink is vanished not error. Vanished confirmed leaf skipped and counted in `vanished_files`/`vanished_bytes`, never reported removed. Under-lock revalidation read budget would exceed (independently `<= PurgeMaxRevalidateBytes`, total invocation read/hash `<=128 MiB`) -> `cancelled`/`plan_changed` without further removals. Unsafe swap/layout -> `environment.permission` (`entry_unsafe`/`lock_unsafe`), never success, no further unlinks after detection. Context cancellation before first unlink -> zero unlinks; after first unlink -> `cancelled`/`context_cancelled`, no further unlinks, partial state honest. Tests assert exact unlink-call trace and file sets for every pre-first-unlink refusal (zero calls) and every mid-execution failure (partial progress + no success). Real purge performs directory fsync via `FSOps.FsyncDir` after unlink(s) (per unlink or batch); include injected `FsyncDir` failure assertions after first unlink -> `io.error` exit `1` details `{"operation":"logs.purge"}`, partial progress remains, no further unlinks attempted, never success. Purge performs no rename/write; do not inject or assert those purge faults. |
| M8 | Locks, concurrency, and race (`purge_test.go`, `concurrency_test.go`, run with `-race`) | **Real purge lock lifecycle:** validates existing lock sidecars (`0600`, regular, euid-owned, single-link, no special bits), opens `O_RDWR\|O_NOFOLLOW\|O_CLOEXEC`, creates missing sidecars exclusively inside validated `0700` logs dir with `O_CREAT\|O_EXCL\|O_NOFOLLOW\|O_CLOEXEC` and explicit `0600` independent of umask; acquires in fixed order **operational then audit**; holds both across revalidation/unlink; releases in reverse order **audit then operational**; files remain permanently. Test all creation counts: 0 existing/missing -> create both `locks_created:2`; one exists -> create one `locks_created:1` preserving existing identity; both exist -> `0` and identity preserved; expected lock sidecars `0600` in file sets. Busy lock: hold operational or audit lock externally -> `environment.lock_busy` exit `3` exact details `{"operation":"logs.purge","reason":"lock_busy","wait_ms":2000}`, zero deletion; if audit busy after operational acquired, release operational; cancellation/timeout before both acquired releases any acquired lock; lock unsafe -> `environment.permission`/`lock_unsafe`; created lock remains on later failure. Tests use injected bounded wait/Flock hook/fake clock so no hang/no 2s wall sleep. Status/show/dry-run never create/lock sidecars. **Concurrency/race:** concurrent `logging.Logger` writers (operational/audit/rotation) with status/show/preview/purge runs are race-clean, no partial/half lines from successful writes, no deadlock/duplicate deletes; concurrent show/status during purge/logger activity tolerate contract codes only (`success` with consistent snapshot, `logs.corrupt`, `io.error`, `environment.permission`, `cancelled`/`plan_changed`, `environment.lock_busy`) and never panic; two concurrent real purges serialize on locks (one may report `lock_busy` or see vanished/absent idempotent zero removals; no duplicate-removal success/panic); lock content/mode identity semantics preserved. |
| M9 | Fault injection/error privacy (`regression_test.go`) | `cache.FSOps` (or revised logmanage seam) injects failures only for operations actually routed and used by the lifecycle operation: openat/read/readdirent/fstat/close/unlinkat/lock hook, and `FsyncDir` for real purge directory fsync after unlink(s); `FsyncDir` failure injection IS asserted (maps `io.error` exit `1`, stops further unlinks, never success); no rename/write/random purge assertions. Deterministic mappings: read/open/fstat/close -> `io.error` (unsafe ELOOP/ENOTDIR/EACCES/EPERM classification -> `environment.permission` with exact reason), unlinkat failure -> `io.error` exit1 partial no further unlinks/no success, lock timeout -> `environment.lock_busy`, lock unsafe -> `environment.permission`/`lock_unsafe`, context cancellation -> `cancelled`/`context_cancelled`, preview scan/revalidate budget -> `logs.corrupt` `scan_limit`/`revalidate_limit` exact null details; under-lock revalidation budget exhaustion -> `cancelled`/`plan_changed` with no further unlinks; no raw path/content/cause/secret in typed error or rendered details; no panic/unbounded allocation on hostile FileInfo/corrupt/oversized files; cancellation mid-scan/show/preview/purge leaves contract-required zero-write/actual state (pre-first-unlink zero writes; post-first-unlink partial progress with no further unlinks). |
| M10 | Output privacy and structural-only display (`show_test.go`, `security_test.go`) | Distinguish three cases: (a) **rejected raw input** — malformed/corrupt raw lines, invalid UTF-8/control bytes, oversized records, unknown fields, decoded invalid values, unknown entry names, and paths never appear in show output/errors/human stderr; error details contain only fixed reason/stream/recognized basename/line; (b) **status** emits only fixed labels/booleans/counts/lstat bytes, never entry names/content/paths; (c) **schema-valid allowlisted records** — show performs structural validation only, no semantic redaction; a hand-crafted record whose allowlisted value contains a canary string (for example a valid `package_base`/`profile`/`approval_id`/`target_names` token) is displayed verbatim in JSON/human output with structural JSON escaping (control characters/bidi are invalid and rejected), NOT redacted; tests assert this explicit non-redaction behavior and do not falsely claim canary absence for it. Human output is single-line structured fields (no raw unparsed record dump), no ANSI/control bytes, truncation line exact when `truncated:true`, valid UTF-8; JSON output is one valid envelope; sharing output remains outside the contract. |
| M11 | Closed `logs.corrupt` reason and full schema matrix (`show_test.go`, `validation_test.go` or equivalent colocated test) | **All closed reasons exact details:** every reason below is exercised in deterministic order and asserts `logs.corrupt` exit `1`, `data:null`, human stdout empty, and exact details object: `record_too_large` (line `MaxRecordBytes+1` bytes incl `\n`), `unterminated_record` (nonempty final line no `\n`), `blank_line` (empty `\n` line), `invalid_utf8` (invalid byte or BOM), `control_character` (C0 other than `\n`/DEL/C1/U+2028/U+2029/bidi controls), `invalid_json` (syntax/leading or embedded whitespace), `duplicate_key` (duplicate key at any object level), `not_object` (array/string/number/bool/null top level), `trailing_data` (token/whitespace after object), `missing_field` (any missing required common key), `unknown_field` (key not common/allowed for event), `wrong_type` (wrong JSON type or null), `invalid_value` (bad enum/timestamp/regex/range/empty event/unpaired surrogate/array-length violation), `field_too_large` (decoded string >1024 bytes), `too_many_attributes` (>16 event-specific keys under validator attribute-count rule), plus directory `scan_limit` details `{"operation":"logs.show","stream":null,"file":null,"line":0,"reason":"scan_limit"}` (and purge scan-limit details with `operation:"logs.purge"`) and purge `revalidate_limit` details `{"operation":"logs.purge","stream":null,"file":null,"line":0,"reason":"revalidate_limit"}`. Every record-level reason asserts details exactly `{"operation":"logs.show","stream":"operational" or "audit","file":"<recognized canonical basename pattern>","line":<1-based int>,"reason":"<reason>"}` with no extra or missing keys and no raw content/path/value. **All 21 events and field rules:** valid records for `app.start`, `app.exit`, `command.start`, `command.finish`, `config.load`, `repo.refresh`, `source.verify`, `package.resolve`, `package.plan`, `transaction.start`, `transaction.finish`, `build.start`, `build.finish`, `security.verification_failed`, `security.override_used`, `approval.changed`, `consent.changed`, `diagnostics.export`, `telemetry.queue`, `telemetry.flush`, `logging.error`; each event accepts exactly its listed event-specific fields and rejects any other field as `unknown_field`, with `error_code` included in the accepted fields for `command.start`/`command.finish`, `config.load`, `repo.refresh`/`source.verify`, `package.resolve`/`package.plan`, `transaction.start`/`transaction.finish`, `build.start`/`build.finish`, `security.verification_failed`/`security.override_used`, `telemetry.queue`/`telemetry.flush`, and `logging.error` per the revised logs-cli catalog and logging-integration Section 4.4 additive extension; the reserved legacy `path` field is not allowed on any event and is asserted rejected as `unknown_field` (no path-field acceptance assertion); test every common field rule (`schema_version="1"`, exact ms UTC valid calendar `ts`, `level` enum, nonempty event token, `app_version` regex length 64, `component` enum 10 values, optional `invocation_id` regex length 64, `seq` integer `1..2^64-1` no fraction/exponent, `redaction_version="1"`) and every event-field rule (`mode`, `profile`, closed `operation` token set incl `full-upgrade`, `result`, `error_code`, integer 0..2^53 no fraction/exponent for each numeric field, `source_kind`, `source_class`, `source_id`, `sandbox`, `backend`/`scope`/`category`/`approval_kind`/`override_kind`, boolean `log_retained`, `url_origin` forms, `action`, `approval_id`, `purpose`, `policy_version`, `destination_class`, `commit` 40/64 lowercase hex, `package_base`, `artifact_sha256`, `target_names` 1..16 strings regex), including missing/unknown/type/range/length/control boundary cases. Numeric rotation ordering fixture `.10` before `.2` verified in show ordering. |

**Purge deletion boundary (normative).** Every preflight, refusal, consent,
euid-0, lock-busy, cancellation-before-first-unlink, under-lock pre-first-unlink
re-plan drift, and pre-unlink revalidation failure MUST issue zero unlink calls
and produce zero partial deletion. Once the first unlink succeeds, an injected
drift, cancellation, or unlink/I/O fault MUST NOT be reported as success: no
further unlinks are issued after the fault/drift is observed, remaining
allowlisted files stay unmodified for idempotent retry (already removed leaves
remain absent), and the command returns `cancelled` (exit `5`) or `io.error`
(exit `1`) as contracted; mid-execution partial progress is possible and
documented. Multi-file unlink is not crash-atomic across kernel/power failure;
that limitation is documented, not hidden by a success claim.

### 4.3 CLI grammar, help, and version (`internal/cliargs/logs_test.go`, `internal/cliargs/logs_contract_extra_test.go`, updates to `parse_test.go`)

| ID | Scenario | Key assertions |
| --- | --- | --- |
| C1 | Command/group grammar and operand preservation | Canonical commands `logs.status`, `logs.show`, `logs.purge`; accepted forms: `pscku logs status [options]`, `pscku logs show [options]`, `pscku logs purge [--dry-run] [options]`; group `logs` missing subcommand is `usage.missing_argument` (exit 2) with command `logs` and details exactly `{"command":"logs","argument_index":<n>}` (`n=2` for bare `pscku logs`, parser's 1-based argv token index of `logs`; missing option value keeps `{"option":"<option>","argument_index":<n>}`); unknown `logs bogus`/`logs prune` is `usage.unknown_command` (exit 2) with hint when applicable; top-level `pscku logs.status` is `usage.unknown_command` while `help logs.status`/`help logs status` works as help topic; no aliases/abbreviations. **Parser operands:** `logs status extra`, `logs show -- extra`, `logs purge foo`, `logs purge -- --json` parse with `OutcomeExecute` and **preserve** `res.Operands` (and `Terminated` for `--` cases); parser does not reject operands—the app rejects them as `usage.invalid_argument` (exit 2) after the euid gate (A5/A11). |
| C2 | Flag applicability/conflicts | Presentation flags `-h/--help`, `--version`, `--json`, `--color`, `--no-color`, `--quiet`, `--verbose`, `--no-input` accepted on all `logs.*`; `--dry-run` allowed only on `logs.purge`; `--config`, `--no-config`, `--profile`, `--offline`, `--root`, `--source`, `--yes`, `--plan-digest`, `--kind`, `--fingerprint`, `--allowed-origin`, `--key-file`, `--commit`, `--allow-network`, `--checkpoint`, `--quarantine`, `--release-pins`, `--cache-maintenance`, `--acknowledge-operation`, `--resolution`, repair options, unknown flags rejected with `usage.unsupported_flag`/`usage.unknown_flag` (exit 2); `--kind pacman-repo` on `logs.*` is `usage.unsupported_flag` via applicability (not pre-config `policy.source_unsupported`); repeats/conflicts (`--quiet --verbose`, `--no-color --color=always`, `--config --no-config`, `--profile --no-config`, repeated single-occurrence booleans including `--json`/`--dry-run`) are `usage.conflict`; boolean `=value` is `usage.invalid_argument`; missing/repeated value options deterministic. |
| C3 | Help/version short-circuit | Once path valid, `logs status --help --bogus`, `logs purge --help --offline`, `logs show -h --bogus` return help exit 0 without config/log/state access; unknown group/subcommand before help still fails (`logs bogus --help` -> `usage.unknown_command`); `--version --bogus`, `version --bogus`, `help logs.status --bogus` fail `usage.unknown_flag`; bare invocation honors stdin+stdout TTY flags (`usage.no_command` non-TTY vs root help TTY); no real terminal access in parser. |
| C4 | Help content/topics aligned with revised logs-cli help (`parse_test.go` help tests) | Root help lists `logs` group. Group help topic `logs` has usage line exactly `pscku logs <status\|show\|purge> [options] [--] [operands...]`, lists subcommand summaries for `status`/`show`/`purge`, advertises only presentation flags at group level, and does **not** advertise `--dry-run` at group level. Command help topics: `logs.status` usage `pscku logs status [options]` read-only; `logs.show` usage `pscku logs show [options]` read-only; `logs.purge` usage `pscku logs purge [--dry-run] [options]` mutating with `--dry-run` preview, default-No confirmation wording as revised logs-cli requires, never `--yes`. Group/commands never advertise unsupported config/profile/offline/root/source/plan-digest/source/AUR/repair options. Help JSON data `{"topic":...,"text":...}` exact; human help stdout only, stderr empty. |
| C5 | Metadata/coverage (`parse_test.go`) | `TestApplicabilityMatrixEveryCommand`, `TestAllOptionMetadataApplicabilityCoverage`, help metadata/resolver, and unknown command/flag suggestions include the `logs` group/commands; every option relation matches C2; no duplicate command paths or topics; logs metadata `Operands` empty string with parser retaining supplied operands for app rejection (matching cache group pattern); dotted `logs.status`/`logs.show`/`logs.purge` help topics resolve. |

### 4.4 App/CLI `logs.*` commands (`logs_test.go`, `logs_contract_extra_test.go`, `logs_consent_test.go`, `logs_privacy_test.go`)

`logs_contract_extra_test.go` supplements these cases with additional
exact-output/display-mode, corrupt/error-mapping, root-gate/usage-precedence,
config-isolation/rejected-flag, operand/help/version, real-purge
plan-change/fault/locking/cancellation, and concurrent read-only/held-lock
coverage.

| ID | Scenario | Key assertions |
| --- | --- | --- |
| A1 | Config/environment isolation, no config/sibling loading | Malformed/missing user/system config, malformed `sources.json`, invalid `PSCKU_CONFIG`/`PSCKU_PROFILE`/`PSCKU_OFFLINE`, hostile cwd/temp, and `--config`/`--no-config`/`--profile` rejected flags never affect `logs.*`; rejected flags exit 2 before path/log/state reads; `logs.*` never reads config/registry/cache/approvals and never writes state. Instrumented `LookupEnv` shows only XDG/HOME base resolution keys and never reads `PSCKU_CONFIG`/`PSCKU_PROFILE`/`PSCKU_OFFLINE`; instrumented `Lstat`/`ReadDir`/`FSOps.Trace` shows zero sibling state/config/cache path access. |
| A2 | Status/show exact JSON/human and display modes (`logs_test.go`) | Absent/present/corrupt-content/truncated fixtures assert exact JSON data/field sets/types/counts/bytes and exact human stdout lines; status on corrupt-content fixture succeeds metadata-only with no content read trace; stdout only data, stderr empty on success; `--json` exactly one trailing-newline envelope on stdout; `--quiet` does not suppress requested data; `--verbose` adds bounded details on stderr only; `--color`/`--no-color`/`NO_COLOR`/`TERM=dumb` precedence and no ANSI in JSON/NO_COLOR; stdin reader reads 0 bytes; tree snapshot unchanged and no logs/state dir created for absent; expected lock sidecars `0600` in present fixture snapshot. |
| A3 | Show strict corruption/truncation handling (`logs_test.go`) | Present valid fixtures show exact ordered records (including `.10` before `.2` ordering) and truncation marker/count when `truncated:true`; corrupt fixtures fail on first bad record with `logs.corrupt` exit `1`, `data:null`, exact stream/file/line/reason details, no partial records and no skip/malformed counts; no raw corrupt line/canary/control bytes in stdout/stderr/errors; absent success shape; lower injected `Deps.LogLimits` cuts at complete record/byte boundary deterministically with `truncated:true`; context cancellation maps `cancelled` exit `5` details operation `logs.show` reason `context_cancelled`; zero-write/no lock/temp/mkdir. |
| A4 | Purge dry-run (`logs_test.go`) | `logs purge --dry-run` succeeds without TTY/confirmation/prompt/stdin read on absent/present/corrupt-content fixtures (corrupt JSONL content is planned, not parsed/refused), exact JSON/human preview summary/counts including `.999` and unknown counts; zero-write tree snapshot; unsafe layout returns `environment.permission` (3) exact reason with zero writes; `--no-input` accepted no-op for dry-run; context cancellation maps `cancelled` operation `logs.purge` reason `context_cancelled` with no writes; same preview predicts eventual real summary; unknown/noncanonical/symlink/FIFO/dir preserved. |
| A5 | Real purge TTY/consent gates and gate ordering (`logs_consent_test.go`) | Gate order is `stdin_not_tty` then `stderr_not_tty` then `no_input` then `prompt_unavailable`. Cases: stdin not TTY (stderr/stdout TTY true/false) -> `stdin_not_tty`; stdin TTY + stderr not TTY -> `stderr_not_tty`; full TTY + `--no-input` -> `no_input`; full TTY + unavailable `tty.Environment`/nil stdin prompt env -> `prompt_unavailable`. All yield `consent.required` exit `5`, details exactly `{"operation":"logs.purge","reason":"<reason>"}`, no preview/prompt text emitted, stdin read count 0, tree unchanged, no log/state/cache creation, no runner/elevation/network. `--json` does not imply `--no-input`; on TTY JSON mode preview+prompt go to stderr while stdout receives exactly one final envelope. Precedence: euid-0 precedes operands/gates (A7/A11); non-root operand rejection precedes consent gate (`logs purge extra` -> `usage.invalid_argument` exit 2 even with non-TTY). |
| A6 | Interactive confirmation/default-No/cancel/prompt failure (`logs_consent_test.go`) | Confirm inputs `y`, `yes`, `Y`, `YES` execute real purge. Decline `n`/`no` -> `cancelled` exit `5` reason `declined`; empty line/whitespace-only -> `empty_input`; EOF/closed input -> `eof`; line >4096 bytes -> `overlong_input`; `maybe`/control/invalid UTF-8 -> `invalid_input`; all details exactly `{"operation":"logs.purge","reason":"<reason>"}`, `data:null`, no filesystem changes, no success. Prompt string ends ` [y/N] ` (trailing space, no newline) on stderr only; default No; preview/prompt never stdout; human final summary only stdout; JSON one envelope stdout with preview/prompt stderr. Prompt write/read I/O failure maps `io.error` exit `1` details `{"operation":"logs.purge"}` with `data:null`, no changes/no success. Context cancellation during preflight/prompt wait/deletion maps `cancelled` exit `5` details `{"operation":"logs.purge","reason":"context_cancelled"}`, `data:null`, never success; before first unlink zero unlinks, after first unlink partial progress with no further unlinks (per M7). No raw content/paths in prompt/preview. |
| A7 | Euid-0 refusal before environment/stat/stdin (`logs_consent_test.go`/`logs_privacy_test.go`) | `logs status`, `logs show`, `logs purge`, `logs purge --dry-run`, with/without operands or `--no-input` all return `policy.root_execution_denied` (exit `5`) with details exactly `{"command":"logs.status"\|"logs.show"\|"logs.purge"}` **before** `Deps.LookupEnv`, path resolution, `Deps.Lstat`/`ReadDir`, `FSOps` calls, prompt, or stdin read; test installs panic-on-call/incrementing `LookupEnv`/`Lstat`/`ReadDir`, zero-call `FSOps.Trace`, and `countingReader` stdin and asserts zero invocations/zero bytes; tree unchanged; help/version (`help logs`, `logs status --help`, `--version`, etc.) remain allowed under euid 0 exit 0 with no state/config access; no raw paths/content. |
| A8 | Error mapping/details/privacy (`logs_privacy_test.go`) | Typed `logmanage`/app errors map exactly: `usage.*` exit 2; `policy.root_execution_denied` exit 5 details `{"command":...}`; `environment.state_unavailable` exit 3 details `{"operation":...,"reason":"logs_unavailable"}`; `environment.permission` exit 3 details `{"operation":...,"reason":"logs_dir_unsafe"\|"entry_unsafe"\|"lock_unsafe"}`; `environment.lock_busy` exit 3 details `{"operation":"logs.purge","reason":"lock_busy","wait_ms":2000}`; `logs.corrupt` exit 1 with exact record-level or null/scan_limit/revalidate_limit details and `data:null`; `io.error` exit 1 details `{"operation":...}` and `data:null`; `consent.required` exit 5 details `{"operation":"logs.purge","reason":"stdin_not_tty"\|"stderr_not_tty"\|"no_input"\|"prompt_unavailable"}`; `cancelled` exit 5 details `{"operation":"logs.status"\|"logs.show"\|"logs.purge","reason":"context_cancelled"}` for context cancellation and `{"operation":"logs.purge","reason":"declined"\|"empty_input"\|"eof"\|"invalid_input"\|"overlong_input"\|"plan_changed"}` for purge outcomes. Failure envelope has `ok:false`, `data:null`, exact code/message/details keys, `warnings:[]`; human error stderr only stdout empty; paths/causes/log contents/secrets never echoed; success/privacy canaries absent across stdout/stderr/envelopes/new artifacts; show structural non-redaction follows M10. |
| A9 | Root/layout attack paths through app (`logs_privacy_test.go`) | App-level fixtures for symlink/hardlink/wrong-mode/owner/special-bit/FIFO/dir ops on recognized logs paths and lock sidecars produce same fail-closed codes/reasons and zero writes as package tests; unknown entries including symlink/FIFO/dir preserved and counted; no fallback read/write outside logs; no pacman/git/gpg/elevation/network calls; no sibling state/config/cache access. |
| A10 | Zero-write/refusal snapshots (`logs_test.go`, `logs_consent_test.go`, `logs_privacy_test.go`) | Every success read-only command, dry-run, gate refusal, operand/usage error, config-isolation case, root denial, corrupted/unsafe error, prompt failure, and context cancellation compares full strict tree snapshots (including lock sidecars `0600`) and asserts no new dirs/locks/temps/chmod/rename/unlink/fsync; state/cache/config/unknown-file sentinels unchanged; no logs path created on absent/gated refusals. |
| A11 | Operand rejection and validation precedence (`logs_test.go`, `logs_consent_test.go`) | Non-root `logs status extra`, `logs show -- extra`, `logs purge foo`, `logs purge -- --json` -> `usage.invalid_argument` exit 2 with bounded existing details, before TTY/consent/path access; euid-0 equivalents (`logs status extra`, `logs purge extra`) -> `policy.root_execution_denied` exit 5 details command only (euid gate precedes operand rejection per validation order); non-root `logs purge extra --no-input` on non-TTY -> `usage.invalid_argument` exit 2 (before `consent.required`); `logs status --no-input` accepted no-op; parser unit tests retain operands (C1) while app tests own rejection/precedence; zero LookupEnv/Lstat/stdin/tree changes on all refusals. |

### 4.5 Logging integration in app (`logging_mutate_test.go`, `logging_source_test.go`, `logging_aur_review_test.go`, `logging_aur_build_test.go`, `logging_repair_test.go`, `logging_integration_extra_test.go`)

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
| I1 | Eligible command per-outcome records with injected writers/clock/ID (`logging_mutate_test.go`, `logging_source_test.go`, `logging_aur_review_test.go`, `logging_aur_build_test.go`, `logging_repair_test.go`, `logging_integration_extra_test.go`) | Table over eligible commands uses a `Deps.NewLogger` factory returning a logger with separate in-memory operational/audit writers, fixed/stepped `Now`, fixed `InvocationID`, fixed `AppVersion`, fixed component; records parse as one JSON object per line with exact schema/fields/per-event allowlist; same invocation ID across all records of one invocation; `seq` increments independently per stream/file; exact per-outcome mapping: **official** success -> `command.start`, `transaction.start`, `transaction.finish(success, no error_code, exit_code=0 when available, duration_ms)`, `command.finish(success, no error_code, duration_ms)` (no `exit_code` on command.*); helper nonzero exit without runErr -> both finish `failure`, `error_code="transaction.failed"`, transaction `exit_code=N`, command no exit_code; runErr mapping to canonical `cancelled` -> both finish `result="cancelled"`, `error_code="cancelled"`, optional exit_code rules; runErr other mapped code -> failure with that canonical code; dry-run/cancel confirmation/stale plan/revalidation drift/invalid elevation request before boundary -> zero events. **Source** success start/finish `operation` exact (`source.add`/`source.remove`/`source.enable`/`source.disable`, `target_count=1`), start omits result/error_code/duration, finish includes result plus duration and error_code only on failure/cancel; post-start store error/cancel mapped; lock-release error after mutation -> finish failure with mapped canonical code, start remains; source.remove cleanup I/O error after registry removal -> finish failure; pre-boundary failures (keyring/trust/ID/confirmation/consent/lock-busy/missing/validation) -> no events. **aur review** new durable approval -> exactly one audit `approval.changed` (`action="approve"`, `approval_kind="aur_review"`, 64-hex `approval_id`, `package_base`, `commit`), no `command.*`, operational empty; **idempotent existing approval -> zero audit records**; validation/offline/non-TTY/resolve/fetch/tree/metadata/diff/render/declined/save failure -> none. **aur build** success -> `build.start`/`build.finish` only with `sandbox="bwrap"`, package/commit, `artifact_count>=1`, `log_retained:false`, exit_code per contract; runErr failure/cancel with error_code, optional exit_code; collection failure -> failure no artifact_count; negative/signal exit omits exit_code; pre-PrepareInvocation failures/non-bwrap -> none. **repair** `target_count` = count of explicitly requested repair action categories among checkpoint/quarantine/release-pins/cache-maintenance/acknowledge-operation (1..5); start/finish after confirmation for success and post-confirm failure/cancelled; CheckOnly/decline/pre-confirm errors -> none; no target/path/operation-ID fields. `result`/`error_code`/`exit_code`/`duration_ms`/`target_count`/`package_base`/`commit`/`log_retained`/`operation` per contract; no records for excluded/refused paths; no output/envelope changes caused by logging. |
| I2 | Operational vs audit routing (`logging_mutate_test.go`, `logging_source_test.go`, `logging_aur_review_test.go`, `logging_aur_build_test.go`, `logging_integration_extra_test.go`) | The only integration audit event is `approval.changed` (new `aur review` approval only); it writes only to the audit writer/files and never operational. Operational events (`command.*`, `transaction.*`, `build.*`) write only to the operational writer/files and never audit. No cross-routing; independent seq; audit file never created for purely operational invocation and operational never created for audit-only invocation; with real temp `Dir`, file paths are exactly `<state>/pscku/logs/pscku.log`/`pscku-audit.log` (`0700` dir, `0600` files) and created lock sidecars are `0600` included in expected file sets. |
| I3 | Failures, duplicates, and multiplicity (`logging_integration_extra_test.go`, `logging_mutate_test.go`, `logging_source_test.go`) | Operation failure after eligibility logs bounded failure result (`failure` or `cancelled`) and canonical `error_code` once, never raw cause/child output; no duplicate records across JSON/human/quiet/verbose or repeated envelope writes; exactly one record per mapped event/line per invocation; multiple sequential invocations use distinct invocation IDs (or their injected values) and never merge sequences; audit and operational records are complete lines under concurrent invocations (race run); no retry/recursive `logging.error`. |
| I4 | Excluded/refused paths zero logging I/O (`logging_integration_extra_test.go`, `logging_mutate_test.go`, `logging_source_test.go`, `logging_aur_review_test.go`, `logging_aur_build_test.go`, `logging_repair_test.go`) | With injected `NewLogger` call counter plus temp logs dir and `FSOps` trace: read-only commands, `cache.*` (including real and `--dry-run` `cache prune`), `aur install`, `logs.*`, `--dry-run`, help/version, usage errors, malformed config, euid-0 refusal, offline refusal, TTY/consent refusal, operand/validation errors, and preflight refusals create no logs directory/file/lock, write zero bytes/call factory zero times, and leave tree snapshots unchanged; excluded commands never open logs path. |
| I5 | Sink failure is non-fatal and partial-write limitation (`logging_mutate_test.go`, `logging_source_test.go`, `logging_aur_review_test.go`, `logging_aur_build_test.go`, `logging_repair_test.go`, `logging_integration_extra_test.go`, `logs_privacy_test.go`) | Inject failing writer/short writer/audit-only failure, `New` failure (logs dir symlink/0755/file blocker/wrong owner via `Euid`), rotation/lock/write failure (with bounded-wait seam so no hang); eligible operation still performs intended mutation/gate and returns its normal exit/envelope/human output (success or operation-defined error), no panic, no hang, no fallback logging to stdout/stderr, no retry loop, no duplicate write attempt/recursive event; error/cause/canary not leaked into any output; operation does not claim logging succeeded. A short/failing sink may leave a partial line in a real file (partial-write limitation documented, not asserted impossible); if it does, logger refuses subsequent append on corrupt tail and `logs show` fails closed `logs.corrupt`/`unterminated_record`; accepted complete records remain non-duplicated. |
| I6 | No secret/raw-output canaries, scoped scans (`logging_mutate_test.go`, `logging_source_test.go`, `logging_aur_review_test.go`, `logging_aur_build_test.go`, `logging_repair_test.go`, `logging_integration_extra_test.go`) | Run representative eligible commands with canaries in env/config/URL userinfo/query/token/child stdout/stderr/search terms/package description/home path/control sequences; scan **stdout, stderr, JSON envelopes, human output, only newly created/owned operational/audit logs and rotations, and newly created/modified state/cache/config artifacts** for raw canary/child output/argv/env; all absent. Do not include pre-existing user fixtures containing legitimate/canary fixture data in forbidden-leak scans unless that fixture is the malicious input under a separate non-redaction test. Allowlisted fields only, values sanitized/marked at write time, control chars cannot split JSONL or human lines; log files/rotations under umask `0022` remain private (`0700`/`0600`, lock sidecars `0600`); `logs show` over generated logs exposes no canary/raw child output. Raw child-output canaries are injected through app fakes (fake pacman/elevation/build runner returning secret stdout/stderr) because built command output may not surface child streams; E6 covers built behavior only to the extent observable or extended. |
| I7 | Rotations/size/retention integration and caps (logger-layer coverage in `internal/logging/contract_extra_test.go`, `internal/logging/bounds_test.go`, `internal/logging/hardening_test.go`; app default-logger factory in `logging_integration_extra_test.go`) | Inject small rotations via `Deps.NewLogger` factory returning logger with small operational/audit rotation config; also exercise contract hard caps: over-cap `MaxBytes`/`MaxFiles`/`MaxAge` requests clamp to 1 MiB/5/14d operational and 256 KiB/4/90d audit, small below-cap values honored, zero defaults, negative invalid/non-fatal skip of logging; repeated eligible invocations create bounded canonical `.N` rotations (numeric ordering `.10`/`.2` handled numerically), active+rotations count/bytes/age within effective caps, no lost/duplicate complete records within retention capacity, retained lock sidecars `0600`, no writes outside temp logs dir; logs never appear under cache/config/workspace/state `v1` other than `logs/`. |
| I8 | State/audit side effects and invocation ID format (`logging_integration_extra_test.go`, `logging_aur_review_test.go`, `logging_source_test.go`, `logging_repair_test.go`) | Non-logging durable state mutations remain exact (no extra approvals/consents/pins/config/cache changes from logging); audit records for newly created approvals correspond to existing durable approval records and no consent events are emitted; generated production invocation ID is valid nonempty bounded token matching `^[A-Za-z0-9_-]{1,64}$` (default fresh 128-bit hex) when not injected; injected ID passes through unchanged; component/app_version values match contract (default `0.4.0`, injected test value exact). |
| I9 | Determinism seams: NewLogger call count, stepped/backward clock (`logging_integration_extra_test.go`, `logging_mutate_test.go`, `logging_source_test.go`, `logging_aur_build_test.go`, `logging_repair_test.go`) | `Deps.NewLogger` call counter asserts exactly: 0 calls for every excluded/refused/pre-eligibility path, 1 call for eligible invocation regardless of event count, 1 call even when factory returns error/nil/disabled logger (marked disabled, no retry, subsequent events omitted); no calls during `App.New`/parsing/config/planning/dry-run/prompt. Stepped clock: start boundary time t0 and finish t0+1234ms with event-writing intermediate times => `duration_ms=1234` exactly (start-event write time excluded); zero elapsed => `duration_ms=0` accepted; backward clock (end < start) => `duration_ms` omitted; multiple events/streams share injected clock; no wall-clock assertions. |

### 4.6 Built-binary end-to-end (`internal/e2e/logs_test.go`, `internal/e2e/logging_test.go`)

All E-tests build the real binary through existing `requireBinary`/`TestMain`,
use isolated temp `HOME`/`XDG_*`/`TMPDIR`/hostile cwd, fakebin tool shims, and
the existing local loopback no-network sentinel. They must assert zero shim
calls and zero network attempts for logs/help/version/refusal cases, and must
never require a real TTY/root/package tool.

| ID | Scenario | Key assertions |
| --- | --- | --- |
| E1 | Built help/version/logs grammar without config (`logs_test.go`) | `--json` and human help for root/`logs`/each command; JSON topics `pscku`/`logs`/`logs.status`/`logs.show`/`logs.purge`; group/command help matches C4 (group usage line, presentation flags only, no `--dry-run` at group; purge `--dry-run`, never `--yes`); unknown/missing subcommands, operands, rejected flags (`--offline`/`--config`/`--yes`/`--profile`/`--root`) exit 2 with exact codes; malformed config secrets + invalid `PSCKU_*` ignored; version command/flag default is `0.4.0` exact JSON data `{"name":"pscku","version":"0.4.0"}` and human line starts `pscku 0.4.0`; no state/cache dirs created, snapshots unchanged, no shims/network. |
| E2 | Built logs status/show/purge dry-run lifecycle (`logs_test.go`) | Isolated temp fixtures for absent/present/corrupt-content/unsafe/truncated; run JSON and human; exact exits/codes/shapes/templates vs fixture counts; status over corrupt-content fixture succeeds metadata-only; show over corrupt-content fixture fails first bad record with `logs.corrupt` exit 1 exact details/data null; purge dry-run over corrupt-content fixture succeeds planning canonical leaves (no JSONL parse); unsafe fixture returns `environment.permission` exit 3 reason exact with no content changes; unknown/noncanonical/symlink/FIFO/dir preserved; `0600` lock sidecars in fixture file sets and preserved; scan limit status truncates vs show/purge fail `logs.corrupt`/`scan_limit`; zero-write tree snapshots; no stdin consumption (pipe leftover preserved); no prompts; no shims/network/root/pacman; corrupt/truncated outputs bounded. |
| E3 | Built real purge refusal gates (`logs_test.go`) | Bare `logs purge`, `logs purge --json`, `logs purge --no-input`, `logs purge` with piped `y\n`, and `logs purge` with stdin `/dev/null` all return `consent.required` exit `5`; because built runs have non-TTY stdin/stderr and gate order checks stdin first, **details reason is `stdin_not_tty` for all of these including `--no-input`**. Details exactly `{"operation":"logs.purge","reason":"stdin_not_tty"}`, no preview/prompt text, stdin pipe leftover still contains `y\n` for piped case, tree byte-identical, one JSON envelope where requested; `no_input` reason only occurs on full TTY (A5/A6); interactive confirm/default-No/prompt success covered by in-process TTY seams rather than requiring a PTY. |
| E4 | Built real logging files on eligible mutation (`logging_test.go`) | Seed valid external source registry fixture under temp XDG (mode-valid registry, no tools needed); run `source disable` then `source enable` with `--json`/human; verify only state logs files created: operational active `logs/pscku.log` plus operational lock `logs/pscku.log.lock` (both `0600`, dir `0700`), audit files only if an audit event is mapped (absent here); valid one-object-per-line JSONL, fixed/format-valid invocation IDs (nonempty distinct for two invocations), schema/fields/allowlisted events, operation result matches exit, no duplicate records, no writes outside temp XDG, no shim/network calls, `logs status/show` reflect generated logs and remain zero-write; expected file sets include lock sidecars `0600`. |
| E5 | Built sink failure non-fatal (`logging_test.go`) | Precreate temp logs dir/paths as symlink, `0755`, or regular-file blocker (foreign ownership is not injectable in the binary, so mode/symlink/blocker are used), run eligible `source disable`; operation still succeeds with normal JSON/human output/exit, target/sentinel tree unchanged, no log fallback into stdout/stderr/other dirs, no panic, canaries absent; pre-existing blocker/unsafe path not repaired. |
| E6 | Built secret/hygiene/cwd regression, scoped canary scans (`logs_test.go`, `logging_test.go`) | Hostile cwd, env secret sentinel, URL token/password in rejected `source add` and malformed config errors, secret child output from fakebin shims where observable; run logs/help/version/eligible mutation/error commands; `assertNoSecretLeak`/`cacheAssertNoSecrets` pass over stdout/stderr/envelopes and **only newly created/changed output/log files/new artifacts** (pre-existing user fixtures containing legitimate data are excluded from forbidden-leak scans; if a fixture intentionally contains a canary for a malicious-input test it is scanned separately with its structural-display expectation, not as a leak). No raw secrets/controls in logs/rotations/show for generated logs; no shim calls for logs/help/version/refusals; zero network attempts; writable/unsafe cwd never used for logs. **Child-output coverage:** raw child stdout/stderr canary MUST be covered through app fakes (I6); built E6 may claim child-output coverage only if the e2e fakebin/harness is extended so a child's secret output reaches an eligible logged path and is observable; otherwise E6 documents app-level child-output coverage and does not claim built child-output verification. |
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
- `internal/e2e/logging_test.go` E4 asserts built default `0.4.0` in generated
  log records and uses the same release version expectations.
- `.github/workflows/ci.yml`: `PSCKU_VERSION: 0.4.0`, version grep regex
  `^pscku 0\.4\.0( |$)`, JSON grep `'"name":"pscku","version":"0.4.0"'`, plus
  existing gofmt/vet/test/race/build/checksum steps.
- `scripts/build-release.sh`: untagged/no-override fallback `0.4.0-dev`;
  injected `PSCKU_VERSION=0.4.0` overrides; checksum generation/verification
  unchanged.

## 5. Exact verification commands and pass conditions

Run from the repository root with Go 1.23+ and a C compiler available for
`-race` (CI installs Go and runs these equivalents). Do not set `PSCKU_VERSION`
except where shown. Tests must observe no real root, network, TTY, or package
transaction. These are v0.4 acceptance commands; this strategy document alone
does not make the new `internal/logmanage` package/tests exist.

| Step | Command | Expected pass condition |
| --- | --- | --- |
| 1 | `go test -count=1 ./internal/logging ./internal/logmanage ./internal/repair ./internal/cliargs ./internal/app ./internal/e2e` | All six packages `ok`, exit 0; no `FAIL`, no `DATA RACE`; no test requires a real TTY/root/network/tool; only documented environment skips (none in CI). |
| 2 | `go test -count=1 ./...` | Every package `ok`, exit 0; default suite offline/non-root with fakes/temp dirs; no host state modified. |
| 3 | `go test -race -count=1 ./...` | Every package `ok`, exit 0; race/concurrency/lock tests (including logging, purge/logger concurrency, purge/show concurrency) clean, zero `DATA RACE`/`FAIL`; no test hangs on lock waits. |
| 4 | `go vet ./...` | Exit 0, no vet findings. |
| 5 | `make fmt-check` | Exit 0; `gofmt` reports no files. |
| 6 | `env PSCKU_VERSION=0.4.0 make release` | `make test`, `vet`, `fmt-check`, build, and checksum verification succeed; `dist/pscku` and `dist/pscku-helper` built with `CGO_ENABLED=0`; `dist/SHA256SUMS` verification reports `pscku: OK` and `pscku-helper: OK`. |
| 7 | `./dist/pscku version \| grep -Eq '^pscku 0\.4\.0( \|$)'` and `./dist/pscku --json version \| grep -F '"name":"pscku","version":"0.4.0"'` | Both exit 0; human line begins `pscku 0.4.0` (optional commit/date suffix is allowed); JSON envelope data is exactly name/version `0.4.0`. |
| 8 | `(cd dist && sha256sum -c SHA256SUMS)` | Both binary checksum lines end `: OK`; exit 0. |
| 9 | `./dist/pscku --json help logs`, `./dist/pscku --json help logs status`, `./dist/pscku --json help logs.status`, `./dist/pscku --json help logs show`, `./dist/pscku --json help logs.purge`, `./dist/pscku --json logs purge --help` | Exit 0; one envelope with `command:"help"`; topics `logs`, `logs.status`, `logs.status`, `logs.show`, `logs.purge`, `logs.purge`; group/command help text matches C4 (exact usage lines, presentation flags only at group, no `--dry-run` at group, no unsupported flags, purge advertises `--dry-run` and never `--yes`). |
| 10 | Isolated XDG smoke (below) | `logs status`/`logs show`/`logs purge --dry-run` absent exit 0 with exact absent JSON shapes and zero writes; real purge with `/dev/null` and `--no-input` exit 5 `consent.required` with reason `stdin_not_tty` (gate order), `data:null`, and state/logs dirs absent; rejected flags exit 2 `usage.unsupported_flag`; help/version no-config/zero-write; no config/state/cache/log dirs created outside the temp root. |
| 11 | `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o /dev/null ./cmd/pscku` and `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o /dev/null ./cmd/pscku-helper` | Both exit 0; report as cross-build only, not native arm64 execution. |
| 12 | `git status --short` and `git diff --check` and `git diff -- go.mod go.sum` | No unrelated modified/untracked files in the worktree; `git diff --check` exits 0 (no whitespace errors); `git diff -- go.mod go.sum` is empty (no new dependencies). |
| 13 | `grep -n 'PSCKU_VERSION: 0.4.0' .github/workflows/ci.yml`, `grep -n '0.4.0-dev' scripts/build-release.sh` | Both exit 0; CI version/checksum steps present; release fallback `0.4.0-dev` present. |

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
# Non-TTY stdin is checked before stderr/no_input: all report stdin_not_tty.
set +e
"${ENVV[@]}" ./dist/pscku --json logs purge < /dev/null
test "$?" -eq 5
"${ENVV[@]}" ./dist/pscku --json logs purge --no-input
test "$?" -eq 5
set -e
test ! -e "$TMP/state"

# Rejected flags/config/offline/root are usage errors and never read config.
set +e
"${ENVV[@]}" ./dist/pscku --json logs status --offline
test "$?" -eq 2
"${ENVV[@]}" ./dist/pscku --json logs status --config /nonexistent
test "$?" -eq 2
"${ENVV[@]}" ./dist/pscku --json logs purge --yes
test "$?" -eq 2
set -e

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
non-TTY-refused in shell (expected reason `stdin_not_tty`). Interactive purge
success and `--no-input` full-TTY reason `no_input` are verified by in-process
app tests (A5/A6), not by a shell smoke test requiring a PTY.

Additional CI expectations (assert by inspecting workflow/script or running
the equivalent commands above):

- `grep -n 'PSCKU_VERSION: 0.4.0' .github/workflows/ci.yml` exits 0 and both
  version/checksum steps are present.
- `grep -n '0.4.0-dev' scripts/build-release.sh` exits 0 (untagged/no-override
  fallback); an injected `PSCKU_VERSION=0.4.0` produces `0.4.0`.
- Local `go test -race -count=1 ./...` plus `make fmt-check`, `make vet`, `make
  release` reproduce the CI job commands with `PSCKU_VERSION=0.4.0`.
- Release evidence must report commands actually run, exact tool versions
  (without secrets), and explicitly list what was not verified (real TTY/root/
  package tools/network/native arm64/crash durability/PTY, if applicable).
  Never claim a check that was not run.

## 6. Limitations and non-goals

- **No real root/euid 0.** Gate behavior is verified with `Deps.Euid` and
  package UID seams; real kernel DAC behavior for foreign-owned paths and real
  root execution/helper audit are not tested. Foreign-owner rejection uses
  injected expected UID rather than `chown` (which would require root). Euid-0
  ordering is proven with instrumented `LookupEnv`/`Lstat`/`ReadDir`/stdin
  seams, not real kernel root.
- **No real TTY.** Prompts use injected `tty.TTYState`, in-memory stdin/stderr,
  and failure/EOF/overlong readers. Real PTY/TTY ioctls, terminal signals, and
  interactive built-binary confirmation are not part of the default gate;
  built-binary real purge only tests non-TTY refusal (`stdin_not_tty` gate
  order, including `--no-input`).
- **No live network/DNS/TLS.** Logging is local; built-binary tests assert zero
  attempts via the existing loopback-only sentinel and shim environment. No
  telemetry, upload, remote diagnostics, or network fallback is implemented or
  tested.
- **No real package/tool transactions; child-output scope.** No real pacman,
  pacman-conf, git, gpg, makepkg, bwrap/podman/systemd-nspawn, sudo/helper, or
  keyring operations and no host package/cache/state mutation. External
  commands are fakes or fakebin shims on temp roots. Raw child-output canaries
  are covered through app fakes; built E6 covers child output only if the
  fakebin harness is extended to surface it.
- **No real crash/power-loss or storage forensics; partial-write limitation.**
  `FSOps`/writer fault injection simulates routed syscall/write/rotation/unlink
  failures but cannot prove crash atomicity, filesystem/disk behavior, secure
  erasure, backup/snapshot deletion, or tamper resistance. A short/failing
  write or crash may leave a partial line; `logs show` then fails closed
  (`unterminated_record`), and the logger refuses appends after a corrupt
  trailing line; tests do not assert partial writes impossible. Purge does not
  rename/write; real purge directory-fd fsync and `FSOps.FsyncDir` failure
  injection are covered by M7/M9 per `logs-cli-v0.4.md` §5.3.3 item 5
  (logging `syncDir`/crash durability remains a documented limitation).
  Mid-execution purge failure/drift can leave partial removals with no further
  unlinks and never success; retry is idempotent. Logs remain
  best-effort user-local records; same-user processes and backups can
  alter/retain copies outside purge's scope.
- **No semantic redaction in `logs show`.** Show validates schema and escapes
  structurally; schema-valid malicious records may display arbitrary
  allowlisted values. Privacy canary scans therefore distinguish rejected raw
  input/write-time generated logs from hand-crafted schema-valid display
  fixtures and scope integration scans to outputs/new log artifacts (not
  pre-existing user fixtures with legitimate data).
- **Show truncation/validation coverage.** `logs show` stops reading/validating
  after the 512-record/8 MiB stop point; corruption beyond the stopping point
  is not detected (documented limitation). Purge preview preflight is bounded to
  `PurgeMaxRevalidateBytes` (64 MiB; exceeding it fails
  `logs.corrupt`/`revalidate_limit`), and under-lock revalidation is
  independently bounded to 64 MiB (total invocation read/hash `<=128 MiB`;
  exhaustion aborts `cancelled`/`plan_changed`) rather than hashing unboundedly.
- **No performance/benchmark or extended fuzzing gate.** Race tests and fixed
  limit boundary tests are correctness gates; wall-clock timing, throughput, and
  long-running fuzz campaigns are separate non-default activities.
- **No claim about future execution.** This strategy defines acceptance tests
  and commands; test results must be recorded from actual runs and must not be
  inferred from this document.
