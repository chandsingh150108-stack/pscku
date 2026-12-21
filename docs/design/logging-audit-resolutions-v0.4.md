# pscku v0.4 logging audit resolutions (normative appendix)

**Status:** Normative audit-resolution appendix for pscku v0.4. It summarizes
the ten audit streams applied to the v0.4 logging contract set and records how
the must-fix blockers were resolved in the revised companion contracts:
[`logs-cli-v0.4.md`](logs-cli-v0.4.md),
[`logging-integration-v0.4.md`](logging-integration-v0.4.md), and
[`logging-test-v0.4.md`](logging-test-v0.4.md). No Go code or other document is
changed by this record.

**Authority and supersession.** This appendix is part of the normative v0.4
logging contract set. The revised companion contracts are authoritative for
their own details; where any summary here or wording in an older draft
conflicts with a revised contract, the revised contract governs and this
appendix records that resolution. Provisions not contradicted here remain
normative.

**Related contracts:** [`logs-cli-v0.4.md`](logs-cli-v0.4.md),
[`logging-integration-v0.4.md`](logging-integration-v0.4.md),
[`logging-test-v0.4.md`](logging-test-v0.4.md),
[`logging-architecture-v0.4.md`](logging-architecture-v0.4.md),
[`cli-contract.md`](cli-contract.md),
[`security-model.md`](security-model.md),
[`../research/logging-privacy.md`](../research/logging-privacy.md), and
[`../research/test-strategy.md`](../research/test-strategy.md). The v0.4
architecture design record
[`logging-architecture-v0.4.md`](logging-architecture-v0.4.md) is part of this
contract set for package-boundary context and resolves under `docs/design/`.

**Normative language.** MUST, MUST NOT, SHOULD, and MAY are used as in RFC
2119. All constants, field names, tokens, byte bounds, paths, error codes,
details keys, and exit statuses are defined by the revised companion contracts.
All timestamps are UTC.

## 0. Resolution index

| Stream | Topic | Primary revised contracts |
| --- | --- | --- |
| S1 | Requirements and scope | [`logs-cli-v0.4.md`](logs-cli-v0.4.md) Sections 1, 7 |
| S2 | Architecture and package boundaries | [`logs-cli-v0.4.md`](logs-cli-v0.4.md) Section 8; [`logging-integration-v0.4.md`](logging-integration-v0.4.md) Sections 2, 7, 8 |
| S3 | CLI and UX | [`logs-cli-v0.4.md`](logs-cli-v0.4.md) Sections 2, 3, 5, 6; [`logging-test-v0.4.md`](logging-test-v0.4.md) Section 4.3 |
| S4 | Security and privacy | [`logs-cli-v0.4.md`](logs-cli-v0.4.md) Sections 4, 5, 7; [`logging-integration-v0.4.md`](logging-integration-v0.4.md) Sections 4.3, 7; [`security-model.md`](security-model.md) |
| S5 | Filesystem and locking | [`logs-cli-v0.4.md`](logs-cli-v0.4.md) Sections 4.1-4.3, 5.3.3; [`logging-integration-v0.4.md`](logging-integration-v0.4.md) Sections 7.1-7.4 |
| S6 | Schema and errors | [`logs-cli-v0.4.md`](logs-cli-v0.4.md) Sections 5.2, 6; [`logging-integration-v0.4.md`](logging-integration-v0.4.md) Sections 4.1-4.5 |
| S7 | Logging integration | [`logging-integration-v0.4.md`](logging-integration-v0.4.md) Sections 3, 5, 6, 8; [`logging-test-v0.4.md`](logging-test-v0.4.md) Section 4.5 |
| S8 | Test feasibility | [`logging-test-v0.4.md`](logging-test-v0.4.md) Sections 1.3, 2, 4, 5 |
| S9 | Documentation, release, and CI | [`logging-test-v0.4.md`](logging-test-v0.4.md) Section 4.7; [`logging-integration-v0.4.md`](logging-integration-v0.4.md) Sections 8, 9 |
| S10 | Performance bounds | [`logs-cli-v0.4.md`](logs-cli-v0.4.md) Sections 1, 4.2, 5.2, 5.3; [`logging-integration-v0.4.md`](logging-integration-v0.4.md) Section 2.4 |

## 1. S1 Requirements and scope

**Must-fix blockers**

- Scope drift between the `logs` command group, the pre-existing logger
  hardening, and the eligible-command integration work.
- Ambiguity over read-only versus mutating behavior, and over what `logs
  status`/`show`/`purge` may read, validate, or modify.
- Fixed limits and command names needed one normative owner rather than
  duplicated approximations.

**Resolutions recorded in the revised contracts**

- `logs-cli-v0.4.md` Section 1 freezes the v0.4 surface: exactly
  `logs.status`, `logs.show`, and `logs.purge` (with `--dry-run`), the single
  `LogsDir` path root (`paths.Resolve().LogsDir`), and no access to sibling
  state, config, cache, or workspaces.
- `logs status` is metadata-only, zero-write, and never reports
  `logs.corrupt`; `logs show` is read-only strict validation and fails closed on
  the first invalid record; `logs purge --dry-run` is a zero-write plan and real
  `logs purge` is the only write path (unlink of planned canonical leaves
  only). These semantics are aligned across the CLI contract, integration
  contract, and test strategy.
- Fixed limits are frozen in `logs-cli-v0.4.md` Section 1 and mirrored in the
  test strategy: `MaxScanEntries=1024` (at most 1025 raw dirents read to detect
  overflow), `MaxShowRecords=512`, `MaxShowBytes=8388608`,
  `MaxRecordBytes=16384`, `PurgeMaxRevalidateBytes=67108864` (separately for
  preview preflight and under-lock revalidation, total invocation read/hash
  `<=128 MiB`), and `LockWait=2000` ms. The logger retains its existing bounds
  (`MaxRecordBytes=16384`, `MaxFieldBytes=1024`, `MaxAttributes=16`,
  `MaxArrayItems=16`) plus `MaxLockWait=500ms` and its own
  `MaxScanEntries=1024` retention scan bound in
  `logging-integration-v0.4.md` Section 2.4.
- The only v0.4 log-record schema change is the additive `error_code`
  allowlist extension on `transaction.start`/`transaction.finish`/
  `build.start`/`build.finish`; schema and redaction versions remain `"1"`.

**Non-blocking follow-ups**

- No compression, remote export, retention tuning beyond fixed caps, or
  diagnostic upload is added to the `logs` surface; these remain explicit
  non-goals in `logs-cli-v0.4.md` Section 7.3.

## 2. S2 Architecture and package boundaries

**Must-fix blockers**

- Unclear ownership between `internal/logging` (writer/hardening) and the new
  lifecycle package, including whether callers could construct or mutate purge
  plans.
- Missing deterministic completion seam for the logger and missing bounded
  lock-wait/config seams for tests.
- Package-boundary claims and relative links had to stay aligned with the
  architecture design record.

**Resolutions recorded in the revised contracts**

- `logs-cli-v0.4.md` Section 8 specifies the `internal/logmanage` API/seam
  surface (`Status`, `Show`, `PreviewPurge`, `Purge`, `Limits`, typed `Error`,
  opaque `PurgePreview`) and names it the normative owner of seam spellings;
  `logging-test-v0.4.md` Section 2.2 records the test-facing requirements and
  the `FSOps` routing restrictions.
- `logging-integration-v0.4.md` Sections 2, 7, and 8 define lazy logger
  construction, non-fatal writers, logger hardening, and the app seams
  (`Deps.NewLogger`, `Deps.AppVersion`, `Deps.InvocationID`,
  `Deps.LogLimits`, `Config.Euid`, `Config.LockWait`). No new module dependency
  is required.
- `PurgePreview` plans are opaque outside `internal/logmanage`; nil, zero,
  foreign, or invalid previews fail closed as `cancelled`/`plan_changed` with
  zero locks/writes/unlinks, and mutating exported summary fields cannot alter
  the executed plan (`logging-test-v0.4.md` M1/M5).
- Package-boundary and API details are recorded in
  [`logging-architecture-v0.4.md`](logging-architecture-v0.4.md), which resolves
  alongside the companion contracts.

**Non-blocking follow-ups**

- Future relocation or expansion of the architecture record would be
  documentation-only and must not alter the normative seam spellings owned by
  `logs-cli-v0.4.md` Section 8.

## 3. S3 CLI and UX

**Must-fix blockers**

- Missing-subcommand details and error precedence were inconsistent between
  contracts and test expectations.
- euid-0 refusal precedence versus usage/applicability checks, operand
  rejection, and consent gates needed an unambiguous order.
- Help/version short-circuit, TTY/consent gate ordering, default-No prompt, and
  JSON/human stream placement needed exact test-visible rules.

**Resolutions recorded in the revised contracts**

- `pscku logs` with no subcommand is `usage.missing_argument` (exit `2`) with
  `command:"logs"` and exact parser details
  `{"command":"logs","argument_index":<n>}` (`n=2` for bare `pscku logs`);
  missing option values keep `{"option":"<option>","argument_index":<n>}`.
  `logging-test-v0.4.md` C1 now asserts this exact shape. Unknown
  subcommands (`logs bogus`, `logs prune`) are `usage.unknown_command`; no
  aliases or `--yes` exist.
- Precedence recorded in `logs-cli-v0.4.md` Section 2.3 and tested in
  `logging-test-v0.4.md` A5/A7/A11: usage/applicability checks precede the
  euid-0 gate; the euid-0 gate (`policy.root_execution_denied`, exit `5`,
  details `{"command":"logs.status"|"logs.show"|"logs.purge"}`) precedes
  operand rejection, environment/path access, scanning, locking, prompting,
  and stdin reads; operand rejection precedes consent/TTY gates; real purge
  gate order is `stdin_not_tty`, then `stderr_not_tty`, then `no_input`, then
  `prompt_unavailable`.
- Help/version short-circuit without config, environment paths, or log/state
  access; JSON output is one envelope on stdout (preview/prompt on stderr for
  real purge); human prompts default to **No** and never write prompts to
  stdout.

**Non-blocking follow-ups**

- Interactive live-TTY and real root UX remain out of the default automated
  gate; behavior is verified through injected TTY/euid seams
  (`logging-test-v0.4.md` Section 1.3).

## 4. S4 Security and privacy

**Must-fix blockers**

- Root inspection or purge of a user's private logs had to be refused before
  any environment/path/stat/stdin activity.
- `logs show` could have been misunderstood as semantic redaction; rejected raw
  lines, unknown entry names, and host paths had to be excluded from
  output/errors, while schema-valid allowlisted values are displayed
  structurally.
- Parser/display control-character handling had to agree across the logger and
  the strict `logs.show` validator.

**Resolutions recorded in the revised contracts**

- euid-0 refusal precedes `LookupEnv`, path resolution, `Lstat`/`ReadDir`,
  locking, prompt, and stdin for all executed `logs.*` commands including
  `logs purge --dry-run` (`logs-cli-v0.4.md` Section 2.3/6,
  `logging-test-v0.4.md` A7).
- `logs-cli-v0.4.md` Section 7 and `logging-test-v0.4.md` M10 distinguish
  rejected raw input (never echoed), status metadata-only output, and
  schema-valid allowlisted records displayed verbatim with structural JSON
  escaping and no semantic redaction.
- Control validation is aligned: raw C0 controls other than newline, DEL, C1,
  U+2028/U+2029, and Unicode bidi/format controls (category `Cf`, including at
  least U+061C, U+200E, U+200F, U+202A..U+202E, U+2066..U+2069) fail
  `control_character`; forbidden decoded controls fail `invalid_value`; the
  logger strips the same class before emission. Error details contain only
  fixed operation/stream/recognized canonical basename/line/reason fields, never
  raw content, decoded invalid values, paths, causes, or secrets.
- `logs.*` never reads config/profile/offline environment variables or sibling
  state/config/cache paths; real purge requires interactive consent and leaks no
  content in preview/prompt.

**Non-blocking follow-ups**

- User sharing/export of `logs show` output, secure erasure of unlinked data,
  and protection against same-user processes or backups remain outside the
  contract.

## 5. S5 Filesystem and locking

**Must-fix blockers**

- Rotation recognition needed one canonical grammar shared by logger and
  lifecycle commands, including the handling of `.999` and noncanonical
  lookalikes.
- Layout validation, scan bounds, lock sidecar lifecycle, acquisition order,
  and aggregate lock wait needed exact fail-closed rules.
- Purge deletion boundaries (zero unlink before first unlink, honest partial
  progress afterward, revalidation budgets) needed to be explicit.

**Resolutions recorded in the revised contracts**

- Canonical rotation suffix grammar is `^[1-9][0-9]{0,17}$` in both
  `logs-cli-v0.4.md` (Sections 1, 4.2, 5.2, 7.2) and
  `logging-integration-v0.4.md` Section 7.1. `.999` is canonical; `.0`, `.01`,
  `.0001`, 19-digit suffixes, compressed names, and other lookalikes are
  unknown entries, preserved untouched and never opened/validated/planned.
- Existing path components from `/` to `LogsDir` are inspected with `lstat`
  without following symlinks; every existing component must be a real
  directory, and any symlink or non-directory fails `logs_dir_unsafe`.
  Non-pscku ancestors (for example `/`, `/home`, `/tmp`, `/home/<user>`) must
  be real directories and reject group/world-write bits unless the sticky bit
  is set; they are not required to be euid-owned or `0700`. Only
  `<state>/pscku` when present as the immediate parent, and the final `LogsDir`
  itself, must be real euid-owned `0700` directories with no special bits.
  Recognized files and lock sidecars are regular, euid-owned, exact `0600`,
  nlink `1`, no special bits, dirfd-relative `O_NOFOLLOW`. Unsafe layout fails
  `environment.permission` with exact `logs_dir_unsafe`/`entry_unsafe`/
  `lock_unsafe` reasons.
- Streaming directory enumeration reads at most `MaxScanEntries+1 = 1025` raw
  dirents; status truncates at 1024 examined entries with honest lower bounds,
  while show and purge (dry-run and real) fail `logs.corrupt` reason
  `scan_limit` with exact directory-level details.
- Lock sidecars are persistent and never unlinked. Real purge validates
  existing sidecars, creates missing ones `0600` only after confirmation, and
  acquires operational then audit locks under one aggregate `LockWait=2000` ms
  deadline, releasing in reverse order; busy maps
  `environment.lock_busy` with `wait_ms` equal to the effective limit. Logger
  locking uses `Config.LockWait` bounded by `MaxLockWait=500ms` per record.
- Preflight hashes planned leaves within `PurgeMaxRevalidateBytes=67108864`;
  under-lock revalidation is independently bounded to 64 MiB (total invocation
  `<=128 MiB`), with preview budget exhaustion failing
  `logs.corrupt`/`revalidate_limit` and under-lock exhaustion aborting
  `cancelled`/`plan_changed`. Any pre-first-unlink refusal or drift yields zero
  unlink calls; post-first-unlink drift/cancel/I/O failure stops further
  unlinks, leaves honest partial progress, and never reports success.

**Non-blocking follow-ups**

- Multi-file unlink is not crash-atomic; secure erasure, snapshots/backups, and
  power-loss durability are documented limitations rather than tested
  guarantees.

## 6. S6 Schema and errors

**Must-fix blockers**

- Integration failure records needed `error_code` on four events while the
  CLI event catalog did not allow it, which would have rejected records as
  `unknown_field`.
- The dead legacy `path` field had to be reserved/unreachable rather than
  tested as an accepted field.
- Closed `logs.corrupt` reasons, exact details shapes, and error precedence
  needed to match across contracts and tests.

**Resolutions recorded in the revised contracts**

- `logs-cli-v0.4.md` Section 5.2 now lists `error_code` on
  `transaction.start`/`transaction.finish` and `build.start`/`build.finish`,
  matching `logging-integration-v0.4.md` Section 4.4. Field name, key slot
  after `result`, value regex, `MaxAttributes=16`, schema/redaction versions,
  and all other event allowlists are unchanged; existing records remain valid.
  Compatibility notes in both contracts reflect the additive allowlist
  extension.
- The legacy `path` field is reserved and unreachable: no event allows it, any
  occurrence is `unknown_field`, and `logging-test-v0.4.md` M11 removes the
  path-field acceptance assertion and tests rejection instead.
- `logs.corrupt` (additive runtime code, canonical family `runtime`, exit `1`)
  is defined with exact record-level details for show
  (`operation`/`stream`/`file`/`line`/`reason`, where `file` is a recognized
  canonical basename pattern, never a path) and exact directory/budget details
  (`operation`/`stream:null`/`file:null`/`line:0`/`reason`). The closed show
  reasons are `record_too_large`, `unterminated_record`, `blank_line`,
  `invalid_utf8`, `control_character`, `invalid_json`, `duplicate_key`,
  `not_object`, `trailing_data`, `missing_field`, `unknown_field`,
  `wrong_type`, `invalid_value`, `field_too_large`, and
  `too_many_attributes`; directory/budget reasons are `scan_limit` (show/purge)
  and `revalidate_limit` (purge preview only). `logs status` never returns
  `logs.corrupt`. `logging-test-v0.4.md` M11/M9 assert these shapes and budget
  mappings.
- Error/details precedence follows `logs-cli-v0.4.md` Section 2.3; typed error
  details never carry raw paths/content/causes/secrets.

**Non-blocking follow-ups**

- Any future schema version change would require a separate versioned contract;
  v0.4 keeps `schema_version`/`redaction_version = "1"`.

## 7. S7 Logging integration

**Must-fix blockers**

- Eligibility, exclusions, insertion boundaries, and non-fatal behavior for
  every eligible mutating command needed exact mapping.
- Logger construction had to be lazy and always succeed/fail non-fatally
  without changing operation output/exit/state.
- Per-event fields, audit routing, duration semantics, and test determinism
  needed to be aligned with the CLI schema and test strategy.

**Resolutions recorded in the revised contracts**

- `logging-integration-v0.4.md` Section 3 defines eligible operations (official
  real `install`/`remove`/`upgrade`, source mutations, `aur review` audit-only
  approval record, `aur build`, `repair`) and always-ineligible paths (read-only
  commands, `cache.*`, `aur install`, `logs.*`, `--dry-run`, help/version,
  usage/config/environment/root/offline/consent/preflight refusals).
- Sections 5-6 specify insertion boundaries, per-outcome start/finish records,
  canonical `error_code` values on failure/cancellation, duration measured from
  start boundary to end time, no raw cause/child output, single logger write
  attempts with no retry/recursion, and non-fatal sink/rotation/lock failures.
- Audit routing is limited to `approval.changed` for newly created durable
  `aur review` approvals; operational events never route to audit and vice
  versa. Integration tests I1-I9 cover per-outcome records, routing, failures,
  determinism, empty/zero-logging paths, and scoped privacy scans.
- Logger hardening requirements in Section 7 include strict trailing-record
  validation, bounded `MaxLockWait=500ms` per-record lock acquisition,
  consistent fsync error semantics, sanitize/emit conformance against the same
  strict `logs.show` rules, and additive `Config.Euid`/`Config.LockWait` test
  seams.

**Non-blocking follow-ups**

- Built-binary child-output canary coverage is claimed only where the fakebin
  harness can surface child output; otherwise app-level fakes own that coverage
  (`logging-test-v0.4.md` I6/E6). Dropped-record visibility and crash
  durability remain documented limitations.

## 8. S8 Test feasibility

**Must-fix blockers**

- Residual contract drift in the test strategy: the old fixed-basename
  allowlist wording, a `path` field acceptance case, missing `error_code` coverage on the
  four extended events, approximate limit names, and conflated preview versus
  under-lock budget outcomes.
- Tests had to remain deterministic and offline without real TTY, root,
  network, package tools, or wall-clock sleeps.

**Resolutions recorded in the revised contracts**

- `logging-test-v0.4.md` M11 now uses "recognized canonical basename pattern",
  includes `error_code` in the accepted event-field matrix for all allowed
  events (including the four extended events), and explicitly asserts the
  reserved `path` field is rejected as `unknown_field`. L1/I1 also cover the
  additive extension and per-outcome `error_code` behavior.
- Fixed defaults are asserted literally in M1/L2
  (`MaxScanEntries=1024`, `MaxShowRecords=512`, `MaxShowBytes=8388608`,
  `MaxRecordBytes=16384`, `PurgeMaxRevalidateBytes=67108864`,
  `LockWait=2000` ms, logger `MaxLockWait=500ms`), with injected lower test
  limits and bounded waits only.
- Test and failure matrices distinguish preview budget exhaustion
  (`logs.corrupt`/`revalidate_limit`) from under-lock revalidation exhaustion
  (`cancelled`/`plan_changed`), and record the 64 MiB + 64 MiB (`<=128 MiB`)
  invocation bound.
- Test-environment limits require fakes/injected seams for euid, TTY, clock,
  FSOps, and locks; verification commands require actual reruns and forbid
  claiming unexecuted checks.

**Non-blocking follow-ups**

- Extended fuzzing, benchmarks, real TTY/root/package-tool suites, and
  crash/power-loss testing remain separate non-default activities.

## 9. S9 Documentation, release, and CI

**Must-fix blockers**

- Version/release expectations and CI/release-script checks needed to move to
  `0.4.0` with `0.4.0-dev` fallback without rewriting historical release notes.
- Contract cross-references and relative Markdown links had to resolve within
  the repository, including the v0.4 architecture design record.
- Revised docs needed to stay consistent on names, limits, error codes, and
  event allowlists.

**Resolutions recorded in the revised contracts**

- `logging-test-v0.4.md` Section 4.7 assigns version-sensitive updates for
  `internal/buildinfo/buildinfo_test.go`, `internal/e2e/v02_contract_test.go`,
  `internal/e2e/cache_test.go`, `internal/e2e/logs_test.go`,
  `internal/e2e/logging_test.go`, `.github/workflows/ci.yml`, and
  `scripts/build-release.sh`: default `0.4.0`, untagged/no-override fallback
  `0.4.0-dev`, unchanged checksum flow, and historical `v0.3.0` release notes
  untouched.
- Relative links across the logging contracts, including
  [`logging-architecture-v0.4.md`](logging-architecture-v0.4.md), and to
  [`cli-contract.md`](cli-contract.md), [`security-model.md`](security-model.md),
  [`cache-cli-test-v0.3.md`](cache-cli-test-v0.3.md),
  [`cache-offline-v0.3.md`](cache-offline-v0.3.md),
  [`cache-audit-resolutions.md`](cache-audit-resolutions.md),
  [`../research/logging-privacy.md`](../research/logging-privacy.md), and
  [`../research/test-strategy.md`](../research/test-strategy.md) resolve in the
  repository.
- This appendix records the audit resolutions and links to files present in the
  tree.

**Non-blocking follow-ups**

- Release evidence must report commands actually executed and list anything not
  verified; no release claim is implied by these design documents alone.

## 10. S10 Performance bounds

**Must-fix blockers**

- Unbounded directory scans, record reads, show output, purge hashing, or lock
  waits could allow memory/CPU/disk exhaustion or hangs.
- Bounds had to be fixed, injectable downward only in tests, and consistently
  tested at N-1/N/N+1 boundaries.

**Resolutions recorded in the revised contracts**

- Status/show/purge scan reads at most 1025 raw dirents to detect overflow and
  examine at most 1024 entries; status reports lower-bound counts with
  `truncated:true`.
- Show returns at most 512 records and 8 MiB of raw source bytes, stops before
  validating/reading record 513, permits only bounded one-line lookahead
  (`<= MaxRecordBytes+1`) and total read `<= MaxShowBytes+MaxRecordBytes+1`,
  and rejects oversized lines at `MaxRecordBytes=16384`. There is no unbounded
  allocation and JSON integer sums saturate at `2^53` where contracted.
- Purge preview and under-lock revalidation each hash at most 64 MiB of planned
  leaf bytes (total invocation read/hash `<=128 MiB`); any single leaf larger
  than 64 MiB is rejected. Lock waiting is bounded (`LockWait=2000` ms aggregate
  for real purge; `MaxLockWait=500ms` per logger record) with context
  cancellation precedence.
- The logger retention scan is bounded to `MaxScanEntries=1024` entries per
  record, with failure non-fatal and no partial write
  (`logging-integration-v0.4.md` Sections 2.4, 6, 7.1).

**Non-blocking follow-ups**

- Wall-clock throughput, long-running benchmarks, and extended fuzz campaigns
  are not part of the default correctness gate; bounded resource limits are the
  normative performance contract.
