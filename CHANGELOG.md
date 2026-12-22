# Changelog

All notable changes to pscku are recorded here. Release notes and recorded
verification results for the current v0.5.0 line are in
[`docs/release/v0.5.0.md`](docs/release/v0.5.0.md); historical notes remain in
[`docs/release/v0.4.0.md`](docs/release/v0.4.0.md),
[`docs/release/v0.3.0.md`](docs/release/v0.3.0.md),
[`docs/release/v0.2.0.md`](docs/release/v0.2.0.md), and
[`docs/release/v0.1.0.md`](docs/release/v0.1.0.md).

## [Unreleased]

### Added

- Added a root `LICENSE` containing the canonical GNU General Public License,
  version 2 only (`GPL-2.0-only`), and a `License` section in `README.md`.
  `docs/research/licensing.md` records the current GPL-2.0-only repository
  status while preserving historical unlicensed-posture research as historical
  and informational.

### Fixed

- Post-v0.5.0 Go 1.23 compatibility: bracketed IPv6 URL validation in
  `internal/external` and dual-gofmt formatting compatibility for CI checks.
- Post-v0.5.0 CI test environment portability: ownership fixtures derived from
  the current euid, inherited-fd sanitization in the build sandbox test
  `TestMain`, and inode-pinning for log-management identity-drift fixtures.

## [0.5.0]

This release adds the unprivileged protected-root orphan cleanup mode
`pscku remove --orphans` with the orphan-only options `--include-foreign`,
`--include-optional`, and repeatable per-invocation `--keep <pkg>` (zero
operands). It adds strict read-only `pacmanconf.LoadStrict` host configuration
and preflight, exact read-only `pacman -Qii --color never` then
`pacman -Slq --color never` acquisition through a bounded single runner,
fail-closed protected-root planning/blockers, euid-0 refusal for every executed
orphan invocation including `--dry-run` (environment-free), `--root` rejection
and alternate-root denial, domain-separated plan digest/revalidation, and exact
sorted target handoff to the unchanged fixed helper. No helper grammar/wire/
audit change and no logging schema/events/fields change are introduced; the
v0.4/v0.3 commands, formats, and historical release notes remain compatible.
Version/build metadata is bumped to `0.5.0` (release-script fallback
`0.5.0-dev`, CI `PSCKU_VERSION=0.5.0`). Normative behavior is defined by
[`docs/design/orphans-cli-v0.5.md`](docs/design/orphans-cli-v0.5.md),
[`docs/design/orphans-architecture-v0.5.md`](docs/design/orphans-architecture-v0.5.md),
[`docs/design/orphans-test-v0.5.md`](docs/design/orphans-test-v0.5.md),
[`docs/design/orphans-release-v0.5.md`](docs/design/orphans-release-v0.5.md), and
the authoritative normative appendix
[`docs/design/orphans-audit-resolutions-v0.5.md`](docs/design/orphans-audit-resolutions-v0.5.md);
see [`docs/release/v0.5.0.md`](docs/release/v0.5.0.md) for observed verification,
unverified boundaries, and full limitations.

### Components

- **Orphan planning and acquisition packages** (`internal/orphan` new pure;
  `internal/orphanacq` new bounded read-only acquisition; `internal/pacparse`
  additive strict `ParseQii`/`ParseNameList`; `internal/pacman/limited_runner.go`
  new `LimitedExecRunner`; `internal/plannerbridge` additive
  selection/request/context/install-adapter fields, digest binding/domain
  separation, and resolve branch; `internal/app/orphans.go` new wiring;
  `internal/cliargs`/`internal/app` extended; `internal/pacmanconf` additive
  `LoadStrict`; `internal/officialsearch` unchanged and `internal/orphans` does
  not exist): exact single-runner acquisition `pacman -Qii --color never` then
  `pacman -Slq --color never` (production `LimitedExecRunner` fixed
  `/usr/bin/pacman`, `cwd` `/`, stdin `nil`, `LC_ALL=C`/`LANG=C` only, bounded
  output/deadlines/cleanup); read-only fd-based no-follow preflight of local/sync
  DBs and `ALPM_DB_VERSION` (regular readable non-symlink file of size
  1..32 bytes containing 1..18 decimal digits, optionally followed by exactly one
  final LF; supported marker value `9`; malformed/19+-digit/>32-byte/extra-LF/
  space/non-digit/missing/unsafe content fails `local_db_version_invalid`,
  valid other integer fails `local_db_unavailable`); non-empty-stderr/nonzero-
  exit fail-closed query handling; strict config/preflight/parser error
  mappings; parser caps/record/backup/install-reason rules; pure deterministic
  graph/protection/ordering; protected explicit/`--keep`/`HoldPkg`/foreign/
  optional roots; all-satisfier version-aware `provides` handling with
  per-unique-`(name,constraint)` satisfier caching shared by
  `Depends`/`OptionalDeps` and duplicate-key single application; fixed
  `MaxDependencyMatchWork = 67108864` satisfier-matching work cap
  (`graph_limit_exceeded`, no plan) alongside `MaxHoldMatchWork`; deterministic
  duplicate/snapshot/HoldPkg validation; snapshot/digest
  `MaxRelationEntriesTotal` enforcement; self-dependency/unknown-reason/
  metadata/dependency-preservation/graph/target blockers; no network/sync
  refresh/DB rewrite/shell/durable keep store.
- **Remove CLI and options** (`internal/cliargs`, `internal/app`,
  `internal/errs`, extended): zero-operand `remove --orphans` synopsis and help
  with both ordinary and orphan usage lines; `--include-foreign`,
  `--include-optional`, repeatable `--keep <pkg>`; keep dedup/raw bounds (1024
  occurrences, 64 KiB raw bytes before dedup, 256 distinct names), empty/control
  classification (Unicode Cc/Cf controls and invalid UTF-8 fail
  `usage.invalid_argument` for every occurrence before raw caps/dedup;
  malformed names fail `usage.invalid_target` with `value_index`),
  `too_many_values`/`value_bytes_exceeded`; deterministic
  13-step validation order; euid-0 refusal including `--dry-run`/no-op/
  post-syntax operands with environment-free `policy.root_execution_denied`
  details exactly `{"command":"remove"}`; `--root`+`--orphans` step-4
  `usage.unsupported_flag`; raw host `RootDir` must be empty or exactly `/`
  (alias forms such as `//`, `/.`, `/./`, `/tmp/..` are rejected) and
  alternate-root `policy.root_override_denied` details exactly
  `{"operation":"remove","reason":"alternate_root_unsupported"}`;
  `--source` mutation rules; real offline/unattended gates; zero-candidate
  no-op; exact dry-run/completed `orphans` output shapes (`plan_digest`+
  `freshness` dry-run; neither `freshness` nor top-level `plan_digest`
  completed); sorted non-null arrays; human preview including
  `protected (0):`; no-op two-line text; fixed warning order/messages and stderr
  format `pscku: warning: <message> [<code>]`; mtime-only freshness with clock
  rollback; domain-separated digest/revalidation (`plan_digest_mismatch`,
  `revalidation_failed`, `plan_context_drift`); TTY/`--yes` (pscku prompt only,
  never pacman/`HoldPkg` prompts)/`--plan-digest`; exact sorted target list to
  unchanged helper; `--recursive`/`--no-save` remain `usage.unknown_flag`.
- **Unchanged helper and logging boundaries:** the fixed
  `/usr/lib/pscku/pscku-helper` and its audit sink keep the closed grammar
  `install`/`remove`/`full-upgrade` (orphan mode passes only exact sorted names
  to `remove` -> `pacman -R --color never -- <names...>`; `.pacsave` preserved;
  no `--noconfirm`/`-Rs`/`-Rns`/`-Rc`/`-Rss`/`--nodeps`/`--dbonly`/
  `--noscriptlet`/`--nosave`). Logging schema/events/fields/`MaxAttributes` are
  unchanged (`schema_version`/`redaction_version` `"1"`); successful real
  non-empty orphan removals emit only the existing four events
  (`command.start`, `transaction.start`, `transaction.finish`,
  `command.finish`) with `operation:"remove"`, `backend:"pacman"`, and
  `target_count` equal to the exact final helper operand count, only after
  confirmation/revalidation/elevation request construction, with no
  package/keep/foreign/optional names and no logs/lock/state artifacts on
  dry-run/no-op/refusals/declines/stale/pre-boundary failures. No new config
  keys/environment variables/switches/cache/state/lock files or durable
  requested/keep store.
- **Version/build metadata** (`internal/buildinfo`, `scripts/build-release.sh`,
  `.github/workflows/ci.yml`): compiled default `0.5.0`, release-script fallback
  `0.5.0-dev`, CI `PSCKU_VERSION=0.5.0` with `pscku 0.5.0` and JSON version
  `0.5.0` assertions; `go.mod` remains `go 1.23` standard-library-only; local
  build/release never pushes, publishes, deploys, signs, or reads credentials.
- **Documentation** (`README.md`, `docs/usage.md`, `docs/design/*-v0.5.md`,
  `docs/design/orphans-audit-resolutions-v0.5.md`, `docs/design/cli-contract.md`,
  `docs/design/security-model.md`, `docs/design/transaction-planner.md`,
  `docs/research/remove-orphans.md`, `docs/release/v0.5.0.md`): documents the
  v0.5 scope, strict config/preflight/acquisition, warnings/errors/details,
  output/freshness, logging eligibility, and limitations; all four v0.5
  planning docs were revised to the appendix; historical v0.1-v0.4 release
  notes, historical design/log/research bodies, and older CHANGELOG sections
  remain preserved (research status line 3 updated; transaction-planner status
  header updated unconditionally); the corrected existing path
  `internal/app/external_v02_contract_test.go` keeps its `0.4-1` fixture and no
  nonexistent e2e external-contract path is referenced.

### Additive error codes and schema

No new canonical error codes are added; existing error families and exit
statuses remain unchanged. v0.5 adds additive CLI error reason/detail mappings
and warning codes: `policy.root_execution_denied` (exit `5`, details exactly
`{"command":"remove"}`) and `policy.root_override_denied` (exit `5`, details
exactly `{"operation":"remove","reason":"alternate_root_unsupported"}`);
`config.syntax` (non-absolute `DBPath`, empty/missing `Architecture` with no
host fallback, invalid/unsupported/over-limit `HoldPkg`) and `config.unreadable`
(`pacman_config_unreadable`) for missing/unreadable host config or loader I/O;
`policy.refused` reasons `installed_metadata_invalid`,
`installed_reason_unknown`, `dependency_preservation_failed`,
`graph_limit_exceeded`, `target_limit_exceeded`; `plan.stale` reasons
`plan_digest_mismatch`, `revalidation_failed`, `plan_context_drift`;
`source.unavailable` reasons `local_db_unavailable`,
`local_db_version_invalid`, `sync_repository_missing`, `sync_db_unavailable`;
`environment.permission` reason `orphan_preflight_permission`;
`environment.missing_tool`; `cancelled`; and warning codes `metadata.stale`,
`remove.include_foreign`, `remove.include_optional`, `remove.hold_excluded`,
`remove.backup_files` (fixed order/messages; stderr format
`pscku: warning: <message> [<code>]`). Logging schema is unchanged:
`schema_version` and `redaction_version` remain `"1"`, no new events or fields
are added, and `MaxAttributes` is unchanged. No configuration, cache, state, or
lock schema/file change is introduced.

### Behavior change

- `remove --orphans` adds the protected-root orphan cleanup mode with zero
  operands and the orphan-only `--include-foreign`, `--include-optional`, and
  repeatable per-invocation `--keep <pkg>` options. Default protections cover
  explicit/missing reason, keep, HoldPkg (conservative orphan fnmatch subset),
  foreign packages, and optional references; opt-ins relax only their named
  protection and emit fixed warnings. All `provides` satisfiers are retained and
  no `replaces`/`conflicts`/`makedepends`/`checkdepends` edges are created.
- Every executed orphan invocation including `--dry-run`, zero-candidate no-op,
  and post-syntax operands refuses euid `0` at step 6 with
  `policy.root_execution_denied` before environment/path/config/runner/prompt/
  stdin access (environment-free emitter; no root read-only admission/logger).
  `--root` with `--orphans` is step-4 `usage.unsupported_flag`; non-host/
  alternate resolved roots fail `policy.root_override_denied` before any query.
  Ordinary commands retain their prior euid/root/`--root` behavior.
- Acquisition is read-only via exact `pacman -Qii --color never` then
  `pacman -Slq --color never` through one runner after strict
  `pacmanconf.LoadStrict` config and fd-based no-follow preflight; no shell,
  refresh, network, direct desc parsing/plain `-Q`, DB/`%REASON%` rewrite, or
  production config-path override seam. Unknown/other install reason,
  self-dependency, malformed metadata, dependency-preservation failures,
  zero-repository/empty-invalid sync output, missing/unsafe DB/marker/config,
  preflight permission failures, and graph/target/hold-work caps fail closed
  with no executable plan; `--include-foreign` never overrides fail-closed
  zero-repo/empty-sync handling.
- Zero-candidate plans are successful no-ops with no prompt, second snapshot,
  elevation, or logs, still enforcing supplied `--plan-digest` mismatch.
  Non-empty real plans preview default-No, require interactive stdin+stderr
  TTYs, revalidate a second snapshot, and send only exact sorted names to the
  unchanged helper `remove` action; `--yes` skips only pscku's confirmation,
  never pacman/`HoldPkg` prompts; `--recursive` and `--no-save` remain unknown
  flags. Post-audit hardening: duplicate-package and HoldPkg compile validation
  is deterministic (sorted smallest-duplicate/name order, no input mutation);
  `--keep` control/invalid-UTF-8 validation precedes raw caps and dedup; strict
  config maps concrete `StrictSyntaxError`, bare and joined `ErrStrictSyntax`
  sentinels to `config.syntax` with sanitized bounded reason and closed
  allowlisted `field` detail in CLI envelopes (unsafe/overlong field omitted;
  joined non-strict errors remain `config.unreadable`); cancellation is
  rechecked after the first and second plans before dry-run/no-op/confirmation
  or elevation/logging; nil stderr confirmation fails closed
  `consent.required` (exit 5) without panic/stdin/elevation/logging; and an
  effective-offline refusal preserves pre-existing config warnings in the
  failure envelope. Output adds optional `orphans` only in orphan mode, with dry-run
  keeping `plan_digest`/`freshness` and completed data omitting `freshness` and
  top-level `plan_digest`. Logging eligibility/schema/events remain unchanged.
  Existing named-target `remove` behavior and canonical bytes/digests are
  unchanged.

### Compatibility notes

- The fixed helper, its closed grammar/audit sink, and `internal/helperproto`/
  `internal/elevation` are unchanged; orphan mode reuses the existing `remove`
  action with an exact sorted installed-name list. The v0.4 logging schema/
  events/fields, `MaxAttributes`, and eligibility mechanism are unchanged.
- Existing v0.4/v0.3/v0.2/v0.1 commands, options, JSON envelope
  (`pscku.output.v1`), exit statuses, `pscku.config.v1` schema/keys, cache/state/
  registry/approval formats, and error families remain compatible; no new
  config key, environment variable, CLI switch, cache/state/lock artifact, or
  durable requested/keep store is added. Historical release notes remain in
  `docs/release/v0.4.0.md` and earlier.

### Verification observed on code commit d65f95fbc82a4248b183f4c796727cef6f85402c

The following results were observed on code commit
`d65f95fbc82a4248b183f4c796727cef6f85402c` (2026-12-22) on Linux/amd64 with
Go `go1.27.5-X:nodwarf5` and `PSCKU_VERSION=0.5.0` where noted, and in a clean
scratch clone of that commit carrying a scratch annotated `v0.5.0` tag. These
are observations on code commit `d65f95f`, not final docs-tag artifact values.
The module remains `go 1.23` with only the Go standard library, and CI declares
Go `1.23.x`.

| Command | Observed result |
| --- | --- |
| `git ls-files -z -- '*.go' \| xargs -0 -r gofmt -l` | Exited `0`; empty output. |
| `make fmt-check` | Exited `0`. |
| `go vet ./...` | Exited `0`. |
| `go test -count=1 ./...` | Exited `0`; all 55 packages reported `ok`. |
| `go test -race -count=1 ./...` | Exited `0`; all 55 packages reported `ok`. |
| `go test -count=1 -shuffle=on ./...` | Exited `0`; all 55 packages reported `ok`. |
| `go test -count=1 -cover ./internal/pacman` | Passed with `89.4%` coverage; test-only GOCOVERDIR warning suppression did not change production behavior/environment. |
| arm64 `CGO_ENABLED=0` cross-builds (`cmd/pscku`, `cmd/pscku-helper`) | Exited `0`; no native arm64 runtime execution. |
| `env -u PSCKU_VERSION make release` (clean scratch clone at `d65f95f`, scratch annotated tag `v0.5.0`) | Exited `0`; all packages `ok`; built `pscku 0.5.0 (commit d65f95fbc82a4248b183f4c796727cef6f85402c, date 2026-12-22T09:03:05Z)`; checksums verified `OK`. |
| `cat dist/SHA256SUMS` | `1f5ac8363593d6b896b56a9673c7f1e4822c852dcf50084a802f908050d4561a  pscku` and `39f1c7c4e210283c4804384aa188240898ef8d015b72def9501c59b7e78902f2  pscku-helper`. |
| `./dist/pscku --version` / `--json version` | Exited `0`; version `0.5.0` in human and `pscku.output.v1` JSON output. |
| Isolated built-binary XDG smoke | Help/version and pre-config refusals behaved as documented; zero host writes. |
| Targeted post-audit hardening tests | 68 targeted new tests passed. |
| Independent code review/reproduction | All audit findings confirmed fixed; randomized selection outputs/digests unchanged. |

No real root/helper/pacman transaction, live network/AUR request, native arm64
runtime, local Go 1.23 toolchain run, push/publish/deploy/sign, or host
config/DB access was performed; see
[`docs/release/v0.5.0.md`](docs/release/v0.5.0.md) for the full observed table,
unverified boundaries, and limitations.

### Final tagged-tree verification

The release observations above were taken on code commit `d65f95f` in a clean
scratch clone with a scratch annotated `v0.5.0` tag; they are not final
docs-tag artifact values. The final release docs commit containing this file is
the final `v0.5.0` tag target. Because build metadata embeds HEAD's commit SHA
and date, that docs commit SHA and binaries rebuilt from it cannot be embedded
in the same tagged file without a self-reference; authoritative final values
are therefore obtained externally from `git rev-parse 'v0.5.0^{}'`, the
clean-tagged-tree `env -u PSCKU_VERSION make release` output,
`dist/SHA256SUMS`, and the release verification record. Final observations are
not rewritten into this file, and no reproducibility claim is made beyond
observed checksum/script output. See
[`docs/release/v0.5.0.md`](docs/release/v0.5.0.md) for the full observed table,
unverified boundaries, and limitations.

### Known limitations

- Orphan-specific: no durable requested/keep store (`--keep` per-invocation
  only); freshness inferred from existing sync-DB mtimes only/advisory; future
  unsupported ALPM marker/DB versions fail `local_db_unavailable`; conservative
  default foreign/optional protection and all-satisfier handling; foreign is
  not AUR detection; self-dependency/unknown-reason/malformed-metadata/
  dependency-preservation/cap blockers (including `MaxDependencyMatchWork`)
  fail closed with no truncated output; Residual upstream race: if cancellation
  or timeout coincides with child exit, os/exec may invoke the cancellation
  callback after the child has been reaped. The best-effort process-group
  SIGKILL to -PGID could therefore theoretically signal a recycled PID/PGID.
  Normal exits do not signal the process group. Eliminating this requires
  kernel process-group handles or custom reap sequencing outside the current
  bounded runner design; no
  `--recursive`/`--no-save`/`--nosave`/`--noconfirm`/dangerous flags; no sync
  refresh, `pacman -D`/`%REASON%` rewrite, or rollback; no production config
  path seam; no live transaction/root verification and no native arm64 runtime
  requirement.
- Retained v0.4/v0.3 limitations: local user logging remains best-effort and not
  an audit trail, with unchanged coverage limits and logs command bounds
  (euid-0 refusal, bounded scans/records, interactive-only purge, no secure
  erase/crash atomicity); AUR cache is advisory/disposable with no persistent
  Git cache, artifact staging, or AUR/external installation (`aur install`
  remains fail-closed; official repositories remain the only mutation source);
  `aur build` sandbox/buildroot/cgroup/seccomp limits remain; mutations remain
  interactive-only with advisory local locks; `make` installs nothing and
  provisions no policy; there is no package/state rollback and release automation
  remains local-only without push/publish/deploy/sign/credential access. See
  [`docs/release/v0.5.0.md`](docs/release/v0.5.0.md) and
  [`docs/release/v0.4.0.md`](docs/release/v0.4.0.md) for the complete
  limitations.

## [0.4.0]

This release adds the unprivileged `logs status`, `logs show`, and
`logs purge [--dry-run]` lifecycle commands plus default-on, best-effort local
structured JSONL logging for eligible real mutations (official
`install`/`remove`/`upgrade`, real source mutations, `aur build`, real
`repair`, and audit-only `approval.changed` for newly created durable
`aur review` approvals). It hardens `internal/logging`, adds the
`internal/logmanage` lifecycle package, adds the additive `logs.corrupt` error
code and additive `error_code` allowlisting on `transaction.*`/`build.*`, and
bumps version/build metadata to `0.4.0`. No `pscku.config.v1` schema/keys or
logging switches are added, existing v0.3 commands/formats/helper audit sink
remain compatible, and official repositories remain the only mutation source.
Normative behavior is defined by
[`docs/design/logs-cli-v0.4.md`](docs/design/logs-cli-v0.4.md),
[`docs/design/logging-integration-v0.4.md`](docs/design/logging-integration-v0.4.md),
[`docs/design/logging-architecture-v0.4.md`](docs/design/logging-architecture-v0.4.md),
[`docs/design/logging-audit-resolutions-v0.4.md`](docs/design/logging-audit-resolutions-v0.4.md),
and [`docs/design/logging-test-v0.4.md`](docs/design/logging-test-v0.4.md); see
[`docs/release/v0.4.0.md`](docs/release/v0.4.0.md) for observed verification,
unverified boundaries, and full limitations.

### Components

- **Logs command group** (`internal/app`, `internal/cliargs`, `internal/errs`,
  extended): canonical `logs status`, `logs show`, and `logs purge
  [--dry-run]` with dotted help topics; no aliases/abbreviations. Common
  presentation flags only plus `--dry-run` on `logs purge`; all other known
  flags (including `--yes`, config/profile/offline/root/source/plan-digest)
  rejected as `usage.*` (exit 2). Every executed `logs.*` command, including
  `logs purge --dry-run`, refuses euid 0 (`policy.root_execution_denied`, exit
  5) before environment/path/scan/lock/prompt/stdin access; never loads
  config/profile/offline env, reads registry/state/cache content, uses
  network/elevation, or emits structured logs for itself.
  - `logs status` is metadata-only, read-only, zero-write, no locks; reports
    recognized operational/audit active/rotation/lock counts and bytes plus
    unknown entries, with a 1024-entry scan bound (`truncated:true` with
    lower-bound counts on overflow) and byte sums saturated at `2^53`; never
    reports `logs.corrupt`.
  - `logs show` is read-only, zero-write, no locks; reads only recognized
    active/canonical rotations in deterministic order and strictly validates
    untrusted JSONL against the closed schema/allowlists/types/enums/UTF-8/
    control/duplicate-key/bounds rules; first invalid record fails
    `logs.corrupt` (exit 1) with bounded details and no rejected content
    echoed. Bounded to 512 records/8 MiB with honest `truncated`, deterministic
    human output, and structural escaping only.
  - `logs purge --dry-run` is read-only, zero-write, no-prompt, no locks. Real
    `logs purge` requires interactive stdin+stderr TTYs without `--no-input`,
    previews on stderr and prompts default **No**, rejects `--yes`, and aborts
    `cancelled` on decline/EOF/invalid/plan drift. After confirmation it
    acquires operational then audit stream locks under one 2000 ms aggregate
    deadline (creating missing `0600` sidecars only then and never unlinking
    them), revalidates directory identity and each planned leaf's
    identity/type/mode/owner/nlink/size/SHA-256 allowlist before unlink, skips
    confirmed vanished leaves, and reports actual removals. Preview and
    under-lock hashing are each bounded to 64 MiB (total <=128 MiB). Purge
    plans only recognized active/canonical-rotation leaves, does not parse
    JSONL content, and preserves lock sidecars/unknown/noncanonical entries.
- **Log lifecycle engine** (`internal/logmanage`, new pure package): fixed
  limits (`MaxScanEntries=1024`, `MaxShowRecords=512`, `MaxShowBytes=8388608`,
  `MaxRecordBytes=16384`, `PurgeMaxRevalidateBytes=67108864`,
  `LockWait=2000ms`), bounded streaming enumeration, shared layout/ancestor/
  lock/entry permission validation (`0700` dirs, `0600` single-link regular
  files, no symlinks/special bits), closed record validation/reasons,
  metadata status, deterministic show, dry-run preview, real purge planning/
  locks/revalidation/unlink, and checked/saturating accounting. Depends only
  on stdlib and `internal/cache` `FSOps`.
- **Structured logging hardening** (`internal/logging`, extended): canonical
  rotation grammar `^[1-9][0-9]{0,17}$`; fixed compiled caps (operational
  1 MiB/5 files/14 days; audit 256 KiB/4 files/90 days); 1024-entry bounded
  retention scans; symlink-rejecting ancestor/lstat/dirfd checks with exact
  euid-owned `0700` dirs and `0600` single-link files; missing components
  created only via `paths.EnsurePrivateDirForUID` for an actual logger session;
  dirfd-relative open/rename/unlink/fsync; persistent lock sidecars; 500 ms
  bounded per-record lock waits; strict trailing-record validation before
  append; sanitize/emit conformance gating; 64 KiB raw-input bounds before
  regex/redaction, bounded `target_names`, control/format stripping; additive
  `Config.Euid`/`Config.LockWait` test seams; and additive `error_code`
  allowlisting on `transaction.start`, `transaction.finish`, `build.start`,
  and `build.finish` in canonical field order without changing other event
  field sets or schema/redaction versions.
- **Eligible mutation structured logging** (`internal/app`,
  `internal/app/logging_session.go`, extended): default-on, best-effort local
  JSONL only under `<state>/pscku/logs` (`pscku.log` operational,
  `pscku-audit.log` audit) with `schema_version:"1"`/`redaction_version:"1"`,
  UTC millisecond timestamps, invocation IDs, per-sink monotonic `seq`, and
  allowlisted fields only. Official real `install`/`remove`/`upgrade` emit
  `command.start`, `transaction.start`, `transaction.finish`, `command.finish`
  immediately around elevation after existing gates/revalidation; real
  `source add`/`remove`/`enable`/`disable` emit `command.start`/`command.finish`
  spanning their locked mutations/lock release; `aur build` emits
  `build.start`/`build.finish` around `RunInvocation`/artifact collection with
  validated `package_base`/`commit`, result/error_code, duration, optional exit
  status, artifact count on success, and `log_retained:false`; real `repair`
  emits `command.start`/`command.finish` only after accepted confirmation
  around execution/cleanup; `aur review` emits one audit-only
  `approval.changed` only when a new durable approval is created
  (`SaveWithStatus` returns `Created == true`), with no `command.*` events and
  no event for idempotent identical returns. Lazy construction, non-fatal
  swallowing (no retries/warnings/output/exit/result changes), uniform absence
  for help/version, read-only commands, `--dry-run`, all `cache.*` and
  `logs.*`, `aur install`, euid 0, and pre-boundary refusals/failures; no
  config key, environment switch, or CLI switch.
- **Repair and approval seams** (`internal/repair`, `internal/aurreview`,
  extended): nil-safe `Options.OnExecutionStart`/`OnExecutionFinish(err)` hooks
  invoked once after accepted confirmation; `Store.SaveWithStatus` returning
  `SaveResult{Created}` plus the approval in the same locked create/reload path
  while existing `Save` delegates unchanged.
- **Supporting seams and cleanup** (`internal/cache/fsops.go`, `internal/tty`,
  `internal/app`, `internal/logmanage`): additive optional `FSOps` fields
  (`Read`, `ReadDirent`, `Flock`, `Lstat`) preserving defaults; logs prompt EOF/
  parse-isolation and logmanage vanished/dirent/read-stop fixes; removed unused
  `logsCancelledFailure` and `parseDirentNames` helpers; corrected the
  `source add` synopsis in `docs/design/cli-contract.md` to require
  `--fingerprint <hex> ...`.
- **Version/build metadata** (`internal/buildinfo`, `scripts/build-release.sh`,
  `.github/workflows/ci.yml`): compiled default version `0.4.0`; release-script
  fallback `0.4.0-dev`; CI `PSCKU_VERSION=0.4.0` with `pscku 0.4.0`/JSON
  `0.4.0` assertions. `make build`/`make release` remain local-only and
  stdlib-only (no push/publish/deploy/signing/credential reads).
- **Documentation** (`README.md`, `docs/usage.md`, `CHANGELOG.md`,
  `docs/release/v0.4.0.md`, `docs/design/logging-*.md`,
  `docs/design/logs-cli-v0.4.md`, `docs/design/cli-contract.md`,
  `docs/design/security-model.md`, research notes): documents logs commands,
  structured logging eligibility/events/limits/privacy, hardening contracts,
  observed verification, unverified boundaries, and limitations; v0.3/v0.2/
  v0.1 release notes remain preserved historically.

### Additive error codes and schema extension

- `logs.corrupt` (runtime family, exit `1`): `logs show` first invalid record
  or directory scan limit; `logs purge` preview/preflight directory scan limit
  or 64 MiB hash budget failure. Details are bounded:
  `{"operation":"logs.show","stream":"operational"|"audit","file":"<canonical
  basename>","line":<n>,"reason":"<closed reason>"}` for records, or
  `{"operation":"logs.show"|"logs.purge","stream":null,"file":null,"line":0,
  "reason":"scan_limit"|"revalidate_limit"}` for directory/budget failures.
  Under-lock purge budget exhaustion maps `cancelled`/`plan_changed`, not
  `logs.corrupt`; `logs status` never returns it.
- `error_code` is additively allowlisted on `transaction.start/finish` and
  `build.start/finish` (existing field name/order immediately after `result`,
  `MaxAttributes` still 16); omitted on `*.start` and success, present on
  failure/cancellation with the canonical mapped code. `schema_version` and
  `redaction_version` remain `"1"`; existing records stay valid. The legacy
  `path` field remains reserved/unreachable and is rejected as `unknown_field`.
- All existing error codes/families and exit statuses are unchanged.

### Behavior change

- New `logs status|show|purge` command group and default-on local logging as
  an additive side effect of eligible non-root real mutations after their
  existing gates. Eligible operations may create `<state>/pscku/logs` and
  private `0600` log/lock/rotation files; ineligible/refused operations and
  all `logs.*` remain zero-write and never construct a logger.
- `logs purge` real execution is the only `logs.*` write path; create/scan/
  unlink failures, corruption, drift, and partial progress stop safely and are
  never reported as success. `logs status`/`show`/`purge --dry-run` remain
  zero-write and lock-free.
- `aur review` with a newly created durable approval now writes one audit-only
  `approval.changed` record; idempotent identical review return writes none.
- Existing v0.3 command output, prompts, exit statuses, config/cache/state/
  registry/approval formats, helper boundary/audit sink, and mutation
  semantics are otherwise unchanged.

### Compatibility notes

- Module remains `go 1.23` with Go standard library only; no `go.mod`
  dependency changes. `pscku.config.v1` schema/keys are unchanged; logging and
  log limits/caps are fixed compiled constants with no config/env/CLI switch.
- Existing `internal/logging` exported API and schema remain source-compatible;
  hardening tightens unsafe-path rejection and clamps rotation to existing
  defaults/caps; `Config.Euid`/`Config.LockWait`, `app.Deps` seams, and repair/
  aurreview hooks are additive/zero-value compatible. `pscku.cache.*`,
  `pscku.source.*`, approvals/consents, and helper audit formats are unchanged.
- `logs.*` accepts only common presentation flags plus `--dry-run` on purge;
  existing commands reject unknown/inapplicable options as before. Existing
  v0.3 release notes remain historical at `docs/release/v0.3.0.md` (and v0.2/
  v0.1); current notes are `docs/release/v0.4.0.md`.

### Verification observed on code commit C

Verification was run in the main checkout after fast-forwarding `main` to code
commit `a02ec28a18a806e942a042f73cb1274c65f6fab4` (2026-12-21) on Linux/amd64
with Go `go1.27.5-X:nodwarf5` and `PSCKU_VERSION=0.4.0` where noted:

- `git ls-files -z -- '*.go' | xargs -0 -r gofmt -l` exited `0` with empty
  output; `go vet ./...` exited `0`; `make fmt-check` exited `0`.
- `go test -count=1 ./...` exited `0`; all 53 packages reported `ok`.
- `go test -race -count=1 ./...` exited `0`; all 53 packages reported `ok`.
- Linux/arm64 cross-builds `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build` of
  `./cmd/pscku` and `./cmd/pscku-helper` to `/tmp/opencode/v040/` both exited
  `0` (no native arm64 runtime run).
- `env PSCKU_VERSION=0.4.0 make build` exited `0`: built `pscku 0.4.0`
  (commit `a02ec28a18a806e942a042f73cb1274c65f6fab4`, date
  `2026-12-21T10:01:13Z`) and `pscku-helper`, wrote `dist/SHA256SUMS`, and
  `cd dist && sha256sum -c SHA256SUMS` reported `pscku: OK` and
  `pscku-helper: OK`.
- `./dist/pscku --version` printed
  `pscku 0.4.0 (commit a02ec28a18a806e942a042f73cb1274c65f6fab4, built 2026-12-21T10:01:13Z)`;
  `./dist/pscku --json version` printed a one-line `pscku.output.v1` envelope
  with `data.name` `pscku` and `data.version` `0.4.0`.
- A markdown relative-link and anchor check over the changed docs
  (`CHANGELOG.md`, `README.md`, `docs/usage.md`, `docs/design/cli-contract.md`,
  `docs/release/v0.4.0.md`) checked 147 relative links/anchors with 0 errors.

See [`docs/release/v0.4.0.md`](docs/release/v0.4.0.md) for the observed
command/result table, the explicit "What was not verified here" boundaries (no
real root/sudo/helper/pacman/makepkg/gpg/bwrap/package transaction or live AUR
network/git fetch, no native arm64 runtime, no local Go 1.23 toolchain run, no
push/publish/deploy/signing), and complete limitations.

### Known limitations

- Local structured logging is best-effort, user-private, same-UID modifiable,
  and not an audit/tamper-proof trail: no hash chain/signature/guaranteed
  delivery/secure erase/retry/fallback/warning; 500 ms lock contention drops
  records; rotation/retention caps discard older records; fsync/short-write
  errors may leave partial bytes; corrupt trailing records block later writes;
  >1024 entries aborts a write non-fatally; noncanonical names are untouched.
  No telemetry, diagnostics bundle, crash upload, log export, or build-log
  retention exists; `build.finish.log_retained` is always `false`; records
  omit target names/source IDs/paths/URLs/raw errors/output/payloads and are
  not a substitute for pscku errors, journals, approvals, or pacman logs.
- Logging only covers eligible non-root real mutations after their boundary;
  help/version, read-only commands, `--dry-run`, `cache.*`, `logs.*`,
  `aur install`, euid 0, and pre-boundary refusals/cancellations write nothing
  and create no logs directory. `approval.changed` covers only newly created
  durable AUR review approvals; idempotent returns emit nothing.
- Logs command limits: `logs status` is metadata-only/lower-bound on scan
  truncation; `logs show` caps at 512 records/8 MiB with bounded lookahead,
  does not detect corruption past its stop point, and renders schema-valid
  values without semantic redaction; `logs purge --dry-run` is no-write and
  real `logs purge` requires interactive TTYs/default-No/no `--yes`, hashes
  <=64 MiB preview + <=64 MiB under-lock, does not parse JSONL content,
  preserves lock sidecars/unknown/noncanonical entries, is not crash-atomic,
  may leave created sidecars/partial removals on mid-execution failure (never
  reported success; retry idempotent), and does not securely erase data.
  Status/show/dry-run take no locks and may observe concurrent writer changes.
- v0.3 limitations remain: advisory disposable AUR cache only; no persistent
  Git cache or offline review/build; no AUR/external installation
  (`aur install` fails `policy.verified_staging_unavailable`); no cgroup
  CPU/memory/PID enforcement and seccomp deny-list only on `amd64`/`arm64`;
  administrator-provisioned build rootfs and discarded build logs; no
  unattended mutations/`--noconfirm`/password-askpass-GUI/configurable helper
  path; advisory local-filesystem locks; no package-content sandbox/
  transactional rollback; `make` does not install binaries, provision rootfs,
  configure policy, sign, push, publish, or deploy.

## [0.3.0]

This release adds a disposable advisory cache for normalized AUR RPC v5
metadata, cache-backed online and offline `aur search`/`aur info` behavior, and
the explicit `cache status`, `cache verify`, and `cache prune` lifecycle
commands. No new configuration keys are introduced, official repositories remain
the only mutation source, AUR review/build stay live-only with no persistent Git
cache, and AUR/external installation remains fail-closed. Normative behavior is
defined by [`docs/design/cache-offline-v0.3.md`](docs/design/cache-offline-v0.3.md),
[`docs/design/cache-cli-test-v0.3.md`](docs/design/cache-cli-test-v0.3.md), and
the authoritative audit-resolution appendix
[`docs/design/cache-audit-resolutions.md`](docs/design/cache-audit-resolutions.md).

### Components

- **Cache entry schema and paths** (`internal/cacheentry`, new pure package):
  - Fixed constants `SchemaEntryV1 = "pscku.cache.entry.v1"`,
    `KindAURRPC = "aur-rpc"`, `MaxEntryBytes = 8388608` (8 MiB combined entry
    record plus snapshot blob), `MaxEntryRecordBytes = 16384` (16 KiB record),
    and `MetadataClassCapBytes = 268435456` (256 MiB AUR metadata class cap).
  - Strict new entry record at `entries/aur-rpc/<64-lowerhex-key>.json` with
    required `schema`, `kind`, `key`, `digest`, `size`, `created_at`,
    `fetched_at`, and `last_used_at`; canonical compact JSON encoding with one
    trailing newline; strict decoding rejecting unknown/duplicate keys, `null`,
    wrong types, trailing data, BOM/invalid UTF-8, bad timestamps/order,
    key/path mismatch, and size bounds.
  - Legacy v0.2 top-level `entries/<name>.json` records remain readable by
    `cache verify`, `cache prune`, and `repair --cache-maintenance` under the
    legacy shape/timestamp/key tolerance; they are never created by v0.3 and
    are never LRU-evicted.
- **AUR metadata cache domain and service** (`internal/aurcache`, new):
  - Normalized snapshot schema `pscku.aur.snapshot.v1` retaining only item
    `name`, `pkgbase`, `version`, and `description` (empty description
    normalized to `null`), canonical dedup/sort/canonical JSON encoding, item
    bounds (search `1..500`, info `1..4096`, name/pkgbase/version 1..255 bytes,
    description up to 4096 bytes), and strict decoding rejecting out-of-order/
    duplicate/unknown/raw/oversized content. Upstream IDs, URLs, votes,
    popularity, maintainers, dependency/license/keyword arrays, raw bodies,
    headers, ETags, terms, and target lists are never stored.
  - Domain-separated SHA-256 cache keys: `pscku.cache-key.aur-rpc.v1` prefix
    and length-prefixed canonical encodings for per-term search keys and
    canonical info batch keys (deduplicated, sorted, partitioned with <=100
    names and <=4000 encoded query bytes including the fixed 13-byte
    `/rpc/v5/info?` prefix; a single valid name always progresses).
  - Fixed online TTL `300s`; reusable only when age `<300s` and the clock did not
    roll back; `last_used_at` touch at most once per `60s` and deferred until
    overall command success; clock rollback never fresh (`stale:true`,
    `age_seconds:null`). Offline replay ignores TTL and labels
    `offline:true, stale:true`.
  - Transport-only failure classification distinguishes DNS/connect/refused/
    reset/unreachable/timeout/EOF/body-read-before-JSON failures from non-2xx
    HTTP, RPC/API errors, parse/schema failures, TLS/integrity failures,
    result/response limits, validation, and caller cancellation. Only a
    transport-only failure with an existing valid stale entry falls back
    (`offline:false, stale:true`, preserving old `fetched_at`, no rewrite/touch).
  - No negative/empty/error caching; info batches commit only after all
    batches resolve; commit under the exclusive cache maintenance lock,
    publish blob (temp+fsync+`0400`+rename+dir fsync) before entry
    (temp+fsync+`0600`+rename+dir fsync), enforce the 8 MiB per-entry and
    16 KiB record bounds, and evict only valid `aur-rpc` entries in LRU order
    (`last_used_at`, `fetched_at`, key) when projected class bytes exceed
    256 MiB; online eviction removes entry metadata only, never blobs or
    legacy/external entries.
  - euid-0 online AUR metadata runs in no-cache-write mode (`CacheWrites:false`):
    read-only lookup may reuse a valid fresh entry and live fetch may return
    fresh data, but no cache/state/lock/temp directory or file is created and
    no commit/touch occurs.
- **Read-only cache view and shared lock helpers** (`internal/cache`,
  `internal/locks`, extended):
  - No-mutation read-only view for entry/blob validation, full SHA-256
    verification from one fd, and bounded reads; never creates directories,
    locks, temp files, or quarantine entries; unsafe layout fails
    `environment.permission` (exit 3), content corruption is a miss online /
    `offline.metadata_unavailable` offline.
  - Atomic write/remove helpers with injectable `FSOps` fault seam; universal
    temp naming `tmp/pscku-tmp-<32-lowerhex>` (never under `entries/` or
    `blobs/`); dirfd-relative `openat`/`renameat`/`unlinkat` with
    `O_NOFOLLOW`.
  - Persistent lock validation (`0600` regular single-link owner euid, no
    special bits/no symlink), bounded 2-second wait (`DefaultShortWait`), and
    `AcquireExisting`/`AcquireInExistingRoot` APIs so read-only commands open
    existing locks only and real prune creates a missing `.lock` only inside an
    existing private cache root. Updated `ValidateOrder` permits the exclusive
    maintenance lock followed by at most one inner entry/blob/state lock, with
    state lock released before cache scans/deletion.
- **State reference extraction** (`internal/cacherefs`, new):
  - Read-only bounded durable-state reference snapshot (`pscku.source.state.v1`
    `manifest_blob`/`signature_blob`, unresolved-operation artifacts/
    workspaces, active pins/leases; optional legacy source-locks validation)
    used by prune/repair without creating state directories or state locks.
    Corrupt/unsafe state fails closed with no cache changes.
- **Cache lifecycle engine** (`internal/cachemanage`, new):
  - Fixed limits `LifecycleMaxScanEntries = 10000`,
    `LifecycleMaxScanDepth = 16`, `LifecycleMaxReadBytes = 1073741824` (1 GiB),
    and `MaxVerifyFindings = 256`.
  - `cache status`: read-only zero-write bounded scan with exact `aur_rpc`
    class counters (all direct `entries/aur-rpc` entries, metadata-valid
    entries/bytes, referenced/missing blobs by `0400` lstat only, total bytes,
    cap constants, `over_cap`) and six regular-file areas (`blobs`, `entries`,
    `tmp`, `quarantine`, `locks`, `other`); `truncated:true` lower bounds at
    10,000 entries/16 depth; never hashes blobs or returns `cache.corrupt`.
  - `cache verify`: read-only zero-write full bounded verification of known
    layout/modes, canonical blobs (full rehash), legacy and new entries, and
    snapshot schema/operation/bounds; validates top-level metadata of
    `workspaces/`, `git/`, `tmp/`, and `quarantine/` without descending their
    contents or counting them toward verify scan limits/findings; returns
    `cache.corrupt` (exit 1) with ordered/bounded findings (closed code set,
    paths sanitized relative, max 256 with `findings_truncated:true`) or
    `incomplete_scan:true`; no quarantine, no state reads, no false orphan
    findings for state-referenced external blobs. Clean/absent cache exits 0 with exact
    `exists/verified/checked_entries/checked_blobs/checked_bytes/scanned_entries`
    fields (`checked_bytes` counts canonical blob logical bytes only).
  - `cache prune --dry-run`: no-prompt preview using shared existing locks
    only (never creates cache/state directories or locks), taking a bounded
    read-only state-reference snapshot (releasing the state lock before cache
    scanning), no writes to cache/state, same summary accounting as real
    prune, absent cache returns `exists:false` zeros.
  - `cache prune` real: requires interactive stdin+stderr TTYs, no
    `--no-input`, and unavailable prompt environment fails `consent.required`
    (exit 5) before scanning; read-only preview then default-No prompt
    (`Prune pscku cache (...)? [y/N]`); only `y`/`yes` proceeds; decline/EOF/
    invalid/overlong input fails `cancelled` (exit 5) with no changes; accepts
    no `--yes`. Re-plans under the exclusive cache lock using a read-only state
    reference snapshot (may shared-open an existing state `locks/state.lock`
    read-only, releasing it before cache scanning), revalidates each planned
    leaf identity/type/mode/owner/nlink/size/content digest and allowlist
    immediately before unlink, aborts `cancelled` with reason `plan_changed`
    on drift/swap (unsafe layout `environment.permission`), and skips vanished
    confirmed items with an actual summary. Removes
    only allowlisted temp (`pscku-tmp-<32hex>`, preserving `db.lck` and unknown
    names), cache/repair quarantine entries, corrupt recognized entry metadata,
    unreferenced non-state-protected canonical `0400` orphan blobs, and
    LRU-evicted valid AUR entries to cap; preserves workspaces/git/locks/
    `.lock`/`usage.json`/unknown names/unsafe or noncanonical blobs/state/
    approvals/consents/keyrings/pacman files. Deletions are dirfd-relative,
    symlinks never followed, directories fsynced, partial failures return
    `io.error` (exit 1) and retry is idempotent.
- **Repair integration** (`internal/repair`, extended):
  - `repair --cache-maintenance` accepts both legacy top-level entries and new
    `entries/aur-rpc/<key>.json` entries, protects blobs referenced by valid
    new entries from orphan removal, quarantines corrupt new entry
    metadata/missing/size-mismatched blobs using existing reason schema/layout,
    retains create-capable state-lock behavior, and preserves existing state/
    source-state protection and `usage.json` schema. New aur-rpc entries
    enforce strict metadata/bounds (regular single-link euid-owned exact `0600`
    with no special bits, 16 KiB record/8 MiB combined bounds) while legacy
    top-level entries preserve v0.2 tolerance (`0600` blobs,
    RFC3339Nano/offset timestamps, legacy key tokens); repair lock acquisition
    fails closed on non-exact/hardlinked/special existing locks and only chmods
    newly created lock fds. Repair does not parse snapshot schema/bounds, does
    not evict entries to the cap, and does not change state or external-source
    semantics.
- **CLI, error codes, and output** (`internal/app`, `internal/cliargs`,
  `internal/errs`, extended):
  - Canonical `cache` command group with `cache.status`, `cache.verify`, and
    `cache.prune`; help topics `cache`, `cache.status`, `cache.verify`,
    `cache.prune`; missing subcommand is `usage.missing_argument` (exit 2)
    with command/details `"cache"`; operands and inapplicable flags rejected
    (`usage.invalid_argument`/`usage.unsupported_flag`, exit 2). All cache
    subcommands reject `--offline` and never load config/profile/offline
    environment values; `--dry-run` is accepted only by `cache prune`.
  - `cache prune` (real and `--dry-run`) refuses euid 0
    `policy.root_execution_denied` (exit 5) before any config/path/cache/state
    read; `cache status`/`cache verify` follow existing root read-only
    admission over existing cache paths.
  - Exact JSON data shapes for status/verify/prune; human line formatting,
    freshness note for cached/offline AUR output, preview and default-No prompt
    on stderr, and single-envelope JSON stdout stream separation.
- **Documentation** (`README.md`, `docs/usage.md`, `CHANGELOG.md`,
  `docs/design/cli-contract.md`, `docs/design/security-model.md`,
  `docs/research/cache-offline.md`, `docs/research/aur-workflow.md`,
  `docs/research/test-strategy.md`, `docs/research/cli-ux.md`): documents the
  v0.3 cache-backed AUR/offline behavior, lifecycle commands, fixed limits,
  privacy rules, euid-0 no-cache-write mode, additive error codes, and
  remaining limitations; v0.2 release notes and research history are preserved.

### Hardening fixes

- **Bounded scans and fail-closed layout inspection:** lifecycle status/
  verify/prune scans and state-reference enumeration use bounded streaming
  directory reads and fail closed on unsafe shards/known directories/locks;
  verify validates only top-level metadata of `workspaces/`, `git/`, `tmp/`,
  and `quarantine/` (no content descent/counting), and incomplete state
  snapshots report the observed `scanned_entries`.
- **Fail-closed locks and blob handling:** existing cache/state/blob locks must
  be exact `0600` single-link owner regular files with no special bits;
  hardlinked/non-exact/unsafe existing locks fail closed and are never chmoded,
  and only newly created lock descriptors are mode-established. Blob-lock
  handling remains bounded and never unlinks persistent locks.
- **Drift-safe/actual prune:** real prune revalidates each planned leaf
  identity/type/mode/owner/nlink/size/content digest and the closed allowlist
  immediately before unlink; drift/swap aborts `cancelled`/`plan_changed`
  (unsafe layout `environment.permission`), vanished confirmed items are
  skipped, and the summary reports actual removals. Quarantine allowlists
  accept production `q-<12hex>-<unixnano>-<8hex>` (`cache.Quarantine` emits
  8 hex suffix chars), legacy `q-<12hex>-<unixnano>-<4hex>`, and repair
  `q-<16hex>`.
- **Strict repair and arm64 build support:** repair enforces strict new
  `entries/aur-rpc/<64hex>.json` metadata/bounds and fail-closed existing-lock
  validation while preserving legacy top-level v0.2 tolerance; lock fstatat
  support includes a linux/arm64 implementation for build compatibility (no
  native arm64 runtime verification is claimed).

### Additive error codes

- `cache.corrupt` (runtime family, exit `1`): `cache verify` findings or
  incomplete scan, and `cache prune` bounded cache/re-plan scan that cannot
  complete safely. Verify details carry `incomplete_scan`, `scanned_entries`,
  `scan_limit`, `checked_entries`, `checked_blobs`, `checked_bytes`,
  `findings`, and `findings_truncated`; prune scan failures carry
  `operation:"cache.prune"`, `incomplete_scan:true`, `scanned_entries`,
  `scan_limit:10000`, and `read_limit:1073741824`. `cache status` never returns
  this code for findings; repair keeps its `state.corrupt` mapping.
- `cache.limit` (runtime family, exit `1`): online AUR refresh rejected by the
  16 KiB entry-record bound (`limit:"entry_record"`), 8 MiB combined entry
  bound (`limit:"entry"`), unsatisfiable 256 MiB class cap after LRU eviction
  (`limit:"class"`), or an accounting scan exceeding 10,000 entries
  (`limit:"scan"`). Details are exactly `operation`, `limit`, `cap_bytes`, and
  `required_bytes`, with no terms/targets.
- All existing v0.2 error codes/families and exit statuses are unchanged.

### Behavior change

- **Offline AUR metadata replay:** v0.2 `aur search`/`aur info --offline` (and
  explicit `--source aur --offline`) always failed
  `offline.metadata_unavailable`. v0.3 replays a valid cached snapshot with
  `offline:true, stale:true`, the entry's `fetched_at`, `revision:null`, and
  computed `age_seconds` (TTL irrelevant), while still failing
  `offline.metadata_unavailable` (exit 3, details `operation` and
  `offline:true`, no query terms/targets) on a missing/corrupt entry.
  Auto-mode offline `search` contributes valid cached AUR items/freshness and
  keeps warning `source.unavailable` when the cache is missing/corrupt; auto
  offline `info` keeps its existing unresolved-target
  `offline.metadata_unavailable` details/warnings. Offline replay is read-only
  and zero-write and makes zero network/client calls.
- Online AUR `search`/`info` gains fixed-TTL cache reuse, transport-only stale
  fallback with an existing valid stale entry, and deferred `last_used_at`
  touches; non-transport failures never fall back or write cache entries.
- euid-0 online AUR metadata switches to no-cache-write mode (read-only lookup
  and live fetch without creating cache/state/lock/temp files or committing).
- `cache status`/`cache verify`/`cache prune --dry-run` are zero-write and
  never create directories or locks; real `cache prune` adds explicit
  read-only-preview + default-No TTY confirmation and preview-drift cancellation
  (`plan_changed`).

### Compatibility notes

- No `pscku.config.v1` schema version or keys are added; TTL, caps, scan/read
  bounds, and touch interval are fixed constants and not configurable. Existing
  v0.2 configs remain valid. AUR metadata commands still load config/profile/
  offline settings normally unless `--no-config`; `cache.*` commands ignore
  config/profile/`PSCKU_CONFIG`/`PSCKU_PROFILE`/`PSCKU_OFFLINE` entirely.
- Existing AUR item/freshness shapes are preserved; cache/offline views add no
  fields and keep `revision:null`, `arch:"unknown"`, `description` string-or-
  `null`, and one `freshness` entry for the AUR source. Multi-term/multi-batch
  freshness aggregates the oldest `fetched_at`, marks stale on offline/fallback/
  rollback, and reports `age_seconds:null` on rollback.
- Legacy v0.2 top-level cache entries remain readable by repair/verify/prune
  and are never created or LRU-evicted. Repair cache/source-state/locking/
  quarantine/`usage.json` contracts remain compatible; existing 0600 blobs and
  legacy timestamp/key tolerance are repair-only, while new verify/offline/
  status/prune paths enforce exact `0400` canonical blobs and strict new entry
  validation.
- External-source registry/manifest/signature/state/offline replay/transport
  fallback/source protection semantics are unchanged; AUR snapshot blobs share
  the existing content-addressed blob store and never modify external state.
- `aur review`/`aur build`/`aur install` remain on their existing gates and
  never read, write, or fall back to AUR cached metadata; offline review/build
  still fail `source.unavailable`; `aur install` still fails
  `policy.verified_staging_unavailable`.

### Verification and bugfixes

Verification results were observed on the code tree at HEAD
`7c6ccac4603da81d999f93bec9068b43d5700c11` (2026-12-21) on Linux/amd64 with
Go `go1.27.5-X:nodwarf5` and `PSCKU_VERSION=0.3.0`: `go test -count=1 ./...`
and `go test -race -count=1 ./...` each exited `0` with all 52 packages `ok`;
`go vet ./...` and `make fmt-check` exited `0`; and
`env PSCKU_VERSION=0.3.0 make release` exited `0` (52 packages `ok`, built
`pscku` `0.3.0` with commit
`7c6ccac4603da81d999f93bec9068b43d5700c11` and date
`2026-12-21T03:58:29Z`, plus `pscku-helper`, and
`cd dist && sha256sum -c SHA256SUMS` reported both `OK`).
`./dist/pscku --version` printed the expected `0.3.0` line and
`./dist/pscku --json version` emitted a one-line `pscku.output.v1` envelope
with `data.version` `0.3.0`;
Linux/arm64 `CGO_ENABLED=0` cross-builds of `./cmd/pscku` and
`./cmd/pscku-helper` exited `0` (cross-build only; no native arm64 runtime).
Independent testing/regression runs on fixed trees found and drove fixes: the
52-package unit/race/vet/fmt/release checks, 300 built-binary cache checks and
28 PTY prune checks (on earlier fixed revision `a6e4f56`), isolated XDG smoke
checklist steps 7–12, full e2e, post-fix overlay/regression tests, static
security/correctness fixes, and the final code-tree matrix above. No final
tag-tree release build or deterministic-artifact claim beyond these observed
results is made here; the tag/docs commit is recorded by release finalization.
See [`docs/release/v0.3.0.md`](docs/release/v0.3.0.md) for the observed
command/result table, the explicit "What was not verified here" boundaries (no
live AUR network/TLS, no real git/AUR fetch, no real
pacman/makepkg/gpg/bwrap/sudo/helper/root/package transactions, no native
arm64 runtime, no actual Go 1.23 toolchain locally, no push/publish/deploy),
and the complete v0.3.0 limitations.

### Known limitations

- The AUR metadata cache is disposable and advisory only: it never establishes
  review, approval, build eligibility, an installation source, or trust.
  Deleting it does not change approvals, source rollback state, pins, or
  package state.
- No persistent Git cache or offline `aur review`/`aur build`; no artifact
  download, storage, staging, or AUR/external installation; no `cache clear`,
  configurable eviction policy, or `--yes` for prune.
- Cache keys hash low-entropy terms and are not cryptographic secrecy against an
  attacker who can read the cache and brute-force candidate terms. Snapshots
  contain returned names/pkgbases/versions/descriptions; for `info`, queried
  names may equal returned names, so the target list can be inferred. Snapshots
  never store the request URL, headers, raw body, or raw query encoding. Raw
  request terms/targets/URLs/headers/raw bodies are never stored or echoed in
  entry metadata, filenames, lock names, quarantine reasons, lifecycle output,
  verify findings, or cache/offline/transport errors. Immediate command success/
  errors may include v0.2-compatible validated operands or returned names (for
  example `package.not_found` missing validated targets and `choice.required`
  candidates/returned names), which is distinct from offline/cache/transport
  error text.
- Existing limitations remain: official-only mutations; no cgroup CPU/memory/PID
  enforcement (cgroup v2 presence only probed); seccomp deny-list on
  `amd64`/`arm64` only; administrator-provisioned `/usr/lib/pscku/buildroot`;
  build logs not streamed/retained; no unattended mutations, password/askpass/
  GUI integration, configurable helper/elevator path, or transactional
  rollback; advisory `flock` locks assume a local filesystem and are not
  tamper-proof.

## [0.2.0]

This release adds verified external signed-manifest metadata and AUR
review/approval plus sandboxed build workflows, while keeping official
repositories as the only mutation source and keeping AUR/external installation
fail-closed. Verification results and observed commands for this line are
recorded in [`docs/release/v0.2.0.md`](docs/release/v0.2.0.md).

### Components

- **Version and build metadata** (`internal/buildinfo`,
  `scripts/build-release.sh`):
  - Compiled-in default version bumped to `0.2.0`; the release script fallback
    is `0.2.0-dev` when no `PSCKU_VERSION` and no matching `git describe` tag is
    available.
  - Existing `make build`/`make release` flow and metadata injection remain
    stdlib-only and Go 1.23 compatible.
- **External signed-manifest sources** (`internal/external`,
  `internal/externalsource`, `internal/manifestcatalog`,
  `internal/httpsfetch`, `internal/sigverify`, `internal/cache`,
  `internal/app`):
  - Manifest parser cut over to strict `pscku.manifest.v1` with all-or-nothing
    validation, bounded limits, safe filenames/URLs, duplicate rejection, and
    identity-only catalog entries (`description: null`, `identity_only`).
  - Durable per-source state (`pscku.source.state.v1`) at
    `<state>/pscku/v1/sources/<id>.json` binding configuration fingerprint,
    revision, verified fingerprint, and manifest/signature blobs; content-
    addressed cached manifest/signature blobs under
    `<cache>/pscku/v1/blobs/sha256/<2-hex>/<62-hex>`; config-mismatch,
    revision rollback, and same-revision equivocation rejection.
  - Verified loading service with fixed `/usr/bin/gpg` detached-signature
    verification using an isolated private keyring copy, bounded SSRF-resistant
    HTTPS adapter (no redirects, pinned validated addresses, no ambient proxy),
    contained local-directory transport, offline cached replay, and online
    manifest-availability transport fallback labeled stale (`offline:false,
    stale:true`); signature/integrity failures never fall back.
  - `search`/`info` integration for `--source external` and `--source auto`:
    explicit errors fail closed; auto search/info surface per-source warnings
    and failed-source freshness; registry order and `sources.order` are
    honored; auto info falls through unresolved bare targets and joins external
    installed state by exact name; `--no-config` disables external (auto omits
    it, explicit fails `source.unavailable`).
  - Source lifecycle hardening: persistent per-source lifecycle lock at
    `<state>/pscku/v1/locks/source-<id>.lock`, cleanup of a newly created
    keyring on failed registry add, lock-protected removal, and durable
    source-state/keyring deletion after exact-ID confirmation.
- **AUR review and approval** (`internal/aurgit`, `internal/aurreview`,
  `internal/aurbuild`, `internal/opsjournal`, `internal/app`):
  - Fixed controlled Git retrieval (`/usr/bin/git`, no shell, sanitized
    environment, no hooks/submodules/credentials, exact full commit
    verification) into fresh private temporary workspaces; no persistent Git
    cache.
  - Bounded validated tree reading/materialization (regular blobs only, modes
    `100644`/`100755`, safe paths, tree/blob/total limits) and pure `.SRCINFO`
    parsing.
  - Durable approval store schema `pscku.aur.approval.v1` at
    `<state>/pscku/v1/approvals/<approval-key>.json` (`key = sha256(pkgbase +
    "\0" + commit)`), private 0700/0600/no-symlink checks, persistent sidecar
    lock, atomic exactly-once publication, and prior-approval scan.
  - Interactive `aur review`: stdin+stderr TTY gate, review ordering before
    prompt, complete file list/prior diff/risk highlights/SRCINFO rendering
    (bounded and control-escaped; JSON presentation on stderr, human on
    stdout), exact typed `approve` confirmation, prior-diff/unavailable/scan
    warnings, and no approval written on cancellation/failure.
- **AUR sandboxed build** (`internal/buildsandbox`, `internal/aurbuild`,
  `internal/aurgit`, `internal/aurreview`, `internal/app`):
  - `.SRCINFO` build/check dependency extraction and rootfs matching by exact
    name or `provides` with version constraints; unmet dependencies fail
    `build.failed` with per-dependency `planner.build.dependency_unmet`
    diagnostics and never auto-install.
  - Fixed `bwrap` preflight: exact `/usr/bin/bwrap`, administrator-provisioned
    `/usr/lib/pscku/buildroot` with `/usr/bin/makepkg`, `/etc/makepkg.conf`,
    and pacman local package database; capability probing for user namespaces,
    seccomp, no-new-privs, die-with-parent, overlayfs, and cgroup v2 metadata.
  - Build runner compiles a fixed classic-BPF seccomp deny-list filter for
    `amd64`/`arm64` supplied on fd 3, executes fixed bwrap args/env/cwd with
    namespaces, capability drop, overlay rootfs, private tmpfs limits,
    `--unshare-net` by default, stdin/stdout/stderr to `/dev/null`, process
    group isolation, and 30-minute timeout with SIGKILL cleanup.
  - Config/key refusals before build (`nspawn`/`podman` unsupported,
    `aur.build.network=true` refused, `install_after_build=true` unsupported,
    invalid config errors), approval gate before build workspace/preflight, and
    per-invocation `--allow-network` requiring interactive stdin+stderr TTY
    confirmation recorded as an `AUR_BUILD_NETWORK` consent before execution.
  - Output artifact validation (regular files only, expected makepkg package
    names/extensions, `.log` handling, per-file/total/count caps, SHA-256/size)
    and success metadata `{filename, sha256, size}`; temporary workspace/output
    cleaned up and nothing installed.
- **Fail-closed gates and maintenance** (`internal/aurmeta`, `internal/app`,
  `internal/repair`, `internal/doctor`):
  - `aur install` remains fail-closed `policy.verified_staging_unavailable`
    with pkgbase + hint details; external artifacts are never downloaded or
    installed; official repositories remain the only mutation target.
  - `repair --cache-maintenance` validates and protects
    `pscku.source.state.v1` `manifest_blob`/`signature_blob` cache references,
    fails closed on corrupt/insecure source state, maintains canonical
    `blobs/sha256` layout, quarantines corrupt cache metadata, and recomputes
    `usage.json`.
  - Deterministic offline tests with injected fakes were added/updated across
    external-source, AUR review/build, repair, and CLI contract packages; no
    real network, git, gpg, bwrap, sudo, or package transactions are required.
- **Documentation** (`README.md`, `docs/usage.md`, design/research status
  headers): documents v0.2 external metadata and AUR review/build scope,
  schemas, paths, failure modes, and explicit limitations, including additive
  deviations from broader v1 design text.

### Verification and bugfixes

Verification was run on the review tree at HEAD `a92475e` (2026-12-20) on
Linux/amd64 with Go 1.27.5 (`go1.27.5-X:nodwarf5`) and `PSCKU_VERSION=0.2.0`:
`env PSCKU_VERSION=0.2.0 make release` exited `0` with
`go test -count=1 ./...` reporting all 49 packages `ok`, `go vet ./...` and
`make fmt-check` passing, the release script building `pscku` `0.2.0` (commit
`a92475e...`, date `2026-12-20T22:42:54Z`) and `pscku-helper`, and
`cd dist && sha256sum -c SHA256SUMS` reporting both files `OK`.
`go test -race -count=1 ./...` exited `0` with all 49 packages `ok`;
`./dist/pscku --version` printed `pscku 0.2.0 (commit a92475e..., built
2026-12-20T22:42:54Z)`; `./dist/pscku --json version` printed a one-line
`pscku.output.v1` envelope with `data.version` `0.2.0`; and Linux/arm64
`CGO_ENABLED=0` cross-builds of `./cmd/pscku` and `./cmd/pscku-helper` exited
`0`. The module remains `go 1.23` stdlib-only and CI declares Go `1.23.x`; no
actual Go 1.23 toolchain, native arm64 runtime, real bwrap/seccomp/makepkg,
git/AUR/network/gpg/sudo/helper/pacman transaction, artifact/AUR/source
installation, or push/publish/deploy was exercised. See
[`docs/release/v0.2.0.md`](docs/release/v0.2.0.md) for the full observed table,
"What was not verified here" boundaries, and the version-metadata note
(`git describe` currently reports `0.1.0-42-g<sha>` without a `v0.2.0` tag or
`PSCKU_VERSION`).

Independent testing/bugfix review findings addressed before this review tree
included the arm64 seccomp `AUDIT_ARCH_AARCH64` (`0xC00000B7`), runner
canonical fixed-argument validation, repair cache blob hardlink quarantine and
validated legacy source locks directory, `patches/*.patch` risk highlighting,
`AuditPKGBUILD` flagged patterns, URL port/percent-encoded control validation,
shared per-source locks coordinated with cache maintenance, concurrent
`source add` keyring cleanup race, `aurgit` output-limit mapping to
`verification.failed`, root read-only component walk validation, registry
location limits, artifact extension allowlist alignment, parallel test temp
isolation, and documentation status/limitations alignment.

### Known limitations

- Official repositories only for package mutations; `aur install` and external
  artifact installation remain unavailable/fail closed.
- External signed-manifest sources support verified metadata `search`/`info`
  only: no artifact download/install, no dependency metadata, `description` is
  `null`, and `pacman-repo` stays rejected.
- AUR metadata is live and uncached (`aur search`/`info` offline fail
  `offline.metadata_unavailable`); there is no persistent Git cache, so offline
  `aur review`/`aur build` fail `source.unavailable`.
- Sandbox limits are partial: namespaces, capability drop, seccomp deny-list on
  `amd64`/`arm64` only, private tmpfs, timeout, process-group kill, and artifact
  caps; there is **no cgroup CPU/memory/PID enforcement** beyond these and
  cgroup v2 presence is only probed.
- An administrator-provisioned `/usr/lib/pscku/buildroot` containing
  `/usr/bin/makepkg`, `/etc/makepkg.conf`, and `/var/lib/pacman/local` package
  metadata with required build/check dependencies is mandatory; pscku never
  creates it or auto-installs dependencies.
- Build logs are not streamed/retained; temporary build output/artifacts are
  cleaned up and only artifact metadata is reported; builds never install.
- No unattended official mutations, no `--noconfirm`, no password/askpass/GUI/
  desktop integration, no configurable helper/elevator path, no rollback, no
  helper/rootfs installer, and no general cache budget/GC beyond
  `repair --cache-maintenance`.
- State/cache locks are advisory `flock` locks assuming a local filesystem;
  local state/logs are not tamper-proof.

## [0.1.0] - 2026-12-20

This is the first integrated pscku CLI release line. It provides a strict
unprivileged CLI surface with a single fixed privileged helper boundary, and it
fails closed for surfaces that are not implemented yet.

### Components

- **CLI entrypoint and grammar** (`cmd/pscku`, `internal/cliargs`,
  `internal/app`):
  - `version`, `help`, `search`, `info`, `list`, `upgradeable`,
    `install`, `remove`, `upgrade`, `source add/list/remove/enable/disable`,
    `aur search/info/review/build/install`, `doctor`, and `repair`.
  - Strict long-option grammar (only `-h` short), duplicate/conflict and
    applicability checks, help/version short-circuits that never load config,
    and bare-invocation terminal handling.
  - `pscku.output.v1` JSON envelope on stdout with one envelope per invocation;
    human diagnostics/warnings/prompts on stderr; bounded/sanitized errors.
  - Euid-0 refusal for mutating commands before side effects.
- **Official repository workflow** (`internal/officialsearch`,
  `internal/planner`, `internal/plannerbridge`, `internal/pacmanconf`,
  `internal/version`):
  - Read-only `search`, `info`, `list`, and `upgradeable` using fixed read-only
    `pacman -Ss/-Si/-Q/-Qu` argv; no refresh (`-Sy`), no network, no elevation.
  - `--dry-run` plan output with `plan_digest`, change lists, freshness labels,
    and advisory manual-effect flags for `install`, `remove`, and `upgrade`.
  - Interactive-only real mutations: TTY check, stderr plan and default-No
    prompt, `--yes` suppression of pscku's prompt only, pre-elevation
    re-resolution/digest revalidation, and `plan.stale` refusal on drift.
  - `--root` limited to read-only/dry-run use; real mutations with `--root` or
    `--offline` fail closed; version constraints, paths, option-like targets,
    and repository-qualified remove targets are rejected in the v0.1 CLI.
- **Fixed privileged helper** (`cmd/pscku-helper`, `internal/helperproto`,
  `internal/elevation`):
  - Fixed path `/usr/lib/pscku/pscku-helper`, root-owned non-setuid, closed
    actions `install`, `remove`, `full-upgrade`; independent operand validation;
    fixed `/usr/bin/pacman` argv with `--`; fixed `LC_ALL=C`, `LANG=C`,
    `PATH=/usr/bin:/bin`; fixed cwd `/`; no shell; no caller environment.
  - Mandatory fail-closed JSONL audit at `/var/log/pscku/helper-audit.jsonl`
    (`0700`/`0600` root-owned), pre-launch and completion records
    (`pscku.helper.audit.v1`).
  - pacman stdout/stderr mapped to helper stderr; unrelated fds closed;
    `--noconfirm`, raw flags, paths, URLs, `-U`, and overrides rejected.
  - Unprivileged client launches only fixed `/usr/bin/sudo --` plus fixed helper
    path in the v0.1 production wiring; no fallback chain, password/askpass/GUI
    handling, or configurable helper/elevator path.
- **Configuration and source trust** (`internal/config`,
  `internal/sourceregistry`, `internal/keyring`, `internal/opsjournal`,
  `internal/paths`):
  - Strict `pscku.config.v1` JSON with includes/profiles, closed enums,
    ownership/mode admission on the final file target (symlinks are followed and
    the target is checked), CLI/env overrides, and fail-closed errors.
  - Strict `pscku.sources.v1` registry at `$XDG_CONFIG_HOME/pscku/sources.json`
    with atomic locked writes, `0600`/`0700` permissions, manifest-only sources,
    `pacman-repo` rejection, and source add/list/remove/enable/disable.
  - Managed per-source public keyrings under
    `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` via fixed `/usr/bin/gpg`, sanitized
    environment, private homedir, public-only key validation, fingerprint
    matching, and atomic publication.
  - Explicit destructive confirmation for `source remove` (exact typed ID),
    consent record, and removal of pscku-owned state/keyring.
  - Durable operation journal/state helpers, private directory/file validation,
    and path resolution for config/state/cache/log locations.
- **AUR metadata and fail-closed gates** (`internal/aur`, `internal/aurmeta`):
  - Read-only `aur search` and `aur info` using live AUR RPC v5 over HTTPS,
    bounded terms/operands/results, AND search intersection, batched exact info,
    missing/ambiguous failure without partial results, and offline refusal
    (`offline.metadata_unavailable`).
  - `aur review` fails `review.required`; `aur build` fails `policy.refused`;
    `aur install` fails `policy.verified_staging_unavailable` without fetching
    repositories, running git/makepkg/sandbox, or passing local paths to root.
- **Diagnostics and repair** (`internal/doctor`, `internal/repair`):
  - Read-only, offline `doctor` covering host, tool versions, config, pacman
    paths/lock, registry, state/unresolved operations, private permissions,
    helper path, elevation tool presence, and offline labeling; error findings
    map to `doctor.findings` (exit 1).
  - Confirmation-gated, idempotent `repair` actions for pscku-owned state/cache
    (`--checkpoint`, `--quarantine`, `--release-pins`, `--cache-maintenance`,
    `--acknowledge-operation`/`--resolution`); never touches pacman DB, cache,
    `db.lck`, keyring, or package files.
- **Build and CI** (`Makefile`, `scripts/build-release.sh`,
  `.github/workflows/ci.yml`):
  - `make test`, `make vet`, `make fmt-check`, `make build`, `make release`,
    `make clean`.
  - `scripts/build-release.sh` builds `dist/pscku`, `dist/pscku-helper`, and
    `dist/SHA256SUMS` with `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, and
    injectable `PSCKU_VERSION`/`PSCKU_COMMIT`/`PSCKU_BUILD_DATE`/
    `SOURCE_DATE_EPOCH` metadata; it never publishes/deploys/reads credentials.
  - CI runs fmt-check, vet, `go test -race -count=1 ./...`, build, and checksum
    verification.
- **Supporting internal packages not exposed as CLI commands in v0.1**:
  archive safety, build sandbox (`bwrap` policy), AUR review/build helpers,
  external manifest/catalog/signature verification, cache, locks, logging,
  desktop/X11 metadata, strict JSON helpers, redaction/human formatting, and
  provider/URL fetch helpers. These are covered by unit tests but are not wired
  into the v0.1 CLI and must not be treated as supported user-facing behavior.

### Verification recorded for this release

The following verification was run on the final tagged source tree with
Go 1.23+ (locally `go1.27.5-X:nodwarf5 linux/amd64`): `make test`,
`go test -race -count=1 ./...`, `go vet ./...`, `make fmt-check`,
`PSCKU_VERSION=0.1.0 make release`, and `./dist/pscku --version` /
`--json --version` all passed, and `sha256sum -c SHA256SUMS` reported both
binaries `OK`. Independent testing findings were addressed before the release
(helper TTY gate, dry-run/real plan-digest invariance, host architecture auto
resolution, pacman group-suffix/UTF-8 parsing, GnuPG 2.4 import status parsing,
secret redaction, unresolved-state scanning, repair lock/pin protections,
doctor v1 root checks, and config path validation).

### Known limitations

- Official repositories only for package mutations; AUR/external artifacts are
  not installable and AUR review/build/install fail closed.
- External sources are limited to local registry and public-key management;
  external metadata search/info and manifest fetching/verification are not wired
  into the v0.1 CLI, and `pacman-repo` is rejected.
- AUR metadata is live, uncached, advisory, and unavailable offline.
- No unattended mutations, no `--noconfirm`, no password/askpass/GUI/desktop
  integration, and no configurable helper/elevator path; production elevation
  uses fixed `/usr/bin/sudo -- /usr/lib/pscku/pscku-helper` only.
- `make` does not install the binaries or helper and does not configure sudoers;
  administrators must install the fixed root-owned `0755` non-setuid helper and
  narrow sudo policy manually.
- Package scripts/hooks remain root-equivalent; no hook-security claim,
  transactional rollback, or tamper-proof user logging guarantee is made.
- The build/release flow produces local artifacts only; there is no network
  deployment or publishing.
