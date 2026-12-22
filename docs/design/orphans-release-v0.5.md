# pscku v0.5.0 documentation, version, and release migration plan

**Status:** Planning document for the v0.5.0 release migration. It is a
checklist, not a record of completed work. Baseline for line references is
commit `f4ef353` (the `v0.4.0` tag tree). This plan is revised to conform to
the normative audit-resolution appendix
[`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md),
which supersedes conflicting wording in this plan and in the other v0.5
planning documents. **No command, test, build, checksum, version, link, or
release check is claimed to have passed by this document.**

**Normative v0.5 contracts:**
[`orphans-cli-v0.5.md`](orphans-cli-v0.5.md),
[`orphans-architecture-v0.5.md`](orphans-architecture-v0.5.md),
[`orphans-test-v0.5.md`](orphans-test-v0.5.md), and the authoritative
[`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md)
appendix. Baseline contracts: [`cli-contract.md`](cli-contract.md),
[`security-model.md`](security-model.md),
[`transaction-planner.md`](transaction-planner.md), research
[`../research/remove-orphans.md`](../research/remove-orphans.md), usage
[`../usage.md`](../usage.md), [`../../CHANGELOG.md`](../../CHANGELOG.md), and
[`../../README.md`](../../README.md).

**Finalization status:** this plan and the v0.5 contract docs reflect the
bugfix code/doc contract corrections and post-audit hardening (strict config
sentinel/field mapping, sync-DB/preflight error mapping, clock-rollback
freshness, fixed-query snapshot acquisition, `--source` mutation semantics,
`--keep` control classification/validation-before-caps, deterministic
duplicate/snapshot/HoldPkg validation, satisfier cache and
`MaxDependencyMatchWork` cap, raw `RootDir` alias rejection, cancellation
rechecks, nil-stderr confirmation, offline warning preservation, and
snapshot/digest relation caps). `docs/release/v0.5.0.md`, the top
`CHANGELOG.md` `[0.5.0]` section, and the release docs/version test exist and
record observed verification on code commit
`d65f95fbc82a4248b183f4c796727cef6f85402c` (and a clean scratch tagged clone),
explicitly not final docs-tag artifact values. The final release docs commit
containing those files is the final `v0.5.0` tag target; because build metadata
embeds HEAD commit SHA/date, authoritative final values are recorded externally
via `git rev-parse 'v0.5.0^{}'`, clean-tagged-tree
`env -u PSCKU_VERSION make release`, and `dist/SHA256SUMS` (self-reference
resolution). The migration instructions and records below are preserved.

## 0. Fixed v0.5.0 scope and non-goals

Fixed scope for the release and migration:

- Add `remove --orphans` with the explicit options `--include-foreign`,
  `--include-optional`, and `--keep`.
- No privileged-helper changes: the helper remains at
  `/usr/lib/pscku/pscku-helper` with the closed grammar `install`, `remove`,
  and `full-upgrade`; the `remove` action still receives an exact installed-name
  list and maps to `pacman -R --color never -- <names...>`.
- No logging schema change: `schema_version` and `redaction_version` remain
  `"1"`; no new events and no new event fields; `remove --orphans` stays on
  the existing official-remove logging eligibility path.
- Version metadata: compiled default `0.5.0` in
  `internal/buildinfo/buildinfo.go`; release-script fallback `0.5.0-dev` in
  `scripts/build-release.sh`; CI uses `PSCKU_VERSION=0.5.0` and asserts
  `pscku 0.5.0` plus JSON `"version":"0.5.0"`.
- Normative design documents:
  [`docs/design/orphans-cli-v0.5.md`](orphans-cli-v0.5.md),
  [`docs/design/orphans-architecture-v0.5.md`](orphans-architecture-v0.5.md),
  [`docs/design/orphans-test-v0.5.md`](orphans-test-v0.5.md), and the
  normative resolution appendix
  [`docs/design/orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md).
- New release notes `docs/release/v0.5.0.md` and a new top CHANGELOG section
  `## [0.5.0]` (finalized for v0.5.0).
- Non-goals: no `--recursive`, no `--no-save`, no `--noconfirm`, no helper
  action or wire-format change, no logging switch/schema change, no new
  installer/rollback behavior, no push/publish/deploy/sign/credential access.
  Also non-goals: no `internal/orphans` package, no modification to
  `internal/officialsearch`, no production config-path override seam, no
  direct local `<DBPath>/local/<name>-<version>/desc` parsing/acquisition
  contract, no sync refresh/network access, no pacman DB/`%REASON%` rewrite,
  no durable requested/keep store, and no new pscku config/key/env/state/cache
  or lock artifact.

### Fixed package ownership and unchanged boundaries

From the audit-resolution appendix §1, the only production package/file
ownership for v0.5 is:

| Location | Ownership |
| --- | --- |
| `internal/orphan` (new, pure) | Pure graph/model/selection/digest/fnmatch code. MUST NOT import I/O, process, network, `internal/app`, elevation, or `internal/plannerbridge` packages; pure parser/version imports only. |
| `internal/orphanacq` (new) | Bounded read-only acquisition: strict config adaptation, preflight, runner invocation, parsing delegation, snapshot/installed-state construction. |
| `internal/pacparse` (additive) | Strict `-Qii`/`-Slq` parser additions and reason/backup/relation validation; existing parser behavior retained. |
| `internal/pacman/limited_runner.go` (new) | `LimitedExecRunner`: fixed executable, sanitized environment, fixed caps, deadlines, process cleanup. |
| `internal/plannerbridge` (additive) | Selection/request/context/install adapter fields, digest binding, resolve branch. Existing ordinary canonical bytes/digests unchanged. |
| `internal/app/orphans.go` (new) | Orphan acquisition/planning/output/revalidation/logging orchestration and strict config seam. |
| `internal/cliargs`, `internal/app` | CLI options/applicability/help and app dispatch/gates (changes). |
| `internal/officialsearch` | **Not modified.** No orphan snapshot code or tests are added there. |
| `internal/orphans` | **Must not exist.** No package or test path uses this name. |

The existing fixed helper (`cmd/pscku-helper`), `internal/elevation`,
`internal/helperproto`, `go.mod`, and logging production schema/event packages
are not changed for v0.5 scope.

### Fixed acquisition, config, and security boundaries

- **Acquisition vectors:** acquire the state snapshot through the single
  injected `Runner` in exact order and argv: `pacman -Qii --color never` then
  `pacman -Slq --color never`. Same runner for both; first failure prevents
  the second call. No shell, no operands, no `--`, no `-Sy`/refresh, no
  config/root/dbpath overrides. Parse successful stdout with
  `pacparse.ParseQii` / `pacparse.ParseNameList`; do not directly parse
  `<DBPath>/local/<name>-<version>/desc` files or use plain `pacman -Q`.
  Preflight validates DB paths/marker/sync files and records sync-DB mtimes
  only; strict config/preflight precede both queries.
- **Production runner:** `LimitedExecRunner` executes fixed `/usr/bin/pacman`
  (never PATH lookup), `cwd` `/`, stdin `nil`, environment allowlist only
  `LC_ALL=C` and `LANG=C` (no `PATH`, `LD_*`, `BASH_ENV`, `PACMAN_AUTH`,
  `SUDO_*`, `PSCKU_*`, proxy variables, secrets, or `COLUMNS`). Bounded
  stdout/stderr: `-Qii` stdout 16 MiB / stderr 1 MiB; `-Slq` stdout 4 MiB /
  stderr 1 MiB. On cap overflow or timeout, drain/discard bounded data, kill
  the child, and wait using `WaitDelay`; never leave a running/reaped child.
  Per-query deadline 10 s and total acquisition deadline 20 s, with
  cancellation-signal-aware context propagation. Internal deadline expiry is
  a bounded runner failure mapped by the query table; caller cancellation maps
  `cancelled` (`5`).
- **Preflight:** before either pacman query and creating/changing nothing,
  fd-based no-follow open plus `fstat`: `<DBPath>/local` real readable
  directory; `<DBPath>/sync` real directory;
  `<DBPath>/local/ALPM_DB_VERSION` regular readable non-symlink file of size
  1..32 bytes containing 1..18 ASCII decimal digits optionally followed by
  exactly one final LF (supported marker value `9`; anything else—19+ digits,
  >32 bytes, extra LF/space, non-digits, empty, missing, unreadable, or
  unsafe—fails `local_db_version_invalid`, and a valid other integer fails
  `local_db_unavailable`); each configured `<DBPath>/sync/<repo>.db` regular
  non-symlink file size `>= 1`. No writes, no locks, no `db.lck` probes, no
  directory creation on failure. Root identity MUST be host `/` and `DBPath`
  absolute/clean. Unsupported ALPM marker/pacman DB version fails
  `local_db_unavailable`.
- **Strict config:** additive `pacmanconf.LoadStrict(path)` rejects unmatched
  `Include` globs and duplicate repository section names and applies the
  orphan-mode validation: non-absolute explicit `DBPath` fails
  `config.syntax`; empty or missing `Architecture` fails `config.syntax` with
  no host fallback; `HoldPkg` patterns compile through the orphan fnmatch
  subset (§6.4 of the appendix), with invalid/unsupported/over-limit patterns
  failing `config.syntax` (patterns sorted before compile validation).
  Strict parse/validation failures (`pacmanconf.StrictSyntaxError` and
  bare/joined `ErrStrictSyntax` sentinels) map `config.syntax` (`3`) with
  bounded reason and closed allowlisted `field` details (`config`, `include`,
  `repositories`, `db_path`, `architecture`, `HoldPkg`; unsafe/overlong field
  omitted; joined non-strict errors remain `config.unreadable`); missing/unreadable host pacman config or
  loader I/O errors (including nil loader/config) map `config.unreadable` (`3`)
  reason `pacman_config_unreadable` with no defaults. Ordinary planner
  `path.Match` behavior is unchanged. Host resolution uses
  `LoadStrict("/etc/pacman.conf")` through the app's injected loader; no new
  environment-variable/CLI config path seam is added. `Deps.OrphanRunner` (nil -> bounded `LimitedExecRunner`) and
  `Deps.LoadOrphanConfig` (nil ->
  `pacmanconf.LoadStrict("/etc/pacman.conf")`) are the app seams; tests MUST
  NOT add a production config-path override seam.
- **euid 0:** every executed `remove --orphans` invocation, including
  `--dry-run`, zero-candidate no-op, and cases with post-syntax operands,
  refuses euid `0` with `policy.root_execution_denied` (exit `5`) and details
  exactly `{"command":"remove"}`. This occurs at validation step 6 before
  environment lookup, path resolution/stat, config load, runner/pacman
  invocation, prompt, or stdin read. The error emitter MUST be
  environment-free: no `LookupEnv` (for example no `NO_COLOR`/`TERM` lookup;
  use the existing no-env log/error emission pattern). Help/version
  short-circuits still exit `0` before this gate. Root read-only admission is
  never used for orphan mode and root creates no logger.
- **`--root` and alternate root:** `--root` combined with `--orphans` is
  always pure applicability `usage.unsupported_flag` (exit `2`) at validation
  step 4, before euid/config/alternate DB access, with command `"remove"` and
  option `"--root"`; parser syntax/duplicate errors are earlier. Ordinary
  `remove` retains its existing `--root` behavior. After config resolution, raw
  host config `RootDir` MUST be empty or exactly `/` (aliases such as `//`,
  `/.`, `/./`, and `/tmp/..` are rejected); if it is not, or the adapted
  resolved root is not host `/` (including root identity not `HOST`,
  `RootPath != "/"`, or `AllowsHostMutation != true`), fail
  `policy.root_override_denied` (exit `5`)
  with details exactly
  `{"operation":"remove","reason":"alternate_root_unsupported"}` before any
  query; `DBPath` must be absolute and clean. The CLI error table MUST include
  both `policy.root_execution_denied` and `policy.root_override_denied` rows
  with those exact details.

### Document authority and conflict rule

1. The normative v0.5 orphan design documents plus the authoritative
   [`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md)
   appendix define the exact v0.5 CLI grammar, JSON/human field names, option
   interactions, error details, package names, and algorithm/test contracts.
   The appendix is part of the normative v0.5 contract and supersedes any
   conflicting wording in this plan or in the four planning documents; all
   four planning documents (`orphans-cli-v0.5.md`,
   `orphans-architecture-v0.5.md`, `orphans-test-v0.5.md`, and this
   `orphans-release-v0.5.md`) MUST be revised to match the appendix before
   implementation is treated as planned. Where this plan references a
   specific value marked **“[from orphans-cli-v0.5.md]”** or **“[from
   orphans-architecture-v0.5.md]”**, copy it from the normative documents
   unless the appendix supersedes it; do not invent it in prose.
2. `README.md`, `docs/usage.md`, `docs/release/v0.5.0.md`, and
   `CHANGELOG.md` describe the implemented v0.5.0 surface and link to the new
   v0.5 design documents plus the normative appendix.
3. `docs/design/cli-contract.md` and `docs/design/security-model.md` are
   updated with additive v0.5 notes that explicitly supersede only their
   deferred/conflicting statements. `security-model.md` MUST record the
   orphan-only v0.5 supersession of prior euid-0 dry-run read-only admission
   and `--root` wording (Section 6). Their historical v0.3/v0.4 notes and
   bodies remain preserved.
4. `docs/research/remove-orphans.md` keeps its historical research body; only
   line `3` (the status header) changes.
5. Historical v0.1-v0.4 release notes, historical design/log/research bodies,
   historical `CHANGELOG.md` entries, and historical fixtures remain
   byte-unchanged (see Section 9). `docs/design/transaction-planner.md` body
   remains historical; its status header is updated unconditionally
   (Section 7.2).

## 1. New v0.5 design and release documents

### 1.1 `docs/design/orphans-cli-v0.5.md` (normative)

Required sections/contents (mirror the structure of
`docs/design/logs-cli-v0.4.md`) and revise to match the resolution appendix:

- Status header: normative CLI contract for v0.5 `remove --orphans`; adds the
  options without changing the helper or logging schema; links to the other
  v0.5 contracts, the normative appendix, and
  `cli-contract.md`/`security-model.md`.
- Scope/invariants: unprivileged planning before the unchanged helper;
  exact read-only acquisition via `pacman -Qii --color never` then
  `pacman -Slq --color never`, with the state snapshot parsed from that stdout
  through the single injected runner (not direct local `desc`-file parsing or
  plain `-Q`); strict host pacman config via `pacmanconf.LoadStrict` and
  read-only preflight; no sync refresh/network; no package DB `%REASON%` mutation; no
  shell/pipes; exact final target list; fail-closed on missing/unsafe local
  dir (`local_db_unavailable`), missing/malformed/unsafe marker
  (`local_db_version_invalid`), missing sync dir/configured repo DB or zero
  configured repositories (`sync_repository_missing`), symlinked/non-regular/
  empty sync DB or empty/invalid sync output (`sync_db_unavailable`), preflight
  `EACCES`/`EPERM` (`environment.permission`/`orphan_preflight_permission`),
  clean-stderr malformed output (`policy.refused`/`installed_metadata_invalid`),
  strict config syntax (`config.syntax`) vs missing/unreadable loader
  (`config.unreadable`/`pacman_config_unreadable`), or unknown install reason;
  deterministic bytewise ordering; no durable requested/keep store.
- Command synopsis and canonical flags: `remove --orphans` takes zero
  operands (any operand, including after `--`, is `usage.invalid_argument`
  with details
  `{"command":"remove","option":"--orphans","argument_index":<first operand index>}`);
  `--include-foreign`, `--include-optional`, and repeatable `--keep <pkg>`
  only with `--orphans`. Duplicate `--keep` values validate first and are
  deduplicated; repeated single-occurrence options (including `--orphans`,
  `--include-foreign`, `--include-optional`) are `usage.conflict`. `--keep`
  separate-form value beginning with `-` is parser `usage.missing_argument`;
  empty/control-containing value is `usage.invalid_argument` (empty/NUL/ASCII
  C0/DEL at parser option validation; Unicode Cc/Cf control/format characters
  and invalid UTF-8 at validation step 9); malformed name is
  `usage.invalid_target` with details
  `{"option":"--keep","value_index":<1-based keep occurrence>}`. Keep raw
  bounds: at most 1024 raw occurrences, at most 64 KiB total raw `--keep`
  value bytes before dedup, and at most 256 distinct names after dedup;
  violations are `usage.invalid_argument` (`2`) with details
  `{"option":"--keep","reason":"too_many_values"}` (occurrence/distinct) or
  `{"option":"--keep","reason":"value_bytes_exceeded"}` (raw byte sum),
  enforced at validation step 9. New options are `ApplicabilityIgnored` on
  help/version, `Allowed` only on `remove --orphans`, and `Unsupported`
  elsewhere (on `remove` without `--orphans`, step 5 dependency
  `usage.missing_argument` with `missing:"--orphans"` precedes
  `Unsupported`). `remove` help shows both ordinary and orphan usage lines;
  parser Option/Result structures retain occurrence/argument/value index
  metadata for exact step-9+ `argument_index`/`value_index` details.
  Document `--recursive`/`--no-save` remaining `usage.unknown_flag` (`2`),
  `--root`+`--orphans` as step-4 `usage.unsupported_flag` (`2`, command
  `"remove"`, option `"--root"`), and interactions/conflicts with `--dry-run`,
  `--yes`, `--no-input`, `--plan-digest`, `--offline`, `--source` (on
  mutations: valid `external|aur` pre-config `policy.source_unsupported` at
  step 3; valid `auto|official` applicability `usage.unsupported_flag` at step
  4; invalid enum parser `usage.invalid_argument` and missing value
  `usage.missing_argument` at step 1), config/profile flags, and all existing
  remove options.
- Deterministic validation order: state the full steps 1-13 from appendix
  §2.2: pure argv/syntax/help-version; duplicate/conflict; pre-config
  source/kind policy exceptions; applicability including `--root`+`--orphans`;
  option dependencies; euid-0 gate; real pre-config mutation gates in order
  CLI `--offline` (`offline.refused`, `3`), non-TTY/`--no-input`/unattended
  (`policy.unattended_unsupported`, `5`), missing elevation boundary
  (`elevation.unavailable`, `3`); config/environment load (strict orphan
  config) and effective-config real offline refusal; operand/keep validation;
  read-only snapshot+plan+keep-installed lookup; supplied `--plan-digest`
  comparison; dry-run/no-op return or real preview/confirmation/second
  snapshot; execution and post-boundary logging. Record that real euid gates
  (steps 6-7) precede step 9 and dry-run config errors (step 8) precede
  step 9; supplied-digest mismatch (step 11) precedes prompt, second snapshot,
  elevation, and logs.
- Protection/policy model: protected roots include explicit (`%REASON%`
  missing or `0`), unknown/other reason (fail-closed blocker, never protected
  success), `--keep`, `HoldPkg` (resolved via strict config and compiled with
  the orphan fnmatch subset; never hardcoded), foreign (literal name absent
  from configured sync names; default-protected), and optional references
  (matching installed `optdepends`; default-protected). Exact effect of
  `--include-foreign`/`--include-optional`; all satisfiers for `provides`
  retained (version-aware; no single-provider invention); no
  `replaces`/`conflicts`/`makedepends`/`checkdepends` edges; self-dependency
  (including via own `provides`) is a hard `installed_metadata_invalid`
  blocker while self-`provides` without self-dependency is harmless; cycle /
  seed / cascade categories with precedence `cycle` > `seed` > `cascade`;
  deterministic bytewise ordering; no implicit foreign-to-AUR labeling.
- Planning/execution flow: dry-run preview is read-only/advisory; exact
  injected runner query vectors and strict config/preflight; no production
  config path seam; plan digest and context binding; fresh snapshot/
  revalidation before confirmation and elevation; interactive stdin+stderr
  TTY, default-No confirmation, existing `--yes` rules (only skips pscku
  prompt; never pacman prompts/`--noconfirm`); unchanged helper `remove`
  request with exact sorted target list; pacman stays final dependency/
  `HoldPkg` prompt authority; `.pacsave` backup behavior preserved; no
  `--nosave`, `-Rs`, `-Rns`, `-Rc`, `-Rss`, `--nodeps`, `--dbonly`,
  `--noscriptlet`, or implicit `--noconfirm`. Record that
  `--keep` is per-invocation only.
- Caps and fail-closed blockers: document the fixed caps from appendix §5-§6:
  `MaxQiiInputBytes = 16 MiB`, `MaxQiiRecords = 16384`, `MaxQiiLineBytes = 1
  MiB`; `MaxNameListInputBytes = 4 MiB`, `MaxNameListRecords = 131072`;
  `MaxInstalledPackages = 16384`, `MaxDependencyEdges = 262144`,
  `MaxProvenanceEntries = 262144`, `MaxRelationEntriesTotal = 131072`,
  `MaxSelectionOutputBytes = 16 MiB`, `MaxKeepOccurrences = 1024`,
  `MaxKeepEntries = 256`, `MaxKeepRawBytes = 65536`,
  `MaxSelectionTargets = 256`, `MaxSelectionTargetBytes = 65536`,
  `MaxHoldPatterns = 64`, `MaxHoldPatternBytes = 256`,
  `MaxHoldTotalPatternBytes = 4096`, `MaxHoldMatchWork = 67108864`,
  `MaxDependencyMatchWork = 67108864` (fixed satisfier-matching work cap;
  fail-closed `policy.refused` `5` `graph_limit_exceeded`, no plan);
  satisfier results are cached per unique `(name,constraint)` shared by
  `Depends`/`OptionalDeps`, duplicate dependency keys apply once per package,
  deterministic duplicate/snapshot/HoldPkg validation never mutates input, and
  `MaxRelationEntriesTotal` is enforced by snapshot/digest APIs as well as
  selection; optional description max 4096 bytes/entry max 6144 bytes; backup entry
  statuses accepted exactly `[modified]`, `[unmodified]`, `[unreadable]`,
  `[missing]` with malformed/unknown suffix failing closed. Derived/output
  caps and graph limits fail `policy.refused` (`5`) with reason
  `graph_limit_exceeded`; target caps fail `policy.refused` (`5`) reason
  `target_limit_exceeded` before dry-run success/confirmation/elevation/logs;
  keep caps fail `usage.invalid_argument` (`2`); no derived limit truncates
  output/lists.
- Output contract:
  - Both dry-run and completed data add optional `orphans` only for orphan
    mode (absent on ordinary remove), with exact fields/types/non-null
    sorted arrays: `include_foreign`, `include_optional` booleans; `keep`
    sorted unique strings; `no_op` boolean true iff `candidates` is empty;
    `candidates` sorted by `name` bytewise with `name`, `version`,
    `classification` in `seed|cascade|cycle`, `reason` always
    `"dependency"`, `foreign` boolean, `optional` boolean, `optional_of`
    sorted unique strings, `required_by` sorted unique strings; `protected`
    sorted by `name` bytewise with `name`, `version`, `reasons` sorted unique
    tokens from `explicit|foreign|hold|keep|optional|required_by`,
    `required_by`, `optional_of`. All arrays non-null (empty `[]`).
  - Dry-run keeps existing `dryRunData` fields including `plan_digest` and
    `freshness`; completed keeps existing `completedData` fields with **no
    `freshness` and no top-level `plan_digest`**.
  - Dry-run `freshness` is per configured sync repository in configured order:
    a valid positive sync-DB mtime sets `fetched_at` UTC RFC 3339 and
    `revision:null`; if `now >= mtime`, `age_seconds` is computed from app
    `Now`; if `now < mtime` (clock rollback), `fetched_at` remains the UTC
    mtime, `age_seconds` is `null`, and `stale` is `true`; a missing/unknown/
    invalid mtime sets `fetched_at:null` and `age_seconds:null` with
    `stale:true`. `stale = effectiveOffline || unknown/invalid mtime || clock
    rollback (now < mtime) || age > 24h`; any stale entry emits
    `metadata.stale`; never refresh. Local DB snapshot freshness is not a
    network freshness label.
  - Exact deterministic human preview (non-empty) and no-op two-line text as
    in appendix §7.4; the `protected (<M>):` header is always printed for a
    non-empty plan including `protected (0):` (zero entry rows follow when
    `M == 0`; no placeholder row); `will remove` rows in candidate sort order;
    `hold exclusions: <comma-list|none>`; `opt-in:` lines only when enabled;
    `backup:` line for every non-empty plan regardless of backup metadata.
    Non-empty preview template (exact appendix §7.4 text):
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
    Empty list fields inside a row render `-`. No-op exact two-line text
    (no `will remove`, `protected`, hold, opt-in, or backup lines):
    ```text
    remove --orphans plan <plan_digest>
    no orphan candidates; nothing to remove
    ```
  - Streams: human dry-run preview writes stdout; human real non-empty preview
    writes stderr before prompt; JSON real execution still writes preview and
    prompt to stderr while stdout receives only the final JSON envelope.
    Dry-run and no-op never prompt. Real no-op writes two-line text as
    requested output (human stdout) and no prompt.
- Warnings contract (successful orphan outcomes): fixed order, each emitted
  at most once:
  1. `metadata.stale` — `using existing sync databases; orphan classification may be stale; refresh is never automatic`
  2. `remove.include_foreign` — `--include-foreign allows removal of foreign packages`
  3. `remove.include_optional` — `--include-optional allows removal of optional dependencies`
  4. `remove.hold_excluded` — `one or more dependency packages matching HoldPkg were protected`
  5. `remove.backup_files` — `modified backup files may be saved as .pacsave during removal` (only when `no_op` is false; last)
  Stale, opt-in, and hold warnings may appear on a no-op;
  `remove.backup_files` never appears on a no-op. Existing config warnings
  are prepended in their existing order. Internal `planner.orphan.*`
  diagnostics are never user-facing. Warning stderr text format is exactly
  `pscku: warning: <message> [<code>]` (this supersedes earlier wording using
  `warning [code]: message`).
- Digest, freshness, and revalidation contract: snapshot/plan digest includes
  installed semantic fields (name, version, arch, reason, depends,
  optdepends, provides — **not backup state**), sync literal name set,
  repository order, `HoldPkg` patterns, config/root/DBPath/architecture
  fingerprints, policy opt-ins/keep, and the orphan-mode domain. It excludes
  wall-clock/freshness age, backup status, offline mode, dry-run vs real,
  `--yes`, TTY/presentation, and input keep order/duplicates. Orphan digest
  is domain-separated from ordinary remove; ordinary remove canonical
  JSON/digests remain byte-identical with new `omitempty` fields appended at
  the end. Supplied `--plan-digest` mismatch fails `plan.stale` (`5`) reason
  `plan_digest_mismatch` before prompt (also dry-run/no-op); real non-empty
  preview -> confirmation unless `--yes` -> second full snapshot/plan;
  context cancellation during revalidation -> `cancelled` (`5`); other
  second-snapshot acquisition/validation failure -> `plan.stale` (`5`) reason
  `revalidation_failed`; second digest drift -> `plan.stale` (`5`) reason
  `plan_context_drift`. Failures in revalidation perform no elevation and no
  logging; real no-op performs no confirmation, second snapshot, elevation,
  or logs but still enforces supplied-digest mismatch.
- Errors/exit mapping: every error exactly as implemented/normatively fixed,
  preserving existing error families/exit statuses and bounded details with
  no raw DB dumps/secrets. Include both new CLI error rows:
  `policy.root_execution_denied` (`5`) with details exactly
  `{"command":"remove"}` and `policy.root_override_denied` (`5`) with details
  exactly `{"operation":"remove","reason":"alternate_root_unsupported"}`.
  Document `config.syntax` cases (strict parse/validation:
  non-absolute DBPath; empty/missing Architecture no host fallback;
  invalid/unsupported/over-limit HoldPkg patterns) and `config.unreadable`
  (missing/unreadable host config file or loader I/O failure, reason
  `pacman_config_unreadable`), `policy.refused` (`5`) reasons
  `installed_metadata_invalid`, `installed_reason_unknown`,
  `dependency_preservation_failed`, `graph_limit_exceeded`,
  `target_limit_exceeded`, `plan.stale` reasons listed above, and acquisition
  mappings in the architecture checklist (Section 1.2): `-Qii` failure
  `local_db_unavailable`; `-Slq` failure `sync_db_unavailable`; missing/unsafe
  local dir `local_db_unavailable`; missing/malformed/unsafe marker
  `local_db_version_invalid`; valid unsupported marker/DB version
  `local_db_unavailable`; missing sync dir or missing configured repo DB or
  zero configured repos `sync_repository_missing`; symlink/non-regular/empty
  sync DB or empty/invalid sync output `sync_db_unavailable`; clean-stderr
  malformed query output `policy.refused`/`installed_metadata_invalid`;
  preflight `EACCES`/`EPERM` `environment.permission`/
  `orphan_preflight_permission`. Document
  refusal/cancellation/stale-plan/root/euid/offline/TTY/zero-repo/empty-sync
  cases and exact precedence examples from the appendix.
- Logging interaction: successful real non-empty `remove --orphans` emits the
  existing four operational events only: `command.start`,
  `transaction.start`, `transaction.finish`, `command.finish` with
  `operation:"remove"`, `backend:"pacman"`, and `target_count` equal to the
  exact final helper operand count (no names); eligibility only after
  confirmation, revalidation, and elevation request construction. No schema
  version change, no new fields, no package/keep/foreign/optional names.
  Pre-boundary failures/cancellations emit nothing and create no log/lock
  artifacts; post-boundary helper failures/cancellations emit finish events
  once each with existing `result`/`error_code`/`exit_code` mapping; logging
  failures are non-fatal. Dry-run/no-op/refusals/declines/stale paths emit
  nothing and create no logs directory; no new logging switch.
- Compatibility, examples (including zero-candidate no-op exact two-line
  text, `--keep` bounds, foreign/optional opt-in warnings, HoldPkg,
  self-dependency/unknown reason blockers, corrupt/missing DB fail-closed,
  alternate root/euid refusal, exact warning stderr format), and known
  limitations from appendix §0.3.

### 1.2 `docs/design/orphans-architecture-v0.5.md` (normative)

Required sections (revised to match the appendix):

- Status header and scope: unprivileged orphan planning package boundaries
  exactly as Section 0 (`internal/orphan`, `internal/orphanacq`,
  `internal/pacparse`, `internal/pacman/limited_runner.go`,
  `internal/plannerbridge`, `internal/app/orphans.go`, `internal/cliargs`,
  `internal/app`); `internal/officialsearch` not modified; `internal/orphans`
  must not exist; integration seam into existing remove/app/cliargs/errs code;
  no helper or logging-schema changes; no network/no sync refresh; read-only
  pacman DB/config inputs; no production config-path override seam.
- Input model/acquisition: do **not** specify direct parsing of
  `<DBPath>/local/<name>-<version>/desc` fields. Specify exact acquisition
  through the single injected `Runner`: `pacman -Qii --color never` then
  `pacman -Slq --color never`; production `LimitedExecRunner` fixed
  `/usr/bin/pacman`, `cwd` `/`, stdin `nil`, environment only `LC_ALL=C`,
  `LANG=C`, caps/deadlines from Section 0; fail-closed non-empty stderr OR
  nonzero exit OR runner error even on exit 0, with no stderr text parsed,
  echoed, or logged. Document read-only preflight before either query (fd
  no-follow opens/fstat checks, no writes/locks/`db.lck` probes/directory
  creation; host `/` root identity; absolute/clean DBPath; unsupported ALPM
  marker/DB version fails `local_db_unavailable`). Document strict config
  `pacmanconf.LoadStrict` rules (unmatched Include globs/duplicate repo
  sections rejected; non-absolute DBPath; empty/missing Architecture no host
  fallback; HoldPkg fnmatch subset and invalid/unsupported/over-limit
  `config.syntax`; ordinary planner `path.Match` unchanged; host config via
  injected loader defaulting to `LoadStrict("/etc/pacman.conf")`; no new
  env/CLI config path seam).
- Parser contract: `ParseQii` reuses `ParseInfo` grammar but required labels
  `Name`, `Version`, `Architecture`, `Install Reason`, `Depends On`,
  `Optional Deps`, `Provides`, `Backup Files`; missing/duplicate/continuation
  on required scalar fields fails closed; reject literal `Architecture`
  `None`; reject duplicate package names with new sentinel
  `ErrDuplicatePackage`; `ParseQiiInstallReason`: missing/`0` -> explicit,
  `1` -> dependency, any other non-empty value -> `unknown` (never
  dependency; blocks planning); cap constants `MaxQiiInputBytes = 16 MiB`,
  `MaxQiiRecords = 16384`, `MaxQiiLineBytes = 1 MiB`, existing
  `MaxLineBytes = 64 KiB`/existing parser behavior unchanged; backup statuses
  accepted exactly `[modified]`, `[unmodified]`, `[unreadable]`,
  `[missing]` (malformed/unknown fails; graph-inert; excluded from snapshot
  digest; CLI always emits `remove.backup_files` on any non-no-op orphan
  plan independent of backup inspection/state); optional markers
  `[installed]`/`[installed: version]`, optional description max 4096 bytes,
  entry max 6144 bytes; `ParseNameList` caps `MaxNameListInputBytes = 4 MiB`,
  `MaxNameListRecords = 131072`, new sentinel `ErrTooManyRecords`;
  deduplicates/sorts literal names; invalid names/lines fail closed; empty
  acquisition output fails acquisition `source.unavailable`/`sync_db_unavailable`
  never all-foreign success.
- Acquisition error mapping (fail closed): table/list exactly from appendix
  §4.2:
  - `-Qii` nonzero/stderr/runner failure -> `source.unavailable` (`3`) reason
    `local_db_unavailable`;
  - `-Slq` nonzero/stderr/runner failure -> `source.unavailable` (`3`) reason
    `sync_db_unavailable`;
  - missing fixed binary or missing/nil runner -> `environment.missing_tool`
    (`3`) bounded reason;
  - preflight `EACCES`/`EPERM` on any required path ->
    `environment.permission` (`3`) reason `orphan_preflight_permission`;
  - missing/unsafe local dir -> `source.unavailable` (`3`) reason
    `local_db_unavailable`; missing/malformed/unsafe `ALPM_DB_VERSION` marker
    -> `local_db_version_invalid`; unsupported valid ALPM marker/DB version ->
    `local_db_unavailable`; missing `<DBPath>/sync` or missing configured repo
    DB or zero configured repositories -> `sync_repository_missing`; symlinked/
    non-regular/empty sync DB -> `sync_db_unavailable`;
  - clean-stderr malformed `-Qii`/`-Slq` output -> `policy.refused` (`5`)
    reason `installed_metadata_invalid`;
  - configured repos with empty/invalid `-Slq` names ->
    `source.unavailable` (`3`) reason `sync_db_unavailable`;
  - caller context cancellation/deadline -> `cancelled` (`5`) bounded cancel
    details;
  - strict config parse/validation failure -> `config.syntax` (`3`); missing/
    unreadable host config or loader I/O failure -> `config.unreadable` (`3`)
    reason `pacman_config_unreadable`.
  Configured repositories with empty/invalid sync output MUST fail closed and
  never yield all-foreign/all-removable success; `--include-foreign` never
  overrides this; zero repos never produces all-foreign success.
- Pure planning algorithm: provider/version-aware required edges; optional
  references; protected-root fixed-point closure; candidate seed/cascade/
  cycle categorization (precedence cycle > seed > cascade); deterministic
  bytewise ordering; all-satisfier conservatism; no
  `replaces`/`conflicts`/`makedepends`/`checkdepends` edges; `--keep`/
  foreign/optional policy inputs; explicit invariant list; one-time indexes
  by literal name and provided name; integer package-index edges; iterative
  SCC (no recursive/depth-unbounded traversal); no all-pairs scanning; cache
  normalized digest/fingerprint; output DTOs separate from selection
  internals; fixed caps and blockers from appendix §6.2-§6.3: self-dependency
  hard blocker `policy.refused` (`5`) reason `installed_metadata_invalid`
  (self-provides alone harmless), unknown reason `installed_reason_unknown`,
  malformed relation/version/provides/self-edge
  `installed_metadata_invalid`, dependency-preservation failure
  `dependency_preservation_failed`, graph caps `graph_limit_exceeded`,
  target caps `target_limit_exceeded`; all blockers produce no executable
  nodes/plan. HoldPkg matching uses conservative pure `fnmatch(0)` subset in
  `internal/orphan/fnmatch.go` (ASCII literals, `*`, `?`, documented simple
  bracket expressions only; no backslash escaping, `^` negation, POSIX
  classes, malformed brackets/ranges; unsupported/over-limit `config.syntax`);
  differential parity tests compare only supported subset with libc `fnmatch`
  in C locale; ordinary planner unchanged.
- Snapshot/revalidation/digest: exact digest membership/exclusions from
  Section 1.1 and appendix §7.1; freshness recorded in `Result` outside
  digest; detection of drift between preview/confirmation/elevation;
  supplied-digest mismatch/second-snapshot failure/drift reasons; no durable
  DB writes or `pacman -D` calls; exact target list passed unchanged to
  helper; cancellation mapping.
- Package/API layout: exact new package names and exported types/functions
  (also update `security-model.md` §7 mapping), `Deps.OrphanRunner` /
  `Deps.LoadOrphanConfig` seams, `LimitedExecRunner` in
  `internal/pacman/limited_runner.go`, `plannerbridge` additive fields
  appended at end with `omitempty` and domain-separated orphan digest,
  test injection points (fake pacman/DB/config/clock/euid/TTY; no production
  config path seam), and why no new persistent state/config keys are
  introduced unless explicitly listed here (none are: no durable requested/
  keep store).
- Logging integration: reuse existing logging session boundaries; why schema
  and events are unchanged; no orphan names/foreign/optional/keep data added
  to log records; exact eligibility/pre-boundary/post-boundary rules.
- Security/failure behavior and limitations: euid/root/alternate root
  boundaries, strict config/preflight trust, zero-repo/empty-sync
  fail-closed, non-blocking follow-ups from appendix §0.3 (no persisted
  requested/keep set; freshness inferred from sync-DB mtimes only, advisory;
  unsupported future ALPM marker/DB versions fail
  `local_db_unavailable`; preflight `EACCES`/`EPERM` maps
  `environment.permission`/`orphan_preflight_permission`; missing sync dir or
  configured repo DB maps `sync_repository_missing`; symlinked/non-regular/
  empty sync DB maps `sync_db_unavailable`; arm64 cross-build/live verification
  optional and only recorded if actually run).

### 1.3 `docs/design/orphans-test-v0.5.md` (normative)

Required sections (revised to match the appendix):

- Status and scope: deterministic acceptance tests; no live pacman/root/
  network; fixture/test commands and release evidence requirements; this
  design doc does not itself claim test results.
- Fixture/graph matrix: map research cases R-01..R-21 from
  `docs/research/remove-orphans.md` §5 with corrected outcomes: R-03 unknown
  reason and self-dependency errors produce no plan; R-11 uses
  `--keep`/`Policy.Keep` with reason token `keep` (no durable
  `RequestedKeep`); R-14..R-18 are orphan sweep outcomes and targeted-removal
  tests remain separate ordinary-remove tests. Add cases for unknown reason,
  missing/unsafe local dir, missing/malformed/unsafe marker, missing sync
  dir/configured repo DB, symlinked/non-regular/empty sync DB, invalid/
  unreadable strict config, versioned and
  unversioned `provides`, multiple satisfiers, optional owners, foreign
  classification vs literal name/version mismatch, cycles, no-orphan no-op,
  `--keep`, `--include-foreign`/`--include-optional` warnings, HoldPkg
  interactive default-No, `.pacsave` preview wording (no filesystem
  simulation), plan-digest drift, backup `[unreadable]` acceptance/inertness,
  HoldPkg supported subset/unsupported fail-closed parity, zero-repo and
  empty-sync fail-closed, preflight permission/missing/malformed cases, and
  runner bounded output/deadlines.
- CLI/unit/e2e/security test matrix: test package ownership exactly
  `internal/orphan`, `internal/orphanacq`, `internal/pacparse`,
  `internal/pacman`, `internal/plannerbridge`, `internal/cliargs`,
  `internal/app`, and `internal/e2e`; no test imports `internal/orphans` or
  adds acquisition tests to `internal/officialsearch`; no production config
  path seam is added for tests. Built-binary E2E is limited to help/version,
  pure usage/grammar errors, and refusals that require no host config access.
  Success and orphan journeys (including exact fake-runner vectors
  `pacman -Qii --color never` then `pacman -Slq --color never`) run
  in-process at the app E2E layer with injected config loader, runner,
  elevation, logger, euid, and clock. Parser/graph determinism, option
  grammar/conflicts/unknown-flag behavior (`--recursive`/`--no-save` still
  `usage.unknown_flag`), `--keep` bounds/details, exact `orphans` JSON
  shape/order, human preview including zero-protected header, warning
  codes/order and exact stderr format `pscku: warning: <message> [<code>]`,
  streams/stdout/stderr separation, TTY/`--no-input`/`--yes`, euid-0 refusal
  including dry-run, `--root` rejection, alternate-root denial, offline
  gates, helper receives exact target list and remains unchanged, no
  `-Rs/-Rns/-Rc/-Rdd/--nodeps/--noconfirm` argv, no sync refresh/network, no
  local DB writes/`%REASON%` rewrite, logging eligibility with unchanged
  schema/events and absent logs/lock artifacts on dry-run/refusals/no-op,
  revalidation cancellation/failure/drift, digest parity/domain separation,
  ordinary remove byte-identical output, freshness fields/staleness, privacy
  pre/post execution boundary (no names in logs), canary/no-secret checks,
  and arm64 portability if applicable.
- Verification command list (revised package names) and explicit note that
  this design doc does not itself claim test results. Test commands only
  assert what is run.

### 1.4 `docs/design/orphans-audit-resolutions-v0.5.md` (normative appendix)

This appendix exists and is the normative resolution record for v0.5 (not
optional, not nonexistent). It is linked from this plan and from the other
v0.5 planning/design docs, README, usage, release notes, and CHANGELOG where
applicable. It records the ten audit streams A1-A10, must-fix blockers
B01-B11, non-blocking follow-ups, fixed package ownership (§1), CLI/keep/
validation-order resolutions (§2), euid/root/config resolutions (§3),
bounded acquisition/error mapping (§4), parser/snapshot contract (§5),
graph/caps/blockers (§6), digest/freshness/output/warnings/revalidation/
logging (§7), test-plan corrections (§8), and release/documentation plan
corrections (§9). Record that all four v0.5 planning documents
(`orphans-cli-v0.5.md`, `orphans-architecture-v0.5.md`,
`orphans-test-v0.5.md`, and this `orphans-release-v0.5.md`) are revised to
conform to it before implementation is treated as planned; this release plan
implements the §9 revisions. Keep the appendix's authority and supersession
statement intact.

### 1.5 `docs/release/v0.5.0.md` (new)

Use the exact structure and rules in Section 12.

## 2. Version strings and build/CI metadata

Update only current-version values; preserve historical references listed in
Section 9.

| File / location | Current | Required v0.5.0 change |
| --- | --- | --- |
| `internal/buildinfo/buildinfo.go:6` | example `Version=0.4.0` | example `Version=0.5.0` |
| `internal/buildinfo/buildinfo.go:29-33` | comment “v0.4 release version”; `Version = "0.4.0"` | comment “v0.5 release version”; `Version = "0.5.0"` |
| `internal/buildinfo/buildinfo_test.go:29-31` | `Version != "0.4.0"` / want | `"0.5.0"` |
| `internal/buildinfo/buildinfo_test.go:46-47,59-62,70` | `Info().Version`, `VersionString()`, `Text()=="pscku 0.4.0"`, `VersionData{Version:"0.4.0"}` | `0.5.0` / `"pscku 0.5.0"` |
| `scripts/build-release.sh:55` | fallback `0.4.0-dev` | fallback `0.5.0-dev` |
| `.github/workflows/ci.yml:47` | `PSCKU_VERSION: 0.4.0` | `PSCKU_VERSION: 0.5.0` |
| `.github/workflows/ci.yml:52` | regex `^pscku 0\.4\.0( |$)` | `^pscku 0\.5\.0( |$)` |
| `.github/workflows/ci.yml:53` | grep `'"name":"pscku","version":"0.4.0"'` | `'"name":"pscku","version":"0.5.0"'` |
| `Makefile` | no version literal | Verify unchanged; `make build` delegates to script, `make release` unchanged. |
| `go.mod` | `go 1.23` | Unchanged; no dependency/model changes required by version bump. |
| `docs/usage.md:110-135,440,2442,3738-3740` | current `0.4.0`/`0.4.0-dev`/v0.4 tag text and examples | `0.5.0`/`0.5.0-dev`/`v0.5.0`; see Section 4. |
| `README.md:3,16,18,176-189,384-386` | current v0.4.0 strings/links | `v0.5.0`, `0.5.0`, `0.5.0-dev`, `v0.5.0` tag, link `docs/release/v0.5.0.md`; see Section 8. |
| `docs/design/cli-contract.md:3-76,3129,3286,3406` | current v0.4 target/examples | v0.5 target/notes; examples `0.5.0`; see Section 5. |
| `docs/design/security-model.md:1-65` | current v0.4 target | current v0.5 target/notes; no example version literals needed beyond status; see Section 6. |
| `docs/research/remove-orphans.md:3` | v0.2 status line | v0.5 status line; body lines `4-381` byte-preserved; see Section 7.1. |
| `docs/research/remove-orphans.md:4-381` | historical body | **Unchanged** byte-for-byte. |
| `CHANGELOG.md:1-8` and new section above line 10 | current v0.4 line | current v0.5.0 pointer + new `## [0.5.0]`; old entries unchanged; see Section 10. |
| `docs/release/v0.5.0.md` | finalized for v0.5.0 | new file with `0.5.0`/`0.5.0-dev` metadata and observed results for code commit `d65f95f`/scratch-tag verification plus self-reference finalization note; see Section 12. |

## 3. Version-sensitive tests and intentional fixtures

### 3.1 Tests/files that must change with the current compiled default/fallback

These assert the current build default, release-script fallback, or emitted
`app_version`, so they must move to `0.5.0`/`0.5.0-dev`:

| File:line | Why it is version-sensitive | Required update |
| --- | --- | --- |
| `internal/buildinfo/buildinfo_test.go:29-70` | Default-version unit assertions and rendered text/Data | `0.5.0` (and `pscku 0.5.0`) as listed in Section 2. |
| `internal/e2e/v02_contract_test.go:35-36` | Constants `v02ContractDefaultSemver`, `v02ContractDevVersion` | `"0.5.0"`, `"0.5.0-dev"`. |
| `internal/e2e/v02_contract_test.go:547-551` | Function comment says fallback is `0.4.0-dev` | Update comment to `0.5.0-dev`. |
| `internal/e2e/v02_contract_test.go:735` | Subtest name `release script untagged fallback is 0.4.0-dev` | Rename to `0.5.0-dev`; test uses constants/ldflags at `:839-841` so the expected ldflags follow automatically. |
| `internal/e2e/cache_test.go:779-780,793` | Built binary from `TestMain` has no ldflags; asserts compiled default JSON/human version | `0.5.0` and `pscku 0.5.0\n`. |
| `internal/e2e/cache_test.go:1718` | Same compiled-default binary in v0.2 journey check | `0.5.0`. |
| `internal/e2e/logs_test.go:399-400,410` | Same compiled-default binary; asserts version data/human line | `0.5.0` / `pscku 0.5.0\n`. |
| `internal/e2e/logging_test.go:228` | Generated real mutation log records use buildinfo default `app_version` | `0.5.0`. |
| `internal/app/logs_test.go:928` | Default app version when `Deps.AppVersion` empty (logging session test) | `0.5.0`. |
| `internal/app/logging_repair_test.go:72` | Repair logger asserts default emitted `app_version` | `0.5.0`. |
| New v0.5 orphan/e2e tests | Any assertion of compiled default/help version | Use `0.5.0` or derive from binary; do not hardcode stale values. |

New/updated v0.5 orphan test packages and coverage (from appendix §1/§8):
`internal/orphan`, `internal/orphanacq`, `internal/pacparse`, `internal/pacman`
(`LimitedExecRunner`), `internal/plannerbridge`, `internal/cliargs`,
`internal/app`, and `internal/e2e`. Success and orphan journeys run in-process
at the app E2E layer with injected config loader, runner, elevation, logger,
euid, and clock, including exact fake-runner vectors
`pacman -Qii --color never` then `pacman -Slq --color never`; built-binary
E2E covers only help/version, pure usage/grammar errors, and refusals that
require no host config access; no production config-path override seam is
added; no test imports `internal/orphans` or adds acquisition tests to
`internal/officialsearch`; R-01..R-21 fixture corrections are those in
Section 1.3. Revised focused/list commands must use the existing/new package
names (for example
`go test -count=1 ./internal/orphan ./internal/orphanacq ./internal/pacparse ./internal/pacman ./internal/plannerbridge ./internal/cliargs ./internal/app ./internal/e2e ./internal/buildinfo ./internal/logging`),
plus `make fmt-check`, `make vet`, `make test`, `go test -race -count=1 ./...`,
`PSCKU_VERSION=0.5.0 make build`, version/JSON checks, checksum verification,
and the release/docs token test from the revised `orphans-test-v0.5.md`.
These are required commands, not claimed results.

### 3.2 Intentional fixture versions that must NOT be blindly changed

These are synthetic log/fixture values, explicit test overrides, or unrelated
package versions, not the current build default. Keep them unchanged unless a
specific test is intentionally rewritten to test current-version output:

- `internal/app/logs_test.go:70,74,78` — synthetic JSONL fixture lines with
  `"app_version":"0.4.0"` used as input to logs parsing/show tests.
- `internal/app/logs_test.go:863,891,911` — explicit `"0.4.0-test"` override
  fixture.
- `internal/app/logging_aur_review_test.go:17` (`0.4.0-test`),
  `logging_aur_build_test.go:60,146` (`0.4.0-test`),
  `logging_integration_extra_test.go:29` (`0.4.0-extra-test`),
  `logging_mutate_test.go:24` (`0.4.0-mutate-test`),
  `logging_source_test.go:60,142,1101,1132` (`0.4.0-test`).
- `internal/app/logs_contract_extra_test.go:240` and
  `internal/app/logs_privacy_test.go:337` — synthetic input records.
- `internal/logmanage/contract_extra_test.go:52,644`,
  `fixtures_test.go:77`, `regression_test.go:194`, `show_test.go:143`,
  `validation_test.go:22` — schema fixture `app_version` values; logmanage is
  a pure schema/layout package with no buildinfo dependency.
- `internal/e2e/logs_test.go:30,35,39` — synthetic JSONL fixture records for
  logs show/purge, not generated app output.
- `internal/e2e/cli_test.go:54-102,1410-1423` — dynamically parse the built
  binary version (no hardcoded semver); leave as-is unless updating
  assertions for new version expectations.
- `internal/app/external_v02_contract_test.go:941,958` — package version
  `0.4-1` fixture, unrelated to pscku version; keep `0.4-1` unchanged.
  (This is the actual existing file; do not substitute a nonexistent e2e path.)
- `internal/e2e/v02_contract_test.go` lines containing the fake tool name/log
  fixtures and historical v0.2 coverage; only the two semver constants, the
  comment, and subtest name change.
- Historical docs/tests: `docs/release/v0.4.0.md`, v0.4/v0.3 design docs,
  `CHANGELOG.md` entries `[0.4.0]` and older, and research dates/versions.

## 4. `docs/usage.md` migration checklist

| Current section / lines | Required v0.5.0 edits |
| --- | --- |
| Title/intro `1-24` | Change title to v0.5 usage guide; update implemented version to **v0.5.0**; describe new `remove --orphans` (`--include-foreign`, `--include-optional`, `--keep`) with snapshot parsed from fixed `-Qii`/`-Slq` queries (not direct `desc` parsing or plain `-Q`) and unchanged helper/logging schema; point to all four v0.5 design docs including the normative audit-resolution appendix and to `release/v0.5.0.md` (finalized for v0.5.0); keep historical release note links and “does not claim test results” disclaimer. |
| Contents `26-43` | Update security heading anchor if renamed to v0.5 (see below); add/update orphan/remove anchors; ensure all internal anchors resolve. |
| Requirements/build `44-86` | Replace any direct local desc-file requirement with read-only acquisition: state snapshot parsed from exact `pacman -Qii --color never` then `pacman -Slq --color never` stdout (not direct local `desc` parsing or plain `-Q`; no shell/operands/`--`/refresh/config/root/dbpath overrides), strict host config via `pacmanconf.LoadStrict` (`HoldPkg` resolved/compiled with the orphan fnmatch subset; syntax/validation `config.syntax`, missing/unreadable loader `config.unreadable`), and read-only preflight of DBPath/local DB/sync DBs/`ALPM_DB_VERSION` with exact sync-DB/marker/local error mappings; no new external tools/network/helper; note no persistent Git/artifact/orphan cache or state; no production config path override seam. |
| Building/testing/release metadata `87-149` | Update compiled default to `0.5.0` (`110-112`), release-script fallback to `0.5.0-dev` (`119,125`), tag `v0.5.0` and `PSCKU_VERSION=0.5.0` examples (`126-135`); update CI assertion line (`135`); current release notes link to `release/v0.5.0.md` (`137`); add v0.5 orphan contract links including the normative appendix; keep historical release note links unchanged and explicitly note no verification claim. |
| Installation/helper/admin policy `150-258` | State helper, helper audit sink, sudoers example, and helper grammar are unchanged in v0.5; orphan computation is unprivileged and passes exact names to the same `remove` helper action; preserve TTY/pacman prompts/`.pacsave`; no `--recursive`/`--no-save`/`--noconfirm`; no production config path seam. |
| Global CLI conventions `259-434` | Add `remove --orphans` synopsis with zero operands; add remove-only options (`--orphans`, `--include-foreign`, `--include-optional`, `--keep`) and exact applicability/validation/order/caps from appendix §2 (`--keep` raw caps 1024 occurrences/64 KiB raw bytes/256 distinct after validation, duplicate/dedup and error details; empty/NUL/ASCII C0/DEL controls at parser option validation and Unicode Cc/Cf controls/invalid UTF-8 at step 9 -> `usage.invalid_argument`; malformed names `usage.invalid_target` with `value_index`); update euid-0 rules: **for `remove --orphans` only**, every executed invocation including `--dry-run`, zero-candidate no-op, and post-syntax operands refuses euid `0` with `policy.root_execution_denied` (`5`) details exactly `{"command":"remove"}` before env/path/config/runner/prompt/stdin (environment-free emitter, no `LookupEnv`; no root read-only admission; no root logger), ordinary commands retain prior rules; `--root` with `--orphans` always `usage.unsupported_flag` (`2`, `{"command":"remove","option":"--root",...}`) at applicability step 4 before euid/config/alternate DB for dry-run and real; alternate/root resolved config (raw `RootDir` not empty or exactly `/`—aliases rejected—root identity not `HOST`, `RootPath != "/"`, or `AllowsHostMutation != true`) fails `policy.root_override_denied` (`5`) details exactly `{"operation":"remove","reason":"alternate_root_unsupported"}` before any query; update `--offline` (real refused; dry-run read-only local/sync DB only, no sync refresh/network), `--yes` (only pscku confirmation, never pacman prompts), `--plan-digest`, `--no-input`, source/selection rules (valid `--source external|aur` pre-config `policy.source_unsupported` at step 3; valid `auto|official` `usage.unsupported_flag` at step 4; invalid enum parser `usage.invalid_argument`; missing value parser `usage.missing_argument`); document option conflicts and still-rejected flags. |
| JSON envelope/freshness/exit `435-519` | Update version JSON example at `:440` to `"0.5.0"`; document orphan dry-run/completed JSON shapes exactly: both add optional `orphans` only for orphan mode, dry-run keeps `plan_digest` and `freshness`, completed has **no `freshness` and no top-level `plan_digest`**; exact fields/types/sorted unique non-null arrays and `no_op` iff empty candidates; dry-run `freshness` per configured repo in order: valid positive sync-DB mtime sets `fetched_at` UTC RFC 3339 and `revision:null`, `age_seconds` from `Now` (null when mtime missing/invalid or `now < mtime`); clock rollback (`now < mtime`) keeps `fetched_at` as UTC mtime with `age_seconds:null, stale:true`; missing/invalid mtime has `fetched_at:null, age_seconds:null, stale:true`; `stale = effectiveOffline || unknown/invalid mtime || clock rollback || age > 24h`, any stale emits `metadata.stale`; exact warning order/messages and stderr format `pscku: warning: <message> [<code>]`; keep single `pscku.output.v1` stdout envelope and stderr diagnostics/warnings/preview/prompt; add exact v0.5 error rows/details (`policy.root_execution_denied`, `policy.root_override_denied`, `config.syntax` and `config.unreadable` mappings, `policy.refused` reasons, `plan.stale` reasons, acquisition/preflight mappings) and caps. |
| `version` and `help` `522-538` | Verify `remove` help shows both ordinary and orphan usage lines; no behavior change to version/help/no-config semantics; keep version JSON shape unchanged. |
| `install, remove, and upgrade` `744-872` | Update `remove` synopsis at `:748` and scope bullets at `:757-771`; remove stale “no orphan” wording; document `--orphans` defaults/protections (explicit/unknown/`--keep`/`HoldPkg` fnmatch subset/foreign/optional/`provides`/cycles/cascade; self-dependency and unknown reason blockers), zero operands, keep caps, opt-ins and exact warnings, no sync refresh, strict fail-closed config/preflight/DB/zero-repo/empty-sync, exact helper target list, `.pacsave`, HoldPkg default-No prompt, no `--nosave`/`--recursive`; update dry-run JSON shape (`786-812`), human preview including `protected (0):` header semantics and no-op two-line text (`815-838`), completion shape (`840-855`), examples (`858-871`) with exact orphan examples/warnings; keep logging paragraph accurate (unchanged four events/operation remove/target_count exact operand count). |
| Structured operation logging `1974-2145` | At eligibility table `:1998` clarify official real `remove` includes real non-empty `remove --orphans`; event mapping `:2008+` emits only `command.start`, `transaction.start`, `transaction.finish`, `command.finish` with `operation:"remove"`, `backend:"pacman"`, `target_count` equal to exact final helper operand count (never names); eligibility only after confirmation/revalidation/elevation request construction; always-ineligible `:2071-2105` includes `--dry-run remove --orphans`, no-op, refusals/declines/stale-plan/euid/root/offline/unattended/pre-boundary failures; pre-boundary failures create no logs/lock artifacts; post-boundary failures/cancellations emit finish events once each with existing mapping; logging non-fatal; state no `schema_version`/`redaction_version`/event/field/`MaxAttributes` changes, no new logging config/flag/env, no orphan names/foreign/optional/keep in records. |
| Logs commands/layout `2146-2943` | No behavioral change; update current `app_version` JSON sample at `:2442` to `0.5.0`; keep `schema_version:"1"`/`redaction_version:"1"`; ensure no claim that `logs` changed. |
| Cache/AUR/external sections `2944-3272` | No functional v0.5 changes; update only current-version wording where it would otherwise say v0.4 is current. Historical v0.4 contract statements may remain linked as historical/unchanged. |
| Configuration `3273-3383` | Keep `pscku.config.v1` closed schema; state no new orphan/remove keys, no durable requested/keep store, no logging switch, no new env vars; document that orphan planning reads host pacman config via strict `pacmanconf.LoadStrict`/HoldPkg (not new pscku config keys), `--keep` is per-invocation, and no production config path override seam exists; update “No new cache or logging configuration keys” to mention v0.5 unchanged config surface. |
| Filesystem paths `3384-3419` | Add read-only inputs (pacman DBPath/local DB, sync DBs, pacman.conf, `ALPM_DB_VERSION`) accessed via exact `-Qii`/`-Slq` queries and fd-based no-follow preflight; state orphan planning writes no local DB/`%REASON%`/pscku state/cache/lock files, performs no writes/locks/`db.lck` probes/directory creation, and has no production config path seam; helper audit/log paths unchanged. |
| Security guarantees and limitations `3420-3742` | Rename heading to `Security guarantees and v0.5 limitations` and update contents anchor; in `Guarantees implemented in v0.5` (`3422`) add orphan guarantees (protected-root closure, explicit/unknown/`--keep`/HoldPkg protection, default foreign/optional protection, all-satisfier/provides handling, no dangerous flags/sync refresh/DB rewrite, strict `LoadStrict` (syntax `config.syntax`; missing/unreadable `config.unreadable`)/preflight fail-closed with exact sync-DB/marker/permission mappings, euid-0 refusal for every orphan invocation including dry-run with no root read-only admission, `--root` rejection and alternate-root denial, plan revalidation/digest domain separation, exact target list via unchanged helper, `.pacsave` preserved, unchanged logging schema); keep v0.4/v0.3 guarantees; in `Honest v0.5 limitations` (`3610`) add orphan limitations (pacman 7.1.0/libalpm 16 baseline, no live transaction/root verification, stale/missing sync DB affects foreign and fails closed with exact reasons, foreign != AUR, opt-in scope, no durable requested/keep set and `--keep` per-invocation only, freshness inferred from sync-DB mtimes only/advisory with rollback keeping `fetched_at` and nulling `age_seconds`, unsupported future ALPM marker/DB version fails `local_db_unavailable`, no `pacman -D` rewrite, no recursive/no-save/nosave, no rollback, no native arm64 runtime requirement) and update build metadata note `:3738-3740` to `0.5.0`/`0.5.0-dev`/`v0.5.0`. |
| Troubleshooting `3743-4000` | Add orphan entries: empty orphan result success/no-op no helper call/no logs; missing/unsafe local dir (`local_db_unavailable`), missing/malformed/unsafe marker (`local_db_version_invalid`), missing sync dir/configured repo DB or zero repos (`sync_repository_missing`), symlink/non-regular/empty sync DB or empty/invalid sync output (`sync_db_unavailable`), preflight `EACCES`/`EPERM` (`environment.permission`/`orphan_preflight_permission`), clean-stderr malformed output (`policy.refused`/`installed_metadata_invalid`), strict config syntax (`config.syntax`) vs missing/unreadable config (`config.unreadable`/`pacman_config_unreadable`); unknown install reason/self-dependency/malformed relation fail-closed with no plan; held package default-No prompt; foreign/optional protected by default and opt-in warnings; `--keep` empty/control classification (Unicode Cc/Cf/invalid UTF-8), bounds/duplicates/missing names; stale plan/digest/revalidation failure/drift with clock-rollback freshness semantics (keeps `fetched_at`, `age_seconds:null`, `stale:true`; `fetched_at` null only unknown/invalid/missing mtime); `.pacsave` retention/backup `[unreadable]` inertness; euid-0 refusal including dry-run; `--root` rejection and alternate-root denial; recursive/no-save still unsupported; exact new v0.5 error codes/details. Update existing official-mutation/root/offline entries only if behavior wording requires `remove --orphans`. |

## 5. `docs/design/cli-contract.md` migration checklist

| Current section / lines | Required v0.5.0 edits |
| --- | --- |
| Status/implementation notes `3-76` | Set current implementation target to **v0.5.0**; add `**v0.5.0 implementation notes:**` before the v0.4 notes describing `remove --orphans`, zero operands/options, protected-root policy, exact read-only `-Qii`/`-Slq` acquisition, strict `LoadStrict`/preflight, euid-0 refusal including dry-run, `--root` rejection/alternate-root denial, plan/revalidation/digest domain separation, unchanged helper, unchanged logging schema/events, and links to all v0.5 design docs including the normative appendix. Preserve v0.4/v0.3/v0.2 historical notes; update “actual v0.4 behavior” wording to v0.5 where current. |
| §1 Principles `165-193` | Add/clarify that orphan selection is deterministic and conservative, never uses a shell/pipe or refreshes sync DBs, never mutates pacman DB reasons, uses strict config/preflight and fails closed on corrupt/unknown/zero-repo/empty-sync input. |
| §2 Invocation grammar `194-255`; §2.1 validation order `256-333` | Add the remove option grammar/help topics (both remove usage lines) and the full 13-step validation order from appendix §2.2 for `--orphans`/`--include-foreign`/`--include-optional`/`--keep`; include keep raw caps/duplicate handling/details, `--root`+`--orphans` at step 4, euid gate at step 6, real pre-config gates at step 7, config load at step 8, operand/keep validation at step 9, snapshot/plan at step 10, supplied-digest at step 11; preserve unknown-flag rejection for `--recursive`/`--no-save`; document root/TTY/usage ordering interactions. |
| §3 command table `334-364` (remove row `341`) | Update remove row from “recursive/no-save deferred” to include `remove --orphans` and the three options with link to §3.4/new contract and appendix; keep recursive/no-save deferred. |
| §3.4 `remove` `492-526` | Replace the current “only v1 remove semantics/default and only” text: add `--orphans`, `--include-foreign`, `--include-optional`, `--keep` (zero operands; caps/dedup); define default protections/reason tokens and opt-in semantics; keep exact named-target remove mapping unchanged; remove `--include-foreign`/`--include-optional` from “deferred”; retain `--recursive`, `--no-save` as `usage.unknown_flag` (`2`); document exact acquisition `-Qii`/`-Slq`, strict `pacmanconf.LoadStrict`/preflight, HoldPkg warning/default-No pacman prompt, `.pacsave` preservation, no `--nosave`, plan digest/revalidation reasons, exact target list to unchanged helper, logging eligibility/unchanged schema, fail-closed corrupt/unknown metadata, self-dependency blocker, and missing/zero-repo sync/HoldPkg config; document both new CLI error rows and exact details. Link new contracts incl appendix. |
| §3.9 AUR `695-811`; §3.12 version/help `913-931` | No semantic v0.5 change; verify version/help examples and cross-links remain consistent with current version; `remove` help shows both usage forms. |
| §4 Options: §4.1 `1301-1352`, §4.2 `1353-1379`, §4.3 `1380-1403` | Update common-option applicability statements (`--config`/`--no-config`/`--profile`, `--offline`, `--root`, `--yes`/`--plan-digest`, `--no-input`) for `remove --orphans`, including orphan-only euid-0 refusal (including dry-run), `--root` rejection at step 4, alternate-root denial, and `--offline` real refusal/dry-run no-refresh behavior; add local-option rows/grammar for `--orphans`, `--include-foreign`, `--include-optional`, `--keep` (zero operands, repeatability/validation/caps `[from orphans-cli-v0.5.md]`/appendix); in §4.2 remove `--include-foreign`/`--include-optional` from the “Removed/deferred v1 options” paragraph (`1371-1378`), keep `--recursive`/`--no-save` deferred/rejected, and add `--orphans` non-deferred; in §4.3 document conflicts/placement with `--dry-run`, `--yes`, `--keep`, operands, `--` (operands still rejected), and unknown flags. |
| §5 Argument validation/option injection `1404-1458` | Keep exact installed-name validation for explicit remove targets; add validation for `--keep` names/caps and orphan operand/flag rules; §5.2 confirm no shell/pipe/`-` stdin target, `--` before operands, no operands with `--orphans`, and exact helper argv; no new helper action or request fields; no production config path override seam. |
| §6 Source gates/offline/root `1459-1802` | Update §6.4 offline/staleness (`1569-1631`): real `remove --orphans` offline fails `offline.refused`; dry-run uses current local/sync DB only, no refresh; fail closed if foreign status cannot be determined, zero repos fail `sync_repository_missing`, empty/invalid sync output fails `sync_db_unavailable`; stale warning advisory. §6.7 root rules (`1724-1785`): **orphan-only supersession** — every executed `remove --orphans` including `--dry-run` refuses euid `0` with `policy.root_execution_denied` (`5`) details exactly `{"command":"remove"}` before env/path/config/runner/prompt/stdin, no root read-only admission for orphan mode, no root logger, environment-free emitter (no `LookupEnv`); ordinary commands keep prior euid rules. §6.8 `--root` (`1786-1802`): `--root`+`--orphans` always `usage.unsupported_flag` (`2`) at applicability step 4 for dry-run and real, never reads alternate DB/config, no helper forwarding; after config resolution raw `RootDir` must be empty or exactly `/` (aliases rejected) and non-host root identity fails `policy.root_override_denied` (`5`) details exactly `{"operation":"remove","reason":"alternate_root_unsupported"}` before any query; ordinary `remove --dry-run --root` unchanged. |
| §7 Streams/output/envelope `1803-2015` | Update §7.1 stream rules for orphan human preview/warnings on stderr and JSON envelope-only stdout; human dry-run preview on stdout, human real non-empty preview on stderr before prompt, JSON real preview/prompt on stderr while stdout gets only final envelope; dry-run/no-op never prompt; real no-op two-line text as requested output. §7.2 keep `pscku.output.v1` envelope; §7.3 add exact orphan dry-run/completed shapes (both add optional `orphans` only orphan mode; dry-run keeps `plan_digest`+`freshness`, completed has neither `freshness` nor top-level `plan_digest`; exact fields/types/sorted non-null arrays/`no_op` iff empty), exact human preview including zero-protected header and no-op text, exact warning order/messages/stderr format `pscku: warning: <message> [<code>]`; ensure plan digest domain separation/freshness rules remain canonical. |
| §8 Exit codes/errors `2016-2231` | §8.1 (`2018-2033`) update examples; §8.2 (`2034-2071`) add both new CLI rows `policy.root_execution_denied` (details exactly `{"command":"remove"}`) and `policy.root_override_denied` (details exactly `{"operation":"remove","reason":"alternate_root_unsupported"}`), keep existing families/statuses; if v0.5 has a dedicated mapping add §8.2.2 after §8.2.1 (`2072-2096`) with exact triggers/details including `config.syntax` cases (non-absolute DBPath, empty/missing Architecture no host fallback, invalid/unsupported/over-limit HoldPkg), `policy.refused` reasons (`installed_metadata_invalid`, `installed_reason_unknown`, `dependency_preservation_failed`, `graph_limit_exceeded`, `target_limit_exceeded`), `plan.stale` reasons (`plan_digest_mismatch`, `revalidation_failed`, `plan_context_drift`), acquisition mappings (`source.unavailable` reasons, `environment.permission` reason `orphan_preflight_permission`, `environment.missing_tool`, `cancelled`); §8.3 planner mapping (`2097-2231`) update rows around `:2111`, `:2198-2200`, `:2213` for orphan option/validation/error mapping and new diagnostics, keeping `--recursive`/`--no-save` -> `usage.unknown_flag` rows. |
| §9 Interaction/consent/elevation `2232-2354` | §9.1 (`2234-2284`) add orphan preview/confirmation/default-No/TTY/`--yes` rules (only pscku prompt, never pacman prompts/`--noconfirm`), no-op no prompt, HoldPkg prompt preservation, `.pacsave`; §9.2 helper (`2285-2354`) keep helper closed grammar/action table at `:2298` unchanged and state orphan planner sends only exact sorted names via existing `remove` action; no new helper request fields/actions. |
| §10 Paths/config/env `2355-2524` | §10.1 (`2357-2491`) add read-only pacman DB/sync/HoldPkg inputs, strict `LoadStrict` host config, fd no-follow preflight, and confirm no new pscku paths/config/state/locks, no writes/locks/`db.lck` probes/dir creation, no production config path seam; §10.2 (`2492-2524`) no new env variables (and no `LoadStrict` env config path); logging env rules unchanged. |
| §11 Secret/logging invariants `2525-2591` | Add `remove --orphans` to official remove logging eligibility only for successful real non-empty plans after confirmation/revalidation/elevation request construction; unchanged four events/operation remove/backend pacman/target_count exact final helper operand count; confirm no names/keep/foreign/optional/raw snapshot data added to logs; pre-boundary failures/no-op/dry-run/refusals emit nothing/create no lock artifacts; post-boundary finish events once with existing mapping; logging non-fatal; special output/human names remain CLI output only; helper audit separate; no new logging switch/schema. |
| §12 Concrete examples `2592-3344` | Update version JSON example at `:3129` to `0.5.0`; update §12.3 remove/upgrade dry-runs (`2837-2931`) with orphan dry-run/human/JSON examples and new fields, exact warning stderr format; §12.7 (`3135-3208`) retain recursive/no-save rejection examples and add orphan validation/held/empty/no-op/self-dep/unknown-reason/zero-repo/empty-sync/fail-closed/euid/root/alternate-root examples; §12.8 log sample (`3209-3344`) update `app_version` at `:3286` to `0.5.0`. |
| §13 Boundaries/deferred `3345-3426` | Keep v0.4 paragraph; add v0.5 paragraph summarizing orphan removal, exact acquisition/strict config/preflight, euid/root supersession, unchanged helper/logging; at `:3370-3373` remove `--include-foreign`/`--include-optional`/orphan sweep from deferred wording, keep `--recursive`/`--no-save` deferred; at `:3406-3426` update current implementation target to v0.5.0 and list orphan contracts incl normative appendix alongside v0.4/v0.3. |
| §14 Supersedes/deviations `3427-3693` | Item 1 (`3442-3447`) clarify helper unchanged and exact-name target list still applies to orphan results; item 2 (`3448-3457`) amend: v0.5 supersedes the deferred `--include-foreign`/`--include-optional`/protected-root policy for `remove --orphans`, while `--recursive`/`--no-save` remain deferred and exact `pacman -R` target-list semantics remain; add item 18 for v0.5 orphan contracts/options/unchanged helper/logging schema and normative appendix; record orphan-only euid-0/`--root`/alternate-root supersession matching §6.7/§6.8; keep items 16/17 and historical v0.3/v0.4 text intact. |

## 6. `docs/design/security-model.md` migration checklist

| Current section / lines | Required v0.5.0 edits |
| --- | --- |
| Status header `1-65` and v0.4 notes start `66` | Update current implementation target to **v0.5.0**; add a v0.5 status summary: unprivileged `remove --orphans`, protected-root/default foreign/optional protection, `--keep` (per-invocation only), unchanged helper, no logging schema change, strict read-only pacman config via `LoadStrict`/preflight/`-Qii`/`-Slq` acquisition, euid-0 refusal including dry-run, `--root` rejection/alternate-root denial, fail-closed. Preserve v0.3/v0.4 historical notes and the “requirements checklist, not test report” disclaimer; link all v0.5 docs incl normative appendix. |
| Add v0.5 implementation notes after v0.4 notes | Add `**v0.5.0 implementation notes:**` with exact orphan snapshot/parsing/protection/plan-revalidation/helper-unchanged/logging-unchanged rules and links to all new orphan contracts incl appendix. |
| §1 objectives/non-goals `261-340`; §2 assets `341-354` | Add non-goal: never rewrite pacman install reasons/`%REASON%` or mutate pacman DB; no sync refresh/no network/no durable requested/keep store; add local pacman DB/config/sync DB/`ALPM_DB_VERSION` as trust-relevant inputs in asset rows if not already present. |
| §3 actors/trust `355-371`; §4 trust boundaries/data flow `372-428`; untrusted input summary `429-447` | Document `-Qii`/`-Slq` stdout and local/sync DB/HoldPkg config as untrusted/corruptible input requiring strict parsing/bounds/strict `pacmanconf.LoadStrict` and read-only preflight; no network/sync refresh; foreign classification depends on configured sync DB snapshot and fails closed on zero-repo/empty-invalid sync output; no helper trust change; euid-0 orphan error emitter must not read environment (`NO_COLOR`/`TERM`). |
| §5 prohibited practices `448-548` | Add prohibited: `-Rs`/`-Rns`/`-Rc`/`-Rss`/`--nodeps`/`--dbonly`/`--noscriptlet`/`--noconfirm`, shell/pipeline/`-` target, `pacman -D --asdeps/--asexplicit`/DB reason rewrite, implicit sync refresh/network, silent optional/foreign/keep/HoldPkg removal, writing user paths as root, root read-only orphan admission, production config-path override seam, deriving all-foreign success from zero repos/empty sync output. Preserve existing prohibitions. |
| §6.4 integrity `817-958`; §6.5 filesystem/TOCTOU `959-1027`; §6.6 config/cache/state/locking/recovery `1028-1224` | Add read-only `-Qii`/`-Slq` parsing/no-write guarantees, strict `LoadStrict` config and fd no-follow preflight/no locks/`db.lck` probes, plan snapshot/context digest (domain-separated; exclusions per appendix §7.1) and pre-elevation revalidation (reasons `plan_digest_mismatch`/`revalidation_failed`/`plan_context_drift`), fail-closed corrupt/missing DB/unknown reason/self-dependency/HoldPkg/zero-repo/empty-sync config, future unsupported ALPM marker/DB version fails `local_db_unavailable`, and no new state/locks/DB writes; keep existing v0.3/v0.4 rules unchanged. |
| §6.7 secrets/logging/privacy/output `1225-1393` | Update logging eligibility to include successful real non-empty `remove --orphans` after confirmation/revalidation/elevation request construction with unchanged schema/events/fields (four events only, `operation:"remove"`, `backend:"pacman"`, `target_count` exact final operand count); no names/keep/foreign/optional/raw snapshot in records; pre-boundary failures/no-op/dry-run/refusals emit nothing/create no log/lock artifacts; post-boundary finish events once with existing mapping; non-fatal; CLI output may show names per contract; no new logging switch/env; keep redaction/secret/output rules. |
| §6.8 network/external/offline `1394-1444` | State orphan planning performs no network and no sync refresh; real offline mutation refused (`offline.refused`); dry-run uses current local/sync DB only and fails closed when foreign/held status cannot be resolved: missing/unsafe local dir `local_db_unavailable`, missing/malformed/unsafe marker `local_db_version_invalid`, missing sync dir/configured repo DB or zero repos `sync_repository_missing`, symlink/non-regular/empty sync DB or empty/invalid sync output `sync_db_unavailable`, preflight `EACCES`/`EPERM` `environment.permission`/`orphan_preflight_permission`; `--include-foreign` never overrides fail-closed; freshness mtime-only advisory warning with clock rollback keeping `fetched_at` as UTC mtime, `age_seconds:null`, `stale:true`, and `fetched_at` null only for missing/invalid mtime. |
| §6.9 package install/hooks/build artifacts `1445-1505` | Add removal-specific boundary: pacman remains final authority; HoldPkg default-No prompt preserved; `.pacsave` backup retention preserved; no `--nosave`; no rollback/transaction atomicity claim; exact target list via unchanged helper; helper audit unchanged; euid-0/root/alternate-root orphan refusal precedes all queries/prompts. |
| §7 module responsibility mapping `1506-1538` | Update `state`/`app`/`cliargs`/`errs` roles as needed; add rows for `internal/orphan` (new pure), `internal/orphanacq` (new bounded read-only acquisition), `internal/pacparse` (additive strict `-Qii`/`-Slq` parsers), `internal/pacman/limited_runner.go` (`LimitedExecRunner`), `internal/plannerbridge` (additive selection/context/digest fields), and `internal/app/orphans.go` (orchestration/strict config seam); keep helper/`backend` mapping unchanged; state `internal/officialsearch` is unchanged and `internal/orphans` does not exist; state no new logging dependency/change. |
| §8 threat-to-mitigation table `1539-1575` | Add a threat row for unsafe orphan selection/removal (corrupt/unknown reason, self-dependency blocker, explicit/`--keep`/HoldPkg bypass, optional/foreign over-removal, provider/`provides` misclassification, zero-repo/empty-sync all-foreign failure, stale sync/plan drift, dangerous flags, `.pacsave` loss, DB reason rewrite, euid/root/alternate-root bypass, config path seam) with concrete mitigations, affected modules, and test IDs; cross-reference existing T-04/T-20/T-21/T-25 where applicable. |
| §9 required security tests `1576-1631` | Add ST row(s) for the v0.5 orphan safety matrix referencing `orphans-test-v0.5.md` and appendix §8; update ST-01/ST-03/helper/euid rows to assert helper grammar and euid behavior unchanged/refused for every `remove --orphans` invocation including dry-run; assert no sync refresh/DB write, strict config/preflight, zero-repo/empty-sync fail-closed, no production config seam, and no new log fields/events/names; package ownership exact (`internal/orphan`, `internal/orphanacq`, etc.; no `internal/orphans`). |
| §10 open decisions/limitations `1632-1821` | Add v0.5 orphan limitations from appendix §0.3 and implementation: research baseline pacman 7.1.0/libalpm 16, no live transaction/root verification, stale/missing sync DB ambiguity, foreign != AUR, no persisted requested/keep set (`--keep` per-invocation only), freshness inferred from existing sync-DB mtimes only/advisory, future unsupported ALPM marker/DB versions fail `local_db_unavailable`, no `pacman -D` rewrite, no recursive/no-save/nosave/rollback, no native arm64 runtime required; update “current implementation target” wording in the narrowed v0.3/euid notes to include v0.5; preserve v0.4 logging limitations. |
| §11 supersedes/deviations `1822-1852` | Add resolution row(s) for `remove-orphans.md` research proposals: adopted v0.5 subset (protected-root closure, foreign/optional opt-ins, `--keep` per-invocation, exact target list, unchanged helper, strict config/preflight) and unimplemented/deferred/forbidden (`-Rs` expansion, `-Rns`/`--nosave`, `-Rc`, `--print` dependency, `pacman -D`, automatic sync refresh, durable requested state, direct desc parsing/alternate roots). **Add explicit orphan-only v0.5 supersession row/paragraph:** for `remove --orphans` only, v0.5 supersedes prior euid-0 dry-run read-only admission and `--root` wording: every executed orphan invocation including `--dry-run` refuses euid `0` with `policy.root_execution_denied` (exit `5`, details exactly `{"command":"remove"}`); `--root` with `--orphans` is `usage.unsupported_flag` (exit `2` at applicability); alternate/root config is `policy.root_override_denied` (exit `5`, details exactly `{"operation":"remove","reason":"alternate_root_unsupported"}`). Ordinary commands keep prior rules. Keep existing research supersessions intact. |

## 7. Research status header and transaction-planner update

### 7.1 `docs/research/remove-orphans.md`

- Update only line `3` (`**Status:** ...`). Replace the v0.2 status sentence with
  a v0.5 status statement: v0.5.0 implements the narrowed unprivileged
  `remove --orphans` surface with `--include-foreign`, `--include-optional`,
  and `--keep`, per the new v0.5 design documents and normative
  [`../design/orphans-audit-resolutions-v0.5.md`](../design/orphans-audit-resolutions-v0.5.md)
  appendix; list any research proposals not implemented (e.g.
  `--nosave`/recursive/`pacman -D`/live transaction verification/durable
  requested set/direct local-desc parsing) and link `../usage.md`,
  `../design/orphans-cli-v0.5.md`,
  `../design/orphans-architecture-v0.5.md`,
  `../design/orphans-test-v0.5.md`,
  `../design/orphans-audit-resolutions-v0.5.md`, and `../../CHANGELOG.md`.
- Preserve lines `4-381` (scope, date, method, verified pacman evidence,
  recommendations, algorithm, invariants, fixture table R-01..R-21, sources)
  **byte-for-byte**. Do not rewrite historical recommendations/evidence or
  adjust citations/dates. This is the only permitted change to any research
  file body in v0.5 documentation migration.
- Keep wording honest: research remains the baseline; implementation details
  are owned by the new v0.5 docs and appendix.

### 7.2 `docs/design/transaction-planner.md` status (unconditional)

This document is a historical planning/design proposal with a status header at
lines `1-30`. The v0.5 update is **unconditional** (not conditional on
extending `internal/planner`):

- Update only the status header lines `1-30` to record that v0.5 orphan
  planning uses additive `internal/plannerbridge` selection/request/context/
  install adapter fields, digest binding, and resolve branch (with new
  `omitempty` fields appended at the end; existing ordinary canonical bytes/
  digests unchanged and orphan digest domain-separated); orphan algorithm/
  acquisition lives in `internal/orphan` and `internal/orphanacq`;
  `--recursive`/`--no-save` remain deferred/unknown; the fixed helper is
  unchanged; logging schema/events are unchanged; and historical v0.2/v0.3/
  v0.4 text and the document body remain preserved. Link
  `orphans-architecture-v0.5.md` and the normative appendix.
- Leave the body unchanged unless the implementation later proves a specific
  body statement false; do not claim planner changes that are not implemented
  and do not make this update conditional on extending `internal/planner`.

## 8. README.md migration checklist

| Current section / lines | Required v0.5.0 edits |
| --- | --- |
| Intro/status/current docs `1-24` | Change current version to **v0.5.0** and summarize `remove --orphans` with options, unchanged helper/logging schema; point current release notes to `docs/release/v0.5.0.md`; keep historical release links v0.4/v0.3/v0.2/v0.1; update “implemented in v0.4” wording to v0.5 where current; link all v0.5 docs including normative appendix; keep no-test-claim disclaimer. |
| Supported surface `25-47` | Rename heading/table to v0.5 supported surface; update official mutations row `:31` with `remove --orphans` and options/protections; update structured logging row `:40` to include successful real non-empty `remove --orphans` unchanged four events/schema and eligibility boundary; adjust docs link `:43-46` to include appendix. |
| Safety posture `48-158` | Keep helper boundary `:58-66` stating unchanged in v0.5; update interactive mutations `:67-73` and plan revalidation `:74-80` for orphan preview/confirm/digest/domain separation/zero-protected header; add orphan-specific safety bullet (explicit/unknown/`--keep`/HoldPkg protected; foreign/optional default protected; all satisfiers; self-dependency/unknown-reason blockers; no sync refresh/DB reason rewrite/dangerous flags; strict `LoadStrict`/preflight/fail-closed zero-repo/empty-sync; euid-0 refusal for every orphan invocation including dry-run with no root read-only admission; `--root` rejected and alternate root denied; exact target list to unchanged helper; `.pacsave` preserved); update logging bullet `:103-117` eligibility/schema unchanged and pre-boundary no artifacts; update fail-closed `:139-149` for missing/unsafe local dir (`local_db_unavailable`), missing/malformed/unsafe marker (`local_db_version_invalid`), missing sync dir/configured repo DB/zero-repo (`sync_repository_missing`), symlink/non-regular/empty sync DB/empty-invalid-sync (`sync_db_unavailable`), preflight `EACCES`/`EPERM` (`orphan_preflight_permission`), strict config syntax (`config.syntax`) vs missing/unreadable loader (`config.unreadable`); update cache/no-config-keys `:150-157` to state no new v0.5 config keys/env/store and no production config path seam. |
| Build/test `159-195` | Update CI statement `:176` to `PSCKU_VERSION=0.5.0` and assertions `0.5.0`; update compiled default/fallback/build examples `:179-191` to `0.5.0`, `0.5.0-dev`, tag `v0.5.0`, `PSCKU_VERSION=0.5.0`; keep “no verification results claimed”. |
| Installation layout/admin policy `196-231` | Keep helper path/mode/sudoers/rootfs layout unchanged; explicitly note v0.5 introduces no helper/install-layout change and no production config path seam; retain logging path note. |
| v0.4 limitations `232-375` | Rename heading to v0.5 limitations at a glance; add orphan limitations at top (or dedicated bullet): default protections/opt-in scope, `--keep` per-invocation/no durable requested set, no recursive/no-save/nosave, no `pacman -D`/DB rewrite, no sync refresh, stale sync DB ambiguity, freshness mtime-only advisory, future unsupported ALPM/pacman DB fails `local_db_unavailable`, self-dependency/unknown-reason blockers, no live transaction guarantee, `.pacsave` preservation, no native arm64 runtime requirement; update logging limitations `:269-294` to include eligible real non-empty `remove --orphans` with unchanged schema and no names/keep/foreign/optional logged; keep v0.4 logs/cache/AUR/sandbox/root/rollback limitations with version wording corrected. |
| Documentation `376-416` | Add links to `docs/design/orphans-cli-v0.5.md`, `orphans-architecture-v0.5.md`, `orphans-test-v0.5.md`, and the normative `orphans-audit-resolutions-v0.5.md` appendix; update current release link to `docs/release/v0.5.0.md`; update CHANGELOG description current line to v0.5.0; preserve historical v0.4/v0.3/v0.2/v0.1 release links and v0.4 logging contract links (mark as v0.4/historical/unchanged); link updated remove-orphans research status. |

## 9. Historical files that must remain unchanged

Do not edit these files/content during the v0.5 migration (byte-identical
except the one explicitly named status line):

- Release notes: `docs/release/v0.1.0.md`, `docs/release/v0.2.0.md`,
  `docs/release/v0.3.0.md`, `docs/release/v0.4.0.md`.
- v0.3 design/audit contracts:
  `docs/design/cache-offline-v0.3.md`,
  `docs/design/cache-cli-test-v0.3.md`,
  `docs/design/cache-audit-resolutions.md`.
- v0.4 logging contracts:
  `docs/design/logs-cli-v0.4.md`,
  `docs/design/logging-integration-v0.4.md`,
  `docs/design/logging-architecture-v0.4.md`,
  `docs/design/logging-audit-resolutions-v0.4.md`,
  `docs/design/logging-test-v0.4.md`.
- Historical design/research bodies: `docs/design/transaction-planner.md` body
  is unchanged (only its status header is updated unconditionally per
  Section 7.2); all historical research bodies are unchanged. Only line `3`
  of `docs/research/remove-orphans.md` changes per Section 7.1; do not modify
  its lines `4-381`, historical recommendations, citations, dates, or fixture
  tables, and preserve `docs/research/cli-ux.md` and
  `docs/research/logging-privacy.md` references to earlier versions.
- `CHANGELOG.md` existing sections `## [0.4.0]` (current lines `10-257`),
  `## [0.3.0]` (`258-588`), `## [0.2.0]` (`589-755`), and
  `## [0.1.0]` (`756-...`) remain byte-unchanged; only the top pointer
  lines `1-8` and insertion of the new `## [0.5.0]` section above
  `## [0.4.0]` change.
- Historical v0.4/v0.3/v0.2 compatibility test intent and fixture values
  listed in Section 3.2; do not mass-replace `0.4.0` in tests/docs, and keep
  the corrected `internal/app/external_v02_contract_test.go` `0.4-1`
  fixtures unchanged.
- Existing code/helper boundary, `go.mod`, `Makefile`,
  `docs/design/*-v0.3.md`, `docs/design/*-v0.4.md`, and existing v0.1/v0.2/
  v0.3/v0.4 release artifacts are not modified unless required by the
  implementation itself; documentation migration must not rewrite historical
  behavior claims. `internal/officialsearch` is not modified and
  `internal/orphans` must not exist.

## 10. CHANGELOG.md [0.5.0] structure and procedure

### 10.1 Header and placement

- Update `CHANGELOG.md:3-8` so the current release notes link points to
  `docs/release/v0.5.0.md` and historical links list `v0.4.0.md`,
  `v0.3.0.md`, `v0.2.0.md`, `v0.1.0.md`.
- Insert `## [0.5.0]` immediately above `## [0.4.0]` (current line `10`).
  Leave `## [0.4.0]` and older sections unchanged.

### 10.2 Required section structure

Follow the v0.4 entry style, using only sections that apply:

```markdown
## [0.5.0]

<Scope paragraph: adds `remove --orphans` with `--include-foreign`,
`--include-optional`, and `--keep` (zero operands, per-invocation keep);
euid-0 refusal including dry-run; `--root` rejection and alternate-root
denial; strict read-only `-Qii`/`-Slq` acquisition and preflight; no helper
changes; no logging schema change; version/build metadata bumped to `0.5.0`;
existing commands/formats compatible; normative links to orphans-cli/
architecture/test-v0.5 and the normative orphans-audit-resolutions-v0.5
appendix; release notes link.>

### Components

- **Orphan detection/removal engine** (`internal/orphan` pure;
  `internal/orphanacq` bounded acquisition; `internal/pacparse` additive;
  `internal/pacman/limited_runner.go` new bounded runner;
  `internal/plannerbridge` additive; `internal/app/orphans.go` wiring;
  `internal/cliargs`/`internal/app` extended; `internal/officialsearch`
  unchanged and `internal/orphans` does not exist):
  exact `-Qii --color never`/`-Slq --color never` vectors, strict
  `pacmanconf.LoadStrict`/preflight, parser field/caps/reason/backup rules,
  pure graph/protection/deterministic ordering, protected roots
  (explicit/unknown/`--keep`/HoldPkg), foreign/optional defaults and opt-ins,
  self-dependency/unknown-reason blockers, fixed caps, failures.
- **Remove CLI and options** (`internal/cliargs`, `internal/app`,
  `internal/errs`, extended): exact zero-operand synopsis/options/keep raw
  caps/dedup, validation order, human/JSON output shapes (dry-run keeps
  `plan_digest`+`freshness`; completed has neither `freshness` nor top-level
  `plan_digest`; both add optional `orphans`), exact warning order/messages
  and `pscku: warning: <message> [<code>]` stderr format, freshness rules,
  TTY/yes/plan-digest/offline/euid/root/alternate-root gates, HoldPkg/
  `.pacsave`/helper boundary unchanged.
- **Unchanged helper and logging boundaries:** explicitly state no helper
  grammar/wire/audit changes and no logging schema/event/field/`MaxAttributes`
  changes; successful real non-empty `remove --orphans` emits only the
  existing four events with operation `remove`, backend `pacman`, and exact
  final operand `target_count` (never names); no new config keys/env
  vars/switches/durable requested-keep store.
- **Version/build metadata** (`internal/buildinfo`,
  `scripts/build-release.sh`, `.github/workflows/ci.yml`): compiled default
  `0.5.0`, script fallback `0.5.0-dev`, CI `PSCKU_VERSION=0.5.0` assertions.
- **Documentation** (`README.md`, `docs/usage.md`, `docs/design/*-v0.5.md`,
  `docs/design/orphans-audit-resolutions-v0.5.md`,
  `docs/design/cli-contract.md`, `docs/design/security-model.md`,
  `docs/design/transaction-planner.md`, `docs/research/remove-orphans.md`,
  `docs/release/v0.5.0.md`): list changed docs and preserved historical
  release notes; record that all four v0.5 planning docs were revised to the
  appendix.

### Behavior change

- Describe new `remove --orphans` behavior and option effects exactly as
  implemented/normatively contracted: zero operands, default protections and
  reason tokens, opt-ins and warnings, HoldPkg default-No, `.pacsave`, no
  `--recursive`/`--no-save`/`--nosave`/`--noconfirm`, no sync refresh, no
  `%REASON%` rewrite, euid-0 refusal including dry-run, `--root` rejection,
  alternate-root denial, exact output/freshness/digest/revalidation shapes,
  logging eligibility/boundary unchanged, and existing named-target remove
  unchanged.

### Additive error codes and schema

- Document the exact CLI error rows and details added/updated by v0.5:
  `policy.root_execution_denied` (`5`, details exactly
  `{"command":"remove"}`) and `policy.root_override_denied` (`5`, details
  exactly `{"operation":"remove","reason":"alternate_root_unsupported"}`);
  `config.syntax` cases (strict parse/validation: non-absolute DBPath,
  empty/missing Architecture, invalid/unsupported/over-limit HoldPkg) and
  `config.unreadable` (missing/unreadable host pacman config or loader I/O
  failure, reason `pacman_config_unreadable`); `policy.refused` reasons
  (`installed_metadata_invalid`, `installed_reason_unknown`,
  `dependency_preservation_failed`, `graph_limit_exceeded`,
  `target_limit_exceeded`); `plan.stale` reasons (`plan_digest_mismatch`,
  `revalidation_failed`, `plan_context_drift`); acquisition mappings
  (`-Qii` failure/missing local dir/unsupported valid marker-DB version ->
  `source.unavailable` `local_db_unavailable`; `-Slq` failure/symlink-non-regular-
  empty sync DB/empty-invalid sync output -> `sync_db_unavailable`;
  missing/malformed/unsafe marker -> `local_db_version_invalid`; missing sync
  dir/missing configured repo DB/zero configured repos ->
  `sync_repository_missing`; preflight `EACCES`/`EPERM` ->
  `environment.permission` reason `orphan_preflight_permission`;
  `environment.missing_tool`; `cancelled`; clean-stderr malformed query output ->
  `policy.refused` `installed_metadata_invalid`).
  State existing error families/exit statuses remain unchanged and list any
  additive codes only if the implementation actually adds them.
- Explicitly state logging schema is unchanged: `schema_version:"1"`,
  `redaction_version:"1"`, no new events, no new fields, `MaxAttributes`
  unchanged; no new config/env/logging switch.

### Compatibility notes

- Helper/audit sink unchanged; existing v0.4/v0.3/v0.2/v0.1 commands/options/
  JSON envelope/exit statuses/storage formats/release notes remain compatible;
  no new `pscku.config.v1` keys/env vars/durable state; historical release
  notes remain in `docs/release/v0.4.0.md` and earlier.

### Verification observed on code commit `<full-sha>`

<Only fill after actually running; see 10.3. Include date, platform, Go
version, `PSCKU_VERSION=0.5.0` where noted, exact commands and observed
outcomes, revised package list/count from actual output, arm64 cross-build
result, build/SHA256SUMS/checksum/version/JSON results, markdown
link/anchor check count, final annotated tag/clean tagged-tree verification
observations, and unverified boundaries. Link to docs/release/v0.5.0.md for
full table, unverified boundaries, and limitations. Never claim deterministic
reproducibility beyond observed checksum/script output.>

### Known limitations

- Orphan-specific limitations and retained v0.4/v0.3 limitations, written
  honestly from the final design/implementation, including appendix §0.3
  non-blocking follow-ups: no persisted requested/keep set (`--keep`
  per-invocation only), no native arm64 runtime requirement, freshness
  inferred from sync-DB mtimes only/advisory, and future unsupported ALPM
  marker/DB versions failing `local_db_unavailable`.
```

### 10.3 Verification-recording procedure

1. Do not populate any verification section until the corresponding commands
   have actually been run and their exact output captured.
2. Record code commit full SHA, date, OS/architecture, Go toolchain version,
   and whether `PSCKU_VERSION=0.5.0` was set or omitted.
3. Record each command and observed result, including: `make test`,
   `go vet ./...`, `make fmt-check`, `go test -race -count=1 ./...`, arm64
   `CGO_ENABLED=0` cross-builds (cross-build only, no native runtime claim),
   `env PSCKU_VERSION=0.5.0 make build` or `env -u PSCKU_VERSION make release`,
   `cat dist/SHA256SUMS`, `cd dist && sha256sum -c SHA256SUMS`,
   `./dist/pscku --version`, and `./dist/pscku --json version` (plus the
   revised orphan-specific test commands from `orphans-test-v0.5.md`/Section
   3, using package names `internal/orphan`, `internal/orphanacq`,
   `internal/pacparse`, `internal/pacman`, `internal/plannerbridge`,
   `internal/cliargs`, `internal/app`, `internal/e2e`, and in-process app E2E
   with built-binary limited coverage). Use actual package counts and exact
   version strings; never copy v0.4 numbers.
4. Record markdown relative-link/anchor check count and errors only after
   running the check over the exact changed docs list, including the
   normative appendix and all four v0.5 planning docs.
5. Separate code-commit verification from final tagged-tree verification and
   list anything not re-run after a docs-only commit/tag move; record the
   final clean tagged-tree target and observed checksum/version/JSON results.
6. Link to `docs/release/v0.5.0.md` and keep the “What was not verified here”
   boundaries consistent with the release notes.

## 11. Release checklist and tagged-tree procedure

### 11.1 Pre-tag preflight

1. Complete all implementation, new v0.5 design docs (including normative
   `orphans-audit-resolutions-v0.5.md`), README/usage/cli-contract/
   security-model/transaction-planner/research status updates, CHANGELOG
   `[0.5.0]`, and `docs/release/v0.5.0.md` draft before tagging.
2. Verify only intended files changed; confirm historical files in Section 9
   are unchanged; confirm `go.mod`, helper code, and logging schema/events are
   unchanged by v0.5 scope; confirm `internal/officialsearch` is unchanged and
   `internal/orphans` does not exist; confirm no production config-path
   override seam was added.
3. Audit version literals: current `0.5.0`/`0.5.0-dev` in code/script/CI/current
   docs/tests; historical `0.4.0`/older strings in historical docs/fixtures
   remain intentionally; corrected `internal/app/external_v02_contract_test.go`
   `0.4-1` fixture unchanged.
4. Run local checks from the pre-tag tree and record only observed results:
   `make fmt-check`, `make vet`, `make test`,
   `go test -race -count=1 ./...`, `make release`,
   `env PSCKU_VERSION=0.5.0 make build`, and revised orphan-specific test
   commands from `orphans-test-v0.5.md`/Section 3 (including in-process app
   E2E and built-binary limited coverage). Do not add a success claim if a
   command was not run or failed.
5. Run the markdown relative-link/anchor check over all changed docs
   (`README.md`, `CHANGELOG.md`, `docs/usage.md`,
   `docs/design/cli-contract.md`, `docs/design/security-model.md`,
   `docs/design/transaction-planner.md`, `docs/research/remove-orphans.md`,
   all new `docs/design/orphans-*-v0.5.md` including the normative
   `docs/design/orphans-audit-resolutions-v0.5.md`,
   `docs/design/orphans-release-v0.5.md`, and `docs/release/v0.5.0.md`) using
   a deterministic link/anchor checker; fix broken relative links/anchors
   (including the renamed `#security-guarantees-and-v05-limitations` anchor,
   links to all four v0.5 design docs incl appendix, and historical links),
   then rerun and record the observed count/result. Ensure links resolve on
   main/at the final commit and no link points to a nonexistent file or
   optional appendix.
6. Ensure working tree is clean and generated `dist/` is not tracked; never
   commit build artifacts or credentials.

### 11.2 Annotated tag and clean tagged-tree verification

1. Create an **annotated, unsigned** local tag on the verified release commit:
   `git tag -a v0.5.0 -m "pscku v0.5.0" <release-commit>`.
   Do not use `-s` (no signing), and do not push tags.
2. Confirm tag object/target with `git cat-file -t v0.5.0` (must be `tag`) and
   `git show --no-patch --decorate v0.5.0`; confirm tree is clean
   (`git status --porcelain` empty) and `git describe --tags --match 'v[0-9]*'
   --dirty` resolves to `v0.5.0` (not `-dirty`).
3. On the clean tagged tree, without `PSCKU_VERSION` override, run:
   - `env -u PSCKU_VERSION make release` — this runs `make test vet fmt-check
     build` and `cd dist && sha256sum -c SHA256SUMS`; record observed exit/
     package count/build line/checksum results.
   - `cat dist/SHA256SUMS` and `cd dist && sha256sum -c SHA256SUMS`; record
     actual digests and `OK` lines only if observed.
   - `./dist/pscku --version` — must report `pscku 0.5.0` from tag `v0.5.0`
     (with commit/build metadata as emitted by the script; record exact line).
   - `./dist/pscku --json version` — must emit exactly one
     `pscku.output.v1` envelope line with `data.name` `pscku` and
     `data.version` `0.5.0`.
   - `make test`, `go test -race -count=1 ./...`, `go vet ./...`,
     `make fmt-check` on the tagged tree if not already covered by `make
     release`; record separately.
   - Linux/arm64 cross-builds with `CGO_ENABLED=0` (if run; state no native
     arm64 runtime execution). Orphan-specific checks/tests from
     `orphans-test-v0.5.md`/Section 3 (in-process app E2E; built-binary
     limited coverage; no host config access).
4. Record the clean-tree status, tag target, and exact observed outputs. Never
   claim deterministic reproducibility beyond observed checksums/script
   behavior. Record unverified boundaries honestly.

### 11.3 Final docs commit/tag handling

- After recording observed verification in `CHANGELOG.md` and
  `docs/release/v0.5.0.md`, commit those docs changes. If the tag must include
  the final docs commit (as v0.4 did), move the local annotated tag to the
  final docs commit: `git tag -f -a v0.5.0 -m "pscku v0.5.0"
  <final-docs-commit>`; never force-push any remote and never publish/sign.
- Re-run on the final clean tagged tree: confirm clean status (`git status
  --porcelain` empty), `git describe --tags --match 'v[0-9]*' --dirty` ==
  `v0.5.0`, `git cat-file -t v0.5.0` == `tag`, `env -u PSCKU_VERSION make
  release`, verify `dist/SHA256SUMS` with `cd dist && sha256sum -c
  SHA256SUMS`, `./dist/pscku --version`, and `./dist/pscku --json version`;
  record the final tag target commit, actual observed digests/version/JSON,
  and which checks were re-run versus not re-run after the docs-only commit.
  Ensure the release notes record the final tag target and the honest boundary
  (for example, if race/arm64/smoke were not re-run after moving the tag, say
  so). Because build metadata embeds HEAD commit SHA/date, the final docs
  commit SHA and binaries rebuilt from it cannot be embedded in the same
  tagged file (self-reference); record those authoritative final values
  externally (`git rev-parse 'v0.5.0^{}'`, clean-tagged release output,
  `dist/SHA256SUMS`) and label code-commit/scratch-tag observations as such.
- Do not amend or rewrite historical release tags; do not push, publish,
  deploy, sign, or read credentials. No GitHub release/PR is created by this
  procedure.

### 11.4 Markdown relative-link/anchor verification

- Check every relative markdown link and heading anchor in the changed docs
  listed in 11.1 step 5. Verify renamed headings and TOC/anchor links
  (especially `README.md` Documentation links, `docs/usage.md` Contents and
  links to release notes/design docs/appendix, `CHANGELOG.md` header/current
  pointers, `docs/design/cli-contract.md` and `security-model.md` new document
  links, `docs/research/remove-orphans.md` status links including
  `../design/orphans-audit-resolutions-v0.5.md`, and `docs/release/v0.5.0.md`
  links to `../usage.md`, `../../CHANGELOG.md`, and design docs/appendix).
- Ensure links resolve on main (no links to nonexistent files or a nonexistent
  release-notes path, and the appendix is treated as existing/normative rather
  than optional). Record only the observed link/anchor count and error count in the
  verification sections; do not write “0 errors” unless the check actually
  returned that result.

## 12. `docs/release/v0.5.0.md` structure and required verification content

Follow `docs/release/v0.4.0.md` formatting:

1. Title and metadata:
   `# pscku v0.5.0 release notes`, `Release line: **v0.5.0**`,
   `Date: **<actual release date>**`.
2. Intro paragraph: scope summary (`remove --orphans` with options; unchanged
   helper and logging schema; version/build metadata `0.5.0`; compatibility
   with v0.4/v0.3; normative links to new v0.5 design docs including the
   normative audit-resolution appendix; links to usage, CHANGELOG, and
   historical release notes v0.4.0/v0.3.0/v0.2.0/v0.1.0). State that all four
   v0.5 planning docs were revised to match the appendix.
3. `## What is in v0.5.0`:
   - Version and build metadata bullet (`0.5.0`, `0.5.0-dev`, CI `0.5.0`,
     local-only build/release, no push/publish/sign/credentials).
   - Orphan planning/detection engine and package/API summary from the
     architecture doc/appendix: `internal/orphan` pure,
     `internal/orphanacq` bounded acquisition, `internal/pacparse` additive
     strict `-Qii`/`-Slq` parsers, `internal/pacman/limited_runner.go`
     `LimitedExecRunner`, `internal/plannerbridge` additive selection/context/
     digest, `internal/app/orphans.go` wiring, `internal/cliargs`/`internal/app`
     changes; `internal/officialsearch` unchanged and `internal/orphans` does
     not exist; exact `-Qii --color never`/`-Slq --color never` vectors,
     strict `pacmanconf.LoadStrict`, preflight, fixed caps/blockers.
   - Remove CLI/options/output/error summary from CLI doc/appendix: zero
     operands, protected roots (explicit/unknown/`--keep`/HoldPkg), foreign/
     optional defaults and opt-ins and exact warning order/messages/stderr
     format, self-dependency/unknown-reason blockers, HoldPkg default-No,
     `.pacsave`, exact dry-run vs completed shapes (completed no `freshness`/
     top-level `plan_digest`; dry-run keeps both and adds `freshness` with
     mtime-only staleness), domain-separated plan digest/revalidation reasons,
     TTY/yes/offline/euid/root/alternate-root behavior (euid-0 refused
     including dry-run; `--root` rejected; alternate root denied), exact
     target list through unchanged helper, no sync refresh/DB rewrite/
     dangerous flags, no-op two-line text/no prompt/no logs.
   - Explicit unchanged boundaries: helper grammar/audit, logging
     schema/events/fields/`MaxAttributes` and eligibility integration,
     existing v0.4/v0.3 commands/formats, no new config/env/store/key.
   - Documentation bullet including all four v0.5 docs/appendix and preserved
     historical release notes.
4. `## Build and installation notes`:
   - Exact build/test commands (`make test`, `make vet`, `make fmt-check`,
     `make build`, `make release`, `make clean`).
   - Release script metadata variables/fallback (`PSCKU_VERSION`,
     `PSCKU_COMMIT`, `PSCKU_BUILD_DATE`/`SOURCE_DATE_EPOCH`, `git describe`,
     `0.5.0-dev` fallback, no push/publish/deploy/sign/credentials).
   - Version metadata note (compiled default `0.5.0` vs script-injected
     tag/fallback; `PSCKU_VERSION=0.5.0` example).
   - Unchanged administrator layout/helper/buildroot/sudoers notes and logs
     path note; `make` does not install/provision; no production config-path
     override seam.
5. `## Verification observed for this release`:
   - State commit full SHA, date, platform, Go version, `PSCKU_VERSION=0.5.0`
     where noted, module baseline `go 1.23` stdlib-only, CI Go `1.23.x`.
   - Observed command/result table (same categories as v0.4: fmt/vet/test/
     race/arm64 cross-builds/build/SHA256SUMS/checksum/version/JSON plus
     revised orphan-specific checks/tests and isolated smoke if run).
   - Relative-link/anchor check paragraph with observed count/errors.
6. `### Final tagged-tree verification`:
   - Clean tagged tree, annotated unsigned local tag target commit, no
     `PSCKU_VERSION` override, observed `env -u PSCKU_VERSION make release`,
     test/race/vet/fmt results, build line, `dist/SHA256SUMS` verification
     results, version/JSON output, arm64/smoke status, and final docs commit/
     tag target handling (including what was not re-run after a docs-only
     move).
   - State observed code-commit/scratch-tag results as such (not final docs-tag
     artifact values) and explain the self-reference resolution: final docs
     commit is the tag target, while authoritative final SHA/checksum values are
     recorded externally from `git rev-parse 'v0.5.0^{}'`, clean-tagged release
     output, and `dist/SHA256SUMS`.
   - State no reproducibility claim beyond observed checksum/script output.
7. `### What was not verified here`:
   - No live pacman transaction, real root/`sudo`/helper/pacman/makepkg/
     `gpg`/`bwrap` host mutation or real local DB mutation; no live AUR/
     network/HTTP/TLS context or real Git fetch; no native arm64 runtime; no
     actual local Go 1.23 toolchain run unless run; no live host config/DB
     access; no push/publish/deploy/signing; no credentials read. Adjust only
     to match what was actually unverified.
8. `## Known limitations in v0.5.0`:
   - Orphan-specific limitations (including appendix §0.3 non-blocking
     follow-ups: no persisted requested/keep set and `--keep` per-invocation
     only; freshness inferred from sync-DB mtimes only/advisory; future
     unsupported ALPM marker/DB versions fail `local_db_unavailable`; no
     native arm64 runtime requirement; plus self-dependency/unknown-reason
     blockers, target caps fail closed, foreign != AUR, no sync refresh/
     `pacman -D`/recursive/no-save/nosave/rollback) and retained v0.4/v0.3
     limitations (cache/AUR/sandbox/build rootfs/logs/locks/no rollback/no
     installation automation/no network deployment). Keep all honest and
     consistent with README/usage/security-model.

## 13. Acceptance criteria for the migration

- Every file/section in Sections 1-12 is either updated as specified or
  explicitly recorded as unchanged with justification from implementation.
- All four v0.5 planning/design docs exist and conform to the normative
  `orphans-audit-resolutions-v0.5.md` appendix; it is linked as the normative
  resolution record (not optional/nonexistent) from this plan, README, usage,
  release notes, and CHANGELOG; historical v0.1-v0.4 release notes, historical
  design/log/research bodies, older CHANGELOG entries, and `docs/research/
  remove-orphans.md` lines `4-381` remain unchanged (only line `3` status
  header changes).
- Fixed package names are used throughout: `internal/orphan`,
  `internal/orphanacq`, `internal/pacparse`, `internal/pacman/
  limited_runner.go`, `internal/plannerbridge`, `internal/app/orphans.go`,
  `internal/cliargs`, `internal/app`; `internal/officialsearch` is explicitly
  not modified; no package or test path uses `internal/orphans`; the
  corrected existing path `internal/app/external_v02_contract_test.go:941,958`
  is used with `0.4-1` fixture version preserved, and no nonexistent e2e
  external-contract path is referenced.
- Acquisition/config/test requirements use exact `pacman -Qii --color never`
  then `pacman -Slq --color never` vectors, strict `pacmanconf.LoadStrict`,
  read-only preflight, no production config-path override seam, and
  in-process app E2E for success/orphan journeys with built-binary E2E
  limited to help/version, pure usage/grammar errors, and refusals requiring
  no host config access; exact warning stderr format/order/messages, error
  rows/details/reasons, caps, output shapes (dry-run vs completed), freshness,
  digest membership/domain separation, and revalidation reasons are
  documented consistently.
- `security-model.md` explicitly records the orphan-only v0.5 supersession of
  prior euid-0 dry-run read-only admission and `--root` wording (every
  executed orphan invocation including dry-run refuses euid `0` with
  `policy.root_execution_denied`; `--root` with `--orphans` is
  `usage.unsupported_flag`; alternate/root config is
  `policy.root_override_denied`), while ordinary commands keep prior rules.
- `transaction-planner.md` status-header update is unconditional, recording
  additive `plannerbridge` selection/context/digest fields, deferred
  `--recursive`/`--no-save`, unchanged helper, and preserved historical body.
- Version metadata is `0.5.0` compiled default, `0.5.0-dev` release-script
  fallback, and CI asserts `0.5.0`; version-sensitive test checklist includes
  corrected path and new packages/tests, while intentional fixtures stay
  unchanged; checklist uses revised package names/commands and records only
  observed results.
- Final annotated unsigned local tag/tree verification procedure records
  clean-tree observations, `env -u PSCKU_VERSION make release`, `dist/
  SHA256SUMS` checksum verification, `./dist/pscku --version`, and
  `./dist/pscku --json version`, final docs commit/tag handling, what was
  re-run versus not re-run, and unverified boundaries without a
  reproducibility claim beyond observed output.
- Markdown relative links/anchors in the changed docs resolve on main/the
  final commit; no stale optional-appendix or self-referential task-scope
  wording remains; `remove --orphans` docs accurately describe implemented
  behavior without claiming helper changes, logging schema changes, live
  verification, or unsupported flags; historical files in Section 9 remain
  unchanged.
- CHANGELOG `[0.5.0]`, release notes, annotated tag `v0.5.0`, clean tagged-
  tree build/checksum/version/JSON verification, final docs commit/tag
  handling, and link/anchor check procedure are all recorded using only
  actually observed results.
- No push, publish, deploy, signing, or credential access is performed.
