# pscku security model

**Status:** Security requirements reference for pscku, dated 2026-12-20, with
the **v0.5.0** implementation target current in this repository. The narrowed
**v0.4.0** and **v0.3.0** implementations and historical notes remain preserved
below. v0.5.0 adds the unprivileged `remove --orphans` mode (zero operands,
`--include-foreign`, `--include-optional`, per-invocation `--keep`), strict
read-only host pacman config/preflight and exact `pacman -Qii --color never`
then `pacman -Slq --color never` acquisition, protected-root/default
foreign-optional protection, euid-0 refusal for every executed orphan invocation
including dry-run, `--root` rejection and alternate-root denial, fail-closed
blockers, unchanged fixed helper, and unchanged v0.4 logging schema/events.
v0.4.0 adds the unprivileged `logs status|show|purge` lifecycle and default-on
best-effort structured logging for eligible real mutating operations, with
additive runtime code `logs.corrupt` (exit `1`) and no change to existing v0.3
commands, config schema, or log schema/redaction versions (`"1"`). Normative
v0.4 logging behavior is owned by
[`logs-cli-v0.4.md`](logs-cli-v0.4.md),
[`logging-integration-v0.4.md`](logging-integration-v0.4.md),
[`logging-architecture-v0.4.md`](logging-architecture-v0.4.md),
[`logging-audit-resolutions-v0.4.md`](logging-audit-resolutions-v0.4.md), and
[`logging-test-v0.4.md`](logging-test-v0.4.md); CLI grammar/status and
privacy research status are aligned in [`cli-contract.md`](cli-contract.md) and
[`../research/logging-privacy.md`](../research/logging-privacy.md). The security
test inventory below remains a requirements checklist (not a report of executed
verification); `README.md`, `docs/usage.md`, and release notes define
implemented scope, and no test-pass claim is inferred from this status header.
The v0.3 cache/AUR/offline matrix remains described in
[`cache-offline-v0.3.md`](cache-offline-v0.3.md),
[`cache-cli-test-v0.3.md`](cache-cli-test-v0.3.md), and the authoritative
[`cache-audit-resolutions.md`](cache-audit-resolutions.md). Additive v0.3
deviations/limitations to note here: AUR `search`/`info` metadata uses a
disposable advisory normalized snapshot cache with fixed 300 s online TTL,
60 s deferred touch interval, 256 MiB class cap, 8 MiB entry (record+blob) cap,
16 KiB entry-record cap, 10,000-entry/16-depth lifecycle scan, 1 GiB verify
read budget, and 256 verify findings (no new config keys); online transport-only
failure may fall back to an existing valid stale entry, while offline replay of
valid cached entries is read-only zero-write and missing/corrupt entries fail
`offline.metadata_unavailable`; euid-0 online AUR metadata runs in
no-cache-write mode; `cache status`/`cache verify` never read config/registry/
state or create cache/state/lock files, and `cache verify` validates top-level
metadata of `workspaces/`, `git/`, `tmp/`, and `quarantine/` without descending/
counting their contents; `cache prune --dry-run` is no-prompt/no-write, and
`cache prune` (real and `--dry-run`) takes only a bounded read-only
state-reference snapshot and may shared-open an existing state lock read-only
(released before cache scanning) without modifying state; real `cache prune`
requires interactive stdin+stderr TTYs, previews and defaults **No**, accepts
no `--yes`, refuses euid 0 including `--dry-run`, revalidates each planned leaf
before unlink with `plan_changed` abort on drift/swap and actual summary,
quarantine allowlists include production 8-hex cache IDs (`cache.Quarantine`
emits 8 hex) and legacy 4-hex IDs, and deletes only allowlisted
temp/quarantine/corrupt cache metadata/symlinks, unreferenced
non-state-protected canonical `0400` orphan blobs, and LRU-evicted valid AUR
entries to cap; ordinary reads/offline replay/verify never quarantine;
additive error codes
`cache.corrupt` and `cache.limit` map to exit `1` (repair keeps
`state.corrupt`); `aur review`/`build`/`install` never use this cache; Git
workspaces remain fresh temporary directories with no persistent cache
(offline `aur review`/`build` fail `source.unavailable`); cache keys hash
low-entropy terms (not cryptographic secrecy), snapshots contain returned
names/pkgbases/versions/descriptions (for `info` queried names may equal
returned names so target lists are inferable), and raw request terms/targets/
URLs/headers/raw bodies never appear in entry metadata, paths, findings,
lifecycle outputs, quarantine reasons, or cache/offline/transport errors.
Remaining v0.3 limitations: sandbox build logs are not streamed and temporary
output/artifacts are removed after metadata reporting; the seccomp filter is a
deny-list compiled only for `amd64`/`arm64`; there is no cgroup CPU/memory/PID
enforcement beyond namespaces/tmpfs/timeout/artifact caps (cgroup v2 presence is
only probed); external signed manifests are metadata-only (no artifact
download/install) and `aur install` remains fail-closed; state and cache locks
are advisory `flock` locks assuming a local filesystem.

**v0.4.0 implementation notes:** the v0.4 logging surface keeps user logs
private under `paths.Resolve().LogsDir` (`<state>/pscku/logs`, default
`$HOME/.local/state/pscku/logs/`): active `pscku.log`/`pscku-audit.log`,
canonical rotations `pscku.log.<N>`/`pscku-audit.log.<N>` with `N` matching
`^[1-9][0-9]{0,17}$` (`.999` canonical; `.0`, `.01`, leading-zero/compressed/
other names are unknown entries preserved untouched), and persistent lock
sidecars `pscku.log.lock`/`pscku-audit.log.lock` (never unlinked). Directories
are `0700` and recognized files/locks regular euid-owned exact `0600` with
`nlink=1` and no special bits, accessed via a validated `LogsDir` dirfd with
`O_NOFOLLOW|O_CLOEXEC` (`O_NONBLOCK` for content); unsafe layout/entry/lock
fails `environment.permission` with reasons `logs_dir_unsafe`/`entry_unsafe`/
`lock_unsafe` and is never repaired. Every executed `logs.*` command (including
`logs purge --dry-run`) refuses euid 0 with `policy.root_execution_denied` (`5`)
before environment resolution, path stat/open/readdir, scan, lock, prompt, or
stdin; root read-only admission is not used for `logs`, and root never
constructs a logger or reads/writes user logs. `logs status` is metadata-only
zero-write and never reports `logs.corrupt`; `logs show` is zero-write strict
schema validation of untrusted JSONL, failing closed `logs.corrupt` (exit `1`)
on the first invalid record with exact bounded details and displaying
schema-valid values structurally without semantic re-redaction; `logs purge
--dry-run` is zero-write/no-prompt/no-lock and works on layout-valid files
regardless of JSONL content (purge does not parse records); real `logs purge`
requires interactive stdin+stderr TTYs and default-No confirmation, acquires
operational-then-audit stream locks under one aggregate `LockWait=2000` ms
deadline (missing sidecars created only after confirmation with exact `0600`
and never unlinked), revalidates identity/metadata/SHA-256 under both locks
(preview and under-lock budgets each `64 MiB`; total `<=128 MiB`; any leaf
`>64 MiB` rejected), and only unlinks planned canonical active/rotation leaves
via dirfd-relative `unlinkat` while preserving unknown entries/locks/state/
cache/approvals/consents/keyrings/source state/helper audit/pacman logs/
journald. Fixed nonconfigurable limits: `MaxScanEntries=1024` (at most 1025 raw
dirents to detect overflow), `MaxShowRecords=512`, `MaxShowBytes=8388608`,
`MaxRecordBytes=16384`, `PurgeMaxRevalidateBytes=67108864` per hash phase,
`LockWait=2000` ms aggregate purge wait, logger `MaxLockWait=500ms` per record,
`MaxInputBytes=65536`, `MaxFieldBytes=1024`, `MaxAttributes=16`,
`MaxArrayItems=16`; status byte sums saturate at `2^53`. Structured logging is
default-on best-effort for eligible real mutations only (after existing gates;
read-only/dry-run/refused/`cache.*`/`logs.*`/help/version/euid-0 paths emit
nothing and create no logs/state-root files), with no logging disable config/
flag/env switch and fixed rotation caps operational `1 MiB`/`5` files/`14 days`
and audit `256 KiB`/`4` files/`90 days` (no daily rotation, compression, user
tuning, or build-log retention; `log_retained:false`). Only typed allowlisted
fields are emitted: no raw argv/operands/env/config/paths/URLs/source IDs/child
output/error text, `target_names` always nil on integration events, and
`package_base`/`commit` only on `build.*` and `approval.changed`; the audit
`approval.changed` record is emitted only when a new durable `aur review`
approval is created (`action="approve"`, `approval_kind="aur_review"`, 64-hex
`approval_id`; reject/revoke not implemented). The only schema change is the
additive `error_code` allowlisting on `transaction.start`/`transaction.finish`/
`build.start`/`build.finish`; `path` is reserved/unreachable. Diagnostics
bundles, telemetry, crash upload, log streaming/export, and logging consent
purposes remain absent; the fixed root helper audit sink
`/var/log/pscku/helper-audit.jsonl` is unchanged and separate. Local logs remain
user-owned and not tamper-proof; `logs show` is bounded-prefix structural display
(corruption after the stop point undetected), purge is not crash-atomic/secure
erase, and lock sidecars persist even on later failure.

**v0.5.0 implementation notes:** v0.5 adds only the additive unprivileged `remove --orphans` planning/cleanup surface with `--include-foreign`, `--include-optional`, and repeatable per-invocation `--keep` (zero operands; keep raw caps 1024 occurrences/64 KiB raw bytes before dedup/256 distinct names; empty/control-containing values fail `usage.invalid_argument` — parser option validation for empty/NUL/ASCII C0/DEL controls, validation step 9 for Unicode Cc/Cf control/format characters and invalid UTF-8 — while malformed names fail `usage.invalid_target` with `value_index`). It protects installed packages with explicit/missing reason, `--keep` names, `HoldPkg` matches (resolved from strict host config and compiled with the conservative orphan fnmatch subset), foreign packages by default (literal name absent from configured sync names), and optional dependencies by default (matching installed `optdepends`); opt-ins are explicit and emit fixed warnings, while all `provides` satisfiers are retained conservatively (no single-provider invention), and `replaces`/`conflicts`/`makedepends`/`checkdepends` never create edges. Unknown/other install reason (`installed_reason_unknown`), self-dependency including via own `provides` (`installed_metadata_invalid`; self-`provides` alone harmless), malformed metadata, dependency-preservation failures, missing/unsafe local dir (`local_db_unavailable`), missing/malformed/unsafe ALPM marker (`local_db_version_invalid`; marker must be a regular readable non-symlink file of 1..32 bytes containing 1..18 ASCII decimal digits optionally followed by exactly one final LF; supported value `9`, other valid integers fail `local_db_unavailable`), missing sync dir or missing configured repo DB (`sync_repository_missing`), symlinked/non-regular/empty sync DB or empty/invalid sync output (`sync_db_unavailable`; `--include-foreign` never overrides), zero configured repositories (`sync_repository_missing`), unsupported ALPM marker/DB version (`local_db_unavailable`), preflight `EACCES`/`EPERM` (`environment.permission` reason `orphan_preflight_permission`), clean-stderr malformed query output (`policy.refused` reason `installed_metadata_invalid`), and graph/output/target caps block fail-closed with no executable plan. Acquisition uses one injected runner in exact order `pacman -Qii --color never` then `pacman -Slq --color never` (no shell/operands/`--`/refresh/config/root/dbpath overrides) after fd-based read-only no-follow preflight (no writes/locks/`db.lck` probes/directory creation; host `/` root identity; absolute/clean `DBPath`; local/sync DB/`ALPM_DB_VERSION` checks). Production `LimitedExecRunner` uses fixed `/usr/bin/pacman`, cwd `/`, stdin `nil`, environment only `LC_ALL=C`/`LANG=C`, fixed caps/10 s per-query/20 s total deadlines, and cancellation propagation. Host config uses additive `pacmanconf.LoadStrict` via an injected loader (default `/etc/pacman.conf`); strict parse/validation failures (`StrictSyntaxError` and bare/joined `ErrStrictSyntax` sentinels: unmatched Include globs, duplicate repo sections, non-absolute DBPath, empty/missing Architecture with no host fallback, invalid/unsupported/over-limit HoldPkg patterns, sorted before compile validation) fail `config.syntax` (`3`) with bounded reason and closed allowlisted `field` details (`config`, `include`, `repositories`, `db_path`, `architecture`, `HoldPkg`; unsafe/overlong omitted), while missing/unreadable host config or loader I/O failures (including nil loader/config, and joined non-strict errors) fail `config.unreadable` (`3`) reason `pacman_config_unreadable`; ordinary planner `path.Match` is unchanged and no production config-path override seam exists. Every executed `remove --orphans` invocation (including `--dry-run`, zero-candidate no-op, and post-syntax operands) refuses euid `0` at validation step 6 with `policy.root_execution_denied` (`5`, details exactly `{"command":"remove"}`) before environment lookup (environment-free emitter, no `LookupEnv`), path/stat, config load, runner, prompt, or stdin; root read-only admission is never used and root creates no logger/state/log/lock artifact. `--root` with `--orphans` is `usage.unsupported_flag` (`2`, command `"remove"`, option `"--root"`) at step 4; after config resolution raw host `RootDir` must be empty or exactly `/` (aliases such as `//`, `/.`, `/./`, `/tmp/..` are rejected) and any non-host/alternate root fails `policy.root_override_denied` (`5`, details exactly `{"operation":"remove","reason":"alternate_root_unsupported"}`) before any query; ordinary commands retain prior rules. Post-audit hardening: every `--keep` occurrence is validated before raw caps/dedup (Unicode Cc/Cf and invalid UTF-8 fail `usage.invalid_argument`); duplicate package/snapshot/HoldPkg validation is deterministic without input mutation; satisfier matches are cached per unique `(name,constraint)` shared by `Depends`/`OptionalDeps`, duplicate dependency keys apply once per package, `MaxDependencyMatchWork=67108864` bounds matching work fail-closed (`graph_limit_exceeded`, no plan), and `MaxRelationEntriesTotal` is enforced by snapshot/digest APIs; cancellation is rechecked after first and second plans; nil stderr confirmation fails closed `consent.required` without panic; effective-offline refusal preserves pre-existing config warnings. Plan/snapshot digests are domain-separated from ordinary remove (ordinary canonical bytes/digests unchanged; new `omitempty` fields appended at end), exclude freshness/backup/offline/dry-run/`--yes`/TTY/keep order, and are revalidated before elevation (`plan_digest_mismatch`/`revalidation_failed`/`plan_context_drift`); no durable requested/keep store exists. Dry-run keeps `plan_digest`+`freshness` (per-configured-repo sync-DB mtime, advisory staleness, never refresh): a valid positive mtime sets `fetched_at` to UTC RFC 3339; clock rollback (`now < mtime`) keeps `fetched_at` as the UTC mtime with `age_seconds:null, stale:true`; missing/invalid mtime sets `fetched_at:null`, `age_seconds:null`, and `stale:true`; otherwise `age_seconds` is computed from `Now` and `stale` is true when offline or age >24h. Completed has neither `freshness` nor top-level `plan_digest`, and both add optional `orphans` only in orphan mode. The fixed helper is unchanged (closed `install`/`remove`/`full-upgrade`; orphan mode sends only exact sorted target names to `remove` -> `pacman -R --color never -- <names>`) and preserves `.pacsave`/pacman `HoldPkg` default-No prompts; no `--recursive`/`--no-save`/`--nosave`/`-Rs`/`-Rns`/`-Rc`/`-Rss`/`--nodeps`/`--dbonly`/`--noscriptlet`/`--noconfirm`, no network/sync refresh, no DB/`%REASON%` rewrite. Logging schema/events/fields are unchanged: only successful real non-empty orphan executions after confirmation, revalidation, and elevation request construction emit the existing four events with `operation:"remove"`, `backend:"pacman"`, and `target_count` equal to the exact final helper operand count (no names/keep/foreign/optional); dry-run/no-op/refusals/declines/stale/pre-boundary failures emit nothing and create no logs/lock/state artifacts. Normative v0.5 documents are [`orphans-cli-v0.5.md`](orphans-cli-v0.5.md), [`orphans-architecture-v0.5.md`](orphans-architecture-v0.5.md), [`orphans-test-v0.5.md`](orphans-test-v0.5.md), [`orphans-release-v0.5.md`](orphans-release-v0.5.md), and the authoritative [`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md) appendix; this security inventory remains a requirements checklist, not a test-result report.

**v0.3.0 implementation notes (historical):** the v0.3 cache contract is defined by
[`cache-offline-v0.3.md`](cache-offline-v0.3.md) and
[`cache-cli-test-v0.3.md`](cache-cli-test-v0.3.md), amended by the authoritative
[`cache-audit-resolutions.md`](cache-audit-resolutions.md) (R1-R7). Cache files
use strict v0.3 entry/snapshot validation, fd-bound read-only views, atomic
temp+fsync+rename+dir-fsync publication, universal temp naming
`tmp/pscku-tmp-<32hex>`, persistent lock validation with at most one inner
lock under the maintenance lock, read-only existing-lock acquisition for
read-only commands, and state-reference protection shared by prune/repair.
Read-only commands never create cache roots, directories, lock files, temp
files, or quarantine. `cache status`/`cache verify` never read state; `cache
prune` (real and `--dry-run`) takes only a bounded read-only state-reference
snapshot and may shared-open an existing state `locks/state.lock` read-only,
released before cache scanning, without modifying state. Verify validates
only top-level metadata of `tmp/`, `quarantine/`, `workspaces/`, and `git/`
(no descent/counting), while status retains bounded full-tree area accounting.
Cache prune's real execution may create a missing `.lock` only inside an
existing private cache root; dry-run never creates it.

**v0.2.0 implementation notes (historical, bugfix-verified):** active per-source
locks are shared at `<state>/pscku/v1/locks/source-<id>.lock` by
`source add`/`remove`/`enable`/`disable` and online external state/cache
commits; online commits also acquire the exclusive cache maintenance lock
`<cache>/pscku/v1/.lock` shared with `repair --cache-maintenance`. Source
`location` validation mirrors the external loader grammar (remote `https://`
host + non-root file path, no trailing `/` or empty/dot segments, <=2048 bytes;
local clean absolute non-root directory, no trailing `/` or empty/`.`/`..`
components, <=4096 bytes). Manifest filenames and build artifact validation
share the allowlist `.pkg.tar` plus `.gz/.bz2/.xz/.zst/.lzo/.lrz/.lz4/.lz/.Z`.
Oversized Git tree/blob output (`ls-tree`/`cat-file` limit overflow) maps
`verification.failed` with diagnostic `planner.review.unsafe_tree`. Root
read-only admission checks every existing path component (including `/`) for
root ownership, no group/world write bits, and no symlink; missing descendants
are admitted only under already-admitted ancestors.

**Residual v0.3 temporary-artifact limitation (L1/L2):** external detached-
signature verification copies the managed public keyring into a fresh private
GPG homedir (`0700` directory, `0600` `O_EXCL` ring file) and writes
manifest/signature inputs (`0600` `O_EXCL`) under the OS temporary directory;
the build runner writes its compiled cBPF seccomp filter to a fresh `0600`
`O_EXCL` temp file there; all are removed after use. They are intentionally not
placed under state/cache v1 so offline verification remains zero-write for
pscku state, cache, and locks; they rely on private modes/O_EXCL and OS temp
cleanup. Existing v0.3 limits remain: no cgroup CPU/memory/PID enforcement
beyond namespaces/tmpfs/timeout/artifact caps (cgroup v2 presence probed only),
no persistent Git cache, no external-artifact or AUR installation, seccomp
deny-list only for `amd64`/`arm64`, administrator-provisioned rootfs, and no
build log streaming/retention.

**Scope:** End-to-end threat model and security requirements for pscku v1 across
official repositories, external signed sources, AUR builds/review, archives,
desktop integration, state/config/logging, and the elevation boundary. Local,
AUR, and external package-file installation is deferred in v1.

**Related documents:** This model synthesizes and sets requirements over the
subsystem contracts in `docs/research/`. Detailed wire formats, schemas, command
mappings, and fixture layouts remain owned by those documents:

- [privilege-boundary.md](../research/privilege-boundary.md),
  [pacman-backend.md](../research/pacman-backend.md),
  [pacman-locking.md](../research/pacman-locking.md)
- [aur-workflow.md](../research/aur-workflow.md),
  [build-sandbox.md](../research/build-sandbox.md),
  [build-cache.md](../research/build-cache.md)
- [external-sources.md](../research/external-sources.md),
  [signatures.md](../research/signatures.md),
  [repo-index.md](../research/repo-index.md),
  [repo-precedence.md](../research/repo-precedence.md)
- [filesystem-safety.md](../research/filesystem-safety.md),
  [cache-offline.md](../research/cache-offline.md),
  [config-format.md](../research/config-format.md)
- [x11-xfce.md](../research/x11-xfce.md),
  [wayland.md](../research/wayland.md),
  [desktop-metadata.md](../research/desktop-metadata.md)
- [logging-privacy.md](../research/logging-privacy.md),
  [hooks-policy.md](../research/hooks-policy.md),
  [transactions.md](../research/transactions.md),
  [recovery-model.md](../research/recovery-model.md),
  [test-strategy.md](../research/test-strategy.md),
  [minimal-runtime.md](../research/minimal-runtime.md)

Where documents describe different evolution stages, the stricter security
boundary applies:

1. The **fixed, root-owned, non-setuid helper at
   `/usr/lib/pscku/pscku-helper`** (mode `0755`) is the only privileged pscku
   component. Administrator-configured `sudo`, `doas`, or `pkexec` policy may
   launch only that helper; direct `sudo pacman`, root orchestration, fallback
   chains, and user-configurable helper paths are not authorized. Generic
   "re-exec pacman through sudo/doas" proposals in earlier backend/runtime notes
   are superseded (see Section 11).
2. **Closed v1 helper actions** are exactly:
   - `install <targets...>` -> `pacman -S --needed --color never -- <targets>`
   - `remove <exact installed names...>` -> `pacman -R --color never -- <names>`
   - `full-upgrade` (no operands) -> `pacman -Syu --color never`
   The helper validates operands independently and rejects caller
   `--noconfirm`, raw flags, paths, URLs, `-U`, and root/config/dbpath/keyring/
   hook overrides. Interactive mutations require a TTY and preserve pacman
   prompts; `--yes` only skips pscku confirmation. Unattended/non-TTY mutations
   fail closed with `policy.unattended_unsupported` (exit `5`).
3. Official transaction signature, keyring, `SigLevel`, hook, and download
   sandbox policy are delegated to the host's `pacman` under administrator
   configuration. pscku never weakens or replaces them. Official package/keyring
   verification remains delegated to pacman; external manifest verification uses
   the stdlib-only/no-cgo fixed `/usr/bin/gpg` contract in Section 6.4.
4. **Local/AUR/external package-file installation is deferred in v1.** The
   helper rejects local paths, URLs, and `-U`. Any plan requiring local artifact
   installation fails closed with `policy.verified_staging_unavailable` before
   consent or elevation. Future root-side staging/verification, root-owned hook
   policy enforcement, and a separate privilege review are prerequisites before
   enabling it.
5. pscku v1 performs **no GUI password/askpass/`zenity`/`kdialog`/`sudo -S`
   handling**. There is no `PSCKU_ELEVATE`, `PSCKU_DESKTOP_OVERRIDE`, inherited
   `SUDO_ASKPASS`/`ASKPASS` acceptance, `PATH` helper selection, arbitrary
   askpass configuration, or authentication fallback chain. Authentication is
   solely the administrator-configured fixed system elevator launching the fixed
   helper. There are no elevation or desktop helper config keys in v1.
6. Configuration follows `config-format.md`: the system config is the base and
   user/profile layers may override documented settings such as
   `sources.order`, `network`, and `ui`. The security boundary is the
   code-fixed helper path/grammar, closed action set, fixed sandbox, signature
   rules, and non-configurable security controls; the root helper ignores all
   user config, registry, state, and logs.
7. The external-source registry is user-owned strict JSON
   `pscku.sources.v1` at `$XDG_CONFIG_HOME/pscku/sources.json` (`0600` file in
   `0700` dir, no symlink). v1 accepts signed manifest sources only; any
   `pacman-repo` source is rejected fail-closed `policy.source_unsupported`
   (exit `5`) at source add/load until a verified adapter contract exists.
   Unsigned/no-fingerprint external sources are rejected in v1. `source remove`
   requires explicit destructive confirmation warning that rollback/equivocation
   memory is lost; never silently reset it. Public keys are imported explicitly
   via `--key-file` into the pscku-managed per-source keyring at
   `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` (0700 directories, 0600 files, no
   symlinks).

The key words **MUST**, **MUST NOT**, **SHOULD**, and **MAY** are normative
requirements for implementation and review.

## 1. Security objectives and non-goals

### Objectives

- Keep all parsing, networking, AUR review, builds, cache/state handling, and
  any future explicitly enabled desktop helpers unprivileged. Elevate only the
  fixed root-owned helper executing one closed official package transaction action.
- Validate mutating/build/state-config-writing euid-0 preconditions first, before
  reading/loading any user config, registry, state, logs, or network; this check
  is side-effect-free. Root read-only operation is limited to root-owned paths or
  refusal.
- Treat every package name, URL, JSON document, `.SRCINFO`, `PKGBUILD`, archive,
  database field, child-process output, path, source registry entry, on-disk
  log record read back by `logs show`, and environment value as untrusted input
  until validated at the boundary that consumes it.
- Preserve package origin, integrity, and signature policy from source retrieval
  through cache use and through root-side package enforcement.
- Prevent filesystem escape, symlink/hardlink traversal, TOCTOU substitution,
  archive resource exhaustion, and unsafe file modes/xattrs during pscku-owned
  extraction, staging, and caching.
- Protect passwords, credentials, private metadata, and user logs from appearing
  in argv, environment, files, notifications, errors, diagnostics, or telemetry;
  pscku never handles or captures elevation passwords itself.
- Make configuration, cache, state, approvals, locks, and helper audit fail
  closed under corruption, races, crashes, and concurrent invocations without
  taking ownership of pacman's database or lock.
- Block new mutations after any unresolved `PARTIAL`/`UNKNOWN_NEEDS_REVIEW`
  operation until explicit recorded resolution or repair.
- Keep orphan selection deterministic, conservative, and unprivileged: protect
  explicit/unknown-reason-blocker/`--keep`/`HoldPkg`/foreign/optional roots,
  fail closed on corrupt/unknown/zero-repo/empty-sync inputs, never refresh sync
  databases or rewrite pacman DB reasons, and send only exact sorted names to the
  unchanged helper.
- Produce deterministic, offline, non-root security tests with explicit assertions
  for every high-risk boundary.

### Non-goals and accepted residual risks

- **Root-equivalent package contents.** A trusted signed package, or an explicitly
  installed package, can run maintainer scriptlets and hooks as root and can
  persist code. Signature and review checks reduce trust decisions; they cannot
  sandbox an installed package.
- **Compromised trust anchors.** A compromised trusted signing key, administrator
  account, elevation policy, or helper binary defeats the corresponding trust
  boundary. Offline key revocation may also be stale; no CRL/OCSP or transparency
  service is assumed.
- **Same-UID adversaries.** File permissions protect user data from other local
  users and from root adopting user state; they do not protect a user's cache,
  state, config, logs, or process memory from malware running as that same user.
- **Kernel/hardware compromise.** Namespaces, seccomp, cgroups, and fd containment
  are not a defense against a kernel/container escape, compromised firmware,
  malicious device, or physical attacker.
- **Transaction atomicity/rollback.** pacman transactions, hooks, and scriptlets
  are not atomically rolled back by pscku. pscku records intent and assists
  reconciliation; it does not claim transactional rollback.
- **Complete privacy deletion.** Backups, snapshots, copy-on-write storage, swap,
  and SSD wear levelling may retain deleted data; pscku can bound retention and
  remove its own files but cannot guarantee physical erasure.
- **Denial of service is reduced, not eliminated.** Resource limits bound pscku's
  own parsing/download/extraction and provide sandbox limits where the host
  supports them; a privileged local user or upstream outage can still deny service.
- **No unattended package mutation in v1.** Interactive mutations require
  stdin and stderr to be terminals and preserve pacman prompts;
  unattended/non-TTY mutations fail closed. There is no passwordless pscku
  elevation path or automated override records. Only interactive PROVIDER
  selection is supported; explicit ignored targets fail `policy.refused` (no
  opt-in override in v1), pre-known conflicts fail `policy.refused`, and origin
  changes fail `policy.refused`. `HoldPkg` is removal-only and never participates
  in install/upgrade/dependency resolution. Precedence is canonical: the CLI
  unattended/non-TTY/`--no-input` mutation gate runs before config/planner
  resolution and always returns `policy.unattended_unsupported` (exit 5),
  including held removals; `policy.holdpkg`/`planner.hold.refused` applies only
  to planner/API-level noninteractive held-removal evaluation outside that CLI
  unattended gate. Interactive TTY removal of a held target emits warning
  `planner.hold.target` and proceeds to the helper where pacman's preserved
  `HoldPkg` prompt (default No) is final; `--yes` cannot pre-answer.
  `IgnorePkg`/`IgnoreGroup` are separate filters.
- **No desktop notification CLI surface in v1.** The desktop
  notification/session contract is dormant/deferred/future unless explicitly
  enabled later; v1 CLI emits no desktop notifications.
- **No pscku-owned hook-policy security claim in v1.** pscku v1 installs only
  official-repository packages and preserves host pacman hook configuration.
  Advisory hook inspection is not a privilege boundary; future local/AUR/external
  installation remains blocked until root-helper hook-policy enforcement exists.
- **No orphan DB rewrite, refresh, or durable requested-keep store in v0.5.**
  `remove --orphans` never rewrites pacman install reasons/`%REASON%` or otherwise
  mutates the pacman DB, never refreshes sync databases or accesses the network,
  never creates a durable requested/keep/foreign/optional store (`--keep` is
  per-invocation only), and never parses `<DBPath>/local/<name>-<version>/desc`
  directly as an acquisition contract; fresh/mutated host state or unsupported
  future ALPM markers/DB versions fail closed.

## 2. Assets

| ID | Asset | Why compromise matters |
| --- | --- | --- |
| A1 | System root filesystem, installed binaries/configuration, `/usr`, `/etc`, `/boot` | A malicious package, hook, scriptlet, traversal, or wrong root path can persist root code or break the system. |
| A2 | Pacman local database, sync databases, package cache, `db.lck`, log, and keyring (`/var/lib/pacman`, configured `CacheDir`, `/etc/pacman.d/gnupg`, `/etc/pacman.conf`) | These determine installed state, package authenticity policy, locks, and admin transaction history. pscku reads resolved values but must not corrupt or weaken them. |
| A3 | Repository metadata, package archives, external manifests/signatures, and AUR repositories | Tampered metadata/artifacts or stale signed data can select or install attacker-controlled software. |
| A4 | User files, shell/home configuration, SSH/GPG agents, keyrings, tokens, and desktop session | An unsandboxed build or hijacked helper can read, exfiltrate, or modify them. |
| A5 | Authentication secrets: passwords, PAM/polkit credentials, system-elevation agent/session state | Must remain entirely in the admin-configured system elevation stack; disclosure permits unauthorized elevation or account compromise. pscku v1 never captures, reads, or forwards them. |
| A6 | pscku configuration, external registry `$XDG_CONFIG_HOME/pscku/sources.json`, managed external keyring `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/`, approvals/review/consent records (`$XDG_STATE_HOME/pscku/v1/consents/<consent-ref>.json`), accepted source revisions, pins, journals, locks, cache/quarantine | Tampering can bypass human review, inject unsigned sources, roll back source freshness, poison future builds/installs, corrupt state, or evade locking. Root helper must never read user registry/keyring/state. |
| A7 | pscku workspaces, diagnostics, user-local logs/audit (`$XDG_STATE_HOME/pscku/logs/`: `pscku.log`, `pscku-audit.log`, canonical `.N` rotations, persistent `.lock` sidecars), telemetry-off state, and crash artifacts | These may contain private operational/audit metadata; `logs show` treats on-disk records as untrusted input and `logs status` is metadata-only; v0.4 retains no build logs/child output (`log_retained:false`), and user logs are not tamper-proof and are refused to root via euid-0 `logs.*` refusal. |
| A8 | Fixed helper `/usr/lib/pscku/pscku-helper` (root-owned `0755`, non-setuid), fixed helper audit sink `/var/log/pscku/helper-audit.jsonl` (root-owned dir `0700`, file `0600`), and administrator elevation policy (sudoers/doas/polkit) | These files are the authority boundary; if writable, misconfigured, or over-broad, least privilege and audit fail closed are lost. |
| A9 | Availability: disk/inodes, memory/CPU/PIDs, terminal integrity, and network capacity | Archive bombs, log floods, fork bombs, lock holding, or blocking helpers can exhaust resources or corrupt interactive output. v0.4 bounds log scan (1024 entries/1025 raw dirents), show output (512 records/8 MiB), purge hashing (64 MiB preview + 64 MiB under-lock; total <=128 MiB; leaf <=64 MiB), and lock waits (500 ms logger per record; 2000 ms aggregate purge), with fixed nonconfigurable rotation caps and non-fatal logging failures. v0.5 bounds orphan acquisition/graph/output (e.g. 16 MiB/16384-record `-Qii`, 4 MiB/131072-record `-Slq`, 16384 installed packages, 262144 edges/provenance, 131072 relation entries, 16 MiB selection output, 256 targets/65536 target bytes, HoldPkg 64 patterns/256 bytes each/4096 total/67108864 hold-match work, 67108864 dependency-match work, 10 s per query/20 s total) and fails closed on overflow. |
| A10 | Local pacman DB/state (`<DBPath>/local`, `<DBPath>/local/ALPM_DB_VERSION`), configured sync DBs (`<DBPath>/sync/<repo>.db`), and host `pacman.conf` (`DBPath`, `RootDir`, `Architecture`, `HoldPkg`, repositories) as orphan-planning trust inputs | Corrupt/unreadable/unsupported local or sync DB, malformed/unknown install reason, self-dependency, misleading foreign/optional classification, or an unchecked `HoldPkg`/alternate-root config could remove too much or read a non-host root. v0.5 uses read-only fd/no-follow preflight, strict `pacmanconf.LoadStrict`, exact bounded `-Qii`/`-Slq` parsing, conservative all-satisfier/version-aware graph selection, protected roots, and fail-closed zero-repo/empty-sync/cap handling; no DB write/`%REASON%` rewrite/lock/refresh. |

## 3. Actors and trust assumptions

| Actor | Trust assumption and capabilities |
| --- | --- |
| Invoking unprivileged user and same-UID processes | **Untrusted at the privilege boundary.** Controls CLI input, environment, cwd, user files, cache/state, and terminal. Same-UID processes can alter user-owned files before/after checks. |
| Other local users/processes | **Untrusted.** May read group/world-readable files, create symlinks/hardlinks in shared or misconfigured directories, predict temp names, or race pathname resolution. |
| Remote mirrors, AUR, external sources, upstream servers | **Untrusted until authenticated under policy.** Control JSON, URLs, metadata fields, archives, Git files, and TLS endpoints; TLS and signatures/checksums are defense-in-depth layers, not blanket trust. |
| AUR/external package maintainers and package contents | **Untrusted executable/install content.** `PKGBUILD`, patches, `.install`, hooks, units, and binaries may execute at build or root-install time. |
| Local authenticated user | **Untrusted until validated.** Chooses reviewed packages and approves installation; their selections still pass through the fixed helper grammar and pacman policy. |
| Local administrator | **Trusted to configure host policy**, including pacman, keyring, sandbox templates, sudo/doas/polkit policy that launches only the fixed helper, and root-owned helper paths. Misconfiguration (for example `NOPASSWD`, `TrustAll`, `env_keep`, `yes`, broad sudoers wildcards, or direct `pacman` rules) can collapse a boundary; pscku does not auto-repair it and has no user config key for helper/elevation/desktop paths. |
| Elevation/authentication stack (admin-configured `sudo`, `doas`, `pkexec`, PAM, polkit) | **Trusted only when configured correctly and invoked with fixed paths.** It authenticates the caller and launches only `/usr/lib/pscku/pscku-helper`; it is not an argument validator. pscku performs no password prompt, askpass, `zenity`/`kdialog`, or `sudo -S` handling. |
| Fixed root-owned pscku helper | **Trusted minimal TCB** at `/usr/lib/pscku/pscku-helper`. Parses a closed request grammar for exactly three actions, validates operands independently, writes fail-closed root-owned audit to `/var/log/pscku/helper-audit.jsonl`, and executes the fixed admin pacman path/argv. It never reads user config, external registry, state, cache, or logs and imports no network/AUR/build/GUI logic. |
| `pacman` / libalpm and administrator-provisioned sandbox tools (`bwrap`, rootfs template) | **Trusted to enforce their own configured policy** (signatures, keyring, db lock, hooks, download sandbox; namespaces/seccomp/cgroups). v1 builds use fixed `bwrap`; accepted packages/scripts remain root-equivalent or build-user-equivalent. |
| Desktop notification helpers and session environment (`notify-send`, TTY, D-Bus/display variables) | **Dormant/deferred/future only in v1.** v1 CLI emits no desktop notifications and does not invoke notification/askpass/`zenity`/`kdialog`/elevation helpers. If explicitly enabled later, environment hints remain untrusted and helper paths must be compiled/fixed; notifications are non-critical and may fail silently. |
| Local pacman DB/sync DB/`ALPM_DB_VERSION`/host `pacman.conf` | **Untrusted/corruptible input requiring read-only validation** for orphan mode: exact `-Qii`/`-Slq` stdout, local/sync DB files, ALPM marker/DB version, `RootDir`/`DBPath`/`Architecture`/`HoldPkg`/repository list are validated by fd no-follow preflight, strict `LoadStrict`, bounded parsers, and fail-closed caps. Foreign classification depends on the configured sync-DB snapshot; zero configured repositories or empty/invalid sync output fails closed (never all-foreign success, even with `--include-foreign`). No network/sync refresh occurs and the root helper trust boundary is unchanged. The orphan euid-0 refusal emitter is environment-free and performs no `LookupEnv` (for example `NO_COLOR`/`TERM`). |
| User configuration, external registry, user keyring, state, and logs | **Untrusted input to unprivileged pscku only.** Strictly parsed/frozen/admitted by mode/owner/no-symlink; log files read back by `logs show` are untrusted JSONL validated against a closed schema and failing closed `logs.corrupt` on the first invalid record, while `logs status` reads metadata only; authoritative for user source policy but never read or adopted by the root helper. Root and euid-0 `logs.*` are refused before any user-log access. |
| Linux kernel and local filesystem | **Trusted to enforce syscalls, ownership, fd resolution, mounts, and file modes** when available. pscku must fail closed if required containment/locking primitives are unavailable, not rely on optional sysctls. |

## 4. Trust boundaries and data flow

```text
 [Untrusted network: official mirrors, AUR RPC/Git, external manifests/sources]
                 |  untrusted bytes, TLS endpoint, JSON, Git objects, archives, URLs
                 v
 +--------------------------------------------------------------------------------+
 | Unprivileged pscku process (normal user UID)                                   |
 |  CLI/config -> validation -> resolution/planning -> AUR review/build           |
 |  archive/intake -> cache/state -> fixed helper request                          |
 |  No root, no setuid, no shell, no password/askpass handling, no trusted user    |
 |  PATH/helper selection; reads user config/registry/keyring/state locally        |
 |  v1 emits no desktop notifications (desktop contract dormant/future)            |
 +------------------|-------------------------------------------------------------+
                    | closed validated request
                    v
 [Admin-configured fixed elevator:
  sudo/doas/pkexec launches ONLY helper]
                    | launches fixed helper path
                    v
 +--------------------------------------------------------------------------------+
 | Fixed root-owned non-setuid helper /usr/lib/pscku/pscku-helper (minimal TCB)   |
 |  re-validate closed action/targets -> root-owned audit -> exec fixed pacman    |
 |  ignores user config/registry/state/cache/logs; fixed argv/env/cwd/stdin/stderr|
 +------------------------------------------|-------------------------------------+
                                            v
 [Root pacman/libalpm: configured repos/keyring/SigLevel/DownloadUser/sandbox]
   reads root-owned config/DB/cache, acquires db.lck, downloads, verifies,
   extracts package, runs hooks/scriptlets as root
                                            |
                                            v
 [System root filesystem, package DB, pacman log, package-provided root code]
```

Helper audit writes go only to the fixed root-owned sink
`/var/log/pscku/helper-audit.jsonl` (directory `0700`, file `0600`) and fail
closed before pacman spawn. This is distinct from the unprivileged user-local
audit log `$XDG_STATE_HOME/pscku/logs/pscku-audit.log`. User-supplied
external public keys live only at `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/`
(`0700` directories, `0600` files, no symlinks); verification copies the public
ring into a fresh private `0700` OS-temporary GPG homedir with `0600` `O_EXCL`
files removed after use (see L1/L2 note in the status header); the root helper
never reads them.

Additional boundaries:

| Boundary | Crossing rule |
| --- | --- |
| B1 Network/AUR/external source -> pscku parsers | Bytes are untrusted until authenticated under the source's policy and validated with bounded parsers. Valid signature does not make malformed/oversized structures safe. |
| B2 User input/env/config/registry/cwd -> planning and children | Validate into typed values; never construct shell strings; freeze config/registry once; pass only allowlisted environment (no `PSCKU_ELEVATE`/`PSCKU_DESKTOP_OVERRIDE`/inherited askpass) and explicit argv. |
| B3 Unprivileged orchestration -> elevation | Only `/usr/lib/pscku/pscku-helper` may be launched, by the administrator-configured fixed system elevator. Pass only the closed action and validated targets; never raw pacman flags, `--noconfirm`, file paths, URLs, `-U`, config/root/dbpath/keyring/hook overrides, caller environment, or a user-selected helper/elevator path. Authentication stays inside the system elevator; pscku never handles askpass/passwords. |
| B4 Helper -> root pacman -> root filesystem | Helper is already root at the fixed path, uses fixed absolute executable, fixed minimal env/cwd, explicit action argv with `--` before operands, writes mandatory audit first, and leaves pacman policy/lock verification intact. For interactive mutations stdin and stderr inherit the terminal, pacman stdout is redirected to pscku stderr (never stdout), unrelated caller fds are closed, and stdin+stderr must be TTYs; `--json` reserves stdout for one final envelope only. Package installation remains root-equivalent for package contents; v1 official-only does not make hooks safe. |
| B5 AUR/source/archive -> build workspace/sandbox | Materialize reviewed snapshot into a fresh private directory; run untrusted build code only unprivileged in the fixed `bwrap` sandbox (network off by default) whose fixed admin-provisioned rootfs must already contain required build/check dependencies; no host home/sockets/secrets; outputs are untrusted until validated. Network-enabled builds require explicit per-invocation interactive TTY (stdin+stderr) approval and audit; v1 never auto-installs AUR build/check dependencies. |
| B6 Untrusted fields -> terminal/logs/diagnostics | Allowlist schema and fixed message templates; typed wrapper only; escape/strip controls and ANSI; redact secrets and private paths; never log raw argv/env/body/child streams/error text. v0.4 `logs show` validates every on-disk record strictly (UTF-8/no BOM, no raw/decoded controls/bidi, compact closed object/event fields, bounds) and fails closed `logs.corrupt` on the first invalid record without echoing rejected raw content/paths; `logs status` is metadata-only; `logs purge` never parses JSONL content; schema-valid values are displayed structurally with no semantic re-redaction. User logs are local (`0700`/`0600`), default-on, not tamper-proof; helper audit uses the separate fixed root-owned sink. |
| B7 User cache/state/registry/keyring/logs -> privileged consumer | Root must never trust or read a user-writable path, user registry/keyring/state/config/log, or a prior unprivileged verification. In v1 the helper accepts no local package path; plans requiring local/AUR/external artifact installation fail closed `policy.verified_staging_unavailable` before consent/elevation. Future local install must stage/re-verify bytes and enforce root-owned hook policy in root-owned storage before `pacman -U`. v0.4 additionally refuses every executed `logs.*` command (including `logs purge --dry-run`) at euid 0 with `policy.root_execution_denied` before environment/path/scan/lock/prompt/stdin; root read-only admission is not used for logs and no root-owned user-log path exists. |
| B8 Admin/host policy and user config -> pscku | pscku reads effective pacman policy read-only (for example via `pacman-conf`) and never modifies it. Per `config-format.md`, system pscku config is the base and user/profile overrides may change documented settings (`sources.order`, `network`, `ui`); these are user policy, not security-boundary weakening. The code-fixed helper path/grammar, closed action set, fixed sandbox, signature rules, and non-configurable security controls cannot be overridden by config. The root helper reads no user config, registry, keyring, state, cache, or log. |
| B9 Local/sync pacman DB, ALPM marker, host `pacman.conf`/`HoldPkg`/root/DBPath -> orphan planner | Orphan planning reads these inputs strictly read-only: strict `pacmanconf.LoadStrict` (unmatched Include globs, duplicate repo sections, non-absolute DBPath, empty/missing Architecture with no host fallback, invalid/unsupported/over-limit HoldPkg `config.syntax`), fd/no-follow preflight (host `/` root identity, absolute/clean DBPath, local/sync directories/DBs, `ALPM_DB_VERSION` regular readable non-symlink 1..32-byte file containing 1..18 decimal digits optionally followed by one final LF), exact `pacman -Qii --color never` then `pacman -Slq --color never` via one bounded injected runner (fixed `/usr/bin/pacman`, cwd `/`, env only `LC_ALL=C`/`LANG=C`, caps/deadlines, no shell/operands/`--`/refresh/config/root/dbpath overrides), strict bounded parser validation (required fields, deterministic duplicate/name validation, reject `Architecture None`, reason map, backup statuses, optional/relation limits), and fail-closed zero-repo/empty-sync/unknown-reason/self-dependency/self-edge/malformed metadata/caps. It writes/locks nothing, never probes `db.lck`, never rewrites DB/`%REASON%`, and exposes no production config-path seam. euid-0 error emission for orphan mode is environment-free (no `LookupEnv`). |

### Untrusted input summary

pscku MUST validate all of the following at the consuming boundary:

- Package/base/repository names, version constraints, search terms, target lists.
- URLs, origins, redirects, DNS answers, HTTP headers, content lengths, and
  downloaded bytes, including JSON RPC envelopes, signed manifests, `.SRCINFO`,
  repository `.db`/`.files`, and archive metadata.
- `PKGBUILD` and all other AUR repository files, patches, `.install` scripts,
  hooks, symlinks, and Git object/tree contents.
- Local files, symlinks, mounts, file types, owners, modes, xattrs/ACLs, and
  directory entries under workspaces/cache/state/build inputs.
- Environment variables, desktop/session variables, cwd, TTY input, helper output,
  child exit status, stdout/stderr, and log records read back from disk.
- Config files, includes, profiles, `$XDG_CONFIG_HOME/pscku/sources.json`
  (`pscku.sources.v1`), managed keyring material at
  `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/`, environment overrides, allowlisted
  environment variables, and `--root`/DBPath/CacheDir/lock identity inputs.
- For orphan mode: `pacman -Qii`/`-Slq` stdout and stderr, local/sync DB files,
  `ALPM_DB_VERSION`, host `pacman.conf` (`RootDir`, `DBPath`, `Architecture`,
  `HoldPkg`, repository names), sync-DB mtimes (freshness advisory only), and
  `--keep` values/raw caps (empty/control-containing values including Unicode
  Cc/Cf controls or invalid UTF-8 fail `usage.invalid_argument`; malformed names
  fail `usage.invalid_target` with `value_index`). Never trust these as parsed policy; reject non-empty
  stderr/nonzero exit/runner failure/corrupt or mismatched metadata, and never
  treat zero configured repositories or empty/invalid sync output as success.

## 5. Prohibited practices

These are explicit MUST NOT requirements. Any implementation or test fixture that
does one of these is a security defect, not a compatibility trade-off.

1. **MUST NOT** run `makepkg`, arbitrary `PKGBUILD` code, AUR review/parsing,
   or pscku orchestration as root/euid 0. The mutating/build/state-config-writing
   euid-0 check MUST occur before reading/loading any user config, registry,
   state, logs, or network and MUST be side-effect-free; it covers `repair` and
   `source add/remove/enable/disable` (config/state writes) as well as package
   mutations/builds. Every executed `logs.*` command (`logs status`, `logs show`,
   `logs purge`, including `logs purge --dry-run`) MUST fail closed under euid 0
   with `policy.root_execution_denied` (`5`) before environment resolution,
   `LookupEnv`, path stat/open/readdir, scanning, locking, prompting, or stdin;
   root read-only admission MUST NOT be used for `logs`; help/version short-
   circuits remain exit `0`. Builds are for a normal unprivileged user in the
   fixed `bwrap` sandbox; installation is a separate, explicitly approved
   transaction. Mutating/build/state-config-writing commands invoked as euid 0
   MUST fail closed; root read-only use is limited to root-owned paths or
   refusal and never reads/writes user config/registry/state/cache/logs; root
   never constructs a structured logger.
2. **MUST NOT** elevate `makepkg`, `git`, a package build, a shell, the whole
   pscku process, or any local-package install path. The only privileged pscku
   component is `/usr/lib/pscku/pscku-helper` with the closed actions in Section
   6.1/PRIV-03; direct `sudo pacman`, root orchestration, fallback chains, and
   user-configurable helper paths are prohibited.
3. **MUST NOT** invoke a shell (`sh -c`, `bash -c`, `eval`, command concatenation,
   globbing) for orchestration, helper construction, build commands, Git, pacman,
   or future/dormant desktop helpers. Use explicit argv arrays, closed helper
   actions, and `--` before pacman operands.
4. **MUST NOT** pass or handle passwords, tokens, keys, askpass values, or proxy
   credentials in pscku argv, environment variables, files, logs, notifications,
   diagnostics, state, or telemetry. v1 has no pscku GUI password/askpass/
   `zenity`/`kdialog`/`sudo -S`/`sudo -A` handling, no `PSCKU_ELEVATE`, no
   `PSCKU_DESKTOP_OVERRIDE`, no inherited `SUDO_ASKPASS`/`ASKPASS` acceptance, no
   arbitrary askpass config, and no authentication fallback chain. Authentication
   belongs solely to the administrator-configured fixed system elevator launching
   the fixed helper.
5. **MUST NOT** run a build or elevated command with inherited unsafe environment
   variables (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `GCONV_PATH`, `BASH_ENV`,
   `ENV`, `PYTHON*`, `PERL*`, `MAKEPKG_CONF`, `PACMAN_AUTH`, caller `HOME`/`TMPDIR`,
   `SUDO_*`, inherited `SUDO_ASKPASS`/`ASKPASS`, `SSH_AUTH_SOCK`, tokens,
   `PSCKU_ELEVATE`, `PSCKU_DESKTOP_OVERRIDE`, or unvalidated proxy settings).
   Construct child environments from an allowlist.
6. **MUST NOT** locate the helper, pacman, elevation tool, askpass helper, or
   desktop helper through caller `PATH`, cwd, environment overrides, or a
   user-writable directory. Use fixed root-owned absolute paths. Do not pass
   `--keep-cwd`, `-E`, `keepenv`, `SETENV`, `env_keep`, arbitrary `--config`,
   `--root`, `--dbpath`, `--cachedir`, `--hookdir`, `--gpgdir`, `--logfile`,
   caller `--noconfirm`, raw pacman flags, paths, URLs, or `-U` to the helper.
7. **MUST NOT** weaken or bypass package verification: no automatic `SigLevel`,
   `LocalFileSigLevel`, keyring, download-sandbox, dependency (`--nodeps`),
   `--overwrite`, `--dbonly`, `--noscriptlet`, `--noconfirm` pass-through, or
   `makepkg` integrity bypass (`--skipinteg`, `--skipchecksums`, `--skippgpcheck`).
8. **MUST NOT** delete, replace, flock, probe as authority, or take over
   `/var/lib/pacman/db.lck` or any `<DBPath>/db.lck`; never retry an uncertain
   package transaction, kill an active root pacman/hook transaction, or fall back
   to a broader elevator/authentication method after denial/cancel. Unattended or
   non-TTY mutations MUST fail closed `policy.unattended_unsupported` (exit 5);
   `--yes` only skips pscku's own confirmation on an interactive TTY and never
   bypasses pacman prompts, review, locks, or authentication. HoldPkg is
   removal-only and never participates in install/upgrade/dependency resolution.
   The CLI unattended/non-TTY/`--no-input` mutation gate runs before
   config/planner resolution and always returns `policy.unattended_unsupported`
   (exit 5), including held removals; `policy.holdpkg`/`planner.hold.refused`
   applies only to planner/API-level noninteractive held-removal evaluation
   outside that gate. Interactive TTY removal of a held target emits warning
   `planner.hold.target` and proceeds to the helper where pacman's preserved
   HoldPkg prompt (default No) is final; `--yes` cannot pre-answer. IgnorePkg/
   IgnoreGroup are separate filters; explicit ignored targets fail
   `policy.refused` with no opt-in override, pre-known conflicts fail
   `policy.refused`, origin changes fail `policy.refused`, and only interactive
   PROVIDER selection is supported.
9. **MUST NOT** extract untrusted archives into an existing shared directory,
   cache/state root, build root, or system root, follow symlinks while extracting,
   or apply archive-provided UID/GID/modes/setuid/capabilities/xattrs/ACLs.
10. **MUST NOT** derive filesystem paths directly from untrusted package names,
    filenames, URLs, source IDs, or metadata; use fixed layouts or validated keys.
11. **MUST NOT** treat user cache/state/config/registry/keyring/logs as
    root-trusted, adopt a user path or user registry/keyring in root, supply user
    config/registry/state/logs to the helper, or log raw secrets/credentials/
    source contents/environment dumps. External keys live only under
    `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` with `0700`/`0600`/no-symlink.
    v0.4 `logs.*` commands NEVER load config/profiles/registry/state content,
    NEVER read `PSCKU_CONFIG`/`PSCKU_PROFILE`/`PSCKU_OFFLINE`, NEVER access
    sibling state/approvals/consents/keyrings/source-state/audit/pins/ops/locks,
    cache, workspaces, or config, and access only `LogsDir` plus ancestor safety
    checks; `logs.*` never write structured log/audit records and never run as
    root.
12. **MUST NOT** auto-upload telemetry/diagnostics, enable telemetry by default,
    make network access in explicit offline mode, or run/install unsandboxed
    `makepkg`, `makepkg --install`/`--syncdeps`, or execute an
    `install_after_build` action. Recognized `aur.build.backend`,
    `aur.build.network`, and `aur.build.install_after_build` keys default safely
    and their non-default effective values fail closed before build; configuration
    cannot silently enable unsandboxed/network/automatic installation. v0.4 adds
    no telemetry, diagnostics bundle, crash upload, log export/streaming, build
    log retention (`log_retained` is always `false`), or logging consent purpose,
    and no logging disable switch (config/flag/env); local logs are default-on
    best-effort for eligible real mutations only.
13. **MUST NOT** for `remove --orphans` pass `-Rs`/`-Rns`/`-Rc`/`-Rss`/`--nodeps`/
    `--dbonly`/`--noscriptlet`/`--noconfirm` or any raw pacman flag, use a shell/
    pipeline/`-` target, rewrite pacman DB reasons/`%REASON%`/`pacman -D
    --asdeps/--asexplicit`, refresh sync databases or access the network, write
    pscku user paths as root, admit root read-only for orphan mode, add a
    production config-path override seam, silently remove foreign/optional/
    `--keep`/`HoldPkg`-protected packages, or derive all-foreign/all-removable
    success from zero configured repositories or empty/invalid sync output.
    `--include-foreign`/`--include-optional` are explicit opt-ins with warnings
    and never override fail-closed handling; unknown reason/self-dependency/
    malformed metadata/caps block with no plan; `--keep` is per-invocation only
    and no durable requested/keep store may be created. euid 0 is refused for
    every executed orphan invocation including dry-run/no-op/post-syntax-operand
    cases via an environment-free emitter before env/path/config/runner/prompt/
    stdin; `--root` with `--orphans` is `usage.unsupported_flag` and alternate
    roots are denied `policy.root_override_denied` before any query.

## 6. Security requirements

### 6.1 Privilege separation and elevation

- **PRIV-01 — Unprivileged default and root rules.** Read-only queries, previews,
  AUR metadata review, source fetching, builds, cache maintenance, logging, and
  `logs status|show|purge` run under the invoking user. Read-only paths never
  invoke elevation. The euid-0 precondition check for mutating/build/
  state-config-writing commands (including `repair` and `source add/remove/
  enable/disable`) MUST run before reading/loading any user config, source
  registry, state, logs, or performing network, and MUST be side-effect-free.
  Those commands invoked with euid 0 MUST fail closed (`policy.root_execution_denied`)
  with guidance to run unprivileged, and root MUST NOT read or write user config,
  external registry, keyring, state, cache, or logs. v0.4 additionally refuses
  EVERY executed `logs.*` command (`logs status`, `logs show`, `logs purge`,
  including `logs purge --dry-run`) under euid 0 with
  `policy.root_execution_denied` (exit `5`) before environment resolution,
  `LookupEnv`, path stat/open/readdir, scanning, locking, prompting, or stdin
  reads (details exactly `{"command":"logs.<verb>"}`); root read-only path
  admission is NOT used for `logs`, help/version short-circuits stay exit `0`,
  and no root-owned user-log path exists. Root read-only operation for other
  commands is allowed only when every existing path component (including `/`) is
  root-owned, not group/world-writable, and not a symlink (missing descendants
  admitted only under already-admitted ancestors); otherwise it refuses. No root
  orchestration/adoption of user state is permitted; root never constructs a
  structured-logging session. **v0.5 orphan-only supersession:** for `remove
  --orphans` only, every executed invocation including `--dry-run`, zero-candidate
  no-op, and post-syntax-operand cases refuses euid 0 at validation step 6 with
  `policy.root_execution_denied` (exit 5, details exactly `{"command":"remove"}`)
  before environment lookup (environment-free emitter, no `LookupEnv` such as
  `NO_COLOR`/`TERM`), path resolution/stat, config load, runner/pacman, prompt,
  or stdin; root read-only path admission is never used for orphan mode and root
  creates no logger/state/log/lock artifact. Help/version short-circuits remain
  exit 0. Ordinary commands keep prior euid rules.
- **PRIV-02 — Single fixed minimal privileged component.** The only privileged
  pscku executable is `/usr/lib/pscku/pscku-helper`, packaged root-owned mode
  `0755`, non-setuid/non-setgid, and not writable by non-root. It contains only
  closed request parsing, independent validation, mandatory audit, and execution
  of one fixed pacman action. It MUST NOT import or embed AUR/network/archive/
  build/GUI/config/registry code, trust a caller-side parser verdict, or read user
  config/registry/keyring/state/cache/logs. Administrator sudo/doas/polkit policy
  targets only this helper path; pscku never chooses or configures another helper
  path, and direct `sudo pacman`/root orchestration is not used.
- **PRIV-03 — Closed request grammar and action mapping.** The helper accepts a
  versioned, closed action set only, mapped from constants and validated operands:
  - `install <targets...>` -> `pacman -S --needed --color never -- <targets>`
  - `remove <exact installed names...>` -> `pacman -R --color never -- <names>`
  - `full-upgrade` (no operands) -> `pacman -Syu --color never`
  Package-name/repository/constraint tokens for install and exact installed names
  for remove follow the documented grammar. Reject raw options, caller
  `--noconfirm`, extra operands (including any `full-upgrade` operand), paths,
  URLs, local `-U`, bare `-`, leading `-`/`.`, control characters, whitespace
  outside grammar, shell metacharacters, empty/oversized inputs, non-root
  invocation, root/config/dbpath/keyring/hook overrides, and unknown fields.
  Interactive mutations require stdin and stderr to be TTYs; `--yes` only skips
  pscku's own confirmation. Unattended/non-TTY mutations fail closed
  `policy.unattended_unsupported` (exit 5). Only PROVIDER ambiguity has an
  interactive selection in v1. IgnorePkg/IgnoreGroup are separate filters:
  explicit ignored targets fail `policy.refused` with no opt-in override,
  pre-known conflicts fail `policy.refused`, and origin changes fail
  `policy.refused`. HoldPkg is removal-only and never participates in
  install/upgrade/dependency resolution. The CLI unattended/non-TTY/`--no-input`
  mutation gate runs before config/planner resolution and always returns
  `policy.unattended_unsupported` (exit 5), including held removals;
  `policy.holdpkg`/`planner.hold.refused` applies only to planner/API-level
  noninteractive held-removal evaluation outside that gate. Interactive TTY
  removal of a held target emits warning `planner.hold.target` and proceeds to
  pacman's preserved HoldPkg prompt (default No, final; `--yes` cannot
  pre-answer). v0.5 `remove --orphans` keeps this exact closed grammar unchanged
  (no new action/wire/request/audit fields): its unprivileged planner passes only
  the exact sorted final target names to the existing `remove` action ->
  `pacman -R --color never -- <names>`, preserving `.pacsave`; pacman remains
  final authority for dependencies and `HoldPkg` prompts. `--recursive`/
  `--no-save`/`--nosave`/`-Rs`/`-Rns`/`-Rc`/`-Rss`/`--nodeps`/`--dbonly`/
  `--noscriptlet`/`--noconfirm` are never accepted or generated.
- **PRIV-04 — Fixed execution policy and stdio mapping.** The helper constructs
  argv from constants and validated operands, inserts `--` before operands,
  invokes a fixed root-owned pacman path, sets cwd `/`, closes unnecessary
  descriptors, and builds a minimal allowlisted child environment from
  administrator policy. No shell, no user `PATH`, no caller `TMPDIR`/`HOME`, no
  caller proxy credentials, no `PSCKU_ELEVATE`/`PSCKU_DESKTOP_OVERRIDE`, no
  caller-open file descriptors beyond the required TTY streams. For interactive
  mutations, pscku stdin inherits the terminal, stderr inherits the terminal, and
  pacman stdout is redirected to pscku stderr (never stdout); unrelated caller fds
  are closed; stdin and stderr must be TTYs. `--json` still uses stdout only for
  one final envelope; prompts and pacman output go to stderr.
- **PRIV-05 — Authentication stays external and fixed.** Authentication belongs
  solely to the administrator-configured fixed system elevator (`sudo`, `doas`, or
  `pkexec` policy as configured on the host) launching only
  `/usr/lib/pscku/pscku-helper`. pscku v1 has no GUI password, askpass,
  `zenity`/`kdialog`, `sudo -S`/`sudo -A`, `PSCKU_ELEVATE`, inherited
  `SUDO_ASKPASS`/`ASKPASS`, `PATH` helper selection, arbitrary askpass config, or
  auth fallback chain. The helper never prompts for, reads, stores, or retries
  passwords and refuses to run unless euid 0. No pscku or helper setuid bits,
  `NOPASSWD`/polkit `yes` defaults, generic `ALL` rules, or direct `pacman` sudo
  rules are part of the design.
- **PRIV-06 — Fail closed, no fallback, no unattended mutation.** Missing/untrusted
  helper or policy, invalid/denied request, canceled/timed-out authentication,
  unavailable elevator/agent, non-TTY/unattended mutation, or missing pacman MUST
  return a distinct typed error and execute nothing. Never fall back to
  `sudo pacman`, `su`, shell, a second askpass/GUI/TTY/elevator after prompt or
  failure, weaker flags, lock deletion, or config/signature changes. `--yes` does
  not make a non-TTY mutation legal.
- **PRIV-07 — Local/AUR/external package installation deferred.** v1 helper rejects
  local paths, URLs, `-U`, and package-file installation. Any plan requiring
  installation of a local, AUR-built, or external artifact MUST fail closed with
  `policy.verified_staging_unavailable` before consent or elevation. A future
  local/AUR/external install action MUST accept bytes only into root-owned staging,
  verify them in the root process under administrator signature policy and
  root-owned hook policy, and enforce root-side hook policy before any
  `pacman -U -- <staged>`. An unprivileged hash/manifest check or advisory hook
  scanner is never authorization for root; enabling this path requires a separate
  privilege review.
- **PRIV-08 — Auditable privilege use.** The helper emits bounded structured audit
  records for accepted and denied invocations (action, validated targets, decision,
  argv digest/fixed command, exit/signal, timestamps) to the fixed root-owned sink
  `/var/log/pscku/helper-audit.jsonl` (directory `0700`, file `0600`, root-owned).
  The path is not caller-selected or configurable. If mandatory audit setup/write
  fails before launch, the helper fails closed without executing pacman. This root
  audit sink is distinct from the unprivileged user-local
  `$XDG_STATE_HOME/pscku/logs/pscku-audit.log`; v0.4 leaves the helper audit sink
  unchanged, the helper never reads/writes user logs, and the user audit stream
  receives only `approval.changed` when a new durable `aur review` approval is
  created (not tamper-proof, euid-0 `logs.*` refused).
- **PRIV-09 — v0.5 orphan root/alternate-root gates.** `--root` combined with
  `--orphans` is always pure applicability `usage.unsupported_flag` (exit 2) at
  step 4 before euid/config/alternate DB access, with command `"remove"` and
  option `"--root"` (valid root value required; parser syntax/duplicate errors
  earlier). After config resolution, raw host config `RootDir` must be empty
  or exactly `/` (aliases such as `//`, `/.`, `/./`, and `/tmp/..` are
  rejected); if it is anything else, or the adapted resolved root is not host
  `/` (root identity not `HOST`, `RootPath != "/"`, or
  `AllowsHostMutation != true`), fail
  `policy.root_override_denied` (exit 5, details exactly
  `{"operation":"remove","reason":"alternate_root_unsupported"}`) before any
  query; `DBPath` must be absolute and clean. The CLI error table includes both
  this row and `policy.root_execution_denied` (`5`, details exactly
  `{"command":"remove"}`) for every executed orphan invocation including
  dry-run. Ordinary `remove --dry-run --root` behavior is unchanged, and the
  root helper is never given `--root`.

### 6.2 AUR review and build isolation

- **BUILD-01 — Review gate before execution.** Never source, `eval`, or execute a
  `PKGBUILD` or repository script to obtain metadata. Review displays every
  repository file and the full diff; approval schema `pscku.aur.approval.v1`
  binds `pkgbase`, exact full commit SHA, and ordered
  `files[{path,mode,sha256}]` with mode `100644|100755` (plus `created_at`). Any
  commit/file/rename/deletion/link/mode/content change or missing commit
  invalidates approval and requires re-review. Error mapping is canonical: a
  missing required approval fails `review.required` (exit 5); an explicitly
  referenced/queried missing record fails `review.not_found` (exit 4); an
  existing mismatched/invalid approval record fails `verification.failed` (exit
  5) with diagnostic `planner.review.invalid_approval`.
- **BUILD-02 — Pure metadata parsing.** AUR RPC JSON is bounded and type-checked
  for envelope/version/type and used only for discovery/display. `.SRCINFO` is
  parsed by a dedicated bounded pure parser (no shell expansion/execution),
  retaining split/arch-specific fields and surfacing `SKIP`/weak checksums,
  unpinned VCS sources, local paths, `validpgpkeys`, install hooks/scripts, and
  malformed/duplicate/stale metadata for review. Unknown AUR RPC fields are
  tolerated forward-compatibly but never confer trust.
- **BUILD-03 — Controlled retrieval.** Validate `PackageBase`/names before URLs or
  argv; use explicit argv for Git (no shell), controlled Git config/environment
  (no user hooks/config/credential helpers), no submodules, and checkout of an
  explicit commit. Reject workspace-escaping paths/symlinks when materializing
  files; record the resolved file list.
- **BUILD-04 — Unprivileged fixed sandbox build.** `makepkg` runs as the invoking
  user only, in v1's fixed unprivileged `bwrap` sandbox: read-only/immutable
  administrator-provisioned rootfs template, fresh writable overlay or copy,
  private `/proc`/`/dev`/`/tmp`/workdir, new explicit PID/IPC/network/UTS/user
  namespaces, dropped capabilities, no-new-privileges, seccomp, new session,
  parent-death cleanup, and resource/time limits. The fixed admin-provisioned
  rootfs MUST contain the required build/check dependencies for the approved
  build unit; v1 never auto-installs AUR build dependencies. Host home, `/root`,
  `/run`, host temp, D-Bus, display, SSH/GPG agents, keyrings, sockets, and
  package manager authority are not exposed. Recognized schema key
  `aur.build.backend` has schema-valid closed values `bwrap|nspawn|podman` and
  defaults to `bwrap`; schema-valid non-`bwrap` values `nspawn`/`podman` are
  recognized but unsupported in v1 and fail `sandbox.unavailable` (exit 3) before
  build. Invalid enum/type or unknown keys are config errors
  (`config.enum`/`config.type`/`unknown_key`, exit 3). No arbitrary executable
  path or unsandboxed host mode is authorized.
- **BUILD-05 — No build network or secrets by default.** Network is disconnected
  in the sandbox by default. Recognized schema key `aur.build.network` defaults
  `false`; effective `true` is rejected `policy.refused` (exit 5) before build.
  A network-requiring build is possible only per invocation via `--allow-network`
  with explicit interactive TTY (stdin+stderr) confirmation (default no) and
  audit, recorded as an `AUR_BUILD_NETWORK` consent at
  `$XDG_STATE_HOME/pscku/v1/consents/<consent-ref>.json`; configuration cannot
  silently enable network, and the build still receives no secrets. Build
  environment is built from an allowlist with private
  `HOME`/`TMPDIR`, fixed `PATH`/locale, controlled `makepkg.conf`, and no
  inherited shell/loader/compiler/credential variables.
- **BUILD-06 — Fail closed capability preflight.** Check `bwrap` availability,
  required namespaces, seccomp loading, rootfs template identity, cgroup limits,
  and overlay/copy availability before build. Do not use `--unshare-*-try` for a
  required boundary. If the required fixed `bwrap` isolation is unavailable, fail
  with remediation instead of silently falling back to host `makepkg`, plain
  `chroot`, `fakeroot`, an external backend, or an unbounded sandbox. No
  arbitrary executable paths are configurable.
- **BUILD-07 — Build/install separation and no auto-install.** Never add
  `makepkg --install`/`--syncdeps`, never pass `PACMAN_AUTH` or host sudo
  capability into the sandbox, and never install automatically after build.
  Recognized schema key `aur.build.install_after_build` defaults `false`;
  effective `true` is rejected `policy.install_after_build_unsupported` (exit 5)
  before build (not an unknown-key/config error). Outputs are untrusted files
  validated as regular expected artifacts (count/names/type/digest) before any
  future use; build success never authorizes installation. Because v1 has no
  root-side verified staging or root-owned hook-policy enforcement, AUR/local/
  external artifact installation fails closed `policy.verified_staging_unavailable`.
- **BUILD-08 — Workspace lifecycle.** Each build gets a fresh unique private
  workspace (`0700` directories) under a private parent, with controlled outputs
  and logs. Do not reuse an existing build directory or user compiler cache by
  default. On success/failure/timeout, terminate the process tree and clean up
  with fd-relative no-follow operations; retained logs are private and bounded.
- **BUILD-09 — Fixed rootfs build/check dependency provisioning.** The fixed
  administrator-provisioned `bwrap` rootfs must already contain all required
  build/check dependencies for the approved build unit. Unmet build/check
  dependencies fail closed as planner `planner.build.dependency_unmet` mapped to
  CLI `build.failed` (exit `1`, details include `planner.build.dependency_unmet`);
  v1 never auto-installs AUR build dependencies or uses `makepkg --syncdeps`/host
  package installation to satisfy them.

### 6.3 Authentication, password handling, and desktop helpers

- **AUTH-01 — Passwords confined to the system elevator; no pscku handling.**
  Passwords/passphrases exist only in the administrator-configured system
  authentication stack and never enter pscku. v1 has no pscku GUI password,
  askpass helper, `zenity`/`kdialog` prompt, `sudo -S`/`sudo -A`, or password
  pipe. Passwords MUST NOT appear in pscku/helper argv, environment, files, logs,
  notifications, diagnostics, errors, cache/state, shell history, or telemetry.
- **AUTH-02 — Fixed helper and elevator paths only.** The only privileged
  executable launched through elevation is `/usr/lib/pscku/pscku-helper`, invoked
  by the administrator-configured fixed system elevator (`sudo`, `doas`, or
  `pkexec` per host policy). There is no pscku `PSCKU_ELEVATE`,
  `PSCKU_DESKTOP_OVERRIDE`, inherited `SUDO_ASKPASS`/`ASKPASS` acceptance,
  `PATH` helper selection, arbitrary askpass configuration, user-configurable
  helper/elevator path, or auth fallback chain. v1 CLI emits no desktop
  notifications; desktop notification/session helpers are dormant/deferred/future
  unless explicitly enabled later, and v1 never invokes askpass or GUI password
  helpers.
- **AUTH-03 — No secret capture in pscku.** pscku does not capture, read, buffer,
  transform, zero, or forward authentication secrets. Any interactive prompt is
  owned by the system elevator or pacman; pscku observes only typed success/
  failure/cancel outcomes and never receives helper stdout as a password.
- **AUTH-04 — Interactive TTY boundary and v1 choice surface.** Mutating package
  operations require stdin and stderr to be interactive terminals and preserve
  pacman's prompts; unattended or non-TTY mutations fail closed
  `policy.unattended_unsupported` (exit 5) before storage/network side effects,
  elevation, or mutation. For mutations, pacman stdout goes to pscku stderr
  (never pscku stdout); `--json` reserves stdout for the final envelope only.
  `--yes` only skips pscku's own confirmation on an interactive TTY and never
  bypasses pacman prompts, review, locks, or authentication. Only PROVIDER
  ambiguity supports interactive selection (unresolved noninteractive provider
  ambiguity fails `choice.required`, exit 5); explicit ignored targets fail
  `policy.refused` with no opt-in override, pre-known conflicts fail
  `policy.refused`, and origin changes fail `policy.refused` (IgnorePkg/
  IgnoreGroup are separate filters). HoldPkg is removal-only and never
  participates in install/upgrade/dependency resolution. The CLI unattended/
  non-TTY/`--no-input` mutation gate runs before config/planner resolution and
  always returns `policy.unattended_unsupported` (exit 5), including held
  removals; `policy.holdpkg`/`planner.hold.refused` applies only to planner/
  API-level noninteractive held-removal evaluation outside that gate.
  Interactive TTY removal of a held target emits warning `planner.hold.target`
  and proceeds to the helper where pacman's preserved HoldPkg prompt (default No)
  is final (`--yes` cannot pre-answer). Non-mutating/read-only operations do not
  prompt. pscku never reads redirected stdin as a password/confirmation source.
- **AUTH-05 — No automatic auth/backend fallback.** A canceled, failed, timed-out,
  or malformed authentication returns a typed failure and is not retried with
  another password/askpass/GUI/TTY/elevator backend. If an admin-chosen `pkexec`
  is used, exit 126 (cancel/dismiss) and 127 (denied/unavailable) stay distinct
  from pacman's status. Do not chain `sudo -S`, askpass, zenity, kdialog, TTY,
  pkexec, sudo, doas, or clipboard methods after a prompt or failure.
- **AUTH-06 — Dormant desktop environment sanitization.** v1 CLI emits no desktop
  notifications and performs no notification helper/session spawning. The desktop
  notification/session contract is dormant/deferred/future unless explicitly
  enabled later; if enabled, session detection reads environment hints only and
  spawns nothing, and helper environments are built from an allowlist
  (`DISPLAY`, `XAUTHORITY`, `WAYLAND_DISPLAY`, session bus, `XDG_RUNTIME_DIR`,
  desktop/session/locale identifiers as needed); credential, loader, shell,
  sudo/elevation (`PSCKU_ELEVATE`, `PSCKU_DESKTOP_OVERRIDE`, `SUDO_ASKPASS`,
  `ASKPASS`, `SUDO_*`), test-hook, and unrelated environment variables are
  excluded. Values are untrusted hints; never use them in shell/argv templates.
- **AUTH-07 — Dormant notifications and terminal output safety.** v1 has no
  desktop notification CLI surface. If explicitly enabled later, notifications
  use fixed argv, fixed/localized strings, bounded length, no untrusted command
  text, no secrets, and non-fatal failure/timeout behavior. For v1 terminal
  output, strip/escape ANSI/control characters before rendering any external text
  to stderr or (if later enabled) a notification.
- **AUTH-08 — No policy installation or elevation/desktop config keys.** pscku
  never edits sudoers, doas.conf, polkit policy/rules, PAM, or system helper
  directories, and never grants group membership or installs helpers/policy
  automatically. v1 has no elevation/desktop config keys or desktop
  helper/notification surface and no `PSCKU_ELEVATE`/`PSCKU_DESKTOP_OVERRIDE`
  overrides; unknown keys/variables are rejected or ignored per the config
  contract. Policy examples remain administrator-installed and verified with
  host tools.

### 6.4 Integrity, checksums, and signatures

- **INT-01 — Delegate official enforcement.** Use the host's configured
  `pacman`/`pacman-conf` semantics for repositories, order, `Usage`, `Architecture`,
  `SigLevel`, `GPGDir`, `DBPath`, `CacheDir`, keyring, hooks, and download sandbox.
  Never hardcode Arch defaults or call pacman with overrides for these paths or
  policy. The root helper reads only host/admin pacman configuration and fixed
  root-owned paths, never user config, external registry, user keyring, state,
  cache, or logs.
- **INT-02 — Verify before trust.** Metadata signatures, if required or present
  under policy, are checked over exact raw bytes before metadata is labeled
  authenticated. Artifact signatures and checksums are bound to the actual package
  bytes and authenticated metadata. A database signature does not authenticate a
  package by itself; neither does a filename, mtime, URL origin, or prior cache
  status. External manifest verification is performed by fixed `/usr/bin/gpg`
  over exact raw bytes against pscku's explicit user keyring/fingerprint.
- **INT-03 — Fail closed on verification outcomes.** Missing required signature,
  invalid/corrupt/truncated signature, unknown/untrusted key, expired/revoked/
  disabled key or signature, invalid/unsupported algorithm, unreadable keyring,
  clock-skew failure, or metadata/artifact mismatch rejects the item. Official
  optional-unsigned policy is recorded as unsigned/optional, never as
  signature-verified; v1 external sources are stricter and reject unsigned or
  no-fingerprint sources entirely. Never auto-fetch/import/sign/refresh keys or
  change time/SigLevel to pass.
- **INT-04 — Keyring/config provenance.** Store verification verdicts with
  artifact digest, signer full fingerprint/UID when known, signature source,
  effective policy, config fingerprint, and keyring identity/version. The
  pacman/admin keyring (`GPGDir`) is authoritative only for official pacman
  transactions; external manifests use the separate user-owned pscku-managed
  per-source keyring at `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` (`0700`
  directories, `0600` files, no symlinks), never writable/readable by the root
  helper. Any change to bytes, policy, keyring, config, or verifier version
  invalidates the verdict and requires re-verification or re-planning.
- **INT-05 — External signed manifest v1 and registry.** v1 supports signed
  manifest sources only; any `pacman-repo` source is rejected fail-closed
  `policy.source_unsupported` (exit `5`) at `source add`/load until a verified
  adapter contract exists. Require detached OpenPGP signature over exact raw
  `manifest.json` bytes using configured full fingerprints before JSON parsing.
  Use strict schema: reject duplicate keys, unknown fields, invalid UTF-8/BOM,
  wrong types, non-integer integers, missing fields, unsafe filenames, duplicate
  `(name, arch)`/filename, and excessive sizes/counts all-or-nothing. Require
  exact SHA-256 and exact byte length for every artifact. Source definitions
  live only in strict user-owned `pscku.sources.v1` at
  `$XDG_CONFIG_HOME/pscku/sources.json` (`0600` in `0700` dir, verified owner/mode,
  no symlink) with fields `id`, `kind`, `location`, `fingerprints`,
  `allowed_origins`, `enabled`, and documented `limits` including staleness.
  Unsigned or no-fingerprint external sources are rejected in v1. The root
  helper never reads this registry.
- **INT-06 — External rollback, source isolation, and key import.** Persist last
  accepted revision and raw manifest digest per source ID; reject lower revisions
  and same-revision/different-bytes equivocation, while allowing identical
  idempotent bytes. Namespace cache/state/trust by source ID; never let one
  source's keys or origin authorize another source. Preserve last good snapshot
  only as stale/unverified for read-only display after a failed refresh.
  `source remove` requires explicit destructive confirmation and warns that
  per-source rollback/equivocation memory is lost; never silently reset state.
  Public keys enter the pscku-managed per-source keyring at
  `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` only through explicit `--key-file`
  import of bounded public key material (no network/key fetch) and are verified
  by full fingerprint; the CLI writer must use this same path.
- **INT-07 — External verifier architecture (stdlib-only/no-cgo).** External
  manifest verification MUST fit the Go stdlib-only/no-cgo baseline by invoking
  fixed absolute `/usr/bin/gpg` with a sanitized child environment, a fresh
  private `0700` OS-temporary GPG homedir holding a `0600` `O_EXCL` copy of the
  public ring (for the managed source keyring at
  `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/`, `0700` dirs/`0600` files, no
  symlinks; verification temp artifacts are removed after use), and strict
  `--status-fd` parsing (including all returned signature statuses and explicit
  expected fingerprint/keyring). Fail closed on
  expired/revoked/unknown/disabled keys, bad status, spawn/timeout/parse errors,
  ambiguous results, or unexpected output. Never read user `gpg.conf`,
  trustdb/agent sockets, or inherited `GNUPGHOME`, agent, `PATH`, proxy, or
  credential environment. Official package/keyring verification remains
  delegated to pacman, not this verifier.
- **INT-08 — AUR/source checksum transparency and approval binding.** Surface
  `.SRCINFO` checksum algorithms/values, `SKIP`, weak hashes, mutable VCS
  refs/branches, local paths, and PGP key expectations in review. Prefer pinned
  commits and strong checksums; never pass makepkg integrity-bypass flags by
  default or as config settings. Approval (`pscku.aur.approval.v1`) is not a
  cryptographic signature; it binds `pkgbase`, exact commit SHA, and ordered
  `files[{path,mode,sha256}]` with mode `100644|100755`; any commit, file, mode
  (`100644|100755`), content, rename, delete, or link change invalidates it.
  Error mapping: missing required approval -> `review.required` (exit 5);
  explicitly referenced/queried missing record -> `review.not_found` (exit 4);
  existing mismatched/invalid record -> `verification.failed` (exit 5) with
  diagnostic `planner.review.invalid_approval`.
- **INT-09 — Cache is untrusted.** Recompute declared SHA-256 and exact size while
  streaming downloads or reading cached bytes; reject short/overlong/mismatched/
  truncated bodies before publishing. Store immutable blobs by verified digest
  and metadata separately; cache presence is never proof of authenticity,
  review, approval, or install eligibility. Re-verify cached bytes before use
  via one validated fd/time-of-check-to-use path (`O_NOFOLLOW`, fstat exact
  type/owner/mode/single-link/no special bits, hash/decode same fd; no path
  reopen). AUR cache entries/snapshots are strict-schema bounded records with
  16 KiB record, 8 MiB combined entry, and 256 MiB class limits; only
  successful non-empty snapshots are cached, never empty/negative/error/partial
  results. Ordinary cache reads, offline replay, `cache status`, `cache verify`,
  and `cache prune --dry-run` never quarantine, modify, or delete cache entries/
  blobs and never write cache/state; `cache status`/`verify` never read state,
  while `cache prune` (real and `--dry-run`) reads state references only via a
  bounded snapshot (shared existing state lock only, released before cache
  scanning) and never modifies state/approvals/consents/keyrings/source state.
  Content corruption with valid layout is an online miss/refetch or offline
  `offline.metadata_unavailable`, while unsafe layout fails
  `environment.permission`. `cache verify` validates top-level metadata of
  `tmp/`, `quarantine/`, `workspaces/`, and `git/` without descending or
  counting their contents. Explicit cache lifecycle is `pscku cache prune`
  (interactive stdin+stderr TTY confirmation default **No**, no `--yes`, euid-0
  refusal including `--dry-run`, preview-drift `plan_changed` abort, leaf
  revalidation before unlink, actual summary, closed allowlists including
  8-hex/legacy-4-hex cache quarantine and repair `q-<16hex>`, state-reference
  protection, LRU eviction of only valid AUR entries to cap, no-write/no-prompt
  `--dry-run`) and `pscku repair --cache-maintenance` under the exclusive cache
  maintenance lock + TTY confirmation (quarantine corrupt cache entries/blobs,
  accept legacy+new AUR entries with strict new aur-rpc metadata/bounds and
  legacy v0.2 tolerance, fail closed on unsafe existing locks and only chmod
  new lock fds, protect valid AUR-entry/source-state referenced blobs, recompute
  usage, never evict to cap). Neither path touches pacman cache/DB/locks/package
  files or durable state/approvals/consents/keyrings/workspaces/git/`usage.json`;
  corrupt bytes are never passed to pacman, the builder, or a future installer.
  `aur review`/`build`/`install` never read or fall back to cached AUR metadata.
- **INT-10 — No trust transfer across privilege boundary.** Unprivileged
  verification may inform planning only. pacman re-verifies under its live admin
  policy at transaction time. Local/AUR/external artifacts cannot be installed
  from a user cache path in v1; any future installation requires root-side
  verification on root-opened/staged bytes plus root-owned hook-policy
  enforcement and separate privilege review.
- **INT-11 — External manifest dependency metadata gap.** Manifest v1 carries
  identity/artifact verification fields only and no dependency, `provides`,
  `conflicts`, or `replaces` metadata. Do not infer dependency metadata from
  unverified artifact bytes or live mirrors. Resolution/installs requiring
  dependency metadata for an external manifest fail closed (planner
  `planner.external.metadata_unavailable` / CLI `policy.metadata_unavailable`,
  exit `5`); v1 has no `pacman-repo` adapter, and a future metadata-bearing
  adapter or new validated schema requires separate design and tests.
- **INT-12 — External source kind restriction in v1.** Only `kind=manifest`
  signed sources are loadable in v1. Any `pacman-repo` registry/source-add entry
  is rejected fail-closed with `policy.source_unsupported` (exit `5`) at
  `source add` or registry load before resolution, network access, or elevation.
  A future `pacman-repo` adapter requires a verified parser/policy contract and
  separate tests before this restriction can be relaxed.
- **INT-13 — v0.5 orphan snapshot, config, and digest integrity.** Orphan
  planning reads only strict host config (`pacmanconf.LoadStrict`; unmatched
  Include globs/duplicate repo sections/non-absolute explicit DBPath/empty or
  missing Architecture with no host fallback/invalid-unsupported-over-limit
  HoldPkg patterns fail `config.syntax`, exit 3; ordinary `path.Match` unchanged)
  and exact read-only queries `pacman -Qii --color never` then `pacman -Slq
  --color never` through the single injected runner (production bounded
  `LimitedExecRunner`: fixed `/usr/bin/pacman`, cwd `/`, stdin `nil`, env only
  `LC_ALL=C`/`LANG=C`, stdout/stderr caps 16 MiB/1 MiB for `-Qii` and 4 MiB/1 MiB
  for `-Slq`, 10 s per query/20 s total deadlines, drain/kill/WaitDelay cleanup,
  cancellation propagation). Non-empty stderr or nonzero exit or runner error
  fails closed even on exit 0 without parsing/echoing/logging stderr. fd-based
  no-follow preflight runs before either query (host `/` root identity;
  absolute/clean DBPath; real readable `<DBPath>/local` and real `<DBPath>/sync`;
  regular readable non-symlink `ALPM_DB_VERSION` of size 1..32 bytes containing
  1..18 decimal digits optionally followed by one final LF; each configured
  `<DBPath>/sync/<repo>.db` regular non-symlink size >=1; no writes, locks,
  `db.lck` probes, or directory creation). Parser/snapshot contract is strict:
  required `-Qii` fields (Name, Version, Architecture, Install Reason, Depends
  On, Optional Deps, Provides, Backup Files), reject duplicate package names
  (`ErrDuplicatePackage`) and literal `Architecture None`, missing/0 reason ->
  explicit, 1 -> dependency, any other non-empty reason -> unknown (blocks),
  exact backup statuses `[modified]/[unmodified]/[unreadable]/[missing]`
  (malformed/unknown fails; graph-inert and excluded from digest), bounded
  optional description/entry limits, `ParseNameList` caps/`ErrTooManyRecords`,
  non-null sorted outputs. Snapshot/plan digest covers installed semantic fields
  (name, version, arch, reason, depends, optdepends, provides — not backup
  state), sync literal name set, repository order, HoldPkg patterns,
  config/root/DBPath/architecture fingerprints, policy opt-ins/keep, and an
  orphan-mode domain separator; it excludes wall-clock/freshness, backup status,
  offline, dry-run vs real, `--yes`, TTY/presentation, and keep order/duplicates.
  Ordinary remove canonical bytes/digests remain byte-identical (new `omitempty`
  fields appended at end). Revalidation before elevation maps supplied-digest
  mismatch `plan.stale` (`5`, `plan_digest_mismatch`), cancellation `cancelled`
  (`5`), other second-snapshot failure `plan.stale` (`5`,
  `revalidation_failed`), drift `plan.stale` (`5`, `plan_context_drift`), with no
  elevation/logging. Missing/unsafe local dir fails `local_db_unavailable` (3);
  missing/malformed/unsafe marker fails `local_db_version_invalid` (3); missing
  sync dir or missing configured repo DB or zero configured repos fails
  `sync_repository_missing` (3); symlink/non-regular/empty sync DB or
  empty/invalid sync output fails `sync_db_unavailable` (3) and never yields
  all-foreign success; unsupported ALPM marker/DB version fails
  `local_db_unavailable` (3); preflight `EACCES`/`EPERM` maps
  `environment.permission` (3, `orphan_preflight_permission`); clean-stderr
  malformed query output maps `policy.refused` (5, `installed_metadata_invalid`);
  strict config parse/validation failure maps `config.syntax` (3) and missing/
  unreadable host config or loader I/O failure `config.unreadable` (3,
  `pacman_config_unreadable`). No DB write/`%REASON%` rewrite/`pacman -D`/refresh/
  network, and no durable requested/keep store exists.

### 6.5 Archives, filesystem, path, symlink, and TOCTOU safety

- **FS-01 — Bounded extraction only.** pscku-owned extraction/inspection occurs
  only unprivileged into a freshly created private staging root. Never extract
  into cache/state/system/build roots or a pre-existing shared directory; never
  delegate hostile archive extraction to `pacman`/`libalpm`/`bsdtar` defaults.
- **FS-02 — Raw-byte pathname validation.** Reject empty/NUL/control/invalid
  encodings per policy; reject absolute paths, any `.`/`..` component, empty
  components, path traversal or encoded separators (`%2e`, `%2f`, `%5c`), leading
  slash, ambiguous backslashes/drive letters, and duplicate/colliding normalized
  entries. Do not "sanitize" traversal into a different safe name; reject the
  archive. Apply component/path byte and depth limits.
- **FS-03 — No symlink following.** Resolve every component relative to an opened
  root directory fd with `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` and `openat2`
  (`RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS`, plus `NO_XDEV` in
  private staging where mounts are unexpected) or equivalent checked fd walk.
  Go 1.23's stdlib lacks `os.Root`; implement an internal secure-fs layer or
  explicitly raise the module baseline after review. Do not use path-based checks
  as the containment proof.
- **FS-04 — Link policy.** Default untrusted extraction rejects symlinks and
  hardlinks. For a reviewed source tree, allow only bounded relative symlinks that
  resolve inside the staging root (prefer no `..`), created last after regular
  files/directories, and hardlinks only to regular files already extracted in the
  same manifest. Reject absolute/escaping/magic links and verify observed hardlink
  counts/types/mount identity after extraction.
- **FS-05 — Type and metadata policy.** Accept only regular files and directories
  (plus explicitly allowed reviewed links). Reject devices, FIFOs, sockets,
  sparse/special entries, setuid/setgid/sticky bits, file capabilities, ACLs,
  xattrs (`security.*`, `trusted.*`, `system.*`), and archive owner/timestamps by
  default. Create directories private (`0700`) and regular files with controlled
  owner-only modes; never apply archive UID/GID/modes as root or user.
- **FS-06 — Limit actual decoded bytes.** Bound compressed input, decompressed
  total, per-entry size, entry count, path/component/link/target lengths, metadata
  bytes, depth, and wall time. Count bytes from the actual decoded stream, not tar/
  zip headers or `Content-Length`; abort on overrun, `ENOSPC`, `EDQUOT`, `EIO`, or
  short reads. A failed extraction publishes nothing.
- **FS-07 — Mount/root containment and alternate-root previews.** Verify
  root/staging device and mount identity; reject bind mounts, mount crossings,
  `/proc` magic links, and roots not owned by the expected UID/mode. A root
  prefix/operand used by a privileged operation comes only from root-owned config
  and is opened/validated by root; unprivileged callers never select a root.
  `--root` alternate-root previews stay unprivileged, are never forwarded to the
  helper, and cannot authorize host mutation. Plan/context MUST include the full
  `RootIdentity`: `kind` (`HOST|ALTERNATE_ROOT`), `root_path`,
  `db_path_canonical`, `cache_dir_canonical`, `db_lock_path_canonical` (resolved
  `db.lck` path), effective `hook_dirs`, `allows_host_mutation`, and combined
  `root_fingerprint`, with `root_fingerprint` and all identity fields covered by
  `context_digest`. Any root/cache/DB/lock/hook drift after planning invalidates
  the plan (`planner.plan.stale`) and requires re-resolution. The helper rejects
  caller root/dbpath/cache overrides.
- **FS-08 — Race-safe writes and cleanup.** Create temp files with
  `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC` mode `0600` in a private same-filesystem
  directory; write-all, fsync, and rename atomically without overwriting
  unexpectedly. Use fd-relative `fchmod`/`unlinkat`/`renameat2(RENAME_NOREPLACE)`
  where appropriate; never `chmod`/`chown`/`RemoveAll` an untrusted pathname.
  Cleanup validates its own directory identity and quarantines rather than
  recursively deleting an unexpected tree. Never unlink an active pscku lock or
  touch pacman's `db.lck`.
- **FS-09 — No path derivation from metadata.** Cache/state paths use only fixed
  labels or validated IDs/digests; metadata filenames may be stored as bounded
  data but are not joined into paths until validated as safe basenames and opened
  with containment. Validate `%FILENAME%`, manifest `filename`, source IDs, and
  archive entry names before any filesystem use.
- **FS-10 — TOCTOU-resistant use.** Open and `fstat` the object actually consumed;
  bind verification to file descriptor/digest where practical; reject changed
  type/owner/mode/nlink/mount between checks; re-verify before use. For any future
  privileged install, root opens or copies bytes into root-owned storage and
  verifies there; a prior unprivileged check is never sufficient.
- **FS-11 — v0.5 orphan read-only preflight and no-write guarantees.** Before
  any orphan query, validate host `/` root identity and absolute/clean `DBPath`,
  and use fd-based no-follow open plus `fstat` for `<DBPath>/local` (real readable
  directory), `<DBPath>/sync` (real directory), `<DBPath>/local/ALPM_DB_VERSION`
  (regular readable non-symlink file of 1..32 bytes containing 1..18 decimal
  digits optionally followed by one final LF), and each configured
  `<DBPath>/sync/<repo>.db` (regular non-symlink file size >=1). Never write,
  lock, probe `db.lck`, or create directories on failure; `EACCES`/`EPERM` maps
  `environment.permission` (`3`, reason `orphan_preflight_permission`); missing/
  unsafe local dir maps `local_db_unavailable`; missing/malformed/unsafe marker
  maps `local_db_version_invalid`; missing sync dir or missing configured repo
  DB maps `sync_repository_missing`; symlink/non-regular/empty sync DB maps
  `sync_db_unavailable`; unsupported valid marker/DB version maps
  `local_db_unavailable`; and no host file/DB/config is modified. No direct
  `<DBPath>/local/<name>-<version>/desc` parsing is required or authorized as an
  acquisition contract; the state snapshot is parsed from the exact
  injected-runner `pacman -Qii --color never` then `pacman -Slq --color never`
  stdout and strict parsers are the only acquisition path.

### 6.6 Configuration, cache, state, locking, and recovery

- **STATE-01 — Private roots and exact modes.** pscku-owned cache/state/log/
  workspace roots are user-owned directories mode `0700`, and files written there
  are `0600` unless an immutable blob is explicitly `0400`. Create/open with
  explicit modes, not umask. Verify owner, type, and absence of group/world write;
  refuse symlinked or unsafe private roots rather than repairing paths owned by
  others. The external registry directory is `0700` and file `0600`, owner-only,
  with no symlink. Configuration files follow STATE-02 (non-group/world-writable,
  but need not be unreadable). Public keys for external verification live only
  under `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` (`0700` directories, `0600`
  files, no symlinks); verification uses a fresh private OS-temporary `0700`
  homedir with `0600` `O_EXCL` copies removed after use; root never reads/adopts
  them. Disposable cache roots/directories are `0700`, entry/lock/temp files
  `0600`, canonical blobs exact `0400`, all euid-owned, regular single-link, no
  special bits/symlinks; new AUR entries live only under
  `entries/aur-rpc/<64hex-key>.json` and snapshot blobs under the shared
  `blobs/sha256` store. Read-only cache commands/offline replay never create
  these paths or locks; cache prune (real and `--dry-run`) reads state
  references read-only and never modifies these paths.
- **STATE-02 — Strict, frozen configuration and external registry.** Load only
  `/etc/pscku/config.json`, `$XDG_CONFIG_HOME/pscku/config.json`, or an explicitly
  selected file, never cwd/repository config. Open once, permitting a symlink only
  to the final target, and require the opened regular-file descriptor to have an
  allowed owner (root for system; invoking UID or root for user/explicit) and a
  non-group/world-writable mode. Use a strict decoder: UTF-8 without BOM, no
  duplicate keys, no unknown keys, no `null`, no trailing data, exact
  schema/type/enum, bounded sizes/depth/includes, cycle detection, no remote/glob/
  tilde expansion. Any error rejects the whole config before side effects. Freeze
  the effective config for the invocation. The external source registry is a
  separate strict JSON document `pscku.sources.v1` at
  `$XDG_CONFIG_HOME/pscku/sources.json` (`0600` in `0700` dir, verified owner/mode,
  no symlink, bounded strict decoder) with fields `id`, `kind`, `location`,
  `fingerprints`, `allowed_origins`, `enabled`, and `limits` including staleness.
  v1 accepts `kind=manifest` only; any `pacman-repo` entry is rejected fail-closed
  `policy.source_unsupported` (exit `5`) at add/load before resolution/network.
  Unsigned/no-fingerprint sources are rejected. The root helper never reads it.
- **STATE-03 — Security boundary is code-fixed, not config-dependent.** Config
  has no secret fields, no arbitrary executable/helper/elevation/desktop paths, no
  `PSCKU_ELEVATE`/`PSCKU_DESKTOP_OVERRIDE` keys, no pacman signature/sandbox/
  dependency/confirmation bypass switches, no makepkg integrity bypasses, and no
  raw pacman arguments. Recognized closed-schema AUR build keys are
  `aur.build.backend` (schema-valid closed enum `bwrap|nspawn|podman`, default
  `bwrap`; recognized `nspawn`/`podman` are unsupported in v1 and fail
  `sandbox.unavailable`, exit 3 before build; invalid enum/type/unknown key are
  config errors `config.enum`/`config.type`/`unknown_key`, exit 3),
  `aur.build.network` (default `false`; effective `true` fails `policy.refused`,
  exit 5 before build; per-build network only via `--allow-network` + interactive
  TTY confirmation), and `aur.build.install_after_build` (default `false`;
  effective `true` fails `policy.install_after_build_unsupported`, exit 5 before
  build). These are recognized keys with safe defaults and fail-closed semantic
  rejections; only invalid enum/type/unknown keys are config errors. Per
  `config-format.md`, system config is the base
  and user/profile overrides may change documented user-policy settings
  (`sources.order`, `network`, `ui`); the security boundary is the code-fixed
  helper path/closed grammar/action set, fixed `bwrap` sandbox, signature rules,
  no-local-install rule, and non-configurable security controls. Defaults are
  official-first source order, `bwrap` backend, disconnected build network, no
  automatic install after build, and online mode unless configured. Root helper
  ignores all user config, registry, keyring, state, cache, and logs; host
  pacman/admin policy remains authoritative.
- **STATE-04 — Atomic durable writes.** Persist state/cache metadata/approvals/
  revisions through same-directory temp file, complete write, `fsync`, atomic
  rename, and directory `fsync`; use `RENAME_NOREPLACE` where overwrite is
  forbidden. Commit referenced immutable blobs/directories first, then publish
  metadata, then update durable state last. Treat `fsync`/rename errors as
  failures; do not truncate or overwrite existing good blobs/state.
- **STATE-05 — Crash recovery, unresolved-operation block, and corruption.**
  Corrupt durable state (approvals, revisions, pins, journal) fails closed; never
  silently reset approval/revision state. Deleting state/source memory requires
  an explicit destructive confirmation that warns rollback/replay/equivocation
  memory is lost; `source remove` requires explicit destructive confirmation and
  never silently resets. Any unresolved `PARTIAL` or `UNKNOWN_NEEDS_REVIEW`
  operation continues to block new mutations until explicit recorded
  resolution/repair. Ordinary cache reads, offline replay, `cache status`,
  `cache verify`, and `cache prune --dry-run` never quarantine or modify cache
  entries/blobs and never write cache/state; `cache status`/`verify` never read
  state, while `cache prune` (real and `--dry-run`) reads state references only
  via a bounded snapshot and shared existing state lock (released before cache
  scanning) and never modifies state. A corrupt/missing entry is an online cache
  miss/refetch or offline `offline.metadata_unavailable`, and unsafe layout
  fails `environment.permission`. Explicit cache lifecycle is `pscku cache
  prune` (interactive stdin+stderr TTY confirmation default **No**, no `--yes`,
  euid-0 refusal including `--dry-run`, no-write/no-prompt `--dry-run`,
  preview-drift `plan_changed` abort before deletion, per-leaf revalidation
  before unlink with actual summary, closed allowlists for temp/quarantine/
  corrupt cache metadata/symlinks/orphan blobs including 8-hex production and
  legacy 4-hex cache quarantine plus repair `q-<16hex>`, and LRU eviction of
  valid AUR entries to the 256 MiB cap under state-reference protection) and
  `pscku repair --cache-maintenance` under the exclusive cache maintenance lock
  + TTY confirmation (confirmation-gated quarantine of corrupt cache entries/
  blobs, strict new aur-rpc metadata/bounds and legacy top-level v0.2
  tolerance, fail-closed unsafe existing locks with new-lock-only chmod,
  protection of valid AUR-entry/source-state referenced blobs, usage recompute;
  never evicts to the cap).
  v1 `pscku repair` state/journal actions are idempotent pscku-owned state only
  (checkpoint rebuild, corrupt state preservation/quarantine, recorded
  resolution); neither repair/prune ever modifies pacman cache/DB/lock/package/
  root files or durable state/approvals/consents/keyrings/workspaces/git/
  `usage.json` (prune creates a missing cache `.lock` only inside an existing
  private cache root for real execution), and the root helper never deletes
  pacman `db.lck`.
- **STATE-06 — Locking hierarchy and scope.** Use OS `flock` locks on private
  local files for pscku-owned coordination. Global maintenance, state,
  cache-resource/blob/budget locks are short and MUST NOT be held across
  interactive prompts, network waits, builds, or an elevated pacman child.
  Documented narrow exception: the shared per-source lock
  `<state>/pscku/v1/locks/source-<id>.lock` (used by source lifecycle actions
  and online external state/cache commits, which also acquire the exclusive
  cache maintenance lock `<cache>/pscku/v1/.lock`) may be held across a single
  source refresh's fetch/verify/commit, but never across prompts, builds,
  pacman child, or transaction/build gates. The per-canonical-`DBPath` pscku transaction gate is
  the outer mutation gate held from the pre-launch pin/intent section through
  pacman child exit and the short post-run reconciliation section; the build gate
  is held across a build; cache/state locks may nest only in those short boundary
  sections. v0.3 lock ordering permits `[Maint(Shared|Exclusive)]` followed by
  at most one inner entry/blob/state lock (entry/blob exclusive; state shared
  only for read-only snapshots; state exclusive for state writers/repair), with
  per-source refresh lock always acquired before exclusive cache maintenance and
  never inside it. Cache maintenance lock is acquired first; state lock is
  released before cache scanning/deletion; no cache/state lock is held across
  network I/O, prompts, or long scans. Read-only paths (`cache status`/`verify`,
  offline replay, `cache prune --dry-run`, pre-confirm preview) use existing
  lock files only and never create directories/locks; real prune/repair may
  create a missing cache `.lock` only inside an existing private cache root,
  and prune never creates the state lock. Fixed acyclic order: transaction gate
  -> cache maintenance -> at most one inner state/resource lock; never acquire
  transaction/build gates while holding cache/state/source-refresh locks, never
  hold transaction and build gates together, and never nest long operations
  beyond the documented source-refresh exception. Durable pin/lease records
  protect referenced artifacts across child lifetime and GC observes them; do
  not rely on inherited fds. Never unlink an active lock, auto-break stale locks,
  or touch pacman `db.lck`. Use bounded/fail-fast waits (default 2 s) and typed
  `busy`/lock-unavailable errors; writable locks on NFS/SMB or filesystems
  lacking required semantics are unsupported and fail closed. v0.4 log locks are
  leaf locks over the persistent `pscku.log.lock`/`pscku-audit.log.lock` sidecars:
  logger acquires one stream sidecar flock per record under `MaxLockWait=500ms`
  real-elapsed polling and never acquires state/cache/source/elevation/package
  locks; real `logs purge` acquires operational then audit sidecars through the
  validated `LogsDir` dirfd under one aggregate `LockWait=2000ms` deadline,
  releases audit then operational on failure/cancel, creates missing sidecars
  only after confirmation with `0600`/`O_EXCL`/`fchmod`/`fstat` validation and
  never unlinks them; status/show/dry-run take no locks and sidecar validation
  failures map `environment.permission` (`lock_unsafe`).
- **STATE-07 — Pacman authority.** Never create, modify, `flock` as authority on,
  release, or delete pacman's `<DBPath>/db.lck`, sync/local databases, keyring, or
  cache files outside pacman's protocol. pscku's per-`DBPath` transaction gate is
  an auxiliary per-user advisory gate only; it does not replace pacman's sentinel
  lock and does not exclude other frontends. Root uses its own root-owned
  state/cache or explicit admin path, never a user's; direct pacman and pscku-lock
  absence mean pacman's own lock/policy remains final.
- **STATE-08 — Snapshot/revalidation and plan identity.** Pin source/repository/
  config/keyring/installed-state fingerprints with plans. Plan/context MUST
  include the full `RootIdentity` (`kind`, `root_path`, `db_path_canonical`,
  `cache_dir_canonical`, `db_lock_path_canonical`, effective `hook_dirs`,
  `allows_host_mutation`, and combined `root_fingerprint`) in `context_digest`,
  along with catalog/source revision. `--root` alternate-root previews remain
  unprivileged (`allows_host_mutation=false`), are never forwarded to the helper,
  and cannot authorize host mutation. Before executing a mutation, compare the
  pinned snapshot/context with current state; any root/cache/DB/lock/hook drift
  or other identity change invalidates the plan (`planner.plan.stale`), requires
  re-resolution/re-planning, and forbids elevation. Cache generations are
  immutable; publication uses a single atomic generation pointer. A stale/
  missing snapshot is read-only and blocks new plans; cached metadata/artifacts
  in offline mode are labeled offline/stale with age and revision, and no silent
  override authorizes a new install/upgrade/build.
- **STATE-09 — Source revision memory.** Persist accepted external-manifest
  revision/hash, source registry/keyring/policy provenance, AUR approvals
  (`pkgbase`, exact commit, ordered `files[{path,mode,sha256}]` with mode
  `100644|100755`), and pins so rollback, equivocation, and approval invalidation
  can be enforced (missing required approval `review.required` exit 5; queried
  missing record `review.not_found` exit 4; existing mismatched/invalid record
  `verification.failed` exit 5 with `planner.review.invalid_approval`). Do not
  treat cache metadata, Git refs, or filenames as durable trust state. `source remove` destroys associated state only after explicit
  destructive confirmation warning that rollback/equivocation protection is lost;
  never reset silently. Root helper never reads this user state.
- **STATE-10 — Transaction/recovery honesty.** Record pre-operation intent and
  outcome in durable state without claiming atomic rollback of pacman. Never
  automatically retry or resume an interrupted/uncertain privileged transaction;
  reconcile using read-only evidence and explicit user/admin recovery. Any
  unresolved `PARTIAL`/`UNKNOWN_NEEDS_REVIEW` blocks new mutations until explicit
  recorded resolution or idempotent pscku-owned `pscku repair` (or
  `pscku repair --cache-maintenance` for cache maintenance only). Completed
  operations MUST include `manual_effect_flags` for
  hooks/scriptlets/`.pacnew`/reboot/etc. that reconciliation cannot prove; only
  claim verified success after read-only reconciliation of observed
  postconditions, never from exit status alone.
- **STATE-11 — Durable consent records.** Store `pscku.consent.v1` records at
  `$XDG_STATE_HOME/pscku/v1/consents/<consent-ref>.json` (`0700` directories,
  `0600` files, no symlinks, atomic durable writes). Consent kinds are exactly
  `AUR_BUILD_NETWORK|CONFIRM_MUTATION|SOURCE_REMOVE`; records are retained with
  operation evidence, never cache-GC'd, and removed only by explicit documented
  deletion/reset rules that acknowledge evidence loss (never cache purge/GC or
  silent repair). `source remove` requires a `SOURCE_REMOVE` consent record after
  explicit destructive confirmation; the root helper never reads consent
  records.
- **STATE-12 — v0.5 orphan has no new state/locks.** `remove --orphans` adds no
  pscku config keys, environment variables, state/cache/log/lock paths, or
  durable requested/keep/foreign/optional store; `--keep` is per-invocation only
  (raw caps 1024 occurrences/64 KiB raw bytes before dedup/256 distinct names).
  Planning/acquisition is read-only and creates no files/locks/`db.lck` probes/
  directories; ordinary read-only/refused/euid-0/pre-boundary paths emit no
  logs or state-root files. The only eligible logging is successful real
  non-empty execution after confirmation/revalidation/elevation request
  construction, using existing paths/schema/events with no names/keep/foreign/
  optional data. No production config-path override seam is introduced; tests
  use injected config loader/runner/clock/euid/elevation/logger seams only. A
  standalone `internal/orphans` package does not exist; `internal/officialsearch`
  is unchanged.

### 6.7 Secrets, logging, privacy, and output integrity

- **LOG-01 — Allowlisted structured logs.** Emit bounded JSON Lines from typed
  allowlisted events/fields with schema version, timestamp, component, result,
  error code, and bounded lengths. Never serialize arbitrary maps, whole structs,
  raw `argv`, raw environment, config contents, request/response bodies, or raw
  child stdout/stderr by default. v0.4 fixes `schema_version="1"` and
  `redaction_version="1"`, `MaxRecordBytes=16384`, `MaxFieldBytes=1024`,
  `MaxAttributes=16`, `MaxArrayItems=16`, `MaxInputBytes=65536`; the integration
  wrapper accepts only per-event typed parameters/projections, never arbitrary
  `logging.Fields`, raw text, secrets, or maps. v0.4 integration emits only
  `command.*`, `transaction.*`, `build.*`, and audit `approval.changed` after
  existing gates for eligible real mutations (default-on best-effort, no logging
  disable switch); it never supplies `target_names` (always nil), package names,
  source IDs/locations, URLs/origins, paths, error text, or child output, and
  supplies `package_base`/`commit` only on `build.*`/`approval.changed` and
  `approval_id` only on audit `approval.changed`. The legacy `path` field is
  reserved/unreachable; `log_retained` is always `false` (no build-log
  retention). Diagnostics bundles, telemetry, crash upload, and streaming remain
  absent; `logs.*` never emit structured records; fix caps operational
  `1 MiB`/`5` files/`14 days` and audit `256 KiB`/`4` files/`90 days` are
  compiled, nonconfigurable, with no daily rotation/compression.
- **LOG-02 — Secret exclusion and redaction.** Passwords, askpass/PAM/polkit
  secrets, tokens, cookies, authorization/proxy headers, private keys, agent
  material, and URL userinfo/credential query/fragment values are never logged,
  stored in cache/state, rendered, or uploaded. Typed secret wrappers deny them at
  construction; sanitizer rules strip URL userinfo/query values, bearer/basic/JWT/
  key patterns, known personal paths, usernames, emails, and IP addresses from
  free text on a best-effort fail-closed basis. Never log search query text. v0.4
  applies write-time privacy by construction via the typed allowlist wrapper and
  hardened sanitizer bounds; `logs show` validates on-disk records strictly and
  never echoes rejected raw lines/decoded invalid values/paths, but it performs no
  semantic redaction of schema-valid allowlisted values (displayed structurally;
  sharing output is outside the contract). `logs status` emits only fixed
  metadata/counts/booleans, and `logs.corrupt`/other `logs.*` error details carry
  only fixed operation/stream/recognized canonical basename/line/reason/limit
  fields, never raw content, values, paths, or causes.
- **LOG-03 — Injection and terminal safety.** Untrusted strings (package metadata,
  Git/HTTP fields, errors, helper output, log lines) are sanitized: reject/NUL-
  strip invalid encodings, remove/escape C0/C1 controls, CR/LF, DEL, ANSI/terminal
  escapes, cap length, and JSON-encode. Fixed templates are used for messages.
  Logs loaded from disk are schema-validated and escaped before terminal display;
  never evaluate/source log or metadata content. v0.4 validates raw log lines as
  untrusted input: UTF-8 with no BOM, raw C0 controls other than `\n`, DEL, C1,
  U+2028/U+2029, and Unicode bidi/format controls (category `Cf`, including at
  least U+061C, U+200E, U+200F, U+202A..U+202E, U+2066..U+2069) fail
  `control_character`; forbidden decoded controls fail `invalid_value`; strict
  compact JSON rejects whitespace/duplicate keys/unknown fields/trailing data;
  the writer strips the same control class before emission. `logs show` fails
  closed `logs.corrupt` on the first invalid record in deterministic order with
  exact record/directory details and no partial output/rejected raw echo; human
  output uses compact JSON rendering with control/bidi escaping (and no ANSI/
  terminal control sequences). `logs show` corruption after the bounded stop
  point (512 records/8 MiB) is undetected.
- **LOG-04 — Private sinks, fixed helper audit, locks, and rotation.** User logs/
  audit are private user-owned `0700` dirs and exact `0600` regular files under
  `$XDG_STATE_HOME/pscku/logs/` (`pscku.log` operational; `pscku-audit.log`
  audit; canonical rotations `pscku.log.<N>`/`pscku-audit.log.<N>` with
  `N` matching `^[1-9][0-9]{0,17}$`, `.999` canonical; persistent lock sidecars
  `pscku.log.lock`/`pscku-audit.log.lock`), opened dirfd-relative with
  `O_NOFOLLOW|O_CLOEXEC` (`O_NONBLOCK` for content; `O_EXCL` on create), checked
  for regular type/euid owner/exact `0600`/`nlink=1`/no special bits and directory
  identity. Unknown/noncanonical entries are never opened/validated/renamed/
  unlinked; lock sidecars are never unlinked. Root helper audit is written only
  to the fixed root-owned sink `/var/log/pscku/helper-audit.jsonl` (directory
  `0700`, file `0600`, root-owned), never a caller/config path, and setup/write
  failure before spawn fails closed; it is separate from user logs and the helper
  never reads user logs. Rotation is bounded by compiled fixed caps (operational
  `1 MiB`/5 files/14 days; audit `256 KiB`/4 files/90 days; no daily rotation or
  compression), serialized by per-stream flocks with nonblocking polling bounded
  by `MaxLockWait=500ms` per record (real elapsed time; timeout drops only that
  record), and validates trailing records/targets before mutation. Real
  `logs purge` uses persistent sidecar locks operational then audit under one
  aggregate `LockWait=2000ms` deadline, creates missing sidecars `0600` only after
  confirmation, releases audit then operational, and never unlinks sidecars.
  Logging failures do not leak values or abort normal non-privileged operations;
  mandatory helper audit failures fail closed before pacman spawn. No logging
  disable config/flag/env switch exists.
- **LOG-05 — No raw system log adoption.** Unprivileged core pscku must not write
  private data into `/var/log/pacman.log`, syslog, or the system journal; treat
  pacman logs as administrator-owned and possibly world-readable. The root helper
  audit sink is separate from both pacman logs and user logs; the helper never
  reads user logs. v0.4 `logs.*` commands never touch pacman logs, journald,
  helper audit, cache, workspaces, or state/approvals/keyrings; `logs show`
  validation is structural only (no authenticity/integrity claim) and `logs
  purge` removes only recognized canonical active/rotated files (no secure erase;
  backups/snapshots/open fds remain). Any future administrator-configured logging
  service requires separate review. Do not claim local logs are tamper-proof;
  same-user attackers can alter user-owned logs. Stronger integrity requires
  external/admin-controlled audit forwarding, not a local promise; v0.4 provides
  no hash chain/signature/forwarding.
- **LOG-06 — Local-only privacy defaults.** Diagnostic bundles are generated only
  on request, masked by default, previewed before sharing, and never uploaded
  automatically; v0.4 does NOT implement diagnostics bundles, telemetry, crash
  reports/upload, or log export/streaming. Telemetry is off/absent in v1/v0.4 and
  absent in offline/CI/non-interactive mode; no telemetry endpoint, queue,
  consent purpose (`local_logs`/`diagnostics`/`crash_reports`/`usage_telemetry`
  are schema values only), or environment variable (for example
  `PSCKU_NO_TELEMETRY`) exists in v0.4. Any future telemetry requires explicit
  granular opt-in, exact payload preview, revocation, data minimization, short
  retention, and a new security/privacy review. v0.4 structured logging is
  local-only, default-on with no disable switch, bounded by fixed caps, and
  retains no build logs/child output; `logs purge` does not delete state/
  approvals/consents/keyrings/source state/cache and is the only log deletion
  surface (interactive default-No TTY confirmation, no `--yes`, euid-0 refused).
- **LOG-07 — Desktop and cache/log privacy.** v1/v0.4 CLI emits no desktop
  notifications; the desktop notification contract is dormant/deferred/future.
  If later explicitly enabled, notifications must contain no secrets or raw
  command output and are treated as public to the session. Cache/state/logs may
  reveal installed software, queries, and build activity; keep them local,
  private from other local users, and support purge/clear actions that include
  recognized log rotations without deleting separate approval/rollback state.
  v0.4 logs status/show/purge access only `LogsDir` (never config/state/cache/
  workspaces/helper audit); purge preserves unknown/noncanonical entries, lock
  sidecars, and all durable state/approvals/consents/keyrings/source state;
  `logs show` structural display of schema-valid values is not an export/
  sanitization guarantee and output sharing is outside the contract; euid-0
  `logs.*` refusal keeps root from inspecting/purging user logs. v0.3 AUR cache
  privacy: raw request terms, raw target lists, request URLs, query strings,
  headers, and raw upstream packets never appear in entry metadata, filenames,
  lock names, snapshot metadata/request fields, quarantine reasons, lifecycle
  outputs (`status`/`verify`/`prune`), verify findings, cache/store errors,
  transport errors, or warnings. Normalized snapshots inherently contain
  returned `name`, `pkgbase`, `version`, and `description` values; for `info`,
  queried names may equal returned names/pkgbases so the target list can be
  inferred. Immediate command success/errors may include v0.2-compatible
  validated operands/returned names (for example `package.not_found` and
  `choice.required`), but offline/cache/transport error details/messages never
  echo query terms/targets/URLs or raw transport text. Quarantine reasons are
  bounded categories/details with no cached content/terms/targets/response
  bodies. Cache keys are SHA-256 of low-entropy query terms: they avoid
  plaintext terms in filenames/metadata but are not cryptographic secrecy
  against an attacker who can read the cache and brute-force candidate terms.
- **LOG-08 — Bounded error/diagnostic output and canonical diagnostic shape.**
  Error messages contain stable codes plus sanitized bounded detail; never
  `err.Error()` raw if it may include paths/URLs/headers/secrets, and never dump
  environment/config to troubleshoot. Diagnostics use read-only probes and
  user-selected explicit output paths (diagnostic bundle generation is not
  implemented in v0.4). v0.4 `logs.*` errors use exact bounded details:
  `logs.corrupt` record-level
  `{"operation":"logs.show","stream":"operational"|"audit","file":"<recognized
  canonical basename>","line":<1-based>,"reason":"<closed record reason>"}` or
  directory/budget-level
  `{"operation":"logs.show"|"logs.purge","stream":null,"file":null,"line":0,
  "reason":"scan_limit"|"revalidate_limit"}`;
  `environment.permission` reason `logs_dir_unsafe`/`entry_unsafe`/`lock_unsafe`;
  `environment.state_unavailable` reason `logs_unavailable`;
  `environment.lock_busy` includes `wait_ms`; `io.error` details only
  `{"operation":<op>}`; `consent.required`/`cancelled` include closed reasons;
  `policy.root_execution_denied` includes only `{"command":"logs.<verb>"}`.
  No raw content, decoded invalid values, absolute paths, causes, or secrets may
  appear; `logs.status` never returns `logs.corrupt`. Where diagnostics are
  represented as JSON, they use the shared canonical shape: lowercase fields
  `severity`
  (`warning|error`), `code`, `stage`
  (`resolve|fetch|verify|build|elevate_install|record_state|all`), `message`,
  optional `subject`, `details` object, optional `hint`, and optional `retryable`
  (`none|bounded_idempotent|after_replan`); no `schema` field and no uppercase
  field names/values. Skip/warning-only diagnostics (`planner.dependency.ignored`,
  `planner.hold.target`, `planner.replace.ignored`/`planner.replace.declined`,
  `planner.cycle.runtime`, `planner.source.shadowing`,
  `planner.source.selector_override`, provider-scan unsupported-arch/
  candidate-skipped diagnostics, `planner.source.usage_excluded`,
  `planner.version.downgrade_unsupported`, and
  `planner.dependency.split_virtual_constraints`) are warning/non-failing unless
  a separate blocking diagnostic exists; only blocking instances map to
  policy/exit errors, and the canonical lowercase Diagnostic shape remains
  mandatory.
- **LOG-09 — v0.5 orphan logging eligibility and bounded errors.** Successful
  real non-empty `remove --orphans` executions are eligible only after
  confirmation, revalidation, and elevation request construction and emit only
  the existing four operational events (`command.start`, `transaction.start`,
  `transaction.finish`, `command.finish`) with `operation:"remove"`,
  `backend:"pacman"`, and `target_count` equal to the exact final helper operand
  count; no package/keep/foreign/optional/optional_of/required_by names or raw
  snapshot data are logged, no schema/redaction/event/field/`MaxAttributes`
  change occurs, and no logging disable switch is added. Dry-run, no-op,
  refusals/declines/stale/euid-0/root/offline/unattended and pre-boundary
  failures emit nothing and create no logs/lock/state artifacts; post-boundary
  helper failures/cancellations emit finish events once each with existing
  `result`/`error_code`/`exit_code` mapping; logging failures are non-fatal.
  Warning stderr format is exactly `pscku: warning: <message> [<code>]` with
  fixed order `metadata.stale`, `remove.include_foreign`,
  `remove.include_optional`, `remove.hold_excluded`, `remove.backup_files` (last
  and never on no-op), each at most once, existing config warnings prepended;
  internal `planner.orphan.*` diagnostics are never user-facing. Orphan error
  details are bounded without raw DB/stderr/environment/secrets and include exact
  `{"command":"remove"}` for `policy.root_execution_denied` and
  `{"operation":"remove","reason":"alternate_root_unsupported"}` for
  `policy.root_override_denied`. Orphan euid-0 refusal is environment-free (no
  `LookupEnv`), and root never constructs a logger or reads/writes user logs.

### 6.8 Network, external sources, and offline operation

- **NET-01 — Transport safety.** Remote requests use HTTPS with system trust-store
  certificate and hostname verification; never disable verification or inherit
  insecure TLS settings. Missing CA trust fails closed. Credential-bearing URLs
  (userinfo, auth query values) are rejected.
- **NET-02 — External URL/origin/rules and source kinds.** Source and manifest
  URLs are HTTPS only, no query/fragment/userinfo/backslash/control characters.
  Package URLs resolve only under the manifest directory or configured exact HTTPS
  origins; percent-encoded separators/dot segments are rejected before decoding.
  No redirects in v1. v1 supports signed manifest sources only; `pacman-repo`
  sources are rejected `policy.source_unsupported` (exit `5`) at add/load before
  any network request.
- **NET-03 — SSRF controls.** Resolve host once, inspect every IPv4/IPv6 answer
  after IPv4-mapped/NAT64 normalization, reject loopback/private/link-local/
  multicast/unspecified/special-purpose ranges, and connect to the validated IP
  while preserving original host/SNI/Host. Revalidate any future retry/redirect;
  do not allow ambient proxies to bypass destination validation.
- **NET-04 — Bound all transfers.** Apply connect/read/header/body/total timeouts,
  response/manifest/signature/package byte caps, count limits, decompression caps,
  and streaming hashing. Do not trust `Content-Type`, `Content-Length`, ETag, or
  server-supplied filename for identity/integrity; verify signed metadata and
  digest/size.
- **NET-05 — Offline by construction; mutations refused.** Explicit offline mode
  disables network by configuration before DNS/socket activity, including
  telemetry/updates. Offline mode is read-only for mutations: real
  install/remove/upgrade mutations fail closed with `offline.refused` (exit 3),
  with no silent override. Cached metadata/artifacts remain usable only for
  read-only views and are labeled offline/stale with age and revision/source
  identity when integrity/source state still verify; stale or missing data blocks
  new plans and fails explicitly. AUR `search`/`info` offline replay is read-only
  zero-write, makes zero network/client calls, labels `offline:true, stale:true`
  (TTL irrelevant, `revision:null`, age `null` on rollback), and fails
  `offline.metadata_unavailable` (exit 3, details `operation` and
  `offline:true`, no terms/targets) on a missing/corrupt entry; auto offline
  search keeps warning `source.unavailable` on miss/corruption, and auto offline
  info keeps unresolved-target `offline.metadata_unavailable` details. Cache
  commands never load config/profile/offline env, reject `--offline`, and make
  no network calls. No partial resolution or mutation is allowed offline.
- **NET-06 — AUR politeness and scope.** Send explicit user agent, use documented
  RPC/Git endpoints with encoded path/query parameters, enforce response/count
  limits and backoff, and never cache application errors, empty results, or
  partial results as successful/negative entries. AUR metadata/cache/snapshot is
  never approval, review, build eligibility, or install authority. Online cache
  reuse is bounded by a fixed 300 s TTL; only transport-only failures (DNS/
  connect/refused/reset/unreachable/timeout/EOF/body-read before JSON) may fall
  back to an existing valid stale entry (`offline:false, stale:true`) without
  rewrite/touch; non-2xx/API/RPC/parse/schema/TLS/integrity/limit/validation/
  cancellation failures never fall back and never write cache entries.
  `aur review`/`build`/`install` never read or use cached AUR metadata.
- **NET-07 — v0.5 orphan offline/no-network rules.** Orphan planning performs no
  network and never refreshes sync databases. Real `remove --orphans` offline
  (CLI `--offline`, effective offline, or `PSCKU_OFFLINE`) fails `offline.refused`
  (exit 3) before snapshot/helper/elevation; dry-run uses only current local/sync
  DB snapshots. Freshness is per configured repository in order from sync-DB
  mtime only: a valid positive mtime sets `fetched_at` UTC RFC 3339,
  `revision:null`, and `age_seconds` from `Now` when `now >= mtime`; clock
  rollback (`now < mtime`) keeps `fetched_at` as the UTC mtime with
  `age_seconds:null, stale:true`; missing/invalid mtime sets `fetched_at:null`,
  `age_seconds:null`, and `stale:true`; `stale = effectiveOffline ||
  unknown/invalid mtime || clock rollback (now < mtime) || age > 24h`. It emits
  advisory `metadata.stale` when any stale and is recorded outside the digest.
  Missing/unsafe local dir fails `local_db_unavailable` (3); missing/malformed/
  unsafe marker fails `local_db_version_invalid` (3); missing sync dir or
  missing configured repo DB or zero configured repos fails
  `sync_repository_missing` (3); symlink/non-regular/empty sync DB or
  configured repos with empty/invalid sync names fails `sync_db_unavailable`
  (3); preflight `EACCES`/`EPERM` maps `environment.permission` (3,
  `orphan_preflight_permission`); `--include-foreign` never overrides
  fail-closed handling and never produces all-foreign success. Unsupported
  future ALPM markers/DB versions fail `local_db_unavailable` (3); no
  automatic refresh, stale override, or network fallback exists.

### 6.9 Package installation, hooks, and build/install artifacts

- **PKG-01 — Official-only explicit installation.** v1 installs only
  official-repository packages through the fixed helper action; a successful
  build/review never authorizes install. Installing requires explicit interactive
  user action with stdin+stderr TTYs (unattended/non-TTY fails
  `policy.unattended_unsupported`) and the fixed helper transaction; the
  recognized `aur.build.install_after_build` key defaults false and effective
  true is rejected `policy.install_after_build_unsupported` (exit 5) before build
  (see BUILD-07), so configuration cannot enable automatic installation. Only
  PROVIDER ambiguity has a v1 interactive selection; explicit ignored targets
  fail `policy.refused` with no opt-in override, pre-known conflicts fail
  `policy.refused`, and origin changes fail `policy.refused`. HoldPkg is
  removal-only and never participates in install/upgrade/dependency resolution.
  The CLI unattended/non-TTY/`--no-input` mutation gate runs before config/
  planner resolution and always returns `policy.unattended_unsupported` (exit 5),
  including held removals; `policy.holdpkg`/`planner.hold.refused` applies only
  to planner/API-level noninteractive held-removal evaluation outside that gate.
  Interactive TTY removal of a held target emits warning `planner.hold.target`
  and proceeds to pacman's preserved HoldPkg prompt (default No, final; `--yes`
  cannot pre-answer). Local/AUR/external artifact installation fails closed
  `policy.verified_staging_unavailable` before consent/elevation.
- **PKG-02 — Hook/scriptlet risk and v1 scope.** Installing any package can run
  root-equivalent hooks/scriptlets including `.install`, systemd units, and
  `.hook` payloads. v1 covers only official-repository installs and preserves the
  host's pacman/admin hook configuration and policy; pscku makes no advisory
  hook-security claim for future AUR/external/local installs. Any static or
  advisory hook inventory in review is diagnostic only and never a security
  boundary or installation authorization.
- **PKG-03 — Preserve host hook/scriptlet policy; future hook controls only as
  enablement prerequisite.** v1 official-only installs preserve host
  pacman/admin hook configuration and let pacman execute configured
  hooks/scriptlets and signature/sandbox policy. Do not expose
  `--dbonly`/`--noscriptlet` as hook bypasses, and do not claim hooks are skipped
  using `--dbonly`. Preventing package payloads from silently overriding admin
  hook directories is a future/enablement prerequisite only, not a v1 claim or
  advisory security control. Any future local/AUR/external installation remains
  blocked until the root helper loads a root-owned hook-policy snapshot and
  independently enforces guarded/strict allow/deny/mask/validation rules,
  payload/admin-hook override protections, and PostTransaction same-transaction
  hooks before spawning pacman.
- **PKG-04 — Honest hook/post-transaction state.** A privileged transaction that
  exits 0 does not prove post-hooks completed or system state converged (post-
  hooks may fail/be skipped after commit; no rollback). Completed operations MUST
  include `manual_effect_flags` for hooks/scriptlets/`.pacnew`/reboot/etc. and only
  claim verified success after read-only reconciliation; surface failures/unknown
  state and do not auto-kill an active pacman hook/transaction or delete its lock.
  Advisory hook inventory is not proof of execution or security.
- **PKG-05 — Validate artifacts before future use.** Build/cache outputs must be
  regular files matching expected names/types/sizes/digests and are still
  untrusted package data. They enter publishable cache/approval only after
  validation; none grants installation rights, signature trust, or authority to
  expose on a root-visible path.
- **PKG-06 — Future untrusted-install prerequisites.** Before enabling local/AUR/
  external artifact installation, require all of: (a) root-owned staging and
  root-side byte/signature verification; (b) root-helper-enforced root-owned hook
  policy snapshot with guarded/strict allow/deny/mask/validation, payload/
  admin-hook override protections, and PostTransaction same-transaction hook
  enforcement; (c) separate privilege review and tests. Until then such installs
  fail closed `policy.verified_staging_unavailable`.
- **PKG-07 — v0.5 orphan removal boundary.** For `remove --orphans`, pacman
  through the unchanged fixed helper remains final authority for dependency
  resolution, `HoldPkg` prompts (preserved default No), and `.pacsave` backup
  retention; pscku never claims rollback/transaction atomicity. The helper
  receives only the exact sorted final target list via its unchanged `remove`
  action and unchanged audit sink; no `--nosave`/`--recursive`/`-Rs`/`-Rns`/
  `-Rc`/`-Rss`/`--nodeps`/`--dbonly`/`--noscriptlet`/`--noconfirm` or
  `pacman -D`/`%REASON%` rewrite is generated. euid-0 refusal for every executed
  orphan invocation including dry-run and `--root`/alternate-root denial occur
  before any query, prompt, or elevation; protected roots (explicit/unknown-
  blocker/`--keep`/`HoldPkg`/foreign/optional defaults) are never silently
  removed; graph/output caps and fail-closed DB/config/zero-repo/empty-sync rules
  prevent partial execution.

## 7. Module responsibility mapping

The names below are logical modules from the planning architecture; the current
v0.5.0 Go package layout under `internal/` and `cmd/` follows these module names
for the narrowed implemented/target surface (including cacheentry/aurcache/
cachemanage/cacherefs support for the v0.3 cache contract,
`internal/logging` plus the new `internal/logmanage` lifecycle package,
`internal/app/logs.go`/`logging_session.go` handlers/seams, and
`internal/errs.CodeLogsCorrupt` for the v0.4 logging contract, plus v0.5
`internal/orphan` (pure), `internal/orphanacq`,
`internal/pacparse` additive strict parsers,
`internal/pacman/limited_runner.go`, additive `internal/plannerbridge` fields/
resolve branch, and `internal/app/orphans.go` orchestration).

| Module | Security responsibilities | Must not own / assume |
| --- | --- | --- |
| `backend` | Official-repository adapter (`pacman`/`pacman-conf` argv runners), plan/snapshot revalidation (including root/DB/cache/lock identity), elevation client request construction, the fixed root-owned non-setuid helper at `/usr/lib/pscku/pscku-helper` (closed grammar/action set, authoritative revalidation, fixed argv/env/cwd/stdio mapping, fail-closed audit at `/var/log/pscku/helper-audit.jsonl`), pacman policy/signature enforcement delegation, transaction outcome/manual-effect recording, per-DBPath transaction gate. | AUR/network/Git parsers, GUI/password/askpass/`zenity`/`kdialog`/`sudo -S` handling, archive extraction, user-config/registry trust, root orchestration, reading user config/state/logs as root, arbitrary pacman flags/`--noconfirm`, paths/URLs/`-U`, setuid, direct fallback to sudo pacman, local package install v1, missing helper stdio redirection. |
| `aurbuild` | AUR RPC/Git clients, disposable advisory normalized AUR metadata cache service (fixed TTL/caps, canonical keys/batches, transport-only stale fallback, read-only offline zero-write replay, euid-0 no-cache-write, no negative/error caching), bounded `.SRCINFO` pure parser, review/diff/approval state transitions (`pscku.aur.approval.v1` with `files[{path,mode,sha256}]` and mode `100644|100755`), safe tree materialization, build workspace lifecycle, fixed `bwrap` sandbox policy/preflight, recognized `aur.build.backend` (`bwrap|nspawn|podman` schema enum; default `bwrap`; recognized non-bwrap `nspawn`/`podman` unsupported in v1 -> `sandbox.unavailable` exit 3; invalid enum/type/unknown key -> config errors exit 3), `aur.build.network` (default false; effective true `policy.refused` exit 5), and `aur.build.install_after_build` (default false; effective true `policy.install_after_build_unsupported` exit 5), fixed admin-provisioned rootfs containing required build/check deps, unmet deps fail `build.failed`/details `planner.build.dependency_unmet` exit `1`, sanitized `makepkg` environment/argv, per-build `--allow-network` explicit interactive TTY approval/audit, artifact validation; future-install stays blocked `policy.verified_staging_unavailable`. | Root operations or installation, sourcing `PKGBUILD` for metadata, host `makepkg`/plain chroot/fakeroot/unsandboxed or backend-fallback, `makepkg --install`/`--syncdeps`/`install_after_build` execution, auto-installing AUR build deps, trusting AUR metadata/cache as approval or letting review/build/install use the metadata cache, storing build secrets, claiming advisory hook scanning is a security control. |
| `archive` | Bounded archive/package/database parsing and unprivileged safe extraction; fd-relative no-follow containment; link/type/mode/xattr rejection; URL/origin/SSRF checks for artifact intake; checksum/digest/size and detached-manifest signature verification via fixed `/usr/bin/gpg` with private homedir/sanitized env/strict `--status-fd`; explicit `--key-file` public-key import into `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/`; registry schema validation accepting only `kind=manifest` and rejecting `pacman-repo` `policy.source_unsupported`; quarantine of corrupt intake; fail closed when manifest lacks required dependency metadata. | Executing extracted code or package hooks/scriptlets, privileged extraction, trusting metadata after signature alone, using pathname checks as containment, weakening pacman verification, GPGME/cgo dependency, reading user gpg config/agent, inferring external dependencies from unverified bytes, hook-security claims, accepting `pacman-repo` in v1. |
| `desktop` | Dormant/deferred/future only: no v1 CLI notification surface; future explicitly enabled sanitized session detection/allowlisted helper environments excluding elevation/askpass/credential vars and safe output escaping. | Any v1 CLI notification/hook surface, password/askpass/`zenity`/`kdialog`/`sudo -S`/elevation helpers, `PSCKU_ELEVATE`/`PSCKU_DESKTOP_OVERRIDE`, authorization or security-policy decisions, reading/writing secrets/logs, choosing helper/elevation binary from env/PATH, automatic backend fallback, browser/network logic. |
| `state` | Strict config load/freeze and admission checks (system base + documented user/profile overrides), strict `$XDG_CONFIG_HOME/pscku/sources.json` registry (manifest-only, `pacman-repo` rejected) and keyring handling at `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/`, private cache/state/workspace root ownership/modes, atomic durable writes (blob durable before entry; universal `tmp/pscku-tmp-<32hex>`), generation/source revision/approval/pin/consent storage (`$XDG_STATE_HOME/pscku/v1/consents/<consent-ref>.json` retained with operation evidence, no cache GC), lock hierarchy (shared/exclusive maintenance then at most one inner entry/blob/state lock, per-source refresh lock before exclusive maintenance, per-DBPath transaction gate, build gate, pins/leases, v0.4 logging stream sidecar locks operational-then-audit under one aggregate 2000 ms purge wait and bounded 500 ms per-record logger wait; read-only existing-lock-only acquisition), unresolved-operation block and idempotent pscku-state repair, explicit `pscku repair --cache-maintenance` (quarantine/usage recompute/state-reference protection, never LRU evict) plus explicit `pscku cache status|verify|prune` lifecycle (zero-write read/verify/dry-run; interactive default-No confirmation, euid-0 refusal, closed allowlists, LRU eviction to fixed cap, preview-drift abort), structured allowlisted default-on best-effort user logging/redaction/telemetry-off with fixed nonconfigurable caps/no disable switch/no build-log retention, config/cache/state path safety; v0.5 adds no new state/config/cache/lock path, durable requested/keep store, or production config-path override seam (strict orphan config is read through the app-injected loader only). | Storing secrets, editing pacman databases/locks/config/keyring, escalating privileges, trusting or reading user state/config/registry/logs from root/helper, weakening code-fixed security settings through config, treating cache as trust/approval, touching `db.lck`, automatic cache cleanup outside explicit `cache prune`/`repair --cache-maintenance`, cache-GC'ing consent records, quarantining on ordinary read/verify, logs reading/writing config/state/cache siblings, semantic redaction/export claims for `logs show`. |
| `internal/orphan` (v0.5, new pure) | Pure orphan graph/model/selection/digest code: protected-root/`--keep`/`HoldPkg`/foreign/optional policy, all-satisfier version-aware `depends`/`provides`, optional references (no `replaces`/`conflicts`/`makedepends`/`checkdepends` edges), self-dependency blocker (self-`provides` alone harmless), unknown-reason blocker, candidate classification precedence `cycle` > `seed` > `cascade` with `reason:"dependency"`, deterministic bytewise ordering, fixed caps/overflow blockers (`graph_limit_exceeded`/`target_limit_exceeded`), domain-separated snapshot/plan digest with exact inclusion/exclusion, conservative pure `fnmatch(0)` subset for `HoldPkg` (ASCII literals/`*`/`?`/documented simple brackets only; no escaping/`^`/POSIX classes/malformed ranges), one-time indexes, iterative SCC, no all-pairs scanning, DTOs separate from internals. | File/process/network I/O, `internal/app`, elevation/helper, `internal/plannerbridge`, `internal/officialsearch`, or unbounded recursive traversal; any mutation/DB write/`%REASON%` rewrite/refresh/durable keep store; fallback to `path.Match`/shell/glob; trimming/truncating output. |
| `internal/orphanacq` / `internal/pacparse` / `internal/pacman/limited_runner.go` (v0.5) | Bounded read-only acquisition: strict config adaptation via additive `pacmanconf.LoadStrict` (unmatched Include globs/duplicate repo sections/non-absolute DBPath/empty/missing Architecture/invalid-unsupported-over-limit HoldPkg `config.syntax`), fd/no-follow preflight (host `/` root identity, absolute/clean DBPath, local/sync dirs/DBs, `ALPM_DB_VERSION`), single injected runner exact vectors `pacman -Qii --color never` then `pacman -Slq --color never` with same runner/first-failure stop, `LimitedExecRunner` fixed `/usr/bin/pacman`, cwd `/`, stdin nil, env only `LC_ALL=C`/`LANG=C`, caps (16 MiB/1 MiB `-Qii`; 4 MiB/1 MiB `-Slq`), 10 s/20 s deadlines, cancellation/drain/kill/WaitDelay cleanup; strict `ParseQii`/`ParseQiiInstallReason`/`ParseNameList` caps/sentinels/backup statuses; fail-closed stderr/nonzero/runner/malformed/zero-repo/empty-sync errors. | Network/sync refresh/shell/extra argv/overrides; direct `<DBPath>/local/<name>-<version>/desc` parsing contract; production config-path override seam; writes/locks/`db.lck` probes/dir creation; logging/echoing stderr; unbounded child output/records; background child leaks. |
| `internal/plannerbridge` / `internal/app/orphans.go` / `internal/cliargs` / `internal/app` / `internal/errs` (v0.5 changes) | Additive `plannerbridge` selection/request/context/install adapter fields appended at end with `omitempty`, digest binding/domain separation, resolve branch; ordinary canonical bytes/digests unchanged. `internal/app/orphans.go` orchestration: strict config seam `Deps.LoadOrphanConfig` defaulting to `LoadStrict("/etc/pacman.conf")`, `Deps.OrphanRunner` defaulting to bounded `LimitedExecRunner`, zero-operand/keep/raw-cap validation order, euid-0 environment-free step-6 refusal, `--root` step-4/applicability and alternate-root denial, dry-run/no-op/preview/confirmation/`--yes`/second-snapshot revalidation, exact optional `orphans` output/freshness, fixed warning order/stderr format, and unchanged four-event logging eligibility only after confirmation/revalidation/elevation request construction; `cliargs` option metadata/applicability/help both usage lines; `errs` existing families/new rows and exact details. | New helper action/wire/audit or logging schema/event/field/switch; reading/writing pacman DB/`%REASON%`/sync DBs/locks; root read-only admission or root logger for orphan mode; durable requested/keep store; any production config path seam; leaking names/keep/foreign/optional to logs; claiming tests passed. |
| `logging` / `logmanage` (v0.4 concrete packages) | `internal/logging` hardened writer: closed event/field allowlists (`schema_version`/`redaction_version="1"`), typed fields, strict validation/sanitize/emit conformance, canonical rotation grammar `^[1-9][0-9]{0,17}$` (`.999` canonical; unknown preserved), fixed nonconfigurable caps (`1 MiB`/5/14d operational, `256 KiB`/4/90d audit; `MaxRecordBytes=16384`, `MaxFieldBytes=1024`, `MaxAttributes=16`, `MaxArrayItems=16`, `MaxInputBytes=65536`, `MaxLockWait=500ms`, `MaxScanEntries=1024`), `0700`/`0600` dirfd-relative no-follow/euid/nlink/no-special-bit validation, persistent never-unlinked lock sidecars, bounded flock/rotation/retention/fsync, trailing-record validation, additive `error_code` allowlisting on `transaction.*`/`build.*`, non-fatal errors. `internal/logmanage` bounded lifecycle: `Status` metadata-only zero-write, `Show` deterministic strict-schema fail-closed `logs.corrupt` bounded 512 records/8 MiB, `PreviewPurge` zero-write SHA-256 within 64 MiB, `Purge` confirmed real execution with operational-then-audit dirfd locks under aggregate 2000 ms deadline, independent 64 MiB under-lock hash revalidation, unknown/lock/state preservation, unlink only canonical planned leaves via dirfd-relative `unlinkat`, fixed limits/typed bounded errors/opaque plan. `internal/app`/`internal/cliargs`/`internal/errs` own euid-0 refusal, no-config/state/sibling access, help/applicability, TTY default-No prompt, lazy typed logging session, and `logs.corrupt` runtime mapping. | Importing app/config/state/cache/errs into logmanage/logging in violation of package boundaries; reading config/state/approvals/consents/keyrings/source-state/cache/workspaces/helper audit/pacman/journald from `logs.*`; root access to user logs; writing/deleting log records from `logs.*`; unlinking lock sidecars/unknown entries/state; semantic redaction/export/tamper-evidence claims; configurable limits/disable switch/daily rotation/compression/build-log retention/telemetry/diagnostics bundle/crash upload. |

### Requirements-to-module matrix

| Requirements | Primary module | Supporting modules | Notes |
| --- | --- | --- | --- |
| PRIV-01..08 | `backend` | `state` | Helper/closed grammar/elevation boundary/stdio mapping/audit in `backend`; root precheck and frozen config/registry/lock storage in `state`. |
| BUILD-01..09 | `aurbuild` | `archive`, `state` | Review/Git/approval mode binding/fixed bwrap build/rootfs-dep fail-closed/network approval in `aurbuild`; archive/input validation and workspace privacy shared with `archive`/`state`. |
| AUTH-01..08 | `backend` | `desktop`, `state` | Fixed helper/elevation/TTY/stdio/choice boundary in `backend`; no-secret logging/registry in `state`; desktop notification contract dormant/future (no v1 CLI surface). |
| INT-01..12 | `archive` | `backend`, `aurbuild`, `state` | Manifest/artifact verification and manifest-only registry schema in `archive`; official pacman enforcement in `backend`; approval/source metadata/keyring state in `aurbuild`/`state`. |
| FS-01..10 | `archive` | `aurbuild`, `state` | Safe extraction/containment primitives in `archive`; workspace use in `aurbuild`; cache/state path discipline in `state`. |
| STATE-01..11 | `state` | `backend`, `aurbuild` | Persistence/locking/config/registry/cache-maintenance/consent/logging in `state`; execution revalidation/transaction gate in `backend`; approval/build state transitions in `aurbuild`. |
| LOG-01..08 | `state`, `logging`/`logmanage` | `archive`, `backend` | User structured logging/redaction/diagnostic shape and v0.4 logs lifecycle in `state`/`logging`/`logmanage`; fixed root helper audit in `backend`; dormant/future desktop handling only; untrusted field handling in `archive`. |
| NET-01..06 | `archive` | `aurbuild`, `state` | External artifact/network safety and source-kind rejection in `archive`; AUR client policy in `aurbuild`; offline/stale config/cache labeling in `state`. |
| PKG-01..06 | `backend` | `archive`, `aurbuild` | Official installation boundary/choice surface in `backend`; payload/archive inspection in `archive`; AUR review/build outputs and future-install/hook enablement block in `aurbuild`. |
| PRIV-09, INT-13, FS-11, STATE-12, LOG-09, NET-07, PKG-07 (v0.5) | `internal/orphanacq`, `internal/orphan` | `internal/pacparse`, `internal/pacman`, `internal/pacmanconf`, `internal/plannerbridge`, `internal/cliargs`, `internal/app`, `internal/errs`, `state`/`logging` | Pure selection/digest/protection and `HoldPkg` fnmatch in `internal/orphan`; strict config/preflight/bounded runner/parsing/exact error mapping in `internal/orphanacq`/`pacparse`/`pacman`/`pacmanconf`; additive bridge fields/resolve in `plannerbridge`; orchestration/gates/output/revalidation/logging eligibility in app/cliargs/errs; existing state/logging paths unchanged (no new state/locks/schema). `internal/officialsearch` unchanged and `internal/orphans` must not exist. |

## 8. Threat-to-mitigation table

| ID | Threat / abuse case | Required mitigations | Modules | Required tests |
| --- | --- | --- | --- | --- |
| T-01 | **Command / option / argument injection** through package names, constraints, search terms, config values, repo names, source registry, or helper operands. | Closed grammar and independent fixed-helper validation with exact action mappings (PRIV-03/04); explicit argv/no shell; `--` before pacman targets; reject caller `--noconfirm`, raw flags, extra operands, leading `-`/`.`/bare `-`, paths/URLs/`-U`/control/metachars; fixed executable paths; no raw pacman/config/root/dbpath/keyring/hook overrides (BUILD-03, AUTH-02, INT-01, STATE-02/03). | `backend`, `aurbuild`, `state` | ST-01, ST-02, ST-17 |
| T-02 | **Environment/PATH/loader hijack** via `LD_PRELOAD`, `BASH_ENV`, `PATH`, `MAKEPKG_CONF`, `PACMAN_AUTH`, `SUDO_*`, `SUDO_ASKPASS`/`ASKPASS`, `PSCKU_ELEVATE`, `PSCKU_DESKTOP_OVERRIDE`, `HOME`/`TMPDIR`, or untrusted session variables in builds/helper. | Allowlisted env for every child; fixed absolute executable paths; no inherited secrets/tokens/agents/askpass/elevation vars; helper fixed cwd `/` and env; fixed bwrap sandbox sanitized env; no PATH helper selection; v1 has no desktop notification child (dormant/future) (PRIV-04, BUILD-05, AUTH-02/06, STATE-03). | `backend`, `aurbuild`, `state` | ST-02, ST-05, ST-09 |
| T-03 | **Password capture, exposure, malicious askpass/GUI prompt, `sudo -S` pipe, or auth fallback.** | v1 has no pscku GUI password/askpass/`zenity`/`kdialog`/`sudo -S`/`sudo -A` handling; no inherited `SUDO_ASKPASS`/`ASKPASS`, arbitrary askpass config, `PATH` helper selection, or auth fallback. Authentication is only admin-configured fixed system elevator launching `/usr/lib/pscku/pscku-helper`; pscku handles no secrets; no secrets in logs/errors/notifications (AUTH-01..08, LOG-02, PRIV-05/06). | `backend`, `state` | ST-08, ST-09, ST-21 |
| T-04 | **Over-broad policy / whole-program root / root reading user state**: setuid helper, `NOPASSWD`/polkit `yes`, generic sudoers/pkexec rules, direct `sudo pacman`, pscku run as root, root reading user config/registry/state/cache/logs or inspecting/purging user logs. | Only fixed root-owned non-setuid `/usr/lib/pscku/pscku-helper` mode `0755`; admin-authenticated policy targets only helper; euid-0 precheck for mutating/build/state-config-writing commands (including `repair` and `source add/remove/enable/disable`) occurs before any user config/registry/state/logs/network and is side-effect-free; reject non-TTY mutations `policy.unattended_unsupported`; root read-only limited to root-owned paths or refusal; never read/write user paths as root; no policy auto-edit; fail-closed helper checks. v0.4 adds: every executed `logs.*` command including `logs purge --dry-run` fails closed `policy.root_execution_denied` (exit 5) with details only `{"command":"logs.<verb>"}` before env/path/scan/lock/prompt/stdin, using no root read-only admission; help/version short-circuits stay exit 0; root never constructs a logger (PRIV-01..06, AUTH-08). | `backend`, `state`, `logging`/`logmanage` | ST-03, ST-26, ST-27, ST-31 |
| T-05 | **Local package path/signature bypass/TOCTOU** (`pacman -U` of user-cache/AUR/external file, config/keyring/root override, mutable cache path). | Helper rejects paths/URLs/`-U` and overrides; v1 has no local/AUR/external artifact install; any such plan fails closed `policy.verified_staging_unavailable` before consent/elevation; future requires root-owned staging + root-side signature verification + root-owned hook-policy enforcement + separate privilege review; preserve `SigLevel`/`GPGDir`; root never trusts user path or prior unprivileged verdict (PRIV-03/07, INT-01/10/11, FS-10, PKG-06). | `backend`, `archive`, `state` | ST-02, ST-03, ST-10, ST-12, ST-15 |
| T-06 | **Forged, unsigned, tampered, or downgraded metadata/artifact** from mirror/proxy/external source; signature-labeling confusion; unsigned/no-fingerprint source. | Verify exact bytes under effective policy/keyring; official delegate to pacman; external v1 manifest-only rejects unsigned/no-fingerprint and uses fixed `/usr/bin/gpg` with sanitized env and a fresh private `0700` OS-temporary verification homedir (`0600` `O_EXCL` files, removed after use) over an explicit fingerprint keyring copied from `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` with strict `--status-fd`; fail closed on missing/invalid/unknown/expired/revoked/disabled; official optional unsigned labeled unverified; no auto key fetch or policy weakening (INT-01..08). | `archive`, `backend`, `state` | ST-10, ST-11 |
| T-07 | **Rollback, replay, equivocation, or cross-source mix-and-match** of validly signed external metadata; silent reset of memory. | Persist source-scoped revision/raw digest; reject lower revision/different bytes at same revision; strict `pscku.sources.v1` registry owner/mode/no-symlink manifest-only; snapshot source ordering/item fields; stale labels; invalidate on source/config/keyring change; `source remove` requires explicit destructive confirmation warning rollback/equivocation memory is lost, never silent reset (INT-05/06/12, STATE-02/08/09, NET-02). | `archive`, `state` | ST-11, ST-17, ST-20, ST-22 |
| T-08 | **Checksum/size mismatch or poisoned cached artifact** accepted due to filename, Content-Length, mtime, or stale "verified" flag. | Stream exact SHA-256+size; early abort; immutable content-addressed cache; re-verify at use/quarantine; verdict bound to digest/policy/keyring/config; no trust from cache path (INT-02/04/09, STATE-04/08). | `archive`, `state`, `backend` | ST-11, ST-12, ST-18 |
| T-09 | **Archive path traversal / absolute path / encoded separator / duplicate normalized entry** writing outside staging. | Raw-byte validation; reject absolute/`.`/`..`/NUL/control/ambiguous encodings; fd-relative containment; all-or-nothing reject; no silent sanitization (FS-01..03/09). | `archive`, `aurbuild` | ST-13 |
| T-10 | **Symlink, hardlink, magic-link, bind-mount escape; setuid/xattr/ACL/owner restoration.** | Reject links by default; controlled reviewed-source link policy; openat2/no-follow/no-magic/no-xdev; metadata stripped; verify mount/device/nlink/type post-extract (FS-03..07). | `archive`, `aurbuild` | ST-13, ST-14, ST-15 |
| T-11 | **TOCTOU/symlink swap/temp squatting** between validation and use in workspace, cache/state, or future privileged handoff. | `O_EXCL` and `O_NOFOLLOW` temps, private roots, fd-based opens/hashes/fstats, no path chmod/chown/RemoveAll, root-side copy/verify for future install (FS-03/08/10, STATE-01/04). | `archive`, `state`, `backend` | ST-15, ST-16, ST-22 |
| T-12 | **Archive decompression/entry/path bombs, special files, disk/inode/CPU/terminal exhaustion.** | Hard byte/entry/depth/link/time/metadata budgets; count actual decoded bytes; reject special files; finite process/cleanup behavior; bounded log/output fields (FS-02/05/06, LOG-01/04/08). | `archive`, `aurbuild`, `state` | ST-13, ST-14, ST-21 |
| T-13 | **Malicious/stale AUR update, `PKGBUILD`, install script, hook, or split-package confusion** bypassing review or future installation. | Pure `.SRCINFO` parsing; full file/diff review; approval `pscku.aur.approval.v1` binds pkgbase+commit+ordered `files[{path,mode,sha256}]` (mode `100644|100755`); any commit/file/mode/content/rename/delete/link change invalidates (missing required approval -> `review.required` exit 5; explicitly queried missing record -> `review.not_found` exit 4; existing mismatched/invalid record -> `verification.failed` exit 5 with `planner.review.invalid_approval`); pinned commit; no metadata-only execution; fixed bwrap unprivileged build; no `makepkg --install`/`--syncdeps`/`install_after_build` execution; future local/AUR/external install stays blocked `policy.verified_staging_unavailable` until root-owned staging/verification/hook-policy enforcement (BUILD-01..07, INT-08, PKG-02/06). | `aurbuild`, `archive`, `backend` | ST-07, ST-23, ST-28 |
| T-14 | **Build-time host file/secret/network access or sandbox escape fallback.** | Non-root fixed `bwrap` sandbox with admin-provisioned rootfs containing build/check deps; fresh private root/workspace; no host home/sockets/devices; network off by default with `aur.build.network=true` rejected `policy.refused` (exit 5); network only via `--allow-network` + explicit per-invocation interactive TTY (stdin+stderr) confirmation/audit; schema-valid non-bwrap `aur.build.backend` values `nspawn`/`podman` recognized but rejected `sandbox.unavailable` (exit 3); effective `aur.build.install_after_build=true` rejected `policy.install_after_build_unsupported` (exit 5); invalid backend enum/type or unknown config key remains config error exit 3; sanitized env; capability drop/no-new-privs/seccomp/cgroup/timeouts; fail closed if fixed isolation unavailable; no unsandboxed/host makepkg/chroot/fakeroot/backend fallback (BUILD-04..09). | `aurbuild`, `archive` | ST-05, ST-06, ST-30 |
| T-15 | **Parser ambiguity/resource attack** in `.SRCINFO`, AUR JSON, config, `pscku.sources.v1` registry, manifests, `.db`/`.files`, or malformed/duplicate/unknown fields. | Schema/version/type/enum checks; bounded input/count/depth/line limits; duplicate/unknown rules per producer; pure parsers, no shell/eval; stream DB parsing; registry owner/mode/no-symlink/frozen admission; structured typed errors using canonical lowercase Diagnostic shape (BUILD-02, INT-05, STATE-02, FS-06, NET-04, LOG-08); skip/warning diagnostics remain non-failing unless a separate blocking diagnostic exists. | `aurbuild`, `archive`, `state` | ST-07, ST-11, ST-17 |
| T-16 | **SSRF, DNS rebinding, redirect/TLS downgrade, credential URL, or hostile external package URL.** | HTTPS only; exact origin/path rules; reject redirects/userinfo/query; validate all resolved IPs and pin connection; block special ranges; no ambient proxy bypass; reject local escape; no credential-bearing URLs in registry/logs; unsupported pacman-repo rejected before network (NET-01..04, INT-05/06/12). | `archive`, `aurbuild` | ST-11, ST-24, ST-29 |
| T-17 | **Desktop/session/notification/terminal injection**, untrusted helper paths, option injection, or spoofed UI messages; unauthorized GUI password/askpass helper. | v1 CLI emits no desktop notifications and spawns no notification/session/elevation helper; dormant/future desktop contract (if explicitly enabled later) requires fixed absolute path/argv, allowlisted env excluding credential/sudo/elevation vars, sanitized output, non-fatal failure. No `zenity`/`kdialog`/askpass/`PSCKU_DESKTOP_OVERRIDE`/`PSCKU_ELEVATE`/PATH helper selection; no auth fallback; terminal output escaping on stderr (AUTH-02/06/07, LOG-03). | `desktop`, `state` | ST-08, ST-09, ST-21 |
| T-18 | **Secret leakage, log injection/forging, or private metadata exposure** through logs, errors, diagnostics, telemetry, notifications, or cache; confusion between helper audit and user logs; untrusted log records/terminal escapes on display; over-broad or unexpected log fields. | Typed allowlisted logs via typed wrapper; never log raw argv/operands/env/body/child output/error text/secrets, search text, source IDs, URLs, paths, or package names on command/transaction/source/repair; `target_names` always nil, `package_base`/`commit` only `build.*`/`approval.changed`, `path` reserved/unreachable; redaction/URL stripping; control-char escaping; canonical lowercase diagnostic shape; user `0700`/`0600` sinks; helper audit only at fixed root-owned `/var/log/pscku/helper-audit.jsonl` (`0700`/`0600`) fail-closed and separate; v0.4 `logs show` strict schema validation fail-closed `logs.corrupt` on first invalid record with exact bounded details, no raw rejected-line echo, structural-only display (no semantic re-redaction) bounded to 512 records/8 MiB; `logs status` metadata-only; purge never parses records; `logs.corrupt` errors carry only fixed fields; diagnostics bundles/telemetry/crash upload/log streaming absent; `logs.*` never emit structured records (LOG-01..08, PRIV-08). | `state`, `archive`, `backend`, `logging`/`logmanage` | ST-04, ST-08, ST-21, ST-31, ST-32 |
| T-19 | **Config tampering/cwd auto-load/permission weakness/security-disabling setting** (helper/elevation/desktop config keys, source registry tampering, bypass flags). | Strict closed schema/decoder; fixed system/user/explicit paths; system base + documented user/profile overrides; registry strict `pscku.sources.v1` `0600`/`0700` no-symlink manifest-only; ownership/mode checks; bounded includes/no expansion/cycles; frozen snapshot; recognized `aur.build.*` keys validate schema enum/type and enforce defaults/fail-closed semantic rejections before build (invalid enum/type/unknown key are config errors); no code-fixed security weakening/elevation/desktop/unsandboxed fields; root helper ignores user config/registry (STATE-02/03, NET-05). | `state`, `backend`, `aurbuild` | ST-17 |
| T-20 | **State/cache corruption, torn writes, lost approval/revision/pin, silent reset, or unsafe repair** after crash/disk errors; unresolved operation ignored. | Temp+fsync+rename+dir fsync; blobs then metadata then state; fail on `EIO`/`ENOSPC`; corrupt cache quarantined, corrupt durable state fail closed; no silent reset; `source remove`/destructive reset explicit confirmation warning lost memory; unresolved `PARTIAL`/`UNKNOWN_NEEDS_REVIEW` blocks new mutations until explicit recorded resolution; consent records retained under `$XDG_STATE_HOME/pscku/v1/consents/<consent-ref>.json` with operation evidence, no cache GC; ordinary cache reads/offline replay/status/verify/dry-run never quarantine or write; explicit `pscku cache prune` (interactive default-No TTY, no `--yes`, euid-0 refused, preview-drift abort, closed allowlists, state-reference protection, LRU only for AUR entries) and `pscku repair --cache-maintenance` (quarantine/usage recompute, never LRU evict) under exclusive cache maintenance lock are the only bulk cache lifecycle paths; `pscku repair` state/journal is idempotent pscku-owned state only; neither touches pacman cache/DB/lock/package files; root helper never deletes `db.lck`. v0.4 `logs purge` is the only log deletion path: zero-write dry-run/preview, real interactive default-No TTY confirmation, euid-0 refused, operational-then-audit locks under one aggregate 2000 ms deadline, plan identity/SHA-256 revalidation (64 MiB preview + 64 MiB under-lock; total <=128 MiB; leaf <=64 MiB), unlink only planned canonical active/rotation leaves, preserve unknown/noncanonical entries, persistent lock sidecars, and all state/approvals/consents/keyring/source state/cache/workspaces/helper audit/pacman/journald; partial progress after first unlink is never success/crash-atomic, retry idempotent (STATE-04/05/09/10/11, INT-09). | `state`, `archive`, `backend`, `logging`/`logmanage` | ST-18, ST-31 |
| T-21 | **Concurrent pscku/pacman races, lock bypass/self-deadlock, over-long lock hold, pin/GC race, or deleting `db.lck`.** | OS flock hierarchy: global/state/cache-resource/blob/budget locks short and never across prompt/network/build/pacman child; documented narrow exception per-source refresh lock `locks/source-<id>.lock` may be held across a single source refresh fetch/verify/commit (never prompts/builds/pacman/transaction gates); per-canonical-`DBPath` transaction gate outer held from prelaunch pin/intent through pacman child exit and post-run reconciliation; build gate held across build; cache/state nest only in short boundary sections; durable pins/leases observed by GC; fail-fast busy; never unlink active locks; never touch `db.lck`; pacman lock/authority final; root never adopts user locks. v0.4 logging locks are leaf locks: logger per-stream sidecar flock bounded to `MaxLockWait=500ms` per record (timeout drops record non-fatally; never hangs mutation; never acquires pscku state/cache/source/elevation/package locks); real `logs purge` acquires operational then audit sidecars dirfd-relative under one aggregate `LockWait=2000ms` deadline, releases audit then operational on failure/cancel, creates missing sidecars only after confirmation with `0600` and never unlinks them; status/show/dry-run take no locks; lock-fd validation fails fake/unsafe `lock_unsafe` (STATE-06/07, PRIV-08). | `state`, `backend`, `logging`/`logmanage` | ST-19, ST-26, ST-31 |
| T-22 | **Preview-to-execution drift** in root/DB/cache/lock/hook identity, repository order, Usage/Architecture, catalog generation, keyring, config, installed set, or helper request; `--root` misuse. | Pin fingerprints/generation/source/verification policy plus full `RootIdentity` (`kind`, `root_path`, `db_path_canonical`, `cache_dir_canonical`, `db_lock_path_canonical`, effective `hook_dirs`, `allows_host_mutation`, and combined `root_fingerprint`) in `context_digest`; revalidate before mutation; any root/cache/DB/db.lck/hook drift or identity change invalidates plan (`planner.plan.stale`) and requires re-resolution; helper resolves root-side against live admin config; `--root` alternate-root preview `allows_host_mutation=false`, unprivileged, never forwarded, never authorizes host mutation; offline stale/missing blocks new plan; no cached verdict authorization (STATE-08/09, INT-04/10, PRIV-06, FS-07). | `backend`, `state`, `aurbuild` | ST-10, ST-20, ST-26 |
| T-23 | **Package scriptlet/hook root effects, hidden PostTransaction hook, failed post-hook, false hook-security claim, or false success/rollback assumption.** | v1 official-repo installs only; preserve host pacman/admin hook configuration/policy; no `--dbonly`/`--noscriptlet` bypass; no advisory hook-scanner security claim; future local/AUR/external install blocked until root helper loads root-owned hook policy snapshot and independently enforces guarded/strict allow/deny/mask/validation, payload/admin-hook override protections (future only), and PostTransaction same-transaction hooks; completed ops carry `manual_effect_flags` for hooks/scriptlets/`.pacnew`/reboot; verified success only after read-only reconciliation; no automatic retry/rollback or killing active pacman (PKG-02..06, STATE-10). | `backend`, `archive`, `aurbuild` | ST-23, ST-18 |
| T-24 | **Accidental network access in offline mode, silent stale authorization, or unapproved build/telemetry network.** | Offline disables DNS/socket by construction and is read-only for mutations (`offline.refused`); cached results labeled offline/stale with age/revision (AUR cached replay read-only zero-write, miss/corrupt fails `offline.metadata_unavailable`; online transport-only fallback is explicit `stale:true`); stale/missing blocks new plan; no silent override; cache commands reject `--offline` and never read config/offline env; build network disconnected by default with effective `aur.build.network=true` rejected `policy.refused` exit 5 before build; network only via `--allow-network` + explicit interactive TTY (stdin+stderr) confirmation/audit; telemetry off/no auto upload (NET-04/05, BUILD-05, LOG-06). | `archive`, `aurbuild`, `state` | ST-06, ST-24 |
| T-25 | **Other local users read/tamper private files** (config, registry, keyring, cache, state, logs, rotations/lock sidecars, temp, workspace) via loose mode/umask/symlink/hardlink/shared dir; root audit exposure; unsafe/raced log layout on inspect/purge. | Private `0700` roots/`0600` files created explicitly; owner/mode/exact-file-type/no-special-bits/nlink-1/O_NOFOLLOW/dirfd checks; O_NOFOLLOW/O_EXCL; private keyring/staging; no shared writable caches/temps; bounded cleanup; helper audit root-owned `0700`/`0600`; user logs not privileged. v0.4 logs use a single validated dirfd (`O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`, `fstat` identity), reject symlinked/non-dir ancestors and non-sticky group/world-writable ancestors, require `<state>/pscku` and `LogsDir` euid-owned exact `0700` no special bits, recognized files/locks regular euid-owned exact `0600` `nlink=1` no special bits (`entry_unsafe`/`lock_unsafe`), and detect directory/leaf swaps (`plan_changed` or `environment.permission`) without following links or repairing (STATE-01/02, FS-01/08, LOG-04). | `state`, `archive`, `desktop`, `logging`/`logmanage` | ST-16, ST-19, ST-21, ST-31 |
| T-26 | **Helper audit evasion/tampering/log injection** or accept/deny request without fixed audit, or reading user audit/log/config in root. | Fixed root-owned audit sink `/var/log/pscku/helper-audit.jsonl` (dir `0700`/file `0600`), bounded structured encoding, reject control chars, accepted/denied logged with safe fields, fail closed pre-launch if mandatory audit setup/write fails; no secrets/raw env; rate/size bounds; distinguish user `$XDG_STATE_HOME/pscku/logs/pscku-audit.log`; root helper never reads user config/registry/state/logs (PRIV-08, LOG-01..05). | `backend`, `state` | ST-03, ST-04, ST-21 |
| T-27 | **Unattended/non-TTY mutation, stdio/stdout contamination, `--yes` misuse, unsupported choice overrides, or HoldPkg misuse.** | Mutation requires stdin and stderr TTYs and preserves pacman prompts; the CLI unattended/non-TTY/`--no-input` mutation gate runs before config/planner resolution and always fails `policy.unattended_unsupported` (exit 5) before storage/network/elevation, including held removals; pacman stdout redirected to pscku stderr (never stdout); unrelated fds closed; `--json` stdout carries one final envelope only; `--yes` only skips pscku confirmation on interactive TTY and never pre-answers pacman HoldPkg prompts. Only PROVIDER interactive selection exists; explicit ignored targets, pre-known conflicts, and origin changes fail `policy.refused` with no opt-in/override records. HoldPkg is removal-only and never participates in install/upgrade/dependency resolution; interactive TTY held removal emits warning `planner.hold.target` and proceeds to pacman's preserved HoldPkg prompt (default No) as final; planner/API-level noninteractive held-removal evaluation outside the CLI unattended gate fails closed `policy.holdpkg`/`planner.hold.refused` (exit 5). euid-0 precheck for mutating/build/state-config-writing commands occurs before user config/registry/state/logs/network (PRIV-01/03/04/06, AUTH-04). | `backend`, `state` | ST-03, ST-08, ST-26, ST-27 |
| T-28 | **External manifest v1 lacking dependency/provides/conflict metadata causes guessed resolution or unverified artifact inference.** | Manifest v1 is identity/artifact-verification only; do not infer dependencies from unverified bytes or mirrors; any resolution/install requiring dependency metadata fails closed (`planner.external.metadata_unavailable` / CLI `policy.metadata_unavailable`, exit 5); external artifact install remains unavailable `policy.verified_staging_unavailable`; v1 has no metadata-bearing pacman-repo adapter (INT-05/11, PRIV-07). | `archive`, `aurbuild`, `backend` | ST-11, ST-28 |
| T-29 | **Unsupported `pacman-repo` source accepted, loaded, or fetched in v1.** | v1 source kinds are signed manifest only; any `pacman-repo` source at `source add` or registry load fails closed `policy.source_unsupported` (exit 5) before resolution/network/elevation; future verified adapter requires separate design/tests (INT-05/12, STATE-02, NET-02). | `archive`, `state`, `backend` | ST-11, ST-17, ST-29 |
| T-30 | **Missing AUR build/check dependency or unauthorized auto-install during build.** | Fixed administrator-provisioned bwrap rootfs must contain build/check deps; unmet deps fail closed planner `planner.build.dependency_unmet` -> CLI `build.failed` (exit 1) with details; v1 never auto-installs AUR build deps or uses `makepkg --syncdeps`/host install; no unsandboxed fallback (BUILD-04/06/07/09). | `aurbuild`, `state` | ST-05, ST-06, ST-30 |
| T-31 | **Unsafe or abusive log lifecycle operations**: root inspecting/purging user logs; `logs.*` reading config/state/cache siblings; log content/terminal injection or forged records on `logs show`; symlink/hardlink/swap/unsafe metadata on logs; scan/show/purge hash or lock resource exhaustion; purge deleting unknown/lock/state/backup files or reporting partial progress as success; untrusted on-disk records treated as trusted config/commands. | Single `LogsDir` access only, no config/state/sibling reads; all executed `logs.*` (including dry-run) refuse euid 0 before env/path/scan/lock/prompt/stdin (`policy.root_execution_denied` exit 5); `logs status` metadata-only zero-write (never `logs.corrupt`, no content open); `logs show` zero-write strict closed-schema validation, first-invalid-record `logs.corrupt` (exit 1) exact bounded details, no rejected raw echo, structural-only display with controls escaped, bounded 512 records/8 MiB and 1024-entry scan; `logs purge --dry-run` zero-write/no-prompt/no-lock, never parses JSONL; real purge interactive default-No TTY, euid refused, canonical allowlist/unknown/lock/state preservation, plan identity+SHA-256 revalidation (64 MiB preview + 64 MiB under-lock; leaf <=64 MiB), operational-then-audit locks with 2000 ms aggregate deadline, dirfd-relative `unlinkat` only, fsync errors fail closed, partial progress never success; logs never evaluate/source content; fixed nonconfigurable limits; local logs not integrity/authenticity or secure-erase guarantees; backup/snapshot/open-fd copies outside control. | `logging`/`logmanage`, `state`, `backend` | ST-21, ST-26, ST-31 |
| T-32 | **Structured-logging integration side effects or privacy leakage**: eligible mutations leaking raw operands/paths/URLs/errors/child/secrets/package names into logs; logging changing exit/status/stdout/stderr/JSON/prompts/locks/mutation results; logging recursion/fallback/retry or unbounded wait; writes/state-root creation on ineligible/refused/euid-0 paths; unexpected extra records (for example approval.changed on idempotent or failed review); config/flag/env disabling or altering logging. | Lazy per-invocation typed session only at first eligible event after existing gates; only `command.*`, `transaction.*`, `build.*` operational and `approval.changed` audit on new durable `aur review` approval (`SaveWithStatus.Created`), no command.* for review, no records on excluded/refused/dry-run/cache.*/logs.*/help/version/euid-0; typed allowlist wrapper only, `target_names` nil, `package_base`/`commit` only `build.*`/approval, no raw text/child/error/paths/URLs/source IDs; `log_retained=false`; errors ignored non-fatally with no retry/recursion/warning/fallback/stdout-stderr change and bounded `MaxLockWait=500ms` per record; fixed compiled rotation caps and no disable switch/config/env; default-on test fixtures account for temp-root logs only; audit/operational strict routing; euid-0 never constructs logger. | `state`, `logging`/`logmanage`, `backend` | ST-21, ST-31, ST-32 |
| T-33 | **Unsafe orphan selection/removal**: corrupt/unreadable local or sync DB, malformed/duplicate/unknown metadata or install reason, self-dependency/self-edge, bypass of explicit/`--keep`/`HoldPkg` protection, foreign/optional over-removal, provider/`provides` misclassification (unversioned/versioned/multiple satisfiers), zero-repo/empty-invalid-sync all-foreign success, stale sync/plan drift, dangerous flags, `.pacsave` loss, pacman DB/`%REASON%` rewrite, and no durable requested/keep state being mistaken for persistence. | Read-only exact `pacman -Qii --color never` then `pacman -Slq --color never` through one bounded runner (fixed `/usr/bin/pacman`, cwd `/`, sanitized env `LC_ALL=C`/`LANG=C`, caps/10 s+20 s deadlines, drain/kill/WaitDelay, no shell/refresh/overrides); strict `pacmanconf.LoadStrict` + fd no-follow preflight (host `/`, absolute/clean DBPath, local/sync DBs/`ALPM_DB_VERSION`, no writes/locks/`db.lck` probes/dir creation, EACCES -> `environment.permission` reason `orphan_preflight_permission`); strict `-Qii`/`-Slq` parsers with caps/sentinels/backup statuses, unknown reason and self-dependency blockers, all-satisfier/version-aware graph, `HoldPkg` conservative fnmatch subset (never `path.Match`), explicit/`--keep`/foreign/optional defaults and opt-in warnings, bytewise deterministic order; zero repos `sync_repository_missing` and empty/invalid sync `sync_db_unavailable` fail closed even with `--include-foreign`; domain-separated digest + pre-elevation revalidation (`plan_digest_mismatch`/`revalidation_failed`/`plan_context_drift`); no `-Rs`/`-Rns`/`-Rc`/`-Rss`/`--nodeps`/`--dbonly`/`--noscriptlet`/`--noconfirm`/`--nosave`/`--recursive`, no `pacman -D`/DB reason rewrite/refresh/network, exact sorted names to unchanged helper preserving `.pacsave`; no durable keep store (`--keep` per-invocation only); no production config seam. | `internal/orphan`, `internal/orphanacq`, `internal/pacparse`, `internal/pacman`, `internal/pacmanconf`, `internal/plannerbridge`, `internal/cliargs`, `internal/app`, `internal/errs`, `backend`, `state` | ST-33, ST-34, ST-01, ST-03, ST-20, ST-26 (cross-ref T-04/T-20/T-21/T-25) |
| T-34 | **Orphan euid-0/dry-run root bypass, `--root`/alternate-root escape, or production config-path seam**: executed orphan invocation (including dry-run/no-op/post-syntax operand) under euid 0, `--root` with `--orphans`, host `RootDir`/non-host root identity/`AllowsHostMutation=false`, environment lookup in explicit-root/data-item error emission, root logger/state/log creation, or implicit config-path override. | Step-4 `usage.unsupported_flag` (`2`, command `"remove"`, option `"--root"`) for `--root`+`--orphans` dry-run and real before euid/config/alternate DB; step-6 `policy.root_execution_denied` (`5`, details exactly `{"command":"remove"}`) for every executed orphan invocation including dry-run/zero-candidate no-op/post-syntax operands, emitted environment-free (no `LookupEnv` such as `NO_COLOR`/`TERM`) before env/path/config/runner/prompt/stdin, no root read-only admission/logger; after config resolution raw `RootDir` must be empty or exactly `/` (aliases rejected) and any non-host/alternate root (identity not `HOST`, `RootPath != "/"`, `AllowsHostMutation != true`) fails `policy.root_override_denied` (`5`, details exactly `{"operation":"remove","reason":"alternate_root_unsupported"}`) before any query; help/version exit `0` short-circuit; ordinary commands retain prior rules; injected app seams only (`Deps.LoadOrphanConfig` default `LoadStrict("/etc/pacman.conf")`, `Deps.OrphanRunner` default bounded), no production config path override seam. | `internal/app`, `internal/cliargs`, `internal/pacmanconf`, `internal/pacman`, `internal/errs`, `backend` | ST-33, ST-34, ST-03, ST-26 |

## 9. Required security tests

All tests below are requirements for the security inventory; this planning-era
section is a checklist, not a report of executed verification results. The v0.3
cache/AUR/offline deterministic matrix is specified in
`cache-cli-test-v0.3.md` (amended by `cache-audit-resolutions.md`), and the v0.4
deterministic logging lifecycle/integration matrix (including euid-0 `logs.*`
refusal, zero-write/refusal ordering, strict `logs.corrupt` schema/reason/details
matrix, fixed limits, lock/fsync/rotation/retention hardening, privacy canaries,
non-fatal app integration, release metadata, and exact verification commands) is
specified in [`logging-test-v0.4.md`](logging-test-v0.4.md), and the v0.5
deterministic orphan matrix (exact `-Qii`/`-Slq` vectors, strict config/preflight,
protected roots, blockers/caps, digest/revalidation, output/warnings, euid/root,
fail-closed zero-repo/empty-sync, unchanged helper/logging) is specified in
[`orphans-test-v0.5.md`](orphans-test-v0.5.md) and the authoritative
[`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md) appendix
§§5-§8; this document does not claim those tests were executed or passed. The default
security suite MUST be deterministic,
non-root, offline, and free of real pacman/makepkg/sudo/pkexec/dbus/X11/Wayland
operations or host mutation. Use `t.TempDir`, injected clocks/transports/runners,
fakebin helpers, synthetic generated fixtures, and test-only keys; never use real
user keys or distribution package archives as fixtures. Assert exact
argv/env/cwd/status rather than timing or host state. Tests that require real policy/containers/kernel
features are opt-in in a disposable VM/container and MUST fail loudly (not skip
silently) when the required job expects them.

| ID | Requirements / threats | Fixture and method | Required assertion |
| --- | --- | --- | --- |
| ST-01 | PRIV-03, T-01 | Table-driven and fuzz tests for the closed helper grammar and all package/target parsers. Include valid names/repo qualifiers/constraints; exact action mappings install/remove/full-upgrade; caller `--noconfirm`; raw flags; leading `-`/`.`; bare `-`; paths/URLs/`-U`; config/root/dbpath/keyring/hook overrides; NUL/CR/LF/whitespace/control/Unicode/shell metacharacters; unknown fields/actions/version; empty/oversize tokens; duplicate operands; extra operands for `full-upgrade`. | Valid grammar accepted with exact fixed pacman argv; every invalid case rejected before spawn with bounded typed error and no truncation acceptance; no panic/unbounded allocation; helper rejects even if unprivileged validator bypassed; `full-upgrade` has no operands. v0.5 additionally asserts the helper grammar/wire/audit is unchanged for `remove --orphans`, only exact sorted target names reach the `remove` action, and orphan option/operand/`--keep` bounds/details reject before planner/helper input. |
| ST-02 | PRIV-03/04/07, T-01/02/05 | Fake absolute pacman executable and fake helper at fixed path/environment; capture argv, env, cwd, stdio, inherited FDs for exact install/remove/full-upgrade actions. Seed hostile `LD_PRELOAD`, `PATH`, `TMPDIR`, `HOME`, `BASH_ENV`, `SUDO_*`, `PKEXEC_UID`, `SUDO_ASKPASS`, `ASKPASS`, `PSCKU_ELEVATE`, `PSCKU_DESKTOP_OVERRIDE`, proxy/token variables and local `-U`/path/URL attempts; provide TTY fds and extra unrelated caller fds. | No shell; exact fixed action flags/absolute path; `--` before operands; no forbidden flags/paths/config/root/dbpath/keyring/hook overrides or caller `--noconfirm`; cwd `/`; minimal allowlisted env; no hostile variables/credentials/unexpected FDs (unrelated fds closed); local paths/URLs/`-U` rejected; missing spawn/pacman fails cleanly; interactive mutation passes stdin+stderr terminals, redirects pacman stdout to pscku stderr (never stdout), and `--json` stdout only final envelope. |
| ST-03 | PRIV-01/03/05/06/07, T-04/05/26/27 | Fake admin elevation path/helper and fake fixed system elevator with scripted exit codes (including 126/127/cancel/timeout/missing policy/helper-not-root); run read-only queries/previews, interactive-TTY mutations, non-TTY/`--no-input` attempts (including held removals), AUR/external/local artifact plans; check fallback attempts/helper path overrides; run euid-0 mutating/build/state-config-writing commands with user config/registry/state/logs/network traps; held-removal TTY/planner-level noninteractive fixtures. | Read-only zero elevation; euid-0 mutating/build/state/config-writing commands (including `repair` and `source add/remove/enable/disable`) fail before reading/loading user config/registry/state/logs or network with zero side effects; CLI non-TTY/unattended/`--no-input` mutation gate runs before config/planner resolution and returns `policy.unattended_unsupported` (exit 5) before storage/network/elevation, including held removals (never `policy.holdpkg` at CLI gate); interactive mutation preserves TTY/pacman prompts; `--yes` only skips pscku confirmation and cannot pre-answer HoldPkg; interactive TTY held removal emits warning `planner.hold.target` and proceeds to pacman's preserved HoldPkg prompt; planner/API-level noninteractive held-removal evaluation outside the CLI gate fails `policy.holdpkg`/`planner.hold.refused` (exit 5) before elevation; canceled/denied/missing helper/auth distinct error; no second prompt, no direct sudo pacman/su/shell/askpass/GUI/PATH helper fallback, no lock deletion/config/helper path change; local/AUR/external artifact plans fail `policy.verified_staging_unavailable` before consent/elevation. v0.5 asserts every executed `remove --orphans` invocation including dry-run/no-op/post-syntax-operand cases refuses euid 0 `policy.root_execution_denied` (exit 5, details exactly `{"command":"remove"}`) environment-free before env/path/config/runner/prompt/stdin, `--root`+`--orphans` is `usage.unsupported_flag` at step 4, alternate/non-host root fails `policy.root_override_denied` (exit 5, exact details) before any query, and helper/elevation behavior for ordinary commands is unchanged. |
| ST-04 | PRIV-08, T-18/26 | Fixed helper audit sink `/var/log/pscku/helper-audit.jsonl` fixture with failure injection (`EACCES`, `ENOSPC`, wrong owner/mode, unwritable path), hostile target/pacman error text with CR/LF/ANSI, oversized output; fake pacman success/denial; separate user audit log. | Accepted/denied requests logged only to fixed root-owned `0700` dir/`0600` file as bounded structured records; controls escaped; no secrets/raw env; audit setup/write failure before launch prevents pacman spawn; no caller-selected log path; user `pscku-audit.log` distinct and never used by helper. |
| ST-05 | BUILD-05/07/09, T-02/14/30 | Fake fixed bwrap/sandbox/builder captures child argv/env; inject `LD_*`, `BASH_ENV`, `MAKEPKG_CONF`, `PACMAN_AUTH`, `SSH_AUTH_SOCK`, `GNUPGHOME`, tokens, proxy variables, caller `HOME`/`TMPDIR`; include canary secrets; attempt `--install`/`--syncdeps`, effective `aur.build.install_after_build=true`, auto-installing build deps. | Build env contains only allowlist/fixed private paths; no canary/env/agent/token inherited; no `makepkg --syncdeps`/`--install`/bypass execution; effective `aur.build.install_after_build=true` rejected `policy.install_after_build_unsupported` exit 5 before build (recognized key, not unknown-key/config error); auto-install/AUR build-dep install cannot occur; separate output/log paths; fake helper sees no secrets in argv/env/files. |
| ST-06 | BUILD-04/05/06/09, T-14/24/30 | Capability injection tests disabling each required fixed-bwrap sandbox feature (`bwrap` missing, userns disabled, seccomp load fail, required namespace option unsupported, rootfs missing/changed/missing build deps, cgroup limits unavailable); inspect default network flag; configure schema-valid `aur.build.backend` values `nspawn`/`podman`, invalid backend enum/type, `aur.build.network=true`, and `--allow-network` without stdin+stderr TTY approval; attempt arbitrary backend/path config. | Missing required sandbox isolation/rootfs fails closed (`sandbox.unavailable`, exit 3); schema-valid non-bwrap `aur.build.backend` values `nspawn`/`podman` are recognized but fail `sandbox.unavailable` exit 3 before build; invalid backend enum/type/unknown key fails config error exit 3 (`config.enum`/`config.type`/`unknown_key`); unmet build/check deps fail planner `planner.build.dependency_unmet` -> CLI `build.failed` exit 1 with details; no unsandboxed/host makepkg/plain chroot/fakeroot/external/auto-install fallback; effective `aur.build.network=true` rejected `policy.refused` exit 5 before build; network disconnected by default and `--allow-network` requires explicit per-invocation interactive TTY (stdin+stderr) confirmation/audit; config rejects arbitrary paths and cannot silently enable unsandboxed build. |
| ST-07 | BUILD-01/02/03, T-13/15 | Synthetic AUR fixtures: `.SRCINFO` malformed/duplicate/split/arch-suffixed/`SKIP`/weak/local/VCS; fuzz parser. Git tree with symlink/traversal/hooks/submodule; approval fixture `files[{path,mode,sha256}]` with modes `100644|100755`; change one file/content/commit/delete/rename/symlink/mode (`100644`<->`100755`), missing required approval, explicitly queried missing record, existing mismatched record. | Parser never shells/sources/evaluates; risky metadata surfaced; malformed rejected; Git argv safe and config/hooks isolated; materialization escapes rejected; approval schema requires path/mode/sha256 with exact mode values; any mode/content/file/commit/rename/delete/link change invalidates approval and blocks build; error mapping is exact (missing required -> `review.required` exit 5; queried missing record -> `review.not_found` exit 4; existing mismatched/invalid -> `verification.failed` exit 5 with `planner.review.invalid_approval`); build does not authorize installation and any future AUR install remains blocked until prerequisites. |
| ST-08 | AUTH-01..05, T-03/17/18/27 | V1 no-askpass/no-GUI matrix: inject `PSCKU_ELEVATE`, `PSCKU_DESKTOP_OVERRIDE`, inherited `SUDO_ASKPASS`/`ASKPASS`, arbitrary askpass/helper path/env, fakebin `zenity`/`kdialog`/`sudo -S`/`sudo -A`/`pkexec`/TTY with canary password bytes; fake helper/elevation logs argv/env/files/errors/stdout/stderr. | pscku never invokes GUI password/askpass/zenity/kdialog/sudo -S/sudo -A, desktop notifications, or PATH/configured helper; authentication only through admin-configured fixed system elevator launching fixed `/usr/lib/pscku/pscku-helper`; canary never in pscku argv/env/files/logs/notifications/errors; non-TTY/`--no-input` mutations fail `policy.unattended_unsupported`; interactive stdio mapping (pacman output to stderr, never stdout) and `--json` envelope-only stdout preserved; cancel/deny distinct; no fallback/retry; no helper/elevation/desktop config keys accepted. |
| ST-09 | AUTH-02/06/07, T-02/17 | V1 CLI desktop-dormancy matrix with minimal env; PATH contains only test dir/fake `notify-send`/`zenity`/`kdialog`; conflicting X11/Wayland hints; injected `SUDO_ASKPASS`/`ASKPASS`/`PSCKU_DESKTOP_OVERRIDE`/`PSCKU_ELEVATE`/askpass paths; if later explicitly enabled, future notification fixtures with CR/LF/ANSI/markup/oversize and failure/timeout. | v1 CLI emits no desktop notifications and spawns no notify-send/zenity/kdialog/askpass/elevation/session helper; no PATH/SUDO_ASKPASS hijack; if future contract explicitly enabled, only fixed trusted notification path invoked with allowlisted env excluding loader/credential/sudo/elevation/askpass/override variables, untrusted text sanitized, non-fatal failure. |
| ST-10 | INT-01/03, T-05/06/22 | Fake pacman/runner and fake verifier fixtures for required/optional/unsigned/invalid/unknown/expired/revoked/disabled keys and policy lookup errors; mutate config/keyring/root/DBPath/CacheDir/db.lck/hook_dirs/root_fingerprint/installed set between preview and execute. | No `SigLevel`/keyring/config/path/root override passed; official verification remains pacman; signature failure surfaces original error and stops; official optional unsigned never labeled verified; external unsigned/no-fingerprint rejected; no auto key fetch/trust; stale verdict or any root/cache/DB/lock/hook/`RootIdentity`/`root_fingerprint`/policy change invalidates plan and requires revalidation. |
| ST-11 | INT-05/06/07/11/12, NET-01..04, T-06/07/08/15/16/28/29 | Checked-in tiny test keys/manifests/artifacts and `pscku.sources.v1` registry fixtures; invalid signatures/bytes; duplicate keys/BOM/unknown fields/trailing data; traversal filenames/URLs/encoded separators; rollback/equivocation; unsigned/no-fingerprint sources; `pacman-repo` kind at add/load; `--key-file` import; fake `/usr/bin/gpg` recording argv/env/status/expiry/revocation/unknown-key; manifest lacking dependency metadata; SSRF/DNS-rebinding/redirect/TLS/corrupt body fixtures. | Registry strict `0600`/`0700` owner/no-symlink, fields validated, unsigned/no-fingerprint rejected, any `pacman-repo` rejected `policy.source_unsupported` exit 5 before network; only exact signed raw bytes accepted via fixed gpg with sanitized env and fresh private `0700` OS-temporary `0600` `O_EXCL` verification homedir/input files removed after use over an explicit fingerprint keyring copied from `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` (`0700`/`0600`/no-symlink) with strict `--status-fd`; unknown/expired/revoked/disabled/gpg-config/agent env fail closed; schema all-or-nothing; revision downgrade/equivocation reject; exact SHA-256+size required; SSRF/redirect/TLS fail before commit; dependency-requiring resolution fails closed `policy.metadata_unavailable`; `--key-file` imports only bounded public key material into the state/v1 keyring path without network. |
| ST-12 | INT-09/10, T-05/08 | Pre-seeded cache with correct, one-byte-changed, truncated, wrong-size, and corrupt-metadata blobs; fake installer/privileged verifier seam; v0.3 valid/invalid AUR entries+snapshots and offline/verify/prune fixtures. | Cache hit re-verifies digest/size/signature from one fd; content corruption with valid layout is an online miss/refetch or offline `offline.metadata_unavailable` (never served or quarantined on read/verify); unsafe layout fails `environment.permission`; explicit `cache verify` reports bounded `cache.corrupt` findings (validating top-level metadata of `workspaces`/`git`/`tmp`/`quarantine` without descending/counting contents), real `cache prune` reads state refs read-only and removes allowlisted corrupt metadata/orphans/evicts to cap only with interactive default-No confirmation, no `--yes`, leaf revalidation/drift abort and actual summary, and `repair --cache-maintenance` quarantines corrupt entries/blobs with strict new aur-rpc metadata/bounds and legacy v0.2 tolerance; unprivileged hash does not authorize root install path; user cache path refused by v1 helper; external/local/AUR artifact install fails `policy.verified_staging_unavailable`. |
| ST-13 | FS-01..06/09, T-09/10/12 | Synthetic tar/zip/gzip fixtures with `../`, absolute, encoded separators, backslashes, `.`/`..`, duplicates/collisions, symlink/hardlink escapes, devices/FIFOs/sockets, bombs, oversized/deep names; extract into fresh temp tree. | Every malicious archive rejected with no partial publication; no entry written outside staging; valid regular reviewed entries extract safely; no mount/symlink following for hostile archive; cleanup contains no escaped artifacts. |
| ST-14 | FS-04/05/07, T-10/12 | Archive entries with setuid/setgid/sticky, owner UID/GID, xattrs/ACLs/capabilities, unexpected links, bind mount/mount crossing fixtures; verify post-walk. | Special bits/owner/xattrs/caps never applied; disallowed types/links/mounts rejected; allowed reviewed hardlink only to already-extracted regular file; observed nlink/type/device verified; failure removes/quarantines only owned tree. |
| ST-15 | FS-03/07/10, T-05/10/11 | Deterministic race hooks at syscall boundaries swap a parent directory to symlink, replace regular file with symlink/FIFO, or mount a bind point between validation/use; `-race` where relevant. | No write/verify follows swapped symlink or crosses mount; fd-based identity checks reject mismatch; no `chmod`/`chown`/`RemoveAll` on raced path; boundary fails closed without escaping staging. |
| ST-16 | STATE-01/02, FS-01/08, T-11/25 | Run with umask `0022`, pre-create temp names/symlinks/hardlinks, world/group-writable roots, wrong owner, registry/keyring symlinks/wrong modes/locations, concurrent temp creation; assert modes via stat. | Private dirs `0700`, files `0600`; registry `0600`/`0700` no-symlink/owner-only; keyring exists only under `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` with `0700` dirs/`0600` files/no symlinks; temp creation with `O_EXCL` and `O_NOFOLLOW` fails on squatting; insecure roots refused; no shared/predictable temp; cleanup preserves containment. |
| ST-17 | STATE-02/03, T-15/19/29 | Config fixtures: duplicate keys/escaped duplicates, BOM/invalid UTF-8, null/wrong types, unknown/security-weakening/elevation/desktop keys, oversized/deep, cycles/duplicates/includes, relative/URI include, wrong owner/mode, symlink target, cwd-only config; valid profiles/includes; recognized `aur.build.backend` schema enum values `bwrap|nspawn|podman` plus invalid enum/type/unknown key, `aur.build.network` (false vs true), `aur.build.install_after_build` (false vs true); precedence system base + user/profile overrides for sources.order/network/UI; registry fixtures including `kind=manifest` and `kind=pacman-repo`. | Strict decoder rejects every invalid document and entire effective config before side effects; no cwd auto-load; symlink/owner/mode checked; includes bounded/deterministic; frozen config cannot change mid-run; permitted user/profile overrides apply; no secret/ordered-exec/elevation/desktop/helper/unsandboxed fields accepted; invalid backend enum/type/unknown key fails config errors `config.enum`/`config.type`/`unknown_key` exit 3; schema-valid `aur.build.backend` `nspawn`/`podman` recognized but unsupported v1 -> `sandbox.unavailable` exit 3 before build; `network=true` -> `policy.refused` exit 5; `install_after_build=true` -> `policy.install_after_build_unsupported` exit 5; `pacman-repo` fails `policy.source_unsupported` exit 5 at add/load before resolution/network. |
| ST-18 | STATE-04/05/09/10/11, T-08/20 | Fault-inject `EIO`/`ENOSPC` at temp write, fsync, rename, parent dir fsync, and state commit; simulate crash at each point and corrupt state/cache metadata; restart recovery under lock; simulate `PARTIAL`/`UNKNOWN_NEEDS_REVIEW` with new mutation request; simulate `source remove`/destructive reset; exercise ordinary read/offline replay/`cache status`/`cache verify`/`cache prune --dry-run` on corrupt blob/metadata and invoke `pscku cache prune` (preview/decline/confirm/plan_changed), `pscku repair`, and `pscku repair --cache-maintenance` with/without TTY confirmation and with competing cache lock; verify consent records `AUR_BUILD_NETWORK|CONFIRM_MUTATION|SOURCE_REMOVE`. | No partial entry/state visible; old valid state remains; blob-first/state-last ordering holds; fsync/rename error fails commit; corrupt durable state fails closed without resetting approvals/revisions/source memory; unresolved operation blocks new mutations until explicit recorded resolution; `source remove`/reset requires destructive confirmation warning lost rollback memory and writes SOURCE_REMOVE consent; consent records live at `$XDG_STATE_HOME/pscku/v1/consents/<consent-ref>.json` (`0700`/`0600`/no symlinks), retained with operation evidence, never cache-GC'd, deleted only by explicit documented rules; ordinary read/replay/status/verify/dry-run never quarantine or write (content corruption is miss/refetch online or `offline.metadata_unavailable` offline; unsafe layout `environment.permission`); explicit `pscku cache prune --dry-run` is zero-write, and real `cache prune` requires interactive stdin+stderr TTYs, default-No prompt, no `--yes`, euid-0 refusal, preview-drift abort, closed allowlists/state-reference protection, and LRU eviction only of valid AUR entries to cap under exclusive cache maintenance lock; `pscku repair --cache-maintenance` requires exclusive cache maintenance lock+TTY confirmation and quarantines/recomputes usage/protects valid AUR-entry and source-state blobs without LRU eviction; `pscku repair` state/journal remains idempotent pscku-owned state only; neither path touches pacman cache/DB/locks/package files or deletes `db.lck`. |
| ST-19 | STATE-06/07, T-20/21/23 | Instrumented lock registry + fake blocking pacman/prompt/network/build with long-lived transaction; concurrent processes for cache/state/source-refresh/build/GC; timeout injection and SIGKILL; observe pins/leases/GC; monitor pacman `db.lck` path sentinel. | Lock order fixed/no deadlock; global/state/cache-resource/blob/budget locks are short and never held across prompts/network/builds/pacman child; per-source refresh lock `locks/source-<id>.lock` may be held only across one source refresh fetch/verify/commit and never across prompts/builds/pacman/transaction gates; per-canonical-DBPath transaction gate is outer held from prelaunch pin/intent through child exit and short post-run reconciliation; build gate held across build; cache/state nest only in short boundary sections; durable pins/leases prevent GC eviction across child lifetime; crash releases flock; active locks never unlinked; pacman sentinel never created/modified/deleted/flocked by pscku. |
| ST-20 | STATE-08, INT-04/10, T-07/22 | Change sync DB digest/config order/Usage/Architecture/keyring/installed set and every `RootIdentity` field (`kind`, `root_path`, `db_path_canonical`, `cache_dir_canonical`, `db_lock_path_canonical`, effective `hook_dirs`, `allows_host_mutation`, `root_fingerprint`) between plan pin and execution; `--root` preview then real install; offline stale/missing metadata/artifact; fake helper/pacman with catalog generation fixtures. | Pinned plan invalidated/re-resolved on any fingerprint or root/cache/DB/db.lck/hook/`context_digest` change; `RootIdentity` full fields and `root_fingerprint` included; `--root` preview has `allows_host_mutation=false`, never forwarded to helper, stays unprivileged, and cannot authorize host mutation; real `--root` mutation fails `policy.root_override_denied` (exit 5); offline/stale/missing blocks new plan with age/revision labels; changed generation surfaced; root-side helper resolves against current live admin config. |
| ST-21 | LOG-01..08, T-03/17/18/25/26 | Canary secrets/tokens/JWT/auth headers/URL userinfo/query/home paths/usernames/hostnames/emails/child output/search text through every logger/error/diagnostic/display/helper-audit path; CRLF/ANSI/huge fields; umask `0022`; rotation/ENOSPC; inspect `/var/log/pscku/helper-audit.jsonl` vs user audit; validate diagnostic JSON fields/enums. | No canary/secret/private search text appears in any sink/preview/read-only-root path; user logs valid bounded JSONL under `$XDG_STATE_HOME/pscku/logs/`; helper audit only fixed root-owned `0700` dir/`0600` file; controls escaped; paths symbolically redacted; diagnostics use lowercase `severity/code/stage/message/subject/details/hint/retryable` shape with no `schema`/uppercase fields; rotation bounded/concurrency-safe; logging failure does not leak or break non-critical operation; user logs not treated as root-trusted. |
| ST-22 | FS-09, STATE-01, T-07/11 | Malicious source IDs/package names/manifest filenames/`%FILENAME%` metadata with traversal, symlink pre-seeding, hardlinks, wrong file types; concurrent replacement of cache blob path; registry/keyring paths including `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/`. | Cache/state/registry/keyring paths never derived from unsafe metadata; containment opens reject symlink/wrong type; only digest/label/validated-id paths used; replaced blob re-verified and rejected; no path escape/overwrite; registry/keyring stay private under exact allowed roots. |
| ST-23 | PKG-02..06, BUILD-01/07, T-23 | Synthetic package archive containing `.install`, `.hook` payload under hook dirs, systemd units, and changed hook content; fake hook scanner; simulated post-hook failure; attempt to enable future local/AUR/external install or hook bypass flags; completed-operation output. | v1 official-only installs preserve host pacman/admin hook config and make no advisory hook-security claim; advisory hook scanner is never treated as security control/install authorization; payload/admin-hook override protection is future enablement prerequisite only; future local/AUR/external install is blocked `policy.verified_staging_unavailable` until root helper enforces root-owned hook-policy snapshot (guarded/strict allow/deny/mask/validation + PostTransaction same-transaction hooks); mode/content/file/hook change invalidates approval (`review.required` exit 5 for missing required approval; `review.not_found` exit 4 for explicitly queried missing record; `verification.failed` exit 5 with `planner.review.invalid_approval` for existing mismatch); `--dbonly`/`--noscriptlet` not accepted; `manual_effect_flags` include hooks/scriptlets/`.pacnew`/reboot; success only after reconciliation; no rollback claimed. |
| ST-24 | NET-05/06, BUILD-05, T-24 | Injected transport that fails test on any DNS/socket attempt; run offline queries/cache refresh/telemetry paths, offline mutation attempts, stale/missing cache plans, network-enabled/unavailable build fixture, effective `aur.build.network=true`. | Offline mode performs zero DNS/socket calls; offline mutations fail `offline.refused` (exit 3); cached results labeled offline/stale with age/revision; stale/missing blocks new plan with no silent override; default build network disconnected and effective `aur.build.network=true` rejected `policy.refused` exit 5 before build; per-build network only via `--allow-network` + explicit per-invocation interactive TTY (stdin+stderr) confirmation/audit; telemetry disabled/absent; failed transfer commits no cache/state. |
| ST-25 | PRIV/BUILD/LOG/INT static guardrails, T-01/02/03/06/29 | Architecture/import/build guard scanning implementation for `sh -c`/shell execution, `syscall.Setuid`/setuid bits, forbidden helper imports, user-config/registry reads in helper, raw pacman flag/`--noconfirm` exposure, askpass/zenity/kdialog/sudo -S/PSCKU_ELEVATE/PSCKU_DESKTOP_OVERRIDE handling, cgo/GPGME/external-keyring paths, notification surface absence, `pacman-repo` acceptance, and logging of secret-named attrs; fuzz all parsers with bounded corpus. | Build fails on forbidden patterns/setuid artifact/helper importing untrusted modules/user-config reads; helper dependency surface is minimal; external verification uses only fixed `/usr/bin/gpg` sanitized path contract; no v1 desktop notification/pacman-repo acceptance paths; fuzz targets show no panic/unbounded allocation/hang on bounded inputs. |
| ST-26 | PRIV-01/02/05/08, T-04/21/22/27 | Run CLI with euid 0 simulated/in guarded harness for mutating/build/state-config-writing/read-only commands with root-owned vs user-owned paths; v0.4 euid-0 `logs status`/`show`/`purge` including `--dry-run`, operands, `--no-input`, with panic/counting `LookupEnv`/`Lstat`/`ReadDir`/FSOps/stdin instrumentation; verify read-only unprivileged paths; inspect packaged helper mode/path/audit sink and policy examples in disposable test only; attempt helper path/elevation/desktop overrides. | euid-0 mutating/build/state/config-writing commands (including `repair` and `source add/remove/enable/disable`) fail `policy.root_execution_denied` before reading/loading user config/registry/state/logs or network with zero side effects; v0.4 EVERY executed `logs.*` command including `logs purge --dry-run` fails `policy.root_execution_denied` (exit 5, details exactly `{"command":"logs.<verb>"}`) before environment/path/scan/lock/prompt/stdin, never uses root read-only admission, and help/version short-circuits stay exit 0 with no state/config access; root read-only allowed only for root-owned paths or refused and never reads/writes user config/registry/state/cache/logs; read-only works unprivileged without helper; helper binary `/usr/lib/pscku/pscku-helper` non-setuid root-owned `0755`; audit sink `/var/log/pscku/helper-audit.jsonl` root-owned `0700`/`0600`; policy examples avoid wildcard/`NOPASSWD`/`yes`/`keepenv`/direct pacman and are not auto-installed; no override accepted. v0.5 asserts euid-0 refusal for every executed `remove --orphans` including `--dry-run`, zero-candidate no-op, and post-syntax operands, with no `LookupEnv`/path/config/runner/prompt/stdin and no root logger/state/log/lock artifacts; ordinary read-only root rules remain unchanged. |
| ST-27 | PRIV-03/04/06, AUTH-04, T-27 | Fake TTY/non-TTY stdio combinations (stdin/stdout/stderr independent) with/without `--yes`/`--no-input`/`--json` for mutations and dry-runs; fake system elevator; provider ambiguity vs ignored-explicit/conflict/origin fixtures; HoldPkg install/upgrade/dependency vs interactive TTY removal vs CLI non-TTY held removal vs planner-level noninteractive held-removal evaluation; check exit/status, fds, spawns, warnings/flags, and override-record absence. | Dry-run/read-only work non-interactively without elevation; mutations require stdin+stderr TTYs and preserve pacman prompts; pacman stdout is on pscku stderr, never stdout; `--json` stdout has only final envelope; unrelated fds closed; CLI non-TTY/unattended/`--no-input` gate runs before config/planner resolution and fails `policy.unattended_unsupported` (exit 5) before storage/network/elevation even with `--yes`, including held removals (not `policy.holdpkg`); `--yes` only skips pscku confirmation on interactive TTY; only PROVIDER interactive selection exists; explicit ignored targets/pre-known conflicts/origin changes fail `policy.refused` without override records; HoldPkg never affects install/upgrade/dependency resolution; interactive TTY held removal emits warning `planner.hold.target` and proceeds to pacman's preserved HoldPkg prompt (default No, final; `--yes` cannot pre-answer); planner/API-level noninteractive held-removal evaluation outside the CLI unattended gate fails `policy.holdpkg`/`planner.hold.refused` (exit 5) before elevation; no sleeps/stdin reads/fallback. |
| ST-28 | INT-05/11, T-28 | External manifest fixtures with valid signature but no dependency/provides/conflicts metadata; resolution requiring dependency closure; attempt external install; attempt to use a metadata-bearing source in v1. | Dependency-requiring external manifest resolution fails closed (`planner.external.metadata_unavailable` / CLI `policy.metadata_unavailable`, exit 5) with no inferred dependencies; only future verified adapter/new schema metadata may satisfy and no `pacman-repo` adapter exists in v1; external artifact install fails `policy.verified_staging_unavailable` before consent/elevation; no unverified artifact/mirror inference. |
| ST-29 | INT-05/12, STATE-02, NET-02, T-29 | Registry/add fixtures with `kind=pacman-repo` remote/local; source list/load/search/info/dry-run/install attempts; instrumented transport/DNS to detect any network attempt. | `pacman-repo` rejected `policy.source_unsupported` (exit 5) at `source add` and registry load before resolution, network, or elevation; no fetch/DNS/socket attempt; message identifies unsupported source kind without echoing secrets; manifest sources still work. |
| ST-30 | BUILD-04/06/09, T-30 | Fixed bwrap rootfs fixture missing a declared build_depends or check_depends; fake makepkg/package-install probe; attempt auto-install/syncdeps/host dependency installation; verify-plan mapping fixture. | Unmet AUR build/check dependency fails closed `build.failed` exit 1 with details `planner.build.dependency_unmet`; no auto-install/`--syncdeps`/host package mutation; fixed rootfs with dependencies succeeds; no unsandboxed fallback; planner error mapping matches canonical `build.failed` 1. |
| ST-31 | LOG-01..08, PRIV-01, STATE-01/05/06, T-18/20/21/25/31 | v0.4 deterministic log lifecycle matrix per `logging-test-v0.4.md` §§4.2–4.4 using temp dirs, injected `FSOps`/`Euid`/TTY/clock/limits, panic-counting env/stat/readdir/stdin seams, synthetic JSONL/corrupt/unknown/symlink/hardlink/FIFO fixtures, and fault-injected fsync/lock/read/hash paths. | `logs status` metadata-only zero-write (never `logs.corrupt`, no content open/lock/write, exact absent/present/truncated shapes), `logs show` zero-write strict schema/control validation failing closed `logs.corrupt` (exit 1, `data:null`, exact record/directory details, no partial/rejected raw echo) and bounded 512/8 MiB truncation, `logs purge --dry-run` zero-write/no-prompt/no-lock preview without JSONL parsing, real `logs purge` interactive stdin+stderr default-No confirmation only (no `--yes`, euid-0 refused), plan identity/preview+under-lock SHA-256 budgets (64+64 MiB total <=128 MiB, leaf <=64 MiB), operational-then-audit sidecar locks under aggregate 2000 ms deadline with created sidecars `0600` persistent/never unlinked/released reverse, dirfd-relative canonical-only `unlinkat`, unknown/noncanonical/lock/state/approvals/cache/helper-audit preservation, drift/plan_changed/partial-progress/io.error/fsync failure never success, fixed nonconfigurable limits/canonical rotation grammar shared with writer, no config/state/sibling/network/elevation/pacman/journald access, and no structured log emission by `logs.*`. |
| ST-32 | LOG-01..08, PRIV-01/08, T-18/32 | v0.4 deterministic app logging integration matrix per `logging-test-v0.4.md` §§4.5–4.6 using `Deps.NewLogger` in-memory/failing/short/disabled writers, fixed/stepped clock, fixed/empty invocation IDs, injected euid/repair/aurreview seams, and canaries in operands/source IDs/locations/URLs/paths/env/child output/errors/PKGBUILD/SRCINFO/approval prompt. | Default-on best-effort logging only for eligible real mutations after gates: exact start/finish event ordering/fields/levels/schema/seq/invocation ID/duration/exit/error_code (additive `error_code` on transaction.*/build.*; absent on start/success; `log_retained=false`; no `target_names`/package names/paths/URLs/source IDs/child/error text; `package_base`/`commit` only build.*/approval.changed); audit `approval.changed` only on new durable `aur review` approval (`SaveWithStatus.Created`, action approve, kind aur_review); zero records/factory calls/logs/state-root creation on help/version/read-only/dry-run/offline/root/refused/declined/pre-boundary/cache.*/logs.*/euid-0 paths; sink/factory/lock-timeout/fsync/rotation failures non-fatal with unchanged exit/stdout/stderr/JSON/warnings/prompts/mutation and no retry/recursion/fallback; fixed caps and no logging disable config/flag/env switch; canaries absent from generated logs/rotations/audit/errors/output; no telemetry/diagnostics bundle/crash upload/build-log retention. |
| ST-33 | PRIV-09, INT-13, FS-11, NET-07, PKG-07, T-33 | Deterministic v0.5 orphan matrix per `orphans-test-v0.5.md`/appendix §§5-§8 using injected runner/config/clock/euid/elevation/logger seams and synthetic fixtures: exact fake runner vectors `pacman -Qii --color never` then `pacman -Slq --color never` (same runner, first failure stops, fixed `/usr/bin/pacman`, cwd `/`, stdin nil, env only `LC_ALL=C`/`LANG=C`, caps/deadlines/drain/kill cleanup); parent/child preflight cases (host `/`, absolute/clean DBPath, local/sync dirs, `ALPM_DB_VERSION` regular readable non-symlink 1..32-byte file containing 1..18 decimal digits optionally followed by one final LF, configured sync DB regular non-symlink >=1, EACCES/EPERM -> `orphan_preflight_permission`, no writes/locks/`db.lck` probes/dir creation); strict `LoadStrict` fixtures (unmatched Include glob, duplicate repo section, non-absolute DBPath, empty/missing Architecture no fallback, invalid/unsupported/over-limit HoldPkg, bare/joined `ErrStrictSyntax` sentinel and closed bounded `field` details); parser fixtures (`-Qii` required fields/duplicate names/`Architecture None`/reason 0,1,other/backup statuses including `[unreadable]`/caps/`ParseNameList` empty-invalid/caps/sentinels); graph fixtures (explicit, `--keep`, HoldPkg subset/parity and unsupported fail-closed, foreign/optional defaults + opt-ins/warnings, all satisfiers/versioned+unversioned provides/no single provider invention, self-dependency including via own provides vs harmless self-provides, unknown reason, malformed relation/version/provides/self-edge, caps, cycle > seed > cascade, deterministic bytewise order); zero-repo `sync_repository_missing` and empty/invalid sync `sync_db_unavailable` fail closed even with `--include-foreign`; domain-separated digest/ordinary-remove byte-identical canonical bytes, exclusions, supplied-digest mismatch/revalidation failure/drift/cancellation, dry-run vs completed freshness/optional `orphans`, exact preview including `protected (0):` and no-op two-line text, warnings order/messages/exact stderr `pscku: warning: <message> [<code>]`. | Exact fixed query vectors; no shell/refresh/overrides; non-empty stderr/nonzero/runner failure fails closed even exit 0 without echo/log; all unsafe/corrupt/missing/unknown/self-dep/limit/zero-repo/empty-sync inputs fail closed with exact codes/details/reasons from `cli-contract.md` §8.2.2 and no executable plan; protected roots/foreign/optional/--keep/HoldPkg never silently removed; all provides satisfiers retained; output arrays sorted/non-null; digest excludes freshness/backup/offline/dry-run/`--yes`/TTY/keep order and domain-separates from ordinary remove; exact target list to unchanged helper with `.pacsave`; no DB/`%REASON%` rewrite, no network/sync refresh, no production config seam, no durable keep store; no test-result claim in this document. |
| ST-34 | PRIV-01/03/08/09, INT-13, LOG-09, PKG-07, T-33/T-34 | v0.5 orphan app/CLI/E2E fixture matrix with injected euid/TTY/stdin/clock/runner/config/elevation/logger and panic/counting `LookupEnv`/path/stat/stdin instrumentation: zero-operand `remove --orphans`, every option applicability/conflict/dependency/help (`remove` help shows both usage lines), invalid operands after `--`, keep duplicates/empty/control/malformed/value_index/raw caps, `--root`+`--orphans` dry-run+real, euid 0 including dry-run/no-op/post-syntax-operands, host `RootDir`/non-host identity/`RootPath`/`AllowsHostMutation` alternate-root denial, real offline/non-TTY/`--no-input`/elevation gates in step 6-8 order, supplied digest mismatch before prompt/second snapshot, dry-run/no-op return vs real preview default-No confirmation/`--yes` only pscku prompt, second snapshot cancellation/failure/drift, cancellation rechecked after first and second plans, nil-stderr confirmation `consent.required` without panic, effective-offline warning preservation, raw `RootDir` aliases, strict-config bounded field envelopes, existing four-event logging eligibility only after confirmation/revalidation/elevation request construction with exact `target_count` and no names/keep/foreign/optional, no logs/lock/state artifacts on dry-run/no-op/refusals/declines/stale/euid/root/pre-boundary failures, post-boundary helper failure finish events once, logging failures non-fatal, built-binary E2E limited to help/version/pure usage/grammar/refusals needing no host config. | `remove --orphans` takes zero operands; step 1-13 order exact (euid step 6, real pre-config gates step 7, config step 8, operand/keep step 9, snapshot/plan step 10, supplied digest step 11, revalidate step 12, execute/log step 13); step-4 `usage.unsupported_flag` for `--root`+`--orphans`; step-6 `policy.root_execution_denied` details exactly `{"command":"remove"}` with no `LookupEnv`/path/config/runner/prompt/stdin; alternate root `policy.root_override_denied` details exactly `{"operation":"remove","reason":"alternate_root_unsupported"}`; exact output/freshness/warnings/stderr format; unchanged helper/logging schema/events/fields; no `--recursive`/`--no-save`/`--nosave`/`-Rs`/`-Rns`/`-Rc`/`-Rss`/`--nodeps`/`--dbonly`/`--noscriptlet`/`--noconfirm`; no new config/env/state/lock/cache or production config seam; package ownership is `internal/orphan`/`orphanacq` etc., `internal/officialsearch` unchanged and `internal/orphans` nonexistent. |

## 10. Open decisions and limitations

- **v0.5 orphan implementation and limitations.** v0.5.0 adds the narrowed
  unprivileged `remove --orphans` surface (`--include-foreign`,
  `--include-optional`, per-invocation `--keep`) with protected-root/default
  foreign-optional protection, strict `pacmanconf.LoadStrict` + fd read-only
  preflight + exact bounded `pacman -Qii --color never`/`pacman -Slq --color
  never` acquisition, euid-0 refusal including dry-run, `--root` rejection and
  alternate-root denial, domain-separated plan digests/revalidation, exact
  preview/output/warnings, unchanged fixed helper, and unchanged v0.4 logging
  schema/events/fields; no new config/env/state/lock/cache and no production
  config-path override seam. Honest limitations/follow-ups: research baseline is
  pacman 7.1.0/libalpm 16 and no live pacman transaction, live-host, or native
  arm64 runtime verification is required or claimed by the default hermetic
  suite (arm64 cross-build/live checks recorded only if actually run); stale or
  missing sync DBs make foreign classification ambiguous and fail closed
  (missing configured repo DB `sync_repository_missing`; missing/malformed/
  unsafe marker `local_db_version_invalid`; missing/unsafe local dir
  `local_db_unavailable`; symlink/non-regular/empty sync DB
  `sync_db_unavailable`; preflight `EACCES`/`EPERM` `environment.permission`
  reason `orphan_preflight_permission`), foreign never
  implies AUR;
  `--include-foreign`/`--include-optional` scope is explicit opt-in only;
  no durable requested/keep set exists (`--keep` is per-invocation only);
  freshness is inferred from existing sync-DB file mtimes only and is advisory
  (no refresh/network metadata and no guarantee mtime reflects actual repository
  state); future unsupported ALPM marker/DB versions fail closed
  `local_db_unavailable` and supporting them requires a later contract update;
  no `pacman -D`/`%REASON%` rewrite, no direct local desc parsing contract, no
  `--recursive`/`--no-save`/`--nosave`/`-Rs`/`-Rns`/`-Rc`/`-Rss`, no rollback/
  transaction atomicity claim, and no native arm64 runtime requirement.
  Residual upstream race: if cancellation or timeout coincides with child exit,
  os/exec may invoke the cancellation callback after the child has been reaped.
  The best-effort process-group SIGKILL to -PGID could therefore theoretically
  signal a recycled PID/PGID. Normal exits do not signal the process group.
  Eliminating this requires kernel process-group handles or custom reap
  sequencing outside the current bounded runner design. See
  [`orphans-cli-v0.5.md`](orphans-cli-v0.5.md),
  [`orphans-architecture-v0.5.md`](orphans-architecture-v0.5.md),
  [`orphans-test-v0.5.md`](orphans-test-v0.5.md),
  [`orphans-release-v0.5.md`](orphans-release-v0.5.md), and the authoritative
  [`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md)
  appendix; no test-pass claim is inferred.
- **v0.4 logging target and limitations.** v0.4.0 adds the `logs status|show|
  purge [--dry-run]` lifecycle and default-on best-effort structured logging for
  eligible real mutations. Fixed decisions (not open, not configurable): no
  logging disable config/flag/env switch; compiled caps operational `1 MiB`/5
  files/14 days and audit `256 KiB`/4 files/90 days (no daily rotation,
  compression, or user tuning); no build-log retention (`log_retained` always
  `false`); narrower package fields (`target_names` never emitted, package names/
  source IDs/URLs/paths/child output/error text omitted; `package_base`/`commit`
  only on `build.*`/`approval.changed`; audit `approval.changed` only for a new
  durable `aur review` approval, action `approve` only—reject/revoke not
  implemented); every executed `logs.*` including `--dry-run` refuses euid 0
  before env/path/scan/lock/prompt/stdin; `logs status` is metadata-only and
  never returns `logs.corrupt`; `logs show`/`logs purge` return additive
  `logs.corrupt` (exit 1) with exact bounded details; `logs purge` is the only
  log deletion path and preserves unknown entries/lock sidecars/state/approvals/
  consents/keyring/source state/cache/workspaces/helper audit/pacman/journald;
  diagnostics bundles, telemetry, crash upload, log export/streaming, and
  logging consent purposes remain absent. Honest limitations: local logs are
  opportunistic/non-tamper-proof and can be altered by same-UID processes; no
  hash chain/signature/forwarding; `logs show` is bounded-prefix structural
  validation/display only (512 records/8 MiB, 1024-entry scan) and does not
  detect corruption after the stop point or semantically re-redact schema-valid
  values—sharing output is outside the contract; `logs status`/`show` take no
  locks, so concurrent writer rotation may cause `logs.corrupt`/`io.error`/
  permission/plan-change outcomes; purge is not crash-atomic, only guarantees
  zero unlink before the first successful unlink, may leave honest partial
  progress after a mid-execution drift/I/O/fsync failure (never reported as
  success; retry idempotent), does not securely erase data, and cannot affect
  backups/snapshots/copies/open fds; created lock sidecars persist even on
  failure; logger/ purge lock contention or sink/rotation/fsync/short-write
  failures may silently drop records (bounded 500 ms per-record logger wait;
  2000 ms aggregate purge wait); a corrupt trailing record makes subsequent
  logger appends fail closed until external repair/removal; no log compression,
  diagnostics, upload, or configuration surface exists. This document makes no
  claim that v0.4 tests were executed; see
  [`logging-test-v0.4.md`](logging-test-v0.4.md) for the deterministic test
  matrix and release evidence requirements.
- **Narrowed v0.3 implementation and verification.** v0.3.0 implemented the
  fixed helper path `/usr/lib/pscku/pscku-helper`, closed action grammar, audit
  sink `/var/log/pscku/helper-audit.jsonl`, the narrowed surface described in
  `README.md`/`docs/usage.md`, and the disposable advisory AUR metadata cache
  plus explicit `cache status|verify|prune` lifecycle described in the v0.3
  contracts (`cache-offline-v0.3.md`, `cache-cli-test-v0.3.md`,
  `cache-audit-resolutions.md`). v0.4.0 added the v0.4 logging contract set
  (`logs-cli-v0.4.md`, `logging-integration-v0.4.md`,
  `logging-architecture-v0.4.md`, `logging-audit-resolutions-v0.4.md`,
  `logging-test-v0.4.md`); v0.5.0 is the current implementation target, adding
  the v0.5 orphan contracts (`orphans-cli-v0.5.md`,
  `orphans-architecture-v0.5.md`, `orphans-test-v0.5.md`,
  `orphans-release-v0.5.md`, and the authoritative
  `orphans-audit-resolutions-v0.5.md` appendix) without changing v0.4 logging
  or the helper. The broader v1
  requirements remain a checklist; no live root/sudo policy, package
  transaction, live AUR/TLS network, native arm64 runtime, or cross-distro
  compatibility verification is claimed, and
  exact helper wire encoding/administrator policy examples remain bounded
  implementation choices. Residual keyring/seccomp temp artifacts (L1/L2) use
  fresh private OS-temporary `0700`/`0600` `O_EXCL` paths removed after use and
  are not under state/cache v1, preserving offline zero-write for state/cache/
  locks. AUR metadata cache is disposable/advisory only: deleting it changes no
  approvals, source state, pins, or package state; fixed caps/TTLs are not
  configurable; there is no persistent Git cache or artifact cache; cache keys
  hash low-entropy terms (not cryptographic secrecy), snapshots contain
  returned names/pkgbases/versions/descriptions (info targets may be inferable),
  and raw terms/targets/URLs/headers/raw bodies are never stored or echoed.
- **Toolchain baseline.** `go.mod` currently declares Go 1.23 and stdlib-only/no-
  cgo v1. Safe filesystem containment must use an internal fd-relative layer or a
  reviewed module/toolchain bump; `os.Root` alone is not a complete containment
  answer. External manifest verification must remain compatible with the
  stdlib-only/no-cgo baseline via fixed `/usr/bin/gpg` with sanitized env, private
  homedir, explicit keyring/fingerprints, and strict `--status-fd` parsing; do
  not introduce GPGME/cgo for v1.
- **External keyring details.** The keyring location is fixed at
  `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` (`0700` directories, `0600` files, no
  symlinks); verification uses a fresh private OS-temporary `0700` GPG homedir
  with `0600` `O_EXCL` copied ring/input files removed after use (L1/L2), with
  explicit `--key-file` import only and matching full fingerprints. Remaining keyring
  file-format and import UX details are implementation choices constrained by
  no-network/no-user-gpg-config/fail-closed verification; the CLI writer must use
  the same fixed path.
- **External source kinds.** v1 accepts signed manifest sources only. Any
  `pacman-repo` source at add/load fails closed `policy.source_unsupported`
  (exit 5) before resolution/network; a future verified adapter requires separate
  design/tests before this restriction changes.
- **Local/AUR/external installation.** v1 supports only official-repository
  transactions through the fixed helper; local/AUR/external artifact
  installation is deferred and fails closed
  `policy.verified_staging_unavailable`. Future enablement requires root-owned
  staging, root-side byte/signature verification, root-helper enforcement of a
  root-owned hook policy snapshot (guarded/strict allow/deny/mask/validation and
  PostTransaction same-transaction hooks), and a separate privilege review. This
  is a functional limitation, not a security gap to work around with
  `sudo pacman -U`.
- **External manifest metadata gap.** Manifest v1 has no dependency/provides/
  conflicts metadata; resolution/installs requiring it fail closed
  (`planner.external.metadata_unavailable` / CLI `policy.metadata_unavailable`,
  exit 5). Do not infer it from unverified bytes; v1 has no `pacman-repo`
  adapter.
- **Delegated verification.** Official signature/keyring enforcement is delegated
  to pacman. The v1 external verifier is a fixed-path `gpg` status parser for
  user-configured external manifests only, never an official-policy replacement
  or authoritative diagnostic substitute.
- **Recognized AUR build configuration keys.** `aur.build.backend` has
  schema-valid closed enum values `bwrap|nspawn|podman` and defaults to `bwrap`;
  `aur.build.network` defaults `false`; `aur.build.install_after_build` defaults
  `false`. These are recognized closed-schema keys with safe defaults. Effective
  schema-valid non-`bwrap` backend values (`nspawn`/`podman`) are recognized but
  unsupported in v1 and fail closed `sandbox.unavailable` (exit 3) before build;
  `network=true` fails `policy.refused` (exit 5) before build; and
  `install_after_build=true` fails `policy.install_after_build_unsupported` (exit
  5) before build. Invalid enum/type or unknown keys are config errors
  (`config.enum`/`config.type`/`unknown_key`, exit 3). Per-build network is
  possible only via `--allow-network` plus explicit interactive TTY confirmation
  (default no) and audit.
- **Sandbox and build dependency availability.** Fixed `bwrap` build isolation
  depends on host kernel support (unprivileged user namespaces, namespaces,
  seccomp, cgroup delegation) and an administrator-provisioned rootfs template
  that must contain required build/check dependencies. When unavailable or
  dependencies are unmet, builds fail closed (`sandbox.unavailable` exit 3 or
  `build.failed` exit 1 with details `planner.build.dependency_unmet`) rather
  than using host makepkg, plain chroot, fakeroot, another backend, or
  auto-installing AUR build dependencies. Network-enabled builds require explicit
  per-invocation interactive TTY (stdin+stderr) approval/audit and remain
  secret-free.
- **Unattended mutation and choice surface.** v1 refuses non-TTY/unattended
  mutations with `policy.unattended_unsupported` (exit 5); supporting an
  unattended action would require a separately reviewed non-interactive design
  and cannot be enabled by config. Only PROVIDER ambiguity supports interactive
  selection; explicit ignored targets fail `policy.refused` with no opt-in
  override (IgnorePkg/IgnoreGroup are separate filters), pre-known conflicts fail
  `policy.refused`, and origin changes fail `policy.refused`. HoldPkg is
  removal-only and never participates in install/upgrade/dependency resolution.
  The CLI unattended/non-TTY/`--no-input` mutation gate runs before config/
  planner resolution and always returns `policy.unattended_unsupported` (exit
  5), including held removals; `policy.holdpkg`/`planner.hold.refused` applies
  only to planner/API-level noninteractive held-removal evaluation outside that
  gate. Interactive TTY removal of a held target emits warning
  `planner.hold.target` and proceeds to pacman's preserved HoldPkg prompt (default
  No) as final while `--yes` cannot pre-answer.
- **Consent record path.** Durable consent records live only at
  `$XDG_STATE_HOME/pscku/v1/consents/<consent-ref>.json` (`0700` dirs, `0600`
  files, no symlinks), use `pscku.consent.v1` kinds
  `AUR_BUILD_NETWORK|CONFIRM_MUTATION|SOURCE_REMOVE`, and are retained with
  operation evidence (never cache-GC'd; deletion only via explicit documented
  rules acknowledging evidence loss).
- **Desktop notifications.** v1 CLI emits no desktop notifications; the desktop
  notification/session contract is dormant/deferred/future unless explicitly
  enabled later, with no v1 config/CLI surface.
- **Hooks and root content remain root-equivalent.** v1 installs official
  packages only and preserves host pacman/admin hook policy. Advisory hook
  inventory is not a security control; future local/AUR/external installation
  requires root-helper hook policy enforcement before it is enabled. Installed
  package scripts/executables and hooks can still modify the system; post-hook
  effects and rollback are not guaranteed.
- **Local audit is not tamper-proof.** Same-UID attackers can alter user-local
  logs (`$XDG_STATE_HOME/pscku/logs/pscku-audit.log`); the helper audit sink is
  root-owned at `/var/log/pscku/helper-audit.jsonl` but still depends on host
  logging/storage integrity. Strong non-repudiation requires external/admin-
  controlled audit, outside v1.
- **Offline refresh/revocation limits.** Offline use cannot discover new key
  revocations, source revisions, mirror freshness, or newer AUR metadata; cached
  metadata/artifacts are labeled offline/stale with age/revision, AUR offline
  replay requires a valid cached entry (missing/corrupt fails
  `offline.metadata_unavailable`), stale/missing data blocks new plans, and
  offline mutations fail `offline.refused`. Offline AUR replay and euid-0
  no-cache-write mode perform zero cache/state/lock writes. No silent stale
  override exists.
- **Locking and recovery details.** The locking model (short global/state/
  cache-resource/blob/budget locks; documented narrow `locks/source-<id>.lock`
  exception across one source refresh fetch/verify/commit; outer
  per-canonical-`DBPath` transaction gate held across the pacman child; build
  gate across build; durable pins/leases; no active lock unlink/no `db.lck`
  access) and unresolved-operation block are fixed; exact lock-key encoding and
  event schema remain implementation choices consistent with `pacman-locking.md`,
  `cache-offline.md`, `transactions.md`, and `recovery-model.md`. Ordinary cache
  reads/offline replay/status/verify/dry-run never quarantine or write; explicit
  cache lifecycle actions are `pscku cache prune` (interactive default-No TTY,
  no `--yes`, euid-0 refusal, preview-drift abort with per-leaf revalidation
  and actual summary, closed allowlists and state-reference protection including
  production 8-hex and legacy 4-hex cache quarantine IDs, LRU eviction only of
  valid AUR entries to cap, no-write/no-prompt `--dry-run`) and `pscku repair
  --cache-maintenance` (exclusive cache lock + TTY confirmation; quarantine
  corrupt entries/blobs, accept legacy+new AUR entries with strict new aur-rpc
  metadata/bounds while preserving legacy v0.2 tolerance, fail closed on unsafe
  existing locks, protect valid AUR-entry/source-state blobs, recompute usage,
  never evict to cap; never pacman cache/DB/lock/package files). `cache
  status`/`verify` never read state; `cache prune` reads state references only
  read-only and never modifies state.
- **Cross-distribution variation.** Tool versions, policy syntax, sandbox support,
  keyring layout, and filesystem semantics differ on Arch-based derivatives and
  non-systemd/minimal systems. Capabilities must be probed, and unsupported safety
  prerequisites must fail closed rather than silently degrade.

## 11. Supersedes/Deviations from research

This section records where v1's normative security boundary is stricter than or
supersedes earlier research proposals. Research documents remain useful evidence
and subsystem detail, but the following older proposals are not authorized:

| Earlier research proposal | v1 normative resolution |
| --- | --- |
| `pacman-backend.md` re-exec through configured `sudo --`/`doas --` with the exact pacman argv; allowing "invoke pscku as root (simplest)"; `pkexec --disable-internal-agent /usr/bin/pacman`; optional `--noconfirm` pass-through; probing helper via `PATH`. | Direct elevator->pacman is superseded. Only the admin-configured fixed elevator launching fixed `/usr/lib/pscku/pscku-helper` is allowed. Helper rejects caller `--noconfirm`, raw flags, paths/URLs/`-U`, and overrides. Root mutating/build orchestration is refused; root read-only is restricted to root-owned paths or refusal. Helper path is fixed, not PATH-discovered. Non-TTY/unattended mutations fail closed `policy.unattended_unsupported`. |
| `privilege-boundary.md` proposed `/usr/libexec/pscku-helper` path, unspecified audit sink, optional `--noconfirm`/separate future local action without hook-policy enforcement, and illustrative askpass/elevation seams. | Path fixed at `/usr/lib/pscku/pscku-helper` (`0755`, non-setuid); audit fixed at `/var/log/pscku/helper-audit.jsonl` (`0700`/`0600`, fail-closed); exact closed actions; future local/AUR/external install additionally requires root-helper-enforced root-owned hook policy snapshot (guarded/strict allow/deny/mask/validation and PostTransaction same-transaction hooks) plus separate privilege review. |
| `wayland.md`, `x11-xfce.md`, and `minimal-runtime.md` GUI password/askpass designs: `zenity --password`/`kdialog`, fixed or arbitrary askpass helpers (`/usr/lib/pscku/pscku-askpass`, `SUDO_ASKPASS`/`sudo.conf`), `PSCKU_ELEVATE`, `PSCKU_DESKTOP_OVERRIDE`, PATH/`LookPath` helper selection, TTY password fallback, and `sudo -S` stdin secret pipe (wayland also shows `sudo -S`). | Superseded by v1: pscku performs no GUI password, askpass, `zenity`/`kdialog`, `sudo -S`/`sudo -A`, or password capture/forwarding. No `PSCKU_ELEVATE`/`PSCKU_DESKTOP_OVERRIDE`, inherited `SUDO_ASKPASS`/`ASKPASS`, arbitrary askpass config, PATH helper selection, or auth fallback chain. Authentication is solely the admin-configured fixed system elevator launching the fixed helper. v1 CLI emits no desktop notifications; the desktop notification/session contract is dormant/deferred/future unless explicitly enabled later. |
| `minimal-runtime.md` process diagram direct elevator->pacman and askpass helper path; `pacman-backend.md` root-invocation option/direct elevation path. | Same supersession as above: fixed helper is the only elevated executable and user-configurable helper/askpass path is absent. Helper interactive stdio requires stdin+stderr TTYs, redirects pacman stdout to pscku stderr, and keeps `--json` stdout envelope-only. |
| `aur-workflow.md` and `config-format.md` optional `makepkg --syncdeps`/`--install`, illustrative `makepkg --install --needed --noconfirm`, and `aur.build.install_after_build=true` behavior; backend enum/fallback/external backend proposals in `build-sandbox.md`/`config-format.md`; earlier approval schema without modes. | v1 never executes `makepkg --install`/`--syncdeps`, unsandboxed host makepkg, plain-chroot/fakeroot fallback, or auto-installation of AUR build deps. Recognized closed-schema keys `aur.build.backend` (schema-valid enum `bwrap|nspawn|podman`, default `bwrap`; recognized `nspawn`/`podman` unsupported in v1 -> `sandbox.unavailable` exit 3 before build; invalid enum/type/unknown key -> config errors `config.enum`/`config.type`/`unknown_key` exit 3), `aur.build.network` (default false; effective true fails `policy.refused` exit 5), and `aur.build.install_after_build` (default false; effective true fails `policy.install_after_build_unsupported` exit 5) fail closed before build. Builds use fixed unprivileged `bwrap` with admin-provisioned rootfs containing build/check deps; unmet deps fail `build.failed`/details `planner.build.dependency_unmet` exit 1. Per-build network only via `--allow-network` + explicit interactive TTY (stdin+stderr) approval/audit. AUR approval schema is `files[{path,mode,sha256}]` with mode `100644|100755`; mode/content/commit/rename/delete/link change invalidates. |
| `external-sources.md` local unsigned repository opt-in, local unsigned pacman-repo opt-in, and unspecified source config location/key import; `signatures.md` GPGME/cgo preference for independent verification; `cache-offline.md` future explicit offline/stale override; earlier keyring base ambiguity. | v1 requires `pscku.sources.v1` at `$XDG_CONFIG_HOME/pscku/sources.json` (`0600`/`0700`, no-symlink); accepts signed manifest sources only and rejects any `pacman-repo` source fail-closed `policy.source_unsupported` (exit 5) at add/load until a verified adapter exists; rejects unsigned/no-fingerprint external sources. External keys live only at `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` (`0700` dirs/`0600` files/no symlinks) via explicit `--key-file`; verification uses a fresh private `0700` OS-temporary `0600` `O_EXCL` GPG homedir/input copy removed after use (L1/L2). Verification uses fixed `/usr/bin/gpg` with sanitized env/strict `--status-fd` and explicit fingerprint keyring to stay stdlib-only/no-cgo. `source remove` requires destructive confirmation warning lost rollback/equivocation memory. Offline mode is read-only for mutations (`offline.refused`); stale/missing blocks new plans with no silent override. |
| `hooks-policy.md` proposal to use advisory/unprivileged `guarded`/`strict` hook scanning as a pre-install control for AUR/external packages. | v1 installs only official-repository packages and preserves host pacman/admin hook configuration. pscku makes no advisory hook-security claim; preventing package payloads from overriding admin hook directories is a future/enablement prerequisite only. Static hook inventory is diagnostic only; future local/AUR/external installation remains blocked until the root helper independently enforces a root-owned hook-policy snapshot (guarded/strict allow/deny/mask/validation and PostTransaction same-transaction hooks). |
| `config-format.md` implication that user config cannot override admin policy because system config is authoritative; earlier security-model wording to the same effect. | Corrected: `config-format.md` defines system config as the base with documented user/profile overrides for `sources.order`, `network`, and `ui`. That is user policy, not a security-boundary weakening. The security boundary is the code-fixed helper path/closed grammar, fixed action set, fixed sandbox, signature rules, and non-configurable controls. The root helper reads no user config, registry, keyring, state, cache, or logs. |
| Earlier security-model blanket rule "never hold transaction locks across an entire pacman child". | Corrected to the researched model: global/state/cache-resource/blob/budget locks are short and never held across prompts/network/builds/pacman child; the documented narrow exception `locks/source-<id>.lock` may be held across one source refresh fetch/verify/commit (never prompts/builds/pacman/transaction gates); the per-canonical-`DBPath` pscku transaction gate is the outer mutation gate held from pre-launch pin/intent through pacman child exit and short post-run reconciliation; the build gate is held across a build; cache/state locks may nest only in short boundary sections; durable pins/leases protect referenced artifacts and GC observes them; never unlink active locks or touch pacman's `db.lck`. |
| `external-sources.md`/`transaction-planner` gap around external artifact installation without dependency metadata and earlier `pacman-repo` adapter availability assumptions. | Manifest v1 lacks dependency metadata; v1 performs no unverified inference. Resolution/installs requiring it fail closed (`planner.external.metadata_unavailable` / CLI `policy.metadata_unavailable`, exit 5); v1 has no `pacman-repo` adapter and rejects that kind `policy.source_unsupported` at add/load; artifact installation still fails `policy.verified_staging_unavailable` pending root-side staging/verification/hook-policy/review. Future adapter/new schema requires separate design/tests. v0.2.0/v0.3.0 additionally share the per-source lock path `<state>/pscku/v1/locks/source-<id>.lock` for source lifecycle actions and online external commits, coordinate commits with `repair --cache-maintenance`/`cache prune`/online AUR cache commits through `<cache>/pscku/v1/.lock`, validate the optional legacy/known `<state>/pscku/v1/sources/locks/` directory safely, mirror loader location grammar, and share the manifest/build artifact extension allowlist including `.pkg.tar.lz4`/`.pkg.tar.lz`. v0.3 adds the advisory AUR metadata cache/lifecycle and privacy rules per `cache-audit-resolutions.md`. |
| Earlier security-model repair/cache-maintenance wording allowing on-open cleanup/recompute/quarantine and treating repair as a single monolithic action (v0.2-era text). | v0.3 corrected: ordinary cache reads, offline replay, `cache status`, `cache verify`, and `cache prune --dry-run` never quarantine or write; `cache status`/`verify` never read state, while `cache prune` (real and `--dry-run`) reads state references only via a bounded snapshot/shared existing state lock released before cache scanning and never modifies state; content corruption with valid layout is an online miss/refetch or offline `offline.metadata_unavailable`, unsafe layout maps `environment.permission`. Verify validates top-level metadata of `workspaces/`/`git/`/`tmp/`/`quarantine/` without descending/counting contents. Explicit cache lifecycle is `pscku cache prune` (interactive stdin+stderr TTY, default-No prompt, no `--yes`, euid-0 refusal including `--dry-run`, preview-drift `plan_changed` abort with per-leaf revalidation and actual summary, closed allowlists including production 8-hex and legacy 4-hex cache quarantine IDs, state-reference protection, no-write/no-prompt `--dry-run`, LRU eviction only of valid AUR entries to the 256 MiB cap, never quota/state/pacman changes outside allowlists) and `pscku repair --cache-maintenance` under exclusive cache maintenance lock + TTY confirmation (accept legacy+new AUR entries with strict new aur-rpc metadata/bounds and legacy v0.2 tolerance, fail closed on unsafe existing locks with new-lock-only chmod, protect valid AUR-entry/source-state blobs, quarantine corrupt cache entries/blobs, recompute usage, never evict to cap). `pscku repair` state/journal work remains idempotent pscku-owned state only; neither touches pacman cache/DB/locks/package files or durable state/approvals/consents/keyrings/workspaces/git/`usage.json`. See `cache-audit-resolutions.md` R1-R7 for authoritative details. |

| `logging-privacy.md` research proposals: user-configurable disable switch / `PSCKU_NO_TELEMETRY`, daily rotation and optional persistent debug file, build-log retention (`log_retained:true`/build logs kept 7 days), logging local package names/target lists (`target_names`) and raw paths, hash-chain/head-digest tamper evidence, pending diagnostics/debug/telemetry queues, automatic diagnostic/crash flows, consent purposes for diagnostics/crash/usage telemetry, and illustrative CLI names "pending CLI design". | v0.4 logging contracts supersede these for the implemented surface: default-on best-effort local logging with no disable switch (no logging config/flag/env var; `--quiet`/`--verbose`/`--json`/`--no-color`/`--offline`/`--no-config` do not change persistent format/location); fixed compiled nonconfigurable caps operational `1 MiB`/5 files/14 days and audit `256 KiB`/4 files/90 days; no daily rotation, compression, user tuning, or build-log retention (`log_retained` always `false`, raw child output/build logs never retained); only typed allowlisted fields (integration never supplies `target_names`, package names on command/transaction/source/repair, source IDs, URLs, paths, raw errors, or child output; `package_base`/`commit` only `build.*`/`approval.changed`; `path` reserved/unreachable); no hash chain/signature/forwarding (local logs not tamper-proof; `logs show` structural validation only); `logs status`, `logs show`, and `logs purge [--dry-run]` are implemented with `logs.corrupt` (exit 1), strict on-disk validation fail-closed on first invalid record, metadata-only status, zero-write read-only/dry-run, interactive default-No real purge, fixed nonconfigurable limits, persistent never-unlinked lock sidecars, and euid-0 refusal for all executed `logs.*` including `--dry-run` before env/path/scan/lock/prompt/stdin; diagnostics bundles, telemetry, crash upload, log export/streaming remain absent (no `PSCKU_NO_TELEMETRY`, no telemetry/ diagnostics/crash/usage consent purpose or queue); audit `approval.changed` is emitted only when a new durable `aur review` approval is created (`action="approve"`, `approval_kind="aur_review"`, 64-hex `approval_id`; reject/revoke not implemented); only additive schema change is `error_code` on `transaction.*`/`build.*`. See `logs-cli-v0.4.md`, `logging-integration-v0.4.md`, `logging-architecture-v0.4.md`, `logging-audit-resolutions-v0.4.md`, and `logging-test-v0.4.md`. |
| `cli-ux.md` research proposals treating `logs`/diagnostics/telemetry controls and package-name logging as future/illustrative UX. | v0.4 provides only the bounded `logs status|show|purge [--dry-run]` group with common presentation flags plus `--dry-run` on purge, help topics under `logs`, no `--yes`/unattended purge, no tail/follow/streaming/filter/file/path/root operands, no config/profile/offline loading, no logs prune/clear alias, and no telemetry/diagnostics/crash upload controls; see `cli-contract.md` and `logs-cli-v0.4.md`. |
| `remove-orphans.md` research proposals (`-Rs`/`-Rns` expansion, `-Rc`, `--print` dependency, `pacman -D`/reason rewrites, automatic sync refresh, durable requested/keep state, direct local desc parsing, `--nosave`/recursive/no-save, live transaction verification, alternate-root orphan execution). | v0.5 adopts only the narrowed unprivileged `remove --orphans` subset (`--include-foreign`, `--include-optional`, per-invocation `--keep`, protected-root/default protection, exact read-only `-Qii`/`-Slq` acquisition, strict `pacmanconf.LoadStrict` + fd preflight, exact sorted target list to the unchanged helper, unchanged logging schema). `--recursive`/`--no-save`/`--nosave`/`-Rs`/`-Rns`/`-Rc`/`-Rss`/`--nodeps`/`--dbonly`/`--noscriptlet`/`--noconfirm`, `pacman -D`/`%REASON%` rewrites, automatic sync refresh/network, durable requested/keep store, direct local desc parsing, live transaction verification, and alternate-root orphan execution remain unimplemented/deferred/forbidden. See `orphans-cli-v0.5.md`, `orphans-architecture-v0.5.md`, `orphans-test-v0.5.md`, `orphans-release-v0.5.md`, and the normative `orphans-audit-resolutions-v0.5.md` appendix. |
| **Orphan-only v0.5 supersession of prior euid-0 dry-run read-only admission and `--root` wording.** | For `remove --orphans` **only**, every executed orphan invocation including `--dry-run`, zero-candidate no-op, and post-syntax operands refuses euid `0` at validation step 6 with `policy.root_execution_denied` (exit `5`, details exactly `{"command":"remove"}`) before environment lookup (environment-free emitter, no `LookupEnv`), path/stat, config, runner, prompt, or stdin, using no root read-only admission/logger; `--root` combined with `--orphans` is `usage.unsupported_flag` (exit `2`, command `"remove"`, option `"--root"`) at applicability step 4; after config resolution raw `RootDir` must be empty or exactly `/` (aliases rejected) and any non-host/alternate root config (identity not `HOST`, `RootPath != "/"`, `AllowsHostMutation != true`) fails `policy.root_override_denied` (exit `5`, details exactly `{"operation":"remove","reason":"alternate_root_unsupported"}`) before any query. Ordinary commands retain their prior euid/root rules. See `security-model.md` PRIV-01/PRIV-09 and `orphans-audit-resolutions-v0.5.md` §3/§9. |

Historical earlier drafts/proposals of `cli-contract.md` that predated the current
canonical contract accepted non-TTY mutations with `--yes`, referenced the old
keyring base path, allowed `pacman-repo` kinds, offered non-PROVIDER choice
overrides, or omitted `pscku repair --cache-maintenance` are superseded: current
CLI/planner/security v1 require interactive stdin+stderr TTYs for mutations,
state/v1 keyrings, manifest-only external sources, PROVIDER-only interactive
selection with fail-closed policy refusals, and the explicit repair/cache-
maintenance actions described above.
