# pscku

pscku is an unprivileged Arch Linux package workflow CLI, currently at **v0.5.0**.
It provides read-only queries of official repositories, cached advisory AUR
metadata, and verified external signed-manifest sources; AUR review approval and
sandboxed builds without installation; gated official package mutations through
one fixed privileged helper; protected-root orphan cleanup through `remove
--orphans` (`--include-foreign`, `--include-optional`, `--keep`); a strict
external-source registry and public-key workflow; local diagnostics; pscku-owned
repair; explicit lifecycle commands for its disposable user cache; and v0.4
local structured operation logs with read-only inspection and confirmed purge
commands. v0.5 orphan cleanup changes neither the fixed helper nor the logging
schema/events.

The design documents in [`docs/design/`](docs/design/) and
[`docs/research/`](docs/research/) describe the broader v1 design, the v0.4
logging contracts, and the v0.5 orphan-cleanup contracts (with status headers
noting implemented subsets). This README, [`docs/usage.md`](docs/usage.md), and
[`CHANGELOG.md`](CHANGELOG.md) describe the behavior implemented in v0.5.0;
where they differ, the v0.5 limitations below apply. Current release notes are
in [`docs/release/v0.5.0.md`](docs/release/v0.5.0.md). Historical release notes
remain in [`docs/release/v0.4.0.md`](docs/release/v0.4.0.md),
[`docs/release/v0.3.0.md`](docs/release/v0.3.0.md),
[`docs/release/v0.2.0.md`](docs/release/v0.2.0.md), and
[`docs/release/v0.1.0.md`](docs/release/v0.1.0.md). Release verification
evidence is recorded in `CHANGELOG.md` and release notes where available; this
documentation does not itself claim test results.

The normative v0.5 orphan contracts are
[`docs/design/orphans-cli-v0.5.md`](docs/design/orphans-cli-v0.5.md),
[`docs/design/orphans-architecture-v0.5.md`](docs/design/orphans-architecture-v0.5.md),
[`docs/design/orphans-test-v0.5.md`](docs/design/orphans-test-v0.5.md), and the
authoritative normative appendix
[`docs/design/orphans-audit-resolutions-v0.5.md`](docs/design/orphans-audit-resolutions-v0.5.md),
which supersedes conflicting wording in the other v0.5 planning documents and in
[`docs/design/orphans-release-v0.5.md`](docs/design/orphans-release-v0.5.md).

## v0.5 supported surface

| Area | Commands | v0.5 behavior |
| --- | --- | --- |
| Information | `version`, `help` | Print version or help without loading configuration. |
| Official metadata | `search`, `info`, `list`, `upgradeable` | Read-only queries over the host's configured official pacman repositories and local package databases. No database refresh and no elevation. |
| Official mutations | `install`, `remove [--orphans]`, `upgrade` | Read-only planning with `--dry-run`; otherwise interactive-TTY-only execution through the fixed helper. Official repositories only. `remove --orphans` (zero operands; `--include-foreign`, `--include-optional`, repeatable `--keep <pkg>`) plans a deterministic protected-root cleanup from strict read-only host pacman config and existing local/sync DB metadata (`pacman -Qii --color never` then `pacman -Slq --color never`; no sync refresh or network). Explicit/`--keep`/`HoldPkg` roots and by-default foreign/optional roots are protected (all `provides` satisfiers retained); all-satisfier closure covers `seed`/`cascade`/`cycle` dependency candidates only. Strict config/preflight and corrupt/missing DB, zero-repository, empty-sync, unknown-reason, self-dependency, and dependency-preservation failures fail closed (unknown reasons are blockers, never protected success); every executed orphan invocation including `--dry-run` refuses euid 0; `--root` is rejected and alternate/host-root config denied; exact sorted names pass to the unchanged helper `remove` action and `.pacsave` behavior is preserved. Eligible real non-empty orphan removals use the unchanged four-event official-remove logging path. |
| External source registry | `source add`, `source list`, `source remove`, `source enable`, `source disable` | Strict local registry and managed public-key operations, with shared persistent per-source locks used by lifecycle commands and online external commits, trust cleanup on failed add, and exact-ID-confirmed removal of registry entry, durable state, and keyring. Real source mutations emit default-on local structured log records. |
| External metadata | `search`, `info` with `--source external` or `--source auto` | Read-only, verified signed-manifest metadata (`pscku.manifest.v1`) through the configured registry. Search/info expose package identity only (`description: null`); online loads verify detached OpenPGP signatures, persist `pscku.source.state.v1` state plus content-addressed manifest/signature blobs, reject revision rollback/equivocation, and support offline cached replay and online transport-fallback labels. No artifact download or installation. |
| AUR metadata | `aur search`, `aur info`; global `search`/`info` with AUR source or class | Read-only, advisory AUR RPC v5 metadata backed by a disposable normalized cache: online reuse within a fixed 300-second TTL, live refresh on miss/expiry/clock rollback, transport-only fallback to a valid stale entry (`offline:false, stale:true`), and strict offline replay of valid cached entries (`offline:true, stale:true`). Missing/corrupt offline entries fail `offline.metadata_unavailable`. Empty/error results are never cached; `aur review`/`aur build` never use this cache. |
| Cache lifecycle | `cache status`, `cache verify`, `cache prune [--dry-run]` | `cache status` and `cache verify` are read-only, zero-write inspections of the disposable pscku cache; they never read config/registry/state or create locks, and `cache verify` validates top-level metadata of `workspaces/`, `git/`, `tmp/`, and `quarantine/` without descending their contents and reports bounded findings as `cache.corrupt` (exit 1). `cache prune --dry-run` is a no-prompt, no-write preview; `cache prune` (real and `--dry-run`) performs a bounded read-only state-reference snapshot and may shared-open an existing state `locks/state.lock` read-only, releasing it before cache scanning, but never writes/modifies/deletes state, approvals, consents, keyrings, or source state. Real `cache prune` requires interactive stdin+stderr TTYs, prompts default **No**, accepts no `--yes`, refuses euid 0 (including `--dry-run`), revalidates each planned leaf (identity/type/mode/owner/nlink/size/content digest+allowlist) before unlink, aborts `plan_changed` on drift/swap (unsafe layout `environment.permission`), skips confirmed vanished items with an actual summary, and removes only allowlisted temp/quarantine/corrupt cache metadata and orphan/unreferenced blobs plus LRU-evicted AUR entries to the fixed 256 MiB class cap. All cache commands never load config/profile/offline env and never touch network, pacman, or workspaces contents; `cache status`/`verify`/`prune` read cache areas and may shared-open existing cache `.lock` files read-only. |
| AUR review and build | `aur review`, `aur build` | `aur review` fetches an exact commit into a fresh controlled workspace, renders files/diff/risks over interactive stdin+stderr TTYs, requires typing `approve`, and writes durable `pscku.aur.approval.v1` records at `<state>/pscku/v1/approvals/<approval-key>.json`. `aur build` requires a matching approval, resolves `.SRCINFO` build/check dependencies against an administrator-provisioned rootfs, and runs fixed `/usr/bin/bwrap` with seccomp, namespaces, tmpfs limits, timeout, and a fresh output directory. Network is disabled unless per-invocation `--allow-network` receives interactive TTY confirmation recorded as `AUR_BUILD_NETWORK` consent. Success reports validated artifact metadata only (`filename`, `sha256`, `size`); temporary output is cleaned up and nothing is installed. Neither reads nor falls back to cached AUR metadata; offline review/build fail `source.unavailable`. New durable `aur review` approvals emit an audit `approval.changed` record; `aur build` emits operational `build.start`/`build.finish` records. |
| AUR/external installation | `aur install`, external artifacts | Not available. `aur install` fails closed with `policy.verified_staging_unavailable`; external manifests/tools do not download or install artifacts. Official-only mutations remain the only install path. |
| Diagnostics | `doctor` | Local, read-only, offline checks of host, tools, config, pacman paths/lock, registry, state, permissions, helper path, and elevation tool presence. |
| Recovery | `repair` | Idempotent, confirmation-gated maintenance of pscku-owned state and cache only; `--cache-maintenance` protects manifest/signature blobs referenced by `pscku.source.state.v1` records and blobs referenced by valid AUR cache entries, accepts legacy and new `entries/aur-rpc` records (strict new aur-rpc metadata/bounds with legacy top-level v0.2 tolerance), fails closed on non-exact/hardlinked/special existing locks and only chmods new lock fds, safely validates the optional legacy/known source-locks directory, never evicts AUR entries to the cap, and recomputes `usage.json`. Real repair after confirmation emits `command.start`/`command.finish` records. |
| Structured logging | Eligible real mutations | Default-on, best-effort local JSONL records for real official `install`/`remove`/`upgrade`, real source `add`/`remove`/`enable`/`disable`, `aur build`, and real `repair`; new durable `aur review` approvals write an audit-only `approval.changed` record. v0.5 keeps the existing schema/events/fields unchanged and adds no logging switch; a successful real non-empty `remove --orphans` uses the existing official-remove path (`command.start`, `transaction.start`, `transaction.finish`, `command.finish`; `operation:"remove"`, `backend:"pacman"`, `target_count` equal to the exact final helper operand count, never names/keep/foreign/optional). Eligibility begins only after confirmation, second-snapshot revalidation, and elevation request construction. Operational records go to `<state>/pscku/logs/pscku.log`; audit records go to `<state>/pscku/logs/pscku-audit.log`, with bounded rotations and persistent lock sidecars. Logging has no config key, CLI flag, or environment switch; it is non-fatal and never changes command output, exit status, prompts, or mutation results. Help/version, read-only commands, `--dry-run` (including `remove --orphans --dry-run`), all `cache.*` and `logs.*`, `aur install`, euid-0 invocations, zero-candidate no-op orphan plans, and refusals/cancellations before the actual-operation boundary write no logs and create no logs/lock artifacts. No telemetry, network upload, diagnostics bundle, or build-log retention exists. |
| Logs inspection/purge | `logs status`, `logs show`, `logs purge [--dry-run]` | `logs status` is read-only, metadata-only, zero-write layout/count reporting and never reads log content or reports `logs.corrupt`. `logs show` is read-only, zero-write strict JSONL validation in deterministic order with bounded output (max 512 records / 8 MiB); it fails `logs.corrupt` (exit 1) on the first invalid record and reports truncation honestly. `logs purge --dry-run` is a read-only, zero-write, no-prompt preview. Real `logs purge` requires interactive stdin+stderr TTYs, prints a preview and default-**No** prompt, accepts no `--yes`, and only unlinks planned recognized active/canonical-rotation log files after under-lock revalidation within fixed 64 MiB preview/64 MiB under-lock digest budgets and a 2000 ms aggregate stream-lock wait. All executed `logs.*` commands, including `logs purge --dry-run`, refuse euid 0 (`policy.root_execution_denied`, exit 5) before any environment/path/scan/lock/prompt/stdin access; `logs` commands never load config/profile/offline environment, read state/cache/registry, use the network, or emit structured logs for themselves. |

See [`docs/usage.md`](docs/usage.md) for exact operands, options, examples,
JSON shapes, human output, source-selection decision rules, manifest/state/
approval schemas, cache/logs layouts and limits, error details, privacy rules,
and fail-closed behavior.

## Safety posture

- **Unprivileged orchestration.** pscku never installs setuid/setgid binaries
  and refuses mutating commands when invoked with euid 0. For `remove --orphans`
  only, every executed invocation (including `--dry-run`, a zero-candidate
  no-op, and cases with post-syntax operands) refuses euid 0 with
  `policy.root_execution_denied` (exit 5, details exactly
  `{"command":"remove"}`) at validation step 6, before environment lookup, path
  resolution/stat, config load, runner/pacman invocation, prompt, or stdin read;
  the error emitter is environment-free (no `NO_COLOR`/`TERM` lookup), root
  read-only admission is never used for orphan mode, and root creates no logger.
  Ordinary commands retain their prior euid rules. Under euid 0, AUR
  metadata commands run in no-cache-write mode: after root read-only admission,
  they may reuse a valid cached entry and return live fetched data, but never
  create cache/state/lock directories, lock files, temp files, entries, blobs,
  touches, or commits. Every executed `logs.*` command (including `logs status`,
  `logs show`, and `logs purge --dry-run`) refuses euid 0 before any path,
  environment, scan, lock, prompt, or stdin access.
- **One fixed privileged boundary.** The only privileged pscku component is the
  fixed root-owned, non-setuid helper at `/usr/lib/pscku/pscku-helper`. Its
  closed grammar accepts only `install`, `remove`, and `full-upgrade`, validates
  operands independently, writes a mandatory pre-launch audit record to
  `/var/log/pscku/helper-audit.jsonl`, and executes only the fixed absolute
  `/usr/bin/pacman` with a fixed argument vector, fixed environment, and fixed
  working directory. It never uses a shell and never accepts raw pacman flags,
  paths, URLs, `-U`, or `--noconfirm`. The helper grammar, wire format, and audit
  sink are unchanged in v0.5; orphan cleanup is computed unprivileged and passes
  only the exact sorted candidate names to the same helper `remove` action
  (`pacman -R --color never -- <names...>`). The helper audit sink is separate
  from user logs and is unchanged in v0.4/v0.5; the helper never reads or writes
  user logs.
- **Interactive mutations only.** Real official `install`, `remove`, and
  `upgrade` operations require interactive `stdin` and `stderr` TTYs and refuse
  `--no-input` or non-TTY execution with `policy.unattended_unsupported` (exit
  5), even with `--yes` or (for orphan mode) zero candidates. There is no
  unattended mutation mode and no `--noconfirm` option. Real `remove --orphans`
  writes its deterministic preview to stderr, prompts default **No** unless
  `--yes`, preserves pacman/`HoldPkg` prompts (which `--yes` cannot answer), and
  relies on pacman's default `.pacsave` behavior for modified backup files.
  `--recursive`, `--no-save`, `--nosave`, and implicit `--noconfirm` are not
  provided. Real `cache prune` and real `logs purge` likewise require
  interactive stdin+stderr TTYs without `--no-input`, print a preview, and
  prompt default **No**; neither accepts `--yes`, and only ASCII case-insensitive
  `y`/`yes` proceeds.
- **Plan revalidation and preserved prompts.** `--dry-run` prints a plan and
  `plan_digest` without elevation or durable mutation. Real execution prints
  the plan on stderr, confirms unless `--yes` is given, re-resolves and
  re-validates the plan digest immediately before elevation, and leaves pacman's
  own prompts intact. `--yes` skips only pscku's confirmation prompt for official
  package mutations and is not accepted by `aur`, `source remove`, `repair`,
  `cache prune`, or `logs purge`. For `remove --orphans`, the orphan digest is
  domain-separated from ordinary remove; dry-run keeps `plan_digest` and
  per-repository `freshness` (mtime-only, no refresh), completed output has no
  `freshness` and no top-level `plan_digest`, and a valid zero-candidate plan is
  a successful no-op with no prompt, second snapshot, elevation, or logs (though
  a supplied mismatched `--plan-digest` still fails `plan.stale`). The human
  orphan preview always prints `protected (<M>):` for a non-empty plan,
  including `protected (0):` with no placeholder row; no-op human text is exactly
  two lines and never prompts. Revalidation failure/drift maps `plan.stale`
  (`revalidation_failed`/`plan_context_drift`) with no elevation or logs.
- **Verified external sources.** External `manifest` sources are strict
  `pscku.sources.v1` entries bound to full OpenPGP fingerprints; detached
  `.sig` verification covers the exact raw manifest bytes through fixed
  `/usr/bin/gpg` with an isolated private keyring copy. HTTPS fetching is
  bounded/SSRF-checked with no redirects, and local-directory package URLs are
  contained relative references. Accepted revisions and manifest/signature
  blobs are persisted in private state/cache files; lower revisions and
  same-revision different bytes are rejected. Manifest v1 is identity-only
  (no descriptions or dependency metadata); artifacts are never downloaded or
  installed, and `pacman-repo` sources are rejected.
- **AUR review and build caution.** AUR metadata is advisory only, cached or
  live. Cached metadata never establishes review, approval, build eligibility,
  an installation source, or trust; `aur review`, `aur build`, and `aur install`
  never read, write, or fall back to the AUR metadata cache. `aur review` and
  `aur build` run only as an unprivileged user with network access and a fresh
  temporary Git workspace (no persistent Git cache). Review approval binds
  `pkgbase`, exact commit, and every reviewed file's path, mode, and SHA-256;
  any later change requires re-review. Builds require a matching approval,
  fixed `/usr/bin/bwrap`, and an administrator-provisioned read-only rootfs at
  `/usr/lib/pscku/buildroot` containing `makepkg`, `makepkg.conf`, and the
  required build/check dependencies. Builds never auto-install dependencies,
  never install packages, and never stream or retain child logs.
- **Default-on local structured logging.** Eligible real mutations emit
  best-effort local JSONL records under the user's private logs directory
  (`<state>/pscku/logs`, resolved via XDG state/HOME) with operational
  `pscku.log` and audit `pscku-audit.log` sinks, canonical positive-decimal
  rotations, and persistent `0600` lock sidecars. Fixed caps apply: operational
  1 MiB active / 5 files active+rotated / 14 days; audit 256 KiB active / 4
  files / 90 days. Records use allowlisted events/fields with
  `schema_version:"1"` and `redaction_version:"1"`; `error_code` is additively
  allowed on `transaction.start`/`transaction.finish`/`build.start`/
  `build.finish`. Logging is non-fatal: sink/lock/rotation/fsync/validation
  failures are dropped without retries, warnings, exit/status/output changes,
  or effect on mutation results; per-record lock waits are bounded at 500 ms.
  Logging never constructs a logger or creates the logs/state directories before
  eligibility. v0.5 makes no logging schema/event/field change: a successful
  real non-empty `remove --orphans` is eligible only after confirmation,
  second-snapshot revalidation, and elevation request construction, emits only
  the existing four operational events with `operation:"remove"`,
  `backend:"pacman"`, and `target_count` equal to the exact final helper operand
  count, and logs no package/keep/foreign/optional names. `remove --orphans
  --dry-run`, zero-candidate no-op, refusals, declined confirmations, stale or
  drifted plans, euid-0 runs, and pre-boundary failures emit nothing and create
  no logs/lock artifacts. There is no config key, environment variable, or CLI
  switch to enable, disable, relocate, or retune logging.
- **Bounded local log inspection and purge.** `logs status` is metadata-only and
  never reads content; `logs show` strictly validates untrusted JSONL records
  and bounded display output (512 records / 8 MiB, 1024-entry scan limit),
  failing `logs.corrupt` on the first invalid record without echoing rejected
  content; `logs purge` only unlinks recognized canonical log files (never lock
  sidecars, unknown entries, or noncanonical names), requires interactive
  confirmation, validates layout/ownership/modes (`0700` dir, `0600` single-link
  files), holds both stream locks only after confirmation, revalidates leaf
  identity/size/digest before each unlink, and uses 64 MiB preview and
  independent 64 MiB under-lock digest budgets. Logs commands never load
  configuration/profiles/offline environment, read state/cache/registry
  contents, use network/elevation, or write records for their own execution.
- **No telemetry, diagnostics bundle, or build-log retention.** v0.5 has no
  network telemetry, diagnostics bundle/export, crash upload, or log upload;
  build stdout/stderr is discarded (never streamed), temporary build output is
  removed, and `build.finish.log_retained` is always `false`. Structured build
  records carry validated artifact/package metadata only, not raw build logs.
- **Fixed system elevator.** The v0.5 CLI uses only fixed `/usr/bin/sudo --`
  followed by the fixed helper path. Authentication stays with the host's sudo
  policy; pscku performs no password/askpass/GUI prompt handling and has no
  fallback elevator or configurable helper path.
- **Orphan protection and fail-closed cleanup.** `remove --orphans` uses strict
  read-only host pacman configuration (`pacmanconf.LoadStrict`), fd-based
  no-follow preflight of the local/sync DBs and `ALPM_DB_VERSION`, and exact
  acquisition vectors `pacman -Qii --color never` then `pacman -Slq --color
  never` through a fixed `/usr/bin/pacman` bounded runner (sanitized
  `LC_ALL=C`/`LANG=C` environment, no shell/operands/`--`/refresh/config/root/
  dbpath overrides, bounded output/deadlines). Protected roots are explicit
  (`%REASON%` missing/`0`), `--keep`, `HoldPkg` matches (compiled with the
  conservative orphan fnmatch subset; never hardcoded), and by default foreign
  (literal name absent from configured sync names) and optional-reference
  packages; all `provides` satisfiers are retained. Unknown install reasons and
  self-dependencies (including via own `provides`) are hard fail-closed
  blockers; self-`provides` alone is harmless. Corrupt/unreadable local or sync
  DBs, zero configured repositories, empty/invalid sync output, malformed
  metadata, dependency-preservation failures, derived/target caps, and
  unsupported ALPM marker/DB versions fail closed without a plan (and zero-repo
  or empty-sync output never becomes all-foreign success, even with
  `--include-foreign`). `--root` with `--orphans` is rejected at applicability
  (`usage.unsupported_flag`, exit 2) and a raw host `RootDir` other than empty or exactly `/` (aliases rejected) or non-host resolved root fails
  `policy.root_override_denied` (exit 5) before any query. Orphan selection never
  refreshes sync DBs, uses the network, rewrites pacman DB `%REASON%`, or passes
  recursive/no-save/nodeps/dbonly/noscriptlet/noconfirm flags; preflight performs
  no writes, locks, `db.lck` probes, or directory creation. No production
  config-path override seam or durable requested/keep store exists.
- **Fail closed.** Strict JSON configuration, source registry, manifest, state,
  AUR snapshot/entry, approval, and log-record parsing; private file permissions;
  no-symlink checks for registry/keyring/state/approval/cache/log paths
  (configuration follows a symlink only after checking its target); root
  read-only admission checks every existing path component is root-owned, not
  group/world-writable, and not a symlink (missing descendants are admitted only
  under already-admitted ancestors; never used for `remove --orphans`); strict
  orphan config/preflight rejecting unmatched `Include`/duplicate repos/
  non-absolute `DBPath`/empty or missing `Architecture`/invalid `HoldPkg`, and
  corrupt or unreadable local/sync DBs, zero configured repositories, or
  empty/invalid sync output failing closed without a plan (never all-foreign
  success); offline mutation refusal; and structured errors are used throughout.
  `--json` keeps
  stdout to exactly one `pscku.output.v1` envelope; diagnostics, warnings,
  prompts, and mutation child output go to stderr. `logs.corrupt` is an additive
  runtime error code (exit 1) for invalid/untrusted log records or log
  scan/preview budget limits.
- **Disposable advisory cache.** The AUR metadata cache is disposable user data;
  deleting the cache (or pruning AUR entries) never changes approvals, consents,
  source rollback state, pins, or package state. It uses fixed non-configurable
  bounds: 256 MiB metadata-class cap, 8 MiB per entry (record plus snapshot
  blob), 16 KiB entry record, 300-second online TTL, 60-second `last_used_at`
  touch interval, 10,000-entry/16-depth lifecycle scans, 1 GiB verify read
  budget, and 256 findings per verify result. No new `pscku.config.v1` keys,
  environment variables, logging/logs switches, or durable orphan requested/keep
  store are added in v0.5 (v0.4 added none for logging or logs lifecycle).

## Build and test

Prerequisites: Go 1.23 or newer (the module declares `go 1.23`) and Bash on
Linux. The build uses `CGO_ENABLED=0` and standard-library-only dependencies.

```sh
make test        # go test -count=1 ./...
make vet         # go vet ./...
make fmt-check   # fail if tracked *.go files are not gofmt-clean
make build       # CGO_ENABLED=0 bash scripts/build-release.sh -> dist/
make release     # test, vet, fmt-check, build, then verify dist/SHA256SUMS
make clean       # remove dist/ only
```

`make build` produces `dist/pscku`, `dist/pscku-helper`, and
`dist/SHA256SUMS`. The release script never pushes, publishes, deploys, or reads
credentials. CI runs `make fmt-check`, `make vet`, tests, race tests,
`PSCKU_VERSION=0.5.0` version assertions, build, and checksum verification only
(no push, publish, deploy, or credentials); see the workflow for exact
commands. No verification results are claimed here.

Build metadata: the compiled-in Go default version is `0.5.0`, while
`scripts/build-release.sh` injects the resolved version. `PSCKU_VERSION` (with
any leading `v` stripped) overrides everything; otherwise the script runs
`git describe --tags --match 'v[0-9]*' --dirty` and uses its stripped output if
available (so untagged or modified trees may report a described or `-dirty`
version); if no matching tag/describe output exists it falls back to
`0.5.0-dev`. To ensure `pscku --version` reports exactly `0.5.0`, build from a
clean tree at a `v0.5.0` tag or set `PSCKU_VERSION=0.5.0`:

```sh
PSCKU_VERSION=0.5.0 make build
./dist/pscku --version
```

See [`docs/usage.md`](docs/usage.md#building-testing-and-release-metadata) for
all metadata variables and fallback details.

## Installation layout and administrator policy

`make` does **not** install either binary, create the build rootfs, or write
any policy files. v0.5 introduces no helper, install-layout, audit-sink, or
sudoers change and no production config-path override seam; orphan cleanup uses
the same fixed helper `remove` action and reads host pacman configuration at
`/etc/pacman.conf` through strict loading. An administrator installs both
binaries manually in a root-owned layout and separately provisions the build
rootfs:

| Path | Owner/mode | Purpose |
| --- | --- | --- |
| `/usr/bin/pscku` | root-owned `0755` | Unprivileged user-facing CLI (conventional location; not hard-coded by pscku). |
| `/usr/lib/pscku/pscku-helper` | root-owned `0755`, **not setuid/setgid** | Fixed privileged helper path hard-coded by pscku. |
| `/var/log/pscku/helper-audit.jsonl` | root-owned file `0600` in root-owned `0700` directory | Mandatory helper audit sink; the helper creates/validates it and fails closed if unsafe. Separate from user logs. |
| `/usr/lib/pscku/buildroot` | root-owned directory, not group/world-writable, not a symlink | Administrator-provisioned read-only build template for `aur build`; must provide executable `/usr/bin/makepkg`, regular `/etc/makepkg.conf`, and a local package database at `/var/lib/pacman/local` containing all required build/check dependencies. |

User logs are not installed system paths: they live in the invoking user's
private `<state>/pscku/logs` directory (`0700`; `0600` files and lock sidecars)
and are managed by the CLI and `logs` commands. See
[`docs/usage.md`](docs/usage.md#filesystem-paths) for exact paths, rotation
names, and limits.

Administrator-configured sudo policy must allow launching **only** the fixed
helper, with no `NOPASSWD`, no `SETENV`, no shell, no wildcard arguments, and no
direct `/usr/bin/pacman` rule. Example `/etc/sudoers.d/pscku` (root-owned mode
`0440`, validated with `sudo visudo -cf /etc/sudoers.d/pscku`):

```text
# Illustrative policy: only the fixed helper is elevated.
%pscku ALL=(root) NOSETENV: /usr/lib/pscku/pscku-helper
```

Because no arguments are listed in the rule, sudo permits arbitrary arguments
to that helper; the helper's own closed grammar rejects anything outside the
three supported actions and validated package operands. See
[`docs/usage.md`](docs/usage.md#installation-helper-boundary-and-admin-policy)
for setup steps, audit behavior, verification, and build-rootfs provisioning
expectations.

## v0.5 limitations at a glance

- **Orphan cleanup is protected-root, read-only-planned, and fail-closed.**
  `remove --orphans` starts from explicit (`%REASON%` missing/`0`), `--keep`,
  `HoldPkg`, and (by default) foreign and optional-reference roots and removes
  only dependency-reason packages outside that closure; `--include-foreign`
  and `--include-optional` relax only those named protections. "Foreign" means
  a literal name absent from configured sync DBs (manual installs, local builds,
  dropped packages, custom repos), not AUR detection. Optional protection can
  require a later cleanup pass after removing an optional owner. `--keep` is
  per-invocation only (no durable requested/keep store), and pscku never rewrites
  pacman `%REASON%` or runs `pacman -D`/`--asexplicit`. Sync DBs are never
  refreshed; freshness is inferred only from existing sync-DB file mtimes and is
  advisory, stale/missing sync DBs can misclassify native/foreign packages, and
  zero configured repos or empty/invalid sync output fail closed
  (`sync_repository_missing`/`sync_db_unavailable`), never all-foreign success.
  Unsupported future ALPM marker/pacman DB versions fail closed as
  `local_db_unavailable` (research baseline is pacman 7.1.0/libalpm 16).
  Unknown install reasons, self-dependencies, malformed metadata,
  dependency-preservation failures, and derived/target caps fail closed without
  a plan (no truncation); self-provides alone is harmless. No `--recursive`,
  `--no-save`, `--nosave`, `--noconfirm`, implicit `--yes` to pacman, `-Rs`/
  `-Rns`/`-Rc`/`--nodeps`/`--dbonly`/`--noscriptlet`, rollback, or live
  transaction guarantee is provided; pacman remains final authority for
  prepared lists, hooks/scriptlets, `HoldPkg` prompts (default **No**), and
  `.pacsave` retention. The default test suite is hermetic and makes no native
  arm64 runtime requirement; no live transaction/root verification is wired.
- Official-repository `install`, `remove`, and `upgrade` only; AUR/external
  packages and built artifacts are never selected as mutation targets.
- `aur install` fails closed with `policy.verified_staging_unavailable`; there
  is no verified root-side staging path for AUR or external artifacts.
- External signed-manifest sources support verified metadata `search`/`info`
  only. Artifacts are not downloaded, cached, or installed, and `pacman-repo`
  sources remain unsupported. Manifest v1 has no descriptions or dependency
  metadata (`description` is `null`).
- AUR metadata `aur search`/`aur info` is backed by a **disposable, advisory,
  normalized cache** only: online entries are reused for up to 300 seconds and
  offline replay of valid entries is supported, but cached metadata is never
  durable state, review, approval, build eligibility, or an install source.
  Empty/error results are never cached. `aur review`/`aur build` still use fresh
  temporary Git workspaces with **no persistent Git cache**, so offline
  review/build fail with `source.unavailable`; there is no cached AUR
  repository, artifact cache, or offline review/build.
- `aur review`/`aur build` require network access to resolve/fetch exact AUR
  commits; cached AUR metadata never satisfies `review.required` or changes
  approval hashes.
- Cache lifecycle is explicit and not configurable: `cache status` and
  `cache verify` are read-only zero-write and never read config/registry/state
  or create locks; `cache prune` (real and `--dry-run`) snapshots state
  references read-only and may shared-open an existing state `locks/state.lock`
  read-only (never creating it), releasing it before cache scanning, but never
  writes/modifies/deletes state. `cache prune` requires interactive
  confirmation (default **No**) and is refused for euid 0 even with `--dry-run`.
  Real prune revalidates each planned leaf (identity/type/mode/owner/nlink/
  size/content digest+allowlist) before unlink; drift/swap aborts
  `cancelled`/`plan_changed` (unsafe layout `environment.permission`),
  confirmed vanished items are skipped, and the summary reports actual
  removals. There is no `cache clear`, no `--yes` for prune, no configurable
  cache budget or eviction policy, and no new `pscku.config.v1` keys. All
  `cache` commands never load config/profile/offline env and never touch
  network, pacman, or workspaces; they read cache areas and may shared-open
  existing cache `.lock` files read-only.
- **Structured logs are local, best-effort, and not tamper-proof.** v0.4 wired
  default-on local JSONL logging only for eligible real mutations (official
  `install`/`remove`/`upgrade`, real `source` mutations, `aur build`, real
  `repair`, and audit-only `approval.changed` for newly created durable
  `aur review` approvals); v0.5 keeps that schema, event catalog, and
  `MaxAttributes` unchanged and adds successful real non-empty `remove
  --orphans` only on the existing official-remove path (four events, no
  package/keep/foreign/optional names, `target_count` = exact final helper
  operand count, eligibility only after confirmation/revalidation/elevation
  request construction). Help/version, read-only commands, `--dry-run`
  (including `remove --orphans --dry-run`), all `cache.*` and `logs.*`,
  `aur install`, zero-candidate no-op orphan plans, euid-0 runs, and refusals
  or cancellations before the actual-operation boundary create no logs
  directory/files or lock artifacts and write nothing.
  There is no config key, CLI flag, or environment switch to disable, relocate,
  or retune logging. Sink/lock/rotation/fsync/validation failures are dropped
  non-fatally with no retry or warning; per-record lock waits are bounded
  (500 ms); an existing corrupt trailing record makes subsequent writes fail
  closed until fixed externally; multi-step rotation/retention is not
  crash-atomic; same-UID users can alter/delete logs; there is no hash chain,
  signature, secure erase, backup/snapshot cleanup, or delivery guarantee.
  Rotation caps can discard older records: operational 1 MiB active / 5 files /
  14 days, audit 256 KiB active / 4 files / 90 days; retention scans stop at
  1024 directory entries (write skipped non-fatally), and noncanonical
  rotation-like names are never modified or cleaned. No telemetry, diagnostics
  bundle, crash report, log export/upload, log streaming, or build-log retention
  exists: build child output remains discarded and `build.finish.log_retained`
  is always `false`. `approval.changed` records only newly created durable
  approvals (idempotent existing approvals emit no new event). Records contain
  coarse allowlisted events/counts (plus validated pkgbase/commit/approval-id on
  build/approval events), omit target names, source IDs/paths/URLs, raw child
  output, error text, and package contents, and are not a substitute for pscku
  errors, operation journals, approvals, or pacman logs.
- **Logs inspection/purge is bounded and partial.** All executed `logs.*`
  commands refuse euid 0 (`policy.root_execution_denied`, exit 5), including
  `logs purge --dry-run`, and reject `--yes`, config/profile/offline/root/
  source/plan-digest and other unsupported flags (`usage.unsupported_flag`,
  exit 2); they never load config/registry/state/cache or environment config/
  offline variables, use network/elevation, or write structured logs for
  themselves. `logs status` is metadata-only and never reports `logs.corrupt`;
  its scan stops after 1024 examined entries with `truncated:true` and
  lower-bound counts; byte sums saturate at `2^53`. `logs show` validates only
  the first up to 512 records / 8 MiB of raw source bytes and never validates
  beyond the stopping point (corruption after truncation is not detected); it
  fails `logs.corrupt` on the first invalid record in deterministic order and
  never echoes rejected raw content, but schema-valid values are displayed as
  stored without semantic redaction. `logs purge` never parses JSONL content
  (layout-valid corrupt-content files are purgeable within budget); preview
  preflight and under-lock revalidation each hash at most 64 MiB (total
  invocation read/hash <=128 MiB; larger files/budgets fail
  `logs.corrupt`/`revalidate_limit` at preview or `cancelled`/`plan_changed`
  under lock). Real purge creates missing lock sidecars only after confirmation
  and never unlinks them; unlink/fsync failure or drift mid-execution stops
  further unlinks and is never reported as success, though partial removals may
  already exist (retry is idempotent); unlinked data is not securely erased.
  Only uncompressed recognized active/canonical-rotation JSONL log files are
  handled; rotated-away/backed-up/copied/held-open files, lock sidecars, and
  unknown/noncanonical entries are outside purge's control and preserved.
  The `logs` commands do not write log records, trigger rotation, tune
  retention, compress, filter/query, stream/tail, or provide `logs clear` or
  `logs prune`.
- The AUR cache key is a SHA-256 digest of a low-entropy query term: keys avoid
  plaintext terms in filenames/metadata but are not cryptographic secrecy against
  an attacker who can read the cache and brute-force candidate terms. Cached
  snapshots contain returned package names, pkgbases, versions, and descriptions
  (for info, queried names may equal returned names so the target list can be
  inferred); snapshots never store the request URL, headers, raw body, or raw
  query encoding. Entry metadata, filenames, lock names, quarantine reasons,
  lifecycle outputs, verify findings, and offline/cache/transport errors never
  echo raw query terms, raw target lists, request URLs, headers, or raw upstream
  bodies. Immediate command success/errors may include v0.2-compatible validated
  operands or returned names (for example `package.not_found` missing validated
  targets and `choice.required` candidates/returned names).
- Sandbox isolation is fixed to `/usr/bin/bwrap` with namespaces, capability
  drop, no-new-privs/session/parent-death flags, a seccomp **deny-list**, private
  tmpfs mounts, a wall-clock timeout, and artifact size/count caps. Seccomp
  filters are supported only on `amd64` and `arm64`; there is **no cgroup
  CPU/memory/PID enforcement** beyond namespaces/tmpfs/timeout/artifact caps
  (cgroup v2 presence is only probed).
- An administrator-provisioned `/usr/lib/pscku/buildroot` is required for
  `aur build`, including `/usr/bin/makepkg`, `/etc/makepkg.conf`, and the pacman
  local database (`/var/lib/pacman/local`) with build/check dependencies;
  pscku never auto-installs dependencies or creates the rootfs.
- Build logs are not streamed or retained: the sandbox runner discards child
  stdout/stderr, `build.finish.log_retained` is always `false`, and the
  temporary output tree (including artifacts) is removed after metadata
  validation and reporting. Structured `build.*` records are metadata only.
- No unattended package mutations, no `--noconfirm`, no password/askpass/GUI
  integration, no configurable helper/elevator path, and no desktop
  notifications. `--yes` is not accepted for `aur`, `source remove`, `repair`,
  `cache prune`, or `logs purge`.
- `make` does not install binaries, configure sudoers, install a helper, or
  create the build rootfs.
- pscku-owned state/cache/log locks are advisory `flock` locks and assume a
  local filesystem; no network-filesystem lock semantics are claimed.
  Persistent locks (including `pscku.log.lock` and `pscku-audit.log.lock`) are
  never unlinked; read-only commands (`cache status`, `cache verify`, offline
  replay, `cache prune --dry-run`, `logs status`, `logs show`, `logs purge
  --dry-run`) never create roots, directories, or lock files (cache prune may
  shared-open existing read-only cache/state locks and releases the state lock
  before cache scanning; real `logs purge` may create missing log lock sidecars
  only after confirmation inside the validated logs directory).
- Isolated GPG verification homedir/input files and the compiled seccomp cBPF
  filter are fresh private `0700`/`0600` `O_EXCL` temporary artifacts in the OS
  temporary directory, removed after use. They are intentionally not under
  state/cache v1 so offline verification performs no pscku state/cache/lock
  writes, but they rely on private modes and OS temp cleanup. Remaining limits
  include no cgroup CPU/memory/PID enforcement, no persistent Git cache, no
  external-artifact or AUR installation, seccomp deny-list only on
  `amd64`/`arm64`, administrator-provisioned build rootfs, and no build log
  streaming/retention.
- Package installation remains root-equivalent for package scripts and hooks;
  pscku does not sandbox installed packages or provide transactional rollback.

## Documentation

- [`docs/usage.md`](docs/usage.md): complete command/option reference including
  `remove --orphans` protections, output/warnings/errors, caps, and
  revalidation, cache and logs commands and layouts, structured logging
  eligibility/privacy/caps, JSON envelope and freshness rules, external-source
  manifest/state schemas, AUR review/build workflows, configuration, paths,
  helper setup, repair, privacy rules, and troubleshooting.
- [`CHANGELOG.md`](CHANGELOG.md): recorded changes and any observed release
  verification details for the current v0.5.0 line, plus preserved historical
  v0.4.0/v0.3.0/v0.2.0/v0.1.0 history.
- [`docs/release/v0.5.0.md`](docs/release/v0.5.0.md): current v0.5.0 release
  notes, observed verification details, unverified boundaries, and known
  limitations.
- [`docs/design/orphans-cli-v0.5.md`](docs/design/orphans-cli-v0.5.md): normative
  v0.5 `remove --orphans` CLI/UX contract (grammar, options, validation order,
  protections, output/warnings/freshness/digest, errors, and compatibility).
- [`docs/design/orphans-architecture-v0.5.md`](docs/design/orphans-architecture-v0.5.md):
  normative v0.5 orphan planning/acquisition architecture (pure
  `internal/orphan`, bounded `internal/orphanacq`, strict parsers, fixed runner,
  planner bridge, app wiring, and no-write boundaries).
- [`docs/design/orphans-test-v0.5.md`](docs/design/orphans-test-v0.5.md): v0.5
  orphan acceptance test strategy, package ownership, fixtures, and verification
  commands.
- [`docs/design/orphans-audit-resolutions-v0.5.md`](docs/design/orphans-audit-resolutions-v0.5.md):
  authoritative normative v0.5 audit-resolution appendix; supersedes conflicting
  wording in the other v0.5 planning documents.
- [`docs/design/orphans-release-v0.5.md`](docs/design/orphans-release-v0.5.md):
  v0.5 documentation/version/release migration checklist.
- [`docs/research/remove-orphans.md`](docs/research/remove-orphans.md): orphan
  detection/removal research baseline (historical body; v0.5 decisions are in
  the v0.5 design contracts and appendix).
- [`docs/release/v0.4.0.md`](docs/release/v0.4.0.md): historical v0.4.0 release
  notes, observed verification details, unverified boundaries, and known
  limitations.
- v0.4 logging contracts (unchanged by v0.5):
  [`docs/design/logs-cli-v0.4.md`](docs/design/logs-cli-v0.4.md) (normative v0.4
  `logs status|show|purge` CLI contract, layout validation, limits, JSON/human
  templates, and errors),
  [`docs/design/logging-integration-v0.4.md`](docs/design/logging-integration-v0.4.md)
  (normative v0.4 structured logging eligibility, event insertion boundaries,
  privacy rules, non-fatal behavior, and logger hardening requirements),
  [`docs/design/logging-architecture-v0.4.md`](docs/design/logging-architecture-v0.4.md)
  (v0.4 logging package/API architecture, log routing, lock ordering, seams, and
  documented limitations),
  [`docs/design/logging-audit-resolutions-v0.4.md`](docs/design/logging-audit-resolutions-v0.4.md)
  (normative v0.4 logging audit-resolution appendix), and
  [`docs/design/logging-test-v0.4.md`](docs/design/logging-test-v0.4.md) (v0.4
  logging acceptance test strategy and verification commands).
- [`docs/release/v0.3.0.md`](docs/release/v0.3.0.md): historical v0.3.0 release
  notes and recorded verification details.
- [`docs/release/v0.2.0.md`](docs/release/v0.2.0.md): historical v0.2.0 release
  notes and recorded verification details.
- [`docs/release/v0.1.0.md`](docs/release/v0.1.0.md): historical v0.1.0 release
  notes.
- [`docs/design/cache-offline-v0.3.md`](docs/design/cache-offline-v0.3.md),
  [`docs/design/cache-cli-test-v0.3.md`](docs/design/cache-cli-test-v0.3.md),
  and [`docs/design/cache-audit-resolutions.md`](docs/design/cache-audit-resolutions.md):
  normative v0.3 cache/AUR/offline contracts and audit resolutions.
- [`docs/design/security-model.md`](docs/design/security-model.md) and
  [`docs/design/cli-contract.md`](docs/design/cli-contract.md): broader design
  contracts and rationale, with status headers describing version
  qualifications.

## License

pscku is licensed under the GNU General Public License, version 2 only (GPL-2.0-only). See [`LICENSE`](LICENSE) for the full license text.
