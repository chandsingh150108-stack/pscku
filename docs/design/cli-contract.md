# pscku CLI v1 contract

**Status:** Design contract for implementation; **v0.5.0** is the current
implementation target in this repository. The **v0.3.0** narrowed baseline and
its historical notes are preserved below. v0.3 implements the
documented read-only official/AUR surface, official mutations, source
registry/keyring, verified signed-manifest external metadata (`search`/`info`
with durable `pscku.source.state.v1` state, content-addressed manifest/signature
blobs, offline replay, and transport-fallback labels; no artifact
download/installation), interactive AUR review/approval
(`pscku.aur.approval.v1`) and fixed `bwrap` sandbox build (no installation),
helper boundary, diagnostics, repair, **and** the disposable advisory AUR RPC
metadata cache with `cache status|verify|prune` lifecycle commands. Additive
deviations/limitations from this v1 contract in v0.3: AUR metadata
`search`/`info` uses a disposable normalized snapshot cache with fixed 300 s
online TTL, 256 MiB class cap, 8 MiB per-entry and 16 KiB record bounds, online
transport-only stale fallback, and strict offline replay (missing/corrupt
entries still fail `offline.metadata_unavailable`); Git workspaces still have
no persistent cache (`aur review`/`build` offline fail `source.unavailable`;
`aur review`/`build`/`install` never use the AUR metadata cache); cache
commands never load config/profile/offline environment and never modify state;
`cache status`/`verify` never read config/registry/state or create locks,
`cache prune` (real and `--dry-run`) performs only a bounded read-only
state-reference snapshot (shared existing state lock only, released before
cache scanning), `cache prune --dry-run` is no-write/no-prompt, and euid-0
`cache prune` (including dry-run) is refused; euid-0 online AUR metadata runs
in no-cache-write mode.
Build logs are not streamed (sandbox child stdout/stderr is discarded and
temporary output/artifacts are cleaned after metadata reporting); the seccomp
filter is a fixed deny-list compiled only for `amd64`/`arm64`; there is no
cgroup CPU/memory/PID enforcement (cgroup v2 presence is probed only) and limits
use namespaces/tmpfs/a 30-minute timeout/artifact caps; external manifests are
identity-only (`description:null`) and artifacts are never downloaded or
installed; `aur install` remains fail-closed. No new `pscku.config.v1` keys are
introduced. Normative v1 behavior remains the target where not narrowed by
v0.3, v0.4, or v0.5; `README.md` and `docs/usage.md` define actual v0.5 behavior;
normative v0.3 cache/AUR/offline rules are in
[`cache-offline-v0.3.md`](cache-offline-v0.3.md),
[`cache-cli-test-v0.3.md`](cache-cli-test-v0.3.md), and the authoritative
[`cache-audit-resolutions.md`](cache-audit-resolutions.md); normative v0.4
logging/logs rules are in the implementation notes below. Examples use
illustrative package versions and outputs.

**v0.5.0 implementation notes:** v0.5 adds the additive unprivileged `remove --orphans` mode with `--include-foreign`, `--include-optional`, and repeatable `--keep <pkg>` (zero operands; `--keep` is per-invocation only; at most 1024 raw occurrences, 64 KiB raw value bytes before dedup, and 256 distinct names). Deterministic protected-root selection protects explicit/missing reason, `--keep`, `HoldPkg` (resolved via strict host config and the orphan fnmatch subset), foreign packages (default-protected), and optional dependencies (default-protected) with explicit opt-in warnings; unknown/other install reason and self-dependency (including via own `provides`; self-`provides` alone is harmless) are fail-closed blockers. Ordinary named-target `remove`, the fixed helper (`/usr/lib/pscku/pscku-helper`, closed `install`/`remove`/`full-upgrade` actions, exact target list to `pacman -R --color never -- ...`), and the v0.4 logging schema/events/fields (`schema_version`/`redaction_version` `"1"`) are unchanged. Orphan acquisition uses the single injected runner in exact order `pacman -Qii --color never` then `pacman -Slq --color never` (no shell/operands/`--`/refresh/config/root/dbpath overrides) after strict host config via `pacmanconf.LoadStrict` and fd-based read-only no-follow preflight (no writes/locks/`db.lck` probes/directory creation); production execution uses bounded `LimitedExecRunner` with fixed `/usr/bin/pacman`, `cwd` `/`, stdin `nil`, environment only `LC_ALL=C`/`LANG=C`, fixed caps/deadlines, and cancellation propagation; there is no production config-path override seam. Every executed `remove --orphans` invocation (including `--dry-run`, zero-candidate no-op, and post-syntax operands) refuses euid `0` at validation step 6 with `policy.root_execution_denied` (`5`, details exactly `{"command":"remove"}`) before environment lookup/path stat/config/runner/prompt/stdin, using an environment-free emitter and no root read-only admission/logger; `--root` with `--orphans` is `usage.unsupported_flag` (`2`, command `"remove"`, option `"--root"`) at step 4, and non-host/alternate resolved roots fail `policy.root_override_denied` (`5`, details exactly `{"operation":"remove","reason":"alternate_root_unsupported"}`) before any query. Orphan planning fails closed on missing/unsafe local dir (`local_db_unavailable`), missing/malformed/unsafe ALPM marker (`local_db_version_invalid`), missing sync dir/configured repo DB or zero configured repositories (`sync_repository_missing`), symlinked/non-regular/empty sync DB or empty/invalid `-Slq` output (`sync_db_unavailable`, `--include-foreign` never overrides this), unsupported valid ALPM marker/DB version (`local_db_unavailable`), preflight `EACCES`/`EPERM` (`environment.permission`, reason `orphan_preflight_permission`), unknown install reason, malformed metadata, or clean-stderr malformed query output (`policy.refused`, `installed_metadata_invalid`); strict config parse/validation failures map `config.syntax`, and missing/unreadable host config or loader I/O failures map `config.unreadable` (`pacman_config_unreadable`), with deterministic bytewise ordering, fixed caps/blockers, domain-separated snapshot/plan digests (ordinary remove canonical JSON/digests byte-identical), pre-elevation revalidation (`plan_digest_mismatch`/`revalidation_failed`/`plan_context_drift`), exact optional `orphans` output only in orphan mode (dry-run keeps `plan_digest`+`freshness`; completed has neither `freshness` nor top-level `plan_digest`), fixed warning order and stderr format `pscku: warning: <message> [<code>]`, and unchanged four-event logging eligibility only after confirmation/revalidation/elevation-request construction for successful real non-empty plans. Post-audit hardening: every `--keep` occurrence is validated before raw caps/dedup (Unicode Cc/Cf and invalid UTF-8 fail `usage.invalid_argument`); duplicate package/snapshot/HoldPkg validation is deterministic without input mutation; satisfier matches are cached per unique `(name,constraint)` shared by `Depends`/`OptionalDeps`, duplicate dependency keys apply once per package, and `MaxDependencyMatchWork=67108864` bounds matching work fail-closed (`graph_limit_exceeded`, no plan); `MaxRelationEntriesTotal` is enforced by snapshot/digest APIs; strict config maps bare/joined `ErrStrictSyntax` to `config.syntax` with closed bounded `field` detail; raw `RootDir` must be empty or exactly `/` (aliases rejected); cancellation is rechecked after the first and second plans; nil stderr confirmation fails `consent.required` without panic; and effective-offline refusal preserves pre-existing config warnings. Normative v0.5 contracts and the authoritative audit-resolution appendix are [`orphans-cli-v0.5.md`](orphans-cli-v0.5.md), [`orphans-architecture-v0.5.md`](orphans-architecture-v0.5.md), [`orphans-test-v0.5.md`](orphans-test-v0.5.md), [`orphans-release-v0.5.md`](orphans-release-v0.5.md), and [`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md).

**v0.4.0 implementation notes:** v0.4 adds the additive unprivileged `logs`
command group (`logs.status` read-only metadata-only zero-write, `logs.show`
read-only strict-schema zero-write, and `logs.purge` mutating with a
`--dry-run` zero-write preview) and the additive runtime error code
`logs.corrupt` (family `runtime`, exit `1`), with no change to existing v0.3
commands, config schema, or log record/redaction schema versions. The `logs`
group accepts only common presentation/help/version flags plus `--dry-run` on
`logs.purge`, never loads config/profiles/registry or reads `PSCKU_CONFIG`/
`PSCKU_PROFILE`/`PSCKU_OFFLINE`, accesses only `paths.Resolve().LogsDir`
(`<state>/pscku/logs`), and every executed `logs.*` command (including
`--dry-run`) refuses euid 0 with `policy.root_execution_denied` (`5`) before
environment/path/scan/lock/prompt/stdin activity; help/version short-circuits
remain exit `0`. `logs status`/`show`/`purge --dry-run` never write;
`logs show` validates untrusted JSONL against the fixed schema and fails closed
`logs.corrupt` on the first invalid record; real `logs purge` requires
interactive stdin+stderr TTYs, default-No confirmation, and only unlinks planned
canonical active/rotated log leaves while preserving unknown entries and
persistent `.lock` sidecars. Fixed nonconfigurable limits and layout/lock rules
are owned by [`logs-cli-v0.4.md`](logs-cli-v0.4.md); its event catalog adds
`error_code` to `transaction.start`/`transaction.finish`/`build.start`/
`build.finish` only. v0.4 also wires best-effort, default-on local structured
logging (operational `pscku.log`, audit `pscku-audit.log`) into eligible real
mutations after existing gates, with no logging disable config/flag/env switch,
fixed rotation caps, no build-log retention (`log_retained:false`), and audit
`approval.changed` only when a new durable `aur review` approval is created;
diagnostics bundles, telemetry, crash upload, and log streaming remain absent.
Normative v0.4 logging behavior is in
[`logs-cli-v0.4.md`](logs-cli-v0.4.md),
[`logging-integration-v0.4.md`](logging-integration-v0.4.md),
[`logging-architecture-v0.4.md`](logging-architecture-v0.4.md), and
[`logging-audit-resolutions-v0.4.md`](logging-audit-resolutions-v0.4.md), with
the deterministic test strategy in
[`logging-test-v0.4.md`](logging-test-v0.4.md).

**v0.3.0 implementation notes (historical):** the cache CLI adds additive canonical commands
`cache.status`, `cache.verify`, and `cache.prune`, additive runtime error codes
`cache.corrupt` and `cache.limit` (both exit `1`), and no config schema change.
All cache subcommands reject `--offline`, `--config`, `--no-config`,
`--profile`, `--root`, `--source`, `--yes`, `--plan-digest`, and other
operation options (`usage.unsupported_flag`, exit `2`). Parseable `--json`
outcomes emit one `pscku.output.v1` envelope; `pscku cache` without a
subcommand is `usage.missing_argument` (exit `2`) with details
`command:"cache"`. `cache status` and `cache verify` are read-only zero-write
and never read config/registry/state or create locks; `cache verify` validates
top-level metadata of `workspaces/`, `git/`, `tmp/`, and `quarantine/` without
descending their contents or counting them toward scan limits/findings.
`cache prune` (real and `--dry-run`) takes a bounded read-only state-reference
snapshot and may shared-open an existing state `locks/state.lock` read-only,
releasing it before cache scanning, but never modifies state/approvals/consents/
keyrings/source state; `--dry-run` is no-prompt/no-write. Real `cache prune`
requires interactive stdin+stderr TTYs without `--no-input`, prints a preview,
prompts default **No**, rejects `--yes`, revalidates each planned leaf
(identity/type/mode/owner/nlink/size/content digest+allowlist) before unlink,
aborts `cancelled` with reason `plan_changed` on drift/swap (unsafe layout
`environment.permission`), and skips confirmed vanished items with an actual
summary. `cache prune` deletes only allowlisted items and never quarantines;
quarantine allowlists for prune accept production
`q-<12hex>-<unixnano>-<8hex>` (`cache.Quarantine` emits 8 hex), legacy 4-hex,
and repair `q-<16hex>`. Ordinary reads/offline replay/status/verify/dry-run
never quarantine, modify, or delete cache entries/blobs and never write
cache/state; only explicit `cache prune` deletes allowlisted items and
`repair --cache-maintenance` quarantines corrupt cache metadata/blobs. The one
narrow online exception is cache commit, which may quarantine a pre-existing
corrupt blob at the same digest path under the strict per-blob lock before
replacement with newly verified bytes. Fixed v0.3 limits (not configurable):
256 MiB class cap,
8 MiB per entry, 16 KiB entry record, 300 s online TTL, 60 s touch interval,
10,000 lifecycle scan entries/16 depth, 1 GiB (`1073741824`) verify read budget,
and 256 verify findings.

**v0.2.0 implementation notes (bugfix-verified):** active per-source locks are
shared at `<state>/pscku/v1/locks/source-<id>.lock` by `source add`/`remove`/
`enable`/`disable` and online external state/cache commits; online commits also
acquire the exclusive cache maintenance lock `<cache>/pscku/v1/.lock` shared
with `repair --cache-maintenance`. Source `location` validation mirrors the
external loader grammar (remote `https://` host + non-root file path with no
trailing `/` or empty/dot segments, <=2048 bytes; local clean absolute non-root
directory with no trailing `/` or empty/`.`/`..` components, <=4096 bytes).
Manifest filenames and build artifact validation share the allowlist
`.pkg.tar` plus `.gz/.bz2/.xz/.zst/.lzo/.lrz/.lz4/.lz/.Z`. Oversized Git tree/
blob output (`ls-tree`/`cat-file` limit overflow) maps `verification.failed`
with diagnostic `planner.review.unsafe_tree`. Root read-only admission checks
every existing path component (including `/`) for root ownership, no
group/world write bits, and no symlink; missing descendants are admitted only
under already-admitted ancestors. Repair cache maintenance safely validates an
optional legacy/known `<state>/pscku/v1/sources/locks/` directory (private
`0700`, owner-only, regular single-link `0600` `source-<valid-id>.lock` entries
only) and fails closed otherwise. Residual temp-artifact limitation (L1/L2):
isolated GPG verification uses fresh private `0700`/`0600` `O_EXCL` temp
homedir/input artifacts in the OS temporary directory (managed keyring remains
under state/v1/keyrings) and the build runner writes its compiled cBPF seccomp
filter to a fresh `0600` `O_EXCL` temp file there; all are removed after use,
preserving offline zero-write for state/cache/locks rather than placing them
under state/cache v1.

**Scope:** The command surface, option syntax, input validation, source-selection
options, helper and prompting rules, output streams, machine-readable JSON
envelope, exit statuses, interaction and elevation rules, XDG paths and
environment overrides, external-source registry, offline/staleness behavior, and
secret-handling invariants for CLI v1.

**Related contracts:** This document refines the CLI proposals in
[`../research/cli-ux.md`](../research/cli-ux.md) and must remain consistent with
[`../research/config-format.md`](../research/config-format.md),
[`../research/cache-offline.md`](../research/cache-offline.md),
[`../research/external-sources.md`](../research/external-sources.md),
[`../research/pacman-backend.md`](../research/pacman-backend.md),
[`../research/privilege-boundary.md`](../research/privilege-boundary.md),
[`../research/recovery-model.md`](../research/recovery-model.md),
[`../research/aur-workflow.md`](../research/aur-workflow.md),
[`../research/hooks-policy.md`](../research/hooks-policy.md),
[`../research/signatures.md`](../research/signatures.md),
[`../research/x11-xfce.md`](../research/x11-xfce.md),
[`../research/wayland.md`](../research/wayland.md),
[`../research/minimal-runtime.md`](../research/minimal-runtime.md),
[`../research/logging-privacy.md`](../research/logging-privacy.md),
[`security-model.md`](security-model.md), and
[`transaction-planner.md`](transaction-planner.md). Where older research proposals
conflict with this v1 contract, the stricter decisions listed in Section 14
supersede them.

## 1. Principles

1. **One binary, explicit commands.** Commands are lowercase ASCII and have no
   aliases or abbreviations in v1. Official-repository mutations, AUR workflows,
   and external-source selection are explicit and separate. Arbitrary
   `pacman`/`makepkg` flags are never passed through.
2. **Unprivileged orchestration with one fixed helper.** `pscku` never installs
   setuid and refuses package mutations and AUR builds as root (`euid 0`). The only
   privileged pscku component is the fixed root-owned, non-setuid helper at
   `/usr/lib/pscku/pscku-helper`. Administrator-configured `sudo`/`doas`/`pkexec`
   policy launches only that helper; pscku never launches direct `sudo pacman`,
   never uses a fallback chain, and has no configurable helper path.
3. **Streams are a contract.** `stdout` carries requested data, a help/version
   response, or exactly one JSON envelope. `stderr` carries diagnostics, warnings,
   progress, and prompts. Child-tool output never corrupts JSON stdout.
4. **Interaction is never implicit.** Real package mutations require an
   interactive TTY and preserve pacman prompts. `--yes` only suppresses pscku's
   own confirmation prompt on a resolved, revalidated plan. Unattended,
   non-TTY, or `--no-input` mutations fail closed before elevation with
   `policy.unattended_unsupported` (`5`).
5. **Fail closed and report structurally.** Invalid input, config, trust, or
   preconditions stop before mutation or elevation. Errors have stable exit codes
   and dot-namespaced codes; raw child exit statuses are not exposed as pscku exit
   statuses. Stale plans fail with `plan.stale` (`5`) and never execute.
6. **Secrets never enter pscku argv, logs, state, or cache.** There is no password
   flag or credential config field. pscku performs no GUI password, askpass,
   `zenity`/`kdialog`, or `sudo -S` handling; authentication belongs solely to the
   administrator-configured fixed system elevator.
7. **Orphan selection is deterministic, conservative, and fail-closed.** `remove --orphans` derives a pure bytewise-ordered plan from read-only pacman outputs and strict host configuration only; it never uses a shell/pipe, refreshes sync databases, accesses the network, mutates the pacman DB/`%REASON%`, or writes a durable requested/keep store. Corrupt/unreadable/invalid inputs, unknown install reason, self-dependency, malformed metadata, zero configured repositories, and empty/invalid sync output block with no executable plan; `--include-foreign`/`--include-optional` are explicit opt-ins only, and protected roots/`--keep`/`HoldPkg` are never silently removed.

## 2. Invocation grammar and parsing

```text
pscku [options] <command> [command-arguments and options] [--] [operands...]
pscku source <add|list|remove|enable|disable> [options] [--] [operands...]
pscku aur <search|info|review|build|install> [options] [--] [operands...]
pscku cache <status|verify|prune> [options] [--] [operands...]
pscku logs <status|show|purge> [options] [--] [operands...]
pscku remove --orphans [options] [--]   # no operands; --include-foreign/--include-optional/--keep only here
pscku help [command...]
```

- Options use the `--long` form; `-h` is the only short option.
  Value options accept `--flag value` or `--flag=value`.
  The next token after a separate-form value option must not begin with `-`; a
  value beginning with `-` must use `--flag=value`, unless that option rejects
  such values outright (`--config`, `--root`, source locations, `--plan-digest`).
  Boolean options take no value; `--json=true` is a usage error.
- Options may appear before or after the command path and before `--`. `--` ends
  option parsing. Operands after `--` are still validated; `--` does not make a
  flag-looking or path-like operand legal.
- `-h`/`--help`, `--version`, `version`, and `help` are resolved after the
  command path is known. `-h`/`--help` after a valid command path (including
  root) prints help and exits `0`, ignoring other flags/unknown options and
  duplicate/conflict checks (`pscku cache prune --help --bogus` is help, exit
  `0`); `pscku unknown --help` is still an unknown-command error. By contrast,
  `--version`, the `version` command, and the `help` command still fail on
  unknown options or earlier syntax errors (`--version --bogus`, `version
  --bogus`, `help cache.verify --bogus` keep `usage.unknown_flag`, exit `2`).
  Help and version never load config or access the cache or logs directory.
- **Help grammar:** accepted forms are `pscku help` (root), space-separated paths
  such as `pscku help source add`, `pscku help aur review`,
  `pscku help cache status`, and `pscku help logs status`, canonical dotted
  token form such as `pscku help source.add`, `pscku help aur.review`,
  `pscku help cache.verify`, `pscku help logs.show`, group help via
  `pscku source --help`, `pscku aur --help`, `pscku cache --help`,
  `pscku logs --help`, `pscku help source`, `pscku help aur`,
  `pscku help cache`, `pscku help logs`, and per-command
  `pscku <command> --help`/`-h` (including `pscku logs status --help`,
  `pscku logs show --help`, `pscku logs purge --help`, and `pscku remove --help`,
  which shows both the ordinary and orphan usage lines). A dotted top-level
  `pscku cache.status` or `pscku logs.status` token without `help` is an
  unknown top-level command (`usage.unknown_command`, `2`); dotted cache/logs
  paths are valid help topics only. An unknown topic is
  `usage.unknown_command` (`2`); extra/invalid topic tokens are
  `usage.invalid_argument` (`2`). Help and version never load config or access
  the cache or logs directory. A missing subcommand (`pscku cache` or
  `pscku logs` without help/version) is `usage.missing_argument` (`2`) with
  command/details `"cache"`/`"logs"` respectively; root help orders the groups
  `source`, `aur`, `cache`, `logs`, then `repair`/`doctor`/`version`/`help`.
- A bare `pscku` with both stdin and stdout terminals prints concise help on
  stdout and exits `0`. Otherwise it is `usage.no_command` with exit `2`.
- Unknown commands/options are errors, never ignored. A close spelling may be
  suggested in diagnostics but is never executed automatically.
- Every option is single-occurrence and a repeated occurrence is `usage.conflict`,
  except `--fingerprint`, `--allowed-origin`, and `--key-file` (repeatable for
  `source add`). Conflicting flags are errors, not "last one wins."
- `--json` is recognized by a pre-scan of argv before `--`. If present, every
  outcome from a structurally parseable invocation, including usage errors, emits
  one JSON envelope on stdout (with `"command": null` only when no valid command
  path could be identified). Without `--json`, usage errors are plain stderr text.
- No command reads stdin as a package/config/source input. A bare `-` is never a
  target and never activates a child's stdin-target mode.

### 2.1 Validation order

For deterministic failures, validation proceeds in this order:

1. pure argv command/option syntax, applicability, duplicate/conflict checks
   (`2`), with two pre-config exception buckets: an explicit non-official
   `--source external|aur` on a mutating command deterministically reports
   `policy.source_unsupported` (`5`), and `--kind pacman-repo` is
   recognized-but-unsupported in v1 and also reports `policy.source_unsupported`
   (`5`), both before config loading/resolution and without reading user state.
   On mutations, valid `--source auto|official` is applicability
   `usage.unsupported_flag` (`2`); unknown/invalid `--source` enum values fail
   parser `usage.invalid_argument` (`2`), and a missing `--source` value fails
   parser `usage.missing_argument` (`2`) at step 1. Any other unknown `--kind`
   value is `usage.invalid_argument` (`2`);
2. **euid-0 root-execution gate (side-effect-free):** before config loading,
   operand processing, network access, or any user config/state/cache/log
   access, real mutating/build/state/config-writing commands fail immediately
   with `policy.root_execution_denied` (`5`); euid-0 read-only invocations are
   admitted only when every config/registry/keyring/root path they would access
   is root-owned and non-user-writable, otherwise they are refused before
   reading user paths (Section 6.7). Every executed `logs.*` command
   (`logs.status`, `logs.show`, `logs.purge`, including `logs purge --dry-run`)
   fails closed with `policy.root_execution_denied` (`5`) when euid is `0`
   before environment resolution, path stat/open/readdir, scanning, locking,
   prompting, or stdin reads; root read-only path admission is never used for
   `logs`. Usage/applicability checks (`2`) precede the gate, while `logs`
   operand rejection (`2`) follows it (see [`logs-cli-v0.4.md`](logs-cli-v0.4.md)
   Section 2.3);
3. **pre-config real package-mutation gates (before config loading and operand
   validation):** for real (`!DryRun`) `install`/`remove`/`upgrade` only, in
   this order: `--root` mutation refusal (`policy.root_override_denied`, `5`),
   CLI `--offline` mutation refusal (`offline.refused`, `3`), and
   unattended/non-TTY/`--no-input` package-mutation refusal
   (`policy.unattended_unsupported`, `5`), followed by a missing fixed
   elevation boundary (`elevation.unavailable`, `3`). These gates run before
   config loading and before package operand validation, so a non-TTY
   `install` with a missing/invalid config or missing/invalid operands
   deterministically reports `policy.unattended_unsupported` (`5`), and
   `--yes` does not bypass that gate. `--dry-run` skips these real-mutation
   gates, loads config, and still validates operands before planning (so
   `pscku --dry-run upgrade extra` reports `usage.invalid_argument`, `2`, after
   config loading); `--root` and `--offline` remain available for read-only
   dry-run planning;
4. config/environment selection and strict config loading (`3`) under the
   admission decision from step 2; for real package mutations, effective-config
   offline refusal (`offline.refused`, `3`) is checked immediately after
   config loading, before operand validation or planner resolution;
5. operand/argument validation (`2`); for commands that reach it, usage
   validation that does not require host state passes before any host query or
   side effect; real package mutations and `logs.*` reach this step only after
   their earlier gates;
6. remaining host/precondition checks for commands not already gated at step 3,
   including command-specific non-package confirmation checks
   (`consent.required` for `source remove`/`repair`; `review.required` for
   `aur review`), unresolved-operation state check
   (`state.unresolved_operation`, `5`), and helper/elevation/sandbox capability
   (`elevation.unavailable`/`sandbox.unavailable`, `3`;
   `policy.verified_staging_unavailable`, `5`). For real package mutations, the
   step-3 unattended gate runs before config-dependent/planner resolution and
   any provider-choice, dependency, stale-plan, or HoldPkg evaluation, and
   always returns `policy.unattended_unsupported` (`5`), including for held
   removals; `policy.holdpkg`/`planner.hold.refused` applies only to
   planner/API-level noninteractive held-removal evaluation outside the CLI
   unattended gate;
7. resolution, including missing packages/repositories/sources and stale/missing
   metadata (`4`/`3`/`5`);
8. consent, provider-choice, review, verification, plan-digest revalidation, and
   confirmation gates (`5`);
9. execution and post-run verification (`0`, `1`, or `130`).

Syntax/option conflicts are always checked before loading files. The step-2
euid-0 gate is side-effect-free and must run before config loading or operand
processing for refused mutating/build commands, even if config or user state is
missing, invalid, or unreadable. The step-3 pre-config real package-mutation
gates likewise take precedence over config loading and operand validation;
`--dry-run` skips them and validates operands after config loading. Fatal
config/environment selection errors are reported before planning. Real package
mutations that fail step 3 never read config, validate operands, or perform
network resolution/elevation. Real mutations that fail later gates never
perform network resolution or elevation.

**Exact v0.5 `remove --orphans` validation order (supersedes the generic order
for orphan mode; see [`orphans-cli-v0.5.md`](orphans-cli-v0.5.md) and the
authoritative [`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md)
§2.2):**

| Step | Check | Failure |
| --- | --- | --- |
| 1 | Pure argv/value syntax, unknown commands/options, missing values, boolean `=value`, help/version short-circuit; no env/path/config access. | `usage.*` (`2`), or help/version exit `0`. |
| 2 | Duplicate/conflict checks (repeated single-occurrence options including `--orphans`/`--include-foreign`/`--include-optional`; duplicate `--keep` is allowed and deduplicated only after each value validates). | `usage.conflict` (`2`). |
| 3 | Existing pre-config source/kind policy exceptions (`--source external\|aur`, `--kind pacman-repo`). | `policy.source_unsupported` (`5`) as baseline. |
| 4 | Applicability, including `--root` combined with `--orphans` (always pure applicability, valid root value; parser syntax/duplicate errors are earlier) and `--orphans` accepted only on `remove`. | `usage.unsupported_flag` (`2`, command `"remove"`, option `"--root"`). |
| 5 | Option dependencies: `--include-foreign`/`--include-optional`/`--keep` without `--orphans` on `remove`. | `usage.missing_argument` (`2`, `missing:"--orphans"`), preceding `Unsupported`. |
| 6 | euid-0 gate for every executed orphan invocation including `--dry-run`/no-op/post-syntax operands; environment-free emitter (no `LookupEnv`), no path/config/runner/prompt/stdin. | `policy.root_execution_denied` (`5`, details exactly `{"command":"remove"}`). |
| 7 | Real (not `--dry-run`) pre-config mutation gates in existing order: CLI `--offline`, non-TTY/`--no-input`/unattended, missing elevation boundary. | `offline.refused` (`3`), `policy.unattended_unsupported` (`5`), `elevation.unavailable` (`3`). |
| 8 | Config/environment load (strict orphan config `pacmanconf.LoadStrict`; syntax/validation `config.syntax`, missing/unreadable loader `config.unreadable`) and effective-config real offline refusal. | `config.syntax`/`config.unreadable` (`3`) / `offline.refused` (`3`). |
| 9 | Operand and keep validation: any operand with `--orphans` (including after `--`) fails `usage.invalid_argument` details `{"command":"remove","option":"--orphans","argument_index":<first operand index>}`; keep syntax/value/dedup/raw caps (1024 occurrences, 64 KiB raw bytes, 256 distinct). | `usage.invalid_argument`/`usage.invalid_target` (`2`); caps `{"option":"--keep","reason":"too_many_values"\|"value_bytes_exceeded"}`. |
| 10 | Read-only snapshot acquisition (`pacman -Qii --color never` then `pacman -Slq --color never`) + plan + keep-installed lookup; missing keep name. | `source.*`/`config.*`/`policy.refused` as §8.2.2; missing keep `package.not_found` (`4`, details `{"operation":"remove","targets":[<sorted missing keep names>]}`). |
| 11 | Supplied `--plan-digest` comparison. | `plan.stale` (`5`, reason `plan_digest_mismatch`) before prompt/second snapshot/elevation/logs. |
| 12 | Dry-run/no-op return, or real preview -> confirmation unless `--yes` -> second full snapshot/plan revalidation. | `cancelled`/`plan.stale` (`5`, `revalidation_failed` or `plan_context_drift`). |
| 13 | Execution and post-boundary logging via the unchanged helper `remove` action. | Existing helper/elevation/transaction mappings. |

Real non-TTY/euid gates (steps 6-7) precede step 9; dry-run config errors
(step 8) precede step 9. Supplied-digest mismatch (step 11) precedes prompt,
second snapshot, elevation, and logs. Help/version short-circuits exit `0`
before the euid gate.

## 3. Commands

| Command | Operands | Effect | Notes |
| --- | --- | --- | --- |
| `search <term>...` | One to sixteen search terms | Read-only | Searches selected sources via `--source`; no elevation. Literal fixed-string AND matching for official sources; empty matches are success. |
| `info <target>...` | One or more package targets | Read-only | Shows available/installed metadata; no elevation. AUR lookups are batched. |
| `install <target>...` | One or more official package targets | Mutating unless `--dry-run` | Official repositories only; never searches/selects/builds AUR or external sources. Interactive TTY only for real mutations; plan digest binding applies. |
| `remove <pkg>...` / `remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]...` | Ordinary: one or more exact installed names. Orphan mode: **zero operands**. | Mutating unless `--dry-run` | Ordinary exact-name removal maps to unchanged helper `remove`/`pacman -R --color never -- <names>` preserving `.pacsave`; `--recursive`/`--no-save` remain `usage.unknown_flag` (`2`). v0.5 orphan mode computes a deterministic fail-closed plan from strict host config + read-only `-Qii`/`-Slq` acquisition, protects explicit/unknown/`--keep`/`HoldPkg`/foreign/optional roots, opts in explicitly with warnings, refuses euid `0` including dry-run, rejects `--root`/alternate roots, and sends only the exact sorted target list to the unchanged helper. See §3.4 and [`orphans-cli-v0.5.md`](orphans-cli-v0.5.md). |
| `upgrade` | None | Mutating unless `--dry-run` | Full official system upgrade only; never standalone sync-database refresh. |
| `upgradeable` | None | Read-only | Lists available upgrades from existing sync databases; never refreshes; cites sync-database age/staleness. |
| `list` | None | Read-only | Lists installed packages from the local package database. |
| `source add <id> <location>` | Source id and location | Mutates pscku source registry | Records an external source and optionally imports explicit public keys; no package-system mutation or network fetch. |
| `source list` | None | Read-only | Lists configured external sources in registry order. |
| `source remove <id>` | One source id | Mutates pscku source registry/state | Requires explicit destructive confirmation before deleting rollback/replay state. |
| `source enable <id>` / `source disable <id>` | One source id | Mutates pscku source registry | Toggles `enabled`; no package-system mutation or network fetch. |
| `aur search <query>...` | AUR search query terms | Read-only | AUR metadata only; no PKGBUILD execution; min 2 characters per query and bounded results. |
| `aur info <pkgbase>...` | One or more AUR package names/bases | Read-only | AUR metadata only; batched exact lookup; no elevation. |
| `aur review <pkgbase>` | One AUR package base | Writes approval state after interactive review | Displays all files and diff for an exact commit; requires typed `approve`; noninteractive runs cannot create approval. |
| `aur build <pkgbase>` | One AUR package base | Builds in unprivileged sandbox | Requires valid approval for exact pkgbase+commit; fixed `bwrap`; network off unless `--allow-network` with TTY confirmation; never installs. |
| `aur install <pkgbase>` | One AUR package base | Refused in v1 | Separate explicit install step; always fails closed with `policy.verified_staging_unavailable` (`5`) until root-side staged verification exists. |
| `cache status` | None | Read-only, zero-write | Bounded lstat-only inventory of the disposable pscku cache (`aur_rpc` class and six regular-file areas); never returns `cache.corrupt` for findings; no network/config/state access or lock creation. |
| `cache verify` | None | Read-only, zero-write | Bounded full integrity verification of canonical blobs, entries, and snapshots; validates top-level metadata of `workspaces/`, `git/`, `tmp/`, and `quarantine/` without descending/counting their contents; findings/incomplete scan fail `cache.corrupt` (1); no quarantine or lock/dir creation; no state access. |
| `cache prune [--dry-run]` | None | Mutating unless `--dry-run` | Explicit interactive-TTY-confirmed deletion of allowlisted temp/quarantine/corrupt cache metadata, orphan/non-state-protected blobs, and LRU AUR entries to the 256 MiB cap; `--dry-run` is no-prompt/no-write preview; both real and dry-run take a bounded read-only state-reference snapshot (shared existing state lock only, released before cache scanning) and never modify state; euid 0 refused including dry-run; no `--yes`; revalidates each leaf before unlink, aborts `plan_changed` on drift/swap, reports actual summary, modifies no state/approvals/keyrings/workspaces contents/git contents/usage/locks contents, never touches pacman, and only creates a missing cache `.lock` inside an existing private root for real prune. |
| `logs status` | None | Read-only, metadata-only, zero-write | Bounded metadata inventory of `$XDG_STATE_HOME/pscku/logs/` (operational/audit active/rotation/lock presence and bytes, unknown/scan counts); never reads log content, locks, writes, or reports `logs.corrupt`; euid 0 refused; never loads config/profile/offline env or accesses state/cache siblings. |
| `logs show` | None | Read-only, zero-write | Deterministic ordered strict-schema read of recognized active/canonical-rotation log files only; fails closed `logs.corrupt` on first invalid record with exact bounded details; bounded to 512 records/8 MiB with honest `truncated`; no semantic re-redaction or raw rejected-line echo; no locks/writes; euid 0 refused. |
| `logs purge [--dry-run]` | None | Mutating unless `--dry-run` | Interactive stdin+stderr TTY default-No confirmed deletion of planned recognized active/canonical-rotation log leaves only; `--dry-run` is zero-write/no-prompt/no-lock preview; never parses JSONL content; revalidates identity/metadata/digests under operational-then-audit locks with one aggregate 2000 ms wait; preserves unknown entries and persistent `.lock` sidecars; euid 0 refused including `--dry-run`; no `--yes`. |
| `repair` | None (action flags) | Mutates pscku-owned state | Idempotent pscku-owned recovery/acknowledgment only; confirmation required; `--cache-maintenance` accepts legacy+new AUR cache entries, protects valid AUR-entry/source-state referenced blobs, quarantines corrupt cache metadata, never evicts to cap; never touches pacman DB/locks/package files. |
| `doctor` | None | Read-only | Local diagnostics only; no network, writes, elevation, or mutation. |
| `version` | None | Read-only | Prints version information; no config load. |
| `help [command...]` | Zero or more valid path/dotted command tokens (or group path) | Read-only | Prints help for root/group/command; accepted forms in Section 3.12; unknown/extra topic is usage error `2`; no config load. |

### 3.1 `search`

- Usage: `pscku search <term>...` with options `--source <auto|official|external|aur>`,
  `--config`/`--no-config`/`--profile`, `--offline`, `--root`, and common output
  flags. `--aur`/`--no-aur` are not v1 options.
- Terms are literal data, not shell fragments or regular expressions. Official
  repository search uses literal, escaped fixed-string AND matching: each supplied
  term is matched literally (no user ERE metacharacters are interpreted) and all
  terms must match. Externally sourced metadata uses the same literal AND
  semantics. AUR search is described in Section 6.5. All terms are validated and
  passed as separate argv elements; no term is interpolated into a shell or
  regex. No match is successful: `data.items` is empty and exit is `0`.
- Default `--source auto` uses the read-only `sources.order` from effective config
  (default `["official", "external", "aur"]`). `--source` restricts the read-only
  lookup to that class and does not silently fall through to another class.
- AUR search is advisory metadata only and performs no build or execution.
- `data` shape: `{"items": [SearchItem], "freshness": [DataFreshness]}`
  where a `SearchItem` is
  `{"name": string, "version": string, "arch": string,
  "description": string|null,
  "source": {"kind": "official"|"external"|"aur", "id": string}}`.
  Items are returned in deterministic flattened source order, then package-name
  bytes, then arch bytes, then version bytes; duplicates from different sources,
  and same-source exact-architecture (`arch` matching target) and `any` entries,
  remain distinct entries and are never silently collapsed. `freshness` is
  defined in Section 7.3 and labels cached/offline/stale metadata with
  `fetched_at`, `revision`, and `age_seconds`.

### 3.2 `info`

- Usage: `pscku info <target>...` with the same options as `search`.
- Targets are package names, or official repository-qualified `repo/name` when the
  selected source includes official repositories. Targets do not accept version
  constraints or group names; group targets are rejected as
  `usage.invalid_target` (`2`) rather than expanded. Every requested target must
  resolve; if any is missing, the command fails with `package.not_found` (`4`)
  and `data: null` rather than returning a partial list. AUR exact lookups are
  batched by pscku (Section 6.5); a missing name in any batch yields
  `package.not_found`.
- `data` shape: `{"items": [InfoItem], "freshness": [DataFreshness]}` where an
  `InfoItem` includes `name`, `version`, `arch`, `description`, `source`,
  `installed` (boolean), and `installed_version` (string or `null`). External
  same-source exact-arch and `any` entries are returned as distinct entries
  ordered deterministically by source order, package-name bytes, arch bytes, then
  version bytes; they are never silently collapsed (resolution prefers exact arch
  over `any` within the same source). AUR entries are metadata only and never
  imply review, approval, or build eligibility.

### 3.3 `install`

- Usage: `pscku install <target>...` with `--dry-run`, `--yes`,
  `--plan-digest <sha256>`, `--config`/`--no-config`/`--profile`, `--offline`,
  `--root` (read-only/dry-run only), and output flags. `--source`, `--aur`, and
  `--no-aur` are not mutating-install selectors; see Section 4.2.
- **Official repositories only.** v1 resolves package targets solely against the
  host's configured official pacman sync repositories (honoring pacman config
  order, `Usage`, architecture, ignores, and policy). It never searches, selects,
  downloads, or builds AUR packages, never consults external sources, and never
  automatically falls back to the AUR or to any other source class. `sources.order`
  remains a read-only ordering setting for `search`/`info` only. An explicit
  attempt to select a non-official source for a mutation fails with
  `policy.source_unsupported` (`5`) before resolution/elevation.
- Targets are `[repo/]name` for official candidates or `name` plus optional
  version constraint. Validation follows Section 5. Group targets (a name that
  resolves to a pacman group) are rejected as `usage.invalid_target` (`2`) and
  are never expanded or selected interactively. A plan resolves all targets
  before confirmation. `--dry-run` is read-only planning and exits without
  package/config/durable-state mutation or elevation; it still fails on unresolved
  choices or invalid inputs. In online mode the CLI may perform read-only network
  metadata requests to build an in-memory snapshot, but dry-run must not write
  cache, state, journal, or approvals and must not mutate the package system.
  The planner's `resolve` stage itself remains pure; see Section 6.4 and
  Section 14.
- A resolved dry-run plan has `requires_confirmation: true` for a non-empty
  mutation and `requires_review: false` (AUR is never part of `install`). Dry-run
  never prompts and never approves anything. It returns exit `0` with
  `data.plan_digest`, `data.changes`, and optional bounded plan details. If the plan
  is blocked, the command fails as in Section 7.3 with `ok: false`, `data: null`,
  and `error.details.diagnostics`.
- Real execution requires an interactive TTY (`stdin` and `stderr` terminals)
  and no `--no-input`. Non-TTY, piped/non-interactive, or `--no-input` invocations
  fail closed before resolution/network/elevation with
  `policy.unattended_unsupported` (`5`), even when `--yes` is present. There is no
  unattended mutation mode in v1.
- Real execution after plan resolution:
  - pscku prints the resolved plan and asks for confirmation on stderr with default
    **no**; explicit `y`/`yes` confirms;
  - `--yes` suppresses only that pscku confirmation prompt for a fully resolved
      plan; it never maps to `pacman --noconfirm`, does not answer pacman prompts,
    does not resolve provider choices, and does not bypass `HoldPkg`,
    signature/sandbox checks, locks, root restrictions, or authentication;
  - `--plan-digest <sha256>` binds execution to a previously previewed plan. If
    supplied, the revalidated resolved plan digest must equal it; mismatch or
    context drift fails with `plan.stale` (`5`) and no elevation;
  - with or without `--plan-digest`, `--yes` binds to the digest of the revalidated
    resolved plan and pscku revalidates snapshot/config/installed/root/policy
    context immediately before elevation. Any drift fails `plan.stale` (`5`) with
    no elevation. A prior preview can never authorize execution unless its digest
    still matches;
  - after revalidation and confirmation, elevation occurs only through the fixed
    helper action `install <targets...>` (Section 9.2). The helper preserves
    pacman's interactive prompts; pscku never passes `--noconfirm`.
- **Resolution policy (v1):** the only interactive choice is provider selection
  (`PROVIDER`) when an ambiguous provider remains unresolved on a TTY; an
  unresolved provider in a noninteractive invocation fails `choice.required`
  (`5`). There are no group, conflict-removal, ignored-explicit opt-in,
  origin-change, or AUR-pkgbase interactive choice flows. Pre-known inner/outer
  conflicts and replacement conflicts fail `policy.refused` (`5`) with no
  conflict-removal override or consent. Ignored explicit install targets fail
  `policy.refused` (`5`) (never auto-accepted or offered as an opt-in). Ignored
  dependency/provider candidates are skipped with a warning-only
  `planner.dependency.ignored` diagnostic (exit `0` if an otherwise successful
  plan remains); if no eligible candidate remains, resolution blocks as
  `planner.dependency.missing`/`dependency.unresolved` (`4`). An origin change
  for an installed package with recorded provenance fails `policy.refused` (`5`)
  rather than prompting.
- `--offline` real mutations fail with `offline.refused` (`3`) before network or
  elevation; dry-run is allowed only with usable cached metadata and never writes
  cache/state.
- `--root` is read-only alternate-root inspection only (Section 6.8). A real
  mutation with `--root` fails `policy.root_override_denied` (`5`) before
  elevation, and non-host-root plans can never authorize mutation.
- v1 has no external-source or AUR install selection in `install`. External
  metadata is read-only and lacks dependency metadata (Section 6.2); AUR
  installation uses the separate `aur` command group and fails closed in v1
  (Section 3.9).

### 3.4 `remove`

```text
pscku remove [options] [--] <pkg>...
pscku remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]... [options] [--]
```

- **Ordinary `remove` is unchanged.** Usage accepts `--dry-run`, `--yes`,
  `--plan-digest <sha256>`, `--config`/`--no-config`/`--profile`, `--offline`,
  `--root` (read-only/dry-run only), and output flags. Targets are exact installed
  package names only: no repository qualification, version constraints, groups,
  paths, or option-looking strings; group targets are rejected as
  `usage.invalid_target` (`2`) and a missing target is `package.not_found` (`4`).
  It maps to the unchanged helper action `remove <exact installed names...>` ->
  `pacman -R --color never -- <names>`, preserving `.pacsave`; dependencies remain
  installed. `--recursive` and `--no-save` are not v1/v0.5 options and supplied
  anywhere are `usage.unknown_flag` (`2`), including with `--orphans`. A dry-run
  plan lists explicit removals/backup-file risk, includes `plan_digest`, and is
  re-resolved/digest-revalidated before any real execution. `--offline` real
  removals fail `offline.refused` (`3`); `--root` real removals fail
  `policy.root_override_denied` (`5`); ordinary `remove --dry-run --root` remains
  supported under Section 6.8.
- **v0.5 orphan surface and options.** `--orphans`, `--include-foreign`,
  `--include-optional`, and repeatable `--keep <pkg>` are accepted only on
  `remove --orphans`; `--include-foreign`, `--include-optional`, and `--keep`
  without `--orphans` on `remove` are `usage.missing_argument` (`2`, missing
  `"--orphans"`) at validation step 5. New options are ignored on help/version,
  `Allowed` only on the orphan path, and unsupported elsewhere; `remove` help
  shows both ordinary and orphan usage lines. `remove --orphans` takes **zero
  operands**: any operand (including after `--`) is `usage.invalid_argument`
  (`2`) with details `{"command":"remove","option":"--orphans","argument_index":<first
  operand index>}` at validation step 9. Repeated single-occurrence options
  (including `--orphans`, `--include-foreign`, `--include-optional`) are
  `usage.conflict` (`2`). Duplicate `--keep` values are allowed and deduplicated
  only after each value validates; a separate-form `--keep` value beginning with
  `-` is parser `usage.missing_argument`. Empty or control-containing values
  are `usage.invalid_argument`: empty and ASCII/NUL controls (C0/DEL) are
  rejected by parser option-value validation, while Unicode control/format
  characters (categories Cc/Cf, including C1/bidi format controls) and invalid
  UTF-8 are rejected at validation step 9. Malformed names fail
  `usage.invalid_target` with details
  `{"option":"--keep","value_index":<1-based keep occurrence>}`. Raw
  bounds at step 9: at most 1024 raw occurrences, 64 KiB total raw `--keep` value
  bytes before dedup, and 256 distinct names after dedup; violations are
  `usage.invalid_argument` (`2`) with details
  `{"option":"--keep","reason":"too_many_values"}` or
  `{"option":"--keep","reason":"value_bytes_exceeded"}` and never truncate.
  Parser Option/Result structures retain occurrence and argument/value index
  metadata sufficient to emit the exact step-9+ `argument_index`/`value_index`
  details.
- **Exact validation order.** Every executed `remove --orphans` invocation follows
  the 13-step order in Section 2.1 (euid-0 gate at step 6; real pre-config gates
  at step 7; strict config load at step 8; operand/keep validation at step 9;
  snapshot/plan at step 10; supplied `--plan-digest` comparison at step 11;
  dry-run/no-op or preview/confirmation/revalidation at step 12; execution and
  post-boundary logging at step 13). `--root` with `--orphans` is always
  `usage.unsupported_flag` (`2`, command `"remove"`, option `"--root"`) at step 4
  before euid/config/alternate DB access, with parser syntax/duplicate errors
  earlier; after config resolution a non-host resolved root fails
  `policy.root_override_denied` (`5`). Real non-TTY/euid gates precede step 9;
  dry-run config errors precede step 9; supplied-digest mismatch precedes
  prompt/second snapshot/elevation/logs.
- **Orphan protections and policy.** Protected roots are: installed packages
  with explicit install reason (`%REASON%` missing or `0`), `--keep` names,
  `HoldPkg` matches (resolved from strict host config and compiled with the
  orphan fnmatch subset, never hardcoded), and — unless opted in — foreign
  packages (literal name absent from configured sync names) and optional
  dependencies (matching an installed package's `optdepends`). Unknown/other
  install reason values are a fail-closed blocker (`installed_reason_unknown`,
  exit `5`), never healthy or protected success. `--include-foreign` and
  `--include-optional` permit candidate removal of those classes with fixed
  warnings; they never disable fail-closed handling of zero repositories or
  empty/invalid sync output. All satisfiers for `provides`/versioned provides
  are retained conservatively (no single-provider invention); `replaces`,
  `conflicts`, `makedepends`, and `checkdepends` never create edges. A package
  depending on itself (including via its own `provides`) is a hard
  `installed_metadata_invalid` blocker with no plan; self-`provides` without a
  self-dependency is harmless. Candidate classification is `seed`, `cascade`, or
  `cycle` with precedence `cycle` > `seed` > `cascade` and `reason` always
  `"dependency"`; ordering is bytewise deterministic. Foreign classification
  never implies AUR. `--keep` is per-invocation only; no durable requested/keep
  store exists.
- **Strict config, read-only acquisition, and fail-closed inputs.** Before any
  pacman query, read-only fd/no-follow preflight verifies host `/` root identity,
  absolute/clean `DBPath`, `<DBPath>/local` and `<DBPath>/sync` real directories,
  `<DBPath>/local/ALPM_DB_VERSION` regular readable non-symlink file of size
  1..32 bytes whose content is 1..18 ASCII decimal digits optionally followed
  by exactly one final LF (supported marker value `9`; anything else—19+
  digits, >32 bytes, extra LF/space, non-digits, empty, missing, unreadable,
  or unsafe—fails `local_db_version_invalid`, and a valid other integer fails
  `local_db_unavailable`), and each configured `<DBPath>/sync/<repo>.db`
  regular non-symlink file size `>= 1`; it writes nothing, takes no locks, probes no `db.lck`, and creates
  no directories. Acquisition uses the single injected runner in exact order
  `pacman -Qii --color never` then `pacman -Slq --color never` (same runner,
  first failure prevents the second; no shell/operands/`--`/refresh/config/root/
  dbpath overrides); production uses bounded `LimitedExecRunner` (fixed
  `/usr/bin/pacman`, cwd `/`, stdin `nil`, env only `LC_ALL=C`/`LANG=C`, fixed
  caps and 10 s per-query/20 s total deadlines, cancellation propagation).
  Host config is loaded via additive `pacmanconf.LoadStrict` through the injected
  loader (default `LoadStrict("/etc/pacman.conf")`): strict parse/validation
  failures (`pacmanconf.StrictSyntaxError` and bare/joined `ErrStrictSyntax`
  sentinels: unmatched `Include` globs, duplicate repository section names,
  non-absolute explicit `DBPath`, empty/missing `Architecture` with no host
  fallback, and invalid/unsupported/over-limit `HoldPkg` patterns, sorted before
  compile validation) fail `config.syntax` (`3`) with bounded reason and closed
  allowlisted `field` details (`config`, `include`, `repositories`, `db_path`,
  `architecture`, `HoldPkg`; unsafe/overlong omitted; joined non-strict errors
  remain `config.unreadable`); missing/unreadable host pacman config or loader
  I/O failures (including nil loader/config) fail `config.unreadable` (`3`,
  `pacman_config_unreadable`).
  Ordinary planner `path.Match` behavior is unchanged. There is no production
  config-path override seam. Clean-stderr malformed `-Qii`/`-Slq` output and
  parser failures (`ParseQii`/`ParseNameList`, `ErrDuplicatePackage`,
  `ErrTooManyRecords`, rejected `Architecture None`, exact backup statuses
  `[modified]/[unmodified]/[unreadable]/[missing]`) fail closed; non-empty
  stderr OR nonzero exit OR runner error fails closed even on exit 0 without
  echoing/logging stderr. Zero configured repositories fail
  `source.unavailable` (`3`, `sync_repository_missing`); missing `<DBPath>/sync`
  or missing configured repo DB also fail `sync_repository_missing`; a missing/
  unsafe local dir fails `local_db_unavailable`; a missing/malformed/unsafe
  `ALPM_DB_VERSION` marker fails `local_db_version_invalid`; preflight
  `EACCES`/`EPERM` fails `environment.permission` (`3`,
  `orphan_preflight_permission`); configured repositories with empty/invalid
  sync output or symlinked/non-regular/empty sync DBs fail
  `source.unavailable` (`3`, `sync_db_unavailable`) and never yield
  all-foreign/all-removable success; unsupported ALPM marker/DB version fails
  `local_db_unavailable` (`3`). Missing
  keep names fail `package.not_found` (`4`, details `{"operation":"remove","targets":[<sorted
  missing keep names>]}`). Fixed graph/output caps fail `policy.refused` (`5`,
  `graph_limit_exceeded`/`target_limit_exceeded`) before dry-run success,
  confirmation, elevation, or logs; keep caps fail usage (`2`). Fixed caps
  include `MaxQiiInputBytes=16 MiB`, `MaxQiiRecords=16384`,
  `MaxQiiLineBytes=1 MiB`, `MaxNameListInputBytes=4 MiB`,
  `MaxNameListRecords=131072`, `MaxInstalledPackages=16384`,
  `MaxDependencyEdges=262144`, `MaxProvenanceEntries=262144`,
  `MaxRelationEntriesTotal=131072`, `MaxSelectionOutputBytes=16 MiB`,
  `MaxKeepOccurrences=1024`, `MaxKeepEntries=256`, `MaxKeepRawBytes=65536`,
  `MaxSelectionTargets=256`, `MaxSelectionTargetBytes=65536`,
  `MaxHoldPatterns=64`, `MaxHoldPatternBytes=256`,
  `MaxHoldTotalPatternBytes=4096`, `MaxHoldMatchWork=67108864`,
  `MaxDependencyMatchWork=67108864` (fixed satisfier-matching work cap;
  fail-closed `policy.refused` `graph_limit_exceeded`, no plan); satisfier
  matches are cached per unique `(name,constraint)` shared by
  `Depends`/`OptionalDeps`, duplicate dependency keys apply once per package,
  deterministic duplicate/snapshot/HoldPkg validation never mutates input, and
  `MaxRelationEntriesTotal` is enforced by snapshot/digest APIs as well as
  selection; no derived limit truncates output/lists. Exact constants/parser limits are normative in
  [`orphans-architecture-v0.5.md`](orphans-architecture-v0.5.md) and the
  [`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md)
  appendix (§5-§6).
- **Digest, freshness, revalidation, and output.** The orphan snapshot/plan
  digest covers installed semantic fields (name, version, arch, reason, depends,
  optdepends, provides — **not backup state**), sync literal name set, repository
  order, `HoldPkg` patterns, config/root/DBPath/architecture fingerprints, policy
  opt-ins/keep, and an orphan-mode domain separator; it excludes wall-clock/
  freshness age, backup status, offline mode, dry-run vs real, `--yes`,
  TTY/presentation, and keep input order/duplicates. Ordinary remove canonical
  JSON/digests remain byte-identical (new `omitempty` fields appended at end).
  Dry-run returns existing fields including `plan_digest` and per-repo
  `freshness` (`fetched_at` UTC from a valid positive sync-DB mtime or `null`
  only when mtime is missing/unknown/invalid, `revision:null`, `age_seconds`
  from `Now` or `null` when mtime is missing/unknown/invalid or `now < mtime`,
  and `stale = effectiveOffline || unknown/invalid mtime || clock rollback
  (now < mtime) || age > 24h`; clock rollback keeps `fetched_at` as the UTC
  mtime with `age_seconds:null, stale:true`; configured repo order; any stale
  emits `metadata.stale`; never refresh); completed output keeps `completedData` with
  **no `freshness` and no top-level `plan_digest`**. Both add optional `orphans`
  only for orphan mode; exact fields/types/order are in Section 7.4. Supplied
  `--plan-digest` mismatch is `plan.stale` (`5`, `plan_digest_mismatch`) before
  prompt (also dry-run/no-op); real non-empty preview confirms (default No)
  unless `--yes`, then revalidates a second snapshot/plan; cancellation maps
  `cancelled` (`5`) and is rechecked after the first plan (before dry-run/no-op/
  preview/confirmation) and after the second plan (before elevation/logging),
  other second-snapshot failure `plan.stale` (`revalidation_failed`), and digest
  drift `plan.stale` (`plan_context_drift`), with no elevation/logging on
  failure. Nil/unavailable stderr at real confirmation fails closed
  `consent.required` (`5`) without panic/stdin/elevation/logging; an
  effective-offline refusal preserves pre-existing config warnings in the
  failure envelope. Real no-op performs no confirmation,
  second snapshot, elevation, or logs, but still enforces supplied-digest
  mismatch.
- **Interaction, helper boundary, and logging.** Real non-empty orphan execution
  requires interactive stdin+stderr TTYs without `--no-input` and preserves
  pacman's final dependency/`HoldPkg` prompts (default No); `--yes` only skips
  pscku's preview confirmation, never maps to `--noconfirm`, and never answers
  pacman prompts. The unchanged helper receives the exact sorted target list via
  its closed `remove` action and preserves `.pacsave`; no `--nosave`, `-Rs`,
  `-Rns`, `-Rc`, `-Rss`, `--nodeps`, `--dbonly`, `--noscriptlet`, or implicit
  `--noconfirm` is exposed or generated. Successful real non-empty executions
  emit only the existing four operational events (`command.start`,
  `transaction.start`, `transaction.finish`, `command.finish`) with
  `operation:"remove"`, `backend:"pacman"`, and `target_count` equal to the exact
  final helper operand count (no names/keep/foreign/optional); eligibility starts
  only after confirmation, revalidation, and elevation request construction.
  Dry-run/no-op/refusals/declines/stale/euid/root failures emit nothing and create
  no logs/lock/state artifacts; logging schema/events/fields remain unchanged.
  Warnings order/messages/stderr format are in Section 7.4.
- **Errors.** `policy.root_execution_denied` and `policy.root_override_denied`
  rows/details, `config.syntax` cases, `policy.refused` reasons,
  `plan.stale` reasons, and acquisition mappings are exact in Section 8.2.2.
  Real offline mutations fail `offline.refused` (`3`); dry-run uses only current
  local/sync DB snapshots with no refresh. Normative v0.5 contracts are
  [`orphans-cli-v0.5.md`](orphans-cli-v0.5.md) and
  [`orphans-architecture-v0.5.md`](orphans-architecture-v0.5.md), with the
  authoritative [`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md)
  appendix.

### 3.5 `upgrade`

- Usage: `pscku upgrade` with no operands and options `--dry-run`, `--yes`,
  `--plan-digest <sha256>`, config, `--offline`, `--root` (read-only/dry-run
  only), and output flags. Any operand is `usage.invalid_argument` (`2`).
- Always a full official system upgrade flow via helper action `full-upgrade`
  (no operands) mapping to `pacman -Syu --color never`; never a standalone
  database refresh and never an implicit downgrade. A failed full upgrade after a
  refresh is reported as a failure and must be resolved before unrelated package
  operations.
- `--dry-run` uses existing cached sync databases and never refreshes them. It
  returns candidate upgrades with `source`, `from_version`/`to_version`,
  `plan_digest`, and a stale-age warning/label when the existing sync databases
  are old; it does not write cache/state. Real offline upgrades are refused with
  `offline.refused` (`3`). Real upgrades require an interactive TTY and fail
  `policy.unattended_unsupported` (`5`) otherwise; `--yes` and `--plan-digest`
  follow Section 3.3.
- AUR and external packages are never automatically upgraded by `upgrade`;
  `upgradeable` likewise reports official-repository candidates only and never
  refreshes databases.

### 3.6 `upgradeable`

- Usage: `pscku upgradeable` with no operands and read-only options config,
  `--offline` (accepted as a no-op/for cached labeling), `--root`, and common
  output flags.
- Lists available official upgrades from existing local sync databases only; it
  never refreshes (`-Sy` is forbidden), never uses the network, never elevates,
  and never writes cache/state. Empty result is success exit `0`.
- `data` shape:
  `{"items": [{"name": string, "current_version": string,
  "candidate_version": string, "source": SourceRef, "ignored": boolean}],
  "freshness": [DataFreshness]}`. `ignored` reflects `IgnorePkg`/`IgnoreGroup` or
  a repository without `Upgrade` usage. Stale or old sync databases are labeled
  with `fetched_at`/`age_seconds` and a warning; they are never silently treated
  as current.

### 3.7 `list`

- Usage: `pscku list` with no operands. Lists installed packages from the
  effective local package database; supports `--root` read-only inspection.
- `data` shape: `{"items": [{"name": string, "version": string,
  "reason": "explicit"|"dependency"|"unknown"}]}` sorted by package-name bytes.
  `unknown` is reported, never treated as dependency.

### 3.8 `source add|list|remove|enable|disable`

`source` manages pscku's external-source registry at
`$XDG_CONFIG_HOME/pscku/sources.json` (`pscku.sources.v1`). It does not modify
`config.json`, install packages, or perform network requests.

#### Registry schema (`pscku.sources.v1`)

The registry is strict UTF-8 JSON (no BOM, duplicate keys, trailing data, `null`,
or unknown keys), file mode `0600` directly inside a directory mode `0700`, owned
by the invoking UID (or root under a root-owned authorized path), regular
non-symlink file, with parent path components verified and no symlink traversal.
Existing unreadable, corrupt, wrong-owner, wrong-mode, or symlinked registry fails
closed.

```json
{
  "schema": "pscku.sources.v1",
  "sources": [
    {
      "id": "example",
      "kind": "manifest",
      "location": "https://example.invalid/manifest.json",
      "fingerprints": ["0123456789ABCDEF0123456789ABCDEF01234567"],
      "allowed_origins": [],
      "enabled": true,
      "limits": {
        "manifest_bytes": 1048576,
        "signature_bytes": 65536,
        "max_packages": 4096,
        "max_package_bytes": 2147483648,
        "staleness_seconds": 86400
      }
    }
  ]
}
```

Schema rules (all fields required; no unknown keys anywhere):

| Field | Type and rule |
| --- | --- |
| `schema` | Exactly `"pscku.sources.v1"`. |
| `sources` | Array of source objects; unique `id`s; registry order is resolution order. |
| `id` | Must match `^[a-z0-9][a-z0-9_-]{0,31}$`; reserved names (`official`, `external`, `aur`, `local`) rejected. |
| `kind` | Exactly `"manifest"` in v1. Any registry `kind` other than `"manifest"` (including historical `"pacman-repo"`) fails closed at load with `policy.source_unsupported` (`5`) until a verified adapter contract exists. |
| `location` | Loader grammar (<=4096 bytes overall). Remote: absolute `https://` URL naming the manifest file with host and non-root file path, no userinfo/query/fragment/backslash/control/encoded path separators or dot segments, no empty/`.`/`..` segments, no trailing `/`; <=2048 bytes. Local: clean absolute non-root directory path without NUL/control/backslash/trailing `/`/empty/`.`/`..` components (`manifest` points to the directory containing `manifest.json` and `manifest.json.sig`). Plain HTTP, other schemes, and `file://` URLs are rejected. |
| `fingerprints` | Non-empty array of unique full 40- or 64-hex OpenPGP fingerprints, normalized uppercase. v1 rejects unsigned/no-fingerprint sources; local sources require signatures too in this narrower v1 policy. |
| `allowed_origins` | Array (possibly empty) of exact `https://host[:port]` origins with no path/query/fragment/userinfo; exact-match semantics. |
| `enabled` | JSON boolean; toggled only by `source enable|disable`. |
| `limits.manifest_bytes` | Positive integer, `1..16777216` (default `1048576`). |
| `limits.signature_bytes` | Positive integer, `1..1048576` (default `65536`). |
| `limits.max_packages` | Positive integer, `1..65536` (default `4096`). |
| `limits.max_package_bytes` | Positive integer, `1..17179869184` (default `2147483648`). |
| `limits.staleness_seconds` | Positive integer, `1..2592000` (default `86400`). |

Registry writes are serialized by an advisory lock and committed with a
same-directory temporary file, `fsync`, atomic rename, and directory `fsync`;
existing registry state that is unreadable, corrupt, or insecure fails closed
without truncation or repair.

- `pscku source add <id> <location> [--kind manifest]
  --fingerprint <hex> ... [--allowed-origin <https-origin>]...
  [--key-file <path>]...`
  - `<id>` validates as above; duplicate id is `source.exists` (`5`).
  - `--kind` defaults to and accepts only `"manifest"` in v1. `--kind
    pacman-repo` is recognized-but-unsupported and fails
    `policy.source_unsupported` (`5`) before config loading/resolution and before
    writing the registry; any other unknown `--kind` value fails
    `usage.invalid_argument` (`2`). A registry entry with `kind` other than
    `"manifest"` fails closed at load with `policy.source_unsupported` (`5`).
  - At least one `--fingerprint` is required. Fingerprints are normalized to
    uppercase. `--allowed-origin` is repeatable and accepts only exact HTTPS
    origins as defined above.
  - `--key-file <path>` is repeatable and explicitly imports public key material
    into pscku's managed per-source keyring under
    `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` (private directory `0700`, files
    `0600`, no symlinks, atomic publication). Key files are validated with the
    fixed `/usr/bin/gpg` contract of Section 6.2 using a private homedir and
    sanitized environment; every configured `--fingerprint` must resolve to a
    primary key present in the managed keyring, and every primary fingerprint
    supplied by an imported key file must be listed in `--fingerprint`. Any
    mismatch, missing key, private/secret key packet, malformed key file, or
    expired/revoked key fails closed (`verification.failed`, `5`) and no registry
    entry is written. Without `--key-file`, all fingerprints must already exist
    in the managed keyring; otherwise `source add` fails closed with
    `verification.failed` (`5`).
  - A `manifest` location points to the manifest file (remote) or the directory
    containing `manifest.json` and `manifest.json.sig` (local); remote locations
    must include a host and non-root file path without trailing `/` and are
    bounded to 2048 bytes, while local locations are clean absolute non-root
    directories without trailing `/` or empty/`.`/`..` components and bounded
    to 4096 bytes. Unsigned or no-fingerprint trust modes are not accepted in
    v1.
  - Success writes the source into the registry in append order with the
    documented default limits and returns `{"source": Source}`. No manifest is
    fetched until a later read-only resolution.
- `pscku source list` returns `{"sources": [Source]}` in registry/resolution
  order. `Source` contains all fields of the schema above
  (`id`, `kind`, `location`, `fingerprints`, `allowed_origins`, `enabled`,
  `limits`). A `source add` request with `--kind pacman-repo` fails
  `policy.source_unsupported` (`5`); pacman-repo adapter support is deferred.
- `pscku source enable <id>` / `source disable <id>` atomically set `enabled` and
  return `{"source": Source}`. Missing id is `source.not_found` (`4`). Missing
  id/idempotent same-state behavior is deterministic: enabling an enabled source
  or disabling a disabled source succeeds without rewriting unrelated fields.
- `pscku source remove <id>` requires explicit destructive confirmation on an
  interactive TTY before deleting anything: pscku prints that the registry entry,
  per-source durable revision/rollback/replay state at
  `$XDG_STATE_HOME/pscku/v1/sources/<id>.json`, and the managed keyring
  `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` will be deleted and that re-adding the
  id starts with fresh rollback/equivocation memory. The user must type the exact
  `<id>` to confirm; any other input, EOF, or `cancel` cancels with `cancelled`
  (`5`). A non-TTY or `--no-input` invocation fails with `consent.required` (`5`)
  and deletes nothing. `--yes` is not accepted by `source`. Successful removal
  records a durable `SOURCE_REMOVE` consent record under
  `$XDG_STATE_HOME/pscku/v1/consents/` (Section 10.1). Missing id is
  `source.not_found` (`4`). Success data is `{"removed": {"id": "<id>"}}`.
- `--config`, `--no-config`, `--profile`, `--offline`, `--root`, `--source`,
  `--dry-run`, `--yes`, and `--plan-digest` restrictions for `source` are listed
  in Section 4. `--quiet`/`--verbose` are accepted common presentation flags
  for `source`.

### 3.9 `aur search|info|review|build|install`

The `aur` group is the only v1 path for AUR work. It never runs as root, never
sources or executes a `PKGBUILD` for metadata, and keeps review, build, and
install as separate gates. `install` never consults the AUR.

- **Multi-pkgbase ambiguity:** if an AUR operand package name maps to more than one
  package base (for example split-package ambiguity), pscku returns an ordered
  `choice.required` (`5`) error listing the candidate pkgbases deterministically
  and instructing the user to rerun the `aur` command with an exact `<pkgbase>`.
  There is no interactive pkgbase-selection prompt; v1 provider-only choice rules
  apply (Section 9.1).
- `pscku aur search <query>...`: read-only AUR RPC metadata search. Each query
  term is validated as in Section 6.5 (minimum two characters). No PKGBUILD,
  `makepkg`, or shell is executed. `data` is
  `{"items": [SearchItem], "freshness": [DataFreshness]}` with `source.kind:
  "aur"` and `source.id: "aur"`.
- `pscku aur info <pkgbase-or-pkgname>...`: read-only exact metadata lookup,
  resolving names to `pkgbase` via batched AUR RPC requests (Section 6.5).
  Missing names fail `package.not_found` (`4`) with `data: null`; no partial
  list. Entries never imply review or approval.
- `pscku aur review <pkgbase> [--commit <full-sha>]`:
  - Resolves/validates `pkgbase`; if `--commit` is absent, resolves the current
    remote `HEAD` to an exact full commit SHA and displays it. `--commit` accepts
    only an exact full 40- or 64-lowercase-hex commit object that exists in the
    fetched repository; abbreviated refs and moving branch names are rejected
    (`usage.invalid_argument`, `2`) or missing objects are `review.not_found`
    (`4`).
  - Fetches/checks out only the exact commit into a controlled temporary review
    workspace (no submodules, no repository hooks, sanitized Git environment) and
    presents the complete tracked file list and complete diff from the last
    approved commit (or all files for a new base). It highlights `.install`,
    hooks, scripts, patches, symlinks, source URLs, checksum/`SKIP`/weak-hash
    findings, VCS sources, local paths, and `validpgpkeys`; `.SRCINFO` is parsed
    only by a bounded pure parser.
  - Review requires an interactive TTY. After displaying the review, pscku prompts
    on stderr for the literal typed word `approve` (default/cancel on anything
    else). Only an interactive typed `approve` creates an approval; `--yes` is
    not applicable to `aur` commands (`usage.unsupported_flag`, `2`) and can
    never substitute for approval. Non-TTY, `--no-input`, EOF, or mismatch fails
    `review.required` (`5`) or `cancelled` (`5`) as applicable and writes no
    approval record.
  - On approval, pscku atomically writes a durable record with schema
    `pscku.aur.approval.v1` under
    `$XDG_STATE_HOME/pscku/v1/approvals/<approval-key>.json` (directory `0700`,
    file `0600`, no symlinks), where `<approval-key>` is the lowercase SHA-256
    hex of `pkgbase + "\0" + commit`. The record contains `schema`,
    `pkgbase`, `commit` (exact full SHA), `files` (complete ordered list of
    `{"path": string, "mode": "100644"|"100755", "sha256": string}` over all
    reviewed files, where `mode` records the executable bit as git-style mode),
    and `created_at` (UTC RFC 3339). Approval binds `pkgbase` + exact commit +
    per-file mode + SHA-256 content hashes; any commit/file/rename/delete/symlink
    or mode change invalidates it and requires re-review.
  - `--dry-run` is not a v1 `aur review` option; review is interactive by design.
  - On success data is `{"approval": {"pkgbase", "commit", "schema":
    "pscku.aur.approval.v1", "files": [...], "created_at"}}` (or a summary
    including those fields). In `--json` mode the review presentation goes to
    stderr and stdout carries only the envelope.
- `pscku aur build <pkgbase> [--commit <full-sha>] [--allow-network]`:
  - Resolves the exact commit (selected `--commit` or current HEAD resolved to
    full SHA) and requires a valid `pscku.aur.approval.v1` record matching that
    `pkgbase`, exact commit, and current reviewed file paths/modes/SHA-256 hashes.
    Missing required approval fails `review.required` (`5`); an explicitly
    referenced/queried missing approval record is `review.not_found` (`4`); an
    existing mismatched/invalid approval record fails `verification.failed` (`5`)
    with diagnostic `planner.review.invalid_approval`. Invalid/mismatched approval
    is never mapped to `review.required`. All fail before fetching a build
    workspace, invoking `makepkg`, or any build action. Diagnostics preserve the
    planner code in `error.details.diagnostics`.
  - v1 uses the fixed `bwrap` sandbox only; builds run as the invoking unprivileged
    user in a fresh private workspace with sanitized environment, no host home/
    agents/sockets, no `--install`/`--syncdeps`, no integrity-bypass flags, and
    validated untrusted outputs. `aur.build.backend` is a closed schema enum
    `bwrap|nspawn|podman` (default `bwrap`); `aur.build.network` (default
    `false`) and `aur.build.install_after_build` (default `false`) are recognized
    closed-schema config keys, not unknown-key errors. Invalid enum/type/unknown
    keys fail in the config error family (`config.enum`/`config.type`/`config.unknown_key`, exit `3`).
    Schema-valid non-`bwrap` values `nspawn`/`podman` are recognized but
    unsupported in v1 and fail `sandbox.unavailable` (`3`) before build;
    effective `install_after_build = true` is rejected before build with
    `policy.install_after_build_unsupported` (`5`); effective `network = true` is
    rejected with `policy.refused` (`5`) in v1. Network-enabled builds are only
    possible per invocation via `--allow-network` plus explicit interactive TTY
    confirmation (default no) recorded as an `AUR_BUILD_NETWORK` consent (Section
    10.1), and are never allowed noninteractively/`--no-input`
    (`consent.required`, `5`).
  - **Build dependency surface:** `build_depends` and `check_depends` must already
    be satisfied in the fixed administrator-provisioned `bwrap` rootfs. v1 never
    auto-installs AUR build/check dependencies (no `makepkg --syncdeps`, no pacman
    mutation). Any unmet build or check dependency fails the build with
    `build.failed` (`1`) and `error.details.diagnostics` containing the canonical
    `Diagnostic` code `planner.build.dependency_unmet` (with dependency and
    declaring package details).
  - Build success never authorizes installation. Success data includes
    `{"pkgbase", "commit", "artifacts": [{"filename", "sha256", "size"}],
    "approval": "<approval-key>"}` (bounded; raw build logs stay on stderr/
    verbose output). `--dry-run` is not a v1 `aur build` option.
  - Build is unprivileged; an existing valid approval permits non-interactive
    build only when no interactive confirmation (`--allow-network`) is requested
    and sandbox preflight succeeds. Noninteractive runs cannot create or modify
    approvals.
- `pscku aur install <pkgbase>`:
  - Separate explicit install step and never implied by `aur build`.
  - Fails closed in v1 before any fetch/build/elevation with
    `policy.verified_staging_unavailable` (`5`) until a root-side staged
    verification capability exists for AUR artifacts. It does not pass a
    user-writable package path to root or weaken pacman signature policy.
- `--offline` for AUR search/info replays valid cached snapshots read-only
  (zero network/client calls, zero cache/state/lock writes, `offline:true,
  stale:true`, TTL ignored) and fails `offline.metadata_unavailable` (`3`,
  details `operation:"aur.search"|"aur.info"` and `offline:true`, no query
  terms/targets) on a missing/corrupt required entry; unsafe cache layout fails
  `environment.permission` (`3`). `aur review`/`build` never use cached
  metadata; offline review/build cannot fetch a missing commit and fails
  closed (`source.unavailable`, `3`). `--root` is rejected on AUR commands as
  `usage.unsupported_flag` (`2`).

### 3.10 `repair`

- Usage:
  `pscku repair [--checkpoint] [--quarantine] [--release-pins]
  [--cache-maintenance] [--acknowledge-operation <operation-id> --resolution
  <no-change-verified|partial-accepted|administrator-will-repair>]`.
  At least one action flag is required; none is `usage.missing_argument` (`2`).
  `<operation-id>` must be a random opaque safe filename of 1-128 ASCII bytes
  matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`; malformed ids are
  `usage.invalid_argument` (`2`), and a well-formed id with no matching
  operation/journal is `state.operation_not_found` (`4`).
- `repair` performs only idempotent pscku-owned recovery under the appropriate
  state/cache lock and only after re-validating state:
  - `--checkpoint`: rebuild a missing or stale `checkpoint.json` from a valid
    contiguous immutable event log (atomic temp+fsync+rename+dir fsync), preserving
    all events;
  - `--quarantine`: quarantine corrupt pscku-owned state/journal files with a
    bounded reason record without resetting history automatically;
  - `--release-pins`: release stale pscku pins/leases only after confirming no
    unresolved operation or active child references them;
  - `--cache-maintenance`: acquire the exclusive pscku cache-maintenance lock
    under the private state/cache lock hierarchy, remove only known pscku-owned
    temp/orphan files and workspaces, recompute cache usage from real files, and
    quarantine corrupt pscku cache entries with reason records (accepting both
    legacy top-level and new v0.3 `entries/aur-rpc` entries; valid AUR entries
    and their referenced snapshot blobs plus blobs referenced by unresolved
    operations, active pins/leases, or accepted source state are preserved;
    repair does not parse snapshot schema/bounds and never evicts AUR entries to
    the class cap). It never deletes/modifies pacman cache, pacman databases,
    `db.lck`, keyring, or package files;
  - `--acknowledge-operation <id> --resolution ...`: record explicit
    operator acknowledgment/evidence (actor, time, resolution) for an unresolved
    operation after read-only evidence; never rewrites/purges prior events and
    never marks host package state changed by pscku.
- **No quarantine on ordinary read/verify (v0.3):** ordinary cache reads,
  offline replay, `cache status`, `cache verify`, and `cache prune --dry-run`
  never quarantine, modify, or delete cache entries/blobs and never write cache
  state; `cache status`/`verify` never read state, while `cache prune` (real
  and `--dry-run`) performs only a bounded read-only state-reference snapshot
  and may shared-open an existing state `locks/state.lock` read-only (releasing
  it before cache scanning), never modifying state/approvals/consents/keyrings/
  source state. A missing or content-corrupt entry is a cache miss online
  (never served/fallback/quarantined) or `offline.metadata_unavailable`
  offline; unsafe layout maps `environment.permission` (`3`). Explicit bulk
  maintenance is `pscku repair --cache-maintenance` (confirmation-gated
  quarantine/usage recompute; accepts legacy and new AUR entries, protects
  valid AUR-entry and source-state referenced blobs, never evicts AUR entries
  to the cap; new `entries/aur-rpc/<64hex>.json` entries enforce strict
  metadata/bounds—exact `0600` single-link owner, no special bits, 16 KiB/8 MiB
  bounds—while legacy top-level entries retain v0.2 tolerance for `0600` blobs,
  RFC3339Nano/offset timestamps, and legacy key tokens; lock acquisition fails
  closed on non-exact/hardlinked/special existing locks and only chmods newly
  created lock fds) and `pscku cache prune` (explicit interactive default-No
  confirmation; allowlisted deletion of corrupt cache metadata/temp/quarantine/
  orphan blobs and LRU eviction of valid AUR entries to the 256 MiB cap;
  `--dry-run` no-write/no-prompt). Both hold the exclusive cache maintenance
  lock, fail closed on corrupt/unsafe state, never touch pacman cache/DB/
  `db.lck`/keyring/package files, and never delete `workspaces/`/`git/`/
  `locks/`/`usage.json` (prune creates a missing cache `.lock` only inside an
  existing private root for real execution).
- `repair` never deletes/modifies pacman's `db.lck`, pacman sync/local databases,
  pacman cache/log/keyring, package files, or any host package state; it never
  elevates, runs `pacman` mutations, downgrades, or retries an uncertain
  transaction. Corrupt/unresolved evidence is preserved/quarantined, never
  silently reset.
- Confirmation is required: `repair` prints the planned pscku-owned actions and
  requires an interactive TTY confirmation with default no (`y`/`yes` only);
  non-TTY, `--no-input`, EOF, or decline fails with `consent.required`/`cancelled`
  (`5`) and makes no change. `--yes` is not accepted by `repair` in v1.
- Success data is
  `{"repaired": [{"action": string, "target": string, "result": "ok"}],
  "acknowledged_operations": [string]}`. Action names include
  `"checkpoint_rebuild"`, `"quarantine"`, `"release_pins"`,
  `"cache_maintenance"`, and `"acknowledge_operation"`.
- An unresolved `PARTIAL`/`UNKNOWN_NEEDS_REVIEW` operation blocks new package
  mutations with `state.unresolved_operation` (`5`) until resolved by `repair`
  acknowledgment and/or new evidence. `doctor` remains read-only and reports the
  condition but never repairs it. `repair --cache-maintenance` remains the
  quarantine/usage-recompute cache-maintenance path (never evicting AUR entries
  to the cap); the explicit deletion/LRU lifecycle is `cache prune` (Section
  3.13). Neither acts as a generic cache/GC or package-system repair command.

### 3.11 `doctor`

- Usage: `pscku doctor` with no operands. `doctor` is always read-only and
  offline: it performs no network access, writes, cache/state creation, lock
  creation or deletion, elevation, or package mutation.
- Checks include, as available: config/environment resolution; pacman and
  `pacman-conf` presence/version; effective package paths and lock path; source
  registry validity; state/cache directory ownership, modes and filesystem
  assumptions; unresolved transaction journal state; read-only lock observations;
  cached artifact/reference consistency; managed keyring presence/validity; and
  helper/builder/stager capability availability. It never deletes or repairs
  locks, state, or packages.
- Check entries are `{"id": string, "status": "ok"|"warn"|"error",
  "message": string, "details": object}` (`details` optional). With only
  `ok`/`warn`, `data` is `{"healthy": true, "checks": [...]}` and exit is `0`.
  Any `error` makes the envelope `ok: false` with `error.code: "doctor.findings"`
  (`1`), `data: null`, and the checks in `error.details.checks`. Warnings do not
  make the envelope fail.

### 3.12 `version` and `help`

- `pscku version` and `pscku --version` do not load configuration. JSON data is
  `{"name": "pscku", "version": string}`; human output is one line
  `pscku <version>`.
- Accepted help forms: `pscku help`, `pscku help <command...>` space-separated
  paths (`pscku help source add`, `pscku help aur review`,
  `pscku help cache status`, `pscku help logs status`), canonical dotted
  token form (`pscku help source.add`, `pscku help aur.review`,
  `pscku help cache.verify`, `pscku help logs.show`), group help via
  `pscku source --help`, `pscku aur --help`, `pscku cache --help`,
  `pscku logs --help`, `pscku help source`, `pscku help aur`,
  `pscku help cache`, `pscku help logs`, and per-command
  `pscku <command> --help`/`-h`. `pscku remove --help`/`help remove` shows both
  the ordinary and orphan usage lines. Generates help to stdout and exits `0`
  without loading config. Unknown topic is exit `2` with `usage.unknown_command`;
  extra/invalid topic tokens are exit `2` with `usage.invalid_argument`. JSON
  data is `{"topic": string, "text": string}` where `topic` is the canonical
  dotted command path or group path (or `"pscku"` at the root).

### 3.13 `cache status|verify|prune`

```text
pscku cache status [options]
pscku cache verify [options]
pscku cache prune [--dry-run] [options]
```

- Canonical commands are `cache.status` (read-only zero-write), `cache.verify`
  (read-only zero-write), and `cache.prune` (mutating unless `--dry-run`, which
  is a read-only zero-write preview). Operands are rejected (`usage.invalid_argument`,
  `2`); missing subcommand is `usage.missing_argument` (`2`) with command/
  details `"cache"`; unknown subcommand/help topic is `usage.unknown_command`
  (`2`); inapplicable known flags are `usage.unsupported_flag` (`2`); unknown
  flags are `usage.unknown_flag` (`2`); repeated/conflicting flags are
  `usage.conflict` (`2`). `-h`/`--help` after a valid command path prints help
  and exits `0`, ignoring other flags/unknown options (`cache prune --help
  --bogus` is help, exit `0`); `--version`, the `version` command, and the
  `help` command still fail on unknown options (`--version --bogus`, `version
  --bogus`, `help cache.verify --bogus` keep `usage.unknown_flag`). Dotted
  cache paths are valid `help` topics only: top-level `pscku cache.verify` is
  `usage.unknown_command` while `pscku help cache.verify` works.
- Cache subcommands never load configuration/profiles/registry and never read
  `PSCKU_CONFIG`/`PSCKU_PROFILE`/`PSCKU_OFFLINE`; invalid or missing values are
  irrelevant. All cache commands never modify state, approvals, consents,
  keyrings, or source state; `cache status`/`verify` never read state, and
  `cache prune` (real and `--dry-run`) performs only a bounded read-only
  state-reference snapshot (shared existing state lock if present, released
  before cache scanning). They perform no network/client calls, no elevation,
  no pacman/db.lck/keyring/log access, and never touch `workspaces/`, `git/`,
  `usage.json`, existing lock files (except shared read-only open), or unknown
  cache names. Their fixed limits are not configurable: AUR
  class cap 256 MiB (`268435456`), per-entry combined 8 MiB (`8388608`), entry
  record 16 KiB (`16384`), lifecycle scan 10,000 entries/depth 16, verify read
  budget 1 GiB (`1073741824`), and verify findings cap 256.
- **Root/TTY gates:** `cache prune` including `--dry-run` fails
  `policy.root_execution_denied` (`5`) before any config/path/cache/state read,
  preview scan, lock, prompt, or stdin read. `cache status`/`cache verify` under
  euid 0 require existing root read-only admission of accessed cache paths
  (cache base/root/`v1`, `blobs`, `entries`, `entries/aur-rpc`, `tmp`,
  `quarantine`, `locks`, `.lock`, `workspaces`, `git`, existing lock paths;
  never config/state paths), otherwise denied (`5`) before content reads. Cache
  subcommands do not load config so no config paths are checked by them. Real
  `cache prune` requires interactive stdin+stderr TTYs, `--no-input` absent,
  and prompt environment available; failure before scanning is
  `consent.required` (`5`) with details `operation:"cache.prune"` and a bounded
  reason from `stdin_not_tty`/`stderr_not_tty`/`no_input`/`prompt_unavailable`.
- **Ordering:** usage/help/version/conflict/applicability (`2`) → euid-0 gate
  (`5`; prune root denial precedes operands) → operand rejection (`2`) → real
  prune TTY gate (`5`) → path resolution (`environment.state_unavailable`, `3`)
  → preview/scan/prompt/execution (`io.error`/`cache.corrupt`/`state.corrupt`
  `1`, `environment.permission`/`environment.lock_busy` `3`, `cancelled` `5`).
- **`cache status`:** absent cache success `exists:false`, zero counts, six
  zero areas; present success exit `0` (never `cache.corrupt` for findings,
  never hashes blobs/parses snapshots) with exactly:
  `{"exists":bool,"truncated":bool,"scanned_entries":int,"scan_limit":10000,
  "classes":{"aur_rpc":{"entries","entry_bytes","valid_entries",
  "invalid_entries","referenced_blobs","referenced_blob_bytes","missing_blobs",
  "total_bytes","cap_bytes":268435456,"max_entry_bytes":8388608,"over_cap"}},
  "areas":{"blobs":{"files","bytes"},"entries":{...},"tmp":{...},
  "quarantine":{...},"locks":{...},"other":{...}},"total_files","total_bytes"}`.
  `entries` counts all direct `entries/aur-rpc` entries; `valid_entries` pass
  strict entry metadata validation regardless of blob presence; `entry_bytes`
  sums valid record bytes only; referenced blobs are validated by lstat exact
  `0400` single-link euid ownership only; `missing_blobs` counts absent/invalid
  referenced blobs; `areas` counts unique regular files by device/inode;
  scan limits set `truncated:true` with honest lower bounds. Unsafe cache
  root/known layout fails `environment.permission` (`3`).
- **`cache verify`:** absent success `exists:false, verified:true` zero counts;
  clean success `{"exists","verified":true,"checked_entries","checked_blobs",
  "checked_bytes","scanned_entries"}` where `checked_entries` counts legacy/new
  candidates inspected, `checked_blobs` canonical blobs actually rehashed, and
  `checked_bytes` only their logical bytes. Any finding or scan limit (10,000
  entries/depth 16/1 GiB read) returns `cache.corrupt` (`1`) with details
  `{"incomplete_scan","scanned_entries","scan_limit":10000,"checked_entries",
  "checked_blobs","checked_bytes","findings":[...],"findings_truncated"}` and
  finding objects `{code,path,message,digest?}`; closed codes
  `entry_invalid_json`, `entry_schema`, `entry_key_mismatch`, `entry_bounds`,
  `entry_blob_missing`, `entry_blob_size_mismatch`, `blob_invalid_name`,
  `blob_unsafe`, `blob_digest_mismatch`, `snapshot_invalid_json`,
  `snapshot_schema`, `snapshot_bounds`, `unexpected_entry`, `unsafe_symlink`,
  `layout_unsafe`; paths relative/sanitized/bounded; ordered by path then code;
  capped at 256 with `findings_truncated:true`. Verify validates top-level
  metadata of `workspaces/`, `git/`, `tmp/`, and `quarantine/` (known directory
  list includes them) but does not descend their contents or count them toward
  verify scan limits/findings; status retains bounded full-tree area accounting
  and prune uses closed allowlists/recursion. Verify never reads state and never
  reports unreferenced blobs as findings, never quarantines, and never writes or
  creates locks.
- **`cache prune`:** `--dry-run` uses shared existing cache `.lock`/state
  `locks/state.lock` only if present (never creates), skips state snapshot when
  cache root is absent, no prompt/TTY, predicted summary. Real prune previews
  read-only, then prompts default **No** on stderr
  `Prune pscku cache (temp_files=<n>, quarantine_entries=<n>, corrupt_entries=<n>, orphan_blobs=<n>, evicted_aur_entries=<n>)? [y/N]`;
  only ASCII case-insensitive `y`/`yes` proceeds; decline/empty/EOF/invalid/
  overlong/cancelled fail `cancelled` (`5`) with `operation:"cache.prune"` and a
  bounded reason (`declined`/`empty_input`/`eof`/`invalid_input`/
  `overlong_input`/`context_cancelled`/`plan_changed`) and no changes; `--yes`
  is rejected (`2`). After confirmation, exclusive cache `.lock` (creating a
  missing `.lock` only inside existing private root, never root/parents) plus
  existing shared state lock `O_RDONLY` only if present; read-only state refs
  taken, state lock released before cache scanning/deletion, re-plan under
  exclusive lock; any new/changed item aborts `plan_changed` (`5`) before
  deletion; confirmed absent items skipped; absent cache after confirmation
  returns success `exists:false` zeros creating nothing. Immediately before
  each unlink real prune revalidates leaf identity/type/mode/owner/nlink/size/
  content digest and the allowlist; drift/swap aborts `cancelled`/`plan_changed`
  (unsafe layout `environment.permission`), vanished confirmed items are skipped
  and the summary reports actual removals. Closed allowlists and protections
  follow `cache-offline-v0.3.md` section 8.4/R6: temp only
  `pscku-tmp-<32lowerhex>` (preserve `db.lck`/unknown), production cache
  quarantine `q-<12hex>-<unixnano>-<8hex>` (`cache.Quarantine` emits 8 hex),
  legacy cache `q-<12hex>-<unixnano>-<4hex>`/repair `q-<16hex>`, corrupt
  recognized legacy/new entry metadata/symlinks (not unsafe layout),
  unreferenced non-state-protected canonical `0400` orphan blobs, and LRU AUR
  entry eviction only when live class bytes exceed 256 MiB; legacy/external
  entries and state-protected blobs are never evicted/deleted; online prune
  never touches nonallowlisted/pacman/state/workspaces/git/locks/usage.
  State-reference snapshot incomplete errors carry observed `scanned_entries`
  plus state scan/read limits. Summary data is exactly
  `{"dry_run":bool,"exists":bool,"summary":{"temp_files","temp_bytes",
  "quarantine_entries","quarantine_bytes","corrupt_entries",
  "corrupt_entry_bytes","orphan_blobs","orphan_blob_bytes",
  "evicted_aur_entries","evicted_aur_entry_bytes","evicted_aur_blob_bytes",
  "protected_blobs","remaining_aur_entries","remaining_aur_bytes",
  "remaining_aur_over_cap"}}` (predicted for dry-run, actual for real), with
  `protected_blobs` counting only state-protection-only skipped candidate
  digests. Bounded scan/re-plan inability fails `cache.corrupt` (`1`) with
  `{"operation":"cache.prune","incomplete_scan":true,"scanned_entries":int,
  "scan_limit":10000,"read_limit":1073741824}` before deletion; corrupt state/
  source state `state.corrupt` (`1`); unsafe state/cache paths/locks
  `environment.permission` (`3`); lock timeout `environment.lock_busy` (`3`);
  deletion/re-plan I/O `io.error` (`1`) with idempotent retry. Human status/
  verify/prune line layouts and exact preview/result field order are in
  `docs/usage.md` and `cache-cli-test-v0.3.md` Section 7.
- **Privacy and lifecycle caveat:** entry metadata, paths, findings, lifecycle
  outputs, and cache/offline/transport errors never contain raw AUR query
  terms/targets/URLs/headers/raw bodies or cached descriptions; normalized
  snapshots contain returned `name`/`pkgbase`/`version`/`description` and for
  `info` queried names may equal returned names (target list inferable). Keys
  hash low-entropy terms and are not cryptographic secrecy against local
  readers who can brute-force candidate terms. Cache data is disposable and
  advisory; `aur review`/`build`/`install` never use it, and `repair
  --cache-maintenance` remains the separate quarantine/usage-recompute path
  that never evicts to the cap.

### 3.14 `logs status|show|purge` (v0.4)

```text
pscku logs status [options]
pscku logs show [options]
pscku logs purge [--dry-run] [options]
pscku help logs
pscku help logs status
pscku help logs show
pscku help logs purge
pscku help logs.status
pscku help logs.show
pscku help logs.purge
```

Normative v0.4 rules for the `logs` group, events, limits, exact JSON/human
templates, layout validation, and error details are owned by
[`logs-cli-v0.4.md`](logs-cli-v0.4.md) (with integration/architecture/test
companions [`logging-integration-v0.4.md`](logging-integration-v0.4.md),
[`logging-architecture-v0.4.md`](logging-architecture-v0.4.md),
[`logging-test-v0.4.md`](logging-test-v0.4.md), and
[`logging-audit-resolutions-v0.4.md`](logging-audit-resolutions-v0.4.md)).
The canonical commands are `logs.status` (read-only metadata-only zero-write),
`logs.show` (read-only zero-write strict-schema reader), and `logs.purge`
(mutating; `--dry-run` is a read-only zero-write preview). All three take no
operands; every operand is `usage.invalid_argument` (`2`) after the euid gate.
`pscku logs` without a subcommand is `usage.missing_argument` (`2`) with
`command:"logs"` and parser details
`{"command":"logs","argument_index":<n>}` (`2` for bare `pscku logs`). Unknown
subcommands (including `logs prune`), unknown flags, repeated single-occurrence
options, boolean `=value`, and conflicts follow existing `usage.*` (`2`) rules.
There are no aliases, `--yes`, `logs tail`/`follow`, file/path operands, or
config/profile/offline/root/source options.

- **Help/version:** root help lists the `logs` group after `cache` and before
  `repair`; group help (`pscku logs --help`, `pscku logs -h`, `pscku help logs`)
  has topic `logs`, usage
  `pscku logs <status|show|purge> [options] [--] [operands...]`, subcommand
  summaries, only presentation flags at group level, and no `--dry-run` at group
  level. Command help topics `logs.status` (`pscku logs status [options]`,
  read-only), `logs.show` (`pscku logs show [options]`, read-only), and
  `logs.purge` (`pscku logs purge [--dry-run] [options]`, mutating; advertises
  `--dry-run` and default-No confirmation, never `--yes`) are reachable via
  space/dotted `help` forms and `--help`/`-h`. Once a valid path is known,
  help wins over other flags (`pscku logs purge --help --bogus` is help, exit
  `0`); unknown group/subcommand still fails first (`pscku logs bogus --help`
  is `usage.unknown_command`). `--version`/`version`/`help` still fail on
  unknown options (`usage.unknown_flag`, `2`). Help/version never load config,
  read environment paths, or access the logs directory.
- **Options and applicability:** all three accept only `-h`/`--help`,
  `--version`, `--json`, `--color <auto|always|never>`, `--no-color`,
  `--quiet`, `--verbose`, and `--no-input`. `--dry-run` is accepted only by
  `logs.purge`; any known inapplicable flag (`--dry-run` on status/show,
  `--yes`, `--config`, `--no-config`, `--profile`, `--offline`, `--root`,
  `--source`, `--plan-digest`, source/AUR/repair flags, and `--kind
  pacman-repo`) is `usage.unsupported_flag` (`2`) through applicability (not a
  pre-config `policy.source_unsupported`), matching `cache.*` parity for
  `--kind pacman-repo`; unknown options are `usage.unknown_flag` (`2`).
  `--no-input` is a no-op on `logs status`/`show`/`purge --dry-run` and fails
  real `logs purge` with `consent.required` (`5`, reason `no_input`) before
  scanning/prompt/stdin. `--json` emits one envelope on stdout; real purge
  preview/prompt remain on stderr. `--quiet` never suppresses requested data,
  errors, warnings, or the purge prompt; `--verbose` adds bounded stderr detail
  only.
- **Validation order and euid-0 refusal:** pure argv/help/version/applicability
  errors (`2`) → euid-0 gate (`policy.root_execution_denied`, `5`) for every
  executed `logs.*` including `logs purge --dry-run`, before environment
  resolution, path stat/open/readdir, scanning, locking, prompting, or stdin →
  operand rejection (`2`) → real-purge TTY/consent gate (`consent.required`,
  `5`, checked in reason order `stdin_not_tty`, `stderr_not_tty`, `no_input`,
  `prompt_unavailable`) → path resolution (`environment.state_unavailable`, `3`,
  reason `logs_unavailable`) → layout/scan/preview/prompt/execution.
  `policy.root_execution_denied` details are exactly
  `{"command":"logs.status"|"logs.show"|"logs.purge"}` with no paths/content.
  `logs` never loads configuration/profiles/registry/state content and never
  reads `PSCKU_CONFIG`/`PSCKU_PROFILE`/`PSCKU_OFFLINE`; invalid/missing values are
  irrelevant. No `logs` command performs network I/O, elevation, package
  operations, subprocess execution, or structured log/audit emission (so no
  self-created records after purge).
- **Single path root, layout, and locks:** commands access only
  `paths.Resolve().LogsDir` (`<state>/pscku/logs`, default
  `$HOME/.local/state/pscku/logs`) and, for safety checks, its ancestors (via
  `lstat`; no sibling state/approvals/consents/keyrings/source-state/audit/pins/
  ops/locks under `<state>/pscku/v1`, cache, workspaces, config, or registry).
  Existing ancestors must be real non-symlink directories; non-pscku ancestors
  reject non-sticky group/world-write bits; if present `<state>/pscku` and
  `LogsDir` must be euid-owned real `0700` directories with no special bits; a
  missing component means logs are absent (`exists:false`, no creation), and any
  unsafe/error layout fails `environment.permission` (`3`, reason
  `logs_dir_unsafe`) without repair. Recognized names are exactly active
  `pscku.log`/`pscku-audit.log`, canonical rotations
  `pscku.log.<N>`/`pscku-audit.log.<N>` with `N` matching
  `^[1-9][0-9]{0,17}$` (`.999` and other positive 1–18 digit suffixes are
  canonical; `.0`, `.01`, `.0001`, compressed names, and all other entries are
  unknown and preserved untouched/counted only), and persistent lock sidecars
  `pscku.log.lock`/`pscku-audit.log.lock` (never read as log or unlinked).
  Recognized entries must be regular euid-owned exact-`0600` single-link files
  with no special bits, accessed via an opened read-only `LogsDir` dirfd with
  dirfd-relative `O_NOFOLLOW|O_CLOEXEC` (content opens add `O_NONBLOCK`);
  unsafe recognized entries fail `environment.permission` (`3`, reason
  `entry_unsafe` or `lock_unsafe`) before content read/prompt/unlink.
  Enumeration is streaming and bounded to `MaxScanEntries = 1024` examined
  entries (at most 1025 raw dirents to detect overflow). Fixed nonconfigurable
  limits: `MaxScanEntries=1024`, `MaxShowRecords=512`,
  `MaxShowBytes=8388608` (8 MiB), `MaxRecordBytes=16384` (16 KiB),
  `PurgeMaxRevalidateBytes=67108864` (64 MiB for preview and independently for
  under-lock revalidation; total invocation read/hash `<=128 MiB`, any single
  leaf `>64 MiB` rejected), and `LockWait=2000` ms aggregate real-purge lock
  wait; status byte sums saturate at `9007199254740992` (`2^53`). No config key
  or option changes any limit.
- **`logs status`:** metadata-only, zero-write, no content opens/hashing/parsing,
  no locks, and never returns `logs.corrupt` for content findings or scan
  truncation. On scan overflow it succeeds with `truncated:true` and honest
  lower-bound counts over the first 1024 sorted names. Exact success JSON
  `data`: `{"exists":bool,"truncated":bool,"scanned_entries":int,
  "scan_limit":1024,"unknown_entries":int,"streams":{"operational":
  {"active_exists","active_bytes","rotated_files","rotated_bytes",
  "total_bytes","lock_exists"},"audit":{...same...}}}`; absent returns
  `exists:false` with all counts/booleans false/zero. Human output is
  `No pscku logs found.\n` when absent, otherwise the four fixed
  present/Operational/Audit/Unknown-lines template in `logs-cli-v0.4.md` §5.1.
- **`logs show`:** deterministic order operational then audit; within each
  stream canonical rotations in descending numeric suffix order then active base
  file last; lines ascending from `1`. Recognized log files only (never lock
  sidecars/unknown entries). Every line is strict-schema validated (UTF-8/no BOM,
  controls/bidi, compact JSON object/no duplicate keys/no trailing data, closed
  common/event keys per the 21-event catalog including the additive
  `error_code` allowlist extension on `transaction.*`/`build.*`, field
  rules/lengths/numbers, at most 16 event attributes, line `<= MaxRecordBytes`).
  First invalid record fails closed `ok:false`, `data:null`, `logs.corrupt`
  (exit `1`) with no previously accepted records/partial output and exact record details
  `{"operation":"logs.show","stream":"operational"|"audit",
  "file":"<recognized canonical basename>","line":<1-based>,"reason":"<closed
  reason>"}`; closed reasons are `record_too_large`,
  `unterminated_record`, `blank_line`, `invalid_utf8`, `control_character`,
  `invalid_json`, `duplicate_key`, `not_object`, `trailing_data`,
  `missing_field`, `unknown_field`, `wrong_type`, `invalid_value`,
  `field_too_large`, and `too_many_attributes`. Directory scan overflow fails
  `logs.corrupt` with directory-level null details reason `scan_limit` (same
  shape for `logs.purge`). No raw rejected lines/content/paths are emitted.
  Success `data` shape:
  `{"exists":bool,"truncated":bool,"scanned_entries":int,"scan_limit":1024,
  "max_records":512,"max_bytes":8388608,"returned_records":int,
  "returned_bytes":int,"unknown_entries":int,"records":[{"stream","file",
  "line","record":{...}}]}`. At 512 returned records the scan stops immediately
  without reading/validating record 513; byte limit counts raw source line
  bytes including `\n` with only one bounded `MaxRecordBytes+1` lookahead and
  total source read `<= MaxShowBytes+MaxRecordBytes+1`; truncation is success
  with `truncated:true` and corruption beyond the stop point is undetected
  (documented limitation). Human output is `No pscku logs found.\n` absent,
  `No log records.\n` present-empty, otherwise one structural line per record
  `<stream> <file>:<line> <ts> <level> <event>[ <event-field>=<json-value>]...`
  with compact JSON escaping (no HTML escaping, controls/bidi escaped) and a
  truncation line when truncated; `logs show` performs no semantic redaction or
  re-sanitization of schema-valid values and never emits rejected raw content.
  Absent-directory data returns `exists:false`, zero counts, `records:[]`.
- **`logs purge --dry-run`:** zero-write/no-prompt/no-lock/no creation; validates
  layout/scan (overflow fails `logs.corrupt` `scan_limit`), plans all recognized
  active+canonical-rotation leaves for both streams regardless of JSONL content
  (purge never parses record content; layout-valid corrupt JSONL is purgeable),
  metadata-validates lock sidecars only, and hashes each planned leaf's snapshot
  bytes with SHA-256 within the 64 MiB preview budget (over-limit fails
  `logs.corrupt` reason `revalidate_limit` with directory-level null details
  before output). Returns `dry_run:true` predicted summary with
  `vanished_files:0`, `vanished_bytes:0`, `locks_created:0`; absent returns
  `exists:false`, all summary integers `0`. Human mode prints only the result
  summary.
- **Real `logs purge`:** gates/order above; requires interactive stdin+stderr
  TTYs, `--no-input` absent, prompt environment available, default **No**
  prompt on stderr after an aggregate preview (no log content/paths/package
  names/host details; prompt uses counts only). Decline/empty/EOF/invalid/
  overlong input fails `cancelled` (`5`) with operation `logs.purge` and reasons
  `declined`/`empty_input`/`eof`/`invalid_input`/`overlong_input`; preview or
  prompt I/O failure is `io.error` (`1`); no filesystem changes on refusal.
  After confirmation: re-check `LogsDir`/preview `(dev,ino)` (absent
  handling; replaced/changed → `cancelled` reason `plan_changed` with zero
  unlink/lock creation; unsafe → `environment.permission`); acquire both stream
  locks through the validated `LogsDir` dirfd in fixed order **operational then
  audit**, creating missing sidecars only here with `O_CREAT|O_EXCL|O_NOFOLLOW|
  O_CLOEXEC` + `fchmod(0600)` + `fstat` verification (created count `0..2`
  feeds `locks_created`; created sidecars persist forever and are never
  unlinked). Both acquisitions share one aggregate `LockWait=2000` ms deadline;
  context cancellation wins (`cancelled`/`context_cancelled`); timeout is
  `environment.lock_busy` (`3`, details
  `{"operation":"logs.purge","reason":"lock_busy","wait_ms":<effective>}`);
  unsafe/fake/replaced lock is `environment.permission` (`lock_unsafe`);
  acquired locks release in reverse order (audit then operational) on failure.
  Under both locks revalidate dir identity, re-scan within the scan bound and compare
  the plan before the first unlink (new recognized file or changed planned leaf
  identity/type/mode/owner/nlink/size → `cancelled`/`plan_changed` with zero
  unlink; confirmed absent planned leaf skipped/counted vanished), then per leaf
  immediately before unlink revalidate metadata/identity and stream SHA-256 over
  exactly snapshot bytes within the independent 64 MiB under-lock budget
  (exhaustion → `cancelled`/`plan_changed`), and unlink only the validated
  canonical leaf basename via dirfd-relative `unlinkat` (no truncation/rewrite/
  rename; lock sidecars/unknown/unplanned entries untouched); fsync the
  `LogsDir` dirfd after unlink(s) (fsync error → `io.error`, stop further
  unlinks, never success). Increment actual counts/bytes only on successful
  unlink; partial progress after the first unlink is never reported as success
  and retry is idempotent. Success `data` shape:
  `{"dry_run":bool,"exists":bool,"summary":{"operational_files",
  "operational_bytes","audit_files","audit_bytes","total_files","total_bytes",
  "vanished_files","vanished_bytes","unknown_entries_preserved",
  "locks_created"}}`; absent/directory vanished before any unlink returns
  `exists:false` with all summary integers `0`. Human stdout is the fixed
  `Logs purge (dry_run=<bool>, exists=<bool>)` + ten summary lines template in
  `logs-cli-v0.4.md` §5.3.5; `--json` writes only the single envelope.
- **Error mapping summary:** `logs.corrupt` is an additive runtime code (family
  `runtime`, exit `1`) returned only by `logs.show`/`logs.purge` with the exact
  record-level or directory/budget-level details above; `logs.status` never
  returns it. `environment.permission` (`3`) reasons are `logs_dir_unsafe`,
  `entry_unsafe`, `lock_unsafe`; `environment.state_unavailable` (`3`) reason
  `logs_unavailable`; `io.error` (`1`) details `{"operation":<op>}`;
  `cancelled` (`5`) reasons `context_cancelled` (all commands) or
  `plan_changed`/prompt-input reasons (purge only); `consent.required` (`5`)
  reasons above. Details never contain raw log content, decoded field values,
  secrets, absolute paths, environment dumps, or causes. Human errors use the
  existing concise stderr format; `--json` failure writes one failure envelope
  with `warnings:[]` and `data:null`.


## 4. Options

### 4.1 Common options

| Option | Value | Applicability | Behavior |
| --- | --- | --- | --- |
| `-h`, `--help` | none | All | Help for selected root/group/command path or command via `--help`/`-h`; accepts group help (`source --help`, `aur --help`) and `help` forms in Section 3.12; wins over validation once path valid; no config load; exit `0`. |
| `--version` | none | All | Version output; no config load; exit `0`. |
| `--json` | none | All | One `pscku.output.v1` envelope on stdout; disables color/progress/pager; does not imply `--yes`, `--no-input`, or `--offline`. |
| `--color <auto\|always\|never>` | enum | All | Controls ANSI color for human output. Explicit CLI value overrides config/profile, `NO_COLOR`, and TTY detection. Config/profile `ui.color` (`always`/`never`) overrides `NO_COLOR`; `auto` honors non-empty `NO_COLOR`, `TERM=dumb`, and per-stream TTY detection. `--json` is always uncolored. |
| `--no-color` | none | All | Equivalent to `--color=never`. A conflicting explicit `--color=always` is `usage.conflict`. |
| `--quiet` | none | All operational commands | Sets presentation verbosity to `quiet` (overrides `ui.verbosity`); suppresses non-essential human progress, headers, and chatter. Never suppresses requested data, errors, warnings/security warnings, required mutation results, or changes JSON fields/schema. Conflicts with `--verbose`. |
| `--verbose` | none | All | Sets presentation verbosity to `verbose` (overrides `ui.verbosity`); extra diagnostics on stderr only; never changes JSON stdout, never dumps env/config/secrets. Conflicts with `--quiet`. |
| `--no-input` | none | All operational commands | Disables every prompt, including confirmation, provider choice, AUR review, and elevation prompt forwarding, even on a TTY. Does not imply consent. Real package mutations with `--no-input` fail closed with `policy.unattended_unsupported` (`5`) before elevation. |
| `--config <path>` | path | Operational commands except `source`/`cache`/`logs`; ignored without loading by help/version | Uses only this config file (and its includes). No `~`, env, glob, or URI expansion; `-` is rejected. Mutually exclusive with `--no-config`. Rejected by `cache` and `logs` subcommands as `usage.unsupported_flag` (`2`) without config reads. |
| `--no-config` | none | Same as `--config`; rejected by `source`, `cache`, and `logs` | Disables config discovery, `PSCKU_CONFIG`, `PSCKU_PROFILE`, profiles, and managed external-source registry for this invocation. Mutually exclusive with `--config`/`--profile`. |
| `--profile <name>` | `^[a-z0-9][a-z0-9_-]{0,31}$` | Same as `--config`; rejected by `source`, `cache`, and `logs` | Selects a profile per the config contract; unknown profile is `config.profile_unknown` (`3`). Mutually exclusive with `--no-config`. |
| `--offline` | none | `search`, `info`, `upgradeable`, `list`, `doctor`, `aur search`, `aur info`, `aur review`, `aur build`, `aur install`, `remove --orphans` (real refused at step 7/8), and `install`/`remove`/`upgrade` with `--dry-run`; rejected by `source`, `cache`, and `logs` | No network attempts. Real package mutations are refused with `offline.refused` (`3`) before network/elevation; external metadata and AUR `search`/`info` use verified cached metadata only (AUR offline replay is read-only zero-write with `offline:true, stale:true`; missing/corrupt cached AUR metadata fails `offline.metadata_unavailable`, `3`); stale/missing cached metadata blocks new plans requiring fresh data. No silent stale override exists in v1; official sync-DB preview staleness is warned explicitly (Section 6.4). `cache` subcommands reject `--offline` (`usage.unsupported_flag`, `2`), never read `network.offline`/`PSCKU_OFFLINE`, and perform no network I/O. |
| `--root <path>` | absolute existing directory | `search`, `info`, `list`, `upgradeable`, `doctor`, and `install`/`remove`/`upgrade` with `--dry-run`; **rejected with `--orphans`** (`usage.unsupported_flag`, `2`, step 4) | Unprivileged read-only alternate package root. Uses consistent `--root`-aware pacman-conf/query resolution; canonical root plus DBPath/CacheDir/db.lck/hook paths are included in plan context/digest. Never forwarded to the helper; real mutations fail `policy.root_override_denied` (`5`); non-host-root plans cannot authorize mutation. Unsupported commands (including all `aur` commands) reject it as `usage.unsupported_flag` (`2`). |

`source` subcommands reject `--config`, `--no-config`, `--profile`, `--offline`,
`--root`, `--source`, `--dry-run`, `--yes`, and `--plan-digest` with
`usage.unsupported_flag` (except where a specific confirmation/error rule above
applies to `source remove`); `--quiet`/`--verbose` are accepted common
presentation flags. All `cache` subcommands accept the common presentation/
help/version flags (`-h`/`--help`, `--version`, `--json`, `--color`,
`--no-color`, `--quiet`, `--verbose`, `--no-input`); `--dry-run` is accepted
only by `cache prune` (rejected on `cache status`/`cache verify`); they reject
`--offline`, `--config`, `--no-config`, `--profile`, `--root`, `--source`,
`--yes`, `--plan-digest`, and other operation flags with `usage.unsupported_flag`
(`2`) and never load config/profile/offline env. `--no-input` is accepted as a
no-op for read-only `cache status`/`verify`/`cache prune --dry-run` and fails
real `cache prune` with `consent.required` (`5`). `--kind pacman-repo` on any
`cache` subcommand is `usage.unsupported_flag` (`2`) through applicability, not
a pre-config policy error.
All `logs` subcommands follow the same applicability shape with canonical
commands in Section 3.14 and [`logs-cli-v0.4.md`](logs-cli-v0.4.md): they accept
only the common presentation/help/version flags plus `--dry-run` on
`logs purge` (rejected on `logs status`/`logs show`), reject `--offline`,
`--config`, `--no-config`, `--profile`, `--root`, `--source`, `--yes`,
`--plan-digest`, source/AUR/repair flags, and other operation flags with
`usage.unsupported_flag` (`2`) without config/profile/offline reads;
`--no-input` is a no-op for `logs status`/`show`/`purge --dry-run` and fails
real `logs purge` with `consent.required` (`5`, reason `no_input`), and
`--kind pacman-repo` on `logs.*` is `usage.unsupported_flag` (`2`) through
applicability like `cache.*`, not a pre-config `policy.source_unsupported`. `aur search`/`info` accept config/profile/offline;
`aur review`/`build`/`install` accept config/profile/offline (subject to the
offline/confirmation rules above) and reject `--root` and `--source` with
`usage.unsupported_flag`; they never use the AUR metadata cache. `aur install`
always fails closed with `policy.verified_staging_unavailable` (`5`) when
reached. Help/version accept but ignore operational flags and never load config
or access cache. `list` and `doctor` accept `--offline` as a no-op because they
make no network calls.
**v0.5 `remove --orphans` common-option applicability:** `--config`,
`--no-config`, and `--profile` select pscku configuration exactly as ordinary
`remove`; they never select or override the host pacman config, which orphan
preflight/acquisition always reads via strict `pacmanconf.LoadStrict` through
the injected loader (default `/etc/pacman.conf`), with no new environment/CLI
pacman-config path seam. `--offline` (or effective offline mode) refuses real
`remove --orphans` with `offline.refused` (`3`) at validation step 7/8; the
dry-run uses only current read-only local/sync snapshots with no sync refresh
or network and labels staleness from sync-DB mtimes. `--root` combined with
`--orphans` is always `usage.unsupported_flag` (`2`, command `"remove"`, option
`"--root"`) at step 4 before euid/config/alternate DB access; raw host config
`RootDir` must be empty or exactly `/` (aliases such as `//`, `/.`, `/./`, and
`/tmp/..` are rejected); any other value or a resolved root that is not host
`/` fails `policy.root_override_denied` (`5`) before any query. `--yes` only skips
pscku's own default-No preview confirmation and never maps to `pacman
--noconfirm` or answers pacman/`HoldPkg` prompts. `--plan-digest` compares the
resolved orphan plan digest (also on dry-run/no-op) and mismatches fail
`plan.stale` (`5`, `plan_digest_mismatch`). `--no-input`/non-TTY real orphan
mutations fail `policy.unattended_unsupported` (`5`) at step 7. Every executed
orphan invocation including `--dry-run` refuses euid `0` at step 6 (Section
6.7), with environment-free error emission.

### 4.2 Local options

| Option | Value | Commands | Behavior |
| --- | --- | --- | --- |
| `--orphans` | none | `remove` only (`remove --orphans` takes zero operands) | v0.5 orphan-sweep mode. Selects exact read-only `-Qii`/`-Slq` acquisition, strict host config/preflight, protected-root planning, and exact sorted target list to the unchanged helper `remove` action. Not on ordinary `remove` targets; repeated `--orphans` is `usage.conflict` (`2`); any operand including after `--` is `usage.invalid_argument` (`2`, details `{"command":"remove","option":"--orphans","argument_index":<first operand index>}`) at step 9. `--recursive`/`--no-save` remain `usage.unknown_flag`. Every executed invocation including `--dry-run` refuses euid 0; `--root` with `--orphans` is `usage.unsupported_flag` at step 4. |
| `--include-foreign` | none | `remove --orphans` only | Explicitly permits candidate removal of foreign packages (literal name absent from configured sync names); default is protected. Valid only with `--orphans`; without it on `remove` is `usage.missing_argument` (`2`, `missing:"--orphans"`) at step 5; repeated is `usage.conflict` (`2`). Emits fixed warning `remove.include_foreign` (`--include-foreign allows removal of foreign packages`) and never overrides fail-closed zero-repo/empty-sync handling. |
| `--include-optional` | none | `remove --orphans` only | Explicitly permits candidate removal of optional dependencies (matching installed `optdepends`); default is protected. Valid only with `--orphans`; without it on `remove` is `usage.missing_argument` (`2`, `missing:"--orphans"`) at step 5; repeated is `usage.conflict` (`2`). Emits fixed warning `remove.include_optional` (`--include-optional allows removal of optional dependencies`); all satisfiers are handled conservatively. |
| `--keep <pkg>` | package name, repeatable | `remove --orphans` only | Protects the named installed package(s) for this invocation only (no durable requested/keep store). Valid only with `--orphans`; duplicate values are allowed and deduplicated only after each validates. Separate-form value beginning with `-` is parser `usage.missing_argument`. Empty/control values are `usage.invalid_argument`: empty and ASCII/NUL controls (C0/DEL) are rejected by parser option-value validation; Unicode control/format characters (categories Cc/Cf, including C1/bidi format controls) and invalid UTF-8 are rejected at validation step 9 for every occurrence before raw caps/dedup. Malformed name is `usage.invalid_target` with details `{"option":"--keep","value_index":<1-based keep occurrence>}`. Step-9 raw bounds: at most 1024 raw occurrences, 64 KiB raw value bytes before dedup, 256 distinct names; violations `usage.invalid_argument` (`2`) with details `{"option":"--keep","reason":"too_many_values"}` or `{"option":"--keep","reason":"value_bytes_exceeded"}`. A missing keep name fails `package.not_found` (`4`, details `{"operation":"remove","targets":[<sorted missing names>]}`). |
| `--dry-run` | none | `install`, `remove`, `upgrade`, `cache prune`, and `logs purge` only | Read-only preview; for package mutations no confirmation prompt, elevation, or package/config/durable-state mutation (including cache/state/journal/approvals); online mode may perform read-only network metadata requests to build an in-memory snapshot, and with `--yes` still produces only a dry-run. For `cache prune --dry-run`: zero-write, no prompt/TTY/stdin read, no lock/dir/state creation, predicted prune summary with `dry_run:true`; rejected on `cache status`/`cache verify` as `usage.unsupported_flag` (`2`). For `logs purge --dry-run`: zero-write, no prompt/TTY/stdin read, no lock/dir/state creation, predicted purge summary with `dry_run:true`; rejected on `logs status`/`logs show` as `usage.unsupported_flag` (`2`). |
| `--yes` | none | `install`, `remove`, `upgrade` (rejected on `logs`, `source`, `cache`, and `aur`) | Suppresses pscku's confirmation prompt only for a fully resolved, revalidated plan on an interactive TTY. Binds to the revalidated resolved plan digest; never maps to `pacman --noconfirm`, never answers pacman prompts, and never bypasses unattended policy, provider choices, review, `HoldPkg`, verification, root/offline policy, or authentication. |
| `--plan-digest <sha256>` | exact `sha256:<64 lowercase hex>` | `install`, `remove`, `upgrade` | Binds execution (or a new dry-run comparison) to a prior preview's exact `plan_digest`. Drift or mismatch fails `plan.stale` (`5`) with no elevation. |
| `--source <auto\|official\|external\|aur>` | enum, default `auto` | `search`, `info` only | Read-only source restriction/order selector. Not a mutating-install selector. On `install`/`remove`/`upgrade`, valid `--source external`/`aur` fails pre-config `policy.source_unsupported` (`5`); valid `--source auto`/`official` fails applicability `usage.unsupported_flag` (`2`); unknown/invalid enum values fail parser `usage.invalid_argument` (`2`), and a missing value fails parser `usage.missing_argument` (`2`). |
| `--kind <manifest>` | enum, default `manifest` | `source add` | Selects the external-source format. Only `manifest` is accepted in v1; `--kind pacman-repo` is recognized-but-unsupported and fails `policy.source_unsupported` (`5`) before config loading/resolution (same pre-config exception bucket as `--source external|aur` on mutations); any other unknown value is `usage.invalid_argument` (`2`). |
| `--fingerprint <hex>` | 40 or 64 hex chars, repeatable | `source add` | Required at least once; trusted full OpenPGP fingerprint(s), normalized uppercase. |
| `--allowed-origin <origin>` | exact `https://host[:port]`, repeatable | `source add` | Optional allowed package origins. |
| `--key-file <path>` | literal path, repeatable | `source add` | Explicitly imports public key material into pscku's managed per-source keyring at `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/`; fingerprints must match configured `--fingerprint` values. |
| `--commit <full-sha>` | 40 or 64 lowercase hex | `aur review`, `aur build` | Selects an exact commit object; abbreviated refs/branches are rejected. |
| `--allow-network` | none | `aur build` | Requests network for this build only; requires explicit interactive TTY confirmation (default no) and is refused noninteractively/with `--no-input`. |
| `--checkpoint`, `--quarantine`, `--release-pins`, `--cache-maintenance` | none | `repair` | Idempotent pscku-owned recovery actions defined in Section 3.10; `--cache-maintenance` acquires the exclusive cache-maintenance lock and touches only pscku-owned cache temp/orphans/usage/quarantine/corrupt entries (legacy+new AUR), protecting valid AUR-entry/source-state blobs and never evicting to cap. |
| `--acknowledge-operation <operation-id>` | `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` | `repair` | Explicit acknowledgment of an unresolved operation; malformed id is `usage.invalid_argument` (`2`), missing operation is `state.operation_not_found` (`4`). |
| `--resolution <no-change-verified\|partial-accepted\|administrator-will-repair>` | enum | `repair` with `--acknowledge-operation` | Evidence/resolution recorded with the acknowledgment; never rewrites prior events. |

Removed/deferred options/selectors: `--aur`, `--no-aur`, `--recursive`,
`--no-save`, any hook-review flag/command, any GUI/askpass/elevation selector
(`PSCKU_ELEVATE`, `PSCKU_DESKTOP_OVERRIDE`), and any silent stale override
(`--allow-stale`). No arbitrary `pacman`/`makepkg` options are accepted.
`--include-foreign`, `--include-optional`, and `--keep` are **no longer
deferred**: in v0.5 they are accepted only with `remove --orphans` (Section 3.4)
and remain `usage.unsupported_flag` elsewhere; on `remove` without `--orphans`
the step-5 dependency error `usage.missing_argument` (`missing:"--orphans"`)
precedes `Unsupported`. `--recursive` and `--no-save` remain non-options and
supplying them to `remove`/`remove --orphans` (or any command) deterministically
fails `usage.unknown_flag` (`2`) before config loading or planner input
construction; no such planner options are generated.

### 4.3 Placement and conflicts

- Common and local options may be placed before or after the command path and
  before `--`; applicability is checked against the final command.
- Conflicts (exit `2`, `usage.conflict`): `--config` + `--no-config`; `--profile` +
  `--no-config`; `--quiet` + `--verbose`; `--no-color` + `--color=always`;
  repeated single-value options; and any value option given twice. `--source` on
  a mutating command is not a conflict; it follows the deterministic
  `policy.source_unsupported`/`usage.unsupported_flag` rules in Section 4.2.
- `--json` + `--color=...` is not a conflict; JSON output is always uncolored.
- `--dry-run` + `--yes` is allowed; `--yes` has no effect on a dry-run.
  `--dry-run` + `--plan-digest` is allowed and compares the newly resolved dry-run
  digest against the supplied value (`plan.stale` on mismatch, no elevation).
- `--yes` + `--no-input` is syntactically allowed but any real package mutation
  with `--no-input` fails `policy.unattended_unsupported` (`5`) before elevation;
  the pair is never a supported unattended mutation mode. Neither implies the
  other.
- Offline/root/unattended restrictions are precondition/policy failures
  (`3`/`5`), not usage conflicts, because the option is meaningful for that
  command.
- **v0.5 orphan placement/conflicts:** `--include-foreign`, `--include-optional`,
  and repeatable `--keep` may appear only with `remove --orphans`; without
  `--orphans` on `remove`, step 5 yields `usage.missing_argument`
  (`missing:"--orphans"`). Duplicate `--keep` values are allowed (validated then
  deduplicated); repeating `--orphans`, `--include-foreign`, or
  `--include-optional` is `usage.conflict` (`2`). `--orphans` takes no operands,
  so `remove --orphans -- <anything>` still fails `usage.invalid_argument` at
  step 9. `--orphans` with `--dry-run`, `--yes`, `--plan-digest`, `--offline`,
  or config/profile flags is syntactically allowed and follows the step 6-12
  gates; `--root` with `--orphans` is always `usage.unsupported_flag` (`2`,
  option `"--root"`) at step 4, while `--root` + ordinary `remove --dry-run`
  remains unchanged. `--keep` separate-form values beginning with `-` use the
  existing parser `usage.missing_argument` (use `--keep=<value>` only if the
  value itself is a valid name; otherwise it is rejected at step 9).
- `logs` commands have no `--yes`/unattended purge mode. `--dry-run` + `--yes`
  on `logs purge` is rejected because `--yes` is `usage.unsupported_flag` (`2`);
  repeated/conflicting common options follow existing `usage.conflict` (`2`).

## 5. Argument validation and option-injection rules

### 5.1 Accepted values

| Item | Rule |
| --- | --- |
| Package name | 1-255 ASCII bytes, matching `^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$`; never starts with `.` or `-`. Exact case is preserved. |
| Official repo qualification | Optional single `repo/` prefix on official targets; `repo` matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` and must exist in resolved pacman repositories; `local` is not a sync target. |
| Install version constraint | Optional `>=`, `<=`, `=`, `>`, or `<` after the name followed by a non-empty ASCII version token (`[A-Za-z0-9@._+~:-]{1,255}`); longest operator first; no whitespace or extra operator. Not accepted by `info`, `remove`, or `aur` commands. |
| Search term | 1-16 terms, each 1-256 bytes valid UTF-8, no NUL/control characters, not empty, not starting with `-` or `.`, and not bare `-`. Terms are literal data; regex/ERE syntax is never interpreted. AUR-eligible searches require each query term to be at least 2 bytes/chars; otherwise `usage.invalid_argument` (`2`). |
| Source id | `^[a-z0-9][a-z0-9_-]{0,31}$`; reserved names rejected; not a path component supplied by untrusted content. |
| Fingerprint | Exactly 40 or 64 hexadecimal characters, no spaces; normalized to uppercase. |
| Origin | Exact HTTPS origin (`https://host` or `https://host:port`) with no path/query/fragment/userinfo; port decimal 1-65535 if present. |
| Source location | Loader grammar (<=4096 bytes). Remote: absolute `https://` URL with host + non-root file path, no userinfo/query/fragment/backslash/control/encoded separators or dot segments, no empty/`.`/`..` segments, no trailing `/`; <=2048 bytes. Local: clean absolute non-root directory path with no NUL/control/backslash/trailing `/`/empty/`.`/`..` components. Plain HTTP, other schemes, and `file://` URLs are rejected. |
| Key file path | Literal path, bounded 4096 bytes, no NUL/control, no `-`, no `~`/env/glob expansion; must resolve to a regular non-symlinked public key file. |
| Config path | Literal path (relative to startup cwd allowed); no tilde/env/glob expansion; `-`, URL, empty, NUL, and non-regular final target are rejected. |
| Root path | Absolute existing directory; no NUL/control; canonicalized before display/use; `-` rejected. Under euid 0, the alternate root and all resolved package paths must be root-owned, not group/world-writable, and not symlinks on every existing component; missing descendants are admitted only under already-admitted ancestors. |
| Operation id | 1-128 ASCII bytes matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`; random opaque safe filename (no path separators/leading dot/hyphen); not derived from package names. Used only by `repair --acknowledge-operation`. |
| Plan digest | Exact canonical string `sha256:` followed by 64 lowercase hexadecimal characters; must match a dry-run `data.plan_digest` exactly. |
| AUR commit | Exact full 40- or 64-lowercase-hex commit SHA; abbreviated refs and branch names rejected. |
| Orphan `--keep` value | Must match the package-name grammar; empty or control-containing values are `usage.invalid_argument` (`2`) — empty and NUL/ASCII C0/DEL controls at parser option validation; Unicode Cc/Cf control/format characters and invalid UTF-8 at validation step 9 for every occurrence before caps/dedup. Malformed names are `usage.invalid_target` (`2`, details `{"option":"--keep","value_index":<1-based keep occurrence>}`). Duplicate values validate individually then deduplicate; raw caps at step 9 are 1024 occurrences, 65536 raw value bytes before dedup, and 256 distinct names (`usage.invalid_argument` reasons `too_many_values`/`value_bytes_exceeded`), never truncated. |
| Orphan operands | `remove --orphans` accepts zero operands; any operand including after `--` is `usage.invalid_argument` (`2`, details `{"command":"remove","option":"--orphans","argument_index":<first operand index>}`) at step 9. |
| Limits | At most 256 package targets or 16 search terms per invocation; total operand bytes bounded to 64 KiB; remote source locations bounded to 2048 bytes and all source locations/paths bounded to 4096 bytes (loader-mirrored). Exceeding a limit is a usage error, never truncation. |

All validation failures use exit `2` with `usage.invalid_argument`,
`usage.invalid_target`, or another applicable specific usage code; `details.field`
identifies the offending argument when useful. Error messages identify the field,
index, and rule without echoing unbounded untrusted text or credentials.

### 5.2 Option injection and child execution

- Operands that begin with `-` or `.`, a bare `-`, empty operands, whitespace,
  semicolons, shell metacharacters outside the allowed grammar, paths, URLs, and
  `..` segments are rejected even after `--`. `--` terminates pscku option parsing;
  it does not make an invalid target valid.
- No shell is used anywhere. Every child process is executed with a separate argv
  slice, not `sh -c`, `sudo sh`, or a command string.
- Internal `pacman`/`pacman-conf` invocations add `--` before targets, use fixed
  supported flags only, set a fixed C locale for parsing (`LC_ALL=C`/`LANG=C`), and
  force `--color never` for captured output. No arbitrary `pacman`, `makepkg`, or
  `git` options are accepted from pscku users.
- The privileged helper is fixed at `/usr/lib/pscku/pscku-helper`, root-owned,
  non-setuid (`0755`), and is the only privileged pscku executable. It validates
  the closed request grammar again; it never accepts caller-supplied
  `--root`/`--dbpath`/`--config`/`--hookdir`/`--gpgdir`/`--cachedir`/`--logfile`
  overrides, raw flags, paths, URLs, `-U`, `--noconfirm`, environment overrides,
  or package-file paths. See Section 9.2 for the exact action set.
- `pscku` never uses user-configurable helper paths, never invokes direct
  `sudo pacman`/`doas pacman`/`pkexec pacman`, never uses `sudo -E`, `-i`, `-s`,
  or shell fallbacks, never constructs a chain of elevation backends, and never
  selects helper/elevator paths from `PATH`, `PSCKU_ELEVATE`,
  `PSCKU_DESKTOP_OVERRIDE`, `SUDO_ASKPASS`, or `ASKPASS`.
- Target count, length, and path validation occurs before any planning,
  network, elevation, lock, or state operation. Search terms are passed as
  literal fixed strings (escaped/filtered as needed for the backend); user ERE
  syntax is never exposed to official search.
- **v0.5 orphan execution:** `remove --orphans` validates keep names/raw caps and
  zero-operand rules at step 9, then acquires strictly read-only inputs via the
  exact argv vectors `pacman -Qii --color never` and then
  `pacman -Slq --color never` on the single injected runner (production bounded
  `LimitedExecRunner`: fixed `/usr/bin/pacman`, cwd `/`, stdin `nil`, env only
  `LC_ALL=C`/`LANG=C`, no shell/pipe/operands/`--`/refresh/config/root/dbpath
  overrides). No arbitrary `pacman` option or `-` stdin target is generated;
  the unchanged helper `remove` action receives only the exact sorted final
  names with `--`. There is no new helper action/request field and no production
  config-path override seam.

## 6. Source selection, offline behavior, and source-specific gates

### 6.1 Effective source eligibility

1. Read-only effective class order comes from `sources.order` in config (default
   `["official", "external", "aur"]`, strictly an exact permutation of those
   three tokens), with official repositories ordered by resolved `pacman.conf`
   order and enabled external sources ordered by registry order. `--no-config`
   disables external sources. `sources.order` only influences read-only
   `search`/`info`; it never enables automatic install fallback or AUR/external
   mutation.
2. `--source auto` uses that order for read-only `search`/`info`; `--source
   official`, `external`, or `aur` restricts resolution to that class and does not
   silently fall through to another class.
3. AUR is never silently substituted for a binary candidate and is never selected
   by `install`/`remove`/`upgrade`. `install`/`remove`/`upgrade` resolve official
   repositories only; any explicit non-official selection attempt for a mutation
   fails `policy.source_unsupported` (`5`). AUR work is exclusively explicit via
   `pscku aur ...`.
4. No source substitution is silent. Shadows, enabled/disabled choices, rejected
   invalid sources, version deltas, and stale metadata are reported as warnings or
   plan fields.
5. `--offline` allows only cached verified metadata/artifacts for read-only
   operations; missing/stale data blocks new plans and is never a network attempt
   or silent stale override.

### 6.2 External source gate, trust, and metadata limits

External sources are read-only catalogs in v1. `search`, `info`, and read-only
source inspection are available; external package installation is not part of
the v1 CLI and any attempt to plan/install from an external source fails closed
(see below) before consent or elevation.

- **Registry admission:** `$XDG_CONFIG_HOME/pscku/sources.json` conforms to the
  strict `pscku.sources.v1` schema in Section 3.8. Unsigned or local
  no-fingerprint sources are explicitly rejected by a narrower v1 policy; only
  `--kind manifest` is accepted in v1 and it requires configured full
  fingerprints, including for local sources. `--kind pacman-repo` is
  recognized-but-unsupported and fails `policy.source_unsupported` (`5`) before
  config loading/resolution (any other unknown `--kind` value is
  `usage.invalid_argument`, `2`); a registry entry with `kind` `pacman-repo` (or
  any value other than `manifest`) fails closed with `policy.source_unsupported`
  (`5`) at load until a verified adapter contract exists.
- **Key material:** explicit public-key import happens only through
  `source add --key-file` into the pscku-managed per-source keyring under
  `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/`; no keys are fetched from keyservers or
  auto-imported during verification. Fingerprints in the keyring and registry
  must match exactly.
- **Manifest verification:** detached OpenPGP signature verification uses the
  fixed absolute `/usr/bin/gpg` executable (never PATH lookup) with a sanitized
  environment, a private per-source homedir containing only managed public
  keyring/config, `--status-fd` machine parsing, and no inherited user
  `gpg.conf`, `GNUPGHOME`, `GPG_AGENT_INFO`, SSH/GPG agent sockets, or arbitrary
  agent environment. Verification is over the exact raw `manifest.json` bytes
  before JSON parsing. Parsing requires a valid signature from an expected full
  fingerprint and fails closed on expiry, revocation, disabled/unknown key,
  missing/invalid signature, malformed/truncated status output, or clock-skew
  conditions. Schema, signature, origin, revision/rollback, size/package-count
  limits from the registry, and all-or-nothing validation are enforced; failures
  contribute no candidates and report a structured error/warning without silent
  fallback.
- **No dependency metadata in manifest v1:** external signed manifests carry
  identity and artifact verification data only and lack dependency/provides/
  conflict metadata. `search`/`info` and a `--dry-run` may list verified metadata
  as read-only catalog information, but any external package resolution requiring
  dependency metadata must fail closed (clear metadata-unavailable error
  `policy.metadata_unavailable`, `5`, or `policy.verified_staging_unavailable`,
  `5`, where installation would otherwise be reached) until a verified
  pacman-repo adapter contract and/or verified dependency metadata exists. pscku never infers dependencies
  from unverified artifacts or silently extends manifest v1.
- A source whose signature/schema/trust/rollback/revision validation fails
  contributes no candidates and reports a structured error/warning; it never
  causes a silent fallback to AUR or another source.

### 6.3 AUR review and build gate

- AUR operations are explicit: `pscku aur search|info|review|build|install` as
  defined in Section 3.9. `search`/`info` are read-only metadata and never execute
  `PKGBUILD`, `makepkg`, or Bash.
- `aur review` presents every repository file and the complete diff for the exact
  commit and binds typed approval to `pkgbase` + exact commit SHA + per-file
  mode (`100644`/`100755`) + SHA-256 content hashes in a durable
  `pscku.aur.approval.v1` record under `$XDG_STATE_HOME/pscku/v1/approvals/`.
  Any commit/file/rename/delete/symlink/mode change or missing commit invalidates
  approval. Noninteractive runs cannot create approval, and `--yes` cannot satisfy
  review.
- `aur build` requires a valid matching approval and uses the fixed `bwrap`
  sandbox; network is off by default and `--allow-network` requires explicit
  interactive TTY confirmation recorded as `AUR_BUILD_NETWORK` consent;
  `install_after_build = true` is rejected. `aur.build.backend` is a closed
  schema enum `bwrap|nspawn|podman` (default `bwrap`); `aur.build.network`
  (default `false`; effective `true` rejected `policy.refused`, `5`) and
  `aur.build.install_after_build` (default `false`; effective `true` rejected
  `policy.install_after_build_unsupported`, `5`) are recognized closed-schema
  keys, not unknown-key config errors. Invalid enum/type/unknown config keys fail
  in the config error family (`config.enum`/`config.type`/`config.unknown_key`, exit `3`);
  schema-valid non-`bwrap` values `nspawn`/`podman` are recognized but
  unsupported in v1 and fail `sandbox.unavailable` (`3`) before build.
  `--allow-network` per-invocation TTY consent is the only way to enable a
  network build in v1.
  Build/check dependencies must already be present in the fixed
  administrator-provisioned rootfs; unmet dependencies fail `build.failed` (`1`)
  with canonical `planner.build.dependency_unmet` diagnostic details and are
  never auto-installed.
- `aur install` is a separate explicit step that fails closed in v1 with
  `policy.verified_staging_unavailable` (`5`) until root-side staged verification
  exists. No `makepkg --install`/`--syncdeps` or privileged build path is used.
- AUR/external/local package-file installation is blocked in v1; the root-owned
  hook-policy enforcement required for such packages is deferred (Section 6.6).

### 6.4 Offline, staleness, and dry-run boundary

- **Offline mutations:** `--offline` (or effective `network.offline = true`/
  `PSCKU_OFFLINE=true`) refuses every real package mutation (`install`, `remove`,
  `upgrade`) with `offline.refused` (`3`) before network, plan execution, or
  elevation. `aur install` fails `policy.verified_staging_unavailable` (`5`).
  AUR build/review needing network for a missing commit fails closed.
- **Freshness labeling:** cached metadata is labeled offline/stale with
  `offline`, `stale`, `fetched_at` (UTC RFC 3339 or null), `revision` (source
  revision integer/string or null; AUR metadata always `null`), and
  `age_seconds` (integer or null). Age is computed from local successful fetch/
  verification time; clock rollback or unknown age is treated as stale/unknown,
  never fresh. AUR cache entries reused online within the fixed 300 s TTL are
  `offline:false, stale:false`; AUR offline replay is `offline:true,
  stale:true` (TTL irrelevant, `age_seconds:null` on rollback); AUR online
  transport-only fallback to a valid stale entry is `offline:false,
  stale:true` with old `fetched_at` and no rewrite/touch. Multi-term search/
  multi-batch info aggregate the oldest used `fetched_at`, mark stale on
  offline/any fallback/any rollback, and report `age_seconds:null` if any used
  snapshot rolled back.
- **No stale override:** v1 has no `--allow-stale`, config stale bypass, or silent
  stale override. Stale or missing cached metadata beyond registry limits blocks
  any new plan/install/upgrade resolution (and external/AUR build) that requires
  fresh data rather than authorizing it; missing offline artifacts/commits/
  metadata fail with `offline.metadata_unavailable` (`3`) or `source.unavailable`
  (`3`). Verified cached read-only results may be shown only with explicit
  offline/stale labels. **v0.3 AUR offline replay exception:** `aur search`/
  `info --offline` and explicit `--source aur --offline` replay valid cached
  AUR snapshots read-only with zero network/client calls and zero cache/state/
  lock writes, and still fail `offline.metadata_unavailable` (`3`, details
  `operation` and `offline:true`, no terms/targets) on a missing/corrupt entry;
  auto offline search contributes valid cached AUR items/freshness or skips AUR
  with warning `source.unavailable` on miss/corruption, and auto offline info
  preserves unresolved-target `offline.metadata_unavailable` details/warnings.
  Unsafe cache layout remains `environment.permission` (`3`). `aur review`/
  `build` never use cached metadata and still fail offline `source.unavailable`.
- **Cache commands ignore config/offline env:** `cache status`, `cache verify`,
  and `cache prune` never load configuration/profiles/registry and never read
  `PSCKU_CONFIG`/`PSCKU_PROFILE`/`PSCKU_OFFLINE`; invalid/missing values are
  irrelevant, and `--offline`/config/profile/root/source flags are rejected
  (`usage.unsupported_flag`, `2`) before any config access. All cache commands
  never modify state; `cache status`/`verify` never read state, and
  `cache prune` (real and `--dry-run`) performs only a bounded read-only
  state-reference snapshot (shared existing state lock if present, released
  before cache scanning).
- **Official sync databases:** pscku never refreshes sync databases for
  `install` or standalone refresh. `upgrade --dry-run`, `upgradeable`, and
  read-only queries explicitly use existing cached sync databases and report
  stale age warnings/labels (a visible condition, not a silent fresh claim);
  `upgrade` real execution is full `-Syu` and is refused offline. Missing sync
  databases required for a new plan fail closed; there is no silent stale
  override.
- **Dry-run boundary:** `--dry-run` performs no package/config/durable-state
  mutation and no elevation. In online mode the CLI may perform read-only network
  metadata requests to build an in-memory snapshot (for example verifying a
  manifest or checking read-only metadata), but it must not write cache, state,
  journal, or approvals and must not mutate the package system. The
  planner's `resolve` stage itself remains pure and deterministic; these
  read-only transport steps belong to the CLI/intake boundary. See Section 14.
- `--dry-run` never prompts or creates approvals. A blocked preview returns
  `ok: false`/`data: null` with structured diagnostics in `error.details`; it does
  not return a success envelope with a blocked `data.plan`.
- **v0.5 `remove --orphans` offline/staleness:** orphan planning performs no
  network access and never refreshes sync databases. Real `remove --orphans`
  offline (CLI `--offline`, effective `network.offline`, or `PSCKU_OFFLINE`)
  fails `offline.refused` (`3`) at step 7/8 before snapshot/helper/elevation.
  `--dry-run` uses only the current read-only local/sync DB snapshot, with
  per-configured-repository `freshness` entries in configured order
  (`fetched_at` UTC from a valid positive sync-DB mtime or `null` only when
  mtime is missing/unknown/invalid, `revision:null`, `age_seconds` from app
  `Now` or `null` when mtime is missing/unknown/invalid or `now < mtime`, and
  `stale = effectiveOffline || unknown/invalid mtime || clock rollback
  (now < mtime) || age_seconds > 24h`; on clock rollback `fetched_at` remains
  the UTC mtime, `age_seconds` is `null`, and `stale` is `true`); any stale
  entry emits `metadata.stale`
  with message `using existing sync databases; orphan classification may be
  stale; refresh is never automatic`, advisory only. Dry-run fails closed if
  foreign status cannot be determined: zero configured repositories fail
  `source.unavailable` (`3`, `sync_repository_missing`), and configured repos
  with empty/invalid `-Slq` output fail `source.unavailable` (`3`,
  `sync_db_unavailable`); `--include-foreign` never overrides these failures and
  never turns them into all-foreign/all-removable success. Missing/unsafe
  local dir or sync DB inputs, missing configured repo DB, and preflight
  permission errors fail closed with the exact mappings in Section 8.2.2;
  clean-stderr malformed query output maps `policy.refused` (`5`,
  `installed_metadata_invalid`); no sync refresh, `pacman -Sy`, or network
  fallback is attempted.

### 6.5 Search and info semantics

- **Official search:** search terms are literal data passed as separate argv
  elements; pscku escapes/filters so terms are matched as fixed strings, not user
  EREs. Multiple terms are ANDed across official package name/description
  matching; no regex/ERE syntax is exposed in v1. No matches returns exit `0` with
  empty `items`.
- **External search/info:** verified metadata entries are searched with the same
  literal AND semantics; invalid/unverified sources contribute nothing. Same-source
  exact-architecture and `any` entries are distinct output entries (same
  deterministic ordering as Section 3.1/3.2) and are never silently collapsed;
  package resolution prefers the exact target architecture over `any` within that
  source.
- **AUR search:** each query term is validated (minimum 2 characters/bytes,
  1-16 terms, valid UTF-8, no controls, not leading `-`/`.`; 2..256 bytes) before
  cache/network I/O and each supplied term position has a canonical per-term
  SHA-256 cache key/snapshot; duplicate supplied terms share one cache key, but
  live search calls the AUR RPC v5 client for each supplied term position
  preserving duplicates/order while cache reads/writes/touches occur at most
  once per unique cache key; pscku intersects per-term normalized snapshots in
  memory by package name to preserve AND semantics and sorts deterministically.
  Online reuse of a valid entry is allowed only when `age_seconds < 300` and no
  clock rollback; a miss/expired/rollback cache key fetches the live AUR RPC v5
  request and commits only successful non-empty normalized snapshots (`1..500`
  items). Empty results, HTTP/RPC/API/parse/schema/TLS/result-limit errors, and
  transport failures are never cached. A transport-only failure (DNS/connect/
  refused/reset/unreachable/timeout/EOF/body-read before JSON) with an existing
  valid stale entry falls back (`offline:false, stale:true`, old `fetched_at`,
  no rewrite/touch); non-transport failures never fall back and fail the whole
  command, never returning partial results or stale entries. In auto mode,
  upstream AUR query failures become warnings/skips, but cache commit/touch
  errors, `cache.limit`, unsafe cache root/layout (`environment.permission`),
  and context cancellation are fatal whole-command errors; offline auto search
  skips missing/corrupt cache with warning `source.unavailable`, and offline
  auto info preserves unresolved-target `offline.metadata_unavailable` details. RPC results are
  bounded: a search/result cap of 500 items and the server's `Too many package
  results.` error fail closed with `usage.invalid_argument` (`2`, hint to narrow
  the query) or `upstream.failed` (`1`) for transport/response-bound failures;
  responses are never silently truncated. `Query arg too small.` maps to
  `usage.invalid_argument` (`2`), `Incorrect field specified.` (if a future
  validated `by` is exposed) maps to `usage.invalid_argument` (`2`),
  404/plain-text/transport/malformed responses map to `upstream.failed` (`1`),
  and empty exact info results map to `package.not_found` (`4`). Online commit publishes blobs before entries under the exclusive maintenance
  lock; if a pre-existing corrupt blob occupies the same digest path, commit
  may quarantine only that blob under the strict per-blob lock before
  replacement with the newly verified bytes. Ordinary read/offline/status/
  verify/dry-run paths never quarantine or write, and `aur review`/`build`/
  `install` never read/use this cache. AUR RPC/metadata cache is never
  approval. Under euid 0 online AUR metadata runs
  no-cache-write (read-only lookup/fresh reuse or live fetch only; no cache/
  state/lock/temp creation and no commit/touch). Cached snapshots store only
  returned normalized `name`/`pkgbase`/`version`/`description`; entry metadata,
  paths, findings, and cache/offline/transport errors never echo raw request
  terms/targets/URLs/headers/raw bodies (for `info`, queried names may equal
  returned names so the target list can be inferred).
- **Info batching:** `info`/`aur info` deduplicate exact targets, sort
  bytewise, and canonically partition AUR exact lookups into ordered batches of
  at most 100 names and <=4000 encoded query bytes including the fixed 13-byte
  `/rpc/v5/info?` prefix (a single valid name always makes progress); each
  canonical batch has one cache key/snapshot independent of operand order or
  duplicates, while wire requests may be sub-split without changing keys or
  resolution units. All batches are fetched and resolved in memory across batch
  snapshots before any commit or touch; commits occur only after every
  requested target resolves (no negative/partial/empty caching). Online TTL/
  touch/refresh/transport-fallback/no-fallback-on-non-transport rules match AUR
  search; cached snapshots resolve missing/ambiguous targets with the same
  `package.not_found` (`4`)/`choice.required` (`5`) mappings. Batch failure is
  `upstream.failed` (`1`); every requested name must resolve or the whole
  command fails `package.not_found` (`4`). Offline replays valid cached batch
  snapshots read-only zero-write or fails `offline.metadata_unavailable` (`3`).

### 6.6 Hook policy v1

- pscku v1 installs official-repository packages only and **preserves host pacman
  hook/scriptlet configuration** (`HookDir`, pacman.conf settings, `NoUpgrade`,
  `NoExtract`) via the fixed helper's normal pacman invocation. pscku never uses
  `--dbonly`/`--noscriptlet`/other hook bypasses and never reimplements hook
  execution.
- There are **no hook review commands, options, or config keys in v1**.
  `hooks-policy.md` review/allowlist/deny modes are deferred; unrelated config
  keys are rejected as unknown.
- AUR/external/local package-file installation remains blocked in v1 until future
  root-owned hook-policy enforcement exists inside the privileged boundary (along
  with verified staging). pscku never claims such installs are hook-reviewed.
- Completed mutation results include `manual_effect_flags` using the fixed token
  set `"hooks"`, `"scriptlets"`, `".pacnew"`, `"reboot"` for effects that pacman
  may have performed or that require manual verification. Hook/scriptlet success
  is never inferred from pacman exit `0`; exit `0` only reports pacman's exit and
  pscku records manual/unverified effects honestly.
- Dry-run previews are advisory: `pacman --print`/planner previews do not execute
  hooks/scriptlets and cannot prove actual post-transaction hook effects.

### 6.7 Root invocation rules

- If pscku is invoked with `euid 0`, the root-execution gate runs before config
  loading, operand processing, network access, or any user config/state/cache/log
  access, and refuses side-effect-free: mutating/build/state/config-writing
  commands (`install`, `remove`, `upgrade` without `--dry-run`,
  `aur review`/`build`/`install`, `repair`,
  `source add`/`remove`/`enable`/`disable`, and `cache prune` including
  `--dry-run`) fail immediately with `policy.root_execution_denied` (`5`). Cache
  prune root refusal occurs before any config/path/cache/state read, preview
  scan, lock, prompt, or stdin read (even operands are not processed first). The
  helper is the only root pscku component and is never used to orchestrate root
  builds.
- Root read-only invocations (`search`, `info`, `upgradeable`, `list`, `doctor`,
  `source list`, `aur search`, `aur info`, `cache status`, `cache verify`,
  `version`, `help`, and `install`/`remove`/`upgrade --dry-run`) are allowed
  only when every existing path component (including `/`) of every accessed
  path is root-owned, not group/world-writable, and not a symlink, and when no
  user config/state/cache/log path is read or written. A missing descendant is
  admitted only when every existing ancestor passes that check (a non-root user
  cannot create the missing component). The accessed path set is operation-
  specific: `cache status`/`cache verify` check only existing cache paths
  (cache base/root/`v1`, `blobs`, `entries`, `entries/aur-rpc`, `tmp`,
  `quarantine`, `locks`, `.lock`, `workspaces`, `git`, and existing lock paths
  under `locks/`; never config/state paths) while AUR metadata admission also
  checks cache paths the AUR class accesses plus config paths when config is
  loaded (never state paths). Root invocation ignores `$HOME`/user XDG-derived
  user config, state, cache, and logs; it never reads a user's registry/keyring
  or writes user logs/state/approvals. If a requested read-only operation would
  require a user-owned, group/world-writable, or symlinked path (for example a
  user `$XDG_CONFIG_HOME` registry/config, a user cache path, or `--config` not
  root-owned), it refuses with `policy.root_execution_denied` (`5`) rather than
  adopting it. These read-only root admission checks/refusals are
  side-effect-free and occur before reading file contents or any user state.
  `version`/`help` never load config or access paths.
- **euid-0 `logs.*` refusal (v0.4):** every executed `logs` command
  (`logs status`, `logs show`, `logs purge`, including `logs purge --dry-run`)
  fails closed `policy.root_execution_denied` (`5`) with details
  `{"command":"logs.status"|"logs.show"|"logs.purge"}` before environment path
  resolution, `LookupEnv`, `lstat`/open/readdir, scanning, locking, prompting,
  or stdin reads. `logs` never uses root read-only path admission, has no
  root-owned logs path, and root never reads/writes/inspects user logs; help and
  version short-circuits resolved by the parser (`pscku logs --help`,
  `pscku logs status --help`, `pscku help logs.status`, `--version`) still exit
  `0` with no path/config access. Usage/applicability errors (`2`) precede the
  gate; `logs` operand rejection (`2`) follows it (Section 3.14;
  [`logs-cli-v0.4.md`](logs-cli-v0.4.md) §2.3/§6). Root invocation also never
  constructs a structured-logging session (logging integration is disabled when
  euid is 0).
- **euid-0 AUR no-cache-write mode:** online AUR metadata commands under euid 0
  (after root read-only admission) may perform a read-only cache lookup reusing
  a valid fresh entry and may fetch live data on a miss/expired/rollback entry
  and return fresh data, but MUST NOT create any cache/state/lock directory,
  lock file, temp file, entry, blob, touch, or commit; transport-only fallback
  to a valid stale entry is allowed read-only. Content corruption is a
  miss/refetch; unsafe layout is `environment.permission` (`3`). Offline AUR
  replay under euid 0 stays zero-write read-only like non-root.
- Root invocation never creates caches/locks/logs/state; the only root-owned
  pscku audit record is the helper audit sink written by the helper itself
  (`/var/log/pscku/helper-audit.jsonl`, Section 9.2). The root helper never reads
  user config, source registry, keyring, state, cache, or logs.
- **Orphan-only euid-0 supersession (v0.5):** for `remove --orphans` **only**,
  every executed invocation — including `--dry-run`, a zero-candidate no-op, and
  invocations that will later fail post-syntax operand validation — refuses euid
  `0` at validation step 6 with `policy.root_execution_denied` (exit `5`) and
  details exactly `{"command":"remove"}`. This occurs before environment lookup
  (the emitter MUST be environment-free, performing no `LookupEnv` such as
  `NO_COLOR`/`TERM`), path resolution/stat, config load, runner/pacman
  invocation, prompt, or stdin read. Root read-only path admission is never used
  for orphan mode and root creates no logger or state/log/lock artifact; help/
  version short-circuits still exit `0` before this gate. This explicitly
  supersedes prior root read-only admission wording for `remove --dry-run` when
  `--orphans` is present; ordinary commands retain their prior euid rules.

### 6.8 `--root` semantics and plan context

- `--root <path>` selects an unprivileged **read-only alternate package root**.
  It is allowed only for read-only commands and `--dry-run` (Section 4.1). The
  canonical absolute root path is resolved once and passed consistently to
  read-only `pacman-conf` and pacman query/preview invocations using their root
  option semantics (same root flags for both; no hand-built path joins).
- The canonical root, resolved `DBPath`, `CacheDir`, `db.lck` path, hook
  directories, effective config fingerprint, installed snapshot identity, source
  snapshot/revision, and policy identity are included in the plan context and
  `plan_digest`. A plan computed against a different root/db/cache/lock/hook
  identity cannot match or authorize a host-root mutation.
- `--root` is never forwarded to the privileged helper. Real mutations with
  `--root` fail `policy.root_override_denied` (`5`) before elevation; any
  non-host-root plan can never authorize mutation even if a digest matches. Under
  euid 0, the alternate root must be root-owned and satisfy Section 6.7.
- **Orphan-mode `--root` and alternate-root denial (v0.5):** `--root <path>`
  combined with `--orphans` is always pure applicability `usage.unsupported_flag`
  (exit `2`) at validation step 4, before euid/config/alternate DB access, with
  details `{"command":"remove","option":"--root",...}` (valid root value required;
  parser syntax/duplicate errors are earlier). It never reads an alternate
  DB/config and is never forwarded to the helper, for both dry-run and real
  execution. After config resolution, raw host config `RootDir` must be empty
  or exactly `/` (aliases such as `//`, `/.`, `/./`, and `/tmp/..` are
  rejected); if it is anything else, or the adapted resolved root is not host
  `/` (including root identity not `HOST`, `RootPath != "/"`, or
  `AllowsHostMutation != true`), fail `policy.root_override_denied` (exit `5`)
  with details exactly
  `{"operation":"remove","reason":"alternate_root_unsupported"}` before any
  query; `DBPath` must be absolute and clean. Ordinary `remove --dry-run --root`
  retains its existing behavior.

## 7. Streams, human output, and JSON envelope

### 7.1 Stream rules

- `stdout`: requested data, plans, lists, help/version output, or one JSON
  envelope. It never contains prompts, progress, spinners, ANSI color when
  disabled, warnings, or child output.
- `stderr`: human errors, warnings, prompts, progress/status on interactive
  stderr, verbose diagnostics, and bounded child diagnostics. `--verbose` adds
  detail only here.
- **Mutating helper/child stdio mapping:** pscku `stdout` remains reserved for
  requested human data or the single JSON envelope. For a real mutating helper
  execution, the helper inherits pscku's stdin TTY as pacman's stdin and pscku's
  stderr TTY as pacman's stderr; pacman's stdout is redirected to pscku's stderr
  and never appears on pscku stdout. The helper closes unrelated inherited file
  descriptors and exposes only the TTY streams pacman needs (`stdin`/`stderr`);
  both stdin and stderr must be TTYs for a real mutation. In `--json` mode on a
  TTY, stdout still receives only the final single envelope while prompts and
  pacman output remain on stderr.
- `--json` emits exactly one UTF-8 JSON object with a trailing newline per
  invocation. The document is assembled before writing; child output never
  interleaves with it. Progress and pager are disabled and color is always off in
  JSON mode. `--json` does not change the TTY prompt rules.
- **Color precedence:** `--json` forces no color. Otherwise explicit CLI
  `--color`/`--no-color` overrides everything. Without CLI color flags, effective
  config/profile `ui.color` applies: `always` forces color for human output even
  when `NO_COLOR` is non-empty or output is not a TTY (except `--json`); `never`
  disables color; `auto` honors per-stream TTY detection, non-empty `NO_COLOR`,
  and `TERM=dumb`. Thus config/profile `ui.color=always` may override `NO_COLOR`,
  and explicit CLI overrides config/profile and `NO_COLOR`.
- **Quiet/verbosity:** `--quiet` and `--verbose` override effective
  config/profile `ui.verbosity` (`quiet`/`normal`/`verbose`, default `normal`).
  `--quiet` suppresses non-essential progress, headers, pager, and human chatter
  on stderr; it never suppresses requested data, errors, security warnings,
  mutation results, or changes the JSON envelope/schema. Progress/animation is
  only for interactive stderr and never in `--json`, `--quiet`, or `TERM=dumb`.
- Human output is line-oriented and not a stable machine API. Scripts must use
  `--json` and exit codes, not tables or prose.
- **v0.5 orphan-mode streams:** human dry-run preview writes stdout; human real
  non-empty preview writes stderr before prompt; JSON real execution still writes
  preview and prompt to stderr while stdout receives only the final JSON envelope.
  Dry-run and no-op never prompt. Real no-op writes its exact two-line text as
  requested output (human stdout) with no prompt. Warning stderr lines use exact
  format `pscku: warning: <message> [<code>]` (Section 7.4).

### 7.2 JSON envelope

Every JSON response has this shape:

Success:

```json
{
  "schema": "pscku.output.v1",
  "ok": true,
  "command": "search",
  "data": {},
  "error": null,
  "warnings": []
}
```

Failure:

```json
{
  "schema": "pscku.output.v1",
  "ok": false,
  "command": "install",
  "data": null,
  "error": {
    "code": "policy.unattended_unsupported",
    "message": "non-interactive package mutations are not supported in v1",
    "details": {
      "operation": "install",
      "reason": "a controlling interactive TTY is required and --no-input/non-TTY is refused before elevation"
    }
  },
  "warnings": []
}
```

Rules:

- `schema` is exactly `"pscku.output.v1"`. `command` is the canonical command path
  with dots (`search`, `info`, `install`, `remove`, `upgrade`, `upgradeable`,
  `list`, `source.add`, `source.list`, `source.remove`, `source.enable`,
  `source.disable`, `aur.search`, `aur.info`, `aur.review`, `aur.build`,
  `aur.install`, `cache.status`, `cache.verify`, `cache.prune`, `logs.status`,
  `logs.show`, `logs.purge`, `repair`, `doctor`, `version`, `help`; group name
  `logs` (or `cache`) for the missing-subcommand parser error), or `null` only
  for an error before command resolution. `ok` is a JSON boolean.
- On success, `error` is `null` and `data` is the command-specific object from
  Section 3. On failure, `data` is `null`, `error` is non-null, and `error` has
  exactly the required fields `code` (stable dot-namespaced string), `message`
  (concise English), and `details` (JSON object, possibly empty). `error.details`
  never contains secrets, credentials, raw environment, or unbounded child output.
- **Blocked previews/mutations:** a blocked plan (including a blocked `--dry-run`)
  returns `ok: false`, `data: null`, and `error.details` containing at least
  `operation`, `plan_status: "BLOCKED"` (when a plan was produced), and a bounded
  `diagnostics` array of canonical `Diagnostic` objects exactly as defined in
  Section 7.3 (`severity`, `code`, `stage` lowercase enum, `message`, optional
  `subject`, `details`, optional `hint`, optional `retryable`), plus the primary
  error code/message. The blocked plan is never returned as a successful
  `data.plan`.
- `warnings` is an array of `{"code": string, "message": string}` objects,
  including on failures when warnings were produced. Warnings never change exit
  status or `ok`.
- Field names are lowercase `snake_case`; versions are strings; counts and byte
  sizes are integers; booleans are booleans; timestamps, when present, are UTC
  RFC 3339. No ANSI, localized labels, humanized sizes, or nondeterministic
  ordering is used in data.
- Additive optional fields within `pscku.output.v1` are allowed with
  documentation; renaming/removing/retyping fields or changing semantics requires
  a new schema identifier. Human output has no compatibility guarantee.

### 7.3 Common data objects

- `SourceRef`: `{"kind": "official"|"external"|"aur", "id": string}` (`id` is the
  official repository name, external source id, or `"aur"`).
- `DataFreshness`: `{"source": SourceRef, "offline": boolean, "stale": boolean,
  "fetched_at": string|null, "revision": integer|string|null,
  "age_seconds": integer|null}`. Commands that return cached/offline/stale
  metadata (`search`, `info`, `upgradeable`, `upgrade --dry-run`, and AUR
  search/info cache views) include a `freshness` array; stale/missing data that
  would authorize a new plan is an error instead of a result. AUR success emits
  exactly one entry with `source:{"kind":"aur","id":"aur"}` and
  `revision:null`; online fresh/fetch success is `offline:false, stale:false`,
  online transport fallback `offline:false, stale:true`, offline replay
  `offline:true, stale:true`, and clock rollback never fresh with
  `age_seconds:null`; multi-term/multi-batch AUR freshness aggregates oldest
  `fetched_at`, stale if any offline/fallback/rollback, and age `null` if any
  rollback.
- `cache status` data: exact `exists`, `truncated`, `scanned_entries`,
  `scan_limit:10000`, `classes.aur_rpc` (`entries`, `entry_bytes`,
  `valid_entries`, `invalid_entries`, `referenced_blobs`,
  `referenced_blob_bytes`, `missing_blobs`, `total_bytes`, `cap_bytes:
  268435456`, `max_entry_bytes:8388608`, `over_cap`), six `areas` objects
  (`files`,`bytes`), `total_files`, `total_bytes`. `cache verify` data:
  `exists`, `verified`, `checked_entries`, `checked_blobs`, `checked_bytes`
  (canonical blob logical bytes only), `scanned_entries`. `cache prune` data:
  `dry_run`, `exists`, `summary` with the 15 bounded removal/remaining fields
  (see `docs/usage.md` and `cache-cli-test-v0.3.md` Section 5.5); failure
  details shapes are exact and sanitized (no cached content/terms/targets).
- `logs status`/`logs show`/`logs purge` data (v0.4): exact field names, types,
  limits, ordering, and human templates are owned by
  [`logs-cli-v0.4.md`](logs-cli-v0.4.md) Section 5. `logs status` returns
  `exists`, `truncated`, `scanned_entries`, `scan_limit:1024`,
  `unknown_entries`, `streams.operational`/`streams.audit` each with
  `active_exists`, `active_bytes`, `rotated_files`, `rotated_bytes`,
  `total_bytes`, `lock_exists`. `logs show` returns `exists`, `truncated`,
  `scanned_entries`, `scan_limit:1024`, `max_records:512`, `max_bytes:8388608`,
  `returned_records`, `returned_bytes`, `unknown_entries`, and `records` (each
  `{"stream","file","line","record"}` with the closed canonical record payload;
  empty `[]`, never null). `logs purge` returns `dry_run`, `exists`, and
  `summary` with `operational_files`, `operational_bytes`, `audit_files`,
  `audit_bytes`, `total_files`, `total_bytes`, `vanished_files`,
  `vanished_bytes`, `unknown_entries_preserved`, and `locks_created`. Failure
  details for `logs.*` are the exact bounded shapes in Section 8.2 below and
  `logs-cli-v0.4.md` Section 6.
- `Diagnostic`: canonical shared planner/CLI diagnostic object used everywhere
  (`error.details.diagnostics`, warnings/plan details, and planner mapping) with
  exactly:
  `{"severity": "warning"|"error", "code": string,
  "stage": "resolve"|"fetch"|"verify"|"build"|"elevate_install"|
  "record_state"|"all", "message": string, "subject"?: string,
  "details": object, "hint"?: string,
  "retryable"?: "none"|"bounded_idempotent"|"after_replan"}`.
  No `schema` field and no uppercase stage values are emitted; optional fields
  are omitted when absent.
- `SearchItem`: `{"name": string, "version": string, "arch": string,
  "description": string|null, "source": SourceRef}`. Same-source exact-arch and
  `any` entries are distinct entries; ordering is flattened source order,
  package-name bytes, arch bytes, then version bytes.
- `InfoItem`: `{"name": string, "version": string, "arch": string,
  "description": string|null, "source": SourceRef, "installed": boolean,
  "installed_version": string|null}` with the same distinct-entry/ordering rules
  as `SearchItem`.
- `PackageChange` (plan): `{"name", "version", "source": SourceRef|null,
  "action": "install"|"remove"}`. `source` is null only for an installed-package
  removal whose origin is unknown.
- `UpgradeChange` (plan): `{"name", "from_version", "to_version", "source"}`.
- Mutation dry-run `data`:
  `{"dry_run": true, "operation": "install"|"remove"|"upgrade",
  "plan_digest": "sha256:<64 lowercase hex>",
  "requires_confirmation": bool, "requires_review": false,
  "changes": {"install": [PackageChange], "upgrade": [UpgradeChange],
  "remove": [PackageChange]},
  "manual_effect_flags": ["hooks"|"scriptlets"|".pacnew"|"reboot", ...],
  "freshness": [DataFreshness],
  "plan": {...}}` where `plan` is an optional bounded object of `pscku.plan.v1`
  details (status, context digests, groups, stages, diagnostics) that remains
  inside `data` and never conflicts with the envelope's success/failure rules.
  Inside optional `plan` details, all field names, enum values, action/status/
  operation tokens, and stage names use lowercase `snake_case` canonical planner
  serialization (for example status `resolved`/`blocked`, stages `resolve`/
  `fetch`/`verify`/`build`/`elevate_install`/`record_state`/`all`, matching the
  canonical `Diagnostic` enum); no uppercase enum/stage tokens are emitted.
  `dry_run` data is returned only with `ok: true`; blocked previews use
  `ok: false`/`data: null` as in Section 7.2.
- Mutation completed `data`:
  `{"dry_run": false, "operation": "install"|"remove"|"upgrade",
  "completed": true, "changes": {"installed": [{"name", "version",
  "source"}], "upgraded": [{"name", "from_version", "to_version", "source"}],
  "removed": [{"name", "version", "source": SourceRef|null}]},
  "manual_effect_flags": ["hooks"|"scriptlets"|".pacnew"|"reboot", ...]}`.
  `manual_effect_flags` is always present on completed results and never claims
  hooks/scriptlets succeeded merely because pacman exited `0`.
- `AurApproval`: record/content shape used by `aur review`/`aur build` and stored
  as `pscku.aur.approval.v1`:
  `{"schema": "pscku.aur.approval.v1", "pkgbase": string,
  "commit": string, "files": [{"path": string, "mode": "100644"|"100755",
  "sha256": string}], "created_at": string}`. Approval binds pkgbase + exact
  commit + per-file mode and SHA-256 content hash; a mode or content/rename/delete/
  symlink/commit change invalidates it.
- `Source`: all `pscku.sources.v1` fields in `source add/list/enable/disable`
  responses (`id`, `kind`, `location`, `fingerprints`, `allowed_origins`,
  `enabled`, `limits`).
- **v0.5 orphan-mode extension:** both dry-run and completed `remove --orphans`
  data add an optional `orphans` object only for orphan mode (absent on ordinary
  `remove`) with exact fields/types/order, freshness, human preview/no-op, and
  warnings in Section 7.4. Dry-run keeps existing dry-run fields including
  `plan_digest`/`freshness`; completed has no `freshness` and no top-level
  `plan_digest`.

### 7.4 v0.5 orphan-mode output, preview, and warnings

- **Optional `orphans` object:** both dry-run and completed v0.5 `remove
  --orphans` data add an optional `orphans` object only for orphan mode (absent
  on ordinary `remove`). Its shape is exact:

  ```json
  {
    "include_foreign": false,
    "include_optional": false,
    "keep": [],
    "no_op": false,
    "candidates": [
      {
        "name": "lib",
        "version": "1.2.3-1",
        "classification": "seed",
        "reason": "dependency",
        "foreign": false,
        "optional": false,
        "optional_of": [],
        "required_by": []
      }
    ],
    "protected": [
      {
        "name": "app",
        "version": "4.5.6-1",
        "reasons": ["explicit"],
        "required_by": [],
        "optional_of": []
      }
    ]
  }
  ```

  `include_foreign`, `include_optional`, and `no_op` are booleans; `keep` is a
  sorted unique string array; `no_op` is true iff `candidates` is empty;
  `candidates` is sorted by `name` bytewise with exact fields `name`, `version`,
  `classification` in `seed|cascade|cycle`, `reason` always `"dependency"`,
  `foreign` and `optional` booleans, `optional_of` and `required_by` sorted
  unique string arrays; `protected` is sorted by `name` bytewise with exact
  fields `name`, `version`, `reasons` (sorted unique tokens from
  `explicit|foreign|hold|keep|optional|required_by`), `required_by`, and
  `optional_of`. All arrays are non-null (empty `[]`).
- **Dry-run vs completed fields:** dry-run keeps existing `dryRunData` fields
  including `plan_digest` and `freshness`; completed keeps existing
  `completedData` fields with **no `freshness` and no top-level `plan_digest`**.
  Dry-run `freshness` has one entry per configured sync repository in configured
  order: `fetched_at` UTC from a valid positive sync-DB mtime (`null` only when
  mtime is missing/unknown/invalid), `revision` `null`, `age_seconds` from app
  `Now` or `null` when mtime is missing/unknown/invalid or `now < mtime`, and
  `stale = effectiveOffline || unknown/invalid mtime || clock rollback
  (now < mtime) || age_seconds > 24h`; clock rollback keeps `fetched_at` as
  the UTC mtime with `age_seconds:null, stale:true`; any stale entry emits
  `metadata.stale`; nothing is refreshed. Local DB snapshot freshness is not a
  network freshness label.
- **Exact human preview:** non-empty plan (rows in candidate sort order; the
  `protected (<M>):` header is always printed including `protected (0):` with no
  placeholder row when `M == 0`; empty row list fields render `-`; `opt-in:`
  lines only when that opt-in is enabled; `backup:` line for every non-empty plan
  regardless of backup metadata):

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

  `hold exclusions` lists sorted installed dependency-reason packages protected
  by a `HoldPkg` match (`none` when empty). Empty plan exact two-line text (no
  `will remove`, `protected`, hold, opt-in, or backup lines):

  ```text
  remove --orphans plan <plan_digest>
  no orphan candidates; nothing to remove
  ```
- **Warnings (successful orphan outcomes):** fixed order, each at most once,
  with config warnings prepended in their existing order:

  | Order | Code | Exact message |
  | --- | --- | --- |
  | 1 | `metadata.stale` | `using existing sync databases; orphan classification may be stale; refresh is never automatic` |
  | 2 | `remove.include_foreign` | `--include-foreign allows removal of foreign packages` |
  | 3 | `remove.include_optional` | `--include-optional allows removal of optional dependencies` |
  | 4 | `remove.hold_excluded` | `one or more dependency packages matching HoldPkg were protected` |
  | 5 | `remove.backup_files` | `modified backup files may be saved as .pacsave during removal` (only when `no_op` is false; last) |

  Stale, opt-in, and hold warnings may appear on a no-op; `remove.backup_files`
  never appears on a no-op. Warning stderr text is exactly
  `pscku: warning: <message> [<code>]`. Internal `planner.orphan.*` diagnostics
  are never user-facing.

## 8. Exit codes and errors

### 8.1 Exit status table

| Exit | Meaning | Examples |
| --- | --- | --- |
| `0` | Success | Completed operation; empty search/list/upgradeable/doctor-warning result; resolved `--dry-run` plan; help/version; idempotent no-op. |
| `1` | General/runtime failure | Unclassified child/transaction failure, I/O/state/cache corruption (`cache.corrupt`, `state.corrupt`), cache limit (`cache.limit`), log corruption (`logs.corrupt`, v0.4), internal/build/upstream failure, doctor error findings, partial/unknown interrupted transaction. |
| `2` | Command-line usage error | Unknown command/flag (including `--recursive`/`--no-save`), missing/extra operand (including any operand on `remove --orphans`), invalid package/path/digest/value (including `--keep` values/caps), conflicting/unsupported option (including `--root` with `--orphans`), bare no-command in non-TTY. |
| `3` | Environment/precondition/config failure | Invalid config/env (including strict orphan `config.syntax` cases), missing required tool (`environment.missing_tool` including missing fixed pacman/nil orphan runner), unsafe state/cache/log/orphan-preflight permission (`environment.permission`, including `logs_dir_unsafe`/`entry_unsafe`/`lock_unsafe`/`orphan_preflight_permission`), unresolvable logs path (`environment.state_unavailable`, `logs_unavailable`), elevation/sandbox/source/offline metadata unavailable (`offline.metadata_unavailable`, `source.unavailable` including zero-repo/empty-sync/local-sync DB failure), offline-refused real mutation (including `remove --orphans`), lock busy (including `logs` aggregate purge lock timeout with `wait_ms`). |
| `4` | Requested target/resource not found | Missing package (including missing `--keep` names), repository, external source, dependency, review/approval record, AUR commit, or operation id (`state.operation_not_found`). |
| `5` | Refused/policy/consent/review/cancelled | Unattended/non-TTY/`--no-input` mutation (including held removals and `remove --orphans`), unresolved provider choice, missing `--yes`, AUR review required, planner/API-only noninteractive held-removal refusal (`policy.holdpkg`; CLI unattended mutations use `policy.unattended_unsupported`), root override/root execution denial (including euid-0 `cache prune` real/`--dry-run`, every executed `logs.*` command including `logs purge --dry-run`, and every executed `remove --orphans` including `--dry-run`/no-op/post-syntax operands), non-official selection, verified staging unavailable, orphan `policy.refused` blockers (self-dependency/malformed metadata/unknown reason/dependency preservation/caps) and `plan.stale` (digest mismatch/revalidation failure/context drift), unresolved operation, verification failure, user cancellation, duplicate source, source removal unconfirmed, real `cache prune`/`logs purge` non-TTY/`--no-input` (`consent.required`), prune/logs purge decline/EOF/`plan_changed` (`cancelled`). |
| `130` | Interrupted before an unresolved mutation | SIGINT converted to a clean cancellation; shell convention `128 + 2`. An interrupted package mutation that may have changed the host reports `1` (`transaction.partial`/`transaction.unknown`) instead of success. |

Raw child exit statuses (including pacman `1`/`127`, `makepkg`, or elevator
codes) are never passed through as pscku exit codes. If useful, bounded child
status/context is in `error.details`.

### 8.2 Stable error-code families

Every nonzero result has one of these families in JSON and a matching human
diagnostic where practical:

- **Usage (`2`):** `usage.no_command`, `usage.unknown_command`,
  `usage.unknown_flag`, `usage.missing_argument`, `usage.invalid_argument`,
  `usage.invalid_target`, `usage.conflict`, `usage.unsupported_flag`.
- **Config/environment (`3`):** `config.unreadable`, `config.permission`,
  `config.syntax`, `config.duplicate_key`, `config.limit`,
  `config.schema_missing`, `config.schema_unsupported`, `config.unknown_key`,
  `config.type`, `config.enum`, `config.range`, `config.profile_unknown`,
  `config.include_cycle`, `config.include_forbidden_key`, `config.env_value`,
  `environment.unsupported`, `environment.missing_tool`,
  `environment.permission`, `environment.lock_busy`,
  `environment.state_unavailable`, `elevation.unavailable`,
  `sandbox.unavailable`, `offline.refused`, `offline.metadata_unavailable`,
  `source.unavailable`.
- **Not found (`4`):** `package.not_found`, `repository.not_found`,
  `source.not_found`, `review.not_found`, `dependency.unresolved`,
  `state.operation_not_found`.
- **Refused/policy (`5`):** `consent.required`, `choice.required`,
  `review.required`, `verification.failed`, `policy.refused`,
  `policy.holdpkg`, `policy.root_override_denied`,
  `policy.root_execution_denied`, `policy.verified_staging_unavailable`,
  `policy.unattended_unsupported`, `policy.source_unsupported`,
  `policy.metadata_unavailable`, `policy.install_after_build_unsupported`,
  `plan.stale`, `state.unresolved_operation`, `elevation.denied`,
  `helper.rejected`, `source.exists`, `cancelled`.
- **Runtime (`1`):** `runtime.error`, `io.error`, `upstream.failed`,
  `build.failed`, `transaction.failed`, `transaction.partial`,
  `transaction.unknown`, `transaction.interrupted`, `state.corrupt`,
  `cache.corrupt`, `cache.limit`, `logs.corrupt`, `doctor.findings`.
  `cache.corrupt` and `cache.limit` are additive v0.3 codes; `logs.corrupt` is
  the additive v0.4 runtime code (family `runtime`, exit `1`); repair keeps
  `state.corrupt` mapping.
- **Interrupted (`130`):** `interrupted`.

### 8.2.1 v0.4 `logs.*` error and details mapping

`logs.*` uses the same envelope/error families as other commands. All details
are bounded and never contain raw log content, decoded field values, secrets,
absolute host paths, environment dumps, or causes. `logs.status` never returns
`logs.corrupt` (content and scan truncation are never corruption for status).

| Code | Exit | Trigger | Exact `details` |
| --- | --- | --- | --- |
| `usage.unknown_command` | `2` | Unknown top-level/`logs` subcommand or help topic (`logs prune`, `logs bogus`, top-level `logs.status`) | Existing bounded details (hint may suggest spelling). |
| `usage.missing_argument` | `2` | `pscku logs` without subcommand; missing option value | `{"command":"logs","argument_index":<n>}` (`2` for bare `pscku logs`) / existing missing-option shape. |
| `usage.invalid_argument` | `2` | Any operand on `logs.*` (after euid gate); invalid option value; boolean `=value` | Existing bounded details. |
| `usage.unknown_flag` | `2` | Unrecognized option (never echoes `=value`) | Existing bounded details. |
| `usage.conflict` | `2` | Repeated single-occurrence option; `--quiet`+`--verbose`; `--no-color`+`--color=always`; config conflicts | Existing bounded details. |
| `usage.unsupported_flag` | `2` | Any known inapplicable option for `logs.*` (including `--yes`, `--dry-run` on status/show, config/profile/offline/root/source/plan-digest/source/AUR/repair flags, and `--kind pacman-repo`) | Existing bounded details `{"command","option","argument_index"}`. |
| `policy.root_execution_denied` | `5` | Any executed `logs.status`/`logs.show`/`logs.purge` (including `--dry-run`) under euid `0`, before env/path/scan/lock/prompt/stdin | Exactly `{"command":"logs.status"|"logs.show"|"logs.purge"}`. |
| `environment.state_unavailable` | `3` | `LogsDir` cannot be resolved (`StateAvailable` false/empty path) | `{"operation":"logs.status"|"logs.show"|"logs.purge","reason":"logs_unavailable"}`. |
| `environment.permission` | `3` | Unsafe logs directory/ancestor/recognized entry/lock sidecar, unsafe/fake/replaced lock, or unsafe swap/race during open/revalidation | Exactly `{"operation":"logs.status"|"logs.show"|"logs.purge","reason":"logs_dir_unsafe"|"entry_unsafe"|"lock_unsafe"}`. |
| `environment.lock_busy` | `3` | Real purge aggregate lock-wait deadline expiry before both stream locks are acquired | Exactly `{"operation":"logs.purge","reason":"lock_busy","wait_ms":<effective LockWait>}` (`2000` default or injected lower test limit); context cancellation wins. |
| `logs.corrupt` | `1` | `logs.show`: first invalid record in deterministic order or directory scan limit; `logs.purge` (dry-run/real preflight): directory scan limit or preview read-budget exceed/leaf `>64 MiB` (`revalidate_limit`). Never returned by `logs.status`. | Record-level (show only) `{"operation":"logs.show","stream":"operational"|"audit","file":"<recognized canonical basename>","line":<1-based>,"reason":"<record reason>"}`; directory/budget-level `{"operation":"logs.show"|"logs.purge","stream":null,"file":null,"line":0,"reason":"scan_limit"|"revalidate_limit"}`. Record reasons: `record_too_large`, `unterminated_record`, `blank_line`, `invalid_utf8`, `control_character`, `invalid_json`, `duplicate_key`, `not_object`, `trailing_data`, `missing_field`, `unknown_field`, `wrong_type`, `invalid_value`, `field_too_large`, `too_many_attributes`. |
| `io.error` | `1` | Open/read/close/stat/unlink/fsync failure not classified as unsafe/permission; vanished file after enumeration/open/read/close; short read/early EOF before snapshot size; real purge preview/prompt I/O failure or unlink/dir-fsync failure | Exactly `{"operation":"logs.status"|"logs.show"|"logs.purge"}`. Partial purge progress stops further unlinks and is never success. |
| `consent.required` | `5` | Real `logs.purge` without stdin TTY, without stderr TTY, with `--no-input`, or prompt environment unavailable | `{"operation":"logs.purge","reason":"stdin_not_tty"|"stderr_not_tty"|"no_input"|"prompt_unavailable"}` before scan/preview/prompt/stdin. |
| `cancelled` | `5` | Real purge decline/empty/EOF/overlong/invalid input; preflight/execution drift; context cancellation at gates/loops/preview/prompt/execution; `logs.show`/`logs.status` context cancellation | Purge: `{"operation":"logs.purge","reason":"declined"|"empty_input"|"eof"|"invalid_input"|"overlong_input"|"context_cancelled"|"plan_changed"}`; show/status: `{"operation":"logs.show"|"logs.status","reason":"context_cancelled"}`. |


### 8.2.2 v0.5 `remove --orphans` error and details mapping

v0.5 adds no new error-code families or exit statuses. Both new CLI error rows
(`policy.root_execution_denied`, `policy.root_override_denied`) use existing
families with the exact details below. All details are bounded and never
include raw DB dumps, stderr text, environment, secrets, or unbounded names.

| Code | Exit | Trigger | Exact `details` |
| --- | --- | --- | --- |
| `usage.invalid_argument` | `2` | Any operand on `remove --orphans` (including after `--`) at step 9; empty/control-containing `--keep` value (empty/NUL/C0/DEL at parser option validation; Unicode Cc/Cf controls/invalid UTF-8 at step 9 for every occurrence before raw caps/dedup) | Operand: exactly `{"command":"remove","option":"--orphans","argument_index":<first operand index>}`. `--keep` value: bounded option/index details without echoing raw unbounded text. |
| `usage.invalid_target` | `2` | Malformed `--keep` package name | `{"option":"--keep","value_index":<1-based keep occurrence>}`. |
| `usage.invalid_argument` (`--keep` caps) | `2` | More than 1024 raw `--keep` occurrences or more than 256 distinct names after dedup; more than 64 KiB raw value bytes before dedup | `{"option":"--keep","reason":"too_many_values"}` or `{"option":"--keep","reason":"value_bytes_exceeded"}`. |
| `usage.missing_argument` | `2` | `--include-foreign`/`--include-optional`/`--keep` without `--orphans` on `remove` (step 5); `--keep` separate-form value beginning with `-` | Dependency: missing `"--orphans"`; value syntax: existing missing-option-value shape. |
| `usage.unsupported_flag` | `2` | `--root` combined with `--orphans` at applicability step 4 (dry-run and real), valid root value; no env/path/config/alternate DB access; valid `--source auto|official` on any mutation | Command `"remove"`, option `"--root"` for orphan root; existing `{"command","option","argument_index"}` for `--source` (parser syntax/duplicate errors are earlier). |
| `usage.unknown_flag` | `2` | `--recursive` or `--no-save` supplied to ordinary `remove` or `remove --orphans` | Existing bounded unknown-flag shape (never `=value` echo). |
| `policy.root_execution_denied` | `5` | Any executed `remove --orphans` invocation under euid `0`, including `--dry-run`, zero-candidate no-op, and post-syntax-operand cases; environment-free at step 6 before env/path/config/runner/prompt/stdin | Exactly `{"command":"remove"}`. |
| `policy.root_override_denied` | `5` | After config resolution, raw host config `RootDir` not empty or exactly `/` (aliases such as `//`, `/.`, `/./`, `/tmp/..` rejected), or adapted resolved root not host `/` (root identity not `HOST`, `RootPath != "/"`, or `AllowsHostMutation != true`), before any query | Exactly `{"operation":"remove","reason":"alternate_root_unsupported"}`. |
| `config.syntax` | `3` | Strict orphan config (`pacmanconf.LoadStrict`, including bare/joined `ErrStrictSyntax` sentinels): unmatched `Include` globs or duplicate repository section names; non-absolute explicit `DBPath`; empty or missing `Architecture` (no host fallback); invalid/unsupported/over-limit `HoldPkg` patterns (sorted before compile) | Bounded reason and closed allowlisted `field` detail (`config`, `include`, `repositories`, `db_path`, `architecture`, `HoldPkg`; unsafe/overlong omitted; no raw config dump). |
| `config.unreadable` | `3` | Missing/unreadable host pacman config file or loader I/O failure (including nil loader/config) | Reason `pacman_config_unreadable` (bounded operation/reason; no defaults invented). |
| `source.unavailable` | `3` | `-Qii` nonzero/stderr/runner failure; `-Slq` nonzero/stderr/runner failure; missing/unsafe local dir; missing/malformed/unsafe `ALPM_DB_VERSION` marker; unsupported valid ALPM marker/DB version; missing sync dir or missing configured repo DB; symlink/non-regular/empty sync DB; zero configured repositories; configured repos with empty/invalid `-Slq` names | `local_db_unavailable` for `-Qii` failure/missing-unsafe local dir/unsupported ALPM marker-DB version; `sync_db_unavailable` for `-Slq` failure/symlink-non-regular-empty sync DB/empty-invalid sync output; `sync_repository_missing` for zero repos or missing sync dir/configured repo DB; `local_db_version_invalid` for missing/malformed/unsafe marker; bounded operation/reason. |
| `environment.permission` | `3` | Preflight `EACCES`/`EPERM` | Reason `orphan_preflight_permission` (bounded operation). |
| `environment.missing_tool` | `3` | Missing fixed `/usr/bin/pacman` or missing/nil runner | Bounded missing-tool reason. |
| `policy.refused` | `5` | Self-dependency (including via own `provides`) or malformed relation/version/provides/self-edge metadata; unknown/other install reason; dependency-preservation invariant violation; graph/output caps (installed packages, edges, provenance, relation entries including snapshot/digest APIs, selection output bytes, HoldPkg match work, fixed `MaxDependencyMatchWork=67108864` satisfier-matching work) | Reasons `installed_metadata_invalid`, `installed_reason_unknown`, `dependency_preservation_failed`, `graph_limit_exceeded`, or `target_limit_exceeded`; no executable plan. |
| `package.not_found` | `4` | `--keep` name(s) not installed at snapshot/keep lookup (step 10) | Exactly `{"operation":"remove","targets":[<sorted missing keep names>]}`. |
| `plan.stale` | `5` | Supplied `--plan-digest` mismatch (including dry-run/no-op, before prompt); second full snapshot/plan failure other than cancellation; second digest drift | Reasons `plan_digest_mismatch`, `revalidation_failed`, or `plan_context_drift`; no elevation/logging. |
| `offline.refused` | `3` | Real `remove --orphans` with CLI `--offline`, effective config offline, or `PSCKU_OFFLINE` | Existing bounded operation/reason (`remove`). |
| `policy.unattended_unsupported` | `5` | Real non-TTY stdin/stderr, unattended, or `--no-input` | Existing bounded operation/reason (`remove`). |
| `elevation.unavailable` | `3` | Missing fixed elevation boundary at pre-config step 7 | Existing bounded elevation details. |
| `cancelled` | `5` | Caller context cancellation during acquisition/planning/revalidation, including cancellation rechecked after the first and second plans | Bounded cancellation details (existing context-cancelled shape). |

Acquisition `-Qii` nonzero/stderr/runner failure maps `source.unavailable` (`3`,
`local_db_unavailable`); `-Slq` failure maps `source.unavailable` (`3`,
`sync_db_unavailable`); non-empty stderr is fail-closed even with exit 0 and is
never echoed/logged. `--include-foreign` never overrides zero-repo/empty-invalid
sync failure.

### 8.3 Planner-to-CLI code and exit mapping

Planner diagnostics use `planner.*`, `fetch.*`, `verify.*`, `build.*`,
`elevation.*`, `helper.*`, `install.*`, `transaction.*`, `journal.*`, `record.*`,
`cache.*`, and `internal.*` codes (`transaction-planner.md`) and are emitted in
the canonical `Diagnostic` shape of Section 7.3 (lowercase stage values, no
schema/uppercase fields). The CLI maps them deterministically as follows; raw
child statuses remain in `error.details`.

| Planner / stage code(s) | CLI code/family | Exit |
| --- | --- | --- |
| `planner.input.invalid_name` | `usage.invalid_target` | `2` |
| `usage.*`, `planner.constraint.invalid`, `planner.version.invalid` | `usage.invalid_argument` (usage-family codes preserved when already `usage.*`) | `2` |
| Group target detected by CLI/planner target validation | `usage.invalid_target` | `2` |
| CLI action-flag surface (never reaches planner: `--recursive`, `--no-save`, raw action flags) | `usage.unknown_flag` | `2` |
| `planner.metadata.invalid`, `planner.arch.invalid`, `planner.source.invalid`, `planner.source.missing`, `planner.source.disabled`, `planner.source.stale` | `source.unavailable` | `3` |
| `planner.metadata.unsupported_arch`, `planner.metadata.candidate_skipped` | warning only (provider-scan skip; no failure) | `0` if otherwise successful |
| `planner.external.metadata_unavailable` | `policy.metadata_unavailable` | `5` |
| `planner.source.not_found` | `repository.not_found` (official repository subject) / `source.not_found` (external source subject) | `4` |
| `planner.package.not_found` | `package.not_found` | `4` |
| `planner.dependency.missing`, `planner.dependency.subtree_failed`, `planner.dependency.duplicate_name`, `planner.dependency.reverse_missing` | `dependency.unresolved` | `4` |
| `planner.dependency.ignored` | warning only (skip diagnostic; no failure) | `0` if otherwise successful |
| `planner.policy.ignored_explicit` | `policy.refused` (explicit ignored target; no opt-in prompt) | `5` |
| `planner.hold.target` | warning only (warning/flag) | `0` if otherwise successful |
| `planner.hold.refused`, `policy.holdpkg` | `policy.holdpkg` (only planner/API-level noninteractive held-removal evaluation outside the CLI unattended gate; HoldPkg is removal-only; CLI noninteractive mutations return `policy.unattended_unsupported`, `5`) | `5` |
| `planner.provider.ambiguous` | `choice.required` | `5` |
| AUR multi-pkgbase ambiguity (ordered candidate error) | `choice.required` (details list ordered pkgbases; hint rerun `aur ... <exact-pkgbase>`) | `5` |
| `planner.conflict.inner`, `planner.conflict.outer` | `policy.refused` | `5` |
| `planner.replace.ignored`, `planner.replace.declined` | warning only (skip/declined diagnostic; no failure) | `0` if otherwise successful |
| `planner.replace.blocked`, `planner.replace.ambiguous_source`, `planner.source.origin_change` | `policy.refused` | `5` |
| `planner.replace.metadata_unavailable` | `policy.metadata_unavailable` | `5` |
| `planner.source.usage_excluded`, `planner.version.downgrade_unsupported`, `planner.dependency.split_virtual_constraints` | warning only (no failure) | `0` if otherwise successful |
| `planner.cycle.runtime` | warning only (no failure) under v1 `WARN_AND_ORDER`; diagnostics in `warnings`/plan details | `0` for otherwise successful plan (future explicit blocking policy is out of v1) |
| `planner.cycle.build` | `policy.refused` | `5` |
| `planner.plan.stale`, `planner.plan.digest_mismatch` | `plan.stale` | `5` |
| `planner.review.required` | `review.required` (missing required approval) | `5` |
| `planner.review.not_found` | `review.not_found` (explicitly referenced/queried missing approval record) | `4` |
| `planner.review.invalid_approval` | `verification.failed` (existing mismatched/invalid approval record; never `review.required`) | `5` |
| `planner.consent.required` | `consent.required` | `5` |
| `planner.choice.required` | `choice.required` | `5` |
| `planner.recovery.unresolved_operation` | `state.unresolved_operation` | `5` |
| `planner.recovery.operation_not_found` | `state.operation_not_found` | `4` |
| `planner.action.*` (internal planner action rejection) | `policy.refused` (diagnostic subject/details preserved) | `5` |
| `planner.source.shadowing`, `planner.source.selector_override` | warning (no failure) | `0` if otherwise successful |
| `fetch.network`, `fetch.size_exceeded` | `upstream.failed` | `1` |
| `fetch.io` | `io.error` | `1` |
| `fetch.offline` | `offline.refused` (mutation) / `offline.metadata_unavailable` (read-only/plan) | `3` |
| `verify.digest_mismatch`, `verify.size_mismatch`, `verify.signature_invalid`, `verify.manifest_invalid`, `verify.revision_replay`, `verify.approval_mismatch` | `verification.failed` | `5` |
| `planner.build.dependency_unmet`, `build.dependency_unmet`, `build.failed`, `build.timeout`, `build.output_invalid` | `build.failed` (with canonical `planner.build.dependency_unmet` diagnostic in `error.details.diagnostics` for dependency cases) | `1` |
| `build.network_approval_required`, `planner.build.network_approval_required` | `consent.required` (with diagnostic; interactive TTY approval required) | `5` |
| `build.sandbox_unavailable` | `sandbox.unavailable` (includes schema-valid `nspawn`/`podman` backend unsupported in v1; invalid enum/type/unknown config key is `config.enum`/`config.type`/`config.unknown_key`, `3`, before planner) | `3` |
| `elevation.unavailable` | `elevation.unavailable` | `3` |
| `elevation.denied` | `elevation.denied` (policy) | `5` |
| `helper.rejected`, `helper.protocol_error` | `helper.rejected` | `5` |
| `cancelled` / auth cancel | `cancelled` | `5` |
| `install.lock_busy` | `environment.lock_busy` | `3` |
| `install.prepare_failed`, `install.download_failed` | `transaction.failed` | `1` |
| `install.signature_failed` | `verification.failed` | `5` |
| `install.partial` | `transaction.partial` | `1` |
| `install.commit_failed` | `transaction.failed` | `1` |
| `transaction.interrupted` | `transaction.interrupted` | `1` |
| `transaction.unknown` | `transaction.unknown` | `1` |
| `transaction.unknown_needs_review` | `transaction.unknown`; new mutations then blocked by `state.unresolved_operation` (`5`) | `1` |
| `journal.write_failed`, `cache.unwritable`, `record.bookkeeping_failed` | `io.error` | `1` |
| `journal.corrupt`, `journal.event_gap`, `state.unsupported_fs`, `cache.corrupt`, `cache.quarantine` | `state.corrupt` (repair cache-maintenance failures use this mapping) | `1` |
| `record.reconciliation_failed` | `runtime.error` | `1` |
| `internal.invariant` | `runtime.error` | `1` |

**Contextual diagnostics rule (skip vs block):** warnings/skips never become
blocking failures and never change `ok`/exit status. `planner.dependency.ignored`,
`planner.hold.target`, `planner.replace.ignored`/`planner.replace.declined`,
`planner.metadata.unsupported_arch`/`planner.metadata.candidate_skipped`,
`planner.source.usage_excluded`, `planner.version.downgrade_unsupported`,
`planner.dependency.split_virtual_constraints`, `planner.cycle.runtime`, and
shadowing/selector-override diagnostics are warning-only (`0` if otherwise
successful). Their blocking counterparts are distinct codes:
`planner.dependency.missing`/`dependency.unresolved` (`4`),
`planner.policy.ignored_explicit` (`policy.refused`, `5`),
`planner.hold.refused` (`policy.holdpkg`, `5`),
`planner.replace.blocked`/`planner.replace.ambiguous_source`
(`policy.refused`, `5`), and `planner.metadata.invalid`/`planner.arch.invalid`
(`source.unavailable`, `3`). If planner adds aliases for these states, preserve
this skip-vs-block distinction.

**HoldPkg interaction and CLI precedence:** CLI unattended/non-TTY/`--no-input`
package mutations fail deterministically with
`policy.unattended_unsupported` (`5`) before config/planner resolution,
including held removals. `policy.holdpkg`/`planner.hold.refused` (`5`) is only
for planner/API-level noninteractive held-removal evaluation outside the CLI
unattended gate. Interactive TTY held removals report the warning
`planner.hold.target`/plan flag and proceed to pacman's preserved default-No
`HoldPkg` prompt; `--yes` cannot pre-answer or bypass it, and HoldPkg applies to
removal only.

**Approval mapping (canonical):** missing required approval maps to
`review.required` (`5`); an explicitly referenced/queried missing approval record
maps to `review.not_found` (`4`); an existing mismatched/invalid approval record
maps to `verification.failed` (`5`) with diagnostic
`planner.review.invalid_approval`. Invalid/mismatched approval is never mapped to
`review.required`.

**Action mapping (canonical):** CLI action-flag arguments (`--recursive`,
`--no-save`, raw action flags) never reach the planner and fail
`usage.unknown_flag` (`2`); internal planner `planner.action.*` rejections map to
`policy.refused` (`5`).

**v0.5 orphan mapping:** `remove --orphans` option grammar, zero-operand/keep
validation, euid/root/alternate-root gates, strict config/preflight, and
acquisition errors happen at the CLI/acquisition boundary before planner input
construction and map exactly per Section 8.2.2 (no new top-level codes).
`--recursive`/`--no-save` remain CLI-layer `usage.unknown_flag` (`2`) everywhere;
internal `planner.orphan.*` diagnostics are never user-facing and all orphan
plan blockers map to `policy.refused`/`plan.stale` reasons listed in Section
8.2.2, never yielding executable nodes/plan. The orphan snapshot/plan digest is
domain-separated from ordinary remove; ordinary canonical bytes/digests and the
unchanged helper mapping remain.

This table is the exact shared canonical mapping mirrored by the planner,
including the planner extension rows (`planner.external.metadata_unavailable`,
`planner.policy.ignored_explicit`, `planner.review.not_found`,
`planner.review.invalid_approval`, `planner.recovery.unresolved_operation`,
`planner.recovery.operation_not_found`, `planner.hold.refused`,
`planner.replace.metadata_unavailable`, `planner.action.*`,
`planner.build.dependency_unmet`, `planner.build.network_approval_required`,
and the warning-only skip rows above). Where a row distinguishes contexts, the
choice is deterministic from the diagnostic subject/operation shown in
parentheses. All diagnostics use the canonical `Diagnostic` shape of Section 7.3.
CLI option-layer cases (`--recursive`, `--no-save`, group targets) are rejected
before planner input construction. `repair --cache-maintenance` failures use the
`cache.*`/`io.error` rows (`state.corrupt`/`io.error`/`runtime.error`, exit `1`);
v0.3 `cache verify`/`cache prune` findings/limits use the additive top-level
`cache.corrupt`/`cache.limit` codes (exit `1`) with the bounded details shapes
in `docs/usage.md`/`cache-cli-test-v0.3.md`, not `state.corrupt`. Raw child
status and context stay in `error.details`.

Human errors use a concise prefix, optional indented bounded child context, and a
hint, for example:

```text
pscku: error: package 'nonexistent' was not found in the selected sources [package.not_found]
hint: run 'pscku search nonexistent' or check 'pscku --dry-run install nonexistent'
```

No stack trace is printed by default. Internal failures may provide a bug-report
hint; verbose detail stays on stderr and remains redacted.

## 9. Interaction, consent, and elevation

### 9.1 TTY, non-interactive, and consent rules

- Check stdin, stdout, and stderr independently. Prompts are written to stderr
  and read only when stdin is an interactive terminal and `--no-input` is absent.
  Non-TTY input never waits, sleeps, or reads stdin to guess an answer.
- **Real package mutations require an interactive TTY:** stdin and stderr must be
  terminals, `--no-input` must be absent, and the command must not be detected as
  unattended. If stdin is not a TTY, stderr is not a TTY, or `--no-input` is
  present, real `install`/`remove`/`upgrade` fail closed before config/planner
  resolution/network/elevation with `policy.unattended_unsupported` (`5`),
  including held removals and before any provider/dependency/stale/`HoldPkg`
  evaluation, even when `--yes` and/or `--plan-digest` are supplied. `--yes` does
  not make a non-TTY or `--no-input` run interactive. `--dry-run` and read-only
  commands remain available non-interactively.
- An interactive mutation prints the resolved plan, then prompts on stderr with
  default **no**. Empty input, EOF, unrecognized input, or `n` cancels with exit
  `5` (`cancelled`) and no mutation/elevation. Only an explicit `y`/`yes` confirms
  an ordinary plan confirmation and records a `CONFIRM_MUTATION` consent under
  `$XDG_STATE_HOME/pscku/v1/consents/` (Section 10.1). AUR review additionally
  requires the explicit typed `approve` action (Section 3.9).
- **Provider choice only:** the sole interactive choice surface in v1 is
  `PROVIDER` selection for an unresolved provider ambiguity. It presents numbered
  candidates in deterministic order with source/version context and no default
  answer. An invalid/EOF/blank answer cancels; it never auto-selects.
  Noninteractive unresolved provider ambiguity fails `choice.required` (`5`).
  There are no interactive group, conflict-removal, ignored-explicit,
  origin-change, or AUR-pkgbase choices; those cases fail deterministically as
  described in Sections 3.3, 3.4, and 3.9.
- For read-only commands, non-TTY/`--no-input` simply runs without prompts.
  `--json` does not imply `--no-input` or `--yes`; on a TTY, prompts remain on
  stderr while stdout remains one JSON document. Automation should use `--json`
  with read-only commands or previews; unattended real mutations are not supported
  in v1. v0.4 real `logs purge` follows the same interactive stdin+stderr TTY and
  default-No stderr prompt rules (no `--yes`; `--no-input` fails
  `consent.required` reason `no_input`; decline/EOF/invalid input fails
  `cancelled`); `logs status`/`show`/`purge --dry-run` never prompt or read stdin
  and are zero-write.
- `--yes` only suppresses pscku's own plan-confirmation prompt after any provider
  choice, review, trust, digest revalidation, policy, and precondition checks
  pass. It
  never maps to `pacman --noconfirm`, never answers pacman's own prompts, and
  never supplies credentials.
- **Plan digest binding:** a dry-run returns `data.plan_digest`. A real
  mutation may accept `--plan-digest <sha256>`; after resolution the CLI
  revalidates snapshot/config/installed/root/policy context and compares the
  current resolved plan digest. A mismatch or any drift fails `plan.stale` (`5`)
  before elevation. `--yes` binds to this revalidated plan digest; a prior preview
  can never be executed if its digest no longer matches. On `--dry-run`,
  `--plan-digest` (if supplied) compares against the newly resolved dry-run plan
  and fails `plan.stale` on mismatch.
- **v0.5 orphan interaction:** dry-run and zero-candidate no-op never prompt.
  Real non-empty `remove --orphans` prints the exact preview, asks for
  default-No confirmation on stderr unless `--yes`, then performs second
  snapshot/plan revalidation before elevation; `--yes` only skips pscku's
  confirmation and never maps to `pacman --noconfirm`, answers pacman prompts,
  or bypasses `HoldPkg`. Pacman's final dependency/`HoldPkg` prompt (default No)
  and `.pacsave` backup behavior remain preserved; a held package/`HoldPkg`
  warning is advisory and never silently removes held packages. No
  `--nosave`, `--recursive`, `-Rs`, `-Rns`, `-Rc`, or `-Rss` path exists.

### 9.2 Fixed helper, elevation, and password boundaries

- **Only privileged component:** the fixed root-owned, non-setuid helper at
  `/usr/lib/pscku/pscku-helper` (mode `0755`). Administrator-configured
  `sudo`/`doas`/`pkexec` policy may launch only that fixed helper path; there is
  no user-configurable helper path, no direct `sudo pacman`, no root
  orchestration, no fallback chain, and no policy auto-install.
- **Closed helper request grammar (v1):** exactly these actions, with operands
  validated independently by the helper:

  | Helper action | Fixed pacman invocation |
  | --- | --- |
  | `install <targets...>` | `pacman -S --needed --color never -- <targets...>` |
  | `remove <exact installed names...>` | `pacman -R --color never -- <names...>` |
  | `full-upgrade` (no operands) | `pacman -Syu --color never` |

  The helper rejects caller `--noconfirm`, raw flags, paths, URLs, `-U`, empty or
  extra operands (including operands for `full-upgrade`), bare `-`, leading
  `-`/`.`, control/whitespace/metacharacters outside grammar, unknown
  actions/fields, and any root/config/dbpath/keyring/cache/log/hook override. It
  executes from `/` with fixed minimal allowlisted environment and fixed absolute
  pacman path, no shell, and `--` before operands as shown. It requires euid 0 and
  never self-elevates or prompts for authentication/passwords itself.
  **v0.5 orphan helper boundary:** the helper is unchanged (same path, closed
  grammar `install`/`remove`/`full-upgrade`, no new action/wire/audit fields).
  Orphan planning computes candidates unprivileged and sends only the exact
  sorted final target list to the existing `remove` action -> `pacman -R --color
  never -- <names>`, never a group, provider list, keep/opt-in metadata, or raw
  flag. Pacman remains final authority for dependencies, `HoldPkg` prompts, and
  `.pacsave`; helper audit is unchanged and separate.
- **Prompt preservation:** interactive mutations preserve pacman's TTY streams
  so pacman's own prompts (as they occur, including `HoldPkg`/confirmation) remain
  intact; pscku does not add group/conflict choice surfaces. pscku never passes
  `--noconfirm`; `--yes` only suppresses pscku's plan prompt and cannot suppress
  or answer pacman prompts.
- **Helper/child stdio mapping:** the helper runs with stdin inherited from pscku
  stdin TTY and stderr inherited from pscku stderr TTY; pacman stdout is
  redirected to pscku stderr, never pscku stdout. Unrelated file descriptors are
  closed by the helper before spawning pacman; only pacman's required TTY streams
  are inherited. pscku stdout remains reserved for requested human data or one
  JSON envelope; with `--json` on a TTY only the final envelope is written to
  stdout while pacman output/prompts are on stderr.
- **Elevation timing:** elevation happens only after plan resolution, pscku
  confirmation (or `--yes` on an interactive TTY), and immediate plan/context
  digest revalidation, immediately before the privileged operation. Read-only
  operations and dry-runs never elevate.
- **Authentication boundary:** pscku v1 has no password/GUI/askpass/
  `zenity`/`kdialog`/`sudo -S` support, no `PSCKU_ELEVATE` or
  `PSCKU_DESKTOP_OVERRIDE`, no inherited `SUDO_ASKPASS`/`ASKPASS` acceptance, no
  `PATH` helper selection, no arbitrary askpass configuration, and no elevation
  or desktop helper config keys. Authentication is solely the
  administrator-configured fixed system elevator launching the fixed helper. The
  system elevator may use the controlling TTY to authenticate the user; pscku
  never reads, stores, forwards, or logs credentials. A cancel/dismiss maps to
  `cancelled` (`5`), policy denial to `elevation.denied` (`5`), and an
  absent/unusable elevator or helper to `elevation.unavailable` (`3`) /
  `helper.rejected` (`5`). There is no cross-backend fallback after cancel,
  failure, denial, or timeout, and never a fallback to direct `pacman`, `su`, or a
  shell.
- **Desktop surface dormant:** v1 emits no desktop notifications and invokes no
  desktop/notification/askpass helper (`notify-send`, `zenity`, `kdialog`, etc.).
  Desktop integration is future/dormant and has no config keys or CLI surface in
  v1.
- **Root helper audit sink:** the helper writes bounded structured JSONL audit
  records for accepted and denied requests to the fixed root-owned path
  `/var/log/pscku/helper-audit.jsonl` (directory `/var/log/pscku` mode `0700`,
  file mode `0600`, root-owned, no caller-selected path). Records include action,
  validated targets, decision/denial reason, fixed argv/command digest,
  exit/signal, and UTC timestamps, with sanitized/bounded fields and no secrets.
  The mandatory audit write occurs before spawning pacman; if the sink is
  missing/unwritable/unsafe or the pre-launch audit record cannot be durably
  written, the helper fails closed without executing pacman. The user audit log
  remains under `$XDG_STATE_HOME/pscku/logs/pscku-audit.log`; the two sinks are
  separate.
- **No root orchestration:** mutating commands and AUR builds refuse `euid 0`
  orchestration with `policy.root_execution_denied` (`5`) per Section 6.7.

## 10. Paths, configuration, and environment

### 10.1 File locations

| Purpose | Path | Initial mode / rule |
| --- | --- | --- |
| System config | `/etc/pscku/config.json` | Fixed path; root-owned; missing is normal; not searched via `XDG_CONFIG_DIRS`. |
| User config | `$XDG_CONFIG_HOME/pscku/config.json`, default `$HOME/.config/pscku/config.json` | Strict `pscku.config.v1`; absolute XDG value required; no CWD discovery. |
| Explicit config | `--config PATH` or `PSCKU_CONFIG=PATH` | Replaces system/user config discovery; literal path; regular file; includes follow the config contract. |
| Managed external registry | `$XDG_CONFIG_HOME/pscku/sources.json` | Strict `pscku.sources.v1` (Section 3.8), kind `"manifest"` only in v1; regular non-symlink file mode `0600` in `0700` directory; owner/mode checks; independent of `config.json`; loaded unless `--no-config`. |
| Managed external keyring | `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` | Private per-source directory `0700`, files `0600`, no symlinks; explicit `--key-file` public-key import only; matching full fingerprints required. |
| Durable state | `$XDG_STATE_HOME/pscku/`, default `$HOME/.local/state/pscku/` | User-owned `0700`; includes `v1/sources/<id>.json`, `v1/approvals/<approval-key>.json` (`pscku.aur.approval.v1`), `v1/consents/<consent-ref>.json`, `v1/ops/<operation-id>/...`, `v1/locks/...`; never cache-GC'd. |
| Logs | `$XDG_STATE_HOME/pscku/logs/` (default `$HOME/.local/state/pscku/logs/`): active `pscku.log` and `pscku-audit.log`; canonical rotations `pscku.log.<N>`/`pscku-audit.log.<N>` (`N` matches `^[1-9][0-9]{0,17}$`; `.999` canonical); persistent lock sidecars `pscku.log.lock`/`pscku-audit.log.lock` | Directory `0700` (euid-owned, real, no special bits), logs/locks regular euid-owned exact `0600`, nlink `1`, no special bits; bounded allowlisted JSONL schema/redaction version `"1"`, no secrets, user-owned and not tamper-proof; fixed nonconfigurable caps operational `1 MiB`/`5` files/`14 days` and audit `256 KiB`/`4` files/`90 days`; no daily rotation/compression/build-log retention; lock sidecars persistent and never unlinked; `logs status`/`show`/`purge --dry-run` zero-write, `logs purge` only unlinks planned canonical active/rotation leaves and never accesses sibling state/cache/config. |
| Root helper audit sink | `/var/log/pscku/helper-audit.jsonl` | Fixed root-owned directory `0700`, file `0600`; written only by `/usr/lib/pscku/pscku-helper`; mandatory pre-spawn audit write fails closed; never caller-selected. |
| Disposable cache | `$XDG_CACHE_HOME/pscku/v1/`, default `$HOME/.cache/pscku/v1/` | User-owned `0700`; `.lock`, `locks/entry-<64hex>.lock`, `locks/blob-<64hex>.lock`, `tmp/pscku-tmp-<32hex>`, `blobs/sha256/<2hex>/<62hex>` (immutable `0400`; external manifest/signature + AUR normalized snapshots), `entries/aur-rpc/<64hex-key>.json` (`0600`), legacy top-level `entries/<name>.json` (read-compatible only), `quarantine/` (production `q-<12hex>-<unixnano>-<8hex>`, legacy 4-hex cache IDs, repair `q-<16hex>`), `workspaces/`, reserved `git/` (no persistent Git cache), repair-derived `usage.json`. Safe to delete, never authoritative for trust/approvals; `cache status|verify|prune` never load config/profile/offline env, never modify state, inspect/prune only allowlisted pscku cache paths, and `cache prune` reads state references read-only. `cache verify` validates top-level metadata of `workspaces/`, `git/`, `tmp/`, and `quarantine/` without descending/counting their contents. |

Additional rules:

- `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, and `XDG_CACHE_HOME` must be absolute.
  Unset, empty, or relative values fall back to the defaults above per the XDG
  specification. Literal values are not tilde/glob/URI-expanded.
- If `$HOME` and a usable `XDG_CONFIG_HOME` are both unavailable, the user config
  layer is skipped with a warning; system config/defaults still load. Commands
  needing state/cache fail with `environment.state_unavailable` (`3`).
- Source registry entries are ordered as stored and are appended by `source add`.
  `--config` selects only the settings document; it does not replace or merge the
  managed source registry. `--no-config` disables loading the registry for that
  invocation. `source` subcommands operate on the registry directly and reject
  config/profile flags.
- Existing config/state/cache roots that are wrong-owner or group/world-writable
  are refused with a config/environment error, not repaired in place. Files are
  created with explicit restrictive modes, not inherited umask. Symlinks are not
  followed inside cache/state trees; the source registry and managed keyring
  require non-symlink regular files/directories. Config symlinks follow the config
  contract's final-target rules.
- The v1 config schema has no elevation, desktop/askpass, helper-path,
  hook-policy, or stale-override keys; any such key is an unknown-key config
  error. The registered `aur.build` keys are recognized closed-schema keys, not
  unknown-key errors: `backend` is enum `bwrap|nspawn|podman` (default `bwrap`),
  `network` is boolean (default `false`), and `install_after_build` is boolean
  (default `false`). Invalid enum/type/unknown keys fail in the config error
  family (`config.enum`/`config.type`/`config.unknown_key`, exit `3`). Schema-valid non-`bwrap`
  values `nspawn`/`podman` are recognized but unsupported in v1 and fail
  `sandbox.unavailable` (`3`) before build; effective `network = true` fails
  `policy.refused` (`5`); effective `install_after_build = true` fails
  `policy.install_after_build_unsupported` (`5`). `ui.color` and
  `ui.verbosity` remain presentation settings only.
- `--root` affects only the read-only alternate package root used by unprivileged
  queries and previews. It never changes config/state/cache/source paths, is never
  passed to a privileged helper, and contributes root/DB/cache/lock/hook identity
  to plan context/digest (Section 6.8). For `remove --orphans`, `--root` is
  rejected at step 4 and alternate host roots fail `policy.root_override_denied`
  before any query (Sections 6.8/8.2.2).
- **v0.5 orphan read-only inputs and zero new state:** orphan planning reads the
  configured host pacman config via strict `pacmanconf.LoadStrict` (default
  `/etc/pacman.conf`, injected app seam only), and read-only pacman DB inputs
  (`<DBPath>/local`, `<DBPath>/local/ALPM_DB_VERSION`, each configured
  `<DBPath>/sync/<repo>.db`, plus the existing local DB through exact
  `pacman -Qii --color never` and sync names through `pacman -Slq --color never`
  using the single injected runner/bounded `LimitedExecRunner`). Preflight uses
  fd-based no-follow opens/fstat and creates/changes nothing: no writes, no
  locks, no `db.lck` probes, no directory creation on failure; root identity
  must be host `/` and `DBPath` absolute/clean. Orphan mode has no new pscku
  config keys, state paths, cache, locks, or durable requested/keep store
  (`--keep` is per-invocation only), never rewrites pacman DB/`%REASON%`, and
  adds no production config-path override seam. Successful real non-empty
  logging remains the existing user-local logs path; root never creates a
  logger.
- Root invocation never reads/writes user config/state/cache/logs except as
  defined for root-owned paths in Section 6.7; the helper audit sink is the only
  root-written pscku sink, written by the helper.
- `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` is user state (not config) with
  private `0700` dirs/`0600` files and no symlinks; only explicit `source add
  --key-file` writes it, and `source remove` deletes it with the source's
  rollback state.
- Consent records live at
  `$XDG_STATE_HOME/pscku/v1/consents/<consent-ref>.json` (user-owned `0700`
  directory, regular non-symlink `0600` file, safe opaque `<consent-ref>`).
  Record kinds are `AUR_BUILD_NETWORK`, `CONFIRM_MUTATION`, and `SOURCE_REMOVE`
  with bounded non-secret context/timestamps. Consent records are retained with
  operation evidence, never removed by cache GC, and deleted only under explicit
  state reset/repair rules; deletion never creates a package mutation.
- Log lifecycle and structured logging (v0.4): `logs status`, `logs show`, and
  `logs purge [--dry-run]` access only `paths.Resolve().LogsDir`
  (`<state>/pscku/logs`) and its ancestor safety checks, never load config/
  profiles/registry/state content or read `PSCKU_CONFIG`/`PSCKU_PROFILE`/
  `PSCKU_OFFLINE`, and never access sibling state/approvals/consents/keyrings/
  source state/audit/pins/ops/locks, cache, workspaces, config, or the helper
  audit sink. Recognized layout is exactly the active/rotated operational and
  audit log names plus persistent `.lock` sidecars; canonical rotation suffixes
  are `^[1-9][0-9]{0,17}$` (`.999` canonical), while `.0`, `.01`, leading-zero/
  noncanonical suffixes, compressed names, subdirectories, symlinks, and other
  files are unknown entries preserved untouched and counted only. Fixed
  nonconfigurable limits are `MaxScanEntries=1024` (at most 1025 raw dirents),
  `MaxShowRecords=512`, `MaxShowBytes=8388608`, `MaxRecordBytes=16384`,
  `PurgeMaxRevalidateBytes=67108864` separately for preview and under-lock
  revalidation (total invocation read/hash `<=128 MiB`, any single leaf `>64
  MiB` rejected), `LockWait=2000` ms aggregate real-purge wait, `MaxLockWait=
  500ms` per logger record, `MaxInputBytes=65536`, `MaxFieldBytes=1024`,
  `MaxAttributes=16`, and `MaxArrayItems=16`; status byte sums saturate at
  `9007199254740992` (`2^53`). Every executed `logs.*` command including
  `--dry-run` refuses euid 0 before env/path/scan/lock/prompt/stdin; help/version
  short-circuits remain exit `0`. Real `logs purge` requires interactive
  stdin+stderr TTYs, default-No confirmation, locks operational then audit under
  one aggregate wait, preserves unknown entries and lock sidecars, and only
  unlinks planned canonical log leaves (never state/approvals/cache/helper audit/
  pacman/journald); it never parses JSONL content. `logs show` strict-validates
  records and fails closed `logs.corrupt`; `logs status` is metadata-only and
  never returns `logs.corrupt`. Structured logging is default-on best-effort
  for eligible real mutations only: no new config keys/env vars/CLI flags or
  disable switch; `--quiet`/`--verbose`/`--json`/`--no-color`/`--offline`/
  `--no-config` do not change persistent log format/location; audit
  `approval.changed` is emitted only when a new durable `aur review` approval is
  created (action `approve` only); diagnostics bundles, telemetry, crash upload,
  build-log retention, compression, and log streaming are absent. See
  [`logs-cli-v0.4.md`](logs-cli-v0.4.md),
  [`logging-integration-v0.4.md`](logging-integration-v0.4.md), and
  [`logging-privacy.md`](../research/logging-privacy.md) status notes.
- Cache lifecycle is explicit (v0.3): `pscku cache status` and `pscku cache
  verify` are read-only zero-write and never read config/registry/state or
  create locks; `cache verify` validates top-level metadata of `workspaces/`,
  `git/`, `tmp/`, and `quarantine/` without descending their contents or
  counting them toward scan limits/findings; `pscku cache prune --dry-run` is a
  no-prompt/no-write preview. `cache prune` (real and `--dry-run`) performs only
  a bounded read-only state-reference snapshot and may shared-open an existing
  state `locks/state.lock` read-only, releasing it before cache scanning, but
  never modifies state. Real `pscku cache prune` requires interactive
  stdin+stderr TTYs, default-No confirmation, no `--yes`, refuses euid 0
  (including `--dry-run`), revalidates each planned leaf identity/type/mode/
  owner/nlink/size/content digest+allowlist before unlink, aborts
  `plan_changed` on drift/swap (unsafe layout `environment.permission`), skips
  vanished confirmed items with an actual summary, and removes only allowlisted
  temp/quarantine/corrupt entry metadata/orphan blobs and LRU-evicted valid AUR
  entries to the 256 MiB class cap while preserving durable state,
  approvals/consents/keyrings/source state, workspaces/git/locks/`.lock`/
  `usage.json`, unknown names, and unsafe/noncanonical blobs. Quarantine
  allowlists accept production `q-<12hex>-<unixnano>-<8hex>`, legacy 4-hex, and
  repair `q-<16hex>`. `pscku repair --cache-maintenance` remains the
  confirmation-gated quarantine/usage-recompute repair path (accepts legacy+new
  AUR entries, enforces strict new aur-rpc metadata/bounds while preserving
  legacy top-level v0.2 tolerance, fails closed on unsafe existing locks, only
  chmods new lock fds, protects valid AUR-entry and source-state referenced
  blobs, never evicts to cap). Online external commits use the shared per-source lock
  `<state>/pscku/v1/locks/source-<id>.lock` and the exclusive cache maintenance
  lock `<cache>/pscku/v1/.lock`; repair also safely validates an optional
  legacy/known `<state>/pscku/v1/sources/locks/` directory (`0700`, owner-only,
  regular single-link `0600` `source-<valid-id>.lock` entries only, fail-closed
  otherwise). Ordinary reads/offline replay/status/verify/dry-run never
  quarantine, modify, or delete cache entries/blobs and never write cache/state
  (the sole narrow online exception is cache commit quarantining a pre-existing
  corrupt blob at the same digest under the strict per-blob lock before
  replacement); the disposable cache remains safe to delete and never
  authoritative for trust/approvals.

### 10.2 Environment variables

Only this allowlist is consulted; unknown `PSCKU_*` variables have no effect:

| Variable | Effect / precedence |
| --- | --- |
| `XDG_CONFIG_HOME` | User config/source-registry base when absolute; CLI `--config`/`PSCKU_CONFIG` still select the settings file. Managed keyrings are under state, not config. |
| `XDG_STATE_HOME` | Durable state/log/managed-keyring base when absolute. No pscku-specific state override exists in v1. |
| `XDG_CACHE_HOME` | Disposable cache base when absolute. No pscku-specific cache override exists in v1; unusable cache bases fail `environment.state_unavailable` (`3`) when required, while absent-but-resolvable cache is `exists:false` for read-only/prune outcomes. |
| `HOME` | Fallback base for XDG defaults; never a state/config override when an XDG variable is usable. |
| `PSCKU_CONFIG` | Explicit config path when non-empty; ignored when `--config` or `--no-config` is given. Empty means unset. Never read by `cache` or `logs` commands. |
| `PSCKU_PROFILE` | Profile name when non-empty and no CLI `--profile`; empty means unset; ignored with `--no-config`. Never read by `cache` or `logs` commands. |
| `PSCKU_OFFLINE` | Exactly `true`, `false`, `1`, or `0`; invalid value is `config.env_value` (`3`) for config-loading commands. Lower priority than explicit `--offline`. Never read by `cache` or `logs` commands (invalid/missing values are irrelevant there). |
| `NO_COLOR` | Non-empty disables automatic color only when effective `ui.color`/`--color` is `auto`; explicit config/profile `ui.color=always` or `--color=always` overrides it, and explicit CLI overrides all. |

Explicitly **not** recognized in v1/v0.4: `PSCKU_ELEVATE`, `PSCKU_DESKTOP_OVERRIDE`,
inherited `SUDO_ASKPASS`/`ASKPASS`, `PATH`-based helper/elevation selection, and
any elevation/desktop helper selector. No v0.4 logging or `logs` environment
switch exists: there is no logging-disable env var (for example
`PSCKU_NO_TELEMETRY` or a `PSCKU_LOG*` switch), no telemetry environment, and
`logs` commands read only the same pure XDG/HOME base resolution as
`paths.Resolve` (they never read `PSCKU_CONFIG`/`PSCKU_PROFILE`/
`PSCKU_OFFLINE`). Unknown `PSCKU_*` variables are ignored (except allowlisted
ones above); they are never settings.

**v0.5 orphan environment/config boundary:** no new environment variable is
introduced; there is no environment or CLI pacman-config path selector for
orphan mode (`pacmanconf.LoadStrict("/etc/pacman.conf")` via the app's injected
`LoadOrphanConfig` seam only), and `--keep`/opt-in state is never persisted in
config/state/env. The euid-0 orphan refusal emitter at step 6 is
environment-free and performs no `LookupEnv` (including `NO_COLOR`/`TERM`).
Existing allowlisted variables retain their ordinary meanings for pscku config,
except that `--offline`/`PSCKU_OFFLINE` refuses real orphan mutation and
dry-run uses only existing local/sync snapshots. No new logging switch/env
exists.

Config/source value precedence is CLI flag > allowlisted environment > active
profile > user config > system config > built-in default, as defined in the
config contract; color follows the special precedence in Section 7.1. No
credential/token/password environment variable is recognized. The administrator-
configured elevation tool may read its own authentication environment, but pscku
never logs, forwards, or stores it and never supplies askpass/elevation helper
paths.

## 11. Secret-handling and logging invariants

- **No secrets in argv.** pscku accepts no password/token/credential option and
  never places authentication material in any argv it constructs. Source URLs
  containing userinfo, query strings, or fragments are rejected before use and
  never echoed or logged (the example below is an illustrative rejected input,
  not a real credential). Internal child argv contains only fixed option tokens
  and validated package/source identifiers. `--key-file` imports public key
  material only; private/secret key material is rejected.
- **No secrets in output or errors.** JSON `error.details`, human diagnostics,
  warnings, verbose output, and help never include passwords, askpass output,
  tokens, URL userinfo/query values, raw environment, or raw config/child output.
  Untrusted names are escaped/truncated; errors report stable codes and bounded
  context. Config/source validation errors do not dump whole files or secret-like
  values. pscku never captures GUI/askpass passwords in v1.
- **No secrets in local records.** Config, source registry, managed keyring
  (public keys only), durable state, cache, locks, journals, approvals,
  diagnostics, and logs never store credentials. Logs are allowlisted structured
  JSONL (`schema_version`/`redaction_version` `"1"`); raw argv/operands/env/
  config/child output/error text, search query text, source IDs/locations,
  filesystem/workspace/cache/state paths, URLs/origins, and secrets are never
  supplied by the v0.4 integration. Integration projects events only through a
  typed field-allowlist wrapper: `command.*`/`transaction.*`/`source`/`repair`
  records carry no `target_names` (always nil) and no package names;
  `package_base`/`commit` are supplied only on `build.*` and the audit
  `approval.changed` record, and `approval.changed` is emitted only when a new
  durable `aur review` approval is created (`action="approve"`,
  `approval_kind="aur_review"`, 64-hex `approval_id`). Build records always use
  `log_retained:false`; no build logs/child output are retained. The reserved
  legacy `path` field is unreachable (`unknown_field` in `logs show`). URLs are
  reduced to sanitized origins where the schema allows, paths are symbolically
  labeled/redacted, and password/authorization values are always replaced with
  a fixed marker. `logs show` validates untrusted on-disk JSONL against the
  fixed closed schema and fails closed `logs.corrupt` on the first invalid
  record without echoing rejected raw content/paths; schema-valid allowlisted
  values are displayed structurally without semantic re-redaction (`logs show`
  is not an export/sanitization guarantee). `logs status` is metadata-only and
  never reads content or emits names/paths; `logs.*` commands never write
  structured log or audit records.
- **No secret in environment/config.** Config schema has no credential fields;
  unknown keys fail. Source records have no auth/token fields. Authentication
  secrets remain inside the administrator-configured elevation tool/agent and
  never enter pscku's process memory, argv, environment dumps, or files.
- **No desktop notifications.** v1 invokes no notification/desktop helper and
  therefore cannot leak package metadata through desktop notification bodies; the
  desktop surface remains dormant/future.
- **Local privacy and helper audit exception.** User state/cache/log files are
  user-only (`0700`/`0600`), never placed in `/tmp` shared paths, `/var/log`, or
  `/var/log/pacman.log`; there is no telemetry, diagnostics bundle, crash upload,
  or automatic diagnostics upload in v1/v0.4. `--offline` makes no network
  attempts, including metadata/diagnostics. The single root-owned audit sink is
  the fixed helper audit `/var/log/pscku/helper-audit.jsonl` written only by the
  fixed helper, with bounded sanitized records and fail-closed pre-spawn writes;
  user operational/audit logs remain under `$XDG_STATE_HOME/pscku/logs/`
  (`pscku.log`, `pscku-audit.log`, canonical `.N` rotations, persistent `.lock`
  sidecars) and are not tamper-proof. v0.4 logging is default-on with no
  config/flag/env disable switch and fixed nonconfigurable caps (operational
  1 MiB/5 files/14 days; audit 256 KiB/4 files/90 days; no daily rotation,
  compression, or build-log retention); audit integration writes only
  `approval.changed` for newly created approvals; `logs status`/`show`/`purge
  --dry-run` are zero-write and real `logs purge` is interactive-TTY default-No
  and only unlinks planned canonical log leaves without touching approvals/
  consents/keyrings/source state/cache/workspaces/helper audit; every executed
  `logs.*` refuses euid 0 with `policy.root_execution_denied` (`5`) before
  environment/path/scan/lock/prompt/stdin, and root never constructs a logger or
  reads/writes user logs.
- **v0.5 orphan logging invariants:** only successful real non-empty
  `remove --orphans` executions become eligible for operational logging, and
  only after confirmation, second-snapshot revalidation, and elevation request
  construction. They emit exactly the existing four events `command.start`,
  `transaction.start`, `transaction.finish`, `command.finish` with
  `operation:"remove"`, `backend:"pacman"`, and `target_count` equal to the exact
  final helper operand count; package/keep/foreign/optional/optional_of/
  required_by names and raw snapshot data are never logged. Schema/redaction
  versions remain `"1"`, with no new events/fields/`MaxAttributes`/disable
  switch. Dry-run, zero-candidate no-op, refusals, declines, stale/digest/
  revalidation failures, euid-0/root/offline/unattended paths and pre-boundary
  failures emit nothing and create no log/lock/state artifacts; post-boundary
  helper failures/cancellations emit finish events once each with existing
  `result`/`error_code`/`exit_code` mapping; logging failures are non-fatal.
  Special output/human preview and warnings remain CLI presentation only;
  helper audit remains separate and unchanged.

## 12. Concrete examples

The following are illustrative contract outputs (synthetic versions/data). In
shell examples, `$?` is the exit status of the immediately preceding `pscku`.

### 12.1 Search and info (JSON)

```sh
pscku --json search -- firefox
```

```json
{
  "schema": "pscku.output.v1",
  "ok": true,
  "command": "search",
  "data": {
    "items": [
      {
        "name": "firefox",
        "version": "128.0-1",
        "arch": "x86_64",
        "description": "Fast, private web browser",
        "source": {"kind": "official", "id": "extra"}
      }
    ],
    "freshness": [
      {
        "source": {"kind": "official", "id": "extra"},
        "offline": false,
        "stale": false,
        "fetched_at": "2026-12-20T10:00:00Z",
        "revision": null,
        "age_seconds": 120
      }
    ]
  },
  "error": null,
  "warnings": []
}
```

```sh
pscku --json info firefox
```

```json
{
  "schema": "pscku.output.v1",
  "ok": true,
  "command": "info",
  "data": {
    "items": [
      {
        "name": "firefox",
        "version": "128.0-1",
        "arch": "x86_64",
        "description": "Fast, private web browser",
        "source": {"kind": "official", "id": "extra"},
        "installed": false,
        "installed_version": null
      }
    ],
    "freshness": []
  },
  "error": null,
  "warnings": []
}
```

An empty search is successful:

```sh
pscku --json search -- no-such-package
```

```json
{
  "schema": "pscku.output.v1",
  "ok": true,
  "command": "search",
  "data": {"items": [], "freshness": []},
  "error": null,
  "warnings": []
}
```

### 12.2 Preview, digest-bound interactive install, and unattended refusal

```sh
pscku --json --dry-run install -- firefox > plan.json
```

```json
{
  "schema": "pscku.output.v1",
  "ok": true,
  "command": "install",
  "data": {
    "dry_run": true,
    "operation": "install",
    "plan_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "requires_confirmation": true,
    "requires_review": false,
    "changes": {
      "install": [
        {
          "name": "firefox",
          "version": "128.0-1",
          "source": {"kind": "official", "id": "extra"},
          "action": "install"
        }
      ],
      "upgrade": [],
      "remove": []
    },
    "manual_effect_flags": ["hooks", "scriptlets", ".pacnew", "reboot"],
    "freshness": []
  },
  "error": null,
  "warnings": []
}
```

After reviewing `plan.json`, an interactive terminal binds consent to that digest;
the application still requires a TTY and preserves pacman prompts:

```sh
pscku --yes --plan-digest sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  --json install -- firefox > result.json
```

```json
{
  "schema": "pscku.output.v1",
  "ok": true,
  "command": "install",
  "data": {
    "dry_run": false,
    "operation": "install",
    "completed": true,
    "changes": {
      "installed": [
        {
          "name": "firefox",
          "version": "128.0-1",
          "source": {"kind": "official", "id": "extra"}
        }
      ],
      "upgraded": [],
      "removed": []
    },
    "manual_effect_flags": ["hooks", "scriptlets", ".pacnew", "reboot"]
  },
  "error": null,
  "warnings": []
}
```

Non-interactive or `--no-input` mutation is refused before elevation even with
`--yes` (there is no successful unattended mutation example):

```sh
pscku --no-input --yes --json install -- firefox
# exit status: 5
```

```json
{
  "schema": "pscku.output.v1",
  "ok": false,
  "command": "install",
  "data": null,
  "error": {
    "code": "policy.unattended_unsupported",
    "message": "non-interactive package mutations are not supported in v1",
    "details": {
      "operation": "install",
      "reason": "real mutations require an interactive TTY and preserve pacman prompts"
    }
  },
  "warnings": []
}
```

If anything changed between preview and execution, digest mismatch/drift fails
before elevation:

```sh
pscku --yes --plan-digest sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  --json install -- firefox
# exit status: 5; code plan.stale; no elevation
```

A blocked preview is a failure envelope (`ok: false`, `data: null`) with
structured diagnostics in `error.details`:

```sh
pscku --json --dry-run install -- nonexistent
# exit status: 4
```

```json
{
  "schema": "pscku.output.v1",
  "ok": false,
  "command": "install",
  "data": null,
  "error": {
    "code": "package.not_found",
    "message": "package 'nonexistent' was not found in the selected official repositories",
    "details": {
      "operation": "install",
      "plan_status": "BLOCKED",
      "diagnostics": [
        {
          "severity": "error",
          "code": "planner.package.not_found",
          "stage": "resolve",
          "message": "no literal/provider candidate for nonexistent in official repositories",
          "subject": "nonexistent",
          "details": {"target": "nonexistent"},
          "retryable": "after_replan"
        }
      ]
    }
  },
  "warnings": []
}
```

Interactive use prints the same plan, then writes a default-no confirmation
prompt to stderr:

```text
pscku: Proceed with install? [y/N]
```

Empty input, EOF, or `n` exits `5` with no mutation. `--yes` in the same
interactive TTY run skips only that pscku confirmation prompt; pacman's own
prompts remain. During helper execution pacman stdout is sent to pscku stderr,
so prompts and transaction output occupy stderr while pscku stdout receives only
the requested data or final JSON envelope. AUR review additionally requires
typing `approve` after showing the reviewed commit and file diff.

### 12.3 Remove and upgrade dry-runs

```sh
pscku --json --dry-run remove -- firefox
```

```json
{
  "schema": "pscku.output.v1",
  "ok": true,
  "command": "remove",
  "data": {
    "dry_run": true,
    "operation": "remove",
    "plan_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "requires_confirmation": true,
    "requires_review": false,
    "changes": {
      "install": [],
      "upgrade": [],
      "remove": [
        {
          "name": "firefox",
          "version": "128.0-1",
          "source": null,
          "action": "remove"
        }
      ]
    },
    "manual_effect_flags": ["hooks", "scriptlets", ".pacnew", "reboot"],
    "freshness": []
  },
  "error": null,
  "warnings": [
    {
      "code": "remove.backup_files",
      "message": "modified backup files may be saved as .pacsave during removal"
    }
  ]
}
```

`--recursive` and `--no-save` are not accepted in v1; removal uses `pacman -R`
only and defers recursive removal/no-save until reviewed helper action variants
and protected-root remove-orphans policy exist.

```sh
pscku --json --dry-run upgrade
```

```json
{
  "schema": "pscku.output.v1",
  "ok": true,
  "command": "upgrade",
  "data": {
    "dry_run": true,
    "operation": "upgrade",
    "plan_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "requires_confirmation": true,
    "requires_review": false,
    "changes": {
      "install": [],
      "upgrade": [
        {
          "name": "firefox",
          "from_version": "127.0-1",
          "to_version": "128.0-1",
          "source": {"kind": "official", "id": "extra"}
        }
      ],
      "remove": []
    },
    "manual_effect_flags": ["hooks", "scriptlets", ".pacnew", "reboot"],
    "freshness": [
      {
        "source": {"kind": "official", "id": "extra"},
        "offline": false,
        "stale": true,
        "fetched_at": "2026-12-18T09:00:00Z",
        "revision": null,
        "age_seconds": 180000
      }
    ]
  },
  "error": null,
  "warnings": [
    {
      "code": "metadata.stale",
      "message": "using existing sync databases; refresh with a full interactive upgrade"
    }
  ]
}
```

**v0.5 `remove --orphans` dry-run/no-op examples (illustrative, not test results):**

```sh
pscku --dry-run remove --orphans
```

Human stdout preview (exact template; `protected (0):` has zero rows when empty):

```text
remove --orphans plan sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
include_foreign=false include_optional=false keep=none
will remove (1):
  lib 1.2.3-1 classification=seed reason=dependency foreign=false optional=false optional_of=- required_by=-
protected (1):
  app 4.5.6-1 reasons=explicit required_by=- optional_of=-
hold exclusions: none
backup: modified backup files may be saved as .pacsave during removal
```

Warning stderr line (exact format):

```text
pscku: warning: modified backup files may be saved as .pacsave during removal [remove.backup_files]
```

```sh
pscku --json --dry-run remove --orphans
```

```json
{
  "schema": "pscku.output.v1",
  "ok": true,
  "command": "remove",
  "data": {
    "dry_run": true,
    "operation": "remove",
    "plan_digest": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    "requires_confirmation": true,
    "requires_review": false,
    "changes": {
      "install": [],
      "upgrade": [],
      "remove": [
        {"name": "lib", "version": "1.2.3-1", "source": null, "action": "remove"}
      ]
    },
    "manual_effect_flags": [],
    "freshness": [
      {
        "source": {"kind": "official", "id": "extra"},
        "offline": false,
        "stale": false,
        "fetched_at": "2026-12-20T10:00:00Z",
        "revision": null,
        "age_seconds": 120
      }
    ],
    "orphans": {
      "include_foreign": false,
      "include_optional": false,
      "keep": [],
      "no_op": false,
      "candidates": [
        {
          "name": "lib",
          "version": "1.2.3-1",
          "classification": "seed",
          "reason": "dependency",
          "foreign": false,
          "optional": false,
          "optional_of": [],
          "required_by": []
        }
      ],
      "protected": [
        {
          "name": "app",
          "version": "4.5.6-1",
          "reasons": ["explicit"],
          "required_by": [],
          "optional_of": []
        }
      ]
    }
  },
  "error": null,
  "warnings": [
    {
      "code": "remove.backup_files",
      "message": "modified backup files may be saved as .pacsave during removal"
    }
  ]
}
```

Zero-candidate dry-run human output is exactly two lines (no prompt; JSON
contains `orphans.no_op: true` and empty non-null arrays):

```text
remove --orphans plan sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd
no orphan candidates; nothing to remove
```

Completed real non-empty output uses the existing `completedData` fields with
**no `freshness` and no top-level `plan_digest`**, plus the same optional
`orphans` object. `--include-foreign`/`--include-optional` add their fixed
warnings in order; `metadata.stale` (if stale) is first; `remove.backup_files`
is last and absent on a no-op. A held dependency matching `HoldPkg` appears in
`protected` with reason token `hold` and in `hold exclusions`; a non-empty
preview includes the `opt-in:` lines only for enabled opt-ins, and real
execution proceeds to pacman's preserved default-No `HoldPkg` prompt
(`--yes` never pre-answers it).

### 12.4 AUR review and separate install

AUR review requires an interactive TTY and typed `approve`; non-interactive runs
cannot create approval and `--yes` is not an `aur` option:

```sh
pscku --no-input --json aur review example-aur
# exit status: 5; code review.required
```

```json
{
  "schema": "pscku.output.v1",
  "ok": false,
  "command": "aur.review",
  "data": null,
  "error": {
    "code": "review.required",
    "message": "interactive review and typed approval of the AUR package are required",
    "details": {
      "pkgbase": "example-aur",
      "hint": "run interactively and type 'approve' after reviewing the exact commit and file hashes"
    }
  },
  "warnings": []
}
```

A successful interactive review writes a durable record with schema
`pscku.aur.approval.v1` under `$XDG_STATE_HOME/pscku/v1/approvals/` binding
`pkgbase` + exact commit + each reviewed file's mode (`100644`/`100755`) and
SHA-256 content hash. `aur build`
requires that record and uses the fixed `bwrap` sandbox with network off by
default. `aur install` is a separate explicit step and fails closed in v1:

```sh
pscku --json aur install example-aur
# exit status: 5; code policy.verified_staging_unavailable
```

```json
{
  "schema": "pscku.output.v1",
  "ok": false,
  "command": "aur.install",
  "data": null,
  "error": {
    "code": "policy.verified_staging_unavailable",
    "message": "verified root-side staging for AUR/external artifacts is unavailable in v1",
    "details": {
      "pkgbase": "example-aur",
      "hint": "build does not authorize installation; no local package path is passed to root"
    }
  },
  "warnings": []
}
```

### 12.5 Source management

```sh
pscku --json source add example https://example.invalid/manifest.json \
  --kind manifest \
  --fingerprint 0123456789ABCDEF0123456789ABCDEF01234567 \
  --key-file /path/to/example-public-key.asc
```

```json
{
  "schema": "pscku.output.v1",
  "ok": true,
  "command": "source.add",
  "data": {
    "source": {
      "id": "example",
      "kind": "manifest",
      "location": "https://example.invalid/manifest.json",
      "fingerprints": ["0123456789ABCDEF0123456789ABCDEF01234567"],
      "allowed_origins": [],
      "enabled": true,
      "limits": {
        "manifest_bytes": 1048576,
        "signature_bytes": 65536,
        "max_packages": 4096,
        "max_package_bytes": 2147483648,
        "staleness_seconds": 86400
      }
    }
  },
  "error": null,
  "warnings": []
}
```

```sh
pscku --json source list
pscku --json source disable example
pscku --json source enable example
pscku source remove example
```

`source.list` returns `data.sources` in registry order; `source.enable`/`disable`
return the updated `data.source`. `--key-file` imports public keys into
`$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` only after fingerprint verification.
`source.remove` requires interactive typed confirmation of the exact id before
returning `data.removed.id` and deleting the registry entry, per-source rollback
state, and managed keyring; noninteractive or declined removal deletes nothing. `source add` verifies every `--key-file`
fingerprint matches configured fingerprints; unsigned/no-fingerprint and mismatched
key material fail closed.

Credentials in a source URL are rejected without echoing them:

```sh
pscku source add bad 'https://user:secret@example.invalid/manifest.json' \
  --fingerprint 0123456789ABCDEF0123456789ABCDEF01234567
# exit status: 2
```

```text
pscku: error: source location must not contain credentials [usage.invalid_argument]
hint: supply an https URL without userinfo, query, or fragment
```

### 12.6 Doctor, upgradeable, and version

```sh
pscku --json doctor
```

```json
{
  "schema": "pscku.output.v1",
  "ok": true,
  "command": "doctor",
  "data": {
    "healthy": true,
    "checks": [
      {"id": "config.load", "status": "ok", "message": "configuration is valid"},
      {"id": "pacman.version", "status": "ok", "message": "pacman is available"},
      {"id": "state.permissions", "status": "ok", "message": "state root is private"}
    ]
  },
  "error": null,
  "warnings": []
}
```

`doctor` is always read-only and never repairs; `repair` is the separate explicit
pscku-owned recovery command (confirmation required, never touches pacman
DB/locks/package files). If any doctor check has `status: "error"`, the envelope
is `ok: false` with `error.code: "doctor.findings"`, exit `1`, `data: null`, and
the checks in `error.details.checks`.

```sh
pscku --json upgradeable
```

```json
{
  "schema": "pscku.output.v1",
  "ok": true,
  "command": "upgradeable",
  "data": {
    "items": [
      {
        "name": "firefox",
        "current_version": "127.0-1",
        "candidate_version": "128.0-1",
        "source": {"kind": "official", "id": "extra"},
        "ignored": false
      }
    ],
    "freshness": [
      {
        "source": {"kind": "official", "id": "extra"},
        "offline": false,
        "stale": false,
        "fetched_at": "2026-12-20T10:00:00Z",
        "revision": null,
        "age_seconds": 120
      }
    ]
  },
  "error": null,
  "warnings": []
}
```

```sh
pscku --json version
```

```json
{
  "schema": "pscku.output.v1",
  "ok": true,
  "command": "version",
  "data": {"name": "pscku", "version": "0.5.0"},
  "error": null,
  "warnings": []
}
```

### 12.7 Validation, injection, and policy failures

```sh
pscku --json install -- '--overwrite=*'
# exit status: 2
```

```json
{
  "schema": "pscku.output.v1",
  "ok": false,
  "command": "install",
  "data": null,
  "error": {
    "code": "usage.invalid_target",
    "message": "invalid package target",
    "details": {
      "argument_index": 1,
      "reason": "targets must not begin with '-'"
    }
  },
  "warnings": []
}
```

The leading `--` ends option parsing, but does not bypass package-name validation;
no option-looking string is forwarded to pacman.

```sh
pscku --source external install foo
# exit status: 5; code policy.source_unsupported; no resolution/elevation
pscku --config a.json --no-config list
# exit status: 2; code usage.conflict
pscku --color=always --no-color list
# exit status: 2; code usage.conflict
pscku --quiet --verbose list
# exit status: 2; code usage.conflict
pscku --json --dry-run remove --recursive -- firefox
# exit status: 2; code usage.unknown_flag; recursive remove is not a v1 option
pscku --json --dry-run remove --no-save -- firefox
# exit status: 2; code usage.unknown_flag; no-save is not a v1 option
pscku --json install -- base
# exit status: 2; code usage.invalid_target; group targets are not expanded
```

```sh
pscku --root /mnt/target --yes --json install -- firefox
# exit status: 5; code policy.root_override_denied; no elevation or mutation
```

```sh
pscku --offline --json --yes upgrade
# exit status: 3; code offline.refused; no network, elevation, or mutation
```

```sh
pscku --json --dry-run --plan-digest sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff \
  install -- firefox
# exit status: 5; code plan.stale; no elevation
```

An unresolved previous operation blocks new mutations until acknowledged with
`pscku repair --acknowledge-operation ...`:

```sh
pscku --json install -- firefox
# exit status: 5; code state.unresolved_operation; no elevation
```

```sh
pscku --json repair --acknowledge-operation op-abc123 --resolution no-change-verified
# exit status: 5; code consent.required (or cancelled) unless confirmed on a TTY
```

**v0.5 orphan validation, root, fail-closed examples (illustrative):**

```sh
pscku --json --dry-run remove --orphans -- firefox
# exit status: 2; code usage.invalid_argument; details include command "remove", option "--orphans", argument_index for the first operand
pscku --json --root /mnt/target --dry-run remove --orphans
# exit status: 2; code usage.unsupported_flag; command "remove", option "--root"; rejected at step 4 before euid/config/alternate DB
pscku --json --dry-run remove --recursive -- firefox
# exit status: 2; code usage.unknown_flag
pscku --json --dry-run remove --no-save -- firefox
# exit status: 2; code usage.unknown_flag
pscku --dry-run remove --orphans --keep=lib --keep=lib --keep=extra
# duplicate keep values validate then deduplicate; missing keep names fail package.not_found (4) with sorted missing names
```

```json
{
  "schema": "pscku.output.v1",
  "ok": false,
  "command": "remove",
  "data": null,
  "error": {
    "code": "usage.invalid_argument",
    "message": "remove --orphans takes no operands",
    "details": {
      "command": "remove",
      "option": "--orphans",
      "argument_index": 1
    }
  },
  "warnings": []
}
```

Running any executed `remove --orphans` (including `--dry-run`, a zero-candidate
no-op, or one with post-syntax operands) under euid 0 fails before environment/
path/config/runner/prompt/stdin with environment-free emission:

```json
{
  "schema": "pscku.output.v1",
  "ok": false,
  "command": "remove",
  "data": null,
  "error": {
    "code": "policy.root_execution_denied",
    "message": "remove --orphans must not run as root",
    "details": {"command": "remove"}
  },
  "warnings": []
}
```

After config resolution, a non-host/alternate resolved root fails with details
exactly `{"operation":"remove","reason":"alternate_root_unsupported"}`:

```json
{
  "schema": "pscku.output.v1",
  "ok": false,
  "command": "remove",
  "data": null,
  "error": {
    "code": "policy.root_override_denied",
    "message": "alternate roots are not supported for remove --orphans",
    "details": {"operation": "remove", "reason": "alternate_root_unsupported"}
  },
  "warnings": []
}
```

Fail-closed planning examples (all with `ok:false`, `data:null`, no executable
plan, no elevation/logging): unknown install reason ->
`policy.refused` (`5`) reason `installed_reason_unknown`; self-dependency or
malformed metadata -> `policy.refused` (`5`) reason `installed_metadata_invalid`;
graph/output caps -> `policy.refused` (`5`) reason `graph_limit_exceeded`;
target caps -> `policy.refused` (`5`) reason `target_limit_exceeded`; zero
configured repositories or missing configured repo DB -> `source.unavailable`
(`3`) reason `sync_repository_missing`; missing/unsafe local dir ->
`source.unavailable` (`3`) reason `local_db_unavailable`; missing/malformed/
unsafe `ALPM_DB_VERSION` marker -> `source.unavailable` (`3`) reason
`local_db_version_invalid`; configured repos with empty/invalid `-Slq` output or
symlinked/non-regular/empty sync DB -> `source.unavailable` (`3`) reason
`sync_db_unavailable` (never all-foreign success, `--include-foreign` never
overrides); unsupported ALPM marker/DB version -> `source.unavailable` (`3`)
reason `local_db_unavailable`; missing keep names -> `package.not_found` (`4`, details
`{"operation":"remove","targets":[<sorted missing keep names>]}`); `--keep` caps
-> `usage.invalid_argument` (`2`) reason `too_many_values` or
`value_bytes_exceeded`; supplied digest mismatch -> `plan.stale` (`5`) reason
`plan_digest_mismatch`; second snapshot failure -> `plan.stale` (`5`) reason
`revalidation_failed`; digest drift -> `plan.stale` (`5`) reason
`plan_context_drift`; acquisition `-Qii` failure -> `source.unavailable` (`3`)
reason `local_db_unavailable`; `-Slq` failure -> `source.unavailable` (`3`)
reason `sync_db_unavailable`; preflight `EACCES`/`EPERM` ->
`environment.permission` (`3`) reason `orphan_preflight_permission`; clean-stderr
malformed query output -> `policy.refused` (`5`) reason
`installed_metadata_invalid`; strict config syntax/validation failures ->
`config.syntax` (`3`), while missing/unreadable host pacman config or loader
I/O failures -> `config.unreadable` (`3`) reason `pacman_config_unreadable`.
Exact error rows/details are in Section 8.2.2.

### 12.8 Logs lifecycle (v0.4, illustrative)

The following synthetic examples illustrate the v0.4 `logs` surface; exact
templates and validation rules are owned by
[`logs-cli-v0.4.md`](logs-cli-v0.4.md). No test execution is claimed here.

```sh
pscku --json logs status
```

```json
{
  "schema": "pscku.output.v1",
  "ok": true,
  "command": "logs.status",
  "data": {
    "exists": false,
    "truncated": false,
    "scanned_entries": 0,
    "scan_limit": 1024,
    "unknown_entries": 0,
    "streams": {
      "operational": {
        "active_exists": false,
        "active_bytes": 0,
        "rotated_files": 0,
        "rotated_bytes": 0,
        "total_bytes": 0,
        "lock_exists": false
      },
      "audit": {
        "active_exists": false,
        "active_bytes": 0,
        "rotated_files": 0,
        "rotated_bytes": 0,
        "total_bytes": 0,
        "lock_exists": false
      }
    }
  },
  "error": null,
  "warnings": []
}
```

Non-root `pscku --json logs show` on a present logs directory returns the
bounded prefix `data` shape with `records` entries in deterministic order
(operational before audit; descending canonical rotations then active file;
ascending line numbers), or fails with `logs.corrupt` (exit `1`, `data:null`,
exact record/directory details) on the first invalid record or scan overflow.
A schema-valid record example:

```json
{
  "schema": "pscku.output.v1",
  "ok": true,
  "command": "logs.show",
  "data": {
    "exists": true,
    "truncated": false,
    "scanned_entries": 2,
    "scan_limit": 1024,
    "max_records": 512,
    "max_bytes": 8388608,
    "returned_records": 1,
    "returned_bytes": 318,
    "unknown_entries": 0,
    "records": [
      {
        "stream": "operational",
        "file": "pscku.log",
        "line": 1,
        "record": {
          "schema_version": "1",
          "ts": "2026-12-20T15:04:05.123Z",
          "level": "WARN",
          "event": "build.finish",
          "app_version": "0.5.0",
          "component": "builder",
          "invocation_id": "c1f6b7e2a4d94e2f8b3c5a6d7e8f9012",
          "seq": 42,
          "result": "failure",
          "error_code": "build.failed",
          "duration_ms": 1234,
          "exit_code": 4,
          "sandbox": "bwrap",
          "log_retained": false,
          "commit": "0123456789abcdef0123456789abcdef01234567",
          "package_base": "example",
          "redaction_version": "1"
        }
      }
    ]
  },
  "error": null,
  "warnings": []
}
```

`pscku --json logs purge --dry-run` is a zero-write/no-prompt/no-lock preview
that returns `dry_run:true`, predicted summary counts, and zero
`vanished_*`/`locks_created`:

```json
{
  "schema": "pscku.output.v1",
  "ok": true,
  "command": "logs.purge",
  "data": {
    "dry_run": true,
    "exists": true,
    "summary": {
      "operational_files": 2,
      "operational_bytes": 2300,
      "audit_files": 1,
      "audit_bytes": 500,
      "total_files": 3,
      "total_bytes": 2800,
      "vanished_files": 0,
      "vanished_bytes": 0,
      "unknown_entries_preserved": 1,
      "locks_created": 0
    }
  },
  "error": null,
  "warnings": []
}
```

Real `pscku logs purge` requires interactive stdin+stderr TTYs and default-No
confirmation; non-TTY or `--no-input` fails `consent.required` (`5`) before
scanning/prompt/stdin, and `--yes` is `usage.unsupported_flag` (`2`). All
executed `logs.*` commands under euid 0 fail `policy.root_execution_denied`
(`5`) with `details:{"command":"logs.<verb>"}` before environment/path access.


## 13. v1 boundaries and deferred items

- No arbitrary `pacman`/`makepkg` flag pass-through, no aliases, no standalone
  refresh command, no shell completion contract, and no `cache clear` or
  configurable cache budget/eviction CLI are part of this CLI v1/v0.3. v0.3
  adds only the explicit `cache status|verify|prune` lifecycle group for the
  disposable AUR metadata cache (fixed limits, no new config keys), plus
  cache-backed AUR `search`/`info`; `doctor` is read-only; `repair` performs
  only idempotent pscku-owned state recovery/acknowledgment and limited
  `--cache-maintenance` (quarantine/usage recompute/protection; never LRU
  eviction), and neither touches package-system repair, rollback, or pacman
  lock/DB/cache/package-file changes.
- v0.4 adds only the explicit `logs status|show|purge` lifecycle group and
  best-effort local structured logging for eligible mutating operations, with
  no new config keys/env vars/aliases. No `logs tail`/`follow`/streaming,
  filtering/query language, line-range/file/path/root operands, `--yes`/
  unattended purge, `logs prune`/`logs clear` alias, compression, export,
  rotation trigger, retention tuning, repair/quarantine, or root access path is
  provided; `logs` commands never access approvals/consents/keyrings/source
  state/cache/workspaces/helper audit/pacman logs/journald. There is no logging
  disable config/flag/env switch, no build-log retention (`log_retained` always
  `false`), and no diagnostics bundle, telemetry, crash upload, or automatic
  upload in v0.4; local logs are user-owned, not tamper-proof, and `logs show`
  is strict structural validation/display only (bounded prefix; corruption after
  the stop point is undetected).
- **v0.5 adds only `remove --orphans`** (zero operands; `--include-foreign`,
  `--include-optional`, per-invocation `--keep`) with strict read-only
  `-Qii`/`-Slq` acquisition, strict `pacmanconf.LoadStrict`/preflight,
  protected-root/default foreign/optional policy, self-dependency/unknown-reason
  and malformed-metadata blockers, fixed caps, domain-separated plan digests and
  revalidation, exact preview/output/warnings, euid-0 refusal including dry-run,
  `--root` rejection and alternate-root denial, and the unchanged helper close
  grammar plus unchanged v0.4 logging schema/events; no new config keys/env/
  durable requested-keep store and no production config-path seam. It adds no
  `--recursive`, `--no-save`, `--nosave`, `-Rs`, `-Rns`, `-Rc`, `-Rss`,
  `--nodeps`, `--dbonly`, `--noscriptlet`, `--noconfirm`, sync refresh/network,
  DB/`%REASON%` rewrite, or rollback. Normative v0.5 contracts are
  [`orphans-cli-v0.5.md`](orphans-cli-v0.5.md),
  [`orphans-architecture-v0.5.md`](orphans-architecture-v0.5.md),
  [`orphans-test-v0.5.md`](orphans-test-v0.5.md),
  [`orphans-release-v0.5.md`](orphans-release-v0.5.md), and the authoritative
  [`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md)
  appendix.
- `remove --recursive` and `remove --no-save` remain deferred/rejected
  (`usage.unknown_flag`, `2`) until separately reviewed helper action variants
  exist; ordinary `remove` still accepts exact installed names only via the
  unchanged `pacman -R` action and `remove --orphans` sends only the exact sorted
  target list to that same action.
- Real package mutations are interactive-only in v1; there is no unattended,
  non-TTY, or `--no-input` mutation path (`policy.unattended_unsupported`, `5`).
- External-source and AUR artifact installation remain gated on a separately
  designed root-side verified staging capability and future root-owned hook-policy
  enforcement. `aur install` always fails closed with
  `policy.verified_staging_unavailable` (`5`) in v1; external manifests lack
  dependency metadata and external package resolution requiring it fails closed
  until a verified pacman-repo adapter contract/verified metadata exists;
  the registry rejects `pacman-repo` kind in v1 (`policy.source_unsupported`,
  `5`).
- There is no GUI password/askpass/`zenity`/`kdialog`/`sudo -S` support and no
  elevation/desktop configuration keys, environment selectors, or fallback chains;
  authentication is only the administrator-configured fixed system elevator
  launching `/usr/lib/pscku/pscku-helper`. v1 emits no desktop notifications and
  invokes no desktop/notification helper; the desktop surface is dormant/future.
- Provider (`PROVIDER`) selection is the only v1 interactive choice; groups,
  conflicts/replacements, ignored explicit targets, origin changes, and AUR
  multi-pkgbase ambiguity never get interactive choice prompts (Sections
  3.3/3.4/3.9/9.1). Ignored dependency/provider candidates are warning-only skips
  (`planner.dependency.ignored`), blocking only as `dependency.unresolved` (`4`)
  if none remain.
- There are no hook review commands/keys in v1; official installs preserve host
  pacman hooks, local/AUR/external installs stay blocked pending root-owned hook
  policy, and completed results honestly report `manual_effect_flags`. AUR build/
  check dependencies must already be satisfied in the fixed admin-provisioned
  `bwrap` rootfs; v1 never auto-installs them and reports unmet dependencies as
  `build.failed` (`1`) with `planner.build.dependency_unmet` diagnostics.
- `--root` is unprivileged read-only alternate-root inspection only; plans for a
  non-host root never authorize mutation.
- Exact human formatting, pager policy, localization, and optional future JSON
  streaming/JSON Lines event output are not v1 compatibility promises. Scripts
  must rely on the envelope, exit codes, and stable fields documented above.
- The full v1 contract surface is not entirely implemented or verified; v0.5.0
  is the current implementation target documented in `README.md`/`docs/usage.md`
  (including the v0.3 cache/AUR/offline contracts, the v0.4 `logs` lifecycle
  and structured logging contracts in
  [`logs-cli-v0.4.md`](logs-cli-v0.4.md),
  [`logging-integration-v0.4.md`](logging-integration-v0.4.md),
  [`logging-architecture-v0.4.md`](logging-architecture-v0.4.md),
  [`logging-audit-resolutions-v0.4.md`](logging-audit-resolutions-v0.4.md),
  and [`logging-test-v0.4.md`](logging-test-v0.4.md), and the v0.5 orphan
  contracts [`orphans-cli-v0.5.md`](orphans-cli-v0.5.md),
  [`orphans-architecture-v0.5.md`](orphans-architecture-v0.5.md),
  [`orphans-test-v0.5.md`](orphans-test-v0.5.md),
  [`orphans-release-v0.5.md`](orphans-release-v0.5.md), and the authoritative
  [`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md)
  appendix), while broader behaviors still require the implementation tests
  described here and in those contracts, including canary-secret leakage tests
  for argv, stderr/stdout, JSON, logs, state, keyring, and cache, plus helper/
  TTY/unattended/plan-digest/source-registry/offline/cache-lifecycle/log-
  lifecycle/logging-integration and v0.5 orphan strict-acquisition/preflight/
  protected-root/digest-revalidation/euid-root/refusal fixtures. This status
  header and contract make no test-result claim.
  Tests must cover helper/child stdio mapping (pacman stdout redirected to pscku
  stderr, stdout reserved for data/envelope, unrelated fds closed), canonical
  `Diagnostic` schema/lowercase stages, provider-only choices, AUR approval mode/
  hash invalidation, build dependency failure details, operation-id validation,
  noninteractive held-removal precedence (`policy.unattended_unsupported` before
  planner/`policy.holdpkg`), and `repair --cache-maintenance` isolation from
  pacman files.

## 14. Supersedes and deviations from research

Where earlier research and planner proposals/versions conflict with the
normative v1 decisions above, this section records the stricter v1 contract.
This follows `security-model.md`'s rule that where documents describe different
evolution stages, the stricter boundary applies; references below name the
historical research/planner versions being superseded, not current
`cli-contract.md` behavior:

1. **Fixed helper and no direct elevation of pacman (supersedes `pacman-backend.md`,
   `privilege-boundary.md` examples, and `minimal-runtime.md`).** v1 has one fixed
   root-owned non-setuid helper at `/usr/lib/pscku/pscku-helper`; administrator
   `sudo`/`doas`/`pkexec` policy may launch only that helper. Direct
   `sudo pacman`/`doas pacman`/`pkexec pacman`, root orchestration, user-configurable
   helper paths, and fallback chains are forbidden. Helper actions are exactly
   `install`, `remove` (`pacman -R` exact names only), and `full-upgrade`; caller
   `--noconfirm` is rejected; interactive mutations require a TTY and preserve
   pacman prompts; unattended/non-TTY/`--no-input` mutations fail
   `policy.unattended_unsupported` (`5`). Earlier "run pscku as root or re-exec
   pacman through sudo/doas/pkexec" proposals in `pacman-backend.md` and the
   direct elevator-to-pacman topology in `minimal-runtime.md` are superseded.
   v0.5 keeps that helper unchanged and still requires the exact-name target
   list; `remove --orphans` computes targets unprivileged and passes only the
   exact sorted candidate names to the same `remove` action (no new action/wire/
   request/audit fields).
2. **Remove semantics narrowed, then amended for v0.5 orphan mode (supersedes
   `cli-ux.md`, `pacman-backend.md`, and planner `recursive_remove`/`no_save`
   request options for CLI v1 where conflicting).** v1 remove accepts exact
   installed names and maps to `pacman -R --color never -- <names>`, preserving
   `.pacsave`; CLI supply of `--recursive` or `--no-save` consistently fails
   `usage.unknown_flag` (`2`) before planner input construction and remains
   deferred. **v0.5 supersedes the deferred `--include-foreign`/
   `--include-optional`/protected-root orphan-policy wording for `remove
   --orphans` only:** those options plus per-invocation `--keep` are implemented
   with zero operands (`remove --orphans`), deterministic protected-root
   selection (explicit/unknown-reason blocker/`--keep`/`HoldPkg`/default foreign/
   optional protection), fail-closed strict config/acquisition, and the unchanged
   exact-target `pacman -R` helper semantics; they are not available to ordinary
   `remove` or other commands. `--recursive`/`--no-save` remain deferred/unknown
   and the exact `pacman -R` target-list semantics remain.
3. **AUR is never part of `install` and has no automatic fallback (supersedes
   historical `external-sources.md` AUR fallback precedence, historical
   `transaction-planner.md` `AUR_FALLBACK`/AUR-selector-in-install behavior, and
   historical `cli-ux.md` `--aur`/
   `--no-aur`/source flags on install).** v1 exposes explicit
   `pscku aur search|info|review|build|install`; `install` is official-repository
   only and never auto-searches/selects/builds AUR or external sources.
   `--aur`/`--no-aur` are removed; `--source auto|official|external|aur` remains
   only for read-only `search`/`info`; `sources.order` remains a read-only
   ordering permutation and never enables install fallback. Non-official selection
   for mutations fails `policy.source_unsupported` (`5`). AUR approval is stored
   as `pscku.aur.approval.v1` under `$XDG_STATE_HOME/pscku/v1/approvals/`; builds
   require valid approval and fixed `bwrap`; network requires explicit
   `--allow-network` TTY confirmation; `install_after_build=true` is rejected;
   `aur install` fails closed with `policy.verified_staging_unavailable` (`5`);
   `aur.build.backend` is closed enum `bwrap|nspawn|podman` (invalid
   enum/type/unknown keys are config errors `config.enum`/`config.type`/`config.unknown_key`, `3`);
   schema-valid non-`bwrap` values `nspawn`/`podman` are recognized but
   unsupported in v1 and fail `sandbox.unavailable` (`3`). Approval file entries bind
   `path`+`mode` (`100644`/`100755`)+SHA-256 hash; mode/content/rename/delete/
   symlink/commit changes invalidate approval. Unmet `build_depends`/
   `check_depends` in the fixed admin-provisioned rootfs fail `build.failed` (`1`)
   with canonical `planner.build.dependency_unmet` diagnostic details; v1 never
   auto-installs AUR build dependencies. AUR multi-pkgbase ambiguity is an ordered
   `choice.required` error directing rerun with an exact pkgbase (no interactive
   pkgbase selection).
4. **No GUI password/askpass/desktop elevation support (supersedes
   `x11-xfce.md` `zenity --password`/sudo askpass and direct `sudo`/`pkexec`
   pacman proposals, `wayland.md` `sudo -S`/arbitrary askpass/fallback chains and
   `PSCKU_DESKTOP_OVERRIDE`, `minimal-runtime.md` askpass helper, and
   `privilege-boundary.md` optional askpass/GUI examples).** v1 adds no GUI
   password, askpass, `zenity`/`kdialog`, or `sudo -S` support; no `PSCKU_ELEVATE`
   or `PSCKU_DESKTOP_OVERRIDE`; no inherited `SUDO_ASKPASS`/`ASKPASS` or `PATH`
   helper selection; no elevation/desktop config keys; no cross-backend fallback
   after cancel/failure. Authentication is solely the administrator-configured
   fixed system elevator launching the fixed helper. v1 emits no desktop
   notifications and invokes no notification helper (desktop surface dormant/
   future). Helper/child stdio mapping is fixed: stdin/stderr TTY inherited,
   pacman stdout redirected to pscku stderr, stdout reserved for data/envelope,
   unrelated fds closed.
5. **Plan digest, preview, and canonical diagnostics (supersedes earlier
   `transaction-planner.md` draft versions that deferred numeric assignment and
   returned blocked `data.plan`).** v1 adds `--plan-digest <sha256>` to
   `install`/`remove`/`upgrade`, includes `plan_digest` in dry-run JSON,
   revalidates snapshot/config/installed/root/policy context immediately before
   elevation, and fails drift/mismatch with `plan.stale` (`5`; mapping planner
   `planner.plan.stale`/`planner.plan.digest_mismatch`). Blocked previews return
   `ok: false`/`data: null` with canonical `Diagnostic` objects in
   `error.details.diagnostics` rather than a successful blocked `data.plan`, and
   dry-run data carries `plan_digest` + `changes` + optional plan details within
   `pscku.output.v1`. The canonical `Diagnostic` shape is exactly the lowercase
   stage/field object in Section 7.3 with no schema or uppercase stage fields.
6. **Dry-run network boundary (supersedes earlier `transaction-planner.md`
   draft dry-run "no network" wording for the CLI layer).** While planner
   `resolve` remains pure, CLI dry-run in online mode may perform read-only network metadata
   requests to build an in-memory snapshot; dry-run must not write cache, state,
   journal, or approvals or mutate the package system.
7. **External registry, keys, and GPG contract (narrows `external-sources.md`/
   `signatures.md` for v1).** `pscku.sources.v1` is fixed at
   `$XDG_CONFIG_HOME/pscku/sources.json` with strict owner/mode/no-symlink checks
   and the required `id`/`kind`/`location`/`fingerprints`/`allowed_origins`/
   `enabled`/`limits` schema; unsigned/no-fingerprint and local no-fingerprint
   sources are rejected by this narrower v1 policy; `source enable|disable` is
   added; `source remove` requires explicit destructive confirmation; `--key-file`
   imports public keys into pscku's managed keyring at
   `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` with fingerprint verification;
   manifest verification uses fixed `/usr/bin/gpg` with sanitized environment,
   private homedir, strict `--status-fd` parsing, and fail-closed expiry/revocation/
   unknown-key handling (no user `gpg.conf`/agent environment). v1 accepts only
   `kind: "manifest"`; `pacman-repo` sources fail `policy.source_unsupported`
   (`5`) at add/load until a verified adapter contract exists. External manifest
   v1 lacks dependency metadata; resolution requiring it fails closed
   `policy.metadata_unavailable` (`5`) until verified metadata/adapter exists.
8. **Offline/staleness and `--root` clarified (narrows `cache-offline.md`).**
   Offline mutations fail `offline.refused` (`3`); cached metadata is labeled
   offline/stale with `fetched_at`/`revision`/`age_seconds`; stale/missing
   external/AUR metadata blocks new plans; v1 has no silent stale override/
   `--allow-stale`; upgrade dry-run uses existing sync DBs with explicit stale
   age warning (no implicit refresh); `--root` is an
   unprivileged read-only alternate root with root/DB/cache/lock/hook identity in
   plan context/digest, never forwarded to the helper, and non-host-root plans
   cannot authorize mutation.
9. **Hook policy narrowed (supersedes `hooks-policy.md` review modes/commands for
   v1).** Official installs preserve host pacman hook config; there are no hook
   review commands or keys in v1; AUR/external/local installs are blocked until
   root-owned hook-policy enforcement exists; completed results include
   `manual_effect_flags` and never infer hook success from exit `0`.
10. **Root invocation restrictions (sharpens `privilege-boundary.md`/
    `minimal-runtime.md`).** euid 0 refuses mutating/build commands and never
    reads/writes user config/state/cache/logs; read-only root invocations are
    allowed only with root-owned non-user-writable paths or refused with
    `policy.root_execution_denied` (`5`).
11. **Helper audit sink exception (narrows `logging-privacy.md`).** User logs stay
    under `$XDG_STATE_HOME/pscku/logs/`; the fixed root-owned helper audit sink
    `/var/log/pscku/helper-audit.jsonl` (dir `0700`/file `0600`, fail-closed
    before spawn) is the only `/var/log` pscku record and is written only by the
    helper.
12. **Color precedence and quiet mapping (aligns with `config-format.md`;
    supersedes historical research/cli-ux draft wording that treated `NO_COLOR`
    as always overriding explicit config).** Explicit CLI color overrides
    all; config/profile `ui.color=always/never` may override `NO_COLOR`; `auto`
    honors non-empty `NO_COLOR`, `TERM=dumb`, and TTY; `--json` always uncolored.
    `--quiet`/`--verbose` map to `ui.verbosity` overrides and never change JSON
    schema or hide security warnings/mutation results.
13. **Choice surface narrowed (supersedes earlier planner/provider-choice draft
    extensions in historical planner versions).** The planner/CLI `Choice` types
    are v1-narrowed to `PROVIDER` only. Group targets fail
    `usage.invalid_target` (`2`); pre-known inner/outer/replacement conflicts,
    ignored explicit targets, and origin changes fail `policy.refused` (`5`) with
    no interactive override or consent. Ignored dependency/provider candidates
    are warning-only skips (`planner.dependency.ignored`, exit `0` if otherwise
    successful) and block only as `planner.dependency.missing`/
    `dependency.unresolved` (`4`) if none remain. AUR multi-pkgbase ambiguity is
    an ordered `choice.required` error. The mapping table in Section 8.3 is the
    complete canonical mapping, including the planner extension rows enumerated
    there.
14. **Recovery/cache-maintenance API (supersedes earlier `recovery-model.md`/
    planner/state draft versions that left cache maintenance outside the CLI).** `pscku repair` includes
    `--cache-maintenance` (exclusive pscku cache-maintenance lock, owned
    temp/orphans/usage/quarantine only), `--acknowledge-operation` with validated
    operation-id grammar and `state.operation_not_found` (`4`), and
    `state.unresolved_operation` (`5`). It never touches pacman DB/locks/cache/
    package files, and `doctor` remains read-only. Earlier planner/security draft
    versions are superseded to the extent they lack these CLI-visible contracts.
15. **Supersession wording and `state` keyring location.** The managed keyring
    path is `$XDG_STATE_HOME/pscku/v1/keyrings/<id>/` (not historical
    `$XDG_CONFIG_HOME` proposals). Historical research/planner versions that used
    a different keyring root, allowed `pacman-repo` kind, or described interactive
    group/conflict/AUR choices are superseded; this aligns with the stricter-boundary
    rule in `security-model.md`.

16. **v0.3 advisory AUR metadata cache and cache lifecycle (extends the v1
    cache/offline boundary; supersedes the v0.2 unconditional offline AUR
    failure).** v0.3 adds a disposable normalized AUR RPC metadata cache under
    `<cache>/pscku/v1/entries/aur-rpc` and
    `blobs/sha256` with fixed constants (300 s online TTL, 60 s touch interval,
    256 MiB class cap, 8 MiB entry combined, 16 KiB entry record, 10,000-entry/
    16-depth lifecycle scan, 1 GiB verify read budget, 256 findings) and no
    config keys. Online AUR `search`/`info` reuses fresh entries, refreshes
    expired/rollback entries, allows transport-only fallback to a valid stale
    entry (`offline:false, stale:true`), never caches empty/error/partial
    results, and under euid 0 runs no-cache-write after read-only admission.
    Offline AUR `search`/`info` and explicit `--source aur` replay valid cached
    snapshots read-only zero-write (`offline:true, stale:true`, TTL irrelevant)
    and fail `offline.metadata_unavailable` (`3`) on missing/corrupt entries;
    auto offline search keeps warning `source.unavailable` on miss/corruption
    and auto offline info keeps unresolved-target `offline.metadata_unavailable`
    details. `cache status`/`cache verify` are read-only zero-write and never
    read config/registry/state or create locks (no quarantine; verify findings/
    incomplete scan return additive `cache.corrupt`, exit `1`, bounded details,
    `checked_bytes` = canonical blob bytes only; verify validates top-level
    metadata of `workspaces/`, `git/`, `tmp/`, and `quarantine/` without
    descending/counting their contents); all cache commands never modify state,
    while `cache prune` (real and `--dry-run`) performs only a bounded read-only
    state-reference snapshot (shared existing state lock only, released before
    cache scanning). `cache prune --dry-run` is no-prompt/no-write; real
    `cache prune` requires interactive stdin+stderr TTYs, default-No prompt,
    rejects `--yes`, refuses euid 0 including `--dry-run`
    (`policy.root_execution_denied`, `5`), revalidates each planned leaf before
    unlink with preview-drift `plan_changed` abort and actual summary, and
    deletes only allowlisted cache garbage/corrupt metadata/symlinks/orphans and
    LRU-evicted AUR entries to cap under state-reference protection (quarantine
    allowlists include production 8-hex cache IDs and legacy 4-hex IDs plus
    repair `q-<16hex>`). Online
    commit/size/cap/scan failures use additive `cache.limit` (`1`, details
    `operation`,`limit` in `entry_record`/`entry`/`class`/`scan`,`cap_bytes`,
    `required_bytes`). Ordinary reads/offline replay/status/verify/dry-run
    never quarantine, modify, or delete cache entries/blobs and never write
    cache/state (the sole narrow online exception is cache commit quarantining
    a pre-existing corrupt blob at the same digest under the strict per-blob
    lock before replacement); repair keeps `state.corrupt` mapping and its
    confirmation-gated
    `repair --cache-maintenance` quarantine/usage recompute (accepting legacy
    and new AUR entries, enforcing strict new aur-rpc metadata/bounds while
    preserving legacy top-level v0.2 tolerance, failing closed on unsafe
    existing locks and chmodding only new lock fds, protecting valid
    AUR-entry/source-state blobs, never evicting to cap). Privacy: raw query terms/target lists/URLs/headers/raw
    bodies never appear in entry metadata, paths, snapshot request fields,
    quarantine reasons, lifecycle outputs, findings, or cache/offline/transport
    errors; normalized snapshots contain returned names/pkgbases/versions/
    descriptions, info queried names may equal returned names (target list
    inferable), immediate v0.2-compatible errors may include validated operands/
    returned names, and low-entropy key hashes are not cryptographic secrecy.
    Fixed limits are not configurable; `aur review`/`build`/`install` never use
    this cache.

17. **v0.4 logs lifecycle and structured logging (adds to v0.3; supersedes
    `logging-privacy.md` and `cli-ux.md` research proposals where they
    conflict).** v0.4 adds canonical `logs.status`, `logs.show`, and
    `logs.purge [--dry-run]`, help topics `logs`/`logs.status`/`logs.show`/
    `logs.purge`, and additive runtime code `logs.corrupt` (exit `1`). Every
    executed `logs.*` command (including `--dry-run`) refuses euid 0 with
    `policy.root_execution_denied` (`5`) before environment/path/scan/lock/
    prompt/stdin; help/version remain exit `0`; `logs` never loads config/
    profile/registry/state content or reads `PSCKU_CONFIG`/`PSCKU_PROFILE`/
    `PSCKU_OFFLINE`, and accesses only `LogsDir` plus ancestor safety checks.
    `logs status` is metadata-only, zero-write, and never reports
    `logs.corrupt`; `logs show` is zero-write strict-schema validation that
    fails closed `logs.corrupt` on the first invalid record with exact bounded
    details and displays schema-valid values structurally without semantic
    re-redaction; purge never parses JSONL content, `--dry-run` is zero-write/
    no-prompt/no-lock, and real purge requires interactive stdin+stderr TTYs,
    default-No confirmation, locks operational then audit under one aggregate
    `LockWait=2000` ms deadline, and only unlinks planned canonical active/
    rotated leaves while preserving unknown/noncanonical entries and persistent
    `.lock` sidecars. Canonical rotation grammar is shared
    `^[1-9][0-9]{0,17}$` (`.999` canonical; `.0`/`.01`/leading-zero/compressed
    names are unknown/preserved); fixed nonconfigurable limits are
    `MaxScanEntries=1024`, `MaxShowRecords=512`, `MaxShowBytes=8388608`,
    `MaxRecordBytes=16384`, `PurgeMaxRevalidateBytes=67108864` separately for
    preview and under-lock revalidation (total invocation `<=128 MiB`, no leaf
    `>64 MiB`), and `LockWait=2000` ms. Structured logging is best-effort,
    default-on for eligible real mutating operations only (read-only/dry-run/
    refused/`cache.*`/`logs.*`/help/version/euid-0 paths emit nothing and create
    no logs/state-root files), with no logging disable config/flag/env switch;
    `--quiet`/`--verbose`/`--json`/`--no-color`/`--offline`/`--no-config` do not
    change persistent log format/location. Fixed caps are operational `1 MiB`/
    `5` files (`active+rotated`)/`14 days` and audit `256 KiB`/`4` files/`90
    days` (no daily rotation, compression, user tuning, or build-log retention;
    `log_retained` is always `false`). Only typed allowlisted fields are
    emitted: no `target_names` on integration events, no package names/source
    IDs/URLs/paths/raw error or child output, and `package_base`/`commit` only
    on `build.*` and `approval.changed`; audit `approval.changed` is emitted
    only when a new durable `aur review` approval is created (`action="approve"`,
    `approval_kind="aur_review"`, 64-hex `approval_id`; reject/revoke not
    implemented). Record schema/redaction versions remain `"1"`; the only
    schema change is the additive `error_code` allowlisting on
    `transaction.start`/`transaction.finish`/`build.start`/`build.finish`; the
    reserved `path` field is unreachable/rejected. Diagnostics bundles,
    telemetry, crash upload, log streaming, and `PSCKU_NO_TELEMETRY`/logging
    consent purposes remain absent; `logs.*` never emit structured log/audit
    records; the fixed root helper audit sink is unchanged and separate. See
    [`logs-cli-v0.4.md`](logs-cli-v0.4.md),
    [`logging-integration-v0.4.md`](logging-integration-v0.4.md),
    [`logging-architecture-v0.4.md`](logging-architecture-v0.4.md),
    [`logging-audit-resolutions-v0.4.md`](logging-audit-resolutions-v0.4.md),
    [`logging-test-v0.4.md`](logging-test-v0.4.md), and
    [`../research/logging-privacy.md`](../research/logging-privacy.md).

18. **v0.5 orphan-removal contracts (adds to v0.3/v0.4; supersedes conflicting deferred
    remove wording).** v0.5 adds only `remove --orphans` with
    `--include-foreign`, `--include-optional`, and repeatable per-invocation
    `--keep`: zero operands; protection for explicit install reason, `--keep`,
    `HoldPkg` (strict config/fnmatch subset), foreign, and optional dependencies
    with explicit opt-ins/warnings; unknown reason, self-dependency (including
    via own `provides`; self-`provides` alone harmless), malformed metadata,
    missing/unsafe local dir (`local_db_unavailable`), missing/malformed/unsafe
    marker (`local_db_version_invalid`), missing sync dir/configured repo DB or
    zero repositories (`sync_repository_missing`), symlinked/non-regular/empty
    sync DB or empty/invalid sync output (`sync_db_unavailable`), preflight
    `EACCES`/`EPERM` (`environment.permission`, reason
    `orphan_preflight_permission`), clean-stderr malformed query output
    (`policy.refused`, `installed_metadata_invalid`), and strict config
    parse/validation failure (`config.syntax`; missing/unreadable host config or
    loader I/O failure `config.unreadable`) fail closed; no `%REASON%` rewrite,
    sync refresh/network, shell/pipe, durable
    requested/keep store, new config/env/lock/cache/state, or production
    config-path override seam. Acquisition is exactly `pacman -Qii --color
    never` then `pacman -Slq --color never` through one injected runner (bounded
    `LimitedExecRunner` in production) after strict `pacmanconf.LoadStrict` and
    fd no-follow read-only preflight. Plan digests are domain-separated and
    revalidated with reasons `plan_digest_mismatch`/`revalidation_failed`/
    `plan_context_drift`; dry-run keeps `plan_digest`+`freshness`, completed has
    neither `freshness` nor top-level `plan_digest`, and both add optional
    `orphans` only in orphan mode. The helper and logging schema/events/fields
    are unchanged; successful real non-empty executions emit only the existing
    four events after confirmation/revalidation/elevation request construction
    with `target_count` equal to the exact final helper operand count and no
    names. **Orphan-only euid/root supersession:** for `remove --orphans` only,
    every executed invocation including `--dry-run` refuses euid `0` with
    `policy.root_execution_denied` (exit `5`, details exactly
    `{"command":"remove"}`) at step 6 before env/path/config/runner/prompt/stdin
    via an environment-free emitter with no root read-only admission/logger;
    `--root` with `--orphans` is `usage.unsupported_flag` (exit `2`, command
    `"remove"`, option `"--root"`) at step 4; alternate/root config is
    `policy.root_override_denied` (exit `5`, details exactly
    `{"operation":"remove","reason":"alternate_root_unsupported"}`) before any
    query. Ordinary commands retain prior rules. See
    [`orphans-cli-v0.5.md`](orphans-cli-v0.5.md),
    [`orphans-architecture-v0.5.md`](orphans-architecture-v0.5.md),
    [`orphans-test-v0.5.md`](orphans-test-v0.5.md),
    [`orphans-release-v0.5.md`](orphans-release-v0.5.md), and the normative
    [`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md)
    appendix.
