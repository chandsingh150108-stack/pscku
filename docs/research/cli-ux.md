# CLI user-experience design research for pscku

**Status (v0.4.0 current implementation target):** Research and design proposal, dated 2026-12-20, historically retained below; **v0.4.0** is the current implementation target in this repository. **v0.3.0 historical partial implementation:** the CLI implements a narrowed command/option grammar (including the `cache status|verify|prune` group), help/version short-circuits, `pscku.output.v1` JSON envelope, stdout/stderr separation, TTY-only mutation/review/consent/prune gates, default-No prompts, exit-code families, and structured sanitized errors for the commands in [`../usage.md`](../usage.md). v0.3 adds cache lifecycle human/output templates and JSON shapes, zero-write read-only/offline behavior, euid-0 no-cache-write for online AUR metadata, cache-prune preview-drift cancellation, and the AUR cached/offline freshness note; historical v0.3 CLI/UX rules are in [`../design/cache-cli-test-v0.3.md`](../design/cache-cli-test-v0.3.md) and [`../design/cache-offline-v0.3.md`](../design/cache-offline-v0.3.md), amended by [`../design/cache-audit-resolutions.md`](../design/cache-audit-resolutions.md). **v0.4.0 logging surface:** the target adds an additive unprivileged `logs` group with canonical `logs.status` (`pscku logs status [options]`, read-only metadata-only zero-write), `logs.show` (`pscku logs show [options]`, read-only zero-write strict-schema reader), and `logs.purge` (`pscku logs purge [--dry-run] [options]`, mutating; `--dry-run` is a zero-write/no-prompt/no-lock preview); all take no operands, require only common presentation/help/version flags plus `--dry-run` on purge, and reject `--yes`/config/profile/offline/root/source/plan-digest/source/AUR/repair flags/`--kind pacman-repo` as `usage.unsupported_flag` (`2`). Help topics `logs`, `logs.status`, `logs.show`, and `logs.purge` work via `pscku logs --help`/`-h`, `pscku help logs ...`, dotted `help` forms, and command `--help`/`-h` (root help lists `logs` after `cache` and before `repair`; group help usage `pscku logs <status|show|purge> [options] [--] [operands...]` advertises no `--dry-run` at group level; purge help advertises `--dry-run` and never `--yes`); `pscku logs` without subcommand is `usage.missing_argument` (`2`) with `command:"logs"` and parser details `{"command":"logs","argument_index":<n>}`; unknown subcommands (`logs prune`) are `usage.unknown_command`; operands are `usage.invalid_argument` after the euid gate. Every executed `logs.*` command including `logs purge --dry-run` refuses euid 0 with `policy.root_execution_denied` (`5`, details only `{"command":"logs.<verb>"}`) before environment path resolution, stat/open/readdir, scanning, locking, prompting, or stdin; help/version short-circuits remain exit `0`; `logs` never loads config/profile/registry/state content or reads `PSCKU_CONFIG`/`PSCKU_PROFILE`/`PSCKU_OFFLINE` and accesses only `paths.Resolve().LogsDir` (`<state>/pscku/logs`) plus ancestor safety checks. `logs status` is metadata-only and never reports `logs.corrupt`; `logs show` validates untrusted JSONL against the closed schema and fails closed `logs.corrupt` (additive runtime code, exit `1`) on the first invalid record with exact bounded details, never echoes rejected raw content/paths, bounds output to 512 records/8 MiB, and displays schema-valid values structurally without semantic re-redaction; `logs purge` never parses JSONL content, requires interactive stdin+stderr TTYs and default-No confirmation on stderr for real execution (preview/prompt on stderr, JSON stdout one envelope), rejects `--yes`/unattended purge, preserves unknown entries and persistent `.lock` sidecars, and only unlinks planned canonical active/rotation log leaves (fixed nonconfigurable limits, canonical `.N` grammar `^[1-9][0-9]{0,17}$`, `.999` canonical; euid-0 refused; `logs.*` never emit structured logs). v0.4 also wires best-effort, default-on local structured logging (operational `pscku.log`, audit `pscku-audit.log`) into eligible real mutations with no logging disable config/flag/env switch, fixed rotation caps, no build-log retention (`log_retained:false`), audit `approval.changed` only for newly created durable `aur review` approvals, and no new config keys; diagnostics bundles, telemetry, crash upload, log export/streaming, and `logs tail`/`follow`/filter/file/path/root operands remain absent. Normative v0.4 rules are in [`../design/logs-cli-v0.4.md`](../design/logs-cli-v0.4.md), [`../design/logging-integration-v0.4.md`](../design/logging-integration-v0.4.md), [`../design/logging-architecture-v0.4.md`](../design/logging-architecture-v0.4.md), [`../design/logging-audit-resolutions-v0.4.md`](../design/logging-audit-resolutions-v0.4.md), and [`../design/logging-test-v0.4.md`](../design/logging-test-v0.4.md), integrated in [`../design/cli-contract.md`](../design/cli-contract.md) and [`../design/security-model.md`](../design/security-model.md) (no test-pass claim is made here). Desktop/password/askpass helpers, pager/localization/completion, streaming output, and the full proposed taxonomy/flows below are not implemented (v0.3/v0.4 use fixed sudo/helper only). See [`../../CHANGELOG.md`](../../CHANGELOG.md) for implemented scope; the body is research history, not blanket implemented behavior.

**Scope:** Command and flag structure, discoverability/help, human versus
machine-readable output, TTY and non-TTY behavior, prompts and non-interactive
operation, errors and exit codes, and scripting ergonomics. Package semantics and
security boundaries come from the companion research documents (especially
[`pacman-backend.md`](pacman-backend.md), [`aur-workflow.md`](aur-workflow.md),
[`cache-offline.md`](cache-offline.md), [`external-sources.md`](external-sources.md),
[`build-sandbox.md`](build-sandbox.md), [`x11-xfce.md`](x11-xfce.md),
[`wayland.md`](wayland.md), and [`config-format.md`](config-format.md)); this document
owns the CLI presentation and interaction contract proposals.

**Method and evidence:** Read-only review of public CLI guidance, a POSIX utility
conventions chapter, vendor/stdlib documentation, and the current Arch `pacman(8)`
manual page, all accessed on 2026-12-20. No code changes, package installation,
package transactions, tests, or host configuration changes were performed. Sources
are listed with URLs and access dates in [Sources](#sources). Statements are marked
as **Established practice** (supported by a cited standard, vendor guide, or current
tool documentation) or **pscku recommendation** (a product/UX choice proposed here,
not a claim of universal convention or implemented behavior).

## 1. Summary of recommendations

1. **One `pscku` binary with a small verb-first core and noun-verb domain groups.**
   Official-repository actions are top-level verbs (`search`, `info`, `install`,
   `remove`, `upgrade`, `list`, `upgradeable`). Multi-step or domain-specific
   workflows are grouped as `aur <verb>`, `cache <verb>`, and later similar groups.
   `help` is a command; `--help` and `--version` are global flags. Avoid a
   pass-through for arbitrary `pacman` flags.
2. **Prefer explicit long flags and stable names over compact flag soup.** Reserve
   short flags for a few common, unambiguous options (`-h`, `-q`, `-n`, `-y`). Every
   flag has a full-length name. `--` ends option parsing; targets beginning with
   `-` are rejected rather than guessed, and a literal `-` target is rejected so
   pscku cannot accidentally activate pacman's stdin-target mode.
3. **Make help discoverable and accurate.** `pscku`, `pscku --help`, `pscku -h`,
   `pscku help`, `pscku help <command>`, and `pscku <command> --help` all lead to
   help. Help leads with common commands and examples, documents common and
   command-specific flags, and never requires loading user config when
   `--help`/`--version` is requested.
4. **Keep stdout for results and stderr for diagnostics and prompts.** Human output
   is line-oriented and pleasant; machine output is an explicit `--json` mode with
   a versioned envelope. TTY detection changes only presentation (color, progress,
   pager, prompts), never the data schema. Non-TTY output is plain, stable, and
   prompt-free.
5. **Never require a prompt, and never prompt without a TTY.** Prompts and
   confirmations are written to stderr only when stdin is an interactive terminal
   and `--no-input` is absent. Non-interactive runs must succeed through flags or
   fail cleanly with an actionable error before mutation or elevation.
6. **Separate consent (`--yes`) from non-interactive mode (`--no-input`) and from
   machine output (`--json`).** `--yes` approves a fully resolved plan; it does not
   bypass provider choices, PKGBUILD review, signature checks, sandbox policy,
   `HoldPkg`, locks, or privilege boundaries. `--json` is an output choice, not
   consent, and does not implicitly disable prompts when run on a TTY.
7. **Use a small, stable, documented exit-code scheme and structured error codes.**
   Normalize `pacman`/`makepkg` child failures into pscku categories rather than
   exposing their ambiguous numeric statuses. Human errors are concise, actionable,
   and sent to stderr; JSON errors use a documented envelope and stable `code`
   values.
8. **Scripts must target `--json` and exit codes, not human prose or tables.**
   Successful empty queries (no search matches, no upgrades) exit `0` with an empty
   result set. Mutating automation must opt into non-interactive mode and consent
   explicitly, usually after a `--dry-run` plan review.

**v0.4 logging-surface note (supersedes conflicting research proposals below):** The v0.4 command surface adds only the `logs status|show|purge [--dry-run]` group with no aliases/abbreviations and no `--yes`/unattended purge, no `logs tail`/`follow`/streaming/filter/line-range/file/path/root operands, no `logs prune`/`logs clear` alias, and no config/profile/offline loading for `logs`. `logs` accepts common presentation/help/version flags plus `--dry-run` on `logs.purge` only; `--dry-run` is rejected on status/show, `--yes` is rejected on all `logs`, and inapplicable flags (including `--kind pacman-repo`) fail `usage.unsupported_flag` (`2`). Real `logs purge` requires interactive stdin+stderr TTYs with a default-No prompt on stderr, rejects `--no-input` as `consent.required` (`5`), and never reads stdin when gated; `--json` still writes only one envelope to stdout while preview/prompt stay on stderr. Every executed `logs.*` command including `--dry-run` refuses euid 0 with `policy.root_execution_denied` (`5`) before env/path/scan/lock/prompt/stdin; help/version short-circuits exit `0`. `logs status` is metadata-only/zero-write and never `logs.corrupt`; `logs show` is zero-write strict-schema validation failing closed `logs.corrupt` (additive runtime code, exit `1`) with exact bounded details and structural-only display (bounded 512 records/8 MiB); `logs purge --dry-run` is zero-write/no-prompt/no-lock; real purge is interactive default-No, revalidates identity/metadata/SHA-256 under operational-then-audit locks (aggregate 2000 ms), and only unlinks planned canonical active/rotation leaves while preserving unknown entries, persistent `.lock` sidecars, and all state/approvals/cache/helper audit. Fixed nonconfigurable limits, canonical rotation grammar `^[1-9][0-9]{0,17}$` (`.999` canonical), and exact JSON/human templates are owned by [`../design/logs-cli-v0.4.md`](../design/logs-cli-v0.4.md). Structured local logging is default-on best-effort for eligible real mutations with no logging disable config/flag/env switch; `--quiet`/`--verbose`/`--json`/`--no-color`/`--offline`/`--no-config` do not change persistent log format/location; diagnostics bundles, telemetry, crash upload, build-log retention (`log_retained` always `false`), log export/streaming, and telemetry controls remain absent. See [`../design/logging-integration-v0.4.md`](../design/logging-integration-v0.4.md) and the status block above.

## 2. Established practice versus pscku policy

The following table separates what the cited sources support from choices that are
specific to pscku. Numeric exit codes, command names, and flag names below are
recommendations unless a row says they are mandated by a cited standard.

| Area | Established practice (evidence) | pscku recommendation |
| --- | --- | --- |
| Output streams | Primary results to stdout; diagnostics, warnings, errors, and out-of-band action status to stderr [1][4]. | Same. Prompts also go to stderr; never place prompts or progress in stdout. In `--json`, stdout carries only one structured document per invocation. |
| Success/failure | Exit `0` on success and nonzero on failure; scripts rely on this [1]. `sysexits.h` exists but is deprecated, non-portable, and ambiguous [8]. | Use a small pscku-defined scheme (Section 7.2) rather than copying `sysexits` values or passing raw child statuses. |
| Options and operands | POSIX specifies single-character options, `--` as end-of-options, and "options before operands"; individual implementations may extend this [2]. GNU-style long options are common but not standardized by POSIX [2]. Go's `flag` package accepts `-flag` and `--flag`, stops at the first non-flag argument or `--`, and exits `2` on parse failure and `0` for `-h`/`-help` under `ExitOnError` [5]. | Support subcommand-aware parsing, `--flag value` and `--flag=value`, long names for all flags, a small set of short aliases, `--` terminator, and acceptance of global flags before or after the subcommand where feasible. Reject unknown flags; never ignore them. |
| Help | Show concise help with no arguments when a command requires arguments; support `-h`/`--help` and per-subcommand help; lead with examples; suggest corrections without executing them automatically [1]. | `help` command plus `--help`/`-h` at every level. Help is generated from the same definitions as parsing to prevent drift; examples are part of the contract. Evaluate help/version before operational config loading per [config-format](config-format.md), so a broken config does not prevent diagnosing the binary. |
| Prompts | Only prompt when stdin is a TTY; `--no-input` disables all interactivity; never require a prompt, and provide flags/arguments to bypass every prompt [1][4]. | Same. Prompt text goes to stderr; default answer is "no" for mutations; non-TTY or `--no-input` fails with the flag needed to proceed. |
| Confirmation | Confirm dangerous actions; in non-interactive use require an explicit force/yes flag rather than prompting [1]. `pacman --noconfirm` bypasses all "Are you sure?" messages, and its manual says it is not a good idea unless running pacman from a script [9]. | `--yes`/`-y` confirms a resolved plan only. It must never map blindly to `pacman --noconfirm` when provider/conflict/review decisions are unresolved. |
| Machine output | Offer `--json` for structured output; keep human output grep-friendly; avoid breaking stdout schemas once scripts depend on them [1][4]. JSON is defined by RFC 8259 [6]; JSON Lines is a line-delimited format for one-record-at-a-time streams [7]. | `--json` emits one versioned `pscku.output.v1` object to stdout, including structured failures. No human logs or child output on stdout. Do not change data format merely because stdout is a pipe. Use JSON Lines only if a later command explicitly documents an event stream. |
| Color and animation | Disable color when the stream is not a TTY, when `NO_COLOR` is present and non-empty, or when `TERM=dumb`; honor `--no-color` [1][3]. Disable animations when stdout is not a TTY [1]. | Per-stream TTY checks. Precedence: explicit `--color=always|never` (and `--no-color`) overrides `NO_COLOR`; otherwise `NO_COLOR`/`TERM=dumb`/non-TTY disable color. Progress and spinners only on a TTY; never in `--json` or `--quiet`. |
| Error messages | Rewrite expected errors for humans, give a next step, keep signal high, avoid stack traces by default [1]. Configuration errors should identify file/key and suggest the fix without prompting [config-format](config-format.md). | Human error: one-line summary, optional indented child diagnostic, actionable hint. JSON error: stable dot-namespaced `code`, `message`, `hint`, and bounded details. Never leak secrets. |

## 3. Command and flag taxonomy

### 3.1 Naming rules

**Established practice:** Multi-tool CLIs commonly use verb-first subcommands or
noun-then-verb groups such as `tool resource action`; consistency across
subcommands and flag names matters more than a particular grammar [1][4]. Heroku's
style guide uses plural-noun topics and verb commands, prefers flags to ambiguous
positional arguments, and requires matching semantics across commands [4]. POSIX
requires `--` to delimit options from operands [2]; `pacman(8)` also treats a bare
`-` specially when stdin is not a terminal [9].

**pscku recommendation:**

- Use lowercase ASCII command names. Prefer one-word verbs at the top level; use a
  noun group followed by a verb when a domain has several related operations.
- **Do not add aliases or synonyms in v1.** One canonical spelling per operation is
  easier to document, complete, and test. Aliases can be added later with an
  explicit compatibility policy. In particular, do not expose both `update` and
  `upgrade`: `upgrade` means the full system upgrade mapping to `pacman -Syu`; a
  standalone sync-database refresh is not a v1 command because it creates partial
  upgrade risk.
- Use `kebab-case` only when a flag name needs multiple words (`--dry-run`,
  `--no-input`, `--no-save`). Command names are single lowercase words where
  possible.
- Keep official-repository and AUR operations visibly separate. Never let
  `pscku install foo` silently search AUR; require an `aur` command and preserve the
  separate review/build/install gates in [`aur-workflow.md`](aur-workflow.md).
- Every command supports the common presentation/configuration flags that are
  meaningful for it, and rejects flags it does not understand. Do not pass
  through arbitrary pacman/makepkg flags.

### 3.2 Proposed command-map

| Command | Purpose | Backing operation / notes |
| --- | --- | --- |
| `pscku search <term>...` | Search configured official repositories | Maps to the `search` operation in [`pacman-backend.md`](pacman-backend.md). Query only; no elevation. |
| `pscku info <target>...` | Show metadata for one or more packages | Official-repository metadata and installed state as defined by the pacman adapter; do not expose raw `-Q`/`-S` selector soup. |
| `pscku install <pkg>...` | Install official packages | Mutating and privileged through pacman; `--needed` behavior is built in; no standalone refresh. |
| `pscku remove <pkg>...` | Remove installed packages | Mutating; dependency removal and `.pacsave` behavior require explicit opt-in flags. |
| `pscku upgrade` | Full system upgrade | Mutating; maps to a full `-Syu` flow, never isolated `-Sy`. |
| `pscku list` | List installed packages | Read-only query; optional filters, if added, use named domain flags rather than pacman mnemonics. |
| `pscku upgradeable` | List packages with available upgrades | Read-only query using existing sync databases; keep the existing research term rather than introducing an `outdated` synonym. |
| `pscku aur search <term>...` | Search AUR metadata | Read-only/advisory; no PKGBUILD execution. |
| `pscku aur info <pkgbase>` | Show AUR metadata / resolved package base | Read-only/advisory. |
| `pscku aur review <pkgbase>` | Present files and diff for explicit human approval | Interactive review gate required before build; cannot be satisfied by `--yes` alone. |
| `pscku aur build <pkgbase>` | Build a reviewed package in the configured backend | Requires prior approval of the exact commit/file set; no root; never silently installs. |
| `pscku aur install <pkgbase>` | Install a built package after separate confirmation | Separate privileged step; explicit confirmation; never implied by `build`. |
| `pscku cache status` / `verify` / `prune` | Inspect, verify, or garbage-collect pscku's own cache | Historical proposed domain group; now implemented in v0.3 per `../design/cache-cli-test-v0.3.md`/`cache-offline-v0.3.md`; never deletes pacman-owned caches or locks. |
| `pscku logs status` / `show` / `purge [--dry-run]` | Inspect metadata, strictly display validated log records, or purge confirmed recognized log files | **v0.4 canonical logging group** (owned by [`../design/logs-cli-v0.4.md`](../design/logs-cli-v0.4.md)); status metadata-only zero-write; show zero-write strict schema fail-closed `logs.corrupt`; purge dry-run zero-write preview/real interactive default-No TTY; euid-0 refused including dry-run; no tail/follow/filter/path/root/`--yes`; help topics `logs`, `logs.status`, `logs.show`, `logs.purge`. |
| `pscku help [command...]` | Show help from the binary | Equivalent navigation to `--help`; see Section 4. |

**Deferred/not proposed for v1:** `self-update`, `refresh`/`reload` of sync
databases, `completion` (shell completions can come after the command surface
stabilizes), a generic `config` editor, and arbitrary-flag escape hatches. These are
not promised behavior; adding them later requires the same command/flag review.
**v0.4 logging boundary:** `logs` has no `tail`/`follow`/streaming, filtering/
search query language, line-range/file/path/root operands, `--yes`/unattended
purge, `logs prune`/`logs clear` alias, compression, export, rotation trigger,
retention tuning, repair/quarantine, or root access path; diagnostics bundles,
telemetry, crash upload, and logging on/off controls remain absent.

### 3.3 Common flags

These flags are part of the shared CLI contract unless noted. Exact names are
recommendations coordinated with [`config-format.md`](config-format.md); that
document already uses `--config`, `--no-config`, `--profile`, `--color`, and
`--offline` as representative CLI names.

| Flag | Meaning | Notes |
| --- | --- | --- |
| `-h`, `--help` | Show help for the current command/group | Always wins over other arguments at the selected command level; exit `0`; help/version do not require loading config [config-format](config-format.md). Never overload `-h`. |
| `--version` | Print version information | Single concise line on stdout; exit `0`. Avoid `-v` for version because of verbosity ambiguity [1]; reserve no short alias for `--version` unless a later compatibility decision adds one. |
| `--json` | Emit the machine-readable result envelope | Global output choice; disables color, progress, and pager; does not imply consent or offline mode. See Section 5.3. |
| `--color <auto|always|never>` | Control ANSI color | `auto` default. Explicit `--color` overrides `NO_COLOR` and config; `NO_COLOR` (non-empty) and `TERM=dumb` disable automatic color [3]. |
| `--no-color` | Shorthand for `--color=never` | Convenience name commonly recommended by CLI guidance [1]. Conflict with `--color=always` is a usage error. |
| `-q`, `--quiet` | Suppress non-essential progress, headers, and human chatter | Does not suppress requested data or errors, and does not change JSON schema. Never hides security warnings or mutation results. |
| `--verbose` | Add diagnostic detail to stderr | No short `-v` alias, to avoid confusion with version. Do not print secrets or unsandboxed environment dumps. |
| `--no-input` | Never prompt; fail if interaction would be required | Independent of TTY detection; applies even on a terminal. Does not imply consent to mutations. |
| `--config <path>` | Select one configuration file explicitly | Mutually exclusive with `--no-config`; exact semantics in [`config-format.md`](config-format.md). |
| `--no-config` | Disable config-file discovery and `PSCKU_CONFIG`/`PSCKU_PROFILE` | Usage error if combined with `--config` or `--profile` [config-format](config-format.md). |
| `--profile <name>` | Select a named configuration profile | Usage error if combined with `--no-config`; unknown profile is a configuration error [config-format](config-format.md). |
| `--offline` | Select explicit offline mode | No network attempts; cached freshness is visible and mutating package operations are refused by default per [`cache-offline.md`](cache-offline.md). CLI value overrides `PSCKU_OFFLINE`/config. |
| `--` | End of options | Remaining arguments are operands even if they begin with `-` [2]. Still validate package names; a literal `-` target is rejected, consistent with [`pacman-backend.md`](pacman-backend.md). |

**Command-scoped flags:**

| Flag | Applies to | Meaning |
| --- | --- | --- |
| `--dry-run`, `-n` | Mutating/planning commands (`install`, `remove`, `upgrade`, `aur build`/`install` where applicable); **v0.4 `logs purge` (long form only; no `-n` short alias for `logs`)** | Produce a plan and exit without package/state mutation or privilege escalation. Preview is not a guarantee of all post-transaction effects; see the pacman-backend dry-run caveats. For `logs purge --dry-run`: zero-write/no-prompt/no-lock/no-creation preview with predicted summary; rejected on `logs status`/`show` as `usage.unsupported_flag` (`2`); `logs` has no `-n` short option (unknown flag). |
| `--yes`, `-y` | Commands that may request confirmation | Approve a fully resolved plan without an interactive confirmation prompt. Only valid for the current invocation; not configurable in config files [config-format](config-format.md). |
| `--recursive` | `remove` | Opt in to removing unneeded dependencies (mapping to pacman `-Rs`), never the default. |
| `--no-save` | `remove` | Opt in to avoiding `.pacsave` behavior (mapping to pacman `-Rn`), never the default. |
| `--installed`, `--available` | `info` (if needed to disambiguate) | Restrict lookup to installed or available metadata; mutually exclusive. Exact scope comes from backend semantics, not raw pacman flags. |
| `--commit <rev>` | `aur review`/`aur build` where revision selection is supported | Pins the reviewed revision; must be compatible with the approval-state contract in [`aur-workflow.md`](aur-workflow.md). |

**v0.4 `logs` option applicability note:** `logs` subcommands accept only
common presentation/help/version flags (`-h`/`--help`, `--version`, `--json`,
`--color <auto|always|never>`, `--no-color`, `--quiet`, `--verbose`,
`--no-input`) plus `--dry-run` on `logs purge`; `--yes`, `--config`,
`--no-config`, `--profile`, `--offline`, `--root`, `--source`, `--plan-digest`,
source/AUR/repair flags, and `--kind pacman-repo` are rejected
`usage.unsupported_flag` (`2`) without config/profile/offline reads. `--no-input`
is a no-op for `logs status|show|purge --dry-run` and fails real `logs purge`
with `consent.required` (`5`, reason `no_input`) before scanning/prompt/stdin.
Repeated/conflicting common options follow `usage.conflict` (`2`); `--json` does
not imply `--no-input` or consent.

**Recommendation on option placement:** accept common flags before or after the
subcommand (for example `pscku --json list` and `pscku list --json`) as long as
parsing is unambiguous. POSIX places options before operands [2], and Go's standard
`flag` parser stops at the first non-flag argument [5]; pscku should use a
subcommand-aware parser layer rather than relying on a single flat parse if it wants
this usability. Flags after `--` are operands, not flags. Conflicting flags (for
example `--color=always --no-color`) are usage errors, not "last one wins".

## 4. Discoverability and help

**Established practice:** Show concise help with no arguments when arguments are
required, show full help for `-h`/`--help` and for `help <command>`, put common
commands and examples first, suggest a likely correction without auto-executing
it, and keep `--help`/`--version` independent of configuration loading [1]
[config-format](config-format.md).

**pscku recommendation:**

- **Entry points:** Support all of the following, with identical content at a given
  level where practical:
  - `pscku --help`, `pscku -h`, `pscku help`
  - `pscku help <command>` and `pscku <command> --help`
  - `pscku aur --help` and `pscku aur build --help` for groups
  - `pscku --version`
- **No-argument behavior:** On an interactive TTY, bare `pscku` prints concise help
  to stdout and exits `0`. When stdout/stdin are not a terminal, bare `pscku` is an
  invocation error: print concise usage to stderr and exit `2`. This keeps a
  forgotten command visible interactively without making a no-op look successful
  in a script. (This is a pscku recommendation, not a POSIX requirement.)
- **Concise help contents:** one-sentence purpose, usage line, common commands with
  one-line descriptions, 1-3 concrete examples, the common flags relevant to the
  level, and a pointer to `pscku help <command>` or `--help` for full detail.
- **Full help contents:** synopsis, operands and their validation rules, flags
  grouped as common versus advanced, whether the command can mutate the system or
  needs elevation, offline behavior, examples including an automation example using
  `--json`, exit/error pointers, and links to installed documentation/man pages if
  available.
- **Examples first:** Lead with the common workflow, not an exhaustive flag dump.
  Include a short example table in plain text; avoid wide columns that wrap badly on
  80-column terminals. Respect width limits; do not require ANSI styling to be
  readable.
- **Typo suggestions:** `pscku instal` or `pscku --jso` should report an unknown
  command/flag on stderr, suggest the likely intended name, and exit `2`. Never
  execute the guessed command automatically [1].
- **Help is not a prompt:** `--help` always exits `0` after printing help, even if
  other operands are missing or invalid, once the command level is known. `pscku
  unknown --help` still reports an unknown command.
- **Pager:** Only page long human help/output when stdout is a TTY and neither
  `--json` nor `--quiet` is active; never invoke a pager for redirected output.
- **Generated and consistent:** Command metadata (name, description, usage, flags,
  examples, elevation/mutation flags) should be defined once and drive parsing,
  help, shell completion later, and documentation tests. Help tests should assert
  that every command/flag appears and that examples use only documented syntax.

## 5. Human and machine-readable output

### 5.1 Stream contract

**Established practice:** Primary output belongs on stdout, while messages,
warnings, errors, and action progress belong on stderr [1][4]. Machine-readable
data also goes to stdout [1].

**pscku recommendation:**

- **stdout:** requested data (search results, package info, lists, plans, JSON
  result envelopes, help/version when requested). It must never contain color when
  disabled, prompts, progress bars, spinner frames, or stray diagnostics.
- **stderr:** human errors, warnings, prompts, progress/status messages for
  interactive work, verbose diagnostics, and raw child-tool diagnostics.
  `--verbose` adds detail here; it must not make stdout unparsable.
- **Child process output:** `pacman`/`makepkg`/`git` output is not blindly forwarded
  to pscku's stdout. The adapter builds pscku's own result or plan; raw child output
  belongs to stderr or a bounded diagnostic field, never interleaved with JSON.
- **Stream locking:** write logically complete records; in JSON mode construct the
  complete document before writing so an interrupted command does not leave a
  half-valid object on stdout.

### 5.2 Human-readable output

**Established practice:** Human output should be readable and grep-friendly, with
one record per line where practical; avoid decorative output that destroys
line-oriented filtering; report successful state changes briefly; show more detail
only in verbose mode [1][4].

**pscku recommendation:**

- Default to human-readable mode when no output-format flag is given, regardless of
  TTY. TTY detection only enables/disables color, progress, and paging.
- Use simple tables or aligned records with a header in human mode for listings;
  keep one item per line and avoid wrapping the primary identifier across lines.
  Box-drawing and multi-line cells are not part of a script contract. Scripts must
  use `--json`; human tables may change between releases.
- Display exact units where ambiguity matters (`1.2 GiB` in human view; exact byte
  integers in JSON). Human output may use local/readable dates; JSON uses UTC
  timestamps with a defined format (Section 5.3).
- On success, report the key outcome in a short line or two, especially after a
  mutation; on read-only queries, print the data and no redundant banner. `--quiet`
  suppresses non-essential chatter but never the requested data or errors.
- Do not show stack traces, internal Go details, or debug-level labels by default.
  Offer a clear bug-report hint only for unexpected internal failures.
- Human output should be grep-friendly, but it is not a stable machine API. This
  distinction should be stated in help/docs.

### 5.3 Machine-readable output (`--json`)

**Established practice:** Offer `--json` where useful for scripts, keep stdout
clean for `jq`/parsers, and avoid breaking existing stdout contracts [1][4]. JSON
is RFC 8259 [6]. JSON Lines is suitable for streaming records, one JSON value per
line [7].

**pscku recommendation — one explicit, versioned mode:**

- `--json` is opt-in on data-producing and action commands. **Do not silently
  switch to JSON because stdout is redirected**, and do not switch human output to
  a different schema on a TTY. Stable behavior across TTY and pipe makes tests and
  scripts predictable.
- In `--json` mode, stdout contains exactly one UTF-8 JSON object (with a trailing
  newline) for the invocation. No progress bars, spinners, color codes, pager,
  human banners, or child output on stdout. For streaming/long-running commands,
  JSON Lines may be defined only by an explicit command-specific contract using
  one valid JSON value per line [7]; v1 should default to a single final document.
- **Envelope:** use a stable schema identifier and a uniform top-level shape
  consistent with the repository's strict-JSON conventions ([`config-format.md`](config-format.md)):

  ```json
  {
    "schema": "pscku.output.v1",
    "command": "upgradeable",
    "ok": true,
    "data": {"items": []},
    "warnings": [],
    "error": null
  }
  ```

  On failure, still emit one document on stdout and exit nonzero:

  ```json
  {
    "schema": "pscku.output.v1",
    "command": "install",
    "ok": false,
    "data": null,
    "warnings": [],
    "error": {
      "code": "consent.required",
      "message": "confirmation required for a non-interactive install",
      "hint": "review 'pscku --dry-run install <target>' and pass --yes",
      "details": {}
    }
  }
  ```

  Exact per-command `data` shapes belong to the CLI contract, not this UX
  research proposal: normative v1/v0.3 shapes are in
  [`../design/cli-contract.md`](../design/cli-contract.md), and v0.4
  `logs.status`/`logs.show`/`logs.purge` exact data shapes and human templates
  are in [`../design/logs-cli-v0.4.md`](../design/logs-cli-v0.4.md) Section 5
  (status fields `exists`, `truncated`, `scanned_entries`, `scan_limit:1024`,
  `unknown_entries`, `streams.operational`/`audit`; show bounded `records` list
  plus counts/limits; purge `dry_run`, `exists`, and `summary` with operational/
  audit/total/vanished/unknown/locks_created counts). The envelope fields and
  wire rules here remain the UX proposal. Usage/parse errors that occur before
  `--json` can be honored may still be plain stderr with exit `2`.

- **Field rules:** lowercase `snake_case` names; versions are strings (never parsed
  as numbers); byte counts and counts are integers; timestamps are UTC RFC 3339
  strings when present; booleans are real JSON booleans; do not use humanized
  units, localized labels, ANSI, or timer/ordering-dependent fields in data.
  Define whether a missing field means absent or `null` per command schema; do not
  randomly mix both for the same property.
- **Stability:** additive optional fields within `pscku.output.v1` are allowed with
  documentation; removing/renaming/retyping a field or changing semantic meaning
  requires a new schema version (for example `pscku.output.v2`). Scripts should
  ignore unknown fields; pscku should not add human prose to fields whose meaning
  is parsed.
- **Errors and warnings:** structured errors live in the envelope on stdout; raw
  child diagnostics may be summarized in bounded `details` and/or written to
  stderr. Never emit the only copy of a structured error on stderr in `--json`
  mode, and never leak credentials, environment dumps, or secrets. `warnings`
  carries structured warning records (at least a stable `code` and `message`);
  human warnings remain on stderr in human mode.
- **Interaction with other flags:** `--json` disables color/progress/pager and does
  not imply `--yes`, `--no-input`, or `--offline`. `--quiet` does not alter JSON
  stdout; it may reduce stderr diagnostics. `--verbose` writes diagnostics to
  stderr, not into the stdout JSON document.

## 6. TTY, non-TTY, prompts, and non-interactive behavior

### 6.1 TTY detection and presentation

**Established practice:** "Is this stream a TTY?" is the usual signal for
human-oriented formatting and interaction; color should be disabled when the
relevant stream is not a terminal, `NO_COLOR` is set and non-empty, or `TERM=dumb`
[1][3]. Animations/progress bars should not be emitted when stdout is not a TTY
[1]. Prompts belong only where stdin is an interactive terminal [1].

**pscku recommendation:**

- Check stdin, stdout, and stderr independently with OS terminal detection; do not
  treat one `isTTY` boolean as covering all streams. For example, stdout may be
  piped while stdin is still an interactive terminal.
- **Color:** apply per stream. `NO_COLOR` present and non-empty disables automatic
  color; `TERM=dumb` disables color and cursor animation; explicit `--color=always`
  or `--color=never`/`--no-color` wins over environment/config defaults. This
  matches the config design's `ui.color` semantics [config-format](config-format.md).
- **Progress/spinner:** only on an interactive stderr (not stdout) and only when
  color/animations are allowed; never in `--json` or `--quiet`; never emit
  carriage-return animation frames to a pipe or CI log.
- **Pager:** only for long human output when stdout is a TTY and not `--json`/
  `--quiet`; respect a no-pager option if added later. Never page when redirected.
- **TERM/locale:** child tools run with deterministic environment handling per
  [`pacman-backend.md`](pacman-backend.md); pscku's own machine fields are
  locale-independent. Human messages may be localized later, but JSON codes/fields
  must not be localized.

### 6.2 Non-TTY behavior

**pscku recommendation:**

- **Never prompt.** If a command needs input or confirmation that cannot be
  satisfied by flags/arguments, print a concise diagnostic on stderr with the exact
  flag needed and exit with the appropriate nonzero code. Do not read stdin to
  "see what happens", do not sleep waiting for input, and do not hang.
- **No interactivity side effects:** no spinners, clear-line sequences, cursor
  movement, progress bars, pager, terminal beep, or color (unless explicitly
  forced with `--color=always`, which is an intentional override for tools like
  `less -R`).
- **Stable output:** non-TTY human output is plain text with the same structure as
  interactive human output minus decoration. Scripts that need structure use
  `--json`; scripts that filter human text should rely on `grep`, not on exact
  column spacing.
- **Stdin:** do not read stdin by default for package commands. Continue to reject
  a bare `-` target rather than activating pacman's stdin-target mode when stdin is
  not a terminal [9]; any future stdin-input feature must be a separate explicit
  flag with validation.
- **Environment inference:** TTY status and explicit flags determine interactivity;
  do not guess from `CI`, `TERM`, or arbitrary environment variables. The config
  allowlist is defined separately [config-format](config-format.md).

### 6.3 Prompt and confirmation policy

**Established practice:** Always provide a flag/argument path to skip a prompt;
skip prompting and require those inputs when stdin is not interactive; support a
`--no-input` switch to disable all interaction; confirm dangerous operations [1][4].
A wrapper around `pacman` must preserve or deliberately replace pacman's prompts
carefully because pacman's own manual notes that `--noconfirm` bypasses all
"Are you sure?" messages and is not recommended outside scripted use [9].

**pscku recommendation:**

- **Prompt channel:** write prompt text to **stderr** and read the answer from
  stdin only when stdin is a TTY. This keeps `pscku install foo | tee log` from
  corrupting the piped stdout stream and makes prompt/pipe composition work.
  Prompts must be flushed before reading.
- **Default safe answer:** confirmation prompts default to "no"; empty input, EOF,
  or an unrecognized answer cancels without mutation (treat EOF/cancel as a
  non-success outcome; do not silently proceed). Ctrl-C cancels promptly and
  should not leave a half-committed transaction claim.
- **Show the resolved plan first:** confirmation summarizes what will happen:
  targets and repositories, versions/upgrades/downgrades, removals, dependency
  changes where available, and any provider/conflict decisions. Do not ask the user
  to approve an opaque "continue?" with hidden consequences.
- **Choice prompts:** provider/conflict/group selection presents numbered named
  choices with repository/version context and never auto-selects a default in a
  non-interactive run. Use explicit flags/targets (for example a repo-qualified
  target or command-specific selection flag) to resolve it for automation.
- **`--yes`:** pre-approves the fully resolved plan for this invocation. It does not
  supply answers to unresolved provider/conflict choices, does not approve an
  unreviewed PKGBUILD, does not confirm config questions, and does not bypass
  `HoldPkg`, signature verification, sandbox requirements, lock errors, or
  elevation authentication. If the plan is not fully resolved, fail before
  mutation/elevation with `consent.required`/`choice.required` (or a policy error)
  rather than letting pacman's `--noconfirm` pick defaults.
- **`--no-input`:** disables every prompt even on a TTY. It is orthogonal to
  `--yes`: `--no-input` without `--yes` can still run read-only commands, but a
  mutation requiring confirmation fails cleanly; `--no-input --yes` runs the
  resolved plan without prompting.
- **Secrets and elevation:** never add a password flag, never echo secrets, never
  put them in argv/env/logs/temp files. Password prompts are owned by the
  desktop/TTY askpass design in [`x11-xfce.md`](x11-xfce.md) and
  [`wayland.md`](wayland.md); pscku asks for elevation only after plan/consent and
  fails with an actionable precondition error if non-interactive elevation is
  unavailable. `--yes` never supplies credentials.

### 6.4 Interaction decision table

| Situation | stdin TTY? | Flags | Behavior |
| --- | --- | --- | --- |
| Read-only query | Any | none | Print result; exit `0` even for empty results; never prompt. |
| Mutation, interactive | Yes | none | Print resolved plan; prompt for confirmation on stderr; default no; proceed only on explicit yes. |
| Mutation, interactive, no prompt desired | Yes | `--no-input` | No prompt; if confirmation/choice is required, fail with actionable stderr hint and nonzero code; no mutation/elevation. |
| Mutation, interactive, pre-approved | Yes | `--yes` | Skip confirmation only if plan is fully resolved; unresolved choice still fails. |
| Mutation, piped/CI | No | none or `--no-input` | No prompt; if confirmation/choice is required, fail before mutation/elevation; hint names `--yes`/selection. |
| Mutation, piped/CI, pre-approved | No | `--yes` | Execute resolved plan without prompts; human plain text or `--json` envelope; no elevation prompt outside the elevation mechanism. |
| Dry run | Any | `--dry-run` (plus `--json` if desired) | Print plan and exit; no package transaction, no state mutation; still validate inputs and resolve choices. |
| JSON mode with TTY | Yes | `--json` | Still governed by TTY/`--no-input` for prompts, but stdout is only the JSON document; prompts go to stderr. Automation should combine `--json` with non-TTY or `--no-input`. |
| v0.4 `logs status`/`logs show`/`logs purge --dry-run` | Any | `--json`/presentation only | Never prompts or reads stdin; zero-write; metadata-only status, strict-schema fail-closed `logs.corrupt` show, or purge preview summary; euid 0 refused before env/path/scan/lock/stdin. |
| v0.4 real `logs purge` | Yes (stdin+stderr TTYs), no `--no-input` | none or `--dry-run` | Prints aggregate preview and default-No prompt on stderr (never stdout); only `y`/`yes` proceeds; decline/EOF/empty/invalid/overlong cancels (`cancelled`, exit `5`) with no changes; `--yes` rejected; `--json` stdout remains one final envelope. Non-TTY/`--no-input` fails `consent.required` (`5`) before path scan/prompt/stdin; euid 0 refused before all path/env access. |

## 7. Errors and exit codes

### 7.1 Human error message contract

**Established practice:** Catch expected failures and rewrite them into actionable
messages; put the most important information where it is seen; avoid noisy
repetition; avoid stack traces by default [1]. Configuration diagnostics should
identify the file and key and suggest the correction, without prompting or
modifying files [config-format](config-format.md).

**pscku recommendation:**

- Format human errors on stderr with a consistent prefix and a short summary, then
  optional context/indented child output and a hint:

  ```text
  pscku: error: package 'nonexistent' was not found in configured repositories
  hint: run 'pscku search nonexistent' or check 'pscku info <repo>/<name>'
  ```

  ```text
  pscku: error: package transaction failed
    pacman: error: failed to prepare transaction (could not satisfy dependencies)
  hint: resolve the reported dependency or review the dry-run plan
  ```

- Use the config-format error style for config failures (file path, JSON Pointer
  path, expected/actual, `[config.*]` code, concrete hint) rather than a generic
  "invalid config" message [config-format](config-format.md).
- Preserve useful child diagnostics from `pacman`, `makepkg`, `git`, and
  elevation tools, but bound and indent them; do not map every `pacman` exit `1`
  to one meaning—the pacman backend already notes that no-match, declined
  confirmation, permission, and prepare failures share status `1` and must be
  classified from operation context and output [pacman-backend](pacman-backend.md).
- Never echo secrets, full environment dumps, credentials in URLs, or private
  tokens. Escape control characters in untrusted package names, paths, or child
  output. Keep error text bounded.
- Internal/unexpected errors get a concise message and a bug-report hint; verbose
  diagnostic detail belongs behind `--verbose` or a diagnostic log, not a default
  stack trace.
- Do not prompt from an error path. Do not "fix" host state (no lock deletion, no
  config rewriting, no automatic elevation) to make an error go away.

### 7.2 Exit-code proposal

**Context:** CLI conventions require `0` for success and nonzero for failure
[1]; POSIX utility conventions do not standardize rich numeric exit categories. `sysexits.h`
exists historically but its own manual page calls it deprecated, non-portable, and
ambiguous [8]. Go's standard `flag` package exits `2` on parse failure and `0` for
help under `ExitOnError` [5], which is a common CLI convention but not a universal
standard. `pacman` itself documents essentially `0`/`1` in the observed behavior
(with `127` for `-T`), and those meanings are too coarse for a front end
[pacman-backend](pacman-backend.md).

**pscku recommendation:** define a small, stable table. Numeric assignments below
are a proposal, not an established standard; exact numbers should be fixed in the
CLI contract and documented in `--help`, man page, and error-code reference. Keep
scripts able to distinguish usage, environment/config, not-found, and policy/
consent failures without parsing prose.

| Exit | Category | Typical triggers | Structured error code examples |
| --- | --- | --- | --- |
| `0` | Success | Completed operation; successful read-only query including an empty result set; idempotent no-op such as an already-installed target with `--needed`; `--help`/`--version`. | `ok` |
| `1` | General/runtime failure | Unclassified upstream child failure, transaction failure not covered below, I/O or unexpected internal error; v0.4 log corruption (`logs.corrupt`). | `upstream.failed`, `io.error`, `internal.error`, `logs.corrupt` |
| `2` | Command-line usage error | Unknown command/flag, missing operand, invalid argument syntax, conflicting flags (`--color=always --no-color`, `--config` with `--no-config`), bare no-argument invocation in non-TTY. | `usage.unknown_command`, `usage.unknown_flag`, `usage.invalid_argument`, `usage.conflict` |
| `3` | Environment/precondition/configuration failure | Invalid/unreadable config, unsupported host or missing required external tool, elevation unavailable, sandbox backend unavailable, offline mode refusing an unsafe action before starting; unsafe logs path/entry/lock, unresolvable logs path, or aggregate purge lock timeout. | `config.*`, `environment.unsupported`, `environment.permission`, `environment.state_unavailable`, `environment.lock_busy`, `elevation.unavailable`, `sandbox.unavailable`, `offline.refused` |
| `4` | Requested target/resource not found | Package/repository/revision not found; installed package missing for a removal; approval record not found where required. | `package.not_found`, `repository.not_found`, `review.not_found` |
| `5` | Refused / policy / consent required | Non-interactive confirmation or provider choice required (`--yes`/selection missing), `HoldPkg`/safety refusal, untrusted review not approved, conflict/signature policy refusal, user cancels a required approval; v0.4 euid-0 `logs.*` refusal (including `--dry-run`), non-TTY/`--no-input` real `logs purge`, or purge decline/EOF/`plan_changed`. | `consent.required`, `choice.required`, `policy.refused`, `policy.root_execution_denied`, `review.required`, `verification.failed`, `cancelled` |
| `130` | Interrupted | SIGINT caught and converted to a clean cancellation; shell convention `128 + 2`. | `interrupted` |

Rules for implementation/future contract:

- **Do not pass through raw child exit statuses.** Map them by operation context
  and preserve `upstream_exit` (and bounded diagnostic context) in error details
  where useful. In particular, do not expose pacman `-T`'s `127` as pscku's exit
  code; `127` conventionally means "command not found" in shells and is a poor
  application error code.
- **Empty results are success.** `search` with no matches and `upgradeable` with no
  upgrades exit `0` and return an empty result set/JSON array. This deliberately
  differs from pacman's observed `1` for benign empty queries [pacman-backend](pacman-backend.md) and
  avoids forcing scripts into fragile error-text inspection.
- **Cancellation vs refusal:** user decline/EOF during an interactive prompt is a
  non-success (`5` with `cancelled` or `consent.required` as appropriate); Ctrl-C
  should stop promptly and report `130` when converted cleanly, without partial JSON
  on stdout.
- **Signals:** If the process is killed directly by a signal, the OS/shell reports
  `128 + signal`; if pscku installs handlers, document the conversion consistently.
  Never claim success after an interrupted transaction.
- **Error code namespace:** use lowercase dot-namespaced stable identifiers
  (`usage.*`, `config.*`, `package.*`, `policy.*`, `review.*`, `consent.*`,
  `environment.*`, `upstream.*`, `internal.*`, plus canonical v0.3/v0.4 codes
  `cache.corrupt`, `cache.limit`, `logs.corrupt`) with `details` for machine
  context. Every nonzero human error should carry the same code in its diagnostic
  where practical, and JSON errors always carry it. v0.4 `logs.*` errors use
  exact bounded details from [`../design/cli-contract.md`](../design/cli-contract.md)
  Section 8.2.1 / [`../design/logs-cli-v0.4.md`](../design/logs-cli-v0.4.md)
  Section 6: `logs.corrupt` (exit `1`) record-level
  `{"operation":"logs.show","stream","file","line","reason"}` or directory/budget
  `{"operation":"logs.show"|"logs.purge","stream":null,"file":null,"line":0,
  "reason":"scan_limit"|"revalidate_limit"}`; `policy.root_execution_denied`
  only `{"command":"logs.<verb>"}`; `environment.permission` reasons
  `logs_dir_unsafe`/`entry_unsafe`/`lock_unsafe`; `consent.required` reasons
  `stdin_not_tty`/`stderr_not_tty`/`no_input`/`prompt_unavailable`; `cancelled`
  reasons `context_cancelled` or purge input/drift reasons. `logs.status` never
  returns `logs.corrupt`, and details never contain raw log content, decoded
  invalid values, secrets, or absolute paths.

## 8. Scripting ergonomics and concrete flows

**Established practice:** Compose via stdout/stderr, exit codes, flags, and JSON;
avoid interactive prompts in scripts; keep machine-readable output stable [1][4].
The pacman backend requires argv-array execution with `--` before targets, fixed
`LC_ALL=C`/`--color never` for parsing, no arbitrary flags, and explicit opt-in
for non-interactive confirmation [pacman-backend](pacman-backend.md). The cache/offline design requires
explicit offline mode and visible staleness [cache-offline](cache-offline.md).

**pscku scripting contract summary:**

- Scripts should pass `--json` and inspect exit status and `error.code`; never
  scrape human messages/tables or localized child output.
- Scripts should use `--` before target operands when targets come from variables;
  reject/validate leading dashes and never send `-`.
- Scripts must not expect a prompt in non-TTY/CI; pass `--no-input` for clarity and
  `--yes` only after a reviewed/resolved plan.
- Environment/flags compose in documented precedence: CLI > allowlisted environment
  > profile/file > default [config-format](config-format.md). `NO_COLOR` affects presentation only;
  `--offline`/`PSCKU_OFFLINE` affects network behavior only and never silently
  escalates or consents.
- Keep stdout and stderr separately capturable: in JSON mode, parse stdout; raw
  child diagnostics/debug remain on stderr.

### Flow A — Interactive discovery, preview, and install

```sh
# Illustrative CLI example (proposal; see docs/usage.md for the narrowed v0.3 grammar).
pscku search firefox
pscku info firefox
pscku --dry-run install firefox     # show resolved plan, no transaction/root
pscku install firefox               # show plan + confirm on stderr; default no
```

Expected UX: search/info are read-only and never elevate; dry-run prints targets/
repository/version and exits `0`; interactive install explains the plan, prompts on
stderr only if stdin is a TTY, and shows a concise success summary after the
transaction. If the user declines, exit nonzero (`5`) with no mutation.

### Flow B — Read-only automation with JSON

```sh
# Illustrative CLI example (proposal; see docs/usage.md for the narrowed v0.3 grammar).
set -eu
pscku --json upgradeable > upgrades.json
jq -r '.data.items[] | "\(.name) \(.current_version) -> \(.candidate_version)"' upgrades.json
```

Expected UX: no ANSI or progress on stdout; one `pscku.output.v1` document; no
upgrades yields `ok: true`, empty items, exit `0`; network/refresh failures or
invalid config produce a structured error document and nonzero exit without
mutating the system. Add `--offline` to guarantee no network attempts and inspect
documented staleness fields in the result.

### Flow C — Non-interactive plan then explicit consent

```sh
# Illustrative CLI example (proposal; see docs/usage.md for the narrowed v0.3 grammar).
pscku --json --dry-run install firefox > plan.json
# ... review plan.json in automation/approval policy ...
pscku --no-input --yes --json install -- firefox > result.json
```

Expected UX: the first command never mutates or elevates. The second runs without
prompts and without reading stdin; if a provider choice or conflict is still
unresolved, it fails early with exit `5` and a structured `choice.required` error
rather than defaulting silently. Without `--yes`, the second command would fail
with `consent.required`. Success returns exit `0` and one JSON object; failure
returns nonzero and one JSON error object on stdout, with any raw child diagnostics
kept on stderr.

### Flow D — Script error handling by category

```sh
# Illustrative CLI example (proposal; see docs/usage.md for the narrowed v0.3 grammar).
set +e
pscku --json info -- "$target" > out.json 2> err.log
rc=$?
case "$rc" in
  0) jq -e '.ok == true' out.json >/dev/null ;;
  2) echo "invocation bug; fix flags/targets" >&2 ;;
  3) echo "host/config preconditions failed" >&2 ;;
  4) echo "target not found" >&2 ;;
  5) jq -r '.error.hint // .error.message' out.json >&2 ;;
  *) echo "runtime failure (rc=$rc)" >&2 ;;
esac
exit "$rc"
```

Expected UX: scripts can branch coarsely on exit code and finely on
`error.code`/`error.details`; human diagnostics remain on stderr and can be logged
separately. Machine parsers never have to parse localized pacman text.

### Flow E — AUR review/build/install separation

```sh
# Illustrative CLI example (proposal; see docs/usage.md for the narrowed v0.3 grammar).
pscku aur info some-pkg
pscku aur review some-pkg          # interactive file/diff review and approval
pscku --no-input --json aur build some-pkg
pscku --yes --json aur install some-pkg
```

Expected UX: `aur review` is the explicit human approval gate; `aur build` refuses
an unapproved or changed revision even with `--yes`, reports a structured
`review.required` error (exit `5`), and never invokes `makepkg` as root or
silently installs. `aur install` is a separate, explicitly confirmed privileged
step; `--json` reports machine-readable status while raw build logs stay on
stderr/verbose output.

### Flow F — v0.4 logs inspection and purge (contract illustration)

```sh
# Illustrative v0.4 log lifecycle examples; exact rules in docs/design/logs-cli-v0.4.md.
pscku --json logs status
pscku --json logs show
pscku --json logs purge --dry-run          # zero-write preview, no prompt/lock
pscku logs purge                           # interactive stdin+stderr TTY, default No
```

Expected UX: `logs status` prints only fixed metadata/counts (never log content,
names, or paths) and never writes; `logs show` prints strict-schema validated
records in deterministic order (or fails closed `logs.corrupt`, exit `1`, with
bounded details and no raw rejected echo; bounded to 512 records/8 MiB with an
honest truncation line); `logs purge --dry-run` prints only the predicted summary
with no prompt/TTY requirement and performs zero writes/locks/creation; real
`logs purge` prints an aggregate preview and default-No prompt on stderr, requires
interactive stdin+stderr TTYs and accepts only `y`/`yes`, rejects `--yes` and
`--no-input` (`consent.required`, exit `5`), and preserves unknown entries,
persistent `.lock` sidecars, and all state/approvals/cache. Every executed
`logs.*` under euid 0 fails `policy.root_execution_denied` (`5`) before any
environment/path/scan/lock/prompt/stdin activity; help/version short-circuits
remain exit `0` and never load config or access logs. No `logs tail`/`follow`/
filter/file/path/root or unattended purge mode exists; diagnostics bundles,
telemetry, crash upload, and logging on/off controls remain absent.

## 9. Open questions and deferred decisions

**v0.4 status:** For the v0.4 logging surface these questions are resolved by
[`../design/cli-contract.md`](../design/cli-contract.md) and
[`../design/logs-cli-v0.4.md`](../design/logs-cli-v0.4.md): exact `logs.*` JSON
and human shapes, help topics, applicability, fixed nonconfigurable limits,
canonical rotation grammar, exit/error codes (`logs.corrupt` runtime exit `1`,
euid-0 `policy.root_execution_denied` exit `5`, consent/environment/cancelled
details), and no streaming/filter/tail. Normative v1/v0.3 command schemas are in
`cli-contract.md`; cache/source/logs commands are implemented, while
diagnostics/telemetry/crash upload and the remaining future surface below are
still deferred. The historical research questions remain:

These are intentionally not fixed by this research and should be resolved in the
CLI/config contract before implementation:

1. **Exact JSON schemas** for each command's `data`, `warnings`, and `error.details`
   (types, required/optional fields, null vs omitted rules), plus whether any
   command needs a documented JSON Lines event stream.
2. **Final flag names and short-flag set**, especially for AUR revision selection,
   installed-vs-available `info`, list filters, and cache operations. Coordinate
   with [`config-format.md`](config-format.md) so CLI/env/config precedence stays
   consistent.
3. **Exact numeric exit-code assignments** and the full stable error-code list;
   the categories above are the proposed contract shape.
4. **Whether `--yes` should bind to a displayed plan digest** or merely confirm a
   re-resolved plan; the latter is simpler but must still reject newly introduced
   choices.
5. **Localization** of human messages and help (machine fields/codes stay
   English/stable); pager behavior and `PAGER` policy; shell completion and man page
   generation strategy.
6. **Future commands** such as cache management, source management, and
   diagnostics; they must follow this taxonomy rather than reintroducing pacman
   flag mnemonics or hidden aliases.
7. **Streaming output** for long lists/builds; if introduced, define JSON Lines
   explicitly with record types, ordering, and no interleaved human output [7].

For this research, no code changes, tests, package transactions, installations,
or host changes were performed.

## Sources

All URLs were accessed on 2026-12-20 UTC.

1. **Command Line Interface Guidelines (clig.dev)**, Aanand Prasad, Ben Firshman,
   Carl Tashian, Eva Parish. Community CLI design guidelines: help, stdout/stderr,
   exit status, prompts/`--no-input`, `--json`, color/`NO_COLOR`, errors, and
   subcommands. <https://clig.dev/> (accessed 2026-12-20).
2. **The Open Group Base Specifications Issue 7, 2018 edition (IEEE Std
   1003.1-2017), Chapter 12: Utility Conventions.** POSIX utility argument syntax
   and Utility Syntax Guidelines, including single-character options, option
   ordering, and `--` end-of-options. <https://pubs.opengroup.org/onlinepubs/9699919799/basedefs/V1_chap12.html>
   (accessed 2026-12-20).
3. **NO_COLOR**, informal standard and FAQ (page last updated 2026-12-10).
   Non-empty `NO_COLOR` suppresses automatic ANSI color; config/CLI may override.
   <https://no-color.org/> (accessed 2026-12-20).
4. **Heroku CLI Style Guide**, Heroku Dev Center (page last updated 2026-12-18).
   Vendor guidance on topic/command naming, flags versus arguments, prompts,
   human-readable versus machine-readable output, `--json`/`--terse`, and
   stdout/stderr separation. <https://devcenter.heroku.com/articles/cli-style-guide>
   (accessed 2026-12-20).
5. **Go standard library documentation: `flag` package** (observed on
   go1.27.5 docs; module baseline remains Go 1.23). Documents `-flag`/`--flag`,
   stopping at the first non-flag argument or `--`, `ExitOnError` (status `2` for
   parse errors, `0` for `-h`/`-help`), and `ErrHelp`.
   <https://pkg.go.dev/flag> (accessed 2026-12-20).
6. **Bray, T. (ed.), RFC 8259: The JavaScript Object Notation (JSON) Data
   Interchange Format**, IETF, December 2017. JSON grammar, UTF-8, and
   interoperability guidance. <https://www.rfc-editor.org/rfc/rfc8259.html>
   (accessed 2026-12-20).
7. **JSON Lines Documentation**, Ian Ward (page generated 2026-12-05). UTF-8,
   one JSON value per line, newline terminator, and streaming/file use.
   <https://jsonlines.org/> (accessed 2026-12-20).
8. **FreeBSD Manual Pages: `sysexits(3)`** (page dated 2024-05-09). Historical
   `EX_*` exit codes; notes the interface is deprecated, not portable, and often
   ambiguous. <https://man.freebsd.org/cgi/man.cgi?query=sysexits&sektion=3>
   (accessed 2026-12-20).
9. **Arch Linux manual pages: `pacman(8)`** (pacman 7.1.0). Operations,
   `--color`, `--noconfirm`, `--needed`, `--print-format`, target handling, and
   stdin-target behavior with `-`. <https://man.archlinux.org/man/pacman.8.en>
   (accessed 2026-12-20).

Repository design context (not external evidence for UX conventions):
[`pacman-backend.md`](pacman-backend.md), [`aur-workflow.md`](aur-workflow.md),
[`cache-offline.md`](cache-offline.md), [`external-sources.md`](external-sources.md),
[`build-sandbox.md`](build-sandbox.md), [`config-format.md`](config-format.md),
[`x11-xfce.md`](x11-xfce.md), and [`wayland.md`](wayland.md).
