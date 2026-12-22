# pscku v0.5 orphan-removal CLI/UX contract

**Status:** Normative CLI/UX contract for pscku v0.5. It adds the protected-root
orphan cleanup mode `remove --orphans` to the existing `remove` command. It does
not add a top-level command or group, helper action, config key, environment
variable, log field, log schema version, or state format. Ordinary
`remove <pkg>...` behavior is unchanged. The planning research that motivates
the policy is
[`../research/remove-orphans.md`](../research/remove-orphans.md); this document
is normative for the v0.5 CLI surface where that research describes proposals.
The v0.5 audit resolutions appendix
[`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md) is
normative and supersedes any conflicting wording here; this document is
revised to conform to it. The baseline CLI contract is
[`cli-contract.md`](cli-contract.md), the security boundary is
[`security-model.md`](security-model.md), v0.4 logging behavior is
[`logging-integration-v0.4.md`](logging-integration-v0.4.md), the v0.4 log
lifecycle/event catalog is
[`logs-cli-v0.4.md`](logs-cli-v0.4.md), and the planner contract is
[`transaction-planner.md`](transaction-planner.md).

**Normative language.** MUST, MUST NOT, SHOULD, and MAY are used as in
RFC 2119. All package ordering and set ordering is bytewise ASCII/UTF-8
ascending by package name unless explicitly stated. All timestamps are UTC
RFC 3339. Arrays described as sorted are never `null`; they are `[]` when empty.

## 1. Scope, fixed decisions, and supersession

Fixed v0.5 decision summary:

1. **Existing command only.** Orphan cleanup is a mode of `remove`, selected by
   `--orphans`. The canonical command/envelope/log operation remains `remove`.
   There is no `orphans` command, `remove orphans` subcommand, alias, or group.
2. **No helper change.** Execution uses the existing fixed helper action
   `remove <exact installed names...>`, mapped by the unchanged helper to
   `pacman -R --color never -- <names...>`. No `-s`, `-Rns`, `-n`, `-c`,
   `--nodeps`, `--dbonly`, `--noscriptlet`, or `--noconfirm` is added. pacman
   keeps its default `.pacsave` behavior and interactive prompts.
3. **New mode flags.**
   - `--orphans` (flag, no operands) selects the mode and is valid only on
     `remove`. It is `Allowed` only on the `remove --orphans` path,
     `ApplicabilityIgnored` on help/version, and `Unsupported` elsewhere.
   - `--include-foreign` and `--include-optional` are flags that are valid only
     with `--orphans`; they are opt-ins and require `--orphans`.
   - `--keep <pkg>` is repeatable, valid only with `--orphans`, and names exact
     installed package names to protect as roots. Duplicates are allowed and
     deduplicated only after each value validates. Raw keep bounds are 1024 raw
     occurrences, 64 KiB total raw `--keep` value bytes across occurrences
     before deduplication, and 256 distinct names after deduplication. A
     missing/uninstalled keep name fails `package.not_found` (exit `4`).
   - `--recursive` and `--no-save` remain unknown options:
     `usage.unknown_flag` (exit `2`) everywhere, including with `--orphans`.
4. **Fail-closed root and alternate root.**
   - Every executed `remove --orphans` invocation, including `--dry-run`, a
     zero-candidate no-op, and cases with post-syntax operands, refuses euid `0`
     with `policy.root_execution_denied` (exit `5`) and details exactly
     `{"command":"remove"}` before environment lookup, path resolution/stat,
     config load, runner/pacman invocation, prompt, or stdin access. The error
     emitter is environment-free: it performs no `LookupEnv` (for example no
     `NO_COLOR`/`TERM` lookup) and uses the existing no-env log/error emission
     pattern. Help/version short-circuits remain exit `0`; root creates no
     logger; root read-only admission is never used for orphan mode.
   - `--root` combined with `--orphans` is rejected at applicability as
     `usage.unsupported_flag` (exit `2`) with a valid root value, before euid,
     config, or alternate-DB access. Parser syntax/duplicate errors are
     earlier. This applies with or without `--dry-run`.
   - After config resolution, raw host config `RootDir` MUST be empty or
     exactly `/` (aliases such as `//`, `/.`, `/./`, and `/tmp/..` are
     rejected); if it is not, or an adapted resolved root is not host `/`
     (root identity not `HOST`, `RootPath != "/"`, or
     `AllowsHostMutation != true`), it fails `policy.root_override_denied`
     (exit `5`) with details exactly
     `{"operation":"remove","reason":"alternate_root_unsupported"}` before any
     query. `DBPath` must be absolute and clean.
5. **Dry-run and real execution.** `--dry-run` is read-only: no prompt, no
   elevation, no logging, no package/config/pscku-state mutation, and no sync-DB
   refresh. Real execution retains the existing package-mutation pre-config
   gates: interactive stdin+stderr TTYs are required and `--no-input`/non-TTY
   fails `policy.unattended_unsupported` (exit `5`) even with `--yes` or an empty
   candidate set; real offline execution fails `offline.refused` (exit `3`).
   `--yes` only skips pscku's own confirmation and never pacman prompts.
6. **No-op is success.** A complete, valid snapshot with zero candidates is a
   successful no-op for both dry-run and real execution, with no prompt, no
   elevation call, no second snapshot, and no structured log writes. Real no-op
   writes the exact two-line no-op text as requested output (human stdout) and
   never prompts. A supplied `--plan-digest` that does not match still fails
   `plan.stale` (exit `5`) before success, including dry-run and no-op.

**Supersession.** For v0.5 `remove --orphans` only, this contract and
[`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md)
supersede the v1 statements in [`cli-contract.md`](cli-contract.md) Sections
3.4, 4.1, 4.2, 6.7, 12.3, 13, and 14.2 that deferred all
`--include-foreign`/`--include-optional` behavior, listed those options as
unknown on every command, allowed alternate-root dry-run access, or described
ordinary dry-run euid-0 read-only admission. Those options are now recognized
mode opt-ins for `remove --orphans`; on other commands they are
known-but-inapplicable (`usage.unsupported_flag`), and on ordinary `remove`
without `--orphans` they are missing the required `--orphans` option
(`usage.missing_argument`). `--recursive` and `--no-save` remain unknown
options (`usage.unknown_flag`). Ordinary `remove <pkg>...` retains all v1
behavior, including `--root` read-only dry-run support, ordinary config/parser
behavior (`pacmanconf.Load`, planner `path.Match`), the fixed helper, v0.4
logging schema, and the existing digest, confirmation, and error semantics.

## 2. Command grammar, help, and validation order

### 2.1 Grammar

```text
pscku remove <pkg>... [options] [--] [operands...]
pscku remove --orphans [--include-foreign] [--include-optional]
                      [--keep <pkg>]... [options]
pscku help remove
pscku remove --help
pscku remove -h
```

- The ordinary form is unchanged: one or more exact installed package names.
- The orphan form takes **zero operands**. Any operand, including after `--`, is
  `usage.invalid_argument` (exit `2`) at step 9 of Section 2.3. `--` ends option
  parsing but does not make an operand legal.
- `--orphans` is a boolean flag and takes no value (`--orphans=true` is
  `usage.invalid_argument`, exit `2`).
- `--include-foreign` and `--include-optional` are boolean flags taking no
  value. `--keep` takes a value as `--keep <pkg>` or `--keep=<pkg>`.
- Commands and options are exact lowercase ASCII with no aliases or
  abbreviations. Unknown commands/options are errors, never ignored.
- Options may appear before or after the `remove` command token and before `--`.
  Applicability is checked against the final command and, for the new options,
  the selected mode. New options are `ApplicabilityIgnored` on help/version,
  `Allowed` only on the `remove --orphans` path, and `Unsupported` elsewhere;
  on `remove` without `--orphans`, step 5 dependency failure takes precedence
  over `Unsupported`.
- `--keep` is repeatable; every other option is single-occurrence unless it was
  already repeatable (`source add` options are unrelated). Repeated occurrence
  of a single-occurrence option is `usage.conflict` (exit `2`), including
  repeated `--orphans`, `--include-foreign`, `--include-optional`, `--dry-run`,
  `--yes`, `--plan-digest`, `--root`, and common flags. Duplicates among
  `--keep` values are accepted and deduplicated only after each value validates,
  not a conflict.
- `--keep` value parsing and bounds:
  - A separate-form value beginning with `-` follows parser
    `usage.missing_argument` (existing missing-value behavior).
  - A value that is empty or control-containing is `usage.invalid_argument`
    (`2`): empty and NUL/ASCII C0/DEL controls are rejected by parser
    option-value validation, while Unicode control/format characters (Unicode
    categories Cc/Cf, including C1/bidi format controls) and invalid UTF-8 are
    rejected at validation step 9 for every raw occurrence before
    occurrence/byte/distinct caps or deduplication. Malformed names remain
    `usage.invalid_target` with details
    `{"option":"--keep","value_index":<1-based keep occurrence>}`.
  - Any other malformed package name is `usage.invalid_target` (`2`) with
    details `{"option":"--keep","value_index":<1-based keep occurrence>}`. The
    package-name grammar is the baseline 1–255 byte grammar
    `^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$`, with no repository qualifier,
    version constraint, group, path, leading `-`/`.`, or bare `-`.
  - At most **1024 raw occurrences**, at most **64 KiB total raw `--keep`
    value bytes across occurrences before deduplication**, and at most **256
    distinct names after deduplication**. Violations are
    `usage.invalid_argument` (`2`) with details
    `{"option":"--keep","reason":"too_many_values"}` (raw occurrence or
    distinct count) or
    `{"option":"--keep","reason":"value_bytes_exceeded"}` (raw byte sum).
    Raw caps are enforced at step 9 of Section 2.3.
- `--root` combined with `--orphans` is pure applicability
  `usage.unsupported_flag` (`2`) at step 4 of Section 2.3 with a valid root
  value, before euid/config/alternate-DB access; parser syntax/duplicate errors
  are earlier. Ordinary `remove` retains its existing `--root` behavior.
- Parser `Option`/`Result` structures MUST retain occurrence and
  argument/value index metadata sufficient to emit exact `argument_index` and
  `value_index` in step 9 and later errors.

### 2.2 Help and root help order

- No new top-level command or group is added. Root help order remains exactly:
  `search`, `info`, `install`, `remove`, `upgrade`, `upgradeable`, `list`,
  `source`, `aur`, `cache`, `logs`, `repair`, `doctor`, `version`, `help`.
  `remove` remains a single top-level command line in root help.
- `pscku help remove`, `pscku remove --help`, and `pscku remove -h` resolve to
  topic `"remove"`. `remove` help advertises both usage forms:
  ```text
  pscku remove <pkg>... [options]
  pscku remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]... [options]
  ```
  It describes `--orphans` as the protected-root orphan cleanup mode,
  `--include-foreign`/`--include-optional` as orphan-only opt-ins, `--keep` as
  repeatable orphan-only exact installed-name protection, and `--dry-run` as a
  read-only preview. It MUST NOT advertise `--recursive`, `--no-save`, or any
  helper/pacman flag.
- Existing help/version resolution rules are unchanged. `-h`/`--help` after a
  valid path wins over other flags and duplicate/conflict checks (`pscku remove
  --orphans --help --bogus` is help, exit `0`); an unknown command still fails
  first. `--version`, the `version` command, and the `help` command still fail
  on unknown options or earlier syntax errors (`usage.unknown_flag`, exit `2`).
  New options are `ApplicabilityIgnored` on help/version. Help and version
  never load config, inspect paths, read environment overrides, access the
  package DB, or touch logs/cache/state.
- Help JSON remains `command:"help"`, data `{"topic":"remove","text":"..."}`;
  human help goes to stdout with empty stderr.

### 2.3 Validation order for `remove --orphans`

All executed `remove --orphans` invocations proceed in this exact deterministic
order. Steps 1–5 are pure argv/policy checks; steps 6 onward occur only for an
executed invocation.

| Step | Check | Failure |
| --- | --- | --- |
| 1 | Pure argv/value syntax, unknown commands/options, missing values, boolean `=value`, help/version short-circuit. | `usage.*` (`2`) or help/version exit `0`; no env/path/config access. |
| 2 | Duplicate/conflict checks. | `usage.conflict` (`2`). |
| 3 | Existing pre-config source/kind policy exceptions (`--source external|aur`, `--kind pacman-repo`). Valid `--source auto|official` on mutations reach applicability `usage.unsupported_flag` (`2`) at step 4; unknown/invalid `--source` values fail parser `usage.invalid_argument` (`2`) and missing values `usage.missing_argument` (`2`) at step 1. | `policy.source_unsupported` (`5`) as baseline; other `--source` outcomes per its step. |
| 4 | Applicability, including `--root` + `--orphans` (`usage.unsupported_flag`, `2`, command `"remove"`, option `"--root"`). | `usage.unsupported_flag` (`2`). |
| 5 | Option dependencies: `--include-foreign`/`--include-optional`/`--keep` without `--orphans` on `remove`. | `usage.missing_argument` (`2`, `missing:"--orphans"`, earliest offending option with its `argument_index`). |
| 6 | euid-0 gate (Section 7.1). | `policy.root_execution_denied` (`5`, details exactly `{"command":"remove"}`). |
| 7 | Real (not `--dry-run`) pre-config mutation gates in existing order: CLI `--offline` (`offline.refused`, `3`), non-TTY/`--no-input`/unattended (`policy.unattended_unsupported`, `5`), missing elevation boundary (`elevation.unavailable`, `3`). | Existing codes/exits; no prompt/elevation/logs. |
| 8 | Config/environment load (strict orphan config; syntax/validation `config.syntax`, missing/unreadable loader `config.unreadable`) and effective-config real offline refusal. | `config.syntax`/`config.unreadable` (`3`) / `offline.refused` (`3`). |
| 9 | Operand and keep validation: any operand with `--orphans` -> `usage.invalid_argument` details `{"command":"remove","option":"--orphans","argument_index":<first operand index>}`; keep syntax/value validation, deduplication, and raw caps (Section 2.1). | `usage.invalid_argument` / `usage.invalid_target` (`2`). |
| 10 | Read-only snapshot acquisition + plan + keep-installed lookup. Missing keep name -> `package.not_found` (`4`) details `{"operation":"remove","targets":[<sorted missing keep names>]}`. | `source.*`/`config.*`/`policy.refused` as Sections 4–6. |
| 11 | Supplied `--plan-digest` comparison. | `plan.stale` (`5`, reason `plan_digest_mismatch`). |
| 12 | Dry-run/no-op return, or real preview -> confirmation unless `--yes` -> second full snapshot/plan revalidation (Section 6.2). | `cancelled`/`plan.stale` (`5`). |
| 13 | Execution and post-boundary logging. | Existing helper/elevation/transaction mappings. |

Real non-TTY/euid gates (steps 6–7) precede step 9; dry-run config errors
(step 8) precede step 9. Supplied-digest mismatch (step 11) precedes prompt,
second snapshot, elevation, and logs. Failures during revalidation perform no
elevation and no logging; cancellation during revalidation maps `cancelled`
(`5`), second-snapshot failure maps `plan.stale` (`5`, reason
`revalidation_failed`), and second-digest drift maps `plan.stale` (`5`, reason
`plan_context_drift`). Cancellation is rechecked after the first plan (before
dry-run/no-op/confirmation side effects) and after the second revalidation
plan (before elevation/logging).

## 3. Options, applicability, and placement

### 3.1 New options

| Option | Arity | Commands/modes | Behavior |
| --- | --- | --- | --- |
| `--orphans` | flag | `remove` only; selects orphan mode | No operands. Any operand is `usage.invalid_argument` (`2`) at step 9. Single-occurrence; repeat is `usage.conflict` (`2`). `ApplicabilityIgnored` on help/version, `Allowed` only on `remove --orphans`, `Unsupported` elsewhere. Protects explicit, keep, hold, and (by default) foreign and optional roots; candidates are dependency-reason packages outside the protected closure. |
| `--include-foreign` | flag | `remove --orphans` only | Opt-in disabling foreign-root protection: a literal name absent from configured sync DBs is no longer protected solely for being foreign. Requires `--orphans` (`usage.missing_argument` on ordinary `remove`; `usage.unsupported_flag` elsewhere; ignored on help/version). Emits warning `remove.include_foreign` on a successful orphan plan and human opt-in warning when enabled. |
| `--include-optional` | flag | `remove --orphans` only | Opt-in disabling optional-reference protection: packages matching installed `optdepends` are no longer protected solely for being optional references. Requires `--orphans`. Emits warning `remove.include_optional` on a successful orphan plan and human opt-in warning when enabled. |
| `--keep <pkg>` | value, repeatable | `remove --orphans` only | Exact installed package name(s) added as protected roots, regardless of installed reason. Separate-form value beginning with `-` is `usage.missing_argument`. Empty/control-containing values are `usage.invalid_argument`: empty and NUL/ASCII C0/DEL controls are rejected by parser option-value validation; Unicode Cc/Cf control/format characters and invalid UTF-8 are rejected at validation step 9 for every occurrence before raw caps/dedup. Malformed name is `usage.invalid_target` (`2`) details `{"option":"--keep","value_index":<1-based keep occurrence>}`; missing/uninstalled name is `package.not_found` (`4`); duplicate values deduplicated after each value validates; raw bounds 1024 raw occurrences, 64 KiB total raw value bytes before dedup, 256 distinct names after dedup (`usage.invalid_argument`, `2`, reasons `too_many_values`/`value_bytes_exceeded`). Requires `--orphans`. Never rewrites pacman `%REASON%` or durable state. |

### 3.2 Baseline options in orphan mode

- `--dry-run`: allowed. Read-only preview, no prompt/elevation/logging/package/
  config/durable-state mutation, no cache/state writes, no sync refresh, no
  network I/O. `--dry-run` + `--yes` is allowed and `--yes` has no effect.
- `--yes`: allowed. For real non-empty orphan plans it suppresses only the
  pscku confirmation prompt on an interactive TTY; it never maps to pacman
  `--noconfirm`, never answers pacman's prompts (including `HoldPkg`), never
  bypasses the pre-config TTY/offline/root/elevation gates, and has no effect
  on dry-run or no-op.
- `--plan-digest <sha256>`: allowed in dry-run and real modes; exact canonical
  `sha256:<64 lowercase hex>`. Mismatch/drift fails `plan.stale` (`5`) with
  reason `plan_digest_mismatch` before prompt/second snapshot/elevation/logs,
  even for a dry-run or zero-candidate no-op.
- `--config`, `--no-config`, `--profile`: allowed as for ordinary `remove`
  (pscku config only). `--no-config` disables pscku config/profile/registry
  discovery only and does not skip strict host pacman config (`LoadStrict`),
  `HoldPkg`, local DB, or sync DB resolution; those are required for orphan
  planning. No new environment-variable or CLI config-path seam is added; host
  config resolution uses `pacmanconf.LoadStrict("/etc/pacman.conf")` or the
  existing configured fixed host path seam through the app-injected loader.
- `--offline`: allowed with `--dry-run` as a no-op for network (orphan planning
  already performs no network and never refreshes); real orphan execution with
  CLI `--offline` or effective offline config/`PSCKU_OFFLINE` fails
  `offline.refused` (`3`) at the existing pre-config/post-config gates.
- `--root`: **rejected** with `--orphans` as `usage.unsupported_flag` (`2`) at
  step 4 with a valid root value, before the euid gate and before any
  config/alternate-DB read; parser syntax/duplicate errors are earlier. Never
  forwards to helper. Ordinary `remove --dry-run --root` remains unchanged.
  Host config raw `RootDir` must be empty or exactly `/` (aliases rejected); any other value or adapted root other than host `/` fails
  `policy.root_override_denied` (`5`, details exactly
  `{"operation":"remove","reason":"alternate_root_unsupported"}`) after config
  resolution and before any query.
- `--source`: unchanged from baseline `remove` mutation rules. On
  `remove --orphans`, valid `--source external|aur` is the existing pre-config
  `policy.source_unsupported` (`5`) at step 3; valid `--source auto|official`
  fails applicability `usage.unsupported_flag` (`2`) at step 4; unknown/invalid
  enum values fail parser `usage.invalid_argument` (`2`), and a missing value
  fails parser `usage.missing_argument` (`2`) at step 1. It never selects an
  alternate orphan data source.
- `--no-input`, `--quiet`, `--verbose`, `--json`, `--color`, `--no-color`,
  `-h`/`--help`, `--version`: existing semantics. `--no-input` fails real
  mutations with `policy.unattended_unsupported` (`5`) even with `--yes`.
- `--recursive`, `--no-save`: still unknown options (`usage.unknown_flag`, exit
  `2`) on all commands, including with `--orphans`; never accepted, never
  forwarded.

### 3.3 Applicability matrix outcomes

| Option condition | Outcome |
| --- | --- |
| `--orphans` on command other than `remove` | `usage.unsupported_flag` (`2`) |
| `--orphans` repeated | `usage.conflict` (`2`) |
| `--orphans` with any operand, including after `--` | `usage.invalid_argument` (`2`) at step 9 after the euid/pre-config ordering in Section 2.3; details `{"command":"remove","option":"--orphans","argument_index":<first operand 1-based index>}` |
| `--root` with `--orphans` (any command/mode, including dry-run) | `usage.unsupported_flag` (`2`) at step 4 with a valid root value; parser syntax/duplicate errors earlier; before euid/config/alternate DB access |
| Host config raw `RootDir` not empty or exactly `/` (aliases rejected), or adapted resolved root not host `/` (`HOST` identity, `RootPath == "/"`, `AllowsHostMutation == true` required) | `policy.root_override_denied` (`5`), details exactly `{"operation":"remove","reason":"alternate_root_unsupported"}`, after config resolution and before any query; `DBPath` absolute and clean |
| `--include-foreign`/`--include-optional`/`--keep` on non-`remove` command | `usage.unsupported_flag` (`2`) |
| `--include-foreign`/`--include-optional`/`--keep` on `remove` without `--orphans` | `usage.missing_argument` (`2`), `missing:"--orphans"`, earliest offending option with its `argument_index`; takes precedence over `Unsupported` |
| New options on help/version | `ApplicabilityIgnored`; help/version short-circuit exit `0` (unknown command/syntax errors still fail first) |
| `--include-foreign`/`--include-optional` repeated, or repeated non-repeatable option | `usage.conflict` (`2`) |
| `--keep` repeated with duplicate values | allowed; deduplicated only after each value validates |
| Separate-form `--keep` value beginning with `-` | `usage.missing_argument` (`2`) (existing missing-value behavior) |
| Empty or control-containing `--keep` value (empty/NUL/ASCII C0/DEL at parser option validation; Unicode Cc/Cf controls or invalid UTF-8 at step 9) | `usage.invalid_argument` (`2`) |
| Malformed `--keep` package name (leading `-`/`.`, slash, constraint/group/repo chars, bad chars, oversize 1–255 byte grammar) | `usage.invalid_target` (`2`), details `{"option":"--keep","value_index":<1-based keep occurrence>}` |
| Raw `--keep` bounds exceeded: >1024 raw occurrences or >256 distinct after dedup; >64 KiB total raw value bytes before dedup | `usage.invalid_argument` (`2`), details `{"option":"--keep","reason":"too_many_values"}` or `{"option":"--keep","reason":"value_bytes_exceeded"}` |
| Valid `--source auto`/`official` on a mutation | `usage.unsupported_flag` (`2`) at step 4; `--source external`/`aur` remains pre-config `policy.source_unsupported` (`5`) at step 3; unknown/invalid enum values are parser `usage.invalid_argument` (`2`) and missing values parser `usage.missing_argument` (`2`) |
| `--recursive` / `--no-save` | `usage.unknown_flag` (`2`) |
| Boolean option with `=value` (for example `--orphans=true`; `--keep` has a value so empty `--keep=` is `usage.invalid_argument`) | `usage.invalid_argument` (`2`) |
| Unknown option (for example `--bogus`) | `usage.unknown_flag` (`2`); never echoes `=value` |

Placement and conflicts follow baseline [`cli-contract.md`](cli-contract.md)
Section 2/4.3: common and local options may appear before/after `remove` and
before `--`; conflicts are errors, not last-one-wins; options after `--` are
operands and are rejected by the no-operand rule.

## 4. Orphan planning model

This section fixes the CLI-visible model; the detailed graph rationale and
fixture examples are in
[`../research/remove-orphans.md`](../research/remove-orphans.md) Section 4.2.

### 4.1 Inputs and protections

Orphan planning is pure/read-only over a complete frozen snapshot:

- `L`: every installed package parsed from the fixed read-only
  `pacman -Qii --color never` stdout through the single injected runner
  (strict `ParseQii` after strict host config and read-only fd/no-follow
  preflight), including exact name, version, architecture, install reason
  (`Install Reason` mapping: missing/`0` -> `explicit`, `1` -> `dependency`,
  any other non-empty -> `unknown`), `depends`, `optdepends`, and `provides`.
  It does not directly parse `<DBPath>/local/<name>-<version>/desc` files and
  does not use plain `pacman -Q`; literal `Architecture` `None` is rejected.
- `S`: the set of literal package names parsed from the fixed read-only
  `pacman -Slq --color never` stdout (strict `ParseNameList`) through the same
  runner; preflight verifies the configured sync DB files read-only and records
  their mtimes for advisory freshness, without directly parsing sync metadata.
  Repository order comes from resolved pacman configuration; no refresh is
  run. Zero configured repositories fail closed
  (`source.unavailable`, `3`, reason `sync_repository_missing`); configured
  repositories with empty/invalid sync output fail closed
  (`source.unavailable`, `3`, reason `sync_db_unavailable`). Neither may ever
  yield "all foreign"/all-removable success, and `--include-foreign` never
  overrides this fail-closed rule.
- `HoldPkg`: resolved host pacman `HoldPkg` glob patterns (including includes);
  never hardcoded. Matching uses the conservative pure `fnmatch(0)` subset in
  Section 4.6.
- Policy: `include_foreign`, `include_optional`, and the deduplicated sorted
  `--keep` set. There is no persisted pscku keep/requested set in v0.5.

Protected roots `K` include every installed package that:

- has explicit reason (`%REASON%` missing or `0`) -> reason token `explicit`;
- is listed in `--keep` -> reason token `keep`;
- matches any resolved `HoldPkg` pattern -> reason token `hold`;
- is foreign (literal name absent from `S`) and `--include-foreign` is false ->
  reason token `foreign`;
- satisfies any installed package's `optdepends` (literal or valid `provides`
  match) and `--include-optional` is false -> reason token `optional`.

Required dependency edges follow `depends` through literal matches and valid
version-aware `provides`; all installed satisfiers count, never one provider.
`replaces`, `conflicts`, `makedepends`, and `checkdepends` are not required
edges. Protected closure `Reach` is the least fixed point starting at `K` and
following required edges from each package to all its satisfiers. Candidates
are exactly `{p in L | p.reason == dependency} - Reach`, sorted bytewise by
name. Explicit, held, keep, and protected foreign/optional packages and their
required closure are never candidates.

**Fail-closed snapshot validation.** Preflight/config/query/parser failures
fail closed before any plan is returned (Sections 4.2, 4.5, and 9): missing or
unsafe local DB paths -> `source.unavailable` reason `local_db_unavailable`;
missing/malformed/unsafe `ALPM_DB_VERSION` marker -> `local_db_version_invalid`;
valid unsupported marker/DB version -> `local_db_unavailable`; missing sync
dir or missing configured repo DB -> `sync_repository_missing`; symlink/
non-regular/empty sync DB -> `sync_db_unavailable`; preflight `EACCES`/`EPERM`
-> `environment.permission` reason `orphan_preflight_permission`;
`-Qii`/`-Slq` nonzero/stderr/runner failure -> `local_db_unavailable`/
`sync_db_unavailable`; clean-stderr malformed query output -> `policy.refused`
reason `installed_metadata_invalid`; strict config parse/validation failure ->
`config.syntax`, missing/unreadable config or loader I/O failure ->
`config.unreadable` reason `pacman_config_unreadable`. Unparseable/corrupt
installed metadata, unknown `%REASON%` values, malformed
relation/version/provides/self-edge metadata, self-dependency, unsupported
dependency/version/provider matching, or a dependency-preservation invariant
violation fail closed with `policy.refused` (`5`) before any plan. Unknown
reason is never treated as dependency and never silently protected with a
successful plan. No blocker produces executable nodes or a plan.

### 4.2 Candidate classification and provenance

For every candidate, classification is deterministic with precedence
`cycle` > `seed` > `cascade`:

1. `cycle`: member of a strongly connected component of the required-dependency
   graph restricted to candidates with size > 1; otherwise
2. `seed`: `required_by` is empty (no installed package requires it via
   `depends`); otherwise
3. `cascade`: required only by other candidates and not in a cycle.

Self-dependency (a dependency satisfied by the package itself, including via
its own `provides`) is a hard fail-closed blocker, not a cycle candidate:
`policy.refused` (`5`), reason `installed_metadata_invalid`, no plan.
Self-`provides` without a self-dependency is harmless and does not create an
incoming edge.

Other hard blockers, each producing no executable nodes/plan:

- unknown install reason -> `policy.refused` (`5`), reason
  `installed_reason_unknown`;
- malformed relation/version/provides/self-edge metadata -> `policy.refused`
  (`5`), reason `installed_metadata_invalid`;
- dependency-preservation invariant violation -> `policy.refused` (`5`),
  reason `dependency_preservation_failed`.

`required_by` for a candidate is the sorted list of installed package names
whose `depends` match it (literal or valid `provides`; all satisfiers count).
By construction these are candidates. `optional_of` is the sorted list of all
installed package names (candidate or protected) whose `optdepends` match it.
`foreign` is true iff its literal name is absent from `S`; `optional` is true
iff `optional_of` is non-empty. Candidate `reason` is always `"dependency"` in
a valid plan.

For a protected (non-candidate) package, `reasons` is the sorted unique tokens
from `explicit`, `foreign`, `hold`, `keep`, `optional`, `required_by` that
apply: the first five only when the corresponding root condition holds in the
effective policy (for example `foreign`/`optional` only when the opt-in is off),
and `required_by` when the package is reachable from a protected root through
one or more required edges (including if it is also a root). Protected
`required_by` is the sorted list of non-candidate installed package names that
require it through `depends`; protected `optional_of` is the sorted list of all
installed package names whose `optdepends` match it. Every array is non-null,
deduplicated, and sorted bytewise.

### 4.3 Bounds and safety limits

Fixed caps:

| Constant | Value | Failure |
| --- | --- | --- |
| `MaxInstalledPackages` | 16384 | `policy.refused` (`5`) `graph_limit_exceeded` |
| `MaxDependencyEdges` | 262144 | `policy.refused` `graph_limit_exceeded` |
| `MaxProvenanceEntries` | 262144 | `policy.refused` `graph_limit_exceeded` |
| `MaxRelationEntriesTotal` | 131072 | `policy.refused` `graph_limit_exceeded` |
| `MaxSelectionOutputBytes` | 16 MiB | `policy.refused` `graph_limit_exceeded` |
| `MaxKeepOccurrences` | 1024 | `usage.invalid_argument` `too_many_values` |
| `MaxKeepEntries` | 256 | `usage.invalid_argument` `too_many_values` |
| `MaxKeepRawBytes` | 65536 | `usage.invalid_argument` `value_bytes_exceeded` |
| `MaxSelectionTargets` | 256 | `policy.refused` `target_limit_exceeded` |
| `MaxSelectionTargetBytes` | 65536 | `policy.refused` `target_limit_exceeded` |
| `MaxHoldPatterns` | 64 | `config.syntax` for HoldPkg compile limits |
| `MaxHoldPatternBytes` | 256 | `config.syntax` for HoldPkg compile limits |
| `MaxHoldTotalPatternBytes` | 4096 | `config.syntax` for HoldPkg compile limits |
| `MaxHoldMatchWork` | 67108864 | `policy.refused` (`5`) `graph_limit_exceeded` (no plan) |
| `MaxDependencyMatchWork` | 67108864 | `policy.refused` (`5`) `graph_limit_exceeded` (no plan; fixed satisfier-matching work cap) |

- Derived/output caps fail `policy.refused` (exit `5`) reason
  `graph_limit_exceeded`.
- Target caps fail `policy.refused` reason `target_limit_exceeded` (exit `5`)
  before dry-run success, confirmation, elevation, or logs.
- Keep caps fail `usage.invalid_argument` (exit `2`).
- Keep inputs: raw bounds apply as in Section 2.1 (1024 raw occurrences, 64 KiB
  total raw value bytes before dedup, 256 distinct names after dedup).
- Candidate names are unique and sorted bytewise; exact helper names are passed
  once each, no shell, no `--` ambiguity, no `-` stdin target, no `-s`/`-c`
  expansion. No derived limit truncates output or lists; all fail closed.
- Graph implementation requirements: build one-time indexes by literal name and
  by provided name; represent edges by integer package indices; iterative SCC
  with no recursive/depth-unbounded traversal; no all-pairs scanning; cache
  normalized digest/fingerprint; avoid repeated digest recomputation; return
  output DTOs separate from selection internals. Satisfier matches are cached
  per unique `(name,constraint)` shared by `Depends`/`OptionalDeps`; duplicate
  dependency keys apply once per package; deterministic pre-check and
  overflow-safe matching budgets charge candidate scans against
  `MaxDependencyMatchWork` (fail closed before scanning). Duplicate/package/
  snapshot/HoldPkg validation is deterministic in sorted order without mutating
  input; `MaxRelationEntriesTotal` is enforced by snapshot/digest APIs as well
  as selection.

### 4.4 Strict parser and snapshot schema

- `ParseQii` reuses `ParseInfo` grammar but is field-aware for required labels:
  `Name`, `Version`, `Architecture`, `Install Reason`, `Depends On`,
  `Optional Deps`, `Provides`, `Backup Files`. Missing/duplicate/continuation on
  required scalar fields fails closed.
- Reject literal `Architecture` `None`; reject duplicate package names with
  sentinel `ErrDuplicatePackage`.
- Raw `Install Reason` mapping via `ParseQiiInstallReason`: missing/`0` ->
  `explicit`; `1` -> `dependency`; any other non-empty value -> `unknown`
  (never dependency; unknown blocks planning and produces no plan per Section
  4.2). The `Install Reason` output label remains required.
- Parser caps: `MaxQiiInputBytes = 16 MiB`, `MaxQiiRecords = 16384`,
  `MaxQiiLineBytes = 1 MiB`. Existing `MaxLineBytes = 64 KiB` and existing
  parser behavior remain unchanged for existing callers.
- Backup `Backup Files` entry statuses are accepted exactly as `[modified]`,
  `[unmodified]`, `[unreadable]`, `[missing]`. Malformed/unknown suffix fails
  closed. Backup metadata is graph-inert and excluded from the snapshot digest
  (Section 6.2). The CLI always emits `remove.backup_files` on any successful
  non-no-op orphan plan independent of backup inspection/state.
- Optional dependency markers accept `[installed]` and
  `[installed: version]`; optional description maximum 4096 bytes and entry
  maximum 6144 bytes. Wrapping-prone `COLUMNS` is not inherited; environment is
  sanitized.
- `ParseNameList` caps: `MaxNameListInputBytes = 4 MiB`,
  `MaxNameListRecords = 131072`, new sentinel `ErrTooManyRecords`.
  Deduplicates and sorts literal names; invalid names/lines fail closed. Empty
  acquisition output fails closed at acquisition as `source.unavailable`/
  `sync_db_unavailable` (Section 4.5), never all-foreign success.

### 4.5 Strict config, acquisition vectors, preflight, runner, and errors

**Strict orphan pacman configuration.**

- Additive `pacmanconf.LoadStrict(path string) (*Config, error)` rejects
  unmatched `Include` globs and duplicate repository section names, and applies
  the orphan-mode validation below. Existing `pacmanconf.Load` behavior and
  existing tests remain unchanged for ordinary commands.
- In orphan mode: non-absolute explicit `DBPath` fails `config.syntax`; empty or
  missing `Architecture` fails `config.syntax` with **no host fallback**;
  `HoldPkg` patterns are compiled by the orphan fnmatch compiler (Section 4.6),
  with invalid/unsupported/over-limit patterns (Section 4.3 caps) failing
  `config.syntax`. Ordinary planner `path.Match` behavior is unchanged.
- Host config resolution uses `LoadStrict("/etc/pacman.conf")` (or the existing
  configured fixed host path seam) through the app's injected loader; no new
  environment-variable/CLI config path seam is added. `--no-config` never skips
  strict host pacman config, `HoldPkg`, local DB, or sync DB requirements.
- App seams: `Deps.OrphanRunner` (`pacman.Runner`) is the runner injection;
  when nil in production wiring the app uses the bounded production
  `pacman.LimitedExecRunner` from `internal/pacman/limited_runner.go` with the
  caps below. Strict config injection is
  `Deps.LoadOrphanConfig func() (*pacmanconf.Config, error)`; when nil the app
  defaults to `pacmanconf.LoadStrict("/etc/pacman.conf")`. The app builder
  accepts these injected config/runner/elevation/logger/euid/Now dependencies.
  Tests MUST NOT add a production config-path override seam.

**Query vectors and production runner.**

Acquire through the single injected `Runner` in this exact order and argv:

1. `pacman -Qii --color never`
2. `pacman -Slq --color never`

Same runner for both; first failure prevents the second call. No shell, no
operands, no `--`, no `-Sy`/refresh, and no config/root/dbpath overrides.

Production `LimitedExecRunner`:

- executes fixed `/usr/bin/pacman` (never PATH lookup);
- `cwd` `/`, stdin `nil`;
- environment allowlist only `LC_ALL=C` and `LANG=C` (no `PATH`, `LD_*`,
  `BASH_ENV`, `PACMAN_AUTH`, `SUDO_*`, `PSCKU_*`, proxy variables, secrets, or
  `COLUMNS`);
- bounded stdout/stderr: `-Qii` stdout 16 MiB / stderr 1 MiB; `-Slq` stdout
  4 MiB / stderr 1 MiB. On cap overflow or timeout, drain/discard bounded data,
  kill the child, and wait using `WaitDelay`; never leave a running/reaped
  child;
- per-query deadline 10 s and total acquisition deadline 20 s, with
  cancellation-signal-aware context propagation (caller context cancellation
  stops the child). Internal deadline expiry is a bounded runner failure mapped
  by the query table below; caller cancellation maps `cancelled` (`5`).

**Error mapping (fail closed).** Non-empty stderr **or** nonzero exit **or**
runner error fails the query even on exit 0; no stderr text is parsed, echoed,
or logged.

| Condition | Error code / exit | Reason/details |
| --- | --- | --- |
| `-Qii` nonzero/stderr/runner failure | `source.unavailable` (`3`) | reason `local_db_unavailable` |
| `-Slq` nonzero/stderr/runner failure | `source.unavailable` (`3`) | reason `sync_db_unavailable` |
| Missing fixed binary or missing/nil runner | `environment.missing_tool` (`3`) | bounded reason |
| Preflight `EACCES`/`EPERM` | `environment.permission` (`3`) | reason `orphan_preflight_permission` |
| Missing/unsafe preflight path, marker, or sync DB | `source.unavailable` (`3`) | missing/unsafe local dir -> `local_db_unavailable`; missing/malformed/unsafe marker -> `local_db_version_invalid`; missing sync dir or missing configured repo DB -> `sync_repository_missing`; symlink/non-regular/empty sync DB -> `sync_db_unavailable`; unsupported valid marker/DB version -> `local_db_unavailable` |
| Clean-stderr malformed `-Qii` or `-Slq` output | `policy.refused` (`5`) | reason `installed_metadata_invalid` |
| Zero configured repositories | `source.unavailable` (`3`) | reason `sync_repository_missing` |
| Configured repos with empty/invalid `-Slq` names | `source.unavailable` (`3`) | reason `sync_db_unavailable` |
| Unsupported ALPM marker / pacman DB version | `source.unavailable` (`3`) | reason `local_db_unavailable` |
| Caller context cancellation/deadline | `cancelled` (`5`) | bounded cancel details |
| Strict config parse/validation failure (`pacmanconf.StrictSyntaxError` and bare/joined `ErrStrictSyntax` sentinels; patterns sorted before compile validation) | `config.syntax` (`3`) | bounded reason (`pacman_config_syntax` or `invalid_holdpkg_pattern`/`unsupported_holdpkg_pattern`) and closed allowlisted `field` detail (`config`, `include`, `repositories`, `db_path`, `architecture`, `HoldPkg`; unsafe/overlong omitted); no raw config; joined non-strict errors remain `config.unreadable` |
| Missing/unreadable host pacman config or loader I/O failure (including nil loader/config) | `config.unreadable` (`3`) | reason `pacman_config_unreadable`; no defaults invented |

Configured repositories with empty/invalid sync output MUST fail closed and
never yield "all foreign"/all-removable success; `--include-foreign` never
overrides this fail-closed rule. Zero configured repositories never produce
all-foreign success. Details use the existing bounded
`{"operation":"remove","reason":"..."}` style where a reason is specified.

**Read-only preflight.** Preflight runs before either pacman query and creates/
changes nothing:

- fd-based no-follow open + `fstat` checks: `<DBPath>/local` real readable
  directory; `<DBPath>/sync` real directory; `<DBPath>/local/ALPM_DB_VERSION`
  regular readable non-symlink file of size 1..32 bytes whose content is
  1..18 decimal digits optionally followed by exactly one final LF (supported
  marker value `9`; anything else—19+ digits, >32 bytes, extra LF/space,
  non-digits, empty, missing, unreadable, or unsafe—fails
  `local_db_version_invalid`, and a valid other integer fails
  `local_db_unavailable`); each configured `<DBPath>/sync/<repo>.db` regular
  non-symlink file, size `>= 1`.
- No writes, no locks, no `db.lck` probes, no directory creation on failure.
- Root identity MUST be host `/`, and `DBPath` absolute/clean.
- Unsupported ALPM marker/pacman DB version fails `local_db_unavailable`;
  marker syntax/unsafe state maps to the preflight `source.unavailable` reasons
  above.

**Host/alternate root policy.** After config resolution, raw host config
`RootDir` MUST be empty or exactly `/` (aliases such as `//`, `/.`, `/./`, and
`/tmp/..` are rejected); if it is anything else, or the adapted resolved root
is not host `/` (root identity not `HOST`, `RootPath != "/"`, or
`AllowsHostMutation != true`), fail `policy.root_override_denied` (`5`) with
details exactly
`{"operation":"remove","reason":"alternate_root_unsupported"}` before any
query. `DBPath` must be absolute and clean.

### 4.6 HoldPkg matching

- Use the conservative pure `fnmatch(0)` subset in
  `internal/orphan/fnmatch.go` (no backslash escaping, no `^` negation, no POSIX
  classes, no malformed brackets/ranges; supported ASCII literals, `*`, `?`,
  and documented simple bracket expressions only). Unsupported/over-limit
  patterns fail `config.syntax`; never silently match or no-match.
- Differential parity tests compare only the supported subset with libc
  `fnmatch` in C locale. Unsupported patterns assert fail-closed.
- Ordinary planner `path.Match` behavior is unchanged.

## 5. Output contracts

### 5.1 JSON envelope and additive `orphans` object

Envelope rules are unchanged (`pscku.output.v1`, one object on stdout for
`--json`, `ok`, `command:"remove"`, `data`, `error`, `warnings`).

- Completed output keeps existing `completedData` fields (including
  `completed:true`, `operation:"remove"`, `requires_review`,
  `changes.installed/upgraded/removed`, `manual_effect_flags`) with **no
  `freshness` and no top-level `plan_digest`**.
- Dry-run output keeps existing `dryRunData` fields (`dry_run:true`,
  `operation:"remove"`, `plan_digest`, `requires_confirmation`,
  `requires_review`, `changes`, `manual_effect_flags`, and non-null
  `freshness`).
- Both add optional `orphans` only for orphan mode; for ordinary `remove`, the
  additive `orphans` field is absent.

For orphan mode, `changes.remove` (dry-run) or `changes.removed` (completed)
contains the sorted candidates as existing `PackageChange`/completed package
entries with `source:null` and `action:"remove"` (dry-run only).
`manual_effect_flags` remains the fixed existing array
`["hooks","scriptlets",".pacnew","reboot"]`.

`orphans` exact shape:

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

Exact field rules:

| Field | Type | Rule |
| --- | --- | --- |
| `include_foreign` | boolean | Effective mode opt-in. |
| `include_optional` | boolean | Effective mode opt-in. |
| `keep` | array of strings | Sorted unique validated keep names; `[]` when none; never `null`. |
| `no_op` | boolean | `true` iff `candidates` is empty. |
| `candidates` | array of objects | Sorted bytewise by `name`; `[]` when no candidates; never `null`. Each object has exactly the fields below. |
| candidate `name` | string | Exact installed package name. |
| candidate `version` | string | Exact installed version. |
| candidate `classification` | string enum | `"seed"`, `"cascade"`, or `"cycle"` per Section 4.2. |
| candidate `reason` | string | Always `"dependency"` in a valid plan. |
| candidate `foreign` | boolean | Literal name absent from configured sync DB names. |
| candidate `optional` | boolean | `optional_of` is non-empty. |
| candidate `optional_of` | array of strings | Sorted unique installed package names whose `optdepends` match; `[]` if none. |
| candidate `required_by` | array of strings | Sorted unique installed package names requiring it via `depends`; `[]` if none. |
| `protected` | array of objects | Sorted bytewise by `name`; every installed package not in `candidates`; `[]` when empty; never `null`. Each object has exactly the fields below. |
| protected `name` | string | Exact installed package name. |
| protected `version` | string | Exact installed version. |
| protected `reasons` | array of strings | Sorted unique tokens from `explicit`, `foreign`, `hold`, `keep`, `optional`, `required_by` per Section 4.2; non-null. |
| protected `required_by` | array of strings | Sorted unique non-candidate installed package names requiring it via `depends`; `[]` if none. |
| protected `optional_of` | array of strings | Sorted unique all-installed package names whose `optdepends` match it; `[]` if none. |

Rule clarifications:

- Every string array in `orphans` (`keep`, `optional_of`, `required_by`,
  `reasons`, and the name-ordered `candidates`/`protected` arrays) is non-null,
  deduplicated, and sorted bytewise ascending. No locale-dependent ordering is
  used.
- `orphans` reflects the final revalidated plan on real execution too
  (diagnostic of what was planned/attempted); it is computed before removal, so
  `candidates` in completed data lists the packages that were removed and
  `protected` lists the packages protected at planning time. `no_op:true` has
  empty `candidates` and `changes.removed:[]`; completed data still uses
  `completed:true` to mean the command completed successfully and `no_op:true`
  to mean no package mutation occurred.
- `requires_confirmation` on dry-run is `!no_op` for orphan mode (false for a
  no-op; true for a non-empty candidate set). `requires_review` remains
  `false`.
- Dry-run `plan_digest` is always present and is a deterministic canonical
  `sha256:<64 lowercase hex>` string bound to the inputs in Section 6.2; a
  no-op still has a valid deterministic digest. Completed output has **no**
  top-level `plan_digest` and no `freshness`.
- `freshness` on dry-run is non-null (existing field); for orphan mode it
  contains one entry per configured sync repository in resolved repository
  order (Section 6.1), never a zero-repository success fallback. Local DB
  snapshot freshness is not a cached network label. Completed data has no
  `freshness` field, preserving existing completed shape.
- Additive fields only: no existing field is renamed, removed, retyped, or
  reassigned; ordinary `remove` output is byte-semantically unchanged and
  ordinary remove canonical JSON/digests remain byte-identical. Append any new
  `omitempty` fields at the end of existing structures.
- `remove.backup_files` warning is emitted on every successful non-no-op orphan
  plan regardless of backup inspection or backup metadata state.

### 5.2 Deterministic human preview

Human output is line-oriented and not a stable machine API, but the preview is
deterministic for tests and user review. Warnings use the exact stderr format in
Section 5.3 and the JSON `warnings` array.

Non-empty preview template (fields separated by single spaces; `<...>` values
are literal data; list values are comma-separated sorted names or `-` when
empty):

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

- `will remove` rows appear in candidate sort order and only in a non-empty
  preview.
- The `protected (<M>):` header is always printed for a non-empty plan,
  including `protected (0):`. When `M == 0`, zero entry rows follow the header
  (no placeholder row); when `M > 0`, one row per protected package appears in
  sorted order. Empty list fields inside a row render `-`.
- `hold exclusions` lists sorted installed dependency-reason package names
  protected by a `HoldPkg` match (the same set behind warning
  `remove.hold_excluded`); `none` when empty.
- Each `opt-in:` line appears only when the corresponding flag is enabled.
- The `backup:` line appears for every non-empty plan regardless of backup
  metadata because pscku does not inspect file-level backup state; it is an
  advisory that pacman `-R` preserves modified backup files as `.pacsave`.
  pscku never adds `-n`/`--nosave`.
- No-op preview (exact two-line text; no `will remove`, `protected`, hold,
  opt-in, or backup lines):
  ```text
  remove --orphans plan <plan_digest>
  no orphan candidates; nothing to remove
  ```
- Streams: human dry-run preview writes stdout; human real non-empty preview
  writes stderr before prompt. JSON real execution still writes preview and
  prompt to stderr while stdout receives only the final JSON envelope. Dry-run
  and no-op never prompt. Real no-op writes its two-line text as requested
  output (human stdout) and no prompt.

### 5.3 Warnings namespace and codes

Warnings never change `ok`, exit status, or JSON data fields. Warnings are
emitted at most once each, in this fixed order:

1. `metadata.stale`
2. `remove.include_foreign`
3. `remove.include_optional`
4. `remove.hold_excluded`
5. `remove.backup_files` (only when `no_op` is false; last)

Messages are fixed English bounds (no raw paths/env/child output); names appear
only in bounded data fields, not warning messages.

| Code | When emitted | Fixed message |
| --- | --- | --- |
| `metadata.stale` | Any configured sync DB entry is stale (`effectiveOffline` true, missing/invalid mtime, clock rollback (`now < mtime`), or age `> 24h`, Section 6.1). Existing warning code reused. | `using existing sync databases; orphan classification may be stale; refresh is never automatic` |
| `remove.include_foreign` | `--include-foreign` is present on a successful orphan plan (dry-run or completed, including no-op). | `--include-foreign allows removal of foreign packages` |
| `remove.include_optional` | `--include-optional` is present on a successful orphan plan (dry-run or completed, including no-op). | `--include-optional allows removal of optional dependencies` |
| `remove.hold_excluded` | At least one installed dependency-reason package is protected by a resolved `HoldPkg` match. | `one or more dependency packages matching HoldPkg were protected` |
| `remove.backup_files` | Any successful non-no-op orphan plan (`orphans.no_op:false`); always emitted independent of backup inspection/state. Never on a no-op. | `modified backup files may be saved as .pacsave during removal` |

- Stale, opt-in, and hold warnings may appear on a no-op; `remove.backup_files`
  never appears on a no-op.
- Existing config warnings are prepended in their existing order. Internal
  `planner.orphan.*` diagnostics are never user-facing.
- Warning stderr text format is exactly
  `pscku: warning: <message> [<code>]`; no other warning stderr format is
  valid.
- Warnings on failure envelopes: only warnings produced before the failure are
  included; a failure before planning produces `[]`. An effective-offline
  refusal preserves pre-existing config warnings (for example
  `config.user_layer_skipped`) in the failure envelope. Warnings never contain
  package target lists, raw paths/env output, or child output.

## 6. Snapshot, freshness, digest, and revalidation

### 6.1 Read-only local/sync snapshot and freshness

- Orphan planning performs strict host config and read-only fd/no-follow
  preflight over local/sync DB files, then acquires the state snapshot by
  parsing fixed read-only `pacman -Qii --color never` then `pacman -Slq --color
  never` stdout through the single injected runner (not direct `desc`-file
  parsing or plain `pacman -Q`); sync DBs supply only parsed literal names and
  advisory mtimes. It MUST NOT run `pacman -Sy`, any network request, any
  cache/state write, or any package-manager mutation to classify orphans. This
  is true online, offline, dry-run, and real.
- Missing/unsafe local dir -> `source.unavailable` (`3`, reason
  `local_db_unavailable`); missing/malformed/unsafe `ALPM_DB_VERSION` marker ->
  `local_db_version_invalid`; unsupported valid ALPM marker/pacman DB version ->
  `local_db_unavailable`; missing `<DBPath>/sync` or missing configured repo DB ->
  `sync_repository_missing`; symlinked/non-regular/empty sync DB or empty/invalid
  `-Slq` output -> `sync_db_unavailable`; preflight `EACCES`/`EPERM` ->
  `environment.permission` (`3`, `orphan_preflight_permission`). pscku never
  guesses native/foreign. Malformed clean-stderr acquisition output fails
  `policy.refused` (`5`, reason `installed_metadata_invalid`) per Section 4.5.
  Invalid/unknown installed metadata fails closed as in Sections 4 and 9.
- If zero repositories are configured, planning fails closed with
  `source.unavailable` (`3`, reason `sync_repository_missing`). It never treats
  every package as foreign/all-removable success, and `--include-foreign` never
  overrides this fail-closed rule. Configured repositories whose sync output is
  empty/invalid fail closed `source.unavailable` (`3`, reason
  `sync_db_unavailable`), never all-foreign success.
- For each configured repository, dry-run `freshness` is recorded in `Result`
  outside the digest and uses the existing `DataFreshness` shape:
  `{"source":{"kind":"official","id":"<repo>"},"offline":bool,"stale":bool,
  "fetched_at":<UTC RFC 3339|null>,"revision":null,"age_seconds":<int|null>}`.
  For a valid positive sync-DB mtime, `fetched_at` is UTC RFC 3339 from that
  mtime; if `now >= mtime`, `age_seconds` is computed in whole seconds from the
  app clock `Now`; if `now < mtime` (clock rollback), `fetched_at` remains the
  UTC mtime, `age_seconds` is `null`, and `stale` is `true`. `fetched_at` and
  `age_seconds` are both `null` only when the mtime is missing/unknown/invalid,
  in which case `stale` is `true`. `revision` is `null`. Entries follow
  configured repository order; `stale = effectiveOffline || unknown/invalid
  mtime || clock rollback (now < mtime) || age > 24h`. Any `stale:true` entry
  emits warning `metadata.stale`. Freshness is inferred from existing sync-DB
  file mtimes only; there is no refresh, no network metadata, and no guarantee
  that mtime reflects actual repository state. The warning is advisory;
  staleness never authorizes a refresh and never changes the candidate set by
  itself.
- The local DB snapshot is acquired and parsed at plan/revalidation time and is
  bound into the plan digest; it is not represented as cached network freshness.
  Preview output is advisory: pacman's dependency checks, HoldPkg prompt, and
  commit remain the final authority.

### 6.2 Plan digest binding and revalidation

The orphan `plan_digest` is a deterministic SHA-256 over a canonical JSON
document domain-separated for `remove --orphans`, so it cannot equal an ordinary
`remove` plan digest.

- Snapshot digest includes installed semantic fields: name, version,
  architecture, reason, depends, optdepends, provides — **not backup state**;
  the sync literal name set; repository order; `HoldPkg` patterns;
  config/root/DBPath/architecture fingerprints; policy opt-ins/keep; and the
  orphan-mode domain.
- Snapshot/plan digest excludes wall-clock/freshness age, backup status,
  offline mode, dry-run vs real, `--yes`, TTY/presentation, and input keep
  order/duplicates.
- Orphan request/context/plan canonicalization excludes offline even though
  ordinary remove includes it: online dry-run, `--offline` dry-run, and real
  online with the same snapshot/policy share the same digest.
- Ordinary remove canonical JSON/digests remain byte-identical; append any new
  `omitempty` fields at the end of existing structures.

Revalidation rules:

1. A `--plan-digest` supplied to dry-run or real mode is compared with the
   computed first-snapshot digest. Any mismatch fails `plan.stale` (exit `5`)
   with reason `plan_digest_mismatch` before prompt, second snapshot, elevation,
   or logs, using the existing stale shape
   `{"operation":"remove","expected_plan_digest":"<supplied>",
   "actual_plan_digest":"<computed>","reason":"plan_digest_mismatch"}`. This
   applies to dry-run and no-op plans too.
2. For a real non-empty plan, pscku writes the preview to stderr, prompts unless
   `--yes`, and then performs a second full read-only snapshot/plan and digest
   revalidation immediately before elevation. Context cancellation during
   revalidation maps `cancelled` (`5`), and cancellation is rechecked after the
   first plan (before dry-run/no-op/preview/confirmation) and after the second
   plan (before elevation/logging). Other second-snapshot
   acquisition/validation failures map `plan.stale` (`5`) with reason
   `revalidation_failed` (optional bounded diagnostics when available). A
   second digest different from the first (or from a supplied `--plan-digest`)
   maps `plan.stale` (`5`) with reason `plan_context_drift` (or
   `plan_digest_mismatch` for supplied-digest mismatch), including
   `expected_plan_digest` and `actual_plan_digest` when available. Failures and
   cancellations in revalidation perform no elevation and no logging; no
   package mutation or log records occur on drift.
3. A real zero-candidate no-op performs no confirmation, no second snapshot,
   no elevation call, and no logging; it still enforces the supplied
   `--plan-digest` match from rule 1 before returning success.
4. A prior preview never authorizes a changed snapshot. `--yes` binds only to
   the revalidated digest of the current first+second snapshot pair.

## 7. Execution, interaction, elevation, and no-op

### 7.1 euid-0, `--root`, and host root identity

- euid-0 refusal for every executed `remove --orphans` (including `--dry-run`,
  zero-candidate no-op, and cases with post-syntax operands) occurs at step 6
  of Section 2.3 with `policy.root_execution_denied` (`5`, details exactly
  `{"command":"remove"}`), before any environment lookup, path resolution/stat,
  config load, runner/pacman invocation, prompt, or stdin read. The error
  emitter MUST be environment-free: it performs no `LookupEnv` (for example no
  `NO_COLOR`/`TERM` lookup) and uses the existing no-env log/error emission
  pattern. Help and version short-circuits remain exit `0`. Root read-only
  admission is never used for orphan mode and root never constructs a logger.
- `--root` with `--orphans` is a pure applicability error
  `usage.unsupported_flag` (`2`) at step 4 with a valid root value, before the
  euid gate and before any alternate root/config/DB read; parser syntax/
  duplicate errors are earlier. It is never forwarded to the helper and cannot
  produce a plan.
- After config resolution, raw host config `RootDir` MUST be empty or exactly
  `/` (aliases such as `//`, `/.`, `/./`, and `/tmp/..` are rejected); if it is
  anything else, or the adapted resolved root is not host `/` (root identity not
  `HOST`, `RootPath != "/"`, or `AllowsHostMutation != true`), fail
  `policy.root_override_denied` (`5`) with details exactly
  `{"operation":"remove","reason":"alternate_root_unsupported"}` before any
  query. `DBPath` must be absolute and clean.

### 7.2 Real mutation gates

Real (`!DryRun`) `remove --orphans` retains the existing package-mutation gates
and precedence: euid gate (step 6) -> CLI `--offline` refusal
(`offline.refused`, `3`) -> interactive stdin+stderr TTY/`--no-input`/
unattended check (`policy.unattended_unsupported`, `5`, even with `--yes` or an
empty candidate set) -> missing fixed elevation boundary check
(`elevation.unavailable`, `3`) -> config load (strict orphan config) ->
effective config/`PSCKU_OFFLINE` offline refusal (`offline.refused`, `3`) ->
host root identity policy (`policy.root_override_denied`, `5`, when applicable)
-> operand/keep validation -> snapshot/plan. `--dry-run` skips the real
mutation gates and remains available non-interactively and offline as a
read-only preview while still loading strict config; `--yes` never bypasses any
gate.

### 7.3 Confirmation and fixed helper execution

- For a real non-empty plan, pscku writes the deterministic preview to stderr
  and, unless `--yes`, prompts on stderr with default **no**; explicit `y`/`yes`
  confirms. Empty/EOF/invalid/decline fails `cancelled` (`5`) with no
  elevation, no mutation, and no logs. If stderr is nil/unavailable to the
  confirmation prompt writer, confirmation fails closed `consent.required`
  (`5`) without panic, stdin read, elevation, or logging.
- After confirmation and the immediate second snapshot/digest equality check,
  execution uses the unchanged fixed helper action `remove` with the exact
  sorted candidate names (no operands for anything else, no flags passed to
  pacman). The helper independently validates 1–256 exact installed names and
  maps to `pacman -R --color never -- <names...>`. There is no `-s`, `-n`, `-c`,
  `--nodeps`, `--dbonly`, `--noscriptlet`, or `--noconfirm`.
- Interactive mutation stdio mapping is unchanged: stdin inherits the TTY,
  stderr inherits the TTY/prompts, pacman stdout is redirected to pscku stderr,
  and pscku stdout remains reserved for data or the one JSON envelope. pacman
  and `HoldPkg` prompts (default No) are preserved and final; `--yes` cannot
  answer them. Modified backup files follow pacman default `.pacsave` behavior;
  unchanged backup files are deleted normally. pscku does not claim file-level
  outcomes it did not inspect.
- Success returns existing completed data with `orphans` (no top-level
  `plan_digest` and no `freshness`); pacman prepare/commit failures, helper
  rejection, elevation denial/cancellation, and lock-busy outcomes map through
  the existing canonical error table (`transaction.failed`, `helper.rejected`,
  `elevation.denied`/`cancelled`/`unavailable`, `environment.lock_busy`, etc.).
  No rollback or transaction atomicity is claimed; raw child exit status remains
  bounded in existing details (for example `helper_exit_code`) and never
  becomes the pscku exit code.

### 7.4 Zero-candidate no-op

For both dry-run and real invocation, a valid complete snapshot with zero
candidates returns exit `0` with success data:

- dry-run: `dry_run:true`, `requires_confirmation:false`, empty candidate
  changes, deterministic dry-run `plan_digest`, non-null per-repo `freshness`,
  and `orphans.no_op:true`;
- real: `dry_run:false`, `completed:true`, empty removed changes,
  `orphans.no_op:true`, and no top-level `plan_digest` or `freshness` (existing
  completed shape).

Applicable stale/opt-in/hold warnings may be emitted; `remove.backup_files` is
never emitted. No confirmation prompt, no stdin read, no second snapshot, no
`Elevation.Run` call, no package mutation, and no structured log writes occur.
A mismatched `--plan-digest` still fails `plan.stale` (`5`) before the success
result. Real no-op writes its exact two-line text as requested output (human
stdout) and never prompts.

## 8. Logging eligibility and events

v0.5 adds no event names, fields, sinks, rotation rules, or schema/redaction
versions. Existing [`logging-integration-v0.4.md`](logging-integration-v0.4.md)
rules apply unchanged:

- **Eligible only:** a real `remove --orphans` execution with a non-empty
  candidate set that has passed all existing gates, confirmation (or `--yes`),
  second-snapshot/digest revalidation, and elevation request construction, at
  the same boundary as ordinary real `remove` immediately around
  `Elevation.Run`.
- **Events:** exactly the existing four operational events only:
  `command.start`, `transaction.start`, `transaction.finish`, `command.finish`
  in the operational sink, with `operation:"remove"`, `backend:"pacman"` on
  `transaction.*`, and `target_count` equal to the exact final helper operand
  count (not protected, not operand count, not zero for a non-empty executed
  plan). `target_names` remains nil/omitted; no candidate, protected, keep, or
  package names are logged. No new schema fields or schema version are added.
- **Ineligible and zero-write/no-event:** help/version; usage/applicability/
  conflict/operand errors; euid-0 refusals (including dry-run); `--dry-run`;
  offline/root/TTY/`--no-input` refusals; config/snapshot/keep lookup errors;
  plan-digest mismatch/revalidation drift/stale plans or revalidation
  cancellation; declined/cancelled confirmations; missing elevation/helper
  rejection before boundary; zero-candidate no-op; any excluded/refused
  packages or no-op plans; logging sink/lock/factory failures (non-fatal, never
  logged recursively). Ineligible invocations MUST NOT create the logs
  directory, state-root components, log files, or lock files and MUST NOT call
  the logger factory.
- **Post-boundary:** once start events are emitted after the boundary, both
  finish events are emitted exactly once with `result`/`error_code` mapping
  from the existing outcome mapping (`success`, `failure`, `cancelled`),
  duration measured around the actual elevation call only, and
  `transaction.finish` `exit_code` per the v0.4 rules. Post-boundary helper
  failures/cancellations emit the finish events once each with existing
  `result`/`error_code`/`exit_code` mapping. Logging failures never change exit
  status, output, prompts, digest, revalidation, or mutation results.

## 9. Exit statuses, error codes, and details

All failures use existing canonical error codes and the `pscku.output.v1`
failure envelope (`ok:false`, `data:null`, `error.code/message/details`,
`warnings` as applicable). No new canonical error code is introduced.
Human errors keep the existing concise stderr format. `details` are bounded and
never contain raw config/env/child output or secrets. Environment-free euid-0
emission performs no environment lookup.

| Code | Exit | Trigger in `remove --orphans` | `details` |
| --- | --- | --- | --- |
| `usage.unknown_flag` | `2` | `--recursive`, `--no-save`, or any unknown option (including after `--orphans`; all commands). | Existing `{"option":"<option>","argument_index":<n>}`; never echoes `=value`. Hints may note deferred support. |
| `usage.unsupported_flag` | `2` | `--orphans` on non-`remove`; `--include-foreign`/`--include-optional`/`--keep` on non-`remove`; `--root` with `--orphans`; valid `--source auto|official` on mutations; any other known inapplicable option. On `remove` without `--orphans`, step 5 missing-argument failure takes precedence. | Existing `{"command":"<canonical>","option":"<option>","argument_index":<n>}`. `--root`+`--orphans` uses command `"remove"`, option `"--root"`; `--source auto|official` uses command and option `"--source"`. |
| `usage.missing_argument` | `2` | Option missing a value (including `--source` with no value and separate-form `--keep` value beginning with `-`); on `remove` without `--orphans`, `--include-foreign`/`--include-optional`/`--keep` missing required `--orphans` (earliest offending option). | Missing value: existing `{"option","argument_index"}`. Required `--orphans`: `{"command":"remove","option":"<earliest offending>","missing":"--orphans","argument_index":<n>}`. |
| `usage.conflict` | `2` | Repeated single-occurrence option (including `--orphans`, opt-ins, `--dry-run`, `--yes`, `--plan-digest`, `--root`) or existing conflict pair. | Existing conflict details; `--keep` repeats are allowed with duplicate values deduplicated only after each validates. |
| `usage.invalid_argument` | `2` | Boolean `=value`; invalid option value; empty/control-containing `--keep` value (empty/NUL/ASCII C0/DEL at parser option validation; Unicode Cc/Cf controls/invalid UTF-8 at step 9); any operand with `--orphans`; unknown/invalid `--source` enum value; keep raw caps exceeded (>1024 raw occurrences, >64 KiB raw value bytes before dedup, or >256 distinct after dedup). | Existing value details. Orphan operand: `{"command":"remove","option":"--orphans","argument_index":<first operand 1-based index>}`. Keep bound: `{"option":"--keep","reason":"too_many_values"|"value_bytes_exceeded"}` (`too_many_values` for raw occurrence or distinct count; `value_bytes_exceeded` for raw byte sum). |
| `usage.invalid_target` | `2` | Malformed `--keep` value not matching exact installed package-name grammar (leading `-`/`.`, slash, constraint/group/repo chars, bad chars, oversize 1–255 bytes). Separate-form value beginning with `-` is `usage.missing_argument`. | `{"option":"--keep","value_index":<1-based keep occurrence>}`. |
| `package.not_found` | `4` | One or more distinct `--keep` values are not installed in the validated local snapshot. | `{"operation":"remove","targets":["<sorted missing keep names>"]}`. |
| `policy.source_unsupported` | `5` | Existing pre-config source/kind exceptions: `--source external|aur`, `--kind pacman-repo`. | Existing baseline source/kind details. |
| `policy.root_execution_denied` | `5` | Any executed `remove --orphans` (including `--dry-run`, no-op, or post-syntax operand cases) with euid `0`. | Exactly `{"command":"remove"}`. Environment-free emission; before env/path/config/runner/prompt/stdin. |
| `policy.root_override_denied` | `5` | After config resolution: raw host config `RootDir` not empty or exactly `/` (aliases rejected), or adapted resolved root not host `/` (root identity not `HOST`, `RootPath != "/"`, or `AllowsHostMutation != true`); alternate/root override unsupported. | Exactly `{"operation":"remove","reason":"alternate_root_unsupported"}` before any query; `DBPath` absolute and clean. |
| `policy.unattended_unsupported` | `5` | Real (`!DryRun`) `remove --orphans` without interactive stdin+stderr TTYs, with `--no-input`, or unattended, even with `--yes` or empty candidates. | Existing TTY-mapped `{"reason":"<bounded reason string>"}`. |
| `offline.refused` | `3` | Real `remove --orphans` with CLI `--offline` (pre-config) or effective config/`PSCKU_OFFLINE` offline (post-config). | Existing pre-config `{"option":"--offline","offline":true}` or post-config `{"operation":"remove","offline":true}`. |
| `elevation.unavailable` | `3` | Real invocation missing fixed elevation boundary/helper capability (existing pre-config gate), or execution-time elevator unavailable. | Existing elevation details (bounded; no secrets). |
| `config.*` | `3` | pscku config/profile load failures; host pacman config load failure (missing/unreadable file or loader I/O error -> `config.unreadable` reason `pacman_config_unreadable`; strict parse/validation failures -> `config.syntax`); fail-closed with no fabricated fallback config. | Existing config error details; never raw content/env. |
| `config.syntax` | `3` | Strict orphan pacman config (`pacmanconf.StrictSyntaxError` and bare/joined `ErrStrictSyntax` sentinels, with `HoldPkg` patterns sorted before compile): unmatched `Include` globs, duplicate repository section names, non-absolute explicit `DBPath`, empty/missing `Architecture` (no host fallback), invalid/unsupported/over-limit `HoldPkg` patterns (64 patterns, 256 pattern bytes, 4096 total pattern bytes). | Bounded reason and closed allowlisted `field` detail (`config`, `include`, `repositories`, `db_path`, `architecture`, `HoldPkg`; unsafe/overlong omitted); `pacman_config_syntax` or HoldPkg reasons; never raw content/env; joined non-strict errors remain `config.unreadable`. |
| `config.unreadable` | `3` | Missing/unreadable host pacman config file or loader I/O error (including nil loader/config). | Existing config error details with reason `pacman_config_unreadable`; no synthetic defaults. |
| `environment.missing_tool` | `3` | Missing fixed `/usr/bin/pacman` binary or missing/nil injected runner. | Bounded missing-tool reason; no raw path/env/child output. |
| `environment.permission` | `3` | Preflight `EACCES`/`EPERM` on required local/sync DB path. | `{"operation":"remove","reason":"orphan_preflight_permission"}`. |
| `source.unavailable` | `3` | `-Qii` failure (`local_db_unavailable`); `-Slq` failure (`sync_db_unavailable`); missing/unsafe local dir (`local_db_unavailable`); missing/malformed/unsafe ALPM marker (`local_db_version_invalid`); unsupported valid ALPM marker/DB version (`local_db_unavailable`); missing sync dir or missing configured repo DB (`sync_repository_missing`); symlink/non-regular/empty sync DB or configured repos empty/invalid sync output (`sync_db_unavailable`); zero configured repositories (`sync_repository_missing`). | Existing bounded shape `{"operation":"remove","reason":"local_db_unavailable"|"sync_db_unavailable"|"local_db_version_invalid"|"sync_repository_missing"}` per Section 4.5. |
| `policy.refused` | `5` | Invalid/unparseable installed metadata or unsupported dependency/version/provider matching; clean-stderr malformed `-Qii`/`-Slq` output; self-dependency; malformed relation/version/provides/self-edge; unknown `%REASON%`; dependency-preservation invariant failure; derived/output graph cap exceeded; candidate/helper target limit exceeded. | `{"operation":"remove","reason":"installed_metadata_invalid"|"installed_reason_unknown"|"dependency_preservation_failed"|"graph_limit_exceeded"|"target_limit_exceeded"}`. All blockers yield no executable nodes/plan; target caps fail before dry-run success, confirmation, elevation, or logs. |
| `plan.stale` | `5` | Supplied `--plan-digest` mismatch (dry-run/real/no-op, `plan_digest_mismatch`); second snapshot acquisition/validation failure (`revalidation_failed`); or second-snapshot drift (`plan_context_drift`). | Existing stale shape `{"operation":"remove","expected_plan_digest":"<expected>","actual_plan_digest":"<actual when available>","reason":"plan_digest_mismatch"|"plan_context_drift"|"revalidation_failed"}` (optional bounded `diagnostics` for revalidation failure). No elevation/logs. |
| `cancelled` | `5` | Confirmation decline/empty/EOF/invalid input; user/elevation cancellation; context cancellation at gates/snapshot/prompt/revalidation/execution, including cancellation rechecked after the first and second plans. | Existing bounded tty/elevation cancellation details. No mutation/elevation/side effects on pre-elevation cancellation; revalidation cancellation performs no elevation/logging. |
| `state.unresolved_operation` | `5` | Existing unresolved pscku operation state check blocks a new mutation. | Existing details; unchanged semantics. |
| `helper.rejected` / `elevation.denied` / `transaction.failed` / `environment.lock_busy` | `5`/`5`/`1`/`3` | Existing fixed helper/elevation/pacman failure mapping after the execution boundary. | Existing bounded details; raw child exit status only in existing `helper_exit_code` field, never as pscku exit status. |
| `runtime.error` / `io.error` | `1` | Defensive unclassified internal snapshot/planner failure or bounded I/O failure not mapped above. | Existing bounded runtime/io details; never raw content/env/child output. |

Precedence examples (deterministic):

- euid-0 `pscku remove --orphans --root /tmp` -> `usage.unsupported_flag` (`2`,
  step 4) with command `"remove"`, option `"--root"`; euid-0
  `pscku remove --orphans --dry-run` -> `policy.root_execution_denied` (`5`);
  euid-0 `pscku remove --orphans extra` -> `policy.root_execution_denied` (`5`).
- non-root `pscku remove --keep foo` (no `--orphans`) ->
  `usage.missing_argument` (`2`) at step 5; non-root
  `pscku remove --orphans extra --dry-run` -> `usage.invalid_argument` (`2`)
  at step 9 after strict config loading; real non-TTY
  `pscku remove --orphans extra` -> `policy.unattended_unsupported` (`5`)
  at step 7.
- non-root `pscku remove --orphans --keep missing --dry-run` ->
  `package.not_found` (`4`) after snapshot/keep validation; with invalid
  strict config it fails `config.syntax` (`3`) first at step 8 (missing/
  unreadable host config or loader I/O failure fails `config.unreadable`, `3`).
- non-root `pscku remove --orphans --plan-digest <wrong> --dry-run` ->
  `plan.stale` (`5`, `plan_digest_mismatch`) at step 11 before prompt, second
  snapshot, elevation, or logs.
- zero configured repositories -> `source.unavailable` (`3`,
  `sync_repository_missing`) before planning; host config raw `RootDir` not empty or exactly `/` (aliases rejected) or
  adapted root not host `/` -> `policy.root_override_denied` (`5`,
  `alternate_root_unsupported`) before any query.
- `pscku remove --orphans --recursive` -> `usage.unknown_flag` (`2`) always.

## 10. Compatibility, limitations, and superseded statements

### 10.1 Compatibility

- Additive v0.5 surface on existing `remove`: ordinary `remove <pkg>...`,
  `install`, `upgrade`, all other commands, config schema, helper grammar,
  source registry, cache/AUR/offline behavior, ordinary parser/config behavior
  (`pacmanconf.Load`, planner `path.Match`), v0.4 logs/lifecycle, and logging
  schema/version/events are unchanged. Ordinary remove canonical JSON and
  digests remain byte-identical; append any new `omitempty` fields at the end
  of existing structures. `remove --orphans` uses canonical command `remove`
  everywhere (`command`, data `operation`, logging `operation`, help topic),
  with the additive `orphans` object distinguishing the mode.
- No new canonical error code, config key, environment variable, state file,
  cache file, helper action, pacman flag, log field, logging schema version, or
  top-level command/group is added. Warning codes `remove.*` are additive
  warning identifiers (existing `metadata.stale` reused).
- Strict orphan config is additive `pacmanconf.LoadStrict`; existing
  `pacmanconf.Load` behavior and tests remain unchanged. No environment-variable
  or CLI config path seam is added. Host config resolution uses
  `pacmanconf.LoadStrict("/etc/pacman.conf")` or the existing configured fixed
  host path seam through the app-injected loader. Tests MUST NOT add a
  production config-path override seam.
- `--keep` is per-invocation only; pscku does not persist a requested/keep
  manifest, rewrite `%REASON%`, or offer `pacman -D --asexplicit` automation in
  v0.5. Durable requested-set storage is a future feature, not a v0.5 gap.
  Users must still manage permanent explicit status separately.
- `--include-foreign` is not AUR detection; "foreign" means literal name absent
  from configured sync DBs (manual installs, local builds, dropped packages,
  custom repos included).
- `--recursive` and `--no-save` remain rejected unknown flags in v0.5. No
  recursive helper expansion, no `-Rns`, no `--nosave`, no `--noconfirm`, and no
  arbitrary pacman flags are provided; they remain deferred.

### 10.2 Limitations and explicit non-goals

- Snapshot/preview is advisory and unprivileged; it cannot prove filesystem
  permissions, scriptlets/hooks, `.pacsave` per-file outcomes, or pacman's
  final prepared list. pacman's prepare/commit checks, HoldPkg prompt, lock,
  and signature/policy remain final authority. No rollback/atomicity is claimed.
- Sync DBs are never refreshed for orphan detection; freshness is inferred from
  existing sync-DB file mtimes only, with no refresh, no network metadata, and
  no guarantee that mtime reflects actual repository state. Stale or missing
  sync DBs can misclassify native/foreign packages. Missing/invalid snapshot
  inputs fail closed; missing/invalid mtime or clock-rollback stale data is
  warned (rollback keeps `fetched_at`, sets `age_seconds:null, stale:true`),
  never silently treated as fresh or refreshed.
- Orphan detection runs strict config, read-only preflight over local/sync DB
  files (validating paths/marker/DB files and reading sync-DB mtimes only), and
  the fixed read-only `pacman -Qii --color never` then `pacman -Slq --color
  never` queries through the runner; it never parses `desc` files directly,
  uses plain `pacman -Q`, takes pacman's `db.lck`, or orchestrates a root
  transaction. A concurrent package change can invalidate a preview; the
  immediate second snapshot before elevation detects drift as `plan.stale`, and
  pacman remains final authority if it changes after revalidation.
- Candidate limits (256 distinct names/64 KiB, and related target/derived caps)
  fail closed rather than truncating; derived/output caps fail
  `policy.refused` reason `graph_limit_exceeded`, and hosts with larger orphan
  sets require explicit ordinary removals in batches.
- Future pacman DB compatibility: unsupported ALPM marker/pacman DB versions
  fail closed as `local_db_unavailable`; supporting future pacman database
  formats requires a later contract update.
- The general orphan policy differs intentionally from `pacman -Qdt`: it uses a
  protected-root closure (keeps foreign and optional references by default,
  includes cascade/cycle candidates, protects explicit/keep/hold roots) and
  never uses the `pacman -Qdtq | pacman -Rns -` pipeline. Optional protection
  can require a later cleanup pass after removing an optional owner; this is
  deliberate fail-safe behavior.
- No new durable logging, telemetry, diagnostics bundle, crash upload, desktop
  notification, password/askpass, GUI, or root read-only orphan access is
  introduced. Root/euid-0 orphan execution is always refused.
- Test/environment scope: the default test suite is hermetic and does not
  require a native arm64 runtime run, real pacman transaction, or live-host
  run; any arm64 cross-build or live verification is recorded only if actually
  run. Built-binary E2E is limited to help/version, pure usage/grammar errors,
  and refusals that require no host config access. Success and orphan journeys
  (including exact `-Qii`/`-Slq` fake-runner vectors) run in-process at the app
  E2E layer with injected config loader, runner, elevation, logger, euid, and
  clock; no production config path seam is added for tests. Test package
  ownership follows the fixed v0.5 layout: `internal/orphan`,
  `internal/orphanacq`, `internal/pacparse`, `internal/pacman`,
  `internal/plannerbridge`, `internal/cliargs`, `internal/app`, and
  `internal/e2e`; `internal/orphans` MUST NOT exist and
  `internal/officialsearch` is unchanged.
- The entire contract is not claimed implemented by this document; `README.md`,
  `docs/usage.md`, and release notes define actual implementation status, and
  tests must cover the grammar, gate precedence, JSON/human/warning shapes,
  digest binding/revalidation, no-op, logging eligibility, and fail-closed
  snapshot cases above. Test commands record only observed results; no test
  results are claimed by this document.

### 10.3 Superseded statements

[`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md) is
the normative resolution record and supersedes any conflicting wording in this
document and the other v0.5 planning records. The following v1 statements are
superseded **only for v0.5 `remove --orphans`** and remain true for ordinary
`remove` unless a future contract changes them:

- [`cli-contract.md`](cli-contract.md) §3.4/§4.2/§13/§14.2: `--include-foreign`
  and `--include-optional` are no longer universally unknown/deferred; they are
  known orphan-only opt-ins requiring `--orphans`. `--recursive` and
  `--no-save` remain unknown/deferred unchanged.
- [`cli-contract.md`](cli-contract.md) §3.4/§4.1: `remove --orphans --root` is
  explicitly unsupported at applicability (`usage.unsupported_flag`, `2`)
  rather than reachable as a dry-run alternate-root mode; ordinary
  `remove --dry-run --root` remains unchanged. Host config `RootDir` or adapted
  root not `/` fails `policy.root_override_denied` (`5`, reason
  `alternate_root_unsupported`).
- [`cli-contract.md`](cli-contract.md) §6.7: euid-0 refusal covers every
  executed `remove --orphans` including `--dry-run` (with details exactly
  `{"command":"remove"}` and environment-free emission), beyond the baseline
  dry-run root read-only admission for ordinary remove/install/upgrade.
- [`security-model.md`](security-model.md): prior euid-0 dry-run read-only
  admission and `--root` wording is superseded for `remove --orphans` only:
  every executed orphan invocation including dry-run refuses euid 0 with
  `policy.root_execution_denied`; `--root` with `--orphans` is
  `usage.unsupported_flag`; alternate/host root config is
  `policy.root_override_denied`. Ordinary commands keep prior rules.
- [`cli-contract.md`](cli-contract.md) §12.3 remove dry-run illustration: an
  orphan-mode dry-run adds `orphans` data and orphan warnings as specified in
  Section 5; completed orphan data has no top-level `plan_digest` or
  `freshness`; ordinary remove JSON remains as illustrated.
