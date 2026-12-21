# pscku v0.5 orphan-removal CLI/UX contract

**Status:** Normative CLI/UX contract for pscku v0.5. It adds the protected-root
orphan cleanup mode `remove --orphans` to the existing `remove` command. It does
not add a top-level command or group, helper action, config key, environment
variable, log field, log schema version, or state format. Ordinary
`remove <pkg>...` behavior is unchanged. The planning research that motivates
the policy is
[`../research/remove-orphans.md`](../research/remove-orphans.md); this document
is normative for the v0.5 CLI surface where that research describes proposals.
The baseline CLI contract is [`cli-contract.md`](cli-contract.md), the security
boundary is [`security-model.md`](security-model.md), v0.4 logging behavior is
[`logging-integration-v0.4.md`](logging-integration-v0.4.md), the v0.4 log
lifecycle/event catalog is [`logs-cli-v0.4.md`](logs-cli-v0.4.md), and the
planner contract is [`transaction-planner.md`](transaction-planner.md).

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
     `remove`.
   - `--include-foreign` and `--include-optional` are flags that are valid only
     with `--orphans`; they are opt-ins and require `--orphans`.
   - `--keep <pkg>` is repeatable, valid only with `--orphans`, and names exact
     installed package names to protect as roots. Duplicates are deduplicated.
     A missing/uninstalled keep name fails `package.not_found` (exit `4`).
   - `--recursive` and `--no-save` remain unknown options: `usage.unknown_flag`
     (exit `2`).
4. **Fail-closed root and alternate root.**
   - Every executed `remove --orphans` invocation, including `--dry-run`,
     refuses euid `0` with `policy.root_execution_denied` (exit `5`) before
     environment lookup, path resolution/stat, config load, runner/pacman call,
     prompt, or stdin access. Help/version short-circuits remain exit `0`.
   - `--root` combined with `--orphans` is rejected at applicability as
     `usage.unsupported_flag` (exit `2`) and never reads the alternate DB or
     config. This applies with or without `--dry-run`.
5. **Dry-run and real execution.** `--dry-run` is read-only: no prompt, no
   elevation, no logging, no package/config/pscku-state mutation, and no sync-DB
   refresh. Real execution retains the existing package-mutation pre-config
   gates: interactive stdin+stderr TTYs are required and `--no-input`/non-TTY
   fails `policy.unattended_unsupported` (exit `5`) even with `--yes` or an empty
   candidate set; real offline execution fails `offline.refused` (exit `3`).
   `--yes` only skips pscku's own confirmation and never pacman prompts.
6. **No-op is success.** A complete, valid snapshot with zero candidates is a
   successful no-op for both dry-run and real execution, with no prompt, no
   elevation call, and no structured log writes. It still reports a
   deterministic `plan_digest`; a supplied `--plan-digest` that does not match
   still fails `plan.stale` (exit `5`).

**Supersession.** For v0.5 `remove --orphans` only, this contract supersedes the
v1 statements in [`cli-contract.md`](cli-contract.md) Sections 3.4, 4.2, 13, and
14.2 that deferred all `--include-foreign`/`--include-optional` behavior and
that listed those options as unknown on every command. Those options are now
recognized mode opt-ins for `remove --orphans`; on other commands they are
known-but-inapplicable (`usage.unsupported_flag`), and on ordinary `remove`
without `--orphans` they are missing the required `--orphans` option
(`usage.missing_argument`). `--recursive` and `--no-save` remain unknown
options (`usage.unknown_flag`). Ordinary `remove <pkg>...` retains all v1
behavior, including `--root` read-only dry-run support and the existing digest,
confirmation, and error semantics.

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
- The orphan form takes **no operands**. Any operand, including after `--`, is
  `usage.invalid_argument` (exit `2`). `--` ends option parsing but does not make
  an operand legal.
- `--orphans` is a boolean flag and takes no value (`--orphans=true` is
  `usage.invalid_argument`, exit `2`).
- `--include-foreign` and `--include-optional` are boolean flags taking no
  value. `--keep` takes a value as `--keep <pkg>` or `--keep=<pkg>`.
- Commands and options are exact lowercase ASCII with no aliases or
  abbreviations. Unknown commands/options are errors, never ignored.
- Options may appear before or after the `remove` command token and before `--`.
  Applicability is checked against the final command and, for the new options,
  the selected mode.
- `--keep` is repeatable; every other option is single-occurrence unless it was
  already repeatable (`source add` options are unrelated). Repeated occurrence
  of a single-occurrence option is `usage.conflict` (exit `2`), including
  repeated `--orphans`, `--include-foreign`, `--include-optional`, `--dry-run`,
  `--yes`, `--plan-digest`, `--root`, and common flags. Duplicates among
  `--keep` values are accepted and deduplicated, not a conflict.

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
  Help and version never load config, inspect paths, read environment overrides,
  access the package DB, or touch logs/cache/state.
- Help JSON remains `command:"help"`, data `{"topic":"remove","text":"..."}`;
  human help goes to stdout with empty stderr.

### 2.3 Validation order for `remove --orphans`

For deterministic failures, validation proceeds in this order. Steps 1–5 are
pure argv/policy checks and occur before the euid-0 gate; steps 6 onward occur
only for an executed invocation.

1. **Pure argv syntax and command/help/version resolution:** unknown
   commands/options (including `--recursive` and `--no-save` ->
   `usage.unknown_flag`, exit `2`), missing option values, invalid option value
   syntax, boolean `=value` (`usage.invalid_argument`), and help/version
   short-circuits (exit `0`). No environment/path/config access.
2. **Duplicate and conflict checks:** repeated single-occurrence options and
   common conflicts (`--quiet`+`--verbose`, `--no-color`+`--color=always`,
   `--config`+`--no-config`, `--profile`+`--no-config`) -> `usage.conflict`
   (exit `2`).
3. **Pre-config policy exceptions:** the existing `remove` mutation exceptions
   are unchanged (`--source external|aur` -> `policy.source_unsupported`, exit
   `5`; `--kind pacman-repo` -> `policy.source_unsupported`, exit `5`) and occur
   before config loading/operand processing as in the baseline contract.
4. **Command/mode applicability:** `--orphans` is only valid on `remove`;
   `--include-foreign`, `--include-optional`, and `--keep` are only valid on
   `remove`; `--root` is rejected when combined with `--orphans`; all other
   known inapplicable flags keep their existing behavior. Failures are
   `usage.unsupported_flag` (exit `2`) with existing
   `{"command","option","argument_index"}` details. `--orphans` + `--root`
   always fails here, before the euid-0 gate and without loading any config or
   accessing any alternate DB.
5. **Option dependencies:** on `remove` without `--orphans`,
   `--include-foreign`, `--include-optional`, and `--keep` require `--orphans`;
   failure is `usage.missing_argument` (exit `2`) for the earliest of those
   options in argv with details
   `{"command":"remove","option":"<option>","missing":"--orphans","argument_index":<1-based>}`.
6. **euid-0 gate:** every executed `remove --orphans` invocation, including
   `--dry-run`, with or without operands and with any candidate count, fails
   `policy.root_execution_denied` (exit `5`) with exactly
   `{"command":"remove"}` before environment lookup, path resolution/stat,
   config load, runner/pacman invocation, prompt, or stdin read. Usage and
   applicability errors in steps 1–5 precede this gate; help/version steps
   already returned exit `0`.
7. **Pre-config real package-mutation gates (real only, before config load and
   before operand validation):** in existing order: CLI `--offline` refusal
   (`offline.refused`, exit `3`), unattended/non-TTY/`--no-input` refusal
   (`policy.unattended_unsupported`, exit `5`), and missing fixed elevation
   boundary (`elevation.unavailable`, exit `3`). These are unchanged from the
   baseline contract and run even with `--yes` or a zero-candidate set; they are
   not prompts, elevation calls, or log events. `--root` + `--orphans` never
   reaches this step (step 4 already rejected it). `--dry-run` skips these gates.
8. **Operand/argument validation:**
   - Any operand with `--orphans` -> `usage.invalid_argument` (exit `2`),
     details `{"command":"remove","option":"--orphans","argument_index":<first
     operand 1-based argv index>}`.
   - `--keep` values are validated as exact installed package names using the
     baseline package-name grammar (1–255 bytes,
     `^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$`, no repository qualifier,
     version constraint, group, path, leading `-`/`.`, or bare `-`). A separate-form
     value whose next token begins with `-` follows existing parser missing-value
     behavior (`usage.missing_argument`); `--keep=<value>` with a malformed value is
     `usage.invalid_target` (exit `2`) with details
     `{"option":"--keep","value_index":<1-based keep occurrence>}`. Empty
     `--keep=` and control characters follow existing option-value
     `usage.invalid_argument` behavior.
   - Keep bounds apply after deduplication: at most 256 distinct keep names and
     at most 64 KiB total keep-name bytes. Exceeding either bound is
     `usage.invalid_argument` (exit `2`) with details
     `{"option":"--keep","reason":"too_many_values"|"value_bytes_exceeded"}`.
   - For real (`!DryRun`) invocations, the pre-config package-mutation gates
     (step 7) already ran before config loading and this validation. Therefore a
     real non-TTY `remove --orphans` with an operand reports
     `policy.unattended_unsupported` (`5`), while an euid-0 invocation reports
     `policy.root_execution_denied` (`5`); dry-run reaches this step after
     config loading.
9. **Config/environment loading:** pscku config/profile selection and strict
   loading (`3` on failure). Immediately after config loading, real mutations
   check effective config/`PSCKU_OFFLINE` offline mode and fail
   `offline.refused` (`3`). `--root` is never present in orphan mode, so no
   alternate-root path is read. `--no-config` disables pscku config/profile/
   registry discovery only; the resolved host pacman configuration, local DB,
   sync DBs, and `HoldPkg` are still required for orphan planning.
10. **Read-only orphan snapshot and plan:** resolve host pacman config,
    `HoldPkg`, configured sync DBs, and local DB; validate keep names are
    installed (`package.not_found`, `4` for missing keep names); compute
    candidates/protected and the deterministic plan digest. Fail-closed errors
    in Section 9 stop before any plan output, prompt, elevation, or log write.
11. **Plan-digest comparison:** if `--plan-digest` was supplied, compare its
    exact value to the computed digest. Mismatch fails `plan.stale` (exit `5`)
    with existing stale-plan details, including for dry-run and no-op.
12. **Dry-run return / real confirmation and revalidation:** dry-run returns
    success with JSON/human preview and warnings. Real no-op returns success
    without prompt/elevation/logs. Real non-empty plan prints the deterministic
    preview to stderr, prompts unless `--yes`, and then performs the immediate
    second full snapshot/plan and digest revalidation before elevation
    (Section 6.2); drift fails `plan.stale` (`5`) with no elevation/logs.
13. **Execution and completion:** existing fixed helper action `remove` with the
    exact sorted candidate names, existing logging events after the execution
    boundary, and existing failure/success mapping.

## 3. Options, applicability, and placement

### 3.1 New options

| Option | Arity | Commands/modes | Behavior |
| --- | --- | --- | --- |
| `--orphans` | flag | `remove` only; selects orphan mode | No operands. Any operand is `usage.invalid_argument` (`2`). Single-occurrence; repeat is `usage.conflict` (`2`). Protects explicit, keep, hold, and (by default) foreign and optional roots; candidates are dependency-reason packages outside the protected closure. |
| `--include-foreign` | flag | `remove --orphans` only | Opt-in disabling foreign-root protection: a literal name absent from configured sync DBs is no longer protected solely for being foreign. Requires `--orphans` (`usage.missing_argument` on ordinary `remove`; `usage.unsupported_flag` elsewhere). Emits warning `remove.include_foreign` and human opt-in warning. |
| `--include-optional` | flag | `remove --orphans` only | Opt-in disabling optional-reference protection: packages matching installed `optdepends` are no longer protected solely for being optional references. Requires `--orphans`. Emits warning `remove.include_optional` and human opt-in warning. |
| `--keep <pkg>` | value, repeatable | `remove --orphans` only | Exact installed package name(s) added as protected roots, regardless of installed reason. Missing/uninstalled name is `package.not_found` (`4`); malformed name is `usage.invalid_target` (`2`); duplicates deduplicated; bounded to 256 distinct names and 64 KiB total name bytes (`usage.invalid_argument`, `2`). Requires `--orphans`. Never rewrites pacman `%REASON%` or durable state. |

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
  `sha256:<64 lowercase hex>`. Mismatch/drift fails `plan.stale` (`5`), even for
  a zero-candidate no-op.
- `--config`, `--no-config`, `--profile`: allowed as for ordinary `remove`
  (pscku config only). `--no-config` does not skip host pacman config, `HoldPkg`,
  local DB, or sync DB resolution; those are required for orphan planning.
- `--offline`: allowed with `--dry-run` as a no-op for network (orphan planning
  already performs no network and never refreshes); real orphan execution with
  CLI `--offline` or effective offline config fails `offline.refused` (`3`) at
  the existing gates.
- `--root`: **rejected** with `--orphans` as `usage.unsupported_flag` (`2`),
  before the euid gate and before any config/alternate-DB read. Never forwards
  to helper. Ordinary `remove --dry-run --root` remains unchanged.
- `--source`: unchanged from baseline `remove` mutation rules:
  `--source external|aur` is the existing pre-config `policy.source_unsupported`
  (`5`); other `--source` values are `usage.unsupported_flag` (`2`). It never
  selects an alternate orphan data source.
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
| `--orphans` with any operand | `usage.invalid_argument` (`2`) after the euid/pre-config ordering in Section 2.3 |
| `--root` with `--orphans` (any command/mode) | `usage.unsupported_flag` (`2`) before euid/config/alternate DB access |
| `--include-foreign`/`--include-optional`/`--keep` on non-`remove` command | `usage.unsupported_flag` (`2`) |
| `--include-foreign`/`--include-optional`/`--keep` on `remove` without `--orphans` | `usage.missing_argument` (`2`), `missing:"--orphans"` |
| `--include-foreign`/`--include-optional` repeated, or repeated non-repeatable option | `usage.conflict` (`2`) |
| `--keep` repeated with duplicate values | allowed; deduplicated |
| `--recursive` / `--no-save` | `usage.unknown_flag` (`2`) |
| boolean option with `=value` (for example `--orphans=true`; `--keep` has a value so empty `--keep=` is `usage.invalid_argument`) | `usage.invalid_argument` (`2`) |
| unknown option (for example `--bogus`) | `usage.unknown_flag` (`2`); never echoes `=value` |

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

- `L`: every installed package from the resolved local pacman DB, including
  exact name, version, install reason (`explicit`, `dependency`, or
  `unknown`), `depends`, `optdepends`, and `provides`. The snapshot MUST be read
  from local DB metadata; the CLI MUST NOT rely on `pacman -Q` reason output
  that reports `unknown` for all packages.
- `S`: the set of literal package names present in every configured sync DB
  (repository order from resolved pacman configuration). Sync DB metadata is
  read read-only; no refresh is run.
- `HoldPkg`: resolved host pacman `HoldPkg` glob patterns (including includes);
  never hardcoded.
- Policy: `include_foreign`, `include_optional`, and the deduplicated sorted
  `--keep` set. There is no persisted pscku keep/requested set in v0.5.

Protected roots `K` include every installed package that:

- has explicit reason (`%REASON%` missing or `0`) -> reason token `explicit`;
- is listed in `--keep` -> reason token `keep`;
- matches any resolved `HoldPkg` pattern (POSIX `fnmatch` against the package
  name) -> reason token `hold`;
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

**Fail-closed snapshot validation.** Missing/unreadable local DB or a configured
sync DB, unparseable/corrupt installed metadata, unknown `%REASON%` values,
unsupported dependency/version/provider matching, unresolvable pacman config or
`HoldPkg`, or a dependency-preservation invariant violation fail closed before
any plan is returned (Section 9). Unknown reason is never treated as
dependency and never silently protected with a successful plan.

### 4.2 Candidate classification and provenance

For every candidate, classification is deterministic with precedence:

1. `cycle`: member of a strongly connected component of the required-dependency
   graph restricted to candidates with size > 1, or a candidate with a
   self-required edge (malformed metadata); otherwise
2. `seed`: `required_by` is empty (no installed package requires it via
   `depends`); otherwise
3. `cascade`: required only by other candidates and not in a cycle.

`required_by` for a candidate is the sorted list of installed package names
whose `depends` match it (literal or valid `provides`; all satisfiers count;
self-match included if malformed metadata exists). By construction these are
candidates. `optional_of` is the sorted list of all installed package names
(candidate or protected) whose `optdepends` match it. `foreign` is true iff its
literal name is absent from `S`; `optional` is true iff `optional_of` is
non-empty. Candidate `reason` is always `"dependency"` in a valid plan.

For a protected (non-candidate) package, `reasons` is the sorted unique subset
of `explicit`, `keep`, `hold`, `foreign`, `optional`, `required_by` that
applies: the first five only when the corresponding root condition holds in the
effective policy (for example `foreign`/`optional` only when the opt-in is off),
and `required_by` when the package is reachable from a protected root through
one or more required edges (including if it is also a root). Protected
`required_by` is the sorted list of non-candidate installed package names that
require it through `depends`; protected `optional_of` is the sorted list of all
installed package names whose `optdepends` match it.

### 4.3 Bounds and safety limits

- Keep inputs: at most 256 distinct names and 64 KiB total name bytes.
- Candidate execution targets must fit the unchanged helper/CLI operand limits:
  at most 256 distinct names and 64 KiB total name bytes. A larger candidate set
  fails closed in both dry-run and real mode with `policy.refused` (`5`),
  details `{"operation":"remove","reason":"target_limit_exceeded"}`; candidate
  lists are never truncated.
- Candidate names are unique and sorted bytewise; exact helper names are passed
  once each, no shell, no `--` ambiguity, no `-` stdin target, no `-s`/`-c`
  expansion.

## 5. Output contracts

### 5.1 JSON envelope and additive `orphans` object

Envelope rules are unchanged (`pscku.output.v1`, one object on stdout for
`--json`, `ok`, `command:"remove"`, `data`, `error`, `warnings`). On success
`data` is the existing dry-run or completed mutation object with all existing
fields preserved: `dry_run`, `operation:"remove"`, `plan_digest`,
`requires_confirmation`, `requires_review`, `changes`, `manual_effect_flags`,
and dry-run `freshness`; completed additionally preserves `completed:true` and
`changes.installed/upgraded/removed`. For orphan mode, `changes.remove` or
`changes.removed` contains the sorted candidates as existing
`PackageChange`/completed package entries with `source:null` and
`action:"remove"` (dry-run only). `manual_effect_flags` remains the fixed
existing array `["hooks","scriptlets",".pacnew","reboot"]`. For ordinary
`remove`, the additive `orphans` field is absent.

Orphan mode adds one additive field `orphans` to both dry-run and completed
`data`:

```json
{
  "include_foreign": false,
  "include_optional": false,
  "keep": ["pkgname"],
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
| protected `reasons` | array of strings | Sorted unique subset of `explicit`, `keep`, `hold`, `foreign`, `optional`, `required_by` per Section 4.2; non-null; may be empty only if no token applies (not expected for a valid closure member). |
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
  no-op; true for a non-empty candidate set). `requires_review` remains `false`.
- `plan_digest` is always present and is a deterministic canonical
  `sha256:<64 lowercase hex>` string bound to the inputs in Section 6.2; a
  no-op still has a valid deterministic digest.
- `freshness` on dry-run is non-null (existing field); for orphan mode it
  contains one entry per configured sync repository in resolved repository
  order (see Section 6.1), `[]` when no repositories are configured. Local DB
  snapshot freshness is not a cached network label. Completed data has no
  `freshness` field, preserving existing completed shape.
- Additive fields only: no existing field is renamed, removed, retyped, or
  reassigned; ordinary `remove` output is byte-semantically unchanged.

### 5.2 Deterministic human preview

Human output is line-oriented and not a stable machine API, but the preview is
deterministic for tests and user review. In non-JSON dry-run the preview is
written to stdout; in human real mode the same preview is written to stderr
before the confirmation prompt for non-empty plans. In JSON mode human
previews/prompts never go to stdout; real execution may still write the preview
and prompt to stderr while stdout receives only the final envelope. Warnings are
also emitted through the standard `warning [code]: message` stderr format and
in the JSON `warnings` array.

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

- `will remove` is omitted when `N == 0`; otherwise entries appear in candidate
  sort order, one per line.
- `protected` entries appear in protected sort order, one per line.
- `hold exclusions` lists sorted installed dependency-reason package names that
  are protected by a `HoldPkg` match (the same set behind warning
  `remove.hold_excluded`); `none` when empty.
- Each `opt-in:` line appears only when the corresponding flag is enabled.
- The `backup:` line appears for every non-empty plan regardless of candidate
  backup metadata because pscku does not inspect file-level backup state; it is
  an advisory that pacman `-R` preserves modified backup files as `.pacsave`.
  pscku never adds `-n`/`--nosave`.
- No-op preview (exact two-line text; no `will remove`, `protected`, hold, opt-in,
  or backup lines):
  ```text
  remove --orphans plan <plan_digest>
  no orphan candidates; nothing to remove
  ```
  In human mode a real no-op writes this no-op text to stdout; warnings (stale/
  opt-in/hold, if any) remain on stderr. Dry-run no-op writes it to stdout as
  requested data.

### 5.3 Warnings namespace and codes

Warnings never change `ok`, exit status, or JSON data fields. Warnings are
emitted at most once each, in this fixed order: `metadata.stale`,
`remove.include_foreign`, `remove.include_optional`, `remove.hold_excluded`,
`remove.backup_files`. Messages are fixed English bounds (no raw paths/env/child
output); names appear only in bounded data fields, not warning messages.

| Code | When emitted | Fixed message |
| --- | --- | --- |
| `metadata.stale` | Any used configured sync DB is stale, has unknown age, or its age is affected by clock rollback (Section 6.1). Existing warning code reused. | `using existing sync databases; orphan classification may be stale; refresh is never automatic` |
| `remove.include_foreign` | `--include-foreign` is present on a successful orphan plan (dry-run or completed, including no-op). | `--include-foreign allows removal of foreign packages` |
| `remove.include_optional` | `--include-optional` is present on a successful orphan plan (dry-run or completed, including no-op). | `--include-optional allows removal of optional dependencies` |
| `remove.hold_excluded` | At least one installed dependency-reason package is protected by a resolved `HoldPkg` match. | `one or more dependency packages matching HoldPkg were protected` |
| `remove.backup_files` | Any successful non-no-op orphan plan (`orphans.no_op:false`). | `modified backup files may be saved as .pacsave during removal` |

Warnings on failure envelopes: only warnings produced before the failure are
included; a failure before planning produces `[]`. Warnings never contain
package target lists or paths.

## 6. Snapshot, freshness, digest, and revalidation

### 6.1 Read-only local/sync snapshot and freshness

- Orphan planning reads the resolved local pacman DB and existing configured
  sync DBs read-only. It MUST NOT run `pacman -Sy`, any network request, any
  cache/state write, or any package-manager mutation to classify orphans. This
  is true online, offline, dry-run, and real.
- If a configured repository's sync DB is missing/unreadable/corrupt, planning
  fails closed with `source.unavailable` (`3`, reason
  `sync_db_unavailable`); pscku never guesses native/foreign. If the local DB
  is missing/unreadable, it fails closed with `source.unavailable` (`3`, reason
  `local_db_unavailable`). Invalid/unknown installed metadata fails closed as
  in Section 9. If zero repositories are configured, `S` is empty and every
  package is foreign (the default policy protects all; `--include-foreign`
  explicitly exposes them), and `freshness` is `[]`.
- For each configured repository, dry-run `freshness` uses the existing
  `DataFreshness` shape:
  `{"source":{"kind":"official","id":"<repo>"},"offline":bool,"stale":bool,
  "fetched_at":<UTC RFC 3339|null>,"revision":null,"age_seconds":<int|null>}`.
  `fetched_at`/`age_seconds` come from the existing local sync DB observation
  (or are `null` when unknown/rollback); `offline` reflects the effective
  offline mode (`--offline` or config); `stale` is true when age is at least
  24 hours, unknown, or affected by clock rollback. Any `stale:true` entry emits
  warning `metadata.stale`. Staleness never authorizes a refresh and never
  changes the candidate set by itself.
- The local DB snapshot is always read at plan/revalidation time and is bound
  into the plan digest; it is not represented as cached network freshness.
  Preview output is advisory: pacman's dependency checks, HoldPkg prompt, and
  commit remain the final authority.

### 6.2 Plan digest binding and revalidation

The orphan `plan_digest` is a deterministic SHA-256 over a canonical JSON
document (domain-separated for `remove --orphans`, so it cannot equal an
ordinary `remove` plan digest) containing at contract level:

- the full local installed snapshot used by the planner (all installed package
  names, versions, reasons, `depends`, `optdepends`, `provides`, and the local
  DB snapshot content identity; any change to these changes the digest);
- the resolved sync DB snapshot (configured repository order/names, sync DB
  content/freshness identity used for foreign classification, and package-name
  set);
- the resolved pacman configuration/root identity relevant to planning
  (`DBPath`, `CacheDir`, root identity, repository configuration, architecture)
  and the exact resolved `HoldPkg` patterns/identity;
- the effective orphan policy (`include_foreign`, `include_optional`), the
  sorted unique `keep` names, and the orphan policy/algorithm/schema version;
- the resulting plan semantics (mode, sorted candidates/protected
  classifications/provenance) as derived from the above.

The digest MUST NOT include invocation-only or presentation state that does not
change the plan: `--dry-run` vs real, `--yes`, `--offline` (unless it changes
the semantic plan; it does not), `--json`, color/verbosity/quiet, TTY/euid,
timestamps/wall-clock age, input ordering/duplicates of `--keep`, warning
formatting, or log session state. Thus a dry-run digest and a real invocation
digest for the same snapshot/policy are equal.

Revalidation rules:

1. A `--plan-digest` supplied to dry-run or real mode is compared with the
   computed first-snapshot digest. Any mismatch fails `plan.stale` (exit `5`)
   with existing-style details
   `{"operation":"remove","expected_plan_digest":"<supplied>",
   "actual_plan_digest":"<computed>","reason":"plan_digest_mismatch"}`.
   This applies to no-op plans too.
2. For a real non-empty plan, after the pscku confirmation prompt (unless
   `--yes`) and immediately before elevation, pscku takes a second full
   read-only snapshot and recomputes the orphan plan/digest. No prompt or log
   write occurs before this revalidation. If the second snapshot cannot be
   produced/validated, fail `plan.stale` (`5`) with reason
   `revalidation_failed` (including bounded diagnostics when available). If the
   second digest differs from the first, or from a supplied `--plan-digest`,
   fail `plan.stale` (`5`) with reason `plan_context_drift` (or
   `plan_digest_mismatch` for supplied-digest mismatch), including
   `expected_plan_digest` and `actual_plan_digest` when available. No elevation,
   no prompt re-run, no package mutation, and no log records occur on drift.
3. A real zero-candidate no-op performs no confirmation, no second snapshot
   requirement, no elevation call, and no logging; it still enforces the
   supplied `--plan-digest` match from rule 1. A drift after the no-op decision
   cannot cause mutation, so it is not an error; the next invocation replans.
4. A prior preview never authorizes a changed snapshot. `--yes` binds only to
   the revalidated digest of the current first+second snapshot pair.

## 7. Execution, interaction, elevation, and no-op

### 7.1 euid-0 and `--root`

- euid-0 refusal for every executed `remove --orphans` (including `--dry-run`,
  no-op, empty/invalid/extra operands after pure usage checks) occurs at step 6
  of Section 2.3 with `policy.root_execution_denied` (`5`, details
  `{"command":"remove"}`), before any environment/path/config/DB/runner/prompt/
  stdin access. Help and version short-circuits remain exit `0`. Root
  read-only admission is not used for orphan mode and root never constructs a
  logger.
- `--root` with `--orphans` is a pure applicability error
  `usage.unsupported_flag` (`2`) before the euid gate and before any alternate
  root/config/DB read; it is never forwarded to the helper and cannot produce a
  plan.

### 7.2 Real mutation gates

Real (`!DryRun`) `remove --orphans` retains the existing package-mutation
gates and precedence: euid gate -> CLI `--offline` refusal
(`offline.refused`, `3`) -> interactive stdin+stderr TTY/`--no-input`/
unattended check (`policy.unattended_unsupported`, `5`, even with `--yes` or an
empty candidate set) -> missing fixed elevation boundary check
(`elevation.unavailable`, `3`) -> config load -> effective config offline
refusal (`offline.refused`, `3`) -> operand/keep validation -> snapshot/plan.
`--dry-run` skips the real mutation gates and remains available non-interactively
and offline as a read-only preview. `--yes` never bypasses any gate.

### 7.3 Confirmation and fixed helper execution

- For a real non-empty plan, pscku writes the deterministic preview to stderr
  and, unless `--yes`, prompts on stderr with default **no**; explicit `y`/`yes`
  confirms. Empty/EOF/invalid/decline fails `cancelled` (`5`) with no
  elevation, no mutation, and no logs.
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
- Success returns existing completed data with `orphans`; pacman prepare/commit
  failures, helper rejection, elevation denial/cancellation, and lock-busy
  outcomes map through the existing canonical error table (`transaction.failed`,
  `helper.rejected`, `elevation.denied`/`cancelled`/`unavailable`,
  `environment.lock_busy`, etc.). No rollback or transaction atomicity is
  claimed; raw child exit status remains bounded in existing details (for
  example `helper_exit_code`) and never becomes the pscku exit code.

### 7.4 Zero-candidate no-op

For both dry-run and real invocation, a valid complete snapshot with zero
candidates returns exit `0` with success data (dry-run: `dry_run:true`,
`requires_confirmation:false`, empty changes, `orphans.no_op:true`; real:
`dry_run:false`, `completed:true`, empty removed changes, `orphans.no_op:true`),
the deterministic digest, and any applicable stale/opt-in/hold warnings (no
`remove.backup_files`). It performs no confirmation prompt, no stdin read, no
`Elevation.Run` call, no package mutation, and no structured log writes. A
mismatched `--plan-digest` still fails `plan.stale` (`5`) before the success
result.

## 8. Logging eligibility and events

v0.5 adds no event names, fields, sinks, rotation rules, or schema/redaction
versions. Existing [`logging-integration-v0.4.md`](logging-integration-v0.4.md)
rules apply unchanged:

- **Eligible only:** a real `remove --orphans` execution with a non-empty
  candidate set that has passed all existing gates, confirmation (or `--yes`),
  second-snapshot/digest revalidation, and elevation request construction, at
  the same boundary as ordinary real `remove` immediately around
  `Elevation.Run`.
- **Events:** `command.start`, `transaction.start`, `transaction.finish`,
  `command.finish` in the operational sink, with `operation:"remove"`,
  `backend:"pacman"` on `transaction.*`, and `target_count` equal to the exact
  number of revalidated candidate/helper target names (not protected, not
  operand count, not zero for a non-empty executed plan). `target_names` remains
  nil/omitted; no candidate, protected, keep, or package names are logged. No
  new schema fields are added.
- **Ineligible and zero-write/no-event:** help/version; usage/applicability/
  conflict/operand errors; euid-0 refusals (including dry-run); `--dry-run`;
  offline/root/TTY/`--no-input` refusals; config/snapshot/keep lookup errors;
  plan-digest mismatch/revalidation drift/stale plans; declined/cancelled
  confirmations; missing elevation/helper rejection before boundary; zero-
  candidate no-op; any excluded/refused packages or no-op plans; logging sink/
  lock/factory failures (non-fatal, never logged recursively). Ineligible
  invocations MUST NOT create the logs directory, state-root components, log
  files, or lock files and MUST NOT call the logger factory.
- Once start events are emitted after the boundary, both finish events are
  emitted exactly once with `result`/`error_code` mapping from the existing
  outcome mapping (`success`, `failure`, `cancelled`), duration measured around
  the actual elevation call only, and `transaction.finish` `exit_code` per the
  v0.4 rules. Logging failures never change exit status, output, prompts,
  digest, revalidation, or mutation results.

## 9. Exit statuses, error codes, and details

All failures use existing canonical error codes and the `pscku.output.v1`
failure envelope (`ok:false`, `data:null`, `error.code/message/details`,
`warnings` as applicable). No new canonical error code is introduced.
Human errors keep the existing concise stderr format. `details` are bounded and
never contain raw config/env/child output or secrets.

| Code | Exit | Trigger in `remove --orphans` | `details` |
| --- | --- | --- | --- |
| `usage.unknown_flag` | `2` | `--recursive`, `--no-save`, or any unknown option (including after `--orphans`). | Existing `{"option":"<sanitized>","argument_index":<n>}`. Hints may note deferred support. |
| `usage.unsupported_flag` | `2` | `--orphans` on non-`remove`; `--include-foreign`/`--include-optional`/`--keep` on non-`remove`; `--root` with `--orphans`; any other known inapplicable option. | Existing `{"command":"<canonical>","option":"<option>","argument_index":<n>}`. `--root`+`--orphans` uses command `"remove"`, option `"--root"`. |
| `usage.missing_argument` | `2` | Option missing a value; on `remove` without `--orphans`, `--include-foreign`/`--include-optional`/`--keep` missing required `--orphans`. | Missing value: existing `{"option","argument_index"}`. Required `--orphans`: `{"command":"remove","option":"<earliest offending>","missing":"--orphans","argument_index":<n>}`. |
| `usage.conflict` | `2` | Repeated single-occurrence option (including `--orphans`, opt-ins, `--dry-run`, `--yes`, `--plan-digest`, `--root`) or existing conflict pair. | Existing conflict details; `--keep` repeats are allowed. |
| `usage.invalid_argument` | `2` | Boolean `=value`; invalid option value; any operand with `--orphans`; keep count/byte bound exceeded. | Existing value details. Orphan operand: `{"command":"remove","option":"--orphans","argument_index":<first operand 1-based index>}`. Keep bound: `{"option":"--keep","reason":"too_many_values"|"value_bytes_exceeded"}`. |
| `usage.invalid_target` | `2` | Malformed `--keep` value not matching exact installed package-name grammar (including leading `-`/`.`, slash, constraint chars, bad chars, oversize). | `{"option":"--keep","value_index":<1-based keep occurrence>}`. |
| `package.not_found` | `4` | One or more distinct `--keep` values are not installed in the validated local snapshot. | `{"operation":"remove","targets":["<sorted missing keep names>"]}`. |
| `policy.root_execution_denied` | `5` | Any executed `remove --orphans` (including `--dry-run`, no-op, or post-syntax operand cases) with euid `0`. | Exactly `{"command":"remove"}`. Before env/path/config/runner/prompt/stdin. |
| `policy.unattended_unsupported` | `5` | Real (`!DryRun`) `remove --orphans` without interactive stdin+stderr TTYs, with `--no-input`, or unattended, even with `--yes` or empty candidates. | Existing TTY-mapped `{"reason":"<bounded reason string>"}`. |
| `offline.refused` | `3` | Real `remove --orphans` with CLI `--offline` (pre-config) or effective config/`PSCKU_OFFLINE` offline (post-config). | Existing pre-config `{"option":"--offline","offline":true}` or post-config `{"operation":"remove","offline":true}`. |
| `elevation.unavailable` | `3` | Real invocation missing fixed elevation boundary/helper capability (existing pre-config gate), or execution-time elevator unavailable. | Existing elevation details (bounded; no secrets). |
| `config.*` | `3` | pscku config/profile load failures; host pacman config or `HoldPkg` resolution failure (fail-closed; no fallback fabricated config). | Existing config error details. |
| `source.unavailable` | `3` | Local DB or configured sync DB missing/unreadable/corrupt snapshot source. | `{"operation":"remove","reason":"local_db_unavailable"|"sync_db_unavailable"}`. |
| `policy.refused` | `5` | Invalid/unparseable installed metadata or unsupported dependency/version/provider matching (`installed_metadata_invalid`); unknown `%REASON%` (`installed_reason_unknown`); dependency preservation invariant failure (`dependency_preservation_failed`); candidate/helper target limit exceeded (`target_limit_exceeded`). | `{"operation":"remove","reason":"installed_metadata_invalid"|"installed_reason_unknown"|"dependency_preservation_failed"|"target_limit_exceeded"}`. |
| `plan.stale` | `5` | Supplied `--plan-digest` mismatch (dry-run/real/no-op, `plan_digest_mismatch`); second snapshot failure (`revalidation_failed`); or second-snapshot drift (`plan_context_drift`). | Existing stale shape `{"operation":"remove","expected_plan_digest":"<expected>", "actual_plan_digest":"<actual when available>", "reason":"plan_digest_mismatch"|"plan_context_drift"|"revalidation_failed"}` (optional bounded `diagnostics` for revalidation failure). |
| `cancelled` | `5` | Confirmation decline/empty/EOF/invalid input; user/elevation cancellation; context cancellation at gates/snapshot/prompt. | Existing bounded tty/elevation cancellation details. No mutation/elevation on pre-elevation cancellation. |
| `state.unresolved_operation` | `5` | Existing unresolved pscku operation state check blocks a new mutation. | Existing details; unchanged semantics. |
| `helper.rejected` / `elevation.denied` / `transaction.failed` / `environment.lock_busy` | `5`/`5`/`1`/`3` | Existing fixed helper/elevation/pacman failure mapping after the execution boundary. | Existing bounded details; raw child exit status only in existing `helper_exit_code` field, never as pscku exit status. |
| `runtime.error` / `io.error` | `1` | Defensive unclassified internal snapshot/planner failure or bounded I/O failure not mapped above. | Existing bounded runtime/io details; never raw content/env/child output. |

Precedence examples (deterministic):

- euid-0 `pscku remove --orphans --root /tmp` -> `usage.unsupported_flag` (2)
  (applicability precedes gate); euid-0 `pscku remove --orphans --dry-run` ->
  `policy.root_execution_denied` (5); euid-0 `pscku remove --orphans extra` ->
  `policy.root_execution_denied` (5).
- non-root `pscku remove --keep foo` (no `--orphans`) -> `usage.missing_argument`
  (2); non-root `pscku remove --orphans extra --dry-run` -> `usage.invalid_argument`
  (2) after config loading; real non-TTY `pscku remove --orphans extra` ->
  `policy.unattended_unsupported` (5) at the pre-config gate.
- non-root `pscku remove --orphans --keep missing --dry-run` -> `package.not_found`
  (4) after snapshot/keep validation; with an invalid config it fails config
  first at step 9.
- `pscku remove --orphans --recursive` -> `usage.unknown_flag` (2) always.

## 10. Compatibility, limitations, and superseded statements

### 10.1 Compatibility

- Additive v0.5 surface on existing `remove`: ordinary `remove <pkg>...`,
  `install`, `upgrade`, all other commands, config schema, helper grammar,
  source registry, cache/AUR/offline behavior, v0.4 logs/lifecycle, and
  logging schema/version are unchanged. `remove --orphans` uses canonical
  command `remove` everywhere (`command`, data `operation`, logging
  `operation`, help topic), with the additive `orphans` object distinguishing
  the mode.
- No new error code, config key, environment variable, state file, cache file,
  helper action, pacman flag, or top-level command/group is added. Warning codes
  `remove.*` are additive warning identifiers (existing `metadata.stale`
  reused).
- `--keep` is per-invocation only; pscku does not persist a requested/keep
  manifest, rewrite `%REASON%`, or offer `pacman -D --asexplicit` automation in
  v0.5. Users must still manage permanent explicit status separately.
- `--include-foreign` is not AUR detection; "foreign" means literal name absent
  from configured sync DBs (manual installs, local builds, dropped packages,
  custom repos included).
- `--recursive` and `--no-save` remain rejected unknown flags in v0.5. No
  recursive helper expansion, no `-Rns`, no `--nosave`, no `--noconfirm`, and no
  arbitrary pacman flags are provided.

### 10.2 Limitations and explicit non-goals

- Snapshot/preview is advisory and unprivileged; it cannot prove filesystem
  permissions, scriptlets/hooks, `.pacsave` per-file outcomes, or pacman's
  final prepared list. pacman's prepare/commit checks, HoldPkg prompt, lock,
  and signature/policy remain final authority. No rollback/atomicity is claimed.
- Sync DBs are never refreshed for orphan detection; stale or missing sync DBs
  can misclassify native/foreign packages. Missing/invalid snapshot inputs fail
  closed; unknown age/stale data is warned, never silently treated as fresh or
  refreshed.
- Orphan detection reads the local DB and sync DBs without taking pacman's
  `db.lck` or orchestrating a root transaction. A concurrent package change can
  invalidate a preview; the immediate second snapshot before elevation detects
  drift as `plan.stale`, and pacman remains final authority if it changes after
  revalidation.
- Candidate limits (256 names/64 KiB) fail closed rather than truncating;
  hosts with larger orphan sets require explicit ordinary removals in batches.
- The general orphan policy differs intentionally from `pacman -Qdt`: it uses a
  protected-root closure (keeps foreign and optional references by default,
  includes cascade/cycle candidates, protects explicit/keep/hold roots) and
  never uses the `pacman -Qdtq | pacman -Rns -` pipeline. Optional protection
  can require a later cleanup pass after removing an optional owner; this is
  deliberate fail-safe behavior.
- No new durable logging, telemetry, diagnostics bundle, crash upload, desktop
  notification, password/askpass, GUI, or root read-only orphan access is
  introduced. Root/euid-0 orphan execution is always refused.
- The entire contract is not claimed implemented by this document; `README.md`,
  `docs/usage.md`, and release notes define actual implementation status, and
  tests must cover the grammar, gate precedence, JSON/human/warning shapes,
  digest binding/revalidation, no-op, logging eligibility, and fail-closed
  snapshot cases above.

### 10.3 Superseded v1 statements

The following v1 statements are superseded **only for v0.5 `remove --orphans`**
and remain true for ordinary `remove` unless a future contract changes them:

- [`cli-contract.md`](cli-contract.md) §3.4/§4.2/§13/§14.2: `--include-foreign`
  and `--include-optional` are no longer universally unknown/deferred; they are
  known orphan-only opt-ins requiring `--orphans`. `--recursive` and
  `--no-save` remain unknown/deferred unchanged.
- [`cli-contract.md`](cli-contract.md) §3.4/§4.1: `remove --orphans --root` is
  explicitly unsupported at applicability (`usage.unsupported_flag`, `2`)
  rather than reachable as a dry-run alternate-root mode; ordinary
  `remove --dry-run --root` remains unchanged.
- [`cli-contract.md`](cli-contract.md) §6.7: euid-0 refusal covers every
  executed `remove --orphans` including `--dry-run` (with details
  `{"command":"remove"}`), beyond the baseline dry-run root read-only admission
  for ordinary remove/install/upgrade.
- [`cli-contract.md`](cli-contract.md) §12.3 remove dry-run illustration: an
  orphan-mode dry-run adds `orphans` data and orphan warnings as specified in
  Section 5; ordinary remove JSON remains as illustrated.
