# pscku v0.5 orphan-removal deterministic test strategy

**Status:** Normative test strategy companion to
[`orphans-audit-resolutions-v0.5.md`](orphans-audit-resolutions-v0.5.md),
[`orphans-cli-v0.5.md`](orphans-cli-v0.5.md),
[`orphans-architecture-v0.5.md`](orphans-architecture-v0.5.md),
[`orphans-release-v0.5.md`](orphans-release-v0.5.md),
[`../research/remove-orphans.md`](../research/remove-orphans.md),
[`cli-contract.md`](cli-contract.md), [`security-model.md`](security-model.md),
[`../research/test-strategy.md`](../research/test-strategy.md), and the v0.4
test contracts ([`logging-test-v0.4.md`](logging-test-v0.4.md),
[`cache-cli-test-v0.3.md`](cache-cli-test-v0.3.md)) for pscku v0.5.

**Authority.** `orphans-audit-resolutions-v0.5.md` is the normative audit
resolution record. Where this document, `orphans-cli-v0.5.md`,
`orphans-architecture-v0.5.md`, or `orphans-release-v0.5.md` conflicts with the
appendix, the appendix supersedes that wording. This document defines the
deterministic, offline, non-root unit, contract, integration, in-process
end-to-end, limited built-binary, logging/privacy, race/shuffle/fuzz, and
release/doc verification requirements for the fixed v0.5 scope below. It adds
no Go implementation code and does not claim any test result.

**Normative language.** MUST, MUST NOT, SHOULD, and MAY are used as in RFC
2119. Test file paths, package names, helper names, test names, commands, exit
statuses, error codes/reasons/details, caps, output shapes, warning order/text,
and expected outcomes in this document are normative. Where an implementation
spells an internal helper differently, the behavior and the test file/package
ownership below remain normative; the test file map MUST be updated in the
same change that renames a path.

**Fixed v0.5 scope.** The only new user-facing behavior is:

```text
pscku remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]...
                 [--dry-run] [--yes] [--plan-digest <sha256:hex>]
                 [--config|--no-config|--profile ...] [--offline]
                 [--no-input] [--json] [--color ...] [--quiet|--verbose]
```

plus the existing help/version forms. The following are **not** in v0.5 and
MUST remain rejected or unchanged:

- no change to the fixed root helper, helper request grammar, helper audit
  sink, fixed elevator, or helper/pacman argv mapping (`remove` remains
  `remove <exact installed names...>` -> `pacman -R --color never -- <names...>`);
- `--recursive`, `--no-save`, `--root` with `--orphans`, arbitrary pacman
  options, `-Rss`, `-Rc`, `-Rdd`, `--nodeps`, `--dbonly`, `--noscriptlet`,
  `--noconfirm`, stdin `-` targets, and shell invocations remain absent;
- no sync-database refresh (`-Sy`) and no network use for orphan discovery;
- no config schema key, no new logging event/field, and no new logging switch;
- no durable requested/keep store; `--keep` is per-invocation only and no
  `RequestedKeep` field or state exists;
- no `internal/orphans` package, test path, or import; no orphan acquisition
  code or tests added to `internal/officialsearch`;
- ordinary `remove <pkg>...` behavior, planning, query plumbing, helper
  arguments, JSON output, canonical digests, and logging remain byte-identical;
  orphan acquisition is a new isolated path (`internal/orphanacq`), not a
  refactor of `internal/officialsearch`.

**Release metadata target:** compiled default version `0.5.0`; untagged
no-override release-script fallback `0.5.0-dev`. Existing fixture package
versions are intentionally unchanged, including `0.4-1` in
`internal/app/external_v02_contract_test.go`. Release/doc assertions are in
Section 11.

**Related contracts:** [`../research/remove-orphans.md`](../research/remove-orphans.md)
(R-01..R-21 model, safety invariants I1-I12, HoldPkg/optdepends/provider
semantics), [`cli-contract.md`](cli-contract.md) (baseline grammar, envelopes,
exits, streams, consent), [`security-model.md`](security-model.md) (privilege,
euid-0, root, helper, and logging boundaries),
[`logging-integration-v0.4.md`](logging-integration-v0.4.md) and
[`logs-cli-v0.4.md`](logs-cli-v0.4.md) (existing logging event schema and
fail-safe expectations), [`transaction-planner.md`](transaction-planner.md)
(plan/digest/revalidation contract), [`../usage.md`](../usage.md), and
[`../research/test-strategy.md`](../research/test-strategy.md).

## 1. Scope invariants and test-environment limits

### 1.1 Behavior under test

1. **Orphan mode:** `remove --orphans` computes the protected-root closure from
   the current local database snapshot and resolved strict pacman
   configuration, then plans removal of only unreachable dependency-reason
   packages. Default policy protects explicit, `--keep`, `HoldPkg`, foreign,
   and optional-referenced roots and their required closure. Unknown install
   reason, self-dependency, malformed installed metadata, and a
   dependency-preservation violation are hard fail-closed blockers with no
   plan and no executable nodes.
2. **Opt-ins and keep:** `--include-foreign` and `--include-optional` relax only
   their named protections and only when explicitly supplied. `--keep <pkg>` is
   repeatable and names exact installed package names. Duplicate `--keep`
   values are allowed and are deduplicated only after each raw occurrence
   validates. Raw keep bounds apply before dedup: at most 1024 raw occurrences,
   at most 65,536 raw value bytes across occurrences, and at most 256 distinct
   names after dedup. Missing keep names fail `package.not_found` (exit 4).
3. **Explicit target plan:** the resolved plan is a sorted, unique, bytewise
   package-name list derived from the second revalidated snapshot for real
   execution. Real execution uses the **existing** helper action `remove` with
   exactly that list; no `-s`, `-c`, `-n`, `--noconfirm`, `--root`, config
   override, or raw flag reaches the helper. Target limits are 256 names and
   65,536 bytes; planner violations fail `policy.refused` (5) reason
   `target_limit_exceeded` before dry-run success, confirmation, elevation, or
   logs, and the helper/elevation request validation remains an independent
   defense.
4. **euid-0 refusal:** every executed `remove --orphans` invocation (including
   `--dry-run`, zero-candidate no-op, and post-syntax operands) invoked with
   euid 0 fails `policy.root_execution_denied` (exit 5) with details exactly
   `{"command":"remove"}` at validation step 6. Error emission is
   environment-free: no `LookupEnv` (including no `NO_COLOR`/`TERM` lookup),
   path resolution/stat, config load, runner/pacman invocation, prompt/stdin
   read, logger creation, or elevation. Help/version short-circuits still exit
   0 before this gate.
5. **`--root` and alternate root:** `--root` combined with `--orphans` is pure
   applicability failure `usage.unsupported_flag` (exit 2) at validation step
   4 with command `"remove"` and option `"--root"` (valid root value; parser
   syntax/duplicate errors are earlier), before euid/config/alternate-DB
   access, for dry-run and real. After config resolution, a host config
   `RootDir` that is neither empty nor exactly `/` (alias forms such as `//`,
   `/.`, `/./`, and `/tmp/..` are rejected), or any adapted resolved root that
   is not host `/` (root kind not `HOST`, `RootPath != "/"`, or
   `AllowsHostMutation != true`), fails `policy.root_override_denied` (exit 5)
   with details exactly
   `{"operation":"remove","reason":"alternate_root_unsupported"}` before any
   query. `DBPath` MUST be absolute and clean. Ordinary `remove --root` keeps
   its existing dry-run read-only behavior.
6. **Strict config and preflight:** host pacman config uses additive
   `pacmanconf.LoadStrict` (or the app-injected strict loader) with strict
   parse/validation failures (`pacmanconf.StrictSyntaxError` and bare/joined
   `ErrStrictSyntax` sentinels: unmatched `Include` globs, duplicate repository
   sections, non-absolute explicit `DBPath`, empty/missing `Architecture` with
   no host fallback, and invalid/unsupported/over-limit `HoldPkg` patterns;
   patterns sorted before compile validation) failing closed `config.syntax`
   (exit 3) with bounded reason and closed allowlisted `field` details, while
   missing/unreadable host pacman config or loader I/O failures (including nil
   loader/config, and joined non-strict errors) fail `config.unreadable`
   (exit 3) reason `pacman_config_unreadable`. Preflight performs fd-based
   no-follow read-only checks before either pacman query and creates/changes
   nothing. `<DBPath>/local/ALPM_DB_VERSION` must be a regular readable
   non-symlink file of size 1..32 bytes containing 1..18 ASCII decimal digits
   optionally followed by exactly one final LF (supported marker value `9`;
   anything else—19+ digits, >32 bytes, extra LF/space, non-digits, empty,
   missing, unreadable, or unsafe—fails `local_db_version_invalid`, and a valid
   other integer fails `local_db_unavailable`). Missing/unsafe local dir ->
   `local_db_unavailable`; missing/malformed/unsafe `ALPM_DB_VERSION` marker ->
   `local_db_version_invalid`;
   unsupported valid marker/DB version -> `local_db_unavailable`; missing sync
   dir or missing configured repo DB or zero configured repositories ->
   `sync_repository_missing`; symlink/non-regular/empty sync DB ->
   `sync_db_unavailable`; preflight `EACCES`/`EPERM` -> `environment.permission`
   (`orphan_preflight_permission`). Configured repositories with empty/invalid
   `-Slq` names fail `source.unavailable` (3) reason `sync_db_unavailable`;
   `--include-foreign` never overrides fail-closed rules and zero repos never
   produce all-foreign success.
7. **Snapshot acquisition:** local state comes from exact read-only
   `pacman -Qii --color never` followed by sync literal names from exact
   read-only `pacman -Slq --color never` through the same injected `Runner`.
   First failure prevents the second call. No refresh, elevation, shell,
   operands, `--`, config/root/dbpath override, or host mutation. Non-empty
   stderr on exit 0, nonzero exit, or runner error fails the query even on exit
   0; no stderr text is parsed, echoed, or logged.
8. **Zero-target no-op:** a complete valid snapshot with zero candidates is a
   successful no-op for dry-run and real execution. It still computes and
   checks `plan_digest` (a supplied mismatch fails `plan.stale` 5 reason
   `plan_digest_mismatch`). Real no-op performs no prompt/stdin read, no second
   snapshot, no elevation/helper, and no structured logging. Dry-run reports
   `requires_confirmation:false` with empty remove changes and `orphans.no_op:true`;
   real completed output reports `completed:true`, empty removed changes, and
   `orphans.no_op:true`. Human real no-op writes the exact two-line no-op text
   to stdout and never prompts.
9. **Logging:** successful real non-empty orphan removal emits exactly the
   existing four operational events (`command.start`, `transaction.start`,
   `transaction.finish`, `command.finish`) with `operation:"remove"`,
   `backend:"pacman"` on transaction events, and `target_count` equal to the
   exact final helper operand count from the revalidated plan. No schema
   version change, no new fields, and no package/keep/foreign/optional names.
   Eligibility begins only after confirmation, revalidation, and elevation
   request construction. Pre-boundary failures/cancellations emit nothing and
   create no log/lock/state artifacts. Post-boundary helper failures or
   cancellations emit each finish event once with existing
   `result`/`error_code`/`exit_code` mapping. Logging failures are non-fatal
   and never alter exit status, output, or mutation results.
10. **Unresolved operations:** real orphan mutation is blocked by a prior
    unresolved operation (`state.unresolved_operation`, exit 5) before
    confirmation/elevation/logs; dry-run remains read-only with the existing
    `planner.recovery.unresolved_operation` warning.
11. **Digest binding, freshness, and output:** orphan snapshot/request/context/
    plan canonicalization binds the orphan-mode domain, included installed
    semantic fields (not backup state), sync literal-name set, repository
    order, HoldPkg patterns, config/root/DBPath/architecture fingerprints,
    opt-ins, keep set, and plan semantics, while excluding wall-clock/
    freshness age, backup state, offline mode, dry-run vs real, `--yes`, TTY/
    presentation, and keep input order/duplicates. Online dry-run, offline
    dry-run, and real online invocations with the same snapshot/policy share
    the digest; orphan digests are domain-separated from ordinary remove;
    ordinary remove canonical JSON/digests remain byte-identical. Dry-run
    `freshness` is per configured repo in config order, with `revision:null`,
    `fetched_at` UTC RFC 3339 from a valid positive sync-DB mtime (`null` only
    for missing/unknown/invalid mtime), `age_seconds` from `Now` (`null` for
    missing/unknown/invalid mtime or `now < mtime`), and `stale =
    effectiveOffline || unknown/invalid mtime || clock rollback (now < mtime)
    || age > 24h` (clock rollback keeps `fetched_at` as the UTC mtime with
    `age_seconds:null, stale:true`); it is outside the digest. Completed output
    has no `freshness` and no top-level `plan_digest`; dry-run output has both.
    Warnings, human preview, and streams follow the exact templates and order
    in Section 7.
12. **Validation order:** all executed `remove --orphans` invocations follow
    the deterministic 13-step order in Section 6.3 (syntax/help/version ->
    conflicts -> pre-config source/kind policy -> applicability including
    `--root` -> option dependencies -> euid 0 -> real pre-config gates ->
    strict config/effective offline -> operand/keep validation -> acquisition/
    plan/keep lookup -> supplied digest -> dry-run/no-op or confirmation/
    second snapshot revalidation -> execution/logging).

### 1.2 Invariants every test area must pressure

| ID | Invariant | Required negative/security pressure |
| --- | --- | --- |
| ORPH-I1 | Pure algorithm matches R-01..R-21 and safety invariants I1-I12 | Explicit/unknown/keep/hold/foreign/optional roots; closure; cycles; self-edge blockers; providers/versions; optdepends; conflicts/replaces/makedepends/checkdepends/self-provides non-edges; fail-closed metadata/config. |
| ORPH-I2 | Deterministic canonical output | Bytewise name order; duplicate-free; sorted sets independent of input slice order or map iteration; identical results/digests across repeated runs and shuffled inputs; no locale-sensitive ordering. |
| ORPH-I3 | Snapshot is strict, bounded, and fail-closed | Exact `-Qii` then `-Slq` argv through one runner; required fields; raw reason mapping; duplicate blocks/fields; control/invalid UTF-8; `MaxQiiInputBytes`/`MaxQiiRecords`/`MaxQiiLineBytes` and `MaxNameListInputBytes`/`MaxNameListRecords`; empty sync/zero repo fail closed; no stderr parsed/echoed; no partial parse accepted. |
| ORPH-I4 | No helper changes or dangerous expansion | Existing helper action `remove` with exact sorted second-plan names; no `-s`/`-c`/`-n`/raw flags/`--noconfirm`/stdin `-`; >256 targets or >65,536 operand bytes fail planner `policy.refused`/`target_limit_exceeded` and direct helper validation rejects independently before spawn; no refresh/`-Sy`. |
| ORPH-I5 | Root/owner/offline/attended gates precede effects | euid-0 orphan refusal including dry-run/no-op/operand cases environment-free before env/path/config/runner/stdin/logs; `--root` with `--orphans` rejected at step 4 including dry-run; host non-`/` root `policy.root_override_denied` before query; real non-TTY/`--no-input`/offline/offset config refused at exact ordered steps before snapshot/elevation/logs. |
| ORPH-I6 | Zero-candidate no-op is inert | No prompt/stdin read, no second snapshot, no elevation/helper, no logger construction/log files/locks/state dirs, no state/config/cache writes; supplied digest mismatch still fails `plan.stale`; deterministic success for dry-run and real. |
| ORPH-I7 | Digests bind review to execution | Cross-mode/opt-in/keep/snapshot/config/root/HoldPkg drift changes request/context/plan digest; dry-run/real/offline dry-run parity; backup state and freshness/invocation controls excluded; domain separation; ordinary remove bytes/digests unchanged; `plan.stale` before elevation/logs; revalidation drift fails closed. |
| ORPH-I8 | Logging schema/privacy/non-fatal unchanged | Existing four events only; operation `remove`; backend `pacman`; exact `target_count`; no target names/package/keep/snapshot/child data/secrets; pre-boundary silence and no artifacts; post-boundary finish records once; sink/lock/rotation failures never alter operation outcome. |
| ORPH-I9 | Failures are typed, sanitized, bounded, exact | Exact resolution error codes/exits/reasons/details; no raw pacman/child stderr or untrusted names in messages/details/logs; no panic on hostile output; cancellation mapping; unresolved operation mapping; all caps fail closed without truncation. |
| ORPH-I10 | Default suite is hermetic | No real pacman/pacman-conf/helper/sudo/root/TTY/network; no host config/DB/cache/state/logs; no writes outside temp dirs; fake runners/fakebin-limited built binary only; no production config-path seam; no wall-clock sleeps. |
| ORPH-I11 | Release/docs/version consistency | `0.5.0` default, `0.5.0-dev` untagged fallback, CI/build/checksum rules, help/usage/README/CHANGELOG/release notes/design docs describe only fixed scope with the corrected package layout and resolution clauses; no stale deferred claims or nonexistent paths. |
| ORPH-I12 | Caps and performance bounds are enforced | Every parser/graph/keep/target/hold/output cap accepted at boundary and rejected at boundary+1 with the exact mapped error; iterative SCC, one-time indexes, cached digest/policy work, no all-pairs scanning; near-cap adversarial fixtures complete deterministically without stack overflow/hang/unbounded allocation. |

### 1.3 Test-environment limits (normative)

Default `go test` (including `-race -shuffle=on`) MUST run on an ordinary
non-root Linux host and MUST NOT perform:

- real `pacman`, `pacman-conf`, `sudo`, `pkexec`, helper, `git`, `gpg`, `bwrap`,
  `makepkg`, or any package transaction; all external tools are injected fake
  `Runner`s or test-owned helper executables in `t.TempDir()`; no test invokes
  `/usr/bin/pacman` or any host tool;
- real euid 0 execution or real filesystem ownership attacks; root/euid tests
  use `Deps.Euid` or package UID seams and synthetic metadata. Permission tests
  that require real unprivileged denial skip with a clear reason only if the
  test process is actually euid 0;
- real TTY/PTY allocation; TTY tests use `tty.TTYState`, in-memory streams,
  tracking readers, and `--no-input`;
- live or non-loopback network/DNS/TLS; limited built-binary tests may include
  the loopback-only network sentinel used by existing `cacheBinaryEnv` tests
  and assert zero connection attempts;
- reading or writing host `/etc/pacman.conf`, `/etc/pacman.d`, `/var/lib/pacman`,
  `/var/cache/pacman/pkg`, `/var/log/pacman.log`, `/etc/pacman.d/gnupg`, host
  pscku config/state/cache/logs, or any path outside `t.TempDir()`/test-owned
  temp XDG/HOME/TMPDIR roots;
- wall-clock sleeps/timing assertions or dependence on host locale/timezone/
  umask/clock; fixed clocks, injected `Now`, deterministic ordering only.
  Runner deadline/cancellation tests use a package-internal test-only deadline
  substitution (production constants remain fixed 10 s per query / 20 s total)
  and a test-owned blocking helper executable, not a 10 s sleep. Freshness
  tests set sync-DB mtimes with `os.Chtimes` and inject `Now`.

**No production config-path seam.** v0.5 adds NO link-time string, CLI option,
environment variable, config key, or other production override for the pacman
config path. `Deps.LoadOrphanConfig` is the test injection point; when nil in
production the app uses `pacmanconf.LoadStrict("/etc/pacman.conf")`. Tests MUST
NOT add a production config-path seam and MUST NOT read host pacman config to
exercise success.

**Built-binary versus in-process E2E (normative).** Built-binary E2E is
limited to help/version, pure usage/grammar errors, and refusals that require
no host config access. Success and orphan journeys (including exact
`-Qii`/`-Slq` fake-runner vectors, dry-run/no-op, freshness, warnings, strict
config behavior, and orphan failure mappings that occur after config) run
in-process at the app E2E layer with injected `LoadOrphanConfig`,
`OrphanRunner`, `Elevation`, `NewLogger`, `Euid`, and `Now`/clock. Built-binary
real mutation confirmation/elevation is not tested; fixed absolute helper/
elevator paths cannot be relied on without host changes. Real mutation
confirmation, elevation request, completion, and structured logging are
covered in-process with fake elevation/logger and optionally by an opt-in
privileged/disposable sandbox suite outside this default strategy.

**In-process config fixture.** App/E2E success tests use a temp directory
created per test as `<DBPath>` with real `<DBPath>/local/ALPM_DB_VERSION` and
`<DBPath>/sync/<repo>.db` regular files (and optional repo mtimes) so production
preflight passes without touching host DB; the injected strict loader returns a
config whose `RootDir` is host `/` and whose `DBPath` is that absolute clean
temp path. The fake runner supplies query stdout. No test bypasses preflight.

## 2. Test seams, files, and helpers

### 2.1 Normative test/ownership file map

| Area | Package / file(s) | Status | Primary responsibility |
| --- | --- | --- | --- |
| Pure orphan fixtures/R-01..R-21 | `internal/orphan/fixtures_test.go`, `internal/orphan/algorithm_test.go` | New package/tests | Deterministic fixture builder for R-01..R-21; protected roots, closure, candidate categories, diagnostics, fail-closed blockers. |
| Algorithm adversarial edges | `internal/orphan/adversarial_test.go` | New | Self-dependency blocker/self-provides, cycles/SCCs, providers/versions, optdepends, foreign/locality, HoldPkg protection, conflicts/replaces/makedepends/checkdepends non-edges, malformed metadata, category precedence, input-order determinism. |
| HoldPkg fnmatch parity | `internal/orphan/fnmatch_test.go`, `internal/plannerbridge/orphans_plan_test.go` | New | Shared supported-subset corpus with libc C-locale `fnmatch(0)` parity and unsupported-pattern fail-closed assertions; orphan HoldPkg compile limits and match-work cap. |
| Algorithm caps/performance/properties/fuzz/race | `internal/orphan/caps_test.go`, `internal/orphan/property_test.go`, `internal/orphan/fuzz_test.go`, `internal/orphan/testdata/fuzz/FuzzDetectOrphanPlan/`, `internal/orphan/testdata/fuzz/FuzzHoldPattern/`, `internal/orphan/bugfix_hardening_test.go`, `internal/orphan/perf_audit_fixes_test.go` | Current | Boundary caps, output cap, graph/provenance/relation caps, hold caps/work cap, dependency-match work cache/budget/over-cap, iterative deep-chain SCC, near-cap performance, invariant properties, native fuzz seeds, immutable deterministic validation, keep Cc/Cf validation before caps, snapshot/digest relation-total cap. |
| Pure package import guard | `internal/orphan/purity_test.go` | New | Import-scan asserting `internal/orphan` imports no I/O/process/network/context/fs/app/elevation/helperproto/plannerbridge packages; pure parser/version imports only. |
| Strict local/sync parsers | `internal/pacparse/orphans_test.go`, `internal/pacparse/fuzz_test.go`, `internal/pacparse/testdata/orphans/`, `internal/pacparse/testdata/fuzz/FuzzParseQii/`, `internal/pacparse/testdata/fuzz/FuzzParseNameList/` | New + fixtures | Strict `ParseQii`/`ParseNameList`/`ParseQiiInstallReason`: required fields, reason mapping, duplicate sentinel, control/UTF-8, backup states incl `[unreadable]`, optional markers/limits, exact caps, fixture provenance/drift. |
| Bounded acquisition/preflight/strict config | `internal/orphanacq/acquire_test.go`, `internal/orphanacq/preflight_test.go`, `internal/orphanacq/strict_config_test.go`, `internal/orphanacq/errors_test.go`, `internal/orphanacq/perf_audit_fixes_test.go`, `internal/pacmanconf/strict_test.go`, `internal/pacmanconf/independent_strict_test.go`, `internal/pacmanconf/perf_audit_fixes_test.go` | Current | Exact read-only `-Qii`/`-Slq` argv/order through one runner, query error mapping, zero-repo/empty-sync fail closed, preflight read-only checks, exact `pacmanconf.LoadStrict` rules/adaptation, deterministic `ErrStrictSyntax` sentinel/joined mapping with closed field tokens, raw `RootDir` alias rejection, sorted HoldPkg compile order, no config path seam. |
| Production bounded runner | `internal/pacman/limited_runner_test.go`, `internal/pacman/independent_limited_runner_test.go`, `internal/pacman/bugfix_runner_test.go` | Current | `LimitedExecRunner` fixed `/usr/bin/pacman`, cwd `/`, stdin nil, env allowlist `LC_ALL=C`/`LANG=C`, output caps, deadlines, cancellation, drain/kill/WaitDelay cleanup, normal-exit no process-group signal, no host pacman invocation; test-only GOCOVERDIR warning suppression for coverage-instrumented helper subprocesses. |
| Planner request/selection/digest/caps | `internal/plannerbridge/orphans_request_test.go`, `internal/plannerbridge/orphans_digest_test.go`, `internal/plannerbridge/orphans_caps_test.go`, `internal/plannerbridge/orphans_fuzz_test.go`, `internal/plannerbridge/perf_audit_fixes_test.go`, `internal/plannerbridge/testdata/fuzz/FuzzParseOrphanSelection/` | Current | Orphan selection/context parsing/validation, keep caps/canonicalization and validation-before-caps (Cc/Cf/invalid UTF-8), opt-in/cross-mode identity, offline exclusion, domain separation, ordinary digest byte identity, snapshot/config drift, plan digest sensitivity, target cap, bounded config.syntax field diagnostics, deterministic HoldPkg order without input mutation. |
| Planner resolution/revalidation | `internal/plannerbridge/orphans_plan_test.go`, `internal/plannerbridge/testdata/orphans/golden_digests.json` | New | Orphan resolve semantics over fixtures, zero-target resolved plan, opt-in/keep, HoldPkg subset/parity, blocked plans (no plan), golden digest fixtures (no CI auto-update). |
| Separate ordinary targeted-removal regression (R-14..R-18) | `internal/plannerbridge/remove_targeted_regression_test.go`, existing `internal/app/mutate_test.go` assertions | New/retain | R-14..R-18 targeted-removal/provider/cascade/optional/backup/argv behavior under ordinary `remove <pkg>...`; MUST remain separate from R-01..R-21 orphan sweep fixtures. |
| CLI grammar/help/validation | `internal/cliargs/orphans_test.go`, `internal/cliargs/parse_test.go` | New + update | Metadata/help/usage lines, placement/terminator, applicability, conflicts/duplicates, option dependencies, raw keep caps/value_index, exact 13-step order, parser occurrence/index metadata. |
| CLI existing updates | `internal/cliargs/logs_test.go`, `internal/cliargs/logs_contract_extra_test.go` | Verify/update only if needed | Dynamic `AllOptions()` loops classify new options unsupported on non-`remove`; no hardcoded option counts; existing accepted/rejected matrices remain correct. |
| App integration gates/validation/output | `internal/app/orphans_test.go`, `internal/app/orphans_output_test.go`, `internal/app/perf_audit_fixes_test.go`, `internal/app/bugfix_config_mapping_test.go`, `internal/app/independent_orphans_gates_test.go` | Current | Validation order, euid-0/root/host-root/offline/non-TTY gates, keep validation/not-found, blockers/caps, helper defense, output shapes/human preview/warnings/freshness/digest/revalidation/no-op, unresolved op, failure mapping, concurrency isolation; cancellation after plan boundaries, nil-stderr confirmation, offline warning preservation, strict config syntax field envelopes, config syntax field validation/closed allowlist. |
| App in-process E2E success journeys | `internal/app/orphans_e2e_test.go` | New | Full app command journeys with injected strict config loader, temp preflight DB, fake `-Qii`/`-Slq` runner, fake elevation/logger/euid/clock; exact success/dry-run/no-op/error behavior and exact query vectors. |
| App logging/privacy | `internal/app/orphans_logging_test.go` | New | Pre-boundary silence/no artifacts; post-boundary four events/finish records once; exact `operation`/`target_count`/fields; privacy canaries; non-fatal sink failure. |
| Built-binary limited E2E | `internal/e2e/orphans_test.go` | New | Help/version, pure grammar/usage, and no-host-config refusals only; temp env, forbidden shim/network/log/hygiene/secret checks; NO orphan success/dry-run/no-op/config-dependent journeys. |
| Built-binary release/docs | `internal/e2e/orphans_release_test.go` | Current | Release notes/changelog/README/usage/design/CI/version token assertions, `0.5.0-dev` script fallback reuse, package-layout assertions (`internal/orphan` exists, `internal/orphans` absent, `internal/officialsearch` unchanged), link resolution, corrected `internal/app/external_v02_contract_test.go` path; requires `1..18 decimal digits`/`1..32 bytes` ALPM wording, `d65f95f` verification commit, `MaxDependencyMatchWork`/`67108864`, and guards absence of stale intermediate hashes/false bounds/finalization-task claims. |
| Version assertions | `internal/buildinfo/buildinfo_test.go`, `internal/app/logs_test.go`, `internal/app/logging_repair_test.go`, `internal/e2e/v02_contract_test.go`, `internal/e2e/cache_test.go`, `internal/e2e/logs_test.go`, `internal/e2e/logging_test.go` | Update | `0.4.0`/`0.4.0-dev` expected defaults become `0.5.0`/`0.5.0-dev` only where they assert compiled default/fallback. |
| Existing regression suites | `internal/pacparse/parse_test.go`, `internal/pacman/backend_test.go`, `internal/officialsearch/*_test.go`, `internal/helperproto/protocol_test.go`, `internal/elevation/elevation_test.go`, `internal/plannerbridge/bridge_test.go`, `internal/plannerbridge/regression_test.go`, `internal/logging/*_test.go` | Unchanged behavior; must remain green | Existing parser/backend/ordinary-remove/helper/elevation/logging behavior and ordinary digest bytes unchanged; `officialsearch` unchanged and must not gain orphan tests/code. |

**Production touchpoints (for ownership/context, not test code):**
`internal/orphan` (new pure algorithm), `internal/orphanacq` (new bounded
acquisition/preflight/strict config adaption), `internal/pacparse` (additive
strict parser functions/constants; existing behavior retained),
`internal/pacman/limited_runner.go` (new fixed bounded production runner),
`internal/pacmanconf` additive `LoadStrict` (resolution §3.3; test ownership
remains `internal/orphanacq/strict_config_test.go` per §8),
`internal/plannerbridge` (additive selection/context/resolve/digest fields),
`internal/cliargs` and `internal/app` (options/gates/dispatch), new
`internal/app/orphans.go` (orphan wiring/logging boundary), plus
`internal/buildinfo`, `scripts/build-release.sh`, `.github/workflows/ci.yml`,
and docs/release files. `internal/officialsearch` MUST NOT change.
`internal/orphans` MUST NOT exist. `internal/elevation`, `internal/helperproto`,
`cmd/pscku-helper`, `internal/planner`, `go.mod`, and the logging production
schema/events MUST NOT change for v0.5 scope. No production config-path seam
is added.

### 2.2 Reused and new test helpers (exact names)

- **`internal/cliargs`:** `parseMustOK`, `parseMustErr`, `containsOptionNamed`,
  `equalStrings`, `OptionsForCommand`, `AllOptions`, `AllCommands`,
  `ApplicabilityOf`, `LookupOption`, `ResolveHelp`, `makeHelpTopic`.
- **`internal/pacparse`:** `requireNoErr`, `requireErrorKind`, `stringPtr`,
  `failingReader`, `MaxLineBytes`, `MaxInputBytes`, existing
  `ParseInfo`/`ParseInfoBlock`/`ParseList` tests and fixture strings as style
  reference; new orphan fixture-integrity helper for `testdata/orphans`.
- **`internal/orphan` (new):** fixture builder keyed R-01..R-21, snapshot
  builder, `TestOrphanFixtureCoverageAndIntegrity`; no reused
  `internal/orphans` helpers exist.
- **`internal/orphanacq` (new):** package-local recording fake runner
  (`enqueue`, `recordedCalls`, `callCount`, exact-argv assertion, hook for
  cancellation/error), temp preflight DB builder, strict config fixture
  builder/loader; modeled on existing runner-fake style but owned locally (no
  `internal/officialsearch` test/helper changes).
- **`internal/pacman`:** existing `fakeRunner`, `fakeElevator`,
  `assertNoForbiddenArgs` for `backend_test.go`; `limited_runner_test.go` uses
  a test-owned executable/blocking helper in `t.TempDir()` via package-internal
  test-only substitution of the production executable/deadline constants (never
  exported/wired from CLI/env/config) and never invokes `/usr/bin/pacman`.
- **`internal/plannerbridge`:** `baseConfig`, `fixtureInput`, `syncInput`,
  `mustRequest`, `mustResolve`, `expectTypedError`, `findDiagnostic`,
  `findNode`, `findActionForNode`, `nodeNames`, `equalStrings`; new orphan
  fixture/digest helpers local to `orphans_*_test.go`; ordinary remove
  regression helpers existing.
- **`internal/app`:** `newTestEnv`, `enableTTY`, `setStdin`, `run`,
  `decodeEnvelope`, `envelopeErrorCode`, `fileMode600`, `writeUserConfig`,
  `writeRepairOperation`, `infoBlock`, `snapshotTree`/`assertTreeUnchanged`
  (from `aur_cache_test.go`), `mutateTestEnv`, `mutateTestLogSink`,
  `mutateTestAssertFourEvents`, `mutateTestExactKeys`,
  `mutateTestAssertFinishFailure`, `mutateTestAssertEnvelope`,
  `mutateTestKeys`, `mutateTestInt`, `mutateFailingWriter`, `extraLogSink`,
  `extraLogScenarioRemove`, `extraLogAssertExactKeys`,
  `extraLogAssertForbiddenFieldsAbsent`, `extraLogAssertNoCanaries`,
  `extraLogFailWriter`, `extraLogShortWriter`. New app orphan helpers:
  `orphanQiiBlock`, `orphanQiiFixture`, `orphanSlqFixture`, `orphanDBFixture`
  (creates temp `local/ALPM_DB_VERSION` and `sync/<repo>.db` files and optional
  mtimes), `orphanConfigFixture` (strict config with host `/` RootDir and temp
  absolute DBPath), `orphanAppRunner` (exact argv, per-call snapshots, drift
  hook, forbidden unexpected call failure), `orphanAppEnv` (injects
  `Deps.LoadOrphanConfig`, `Deps.OrphanRunner`, `Deps.Elevation`,
  `Deps.NewLogger`, `Deps.Euid`, `Deps.Now`, TTY/stdin/streams, env/lookup
  counters), `orphanTrackingReader`.
- **`internal/e2e`:** `newTestEnv`, `requireSuccessEnvelope`,
  `requireErrorEnvelope`, `requireHumanError`, `decodeEnvelope`,
  `assertNoSecretLeak`, `snapshotTree`, `newTrackingReader`, `requireBinary`,
  `TestMain` built binary, `findModuleRoot`, `newCacheBinaryEnv`/loopback
  sentinel pattern, `binaryEnv` helpers, `v02ContractBuildBinary`,
  `v02ContractCheckReleaseScriptFallback`. New limited helpers:
  `newOrphanBinaryEnv` (temp HOME/XDG/TMPDIR/cwd, forbidden tool shims
  recording invocations, loopback network sentinel, secret canaries, no host
  pacman config fixture and no config path seam) and
  `assertNoOrphanToolCalls`. Do not modify `assertReadOnlyPacmanCall` for
  orphan mode because no built-binary orphan query occurs.
- **`internal/version`:** `Compare`, `ParseConstraint`, `CheckConstraint`,
  `parseEVR` tests (`TestCompare`, `TestParseConstraint`,
  `TestCheckConstraint`, `TestCheckConstraintErrors`, `TestParseEVR`) as the
  libalpm-compatible version/constraint oracle; orphan provider/version tests
  reuse their fixture vectors and cross-check parity.
- **`internal/logging`:** `fixedClock`, `intPtr`, `int64Ptr`, `readLines`,
  `decodeLine`, `failingWriter`, `shortWriter`, `TestPrivacyCanary*` pattern,
  `TestHardeningAllEventsEmitConformantRecords`.

### 2.3 Fixture layout and provenance

Normative fixture rules:

1. **Pure algorithm fixtures** live in `internal/orphan/fixtures_test.go` as
   deterministic Go tables keyed `R-01`..`R-21`; a test helper builds snapshots
   from declarative records (name, version, arch, reason, depends, optdepends,
   provides, backup state/path, sync-membership, config/HoldPkg/keep/policy).
   Defaults are `include_optional=false`, `include_foreign=false`,
   `HoldPkg=[]`, `Policy.Keep=[]`; there is no `RequestedKeep`. No host
   inventory, real package names beyond generic fixtures, or locale/time
   dependence. `TestOrphanFixtureCoverageAndIntegrity` MUST assert the exact
   set `{R-01,...,R-21}` is present once each and that every fixture's declared
   inputs are internally valid or explicitly marked corrupt for fail-closed
   cases.
2. **Parser golden fixtures** live under
   `internal/pacparse/testdata/orphans/`:
   - `local-qii/valid-basic.txt`,
     `local-qii/valid-optdepends-provides.txt`,
     `local-qii/valid-none-sentinels.txt`,
     `local-qii/valid-unknown-reason.txt`,
     `local-qii/valid-backup-states.txt` (including `[unreadable]`),
     `local-qii/valid-installed-markers.txt`,
     `local-qii/invalid-missing-name.txt`,
     `local-qii/invalid-missing-version.txt`,
     `local-qii/invalid-missing-architecture.txt`,
     `local-qii/invalid-missing-reason.txt`,
     `local-qii/invalid-missing-depends.txt`,
     `local-qii/invalid-missing-optdepends.txt`,
     `local-qii/invalid-missing-provides.txt`,
     `local-qii/invalid-missing-backup.txt`,
     `local-qii/invalid-duplicate-field.txt`,
     `local-qii/invalid-duplicate-package.txt`,
     `local-qii/invalid-continuation-scalar.txt`,
     `local-qii/invalid-architecture-none.txt`,
     `local-qii/invalid-control.txt`, `local-qii/invalid-utf8.bin`,
     `local-qii/invalid-backup-suffix.txt`,
     `local-qii/invalid-optional-marker.txt`,
     `local-qii/invalid-optional-desc-too-long.txt`;
     oversized-line (`MaxQiiLineBytes = 1 MiB`), oversized-input
     (`MaxQiiInputBytes = 16 MiB`), and record-count (`MaxQiiRecords = 16384`)
     fixtures generated in memory;
   - `sync-slq/valid-names.txt`, `sync-slq/valid-duplicate-names.txt`,
     `sync-slq/invalid-empty-line.txt`, `sync-slq/invalid-whitespace.txt`,
     `sync-slq/invalid-control.txt`, `sync-slq/invalid-utf8.bin`,
     `sync-slq/invalid-name.txt`; line/input/record bounds generated in memory
     around `MaxLineBytes` (64 KiB), `MaxNameListInputBytes` (4 MiB), and
     `MaxNameListRecords` (131072); `ErrTooManyRecords` boundary tests;
   - `manifest.json` or sidecar provenance records for each checked-in file:
     `synthetic:true`, `origin:"hand-authored from pacman 7.1.0 / libalpm
     16.0.1 documented output contract; not captured from a live host"`,
     command shape (`-Qii --color never` or `-Slq --color never`),
     environment `LC_ALL=C`, `LANG=C`, `pacman_version:"7.1.0"`,
     `libalpm_version:"16.0.1"`, LF line endings, SHA-256 of exact bytes, and
     creation date. `TestLocalSnapshotFixtureIntegrity` recomputes hashes and
     fails on drift. No real host package lists, real user paths, or secrets.
3. **Planner golden digests** live in
   `internal/plannerbridge/testdata/orphans/golden_digests.json` with
   provenance/generation metadata for canonical fixtures (including an orphan
   plan, one opt-in, one keep, one no-op, one domain-separation case, and one
   ordinary remove byte-identity case). Normal CI only compares against
   checked-in values; there is no auto-update flag/env path in CI. Canonical
   JSON/digest fixtures must be independent of map iteration and host locale.
4. **App/in-process E2E fixtures** are generated per test under `t.TempDir()`:
   temp preflight DB tree (`local/ALPM_DB_VERSION`, `sync/<repo>.db`), strict
   config fixture returned by injected `LoadOrphanConfig`, fake runner producing
   `-Qii`/`-Slq` fixtures, fake elevation/logger, fixed clock/Now, euid seam.
   No host config/DB and no production config-path seam. Backup test fixtures
   include all four statuses including `[unreadable]` and malformed suffix.
5. **Built-binary fixtures** are limited to temp HOME/XDG/TMPDIR/cwd, optional
   forbidden tool shims with NUL/length-safe invocation logs, secret canaries,
   and loopback sentinel. No pacman config fixture and no host config path are
   passed to the built binary; no checked-in executable shims and no writes
   outside temp roots; use Go string constants for shim scripts where used.
6. **Fuzz seeds** live under
   `internal/orphan/testdata/fuzz/FuzzDetectOrphanPlan/`,
   `internal/orphan/testdata/fuzz/FuzzHoldPattern/`,
   `internal/pacparse/testdata/fuzz/FuzzParseQii/`,
   `internal/pacparse/testdata/fuzz/FuzzParseNameList/`, and
   `internal/plannerbridge/testdata/fuzz/FuzzParseOrphanSelection/`; minimized
   failures are committed as regression seeds and rerun by default `go test`.
7. **Provenance/drift checks** run in the default suite for parser fixtures,
   HoldPkg libc parity table, and planner golden digests; no fixture
   regeneration occurs during `go test ./...` or CI.

## 3. Pure algorithm tests (`internal/orphan`)

### 3.1 R-01..R-21 fixture acceptance matrix

All fixtures use defaults `include_optional=false`,
`include_foreign=false`, `HoldPkg=[]`, `Policy.Keep=[]` unless stated.
`E` = explicit reason, `D` = dependency reason, `U` = unknown/unrecognized
reason. Every case is a subtest of `TestOrphanFixturesR01ToR21` (or named
subtests in the same package) with exact candidate/protected/category/
blocker assertions. R-14..R-18 record orphan sweep outcomes only; their
targeted-removal variants are separate ordinary `remove` tests (Section 12).

| ID | Fixture and action | Required assertions (exact expected outcome) |
| --- | --- | --- |
| R-01 | `E app` no deps; `D lib` no deps; sweep | `lib` candidate, classification `seed`, `reason:"dependency"`; `app` protected root reason `explicit`; candidates sorted `["lib"]`; no mutation of explicit. |
| R-02 | `E app` deps `[lib]`; `D lib`; sweep | `lib` reachable from explicit `app` (protected `required_by:["app"]`); candidates empty; no-op. |
| R-03 | `U weird`; `D orphan`; sweep | Hard blocker `policy.refused` (5) reason `installed_reason_unknown`, no plan/Selection/executable nodes; `weird` reported unknown/protected, never dependency; `orphan` not executed; no elevation/logs. Self-dependency case (`D self` depends `[self]` or own provides) separately blocks `policy.refused` (5) reason `installed_metadata_invalid` with no plan. |
| R-04 | `E app` deps `[virt>=2]`; `D p1` provides `[virt=2.1]`; `D p2` provides `[virt=1.0]`; sweep | `p1` kept (versioned provision satisfies constraint); `p2` not a satisfier, candidate (`seed`); unversioned `provides=[virt]` likewise does not satisfy `virt>=2` (subcase asserts both). |
| R-05 | `E app` deps `[virt]`; `D p1`, `p2` both provide `[virt]`; sweep | Both `p1` and `p2` kept; all installed satisfiers required; no single-provider choice or redundant-provider cleanup; candidates empty. |
| R-06 | `E app` optdep `[opt: tool]`; `D tool`; `D lib`; sweep default then `include_optional=true` | Default: `tool` protected as optional-of `app`, `lib` candidate (`seed`); candidates `["lib"]`. Opt-in: candidates `["lib","tool"]` (both seed), `tool` foreign/optional data reflects owner, optional-removed diagnostic present; no silent cascade removal. |
| R-07 | `D O` depends `[lib]`; `D lib`; `E app` deps `[lib]`; `D extra`; sweep; subcase without `app` | With `app`: `lib` protected `required_by:["app"]`; `O` and `extra` candidates (`seed`), sorted `["O","extra"]`. Without `app`: `O` seed, `lib` cascade (`required_by:["O"]`), sorted `["O","lib"]`. |
| R-08 | `D A` depends `[B]`; `D B` depends `[A]`; no explicit dependents; sweep | Both `A` and `B` candidates, same cycle/SCC component, classification `cycle`; sorted `["A","B"]`; cycle deterministic; no direct `-Qdt` assumption. |
| R-09 | `E app` deps `[A]`; `D A` depends `[B]`; `D B` depends `[A]`; sweep | All kept; cycle reachable from explicit `app`; candidates empty; no cycle candidate. |
| R-10 | `E app` no deps; `D foobar` no deps; `HoldPkg=[foo*]`; sweep | `foobar` protected root reason `hold`; candidates empty; `hold exclusions` reports `foobar`. Targeted ordinary `remove foobar` retains existing HoldPkg warning/prompt behavior in a separate ordinary-remove test. |
| R-11 | `D reqpkg` deps `[sub]`; `Policy.Keep=["reqpkg"]` (from `--keep`); `D sub`; `D orphan`; sweep | `reqpkg` protected root with reason token `keep`; `sub` protected via required closure (`required_by:["reqpkg"]`); only candidate `["orphan"]`; no `RequestedKeep` or durable store; without `Policy.Keep`, `reqpkg` would be candidate. |
| R-12 | `D foreign-dep` not in `S`; `E app`; `D foreign-needed` not in `S` but `app` depends on it; `D native-orphan` in `S`; sweep default then `include_foreign=true` | Default: `foreign-dep` and `foreign-needed` protected foreign roots/closure (`foreign-needed` also required by `app`), `native-orphan` candidate; targets `["native-orphan"]`. Opt-in: `foreign-dep` candidate (`foreign:true`), `native-orphan` candidate; `foreign-needed` still reachable from explicit `app`; targets `["foreign-dep","native-orphan"]`; `remove.include_foreign` applicable. |
| R-13 | `D same-name` local `2-1`; sync `S` has literal `same-name` version `1-1`; `D dropped` absent from `S`; `E app`; sweep | `same-name` native by literal name (no AUR label), candidate `seed`; `dropped` foreign/protected reason `foreign`; `app` protected explicit; targets `["same-name"]`. Provider/version does not affect locality. |
| R-14 | `E app` deps `[old]`; `D old`; `E app2` deps `[libfoo.so=1-64]`; `D libfoo` provides `[libfoo.so=1-64]`; sweep | Orphan sweep: `old` protected via `app`, `libfoo` protected via `app2` versioned provides; candidates empty. Targeted ordinary removal of `libfoo`/`app` cascade/provider behavior is tested separately under ordinary remove. |
| R-15 | `E app` deps `[dep, explicit-dep]`; `D dep`; `E explicit-dep`; sweep | Orphan sweep: `dep` protected via `app`, `explicit-dep` protected explicit; candidates empty. Ordinary targeted cascade with/without explicit dep is separate ordinary remove tests; no `-Rss`/explicit cascade in orphan mode. |
| R-16 | `E app` deps `[dep]`; `D dep`; `E keeper` optdep `[dep: feature]`; sweep default then `include_optional=true` | Default: `dep` protected via `app` closure and optional root `keeper` (`reasons` includes optional/required_by), candidates empty. Opt-in: still protected via `app`; candidates empty; no silent removal. |
| R-17 | `E app` deps `[dep]`; `D dep` with backup `[etc/x.conf]`; sweep default | Orphan sweep: `dep` protected via `app`, candidates empty, no `remove.backup_files` warning on no-op. Backup state `[modified]`/`[unmodified]`/`[unreadable]`/`[missing]` accepted/inert; separate tests assert non-noop plans emit `remove.backup_files` regardless of backup data and `--no-save`/`--nosave` remain unknown flags; targeted ordinary backup behavior is separate ordinary remove coverage. |
| R-18 | `E app` deps `[dep]`; `D dep`; dry-run then real execution contract | Orphan sweep no candidates because both explicit/reachable; dry-run uses snapshot #1, no prompt/elevation/logging, outputs digest-bound plan; real no-op ignores second snapshot. Separate non-empty fixture tests assert real revalidates via snapshot #2 and uses exact sorted second-plan names with helper `ActionRemove` (`pacman -R --color never -- <names...>`), no `-s`/`-c`/`-n`/`-Rnp`/`--noconfirm`/stdin; stale drift -> `plan.stale`; targeted ordinary remove argv semantics remain separate ordinary tests. |
| R-19 | Empty candidate set; fixture only protected packages | Successful no-op: empty candidate/remove list; no `-R`/helper/elevation/logs; exit 0; dry-run `requires_confirmation:false`; real no-op inert per Section 1.1; deterministic digest; supplied digest mismatch still `plan.stale`; `pacman -Qdtq` exit-1 behavior is never invoked. |
| R-20 | `D selfprov` provides `[selfprov]` no deps; `E app` conflicts `[selfprov]`; `E app` replaces `[selfprov]`; `D buildonly` with makedepends/checkdepends only; sweep | Self-provides/conflicts/replaces/makedepends/checkdepends create no edges; `selfprov` and `buildonly` are candidates (`seed`), sorted `["buildonly","selfprov"]`; explicit `app` protected. A `Depends` satisfied by itself is the R-03/blocker case, not self-provide. |
| R-21 | Corrupt local entry/missing sync snapshot/zero repos/invalid-architecture/invalid-HoldPkg/read error during snapshot; any candidate | No plan/elevation/logs; never infer no-holds/non-foreign/no-orphans from missing data. Exact causes: malformed/control/duplicate/UTF-8 `-Qii`/`-Slq` -> `policy.refused` (5) `installed_metadata_invalid`; missing/unsafe local dir -> `source.unavailable` (3) `local_db_unavailable`; missing/malformed/unsafe marker -> `local_db_version_invalid`; unsupported valid marker/DB version -> `local_db_unavailable`; missing sync dir/missing configured repo DB/zero repos -> `sync_repository_missing`; symlink/non-regular/empty sync DB -> `sync_db_unavailable`; preflight permission -> `environment.permission` (3) `orphan_preflight_permission`; strict config syntax/validation (invalid/unsupported/over-limit HoldPkg) -> `config.syntax` (3), missing/unreadable host config or loader I/O -> `config.unreadable` (3) `pacman_config_unreadable`; invalid relation/self-edge/unknown reason/dependency invariant -> `policy.refused` (5) `installed_metadata_invalid`/`installed_reason_unknown`/`dependency_preservation_failed`; caller cancellation -> `cancelled` (5). |

### 3.2 Adversarial, edge, provider/version, optdepends, HoldPkg parity, order/determinism

| Test (file) | Fixture/input pressure | Expected assertions |
| --- | --- | --- |
| `TestSelfEdgesSelfProvidesAndCycles` (`internal/orphan/adversarial_test.go`) | Self-dependency `D self` deps `[self]`; dependency satisfied by own provide; self-provide without dep; 2-cycle and 3-cycle disconnected; cycle reachable from explicit/keep/hold/foreign root; cycle with optional owner; duplicate deps/provides; malformed cycle; SCC sizes/order. | Self-dependency is hard blocker `policy.refused`/`installed_metadata_invalid`, no plan; self-provide without self-dep is harmless and not an edge; cycles categorized `cycle`; reachable cycles protected; component members sorted bytewise; SCC deterministic/iterative; no infinite loop. |
| `TestProviderVersionMatching` | Versioned vs unversioned `provides`; constraints `=`, `>=`, `<=`, `>`, `<`; epoch/pkgrel versions; versioned literal deps; multiple satisfiers; provider version invalid/missing; provides with `=version`; unrelated provides; literal vs provides; use `internal/version` `TestCompare`/`TestCheckConstraint`/`TestParseEVR` vectors as parity corpus. | Exact libalpm-compatible matching through `internal/version`; unversioned provides never satisfies versioned dep; versioned provides compare provision version; all satisfiers kept; parse/check errors fail closed `installed_metadata_invalid`; no single-provider selection or behavior drift. |
| `TestOptionalDependsProtection` | `optdepends` with description after `: `, versioned optional deps, provides optional deps, multiple owners, optional owner itself orphan/candidate, opt-in on/off, installed markers `[installed]`/`[installed: version]`, epoch colon. | Default protects each installed package matching any installed package's optdepends (including owners that are candidates); `optional_of` sorted unique all owners; `include_optional=true` exposes candidates with warnings; no silent cascade; marker presentation never affects matching; description never affects matching. |
| `TestForeignLocalityAndOptIn` | Empty sync set, partial sync name set, literal name match despite version mismatch, dependency from foreign root, `include_foreign` true/false, foreign package also explicit/dependency/keep/hold; zero-config-repo/empty-sync acquisition failure separately in Section 4. | Foreign determined only by literal name in sync set; default protects foreign roots and required closure; opt-in exposes dependency foreign candidates but keeps explicit/keep/hold; never labels AUR; zero repos/empty sync never yields all-foreign success (acquisition fail closed). |
| `TestHoldPkgProtection` | Supported patterns: `foo*`, `pkg`, `a?c`, `[ab]x`, `[!a]x`, `[a-z]x`, `f*o`, literal regex metacharacters, leading dot pattern, names with `+`/`@`/`.`; OR with other protections; unsupported: backslash escape, `^` negation, POSIX classes `[:alpha:]`, collating/equivalence, nested/unclosed brackets, `[]`, `[!]`, descending range, control/NUL/non-ASCII, >256-byte pattern, >64 patterns, >4096 total bytes. | Conservative pure `fnmatch(0)` subset in C locale (`*`, `?`, simple `!` negation bracket expressions with literal `]`/`-` placement; no `FNM_PATHNAME`/`FNM_PERIOD` assumptions); supported matches protect roots; unsupported/over-limit patterns fail `config.syntax` before planning, never silently match/no-match; no hardcoded Arch `pacman glibc` defaults; ordinary planner `path.Match` behavior unchanged via existing `TestHoldPkgRemovalOnly` regression. |
| `TestHoldPkgFnmatchParityTable` (`internal/orphan/fnmatch_test.go` + `internal/plannerbridge/orphans_plan_test.go`) | One shared table of only supported-subset pattern/name pairs over ASCII package names, with committed golden values generated from libc `fnmatch(pattern,name,0)` in C locale and provenance; test-only differential oracle vs libc where available. Unsupported table entries assert compile error. | Both orphan protection path and plannerbridge HoldPkg handling agree with libc C-locale `fnmatch` for every supported pair; unsupported patterns return `config.syntax` fail-closed on both paths; no `path.Match` in orphan mode; table provenance references libc `fnmatch(3)`/pacman `fnmatch(pattern,name,0)` semantics. |
| `TestFailureClosedMetadata` | Missing/unknown reason (unknown -> blocker), invalid version/provides/depends/optdepends/backup token, duplicate installed package names, missing/short/oversized Architecture `None`, invalid sync snapshot, unsupported provider/version syntax; self-dependency; dependency-preservation invariant violation. | Exact blocker mapping: unknown reason `policy.refused`/`installed_reason_unknown`; malformed relation/version/provides/self-edge/arch/duplicate `policy.refused`/`installed_metadata_invalid`; dependency-preservation failure `policy.refused`/`dependency_preservation_failed`; no Selection/plan/executable nodes; no panic; deterministic error ordering; no raw token echoed beyond bounded subject/field. |
| `TestCategoryAndProtectedReasons` | Overlapping seeds/cascades/cycles; package both foreign and optional; multiple optional owners; hold + explicit; keep + dependency; cycle member also seed/cascade candidate; duplicate edges; protected package required by multiple. | Candidate classification precedence `cycle` > `seed` > `cascade`; protected reasons sorted unique subset of `explicit\|foreign\|hold\|keep\|optional\|required_by`; `required_by`/`optional_of` sorted unique and sorted output; no duplicate names; bytewise ordering; exact owner/pattern metadata. |
| `TestInputOrderDeterminism` | Permute installed package list, each package's depends/optdepends/provides/backups, sync names list, keep list, HoldPkg range/provider order; compare results and canonical digest over many seeded permutations. | Output candidate/protected/reason/category lists and snapshot/policy/selection digests byte-identical for all permutations; repeated execution stable; no map/locale dependence. |
| `TestOrphanPackagesPure` (`internal/orphan/purity_test.go`) | Go AST/import scan of `internal/orphan` package files (production and test files excluded separately as needed). | No I/O, `os`, `io`, `os/exec`, `net`, process, filesystem, `internal/app`, `internal/elevation`, `internal/helperproto`, `internal/plannerbridge`, or logging imports; only pure parser/version and standard pure helpers permitted; failure reports offending import. |

### 3.3 Property and fuzz tests (`internal/orphan`)

- `TestOrphanGraphInvariants` (deterministic seeded generator, bounded by graph
  caps, runs in default suite): for every generated graph:
  - candidates contain only dependency-reason packages and no package matching
    a protected root condition;
  - unknown reason/self-dependency/malformed metadata always blocks with no
    plan;
  - every candidate is not reachable from any protected root via required
    dependency edges;
  - every target list is sorted bytewise and duplicate-free;
  - removing all candidates preserves at least one satisfier for every kept
    package dependency (I5), including versioned provides;
  - detection twice on reordered inputs yields identical selection/digests;
    cycle components are consistent iterative SCCs and terminate.
- `TestOrphanFixtureInvariants` verifies each R-01..R-21 fixture's expected
  protected/candidate/blocker fields against the selection output and
  cross-checks backup/graph inertness.
- `FuzzDetectOrphanPlan` (`internal/orphan/fuzz_test.go`): fuzz structured
  compact bytes/tokens into bounded synthetic package graphs/snapshots; no
  external I/O, bounded allocation/iterations; assert no panic/hang and
  invariants above; seeded with R-03/R-04/R-05/R-06/R-08/R-14/R-20 and
  adversarial seeds; failures committed under
  `internal/orphan/testdata/fuzz/FuzzDetectOrphanPlan/`.
- `FuzzHoldPattern` (`internal/orphan/fuzz_test.go`): fuzz pattern/name byte
  pairs; supported subset never panics and is bounded (DP/work cap); unsupported
  patterns fail closed; no exponential blowup; failures committed under
  `internal/orphan/testdata/fuzz/FuzzHoldPattern/`.

### 3.4 Fixed caps, output, performance, and adversarial work bounds

All caps are the exact normative values from the resolution appendix; no cap
may truncate output or allow partial plans.

| Cap | Value | Failure mapping (exact) | Required boundary tests |
| --- | --- | --- | --- |
| `MaxInstalledPackages` | 16384 | `policy.refused` (5) `graph_limit_exceeded` | Snapshot at 16384 accepted; 16385 rejected in `internal/orphan/caps_test.go`; parser record cap separately maps malformed acquisition to `policy.refused`/`installed_metadata_invalid`. |
| `MaxDependencyEdges` | 262144 | `policy.refused` (5) `graph_limit_exceeded` | 262144 accepted; 262145 rejected, no plan. |
| `MaxProvenanceEntries` | 262144 | `policy.refused` (5) `graph_limit_exceeded` | 262144 accepted; 262145 rejected. |
| `MaxRelationEntriesTotal` | 131072 | `policy.refused` (5) `graph_limit_exceeded` | 131072 accepted; 131073 rejected (counts depends+provides+optdepends total as defined). |
| `MaxSelectionOutputBytes` | 16 MiB | `policy.refused` (5) `graph_limit_exceeded` | Exact-boundary output accepted; +1 output rejected; no truncated JSON/human output. |
| `MaxKeepOccurrences` | 1024 | `usage.invalid_argument` (2) reason `too_many_values` | CLI/app/request: 1024 raw occurrences accepted if other caps pass; 1025 rejected including when all values duplicate one name. |
| `MaxKeepEntries` | 256 | `usage.invalid_argument` (2) reason `too_many_values` | 256 distinct accepted; 257 distinct rejected before config/runner. |
| `MaxKeepRawBytes` | 65536 | `usage.invalid_argument` (2) reason `value_bytes_exceeded` | Raw sum 65536 accepted; 65537 rejected; duplicates count toward raw bytes; boundary exact. |
| `MaxSelectionTargets` | 256 | `policy.refused` (5) `target_limit_exceeded` | 256 names accepted to confirmation/elevation; 257 rejected in planner before dry-run success/confirm/elevation/logs; direct helper validation rejects independently. |
| `MaxSelectionTargetBytes` | 65536 | `policy.refused` (5) `target_limit_exceeded` | Valid 256 names of max 255 bytes total at most 65,280 bytes, so the >65,536 branch is unreachable through valid snapshot names; add a direct package-internal guard test (synthetic over-limit target list at planner limit helper and helper/elevation validator) asserting exact `target_limit_exceeded`/helper rejection without spawn, while public app count-limit uses 257. |
| `MaxHoldPatterns` | 64 | `config.syntax` (3) | 64 patterns accepted; 65 rejected before query. |
| `MaxHoldPatternBytes` | 256 | `config.syntax` (3) | 256-byte pattern accepted; 257-byte rejected. |
| `MaxHoldTotalPatternBytes` | 4096 | `config.syntax` (3) | Total 4096 accepted; 4097 rejected even when count/individual bytes pass. |
| `MaxHoldMatchWork` | 67108864 | `policy.refused` (5) `graph_limit_exceeded` (no plan) | Fixture at/below work cap matches; over-cap pattern/name fixture deterministically returns `graph_limit_exceeded`, no plan/output; bounded DP/no exponential blowup. |
| `MaxDependencyMatchWork` | 67108864 | `policy.refused` (5) `graph_limit_exceeded` (no plan; fixed satisfier-matching work cap) | Existing hardening tests: satisfier cache per unique `(name,constraint)` shared by `Depends`/`OptionalDeps` with duplicate dependency keys applied once per package (fast deterministic fixture), budget boundary/overflow including exact `MaxDependencyMatchWork` and negative/overflow inputs, and over-cap unique dependency keys x providers fails closed deterministically with no selection/plan. |

Additional exact-cap/hardening tests:

- **Snapshot/digest relation total:** `MaxRelationEntriesTotal` (131072) is
  accepted at boundary and rejected at +1 in `Select`, `SnapshotDigest`, and
  `SnapshotFromRecords` (counts `depends`+`optdepends`+`provides`).
- **Deterministic duplicate/snapshot/HoldPkg validation:** duplicate raw
  package names in `SnapshotFromRecords` and duplicate names in
  `Select`/`SnapshotDigest` report the smallest duplicated name regardless of
  input order; field validation follows sorted name order; `HoldPkg` compile
  validation sorts patterns so invalid/unsupported precedence is
  input-order-independent; none of these mutate caller input.
- **Keep validation before caps:** Unicode Cc/Cf controls (U+202E, U+200B,
  U+061C, BOM) and invalid UTF-8 fail `usage.invalid_argument` with
  option/value-index details even when later occurrences also exceed
  occurrence/byte/distinct caps; malformed names still fail
  `usage.invalid_target` before caps; cap details remain exact.
- **Strict config sentinel/field:** wrapped and joined bare `ErrStrictSyntax`
  map `config.syntax` with field `config`; joined concrete strict errors keep
  sanitized reason/field; raw/unsafe/overlong fields are omitted; joined
  non-strict errors remain `config.unreadable`; closed allowlist is `config`,
  `include`, `repositories`, `db_path`, `architecture`, `HoldPkg`; app
  envelopes include bounded `field` details without raw config leaks.
- **Raw RootDir aliases:** `""` and `/` accepted; `//`, `/.`, `/./`, `/tmp/..`,
  `/a/../..` fail `policy.root_override_denied` with exact details and no leak.
- **Plan-boundary cancellation and confirmation:** cancellation after first
  plan prevents dry-run/no-op/confirmation; cancellation after second plan
  prevents elevation/logging; nil stderr confirmation fails closed
  `consent.required` without panic, stdin read, elevation, logging, or host
  writes; effective-offline refusal preserves config warnings.
- **Runner coverage hygiene:** coverage-instrumented helper subprocesses do not
  emit GOCOVERDIR warnings into captured sanitized stderr; production env is
  unchanged (`go test -cover ./internal/pacman` passes).

Additional exact-cap tests:

- **Parser caps** (Section 4.1): `MaxQiiInputBytes` 16 MiB (±1),
  `MaxQiiRecords` 16384 (±1), `MaxQiiLineBytes` 1 MiB (±1 for `ParseQii`),
  `MaxNameListInputBytes` 4 MiB (±1), `MaxNameListRecords` 131072 (±1,
  `ErrTooManyRecords`), existing `MaxLineBytes` 64 KiB unchanged for existing
  parsers. Boundary+1 fails closed with no partial result.
- **Output cap:** `TestOrphanSelectionOutputCap` constructs snapshot/selection
  data whose canonical encoded output crosses 16 MiB and asserts
  `policy.refused`/`graph_limit_exceeded`, no truncated candidate/protected
  arrays, no plan, no elevation/logs.
- **Performance/bounds tests:** `TestOrphanSelectionIterativeDeepChain` builds a
  16,384-package acyclic chain and a 16,384-member cycle/deep reachable chain
  (within caps) and asserts exact result without recursion stack overflow.
  `TestOrphanSelectionNearCapWorkBound` builds near-cap relation/provenance
  fixtures with many providers/satisfiers but bounded total entries and asserts
  completion without all-pairs blowup/hang; one-time literal/provides indexes
  and cached normalized snapshot/policy digests are required (no repeated
  digest recomputation per node). Use deterministic near-cap fixtures with
  `context.WithTimeout`/test deadline only as a hang guard, not tight wall-clock
  assertions; no sleeps. A package-internal work-counter test hook MAY be used
  to assert bounded matching/digest passes but MUST NOT change production
  semantics/exports.
- **Target/helper defense:** planner `TestOrphanTargetCaps`
  (`internal/plannerbridge/orphans_caps_test.go`) asserts `policy.refused`/5
  `target_limit_exceeded` details with operation/reason before any execution
  decision. `TestOrphansDirectHelperDefense` (`internal/app/orphans_test.go`)
  invokes the existing elevation/helper request validation directly with 257
  and synthetic over-byte remove names, asserting `helper.rejected` (5) before
  any spawn/elevation and no batch splitting; existing
  `internal/helperproto/protocol_test.go::TestRequestLimitsAndOwnership` and
  `internal/elevation/elevation_test.go` contract tests remain green unchanged.

## 4. Parser, strict config, acquisition, preflight, and runner tests

### 4.1 Strict parser contract (`internal/pacparse`)

Normative additions/behavior: `ParseQii`, `ParseQiiReader`,
`ParseQiiInstallReason`, `ParseNameList`, `ParseNameListReader`,
`ErrDuplicatePackage`, `ErrTooManyRecords`, and caps `MaxQiiInputBytes = 16
MiB`, `MaxQiiRecords = 16384`, `MaxQiiLineBytes = 1 MiB`,
`MaxNameListInputBytes = 4 MiB`, `MaxNameListRecords = 131072`. Existing
`ParseInfo`/existing parser behavior and `MaxLineBytes = 64 KiB` remain
unchanged for existing callers; `ParseQii` reuses the existing grammar and
adds strict required-field checks.

| Test (file) | Inputs/vectors | Required pass conditions |
| --- | --- | --- |
| `TestParseQiiValidFixtures` (`internal/pacparse/orphans_test.go`) | Checked-in valid `-Qii` fixtures with multiple packages, fields in pacman order, `None` sentinels, continuations for `Optional Deps`, versioned depends/provides/optdepends, epoch/pkgrel versions, valid names (255 bytes), optional markers `[installed]`/`[installed: version]`, backup statuses `[modified]`, `[unmodified]`, `[unreadable]`, `[missing]`. | Every package record parses with raw name/version/arch/provides/depends/optdepends/backup text; `None` -> non-nil empty slices; absent optional description preserved correctly; field order/provenance preserved; no synthesized fields; backup `[unreadable]` accepted exactly; fixtures unchanged. |
| `TestParseQiiInstallReasonMapping` | `ParseQiiInstallReason` values: missing/empty string and `"0"` -> `explicit`; `"1"` -> `dependency`; `"Unknown"`, arbitrary other non-empty text -> `unknown`; plus `ParseQii` required `Install Reason` label absent/empty/duplicate/continuation. | Raw mapping is exact: missing/0 -> explicit, 1 -> dependency, any other non-empty -> unknown (never dependency); `ParseQii` still requires the output label and rejects missing/duplicate/continuation/empty-value malformed output. |
| `TestParseQiiRequiredFieldsAndArchitecture` | Missing each of `Name`, `Version`, `Architecture`, `Install Reason`, `Depends On`, `Optional Deps`, `Provides`, `Backup Files`; literal `Architecture: None`; duplicate scalar/list fields; scalar continuation on `Architecture`/`Install Reason`; valid `None` sentinels; wrong block boundaries. | Missing required field fails typed missing-field error; duplicate fails `ErrDuplicateField`; scalar continuation fails; `Architecture` `None` rejected; invalid architecture token rejected; `None` only valid for list fields; no partial records returned. |
| `TestParseQiiDuplicatesControlsAndBounds` | Two blocks with same package `Name`; duplicate fields within block; NUL/DEL/ESC/C0/C1 controls; invalid UTF-8; BOM; CRLF; blank continuation; missing space after colon; oversized label/value; non-ASCII; 255/256-byte name/version boundary; exact `MaxQiiLineBytes` and +1; exact `MaxQiiInputBytes` and +1; exact `MaxQiiRecords` (16384) and 16385; existing `ParseInfo` boundary 64 KiB unchanged. | Duplicate package fails `ErrDuplicatePackage` (wrapped/sentinel matchable); controls/UTF-8/BOM/CRLF/grammar violations fail typed parse errors; name/version/arch bounds enforced; `MaxQiiLineBytes` accepted at exact boundary and rejected +1; input bytes and record count exact boundaries accepted/rejected (record overflow rejects with `ErrTooManyRecords`); existing `ParseInfo` 64 KiB behavior unchanged; no partial records. |
| `TestParseBackupAndOptionalEntries` | `ParseBackupEntry`/`PackageFromInfo` for absolute clean paths, all four suffixes, missing/unknown suffix, control/invalid path, >4096 path / >4112 entry; optional markers `[installed]`, `[installed: version]`, malformed marker, epoch colon in dep version, `": "` description, missing description, description exactly 4096 accepted / 4097 rejected, entry exactly 6144 accepted / 6145 rejected. | Backup statuses accepted exactly `modified\|unmodified\|unreadable\|missing`; malformed/unknown suffix fails `installed_metadata_invalid`; backup metadata graph-inert and excluded from snapshot digest (Section 5.2); optional markers stripped/presentation-only; description/entry caps exact; invalid tokens fail closed; no control/UTF-8 leak. |
| `TestParseNameListValidAndInvalid` | One valid name per line, unsorted names, duplicate names, 255-byte name, trailing final LF, internal/leading/trailing blank line, whitespace padding, extra columns, control/invalid UTF-8, leading `-`/`.`, repo/constraint tokens, path, >255 name, line exactly `MaxLineBytes` and +1, input exactly 4 MiB and +1, records 131072 and 131073 (`ErrTooManyRecords`). | Valid names validate, dedupe, and sort bytewise to non-nil empty/names slice; duplicate lines allowed; final LF normal; all invalid lines rejected typed; exact caps enforced before unbounded allocation; >records fails `ErrTooManyRecords`; empty input parses as empty slice (acquisition then fails closed when repos configured); no partial set. |
| `TestLocalSnapshotFixtureIntegrity` | Checked-in `internal/pacparse/testdata/orphans/` manifest. | Every recorded file exists, SHA-256/size matches manifest, provenance fields complete (synthetic, command, LC_ALL/LANG C, versions, LF, creation date); no host-derived fixture; drift fails. |
| `FuzzParseQii`, `FuzzParseNameList` (`internal/pacparse/fuzz_test.go`) | Arbitrary bytes/strings seeded with valid, invalid, boundary, and R-21 fixtures; no external I/O. | No panic/hang; bounded reads/allocation; errors typed; valid parse deterministic; failure seeds committed under the matching `testdata/fuzz` directory. |

### 4.2 Strict config, bounded acquisition, preflight, and error mapping (`internal/orphanacq`)

`internal/orphanacq` owns strict config adaptation via
`pacmanconf.LoadStrict`/injected loader, read-only preflight, the two-query
runner sequence, parser delegation, and snapshot/installed-state construction.
No `internal/officialsearch` acquisition code/tests are added or modified.

**Strict config tests (`strict_config_test.go`):**

- `pacmanconf.LoadStrict(path)` rejects unmatched `Include` globs and duplicate
  repository section names; rejects non-absolute explicit `DBPath`; rejects
  empty or missing `Architecture` with no host fallback; compiles `HoldPkg`
  with the orphan fnmatch compiler and rejects invalid/unsupported/over-limit
  patterns (count 64, per-pattern 256 bytes, total 4096 bytes) with
  `config.syntax` (3). Existing `pacmanconf.Load` behavior and existing config
  tests remain unchanged for ordinary commands.
- `TestStrictConfigIncludeAndRepoFailures`: unmatched include, duplicate repo
  section, invalid repo/name, malformed syntax -> `config.syntax` (3).
- `TestStrictConfigArchitectureAndDBPath`: empty/missing Architecture (no host
  fallback; assert host arch not substituted), non-absolute/`.`/`..` DBPath ->
  `config.syntax` (3); valid absolute clean config accepted.
- `TestStrictConfigHoldPkgRules`: supported patterns accepted; unsupported
  syntax/over-limit -> `config.syntax` (3) before queries.
- `TestOrphanConfigLoaderFailures`: injected loader nil/returns ordinary
  error (missing/unreadable config or I/O failure)/nil config ->
  `config.unreadable` (3), reason `pacman_config_unreadable`, no queries, no
  fallback defaults; strict parse/validation failures returning
  `StrictSyntaxError`/`ErrStrictSyntax` map `config.syntax` (3) instead; app
  default wiring uses fixed host
  `/etc/pacman.conf` via `pacmanconf.LoadStrict` (static/AST test asserting no
  `PSCKU_*`/CLI/env/config path override seam and no config-path link-time
  override; no host read in tests).
- `TestNoProductionConfigPathSeam`: repository/AST assertion that
  `Deps.LoadOrphanConfig` is the only injection and `RunMain` default is fixed
  `LoadStrict("/etc/pacman.conf")`; built-binary tests do not pass config paths.

**Acquisition query tests (`acquire_test.go`):**

- `TestOrphanSnapshotArgsExactReadOnly`: exact two invocations through the same
  runner: first name `"pacman"` args exactly `["-Qii","--color","never"]`,
  second `"pacman"` args exactly `["-Slq","--color","never"]`; no operands,
  `--`, `-Sy`/`-y`, `-S`/`-R`/`-U`/`-w`, `--config`/`--root`/`--dbpath`/
  `--cachedir`/`--hookdir`/`--gpgdir`/`--logfile`, `--noconfirm`, shell,
  elevation, or sync refresh; exactly 2 calls on success; no extra calls.
- `TestAcquireOrphanSnapshotSequenceAndShortCircuit`: valid fixtures yield
  sorted/deduped snapshot/installed state; first `-Qii` failure prevents
  `-Slq` call; first success + second failure fails; no config/state/cache
  writes; no elevation object/call.
- `TestAcquireOrphanSnapshotContextCancellation`: canceled before first call
  -> `cancelled` (5), 0 calls; canceled between calls (hook cancels after first)
  -> `cancelled` (5), exactly 1 call; canceled during second call -> `cancelled`
  (5), no partial snapshot, no follow-up plan; no raw context text in details.
- `TestAcquireOrphanSnapshotStderrFailClosed`: exit 0 with non-empty stderr
  (even with valid stdout) fails the query for both queries with exact mapping
  (`-Qii` -> source.unavailable/3 `local_db_unavailable`; `-Slq` ->
  source.unavailable/3 `sync_db_unavailable`), no stderr text parsed, echoed,
  or logged; exit 0 empty stderr valid stdout succeeds.
- `TestAcquireOrphanSnapshotZeroReposAndEmptySyncFailClosed`: config with zero
  configured repositories fails `source.unavailable` (3) reason
  `sync_repository_missing` before queries; configured repos with empty `-Slq`
  stdout or invalid names fail `source.unavailable` (3) reason
  `sync_db_unavailable` before selection; `include_foreign=true` never changes
  either failure; never all-foreign success.
- `TestAcquireOrphanSnapshotPerQueryCaps`: fake runner result stdout/stderr
  over `-Qii` 16 MiB/1 MiB or `-Slq` 4 MiB/1 MiB rejected by acquirer with
  exact bounded query-failure mapping (`source.unavailable` 3 reason
  `local_db_unavailable` for `-Qii`, `sync_db_unavailable` for `-Slq`); even
  fake results exceeding per-query cap fail closed before parsing; within-cap
  malformed output maps `policy.refused`/`installed_metadata_invalid`.

**Preflight tests (`preflight_test.go`):**

- `TestPreflightReadOnlyTreeAndNoWrites`: temp DB tree; before/after
  `snapshotTree` identical; no `db.lck` created/probed/removed; no directory
  creation on failure; preflight runs before any runner call.
- `TestPreflightMissingUnsafeMalformedPaths`: missing/symlink/non-dir
  `<DBPath>/local` -> `source.unavailable` (3) reason `local_db_unavailable`;
  `<DBPath>/local/ALPM_DB_VERSION` valid markers are regular readable
  non-symlink files of size 1..32 bytes containing 1..18 ASCII decimal digits
  optionally followed by exactly one final LF: exact 1 digit (`9` or `9\n`)
  and exact 18 digits (accepted syntax; value 9 with leading zeros is valid,
  other 18-digit values fail `local_db_unavailable`) are accepted. Missing/
  symlink/non-regular/empty/33-byte/>32-byte/19-digit/32-digit/100-digit
  marker, double newline, newline-only, trailing space, non-decimal, or unreadable
  marker fails `source.unavailable` (3) reason `local_db_version_invalid`;
  missing `<DBPath>/sync` or missing configured `<repo>.db` -> `source.unavailable` (3)
  reason `sync_repository_missing`; symlink/non-regular/empty/corrupt sync
  `.db` -> `source.unavailable` (3) reason `sync_db_unavailable`; valid other
  integer ALPM marker/DB version (for example `0`, `8`, `8\n`, 18-digit
  non-9) fails `source.unavailable` (3) reason `local_db_unavailable`; no raw
  path/content in error text/details beyond bounded repo/field; root must be
  host `/` and DBPath absolute/clean (non-host rejected before query).
- `TestPreflightPermissionMapping`: chmod 000/ deny read cases for local dir,
  marker, sync dir/DB when euid != 0 -> `environment.permission` (3) reason
  `orphan_preflight_permission`; zero runner calls; permission tests skip with
  clear reason only if test process euid == 0.
- `TestPreflightUnsupportedMarkerVersion`: malformed ASCII marker syntax
  (non-digit, extra LF/space, 19+ digits, >32 bytes, empty) ->
  `source.unavailable` (3) reason `local_db_version_invalid`; valid other
  integer ALPM marker/pacman DB version (including 0, 8, and non-9 18-digit
  values) -> `source.unavailable` (3) reason `local_db_unavailable`; supported
  marker `9`/`9\n` accepted.

**Exact acquisition/query error mapping table (normative):**

| Condition | Error code (exit) | Exact reason/details |
| --- | --- | --- |
| `-Qii` nonzero exit, non-empty stderr on exit 0, or runner failure (other than cancel/missing binary/output limit) | `source.unavailable` (3) | reason `local_db_unavailable`; details operation `remove` + reason; never raw stderr |
| `-Slq` nonzero exit, non-empty stderr on exit 0, or runner failure | `source.unavailable` (3) | reason `sync_db_unavailable` |
| Missing fixed binary or missing/nil runner | `environment.missing_tool` (3) | fixed bounded non-empty reason (implementation constant; assert exact chosen token, never alternative codes/raw text); details bounded, no paths/env |
| Preflight `EACCES`/`EPERM` | `environment.permission` (3) | reason `orphan_preflight_permission` |
| Missing/unsafe preflight path, marker, or sync DB | `source.unavailable` (3) | missing/unsafe local dir `local_db_unavailable`; missing/malformed/unsafe marker `local_db_version_invalid`; unsupported valid marker/DB version `local_db_unavailable`; missing sync dir/configured repo DB/zero repos `sync_repository_missing`; symlink/non-regular/empty sync DB `sync_db_unavailable` |
| Clean-stderr malformed `-Qii` or `-Slq` output (parser error/duplicate/control/UTF-8/record/input/line cap) | `policy.refused` (5) | reason `installed_metadata_invalid`; no raw output; no plan/elevation/logs |
| Zero configured repositories | `source.unavailable` (3) | reason `sync_repository_missing` |
| Configured repositories with empty/invalid `-Slq` names | `source.unavailable` (3) | reason `sync_db_unavailable` |
| Unsupported ALPM marker / pacman DB version | `source.unavailable` (3) | reason `local_db_unavailable` |
| Caller context cancellation/deadline | `cancelled` (5) | bounded cancel details; no partial snapshot/plan |
| Strict config load/read failure: nil loader/config, missing/unreadable host config file, or loader I/O error | `config.unreadable` (3) | reason `pacman_config_unreadable`; no defaults |
| Strict config syntax/Architecture/DBPath/HoldPkg rule failure (`StrictSyntaxError`/`ErrStrictSyntax`) | `config.syntax` (3) | fixed bounded reason/detail; no query |
| Non-host adapted root / raw `RootDir` not empty or exactly `/` (aliases rejected) | `policy.root_override_denied` (5) | details exactly `{"operation":"remove","reason":"alternate_root_unsupported"}` |

**Strict config / root identity tests in orphanacq:** test config RootDir `""`
and `"/"` accepted; `RootDir:"/alt"` and alias forms `//`, `/.`, `/./`,
`/tmp/..`, `/a/../..` rejected; kind != `HOST`, `RootPath != "/"`,
`AllowsHostMutation != true`, relative/unclean DBPath reject closed before any
runner query with exact code/reason above (aliases map
`policy.root_override_denied`); wrapped/joined bare `ErrStrictSyntax` maps
`config.syntax` field `config`, concrete strict errors preserve sanitized
reason/field, unsafe/overlong fields are sanitized, and joined non-strict
errors stay `config.unreadable`; config fingerprints preserved in snapshot.

### 4.3 Bounded production runner tests (`internal/pacman/limited_runner_test.go`)

The production `LimitedExecRunner` in `internal/pacman/limited_runner.go` MUST
execute fixed `/usr/bin/pacman` (never PATH lookup), cwd `/`, stdin nil,
environment allowlist exactly `LC_ALL=C` and `LANG=C` (no `PATH`, `LD_*`,
`BASH_ENV`, `PACMAN_AUTH`, `SUDO_*`, `PSCKU_*`, proxy, secrets, or `COLUMNS`),
bounded capture with `-Qii` stdout 16 MiB / stderr 1 MiB and `-Slq` stdout
4 MiB / stderr 1 MiB, per-query deadline 10 s and total acquisition deadline
20 s, cancellation-signal-aware context propagation, and drain/discard/kill/
wait with `WaitDelay` so no child remains running/reaped on cap overflow or
timeout. Internal deadline expiry maps through the query table
(`source.unavailable`/local or sync reason); caller cancellation maps
`cancelled` (5).

Required tests:

- `TestLimitedExecRunnerFixedExecutableAndEnv`: assert production executable
  constant/default is `/usr/bin/pacman` and no PATH lookup/override; using a
  package-internal test-only substitution of executable path to a test-owned
  helper executable in `t.TempDir()` (never exported, never reachable from
  CLI/env/config), assert helper observes `cwd == "/"`, stdin nil/empty, env
  contains exactly `LC_ALL=C` and `LANG=C` (even when test process has hostile
  env variables including `PATH`, `LD_PRELOAD`, `BASH_ENV`, `PSCKU_*`,
  `NO_COLOR`, `COLUMNS`, proxy/secret canaries); assert no host
  `/usr/bin/pacman` execution.
- `TestLimitedExecRunnerCapsAndCleanup`: stdout/stderr exact cap accepted and
  cap+1 fails `ErrOutputLimit`/bounded error with bounded captured data;
  helper writes beyond cap/blocks; assert child is killed, drained/discarded
  boundedly, waited via `WaitDelay`, and no running/reaped child remains (PID
  liveness check or helper exit marker within deterministic timeout); no
  deadlock on large output.
- `TestLimitedExecRunnerDeadlineAndCancellation`: use package-internal
  test-only shortened deadline substitution (production constants asserted
  exactly 10 s per query / 20 s total, non-configurable by CLI/env/config) to
  test internal per-query timeout and total deadline expiry kill/wait bounded
  error mapping; caller context cancellation before/during execution stops
  child, maps cancellation, cleans up; nil context/canceled context behavior
  deterministic without panic; no hangs/leaks.
- `TestLimitedExecRunnerMissingBinaryAndResultContract`: missing fixed
  executable returns bounded missing-tool error (no raw path/env leak); normal
  exit/result mirrors existing `ExecRunner` contract; nonzero exit includes
  bounded exit code only.
- Coverage helper hygiene: the test-only `limitedDisableHelperCoverageWarning`
  helper sets `GOCOVERDIR` only after the helper body returns and only when
  unset, preventing `go test -cover ./internal/pacman` helper stderr warnings
  without changing the sanitized environment observed by the helper or any
  production behavior.
- `TestLimitedExecRunnerNoPublicOverrideSeam`: AST/export check that no
  exported option/field/env/config path can loosen caps, choose executable,
  change cwd/env allowlist, or extend deadlines; only `MaxStdoutBytes`/
  `MaxStderrBytes` cap fields (production wiring uses fixed larger/required
  values) and unexported test-only hooks exist. Existing `ExecRunner` defaults
  for other commands remain unchanged (`backend_test.go` unchanged/green).

## 5. Planner bridge request, selection, digest, and revalidation tests

### 5.1 Request and selection context

The planner request MUST carry (or expose via an equivalent validated
selection-context object) orphan mode, `include_foreign`, `include_optional`,
and canonical sorted unique non-nil `keep`; existing operation/targets/dry-run/
offline/noninteractive/consent fields remain compatible. Orphan mode is
mutually exclusive with explicit target operands; selection-only input has
zero targets. The planning input carries installed packages with reason
depends/optdepends/provides/version/arch and sync-literal-name/config/root
snapshot in `OrphanContext`; existing `InstalledPackage`/`ResolvedConfig`/
`InstalledState`/`Catalog` fields remain backward compatible and ordinary
canonical bytes unchanged (new fields omitted when nil/empty and appended at
end of existing structures).

| Test (file) | Vectors | Required pass conditions |
| --- | --- | --- |
| `TestParseOrphanRequestAndSelectionContext` (`orphans_request_test.go`) | `remove --orphans` with zero targets; each opt-in; canonical sorted keep names including 255-byte/`@`/`_`/`+`/`-`/`.` internal; keep from duplicate CLI values after app dedup; option ordering/dry-run/real/offline. | Request accepted with exact canonical orphan/opt-in/keep fields; keep sorted unique non-nil, `[]` when empty; dry-run/real/offline excluded from request digest identity but preserved where applicable; zero targets required; option order irrelevant. |
| `TestOrphanRequestValidationAndConflicts` | Explicit remove targets + orphan selection; empty/unsorted/duplicate defensive selection; invalid keep names (`-x`, `.x`, `a/b`, `a>=1`, whitespace, control incl Unicode Cc/Cf, invalid UTF-8, >255, non-ASCII); keep >256 distinct/>65,536 bytes; keep/opt-in without orphan (CLI/app); explicit zero-target remove; non-installed keep at selection/app. | Explicit targets + selection fails `usage.invalid_argument` (2) before config/runner (CLI/app details `{"command":"remove","option":"--orphans","argument_index":<first operand index>}`); empty/control keep fails `usage.invalid_argument` (2) (parser option validation for empty/NUL/ASCII C0/DEL; step 9 for Unicode Cc/Cf controls and invalid UTF-8); malformed keep fails `usage.invalid_target` (2) details `{"option":"--keep","value_index":n}`; over-cap fails `usage.invalid_argument` (2) details `{"option":"--keep","reason":"too_many_values"}` for count or `{"option":"--keep","reason":"value_bytes_exceeded"}` for bytes; non-installed keep fails `package.not_found` (4) details `{"operation":"remove","targets":[sorted missing keep names]}` before elevation/logs; ordinary `remove` still requires >=1 target. |
| `TestCrossModeRequestIdentity` | Same package names as ordinary explicit remove targets vs orphan mode with keep; same candidate set via different keep/opt-in selections. | Orphan selection fields change request/context/plan digest; explicit remove never enables orphan policy; orphan request never behaves as explicit target removal; cross-mode `--plan-digest` reuse fails `plan.stale` (5). |
| `TestOrphanRequestDryRunRealOfflineDigestParity` (`orphans_digest_test.go`) | Same orphan request dry-run=true vs real vs offline dry-run; presentation/consent/TTY/yes varied; same snapshot/policy. | Request digest and Plan digest identical across dry-run/real/offline dry-run; offline excluded from orphan canonicalization unlike ordinary remove; plan nodes/diagnostics/candidate order identical except authorization flags; freshness changes never alter digest. |
| `TestZeroTargetOrphanRequest` | Orphan request with no candidates (all protected); ordinary explicit remove zero targets. | Orphan zero-target resolves to `PlanResolved` with zero nodes/actions, no blocking diagnostics, stable deterministic digest, valid no-op authorization path; ordinary explicit remove zero targets remains `usage.missing_argument` (2). |
| `TestOrphanRequestKeepCaps` | Direct selection boundary 256 distinct/65,536 bytes accepted; 257 distinct or >65,536 bytes rejected; canonicalization/idempotence. | Exact `usage.invalid_argument` reasons `too_many_values`/`value_bytes_exceeded` at request/selection layer; no runner/elevation/logs; no truncation. |

### 5.2 Selection context, resolution, snapshot drift, and digests

| Test (file) | Vectors | Required pass conditions |
| --- | --- | --- |
| `TestResolveOrphanPlanFixtures` (`orphans_plan_test.go`) | Algorithm fixtures ported through plannerbridge (`InstalledPackage`, config HoldPkg, sync set, request keep/opt-ins); representative R-01..R-21. | Plan status/nodes/actions match algorithm contract; nodes are `ActionRemove`, phase remove, sorted bytewise, `OrphanCategory` exact; no install/upgrade nodes; no `-s`/`-c` expansion; blocked plans for unknown reason/self-edge/corrupt metadata/missing config/sync/dependency invariant with no executable nodes/plan; exact final policy.refused reasons. |
| `TestOrphanPlanKeepAndOptIn` | Request keep closure; include_foreign false/true; include_optional false/true; combined flags; duplicates/order canonical. | Defaults protect; opt-ins expand only named class with warnings/diagnostics; keep closure remains protected with opt-in; explicit/unknown/hold never candidates; plan nodes/diagnostics deterministic ordered; canonical keep order irrelevant. |
| `TestOrphanPlanHoldPkgParity` | Shared supported fnmatch table; held target cannot be candidate; held package reachable/cascade; unsupported/malformed/over-limit pattern; match work cap; ordinary planner HoldPkg target remove. | Orphan mode never includes held package; supported subset matches table; unsupported/over-limit fails `config.syntax` (3) before plan; work cap fails `policy.refused` (5) `graph_limit_exceeded` no plan; ordinary planner HoldPkg/path.Match behavior unchanged; no auto-confirm. |
| `TestOrphanPlanFailureClosed` | Unknown reason; malformed installed metadata/version/provides/depends/optdepends/backup/arch; duplicate installed names; sync snapshot identity mismatch; context mismatch; installed selection mismatch; dependency-preservation failure; self-edge; target caps | No `PlanResolved` executable plan on corrupt/unknown/unsupported input; exact CLI-final mappings: `policy.refused` (5) reason `installed_reason_unknown` / `installed_metadata_invalid` / `dependency_preservation_failed` / `target_limit_exceeded` / `graph_limit_exceeded`; `config.syntax` (3); `package.not_found` (4); `state.unresolved_operation` (5); no elevation authorization; exact details operation/reason. |
| `TestOrphanContextDigestSnapshotDrift` (`orphans_digest_test.go`) | Base orphan fixture mutated one input at a time: installed package added/removed/version/arch/reason changed; depends/optdepends/provides changed; backup path/state changed; sync literal added/removed (foreign flip); repo order changed; config/DBPath/architecture/HoldPkg/policy fingerprint changed; HoldPkg pattern changed; keep added/removed/reordered/duplicated; include flags flipped; offline/dry-run/real/yes/TTY/freshness-age changed; operation mode. | Included mutations change Snapshot/Context/Plan digest; backup state/path changes do NOT change snapshot/plan digest; keep order/duplicates, offline, dry-run/real, yes, TTY/presentation, freshness age do NOT change digest; cross-mode changes digest; no semantic mutation silently ignored; domain-separated orphan digest cannot equal ordinary remove digest for same package names. |
| `TestOrphanPlanDigestCanonicalizationAndStability` | Repeated resolution; reordered installed/depends/provides/optdepends/sync/keep slices; golden digest fixtures `internal/plannerbridge/testdata/orphans/golden_digests.json`; ordinary remove golden bytes. | Repeated/permuted resolution identical; canonical plan bytes exclude `plan_digest`/authorization; golden digests match exactly (no auto-update CI); format `sha256:<64 lowercase hex>` length 71; ordinary remove canonical JSON/digests byte-identical to v0.4 fixtures, new omitempty fields absent when nil/empty and appended at end when present. |
| `TestOrphanPlanRevalidationChangesStale` | Preview context vs changed revalidation context: new/removed package, reason flip, dependency/optdepends/provider change, sync snapshot drift flipping foreign, HoldPkg/keep/opt-in/config/root fingerprint change, unresolved op appears, backup-only change. | Semantic drift fails revalidation with `plan.stale` (5) reason `plan_context_drift`; backup-only/age/presentation change does not drift; no authorization of mutated target set; no elevation/logs; exact expected/actual digest details when available. |
| `FuzzParseOrphanSelection` (`orphans_fuzz_test.go`) | Arbitrary keep/opt-in text, duplicate/order/caps/control/UTF-8 names, malformed selection inputs; bounded/no I/O. | No panic/hang/unbounded allocation; valid selections canonical/equal; invalid fail typed exact code/reason; seeds committed. |

Golden digest fixture layout/provenance and update policy: as Section 2.3 item
3; CI has no regeneration path; changing a golden digest requires review and a
visible fixture diff.

## 6. CLI grammar, help, conflicts, applicability, validation order

### 6.1 Normative option metadata and behavior

| Option | Arity | Applicability | Validation/behavior |
| --- | --- | --- | --- |
| `--orphans` | flag, single-occurrence | `ApplicabilityIgnored` help/version; `Allowed` only `remove --orphans` path; Unsupported elsewhere | Selects orphan mode; zero operands required; repeated occurrence `usage.conflict` (2); boolean `=value` `usage.invalid_argument` (2); applies dry-run and real; help/version short-circuit. |
| `--include-foreign` | flag, single-occurrence | `ApplicabilityIgnored` help/version; `Allowed` only with `--orphans` on `remove`; Unsupported elsewhere | Requires `--orphans`; on `remove` without `--orphans` step 5 `usage.missing_argument` (2) missing `"--orphans"` takes precedence over Unsupported; repeated conflict; other commands `usage.unsupported_flag` (2). |
| `--include-optional` | flag, single-occurrence | Same as `--include-foreign` | Same dependency/conflict/applicability; relaxes only optional protection. |
| `--keep <pkg>` | value, repeatable | Same as `--include-foreign` | Repeatable; duplicates allowed/deduped only after each raw occurrence validates; separate-form value beginning `-` -> parser `usage.missing_argument` (existing); empty/control -> `usage.invalid_argument` (2) (empty/NUL/ASCII C0/DEL at parser option validation; Unicode Cc/Cf controls and invalid UTF-8 at step 9); other malformed package name -> `usage.invalid_target` (2) details `{"option":"--keep","value_index":<1-based occurrence>}`; raw caps 1024 occurrences / 65,536 raw bytes before dedup and 256 distinct after dedup at step 9 -> `usage.invalid_argument` (2) details `{"option":"--keep","reason":"too_many_values"}` (occurrence or distinct count) or `{"option":"--keep","reason":"value_bytes_exceeded"}` (raw byte sum); without `--orphans` step 5 `usage.missing_argument` (2). |

Help/usage expectations:

- `pscku remove --help`/`help remove` documents both exact usage lines:
  `pscku remove <pkg>... [options]` and
  `pscku remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]... [options]`;
  lists all four new options with descriptions; states orphan mode takes no
  operands and that `--include-foreign`/`--include-optional`/`--keep` require
  `--orphans`; MUST NOT advertise `--recursive`, `--no-save`, or helper/pacman
  flags.
- Root help order unchanged (`search`, `info`, `install`, `remove`, `upgrade`,
  `upgradeable`, `list`, `source`, `aur`, `cache`, `logs`, `repair`, `doctor`,
  `version`, `help`); `remove` stays one command line; no new group.
- New options on non-`remove` commands are recognized but inapplicable ->
  `usage.unsupported_flag` (exit 2), not `usage.unknown_flag`; help/version
  ignore them once path is valid (`remove --orphans --help --bogus` exits 0
  help).
- Parser Option/Result structures MUST retain occurrence and argument/value
  index metadata sufficient to emit exact `argument_index` and `value_index` at
  step 9 and later; tests assert exact index values with options before/after
  command and duplicate flags.

### 6.2 CLI test matrix (`internal/cliargs/orphans_test.go` + `parse_test.go`)

| Test (file) | Cases | Expected outcome |
| --- | --- | --- |
| `TestOrphansOptionsMetadataAndHelp` | `AllOptions` contains exact 4 new option specs; `LookupOption`/`OptionsForCommand("remove")` include them; metadata arity/repeatability/descriptions; root/remove/help text checks; group help unchanged; option count 33. | Metadata/arity/repeatability/descriptions exact; `OptionsForCommand("remove")` includes allowed new options; help lists both usage forms and constraints; deterministic text; no unsupported/recursive/no-save advertisement. |
| `TestOrphansGrammarPlacementAndTerminator` | `remove --orphans`; options before/after command; `--` terminator; `remove -- --orphans` yields operand `--orphans` with `Orphans=false`; `--keep pkg`; `--keep=pkg`; `--keep -x`; `--keep=-x`; `--keep=`; `--source auto/official/external/aur/bogus/missing` with mutation/help; `--orphans=true`; `--include-foreign=true`. | Valid forms parse exact options/operands; after `--` tokens are operands; `--keep` leading-dash separate form `usage.missing_argument`; `--keep=-x` malformed `usage.invalid_target` with value_index; `--keep=`/empty/control `usage.invalid_argument`; `--source` unknown/invalid enum `usage.invalid_argument`, missing value `usage.missing_argument`; valid `--source external|aur` stays policy exception, valid `auto|official` reaches applicability `usage.unsupported_flag`; boolean `=value` `usage.invalid_argument`; no panic. |
| `TestOrphansApplicabilityAndUnsupported` | `--orphans`, `--include-foreign`, `--include-optional`, `--keep x` on non-`remove` commands (search/info/install/upgrade/upgradeable/list/source/aur/cache/logs/repair/doctor/version/help). | Operational non-remove commands -> `usage.unsupported_flag` exit 2 (after syntax/conflicts/policy) with exact details command/option/argument_index; help/version ignore them (`OutcomeHelp`/`OutcomeVersion`, exit 0); `ApplicabilityOf` returns ignored for help/version, allowed only remove path, unsupported otherwise. |
| `TestOrphansConflictAndDependencies` | `--orphans` + explicit operand (validation step 9 not CLI conflict); `--include-foreign` without `--orphans`; `--include-optional` without `--orphans`; `--keep x` without `--orphans`; repeated `--orphans`; repeated include flags; duplicate `--keep` values; `--source external`/`aur` with orphan; `--kind pacman-repo`; `--config`+`--no-config`; `--quiet`+`--verbose`; `--recursive`/`--no-save` with orphan. | Duplicates/conflicts -> `usage.conflict` (2); dependent flags without orphan -> `usage.missing_argument` (2) details `command:"remove"`, earliest offending option, `missing:"--orphans"`, exact `argument_index`; duplicate `--keep` values allowed (not conflict) and deduped after validation; pre-config source/kind -> `policy.source_unsupported` (5) per step 3; unknown recursive/no-save -> `usage.unknown_flag` (2) everywhere; existing conflicts unchanged. |
| `TestOrphansKeepValuesAndRawCaps` | `--keep` 1..255 bytes allowed charset; 256 bytes; empty; spaces/tabs/newline/NUL/ESC/control; Unicode Cc/Cf controls (C1 U+0085, bidi/format U+202E/U+061C); invalid UTF-8; leading `.`/`-`; bare `-`; slash; `repo/pkg`; constraint operators; missing value; `--keep=-x`; duplicate identical valid values; 1024 vs 1025 raw occurrences (duplicates and distinct); 256 vs 257 distinct; raw byte sum 65,536 vs 65,537 including duplicates; invalid duplicate after valid occurrence with 1-based value_index; caps at step 9 after config. | Valid values preserved with deterministic canonical order after dedup; invalid separate-form leading dash `usage.missing_argument`; empty/control `usage.invalid_argument` (empty/NUL/ASCII C0/DEL parser option validation; Unicode Cc/Cf and invalid UTF-8 step 9 with option/value_index); malformed `usage.invalid_target` details exact `value_index` occurrence; raw occurrence/distinct cap `usage.invalid_argument` details `{"option":"--keep","reason":"too_many_values"}`; raw byte cap reason `value_bytes_exceeded`; validation of every occurrence occurs before dedup (invalid later duplicate still fails); duplicates accepted/deduped only after validation; raw caps enforced at step 9; no untrusted value echoed. |
| `TestOrphansRootCombination` | `remove --orphans --root <valid abs>` dry-run/real; `--root` before/after command; `--root` with missing value; duplicate `--root`; invalid root syntax; `remove --root` ordinary dry-run retained; help/version with `--orphans --root`. | All `--orphans --root` with valid root -> `usage.unsupported_flag` (2) at step 4 details command `"remove"`, option `"--root"`, exact `argument_index`, before euid/config/alternate DB; parser syntax/missing/duplicate earlier; ordinary `remove --root --dry-run` unchanged; help/version exit 0. |
| `TestOrphansValidationOrder` | Table-driven full 13-step cases including euid/config/runner instrumentation at app layer: unknown flag + orphan; conflicts; `--source external remove --orphans --include-foreign`; `--kind pacman-repo remove --orphans`; `--root` + `--orphans` with euid0; `--include-foreign remove` without orphan; `remove --orphans extra` non-TTY real vs dry-run; euid0 with operand; dry-run invalid config + operand; missing keep + invalid config; supplied mismatched digest + prompt/second snapshot; help + unknown flag; version + invalid operational flag; `remove --orphans app --help`. | Exact step precedence: 1 syntax/help/version (including `--source` invalid enum `usage.invalid_argument` and missing value `usage.missing_argument`) -> 2 conflicts -> 3 policy.source_unsupported (5) for `--source external|aur`/`--kind pacman-repo` -> 4 applicability incl `--root` usage.unsupported_flag (2) and valid `--source auto|official` usage.unsupported_flag (2) on mutations -> 5 option dependency usage.missing_argument (2) -> 6 euid policy.root_execution_denied (5) -> 7 real CLI offline/unattended/elevation -> 8 config.syntax/config.unreadable (3) or effective offline -> 9 operand/keep validation (`usage.invalid_argument` details for operand, keep errors including Unicode Cc/Cf/invalid UTF-8) -> 10 snapshot/plan/package.not_found (4) -> 11 plan.stale (5) -> 12 dry-run/no-op or confirm/revalidate -> 13 execute/log. Assert no config/runner/planner side effects before the failing stage; real non-TTY/euid precede step 9; dry-run config errors precede step 9; supplied digest mismatch precedes prompt/second snapshot/elevation/logs; help wins after valid path. |

### 6.3 Deterministic validation order (normative test oracle)

All executed `remove --orphans` invocations proceed exactly:

| Step | Check | Failure |
| --- | --- | --- |
| 1 | Pure argv/value syntax, unknown commands/options (`--recursive`/`--no-save` unknown), missing values, boolean `=value`, help/version short-circuit. | `usage.*` (2) or help/version exit 0; no env/path/config access. |
| 2 | Duplicate/conflict checks. | `usage.conflict` (2). |
| 3 | Existing pre-config source/kind policy exceptions (`--source external`/`aur`, `--kind pacman-repo`). | `policy.source_unsupported` (5) as baseline. |
| 4 | Applicability including `--root` + `--orphans`. | `usage.unsupported_flag` (2), command `"remove"`, option `"--root"` for root combo. |
| 5 | Option dependencies (`--include-foreign`/`--include-optional`/`--keep` without `--orphans` on remove). | `usage.missing_argument` (2), `missing:"--orphans"`. |
| 6 | euid-0 gate. | `policy.root_execution_denied` (5), details exactly `{"command":"remove"}`; environment-free. |
| 7 | Real (not dry-run) pre-config mutation gates in order: CLI `--offline`, non-TTY/`--no-input`/unattended, missing elevation boundary. | `offline.refused` (3), `policy.unattended_unsupported` (5), `elevation.unavailable` (3); no prompt/elevation/logs. |
| 8 | pscku config/environment load (strict orphan config; syntax/validation `config.syntax`, missing/unreadable loader `config.unreadable`) and effective-config real offline refusal. | `config.syntax`/`config.unreadable` (3) / `offline.refused` (3). |
| 9 | Operand and keep validation: any operand with `--orphans`; keep syntax/value/dedup/raw caps. | `usage.invalid_argument` (2) details `{"command":"remove","option":"--orphans","argument_index":<first operand index>}`; keep `usage.invalid_argument`/`usage.invalid_target` exact details. |
| 10 | Read-only acquisition + plan + keep-installed lookup. Missing keep -> `package.not_found` (4) details `{"operation":"remove","targets":[<sorted missing keep names>]}`. | `source.*`/`config.*`/`policy.refused`/`cancelled` as Section 4/5/7. |
| 11 | Supplied `--plan-digest` comparison. | `plan.stale` (5), reason `plan_digest_mismatch`. |
| 12 | Dry-run/no-op return, or real preview -> confirmation unless `--yes` -> second full snapshot/plan revalidation. | `cancelled` (5) / `plan.stale` (5) reasons `revalidation_failed`/`plan_context_drift`. |
| 13 | Execution and post-boundary logging. | Existing helper/elevation/transaction mappings. |

### 6.4 Existing cliargs tests to update (exact)

- `TestUnknownCommandsFlagsAndSuggestions/unknown flags and removed options`
  (`internal/cliargs/parse_test.go`): remove `--include-foreign` and
  `--include-optional` from the "removed unknown flag" list; add assertions
  that they are known-but-dependent/unsupported; `--orphans`/`--keep` are
  known; `--recursive`, `--no-save`, `--aur`, `--no-aur`, `--allow-stale` stay
  unknown with hints.
- `TestApplicabilityMatrixEveryCommand`: command count stays 27; option count
  changes 29 -> 33; add new options to `remove` allowed map and assert
  `ApplicabilityUnsupported` for every other command (help/version ignored);
  representative unsupported/supported lists include the four new options.
- `TestHelpMetadataAndResolver`: option count 29 -> 33; repeatable option list
  adds `--keep` alongside `--fingerprint`, `--allowed-origin`, `--key-file`;
  remove help checks new usage/options; root common flags/order unchanged;
  every `OptionsForCommand` option appears in help.
- `TestParseValueOptionsAndDefaults`, `TestLeadingDashRuleAndBooleanRejection`,
  `TestRepeatedAndConflictingOptions`, `TestOptionDependenciesAndValueValidation`,
  `TestHelpTopicsAndVersion`, `TestAllOptionMetadataApplicabilityCoverage`,
  `TestDeterministicValidationOrderAndPreConfigRecognitions`: add `--keep`
  value parsing/raw bounds/indexes and boolean `=value` for new flags; add
  orphan dependency/conflict/policy precedence cases; preserve existing
  expectations. `TestOrphansValidationOrder` owns full 13-step coverage.
- `internal/cliargs/logs_test.go` and `logs_contract_extra_test.go`: dynamic
  `AllOptions()` loops now include 4 new options for `logs.*`/other commands;
  verify they are classified `ApplicabilityUnsupported` and rejected where
  accepted/rejected matrices expect; no hardcoded option counts there; update
  only if an exact expected list needs the new options.

## 7. App integration, outputs, warnings, logging, and in-process E2E tests (`internal/app`)

### 7.1 Fixture helpers

Add app-local helpers in `internal/app/orphans_test.go`:

- `orphanQiiBlock(...)`/`orphanQiiFixture(pkgs...)` producing valid `-Qii`
  output with `Name`, `Version`, `Architecture`, `Install Reason`, `Depends
  On`, `Optional Deps`, `Provides`, and `Backup Files` (including `None` and
  `[unreadable]` forms), generic fixture names only;
- `orphanSlqFixture(names...)` producing newline-delimited literal names;
- `orphanDBFixture(t, repos...)` creating absolute temp `<DBPath>/local` real
  dir, `<DBPath>/local/ALPM_DB_VERSION` regular file of size 1..32 bytes with
  valid content 1..18 decimal digits optionally followed by one final LF
  (normally `9\n`), `<DBPath>/sync` real dir, and `<DBPath>/sync/<repo>.db`
  regular files size >=1; optional deterministic mtime setting via `Chtimes`;
- `orphanConfigFixture(t, dbpath, repos, holdPkg...)` returning strict
  `*pacmanconf.Config` with host `/` RootDir, absolute clean DBPath, non-empty
  Architecture, configured repo order/HoldPkg; tests inject via
  `Deps.LoadOrphanConfig` (not `PacmanConfig` and never production config path
  seam);
- `orphanAppRunner(fixtures...)` returning fake `Runner` keyed on exact argv
  `["-Qii","--color","never"]` and `["-Slq","--color","never"]`; fails test on
  any unexpected argv, supports per-invocation snapshot sequences for
  drift/revalidation, cancellation/error hooks, records calls, never invokes
  host tools; assigned to `Deps.OrphanRunner`;
- `orphanAppEnv(t)` based on `newTestEnv(t)` wiring `LoadOrphanConfig`,
  `OrphanRunner`, `Elevation` fake, logger sink injection, `Euid`, `Now`/fixed
  clock, TTY/stdin, `LookupEnv` counter/panicking-or-counting env lookup,
  config-loader call counter/path-stat counter; `enableTTY()`/`setStdin()` as
  existing; `orphanTrackingReader` counts stdin reads.

### 7.2 App integration matrix

| Test (file) | Scenario/input | Required assertions (exact expected outcome) |
| --- | --- | --- |
| `TestOrphansValidationOrderAndGates` (`orphans_test.go`) | Full 13-step cases using injected counters; help/version with config missing; conflicts; source/kind; root+orphans with euid0 and valid root; dependency errors; euid0 variants; real non-TTY/`--no-input`/`--yes`; missing elevation; config load failure; effective offline; operand/keep validation; missing keep; digest mismatch; prompt/revalidation. | Exact step precedence and error code/exit/details from Section 6.3; counter zeros/order for config load, path stat, runner, stdin, elevation, logger, prompt; no side effects before failing step; help/version exits 0 with zero config/path/runner; real non-TTY/euid before step 9; dry-run config before step 9; supplied digest mismatch before prompt/second snapshot/elevation/logs. |
| `TestOrphansEuidZeroEnvironmentFreeRefusal` | euid seam 0 with `remove --orphans --dry-run`, real `--yes`, real TTY, `--no-input`, zero-candidate fixture, post-syntax operand `remove --orphans extra`, `--json` and human, hostile/missing env and NO_COLOR/TERM unset; `LookupEnv`/path-stat/config/runner/stdin/logger/elevation instrumentation; compare ordinary non-orphan euid0 dry-run admission. | Every executed orphan form fails `policy.root_execution_denied` exit 5 details exactly `{"command":"remove"}`; `LookupEnv` count 0 (no `NO_COLOR`/`TERM`), no path stat/config/runner/stdin/prompt/logger/elevation; no log/state/cache files; help/version exit 0 no config; ordinary remove euid0 dry-run admission unchanged. |
| `TestOrphansRootAndHostRootRejected` | `--root <valid temp dir>` with `--orphans` dry-run/real/`--yes`, euid0, missing/invalid root value, duplicate root; host config `RootDir` `""` vs `"/"` accepted; host config `RootDir:"/alt"` and alias forms `//`, `/.`, `/./`, `/tmp/..`; adapted root kind != HOST / RootPath != `/` / AllowsHostMutation false; relative/unclean DBPath; explicit `remove --root --dry-run`. | `--root` + `--orphans` valid root -> `usage.unsupported_flag` 2 details command `"remove"`, option `"--root"`, before euid/config/root stat; parser syntax/duplicate earlier; raw `RootDir` not empty/exactly `/` (including aliases) or non-host adapted root -> `policy.root_override_denied` 5 details exactly `{"operation":"remove","reason":"alternate_root_unsupported"}` with zero runner queries; relative/unclean DBPath -> `config.syntax` 3; empty/"/" RootDir accepted; ordinary `remove --root --dry-run` unchanged. |
| `TestOrphansDryRunQueriesAndOutput` (`orphans_output_test.go`) | Non-root, TTY/non-TTY dry-run with R-01/R-07/R-08/R-12/R-06/R-14 fixtures; two repeated runs; `--offline --dry-run`; config repos core/extra. | Exit 0 JSON `ok:true`, `command:"remove"`, `data.dry_run:true`, `operation:"remove"`, exact dry-run shape includes `plan_digest` and `freshness`; `changes.remove` sorted bytewise exact names/versions/source null/action remove; `requires_confirmation` true iff non-empty; `orphans` exact shape/order/non-null; warnings exact order; repeated digest identical; fake runner calls exactly `-Qii --color never` then `-Slq --color never` per snapshot; no elevation/logger/logs/stdin/prompt/writes; no network/refresh. |
| `TestOrphansRealConfirmationRevalidationElevationCompleted` | TTY real non-empty candidate + protected explicit; input `y\n`; `--yes` variant with tracking reader; second snapshot same; helper success. | Preview to stderr before prompt, prompt stderr/default no; after confirm second full snapshot/revalidation (runner calls = 4 total with exact query argv); `Elevation.Run` called exactly once with `ActionRemove` and exact sorted second-plan target operands, no `-s`/`-c`/`-n`/`--noconfirm`/`--root`/raw flags; completed JSON `dry_run:false`, `operation:"remove"`, `completed:true`, `changes.removed` exact sorted entries, no `freshness`, no top-level `plan_digest`, `orphans` present with `no_op:false`; logs four events exact `operation:"remove"`/`target_count`; exit 0; `--yes` skips only pscku prompt, does not read stdin, still revalidates (4 runner calls) and elevates once. |
| `TestOrphansDeclineEOFAndCancel` | TTY real inputs `n\n`, empty `\n`, `nope\n`, EOF closed reader; context canceled during confirmation/revalidation. | Decline/EOF/invalid -> `cancelled` exit 5, no second snapshot (unless revalidation cancellation case), no elevation/logs/state writes/helper; prompt/preview stderr only, JSON success not emitted; context cancellation during confirmation/revalidation -> `cancelled` 5 exact (not `plan.stale`), no elevation/logs; no stdin read on `--yes`. |
| `TestOrphansNonTTYNoInputOfflineAndElevationGates` | Real `remove --orphans` non-TTY stdin/stderr; `--no-input` TTY; `--yes` non-TTY; `--yes --no-input`; real CLI `--offline`; effective config offline; missing elevation boundary; instrumentation. | Pre-config step 7 order: CLI `--offline` -> `offline.refused` 3 details existing pre-config shape; non-TTY/`--no-input` -> `policy.unattended_unsupported` 5 exact bounded TTY details even with `--yes`/empty candidates; missing elevation boundary -> `elevation.unavailable` 3 after TTY gate; effective config offline after config -> `offline.refused` 3 post-config details; no config/runner/stdin/logs/elevation where step precedes; strict config syntax/validation errors -> `config.syntax` 3 and missing/unreadable loader errors -> `config.unreadable` 3 before runner. |
| `TestOrphansZeroCandidateNoOp` | All packages explicit/held/keep/foreign-protected; zero candidates; dry-run and real (TTY, `--yes` variants); tracking stdin; injected logger sink; supplied matching/mismatched digest. | Exit 0 `ok:true`; dry-run `requires_confirmation:false`, `changes.remove:[]`, `orphans.no_op:true`, plan_digest; real completed `dry_run:false`, `completed:true`, `changes.removed:[]`, `orphans.no_op:true`, no top-level plan_digest/freshness; no prompt/stdin read, no second snapshot (runner calls 2 total), no elevation/helper, no logger factory/log files/locks/state/cache writes; human real no-op stdout exact two-line text, warnings stderr, no prompt; mismatched digest `plan.stale` 5 `plan_digest_mismatch` before success. |
| `TestOrphansPlanDigestMismatchAndRevalidation` | Dry-run matching/mismatched `--plan-digest`; real preview then real with same/changed snapshot; drift cases reason flip, package add/remove, deps/optdepends/provides change, sync add/remove flipping foreign, HoldPkg/config change, cross-mode reuse, opt-in/keep change, backup-only change; drift between confirmation/revalidation; second snapshot parse/acquire failure; context cancellation during revalidation; `--yes` revalidation. | Supplied mismatch -> `plan.stale` 5 reason `plan_digest_mismatch` with operation/expected/actual before prompt/second snapshot/elevation/logs for dry-run/real/no-op; semantic second digest drift -> `plan.stale` 5 reason `plan_context_drift` no elevation/logs; second snapshot acquisition/validation failure -> `plan.stale` 5 reason `revalidation_failed`; cancellation during revalidation -> `cancelled` 5 not stale; backup/age/presentation drift does not fail; fake confirms exact second acquisition; `--yes` still revalidates. |
| `TestOrphansKeepValidationAndNotFound` | Valid `--keep` installed, duplicate valid values deduped, invalid/missing value syntax, raw caps boundaries, missing multiple keep names, non-installed keep with opt-out; config counter/runner counter. | Valid missing keep -> `package.not_found` 4 details exactly `{"operation":"remove","targets":[...sorted unique missing names...]}` after snapshot step 10 before elevation/logs; duplicate valid keep deduped and output `keep` sorted unique; invalid/caps fail at step 9 `usage.invalid_argument`/`usage.invalid_target` with exact details `value_index`/reason and zero config/runner calls; config error precedes keep lookup at step 8. |
| `TestOrphansFailureMapping` | Fake runner failures: `-Qii` nonzero/stderr-on-exit0/start error, `-Slq` nonzero/stderr-on-exit0; malformed/duplicate/control/oversized/backup-suffix/optional-marker output; nil runner/missing fixed binary; strict config loader error/syntax/Architecture/DBPath/HoldPkg; preflight permission/missing/malformed/unsupported marker; zero repos; configured empty/invalid `-Slq`; unknown reason; self-edge; malformed relation; dependency preservation; graph/caps; cancelled context; helper nonzero/run error/denied/cancelled. | Exact table in Section 4.2/5.2/7.4: `-Qii`/`-Slq` failure -> source.unavailable 3 local/sync reason; malformed -> policy.refused 5 installed_metadata_invalid; nil runner/missing binary -> environment.missing_tool 3 bounded fixed reason; preflight permission -> environment.permission 3 orphan_preflight_permission; missing/unsafe local dir -> source.unavailable 3 local_db_unavailable; missing/malformed/unsafe marker -> local_db_version_invalid; unsupported valid marker/DB version -> local_db_unavailable; missing sync dir/configured repo DB/zero repos -> sync_repository_missing; symlink/non-regular/empty sync DB or empty/invalid sync -> sync_db_unavailable; missing/unreadable config or loader I/O -> config.unreadable 3 pacman_config_unreadable; strict syntax/validation (StrictSyntaxError/ErrStrictSyntax) -> config.syntax 3; unknown reason -> policy.refused 5 installed_reason_unknown; self-edge/malformed metadata -> installed_metadata_invalid; dependency invariant -> dependency_preservation_failed; graph -> graph_limit_exceeded; cancellation -> cancelled 5; missing keep -> package.not_found 4; helper failures -> existing mapping (`transaction.failed` 1 / `elevation.denied` 5 / `helper.rejected` 5 / `cancelled` 5 / `environment.lock_busy` 3) with no raw output/secrets and no elevation on pre-elevation; every failure path no logs/state writes. |
| `TestOrphansTargetLimitsAndDirectHelperDefense` | Snapshot with 257 dependency candidates; boundary 256 candidates (valid names) proceeds; planner/crafted input over target bytes; app direct `elevation.NewRequest(ActionRemove, ...)` with 257 and over-byte synthetic names; fake elevation count. | 257 -> `policy.refused` 5 reason `target_limit_exceeded` details operation/reason before dry-run success/confirmation/elevation/logs/helper; 256 valid names within byte budget proceeds to elevation with exact 256 operands; over-byte branch via direct package-internal guard test returns target_limit_exceeded; direct helper/elevation validation rejects before spawn with `helper.rejected` 5, no batch/split; zero targets no-op; no raw names echoed in errors; no logs on failures. |
| `TestOrphansWarningOrderMessagesAndStderrFormat` (`orphans_output_test.go`) | Combine stale repos (age >24h/missing-or-invalid-mtime/clock-rollback (`now < mtime`)/offline), `--include-foreign`, `--include-optional`, hold-protected dependency, non-noop candidate; config warning present; no-op with stale/opt-in/hold and no backup; internal `planner.orphan.*` diagnostics present. | JSON warnings array order exactly `metadata.stale`, `remove.include_foreign`, `remove.include_optional`, `remove.hold_excluded`, `remove.backup_files` (last only non-noop; absent no-op), each at most once, exact fixed messages; existing config warnings prepended in existing order; stderr each line exactly `pscku: warning: <message> [<code>]\n`; stale/opt-in/hold may appear no-op; backup never no-op; internal planner.orphan.* never user-facing in JSON/human/stderr/logs; warnings never change ok/exit/data. |
| `TestOrphansHumanPreviewAndStreams` (`orphans_output_test.go`) | Non-empty plan with candidates/protected (including M=0), include flags on/off, hold exclusions empty/nonempty, empty lists render `-`, backup metadata absent/`[unreadable]`; no-op; human dry-run/real and JSON dry-run/real/no-op; TTY/`--yes`. | Exact non-empty template per resolution (header `remove --orphans plan <digest>`, include line, `will remove (N):` rows sorted, `protected (<M>):` ALWAYS printed including `protected (0):` with zero entry rows, hold exclusions list/none, opt-in lines only enabled, `backup:` line always non-empty regardless backup data); empty list fields `-`; exact two-line no-op text (no will remove/protected/hold/optin/backup) stdout for real no-op; human dry-run preview stdout, human real preview stderr before prompt, JSON real preview+prompt stderr while stdout only final JSON envelope; dry-run/no-op never prompt; real no-op stdout no prompt; warnings stderr only. |
| `TestOrphansOutputShapesAndFreshness` (`orphans_output_test.go`) | Dry-run and completed JSON with multiple packages, empty arrays, protected 0/nonzero, opt-ins; configured repos order `extra`,`core`; sync mtimes ages exactly `24h`, `24h+1s`, negative/clock rollback, missing/invalid mtime, offline dry-run; `Now` fixed. | Exact `orphans` JSON field order/names/types: `include_foreign`, `include_optional`, `keep`, `no_op`, `candidates` (`name`,`version`,`classification`,`reason`,`foreign`,`optional`,`optional_of`,`required_by`), `protected` (`name`,`version`,`reasons`,`required_by`,`optional_of`); all arrays non-null `[]`, sorted bytewise/unique; candidate reason always `"dependency"`; classification seed/cascade/cycle; `no_op` iff candidates empty; protected reasons sorted subset; `keep` sorted unique; dry-run has `plan_digest` (`sha256:` 71) and `freshness` entries in configured repo order with `source.kind:"official"`,`id`, `offline`, `stale`, `fetched_at` UTC RFC 3339 from valid positive mtime (`null` only missing/unknown/invalid), `revision:null`, `age_seconds` from Now (null for missing/invalid mtime or `now < mtime`); clock rollback keeps `fetched_at` as the UTC mtime with `age_seconds:null`, `stale:true`; `stale = effectiveOffline OR missing/invalid mtime OR clock rollback (now < mtime) OR age > 24h` (exactly 24h not stale unless offline/missing-invalid/rollback; 24h+1s stale); any stale emits `metadata.stale`; completed has NO `freshness` and NO top-level `plan_digest`, preserves existing completed fields + `orphans`; ordinary remove has no `orphans` and byte-identical JSON. |
| `TestOrphansFreshnessAndDigestExclusion` (`orphans_digest_test.go`) | Same snapshot/policy with varied sync mtimes/ages/offline/dry-run/yes/TTY/JSON/human; age boundary; change repo order; backup state changes. | Freshness/mtime/age/offline/dry-run/yes/TTY/presentation/backup changes do NOT change plan digest; online dry-run, `--offline --dry-run`, and real online (where not refused) share same digest; repo order/config fingerprint change DOES change digest; stale warning appears without refresh; runner call count shows no `-Sy`/refresh. |
| `TestOrphansUnresolvedOperation` | `writeRepairOperation(t, stateV1, "op-orphan")`; dry-run and real `--yes`/interactive. | Dry-run exit 0 with `planner.recovery.unresolved_operation` warning (read-only, no elevation/logs, supports documented order); real mutation blocked `state.unresolved_operation` exit 5 before confirmation/elevation/logs/helper regardless `--yes`; deterministic details operation IDs; no state mutation. |
| `TestOrphansConcurrentInvocationIsolation` | Run multiple concurrent in-process orphan invocations with separate injected deps/fakes/clocks/readers; concurrent `orphan.Select` on shared immutable snapshots under `-race`; no shared global mutable state. | Each invocation uses its own snapshot/digest/output/log eligibility; no data races/deadlocks/mutation of shared snapshots; per-invocation results deterministic; race detector clean. |
| `TestOrphanRemoveCancellationAfterPlanBoundaries` (`perf_audit_fixes_test.go`) | Cancel context at end of first plan during dry-run and real `--yes`; cancel at end of second plan after confirmation. | Exit 5 `cancelled`; first-plan cancel prevents dry-run success/confirmation; second-plan cancel prevents elevation/logging; zero stdin/elevation/logger/logs-dir writes; tree unchanged. |
| `TestOrphanConfirmationNilStderrFailsClosedWithoutPanic` / `TestOrphanPromptWriterNilSafe` (`perf_audit_fixes_test.go`) | Real orphan confirmation with nil Stderr and nil/zero prompt writers. | Fails closed exit 5 `consent.required` without panic, stdin read, elevation, logger, or logs dir; `Write` returns error safely for nil receiver/underlying writer. |
| `TestOfflineRefusedPreservesConfigWarnings` (`perf_audit_fixes_test.go`) | Effective offline real orphan invocation with skipped user config warning. | Exit 3 `offline.refused`; failure envelope preserves prior config warning; zero runner/stdin/elevation/logger/logs writes; tree unchanged. |
| `TestRealLoadStrictOrphanConfigSyntaxFieldEnvelopes` / `TestOrphanConfigSyntaxFieldValidationAndNonConfigStability` (`perf_audit_fixes_test.go`) | Strict config files with relative DBPath secret, missing Architecture, invalid HoldPkg secret, duplicate repo secret, malformed section; synthetic bounded/unsafe field tokens. | Exit 3 `config.syntax` with exact `operation`/`reason`/closed `field`; no secret echo; non-config errors unchanged; invalid/overlong fields omitted; zero runner/elevation/logger side effects. |

### 7.2.1 Normative warning messages, human preview, and streams

Exact warning messages (order as Section 7.2 test row; each at most once):

| Code | Fixed message |
| --- | --- |
| `metadata.stale` | `using existing sync databases; orphan classification may be stale; refresh is never automatic` |
| `remove.include_foreign` | `--include-foreign allows removal of foreign packages` |
| `remove.include_optional` | `--include-optional allows removal of optional dependencies` |
| `remove.hold_excluded` | `one or more dependency packages matching HoldPkg were protected` |
| `remove.backup_files` | `modified backup files may be saved as .pacsave during removal` |

Warning stderr line format is exactly `pscku: warning: <message> [<code>]\n`;
JSON warnings array entries are `{"code":...,"message":...}` in the same order.

Exact `orphans` object shape/field order (both dry-run and completed; absent on
ordinary remove; every string array non-null `[]` when empty and sorted unique
where specified):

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
Existing config warnings are prepended in their existing order. Internal
`planner.orphan.*` diagnostics are never user-facing in JSON, human preview,
stderr, or logs. Stale/opt-in/hold warnings may appear on a no-op;
`remove.backup_files` never appears on a no-op.

Exact human non-empty preview (non-empty plans only; rows sorted as specified,
empty list fields render `-`, `keep` renders comma-list or `none`, hold
exclusions sorted dependency-reason package names protected by HoldPkg or
`none`):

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

- `will remove` rows appear in candidate sort order. `protected (<M>):` header
  is always printed for a non-empty plan including `protected (0):`; when
  `M == 0` zero row follows, and when `M > 0` one row per protected package in
  sorted order.
- `opt-in:` lines appear only when that opt-in is enabled; `backup:` appears
  for every non-empty plan regardless of backup metadata/state.
- No-op exact two-line text (no `will remove`, `protected`, hold, opt-in, or
  backup lines):

```text
remove --orphans plan <plan_digest>
no orphan candidates; nothing to remove
```

- Streams: human dry-run preview writes stdout; human real non-empty preview
  writes stderr before prompt; JSON real execution writes preview and prompt to
  stderr while stdout receives only the final JSON envelope. Dry-run and no-op
  never prompt. Real no-op writes its two-line text as requested output (human
  stdout) and no prompt; warnings stay stderr.

### 7.3 In-process E2E success journeys (`internal/app/orphans_e2e_test.go`)

These are the authoritative full-command E2E journeys (not built-binary):

- `TestOrphansInProcessDryRunSuccessAndFailureJourney`: via `New(deps).Run`,
  injected strict config fixture + temp preflight DB + fake runner returning
  exact `-Qii`/`-Slq` fixtures; assert two queries exact order/argv one
  snapshot, JSON/human output shape, warnings/freshness, digest, no
  elevation/logs/stdin/writes; repeated runs identical; all failure mappings
  through app with no host config/pacman.
- `TestOrphansInProcessRealSuccessJourney`: TTY stdin `y\n` (and separate
  `--yes`), fake runner snapshots identical for snapshot #1/#2 (4 exact query
  calls total), fake elevation records exact `ActionRemove` sorted operand
  list, fake logger sink verifies four events with `operation:"remove"`,
  `backend:"pacman"`, exact `target_count`, no names; completed output shape
  without freshness/plan_digest; exit 0; no package files/host writes.
- `TestOrphansInProcessNoOpAndStaleJourneys`: real and dry-run no-op with exact
  runner calls and no elevation/logs/prompt; supplied digest mismatch and
  second-snapshot drift/failure/cancellation exact stale/cancelled mappings.
- `TestOrphansInProcessFailureJourney`: maps strict config/preflight/query/
  parser/unknown-reason/self-edge/keep-not-found/limit/cancellation failures
  exactly as Section 7.4 with exact details and zero elevation/logs.
- `TestOrphansInProcessHumanAndJSONStreams`: exact human preview/no-op/warnings
  stdout/stderr and JSON envelope-only stdout for dry-run/real/no-op.

### 7.4 Exact app/E2E failure mapping (no alternatives)

| Trigger (post-syntax) | Code (exit) | Details/reason |
| --- | --- | --- |
| Config/environment pscku load failure | `config.*` (3) | existing config mapping; orphan host pacman syntax/validation -> `config.syntax`, missing/unreadable host config or loader I/O -> `config.unreadable` (`pacman_config_unreadable`) |
| Strict pacman config missing/unreadable file or loader I/O failure (including nil loader/config) | `config.unreadable` (3) | reason `pacman_config_unreadable`; no defaults |
| Strict pacman config Include/repo/DBPath/Architecture/HoldPkg/compile limits (`StrictSyntaxError`/`ErrStrictSyntax`) | `config.syntax` (3) | fixed bounded reason/details; before query |
| Non-host config raw RootDir (aliases rejected)/adapted root | `policy.root_override_denied` (5) | exactly `{"operation":"remove","reason":"alternate_root_unsupported"}` |
| `-Qii` failure/nonzero/stderr-on-exit0/runner error | `source.unavailable` (3) | operation remove, reason `local_db_unavailable` |
| `-Slq` failure/nonzero/stderr-on-exit0/runner error | `source.unavailable` (3) | operation remove, reason `sync_db_unavailable` |
| Missing runner/fixed binary | `environment.missing_tool` (3) | fixed bounded reason token (exact chosen constant), no raw path/env |
| Preflight permission EACCES/EPERM | `environment.permission` (3) | operation remove, reason `orphan_preflight_permission` |
| Preflight missing/unsafe/malformed local/sync | `source.unavailable` (3) | operation remove; missing/unsafe local dir `local_db_unavailable`, missing/malformed/unsafe marker `local_db_version_invalid`, missing sync dir/configured repo DB `sync_repository_missing`, symlink/non-regular/empty sync DB `sync_db_unavailable`, unsupported valid marker/DB version `local_db_unavailable` |
| Zero configured repos | `source.unavailable` (3) | operation remove, reason `sync_repository_missing` |
| Configured repos with empty/invalid `-Slq` names | `source.unavailable` (3) | operation remove, reason `sync_db_unavailable` |
| Clean-stderr malformed `-Qii`/`-Slq` output | `policy.refused` (5) | operation remove, reason `installed_metadata_invalid`; no raw output |
| Unknown install reason | `policy.refused` (5) | operation remove, reason `installed_reason_unknown`; no plan |
| Self-dependency/malformed relation/version/provides/arch/duplicate metadata | `policy.refused` (5) | operation remove, reason `installed_metadata_invalid`; no plan |
| Dependency-preservation invariant violation | `policy.refused` (5) | operation remove, reason `dependency_preservation_failed`; no plan |
| Graph/output/HoldPkg match-work cap exceeded | `policy.refused` (5) | operation remove, reason `graph_limit_exceeded`; no plan |
| Planner/helper target cap exceeded | `policy.refused` (5) | operation remove, reason `target_limit_exceeded`; no plan/elevation/logs; direct helper defense `helper.rejected` (5) before spawn |
| Missing keep package | `package.not_found` (4) | exactly `{"operation":"remove","targets":[...sorted missing keep names...]}` |
| Supplied plan digest mismatch | `plan.stale` (5) | operation remove, expected/actual, reason `plan_digest_mismatch`; before prompt/second snapshot/elevation/logs |
| Second snapshot acquisition/validation failure | `plan.stale` (5) | operation remove, reason `revalidation_failed` (bounded optional diagnostics), no elevation/logs |
| Second snapshot digest drift | `plan.stale` (5) | operation remove, expected/actual when available, reason `plan_context_drift`, no elevation/logs |
| Confirmation decline/empty/EOF/invalid; user/elevation/context cancellation | `cancelled` (5) | existing bounded cancellation details; no mutation/elevation on pre-elevation; cancellation during revalidation stays `cancelled` |
| Unresolved prior operation real | `state.unresolved_operation` (5) | existing details; before confirm/elevation/logs |
| Real CLI/effective offline | `offline.refused` (3) | existing pre-config/post-config details per step |
| Real non-TTY/`--no-input`/unattended | `policy.unattended_unsupported` (5) | existing bounded TTY details even with `--yes`/no-op |
| Missing elevation boundary | `elevation.unavailable` (3) | existing bounded elevation details |
| Helper nonzero/run error/denied/cancelled/lock busy after boundary | existing mapping: `transaction.failed` (1) / `elevation.denied` (5) / `helper.rejected` (5) / `cancelled` (5) / `environment.lock_busy` (3) | existing bounded details; `helper_exit_code` only in bounded field; never raw stderr; finish records once |

## 8. Limited built-binary E2E tests (`internal/e2e`)

### 8.1 Harness requirements

- Build the single binary via `TestMain`/`requireBinary(t)` (no config-path
  build flags or link-time seam). Built-binary jobs MUST NOT read host
  `/etc/pacman.conf`, host DBs, or any host config path.
- `newOrphanBinaryEnv(t)` creates temp root/HOME/XDG/TMPDIR/cwd, forbidden tool
  shims (`pacman`, `pacman-conf`, `sudo`, `pkexec`, `git`, `gpg`, `bwrap`,
  `makepkg`, `podman`, `systemd-nspawn`, `curl`, `wget`, `ssh`) with
  NUL/length-safe invocation log, loopback network sentinel listener/proxy env,
  secret canaries, `LC_ALL=C`, `TZ=UTC`, `NO_COLOR=1`, `TERM=dumb`. No pacman
  config fixture or config-path option is used. Assert zero shim calls
  (`assertNoOrphanToolCalls`), zero network attempts, no elevation/helper/log/
  state/cache writes outside allowed temp roots, and use
  `snapshotTree`/`assertNoSecretLeak`.
- Only journeys requiring no host config access are permitted in built-binary
  tests: help/version, pure usage/grammar errors, and pre-config refusals
  (source/kind policy, `--root`+`--orphans` applicability, option dependency,
  real CLI offline/unattended pre-config gates, etc.). Success/dry-run/no-op/
  snapshot/strict-config/freshness/orphan-query-error/unknown-reason journeys
  MUST NOT appear in `internal/e2e`; they are in-process app tests per Section
  7.3.

### 8.2 Built-binary matrix

| Test (file) | Journey | Expected outcome |
| --- | --- | --- |
| `TestV05OrphansBinaryHelpVersionGrammar` (`internal/e2e/orphans_test.go`) | `--version`, `version`, `--json version`, `help`, `help remove`, `remove --help`, `remove --orphans --help`, unknown command/flag, `--recursive`/`--no-save` with/without orphan, boolean `=value` (`--orphans=true`/`--include-foreign=true`), missing option values, repeated single-occurrence conflicts (`--orphans` twice/include twice), `--source external remove --orphans`, `--kind pacman-repo` policy case, `--root <valid temp>` with `--orphans` dry-run/real, `--include-foreign`/`--include-optional`/`--keep x` without `--orphans`, new options on non-remove, real `--offline remove --orphans`, real non-TTY `remove --orphans`/`--yes`/`--no-input`, help/version with `--config missing`. | Exact exit/code/details per Section 6.3 for pure stages/refusals; help includes both usage lines/new options/constraints and no recursive/no-save; version exact `pscku 0.5.0` human and `{"name":"pscku","version":"0.5.0"}` JSON; no tool shims invoked, no network, no config/state/log writes, no secrets; help/version exit 0 no config access; real non-TTY/`--offline`/`--no-input` fail pre-config with exact `policy.unattended_unsupported`/`offline.refused`; `--root`+orphans `usage.unsupported_flag` with command remove/option --root. |
| `TestV05OrphansBinaryHygieneAndNoHostConfig` | All above journeys under hostile cwd/TMPDIR/HOME, loopback sentinel, secret env canaries, forbidden shims; run in JSON and human. | No writes outside temp roots; no log/state/cache/config files or `db.lck`; zero shim calls (no pacman/pacman-conf/sudo/helper); zero network attempts; no secret/raw env/config in stdout/stderr/envelopes; no host path printed; exact expected error/help/version only. |
| `TestV05OrphansReleaseDocsVersion` (`orphans_release_test.go`) | Version/help default, `scripts/build-release.sh` untagged fallback via existing fake-tool helper, doc/release tokens, CI workflow/buildinfo/README/usage/CHANGELOG/design files, package layout, links; checked against module root. | Default compiled version `0.5.0`; dev fallback `0.5.0-dev`; release notes `docs/release/v0.5.0.md` exists and documents exact fixed scope/strict config/acquisition vectors/warnings/error rows/caps/package names; `CHANGELOG.md`/`README.md`/`docs/usage.md`/design docs updated with no stale deferred claims; `.github/workflows/ci.yml` sets/checks `0.5.0`; `internal/orphan` exists and `internal/orphans` absent; `internal/officialsearch` has no orphan additions; `internal/app/external_v02_contract_test.go` referenced (not nonexistent e2e path) with `0.4-1` fixture; links resolve; `make release`/checksum run separately, not claimed here. |

Built-binary tests MUST NOT attempt euid-0 refusal because the default runner
is unprivileged and no real root execution is allowed; euid-0 coverage is
in-process via `Deps.Euid` (Section 7.2).

## 9. Logging eligibility, privacy, non-fatal behavior, and exact fields

### 9.1 Contract under test

Existing logging schema/events are unchanged. For successful real non-empty
orphan removal, the app's execution boundary around `Elevation.Run` MUST emit
exactly four operational records, in order:

1. `command.start` (common + `operation:"remove"`, `target_count`),
2. `transaction.start` (common + `operation:"remove"`, `backend:"pacman"`,
   `target_count`),
3. `transaction.finish` (common + `operation`, `backend`, `target_count`,
   `result`, `duration_ms`, optional `exit_code`, optional `error_code` on
   non-success),
4. `command.finish` (common + `operation`, `target_count`, `result`,
   `duration_ms`, optional `error_code`).

`target_count` MUST equal the exact final revalidated helper operand count (not
candidate seeds only, not protected/excluded packages, not `--keep` entries).
No `target_names`/package names/dependency names/keep values/foreign/optional
names/raw snapshot output/child stdout/stderr/paths/config/URLs/secrets are
logged. Eligibility begins only: real `remove --orphans`, non-empty final plan,
all gates passed, confirmation or `--yes`, second snapshot/revalidation digest
matched, and elevation request constructed. All pre-boundary
errors/cancellations emit nothing and create no log directory/files/locks/state
artifacts; post-boundary helper failures/cancellations emit the finish events
once each with existing result/error_code/exit_code mapping. Logging failures
(factory, write, rotation, lock, short writer) are fail-safe/non-fatal and never
alter exit/output/mutation/prompt/digest/revalidation results. No fallback log
path/files.

### 9.2 Test matrix (`internal/app/orphans_logging_test.go` etc.)

| Test (file) | Vectors | Required assertions |
| --- | --- | --- |
| `TestOrphansLoggingSuccessExactFieldsAndTargetCount` (`orphans_logging_test.go`) | Fake elevation success; orphan plan with 2 targets and protected explicit/optional/keep packages; injected fixed clock + `mutateTestLogSink`; `--yes` real; caps elsewhere. | Exactly 4 records ordered, exact key sets via `mutateTestExactKeys`, `operation:"remove"`, `backend:"pacman"` on transaction events, `target_count` exactly target count (2, not protected/keep), times/seq/component/app_version/invocation_id/redaction/schema correct; no package/keep/dependency/foreign/optional names or canary in log bytes; completion data matches targets; no new fields/events/schema. |
| `TestOrphansLoggingPreBoundarySilenceAndNoArtifacts` | Dry-run; zero-candidate no-op dry-run/real; confirmation decline/EOF/invalid; non-TTY/`--no-input`; euid-0 including dry-run/no-op; `--root`+`--orphans`; real CLI/effective offline; supplied digest mismatch; second snapshot failure/drift; cancellation during revalidation; helper limit/unresolved/blockers; invalid keep/CLI errors; strict config/preflight/parse failures; helper/elevation request validation failure. | Logger factory calls 0, no records, no `pscku.log`/`pscku-audit.log`/log dir/lock/state artifacts, tree snapshot unchanged; no elevation/helper where pre-elevation; secret canaries absent. |
| `TestOrphansLoggingPostBoundaryFinishRecords` | Real non-empty after boundary: helper nonzero exit, helper run error, elevation denied/cancelled, cancellation after start; sink/factory failure, write error/short writer, rotation/lock failure via `mutateTestLogSink`/failing writer. | Start records once each; `transaction.finish`/`command.finish` emitted exactly once each with correct `result`/`error_code`/`exit_code` mapping and exact `target_count`; no retries/recursive events; sink failure never alters operation result/exit/stdout/stderr or mutation; no fallback log path/files; no secret/raw package/child text in logs/output. |
| `TestOrphansLoggingPrivacyCanaries` | Canary tokens in environment/config/child stdout/stderr/package/dependency/keep/foreign/optional names; run success, failure, dry-run, noop; inspect JSON/human outputs, errors, warnings, logs. | Output data/preview contain only expected bounded package fields (no canary from env/config/child output); logs contain no package/keep/dependency names or secret canaries; errors/warnings no raw output/paths/env; logging allowlist typed fields only; existing `internal/logging` privacy tests remain green; `logs show`/read path displays operation `remove` structural record with exact target_count and no names if end-to-end tested. |
| Existing logging regression coverage | `internal/logging/privacy_canary_test.go`, `hardening_test.go`, `bounds_test.go`, `contract_extra_test.go`; `internal/app/logging_mutate_test.go`, `logging_integration_extra_test.go`; `internal/e2e/logging_test.go`. | No production logging schema change required; operation `remove`/`target_count` remain allowed/valid; existing tests unchanged except version default assertions where they assert compiled default; no new audit events; `log_retained:false` unchanged. |

## 10. Race, shuffle, fuzz, and concurrency verification

| Check | Command | Required pass condition |
| --- | --- | --- |
| Focused tests | `go test -count=1 ./internal/orphan ./internal/orphanacq ./internal/pacman ./internal/pacparse ./internal/plannerbridge ./internal/cliargs ./internal/app ./internal/e2e ./internal/elevation ./internal/helperproto ./internal/buildinfo ./internal/logging` | All pass; e2e builds binary once; no skips except documented platform/permission skips (orphan tests MUST NOT skip on non-root Linux); no host modifications; `internal/officialsearch` unchanged regression via full suite. |
| Race + shuffle full suite | `go test -count=1 -race -shuffle=on ./...` | All pass across randomized orders; race detector clean; no global mutable state between orphan tests/fixtures; no `t.Setenv` parallelization where used by existing `newTestEnv`. |
| Race targeted concurrency | `go test -count=1 -race -run 'TestOrphans\|TestOrphan' ./internal/orphan ./internal/orphanacq ./internal/pacman ./internal/plannerbridge ./internal/app` | Concurrent invocation/selection/runner tests pass with no race; runner kill/cleanup no goroutine leak. |
| Repeated determinism | `go test -count=20 -shuffle=on ./internal/orphan ./internal/orphanacq ./internal/plannerbridge` | All pass with byte-identical output/digest/order assertions; shuffle seeds reported only on failure. |
| Seed corpus regression | included in default `go test ./...` | All committed fuzz seeds run/pass; no new regression seeds required unless discovered. |
| Bounded fuzz (one target per invocation) | `go test -run=^$ -fuzz=FuzzDetectOrphanPlan -fuzztime=30s ./internal/orphan`; `go test -run=^$ -fuzz=FuzzHoldPattern -fuzztime=30s ./internal/orphan`; `go test -run=^$ -fuzz=FuzzParseQii -fuzztime=30s ./internal/pacparse`; `go test -run=^$ -fuzz=FuzzParseNameList -fuzztime=30s ./internal/pacparse`; `go test -run=^$ -fuzz=FuzzParseOrphanSelection -fuzztime=30s ./internal/plannerbridge` | Each exits 0 with no crashes/hangs/unbounded allocations; no uncommitted fuzz artifacts; failures committed as seeds and rerun by default suite. |
| Formatting/vet | `make fmt-check`; `go vet ./...` | Clean exit 0; no fmt-check output. |
| App/e2e/cli selected | `go test -count=1 -run 'TestOrphans' ./internal/app ./internal/cliargs`; `go test -count=1 -run 'TestV05Orphans' ./internal/e2e` | All named tests pass with exact commands/output/stream/gate assertions; no host config/pacman/network/log/state writes. |

Concurrency notes: snapshot acquisition, strict config loader, selection, and
logger session are per-invocation and MUST NOT share mutable global state.
`internal/orphan.Select` is pure and safe for concurrent calls on immutable
inputs (no input mutation); runner/limited runner cleanup must be safe under
cancellation. Fuzz targets must be deterministic, bounded, no I/O/network/
process/host state, and reject huge inputs by configured caps rather than
panic/unbounded allocation.

## 11. Documentation, release, and version assertions

| Artifact | Required content/change | Verification |
| --- | --- | --- |
| `internal/buildinfo/buildinfo.go` | Default `Version = "0.5.0"`; link-time injection docs updated. | `go test -count=1 ./internal/buildinfo` (updated `TestDefaults`); built version commands below. |
| `scripts/build-release.sh` | Untagged/no-override fallback exactly `0.5.0-dev`; no credentials/push behavior change. | `TestV05OrphansReleaseDocsVersion` reuses release-script fake-toolchain fallback; release commands below. |
| `.github/workflows/ci.yml` | `PSCKU_VERSION: 0.5.0`; version checks `pscku 0.5.0` and JSON `"version":"0.5.0"`; existing test/race/vet/fmt/build/checksum gates retained. | `TestV05OrphansReleaseDocsVersion` token checks; Section 10 commands. |
| `docs/release/v0.5.0.md` (finalized for v0.5.0) | New release notes for fixed scope: `remove --orphans`, opt-ins, `--keep` per-invocation/dedup/caps with empty/control classification (Unicode Cc/Cf/invalid UTF-8), exact `-Qii` then `-Slq` vectors, strict config (syntax -> `config.syntax`; missing/unreadable loader -> `config.unreadable`) and preflight mapping (missing configured repo DB -> `sync_repository_missing`, EACCES/EPERM -> `orphan_preflight_permission`, symlink/non-regular/empty -> `sync_db_unavailable`, clean-stderr malformed -> `installed_metadata_invalid`), euid-0 refusal incl dry-run environment-free, `--root` rejection/alternate root policy, `--source` mutation rules (`external|aur` pre-config `policy.source_unsupported`; valid `auto|official` `usage.unsupported_flag`; invalid/missing parser errors), zero-repo/empty-sync fail-closed, no-op, unchanged helper/grammar, exact error mappings/reasons/details/warnings order/stderr format, output shapes/freshness (clock rollback keeps `fetched_at`, `age_seconds:null`, `stale:true`; `fetched_at` null only unknown/invalid/missing mtime), logging eligibility/4 events, package layout (`internal/orphan`/`internal/orphanacq`/`internal/pacman/limited_runner.go`, `internal/officialsearch` unchanged, `internal/orphans` absent), limitations (`--recursive`/`--no-save` unknown, no helper changes, no durable keep, no config path seam). | `TestV05OrphansReleaseDocsVersion` existence + required token assertions (not brittle exact prose), including `d65f95fbc82a4248b183f4c796727cef6f85402c`, `1..18 decimal digits`, `1..32 bytes`, `MaxDependencyMatchWork`/`67108864`, and absent checks for stale intermediate hashes/old ALPM bounds/finalization-task claims; link targets exist; corrected reference `internal/app/external_v02_contract_test.go`; no nonexistent e2e path; release notes self-reference finalization note present. |
| `CHANGELOG.md`, `README.md`, `docs/usage.md` | Add v0.5.0 summary/command usage/limits; remove stale claims that orphan remove is entirely deferred (historical v0.1-v0.4 notes remain clearly historical); document both remove usage forms, opt-ins, `--keep`, euid/root/offline/no-op, strict config, warnings/output/logging, limits. | Release test token checks; manual diff review; docs consistency grep for "orphans"/"deferred" scoped to relevant sections; historical entries unchanged. |
| `docs/design/cli-contract.md`, `security-model.md`, `transaction-planner.md` | Normative updates: new options/help/applicability/keep raw caps/validation order; both `policy.root_execution_denied` exact `{"command":"remove"}` and `policy.root_override_denied` exact `{"operation":"remove","reason":"alternate_root_unsupported"}` rows; exact warning stderr format/order/messages; `policy.refused` reasons; `config.syntax` cases plus `config.unreadable` for missing/unreadable host config/loader I/O; `plan.stale` reasons; corrected preflight/sync-DB/`--source`/`--keep` mappings; completed vs dry-run output shapes/freshness (rollback keeps `fetched_at`, null only unknown/invalid/missing mtime); security-model migration states v0.5 supersedes prior euid-0 dry-run read-only admission and `--root` wording for `remove --orphans` only while ordinary commands keep prior rules; transaction-planner status-header update unconditional recording additive `plannerbridge` selection/context/digest fields, `--recursive`/`--no-save` deferred, helper unchanged, historical text preserved. | Release test token checks for required clauses/rows/link targets; existing contract tests remain passing. |
| `docs/research/remove-orphans.md`, historical release notes/design docs | Preserve v0.1-v0.4 release notes, historical design/log docs, older CHANGELOG entries, and research body unchanged; only line 3 status header of research file may change. | Static/content diff test or review; no historical rewrites. |
| Resolution appendix link and package ownership | Release plan refers to `orphans-audit-resolutions-v0.5.md` as normative resolution record and records corresponding revisions to all four v0.5 planning docs. Docs/tests use `internal/orphan`, `internal/orphanacq`, `internal/pacparse`, `internal/pacman/limited_runner.go`, `internal/plannerbridge`, `internal/app/orphans.go`, `internal/cliargs`, `internal/e2e`; no `internal/orphans`; `internal/officialsearch` unchanged. | `TestV05OrphansReleaseDocsVersion` token/layout assertions; static AST/directory checks; link resolution check; no stale package references except explicit "must not exist". |
| Existing version tests | Update exact default/fallback assertions listed in Section 12.3; fixture package versions unchanged (including `0.4-1` in `internal/app/external_v02_contract_test.go`). | Focused + full `go test ./...`; release build/version commands. |

**Release verification commands (expected exit 0 unless noted; record only
actual observed results in the release report — this document claims none):**

```bash
make fmt-check
make vet
make test
go test -race -count=1 ./...
env -u PSCKU_VERSION make release
(cd dist && sha256sum -c SHA256SUMS)
./dist/pscku --version
./dist/pscku --json version
go test -count=1 -run TestV05OrphansReleaseDocsVersion ./internal/e2e
```

Expected version output when built from the final tagged tree/default:
human `pscku 0.5.0` and JSON `"name":"pscku","version":"0.5.0"`; untagged
release-script fallback remains `0.5.0-dev` and is tested with the fake
toolchain, not by publishing. Final tag/checksum procedure: annotated unsigned
local tag only; never force-push or sign. If the tag is moved to include final
docs, on the final clean tagged tree re-run `env -u PSCKU_VERSION make release`,
verify `dist/SHA256SUMS`, run `./dist/pscku --version` and
`./dist/pscku --json version`, and record the final tag target plus which
checks were re-run versus not re-run. Make no reproducibility claim beyond
observed output. `make release` additionally runs fmt/vet/test/build/checksum
and MUST pass when actually run.

## 12. Existing tests updated and regression boundaries (exhaustive inventory)

The following existing tests/fixtures were updated for the implemented v0.5
behavior and hardening. Any other existing test failure is a regression unless
caused by a documented behavior change above. Ordinary remove tests and
`internal/officialsearch` tests remain unchanged (except version assertions
noted below) and must stay green.

### 12.1 CLI grammar/count/rejection tests

1. `internal/cliargs/parse_test.go`:
   - `TestUnknownCommandsFlagsAndSuggestions` -> `unknown flags and removed
     options`: `--include-foreign` and `--include-optional` are no longer
     unknown; move them out of the `removed` list and assert
     known/dependent/unsupported behavior. `--orphans`/`--keep` are known;
     `--recursive`/`--no-save`/`--aur`/`--no-aur`/`--allow-stale` remain
     unknown with hints.
   - `TestApplicabilityMatrixEveryCommand`: option count `29` -> `33`; add new
     options to `remove` allowed set and assert `ApplicabilityUnsupported` for
     every other command (help/version ignored); representative supported list
     includes `remove --orphans --include-foreign --include-optional --keep
     foo`.
   - `TestHelpMetadataAndResolver`: option count `29` -> `33`; repeatable
     option list adds `--keep` alongside `--fingerprint`, `--allowed-origin`,
     `--key-file`; remove help checks both usage lines/new options; root
     common flags/order unchanged; command count stays `27`; every
     `OptionsForCommand` option appears in help.
   - `TestParseValueOptionsAndDefaults`, `TestLeadingDashRuleAndBooleanRejection`,
     `TestRepeatedAndConflictingOptions`, `TestOptionDependenciesAndValueValidation`,
     `TestHelpTopicsAndVersion`, `TestAllOptionMetadataApplicabilityCoverage`,
     `TestDeterministicValidationOrderAndPreConfigRecognitions`: add `--keep`
     value/raw caps/index cases, boolean `=value` new flags, orphan
     dependency/conflict/policy precedence; preserve existing expectations and
     add/point to `TestOrphansValidationOrder` for full 13-step order.
2. `internal/cliargs/logs_test.go` and `logs_contract_extra_test.go`: dynamic
   `AllOptions()` loops now include 4 new options for `logs.*`/other commands;
   ensure `ApplicabilityUnsupported`/rejected matrices handle them; no
   hardcoded option count exists there; update only if exact expected lists
   include new options (currently common allowed lists stay the same).
3. `internal/e2e/cli_test.go` / `internal/e2e/helpers_test.go` help and
   unknown-command tests: root/remove help text additions may affect help
   assertions; accept new options/usage lines; existing unknown flag tests
   remain `usage.unknown_flag`. Do NOT extend
   `assertReadOnlyPacmanCall`/`pacmanShimScript` for orphan `-Qii`/`-Slq`
   because built-binary orphan acquisition is not tested; new limited orphan
   E2E file owns its own helpers.
4. `internal/app/app_test.go` help/version tests: no exact remove-option count
   assertions; keep passing.

### 12.2 App/e2e/parser/runner/planner/logging regression boundaries

1. `internal/app/mutate_test.go`: ordinary remove/upgrade tests and
   `removeUpgradeRunner` MUST remain unchanged (no shared officialsearch
   acquisition refactor); `TestRemoveUpgradePlanAndExecution` and
   `TestMutationGatesRefuseBeforeConfigAndPlanner` remain green. Add orphan
   euid-0/root cases in new `internal/app/orphans_test.go`, not by changing
   ordinary gates.
2. `internal/app/logging_mutate_test.go`,
   `internal/app/logging_integration_extra_test.go`: ordinary
   `removeUpgradeRunner`/`extraLogScenarioRemove` scenarios remain unchanged
   (operation `remove`, target_count 1 exact); add orphan logging scenarios in
   new `orphans_logging_test.go`. Existing excluded-path gates remain
   authoritative for ordinary remove.
3. `internal/app/root_admission_bugfix_test.go`,
   `internal/app/root_cache_admission_test.go`, `internal/app/external_test.go`,
   `internal/app/external_v02_contract_test.go`: euid-0 root read-only
   admission for ordinary commands remains unchanged; orphan euid-0 dry-run
   refusal is tested separately. `internal/app/external_v02_contract_test.go`
   remains the actual path referenced by release docs; its `0.4-1` fixture
   version stays unchanged (do not refer to a nonexistent
   `internal/e2e/external_v02_contract_test.go`).
4. `internal/e2e/cli_test.go`: `TestDryRunPlanDigestsDeterministic/remove`,
   `TestMutationRefusalGatesBeforePlanning/non-tty remove`, and other ordinary
   remove built-binary tests remain unchanged; no new `-Qii`/`-Slq` shim modes
   required. New built-binary orphan tests are limited per Section 8.
5. `internal/pacparse/parse_test.go`: existing parser/`MaxLineBytes`/reason
   tests remain unchanged and green; new strict parser tests live in new
   `orphans_test.go`/`fuzz_test.go`.
6. `internal/pacman/backend_test.go`: existing `ExecRunner`/backend tests
   unchanged; new `limited_runner_test.go` owns runner fixed path/env/caps/
   deadline/cancel tests.
7. `internal/plannerbridge/bridge_test.go`,
   `internal/plannerbridge/regression_test.go`: ordinary remove request/context/
   plan canonical JSON and golden digests remain byte-identical with new
   omitempty fields appended at the end; existing `TestHoldPkgRemovalOnly`
   (ordinary `path.Match` semantics), `TestParseRequest`, `TestAdaptPacmanConfig`,
   `TestPlanDigestStabilityAndDrift` remain green. Add separate ordinary
   targeted-removal R-14..R-18 regression tests in
   `internal/plannerbridge/remove_targeted_regression_test.go` (provider
   dependency preservation, explicit dep not auto-cascade, optional target,
   backup/`--nosave` behavior, exact helper argv/revalidation) — NOT in orphan
   fixtures.
8. `internal/helperproto/protocol_test.go` (`TestRequestLimitsAndOwnership`,
   `TestRequestValidationErrors`, `TestValidateRemoveOperand`),
   `internal/elevation/elevation_test.go` (`TestRequestGrammarRejectsInvalidForms`,
   `TestRequestCopiesAndRevalidates`): unchanged production behavior; remain
   green as direct helper/elevation defense; app adds explicit orphan direct
   validation test.
9. `internal/officialsearch/official_test.go` and all
   `internal/officialsearch/regression_test.go`: unchanged and must remain
   green; no orphan tests/imports added and no `assertReadOnlyCall` extension
   needed for orphan mode.
10. `internal/logging/*_test.go`: no production schema/event change; keep
    green; add only app orphan logging tests. Version fixture literals in
    logging tests are schema-valid fixtures unless they assert compiled
    default; update only Section 12.3 compiled-default assertions.
11. `internal/app/logging_repair_test.go`, `internal/app/logs_test.go`,
    `internal/app/logs_contract_extra_test.go`, `internal/e2e/logging_test.go`,
    `internal/logmanage/*_test.go`: update only compiled-default version
    assertions in Section 12.3; static fixture app_version values otherwise
    stay valid.

### 12.3 Version assertions to update (`0.4.0` -> `0.5.0`, `0.4.0-dev` -> `0.5.0-dev` where default/fallback)

- `internal/buildinfo/buildinfo_test.go`: `TestDefaults` exact
  `Version`/`Info().Version`/`VersionString()`/`Text()`/`Data()` `0.4.0` ->
  `0.5.0` (lines ~29-70).
- `internal/app/logs_test.go`: `TestLogSessionLazyFactoryConfigEligibilityAndFailures`
  default app version expects `cfg.AppVersion != "0.4.0"` -> `0.5.0`
  (line ~928). Literal fixture `app_version:"0.4.0"` values in `logsTest...Record`
  (~70/74/78) are static schema fixture values, not compiled-default
  assertions; update only if fixture provenance consistency is desired.
- `internal/app/logging_repair_test.go`: `repairLogAssertBase` expects
  `rec["app_version"] != "0.4.0"` (line ~72) from default version -> `0.5.0`
  (or inject explicit test AppVersion if intended; do not leave stale
  default).
- `internal/e2e/v02_contract_test.go`: constants
  `v02ContractDefaultSemver = "0.4.0"` -> `0.5.0`,
  `v02ContractDevVersion = "0.4.0-dev"` -> `0.5.0-dev`; comment/t.Run fallback
  `0.4.0-dev` -> `0.5.0-dev` (~35-36, 551, 735). Existing `internal/app/
  external_v02_contract_test.go` fixture occurrences `0.4-1` (~941, 958) are
  intentionally unchanged.
- `internal/e2e/cache_test.go`: exact compiled default version assertions
  `data["version"] != "0.4.0"` / `out != "pscku 0.4.0\n"` (~779-793, ~1718)
  -> `0.5.0`; update messages/labels accordingly.
- `internal/e2e/logs_test.go`: exact reported version
  `data["version"] != "0.4.0"` and human `pscku 0.4.0\n` (~399-410) ->
  `0.5.0`; fixture records using `app_version:"0.4.0"` (lines 30/35/39) are
  static fixture values and not compiled-default assertions.
- `internal/e2e/logging_test.go`: expected built-binary generated log
  `rec["app_version"] != "0.4.0"` (line ~228) -> `0.5.0`.
- `internal/logmanage/*_test.go`, `internal/app/logs_privacy_test.go`,
  `internal/app/logs_contract_extra_test.go`, `internal/app/logs_test.go`,
  `internal/app/logging_*_test.go` other fixture literals
  (`0.4.0-*`/`0.4.0`): static schema/test constants, not compiled-default
  assertions; no functional change required.
- `scripts/build-release.sh` fallback itself changes to `0.5.0-dev`; the
  `v02_contract_test.go` release-script fallback test reads it and expects
  `0.5.0-dev` via updated constant/t.Run/comment.
- `internal/pacparse/parse_test.go`, `internal/officialsearch/official_test.go`,
  `internal/version/version_test.go`, `internal/logging/*_test.go` must remain
  green unchanged in behavior; no orphan changes there.

### 12.4 Documentation/release assertions impacted

- `docs/release/v0.4.0.md` and earlier historical release notes remain
  historical; do not rewrite to 0.5.0.
- `README.md`, `docs/usage.md`, `CHANGELOG.md`, new
  `docs/release/v0.5.0.md`, `docs/design/cli-contract.md`,
  `docs/design/security-model.md`, `docs/design/transaction-planner.md` need
  additions/updates described in Section 11; `docs/research/remove-orphans.md`
  body stays unchanged (only line 3 status header may change). No test reads
  them today except new `TestV05OrphansReleaseDocsVersion`; keep historical
  notes clearly scoped. All links introduced/updated in docs and this test
  document MUST resolve.

## 13. Coverage checklist

- Test package/file ownership matches Section 2.1: `internal/orphan`,
  `internal/orphanacq`, `internal/pacparse`, `internal/pacmanconf`,
  `internal/pacman/limited_runner_test.go`, `internal/plannerbridge`,
  `internal/app/orphans*.go` and hardening tests, `internal/cliargs`,
  `internal/e2e`; `internal/orphans` absent; `internal/officialsearch`
  unmodified; no production config-path seam; built-binary limited to
  help/version/pure usage/no-host-config refusals with success in-process app
  E2E.
- R-01..R-21 exact outcomes cover unknown-reason/self-edge blockers no plan,
  R-11 `Policy.Keep`/`keep`, R-14..R-18 orphan sweep outcomes with targeted
  removal tests separate ordinary remove, zero-repo/empty-sync fail closed,
  `[unreadable]` backup accepted/inert, HoldPkg supported subset vs libc +
  unsupported `config.syntax` + match work cap.
- CLI keeps: duplicate dedup after validation, validation of every occurrence
  before raw caps/dedup, raw occurrence/byte/256-distinct caps, exact
  `value_index`/reason details, `--root`+`--orphans` `usage.unsupported_flag`
  step 4, exact 13-step validation order, `--keep`/operand details, usage
  lines/help/applicability.
- euid-0 environment-free exact details, raw `RootDir` empty/exactly `/` and
  alias rejection, host non-`/` root `policy.root_override_denied` exact
  details, strict `LoadStrict`/sentinel/closed-field cases, preflight
  read-only checks and ALPM 1..18-digit/optional-LF bounds, runner fixed
  path/env/caps/deadlines/cancellation plus residual PID/PGID race wording in
  release limitations, query exact argv/order and exact error mappings (no
  alternatives/or).
- Planner bridge request/context/selection/digest tests cover offline
  exclusion, domain separation, backup/freshness exclusion, ordinary remove
  byte-identical canonical bytes/digests, target limit planner + direct helper
  defense, revalidation cancellation/failure/drift reasons, all
  graph/output/keep/hold/dependency-match caps, satisfier cache/duplicate-key
  fast, budget boundary/overflow, snapshot/digest relation-total cap,
  deterministic duplicate/snapshot/HoldPkg validation, and near-cap
  performance/iterative SCC.
- App tests cover all gates/refusals/no-op/output shapes/human preview
  including `protected (0)`/exact warning codes order messages and stderr
  format/freshness boundary/digest exclusion/cancellation/failure mapping,
  cancellation after first and second plans, nil-stderr `consent.required`,
  offline warning preservation, strict config field envelopes, in-process E2E
  success journeys with injected config/runner/elevation/logger/euid/clock.
- Logging tests assert pre-boundary silence/no artifacts, post-boundary
  finish records once, exact four-event fields/operation/backend/
  target_count, privacy canaries, non-fatal sink failures; existing logging
  tests stay green.
- Limited built-binary E2E tests use temp shims/env/network sentinel, no host
  config/seam, assert no tool/network/log/state writes and no secrets;
  release/docs/version tests cover `0.5.0`/`0.5.0-dev`, corrected
  `internal/app/external_v02_contract_test.go` path, package layout, security
  supersession, unconditional transaction-planner update, historical
  preservation, appendix link, hardened ALPM/caps/verification tokens and
  stale-claim absence, self-reference final-tag handling, and generated
  commands record only observed results.
- Exact impacted tests in Section 12 were updated; commands in Sections 10-11
  are verification specifications, and test-result claims belong to the
  release verification record, not this document.

## 14. Limitations and explicit non-claims

- This document defines deterministic tests and commands; it does not itself
  claim pass/fail/release results. Observed verification evidence for v0.5.0
  is recorded in `docs/release/v0.5.0.md` and the release verification record,
  not implied by the presence of this matrix.
- There is no production config-path seam for built-binary orphan
  success/config journeys; built-binary E2E is intentionally limited to
  help/version, pure usage/grammar errors, and refusals requiring no host
  config access. Success and all config/runner-dependent orphan journeys are
  verified in-process at the app E2E layer with injected config loader,
  runner, elevation, logger, euid, and clock. Real mutation
  confirmation/elevation/logging is verified with fakes; optional
  privileged/disposable sandbox tests are outside the default gate.
- Default tests are hermetic and require no native arm64 runtime run, real
  pacman transaction, or live-host run; any arm64 cross-build or live
  verification is recorded only if actually run. Real pacman version drift
  beyond the recorded 7.1.0/libalpm 16.0.1 synthetic baseline remains an
  opt-in compatibility check, not a default test dependency.
- Freshness is inferred only from existing sync-DB file mtimes and app `Now`;
  there is no refresh, no network metadata, and no guarantee mtime reflects
  actual repository state; the warning is advisory.
- Unsupported future ALPM marker/DB versions fail closed as
  `local_db_unavailable`; supporting future pacman database formats requires
  a later contract update.
- No durable requested/keep store exists; `--keep` is per-invocation only.
- No test asserts real filesystem `.pacsave` outcomes, real root/helper/sudo
  behavior, real TTY/desktop behavior, or pacman transaction atomicity; those
  remain out of scope for the default hermetic strategy and require separate
  opt-in sandbox verification.
