# pscku v0.5 orphan-removal deterministic test strategy

**Status:** Normative test strategy companion to
[`../research/remove-orphans.md`](../research/remove-orphans.md),
[`cli-contract.md`](cli-contract.md), [`security-model.md`](security-model.md),
[`../research/test-strategy.md`](../research/test-strategy.md), and the v0.4
test contracts ([`logging-test-v0.4.md`](logging-test-v0.4.md),
[`cache-cli-test-v0.3.md`](cache-cli-test-v0.3.md)) for pscku v0.5. It defines
the deterministic, offline, non-root unit, contract, integration, built-binary
end-to-end, logging/privacy, race/shuffle/fuzz, and release/doc verification
requirements for the fixed v0.5 scope below. It adds no Go implementation code
and does not claim any test result.

**Normative language.** MUST, MUST NOT, SHOULD, and MAY are used as in RFC
2119. Test file paths, package names, helper names, test names, commands, exit
statuses, and expected outcomes in this document are normative. Where an
implementation spells an internal type/function differently, the behavior and
the test file/package ownership below remain normative; the test file map must
be updated in the same change that renames a path.

**Fixed v0.5 scope.** The only new user-facing behavior is:

```text
pscku remove --orphans [--include-foreign] [--include-optional] [--keep <pkg>]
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
- explicit `remove <pkg>...` behavior remains unchanged except where shared
  snapshot-acquisition code is intentionally refactored (then its existing
  tests must be updated and must still assert the exact old CLI/helper
  behavior).

**Release metadata target:** compiled default version `0.5.0`; untagged
no-override release-script fallback `0.5.0-dev`. Release/doc assertions are in
Section 11.

**Related contracts:** [`../research/remove-orphans.md`](../research/remove-orphans.md)
(R-01..R-21 model, safety invariants I1-I12, HoldPkg/optdepends/provider
semantics), [`cli-contract.md`](cli-contract.md) (grammar, envelopes, exits,
streams, consent, euid-0/root/offline rules), [`security-model.md`](security-model.md)
(privilege/euid-0/root/helper/logging boundaries), [`logging-test-v0.4.md`](logging-test-v0.4.md)
(existing logging event schema and fail-safe expectations),
[`transaction-planner.md`](transaction-planner.md) (plan/digest/revalidation
and unresolved-operation contract), and [`../usage.md`](../usage.md).

## 1. Scope invariants and test-environment limits

### 1.1 Behavior under test

1. **Orphan mode:** `remove --orphans` computes the protected-root closure from
   the current local database snapshot and resolved pacman configuration, then
   plans removal of only unreachable dependency-reason packages. Default policy
   protects explicit, unknown/unparseable, requested/keep, `HoldPkg`, foreign,
   and optional-referenced packages and their required closure. Every installed
   satisfier of a required dependency is kept.
2. **Opt-ins and keep:** `--include-foreign` and `--include-optional` relax only
   their named protections and only when explicitly supplied; `--keep <pkg>`
   adds requested roots. `--keep` is repeatable and must be syntactically
   validated; unknown keep names fail closed as described in Section 6/7.
3. **Explicit target plan:** the resolved plan is a sorted, unique, bytewise
   package-name list. Real execution uses the **existing** helper action
   `remove` with exactly that list; no `-s`, `-c`, `-n`, `--noconfirm`,
   `--root`, config override, or raw flag reaches the helper.
4. **euid-0 refusal:** `remove --orphans` (both dry-run and real) invoked with
   euid 0 fails `policy.root_execution_denied` (exit 5) before config loading,
   path admission, snapshot acquisition, prompt/stdin access, logging, or
   elevation.
5. **`--root` rejection:** `--root` combined with `--orphans` (dry-run and
   real) fails `policy.root_override_denied` (exit 5) before config, snapshot,
   prompt, logging, or elevation. `--root` with explicit remove retains its
   existing dry-run read-only behavior.
6. **Zero-target no-op:** an orphan plan with no candidates is a successful
   no-op. It MUST NOT prompt/read stdin, MUST NOT call elevation/helper, MUST
   NOT emit structured logs or create log/state artifacts, and MUST NOT claim a
   package mutation. Dry-run reports `requires_confirmation:false` with an empty
   remove list; real no-op succeeds once ordinary pre-config gates pass.
7. **Snapshot acquisition:** local state comes from exact read-only
   `pacman -Qii --color never` and sync literal names from exact read-only
   `pacman -Slq --color never`, parsed strictly and fail-closed. No refresh,
   no elevation, no shell, no `-R`, and no host mutation.
8. **Strict config fail-closed:** unresolved/unreadable/invalid pacman
   configuration, invalid `HoldPkg` patterns, missing/empty sync snapshot, or
   malformed local metadata aborts automatic orphan planning with a structured
   error; it never infers "no holds", "native", or "no orphans" from missing
   data.
9. **Logging:** successful real non-empty orphan removal uses the existing
   four events (`command.start`, `transaction.start`, `transaction.finish`,
   `command.finish`) with `operation:"remove"` and `target_count` equal to the
   exact number of resolved target nodes. No target names, package names,
   dependency names, keep values, raw snapshot output, child output, or paths
   are logged. Logging remains best-effort/non-fatal. All dry-run, no-op,
   refused, stale, cancelled, declined, unattended, root, euid-0, offline,
   unresolved-operation, helper-limit, and failure paths emit no logs and
   create no log directories/files.
10. **Unresolved operations:** real orphan mutation is blocked by a prior
    unresolved operation (`state.unresolved_operation`, exit 5) before
    confirmation/elevation/logs; dry-run remains read-only with the existing
    `planner.recovery.unresolved_operation` warning.
11. **Planner/digest binding:** request/selection/context/plan digests include
    orphan mode, opt-in flags, keep selection, snapshot identity, installed
    graph/reason/optdepends fields, HoldPkg, foreign classification, and policy.
    Dry-run vs real of the same semantic request share a plan digest. Cross-mode
    (explicit remove vs orphan remove), opt-in, keep, and snapshot drift change
    the digest and fail `plan.stale` (exit 5) before elevation/logs when a
    mismatched digest is supplied or revalidation observes drift.

### 1.2 Invariants every test area must pressure

| ID | Invariant | Required negative/security pressure |
| --- | --- | --- |
| ORPH-I1 | Pure algorithm matches R-01..R-21 and safety invariants I1-I12 | Explicit/unknown/keep/hold/foreign/optional roots; closure; cycles; self-edges; providers/versions; optdepends; conflicts/replaces/makedepends/checkdepends/self-provides non-edges; fail-closed metadata/config. |
| ORPH-I2 | Deterministic canonical output | Bytewise name order; duplicate-free; sorted sets independent of input slice order or map iteration; identical results/digests across repeated runs and shuffled inputs; no locale-sensitive ordering. |
| ORPH-I3 | Snapshot is strict, bounded, and fail-closed | Exact `-Qii`/`-Slq` argv; required fields; reason enum/unknown; duplicate blocks/fields; control/invalid UTF-8; line/input/output size bounds; empty sync/config errors; no partial parse accepted. |
| ORPH-I4 | No helper changes or dangerous expansion | Existing helper action `remove` with exact sorted names; no `-s`/`-c`/`-n`/raw flags/`--noconfirm`/stdin `-`; >256 targets or >64 KiB operands fail `helper.rejected` before elevation; no refresh/`-Sy`. |
| ORPH-I5 | Root/owner/offline/attended gates precede effects | euid-0 orphan refusal including dry-run before config/runner/stdin/logs; `--root` with `--orphans` rejected including dry-run; real non-TTY/`--no-input`/offline/offline config refused before snapshot/elevation/logs. |
| ORPH-I6 | Zero-candidate no-op is inert | No prompt/stdin read, no elevation/helper, no logger construction/log files/state dirs, no state/config/cache writes; deterministic success for dry-run and real. |
| ORPH-I7 | Digests bind review to execution | Cross-mode/opt-in/keep/snapshot drift changes request/context/plan digest; dry-run vs real parity; `plan.stale` before elevation/logs; revalidation drift after confirmation fails closed. |
| ORPH-I8 | Logging schema/privacy/non-fatal unchanged | Existing four events only; operation `remove`; exact `target_count`; no target names/raw package/dep/keep/snapshot/child data/secrets; sink/lock/rotation failures never alter operation outcome. |
| ORPH-I9 | Failures are typed, sanitized, bounded | Known error mapping; no raw pacman/child stderr or untrusted names in messages/details/logs; no panic on hostile output; cancellation mapping; unresolved operation mapping. |
| ORPH-I10 | Default suite is hermetic | No real pacman/pacman-conf/helper/sudo/root/TTY/network, no host config/DB/cache/state/logs, no writes outside temp dirs; fake runners/fakebin only; test duration has no sleeps. |
| ORPH-I11 | Release/docs/version consistency | `0.5.0` default, `0.5.0-dev` untagged fallback, CI/build checksum rules, help/usage/README/CHANGELOG/release notes describe only fixed scope and no stale deferred claims. |

### 1.3 Test-environment limits (normative)

Default `go test` (including `-race -shuffle=on`) MUST run on an ordinary
non-root Linux host and MUST NOT perform:

- real `pacman`, `pacman-conf`, `sudo`, `pkexec`, helper, `git`, `gpg`, `bwrap`,
  `makepkg`, or any package transaction; all external tools are injected fake
  `Runner`s or generated fakebin shims;
- real euid 0 execution or real filesystem ownership attacks; root/euid tests
  use `Deps.Euid` or package UID seams and synthetic metadata. Permission tests
  that require real unprivileged denial skip with a clear reason only if the
  test process is actually euid 0;
- real TTY/PTY allocation; TTY tests use `tty.TTYState`, in-memory streams,
  `trackingReader`, and `--no-input`;
- live or non-loopback network/DNS/TLS; built-binary tests may include the
  loopback-only network sentinel used by existing `cacheBinaryEnv` tests and
  assert zero connection attempts;
- reading or writing host `/etc/pacman.conf`, `/etc/pacman.d`, `/var/lib/pacman`,
  `/var/cache/pacman/pkg`, `/var/log/pacman.log`, `/etc/pacman.d/gnupg`, host
  pscku config/state/cache/logs, or any path outside `t.TempDir()`/test-owned
  temp XDG/HOME/TMPDIR roots;
- wall-clock sleeps/timing assertions or dependence on host locale/timezone/
  umask/clock; fixed clocks, injected `Now`, deterministic ordering only.

**Known harness gap to resolve for built-binary tests (normative seam
requirement).** The current `cmd/pscku` / `app.RunMain` reads the fixed
`/etc/pacman.conf` through `loadPacmanConfig` and launches the fixed absolute
`/usr/bin/sudo`/`/usr/lib/pscku/pscku-helper` for real mutations. Therefore:

- built-binary success journeys for `--orphans` (dry-run/no-op/failure mapping)
  MUST NOT read host `/etc/pacman.conf`. v0.5 MUST provide a hermetic
  built-binary fixture-config mechanism (for example an unexported link-time
  string var defaulting to `/etc/pacman.conf` that tests override with
  `-ldflags -X` when building a test binary, or an equivalent explicitly
  documented unprivileged path seam) so the test binary points at a temp
  `pacman.conf`; it MUST NOT change production default behavior or let callers
  override security policy. If that seam is rejected, built-binary success
  journeys are blocked and MUST be replaced by in-process E2E with injected
  `PacmanConfig`, not by reading host config.
- built-binary real mutation confirmation/elevation cannot be exercised with
  the fixed absolute helper/elevator paths without host writes; built-binary
  journeys MUST cover read-only/dry-run/refusal/no-op/error surfaces only.
  Real mutation confirmation, elevation request, completion, and structured
  logging are covered by `internal/app` tests with `Deps.Elevation` fake and
  `Deps.NewLogger` sink injection, and (optionally, gated) by an opt-in
  privileged/disposable sandbox suite outside this default strategy.

## 2. Test seams, files, and helpers

### 2.1 Normative test/ownership file map

| Area | Package / file(s) | Status | Primary responsibility |
| --- | --- | --- | --- |
| Pure orphan algorithm R-01..R-21 | `internal/orphans/fixtures_test.go`, `algorithm_test.go` | New package/tests | Deterministic fixture builder for R-01..R-21; protected roots, closure, candidate categories, diagnostics, failure-closed metadata. |
| Algorithm adversarial edges | `internal/orphans/adversarial_test.go` | New | Self-dependencies/self-provides, cycles/SCCs, providers/versions, optdepends, foreign/locality, HoldPkg protection, conflicts/replaces/makedepends/checkdepends non-edges, malformed metadata, category/reason reasons, input-order determinism. |
| HoldPkg fnmatch parity | `internal/orphans/fnmatch_test.go`, `internal/plannerbridge/orphans_plan_test.go` | New | Shared table corpus for POSIX `fnmatch` parity between pure orphan protected roots and planner HoldPkg target warning/refusal; malformed pattern fail-closed. |
| Algorithm properties/fuzz | `internal/orphans/property_test.go`, `internal/orphans/fuzz_test.go`, `internal/orphans/testdata/fuzz/FuzzDetectOrphanPlan/` | New | Invariant property tests over generated graphs; native fuzz target with committed seeds; no panics/hangs. |
| Strict local/sync parsers | `internal/pacparse/orphans_test.go`, `internal/pacparse/fuzz_test.go`, `internal/pacparse/testdata/orphans/` | New + fixtures | Strict `-Qii` local snapshot parser and `-Slq` sync-name parser: required fields/reasons, duplicates, controls/UTF-8, bounds, `None` sentinels, fixture drift. |
| Snapshot acquisition | `internal/officialsearch/orphans_test.go` | New | Exact read-only `-Qii`/`-Slq` argv sequence, preflight, config fail-closed, no refresh/elevation/shell, output-size/malformed/cancel mapping. |
| Planner request/selection/digest | `internal/plannerbridge/orphans_request_test.go`, `internal/plannerbridge/orphans_digest_test.go` | New | Orphan request/selection context parsing/validation, keep/opt-in/cross-mode identity, dry-run/real parity, context/plan digest sensitivity and canonicalization, snapshot drift. |
| Planner resolution/revalidation | `internal/plannerbridge/orphans_plan_test.go`, `internal/plannerbridge/testdata/orphans/` | New | Orphan resolve semantics over fixtures, zero-target resolved plan, opt-in/keep, HoldPkg parity, blocked plans, golden digest fixtures (update mode disabled in CI). |
| CLI grammar/help/validation | `internal/cliargs/orphans_test.go` | New | Options metadata/help, placement/terminator, applicability, conflicts/duplicates, option dependencies, validation order, help/version short-circuit. |
| CLI existing updates | `internal/cliargs/parse_test.go` | Update | Option/command counts, removed-option list, repeatable list, applicability matrix, help assertions, option-dependency tests. |
| App integration | `internal/app/orphans_test.go` | New | Dry-run/real/confirm/decline/EOF/non-TTY/`--no-input`/`--yes`, offline/root/offline config/euid-0, plan.stale/drift, zero no-op, helper limits, unresolved op, failure mapping, snapshot argv. |
| App logging | `internal/app/orphans_logging_test.go` | New | Operation `remove` four-event exact fields/target_count; privacy canaries; excluded/refused/no-op paths emit nothing; sink failure non-fatal. |
| App existing fakes/helpers | `internal/app/mutate_test.go`, `internal/app/logging_mutate_test.go`, `internal/app/logging_integration_extra_test.go` | Update | `removeUpgradeRunner`/remove fakes answer `-Qii`/`-Slq` when shared acquisition is used; existing remove assertions preserved. |
| Built-binary E2E journeys | `internal/e2e/orphans_test.go` | New | Hermetic fakebin/shim journeys for help/version/grammar, dry-run/no-op, refusals/failures, exact shim argv, secret/hygiene/log-absence, no network. |
| Built-binary release/docs | `internal/e2e/orphans_release_test.go` | New | Release notes/changelog/README/usage/CI/version token assertions and `0.5.0-dev` script fallback reuse. |
| Existing built-binary helpers | `internal/e2e/helpers_test.go`, `internal/e2e/cache_test.go`, `internal/e2e/cli_test.go` | Update | Add `-Qii`/`-Slq` read-only shim support/allowed-call cases; update remove fake runner; version expectations; new orphan env helper/reuse `requireBinary`, `snapshotTree`, `assertNoSecretLeak`, `newCacheBinaryEnv` network sentinel. |
| Version assertions | `internal/buildinfo/buildinfo_test.go`, `internal/app/logs_test.go`, `internal/app/logging_repair_test.go`, `internal/e2e/v02_contract_test.go`, `internal/e2e/cache_test.go`, `internal/e2e/logs_test.go`, `internal/e2e/logging_test.go` | Update | `0.4.0`/`0.4.0-dev` expected defaults become `0.5.0`/`0.5.0-dev` where they assert compiled default/fallback. |
| Logging package contract sanity | `internal/logging/*_test.go` | No production change; run/extend only if necessary | Existing allowlists/operations already include `remove` and `target_count`; verify all event/field/privacy/bounds/race tests remain green with new app scenarios. |

**Production touchpoints (for ownership/context, not test code):**
`internal/orphans` (new pure algorithm), `internal/pacparse` (strict snapshot
parser additions), `internal/officialsearch` (snapshot acquisition),
`internal/plannerbridge` (request/selection/context/resolve/digest additions),
`internal/cliargs` (four options/help/applicability/dependencies),
`internal/app` (orphan dispatch, early gates, no-op, limits, logging),
`internal/buildinfo`, `scripts/build-release.sh`, `.github/workflows/ci.yml`,
and docs/release files. `internal/elevation`, `internal/helperproto`,
`cmd/pscku-helper` MUST NOT change for v0.5.

### 2.2 Reused existing test helpers (exact names)

- **`internal/cliargs`:** `parseMustOK`, `parseMustErr`, `containsOptionNamed`,
  `equalStrings`, `OptionsForCommand`, `AllOptions`, `AllCommands`,
  `ApplicabilityOf`, `LookupOption`, `ResolveHelp`, `makeHelpTopic`.
- **`internal/pacparse`:** `requireNoErr`, `requireErrorKind`, `MaxLineBytes`,
  `MaxInputBytes`, existing `ParseInfo`/`ParseInfoBlock`/`ParseList` tests and
  fixture strings as style reference; use new fixture-integrity helper for
  `testdata/orphans`.
- **`internal/officialsearch`:** `fakeRunner` (`enqueue`, `hook`,
  `recordedCalls`, `callCount`), `mustService`, `assertReadOnlyCall` (extend
  allowed first flags for new strict tests), `assertNoCalls`.
- **`internal/plannerbridge`:** `baseConfig`, `fixtureInput`, `syncInput`,
  `mustRequest`, `mustResolve`, `expectTypedError`, `findDiagnostic`,
  `findNode`, `findActionForNode`, `nodeNames`, `equalStrings`.
- **`internal/app`:** `newTestEnv`, `enableTTY`, `setStdin`, `run`,
  `decodeEnvelope`, `envelopeErrorCode`, `fileMode600`, `writeUserConfig`,
  `trackingReader`, `removeUpgradeRunner` (update), `infoBlock`, `containsArg`,
  `snapshotTree`/`assertTreeUnchanged` (from `aur_cache_test.go`),
  `mutateTestEnv`, `mutateTestLogSink`, `mutateTestAssertFourEvents`,
  `mutateTestExactKeys`, `mutateTestAssertFinishFailure`,
  `mutateTestAssertEnvelope`, `extraLogSink`, `extraLogScenarioRemove`,
  `extraLogAssertExactKeys`, `writeRepairOperation`.
- **`internal/e2e`:** `newTestEnv`, `requireSuccessEnvelope`,
  `requireErrorEnvelope`, `requireHumanError`, `decodeEnvelope`,
  `assertNoSecretLeak`, `snapshotTree`, `assertReadOnlyPacmanCall` (extend),
  `newCacheBinaryEnv` (network sentinel/env/hygiene pattern),
  `requireBinary`, `TestMain` built binary, `findModuleRoot`,
  `v02ContractBuildBinary`, `v02ContractCheckReleaseScriptFallback`.
- **`internal/version`:** `Compare`, `ParseConstraint`, `CheckConstraint`,
  `parseEVR` tests (`TestCompare`, `TestParseConstraint`,
  `TestCheckConstraint`, `TestCheckConstraintErrors`, `TestParseEVR`) as the
  libalpm-compatible version/constraint oracle; orphan provider/version tests
  reuse their fixture vectors and cross-check parity.
- **`internal/logging`:** `fixedClock`, `intPtr`, `int64Ptr`, `readLines`,
  `decodeLine`, `failingWriter`, `shortWriter`, `TestPrivacyCanary*` pattern,
  `TestHardeningAllEventsEmitConformantRecords`.

### 2.3 Fixture layout and provenance

Normative fixture rules (see also research test-strategy Section 5):

1. **Pure algorithm fixtures** live in `internal/orphans/fixtures_test.go` as
   deterministic Go tables keyed `R-01`..`R-21`; a test helper builds snapshots
   from declarative records (name, version, reason, depends, optdepends,
   provides, sync-membership, config/HoldPkg/keep/policy). No host inventory,
   real package names beyond generic fixtures, or locale/time dependence.
   `TestOrphanFixtureCoverageAndIntegrity` MUST assert the exact set
   `{R-01,...,R-21}` is present once each and that every fixture's declared
   inputs are internally valid or explicitly marked corrupt for fail-closed
   cases.
2. **Parser golden fixtures** live under
   `internal/pacparse/testdata/orphans/`:
   - `local-qii/valid-basic.txt`, `local-qii/valid-optdepends-provides.txt`,
     `local-qii/valid-none-sentinels.txt`, `local-qii/valid-unknown-reason.txt`,
     `local-qii/invalid-missing-name.txt`, `local-qii/invalid-missing-version.txt`,
     `local-qii/invalid-missing-reason.txt`, `local-qii/invalid-missing-provides.txt`,
     `local-qii/invalid-missing-depends.txt`, `local-qii/invalid-missing-optdepends.txt`,
     `local-qii/invalid-duplicate-field.txt`, `local-qii/invalid-duplicate-package.txt`,
     `local-qii/invalid-control.txt`, `local-qii/invalid-utf8.bin`,
     `local-qii/invalid-bad-reason.txt` (if strict parser rejects unknown text;
     otherwise `local-qii/unknown-reason.txt` plus R-03 behavior),
     `local-qii/invalid-oversized-line.txt` (generated in test to avoid large
     checked-in file);
   - `sync-slq/valid-names.txt`, `valid-duplicate-names.txt`,
     `invalid-empty-line.txt`, `invalid-control.txt`, `invalid-utf8.bin`;
     large-line/input-bound fixtures generated in memory from
     `MaxLineBytes`/`MaxInputBytes` boundaries.
   - `manifest.json` or sidecar provenance records for each checked-in file:
     `synthetic:true`, `origin:"hand-authored from pacman 7.1.0 / libalpm
     16.0.1 documented output contract; not captured from a live host"`,
     command shape (`-Qii --color never` or `-Slq --color never`),
     `LC_ALL=C`, `TZ=UTC`, `pacman_version:"7.1.0"`,
     `libalpm_version:"16.0.1"`, LF line endings, SHA-256 of exact bytes, and
     creation date. `TestLocalSnapshotFixtureIntegrity` recomputes hashes and
     fails on drift. No real host package lists, real user paths, or secrets.
3. **Planner golden digests** live in
   `internal/plannerbridge/testdata/orphans/golden_digests.json` with
   provenance/generation metadata for a small set of canonical fixtures
   (including one orphan plan, one cross-mode explicit remove, one opt-in, one
   keep, and zero-target). Normal CI only compares against checked-in values;
   there is no auto-update flag/env path in CI. Canonical JSON/digest fixtures
   must be independent of map iteration and host locale.
4. **Built-binary fixtures** are generated per test under `t.TempDir()`:
   fakebin/shim directory, temp `HOME`/`XDG_*`/`TMPDIR`, temp pacman config
   fixture (per the seam requirement in Section 1.3), and fake pacman shim
   emitting the `-Qii`/`-Slq` fixtures. No checked-in executable shims and no
   writes outside temp roots; use Go string constants for shim scripts as in
   existing `pacmanShimScript`, with a NUL/length-safe invocation log.
5. **Fuzz seeds** live under `internal/orphans/testdata/fuzz/FuzzDetectOrphanPlan/`,
   `internal/pacparse/testdata/fuzz/FuzzParseLocalSnapshot/`, and
   `.../FuzzParseSyncNames/`; minimized failures are committed as regression
   seeds and rerun by default `go test`.
6. **Provenance/drift checks** run in the default suite for parser fixtures
   and planner golden digests; no fixture regeneration occurs during
   `go test ./...` or CI.

## 3. Pure algorithm tests (`internal/orphans`)

### 3.1 R-01..R-21 fixture acceptance matrix

All fixtures use the defaults `include_optional=false`,
`include_foreign=false`, `HoldPkg=[]`, `RequestedKeep=[]` unless stated.
`E` = explicit reason (missing `%REASON%`/`0`), `D` = dependency reason (`1`),
`U` = unknown/unrecognized reason. Every case is a subtest of
`TestOrphanFixturesR01ToR21` (or named subtests in the same package) with
exact candidate/protected/category assertions.

| ID | Fixture and action | Required assertions (expected outcome) |
| --- | --- | --- |
| R-01 | `E app` no deps; `D lib` no deps; sweep | `lib` is candidate (seed); `app` is protected root with reason explicit; candidates sorted `["lib"]`; no mutation of explicit. |
| R-02 | `E app` deps `[lib]`; `D lib`; sweep | `lib` reachable from explicit `app`; candidates empty; protected/edge reason shows required-by `app`. |
| R-03 | `U weird` no deps; `D orphan` no deps; sweep | `weird` is protected/unknown and reported with an explicit unknown-reason diagnostic; `orphan` is a dependency candidate when represented in the algorithm result, but automatic mutation is blocked fail-closed by the unknown-reason diagnostic (no executable/authorizing plan); unknown is never treated as dependency. |
| R-04 | `E app` deps `[virt>=2]`; `D p1` provides `[virt=2.1]`; `D p2` provides `[virt=1.0]`; sweep | `p1` kept (versioned provision satisfies constraint); `p2` not a satisfier for `virt>=2`, is candidate; unversioned `provides=[virt]` likewise does not satisfy `virt>=2` (subcase asserts both). |
| R-05 | `E app` deps `[virt]`; `D p1`, `p2` both provide `[virt]`; sweep | Both `p1` and `p2` kept; all installed satisfiers required; no single-provider choice or redundant-provider cleanup. |
| R-06 | `E app` optdep `[opt: tool]`; `D tool`; `D lib`; sweep default then `include_optional=true` | Default: `tool` protected as optional-of `app`, `lib` candidate; optional warning/owner exact. Opt-in: `tool` candidate with optional-owner warning; no silent cascade removal. |
| R-07 | `D O` (no dependents) depends `[lib]`; `D lib`; `E app` deps `[lib]`; `D extra`; sweep | `lib` kept via explicit `app`; `O`, `extra` candidates. Subcase without `app`: closure includes `O` and `lib` (both cascade/seed categories as defined), while direct `-Qdt`-style seed would be only `O`. |
| R-08 | `D A` deps `[B]`; `D B` deps `[A]`; no explicit dependents; sweep | Both `A` and `B` candidates in one cycle/SCC component; cycle classification/labels deterministic; direct `-Qdt` would report neither. |
| R-09 | `E app` deps `[A]`; `D A` deps `[B]`; `D B` deps `[A]`; sweep | All kept; cycle reachable from explicit `app`; zero candidates; cycle not reported as orphan component. |
| R-10 | `E app` no deps; `D foobar` no deps; `HoldPkg=[foo*]`; sweep and targeted remove `foobar` | Automatic sweep keeps `foobar` as hold root; targeted planner removal of `foobar` keeps existing HoldPkg warning/refusal semantics (noninteractive refused, interactive warning, never auto-confirm). |
| R-11 | `D reqpkg` deps `[sub]`, in `RequestedKeep`; `D sub`; `D orphan`; sweep | `reqpkg` and `sub` protected via requested root closure; only `orphan` candidate; requested reason/owner recorded; `-Qdt`-style would differ. |
| R-12 | `D foreign-dep` not in `S`; `E app` no deps; `D foreign-needed` not in `S` but `app` depends on it; `D native-orphan` in `S`; sweep default then `include_foreign=true` | Default: `foreign-dep`, `foreign-needed` kept as foreign roots/closure; `native-orphan` candidate. Opt-in: `foreign-dep` candidate with foreign warning; explicit `app` and required deps remain protected; `foreign-needed` remains reachable from `app`. |
| R-13 | `D same-name` local version `2-1`; sync `S` has literal `same-name` version `1-1`; `D dropped` absent from `S`; `E app`; locality evaluation | `same-name` native by literal name regardless version mismatch; `dropped` foreign/protected default; neither classified as AUR; provider/version does not affect locality. |
| R-14 | `E app` deps `[old]`; `D old`; `E app2` deps `[libfoo.so=1-64]`; `D libfoo` provides `[libfoo.so=1-64]`; targeted remove `libfoo` / orphan graph | `app2` keeps `libfoo` via provides; removing `libfoo` alone must be refused by the planner invariant/closure unless `app2` is explicitly involved; no automatic reverse-cascade (`-Rc`) behavior. |
| R-15 | `E app` deps `[dep, explicit-dep]`; `D dep`; `E explicit-dep`; target `app` cascade/plan | Explicit dependency `explicit-dep` is never auto-pulled as a cascade dependency (single `-s` equivalence); `dep` cascade behavior matches the pinned algorithm contract; no `-ss`/`-Rc` automatic removal. |
| R-16 | `E app` deps `[dep]`; `D dep`; `E keeper` optdep `[dep: feature]`; target `app` default then `include_optional=true` | Default: `app` target removable, `dep` kept because optional-referenced by kept `keeper`; opt-in exposes `dep` with warning, never silent. |
| R-17 | `E app` deps `[dep]`; `D dep` with backup `[etc/x.conf]`; preview default | Preview reports backup-risk warning/metadata (`remove.backup_files`-equivalent) without claiming file-level `.pacsave` simulation; `--nosave` is not accepted in v0.5 and remains `usage.unknown_flag`. |
| R-18 | `E app` deps `[dep]`; `D dep`; dry-run then execution contract | Dry-run is advisory and non-mutating; exact helper action/argv is `remove app dep` (sorted by names: `app dep`); no `-s`/`-c`/`-n`/`-Rnp`/`--noconfirm`/pipe/stdin; preview that changes snapshot before execution is stale/replanned/refused; pacman remain final authority. |
| R-19 | Empty candidate set; sync/installed fixture only protected packages | Successful no-op: empty candidate/remove list; no `-R`/helper/elevation; exit 0; dry-run `requires_confirmation:false`; real no-op inert per Section 1.1. (The `pacman -Qdtq` exit-1 observation is a pacman behavior note; pscku MUST NOT invoke `-Qdtq` or treat exit 1 as generic failure.) |
| R-20 | `D selfprov` provides `[selfprov]`; `E app` conflicts `[selfprov]`; `E app` replaces `[selfprov]`; `D buildonly` with makedepends/checkdepends only; sweep | `selfprov` is a candidate (self-provides/conflicts/replaces/makedepends/checkdepends do not create required edges); `buildonly` candidate (no runtime edges); explicit `app` kept. |
| R-21 | Corrupt local entry/missing sync snapshot/unresolvable or invalid HoldPkg config/read error during snapshot; any candidate | Automatic plan aborted with structured fail-closed diagnostic/error; affected packages protected/unknown; never infer no-holds/non-foreign/no-orphans from missing data; no mutation plan/elevation/logs in app layer. |

### 3.2 Adversarial, edge, provider/version, optdepends, HoldPkg parity, order/determinism

| Test (file) | Fixture/input pressure | Expected assertions |
| --- | --- | --- |
| `TestSelfEdgesSelfProvidesAndCycles` (`internal/orphans/adversarial_test.go`) | Self-dependency `D self` depends `[self]`; self-provide; 2-cycle and 3-cycle disconnected; cycle reachable from explicit/hold/keep/foreign root; cycle with optional owner; duplicate dependencies/provides; malformed cycle; SCC sizes/order. | Self-dependency does not protect from orphan status (remains candidate, self-edge/cycle classified, no infinite loop); self-provide not an incoming edge; cycles correctly candidate/protected based on reachability; component members sorted bytewise; SCC classification deterministic. |
| `TestProviderVersionMatching` | Versioned vs unversioned `provides`; constraints `=`, `>=`, `<=`, `>`, `<`; epoch/pkgrel versions; versioned literal deps; multiple satisfiers; provider version invalid/missing; provides with `=version`; unrelated provides; literal name vs provides. Include the `internal/version/version_test.go` `TestCompare`/`TestCheckConstraint`/`TestParseEVR` vectors as parity corpus. | Exact libalpm-compatible matching through `internal/version`; unversioned provides does not satisfy versioned dep; versioned provides must be versioned; all satisfiers kept; parse errors fail closed; no single-provider selection; parity with existing version tests (no behavior drift). |
| `TestOptionalDependsProtection` | `optdepends` with description after `: `, versioned optional deps, provides optional deps, multiple owners, optional owner itself orphan/candidate, opt-in on/off. | Default protects each package matching any installed package's optdepends (including owners that are candidates); owner names/reasons reported; `include_optional=true` exposes candidates with warnings; no cascade removes optional deps silently; no `-Qdtt` assumption. |
| `TestForeignLocalityAndOptIn` | Empty/partial sync name set, literal name match despite version mismatch, dependency from foreign root, `include_foreign` true/false, foreign package also explicit/dependency/keep/hold; missing sync snapshot config error. | Foreign determined only by literal name in sync set; default protects foreign roots and their required closure; opt-in exposes dependency foreign candidates but keeps explicit/keep/hold; never labels AUR. |
| `TestHoldPkgProtection` | Patterns `foo*`, `pkg`, `a?c`, `[ab]x`, `[!a]x`, `[a-z]x`, `f*o`, literal regex metacharacters, leading dot pattern, names containing `+`/`@`/`.`; OR with other protections; invalid bracket/escape patterns. | POSIX fnmatch semantics (no `FNM_PATHNAME`/`FNM_PERIOD`; package names have no `/`); matches protected roots; invalid pattern returns config-syntax fail-closed error before planning; no hardcoded Arch `pacman glibc` defaults. |
| `TestHoldPkgFnmatchParityTable` (`internal/orphans/fnmatch_test.go` + `internal/plannerbridge/orphans_plan_test.go`) | One shared table of pattern/name pairs (ASCII, metacharacters, escaped characters, bracket ranges/negation, malformed patterns) evaluated by `orphans` protection and `plannerbridge` HoldPkg target detection. | Both paths return identical match/no-match for every valid pair; both reject malformed patterns fail-closed; planner no longer uses Go `path.Match` if it differs from POSIX fnmatch for any table entry; table provenance references POSIX `fnmatch(3)`/pacman `fnmatch(pattern,name,0)` semantics. |
| `TestFailureClosedMetadata` | Missing/unknown reason, invalid version/provides/depends/optdepends tokens, duplicate installed package names, missing sync snapshot, unsupported provider/version syntax, config nil/empty/invalid. | Returns typed fail-closed diagnostic; no candidate plan marked executable; affected entries reported/protected; no panic; deterministic error ordering. |
| `TestCategoryAndProtectedReasons` | Overlapping seeds/cascades/cycles; package both foreign and optional; multiple optional owners; hold + explicit; keep + dependency; duplicate edges. | Candidate category (`seed`/`cascade`/`cycle`) and protected reason/owners/dependency chain deterministic and sorted; no duplicate names; bytewise ordering; expected precedence documented in output. |
| `TestInputOrderDeterminism` | Permute installed package list, each package's depends/optdepends/provides, sync names list, keep list, HoldPkg range/provider order; compare results and canonical digest over many seeded permutations. | Output candidate list, protected/reason lists, categories, and planning digest are byte-identical for all permutations; repeated execution stable; no map/locale dependence. |
| `TestOrphanPackagesPure` (static/import guard) | Inspect `internal/orphans` (and pure parser package additions) package imports. | No `os/exec`, shell construction, network, or process/host-filesystem mutation imports in pure algorithm package; test itself uses Go parser/import scan and fails with offending import. |

### 3.3 Property and fuzz tests (`internal/orphans`)

- `TestOrphanGraphInvariants` (deterministic seeded generator, bounded
  package/edge counts, runs in default suite): for every generated graph:
  - candidates contain only dependency-reason packages;
  - no explicit, unknown, hold-matched, keep, default-foreign, or
    default-optional-protected package is a candidate;
  - every candidate is not reachable from any protected root via required
    dependency edges;
  - every target list is sorted bytewise and duplicate-free;
  - removing all candidates preserves at least one satisfier for every kept
    package dependency (I5), including versioned provides;
  - running detection twice on equivalent reordered inputs yields identical
    plan/digest; cycle components are consistent SCCs and terminate.
- `FuzzDetectOrphanPlan` (`internal/orphans/fuzz_test.go`): fuzz structured
  compact bytes/tokens into bounded synthetic package graphs; no external I/O,
  bounded allocation/iterations; assert no panic and invariants above; seeded
  with R-04/R-05/R-06/R-08/R-14/R-20 and adversarial seeds; failures committed
  under `internal/orphans/testdata/fuzz/FuzzDetectOrphanPlan/`.

## 4. Parser and snapshot acquisition contract tests

### 4.1 Strict parser contract (`internal/pacparse`)

Normative parser functions (names illustrative; behavior is normative):
strict local snapshot parser for `pacman -Qii --color never` output and strict
sync literal-name parser for `pacman -Slq --color never` output. Existing
`ParseInfo` behavior must remain backward compatible for `-Si`/`-Qi` callers;
new strict snapshot parsing must not loosen existing parsers.

| Test (file) | Inputs/vectors | Required pass conditions |
| --- | --- | --- |
| `TestParseLocalSnapshotValidFixture` (`internal/pacparse/orphans_test.go`) | Checked-in valid `-Qii` fixtures with multiple packages, fields in pacman order, `None` sentinels, continuations for `Optional Deps`, versioned depends/provides/optdepends, epoch/`pkgrel` versions, valid names (255 bytes), repo-less local fields. | Parses every package record preserving raw name/version/provides/depends/optdepends text; `None` -> non-nil empty slices; absent optional description preserved correctly; field order/provenance preserved; no synthesized fields; input fixtures unchanged. |
| `TestParseLocalSnapshotRequiredFieldsAndReasons` | Missing each of `Name`, `Version`, `Architecture`, `Provides`, `Depends On`, `Optional Deps`, `Install Reason`; `Install Reason` explicit/dependency/unknown/unrecognized text; empty values; duplicate fields; wrong block boundaries; unknown well-formed label. | Missing required fields fail `ErrMissingField` (with field name/line where applicable); explicit/dependency text maps to exact enums; unrecognized text maps to unknown (never dependency) and is surfaced for fail-closed R-03 handling; duplicate label fails `ErrDuplicateField`; malformed label/value/sentinel fails `ErrMalformed`; optional valid unknown labels tolerated or rejected consistently (test pins documented behavior) without confusing required fields. |
| `TestParseLocalSnapshotDuplicatesAndControls` | Two blocks with same package `Name`; duplicate `Name`/`Version`/`Install Reason` within block; NUL/DEL/ESC/C0/C1/Unicode control bytes; invalid UTF-8; BOM; CRLF; blank continuation; missing space after colon; oversized label/value; non-ASCII package/version/arch; 255/256-byte name boundary; 255/256-byte version boundary; max line boundary. | Duplicate package record fails closed (`ErrDuplicatePackage`/malformed); duplicate fields fail; controls/UTF-8/BOM/CRLF reject per strict parser contract; boundary max line accepted exactly, max+1 rejected `ErrLineTooLong`; name/version/repo/arch bounds enforced; no partial records returned. |
| `TestParseSyncNamesValidAndDedup` | `-Slq` fixture of one name per line, unsorted names, duplicate names (same literal in multiple sync repos), boundary names, trailing newline/blank trailing line, empty output. | Literal names parsed, validated, sorted bytewise, deduplicated to set/map; duplicate lines are not an error; empty output is represented as empty set (acquisition preflight decides whether empty is fail-closed, see 4.2). |
| `TestParseSyncNamesInvalidAndBounds` | Empty line in middle/leading, whitespace-padded line, extra columns (repo/version) when not expected, control/invalid UTF-8, leading `-`/`.`, path/version constraint-like tokens, name >255, line >64 KiB, total input >64 MiB boundary, CRLF. | Strict rejection with typed parse errors; no partial set returned; bounds enforced before full parse/unbounded allocation; exact boundary accepted/rejected at `MaxLineBytes`/`MaxInputBytes`. |
| `TestLocalSnapshotFixtureIntegrity` | Checked-in `internal/pacparse/testdata/orphans/` manifest. | Every recorded file exists, SHA-256/size matches manifest, provenance fields complete; no host-derived fixture; drift fails. |
| `FuzzParseLocalSnapshot`, `FuzzParseSyncNames` (`internal/pacparse/fuzz_test.go`) | Arbitrary bytes/strings seeded with valid, invalid, and boundary fixtures; no external I/O. | No panic/hang; bounded reads; errors are typed; valid parse result deterministic; failure seeds committed. |

### 4.2 Snapshot acquisition contract (`internal/officialsearch`)

The snapshot acquisition API (likely on `officialsearch.Service`, exposed to
the planner/app) MUST execute exactly two read-only queries through the
injected `Runner` (`pacman` only), in deterministic order:

1. local snapshot: exact argv `["-Qii", "--color", "never"]`;
2. sync literal names: exact argv `["-Slq", "--color", "never"]`.

No operands, no `--`, no `-Sy`/`-y`, no `-S`, `-R`, `-U`, `-w`, no
`--config`/`--root`/`--dbpath`/`--cachedir`/`--hookdir`/`--gpgdir`/
`--logfile`, no `--noconfirm`, no shell, no elevation, and no sync refresh.

| Test (file) | Vectors | Required pass conditions |
| --- | --- | --- |
| `TestOrphanSnapshotArgsExactReadOnly` | Builders and full acquisition with fake runner; forbidden-flag scan. | Exact argv slices above for `pacman`; only those two calls, in order; no extra invocation; forbidden flag list absent; no `-Sy` prefix; no operands/stdin `-`; no shell. |
| `TestAcquireOrphanSnapshotRunnerSequenceAndNoRefreshNoElevation` | Fake runner records calls and returns valid fixtures; `Service` has no elevation field; app wrapper fake elevation call count checked separately. | Call count 2 with exact args; if first fails, second not called (or deterministic documented short-circuit); no elevation object/call; no cache/state/config writes; returned snapshot has installed packages and sync set sorted/deduped. |
| `TestAcquireOrphanSnapshotPreflightConfigFailClosed` | Nil runner; nil/empty service; nil context/cancelled context; nil/invalid/empty pacman config (missing Architecture/DBPath?/no repositories/invalid repo names/unreadable config loader); invalid `HoldPkg` pattern; empty sync names; `-Slq` empty success; timeout/start error/malformed stderr. | Nil runner -> `ErrRunnerRequired` before runner call; nil context treated background or reject consistently without panic; cancelled context -> typed cancelled with zero runner calls; config errors fail closed before any runner call or before planning (no fallback to host defaults/HoldPkg=[]); empty sync snapshot with dependency candidates fails closed (no "all native"/"no orphans" inference); malformed HoldPkg fails closed `config.syntax`/documented typed error; runner start/error/nonzero exit mapped to `CommandError`/ErrCommandFailed without raw stderr leakage. |
| `TestAcquireOrphanSnapshotOutputBoundsAndMalformed` | Oversized stdout (line >64 KiB, total >64 MiB or configured fixed limit), invalid UTF-8/control, missing required field, duplicate local block, unknown reason propagation, huge dependency/optdepends arrays, malformed `-Slq` line, trailing garbage, empty stdout where required. | Rejects fail-closed with typed parser/`ErrInvalidOutput`/limit errors before returning partial snapshot; no panic/unbounded allocation; error never echoes raw output beyond bounded diagnostics; no raw secrets in error; valid boundary accepted. |
| `TestAcquireOrphanSnapshotContextCancellation` | Context cancelled before call, between queries (fake runner cancels after first), during second query. | Zero/one/two calls as expected; returns cancellation typed error; no partial snapshot accepted; no follow-up plan. |
| App-level query assertions (`internal/app/orphans_test.go`) | `TestOrphansDryRunAndSnapshotQueries` etc. | Fake app runner asserts exact `pacman` calls `-Qii --color never` then `-Slq --color never`; no `-Q` legacy query is required for orphan mode; no refresh/elevation/logs; existing explicit remove tests retain expected query behavior or are updated for shared refactor. |

## 5. Planner bridge request/selection/digest/revalidation tests

### 5.1 Request and selection context

The planner request MUST carry (or expose via an equivalent validated
selection-context object) these semantic fields in addition to existing
operation/targets/dry-run/offline/noninteractive/consent fields:

- orphan mode enabled;
- `include_foreign` boolean;
- `include_optional` boolean;
- canonical ordered/unique `keep` package-name list;
- validation that orphan mode is mutually exclusive with explicit target
  operands, and `include_*`/keep are meaningful only with orphan mode.

The planning input MUST carry installed packages with reason, depends,
optdepends, provides, version, arch/name, and a sync-literal-name snapshot
whose identity is part of context/digest. Tests may construct this through
helper builders in `internal/plannerbridge/orphans_*_test.go`; existing
`InstalledPackage` fields must remain backward compatible for v0.1-v0.4 tests.

| Test (file) | Vectors | Required pass conditions |
| --- | --- | --- |
| `TestParseOrphanRequestAndSelectionContext` (`orphans_request_test.go`) | `remove --orphans` with no targets; each opt-in; repeated `--keep pkg`; valid keep names (max 255, `@`, `_`, `+`, `-`, `.` internal); option ordering/dry-run/real. | Request accepted with exact orphan/opt-in/keep fields; keep canonicalized to unique sorted/ordered set per contract; dry-run/real flags excluded from request-digest identity but preserved in request; no targets allowed for orphan mode. |
| `TestOrphanRequestValidationAndConflicts` | Explicit remove targets + orphan mode; empty keep value; invalid keep syntax (`-x`, `.x`, `a/b`, `a>=1`, whitespace, control, >255, non-ASCII); keep without orphan; include flags without orphan; duplicate keep; non-installed keep. | Mutually exclusive mode/targets fails `usage.conflict` (CLI/app) or documented `usage.invalid_argument` before config/runner; invalid keep fails `usage.invalid_argument`/`usage.invalid_target` with no runner/elevation/logs; option dependencies fail `usage.missing_argument`; unknown keep fails closed (`package.not_found`, exit 4) in app/planner before elevation/logs; explicit `remove` without orphan still requires at least one target (`usage.missing_argument`). |
| `TestCrossModeRequestIdentity` | Same package names as explicit remove targets vs orphan mode with keep containing them; same plan candidate set reached via different keep/opt-in selections. | Request/orphan-mode fields change request/plan digest; explicit remove request never silently enables orphan policy; orphan request never behaves as explicit target removal; cross-mode `--plan-digest` reuse fails `plan.stale`. |
| `TestOrphanRequestDryRunRealDigestParity` (`orphans_digest_test.go`) | Same orphan request with dry-run=true vs real (noninteractive/consent flags varied); same context/installed/catalog/sync snapshot. | Request digest and Plan digest identical across dry-run/real invocation controls; plan nodes/diagnostics/candidate order identical except authorization flags; digest binding supports preview -> real execution. |
| `TestZeroTargetOrphanRequest` | Orphan request with no candidates (all explicit/held/protected), explicit remove with zero targets. | Orphan zero-target resolves to `PlanResolved` with zero nodes/actions, no blocking diagnostics, stable deterministic digest, no candidate mutation authorization (app special-cases no-op); explicit remove zero targets remains `usage.missing_argument`. |

### 5.2 Selection context, resolution, and snapshot drift

| Test (file) | Vectors | Required pass conditions |
| --- | --- | --- |
| `TestResolveOrphanPlanFixtures` (`orphans_plan_test.go`) | Algorithm fixtures ported through plannerbridge (`InstalledPackage`, config HoldPkg, sync set, request keep/opt-ins); representative R-01..R-21. | Plan status/nodes/actions match algorithm contract; nodes are `ActionRemove`, phase remove, sorted bytewise; no install/upgrade nodes; no `-s`/`-c` expansion; blocked plans for unknown reason/corrupt metadata/missing config/sync. |
| `TestOrphanPlanKeepAndOptIn` | Request keep closure; include_foreign false/true; include_optional false/true; combined flags. | Default candidates respect protections; opt-ins expand only named class with warnings/diagnostics; keep closure remains protected even with opt-in; explicit/unknown/hold never candidates; plan nodes/diagnostics deterministic/ordered. |
| `TestOrphanPlanHoldPkgParity` | Shared fnmatch table; held target in candidates; held package reachable/cascade; malformed pattern; noninteractive vs dry-run target remove. | Orphan mode never includes held package; planner target-hold warning/refusal consistent with fnmatch table; malformed pattern blocks with `config.syntax`; no auto-confirm. |
| `TestOrphanPlanFailureClosed` | Unknown reason; malformed installed metadata/version/provides/depends/optdepends; duplicate installed names; sync snapshot identity mismatch; unresolved operation; root alternate; missing architecture; invalid metadata; context cancellation? | No `PlanResolved` executable plan on corrupt/unknown/unsupported input; structured diagnostics mapped to documented codes (`policy.refused`/`planner.package.not_found`/`config.syntax`/`state.unresolved_operation`/etc.); no elevation authorization. |
| `TestOrphanContextDigestSnapshotDrift` (`orphans_digest_test.go`) | Mutate one input at a time from a base orphan fixture: installed package added/removed/version/reason changed; depends/optdepends/provides changed; sync literal added/removed (foreign flips); installed snapshot ID; sync snapshot ID; HoldPkg changed/added; keep added/removed/reordered; include flags flipped; offline/root/config fingerprint/policy fingerprint; unresolved operations; operation mode. | Every semantically relevant mutation changes `ContextDigest` and `PlanDigest`; purely input-slice reordering and keep-order canonicalization preserve digest; dry-run/real invocation flags preserve digest; cross-mode changes digest; no mutation silently ignored. |
| `TestOrphanPlanDigestCanonicalizationAndStability` | Repeated resolution; reordered installed/depends/provides/optdepends/sync/keep slices; golden digest fixtures `internal/plannerbridge/testdata/orphans/golden_digests.json`. | Repeated resolution identical; permutation identical; canonical plan bytes exclude `plan_digest`/authorization; golden digests match exactly or fixture is updated explicitly (no auto-update in CI); digest format `sha256:<64 lowercase hex>` length 71. |
| `TestOrphanPlanRevalidationChangesStale` | Preview request/context/digest vs changed revalidation context: new/removed package, reason flip, dependency/optdepends/provider change, sync snapshot drift flipping foreign, HoldPkg/keep/opt-in change, config/root fingerprint change, unresolved op appears. | Original preview digest fails revalidation; planner exposes mismatch/stale typed error (`planner.plan.stale`/`plan.stale`) or app converts to `plan.stale`; no authorization of mutated target set; no elevation/logs. |

Golden digest fixture layout/provenance and update policy: as Section 2.3 item
3; CI has no regeneration path; changing a golden digest requires review and a
visible fixture diff.

## 6. CLI grammar, help, conflicts, applicability, validation order

### 6.1 Normative option metadata and behavior

| Option | Arity | Applicability | Validation/behavior |
| --- | --- | --- | --- |
| `--orphans` | flag | `remove` only | Selects orphan mode; no operands allowed with it; repeated occurrence is `usage.conflict`; applies to dry-run and real; help/version short-circuit per existing rules. |
| `--include-foreign` | flag | `remove` only, requires `--orphans` | Relaxes foreign protection only in orphan mode; repeated occurrence conflict; without `--orphans` fails option dependency `usage.missing_argument` (exit 2) before config. |
| `--include-optional` | flag | `remove` only, requires `--orphans` | Relaxes optional-reference protection only in orphan mode; repeated occurrence conflict; without `--orphans` fails `usage.missing_argument` before config. |
| `--keep <pkg>` | value, repeatable | `remove` only, requires `--orphans` | Repeatable; each value validated as exact package-name grammar (no repo/constraint/path/leading dash/dot, 1-255 ASCII bytes, no controls/whitespace); duplicate values rejected deterministically (normative: `usage.conflict` at CLI or `usage.invalid_argument` at request validation; test pins whichever implementation documents, but MUST fail closed before config/runner); without `--orphans` fails `usage.missing_argument`. |

Help/usage expectations:
- `pscku remove --help`/`help remove` documents the existing usage
  `pscku remove <pkg>... [options]` and lists the new options with their
  descriptions; it must state orphan mode takes no package operands and that
  `--include-foreign`/`--include-optional`/`--keep` require `--orphans`.
- Root help continues to list `remove` and common flags; no group changes.
- `--include-foreign`, `--include-optional`, `--orphans`, `--keep` on
  non-`remove` commands are recognized but inapplicable ->
  `usage.unsupported_flag` (exit 2), not `usage.unknown_flag`; help/version
  short-circuit ignores operational options once path valid.

### 6.2 CLI test matrix (`internal/cliargs/orphans_test.go` + `parse_test.go`)

| Test (file) | Cases | Expected outcome |
| --- | --- | --- |
| `TestOrphansOptionsMetadataAndHelp` | `AllOptions` contains exact 4 new specs in metadata order; `LookupOption`/`OptionsForCommand("remove")` include them; root/remove/help text checks; group help unchanged. | Metadata/arity/repeatability/descriptions exact; `OptionsForCommand("remove")` includes all allowed new options and no unsupported ones; help lists them and states constraints; deterministic text. |
| `TestOrphansGrammarPlacementAndTerminator` | `remove --orphans`; options before/after command; `--` terminator; `remove -- --orphans` treats as operand (not option); `--keep pkg` placement; `--keep=--`/`--keep -x`. | Valid forms parse to `remove` with exact options/operands; after `--` tokens are operands (so `remove -- --orphans` has operand `--orphans` and no orphan flag; app/request rejects as conflict/invalid target); value options reject leading dash via existing rule; no panic. |
| `TestOrphansApplicabilityAndUnsupported` | `--orphans`, `--include-foreign`, `--include-optional`, `--keep x` on `search`, `info`, `install`, `upgrade`, `upgradeable`, `list`, `source.*`, `aur.*`, `cache.*`, `logs.*`, `repair`, `doctor`, `version`, `help`. | On non-remove operational commands -> `usage.unsupported_flag` exit 2 (after syntax/conflicts/policy); help/version ignore them (`OutcomeHelp`/`OutcomeVersion`); `ApplicabilityOf` returns allowed only for `remove`, ignored for help/version, unsupported otherwise. |
| `TestOrphansConflictAndDependencies` | `--orphans` + explicit operand; `--include-foreign` without `--orphans`; `--include-optional` without `--orphans`; `--keep x` without `--orphans`; repeated `--orphans`; repeated include; duplicate keep; incompatible `--source external`/`aur` with orphan; `--kind pacman-repo`; `--config` + `--no-config`; `--quiet` + `--verbose`. | Mode/operands -> `usage.conflict` exit 2 (before config/runner); dependent flags without orphan -> `usage.missing_argument` exit 2; repeats/duplicates -> `usage.conflict` (or pinned invalid_argument for duplicate keep); pre-config source/kind policy -> `policy.source_unsupported` exit 5 per existing order; existing option conflicts unchanged. |
| `TestOrphansValidationOrder` | Unknown flag + orphan; invalid keep value + missing config; `--source external remove --orphans --include-foreign`; `--kind pacman-repo remove --orphans`; `--include-foreign remove` without orphan; help + unknown flag after path; version + invalid operational flag; `remove --orphans app --help`. | Deterministic order: syntax/command path/help/version -> duplicates/conflicts -> pre-config policy -> applicability -> option dependencies -> operand/request validation; error code/exit matches stage; no config/runner/planner side effects for CLI-stage failures; help wins over operational validation once path valid. |
| `TestOrphansRepeatAndValueValidation` | `--keep` 1..255 bytes, allowed charset; 256 bytes; empty; spaces/tabs/newline/NUL/ESC; leading `.`/`-`; bare `-`; slash; `repo/pkg`; version constraint operators; duplicate keep; many keep values; `--keep` missing value; `--keep=-x`; `--orphans=true`. | Valid values preserved/order deterministic; invalid values rejected `usage.invalid_argument`/`usage.missing_argument` (as pinned) with no untrusted value echoed by unknown-flag paths; boolean flags reject `=value` `usage.invalid_argument`; no panic. |

### 6.3 Existing cliargs tests to update (exact)

- `TestUnknownCommandsFlagsAndSuggestions/unknown flags and removed options`
  (`internal/cliargs/parse_test.go`): remove `--include-foreign` and
  `--include-optional` from the "removed unknown flag" list; add assertions
  that they are known-but-dependent/unsupported as above. `--recursive`,
  `--no-save`, `--aur`, `--no-aur`, `--allow-stale` stay unknown with hints;
  `--keep`/`--orphans` become known.
- `TestApplicabilityMatrixEveryCommand`: command count stays 27; option count
  changes 29 -> 33; add new options to `remove` allowed map, and assert
  `ApplicabilityUnsupported` for every other command (help/version ignored as
  appropriate). Representative unsupported list should include new options on
  non-remove commands; representative supported list should include
  `remove --orphans --include-foreign --include-optional --keep foo`.
- `TestHelpMetadataAndResolver`: options count 29 -> 33; repeatable option list
  adds `--keep` (alongside `--fingerprint`, `--allowed-origin`, `--key-file`);
  remove help checks for new flags; root common flag checks unchanged; every
  `OptionsForCommand` option appears in help.
- `TestParseValueOptionsAndDefaults` / `TestLeadingDashRuleAndBooleanRejection`
  / `TestOptionDependenciesAndValueValidation`: add `--keep` value parsing and
  boolean `=value` coverage for new flags; add orphan dependency cases.
- `internal/cliargs/logs_test.go` and `logs_contract_extra_test.go`:
  dynamic `AllOptions()` loops will begin exercising the 4 new options for
  `logs.*`; ensure `ApplicabilityOf` returns `ApplicabilityUnsupported` for
  them and accepted/rejected precedence tests keep passing. No hardcoded
  counts there; update only if exact `OptionsForCommand` expectations include
  the new options in any rejected-option list (currently only common allowed
  lists, so expected lists stay the same).

## 7. App integration tests (`internal/app`)

### 7.1 Fixture helpers

Add app-local helpers in `internal/app/orphans_test.go`:

- `orphanQiiBlock(...)` / `orphanQiiFixture(pkgs...)` producing valid
  `-Qii` output for Name/Version/Architecture/Install Reason/Provides/Depends
  On/Optional Deps (using package fixture names generic; no host data);
- `orphanSlqFixture(names...)` producing newline-delimited literal names;
- `orphanAppRunner(fixture struct, options)` returning fake `Runner` responses
  keyed on exact args; it MUST fail the test on unexpected argv, assert
  `-Qii --color never` and `-Slq --color never` only, support
  per-invocation snapshots for drift tests, and never invoke host tools;
- `orphanAppEnv(t)` based on `newTestEnv(t)` with `PacmanConfig` fixture
  containing architecture and repos (`core`, `extra`) and, where needed, a
  fake `LoadPacmanConfig` error; `enableTTY()`/`setStdin()` as existing.

### 7.2 App integration matrix

| Test (file) | Scenario/input | Required assertions (pass conditions) |
| --- | --- | --- |
| `TestOrphansDryRunAndSnapshotQueries` (`orphans_test.go`) | Non-root, TTY and non-TTY dry-run with R-01/R-07/R-08/R-12/R-06 fixtures; two repeated runs. | Exit 0; JSON `ok:true`, `command:"remove"`, data `dry_run:true`, `operation:"remove"`, `plan_digest` valid `sha256:` 71; `changes.remove` sorted bytewise exact name/version/source null/action remove; `requires_confirmation` true iff non-empty; warnings include `remove.backup_files` for non-empty remove per cli-contract (and optional/foreign warnings when opt-in/classification warrants); two runs identical digest; fake runner calls exactly `-Qii --color never` then `-Slq --color never`; no elevation call; no logger factory call/log dir; no writes/config/state/cache; no stdin read; no prompt on non-TTY/dry-run. |
| `TestOrphansRealConfirmationElevationAndCompleted` | TTY real `remove --orphans` with R-01-style candidate + protected explicit; input `y\n`; `--yes` variant with tracking reader; helper success. | Interactive: plan summary/confirmation prompt on stderr, prompt defaults No semantics existing; after confirm second snapshot/revalidation happens; `Elevation.Run` called exactly once with `ActionRemove` and exact sorted target operands; no `-s`/`-c`/`-n`/`--noconfirm` anywhere; completed JSON `dry_run:false`, `operation:"remove"`, `completed:true`, `changes.removed` exact sorted nodes; logs four events operation `remove`, exact target_count; exit 0. `--yes` variant skips only pscku prompt, does not read stdin, still revalidates and elevates once. No helper changes (assert only existing `elevation.Request` shape). |
| `TestOrphansDeclineEOFAndCancel` | TTY real, inputs `n\n`, empty `\n`, `nope\n`, EOF (closed/empty reader), context canceled during confirmation/revalidation; decline/EOF/cancel. | Decline/EOF/invalid -> `cancelled` exit 5, no elevation, no logs/state writes, no helper; prompt output on stderr only; JSON success not emitted; cancel/context cancellation -> `cancelled` mapping, no elevation/logs. |
| `TestOrphansNonTTYNoInputAndYes` | Real `remove --orphans` with non-TTY stdin/stderr; `--no-input` on TTY; `--yes` with non-TTY; `--yes --no-input` on TTY; missing elevation boundary. | Non-TTY / `--no-input` fail `policy.unattended_unsupported` exit 5 before config/snapshot/runner/stdin/logs/elevation (even with `--yes`); missing elevation boundary fails `elevation.unavailable` exit 3 at pre-config gate for real mutation before snapshot/logs (or documented precedence matching existing remove); no elevation/logs. |
| `TestOrphansOfflineAndOfflineConfig` | `--offline --dry-run`; `--offline` real; config `network.offline:true` with dry-run and real; malformed config/env offline? | Offline dry-run succeeds using local snapshot only (no network/elevation/logs), exact queries; real `--offline` fails `offline.refused` exit 3 pre-config before runner/elevation/logs; effective config offline real likewise `offline.refused` exit 3 before runner/elevation/logs; config parse errors map config.* 3 before runner. |
| `TestOrphansRootRejected` | `--root <existing temp dir>` with `--orphans` and with/without `--dry-run`, `--yes`, missing/invalid root path; explicit `remove --root` dry-run retained. | All `--orphans --root` forms fail `policy.root_override_denied` exit 5 before config/snapshot/runner/prompt/elevation/logs; no `--root` forwarded anywhere; explicit `remove --root --dry-run` old behavior unchanged; help/version with `--orphans --root` short-circuit exit 0 without policy failure. |
| `TestOrphansEuidZeroRefusedIncludingDryRun` | euid seam 0 with `remove --orphans --dry-run`, real `--yes`, real with TTY, `--no-input`, plus root-owned writable/nonwritable path fixtures; instrumentation counters for LookupEnv/stdin/logger/elevation. | Every executed orphan form including dry-run fails `policy.root_execution_denied` exit 5 before config/path/snapshot/runner/stdin/prompt/logs/elevation; details include command remove (no secret/raw input); zero runner/elevation/logger calls; no log/state/cache files; help/version remain exit 0 and no config access; differs from existing non-orphan euid-0 dry-run read-only admission (must not use that path). |
| `TestOrphansPlanDigestBindingAndStale` | Dry-run with matching/mismatched `--plan-digest`; preview digest then real with same/changed snapshot; drift cases: reason flips to dependency, package added/removed, dep/optdepends/provides changed, sync name added/removed flipping foreign, HoldPkg config changed, cross-mode digest reuse, opt-in flip, keep change; drift between confirmation and revalidation. | Matching digest real succeeds; mismatched/cross-mode/opt-in/keep/snapshot drift fails `plan.stale` exit 5 before elevation/logs/helper; revalidation after confirm also fails `plan.stale` no elevation/logs; exact error details include operation/expected/actual/reason per existing pattern; snapshot fake confirms second acquisition; no helper/elevation call on stale. |
| `TestOrphansZeroCandidateNoOp` | All packages explicit/held/keep/foreign-protected; zero candidates; dry-run and real (TTY, with/without `--yes`); tracking stdin reader; fake runner returns snapshot; logging sink install. | Exit 0 `ok:true`; dry-run `requires_confirmation:false`, `changes.remove:[]`; real no-op returns success completed/empty changes (no `removed` entries) or documented no-op data shape but must not claim actual removal; no prompt/read of stdin, no confirmation error, no second snapshot required, no elevation/helper call, no logger factory/log files/state/cache writes, no human false success text claiming packages removed; deterministic digest if dry-run; runner only read-only queries. |
| `TestOrphansHelperLimits` | (a) snapshot with 257 dependency candidates; (b) boundary 256 candidates (allowed by elevation request validator, fake elevation success); (c) synthetic resolved request/target slice with 256 operands totaling >65,536 bytes through shared limit preflight/plan fixture (valid-name max arithmetic documented: 256x255=65,280 valid names, so the >64KiB branch is exercised with synthetic operands/allowed length before name validation or injected plan seam, not by valid snapshot names); (d) normal small target list. | >256 and >64KiB fail closed `helper.rejected` exit 5 before confirmation/prompt/elevation/logs/helper; 256 valid names within byte budget proceeds to confirmation/elevation with exact 256 operands; 0 targets no-op; no raw operand/name echoed in error; fake elevation call count 0 on failures, 1 on 256 allowed case; no logs on failures. |
| `TestOrphansUnresolvedOperation` | `writeRepairOperation(t, stateV1, "op-orphan")` unresolved checkpoint; dry-run and real `--yes`/interactive; also with `--dry-run` warning. | Dry-run exit 0 with `planner.recovery.unresolved_operation` warning (read-only; no elevation/logs; snapshot maybe still queried or warning before? assert documented order no mutation); real mutation blocked `state.unresolved_operation` exit 5 before confirmation/elevation/logs/helper (regardless `--yes`); details operation IDs deterministic; no state mutation. |
| `TestOrphansFailureMapping` | Fake runner failures: `-Qii` nonzero/start error/exit code; `-Slq` nonzero; malformed/duplicate/control/oversized output; nil runner; invalid/missing pacman config; invalid HoldPkg; unknown reason R-03; missing `--keep` package; cancelled context; config loader error; helper nonzero exit/run error on real execution; helper denied/cancelled. | Snapshot parse/malformed -> `runtime.error` exit 1 (or documented `officialsearch.ErrInvalidOutput` mapping) with no raw child stdout/stderr/secrets; missing runner -> `environment.missing_tool` exit 3; config load -> `config.unreadable`/config error exit 3; invalid HoldPkg -> `config.syntax` exit 3; unknown reason -> fail-closed structured refusal (`policy.refused` 5 or documented equivalent) with subject/reason and no executable plan/elevation/logs; keep not installed -> `package.not_found` 4; cancellation -> `cancelled` 5; helper failures -> existing mapping (`transaction.failed` 1 / `elevation.denied` 5 / `cancelled` 5 / `helper.rejected` 5) with no secret/raw output leakage and no elevation on pre-elevation failures; every failure path no logs unless documentation says success-only (must be no logs for all failures). |

## 8. Built-binary E2E fakebin journeys (`internal/e2e`)

### 8.1 Harness requirements

- Reuse the single binary built in `TestMain` via `requireBinary(t)`; if the
  hermetic pacman-config seam requires link-time/config fixture, build a
  dedicated test binary with the existing `v02ContractBuildBinary` pattern
  pointing at a temp `pacman.conf` fixture (default config path unchanged in
  release builds). Never read host `/etc/pacman.conf`/DB.
- New `newOrphanBinaryEnv(t, mode)` in `internal/e2e/orphans_test.go` modeled
  on `newCacheBinaryEnv`: temp root/HOME/XDG/TMPDIR/config fixture, fakebin
  directory containing `pacman` shim (and all existing forbidden tool shims
  `pacman-conf`, `sudo`, `pkexec`, `git`, `gpg`, `bwrap`, `makepkg`, `podman`,
  `systemd-nspawn`, `curl`, `wget`, `ssh`), NUL/length-safe shim log,
  loopback network sentinel listener/proxy env, secret canaries, `LC_ALL=C`,
  `TZ=UTC`, `NO_COLOR=1`, `TERM=dumb`. The shim handles `-Qii` and `-Slq`
  modes (`success`, `zero`, `drift`, `malformed`, `oversize`, `secret-leak`,
  `run-error`) and records exact argv; unexpected args exit nonzero and log.
- Assert only `pacman` shim is invoked for read-only journeys; assert no
  elevation/helper/other tool invocation; assert no network attempts and no
  filesystem changes outside temp root; use `snapshotTree`/delta and
  `assertNoSecretLeak`.

### 8.2 E2E matrix

| Test (file) | Journey | Expected outcome |
| --- | --- | --- |
| `TestV05OrphansBinaryHelpVersionGrammar` (`orphans_test.go`) | `--version`, `version`, `--json` version, `help`, `help remove`, `remove --help`, `remove --orphans --help`, invalid `remove --orphans extra`, `--include-foreign` without orphan, `--keep` invalid, `--orphans` on non-remove, `--config missing` with help/version. | Policy/grammar errors exact exit/code; help includes new options/constraints; help/version exit 0 with no config/state/log/pacman shim calls; version exact `0.5.0`; secret/no-network/zero-write checks pass. |
| `TestV05OrphansBinaryDryRunFakebin` | Built binary `--json --dry-run remove --orphans` and human form with shim returning full `-Qii`/`-Slq` fixture; options `--include-foreign`, `--include-optional`, `--keep pkg`; two repeated runs; `--plan-digest` matching/mismatched. | Exit 0 JSON shape dry_run/operation remove/plan_digest/empty-or-sorted changes/requires_confirmation/warnings/freshness; human output deterministic; repeated digest identical; shim calls exact `-Qii --color never` then `-Slq --color never` (and repeated for second run), no forbidden flags/refresh/R/elevation/helper; only pacman shim called; no network; no state/log/cache writes; matching digest success, mismatch `plan.stale` 5 no shim elevation; secrets absent. |
| `TestV05OrphansBinaryZeroCandidateNoOp` | Built binary dry-run `remove --orphans` with shim all-explicit/protected fixture; `--yes` plus dry-run; human/JSON. | Exit 0; empty remove list/requires_confirmation false; exact snapshot shim calls only; no elevation/helper/log/state/cache/prompt/stdin; deterministic output; secrets absent. |
| `TestV05OrphansBinaryRefusalsAndFailureMapping` | Built binary non-TTY real `remove --orphans` (and `--yes`), `--no-input` real, `--root <valid temp> --orphans --dry-run` and real, `--offline` real, config offline real, malformed `-Qii`/`-Slq` shim, unknown reason fixture, 257-candidate limit fixture dry-run/if applicable, unresolved op dry-run warning/real refusal. | Exact exit/code: non-TTY/`--no-input` `policy.unattended_unsupported` 5; root `policy.root_override_denied` 5; offline `offline.refused` 3; malformed `runtime.error` 1; unknown reason fail-closed documented code; limit `helper.rejected` 5 (for the tested phase); unresolved dry-run warning/exit 0 or real `state.unresolved_operation` 5 (note: real non-TTY gate precedes unresolved, so use dry-run for warning and app test for real unresolved); no pacman mutation calls, no helper/elevation/other shims, no logs/state, no secrets/raw pacman output echoed. |
| `TestV05OrphansBinaryHygieneSecretAndLoggingAbsence` | Snapshot before/after temp root for help/dry-run/no-op/refusal/malformed journeys; shim emits secret canary in stderr/stdout on malformed/failure; hostile cwd/TMPDIR/HOME; loopback sentinel. | No writes outside allowed shim log/temp; no `state/pscku/logs` or `pscku.log`/audit log created; no cache/config/state changes for read-only/refusal/no-op; zero network attempts (proxy/listener count 0); only fakebin pacman shim invoked; no secret/raw child output in stdout/stderr/errors/envelopes; no host paths in output. |
| `TestV05OrphansBinarySecretHygiene` | Malformed/error shim writes `raw-secret-token-...` and env secret into stderr; run JSON/human malformed output failure. | Error envelope/message/details and human stderr contain fixed sanitized code/message only, never secret/raw output; no logs; exit/code mapping exact. |
| `TestV05OrphansReleaseDocsVersion` (`orphans_release_test.go`) | Version/help default, `scripts/build-release.sh` untagged fallback via existing fake-tool helper, docs/release file tokens, CI workflow/buildinfo/README/usage/CHANGELOG tokens; checked against module root. | Default compiled version `0.5.0`; dev fallback `0.5.0-dev`; release notes `docs/release/v0.5.0.md` exists and documents fixed scope (`remove --orphans`, opt-ins, `--keep`, euid-0 refusal, `--root` rejection, no-op, helper unchanged, logging operation remove/target_count); `CHANGELOG.md`/`README.md`/`docs/usage.md`/`docs/design/cli-contract.md`/`security-model.md` mention new behavior and no stale "deferred" claim for fixed orphan mode; `.github/workflows/ci.yml` sets/checks `0.5.0`; no code/build artifacts outside temp built; checksum verify via `make release` separately. |

## 9. Logging privacy, non-fatal behavior, and exact fields

### 9.1 Contract under test

Existing logging schema/events are unchanged. For successful real non-empty
orphan removal, the app's existing `executeOfficialMutation`-style boundary
MUST emit exactly four operational records, in order:
`command.start` (keys common + `operation`, `target_count`),
`transaction.start` (common + `operation`, `backend:"pacman"`,
`target_count`), `transaction.finish` (common + `operation`, `backend`,
`target_count`, `result`, `duration_ms`, optional `exit_code`, optional
`error_code` on non-success), `command.finish` (common + `operation`,
`target_count`, `result`, `duration_ms`, optional `error_code`). `operation`
MUST be exactly `"remove"`. `target_count` MUST equal the number of resolved
target nodes (not candidate seeds, not protected/excluded packages, not
`--keep` entries). No `target_names`/package names/dependency names/keep
values/raw snapshot output/child output/paths/config/URLs/secrets. Logging
failures are fail-safe and non-fatal.

### 9.2 Test matrix (`internal/app/orphans_logging_test.go` etc.)

| Test (file) | Vectors | Required assertions |
| --- | --- | --- |
| `TestOrphansLoggingSuccessExactFieldsAndTargetCount` (`orphans_logging_test.go`) | Fake elevation success; orphan plan with e.g. 1, 2, 256? (use 2 for exact; separate limit test) targets and protected explicit/optional/keep packages; injected clock + `mutateTestLogSink`; `--yes` real. | Exactly 4 records, exact key sets using `mutateTestExactKeys`, `operation:"remove"`, exact `target_count` = resolved node count; times/seq/component/app_version/invocation_id/redaction/schema; audit buffer empty; logger factory once; no package/keep/dependency names or canary in log bytes; completion data matches targets. |
| `TestOrphansLoggingFailureAndNonFatalSink` | Helper nonzero exit, run error (denied/cancelled), revalidation `plan.stale`, malformed snapshot, unresolved op; sink failures: factory error, write error/short writer, rotation/lock failure via `mutateTestLogSink`/failing writer; secret canaries in env/config/package names/keep values/child stderr. | Failure after start emits finish records once with correct `result`/`error_code`/`exit_code` rules and exact `target_count`; pre-boundary failures emit nothing; operation result/exit/output unchanged by sink failure; no retries/recursive events; no secret/raw package/child text in logs/stdout/stderr; no fallback log path/files. |
| `TestOrphansLoggingExcludedPathsEmitNothing` | Dry-run, zero-candidate no-op (dry-run/real), declined/EOF/cancel, non-TTY, `--no-input`, euid-0 including dry-run, `--root` with `--orphans`, real offline/offline config, `plan.stale` mismatch/drift, helper limit >256/64KiB, unresolved real, malformed output, invalid keep/CLI errors. | `factoryCalls==0` (or no records for pre-start failures as documented), no `pscku.log`/`pscku-audit.log`/log dir/lock/state artifacts created; tree snapshot unchanged for these paths; no elevation/helper; secret canaries absent. |
| `TestOrphansLoggingPrivacyCanaries` | Canary tokens in environment/config/pacman stdout/stderr/package names/protected names/keep values; verify existing logging privacy redaction and app projection. | No canary appears in any output stream or new log/state file; logging only allowlisted typed fields; `logs show` (or app logs read path) displays operation `remove` record structurally with exact target_count and no names if tested end-to-end; existing `internal/logging` privacy tests remain green. |
| Existing logging regression coverage | `internal/logging/privacy_canary_test.go`, `hardening_test.go`, `bounds_test.go`, `contract_extra_test.go`; `internal/app/logging_mutate_test.go`, `logging_integration_extra_test.go`; `internal/e2e/logging_test.go`. | No production logging schema change required; operation `remove`/`target_count` already allowlisted and valid; existing tests updated only for version default `0.5.0` and shared remove fake runner queries where applicable; no new audit events; `log_retained:false` unchanged. |

## 10. Race, shuffle, fuzz, and concurrency verification

| Check | Command | Required pass condition |
| --- | --- | --- |
| Focused tests | `go test -count=1 ./internal/orphans ./internal/pacparse ./internal/officialsearch ./internal/plannerbridge ./internal/cliargs ./internal/app ./internal/e2e ./internal/buildinfo ./internal/logging` | All pass; e2e builds binary once; no skips except documented platform/permission skips (orphan tests MUST NOT skip on non-root Linux); no host modifications. |
| Race + shuffle full suite | `go test -count=1 -race -shuffle=on ./...` | All pass across randomized orders; race detector clean; no global mutable state between orphan tests (fixtures/helpers must avoid `t.Setenv` in parallel; existing `newTestEnv` uses `t.Setenv`, so do not parallelize those tests). |
| Repeated determinism | `go test -count=20 -shuffle=on ./internal/orphans ./internal/plannerbridge` | All pass with identical digest/order assertions; shuffle seeds reported only on failure. |
| Seed corpus regression | included in default `go test ./...` | Fuzz seed corpora run and pass; no new regression seeds needed. |
| Bounded fuzz (one target per invocation) | `go test -run=^$ -fuzz=FuzzDetectOrphanPlan -fuzztime=30s ./internal/orphans`; `go test -run=^$ -fuzz=FuzzParseLocalSnapshot -fuzztime=30s ./internal/pacparse`; `go test -run=^$ -fuzz=FuzzParseSyncNames -fuzztime=30s ./internal/pacparse` | Each exits 0 with no crashes/hangs; no uncommitted fuzz artifacts; failures committed as seeds and rerun. |
| Formatting/vet | `make fmt-check`; `go vet ./...` | Clean exit 0, no output from fmt-check. |
| App/e2e selected | `go test -count=1 -run 'TestOrphans' ./internal/app ./internal/cliargs`; `go test -count=1 -run 'TestV05Orphans' ./internal/e2e` | All named tests pass with exact commands/output assertions; no logs/state/network/host shim invocations. |

Concurrency notes: snapshot acquisition and logger session are per-invocation
and must not share mutable global state; add race coverage by running app
tests with `-race` (already in full command), and if implementation introduces
concurrent snapshot parsing/planning, add explicit parallel tests with
`t.Parallel` only where no `t.Setenv`/process-global state is used. Fuzz
targets must be deterministic, bounded, no I/O/network/process/host state,
and reject huge inputs by configured bounds rather than panic/allocate
unboundedly.

## 11. Documentation, release, and version assertions

| Artifact | Required content/change | Verification |
| --- | --- | --- |
| `internal/buildinfo/buildinfo.go` | Default `Version = "0.5.0"`; link-time injection docs updated. | `go test -count=1 ./internal/buildinfo` (updated `TestDefaults`); built version checks below. |
| `scripts/build-release.sh` | Untagged/no-override fallback exactly `0.5.0-dev`; no credentials/push behavior change. | `go test -count=1 -run TestV05OrphansReleaseDocsVersion ./internal/e2e` (reuses release-script fake toolchain fallback); `make release`. |
| `.github/workflows/ci.yml` | `PSCKU_VERSION: 0.5.0`; version grep checks `pscku 0.5.0` and JSON `"version":"0.5.0"`; existing test/race/vet/fmt/build/checksum gates retained. | `TestV05OrphansReleaseDocsVersion` token checks; `go test`/CI commands from Section 10. |
| `docs/release/v0.5.0.md` | New release notes for fixed scope: orphan mode, opt-ins, `--keep`, euid-0 refusal including dry-run, `--root` rejection, zero-candidate no-op, unchanged helper/helper grammar, snapshot `-Qii`/`-Slq` no refresh/no elevation, strict fail-closed config/metadata, existing logging events operation `remove` exact `target_count`, limitations (no `--recursive`/`--no-save`/helper changes). | `TestV05OrphansReleaseDocsVersion` existence + required token assertions (not brittle exact prose); link targets exist. |
| `CHANGELOG.md`, `README.md`, `docs/usage.md` | Add v0.5.0 summary/command usage/limits; remove stale claims that orphan remove is entirely deferred (historical v0.1-v0.4 notes may remain clearly historical). | Release test token checks; manual diff review; existing docs consistency grep for "orphans" and "deferred" scoped to relevant sections. |
| `docs/design/cli-contract.md`, `security-model.md`, `transaction-planner.md` | Normative updates for new options/help/applicability, euid-0/root/no-op/logging, planner request/selection context/digest/revalidation; `--recursive`/`--no-save` remain deferred. | Release test token checks for required clauses; existing contract tests remain passing. |
| Existing version tests | Update exact default/fallback assertions (Section 12). | Focused + full `go test ./...`; `make build`/version grep. |

Release verification commands (expected: all exit 0 unless stated):

```bash
make fmt-check
make vet
make test
go test -race -count=1 ./...
PSCKU_VERSION=0.5.0 make build
./dist/pscku version | grep -Eq '^pscku 0\.5\.0( |$)'
./dist/pscku --json version | grep -F '"name":"pscku","version":"0.5.0"'
(cd dist && sha256sum -c SHA256SUMS)
go test -count=1 -run TestV05OrphansReleaseDocsVersion ./internal/e2e
```

`make release` additionally runs fmt/vet/test/build/checksum and MUST pass.
Do not assert a release verdict in this document; record actual evidence in
release notes/verification logs.

## 12. Existing tests likely impacted (exhaustive inventory)

The following existing tests/fixtures are expected to require changes in the
same implementation/test change. Any other existing test failure is a
regression unless it is caused by a documented behavior change above.

### 12.1 CLI grammar/count/rejection tests

1. `internal/cliargs/parse_test.go`:
   - `TestUnknownCommandsFlagsAndSuggestions` -> `unknown flags and removed
     options`: `--include-foreign` and `--include-optional` are no longer
     unknown flags; move them out of the `removed` list and assert
     known/dependent/applicability behavior. `--orphans`/`--keep` are known;
     `--recursive`/`--no-save`/`--aur`/`--no-aur`/`--allow-stale` remain
     unknown.
   - `TestApplicabilityMatrixEveryCommand`: option count `29` -> `33`; add new
     options to `remove` allowed set and all other commands expected
     `ApplicabilityUnsupported`; add representative unsupported/supported
     cases.
   - `TestHelpMetadataAndResolver`: option count `29` -> `33`; repeatable
     option list adds `--keep`; remove help checks new flags; root common flags
     unchanged; command count stays `27`; ensure help text lists new options
     (the loop over `OptionsForCommand` will fail unless help includes them).
   - `TestParseValueOptionsAndDefaults`, `TestLeadingDashRuleAndBooleanRejection`,
     `TestOptionDependenciesAndValueValidation`, `TestRepeatedAndConflictingOptions`:
     add `--keep` values/duplicates and new boolean flag equals/repeated cases;
     existing expectations must remain; add orphan dependency/conflict cases
     (or put in new `orphans_test.go` and keep existing tests stable).
   - `TestHelpTopicsAndVersion`: add remove/orphan help forms if existing table
     does not cover; existing cases must still pass.
2. `internal/cliargs/logs_test.go` and `logs_contract_extra_test.go`: dynamic
   loops over `AllOptions()` will now include 4 new options for `logs.*`; they
   must continue to be classified `ApplicabilityUnsupported` and rejected in
   accepted/rejected flag matrices. No exact option count exists there; verify
   `OptionsForCommand` expected lists remain common-only. If any test asserts
   a hardcoded rejected option list for `logs`/`cache`, add the new options as
   rejected where applicable (prefer keeping lists exhaustive via `AllOptions`).
3. `internal/e2e/cli_test.go` / `internal/e2e/helpers_test.go` help and
   unknown-command tests: root/remove help text changes may affect snapshot
   comparisons (none exact currently); built-binary help tests should accept
   new options; existing unknown flag tests remain `usage.unknown_flag`.
4. `internal/app/app_test.go` help/version tests: no textual assertion on
   remove options; keep passing.

### 12.2 App/e2e remove fakes and read-only call assertions

If v0.5 routes orphan mode through new snapshot acquisition only, existing
explicit remove tests must remain unchanged; if shared remove planning now
queries `-Qii`/`-Slq`, the following fakes/helpers MUST be updated to answer
the new queries and assert exact argv (and existing explicit remove behavior
must still pass):

1. `internal/app/mutate_test.go`: `removeUpgradeRunner` (used by
   `TestRemoveUpgradePlanAndExecution` remove/upgrade; add `-Qii` and `-Slq`
   responses while retaining `-Q`, `-Qu`, `-Si` for existing tests);
   `TestRemoveUpgradePlanAndExecution` assertions for remove dry-run/real and
   missing target; `TestMutationGatesRefuseBeforeConfigAndPlanner` non-TTY
   remove and euid-0 remove (must still fail before runner calls; add orphan
   euid-0 dry-run/root cases in new test file).
2. `internal/app/logging_mutate_test.go`: `TestMutateLoggingSuccessOperations`
   remove case uses `removeUpgradeRunner`; `TestMutateLoggingExcludedPathsEmitNothing`
   uses `removeUpgradeRunner` for missing/dry-run remove; update helper and
   ensure logging still exact four events operation remove target_count 1.
3. `internal/app/logging_integration_extra_test.go`: `extraLogScenarioRemove`
   uses `removeUpgradeRunner`; `dry-run remove` scenario; `plan error missing
   remove target` scenario; any excluded-path table entries using remove; update
   helper/fakes and add orphan excluded cases in new `orphans_logging_test.go`
   (or extend table).
4. `internal/e2e/cli_test.go`: `TestDryRunPlanDigestsDeterministic/remove`
   (fake runner currently only returns `"app 1.0-1\n"` for `-Q`; update for
   `-Qii`/`-Slq` if shared, and assert snapshot queries); any `assertReadOnlyPacmanCall`
   uses; `TestMutationRefusalGatesBeforePlanning/non-tty remove` remains
   pre-runner but check no regression.
5. `internal/e2e/helpers_test.go`: `assertReadOnlyPacmanCall` currently allows
   first flags `-Ss`, `-Si`, `-Q`, `-Qu`; extend to allow `-Qii` and `-Slq`
   (and ensure `--color never`/no forbidden args); `pacmanShimScript` if any
   existing built-binary dry-run remove/upgrade test reaches remove must handle
   new queries (currently success/dryrun modes only handle `-Q`); add
   `newOrphanBinaryEnv` shim instead of mutating unrelated modes where
   possible.
6. `internal/officialsearch/official_test.go`: `assertReadOnlyCall` allows
   `-Q`/`-Qu`/`-Ss`/`-Si`; new orphan snapshot tests need separate exact-argv
   helper for `-Qii`/`-Slq` or extend the helper carefully (existing tests
   assert exact len 3 for `-Q`/`-Qu`; `-Qii`/`-Slq` are also len 3 without
   operands, so extending case list is safe if exact expected argv asserted).
7. `internal/app/root_admission_bugfix_test.go` / `root_cache_admission_test.go`:
   euid-0 root read-only admission tests remain valid; add orphan euid-0
   dry-run refusal test separately because orphan mode must bypass read-only
   admission and refuse before config/path checks.
8. `internal/app/logging_repair_test.go`, `logs_test.go`, `logs_contract_extra_test.go`,
   `internal/e2e/logging_test.go`: remove fake runner not used by repair/source;
   update only default version assertions and any `removeUpgradeRunner`
   references (none in repair/source); check source remove tests unaffected by
   package remove naming.

### 12.3 Version assertions to update (`0.4.0` -> `0.5.0` where default/fallback)

- `internal/buildinfo/buildinfo_test.go`: `TestDefaults` exact
  `Version`/`Info().Version`/`VersionString()`/`Text()`/`Data()` `0.4.0` ->
  `0.5.0` (line references ~29-70).
- `internal/app/logs_test.go`: `TestLogSessionLazyFactoryConfigEligibilityAndFailures`
  `default app version` expects `cfg.AppVersion != "0.4.0"` -> `0.5.0`
  (line ~928). Literal fixture `app_version:"0.4.0"` values in
  `logsTest...Record` (~70/74/78) are valid schema fixture values, not default
  assertions; update optionally but ensure consistency if preferred.
- `internal/app/logging_repair_test.go`: `repairLogAssertBase` expects
  `rec["app_version"] != "0.4.0"` (line ~72) from default version -> `0.5.0`
  (or inject explicit test AppVersion if intended; do not leave stale default).
- `internal/e2e/v02_contract_test.go`: constants
  `v02ContractDefaultSemver = "0.4.0"` -> `0.5.0`,
  `v02ContractDevVersion = "0.4.0-dev"` -> `0.5.0-dev`; comment/test name
  fallback `0.4.0-dev`; these drive compiled version, dev binary, release
  script fallback, and checksum assertions (~35-36, 551, 735).
- `internal/e2e/cache_test.go`: exact compiled default version assertions
  `data["version"] != "0.4.0"` / `out != "pscku 0.4.0\n"` at ~779-793 and
  ~1718 -> `0.5.0`; text messages updated.
- `internal/e2e/logs_test.go`: exact reported version
  `data["version"] != "0.4.0"` and human `pscku 0.4.0\n` at ~399-410 ->
  `0.5.0`; fixture records using `app_version:"0.4.0"` (lines 30/35/39) are
  valid static fixture values but should be updated if tests intend compiled
  default; they do not depend on buildinfo.
- `internal/e2e/logging_test.go`: expected built-binary generated log
  `rec["app_version"] != "0.4.0"` at ~228 -> `0.5.0`.
- `internal/logmanage/*_test.go`, `internal/app/logs_privacy_test.go`,
  `internal/app/logs_contract_extra_test.go`, `internal/app/logs_test.go`
  fixture literals with `app_version:"0.4.0"`: these are schema-valid fixture
  inputs, not compiled-default assertions; no change required for correctness,
  but update consistently if fixture provenance/version labels are intended.
- `internal/app/logging_mutate_test.go` etc `0.4.0-*` injected test constants:
  not compiled-default assertions; update only if test metadata labels should
  match v0.5; no functional breakage.
- `internal/e2e/v02_contract_test.go` release-script test reads
  `scripts/build-release.sh` and expects dev fallback; update constant and
  t.Run name/comment if desired; `scripts/build-release.sh` itself must change
  fallback to `0.5.0-dev`.
- `internal/pacparse/parse_test.go`, `internal/officialsearch/official_test.go`,
  `internal/version/version_test.go`, and `internal/logging/*_test.go` must
  remain green unchanged in behavior unless production refactoring touches
  their shared helpers; update `internal/officialsearch/official_test.go`
  `assertReadOnlyCall` only to admit `-Qii`/`-Slq` in new tests; do not loosen
  existing exact `-Q`/`-Qu`/`-Ss`/`-Si` assertions.

### 12.4 Documentation/release assertions impacted

- `docs/release/v0.4.0.md` and earlier historical release notes remain
  historical; do not rewrite to 0.5.0.
- `README.md`, `docs/usage.md`, `CHANGELOG.md`, new
  `docs/release/v0.5.0.md`, `docs/design/cli-contract.md`,
  `docs/design/security-model.md`, `docs/design/transaction-planner.md` need
  additions/updates described in Section 11; no existing test reads them today
  except new `TestV05OrphansReleaseDocsVersion`; keep historical notes clearly
  scoped.

## 13. Acceptance checklist

- [ ] Only `docs/design/orphans-test-v0.5.md` changed in this planning task;
      no Go implementation files touched; committed in the isolated worktree.
- [ ] New/updated normative test files exist at the exact paths in Section 2.1
      (or the file map is updated in the same implementation change).
- [ ] `internal/orphans` covers every R-01..R-21 fixture with exact
      candidate/protected/category/diagnostic assertions; adversarial
      self-edge/cycles/provider/version/optdepends/HoldPkg fnmatch parity/order/
      determinism/fuzz/property tests pass.
- [ ] `internal/pacparse` strict `-Qii`/`-Slq` parsers enforce required fields,
      reason mapping/unknown handling, duplicate rejection, control/UTF-8 and
      line/input bounds; fixture provenance/drift test passes.
- [ ] `internal/officialsearch` acquisition tests assert exact
      `["-Qii","--color","never"]` / `["-Slq","--color","never"]` argv, no
      refresh/elevation/shell, preflight/config fail-closed, output bounds,
      cancellation, and failure mapping.
- [ ] `internal/plannerbridge` request/selection-context/digest/revalidation
      tests cover cross-mode, opt-in, keep, snapshot drift, dry-run/real parity,
      zero-target resolved plan, HoldPkg parity, and golden digest fixtures.
- [ ] `internal/cliargs` grammar/help/applicability/conflict/dependency/
      validation-order tests cover all four new options and existing option
      counts/help/rejections updated.
- [ ] `internal/app` integration covers dry-run, real confirmation, decline,
      EOF, non-TTY, `--no-input`, `--yes`, offline, root, offline config,
      euid-0 including dry-run, `plan.stale`/drift, zero-candidate no-op,
      helper limits (>256/64KiB), unresolved op, failure mapping, and no logs
      on excluded/refused paths.
- [ ] Logging tests assert exact four-event shape, operation `"remove"`,
      exact `target_count` (resolved node count), no target/package/keep/raw/
      secret leakage, and sink failure non-fatality; existing logging tests
      remain green.
- [ ] Built-binary E2E tests use only temp fakebin shims, hermetic config
      fixture (seam requirement), isolated HOME/XDG/TMPDIR, no host
      pacman/config/root/TTY/network; all shim/argv/hygiene/secret/log-absence
      assertions pass.
- [ ] Race/shuffle/fuzz/seed commands from Section 10 pass; repeated/shuffle
      determinism passes.
- [ ] Version/release/docs assertions pass: default `0.5.0`, fallback
      `0.5.0-dev`, CI/build/checksum, release notes/README/usage/CHANGELOG and
      design docs consistent.
- [ ] All impacted existing tests in Section 12 updated; no unexplained
      existing test failures; `make fmt-check`, `make vet`, `make test`,
      `go test -race -count=1 ./...`, `PSCKU_VERSION=0.5.0 make build`, version
      grep, `sha256sum -c`, and `make release` verified with recorded evidence.

## 14. Limitations and explicit non-claims

- This document defines tests and commands only; **no tests were run to
  produce this document**, and no pass/fail/release claim is implied by the
  presence of this matrix. Actual verification evidence belongs in the
  implementation/release report.
- The built-binary hermetic pacman-config seam and the inability to fake the
  fixed absolute helper/elevator without host writes are identified gaps; if
  the implementation does not add the former, success built-binary orphan
  journeys must be replaced by in-process E2E and cannot be claimed as
  built-binary evidence. Real mutation confirmation/elevation/logging is
  verified at app layer with injected fakes; optional privileged/disposable
  sandbox tests are outside the default gate.
- Real pacman version drift beyond the recorded 7.1.0/libalpm 16.0.1 baseline
  remains an opt-in compatibility check, not a default test dependency. The
  default suite relies on synthetic fixtures and fake runners only.
- No test asserts real filesystem `.pacsave` outcomes, real root/helper/sudo
  behavior, real TTY/desktop behavior, or pacman transaction atomicity; those
  remain out of scope for the default hermetic strategy and require separate
  opt-in sandbox verification.
