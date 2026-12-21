# pscku v0.5.0 documentation, version, and release migration plan

**Status:** Planning document for the v0.5.0 release migration. It is a
checklist, not a record of completed work. Baseline for line references is
commit `f4ef353` (the `v0.4.0` tag tree). **No command, test, build, checksum,
version, link, or release check is claimed to have passed by this document.**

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
- New normative design documents:
  `docs/design/orphans-cli-v0.5.md`,
  `docs/design/orphans-architecture-v0.5.md`,
  `docs/design/orphans-test-v0.5.md`, and optionally
  `docs/design/orphans-audit-resolutions-v0.5.md`.
- New release notes `docs/release/v0.5.0.md` and a new top CHANGELOG section
  `## [0.5.0]`.
- Non-goals: no `--recursive`, no `--no-save`, no `--noconfirm`, no helper
  action or wire-format change, no logging switch/schema change, no new
  installer/rollback behavior, no push/publish/deploy/sign/credential access.

### Document authority and conflict rule

1. The new v0.5 orphan design documents define the exact v0.5 CLI grammar,
   JSON/human field names, option interactions, error details, package names,
   and algorithm/test contracts. Where this plan references a specific value
   marked **“[from orphans-cli-v0.5.md]”** or **“[from
   orphans-architecture-v0.5.md]”**, copy it from those normative documents;
   do not invent it in prose.
2. `README.md`, `docs/usage.md`, `docs/release/v0.5.0.md`, and
   `CHANGELOG.md` describe the implemented v0.5.0 surface and link to the new
   v0.5 design documents.
3. `docs/design/cli-contract.md` and `docs/design/security-model.md` are
   updated with additive v0.5 notes that explicitly supersede only their
   deferred/conflicting statements. Their historical v0.3/v0.4 notes and
   bodies remain preserved.
4. `docs/research/remove-orphans.md` keeps its historical research body; only
   its status header changes.
5. Historical release notes and v0.3/v0.4 normative contracts remain
   byte-unchanged (see Section 9).

## 1. New v0.5 design and release documents

### 1.1 `docs/design/orphans-cli-v0.5.md` (new, normative)

Required sections/contents (mirror the structure of
`docs/design/logs-cli-v0.4.md`):

- Status header: normative CLI contract for v0.5 `remove --orphans`; adds the
  options without changing the helper or logging schema; links to the other
  v0.5 contracts and `cli-contract.md`/`security-model.md`.
- Scope/invariants: unprivileged planning before the unchanged helper;
  read-only local/sync DB and pacman config inspection; no sync refresh; no
  package DB `%REASON%` mutation; no shell/pipes; exact final target list;
  fail-closed on corrupt/unreadable inputs; deterministic ordering.
- Command synopsis and canonical flags: `remove --orphans` (whether operands
  are allowed/forbidden with `--orphans` per normative contract),
  `--include-foreign`, `--include-optional`, `--keep <name>` (repeatability
  and target validation), interactions/conflicts with `--dry-run`, `--yes`,
  `--no-input`, `--plan-digest`, `--offline`, `--root`, `--source`,
  config/profile flags, and all existing remove options. Document
  `--recursive`/`--no-save` remaining rejected as `usage.unknown_flag` (`2`).
- Protection/policy model: explicit and unknown reasons protected; `--keep`
  roots; `HoldPkg` roots (resolved from pacman configuration, not hardcoded);
  foreign and optional-referenced protection defaults; exact effect of
  `--include-foreign`/`--include-optional`; all satisfiers for `provides`
  retained; no single-provider invention; cycle/cascade categories and
  deterministic bytewise ordering; no implicit foreign-to-AUR labeling.
- Planning/execution flow: dry-run preview is read-only/advisory; plan digest
  and context binding; fresh snapshot/revalidation before confirmation and
  elevation; interactive stdin+stderr TTY, default-No confirmation, existing
  `--yes` rules; unchanged helper `remove` request with exact target list;
  pacman stays final dependency/HoldPkg prompt authority; `.pacsave` backup
  behavior preserved; no `--nosave`, `-Rs`, `-Rns`, `-Rc`, `-Rss`, `--nodeps`,
  `--dbonly`, `--noscriptlet`, or implicit `--noconfirm`.
- Output contract: exact dry-run and completed JSON data fields under
  `pscku.output.v1` (use the names in this document in `cli-contract.md`
  §7.3 and `docs/usage.md`; enumerate candidate/protected/keep/foreign/
  optional/cycle/plan-digest/changes/manual flags as normative), exact human
  stdout/stderr templates and warnings, stdout envelope-only rule, and
  `--json` behavior.
- Errors/exit mapping: every error exactly as implemented, with additive codes
  listed only if the implementation actually adds them; preserve existing
  error families/exit statuses; bounded details with no raw DB dumps/secrets;
  document refusal/cancellation/stale-plan/root/offline/TTY cases.
- Logging interaction: real `remove --orphans` emits the existing official
  `remove` operational `command.start`/`transaction.start`/`transaction.finish`/
  `command.finish` records with unchanged schema/fields and `target_count`
  equal to planned removals (no names); dry-run/refusals/declined/stale paths
  emit nothing and create no logs directory; no new logging switch.
- Compatibility, examples (including empty orphan set, `--keep`,
  foreign/optional opt-ins, HoldPkg, corrupt DB fail-closed), and known
  limitations.

### 1.2 `docs/design/orphans-architecture-v0.5.md` (new)

Required sections:

- Status header and scope: unprivileged orphan planning package boundaries,
  integration seam into existing remove/app/cliargs/errs code, no helper or
  logging-schema changes, no network/no sync refresh, read-only pacman DB
  inputs.
- Input model/parser: pacman local DB `<DBPath>/local/<name>-<version>/desc`
  fields (`%NAME%`, `%VERSION%`, `%REASON%`, `%DEPENDS%`, `%OPTDEPENDS%`,
  `%PROVIDES%`, backup metadata where needed), missing/`0` explicit reason,
  `1` dependency, other/unknown reason fail-closed; sync DB literal-name
  locality; resolved `HoldPkg` patterns; strict parsing/bounds/error mapping;
  behavior when DB/sync config is missing, stale, or unreadable.
- Pure planning algorithm: provider/version-aware required edges, optional
  references, protected-root fixed-point closure, candidate seed/cascade/cycle
  categorization, deterministic bytewise ordering, all-satisfier
  conservatism, no `replaces`/`conflicts`/`makedepends`/`checkdepends` edges,
  `--keep`/foreign/optional policy inputs, explicit invariant list.
- Snapshot/revalidation/digest: context inputs included in plan digest,
  detection of drift between preview/confirmation/elevation; no durable DB
  writes or `pacman -D` calls; exact target list passed unchanged to helper.
- Package/API layout: exact new package name(s) and exported types/functions
  (also update `security-model.md` §7 mapping), `Deps`/runner/config parsing
  seams, test injection points (fake pacman/DB/config/clock/euid/TTY), and
  why no new persistent state/config keys are introduced unless explicitly
  listed here.
- Logging integration: reuse existing logging session boundaries; why schema
  and events are unchanged; no orphan names/foreign/optional/keep data added
  to log records.
- Security/failure behavior and limitations.

### 1.3 `docs/design/orphans-test-v0.5.md` (new)

Required sections:

- Status and scope: deterministic acceptance tests; no live pacman/root/
  network; fixture/test commands and release evidence requirements.
- Fixture/graph matrix: map research cases R-01..R-21 from
  `docs/research/remove-orphans.md` §5 plus added cases for unknown reason,
  corrupt/unreadable local DB, missing sync DB/HoldPkg config, versioned and
  unversioned `provides`, multiple satisfiers, optional owners, foreign
  classification vs literal name/version mismatch, cycles, no-orphan no-op,
  `--keep`, `--include-foreign`/`--include-optional` warnings, HoldPkg
  interactive default-No, `.pacsave` preview wording (no filesystem
  simulation), and plan-digest drift.
- CLI/unit/e2e/security test matrix: parser/graph determinism, option
  grammar/conflicts/unknown-flag behavior (`--recursive`/`--no-save` still
  `usage.unknown_flag`), JSON/human output, stdout/stderr separation, TTY/
  `--no-input`/`--yes`, root/offline/`--root` gates, helper receives exact
  target list and remains unchanged, no `-Rs/-Rns/-Rc/-Rdd/--nodeps/
  --noconfirm` argv, no sync refresh/network, no local DB writes/`%REASON%`
  rewrite, logging eligibility with unchanged schema and absent logs on
  dry-run/refusals, canary/no-secret checks, and arm64/architecture
  portability if applicable.
- Verification command list and explicit note that this design doc does not
  itself claim test results.

### 1.4 Optional `docs/design/orphans-audit-resolutions-v0.5.md`

Create only if the implementation/audit produces a resolution appendix. If
created, give it status/scope, resolution IDs, authoritative precedence over
other v0.5 drafts, security/CLI/test resolutions, and link it from all three
orphan design docs, README, usage, release notes, and CHANGELOG. If not
created, do not add links to a nonexistent file.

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
| `docs/research/remove-orphans.md:3` | v0.2 status line | v0.5 status line; see Section 7.1. |
| `CHANGELOG.md:1-8` and new section above line 10 | current v0.4 line | current v0.5.0 pointer + new `## [0.5.0]`; old entries unchanged; see Section 10. |
| `docs/release/v0.5.0.md` | does not exist | new file with `0.5.0`/`0.5.0-dev` metadata and observed results; see Section 12. |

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
- `internal/e2e/external_v02_contract_test.go:941,958` — package version
  `0.4-1` fixture, unrelated to pscku version.
- `internal/e2e/v02_contract_test.go` lines containing the fake tool name/log
  fixtures and historical v0.2 coverage; only the two semver constants, the
  comment, and subtest name change.
- Historical docs/tests: `docs/release/v0.4.0.md`, v0.4/v0.3 design docs,
  `CHANGELOG.md` entries `[0.4.0]` and older, and research dates/versions.

## 4. `docs/usage.md` migration checklist

| Current section / lines | Required v0.5.0 edits |
| --- | --- |
| Title/intro `1-24` | Change title to v0.5 usage guide; update implemented version to **v0.5.0**; describe new `remove --orphans` (`--include-foreign`, `--include-optional`, `--keep`) and unchanged helper/logging schema; point to new orphan design docs and `release/v0.5.0.md`; keep historical release note links and “does not claim test results” disclaimer. |
| Contents `26-43` | Update security heading anchor if renamed to v0.5 (see below); add/update orphan/remove anchors; ensure all internal anchors resolve. |
| Requirements/build `44-86` | Add read-only pacman inputs needed for orphan planning: local DB (`%REASON%`, `depends`, `optdepends`, `provides`), configured sync DB names, and resolved `HoldPkg`; no new external tools/network/helper; note no persistent Git/artifact/orphan cache. |
| Building/testing/release metadata `87-149` | Update compiled default to `0.5.0` (`110-112`), release-script fallback to `0.5.0-dev` (`119,125`), tag `v0.5.0` and `PSCKU_VERSION=0.5.0` examples (`126-135`); update CI assertion line (`135`); current release notes link to `release/v0.5.0.md` (`137`); add v0.5 orphan contract links; keep historical release note links unchanged and explicitly note no verification claim. |
| Installation/helper/admin policy `150-258` | State helper, helper audit sink, sudoers example, and helper grammar are unchanged in v0.5; orphan computation is unprivileged and passes exact names to the same `remove` helper action; preserve TTY/pacman prompts/`.pacsave`; no `--recursive`/`--no-save`/`--noconfirm`. |
| Global CLI conventions `259-434` | Add `remove --orphans` synopsis to command grammar; add remove-only options (`--orphans`, `--include-foreign`, `--include-optional`, `--keep`) and exact applicability/validation `[from orphans-cli-v0.5.md]`; update euid-0 rules for real `remove --orphans` (refused) and `--dry-run` root read-only admission; update `--offline` (real refused; dry-run local DB only, no sync refresh/network), `--root` (real refused; dry-run alternate-root behavior per contract), `--yes`, `--plan-digest`, `--no-input`, source/selection rules; document option conflicts and still-rejected flags. |
| JSON envelope/freshness/exit `435-519` | Update version JSON example at `:440` to `"0.5.0"`; document orphan dry-run/completed JSON fields and human/freshness/plan-digest behavior per `orphans-cli-v0.5.md`; keep single `pscku.output.v1` stdout envelope and stderr diagnostics/warnings; add any additive v0.5 error codes/details and exit mappings only if implemented. |
| `version` and `help` `522-538` | Verify help topics include updated remove/help text; no behavior change to version/help/no-config semantics; keep version JSON shape unchanged. |
| `install, remove, and upgrade` `744-872` | Update `remove` synopsis at `:748` and scope bullets at `:757-771`; remove stale “no orphan” wording; document `--orphans` defaults/protections (`explicit`/unknown/`--keep`/`HoldPkg`/foreign/optional/`provides`/cycles), opt-ins, no sync refresh, fail-closed DB/config, exact helper target list, `.pacsave`, HoldPkg default-No prompt, no `--nosave`/`--recursive`; update dry-run JSON shape (`786-812`), human preview, interactive steps (`815-838`), completion shape (`840-855`), examples (`858-871`) with orphan examples; keep logging paragraph accurate (unchanged schema). |
| Structured operation logging `1974-2145` | At eligibility table `:1998` clarify official real `remove` includes `remove --orphans`; event mapping `:2008+` `target_count` counts final planned removals (never names); always-ineligible `:2071-2105` includes `--dry-run remove --orphans`, refusals/declines/stale-plan failures; state no `schema_version`/`redaction_version`/event/field changes, no new logging config/flag/env, no orphan names/foreign/optional/keep in records. |
| Logs commands/layout `2146-2943` | No behavioral change; update current `app_version` JSON sample at `:2442` to `0.5.0`; keep `schema_version:"1"`/`redaction_version:"1"`; ensure no claim that `logs` changed. |
| Cache/AUR/external sections `2944-3272` | No functional v0.5 changes; update only current-version wording where it would otherwise say v0.4 is current. Historical v0.4 contract statements may remain linked as historical/unchanged. |
| Configuration `3273-3383` | Keep `pscku.config.v1` closed schema; state no new orphan/remove keys or logging switch if confirmed by architecture doc; document that orphan planning reads pacman config/HoldPkg (not new pscku config keys) and `--keep` is per-invocation; update “No new cache or logging configuration keys” to mention v0.5 unchanged config surface. |
| Filesystem paths `3384-3419` | Add read-only inputs (pacman DBPath/local DB, sync DBs, pacman.conf) and state that orphan planning writes no local DB/`%REASON%`/pscku state/cache files unless architecture doc specifies otherwise; helper audit/log paths unchanged. |
| Security guarantees and limitations `3420-3742` | Rename heading to `Security guarantees and v0.5 limitations` and update contents anchor; in `Guarantees implemented in v0.5` (`3422`) add orphan guarantees (protected-root closure, explicit/unknown/`--keep`/HoldPkg protection, default foreign/optional protection, all-satisfier/provides handling, no dangerous flags/sync refresh/DB rewrite, plan revalidation, exact target list via unchanged helper, `.pacsave` preserved, unchanged logging schema); keep v0.4/v0.3 guarantees; in `Honest v0.5 limitations` (`3610`) add orphan limitations (pacman 7.1.0/libalpm 16 baseline, no live transaction verification, stale/missing sync DB affects foreign and fails closed, foreign != AUR, opt-in scope, no durable requested set unless architecture says otherwise, no `pacman -D` rewrite, no recursive/no-save/nosave, no rollback) and update build metadata note `:3738-3740` to `0.5.0`/`0.5.0-dev`/`v0.5.0`. |
| Troubleshooting `3743-4000` | Add orphan entries: empty orphan result success/no helper call; corrupt/unreadable local DB/sync DB/HoldPkg resolution fail-closed; held package default-No prompt; foreign/optional protected by default and opt-in warnings; `--keep`; stale plan/digest; `.pacsave` retention; recursive/no-save still unsupported; any new v0.5 error codes. Update existing official-mutation/root/offline entries only if behavior wording requires `remove --orphans`. |

## 5. `docs/design/cli-contract.md` migration checklist

| Current section / lines | Required v0.5.0 edits |
| --- | --- |
| Status/implementation notes `3-76` | Set current implementation target to **v0.5.0**; add `**v0.5.0 implementation notes:**` before the v0.4 notes describing `remove --orphans`, options, protected-root policy, plan/revalidation, unchanged helper, unchanged logging schema/events, and links to the new orphan design docs. Preserve v0.4/v0.3/v0.2 historical notes; update “actual v0.4 behavior” wording to v0.5 where current. |
| §1 Principles `165-193` | Add/clarify that orphan selection is deterministic and conservative, never uses a shell/pipe or refreshes sync DBs, and never mutates pacman DB reasons. |
| §2 Invocation grammar `194-255`; §2.1 validation order `256-333` | Add the remove option grammar/help topics and validation order for `--orphans`/`--include-foreign`/`--include-optional`/`--keep`; preserve unknown-flag rejection for `--recursive`/`--no-save`; document root/TTY/usage ordering interactions. |
| §3 command table `334-364` (remove row `341`) | Update remove row from “recursive/no-save deferred” to include `remove --orphans` and the three options with link to §3.4/new contract; keep recursive/no-save deferred. |
| §3.4 `remove` `492-526` | Replace the current “only v1 remove semantics/default and only” text: add `--orphans`, `--include-foreign`, `--include-optional`, `--keep`; define default protections and opt-in semantics; keep exact named-target remove mapping unchanged; remove `--include-foreign`/`--include-optional` from “deferred”; retain `--recursive`, `--no-save` as `usage.unknown_flag` (`2`); document HoldPkg warning/default-No pacman prompt, `.pacsave` preservation, no `--nosave`, plan digest/revalidation, exact target list to unchanged helper, logging eligibility/unchanged schema, fail-closed corrupt/unknown metadata and missing sync/HoldPkg config. Link new contracts. |
| §3.9 AUR `695-811`; §3.12 version/help `913-931` | No semantic v0.5 change; verify version/help examples and cross-links remain consistent with current version; no need to restate AUR behavior. |
| §4 Options: §4.1 `1301-1352`, §4.2 `1353-1379`, §4.3 `1380-1403` | Update common-option applicability statements (`--config`/`--no-config`/`--profile`, `--offline`, `--root`, `--yes`/`--plan-digest`, `--no-input`) for `remove --orphans`; add local-option rows/grammar for `--orphans`, `--include-foreign`, `--include-optional`, `--keep` (repeatability/validation `[from orphans-cli-v0.5.md]`); in §4.2 remove `--include-foreign`/`--include-optional` from the “Removed/deferred v1 options” paragraph (`1371-1378`), keep `--recursive`/`--no-save` deferred/rejected, and add `--orphans` non-deferred; in §4.3 document conflicts/placement with `--dry-run`, `--yes`, `--keep`, operands, and unknown flags. |
| §5 Argument validation/option injection `1404-1458` | Keep exact installed-name validation for explicit remove targets; add validation for `--keep` names and orphan operand/flag rules; §5.2 confirm no shell/pipe/`-` stdin target, `--` before operands, and exact helper argv; no new helper action. |
| §6 Source gates/offline/root `1459-1802` | Update §6.4 offline/staleness (`1569-1631`): real `remove --orphans` offline fails `offline.refused`; dry-run uses local DB/sync DB only, no refresh; fail closed if foreign status cannot be determined; §6.7 root rules (`1724-1785`): real orphan mutation refused euid 0, dry-run follows root read-only admission, no root logger; §6.8 `--root` (`1786-1802`): real mutation with `--root` refused, dry-run alternate-root context/digest rules per contract, no helper forwarding. |
| §7 Streams/output/envelope `1803-2015` | Update §7.1 stream rules for orphan human preview/warnings on stderr and JSON envelope-only stdout; §7.2 keep `pscku.output.v1` envelope; §7.3 common data objects add exact orphan dry-run/completed shapes, fields/types/order and human text templates `[from orphans-cli-v0.5.md]`; ensure plan digest/freshness/changes remain canonical. |
| §8 Exit codes/errors `2016-2231` | §8.1 (`2018-2033`) update examples and any additive v0.5 error codes; §8.2 (`2034-2071`) add only implemented additive codes/families and keep existing families/statuses; if v0.5 has a dedicated mapping add §8.2.2 (after §8.2.1 `2072-2096`) with exact triggers/details from the CLI contract; §8.3 planner mapping (`2097-2231`) update rows around `:2111`, `:2198-2200`, `:2213` for orphan option/validation mapping and new diagnostics, keeping `--recursive`/`--no-save` -> `usage.unknown_flag` rows. |
| §9 Interaction/consent/elevation `2232-2354` | §9.1 (`2234-2284`) add orphan preview/confirmation/default-No/TTY and HoldPkg prompt preservation; §9.2 helper (`2285-2354`) keep helper closed grammar/action table at `:2298` unchanged and state orphan planner sends only exact names via existing `remove` action; no new helper request fields. |
| §10 Paths/config/env `2355-2524` | §10.1 (`2357-2491`) add read-only pacman DB/sync/HoldPkg inputs and confirm no new pscku paths/config/state/locks unless architecture doc specifies; §10.2 (`2492-2524`) no new env variables; logging env rules unchanged. |
| §11 Secret/logging invariants `2525-2591` | Add `remove --orphans` to official remove logging eligibility with unchanged events/schema/fields; confirm no names/keep/foreign/optional data added to logs; special output/human names remain CLI output only; keep helper audit separate. |
| §12 Concrete examples `2592-3344` | Update version JSON example at `:3129` to `0.5.0`; update §12.3 remove/upgrade dry-runs (`2837-2931`) with orphan dry-run/human/JSON examples and new fields; §12.7 (`3135-3208`) retain recursive/no-save rejection examples and add orphan validation/held/empty/fail-closed examples; §12.8 log sample (`3209-3344`) update `app_version` at `:3286` to `0.5.0`. |
| §13 Boundaries/deferred `3345-3426` | Keep v0.4 paragraph; add v0.5 paragraph summarizing orphan removal and unchanged helper/logging; at `:3370-3373` remove `--include-foreign`/`--include-optional`/orphan sweep from deferred wording, keep `--recursive`/`--no-save` deferred; at `:3406-3426` update current implementation target to v0.5.0 and list orphan contracts alongside v0.4/v0.3. |
| §14 Supersedes/deviations `3427-3693` | Item 1 (`3442-3447`) clarify helper unchanged and exact-name target list still applies to orphan results; item 2 (`3448-3457`) amend: v0.5 supersedes the deferred `--include-foreign`/`--include-optional`/protected-root policy for `remove --orphans`, while `--recursive`/`--no-save` remain deferred and exact `pacman -R` target-list semantics remain; add item 18 for v0.5 orphan contracts/options/unchanged helper/logging schema; keep items 16/17 and historical v0.3/v0.4 text intact. |

## 6. `docs/design/security-model.md` migration checklist

| Current section / lines | Required v0.5.0 edits |
| --- | --- |
| Status header `1-65` and v0.4 notes start `66` | Update current implementation target to **v0.5.0**; add a v0.5 status summary: unprivileged `remove --orphans`, protected-root/default foreign/optional protection, `--keep`, no helper changes, no logging schema change, read-only pacman DB/config inputs, fail-closed. Preserve v0.3/v0.4 historical notes and the “requirements checklist, not test report” disclaimer. |
| Add v0.5 implementation notes after v0.4 notes | Add `**v0.5.0 implementation notes:**` with exact orphan snapshot/parsing/protection/plan-revalidation/helper-unchanged/logging-unchanged rules and links to new orphan contracts. |
| §1 objectives/non-goals `261-340`; §2 assets `341-354` | Add non-goal: never rewrite pacman install reasons/`%REASON%` or mutate pacman DB; add local pacman DB/config/sync DB as trust-relevant inputs if not already an asset row. |
| §3 actors/trust `355-371`; §4 trust boundaries/data flow `372-428`; untrusted input summary `429-447` | Document local DB/sync DB/HoldPkg config as untrusted/corruptible input requiring strict parsing/bounds; no network/sync refresh; foreign classification depends on configured sync DB snapshot; no helper trust change. |
| §5 prohibited practices `448-548` | Add prohibited: `-Rs`/`-Rns`/`-Rc`/`-Rss`/`--nodeps`/`--dbonly`/`--noscriptlet`/`--noconfirm`, shell/pipeline/`-` target, `pacman -D --asdeps/--asexplicit`, implicit sync refresh, silent optional/foreign/keep/HoldPkg removal, writing user paths as root. Preserve existing prohibitions. |
| §6.4 integrity `817-958`; §6.5 filesystem/TOCTOU `959-1027`; §6.6 config/cache/state/locking/recovery `1028-1224` | Add read-only DB parsing/no-write guarantees, plan snapshot/context digest and pre-elevation revalidation, fail-closed corrupt/missing DB/HoldPkg/sync config, and no new state/locks/DB writes; keep existing v0.3/v0.4 rules unchanged. |
| §6.7 secrets/logging/privacy/output `1225-1393` | Update logging eligibility to include real `remove --orphans` with unchanged schema/events/fields; no names/keep/foreign/optional in records; CLI output may show names per contract; no new logging switch/env; keep redaction/secret/output rules. |
| §6.8 network/external/offline `1394-1444` | State orphan planning performs no network and no sync refresh; real offline mutation refused; dry-run uses current local/sync DB only and fails closed when foreign/held status cannot be resolved. |
| §6.9 package install/hooks/build artifacts `1445-1505` | Add removal-specific boundary: pacman remains final authority; HoldPkg default-No prompt preserved; `.pacsave` backup retention preserved; no `--nosave`; no rollback/transaction atomicity claim; helper audit unchanged. |
| §7 module responsibility mapping `1506-1538` | Update `state`/`app`/`cliargs`/`errs` roles as needed; add a row for the new orphan planner/parser package(s) named in `orphans-architecture-v0.5.md`; keep helper/`backend` mapping unchanged; state no new logging dependency/change. |
| §8 threat-to-mitigation table `1539-1575` | Add a threat row for unsafe orphan selection/removal (corrupt/unknown reason, explicit/`--keep`/HoldPkg bypass, optional/foreign over-removal, provider/`provides` misclassification, stale sync/plan drift, dangerous flags, `.pacsave` loss, DB reason rewrite) with concrete mitigations, affected modules, and test IDs; cross-reference existing T-04/T-20/T-21/T-25 where applicable. |
| §9 required security tests `1576-1631` | Add ST row(s) for the v0.5 orphan safety matrix referencing `orphans-test-v0.5.md`; update ST-01/ST-03/helper/euid rows to assert helper grammar and euid behavior unchanged for `remove --orphans`; assert no sync refresh/DB write and no new log fields/events. |
| §10 open decisions/limitations `1632-1821` | Add v0.5 orphan limitations (research baseline pacman 7.1.0/libalpm 16, no live transaction/root verification, stale/missing sync DB ambiguity, foreign != AUR, no durable requested set unless architecture doc says otherwise, no `pacman -D` rewrite, no recursive/no-save/nosave/rollback); update “current implementation target” wording in the narrowed v0.3/euid notes to include v0.5; preserve v0.4 logging limitations. |
| §11 supersedes/deviations `1822-1852` | Add resolution row(s) for `remove-orphans.md` research proposals: which v0.5 subset is adopted (protected-root closure, foreign/optional opt-ins, `--keep`, exact target list, unchanged helper) and which remain unimplemented/deferred/forbidden (`-Rs` expansion, `-Rns`/`--nosave`, `-Rc`, `--print` dependency, `pacman -D`, automatic sync refresh, durable requested state if not implemented). Keep existing research supersessions intact. |

## 7. Research status header and transaction-planner relevance

### 7.1 `docs/research/remove-orphans.md`

- Update only line `3` (`**Status:** ...`). Replace the v0.2 status sentence with
  a v0.5 status statement: v0.5.0 implements the narrowed unprivileged
  `remove --orphans` surface with `--include-foreign`, `--include-optional`,
  and `--keep`, per the new v0.5 design documents; list any research proposals
  not implemented (e.g. `--nosave`/recursive/`pacman -D`/live transaction
  verification) and link `../usage.md`, `../design/orphans-cli-v0.5.md`,
  `../design/orphans-architecture-v0.5.md`, `../design/orphans-test-v0.5.md`,
  and `../../CHANGELOG.md`.
- Preserve lines `4-381` (scope, date, method, verified pacman evidence,
  recommendations, algorithm, invariants, fixture table R-01..R-21, sources)
  byte-for-byte. Do not rewrite historical recommendations/evidence or adjust
  citations/dates.
- Keep wording honest: research remains the baseline; implementation details
  are owned by the new v0.5 docs.

### 7.2 `docs/design/transaction-planner.md` status (conditional)

This document is a historical planning/design proposal with a status header at
lines `1-30`. Determine from `orphans-architecture-v0.5.md` whether v0.5
extends `internal/planner` or remove resolution:

- If v0.5 adds or changes planner/request/deferred-option semantics, update the
  status header lines `1-30` with a v0.5 note and update the affected sections:
  §1.2 non-goals `61-74`; §2 scope/action table `92-180` (remove/recursive row
  around `154`, request requirements around `198,226`); §3.4 fixed policy
  `461-488` (`recursive_remove`/`no_save` flags around `475-477`, rationale
  `487`); §8.6 removal resolution `1157-1164`; §13.3 diagnostic-to-CLI mapping
  `1549-1550,1579,1656`; §14 scenario matrix `1772` (TP-HELP-01); §15 item 4
  `1798-1800`; §16 deferred notes `1812-1821`. Add only the v0.5 orphan
  semantics that actually exist; keep recursive/no-save deferred and helper
  unchanged; preserve historical v0.2/v0.3 text.
- If orphan planning lives entirely in a new package and the transaction
  planner contract is unchanged, add only a concise v0.5 status-header pointer
  to `orphans-architecture-v0.5.md` (and leave the body unchanged). Do not
  claim planner changes that are not implemented.

## 8. README.md migration checklist

| Current section / lines | Required v0.5.0 edits |
| --- | --- |
| Intro/status/current docs `1-24` | Change current version to **v0.5.0** and summarize `remove --orphans` with options, unchanged helper/logging schema; point current release notes to `docs/release/v0.5.0.md`; keep historical release links v0.4/v0.3/v0.2/v0.1; update “implemented in v0.4” wording to v0.5 where current; keep no-test-claim disclaimer. |
| Supported surface `25-47` | Rename heading/table to v0.5 supported surface; update official mutations row `:31` with `remove --orphans` and options/protections; update structured logging row `:40` to include real `remove --orphans` unchanged schema/events; adjust docs link `:43-46`. |
| Safety posture `48-158` | Keep helper boundary `:58-66` stating unchanged in v0.5; update interactive mutations `:67-73` and plan revalidation `:74-80` for orphan preview/confirm/digest; add orphan-specific safety bullet (explicit/unknown/`--keep`/HoldPkg protected; foreign/optional default protected; all satisfiers; no sync refresh/DB reason rewrite/dangerous flags; exact target list to unchanged helper; `.pacsave` preserved); update logging bullet `:103-117` eligibility/schema unchanged; update fail-closed `:139-149` for corrupt/unreadable local/sync DB/HoldPkg; update cache/no-config-keys `:150-157` to state no new v0.5 config keys (or document any architecture-defined keys). |
| Build/test `159-195` | Update CI statement `:176` to `PSCKU_VERSION=0.5.0` and assertions `0.5.0`; update compiled default/fallback/build examples `:179-191` to `0.5.0`, `0.5.0-dev`, tag `v0.5.0`, `PSCKU_VERSION=0.5.0`; keep “no verification results claimed”. |
| Installation layout/admin policy `196-231` | Keep helper path/mode/sudoers/rootfs layout unchanged; explicitly note v0.5 introduces no helper/install-layout change; retain logging path note. |
| v0.4 limitations `232-375` | Rename heading to v0.5 limitations at a glance; add orphan limitations at top (or dedicated bullet): default protections/opt-in scope, no recursive/no-save/nosave, no `pacman -D`/DB rewrite, no sync refresh, stale sync DB ambiguity, no durable requested set unless implemented, no live transaction guarantee, `.pacsave` preservation; update logging limitations `:269-294` to include `remove --orphans` eligibility with unchanged schema and no names logged; keep v0.4 logs/cache/AUR/sandbox/root/rollback limitations with version wording corrected. |
| Documentation `376-416` | Add links to `docs/design/orphans-cli-v0.5.md`, `orphans-architecture-v0.5.md`, `orphans-test-v0.5.md` (and optional audit resolutions if created); update current release link to `docs/release/v0.5.0.md`; update CHANGELOG description current line to v0.5.0; preserve historical v0.4/v0.3/v0.2/v0.1 release links and v0.4 logging contract links (mark as v0.4/historical/unchanged); link updated remove-orphans research status. |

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
- Research files: all `docs/research/*.md` unchanged except the status line 3
  update in `docs/research/remove-orphans.md` required by Section 7.1; do not
  modify historical recommendations, citations, dates, or fixture tables.
  In particular preserve `docs/research/cli-ux.md` and
  `docs/research/logging-privacy.md` references to earlier versions.
- `CHANGELOG.md` existing sections `## [0.4.0]` (current lines `10-257`),
  `## [0.3.0]` (`258-588`), `## [0.2.0]` (`589-755`), and
  `## [0.1.0]` (`756-...`) remain unchanged; only the top pointer lines `1-8`
  and insertion of the new `## [0.5.0]` section above `## [0.4.0]` change.
- Historical v0.4/v0.3/v0.2 compatibility test intent and fixture values
  listed in Section 3.2; do not mass-replace `0.4.0` in tests/docs.
- Existing code/helper boundary, `go.mod`, `Makefile`, `docs/design/*-v0.3.md`,
  `docs/design/*-v0.4.md`, and existing v0.1/v0.2/v0.3/v0.4 release artifacts
  are not modified unless required by the implementation itself; documentation
  migration must not rewrite historical behavior claims.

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
`--include-optional`, and `--keep`; no helper changes; no logging schema
change; version/build metadata bumped to `0.5.0`; existing commands/formats
compatible; normative links to orphans-cli/architecture/test-v0.5 and
optional audit-resolutions; release notes link.>

### Components

- **Orphan detection/removal engine** (`<new packages from architecture doc>`):
  exact parser/graph/protection/planning/revalidation behavior, deterministic
  ordering, protected roots, foreign/optional defaults, `--keep`, failures.
- **Remove CLI and options** (`internal/app`, `internal/cliargs`,
  `internal/errs`, extended):
  exact synopsis/options, human/JSON output, validation/conflicts, TTY/yes/
  plan-digest/offline/root gates, HoldPkg/.pacsave/helper boundary unchanged.
- **Unchanged helper and logging boundaries:** explicitly state no helper
  grammar/wire/audit changes and no logging schema/event/field changes;
  `remove --orphans` real mutations follow existing official-remove logging
  eligibility; no new config keys/env vars/switches.
- **Version/build metadata** (`internal/buildinfo`,
  `scripts/build-release.sh`, `.github/workflows/ci.yml`): compiled default
  `0.5.0`, script fallback `0.5.0-dev`, CI `PSCKU_VERSION=0.5.0` assertions.
- **Documentation** (`README.md`, `docs/usage.md`, `docs/design/*-v0.5.md`,
  `docs/design/cli-contract.md`, `docs/design/security-model.md`,
  `docs/research/remove-orphans.md`, `docs/release/v0.5.0.md`, research/docs):
  list changed docs and preserved historical release notes.

### Behavior change

- Describe new `remove --orphans` behavior and option effects exactly as
  implemented/normatively contracted; include default protections, opt-ins,
  HoldPkg, `.pacsave`, no `--recursive`/`--no-save`/`--nosave`, no sync
  refresh, no `%REASON%` rewrite, logging eligibility unchanged, and existing
  named-target remove unchanged.

### Additive error codes and schema

- List every new or changed error code/details added by v0.5 exactly from
  `orphans-cli-v0.5.md`; state existing error families/exit statuses
  unchanged. If none are added, say so explicitly.
- Explicitly state logging schema is unchanged: `schema_version:"1"`,
  `redaction_version:"1"`, no new events, no new fields, `MaxAttributes`
  unchanged; no new config/env/logging switch.

### Compatibility notes

- Helper/audit sink unchanged; existing v0.4/v0.3/v0.2/v0.1 commands/options/
  JSON envelope/exit statuses/storage formats/release notes remain compatible;
  no new `pscku.config.v1` keys (or list any if architecture adds them);
  historical release notes remain in `docs/release/v0.4.0.md` and earlier.

### Verification observed on code commit `<full-sha>`

<Only fill after actually running; see 10.3. Include date, platform, Go
version, `PSCKU_VERSION=0.5.0` where noted, exact commands and observed
outcomes, package count from actual output, arm64 cross-build result, build/
SHA256SUMS/checksum/version/JSON results, markdown link/anchor check count.
Link to docs/release/v0.5.0.md for full table, unverified boundaries, and
limitations.>

### Known limitations

- Orphan-specific limitations and retained v0.4/v0.3 limitations, written
  honestly from the final design/implementation.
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
   `./dist/pscku --version`, and `./dist/pscku --json version` (plus
   orphan-specific test commands from `orphans-test-v0.5.md`). Use actual
   package counts and exact version strings; never copy v0.4 numbers.
4. Record markdown relative-link/anchor check count and errors only after
   running the check over the exact changed docs list.
5. Separate code-commit verification from final tagged-tree verification and
   list anything not re-run after a docs-only commit/tag move.
6. Link to `docs/release/v0.5.0.md` and keep the “What was not verified here”
   boundaries consistent with the release notes.

## 11. Release checklist and tagged-tree procedure

### 11.1 Pre-tag preflight

1. Complete all implementation, new v0.5 design docs, README/usage/
   cli-contract/security-model/research status updates, CHANGELOG `[0.5.0]`,
   and `docs/release/v0.5.0.md` draft before tagging.
2. Verify only intended files changed; confirm historical files in Section 9
   are unchanged; confirm `go.mod`, helper code, and logging schema/events are
   unchanged by v0.5 scope.
3. Audit version literals: current `0.5.0`/`0.5.0-dev` in code/script/CI/current
   docs/tests; historical `0.4.0`/older strings in historical docs/fixtures
   remain intentionally.
4. Run local checks from the pre-tag tree and record only observed results:
   `make fmt-check`, `make vet`, `make test`,
   `go test -race -count=1 ./...`, `make release`,
   `env PSCKU_VERSION=0.5.0 make build`, and orphan-specific test commands
   from `orphans-test-v0.5.md`. Do not add a success claim if a command was
   not run or failed.
5. Run the markdown relative-link/anchor check over all changed docs
   (`README.md`, `CHANGELOG.md`, `docs/usage.md`,
   `docs/design/cli-contract.md`, `docs/design/security-model.md`,
   `docs/research/remove-orphans.md`, new `docs/design/orphans-*-v0.5.md`,
   `docs/design/orphans-release-v0.5.md`, and
   `docs/release/v0.5.0.md`) using a deterministic link/anchor checker; fix
   broken relative links/anchors (including the renamed
   `#security-guarantees-and-v05-limitations` anchor and new file links), then
   rerun and record the observed count/result.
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
     `orphans-test-v0.5.md`.
4. Keep the tag target and clean-tree status recorded. Never claim deterministic
   reproducibility beyond observed checksums/script behavior.

### 11.3 Final docs commit/tag handling

- After recording observed verification in `CHANGELOG.md` and
  `docs/release/v0.5.0.md`, commit those docs changes. If the tag must include
  the final docs commit (as v0.4 did), move the local annotated tag to the
  final docs commit: `git tag -f -a v0.5.0 -m "pscku v0.5.0"
  <final-docs-commit>`; never force-push any remote and never publish/sign.
- Re-run on the final clean tagged tree: confirm clean status, `git describe
  --tags --match 'v[0-9]*' --dirty` == `v0.5.0`, `env -u PSCKU_VERSION make
  release`, checksum verification, `./dist/pscku --version` and
  `./dist/pscku --json version`; record the final tag target commit and which
  checks were re-run versus not re-run after the docs-only commit. Ensure the
  release notes record the final tag target and the honest boundary (for
  example, if race/arm64/smoke were not re-run after moving the tag, say so).
- Do not amend or rewrite historical release tags; do not push, publish,
  deploy, sign, or read credentials. No GitHub release/PR is created by this
  procedure.

### 11.4 Markdown relative-link/anchor verification

- Check every relative markdown link and heading anchor in the changed docs
  listed in 11.1 step 5. Verify renamed headings and TOC/anchor links
  (especially `README.md` Documentation links, `docs/usage.md` Contents and
  links to release notes/design docs, `CHANGELOG.md` header/current pointers,
  `docs/design/cli-contract.md` and `security-model.md` new document links,
  `docs/research/remove-orphans.md` status links, and
  `docs/release/v0.5.0.md` links to `../usage.md`,
  `../../CHANGELOG.md`, and design docs).
- Record only the observed link/anchor count and error count in the
  verification sections; do not write “0 errors” unless the check actually
  returned that result.

## 12. `docs/release/v0.5.0.md` structure and required verification content

Follow `docs/release/v0.4.0.md` formatting:

1. Title and metadata:
   `# pscku v0.5.0 release notes`, `Release line: **v0.5.0**`,
   `Date: **<actual release date>**`.
2. Intro paragraph: scope summary (`remove --orphans` with options; unchanged
   helper and logging schema; version/build metadata `0.5.0`; compatibility
   with v0.4/v0.3; normative links to new v0.5 design docs; links to usage,
   CHANGELOG, and historical release notes v0.4.0/v0.3.0/v0.2.0/v0.1.0).
3. `## What is in v0.5.0`:
   - Version and build metadata bullet (`0.5.0`, `0.5.0-dev`, CI `0.5.0`,
     local-only build/release, no push/publish/sign/credentials).
   - Orphan planning/detection engine and package/API summary from
     architecture doc.
   - Remove CLI/options/output/error summary from CLI doc (protected roots,
     `--keep`, foreign/optional defaults and opt-ins, HoldPkg, `.pacsave`,
     plan digest/TTY/yes/offline/root behavior, exact target list through
     unchanged helper, no sync refresh/DB rewrite/dangerous flags).
   - Explicit unchanged boundaries: helper grammar/audit, logging
     schema/events/fields and eligibility integration, existing v0.4/v0.3
     commands/formats.
   - Documentation bullet.
4. `## Build and installation notes`:
   - Exact build/test commands (`make test`, `make vet`, `make fmt-check`,
     `make build`, `make release`, `make clean`).
   - Release script metadata variables/fallback (`PSCKU_VERSION`,
     `PSCKU_COMMIT`, `PSCKU_BUILD_DATE`/`SOURCE_DATE_EPOCH`, `git describe`,
     `0.5.0-dev` fallback, no push/publish/deploy/sign/credentials).
   - Version metadata note (compiled default `0.5.0` vs script-injected
     tag/fallback; `PSCKU_VERSION=0.5.0` example).
   - Unchanged administrator layout/helper/buildroot/sudoers notes and logs
     path note; `make` does not install/provision.
5. `## Verification observed for this release`:
   - State commit full SHA, date, platform, Go version, `PSCKU_VERSION=0.5.0`
     where noted, module baseline `go 1.23` stdlib-only, CI Go `1.23.x`.
   - Observed command/result table (same categories as v0.4: fmt/vet/test/
     race/arm64 cross-builds/build/SHA256SUMS/checksum/version/JSON plus
     orphan-specific checks/tests and isolated smoke if run).
   - Relative-link/anchor check paragraph with observed count/errors.
6. `### Final tagged-tree verification`:
   - Clean tagged tree, tag target commit, no `PSCKU_VERSION` override,
     observed `make release`, test/race/vet/fmt results, build line,
     checksum results, version/JSON output, arm64/smoke status, and final
     docs commit/tag target handling (including what was not re-run after a
     docs-only move).
7. `### What was not verified here`:
   - No live pacman transaction, real root/`sudo`/helper/pacman/makepkg/
     `gpg`/`bwrap` host mutation or real local DB mutation; no live AUR/
     network/HTTP/TLS context or real Git fetch; no native arm64 runtime; no
     actual local Go 1.23 toolchain run; no push/publish/deploy/signing;
     no credentials read. Adjust only to match what was actually unverified.
8. `## Known limitations in v0.5.0`:
   - Orphan-specific limitations and retained v0.4/v0.3 limitations (cache/
     AUR/sandbox/build rootfs/logs/locks/no rollback/no installation
     automation/no network deployment). Keep all honest and consistent with
     README/usage/security-model.

## 13. Acceptance criteria for the migration

- Every file/section in Sections 1-12 is either updated as specified or
  explicitly recorded as unchanged with justification from implementation.
- All new v0.5 design docs exist and are linked consistently; optional audit
  resolutions links are present only if the file exists.
- Version metadata is `0.5.0` compiled default, `0.5.0-dev` release-script
  fallback, and CI asserts `0.5.0`; only the version-sensitive current tests
  in Section 3.1 change, while intentional fixtures in Section 3.2 stay.
- `remove --orphans` docs accurately describe implemented behavior without
  claiming helper changes, logging schema changes, live verification, or
  unsupported flags; historical files in Section 9 remain unchanged.
- CHANGELOG `[0.5.0]`, release notes, annotated tag `v0.5.0`, clean tagged-
  tree build/checksum/version/JSON verification, final docs commit/tag
  handling, and link/anchor check procedure are all recorded using only
  actually observed results.
- No push, publish, deploy, signing, or credential access is performed.
