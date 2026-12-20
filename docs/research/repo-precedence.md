# Repository precedence and multi-source package selection for pscku

**Status:** Research complete (decision-ready proposal), historically retained below. **v0.2.0 partial implementation:** official repository order is delegated to pacman/pacman-conf; read-only `search`/`info` honor configured `sources.order` (default official, external, aur), enabled external sources in registry order, and warn `config.shadowing` when external precedes official; mutations remain official-only with no AUR fallback. The full multi-source planner, pinning/override algorithm, source candidate tie-key contract, and fixture matrix below remain proposals/deferred. See [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md).
**Scope:** How configured pacman repositories, pscku external sources, and the AUR are ordered and selected; `pacman.conf` options that affect selection; duplicate package names across repositories; pinning and overrides; `$repo`/`$arch` mirror expansion; deterministic tie-breaking for reproducible plans; and a fixture matrix for conflicts and precedence. This document does not implement code, install packages, run package transactions, or change host configuration.
**Date verified:** 2026-12-20
**Method:** Read-only inspection of the local Arch host (`pacman 7.1.0.r9.g54d9411-4`, `libalpm 16.0.1`, `pacman-conf 1.0.0`), installed man pages, the pacman `v7.1.0` source tree at commit `5683f8477a0afcc6b331766175a83445b2dcfe89`, and live Arch manual/ArchWiki pages. All cited URLs were checked on 2026-12-20; no network requests were made for package downloads and no package database/cache was modified.

## 1. Summary and recommendations

1. **Repository order is the primary selection rule for identical package names in pacman.** For an unqualified package name, the first eligible repository in effective `pacman.conf` order wins regardless of whether a later repository has a newer version [1][10][11][20]. Version comparison decides constraint satisfaction and upgrade eligibility; it does not shop across repositories for the highest version.
2. **Do not reimplement `pacman.conf` parsing or selection policy in pscku.** Resolve repository list/order, `Include`, `Architecture`, `Usage`, `SigLevel`, `HoldPkg`, `IgnorePkg`, and `IgnoreGroup` through `pacman-conf`, which promises the same resolved values as pacman [1][3][5]. Preserve pacman's order, `Usage`, ignore/hold, and signature behavior for official repositories; do not silently replace it with a highest-version policy.
3. **Flatten pscku's source classes explicitly.** The default source-class order is official repositories (in `pacman.conf` order), then enabled external sources (in configured order), then AUR as a build-source fallback or explicit request, matching `docs/research/external-sources.md` and `docs/research/config-format.md`. `sources.order` is a class-level permutation; official repository order and external-source order remain internal; external-before-official is an explicit shadowing opt-in and must warn [internal: config-format, external-sources].
4. **Official vs. external vs. AUR never silently substitutes.** A binary source above AUR wins for an unqualified name unless the user explicitly selects AUR; an external source must not replace an official package unless explicitly ordered/selected with a warning; an AUR `PKGBUILD` is never substituted for an available binary candidate [internal: external-sources][22][23].
5. **Define deterministic, version-free tie keys.** Literal candidate priority is `(source_rank, internal_rank)` after eligibility filters; provider prompt order adds raw package-name bytes; version is never a tie-break key. Duplicate package names within one repository are an integrity error, not a version comparison problem. The only architecture preference within one external manifest is exact target arch over `any`; across pacman repositories repository order wins [11][14][19][internal: external-sources].
6. **Treat `IgnorePkg`/`IgnoreGroup` as holds with operation-specific semantics, and `HoldPkg` as removal-only protection.** Sysupgrade and replacements skip ignored packages; explicit targets and dependency resolution have distinct prompt/skip behavior; `HoldPkg` affects removal confirmation, not repository selection [1][2][5][9][10][11][13][16][20].
7. **Fail closed on trust and repository validity.** Read effective `SigLevel` from resolved config; never weaken it or introduce `TrustAll`. A repository whose database fails required validation cannot contribute candidates; for pacman-managed sync repositories, an invalid/missing configured database can block the whole sync transaction rather than merely being skipped [10][14][24].
8. **Make `$repo`/`$arch` expansion explicit and read-only.** In pacman, `$repo` is the current section name and `$arch` is the first configured `Architecture` value (after resolving `auto`); expansion happens after parsing, on both `Server` and `CacheServer`, and `$arch` without `Architecture` is a configuration error [1][5]. Mirror server order affects failover within a repository, not package selection across repositories; use one coherent mirror snapshot for all repositories in a refresh/transaction [18][28][internal: mirrors].
9. **Record provenance and freeze the plan snapshot.** Plans must carry source identity, repository/source rank, raw version, architecture, manifest revision or AUR commit, verification state, catalog generation, and config fingerprint. Revalidate before execution; a changed catalog/order/installed set invalidates the plan rather than silently switching source [internal: external-sources, repo-index, aur-workflow].

## 2. Evidence baseline and observations

Local read-only checks on 2026-12-20:

- `pacman --version` reported `Pacman v7.1.0 - libalpm v16.0.1`; `pacman-conf --version` reported `v1.0.0`.
- `pacman-conf --repo-list` returned `core`, then `extra`.
- `pacman-conf Architecture DBPath HoldPkg` showed `Architecture = x86_64`, `DBPath = /var/lib/pacman/`, and `HoldPkg` entries `pacman` and `glibc`.
- `/etc/pacman.conf` sets `Architecture = auto`, `HoldPkg = pacman glibc`, `SigLevel = Required DatabaseOptional`, `[core]` then `[extra]`, both using `Include = /etc/pacman.d/mirrorlist`. `pacman-conf` resolved the effective pattern as package signature required/trusted-only and database signatures optional/trusted-only (`PackageRequired PackageTrustedOnly DatabaseOptional DatabaseTrustedOnly`).
- The mirrorlist uses `Server = .../$repo/os/$arch`; `pacman-conf` returned expanded server URLs with `$repo` substituted per section and `$arch` substituted with `x86_64`.
- The installed `pacman.conf(5)` and online man pages are the pacman 7.1.0 versions (manual date 2026-10-24). Manual and source behavior matched on the relevant directives; source references below are pinned to Git tag `v7.1.0` [1][5]–[19].
- No package transactions, database refreshes, installs, removals, or host configuration changes were performed. Fixture expectations in Section 9 are derived from the cited manual/source behavior and are intended as future pure planner tests, not as claims that tests were executed here.

Relevant existing pscku contracts this document builds on rather than replaces:

- `docs/research/pacman-backend.md`: wrap the `pacman` CLI; use `pacman-conf`; never weaken `SigLevel` or bypass pacman checks.
- `docs/research/repo-index.md`: sync DB catalog snapshots/provenance; repository order is primary; fail closed on invalid repositories.
- `docs/research/version-model.md`: Arch version comparison, `vercmp` semantics, partial-release rules, and raw-version identity.
- `docs/research/dependency-providers.md`: literal-first resolution, provider ordering, greedy/no-backtracking behavior, and `REQUIRE_EXPLICIT` vs `PACMAN_PARITY` recommendation.
- `docs/research/external-sources.md`: signed manifest/external-source trust model and official → external → AUR default precedence.
- `docs/research/config-format.md`: strict JSON config, `sources.order` permutation, profiles/includes, and no policy weakening.
- `docs/research/aur-workflow.md`: AUR is untrusted build input with review gate and commit/file-hash pinning.
- `docs/research/mirrors.md`: mirror freshness, coherent per-transaction mirror selection, and fail-closed verification.

## 3. `pacman.conf` semantics that affect repository selection

### 3.1 Sections, ordering, and includes

| Topic | Verified behavior | Selection consequence for pscku |
| --- | --- | --- |
| Sections and order | `pacman.conf` is divided into `[options]` and repository sections; repository names are arbitrary and `local` is reserved for the installed database. Repositories listed first take precedence over later repositories when packages have identical names, regardless of version [1]. | Preserve section order exactly. Never hardcode `core`/`extra`/`testing`/`multilib`; resolve names and order from the host [3]. |
| `Include` | `Include = path` includes another configuration file, which may contain repositories or general options; wildcards are expanded using `glob(7)` rules [1]. In v7.1.0 `process_include` parses included files at the directive position with the current section context, uses `glob` with `GLOB_NOCHECK`, and bounds recursion at 10 [5]. | Do not parse only the top-level file. Use `pacman-conf` for resolved repository order and values; a second parser risks divergence on include context, glob order, and option merging [3][5]. |
| Duplicate repository sections | `alpm_register_syncdb` rejects the reserved name `local` and rejects a second database with the same name [12]. In v7.1.0, `setup_libalpm` calls `register_repo` in config order and does not propagate its return value [5]. | Treat duplicate/`local` sync repository declarations as unsupported configuration and report a diagnostic; do not rely on duplicate-section behavior. Use resolved `pacman-conf` output as authoritative. |
| Directive syntax | Directives are case-sensitive CamelCase; comments only begin with `#` at the start of a line [1]. | Resolve via pacman tooling rather than accepting case-insensitive or inline-comment-tolerant variants in pscku. |

### 3.2 Options relevant to precedence and filtering

| Option | Documented/verified semantics | Effect on selection | Guardrail for pscku |
| --- | --- | --- | --- |
| `Architecture` | Accepts `auto` or explicit architecture tokens; `auto` uses `uname -m`; if set, only listed architectures plus `any` are installable; if unset, architecture checks are skipped [1][5]. Multiple values may be configured; `$arch` uses the first value [1][5]. `check_arch` runs at transaction preparation on target packages and fails with `ALPM_ERR_PKG_INVALID_ARCH` [15]. | Affects eligibility of package archives, not repository rank. For pacman parity, a wrong-architecture same-name candidate in an earlier repository is still selected by name and then fails preparation rather than silently falling through to a later repository. | Read the resolved list; never hardcode `x86_64`; treat `any` as allowed. Report architecture incompatibility as a blocking diagnostic and do not silently pick a lower-priority repository [internal: repo-index, pacman-backend]. |
| `Usage` | Per-repository list of `Sync`, `Search`, `Install`, `Upgrade`, or `All` (default `All`) [1][5]. `Sync` gates DB refresh, `Search` gates search, `Install`/`Upgrade` gate resolver candidate scans, and `Upgrade` gates sysupgrade [5][6][10][11][12]. An explicitly named repository target can still be operated on regardless of normal `Usage`: `process_target` temporarily ORs `ALPM_DB_USAGE_INSTALL` for a `repo/pkg` target [1][6]. | A repo can be searchable but not installable, or usable for install but not sysupgrade. Explicit `repo/pkg` is an override with a visible reason. | Respect `Usage` in automatic planning. Mirror pacman's explicit-repo override only when the user names that repo/package, and record the override in the plan [internal: pacman-backend]. |
| `IgnorePkg` | Space-separated shell-style glob patterns; ignores upgrades for matching package names during `--sysupgrade` [1][20]. Source matches package name with `fnmatch(pattern, name, 0)` [13][16]; sysupgrade/replacement skips when either the sync candidate or installed package is ignored [10]. Explicit `pacman -S pkg` can still install/upgrade it after a prompt; dependency resolution skips ignored candidates with a warning when prompt is disabled [8][10][11][20]. | Holds matching packages out of automatic upgrades/replacements and affects dependency/provider candidate skips; explicit requests have a confirmation path. | Treat as a hold policy, not a hard ban. Never auto-answer an ignored explicit target in pscku without explicit user intent; surface holds and unresolved-ignored diagnostics. |
| `IgnoreGroup` | Same glob semantics for package groups; ignores upgrades of packages belonging to matching groups [1][13][20]. Group membership comes from package `%GROUPS%`/metadata. | Same as `IgnorePkg` via group membership. | Preserve both package-name and group holds; do not invent a different glob dialect. |
| `HoldPkg` | Listed packages trigger a confirmation prompt before removal; shell-style globs are allowed [1]. In pacman 7.1.0 removal checks `fnmatch` against target package names and uses a `noyes` prompt (default **No**); non-interactive `--noconfirm` returns the default No and refuses removal [9][7]. | Removal-only protection; it does not affect install/upgrade repository selection. | Never auto-override `HoldPkg`; surface refusal and require explicit interactive confirmation. |
| `SigLevel` | Valid globally in `[options]` and per repository; options are processed top-to-bottom/left-to-right, with later options overriding/supplementing; a repository section starts from the global value [1][5]. Keywords: `Never`, `Optional`, `Required` (default); `TrustedOnly` (default), `TrustAll`; optional `Package`/`Database` prefixes [1]. Built-in default is `Required TrustedOnly` for packages and databases [1][5]. | Determines whether a sync database/package is accepted. Under `Required`, missing/invalid signature makes a DB invalid; under `Optional`, missing signature is accepted but invalid signatures still fail and verification provenance must be recorded [1][14][24]. | Read effective policy from `pacman-conf`; never weaken it, never default to `TrustAll` or `Never`; fail closed rather than retrying unsigned. |
| `Server` / `CacheServer` and `$repo`/`$arch` | `Server` defines repository locations; `CacheServer` is tried before regular servers for packages, not for database files [1][18]. During final config resolution, pacman substitutes `$repo` with the section name and `$arch` with the first architecture value, on both server lists [1][5]. If `$arch` appears but no `Architecture` is defined, config resolution errors [5]. | Server list order is mirror failover within one repository, not cross-repository precedence. `CacheServer` does not create a separate package-precedence source. | Resolve via pacman; preserve coherent mirror/snapshot behavior; never treat a cached package as a higher-priority repository or bypass signature checks [internal: mirrors]. |

The `Usage` and `SigLevel` bitmasks used by these directives are exposed by libalpm in `lib/libalpm/alpm.h` (`alpm_db_usage_t`, `alpm_siglevel_t`) [17]. ArchWiki additionally documents that testing repositories are ordered ahead of their corresponding stable repositories (`core-testing` first for name collisions, with `gnome-unstable`/`kde-unstable` above testing) and warns that mixing them can break a system [21]. pscku must preserve the host's configured order and not impose its own Arch-specific repository order.

### 3.3 `$repo`/`$arch` expansion details

From `src/pacman/conf.c` in v7.1.0 [5]:

1. `Architecture` values are accumulated with `setrepeatingoption`; `auto` is translated immediately through `uname().machine` by `config_add_architecture`.
2. After the entire config/include tree is parsed, `setdefaults` expands variables in each repository's `cache_servers` and `servers` lists.
3. `replace_server_vars` checks whether `$arch` appears when `config->architectures` is `NULL`; if so it emits a configuration error and returns failure. Otherwise it replaces `$arch` with the first architecture and `$repo` with the repository section name.
4. Consequently, a shared mirrorlist included in multiple repository sections expands differently per section for `$repo`, but `$arch` always uses the first configured architecture; it does not iterate architectures or map a package to every architecture.
5. `Be_sync.c` associates each repository DB download payload with that DB's server list; `dload.c` retries servers/cache servers in list order and applies server error tracking [14][18]. Mirror failover can change which server serves bytes, but verified metadata/packages and repository order remain the selection authority.

### 3.4 Database validity and signature failure behavior

- `sync_db_validate` marks a DB valid when missing (with `DB_STATUS_MISSING`) or when present and acceptable under effective `SigLevel`; a failed required database signature marks it invalid and returns an error [14].
- `pacman_sync` calls `check_syncdbs(1, 1)` before dispatching operations; that helper validates every known sync DB and reports `database '<name>' is not valid` if any fails [6][7].
- `_alpm_sync_prepare` also checks all configured sync DBs before resolving dependencies: an invalid DB returns `ALPM_ERR_DB_INVALID`, and if any transaction target comes from a sync DB, a missing DB returns `ALPM_ERR_DB_NOT_FOUND` [10].
- Therefore, for plans that will be executed through `pacman`, a broken configured official repository can block the entire sync operation; pscku must not silently ignore that repo and plan around it. For read-only/derived catalog views, retain verified snapshots with explicit `stale`/`invalid` state as described in `docs/research/repo-index.md`, but do not present them as a fresh basis for mutation.

## 4. Duplicate package names and version-vs-priority rules

### 4.1 Within one sync repository

- libalpm's sync DB package cache is keyed by package name: `load_pkg_for_entry` looks up an existing package by name and reuses it when a later DB entry has the same name; `alpm_pkghash` stores entries by name [14][19].
- A single repository is expected to have one current package per name. The ArchWiki warns that `repo-add` adds entries in command-line order and that shell lexical order differs from `vercmp`, so custom repository publishing must ensure the intended version is added last [27][4].
- **pscku rule:** duplicate package names within one repository snapshot are a repository integrity error (`InvalidMetadata`/reject the repository). Do not silently pick one by version, entry order, or hash iteration order. This is consistent with `docs/research/repo-index.md` and is stricter than libalpm's merge/log behavior.

### 4.2 Across sync repositories

| Operation | pacman behavior | Implication |
| --- | --- | --- |
| Literal target/dependency lookup (`alpm_find_dbs_satisfier` / `resolvedep`) | Literal pass iterates eligible repos in configured order; only a package whose name matches and whose version satisfies the dependency constraint is returned. If a repo has the name but its version fails the constraint, the scan continues to later repos. Literal candidates are checked across all eligible repos before the provider pass. | For an unqualified name (`ANY` constraint), the first repo with the name wins regardless of version. For a versioned constraint, an earlier repo's too-old package does not block a later repo that satisfies the constraint. |
| Sysupgrade / new-version lookup (`alpm_sync_sysupgrade`, `alpm_sync_get_new_version`) | Iterates sync DBs in order; per DB, checks replacements first, then literal same-name lookup. The first DB with an accepted replacer or a literal package of that name decides for the local package; the loop breaks, even if the version is equal/older or ignored. Later repos are not consulted for a higher version. `alpm_sync_get_new_version` similarly stops at the first DB containing the name and then compares versions. | Full upgrade must not "shop" later repositories for a newer version. For parity, upgrades honor the first eligible repo containing the name/replacer; downgrades require explicit downgrade mode. |
| Provider resolution | Literal pass spans all eligible repos first; providers are then scanned in repo order and within each repo's package cache sorted by raw package name (`strcmp`). An installed provider package name short-circuits with an early return. Multiple providers prompt; default/first candidate is index 0 in scan order. | Version is not used to sort providers; repository order beats a provider's version. See `docs/research/dependency-providers.md` for full provider algorithm and fixture matrix. |
| Installed vs sync | Local installed state is separate; sysupgrade compares sync candidate version against local with `vercmp`; `cmp > 0` upgrades, `cmp < 0` warns/does not upgrade unless downgrade mode enabled, `cmp == 0` is no-op. `--needed` treats equal version as up to date. | Version comparison chooses upgrade/no-op/downgrade against the already-selected candidate; it does not change repository priority. |

**Version-vs-priority rule:** "repository order first, then constraint/version eligibility." Never sort repository candidates by version, and never hide a higher-version package in a lower-priority repository without an explicit diagnostic.

## 5. Multi-source precedence: official, external, and AUR

### 5.1 Source-class precedence matrix (pscku default)

| Priority | Source class | Internal order | Artifact type | Default eligibility | Explicit override |
| ---: | --- | --- | --- | --- | --- |
| 1 | **Official repositories** | `pacman.conf` section order as resolved by `pacman-conf`, including `Include` expansion; `Usage`/`SigLevel`/architecture filters apply | Prebuilt binary packages | Always considered first for unqualified binary resolution | Official repository-qualified target (`repo/pkg`), matching pacman [2][6]; cannot be reordered through pscku's class-level `sources.order`, only through host pacman configuration |
| 2 | **Enabled external sources** | User-configured source order; each source's internal manifest/pacman-repo catalog is deterministic | Prebuilt binary packages (signed manifest or custom pacman repository adapter) | Considered after official repositories by default; must be valid, enabled, and within trust/freshness policy | Explicit source selection or class-level `sources.order` moving `external` before `official`; shadowing requires a warning naming package, versions, and source [internal: external-sources, config-format] |
| 3 | **AUR** | Deterministic package-base/commit order when reporting ambiguity; never unordered | Build scripts / `PKGBUILD` requiring build and review | Only as a build-source fallback when no eligible binary source above offers the package, or when the user explicitly requests an AUR package; mandatory human review before `makepkg` [internal: external-sources, aur-workflow][23] | Explicit AUR request (and review approval); never automatic binary install; if `sources.order` places AUR earlier, treat as a loud explicit shadowing/review condition rather than silent substitution (see Section 10) |

Notes:

- `sources.order` in `pscku.config.v1` must be a permutation of exactly `official`, `external`, `aur`; defaults to `["official","external","aur"]`; arrays replace rather than append across config layers [internal: config-format]. The flattened rank used by the planner is built by iterating that permutation and expanding each class into its internal ordered list (official repos in `pacman-conf` order; external sources in config order).
- `external` before `official` is already defined as an explicit shadowing opt-in with a warning [internal: config-format, external-sources]. This document extends the same audit/warning discipline to any explicit source override and recommends an explicit warning/review when AUR is moved ahead of a binary class.

### 5.2 Detailed precedence matrix

| Situation | Winner / rule | Evidence / notes | Fixture IDs |
| --- | --- | --- | --- |
| Same package name in two official repos, unqualified target, both versions eligible | Earlier configured repository wins regardless of version | [1][10][11][20] | `PREC-01` |
| Same package name, explicit version constraint, earlier repo version fails constraint, later repo satisfies | Later repository that satisfies constraint | Literal pass tests `_alpm_depcmp_literal` per repo and continues on failure [11] | `PREC-02` |
| Same package name, earlier repo satisfies constraint but later repo has newer version | Earlier repo wins; record ignored-higher-version diagnostic | Repo order beats version [1][20] | `PREC-01` |
| Sysupgrade with multiple repos containing same name | First eligible repo with accepted replacer or same-name package decides; loop stops; later repos not checked for newer version | `alpm_sync_sysupgrade` and `check_literal` [10] | `PREC-03` |
| Sysupgrade replacer in earlier repo vs same-name literal in later repo | Earlier repo's accepted replacer wins; same-name literal in earlier repo wins over later replacer | Replacements checked before literals per DB; loop breaks on match [10] | `PREC-04` |
| Provider resolution across repositories | Literal candidate in any eligible repo beats all providers; providers ordered by repo order then raw package name; installed provider name returns early | [11][13][14] | `PREC-14` |
| Multiple providers, no installed provider | pacman prompts with candidates in scan order, default index 0; pscku recommended `REQUIRE_EXPLICIT` returns structured ambiguity | [11][internal: dependency-providers] | `PREC-14` |
| Official vs enabled external same name, default order | Official wins regardless of external version | [internal: external-sources] | `PREC-06` |
| Official vs external, external reordered before official or explicitly selected | External wins only as explicit override; warning names package, versions, source; origin recorded | [internal: external-sources, config-format] | `PREC-06` |
| Two enabled external sources same name | Earlier configured external source wins regardless of version | Same source-order rule as pacman; [internal: external-sources] | `PREC-07` |
| External source invalid/disabled/stale | Contributes no candidates; record typed diagnostic; if resolution depends on it or is ambiguous, fail closed | [internal: external-sources] | `PREC-07` |
| Official/external binary candidate exists vs AUR package same name | Binary candidate wins for unqualified request; AUR only fallback if no binary candidate or explicit AUR request | [internal: external-sources, aur-workflow] | `PREC-08` |
| AUR candidate selected | Plan is `AUR_BUILD` with review required, pkgbase/commit pinned; never routed as a prebuilt binary or silent substitute | [internal: aur-workflow][23] | `PREC-08`, `PREC-17` |
| Architecture: earlier official repo has wrong `arch`, later has valid `arch` | pacman selects earlier by name and fails transaction preparation with invalid-arch; pscku should return a blocking diagnostic, not silently choose later | [15]; see Section 7.3 | `PREC-09` |
| External manifest contains same name for exact arch and `any` | Prefer exact target-arch entry over `any` within that source; only one source winner overall | [internal: external-sources]; repeated `(name,arch)` rejected | `PREC-09` |
| `Usage` excludes `Install`/`Upgrade` on a repo | Repo skipped for automatic resolution/upgrade; explicit `repo/pkg` target temporarily permits install under pacman semantics | [1][6][10][11] | `PREC-05` |
| `SigLevel` required but DB unsigned/invalid | DB invalid; pacman sync/transaction path fails validation; pscku blocks rather than falling through | [14][6][7][10][24] | `PREC-10` |
| `SigLevel` optional and DB unsigned | Valid under policy; record `unsigned_optional` verification state; never label it signature-verified | [1][14][24] | `PREC-10` |
| `IgnorePkg`/`IgnoreGroup` match during sysupgrade/replacement | Upgrade/replacement skipped with diagnostic | [1][10][13][16][20] | `PREC-11` |
| Ignored package explicitly targeted for install | pacman prompts (“Install anyway?”; `yesno` default yes; `--print`/`--noconfirm` use default/preset); pscku should require explicit user opt-in and not auto-accept silently | [8][10][11][20] | `PREC-11` |
| Ignored package needed as dependency | Dependency resolver with prompt disabled logs/skips ignored candidate and may report unresolved/ignored; no auto-install | [10][11] | `PREC-11` |
| `HoldPkg` package targeted for removal | Removal prompt defaults No; non-interactive default refuses; does not affect selection/upgrades | [1][7][9] | `PREC-12` |
| Duplicate package name inside one repository | Integrity error; reject repository/record; never tie-break by version | [14][19][27] | `PREC-13` |
| Conflicting package candidates/providers | Dependencies resolve greedily; conflicts checked afterward; no backtracking to another provider/package. Inner conflicts have narrow same-name/provides removal; outer conflicts prompt default No. | [10][internal: dependency-providers] | `PREC-15` |
| Mirror server fails within a repository | Fail over to next server in configured list; keep coherent DB/signature verification; does not change repository precedence | [14][18][28] | `PREC-16` |
| Installed package origin vs newly available source | Do not silently flip origin on upgrade; keep origin or require explicit source change/re-plan | [internal: external-sources, repo-index] | `PREC-17` |
| Catalog/config/installed state changes after plan | Invalidate stale plan; re-resolve from new pinned snapshot | [internal: repo-index] | `PREC-18` |

## 6. Pinning and override mechanisms

Pacman does not have a general per-package version-lock mechanism. Available mechanisms and proposed pscku mapping:

| Mechanism | Behavior | Limits / cautions |
| --- | --- | --- |
| Official repo-qualified target (`repo/pkg`) | Restricts resolution to named repository and temporarily ORs `Install` usage [2][6]. | Only for sync repos; does not pin a version; repo must exist and DB validate. `local/` is not a sync target. |
| Version-constrained target (`pkg>=x`, `pkg=x`, etc.) | Passed as dependency string to `alpm_find_dbs_satisfier`; candidate must satisfy constraint; earlier non-satisfying literal is skipped [2][11]. | Not a downgrade or archive lookup: configured repos typically contain one version per name. Do not use malformed/unsupported constraint syntax; parse strictly per `version-model.md`. |
| `IgnorePkg` / `IgnoreGroup` / CLI `--ignore` / `--ignoregroup` | Holds matching packages/groups out of sysupgrade and replacement; explicit `-S` prompts; dependency resolution skips with warning [1][2][10][11][20]. | Not a hard prohibition; skipping packages risks unsupported partial upgrades [25]. Do not edit pacman.conf automatically. CLI `--ignore` is comma-separated; config values are whitespace-separated/glob patterns [1][2][20]. |
| `HoldPkg` | Removal confirmation with default No [1][9]. | Removal-only; not an upgrade hold and not a source selector. |
| `--needed` | Avoids reinstalling targets whose selected version equals installed version [2][10]. | Does not reorder repositories or ignore versions. |
| Full downgrade mode (`-Suu` / pacman upgrade flag level 2) | Allows sysupgrade to choose a sync candidate older than local [10]. | Explicit advanced mode; can create partial-upgrade/rollback hazards; pscku must not enable by default [25]. |
| Explicit local/remote package file (`pacman -U`) | Installs a specific package archive outside repository selection; used for cache/archive/AUR-built packages [2][20][26]. | Bypasses repo precedence and requires explicit artifact/provenance; still subject to signature policy and dependencies/conflicts. Do not treat as automatic fallback. |
| Downgrade via cache or Arch Linux Archive | Cache retains old versions for `pacman -U`; ALA provides snapshots [26]. | Arch only supports full upgrades; downgrading one package may require dependency downgrades; do not silently mix archive snapshots with current repos [25][26]. |
| `--assume-installed` | Adds virtual provision for dependency checks [2][11]. | Not a source or pin mechanism; do not use to silence missing/conflicting candidates. |
| External source selection / manifest revision | Pscku external-source `id` selects a source; verified manifest revision and origin are recorded; shadowing requires warning [internal: external-sources]. | Never auto-import keys or trust on first use; source validation failure removes candidates. |
| AUR `pkgbase` + commit pin | Approval must pin `pkgbase`, commit SHA, and reviewed file hashes; changes require new diff/review [internal: aur-workflow]. | AUR is unsupported and untrusted build input; `PKGBUILD` execution is never automatic. |

**Proposed pscku pin/origin rules:**

- Distinguish **explicit source selector** (user chooses official repo, external source id, or AUR pkgbase) from **automatic precedence** (configured source order). Explicit selection is recorded in plan and may emit a shadowing warning; it never mutates host config.
- Distinguish **version constraint** (eligibility filter) from **origin pin** (preserve selected source for an installed package). Do not silently change origin during an upgrade; if origin is unavailable/changed, emit a blocking `OriginChange`/`SourceUnavailable` result requiring explicit user choice [internal: external-sources].
- Keep AUR approvals pinned to commit + file hashes; a newer AUR commit is a new candidate requiring review, not an automatic upgrade [internal: aur-workflow].
- For pscku-owned state, store enough provenance to reproduce selection: source class/id/repo, rank/order snapshot, raw package name/version/arch/filename, manifest revision or AUR commit, DB digest/catalog generation, effective signature policy/fingerprint. Do not infer origin from package filename or currently configured source order alone.

## 7. Deterministic candidate-selection contract

### 7.1 Plan context and ordered sources

```text
PlanContext:
  operation: EXPLICIT_TARGET | DEPENDENCY | SYSUPGRADE | SEARCH | REMOVE
  request: { name, constraint?, source_selector? }   # selector may name official repo,
                                                       # external source id, or AUR pkgbase
  target_arch; allowed_architectures[]               # resolved Architecture list
  source_order: class permutation from config         # default official, external, aur
  official_repos[]:                                   # resolved pacman-conf order
    { name, rank, usage_bits, siglevel_effective, db_state(valid|invalid|missing|stale),
      packages_by_name, package_cache_sorted_by_name_bytes }
  external_sources[]:                                 # configured order
    { id, rank, enabled, validation_state, revision, allowed_origins,
      packages[(name, arch)] valid exact/any, conflict/duplicate diagnostics }
  aur: { enabled, fallback_allowed, candidates[(pkgbase, commit, pkgname, version)] }
  installed: { packages_by_name, installed_names }
  ignore_pkg_globs[], ignore_group_globs[], hold_pkg_globs[]
  policy: PACMAN_PARITY | REQUIRE_EXPLICIT
  snapshot_id, config_fingerprint
```

**Flattening rule:**

```text
ordered_sources = []
for class_token in PlanContext.source_order:
    if class_token == "official":
        append each official repo in resolved pacman-conf order
    else if class_token == "external":
        append each enabled external source in configured order
    else if class_token == "aur":
        append AUR slot (build source; special handling below)
```

Each source receives a unique `source_rank` in this flattened list. For a source selector, restrict the ordered list to the selected source (and record the override); for official `repo/pkg`, mirror pacman's temporary `Install` usage bit [6].

### 7.2 Deterministic tie keys

- **Literal package:** eligibility filters first (exact name, constraint satisfied, source usable, `Usage` allowed for operation, signature/DB valid, not excluded, hold/ignore policy). Then first source in `source_rank` order wins. There is no version tie-break. If two candidates share the same `(source_rank, name)` in one source, return integrity error.
- **Exact vs `any`:** within one external manifest source, rank exact target architecture before `any`; repeated `(name, arch)` is invalid. Across pacman repositories, repository order dominates architecture specificity; wrong-arch official candidates block as described in 7.3.
- **Provider prompt/order key:** `(source_rank, raw package-name bytes)` ascending using ASCII/C-locale byte comparison, matching libalpm's `strcmp` sorted cache [11][13][14]. Do not use locale collation, hash-map order, filesystem order, or version.
- **Pacman-parity provider winner:** installed-name short-circuit (a provider whose package name exists in local DB) takes precedence when encountered; otherwise first candidate in scan order; `--print`/`--noconfirm`/no-callback defaults choose prompt index 0 [8][11][internal: dependency-providers].
- **Pscku recommended provider policy:** if no installed short-circuit applies and more than one provider exists after preferred/selected checks, return `Ambiguity` with candidates in the provider key order; never silently pick the highest version. `REQUIRE_EXPLICIT` and `PACMAN_PARITY` intentionally differ for multiple providers [internal: dependency-providers].
- **AUR ambiguity:** if multiple AUR package bases claim the requested `pkgname`, return `Ambiguity` sorted by `(pkgbase_bytes, commit_sha_bytes)` and require explicit selection/review; never auto-build.

### 7.3 Candidate-selection algorithm

```text
select(operation, request, ctx):
    validate_ctx(ctx)                                   # config/snapshot frozen and valid
    if operation needs official sync transaction and any configured official DB is invalid
       or (from_sync and missing):
        return Blocked(DatabaseInvalidOrMissing, offending_repo)   # pacman parity [10][14]
    if request.source_selector:
        restrict_source_list(ctx, selector)              # audit override; official repo OR Install bit
    sources = flatten_literal_sources(ctx, operation)    # usage/trust/enabled filters

    # 1. Literal pass (matches libalpm resolvedep literal loop)
    for src in sources in source_rank order:
        if src is official and not arch_allowed_by_pacman_selection_rule(src):
            # pacman looks up by name before check_arch; do not silently substitute later source
            return Blocked(InvalidArchitecture, candidate) if exact-name-match-satisfies-constraint
        pkg = src.lookup_exact_name(request.name)        # byte-exact, case-sensitive
        if pkg is None: continue
        if not satisfies_constraint(pkg, request.constraint): continue
        if not source_eligibility_ok(src, pkg, ctx, operation): record diagnostic; continue
        if ignored(pkg, ctx, operation):
            decision = hold_policy(operation, pkg, ctx)  # explicit prompt required; sysupgrade skip;
                                                         # dependency skip with warning; never auto-install
            if decision == SKIP: record diagnostic; continue
            # accepted explicit override continues to choose this candidate
        return Chosen(pkg, via=LITERAL, source_rank=src.rank,
                      warnings=version/delta/override diagnostics)

    # 2. Provider pass (only if no literal chosen)
    providers = []
    for src in sources in source_rank order:
        for pkg in src.packages_sorted_by_name_bytes():
            if pkg.name == request.name or pkg.name in ctx.excluded_names: continue
            if not satisfies_provides(pkg, request): continue
            if not source_eligibility_ok(src, pkg, ctx, operation): continue
            if ignored(pkg, ctx, operation):
                if not hold_policy_accepts(pkg): record diagnostic; continue
            cand = ProviderCandidate(pkg, src.rank, raw_name_bytes, installed_name?)
            if ctx.policy == PACMAN_PARITY and cand.installed_name:
                return Chosen(pkg, via=PROVIDES, parity_installed_shortcut=true)
            providers.append(cand)
    if providers empty:
        # Only then consider AUR if explicitly requested or fallback enabled after binary sources
        return try_aur_fallback(request, ctx)
    if len(providers) == 1: return Chosen(providers[0], via=PROVIDES)
    if ctx.policy == REQUIRE_EXPLICIT: return Ambiguity(ordered=providers)
    return Chosen(providers[0], via=PROVIDES, parity_default_index=0,
                  ambiguity=ordered_providers)
```

Operation-specific rules:

- **Explicit target / dependency:** perform literal pass spanning all eligible sources, then provider pass; dependency resolution uses prompt-disabled ignore handling and does not backtrack after a failed chosen provider [10][11].
- **Sysupgrade:** for each installed package (iterate in deterministic name-byte order for output), scan binary sources in effective order:
  1. Check literal replacements in that source (filtered by ignore policy); if any accepted, choose replacement(s) and stop scanning later sources for that local package.
  2. Otherwise look up literal same name in that source. If found, compare raw versions using Arch `vercmp`: newer and not ignored → choose upgrade; equal → no action; older → warn unless explicit downgrade mode, then choose only if downgrade enabled; stop scanning later sources for this local package regardless of outcome.
  3. If neither replacer nor literal exists in this source, continue to next eligible source.
  4. AUR packages are foreign to pacman sync DBs and are not automatically upgraded by `pacman -Syu`; route AUR upgrades through explicit AUR workflow/review. Preserve external origin per Section 6.
- **Search/discovery:** apply `Search` usage/trust filters and return all matching records in deterministic flattened source order, with provenance; never collapse search results to a single "best" version.
- **Remove:** do not perform repository selection; check `HoldPkg` and require explicit confirmation; non-interactive default refuses [9][7].

### 7.4 Conflicts, ambiguity, and no-backtracking

- Resolve dependencies greedily in target order and dependency-array order; if a chosen provider's subtree fails, do not retry another provider; record unresolved dependency [10][11][internal: dependency-providers].
- Check conflicts after dependency resolution. Inner target conflicts attempt narrow same-name/provides removal; otherwise fail. Outer conflicts with installed packages prompt/fail; default is No; `--print` answers conflict/remove prompts No [10][8][internal: dependency-providers].
- Conflicts do **not** trigger repository re-selection or provider backtracking. If an earlier-precedence candidate conflicts while a lower-precedence alternative would work, pscku should report the conflict and required explicit change, not silently switch source/provider.
- For pscku planning, prefer `REQUIRE_EXPLICIT` ambiguity for provider choices unless the caller explicitly requests `PACMAN_PARITY` for preview explanation. Actual installation should be executed through pacman with explicit user-approved targets, not by silently translating a different solver result into pacman flags [internal: pacman-backend, dependency-providers].

### 7.5 Reproducible plan output and revalidation

A plan record should include at least:

```text
PlanSelection:
  target_name, constraint_applied
  chosen: source_class, source_id_or_repo, source_rank, package_name, raw_version,
          arch, filename, verification_state, manifest_revision_or_aur_commit
  via: LITERAL | PROVIDES
  selection_reason: POLICY_ORDER | EXPLICIT_SELECTOR | PARITY_INSTALLED_SHORTCUT |
                    AUR_FALLBACK | EXPLICIT_AUR | ...
  warnings[]: lower/higher versions skipped, source shadowing, ignored/pinned hold,
              mirror/refresh caution, unsigned-optional policy
  blocked_reason?: INVALID_ARCH | DB_INVALID | DB_MISSING | CONFLICT | AMBIGUOUS |
                   ORIGIN_CHANGE | SOURCE_UNAVAILABLE | AUR_REVIEW_REQUIRED
  snapshot_id, config_fingerprint, sources_order_snapshot, installed_snapshot_id
```

Before execution, compare the pinned snapshot/config/installed-set state with current state; if changed, discard and re-resolve. Never reuse a selection by name alone across catalog generations. For pacman-executed official targets, preserve repository-qualified targeting when the planned repo is not the unqualified winner (for example `repo/pkg`), and surface any difference between pscku planning policy and pacman's own resolution [internal: pacman-backend].

## 8. Security and UX implications

### 8.1 Security

- **Source shadowing / dependency confusion:** an untrusted external source or AUR package with the same name as an official package can redirect installs/supply chain if precedence is reordered. Default official-first, explicit warning naming package/versions/source, origin recording, no automatic AUR substitution, and review gate are mandatory [internal: external-sources, aur-workflow][22][23].
- **Signature policy is non-negotiable:** never weaken `SigLevel`, `LocalFileSigLevel`, or `RemoteFileSigLevel`; never use `Never`/`TrustAll` as a convenience; do not retry an unsigned artifact until accepted. Verify DB and package signatures/checksums; treat metadata strings as untrusted even after DB signature validation [1][14][24][internal: signatures, repo-index].
- **Fail closed:** invalid external manifest/source contributes no candidates; invalid/missing official DB blocks pacman sync transactions; stale snapshots are read-only diagnostics, not fresh mutation inputs [10][14][internal: repo-index, external-sources].
- **Mirror coherence:** use one mirror snapshot for all repositories in a refresh/transaction; failover must not mix generations or downgrade verification; custom HTTP mirrors are explicit trust decisions [18][28][internal: mirrors].
- **No local-user trust bypass:** same-UID processes can alter user state; administrator policy belongs in root-owned system config; pscku never makes local `pacman.conf`/mirrorlist writes implicitly [internal: config-format, pacman-backend].

### 8.2 UX

- **Explain surprising wins:** when a higher-priority repository has a lower version than a later source, show both and state "repository priority wins"; when a constraint caused an earlier repo to be skipped, state why. When a higher-version source was skipped, name it.
- **Make overrides loud:** repo-qualified targets, external shadowing, AUR requests, held/ignored explicit installs, downgrade mode, and origin changes should be visible in the plan/preview and require explicit opt-in where policy is otherwise weakened.
- **No silent fallback:** do not silently fall back from official to external to AUR, from a valid source to an invalid/stale source, or from a conflict/ambiguous plan to another provider. Return structured blocker/ambiguity with candidate list and next actions.
- **Protect partial upgrades:** warn on holds (`IgnorePkg`/`IgnoreGroup`) and mixed testing/unofficial repositories; recommend full `-Syu` workflows; never run implicit `-Sy package` refreshes [25][internal: pacman-backend]. Pinning should be presented as a deliberate maintenance choice, not a default.
- **Show provenance and verification:** distinguish signed-verified, unsigned-optional, unverified/unknown, stale, and external-manifest-verified states; show manifest revision or AUR commit for non-official packages.

## 9. Fixture-based conflict/tie-break test cases

These are proposed pure planner/fixture tests for a future implementation. They must not invoke real pacman transactions, network mirrors, AUR, or the host package database. Fixtures should be small JSON/YAML-like synthetic catalogs (or checked-in Go test tables) with explicit source records; tests assert the structured plan result and warnings.

### 9.1 Suggested fixture notation

A proposed fixture document (`pscku.test.precedence.v1`) can be represented as:

```json
{
  "schema": "pscku.test.precedence.v1",
  "config": {
    "sources_order": ["official", "external", "aur"],
    "architecture": ["x86_64"],
    "ignore_pkg": ["foo-hold*"],
    "ignore_group": ["legacy-*"],
    "hold_pkg": ["core-*"],
    "official_repos": [
      {"name": "core", "rank": 0, "usage": ["All"], "db": "valid"},
      {"name": "extra", "rank": 1, "usage": ["All"], "db": "valid"}
    ],
    "external_sources": [
      {"id": "ext-a", "rank": 0, "enabled": true, "valid": true, "revision": 7},
      {"id": "ext-b", "rank": 1, "enabled": true, "valid": true, "revision": 3}
    ]
  },
  "packages": [
    {"source": "official:core", "name": "foo", "version": "1.0-1", "arch": "x86_64"},
    {"source": "official:extra", "name": "foo", "version": "2.0-1", "arch": "x86_64"},
    {"source": "external:ext-a", "name": "foo", "version": "3.0-1", "arch": "x86_64"},
    {"source": "aur", "pkgbase": "foo-git", "pkgname": "foo", "version": "4.0-1", "commit": "aaaa"}
  ]
}
```

Each test case overrides parts of this fixture (packages, source order, installed set, operation/request) and asserts the outcome below.

### 9.2 Conflict and tie-break test matrix

| ID | Fixture / request | Expected result and assertions |
| --- | --- | --- |
| `PREC-01` | `official:core` `foo=1.0-1`, `official:extra` `foo=2.0-1`, request `foo` (unqualified, `Install` usage all) | `Chosen(core/foo=1.0-1)`; later higher version is a diagnostic, not selected. No version sorting. |
| `PREC-02` | Same fixture, request `foo>=2` | `core` candidate fails literal constraint; `Chosen(extra/foo=2.0-1)`. This is eligibility, not general version shopping. |
| `PREC-03` | Installed `foo=0.9-1`; `core` `foo=1.0-1`; `extra` `foo=2.0-1`; sysupgrade | Upgrade chosen from `core` only (`1.0`); `extra` 2.0 not consulted. Variant local `foo=1.5-1`, `core` `foo=1.0-1`, `extra` `foo=2.0-1`: no upgrade; `core` short-circuits later repo. |
| `PREC-04` | Installed `old=1.0-1`; `core` contains `new=2.0-1` with `replaces=old`; `extra` contains `old=2.0-1`; sysupgrade | `core` replacer accepted and stops scan; `extra` literal ignored for that local package. Variant `core` literal `old=1.5-1` and `extra` replacer: `core` literal wins and stops scan. |
| `PREC-05` | `core` `Usage=All` `foo=1.0-1`; `testing` `Usage=Search` `foo=2.0-1`; request unqualified `foo` for install; then explicit `testing/foo` | Unqualified install/dependency selects `core`; `testing` excluded because `Install`/`Upgrade` missing. Explicit `testing/foo` selects `testing` via pacman-style temporary `Install` override and records selector override warning. Search may list both under `Search`. |
| `PREC-06` | `core` `foo=1.0-1`; `ext-a` `foo=2.0-1`; default order | Unqualified install selects official `core/foo=1.0-1`. With `sources_order=["external","official","aur"]` or explicit `ext-a` selector: selects `ext-a/foo=2.0-1`, emits shadowing warning naming both versions and source, records origin `external:ext-a`. |
| `PREC-07` | `ext-a` `foo=1.0-1`, `ext-b` `foo=2.0-1`; no official `foo`; `ext-a` valid/invalid variants | Valid sources: `ext-a` wins regardless of lower version. `ext-a` invalid/disabled: contributes no candidates; `ext-b` selected with diagnostic. All external invalid: no candidate; fail closed if required by operation. |
| `PREC-08` | No binary `foo`; AUR `foo-git` provides `foo`; vs official `foo` present; explicit AUR request variant | No binary: AUR candidate only as `AUR_BUILD` with review-required, pkgbase/commit pinned; not auto-installed. Official present: unqualified request chooses official, never silently substitutes AUR. Explicit AUR request: AUR candidate surfaced with review gate/override warning even if official exists. |
| `PREC-09` | `core` `foo=1.0-1 arch=aarch64`; `extra` `foo=2.0-1 arch=x86_64`; target `x86_64`; variant `core` `foo any`; external manifest exact `x86_64` + `any` | Official parity: `core` exact-name candidate selected first then `Blocked(INVALID_ARCH)` (does not silently choose `extra`). `any` variant: `core` allowed and chosen by repo order. External manifest within one source: exact `x86_64` preferred over `any`; repeated `(name,arch)` invalid. |
| `PREC-10` | `core` `foo=1.0-1`, DB signature missing/invalid under `SigLevel=Required`; `extra` `foo=2.0-1` valid; variants `SigLevel=Optional DatabaseOptional` unsigned | Required: `Blocked(DB_INVALID_SIGNATURE)`/database not valid; pacman parity `check_syncdbs`/prepare rejects; no fallback to `extra`. Optional: unsigned DB accepted with `unsigned_optional` verification state; invalid signature still fails. |
| `PREC-11` | `IgnorePkg=foo-hold*` or `IgnoreGroup=legacy-*` matches `foo-hold=1.0-1`; installed older; repo has newer; test sysupgrade, explicit target, dependency | Sysupgrade: skipped/held with diagnostic, no upgrade. Explicit target: requires explicit confirmation/opt-in; still possible after confirmation; not auto-accepted silently. Dependency: ignored candidate skipped with warning; unresolved/ignored result if no alternative. |
| `PREC-12` | `HoldPkg=core-*`; installed/selected `core-foo=1.0-1`; request remove | Removal requires affirmative confirmation; default/`--noconfirm` refuses; repository selection/upgrade fixtures unaffected. |
| `PREC-13` | Single `core` snapshot contains entries `foo=1.0-1` and `foo=2.0-1` | Repository/record rejected as `InvalidMetadata`/integrity error; no version tie-break and no selection. Same rule for duplicate `(name,arch)` in one external manifest. |
| `PREC-14` | `core` `a-prov=1.0-1` provides `virt=1`; `extra` `b-prov=1.0-1` provides `virt=1`; request `virt`; variants installed `b-prov`; literal `foo` in `extra` plus provider `a-prov` in `core` | `PACMAN_PARITY`: core `a-prov` first; installed-name variant chooses `b-prov` early. `REQUIRE_EXPLICIT`: `Ambiguity` ordered `(core,a-prov)` then `(extra,b-prov)`, never version-sorted. Literal `extra/foo` beats `core/a-prov` provider because literal pass spans all sources first. |
| `PREC-15` | App depends on `virt`; `core` provider `p1` provides `virt` and conflicts with installed `x`; `extra` provider `p2` provides `virt` compatible | `PACMAN_PARITY`: selects `p1` first, dependency resolution succeeds, conflict phase fails/prompts remove `x` default No; no backtrack to `p2`. `REQUIRE_EXPLICIT`: returns provider ambiguity before conflict; explicit selection of `p2` is a new plan. |
| `PREC-16` | Config `Architecture=auto` (or `x86_64 aarch64`), `[core] Include` mirrorlist with `Server=https://m/$repo/os/$arch`, multiple servers; variant no `Architecture` with `$arch` | `$repo=core`, `$arch` = resolved `uname -m` / first listed architecture; server list order preserved; `CacheServer` separate and not used for DB files. Missing `Architecture` with `$arch` → config error. Mirror failover fixture changes server served, not repository winner. |
| `PREC-17` | Installed `foo=1.0-1` origin `external:ext-a`; official later offers `foo=1.1-1`; variant AUR approved commit `A` becomes commit `B` | Unqualified upgrade must not silently flip origin; result is keep origin or explicit `ORIGIN_CHANGE`/override requiring user choice. AUR new commit is new candidate `AUR_REVIEW_REQUIRED`; no automatic build/install. |
| `PREC-18` | Plan built against snapshot `G1` with source order/version fixture; before execution catalog changes to `G2` or external manifest list is shuffled | Plan marked stale/replan required; no execution using old selection. Shuffling external manifest package order produces identical chosen result and deterministic diagnostics order. |

### 9.3 Test harness requirements

- Use only checked-in synthetic fixtures/fake catalogs and an in-memory installed DB; no host pacman, network, root, or real package archives.
- Assert the full structured outcome (`Chosen`/`Ambiguity`/`Blocked`/`Missing`), source rank/provenance, raw version, warnings, verification state, and snapshot identifiers; do not assert only a package name.
- Include shuffled input-order permutations for external manifests, hash-map iteration order, and locale changes to prove determinism. Version comparison tests should reuse `docs/research/version-model.md` vectors; provider-order tests should reuse `docs/research/dependency-providers.md` fixtures.
- If adding optional differential tests, run them only in a disposable Arch container/VM and never as default tests on the host [internal: pacman-backend, test-strategy].

## 10. Open decisions, limitations, and alignment notes

1. **AUR-before-binary `sources.order`:** `config-format.md` permits any permutation of `official`/`external`/`aur`, while `external-sources.md` says AUR is a fallback or explicit request. This document recommends treating AUR ahead of a binary class as an explicit shadowing override requiring a loud warning and the mandatory review gate; decide whether config validation should additionally reject/warn at load time so the behavior is consistent across docs.
2. **Official architecture parity:** pacman selects by name before architecture validation, so a wrong-arch candidate in an earlier repo blocks a later valid one at prepare time. pscku should not silently filter and choose the later repo for mutation plans; decide whether planner API returns `Blocked(INVALID_ARCH)` or a candidate plus validation error (both preserve no-silent-fallback).
3. **Duplicate repository sections:** v7.1.0 `setup_libalpm` does not propagate `register_repo` failure [5], while `alpm_register_syncdb` rejects duplicates [12]. pscku should report duplicate declarations as configuration diagnostics; do not depend on pacman's logging/registration quirk.
4. **External failure granularity:** official DB validity is all-or-nothing for pacman sync transactions [10][14], while external sources are independently validated and invalid ones contribute no candidates [internal: external-sources]. Keep this distinction explicit in diagnostics; a failed enabled external source that could have supplied the target must still block or produce an unambiguous failure rather than silently choosing a weaker alternative.
5. **Same-name package content drift:** two repositories can publish the same name/version with different contents. Repository order still selects the first; record repository identity, DB digest/generation, and package digest/signature provenance; never compare only `name+version` for reproducibility.
6. **Pinning UX:** pacman has no native per-package version pin; holds (`IgnorePkg`/`IgnoreGroup`) and repo-qualified/constraint targets are the building blocks. Exact pscku CLI syntax and durable hold configuration remain owned by `cli-ux.md`/`config-format.md`; this document specifies only semantics and guardrails.
7. **AUR and external adapter integration:** AUR metadata and external manifest validation are separate contracts (`aur-workflow.md`, `external-sources.md`); this document defines precedence and selection interactions, not their parsers or fetch/git mechanics. Exact AUR ambiguity tie key/selector syntax is proposed here and should be reconciled with those contracts.
8. **At the 2026-12-20 research baseline the full algorithm had neither code nor tests.** v0.2.0 implements only the narrowed source order/shadowing behavior in the status header; the full algorithm and fixture expectations remain source-derived specifications and no complete fixture harness was run. Local host observations are point-in-time and may drift with pacman/ArchWiki updates; recheck the cited URLs and host version when implementing.

## 11. Sources

All URLs accessed and HTTP-checked on **2026-12-20**. Pacman source references are pinned to tag `v7.1.0` (commit `5683f8477a0afcc6b331766175a83445b2dcfe89`); ArchWiki references include the verified revision (`oldid`). Local man pages were the installed pacman 7.1.0 versions, matching the online 7.1.0 manual pages.

1. Arch Linux manual page, `pacman.conf(5)` (Pacman 7.1.0, 2026-10-24): https://man.archlinux.org/man/pacman.conf.5.en
2. Arch Linux manual page, `pacman(8)` (Pacman 7.1.0): https://man.archlinux.org/man/pacman.8.en
3. Arch Linux manual page, `pacman-conf(8)` (Pacman 7.1.0): https://man.archlinux.org/man/pacman-conf.8.en
4. Arch Linux manual page, `repo-add(8)` (Pacman 7.1.0): https://man.archlinux.org/man/repo-add.8.en
5. Pacman v7.1.0 source, `src/pacman/conf.c`: https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/src/pacman/conf.c (config parsing, `Include`, options, `Architecture`, `Usage`, `SigLevel`, `$repo`/`$arch`, repository registration).
6. Pacman v7.1.0 source, `src/pacman/sync.c`: https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/src/pacman/sync.c (target parsing, repo-qualified targets, `sync_info`, `check_syncdbs` call flow).
7. Pacman v7.1.0 source, `src/pacman/util.c`: https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/src/pacman/util.c (`check_syncdbs`, `yesno`/`noyes`, confirmation defaults).
8. Pacman v7.1.0 source, `src/pacman/callback.c`: https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/src/pacman/callback.c (question callback defaults for ignore/replace/conflict/print).
9. Pacman v7.1.0 source, `src/pacman/remove.c`: https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/src/pacman/remove.c (`HoldPkg` matching and `noyes` prompt).
10. Pacman v7.1.0 source, `lib/libalpm/sync.c`: https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/sync.c (`alpm_sync_get_new_version`, `check_literal`, `check_replacers`, `alpm_sync_sysupgrade`, ignore handling, `_alpm_sync_prepare` DB validity/conflict/dependency flow).
11. Pacman v7.1.0 source, `lib/libalpm/deps.c`: https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/deps.c (`resolvedep`, literal/provider scans, `alpm_find_dbs_satisfier`, `_alpm_resolvedeps`, matching predicates).
12. Pacman v7.1.0 source, `lib/libalpm/db.c`: https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/db.c (`alpm_register_syncdb` uniqueness/`local` reservation, DB usage/search, validation accessors).
13. Pacman v7.1.0 source, `lib/libalpm/package.c`: https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/package.c (`alpm_pkg_should_ignore`, `_alpm_pkg_cmp`, package/version helpers).
14. Pacman v7.1.0 source, `lib/libalpm/be_sync.c`: https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/be_sync.c (`sync_db_validate`, `load_pkg_for_entry`, cache sorting, DB signature and parsing behavior).
15. Pacman v7.1.0 source, `lib/libalpm/trans.c`: https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/trans.c (`check_arch`, architecture validation at transaction preparation).
16. Pacman v7.1.0 source, `lib/libalpm/util.c`: https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/util.c (`_alpm_fnmatch` shell-glob wrapper used by ignore handling).
17. Pacman v7.1.0 source, `lib/libalpm/alpm.h`: https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/alpm.h (`alpm_db_usage_t`, `alpm_siglevel_t`, question/error types).
18. Pacman v7.1.0 source, `lib/libalpm/dload.c`: https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/dload.c (cache/server ordering, failover/retry, payload server list).
19. Pacman v7.1.0 source, `lib/libalpm/pkghash.c`: https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/pkghash.c (name-keyed package hash behavior).
20. ArchWiki, "Pacman", revision `oldid=892327` (last edited 2026-12-18): https://wiki.archlinux.org/title/Pacman?oldid=892327 (repository precedence, repo-qualified targets, provider sorting, ignore/hold guidance, local package installation).
21. ArchWiki, "Official repositories", revision `oldid=887600` (last edited 2026-10-12): https://wiki.archlinux.org/title/Official_repositories?oldid=887600 (official repository roles, testing-repository ordering warnings, staging warning).
22. ArchWiki, "Unofficial user repositories", revision `oldid=892367` (last edited 2026-12-19): https://wiki.archlinux.org/title/Unofficial_user_repositories?oldid=892367 (unofficial repo trust warning, `$arch` handling, signing/key guidance).
23. ArchWiki, "Arch User Repository", revision `oldid=892324` (last edited 2026-12-18): https://wiki.archlinux.org/title/Arch_User_Repository?oldid=892324 (AUR `PKGBUILD`/build/install workflow, untrusted status, review and update responsibility).
24. ArchWiki, "Pacman/Package signing", revision `oldid=891693` (last edited 2026-12-03): https://wiki.archlinux.org/title/Pacman/Package_signing?oldid=891693 (`SigLevel` defaults/override, `TrustAll` warning, keyring/signature troubleshooting).
25. ArchWiki, "System maintenance", revision `oldid=890549` (last edited 2026-11-14): https://wiki.archlinux.org/title/System_maintenance?oldid=890549 (partial upgrades unsupported, `IgnorePkg`/`IgnoreGroup` caution, if `-Syu` fails complete upgrade before other operations).
26. ArchWiki, "Downgrading packages", revision `oldid=887421` (last edited 2026-10-09): https://wiki.archlinux.org/title/Downgrading_packages?oldid=887421 (`pacman -U` cache/archive downgrades, dependency/rollback cautions, `IgnorePkg` after downgrade).
27. ArchWiki, "Pacman/Tips and tricks", revision `oldid=891148` (last edited 2026-11-22): https://wiki.archlinux.org/title/Pacman/Tips_and_tricks?oldid=891148 (custom local repository, `repo-add` input order/locale warning, multi-architecture directory layout).
28. ArchWiki, "Mirrors", revision `oldid=890690` (last edited 2026-11-16): https://wiki.archlinux.org/title/Mirrors?oldid=890690 (mirror consistency and repository refresh behavior).
