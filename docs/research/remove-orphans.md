# Orphan detection and removal semantics for pscku

**Status:** Research complete (decision-ready), historically retained below. **v0.5.0 implementation status:** v0.5.0 implements the narrowed unprivileged `remove --orphans` surface with `--include-foreign`, `--include-optional`, and `--keep` (per-invocation only) per the normative v0.5 design documents — [`../design/orphans-cli-v0.5.md`](../design/orphans-cli-v0.5.md), [`../design/orphans-architecture-v0.5.md`](../design/orphans-architecture-v0.5.md), [`../design/orphans-test-v0.5.md`](../design/orphans-test-v0.5.md) — and the authoritative [`../design/orphans-audit-resolutions-v0.5.md`](../design/orphans-audit-resolutions-v0.5.md) appendix, with the fixed helper and v0.4 logging schema unchanged; the research proposals below remain the historical baseline and are not implemented where they conflict (for example `--recursive`, `--no-save`/`--nosave`, `pacman -D`/`%REASON%` rewrites, automatic sync refresh, live transaction verification, durable requested/keep state, direct local `<DBPath>/local/<name>-<version>/desc` parsing, and alternate-root orphan execution); see [`../usage.md`](../usage.md), [`../design/orphans-cli-v0.5.md`](../design/orphans-cli-v0.5.md), [`../design/orphans-architecture-v0.5.md`](../design/orphans-architecture-v0.5.md), [`../design/orphans-test-v0.5.md`](../design/orphans-test-v0.5.md), [`../design/orphans-audit-resolutions-v0.5.md`](../design/orphans-audit-resolutions-v0.5.md), and [`../../CHANGELOG.md`](../../CHANGELOG.md).
**Scope:** Pacman/libalpm orphan detection and removal semantics on Arch Linux: install reasons in the local database, `pacman -Qdt`/`-Qdtt`/`-Qe`/`-Qm`, reverse-dependency traversal through `depends` and `provides`, `-Rs`/`-Rns` behavior, `HoldPkg`, config/backup file handling, and `--print` dry-run previews. Proposes a deterministic pscku algorithm, safety invariants, and fixture acceptance cases.
**Date verified:** 2026-12-20
**Method:** Read-only inspection only. No packages were installed, removed, or upgraded; no pacman transaction/preview transaction was run; no configuration or host files were changed; no repository code was edited except creating this document.

## 1. Summary and recommendations

### Verified pacman behavior (v7.1.0)

- **Install reason is stored per installed package in `%REASON%` inside `<DBPath>/local/<name>-<version>/desc`.** `0` means explicitly installed and `1` means installed as a dependency; an unrecognized value is read as `ALPM_PKG_REASON_UNKNOWN` [8][19]. In current pacman, the writer emits `%REASON%` only when the reason is non-zero, so **explicit packages normally have no `%REASON%` key at all** [8]. On the verified host, all 231 `-Qe` packages had no `%REASON%`, and all 1,019 `-Qd` packages had `%REASON%` = `1`.
- **Reinstall/upgrade preserves the existing install reason by default.** A sync target is initially given explicit reason, pulled dependencies are given dependency reason, and upgrade/reinstall copies the old package's reason; only `--asdeps`/`--asexplicit` (or `pacman -D --asdeps/--asexplicit`) overrides it [4][13][14]. Thus a package the user requests again can remain `%REASON%=1` if it was previously installed as a dependency; `-Qe` alone is not a complete record of every user request.
- **`pacman -Qdt` is a direct reverse-dependency filter, not a graph closure.** It selects packages with reason `dependency` whose names/provides satisfy no installed package's `depends` **and** no installed package's `optdepends` [1][9][10]. `-Qdtt` ignores optional references and selects dependency packages not required by any installed package's `depends` [1][9]. `-Qe` filters explicit reason; `-Qn` is the inverse of `-Qm`, which filters packages not present by literal name in any configured sync database [1][9].
- **Reverse-dependency matching is provider-aware and version-aware.** Pacman checks a candidate package against another package's dependency using literal name/version or matching `provides` entries [10][12][22]. Multiple installed satisfiers all count as required; libalpm's orphan query does not choose one provider. `replaces`, `conflicts`, `makedepends`, and `checkdepends` are not runtime dependency edges for orphan detection [22].
- **Self-contained dependency cycles are not detected by `-Qdt`.** Every member is “required” by another member, so each has non-empty `requiredby`; upstream has a cycle-removal fixture for `-Rs`, and ArchWiki notes circular dependencies among cases not found by the simple orphan recipe [5][20].
- **`-Rs` removes unneeded dependencies of targets recursively** only when they have reason `dependency` and are not required by a kept package's `depends`; satisfying a kept package's `optdepends` does not protect them in libalpm's removal check. **`-ss` also removes explicitly installed dependencies.** `-n`/`--nosave` only controls backup-file handling; it does not change dependency traversal. `-Rns` is `-R` + recursive + no-save [1][11][12][20].
- **Optional dependencies do not block removal.** Pacman's removal checks use `depends`, not `optdepends`; a removed optional dependency merely produces an optional-requirement notification [11][20]. ArchWiki explicitly warns that `pacman -Qdtq | pacman -Rns -` can remove packages that are optional dependencies of packages not being removed [5].
- **Backup files are handled separately from package removal.** Modified files listed in `%BACKUP%` are renamed to `.pacsave` by default (with existing `.pacsave.N` files shifted); unchanged backup files and non-backup files are deleted without `.pacsave`. `-n`/`--nosave` deletes even modified backup files instead of saving them [1][3][8][11]. `.pacnew` behavior belongs to install/upgrade, not removal [1].
- **`--print` is a target preview, not a simulation.** `-p`/`--print` sets noninteractive/no-lock/no-conflict behavior, runs transaction preparation, prints selected targets, and does not download, run hooks/scriptlets, write files, or commit [1][16][17]. It cannot show `.pacsave` effects, file permission failures, or post-removal state. `--print` forces `noconfirm`, and `-n` with `-p` is rejected in 7.1.0 [16].
- **`HoldPkg` is enforced by the pacman front end after transaction preparation and before the `--print` branch.** Patterns are matched with `fnmatch` against package names; a matching target prompts “Do you want to continue?” with default **No**, so `--noconfirm`/`--print` refuse rather than override it [2][15][17][18]. The check sees the prepared removal list, including dependencies pulled into the transaction [15].

### pscku recommendations (not claims about pacman)

1. **Use a protected-root closure, not only the direct `-Qdt` list.** Start from all explicitly installed packages, `HoldPkg` matches, pscku “requested/keep” packages, and (by conservative default) foreign packages; add all packages referenced by an installed package's `optdepends` as protected roots unless the user explicitly opts into optional-orphan removal. Traverse required dependency edges through both literal matches and valid `provides`; all installed satisfiers are kept.
2. **Default to keeping foreign packages and optional references.** Foreign does not mean AUR: it includes manual installs, custom/removed repositories, and local builds [1][4]. Never auto-label every `-Qm` package as AUR. Offer foreign/optional cleanup only as explicit opt-ins with separate preview sections and warnings.
3. **Never auto-remove explicit, unknown-reason, requested/kept, or held packages.** Treat corrupt/unreadable local DB metadata or unresolved configuration as fail-closed for automatic removal. Do not silently change `%REASON%` to protect a package; if a user wants to keep a package permanently, offer an explicit `pacman -D --asexplicit` action with its pacman-wide effect explained [5].
4. **Plan and pass an exact target list to `pacman -R`; do not rely on `-Rs`/`-Rns` expansion at execution time.** The planner computes the complete dependency closure; execution passes that exact list without `-s`, after taking a fresh snapshot and refusing stale plans. Pacman's prepare/commit remains authoritative and will fail safely if a remaining package needs a target. Never use `-Rc`, `-Rdd`, `-Rss`, `--nodeps`, `--dbonly`, `--noscriptlet`, or automatic `--noconfirm` as defaults [1][2][23][24].
5. **Preserve backup files by default.** Use ordinary `-R` semantics; require an explicit, clearly labeled `--nosave` opt-in for `-Rn`/`-Rns`. Preview must state that modified backup files may become `.pacsave`, or will be deleted without backup under `--nosave`; it must not claim exact file-level outcomes it did not verify.
6. **Present dry-run previews as advisory and revalidate on execution.** Show protected/kept reasons, orphan seeds versus cascade packages, optional/foreign exclusions, cycles, provider edges, HoldPkg blocks, and backup risk. Do not trigger a sync refresh to classify orphans; use the current local and sync databases, and fail closed if foreign status cannot be determined.

## 2. Evidence baseline and method

### 2.1 Verified host and read-only probes

Local host: Arch Linux rolling system; `pacman --version` reported `Pacman v7.1.0 - libalpm v16.0.1`; package metadata reported `pacman 7.1.0.r9.g54d9411-4`, and `pacman-conf` reported v1.0.0 [1][23]. `pacman-conf` resolved `DBPath = /var/lib/pacman/`, two configured repositories, and `HoldPkg` values `pacman` and `glibc`; these values were read only and are not assumed for other hosts [2].

Read-only probes performed on 2026-12-20:

- `pacman -Qeq | wc -l` = 231; `pacman -Qdq | wc -l` = 1,019.
- Local database `desc` files: 231 omitted `%REASON%`, 1,019 had `%REASON%` = `1`, none had `0`, none had another value.
- `pacman -Qdtq` = 20 packages; `pacman -Qdttq` = 22 packages (two additional optional-only references).
- `pacman -Qmq` = 42 packages: 28 `-Qem` and 14 `-Qdm`; 13 of the 20 `-Qdt` packages were also `-Qm`.
- `-Qdtq` exited 0 because matches existed. The source, not a live empty-result test, establishes that no matching package makes `pacman_query()` return 1 [9].
- No `pacman -Sy`, no `-Q` operation with side effects, no `-R`/`-S` preview, and no package transaction was run.

These aggregates confirm three edge cases important to pscku: explicit reason is normally represented by an omitted key; foreign dependency packages can appear as `-Qdt` orphans; and `-Qdtt` can be a strict superset of `-Qdt` when optional references exist.

### 2.2 Upstream source baseline and drift check

Primary source inspected at the pacman `v7.1.0` tag, commit `5683f8477a0afcc6b331766175a83445b2dcfe89` [7], with the host package based on the same 7.1.0 series (`7.1.0.r9.g54d9411-4`). Files inspected include `lib/libalpm/be_local.c`, `remove.c`, `deps.c`, `package.c`, `sync.c`, `add.c`, `alpm.h`; `src/pacman/query.c`, `remove.c`, `pacman.c`, `callback.c`, `util.c`; and the upstream `test/pacman/tests/` fixtures cited below [8]–[20].

Upstream `master` was also checked on 2026-12-20 at commit `2662c21aca7db39fcb3e4d33f96c6acd3aea18e2` (2026-12-13) [21]. The file-level comparison showed:

- Byte-identical at `v7.1.0` and `master`: `lib/libalpm/deps.c`, `lib/libalpm/remove.c`, `src/pacman/query.c`, `src/pacman/remove.c`, `src/pacman/callback.c`, `doc/pacman.conf.5.asciidoc`.
- Other differences in inspected files did not change removal/orphan semantics: MD5 fields/output removal (`be_local.c`, `package.c`, `alpm.h`, `pacman.8.asciidoc`, `src/pacman/util.c`), added sandbox-disable option/API entries (`src/pacman/pacman.c`, `alpm.h`), and a `SOURCE_DATE_EPOCH`-based install timestamp in `lib/libalpm/add.c`. No orphan, install-reason, reverse-dependency, HoldPkg, backup-removal, or print-removal semantics changed in the inspected files.

Canonical GitLab browser URLs are listed in Section 7; all returned HTTP 200 on 2026-12-20 when checked with a descriptive client user agent (some batch probes were temporarily rate-limited with HTTP 429 and succeeded on retry). Source text was read through the public GitLab API at the cited tag/commit.

## 3. Verified pacman behavior (v7.1.0)

### 3.1 Local database format and install reasons

The local database lives under the resolved `DBPath` (default `/var/lib/pacman/`) in `local/<pkgname>-<pkgversion>/desc` and `files` [1][2][8]. Do not hardcode the default path; `pacman.conf` can change `DBPath`, and `RootDir`/`--sysroot` handling affects default paths [2][23].

`desc` is a sequence of `%KEY%` lines followed by one value line or list lines and blank separators. Relevant fields read by `local_db_read()` include `%NAME%`, `%VERSION%`, `%REASON%`, `%REPLACES%`, `%DEPENDS%`, `%OPTDEPENDS%`, `%CONFLICTS%`, and `%PROVIDES%` [8]. The local DB writer writes `%REASON%` only when `info->reason` is non-zero [8].

| `%REASON%` state | libalpm value | Meaning | Writer behavior |
|---|---|---|---|
| Missing | `ALPM_PKG_REASON_EXPLICIT` (0, zero-initialized) | Explicitly installed/requested in pacman's model | Normal state for explicit packages |
| `0` | `ALPM_PKG_REASON_EXPLICIT` | Explicit | Accepted by reader but omitted by current writer |
| `1` | `ALPM_PKG_REASON_DEPEND` | Installed as a dependency | Written |
| Other value | `ALPM_PKG_REASON_UNKNOWN` (2) after error log | Unrecognized/corrupt | Should be treated as unknown/protected by pscku |

[8][19]

Reason mutation and preservation:

- `pacman -D --asdeps <pkg>` and `--asexplicit <pkg>` change an installed package's reason via `alpm_pkg_set_reason()`, which rewrites the local `desc` [1][8][19].
- `pacman -S --asdeps` / `--asexplicit` and `-U --asdeps` / `--asexplicit` force the reason in a transaction; otherwise a newly installed sync target defaults to explicit, and recursively pulled dependencies are marked dependency [1][13][14].
- **Upgrade/reinstall preserves the existing package's reason by default.** `commit_single_pkg()` copies `alpm_pkg_get_reason(oldpkg)` for upgrades and reinstalls; `--asdeps`/`--asexplicit` override that copy [14]. The ArchWiki documents that reinstalling preserves reason and recommends `pacman -D --asexplicit` when a dependency should stop being treated as an orphan [4][5].
- Replacement via `replaces` preserves an explicit old package's explicit status; an upstream test verifies a dependency reason is copied to a replacement [13][20].

### 3.2 Query filters and orphan definitions

All `-Q` filters operate on the local DB package cache. The cache is sorted with `_alpm_pkg_cmp`, which is `strcmp` on package names (bytewise), giving deterministic package-name ordering regardless of locale [8][10].

| Query | Verified filter definition | Notes |
|---|---|---|
| `-Qe` | Installed reason is `EXPLICIT` | Unknown reason matches neither `-Qe` nor `-Qd` [9]. |
| `-Qd` | Installed reason is `DEPEND` | Combined with `-t` for orphan queries. |
| `-Qm` | Package literal name is not found in any configured sync DB package cache | Checks package name only via `alpm_db_get_pkg(db, pkgname)`, not version, provider relation, or AUR identity [1][9]. Includes manual installs, dropped packages, local builds, custom repos. |
| `-Qn` | Inverse locality of `-Qm`: literal name exists in at least one configured sync DB | Same name/version caveats. |
| `-Qt` | No installed package's `depends` **or** `optdepends` matches the package | Matching uses `_alpm_depcmp`, including literal name/version and `provides` [9][10][12]. |
| `-Qtt` | No installed package's `depends` matches the package; optional references are ignored | `-Qtt` can include packages optionally referenced by another installed package [1][9]. |
| `-Qdt` | Reason is `DEPEND` **and** no installed package requires it via `depends` or optionally requires it via `optdepends` | The “true orphan” list in ArchWiki [1][5][9]. |
| `-Qdtt` | Reason is `DEPEND` **and** no installed package requires it via `depends` | Includes optional-only packages [1][5][9]. |

Implementation detail from `query.c` and `package.c`:

- `is_unrequired(pkg, level)` calls `alpm_pkg_compute_requiredby(pkg)`; if that is empty and `level == 1` (one `-t`), it also calls `alpm_pkg_compute_optionalfor(pkg)`; only if both are empty is it unrequired [9][10].
- `compute_requiredby()` scans every package in the **local database** and matches its `depends` (or `optdepends` for the optional pass) with `_alpm_depcmp(pkg, dep)` [10]. Therefore a package counts as required when it satisfies a dependency literally or through `provides`, with version comparison applied to the literal version or to the provision's declared version [12][22].
- Pacman does **not** inspect `makedepends` or `checkdepends` here; those are build-time fields, not runtime dependency edges. It does not inspect `replaces` or `conflicts` as requirement edges [8][10][22].
- Because `requiredby` scans all installed packages including other unrequired dependency packages, a chain `orphan-A -> depends-B` does not show B in `-Qdt` while A is installed; only A is directly unrequired. A mutual cycle A↔B also keeps both out of `-Qdt`.
- A package may match itself if malformed/self-dependency metadata exists because the scan does not exclude the target package. Such metadata is not created by normal packaging and should be treated conservatively.

`-Qdtq` and similar no-target filtered queries return exit status 1 when no package matches, with no match printed [9]. Do not treat exit 1 as a pacman failure without checking stdout/stderr and the operation context; pscku should normally use its own graph plan rather than relying on an exit code from a shell pipeline.

### 3.3 Removal operations and recursive/cascade semantics

| Operation | Verified behavior | Safety relevance |
|---|---|---|
| `-R <targets>` | Removes named installed packages/groups. Preparation checks whether removal breaks dependencies of remaining installed packages; failure returns an error and no commit occurs [1][11][15]. | Pacman's final dependency check is authoritative. Do not use `-d`/`--nodeps` to bypass it. |
| `-Rs` | After targets are added, `_alpm_remove_prepare()` runs `_alpm_recursedeps(..., include_explicit=false)` before checking dependencies. It recursively adds dependencies of targets that are satisfied by packages with reason `DEPEND`, that are not required by any kept package, and that are reached through `depends` (not `optdepends`) [11][12]. | Removes unneeded dependency chain; keeps explicit dependency packages; does not protect optional dependency packages of kept packages. |
| `-Rss` | Second `-s` sets `ALPM_TRANS_FLAG_RECURSEALL`, allowing explicitly installed packages that are dependencies to be pulled too [1][11][19]. | Dangerous; never enable automatically. |
| `-Rn` | `-n`/`--nosave` sets `ALPM_TRANS_FLAG_NOSAVE`; deletion of modified backup files occurs without `.pacsave` [1][11][16]. | File-retention choice only; not a dependency or orphan policy. |
| `-Rns` | `-R` + recursive dependency removal (`-s`) + no-save (`-n`). Behavior is the combination; no separate “remove all system orphans” mode [1][11]. | Common cleanup recipe destroys modified backup files and can pull optional dependencies into removal. |
| `-Ru` / `--unneeded` | Filters targets to packages not required by any other package; can remove needed targets from the transaction list instead of pulling dependents [1][11]. | Not an orphan detector; group-removal helper. |
| `-Rc` / `--cascade` | Adds packages that depend on targets recursively (reverse direction) to the transaction; can remove many potentially needed packages [1][11][12]. | Never use for automatic orphan cleanup; pscku should require explicit target selection instead. |
| `-d` / `--nodeps` | Skips dependency version checks; twice skips all dependency checks [1]. | Out of normal pscku policy. |

Additional verified details:

- `-Rs` handles dependency cycles among removable packages. Upstream tests cover chains and cycles, including `remove045.py`, `remove050.py`, `remove051.py`, `remove052.py`, `remove-recursive-cycle.py`, and `remove-optdepend-of-installed-package.py` [20].
- `-Rs` only follows the forward dependency direction from targets. Removing a package that another package depends on is blocked by dependency checks unless the dependent package is also targeted, removed by cascade, or checks are bypassed [11][15][20].
- `-Rs` keeps packages needed by any kept package even if those packages have dependency reason; the recursive selector moves packages back to the kept set when required by remaining packages [12].
- Pacman emits an `ALPM_EVENT_OPTDEP_REMOVAL` notification when a package to be removed satisfies a kept package's optional dependency, but that notification does not block removal [11][20]. This is the mechanism behind the ArchWiki warning about `-Rns` removing optional dependencies [5].
- The prepared removal list (`alpm_trans_get_remove()`) is checked against `HoldPkg` after recursive/cascade resolution, so pulled dependencies matching a hold pattern also trigger the hold check [15].

### 3.4 `HoldPkg` protection

`HoldPkg` is a resolved `pacman.conf` option accepting package names and shell-style glob patterns [2]. `pacman_remove()` matches each target package name against each pattern using `fnmatch(pattern, name, 0)` after transaction preparation [15]. If any match occurs, it prints a warning and asks:

```text
HoldPkg was found in target list. Do you want to continue? [y/N]
```

`noyes()` uses preset 0 (No); under `--noconfirm`, the preset is returned without interaction, and an empty answer also returns the preset [18]. Therefore:

- Default interactive answer is No; cancellation/failure exits 1 and leaves packages installed.
- `--noconfirm` does **not** force held packages through; it presets No and the removal fails [15][17][18].
- The warning/prompt occurs before the `if(config->print)` branch in `pacman_remove()`. Because `--print` sets `noconfirm = 1`, a `--print` removal targeting a held package follows the default-No hold check and fails instead of printing targets [15][16].
- Upstream tests verify exact `HoldPkg` refusal and pattern matching (`remove030.py`, `remove031.py`) [20].
- The checked set is the prepared transaction list, so a dependency automatically pulled by `-Rs`/`-Rc` can also trigger hold protection [15].

Do not hardcode Arch's default `HoldPkg = pacman glibc`; resolve the host configuration including `Include` directives. If hold configuration cannot be resolved, automatic removal should fail closed.

### 3.5 Config/backup file handling

Files listed in a package's `backup` array are recorded in the local DB `files` file under `%BACKUP%` as a path and hash separated by a tab (`<path><TAB><hash>`) [3][8]. Removal behavior in `libalpm/remove.c`:

1. Non-backup package-owned files are unlinked. Directories are removed only when empty and not a mountpoint/owned by another remaining package [11].
2. For a backup-listed file, if the current file's hash equals the recorded backup hash (unmodified), pacman deletes it without creating `.pacsave` [11]. Upstream `remove010.py`.
3. If the current file differs from the recorded hash (modified), pacman shifts any existing `<file>.pacsave` to `<file>.pacsave.1` and existing numbered `.pacsave.N` files upward, then renames the current file to `<file>.pacsave` [11]. Upstream `remove011.py`, `remove012.py`.
4. With `-n`/`--nosave`, the modified backup file is simply deleted; no `.pacsave` is created [11]. Upstream `remove020.py`, `remove021.py`.
5. `--print` does not emulate these file operations, and `-n` combined with `-p` is rejected by option validation [16].
6. `.pacnew` creation is an install/upgrade behavior based on comparing original, current, and new file hashes [1]. Removal does not create `.pacnew`; existing `.pacnew`/`.pacsave` files are not package-owned and are outside automatic removal.
7. Files applications create at runtime outside the package file list (including user dotfiles and many state files) are not removed [1][4].

### 3.6 Dry-run/print preview behavior

`-p`/`--print` and `--print-format` apply to `-S`, `-R`, and `-U`, not `-Q` [1]. For removal:

- Print mode sets `config->print`, which forces `noconfirm = 1`, `ALPM_TRANS_FLAG_NOCONFLICTS`, and `ALPM_TRANS_FLAG_NOLOCK`, and reduces logging to errors [16].
- `pacman_remove()` still creates a transaction, adds targets, calls `alpm_trans_prepare()` (including dependency checks, recursive/cascade expansion, and argument validation), performs the HoldPkg check, then prints targets instead of committing [15][16].
- The default print format is `%l` (location); `--print-format '%n %v'` provides stable package name/version fields [1][18]. Format fields not applicable to local remove packages are empty as tested by `remove-print-empty-replacements.py` [20].
- `-Rp` does not commit, download packages, run hooks/scriptlets, delete files, or create `.pacsave`; it does not take the database lock and cannot prove a later transaction succeeds [16][17][24].
- `--print` cannot show file conflicts, permissions, disk effects, `.pacsave` outcomes, hooks/scriptlets, lock contention, or later database changes. It is advisory.
- `-Rnp`/`-Rn --print` is invalid in v7.1.0 because option validation rejects `--nosave` with `--print` [16].
- `-w`/`--downloadonly` is unrelated to removal and is not a dry run [1][23].
- A real removal still asks for confirmation unless `--noconfirm` is explicitly supplied; pscku should not add `--noconfirm` implicitly, especially since HoldPkg's preset is refusal [15][18][23].

## 4. Proposed pscku model and algorithm (recommendations, not pacman claims)

### 4.1 Policy defaults and protected sets

Pacman has only two persistent install reasons and `HoldPkg`; it has no durable “pscku requested” or “foreign keep” bit. pscku should compute protections from explicit inputs and state, and label the origin of every protection.

For a snapshot `L` of installed packages and resolved configuration `C`:

| Protected class | Source | Default automatic orphan policy |
|---|---|---|
| Explicit | `%REASON%` missing or `0`, or `reason == EXPLICIT` | Always protected; never selected automatically. Explicit user removal is a separate target mode. |
| Unknown/unparseable reason | `%REASON%` other value, missing/unreadable `desc`, invalid local metadata | Fail closed: protect and report; block automatic mutation. |
| Requested/keep | pscku durable requested/keep set, user `--keep` inputs, or explicit targets requested by the current plan | Protected roots. Do not infer this set from `-Qe`; reinstall preserves dependency reason [4][14]. |
| Hold | Package names matching resolved `HoldPkg` patterns (POSIX `fnmatch` semantics [15]) | Protected roots for automatic mode. Targeted removal must keep pacman's interactive No-default prompt; never auto-confirm. |
| Foreign | Literal package name absent from configured sync DB package caches (`-Qm` basis [1][9]) | Protected by default, including dependencies reachable from them; require explicit `--include-foreign` opt-in. Do not equate foreign with AUR. |
| Optional-referenced | Package satisfies any installed package's `optdepends` via literal or provides matching [9][10][12] | Protected by default (matches `-Qdt` conservatism [1][5]); require explicit `--include-optional` opt-in. This also prevents a cascade from silently removing an optional dependency of a kept package. |

Definitions of requested:

- A package requested in the current pscku operation should be an explicit target/root, not a dependency edge; if it was previously installed as a dependency, do not assume pacman marked it explicit on reinstall because pacman preserves the old reason [4][14].
- If pscku maintains a user keep/requested manifest, store it in pscku state, not by rewriting pacman's database. Protect it as an additional root. Changing `%REASON%` with `pacman -D --asexplicit` is a separate explicit action because it changes behavior for all pacman operations [1][5].
- Reject or clearly flag any attempt to automatically remove a package in the requested/keep set; an explicit removal of that package requires an explicit override path (and should still respect HoldPkg).

### 4.2 Deterministic orphan-detection algorithm

The algorithm below is a proposed pscku contract. It uses pacman's matching rules but adds a root-reachability closure and default protections; it must not be described as identical to `pacman -Qdt`.

```text
Input:
  L             validated snapshot of all local-DB packages:
                name, version, reason, depends[], optdepends[], provides[]
                (and backup/files metadata if previewing file effects)
  S             set of literal package names present in configured sync DBs
  HoldPatterns  resolved HoldPkg patterns from pacman config
  RequestedKeep set of pscku-requested/keep package names
  Policy        include_optional = false, include_foreign = false

Predicate satisfies(provider, dep):
  - literal: provider.name == dep.name and provider.version satisfies dep constraint
  - provides: some p in provider.provides has
        p.name == dep.name and
        (dep is unversioned OR (p is versioned "name=version" AND
                                  p.version satisfies dep constraint))
  - all matching packages are satisfiers; do not choose a single provider

Build:
  req[q] = sorted { r in L | exists d in q.depends: satisfies(r, d) }
  opt_ref[r] = sorted { q in L | exists d in q.optdepends: satisfies(r, d) }

Protected roots K:
  for p in L:
    if p.reason != DEPEND:                 add p   # explicit or unknown
    if p.name in RequestedKeep:            add p
    if any fnmatch(h, p.name) for h in HoldPatterns: add p
    if not include_foreign and p.name not in S:      add p
  if not include_optional:
    for r in L where opt_ref[r] is non-empty:        add r

Reach = least fixed point from K following edges q -> r for r in req[q]
        (BFS/DFS; process nodes in bytewise name order for determinism)

Candidates R = sorted({ p in L | p.reason == DEPEND } - Reach, by name bytes)

# Categorize for preview:
#   orphan seed: a candidate with no incoming required edge from any package in L
#   orphan cascade: candidate required only by other candidates (including cycles)
#   cycle: strongly connected component of size >1 (or self-edge) within R
```

Why this differs from `-Qdt` and why the difference is intentional:

- `-Qdt` lists direct unrequired packages. `R` includes dependency packages reachable only from other orphan candidates (for example, a dependency chain left by an uninstalled application) and disconnected cycles that `-Qdt` misses. This mirrors the complete effect of removing the orphan seeds with `-Rs`, without letting pacman expand the list later.
- With default `include_optional=false`, optional-referenced packages and their required dependencies stay reachable/protected even if their optional owner is itself an orphan. This may require a later cleanup pass after removing the owner; that is deliberate fail-safe behavior rather than silently deleting optional packages.
- With `include_foreign=false`, a foreign dependency package is a protected root, so it and its required closure are kept. That is a pscku policy choice, not what `-Qdt` does; `-Qdt` can include foreign dependency packages (as the host probe demonstrated).

Deterministic plan output rules:

1. All sets are sorted bytewise by package name; no locale-dependent sorting in planning.
2. For each candidate, record its category (`seed`, `cascade`, `cycle`), reason, foreign flag, and the chain/owners that justify its classification.
3. For each protected package relevant to the result, record why it is kept (`explicit`, `requested`, `hold`, `foreign`, `optional-of <owner>`, `required-by <owner>`).
4. If the snapshot is incomplete, any package metadata fails to parse, version/provider matching is unsupported, or HoldPkg/sync configuration cannot be resolved, abort automatic planning with a structured error; never silently drop a package from protection.
5. Do not refresh sync databases to decide locality. Use the currently available sync DBs; if they are absent/unreadable, fail closed for automatic removal (at minimum treat all packages as foreign/protected).

### 4.3 Targeted removal and cascade planning

For a user-requested removal target set `T` (rather than an automatic orphan sweep), use the same graph but do not fold unrelated system orphans into the plan:

1. Require every target to be an installed package; reject empty targets, unresolved group names, and arbitrary option-looking strings. Expand groups only with explicit member review; a group is not a dependency/protection concept in this algorithm.
2. Refuse automatic handling of anything matching `HoldPatterns`; if the user explicitly requests a held package, route through pacman's interactive confirmation (default No) and never add `--noconfirm`. Refuse packages in `RequestedKeep` unless an explicit keep override is recorded.
3. Start `R = T`. If a target is foreign and `include_foreign=false`, refuse; if the user opted in, label it clearly.
4. Iteratively pull dependencies in pacman's `-Rs` direction:
   - For each package `p` in `R`, for each `dep` in `p.depends`, consider each `s` in `satisfiers(dep) ∩ (L \ R)`.
   - Add `s` to `R` only if `s.reason == DEPEND`, `s` is not protected by Hold/Requested/foreign/optional defaults, and no package in `L \ R` depends on `s`.
   - Repeat to a fixed point so chains and target-internal cycles resolve in any input order.
5. At the fixed point, verify the invariant: for every package `q in L \ R`, every dependency currently satisfied by a package in `R` still has at least one satisfier in `L \ R`. If not, fail the plan (do not auto-cascade reverse dependents). This is the pscku equivalent of protecting kept packages, with pacman performing the final check at commit.
6. Never pull explicitly installed packages as cascade dependencies (`-ss` behavior), and never run `-Rc` reverse cascade automatically.

Execute the resulting explicit target list with `pacman -R` (or `-Rn` only after explicit no-save opt-in), not with `-s`/`-c`; this prevents a changed transaction from expanding beyond the previewed set.

### 4.4 Safety invariants

These invariants are requirements for pscku's planned mutation, not properties pacman guarantees on its own:

| ID | Invariant |
|---|---|
| I1 | **Snapshot integrity:** Automatic removal only runs from a complete, successfully parsed local DB snapshot and resolved configuration. Corrupt entries/reasons, parse errors, or unresolved config fail closed. |
| I2 | **Explicit/unknown protection:** A package with explicit or unknown reason is never selected by automatic orphan removal. Unknown reason is reported, never treated as dependency. |
| I3 | **Requested protection:** Every package in pscku's requested/keep set is a protected root, regardless of `%REASON%`; reinstall reason preservation is never used as evidence that a package is disposable [4][14]. |
| I4 | **Hold protection:** No automatic plan removes a package matching resolved `HoldPkg`; targeted held removal uses pacman's default-No interactive check and never auto-confirms. Hold matching covers recursively pulled candidates as well as direct targets [15]. |
| I5 | **Dependency preservation:** For every kept package and every dependency currently satisfied by a removed package, at least one satisfier remains in the kept set after removal. Matching includes literal and valid `provides` constraints; version checks use pacman-compatible comparison. |
| I6 | **Optional protection:** With default policy, no package matching any installed package's `optdepends` is removed automatically or pulled by cascade unless the user explicitly opts into optional cleanup; preview lists optional owners. |
| I7 | **Foreign protection:** With default policy, no foreign package or required dependency reachable from it is removed; foreign opt-in is explicit, visible, and independent of AUR provenance claims. |
| I8 | **Provider conservatism:** Every installed package matching a required dependency through `provides` is treated as a satisfier/required package; pscku never invents a single-provider choice for orphan filtering or performs redundant-provider cleanup automatically. |
| I9 | **No dangerous flags:** Normal pscku removal never adds `-c`, `-Rdd`, `-ss`, `--nodeps`, `--dbonly`, `--noscriptlet`, or implicit `--noconfirm`; it never uses `-w` as a dry run and never runs a standalone `-Sy` to refresh metadata for orphan detection [1][2][23]. |
| I10 | **Backup safety:** Default removal does not use `-n`; modified backup files are eligible for `.pacsave` retention. `--nosave` is explicit, previewed, and never silently bundled into “remove orphans.” |
| I11 | **Deterministic, explicit plan:** Plan target order is bytewise by name and execution uses an explicit argv target list without `-s`/`-c`; no shell, no `-` stdin target, `--` before operands, `LC_ALL=C`, and `--color never` for parsing [23][24]. |
| I12 | **Staleness/final authority:** The plan records snapshot/config identity and is revalidated immediately before invocation; if state changed, replan/refuse rather than reuse stale targets. Pacman's prepare/commit dependency checks, signature/policy checks, prompts, and lock remain final authority; no rollback or transaction atomicity is claimed [23][24]. |

### 4.5 Dry-run UX and execution contract

Recommended preview content (read-only, no elevation, no lock/network):

- **Header:** snapshot time, pacman/libalpm version, resolved `DBPath`, config source, sync-DB snapshot availability, policy flags (`include_optional`, `include_foreign`, `nosave`), and a stable plan digest/ID.
- **Will remove:** sorted list with name, version, reason, classification (`orphan seed`, `orphan cascade`, `cycle`, `explicit target`), foreign/optional tags, and why each is safe (no kept required-by, dependency chain owner, etc.).
- **Will keep:** explicit/requested/hold/foreign/optional-protected packages relevant to the plan and kept packages that block target removal; show exact owning package names/dependencies that protect them.
- **Warnings and exclusions:** skipped optional-only packages, skipped foreign packages, unreachable cycles, pre-existing broken dependencies, unreadable metadata, HoldPkg matches, and backup-file risk (`--nosave` off/on).
- **Dry-run validation:** show exact planned pacman argv and, optionally, run `pacman -Rp --print-format '%n %v' -- <explicit targets>` read-only (no root) to compare the target set with pacman's prepared list. Treat differences/failures as plan invalidation; do not use `-Rnp` because `-n` + `-p` is invalid [16]. `-Rp` also forces noninteractive HoldPkg default-No, so a held target may fail preview by design.
- **Confirmation and execution:** require explicit confirmation; preserve interactive pacman prompts (no implicit `--noconfirm`); re-snapshot/recompute; invoke `pacman -R [--nosave] -- <targets>` with exact argv and no shell. If a target is held or a dependency changed, abort and show pacman's message. Do not claim success until post-run host state/queries are reconciled per `transactions.md` [24].

Do **not** use the common pipeline `pacman -Qdtq | pacman -Rns -` as pscku's default:

- `-Qdtq` includes foreign packages and can exit 1 on an empty result; passing `-` with empty stdin produces a pacman argument error [5][9].
- `-Rns` includes `-n` (deletes modified backup files) and `-s` (cascade can pull optional dependencies of kept packages, per ArchWiki and source) [5][11].
- `-Rns` is not a system-wide orphan algorithm; it operates from the supplied targets and depends on current state at execution time.
- Piping through a shell and `-` target conflicts with pscku's argv-only, no-shell contract [23].

### 4.6 Config/backup handling policy for pscku

- Keep `--nosave` opt-in and default off for orphan cleanup and targeted removal. Show the known backup file paths only when readable and clearly mark unknown/privileged-only visibility; do not claim all `.pacsave` outcomes from an unprivileged preview.
- If a user queries why a removed package left `.pacsave` files, report pacman's retention behavior: modified backup files are saved as `.pacsave` with existing copies rotated; unchanged ones are deleted; `-n` suppresses saving [1][3][11].
- Do not automatically delete `.pacsave`, `.pacnew`, or application runtime files. Surface them as separate maintenance items requiring explicit review.
- Do not automatically rewrite `%REASON%` to “fix” an orphan. Offer explicit `pacman -D --asexplicit <pkg>` (or a pscku keep/requested record) with its consequences explained [1][5].

### 4.7 Limitations and unresolved design choices

- **No live transaction tests performed.** All pacman conclusions are from source/manual inspection, upstream test fixtures, and read-only host queries; fixture rows below are proposed acceptance tests, not executed results. Validate real pacman filesystem effects in an isolated disposable Arch container/VM.
- **Current version scope.** Behavior is verified for pacman 7.1.0/libalpm 16.0.1 and checked against upstream `master` at `2662c21a` on 2026-12-20. Recheck if pscku supports older/newer pacman or derivative configurations; prompts/outputs/flags may drift [21].
- **Optional/foreign defaults are policy choices.** Other tools may prefer exact `-Qdt`/`-Qdtt` parity; pscku should expose those modes explicitly rather than changing defaults silently. `include_optional` intentionally changes the candidate definition; `include_foreign` changes the foreign risk boundary.
- **No reliable AUR identity from local DB alone.** `-Qm`/sync-name locality is not AUR detection. Provenance must come from pscku/AUR state if needed; otherwise label packages only as foreign.
- **Sync database freshness.** `-Qm` uses whatever sync databases are configured/present; stale or missing sync DBs can misclassify packages. pscku must not refresh them implicitly during orphan detection and should disclose snapshot state [23].
- **File-system state.** Preview cannot prove file deletion permissions, mountpoint behavior, package scriptlets/hook effects, or side effects from package removal. Pacman may abort or partially fail during commit; pscku must preserve transaction failure semantics and never claim atomic rollback [24].
- **Requested-set persistence.** If pscku does not yet have durable requested/keep state, it must at minimum protect explicit current-operation targets and accept explicit keep inputs; it should not pretend pacman has a third install reason.

## 5. Fixture-based acceptance scenarios

These are proposed pure-data fixtures for pscku's planner/parser, not results executed on the host. Notation: `E` = `%REASON%` explicit (missing or 0), `D` = `%REASON%` `1`, `U` = unknown reason, `dep(x)` / `opt(x)` / `prov(x)` fields; `S` is the set of sync-DB package names; unless stated, packages are native and `include_optional=false`, `include_foreign=false`, `HoldPkg=[]`, `RequestedKeep=[]`.

| ID | Fixture (local DB snapshot and config) | Action | Expected result / basis |
|---|---|---|---|
| `R-01` | `E` pkg `app` no deps; `D` pkg `lib` no deps | Orphan sweep | `app` kept (explicit); `lib` candidate (`-Qdt` includes it). |
| `R-02` | `E` pkg `app` deps `[lib]`; `D` pkg `lib` | Orphan sweep | Neither removed; `lib` reachable from `app`; `-Qdt` lists neither. |
| `R-03` | `U` pkg `weird` no deps; `D` pkg `orphan` | Orphan sweep | `weird` kept/fail-closed and reported; only `orphan` candidate; corrupt reason blocks automatic mutation per recommendation. |
| `R-04` | `E` pkg `app` deps `[virt>=2]`; `D` `p1` prov `[virt=2.1]`; `D` `p2` prov `[virt=1.0]` | Orphan sweep | `p1` kept (versioned provision satisfies); `p2` not a satisfier for `virt>=2` and is candidate unless reachable elsewhere; unversioned `provides=[virt]` would not satisfy `virt>=2` [12][22]. |
| `R-05` | `E` pkg `app` deps `[virt]`; `D` `p1`/`p2` both prov `[virt]` | Orphan sweep | Both `p1`, `p2` kept; all installed satisfiers are required; no automatic redundant-provider removal [10][12]. |
| `R-06` | `E` pkg `app` optdep `[opt: tool]`; `D` `tool` no deps; `D` `lib` no deps | Orphan sweep default; then `include_optional=true` | Default: `tool` protected/listed as optional-of `app`, `lib` candidate; optional mode: `tool` appears candidate with optional owner warning; no silent cascade removes `tool` [1][5][9]. |
| `R-07` | `D` `O` (no package depends on `O`); `O` depends `[lib]`; `D` `lib`; `E` `app` deps `[lib]`; `D` `extra` no deps | Orphan sweep default | `lib` kept via explicit `app`; `O` and `extra` are candidates; no kept package depends on them. With `O` only and `app` absent, closure includes `O` and `lib` (cascade) while direct `-Qdt` lists only `O` [5][9]. |
| `R-08` | `D` `A` deps `[B]`; `D` `B` deps `[A]`; no explicit dependents | Orphan sweep | Root closure reports both `A` and `B` as a cycle/orphan component; direct `-Qdt` would report neither; preview labels cycle, and pacman `-R A B` can remove both [5][20]. |
| `R-09` | `E` `app` deps `[A]`; `D` `A` deps `[B]`; `D` `B` deps `[A]` | Orphan sweep | All kept: cycle reachable from explicit `app`. |
| `R-10` | `E` `app` no deps; `D` `foobar` no deps; config `HoldPkg=[foo*]` | Orphan sweep; targeted `-R foobar` preview | Automatic sweep keeps `foobar` due hold match; targeted removal is blocked/default-No via pacman interactive hold check; `--noconfirm` and `--print` do not force removal [15][18][20]. |
| `R-11` | `D` `reqpkg` deps `[sub]`, listed in pscku `RequestedKeep`; `D` `sub`; `D` `orphan` no deps | Orphan sweep | `reqpkg` and `sub` protected via requested root closure; only `orphan` is a candidate. `-Qdt`/`-Qdtt` would list `reqpkg` because no package requires it, but not `sub` [4][14]. |
| `R-12` | `D` `foreign-dep` no deps not in `S`; `E` `app` no deps; `D` `foreign-needed` not in `S` but `app` depends on it; `D` `native-orphan` in `S` no deps | Orphan sweep default; then `include_foreign=true` | Default: `foreign-dep` and `foreign-needed` kept as foreign roots/closure; `native-orphan` candidate; foreign opt-in exposes `foreign-dep` candidate with warning while explicit/native deps remain protected. `-Qdt` itself would include unrequired `foreign-dep` [1][9]. |
| `R-13` | `D` `same-name` local version `2-1`; sync DB `S` has `same-name` version `1-1`; `D` `dropped` absent from `S`; `E` `app` | Locality query/planner | `same-name` classified native by literal name despite version mismatch; `dropped` foreign; pscku does not call either AUR from this data alone [9]. |
| `R-14` | `E` `app` deps `[old]`; `D` `old`; `provides`-only fixture: `E` `app2` deps `[libfoo.so=1-64]`; `D` `libfoo` prov `[libfoo.so=1-64]` | Targeted remove `libfoo` (and variants with `-Rc`) | Removing `libfoo` alone fails dependency check; plan refuses unless `app2` also removed by explicit reverse-selection; `-Rc` would pull `app2` and must not be automatic; `provides` edge keeps provider while `app2` kept [12][15][20]. |
| `R-15` | `E` `app` deps `[dep, explicit-dep]`; `D` `dep`; `E` `explicit-dep`; `app` target | Targeted removal with cascade | Proposal computes `dep` cascade but keeps `explicit-dep` (explicit protection, equivalent to `-Rs` single `-s`); `-Rss` would remove explicit dep but is never automatic [1][11][20]. |
| `R-16` | `E` `app` deps `[dep]`; `D` `dep`; `E` `keeper` optdep `[dep: optional feature]`; target `app` | Targeted removal with cascade default; then `include_optional` | Default: plan removes `app` but keeps `dep` because optional-referenced by kept `keeper`; explicit opt-in to ignore optional protection shows `dep` cascade candidate with warning, never silent [5][11]. |
| `R-17` | `E` `app` deps `[dep]`; `D` `dep`; `dep` listed as `backup=[etc/x.conf]` | Remove with default vs `--nosave` preview | Default plan labels backup retention possible; `--nosave` labels modified backup deletion; preview does not simulate actual filesystem; upstream tests `remove010`–`remove012`, `remove020`, `remove021` define exact `.pacsave` rotation/deletion behavior in integration tests [11][20]. |
| `R-18` | `E` `app` deps `[dep]`; `D` `dep`; no actual host mutation | Dry-run plus execution contract | `pacman -Rp --print-format '%n %v' -- app dep` previews both targets without root/commit; `-Rnp` fails option validation; snapshot mutation between preview and execute triggers replan/refusal; exact argv `pacman -R -- app dep` is used, never `-Rs`/pipe [16][23][24]. |
| `R-19` | Empty candidate set; `pacman -Qdtq` fixture returns stdout empty, error empty, exit 1 | Orphan sweep | pscku reports no orphans as a successful no-op and never invokes `pacman -R`; exit 1 is interpreted with context, not as a fatal package-manager error [9]. |
| `R-20` | `D` `selfprov` prov `[selfprov]` no dependencies/roots; `E` `app` conflict `[selfprov]`; `E` `app` replaces `[selfprov]`; `D` `buildonly` with `makedepends`/`checkdepends` only | Orphan sweep | `conflicts`, `replaces`, `makedepends`, `checkdepends`, and self-provides do not create required edges; `selfprov` remains candidate (subject to foreign/optional policy) [8][10][22]. |
| `R-21` | Corrupt local DB entry/missing sync DB/unresolvable HoldPkg config or read error during snapshot; any candidate | Automatic orphan sweep | No mutation plan; structured error; treat affected packages as protected/unknown; never infer non-foreign or no-holds from missing data [8][9]. |

## 6. Sources

All URLs accessed on **2026-12-20**. GitLab source content was read through the public GitLab API at the pinned tag/commit; canonical browser URLs below were also checked and returned HTTP 200 on 2026-12-20.

1. Arch Linux man page, [`pacman(8)`](https://man.archlinux.org/man/pacman.8.en) — operations, query filters, remove/upgrade options, `--print`, `HoldPkg` behavior context, config-file handling; page identifies Pacman 7.1.0.
2. Arch Linux man page, [`pacman.conf(5)`](https://man.archlinux.org/man/pacman.conf.5.en) — `DBPath`, `HoldPkg` glob patterns, repository/`Usage` configuration, signature policy.
3. Arch Linux man page, [`PKGBUILD(5)`](https://man.archlinux.org/man/PKGBUILD.5.en) — `backup` array and dependency/provides metadata fields.
4. ArchWiki, [Pacman](https://wiki.archlinux.org/title/Pacman) (oldid `892327`, last edited 2026-12-18; community-maintained) — installation reasons, reinstall reason preservation, removing packages, database structure, dry run, `-Qdt`/`-Qm` usage.
5. ArchWiki, [Pacman/Tips and tricks](https://wiki.archlinux.org/title/Pacman/Tips_and_tricks) (oldid `891148`, last edited 2026-11-22; community-maintained) — “Removing unused packages (orphans),” `-Qdtq`/`-Rns` recipe and warnings, optional/circular dependency caveats, `pacman -D --asexplicit`.
6. ArchWiki, [System maintenance](https://wiki.archlinux.org/title/System_maintenance) (oldid `890549`, last edited 2026-11-14; community-maintained) — checking orphans/dropped packages after upgrades, avoiding dangerous commands, handling `.pacnew`/`.pacsave`.
7. Pacman project v7.1.0 source tree, tag [`v7.1.0`](https://gitlab.archlinux.org/pacman/pacman/-/tree/v7.1.0), commit `5683f8477a0afcc6b331766175a83445b2dcfe89` — canonical source baseline.
8. Pacman v7.1.0 [`lib/libalpm/be_local.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/be_local.c) — local DB `desc`/`files` reader/writer, `%REASON%`, `%DEPENDS%`, `%OPTDEPENDS%`, `%PROVIDES%`, `%BACKUP%`, `alpm_pkg_set_reason`, cache sorting.
9. Pacman v7.1.0 [`src/pacman/query.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/src/pacman/query.c) — `-Qe`/`-Qd`/`-Qm`/`-Qn`/`-Qt`/`-Qdt` filter and exit behavior, `is_unrequired`, `pkg_get_locality`.
10. Pacman v7.1.0 [`lib/libalpm/package.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/package.c) — `_alpm_pkg_cmp`, `find_requiredby`, `compute_requiredby`, `alpm_pkg_compute_optionalfor`.
11. Pacman v7.1.0 [`lib/libalpm/remove.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/remove.c) — `_alpm_remove_prepare`, cascade/keep-needed, `unlink_file`, `.pacsave` shifting, `ALPM_TRANS_FLAG_NOSAVE`, `_alpm_remove_single_package`.
12. Pacman v7.1.0 [`lib/libalpm/deps.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/deps.c) — `_alpm_depcmp_literal`, `_alpm_depcmp_provides`, `_alpm_depcmp`, `alpm_checkdeps`, `_alpm_recursedeps`.
13. Pacman v7.1.0 [`lib/libalpm/sync.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/sync.c) — replacement reason copying, pulled dependency reason assignment, sync preparation/commit paths.
14. Pacman v7.1.0 [`lib/libalpm/add.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/add.c) — `alpm_add_pkg` default explicit reason, `commit_single_pkg` reason preservation on upgrade/reinstall, `--asdeps`/`--asexplicit` overrides.
15. Pacman v7.1.0 [`src/pacman/remove.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/src/pacman/remove.c) — target/group handling, HoldPkg `fnmatch` scan after prepare, print branch ordering, confirmation.
16. Pacman v7.1.0 [`src/pacman/pacman.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/src/pacman/pacman.c) — option parsing, `--print` forcing `noconfirm`/`NOCONFLICTS`/`NOLOCK`, invalid `-n` + `-p`, recursive flag handling.
17. Pacman v7.1.0 [`src/pacman/callback.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/src/pacman/callback.c) — print-mode question defaults and normal question callback behavior.
18. Pacman v7.1.0 [`src/pacman/util.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/src/pacman/util.c) — `yesno`/`noyes` presets, `--noconfirm` behavior, `print_packages` and format tokens.
19. Pacman v7.1.0 [`lib/libalpm/alpm.h`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/alpm.h) — `alpm_pkgreason_t` values, transaction flags (`NOSAVE`, `CASCADE`, `RECURSE`, `UNNEEDED`, `RECURSEALL`, `NOLOCK`), package accessors.
20. Pacman v7.1.0 upstream test fixtures under [`test/pacman/tests/`](https://gitlab.archlinux.org/pacman/pacman/-/tree/v7.1.0/test/pacman/tests) — `remove001.py`, `remove002.py`, `remove010.py`–`remove012.py`, `remove020.py`, `remove021.py`, `remove030.py`, `remove031.py`, `remove040.py`–`remove045.py`, `remove047.py`, `remove049.py`–`remove052.py`, `remove060.py`, `remove070.py`, `remove071.py`, `remove-optdepend-of-installed-package.py`, `remove-recursive-cycle.py`, `remove-print-empty-replacements.py`, `reason001.py`, `query001.py`–`query007.py`, `query010.py`–`query012.py`, `backup001.py`. Referenced as source-derived expected behavior, not executed here.
21. Pacman upstream `master` as of 2026-12-20, commit [`2662c21aca7db39fcb3e4d33f96c6acd3aea18e2`](https://gitlab.archlinux.org/pacman/pacman/-/commit/2662c21aca7db39fcb3e4d33f96c6acd3aea18e2) and GitLab compare against `v7.1.0` — targeted drift check only.
22. Repository research, [`docs/research/dependency-providers.md`](dependency-providers.md) — verified libalpm literal/provides matching, versioned provision semantics, multiple-provider behavior, and fields that do/do not participate in dependency resolution.
23. Repository research, [`docs/research/pacman-backend.md`](pacman-backend.md) — CLI wrapping decision, argv/locale/no-shell conventions, forbidden flags, `HoldPkg`/lock policy, removal command mapping.
24. Repository research, [`docs/research/transactions.md`](transactions.md) — non-atomic pacman mutation boundaries, write-ahead journal, verification/reconciliation, lock ownership, and no-rollback guarantees.
