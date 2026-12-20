# Dependency resolution and virtual package providers for pscku

**Status:** Research complete (decision-ready), historically retained below. **v0.2.0 partial implementation:** `internal/planner` and `internal/version` implement a pure deterministic subset (version/constraint parsing/comparison, provides/conflicts matching, explicit provider ambiguity, dependency ordering/cycle warnings) used by official-repository planning and AUR build/check dependency diagnostics. External manifests remain identity-only with no dependency metadata, AUR/makepkg dependency resolution is not a full provider resolver, and the full fixture matrix/optional backtracking/advisory policies below remain proposals; see [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md).
**Scope:** Arch Linux package metadata fields (`depends`, `makedepends`, `checkdepends`, `optdepends`, `provides`, `conflicts`, `replaces`), `libalpm` matching/resolution semantics, provider ambiguity and ordering, greedy vs. backtracking behavior, and a proposed deterministic selection contract and fixture matrix for pscku.
**Date verified:** 2026-12-20
**Method:** Read-only inspection only. No packages were installed/removed, no pacman transaction or preview transaction was run, no configuration was changed, and no code was edited except this document.

## 1. Summary and recommendations

- **Treat each relation field as a separate type with its own predicate.** `depends`, `conflicts`, and `replaces` use dependency-style constraints with `>=`, `<=`, `=`, `>`, or `<`; `provides` accepts only `name` or `name=version`; `optdepends` carries an optional `": "` description that is informational only. Do not share one permissive parser that silently turns an invalid `provides` operator into a valid constraint.
- **The `libalpm` matching rule is exact:** a dependency is satisfied by the package's literal `pkgname` + own `pkgversion`, or by a matching entry in `provides`. A versioned dependency **requires** a versioned provision with `=` (provision `foo=1.0`); an unversioned provision `foo` satisfies only an unversioned dependency. The provision's declared version is compared, not the providing package's version.
- **Provider selection is not "pick the highest version" and is not SAT solving.** In `resolvedep`, literal packages are checked first in effective repository order; only if none matches are `provides` scanned. Provider scan order is repository configuration order, then package-cache order (sorted bytewise by package name via `strcmp`). A provider whose package name is already installed is returned immediately without prompting. Otherwise, multiple providers produce a provider-selection question whose default is the first candidate; non-interactive/C locale defaults (for example `--noconfirm`, `--print`, or no callback) therefore choose the first candidate in that order. Repository priority beats a higher version in a later repository.
- **Dependency resolution is greedy and recursive, not backtracking.** `_alpm_resolvedeps` resolves missing dependencies in `depends` order, preferring already-selected packages and explicit transaction targets before asking the repositories. If the chosen provider's own recursive resolution fails, `libalpm` does not retry the next provider; it only checks a local-database fallback and then reports the dependency unresolved. Conflicts are checked in a later phase, after all dependencies are resolved; they do not cause provider backtracking.
- **`conflicts` is provider-aware; `replaces` is literal-only and sysupgrade-only.** `conflicts` can match another package's literal identity or its `provides` (with version semantics); self-conflicts with the same package name are skipped. `replaces` matches only the installed package's literal name/version and is consulted only by the full sysupgrade path (`alpm_sync_sysupgrade`), not by ordinary `-S` installation. `replaces` is neither a dependency nor a conflict: rename migrations normally also declare `conflicts` (if removal on install is required) and `provides` (if other packages depend on the old name).
- **Soname-style provides are ordinary `provides` strings to libalpm.** Arch/devtools convention is `<soname>=<soversion>-<soarch>`, e.g. ELF64 `libalpm.so.16` is provided as `libalpm.so=16-64`, and consumers use exact constraints such as `libalpm.so=16-64`. `libalpm` has no special soname type: it parses this as name `libalpm.so` with version `16-64` and applies normal version comparison. Loose constraints or missing release/soarch components can therefore behave surprisingly; prefer exact `=` constraints for sonames.
- **Recommended pscku contract:**
  1. Parse and validate metadata strictly at ingress; model raw names, versions, constraints, provisions, conflicts, replaces, and optional descriptions without normalizing versions away. Keep relation kinds distinct.
  2. For authoritative transaction plans and execution, preserve/delegate pacman's behavior rather than claiming a custom resolver is equivalent. Use pacman's own preview/transaction path where a transaction is requested.
  3. Expose provider resolution as an ordered candidate list plus match facts (`literal` vs `provides`, matched provision, repository rank, installed-name flag, ignored status). Default pscku planning policy should return a structured **Ambiguity** error for multiple candidates rather than silently choosing; an explicit `pacman_default` policy may reproduce pacman's first/installed-provider default for previews or compatibility.
  4. Never add automatic backtracking to the transaction path. If an advisory search is added later, run it only as a bounded, clearly-labeled planning aid that produces an explicit alternative provider choice, not as an implicit pacman replacement.
  5. Test against a fixture matrix (Section 7) and, separately, opt-in differential tests in a disposable Arch container/VM. Do not run package transactions on the host for tests.

## 2. Evidence baseline and method

Local host (read-only probes on 2026-12-20):

- Arch Linux rolling host; `pacman --version` reported `Pacman v7.1.0 - libalpm v16.0.1`.
- Installed package metadata (`pacman -Q pacman` / `pacman -Si pacman`) reported `pacman 7.1.0.r9.g54d9411-4`; its metadata contains `Provides : libalpm.so=16-64` and dependencies such as `libcurl.so=4-64`, `libarchive.so=13-64`, `libcrypto.so=4-64`, `libgpgme.so=45-64`.
- `/var/lib/pacman/local/pacman-7.1.0.r9.g54d9411-4/desc` contains `%PROVIDES%` / `libalpm.so=16-64`; `readelf -d` on the actual library shows `SONAME [libalpm.so.16]`. This corroborates the soname convention `<soname>=<major>-<ELF class>`.
- Local manual pages were present under `/usr/share/man`; the online Arch manual pages and the current package metadata were also queried.

Upstream source baseline:

- Pacman project `pacman/pacman` (GitLab project ID 19637) [13]. The `v7.1.0` tag points to commit `5683f8477a0afcc6b331766175a83445b2dcfe89`; the host package `7.1.0.r9.g54d9411-4` corresponds to commit series through `54d94116164b0b2202c6061c4a59c6f3e70820d8` (2026-01-07).
- `lib/libalpm/deps.c`, `sync.c`, `conflict.c`, `src/pacman/callback.c`, and `src/pacman/sync.c` have identical blob IDs at `v7.1.0`, `54d9411`, and `master` as checked on 2026-12-20. On `master`, metadata/API files `be_sync.c`, `be_local.c`, `be_package.c`, `package.c`, and `alpm.h` have newer blob IDs than `v7.1.0` (later commits include MD5 database removal, xdata linting, and unrelated documentation/metadata changes); `util.c` is still identical at all three refs. Field parsing, package-cache sorting, and `select_question`/question handling cited below were spot-checked on the retrieved `master` revisions and still match. Full semantic diff of every later commit was not audited.
- GitLab's browser/raw endpoints presented an anti-bot challenge to this client; source contents were fetched read-only through the public GitLab API for project 19637 at the cited refs, using the same project/tag source. The canonical human URLs are listed in Section 9.
- Upstream test expectations cited below come from pacman's `test/pacman/tests/` tree at `v7.1.0`.

No root, install, remove, refresh, dependency transaction, or filesystem mutation was performed. Fixture expectations marked “source” are derived from source inspection and have not been executed as live transactions here.

## 3. Dependency fields and metadata semantics

### 3.1 Field responsibilities

`PKGBUILD(5)` and the package database readers distinguish these fields [2][8][9]:

| Field | Documented purpose | Stored/parsed by libalpm? | Used for runtime dependency resolution? | Key details |
|---|---|---|---|---|
| `depends` | Packages required to run the software | Yes (`%DEPENDS%` in sync/local DB; `depend` in `.PKGINFO`) | **Yes** | Entry is `name` or `name<op>version` with `<op>` in `>=`, `<=`, `=`, `>`, `<`; no whitespace inside the entry. Architecture-specific `depends_$arch` variants can be declared in PKGBUILDs and are resolved during build/package creation. |
| `makedepends` | Packages required only to build the package | Parsed from `.PKGINFO` (`makedepend`) and read from `%MAKEDEPENDS%`; present in sync DBs, but local DB writer omits it | **No** (not part of pacman runtime resolution) | Used by makepkg/build tooling when installing build dependencies; not needed at runtime. |
| `checkdepends` | Packages required to run the package test suite | Parsed from `.PKGINFO` (`checkdepend`) and read from `%CHECKDEPENDS%`; present in sync DBs, but local DB writer omits it | **No** | Considered by makepkg only when a `check()` function is present and tests are run. |
| `optdepends` | Optional features; informational | Read/stored (`%OPTDEPENDS%`, `.PKGINFO`) | **No** | Not used by pacman dependency resolution. Optional text after `": "` is stored in `alpm_depend_t.desc`; pacman/libalpm may display it. |
| `provides` | Virtual packages/features this package provides | Yes (`%PROVIDES%`, `.PKGINFO`) | Used by dependency matching and conflict matching | Accepted forms are `name` and `name=version`; `>`, `<`, `>=`, `<=` are invalid per `PKGBUILD(5)` (makepkg lint rejects any `<` or `>`). |
| `conflicts` | Packages that cannot coexist with this package | Yes (`%CONFLICTS%`, `.PKGINFO`) | Separate conflict phase; provider-aware | Same constraint syntax as `depends`; versioned conflicts are supported. A conflict entry matches literal package name/version **or** another package's provides. |
| `replaces` | Packages superseded by this package | Yes (`%REPLACES%`, `.PKGINFO`) | Only full sysupgrade replacement path; not dependency resolution | `PKGBUILD(5)`: sysupgrade is currently the only operation using it; a normal sync/install/upgrade does not apply it. Matching is literal-only in `check_replacers`. |

Notes:

- **Build/test dependency storage nuance:** `be_package.c` parses `makedepend`/`checkdepend` from `.PKGINFO`; `be_sync.c` and `be_local.c` both accept `%MAKEDEPENDS%`/`%CHECKDEPENDS%`, and sampled host `core.db` entries contain both fields. However, `be_local.c`'s local-database writer writes only `%REPLACES%`, `%DEPENDS%`, `%OPTDEPENDS%`, `%CONFLICTS%`, and `%PROVIDES%`. Thus installed local `desc` metadata generally does not retain build/test dependency arrays; pscku should treat `makedepends`/`checkdepends` as optional package or sync metadata, never as runtime dependencies [8][9].
- `PKGBUILD(5)` states `depends` entries may also be written for a library name ending in `.so`, in which case makepkg tries to detect the required soname from binaries and append it; manually appending a version disables detection [2]. The resulting package metadata is still an ordinary dependency string to libalpm.
- `optdepends` entries use the same dependency core plus an optional `": "` description; `alpm_dep_from_string` splits the description at the first `": "` to avoid confusing an epoch colon with a description [2][5].
- `alpm_dep_from_string` is permissive: it does not deeply validate names/versions/whitespace and prioritizes operator searches in the order `<`, `>`, `=` (recognizing `<=`, `>=`). Rules for malformed input and strict parsing belong to pscku's boundary validation; see also `docs/research/version-model.md` for the version grammar/comparator details [19]. Do not present malformed upstream metadata as valid pscku-created data.
- Package names use the `PKGBUILD(5)` set (ASCII alphanumerics plus `@ . _ + -`, not starting with `-` or `.`); name matching in libalpm is byte-exact (`strcmp`) after a hash fast path [2][5][9].
- `libalpm`'s `alpm_depend_t` is reused for dependencies, conflicts, and provisions; the caller must know which field supplied the object because the applicable predicates differ [4][5][7].

### 3.2 Versioned and unversioned dependencies/provides

Pseudocode reflecting `libalpm` (`deps.c` `_alpm_depcmp_literal`, `_alpm_depcmp_provides`, `_alpm_depcmp`) [5]:

```text
literal_matches(pkg, dep):
    if pkg.name != dep.name: return false
    if dep.mod == ANY: return true
    cmp = alpm_pkg_vercmp(pkg.version, dep.version)
    return compare(cmp, dep.mod)       # EQ: ==0; GE: >=0; LE: <=0; GT: >0; LT: <0

provision_matches(provision, dep):
    if provision.name != dep.name: return false
    if dep.mod == ANY: return true     # provision version/operator irrelevant
    if provision.mod != EQ: return false
    cmp = alpm_pkg_vercmp(provision.version, dep.version)
    return compare(cmp, dep.mod)

satisfies(pkg, dep):
    return literal_matches(pkg, dep) or
           any(provision_matches(p, dep) for p in pkg.provides)
```

Consequences:

1. **Unversioned dependency (`ANY`):** any package with the exact literal name, or any package with a `provides` entry of that name (versioned or unversioned), satisfies it.
2. **Versioned dependency:** satisfied by the literal package only if its own full version satisfies the operator, **or** by a provision whose `mod == EQ` and whose provision version satisfies the operator.
3. **Unversioned provision is not a wildcard version.** A package providing `foo` does not satisfy `foo>=1`. This is demonstrated by upstream `provision010.py` (installed unversioned provide fails `provision>=1.0-2`) and `provision011.py` (matching versioned provide succeeds) [14].
4. **A versioned provision need not equal the providing package's version.** `pkg` version `9.9-1` providing `virt=2.0` satisfies `virt>=2.0`; the package's own version is ignored once matching through `provides`.
5. **Provision version strings are compared with the normal libalpm version rules.** In particular, when either side omits `pkgrel`, release comparison is skipped (see `docs/research/version-model.md`). Thus provision `virt=2.0` compares equal to bound `2.0-1`; provision `virt=2.0` does not satisfy `virt>2.0`; a bound without release/soarch may match versions with differing release/soarch components.
6. **Invalid provision operators:** `provides=('foo>=1')` is rejected by makepkg lint because contains `<`/`>` [2][18]. If such malformed metadata is loaded by libalpm, its parsed `mod` is `GE` (not `EQ`); `provision_matches` therefore rejects it for a versioned dependency, while an unversioned dependency `foo` still matches by name only because `ANY` checks only the name. pscku should reject malformed provisions rather than relying on this behavior.
7. **Same-name/self-provide edge case:** `_alpm_depcmp` ORs literal and provides matching, so a package whose literal version fails can still match via its own `provides` in an in-memory list check. However, `resolvedep` first tries the literal candidate and then skips packages whose package name equals the dependency name during provider scanning [5]. Therefore a self-provide cannot rescue a failed literal lookup in the repository resolver. Arch package guidelines also say not to add the package's own `$pkgname` to `provides` [16]. Strict ingestion should reject/warn on self-provides and resolver tests must not assume `_alpm_depcmp` alone equals repository resolution.

### 3.3 Soname-style provides

Arch's shared-library convention is produced by Arch tooling rather than by a special libalpm object type:

- `find-libprovides(1)` and `find-libdeps(1)` document the output format `<soname>=<soversion>-<soarch>`. Their shared implementation `src/find-libdeps.in` extracts the ELF `DT_SONAME` (e.g. `libfoo.so.1.2.3` -> soname base `libfoo.so`, soname version `1.2.3`), reads ELF class `32`/`64` into `soarch`, and emits e.g. `libfoo.so=1-64` or `libfoo.so=1-32` [15].
- Arch's packaged `makepkg` also retains the legacy `find_libdepends`/`find_libprovides` functions. Arch packaging reverse-applies upstream removal commit `354a300c` (`makepkg: remove libdepends and libprovides`, 2021-12-29) via its `revertme-...` patch; on this host `/usr/bin/makepkg` from `pacman 7.1.0.r9.g54d9411-4` therefore converts a bare `provides=('libfoo.so')` entry into `libfoo.so=<soversion>-<soarch>` from the matching ELF shared object's SONAME/class (warning and falling back to the bare name when no shared object/SONAME is found), and similarly rewrites bare `depends=('libfoo.so')` entries using binaries in the built package [2][20]. Upstream `v7.1.0` itself does not contain those functions, so auto-detection behavior depends on whether the build uses Arch's patched makepkg or invokes devtools separately [15][20].
- Example on the verified host: actual soname `libalpm.so.16` on ELF64 -> package provides `libalpm.so=16-64`; consumer dependency is `libalpm.so=16-64` [1 local metadata].
- `PKGBUILD(5)` documents that a provision name that looks like a library (ends in `.so`) can have its version appended by makepkg, and that manual versioning disables detection [2]. The resulting metadata is still a normal `name=version` provision.

**Important libalpm interpretation:** libalpm does not parse soname semantics. It sees name `libalpm.so`, operator `EQ`, version string `16-64`, and compares it with `alpm_pkg_vercmp`. There is no architecture-aware check beyond what the string comparison provides. `-64` is the ELF class per devtools, not a semantic pkgrel, although version.c treats the part after the last hyphen as a release component when both sides supply one. Practical rules for pscku:

- Use exact `=` constraints for soname dependencies (e.g. `libfoo.so=1-64`) when matching provider metadata generated by devtools.
- Do not accept a loose constraint such as `libfoo.so>=1` as proof of the intended ABI/architecture; release-skip comparison can accept `libfoo.so=1-32` for a constraint `>=1`.
- Preserve the raw provision string in data/diagnostics; do not rewrite `-64` or normalize soname versions in storage.
- Soname matches are just `provides` evidence; they do not add ELF inspection or binary-level verification to pscku.

## 4. `conflicts` and `replaces` semantics

### 4.1 Conflicts

Source: `lib/libalpm/conflict.c`, `lib/libalpm/sync.c` [5][6][7].

- A package's `conflicts` array is checked against other packages using `_alpm_depcmp(pkg2, conflict)` [7]. `_alpm_depcmp` includes both literal match and provider match, so a conflict entry `foo` conflicts with:
  - a package literally named `foo` (any version for unversioned conflict; satisfying version for a versioned conflict), and
  - a package with `provides` entry `foo` (or versioned `foo=v` when the conflict is versioned and the provision has `=`;
    an unversioned provision cannot satisfy a versioned conflict).
- The check skips the package whose own name equals the current package name (`strcmp(pkg1->name, pkg2->name) == 0`) [7]. Thus a self-conflict entry `conflicts=('pkg1')` on `pkg1` does not trigger against itself; upstream `depconflict100.py` verifies `pkg1` with self-conflict installs successfully [14]. Arch package guidelines say not to add `$pkgname` to `conflicts` [16].
- `conflicts` is evaluated after dependency resolution as two groups:
  1. **Inner conflicts** among `trans->add` target packages (`_alpm_innerconflicts`). If package A conflicts with B, `sync.c` attempts a narrow resolution: if `_alpm_depcmp(A, dep B)` succeeds (A literally provides/satisfies B's package name), B is removed from the transaction target list with a warning; else if `_alpm_depcmp(B, dep A)` succeeds, A is removed. Otherwise pacman errors with `unresolvable package conflicts detected` (`ALPM_ERR_CONFLICTING_DEPS`) [6]. This special case is why packages such as replacement-style packages may provide a name while conflicting with it; it is not a general provider solver.
  2. **Outer conflicts** between `trans->add` and the installed local database (`_alpm_outerconflicts`). Local packages with the same name as a transaction target are excluded from the local comparison by name diff, so upgrading a local provider that used to provide a conflicting name does not produce a stale conflict (`depconflict120.py`) [6][14]. Otherwise pacman asks whether to remove the installed conflicting package; the default is **no** (`noyes`), so `--noconfirm` refuses removal and the transaction fails (`ALPM_ERR_CONFLICTING_DEPS`), while an explicit interactive/flag answer can elect removal [10][11]. The callback for `--print` defaults conflict answer to no as well.
- Conflicts do not prompt for an alternative provider and do not cause dependency resolution to revisit a provider choice. If the selected dependency provider conflicts with an installed package or another target, resolution has already happened; the conflict phase prompts/fails or applies the narrow same-name/provide removal rule above.
- `--assume-installed` is not real installation metadata; it adds artificial provisions used by `alpm_checkdeps` (`_alpm_depcmp_provides` against `handle->assumeinstalled`) so dependency checks can pass [5]. pscku should not use it to mask real conflicts or silently satisfy missing dependencies.

### 4.2 Replaces

Source: `lib/libalpm/sync.c` `check_replacers` / `alpm_sync_sysupgrade` [6]; documentation [2][17].

- `replaces` is checked only by `alpm_sync_sysupgrade` (`pacman -Su`/`-Syu`), not by ordinary `-S` target installation and not by dependency resolution. `PKGBUILD(5)` explicitly says sysupgrade is currently the only pacman operation that uses the field; a normal sync or upgrade does not use its value [2].
- For each installed local package, sysupgrade scans eligible sync databases (those with `Usage` including `Upgrade`, in configuration order). `check_replacers` examines sync package caches; for each sync package's `replaces` entries it uses `_alpm_depcmp_literal(lpkg, replace)`, i.e. only the installed package's **literal `pkgname` and its own version** for versioned replaces. A package that merely `provides` the old name is not matched by `replaces` [6]. The scan stops at the first eligible sync database that yields at least one accepted replacer for that local package; all matching replacers in that database are collected, and later databases are not consulted for that local package [6][14].
- If a sync package has a matching `replaces` entry, libalpm asks `ALPM_QUESTION_REPLACE_PKG` (default replace flag `0` in the libalpm question struct; pacman's callback uses `yesno`, default yes; `--print` sets replacement answer yes so previews show replacements; `IgnorePkg`/`IgnoreGroup` skip replacement with a warning) [6][10][11]. If accepted, the replacement sync package is added to the transaction and its `removes` list receives the old local package; if an explicit package is being replaced by another, the old package's explicit install reason is preserved [6].
- All matching replacers in that selected sync database are collected (upstream `replace104.py` splits a replaced package across multiple replacement packages); `replaces` is not limited to a one-to-one rename.
- `replaces` is not a conflict and does not make the old package's dependencies satisfied. A rename pattern typically:
  - declares `replaces=('old')` (and versioned `conflicts=('old<...')` as needed) so sysupgrade replaces old installations and ordinary installs do not leave a co-installable conflict;
  - declares `provides=('old=version')` if other packages may still depend on the old name, because dependencies are satisfied by `depends`/literal name or `provides`, not `replaces`;
  - relies on `conflicts` (not `replaces`) for ordinary `-S` conflict handling.
  Upstream `replace100.py` demonstrates a replacement plus `conflicts`/`provides` satisfying a dependency chain during `-Su` [14]; `replace103.py` covers a provider-related replacement case.
- If a replacement candidate is ignored or the user declines replacement, libalpm skips it; it does not fall back to another provider because `replaces` is not a dependency-selection mechanism.
- `replaces` does not apply to package-file `-U`/`--upgrade` operations; the sysupgrade scan is the only consumer in the source.

## 5. How libalpm/pacman resolves and selects providers

### 5.1 Entry points and roles

| API / path | Role | Selection behavior |
|---|---|---|
| `alpm_find_satisfier(pkgs, depstring)` | Find a satisfier in an in-memory package list | `find_dep_satisfier` scans list order, first package where `_alpm_depcmp(pkg, dep)` is true (literal **or** provides). Used by checks and by `alpm_checkdeps`. |
| `alpm_find_dbs_satisfier(handle, dbs, depstring)` | Explicit target resolution (`pacman -S` target path in `src/pacman/sync.c`) | Calls `resolvedep(..., prompt=1)`; literal-first across DBs, then providers; installed provider returned early; otherwise provider question if multiple. |
| `_alpm_resolvedeps(handle, localpkgs, pkg, preferred, packages, rem, data)` | Recursive dependency pull for transaction targets | Greedy; adds package and its dependencies to `packages`; checks already-selected and preferred packages before remote lookup; no backtracking across provider choices. |
| `alpm_checkdeps(handle, pkglist, remove, upgrade, reversedeps)` | Check unsatisfied local/transaction dependencies | For each package in `upgrade`, checks `upgrade` list first, then untouched local `dblist`, then `--assume-installed` provisions; returns `alpm_depmissing_t` entries. `reversedeps` checks dependencies of untouched local packages against modified packages. |
| `alpm_sync_sysupgrade` | Full system upgrade target selection | Applies `replaces` before literal same-name upgrade check per local package, as described in Section 4.2. |
| `_alpm_innerconflicts` / `_alpm_outerconflicts` | Conflict phase after dependency resolution | Provider-aware conflicts, prompt/fail; no provider-selection backtracking. |

References: [5][6][7][8][12].

### 5.2 `resolvedep` algorithm in detail

Source: `lib/libalpm/deps.c` `resolvedep` [5], with repository order from `pacman.conf(5)` [3] and cache sorting from `be_sync.c`/`package.c` [8][9].

```text
resolvedep(handle, dep, dbs, excluding, prompt):
    # 1. literal package-name pass
    for db in dbs in configured order:
        if not (db.usage & (ALPM_DB_USAGE_INSTALL | ALPM_DB_USAGE_UPGRADE)):
            continue
        pkg = db.lookup_by_name(dep.name)       # exact cache lookup; one package per name
        if pkg exists and pkg.name not in excluding and literal_matches(pkg, dep):
            if pkg is ignored:
                if prompt: ask install_ignored(pkg)   # interactive question
                else: log warning and treat as skipped
                if not accepted: mark ignored; continue
            return pkg
    # 2. provides pass (literals with same name already tried and are skipped here)
    providers = []
    for db in dbs in configured order:
        if not (db.usage & (ALPM_DB_USAGE_INSTALL | ALPM_DB_USAGE_UPGRADE)):
            continue
        for pkg in db.pkgcache ordered by strcmp(pkg.name):   # bytewise package name
            if pkg.name == dep.name: continue
            if pkg.name in excluding: continue
            if not any(provision_matches(prov, dep) for prov in pkg.provides): continue
            if pkg is ignored:
                handle ignored question/policy (see below)
                if not accepted: mark ignored; continue
            if pkg.name is present in handle.db_local (by package name):
                return pkg                      # early return; no prompt, stop scanning
            providers.append(pkg)
    if providers is empty:
        error = ignored ? ALPM_ERR_PKG_IGNORED : ALPM_ERR_PKG_NOT_FOUND
        return NULL
    if len(providers) == 1:
        return providers[0]
    ask select_provider question with providers and default use_index = 0
    if valid index selected: return providers[index]
    return NULL
```

Key ordering facts:

- **Repository order is configuration order, including expanded `Include` semantics.** `pacman.conf(5)` states that repositories listed first take precedence over later ones when packages in two repositories have identical names, regardless of version number [3]. `resolvedep` iterates `handle->dbs_sync` in that order and filters by `Usage & (Install|Upgrade)`.
- **Within a repository, sync database package caches are sorted by package name `strcmp`.** `be_sync.c` calls `alpm_list_msort(db->pkgcache->list, count, _alpm_pkg_cmp)` after loading; `_alpm_pkg_cmp` is `strcmp(pkg1->name, pkg2->name)` [8][9]. Provider traversal is therefore deterministic: repository priority first, then C-locale bytewise package name. Version is never used to sort providers.
- **Literal candidates beat providers globally.** The literal loop spans all eligible repositories before the provider loop begins. A literal package in a lower-priority repository beats a provider in a higher-priority repository if the literal satisfies the constraint.
- **An installed provider name short-circuits the provider scan.** If a provider candidate's package name exists in the local database, `resolvedep` returns that sync candidate immediately (whether it is in the first repository or a later one), before collecting later providers and without showing the provider question. This is verified by `provision002.py` (installed `pkg2` chosen over alphabetically earlier `pkg1`) and `provision003.py` (installed provider in `sync2` chosen over non-installed provider in `sync`) [14]. The returned object is the sync-database candidate (so it may represent an upgrade/install), not a copy of the local package. Note that if the local package itself already satisfied the dependency, `alpm_checkdeps` would normally have skipped resolution; this path occurs when the sync candidate is needed (for example a newer versioned provide) or the provider is chosen for an explicit target.
- **IgnorePkg handling differs by call site.** `resolvedep`'s `prompt` parameter applies to `IgnorePkg`/`IgnoreGroup` for a package candidate, not to provider ambiguity. `alpm_find_dbs_satisfier` passes `prompt=1` (ask about ignored target package); `_alpm_resolvedeps` passes `prompt=0` (log warning and skip ignored provider candidates) [5][12]. The provider-selection `QUESTION` is still issued for multiple providers in dependency resolution. `IgnorePkg`/`IgnoreGroup` are also skipped during sysupgrade replacement checks [6].
- **Explicit repository target:** `src/pacman/sync.c` detects `repo/package`; it temporarily ORs `ALPM_DB_USAGE_INSTALL` into that DB's usage, passes a single-DB list to `process_targname`/`alpm_find_dbs_satisfier`, and restores usage afterward [12]. This is why an explicitly named repository can be used even if its normal `Usage` does not include install, while other repositories are not considered for that target.
- **`--print` and `--noconfirm` defaults:** In pacman's callback, `config->print` makes provider questions use default `use_index = 0` (first); otherwise `select_question(count)` has `preset = 1` (displayed “default=1”) and returns index `0` for empty input/EOF or `--noconfirm`; with no question callback at all, libalpm's question struct initializes `use_index = 0` [5][10][11]. Interactive selection displays providers numbered in candidate order; `select_display` groups consecutive providers by repo [11]. Thus the default provider is the first candidate in repository/name order, except the installed-provider early return above.
- **Errors:** missing satisfier returns `ALPM_ERR_PKG_NOT_FOUND`; only-ignored candidates returns `ALPM_ERR_PKG_IGNORED`; dependency resolution converts this to `ALPM_ERR_UNSATISFIED_DEPS` with `alpm_depmissing_t` entries when top-level resolution fails. `pacman -T` reports missing dependency strings and exits `127` (see `pacman(8)`/existing backend research), while general sync/transaction failures exit nonzero [1].

### 5.3 `_alpm_resolvedeps` recursion and no-backtracking behavior

Source: `lib/libalpm/deps.c` `_alpm_resolvedeps` [5]; call site in `sync.c` [6].

```text
_alpm_resolvedeps(handle, localpkgs, pkg, preferred, *packages, rem, *data):
    if pkg.name already in *packages: return 0
    packages_copy = copy(*packages)
    *packages = append(*packages, pkg)
    missing = alpm_checkdeps(handle, localpkgs, rem, upgrade=[pkg], reversedeps=0)
    for miss in missing in depends-array order:
        if find_dep_satisfier(*packages, miss.depend): continue
        spkg = find_dep_satisfier(preferred, miss.depend)
        if spkg is NULL:
            spkg = resolvedep(handle, miss.depend, handle.dbs_sync, excluding=*packages, prompt=0)
        if spkg exists and _alpm_resolvedeps(handle, localpkgs, spkg, preferred,
                                             packages, rem, data) == 0:
            continue
        else if resolvedep(handle, miss.depend, dbs=[local], excluding=rem, prompt=0) exists:
            continue
        else:
            record unresolved miss in data
            ret = -1
    if ret != 0:
        free *packages and restore packages_copy   # rollback this subtree only
    return ret
```

Properties and implications:

1. **Missing dependencies are processed in package `depends` array order**, and top-level transaction packages are processed in `trans->add` order in `_alpm_sync_prepare` [6]. `preferred` is the `trans->add` target list, so targets the user already requested are preferred over pulling a remote provider, scanning preferred in list order. Already-resolved packages are searched first (`*packages`), also in insertion order.
2. **Recursive pull is greedy.** It picks one provider for a missing dependency and recurses. If that provider's own dependency cannot be satisfied (or its subtree fails), the parent does **not** call `resolvedep` again for a different provider. The only fallback is a local-database lookup (excluding removal list); otherwise the dependency is marked unresolved. Any packages added in the failed recursive call are rolled back from `packages` via its `packages_copy`.
3. **Conflicts are checked later.** After dependency resolution (and optional skipping of unresolvable top-level targets), `_alpm_sync_prepare` runs inner/outer conflict checks [6]. A selected provider that conflicts with another target or installed package can make the transaction fail even when an unselected provider would have worked; there is no solver retry with the alternative.
4. **Multiple constraints on one virtual name are checked independently, not co-satisfied.** `alpm_checkdeps` returns one missing entry per dependency and `find_dep_satisfier` finds a satisfier for each; nothing requires the same package to satisfy both. Upstream `deprange001.py` describes the desired rule as “dependency ranges should be satisfied by the same package” and its rules expect failure (`PACMAN_RETCODE=1`, `!PKG_EXIST=pkg3`) for separate packages providing `dependency=2` and `dependency=5` under constraints `dependency>=3` and `dependency<=4`. It is marked `expectfailure = True`, however, so pactest records it as a known expected failure (TODO/xfail): current libalpm source actually lets `dependency<=4` and `dependency>=3` be satisfied by different local providers, so the transaction succeeds and the test rules fail as expected [14]. Do not assume pacman enforces a single package for repeated virtual constraints; any pscku stricter check is a deliberate policy divergence and should be labeled as such.
5. **Dependency cycles do not fail dependency resolution.** `dep_graph_init` builds edges via `_alpm_depcmp` and `_alpm_sortbydeps` detects processing-state cycles, logging a debug message (for example `A will be installed before its B dependency`) while still producing an order [5]. Cycles in provider chains are likewise resolved by the `packages` membership check (`if pkg.name in *packages: return 0`) rather than rejected.
6. **The package list is keyed/found by package name in resolution (`alpm_pkg_find`), not by version.** You cannot install two versions of the same package name in one transaction; provider exclusion also uses package name. A package whose name is already selected is not selected again as a separate candidate even if another repository has a higher version; repository order/explicit target determines the candidate passed in.
7. **No version optimizer:** `resolvedep` tests versions only as eligibility constraints. It does not compare candidate versions to choose a provider, does not prefer newer versions across repos, and does not choose a provider by popularity/installed version. An installed provider *name* short-circuit is the only special preference, and it can cause the sync candidate for an already-installed package name to be selected.

### 5.4 Greedy vs. backtracking tradeoffs

| Aspect | Pacman/libalpm greedy resolver (reference) | Full/backtracking solver (not what pacman does) |
|---|---|---|
| Provider choice | One candidate selected by literal-first, repo order/name order, installed-name short-circuit, prompt/default. | Tries alternative providers when a choice leads to missing dependencies or conflicts. |
| Conflicts | Detected after dependency resolution; narrow same-name/provide target removal or user prompt/failure. | Can reject a candidate combination early and search another assignment. |
| Failure on solvable set | Possible when the default/first provider has a missing dep or conflict while another provider would succeed. | Can find such a solution, but may choose providers/removals pacman would not. |
| Determinism | High if repository order, package cache order, prompt/default, and IgnorePkg rules are pinned; still depends on user answers and installed package-name set. | Deterministic only with an explicit candidate ordering and search budget; complexity can grow exponentially with alternatives/conflicts. |
| Compatibility | Matches actual pacman transactions and previews; delegates transaction semantics cleanly. | Diverges from pacman prompts/defaults and could produce a plan pacman will not execute without explicit choices. |
| Recommendation for pscku | **Default policy.** Preserve and expose its ordering/ambiguity; for actual transactions let pacman execute. | **Optional advisory only, off by default.** Bounded search may suggest “pacman's default fails, but provider B would work if selected”; never silently substitute it in the transaction path. |

Implementation tradeoff guidance:

- Use a normalizer/validation layer and explicit `ProviderPolicy` rather than hiding policy in a generic `find_provider` helper.
- Keep diagnostics rich enough to explain pacman's answer: `literal` vs `provides`, matched provision string, repository rank, candidate package version (for display only), whether candidate package name is installed, whether ignored, and whether multiple candidates existed.
- If pscku later adds an advisory solver, use the deterministic candidate order below as the search branching order, cap visited nodes/time, ignore destructive local removals in suggestions, and present the result as an alternative requiring explicit user selection. Do not automatically translate alternative solutions into `pacman` arguments that bypass normal conflicts/prompts.

## 6. Recommended pscku provider-selection contract and deterministic algorithm

### 6.1 Inputs and validation

```text
ResolveContext:
    eligible_repos: list of sync repos in effective pacman.conf order
                    (Include-expanded; Usage includes Install/Upgrade;
                     explicit repo target restricts list to that repo)
    installed_names: set of local package names
    excluded_names: set of package names already in transaction/resolution or remove list
    selected_packages: ordered list of packages already chosen for the transaction
    preferred_targets: ordered list of explicit targets (trans->add order)
    policy: PACMAN_PARITY | REQUIRE_EXPLICIT
    ignore_policy: caller-provided decision for IgnorePkg/IgnoreGroup candidates

ProviderCandidate:
    package_ref, repository, repo_rank, pkg_name, pkg_version,
    matched_provides (raw provision entries satisfying dep),
    installed_name (bool), ignored (bool)

Choice =
    Chosen(package_ref, via=LITERAL|PROVIDES, candidates=...)
  | Ambiguous(dependency, ordered_candidates)
  | Missing(dependency, reason=NOT_FOUND|IGNORED)
  | InvalidMetadata(reason)
```

Validation rules (strict mode for pscku-created/CLI data; compatibility mode may record malformed upstream metadata separately):

- Names: non-empty, `PKGBUILD(5)` charset, not starting `-` or `.`; compare byte-exact/ASCII.
- Dependency/conflict/replaces strings: parse one of `>=`, `<=`, `=`, `>`, `<` or no operator; require non-empty name and (when operator present) non-empty bound; reject whitespace, empty bounds, multiple operators, and unsupported characters that could be reinterpreted as operators.
- Provisions: require `name` or `name=version`; reject `<`, `>`, `>=`, `<=`; preserve raw version string; validate full version syntax (`epoch:` optional, `pkgver` optional `-pkgrel`). Versioned provides with partial release are legal input strings but must retain release-presence semantics.
- `optdepends`: parse dependency core before first `": "`; store remainder as description; never feed description into resolver matching.
- Never convert versions to numbers/floats/SemVer, never hash/equate by `vercmp` equality, and never truncate epoch; reuse `docs/research/version-model.md` rules and `vercmp` compatibility tests.

### 6.2 Deterministic candidate ordering and tie key

For an eligible dependency after literal-name search:

1. Enumerate providers by iterating `eligible_repos` in effective configuration order, then each repository's package cache ordered by raw package name using C-locale bytewise `strcmp` (the libalpm order). Skip `pkg.name == dep.name` and `pkg.name in excluded_names`. Include only packages where at least one `provides` entry satisfies `dep` per Section 3.2.
2. **Display/prompt order** is this scan order: `(repo_rank, pkg_name_bytes)` ascending. `repo_rank` is the 0-based position of the repo in the effective eligible list. Package order is raw ASCII bytes, not locale collation and not version order. Duplicate package names can occur in different repositories; repo_rank disambiguates. If malformed data yields two records with the same `(repo_rank, pkg_name)` key, reject as database integrity error; do not tie-break by version.
3. **Pacman default/automatic winner** is:
   - the earliest **installed-name** candidate in scan order if any candidate's `pkg_name` is in `installed_names` (libalpm early-return behavior), otherwise
   - the first candidate in scan order.
   Equivalently, choose the minimum by:
   ```text
   key(c) = (c.installed_name ? 0 : 1, c.repo_rank, raw_bytes(c.pkg_name))
   ```
   Note this deliberately models the installed-name short-circuit, not "highest version" and not "installed package version matches". The installed-name flag is about the candidate package name existing in the local database.
4. **Prompt/ambiguity list:** if no installed-name early return occurred and multiple candidates exist, list all candidates in `(repo_rank, pkg_name_bytes)` order. If pacman parity is requested, pacman would prompt; default index 0 and `--print`/`--noconfirm` default index 0 as verified in Section 5.2.
5. **`REQUIRE_EXPLICIT` policy:** after literal/selected/preferred checks, if the provider candidate list has length > 1, return `Ambiguous` with all candidates in scan order, including installed-name flags and match details. If length 1, return it. This is the recommended default for pscku's planner API; callers can resolve ambiguity only by choosing an exact candidate or switching explicitly to `PACMAN_PARITY`. (`PACMAN_PARITY` and `REQUIRE_EXPLICIT` intentionally differ when multiple providers exist and one is installed-name; document this in API/UI.)
6. **IgnorePkg:** do not silently discard or auto-install ignored candidates. Treat each skipped candidate as a structured `ignored` diagnostic. For `PACMAN_PARITY`, mirror libalpm call-site semantics: explicit target lookup may ask (default yes in pacman's `yesno`), dependency resolution skips with warning; noninteractive wrappers should not invent a different default.

### 6.3 Provider-selection pseudocode

```text
function choose_satisfier(dep, ctx):
    validate(dep, ctx) or return InvalidMetadata

    # Literal pass: all eligible repos first
    for db in ctx.eligible_repos:                      # config rank order
        p = db.lookup_by_name(dep.name)
        if p and p.name not in ctx.excluded_names and literal_matches(p, dep):
            if ctx.ignore_policy.skip(p, source=ctx.lookup_kind):
                continue
            return Chosen(p, via=LITERAL)

    # Providers pass
    candidates = []
    for db in ctx.eligible_repos:
        for p in db.package_cache_sorted_by_name_bytes():
            if p.name == dep.name or p.name in ctx.excluded_names:
                continue
            matched = [prov for prov in p.provides if provision_matches(prov, dep)]
            if matched is empty:
                continue
            if ctx.ignore_policy.skip(p, source=ctx.lookup_kind):
                record_ignored(p)
                continue
            c = ProviderCandidate(p, db, rank(db), p.name, p.version,
                                  matched, p.name in ctx.installed_names, false)
            if ctx.policy == PACMAN_PARITY and c.installed_name:
                return Chosen(p, via=PROVIDES, default_winner=c)
            candidates.append(c)

    if candidates is empty:
        return Missing(dep, ignored_seen ? IGNORED : NOT_FOUND)
    if len(candidates) == 1:
        return Chosen(candidates[0], via=PROVIDES)
    if ctx.policy == REQUIRE_EXPLICIT:
        return Ambiguous(dep, candidates)
    # PACMAN_PARITY: first in (repo_rank, name) is default/prompt index 0
    return Chosen(candidates[0], via=PROVIDES,
                  ambiguity=ParityDefault(candidates, default_index=0))
```

Clarification for callers that maintain a full ordered prompt list even in `PACMAN_PARITY`: collect all candidates for display/diagnostics but mark the installed-name early-return candidate as the automatic winner and suppress the prompt as libalpm does. Never expose a candidate as “highest/best” unless that is only a display sort, not selection policy.

### 6.4 Resolution flow for pscku planning

```text
resolve_package(pkg, state):
    if pkg.name in state.packages_by_name: return Existing(state.packages_by_name[pkg.name])
    rollback = copy(state)
    add pkg to state.selected_packages
    missing = checkdeps([pkg], localpkgs, remove, selected=state.selected_packages,
                        preferred=state.preferred_targets, assume_installed)
    for miss in missing ordered by pkg.depends array:
        if p = first_satisfier(state.selected_packages, miss):
            continue
        if p = first_satisfier(state.preferred_targets, miss):
            continue
        choice = choose_satisfier(miss, state.ctx)
        switch choice:
          Missing: record miss; fail
          Ambiguous: return Ambiguous(choice)
          Chosen p:
              if resolve_package(p, state) fails:
                  # parity: do not try next provider
                  record miss_with_provider_failure(p); fail
    return Ok
    on failure restore rollback  # subtree rollback, matching libalpm
```

Precision notes:

- `first_satisfier` uses the same `_alpm_depcmp` predicate (literal OR provides), scanning the ordered list and returning the first match. In `PACMAN_PARITY`, match libalpm's order: selected packages first, then preferred explicit targets, then repository `resolvedep`; local-database fallback occurs only as in Section 5.3. In `REQUIRE_EXPLICIT`, return `Ambiguous` instead of silently choosing among multiple provider candidates.
- After dependency resolution, run replacement (if sysupgrade mode) and conflict phases separately as described in Sections 4 and 5. Do not treat `replaces` as satisfying dependencies and do not treat `provides` as removing conflicts.
- For actual transactions, prefer invoking pacman with explicit user-selected targets or letting pacman perform its own prompts/preview. A pscku planner can use its model to explain choices, but must not claim it simulates hooks/scriptlets/`--noconfirm` nuances beyond the pacman path.

### 6.5 Optional advisory bounded backtracking (separate API, off by default)

```text
advisory_search(unsatisfied_deps, state, budget):
    if all deps satisfied and no destructive conflict:
        yield state.plan
    dep = first unsatisfied dep in deterministic order
    for candidate in all_eligible_providers(dep) ordered by key(c):
        if budget exhausted: stop
        if candidate already selected and cannot satisfy: continue
        push candidate
        recurse on its dependencies and remaining deps
        if success: yield plan
        pop/rollback
    return exhausted/failed
```

Use only for an advisory "alternative provider may work" message; present selected provider list and reason pacman's default fails. Do not convert `Ambiguous` or search results into hidden pacman flags (`--nodeps`, `--assume-installed`, automatic `--noconfirm` conflict removals, etc.). Full solver correctness for real transactions is out of scope for pscku's CLI wrapper layer.

## 7. Fixture-based test matrix

The matrix below is a proposed deterministic fixture specification for pscku's parser/matcher/planner tests. It does not run transactions or require root. `R1`/`R2` denote sync repositories in configured order; `L` denotes installed local database; `pkgname=version` is package metadata; braces list relation fields. `PACMAN_PARITY` means expected libalpm/pacman behavior; `REQUIRE_EXPLICIT` is pscku's recommended planner policy. `Basis` identifies documentation, source, or upstream test.

### 7.1 Basic fields and versioned/unversioned matching

| ID | Fixture | Query/dependency | Expected libalpm/pacman | pscku contract | Basis |
|---|---|---|---|---|---|
| `BAS-01` | `R1:foo=1.0-1` | target/dependency `foo` | literal `foo` selected | `Chosen LITERAL` | `resolvedep`; `PKGBUILD(5)` |
| `BAS-02` | `R1:foo=2.0-1` | dependency `foo>=2` | literal `foo` satisfies | `Chosen LITERAL` | `_alpm_depcmp_literal` |
| `BAS-03` | `R1:foo=1.0-1`; no providers | dependency `foo>=2` | unresolved (`UNSATISFIED_DEPS`/not found) | `Missing`; strict parse accepts valid strings | `_alpm_depcmp_literal` |
| `BAS-04` | `R1:foo=1.0-1`, `R2:foo=2.0-1` | dependency `foo>=1` | `R1/foo=1.0-1` selected; repo order beats higher version | `PACMAN_PARITY` selects R1; `REQUIRE_EXPLICIT` still Chosen (only literal match) | `pacman.conf(5)`; `resolvedep` |
| `BAS-05` | `R1:foo=1.0-1`, `R2:foo=2.0-1` | dependency `foo>=2` | R1 literal fails; R2 literal selected | same | literal loop spans repos, `resolvedep` |
| `BAS-06` | `R1:app=1-1 {optdepends=[foo>=1: extra feature]; makedepends=[gcc]; checkdepends=[python]}` | install/target `app`; dependency resolver check | `app` installs without pulling `gcc`, `python`, or `foo`; optdepends description retained (`extra feature`), not resolved | parser separates fields; runtime dependency list only `app.depends` | `PKGBUILD(5)`; `be_sync.c` |
| `BAS-07` | `R1:app=1-1 {optdepends=[foo: for bindings]}` | parse fixture | name `foo`, desc `for bindings`, mod `ANY`; no dependency requirement | `DependencySpec` with description; not in runtime plan | `alpm_dep_from_string`; lint; `PKGBUILD(5)` |

### 7.2 Provides: versioned, unversioned, invalid, and self-provides

| ID | Fixture | Query/dependency | Expected libalpm/pacman | pscku contract | Basis |
|---|---|---|---|---|---|
| `PRO-01` | `R1:p=1-1 {provides=[virt]}` | dependency `virt` | `p` selected via provides | `Chosen PROVIDES`, matched `virt` | `_alpm_depcmp_provides` |
| `PRO-02` | `R1:p=1-1 {provides=[virt]}` | dependency `virt>=1` | unresolved; unversioned provide cannot satisfy versioned dep | `Missing` | `provision010.py`; source |
| `PRO-03` | `R1:p=1-1 {provides=[virt=1.0-2]}` | dependency `virt>=1.0-2` | `p` satisfies via provision version | `Chosen PROVIDES` | `provision011.py`; source |
| `PRO-04` | `R1:p=1-1 {provides=[virt=1.0-1]}` | dependency `virt>=1.0-2` | unresolved | `Missing` | `provision012.py`; source |
| `PRO-05` | `R1:p=9.9-1 {provides=[virt=2.0]}` | dependency `virt>=2.0` | `p` satisfies; own version `9.9-1` ignored | `Chosen PROVIDES` | `_alpm_depcmp_provides`; no own-version check |
| `PRO-06` | `R1:p=1-1 {provides=[virt=2.0]}` | dependency `virt=2.0-1` | matches; release ignored when provision omits pkgrel; `virt>2.0` fails | preserve raw strings; return match with warning/diagnostic about omitted release if desired | version-model `vercmp` release rule |
| `PRO-07` | `R1:p=1-1 {provides=[virt=1-1, other=3]}` | `virt` / `other=3` / `other>3` | first two satisfied by `p`; `other>3` unresolved | `Chosen` for first two; `Missing` for third | `_alpm_depcmp_provides` |
| `PRO-08` | `R1:foo=1.0-1 {provides=[foo=2.0]}` | dependency `foo=2.0` | `_alpm_depcmp` would see self-provide, but `resolvedep` literal fails version and provider scan skips same package name; remote resolution fails | strict ingestion rejects/at least flags self-provide; planner `Missing` under parity | `resolvedep` skip condition; source; `Arch package guidelines` |
| `PRO-09` | `R1:p=1-1 {provides=[virt>=1]}` | dependency `virt` and `virt>=1` | `virt`: matches by name (ANY ignores provision mod); `virt>=1`: not matched because provision mod != EQ | strict loader rejects invalid provision `<`/`>`; compatibility mode reports diagnostic and reproduces no-version-match | `provides.sh` lint; `_alpm_depcmp_provides` |
| `PRO-10` | `R1:a=1-1 {provides=[virt]}`, `R1:b=1-1 {provides=[virt]}` | dependency `virt` | provider prompt/list `[a,b]`; default index 0 -> `a`; interactive choice 2 -> `b` | `REQUIRE_EXPLICIT` returns `Ambiguous([a,b])`; parity mode returns `Chosen a` default | `resolvedep`; `select_question`; `select_display` |

### 7.3 Soname provides and ELF class strings

| ID | Fixture | Query/dependency | Expected libalpm/pacman | pscku contract | Basis |
|---|---|---|---|---|---|
| `SON-01` | `R1:libfoo=1.2-1 {provides=[libfoo.so=1-64]}` | dependency `libfoo.so=1-64` | satisfied exactly via provides | `Chosen PROVIDES` | devtools `find-libprovides`; host metadata for `pacman` |
| `SON-02` | same | dependency `libfoo.so` | satisfied via provides (`ANY` checks name only) | `Chosen PROVIDES` | `_alpm_depcmp_provides` |
| `SON-03` | `R1:libfoo=1.2-1 {provides=[libfoo.so=1-64]}` | dependency `libfoo.so=1-32` | unresolved (`64` vs `32` release mismatch under `=`); wrong ELF class | `Missing` | `find-libdeps.in`; version comparator |
| `SON-04` | `R1:libfoo=1.2-1 {provides=[libfoo.so=1-64]}` | dependency `libfoo.so=1` | matches by release-skip equality; pscku should flag loose soname bound | `Chosen` parity; warning/diagnostic for non-canonical exact soname constraint | version-model release rule; devtools format |
| `SON-05` | `R1:libfoo=1.2-1 {provides=[libfoo.so=1-32]}` | dependency `libfoo.so>=1` | comparator ignores release when bound omits it, so `>=1` succeeds despite `-32`; loose constraint does not enforce ELF64 | `Chosen` parity with warning; recommend exact `=1-64` | version-model; `find-libdeps.in` |
| `SON-06` | ELF64 `libalpm.so.16` metadata `%PROVIDES% = libalpm.so=16-64`; ELF32 `libbar.so.2` | parse/display | consumer exact target `libalpm.so=16-64` matches; ELF32 convention yields `libbar.so=2-32` | preserve raw; tests both `-64` and `-32` | host readelf/`desc`; `find-libdeps.in` |

### 7.4 Alternatives, repository order, installed short-circuit, and ambiguity

| ID | Fixture | Query/dependency | Expected libalpm/pacman | pscku contract | Basis |
|---|---|---|---|---|---|
| `ALT-01` | `R1:pkg1=1.0-2 {provides=[virt]}`, `R1:pkg2=1.0-2 {provides=[virt]}` | explicit target/dependency `virt`; no installed | candidates `[pkg1,pkg2]`; default/noconfirm/print picks `pkg1`; interactive 2 picks `pkg2` | `PACMAN_PARITY` default pkg1; `REQUIRE_EXPLICIT` Ambiguous ordered `[R1/pkg1,R1/pkg2]` | `resolvedep`; `provision001.py`; callback/util |
| `ALT-02` | same plus `L:pkg2=1.0-1 {provides=[virt]}` | target `virt` | provider scan hits `pkg2` with installed-name match and returns `R1/pkg2=1.0-2` immediately, no prompt, even though `pkg1` sorts earlier | parity selects `R1/pkg2`; `REQUIRE_EXPLICIT` returns `Ambiguous([R1/pkg1,R1/pkg2])` with `pkg2` flagged installed-name | `resolvedep` early return; `provision002.py` |
| `ALT-03` | `R1:pkg1=1.0-2 {provides=[virt]}`, `R2:pkg2=1.0-2 {provides=[virt]}`, `L:pkg2 {provides=[virt]}` | target `virt` | `R2/pkg2` sync candidate returned early; installed status across repos overrides scanning remaining providers | parity `R2/pkg2`; fixture documents installed-name outranking repo rank via early return | `resolvedep`; `provision003.py` |
| `ALT-04` | `R1:provider=1-1 {provides=[literal]}`, `R2:literal=1-1`, `L:provider=1-1 {provides=[literal]; conflicts=[literal]}` | target `literal` | literal pass across repos finds `R2/literal` before provider pass; outer conflict with installed provider is then prompted and default no; with explicit yes it is removed | `Chosen R2/literal LITERAL`; strict planner must surface the separate outer conflict and require explicit approval to remove installed provider | `resolvedep`; `provision004.py` |
| `ALT-05` | `R1:foo=1.0-1`, `R1:bar=2-1 {provides=[foo=2.0]}` (subcase A); add `R2:foo=3.0-1` (subcase B) | dependency `foo>=2` | A: R1 literal foo fails, provider `R1/bar` selected; B: literal pass finds matching `R2/foo` before provider pass, so `R2/foo` wins | test both subcases; preserves literal-before-provider and repository-order rules | `resolvedep` |
| `ALT-06` | `R1:a=1-1 {provides=[virt]}`, `R2:b=1-1 {provides=[virt]}`, both noninstalled | dependency `virt` | list `[R1/a,R2/b]`; default `R1/a`; repo priority wins | same; strict Ambiguous `[R1/a,R2/b]` | cache/name order + repo order |
| `ALT-07` | `R1:libfoo=1-1 {provides=[libfoo.so=2-64]}`, `R2:libfoo=2-1 {provides=[libfoo.so=1-64]}` | dependency `libfoo.so=1-64` | no literal `libfoo.so` package; R1 `libfoo` provider fails the version constraint, R2 `libfoo` provider satisfies it and is selected (per-provide filtering is not ordinary package-name repo shadowing) | match each provider entry against constraint; do not reject R2 merely because R1 has same package name | `resolvedep` literal/provider logic |
| `ALT-08` | `R1:p1=1-1 {provides=[virt]}`, `R1:p2=1-1 {provides=[virt]}`; config `IgnorePkg=p1` | dependency `virt` (not explicit target) | dependency resolution `prompt=0` logs ignoring p1 and skips it; selects p2; explicit target `virt` `prompt=1` asks install ignored p1 (default yes) | fixture covers both call-site policies; never silently auto-accept ignored packages in planner | `resolvedep`; `PKGBUILD`/`pacman.conf` IgnorePkg docs [3]; source |
| `ALT-09` | `R1:a=1-1 {provides=[virt]}`, `R2:b=1-1 {provides=[virt]}`; `R2` configured `Usage=Search` only | dependency/target `virt` | R2 skipped because `resolvedep` requires Install or Upgrade usage; only `R1/a` eligible; explicit `R2/b` target temporarily grants Install | parity: R1 only; explicit repo target R2/b works with temporary usage | `pacman.conf(5)` Usage; `resolvedep`; `src/pacman/sync.c` |

### 7.5 Conflicts and conflict/provider interactions

| ID | Fixture | Query/dependency | Expected libalpm/pacman | pscku contract | Basis |
|---|---|---|---|---|---|
| `CNF-01` | `R1:pkg1=1-1 {conflicts=[pkg1]}` | target `pkg1` | succeeds; self-conflict skipped | planner warning for non-guideline self-conflict, no conflict error | `depconflict100.py`; `check_conflict` |
| `CNF-02` | `R1:pkg1=1-1 {conflicts=[foo]}`, `L:foo=1-1` | target `pkg1` | outer conflict; prompt default no; `--noconfirm` fails with `CONFLICTING_DEPS`; interactive yes removes `foo` | `Conflict` result; no automatic conflict removal in strict mode | `sync.c`; callback `noyes` |
| `CNF-03` | `R1:pkg1=1-1 {conflicts=[foo]}`, `R1:pkg2=1-1 {provides=[foo]}` | target `pkg1 pkg2` | inner conflict because `conflicts` is provider-aware; no special removal unless one satisfies other's name; fails `unresolvable package conflicts` | conflict diagnostic identifies provider match; no provider backtracking | `check_conflict`; `sync.c` |
| `CNF-04` | `R1:pkg1=1-1 {conflicts=[virt>=2]}`, `R1:pkg2=1-1 {provides=[virt=2]}` | target `pkg1 pkg2`; compare provider `virt=1` | `virt=2` conflicts; `virt=1` does not | version-aware conflict predicate; fixture both pass/nonmatch | source; `depconflict110/111` analog |
| `CNF-05` | `R1:pkg1=1-1 {conflicts=[virt]}`, `R1:pkg2=1-1 {provides=[virt]}` | same but `pkg2` has unversioned provide | conflict still matches by provider name for unversioned conflict | explicit provider match diagnostic | `_alpm_depcmp_provides`; `check_conflict` |
| `CNF-06` | `R1:pkg1=1-1 {conflicts=[virt>=2]}`, `R1:pkg2=1-1 {provides=[virt]}` | target `pkg1 pkg2` | no conflict: versioned conflict requires versioned `=` provision | no conflict | `_alpm_depcmp_provides`; source |
| `CNF-07` | `R1:A=1-1 {conflicts=[B]}`, `R1:A=1-1 {provides=[B]}`, `R1:B=1-1` | target `A B` | inner conflict special resolution: B dropped from target list because A satisfies B's name; A installed; warning | expose warning and dropped target in preview; do not silently omit from explicit user report | `sync.c` lines 536–570 |
| `CNF-08` | `R1:pkg1=1-1 {conflicts=[imaginary]}`, `R1:pkg2=1.0-2`; `L:pkg2=1.0-1 {provides=[imaginary]}` | target `pkg1 pkg2` (upgrade transaction) | success; local old `pkg2` excluded from outer conflict because same name is in `trans->add` and new `pkg2` no longer provides `imaginary` | parity success; test prevents stale conflict from old local provider | `depconflict120.py`; `sync.c` |
| `CNF-09` | `L:pkg2=1.0-1 {provides=[imaginary]}`, `R1:pkg1=1-1 {conflicts=[imaginary]}` | target only `pkg1` | conflict; no auto-removal; default no/fail or interactive yes removes old provider | strict planner returns conflict requiring explicit decision | `sync.c` outer conflict question |
| `CNF-10` | `R1:T=1-1 {depends=[virt]; conflicts=[A]}`, `R1:A=1-1 {provides=[virt]}`, `R1:B=1-1 {provides=[virt]}` | target `T` | default provider first A; conflict phase T vs A fails `CONFLICTING_DEPS`; B not retried. User selecting B succeeds | parity default fails; strict planner Ambiguous before conflict; diagnostic notes B alternative may work (advisory only) | source; greedy analysis |

### 7.6 Replaces/sysupgrade fixtures

| ID | Fixture | Operation | Expected libalpm/pacman | pscku contract | Basis |
|---|---|---|---|---|---|
| `REP-01` | `L:old=4-1`; `R1:new=5-1 {replaces=[old]}` | `-Su` | replacement question default yes (pacman); `old` removed, `new` installed | sysupgrade replacement recognized from literal old name/version | `replace100` analog; `check_replacers` |
| `REP-02` | `L:old=4-1`; `R1:new=5-1 {replaces=[old<5]}` | `-Su` vs `-S new` | `-Su` replaces if accepted; `-S new` does not consult `replaces` | distinguish sysupgrade vs normal sync operations explicitly | `replace101/102`; `PKGBUILD(5)` |
| `REP-03` | `L:old=5-1`; `R1:new=5-1 {replaces=[old<5]}` | `-Su` | versioned replaces does not match old=5-1 | `Missing/no replacement` | `_alpm_depcmp_literal` |
| `REP-04` | `L:prov=1-1 {provides=[old]}`; `R1:new=5-1 {replaces=[old]}` | `-Su` | no replacement: `replaces` literal check fails (`prov` name != `old`); provides ignored | strict parser reports literal-only semantics; no replacement | `check_replacers`; `replace103.py` context |
| `REP-05` | `L:old=1-1`; `R1:r1=1-1 {replaces=[old]}`, `R1:r2=1-1 {replaces=[old]}`, `R1:r3=1-1 {replaces=[old]}` | `-Su` | all matching replacers from the first eligible sync DB yielding accepted replacers are added; old removed; later DBs not consulted for this local package | fixture expects multiple candidates, deterministic package-cache order, no single-provider assumption | `replace104.py`; `check_replacers` |
| `REP-06` | `L:util-linux-ng=2.18-1`; `L:mkinitcpio {depends=[util-linux-ng>=2.17]}`; `R1:util-linux=2.19-1 {replaces=[util-linux-ng]; conflicts=[util-linux-ng]; provides=[util-linux-ng=2.19]}`; `R1:mkinitcpio {depends=[util-linux-ng>=2.17]}` | `-Su` | succeeds only when replacement also provides old name satisfying dependent; replaces alone is not enough | planner must keep replacement/provides/conflicts distinct; test migration chain | `replace100.py`; `sync.c` |
| `REP-07` | `L:old=1-1`; `R1:new=1-1 {replaces=[old]}`; `R1:new` does not declare `conflicts=[old]` | `-S new` (normal sync) | `replaces` ignored; if old installed, normal install does not use replaces to remove it (may coexist if no conflicts/files issue) | explain `replaces` is not an install-time conflict/removal directive; recommend packager add `conflicts`/`provides` when needed | `PKGBUILD(5)`; ArchWiki PKGBUILD; source |

### 7.7 Missing, malformed, cycles, multi-constraint, and backtracking fixtures

| ID | Fixture | Query/dependency | Expected libalpm/pacman | pscku contract | Basis |
|---|---|---|---|---|---|
| `MIS-01` | no package/provides `virt` anywhere | target `virt` or dependency `virt` | explicit target: `PKG_NOT_FOUND`; dependency: `UNSATISFIED_DEPS` | structured `Missing` with missing dependency string and target owner; strict validation passes valid input | `resolvedep`; `sync.c`; `pacman(8)` |
| `MIS-02` | `R1:p=1-1` only | dependency `virt>=2` | missing, no provider | `Missing` with dep and no candidate list | `alpm_checkdeps` |
| `MAL-01` | fixture spec `depends=['foo>=', 'foo >1', 'foo=>1']` | strict parser | boundary rejection recommended (libalpm's permissive parser accepts empty/whitespace/ambiguous forms; see version-model) | structured `InvalidDependency`; compatibility parser diagnostic only, never silently converted to ANY | `deps.c` `alpm_dep_from_string`; version-model research |
| `MAL-02` | `provides=['foo>=1']` | parser/matcher | invalid per PKGBUILD(5)/lint; libalpm matching behavior is weird as PRO-09 | strict reject with field/element location | `provides.sh`; `_alpm_depcmp_provides` |
| `CYC-01` | `R1:A=1-1 {depends=[B]}`, `R1:B=1-1 {depends=[A]}` | target `A` | resolution succeeds for A+B; dependency sorter emits debug cycle warning; no rejection | resolve both once; report cycle as diagnostic only, do not loop | `_alpm_resolvedeps`; `_alpm_sortbydeps`; `dep_graph_init` |
| `MUL-01` | `L:p2 {provides=[dependency=2]}`, `L:p5 {provides=[dependency=5]}`; `R1:pkg3 {depends=[dependency>=3, dependency<=4]}` | install `pkg3` | both constraints are independently satisfied by different existing providers; libalpm source predicts transaction succeeds (upstream test rules expect failure but are marked `expectfailure=True` as a known xfail) | mirror pacman per-constraint checks; optional warning that no one package satisfies both is advisory only and must be labeled divergent | `deprange001.py`; `alpm_checkdeps` |
| `BT-01` | `R1:T=1-1 {depends=[virt]}`, `R1:A=1-1 {provides=[virt]; depends=[ghost]}`, `R1:B=1-1 {provides=[virt]}`, no `ghost` | target `T` noninteractive/default (or explicit target `virt`) | provider list `[A,B]`; default selects A; recursive resolution of A fails on `ghost`; parent does not try B; transaction fails (interactive choosing B would avoid). Explicit target `virt` resolves A directly and fails on `ghost` | T path fails with A's missing `ghost` plus T's unresolved `virt`; explicit-target path fails with missing `ghost`; strict mode reports Ambiguous before recursion and advisory can note B is viable | `_alpm_resolvedeps` recursion; source |
| `BT-02` | `R1:T=1-1 {depends=[virt]; conflicts=[A]}`, `R1:A=1-1 {provides=[virt]}`, `R1:B=1-1 {provides=[virt]}` (same as CNF-10) | target `T` default | A selected; conflict phase fails; B not retried | explicit ambiguity or conflict diagnostic; no silent backtrack | source |
| `EDGE-01` | `R1:T=1-1 {depends=[virt>=2]}`; `--assume-installed virt=2` | test-only check if supported | `alpm_checkdeps` treats artificial provision as satisfying dependency; not a real installed package and conflict checks still apply | pscku should expose separately/diagnose; never use to hide unresolved dependencies or in normal planner | `alpm_checkdeps` `_alpm_depcmp_provides(assumeinstalled)`; version-model |
| `EDGE-02` | `R1:T=1-1 {depends=[foo]}`; `L:foo=1-1` untouched | transaction installing unrelated package | dependency already satisfied; no provider prompt/selection | `SatisfiedByInstalled` (no provider candidates emitted) | `alpm_checkdeps` local `dblist` check |
| `EDGE-03` | `R1:T=1-1 {depends=[libfoo.so=1-64]}`; `R1:libfoo=2-1` (no `provides`) | dependency resolution | missing: package name `libfoo` alone does not satisfy `libfoo.so=1-64`; provider matching tests actual `provides` entries only | `Missing`; strict matcher must not infer a soname provide from pkgname or a `.so` file | `_alpm_depcmp`; `provides` semantics |

## 8. Implementation recommendations and limitations

### 8.1 Data model and API recommendations

- Represent `Provides` separately from `Dependency`, `Conflict`, `Replace`, and `OptDepend` (with optional description). Keep source field name and raw element index for diagnostics.
- Preserve relation array order; order matters for resolution/prompt diagnostics and for deterministic fixture comparison. Do not sort repository arrays by version; keep configured repository order and package-cache byte order for parity.
- Store `repository_rank` explicitly from resolved pacman configuration; do not recompute from repo names or assume `core`/`extra`. Discovery can use `pacman-conf` as noted in existing backend research; for fixture tests inject synthetic config order.
- Expose `MatchResult` including `via=LITERAL|PROVIDES`, matching provision(s), and whether package version or provision version was compared. This prevents UI/debug code from conflating package version with virtual version.
- Sort/display provider candidates using deterministic key from Section 6.2; never sort by version as a selection policy. If UI wants “newest” display ordering, keep it separate and label it; selection default must remain parity order.
- Return structured errors: `InvalidMetadata`, `Missing`, `Ambiguous`, `Conflict`, `Ignored`, `ProviderFailed`. Include dependency string, target owner, candidates, and refusing policy in errors.
- Do not expose `--nodeps`, double `--nodeps`, `--assume-installed`, automatic local conflict removal, or `--overwrite` as normal pscku options. Existing `pacman-backend.md` safety rules remain applicable.

### 8.2 Testing recommendations

- Implement unit fixtures for every row in Section 7 as pure data/in-memory tests; assert both selection result and parsed field details.
- Port upstream pacman tests relevant to this area (`provision001`–`provision004`, `provision010`–`provision022`, `depconflict100`/`110`/`111`/`120`, `deprange001`, `replace100`–`replace110`, `sync-*assumeinstalled*`) as expected-behavior references in a disposable Arch container/VM only if an execution integration suite is added; never run real transactions on a developer host.
- Differential-test `pscku` matcher/ordering against local `vercmp`/`libalpm` predicates for valid ASCII fixtures; do not require `libalpm` C linkage for core unit tests.
- Snapshot fixtures in `LC_ALL=C`/byte-oriented strings; include boundary names with `@ . _ + -` and versions with epochs, missing `pkgrel`, very long epochs/numeric segments, and soname `-64`/`-32` suffixes.
- Keep `replaces` tests clearly tagged sysupgrade-only and test both `-Su` plan selection and normal `-S` non-application. Verify `conflicts` provider-versus-literal cases and `--noconfirm`/`--print` default answers.

### 8.3 Limitations and unresolved assumptions

1. **Source baseline scope:** Detailed resolver semantics were verified from pacman `v7.1.0` source and the host baseline `7.1.0.r9.g54d9411-4`/`libalpm 16.0.1`. Key resolver files are unchanged on upstream `master` as of 2026-12-20 spot-check, but later master commits changed some metadata-reader/API files (`be_sync.c`, `be_local.c`, `be_package.c`, `package.c`, `alpm.h`); before implementation, re-run the source review/differential fixtures against the exact pacman/libalpm versions pscku supports. Future pacman releases may change prompts/ordering or add solver behavior.
2. **Secondary documentation:** ArchWiki pages are community-maintained and change over time; `PKGBUILD(5)`, `pacman(8)`, `pacman.conf(5)`, libalpm source, devtools source, and the Arch packaging `pacman` PKGBUILD were treated as primary. Capture page oldids/versions in future updates rather than assuming stable wiki text.
3. **Unenforced conventions:** `replaces`/conflicts/provides relation hygiene and soname format are packaging conventions/tooling outputs, not enforced uniformly by `libalpm` at database load. Malformed third-party metadata may reach pscku; compatibility diagnostics must be explicit rather than silently repaired.
4. **Unresolved policy for strict checks vs pacman parity:** pscku must decide whether to surface stricter errors/warnings for self-provides, invalid `<`/`>` provides, multiple constraints on one virtual name, and malformed dependency strings. The recommendation is strict rejection/diagnostics at pscku boundaries while preserving a clearly separated compatibility mode for explaining existing repository metadata; do not silently diverge from pacman's behavior in transaction-facing paths.
5. **Not executed on host:** No package transaction, preview transaction, root action, or host configuration change was run. Fixture rows marked “source” (for example the inner-conflict auto-drop, provider-recursion failure/no-backtrack, and some sysupgrade replacement combinations) are derived from code inspection and upstream test files, not live local transaction runs; validate them in an isolated Arch container/VM before treating them as integration regression tests.
6. **Auto-detected library provides:** Arch's patched `makepkg` (which keeps legacy `find_libdepends`/`find_libprovides`), devtools `find-libdeps`/`find-libprovides`, and upstream `autodeps` hooks can all alter generated `depends`/`provides`; their behavior depends on packaging patches, build options, and tool versions, and is outside pacman's resolver. pscku should parse whatever final metadata appears in the package/sync DB and must not infer a missing provide from the presence of a `.so` file or package name [15][18][20].
7. **Hooks/scriptlets/databases:** This research covers metadata/dependency selection only. It does not modify the separate conclusions about hooks, scriptlets, `.pacnew`, cache, signatures, sandbox, or transaction rollback discussed elsewhere in `docs/research/`.

## 9. Sources

All URLs accessed on **2026-12-20** unless noted. GitLab source contents were read through the public GitLab API for the cited project/tag/commit because the web raw endpoints required an anti-bot challenge; canonical project URLs are listed for verification.

1. Arch Linux man page [`pacman(8)`](https://man.archlinux.org/man/pacman.8.en). Also local read-only baseline on the verified host: `pacman --version` (`Pacman v7.1.0 - libalpm v16.0.1`), `pacman -Q pacman` / `pacman -Si pacman` (`7.1.0.r9.g54d9411-4`, `Provides : libalpm.so=16-64`), `/var/lib/pacman/local/pacman-7.1.0.r9.g54d9411-4/desc` (`%PROVIDES%` / `libalpm.so=16-64`), and `readelf -d` on `libalpm.so` (`SONAME [libalpm.so.16]`).
2. Arch Linux man page [`PKGBUILD(5)`](https://man.archlinux.org/man/PKGBUILD.5.en) — dependency fields, `provides`/`conflicts`/`replaces` semantics, full-version scriptlet rules; local installed man page also checked.
3. Arch Linux man page [`pacman.conf(5)`](https://man.archlinux.org/man/pacman.conf.5.en) — repository order precedence, `Include`, `Usage`, `IgnorePkg`/`IgnoreGroup`.
4. Arch Linux man page [`libalpm_depends(3)`](https://man.archlinux.org/man/libalpm_depends.3.en) — dependency/conflict data structures and function contracts, including literal-then-provider target lookup.
5. Pacman v7.1.0 source [`lib/libalpm/deps.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/deps.c) — `alpm_dep_from_string`, `dep_vercmp`, `_alpm_depcmp_literal`, `_alpm_depcmp_provides`, `_alpm_depcmp`, `resolvedep`, `alpm_find_dbs_satisfier`, `alpm_checkdeps`, `_alpm_resolvedeps`, `_alpm_sortbydeps`, `dep_graph_init`.
6. Pacman v7.1.0 source [`lib/libalpm/sync.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/sync.c) — `check_replacers`, `alpm_sync_sysupgrade`, `_alpm_sync_prepare` dependency/conflict phases, replacement handling, outer/inner conflict resolution.
7. Pacman v7.1.0 source [`lib/libalpm/conflict.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/conflict.c) — `check_conflict`, `_alpm_innerconflicts`, `_alpm_outerconflicts`, self-name skip, provider-aware conflict predicate.
8. Pacman v7.1.0 source [`lib/libalpm/be_sync.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/be_sync.c), [`be_local.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/be_local.c), [`be_package.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/be_package.c) — metadata fields `%DEPENDS%`, `%OPTDEPENDS%`, `%MAKEDEPENDS%`, `%CHECKDEPENDS%`, `%CONFLICTS%`, `%PROVIDES%`, `%REPLACES%`, package-cache sort, `.PKGINFO` parsing.
9. Pacman v7.1.0 source [`lib/libalpm/package.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/package.c) and [`lib/libalpm/alpm.h`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/lib/libalpm/alpm.h) — `_alpm_pkg_cmp` (`strcmp` name), `alpm_depend_t`, question/struct APIs; local `/usr/include/alpm.h` also checked.
10. Pacman v7.1.0 source [`src/pacman/callback.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/src/pacman/callback.c) — `cb_question` answers for ignore/replace/conflict/remove/select-provider questions and `--print` handling.
11. Pacman v7.1.0 source [`src/pacman/util.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/src/pacman/util.c) — `select_display`, `select_question` default/preset and `--noconfirm` behavior, `yesno`/`noyes`.
12. Pacman v7.1.0 source [`src/pacman/sync.c`](https://gitlab.archlinux.org/pacman/pacman/-/blob/v7.1.0/src/pacman/sync.c) — target processing, `repo/package` explicit-repo usage handling, `alpm_find_dbs_satisfier` call path, `sync_prepare_execute` error output.
13. Pacman GitLab project [`pacman/pacman`](https://gitlab.archlinux.org/pacman/pacman), tag [`v7.1.0`](https://gitlab.archlinux.org/pacman/pacman/-/tree/v7.1.0) (commit `5683f8477a0afcc6b331766175a83445b2dcfe89`; host baseline series through `54d94116164b0b2202c6061c4a59c6f3e70820d8`); upstream `master` branch head checked as of access date (`2662c21a`, 2026-12-13) and blob comparison noted in Section 2.
14. Pacman v7.1.0 tests under [`test/pacman/tests/`](https://gitlab.archlinux.org/pacman/pacman/-/tree/v7.1.0/test/pacman/tests): `provision001.py`–`provision004.py`, `provision010.py`–`provision022.py`, `depconflict100.py`, `depconflict110.py`, `depconflict111.py`, `depconflict120.py`, `deprange001.py`, `replace100.py`–`replace110.py`, and related `sync-*` fixtures.
15. Arch Linux devtools [`v1.5.3`](https://gitlab.archlinux.org/archlinux/devtools/-/tree/v1.5.3/src): [`src/find-libdeps.in`](https://gitlab.archlinux.org/archlinux/devtools/-/blob/v1.5.3/src/find-libdeps.in) (shared by `find-libprovides`), [`find-libprovides(1)`](https://gitlab.archlinux.org/archlinux/devtools/-/blob/v1.5.3/doc/man/find-libprovides.1.asciidoc), and [`find-libdeps(1)`](https://man.archlinux.org/man/find-libdeps.1.en) — `<soname>=<soversion>-<soarch>` and ELF class extraction (`v1.5.3` commit `2d3116511f02bb4ff3fbed31342909719e4a4db6`).
16. ArchWiki, [Arch package guidelines](https://wiki.archlinux.org/title/Arch_package_guidelines) (oldid `872747`, retrieved 2026-12-20; community-maintained) — dependency/transitive-dependency guidance, shared-library provides, do-not-self-provide/conflict guidance.
17. ArchWiki, [PKGBUILD](https://wiki.archlinux.org/title/PKGBUILD) (oldid `882712`, retrieved 2026-12-20; community-maintained) — field usage, alternative provides/conflicts/replaces guidance.
18. Pacman v7.1.0 makepkg lint/autodep sources: `scripts/libmakepkg/lint_pkgbuild/{depends,provides,conflicts,optdepends,fullpkgver}.sh.in`, `scripts/libmakepkg/autodep/library_{depends,provides}.sh.in`, and [`scripts/libmakepkg/`](https://gitlab.archlinux.org/pacman/pacman/-/tree/v7.1.0/scripts/libmakepkg) — lint rules (including rejects `<`/`>` in provides) and upstream `autodeps` library hooks (separate from Arch's retained `find_lib*` functions).
19. Related repository research: `docs/research/version-model.md` (version comparison syntax, partial `pkgrel`/release semantics, `alpm_dep_from_string` parser edge cases, `vercmp` vectors) and `docs/research/pacman-backend.md` (CLI/elevation/preview boundaries). The earlier version-model research also cites pacman 7.1.0 `version.c`, `alpm.h`, `deps.c`, and upstream `vercmptest.sh`.
20. Arch Linux packaging [`pacman` PKGBUILD](https://gitlab.archlinux.org/archlinux/packaging/packages/pacman/-/blob/main/PKGBUILD) (`pkgver=7.1.0.r9.g54d9411`, `pkgrel=4`, accessed 2026-12-20) and upstream removal commit [`354a300c`](https://gitlab.archlinux.org/pacman/pacman/-/commit/354a300cd26bb1c7e6551473596be5ecced921de) (`makepkg: remove libdepends and libprovides`, 2021-12-29), which Arch packaging reverse-applies via its `revertme-makepkg-remove-libdepends-and-libprovides.patch` source; local `/usr/bin/makepkg` from `pacman 7.1.0.r9.g54d9411-4` contains `find_libdepends`/`find_libprovides` and writes `<name>.so=<soversion>-<soarch>` [2][15].
