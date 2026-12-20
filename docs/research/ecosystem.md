# Arch packaging and AUR/pacman-helper ecosystem research for pscku

**Status:** Research complete (design reference); this document does not claim
that pscku implements any integration described here.  
**Research date:** 2026-12-20  
**Scope:** Arch Linux packaging tooling, AUR infrastructure, AUR helpers,
build/reproducibility tools, linters, and advisory tooling relevant to pscku's
package-management and AUR workflows.  
**Method:** Read-only review of primary manuals, project repositories, package
metadata, and ArchWiki pages, all accessed on 2026-12-20 unless stated. No code
was written, no packages were installed, no package transactions were run, and
no host configuration was changed.

**Source quality and access note:** Official manual pages on
`man.archlinux.org`, Arch package metadata from `archlinux.org/packages/`, and
project READMEs/man pages from upstream repositories are the primary evidence.
`archlinux.org` package queries, GitHub API metadata, and a few repository
heads were checked live on 2026-12-20. Some `gitlab.archlinux.org` pages
returned Anubis/login challenges to automated fetches; where that happened,
the document relies on the same projects' published manuals, `archlinux.org`
package records, and their official GitHub mirrors (noting mirrors explicitly).
ArchWiki is community-maintained and is used for operational warnings,
comparisons, and status caveats, not as proof of source-code behavior. All URLs
are listed with access dates in [Sources](#sources).

## 1. Executive summary

1. **The official stack is deliberately componentized.** `pacman` owns binary
   repository transactions and configuration; `makepkg` builds untrusted
   `PKGBUILD` scripts; `devtools`/`pkgctl` provide clean-chroot builds and
   maintainer release workflows; `aurweb` hosts AUR metadata, Git, and RPC;
   `namcap`, `expac`, `pacman-contrib`, `rebuild-detector`, `arch-audit`,
   `rebuilderd`, and `archlinux-repro` are supporting analysis, query,
   detection, or verification tools. No single official tool performs the
   combined "search official + AUR + external source, review, isolate, build,
   verify, install" workflow.
2. **The AUR-helper ecosystem fills the user-workflow gap, not the trust gap.**
   `yay`, `paru`, `pikaur`, `aurutils`, and similar tools wrap `pacman` and
   `makepkg` and provide interactive review/diff and dependency resolution, but
   Arch Linux explicitly does **not** support AUR helpers. Review is generally
   an interactive convenience that can be skipped or misconfigured; approvals
   are not normally an enforced state bound to a specific commit and file set.
3. **Build isolation is the largest safety gap across helpers.** Most helpers
   run host `makepkg` or optionally use a clean chroot through `devtools`.
   `devtools` improves reproducibility and cleans host contamination, but is a
   privileged `systemd-nspawn` workflow with default `makechrootpkg` arguments
   that include `--skipinteg` after host-side source preparation; it is not a
   malware sandbox for unreviewed AUR code.
4. **AUR metadata and API hygiene matter.** `aurweb` exposes RPC v5 and bulk
   metadata archives, with a documented 4,000-request/day/IP limit, a required
   user agent, search limits, and a Git/SSH interface whose server-side update
   hook validates pushes. `.SRCINFO` can be stale relative to `PKGBUILD`, and
   the AUR is untrusted community content by definition.
5. **Interoperability is mostly through pacman databases/config and libalpm
   bindings.** `namcap` and `repod` depend on `pyalpm`; `arch-audit` links
   `libalpm.so`; `paru` documents `pacman.conf` handling through `alpm.rs` or
   its own code. pscku's existing choice to wrap the `pacman` CLI avoids tight
   `libalpm` ABI coupling while preserving host policy, with `expac` as an
   optional structured-query aid.
6. **Concrete pscku differentiation opportunities:** enforce a reviewed-commit
   approval state, default to fail-closed unprivileged build isolation, unify
   official/AUR/external-source resolution with explicit precedence, parse
   `.SRCINFO`/RPC data without executing package scripts, and expose stable
   machine-readable plans/previews instead of relying on localized CLI text.
   Optional advisory integrations (`namcap`, `rebuild-detector`, `arch-audit`,
   `rebuilderd`/`archlinux-repro`) should be capability-probed, read-only, and
   never replace human review or signature/sandbox policy.

## 2. Ecosystem map at a glance

All links in this table were accessed on **2026-12-20**. "Packaging flow"
describes where the tool sits in acquiring, building, packaging, publishing, or
installing; "Scope" distinguishes client, maintainer, server, or analysis roles.

### 2.1 Official and adjacent Arch tooling

| Project | Scope | Packaging flow | Trust / safety posture | UX | Automation / API support | Primary source (accessed 2026-12-20) |
| --- | --- | --- | --- | --- | --- | --- |
| **pacman / libalpm** | Binary package manager for configured repositories; not an AUR builder | Reads `pacman.conf`/includes, resolves sync transactions, downloads, verifies signatures, runs hooks/scriptlets; `-U` installs local packages | OpenPGP `SigLevel` policy, prompts, `HoldPkg`, pacman 7.x download user/sandbox; privilege boundary is pacman itself; repository metadata is not AUR code | Mature pacman CLI, config-driven, interactive prompts; humanized/localized text | Long-standing CLI flags, `--print`/`--print-format` previews, `pacman-conf`; no stable JSON contract in man pages; libalpm ABI is a C interface | [`pacman(8)`](https://man.archlinux.org/man/pacman.8.en), [`pacman.conf(5)`](https://man.archlinux.org/man/pacman.conf.5.en), [package metadata](https://archlinux.org/packages/search/json/?name=pacman) |
| **makepkg / PKGBUILD / `.SRCINFO`** | Build scripts and package builder (shipped with pacman) | Retrieves/verifies sources, sources and executes `PKGBUILD` Bash functions as user, packages under `fakeroot`; refuses root (exit 10); produces `.pkg.tar.*` | `PKGBUILD` executes arbitrary Bash; flags such as `--skipinteg` bypass checks when chosen; not a sandbox; `.SRCINFO` is generated metadata | CLI flags/logs, layered `makepkg.conf`, helper-driven in practice | Exit codes, `--printsrcinfo`, `--packagelist`; no stable structured event stream | [`makepkg(8)`](https://man.archlinux.org/man/makepkg.8.en), [`makepkg.conf(5)`](https://man.archlinux.org/man/makepkg.conf.5.en), [`PKGBUILD(5)`](https://man.archlinux.org/man/PKGBUILD.5.en) |
| **devtools (`pkgctl`, `makechrootpkg`, `mkarchroot`)** | Official-maintainer packaging toolkit and clean-chroot build system | Creates/uses `systemd-nspawn` chroots, builds packages, manages repositories/databases and maintainer release flow; `pkgctl build` builds in clean chroot | Clean environment helps reproducibility/contamination, **not** a hostile-code sandbox; requires privilege for chroots; default `makechrootpkg` args include `--syncdeps --noconfirm --log --holdver --skipinteg`; optional `--install-to-host` | Unified `pkgctl` CLI with many subcommands (`build`, `db`, `release`, `license`, `version`, etc.); heavier setup than plain `makepkg` | CLI-driven; `BUILDTOOLVER` used for reproducible-build provenance; no client library API documented here | [`pkgctl(1)`](https://man.archlinux.org/man/pkgctl.1.en), [`pkgctl-build(1)`](https://man.archlinux.org/man/pkgctl-build.1.en), [`makechrootpkg(1)`](https://man.archlinux.org/man/makechrootpkg.1.en), [devtools README](https://github.com/archlinux/devtools) (official mirror), [package metadata](https://archlinux.org/packages/search/json/?name=devtools) |
| **namcap** | Advisory package/PKGBUILD analyzer | Applies rules to package file lists/files or `PKGBUILD`; reports error/warning/info findings; `depends` rule runs `ldd` on executables | Advisory lint only; does not execute a safe install or prove package correctness; rules inspect package binaries; not a sandbox or approval gate | CLI with rule include/exclude filters; human-readable or machine-readable tags | `-m/--machine-readable` tags; `-r/--rules`, `-e/--exclude`, `-L/--list`; no documented JSON API | [`namcap(1)`](https://man.archlinux.org/man/namcap.1.en), [package metadata](https://archlinux.org/packages/search/json/?name=namcap) |
| **aurweb** | AUR server: web UI, metadata/Git hosting, accounts, comments, votes, RPC | Maintainers push package-base repositories over SSH; update hook validates commits/file limits/metadata; clients clone Git and query metadata; does not build packages | AUR packages are untrusted; RPC and Git transport are not safety proof; push auth is SSH key + forced command; client API rate-limited and requires user agent | Web search/package pages/comments/votes/flags; Git clone/push; JSON RPC for clients | Path-based RPC v5, OpenAPI, metadata archives (`packages.gz`, `pkgbase.gz`, `users.gz`, `packages-meta-v1.json.gz`, `packages-meta-ext-v1.json.gz`), Git namespaces | [aurweb README](https://github.com/archlinux/aurweb) (official mirror), [aurweb Git interface doc](https://github.com/archlinux/aurweb/blob/master/doc/git-interface.txt), [ArchWiki: Aurweb RPC interface](https://wiki.archlinux.org/title/Aurweb_RPC_interface), [RPC OpenAPI](https://aur.archlinux.org/rpc/openapi.json), [aurweb GitLab](https://gitlab.archlinux.org/archlinux/aurweb) |
| **pacman-contrib** | Supporting scripts/tools in `extra` | Provides `checkupdates` (pending updates without touching sync DB), `paccache`, `pacdiff`, `pactree`, `updpkgsums`, `rankmirrors`, `paclist`, `pacsearch`, etc.; some tools modify files/config | Mixed read/write helpers; `pacdiff` edits `/etc` files, `updpkgsums` edits `PKGBUILD` in place; not policy or sandbox; optional package | Small Unix CLI tools intended for interactive or shell composition | Line-oriented CLI output; no stable machine schema documented; systemd service/timer files for some maintenance | [pacman-contrib README](https://github.com/archlinux/pacman-contrib) (official mirror), [package metadata](https://archlinux.org/packages/search/json/?name=pacman-contrib) |
| **expac** | Read-only alpm data extraction utility | Reads `pacman.conf` and local/sync databases using alpm; formats package fields with printf-like tokens; does not build/install | Query utility; no trust boundary bypass; uses host database/config; output is text to be parsed carefully | CLI with formatting language (`%e` pkgbase, `%D` depends, `%w` install reason, etc.) and custom delimiters | Format-string CLI with `-d`/`-l` delimiters; convenient scripting interface; no JSON API | [`expac(1)`](https://man.archlinux.org/man/expac.1.en), [expac README/upstream](https://github.com/falconindy/expac), [package metadata](https://archlinux.org/packages/search/json/?name=expac) |
| **repod** | Repository-management tooling for pacman distributions (alpha) | Maintains binary package pool, sync databases (`desc`/`files`), source/source-tarball repositories, and management repository; inspects package contents/signatures | Repository-publisher tool, not client; must handle untrusted package archives/signatures; docs explicitly label project alpha and advise against production use | Python CLI (`repod-file`), TOML config, Sphinx docs; heavier developer/packager workflow | CLI/man pages and Python project layout; no stable public client API promised; latest documented release is 0.3.1 (2024-04-13) | [repod docs](https://repod.archlinux.page/), [repod GitLab](https://gitlab.archlinux.org/archlinux/repod), [package metadata](https://archlinux.org/packages/search/json/?name=repod) |
| **rebuilderd** | Independent binary-package verification daemon/workers | Imports distro packages, schedules workers, rebuilds via backends (for Arch: `archlinux-repro`), tracks `GOOD`/`BAD`/unknown status and optional diffoscope reports | Experimental; failed rebuild often means nondeterminism rather than compromise; corroboration is not absolute proof; worker/server auth keys; Arch rebuilds skip `check()` on the public instance per ArchWiki | Web front end (e.g. reproducible.archlinux.org), `rebuildctl` CLI, daemon + worker services, diffoscope output | `rebuildctl` CLI and HTTP daemon API; worker authentication, queue/status commands, scripting/JSON examples; API/state model may evolve | [rebuilderd README](https://github.com/kpcyrd/rebuilderd), [ArchWiki: Rebuilderd](https://wiki.archlinux.org/title/Rebuilderd), [ArchWiki: Reproducible builds](https://wiki.archlinux.org/title/Reproducible_builds), [reproducible.archlinux.org](https://reproducible.archlinux.org/) |
| **archlinux-repro** | Recreate official packages from build info/source to check reproducibility | Downloads build inputs from Arch Linux Archive, rebuilds, compares against distributed package; `repro -d` produces diffoscope output | Verification of official binary packages, not AUR; depends on archive availability, keyring state, toolchain, and reproducible build inputs; README calls it work in progress | CLI; used by `rebuilderd` workers or manually | CLI; no stable library API documented here | [archlinux-repro README](https://github.com/archlinux/archlinux-repro) (official repo), [package metadata](https://archlinux.org/packages/search/json/?name=archlinux-repro) |
| **rebuild-detector** | Detects locally installed packages needing rebuild after dependency/toolchain changes | `checkrebuild` checks missing shared libraries via `ldd` and old Python/Perl/Ruby/Haskell builds; packaged pacman hook checks direct dependents on upgrades | Advisory detector; binaries from upstream/`-bin` packages may be unfixable; false positives/negatives; does not make a package safe | CLI (`checkrebuild`), optional pacman hook, stdin list support | CLI + shell/stdin integration; no documented library API | [rebuild-detector README](https://github.com/max-baz/rebuild-detector) (repository moved from `maximbaz`; redirect observed 2026-12-20), [package metadata](https://archlinux.org/packages/search/json/?name=rebuild-detector) |
| **arch-audit** | Security advisory audit utility using Arch Security Team data | Queries/report package vulnerabilities based on security-tracker data; does not build or patch packages | Advisory only; data freshness is a dependency; ArchWiki's Arch Security Team page carries an out-of-date notice stating the tracker is currently not updated (accessed 2026-12-20); do not auto-act on it | CLI utility; package description mirrors `pkg-audit` role | CLI only as used here; no documented stable API in reviewed sources | [arch-audit GitLab](https://gitlab.archlinux.org/archlinux/arch-audit), [ArchWiki: Arch Security Team](https://wiki.archlinux.org/title/Arch_Security_Team), [package metadata](https://archlinux.org/packages/search/json/?name=arch-audit) |
| **aurpublish** | Maintainer-side AUR packaging/submission helper | Manages PKGBUILDs in named subdirectories and pushes to AUR with `git-subtree`; git hooks verify checksums, auto-generate `.SRCINFO`, and prefill commit messages | Maintainer integrity aid, not a client review or sandbox; still relies on maintainer judgment and AUR server validation | Git-hook and `aurpublish` command workflow | CLI + Git hooks; no client/API service | [aurpublish README](https://github.com/eli-schwartz/aurpublish) |

### 2.2 Third-party AUR helpers and pacman wrappers

ArchWiki explicitly warns that AUR helpers are **not supported** by Arch Linux
and that pacman wrappers may introduce unsafe flags or unexpected behavior,
including partial-upgrade risks ([ArchWiki: AUR helpers](https://wiki.archlinux.org/title/AUR_helpers),
accessed 2026-12-20). The table below combines each project's primary
documentation with the ArchWiki comparison snapshot (ArchWiki page last edited
2026-11-19) and a live GitHub activity check on 2026-12-20. "Last push" is a
repository-activity snapshot, not a quality or security rating.

| Project | Language / scope | Packaging flow | Review / trust / safety | UX | Automation / API support | Activity snapshot (2026-12-20) | Primary source (accessed 2026-12-20) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **yay** | Go; pacman wrapper with AUR search/build/install | Resolves deps, downloads/clones AUR files, invokes `makepkg`, installs with pacman; supports local PKGBUILDs, devel tracking, batch/combined upgrades | ArchWiki lists file review and diff view as yes; review menus are configurable (`--editmenu`, `--diffmenu`, pager); ArchWiki lists `--ask` under unsafe flags; no sandbox; no clean-chroot/local-repo specificity listed | Pacman-like interactive CLI, completions, split menus, config/init files | CLI flags and config; no documented stable library API in README; shell completions and scripts use CLI | `pushed_at` 2026-12-14 | [yay README](https://github.com/Jguer/yay), [ArchWiki: AUR helpers](https://wiki.archlinux.org/title/AUR_helpers) |
| **paru** | Rust; pacman wrapper inspired by yay, with local repo/chroot features | Resolves deps, fetches/clones PKGBUILDs, reviews, builds via `makepkg` or chroot (`makechrootpkg`), can use local repos and sign packages; devel updates via `git ls-remote`; combined-sysupgrade flow | Review via pager/file manager, with explicit `--skipreview`; PGP key fetch is prompt-driven; `MinimumReleaseAge` can delay new AUR changes; ArchWiki lists `-Sy` as an unsafe flag; combined upgrade docs warn that exiting after refresh leaves user responsible for completing upgrade; chroot is devtools-based clean chroot, not malware sandbox | Feature-rich CLI/config (`paru.conf`), review/pager prompts, repo/chroot management, upgrade menu, ordering output | CLI and `paru --order` build-order output; rich config/man docs; no documented stable JSON API in reviewed man pages | `pushed_at` 2026-12-08 | [paru README](https://github.com/Morganamilo/paru), [`paru(8)`](https://raw.githubusercontent.com/Morganamilo/paru/master/man/paru.8), [`paru.conf(5)`](https://raw.githubusercontent.com/Morganamilo/paru/master/man/paru.conf.5), [ArchWiki: AUR helpers](https://wiki.archlinux.org/title/AUR_helpers) |
| **pikaur** | Python; pacman wrapper with AUR features | Reviews all PKGBUILDs before building, then builds with `makepkg` and installs with pacman; supports local PKGBUILDs, devel packages, diff against last installed commit hash, clean cache | ArchWiki lists file review/diff yes and dynamic users specificity; README config supports `NoEdit`/`DontEditByDefault` and diff pager/command customization, so user policy can reduce review; ArchWiki lists `-Sy` unsafe flag | Interactive menus/editor selection, pacman-like operations with many settings (`~/.config/pikaur.conf`), command printing option | CLI + config; Python codebase (README notes static alternative avoids Python/Pyalpm breakage); no documented stable library API | `pushed_at` 2026-12-19 | [pikaur README](https://github.com/actionless/pikaur), [ArchWiki: AUR helpers](https://wiki.archlinux.org/title/AUR_helpers) |
| **aurutils** | Bash toolkit; local-repository-first AUR workflow | Splits tasks into commands (`aur sync`, `build`, `fetch`, `depends`, `search`, `query`, `pkglist`, `repo`, `chroot`, `format`, `vercmp`); builds into local pacman repos, optionally in clean chroot via `systemd-nspawn`; supports signing/patches | ArchWiki lists file review, diff, reliable parser/solver, split packages, and clean chroot; local repo model separates building from foreign `pacman -U` installs; still requires user review and is not a sandbox | Composable CLI with man pages; less "one-button" than wrappers; scriptable pipelines (`aur search --json | aur format ... | aur fetch -`) | Documented CLI commands, JSON output in query/search examples, `AUR_DEBUG` logs; Bash scripts, not a stable library API | `pushed_at` 2026-12-05 | [aurutils README](https://github.com/aurutils/aurutils), [`aur(1)`](https://raw.githubusercontent.com/aurutils/aurutils/master/man1/aur.1), [ArchWiki: AUR helpers](https://wiki.archlinux.org/title/AUR_helpers) |
| **pakku** | Nim; pacman wrapper with AUR support | Search/query/download PKGBUILDs, resolve deps, review files/changes, build AUR packages; README states "No PKGBUILD sourcing" and pacman-like behavior | ArchWiki lists file review and diff view yes, but flags `-Sy`; upstream has had no commits since 2020-11-12, so freshness/compatibility with current pacman/makepkg is not assured | Pacman-like CLI, interactive review | CLI only; no active documentation/API surface observed | `pushed_at` 2020-11-12 | [pakku README](https://github.com/kitsunyan/pakku), [ArchWiki: AUR helpers](https://wiki.archlinux.org/title/AUR_helpers) |

Other helpers listed in the ArchWiki comparison snapshot include `aura`,
`trizen`, `auracle`, `repoctl`, `pat-aur-host-git`/`pat-aur-client-git`, and
graphical/TUI frontends; they are part of the landscape but were not selected as
primary integration targets for pscku because pscku needs a testable Go core
and explicit trust/lifecycle rules rather than another wrapper-specific
behavior set. ArchWiki also notes that AUR packages may need rebuilding when
shared-library dependencies change, not only when package versions change.

## 3. Cross-cutting comparison

### 3.1 Scope and packaging flow

- **Core separation:** `pacman` consumes signed binary repositories and owns
  transactions/host policy; `makepkg` consumes a `PKGBUILD` and produces package
  archives; `aurweb` supplies metadata and Git repositories but never builds;
  `devtools` builds/publishes maintainer packages in clean chroots; `repod`
  manages repositories but is explicitly alpha; `rebuilderd`/`archlinux-repro`
  verify official binaries; linters and advisory tools do not mutate package
  state.
- **Helper overlap:** `yay`, `paru`, `pikaur`, and `pakku` are broad interactive
  pacman wrappers, while `aurutils` exposes smaller commands around a local
  repository. Among the active tools in the table above, `aurutils` and `paru`
  advertise local-repository or clean-chroot specificity in the ArchWiki
  comparison; the ArchWiki table also credits `aura` and
  `pat-aur-host-git`/`pat-aur-client-git` with clean-chroot features (the
  latter via bubblewrap). `yay` and `pikaur` focus on interactive convenience
  and pacman-compatible operations.
- **Implication for pscku:** pscku should own orchestration and evidence
  (resolution plan, review record, build result, installation boundary) while
  delegating package transactions, config parsing, and builds to the host
  tools rather than reimplementing `pacman`/`makepkg` or the AUR server.

### 3.2 Trust and safety

- **AUR is untrusted by definition.** ArchWiki instructs users to understand
  the manual build process and vet sources; AUR helpers are unsupported. The
  AUR's own server-side update hook validates push metadata and file limits, but
  that is repository-integrity validation, not security review of package code.
- **Review is not approval state.** ArchWiki's comparison distinguishes
  helpers that avoid sourcing `PKGBUILD` by default, but warns that some helpers
  are known to source before inspection; even "file review: yes" and "diff
  view: yes" describe interactive display, not a cryptographic record binding
  approval to a commit and all tracked file hashes. Config such as pikaur's
  `NoEdit`/`DontEditByDefault` or paru's `SkipReview` shows review can be
  disabled by user preference.
- **`makepkg` executes package code.** `PKGBUILD` functions and top-level code
  run as the invoking user; `fakeroot` is packaging-only, not containment; host
  `makepkg` refuses root (exit 10) but still sees the user's files and network.
  `devtools`' clean chroot improves reproducibility and dependency cleanliness,
  but its default `makechrootpkg` arguments include `--skipinteg` after the
  host-side preparation step and its chroot workflow is privileged and
  `systemd-nspawn`-based—not a default hostile-code sandbox.
- **Unsafe flags and partial upgrades are recurring helper risks.** ArchWiki
  warns that pacman wrappers may add unsafe flags; it records `-Sy` risks for
  paru, pikaur, and pakku and `--ask` for yay; paru's own combined-upgrade
  documentation warns about the user's responsibility if the process exits
  after refresh; pikaur's README splits `-Syu` into refresh then upgrade. These
  are policy/UX choices that pscku must not inherit implicitly.
- **Verification and advisory tools are supporting evidence, not trust
  anchors.** `rebuilderd`/`archlinux-repro` are experimental verification
  infrastructure for official packages (public instance skips `check()`;
  failed rebuild can reflect nondeterminism); `arch-audit` depends on security
  tracker data whose ArchWiki page carries an out-of-date/not-currently-updated
  notice; `rebuild-detector` is heuristic; `namcap` is advisory lint. None
  replaces signature policy, review, or isolation.

### 3.3 UX

- **Interactive-first vs composable-first:** yay/paru/pikaur lean toward
  interactive pacman-like flows with review menus, config files, and
  completions. aurutils favors composable commands and local repositories.
  Official tooling (`pacman`, `makepkg`, `pkgctl`, `pacman-contrib`, `expac`,
  `namcap`, `rebuildctl`) is CLI/option-oriented and often expects the user to
  understand config and flags.
- **Feature depth has costs:** paru exposes many knobs (local repos, chroots,
  signing, PGP fetch, minimum release age, devel tracking), and pikaur exposes
  extensive config/editor selection; these increase surface area and policy
  decisions. Simpler wrappers still inherit `makepkg`/pacman behavior and
  review limitations.
- **Opportunity:** pscku can keep the default flow narrow and explicit:
  preview first, show provenance/trust findings, require a review decision, and
  keep build/install separate. Advisory tooling should be optional and clearly
  labelled rather than silently deciding.

### 3.4 Automation and API support

- **Structured surfaces are uneven:** `aurweb` has a versioned JSON RPC and
  OpenAPI; `rebuilderd` has `rebuildctl` plus an HTTP daemon API; `expac` offers
  format strings; `namcap` offers machine-readable tags; `aurutils` and
  `paru --order` offer script-friendly outputs. `pacman`, `makepkg`, `pkgctl`,
  `pacman-contrib`, and most helpers primarily expose human CLI output/flags;
  `pacman` man pages do not promise a JSON schema, and human text is localized.
- **ABI vs process boundary:** several ecosystem tools depend on libalpm
  bindings (package metadata shows `namcap` and `repod` depend on `pyalpm` and
  `arch-audit` links `libalpm.so=16-64`; paru's docs reference `alpm.rs` for
  `pacman.conf` handling). That creates a shared C/ABI coupling point. Wrapping
  the `pacman` CLI keeps pscku's binary independent of `libalpm.so` sonames and
  lets host `pacman` own config parsing, while `expac` can be an optional
  richer query helper.
- **AUR API citizenship:** ArchWiki documents RPC v5 search/info routes,
  minimum two-character search terms, 5,000-result failure threshold, 4,000
  requests/day/IP limit, user-agent requirement due to Anubis, URI length
  limits, and bulk metadata archives with `ETag`/`Last-Modified` updated on a
  rough ~5-minute interval. A new client should cache, coalesce requests, use
  archives for bulk work, and send a descriptive user agent.
- **Opportunity:** pscku can provide stable machine-readable plan/search/status
  output and dry-run previews as part of its CLI contract (exact CLI naming to
  be fixed separately), with deterministic tests using injected transports and
  fake runners, while preserving human-readable defaults.

## 4. Gaps and differentiation opportunities for pscku

| Gap in the ecosystem | What current projects provide | pscku opportunity | Evidence |
| --- | --- | --- | --- |
| **Enforced review-to-approval binding** | Helpers display file/diff menus, but review can be skipped or reconfigured; approval is not normally tied to `pkgbase` + commit SHA + all reviewed file hashes; some helpers' review semantics differ | Make review an explicit state with a persisted record of base, commit, file hashes, findings, and timestamp; invalidate on any commit/file change; refuse build without approval | ArchWiki AUR helpers warning/comparison; pikaur/paru config options; `docs/research/aur-workflow.md` design baseline |
| **Default isolation for untrusted builds** | Host `makepkg` is common; paru can call clean chroot via devtools; aurutils uses systemd-nspawn; no reviewed helper guarantees a fail-closed rootless sandbox by default | Keep builder behind interface; use a capability-probed non-root sandbox (e.g. bubblewrap policy per `docs/research/build-sandbox.md`), treat devtools as optional externally provisioned clean-chroot backend, fail closed for untrusted AUR code | `makepkg(8)` root refusal/functions; `makechrootpkg(1)` defaults; `pkgctl-build(1)`; ArchWiki AUR helpers |
| **Unified source precedence** | `pacman` handles configured binary repos; AUR helpers add AUR build flow only; external third-party repos/manifests are separate | Resolve official repositories, explicitly configured external sources, and AUR fallback in one planner with ordered precedence, origin tracking, and explicit shadowing warnings; never silently substitute AUR for an available binary source | `docs/research/external-sources.md`; pacman config / repository order; AUR untrusted status |
| **Strict untrusted metadata handling** | `.SRCINFO` may be stale; RPC returns nullable/optional fields; helpers may parse PKGBUILD or source it | Pure `.SRCINFO` parser and tolerant RPC v5 decoder; cross-check base/name/version; reject malformed or risky metadata for review; never execute `PKGBUILD` for metadata | ArchWiki AUR; `PKGBUILD(5)`; `docs/research/aur-workflow.md`; aurweb RPC docs |
| **Stable automation contract** | Pacman/makepkg text is human-oriented/localized; libalpm bindings impose ABI coupling; expac/namcap give partial structured features | Define pscku's own stable JSON/exit-code contract for search/plan/status/review findings; use host tools through argv, `LC_ALL=C`, and fakes in tests; optionally consume `expac`/namcap machine tags | `pacman(8)`, `expac(1)`, `namcap(1)`, `paru(8)`; package metadata dependency patterns |
| **Provenance/advisory integration without false trust** | `rebuilderd`/`archlinux-repro` verify official packages (experimental; public instance skips `check()`); `arch-audit` uses tracker data with freshness warning; `rebuild-detector` is heuristic | Add optional, read-only, cached connectors that display provenance/advisories with source, timestamp, and stale/unknown state; never treat a `GOOD` rebuild or empty audit as proof of safety or auto-approval | `rebuilderd` README; ArchWiki Rebuilderd/Reproducible builds/Arch Security Team; rebuild-detector README |
| **Local repo interoperability without implicit mutation** | aurutils/paru can build into local repos and sign packages; pacman consumes repo databases; repod manages repos but is alpha | Respect configured local repos and generated artifacts/`repo-add` databases as read-only inputs; keep building, signing, repo publishing, and privileged installation as separate explicit operations; do not depend on alpha repod | aurutils/paru docs; `repod` docs alpha warning; `pacman.conf(5)` |
| **Maintainer workflows out of scope** | devtools/pkgctl, aurpublish, repod handle maintainer-side git/release/repo publishing | pscku should be a consumer/client, not auto-push to AUR or mutate repositories; document boundaries clearly | devtools man pages, aurpublish README, aurweb git-interface docs |

### 4.1 Concrete integration opportunities

1. **Pacman/pacman-conf backend (canonical host policy).** Invoke `pacman` by
   argv without a shell, pin child parsing locale, use `--print`/`--print-format`
   for transaction previews, call `pacman-conf` where available for resolved
   config (`Include`, `DBPath`, `CacheDir`, `SigLevel`, `DownloadUser`, `Usage`,
   `HoldPkg`, `IgnorePkg`), and never add `-Sy` during an install or weaken
   sandbox/signature settings. Treat exit code 1 as ambiguous and surface stderr;
   keep all process execution behind a testable runner.
2. **`makepkg` + optional `devtools` build adapter.** After explicit review
   approval, materialize only the approved commit, use a sanitized workspace,
   invoke `makepkg` non-root with explicit flags, and capture raw exit codes,
   logs, and produced artifact names. Offer a clean-chroot backend only when
   `pkgctl`/`makechrootpkg`/`mkarchroot` are present and an administrator has
   provisioned the chroot; do not auto-install devtools or auto-elevate. Never
   make `--install` implicit.
3. **AUR client using `aurweb` contracts.** Use RPC v5 (`/rpc/v5/search/...`,
   `/rpc/v5/info`, suggest routes) with validated parameters, a descriptive
   user agent, bounded response reads, cache/singleflight, and request budget.
   Use metadata archives for bulk listings/caches with conditional requests.
   Resolve target names to `PackageBase` and clone `https://aur.archlinux.org/<pkgbase>.git`
   read-only; do not write SSH/Git state or use AUR web mutations.
4. **Optional `expac` metadata connector.** Probe for `expac`; if present, use
   its format strings (`%e`, `%D`, `%P`, `%w`, etc.) with delimiters for
   structured local/sync metadata where CLI parsing would be brittle. Keep it
   optional (package not guaranteed on every derivative) and retain a strict
   `pacman` text fallback with fixtures; do not require `libalpm` linkage in
   pscku itself.
5. **Advisory linters and detectors as optional evidence.** After approval or
   for a built artifact in a controlled workspace, optionally run `namcap` with
   machine-readable tags and `rebuild-detector` checks, display results as
   advisory findings, and never auto-approve. For `namcap`, note that `depends`
   runs `ldd` on package executables, so analysis of untrusted artifacts should
   stay inside the isolated build/review environment. Do not make linters part
   of the default approval decision.
6. **Reproducibility/security advisory display.** Optionally query a configured
   `rebuilderd` instance via `rebuildctl`/HTTP API or surface `rebuilderd`
   results for official packages with explicit "experimental/verification not
   proof" wording, source URL, and timestamp; optionally surface `arch-audit`
   results with staleness warnings because its underlying security-tracker data
   may lag. Keep all network calls injectable/faked in unit tests and never
   fetch such data by default in offline flows.
7. **Local-repository and install separation.** If users build AUR packages
   with pscku, present the produced package archives clearly and require a
   separate explicit install action. If the user's workflow publishes to a
   local repository, interoperate by respecting `repo-add`-generated databases
   and existing `pacman.conf` repository definitions without modifying them
   implicitly. Do not make pscku a repository-publishing tool in v1; repod is
   alpha and out of pscku's client scope.
8. **Developer-facing automation.** Keep plan/preview/status output available
   in a stable machine-readable form (for example JSON with documented schema
   and exit codes), separate from human formatting, so CI/scripts do not scrape
   localized messages. This differentiates pscku from wrappers whose primary
   contract is interactive terminal UX while still allowing optional
   integration with `expac`, `namcap -m`, and `aurutils`-style pipelines.

## 5. Freshness and maintenance caveats

All observations below are snapshots from **2026-12-20**; Arch is rolling and
these are not compatibility guarantees. Runtime capability probing remains
required.

| Area | Observation on 2026-12-20 | Caveat for pscku |
| --- | --- | --- |
| Arch package versions | `pacman 7.1.0.r9.g54d9411-4` (built 2026-10-24); `devtools 1:1.5.3-1` (built 2026-10-12); `namcap 3.6.0-3` (built 2025-12-14); `pacman-contrib 1.13.1-1` (built 2025-12-11); `expac 10-13` (built 2026-08-10); `repod 0.3.1-5` (built 2025-12-27); `rebuild-detector 4.4.5-1` (built 2024-12-12); `arch-audit 0.2.0-5` (built 2026-03-26); `archlinux-repro 20260119-1` (built 2026-01-19) | Package versions and outputs change with rolling updates; probe tool availability/version and keep fixtures versioned. Do not hardcode these versions or assume optional packages exist. |
| `rebuilderd` packaging | Arch package API showed `rebuilderd-tools 0.25.0-1` in `extra` with `flag_date` 2026-05-15, and `0.29.0-1` in `extra-testing` built 2026-11-03; GitHub repo pushed 2026-12-15 | Feature/API drift and packaging lag between stable/testing/AUR/upstream are plausible; probe installed version and verify CLI/API surface before integration. |
| `repod` maturity | Project docs state it is **alpha** and advise against production use; documented latest release is 0.3.1 (2024-04-13) | Do not depend on repod for pscku core; use only as an optional external publisher workflow if ever needed. |
| `arch-audit` data freshness | ArchWiki's Arch Security Team page (last edited 2026-11-12) carries an out-of-date notice: "The tracker is currently not updated." | Advisory connector only; display timestamp/staleness, never auto-upgrade or block solely on missing/stale audit data. |
| AUR helper activity | GitHub `pushed_at`: yay 2026-12-14, paru 2026-12-08, pikaur 2026-12-19, aurutils 2026-12-05; pakku last push 2020-11-12 | yay/paru/pikaur/aurutils are active at snapshot; pakku is stale and not a safe default dependency. Repo activity is not a security audit. |
| Maintainer tooling activity | GitHub `pushed_at`: devtools official mirror 2026-12-15, aurweb official mirror 2026-12-18, archlinux-repro 2026-01-19, aurpublish 2023-12-28 | Arch maintainer tools evolve independently of pscku; use host CLI/docs and capability probes; aurpublish is low-activity and outside pscku's client scope. |
| Supporting tool repositories | GitHub `pushed_at`: rebuild-detector 2026-09-28 (repository now `max-baz/rebuild-detector`; `maximbaz/rebuild-detector` returns HTTP 301), expac 2026-07-22, pacman-contrib 2026-06-19, rebuilderd 2026-12-15 | Repository renames/redirects and low commit activity are normal; validate links/tool availability at runtime and do not infer security quality from activity dates. |
| AUR helper support status | ArchWiki "AUR helpers" page (last edited 2026-11-19) still states unsupported status and unsafe-flag warnings; ArchWiki "Rebuilderd"/"Reproducible builds" note experimental status; AUR packages are community-supplied | Treat helper behavior and advisories as unstable; keep pscku review/sandbox policy independent of any helper's defaults. |
| Documentation lag | Paru's fetched upstream `man/paru.8` page header still identified `paru v1.10.0` while documenting newer options such as `--minimumreleaseage`; ArchWiki pages carry their own "last edited" dates | Verify options against the installed tool (`--version`/`--help`/man page) rather than version strings or cached web docs. |
| GitLab/mirror access | Some `gitlab.archlinux.org` pages returned Anubis login/challenge pages to the fetcher; Arch man pages, `archlinux.org` package JSON, and official GitHub mirrors worked | Mirror activity may lag canonical GitLab; validate canonical source URLs before implementation; keep external links in docs with access dates and review them periodically. |

## 6. Recommended pscku posture

- **Integrate, do not replace, core Arch tools.** Wrap `pacman`/`pacman-conf`
  and `makepkg`; keep `devtools`/`pkgctl` optional and externally provisioned;
  consume AUR through RPC/Git/metadata archives; never reimplement repository
  signing or pacman transaction semantics.
- **Keep policy explicit and fail closed where untrusted code runs.** No
  implicit `-Sy`, partial upgrades, downgrades, `--overwrite`, integrity
  bypasses, or `--noconfirm` without explicit user intent. Require review
  approval bound to commit + file hashes, and fail closed when required build
  isolation is unavailable for untrusted AUR content.
- **Treat AUR/package metadata as untrusted data.** Parse `.SRCINFO` and RPC
  responses without shelling out to `PKGBUILD`; validate names, versions,
  architectures, sources/checksums, split-package relationships, and
  metadata cross-checks; surface risky markers for human review.
- **Use optional analysis and provenance as labelled evidence.** `expac`,
  `namcap`, `rebuild-detector`, `arch-audit`, `rebuilderd`, and
  `archlinux-repro` can enrich pscku views when present/configured, but none
  should replace review, signatures, or sandboxing, and stale/unavailable data
  must be shown honestly.
- **Expose automation-friendly output.** Provide stable machine-readable
  plan/preview/status/error behavior alongside human output, with injectable
  transports/runners so unit tests stay offline, non-root, and free of real
  package transactions.
- **Stay within client/maintainer boundaries.** pscku should not publish to the
  AUR, mutate repositories, edit host pacman configuration, install package
  tooling, or remove pacman locks automatically.

## 7. Limitations

- This was a read-only research task. No source code, tests, builds, installs,
  package transactions, or host changes were performed; runtime behavior of
  helpers, sandboxes, and rebuilders was not executed or benchmarked.
- Some upstream GitLab pages were inaccessible to automated fetch due to
  Anubis/login gates; conclusions relying on Arch-owned projects use
  `man.archlinux.org`, the Arch package JSON API, and official GitHub mirrors
  where available. Mirror timestamps are noted as mirrors, not canonical
  GitLab commit dates.
- ArchWiki is community-maintained and can lag; its warnings/comparison tables
  are attributed as operational context rather than source-code proof.
- No claim is made that an integration already exists or that any tool's
  current version will remain compatible. Implementation must probe capabilities
  and re-check the linked primary sources during design/implementation.

## Sources

All URLs accessed **2026-12-20** unless a different date is noted. Official
manuals/man pages are from `man.archlinux.org`; Arch package records are from
`archlinux.org/packages/search/json/` (queried 2026-12-20); GitHub mirror/API
dates were observed from `api.github.com` on 2026-12-20.

1. Arch Linux manual, `pacman(8)`: <https://man.archlinux.org/man/pacman.8.en>
2. Arch Linux manual, `pacman.conf(5)`: <https://man.archlinux.org/man/pacman.conf.5.en>
3. Arch Linux manual, `makepkg(8)`: <https://man.archlinux.org/man/makepkg.8.en>
4. Arch Linux manual, `makepkg.conf(5)`: <https://man.archlinux.org/man/makepkg.conf.5.en>
5. Arch Linux manual, `PKGBUILD(5)`: <https://man.archlinux.org/man/PKGBUILD.5.en>
6. Arch Linux manual, `pkgctl(1)`: <https://man.archlinux.org/man/pkgctl.1.en>
7. Arch Linux manual, `pkgctl-build(1)`: <https://man.archlinux.org/man/pkgctl-build.1.en>
8. Arch Linux manual, `makechrootpkg(1)`: <https://man.archlinux.org/man/makechrootpkg.1.en>
9. Arch Linux manual, `namcap(1)`: <https://man.archlinux.org/man/namcap.1.en>
10. Arch Linux manual, `expac(1)`: <https://man.archlinux.org/man/expac.1.en>
11. Devtools upstream README (official GitHub mirror): <https://github.com/archlinux/devtools>
12. Devtools canonical repository: <https://gitlab.archlinux.org/archlinux/devtools>
13. Namcap canonical upstream repository: <https://gitlab.archlinux.org/pacman/namcap>
14. Aurweb README (official GitHub mirror): <https://github.com/archlinux/aurweb>
15. Aurweb Git/SSH interface documentation: <https://github.com/archlinux/aurweb/blob/master/doc/git-interface.txt>
16. Aurweb canonical repository: <https://gitlab.archlinux.org/archlinux/aurweb>
17. ArchWiki, "Aurweb RPC interface" (community-maintained; last edited 2026-11-07 per page): <https://wiki.archlinux.org/title/Aurweb_RPC_interface>
18. AUR RPC OpenAPI description (HTTP HEAD verified 2026-12-20): <https://aur.archlinux.org/rpc/openapi.json>
19. Pacman-contrib README (official GitHub mirror): <https://github.com/archlinux/pacman-contrib>
20. Pacman-contrib canonical repository: <https://gitlab.archlinux.org/pacman/pacman-contrib>
21. Expac upstream repository: <https://github.com/falconindy/expac>
22. Repod documentation (includes alpha warning and changelog): <https://repod.archlinux.page/>
23. Repod canonical repository: <https://gitlab.archlinux.org/archlinux/repod>
24. Rebuilderd README: <https://github.com/kpcyrd/rebuilderd>
25. ArchWiki, "Rebuilderd" (community-maintained; last edited 2025-08-20 per page): <https://wiki.archlinux.org/title/Rebuilderd>
26. ArchWiki, "Reproducible builds" (community-maintained; last edited 2026-10-19 per page): <https://wiki.archlinux.org/title/Reproducible_builds>
27. Arch Linux reproducible builds status: <https://reproducible.archlinux.org/> (HTTP HEAD verified 2026-12-20)
28. archlinux-repro upstream repository: <https://github.com/archlinux/archlinux-repro>
29. rebuild-detector upstream repository (moved from `maximbaz/rebuild-detector`, which redirects with HTTP 301): <https://github.com/max-baz/rebuild-detector>
30. Arch-audit canonical repository: <https://gitlab.archlinux.org/archlinux/arch-audit>
31. ArchWiki, "Arch Security Team" (community-maintained; last edited 2026-11-12 per page; out-of-date notice on tracker status): <https://wiki.archlinux.org/title/Arch_Security_Team>
32. Aurpublish upstream repository: <https://github.com/eli-schwartz/aurpublish>
33. ArchWiki, "AUR helpers" (community-maintained comparison/warning; last edited 2026-11-19 per page): <https://wiki.archlinux.org/title/AUR_helpers>
34. yay README: <https://github.com/Jguer/yay>
35. Paru README: <https://github.com/Morganamilo/paru>
36. Paru manual page source: <https://raw.githubusercontent.com/Morganamilo/paru/master/man/paru.8>
37. Paru configuration manual source: <https://raw.githubusercontent.com/Morganamilo/paru/master/man/paru.conf.5>
38. Pikaur README: <https://github.com/actionless/pikaur>
39. Aurutils README: <https://github.com/aurutils/aurutils>
40. Aurutils `aur(1)` manual source: <https://raw.githubusercontent.com/aurutils/aurutils/master/man1/aur.1>
41. Pakku README: <https://github.com/kitsunyan/pakku>
42. Arch package metadata JSON endpoints (queried 2026-12-20): [`pacman`](https://archlinux.org/packages/search/json/?name=pacman), [`devtools`](https://archlinux.org/packages/search/json/?name=devtools), [`namcap`](https://archlinux.org/packages/search/json/?name=namcap), [`pacman-contrib`](https://archlinux.org/packages/search/json/?name=pacman-contrib), [`expac`](https://archlinux.org/packages/search/json/?name=expac), [`repod`](https://archlinux.org/packages/search/json/?name=repod), [`rebuild-detector`](https://archlinux.org/packages/search/json/?name=rebuild-detector), [`arch-audit`](https://archlinux.org/packages/search/json/?name=arch-audit), [`archlinux-repro`](https://archlinux.org/packages/search/json/?name=archlinux-repro), [`rebuilderd-tools`](https://archlinux.org/packages/search/json/?name=rebuilderd-tools)
43. GitHub repository metadata endpoints (queried 2026-12-20 for `pushed_at`/archived status): <https://api.github.com/repos/Jguer/yay>, <https://api.github.com/repos/Morganamilo/paru>, <https://api.github.com/repos/actionless/pikaur>, <https://api.github.com/repos/aurutils/aurutils>, <https://api.github.com/repos/kitsunyan/pakku>, <https://api.github.com/repos/max-baz/rebuild-detector> (old path `maximbaz/rebuild-detector` redirects), <https://api.github.com/repos/kpcyrd/rebuilderd>, <https://api.github.com/repos/archlinux/archlinux-repro>, <https://api.github.com/repos/archlinux/aurweb>, <https://api.github.com/repos/archlinux/devtools>, <https://api.github.com/repos/archlinux/pacman-contrib>, <https://api.github.com/repos/eli-schwartz/aurpublish>, <https://api.github.com/repos/falconindy/expac>
