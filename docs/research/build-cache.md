# Build and artifact cache design for pscku's AUR/makepkg workflow

**Status:** Research/design proposal, historically retained below. **v0.3 implementation status:** no build/artifact cache, reuse, build key schema, eviction, or build-cache fixture suite is implemented. AUR builds still use fresh private temporary workspaces/output, discard logs, report validated artifact metadata only, and remove temporary output/artifacts; there is no build output or artifact cache. The disposable `pscku/v1` cache currently holds verified external manifest/signature blobs, normalized advisory AUR RPC metadata entries at `entries/aur-rpc/<64hex>.json` plus their content-addressed snapshot blobs under `blobs/sha256`, and has explicit read-only/lifecycle `cache status`, `cache verify`, and `cache prune` (plus `repair --cache-maintenance`) behavior with cached AUR metadata/offline replay and lifecycle tests; cached advisory AUR metadata is never build eligibility, approval, or an install source. The build-cache model/budgets/reuse rules below remain proposals; see [`../usage.md`](../usage.md), [`../design/cache-offline-v0.3.md`](../design/cache-offline-v0.3.md), and [`../../CHANGELOG.md`](../../CHANGELOG.md).
**Scope:** local `makepkg`/AUR build inputs and outputs, pacman's package cache, compiler caches, clean-chroot/devtools implications, key/storage schema, safe reuse, invalidation, integrity, concurrency, eviction, and offline tradeoffs.
**Date:** 2026-12-20

This document is design guidance only. It does not claim that pscku implements these behaviors. No package was installed, no build was run, no package transaction was performed, and no host configuration was changed while preparing it. All local checks were read-only; this document is the only file written by this research task. Values described as "proposed" are policy choices, not measured optima.

## 1. Evidence baseline and invariants

### 1.1 Read-only host observations (2026-12-20)

The verification host is an Arch Linux system with:

- `pacman --version`: `Pacman v7.1.0 - libalpm v16.0.1`; `makepkg --version`: `makepkg (pacman) 7.1.0`; installed pacman package `7.1.0.r9.g54d9411-4`.
- `pacman-conf`: `CacheDir = /var/cache/pacman/pkg/`, `DBPath = /var/lib/pacman/`, `CleanMethod = KeepInstalled`, `DownloadUser = alpm`, `SigLevel` starting from `PackageRequired`/`DatabaseOptional`, and `LocalFileSigLevel = PackageOptional` (the local-file setting is host policy, not a universal default).
- `/etc/makepkg.conf` has commented `PKGDEST`/`SRCDEST`/`SRCPKGDEST`/`LOGDEST`/`BUILDDIR`, `BUILDENV=(!distcc color !ccache check !sign)`, `PKGEXT='.pkg.tar.zst'`, `SRCEXT='.src.tar.gz'`, `COMPRESSZST=(zstd -c -T0 -)`, and extra config drop-ins `/etc/makepkg.conf.d/{fortran,rust}.conf`.
- The pacman cache was root-owned (`/var/cache/pacman/pkg` mode `0755`) with 3,597 regular files at its top level; `du -sh` reported 5.3 GiB while `alpm:alpm` `download-*` staging directories inside it were mode `0700` and unreadable to the user, so 5.3 GiB is a lower-bound observation rather than an audited total. Cached package files were `root:root` mode `0644`; `.sig` sidecars were present. Examples included `pass-1.7.4-7-any.pkg.tar.zst`, `graphite-1:1.3.15-1-x86_64.pkg.tar.zst`, and matching `.sig` files.
- `devtools`, `ccache`, `sccache`, and `paccache` commands were absent; `pacman -Q` reported `devtools`, `ccache`, and `sccache` not found. `/usr/sbin/repo-add` was present.
- Reading `.BUILDINFO` from cached `pass-1.7.4-7-any.pkg.tar.zst` without installing it showed `format = 2`, `pkgbuild_sha256sum`, `builddir = /build`, `startdir = /startdir`, `buildtool = devtools`, `buildtoolver = 1:1.3.0-1-any`, `buildenv`, `options`, and the full `installed` package list. The package's `.PKGINFO` recorded `PKGVER = 1.7.4-7`, confirming that the epoch is absent when zero.
- The installed `/usr/share/makepkg/buildenv/compiler.sh` recognizes only `ccache` and `distcc` in `BUILDENV`; pacman's current upstream master also recognizes `sccache`. Feature support must be probed against the installed `makepkg`, not assumed from an older or newer manual.

### 1.2 Invariants for pscku

1. **A cache hit is not trust.** Bytes from the cache are untrusted until verified against the current build key and integrity data. Cache presence never authorizes installation or signing; approval state and package signature policy remain separate decisions, consistent with the companion cache/offline design.
2. **Never treat a filename or directory listing as a cache key.** `makepkg` itself only checks whether the expected output filename exists in `PKGDEST`; it does not verify that file's contents [1][19]. The pscku cache must be keyed by build inputs and verified by content digest.
3. **pscku does not own pacman's cache or devtools' chroot tree.** `/var/cache/pacman/pkg`, `/var/lib/pacman`, `/var/lib/archbuild`, and devtools working copies are outside pscku's garbage collection and permission model [4][5][8][9][16].
4. **Untrusted `PKGBUILD` code never runs during cache lookup or key computation.** Keying is done from reviewed file bytes, metadata, and resolved source identities, not by sourcing `PKGBUILD` on the host [3][17]. Executing `pkgver()`, `prepare()`, `build()`, `check()`, or `package()` requires the review gate and the sandbox policy in `build-sandbox.md`.
5. **Builds do not write directly into the immutable cache.** A build uses a disposable workspace and staging output directories; only a verified, complete result is atomically promoted into the cache.

## 2. What `makepkg` actually caches (and does not cache)

`makepkg` downloads/extracts sources, runs build functions, and creates package archives; it has no general verified build-artifact cache. Its persistent knobs are path variables and compiler-cache hooks, and its only built-in "already built" mechanism is a filename-existence check in `PKGDEST` [1][2][19].

### 2.1 Cache-related variables and defaults

| Variable | Effective meaning and default | Cache relevance |
| --- | --- | --- |
| `PKGDEST` | Directory for resulting package files. If unset, final package files are written to the directory where `makepkg` is invoked (`PKGDEST` defaults to `$startdir` after canonicalization) [1][2][19]. `--packagelist` lists names including `PKGDEST` and `PKGEXT` [1]. | Output staging only. A persistent/shared `PKGDEST` is hazardous because of filename-collision behavior (Section 2.4). |
| `SRCDEST` | Directory for downloaded source data. If unset, downloaded sources are stored in the current directory; `makepkg` symlinks regular source files from `SRCDEST` into `$srcdir`, and VCS sources are cloned/updated under `SRCDEST` [1][2][11][13][19]. | Source cache candidate, but raw `SRCDEST` is mutable and not integrity-keyed by itself. |
| `BUILDDIR` | Directory where the package is built. If unset, build subdirectories are under the invocation directory. With a separate `BUILDDIR`, `makepkg` uses `$BUILDDIR/$pkgbase/src` and `$BUILDDIR/$pkgbase/pkg`; when `BUILDDIR` is the invocation directory it uses `$BUILDDIR/src` and `$BUILDDIR/pkg` [2][19]. | Disposable workspace input. Must be writable and executable for built binaries; ArchWiki warns that a tmpfs used as `BUILDDIR` must not be mounted `noexec` [11]. Never share the same pkgbase workspace between concurrent builds. |
| `SRCPKGDEST` | Directory for source-only package files created by `makepkg --source`/`--allsource`; defaults to current directory [1][2]. | Separate artifact class and key dimension (`--source` vs `--allsource` include different source sets). |
| `LOGDEST` | Directory for logs enabled by `-L/--log`; defaults to current directory [1][2]. | Not an artifact-cache input by default; logs may reveal paths and build details, so treat as private metadata if cached at all. |
| `PKGEXT` | Extension/compression for built packages; default `.pkg.tar.zst`. Valid suffixes include `.pkg.tar` (no compression) and `.pkg.tar.{gz,bz2,xz,zst,lzo,lrz,lz4,lz,Z}` [2]. Overridable by environment [1]. | Changes output filename, container/compression, and bytes. Must be in the key; cache must not assume `.pkg.tar.zst`. |
| `SRCEXT` | Extension/compression for source packages; default `.src.tar.gz`. Same valid suffix family as `PKGEXT` with `.src` [2]. | Source-package key dimension; keep distinct from binary package cache. |
| `CARCH`, `CHOST` | Architecture and host triplet (for example `x86_64`, `x86_64-pc-linux-gnu`) [2]. | Required key fields, along with package `arch` resolution (`any` vs `CARCH`) [3][19]. |
| `BUILDENV` | Options such as `distcc`, `color`, `ccache`, `check`, `sign`; current upstream source also adds `sccache` as a build option. Defaults shown in man page are `(!distcc !color !ccache check !sign)` [2][21]. | Changes build behavior (`check`, `ccache`/`sccache`, `sign`, `distcc`) and must be in the key. |
| `OPTIONS` | Packaging options such as `strip`, `debug`, `lto`, `docs`, `libtool`, `staticlibs`, `emptydirs`, `zipman`, `purge`, `autodeps` [2][3]. | Must be in the key; they change files in the package and sometimes create separate debug packages. |
| Compiler flags and related variables | `CPPFLAGS`, `CFLAGS`, `CXXFLAGS`, `LDFLAGS`, `LTOFLAGS`, `DEBUG_CFLAGS`, `DEBUG_CXXFLAGS`, `MAKEFLAGS`, `NPROC`, `RUSTFLAGS`/language drop-ins [2][11]. | Must be fingerprinted after effective config/drop-ins/env overrides. Also fingerprint compiler/binutils/glibc versions or the installed-package set. |
| Compression commands | `COMPRESSGZ`, `COMPRESSBZ2`, `COMPRESSXZ`, `COMPRESSZST`, etc. specify command and options [2]. | Compression tool/version/options affect archive bytes and filename extension; record in key/packaging profile. |
| `SOURCE_DATE_EPOCH` | When set, `makepkg` exports it to subprocesses and unifies source and package mtimes/metadata around it; when unset, it uses its own start time internally but does not unify source timestamps [1]. | Required for deterministic keying; unset means the artifact depends on wall-clock build time (`builddate` in `.PKGINFO`/`.BUILDINFO`) and should not enter a reusable cache by default. |
| `BUILDTOOL`, `BUILDTOOLVER` | Optional identifiers for the tool ecosystem used for reproducible-build specs; written to `.BUILDINFO` when set [1][19]. | Record in toolchain provenance; devtools sets them in `.BUILDINFO` via `makechrootpkg` (`buildtool = devtools`) [19][22]. |

Configuration is layered: `/etc/makepkg.conf`, then `/etc/makepkg.conf.d/*.conf`, then `$XDG_CONFIG_HOME/pacman/makepkg.conf` or `~/.makepkg.conf` when the default config path is used; `MAKEPKG_CONF` selects an alternate file, and selected environment variables override config values [2][20]. `makechrootpkg` uses the chroot's configuration (derived from devtools' `/usr/share/devtools/makepkg.conf.d/$CARCH.conf`) and appends chroot-local `BUILDDIR=/build`, `PKGDEST=/pkgdest`, `SRCPKGDEST=/srcpkgdest`, `SRCDEST=/srcdest`, and `LOGDEST=/logdest` [11][16][22]. Therefore the fingerprint must cover the **effective** configuration for the selected backend, not merely the host's `/etc/makepkg.conf`.

### 2.2 Source acquisition, `SRCDEST`, and VCS behavior

- For a normal downloaded source, `makepkg` checks the local source directory first and then `$SRCDEST`; if a matching file already exists it treats it as "Found" and does not download it [20]. Regular sources are symlinked into `$srcdir` during extraction, while VCS sources are cloned/checked out into `$srcdir` from the repository directory in `$SRCDEST` [20][21]. This means a file in the PKGBUILD directory can shadow a same-named file in `SRCDEST`; the key must hash the actual selected bytes, not just the URL.
- Download helpers write through a temporary file (often `%o`, typically `<filename>.part`) and `mv -f` it to the destination [20][2]. `makepkg` does not take a cross-process lock around `SRCDEST` or this temporary name. Two builds sharing an `SRCDEST` for the same mutable source can race on the `.part` file or final rename.
- Source integrity checks cover declared `cksums`/`md5sums`/`sha1sums`/`sha224sums`/`sha384sums`/`sha512sums`/`sha256sums`/`b2sums` arrays, with `SKIP` bypassing that source's check; `--skipchecksums`, `--skippgpcheck`, and `--skipinteg` disable checks, and `--verifysource` downloads/verifies sources without building [1][3][20]. `makepkg -g/--geninteg` can generate checksums [1][3].
- VCS sources support `bzr`, `git`, `hg`, `svn`, and `fossil` URLs with optional `directory::`, `#branch`, `#commit`, `#tag`, and (for Git) `?signed` query syntax [3]. `--holdver` tells `makepkg` not to update an existing VCS source to the latest revision [1][19]. For Git `commit`/`tag` fragments, `makepkg` computes a deterministic `git archive` checksum; for branches (and other fragments that do not identify an immutable object) it reports `SKIP` [3][21]. Tags can move; record the **resolved commit SHA**, not just a tag/branch name.
- VCS source updates are network operations when the mirror is not held; a fetch failure is only a warning "to allow offline builds" in the Git downloader [21]. Thus an offline flow can accidentally attempt the network, and a non-held branch can resolve differently between runs. Explicit offline mode should pin commits and prevent network access.
- `--verifysource` is documented as useful for subsequent offline builds [1]. Combined with a pre-populated, read-only source snapshot and `--holdver` for VCS, it can establish the input side of an offline build; it does not supply missing build dependencies or toolchain packages.

### 2.3 Output naming, split/debug packages, and source packages

`makepkg` constructs package filenames as:

```text
$PKGDEST/<pkgname>-<fullver>-<pkgarch>$PKGEXT
```

where `fullver` is `epoch:pkgver-pkgrel` when `epoch > 0`, otherwise `pkgver-pkgrel` [19]. Thus epoch affects the **filename** when non-zero (as observed in `graphite-1:1.3.15-1-x86_64.pkg.tar.zst`), even though it is zero absent by default. Split packages share one build and produce multiple names; `debug` + `strip` can add a separate debug package; `--packagelist` prints expected package filenames including `PKGDEST` and `PKGEXT` [1][2][19]. For dynamic packages, `--packagelist` exits before `update_pkgver`, so it reflects the declared pre-build version, not necessarily the final version [19].

Source-only packages are written to `$SRCPKGDEST/<pkgbase>-<fullver>$SRCEXT` [19]. `--source` excludes downloadable remote sources, while `--allsource` includes all sources [1]. A source-package cache must therefore key the mode (`source` vs `allsource`) separately from a binary package cache.

`pkgver()` is run after download/extract/prepare and, if it changes `pkgver`, `makepkg` rewrites the build file in place to set the new `pkgver` and reset `pkgrel=1` (when the build file is writable) [3][19]. This mutates the reviewed working tree. Build in a disposable copy, record the original PKGBUILD hash before build, and record final `pkgver`/`pkgrel`/`epoch` as output metadata rather than assuming the edited file is still the reviewed input.

### 2.4 Existing output files: filename-only "reuse" is unsafe

Before building, `makepkg` checks whether the expected filename already exists in `PKGDEST`:

- without `--install` it exits with error code 13 ("A package has already been built") unless `-f/--force` is given;
- with `--install` it warns that a package has already been built and installs the **existing file** without rebuilding or checking that it corresponds to the current build inputs [1][19].

`--force` bypasses the check, and package creation removes/overwrites the existing path and writes directly with shell redirection rather than atomic temp-and-rename [19]. Therefore:

- pscku must give each build a fresh, empty staging `PKGDEST` (and `SRCPKGDEST` if building sources);
- a pscku cache hit must be served by copying/reflinking a verified blob to a new output path, not by placing an unverified file in `PKGDEST` and invoking `makepkg`;
- `makepkg --install` must never be part of the cache path;
- a pre-existing file in `PKGDEST` is a cache **miss/error**, never a hit.

### 2.5 Tainting options and workspace mutations

The following make a build unsuitable for automatic cache publication/reuse unless handled by an explicit, recorded policy (proposed deny-by-default list):

- `--skipinteg`, `--skipchecksums`, `--skippgpcheck`: integrity checks disabled [1];
- `--noextract` (`-e`), `--repackage` (`-R`): reuse an existing `$srcdir`/`$pkgdir` tree that is not necessarily derived from the keyed source snapshot [1][19];
- `--ignorearch`: ignores/misreports architecture constraints, so the keyed architecture claim may be false [1][3];
- `--force` when an existing output is present, especially with `--install` [1][19];
- `--nodeps`: skips dependency checks; dependencies must still be recorded, but the build may succeed/fail due to unmodeled missing tools [1];
- `--nocheck`/`--check`: changes whether `check()` runs; record the effective setting in the key and policy (tests can have side effects; Arch's reproducible-build infrastructure skips `check()` because it can be flaky [15]);
- `--config` or `MAKEPKG_CONF` with an unreviewed/extra config, or environment overrides of `PKGDEST`/`SRCDEST`/`BUILDDIR`/`PKGEXT`/`CARCH` etc. [1][20];
- `--sign`/`BUILDENV=(... sign ...)`: creates a `.sig` sidecar using the user's GnuPG keyring; signing is a separate trusted operation and signatures are not needed to verify a locally built package unless policy explicitly requires it [1][2][3].

`PKGBUILD` is Bash, not data. Top-level code and `prepare()`, `pkgver()`, `build()`, `check()`, `package()` execute with the invoking user's access (only `package()` runs under fakeroot, which is not a security boundary) [3]. Arbitrary network access, clocks, home-directory reads, or writes in those functions cannot be fully captured by a cache key; safe caching therefore depends on the sandbox/controlled environment and on rejecting mutations outside the declared inputs.

### 2.6 Reproducible-build inputs and `.BUILDINFO`

Arch is actively working on reproducible builds; not all packages are bit-for-bit reproducible [14][15]. `makepkg` uses `SOURCE_DATE_EPOCH` to unify metadata/mtimes when it is set, and otherwise uses its own start date without unifying source timestamps [1]. The source-date-epoch spec defines the variable as a deterministic UNIX timestamp derived from the source and requires build processes to use it for embedded timestamps [26]. Reproducible-build variations that remain relevant to cache keys include build path, locale/timezone, archive metadata, file permissions/order, timestamps, random seeds, filesystem order, and toolchain/architecture information [27].

When built, `makepkg` writes `.PKGINFO` and `.BUILDINFO` into each package. Current `.BUILDINFO` format 2 records `pkgname`, `pkgbase`, `pkgver` (full version), `pkgarch`, `pkgbuild_sha256sum` (only the build file), `packager`, `builddate`, `builddir`, `startdir`, `buildtool`, `buildtoolver`, `buildenv`, `options`, and the full installed package list (`installed`) [19][27]. The installed list is a useful toolchain/dependency fingerprint, but it is generated from the build environment and does not capture source checksums, auxiliary repo files, exact environment variables, cache state, or sandbox policy. Treat `.BUILDINFO` as useful provenance/cross-check data, never as the sole cache key or as proof of safety.

Proposed reproducible cache profile:

- Set `SOURCE_DATE_EPOCH` deterministically per reviewed recipe (for example from the pinned commit date or a recorded value), include its exact value in the key, and normalize source-file mtimes before build.
- Use a fixed sandbox build path (for example `/startdir`, `/build`) and fixed locale/timezone (`C`/`UTC` or chosen values); record them in the key. A host build under a random temporary path must include that path in the key or disable cross-run reuse.
- Record effective `CFLAGS`/`CXXFLAGS`/`LDFLAGS`/`LTOFLAGS`/`DEBUG_*`, `MAKEFLAGS`/parallelism, packaging options, effective config-file bytes/hashes, and used tool versions. `makepkg` records `buildenv`/`options`, but not all of these.
- Do not claim bit-for-bit reproducibility merely because `SOURCE_DATE_EPOCH` is set; verify it separately with `makerepropkg`/`repro` where desired [14][15].

### 2.7 Devtools and clean-chroot implications

`devtools` provides `mkarchroot`, `makechrootpkg`, `arch-nspawn`, and `pkgctl` for clean-chroot builds; `pkgctl build` uses chroot environments under `/var/lib/archbuild/` by default [8][9][10][16]. ArchWiki warns that official PKGBUILDs assume a clean chroot because dirty hosts can change detected dependencies and runtime behavior [17]. However, a clean chroot is a reproducibility/cleanliness mechanism, not a hostile-code sandbox, and its cache interactions require care:

- `makechrootpkg(1)` defaults to `--syncdeps --noconfirm --log --holdver --skipinteg` [8][22]. The wrapper runs a host-side `makepkg --verifysource -o` stage before the chroot build; user-supplied skip/version options are forwarded, but the default `--skipinteg` is part of the in-chroot makepkg invocation [22]. pscku must independently verify sources and must not rely on devtools defaults as an integrity check.
- `makechrootpkg` configures the working copy with `BUILDDIR=/build`, `PKGDEST=/pkgdest`, `SRCPKGDEST=/srcpkgdest`, `SRCDEST=/srcdest`, `LOGDEST=/logdest`; it bind-mounts the invoker's `$PWD` read-write at `/startdir` and the host `$SRCDEST` read-write at `/srcdest`, then moves `/pkgdest/*` and `/srcpkgdest/*` to host `$PKGDEST`/`$SRCPKGDEST` after the build [22]. Thus an untrusted build can modify the host source cache or reviewed PKGBUILD directory through those writable binds.
- `-d <dir>` adds a read-write bind; `-D <dir>` adds a read-only bind; `-t` mounts a tmpfs; `-c` cleans the working copy; `-T` uses a temporary working copy; `-u` updates the working copy; `-l` selects a working copy; `pkgctl -w` selects a worker slot [8][9]. Working copies are locked with `$copydir.lock` and the pristine root with `$chrootdir/root.lock`, but different copies/slots still share whatever host paths the administrator binds [22].
- Devtools' current `config/makepkg/x86_64.conf` differs from a typical host config: it sets `BUILDENV=(!distcc color !ccache check !sign)`, different `CFLAGS`/`LDFLAGS` hardening flags, and `COMPRESSZST=(zstd -c -T0 --ultra -20 -)` [22], while the verified host used `COMPRESSZST=(zstd -c -T0 -)` and its own flags. Host-built and devtools-built packages can therefore differ despite the same source and version. Key on the effective backend config profile, not just a package version.
- Updating the chroot (`-u`, `pkgctl build -c`, or `pacman -Syuu` inside the root) changes the toolchain and dependency set. Record a rootfs/package-set digest; unprivileged pscku may need an administrator-provided manifest or digest because `/var/lib/archbuild` is typically root-owned.
- `makechrootpkg` sources `PKGBUILD` on the host to obtain `pkgbase`/`pkgname` [22] and binds the reviewed directory read-write; pscku must not invoke it on unreviewed AUR content or mutate the review checkout. Prefer an admin-provisioned external backend as described in `build-sandbox.md`; do not automatically elevate or install devtools.

### 2.8 `ccache` and `sccache`

These are **compiler caches**, not package/artifact caches. Their entries are object/preprocessed outputs and must not be confused with verified Arch package archives.

**`ccache`**

- Selected by `BUILDENV` `ccache` (or PKGBUILD `options=(ccache)`); current `makepkg` prepends `/usr/lib/ccache/bin` to `PATH` when enabled [2][21]. ArchWiki documents enabling it in `/etc/makepkg.conf` and using `CCACHE_DIR`/`max_size` [12]. A user `PATH` containing `/usr/lib/ccache/bin` can also activate it outside `BUILDENV` [12], so record the effective `PATH`/wrappers.
- On Linux, the default cache directory is `$HOME/.ccache` if that directory exists, otherwise `$XDG_CACHE_HOME/ccache` if set, otherwise `$HOME/.cache/ccache`; default max size is 5 GiB, with approximate LRU cleanup driven by mtimes [23]. `max_files`, `namespace`, `read_only`, `compiler_check`, `sloppiness`, `base_dir`, `hash_dir`, `hard_link`, `file_clone`, `remote_storage`, and `stats` affect behavior [23].
- `compiler_check` defaults to hashing compiler mtime/size; `content` hashes the compiler binary [23]. For cache validity across compiler upgrades, use `content` or a version command, and still record the toolchain fingerprint in the package build key.
- `read_only` reads existing results without adding new ones (statistics still update unless `stats=false`); `CCACHE_RECACHE` bypasses existing results [23]. `namespace` logically separates entries sharing the same storage; `--evict-namespace` can remove one namespace [23].
- `hard_link` shares inodes between cache and build outputs; modifying an output can corrupt the cache, and mtime side effects can confuse build systems [23]. Keep it disabled for shared/trusted cache boundaries.
- ccache docs explicitly allow sharing a local cache only when all users are trusted, permissions/setgid are set up, and `hard_link` is false [23]. Corrupt/bad objects remain in the cache until rebuilt with `CCACHE_RECACHE` or cleared [23]. Its integrity checksums detect corruption, not adversarial writers; do not share a writable ccache with untrusted builds.
- For `makechrootpkg`, ArchWiki shows binding a cache directory read-write with `-d` to persist it across chroot cleans [12]. That makes the compiler cache writable by the chroot build user and therefore a potential poisoning channel; use a per-build or read-only cache for untrusted content.

**`sccache`**

- Local disk storage defaults to `~/.cache/sccache` on Linux with a 10 GiB default limit; `SCCACHE_DIR` and `SCCACHE_CACHE_SIZE` configure location and size (integer plus `K`/`M`/`G`/`T`, powers of 1024) [24]. `SCCACHE_LOCAL_RW_MODE=READ_ONLY` prevents new local writes [24].
- **Local storage supports only one sccache server at a time; multiple concurrent servers race and cause spurious build failures** [24]. Use one server/cache root per trust domain and do not point multiple server instances at the same directory.
- `sccache` works via compiler wrappers / `RUSTC_WRAPPER`; it is not controlled by `makepkg`'s `ccache` path logic on pacman 7.1.0 [21][25]. Newer upstream pacman source adds a `sccache` `BUILDENV` option and `/usr/lib/sccache/bin` handling, mutually exclusive with `ccache`/`distcc` [21]. Probe installed support before assuming `BUILDENV=(... sccache ...)` works.
- Preprocessor cache mode defaults on for C/C++ and can silently produce stale results in documented cases (newly appearing headers, time macros if ignored, directory/base-dir interactions) [24]. `SCCACHE_RECACHE=1` overwrites corrupt/bad entries; `SCCACHE_C_CUSTOM_CACHE_BUSTER` separates cache namespaces [25]. Rust crates that invoke the linker (bin/dylib/cdylib) and incremental compilation are not cached by default [25]. Do not enable `sloppiness`/stale-hit options for a strict reproducible profile.

Proposed policy: strict/cacheable builds run with compiler caches disabled by default (`BUILDENV=(... !ccache ...)` and no externally injected `ccache`/`sccache` wrappers). Optional compiler-cache-assisted local builds may use dedicated per-user/per-toolchain directories with explicit size limits and recorded config; for untrusted/sandbox builds, use read-only compiler caches or ephemeral per-build caches, never a shared writable persistent cache. If a compiler cache is used, record its kind/version/namespace/config in the package build key, because a stale or poisoned compiler cache can change the produced package while source/versions appear unchanged.

## 3. Pacman package cache layout and ownership

### 3.1 Semantics

`pacman.conf(5)` defines `CacheDir` (default `/var/cache/pacman/pkg/`, absolute, multiple values allowed). Cache directories are searched in listed order; if a file is missing from every cache directory, pacman downloads it to the first **writable** directory [5]. `--cachedir` can specify alternatives, and `DownloadUser` requires that user to have access to the cache [4][5]. `DBPath`, sync databases, and the local database are separate from the package cache [4][5].

`pacman(8)` documents `-Sc` removing packages no longer installed plus unused sync databases, and `-Scc` removing all files from the cache, with confirmation prompts [4]. `CleanMethod=KeepInstalled` (default) uses the local DB to define "no longer installed"; `KeepCurrent` uses sync databases so a shared cache stays useful across machines [5][18]. Pacman does not automatically remove old/uninstalled package versions, which supports downgrades/reinstalls from cache [18].

`paccache(8)` removes old packages from the cache; it keeps the **last three versions** by default, with `--keep`, `--uninstalled`, `--min-atime`/`--min-mtime`, `--move`, and `--cachedir` options [6]. ArchWiki documents `paccache -r`, `paccache.timer` weekly cleanup, and using `paccache -c ~/build/packages/` for a custom `PKGDEST` [11][18]. `paccache` was not available on the verified host; its policy is not pscku's to enforce automatically.

### 3.2 On-disk observations and naming

Observed layout on 2026-12-20 was consistent with the documented format:

- package archives and detached `.sig` files coexist in `/var/cache/pacman/pkg`;
- package names follow `pkgname-fullver-pkgarch.pkg.tar.*` where `fullver` includes `epoch:` when non-zero (for example `graphite-1:1.3.15-1-x86_64.pkg.tar.zst`);
- `any`-architecture packages use `-any` (for example `pass-1.7.4-7-any.pkg.tar.zst`);
- `download-*` subdirectories were owned by `alpm:alpm`, mode `0700`, matching the configured `DownloadUser = alpm`; cached package files were root-owned `0644` and the cache directory was `0755`;
- pacman-owned sync databases live under `/var/lib/pacman`, not in `CacheDir` [5].

The cache can contain multiple versions of the same package, old compression extensions, partial/resumed downloads, and `.sig` files. None of those names proves that a file matches the current repository or a local build. `pacman` verifies package signatures according to configured `SigLevel`/`LocalFileSigLevel`; the observed host had `LocalFileSigLevel = PackageOptional`, but pscku must query the actual host configuration rather than assume it [4][5][28].

### 3.3 Boundary for pscku

- Read resolved `CacheDir`/`DBPath`/policy via `pacman-conf` when needed, but never create, rewrite, delete, chmod, or garbage-collect files under pacman's cache or database paths. Never touch `db.lck` or sync DB files [4][5].
- Use a separate pscku-managed directory for its own source/build/artifact cache. If a built package is copied into pacman's cache or a local repository, that is an explicit user/admin action outside automatic cache GC.
- `repo-add`/`repo-remove` (for a user local repository) are separate database-maintenance operations; `repo-add` has a lock with `-w/--wait-for-lock` and `-R/--remove` can delete old package files from disk [7]. Do not let cache eviction orphan repository database entries or delete files still referenced by a local repo. Promotion to a local repo should verify package digests, provenance/approval, and signatures as configured; it must not be automatic on cache hit.
- For the observed host, `PKGDEST` outside the pacman cache is the safe default for AUR outputs; if the user chooses `/var/cache/pacman/pkg` as `PKGDEST`, pscku should refuse or warn, because that conflates untrusted builds with pacman-owned cache content.

## 4. Proposed pscku build/artifact cache model

### 4.1 Separate stores and trust domains

Use the same root and XDG conventions as the companion cache design (`$XDG_CACHE_HOME/pscku/v1`, mode `0700`, local POSIX filesystem). Keep four logically separate classes:

1. **Source store:** immutable, digest-addressed source bytes and VCS objects/commits; provenance records. Never executed from the store.
2. **Build workspace / staging:** disposable, private per-build directories for `PKGBUILD` copy, `BUILDDIR`, `SRCDEST`, `PKGDEST`, `SRCPKGDEST`, logs. Must allow execution and writes; may be on a different filesystem from the cache, but publication uses a same-filesystem `tmp/` under the cache root.
3. **Artifact store:** immutable package/source-package blobs, build-entry metadata, and optional rebuildable package-identity index. This is not an installation/approval authority.
4. **Compiler caches:** optional separate ccache/sccache directories managed by their own tools, with their own size limits and trust domains; not part of the artifact store.

Trust-domain key dimensions (proposed): operating-system/rootfs identity or image digest, architecture, toolchain fingerprint, effective makepkg config fingerprint, sandbox/backend profile, and user UID. Entries produced in a sandbox with a known rootfs digest may be marked host-local but portable to an identical digest; host builds with uncontrolled host state are local-only and must not be silently reused by another user/host.

### 4.2 Storage layout

```text
$XDG_CACHE_HOME/pscku/v1/                  # 0700, local filesystem, user-owned
  .lock                                   # global maintenance lock (flock)
  locks/<hash>.lock                       # per-resource locks (persistent files)
  tmp/                                    # same-filesystem temp for atomic publish
  blobs/sha256/ab/<remaining-hex>         # immutable bytes, mode 0400
  entries/
    source/<source-key>.json              # source provenance/verification
    build/<build-key>.json                # build inputs + output blobs
    package/<identity-key>.json           # optional rebuildable lookup index
  git/<repo-key>/...                      # bare VCS mirrors, accelerator only
  quarantine/<id>/                        # reason + quarantined bytes/metadata
  # optional/configurable workspace (exec allowed) may be elsewhere
```

Paths use fixed hashes or validated labels, never untrusted `pkgname`/`pkgver`/URL components. `pkgname` may contain `@ . _ + -` and `pkgver`/epoch may contain characters such as `:`; keeping them only in metadata avoids path traversal, collisions, and filename-length issues [3][19]. All blobs are immutable and re-verified when read; metadata files are strict, schema-versioned JSON written atomically. Do not use a filename, mtime, or `SRCDEST` existence check as proof of content.

### 4.3 Build-key schema

Proposed key definitions:

```text
build_key  = SHA-256( "pscku.build-key.v1\0"  || canonical_json(build_key_inputs) )
source_key = SHA-256( "pscku.source-key.v1\0" || canonical_json(source_identity_inputs) )
```

`source_identity_inputs` contains source kind, name, redacted origin, requested fragment/subdirectory, and resolved content identity (content SHA-256 and size for a regular file; VCS URL, resolved commit SHA, and optional tree/archive digest for a VCS source). A mutable branch/tag name alone is not a source identity; if the resolved content/commit is not already known from reviewed/pinned metadata, source lookup is a miss and policy governs fetching. Identical bytes from different origins get distinct `source_key` records but may share one content-addressed blob.

Canonicalization: UTF-8, object keys sorted lexicographically by code point, no insignificant whitespace, arrays preserving semantic order (source order matters), lowercase hex digests, integers encoded as integers (not floats), and explicit `null`/`false` values rather than omitted-vs-default ambiguity. Add schema/domain prefixes so keys cannot be confused with other hashes. Bump the domain when canonical input semantics change.

Required key input groups (proposed; all fields must be present or explicitly `null`/`disabled`):

| Group | Fields | Why |
| --- | --- | --- |
| Identity/version | `pkgbase`, ordered `pkgname[]`, `epoch`, `pkgver`, `pkgrel`, and `has_pkgver_function`. For static packages use the reviewed values. For dynamic `pkgver()` packages, include the declared values and a dynamic flag; final resolved version fields belong in output metadata (Section 2.3). | Covers package identity and avoids treating a stale declared version as the final version. `pkgrel`/epoch changes are distinct builds. |
| Output mode | `output_mode`: `binary`, `source`, or `allsource`, plus any explicit option that changes output selection. `--noarchive`, `--nobuild`, and `--verifysource` are non-publishing modes and must not produce a package cache entry. | `--source` and `--allsource` produce different source archives, and both differ from binary package outputs; binary, source-only, and all-source entries must not alias [1][19]. |
| Recipe tree | `tree_sha256` over the reviewed source tree (all files except `.git`, including `PKGBUILD`, patches, install/changelog files, local source files, `keys/pgp/*` used for verification, and any other repo file), with path bytes, entry type, executable/mode bits, symlink targets, content SHA-256/size, and normalized mtime policy; plus explicit `pkgbuild_sha256`. | `PKGBUILD` hash alone misses auxiliary and local files; `.SRCINFO` is generated metadata and is not a substitute [3][19]. |
| Sources | Ordered source list including arch-specific sources: source name, URL/kind (without credentials), declared integrity algorithm/value or `SKIP`, verified status, and resolved content identity (blob SHA-256/size for regular files; VCS URL + fragment + resolved commit SHA + tree/archive checksum if available). Record which path (`startdir` vs `SRCDEST`) supplied each file. | Source URL alone is mutable; `SKIP` and branch refs cannot identify bytes. Order and arch-specific sources affect build behavior [3][20]. |
| Architecture | `CARCH`, `CHOST`, package `arch` output(s) (`any` or `CARCH`), and effective architecture-specific source/option selection. | Same source/PKGBUILD can yield different outputs on another arch; `--ignorearch` is tainted. |
| Effective makepkg config | Hash/canonical values of effective `/etc/makepkg.conf` + drop-ins + user override (or chroot config): `BUILDENV`, `OPTIONS`, compiler/linker/debug/LTO flags, `MAKEFLAGS`/`NPROC`, `PKGEXT`, `SRCEXT`, compression command arrays, `PACKAGER`, `INTEGRITY_CHECK`, `DBGSRCDIR`, `PACMAN_AUTH` policy (not credentials), `BUILDTOOL`/`BUILDTOOLVER`, and `SOURCE_DATE_EPOCH` presence/value. | Config changes alter bytes without changing `PKGBUILD` or version. Record effective `BUILDENV`/`OPTIONS` because PKGBUILD `options=()` can override defaults. |
| Reproducibility/environment | `SOURCE_DATE_EPOCH` (required numeric value for cacheable profile), normalized source mtime policy, locale (`LC_ALL`/`LANG`), `TZ`, `umask`, fixed `startdir`/`builddir` values or path policy, allowlisted environment hash, and random/clock controls if provided. | Arch's makepkg only unifies timestamps when `SOURCE_DATE_EPOCH` is set [1]; build path/locale/timezone/archive metadata affect outputs [27]. |
| Toolchain | Sorted installed-package set digest for the actual build root (`name-version-arch`, equivalent to `.BUILDINFO installed` scope), plus explicit key tool versions/digests (`makepkg`, `pacman`, `fakeroot`, compiler/driver, binutils, glibc, `bsdtar`, compressor, Python/Rust/Go if used), kernel/rootfs identity where visible. | Compiler upgrades, dependency changes, or chroot refresh can change outputs [19][27]. Must come from the actual build root, not host DB for a chroot build. |
| Backend/sandbox | Backend kind (`host`, `bwrap`, `devtools`, other), backend/profile version, privilege policy, rootfs/image manifest/digest, sandbox flags (network, mounts, user namespace), and install/user identity context. | Host vs clean chroot vs devtools configs produce different environments; devtools config differs from host config [17][22]. Untrusted sandbox vs host must not share reuse scope. |
| Compiler cache state | `none` or compiler-cache kind/version, cache directory trust-domain ID, namespace, read-only/recache/compiler-check/sloppiness/path-normalization settings, and wrapper activation in `PATH`/`RUSTC_WRAPPER`/`CC`/`CXX`. | Stale or poisoned compiler caches are unkeyed inputs if omitted; ccache/sccache settings affect hit/miss and therefore potentially output [23][24][25]. |
| Policy/generation | `policy_version`, `trust_generation` (operator-incremented invalidator), and allowed/denied flags (for example `allow_skip_integrity=false`, `allow_mutable_sources=false`). | Allows global invalidation of all entries after a discovered poisoning or policy change without trusting old metadata. |

Explicit exclusions/rules:

- Do not include transient cache metadata (`last_used_at`, lock owner, access time) in `build_key`.
- Do not include secrets or credentials in recorded URLs/environment; redact credentials and key material. GPG key IDs/fingerprints used for signing/verification are provenance metadata, not private key material.
- For dynamic packages, final `epoch/pkgver/pkgrel` and actual output filenames are recorded in the build entry and package index; lookup by final version is allowed only after matching the precomputed key and verified output record.
- A source with `SKIP` checksum or a mutable branch is not automatically cache-safe. Either pin the actual content (record a verified content/commit digest) or mark the entry non-reusable. A build that reads undeclared network resources in `prepare()`/`build()`/`check()`/`package()` cannot be represented by this key; reject network in the sandbox or mark the build uncacheable.

### 4.4 Record schemas (illustrative)

Source record:

```json
{
  "schema": "pscku.source-entry.v1",
  "source_key": "<64 lowercase hex>",
  "kind": "http|local|vcs",
  "name": "example-1.0.tar.gz",
  "origin": "https://example.invalid/example-1.0.tar.gz",
  "selected_path": "SRCDEST",
  "blob_sha256": "<64 hex>",
  "size": 1234567,
  "declared_integrity": "sha256:<64 hex>",
  "verified": true,
  "skip_integrity": false,
  "vcs": null,
  "fetched_at": "2026-12-20T00:00:00Z",
  "verified_at": "2026-12-20T00:00:00Z"
}
```

VCS fields, when present, include `url` (redacted), fragment type/value, resolved `commit`, tree/archive checksum if computed, and verification of signed revision/authorized key where policy requires it. A VCS record never identifies a source by branch name alone.

Build record:

```json
{
  "schema": "pscku.build-entry.v1",
  "build_key": "<64 lowercase hex>",
  "state": "complete",
  "output_mode": "binary",
  "identity": {
    "pkgbase": "example",
    "pkgname": ["example", "example-docs"],
    "declared": {"epoch": 0, "pkgver": "1.0", "pkgrel": "1", "has_pkgver_function": false},
    "final": {"epoch": 0, "pkgver": "1.0", "pkgrel": "1", "pkgarch": ["x86_64", "any"]}
  },
  "inputs": {
    "tree_sha256": "<64 hex>",
    "pkgbuild_sha256": "<64 hex>",
    "source_keys": ["<64 hex>"],
    "toolchain_fingerprint": "<64 hex>",
    "config_fingerprint": "<64 hex>",
    "environment_fingerprint": "<64 hex>",
    "backend_profile": "sandbox-v1",
    "source_date_epoch": 1760000000,
    "compiler_cache": "none"
  },
  "outputs": [
    {
      "pkgname": "example",
      "pkgtype": "pkg",
      "epoch": 0,
      "pkgver": "1.0",
      "pkgrel": "1",
      "pkgarch": "x86_64",
      "filename": "example-1.0-1-x86_64.pkg.tar.zst",
      "blob_sha256": "<64 hex>",
      "size": 987654
    }
  ],
  "signature": {"present": false, "filename": null, "blob_sha256": null},
  "created_at": "2026-12-20T00:00:00Z",
  "last_used_at": "2026-12-20T00:00:00Z",
  "determinism": "unverified",
  "scope": "host-local"
}
```

The optional package index maps `(pkgbase, pkgname, epoch, pkgver, pkgrel, pkgarch)` to `build_key` and output identifiers. It is a convenience only: after an index hit, load and validate the build entry and blob digest before returning anything. `output_mode` must agree with the recorded `pkgtype` values (`pkg`, `debug`, `source`, `allsource`) and the expected filenames; a mismatch is rejected. The build entry must list every expected output produced by the build; a split/debug/source-package build with missing or unexpected files fails publication rather than storing a partial entry. `.sig` files, when produced, are separate auxiliary outputs with their own digest and signature-verification policy; package blob identity does not depend on signature timestamp.

### 4.5 Blob identity

`blob_sha256` is the SHA-256 of the exact bytes stored at `blobs/sha256/<first-two-hex>/<remaining-hex>`; the file size must match metadata. Deduplication is by digest only. Content provenance remains per build/source entry; a blob shared by two keys does not merge their approvals. Blobs are never modified, truncated, hard-linked into build workspaces, or opened for write by pscku after publication.

## 5. Safe reuse and invalidation rules

### 5.1 Reuse preconditions (all must hold)

A cache lookup may return an artifact only when:

1. **Input key recomputed from current reviewed inputs** (source tree hash, PKGBUILD hash, source content/commits, effective config, arch, toolchain/rootfs digest, env/reproducibility settings, backend policy) exactly matches a published `build_key`. The key must not be copied from `.SRCINFO`, a filename, cache metadata, or an untrusted source without recomputation.
2. **Approval and review state still valid** for the exact tree/commit (approval state lives in durable state, not cache). If the approval was withdrawn/changed, do not serve the artifact even if bytes and key match; require a fresh decision.
3. **Integrity policy satisfied:** every source is verified by declared checksums/signatures or pinned VCS commit/content digest; no `SKIP` source unless pinned by verified content; no skipped PGP verification; no tainted options from Section 2.5; no mutable branch/tag-only identity.
4. **Entry is complete and internally consistent:** schema valid, state `complete`, output list matches expected package/split/debug/source outputs, no extra/missing output, all output blobs exist, sizes/digests match, and no conflicting entry exists for the same `build_key`.
5. **Blob re-verification at use:** open with containment/no-follow semantics, confirm regular file, size and SHA-256 match, then copy/reflink to a fresh staging path (never hand out the cache path for mutation). If signing/install is later authorized, verify `.sig` against the configured keyring/policy at that boundary.
6. **Compatibility/scope match:** same architecture, toolchain/rootfs/profile and trust domain; cross-host or cross-user reuse requires a portable/verified determinism status and matching rootfs/toolchain fingerprint, not merely a matching package version.
7. **Entry not invalidated/quarantined:** no denylist/quarantine marker, no policy-generation mismatch, and not expired under the chosen TTL for unverified/foreign entries.

A verified cache hit proves "these bytes were produced for these recorded inputs in this scope." It does **not** prove that the AUR package is safe, that the build is bit-for-bit reproducible, or that installation is approved.

### 5.2 Publication protocol

Only publish after a controlled build:

1. Create fresh disposable workspace and staging output directories; copy the reviewed tree (do not build in the reviewed checkout); populate per-build source inputs from verified source snapshots (read-only bind or copy/reflink); never mount the immutable cache writable into the build.
2. Record pre-build key inputs and toolchain/rootfs fingerprint. Run the backend with network policy, dependency policy, config, and `output_mode` from the reviewed profile; capture exit status and outputs. Do not use `makepkg --install`, reuse pre-existing `PKGDEST`, or accept files produced by a failed build. Never publish package entries from `--noarchive`, `--nobuild`, or `--verifysource` (`--verifysource` may only prepare verified source records).
3. Post-build: verify toolchain/rootfs fingerprint did not change during the build (for mutable host environments); if changed, discard or mark tainted. Verify all produced files are regular files, match expected output names for the `output_mode` and split/debug rules, and parse/check minimal package structure (for example `.PKGINFO` consistency and archive format) without trusting embedded metadata as an authorization signal. Record actual final versions/filenames.
4. Hash outputs into temporary blobs, `fsync`, atomically install blobs, then atomically install build metadata under the key. If an existing complete entry has the same key but different output digest, do not overwrite: treat as nondeterminism/conflict, quarantine the attempt, and mark the key/manual policy for review. If the same key and digest match, reuse existing blobs and update usage accounting.
5. Record `created_at`, `last_used_at`, size, scope, determinism status, and provenance; approval state remains separate.

### 5.3 Invalidation matrix

Because keys are exact-input hashes, most changes naturally produce a miss. The table makes the required behavior explicit, including cases where a key alone is insufficient.

| Event/change | Key result / required action |
| --- | --- |
| `pkgver`, `pkgrel`, or `epoch` changes | New `build_key`; never reuse old artifact for new identity. Keep old entries only for GC/downgrade provenance. |
| `PKGBUILD`, patch, install/changelog file, local source file, `keys/pgp` file, or any reviewed tree file changes | Tree/PKGBUILD hash changes -> new key. Do not rely on `pkgrel` bump alone; maintainers may rebuild without changing it, so hash the bytes. |
| Source URL/name/order/arch-specific selection changes | New source list -> new key. |
| Checked source bytes change; checksum mismatch; `SKIP` source changed; content digest differs | No reuse; quarantine mismatched blob/entry and fetch/rebuild only after verification. |
| VCS branch/tag moves; resolved commit changes | New resolved commit -> new key. Rewritten tag/ref that resolves to new commit invalidates old mapping; pinned commit immutable. Never key by branch name alone. |
| `SOURCE_DATE_EPOCH` changes or becomes unset | New key if changed. If unset, do not publish/reuse under the strict deterministic profile; treat as time-dependent local-only or reject. |
| Effective makepkg config/flags/options/BUILDENV/PKGEXT/SRCEXT/compressor/PACKAGER/compiler cache state changes | New config/environment fingerprint -> new key. Changing compression or `PKGEXT` changes output filename/bytes even if source is identical. |
| Architecture/CARCH/CHOST/package arch changes | New key; `any` vs arch-specific output is a distinct artifact. |
| Installed package set, compiler/glibc/binutils/fakeroot/makepkg version, chroot/rootfs updates | New toolchain/rootfs fingerprint -> miss. If fingerprint changes between pre- and post-build checks, discard the build. |
| Backend sandbox/profile, mount/network policy, fixed build path/startdir policy changes | New backend/profile key scope; do not reuse host-built artifacts in a clean chroot or vice versa. |
| Non-deterministic rebuild yields different digest for same key | Quarantine conflict, do not overwrite; mark key non-reusable/nondeterministic until investigated. |
| Blob digest/size mismatch, invalid metadata, missing/extra output, wrong permissions, unexpected symlink | Quarantine entry and offending blob; never repair silently from metadata; rebuild/fetch after policy check. |
| Approval revoked/changed (tree/commit mismatch) | Invalidate use permission immediately; artifact may remain for provenance but cannot be served as approved. |
| Discovered poisoned source/toolchain/ccache or compromised key | Increment `trust_generation`/deny keys/digests; quarantine entries; require rebuild from clean inputs. Do not rely solely on deleting entries. |
| Schema/policy version change | Bump key domain/policy version; old entries are ignored/migrated only by explicit code, never reinterpreted under new rules. |
| GC/eviction | Cache miss -> rebuild; eviction never changes approval state or silently marks another artifact valid. |

### 5.4 Never-reuse list

Do not serve a cached artifact when any of these is true:

- `PKGDEST`/`SRCPKGDEST` contains a file matching the expected name but not created by the controlled publisher (makepkg's filename check is not validation) [1][19].
- The build tree is dirty/edited, `pkgver()` mutated the reviewed PKGBUILD and the post-build tree is being used as the next input, or the workspace was reused via `--noextract`/`--repackage`.
- Checks are skipped (`--skipinteg`, `--skipchecksums`, `--skippgpcheck`), source signatures failed, or a `SKIP`/branch source is not pinned to verified content/commit.
- The effective toolchain/config/backend fingerprint cannot be established or changed during the build.
- The cache entry is in another user's writable cache or a privileged builder wrote through user-controlled symlinks without a verified transfer boundary.
- `SOURCE_DATE_EPOCH` is unset in the strict profile, or the package uses wall-clock/network/randomness not controlled by the profile; until determinism is verified, treat it as uncacheable or local-shortcut-only with explicit warning.
- A compiler cache was enabled/changed without being included in the key, or a shared compiler cache has untrusted writers.
- Output entry is partial, extra/missing files exist, its blob digest fails, the expected signature policy fails, or the produced artifact class does not match `output_mode`.
- The requested mode is non-publishing (`--noarchive`, `--nobuild`, or `--verifysource`) or no package artifact was actually produced.

## 6. Integrity, permissions, and poisoning

### 6.1 Integrity checkpoints

Verify at three points: **ingest** (source/artifact bytes before storing), **use** (after opening a cached blob, before copying/installing), and **trust-boundary actions** (installation, signing, repository promotion, export). At use, prefer opening the blob with directory/file containment (no symlink following) and hashing the opened file descriptor; compare to recorded size/digest; copy/reflink to a fresh destination and re-verify the copy if the copy path can be tampered with by another process. A cache hit skips the network, not verification. Approvals/signatures are checked from durable state/keyrings, not from cache JSON alone.

Package files are untrusted archives: do not extract them into a privileged host path from the cache path, do not execute build scripts in the cache, and do not trust `.PKGINFO`/`.BUILDINFO` as an authorization record. If inspecting package content, use a controlled tool and treat paths/symlinks/scripts as hostile data.

### 6.2 Permissions and trust boundaries

Proposed cache permissions:

- cache root and subdirectories mode `0700`, owned by invoking user; refuse to use an existing root that is a symlink, wrong owner, or group/world-writable;
- immutable blobs mode `0400`; metadata/staging files `0600` with `umask 077`; lock files `0600`; temp directories `0700`;
- no setuid/setgid bits, no executable bits on cache blobs; do not preserve untrusted xattrs/capabilities from a build into cache paths;
- copy artifacts to user-facing destinations with an explicit mode/umask (for example `0644` package files where appropriate), not by changing the cache blob.

A same-user process can still modify anything the user owns; the cache protects against corruption/other-user tampering and policy mistakes, not against malware already running as the user. Cross-user or shared writable caches require all writers to be trusted; this matches ccache's sharing caveat [23]. If a privileged helper consumes an unprivileged cache, the privileged side must resolve/open files itself under its own root/containment and verify digests; it must not follow symlinks or trust a user-supplied path/metadata. Conversely, a root-run devtools/build process must not write into a user-writable cache through symlink-following operations; use a root-owned/separate staging area and transfer verified bytes across a clear boundary.

Pacman's cache is root-owned with a configured download user (`alpm` observed) [4][5][28]; pscku's unprivileged cache should not be conflated with it. `makepkg` refuses to run as root (exit code 10), and devtools' root workflow is a separate administrator-provisioned backend [1][3][16].

### 6.3 Poisoning threats and controls

| Threat | Consequence | Control |
| --- | --- | --- |
| Untrusted build writes to shared `SRCDEST`, `PWD`, `PKGDEST`, or a bound cache | Poisons sources/artifacts or reviewed tree for later builds | Run in disposable workspace with read-only inputs; never bind immutable cache writable; copy/reflink per-build `SRCDEST`; validate/publish only from staging. Devtools default rw binds reinforce this requirement [22]. |
| `PKGBUILD`/`prepare()` fetches mutable network content or uses undeclared tools | Cache key omits real input; stale/malicious output gets reused | Disable network in the build sandbox unless explicitly allowed; require all sources declared/keyed; reject builds using uncaptured inputs. |
| `SKIP` checksum/mutable branch/tag moves; `--skipinteg` | Different bytes accepted under same apparent recipe | Pin commit/content digest; verify signatures/checksums independently; reject skipped-integrity builds for caching; devtools `--skipinteg` must not be trusted [8][22]. |
| Stale/tampered file already in `PKGDEST` | `makepkg` treats it as built and can install it with `--install` without verifying [19] | Fresh staging per build; never call `makepkg --install`; ignore pre-existing files as cache hits. |
| Malicious metadata/path/JSON injection in cache records | Path traversal, wrong blob selected, arbitrary write/read | Fixed hash paths, strict schema/size limits, reject unknown/invalid types, no path construction from metadata, containment/no-follow opens. |
| Shared ccache/sccache with untrusted writers or corrupt entries | Bad objects returned, stale hits; ccache docs note bad cached objects persist [23] | Separate trust domains; read-only or ephemeral compiler cache for untrusted builds; record compiler cache in key; use `CCACHE_RECACHE`/namespace/cleanup controls; never share writable cache with untrusted users [23][24]. |
| `sccache` multiple servers on one local cache | Race and spurious failures [24] | One server per cache root/trust domain; do not start competing servers. |
| Compromised toolchain/chroot/rootfs update | All derived artifacts potentially untrusted | Rootfs/package-set digest in key; immutable template; bump `trust_generation`/quarantine on incident; rebuild from clean rootfs. |
| Cross-host/cross-user artifact reuse with different environment | Wrong ABI/paths/behavior; cache not portable | Default host-local scope; require matching rootfs/toolchain/profile and verified determinism for portable entries. |
| Unsigned local AUR package treated as trusted because cached | User installs untrusted content | Cache is not approval; separate review/approval state; verify signature policy at install (`LocalFileSigLevel` is host-configured) [4][5]. |
| Disk/hardware corruption or partial write | Truncated/corrupt artifact silently used | Temp + fsync + atomic rename, checksums, verify on read, quarantine; no silent fallback. |

## 7. Concurrency and locking

### 7.1 What the underlying tools guarantee

- `makepkg` has no documented cross-process lock for a shared `PKGDEST`, `BUILDDIR`, or `SRCDEST`. Its download helper uses a predictable `.part`/final name under `SRCDEST`, `create_package` writes directly to the final output path, and existing output detection is filename-based [19][20]. Never run concurrent `makepkg` instances against the same workspace/source/output directories.
- `makechrootpkg` locks the selected working copy (`$copydir.lock`) and locks the pristine root while synchronizing (`$chrootdir/root.lock`) [22]. Different working copies or `pkgctl --worker` slots can run concurrently, but they may share host `SRCDEST`/`PKGDEST` unless pscku gives each a private path; `pkgctl-build` documents a worker/slot option [9][22].
- `ccache` routinely serves repeated/concurrent compilations from a user cache; its docs discuss concurrent builds and safe sharing conditions, but sharing requires trusting all writers and appropriate permissions/setgid [23]. `sccache` local storage supports only one server at a time; multiple concurrent servers race [24].
- `pacman` serializes package database operations with its own database lock; pscku must never delete or replace that lock or run concurrent pacman transactions [4][5]. `repo-add` has its own lock/wait option [7].

### 7.2 Proposed lock hierarchy

Use advisory POSIX `flock` on a local filesystem (not NFS/SMB/FUSE) with persistent lock files; locks are not security boundaries, only coordination. Never delete a lock file while others may have it open; kernel releases locks on process death.

1. **Global maintenance lock** (`$root/.lock`): exclusive for GC, quarantine sweeps, reconciliation, and trust-generation/policy maintenance; shared or not held for normal reads/publishes, or use short exclusive sections with no long builds under it.
2. **Entry/key lock** (`locks/build-<build_key>.lock`, `locks/source-<source_key>.lock`): exclusive while building/publishing/fetching a key or entry; shared while a reader holds an open verified copy/eviction protection. Recheck the entry after acquiring the lock (double-checked lookup) because another process may have published while waiting.
3. **Blob lock** (`locks/blob-<digest>.lock`): optional exclusive for ingest/eviction/reference accounting; readers acquire shared entry lock and open the blob; deletion requires exclusive entry + blob lock and no active lease.
4. **Workspace/staging isolation:** each build has a unique temp/workspace/output directory; no global lock is held during the long build if duplicate builds are allowed. Default propose a per-key build lease (exclusive lock held for the build) to avoid two differing outputs under one key; if the policy permits concurrent duplicate builds, publish must detect digest conflicts and never overwrite a different digest for the same key.
5. **Lock ordering:** global maintenance -> entry/blobs in sorted key order -> output/workspace locks. Avoid taking a second entry lock while holding a workspace lock; never acquire global lock inside a long build; release in reverse order. Lock timeouts/status must be visible; never silently break/delete a lock file.

For atomic publication: write temp file in `tmp/` on the same filesystem, set modes, `fsync` file, rename into `blobs/...` or `entries/...`, `fsync` containing directory. Publish blobs before the metadata that references them. Readers require metadata + referenced blobs; orphan blobs can be cleaned under maintenance lock. A reader should open/copy the blob while holding a shared entry lease so concurrent GC cannot erase its path unexpectedly (POSIX open fds survive unlink, but holding a lease avoids wasted work and makes accounting deterministic).

### 7.3 Crash recovery

On startup or maintenance: sweep `tmp/` only after confirming no writer lock; remove incomplete temp files and partial workspace leases; quarantine inconsistent metadata detected by schema/digest checks; recompute/rebuild optional package index from complete build entries; leave complete blobs with missing metadata as unreferenced (GC later). Crash before metadata rename leaves no visible build entry; crash after blob rename before metadata can leave an orphan blob, never a valid entry pointing at missing bytes. Acquire locks before destructive cleanup, and never delete a file currently referenced by a live lease or durable approval/pin.

## 8. Disk budgets and eviction

Proposed policy (not measured defaults; configure per host/filesystem):

- Define separate budgets in bytes and inodes for: artifact blobs + build entries; source blobs/git mirrors; transient `tmp/` and workspaces; quarantine. Compiler caches have their own tool-managed limits (`ccache max_size` 5 GiB default, sccache 10 GiB default [23][24]) and must not be silently counted as free space; set explicit lower limits when sharing a disk budget.
- Never include pacman's `CacheDir`, `/var/lib/pacman`, `/var/lib/archbuild`, or devtools working copies in pscku's GC. If a user wants those cleaned, direct them to explicit `pacman -Sc`/`-Scc`/`paccache`/admin actions; do not run them automatically [4][5][6][18].
- Before admission, check projected usage including same-filesystem temp/copy overhead and preserve a free-space reserve (for example a configured floor such as max(2 GiB, 5% of filesystem), chosen by policy rather than hardcoded). Refuse or GC before ingesting when reserve would be violated. Account disk blocks (not just apparent bytes) and inode usage; sparse files/deduped blobs need actual-block accounting.
- **Eviction order:** expired/crashed temp and workspaces -> quarantine entries older than retention/TTL (unless under investigation) -> unpinned build entries and package index by approximate LRU (`last_used_at`/mtime), evicting an entire build record and all of its exclusively referenced outputs together -> source blobs/git mirrors not referenced by retained build entries or pins by LRU. Never evict one output of a split build while retaining metadata that claims completeness. Keep currently active/leased entries, pinned entries, and source/artifact needed by an in-progress build.
- Update `last_used_at` atomically/coarsely to avoid write amplification; mtime-based LRU is approximate. Eviction decisions must tolerate missing/corrupt metadata by quarantining or dropping only unambiguously invalid entries; never delete unknown files outside the pscku root.
- Pinned/offline retention: expose explicit user pins (for example approved/offline packages/sources) that GC honors; pins live in durable state, not merely in cache metadata. Removing a pin makes entries eligible; GC still verifies references before deletion.
- `paccache -c` can clean a custom `PKGDEST` directory if the user chooses to use one [11][18], but pscku should not invoke it automatically; a user-managed `PKGDEST` is outside pscku's artifact store and may be cleaned by the user's own policy.

## 9. Offline reuse tradeoffs

Proposed modes (consistent with the companion cache/offline modes):

1. **Offline artifact reuse:** no network, no build. Serve only verified cache entries for the current key/approval/scope. This avoids toolchain/dependency needs for producing bytes but does not magically make installation possible: pacman still needs the package and its dependencies/DB state; pscku must not run a transaction implicitly.
2. **Offline build from pinned inputs:** pre-populate per-build `SRCDEST` and workspace from verified source blobs/VCS mirrors, use pinned commits/tags and `--holdver` for VCS, ensure all dependencies/toolchain are already present in the build root, and enforce no network at the sandbox boundary. `makepkg --verifysource` is the online preparation step to populate/verify sources for later offline use [1]; it does not supply dependencies.
3. **Online preparation / offline use:** fetch sources and toolchain/template while online, record keys/digests and approval; later offline runs must surface staleness and missing inputs rather than silently falling back to network or old branch refs.

Tradeoffs and rules:

- **Storage vs availability:** offline capability requires retaining source blobs/mirrors and possibly artifacts; eviction can make an offline build impossible even though the package was previously built. Use explicit pins or export `--source`/`--allsource` source packages to `SRCPKGDEST` for selected offline bundles [1]. `--source` excludes remote downloadable sources; `--allsource` includes them; cache them separately.
- **Freshness vs silence:** a cached source/artifact is not "fresh" just because it exists. Show `created_at`/`verified_at`/`last_used_at`, pinned commit, and missing-input diagnostics. For mutable branches, offline cannot know whether upstream moved; treat the pin as authoritative and do not imply it is current upstream.
- **No silent network fallback:** a failed fetch must not silently use a stale mutable source or an unverified cache blob. Explicit offline mode should fail with a list of missing sources/dependencies/rootfs entries (and should be testable with a fake network that fails on any request).
- **Offline devtools limits:** devtools/clean chroot requires a pre-existing root/copy and writable chroot state; `-u`/`pacman -Syuu` and dependency installation may need network, and `/var/lib/archbuild` is administrator-owned. Offline mode must not invoke privilege escalation or modify the chroot implicitly. A pinned rootfs template plus per-build copy is the repeatable option.
- **Determinism vs offline toolchain:** even with all sources offline, a changed compiler/dependency set changes the key and causes a miss. Keeping an old toolchain to match an old artifact is a separate dependency/retention decision and must be explicit, not hidden by skipping the key check.
- **Artifact reuse vs rebuilding:** reusing a verified artifact avoids missing `makedepends` issues, but may preserve a previous build's nondeterminism/compiler-cache influence; if high assurance is required, schedule a reproducible rebuild (for example with `makerepropkg`/`repro` where used) rather than equating cache hit with reproduction [14][15].

## 10. Fixture test matrix and measurable acceptance checks

For this research no build-cache tests were implemented or run; v0.3 has no build/artifact-cache implementation and its cache tests cover only verified external blobs, normalized advisory AUR metadata entries/blobs, offline replay, and the `cache status`/`cache verify`/`cache prune` lifecycle (plus repair cache maintenance) as noted in the status header. A future build-cache suite must run only in a temporary test root with synthetic fixtures, fake clocks, fake network transports, and **fake `makepkg`/`pacman`/devtools/compiler-cache executables** that record arguments/environment and emit fixture files. It must not invoke real package builds, real `makepkg`, real pacman transactions, real `ccache`/`sccache` daemons, or privileged devtools. Use sentinel directories/hashes to prove no writes outside the temp root (including a sentinel mimicking pacman's cache and `/var/lib/archbuild`).

### 10.1 Fixture matrix

| ID | Fixture/setup | Action | Expected result |
| --- | --- | --- | --- |
| K-01 | Fixed canonical build/source identity JSON; compute each key twice in different locales/foreground orders | Key derivation | Byte-identical canonical serialization and exact expected 64-hex SHA-256 golden vectors for build, source, package/split/debug, and source-package cases. |
| K-02 | One field changed per key group (pkgname/pkgver/pkgrel/epoch, output_mode binary/source/allsource, PKGBUILD byte, auxiliary file, source order, checksum, VCS commit, CARCH, CFLAGS, BUILDENV, OPTIONS, PKGEXT, SOURCE_DATE_EPOCH, toolchain/rootfs, backend, compiler cache, policy generation) | Key derivation | Every mutation produces a different key (100% of cases); no mutation changes key. |
| K-03 | Split package with two outputs and debug output; source-package `--source` vs `--allsource` fixtures and a mismatched output_mode | Build entry/output list | Entry records all expected outputs; `--source`/`--allsource` keys differ; missing/extra output and mode mismatch rejected. |
| K-04 | Dynamic `pkgver()` fixture whose fake implementation changes version/`pkgrel`; pre/post tree hashes | Key + publication | Reviewed pre-build tree hash retained; final version recorded as output; edited workspace does not become the next input. |
| V-01 | Fake makepkg records `PKGDEST`, `SRCDEST`, `BUILDDIR`, `SRCPKGDEST`, `PKGEXT`, `SRCEXT`; test overrides and default fallbacks, relative paths, missing dirs, unwritable dirs | Variable/workspace handling | Isolated per-build dirs passed; defaults documented; unwritable/missing dir path fails safely; cache root never used as mutable build output. |
| V-02 | Effective config layering fixture with system/drop-in/user/alternate config and env overrides; devtools-style config variant | Config fingerprint | Fingerprint changes with each effective difference; user config not loaded under alternate `MAKEPKG_CONF`; devtools profile distinct from host profile. |
| V-03 | Pre-create expected output filename in staging `PKGDEST` with different bytes; fake makepkg mimics "already built"/`--install` behavior | Lookup/build flow | pscku does not treat it as hit; uses fresh staging; never invokes `--install`; stale file not published. |
| S-01 | Fixture regular source with matching checksum, with mismatching checksum, with `SKIP`, and with same name in `startdir` vs `SRCDEST` | Source ingestion/lookup | Verified digest stored; mismatch quarantined/not stored as verified; `SKIP` marked unpinned/non-cacheable; actual selected path recorded. |
| S-02 | Fake VCS with pinned commit, moved branch, moved tag, missing mirror, `--holdver` behavior, offline mode | VCS identity/offline | Commit SHA drives key; branch/tag movement yields miss; missing mirror/holdver offline fails cleanly without network request; tag-only identity not used. |
| S-03 | Fake download helper writes `.part` then fails/crashes; existing stale `.part`; two concurrent source fetches | Source crash/concurrency | No partial file promoted to verified blob; stale `.part` never used as valid input; lock/serialization prevents interleaved writes. |
| S-04 | Fixture `pkgbuild` reads undeclared network or writes outside workspace; `--skipinteg`, `--noextract`, `--repackage`, `--ignorearch`, `--force` option flags | Taint policy | Uncached/rejected publication; no network in sandbox fixture; every tainting flag produces explicit non-reusable status. |
| S-05 | Fake `makepkg` modes `--noarchive`, `--nobuild`, `--verifysource`, and `--source`/`--allsource` with mixed or unexpected outputs | Non-publishing/source modes | No package build entry or artifact blob is published for no-artifact modes; `--verifysource` may only add verified source records; source-mode outputs and metadata agree with `output_mode`. |
| R-01 | Same fixture tree built with `SOURCE_DATE_EPOCH` set to two values, then unset; different locale/TZ/workspace paths | Reproducibility key | Set values produce distinct keys; unset rejected/marked time-dependent under strict policy; locale/TZ/path differences reflected in key/policy. |
| R-02 | Fake build produces different digest for same key on second run | Conflict handling | Existing entry not overwritten; conflict quarantined; key marked nondeterministic/non-reusable; no silent "last write wins". |
| R-03 | Pre-build fingerprint matches, fake build changes toolchain fingerprint before post-check | Fingerprint integrity | Build discarded/not published. |
| I-01 | Corrupt/truncate blob, wrong size, wrong metadata digest, missing blob, extra/missing output, symlink blob, path traversal in metadata fields | Integrity at use | Every case yields miss/error/quarantine; zero bytes delivered as valid; no write outside cache root. |
| I-02 | Cache root wrong owner/group-writable/symlink; subdirectory symlink; umask check; files created in fixed fixture | Permissions | Refuses unsafe root before writing; created dirs/files have proposed modes; sentinel outside root unchanged. |
| I-03 | Shared-cache fixture with two writers/users (simulated ownership); privileged-writer symlink fixture | Trust boundary | Untrusted writer cannot cause privileged reader to follow symlink or trust metadata; cross-user entry rejected by scope/permissions. |
| P-01 | Fake `ccache`/`sccache` wrapper writes a canary path/records env; test enable/disable/read-only/namespace and compiler-cache setting changes | Compiler-cache integration | Strict profile disables wrappers; when enabled, config/version/namespace recorded in key; read-only mode passes no write permission; multiple sccache server fixture rejected/avoided; shared writable cache rejected for untrusted build. |
| D-01 | Fake devtools script uses `--holdver --skipinteg`, rw `/startdir` and `/srcdest`, moves outputs; missing devtools | Devtools adapter policy | Default `--skipinteg` does not count as verification; rw binds isolated/discarded; missing devtools reports unavailable without installing; no automatic privilege escalation. |
| C-01 | N=8 concurrent fake builders with identical key; one winner publishes; losers recheck | Concurrency | At most one complete metadata entry; all successful readers see complete verified bytes; no partial metadata visible; conflicts detected if output digests differ. |
| C-02 | Concurrent readers vs GC/eviction; concurrent distinct keys; lock release after SIGKILL | Locking/crash | Active reader/pinned entry not deleted; distinct keys proceed without global serialization; killed holder releases lock, stale temp cleaned only under maintenance lock. |
| C-03 | Crash injection before/after blob rename, metadata rename, fsync, dir sync, package index update | Crash consistency | After recovery: zero partial valid entries, orphan blobs not served, index rebuildable; no corruption of unrelated entries. |
| G-01 | Budget/eviction fixture with fake clock: over byte budget, inode budget, free-space reserve, active lease, pins, split outputs, quarantine, sentinel pacman cache/tree | GC/eviction | Usage returns within budget; reserve respected; active/pinned/coupled outputs retained; full entries evicted before partial; sentinel pacman/devtools paths untouched; GC idempotent. |
| O-01 | Fake network transport counts all calls; offline mode with complete cache, missing source, stale branch, missing dependency/rootfs | Offline behavior | Zero network calls in offline mode; complete cache serves verified artifact; missing/stale input gives actionable error, no silent mute/fallback; no fake pacman transaction invoked by cache layer. |
| O-02 | Offline source + artifact fixture; source-package `--source` vs `--allsource` bundle export | Offline tradeoffs | Pinned source/artifact reused without network; exported bundle reflects mode and missing source; staleness/pin metadata visible; GC/pin behavior documented/tested. |

### 10.2 Measurable acceptance checks

The future implementation should pass all of these in fixture/unit/integration tests (no real builds/transactions):

1. **Key determinism and sensitivity:** golden vectors produce exact expected 64-hex values across repeated runs/locales; 100% of listed key-field mutations yield a different key; no unlisted field changes the key.
2. **No unverified reuse:** 100% of corrupt/missing/truncated/symlink/mismatched-blob and missing/extra-output fixtures return an error/miss/quarantine; zero corrupt bytes are exposed as valid.
3. **Makepkg hazard isolation:** tests assert fake `makepkg` is never invoked with `--install`, never sees a pre-populated staging output as a cache hit, no fixture uses `--noextract`/`--repackage`/`--skip*` to publish cache entries, and no-artifact modes publish no package entries.
4. **Offline purity:** with the fake network armed to fail/count, offline-mode tests record exactly 0 network requests and 0 pacman transaction calls; missing inputs produce explicit diagnostics.
5. **Concurrency/crash:** across N=8 same-key workers, at most one published build entry exists and every reader sees complete valid bytes; crash injection at each defined phase yields 0 partial-valid entries; after SIGKILL the relevant lock is acquirable and no temp file becomes visible.
6. **Eviction/ownership:** after GC, used bytes/inodes are within configured budgets and free reserve is preserved; all pinned/active entries remain; sentinel hashes for pacman cache, DB path, and devtools tree are unchanged; no file outside the temp pscku root is created/modified.
7. **Permissions:** every created directory/file matches expected owner/mode; unsafe root/ownership/symlink cases are rejected before mutation; umask and no-executable-blob checks pass.
8. **Trust/taint:** every `--skipinteg`/`--noextract`/`--repackage`/`--ignorearch`/`--force`/unpinned-source/toolchain-change scenario results in rejection or a non-reusable tainted record; approval revocation prevents serving an otherwise-matching key.
9. **Compiler-cache isolation:** strict build fixture records compiler cache `none` and injects no wrappers; read-only/shared cache fixtures enforce read-only/permission rules and sccache multi-server fixture is rejected/avoided.
10. **No host effects in tests:** tests run only against fake binaries/temporary roots; a final assertion verifies no real `makepkg`/`pacman`/`ccache`/`sccache`/devtools command was executed and no host path was modified.

## 11. Limits and open questions

- The key schema above is a proposed v1; exact JSON field names/canonicalization and implementable hash APIs need to be fixed with the implementation and tests.
- `PKGEXT` and compressor determinism across multithreaded zstd/xz variants are not guaranteed by this design; include compressor versions/options and verify reproducibility where required.
- Host builds cannot be treated as isolated; a future implementation should restrict reusable cache publication to controlled sandboxes or explicitly mark host entries as local-only/untested.
- Parser/validation for package archives (`.PKGINFO`, `.MTREE`, `.BUILDINFO`) and allowlisted environment reporting need implementation detail; do not execute package scripts during cache validation.
- `devtools`/chroot digest collection requires an administrator-provided manifest or equivalent for unprivileged callers; without it, cache reuse must be disabled for that backend.
- This document does not design an installation/rollback mechanism or a local repository synchronization policy beyond keeping cache GC separate from pacman/repo state.

## Sources

All URLs were fetched/checked on **2026-12-20** unless noted; all 35 cited URLs resolved with HTTP 200 and page content was read from the live source on that date. Arch Wiki revision IDs are noted where observed. Local probes are included as [28].

1. `makepkg(8)`, Arch Linux manual page, Pacman 7.1.0 (reproducibility, options, environment variables, exit codes): <https://man.archlinux.org/man/makepkg.8.en>.
2. `makepkg.conf(5)`, Arch Linux manual page, Pacman 7.1.0 (variables, `BUILDENV`, `OPTIONS`, config layering, compression/extensions): <https://man.archlinux.org/man/makepkg.conf.5.en>.
3. `PKGBUILD(5)`, Arch Linux manual page, Pacman 7.1.0 (fields, checksums, VCS sources, functions, fakeroot, split packages): <https://man.archlinux.org/man/PKGBUILD.5.en>.
4. `pacman(8)`, Arch Linux manual page, Pacman 7.1.0 (`-Sc`/`-Scc`, `--cachedir`, local/remote signature levels, transactions): <https://man.archlinux.org/man/pacman.8.en>.
5. `pacman.conf(5)`, Arch Linux manual page, Pacman 7.1.0 (`CacheDir`, `DBPath`, `DownloadUser`, `CleanMethod`, `SigLevel`, `LocalFileSigLevel`): <https://man.archlinux.org/man/pacman.conf.5.en>.
6. `paccache(8)`, Arch Linux manual page, pacman-contrib 1.13.1 (keep default 3, cleanup options): <https://man.archlinux.org/man/paccache.8.en>.
7. `repo-add(8)`, Arch Linux manual page (local package database, signatures, lock/wait, remove flags): <https://man.archlinux.org/man/repo-add.8.en>.
8. `makechrootpkg(1)`, Arch Linux manual page, devtools 1:1.5.3-1 (options, default makepkg args, binds): <https://man.archlinux.org/man/makechrootpkg.1.en>.
9. `pkgctl-build(1)`, Arch Linux manual page, devtools 1:1.5.3-1 (clean chroot, `/var/lib/archbuild`, worker slots): <https://man.archlinux.org/man/pkgctl-build.1.en>.
10. `mkarchroot(1)`, Arch Linux manual page, devtools 1:1.5.3-1: <https://man.archlinux.org/man/mkarchroot.1.en>.
11. ArchWiki, **Makepkg** (configuration, package output, `SRCDEST`, tmpfs/noexec, ccache, VCS, clean chroot note; revision oldid=886871, last edited 2026-10-05): <https://wiki.archlinux.org/title/Makepkg>.
12. ArchWiki, **Ccache** (`BUILDENV`, `CCACHE_DIR`, `max_size`, `sloppiness`, `makechrootpkg` bind example; revision oldid=873572): <https://wiki.archlinux.org/title/Ccache>.
13. ArchWiki, **VCS package guidelines** (`SRCDEST`, `pkgver()`, `SKIP`, Git checksums, `--holdver`): <https://wiki.archlinux.org/title/VCS_package_guidelines>.
14. ArchWiki, **Arch package guidelines** (reproducible-builds guidance, `makerepropkg`/`repro`; revision oldid=872747): <https://wiki.archlinux.org/title/Arch_package_guidelines>.
15. ArchWiki, **Reproducible builds** (Arch reproducibility effort, known issues, clean chroot, check/side effects; revision oldid=888341): <https://wiki.archlinux.org/title/Reproducible_builds>.
16. ArchWiki, **DeveloperWiki:Building in a clean chroot** (devtools workflow, chroot matrix, `makechrootpkg -c`, bind/install behavior; revision oldid=861431): <https://wiki.archlinux.org/title/DeveloperWiki:Building_in_a_clean_chroot>.
17. ArchWiki, **Arch build system** (PKGBUILD repositories, clean-chroot assumption; revision oldid=881566): <https://wiki.archlinux.org/title/Arch_build_system>.
18. ArchWiki, **Pacman** (cleaning the package cache, `paccache`, `-Sc`/`-Scc`, local package install; accessed 2026-12-20): <https://wiki.archlinux.org/title/Pacman>.
19. Pacman upstream source, commit `2662c21aca7db39fcb3e4d33f96c6acd3aea18e2` (2026-12-13), `scripts/makepkg.sh.in` (`get_full_version` usage, `write_pkginfo`, `write_buildinfo`, `create_package`, `update_pkgver`, `check_build_status`, `SRCDEST`/`PKGDEST` handling): <https://gitlab.archlinux.org/pacman/pacman/-/blob/2662c21aca7db39fcb3e4d33f96c6acd3aea18e2/scripts/makepkg.sh.in>.
20. Pacman upstream source at commit `2662c21...`, `scripts/libmakepkg/util/pkgbuild.sh.in`, `scripts/libmakepkg/util/config.sh.in`, `scripts/libmakepkg/source/file.sh.in`, and `scripts/libmakepkg/source/git.sh.in` (full version/epoch, config precedence, source download `.part`/symlink behavior, VCS fetch/checkout and checksum behavior): <https://gitlab.archlinux.org/pacman/pacman/-/blob/2662c21aca7db39fcb3e4d33f96c6acd3aea18e2/scripts/libmakepkg/util/pkgbuild.sh.in>, <https://gitlab.archlinux.org/pacman/pacman/-/blob/2662c21aca7db39fcb3e4d33f96c6acd3aea18e2/scripts/libmakepkg/util/config.sh.in>, <https://gitlab.archlinux.org/pacman/pacman/-/blob/2662c21aca7db39fcb3e4d33f96c6acd3aea18e2/scripts/libmakepkg/source/file.sh.in>, <https://gitlab.archlinux.org/pacman/pacman/-/blob/2662c21aca7db39fcb3e4d33f96c6acd3aea18e2/scripts/libmakepkg/source/git.sh.in>.
21. Pacman upstream source at commit `2662c21...`, `scripts/libmakepkg/buildenv/compiler.sh.in` (`ccache`/`distcc`/`sccache` build options and wrapper behavior): <https://gitlab.archlinux.org/pacman/pacman/-/blob/2662c21aca7db39fcb3e4d33f96c6acd3aea18e2/scripts/libmakepkg/buildenv/compiler.sh.in>.
22. Devtools upstream source, commit `ba955c9f1b74c34afe5b47e3d00e494845e7269b` (2026-12-15), `src/makechrootpkg.in` (defaults, binds, locks, chroot config, move outputs) and `config/makepkg/x86_64.conf` (devtools build/compression defaults): <https://gitlab.archlinux.org/archlinux/devtools/-/blob/ba955c9f1b74c34afe5b47e3d00e494845e7269b/src/makechrootpkg.in>, <https://gitlab.archlinux.org/archlinux/devtools/-/blob/ba955c9f1b74c34afe5b47e3d00e494845e7269b/config/makepkg/x86_64.conf>.
23. ccache manual (latest, version 4.14.4): <https://ccache.dev/manual/latest.html> (cache dirs, max size/LRU, compiler_check, namespace/read_only/recache, sloppiness, hard_link/file_clone, sharing, caveats, corrupt object handling).
24. sccache documentation, `docs/Local.md`, commit `86d5bf9249cbc04027bb2a79968202b34603a4cb` (local cache defaults/limits, single server race, read-only, preprocessor cache caveats): <https://github.com/mozilla/sccache/blob/86d5bf9249cbc04027bb2a79968202b34603a4cb/docs/Local.md>.
25. sccache README, commit `86d5bf9249cbc04027bb2a79968202b34603a4cb` (wrappers, `SCCACHE_RECACHE`, cache buster, Rust caveats, CLI/server): <https://github.com/mozilla/sccache/blob/86d5bf9249cbc04027bb2a79968202b34603a4cb/README.md>.
26. Reproducible Builds, **SOURCE_DATE_EPOCH specification**, revision 1.2 (2026-09-23): <https://reproducible-builds.org/specs/source-date-epoch/>.
27. Reproducible Builds documentation: **Build path** <https://reproducible-builds.org/docs/build-path/>, **Recording the build environment** <https://reproducible-builds.org/docs/recording/>, **Variations in the build environment** <https://reproducible-builds.org/docs/env-variations/>, **Volatile inputs can disappear** <https://reproducible-builds.org/docs/volatile-inputs/>, **Stable order for inputs** <https://reproducible-builds.org/docs/stable-inputs/> (all accessed 2026-12-20).
28. Read-only local probes, 2026-12-20: `pacman --version`, `makepkg --version`, `pacman-conf ...`, `pacman -Q pacman devtools ccache sccache`, `pacman -Qi`, `/etc/makepkg.conf`, `/etc/pacman.conf`, directory/stat listings under `/var/cache/pacman/pkg`, and `bsdtar`/`pacman -Qip` inspection of cached packages; no package installation, build, transaction, or configuration change was performed.
