# Repository index and metadata handling for pscku

**Status:** Research complete (historically retained proposal). **v0.2.0 implementation status:** official discovery/metadata is served by fixed read-only `pacman` CLI queries (`-Ss/-Si/-Q/-Qu`) and `pacman-conf`, with no pscku `.db`/`.files` parser, derived index, snapshot refresh, or independent repository-database signature verification. Those index/catalog algorithms, `.files` handling, and fixture plan below remain proposals/deferred; official signature/keyring verification stays delegated to pacman. See [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md).
**Scope:** Arch Linux sync databases (`.db`), optional files databases (`.files`), pacman configuration inputs, and a read-only index for search, metadata display, and dependency/file queries. This document does not change pscku's transaction backend recommendation: `pacman` remains authoritative for installs, removals, upgrades, lock handling, and transaction-time policy.
**Date verified:** 2026-12-20

## 1. Summary and recommendation

1. **Parse the sync databases as data, not as a stable formal format.** Arch's repository database is a tar archive (optionally compressed) whose schema is defined by the pair of pacman source files: the writer `scripts/repo-add.sh.in` and the reader `lib/libalpm/be_sync.c` at tag `v7.1.0` [1][2][3]. Design the parser to be tolerant of unknown fields, strict about required identity/integrity fields, and bounded against malformed archives.
2. **Keep pacman's sync files read-only.** Read `<DBPath>/sync/<repo>.db` and, only when needed, `<repo>.files`; never write, delete, truncate, or replace anything under pacman's `DBPath` and never touch `/var/lib/pacman/db.lck`. Resolve `DBPath`, repository order, `Architecture`, `Usage`, and `SigLevel` through `pacman-conf` rather than reimplementing `pacman.conf`/`Include` parsing [4][5].
3. **Keep a derived, versioned catalog separate from pacman's state.** Store parsed snapshots and indices under a pscku-owned state/cache directory, keyed by raw database digest and configuration fingerprint. Parse `.db` by default; make `.files` support lazy and optional because it is much larger.
4. **Treat the index as advisory for transactions.** Use it for discovery, search, dependency analysis, previews, and diagnostics, but let `pacman` verify the final package, dependencies, conflicts, signatures, and repository state. The index must never suppress or bypass a pacman safety check.
5. **Fail closed per repository for planning.** A malformed, contradictory, or unexpectedly unverified repository cannot contribute installable candidates. A previously verified snapshot may be shown for read-only diagnostics as `stale` or `invalid`, never as a fresh basis for a new mutation.
6. **Use the host's effective trust policy, not a hardcoded assumption.** The pacman 7.1.0 built-in default is `SigLevel = Required TrustedOnly` [4][6], but a host can override it (per repository or globally). The index must record what was actually verified and which policy applied; it must not label an unsigned database "verified" just because its parse succeeded.

## 2. Evidence baseline and observations

All source links in this document are listed in [Section 9](#9-sources). Except where marked as a live observation, package metadata behavior below was read from pacman's `v7.1.0` source and the 7.1.0 manual pages. The local-host baseline in the separate pacman backend research also reported `pacman v7.1.0` / `libalpm v16.0.1`. No package transactions, installs, or host configuration changes were made during this research.

Live, read-only observations on 2026-12-20 against the official `geo.mirror.pkgbuild.com` mirror [16]:

| Resource | Compressed bytes | Last-Modified (UTC) | Observed package entries |
| --- | ---: | --- | ---: |
| `core/os/x86_64/core.db` | 131,407 | 2026-12-20 09:26:02 | 300 `*/desc` entries |
| `extra/os/x86_64/extra.db` | 9,145,864 | 2026-12-20 09:29:25 | 15,324 `*/desc` entries |
| `core/os/x86_64/core.files` | 1,538,068 | 2026-12-20 09:26:02 | not counted |
| `extra/os/x86_64/extra.files` | 52,623,787 | 2026-12-20 09:29:30 | not counted |

Additional observations:

- `core.db` and `extra.db` begin with gzip magic (`1f 8b`), despite the `.db` extension. `tar -tzf` and `tar -xzO` read them as gzip-compressed tar archives. This confirms that the extension is not a reliable compressor indicator; the parser should detect/handle supported archive compression like `libarchive` does [2][3].
- `core.db` and `extra.db` uncompressed to 675,840 and 37,478,400 bytes respectively, and `core.files` to 19,998,720 bytes. `.files` is substantially larger and can expand to hundreds of megabytes; a partial stream of `extra.files` had already decompressed more than 550 MB before a 90-second fetch timeout. This supports keeping `.files` lazy/optional and never reading an unbounded decompressed stream into memory.
- `curl -I` showed `ETag` and `Last-Modified` response headers for these mirror objects. Mirrors can be asynchronous; `https://archlinux.org/mirrors/status/json/` exposed fields including `url`, `protocol`, `last_sync`, `completion_pct`, `delay`, `duration_avg`, `duration_stddev`, `score`, and `active`. Those are freshness/selection hints, not signature or integrity proof.
- A `core.db` `desc` entry observed in the live archive included `%FILENAME%`, `%NAME%`, `%BASE%`, `%VERSION%`, `%DESC%`, `%CSIZE%`, `%ISIZE%`, `%SHA256SUM%`, `%PGPSIG%`, `%URL%`, `%LICENSE%`, `%ARCH%`, `%BUILDDATE%`, `%PACKAGER%`, `%PROVIDES%`, `%DEPENDS%`, and `%MAKEDEPENDS%` sections. `%GROUPS%`, `%REPLACES%`, `%CONFLICTS%`, `%OPTDEPENDS%`, and `%CHECKDEPENDS%` are omitted when empty. This matches the writer in `repo-add.sh.in` [1].

## 3. Format and semantics of Arch sync databases

### 3.1 Location and archive layout

- Sync databases are stored at `<DBPath>/sync/<treename><dbext>`, where the default `dbext` is `.db` and the default `DBPath` is `/var/lib/pacman/` [4][7]. The files database uses `.files` [2][8].
- A repository database is a tar file, optionally compressed [9]. `repo-add(8)` lists `.tar`, `.tar.bz2`, `.tar.gz`, `.tar.lrz`, `.tar.lz`, `.tar.lz4`, `.tar.lzo`, `.tar.xz`, `.tar.zst`, and `.tar.Z` archive extensions for `.db`/`.files` names [9].
- Current entries are directories named after package name/version, containing a regular file named `desc`:
  - `.db`: `<pkgname>-<pkgver>/desc`
  - `.files`: `<pkgname>-<pkgver>/desc` plus `<pkgname>-<pkgver>/files`

  `libalpm` also still accepts regular files named `depends` or `files` inside an entry and reads them with the same percent-delimited parser [3]. Current `repo-add` writes dependency fields into `desc`; a parser should support current `desc` and `%FILES%` and explicitly reject or diagnose legacy layouts it does not implement rather than silently ignoring them.
- `desc`/`depends`/`files` use a percent-delimited record syntax: a key line such as `%NAME%`, followed by one or more value lines, terminated by a blank line. Repeated keys inside an `%...%` block encode list values. The parser must preserve blank lines as terminators and should treat unknown keys/values as forward-compatible, while reporting them in diagnostics [1][3].

### 3.2 Fields written by `repo-add` in pacman 7.1.0

The writer emits fields only when non-empty [1]:

| Key | Shape | Meaning / notes |
| --- | --- | --- |
| `%FILENAME%` | scalar | Basename of the package archive. Must never be trusted as a filesystem path without validation. |
| `%NAME%` | scalar | Package name. Must match the entry identity and pass package-name validation. |
| `%BASE%` | scalar | Package base (`pkgbase`); shared by split packages. Observed live for `amd-ucode` with base `linux-firmware`. |
| `%VERSION%` | scalar | Full package version string, typically `[epoch:]pkgver-pkgrel`; compare with Arch `vercmp` semantics, not semver. |
| `%DESC%` | scalar | Description. |
| `%GROUPS%` | list | Group names. |
| `%CSIZE%` / `%ISIZE%` | integer | Compressed package size and installed size. Validate as non-negative bounded integers. |
| `%SHA256SUM%` | scalar | SHA-256 of the package archive. Current writer emits this; v6.1.0 removed MD5 output. |
| `%PGPSIG%` | scalar | Base64-encoded detached package signature, when included. v7.1.0 source emits it only with `--include-sigs`; `repo-add(8)` still says a matching `.sig` is embedded automatically, so parser and docs should not assume it is always present. Live official archives were observed with `%PGPSIG%`. |
| `%URL%` | scalar | Upstream URL. Display as text; do not automatically open or fetch during indexing. |
| `%LICENSE%` | list | License expressions/values. |
| `%ARCH%` | scalar | Package architecture, or `any`. Filter using configured architecture(s); `any` is always allowed by pacman config semantics [4]. |
| `%BUILDDATE%` | integer | Unix timestamp. |
| `%PACKAGER%` | scalar | Packager identity string. |
| `%REPLACES%` | list | Dependency-style entries used by sysupgrade for replacements. |
| `%CONFLICTS%` | list | Dependency-style conflict constraints. |
| `%PROVIDES%` | list | Virtual provisions; versioned provisions use `name=version`. |
| `%DEPENDS%` | list | Runtime dependencies. |
| `%OPTDEPENDS%` | list | Optional dependencies, informational for pacman; may carry `: description`. |
| `%MAKEDEPENDS%` / `%CHECKDEPENDS%` | list | Build/test dependencies, not runtime install dependencies. |

`libalpm` still reads legacy `%MD5SUM%` when no SHA-256 is present [3][10], although current `repo-add` no longer writes it. `%DATA%` is read as `xdata` key/value records for third-party tooling (`PKGBUILD(5)` describes `xdata`) [3][11]. Keep unknown keys as ignored-with-warning; do not let them abort a parse or overwrite known fields.

### 3.3 Integrity and signature fields

Three distinct integrity mechanisms must not be conflated:

1. **Database signature:** a detached `.db.sig` (or `.files.sig`) beside the database archive. `sync_db_validate` verifies it according to the repository's effective `SigLevel`; an invalid/missing required signature marks the database invalid [2][4][6]. `repo-add -s` creates this detached signature with GnuPG [9].
2. **Package archive checksum:** `%SHA256SUM%` (and legacy `%MD5SUM%`) inside the database `desc`. `libalpm` checks these against the package archive when no signature takes precedence, and validates package signatures according to the effective policy [10]. The checksum is only as trustworthy as the database carrying it; an unsigned database does not authenticate its own checksums.
3. **Package signature:** `%PGPSIG%` embedded base64 bytes in `desc`, or a detached sibling `<package>.sig` in the cache/server. `repo-add` requires non-armored signatures and rejects signature files larger than 16 KiB when embedding [1]. Package verification uses the local keyring and configured signature policy; it is independent of database signature verification.

The `repo-add` writer generates SHA-256 from the package file and copies fields from the package's `.PKGINFO` [1][10]. `%PGPSIG%`/detached package signatures are optional in the wider ecosystem; v7.1.0's built-in SigLevel default requires database and package signatures unless the host overrides it [4][6]. The index should store `validation` provenance per repository and per artifact: whether the database signature was checked, under which policy/keyring, and whether the metadata supplies a SHA-256 and/or signature. Never represent checksum presence as proof of signature verification.

### 3.4 Dependency and version syntax

- Dependency strings parse as `name [comparator version] [: description]`; comparators are `<`, `<=`, `=`, `>=`, and `>` [12]. `optdepends` use the `": description"` suffix, and `%PROVIDES%` versioned entries are `name=version`; `PKGBUILD(5)` states that `>`/`<` provisions are invalid [11][12].
- Package version comparison is Arch `vercmp`, not lexicographic or semver: epoch overrides version, then alphanumeric/numeric segments, with `pkgrel` compared only when present on both sides [13]. Use a verified implementation of this algorithm (or `vercmp`/`libalpm` behavior as the oracle in tests); do not invent a simplified comparator.
- `provides` satisfies a dependency when the name matches; versioned dependency satisfaction requires an exact-version provision (`name=version`) and then applies the dependency's comparator to that provided version [12]. A package can satisfy its own name and multiple provisions.
- Dependency graphs can contain cycles and self-satisfied/provider-mediated edges; pacman logs cycles rather than rejecting them as a schema error [12][6]. Do not assume a DAG.
- `depends` and `conflicts` are runtime constraints; `optdepends` are informational; `replaces` is consulted by sysupgrade; `makedepends` and `checkdepends` are build/test-only metadata [11]. Keep these edge types separate in the model and do not include build/test edges in runtime install resolution.

## 4. Proposed internal data model

The following is a proposed Go-oriented model; no code is added here. Keep it immutable after publication.

```text
CatalogSnapshot
  generation_id        opaque unique monotonic + digest identifier
  captured_at          UTC timestamp
  config_fingerprint   hash(resolved repo list/order, Architecture, DBPath, Usage, SigLevel,
                            parser schema version, verification policy/keyring identity)
  status               complete | partial | stale | invalid
  repos[]              ordered list of RepoSnapshot

RepoSnapshot
  name, order          resolved repository name and configuration order
  usage_flags          sync/search/install/upgrade (from pacman-conf)
  siglevel_effective   resolved policy, or "unknown/config-unreadable"
  db_source            normalized DBPath/sync/<name>.db, or configured server URL
  db_digest            SHA-256 of raw database bytes
  db_size, db_mtime    observed metadata; mtime is not an integrity proof
  db_signature         verified | missing-optional | missing-required | invalid-unknown
  validation_status    valid | rejected(reason)
  packages[]           validated PackageRecord values
  files_index          absent | current | stale | rejected; separate digest/version
  diagnostics[]        typed warnings/errors; unknown fields and skipped entries

PackageRecord
  repo, name, base, version, arch
  filename, csize, isize, builddate, packager, desc, url
  licenses[], groups[]
  sha256sum?, md5sum?, pgpsig_base64?
  depends[], optdepends[], makedepends[], checkdepends[],
  conflicts[], replaces[], provides[]        // each as raw + parsed DepRequirement
  unknown_fields[]                         // retained for forward compatibility
  validation_flags                         // metadata consistency, checksum/signature presence
```

Derived indices are rebuilt from immutable repo snapshots:

- `exact[(repo, name)] -> *PackageRecord`, rejecting duplicate package names within a single repo with conflicting identity instead of picking one silently.
- `byName[name] -> []*PackageRecord` grouped by repository order. Repository order is primary; do not choose the highest version across repositories ([4] says repositories listed first take precedence regardless of version).
- `providers[provisionName] -> []ProviderCandidate` retaining versioned provision data; `groups[groupName] -> []*PackageRecord`.
- `searchIndex`: deterministic normalized token/prefix map over name, description, provides, and groups, plus a tiny exact-name map. Use it only as a candidate prefilter; re-run the exact matcher on original fields before returning results.
- `reverseRuntimeDeps` and `forwardRuntimeDeps` keyed by package identity/name and provision relation. Include edge provenance (`requires`, `conflicts`, `provides`, `replaces`) and keep optional/build/test relations out of the runtime graph.
- Optional `fileIndex`: path -> package entries sourced only from a validated `.files` database whose `(repo, name, version, filename)` agrees with the `.db` snapshot. Keep it in a separate artifact that can be stale independently.

Store derived data under a pscku-owned directory with per-user permissions; do not write into `/var/lib/pacman` or `/var/cache/pacman`. A persisted cache entry must include schema/parser version, raw input digest, config fingerprint, and signature-verification state so it can be invalidated safely.

## 5. Refresh and invalidation algorithm

### 5.1 Source refresh versus index refresh

In the first implementation, pscku should not perform its own package-list downloads merely to build an index. It should observe the sync databases that `pacman` already refreshed. Running `pacman -Sy` implicitly is dangerous because partial upgrades are unsupported; refreshing package lists is normally paired with a full system upgrade [14]. If pscku later adds its own mirror fetch (only as an explicit feature with its own trust/signature implementation), never use it as a hidden substitute for pacman's `-Syu` flow.

### 5.2 Incremental snapshot algorithm

1. **Resolve configuration.** Query `pacman-conf` for configured repository list/order, per-repo `Usage`/`SigLevel`/servers, and global `Architecture`, `DBPath`, and signature settings [4][5]. Hash the resolved values relevant to metadata visibility and trust into `config_fingerprint`. If config is unreadable or changes, mark the catalog invalid/rebuilt; do not guess defaults.
2. **Fast path.** If the persisted snapshot has the same parser schema, `config_fingerprint`, and unchanged stat identity (device/inode/size/mtime/ctime) for all configured `.db` files, and no keyring/signature-policy change is recorded, reuse it.
3. **Acquire only the pscku catalog write lock.** Use an OS file lock (for example `flock`) in pscku's state directory. Never take, release, or delete pacman's `db.lck`. Readers continue using the last published immutable snapshot.
4. **Capture a stable source set.** Record stat data for all configured `.db` files before reading. Open each file by descriptor and record its `fstat`; stream/hash/parse from that descriptor, then check `fstat` and the post-scan stat set. If any file was replaced or changed during the scan, discard the attempt and retry once or return `stale/in-progress`; do not publish a mixture. This is a best-effort read-side consistency mechanism because pscku does not coordinate with pacman's lock. `libalpm`'s downloader works via temporary files/rename and validates DBs under its own lock [2][15], but readers still need pre/post checks.
5. **Identify changes cheaply and verify exactly.** A changed `(dev, ino, size, mtime, ctime)` triggers a new hash. The raw SHA-256 of the database bytes is the cache key. Reuse an already parsed repo snapshot only when the digest and verification inputs match. Re-verify database signatures when the signature file, keyring, or effective SigLevel changed; never trust a cached "verified" bit beyond the trust state it was computed under.
6. **Parse into temporary repo snapshots.** Stream the archive with bounded reads. Validate all entries, reject the repository on structural corruption or critical inconsistency, and collect bounded diagnostics for non-critical unknowns. Do not mutate the previous snapshot while parsing.
7. **Publish atomically.** Only if every configured metadata repository validates and at least one snapshot changes, build a new `CatalogSnapshot` and derived indices in a temporary directory, write/fsync contents, then atomically replace a single generation pointer via rename (and fsync the directory). If any required repository fails validation or its source changes during the scan, do not publish a new complete generation: retain the last complete verified snapshot only as read-only `stale` diagnostics, record a typed failure, and block new planning that depends on the failed repository until full validation succeeds. This all-or-nothing rule prevents `core` and `extra` from different refresh attempts from being presented as one coherent generation. `.files` is an independently markable optional artifact; its failure disables file-owner answers without invalidating a valid `.db` generation.
8. **Invalidate and rebuild indexes.** Triggers include raw DB digest change, any repo added/removed/reordered, `Usage` or `Architecture` change, `DBPath` change, `SigLevel`/keyring change, parser schema version bump, or corruption of cached derived files. A repository order or Usage change requires rebuilding precedence/search visibility but not reparsing unchanged archives. A `.files` digest change invalidates only the file index; a `.files` failure does not invalidate the `.db` catalog, but it disables file-owner answers for that repo.
9. **Pin generations for consumers.** Search results/plans carry `generation_id`. Before executing an operation, compare the pinned generation with the current catalog; if it changed, re-resolve or require re-planning. The index is never used to skip pacman's own lock/transaction checks.

### 5.3 Conditional network refresh if added later

If pscku ever maintains its own downloaded snapshots, mirror freshness should be treated as a network optimization, not trust:

- Use conditional GET (`If-None-Match`/`If-Modified-Since`) and accept `304` only to reuse previously downloaded bytes that still pass hash and signature verification.
- `libalpm` 7.1.0 uses mtime-based `If-Modified-Since`, accepts the not-modified response by discarding the empty temporary file, bounds each DB download to 128 MiB, follows redirects, and downloads the database signature from the same effective location [2][15]. A pscku downloader should not be weaker than this and should keep DB and signature paired.
- Prefer a single mirror for all repositories in one refresh attempt. ArchWiki explicitly warns that repositories pointed at different mirrors can be out of sync and cause incompatible package mixes [14]. Mirror status `last_sync`/completion data is advisory; verify signatures and checksums regardless.
- Bound retries and blacklist failing servers for the attempt, not permanently. Never persist a partial `.part` file as a valid snapshot.

## 6. Consistency between metadata sources

| Source A | Source B | Risk | Handling |
| --- | --- | --- | --- |
| Resolved `pacman.conf` (`pacman-conf`) | Sync DB files | Repo order, `Usage`, `Architecture`, or `SigLevel` changed without file change | Include resolved config in fingerprint; rebuild visibility/precedence/policy; do not parse `Include` manually [4][5]. |
| `.db` package entry | `.files` package entry | `.files` is refreshed separately (`-Fy`) and may be older/newer or missing packages | Compare name/version/filename; only use file ownership when aligned. Otherwise mark file index stale/unavailable; never answer with a mismatched package version. |
| `.db` metadata | Downloaded package `.PKGINFO` | Repository metadata may be stale, malformed, or malicious even if signed | On package load, `libalpm` verifies checksum/signature and then checks name, version, installed size, depends, conflicts, replaces, provides, and groups against the package's `.PKGINFO` [10]. Use the same reconciliation boundary; do not assume all display fields match package contents. |
| Sync DB availability | Local installed DB | Installed version, explicit/dependency reason, and foreign packages differ from repository availability | Keep installed state separate and join only for display/planning; use `vercmp`; remember foreign packages not present in sync DBs [4][13]. |
| Repository metadata | Package cache contents | A cached archive with the same filename can be stale/tampered | Never derive availability from the cache; verify against current metadata and pacman's cache/transaction checks. |
| Sync DB metadata | Mirror/index JSON/freshness headers | Headers and mirror status can lag or lie | Use only as hints; signatures/checksums and local effective policy decide trust. |
| Official repo metadata | External/AUR metadata | Different trust models and version semantics | Keep source provenance distinct; do not merge manifests or AUR records into official repository candidates without explicit precedence and verification rules. |

`pacman(8)` notes that downloaded sync databases remain stored even for repositories removed from the configuration, and `-Sc` is needed to clean unused ones; `pacman -Dkk` can check that sync databases provide all specified dependencies [8]. The index should mirror this by tracking which files belong to currently configured repositories rather than assuming every file under `sync/` is active. Do not delete stale files in `sync/`.

## 7. Parsing, validation, and security safeguards

### 7.1 Structural and semantic validation

- **Archive safety:** accept only regular-file entries for metadata; reject path traversal, absolute paths, parent-directory segments, NUL bytes, and unsafe link entries. Ignore directory entries and metadata-unrelated files with a diagnostic. Bound entry count, per-entry size, total decompressed bytes, and compression ratio.
- **Line limits:** `libalpm` sets a 512 KiB maximum line length for database description parsing [3]. Use the same or a tighter configurable bound; reject lines that exceed it rather than allocating without limit.
- **Identity validation:** require non-empty valid name and version. Check name constraints (allowed characters, no leading `.` or `-`; see `PKGBUILD(5)` and `_alpm_pkg_check_meta` [11][10]). Reject versions containing `/`; treat multiple `-` characters and overlong name+version as errors for pscku's index even where libalpm only logs. Verify `%NAME%`/`%VERSION%` agree with the archive directory identity; do not copy libalpm's lenient "log and continue" behavior for mismatches.
- **Filename safety:** validate `%FILENAME%` as a single basename: no `/`, `\`, control characters, leading `.`, or `..` path semantics; enforce length and expected package suffix. `libalpm` rejects leading dots, slashes, and strings over `PATH_MAX` [3]; pscku should also validate the basename before using it in any cache path.
- **Field validation:** require sane integer ranges for sizes and timestamps; validate hex digest length/charset; validate base64 for `%PGPSIG%` and decode-size (at most 16 KiB); reject duplicate conflicting scalar fields and duplicate package names within one repository. Parse dependencies with the documented comparators; record malformed deps as typed validation errors and quarantine the affected repo/record rather than silently dropping them.
- **Unknown keys:** ignore unknown fields for forward compatibility, as libalpm does, but retain bounded diagnostics. `%DATA%`/`xdata` may be preserved verbatim for display/audit and never interpreted as executable instructions.
- **`.files` validation:** require membership agreement with `.db`; validate path strings as opaque display/lookup data, not extraction paths; reject NUL/control characters and overlong entries. Stream `.files`; do not materialize hundreds of megabytes of paths unless needed for the chosen query/index.
- **Empty/error pages:** a mirror or proxy may return HTML or a zero/truncated body in place of a database; reject on archive parse failure and retain the prior verified snapshot stale [2][14]. An empty valid tar database may be legitimate for a custom repo, so distinguish valid empty archives from corrupt archives.
- **Fatal versus warning policy:** corrupt archive, signature failure under required policy, invalid required identity, illegal filename, duplicate conflicting package, and invalid numeric/checksum fields reject the repository snapshot. Unknown fields, legacy fields that are safely understood, and non-critical omitted optional fields produce diagnostics. This is stricter than libalpm's mixed logging behavior where name/version mismatches are logged but not always fatal [3], and is appropriate for a separate derived catalog.

### 7.2 Trust and output safety

- Verify database signatures according to the host's effective `SigLevel`, using only keys in the configured pacman keyring and no implicit key discovery/import during indexing. Record the verification result and policy fingerprint; if pscku cannot perform verification yet, mark the snapshot `unverified` rather than claiming sig-level compliance. For any future external repository adapter, require signatures by default.
- Treat all metadata strings as untrusted even after signature verification. Escape control characters and terminal escape sequences for CLI/UI output; never interpolate fields into shell commands, URLs used for automatic requests, or filesystem paths without validation.
- Do not invoke hooks, install scripts, or package contents from metadata parsing. Indexing must not execute package archives or helper scripts. Package/mirror URLs in metadata are informational; package download authority remains with pacman's configured servers and checks.
- Apply per-repo and aggregate resource limits. Limit repositories, entries, packages, dependency lists, search terms, regex length, and response sizes. Return typed errors (corrupt archive, unsupported compression, invalid metadata, signature failure, permission error, source changed) so callers and tests can distinguish "no matches" from failure.
- Run parsing as an unprivileged process against readable DB files; never elevate to read the index or to refresh it. If pacman's DBPath is unreadable due to permissions, report the permission error rather than falling back to an unauthenticated mirror fetch.

## 8. Scale, performance, and testing implications

- Current official metadata is modest: 15,624 package entries across `core` and `extra`, with 9.28 MB compressed and 38.15 MB uncompressed for the two `.db` files on 2026-12-20. Exact-name maps, cross-repo candidate slices, provider/group maps, and a token index are practical in memory for this scale. Avoid a database engine until measurements justify it; custom/large repositories may grow much larger, so stream and bound anyway.
- `.files` is the expensive artifact (54.16 MB compressed for `core.files` + `extra.files`; at least 550 MB uncompressed in the partial observation above, and larger when complete). Make it opt-in/lazy, build file indices separately, and never load it for ordinary package search or dependency queries. For repeated file-owner searches on large repos, a persisted compact index keyed by `.files` digest plus parser version may be worthwhile; it must be rebuildable from the validated archive.
- Prefer a streaming two-pass or single-pass parser with bounded allocation. Parse archive entries into compact records; do not retain the raw compressed/uncompressed archive in memory. Do not claim latency targets until benchmarked on the target host; measure cold parse, warm cache, dependency-graph build, package search, and file search separately.
- Dependency graph work should be demand-driven for the selected targets/subgraph (plus reverse-dependency queries) rather than eagerly expanding every virtual provider edge for every package; virtual providers can multiply edges. Keep cycles and provider choices explicit. Runtime graph data is in `.db`, so it does not require `.files`.
- Search semantics to decide explicitly:
  - `pacman -Ss` matches each search term against package name (regex or plain substring), description (ERE), provides, and groups, with multiple terms ANDed; `libalpm` rejects invalid regexes and uses case-insensitive ERE semantics [3][8].
  - For pscku's own search, use a deterministic normalized index as a prefilter and verify against original fields. If exact pacman ERE compatibility is promised, use a POSIX-compatible engine/behavior and test locale/case-folding differences; Go's standard `regexp` is RE2-style and not identical to POSIX ERE. If pscku uses a simpler fresh search syntax, document that it is not a drop-in `-Ss` clone.
  - Cap pattern length and result counts; bound regex work (prefer a linear-time engine such as RE2 if using regexes). Never expose unbounded regex evaluation over untrusted metadata as a denial-of-service vector.
- Synthetic tests should cover:
  - valid compressed/uncompressed `.db` and `.files` archives, split packages sharing `%BASE%`, empty repos, multi-valued and absent optional fields, unknown keys, legacy `%MD5SUM%`/`depends`, and `%DATA%`;
  - corrupt/truncated/HTML archives, bad gzip streams, unsupported compressors, oversized lines/entries, symlink/directory entries, path traversal names, duplicate entries/names, name/version mismatches, illegal filenames, invalid deps/checksums/base64, and invalid/unsigned DBs under each SigLevel;
  - `.db`/`.files` version drift and missing packages;
  - repo ordering with identical package names and different versions, `Usage` filtering, architectures including `any`, versioned provides/conflicts/replaces, dependency cycles, optdepends, and `vercmp` edge cases;
  - concurrent reader/writer publication, source DB replaced during scan, stale lock, reader crash, and catalog generation changes between plan and execution;
  - fixed fixtures generated offline with test-only OpenPGP keys; no default test should contact mirrors, pacman, or the host database.

## 9. Sources

All web sources were accessed on **2026-12-20**. Pacman source references are from Git tag `v7.1.0`; manual pages are the Arch Linux man pages for pacman 7.1.0. Where a repository file changes over time, the tag-pinned source link is the authority.

1. Pacman source, `scripts/repo-add.sh.in` (v7.1.0): https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/scripts/repo-add.sh.in
2. Pacman source, `lib/libalpm/be_sync.c` (v7.1.0): https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/be_sync.c
3. Pacman source, `lib/libalpm/db.c` (v7.1.0): https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/db.c
4. Arch Linux manual, `pacman.conf(5)` (Pacman 7.1.0): https://man.archlinux.org/man/pacman.conf.5.en
5. Arch Linux manual, `pacman-conf(8)` (Pacman 7.1.0): https://man.archlinux.org/man/pacman-conf.8.en
6. Pacman source, `NEWS` (7.1.0 and prior releases): https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/NEWS
7. Pacman source, `lib/libalpm/alpm.c` (default `.db` extension, handle initialization): https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/alpm.c
8. Arch Linux manual, `pacman(8)` (Pacman 7.1.0): https://man.archlinux.org/man/pacman.8.en
9. Arch Linux manual, `repo-add(8)` (Pacman 7.1.0): https://man.archlinux.org/man/repo-add.8.en
10. Pacman source, `lib/libalpm/be_package.c`, `lib/libalpm/package.c`, and `lib/libalpm/sync.c` (v7.1.0): https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/be_package.c , https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/package.c , https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/sync.c
11. Arch Linux manual, `PKGBUILD(5)` (Pacman 7.1.0): https://man.archlinux.org/man/PKGBUILD.5.en
12. Pacman source, `lib/libalpm/deps.c` (v7.1.0): https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/deps.c
13. Arch Linux manual, `vercmp(8)` (Pacman 7.1.0): https://man.archlinux.org/man/vercmp.8.en
14. ArchWiki, "Mirrors" (oldid 890690): https://wiki.archlinux.org/title/Mirrors; ArchWiki, "Pacman" (database structure, oldid 892327): https://wiki.archlinux.org/title/Pacman#Database_structure
15. Pacman source, `lib/libalpm/dload.c` (v7.1.0; conditional GET, parallel download, max sizes, temp/finalize behavior): https://gitlab.archlinux.org/pacman/pacman/-/raw/v7.1.0/lib/libalpm/dload.c
16. Arch Linux live mirror metadata and mirror status JSON (accessed 2026-12-20): https://geo.mirror.pkgbuild.com/core/os/x86_64/core.db, https://geo.mirror.pkgbuild.com/core/os/x86_64/core.files, https://geo.mirror.pkgbuild.com/extra/os/x86_64/extra.db, https://geo.mirror.pkgbuild.com/extra/os/x86_64/extra.files, and https://archlinux.org/mirrors/status/json/

## 10. Limitations and open decisions

- This is a design proposal only. It defines no source files, package names, state-directory path, or CLI syntax; those belong to the implementation design.
- No Go archive library or decompression dependency was selected. Go's standard library covers gzip/tar but not all compressors supported by `libarchive`/`repo-add`; the implementation must either explicitly support a documented subset or add a vetted dependency, while failing clearly on unsupported compression.
- Repository-database signature verification in pscku remains unimplemented and unbenchmarked (official database/package verification stays delegated to pacman); v0.2.0 adds only external-manifest detached-signature verification. Catalog/index output must distinguish "parsed" from "signature-verified under policy" and must not be used as independent transaction authorization.
- No cold/warm parse or search latency was measured. The scale conclusions above are based on current official archive sizes and entry counts, not benchmarks; large custom repositories may require persisted indices or more aggressive laziness.
- The exact precedence between official repositories, external sources, and AUR is covered by separate external-source/AUR research; this document only requires that provenance and precedence be explicit and that metadata sources not be silently blended.
- Live mirror observations are point-in-time (2026-12-20) and do not guarantee future repository sizes, headers, or `repo-add` behavior. Re-check the upstream source and official mirror headers when changing the parser or trust policy.
