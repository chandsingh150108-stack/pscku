# AUR workflow for pscku

Research date: 2026-12-20.

**Status:** Research/design reference dated 2026-12-20. **v0.3.0 partial implementation:** AUR RPC `search`/`info` exist and are now cache-backed by a disposable advisory normalized metadata cache under `<cache>/pscku/v1/` (`entries/aur-rpc` plus shared `blobs/sha256` snapshots; fixed 300 s online TTL, 60 s touch interval, 256 MiB class cap, 8 MiB entry, 16 KiB record; online reuse, transport-only stale fallback, read-only zero-write offline replay, euid-0 no-cache-write; no negative/empty/error caching). Controlled exact-commit Git retrieval into fresh temporary workspaces (no persistent Git cache), bounded tree/`.SRCINFO` parsing, interactive `aur review`/approval persistence, `.SRCINFO` build/check-dependency diagnostics, and fixed `bwrap` sandboxed `aur build` (no installation) remain; `aur review`/`build`/`install` never read or fall back to cached AUR metadata, and offline review/build still fail `source.unavailable`. AUR installation (`aur install` fails closed), opt-in `--syncdeps`/dependency auto-install, alternative build backends/devtools, and persistent build/Git caching are not implemented. Normative v0.3 cache contracts are [`../design/cache-offline-v0.3.md`](../design/cache-offline-v0.3.md), [`../design/cache-cli-test-v0.3.md`](../design/cache-cli-test-v0.3.md), and [`../design/cache-audit-resolutions.md`](../design/cache-audit-resolutions.md). See [`../usage.md`](../usage.md) and [`../../CHANGELOG.md`](../../CHANGELOG.md); the research body below is retained historically and is not a claim of implemented behavior beyond this note.

This is a design reference for a lightweight, `yay`-like AUR workflow in `pscku`. It documents the external AUR RPC, Git, `.SRCINFO`, and `makepkg` contracts, and recommends a Go client/build-adapter design that can be tested without talking to the real AUR or invoking real `makepkg`/`pacman` transactions. It describes proposed behavior; at the 2026-12-20 baseline v0.2.0 implemented only the subset noted in the status header, and v0.3.0 now implements the additional cache/AUR subset noted there; the remaining body is not a claim of implemented behavior.

Official references use the URLs listed in [Sources](#sources). Where a statement came from a live probe of `aur.archlinux.org` or an official document, it is marked with the observation date. Arch Linux explicitly does **not** support AUR helpers; the manual build process and PKGBUILD review remain the user's responsibility ([ArchWiki: AUR helpers](https://wiki.archlinux.org/title/AUR_helpers), [ArchWiki: Arch User Repository](https://wiki.archlinux.org/title/Arch_User_Repository)).

## 1. Recommended posture

- Treat every AUR package and every commit as untrusted executable content. Never `source` or otherwise execute a `PKGBUILD` during search, metadata parsing, or review.
- Parse `.SRCINFO` with a pure parser and use RPC data only for discovery/metadata. A `.SRCINFO` is data, not a shell fragment.
- Require an explicit human review gate before any `makepkg` invocation. The gate must cover all repository files and the diff from the last approved commit.
- Run `makepkg` as a non-root user, in a fresh workspace with a sanitized environment; prefer a clean chroot/devtools backend when available.
- Resolve AUR names to `PackageBase`; build a split-package base once, in dependency order, and avoid rebuilding/reinstalling each split output separately.
- Use a descriptive `User-Agent`, local caching, conservative concurrency, and the official metadata archives for bulk work.
- Separate building from installation. Default flows stop before privileged `pacman -U`/`makepkg --install` operations.
- Keep all client, parser, Git, builder, and installer boundaries behind interfaces so unit tests can use local HTTP servers, fixtures, temporary repositories, and fakes.

## 2. AUR RPC v5 reference

Base URL: `https://aur.archlinux.org`. The path-based v5 API uses HTTP GET (and documents POST for multi-package info) and returns JSON. The OpenAPI description notes that the endpoint remains compatible with the older specification, but this design should use the path-based v5 routes. JSONP (`callback=...`) is documented by ArchWiki for browser use; a Go client should not use it.

### Endpoints and parameters

| Endpoint | Method and parameters | Behavior | `type` |
| --- | --- | --- | --- |
| `/rpc/v5/search/{arg}` | GET; `arg` is a path segment; optional query `by` | Searches packages. `by` defaults to `name-desc`. `name` and `name-desc` use contains-like matching; all other fields require an exact value. Returns basic metadata. | `search` or `error` |
| `/rpc/v5/info/{arg}` | GET; `arg` is one exact package name path segment | Returns detailed metadata for one package. | `multiinfo` or `error` |
| `/rpc/v5/info` | GET with repeated query parameter `arg[]`; POST with `application/x-www-form-urlencoded` body `arg[]` (documented in OpenAPI) | Exact lookup for multiple packages. Missing names are omitted from `results`. | `multiinfo` or `error` |
| `/rpc/v5/suggest/{arg}` | GET; `arg` is a path segment | Returns a bare JSON array of package names beginning with `arg`, maximum 20 results. This is not the v5 envelope. | JSON string array |
| `/rpc/v5/suggest-pkgbase/{arg}` | GET; `arg` is a path segment | Returns a bare JSON array of package-base names beginning with `arg`, maximum 20 results. | JSON string array |

`by` values from the OpenAPI enum ([`/rpc/openapi.json`](https://aur.archlinux.org/rpc/openapi.json)):

`name`, `name-desc`, `depends`, `checkdepends`, `optdepends`, `makedepends`, `maintainer`, `submitter`, `provides`, `conflicts`, `replaces`, `keywords`, `groups`, `comaintainers`.

ArchWiki documents that an empty search argument with `by=maintainer` returns orphan packages. On 2026-12-20, a probe of `/rpc/v5/search/?by=maintainer` returned HTTP 404 (`404 page not found`); do not rely on an empty path segment for orphan listing without verifying a supported route.

### Envelope and package fields

Every v5 envelope has this shape:

```json
{"version": 5, "type": "search|multiinfo|error", "resultcount": 0, "results": []}
```

For `error`, `results` is empty, `resultcount` is `0`, and an `error` string is present. For `search` and `multiinfo`, `results` is an array of package objects. Fields that a package does not contain may be omitted rather than returned as null/empty arrays.

| Field | Type | Present in | Meaning |
| --- | --- | --- | --- |
| `ID` | integer | search, info | AUR package row ID |
| `Name` | string | search, info | `pkgname` entry; for a split package this can differ from `PackageBase` |
| `PackageBaseID` | integer | search, info | Package-base row ID; multiple split packages share it |
| `PackageBase` | string | search, info | Package base / Git repository name |
| `Version` | string | search, info | Package version string from `pkgver`/`pkgrel` (may include epoch) |
| `Description` | string or null | search, info | `pkgdesc` |
| `URL` | string or null | search, info | `url` |
| `NumVotes` | integer | search, info | Vote count |
| `Popularity` | number | search, info | Popularity score |
| `OutOfDate` | null or UNIX timestamp | search, info | OpenAPI declares it as a string; observed responses used `null`. Use a tolerant decoder rather than assuming a Go `int64` or `string` only. |
| `Maintainer` | string or null | search, info | Maintainer username; null means orphaned |
| `FirstSubmitted` | integer | search, info | UNIX timestamp |
| `LastModified` | integer | search, info | UNIX timestamp |
| `URLPath` | string or null | search, info | Snapshot path. Treat as opaque metadata: on 2026-12-20, `clion-jre` returned `/cgit/aur.git/snapshot/clion-jre.tar.gz` (HTTP 404), while the `clion` PackageBase snapshot returned HTTP 200. Prefer cloning `PackageBase`. |
| `Submitter` | string or null | info (OpenAPI) | Original submitter; observed in live info responses |
| `License` | string array | info | `license` |
| `Depends` | string array | info | Runtime depends |
| `MakeDepends` | string array | info | Build-only depends |
| `OptDepends` | string array | info | Optional depends; informational, not automatically installed |
| `CheckDepends` | string array | info | Test-only depends |
| `Provides` | string array | info | Virtual provisions |
| `Conflicts` | string array | info | Conflicting packages |
| `Replaces` | string array | info | Replaced packages |
| `Groups` | string array | info | Package groups |
| `Keywords` | string array | info | Keywords |
| `CoMaintainers` | string array | info (OpenAPI) | Co-maintainers |

A live `info` probe for `yay` returned `Depends`, `MakeDepends`, `OptDepends`, `License`, `Keywords`, `Submitter`, and the basic fields; a probe for `clion-jre` returned `Name: "clion-jre"` with `PackageBase: "clion"`, demonstrating why target names must be mapped to package bases.

### Error modes and result limits

RPC application errors are normally returned with HTTP 200 and `type: "error"`. The client must check `type` and `error` even on HTTP 200.

| Condition | Observation / documented behavior | Client action |
| --- | --- | --- |
| Invalid `by` value | 2026-12-20 probe: HTTP 200, `type=error`, `error="Incorrect by field specified."` | Treat as a client/validation error; do not retry |
| Search term shorter than two characters | 2026-12-20 probe (`/search/a`): HTTP 200, `type=error`, `error="Query arg too small."` | Ask for a longer term; do not retry unchanged |
| Search returns 5,000 or more results | ArchWiki limit; 2026-12-20 probe of `/search/li?by=name`: HTTP 200, `type=error`, `error="Too many package results."` | Narrow the query or use suggest/archives; do not page or brute-force |
| Exact `info` name not found | 2026-12-20 probe: HTTP 200, `type=multiinfo`, `resultcount=0`, `results=[]` | Treat as not found if the name was absent; distinguish from an error |
| Unknown route / empty search segment | 2026-12-20 probe of `/rpc/v5/search/?by=maintainer`: HTTP 404, `text/plain`, `404 page not found` | Decode/route as a transport error, not as an RPC error envelope |
| Rate limit, 5xx, timeout | Official daily API limit is 4,000 requests/day per IP. These exact responses were not probed. | Use typed transport errors, bounded retries with backoff for idempotent requests, and honor `Retry-After` if supplied; never retry RPC `type=error` responses blindly |
| Missing user agent / bot protection | ArchWiki says Anubis bot protection requires a user agent such as `{YOUR_APP_NAME}/{YOUR_APP_VER}`. A no-UA probe happened to return 200 on 2026-12-20; still always send an explicit, descriptive `User-Agent`. | Set the header on every request |

Other documented limits:

- Search terms must be at least two characters long.
- Searches fail when they produce 5,000 or more results.
- HTTP GET request URIs are limited to 8,190 bytes in general; ArchWiki notes the AUR nginx HTTP/2 deployment uses a 4,443-byte default URI limit. Info requests with more than roughly 200 packages need splitting. Use a conservative batch size (for example 100), check encoded URL length, and support POST form requests if a batch must be larger.
- The API rate limit is 4,000 requests per day per IP.

### Search encoding and request construction

- Put the search keyword in the path as a single percent-encoded segment. In Go, construct the path with `url.PathEscape(keyword)` or an equivalent single-segment encoder; do not use query escaping for the path because `+`/space semantics differ between query and path contexts.
- Encode `arg[]` as repeated query keys using `url.Values`, which produces `arg%5B%5D=...&arg%5B%5D=...`. Do not build raw `?arg[]=` strings with string concatenation.
- Validate `by` against the enum before making a request and keep it out of path interpolation.
- Validate package/package-base names before using them in URLs, filesystem paths, or Git arguments. PKGBUILD naming permits lowercase alphanumerics plus `@ . _ + -`, and names may not begin with a hyphen or dot (tests should confirm against `.SRCINFO`/PKGBUILD documentation). Deduplicate and normalize input names for info batches.
- Bound response body reads, check JSON syntax, validate `version == 5` and expected `type`, and treat unexpected fields as forward-compatible additions rather than decoding blindly into partially populated structs.

### Caching and rate-limit behavior

Official guidance from ArchWiki and the OpenAPI documentation:

- API budget: at most 4,000 requests per day per IP.
- Always identify the API client with a user agent.
- For bulk clients, use the AUR metadata archives instead of repeated searches or bulk `multiinfo` calls. Archives support `Last-Modified` and `ETag` and are updated on a rough ~5-minute interval:
  - `https://aur.archlinux.org/packages.gz` — all package names, one per line
  - `https://aur.archlinux.org/pkgbase.gz` — all package-base names, one per line
  - `https://aur.archlinux.org/users.gz` — all users, one per line
  - `https://aur.archlinux.org/packages-meta-v1.json.gz` — complete `search`-formatted package metadata JSON
  - `https://aur.archlinux.org/packages-meta-ext-v1.json.gz` — complete `multiinfo`-formatted package metadata JSON

Observed on 2026-12-20 with `HEAD /packages-meta-v1.json.gz`: HTTP 200, `Content-Type: application/gzip`, `Cache-Control: max-age=300`, `ETag`, `Last-Modified`, and `Expires` were present. RPC responses observed on the same date had no `Cache-Control`, `ETag`, or `Expires` headers, so the client should not depend on HTTP caching of RPC responses.

Recommended client behavior (design recommendations, not additional AUR guarantees):

- Maintain a local cache keyed by normalized request (endpoint + validated parameters), with configurable TTLs. Short TTLs are appropriate for search/info; cache negative info results only briefly; never cache a transport failure as a successful empty result.
- Keep an in-process singleflight/coalescing layer so concurrent UI/CLI queries do not issue duplicate requests.
- For metadata archives, use conditional requests with `If-None-Match`/`If-Modified-Since`, obey cache headers, and store the compressed archive with file permissions appropriate to user data.
- Track a conservative local request budget and use low concurrency. Back off on transport failures; do not retry application-level `type=error` responses.
- Cache data is never an approval. A cached metadata value or Git clone does not authorize a build; approval is tied to a specific reviewed commit and file set.

## 3. AUR Git and snapshot retrieval

AUR packages are Git repositories named by **package base**, not by each split package's `pkgname`.

| Operation | URL pattern | Notes |
| --- | --- | --- |
| Anonymous read clone/fetch | `https://aur.archlinux.org/<pkgbase>.git` | ArchWiki shows `git clone https://aur.archlinux.org/package_name.git`; for split packages, use `PackageBase` from RPC and `.SRCINFO`. Verified with `git ls-remote` for `yay.git` and `clion.git` on 2026-12-20. |
| Authenticated write (maintainers) | `ssh://aur@aur.archlinux.org/<pkgbase>.git` | Requires AUR SSH key configuration; AUR submission guidelines allow pushes only to the `master` branch. The helper should not perform writes. |
| Read-only snapshot | `https://aur.archlinux.org/cgit/aur.git/snapshot/<pkgbase>.tar.gz` | Verified HTTP 200 for `clion.tar.gz`. A split package's RPC `URLPath` may not resolve to a valid snapshot (observed 404 for `clion-jre.tar.gz`), so prefer `PackageBase` and verify responses. |
| Read-only GitHub mirror | GitHub `archlinux/aur` branches | Documented alternative in ArchWiki; clone only a single branch if used. Not required for the lightweight design. |

Git and materialization controls for the proposed client:

- Pass the Git executable arguments as an argv slice; never construct a shell command string. Validate `PackageBase` against the allowed name pattern and reject separators, leading dot/hyphen, and empty values.
- Use read-only, anonymous operations by default. Do not initialize submodules automatically and do not execute repository-supplied hooks or scripts.
- Run Git with a controlled environment/config (`GIT_CONFIG_NOSYSTEM`, an isolated/global config or explicit config overrides, no user credential helpers for anonymous fetch) so local user configuration cannot change transport or executable behavior unexpectedly.
- Store and check out by explicit commit SHA. Before building, verify that the working tree corresponds to the approved commit and file set; do not build a moving branch tip.
- When copying the approved tree into a fresh build workspace, reject paths or symlinks that escape the workspace and record the resolved file list. Review symlinks explicitly rather than dereferencing them silently.
- Prefer Git clone/fetch over snapshots for normal operations because updates and diffs are reviewable. If snapshots are offered as a fallback, verify HTTP status, content type, and the extracted tree's `pkgbase`.

## 4. `.SRCINFO` format and parser

`.SRCINFO` is the machine-readable metadata file generated from a `PKGBUILD` so tools do not need to parse shell ([ArchWiki: `.SRCINFO`](https://wiki.archlinux.org/title/.SRCINFO)). It is authoritative for AUR metadata display, but it can become stale: ArchWiki warns that changes to `PKGBUILD` metadata, such as `pkgver()` updates, do not propagate automatically unless `.SRCINFO` is regenerated.

Maintainer-side generation command:

```bash
makepkg --printsrcinfo > .SRCINFO
```

This is a maintainer operation, not a client parsing mechanism. `makepkg` processes/sources the Bash `PKGBUILD`; the helper must not invoke `makepkg` or Bash on an unreviewed package just to read metadata. Use `.SRCINFO` directly for parsing, and show the raw `PKGBUILD` and all other files for human review.

### Syntax and section model

`.SRCINFO` consists of `key = value` lines grouped into sections. Keys and values are not quoted. Array-like PKGBUILD values appear as repeated keys. Blank lines, lines whose first non-whitespace character is `#`, and indented lines are supported by the format. Example:

```text
pkgbase = example
	pkgdesc = Example package
	pkgver = 1.2.3
	pkgrel = 1
	arch = x86_64
	arch = aarch64
	source = example-1.2.3.tar.gz::https://example.invalid/example-1.2.3.tar.gz
	sha256sums = SKIP
	depends_x86_64 = libfoo>=1.0

pkgname = example
	depends = glibc

pkgname = example-tools
	pkgdesc = Optional tools for example
```

Field rules from ArchWiki:

| Category | Fields | Scope / multiplicity |
| --- | --- | --- |
| Package-base-only, once | `pkgver`, `pkgrel`, `epoch` | `pkgbase` section only, once each |
| Up to once per section | `pkgdesc`, `url`, `install`, `changelog` | Global or split package override |
| Repeated per section | `arch`, `groups`, `license`, `noextract`, `options`, `backup`, `validpgpkeys` (`validpgpkeys` only in `pkgbase`) | Multiple values become repeated lines |
| Repeatable and architecture-suffixed | `source`, `depends`, `checkdepends`, `makedepends`, `optdepends`, `provides`, `conflicts`, `replaces`, `md5sums`, `sha1sums`, `sha224sums`, `sha256sums`, `sha384sums`, `sha512sums` | Also forms such as `depends_x86_64`, `source_aarch64`, `sha256sums_x86_64` |
| Unknown keys | Any other key name | The format specifies that unknown fields are ignored; the parser may report them as warnings while preserving forward compatibility |

### Parser design for Go

Implement a dedicated `.SRCINFO` parser (for example under an internal AUR metadata package) with these properties:

- Operate on bytes/lines only: no `os/exec`, no Bash, no `eval`, no variable expansion, and no stripping/adding shell quotes. Treat `$`, backticks, semicolons, and other shell syntax as ordinary data for display/audit.
- Enforce file and line size bounds; reject NUL bytes or malformed section/key syntax; parse the first `=` as the separator and trim indentation/separator whitespace intentionally.
- Require a single `pkgbase` section and at least one `pkgname` section; reject a key before any section header and reject duplicate scalar fields where the format allows at most one. Preserve repeated values in order (important for source/checksum alignment).
- Validate allowed package/base names, reject duplicate `pkgname` entries, and validate non-empty required metadata (`pkgbase`, `pkgname`, `pkgver`, `pkgrel`, at least one `arch` as appropriate to the PKGBUILD contract).
- Keep global fields and per-`pkgname` overrides distinct, including architecture-suffixed values. Do not flatten a split package's overrides onto other outputs.
- Mark risky metadata explicitly for review: `SKIP` checksums, weak checksum arrays, unpinned VCS sources, `source` with `file://` or local paths, `validpgpkeys`, install scripts, and architecture overrides.
- Cross-check parsed `pkgbase`/`pkgname`/version against RPC metadata, but do not treat a match as proof of safety or a mismatch as automatically harmless. If metadata is stale, refresh/review it; if parsing fails, fail closed and never fall back to sourcing `PKGBUILD`.
- Add golden-fixture tests and Go fuzz/property tests for malformed lines, duplicate scalars, CRLF/indentation, unknown fields, huge lines, and architecture-suffixed keys.

## 5. Split packages

`makepkg` supports building multiple packages from one `PKGBUILD` by assigning an array to `pkgname`. `pkgbase` is the optional global name for the group and defaults to the first `pkgname`; it is also the AUR repository name ([PKGBUILD(5)](https://man.archlinux.org/man/PKGBUILD.5.en), [ArchWiki: PKGBUILD](https://wiki.archlinux.org/title/PKGBUILD)).

Rules that affect the client and build adapter:

- A split `PKGBUILD` defines `package_foo()` functions corresponding to split package names. Global directives and options are defaults; `pkgdesc`, `arch`, `url`, `license`, `groups`, `depends`, `optdepends`, `provides`, `conflicts`, `replaces`, `backup`, `options`, `install`, and `changelog` can be overridden per split package (`PKGBUILD(5)`).
- `makepkg` does **not** consider split-package `depends` when checking installed dependencies or resolving `--syncdeps`; all requirements needed to build must be in the global `depends`/`makedepends` arrays. Global values are also the ones used when installing dependencies (`PKGBUILD(5)`, [ArchWiki: Makepkg](https://wiki.archlinux.org/title/Makepkg)).
- One `makepkg` invocation builds the package outputs for the base's split package definitions. The documented CLI has no per-split-package output selector; use `--packagelist` (after approval, because `makepkg` processes the PKGBUILD) to enumerate expected output filenames, and install only the selected artifacts in a separate step.
- In `.SRCINFO`, `pkgbase` is one section followed by one `pkgname = ...` section per split package. Each split section contains its overrides and package-specific dependencies. The `pkgbase` section holds shared metadata and global dependency/build directives.
- RPC returns one package row per split `Name`, all sharing `PackageBase`/`PackageBaseID`; for example, live info for `clion-jre` returned `PackageBase: "clion"`. A target name must therefore be resolved to its package base before cloning, planning, or deduplication.
- Dependencies between split outputs of the same base are internal to one build. For example, the `.SRCINFO` for `samsung-unified-driver` has `samsung-unified-driver-common`, `-printer`, and `-scanner` outputs, with `-printer`/`-scanner` depending on `-common` and the top-level `samsung-unified-driver` depending on the printer/scanner outputs. Build the base once and satisfy same-base dependency edges from its outputs; do not schedule a rebuild per output or try to install the base before its outputs exist. Handle cycles within a base as a single build unit and surface cycles between different bases as solver errors.
- The client should preserve the difference between "target `pkgname` requested" and "all outputs produced by its `pkgbase`". Installation should be explicit about which produced packages correspond to the requested targets (and their required split outputs), without rebuilding the base multiple times.

## 6. `makepkg` invocation constraints

### Root and privilege boundary

- `makepkg` itself is disallowed from running as root and exits with status `10` if attempted ([Makepkg wiki](https://wiki.archlinux.org/title/Makepkg), [makepkg(8)](https://man.archlinux.org/man/makepkg.8.en)). The Go adapter must check `os.Geteuid() != 0` through an injectable UID function before `exec` and refuse to run as root; never wrap `makepkg` in `sudo`.
- If a regular user account is unavailable, ArchWiki's fallback for `makepkg` is `runuser -u nobody makepkg`; this is not a substitute for a proper builder account or sandbox, and the helper should make any such execution an explicit administrative choice rather than a default.
- `--syncdeps`/`--install` can invoke `pacman` with privilege via `PACMAN_AUTH`/sudo configuration ([ArchWiki: Makepkg](https://wiki.archlinux.org/title/Makepkg)). Keep privileged pacman operations opt-in and separate; do not let a search/review command trigger them. `makepkg` exit code `8` indicates dependency installation failure and `14` indicates package installation failure.

### Clean environment and workspace

A local `makepkg` runner should provide a controlled workspace and a minimal environment rather than inheriting the caller's full environment:

- Use a fresh temporary workspace per build; materialize only the approved commit, keep package/source/output/log directories inside controlled paths, and make `HOME`/`TMPDIR` point to fresh writable directories. Set output variables explicitly (`PKGDEST`, `SRCDEST`, `SRCPKGDEST`, `LOGDEST`, and optionally `BUILDDIR`) and set a deterministic locale such as `LC_ALL=C` for logs if desired.
- Start from an allowlist environment. A concrete illustrative builder environment is below; it is not executed by this documentation:
  ```text
  PATH=/usr/bin:/bin
  HOME=<workspace>/home
  TMPDIR=<workspace>/tmp
  LC_ALL=C
  PKGDEST=<workspace>/packages
  SRCDEST=<workspace>/sources
  SRCPKGDEST=<workspace>/srcpackages
  LOGDEST=<workspace>/logs
  BUILDDIR=<workspace>/build
  ```
- Do not inherit dangerous or behavior-changing variables into an untrusted build. In particular, clear `BASH_ENV`, `ENV`, `CDPATH`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, and inherited overrides of documented `makepkg` controls such as `MAKEPKG_CONF`, `MAKEPKG_LIBRARY`, `PACMAN`, `MAKEPKG_GIT_CONFIG`, `PKGDEST`, `SRCDEST`, `BUILDDIR`, `CARCH`, `PKGEXT`, `GPGKEY`, and `GNUPGHOME`. If a user needs proxy variables or a specific controlled makepkg config/reproducibility setting (`SOURCE_DATE_EPOCH`, `PACKAGER`), add them explicitly. Do not pass API tokens, SSH agent sockets, or other secrets into the build environment.
- `makepkg` always prevents Git from loading other config files by using `/etc/makepkg.d/gitconfig` (`MAKEPKG_GIT_CONFIG`); if the adapter overrides that setting, it must point to a controlled file rather than a user-writable arbitrary path ([makepkg(8)](https://man.archlinux.org/man/makepkg.8.en)).
- For stronger isolation, prefer a clean chroot via `devtools`. ArchWiki documents `pkgctl build` and `makechrootpkg -c -r "$CHROOT"` (run from the PKGBUILD directory), with local dependency packages preinstalled using `-I` and makepkg arguments passed after `--`, for example `makechrootpkg -c -r "$CHROOT" -- --check` ([DeveloperWiki: Building in a clean chroot](https://wiki.archlinux.org/title/DeveloperWiki:Building_in_a_clean_chroot)). This prevents host configuration and untracked host packages from affecting builds and catches missing dependencies. It requires host setup/privileges outside the helper and is still not a complete malware sandbox for approved code: untrusted code can still consume network/files available inside the chroot. Design the builder interface so local `makepkg` and clean-chroot/devtools backends are interchangeable.

### Flags and exit codes

`makepkg` flags that should be reflected explicitly by the adapter ([makepkg(8)](https://man.archlinux.org/man/makepkg.8.en)):

| Flag | Recommended handling |
| --- | --- |
| `-C`, `--cleanbuild` | Use for clean rebuilds (remove `$srcdir` before building). A fresh workspace is also recommended. |
| `-L`, `--log` | Optional diagnostic logging; logs are localized, so setting `LC_ALL=C` can make them shareable. Keep logs outside or controlled within the workspace. |
| `-s`, `--syncdeps` | Installs missing dependencies with pacman and requires privilege/authorization. Make it explicit opt-in; surface exactly what dependency resolution will do. |
| `-r`, `--rmdeps` | Removes dependencies installed by `-s` after a successful build. Only meaningful with `-s`; document the changed dependency set. |
| `-i`, `--install` | Installs/upgrades the built package via pacman. Treat as a separate privileged step, not a default post-build action; require explicit confirmation. |
| `--needed`, `--asdeps` | Passed to pacman and documented for use with `--install`. Only use in explicit installation flows. |
| `--check`, `--nocheck` | Run or skip `check()`. Running checks is preferable when tests are usable; skipping must be an explicit user choice. |
| `--noconfirm` | Passed to pacman; only meaningful with pacman operations in non-interactive flows. It never replaces review/approval. |
| `--packagelist` | Lists package filenames that would be produced without building. It still runs `makepkg` against the PKGBUILD, so invoke only after approval and in a controlled workspace. |
| `--printsrcinfo` | Maintainer metadata generation; do not use as an untrusted pre-review parser. |
| `--skipinteg`, `--skipchecksums`, `--skippgpcheck`, `--nodeps` | Integrity/dependency bypasses. Do not pass by default; if exposed at all, require an explicit, loud opt-in and log it. |
| `-A`, `--ignorearch` | Avoid silently building for an unsupported architecture. Only use with explicit intent and a controlled `CARCH`. |
| `-f`, `--force` | Overwrites an existing package in `PKGDEST`; a fresh/clean workspace avoids needing it. Use only with explicit intent. |
| `--sign`, `--nosign`, `--key` | Optional package signing controls; keep signing configuration explicit and outside default tests. |

Illustrative local command sequences (do **not** run these during unit tests; pscku tests must use fakes):

```bash
# Review-approved build, no privileged pacman operations:
makepkg --cleanbuild --log

# Explicit opt-in dependency resolution, still no package installation into the system
# beyond makepkg's documented dependency handling:
makepkg --cleanbuild --syncdeps --rmdeps --noconfirm

# Separate, explicitly confirmed install operation (normally via pacman -U):
makepkg --install --needed --noconfirm
```

Selected `makepkg` exit codes for typed error mapping: `0` success; `2` configuration file error; `3` invalid option; `4` error in a user-supplied PKGBUILD function; `6` missing source/auxiliary file; `8` failed to install dependencies; `9` failed to remove dependencies; `10` attempted to run as root; `12` PKGBUILD parse error; `13` package already built; `14` package failed to install; `15` required programs missing. Preserve the raw numeric code and log path in the build result; do not collapse `10` or `12` into a generic failure.

## 7. PKGBUILD threat model and required audit controls

AUR packages are not binary packages from official repositories; they are build scripts and repository files supplied by maintainers. ArchWiki warns that AUR packages are unofficial and have not been thoroughly vetted, that malicious code has been found in packages, and that users must inspect `PKGBUILD`, `.install` files, and other repository files before building ([ArchWiki: Arch User Repository](https://wiki.archlinux.org/title/Arch_User_Repository)). `PKGBUILD(5)` states that functions in a `PKGBUILD` are directly sourced and executed by `makepkg`, so arbitrary Bash is available during build processing.

### Assets, adversary, and trust boundaries

- **Untrusted input:** AUR package repositories and all files in them (`PKGBUILD`, `.SRCINFO`, patches, helper scripts, `.install`, hooks, symlinks), AUR maintainer updates/commit metadata, search results/comments, and downloaded upstream sources.
- **Trusted only for discovery, not code safety:** HTTPS/TLS to `aur.archlinux.org`, AUR RPC/Git availability, and the local user's explicit approval decision. AUR popularity, votes, maintainer status, `.SRCINFO` version, and commit author strings are not security proofs.
- **Execution boundaries:** `makepkg` source processing and build functions execute as the invoking user; `package()` runs under fakeroot but is still driven by untrusted script content; `.install` script functions run during pacman installation (pacman installs them in its chrooted context with package-manager privileges, per PKGBUILD documentation). A local build is not a security boundary for the user's home directory or secrets.

### Threat model and controls

| Threat | Mechanism | Required control |
| --- | --- | --- |
| Arbitrary code execution before/without meaningful review | `PKGBUILD` is Bash; top-level commands and functions (`prepare`, `pkgver`, `build`, `check`, `package`, `package_*`) run when `makepkg` processes it. `.install` scripts and patches can also execute during/after packaging. | Never source/execute `PKGBUILD` for metadata. Require explicit human review of every tracked file and the diff from the last approved commit. Invoke `makepkg` only after approval, in a non-root clean environment/chroot where feasible. |
| Build-time secret exfiltration or host modification | Build scripts run as the builder user; they can read accessible home files, contact the network, modify user-writable files, or abuse inherited environment variables. | Use an isolated workspace, sanitized allowlist environment with no secrets/SSH agent/tokens, and a non-root builder. Prefer clean-chroot isolation; consider network restrictions or preseeded sources when appropriate. Review expensive/networked build steps. |
| Install-time compromise | `.install` functions and package contents can alter the system when installed; malicious services, permissions, or root-run scripts may persist. | Inspect `.install` and all package scripts/units/files during review. Keep installation separate from build, require explicit user confirmation, and show the exact package artifacts to install. Never auto-install AUR packages. |
| Source/supply-chain tampering | `source` URLs can point anywhere, VCS sources can track moving commits, checksums can be `SKIP` or weak, PGP signatures/keys require care, and upstream archives can change. | Display all source URLs and checksum/signature status; flag `SKIP`, weak hashes, unpinned VCS sources, `validpgpkeys`, and local paths. Prefer upstream checksums/signatures; never silently pass integrity-bypass flags. Re-review source changes as part of each update. |
| Malicious or hijacked maintainer update | Maintainer accounts, repositories, comments, or popular packages can change; popularity and old approvals do not protect new commits. | Pin review approval to `pkgbase` + commit SHA + reviewed file hashes. On any update, show a complete diff of all added/modified/deleted files, including `.install`, patches, scripts, and symlinks. If the old approved commit is unavailable/rewritten, require a full review. Never auto-build an unreviewed update. |
| Metadata confusion / stale `.SRCINFO` | `.SRCINFO` and RPC can be stale relative to `PKGBUILD`; split-package overrides and hidden build steps can be missed if only top-level fields are read. | Parse `.SRCINFO` with a strict pure parser, validate section/field rules, cross-check RPC `PackageBase`/version, surface mismatches/unknown fields, and display the raw `PKGBUILD` and all files to the reviewer. Fail closed on malformed metadata; never fall back to shell parsing. |
| Dependency/name confusion | Search by name is contains-like; substrings can match typosquats; split packages share bases; `optdepends` may name other AUR packages; dependencies may require builds from AUR. | Use exact info lookup, resolve to `PackageBase`, show package name/base/maintainer/submitter and dependency plan, and let the reviewer inspect the full AUR dependency closure. Do not auto-install `optdepends`; validate and deduplicate names. |
| Git/path/config attacks | Malicious repo files, symlinks, submodules, or local Git config could alter checkout/materialization or escape the workspace. | Run Git with argv (no shell), validated names, controlled config/environment, no submodules/hooks, explicit commit checkout, and path/symlink escape rejection when materializing the build tree. Show symlinks and deletions in review. |
| API abuse, stale cache, or denial of service | Clients that ignore limits/rate caps can hit IP-wide 4,000/day quotas or overload AUR; cached/error data may be mistaken for approval. | Send a descriptive user agent, cache and coalesce requests, use metadata archives for bulk work, apply backoff and response bounds, and keep approval state separate from metadata caches. |

### Approval state machine and audit trail

The client should represent these states distinctly, with fail-closed transitions:

1. `resolved` — RPC lookup/package-base mapping complete; no trust implied.
2. `fetching` — Git clone/fetch or snapshot materialization.
3. `parsed` — `.SRCINFO` parsed successfully and metadata checks completed.
4. `review_required` — all repository files and diffs presented; **no `makepkg` call is permitted**.
5. `approved` — user explicitly approves a specific `pkgbase`, commit SHA, and set of file hashes. Any commit change, file change, or missing/unreachable commit invalidates approval.
6. `built` — build adapter ran after re-verifying the approved commit/worktree and returned artifacts/logs. Build does not imply installation approval.
7. `install_requested`/`installed` — only after a separate explicit user action; outside default helper tests.

Record an audit entry containing at least: package base, requested split names, commit SHA, reviewed file hashes/list, source/checksum findings, exact build argv/env summary (without secrets), builder backend, exit code, artifact filenames, and timestamps. Optional advisory tools such as `shellcheck` and `namcap` mentioned by ArchWiki can highlight common mistakes or suspicious patterns, but ArchWiki notes scanners such as `traur`/`aur-scanner` are not substitutes for careful manual verification; never auto-approve from a scanner verdict.

## 8. Recommended Go client and build-adapter workflow

At the 2026-12-20 research baseline the repository contained only `go.mod` (`module pscku`, Go 1.23); v0.3.0 now has Go source/tests and implements the subset in the status header, while the interfaces below remain a design recommendation.

### AUR client boundary

Keep the AUR API behind a small interface and inject the HTTP transport, cache, limiter, clock, and user agent:

```go
// Illustrative design, not current implementation.
type SearchBy string

const (
    ByName         SearchBy = "name"
    ByNameDesc     SearchBy = "name-desc"
    ByDepends      SearchBy = "depends"
    ByCheckDepends SearchBy = "checkdepends"
    ByOptDepends   SearchBy = "optdepends"
    ByMakeDepends  SearchBy = "makedepends"
    ByMaintainer   SearchBy = "maintainer"
    BySubmitter    SearchBy = "submitter"
    ByProvides     SearchBy = "provides"
    ByConflicts    SearchBy = "conflicts"
    ByReplaces     SearchBy = "replaces"
    ByKeywords     SearchBy = "keywords"
    ByGroups       SearchBy = "groups"
    ByCoMaintainer SearchBy = "comaintainers"
)

type Client interface {
    Search(ctx context.Context, term string, by SearchBy) ([]Package, error)
    Info(ctx context.Context, names ...string) ([]Package, error)
    Suggest(ctx context.Context, prefix string) ([]string, error)
    SuggestPkgBase(ctx context.Context, prefix string) ([]string, error)
}

type Package struct {
    ID             int
    Name           string
    PackageBaseID  int
    PackageBase    string
    Version        string
    Description    *string
    URL            *string
    NumVotes       int
    Popularity     float64
    OutOfDate      OptionalTimestamp // tolerates null/string/number during decode
    Maintainer     *string
    Submitter      *string
    FirstSubmitted int64
    LastModified   int64
    URLPath        *string
    // Detailed fields omitted when absent:
    License      []string
    Depends      []string
    MakeDepends  []string
    OptDepends   []string
    CheckDepends []string
    Provides     []string
    Conflicts    []string
    Replaces     []string
    Groups       []string
    Keywords     []string
    CoMaintainers []string
}

type RPCError struct {
    Message string
    Kind    string // e.g. "invalid-by", "term-too-small", "too-many-results"
}
```

Implementation recommendations:

- `HTTPClient` holds a validated base URL (`https://aur.archlinux.org` by default), an `*http.Client` with timeouts, a descriptive `UserAgent`, a `Cache` interface, a `Limiter` interface, and a `Clock` hook. Support a read-only mode with no writes and no host writes outside configured cache/workspace directories.
- `Search` validates `by` and the minimum term length, builds `/rpc/v5/search/<PathEscape(term)>`, sends GET with the user agent, bounds body size, decodes the envelope, validates `version == 5`, maps RPC `type=error` into typed `RPCError` values (including the observed messages), and returns results only for `type=search`.
- `Info` validates/deduplicates names, splits batches to a conservative count/encoded-URL limit, builds repeated `arg[]` query parameters via `url.Values` (or POST form when deliberately used), decodes `type=multiinfo`, and returns the found packages; missing names remain absent rather than becoming transport failures. Keep the caller able to detect missing requested names.
- `Suggest`/`SuggestPkgBase` handle the bare JSON string-array response and never assume the envelope is present.
- Decode JSON without rejecting future unknown fields; use a custom `OptionalTimestamp` for `OutOfDate` (`null`, number, or string) and distinguish absent slices from empty if the UI needs that distinction.
- Cache successful parsed responses and metadata archives behind interfaces. The default cache can use a user cache directory with restrictive permissions; tests inject an in-memory implementation and fake clock. Do not make network calls or use wall-clock sleeps inside unit tests.
- Expose `PackageBase` prominently in search results and resolve target names to bases before planning. Do not infer trust from RPC fields.

### Build adapter boundary

```go
// Illustrative design, not current implementation.
type ReviewRecord struct {
    PkgBase      string
    Commit       string
    ReviewedFiles map[string]string // path -> reviewed blob/content hash
    ApprovedAt   time.Time
}

type BuildRequest struct {
    PkgBase    string
    SourceDir  string
    Commit     string
    Targets    []string // requested split package names, for artifact selection/reporting
    RunChecks  bool
    SyncDeps   bool
    Install    bool // explicit separate flow; default false
}

type BuildResult struct {
    ExitCode int
    Packages []string
    LogPath  string
}

type Builder interface {
    Build(ctx context.Context, req BuildRequest) (BuildResult, error)
}
```

`MakepkgBuilder` should be composed from pure, separately testable functions:

- `BuildArgs(req BuildRequest) ([]string, error)` returns an argv slice only. Base arguments are `--cleanbuild` and optionally `--log`; add `--check` only when `RunChecks`; add `--syncdeps --rmdeps --noconfirm` only when explicit `SyncDeps`; add `--install --needed --noconfirm` only in the explicit separate install flow. Reject unsupported combinations and never emit integrity-bypass flags by default.
- `BuildEnv(workspace string, extra map[string]string) []string` returns the allowlisted environment described in section 6, creates the controlled directories, and refuses inherited dangerous variables.
- `ValidateBuildRequest` verifies that `SourceDir` is inside the controlled workspace, the checked-out commit equals `req.Commit`, the worktree is clean, the `.SRCINFO`/file hashes match the `ReviewRecord`, and `os.Geteuid() != 0` (use an injected UID function for tests). A missing or mismatched approval prevents any builder call.
- `Build` invokes the executable directly with `exec.CommandContext(ctx, "makepkg", args...)`, `cmd.Dir` set to the approved source directory, bounded stdout/stderr captured to a controlled log, and a timeout/context cancellation. Map the raw exit code and parse produced filenames from `PKGDEST` or verified `--packagelist` output. It must not run `git`, `makepkg`, or `pacman` through `sh -c`.
- A future `ChrootBuilder` can implement the same `Builder` interface with `pkgctl build` or `makechrootpkg -c -r <chroot> -- <makepkg args>`, passing prebuilt local dependencies via `-I` and keeping privileged chroot setup outside the unit-tested core.
- Keep an `Installer` interface separate from `Builder`. The default CLI path should end at artifact presentation; installation requires explicit confirmation and should never be exercised by default unit tests.

### End-to-end workflow

1. **Resolve inputs:** Validate CLI user input. Query `Search`/`Suggest` with caching/rate limiting; show exact matches with `Name`, `PackageBase`, `Version`, `Maintainer`, `Submitter`, `OutOfDate`, and popularity. Resolve chosen names with batched `Info`.
2. **Plan dependencies:** Map each target to `PackageBase`; collect dependency arrays from exact info and parsed metadata; ignore `OptDepends` for automatic installation. Classify AUR dependencies with an injected resolver/adapter (repo-vs-AUR classification shouldn't hardcode network behavior in tests) and compute a stable topological order with cycle detection. For split packages, treat all outputs of one base as one build unit and satisfy same-base edges internally.
3. **Fetch source:** Clone or fetch `https://aur.archlinux.org/<pkgbase>.git` into a controlled cache using validated names, constrained Git environment, no submodules, and an explicit commit SHA. Prefer git history over snapshots for reviewability; verify snapshot responses if ever used.
4. **Parse metadata:** Read `.SRCINFO` through the pure parser; validate sections, names, duplicates, architecture fields, and risky metadata. Cross-check `pkgbase`/`pkgname`/version against RPC; mark mismatch/stale metadata and parser warnings for review. Do not run `makepkg` or Bash.
5. **Review gate:** Present the full tracked file list and complete diff from the last approved commit for the base (or all files for a new base), highlighting `.install`, hooks, patches, scripts, symlinks, source URLs, checksums/`SKIP` markers, VCS sources, split overrides, and `.SRCINFO` changes. Require explicit approval; record `ReviewRecord` with commit and file hashes. Any subsequent commit/file change invalidates approval.
6. **Prepare and verify workspace:** Create a fresh workspace, materialize only the approved commit with path/symlink checks, re-verify hashes/commit/UID, set up allowlisted env and output directories, and decide local vs clean-chroot builder.
7. **Build:** Invoke the selected `Builder` only after verification. Use explicit flags per section 6; capture logs and raw exit code; report split-package output filenames and any missing expected artifacts. No implicit `--install`.
8. **Present artifacts:** Return built package paths/names/sizes and logs, keeping the state at `built` until a separate install action.
9. **Separate install:** If the user explicitly requests installation, require confirmation of exact artifacts and run a privileged installer/pacman step outside the default workflow; record audit details. Update checks repeat steps 3–7 and always re-enter review when the commit changes.

## 9. Testability without real AUR or `makepkg` transactions

Default tests must be deterministic, offline, non-root, and free of package transactions. Real AUR/network/`makepkg` integration tests, if ever added, must be opt-in behind a build tag and environment guard; they are not part of default `go test ./...`.

| Area | Test strategy | Key assertions |
| --- | --- | --- |
| RPC client | `httptest.Server` serving recorded/constructed JSON fixtures, or a fake `http.RoundTripper`; inject fake clock/cache/limiter | Correct path escaping for spaces, `+`, Unicode, slashes, and special characters; repeated `arg[]` encoding uses `%5B%5D`; exact `by` enum; explicit `User-Agent` on every request; body-size limit; validation of `version`/`type`; typed mapping for observed `Incorrect by field specified.`, `Query arg too small.`, `Too many package results.`, empty info `resultcount=0`, 404 plain text, malformed JSON, timeout/5xx; info batch splitting and URL-length bound; no retry of RPC `type=error`; cache hit/TTL/singleflight behavior; archive `If-None-Match`/`If-Modified-Since` and 304 handling. No real network calls needed. |
| `.SRCINFO` parser | Golden fixture files under test data; table-driven tests; Go fuzz test on parser entry point | Single package, split packages (`clion`-like and `samsung-unified-driver`-like), architecture-suffixed fields, repeated fields, comments/blank/indented lines, unknown keys, duplicate scalar rejection, malformed line rejection, missing `pkgbase`/`pkgname` rejection, huge line/file bounds, CRLF; parser package imports no `os/exec`; no panic on arbitrary input; source/checksum ordering preserved. |
| Git/workspace adapter | Local temporary bare/work repositories created in `t.TempDir()`, or a fake VCS interface; no `aur.archlinux.org` fetch | Validated package-base names; argv never shell-constructed; no submodules; commit checkout/pinning; diff includes added/modified/deleted files and symlinks; path/symlink escape rejected; HEAD/worktree mismatch blocks build; missing old approved commit requires full review. Optional local Git tests must not require network/credentials. |
| Build adapter | `FakeBuilder` and pure `BuildArgs`/`BuildEnv`/`ValidateBuildRequest` tests; injectable UID function; no real `makepkg` | Build without approval rejected; changed commit/file hash invalidates approval; `Geteuid()==0` rejected before execution (and `10` maps as root error if a fake exits 10); argv for defaults contains `--cleanbuild`/optional `--log` and never `--skipinteg`, `--skipchecksums`, `--skippgpcheck`, or `--nodeps`; explicit flags appear only in their opt-in cases; env is allowlisted and omits `BASH_ENV`, `LD_PRELOAD`, `MAKEPKG_CONF`, etc.; split base produces one build call and maps multiple output filenames; raw exit codes/log path preserved; context cancellation/timeouts propagate. |
| End-to-end workflow/CLI | Wire fake `Client`, fake `Git`/store, in-memory approval store, `FakeBuilder`, fake `Installer`; use temporary directories and fixture `.SRCINFO` | Search → exact info → pkgbase resolution → parse → review-required stops with zero builder calls; approval enables exactly one build; new commit returns to review; split dependency plan builds base once and selects outputs; default flow never calls installer; explicit install path calls fake installer only after confirmation; audit record contains commit/file hashes/artifacts/exit code and no secrets. |

Concrete fake shape:

```go
// Illustrative test double; no real process execution.
type FakeBuilder struct {
    Calls []BuildRequest
}

func (f *FakeBuilder) Build(ctx context.Context, req BuildRequest) (BuildResult, error) {
    f.Calls = append(f.Calls, req)
    return BuildResult{
        ExitCode: 0,
        Packages: []string{req.PkgBase + "-1-1-x86_64.pkg.tar.zst"},
    }, nil
}
```

Additional testability recommendations:

- Keep validation, URL construction, `.SRCINFO` parsing, diff/file-hash computation, argv construction, environment construction, and state transitions in pure or dependency-injected functions so tests need no processes or network.
- Add a package-level architecture test/guard ensuring parser/metadata code does not import `os/exec` or invoke a shell, and that builder code only calls `exec.CommandContext` with an argv slice.
- Use `t.TempDir()` for all filesystems; never write to the user's home or cache during tests. Use `httptest.NewServer` or in-process transports on loopback only; do not make live `aur.archlinux.org` requests in unit tests.
- Use a fake clock and injectable rate limiter to verify quota/cache behavior without sleeping. Assert no hidden retries in unit tests.
- Gate any future real integration tests behind an explicit build tag plus environment guard, and document that they create real builds/transactions only with user consent. Do not require `makepkg`, `pacman`, `git` network access, root, or AUR credentials for default tests.

## Sources

Accessed 2026-12-20:

- ArchWiki, **Aurweb RPC interface** — <https://wiki.archlinux.org/title/Aurweb_RPC_interface>
- AUR RPC OpenAPI specification — <https://aur.archlinux.org/rpc/openapi.json> and Swagger UI: <https://aur.archlinux.org/rpc/swagger>
- ArchWiki, **Arch User Repository** — <https://wiki.archlinux.org/title/Arch_User_Repository>
- ArchWiki, **AUR helpers** — <https://wiki.archlinux.org/title/AUR_helpers>
- ArchWiki, **AUR submission guidelines** — <https://wiki.archlinux.org/title/AUR_submission_guidelines>
- ArchWiki, **.SRCINFO** — <https://wiki.archlinux.org/title/.SRCINFO>
- ArchWiki, **PKGBUILD** — <https://wiki.archlinux.org/title/PKGBUILD>
- ArchWiki, **Makepkg** — <https://wiki.archlinux.org/title/Makepkg>
- ArchWiki, **Creating packages** — <https://wiki.archlinux.org/title/Creating_packages>
- ArchWiki, **DeveloperWiki: Building in a clean chroot** — <https://wiki.archlinux.org/title/DeveloperWiki:Building_in_a_clean_chroot>
- `makepkg(8)` manual — <https://man.archlinux.org/man/makepkg.8.en>
- `PKGBUILD(5)` manual — <https://man.archlinux.org/man/PKGBUILD.5.en>
- Live read-only probes of `https://aur.archlinux.org` on 2026-12-20: RPC v5 endpoints, `git ls-remote` for `yay.git`/`clion.git`, and snapshot/metadata archive headers. No package transactions were performed.
